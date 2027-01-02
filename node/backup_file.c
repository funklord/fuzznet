/* A host's whole state in one sealed file: node/backup_file.h, sec 1761. */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1 /* syscall(), for syncfs */

#include "backup_file.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif

#include "../constant_time/constant_time.h"
#include "mend.h"
#include "../wire/generated/backup_file.h"
#include "../wire/generated/backup_file_build.h"
#include "unheard.h"

#define DEPTH_MAX 8u
#define PLACE_MAX 4096u
#define PATH_ROOM (2u * PLACE_MAX)
#define TEXT_MAX 65536u
#define HEAD_LEN FZN_BACKUP_FILE_HEAD_SIZE_FIXED
#define PIECE_HEAD FZN_BACKUP_FILE_PIECE_SIZE_MIN
#define ENTRY_HEAD FZN_BACKUP_FILE_ENTRY_SIZE_MIN
#define AAD_LEN (HEAD_LEN + 1u)

/* WHERE A RESTORE STANDS, by the directory's name: being unpacked; whole, with
 * the state it replaces still there; and that one gone, this moving in. */
#define UNPACKING ".restore-new"
#define UNPACKED ".restored"
/* ONE LET GO, on its way out: no longer whole by its name, so what is left of it is never put in
 * place, however much of it is deleted (sec 2222). */
#define DROPPED ".restore-old"
#define MOVING ".restoring"
#define FRESH ".restored-fresh"
/* THE FILE A HOST'S CLAIM ON ITS STATE IS A LOCK ON, sec 2219: the process's and no part of the
 * state, so it stays the file it is whatever is put in place around it. */
#define CLAIM "claim"
/* A FILE BEING MADE, beside where it goes. */
#define PART ".part"
/* WHEN THE BACKUP RESTORED WAS MADE, in the state it was restored into until
 * the node has said so. */
#define MADE ".backup-made"
/* WHAT THE FILE IS, its first entry: a line each of `version`, `made`, and the `room` each
 * directory takes. */
#define OF ".backup-of"
/* WHAT IS NOT AS IT WAS SEALED FIRST, gone or sealed again after this: each place and a NUL. */
#define WENT ".backup-went"
/* THE FORM WRITTEN: one that knows the first alone gives back what WENT says is gone, so it is to refuse this. */
#define FORM 2u
#define BLOCK 4096u
/* HOW OFTEN IT IS SAID HOW FAR, in bytes and in files, as most files are a row of a few hundred. */
#define STEP_BYTES (4u << 20)
#define STEP_FILES 512u
/* A FILE WRITTEN THIS SHORTLY BEFORE IT WAS SEALED may have been written after too, and its time not
 * say so: a file system's clock is coarse. */
#define SETTLED_S 2

static const uint8_t MAGIC[8] = { 'F', 'Z', 'N', 'B', 'K', 'U', 'P', '\n' };

static int no(const char **why, const char *words)
{
	if (why)
		*why = words;
	return 0;
}

/* WHAT IS WRITTEN UNDER `dir` ON THE DISK, all of it at once. A flush for each file was a
 * millisecond and more each, and 100000 lines are 400000 files: a quarter of an hour of
 * nothing else. */
static int all_synced(const char *dir)
{
	int ok = 1;
#if defined(__linux__) && defined(SYS_syncfs)
	const int fd = open(dir, O_RDONLY | O_DIRECTORY);

	ok = fd >= 0 && syscall(SYS_syncfs, fd) == 0;
	if (fd >= 0)
		(void)close(fd);
#else
	(void)dir;
	sync();
#endif
	return ok;
}

static int write_all(int fd, const uint8_t *p, size_t n)
{
	while (n) {
		const ssize_t w = write(fd, p, n);

		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0)
			return 0;
		p += w;
		n -= (size_t)w;
	}
	return 1;
}

/* `n` bytes or fewer at the file's end; -1 for a read refused. */
static ssize_t read_up_to(int fd, uint8_t *p, size_t n)
{
	size_t got = 0;

	while (got < n) {
		const ssize_t r = read(fd, p + got, n - got);

		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0)
			return -1;
		if (!r)
			break;
		got += (size_t)r;
	}
	return (ssize_t)got;
}

/* A PIECE'S NONCE is its place in the file: the key is this file's alone, its
 * salt drawn for it. */
static void nonce_of(uint64_t piece, uint8_t nonce[FZN_AEAD_NONCE_LEN])
{
	size_t i;

	memset(nonce, 0, FZN_AEAD_NONCE_LEN);
	for (i = 0; i < 8u; i++)
		nonce[i] = (uint8_t)(piece >> (56u - 8u * i));
}

/* ---- made --------------------------------------------------------------- */

/* ONE SEALED WHILE THE HOST WENT ON, and what it was then. */
struct sealed_first {
	char *place;
	uint64_t size, ino;
	int64_t changed_s, changed_ns;
	uint8_t apart, directory, again; /* again: not as it was, so sealed once more or gone */
};

struct making {
	const fzn_backup_t *b;
	int fd;
	uint8_t key[FZN_AEAD_KEY_LEN], aad[AAD_LEN];
	uint64_t piece, bytes;
	size_t files, used;
	const char **why;
	uint64_t total, room[2], told;
	size_t told_files;
	/* SEALED ALREADY, in order of the directory and the place once all are; `early` while they are. */
	struct sealed_first *first;
	size_t n_first, first_room;
	int early;
	uint8_t text[TEXT_MAX];
	uint8_t sealed[PIECE_HEAD + TEXT_MAX];
};

static int stepped(const fzn_backup_t *b, uint64_t done, uint64_t total, uint64_t *told, size_t files, size_t *told_files,
                   const char **why)
{
	if (!b->step || (done - *told < STEP_BYTES && files - *told_files < STEP_FILES))
		return 1;
	*told = done;
	*told_files = files;
	return b->step(b->step_ctx, done, total, 0) ? 1 : no(why, "it was stopped");
}

static int piece_out(struct making *m, int last)
{
	uint8_t nonce[FZN_AEAD_NONCE_LEN], tag[FZN_AEAD_TAG_LEN];
	uint32_t wrote = 0;

	nonce_of(m->piece++, nonce);
	m->aad[HEAD_LEN] = (uint8_t)last;
	if (!m->b->aead->seal(m->b->aead->ctx, m->key, nonce, m->aad, AAD_LEN, m->text, m->used, tag))
		return no(m->why, "the file would not seal");
	if (fzn_backup_file_piece_build(m->sealed, sizeof(m->sealed), (uint8_t)last, tag, m->text,
	                                (uint32_t)m->used, &wrote)
	            != SITU_OK
	    || !write_all(m->fd, m->sealed, wrote))
		return no(m->why, "the file would not be written: is there room?");
	m->used = 0;
	return 1;
}

static int put(struct making *m, const uint8_t *p, size_t n)
{
	while (n) {
		const size_t take = n < TEXT_MAX - m->used ? n : TEXT_MAX - m->used;

		memcpy(m->text + m->used, p, take);
		m->used += take;
		p += take;
		n -= take;
		if (m->used == TEXT_MAX && !piece_out(m, 0))
			return 0;
	}
	return 1;
}

static int put_entry(struct making *m, fzn_backup_file_kind_t kind, int apart, uint64_t size, const char *place)
{
	uint8_t row[ENTRY_HEAD + PLACE_MAX];
	uint32_t wrote = 0;

	if (strlen(place) > PLACE_MAX
	    || fzn_backup_file_entry_build(row, sizeof(row), kind, (uint8_t)apart, size, (const uint8_t *)place,
	                                   (uint32_t)strlen(place), &wrote)
	               != SITU_OK)
		return no(m->why, "a path is too long");
	return put(m, row, wrote);
}

/* A FILE AS LONG AS IT WAS WHEN IT WAS OPENED, `st`: one written to meanwhile has
 * that much, which is what it was. One cut shorter while the host goes on is filled
 * up, and sealed again later, its time having changed. */
static int put_file(struct making *m, int fd, const struct stat *st, int apart, const char *place)
{
	uint8_t buf[16384];
	uint64_t left = (uint64_t)st->st_size;
	int ok = put_entry(m, FZN_BACKUP_FILE_KIND_FILE, apart, left, place);

	m->files++;
	while (ok && left) {
		const size_t want = left < sizeof(buf) ? (size_t)left : sizeof(buf);
		const ssize_t got = read_up_to(fd, buf, want);

		if (got < 0 || (!m->early && (size_t)got != want))
			ok = no(m->why, "a file would not read whole");
		else {
			memset(buf + got, 0, want - (size_t)got);
			m->bytes += want;
			ok = put(m, buf, want);
		}
		left -= want;
		ok = ok && stepped(m->b, m->bytes, m->total, &m->told, m->files, &m->told_files, m->why);
	}
	fzn_wipe(buf, sizeof(buf));
	return ok;
}

/* WHETHER THIS ENTRY OF THE TWO DIRECTORIES IS A BACKUP'S OWN or a mending's, which none holds. */
static int not_ours(const char *name)
{
	return !strcmp(name, UNPACKING) || !strcmp(name, UNPACKED) || !strcmp(name, DROPPED) || !strcmp(name, MOVING)
	       || !strcmp(name, FRESH) || !strcmp(name, FZN_NODE_UNHEARD_FILE) || !strcmp(name, MADE) || !strcmp(name, OF) || !strcmp(name, WENT) || !strcmp(name, CLAIM)
	       || !strncmp(name, FZN_MEND_NOTES, sizeof(FZN_MEND_NOTES) - 1u);
}

/* HOW MUCH THERE IS under `dir`, and the room it takes: for how far it is and for whoever
 * restores it, so what goes meanwhile is passed over. */
static void measured(struct making *m, const char *dir, int apart, unsigned depth)
{
	char path[PATH_ROOM];
	struct dirent *e;
	struct stat st;
	DIR *d;

	if (depth > DEPTH_MAX || !(d = opendir(dir)))
		return;
	while ((e = readdir(d)) != NULL) {
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..") || (!depth && not_ours(e->d_name))
		    || (size_t)snprintf(path, sizeof(path), "%s/%s", dir, e->d_name) >= sizeof(path) || lstat(path, &st) != 0)
			continue;
		if (S_ISDIR(st.st_mode)) {
			m->room[apart] += BLOCK;
			measured(m, path, apart, depth + 1u);
		} else if (S_ISREG(st.st_mode)) {
			m->total += (uint64_t)st.st_size;
			m->room[apart] += ((uint64_t)st.st_size + BLOCK - 1u) / BLOCK * BLOCK;
		}
	}
	(void)closedir(d);
}

static int by_place(const void *a, const void *b)
{
	const struct sealed_first *x = a, *y = b;

	return x->apart != y->apart ? (int)x->apart - (int)y->apart : strcmp(x->place, y->place);
}

static struct sealed_first *first_of(struct making *m, int apart, const char *place)
{
	struct sealed_first key;

	if (m->early || !m->n_first)
		return NULL;
	memset(&key, 0, sizeof(key));
	key.place = (char *)(uintptr_t)place;
	key.apart = (uint8_t)apart;
	return bsearch(&key, m->first, m->n_first, sizeof(key), by_place);
}

/* WHAT WAS SEALED while the host goes on, kept to be looked at once it stands still. */
static int first_kept(struct making *m, const struct stat *st, int apart, const char *place)
{
	struct sealed_first *f;

	if (!m->early)
		return 1;
	if (m->n_first == m->first_room) {
		const size_t room = m->first_room ? 2u * m->first_room : 256u;
		void *more = realloc(m->first, room * sizeof(*m->first));

		if (!more)
			return no(m->why, "no memory");
		m->first = more;
		m->first_room = room;
	}
	f = &m->first[m->n_first];
	memset(f, 0, sizeof(*f));
	if (!(f->place = strdup(place)))
		return no(m->why, "no memory");
	m->n_first++;
	f->size = (uint64_t)st->st_size;
	f->ino = (uint64_t)st->st_ino;
	f->changed_s = (int64_t)st->st_ctim.tv_sec;
	f->changed_ns = (int64_t)st->st_ctim.tv_nsec;
	f->apart = (uint8_t)apart;
	f->directory = S_ISDIR(st->st_mode) ? 1u : 0u;
	f->again = !f->directory && time(NULL) - st->st_ctim.tv_sec <= SETTLED_S;
	return 1;
}

/* THE HOST STANDING STILL: what is not as it was sealed is named, for whoever unpacks it to
 * take away, a directory after what is in it. The next walk seals again what is there. */
static int put_went(struct making *m, int apart)
{
	const char *const top = apart ? m->b->apart : m->b->core;
	char path[PATH_ROOM], *names = NULL;
	struct stat st;
	size_t i, at = 0, room = 0;
	int ok = 1;

	for (i = m->n_first; ok && i--;) {
		struct sealed_first *f = &m->first[i];
		const size_t n = strlen(f->place) + 1u;

		if (f->apart != apart)
			continue;
		if ((size_t)snprintf(path, sizeof(path), "%s/%s", top, f->place) >= sizeof(path) || lstat(path, &st) != 0)
			f->again = 1;
		else if (f->directory)
			f->again = !S_ISDIR(st.st_mode);
		else if (!S_ISREG(st.st_mode) || (uint64_t)st.st_size != f->size || (uint64_t)st.st_ino != f->ino
		         || (int64_t)st.st_ctim.tv_sec != f->changed_s || (int64_t)st.st_ctim.tv_nsec != f->changed_ns)
			f->again = 1;
		if (!f->again)
			continue;
		if (at + n > room) {
			char *more = realloc(names, room = 2u * room + n);

			if (!more) {
				ok = no(m->why, "no memory");
				break;
			}
			names = more;
		}
		memcpy(names + at, f->place, n);
		at += n;
		if (!f->directory) {
			m->files--;
			m->bytes -= f->size;
		}
	}
	/* COUNTED DOWN, and never up to where it was last said. */
	m->told = m->bytes;
	m->told_files = m->files;
	if (ok && at)
		ok = put_entry(m, FZN_BACKUP_FILE_KIND_FILE, apart, at, WENT) && put(m, (const uint8_t *)names, at);
	free(names);
	return ok;
}

static int put_of(struct making *m)
{
	char text[200];
	const int n = snprintf(text, sizeof(text), "version %.32s\nmade %llu\nroom %llu %llu\n",
	                       m->b->version ? m->b->version : "-", (unsigned long long)m->b->now,
	                       (unsigned long long)m->room[0], (unsigned long long)m->room[1]);

	return put_entry(m, FZN_BACKUP_FILE_KIND_FILE, 0, (uint64_t)n, OF) && put(m, (const uint8_t *)text, (size_t)n);
}

static int put_tree(struct making *m, const char *dir, int apart, const char *place, unsigned depth)
{
	char path[PATH_ROOM], under[PLACE_MAX + 1u];
	const struct sealed_first *f;
	struct dirent *e;
	struct stat st;
	DIR *d;
	int ok = 1;

	if (depth > DEPTH_MAX)
		return no(m->why, "the state directory is deeper than any store makes");
	if (!(d = opendir(dir)))
		return m->early && errno == ENOENT && depth ? 1 : no(m->why, "a directory would not open");
	while (ok && (e = readdir(d)) != NULL) {
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..") || (!depth && not_ours(e->d_name)))
			continue;
		if ((size_t)snprintf(path, sizeof(path), "%s/%s", dir, e->d_name) >= sizeof(path)
		    || (size_t)snprintf(under, sizeof(under), "%s%s%s", place, *place ? "/" : "", e->d_name)
		               >= sizeof(under)) {
			ok = no(m->why, "a path is too long");
			continue;
		}
		f = first_of(m, apart, under);
		if (f && !f->again) {
			ok = !f->directory || put_tree(m, path, apart, under, depth + 1u);
			continue;
		}
		if (lstat(path, &st) != 0) {
			if (!m->early || errno != ENOENT)
				ok = no(m->why, "a file vanished while it was copied");
		} else if (S_ISREG(st.st_mode)) {
			const int fd = open(path, O_RDONLY | O_NOFOLLOW);

			if (fd < 0 && m->early && errno == ENOENT)
				continue;
			if (fd < 0 || fstat(fd, &st) != 0)
				ok = no(m->why, "a file would not open");
			else
				ok = first_kept(m, &st, apart, under) && put_file(m, fd, &st, apart, under);
			if (fd >= 0)
				(void)close(fd);
		} else if (S_ISDIR(st.st_mode)) {
			ok = first_kept(m, &st, apart, under) && put_entry(m, FZN_BACKUP_FILE_KIND_DIRECTORY, apart, 0u, under)
			     && put_tree(m, path, apart, under, depth + 1u);
		} else {
			ok = no(m->why, "the state directory holds a link or a special file");
		}
	}
	closedir(d);
	return ok;
}

static int put_both(struct making *m)
{
	return put_tree(m, m->b->core, 0, "", 0u) && (!m->b->apart || put_tree(m, m->b->apart, 1, "", 0u));
}

/* Whether `path` is in `dir`: a backup of itself would never end. */
static int inside(const char *path, const char *dir)
{
	const size_t n = dir ? strlen(dir) : 0u;

	return n && !strncmp(path, dir, n) && path[n] == '/';
}

/* THE DIRECTORY HOLDING `path` to the disk, so the name it was just given
 * stays: as far as it can, as some filesystems take no fsync of one. */
static void dir_synced(const char *path)
{
	char dir[PATH_ROOM];
	const char *slash = strrchr(path, '/');
	size_t n = slash ? (size_t)(slash - path) : 0u;
	int fd;

	if (!n)
		n = 1u;
	if (n >= sizeof(dir))
		return;
	memcpy(dir, path, n);
	dir[n] = '\0';
	fd = open(dir, O_RDONLY | O_DIRECTORY);
	if (fd < 0)
		return;
	(void)fsync(fd);
	(void)close(fd);
}

int fzn_backup_file_make(const fzn_backup_t *b, const char *path, const uint8_t *password, size_t len,
                         size_t *files, uint64_t *bytes, const char **why)
{
	struct making *m;
	uint8_t head[HEAD_LEN], salt[FZN_BACKUP_SALT_LEN];
	uint32_t wrote = 0, kib, passes;
	char part[PATH_ROOM];
	struct stat st;
	int ok;

	if (!b || !b->core || !b->stretch || !b->aead || !b->rng || !path || !password || !files || !bytes)
		return no(why, "this node makes no backups");
	if (path[0] != '/')
		return no(why, "the path is not absolute");
	if (!len)
		return no(why, "no passphrase: the file holds this device's keys");
	if (inside(path, b->core) || inside(path, b->apart))
		return no(why, "that is inside what is backed up");
	/* WRITTEN BESIDE IT AND PUT IN PLACE ONLY WHOLE: a file at `path` is a
	 * whole backup, and one cut short -- a full disk, a killed node --
	 * leaves nothing there that reads as one (fuzzypickles' T2027Z). */
	if ((size_t)snprintf(part, sizeof(part), "%s" PART, path) >= sizeof(part))
		return no(why, "the path is too long");
	if (!(m = calloc(1, sizeof(*m))))
		return no(why, "no memory");
	kib = b->kib ? b->kib : FZN_BACKUP_KIB;
	passes = b->passes ? b->passes : FZN_BACKUP_PASSES;
	m->b = b;
	m->why = why;
	m->fd = -1;
	/* A NAME TAKEN IS REFUSED AT ONCE, not when the whole file is written: for a large store
	 * that was minutes in which the node answered nobody (fuzzypickles, 2026-12-24). Nor is a
	 * passphrase stretched, seconds on a busy machine, for a place no file can be made in. */
	if (lstat(path, &st) == 0)
		ok = no(why, "a file of that name is there already");
	else if ((m->fd = open(part, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600)) < 0)
		ok = no(why, errno == EEXIST ? "a backup cut short is there by that name and " PART ": remove it first"
		                             : "the file would not be made");
	else if (!b->rng->fill(b->rng->ctx, salt, sizeof(salt)))
		ok = no(why, "no randomness");
	else if (!b->stretch(password, len, salt, kib, passes, m->key)
	         || fzn_backup_file_head_build(head, sizeof(head), MAGIC, FORM, kib, passes, salt, &wrote) != SITU_OK)
		ok = no(why, "the passphrase would not be stretched: no memory?");
	else
		ok = 1;
	if (ok) {
		memcpy(m->aad, head, sizeof(head));
		ok = write_all(m->fd, head, sizeof(head)) ? 1 : no(why, "the file would not be written: is there room?");
		measured(m, b->core, 0, 0u);
		if (b->apart)
			measured(m, b->apart, 1, 0u);
		ok = ok && put_of(m);
		/* ALL OF IT ONCE WHILE THE HOST GOES ON, then, as it stands still, only what is not as it
		 * was: a look at each file, and no reading of them. */
		if (ok && b->step) {
			m->early = 1;
			ok = put_both(m);
			m->early = 0;
			if (ok && m->n_first)
				qsort(m->first, m->n_first, sizeof(*m->first), by_place);
			/* WHAT IS WRITTEN SO FAR to the disk first, so that the rest does not wait for it. */
			if (ok && (fsync(m->fd) != 0 || !b->step(b->step_ctx, m->bytes, m->total, FZN_BACKUP_STAND)))
				ok = no(why, "it was stopped");
			ok = ok && put_went(m, 0) && (!b->apart || put_went(m, 1));
		}
		ok = ok && put_both(m) && put_entry(m, FZN_BACKUP_FILE_KIND_END, b->apart ? 1 : 0, 0u, "") && piece_out(m, 1);
		if (ok && b->step && !b->step(b->step_ctx, m->bytes, m->total, FZN_BACKUP_GO_ON))
			ok = no(why, "it was stopped");
		if (ok && fsync(m->fd) != 0)
			ok = no(why, "the file would not reach the disk");
		if (ok && b->step && !b->step(b->step_ctx, m->bytes, m->total, 0))
			ok = no(why, "it was stopped");
	}
	if (m->fd >= 0) {
		if (close(m->fd) != 0 && ok)
			ok = no(why, "the file would not reach the disk");
		/* NOTHING OF THAT NAME is gone over: the last good backup, or
		 * anything else put there -- also what comes to it at the last moment,
		 * which a look before a rename does not see: a link refuses a name that
		 * is there (fuzzypickles, 2026-12-24). A file system with no links (vfat)
		 * is put in place by the look and the rename, as before. */
		if (ok && link(part, path) == 0)
			(void)unlink(part);
		else if (ok && errno == EEXIST)
			ok = no(why, "a file of that name is there already");
		else if (ok && lstat(path, &st) == 0)
			ok = no(why, "a file of that name is there already");
		else if (ok && rename(part, path) != 0)
			ok = no(why, "the file would not be put in place");
		if (ok)
			dir_synced(path);
		if (!ok)
			(void)unlink(part);
	}
	*files = m->files;
	*bytes = m->bytes;
	while (m->n_first)
		free(m->first[--m->n_first].place);
	free(m->first);
	fzn_wipe(m, sizeof(*m));
	free(m);
	return ok;
}

/* ---- unpacked ----------------------------------------------------------- */

struct reading {
	const fzn_backup_t *b;
	int fd, last;
	uint8_t key[FZN_AEAD_KEY_LEN], aad[AAD_LEN];
	uint64_t piece;
	size_t at, have;
	const char **why;
	int part; /* a file named as one being made */
	uint64_t made, done, total, told;
	size_t told_files;
	uint8_t sealed[PIECE_HEAD + TEXT_MAX];
	uint8_t text[TEXT_MAX];
};

/* CUT SHORT, said as what it most likely is. */
static int cut_short(struct reading *r)
{
	return no(r->why, r->part ? "the file is cut short: it is a backup that was stopped while it was made"
	                          : "the file is cut short");
}

static int piece_in(struct reading *r)
{
	uint8_t nonce[FZN_AEAD_NONCE_LEN];
	uint32_t n;
	situ_msg_t msg;
	situ_view_t v;

	if (r->last)
		return no(r->why, "the file ends before what it holds does");
	if (read_up_to(r->fd, r->sealed, PIECE_HEAD) != (ssize_t)PIECE_HEAD)
		return cut_short(r);
	situ_msg_init(&msg, r->sealed, PIECE_HEAD);
	n = ((uint32_t)r->sealed[1] << 24) | ((uint32_t)r->sealed[2] << 16) | ((uint32_t)r->sealed[3] << 8)
	    | r->sealed[4];
	if (n > TEXT_MAX || read_up_to(r->fd, r->sealed + PIECE_HEAD, n) != (ssize_t)n)
		return cut_short(r);
	situ_msg_init(&msg, r->sealed, PIECE_HEAD + n);
	if (fzn_backup_file_piece_view(&msg, 0u, PIECE_HEAD + n, &v) != SITU_OK
	    || fzn_backup_file_piece_validate(v) != SITU_OK)
		return no(r->why, "the file is damaged");
	memcpy(r->text, fzn_backup_file_piece_text_ptr(v), n);
	r->aad[HEAD_LEN] = fzn_backup_file_piece_last_get(v);
	nonce_of(r->piece, nonce);
	if (!r->b->aead->open(r->b->aead->ctx, r->key, nonce, r->aad, AAD_LEN, r->text, n,
	                      fzn_backup_file_piece_tag_ptr(v)))
		return no(r->why, r->piece ? "the file is damaged" : "wrong passphrase, or the file is damaged");
	r->piece++;
	r->last = r->aad[HEAD_LEN];
	r->at = 0;
	r->have = n;
	r->done += PIECE_HEAD + n;
	return stepped(r->b, r->done, r->total, &r->told, 0u, &r->told_files, r->why);
}

static int take(struct reading *r, uint8_t *out, size_t n)
{
	while (n) {
		size_t some;

		while (r->at == r->have)
			if (!piece_in(r))
				return 0;
		some = r->have - r->at < n ? r->have - r->at : n;
		memcpy(out, r->text + r->at, some);
		r->at += some;
		out += some;
		n -= some;
	}
	return 1;
}

/* A PLACE THAT STAYS UNDER ITS DIRECTORY, though the file is sealed: whoever
 * made it knew the passphrase and may not be who restores it. */
static int place_ok(const char *place, size_t n)
{
	size_t i, start = 0;

	if (!n || memchr(place, '\0', n))
		return 0;
	for (i = 0; i <= n; i++)
		if (i == n || place[i] == '/') {
			const size_t part = i - start;

			if (!part || (part == 1u && place[start] == '.')
			    || (part == 2u && place[start] == '.' && place[start + 1u] == '.'))
				return 0;
			start = i + 1u;
		}
	return 1;
}

static int take_file(struct reading *r, const char *path, uint64_t size)
{
	uint8_t buf[16384];
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600), ok = 1;

	if (fd < 0)
		return no(r->why, "a file would not be made");
	while (ok && size) {
		const size_t n = size < sizeof(buf) ? (size_t)size : sizeof(buf);

		ok = take(r, buf, n);
		if (ok && !write_all(fd, buf, n))
			ok = no(r->why, "a file would not be written: is there room?");
		size -= n;
	}
	fzn_wipe(buf, sizeof(buf));
	if (close(fd) != 0 && ok)
		ok = no(r->why, "a file would not reach the disk");
	return ok;
}

/* TWO VERSIONS, `1.02` and what follows a build's dash left out: whether `a` is the later. */
static int later(const char *a, const char *b)
{
	unsigned a1, a2, b1, b2;

	return sscanf(a, "%u.%u", &a1, &a2) == 2 && sscanf(b, "%u.%u", &b1, &b2) == 2 && (a1 > b1 || (a1 == b1 && a2 > b2));
}

/* WHETHER THERE IS THE ROOM IT TAKES, said with both numbers where there is not: each directory
 * on its own disk, or both on one. */
static int has_room(struct reading *r, const char *core, const char *apart, uint64_t core_room, uint64_t apart_room)
{
	static char words[160];
	const char *const dirs[2] = { core, apart };
	uint64_t need[2] = { core_room, apart_room };
	struct stat a, b;
	struct statvfs fs;
	size_t i;

	if (apart && stat(core, &a) == 0 && stat(apart, &b) == 0 && a.st_dev == b.st_dev) {
		need[0] += need[1];
		need[1] = 0;
	}
	for (i = 0; i < 2u; i++) {
		uint64_t is;

		if (!dirs[i] || !need[i] || statvfs(dirs[i], &fs) != 0)
			continue;
		is = (uint64_t)fs.f_bavail * fs.f_frsize;
		if (is >= need[i])
			continue;
		(void)snprintf(words, sizeof(words), "there is no room: it takes %llu MB, and the disk has %llu MB free",
		               (unsigned long long)((need[i] + 999999u) / 1000000u), (unsigned long long)(is / 1000000u));
		return no(r->why, words);
	}
	return 1;
}

/* WHAT THE FILE SAYS IT IS: refused here where this host is not for it. */
static int take_of(struct reading *r, const char *core, const char *apart, uint64_t size)
{
	static char words[200];
	char text[256], version[33] = "-";
	unsigned long long made = 0, room = 0, room_apart = 0;

	if (size >= sizeof(text) || !take(r, (uint8_t *)text, (size_t)size))
		return size >= sizeof(text) ? no(r->why, "the file is damaged") : 0;
	text[size] = '\0';
	if (sscanf(text, "version %32s\nmade %llu\nroom %llu %llu\n", version, &made, &room, &room_apart) != 4)
		return no(r->why, "the file is damaged");
	if (r->b->version && later(version, r->b->version)) {
		(void)snprintf(words, sizeof(words),
		               "the backup was made by fuzznet %s, and this is %s, which may not read all of it: update this "
		               "device first",
		               version, r->b->version);
		return no(r->why, words);
	}
	r->made = made;
	return has_room(r, core, apart, room, room_apart);
}

/* WHAT WAS UNPACKED AND WAS NOT TO STAY: gone, or in the file again after this. */
static int take_went(struct reading *r, const char *dir, uint64_t size, size_t *files)
{
	char place[PLACE_MAX + 1u], path[PATH_ROOM];
	size_t n = 0;

	for (; size; size--) {
		struct stat st;

		if (n == sizeof(place))
			return no(r->why, "the file is damaged");
		if (!take(r, (uint8_t *)place + n, 1u))
			return 0;
		if (place[n++])
			continue;
		if (!place_ok(place, n - 1u) || (size_t)snprintf(path, sizeof(path), "%s/%s", dir, place) >= sizeof(path)
		    || lstat(path, &st) != 0 || (S_ISDIR(st.st_mode) ? rmdir(path) : unlink(path)) != 0)
			return no(r->why, "the file is damaged");
		if (!S_ISDIR(st.st_mode) && *files)
			(*files)--;
		n = 0;
	}
	return n ? no(r->why, "the file is damaged") : 1;
}

/* `dir` AND ALL UNDER IT gone, or where `keep` is set all but `keep` in it and
 * `dir` itself. No link is followed. */
static int cleared(const char *dir, const char *keep, unsigned depth)
{
	char path[PATH_ROOM];
	struct dirent *e;
	struct stat st;
	DIR *d;
	int ok = 1;

	if (depth > DEPTH_MAX + 1u)
		return 0;
	if (!(d = opendir(dir)))
		return errno == ENOENT;
	while ((e = readdir(d)) != NULL) {
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")
		    || (keep && (!strcmp(e->d_name, keep) || !strcmp(e->d_name, CLAIM))))
			continue;
		if ((size_t)snprintf(path, sizeof(path), "%s/%s", dir, e->d_name) >= sizeof(path)
		    || lstat(path, &st) != 0)
			ok = 0;
		else if (S_ISDIR(st.st_mode))
			ok = cleared(path, NULL, depth + 1u) && ok;
		else
			ok = unlink(path) == 0 && ok;
	}
	closedir(d);
	return ok && (keep || rmdir(dir) == 0);
}

static int named(char *out, size_t cap, const char *dir, const char *name)
{
	return (size_t)snprintf(out, cap, "%s/%s", dir, name) < cap;
}

/* THE ONE WAITING IN `dir`, IF ANY, NO LONGER WHOLE: its name goes first and that is on the disk
 * before a file of it is deleted. Deleted under its name, what was left when a host was killed
 * there was put in place at its next start as the whole of a backup, over all the host had
 * (sec 2222). 1, also for none; 0 where the name would not go, and it waits as before. */
static int let_go(const char *dir)
{
	char whole[PATH_ROOM], out[PATH_ROOM];
	struct stat st;

	if (!named(whole, sizeof(whole), dir, UNPACKED) || !named(out, sizeof(out), dir, DROPPED))
		return 0;
	if (lstat(whole, &st) != 0)
		return errno == ENOENT;
	if (!cleared(out, NULL, 0u) || rename(whole, out) != 0)
		return 0;
	dir_synced(out);
	return 1;
}

/* WHAT IS LEFT OF THOSE LET GO: what will not go now goes at a start. */
static void let_go_cleared(const char *core, const char *apart)
{
	char out[PATH_ROOM];

	if (core && named(out, sizeof(out), core, DROPPED))
		(void)cleared(out, NULL, 0u);
	if (apart && named(out, sizeof(out), apart, DROPPED))
		(void)cleared(out, NULL, 0u);
}

static int unpack_all(struct reading *r, const char *core, const char *apart, size_t *files)
{
	char path[PATH_ROOM], place[PLACE_MAX + 1u];
	uint8_t row[ENTRY_HEAD + PLACE_MAX];
	situ_msg_t msg;
	situ_view_t v;

	for (;;) {
		size_t n;
		const char *under;

		if (!take(r, row, ENTRY_HEAD))
			return 0;
		n = ((size_t)row[10] << 8) | row[11];
		if (n > PLACE_MAX || !take(r, row + ENTRY_HEAD, n))
			return n > PLACE_MAX ? no(r->why, "the file is damaged") : 0;
		situ_msg_init(&msg, row, (uint32_t)(ENTRY_HEAD + n));
		if (fzn_backup_file_entry_view(&msg, 0u, (uint32_t)(ENTRY_HEAD + n), &v) != SITU_OK
		    || fzn_backup_file_entry_validate(v) != SITU_OK)
			return no(r->why, "the file is damaged");
		if (fzn_backup_file_entry_kind_get(v) == FZN_BACKUP_FILE_KIND_END) {
			/* TWO DIRECTORIES OR ONE, as it was made: a host that looks for
			 * half its state elsewhere would find it gone. */
			if (fzn_backup_file_entry_apart_get(v) != (apart ? 1u : 0u))
				return no(r->why, apart ? "the backup is of a host with no --fuzznet-store"
				                        : "the backup is of a host with a --fuzznet-store");
			/* ENDING WHERE A PIECE DOES, the last is an empty one. */
			if (!r->last && r->at == r->have && !piece_in(r))
				return 0;
			return r->last && r->at == r->have ? 1 : no(r->why, "the file is damaged");
		}
		under = fzn_backup_file_entry_apart_get(v) ? apart : core;
		memcpy(place, fzn_backup_file_entry_place_ptr(v), n);
		place[n] = '\0';
		if (!under || !place_ok(place, n) || !named(path, sizeof(path), under, place))
			return no(r->why, under ? "the file is damaged" : "the backup is of a host with a --fuzznet-store");
		if (fzn_backup_file_entry_kind_get(v) == FZN_BACKUP_FILE_KIND_DIRECTORY) {
			if (mkdir(path, 0700) != 0)
				return no(r->why, "a directory would not be made");
		} else if (!strcmp(place, OF)) {
			if (!take_of(r, core, apart, fzn_backup_file_entry_size_get(v)))
				return 0;
		} else if (!strcmp(place, WENT)) {
			if (!take_went(r, under, fzn_backup_file_entry_size_get(v), files))
				return 0;
		} else if (!take_file(r, path, fzn_backup_file_entry_size_get(v))) {
			return 0;
		} else {
			(*files)++;
		}
	}
}

/* AS THE FILE SAYS, or one from before by its own time. */
static int made_marked(const struct reading *r, const char *core)
{
	char mark[PATH_ROOM], text[24];
	struct stat st;
	int out, n, ok;

	if (fstat(r->fd, &st) != 0 || !named(mark, sizeof(mark), core, MADE))
		return 0;
	n = snprintf(text, sizeof(text), "%llu", r->made ? (unsigned long long)r->made : (unsigned long long)st.st_mtime);
	out = open(mark, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
	if (out < 0)
		return 0;
	ok = n > 0 && write_all(out, (const uint8_t *)text, (size_t)n);
	return close(out) == 0 && ok;
}

uint64_t fzn_backup_file_waiting(const char *core)
{
	char dir[PATH_ROOM];

	return core && named(dir, sizeof(dir), core, UNPACKED) ? fzn_backup_file_made(dir) : 0u;
}

uint64_t fzn_backup_file_made(const char *core)
{
	char mark[PATH_ROOM], text[24];
	ssize_t n;
	int fd;

	if (!core || !named(mark, sizeof(mark), core, MADE) || (fd = open(mark, O_RDONLY | O_NOFOLLOW)) < 0)
		return 0;
	n = read_up_to(fd, (uint8_t *)text, sizeof(text) - 1u);
	(void)close(fd);
	if (n <= 0)
		return 0;
	text[n] = '\0';
	return strtoull(text, NULL, 10);
}

void fzn_backup_file_made_said(const char *core)
{
	char mark[PATH_ROOM];

	if (core && named(mark, sizeof(mark), core, MADE))
		(void)unlink(mark);
}

int fzn_backup_file_unpack(const fzn_backup_t *b, const char *path, const uint8_t *password, size_t len,
                           size_t *files, const char **why)
{
	char core[PATH_ROOM], apart[PATH_ROOM], to[PATH_ROOM];
	uint8_t head[HEAD_LEN];
	struct reading *r;
	situ_msg_t msg;
	situ_view_t v;
	int ok = 1;

	if (!b || !b->core || !b->stretch || !b->aead || !path || !password || !files)
		return no(why, "this node restores no backups");
	if (path[0] != '/')
		return no(why, "the path is not absolute");
	if (!named(core, sizeof(core), b->core, UNPACKING)
	    || (b->apart && !named(apart, sizeof(apart), b->apart, UNPACKING)))
		return no(why, "a path is too long");
	if (!(r = calloc(1, sizeof(*r))))
		return no(why, "no memory");
	*files = 0;
	r->b = b;
	r->why = why;
	r->fd = open(path, O_RDONLY);
	{
		const size_t n = strlen(path), k = sizeof(PART) - 1u;

		r->part = n > k && !strcmp(path + n - k, PART);
	}
	if (r->fd < 0)
		ok = no(why, "the file would not open");
	else if (read_up_to(r->fd, head, sizeof(head)) != (ssize_t)sizeof(head) || memcmp(head, MAGIC, sizeof(MAGIC)))
		ok = no(why, "that is not a backup");
	if (ok) {
		situ_msg_init(&msg, head, sizeof(head));
		if (fzn_backup_file_head_view(&msg, 0u, &v) != SITU_OK || fzn_backup_file_head_validate(v) != SITU_OK)
			ok = no(why, "the backup is of a form this version does not know: update this device first");
		else if (!b->stretch(password, len, fzn_backup_file_head_salt_ptr(v), fzn_backup_file_head_kib_get(v),
		                     fzn_backup_file_head_passes_get(v), r->key))
			ok = no(why, "the passphrase would not be stretched: no memory?");
		memcpy(r->aad, head, sizeof(head));
	}
	if (ok) {
		struct stat st;

		r->total = fstat(r->fd, &st) == 0 ? (uint64_t)st.st_size : 0u;
	}
	/* ONE CUT SHORT BEFORE IS CLEARED FIRST. */
	if (ok
	    && (!cleared(core, NULL, 0u) || mkdir(core, 0700) != 0
	        || (b->apart && (!cleared(apart, NULL, 0u) || mkdir(apart, 0700) != 0))))
		ok = no(why, "a directory would not be made");
	if (ok) {
		uint8_t over;

		ok = unpack_all(r, core, b->apart ? apart : NULL, files);
		if (ok && read_up_to(r->fd, &over, 1u) != 0)
			ok = no(why, "the file is damaged");
		if (ok && !made_marked(r, core))
			ok = no(why, "what was unpacked would not be marked");
		/* ALL OF IT ON THE DISK before the name that says it is whole. */
		if (ok && (!all_synced(core) || (b->apart && !all_synced(apart))))
			ok = no(why, "what was unpacked would not reach the disk");
		/* NOBODY WAITING FOR IT ANY MORE: a host that has gone on is not to find one put aside
		 * for its next start. */
		if (ok && b->step && !b->step(b->step_ctx, r->total, r->total, 0))
			ok = no(why, "it was stopped");
		/* ONE THAT WAITED BEFORE goes first, the state directory's before the other's: this
		 * one's store under that one's state would be put in place as whole. */
		if (ok && (!let_go(b->core) || (b->apart && !let_go(b->apart))))
			ok = no(why, "one restored before would not make way for it");
		/* THE STATE DIRECTORY'S LAST, since its name is what says it is whole, and once the
		 * other's is on the disk. */
		if (ok && b->apart) {
			if (!named(to, sizeof(to), b->apart, UNPACKED) || rename(apart, to) != 0)
				ok = no(why, "what was unpacked would not be put aside");
			else
				dir_synced(to);
		}
		if (ok) {
			if (!named(to, sizeof(to), b->core, UNPACKED) || rename(core, to) != 0)
				ok = no(why, "what was unpacked would not be put aside");
			else
				dir_synced(to);
		}
		let_go_cleared(b->core, b->apart);
		if (!ok) {
			(void)cleared(core, NULL, 0u);
			if (b->apart)
				(void)cleared(apart, NULL, 0u);
		}
	}
	if (r->fd >= 0)
		close(r->fd);
	fzn_wipe(r, sizeof(*r));
	free(r);
	return ok;
}

int fzn_backup_file_drop(const char *core, const char *apart)
{
	/* THE STATE DIRECTORY'S FIRST: without it there is none, and what a start finds of the
	 * other's goes there. */
	if (core && !let_go(core))
		return 0;
	if (apart)
		(void)let_go(apart);
	let_go_cleared(core, apart);
	return 1;
}

/* ---- put in place ------------------------------------------------------- */

static int fresh_marked(const char *moving)
{
	char mark[PATH_ROOM];
	int fd;

	if (!named(mark, sizeof(mark), moving, FRESH))
		return 0;
	fd = open(mark, O_WRONLY | O_CREAT | O_NOFOLLOW, 0600);
	return fd >= 0 && close(fd) == 0;
}

int fzn_backup_file_fresh(const char *core)
{
	char mark[PATH_ROOM];
	struct stat st;

	return core && named(mark, sizeof(mark), core, FRESH) && lstat(mark, &st) == 0;
}

void fzn_backup_file_caught_up(const char *core)
{
	char mark[PATH_ROOM];

	if (core && named(mark, sizeof(mark), core, FRESH))
		(void)unlink(mark);
}

static int moved_in(const char *dir)
{
	char from[PATH_ROOM], moving[PATH_ROOM], a[PATH_ROOM], b[PATH_ROOM];
	struct dirent *e;
	struct stat st;
	DIR *d;
	int ok = 1;

	if (!named(from, sizeof(from), dir, UNPACKED) || !named(moving, sizeof(moving), dir, MOVING))
		return 0;
	if (lstat(moving, &st) != 0) {
		if (lstat(from, &st) != 0)
			return 1;
		if (!cleared(dir, UNPACKED, 0u))
			return 0;
		/* EACH STEP ON THE DISK BEFORE THE NEXT, sec 2222: what was here gone before the name
		 * that says so, and that before what moves in by it. */
		dir_synced(from);
		if (rename(from, moving) != 0)
			return 0;
		dir_synced(moving);
	}
	if (!(d = opendir(moving)))
		return 0;
	while ((e = readdir(d)) != NULL) {
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		if (!named(a, sizeof(a), moving, e->d_name) || !named(b, sizeof(b), dir, e->d_name))
			ok = 0;
		/* THE CLAIM OF THE HOST BACKED UP, in a backup of before sec 2219: over the one that
		 * is locked, it would have the next process lock another file. */
		else if (!strcmp(e->d_name, CLAIM))
			ok = unlink(a) == 0 && ok;
		else if (rename(a, b) != 0)
			ok = 0;
	}
	closedir(d);
	/* ALL OF IT IN PLACE, AND THAT ON THE DISK, before the directory that says it is not yet. */
	dir_synced(moving);
	if (!ok || rmdir(moving) != 0)
		return 0;
	dir_synced(moving);
	return 1;
}

int fzn_backup_file_pending(const char *core)
{
	char path[PATH_ROOM];
	struct stat st;

	return core
	       && ((named(path, sizeof(path), core, UNPACKED) && lstat(path, &st) == 0)
	           || (named(path, sizeof(path), core, MOVING) && lstat(path, &st) == 0));
}

int fzn_backup_file_settle(const char *core, const char *apart, const char **why)
{
	char whole[PATH_ROOM], moving[PATH_ROOM], left[PATH_ROOM];
	struct stat st;

	if (!core || !named(whole, sizeof(whole), core, UNPACKED) || !named(moving, sizeof(moving), core, MOVING))
		return 0;
	if (lstat(whole, &st) != 0 && lstat(moving, &st) != 0) {
		/* NONE, or one that never was whole, whose half goes. */
		if (named(left, sizeof(left), core, UNPACKING))
			(void)cleared(left, NULL, 0u);
		if (apart && named(left, sizeof(left), apart, UNPACKING))
			(void)cleared(left, NULL, 0u);
		if (apart && named(left, sizeof(left), apart, UNPACKED))
			(void)cleared(left, NULL, 0u);
		let_go_cleared(core, apart);
		return 0;
	}
	/* MARKED WHERE IT IS MOVED FROM, so the mark comes with the rest. */
	if ((apart && !moved_in(apart)) || !fresh_marked(lstat(moving, &st) == 0 ? moving : whole)
	    || !moved_in(core)) {
		(void)no(why, "what was restored would not be put in place");
		return -1;
	}
	return 1;
}
