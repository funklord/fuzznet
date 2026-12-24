/* A host's whole state in one sealed file: node/backup_file.h, sec 1761. */
#define _POSIX_C_SOURCE 200809L

#include "backup_file.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../constant_time/constant_time.h"
#include "mend.h"
#include "../wire/generated/backup_file.h"
#include "../wire/generated/backup_file_build.h"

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
#define MOVING ".restoring"
#define FRESH ".restored-fresh"
/* A FILE BEING MADE, beside where it goes. */
#define PART ".part"
/* WHEN THE BACKUP RESTORED WAS MADE, in the state it was restored into until
 * the node has said so. */
#define MADE ".backup-made"

static const uint8_t MAGIC[8] = { 'F', 'Z', 'N', 'B', 'K', 'U', 'P', '\n' };

static int no(const char **why, const char *words)
{
	if (why)
		*why = words;
	return 0;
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

struct making {
	const fzn_backup_t *b;
	int fd;
	uint8_t key[FZN_AEAD_KEY_LEN], aad[AAD_LEN];
	uint64_t piece, bytes;
	size_t files, used;
	const char **why;
	uint8_t text[TEXT_MAX];
	uint8_t sealed[PIECE_HEAD + TEXT_MAX];
};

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

/* A FILE AS LONG AS IT WAS WHEN IT WAS OPENED: one written to meanwhile has
 * that much, which is what it was. */
static int put_file(struct making *m, const char *path, int apart, const char *place)
{
	uint8_t buf[16384];
	struct stat st;
	uint64_t left;
	int fd = open(path, O_RDONLY | O_NOFOLLOW), ok;

	if (fd < 0 || fstat(fd, &st) != 0) {
		if (fd >= 0)
			close(fd);
		return no(m->why, "a file would not open");
	}
	left = (uint64_t)st.st_size;
	ok = put_entry(m, FZN_BACKUP_FILE_KIND_FILE, apart, left, place);
	while (ok && left) {
		const size_t want = left < sizeof(buf) ? (size_t)left : sizeof(buf);

		if (read_up_to(fd, buf, want) != (ssize_t)want)
			ok = no(m->why, "a file would not read whole");
		else
			ok = put(m, buf, want);
		left -= want;
	}
	close(fd);
	fzn_wipe(buf, sizeof(buf));
	m->files++;
	m->bytes += (uint64_t)st.st_size;
	return ok;
}

static int put_tree(struct making *m, const char *dir, int apart, const char *place, unsigned depth)
{
	char path[PATH_ROOM], under[PLACE_MAX + 1u];
	struct dirent *e;
	struct stat st;
	DIR *d;
	int ok = 1;

	if (depth > DEPTH_MAX)
		return no(m->why, "the state directory is deeper than any store makes");
	if (!(d = opendir(dir)))
		return no(m->why, "a directory would not open");
	while (ok && (e = readdir(d)) != NULL) {
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")
		    || (!depth && (!strcmp(e->d_name, UNPACKING) || !strcmp(e->d_name, UNPACKED)
		                   || !strcmp(e->d_name, MOVING) || !strcmp(e->d_name, FRESH) || !strcmp(e->d_name, MADE)
		                   || !strncmp(e->d_name, FZN_MEND_NOTES, sizeof(FZN_MEND_NOTES) - 1u))))
			continue;
		if ((size_t)snprintf(path, sizeof(path), "%s/%s", dir, e->d_name) >= sizeof(path)
		    || (size_t)snprintf(under, sizeof(under), "%s%s%s", place, *place ? "/" : "", e->d_name)
		               >= sizeof(under))
			ok = no(m->why, "a path is too long");
		else if (lstat(path, &st) != 0)
			ok = no(m->why, "a file vanished while it was copied");
		else if (S_ISREG(st.st_mode))
			ok = put_file(m, path, apart, under);
		else if (S_ISDIR(st.st_mode))
			ok = put_entry(m, FZN_BACKUP_FILE_KIND_DIRECTORY, apart, 0u, under)
			     && put_tree(m, path, apart, under, depth + 1u);
		else
			ok = no(m->why, "the state directory holds a link or a special file");
	}
	closedir(d);
	return ok;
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
	 * that was minutes in which the node answered nobody (fuzzypickles, 2026-12-24). */
	if (lstat(path, &st) == 0)
		ok = no(why, "a file of that name is there already");
	else if (!b->rng->fill(b->rng->ctx, salt, sizeof(salt)))
		ok = no(why, "no randomness");
	else if (!b->stretch(password, len, salt, kib, passes, m->key)
	         || fzn_backup_file_head_build(head, sizeof(head), MAGIC, 1u, kib, passes, salt, &wrote) != SITU_OK)
		ok = no(why, "the passphrase would not be stretched: no memory?");
	else if ((m->fd = open(part, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600)) < 0)
		ok = no(why, errno == EEXIST ? "a backup cut short is there by that name and " PART ": remove it first"
		                             : "the file would not be made");
	else
		ok = 1;
	if (ok) {
		memcpy(m->aad, head, sizeof(head));
		ok = write_all(m->fd, head, sizeof(head)) ? 1 : no(why, "the file would not be written: is there room?");
		ok = ok && put_tree(m, b->core, 0, "", 0u) && (!b->apart || put_tree(m, b->apart, 1, "", 0u))
		     && put_entry(m, FZN_BACKUP_FILE_KIND_END, b->apart ? 1 : 0, 0u, "") && piece_out(m, 1);
		if (ok && fsync(m->fd) != 0)
			ok = no(why, "the file would not reach the disk");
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
	return 1;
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
	if (fsync(fd) != 0 && ok)
		ok = no(r->why, "a file would not reach the disk");
	if (close(fd) != 0 && ok)
		ok = no(r->why, "a file would not reach the disk");
	return ok;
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
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..") || (keep && !strcmp(e->d_name, keep)))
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
		} else if (!take_file(r, path, fzn_backup_file_entry_size_get(v))) {
			return 0;
		} else {
			(*files)++;
		}
	}
}

static int made_marked(int fd, const char *core)
{
	char mark[PATH_ROOM], text[24];
	struct stat st;
	int out, n, ok;


	if (fstat(fd, &st) != 0 || !named(mark, sizeof(mark), core, MADE))
		return 0;
	n = snprintf(text, sizeof(text), "%lld", (long long)st.st_mtime);
	out = open(mark, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
	if (out < 0)
		return 0;
	ok = n > 0 && write_all(out, (const uint8_t *)text, (size_t)n);
	return close(out) == 0 && ok;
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
			ok = no(why, "the backup is of a form this version does not know");
		else if (!b->stretch(password, len, fzn_backup_file_head_salt_ptr(v), fzn_backup_file_head_kib_get(v),
		                     fzn_backup_file_head_passes_get(v), r->key))
			ok = no(why, "the passphrase would not be stretched: no memory?");
		memcpy(r->aad, head, sizeof(head));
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
		/* WHEN IT WAS MADE, its time put in place: the host restored says it
		 * was backed up then, which the file itself cannot hold. */
		if (ok && !made_marked(r->fd, core))
			ok = no(why, "what was unpacked would not be marked");
		/* THE STATE DIRECTORY'S LAST, since its name is what says it is whole. */
		if (ok && b->apart
		    && (!named(to, sizeof(to), b->apart, UNPACKED) || !cleared(to, NULL, 0u) || rename(apart, to) != 0))
			ok = no(why, "what was unpacked would not be put aside");
		if (ok && (!named(to, sizeof(to), b->core, UNPACKED) || !cleared(to, NULL, 0u) || rename(core, to) != 0))
			ok = no(why, "what was unpacked would not be put aside");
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
		if (!cleared(dir, UNPACKED, 0u) || rename(from, moving) != 0)
			return 0;
	}
	if (!(d = opendir(moving)))
		return 0;
	while ((e = readdir(d)) != NULL)
		if (strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0
		    && (!named(a, sizeof(a), moving, e->d_name) || !named(b, sizeof(b), dir, e->d_name)
		        || rename(a, b) != 0))
			ok = 0;
	closedir(d);
	return ok && rmdir(moving) == 0;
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
