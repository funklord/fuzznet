#define _POSIX_C_SOURCE 200809L
/* A POSIX file-backed store. See persist_file.h for the seam it fills.
 *
 * WHY THIS SHIPS RATHER THAN BEING LEFT TO CONSUMERS. Three consumers each
 * writing "open a file, read it, write it atomically, mode 0600" is three
 * chances to get the atomic part wrong, and the thing being written is a
 * trust anchor and a prekey secret. The library that says what must be
 * persisted should carry one working way to persist it.
 *
 * WRITES ARE ATOMIC BY RENAME, and that is the whole reason this file is
 * longer than fopen and fwrite. A torn trust anchor is worse than an absent
 * one: absent is refused loudly by `fzn_persist_trust_open` and a host stops,
 * while half a key is bytes that parse. So a save writes a temporary in the
 * same directory, flushes it to disk, and renames over the target -- rename
 * within a directory being the one filesystem operation that is atomic for
 * a reader.
 *
 * MODE 0600 ON THE TEMPORARY, BEFORE ANY BYTES REACH IT. Creating
 * world-readable and chmod'ing afterwards leaves a window in which a prekey
 * secret is readable, and the window is exactly as long as the write.
 *
 * NOTHING HERE ALLOCATES. Paths are built into a bounded buffer and a path
 * that will not fit is refused rather than truncated -- a truncated path
 * names a different file, which is the quiet way two slots become one.
 */

#include "persist_file.h"
#include "../fault/fault.h"
#include "../hex/hex.h"

/* Diagnostics through flog, vendored and possibly absent. sec 209. */
#ifdef FZN_FLOG_ON
#include "flog.h"
#define PERSIST_LOG(s, sub, sev, ...)                                                      \
	do {                                                                               \
		if ((s) && (s)->log)                                                       \
			flog_printf((s)->log, sub, sev, FLOG_MSG_NONE, __VA_ARGS__);        \
	} while (0)
#else
#define PERSIST_LOG(s, sub, sev, ...) ((void)0)
#endif

#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <dirent.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/*
 * WHY errno IS READ HERE AND NOWHERE ELSE IN THE LIBRARY. This translation
 * unit is the only POSIX-only one besides `session/random_linux.c`, which
 * reads errno for the same reason -- it is where the operating system says
 * what went wrong, and everything above this seam takes an `int`. flog's own
 * stdio backend spells it `strerror(errno)`, which is what this follows.
 *
 * CAPTURED BEFORE ANY OTHER CALL, always. `fclose` and `unlink` set errno
 * too, so reading it after the cleanup reports the cleanup's luck rather than
 * the failure's cause.
 */

/* Enough for a directory, a separator, a slot's two digits, 64 hex characters
 * and a suffix. A caller with a deeper directory is told, not truncated. */
#define PATH_MAX_LEN 512u
#define NAME_MAX_LEN 80u

static int name_for(char *out, size_t cap, fzn_persist_slot_t slot, const uint8_t *subject)
{
	size_t at = 0;
	unsigned i;

	if (cap < NAME_MAX_LEN)
		return 0;
	/* THE SLOT IN DECIMAL, AS MANY DIGITS AS IT TAKES, AND NO MORE THAN
	 * TWO. It was one digit, with slot 10 refused rather than folded --
	 * `% 10u` would give slot 10 the name slot 0 has and slot 11 the name
	 * FZN_PERSIST_TRUST has, two slots in one file and the anchor the one
	 * that loses. That record said widening would orphan every file
	 * already written, which is true of a FIXED width (`01-h`) and false of
	 * this: slots 0 to 9 keep the names they always had, byte for byte, so
	 * nothing on disk moves and there is no migration. `file_list` matches
	 * the whole `<slot>-` prefix, so slot 1's listing cannot pick up slot
	 * 10's files. Past 99 is still refused loudly. sec 382. */
	if ((unsigned)slot > FZN_PERSIST_FILE_SLOT_MAX)
		return 0;
	if ((unsigned)slot >= 10u)
		out[at++] = (char)('0' + ((unsigned)slot / 10u));
	out[at++] = (char)('0' + ((unsigned)slot % 10u));
	out[at++] = '-';
	if (subject) {
		/* THE WHOLE SUBJECT, not a prefix. Two peers sharing a prefix
		 * would share a file, which is the same class as a comparison
		 * that reads a prefix -- and this tree has already had one. */
		for (i = 0; i < 32u; i++) {
			fzn_hex_byte(subject[i], out + at);
			at += 2u;
		}
	} else {
		out[at++] = 'h';
	}
	out[at] = '\0';
	return 1;
}

static int path_for(char *out, size_t cap, const char *dir, fzn_persist_slot_t slot,
                    const uint8_t *subject, const char *suffix)
{
	char name[NAME_MAX_LEN];
	size_t dir_len, name_len, suffix_len;

	if (!dir || !name_for(name, sizeof(name), slot, subject))
		return 0;
	dir_len = strlen(dir);
	name_len = strlen(name);
	suffix_len = suffix ? strlen(suffix) : 0u;
	if (dir_len + 1u + name_len + suffix_len + 1u > cap)
		return 0;

	memcpy(out, dir, dir_len);
	out[dir_len] = '/';
	memcpy(out + dir_len + 1u, name, name_len);
	if (suffix_len)
		memcpy(out + dir_len + 1u + name_len, suffix, suffix_len);
	out[dir_len + 1u + name_len + suffix_len] = '\0';
	return 1;
}

/* The failure of a named step, with the reason the operating system gave.
 *
 * One helper rather than a line at each `return 0`, because what differs
 * between the eleven of them is a verb and everything else is the same
 * sentence -- and a caller reading `0` needs the verb most: a refused `open`
 * is a permission or a path problem, a refused `fwrite` is usually space, and
 * a refused `rename` means the temporary was written and the target still
 * holds the old bytes. */
static void say_failed(const fzn_persist_file_t *store, const char *what, const char *path,
                       int err)
{
	/* DISCARDED EXPLICITLY, because with flog absent PERSIST_LOG expands to
	 * nothing and all four of these become unused parameters -- which is a
	 * warning, and the arrangement without flog is one this library builds
	 * and ships. The other emit sites need no such line: they name struct
	 * fields the surrounding code uses anyway, and this is the first helper
	 * whose whole body is a log. */
	(void)store;
	(void)what;
	(void)path;
	(void)err;

	PERSIST_LOG(store, "persist/file", FLOG_ERR, "%s failed for %s: %s", what, path,
	            strerror(err));
}

/* ONE DESCRIPTOR KEPT BACK, for the process, sec 2263. With none to be had a row that is there
 * reads as none: whoever asked begins it anew, and a group's next line takes a number that is
 * taken. So /dev/null is held open, closed when there is no other to be had, and taken again
 * once the row is read or written. One store or ten, one descriptor. */
static atomic_int spare = -1;
static dev_t spare_is;

static void spare_take(void)
{
	struct stat st;
	int none = -1, fd;

	if (atomic_load(&spare) >= 0)
		return;
	fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return;
	if (fd > 2 && fstat(fd, &st) == 0 && S_ISCHR(st.st_mode)) {
		spare_is = st.st_rdev;
		if (atomic_compare_exchange_strong(&spare, &none, fd))
			return;
	}
	(void)close(fd);
}

/* After an open that failed: 1 where it is worth another try. Errno stands where it is not. */
static int spare_give(void)
{
	const int err = errno;
	struct stat st;
	int fd;

	if (err != EMFILE && err != ENFILE)
		return 0;
	fd = atomic_exchange(&spare, -1);
	/* STILL OURS: a program that closed every descriptor it had, going to the background, may
	 * have been given this number for something of its own. */
	if (fd < 0 || fstat(fd, &st) != 0 || !S_ISCHR(st.st_mode) || st.st_rdev != spare_is) {
		errno = err;
		return 0;
	}
	(void)close(fd);
	return 1;
}

static FILE *open_row(const char *path)
{
	FILE *f = fopen(path, "rb");

	return f || !spare_give() ? f : fopen(path, "rb");
}

static DIR *open_dir(const char *path)
{
	DIR *d = opendir(path);

	return d || !spare_give() ? d : opendir(path);
}

static int file_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                     size_t cap, size_t *len)
{
	fzn_persist_file_t *store = (fzn_persist_file_t *)ctx;
	char path[PATH_MAX_LEN];
	FILE *f;
	size_t got;
	int extra, failed;

	if (!store || !out || !len)
		return 0;
	if (!path_for(path, sizeof(path), store->dir, slot, subject, NULL)) {
		PERSIST_LOG(store, "persist/file", FLOG_ERR,
		            "a bounded path for slot %u will not fit in %u bytes under "
		            "this directory, so nothing was read",
		            (unsigned)slot, (unsigned)PATH_MAX_LEN);
		return 0;
	}

	f = open_row(path);
	if (!f) {
		int err = errno;

		/* ABSENT IS NOT A FAULT, and it is the case that shares its
		 * return value with every fault. A host's first run reads
		 * every slot and finds nothing; a host whose directory has
		 * become unreadable reads the same `0`. */
		if (err == ENOENT)
			PERSIST_LOG(store, "persist/file", FLOG_INFO,
			            "nothing stored for slot %u yet (%s)", (unsigned)slot,
			            path);
		else {
			say_failed(store, "open for reading", path, err);
			*len = FZN_PERSIST_LOAD_FAILED;
		}
		return 0;
	}
	store->rows_read++;
	got = fread(out, 1u, cap, f);
	/* A FILE LARGER THAN THE CALLER'S BUFFER IS A REFUSAL, not a
	 * truncation. `persist.c` checks an exact length, so a truncated read
	 * would be refused there anyway -- but refusing here says which layer
	 * found it, and a caller sizing at FZN_PERSIST_MAX should never see
	 * this unless the file is not ours. */
	extra = fgetc(f) != EOF;
	failed = ferror(f) ? errno : 0;
	fclose(f);
	spare_take();
	/* A READ THAT FAILED PART WAY is no shorter row, sec 2263. */
	if (failed) {
		say_failed(store, "read", path, failed);
		*len = FZN_PERSIST_LOAD_FAILED;
		return 0;
	}
	if (extra || got == 0u) {
		/* A FILE THIS LIBRARY DID NOT WRITE, in this store's directory
		 * and under this store's naming. The refusal above says a
		 * caller sizing at FZN_PERSIST_MAX should never see it
		 * otherwise, and an empty file is not what a crash leaves
		 * either -- the save below flushes and syncs before it
		 * renames, precisely so that it cannot. */
		PERSIST_LOG(store, "persist/file", FLOG_WARN,
		            "%s for slot %u, so it is not one this library wrote: %s",
		            extra ? "a file longer than the caller's buffer"
		                  : "an empty file",
		            (unsigned)slot, path);
		return 0;
	}

	*len = got;
	return 1;
}

/* THE LARGEST SAVE COMPARED WITH WHAT IS THERE before it is written. */
#define SAME_MAX 4096u

static void index_before(const fzn_persist_file_t *store);
static void index_wrote(const fzn_persist_file_t *store, fzn_persist_slot_t slot,
                        const uint8_t *subject, int kept);

/* SINCE THE MACHINE STARTED, in microseconds; 0 where it cannot be read. */
static uint64_t us_now(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

static int file_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                     const uint8_t *bytes, size_t len)
{
	fzn_persist_file_t *store = (fzn_persist_file_t *)ctx;
	uint64_t began;
	char path[PATH_MAX_LEN];
	char temp[PATH_MAX_LEN];
	FILE *f;
	const char *what;
	int fd;
	int ok, closed;

	if (!store || !bytes || len == 0u)
		return 0;
	if (!path_for(path, sizeof(path), store->dir, slot, subject, NULL)
	    || !path_for(temp, sizeof(temp), store->dir, slot, subject, ".tmp")) {
		PERSIST_LOG(store, "persist/file", FLOG_ERR,
		            "a bounded path for slot %u will not fit in %u bytes under "
		            "this directory, so nothing was saved",
		            (unsigned)slot, (unsigned)PATH_MAX_LEN);
		return 0;
	}

	/* THE SAME BYTES ALREADY THERE ARE NOT WRITTEN AGAIN, sec 786: a host
	 * hands over the same records, devices and manifests every round, and
	 * each was written, synced and renamed again -- hundreds of syncs a
	 * minute at a hundred contacts, flash worn and a phone's battery spent
	 * for nothing. What is already there was written, synced and renamed by
	 * a save before this one, or is what a crash left of one, which a load
	 * reads alike. A row larger than the buffer is written as before. */
	if (len <= SAME_MAX) {
		static uint8_t held[SAME_MAX + 1u];
		FILE *g = open_row(path);

		if (g) {
			size_t got = fread(held, 1u, len + 1u, g);

			fclose(g);
			spare_take();
			if (got == len && memcmp(held, bytes, len) == 0)
				return 1;
		}
	}

	began = us_now();
	store->rows_written++;
	index_before(store);
	/* 0600 AT CREATION. `fopen` would use the umask, which a daemon does
	 * not control and which has left secrets group-readable in worse
	 * places than this. */
	do
		fd = open(temp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	while (fd < 0 && spare_give());
	if (fd < 0) {
		say_failed(store, "create at mode 0600", temp, errno);
		return 0;
	}
	f = fdopen(fd, "wb");
	if (!f) {
		int err = errno;

		(void)close(fd);
		(void)unlink(temp);
		say_failed(store, "wrap a descriptor for buffered writing", temp, err);
		return 0;
	}

	/* THE VERB IS CARRIED SO THE LINE CAN NAME IT, and the four steps fail
	 * for different reasons a person acts on differently: a short write is
	 * usually space, a refused fsync can be a filesystem that has none,
	 * and a failing fclose is the one that reports a write nobody had
	 * noticed failing yet. */
	what = "write";
	ok = FZN_FAULT_WRITE(len) && fwrite(bytes, 1u, len, f) == len;
	/* FLUSHED AND SYNCED BEFORE THE RENAME. Renaming over the target with
	 * the new bytes still in a buffer gives a crash the chance to leave
	 * the name pointing at an empty file -- which parses as nothing and
	 * reads as absent, so a host quietly re-anchors. */
	if (ok) {
		what = "flush";
		ok = fflush(f) == 0;
	}
	if (ok) {
		what = "sync to disk";
		ok = fsync(fileno(f)) == 0;
	}
	/* A FAULT TEST'S POWER CUT, `fault/fault.h`: the temporary whole and
	 * synced, the target not yet moved over. */
	if (ok)
		FZN_FAULT_POINT("persist.synced");
	if (fclose(f) != 0) {
		if (ok)
			what = "close";
		ok = 0;
	}
	closed = errno;
	spare_take();
	errno = closed;

	if (!ok) {
		int err = errno;

		(void)unlink(temp);
		say_failed(store, what, temp, err);
		return 0;
	}
	if (rename(temp, path) != 0) {
		int err = errno;

		(void)unlink(temp);
		/* THE ONE FAILURE WHERE THE BYTES WERE GOOD. Everything above
		 * left nothing behind; here a complete, synced temporary could
		 * not be moved over the target, so the target still holds the
		 * PREVIOUS state and a caller reading `0` cannot tell that
		 * from having written nothing at all. */
		say_failed(store, "rename over the target, so the previous bytes remain",
		           path, err);
		return 0;
	}
	/* AND AFTER THE MOVE, before a caller has heard it worked. */
	FZN_FAULT_POINT("persist.renamed");
	index_wrote(store, slot, subject, 1);
	store->writing_us += us_now() - began;
	return 1;
}

void fzn_persist_file_set_log(fzn_persist_file_t *store, struct flog_t *log)
{
	if (!store)
		return;

	store->log = log;
}

/* One hex digit, or -1. */
static int unhex(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return 10 + (c - 'a');
	return -1;
}

/* ---- what the directory holds, sec 936 ---------------------------------- */

#define SUBJECT_HEX_LEN 64u

struct slot_rows {
	uint8_t *rows; /* subjects, sorted */
	size_t n, cap;
	uint64_t moved; /* this store's saves and removes of the slot, sec 971 */
	/* WHICH OF `rows` ARE REMOVED, a bit each, NULL for none, sec 2170: they are
	 * taken out at the next listing or the next row put in, all in one pass.
	 * Each at once moved half the array, a megabyte and a half of a hundred
	 * thousand rows, and a row removed to be saved again moved it twice. */
	uint8_t *gone;
	/* ITS ROWS ARE KNOWN: read with the directory, or taken from another run, sec
	 * 2178. And ASKED FOR, by this run or that one. */
	int known, asked;
};

static uint64_t file_generations;

struct fzn_persist_file_index {
	struct slot_rows slots[FZN_PERSIST_FILE_SLOT_MAX + 1u];
	struct timespec dir_time;
	int whole;
	uint64_t generation; /* reads of the directory whole, sec 971 */
	uint64_t reads;
	void (*moving)(void *ctx); /* before the next write, once */
	void *moving_ctx;
};

static int by_subject(const void *a, const void *b)
{
	return memcmp(a, b, FZN_PUBKEY_LEN);
}

static int dir_time_of(const fzn_persist_file_t *store, struct timespec *out)
{
	struct stat st;

	if (stat(store->dir, &st) != 0)
		return 0;
	*out = st.st_mtim;
	return 1;
}

static int row_room(struct slot_rows *r)
{
	uint8_t *more;
	size_t cap;

	if (r->n < r->cap)
		return 1;
	cap = r->cap ? r->cap * 2u : 8u;
	if (!(more = realloc(r->rows, cap * FZN_PUBKEY_LEN)))
		return 0;
	r->rows = more;
	r->cap = cap;
	return 1;
}

static int row_gone(const struct slot_rows *r, size_t at)
{
	return r->gone && ((r->gone[at / 8u] >> (at % 8u)) & 1u);
}

/* THE ROWS REMOVED TAKEN OUT, the rest moved down over them. */
static void rows_settle(struct slot_rows *r)
{
	size_t i, n = 0;

	if (!r->gone)
		return;
	for (i = 0; i < r->n; i++)
		if (!row_gone(r, i)) {
			if (n != i)
				memcpy(r->rows + n * FZN_PUBKEY_LEN, r->rows + i * FZN_PUBKEY_LEN, FZN_PUBKEY_LEN);
			n++;
		}
	r->n = n;
	free(r->gone);
	r->gone = NULL;
}

/* `n`, a file's name, as a slot and a subject: 1, or 0 for what is not a row. */
static int name_parts(const char *n, unsigned *slot, uint8_t subject[FZN_PUBKEY_LEN])
{
	size_t len = strlen(n), head = len > SUBJECT_HEX_LEN ? len - SUBJECT_HEX_LEN : 0u;
	unsigned i;

	if ((head != 2u && head != 3u) || n[head - 1u] != '-' || n[0] < '0' || n[0] > '9')
		return 0;
	*slot = (unsigned)(n[0] - '0');
	if (head == 3u) {
		if (n[0] == '0' || n[1] < '0' || n[1] > '9')
			return 0;
		*slot = *slot * 10u + (unsigned)(n[1] - '0');
	}
	for (i = 0; i < FZN_PUBKEY_LEN; i++) {
		int hi = unhex(n[head + (i * 2u)]), lo = unhex(n[head + 1u + (i * 2u)]);

		if (hi < 0 || lo < 0)
			return 0;
		subject[i] = (uint8_t)((hi << 4) | lo);
	}
	return 1;
}

/* THE DIRECTORY READ IN ONE PASS. Its time is taken first, so what moves during
 * the pass reads as moved. 1, or 0 with the index not whole. */
static int index_read(fzn_persist_file_t *store)
{
	struct fzn_persist_file_index *x = store->index;
	struct dirent *ent;
	DIR *d;
	unsigned s;

	x->whole = 0;
	for (s = 0; s <= FZN_PERSIST_FILE_SLOT_MAX; s++) {
		x->slots[s].n = 0;
		free(x->slots[s].gone);
		x->slots[s].gone = NULL;
		x->slots[s].known = 0;
	}
	x->reads++;
	if (!dir_time_of(store, &x->dir_time) || !(d = open_dir(store->dir)))
		return 0;
	while ((ent = readdir(d)) != NULL) {
		uint8_t subject[FZN_PUBKEY_LEN];

		if (!name_parts(ent->d_name, &s, subject))
			continue;
		if (!row_room(&x->slots[s])) {
			(void)closedir(d);
			return 0;
		}
		memcpy(x->slots[s].rows + x->slots[s].n++ * FZN_PUBKEY_LEN, subject, FZN_PUBKEY_LEN);
	}
	(void)closedir(d);
	for (s = 0; s <= FZN_PERSIST_FILE_SLOT_MAX; s++) {
		if (x->slots[s].n)
			qsort(x->slots[s].rows, x->slots[s].n, FZN_PUBKEY_LEN, by_subject);
		x->slots[s].known = 1;
	}
	x->whole = 1;
	/* ONE COUNT FOR EVERY STORE IN THE PROCESS, so no two stores ever say one
	 * stamp: a reader keeps by stamp, and a store made where another was
	 * would otherwise say the old one's. */
	x->generation = ++file_generations;
	return 1;
}

/* THE ROWS OF `slot` TO ANSWER FROM, or NULL to read the directory as ever. */
static const struct slot_rows *index_of(fzn_persist_file_t *store, fzn_persist_slot_t slot)
{
	struct fzn_persist_file_index *x = store->index;
	struct timespec now;

	if (!x || !dir_time_of(store, &now))
		return NULL;
	x->slots[(unsigned)slot].asked = 1;
	if ((!x->whole || now.tv_sec != x->dir_time.tv_sec || now.tv_nsec != x->dir_time.tv_nsec
	     || !x->slots[(unsigned)slot].known)
	    && !index_read(store))
		return NULL;
	rows_settle(&x->slots[(unsigned)slot]);
	return &x->slots[(unsigned)slot];
}

/* WHERE `subject` STANDS IN `r`, or would: 1 when it is there. */
static int row_at(const struct slot_rows *r, const uint8_t *subject, size_t *at)
{
	size_t low = 0, high = r->n;

	while (low < high) {
		size_t mid = low + (high - low) / 2u;
		int cmp = memcmp(r->rows + mid * FZN_PUBKEY_LEN, subject, FZN_PUBKEY_LEN);

		if (cmp == 0) {
			*at = mid;
			return 1;
		}
		if (cmp < 0)
			low = mid + 1u;
		else
			high = mid;
	}
	*at = low;
	return 0;
}

/* ABOUT TO WRITE, so what has moved the directory until now is not this write. A
 * claim makes one process the writer, so nothing does today; a hand in the directory
 * would. Asked first, or the time `index_wrote` takes would pass that off as this
 * store's doing, and it would never be read. */
static void index_before(const fzn_persist_file_t *store)
{
	struct fzn_persist_file_index *x = store->index;
	struct timespec now;

	if (x && x->moving) {
		void (*fn)(void *ctx) = x->moving;

		x->moving = NULL;
		fn(x->moving_ctx);
	}
	if (!x || !x->whole)
		return;
	if (!dir_time_of(store, &now) || now.tv_sec != x->dir_time.tv_sec
	    || now.tv_nsec != x->dir_time.tv_nsec)
		x->whole = 0;
}

/* THIS STORE WROTE, or removed, so the index follows, and the directory's new time
 * is its own doing. Only a whole index moves; one with no room goes unwhole, and
 * is read again when next asked. */
static void index_wrote(const fzn_persist_file_t *store, fzn_persist_slot_t slot,
                        const uint8_t *subject, int kept)
{
	struct fzn_persist_file_index *x = store->index;
	struct slot_rows *r = NULL;
	size_t at;
	int held;

	if (!x || !x->whole)
		return;
	if (subject) {
		r = &x->slots[(unsigned)slot];
		r->moved++;
	}
	/* A SLOT WHOSE ROWS ARE NOT KNOWN stays so: it is read when it is asked for. */
	if (subject && r->known) {
		held = row_at(r, subject, &at);
		if (kept && !held) {
			if (r->gone) {
				rows_settle(r);
				(void)row_at(r, subject, &at);
			}
			if (!row_room(r)) {
				x->whole = 0;
				return;
			}
			memmove(r->rows + (at + 1u) * FZN_PUBKEY_LEN, r->rows + at * FZN_PUBKEY_LEN,
			        (r->n - at) * FZN_PUBKEY_LEN);
			memcpy(r->rows + at * FZN_PUBKEY_LEN, subject, FZN_PUBKEY_LEN);
			r->n++;
		} else if (kept) {
			if (r->gone)
				r->gone[at / 8u] &= (uint8_t)~(1u << (at % 8u));
		} else if (held && (r->gone || (r->gone = calloc(r->n / 8u + 1u, 1u)) != NULL)) {
			r->gone[at / 8u] |= (uint8_t)(1u << (at % 8u));
		} else if (held) {
			memmove(r->rows + at * FZN_PUBKEY_LEN, r->rows + (at + 1u) * FZN_PUBKEY_LEN,
			        (r->n - at - 1u) * FZN_PUBKEY_LEN);
			r->n--;
		}
	}
	if (!dir_time_of(store, &x->dir_time))
		x->whole = 0;
}

/* WHERE A SLOT STANDS, sec 971: what the index has read and followed since,
 * while it is whole and the directory's time is its own; 0 otherwise, as
 * then it cannot say what moved. */
static uint64_t file_stamp(void *ctx, fzn_persist_slot_t slot)
{
	const fzn_persist_file_t *store = ctx;
	struct fzn_persist_file_index *x = store ? store->index : NULL;
	struct timespec now;

	if (!x || !x->whole || (unsigned)slot > FZN_PERSIST_FILE_SLOT_MAX)
		return 0;
	if (!dir_time_of(store, &now) || now.tv_sec != x->dir_time.tv_sec
	    || now.tv_nsec != x->dir_time.tv_nsec) {
		x->whole = 0;
		return 0;
	}
	return (x->generation << 32) + x->slots[(unsigned)slot].moved + 1u;
}

void fzn_persist_file_index_on(fzn_persist_file_t *store)
{
	if (store && !store->index)
		store->index = calloc(1u, sizeof(*store->index));
}

int fzn_persist_file_index_stands(fzn_persist_file_t *store, fzn_persist_file_stand_t *stand)
{
	const struct fzn_persist_file_index *x = store ? store->index : NULL;
	struct stat st;

	if (!x || !stand || stat(store->dir, &st) != 0)
		return 0;
	stand->inode = (uint64_t)st.st_ino;
	stand->modified = (uint64_t)st.st_mtim.tv_sec * 1000000000u + (uint64_t)st.st_mtim.tv_nsec;
	stand->changed = (uint64_t)st.st_ctim.tv_sec * 1000000000u + (uint64_t)st.st_ctim.tv_nsec;
	return x->whole && st.st_mtim.tv_sec == x->dir_time.tv_sec && st.st_mtim.tv_nsec == x->dir_time.tv_nsec;
}

int fzn_persist_file_index_slot(fzn_persist_file_t *store, unsigned slot, const uint8_t (**rows)[FZN_PUBKEY_LEN],
                                size_t *n)
{
	struct fzn_persist_file_index *x = store ? store->index : NULL;

	if (!x || !x->whole || !rows || !n || slot > FZN_PERSIST_FILE_SLOT_MAX || !x->slots[slot].known
	    || !x->slots[slot].asked)
		return 0;
	rows_settle(&x->slots[slot]);
	*rows = (const uint8_t(*)[FZN_PUBKEY_LEN])x->slots[slot].rows;
	*n = x->slots[slot].n;
	return 1;
}

int fzn_persist_file_index_take(fzn_persist_file_t *store, const fzn_persist_file_stand_t *stand,
                                const uint8_t known[FZN_PERSIST_FILE_SLOT_MAX + 1u], const uint8_t *slots,
                                const uint8_t (*rows)[FZN_PUBKEY_LEN], size_t n)
{
	struct fzn_persist_file_index *x = store ? store->index : NULL;
	fzn_persist_file_stand_t now;
	size_t i;
	unsigned s;

	if (!x || !stand || !known || (n && (!slots || !rows)))
		return 0;
	(void)fzn_persist_file_index_stands(store, &now);
	if (!dir_time_of(store, &x->dir_time) || now.inode != stand->inode || now.modified != stand->modified
	    || now.changed != stand->changed)
		return 0;
	/* IN ORDER AND OF KNOWN SLOTS, or it is not what a run left. */
	for (i = 0; i < n; i++)
		if (slots[i] > FZN_PERSIST_FILE_SLOT_MAX || !known[slots[i]]
		    || (i && (slots[i] < slots[i - 1u]
		              || (slots[i] == slots[i - 1u] && memcmp(rows[i - 1u], rows[i], FZN_PUBKEY_LEN) >= 0))))
			return 0;
	for (s = 0; s <= FZN_PERSIST_FILE_SLOT_MAX; s++) {
		x->slots[s].n = 0;
		free(x->slots[s].gone);
		x->slots[s].gone = NULL;
		x->slots[s].known = x->slots[s].asked = known[s] != 0u;
	}
	x->whole = 0;
	for (i = 0; i < n; i++) {
		struct slot_rows *r = &x->slots[slots[i]];

		if (!row_room(r))
			return 0;
		memcpy(r->rows + r->n++ * FZN_PUBKEY_LEN, rows[i], FZN_PUBKEY_LEN);
	}
	x->whole = 1;
	x->generation = ++file_generations;
	return 1;
}

void fzn_persist_file_index_moving(fzn_persist_file_t *store, void (*fn)(void *ctx), void *ctx)
{
	if (!store || !store->index)
		return;
	store->index->moving = fn;
	store->index->moving_ctx = ctx;
}

void fzn_persist_file_index_beside(fzn_persist_file_t *store, int done)
{
	if (!store)
		return;
	if (done)
		index_wrote(store, (fzn_persist_slot_t)0, NULL, 0);
	else
		index_before(store);
}

uint64_t fzn_persist_file_index_reads(const fzn_persist_file_t *store)
{
	return store && store->index ? store->index->reads : 0u;
}

void fzn_persist_file_index_off(fzn_persist_file_t *store)
{
	unsigned s;

	if (!store || !store->index)
		return;
	for (s = 0; s <= FZN_PERSIST_FILE_SLOT_MAX; s++) {
		free(store->index->slots[s].rows);
		free(store->index->slots[s].gone);
	}
	free(store->index);
	store->index = NULL;
}

/* WHICH SUBJECTS THIS DIRECTORY HOLDS FOR `slot`.
 *
 * A file is `<slot><dash><64 hex>`, so listing is a directory scan and a
 * parse of the name back to 32 bytes. Anything that does not match exactly
 * that shape is SKIPPED rather than refused: the directory is the caller's
 * and may hold a temporary from an interrupted save, a file for another
 * slot, or something that was never ours. Refusing on a stranger would let
 * one unrelated file stop a node serving every peer it has.
 *
 * A NAME THAT MATCHES THE SHAPE AND NOT THE HEX IS ALSO SKIPPED, for the
 * same reason and with the same cost: it is not addressable by `load`
 * either, so it was never a peer this backend could return.
 */
static int file_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max,
                     size_t *count)
{
	fzn_persist_file_t *store = (fzn_persist_file_t *)ctx;
	const struct slot_rows *held;
	DIR *d;
	struct dirent *ent;
	size_t found = 0;

	char prefix[4];
	size_t prefix_len;

	if (!store || !out || !count)
		return 0;
	if ((unsigned)slot > FZN_PERSIST_FILE_SLOT_MAX)
		return 0;
	/* The same spelling `name_for` writes, compared WHOLE: `1-` against
	 * `10-...` differs at the second character, so no slot's listing can
	 * absorb another's. */
	prefix_len = 0;
	if ((unsigned)slot >= 10u)
		prefix[prefix_len++] = (char)('0' + ((unsigned)slot / 10u));
	prefix[prefix_len++] = (char)('0' + ((unsigned)slot % 10u));
	prefix[prefix_len++] = '-';
	prefix[prefix_len] = '\0';
	*count = 0;
	if ((held = index_of(store, slot)) != NULL) {
		if (held->n > max)
			return 0;
		if (held->n)
			memcpy(out, held->rows, held->n * FZN_PUBKEY_LEN);
		*count = held->n;
		return 1;
	}
	d = open_dir(store->dir);
	if (!d)
		return 0;
	while ((ent = readdir(d)) != NULL) {
		const char *n = ent->d_name;
		unsigned i;
		int ok = 1;

		if (strlen(n) != prefix_len + 64u)
			continue;
		if (memcmp(n, prefix, prefix_len) != 0)
			continue;
		/* TRUNCATION IS A FAILURE. Returning the first `max` would leave
		 * a node serving some of its peers with nothing saying which are
		 * missing -- worse than serving none, which at least shows. */
		if (found >= max) {
			(void)closedir(d);
			return 0;
		}
		for (i = 0; i < 32u; i++) {
			int hi = unhex(n[prefix_len + (i * 2u)]);
			int lo = unhex(n[prefix_len + 1u + (i * 2u)]);

			if (hi < 0 || lo < 0) {
				ok = 0;
				break;
			}
			out[(found * 32u) + i] = (uint8_t)((hi << 4) | lo);
		}
		if (ok)
			found++;
	}
	(void)closedir(d);
	*count = found;
	return 1;
}

/* EVERY SUBJECT A SLOT HOLDS, walked, sec 704: the names `file_list` takes,
 * each handed to `fn` as it is read, so no count bounds a slot. */
static int file_each(void *ctx, fzn_persist_slot_t slot,
                     int (*fn)(void *arg, const uint8_t subject[FZN_PUBKEY_LEN]), void *arg)
{
	fzn_persist_file_t *store = (fzn_persist_file_t *)ctx;
	const struct slot_rows *held;
	DIR *d;
	struct dirent *ent;
	char prefix[4];
	size_t prefix_len = 0;

	if (!store || !fn || (unsigned)slot > FZN_PERSIST_FILE_SLOT_MAX)
		return 0;
	if ((unsigned)slot >= 10u)
		prefix[prefix_len++] = (char)('0' + ((unsigned)slot / 10u));
	prefix[prefix_len++] = (char)('0' + ((unsigned)slot % 10u));
	prefix[prefix_len++] = '-';
	prefix[prefix_len] = '\0';
	/* A COPY WALKED, as `fn` may save and remove, which moves the rows. */
	if ((held = index_of(store, slot)) != NULL) {
		size_t i, n = held->n;
		uint8_t *rows = n ? malloc(n * FZN_PUBKEY_LEN) : NULL;

		if (rows || !n) {
			if (n)
				memcpy(rows, held->rows, n * FZN_PUBKEY_LEN);
			for (i = 0; i < n; i++)
				if (!fn(arg, rows + i * FZN_PUBKEY_LEN))
					break;
			free(rows);
			return 1;
		}
	}
	d = open_dir(store->dir);
	if (!d)
		return 0;
	while ((ent = readdir(d)) != NULL) {
		const char *n = ent->d_name;
		uint8_t subject[FZN_PUBKEY_LEN];
		unsigned i;
		int ok = 1;

		if (strlen(n) != prefix_len + 64u || memcmp(n, prefix, prefix_len) != 0)
			continue;
		for (i = 0; i < 32u; i++) {
			int hi = unhex(n[prefix_len + (i * 2u)]);
			int lo = unhex(n[prefix_len + 1u + (i * 2u)]);

			if (hi < 0 || lo < 0) {
				ok = 0;
				break;
			}
			subject[i] = (uint8_t)((hi << 4) | lo);
		}
		if (ok && !fn(arg, subject))
			break;
	}
	(void)closedir(d);
	return 1;
}

fzn_persist_err_t fzn_persist_file_holds(const fzn_persist_file_t *store,
                                         fzn_persist_slot_t slot, const uint8_t *subject)
{
	char path[PATH_MAX_LEN];
	struct stat st;

	if (!store || !store->dir)
		return FZN_PERSIST_ERR_MALFORMED;
	if (!path_for(path, sizeof(path), store->dir, slot, subject, NULL))
		return FZN_PERSIST_ERR_BACKEND;
	if (stat(path, &st) != 0)
		return (errno == ENOENT) ? FZN_PERSIST_ERR_ABSENT : FZN_PERSIST_ERR_BACKEND;
	/* A DIRECTORY OR A DEVICE UNDER A SLOT'S NAME is not a stored slot and
	 * not an absent one; `load` would refuse it, so this cannot call it
	 * either. */
	return S_ISREG(st.st_mode) ? FZN_PERSIST_OK : FZN_PERSIST_ERR_BACKEND;
}

int fzn_persist_file_row_stands(const fzn_persist_file_t *store, fzn_persist_slot_t slot,
                                const uint8_t *subject, uint64_t *inode, uint64_t *changed, uint64_t *len)
{
	char path[PATH_MAX_LEN];
	struct stat st;

	if (!store || !path_for(path, sizeof(path), store->dir, slot, subject, NULL) || stat(path, &st) != 0
	    || !S_ISREG(st.st_mode))
		return 0;
	*inode = (uint64_t)st.st_ino;
	*changed = (uint64_t)st.st_ctim.tv_sec * 1000000000u + (uint64_t)st.st_ctim.tv_nsec;
	*len = (uint64_t)st.st_size;
	return 1;
}

/* ENOENT IS SUCCESS: the slot is gone, which is what was asked. Durable to
 * the same degree as `file_save`, which syncs the file it writes and not the
 * directory it renames into -- a removal surviving a crash that a save would
 * not is a guarantee this backend does not otherwise make. */
static int file_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	fzn_persist_file_t *store = (fzn_persist_file_t *)ctx;
	char path[PATH_MAX_LEN];

	if (!store)
		return 0;
	if (!path_for(path, sizeof(path), store->dir, slot, subject, NULL))
		return 0;
	index_before(store);
	if (unlink(path) == 0 || errno == ENOENT) {
		index_wrote(store, slot, subject, 0);
		return 1;
	}
	say_failed(store, "remove", path, errno);
	return 0;
}

const fzn_persist_ops_t *fzn_persist_file_init(fzn_persist_file_t *store, const char *dir)
{
	char probe[PATH_MAX_LEN];

	if (!store || !dir)
		return NULL;
	/* Refused HERE rather than at the first save, so a caller learns at
	 * start-up that its directory is too deep instead of on the day it
	 * first pins a peer. */
	if (!path_for(probe, sizeof(probe), dir, FZN_PERSIST_PEER, NULL, ".tmp"))
		return NULL;

	store->dir = dir;
	spare_take();
	/* Quiet unless somebody asks. The header says why an init failure
	 * above cannot be reported through this field. */
	store->log = NULL;
	store->index = NULL;
	store->rows_read = store->rows_written = store->writing_us = 0;
	store->ops.load = file_load;
	store->ops.save = file_save;
	store->ops.list = file_list;
	store->ops.remove = file_remove;
	store->ops.ctx = store;
	store->ops.each = file_each;
	store->ops.stamp = file_stamp;
	return &store->ops;
}
