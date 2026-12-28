/* A HOST STOPPED AT EVERY ONE OF ITS WRITES, sec 2178: what node/journal.c, node/journal_place.c,
 * node/journal_lost.c and node/mend.c promise together, held after each.
 *
 * EVERY CASE is a store of two streams with something broken in it, and a start over it that
 * reads, mends, writes on, cuts and stops. That start is run again and again in a process of
 * its own, ended at its first write to the disk, its second, and so on to its last; or
 * with that write refused and the start going on. Then another start, whole, and what must
 * hold is looked for:
 *
 *   - what was written and is on the disk is there, once, or is said to be lost by the record
 *     that stands in its place, or by one at the end, and is on the list of what is asked for;
 *   - a number once used is never another record's;
 *   - the stream is a chain that another device takes whole;
 *   - acts stand as they stood, past what is lost and past a cut;
 *   - a start after that finds nothing to do;
 *   - and with another device that has all that was lost, everything is back.
 *
 * THE DISK IS THIS PROGRAM'S OWN `pwrite`, `write`, `fsync`, `rename` and `unlink`, which stand
 * before the C library's. A process killed leaves what it wrote; a machine whose power went
 * leaves what was synced, all that was not, or some of it.
 *
 * WHAT IT DOES NOT DO: every stop of every case takes minutes, so a run takes one in a few, other
 * ones for each case. FZN_STOPS=1 takes them all.
 */

#define _GNU_SOURCE /* mkdtemp, SYS_ */

#include "../../persist/persist_file.h"
#include "../mend.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures, checks;
static char now_at[200]; /* which case, mode and stop */

static int fail(int line, const char *what)
{
	if (++failures <= 40)
		fprintf(stderr, "  FAIL journal_stop_test.c:%d: %s: %s\n", line, now_at, what);
	return 0;
}

#define CHECK(cond, what) (checks++, (cond) ? 1 : fail(__LINE__, what))

/* ---- the disk ---------------------------------------------------------------- */

enum how { KILLED, POWER_ALL, POWER_SOME, REFUSED_ONCE, REFUSED_SOME, KILLED_TWICE, HOWS };
static const char *const HOW[HOWS] = { "killed at", "power gone, nothing unsynced kept, at", "power gone, some kept, at",
	                               "refused", "refused from", "killed again in the start after, at" };

static struct {
	enum how how;
	unsigned long stop, at; /* the write it ends at, 0 for never, and how many there were */
	int on;
} disk;

/* WHAT IS NOT SYNCED YET, in its order: bytes written over, or a name moved or gone. */
static struct undo {
	char path[400], was[420]; /* the file, and for a name another link to what it was, or "" */
	off_t at, size;
	size_t len;
	int bytes;
	uint8_t old[FZN_RECORD_STORE_FILE_SLOT];
} undo[4096];
static size_t undo_n;
static unsigned long links;
static char backup_dir[200];
static ino_t synced[64];
static size_t synced_n;

static uint64_t mixed(uint64_t x)
{
	x ^= x >> 30;
	x *= 0xbf58476d1ce4e5b9ull;
	x ^= x >> 27;
	x *= 0x94d049bb133111ebull;
	return x ^ x >> 31;
}

static void undone(const struct undo *u)
{
	int fd;

	if (!u->bytes) {
		if (u->was[0])
			(void)syscall(SYS_rename, u->was, u->path);
		else
			(void)syscall(SYS_unlink, u->path);
		return;
	}
	if ((fd = open(u->path, O_RDWR)) < 0)
		return;
	if (u->len)
		(void)syscall(SYS_pwrite64, fd, u->old, u->len, u->at);
	(void)ftruncate(fd, u->size);
	(void)close(fd);
}

/* THE POWER GONE: from some moment on nothing is on the disk, and before it bytes nobody synced
 * may not be either, a page of them at a time. Names are kept in their order, as a journalling
 * file system does. */
static void power_gone(void)
{
	const size_t kept = disk.how == POWER_ALL ? 0u : (size_t)(mixed(disk.stop) % (undo_n + 1u));
	size_t i;

	for (i = undo_n; i-- > 0u;)
		if (i >= kept || (undo[i].bytes && (mixed(disk.stop * 4099u + (uint64_t)undo[i].at / 4096u) & 1u)))
			undone(&undo[i]);
}

/* ONE WRITE MORE: 1 where it is refused, and it may not come back. */
static int counted(void)
{
	if (!disk.on || !disk.stop)
		return 0;
	disk.at++;
	if (disk.how == REFUSED_ONCE || disk.how == REFUSED_SOME) {
		if (disk.at < disk.stop || disk.at >= disk.stop + (disk.how == REFUSED_ONCE ? 1u : 7u))
			return 0;
		errno = ENOSPC;
		return 1;
	}
	if (disk.at < disk.stop)
		return 0;
	if (disk.how != KILLED)
		power_gone();
	_exit(9);
}

static int named_fd(int fd, char *out, size_t cap)
{
	char link[64];
	ssize_t n;

	(void)snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
	n = readlink(link, out, cap - 1u);
	if (n <= 0)
		return 0;
	out[n] = '\0';
	return 1;
}

ssize_t pwrite(int fd, const void *bytes, size_t len, off_t at)
{
	if (counted())
		return -1;
	if (disk.on && disk.stop && undo_n < sizeof(undo) / sizeof(undo[0]) && len <= sizeof(undo[0].old)) {
		struct undo *u = &undo[undo_n];
		struct stat st;
		ssize_t got;

		memset(u, 0, sizeof(*u));
		if (named_fd(fd, u->path, sizeof(u->path)) && fstat(fd, &st) == 0) {
			got = pread(fd, u->old, len, at);
			u->bytes = 1;
			u->at = at;
			u->size = st.st_size;
			u->len = got > 0 ? (size_t)got : 0u;
			undo_n++;
		}
	}
	return syscall(SYS_pwrite64, fd, bytes, len, at);
}

ssize_t write(int fd, const void *bytes, size_t len)
{
	return counted() ? -1 : syscall(SYS_write, fd, bytes, len);
}

/* SYNCED, all that was done to this file, and every name moved before now. The disk itself is not
 * waited for. */
int fsync(int fd)
{
	char path[400];
	struct stat st;
	size_t i, k;

	if (counted())
		return -1;
	if (!disk.on || !disk.stop || fstat(fd, &st) != 0 || !named_fd(fd, path, sizeof(path)))
		return 0;
	synced[synced_n++ % (sizeof(synced) / sizeof(synced[0]))] = st.st_ino;
	for (i = k = 0; i < undo_n; i++)
		if (undo[i].bytes && strcmp(undo[i].path, path) != 0)
			undo[k++] = undo[i];
	undo_n = k;
	return 0;
}

static int name_was(const char *path)
{
	struct undo *u;

	if (undo_n == sizeof(undo) / sizeof(undo[0]))
		return 0;
	u = &undo[undo_n];
	memset(u, 0, sizeof(*u));
	if ((size_t)snprintf(u->path, sizeof(u->path), "%s", path) >= sizeof(u->path))
		return 0;
	(void)snprintf(u->was, sizeof(u->was), "%s/%lu", backup_dir, ++links);
	if (link(path, u->was) != 0) {
		if (errno != ENOENT)
			return 0;
		u->was[0] = '\0';
	}
	undo_n++;
	return 1;
}

int rename(const char *from, const char *to)
{
	struct stat st;
	size_t i;

	if (counted())
		return -1;
	if (disk.on && disk.stop && stat(from, &st) == 0) {
		for (i = 0; i < sizeof(synced) / sizeof(synced[0]) && synced[i] != st.st_ino; i++)
			;
		if (i == sizeof(synced) / sizeof(synced[0]))
			_exit(8); /* a file moved into place before its bytes are on the disk */
		(void)name_was(to);
	}
	return (int)syscall(SYS_rename, from, to);
}

int unlink(const char *path)
{
	if (counted())
		return -1;
	if (disk.on && disk.stop)
		(void)name_was(path);
	return (int)syscall(SYS_unlink, path);
}

int fallocate(int fd, int mode, off_t at, off_t len)
{
	(void)fd;
	(void)mode;
	(void)at;
	(void)len;
	errno = EOPNOTSUPP;
	return -1;
}

/* ---- signatures and ids, good enough for this ----------------------------- */

static const uint8_t WHO[FZN_PUBKEY_LEN] = { 0x41, 1, 2, 3 };

static void mac(uint8_t out[FZN_SIG_LEN], uint8_t key, const uint8_t *msg, size_t len)
{
	uint64_t h = 0xcbf29ce484222325ull ^ key;
	size_t i;

	for (i = 0; i < len; i++)
		h = (h ^ msg[i]) * 0x100000001b3ull;
	for (i = 0; i < FZN_SIG_LEN; i++) {
		h = (h ^ (uint64_t)i) * 0x100000001b3ull;
		out[i] = (uint8_t)(h >> 56);
	}
}

static int stub_sign(void *ctx, uint8_t sig[FZN_SIG_LEN], const uint8_t *msg, size_t len)
{
	(void)ctx;
	mac(sig, WHO[0], msg, len);
	return 1;
}

static int stub_verify(void *ctx, const uint8_t pk[FZN_PUBKEY_LEN], const uint8_t *msg, size_t len,
                       const uint8_t sig[FZN_SIG_LEN])
{
	uint8_t want[FZN_SIG_LEN];

	(void)ctx;
	mac(want, pk[0], msg, len);
	return memcmp(want, sig, FZN_SIG_LEN) == 0;
}

static int mix_hash(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
	uint64_t h = 0x84222325cbf29ce4ull;
	size_t i;

	(void)ctx;
	for (i = 0; i < in_len; i++)
		h = (h ^ in[i]) * 0x100000001b3ull;
	for (i = 0; i < out_len; i++) {
		h = (h ^ (uint64_t)i) * 0x100000001b3ull;
		out[i] = (uint8_t)(h >> 40);
	}
	return 1;
}

static const fzn_sign_ops_t SIGN = { stub_verify, stub_sign, NULL };
static const fzn_hash_ops_t HASH = { mix_hash, NULL };

/* ---- the cases ------------------------------------------------------------- */

#define ACTS FZN_NODE_JOURNAL_STREAM /* the estate's, whose acts stand or not */
#define LINES 3u
#define FEW 70u /* records on each, past where a stream has a place */
#define ALONE 5u
#define WAS 1700000000000u /* milliseconds */

static const uint32_t STREAM[2] = { ACTS, LINES };

enum broken { NOTHING, CHANGED, NO_SLOT, FILE_GONE, OLDER_BUILD };
enum mending { NO_MENDING, TAUGHT, NOBODY };

static const struct scene {
	const char *name;
	enum broken what;
	int stream;        /* of STREAM, 2 for both */
	uint64_t at, many; /* the first broken and how many follow it */
	enum mending mending;
	uint64_t aside; /* one broken where it was put aside, or 0 */
	uint64_t cut;   /* what goes under this is let go, or 0 */
	int no_place;   /* that file is gone too */
} SCENES[] = {
	{ .name = "nothing broken, and cut", .cut = 30u },
	{ .name = "a record changed", .what = CHANGED, .stream = 2, .at = 40u, .many = 1u },
	{ .name = "three gone, and cut past them", .what = NO_SLOT, .stream = 2, .at = 40u, .many = 3u, .cut = 60u },
	{ .name = "three changed, and cut between them", .what = CHANGED, .stream = 2, .at = 40u, .many = 3u, .cut = 41u },
	{ .name = "the first of all changed", .what = CHANGED, .stream = 2, .at = 1u, .many = 1u },
	{ .name = "the last two changed", .what = CHANGED, .stream = 2, .at = FEW - 1u, .many = 2u },
	{ .name = "the last two gone", .what = NO_SLOT, .stream = 2, .at = FEW - 1u, .many = 2u },
	{ .name = "the last changed with no place kept", .what = CHANGED, .stream = 2, .at = FEW, .many = 1u, .no_place = 1 },
	{ .name = "a file gone", .what = FILE_GONE, .stream = 1, .at = 1u, .many = FEW },
	{ .name = "an older build over one lost", .what = OLDER_BUILD, .stream = 2, .at = 40u, .many = 4u },
	{ .name = "and over one alone, a sound one with it", .what = OLDER_BUILD, .stream = 2, .at = 40u, .many = 1u },
	{ .name = "forked, and taught", .mending = TAUGHT },
	{ .name = "forked, and nobody answers", .mending = NOBODY },
	{ .name = "forked, two of them changed", .what = CHANGED, .stream = 2, .at = FEW + 2u, .many = 2u, .mending = TAUGHT },
	{ .name = "forked, the first gone, and nobody answers", .what = NO_SLOT, .stream = 2, .at = FEW + 1u, .many = 1u,
	  .mending = NOBODY },
	{ .name = "forked, one changed aside", .mending = TAUGHT, .aside = FEW + 3u },
	{ .name = "forked, the last changed aside, and nobody answers", .mending = NOBODY, .aside = FEW + ALONE },
	{ .name = "forked, one changed below, and cut past it", .what = CHANGED, .stream = 2, .at = 40u, .many = 1u,
	  .mending = TAUGHT, .cut = 50u },
};
#define N_SCENES (sizeof(SCENES) / sizeof(SCENES[0]))

/* WHAT WAS WRITTEN, each with a number of its own that nothing else says. */
static struct said {
	uint64_t word, seq;
	int stream; /* of STREAM */
	uint8_t id[FZN_RECORD_ID_LEN];
	int kept;   /* on the disk, and answered so */
	int may_be_lost;
	int others; /* the other line's, which is here once it is taught */
	int alone;  /* written since the lines parted: its number may be another's */
} said[1024];
static size_t said_n;

static char base[200], state[260], tried[260], other_dir[260], holder_dir[260];
static fzn_node_journal_t here, other, holder;
static fzn_journal_places_t places;
static fzn_persist_file_t rows;
static const fzn_persist_ops_t *kept_rows;
static char places_path[300], list_path[300], rows_dir[300], records_dir[300];
static uint64_t next_word;
static int log_fd = -1;

static int gone_whole(const char *dir)
{
	char path[700];
	struct dirent *d;
	DIR *at = opendir(dir);
	int ok = 1;

	if (!at)
		return errno == ENOENT;
	while ((d = readdir(at)) != NULL) {
		if (!strcmp(d->d_name, ".") || !strcmp(d->d_name, ".."))
			continue;
		if ((size_t)snprintf(path, sizeof(path), "%s/%s", dir, d->d_name) >= sizeof(path))
			ok = 0;
		else if (d->d_type == DT_DIR)
			ok = gone_whole(path) && ok;
		else
			ok = syscall(SYS_unlink, path) == 0 && ok;
	}
	(void)closedir(at);
	return rmdir(dir) == 0 && ok;
}

static int copied(const char *from, const char *to)
{
	static uint8_t buf[1u << 17];
	char a[700], b[700];
	struct dirent *d;
	DIR *at;
	int ok = 1, in, out;
	ssize_t n;

	if (!gone_whole(to) || mkdir(to, 0700) != 0 || !(at = opendir(from)))
		return 0;
	while (ok && (d = readdir(at)) != NULL) {
		if (!strcmp(d->d_name, ".") || !strcmp(d->d_name, ".."))
			continue;
		(void)snprintf(a, sizeof(a), "%s/%s", from, d->d_name);
		(void)snprintf(b, sizeof(b), "%s/%s", to, d->d_name);
		if (d->d_type == DT_DIR) {
			ok = copied(a, b);
			continue;
		}
		in = open(a, O_RDONLY);
		out = open(b, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		while ((n = in >= 0 && out >= 0 ? read(in, buf, sizeof(buf)) : -1) > 0)
			if (syscall(SYS_write, out, buf, (size_t)n) != n)
				n = -1;
		ok = n == 0;
		ok = (in < 0 || close(in) == 0) && (out < 0 || close(out) == 0) && ok;
	}
	(void)closedir(at);
	return ok;
}

static void stream_file(char *out, size_t cap, const char *dir, int stream)
{
	int at = snprintf(out, cap, "%s/", dir);
	size_t i;

	for (i = 0; i < FZN_PUBKEY_LEN; i++)
		at += snprintf(out + at, cap - (size_t)at, "%02x", WHO[i]);
	(void)snprintf(out + at, cap - (size_t)at, "-%08lx.rec", (unsigned long)STREAM[stream]);
}

static int broken_in(const char *dir, int stream, uint64_t seq, int gone)
{
	const off_t at = (off_t)((seq - 1u) * FZN_RECORD_STORE_FILE_SLOT);
	const uint8_t none[2] = { 0, 0 };
	char path[700];
	uint8_t b = 0;
	int fd, ok;

	stream_file(path, sizeof(path), dir, stream);
	if ((fd = open(path, O_RDWR)) < 0)
		return 0;
	if (gone)
		ok = syscall(SYS_pwrite64, fd, none, 2u, at) == 2;
	else
		ok = pread(fd, &b, 1u, at + 2 + (off_t)FZN_RECORD_OFF_BODY) == 1 && (b ^= 1u, 1)
		     && syscall(SYS_pwrite64, fd, &b, 1u, at + 2 + (off_t)FZN_RECORD_OFF_BODY) == 1;
	return close(fd) == 0 && ok;
}

/* ---- a start of the host ------------------------------------------------------- */

static int ask(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply, size_t reply_cap, size_t *reply_len)
{
	*reply_len = fzn_node_journal_answer((fzn_node_journal_t *)ctx, request, request_len, reply, reply_cap);
	return *reply_len != 0u;
}

static int parted(void *ctx, uint32_t stream, uint64_t after)
{
	(void)ctx;
	return fzn_mend_note_at(state, stream, after);
}

static fzn_mend_t mending(void)
{
	const fzn_mend_t m = { state, &here, WHO, &SIGN };

	return m;
}

/* NOTHING IS WRITTEN between the two lines, as a daemon has it. */
static void waiting(void)
{
	here.catching_up = fzn_mend_state(state) == FZN_MEND_TAKEN || fzn_mend_state(state) == FZN_MEND_TAKING;
}

/* THE HOST'S STATE DIRECTORY opened as a daemon does, and its streams taken in. */
static int opened(const char *dir, int older)
{
	int i;

	(void)snprintf(state, sizeof(state), "%s", dir);
	(void)snprintf(records_dir, sizeof(records_dir), "%.250s/records", dir);
	(void)snprintf(rows_dir, sizeof(rows_dir), "%.250s/rows", dir);
	(void)snprintf(places_path, sizeof(places_path), "%.250s/followed", dir);
	(void)snprintf(list_path, sizeof(list_path), "%.250s/lost", dir);
	(void)mkdir(dir, 0700);
	(void)mkdir(records_dir, 0700);
	(void)mkdir(rows_dir, 0700);
	fzn_journal_places_free(&places);
	if (!(kept_rows = fzn_persist_file_init(&rows, rows_dir))
	    || fzn_node_journal_init(&here, records_dir, &SIGN, &HASH) != FZN_NODE_JOURNAL_OK)
		return 0;
	here.keep = kept_rows;
	here.now_s = WAS / 1000u + 100u;
	if (!older) {
		here.own = WHO;
		here.own_sign = &SIGN;
		here.parted = parted;
		here.places = &places;
		here.places_path = places_path;
		here.steps_stream = LINES;
		here.lost_path = list_path;
		(void)fzn_journal_places_load(&places, places_path, WHO, &SIGN, &HASH);
		(void)fzn_journal_lost_load(&here.lost, list_path, WHO, &SIGN, &HASH);
		if (fzn_mend_state(state) == FZN_MEND_FORKED || fzn_mend_state(state) == FZN_MEND_TAKING) {
			const fzn_mend_t m = mending();
			size_t n;

			(void)fzn_mend_take_back(&m, &n);
		}
		waiting();
	}
	for (i = 0; i < 2; i++)
		if (fzn_node_journal_follow_stream(&here, WHO, STREAM[i], NULL) != FZN_NODE_JOURNAL_OK)
			return 0;
	return 1;
}

/* WHAT IS LEFT TO DO, done, as a daemon's loop does it. */
static void settled(void)
{
	fzn_node_journal_broken_t b;
	int broke, left;
	size_t n, k;

	for (k = 0; k < 200u; k++) {
		left = fzn_node_journal_again_step(&here, 64u, &b, &broke) != 0u;
		left |= here.over && fzn_node_journal_over(&here, &b, &n);
		left |= here.bridge && fzn_node_journal_bridge(&here);
		if (!left)
			break;
	}
}

/* A MENDING GONE ON WITH: what another device has learnt first, where one answers. */
static void mended(const struct scene *s)
{
	static uint8_t reply[65536];
	const fzn_mend_t m = mending();
	fzn_exchange_tally_t t;
	size_t n, lost, k;

	if (fzn_mend_state(state) == FZN_MEND_TAKEN && s->mending == TAUGHT)
		for (k = 0; k < 8u; k++) {
			memset(&t, 0, sizeof(t));
			if (fzn_node_journal_pull(&here, ask, &other, reply, sizeof(reply), &t) != FZN_EXCHANGE_OK || !t.learned)
				break;
		}
	here.catching_up = 0;
	if (fzn_mend_state(state) == FZN_MEND_TAKEN || fzn_mend_state(state) == FZN_MEND_PUTTING)
		(void)fzn_mend_put_again(&m, &n, &lost);
	waiting();
}

/* WHAT IS LOST ASKED OF THE ONE THAT HAS IT, a few at a time from where it is. */
static void filled(void)
{
	uint8_t bytes[4u * FZN_RECORD_STORE_FILE_SLOT], buf[FZN_RECORD_MAX_LEN];
	fzn_journal_lost_t run, first;
	fzn_record_t rec;
	uint64_t n = 0, i, k;
	size_t len;
	int round;

	for (round = 0; round < 4; round++) {
		fzn_node_journal_t *const from = round & 1 ? &other : &holder;

		memset(&run, 0, sizeof(run));
		n = 0;
		while (fzn_node_journal_lost_next(&here, &run, &n))
			for (i = 0; i < n; i += 4u) {
				const fzn_journal_lost_t *row = fzn_journal_lost_of(&here.lost, run.key, run.stream, run.at + i);

				if (!row)
					continue;
				first = *row;
				for (len = 0, k = 0; k < 4u && i + k < n; k++) {
					if (fzn_record_store_get(&from->store, WHO, run.stream, first.seq + k, buf, sizeof(buf), &rec)
					    != FZN_RECORD_STORE_OK)
						break;
					bytes[len] = (uint8_t)(rec.len >> 8);
					bytes[len + 1u] = (uint8_t)rec.len;
					memcpy(bytes + len + 2u, rec.base, rec.len);
					len += 2u + rec.len;
				}
				if (len)
					(void)fzn_node_journal_fill(&here, &first, bytes, len, NULL, NULL);
			}
	}
}

/* A FEW WRITTEN: noted that they are about to be, and that they are on the disk. */
static void written(fzn_node_journal_t *nj, uint64_t many)
{
	uint8_t subject[FZN_SUBJECT_LEN], body[8];
	struct said s;
	uint64_t k;
	size_t i;

	for (k = 0; k < many * 2u; k++) {
		memset(&s, 0, sizeof(s));
		s.stream = (int)(k & 1u);
		s.word = ++next_word;
		s.alone = 1;
		for (i = 0; i < 8u; i++)
			body[i] = (uint8_t)(s.word >> (56u - 8u * i));
		memset(subject, 0, sizeof(subject));
		memcpy(subject, body, sizeof(body));
		(void)syscall(SYS_write, log_fd, &s, sizeof(s));
		if (fzn_node_journal_append_on(nj, WHO, STREAM[s.stream], &SIGN, (uint32_t)FZN_OBJECT_HOP, subject, body, sizeof(body),
		                               WAS + s.word, s.id)
		            == FZN_NODE_JOURNAL_OK
		    && fzn_node_journal_durable(nj, WHO, STREAM[s.stream])) {
			s.seq = fzn_node_journal_received(nj, WHO, STREAM[s.stream]);
			s.kept = 1;
			(void)syscall(SYS_write, log_fd, &s, sizeof(s));
		}
	}
}

static void let_go(uint64_t below)
{
	int i;

	for (i = 0; i < 2; i++) {
		const uint64_t to = fzn_node_journal_cut_point(&here, WHO, STREAM[i], below - 1u, UINT64_MAX);

		if (to > fzn_node_journal_base(&here, WHO, STREAM[i]))
			(void)fzn_node_journal_cut(&here, WHO, STREAM[i], to, NULL);
	}
}

static int stopped(void)
{
	int ok;

	while (fzn_node_journal_places_sync(&here, 1u))
		;
	ok = fzn_node_journal_places_save(&here, places_path, &SIGN, NULL) && fzn_node_journal_lost_save(&here);
	fzn_node_journal_close(&here);
	return ok;
}

/* THE START THAT IS STOPPED: everything a host does with these in its life. */
static void life(const struct scene *s)
{
	if (!opened(tried, 0))
		return;
	settled();
	mended(s);
	settled();
	written(&here, 2u);
	if (s->mending == NO_MENDING || s->mending == TAUGHT)
		filled();
	if (s->cut)
		let_go(s->cut);
	written(&here, 1u);
	settled();
	(void)stopped();
}

/* ---- a case made ------------------------------------------------------------ */

static int said_read(void)
{
	struct said s;
	size_t i;

	if (lseek(log_fd, 0, SEEK_SET) != 0)
		return 0;
	while (read(log_fd, &s, sizeof(s)) == (ssize_t)sizeof(s)) {
		for (i = 0; i < said_n && said[i].word != s.word; i++)
			;
		if (i == said_n && said_n++ == sizeof(said) / sizeof(said[0]))
			return 0;
		said[i] = s;
		if (s.word > next_word)
			next_word = s.word;
	}
	return ftruncate(log_fd, 0) == 0 && lseek(log_fd, 0, SEEK_SET) == 0;
}

static int follows(fzn_node_journal_t *nj, const char *dir)
{
	return fzn_node_journal_init(nj, dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	       && fzn_node_journal_follow_stream(nj, WHO, ACTS, NULL) == FZN_NODE_JOURNAL_OK
	       && fzn_node_journal_follow_stream(nj, WHO, LINES, NULL) == FZN_NODE_JOURNAL_OK;
}

static int scene_made(const struct scene *s)
{
	char path[700], first[260];
	fzn_mend_t m;
	size_t i, was;
	uint64_t k;
	int one;

	said_n = 0;
	next_word = 0;
	(void)snprintf(first, sizeof(first), "%.200s/first", base);
	if (!gone_whole(first) || !gone_whole(other_dir) || !gone_whole(holder_dir) || !opened(first, 0))
		return 0;
	written(&here, FEW);
	if (!said_read())
		return 0;
	for (i = 0; i < said_n; i++)
		said[i].alone = 0;
	if (s->mending != NO_MENDING) {
		m = mending();
		if (!fzn_mend_note(&m) || !stopped())
			return 0;
		/* THE OTHER LINE, of a host with the same key. */
		(void)snprintf(path, sizeof(path), "%s/records", first);
		if (!copied(path, other_dir) || !opened(first, 0))
			return 0;
		written(&here, ALONE);
		if (!said_read())
			return 0;
	}
	if (!stopped())
		return 0;
	(void)snprintf(path, sizeof(path), "%s/records", first);
	if (!copied(path, holder_dir) || !follows(&holder, holder_dir))
		return 0;
	if (s->mending != NO_MENDING) {
		was = said_n;
		if (!follows(&other, other_dir))
			return 0;
		written(&other, 2u);
		if (!said_read())
			return 0;
		for (i = was; i < said_n; i++)
			said[i].others = 1;
		if (!opened(first, 0))
			return 0;
		m = mending();
		if (!fzn_mend_fork(&m) || !stopped())
			return 0;
	}
	for (one = 0; one < 2; one++) {
		if (s->what == NOTHING || (s->stream != 2 && s->stream != one))
			continue;
		(void)snprintf(path, sizeof(path), "%s/records", first);
		if (s->what == FILE_GONE) {
			char file[800];

			stream_file(file, sizeof(file), path, one);
			if (syscall(SYS_unlink, file) != 0)
				return 0;
		}
		for (k = s->at; s->what != FILE_GONE && k < s->at + s->many; k++)
			if (!broken_in(path, one, k, s->what == NO_SLOT || (k & 1u && s->many > 2u)))
				return 0;
		for (i = 0; i < said_n; i++)
			if (said[i].stream == one && !said[i].others && said[i].seq >= s->at
			    && said[i].seq < s->at + (s->what == OLDER_BUILD && s->many < 2u ? 2u : s->many))
				said[i].may_be_lost = 1;
	}
	if (s->what == OLDER_BUILD) {
		/* SAID TO BE LOST, which such a build cannot read, and written over. */
		if (!opened(first, 0))
			return 0;
		settled();
		if (!stopped() || !broken_in(path, 0, s->at, 1) || !broken_in(path, 1, s->at, 1) || !opened(first, 1))
			return 0;
		written(&here, 2u);
		fzn_node_journal_close(&here);
		if (!said_read())
			return 0;
	}
	if (s->aside) {
		if (!opened(first, 0) || fzn_mend_state(state) != FZN_MEND_TAKEN)
			return 0;
		fzn_node_journal_close(&here);
		(void)snprintf(path, sizeof(path), "%s/%s", first, FZN_MEND_ASIDE);
		if (!broken_in(path, 0, s->aside, 0) || !broken_in(path, 1, s->aside, 1))
			return 0;
		for (i = 0; i < said_n; i++)
			said[i].may_be_lost |= !said[i].others && said[i].seq == s->aside;
	}
	(void)snprintf(path, sizeof(path), "%s/followed", first);
	if (s->no_place && syscall(SYS_unlink, path) != 0)
		return 0;
	return 1;
}

/* ---- what must hold --------------------------------------------------------- */

static uint64_t word_of(fzn_record_t rec)
{
	uint64_t word = 0;
	size_t i;

	for (i = 0; i < 8u && fzn_record_body_len(rec) == 8u; i++)
		word = word << 8 | fzn_record_body(rec)[i];
	return word;
}

/* THE HOST AS IT IS NOW. `whole`: after another device has given what it had. */
static int held(const struct scene *s, int whole)
{
	static unsigned hits[1024], lost[1024], unasked[1024];
	uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN], act[FZN_SUBJECT_LEN], head[FZN_RECORD_ID_LEN];
	size_t i, listed = 0, seen = 0;
	int one, ok = 1;

	memset(hits, 0, sizeof(hits));
	memset(lost, 0, sizeof(lost));
	memset(unasked, 0, sizeof(unasked));
	for (one = 0; one < 2; one++) {
		const uint64_t from = fzn_node_journal_base(&here, WHO, STREAM[one]), to = fzn_node_journal_received(&here, WHO, STREAM[one]);
		uint64_t seq, was;
		int read = 1, proves = 1, chained = 1, never_reused = 1, is_listed = 1;
		fzn_record_t rec;

		if (from == 1u)
			memset(id, 0, sizeof(id));
		else if (!fzn_node_journal_id_at(&here, WHO, STREAM[one], from - 1u, id))
			memcpy(id, FZN_RECORD_ID_UNKNOWN, sizeof(id));
		for (seq = from; seq <= to && read; seq++) {
			if (!(read = fzn_node_journal_read(&here, WHO, STREAM[one], seq, buf, sizeof(buf), &rec) == FZN_RECORD_STORE_OK))
				break;
			proves &= fzn_record_verify(rec, &SIGN) == FZN_RECORD_OK;
			chained &= fzn_record_links(id, rec);
			(void)fzn_record_id(rec, &HASH, id);
			for (i = 0; i < said_n; i++) {
				if (said[i].stream != one)
					continue;
				if (!fzn_record_nothing(rec) && said[i].word == word_of(rec))
					hits[i]++;
				if (fzn_record_nothing(rec) == FZN_RECORD_LOST && said[i].seq == seq
				    && (!said[i].others || memcmp(said[i].id, id, sizeof(id)) == 0))
					lost[i]++;
				if (fzn_record_nothing(rec) == FZN_RECORD_GONE && fzn_record_gone_read(rec, &was, act) && said[i].seq == was
				    && !said[i].others)
					lost[i]++;
				if (said[i].kept && said[i].seq == seq && s->mending == NO_MENDING && s->what != OLDER_BUILD
				    && !fzn_record_id_unknown(id) && memcmp(said[i].id, id, sizeof(id)) != 0)
					never_reused = 0;
			}
			if (fzn_record_nothing(rec) == FZN_RECORD_LOST || fzn_record_nothing(rec) == FZN_RECORD_GONE) {
				const int asked = fzn_journal_lost_of(&here.lost, WHO, STREAM[one], seq) != NULL;

				is_listed &= asked || fzn_record_nothing(rec) == FZN_RECORD_GONE;
				seen += (size_t)asked;
				/* ONE GIVEN BACK stands at another number, and what said it was gone stays. */
				for (i = 0; i < said_n && !asked && fzn_record_gone_read(rec, &was, act); i++)
					unasked[i] |= said[i].stream == one && said[i].seq == was && !said[i].others;
			}
		}
		ok &= CHECK(read, "a record cannot be read and is not said to be lost");
		ok &= CHECK(proves, "a record does not prove");
		ok &= CHECK(chained, "a record does not follow the one before it, so no other device takes it");
		ok &= CHECK(never_reused, "a number is another record's than it was");
		ok &= CHECK(is_listed, "what is lost is on no list, and is asked of nobody");
	}
	for (i = 0; i < here.lost.n; i++)
		listed++;
	if (!CHECK(listed == seen, "what is listed as lost is not")) {
		ok = 0;
		for (i = 0; failures <= 40 && i < here.lost.n; i++)
			fprintf(stderr, "    listed: %lu %llu, was %llu%s\n", (unsigned long)here.lost.rows[i].stream,
			        (unsigned long long)here.lost.rows[i].at, (unsigned long long)here.lost.rows[i].seq,
			        here.lost.rows[i].gone ? ", gone" : "");
	}
	for (i = 0; i < said_n; i++) {
		const int let = said[i].kept && said[i].seq < fzn_node_journal_base(&here, WHO, STREAM[said[i].stream]) && !said[i].alone;

		if (!CHECK(hits[i] <= 1u, "a record is there twice")
		    || !CHECK(!unasked[i] || hits[i], "what is lost is on no list, and is asked of nobody")
		    || !CHECK(hits[i] || let || !said[i].kept || (said[i].others && s->mending == NOBODY)
		                      || ((said[i].may_be_lost || said[i].others) && lost[i] && !whole),
		              said[i].may_be_lost ? "a record that broke is neither there nor said to be lost" : "a record is gone with not a word")) {
			if (failures <= 40)
				fprintf(stderr, "    %s %llu, said to be %llu: %u times, lost %u\n", said[i].stream ? "line" : "act",
				        (unsigned long long)said[i].seq, (unsigned long long)said[i].word, hits[i], lost[i]);
			ok = 0;
		}
	}
	/* EVERY ACT that can be read, or could when it was let go, stands by this host's last. One given
	 * back with the next one lost still does once that is back too: nothing names it till then. */
	if (ok && CHECK(fzn_node_journal_head(&here, WHO, head), "no head"))
		for (i = 0; i < said_n; i++) {
			size_t b;

			if (said[i].stream != 0 || !said[i].kept || (said[i].may_be_lost && (!whole || !hits[i])) || (said[i].others && !hits[i]))
				continue;
			memset(act, 0, sizeof(act));
			for (b = 0; b < 8u; b++)
				act[b] = (uint8_t)(said[i].word >> (56u - 8u * b));
			if (!CHECK(fzn_node_journal_stands(&here, WHO, head, act), "an act that stood does not")) {
				if (failures <= 40)
					fprintf(stderr, "    act %llu\n", (unsigned long long)said[i].seq);
				return 0;
			}
		}
	return ok;
}

static uint64_t files_mix(void)
{
	static uint8_t buf[1u << 17];
	uint64_t h = 1u;
	char path[700];
	ssize_t n, i;
	int one, fd;

	for (one = 0; one < 2; one++) {
		stream_file(path, sizeof(path), records_dir, one);
		if ((fd = open(path, O_RDONLY)) < 0)
			return 0;
		while ((n = read(fd, buf, sizeof(buf))) > 0)
			for (i = 0; i < n; i++)
				h = (h ^ buf[i]) * 0x100000001b3ull;
		(void)close(fd);
	}
	return h;
}

/* ONE STOP: 1 while there is a write to stop at past it. */
static int one_stop(const struct scene *s, enum how how, unsigned long stop)
{
	const size_t made = said_n;
	uint64_t was;
	int status = 0, more = 0, ok;
	pid_t child;
	char first[260];

	(void)snprintf(first, sizeof(first), "%.200s/first", base);
	(void)snprintf(now_at, sizeof(now_at), "%s, %s %lu", s->name, HOW[how], stop);
	if (!CHECK(copied(first, tried) && gone_whole(backup_dir) && mkdir(backup_dir, 0700) == 0, "fixture: a copy"))
		return 0;
	next_word = 10000u;
again:
	if ((child = fork()) == 0) {
		disk.how = how == KILLED_TWICE ? KILLED : how;
		disk.stop = next_word == 10000u ? stop : 1u + mixed(stop) % 90u;
		disk.on = 1;
		life(s);
		_exit(disk.at >= stop && stop ? 7 : 0);
	}
	if (!CHECK(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) != 8,
	           "a file is moved into place before it is synced, or the start crashed"))
		return 0;
	if (how == KILLED_TWICE && next_word == 10000u && WEXITSTATUS(status) != 0) {
		next_word = 15000u;
		if (!CHECK(said_read(), "fixture: what was written before the first stop"))
			return 0;
		goto again;
	}
	more |= next_word == 15000u || WEXITSTATUS(status) != 0;
	next_word = 20000u;
	ok = CHECK(said_read(), "fixture: what was written") && CHECK(opened(tried, 0), "the next start fails");
	if (ok) {
		settled();
		mended(s);
		settled();
		written(&here, 1u);
		settled();
		ok = CHECK(said_read(), "fixture") && held(s, 0) && CHECK(stopped(), "it does not stop as it should");
	}
	if (ok) {
		was = files_mix();
		ok = CHECK(opened(tried, 0), "the start after that fails");
		settled();
		ok = ok && CHECK(!here.found_lost && !here.over && !here.bridge && fzn_mend_state(state) != FZN_MEND_TAKEN
		                         && fzn_mend_state(state) != FZN_MEND_TAKING
		                         && fzn_mend_state(state) != FZN_MEND_PUTTING,
		                 "a second start finds something to do still")
		     && held(s, 0) && CHECK(stopped() && files_mix() == was, "a second start writes something");
	}
	if (ok) {
		ok = CHECK(opened(tried, 0), "the start with another there fails");
		settled();
		filled();
		settled();
		ok = ok && CHECK(!here.lost.n, "another has what is lost, and it is not given back") && held(s, 1);
		(void)stopped();
	}
	said_n = made;
	return more;
}

int main(void)
{
	const char *const every = getenv("FZN_STOPS");
	unsigned long all = 0, some = every ? strtoul(every, NULL, 10) : 0u;
	char path[300];
	size_t i;
	int how;

	(void)snprintf(base, sizeof(base), "%.150s/fzn-journal-stop-XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(base)) {
		fprintf(stderr, "journal_stop_test: no scratch directory\n");
		return 1;
	}
	(void)snprintf(tried, sizeof(tried), "%.200s/tried", base);
	(void)snprintf(other_dir, sizeof(other_dir), "%.200s/other", base);
	(void)snprintf(holder_dir, sizeof(holder_dir), "%.200s/holder", base);
	(void)snprintf(backup_dir, sizeof(backup_dir), "%.190s/was", base);
	(void)snprintf(path, sizeof(path), "%.200s/log", base);
	log_fd = open(path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	(void)syscall(SYS_unlink, path);
	for (i = 0; i < N_SCENES; i++) {
		const unsigned long before = all;

		(void)snprintf(now_at, sizeof(now_at), "%s", SCENES[i].name);
		if (every && some >= 1000u && i != some - 1000u)
			continue;
		(void)mkdir(other_dir, 0700);
		if (!CHECK(log_fd >= 0 && scene_made(&SCENES[i]), "fixture: a store"))
			continue;
		(void)mkdir(other_dir, 0700);
		for (how = 0; how < HOWS; how++) {
			unsigned long stop, step = every ? 1u : 101u;

			for (stop = every ? 1u : 1u + (i * 5u + (size_t)how * 3u) % step; one_stop(&SCENES[i], (enum how)how, stop); stop += step)
				all++;
		}
		if (every)
			fprintf(stderr, "%s: %lu stops, %d of %d checks failed\n", SCENES[i].name, all - before, failures, checks);
		fzn_node_journal_close(&other);
		fzn_node_journal_close(&holder);
	}
	fzn_journal_places_free(&places);
	CHECK(gone_whole(base), "the scratch directory would not go");
	if (failures) {
		fprintf(stderr, "journal_stop_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("journal_stop_test: all %d checks passed, over %lu stops\n", checks, all);
	return 0;
}
