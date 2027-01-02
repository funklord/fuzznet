/* Tests for node/journal_place.c and what node/journal.c makes of it: a start that reads
 * what is new, sec 2178.
 *
 * WHAT A START COSTS IS COUNTED, in records read and signatures checked, not timed. Every
 * case is a store on disk closed and opened again, with something done to it between:
 * nothing, records added, an earlier copy put back, a mending by a build that knows
 * nothing of places, a byte changed, a record gone, a stop half way through reading again.
 *
 * THE SCRATCH IS NAMED AND REMOVED BY NAME, and a directory that will not go fails the
 * suite.
 */

#define _GNU_SOURCE /* mkdtemp, utimensat, AT_EMPTY_PATH */

#include "../journal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

/* THE KERNEL'S 64-BIT TIME on a 32-bit system, which `struct timespec` is there, sec 2327. */
#if defined(SYS_clock_gettime64)
#define CLOCK_SYSCALL SYS_clock_gettime64
#else
#define CLOCK_SYSCALL SYS_clock_gettime
#endif

static int failures;
static int checks;

#define CHECK(cond, what)                                                                          \
	do {                                                                                       \
		checks++;                                                                          \
		if (!(cond)) {                                                                     \
			failures++;                                                                \
			fprintf(stderr, "  FAIL journal_place_test.c:%d: %s\n", __LINE__, what);   \
		}                                                                                  \
	} while (0)

#define LINES 3u /* the stream read again in steps */
#define ACTS 4u  /* one that is not */
#define MANY 300u

/* WHAT THE KERNEL SAYS, changed for a case: this program's own `fstat` and `clock_gettime`
 * stand before the C library's. `times_of` has each file's times cut to whole seconds, or
 * its first ones given for ever, as a medium that lost a byte moves none; `clock_moved`
 * seconds are taken off the clock. */
static enum { TIMES_TRUE, TIMES_SECONDS, TIMES_KEPT } times_of;
static long clock_moved;
static struct { ino_t inode; struct timespec m, c; } kept_time[8];
static size_t kept_n;

int fstat(int fd, struct stat *st)
{
	size_t i;

	if (fstatat(fd, "", st, AT_EMPTY_PATH) != 0)
		return -1;
	if (times_of == TIMES_SECONDS)
		st->st_mtim.tv_nsec = st->st_ctim.tv_nsec = 0;
	for (i = 0; times_of == TIMES_KEPT && i < kept_n; i++)
		if (kept_time[i].inode == st->st_ino) {
			st->st_mtim = kept_time[i].m;
			st->st_ctim = kept_time[i].c;
		}
	return 0;
}

int clock_gettime(clockid_t which, struct timespec *t)
{
	const int r = (int)syscall(CLOCK_SYSCALL, which, t);

	if (r == 0 && which == CLOCK_REALTIME)
		t->tv_sec -= clock_moved;
	return r;
}

static unsigned long waits;

int nanosleep(const struct timespec *t, struct timespec *left)
{
	waits++;
#if defined(SYS_clock_nanosleep_time64)
	return (int)syscall(SYS_clock_nanosleep_time64, CLOCK_MONOTONIC, 0, t, left);
#else
	return (int)syscall(SYS_nanosleep, t, left);
#endif
}

static unsigned long verified, change_at; /* ACTS' file changed at that many, 0 for never */
static int changed_acts(void);
static uint8_t signing_as;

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
	mac(sig, signing_as, msg, len);
	return 1;
}

static int stub_verify(void *ctx, const uint8_t pk[FZN_PUBKEY_LEN], const uint8_t *msg, size_t len,
                       const uint8_t sig[FZN_SIG_LEN])
{
	uint8_t want[FZN_SIG_LEN];

	(void)ctx;
	if (++verified == change_at)
		(void)changed_acts();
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

static char dir[128], place[200], losing[200], path[2][400];
static const uint8_t WHO[FZN_PUBKEY_LEN] = { 0x41, 1, 2, 3 };

/* ONE ROW, the lines' base, or none. */
static uint8_t base_subject[2][FZN_PUBKEY_LEN], base_bytes[2][64];
static size_t base_len[2], base_n;

static int base_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out, size_t cap,
                     size_t *len)
{
	size_t i;

	(void)ctx;
	(void)slot;
	for (i = 0; i < base_n; i++)
		if (memcmp(base_subject[i], subject, FZN_PUBKEY_LEN) == 0 && base_len[i] <= cap) {
			memcpy(out, base_bytes[i], base_len[i]);
			*len = base_len[i];
			return 1;
		}
	return 0;
}

static int base_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, const uint8_t *bytes, size_t len)
{
	size_t i;

	(void)ctx;
	(void)slot;
	for (i = 0; i < base_n && memcmp(base_subject[i], subject, FZN_PUBKEY_LEN) != 0; i++)
		;
	if (i == 2u || len > sizeof(base_bytes[0]))
		return 0;
	base_n += i == base_n;
	memcpy(base_subject[i], subject, FZN_PUBKEY_LEN);
	memcpy(base_bytes[i], bytes, len);
	base_len[i] = len;
	return 1;
}

static const fzn_persist_ops_t KEEP = { base_load, base_save, NULL, NULL, NULL, NULL, NULL };

static fzn_node_journal_t nj;
static fzn_journal_places_t places;
static int refusing;
static uint64_t today = 1000000u; /* seconds, as the caller says them */
static const uint8_t *own;        /* whose streams are this host's, NULL for nobody's */

/* A RECORD THE DISK FAILS TO READ, its number or 0: this program's own `pread`. */
static uint64_t unread;

ssize_t pread(int fd, void *out, size_t len, off_t at)
{
	if (unread && fd == nj.file.fd && nj.file.stream == ACTS && (uint64_t)at / FZN_RECORD_STORE_FILE_SLOT + 1u == unread) {
		errno = EIO;
		return -1;
	}
	return syscall(SYS_pread64, fd, out, len, at);
}

/* THE WRITES to this store's files: how many more are done before the disk takes none, below 0 for all; and
 * one below `under` while one above it is not on the disk yet. */
static long writes_left = -1;
static uint64_t under;
static int unsynced_above, too_soon;

ssize_t pwrite(int fd, const void *in, size_t len, off_t at)
{
	if (fd == nj.file.fd) {
		if (!writes_left) {
			errno = EIO;
			return -1;
		}
		writes_left -= writes_left > 0;
		if (under && (uint64_t)at / FZN_RECORD_STORE_FILE_SLOT >= under)
			unsynced_above = 1;
		else if (under)
			too_soon |= unsynced_above;
	}
	return syscall(SYS_pwrite64, fd, in, len, at);
}

int fsync(int fd)
{
	if (fd == nj.file.fd)
		unsynced_above = 0;
	return (int)syscall(SYS_fsync, fd);
}

static int refuse(void *ctx, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq,
                  const uint8_t id[FZN_RECORD_ID_LEN])
{
	(void)ctx;
	(void)issuer;
	(void)stream;
	(void)id;
	return seq == 200u;
}

static uint64_t parted_after;

static int parted(void *ctx, uint32_t stream, uint64_t after)
{
	(void)ctx;
	(void)stream;
	parted_after = after;
	return 1;
}

/* A START: the journal opened, its places taken in where `placed`, both streams followed. */
static int started(int placed)
{
	signing_as = WHO[0];
	fzn_journal_places_free(&places);
	if (fzn_node_journal_init(&nj, dir, &SIGN, &HASH) != FZN_NODE_JOURNAL_OK)
		return 0;
	nj.keep = &KEEP;
	nj.now_s = today;
	nj.own = own;
	nj.own_sign = own ? &SIGN : NULL;
	nj.parted = parted;
	verified = 0;
	if (placed) {
		(void)fzn_journal_places_load(&places, place, WHO, &SIGN, &HASH);
		nj.places = &places;
		nj.places_path = place;
		nj.steps_stream = LINES;
		nj.lost_path = losing;
		(void)fzn_journal_lost_load(&nj.lost, losing, WHO, &SIGN, &HASH);
	}
	if (refusing)
		nj.journal.refuse = refuse;
	return fzn_node_journal_follow_stream(&nj, WHO, LINES, NULL) == FZN_NODE_JOURNAL_OK
	       && fzn_node_journal_follow_stream(&nj, WHO, ACTS, NULL) == FZN_NODE_JOURNAL_OK;
}

static int stopped(int saving)
{
	int ok;

	while (saving && fzn_node_journal_places_sync(&nj, 1u))
		;
	ok = !saving || (fzn_node_journal_places_save(&nj, place, &SIGN, NULL) && fzn_node_journal_lost_save(&nj));

	fzn_node_journal_close(&nj);
	return ok;
}

static uint64_t held(uint32_t stream)
{
	return fzn_node_journal_received(&nj, WHO, stream);
}

#define THEN 1700000000000u /* when what is here was written, milliseconds */
static uint64_t clock_ms = THEN;

static int added(uint32_t stream, size_t n, uint8_t word)
{
	uint8_t subject[FZN_SUBJECT_LEN];

	memset(subject, word, sizeof(subject));
	while (n--)
		if (fzn_node_journal_append_on(&nj, WHO, stream, &SIGN, 9u, subject, &word, 1u, clock_ms, NULL)
		    != FZN_NODE_JOURNAL_OK)
			return 0;
	return 1;
}

static void nothing(void)
{
	(void)unlink(path[0]);
	(void)unlink(path[1]);
	(void)unlink(place);
	(void)unlink(losing);
	base_n = 0;
	refusing = 0;
	own = NULL;
}

/* A NEW STORE of `n` records on each stream, stopped as asked. */
static int store_of(size_t n)
{
	nothing();
	return started(1) && added(LINES, n, 1u) && added(ACTS, n, 1u) && stopped(1);
}

static int copied(const char *from, const char *to)
{
	static uint8_t buf[1u << 20];
	FILE *f = fopen(from, "rb"), *g = f ? fopen(to, "wb") : NULL;
	size_t n = f ? fread(buf, 1u, sizeof(buf), f) : 0u;
	int ok = g && n && n < sizeof(buf) && fwrite(buf, 1u, n, g) == n;

	if (f)
		(void)fclose(f);
	return (g ? fclose(g) == 0 : 0) && ok;
}

/* RECORD `seq` CHANGED BY A HAND that puts the file's own time back, or taken out. */
static int changed(const char *file, uint64_t seq, int gone)
{
	const off_t at = (off_t)((seq - 1u) * FZN_RECORD_STORE_FILE_SLOT);
	const uint8_t none[2] = { 0, 0 };
	struct timespec times[2];
	struct stat st;
	uint8_t b = 0;
	int fd = open(file, O_RDWR), ok;

	if (fd < 0 || fstat(fd, &st) != 0)
		return 0;
	times[0] = st.st_atim;
	times[1] = st.st_mtim;
	if (gone) {
		ok = pwrite(fd, none, 2u, at) == 2;
	} else {
		ok = pread(fd, &b, 1u, at + 2 + 140) == 1;
		b ^= 1u;
		ok = ok && pwrite(fd, &b, 1u, at + 2 + 140) == 1;
	}
	return futimens(fd, times) == 0 && close(fd) == 0 && ok;
}

/* READ AGAIN TO THE END: how many steps, 0 for one that did more than its part. */
static size_t read_again(size_t most, fzn_node_journal_broken_t *b, int *broke)
{
	size_t steps = 0, left;
	int one;

	*broke = 0;
	do {
		const unsigned long before = verified;

		left = fzn_node_journal_again_step(&nj, most, b, &one);
		*broke += one;
		if (verified - before > most || ++steps > 100000u)
			return 0;
	} while (left && !one);
	return steps;
}

/* A START WITH NOTHING NEW reads two records, the last of each stream, and one with five
 * new reads the five. */
static void test_what_is_new_and_no_more(void)
{
	fzn_node_journal_broken_t b;
	int broke = 0;

	CHECK(store_of(MANY), "fixture: a store of two streams");
	CHECK(started(1) && held(LINES) == MANY && held(ACTS) == MANY && nj.stood == 2u, "a stream did not stand where it was");
	CHECK(nj.replayed == 0u && verified == 3u, "a start with nothing new read more than each stream's last record");
	CHECK(!fzn_node_journal_again(&nj, WHO, LINES) && fzn_node_journal_again_step(&nj, 64u, &b, &broke) == 0u,
	      "a file that nobody touched is read again");
	CHECK(added(LINES, 5u, 2u) && held(LINES) == MANY + 5u && stopped(1), "nothing could be added to a stream from its place");
	CHECK(started(1) && nj.replayed == 0u && held(LINES) == MANY + 5u, "what was added was not in the next place");

	/* A KILL: five more, and no place saved of them. */
	CHECK(added(LINES, 5u, 3u) && added(ACTS, 5u, 3u) && stopped(0), "fixture: killed");
	CHECK(started(1) && held(LINES) == MANY + 10u && held(ACTS) == MANY + 5u, "what came before a kill is not held");
	CHECK(nj.replayed == 5u + MANY + 5u, "the lines were not taken from their place, or the acts were though their file changed");
	CHECK(fzn_node_journal_again(&nj, WHO, LINES) && !fzn_node_journal_again(&nj, WHO, ACTS), "which stream is read again");
	CHECK(read_again(64u, &b, &broke) >= MANY / 64u && !broke && held(LINES) == MANY + 10u,
	      "it was not read again in steps, or something of it did not prove");
	CHECK(stopped(1) && started(1) && nj.replayed == 0u && !fzn_node_journal_again(&nj, WHO, LINES),
	      "read through, it is read again at the next start");
	CHECK(stopped(0) && started(0) && held(LINES) == MANY + 10u && held(ACTS) == MANY + 5u, "read whole, the streams end elsewhere");
	(void)stopped(0);
	CHECK(store_of(FZN_NODE_JOURNAL_PLACE_LEAST - 1u) && started(1) && places.n == 0u
	              && nj.replayed == 2u * (FZN_NODE_JOURNAL_PLACE_LEAST - 1u),
	      "a short stream has a place");
	(void)stopped(0);
}

/* PUT BACK FROM A BACKUP: the store of an earlier day, with the places of that day, with
 * later ones, or under what is newer. */
static void test_a_backup_put_back(void)
{
	char was[2][sizeof(path[0]) + 8u], was_place[sizeof(place) + 8u];
	fzn_node_journal_broken_t b;
	int broke = 0;
	size_t i;

	CHECK(store_of(200u), "fixture: the day of the backup");
	(void)snprintf(was_place, sizeof(was_place), "%s.was", place);
	for (i = 0; i < 2u; i++) {
		(void)snprintf(was[i], sizeof(was[i]), "%.399s.was", path[i]);
		CHECK(copied(path[i], was[i]), "fixture: the backup's stream");
	}
	CHECK(copied(place, was_place), "fixture: the backup's places");
	CHECK(started(1) && added(LINES, 100u, 2u) && added(ACTS, 100u, 2u) && stopped(1), "fixture: a hundred since");

	CHECK(copied(was[0], path[0]) && copied(was[1], path[1]), "fixture: the streams put back");
	CHECK(started(1) && nj.stood == 0u && nj.replayed == 400u && held(LINES) == 200u && held(ACTS) == 200u,
	      "a stream put back was taken to go to where a later one did");
	(void)stopped(0);

	CHECK(copied(was_place, place) && copied(was[0], path[0]) && copied(was[1], path[1]), "fixture: all of it put back");
	CHECK(started(1) && held(LINES) == 200u && held(ACTS) == 200u && nj.replayed == 200u
	              && fzn_node_journal_again(&nj, WHO, LINES),
	      "a file put back passed for the one that was read through");
	CHECK(read_again(50u, &b, &broke) && !broke && held(LINES) == 200u, "a backup whole and right did not prove");

	/* ON FROM THERE otherwise than before, and the later place put under it. */
	CHECK(added(LINES, 150u, 7u) && stopped(0) && store_of(1u), "fixture: another line");
	CHECK(started(1) && added(LINES, 299u, 1u) && stopped(1) && copied(place, was_place), "fixture: a later place");
	CHECK(copied(was[0], path[0]) && started(0) && added(LINES, 150u, 7u) && stopped(0), "fixture: another history");
	CHECK(started(1) && nj.stood == 0u && held(LINES) == 350u, "a stream that went another way was taken from the old place");
	(void)stopped(0);
	for (i = 0; i < 2u; i++)
		(void)unlink(was[i]);
	(void)unlink(was_place);
}

static uint64_t told_after;

static int told_back(void *ctx, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream, uint64_t after)
{
	(void)ctx;
	(void)key;
	told_after = after;
	return stream != LINES;
}

/* AN OLDER BUILD BETWEEN, which keeps no places: it adds, cuts, and mends a fork by taking
 * back and writing others under the same numbers. */
static void test_an_older_build_between(void)
{
	fzn_node_journal_broken_t b;
	uint8_t head[FZN_RECORD_ID_LEN];
	const fzn_journal_entry_t *e;
	int broke = 0;

	CHECK(store_of(MANY) && started(0) && added(LINES, 20u, 2u) && stopped(0), "fixture: an older build added");
	CHECK(started(1) && held(LINES) == MANY + 20u && nj.replayed == 20u && read_again(64u, &b, &broke) && !broke,
	      "what an older build added is not held");
	CHECK(stopped(1) && started(0) && fzn_node_journal_cut(&nj, WHO, LINES, 101u, NULL) == FZN_NODE_JOURNAL_OK
	              && stopped(0),
	      "fixture: an older build cut");
	CHECK(started(1) && held(LINES) == MANY + 20u && fzn_node_journal_again(&nj, WHO, LINES) && read_again(64u, &b, &broke)
	              && !broke && held(LINES) == MANY + 20u,
	      "a stream cut meanwhile did not prove from its base");
	CHECK(stopped(1) && started(1) && nj.stood == 2u && nj.replayed == 0u, "a stream cut has no place");
	(void)stopped(1);

	/* WHO KEEPS A PLACE IN IT is told before anything goes, and may refuse it (sec 2184). */
	CHECK(started(0), "fixture: started");
	nj.taking_back = told_back;
	told_after = 0u;
	CHECK(fzn_node_journal_take_back(&nj, WHO, LINES, 250u) == FZN_NODE_JOURNAL_STORE && told_after == 250u
	              && held(LINES) == MANY + 20u,
	      "a stream is taken back before who reads it has written that down");
	nj.taking_back = NULL;
	CHECK(fzn_node_journal_take_back(&nj, WHO, LINES, 250u) == FZN_NODE_JOURNAL_OK
	              && added(LINES, 70u, 5u) && held(LINES) == MANY + 20u && (e = fzn_journal_entry(&nj.journal, WHO, LINES)) != NULL,
	      "fixture: an older build mended");
	memcpy(head, fzn_journal_entry(&nj.journal, WHO, LINES)->head, sizeof(head));
	CHECK(stopped(0) && started(1) && nj.stood == 1u && held(LINES) == MANY + 20u
	              && memcmp(fzn_journal_entry(&nj.journal, WHO, LINES)->head, head, sizeof(head)) == 0,
	      "records put in the others' place were taken for them");
	(void)stopped(1);

	/* A BASE PUT BACK to before the cut, as an older table of them is: nothing is above it. */
	CHECK(store_of(MANY) && started(1) && fzn_node_journal_cut(&nj, WHO, LINES, 101u, NULL) == FZN_NODE_JOURNAL_OK
	              && stopped(1),
	      "fixture: cut, and its place saved");
	base_n = 0;
	CHECK(started(1) && held(LINES) == 0u && nj.stood == 1u, "a stream was taken from its place over records that were cut");
	(void)stopped(0);
	CHECK(store_of(MANY), "fixture: a store again");

	/* ALL OF IT CUT but what came after the place. */
	CHECK(started(0) && added(LINES, 10u, 6u) && fzn_node_journal_cut(&nj, WHO, LINES, MANY + 5u, NULL) == FZN_NODE_JOURNAL_OK
	              && stopped(0) && started(1) && held(LINES) == MANY + 10u && !fzn_node_journal_again(&nj, WHO, LINES),
	      "a stream cut past its place does not start from its base");
	(void)stopped(0);
}

/* A RECORD CHANGED, OR GONE, under the place: no reader is given it, and the stream goes
 * back to before it, as a start that reads all has it. */
static void test_a_record_changed(void)
{
	uint8_t buf[FZN_RECORD_MAX_LEN];
	fzn_node_journal_broken_t b;
	size_t unknown = 0;
	fzn_record_t rec;
	int gone, broke = 0, seen = 0, k;

	/* AT ONCE AFTER THE SAVE, twenty times over: a file system's clock moves some
	 * milliseconds at a time, and the change must have a later time than the save. */
	for (k = 0; k < 20; k++)
		seen += store_of(MANY) && changed(path[1], 120u, 0) && started(1) && held(ACTS) == 119u && stopped(0);
	CHECK(seen == 20, "a record changed right after the save was not seen");
	for (gone = 0; gone < 2; gone++) {
		CHECK(store_of(MANY) && changed(path[0], 120u, gone) && changed(path[1], 120u, gone), "fixture: a hand in the store");
		CHECK(started(1) && held(ACTS) == 119u, "a stream read from its place though its file was changed");
		CHECK(held(LINES) == MANY && fzn_node_journal_again(&nj, WHO, LINES), "the lines are not read again");
		CHECK(fzn_node_journal_read(&nj, WHO, LINES, 120u, buf, sizeof(buf), &rec) != FZN_RECORD_STORE_OK
		              && fzn_node_journal_read(&nj, WHO, LINES, 121u, buf, sizeof(buf), &rec) == FZN_RECORD_STORE_OK,
		      "a reader was given a record changed on disk, or not one beside it");
		memset(&b, 0, sizeof(b));
		CHECK(read_again(64u, &b, &broke) && broke == 1 && b.seq == 120u && b.held == MANY && b.stream == LINES
		              && held(LINES) == 119u && fzn_node_journal_again_step(&nj, 64u, &b, &broke) == 0u && !broke,
		      "a record changed on disk is still counted held, or was not said");
		CHECK(added(LINES, 1u, 8u) && held(LINES) == 120u && stopped(1) && started(1) && held(LINES) == 120u
		              && !fzn_node_journal_again(&nj, WHO, LINES),
		      "the stream does not go on from the record before it");
		(void)stopped(0);
	}

	/* CHANGED WHILE A HOST RAN, and nothing came to that stream: not said to be read. */
	CHECK(store_of(MANY) && started(1) && changed(path[0], 120u, 0)
	              && fzn_node_journal_places_save(&nj, place, &SIGN, &unknown) && unknown == 1u && stopped(1),
	      "a file changed by another was said to be as it was read");
	CHECK(started(1) && fzn_node_journal_again(&nj, WHO, LINES) && read_again(64u, &b, &broke) && broke == 1
	              && held(LINES) == 119u,
	      "a change made while a host ran is not found at the next start");
	(void)stopped(0);

	/* THE BASE'S OWN RECORD: back to nothing above the base. */
	CHECK(store_of(MANY) && changed(path[0], 1u, 0) && started(1) && read_again(64u, &b, &broke) && broke == 1
	              && b.seq == 1u && held(LINES) == 0u && added(LINES, 1u, 1u),
	      "a stream whose first record was changed does not go back to its start");
	(void)stopped(0);
}

/* STOPPED IN THE MIDDLE, of reading again or of saving; cut or taken back meanwhile; and
 * while records may be refused. */
static void test_a_stop_in_the_middle(void)
{
	static uint8_t file[4096];
	fzn_node_journal_broken_t b;
	size_t n = 0, i, unknown = 0;
	int broke = 0;
	FILE *f;

	CHECK(store_of(MANY) && started(1) && added(LINES, 1u, 2u) && stopped(0) && changed(path[0], 250u, 0) && started(1),
	      "fixture: killed, and a record changed");
	CHECK(fzn_node_journal_again_step(&nj, 100u, &b, &broke) == 1u && !broke
	              && fzn_node_journal_places_save(&nj, place, &SIGN, &unknown) && unknown == 1u && stopped(0),
	      "half read again, it was saved as read");
	CHECK(started(1) && held(LINES) == MANY + 1u && read_again(100u, &b, &broke) && broke == 1 && b.seq == 250u,
	      "stopped half way, the rest was not read at the next start");
	(void)stopped(0);

	/* THE FILE OF PLACES cut short anywhere, a byte of it changed, or another's. */
	CHECK(store_of(MANY) && (f = fopen(place, "rb")) != NULL, "fixture: places");
	n = fread(file, 1u, sizeof(file), f);
	(void)fclose(f);
	for (i = 0; i < n + 40u; i++) {
		const size_t len = i < n ? i : n;

		if (i >= n)
			file[(i - n) * 7u] ^= 1u;
		if ((f = fopen(place, "wb")) != NULL) {
			(void)fwrite(file, 1u, len, f);
			(void)fclose(f);
		}
		if (fzn_journal_places_load(&places, place, WHO, &SIGN, &HASH))
			break;
		if (i >= n)
			file[(i - n) * 7u] ^= 1u;
	}
	CHECK(n > 200u && i == n + 40u, "places cut short, or with a byte changed, were taken");
	CHECK(started(1) && nj.replayed == 2u * MANY && held(LINES) == MANY && held(ACTS) == MANY,
	      "with no places to go by, not every record was read");
	signing_as = 0x99;
	CHECK(fzn_node_journal_places_save(&nj, place, &SIGN, NULL) && stopped(0) && started(1) && nj.stood == 0u,
	      "places signed by another were taken");
	(void)stopped(0);

	/* CUT, and TAKEN BACK, half way through reading again. */
	CHECK(store_of(MANY) && started(1) && added(LINES, 1u, 2u) && stopped(0) && started(1)
	              && fzn_node_journal_again_step(&nj, 50u, &b, &broke) == 1u
	              && fzn_node_journal_cut(&nj, WHO, LINES, 150u, NULL) == FZN_NODE_JOURNAL_OK
	              && fzn_node_journal_again_step(&nj, 10u, &b, &broke) == 1u && !broke
	              && fzn_node_journal_take_back(&nj, WHO, LINES, 200u) == FZN_NODE_JOURNAL_OK
	              && added(LINES, 100u, 9u) && read_again(64u, &b, &broke) && !broke && held(LINES) == MANY,
	      "a stream cut and taken back while it was read again did not prove");
	(void)stopped(0);

	/* AND WHAT STAYED IS STILL READ, a record changed there given to no reader. */
	{
		uint8_t buf[FZN_RECORD_MAX_LEN];
		fzn_record_t rec;

		CHECK(store_of(MANY) && started(1) && added(LINES, 1u, 2u) && stopped(0) && changed(path[0], 120u, 0) && started(1)
		              && fzn_node_journal_take_back(&nj, WHO, LINES, 200u) == FZN_NODE_JOURNAL_OK
		              && fzn_node_journal_read(&nj, WHO, LINES, 120u, buf, sizeof(buf), &rec) != FZN_RECORD_STORE_OK
		              && read_again(64u, &b, &broke) && broke == 1 && b.seq == 120u,
		      "a stream taken back while it was read again was taken as read");
	}
	(void)stopped(0);

	/* AS A TAKING BACK SAVES THEM, before a slot is emptied, and stopped there. */
	CHECK(store_of(MANY) && started(1) && added(LINES, 1u, 2u) && stopped(0) && changed(path[0], 120u, 0) && started(1)
	              && fzn_journal_places_save(nj.places, place, &SIGN, &HASH) && stopped(0) && started(1)
	              && read_again(64u, &b, &broke) && broke == 1 && b.seq == 120u,
	      "a place saved while its stream was read again says that it was read");
	(void)stopped(0);

	CHECK(store_of(MANY), "fixture: a store again");
	refusing = 1;
	CHECK(started(1) && held(LINES) == 199u, "a record to be refused was taken from the place");
	(void)stopped(0);
	refusing = 0;
}

static int changed_acts(void)
{
	return changed(path[1], 120u, 0);
}

/* A BYTE LOST BY THE MEDIUM: the file's times are as they were. */
static int rotted(const char *file, uint64_t seq)
{
	const off_t at = (off_t)((seq - 1u) * FZN_RECORD_STORE_FILE_SLOT) + 2 + 140;
	const int fd = open(file, O_RDWR);
	struct stat st;
	uint8_t b = 0;
	int ok = fd >= 0 && kept_n < 8u && fstatat(fd, "", &st, AT_EMPTY_PATH) == 0;

	if (ok) {
		kept_time[kept_n].inode = st.st_ino;
		kept_time[kept_n].m = st.st_mtim;
		kept_time[kept_n++].c = st.st_ctim;
		times_of = TIMES_KEPT;
		ok = pread(fd, &b, 1u, at) == 1;
		b ^= 1u;
		ok = ok && pwrite(fd, &b, 1u, at) == 1;
	}
	return (fd < 0 || close(fd) == 0) && ok;
}

static void times_true(void)
{
	times_of = TIMES_TRUE;
	kept_n = 0;
	clock_moved = 0;
}

/* SLOWLY TO THE END: how many records, and what was broken of them; 0 for a step that
 * read more than its part. */
static size_t slowly(fzn_node_journal_broken_t *b, int *broke, size_t *streams)
{
	size_t all = 0, read, done;
	int one, on = 1;

	*broke = 0;
	*streams = 0;
	while (on && all < 100000u) {
		on = fzn_node_journal_slow_step(&nj, 8u, b, &one, &read, &done);
		*broke = one ? one : *broke;
		*streams += done;
		all += read;
		if (read > 8u)
			return 0;
	}
	return all;
}

/* WHAT NO TIME SAYS is found by reading each stream whole once in a while, a few records
 * at a time, over as many starts as it takes. */
static void test_a_medium_that_lost_a_byte(void)
{
	const uint64_t made = today;
	fzn_node_journal_broken_t b;
	size_t streams, n, k;
	int broke;

	CHECK(store_of(MANY) && started(1) && slowly(&b, &broke, &streams) == 0u, "streams read whole today are read again");
	CHECK(stopped(1) && rotted(path[0], 120u) && rotted(path[1], 200u) && started(1) && held(LINES) == MANY
	              && held(ACTS) == MANY && nj.replayed == 0u && nj.again == 0u,
	      "a start was made slow by what no time says");
	today = made + FZN_NODE_JOURNAL_WHOLE_S - 1u;
	nj.now_s = today;
	CHECK(slowly(&b, &broke, &streams) == 0u, "a stream is read whole before it is due");
	today++;
	nj.now_s = today;
	CHECK(slowly(&b, &broke, &streams) == 120u + 200u && broke == FZN_NODE_JOURNAL_BROKE && held(LINES) == 119u
	              && held(ACTS) == 199u,
	      "a byte lost by the medium was not found");
	CHECK(slowly(&b, &broke, &streams) == 0u, "streams read whole now are read again");
	(void)stopped(0);
	times_true();

	/* OVER SEVERAL STARTS, fifty records at each, and dated once it is at its end. */
	today = made;
	CHECK(store_of(MANY), "fixture: a store again");
	today = made + FZN_NODE_JOURNAL_WHOLE_S;
	for (k = 0, n = 0; k < 12u; k++) {
		size_t read = 0, done = 0;

		CHECK(started(1) && nj.replayed == 0u && fzn_node_journal_slow_step(&nj, 50u, &b, &broke, &read, &done) && !broke
		              && stopped(1),
		      "a reading was not gone on with");
		n += done;
	}
	CHECK(n == 2u && started(1) && slowly(&b, &broke, &streams) == 0u,
	      "two streams were not read whole over twelve starts");
	(void)stopped(0);

	/* THE CLOCK SET BACK a year: a date that far ahead is none. */
	today = made - 365u * 24u * 3600u > made ? 1u : made;
	nj.now_s = 0;
	CHECK(started(1) && (nj.now_s = 1u) && slowly(&b, &broke, &streams) == 2u * MANY && streams == 2u,
	      "streams dated by a clock since set back are never read whole");
	(void)stopped(0);

	/* A FILE NOT KNOWN, as another wrote it while a host ran, is once it was read whole. */
	today = made;
	CHECK(store_of(MANY) && started(1) && changed(path[1], 120u, 0) && changed(path[1], 120u, 0) && stopped(1),
	      "fixture: changed and changed back");
	today = made + FZN_NODE_JOURNAL_WHOLE_S;
	CHECK(started(1) && nj.replayed == MANY && stopped(1) && started(1) && nj.replayed == 0u,
	      "a file changed while a host ran was not read at the next start, or at every one after");
	(void)stopped(0);
	today = made;
}

/* TIMES THAT SAY NOTHING: whole seconds, and a clock set back behind the files. */
static void test_times_that_say_nothing(void)
{
	size_t unknown = 0, k, seen = 0;

	times_of = TIMES_SECONDS;
	for (k = 0; k < 20u; k++)
		seen += (size_t)(store_of(MANY) && changed(path[1], 120u, 0) && started(1) && held(ACTS) == 119u && stopped(0));
	CHECK(seen == 20u, "a record changed in the second of the save was not seen, where times are whole seconds");
	times_true();

	CHECK(store_of(MANY) && started(1) && added(LINES, 1u, 2u) && added(ACTS, 1u, 2u), "fixture: two streams moved");
	clock_moved = 3600;
	waits = 0;
	while (fzn_node_journal_places_sync(&nj, 1u))
		;
	CHECK(fzn_node_journal_places_save(&nj, place, &SIGN, &unknown) && unknown == 2u && places.n == 2u,
	      "with the clock an hour back the places were not saved, or a file's time ahead of it was believed");
	CHECK(waits == 0u, "it waited for a clock that will not get there");
	clock_moved = 0;
	CHECK(stopped(0) && started(1) && held(LINES) == MANY + 1u && held(ACTS) == MANY + 1u && nj.replayed == MANY + 1u
	              && fzn_node_journal_again(&nj, WHO, LINES),
	      "streams whose files are not known were not read again");
	(void)stopped(0);
}

/* STREAMS NEVER FOLLOWED BEFORE, each with a file made for it a moment ago and nothing in it. */
static void test_many_new_and_empty(void)
{
	uint8_t key[FZN_PUBKEY_LEN] = { 0 };
	char file[sizeof(path[0]) + 80u];
	size_t k, i, at, ok = 0;

	CHECK(store_of(MANY) && started(1), "fixture: a store");
	waits = 0;
	for (k = 0; k < 50u; k++) {
		key[0] = 0x77u;
		key[1] = (uint8_t)k;
		ok += fzn_node_journal_follow_stream(&nj, key, LINES, NULL) == FZN_NODE_JOURNAL_OK;
	}
	CHECK(ok == 50u, "fixture: fifty more followed");
	CHECK(waits == 0u, "a start waited for the clock at each device it had nothing of yet");
	(void)stopped(1);
	for (k = 0; k < 50u; k++) {
		key[1] = (uint8_t)k;
		at = (size_t)snprintf(file, sizeof(file), "%s/", dir);
		for (i = 0; i < sizeof(key); i++)
			at += (size_t)snprintf(file + at, sizeof(file) - at, "%02x", key[i]);
		(void)snprintf(file + at, sizeof(file) - at, "-%08lx.rec", (unsigned long)LINES);
		CHECK(unlink(file) == 0, "fixture: its file taken away");
	}
}

/* A SYNC WAITS FOR A DISK: as many a call as were asked, and what is not synced when the
 * places are saved is not said to be known. */
static void test_a_few_synced_at_a_time(void)
{
	size_t unknown = 0;

	CHECK(store_of(MANY) && started(1) && added(LINES, 1u, 2u) && added(ACTS, 1u, 2u)
	              && fzn_node_journal_places_sync(&nj, 1u) == 1u
	              && fzn_node_journal_places_save(&nj, place, &SIGN, &unknown) && unknown == 1u,
	      "one of two streams was synced, and both or neither said to be known");
	CHECK(stopped(0) && started(1) && held(LINES) == MANY + 1u && held(ACTS) == MANY + 1u && nj.stood >= 1u,
	      "a stream not synced in time is not held to its end");
	CHECK(stopped(1) && started(1), "fixture: again");
	CHECK(added(LINES, 1u, 2u) && fzn_node_journal_places_sync(&nj, 9u) == 0u && added(LINES, 1u, 2u)
	              && fzn_node_journal_places_save(&nj, place, &SIGN, &unknown) && unknown >= 1u
	              && fzn_journal_place_of(&places, WHO, LINES)->seq < held(LINES),
	      "a record that came after the sync was said to be on the disk");
	(void)stopped(0);
}

/* A STREAM FOLLOWED LATE, once the others were read, is read again as they were; and one
 * read whole has its file as it was when that began, not as it is at the first save. */
static void test_followed_late(void)
{
	fzn_node_journal_broken_t b;
	int broke = 0;

	CHECK(store_of(MANY) && changed(path[0], 120u, 0), "fixture: a store changed");
	signing_as = WHO[0];
	fzn_journal_places_free(&places);
	CHECK(fzn_node_journal_init(&nj, dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	              && fzn_journal_places_load(&places, place, WHO, &SIGN, &HASH) == 2u,
	      "fixture: a start");
	nj.keep = &KEEP;
	nj.places = &places;
	nj.steps_stream = LINES;
	CHECK(fzn_node_journal_again_step(&nj, 64u, &b, &broke) == 0u && nj.again == 0u, "fixture: nothing followed yet");
	CHECK(fzn_node_journal_follow_stream(&nj, WHO, LINES, NULL) == FZN_NODE_JOURNAL_OK && nj.again == 1u
	              && read_again(64u, &b, &broke) && broke && held(LINES) == 119u && nj.again == 0u,
	      "a stream followed late is not said to be read again");
	(void)stopped(0);

	CHECK(store_of(MANY) && unlink(place) == 0 && started(1) && nj.replayed == 2u * MANY && changed(path[1], 120u, 0)
	              && stopped(1) && started(1) && held(ACTS) == 119u,
	      "a file changed after it was read whole was said to be as it was read");
	(void)stopped(0);

	/* CHANGED BEHIND THE READING, which had passed that record. */
	CHECK(store_of(MANY) && unlink(place) == 0, "fixture: a store with no places");
	change_at = MANY + 200u;
	CHECK(started(1) && held(ACTS) == MANY, "fixture: read whole");
	change_at = 0;
	CHECK(stopped(1) && started(1) && held(ACTS) == 119u, "a file changed while it was read was said to be as it was read");
	(void)stopped(0);
}

/* RECORDS `seq` ON, `n` of them, of `file`, as another device sends them, given back: how many
 * were taken. */
static size_t given(const char *file, uint32_t stream, uint64_t seq, uint64_t n)
{
	uint8_t slot[FZN_RECORD_STORE_FILE_SLOT], sent[8u * FZN_RECORD_STORE_FILE_SLOT];
	const int fd = open(file, O_RDONLY);
	const uint64_t from = seq;
	fzn_journal_lost_t first;
	size_t len = 0;
	int ok = fd >= 0 && n <= 8u;

	for (; ok && n; n--, seq++) {
		ok = pread(fd, slot, sizeof(slot), (off_t)((seq - 1u) * sizeof(slot))) > 2;
		memcpy(sent + len, slot, 2u + ((size_t)slot[0] << 8 | slot[1]));
		len += 2u + ((size_t)slot[0] << 8 | slot[1]);
	}
	memset(&first, 0, sizeof(first));
	memcpy(first.key, WHO, sizeof(first.key));
	first.stream = stream;
	first.at = first.seq = from;
	return (fd < 0 || close(fd) == 0) && ok ? fzn_node_journal_fill(&nj, &first, sent, len, NULL, NULL) : 0u;
}

static int head_is(uint32_t stream, const uint8_t id[FZN_RECORD_ID_LEN])
{
	const fzn_journal_entry_t *e = fzn_journal_entry(&nj.journal, WHO, stream);

	return e && !e->forked && memcmp(e->head, id, FZN_RECORD_ID_LEN) == 0;
}

/* THE ONE RUN of records that are lost: `n` of `stream` from `seq`; each says so, and proves. */
static int lost_is(uint32_t stream, uint64_t seq, uint64_t n)
{
	uint8_t buf[FZN_RECORD_MAX_LEN];
	fzn_journal_lost_t run;
	fzn_record_t rec;
	uint64_t many = 0, k;

	memset(&run, 0, sizeof(run));
	if (!fzn_node_journal_lost_next(&nj, &run, &many) || run.stream != stream || run.at != seq || run.seq != seq || run.gone
	    || many != n || fzn_node_journal_lost_next(&nj, &run, &many))
		return 0;
	for (k = 0; k < n; k++)
		if (fzn_node_journal_read(&nj, WHO, stream, seq + k, buf, sizeof(buf), &rec) != FZN_RECORD_STORE_OK
		    || fzn_record_nothing(rec) != FZN_RECORD_LOST || fzn_record_verify(rec, &SIGN) != FZN_RECORD_OK)
			return 0;
	return 1;
}

/* Whether every record of `stream` from `from` on proves and hangs on the one before it, as
 * another device takes them. */
static int whole_from(uint32_t stream, uint64_t from)
{
	uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN];
	fzn_record_t rec;
	uint64_t at;

	if (from == 1u)
		memset(id, 0, sizeof(id));
	else if (!fzn_node_journal_id_at(&nj, WHO, stream, from - 1u, id))
		memcpy(id, FZN_RECORD_ID_UNKNOWN, sizeof(id));
	for (at = from; at <= held(stream); at++)
		if (fzn_record_store_get(&nj.store, WHO, stream, at, buf, sizeof(buf), &rec) != FZN_RECORD_STORE_OK
		    || fzn_record_verify(rec, &SIGN) != FZN_RECORD_OK || !fzn_record_links(id, rec)
		    || !fzn_record_id(rec, &HASH, id))
			return 0;
	return head_is(stream, id);
}

/* A RECORD OF THE STREAM of what it was. */
static int own_there(uint32_t stream, uint64_t seq, uint8_t what)
{
	uint8_t buf[FZN_RECORD_MAX_LEN];
	fzn_record_t rec;

	return fzn_node_journal_read(&nj, WHO, stream, seq, buf, sizeof(buf), &rec) == FZN_RECORD_STORE_OK && !fzn_record_nothing(rec)
	       && fzn_record_body_len(rec) == 1u && fzn_record_body(rec)[0] == what;
}

/* READ AGAIN TO THE END past every one that is lost: 1, or 0 where a stream was set back. */
static int read_to_end(void)
{
	fzn_node_journal_broken_t b;
	int one, steps = 0;

	do {
		(void)fzn_node_journal_again_step(&nj, 64u, &b, &one);
		if (one)
			return 0;
	} while (nj.again && ++steps < 1000);
	return !nj.again;
}

/* A RECORD OF OUR OWN BROKEN, on either stream, one of them or six: what is above it stays, under
 * its numbers, and is written on; the stream proves whole to another device, which says so
 * of those; a start has it so too and finds nothing new; and a device that has the records
 * gives back any of them, and all are what they were. */
static void test_an_own_record_broken(void)
{
	static const uint32_t STREAM[] = { LINES, ACTS };
	char theirs[sizeof(path[0]) + 8u], other[sizeof(path[0]) + 8u];
	fzn_node_journal_broken_t b;
	uint64_t k;
	int how, broke;

	(void)snprintf(theirs, sizeof(theirs), "%.399s.was", path[0]);
	(void)snprintf(other, sizeof(other), "%.399s.else", path[0]);
	for (how = 0; how < 6; how++) {
		const uint32_t on = STREAM[how & 1];
		const char *file = path[how & 1];
		const uint64_t many = how >= 4 ? 40u : MANY, first = how >= 4 ? 12u : 120u, n = how >= 2 ? 6u : 1u;

		/* ANOTHER HISTORY of the same stream, alike up to the record before. */
		CHECK(store_of(first - 1u) && started(0) && added(on, 9u, 0x33u) && stopped(0) && copied(file, other),
		      "fixture: another history");
		CHECK(store_of(many) && copied(file, theirs), "fixture: a store");
		for (k = 0; k < n; k++)
			CHECK(changed(file, first + k, k == 1u), "fixture: a record broken");
		own = WHO;
		CHECK(started(1) && held(on) == many && added(on, 1u, 7u) && held(on) == many + 1u,
		      "our own records above one that broke are not in the journal at a start");
		CHECK(read_to_end() && nj.found_lost == n && lost_is(on, first, n) && held(on) == many + 1u && whole_from(on, 1u),
		      "our own record that broke is not said to be lost in its place, or took those above it along");
		CHECK(stopped(1) && started(1) && held(on) == many + 1u && added(on, 1u, 8u) && read_to_end() && nj.found_lost == 0u
		              && lost_is(on, first, n) && whole_from(on, 1u),
		      "the next start finds it again, or has not what was written above it");
		CHECK(!given(other, on, first, n) && (n > 1u || !given(other, on, first, 1u)) && lost_is(on, first, n),
		      "a record of another history was put between ours");
		CHECK(!given(theirs, on, first - 1u, 1u) && !given(theirs, on, first + n, 1u) && lost_is(on, first, n),
		      "a record that is not lost was given");
		/* A PART OF THEM, one end first where nothing tells of those between. */
		if (n > 1u)
			CHECK(given(theirs, on, first + 2u, 2u) == 0u && given(theirs, on, first, 2u) == 2u && lost_is(on, first + 2u, n - 2u)
			              && stopped(1) && started(1) && read_to_end() && lost_is(on, first + 2u, n - 2u)
			              && given(theirs, on, first + 2u, n - 2u) == n - 2u,
			      "a part of those that broke was not taken, or what was not known to be of them was");
		else
			CHECK(given(theirs, on, first, n) == n, "the record that broke was not taken back");
		CHECK(!nj.lost.n && held(on) == many + 2u && whole_from(on, 1u) && own_there(on, first, 1u) && !given(theirs, on, first, n),
		      "given back, the stream is not whole");
		CHECK(stopped(1) && started(1) && held(on) == many + 2u && read_to_end() && whole_from(on, 1u) && !nj.lost.n && !nj.found_lost,
		      "the next start does not have it whole");
		(void)stopped(0);
		/* WITH NOTHING WRITTEN DOWN beside the stream, it says so itself. */
		CHECK(changed(file, first, 0) && started(1) && read_to_end() && stopped(1) && unlink(losing) == 0 && unlink(place) == 0
		              && started(1) && read_to_end() && lost_is(on, first, 1u) && whole_from(on, 1u),
		      "without the list, a record that is lost is not known to be");
		(void)stopped(0);
	}

	/* THE FIRST OF ALL. */
	CHECK(store_of(MANY) && copied(path[0], theirs) && changed(path[0], 1u, 0), "fixture: the first broken");
	own = WHO;
	CHECK(started(1) && read_to_end() && lost_is(LINES, 1u, 1u) && held(LINES) == MANY && whole_from(LINES, 1u)
	              && given(theirs, LINES, 1u, 1u) == 1u && !nj.lost.n && whole_from(LINES, 1u),
	      "the first record of a stream, broken, is not given back");
	/* AND THE LAST OF ALL, which only what is written down names: its number is not used again,
	 * at this start or a later one, before anything comes above it or after. */
	(void)stopped(1);
	for (how = 0; how < 4; how++) {
		CHECK(store_of(MANY) && copied(path[0], theirs), "fixture: a store");
		own = WHO;
		if (how >= 2)
			CHECK(started(1) && stopped(0) && unlink(place) == 0, "fixture: nothing says how far it went");
		CHECK(changed(path[0], MANY, how & 1) == 1, "fixture: the last broken");
		if (how == 3)
			continue; /* no slot, and nothing that says there was one */
		CHECK(started(1) && held(LINES) == MANY && read_to_end() && lost_is(LINES, MANY, 1u) && stopped(1) && started(1)
		              && read_to_end() && held(LINES) == MANY && added(LINES, 1u, 7u) && lost_is(LINES, MANY, 1u)
		              && whole_from(LINES, 1u) && stopped(1) && started(1) && read_to_end() && own_there(LINES, held(LINES), 7u)
		              && held(LINES) == MANY + (how >= 2 ? 2u : 1u),
		      "the last record broken, its number was taken by the next");
		CHECK(given(theirs, LINES, MANY, 1u) == 1u && !nj.lost.n && whole_from(LINES, 1u) && own_there(LINES, MANY, 1u),
		      "the last record is not given back");
		(void)stopped(0);
	}
	/* THE FILE GONE WHOLE: as many as were known, and all of them asked for. */
	CHECK(store_of(MANY) && unlink(path[1]) == 0, "fixture: a file gone");
	own = WHO;
	CHECK(started(1) && held(ACTS) == MANY && lost_is(ACTS, 1u, MANY) && added(ACTS, 1u, 7u) && whole_from(ACTS, 1u) && stopped(1)
	              && started(1) && held(ACTS) >= MANY + 1u && whole_from(ACTS, 1u),
	      "a stream whose file is gone begins again under numbers it had used");
	(void)stopped(0);
	/* CUT AWAY WITH IT, by the rules for what is kept: nothing is lost any more. */
	CHECK(store_of(MANY) && changed(path[0], 120u, 0), "fixture: a store");
	own = WHO;
	CHECK(started(1) && read_to_end() && lost_is(LINES, 120u, 1u)
	              && fzn_node_journal_cut(&nj, WHO, LINES, 150u, NULL) == FZN_NODE_JOURNAL_OK && read_to_end() && !nj.lost.n
	              && held(LINES) == MANY && stopped(1) && started(1) && read_to_end() && !nj.lost.n,
	      "a record that broke and was then let go is still waited for");
	(void)stopped(0);
	/* AND THEY ARE LET GO PAST IT: one that is lost is as old as the next above it. */
	CHECK(store_of(100u), "fixture: a store");
	own = WHO;
	clock_ms = THEN + 5000u;
	CHECK(started(1) && added(LINES, 50u, 2u) && stopped(1) && changed(path[0], 40u, 1) && changed(path[0], 41u, 1)
	              && changed(path[0], 100u, 1) && changed(path[0], 120u, 1),
	      "fixture: a hundred old, fifty young, three places broken");
	clock_ms = THEN;
	CHECK(started(1) && read_to_end() && nj.lost.n == 4u
	              && fzn_node_journal_cut_point(&nj, WHO, LINES, 150u, THEN + 2000u) == 100u
	              && fzn_node_journal_cut_point(&nj, WHO, LINES, 150u, UINT64_MAX) == 150u
	              && fzn_node_journal_cut_point(&nj, WHO, LINES, 40u, UINT64_MAX) == 41u,
	      "a record that is lost stops the rules for what is kept, for good");
	CHECK(fzn_node_journal_cut(&nj, WHO, LINES, 41u, NULL) == FZN_NODE_JOURNAL_OK && nj.lost.n == 3u && stopped(1) && started(1)
	              && read_to_end() && held(LINES) == 150u && nj.lost.n == 3u && fzn_node_journal_base(&nj, WHO, LINES) == 41u
	              && whole_from(LINES, 41u)
	              && fzn_node_journal_cut(&nj, WHO, LINES, 42u, NULL) == FZN_NODE_JOURNAL_OK && nj.lost.n == 2u && stopped(1)
	              && started(1) && read_to_end() && held(LINES) == 150u && fzn_node_journal_base(&nj, WHO, LINES) == 42u,
	      "a stream cut between those that are lost does not go on from there");
	(void)stopped(0);
	/* TWO PLACES OF ONE STREAM, the first of which nobody has: the second is found by the slow
	 * reading and given back all the same. */
	CHECK(store_of(MANY) && copied(path[1], theirs) && changed(path[1], 60u, 0), "fixture: a store");
	own = WHO;
	CHECK(started(1) && read_to_end() && lost_is(ACTS, 60u, 1u) && stopped(1) && rotted(path[1], 180u) && started(1),
	      "fixture: one broken");
	today += FZN_NODE_JOURNAL_WHOLE_S + 1u;
	nj.now_s = today;
	{
		size_t streams = 0;

		CHECK(slowly(&b, &broke, &streams) && !broke && nj.found_lost == 1u && nj.found_at == 180u && nj.lost.n == 2u
		              && held(ACTS) == MANY && whole_from(ACTS, 1u),
		      "with one record broken for good, another is never found");
		CHECK(stopped(1) && started(1) && read_to_end() && nj.lost.n == 2u && given(theirs, ACTS, 180u, 1u) == 1u
		              && lost_is(ACTS, 60u, 1u) && given(theirs, ACTS, 60u, 1u) == 1u && whole_from(ACTS, 1u),
		      "with one record broken for good, another is not given back");
	}
	times_true();
	(void)stopped(0);
	/* TAKEN BACK BELOW IT, as a mending does. */
	CHECK(store_of(MANY) && changed(path[0], 120u, 0), "fixture: a store");
	own = WHO;
	CHECK(started(1) && read_to_end() && lost_is(LINES, 120u, 1u)
	              && fzn_node_journal_take_back(&nj, WHO, LINES, 100u) == FZN_NODE_JOURNAL_OK && read_to_end() && !nj.lost.n
	              && held(LINES) == 100u && stopped(0) && started(1) && held(LINES) == 100u && !nj.lost.n && added(LINES, 30u, 5u)
	              && stopped(1) && started(1) && held(LINES) == 130u && !nj.lost.n,
	      "a stream taken back below a record that is lost still waits for it, or finds what was taken back");
	(void)stopped(0);
	/* WHILE RECORDS MAY BE REFUSED nothing above is taken: the refusal is what stopped it. */
	CHECK(store_of(MANY), "fixture: a store");
	own = WHO;
	refusing = 1;
	CHECK(started(1) && held(LINES) == 199u && !nj.lost.n, "what is above a refused record was taken");
	refusing = 0;
	(void)stopped(0);
	/* ONE THAT NO DEVICE OF OURS WROTE is another's: the stream goes to the one before it. */
	CHECK(store_of(MANY) && changed(path[1], 120u, 0) && started(1) && held(ACTS) == 119u && !nj.lost.n,
	      "a record of another's that broke is said to be lost, which only its writer may say");
	(void)stopped(0);
	(void)unlink(theirs);
	(void)unlink(other);
}

/* WHERE THE LIST WILL NOT BE WRITTEN the slot is not touched, and nothing is lost for that: the
 * stream goes on, no number is used twice, and it is said once the list can be. */
static void test_a_list_that_will_not_keep(void)
{
	char inside[sizeof(losing) + 8u], theirs[sizeof(path[0]) + 8u];
	fzn_node_journal_broken_t b;
	uint8_t was[FZN_RECORD_STORE_FILE_SLOT], now[FZN_RECORD_STORE_FILE_SLOT];
	size_t n;
	int fd;

	(void)snprintf(inside, sizeof(inside), "%s/x", losing);
	(void)snprintf(theirs, sizeof(theirs), "%.399s.was", path[0]);
	CHECK(store_of(MANY) && copied(path[1], theirs) && changed(path[1], 120u, 0) && mkdir(losing, 0700) == 0 && mkdir(inside, 0700) == 0,
	      "fixture: a directory where the list goes");
	fd = open(path[1], O_RDONLY);
	CHECK(fd >= 0 && pread(fd, was, sizeof(was), (off_t)(119u * sizeof(was))) == (ssize_t)sizeof(was), "fixture: the slot");
	own = WHO;
	CHECK(started(1) && held(ACTS) == MANY && nj.found_lost == 1u && nj.over && added(ACTS, 1u, 7u) && held(ACTS) == MANY + 1u
	              && !fzn_node_journal_over(&nj, &b, &n) && nj.over
	              && pread(fd, now, sizeof(now), (off_t)(119u * sizeof(now))) == (ssize_t)sizeof(now)
	              && memcmp(was, now, sizeof(was)) == 0,
	      "a slot was written over with nothing on the disk of what it held");
	CHECK(!fzn_node_journal_places_save(&nj, place, &SIGN, NULL), "places are saved past what is lost, with no list of that saved");
	CHECK(rmdir(inside) == 0 && rmdir(losing) == 0 && !fzn_node_journal_over(&nj, &b, &n) && !nj.over && lost_is(ACTS, 120u, 1u)
	              && whole_from(ACTS, 1u) && access(losing, F_OK) == 0 && given(theirs, ACTS, 120u, 1u) == 1u && whole_from(ACTS, 1u),
	      "once the list can be written, the slot does not say it");
	(void)stopped(0);
	if (fd >= 0)
		(void)close(fd);
	(void)unlink(theirs);
}

/* A RECORD THE DISK FAILS TO READ is not written over: what stands there may be whole, and is back at the
 * next start that can. Where that one cannot either, the slot says it is lost, or nothing
 * after it would ever go to another device. And what a person was told is not told again. */
static void test_a_disk_that_fails_to_read(void)
{
	char tmp_of[sizeof(path[0]) + 8u], tmp_list[sizeof(losing) + 8u];
	fzn_node_journal_broken_t b;
	size_t n;

	(void)snprintf(tmp_of, sizeof(tmp_of), "%.399s.was", path[1]);
	(void)snprintf(tmp_list, sizeof(tmp_list), "%.399s.was", losing);
	CHECK(store_of(MANY) && unlink(place) == 0, "fixture: a store with no place");
	own = WHO;
	unread = 120u;
	CHECK(started(1) && held(ACTS) == MANY && nj.found_lost == 1u && nj.over && !fzn_node_journal_over(&nj, &b, &n) && nj.over
	              && nj.lost.n == 1u && added(ACTS, 1u, 7u),
	      "a record that is not read ends the stream, or is taken for gone");
	nj.lost.rows[0].said = 5u;
	nj.lost.unsaved = 1;
	CHECK(fzn_node_journal_lost_save(&nj) && stopped(0), "fixture: told");
	unread = 0;
	CHECK(copied(path[1], tmp_of) && copied(losing, tmp_list) && started(1) && held(ACTS) == MANY + 1u && !nj.lost.n
	              && own_there(ACTS, 120u, 1u) && whole_from(ACTS, 1u) && stopped(0),
	      "a disk that did not read for a moment had a record written over");
	unread = 120u;
	CHECK(copied(tmp_of, path[1]) && copied(tmp_list, losing) && started(1) && nj.lost.n == 1u && nj.lost.rows[0].said == 5u,
	      "what a person was told is lost is told once more at the next start");
	unread = 0;
	CHECK(!fzn_node_journal_over(&nj, &b, &n) && !nj.over && lost_is(ACTS, 120u, 1u) && whole_from(ACTS, 1u),
	      "a slot no start can read keeps all that is after it from every other device");
	(void)stopped(0);
	(void)unlink(tmp_of);
	(void)unlink(tmp_list);
}

/* AN OLDER BUILD, which cannot read one that says a record is lost, RUN ONCE OVER ONE: it ends the
 * stream before it and writes from there. What it wrote is this host's and is written again
 * at the end; the numbers it took are those of records others have. */
static void test_an_older_build_over_one_lost(void)
{
	static const uint32_t STREAM[] = { LINES, ACTS };
	char theirs[sizeof(path[0]) + 8u];
	uint8_t id[FZN_RECORD_ID_LEN];
	fzn_node_journal_broken_t b;
	size_t n, k;
	int how;

	(void)snprintf(theirs, sizeof(theirs), "%.399s.was", path[0]);
	for (how = 0; how < 8; how++) {
		const uint32_t on = STREAM[how & 1];
		const char *file = path[how & 1];
		/* A record or six broken, and three written over it: past it, or not all of it; and
		 * the six near the end. */
		const uint64_t broken = how >= 2 ? 6u : 1u, first = how >= 6 ? MANY - 7u : 100u, wrote = 3u;
		const uint64_t open = broken > wrote ? broken : wrote;

		CHECK(store_of(MANY) && copied(file, theirs), "fixture: a store");
		for (k = 0; k < broken; k++)
			CHECK(changed(file, first + k, 0), "fixture: a record broken");
		own = WHO;
		CHECK(started(1) && read_to_end() && lost_is(on, first, broken) && stopped(1), "fixture: said to be lost");
		/* SUCH A BUILD reads what stands there as broken. */
		CHECK(changed(file, first, 1), "fixture: what the older build sees");
		own = NULL;
		CHECK(started(0) && held(on) == first - 1u && added(on, wrote, 0x44u) && held(on) == first + wrote - 1u && stopped(0),
		      "fixture: an older build over it");
		own = WHO;
		CHECK(started(1) && held(on) == MANY && read_to_end() && held(on) == MANY && nj.over,
		      "what an older build wrote over one lost is taken for this host's line, or a sound record for a broken one");
		CHECK(!given(theirs, on, first, 1u) && own_there(on, first, 0x44u),
		      "what an older build wrote is lost to the record that stood there, given before it is written again");
		CHECK(fzn_node_journal_over(&nj, &b, &n) && n == wrote && b.seq == first && b.stream == on && held(on) == MANY + wrote
		              && !fzn_node_journal_over(&nj, &b, &n) && !nj.over && lost_is(on, first, open),
		      "what it wrote was not written again, or twice");
		CHECK(own_there(on, MANY + 1u, 0x44u) && own_there(on, MANY + wrote, 0x44u) && whole_from(on, 1u),
		      "another device does not take what is above it");
		CHECK(stopped(1) && started(1) && held(on) == MANY + wrote && read_to_end() && lost_is(on, first, open)
		              && !fzn_node_journal_over(&nj, &b, &n) && held(on) == MANY + wrote,
		      "nor after another start");
		CHECK(given(theirs, on, first, open) == open && whole_from(on, 1u) && !nj.lost.n, "and it is not given back");
		(void)stopped(0);
	}
	/* STOPPED AT EACH WRITE of what is written again, three over three that are lost: at the next start
	 * it is finished, all of it is there once, and what stood there is given back. */
	for (how = 0; how <= 24; how++) {
		CHECK(store_of(MANY) && copied(path[1], theirs), "fixture: a store");
		for (k = 0; k < 3u; k++)
			CHECK(changed(path[1], 100u + k, 0), "fixture: a record broken");
		own = WHO;
		CHECK(started(1) && read_to_end() && lost_is(ACTS, 100u, 3u) && stopped(1) && changed(path[1], 100u, 1), "fixture: lost");
		own = NULL;
		CHECK(started(0) && added(ACTS, 1u, 0x44u) && added(ACTS, 1u, 0x45u) && added(ACTS, 1u, 0x46u) && stopped(0),
		      "fixture: an older build over it");
		own = WHO;
		CHECK(started(1) && read_to_end() && nj.over, "fixture: known");
		unsynced_above = too_soon = 0;
		under = MANY;
		writes_left = how < 24 ? how : -1;
		(void)fzn_node_journal_over(&nj, &b, &n);
		writes_left = -1;
		under = 0;
		CHECK(!too_soon, "a slot says that its record is lost before what stood in it is on the disk elsewhere");
		(void)stopped(0);
		CHECK(started(1) && read_to_end(), "stopped while it was written again, it does not start");
		for (k = 0; k < 4u && nj.over; k++)
			(void)fzn_node_journal_over(&nj, &b, &n);
		CHECK(!nj.over && lost_is(ACTS, 100u, 3u) && whole_from(ACTS, 1u) && held(ACTS) == MANY + 3u
		              && own_there(ACTS, MANY + 1u, 0x44u) && own_there(ACTS, MANY + 2u, 0x45u) && own_there(ACTS, MANY + 3u, 0x46u),
		      "stopped while it was written again, some of it is gone or twice there");
		CHECK(given(theirs, ACTS, 100u, 3u) == 3u && whole_from(ACTS, 1u) && !nj.lost.n,
		      "stopped while it was written again, what stood there is never given back");
		(void)stopped(0);
	}
	for (how = 0; how < 2; how++) {
		const uint32_t on = STREAM[how & 1];
		const char *file = path[how & 1];

		/* PAST ALL THAT STOOD ABOVE IT: another history from there, and that is said. */
		CHECK(store_of(MANY) && changed(file, 290u, 0), "fixture: one broken near the end");
		own = WHO;
		CHECK(started(1) && read_to_end() && lost_is(on, 290u, 1u) && stopped(1) && changed(file, 290u, 1), "fixture: known");
		own = NULL;
		CHECK(started(0) && added(on, 20u, 0x44u) && stopped(0), "fixture: an older build past the end");
		own = WHO;
		parted_after = 0;
		CHECK(started(1) && held(on) == 309u && read_to_end() && !nj.lost.n && whole_from(on, 1u) && parted_after == 289u,
		      "a stream that went another way over one lost is not said to have");
		memcpy(id, fzn_journal_entry(&nj.journal, WHO, on)->head, sizeof(id));
		parted_after = 0;
		CHECK(stopped(1) && started(1) && head_is(on, id) && parted_after == 0u, "or is said to at every start");
		(void)stopped(0);
	}
	(void)unlink(theirs);
}

int main(void)
{
	static const char DIGITS[] = "0123456789abcdef";
	char hex[FZN_PUBKEY_LEN * 2u + 1u];
	size_t i;

	(void)snprintf(dir, sizeof(dir), "/tmp/fzn-journal-place-test-XXXXXX");
	if (!mkdtemp(dir)) {
		fprintf(stderr, "journal_place_test: could not make the scratch directory\n");
		return 1;
	}
	for (i = 0; i < FZN_PUBKEY_LEN; i++) {
		hex[i * 2u] = DIGITS[WHO[i] >> 4];
		hex[i * 2u + 1u] = DIGITS[WHO[i] & 0x0fu];
	}
	hex[FZN_PUBKEY_LEN * 2u] = '\0';
	(void)snprintf(path[0], sizeof(path[0]), "%s/%s-%08lx.rec", dir, hex, (unsigned long)LINES);
	(void)snprintf(path[1], sizeof(path[1]), "%s/%s-%08lx.rec", dir, hex, (unsigned long)ACTS);
	(void)snprintf(place, sizeof(place), "%s/followed", dir);
	(void)snprintf(losing, sizeof(losing), "%s/lost", dir);
	test_what_is_new_and_no_more();
	test_a_backup_put_back();
	test_an_older_build_between();
	test_a_record_changed();
	test_a_stop_in_the_middle();
	test_a_medium_that_lost_a_byte();
	test_times_that_say_nothing();
	test_many_new_and_empty();
	test_a_few_synced_at_a_time();
	test_followed_late();
	test_an_own_record_broken();
	test_a_list_that_will_not_keep();
	test_a_disk_that_fails_to_read();
	test_an_older_build_over_one_lost();
	nothing();
	fzn_journal_places_free(&places);
	CHECK(rmdir(dir) == 0, "the scratch directory would not go: the suite left a file it did not name");
	if (failures) {
		fprintf(stderr, "journal_place_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("journal_place_test: all %d checks passed\n", checks);
	return 0;
}
