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

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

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
	const int r = (int)syscall(SYS_clock_gettime, which, t);

	if (r == 0 && which == CLOCK_REALTIME)
		t->tv_sec -= clock_moved;
	return r;
}

static unsigned long waits;

int nanosleep(const struct timespec *t, struct timespec *left)
{
	waits++;
	return (int)syscall(SYS_nanosleep, t, left);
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

static char dir[128], place[200], path[2][400];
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

static int refuse(void *ctx, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq,
                  const uint8_t id[FZN_RECORD_ID_LEN])
{
	(void)ctx;
	(void)issuer;
	(void)stream;
	(void)id;
	return seq == 200u;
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
	verified = 0;
	if (placed) {
		(void)fzn_journal_places_load(&places, place, WHO, &SIGN, &HASH);
		nj.places = &places;
		nj.steps_stream = LINES;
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
	ok = !saving || fzn_node_journal_places_save(&nj, place, &SIGN, NULL);

	fzn_node_journal_close(&nj);
	return ok;
}

static uint64_t held(uint32_t stream)
{
	return fzn_node_journal_received(&nj, WHO, stream);
}

static int added(uint32_t stream, size_t n, uint8_t word)
{
	uint8_t subject[FZN_SUBJECT_LEN];

	memset(subject, word, sizeof(subject));
	while (n--)
		if (fzn_node_journal_append_on(&nj, WHO, stream, &SIGN, 9u, subject, &word, 1u, 1000u, NULL)
		    != FZN_NODE_JOURNAL_OK)
			return 0;
	return 1;
}

static void nothing(void)
{
	(void)unlink(path[0]);
	(void)unlink(path[1]);
	(void)unlink(place);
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

	CHECK(started(0) && fzn_node_journal_take_back(&nj, WHO, LINES, 250u) == FZN_NODE_JOURNAL_OK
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

/* RECORDS `seq` ON, `n` of them, of `file`, as another device sends them, given back. */
static int given(const char *file, uint32_t stream, uint64_t seq, uint64_t n)
{
	uint8_t slot[FZN_RECORD_STORE_FILE_SLOT], sent[8u * FZN_RECORD_STORE_FILE_SLOT];
	const int fd = open(file, O_RDONLY);
	const uint64_t from = seq;
	size_t len = 0;
	int ok = fd >= 0 && n <= 8u;

	for (; ok && n; n--, seq++) {
		ok = pread(fd, slot, sizeof(slot), (off_t)((seq - 1u) * sizeof(slot))) > 2;
		memcpy(sent + len, slot, 2u + ((size_t)slot[0] << 8 | slot[1]));
		len += 2u + ((size_t)slot[0] << 8 | slot[1]);
	}
	return (fd < 0 || close(fd) == 0) && ok && fzn_node_journal_give(&nj, stream, from, sent, len);
}

static int head_is(uint32_t stream, const uint8_t id[FZN_RECORD_ID_LEN])
{
	const fzn_journal_entry_t *e = fzn_journal_entry(&nj.journal, WHO, stream);

	return e && !e->forked && memcmp(e->head, id, FZN_RECORD_ID_LEN) == 0;
}

static int broken_is(uint32_t stream, uint64_t seq, uint64_t n)
{
	uint32_t which = 0;
	uint64_t at = 0, many = 0;

	return fzn_node_journal_broken(&nj, 0u, &which, &at, &many) && which == stream && at == seq && many == n
	       && fzn_node_journal_broken_at(&nj, WHO, stream, seq) && !fzn_node_journal_broken(&nj, 1u, &which, &at, &many);
}

/* READ AGAIN TO THE END past every break: 1, and in `*broke` what the last one said was. */
static int read_to_end(fzn_node_journal_broken_t *b, int *broke)
{
	int one, steps = 0;

	*broke = 0;
	do {
		one = 0;
		(void)fzn_node_journal_again_step(&nj, 64u, b, &one);
		*broke = one ? one : *broke;
	} while (nj.again && ++steps < 1000);
	return !nj.again;
}

/* A RECORD OF OUR OWN BROKEN, on either stream, one of them or as many as a block holds: what
 * is above it stays, under its numbers, and is written on; a start has it so too, which says
 * it no more; and a device that has the record gives it back and it is whole again. */
static void test_an_own_record_broken(void)
{
	static const uint32_t STREAM[] = { LINES, ACTS };
	char theirs[sizeof(path[0]) + 8u], other[sizeof(path[0]) + 8u];
	uint8_t id[FZN_RECORD_ID_LEN], buf[FZN_RECORD_MAX_LEN];
	fzn_node_journal_broken_t b;
	fzn_record_t rec;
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
		memcpy(id, fzn_journal_entry(&nj.journal, WHO, on)->head, sizeof(id));
		CHECK(read_to_end(&b, &broke) && broke == FZN_NODE_JOURNAL_BROKE_STUCK && b.seq == first && b.stream == on
		              && nj.again == 0u && places.n_breaks == 1u && broken_is(on, first, n) && held(on) == many + 1u && head_is(on, id)
		              && fzn_node_journal_again_step(&nj, 64u, &b, &broke) == 0u && !broke,
		      "our own record that broke was not said once, or took those above it along");
		CHECK(fzn_node_journal_read(&nj, WHO, on, first, buf, sizeof(buf), &rec) != FZN_RECORD_STORE_OK
		              && fzn_node_journal_read(&nj, WHO, on, first + n, buf, sizeof(buf), &rec) == FZN_RECORD_STORE_OK,
		      "the broken record is handed out, or one above it is not");
		CHECK(stopped(1) && started(1) && held(on) == many + 1u && head_is(on, id) && added(on, 1u, 8u)
		              && read_to_end(&b, &broke) && !broke && broken_is(on, first, n),
		      "the next start says it again, or has not what was written above it");
		/* NOT IT: another history's, another number's, some of them, more than broke. */
		CHECK(!given(other, on, first, n) && !given(other, on, first, 1u), "a record of another history was put between ours");
		CHECK(!given(theirs, on, first + 1u, n) && !given(theirs, on, first - 1u, n) && !given(theirs, on, first, n - 1u)
		              && !given(theirs, on, first, n + 1u) && broken_is(on, first, n),
		      "records not asked for were taken");
		CHECK(given(theirs, on, first, n), "the records that broke were not taken back");
		memcpy(id, fzn_journal_entry(&nj.journal, WHO, on)->head, sizeof(id));
		CHECK(read_to_end(&b, &broke) && !broke && places.n_breaks == 0u && nj.again == 0u && !fzn_node_journal_broken_at(&nj, WHO, on, first)
		              && held(on) == many + 2u && head_is(on, id) && !given(theirs, on, first, n),
		      "given back, the stream is not whole");
		CHECK(stopped(1) && started(1) && head_is(on, id) && held(on) == many + 2u && read_to_end(&b, &broke) && !broke,
		      "the next start does not have it whole");
		(void)stopped(0);
	}

	/* THE FIRST OF ALL. */
	CHECK(store_of(MANY) && copied(path[0], theirs) && started(1), "fixture: a store");
	own = NULL;
	(void)stopped(0);
	CHECK(changed(path[0], 1u, 0), "fixture: the first broken");
	own = WHO;
	CHECK(started(1) && read_to_end(&b, &broke) && broken_is(LINES, 1u, 1u) && held(LINES) == MANY
	              && given(theirs, LINES, 1u, 1u) && read_to_end(&b, &broke) && !broke && places.n_breaks == 0u,
	      "the first record of a stream, broken, is not given back");
	/* AND THE LAST OF ALL, which only what is written down names: its number is not used again. */
	(void)stopped(1);
	CHECK(copied(path[0], theirs) && changed(path[0], MANY, 0) && started(1) && held(LINES) == MANY && added(LINES, 1u, 7u)
	              && read_to_end(&b, &broke) && broken_is(LINES, MANY, 1u) && given(theirs, LINES, MANY, 1u)
	              && read_to_end(&b, &broke) && !broke && places.n_breaks == 0u && held(LINES) == MANY + 1u,
	      "the last record broken, its number was taken by the next");
	(void)stopped(0);
	CHECK(store_of(MANY), "fixture: a store");
	own = WHO;
	CHECK(started(1), "fixture: a start");
	/* CUT AWAY WITH IT, by the rules for what is kept: nothing is broken any more. */
	(void)stopped(0);
	CHECK(changed(path[0], 120u, 0) && started(1) && read_to_end(&b, &broke) && broken_is(LINES, 120u, 1u)
	              && fzn_node_journal_cut(&nj, WHO, LINES, 150u, NULL) == FZN_NODE_JOURNAL_OK
	              && read_to_end(&b, &broke) && !broke && places.n_breaks == 0u && held(LINES) == MANY,
	      "a record that broke and was then let go is still waited for");
	(void)stopped(0);
	/* THE BYTE AS IT WAS AGAIN, a cable put right: nothing is broken, with nobody asked. */
	CHECK(store_of(MANY) && added(LINES, 1u, 2u) && stopped(0) && changed(path[0], 120u, 0), "fixture: a store");
	own = WHO;
	CHECK(started(1) && read_to_end(&b, &broke) && broken_is(LINES, 120u, 1u) && stopped(1) && changed(path[0], 120u, 0)
	              && started(1) && read_to_end(&b, &broke) && !broke && places.n_breaks == 0u && held(LINES) == MANY + 1u,
	      "a record that reads right again is still passed over");
	(void)stopped(0);
	/* TWO PLACES OF ONE STREAM, the first of which nobody has: the second is found by the slow
	 * reading and asked for all the same, over a start, and one more is after that. */
	CHECK(store_of(MANY) && copied(path[1], theirs) && changed(path[1], 60u, 0), "fixture: a store");
	own = WHO;
	CHECK(started(1) && read_to_end(&b, &broke) && broken_is(ACTS, 60u, 1u) && rotted(path[1], 180u), "fixture: one broken");
	today += FZN_NODE_JOURNAL_WHOLE_S + 1u;
	nj.now_s = today;
	{
		size_t streams = 0;
		uint32_t which = 0;
		uint64_t at = 0, n = 0;

		CHECK(slowly(&b, &broke, &streams) && broke == FZN_NODE_JOURNAL_BROKE_STUCK && b.seq == 180u && places.n_breaks == 2u
		              && held(ACTS) == MANY,
		      "with one record broken for good, another is never found");
		CHECK(stopped(1) && started(1) && places.n_breaks == 2u && read_to_end(&b, &broke) && !broke
		              && fzn_node_journal_broken(&nj, 1u, &which, &at, &n) && which == ACTS && at == 180u && n == 1u
		              && given(theirs, ACTS, 180u, 1u) && broken_is(ACTS, 60u, 1u) && !fzn_node_journal_broken_at(&nj, WHO, ACTS, 180u),
		      "with one record broken for good, another is not given back");
		times_true();
		CHECK(changed(path[1], 61u, 0) && stopped(1) && started(1) && read_to_end(&b, &broke)
		              && broke == FZN_NODE_JOURNAL_BROKE_STUCK && broken_is(ACTS, 60u, 2u) && given(theirs, ACTS, 60u, 2u)
		              && places.n_breaks == 0u && stopped(1) && started(1) && held(ACTS) == MANY && places.n_breaks == 0u,
		      "one more broken beside it is not one with it");
	}
	times_true();
	(void)stopped(0);
	/* TAKEN BACK BELOW IT, as a mending does. */
	CHECK(store_of(MANY) && changed(path[0], 120u, 0), "fixture: a store");
	own = WHO;
	CHECK(started(1) && read_to_end(&b, &broke) && broken_is(LINES, 120u, 1u)
	              && fzn_node_journal_take_back(&nj, WHO, LINES, 100u) == FZN_NODE_JOURNAL_OK
	              && read_to_end(&b, &broke) && !broke && places.n_breaks == 0u && held(LINES) == 100u && added(LINES, 30u, 5u)
	              && stopped(1) && started(1) && held(LINES) == 130u,
	      "a stream taken back below a record that broke still waits for it, or finds what was taken back");
	(void)stopped(0);
	/* WHILE RECORDS MAY BE REFUSED nothing above is taken: the refusal is what stopped it. */
	CHECK(store_of(MANY), "fixture: a store");
	own = WHO;
	refusing = 1;
	CHECK(started(1) && held(LINES) == 199u && places.n_breaks == 0u, "what is above a refused record was taken");
	refusing = 0;
	(void)stopped(0);
	/* FOUND BY THE SLOW READING, a medium's own loss. */
	CHECK(store_of(MANY) && copied(path[1], theirs), "fixture: a store");
	own = WHO;
	CHECK(rotted(path[1], 120u), "fixture: a byte lost");
	today += FZN_NODE_JOURNAL_WHOLE_S + 1u;
	{
		size_t streams = 0;

		CHECK(started(1) && slowly(&b, &broke, &streams) && broke == FZN_NODE_JOURNAL_BROKE_STUCK && b.stream == ACTS
		              && held(ACTS) == MANY && added(ACTS, 5u, 7u) && stopped(1) && started(1) && held(ACTS) == MANY + 5u
		              && broken_is(ACTS, 120u, 1u) && given(theirs, ACTS, 120u, 1u) && read_to_end(&b, &broke) && !broke
		              && places.n_breaks == 0u,
		      "acts of ours above one a medium lost are gone at the next start");
	}
	times_true();
	(void)stopped(0);
	(void)unlink(theirs);
	(void)unlink(other);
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
	test_what_is_new_and_no_more();
	test_a_backup_put_back();
	test_an_older_build_between();
	test_a_record_changed();
	test_a_stop_in_the_middle();
	test_a_medium_that_lost_a_byte();
	test_times_that_say_nothing();
	test_a_few_synced_at_a_time();
	test_followed_late();
	test_an_own_record_broken();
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
