/* Tests for persist/file_names.c: a store's names kept across a start, sec 2178.
 *
 * WHAT IS COUNTED IS THE READING OF THE DIRECTORY, by `fzn_persist_file_index_reads`: a
 * file that is taken when it should not be, and one that is never taken, both show there.
 * Every list is compared with what a store that keeps no names says of the directory.
 *
 * THE SCRATCH IS NAMED AND REMOVED BY NAME, and a directory that will not go fails the
 * suite.
 */

#define _GNU_SOURCE /* mkdtemp, syscall */

#include "../file_names.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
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
			fprintf(stderr, "  FAIL file_names_test.c:%d: %s\n", __LINE__, what);      \
		}                                                                                  \
	} while (0)

#define WALKED FZN_PERSIST_SETTING /* a slot whose rows are walked */
#define OTHER FZN_PERSIST_NOTE     /* one walked only later */
#define ROWS 40u

/* WHAT THE KERNEL SAYS, changed for a case: this program's own `stat` and `clock_gettime`
 * stand before the C library's. */
static int whole_seconds;
static long clock_moved;

int stat(const char *path, struct stat *st)
{
	const int r = fstatat(AT_FDCWD, path, st, 0);

	if (r == 0 && whole_seconds)
		st->st_mtim.tv_nsec = st->st_ctim.tv_nsec = 0;
	return r;
}

int clock_gettime(clockid_t which, struct timespec *t)
{
	const int r = (int)syscall(CLOCK_SYSCALL, which, t);

	if (r == 0 && which == CLOCK_REALTIME)
		t->tv_sec -= clock_moved;
	return r;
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

static const fzn_hash_ops_t HASH = { mix_hash, NULL };

static char dir[128], names[200], kept[200];
static fzn_persist_file_t store;
static fzn_file_names_file_t file;
static const fzn_persist_ops_t *ops;

static void subject_of(uint8_t out[FZN_PUBKEY_LEN], uint8_t n)
{
	memset(out, 0, FZN_PUBKEY_LEN);
	out[0] = (uint8_t)(n * 37u);
	out[31] = n;
}

/* A START: whether the names were taken. */
static int started(void)
{
	ops = fzn_persist_file_init(&store, dir);
	fzn_persist_file_index_on(&store);
	return fzn_file_names_load(&file, &store, &HASH);
}

static void stopped(void)
{
	fzn_persist_file_index_off(&store);
}

static int put(fzn_persist_slot_t slot, uint8_t n)
{
	uint8_t subject[FZN_PUBKEY_LEN];

	subject_of(subject, n);
	return ops->save(ops->ctx, slot, subject, &n, 1u);
}

static int taken_out(fzn_persist_slot_t slot, uint8_t n)
{
	uint8_t subject[FZN_PUBKEY_LEN];

	subject_of(subject, n);
	return ops->remove(ops->ctx, slot, subject);
}

static size_t listed(const fzn_persist_ops_t *from, fzn_persist_slot_t slot, uint8_t (*rows)[FZN_PUBKEY_LEN])
{
	size_t n = 0;

	return from->list(from->ctx, slot, rows[0], 250u, &n) ? n : 999u;
}

static int by_bytes(const void *a, const void *b)
{
	return memcmp(a, b, FZN_PUBKEY_LEN);
}

/* THE SAME ROWS as the directory has, read by a store of its own. */
static int as_the_directory(fzn_persist_slot_t slot)
{
	static uint8_t mine[250][FZN_PUBKEY_LEN], its[250][FZN_PUBKEY_LEN];
	fzn_persist_file_t plain;
	const fzn_persist_ops_t *p = fzn_persist_file_init(&plain, dir);
	const size_t n = listed(ops, slot, mine), m = listed(p, slot, its);

	if (n != m || n > 250u)
		return 0;
	qsort(mine, n, FZN_PUBKEY_LEN, by_bytes);
	qsort(its, m, FZN_PUBKEY_LEN, by_bytes);
	return memcmp(mine, its, n * FZN_PUBKEY_LEN) == 0;
}

static int there(const char *path)
{
	return access(path, F_OK) == 0;
}

static int copied(const char *from, const char *to)
{
	static uint8_t buf[65536];
	FILE *f = fopen(from, "rb"), *g = f ? fopen(to, "wb") : NULL;
	size_t n = f ? fread(buf, 1u, sizeof(buf), f) : 0u;
	int ok = g && n && n < sizeof(buf) && fwrite(buf, 1u, n, g) == n;

	if (f)
		(void)fclose(f);
	return (g ? fclose(g) == 0 : 0) && ok;
}

/* THE DIRECTORY'S CLOCK, which ticks every few milliseconds: what is written after this has
 * another time. */
static void ticked(void)
{
	const struct timespec t = { 0, 20000000l };

	(void)nanosleep(&t, NULL);
}

static void test_a_start_reads_no_directory(void)
{
	uint8_t n;

	CHECK(!started(), "names were taken where there are none");
	for (n = 0; n < ROWS; n++)
		CHECK(put(WALKED, n) && put(OTHER, n), "fixture: a row");
	CHECK(as_the_directory(WALKED) && fzn_persist_file_index_reads(&store) == 1u, "fixture: a walk reads the directory");
	CHECK(fzn_file_names_save(&file) && there(names), "the names were not saved");
	stopped();

	CHECK(started() && as_the_directory(WALKED) && fzn_persist_file_index_reads(&store) == 0u,
	      "a start with the names kept read the directory");
	/* A SLOT NOBODY HAD WALKED is not said to be empty. */
	CHECK(as_the_directory(OTHER) && fzn_persist_file_index_reads(&store) == 1u,
	      "a slot whose names were not kept was said to hold what it does not");
	ticked();

	/* ON FROM THERE: rows made and removed, and saved again with both. */
	CHECK(put(WALKED, 100u) && !there(names) && taken_out(WALKED, 3u) && put(OTHER, 101u), "fixture: rows moved");
	CHECK(as_the_directory(WALKED) && as_the_directory(OTHER) && fzn_persist_file_index_reads(&store) == 1u,
	      "after a write the index does not follow, or the directory is read again");
	CHECK(fzn_file_names_save(&file) && fzn_file_names_save(&file), "saved again");
	stopped();
	CHECK(started() && as_the_directory(WALKED) && as_the_directory(OTHER) && fzn_persist_file_index_reads(&store) == 0u,
	      "a slot walked in one run is not kept for the next");
	/* A ROW WRITTEN OVER, REMOVED AND MADE in a store whose names were taken. */
	CHECK(taken_out(WALKED, 5u) && put(WALKED, 5u) && taken_out(OTHER, 7u) && as_the_directory(WALKED)
	              && as_the_directory(OTHER) && fzn_persist_file_index_reads(&store) == 0u,
	      "names taken do not follow this store's writes");
	stopped();
}

/* A KILL after a write: nothing is taken, though the clock need not have moved. */
static void test_killed(void)
{
	CHECK(started() == 0, "names were taken though rows were written after");
	CHECK(as_the_directory(WALKED) && fzn_file_names_save(&file) && put(WALKED, 110u) && !there(names),
	      "the names outlast the next write");
	stopped();
	CHECK(!started() && as_the_directory(WALKED), "killed after a write, a row is missing");
	stopped();
}

/* WRITTEN MEANWHILE BY WHO KEEPS NO NAMES, an older build or a hand; put back from a copy;
 * and another directory's. */
static void test_the_directory_moved(void)
{
	fzn_persist_file_t plain;
	const fzn_persist_ops_t *p;
	uint8_t subject[FZN_PUBKEY_LEN], one = 1u;

	CHECK(!started() && as_the_directory(WALKED) && fzn_file_names_save(&file), "fixture: saved");
	stopped();
	ticked();
	p = fzn_persist_file_init(&plain, dir);
	subject_of(subject, 120u);
	CHECK(p->save(p->ctx, WALKED, subject, &one, 1u) && there(names), "fixture: an older build wrote");
	CHECK(!started() && as_the_directory(WALKED), "what an older build wrote is not there");
	CHECK(fzn_file_names_save(&file) && copied(names, kept), "fixture: a copy of the names");
	ticked();
	CHECK(taken_out(WALKED, 120u), "fixture: a row gone since");
	stopped();
	CHECK(copied(kept, names) && !started() && as_the_directory(WALKED), "the names of an earlier day were taken");

	/* AND MOVED BY ANOTHER WHILE THIS RUNS: not saved as this one has it. */
	ticked();
	CHECK(p->save(p->ctx, WALKED, subject, &one, 1u) && !fzn_file_names_save(&file), "saved though another moved the directory");
	CHECK(as_the_directory(WALKED) && fzn_file_names_save(&file), "read again, it is not saved");
	ticked();
	stopped();

	/* A FILE THAT IS NO ROW, said to be one's own, leaves the names standing. */
	CHECK(started(), "fixture: taken");
	(void)as_the_directory(WALKED);
	fzn_persist_file_index_beside(&store, 0);
	(void)snprintf(kept + strlen(dir), sizeof(kept) - strlen(dir), "/beside");
	CHECK(!there(names) && copied("/proc/self/cmdline", kept), "fixture: a file beside the rows");
	fzn_persist_file_index_beside(&store, 1);
	CHECK(as_the_directory(WALKED) && fzn_persist_file_index_reads(&store) == 0u && fzn_file_names_save(&file),
	      "a file of one's own beside the rows has the directory read again");
	stopped();
}

/* CUT SHORT, by a power cut as it is not synced, or a byte of it changed. */
static void test_a_file_damaged(void)
{
	static uint8_t was[65536];
	uint8_t n;
	size_t len, i;
	FILE *f = fopen(names, "rb");

	CHECK(f != NULL, "fixture: the names");
	if (!f)
		return;
	len = fread(was, 1u, sizeof(was), f);
	(void)fclose(f);
	for (i = 0; i < 2u * len; i += 1u + i / 16u) {
		if (i >= len)
			was[i - len] ^= 1u;
		if ((f = fopen(names, "wb")) == NULL)
			break;
		(void)fwrite(was, 1u, i < len ? i : len, f);
		(void)fclose(f);
		if (started())
			break;
		stopped();
		if (i >= len)
			was[i - len] ^= 1u;
	}
	CHECK(i >= 2u * len, "names cut short or changed were taken");
	CHECK(!started() && as_the_directory(WALKED), "and nothing else is read then");
	for (n = 0; n < 121u; n++) {
		(void)taken_out(WALKED, n);
		(void)taken_out(OTHER, n);
	}
	CHECK(as_the_directory(WALKED) && fzn_file_names_save(&file), "fixture: no rows");
	stopped();
	CHECK(started() && listed(ops, WALKED, (uint8_t(*)[FZN_PUBKEY_LEN])was) == 0u
	              && fzn_persist_file_index_reads(&store) == 0u,
	      "a slot walked and empty is not kept as such");
	stopped();
}

/* A ROW MADE BY ANOTHER PROGRAM right after the names were written, in the same tick of the
 * file system's clock; and where its times say nothing, no names are kept at all. */
static void test_times_that_say_nothing(void)
{
	size_t seen = 0;
	uint8_t n;

	for (n = 0; n < 20u; n++) {
		fzn_persist_file_t another;
		const fzn_persist_ops_t *o;
		uint8_t subject[FZN_PUBKEY_LEN];

		(void)started();
		if (as_the_directory(WALKED) && put(WALKED, 150u) && fzn_file_names_save(&file)
		    && (o = fzn_persist_file_init(&another, dir)) != NULL) {
			subject_of(subject, (uint8_t)(160u + n));
			seen += (size_t)(o->save(o->ctx, WALKED, subject, &n, 1u) != 0);
		}
		stopped();
		(void)started();
		seen += (size_t)as_the_directory(WALKED);
		stopped();
	}
	CHECK(seen == 40u, "a row made right after the names were written is in no walk");

	(void)started();
	(void)unlink(names); /* one that speaks of an earlier moment */
	CHECK(as_the_directory(WALKED) && put(WALKED, 151u), "fixture: a row");
	whole_seconds = 1;
	CHECK(!fzn_file_names_save(&file) && !there(names), "names were kept by a time in whole seconds");
	whole_seconds = 0;
	clock_moved = 3600;
	CHECK(!fzn_file_names_save(&file) && !there(names), "names were kept by a time ahead of the clock");
	clock_moved = 0;
	CHECK(fzn_file_names_save(&file) && there(names), "the clock right again, they were not");
	for (n = 150u; n < 180u; n++)
		if (n < 152u || n >= 160u)
			CHECK(taken_out(WALKED, n), "a row of this case would not go");
	stopped();
}

int main(void)
{
	(void)snprintf(dir, sizeof(dir), "/tmp/fzn-file-names-test-XXXXXX");
	if (!mkdtemp(dir)) {
		fprintf(stderr, "file_names_test: could not make the scratch directory\n");
		return 1;
	}
	(void)snprintf(names, sizeof(names), "%s/start/names", dir);
	(void)snprintf(kept, sizeof(kept), "%s/start/kept", dir);
	test_a_start_reads_no_directory();
	test_killed();
	test_the_directory_moved();
	test_a_file_damaged();
	test_times_that_say_nothing();
	(void)unlink(kept); /* the file beside */
	(void)snprintf(kept, sizeof(kept), "%s/start/kept", dir);
	(void)unlink(kept);
	(void)unlink(names);
	(void)snprintf(kept, sizeof(kept), "%s/start", dir);
	CHECK(rmdir(kept) == 0 && rmdir(dir) == 0, "the scratch directory would not go: the suite left a file it did not name");
	if (failures) {
		fprintf(stderr, "file_names_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("file_names_test: all %d checks passed\n", checks);
	return 0;
}
