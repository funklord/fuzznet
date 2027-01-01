/* Tests for persist/start_rows.c: the rows a start reads, in one file, sec 2281.
 *
 * WHAT IS COUNTED IS THE OPENING OF ROWS, by the store's own count: a file that is believed
 * when it should not be gives other bytes than the store's, and one never believed opens
 * every row. Each start is a store opened anew over the same directory.
 *
 * THE SCRATCH IS NAMED AND REMOVED BY NAME, and a directory that will not go fails the
 * suite.
 */

#define _GNU_SOURCE /* mkdtemp, memmem */

#include "../start_rows.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int failures;
static int checks;

#define CHECK(cond, what)                                                                          \
	do {                                                                                       \
		checks++;                                                                          \
		if (!(cond)) {                                                                     \
			failures++;                                                                \
			fprintf(stderr, "  FAIL start_rows_test.c:%d: %s\n", __LINE__, what);      \
		}                                                                                  \
	} while (0)

#define WALKED FZN_PERSIST_SETTING
#define ITEM FZN_PERSIST_BUCKET_ITEM
#define SECRET FZN_PERSIST_OWN_IDENTITY
#define ROWS 300u

static int mix_hash(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
	uint64_t h = 0x84222325cbf29ce4ull;
	size_t i;

	(void)ctx;
	for (i = 0; i < in_len; i++)
		h = (h ^ in[i]) * 0x100000001b3ull;
	for (i = 0; i < out_len; i++) {
		h = (h ^ (h >> 29)) * 0xbf58476d1ce4e5b9ull;
		out[i] = (uint8_t)(h >> 56);
	}
	return 1;
}

static const fzn_hash_ops_t HASH = { mix_hash, NULL };
static char dir[64];

struct run {
	fzn_persist_file_t file;
	fzn_start_rows_t rows;
	fzn_persist_ops_t ops;
};

static void subject_of(uint8_t out[FZN_PUBKEY_LEN], unsigned i)
{
	uint8_t in[2] = { (uint8_t)i, (uint8_t)(i >> 8) };

	(void)mix_hash(NULL, out, FZN_PUBKEY_LEN, in, sizeof(in));
}

static size_t bytes_of(uint8_t out[64], unsigned i, unsigned version)
{
	return (size_t)snprintf((char *)out, 64u, "row %u as it is in version %u%.*s", i, version, (int)(i % 7u), "......");
}

static void start(struct run *r)
{
	uint8_t kinds[FZN_PERSIST_FILE_SLOT_MAX + 1u] = { 0 };

	kinds[WALKED] = FZN_START_ROWS_ALL;
	kinds[ITEM] = FZN_START_ROWS_GATHERED;
	(void)fzn_persist_file_init(&r->file, dir);
	fzn_persist_file_index_on(&r->file);
	fzn_start_rows_open(&r->rows, &r->file, &HASH, kinds, &r->ops);
}

static void stop(struct run *r)
{
	fzn_start_rows_close(&r->rows);
	fzn_persist_file_index_off(&r->file);
}

static int save(struct run *r, fzn_persist_slot_t slot, unsigned i, unsigned version)
{
	uint8_t subject[FZN_PUBKEY_LEN], bytes[64];
	const size_t len = bytes_of(bytes, i, version);

	subject_of(subject, i);
	return r->ops.save(r->ops.ctx, slot, subject, bytes, len);
}

/* Whether row `i` reads as `version` has it; 0 for a version is one that is not there. */
static int reads_as(struct run *r, fzn_persist_slot_t slot, unsigned i, unsigned version)
{
	uint8_t subject[FZN_PUBKEY_LEN], want[64], got[64];
	const size_t len = bytes_of(want, i, version);
	size_t n = 0;
	int ok;

	subject_of(subject, i);
	ok = r->ops.load(r->ops.ctx, slot, subject, got, sizeof(got), &n);
	return version ? ok && n == len && memcmp(got, want, len) == 0 : !ok;
}

static int counted(void *arg, const uint8_t subject[FZN_PUBKEY_LEN])
{
	(void)subject;
	++*(unsigned *)arg;
	return 1;
}

/* A walk of the kind, each row read: how many of them are as `version` has them. */
static unsigned walk(struct run *r, unsigned version)
{
	unsigned i, n = 0, right = 0;

	(void)r->ops.each(r->ops.ctx, WALKED, counted, &n);
	for (i = 0; i < ROWS; i++)
		right += (unsigned)reads_as(r, WALKED, i, version);
	return n == ROWS ? right : 0;
}

static void a_tick(void)
{
	const struct timespec t = { 0, 50000000 };

	(void)nanosleep(&t, NULL);
}

static int write_all(struct run *r)
{
	int more;

	while ((more = fzn_start_rows_write(&r->rows, 1000u)) == 1)
		;
	return more == 0;
}

/* Whether the file has `words` anywhere in it. */
static int file_says(const char *words)
{
	char path[96];
	uint8_t *all;
	struct stat st;
	int fd, found = 0;

	(void)snprintf(path, sizeof(path), "%s/start/rows", dir);
	fd = open(path, O_RDONLY);
	if (fd < 0 || fstat(fd, &st) != 0)
		return fd < 0 ? 0 : (close(fd), 0);
	all = malloc((size_t)st.st_size + 1u);
	if (all && read(fd, all, (size_t)st.st_size) == st.st_size)
		found = memmem(all, (size_t)st.st_size, words, strlen(words)) != NULL;
	free(all);
	(void)close(fd);
	return found;
}

static int file_cut(long by, int flip_at)
{
	char path[96];
	struct stat st;
	uint8_t b;
	int fd, ok;

	(void)snprintf(path, sizeof(path), "%s/start/rows", dir);
	fd = open(path, O_RDWR);
	if (fd < 0 || fstat(fd, &st) != 0)
		return 0;
	if (by)
		ok = ftruncate(fd, st.st_size - by) == 0;
	else
		ok = pread(fd, &b, 1u, flip_at) == 1 && (b ^= 0x40u, pwrite(fd, &b, 1u, flip_at) == 1);
	(void)close(fd);
	return ok;
}

static void test_a_start_reads_one_file(void)
{
	struct run r;
	unsigned i, held = 0;

	start(&r);
	for (i = 0; i < ROWS; i++)
		held += (unsigned)save(&r, WALKED, i, 1u);
	CHECK(held == ROWS && walk(&r, 1u) == ROWS, "the rows are there");
	CHECK(r.rows.served == 0u, "a first start has no file to go by");
	CHECK(save(&r, SECRET, 1u, 77u) && reads_as(&r, SECRET, 1u, 77u), "a kind not named goes by");
	CHECK(fzn_start_rows_write(&r.rows, 1000u) == -1, "nothing is written while the start is on");
	a_tick();
	fzn_start_rows_over(&r.rows);
	CHECK(write_all(&r) && r.rows.held == ROWS && r.rows.short_of == 0u, "every row read is in the file");
	CHECK(!file_says("version 77"), "but none of a kind that is not named");
	stop(&r);

	start(&r);
	CHECK(r.rows.held == ROWS, "the next start has them all");
	r.file.rows_read = 0;
	CHECK(walk(&r, 1u) == ROWS && r.file.rows_read == 0u, "and opens none of their files");
	CHECK(r.rows.served == ROWS, "each given from the one file");
	fzn_start_rows_over(&r.rows);
	CHECK(walk(&r, 1u) == ROWS && r.file.rows_read == ROWS, "once it is over they are the store's again");
	stop(&r);
}

static void test_a_row_that_moved(void)
{
	fzn_persist_file_t other;
	uint8_t subject[FZN_PUBKEY_LEN], bytes[64];
	struct run r;

	/* BY ITSELF, in a start and after it. */
	start(&r);
	CHECK(file_says("row 5 as it is in version 1"), "the file says a row");
	CHECK(save(&r, WALKED, 5u, 2u) && reads_as(&r, WALKED, 5u, 2u), "a row saved while the start is on reads as saved");
	CHECK(!file_says("row 5 as it is in version 1"), "and what it was is out of the file at once");
	CHECK(file_says("row 6 as it is in version 1"), "its neighbour stays");
	r.file.rows_read = 0;
	CHECK(save(&r, WALKED, 6u, 1u) && file_says("row 6 as it is in version 1"),
	      "the same saved again writes nothing, and the file's stands");
	fzn_start_rows_over(&r.rows);
	subject_of(subject, 7u);
	CHECK(r.ops.remove(r.ops.ctx, WALKED, subject) && !file_says("row 7 as it is in version 1"), "one let go of is out of it");
	CHECK(r.rows.held == ROWS - 2u && r.rows.short_of == 1u, "one is missing from it, and one is no more");
	stop(&r);

	/* THE STORE WRITTEN WITH NOBODY SAYING, as by a backup put back. */
	(void)fzn_persist_file_init(&other, dir);
	subject_of(subject, 8u);
	CHECK(other.ops.save(other.ops.ctx, WALKED, subject, bytes, bytes_of(bytes, 8u, 3u)), "another wrote one");
	subject_of(subject, 9u);
	CHECK(other.ops.remove(other.ops.ctx, WALKED, subject), "and removed one");
	start(&r);
	CHECK(reads_as(&r, WALKED, 8u, 3u), "the one written reads as the store has it");
	CHECK(reads_as(&r, WALKED, 9u, 0u), "the one removed is not there");
	CHECK(reads_as(&r, WALKED, 5u, 2u) && reads_as(&r, WALKED, 7u, 0u) && reads_as(&r, WALKED, 10u, 1u), "nor is any other changed");
	CHECK(r.rows.held == ROWS - 4u && r.rows.short_of == 2u, "and the file is two short");
	CHECK(save(&r, WALKED, 7u, 1u) && save(&r, WALKED, 9u, 1u) && save(&r, WALKED, 5u, 1u) && save(&r, WALKED, 8u, 1u),
	      "put back as they were");
	a_tick();
	CHECK(walk(&r, 1u) == ROWS, "all are as they were");
	fzn_start_rows_over(&r.rows);
	CHECK(write_all(&r) && r.rows.held == ROWS, "and in the file again");
	stop(&r);
}

static void test_what_is_new(void)
{
	struct run r;
	uint8_t subject[FZN_PUBKEY_LEN];
	unsigned i;

	start(&r);
	CHECK(walk(&r, 1u) == ROWS, "a start");
	fzn_start_rows_over(&r.rows);
	CHECK(save(&r, WALKED, ROWS, 1u) && save(&r, ITEM, 1u, 1u) && save(&r, ITEM, 2u, 1u), "rows made later");
	CHECK(r.rows.short_of == 1u, "one of a kind a start reads all of is one the next reads");
	CHECK(reads_as(&r, ITEM, 1u, 1u) && r.rows.short_of == 1u, "one of a kind found through others is not for being read");
	r.rows.gathering = 1;
	CHECK(reads_as(&r, ITEM, 2u, 1u) && r.rows.short_of == 2u, "but is while they are gathered");
	r.rows.gathering = 0;
	a_tick();
	CHECK(write_all(&r) && r.rows.held == ROWS + 2u, "both are in the file");
	subject_of(subject, ROWS);
	CHECK(r.ops.remove(r.ops.ctx, WALKED, subject), "one goes");
	CHECK(r.rows.short_of == 0u && r.rows.held == ROWS + 1u, "and is not missed");
	/* CHANGED WHILE THE NEXT FILE IS WRITTEN, before its place in it and after. */
	CHECK(fzn_start_rows_write(&r.rows, 0u) == 1, "a part of the next file");
	for (i = 0; i < ROWS; i += 50u)
		CHECK(save(&r, WALKED, i, 4u), "rows change as it is written");
	a_tick();
	CHECK(write_all(&r), "and it is written");
	CHECK(!file_says("row 0 as it is in version 1") && !file_says("row 250 as it is in version 1")
	              && !file_says("row 50 as it is in version 1"),
	      "no row is in it as it was");
	stop(&r);
	start(&r);
	for (i = 0; i < ROWS; i++)
		if (!reads_as(&r, WALKED, i, i % 50u ? 1u : 4u))
			break;
	CHECK(i == ROWS, "and the next start reads every one as it is");
	CHECK(reads_as(&r, ITEM, 2u, 1u), "the gathered one too");
	for (i = 0; i < ROWS; i += 50u)
		CHECK(save(&r, WALKED, i, 1u), "put back");
	subject_of(subject, 1u);
	CHECK(r.ops.remove(r.ops.ctx, ITEM, subject), "tidied");
	subject_of(subject, 2u);
	CHECK(r.ops.remove(r.ops.ctx, ITEM, subject), "tidied");
	a_tick();
	(void)walk(&r, 1u);
	fzn_start_rows_over(&r.rows);
	CHECK(write_all(&r) && r.rows.held == ROWS && r.rows.n == ROWS, "and nothing of what went is remembered");
	stop(&r);
}

/* A ROW WRITTEN JUST NOW is left out: another write in this tick would leave its time alone. */
static void test_a_row_of_this_moment(void)
{
	struct run r;

	start(&r);
	(void)walk(&r, 1u);
	a_tick();
	fzn_start_rows_over(&r.rows);
	CHECK(save(&r, WALKED, 3u, 5u), "one saved");
	CHECK(write_all(&r) && r.rows.held == ROWS - 1u && r.rows.short_of == 1u, "and left for the next time");
	CHECK(!file_says("row 3 as it is in version"), "no version of it is there");
	a_tick();
	CHECK(write_all(&r) && r.rows.held == ROWS && file_says("row 3 as it is in version 5"), "which has it");
	CHECK(save(&r, WALKED, 3u, 1u), "put back");
	a_tick();
	CHECK(write_all(&r), "and written");
	stop(&r);
}

static void test_a_file_that_is_broken(void)
{
	struct run r;
	size_t held;

	CHECK(file_cut(10, 0), "its end is cut off, as by a power cut");
	start(&r);
	CHECK(r.rows.held == ROWS - 1u, "all but the last are held");
	CHECK(walk(&r, 1u) == ROWS, "and every row reads");
	/* WHAT COULD NOT BE READ OF IT could not be blanked either. */
	CHECK(!file_says("row 3 as") && r.rows.lost, "a file not read to its end is there still, and not to be written anew");
	a_tick();
	fzn_start_rows_over(&r.rows);
	CHECK(write_all(&r) && r.rows.held == ROWS && !r.rows.lost && file_says("row 3 as"), "and it was not written anew");
	stop(&r);
	CHECK(file_cut(0, 20000), "a byte of it is another");
	start(&r);
	held = r.rows.held;
	CHECK(held > 50u && held < ROWS - 10u, "what comes before it is held, and nothing after");
	CHECK(walk(&r, 1u) == ROWS, "and every row reads");
	a_tick();
	fzn_start_rows_over(&r.rows);
	CHECK(write_all(&r), "written for the next");
	stop(&r);
	CHECK(file_cut(0, 0), "another version's");
	start(&r);
	CHECK(r.rows.held == 0u && walk(&r, 1u) == ROWS, "is passed over, and every row reads");
	a_tick();
	fzn_start_rows_over(&r.rows);
	CHECK(write_all(&r) && r.rows.held == ROWS, "and it is written anew");
	stop(&r);
	start(&r);
	CHECK(r.rows.held == ROWS, "for the next start");
	stop(&r);
}

/* A ROW LET GO, or changed, by a program that knows nothing of the file. */
static void test_what_another_let_go(void)
{
	struct run r;
	uint8_t subject[FZN_PUBKEY_LEN], bytes[64];

	(void)fzn_persist_file_init(&r.file, dir);
	subject_of(subject, 7u);
	CHECK(r.file.ops.remove(r.file.ops.ctx, WALKED, subject), "another program lets go of row 7");
	subject_of(subject, 8u);
	CHECK(r.file.ops.save(r.file.ops.ctx, WALKED, subject, bytes, bytes_of(bytes, 8u, 2u)), "and changes row 8");
	CHECK(file_says("row 7 as") && file_says("row 8 as"), "the file has both as they were");
	start(&r);
	CHECK(reads_as(&r, WALKED, 7u, 0u) && reads_as(&r, WALKED, 8u, 2u) && reads_as(&r, WALKED, 9u, 1u), "each reads as it is");
	CHECK(!file_says("row 7 as"), "what the store let go of stays in the file");
	CHECK(!file_says("row 8 as"), "and what it changed");
	CHECK(file_says("row 9 as"), "the others went with them");
	CHECK(save(&r, WALKED, 7u, 1u) && save(&r, WALKED, 8u, 1u), "put back");
	stop(&r);
}

static void tidy(void)
{
	struct run r;
	uint8_t subject[FZN_PUBKEY_LEN];
	char path[96];
	unsigned i;

	start(&r);
	for (i = 0; i <= ROWS; i++) {
		subject_of(subject, i);
		(void)r.ops.remove(r.ops.ctx, WALKED, subject);
	}
	subject_of(subject, 1u);
	(void)r.ops.remove(r.ops.ctx, SECRET, subject);
	stop(&r);
	(void)snprintf(path, sizeof(path), "%s/start/rows", dir);
	(void)unlink(path);
	(void)snprintf(path, sizeof(path), "%s/start", dir);
	CHECK(rmdir(path) == 0, "nothing else is left in the start's directory");
	CHECK(rmdir(dir) == 0, "nor in the store's");
}

int main(void)
{
	(void)snprintf(dir, sizeof(dir), "/tmp/fzn-start-rows-XXXXXX");
	if (!mkdtemp(dir)) {
		fprintf(stderr, "start_rows_test: no scratch directory\n");
		return 1;
	}
	test_a_start_reads_one_file();
	test_a_row_that_moved();
	test_what_is_new();
	test_a_row_of_this_moment();
	test_a_file_that_is_broken();
	test_what_another_let_go();
	tidy();
	if (failures) {
		fprintf(stderr, "start_rows_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("start_rows_test: all %d checks passed\n", checks);
	return 0;
}
