/* last_way_test -- where each host of the estate was last heard, sec 2218:
 * kept per host, read once, and written seldom.
 *
 * An in-memory store; no files, no forks, fixed loops.
 */

#include "../last_way.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                   \
	do {                                                                                \
		checks++;                                                                   \
		if (!(cond)) {                                                              \
			failures++;                                                         \
			fprintf(stderr, "  FAIL last_way_test.c:%d: %s\n", __LINE__, what); \
		}                                                                           \
	} while (0)

#define ROWS 24

static struct row {
	int used;
	uint8_t subject[32];
	uint8_t bytes[80];
	size_t len;
} rows[ROWS];
static int saves, loads, fail_saves;

static struct row *row_of(const uint8_t *subject, int make)
{
	int i;

	for (i = 0; i < ROWS; i++)
		if (rows[i].used && memcmp(rows[i].subject, subject, 32u) == 0)
			return &rows[i];
	for (i = 0; make && i < ROWS; i++)
		if (!rows[i].used) {
			rows[i].used = 1;
			memcpy(rows[i].subject, subject, 32u);
			return &rows[i];
		}
	return NULL;
}

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out, size_t cap, size_t *len)
{
	struct row *r = slot == FZN_PERSIST_LAST_WAY ? row_of(subject, 0) : NULL;

	(void)ctx;
	loads++;
	if (!r || r->len > cap)
		return 0;
	memcpy(out, r->bytes, r->len);
	*len = r->len;
	return 1;
}

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, const uint8_t *bytes, size_t len)
{
	struct row *r;

	(void)ctx;
	saves++;
	if (fail_saves || slot != FZN_PERSIST_LAST_WAY || len > sizeof(rows[0].bytes) || !(r = row_of(subject, 1)))
		return 0;
	memcpy(r->bytes, bytes, len);
	r->len = len;
	return 1;
}

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	struct row *r = slot == FZN_PERSIST_LAST_WAY ? row_of(subject, 0) : NULL;

	(void)ctx;
	if (r)
		r->used = 0;
	return 1;
}

static int mem_each(void *ctx, fzn_persist_slot_t slot, int (*fn)(void *arg, const uint8_t subject[FZN_PUBKEY_LEN]), void *arg)
{
	int i;

	(void)ctx;
	for (i = 0; slot == FZN_PERSIST_LAST_WAY && i < ROWS; i++)
		if (rows[i].used && !fn(arg, rows[i].subject))
			return 0;
	return 1;
}

static int is(fzn_last_ways_t *w, const uint8_t host[32], const char *at, unsigned port)
{
	const fzn_last_way_t *r = fzn_last_way_of(w, host);

	return r && strcmp(r->at, at) == 0 && r->port == port;
}

int main(void)
{
	static const uint8_t FIRST[] = { 1u, 0, 0, 0, 0, 0, 0, 0x03u, 0xe8u, 0x0fu, 0xa0u, 9u, '1', '9', '2', '.', '0', '.', '2', '.', '4' };
	fzn_persist_ops_t store;
	fzn_last_ways_t w, again;
	uint8_t a[32], b[32], k[32];
	const uint64_t t = 5000000u;
	struct row *r;
	int i, had;

	memset(&store, 0, sizeof(store));
	store.load = mem_load;
	store.save = mem_save;
	store.remove = mem_remove;
	store.each = mem_each;
	memset(&w, 0, sizeof(w));
	memset(&again, 0, sizeof(again));
	w.store = again.store = &store;
	memset(a, 0xaa, sizeof(a));
	memset(b, 0xbb, sizeof(b));

	CHECK(!fzn_last_way_of(&w, a), "a host never heard has a way");
	CHECK(fzn_last_way_heard(&w, a, "192.0.2.4", 4000u, 1000u, t) == FZN_LAST_WAY_OK && is(&w, a, "192.0.2.4", 4000u),
	      "a host first heard was not kept");
	r = row_of(a, 0);
	CHECK(r && r->len == sizeof(FIRST) && memcmp(r->bytes, FIRST, sizeof(FIRST)) == 0, "the row is not as laid out");
	CHECK(!fzn_last_way_of(&w, b), "hearing one host gave another a way");

	/* AT REST: heard there again and again, nothing is written or read. */
	had = saves + loads;
	for (i = 1; i <= 90; i++)
		if (fzn_last_way_heard(&w, a, "192.0.2.4", 4000u, 1000u, t + (uint64_t)i * 20000u) != FZN_LAST_WAY_SAME)
			break;
	CHECK(i == 91 && saves + loads == had, "a host heard where it was cost the store something");

	/* HEARD BY TWO WAYS, one of them the one kept: that one stays. */
	CHECK(fzn_last_way_heard(&w, a, "10.0.0.7", 4000u, 2000u, t + 1810000u) == FZN_LAST_WAY_SAME
	              && is(&w, a, "192.0.2.4", 4000u),
	      "a way beside the one kept took its place");
	/* MOVED: the way kept quiet a minute, and the new one is written. */
	CHECK(fzn_last_way_heard(&w, a, "10.0.0.7", 4000u, 2000u, t + 1860000u) == FZN_LAST_WAY_OK && is(&w, a, "10.0.0.7", 4000u),
	      "a host that moved was not followed");
	/* A PORT ANEW EACH MINUTE is written each ten. */
	had = saves;
	for (i = 1; i <= 30; i++)
		(void)fzn_last_way_heard(&w, a, "10.0.0.7", (uint16_t)(5000 + i), 3000u, t + 1860000u + (uint64_t)i * 60000u);
	CHECK(saves - had == 3, "a port anew each minute was not written each ten minutes");

	/* READ BACK, as after a restart, and the first move after it written at once. */
	CHECK(is(&again, a, "10.0.0.7", 5030u) && again.n == 1u && again.unread == 0u, "it did not read back");
	CHECK(fzn_last_way_heard(&again, a, "2001:db8::7", 41000u, 4000u, 10u) == FZN_LAST_WAY_OK && is(&again, a, "2001:db8::7", 41000u),
	      "the first move after a restart waited");

	/* MORE THAN THE TABLE BEGINS WITH, and one taken out of the middle. */
	for (i = 0; i < 20; i++) {
		memset(k, i + 1, sizeof(k));
		CHECK(fzn_last_way_heard(&again, k, "10.0.0.8", (uint16_t)(100 + i), 1u, 10u) == FZN_LAST_WAY_OK, "a host was not kept");
	}
	memset(k, 5, sizeof(k));
	CHECK(fzn_last_way_forget(&again, k) && !fzn_last_way_of(&again, k) && !row_of(k, 0), "one forgotten is kept");
	for (i = 0; i < 20; i++) {
		memset(k, i + 1, sizeof(k));
		CHECK(i == 4 || is(&again, k, "10.0.0.8", (unsigned)(100 + i)), "forgetting one lost another");
	}

	/* REFUSED: no address, no port, and a store that will not write says so. */
	CHECK(fzn_last_way_heard(&again, b, "", 1u, 1u, 1u) == FZN_LAST_WAY_MALFORMED
	              && fzn_last_way_heard(&again, b, "a b", 1u, 1u, 1u) == FZN_LAST_WAY_MALFORMED
	              && fzn_last_way_heard(&again, b, "10.0.0.8", 0u, 1u, 1u) == FZN_LAST_WAY_MALFORMED && !fzn_last_way_of(&again, b),
	      "what is no way was kept");
	fail_saves = 1;
	CHECK(fzn_last_way_heard(&again, b, "10.0.0.8", 9u, 1u, 1u) == FZN_LAST_WAY_BACKEND, "a refused write was OK");
	fail_saves = 0;

	/* A ROW NOT ONE is counted and passed over. */
	fzn_last_ways_free(&w);
	w.store = &store;
	r = row_of(a, 0);
	r->bytes[0] = 2u;
	CHECK(!fzn_last_way_of(&w, a) && w.unread == 1u && w.n == 19u, "a version-2 row was read, or the others not");

	fzn_last_ways_free(&w);
	fzn_last_ways_free(&again);
	if (failures) {
		fprintf(stderr, "last_way_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("last_way_test: all %d checks passed\n", checks);
	return 0;
}
