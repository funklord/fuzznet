/* Roots found in an array of rows that come and go, project.md sec 2400: held against the
 * same rows looked through one by one. Exit 0 only if every check passes. */

#include "../root_index.h"

#include <stdio.h>
#include <string.h>

#include "../../blob/blob.h"

static int checks, failed;

#define CHECK(ok, why) \
	do { \
		checks++; \
		if (!(ok)) { \
			failed++; \
			fprintf(stderr, "  FAIL root_index_test.c:%d: %s\n", __LINE__, why); \
		} \
	} while (0)

#define MOST 3000u

static struct row {
	uint8_t root[FZN_BLOB_HASH_LEN];
	unsigned of;
} rows[MOST];
static size_t n;
static uint8_t held[2u * MOST];

static uint32_t turn = 2463534242u;

static uint32_t drawn(void)
{
	turn ^= turn << 13;
	turn ^= turn >> 17;
	turn ^= turn << 5;
	return turn;
}

/* ROOTS THAT DIFFER IN ONE PLACE ALONE, by turns at either end. */
static void root_of(unsigned of, uint8_t root[FZN_BLOB_HASH_LEN])
{
	memset(root, 0x5a, FZN_BLOB_HASH_LEN);
	memcpy(root + (of & 1u ? 0u : FZN_BLOB_HASH_LEN - sizeof(of)), &of, sizeof(of));
}

static int all_found(const fzn_root_index_t *x)
{
	uint8_t root[FZN_BLOB_HASH_LEN];
	unsigned of;

	for (of = 0; of < 2u * MOST; of++) {
		size_t at;

		root_of(of, root);
		at = fzn_root_index_find(x, rows, sizeof(rows[0]), n, root);
		if (held[of] ? at >= n || rows[at].of != of : at != SIZE_MAX)
			return 0;
	}
	return 1;
}

int main(void)
{
	fzn_root_index_t x = { 0 };
	uint8_t root[FZN_BLOB_HASH_LEN];
	size_t steps, used = 0, i;
	int good = 1;

	root_of(1u, root);
	CHECK(fzn_root_index_find(&x, NULL, sizeof(rows[0]), 0u, root) == SIZE_MAX, "a root was found among none");
	fzn_root_index_removed(&x, rows, sizeof(rows[0]), 0u, 0u);
	for (steps = 0; steps < 60000u; steps++) {
		const unsigned of = drawn() % (2u * MOST);

		root_of(of, root);
		/* FILLED, then as many gone as come, then emptied. */
		if (!held[of] && n < MOST && steps < 50000u) {
			memcpy(rows[n].root, root, sizeof(root));
			rows[n++].of = of;
			held[of] = 1;
			fzn_root_index_added(&x, rows, sizeof(rows[0]), n);
		} else if (held[of]) {
			const size_t at = fzn_root_index_find(&x, rows, sizeof(rows[0]), n, root);

			if (at >= n || rows[at].of != of) {
				good = 0;
				break;
			}
			fzn_root_index_removed(&x, rows, sizeof(rows[0]), n, at);
			rows[at] = rows[--n];
			held[of] = 0;
		}
		if (steps % 5000u == 0u)
			good &= all_found(&x);
	}
	CHECK(good && all_found(&x) && x.room, "a root was lost, or found that had gone");
	for (i = 0; i < x.room; i++)
		used += x.places[i] != 0;
	CHECK(used == n, "the index holds rows that are gone");
	fzn_root_index_made(&x, rows, sizeof(rows[0]), n);
	CHECK(all_found(&x), "a root was lost as the index was made anew");
	/* NO INDEX, as without memory: looked through. */
	fzn_root_index_free(&x);
	CHECK(!x.room && all_found(&x), "without an index a root was not found");
	printf("root_index_test: %d check(s), %d failed\n", checks, failed);
	return failed ? 1 : 0;
}
