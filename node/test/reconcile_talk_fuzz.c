/*
 * A fuzz harness for reconciliation's talks, `node/reconcile.h`: two peers at
 * once over one set of claims (sec 2116), the append-only kinds by bucket, and
 * their pushes. sec 2130.
 *
 * WHY THIS ONE. A host asks its peers at once and fetches what several list
 * from one of them, so what one peer answers decides what another is asked;
 * and it keeps what each listed between passes. reconcile_fuzz bends one peer
 * of the class round, asked alone.
 *
 * THE PEER LIES BY MUTATION, the first of the two and so the one whose claims
 * come first: each answer bent, or lost, with a chance of its own. The other is
 * honest. Both hold A's items: some fifty small ones in a few buckets, and two
 * large ones taken a piece at a time.
 *
 * THE PROPERTY: the lying peer gains nothing by standing beside the honest
 * one. After TWO passes, both beside the liar, B holds every item of A's, under
 * A's buckets, and nothing else -- so no answer kept an item from B, put one in,
 * or filed one where it is not; every pass ends within a bounded number of asks;
 * and what a talk keeps stays under half a mebibyte. A push to the liar ends too, and an
 * answer to a bent request keeps to its room.
 *
 * FLOORS: a run that never bent an answer, never took an item over from the
 * liar, or never went through a large item has not tested what it claims.
 *
 * The fixtures are buckets_test's, copied, and the mutation reconcile_fuzz's.
 */

#include "../reconcile.h"

#include "../../wire/bytes.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FUZZ_DEFAULT_CASES 300u
#define FUZZ_MIN_CASES 100u
/* ASKS one pass of both talks may take: some two hundred honest. */
#define ASKS_MOST 60000u
#define ROOM_MOST (512u * 1024u)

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

/* ---- a store per node ---------------------------------------------------- */

#define ROWS 256

struct row {
	int used;
	fzn_persist_slot_t slot;
	uint8_t subject[FZN_PUBKEY_LEN];
	uint8_t bytes[FZN_BUCKETS_ITEM_MAX + 64u];
	size_t len;
};

struct mem {
	struct row rows[ROWS];
};

static struct row *row_of(struct mem *m, fzn_persist_slot_t slot, const uint8_t *subject, int make)
{
	int i, free_one = -1;

	for (i = 0; i < ROWS; i++) {
		if (!m->rows[i].used) {
			if (free_one < 0)
				free_one = i;
			continue;
		}
		if (m->rows[i].slot == slot && memcmp(m->rows[i].subject, subject, FZN_PUBKEY_LEN) == 0)
			return &m->rows[i];
	}
	if (!make || free_one < 0)
		return NULL;
	m->rows[free_one].used = 1;
	m->rows[free_one].slot = slot;
	memcpy(m->rows[free_one].subject, subject, FZN_PUBKEY_LEN);
	return &m->rows[free_one];
}

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                    size_t cap, size_t *len)
{
	struct row *r = row_of((struct mem *)ctx, slot, subject, 0);

	if (!r || r->len > cap)
		return 0;
	memcpy(out, r->bytes, r->len);
	*len = r->len;
	return 1;
}

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                    const uint8_t *bytes, size_t len)
{
	struct row *r;

	r = row_of((struct mem *)ctx, slot, subject, 1);
	if (!r || len > sizeof(r->bytes))
		return 0;
	memcpy(r->bytes, bytes, len);
	r->len = len;
	return 1;
}

static int mem_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max, size_t *count)
{
	struct mem *m = (struct mem *)ctx;
	size_t n = 0;
	int i;

	for (i = 0; i < ROWS; i++)
		if (m->rows[i].used && m->rows[i].slot == slot) {
			if (n >= max)
				return 0;
			memcpy(out + n * FZN_PUBKEY_LEN, m->rows[i].subject, FZN_PUBKEY_LEN);
			n++;
		}
	*count = n;
	return 1;
}

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	struct row *r = row_of((struct mem *)ctx, slot, subject, 0);

	if (r)
		memset(r, 0, sizeof(*r));
	return 1;
}

static struct mem mem_a, mem_b;
static fzn_persist_ops_t store_a = { mem_load, mem_save, mem_list, mem_remove, &mem_a, NULL, NULL };
static fzn_persist_ops_t store_b = { mem_load, mem_save, mem_list, mem_remove, &mem_b, NULL, NULL };
static const fzn_buckets_t A = { &store_a, &HASH };
static const fzn_buckets_t B = { &store_b, &HASH };

/* ---- the generator and the lie ------------------------------------------ */

static uint32_t rng;

static uint32_t next(void)
{
	rng ^= rng << 13;
	rng ^= rng >> 17;
	rng ^= rng << 5;
	return rng;
}

static uint32_t below(uint32_t n)
{
	return n ? next() % n : 0u;
}

static size_t bend(uint8_t *buf, size_t len, size_t room)
{
	size_t i, at, n, b;

	switch (below(6u)) {
	case 0:
		for (i = 1u + below(4u); i > 0 && len; i--)
			buf[below((uint32_t)len)] ^= (uint8_t)(1u << below(8u));
		return len;
	case 1:
		return len ? below((uint32_t)len) : 0u;
	case 2:
		n = below(64u);
		for (i = 0; i < n && len < room; i++)
			buf[len++] = (uint8_t)next();
		return len;
	case 3:
		if (len >= 2u) {
			at = below((uint32_t)(len - 1u));
			b = below(2u) ? 0xffu : 0x00u;
			buf[at] = (uint8_t)b;
			buf[at + 1u] = (uint8_t)b;
		}
		return len;
	case 4:
		if (len >= 2u) {
			at = below((uint32_t)len);
			n = 1u + below((uint32_t)(len - at));
			if (len + n <= room) {
				memmove(buf + at + n, buf + at, len - at);
				len += n;
			}
		}
		return len;
	default:
		if (len >= 2u) {
			uint8_t t;

			at = below((uint32_t)len);
			b = below((uint32_t)len);
			t = buf[at];
			buf[at] = buf[b];
			buf[b] = t;
		}
		return len;
	}
}

/* ---- the items ----------------------------------------------------------- */

/* AN ITEM SAYS WHOSE IT IS and of which month in its first five bytes, as every
 * kind's does in its own way, and the filer judges it by them. */
#define KIND FZN_BUCKETS_LOGS
#define LARGE_LEN 9000u
#define LARGE_ITEMS 2u

static void subject_of(uint8_t out[FZN_PUBKEY_LEN], uint8_t seed)
{
	size_t i;

	for (i = 0; i < FZN_PUBKEY_LEN; i++)
		out[i] = (uint8_t)(seed * 7u + i);
}

static void item_head(uint8_t *item, uint8_t seed, uint32_t month)
{
	item[0] = seed;
	fzn_put_be32(item + 1u, month);
}

static int its_place(const uint8_t *subject, uint32_t month, const uint8_t *item, size_t len)
{
	uint8_t s[FZN_PUBKEY_LEN];

	if (len < 5u)
		return 0;
	subject_of(s, item[0]);
	return memcmp(s, subject, sizeof(s)) == 0 && fzn_get_be32(item + 1u) == month;
}

/* A HOST'S LARGE ITEMS, and the one place it puts another together. */
struct large {
	const fzn_buckets_t *b;
	struct {
		int used;
		uint8_t id[FZN_BUCKETS_ID_LEN], bytes[LARGE_LEN];
	} items[LARGE_ITEMS];
	uint8_t staging[LARGE_LEN], staging_id[FZN_BUCKETS_ID_LEN];
	size_t staged;
};
static struct large large_a, large_b;

static struct {
	unsigned long bent, lost, whole, passed, large, pushed, requests_bent, requests_answered;
} cov;

static int large_read(void *ctx, const uint8_t *ref, size_t ref_len, uint64_t offset, uint8_t *out, size_t n)
{
	const struct large *l = (const struct large *)ctx;
	size_t i;

	for (i = 0; i < LARGE_ITEMS; i++)
		if (ref_len == FZN_BUCKETS_ID_LEN && l->items[i].used && memcmp(l->items[i].id, ref, ref_len) == 0
		    && offset <= LARGE_LEN && n <= LARGE_LEN - offset) {
			memcpy(out, l->items[i].bytes + offset, n);
			return 1;
		}
	return 0;
}

static int large_stage(void *ctx, const uint8_t id[FZN_BUCKETS_ID_LEN], uint64_t total, uint64_t offset,
                       const uint8_t *bytes, size_t n)
{
	struct large *l = (struct large *)ctx;

	if (total != LARGE_LEN)
		return 0;
	if (offset == 0u) {
		memcpy(l->staging_id, id, FZN_BUCKETS_ID_LEN);
		l->staged = 0;
	}
	if (memcmp(l->staging_id, id, FZN_BUCKETS_ID_LEN) != 0 || offset != l->staged || n > LARGE_LEN - offset)
		return 0;
	memcpy(l->staging + offset, bytes, n);
	l->staged += n;
	return 1;
}

static int large_keep(struct large *l, const uint8_t *subject, uint32_t month, const uint8_t *bytes,
                      const uint8_t id[FZN_BUCKETS_ID_LEN])
{
	size_t i;

	/* ONE HELD ALREADY IS KEPT AGAIN where it is, as the kinds' own do: a talk that took
	 * another's over may bring what that one finished meanwhile. */
	for (i = 0; i < LARGE_ITEMS && l->items[i].used && memcmp(l->items[i].id, id, FZN_BUCKETS_ID_LEN) != 0; i++)
		;
	if (i == LARGE_ITEMS)
		return 0;
	l->items[i].used = 1;
	memcpy(l->items[i].id, id, FZN_BUCKETS_ID_LEN);
	memcpy(l->items[i].bytes, bytes, LARGE_LEN);
	return fzn_buckets_add_ref(l->b, KIND, subject, month, id, LARGE_LEN, id, FZN_BUCKETS_ID_LEN, NULL) == FZN_BUCKETS_OK;
}

static fzn_node_apply_outcome_t large_finish(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
                                             const uint8_t id[FZN_BUCKETS_ID_LEN], uint64_t total)
{
	struct large *l = (struct large *)ctx;
	uint8_t got[FZN_BUCKETS_ID_LEN];

	if (l->staged != total || memcmp(l->staging_id, id, FZN_BUCKETS_ID_LEN) != 0
	    || !fzn_buckets_id(&HASH, l->staging, l->staged, got) || memcmp(got, id, FZN_BUCKETS_ID_LEN) != 0
	    || !its_place(subject, month, l->staging, l->staged))
		return FZN_NODE_APPLY_REFUSED;
	cov.large++;
	return large_keep(l, subject, month, l->staging, id) ? FZN_NODE_APPLY_APPLIED : FZN_NODE_APPLY_NOT_SAVED;
}

static fzn_node_apply_outcome_t file(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
                                     const uint8_t *item, size_t len)
{
	const struct large *l = (const struct large *)ctx;

	if (!its_place(subject, month, item, len))
		return FZN_NODE_APPLY_REFUSED;
	return fzn_buckets_add(l->b, KIND, subject, month, item, len, NULL) == FZN_BUCKETS_OK ? FZN_NODE_APPLY_APPLIED
	                                                                                      : FZN_NODE_APPLY_NOT_SAVED;
}

static const fzn_reconcile_filer_t FILER_A = { file, NULL, &large_a, large_stage, large_finish, large_read,
	                                       NULL, NULL, NULL, NULL };

/* ---- the peers ------------------------------------------------------------ */

static unsigned bent_one_in;

static size_t answer(const uint8_t *request, size_t len, uint8_t *reply, size_t room)
{
	static const uint8_t SENDER[FZN_PUBKEY_LEN] = { 0xb0 };
	fzn_reconcile_server_t srv;

	memset(&srv, 0, sizeof(srv));
	srv.sender = SENDER;
	srv.store = &store_a;
	srv.hash = &HASH;
	srv.takers[KIND] = &FILER_A;
	return fzn_reconcile_serve(&srv, request, len, reply, room);
}

static int bent_request(const uint8_t *request, size_t len)
{
	static uint8_t bent[FZN_RECONCILE_REQUEST_MAX + 64u], reply[8192];
	const size_t room = 1u + below(sizeof(reply) - 1u);
	size_t n;

	/* NOT A PIECE PUSHED, which A would take: a bent one may be whole. */
	if (len > sizeof(bent) || request[1] >= FZN_RECONCILE_ITEM_PUT)
		return 1;
	memcpy(bent, request, len);
	len = bend(bent, len, sizeof(bent));
	if (len > 1u && bent[1] >= FZN_RECONCILE_ITEM_PUT)
		return 1;
	n = answer(bent, len, reply, room);
	cov.requests_bent++;
	cov.requests_answered += n > 0u;
	return n <= room;
}

/* BOTH TALKS STEPPED to their ends, the first's answers bent: 0 where they have
 * none. */
static int step_both(fzn_reconcile_talk_t *talks[2])
{
	static uint8_t request[FZN_RECONCILE_REQUEST_MAX], replies[2][8192];
	const uint8_t *got[2] = { NULL, NULL };
	size_t got_len[2] = { 0, 0 }, len = 0, asks = 0, i;
	int live[2] = { talks[0] != NULL, talks[1] != NULL };
	fzn_reconcile_err_t err;

	while (live[0] || live[1])
		for (i = 0; i < 2u; i++) {
			if (!live[i])
				continue;
			live[i] = fzn_reconcile_talk_step(talks[i], got[i], got_len[i], request, sizeof(request), &len, &err);
			if (!live[i])
				continue;
			if (++asks > ASKS_MOST)
				return 0;
			got_len[i] = answer(request, len, replies[i], sizeof(replies[i]));
			if (i == 0u && below(8u) == 0u && !bent_request(request, len))
				return 0;
			if (i == 0u && below(bent_one_in) == 0u) {
				if (below(8u) == 0u) {
					got_len[i] = 0;
					cov.lost++;
				} else {
					got_len[i] = bend(replies[i], got_len[i], sizeof(replies[i]));
					cov.bent++;
				}
			}
			got[i] = got_len[i] ? replies[i] : NULL;
		}
	return 1;
}

static int same_buckets(void)
{
	static fzn_bucket_t a[64], b[64];
	size_t na = 0, nb = 0, i;

	if (fzn_buckets_list(&A, KIND, a, 64u, &na) != FZN_BUCKETS_OK
	    || fzn_buckets_list(&B, KIND, b, 64u, &nb) != FZN_BUCKETS_OK || na != nb)
		return 0;
	for (i = 0; i < na; i++)
		if (memcmp(a[i].subject, b[i].subject, FZN_PUBKEY_LEN) != 0 || a[i].month != b[i].month
		    || a[i].count != b[i].count || memcmp(a[i].digest, b[i].digest, sizeof(a[i].digest)) != 0)
			return 0;
	return 1;
}

static int the_items(void)
{
	static uint8_t big[LARGE_LEN];
	const unsigned n = 20u + below(40u);
	uint8_t s[FZN_PUBKEY_LEN], item[80], id[FZN_BUCKETS_ID_LEN];
	size_t len, i;
	unsigned k;

	memset(&mem_a, 0, sizeof(mem_a));
	memset(&mem_b, 0, sizeof(mem_b));
	memset(&large_a, 0, sizeof(large_a));
	memset(&large_b, 0, sizeof(large_b));
	large_a.b = &A;
	large_b.b = &B;
	for (k = 0; k < n; k++) {
		const uint8_t seed = (uint8_t)(1u + below(3u));
		const uint32_t month = 700u + below(2u);

		len = 9u + below(60u);
		for (i = 0; i < len; i++)
			item[i] = (uint8_t)next();
		item_head(item, seed, month);
		fzn_put_be32(item + 5u, k);
		subject_of(s, seed);
		if (fzn_buckets_add(&A, KIND, s, month, item, len, NULL) != FZN_BUCKETS_OK
		    || (below(4u) == 0u && fzn_buckets_add(&B, KIND, s, month, item, len, NULL) != FZN_BUCKETS_OK))
			return 0;
	}
	for (k = 0; k < LARGE_ITEMS; k++) {
		for (i = 0; i < LARGE_LEN; i++)
			big[i] = (uint8_t)next();
		item_head(big, (uint8_t)(1u + k), 700u);
		subject_of(s, (uint8_t)(1u + k));
		if (!fzn_buckets_id(&HASH, big, LARGE_LEN, id) || !large_keep(&large_a, s, 700u, big, id))
			return 0;
	}
	return 1;
}

static int fuzz_one(unsigned long c)
{
	fzn_reconcile_claims_t *claims = fzn_reconcile_claims_new();
	fzn_reconcile_talk_t *talks[2] = { fzn_reconcile_talk_new(claims), fzn_reconcile_talk_new(claims) };
	fzn_reconcile_talk_t *alone[2] = { talks[0], NULL };
	fzn_reconcile_settled_t noted[2];
	fzn_reconcile_filer_t filers[2];
	fzn_reconcile_bucket_tally_t tallies[2];
	uint8_t peers[2][FZN_PUBKEY_LEN];
	const char *what = NULL;
	int pass, i;

	rng = (uint32_t)(c * 2654435761u) ^ 0x85ebca6bu;
	if (!rng)
		rng = 1u;
	bent_one_in = 2u + below(12u);
	memset(noted, 0, sizeof(noted));
	for (i = 0; i < 2; i++) {
		memset(peers[i], 0xe1 + i, sizeof(peers[i]));
		noted[i].hash = &HASH;
		memcpy(noted[i].peer, peers[i], sizeof(peers[i]));
		filers[i] = FILER_A;
		filers[i].ctx = &large_b;
		filers[i].settled = &noted[i];
	}
	if (!claims || !talks[0] || !talks[1] || !the_items())
		what = "the hosts would not set up";
	/* THREE PASSES: a large item can be left in the first, the liar staging the other; be
	 * claimed by the liar in the second, who breaks it off after the honest one has gone by;
	 * and is then the honest one's. */
	for (pass = 0; pass < 3 && !what; pass++) {
		fzn_reconcile_claims_clear(claims);
		for (i = 0; i < 2; i++) {
			noted[i].now = 1000u + (uint64_t)pass;
			fzn_reconcile_talk_with(talks[i], peers[i], &HASH, 1000u + (uint64_t)pass);
			if (fzn_reconcile_buckets_begin(talks[i], &B, KIND, &filers[i], &tallies[i]) != FZN_RECONCILE_OK)
				what = "a talk would not begin";
		}
		if (!what && !step_both(talks))
			what = "a pass did not end, or an answer passed its room";
		cov.passed += fzn_reconcile_claims_passed(claims);
	}
	if (!what && !same_buckets())
		what = "after three passes beside a lying peer, B does not hold what A does";
	cov.whole += !what;
	/* AND PUSHED TO THE LIAR, B holding two items more. */
	if (!what) {
		uint8_t s[FZN_PUBKEY_LEN], item[16];

		subject_of(s, 1u);
		memset(item, 0x5a, sizeof(item));
		item_head(item, 1u, 700u);
		bent_one_in = 12u;
		if (fzn_buckets_add(&B, KIND, s, 700u, item, sizeof(item), NULL) != FZN_BUCKETS_OK)
			what = "one more at B";
		else if (fzn_reconcile_push_begin(talks[0], &B, KIND, NULL, &filers[0], NULL, &tallies[0]) != FZN_RECONCILE_OK)
			what = "a push would not begin";
		else if (!step_both(alone))
			what = "a push did not end";
		cov.pushed += tallies[0].sent;
	}
	if (!what && (fzn_reconcile_talk_room(talks[0]) > ROOM_MOST || fzn_reconcile_talk_room(talks[1]) > ROOM_MOST))
		what = "a talk kept more than its room";
	for (i = 0; i < 2; i++) {
		fzn_reconcile_talk_free(talks[i]);
		fzn_reconcile_settled_free(&noted[i]);
	}
	fzn_reconcile_claims_free(claims);
	if (what)
		printf("reconcile_talk_fuzz: case %lu: %s\n", c, what);
	return what == NULL;
}

int main(int argc, char **argv)
{
	unsigned long cases = FUZZ_DEFAULT_CASES, c;

	if (argc > 1)
		cases = strtoul(argv[1], NULL, 10);
	if (cases == 0)
		cases = FUZZ_DEFAULT_CASES;
	if (cases < FUZZ_MIN_CASES) {
		printf("reconcile_talk_fuzz: %lu cases is below FUZZ_MIN_CASES (%u), so this run will not report success.\n",
		       cases, (unsigned)FUZZ_MIN_CASES);
		return 1;
	}
	for (c = 0; c < cases; c++)
		if (!fuzz_one(c + 1u)) {
			printf("reconcile_talk_fuzz: FAILED on case %lu\n", c + 1u);
			return 1;
		}
	if (cov.bent < cases || cov.passed < cases || cov.large < cases || cov.pushed < cases / 4u
	    || cov.requests_answered < cases / 4u) {
		printf("reconcile_talk_fuzz: REACHED TOO LITTLE -- %lu answers bent, %lu items passed over for the other talk, %lu "
		       "large taken, %lu pushed, %lu of %lu bent requests answered, in %lu cases\n", cov.bent, cov.passed,
		       cov.large, cov.pushed, cov.requests_answered, cov.requests_bent, cases);
		return 1;
	}
	printf("reconcile_talk_fuzz: %lu cases, %lu answers bent and %lu lost, %lu items passed over for the other talk, %lu "
	       "large taken, %lu pushed, %lu of %lu bent requests answered; after three passes beside the liar B held A's\n",
	       cases, cov.bent, cov.lost, cov.passed, cov.large, cov.pushed, cov.requests_answered, cov.requests_bent);
	return 0;
}
