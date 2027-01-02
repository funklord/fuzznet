/* Tests for node/buckets.c, and for node/reconcile.c's exchange of them:
 * what a node holds of an append-only kind, by bucket. sec 564.
 *
 * TWO NODES IN ONE PROCESS, each its own in-memory store. A asks B by
 * calling B's answer directly. Items here are opaque bytes and the filer
 * keeps whatever hashes to its id: judging an item is its kind's business
 * (`node/messages_test` judges lines), and this file is about holding and
 * moving them.
 *
 * HOW IT TERMINATES: no forks, fixed loops, a fixed store of rows.
 */

#include "../buckets.h"
#include "../reconcile.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
static int checks;

#define CHECK(cond, what)                                                                      \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL buckets_test.c:%d: %s\n", __LINE__, what);      \
		}                                                                              \
	} while (0)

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

#define ROWS 1000

struct row {
	int used;
	fzn_persist_slot_t slot;
	uint8_t subject[FZN_PUBKEY_LEN];
	uint8_t bytes[FZN_BUCKETS_ITEM_MAX + 64u];
	size_t len;
};

struct mem {
	struct row rows[ROWS];
	/* The save that fails, counting from 1; 0 for none. */
	int fail_at, saves;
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
	struct mem *m = (struct mem *)ctx;
	struct row *r;

	if (m->fail_at && ++m->saves == m->fail_at)
		return 0;
	r = row_of(m, slot, subject, 1);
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

static size_t rows_in(const struct mem *m, fzn_persist_slot_t slot)
{
	size_t n = 0;
	int i;

	for (i = 0; i < ROWS; i++)
		n += m->rows[i].used && m->rows[i].slot == slot;
	return n;
}

static struct mem mem_a, mem_b;
static fzn_persist_ops_t store_a = { mem_load, mem_save, mem_list, mem_remove, &mem_a, NULL, NULL };
static fzn_persist_ops_t store_b = { mem_load, mem_save, mem_list, mem_remove, &mem_b, NULL, NULL };
static const fzn_buckets_t A = { &store_a, &HASH };
static const fzn_buckets_t B = { &store_b, &HASH };

static void fresh(void)
{
	memset(&mem_a, 0, sizeof(mem_a));
	memset(&mem_b, 0, sizeof(mem_b));
}

static void subject_of(uint8_t out[FZN_PUBKEY_LEN], uint8_t seed)
{
	size_t i;

	for (i = 0; i < FZN_PUBKEY_LEN; i++)
		out[i] = (uint8_t)(seed * 7u + i);
}

/* Item `n`: `len` bytes that differ from every other n's. */
static size_t item_of(uint8_t *out, unsigned n, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++)
		out[i] = (uint8_t)(n * 31u + i * 7u + (i >> 8));
	out[0] = (uint8_t)n;
	out[1] = (uint8_t)(n >> 8);
	return len;
}

static int add_n(const fzn_buckets_t *b, const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
                 unsigned n, size_t len)
{
	uint8_t item[FZN_BUCKETS_ITEM_MAX];

	return fzn_buckets_add(b, FZN_BUCKETS_MESSAGES, subject, month, item, item_of(item, n, len),
	                       NULL)
	       == FZN_BUCKETS_OK;
}

/* ---- holding ----------------------------------------------------------------- */

static void test_an_item_is_held_once(void)
{
	uint8_t s[FZN_PUBKEY_LEN], item[64], id[FZN_BUCKETS_ID_LEN], out[FZN_BUCKETS_ITEM_MAX];
	uint8_t got_subject[FZN_PUBKEY_LEN];
	uint32_t got_month = 0;
	size_t len = item_of(item, 1u, 40u), got = 0;
	fzn_bucket_t k;
	int added = -1;

	fresh();
	subject_of(s, 1);
	CHECK(fzn_buckets_add(&A, FZN_BUCKETS_MESSAGES, s, 680u, item, len, &added) == FZN_BUCKETS_OK
	              && added == 1,
	      "an item was not taken");
	CHECK(fzn_buckets_id(&HASH, item, len, id) && fzn_buckets_has(&A, FZN_BUCKETS_MESSAGES, id),
	      "an item taken is not held");
	CHECK(fzn_buckets_item(&A, FZN_BUCKETS_MESSAGES, id, out, sizeof(out), &got, got_subject,
	                       &got_month)
	                      == FZN_BUCKETS_OK
	              && got == len && memcmp(out, item, len) == 0
	              && memcmp(got_subject, s, sizeof(s)) == 0 && got_month == 680u,
	      "an item does not read back as it was taken, under its bucket");
	CHECK(fzn_buckets_add(&A, FZN_BUCKETS_MESSAGES, s, 680u, item, len, &added) == FZN_BUCKETS_OK
	              && added == 0,
	      "an item taken twice was not taken once");
	CHECK(fzn_buckets_bucket(&A, FZN_BUCKETS_MESSAGES, s, 680u, &k) == FZN_BUCKETS_OK
	              && k.count == 1u,
	      "an item taken twice is counted twice");
	CHECK(fzn_buckets_add(&A, (fzn_buckets_kind_t)9, s, 680u, item, len, NULL)
	                      == FZN_BUCKETS_MALFORMED
	              && fzn_buckets_add(&A, FZN_BUCKETS_MESSAGES, s, 680u, item, 0u, NULL)
	                         == FZN_BUCKETS_MALFORMED
	              && fzn_buckets_add(&A, FZN_BUCKETS_MESSAGES, s, 680u, out,
	                                 FZN_BUCKETS_ITEM_MAX + 1u, NULL)
	                         == FZN_BUCKETS_MALFORMED,
	      "an unknown kind, an empty item or an oversized one was taken");
	/* A ROW OF NO SHAPE, sec 1382: the item's row cut to its head, its
	 * length nought -- an empty item, which the schema's `len [min = 1]`
	 * refuses. Read as the schema says it is no row, so nothing is served:
	 * not an item of no bytes. (A mark of 2 would not do: every reader
	 * takes a mark other than 1 as not indexed, schema or no.) */
	{
		size_t i, bent = 0;

		for (i = 0; i < ROWS; i++)
			if (mem_a.rows[i].used && mem_a.rows[i].slot == FZN_PERSIST_BUCKET_ITEM
			    && mem_a.rows[i].len == 41u + len) {
				mem_a.rows[i].bytes[39] = 0u; /* fzn_buckets_item.len */
				mem_a.rows[i].bytes[40] = 0u;
				mem_a.rows[i].len = 41u;
				bent++;
			}
		CHECK(bent == 1u
		              && fzn_buckets_item(&A, FZN_BUCKETS_MESSAGES, id, out, sizeof(out), &got, NULL, NULL)
		                         == FZN_BUCKETS_ABSENT
		              && !fzn_buckets_has(&A, FZN_BUCKETS_MESSAGES, id),
		      "an item row of no bytes was served");
	}
}

/* THE DIGEST IS THE SET'S, whatever order it was learned in -- and moves
 * when the set does. */
static void test_a_digest_is_the_set_s(void)
{
	uint8_t s[FZN_PUBKEY_LEN];
	fzn_bucket_t a, b;

	fresh();
	subject_of(s, 2);
	CHECK(add_n(&A, s, 700u, 1u, 30u) && add_n(&A, s, 700u, 2u, 30u) && add_n(&A, s, 700u, 3u, 30u)
	              && add_n(&B, s, 700u, 3u, 30u) && add_n(&B, s, 700u, 1u, 30u)
	              && add_n(&B, s, 700u, 2u, 30u),
	      "fixture: three items each, in two orders");
	CHECK(fzn_buckets_bucket(&A, FZN_BUCKETS_MESSAGES, s, 700u, &a) == FZN_BUCKETS_OK
	              && fzn_buckets_bucket(&B, FZN_BUCKETS_MESSAGES, s, 700u, &b) == FZN_BUCKETS_OK
	              && a.count == 3u && b.count == 3u
	              && memcmp(a.digest, b.digest, sizeof(a.digest)) == 0,
	      "the same items in another order digest otherwise");
	CHECK(add_n(&B, s, 700u, 4u, 30u)
	              && fzn_buckets_bucket(&B, FZN_BUCKETS_MESSAGES, s, 700u, &b) == FZN_BUCKETS_OK
	              && memcmp(a.digest, b.digest, sizeof(a.digest)) != 0,
	      "a fourth item left the digest where it was");
	CHECK(fzn_buckets_bucket(&A, FZN_BUCKETS_MESSAGES, s, 701u, &b) == FZN_BUCKETS_OK
	              && b.count == 0u && memcmp(a.digest, b.digest, sizeof(a.digest)) != 0,
	      "an empty month digests as a full one");
}

/* IDS BY PAGE, across a chunk's end, in the order they were taken. */
static void test_ids_page_across_chunks(void)
{
	static uint8_t ids[80][FZN_BUCKETS_ID_LEN];
	uint8_t s[FZN_PUBKEY_LEN], item[64], id[FZN_BUCKETS_ID_LEN];
	uint64_t total = 0;
	size_t n = 0, m = 0;
	unsigned i;
	int all = 1, ordered = 1;

	fresh();
	subject_of(s, 3);
	for (i = 0; i < 70u; i++)
		all &= add_n(&A, s, 702u, i, 20u);
	CHECK(all, "fixture: seventy items in one bucket");
	CHECK(fzn_buckets_ids(&A, FZN_BUCKETS_MESSAGES, s, 702u, 0u, ids, 50u, &n, &total)
	                      == FZN_BUCKETS_OK
	              && n == 50u && total == 70u
	              && fzn_buckets_ids(&A, FZN_BUCKETS_MESSAGES, s, 702u, 50u, ids + 50, 30u, &m,
	                                 &total)
	                         == FZN_BUCKETS_OK
	              && m == 20u,
	      "seventy ids do not page as fifty and twenty");
	for (i = 0; i < 70u; i++) {
		fzn_buckets_id(&HASH, item, item_of(item, i, 20u), id);
		ordered &= memcmp(ids[i], id, sizeof(id)) == 0;
	}
	CHECK(ordered, "the ids are not the items' in the order they were taken");
	CHECK(rows_in(&mem_a, FZN_PERSIST_BUCKET_IDS) == 2u,
	      "seventy ids are not two chunks of at most sixty-four");
}

static void test_buckets_list_in_order(void)
{
	fzn_bucket_t out[8];
	uint8_t s1[FZN_PUBKEY_LEN], s2[FZN_PUBKEY_LEN];
	size_t n = 0;

	fresh();
	subject_of(s1, 9);
	subject_of(s2, 4);
	CHECK(add_n(&A, s1, 705u, 1u, 20u) && add_n(&A, s2, 706u, 2u, 20u)
	              && add_n(&A, s2, 704u, 3u, 20u),
	      "fixture: three buckets");
	CHECK(fzn_buckets_list(&A, FZN_BUCKETS_MESSAGES, out, 8u, &n) == FZN_BUCKETS_OK && n == 3u,
	      "three buckets do not list as three");
	CHECK(n == 3u && memcmp(out[0].subject, out[1].subject, FZN_PUBKEY_LEN) == 0
	              && out[0].month == 704u && out[1].month == 706u
	              && memcmp(out[1].subject, out[2].subject, FZN_PUBKEY_LEN) < 0,
	      "buckets do not list by subject and then month");
	CHECK(fzn_buckets_list(&A, FZN_BUCKETS_MESSAGES, out, 2u, &n) == FZN_BUCKETS_FULL,
	      "three buckets listed into room for two was not full");
}

static void test_a_bucket_let_go_is_gone(void)
{
	uint8_t s[FZN_PUBKEY_LEN], item[64], id[FZN_BUCKETS_ID_LEN], ids[4][FZN_BUCKETS_ID_LEN];
	fzn_bucket_t out[4];
	uint64_t total = 1;
	size_t n = 9, len;

	fresh();
	subject_of(s, 5);
	CHECK(add_n(&A, s, 710u, 1u, 20u) && add_n(&A, s, 710u, 2u, 20u)
	              && add_n(&A, s, 711u, 3u, 20u),
	      "fixture: two buckets");
	len = item_of(item, 1u, 20u);
	fzn_buckets_id(&HASH, item, len, id);
	CHECK(fzn_buckets_drop(&A, FZN_BUCKETS_MESSAGES, s, 710u) == FZN_BUCKETS_OK
	              && fzn_buckets_gone(&A, FZN_BUCKETS_MESSAGES, s, 710u)
	              && !fzn_buckets_gone(&A, FZN_BUCKETS_MESSAGES, s, 711u),
	      "a bucket let go is not gone, or its neighbour is");
	CHECK(!fzn_buckets_has(&A, FZN_BUCKETS_MESSAGES, id)
	              && rows_in(&mem_a, FZN_PERSIST_BUCKET_ITEM) == 1u,
	      "a gone bucket's items are still held");
	CHECK(fzn_buckets_add(&A, FZN_BUCKETS_MESSAGES, s, 710u, item, len, NULL) == FZN_BUCKETS_GONE
	              && !fzn_buckets_has(&A, FZN_BUCKETS_MESSAGES, id),
	      "a gone bucket took an item again");
	CHECK(fzn_buckets_list(&A, FZN_BUCKETS_MESSAGES, out, 4u, &n) == FZN_BUCKETS_OK && n == 1u
	              && out[0].month == 711u,
	      "a gone bucket is still listed");
	CHECK(fzn_buckets_ids(&A, FZN_BUCKETS_MESSAGES, s, 710u, 0u, ids, 4u, &n, &total)
	                      == FZN_BUCKETS_OK
	              && n == 0u && total == 0u,
	      "a gone bucket still names ids");
}

/* A CRASH PART WAY THROUGH A TAKING, at each save in turn: the item, its
 * chunk, its count, its mark. Taken again, it is held and counted once. */
static void test_a_crash_part_way_is_taken_once(void)
{
	uint8_t s[FZN_PUBKEY_LEN], item[64], id[FZN_BUCKETS_ID_LEN];
	size_t len;
	int at, all = 1;

	subject_of(s, 6);
	len = item_of(item, 7u, 30u);
	fzn_buckets_id(&HASH, item, len, id);
	for (at = 1; at <= 4; at++) {
		fzn_bucket_t k;

		fresh();
		/* One item first, so the crash lands in a chunk already begun. */
		add_n(&A, s, 720u, 1u, 30u);
		mem_a.saves = 0;
		mem_a.fail_at = at;
		all &= fzn_buckets_add(&A, FZN_BUCKETS_MESSAGES, s, 720u, item, len, NULL)
		       == FZN_BUCKETS_BACKEND;
		mem_a.fail_at = 0;
		all &= !fzn_buckets_has(&A, FZN_BUCKETS_MESSAGES, id);
		all &= fzn_buckets_add(&A, FZN_BUCKETS_MESSAGES, s, 720u, item, len, NULL)
		       == FZN_BUCKETS_OK;
		all &= fzn_buckets_has(&A, FZN_BUCKETS_MESSAGES, id);
		all &= fzn_buckets_bucket(&A, FZN_BUCKETS_MESSAGES, s, 720u, &k) == FZN_BUCKETS_OK
		       && k.count == 2u;
		if (!all)
			fprintf(stderr, "    crash at save %d\n", at);
	}
	CHECK(all, "an item whose taking crashed part way is not held once, counted once");
}

/* THE SAME AT A CHUNK'S END: sixty-four held, the sixty-fifth crashes
 * after its count and before its mark, and is not counted again. */
static void test_a_crash_at_a_chunk_s_end(void)
{
	uint8_t s[FZN_PUBKEY_LEN], item[64];
	fzn_bucket_t k;
	unsigned i;
	int all = 1;

	fresh();
	subject_of(s, 8);
	for (i = 0; i < FZN_BUCKETS_CHUNK - 1u; i++)
		all &= add_n(&A, s, 721u, i, 20u);
	mem_a.saves = 0;
	mem_a.fail_at = 4;
	all &= fzn_buckets_add(&A, FZN_BUCKETS_MESSAGES, s, 721u, item, item_of(item, 99u, 20u), NULL)
	       == FZN_BUCKETS_BACKEND;
	mem_a.fail_at = 0;
	all &= add_n(&A, s, 721u, 99u, 20u) && add_n(&A, s, 721u, 100u, 20u);
	CHECK(all && fzn_buckets_bucket(&A, FZN_BUCKETS_MESSAGES, s, 721u, &k) == FZN_BUCKETS_OK
	              && k.count == FZN_BUCKETS_CHUNK + 1u,
	      "the chunk's last id, crashed before its mark, was counted twice");
}

/* ---- the exchange ------------------------------------------------------------ */

static uint8_t answer_buf[8192];
/* The asked node's store, and a reply size it answers within. */
static struct asked {
	const fzn_persist_ops_t *store;
	size_t cap;
	int lie; /* 1: flip a byte of every item sent */
	size_t asks;
	const fzn_reconcile_gate_t *gate; /* the asked node's, NULL for none */
	/* WHETHER IT ANSWERS AN ASK FOR MANY ITEMS (sec 2253), as a host from before it does not;
	 * how many it was put, and refused ones among them. */
	int many;
	size_t many_asks;
	/* THE SAME of an ask for many buckets' lists (sec 2278). */
	int lists;
	size_t lists_asks;
} asked;

static int ask(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply,
               size_t reply_cap, size_t *reply_len)
{
	struct asked *a = (struct asked *)ctx;
	size_t cap = a->cap && a->cap < reply_cap ? a->cap : reply_cap;
	size_t n;

	if (request_len > 1u && request[1] == (uint8_t)FZN_RECONCILE_ITEMS_QUERY) {
		a->many_asks++;
		if (!a->many) {
			/* As an older host refuses what it does not know. */
			memcpy(reply, "malformed no such message", 25u);
			*reply_len = 25u;
			return 1;
		}
	}
	if (request_len > 1u && request[1] == (uint8_t)FZN_RECONCILE_LISTS_QUERY) {
		a->lists_asks++;
		if (!a->lists) {
			memcpy(reply, "malformed no such message", 25u);
			*reply_len = 25u;
			return 1;
		}
	}
	n = fzn_reconcile_answer_gated(a->store, &HASH, NULL, a->gate, request, request_len, answer_buf, cap);
	a->asks++;
	if (!n)
		return 0;
	if (a->lie && n > FZN_RECONCILE_ITEM_HEAD_LEN && answer_buf[1] == FZN_RECONCILE_ITEM)
		answer_buf[FZN_RECONCILE_ITEM_HEAD_LEN] ^= 0x01u;
	memcpy(reply, answer_buf, n);
	*reply_len = n;
	return 1;
}

/* The filer: whatever hashes to its id is kept under the bucket it came
 * from, unless the subject is the one refused. */
static uint8_t refused_subject[FZN_PUBKEY_LEN];
static int wanted_months_below;

static fzn_node_apply_outcome_t keep_it(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN],
                                        uint32_t month, const uint8_t *item, size_t len)
{
	if (memcmp(subject, refused_subject, FZN_PUBKEY_LEN) == 0)
		return FZN_NODE_APPLY_REFUSED;
	return fzn_buckets_add((const fzn_buckets_t *)ctx, FZN_BUCKETS_MESSAGES, subject, month, item,
	                       len, NULL)
	                       == FZN_BUCKETS_OK
	               ? FZN_NODE_APPLY_APPLIED
	               : FZN_NODE_APPLY_NOT_SAVED;
}

static int months_wanted(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month)
{
	(void)ctx;
	(void)subject;
	return wanted_months_below == 0 || month < (uint32_t)wanted_months_below;
}

/* THE BUCKETS `wanted` DECLINED, as the round tells them, sec 792. */
static struct {
	size_t calls;
	uint32_t month;
	uint64_t count;
} declined;

static void note_declined(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
                          uint64_t count)
{
	(void)ctx;
	(void)subject;
	declined.calls++;
	declined.month = month;
	declined.count = count;
}

/* WHAT B NOTES AS SETTLED, sec 1882, or NULL. */
static fzn_reconcile_settled_t *remembering;

/* THE BUCKETS TAKEN, sec 2068: begun and ended in pairs, round every ask the
 * fetch makes -- what the kind counts against the rule that wanted it. */
static struct {
	size_t begun, ended, asks_inside, asks_at_begin;
	int open;
} taking;
static size_t asks_so_far(void)
{
	return asked.asks;
}

static void note_taking(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month, int begun)
{
	(void)ctx;
	(void)subject;
	(void)month;
	if (begun) {
		taking.begun++;
		taking.open = 1;
		taking.asks_at_begin = asks_so_far();
	} else {
		taking.ended++;
		taking.open = 0;
		taking.asks_inside += asks_so_far() - taking.asks_at_begin;
	}
}

static fzn_reconcile_err_t round_b_from_a(fzn_reconcile_bucket_tally_t *t, size_t cap)
{
	static uint8_t reply[8192];
	fzn_reconcile_filer_t filer = { keep_it, months_wanted, (void *)&B, NULL,
		                        NULL,    NULL,          note_declined, remembering, note_taking, NULL };

	asked.store = &store_a;
	asked.cap = cap;
	asked.asks = 0;
	return fzn_reconcile_buckets(&B, FZN_BUCKETS_MESSAGES, &filer, ask, &asked, reply,
	                             sizeof(reply), t);
}

static int same_buckets(void)
{
	static fzn_bucket_t a[64], b[64];
	size_t na = 0, nb = 0, i;

	if (fzn_buckets_list(&A, FZN_BUCKETS_MESSAGES, a, 64u, &na) != FZN_BUCKETS_OK
	    || fzn_buckets_list(&B, FZN_BUCKETS_MESSAGES, b, 64u, &nb) != FZN_BUCKETS_OK || na != nb)
		return 0;
	for (i = 0; i < na; i++)
		if (a[i].count != b[i].count || memcmp(a[i].digest, b[i].digest, FZN_BUCKETS_ID_LEN) != 0)
			return 0;
	return 1;
}

/* FROM NOTHING: B takes every bucket A holds, and a second round finds
 * nothing to take. */
static void test_a_node_takes_a_peer_s_buckets(void)
{
	uint8_t s1[FZN_PUBKEY_LEN], s2[FZN_PUBKEY_LEN];
	fzn_reconcile_bucket_tally_t t;
	unsigned i;
	int all = 1;

	fresh();
	memset(refused_subject, 0xff, sizeof(refused_subject));
	wanted_months_below = 0;
	asked.lie = 0;
	subject_of(s1, 10);
	subject_of(s2, 11);
	for (i = 0; i < 70u; i++)
		all &= add_n(&A, s1, 730u, i, 25u);
	all &= add_n(&A, s2, 731u, 200u, 25u) && add_n(&A, s2, 732u, 201u, 25u);
	all &= add_n(&B, s1, 730u, 5u, 25u);
	CHECK(all, "fixture: three buckets at A, one item of one at B");
	memset(&taking, 0, sizeof(taking));
	CHECK(round_b_from_a(&t, 0u) == FZN_RECONCILE_OK && t.buckets == 3u && t.lacked == 71u
	              && t.applied == 71u && t.refused == 0u,
	      "B did not take the 71 items it lacked of three buckets");
	CHECK(taking.begun == 3u && taking.ended == 3u && !taking.open && taking.asks_inside > 0u
	              && taking.asks_inside + 1u == asked.asks,
	      "each bucket taken is told begun and ended, round every ask but the listing (sec 2068)");
	CHECK(same_buckets(), "after a round B's buckets are not A's");
	CHECK(round_b_from_a(&t, 0u) == FZN_RECONCILE_OK && t.buckets == 0u && t.lacked == 0u,
	      "a second round found something to take");
	CHECK(asked.asks == 1u, "a round over agreeing buckets asked more than the listing");
}

/* OVER THE SMALLEST REPLY: buckets, ids and an item larger than one reply,
 * each in pieces. */
static void test_pieces_over_the_smallest_reply(void)
{
	uint8_t s[FZN_PUBKEY_LEN];
	fzn_reconcile_bucket_tally_t t;
	fzn_reconcile_err_t err;
	unsigned i;
	int all = 1;

	fresh();
	asked.lie = 0;
	wanted_months_below = 0;
	subject_of(s, 12);
	for (i = 0; i < 30u; i++)
		all &= add_n(&A, s, (uint32_t)(740u + i), i, 25u);
	for (i = 0; i < 80u; i++)
		all &= add_n(&A, s, 739u, 100u + i, 25u);
	all &= add_n(&A, s, 738u, 500u, FZN_BUCKETS_ITEM_MAX);
	CHECK(all, "fixture: 32 buckets, one of 80 ids, one item of 4096 bytes");
	err = round_b_from_a(&t, FZN_RECONCILE_REPLY_MIN);
	if (err != FZN_RECONCILE_OK || t.applied != 111u)
		fprintf(stderr, "    %s: %zu buckets, %zu lacked, %zu applied, %zu refused, %zu full\n",
		        fzn_reconcile_err_str(err), t.buckets, t.lacked, t.applied, t.refused, t.full);
	CHECK(err == FZN_RECONCILE_OK && t.applied == 111u && same_buckets(),
	      "over the smallest reply B did not take all 111 items");
}

/* A PEER THAT CHANGES WHAT IT SENDS has every item refused, nothing kept;
 * a filer's refusal is counted; a bucket gone here, or not wanted, is
 * passed over and never asked for. */
static void test_what_is_not_taken(void)
{
	uint8_t s1[FZN_PUBKEY_LEN], s2[FZN_PUBKEY_LEN];
	fzn_reconcile_bucket_tally_t t;
	fzn_bucket_t k;

	fresh();
	wanted_months_below = 0;
	subject_of(s1, 13);
	subject_of(s2, 14);
	CHECK(add_n(&A, s1, 750u, 1u, 25u) && add_n(&A, s1, 750u, 2u, 25u)
	              && add_n(&A, s2, 751u, 3u, 25u) && add_n(&A, s2, 752u, 4u, 25u),
	      "fixture: three buckets at A");
	asked.lie = 1;
	CHECK(round_b_from_a(&t, 0u) == FZN_RECONCILE_OK && t.refused == 4u && t.applied == 0u
	              && fzn_buckets_bucket(&B, FZN_BUCKETS_MESSAGES, s1, 750u, &k) == FZN_BUCKETS_OK
	              && k.count == 0u,
	      "items that are not their ids were kept");
	asked.lie = 0;
	memcpy(refused_subject, s1, sizeof(refused_subject));
	CHECK(fzn_buckets_drop(&B, FZN_BUCKETS_MESSAGES, s2, 751u) == FZN_BUCKETS_OK,
	      "fixture: B let 751 go");
	wanted_months_below = 752;
	memset(&declined, 0, sizeof(declined));
	CHECK(round_b_from_a(&t, 0u) == FZN_RECONCILE_OK && t.refused == 2u && t.applied == 0u
	              && t.passed == 2u && t.lacked == 2u,
	      "a refusal, a gone bucket and an unwanted one were not each kept from");
	CHECK(declined.calls == 1u && declined.month == 752u && declined.count == 1u,
	      "the unwanted bucket is told with the items the peer holds, and the gone one is not");
	memset(refused_subject, 0xff, sizeof(refused_subject));
}

/* THE GATE, sec 567: a caller is served only the buckets it may hold.
 * One it may not is not listed, names no ids, and its items answer as not
 * held -- even asked for by id, as a caller that learned one elsewhere
 * would. */
static uint8_t barred[FZN_PUBKEY_LEN];

static int serves_but_barred(void *ctx, fzn_buckets_kind_t kind,
                             const uint8_t subject[FZN_PUBKEY_LEN])
{
	(void)ctx;
	return kind == FZN_BUCKETS_MESSAGES && memcmp(subject, barred, FZN_PUBKEY_LEN) != 0;
}

static void test_a_gate_serves_only_what_it_may(void)
{
	static uint8_t request[FZN_RECONCILE_ITEM_QUERY_LEN], reply[8192];
	uint8_t s1[FZN_PUBKEY_LEN], s2[FZN_PUBKEY_LEN], item[64], id[FZN_BUCKETS_ID_LEN];
	fzn_reconcile_gate_t gate = { serves_but_barred, NULL, NULL, NULL };
	fzn_reconcile_bucket_tally_t t;
	fzn_bucket_t k;
	size_t n;

	fresh();
	asked.lie = 0;
	wanted_months_below = 0;
	memset(refused_subject, 0xff, sizeof(refused_subject));
	subject_of(s1, 15);
	subject_of(s2, 16);
	memcpy(barred, s1, sizeof(barred));
	CHECK(add_n(&A, s1, 760u, 1u, 25u) && add_n(&A, s1, 761u, 2u, 25u)
	              && add_n(&A, s2, 760u, 3u, 25u),
	      "fixture: two buckets of a barred subject, one of another, at A");
	asked.gate = &gate;
	CHECK(round_b_from_a(&t, 0u) == FZN_RECONCILE_OK && t.buckets == 1u && t.applied == 1u
	              && fzn_buckets_bucket(&B, FZN_BUCKETS_MESSAGES, s1, 760u, &k) == FZN_BUCKETS_OK
	              && k.count == 0u,
	      "a round through the gate took more than the one bucket it may hold");
	n = item_of(item, 1u, 25u);
	fzn_buckets_id(&HASH, item, n, id);
	request[0] = (uint8_t)FZN_CMD_RECONCILE;
	request[1] = (uint8_t)FZN_RECONCILE_ITEM_QUERY;
	request[2] = (uint8_t)FZN_BUCKETS_MESSAGES;
	memcpy(request + 3u, id, sizeof(id));
	memset(request + 35u, 0, 4u);
	n = fzn_reconcile_answer_gated(&store_a, &HASH, NULL, &gate, request, sizeof(request), reply,
	                               sizeof(reply));
	CHECK(n == FZN_RECONCILE_ITEM_HEAD_LEN && reply[1] == FZN_RECONCILE_ITEM && reply[35] == 0u
	              && reply[36] == 0u && reply[37] == 0u && reply[38] == 0u,
	      "a barred item asked for by its id was handed over");
	n = fzn_reconcile_answer(&store_a, &HASH, NULL, request, sizeof(request), reply,
	                         sizeof(reply));
	CHECK(n > FZN_RECONCILE_ITEM_HEAD_LEN,
	      "with no gate the same item is not served: the check above proved nothing");
	{
		uint8_t q[FZN_RECONCILE_BUCKET_IDS_QUERY_LEN];

		q[0] = (uint8_t)FZN_CMD_RECONCILE;
		q[1] = (uint8_t)FZN_RECONCILE_BUCKET_IDS_QUERY;
		q[2] = (uint8_t)FZN_BUCKETS_MESSAGES;
		memcpy(q + 3u, s1, FZN_PUBKEY_LEN);
		q[35] = 0u;
		q[36] = 0u;
		q[37] = (uint8_t)(760u >> 8);
		q[38] = (uint8_t)760u;
		memset(q + 39u, 0, 4u);
		n = fzn_reconcile_answer_gated(&store_a, &HASH, NULL, &gate, q, sizeof(q), reply,
		                               sizeof(reply));
		CHECK(n == FZN_RECONCILE_BUCKET_IDS_HEAD_LEN && reply[1] == FZN_RECONCILE_BUCKET_IDS
		              && reply[42] == 0u,
		      "a barred bucket's ids, asked for directly, were named");
		n = fzn_reconcile_answer(&store_a, &HASH, NULL, q, sizeof(q), reply, sizeof(reply));
		CHECK(n == FZN_RECONCILE_BUCKET_IDS_HEAD_LEN + FZN_BUCKETS_ID_LEN,
		      "with no gate the bucket names no id: the check above proved nothing");
	}
	/* AND AMONG MANY, sec 2253, nor from a list that is another by now. */
	{
		uint8_t q[FZN_RECONCILE_ITEMS_QUERY_LEN];

		memset(q, 0, sizeof(q));
		q[0] = (uint8_t)FZN_CMD_RECONCILE;
		q[1] = (uint8_t)FZN_RECONCILE_ITEMS_QUERY;
		q[2] = (uint8_t)FZN_BUCKETS_MESSAGES;
		memcpy(q + 3u, s1, FZN_PUBKEY_LEN);
		q[37] = (uint8_t)(760u >> 8);
		q[38] = (uint8_t)760u;
		memcpy(q + 43u, id, sizeof(id));
		q[75] = 1u;
		n = fzn_reconcile_answer_gated(&store_a, &HASH, NULL, &gate, q, sizeof(q), reply, sizeof(reply));
		CHECK(n == FZN_RECONCILE_ITEMS_HEAD_LEN + FZN_RECONCILE_ONE_HEAD_LEN && reply[1] == FZN_RECONCILE_ITEMS
		              && reply[8] == 1u && reply[9] == 0u,
		      "a barred item asked for among many was handed over");
		n = fzn_reconcile_answer(&store_a, &HASH, NULL, q, sizeof(q), reply, sizeof(reply));
		CHECK(n > FZN_RECONCILE_ITEMS_HEAD_LEN + FZN_RECONCILE_ONE_HEAD_LEN && reply[8] == 1u && reply[9] == 1u,
		      "with no gate it is not served among many: the check above proved nothing");
		q[43] ^= 1u;
		n = fzn_reconcile_answer(&store_a, &HASH, NULL, q, sizeof(q), reply, sizeof(reply));
		CHECK(n == FZN_RECONCILE_ITEMS_HEAD_LEN && reply[8] == 0u,
		      "items were given of a list that is another than the one asked by");
	}
	asked.gate = NULL;
	CHECK(round_b_from_a(&t, 0u) == FZN_RECONCILE_OK && t.applied == 2u,
	      "without the gate B did not take the two barred buckets' items");
}

/* ---- push, sec 569: B cannot reach A, so A sends ------------------------ */

static uint8_t sender_a[FZN_PUBKEY_LEN];

/* B ANSWERING A, taking what A pushes: `taking` 0 takes none; `flip` 1
 * changes a byte of the next piece in flight; `drop` > 0 loses that many
 * puts unanswered, as a hop broken off; `emptied` 1 lists nothing of a
 * bucket it summed, as one its rules let go of between the two asks. */
static struct receiving {
	int taking, flip, drop, older, emptied;
	size_t puts, bytes, pieces, ruled, unknown;
} receiving;

/* THE PIECES B'S KIND WAS TOLD IT TOOK, sec 2099, by month. */
static struct {
	size_t calls, of_month[4];
	uint32_t first_month;
} pushed;

/* B'S RULE FOR A MONTH, in the test: the month's four bytes, twice. */
static void rule_of_month(uint32_t month, uint8_t rule[FZN_RECONCILE_RULE_LEN])
{
	unsigned i;

	for (i = 0; i < FZN_RECONCILE_RULE_LEN; i++)
		rule[i] = (uint8_t)(month >> (8u * (3u - i % 4u)));
}

static int note_pushed(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
                       uint8_t rule[FZN_RECONCILE_RULE_LEN])
{
	(void)ctx;
	(void)subject;
	pushed.calls++;
	if (month >= pushed.first_month && month - pushed.first_month < 4u)
		pushed.of_month[month - pushed.first_month]++;
	rule_of_month(month, rule);
	return 1;
}

static int to_b(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply,
                size_t reply_cap, size_t *reply_len)
{
	static uint8_t copy[FZN_RECONCILE_ITEM_PUT_HEAD_LEN + FZN_RECONCILE_PIECE_MAX];
	fzn_reconcile_filer_t filer = { keep_it, months_wanted, (void *)&B, NULL, NULL, NULL, NULL, NULL, NULL,
		                        note_pushed };
	fzn_reconcile_server_t srv;
	size_t n;

	(void)ctx;
	memset(&srv, 0, sizeof(srv));
	srv.store = &store_b;
	srv.hash = &HASH;
	srv.takers[FZN_BUCKETS_MESSAGES] = receiving.taking ? &filer : NULL;
	srv.sender = sender_a;
	/* A PIECE ASKING FOR ITS RULE, sec 2102: a host from before answers it
	 * in words, as one it does not know. */
	if (request_len >= 2u && request[1] == FZN_RECONCILE_ITEM_PUT_RULED) {
		receiving.ruled++;
		if (receiving.older) {
			static const char words[] = "error unknown request";

			receiving.unknown++;
			memcpy(reply, words, sizeof(words) - 1u);
			*reply_len = sizeof(words) - 1u;
			return 1;
		}
	}
	if (request_len >= 2u && (request[1] == FZN_RECONCILE_ITEM_PUT || request[1] == FZN_RECONCILE_ITEM_PUT_RULED)) {
		receiving.puts++;
		if (request_len > FZN_RECONCILE_ITEM_PUT_HEAD_LEN) {
			receiving.bytes += request_len - FZN_RECONCILE_ITEM_PUT_HEAD_LEN;
			receiving.pieces++;
		}
		/* ONLY A PIECE CARRYING BYTES is lost, so the loss lands mid-item. */
		if (receiving.drop > 0 && request_len > FZN_RECONCILE_ITEM_PUT_HEAD_LEN) {
			receiving.drop--;
			/* THE PIECE ARRIVES, its answer does not. */
			(void)fzn_reconcile_serve(&srv, request, request_len, reply, reply_cap);
			return 0;
		}
		if (receiving.flip && request_len > FZN_RECONCILE_ITEM_PUT_HEAD_LEN
		    && request_len <= sizeof(copy)) {
			memcpy(copy, request, request_len);
			copy[FZN_RECONCILE_ITEM_PUT_HEAD_LEN] ^= 0x01u;
			request = copy;
		}
	}
	n = fzn_reconcile_serve(&srv, request, request_len, reply, reply_cap);
	if (!n)
		return 0;
	if (receiving.emptied && n > FZN_RECONCILE_BUCKET_IDS_HEAD_LEN && reply[1] == FZN_RECONCILE_BUCKET_IDS) {
		/* ITS TOTAL AND ITS COUNT, the ids after them gone. */
		memset(reply + 39, 0, 4u);
		memset(reply + 47, 0, 2u);
		n = FZN_RECONCILE_BUCKET_IDS_HEAD_LEN;
	}
	*reply_len = n;
	return 1;
}

static fzn_reconcile_err_t push_a_to_b(fzn_reconcile_bucket_tally_t *t)
{
	static uint8_t reply[FZN_RECONCILE_REPLY_MIN];

	return fzn_reconcile_push(&A, FZN_BUCKETS_MESSAGES, NULL, NULL, NULL, to_b, NULL, reply,
	                          sizeof(reply), t);
}

static void test_a_push_brings_a_peer_up(void)
{
	uint8_t s1[FZN_PUBKEY_LEN], s2[FZN_PUBKEY_LEN];
	fzn_reconcile_bucket_tally_t t;
	fzn_reconcile_err_t err;
	unsigned i;
	int all = 1;

	fresh();
	memset(sender_a, 0xa0, sizeof(sender_a));
	memset(refused_subject, 0xff, sizeof(refused_subject));
	memset(&receiving, 0, sizeof(receiving));
	receiving.taking = 1;
	wanted_months_below = 0;
	subject_of(s1, 20);
	subject_of(s2, 21);
	for (i = 0; i < 70u; i++)
		all &= add_n(&A, s1, 770u, i, 25u);
	all &= add_n(&A, s2, 771u, 300u, FZN_BUCKETS_ITEM_MAX) && add_n(&A, s2, 772u, 301u, 25u);
	all &= add_n(&B, s1, 770u, 5u, 25u);
	CHECK(all, "fixture: three buckets at A, one item of one at B");
	err = push_a_to_b(&t);
	if (err != FZN_RECONCILE_OK || t.sent != 71u)
		fprintf(stderr, "    %s: %zu buckets, %zu lacked, %zu sent, %zu held, %zu refused\n",
		        fzn_reconcile_err_str(err), t.buckets, t.lacked, t.sent, t.held, t.refused);
	CHECK(err == FZN_RECONCILE_OK && t.buckets == 3u && t.lacked == 71u && t.sent == 71u
	              && t.refused == 0u && same_buckets(),
	      "a push did not bring B's buckets up to A's, the 4096-byte item in pieces");
	receiving.puts = 0;
	CHECK(push_a_to_b(&t) == FZN_RECONCILE_OK && t.buckets == 0u && receiving.puts == 0u,
	      "a second push sent anything");
}

/* A BUCKET SUMMED AND THEN LISTED EMPTY, sec 2128: no array of the peer's ids was
 * ever made, and qsort was handed a null one -- undefined, and a sanitized
 * host stopped there. Everything of A's is sent. */
static void test_a_push_to_a_bucket_let_go(void)
{
	uint8_t s1[FZN_PUBKEY_LEN];
	fzn_reconcile_bucket_tally_t t;

	fresh();
	memset(sender_a, 0xa0, sizeof(sender_a));
	memset(refused_subject, 0xff, sizeof(refused_subject));
	memset(&receiving, 0, sizeof(receiving));
	receiving.taking = 1;
	receiving.emptied = 1;
	wanted_months_below = 0;
	subject_of(s1, 22);
	CHECK(add_n(&A, s1, 780u, 1u, 25u) && add_n(&A, s1, 780u, 2u, 25u) && add_n(&B, s1, 780u, 3u, 25u),
	      "fixture: a bucket at each, unlike");
	CHECK(push_a_to_b(&t) == FZN_RECONCILE_OK && t.buckets == 1u && t.sent == 2u && t.refused == 0u,
	      "a push to a bucket the peer had let go of did not send all of this one's");
}

/* A PUSH CARRIES NO RULE, sec 2099, so the kind taking it is told of every
 * piece it takes, by the bucket's subject and month, to count it against the
 * rule that holds that bucket here: each piece of an item in pieces, nothing
 * for an item held already or a bucket not wanted, nothing when nothing is
 * pushed. */
static void test_a_push_tells_its_kind(void)
{
	uint8_t s1[FZN_PUBKEY_LEN], s2[FZN_PUBKEY_LEN], s3[FZN_PUBKEY_LEN];
	fzn_reconcile_bucket_tally_t t;
	int all = 1;

	fresh();
	memset(sender_a, 0xa0, sizeof(sender_a));
	memset(refused_subject, 0xff, sizeof(refused_subject));
	memset(&receiving, 0, sizeof(receiving));
	memset(&pushed, 0, sizeof(pushed));
	pushed.first_month = 780u;
	receiving.taking = 1;
	wanted_months_below = 783;
	subject_of(s1, 30);
	subject_of(s2, 31);
	subject_of(s3, 32);
	all &= add_n(&A, s1, 780u, 0u, 25u) && add_n(&A, s1, 780u, 1u, 25u) && add_n(&A, s1, 780u, 2u, 25u);
	all &= add_n(&B, s1, 780u, 1u, 25u);
	all &= add_n(&A, s2, 781u, 400u, FZN_BUCKETS_ITEM_MAX);
	all &= add_n(&A, s3, 783u, 401u, 25u);
	CHECK(all, "fixture: two small items B lacks, one in pieces, one of a month B does not want");
	CHECK(push_a_to_b(&t) == FZN_RECONCILE_OK, "the push failed");
	if (t.sent != 3u || pushed.of_month[0] != 2u || pushed.of_month[1] < 2u || pushed.of_month[3] != 0u
	    || pushed.calls != receiving.pieces)
		fprintf(stderr, "    %zu sent, told of %zu pieces (%zu, %zu, %zu, %zu by month) of %zu pushed\n", t.sent, pushed.calls,
		        pushed.of_month[0], pushed.of_month[1], pushed.of_month[2], pushed.of_month[3], receiving.pieces);
	CHECK(t.sent == 3u && pushed.of_month[0] == 2u && pushed.of_month[1] >= 2u && pushed.of_month[3] == 0u
	              && pushed.calls == receiving.pieces,
	      "B's kind was not told of each piece it took, by its month, and only those");
	memset(&pushed, 0, sizeof(pushed));
	pushed.first_month = 780u;
	CHECK(push_a_to_b(&t) == FZN_RECONCILE_OK && pushed.calls == 0u,
	      "a push that took nothing told the kind of a piece");
	wanted_months_below = 0;
}

/* WHAT A's PUSH WAS TOLD OF B's RULES, sec 2102. */
static struct {
	size_t calls, of_month[4], sent, answered, odd;
} took_for;

static void note_took_for(void *ctx, const uint8_t rule[FZN_RECONCILE_RULE_LEN], size_t sent, size_t answered)
{
	const uint32_t month = ((uint32_t)rule[0] << 24) | ((uint32_t)rule[1] << 16) | ((uint32_t)rule[2] << 8) | rule[3];
	uint8_t want[FZN_RECONCILE_RULE_LEN];

	(void)ctx;
	rule_of_month(month, want);
	took_for.calls++;
	took_for.sent += sent;
	took_for.answered += answered;
	if (memcmp(rule, want, sizeof(want)) != 0 || month < 780u || month - 780u >= 4u
	    || answered != FZN_RECONCILE_ITEM_TOOK_RULED_LEN)
		took_for.odd++;
	else
		took_for.of_month[month - 780u]++;
}

static fzn_reconcile_err_t push_a_to_b_counted(fzn_reconcile_bucket_tally_t *t)
{
	static uint8_t reply[FZN_RECONCILE_REPLY_MIN];
	const fzn_reconcile_sent_t sent = { NULL, NULL, note_took_for, NULL };

	return fzn_reconcile_push(&A, FZN_BUCKETS_MESSAGES, NULL, NULL, &sent, to_b, NULL, reply, sizeof(reply), t);
}

/* A KIND THAT DOES NOT SEND A MONTH, sec 2137: passed over with nothing asked of the peer for
 * it, and the others sent. */
static size_t sends_asked;

static int not_month_781(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month)
{
	(void)ctx;
	(void)subject;
	sends_asked++;
	return month != 781u;
}

static void test_a_push_passes_over_what_is_not_sent(void)
{
	static uint8_t reply[FZN_RECONCILE_REPLY_MIN];
	const fzn_reconcile_sent_t sent = { NULL, NULL, NULL, not_month_781 };
	uint8_t s1[FZN_PUBKEY_LEN], s2[FZN_PUBKEY_LEN];
	fzn_reconcile_bucket_tally_t t;

	fresh();
	memset(sender_a, 0xa0, sizeof(sender_a));
	memset(refused_subject, 0xff, sizeof(refused_subject));
	memset(&receiving, 0, sizeof(receiving));
	receiving.taking = 1;
	wanted_months_below = 0;
	sends_asked = 0;
	subject_of(s1, 50);
	subject_of(s2, 51);
	CHECK(add_n(&A, s1, 780u, 0u, 25u) && add_n(&A, s2, 781u, 1u, 25u), "fixture: one item in each of two months");
	CHECK(fzn_reconcile_push(&A, FZN_BUCKETS_MESSAGES, NULL, NULL, &sent, to_b, NULL, reply, sizeof(reply), &t)
	              == FZN_RECONCILE_OK && t.sent == 1u && t.passed == 1u && sends_asked == 2u,
	      "the month the kind does not send went, or the other did not");
	CHECK(push_a_to_b(&t) == FZN_RECONCILE_OK && t.sent == 1u,
	      "the month passed over was not sent once the kind sends it");
}

/* THE PUSHER COUNTS FOR THE RECEIVER'S RULE, sec 2102: each piece B takes,
 * B names the rule that took it in its answer, and A is told that rule with
 * the piece's bytes and its answer's -- for every piece B's kind counted, by
 * its month's rule, and for nothing B did not take. A push that does not
 * count asks no rule. B from before, answering the ruled piece in words, is
 * pushed to as ever after one such answer, and names nothing. */
static void test_a_push_counted_for_the_peers_rule(void)
{
	uint8_t s1[FZN_PUBKEY_LEN], s2[FZN_PUBKEY_LEN], s3[FZN_PUBKEY_LEN];
	fzn_reconcile_bucket_tally_t t;
	int all = 1, older;

	for (older = 0; older < 2; older++) {
		fresh();
		memset(sender_a, 0xa0, sizeof(sender_a));
		memset(refused_subject, 0xff, sizeof(refused_subject));
		memset(&receiving, 0, sizeof(receiving));
		memset(&pushed, 0, sizeof(pushed));
		memset(&took_for, 0, sizeof(took_for));
		pushed.first_month = 780u;
		receiving.taking = 1;
		receiving.older = older;
		wanted_months_below = 783;
		subject_of(s1, 40);
		subject_of(s2, 41);
		subject_of(s3, 42);
		all &= add_n(&A, s1, 780u, 0u, 25u) && add_n(&A, s1, 780u, 1u, 25u) && add_n(&A, s1, 780u, 2u, 25u);
		all &= add_n(&B, s1, 780u, 1u, 25u);
		all &= add_n(&A, s2, 781u, 400u, FZN_BUCKETS_ITEM_MAX);
		all &= add_n(&A, s3, 783u, 401u, 25u);
		CHECK(all, "fixture: two small items B lacks, one in pieces, one of a month B does not want");
		CHECK(push_a_to_b_counted(&t) == FZN_RECONCILE_OK && t.sent == 3u && pushed.calls == receiving.pieces,
		      "the push counted for B's rules did not bring B up");
		if (!older) {
			if (took_for.calls != pushed.calls || t.named != pushed.calls || took_for.odd
			    || took_for.of_month[0] != pushed.of_month[0] || took_for.of_month[1] != pushed.of_month[1]
			    || took_for.of_month[3] != 0u
			    || took_for.sent != receiving.bytes + pushed.calls * FZN_RECONCILE_ITEM_PUT_HEAD_LEN)
				fprintf(stderr, "    told of %zu (%zu named, %zu odd, %zu+%zu by month) of %zu taken; %zu bytes "
				        "sent of %zu\n", took_for.calls, t.named, took_for.odd, took_for.of_month[0],
				        took_for.of_month[1], pushed.calls, took_for.sent,
				        receiving.bytes + pushed.calls * FZN_RECONCILE_ITEM_PUT_HEAD_LEN);
			CHECK(took_for.calls == pushed.calls && t.named == pushed.calls && !took_for.odd
			              && took_for.of_month[0] == pushed.of_month[0] && took_for.of_month[1] == pushed.of_month[1]
			              && took_for.of_month[3] == 0u && !t.unnamed_peer
			              && took_for.sent == receiving.bytes + pushed.calls * FZN_RECONCILE_ITEM_PUT_HEAD_LEN
			              && took_for.answered == pushed.calls * FZN_RECONCILE_ITEM_TOOK_RULED_LEN,
			      "A was not told of each piece B took by the rule B took it for, with its bytes, and only those");
		} else {
			CHECK(t.unnamed_peer == 1u && receiving.unknown == 1u && receiving.ruled == 1u && took_for.calls == 0u
			              && t.named == 0u,
			      "B from before was not pushed to as ever after one answer in words, naming nothing");
		}
	}
	/* NOT COUNTING, NOT ASKING. */
	memset(&receiving, 0, sizeof(receiving));
	receiving.taking = 1;
	(void)add_n(&A, s1, 780u, 3u, 25u);
	CHECK(push_a_to_b(&t) == FZN_RECONCILE_OK && t.sent == 1u && receiving.ruled == 0u,
	      "a push that counts nothing asked for the rule");
	wanted_months_below = 0;
}

/* LET GO ON BOTH SIDES, sec 1882, each other items: the digests never agree,
 * and every round asked again for each id the peer lists and has no longer.
 * Once asked, not again; a new item is fetched with nothing else asked for;
 * after the time noted, asked again; and another peer is asked for itself. */
static void test_what_is_settled_is_not_asked_again(void)
{
	static uint8_t reply[FZN_RECONCILE_REPLY_MIN];
	fzn_reconcile_settled_t settled;
	fzn_reconcile_filer_t pushing = { keep_it, NULL, (void *)&A, NULL, NULL, NULL, NULL, &settled, NULL, NULL };
	uint8_t s[FZN_PUBKEY_LEN], ids[40][FZN_BUCKETS_ID_LEN];
	fzn_reconcile_bucket_tally_t t;
	uint64_t total = 0;
	size_t n = 0, i;
	int all = 1;

	fresh();
	memset(refused_subject, 0xff, sizeof(refused_subject));
	memset(&receiving, 0, sizeof(receiving));
	receiving.taking = 1;
	memset(&settled, 0, sizeof(settled));
	settled.hash = &HASH;
	settled.now = 1000u;
	settled.peer[0] = 0xaa;
	remembering = &settled;
	wanted_months_below = 0;
	asked.lie = 0;
	subject_of(s, 30);
	for (i = 0; i < 40u; i++)
		all &= add_n(&A, s, 780u, (unsigned)i, 25u);
	all &= add_n(&B, s, 780u, 500u, 25u)
	       && fzn_buckets_ids(&A, FZN_BUCKETS_MESSAGES, s, 780u, 0u, ids, 40u, &n, &total) == FZN_BUCKETS_OK
	       && n == 40u;
	for (i = 0; all && i < 40u; i++)
		all &= fzn_buckets_let_go(&A, FZN_BUCKETS_MESSAGES, ids[i]) == FZN_BUCKETS_OK;
	CHECK(all, "fixture: forty let go at A that B never had, one at B that A never had");
	CHECK(round_b_from_a(&t, 0u) == FZN_RECONCILE_OK && t.lacked == 40u && t.nothing == 40u && t.applied == 0u
	              && asked.asks == 42u,
	      "the first round did not ask for each of the forty once");
	CHECK(round_b_from_a(&t, 0u) == FZN_RECONCILE_OK && t.lacked == 0u && t.buckets == 0u && asked.asks == 1u,
	      "a bucket gone through with nothing to do was listed again");
	all = add_n(&A, s, 780u, 600u, 25u);
	CHECK(all && round_b_from_a(&t, 0u) == FZN_RECONCILE_OK && t.lacked == 1u && t.applied == 1u
	              && t.nothing == 0u && asked.asks == 3u,
	      "a new item did not come alone: the forty were asked for again");
	settled.peer[0] = 0xbb;
	CHECK(round_b_from_a(&t, 0u) == FZN_RECONCILE_OK && t.nothing == 40u,
	      "what one peer had nothing for was not asked of another");
	settled.peer[0] = 0xaa;
	settled.now += FZN_RECONCILE_SETTLED_S;
	CHECK(round_b_from_a(&t, 0u) == FZN_RECONCILE_OK && t.nothing == 40u,
	      "what was noted is never asked again, however long ago");

	/* AND PUSHED: A has nothing B lacks but ids, and goes through them once. */
	CHECK(fzn_reconcile_push(&A, FZN_BUCKETS_MESSAGES, NULL, &pushing, NULL, to_b, NULL, reply, sizeof(reply), &t)
	                      == FZN_RECONCILE_OK
	              && t.buckets == 1u && t.lacked == 40u && t.sent == 0u,
	      "fixture: A goes through the bucket to push");
	CHECK(fzn_reconcile_push(&A, FZN_BUCKETS_MESSAGES, NULL, &pushing, NULL, to_b, NULL, reply, sizeof(reply), &t)
	                      == FZN_RECONCILE_OK
	              && t.buckets == 0u,
	      "a bucket with nothing to push was gone through again");
	CHECK(add_n(&A, s, 780u, 601u, 25u)
	              && fzn_reconcile_push(&A, FZN_BUCKETS_MESSAGES, NULL, &pushing, NULL, to_b, NULL, reply,
	                                    sizeof(reply), &t)
	                         == FZN_RECONCILE_OK
	              && t.sent == 1u,
	      "a new item was not pushed past what was settled");
	remembering = NULL;
	fzn_reconcile_settled_free(&settled);
}

/* WHAT A ROUND'S IDS COST, in bytes answered: sec 1884. */
static size_t ids_listed;

static int ask_counted(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply, size_t reply_cap,
                       size_t *reply_len)
{
	const int ok = ask(ctx, request, request_len, reply, reply_cap, reply_len);

	if (ok && reply[1] == FZN_RECONCILE_BUCKET_IDS)
		ids_listed += *reply_len;
	return ok;
}

static int to_b_counted(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply, size_t reply_cap,
                        size_t *reply_len)
{
	const int ok = to_b(ctx, request, request_len, reply, reply_cap, reply_len);

	if (ok && reply[1] == FZN_RECONCILE_BUCKET_IDS)
		ids_listed += *reply_len;
	return ok;
}

/* A's ROUND WITH B, as a host's is: taken, and then pushed. */
static int round_of_a(fzn_reconcile_settled_t *settled, fzn_reconcile_bucket_tally_t *took, fzn_reconcile_bucket_tally_t *gave)
{
	static uint8_t reply[FZN_RECONCILE_REPLY_MIN];
	fzn_reconcile_filer_t filer = { keep_it, NULL, (void *)&A, NULL, NULL, NULL, NULL, settled, NULL, NULL };

	ids_listed = 0;
	asked.store = &store_b;
	asked.cap = 0u;
	asked.asks = 0;
	return fzn_reconcile_buckets(&A, FZN_BUCKETS_MESSAGES, &filer, ask_counted, &asked, reply, sizeof(reply), took)
	               == FZN_RECONCILE_OK
	       && fzn_reconcile_push(&A, FZN_BUCKETS_MESSAGES, NULL, &filer, NULL, to_b_counted, NULL, reply, sizeof(reply), gave)
	                  == FZN_RECONCILE_OK;
}

/* ONE ITEM MORE IN A BUCKET OF HUNDREDS, sec 1884: it comes, or goes, and the
 * hundreds are not listed for it. And nothing is missed by that: one refused is
 * asked for again, a list that is another is gone through whole, and all of them
 * are in the end. */
static void test_a_bucket_is_gone_on_with(void)
{
	fzn_reconcile_settled_t settled;
	fzn_reconcile_bucket_tally_t took, gave;
	uint8_t s[FZN_PUBKEY_LEN];
	unsigned i;
	int all = 1;

	fresh();
	memset(refused_subject, 0xff, sizeof(refused_subject));
	memset(&receiving, 0, sizeof(receiving));
	receiving.taking = 1;
	memset(&settled, 0, sizeof(settled));
	settled.hash = &HASH;
	settled.now = 1000u;
	settled.peer[0] = 0xaa;
	wanted_months_below = 0;
	asked.lie = 0;
	subject_of(s, 31);
	for (i = 0; i < 300u; i++)
		all &= add_n(&B, s, 781u, i, 25u);
	all &= add_n(&A, s, 781u, 1000u, 25u);
	CHECK(all && round_of_a(&settled, &took, &gave) && took.applied == 300u && gave.sent == 1u && same_buckets(),
	      "fixture: three hundred taken and one given");
	CHECK(ids_listed > 300u * FZN_BUCKETS_ID_LEN, "fixture: the first round lists them all");

	CHECK(add_n(&B, s, 781u, 2000u, 25u) && round_of_a(&settled, &took, &gave) && took.applied == 1u && same_buckets(),
	      "one more at the peer did not come");
	CHECK(ids_listed < 10u * FZN_BUCKETS_ID_LEN, "for one more at the peer every id was listed again");
	CHECK(add_n(&A, s, 781u, 2001u, 25u) && round_of_a(&settled, &took, &gave) && gave.sent == 1u && same_buckets(),
	      "one more here did not go");
	CHECK(ids_listed < 10u * FZN_BUCKETS_ID_LEN, "for one more here every id was listed again");
	CHECK(add_n(&A, s, 781u, 2002u, 25u) && add_n(&B, s, 781u, 2003u, 25u) && round_of_a(&settled, &took, &gave)
	              && took.applied == 1u && gave.sent == 1u && gave.held == 0u && same_buckets(),
	      "one more at each did not cross, or what was just taken was sent back");

	/* REFUSED, and asked for again from there, with what came after it kept:
	 * the peer's list as it was, so the next round starts where this one
	 * stopped -- before the refused one, not past one held after it (sec
	 * 2118). A bucket lists its ids in the order they were taken, so the one
	 * held both sides is taken at the peer after the refused one. */
	memcpy(refused_subject, s, sizeof(refused_subject));
	CHECK(add_n(&B, s, 781u, 2004u, 25u) && add_n(&B, s, 781u, 2007u, 25u) && add_n(&A, s, 781u, 2007u, 25u)
	              && round_of_a(&settled, &took, &gave) && took.refused == 1u && took.lacked == 1u,
	      "fixture: one refused, and one after it held");
	memset(refused_subject, 0xff, sizeof(refused_subject));
	CHECK(round_of_a(&settled, &took, &gave) && took.lacked == 1u && took.applied == 1u && same_buckets(),
	      "one refused was gone past, the peer's list unchanged, and never asked for again");
	/* AND WITH THE LIST CHANGED SINCE: gone through from its start. */
	memcpy(refused_subject, s, sizeof(refused_subject));
	CHECK(add_n(&B, s, 781u, 2006u, 25u) && round_of_a(&settled, &took, &gave) && took.refused == 1u,
	      "fixture: another refused");
	memset(refused_subject, 0xff, sizeof(refused_subject));
	CHECK(add_n(&B, s, 781u, 2005u, 25u) && round_of_a(&settled, &took, &gave) && took.applied == 2u && same_buckets(),
	      "one refused was gone past, and never asked for again");

	/* ANOTHER LIST: the peer's bucket made anew, shorter and in another order. */
	fresh();
	all = 1;
	for (i = 0; i < 20u; i++)
		all &= add_n(&B, s, 781u, 3000u + i, 25u);
	for (i = 0; i < 200u; i++)
		all &= add_n(&A, s, 781u, 4000u + i, 25u);
	CHECK(all && round_of_a(&settled, &took, &gave) && took.applied == 20u && gave.sent == 200u && same_buckets(),
	      "a peer's list made anew was gone on with as the one before it");

	/* AND WHOLE once in FZN_RECONCILE_SETTLED_S, whatever was noted. */
	settled.now += FZN_RECONCILE_SETTLED_S;
	CHECK(add_n(&B, s, 781u, 5000u, 25u) && round_of_a(&settled, &took, &gave) && took.applied == 1u
	              && ids_listed > 200u * FZN_BUCKETS_ID_LEN,
	      "what was noted is never looked at again");
	fzn_reconcile_settled_free(&settled);
}

/* Stays but for the items of the first five numbers. */
static int judge_first(void *ctx, const uint8_t id[32], const uint8_t *item, size_t len)
{
	(void)ctx;
	(void)id;
	return !(len > 1u && item[0] < 5u && item[1] == 0u);
}

static int holds_n(const fzn_buckets_t *b, unsigned from, unsigned n)
{
	uint8_t item[64], id[FZN_BUCKETS_ID_LEN];
	int all = 1;

	while (n--)
		all &= fzn_buckets_id(&HASH, item, item_of(item, from + n, 25u), id) && fzn_buckets_has(b, FZN_BUCKETS_MESSAGES, id);
	return all;
}

/* THE NEWEST PUT WHERE OLD ONES WENT, sec 2209, between two rounds: five come, and the
 * first five are let go, so the five new are listed before the place gone on from, and
 * the id at that place is the one it was. They come, or go, within two rounds all the
 * same, and nothing says that the bucket was gone through with nothing to do. */
static void test_a_bucket_swept_between_two_rounds(void)
{
	fzn_reconcile_settled_t settled;
	fzn_reconcile_bucket_tally_t took, gave;
	uint8_t s[FZN_PUBKEY_LEN];
	size_t went = 0;
	unsigned i;
	int all = 1, there;

	fresh();
	memset(refused_subject, 0xff, sizeof(refused_subject));
	memset(&receiving, 0, sizeof(receiving));
	receiving.taking = 1;
	memset(&settled, 0, sizeof(settled));
	settled.hash = &HASH;
	settled.now = 1000u;
	settled.peer[0] = 0xaa;
	wanted_months_below = 0;
	asked.lie = 0;
	subject_of(s, 32);
	for (i = 0; i < 100u; i++)
		all &= add_n(&B, s, 782u, i, 25u);
	all &= add_n(&A, s, 782u, 1000u, 25u);
	CHECK(all && round_of_a(&settled, &took, &gave) && took.applied == 100u && gave.sent == 1u && took.moved == 0u
	              && gave.moved == 0u && same_buckets(),
	      "fixture: a hundred taken and one given");
	/* AT THE PEER. */
	for (i = 0; i < 7u; i++)
		all &= add_n(&B, s, 782u, 2000u + i, 25u);
	CHECK(all && fzn_buckets_sweep(&B, FZN_BUCKETS_MESSAGES, FZN_BUCKETS_MESSAGES, s, 782u, judge_first, NULL, &went)
	                     == FZN_BUCKETS_OK
	              && went == 5u,
	      "fixture: seven more at the peer, and its first five let go");
	CHECK(round_of_a(&settled, &took, &gave) && took.moved == 1u, "a list whose newest had moved was taken for the one it was");
	CHECK(round_of_a(&settled, &took, &gave) && holds_n(&A, 2000u, 7u),
	      "what a peer put where others went was never asked for");
	CHECK(round_of_a(&settled, &took, &gave) && round_of_a(&settled, &took, &gave) && took.buckets == 0u && gave.buckets == 0u,
	      "a bucket gone through whole was gone through again");
	/* AND HERE. */
	for (i = 0; i < 7u; i++)
		all &= add_n(&A, s, 782u, 3000u + i, 25u);
	there = holds_n(&B, 3000u, 1u);
	CHECK(all && !there && fzn_buckets_sweep(&A, FZN_BUCKETS_MESSAGES, FZN_BUCKETS_MESSAGES, s, 782u, judge_first, NULL, &went)
	                               == FZN_BUCKETS_OK
	              && went == 5u,
	      "fixture: seven more here, and the first five let go");
	CHECK(round_of_a(&settled, &took, &gave) && gave.moved == 1u, "this node's list, its newest moved, was taken for the one it was");
	CHECK(round_of_a(&settled, &took, &gave) && holds_n(&B, 3000u, 7u),
	      "what was put here where others went was never sent");
	fzn_reconcile_settled_free(&settled);
}

/* AN IDS ANSWER, THEN A BUCKETS ANSWER, from one server, sec 970: the ids'
 * grown room was once declared under the buckets' own name, which C makes
 * one variable, so after any class was served its ids every buckets answer
 * failed and the asker was told `unsupported`. */
static void test_ids_served_leave_the_buckets_room(void)
{
	static uint8_t reply[FZN_RECONCILE_REPLY_MIN];
	uint8_t hop[FZN_HOP_LEN], row[FZN_PUBKEY_LEN], request[16];
	fzn_reconcile_server_t srv;
	size_t n;

	memset(&srv, 0, sizeof(srv));
	srv.store = &store_b;
	srv.hash = &HASH;
	memset(hop, 0x5a, sizeof(hop));
	hop[0] = FZN_SIGNED_VERSION;
	hop[1] = FZN_OBJECT_HOP;
	memset(row, 0x5a, sizeof(row));
	CHECK(store_b.save(store_b.ctx, FZN_PERSIST_GRANT, row, hop, sizeof(hop)),
	      "fixture: a grant held");
	request[0] = (uint8_t)FZN_CMD_RECONCILE;
	request[1] = (uint8_t)FZN_RECONCILE_IDS_QUERY;
	request[2] = (uint8_t)FZN_HOLDINGS_GRANTS;
	fzn_put_be32(request + 3u, 0u);
	n = fzn_reconcile_serve(&srv, request, FZN_RECONCILE_IDS_QUERY_LEN, reply, sizeof(reply));
	CHECK(n >= FZN_RECONCILE_IDS_HEAD_LEN && reply[1] == (uint8_t)FZN_RECONCILE_IDS
	              && fzn_get_be32(reply + 3u) >= 1u,
	      "fixture: the grants' ids served");
	request[1] = (uint8_t)FZN_RECONCILE_BUCKETS_QUERY;
	request[2] = (uint8_t)FZN_BUCKETS_MESSAGES;
	n = fzn_reconcile_serve(&srv, request, FZN_RECONCILE_BUCKETS_QUERY_LEN, reply, sizeof(reply));
	CHECK(n >= FZN_RECONCILE_BUCKETS_HEAD_LEN && reply[1] == (uint8_t)FZN_RECONCILE_BUCKETS
	              && fzn_get_be32(reply + 3u) >= 1u,
	      "after ids were served, the buckets were not");
	CHECK(store_b.remove(store_b.ctx, FZN_PERSIST_GRANT, row), "fixture: the grant let go");
}

static void test_what_a_push_does_not_leave(void)
{
	uint8_t s1[FZN_PUBKEY_LEN], s2[FZN_PUBKEY_LEN];
	fzn_reconcile_bucket_tally_t t;
	fzn_bucket_t k;

	fresh();
	memset(sender_a, 0xa0, sizeof(sender_a));
	memset(refused_subject, 0xff, sizeof(refused_subject));
	memset(&receiving, 0, sizeof(receiving));
	wanted_months_below = 0;
	subject_of(s1, 22);
	subject_of(s2, 23);
	CHECK(add_n(&A, s1, 780u, 1u, 25u) && add_n(&A, s2, 781u, 2u, 25u)
	              && add_n(&A, s2, 782u, 3u, FZN_BUCKETS_ITEM_MAX),
	      "fixture: three buckets at A");
	/* A RECEIVER TAKING NO PUSHES says not wanted, at the first piece. */
	CHECK(push_a_to_b(&t) == FZN_RECONCILE_OK && t.passed == 3u && t.sent == 0u
	              && receiving.puts == 3u && receiving.bytes == 0u,
	      "a receiver taking no pushes kept something, or was sent a byte");
	receiving.taking = 1;
	/* A CHANGED BYTE: the whole is not its id, and nothing is kept. */
	receiving.flip = 1;
	CHECK(push_a_to_b(&t) == FZN_RECONCILE_OK && t.refused == 3u && t.sent == 0u
	              && fzn_buckets_bucket(&B, FZN_BUCKETS_MESSAGES, s1, 780u, &k) == FZN_BUCKETS_OK
	              && k.count == 0u,
	      "a pushed item that is not its id was kept");
	receiving.flip = 0;
	/* GONE, OR NOT WANTED, at the first piece; the rest kept. */
	CHECK(fzn_buckets_drop(&B, FZN_BUCKETS_MESSAGES, s1, 780u) == FZN_BUCKETS_OK,
	      "fixture: B let 780 go");
	wanted_months_below = 782;
	receiving.bytes = 0;
	CHECK(push_a_to_b(&t) == FZN_RECONCILE_OK && t.passed == 2u && t.sent == 1u
	              && receiving.bytes == 25u,
	      "a gone bucket and an unwanted one were sent a byte, or the third not kept");
	wanted_months_below = 0;
	/* BROKEN OFF after a piece, the push resumes where B holds it. */
	receiving.drop = 1;
	CHECK(push_a_to_b(&t) == FZN_RECONCILE_ERR_NO_ANSWER,
	      "fixture: a push broken off after its first piece of bytes");
	receiving.bytes = 0;
	CHECK(push_a_to_b(&t) == FZN_RECONCILE_OK && t.sent == 1u
	              && receiving.bytes == FZN_BUCKETS_ITEM_MAX - FZN_RECONCILE_PIECE_MAX
	              && fzn_buckets_bucket(&B, FZN_BUCKETS_MESSAGES, s2, 782u, &k) == FZN_BUCKETS_OK
	              && k.count == 1u,
	      "the next push resent what B held, or did not finish the item");
}

/* ---- large items, sec 570: kept by their kind, in pieces ---------------- */

/* A KIND THAT KEEPS ITS OWN ITEMS, in memory: a few items each node holds,
 * named by id, and one staging area per node. */
#define LARGE_ITEMS 4u
#define LARGE_LEN 50000u

struct large {
	const fzn_buckets_t *b;
	struct {
		int used;
		uint8_t id[FZN_BUCKETS_ID_LEN];
		size_t len;
		uint8_t bytes[LARGE_LEN];
	} items[LARGE_ITEMS];
	uint8_t staging[LARGE_LEN];
	uint8_t staging_id[FZN_BUCKETS_ID_LEN];
	size_t staged;
	int refuse_stage;
};

static struct large large_a, large_b;

static int large_read(void *ctx, const uint8_t *ref, size_t ref_len, uint64_t offset,
                      uint8_t *out, size_t n)
{
	struct large *l = (struct large *)ctx;
	size_t i;

	if (ref_len != FZN_BUCKETS_ID_LEN)
		return 0;
	for (i = 0; i < LARGE_ITEMS; i++)
		if (l->items[i].used && memcmp(l->items[i].id, ref, FZN_BUCKETS_ID_LEN) == 0) {
			if (offset > l->items[i].len || n > l->items[i].len - offset)
				return 0;
			memcpy(out, l->items[i].bytes + offset, n);
			return 1;
		}
	return 0;
}

static int large_stage(void *ctx, const uint8_t id[FZN_BUCKETS_ID_LEN], uint64_t total,
                       uint64_t offset, const uint8_t *bytes, size_t n)
{
	struct large *l = (struct large *)ctx;

	if (l->refuse_stage || total > LARGE_LEN)
		return 0;
	if (offset == 0u) {
		memcpy(l->staging_id, id, FZN_BUCKETS_ID_LEN);
		l->staged = 0;
	}
	if (memcmp(l->staging_id, id, FZN_BUCKETS_ID_LEN) != 0 || offset != l->staged
	    || n > total - offset)
		return 0;
	memcpy(l->staging + offset, bytes, n);
	l->staged += n;
	return 1;
}

/* Keep `bytes` as one of `l`'s items, and take it into its bucket. */
static int large_keep(struct large *l, const uint8_t *subject, uint32_t month,
                      const uint8_t *bytes, size_t len, const uint8_t id[FZN_BUCKETS_ID_LEN])
{
	size_t i;

	for (i = 0; i < LARGE_ITEMS && l->items[i].used; i++)
		;
	if (i == LARGE_ITEMS)
		return 0;
	l->items[i].used = 1;
	memcpy(l->items[i].id, id, FZN_BUCKETS_ID_LEN);
	l->items[i].len = len;
	memcpy(l->items[i].bytes, bytes, len);
	return fzn_buckets_add_ref(l->b, FZN_BUCKETS_LOGS, subject, month, id, len, id,
	                           FZN_BUCKETS_ID_LEN, NULL)
	       == FZN_BUCKETS_OK;
}

static fzn_node_apply_outcome_t large_finish(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN],
                                             uint32_t month, const uint8_t id[FZN_BUCKETS_ID_LEN],
                                             uint64_t total)
{
	struct large *l = (struct large *)ctx;
	uint8_t got[FZN_BUCKETS_ID_LEN];

	/* THE WHOLE, checked here: the kind holds the bytes. */
	if (l->staged != total || memcmp(l->staging_id, id, FZN_BUCKETS_ID_LEN) != 0
	    || !fzn_buckets_id(&HASH, l->staging, l->staged, got)
	    || memcmp(got, id, FZN_BUCKETS_ID_LEN) != 0)
		return FZN_NODE_APPLY_REFUSED;
	return large_keep(l, subject, month, l->staging, l->staged, id) ? FZN_NODE_APPLY_APPLIED
	                                                                 : FZN_NODE_APPLY_NOT_SAVED;
}

static fzn_node_apply_outcome_t large_file(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN],
                                           uint32_t month, const uint8_t *item, size_t len)
{
	struct large *l = (struct large *)ctx;

	return fzn_buckets_add(l->b, FZN_BUCKETS_LOGS, subject, month, item, len, NULL)
	                       == FZN_BUCKETS_OK
	               ? FZN_NODE_APPLY_APPLIED
	               : FZN_NODE_APPLY_NOT_SAVED;
}

static const fzn_reconcile_filer_t LARGE_A = { large_file, NULL, &large_a, large_stage,
	                                       large_finish, large_read, NULL, NULL, NULL, NULL };
static const fzn_reconcile_filer_t LARGE_B = { large_file, NULL, &large_b, large_stage,
	                                       large_finish, large_read, NULL, NULL, NULL, NULL };

/* A ASKED BY B, serving its large items through its kind. */
static int large_ask(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply,
                     size_t reply_cap, size_t *reply_len)
{
	fzn_reconcile_server_t srv;
	size_t n;

	(void)ctx;
	memset(&srv, 0, sizeof(srv));
	srv.store = &store_a;
	srv.hash = &HASH;
	srv.takers[FZN_BUCKETS_LOGS] = &LARGE_A;
	n = fzn_reconcile_serve(&srv, request, request_len, answer_buf,
	                        reply_cap < FZN_RECONCILE_REPLY_MIN ? reply_cap
	                                                            : FZN_RECONCILE_REPLY_MIN);
	if (!n)
		return 0;
	if (asked.lie && n > FZN_RECONCILE_ITEM_HEAD_LEN && answer_buf[1] == FZN_RECONCILE_ITEM)
		answer_buf[FZN_RECONCILE_ITEM_HEAD_LEN] ^= 0x01u;
	memcpy(reply, answer_buf, n);
	*reply_len = n;
	return 1;
}

/* B ASKED BY A, taking A's pushed large items through its kind. */
static int large_to_b(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply,
                      size_t reply_cap, size_t *reply_len)
{
	fzn_reconcile_server_t srv;
	size_t n;

	(void)ctx;
	memset(&srv, 0, sizeof(srv));
	srv.store = &store_b;
	srv.hash = &HASH;
	srv.takers[FZN_BUCKETS_LOGS] = receiving.taking ? &LARGE_B : NULL;
	srv.sender = sender_a;
	n = fzn_reconcile_serve(&srv, request, request_len, reply, reply_cap);
	if (!n)
		return 0;
	*reply_len = n;
	return 1;
}

static void large_fresh(void)
{
	fresh();
	memset(&large_a, 0, sizeof(large_a));
	memset(&large_b, 0, sizeof(large_b));
	large_a.b = &A;
	large_b.b = &B;
	memset(sender_a, 0xa0, sizeof(sender_a));
	asked.lie = 0;
}

static int add_large_small(const uint8_t *subject);

/* A large item and a small one at A, in one bucket of the logs kind. */
static int large_fixture(uint8_t subject[FZN_PUBKEY_LEN], uint8_t id[FZN_BUCKETS_ID_LEN])
{
	static uint8_t big[LARGE_LEN];
	size_t i;

	subject_of(subject, 30);
	for (i = 0; i < sizeof(big); i++)
		big[i] = (uint8_t)(i * 131u + (i >> 9));
	return fzn_buckets_id(&HASH, big, sizeof(big), id)
	       && large_keep(&large_a, subject, 790u, big, sizeof(big), id)
	       && add_large_small(subject);
}

static int add_large_small(const uint8_t *subject)
{
	uint8_t item[64];

	return fzn_buckets_add(&A, FZN_BUCKETS_LOGS, subject, 790u, item, item_of(item, 7u, 40u),
	                       NULL)
	       == FZN_BUCKETS_OK;
}

static void test_large_items_pulled_and_pushed(void)
{
	static uint8_t reply[8192];
	uint8_t s1[FZN_PUBKEY_LEN], id[FZN_BUCKETS_ID_LEN];
	fzn_reconcile_filer_t no_large = { large_file, NULL, &large_b, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
	fzn_reconcile_bucket_tally_t t;
	fzn_bucket_t a, b;
	fzn_reconcile_err_t err;

	/* PULLED over the smallest reply: some 25 pieces, staged by the kind,
	 * checked whole, and kept by ref. */
	large_fresh();
	CHECK(large_fixture(s1, id), "fixture: a large item and a small one at A");
	err = fzn_reconcile_buckets(&B, FZN_BUCKETS_LOGS, &LARGE_B, large_ask, NULL, reply,
	                            sizeof(reply), &t);
	CHECK(err == FZN_RECONCILE_OK && t.applied == 2u && t.refused == 0u
	              && fzn_buckets_has(&B, FZN_BUCKETS_LOGS, id) && large_b.items[0].used
	              && large_b.items[0].len == LARGE_LEN
	              && memcmp(large_b.items[0].bytes, large_a.items[0].bytes, LARGE_LEN) == 0
	              && fzn_buckets_bucket(&A, FZN_BUCKETS_LOGS, s1, 790u, &a) == FZN_BUCKETS_OK
	              && fzn_buckets_bucket(&B, FZN_BUCKETS_LOGS, s1, 790u, &b) == FZN_BUCKETS_OK
	              && memcmp(a.digest, b.digest, sizeof(a.digest)) == 0,
	      "B did not pull the large item whole, or its bucket is not A's");
	CHECK(fzn_buckets_item(&B, FZN_BUCKETS_LOGS, id, reply, sizeof(reply), &t.lacked, NULL,
	                       NULL)
	              == FZN_BUCKETS_LARGE,
	      "the large item is held in a row, not by its kind");
	/* A LIAR'S CHANGED BYTE fails the kind's check, and nothing is kept. */
	large_fresh();
	CHECK(large_fixture(s1, id), "fixture: again");
	asked.lie = 1;
	CHECK(fzn_reconcile_buckets(&B, FZN_BUCKETS_LOGS, &LARGE_B, large_ask, NULL, reply,
	                            sizeof(reply), &t)
	                      == FZN_RECONCILE_OK
	              && t.refused == 2u && !fzn_buckets_has(&B, FZN_BUCKETS_LOGS, id)
	              && !large_b.items[0].used,
	      "a large item with a changed byte was kept");
	asked.lie = 0;
	/* A KIND WITH NO LARGE HOOKS refuses it at its first piece. */
	CHECK(fzn_reconcile_buckets(&B, FZN_BUCKETS_LOGS, &no_large, large_ask, NULL, reply,
	                            sizeof(reply), &t)
	                      == FZN_RECONCILE_OK
	              && t.refused == 1u && t.applied == 1u && !fzn_buckets_has(&B, FZN_BUCKETS_LOGS, id),
	      "a kind that takes no large items took one");

	/* PUSHED: read through A's kind, staged through B's. */
	large_fresh();
	CHECK(large_fixture(s1, id), "fixture: again, to push");
	memset(&receiving, 0, sizeof(receiving));
	receiving.taking = 1;
	CHECK(fzn_reconcile_push(&A, FZN_BUCKETS_LOGS, NULL, &LARGE_A, NULL, large_to_b, NULL, reply,
	                         FZN_RECONCILE_REPLY_MIN, &t)
	                      == FZN_RECONCILE_OK
	              && t.sent == 2u && t.refused == 0u && fzn_buckets_has(&B, FZN_BUCKETS_LOGS, id)
	              && large_b.items[0].used
	              && memcmp(large_b.items[0].bytes, large_a.items[0].bytes, LARGE_LEN) == 0,
	      "A did not push the large item whole");
	/* A PUSHER WITHOUT ITS KIND'S READER sends only what rows hold. */
	large_fresh();
	CHECK(large_fixture(s1, id), "fixture: again, to push without a reader");
	CHECK(fzn_reconcile_push(&A, FZN_BUCKETS_LOGS, NULL, NULL, NULL, large_to_b, NULL, reply,
	                         FZN_RECONCILE_REPLY_MIN, &t)
	                      == FZN_RECONCILE_OK
	              && t.sent == 1u && !fzn_buckets_has(&B, FZN_BUCKETS_LOGS, id),
	      "a pusher with no reader sent a large item, or not the small one");
	/* A RECEIVER STAGING NOTHING refuses it whole, keeps the small one. */
	large_fresh();
	CHECK(large_fixture(s1, id), "fixture: again, to a receiver that will not stage");
	large_b.refuse_stage = 1;
	CHECK(fzn_reconcile_push(&A, FZN_BUCKETS_LOGS, NULL, &LARGE_A, NULL, large_to_b, NULL, reply,
	                         FZN_RECONCILE_REPLY_MIN, &t)
	                      == FZN_RECONCILE_OK
	              && t.sent == 1u && t.refused == 1u && !fzn_buckets_has(&B, FZN_BUCKETS_LOGS, id),
	      "a receiver that would not stage kept the large item");
}

/* A LARGE ITEM WHOSE FILE IS GONE, or is short of its end, sec 2224: a disk's bad
 * sector or a file taken away by hand. It is passed over and said, and all after it
 * is pushed; and it goes too once it can be read. */
static void test_an_unreadable_item_keeps_nothing_back(void)
{
	static uint8_t reply[8192];
	uint8_t s1[FZN_PUBKEY_LEN], item[64], id[FZN_BUCKETS_ID_LEN];
	fzn_reconcile_settled_t settled;
	fzn_reconcile_filer_t pushing = LARGE_A;
	fzn_reconcile_bucket_tally_t t;
	size_t gone;

	memset(&receiving, 0, sizeof(receiving));
	receiving.taking = 1;
	for (gone = 0; gone < 2u; gone++) {
		large_fresh();
		memset(&settled, 0, sizeof(settled));
		settled.hash = &HASH;
		settled.now = 1000u;
		pushing.settled = &settled;
		CHECK(large_fixture(s1, id)
		              && fzn_buckets_add(&A, FZN_BUCKETS_LOGS, s1, 791u, item, item_of(item, 8u, 40u), NULL)
		                         == FZN_BUCKETS_OK,
		      "fixture: a large item, a small one beside it and one a month on");
		if (gone)
			large_a.items[0].used = 0;
		else
			large_a.items[0].len = LARGE_LEN / 2u;
		CHECK(fzn_reconcile_push(&A, FZN_BUCKETS_LOGS, NULL, &pushing, NULL, large_to_b, NULL, reply,
		                         FZN_RECONCILE_REPLY_MIN, &t)
		                      == FZN_RECONCILE_OK
		              && t.sent == 2u && t.unread == 1u && !fzn_buckets_has(&B, FZN_BUCKETS_LOGS, id),
		      "an item whose file would not read kept what is after it from the peer, or was not said");
		large_a.items[0].used = 1;
		large_a.items[0].len = LARGE_LEN;
		CHECK(fzn_reconcile_push(&A, FZN_BUCKETS_LOGS, NULL, &pushing, NULL, large_to_b, NULL, reply,
		                         FZN_RECONCILE_REPLY_MIN, &t)
		                      == FZN_RECONCILE_OK
		              && t.sent == 1u && t.unread == 0u && fzn_buckets_has(&B, FZN_BUCKETS_LOGS, id),
		      "an item whose file reads again was not pushed");
		fzn_reconcile_settled_free(&settled);
	}
}

/* THE CLOCK SET BACK, sec 2224: a machine that started a year ahead and was put right.
 * What was noted in that year is no more than FZN_RECONCILE_SETTLED_S old to it, and
 * is not held to for the year. */
static void test_what_is_settled_ends_when_the_clock_goes_back(void)
{
	fzn_reconcile_settled_t settled;
	uint8_t s[FZN_PUBKEY_LEN], item[64], id[FZN_BUCKETS_ID_LEN];
	fzn_reconcile_bucket_tally_t t;

	fresh();
	memset(refused_subject, 0xff, sizeof(refused_subject));
	memset(&settled, 0, sizeof(settled));
	settled.hash = &HASH;
	settled.now = 1000u + 31536000u;
	remembering = &settled;
	wanted_months_below = 0;
	asked.lie = 0;
	subject_of(s, 62);
	CHECK(add_n(&A, s, 780u, 1u, 25u) && add_n(&A, s, 780u, 2u, 25u)
	              && fzn_buckets_id(&HASH, item, item_of(item, 1u, 25u), id)
	              && fzn_buckets_let_go(&A, FZN_BUCKETS_MESSAGES, id) == FZN_BUCKETS_OK
	              && round_b_from_a(&t, 0u) == FZN_RECONCILE_OK && t.nothing == 1u && t.applied == 1u,
	      "fixture: an item listed and not there, noted a year ahead");
	/* FOUND AGAIN AT A, its digest as it was. */
	settled.now = 1000u;
	CHECK(add_n(&A, s, 780u, 1u, 25u) && round_b_from_a(&t, 0u) == FZN_RECONCILE_OK && t.applied == 1u
	              && fzn_buckets_has(&B, FZN_BUCKETS_MESSAGES, id),
	      "what was noted before the clock was set back is held to until that time comes again");
	remembering = NULL;
	fzn_reconcile_settled_free(&settled);
}

/* LET GO ONE ITEM, sec 572: its id stays counted and held, the digest
 * unchanged; it is served as not held, never taken back, and a peer
 * lacking it fetches nothing. */
static void test_an_item_let_go(void)
{
	uint8_t s1[FZN_PUBKEY_LEN], item[64], id[FZN_BUCKETS_ID_LEN], out[FZN_BUCKETS_ITEM_MAX];
	fzn_reconcile_bucket_tally_t t;
	fzn_bucket_t before, after;
	size_t len, got = 0;

	fresh();
	asked.lie = 0;
	asked.gate = NULL;
	wanted_months_below = 0;
	memset(refused_subject, 0xff, sizeof(refused_subject));
	subject_of(s1, 40);
	CHECK(add_n(&A, s1, 800u, 1u, 30u) && add_n(&A, s1, 800u, 2u, 30u),
	      "fixture: two items at A");
	len = item_of(item, 1u, 30u);
	fzn_buckets_id(&HASH, item, len, id);
	CHECK(fzn_buckets_bucket(&A, FZN_BUCKETS_MESSAGES, s1, 800u, &before) == FZN_BUCKETS_OK
	              && fzn_buckets_let_go(&A, FZN_BUCKETS_MESSAGES, id) == FZN_BUCKETS_OK
	              && fzn_buckets_let_go(&A, FZN_BUCKETS_MESSAGES, id) == FZN_BUCKETS_OK
	              && fzn_buckets_bucket(&A, FZN_BUCKETS_MESSAGES, s1, 800u, &after)
	                         == FZN_BUCKETS_OK
	              && after.count == 2u && memcmp(before.digest, after.digest, FZN_BUCKETS_ID_LEN) == 0,
	      "an item let go moved its bucket's count or digest");
	CHECK(fzn_buckets_has(&A, FZN_BUCKETS_MESSAGES, id)
	              && fzn_buckets_item(&A, FZN_BUCKETS_MESSAGES, id, out, sizeof(out), &got, NULL,
	                                  NULL)
	                         == FZN_BUCKETS_ABSENT,
	      "an item let go is not held, or is still served");
	CHECK(round_b_from_a(&t, 0u) == FZN_RECONCILE_OK && t.lacked == 2u && t.applied == 1u
	              && !fzn_buckets_has(&B, FZN_BUCKETS_MESSAGES, id),
	      "a peer lacking both took the item let go, or not the other");
	/* TAKEN AGAIN BY ITS KIND -- the same bytes found again -- it is
	 * restored where it stands, its count unmoved. */
	CHECK(fzn_buckets_add(&A, FZN_BUCKETS_MESSAGES, s1, 800u, item, len, NULL) == FZN_BUCKETS_OK
	              && fzn_buckets_item(&A, FZN_BUCKETS_MESSAGES, id, out, sizeof(out), &got, NULL,
	                                  NULL)
	                         == FZN_BUCKETS_OK
	              && fzn_buckets_bucket(&A, FZN_BUCKETS_MESSAGES, s1, 800u, &after)
	                         == FZN_BUCKETS_OK
	              && after.count == 2u
	              && memcmp(before.digest, after.digest, FZN_BUCKETS_ID_LEN) == 0,
	      "an item let go and taken again by its kind was not restored where it stood");
	CHECK(fzn_buckets_let_go(&A, FZN_BUCKETS_MESSAGES, s1) == FZN_BUCKETS_ABSENT,
	      "an item never held was let go");
}


/* WHAT IS LET GO IS READ ONCE, sec 2258: a walk gives what is held, in the order of its places,
 * from any of them, and what it has met let go it does not read again -- until one comes back. */
static size_t item_loads;

static int load_counted(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out, size_t cap, size_t *len)
{
	item_loads += slot == FZN_PERSIST_BUCKET_ITEM;
	return mem_load(ctx, slot, subject, out, cap, len);
}

/* How many items a walk from place `from` of the bucket gives; `*sum` the ids it gave. */
static size_t walked(const fzn_buckets_t *b, fzn_buckets_let_go_memo_t *memo, const uint8_t *s, uint64_t from, uint64_t *last)
{
	fzn_buckets_walk_t w;
	uint8_t id[FZN_BUCKETS_ID_LEN], out[FZN_BUCKETS_ITEM_MAX], is[FZN_BUCKETS_ID_LEN];
	size_t len = 0, n = 0;
	int got;

	*last = 0;
	item_loads = 0;
	fzn_buckets_walk_begin(&w, FZN_BUCKETS_MESSAGES, s, 800u, from);
	while ((got = fzn_buckets_walk_next(b, memo, &w, id, out, sizeof(out), &len)) > 0) {
		if (!fzn_buckets_id(&HASH, out, len, is) || memcmp(is, id, sizeof(id)) != 0 || w.at <= *last)
			return (size_t)-1;
		*last = w.at;
		n++;
	}
	return got < 0 ? (size_t)-1 : n;
}

static void test_a_walk_over_what_is_let_go(void)
{
	static const fzn_persist_ops_t counted = { load_counted, mem_save, mem_list, mem_remove, &mem_a, NULL, NULL };
	static const fzn_buckets_t b = { &counted, &HASH };
	fzn_buckets_let_go_memo_t memo = { 0 };
	uint8_t s1[FZN_PUBKEY_LEN], item[64], id[FZN_BUCKETS_ID_LEN];
	uint64_t last = 0;
	size_t i, len, first, again;

	fresh();
	subject_of(s1, 41);
	for (i = 0; i < 150u; i++)
		CHECK(add_n(&A, s1, 800u, (uint8_t)i, 30u), "fixture: item");
	for (i = 0; i < 150u; i++) {
		len = item_of(item, (uint8_t)i, 30u);
		if (i % 50u != 7u)
			CHECK(fzn_buckets_id(&HASH, item, len, id) && fzn_buckets_let_go(&A, FZN_BUCKETS_MESSAGES, id) == FZN_BUCKETS_OK,
			      "fixture: item");
	}
	first = walked(&b, &memo, s1, 0u, &last);
	CHECK(first == 3u && last == 108u && item_loads == 150u, "a walk did not give the 3 held, the last at 108, for 150 read");
	again = walked(&b, &memo, s1, 0u, &last);
	/* THE 3 HELD, and the 22 of a chunk still being filled. */
	CHECK(again == 3u && last == 108u && item_loads == 3u + 22u, "what is let go was read again");
	CHECK(walked(&b, NULL, s1, 0u, &last) == 3u && item_loads == 150u, "with no memo a walk does not read each");
	CHECK(walked(&b, &memo, s1, 8u, &last) == 2u && last == 108u && walked(&b, &memo, s1, 58u, &last) == 1u
	              && walked(&b, &memo, s1, 108u, &last) == 0u && walked(&b, &memo, s1, 900u, &last) == 0u,
	      "a walk begun part way does not go on from there");
	len = item_of(item, 20u, 30u);
	CHECK(fzn_buckets_add(&A, FZN_BUCKETS_MESSAGES, s1, 800u, item, len, NULL) == FZN_BUCKETS_OK
	              && walked(&b, &memo, s1, 0u, &last) == 4u && walked(&b, &memo, s1, 0u, &last) == 4u && item_loads == 4u + 22u,
	      "an item let go and taken again is not walked");
	fzn_buckets_let_go_free(&memo);
	CHECK(memo.rows == NULL && memo.n == 0u, "what a memo held is not let go of");
}

/* ---- the ids let go of, in rows they share, sec 2261 ----------------------------- */

/* Item `i` of the 300: a ref, so that its id is ours to choose, and 290 of them begin with the
 * same three half bytes -- a row of 240 gives them on three times over. */
static void shared_id(uint8_t id[FZN_BUCKETS_ID_LEN], unsigned i)
{
	memset(id, 0x5a, FZN_BUCKETS_ID_LEN);
	id[1] = (uint8_t)(i < 290u ? 0x70u | i >> 5 : 0x10u + i);
	id[2] = (uint8_t)(i << 3);
}

static int shared_add(const uint8_t *s, unsigned i, int *added)
{
	uint8_t id[FZN_BUCKETS_ID_LEN];

	shared_id(id, i);
	return fzn_buckets_add_ref(&A, FZN_BUCKETS_LOGS, s, 800u, id, 9u, (const uint8_t *)&i, sizeof(i), added) == FZN_BUCKETS_OK;
}

/* How many of the ids from `from` to `to` are had, and how many of them are items still. */
static size_t shared_has(unsigned from, unsigned to, size_t *items)
{
	uint8_t id[FZN_BUCKETS_ID_LEN], ref[FZN_BUCKETS_REF_MAX];
	size_t has = 0, len = 0;
	uint64_t size = 0;

	for (*items = 0; from < to; from++) {
		shared_id(id, from);
		has += (size_t)fzn_buckets_has(&A, FZN_BUCKETS_LOGS, id);
		*items += fzn_buckets_ref(&A, FZN_BUCKETS_LOGS, id, ref, &len, &size) == FZN_BUCKETS_OK;
	}
	return has;
}

static void test_ids_let_go_of_share_rows(void)
{
	static uint8_t ids[300][FZN_BUCKETS_ID_LEN];
	uint8_t s[FZN_PUBKEY_LEN], other[FZN_BUCKETS_ID_LEN];
	fzn_bucket_t before, after;
	size_t items = 0, went = 0, rows;
	unsigned i, cut, saves;
	int added = 0;

	subject_of(s, 42);
	for (i = 0; i < 300u; i++)
		shared_id(ids[i], i);
	shared_id(other, 400u);
	/* CUT AFTER EACH WRITE IN TURN, the first time uncut: what was not written is an item
	 * still, and the next time all of it goes. */
	for (cut = 0, saves = 0; cut <= saves; cut++) {
		fresh();
		for (i = 0; i < 300u; i++)
			CHECK(shared_add(s, i, NULL), "fixture: an item");
		CHECK(fzn_buckets_bucket(&A, FZN_BUCKETS_LOGS, s, 800u, &before) == FZN_BUCKETS_OK && before.count == 300u, "fixture: the bucket");
		rows = rows_in(&mem_a, FZN_PERSIST_BUCKET_IDS);
		/* SOME FIRST, so that a row that stands is filled and gives on. */
		CHECK(fzn_buckets_let_go_many(&A, FZN_BUCKETS_LOGS, (const uint8_t (*)[FZN_BUCKETS_ID_LEN])ids, 100u, &went) == FZN_BUCKETS_OK
		              && went == 100u && rows_in(&mem_a, FZN_PERSIST_BUCKET_IDS) == rows + 1u,
		      "a hundred let go of are not in one row");
		mem_a.saves = 0;
		mem_a.fail_at = cut ? (int)cut : 1000000;
		went = 9u;
		if (!cut) {
			CHECK(fzn_buckets_let_go_many(&A, FZN_BUCKETS_LOGS, (const uint8_t (*)[FZN_BUCKETS_ID_LEN])(ids + 90), 210u, &went)
			                      == FZN_BUCKETS_OK && went == 200u,
			      "the rest did not go, or what had gone was counted again");
			saves = (unsigned)mem_a.saves;
			CHECK(saves > 10u && saves < 40u, "two hundred cost a write each, or nothing was given on");
		} else {
			CHECK(fzn_buckets_let_go_many(&A, FZN_BUCKETS_LOGS, (const uint8_t (*)[FZN_BUCKETS_ID_LEN])(ids + 90), 210u, &went)
			                      == FZN_BUCKETS_BACKEND && went == 0u,
			      "a write that failed was not said");
			CHECK(shared_has(0u, 300u, &items) == 300u && items == 200u, "a write that failed lost an item, or that one was let go of");
			mem_a.fail_at = 0;
			CHECK(fzn_buckets_let_go_many(&A, FZN_BUCKETS_LOGS, (const uint8_t (*)[FZN_BUCKETS_ID_LEN])ids, 300u, &went) == FZN_BUCKETS_OK
			              && went == 200u,
			      "the next time they did not go");
		}
		mem_a.fail_at = 0;
		CHECK(shared_has(0u, 300u, &items) == 300u && items == 0u && rows_in(&mem_a, FZN_PERSIST_BUCKET_ITEM) == 0u,
		      "one let go of is not had, is served, or has a row of its own");
		CHECK(!fzn_buckets_has(&A, FZN_BUCKETS_LOGS, other) && !fzn_buckets_has(&A, FZN_BUCKETS_RECORDS, ids[0]),
		      "one never held, or of another kind, is had");
		CHECK(fzn_buckets_bucket(&A, FZN_BUCKETS_LOGS, s, 800u, &after) == FZN_BUCKETS_OK && after.count == 300u
		              && memcmp(before.digest, after.digest, sizeof(before.digest)) == 0,
		      "letting go moved the bucket's count or digest");
	}
	/* ONE THAT COMES BACK is let go of no more, and can go again. */
	CHECK(shared_add(s, 17u, &added) && added == 1 && shared_has(17u, 18u, &items) == 1u && items == 1u
	              && fzn_buckets_bucket(&A, FZN_BUCKETS_LOGS, s, 800u, &after) == FZN_BUCKETS_OK && after.count == 300u,
	      "one taken again is not held, or is counted twice");
	(void)fzn_buckets_drop(&A, FZN_BUCKETS_LOGS, s, 800u);
	CHECK(shared_has(0u, 300u, &items) == 0u, "a month let go whole left its ids as let go of");
}

static int load_failing;

static int load_fails(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out, size_t cap, size_t *len)
{
	if (load_failing && slot == FZN_PERSIST_BUCKET_IDS && !row_of((struct mem *)ctx, slot, subject, 0))
		return 0;
	if (load_failing && slot == (load_failing == 1   ? FZN_PERSIST_BUCKET_IDS
	                             : load_failing == 2 ? FZN_PERSIST_BUCKET_ITEM
	                                                 : FZN_PERSIST_BUCKET)) {
		*len = FZN_PERSIST_LOAD_FAILED;
		return 0;
	}
	return mem_load(ctx, slot, subject, out, cap, len);
}

/* A STORE THAT CANNOT READ FOR A MOMENT is not one that holds nothing: a row written anew then
 * would be written without what stood in it. */
static void test_a_store_that_fails_to_read(void)
{
	static const fzn_persist_ops_t failing = { load_fails, mem_save, mem_list, mem_remove, &mem_a, NULL, NULL };
	static const fzn_buckets_t b = { &failing, &HASH };
	uint8_t s[FZN_PUBKEY_LEN], id[2][FZN_BUCKETS_ID_LEN], other[FZN_BUCKETS_ID_LEN];
	fzn_bucket_t k;
	size_t items = 0;
	unsigned one = 1u;

	fresh();
	subject_of(s, 43);
	shared_id(id[0], 0u);
	shared_id(id[1], 1u);
	CHECK(shared_add(s, 0u, NULL) && shared_add(s, 1u, NULL) && fzn_buckets_let_go(&A, FZN_BUCKETS_LOGS, id[0]) == FZN_BUCKETS_OK,
	      "fixture: one let go of two");
	load_failing = 1;
	CHECK(fzn_buckets_let_go(&b, FZN_BUCKETS_LOGS, id[1]) == FZN_BUCKETS_BACKEND, "one was let go of over what could not be read");
	CHECK(fzn_buckets_has(&b, FZN_BUCKETS_LOGS, id[0]), "one that cannot be asked about is to be fetched");
	load_failing = 2;
	CHECK(fzn_buckets_let_go(&b, FZN_BUCKETS_LOGS, id[1]) == FZN_BUCKETS_BACKEND
	              && fzn_buckets_add_ref(&b, FZN_BUCKETS_LOGS, s, 800u, id[1], 9u, (const uint8_t *)&one, sizeof(one), NULL) == FZN_BUCKETS_BACKEND
	              && fzn_buckets_has(&b, FZN_BUCKETS_LOGS, id[1]),
	      "an item that cannot be read was taken for none");
	load_failing = 3;
	shared_id(other, 2u);
	CHECK(fzn_buckets_add_ref(&b, FZN_BUCKETS_LOGS, s, 800u, other, 9u, (const uint8_t *)&one, sizeof(one), NULL) == FZN_BUCKETS_BACKEND,
	      "a bucket that cannot be read was begun anew");
	load_failing = 0;
	CHECK(shared_has(0u, 2u, &items) == 2u && items == 1u && fzn_buckets_bucket(&A, FZN_BUCKETS_LOGS, s, 800u, &k) == FZN_BUCKETS_OK
	              && k.count == 2u,
	      "a store that failed to read has lost something by it");
}

static int ids_all_there(const uint8_t s[FZN_PUBKEY_LEN], unsigned n)
{
	static uint8_t ids[300][FZN_BUCKETS_ID_LEN], item[64];
	uint8_t id[FZN_BUCKETS_ID_LEN];
	uint64_t total = 0;
	size_t got = 0, k;
	unsigned i, seen;

	if (fzn_buckets_ids(&A, FZN_BUCKETS_MESSAGES, s, 800u, 0u, ids, 300u, &got, &total) != FZN_BUCKETS_OK || got != n || total != n)
		return 0;
	for (i = 0; i < n; i++) {
		if (!fzn_buckets_id(&HASH, item, item_of(item, i, 30u), id))
			return 0;
		for (k = 0, seen = 0; k < got; k++)
			seen += memcmp(ids[k], id, sizeof(id)) == 0;
		if (seen != 1u)
			return 0;
	}
	return 1;
}

/* A DAMAGED ROW, sec 2440: a chunk of a bucket's ids gone, one cut short, the bucket's own cut
 * short -- each mended when it is met, of the items' rows, to what it was, and added to as before.
 * And a bucket whose row no longer fits ends no listing of the others. */
static void test_a_damaged_bucket_is_mended(void)
{
	static fzn_bucket_t list[8];
	uint8_t s[FZN_PUBKEY_LEN], t[FZN_PUBKEY_LEN], lost[FZN_BUCKETS_ID_LEN], item[64];
	fzn_bucket_t was, is;
	uint64_t mends = fzn_buckets_mended();
	size_t n = 0, went = 0;
	unsigned i, how;
	int r;

	fresh();
	subject_of(s, 61);
	subject_of(t, 62);
	for (i = 0; i < 200u; i++)
		CHECK(add_n(&A, s, 800u, i, 30u), "fixture: item");
	CHECK(add_n(&A, t, 800u, 900u, 30u), "fixture: another conversation");
	CHECK(fzn_buckets_bucket(&A, FZN_BUCKETS_MESSAGES, s, 800u, &was) == FZN_BUCKETS_OK && was.count == 200u && ids_all_there(s, 200u),
	      "fixture: two hundred");
	for (how = 0; how < 4u; how++) {
		struct row *hit = NULL;

		for (r = 0; r < ROWS; r++) {
			struct row *at = &mem_a.rows[r];

			if (!at->used || at->slot != (how == 2u ? FZN_PERSIST_BUCKET : FZN_PERSIST_BUCKET_IDS))
				continue;
			if (how == 2u ? memcmp(at->bytes + 2, s, FZN_PUBKEY_LEN) == 0
			              : at->len == (how == 3u ? 8u : (size_t)FZN_BUCKETS_CHUNK) * FZN_BUCKETS_ID_LEN)
				hit = at;
		}
		CHECK(hit != NULL, "fixture: the row to damage");
		if (!hit)
			continue;
		if (how == 0u)
			memset(hit, 0, sizeof(*hit));
		else
			hit->len -= how == 3u ? 64u : 5u;
		/* THE LAST CHUNK'S DAMAGE IS MET BY WHAT IS ADDED. */
		if (how == 3u)
			CHECK(add_n(&A, s, 800u, 200u, 30u), "nothing is added to a bucket whose last ids are damaged");
		CHECK(ids_all_there(s, how == 3u ? 201u : 200u), "a bucket with a damaged row is not what it was");
		CHECK(how == 3u || (fzn_buckets_bucket(&A, FZN_BUCKETS_MESSAGES, s, 800u, &is) == FZN_BUCKETS_OK && is.count == 200u
		                    && !memcmp(is.digest, was.digest, sizeof(is.digest))),
		      "a mended bucket is not taken for the same by another device");
		CHECK(fzn_buckets_mended() == ++mends, "a mending is not counted, or done twice");
	}
	/* ONE LET GO OF, its row gone: the rest close up over its place. */
	CHECK(fzn_buckets_id(&HASH, item, item_of(item, 3u, 30u), lost)
	              && fzn_buckets_let_go_many(&A, FZN_BUCKETS_MESSAGES, (const uint8_t (*)[FZN_BUCKETS_ID_LEN])lost, 1u, &went) == FZN_BUCKETS_OK,
	      "fixture: one let go of");
	for (r = 0; r < ROWS; r++)
		if (mem_a.rows[r].used && mem_a.rows[r].slot == FZN_PERSIST_BUCKET_IDS
		    && mem_a.rows[r].len == (size_t)FZN_BUCKETS_CHUNK * FZN_BUCKETS_ID_LEN)
			mem_a.rows[r].len--;
	CHECK(fzn_buckets_ids(&A, FZN_BUCKETS_MESSAGES, s, 800u, 0u, &lost, 1u, &n, &(uint64_t){ 0 }) == FZN_BUCKETS_OK
	              && fzn_buckets_bucket(&A, FZN_BUCKETS_MESSAGES, s, 800u, &is) == FZN_BUCKETS_OK && is.count == 200u,
	      "a bucket of which one was let go of is not mended");
	for (r = 0; r < ROWS; r++)
		if (mem_a.rows[r].used && mem_a.rows[r].slot == FZN_PERSIST_BUCKET && memcmp(mem_a.rows[r].bytes + 2, s, FZN_PUBKEY_LEN) == 0)
			mem_a.rows[r].len = 400u;
	CHECK(fzn_buckets_list(&A, FZN_BUCKETS_MESSAGES, list, 8u, &n) == FZN_BUCKETS_OK && n == 1u
	              && !memcmp(list[0].subject, t, FZN_PUBKEY_LEN),
	      "one damaged bucket keeps every other from being listed");
}

static size_t passing_loads;
static fzn_persist_slot_t passing_slot;
static uint8_t passing_row[FZN_PUBKEY_LEN];

/* ONE ROW, of `passing_slot`, that the store will not give `passing_loads` times. */
static int load_passes(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out, size_t cap, size_t *len)
{
	if (passing_loads && slot == passing_slot && !memcmp(subject, passing_row, FZN_PUBKEY_LEN)) {
		passing_loads--;
		*len = FZN_PERSIST_LOAD_FAILED;
		return 0;
	}
	return mem_load(ctx, slot, subject, out, cap, len);
}

/* A BUCKET MADE AGAIN WHILE ONE ITEM CANNOT BE READ for a moment, its own row or the row that
 * names it: not made without it, but at the next asking, whole. */
static void test_a_mending_waits_for_the_store(void)
{
	static const fzn_persist_ops_t passing = { load_passes, mem_save, mem_list, mem_remove, &mem_a, NULL, NULL };
	static const fzn_buckets_t b = { &passing, &HASH };
	uint8_t s[FZN_PUBKEY_LEN], ids[4][FZN_BUCKETS_ID_LEN];
	fzn_bucket_t was, is;
	uint64_t total, mends;
	size_t n = 0;
	int r, by_ref;

	for (by_ref = 0; by_ref < 2; by_ref++) {
		const fzn_buckets_kind_t kind = by_ref ? FZN_BUCKETS_LOGS : FZN_BUCKETS_MESSAGES;

		fresh();
		subject_of(s, 63);
		CHECK(by_ref ? shared_add(s, 0u, NULL) && shared_add(s, 1u, NULL)
		             : add_n(&A, s, 800u, 0u, 30u) && add_n(&A, s, 800u, 1u, 30u), "fixture: two items");
		CHECK(fzn_buckets_bucket(&A, kind, s, 800u, &was) == FZN_BUCKETS_OK && was.count == 2u, "fixture: both listed");
		passing_slot = by_ref ? FZN_PERSIST_BUCKET_IDS : FZN_PERSIST_BUCKET_ITEM;
		passing_loads = 0;
		for (r = 0; r < ROWS; r++) {
			struct row *at = &mem_a.rows[r];

			/* THE ONLY CHUNK CUT SHORT, and a row that names an item held back. */
			if (at->used && at->slot == FZN_PERSIST_BUCKET_IDS && at->len == 2u * FZN_BUCKETS_ID_LEN)
				at->len -= 5u;
			else if (at->used && at->slot == passing_slot) {
				memcpy(passing_row, at->subject, sizeof(passing_row));
				passing_loads = 1;
			}
		}
		CHECK(passing_loads == 1u, "fixture: a row held back");
		mends = fzn_buckets_mended();
		(void)fzn_buckets_ids(&b, kind, s, 800u, 0u, ids, 4u, &n, &total);
		CHECK(passing_loads == 0u, "fixture: the mending did not ask for the row held back");
		CHECK(fzn_buckets_ids(&b, kind, s, 800u, 0u, ids, 4u, &n, &total) == FZN_BUCKETS_OK && n == 2u && total == 2u
		              && fzn_buckets_bucket(&b, kind, s, 800u, &is) == FZN_BUCKETS_OK
		              && !memcmp(is.digest, was.digest, sizeof(is.digest)),
		      "an item the store could not read for a moment is in its bucket no more");
		CHECK(fzn_buckets_mended() == mends + 1u, "a bucket was mended without an item that could not be read");
	}
}

/* A HEAD FROM BEFORE, sec 572: read as let go, found by a walk, and moved. */
static void test_heads_of_their_own_are_moved(void)
{
	static const char DOMAIN[] = "fuzznet.bucket.item";
	static const fzn_persist_ops_t counted = { load_counted, mem_save, mem_list, mem_remove, &mem_a, NULL, NULL };
	static const fzn_buckets_t b = { &counted, &HASH };
	fzn_buckets_let_go_memo_t memo = { 0 };
	uint8_t s[FZN_PUBKEY_LEN], item[64], id[FZN_BUCKETS_ID_LEN], in[sizeof(DOMAIN) - 1u + 33u], row[FZN_PUBKEY_LEN], head[39];
	uint64_t last = 0;
	size_t i, len, moved = 0;

	fresh();
	subject_of(s, 44);
	for (i = 0; i < 70u; i++) {
		CHECK(add_n(&A, s, 800u, (unsigned)i, 30u), "fixture: item");
		if (i == 5u)
			continue;
		len = item_of(item, (unsigned)i, 30u);
		memset(head, 0, sizeof(head));
		head[0] = 3u;
		head[1] = FZN_BUCKETS_MESSAGES;
		memcpy(head + 2, s, FZN_PUBKEY_LEN);
		head[36] = 800u >> 8;
		head[37] = 800u & 0xffu;
		head[38] = 1u;
		memcpy(in, DOMAIN, sizeof(DOMAIN) - 1u);
		in[sizeof(DOMAIN) - 1u] = FZN_BUCKETS_MESSAGES;
		CHECK(fzn_buckets_id(&HASH, item, len, id) && (memcpy(in + sizeof(DOMAIN), id, sizeof(id)), 1)
		              && HASH.hash(HASH.ctx, row, sizeof(row), in, sizeof(in))
		              && mem_save(&mem_a, FZN_PERSIST_BUCKET_ITEM, row, head, sizeof(head)),
		      "fixture: a head");
	}
	CHECK(rows_in(&mem_a, FZN_PERSIST_BUCKET_ITEM) == 70u && fzn_buckets_has(&A, FZN_BUCKETS_MESSAGES, id)
	              && walked(&A, &memo, s, 0u, &last) == 1u && last == 6u && memo.n_heads == 63u,
	      "the heads of a full chunk are not found by a walk");
	CHECK(walked(&A, &memo, s, 0u, &last) == 1u && memo.n_heads == 63u, "they were found twice");
	CHECK(fzn_buckets_heads_move(&A, FZN_BUCKETS_MESSAGES, &memo, 40u, &moved) == FZN_BUCKETS_OK && moved == 40u && memo.n_heads == 23u
	              && rows_in(&mem_a, FZN_PERSIST_BUCKET_ITEM) == 30u
	              && fzn_buckets_heads_move(&A, FZN_BUCKETS_MESSAGES, &memo, 40u, &moved) == FZN_BUCKETS_OK && moved == 23u
	              && !memo.n_heads && !memo.heads && rows_in(&mem_a, FZN_PERSIST_BUCKET_ITEM) == 7u,
	      "the heads found were not moved, as many as asked");
	for (i = 0; i < 70u; i++) {
		len = item_of(item, (unsigned)i, 30u);
		CHECK(fzn_buckets_id(&HASH, item, len, id) && fzn_buckets_has(&A, FZN_BUCKETS_MESSAGES, id), "one whose head was moved is not had");
	}
	fzn_buckets_let_go_free(&memo);
	CHECK(walked(&b, &memo, s, 0u, &last) == 1u && walked(&b, &memo, s, 0u, &last) == 1u && item_loads == 1u + 6u && !memo.n_heads,
	      "what has no row of its own is read at each walk");
	fzn_buckets_let_go_free(&memo);
}

/* ---- items taken out, sec 2158 ------------------------------------------------ */

/* Stays but for the items of an odd number: `item_of` writes it first. */
static int judge_odd(void *ctx, const uint8_t id[32], const uint8_t *item, size_t len)
{
	(void)id;
	(*(size_t *)ctx)++;
	return !(len > 0u && (item[0] & 1u));
}

static int judge_all(void *ctx, const uint8_t id[32], const uint8_t *item, size_t len)
{
	(void)ctx;
	(void)id;
	(void)item;
	(void)len;
	return 0;
}

/* A's bucket of MESSAGES against one that only ever held the even items: the same
 * count and digest, as two hosts that let the same go must agree. */
static int only_even(const uint8_t *s, uint8_t n)
{
	fzn_bucket_t a, b;
	uint8_t i;

	memset(&mem_b, 0, sizeof(mem_b));
	for (i = 0; i < n; i += 2u)
		if (!add_n(&B, s, 800u, i, 30u))
			return 0;
	return fzn_buckets_bucket(&A, FZN_BUCKETS_MESSAGES, s, 800u, &a) == FZN_BUCKETS_OK
	       && fzn_buckets_bucket(&B, FZN_BUCKETS_MESSAGES, s, 800u, &b) == FZN_BUCKETS_OK && a.count == b.count
	       && memcmp(a.digest, b.digest, FZN_BUCKETS_ID_LEN) == 0;
}

static void test_items_are_swept_out(void)
{
	uint8_t s[FZN_PUBKEY_LEN], item[64], id[FZN_BUCKETS_ID_LEN];
	fzn_bucket_t k;
	size_t went = 0, judged = 0;
	int at, cut, all = 1;
	uint8_t i;

	subject_of(s, 40);
	fresh();
	for (i = 0; i < 40u; i++)
		all &= add_n(&A, s, 800u, i, 30u);
	CHECK(all && fzn_buckets_sweep(&A, FZN_BUCKETS_MESSAGES, FZN_BUCKETS_MESSAGES, s, 800u, judge_odd, &judged, &went)
	                     == FZN_BUCKETS_OK
	              && went == 20u && judged == 40u && rows_in(&mem_a, FZN_PERSIST_BUCKET_ITEM) == 20u && only_even(s, 40u),
	      "items swept out of a bucket left it other than one that never held them");
	fzn_buckets_id(&HASH, item, item_of(item, 3u, 30u), id);
	CHECK(!fzn_buckets_has(&A, FZN_BUCKETS_MESSAGES, id), "an item swept out is held");
	CHECK(fzn_buckets_sweep(&A, FZN_BUCKETS_MESSAGES, FZN_BUCKETS_MESSAGES, s, 800u, judge_all, &judged, &went)
	                      == FZN_BUCKETS_OK
	              && went == 20u && rows_in(&mem_a, FZN_PERSIST_BUCKET) == 0u && rows_in(&mem_a, FZN_PERSIST_BUCKET_IDS) == 0u
	              && add_n(&A, s, 800u, 3u, 30u),
	      "a bucket swept empty left rows, or takes nothing more");
	/* ASIDE AND BACK: out of what is served, its row kept, and then as before. */
	fresh();
	for (i = 0; i < 40u; i++)
		all &= add_n(&A, s, 800u, i, 30u);
	CHECK(all && fzn_buckets_sweep(&A, FZN_BUCKETS_MESSAGES, FZN_BUCKETS_ASIDE, s, 800u, judge_odd, &judged, &went)
	                     == FZN_BUCKETS_OK
	              && went == 20u && only_even(s, 40u) && rows_in(&mem_a, FZN_PERSIST_BUCKET_ITEM) == 40u
	              && fzn_buckets_bucket(&A, FZN_BUCKETS_ASIDE, s, 800u, &k) == FZN_BUCKETS_OK && k.count == 20u,
	      "items set aside are served still, or are not kept");
	CHECK(fzn_buckets_sweep(&A, FZN_BUCKETS_ASIDE, FZN_BUCKETS_MESSAGES, s, 800u, judge_all, &judged, &went)
	                      == FZN_BUCKETS_OK
	              && went == 20u && fzn_buckets_bucket(&A, FZN_BUCKETS_MESSAGES, s, 800u, &k) == FZN_BUCKETS_OK
	              && k.count == 40u && rows_in(&mem_a, FZN_PERSIST_BUCKET) == 1u,
	      "items brought back are not in their bucket");
	/* CUT AT EVERY SAVE, and then either swept again or first added to: the bucket
	 * ends as if never cut, whichever comes first. */
	for (cut = 0; cut < 2; cut++)
		for (at = 1; at < 12; at++) {
			fzn_buckets_err_t err;

			fresh();
			for (i = 0; i < 40u; i++)
				all &= add_n(&A, s, 800u, i, 30u);
			mem_a.saves = 0;
			mem_a.fail_at = at;
			err = fzn_buckets_sweep(&A, FZN_BUCKETS_MESSAGES, cut ? FZN_BUCKETS_ASIDE : FZN_BUCKETS_MESSAGES, s, 800u,
			                        judge_odd, &judged, &went);
			mem_a.fail_at = 0;
			if (err == FZN_BUCKETS_OK)
				break;
			all &= add_n(&A, s, 800u, 40u, 30u)
			       && fzn_buckets_sweep(&A, FZN_BUCKETS_MESSAGES, cut ? FZN_BUCKETS_ASIDE : FZN_BUCKETS_MESSAGES, s, 800u,
			                            judge_odd, &judged, &went)
			                  == FZN_BUCKETS_OK
			       && only_even(s, 42u)
			       && (!cut || (fzn_buckets_bucket(&A, FZN_BUCKETS_ASIDE, s, 800u, &k) == FZN_BUCKETS_OK && k.count == 20u));
			CHECK(all, "a sweep cut part way left a bucket other than one never cut");
		}
	CHECK(at > 3, "no sweep was cut");
	/* A PART AT A TIME, sec 2170: 170 items, about 70 judged a call, one taken in between
	 * two of them; cut at a save or not, each part leaves the bucket whole. */
	for (cut = 0; cut < 2; cut++)
		for (at = 0; at < 30; at++) {
			int before;
			uint64_t place = UINT64_MAX;
			size_t parts = 0, gone = 0, most = 0;
			fzn_buckets_err_t err = FZN_BUCKETS_OK;
			int was_cut = 0, added = 0;

			fresh();
			for (i = 0; i < 170u; i++)
				all &= add_n(&A, s, 800u, i, 30u);
			mem_a.saves = 0;
			mem_a.fail_at = at;
			while (place && parts++ < 20u) {
				judged = 0;
				err = fzn_buckets_sweep_part(&A, FZN_BUCKETS_MESSAGES, cut ? FZN_BUCKETS_ASIDE : FZN_BUCKETS_MESSAGES, s,
				                             800u, judge_odd, &judged, &place, 70u, &went);
				gone += went;
				most = judged > most ? judged : most;
				if (err != FZN_BUCKETS_OK) {
					was_cut = 1;
					mem_a.fail_at = 0;
				} else if (!added) {
					added = 1;
					before = mem_a.saves;
					mem_a.fail_at = 0;
					all &= add_n(&A, s, 800u, 170u, 30u);
					mem_a.saves = before;
					mem_a.fail_at = was_cut ? 0 : at;
				}
			}
			mem_a.fail_at = 0;
			CHECK(all && !place && parts >= 2u && most >= 64u && most <= 70u + FZN_BUCKETS_CHUNK && (was_cut || gone == 85u)
			              && only_even(s, 171u)
			              && (!cut || (fzn_buckets_bucket(&A, FZN_BUCKETS_ASIDE, s, 800u, &k) == FZN_BUCKETS_OK && k.count == 85u)),
			      "a sweep in parts left a bucket other than one that never held what went");
			if (at && !was_cut)
				break;
		}
	CHECK(at > 5 && at < 30, "no sweep in parts was cut");
}


/* ---- past any fixed room, sec 791 ------------------------------------------ */

/* A STORE FOR THOUSANDS OF BUCKETS: rows by hash on the heap, walked by
 * `each` -- as the file backend is -- since the one above holds 400 and a
 * backend without `each` is listed through a room of 4096. */
#define BIG_SLOTS 65536u

struct big_row {
	int used;
	fzn_persist_slot_t slot;
	uint8_t subject[FZN_PUBKEY_LEN];
	size_t len;
	uint8_t *bytes;
};

struct big {
	struct big_row *rows;
};

static struct big big_a, big_b;

static size_t big_find(struct big *m, fzn_persist_slot_t slot, const uint8_t *subject, int *found)
{
	size_t h = (((size_t)subject[0] << 16) | ((size_t)subject[1] << 8) | subject[2]) ^ (size_t)slot;

	for (h %= BIG_SLOTS;; h = (h + 1u) % BIG_SLOTS)
		if (!m->rows[h].used
		    || (m->rows[h].slot == slot
		        && memcmp(m->rows[h].subject, subject, FZN_PUBKEY_LEN) == 0)) {
			*found = m->rows[h].used;
			return h;
		}
}

static int big_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                    size_t cap, size_t *len)
{
	struct big *m = (struct big *)ctx;
	int found;
	size_t h;

	if (!subject)
		return 0;
	h = big_find(m, slot, subject, &found);
	if (!found || m->rows[h].len > cap)
		return 0;
	memcpy(out, m->rows[h].bytes, m->rows[h].len);
	*len = m->rows[h].len;
	return 1;
}

static int big_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                    const uint8_t *bytes, size_t len)
{
	struct big *m = (struct big *)ctx;
	uint8_t *copy;
	int found;
	size_t h;

	if (!subject || !(copy = malloc(len ? len : 1u)))
		return 0;
	h = big_find(m, slot, subject, &found);
	free(m->rows[h].bytes);
	memcpy(copy, bytes, len);
	m->rows[h].used = 1;
	m->rows[h].slot = slot;
	memcpy(m->rows[h].subject, subject, FZN_PUBKEY_LEN);
	m->rows[h].bytes = copy;
	m->rows[h].len = len;
	return 1;
}

/* Removal keeps the row's place, so a search past it goes on. */
static int big_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	struct big *m = (struct big *)ctx;
	int found;
	size_t h;

	if (!subject)
		return 1;
	h = big_find(m, slot, subject, &found);
	if (found) {
		m->rows[h].slot = (fzn_persist_slot_t)-1;
		memset(m->rows[h].subject, 0, FZN_PUBKEY_LEN);
	}
	return 1;
}

static int big_each(void *ctx, fzn_persist_slot_t slot,
                    int (*fn)(void *arg, const uint8_t subject[FZN_PUBKEY_LEN]), void *arg)
{
	struct big *m = (struct big *)ctx;
	size_t i;

	for (i = 0; i < BIG_SLOTS; i++)
		if (m->rows[i].used && m->rows[i].slot == slot && !fn(arg, m->rows[i].subject))
			break;
	return 1;
}

static void big_clear(struct big *m)
{
	size_t i;

	if (!m->rows)
		return;
	for (i = 0; i < BIG_SLOTS; i++)
		free(m->rows[i].bytes);
	free(m->rows);
	m->rows = NULL;
}

/* MORE BUCKETS THAN THE OLD ROOM OF 4096: 41 subjects of a hundred months,
 * an item each, listed whole in order, and taken whole by a peer. A user
 * with a hundred contacts reaches that in three and a half years. */
static void test_past_any_fixed_room(void)
{
	const fzn_persist_ops_t kept_a = store_a, kept_b = store_b;
	static fzn_bucket_t room[FZN_BUCKETS_MAX];
	fzn_bucket_t *all = NULL;
	size_t cap = 0, n = 0, i;
	fzn_reconcile_bucket_tally_t t;
	uint8_t s[FZN_PUBKEY_LEN];
	unsigned k, month;
	int ok = 1, sorted = 1;

	big_a.rows = calloc(BIG_SLOTS, sizeof(struct big_row));
	big_b.rows = calloc(BIG_SLOTS, sizeof(struct big_row));
	if (!big_a.rows || !big_b.rows) {
		CHECK(0, "fixture: the big stores");
		big_clear(&big_a);
		big_clear(&big_b);
		return;
	}
	store_a.load = big_load;
	store_a.save = big_save;
	store_a.list = NULL;
	store_a.remove = big_remove;
	store_a.ctx = &big_a;
	store_a.each = big_each;
	store_b = store_a;
	store_b.ctx = &big_b;
	memset(refused_subject, 0xff, sizeof(refused_subject));
	wanted_months_below = 0;
	asked.lie = 0;
	for (k = 0; k < 41u && ok; k++) {
		subject_of(s, (uint8_t)(100u + k));
		for (month = 0; month < 100u && ok; month++)
			ok = add_n(&A, s, 600u + month, k * 100u + month, 25u);
	}
	CHECK(ok, "fixture: 4100 buckets at A");
	CHECK(fzn_buckets_list_all(&A, FZN_BUCKETS_MESSAGES, &all, &cap, &n) == FZN_BUCKETS_OK
	              && n == 4100u && cap >= n,
	      "every one of 4100 buckets listed, into a list grown to fit");
	for (i = 1; i < n; i++) {
		int d = memcmp(all[i - 1u].subject, all[i].subject, FZN_PUBKEY_LEN);

		sorted &= d < 0 || (d == 0 && all[i - 1u].month < all[i].month);
	}
	CHECK(sorted, "in order, by subject and then month");
	CHECK(fzn_buckets_list(&A, FZN_BUCKETS_MESSAGES, room, FZN_BUCKETS_MAX, &n)
	              == FZN_BUCKETS_FULL,
	      "into a room of 4096 they are full, as before");
	CHECK(round_b_from_a(&t, 0u) == FZN_RECONCILE_OK && t.full == 0u && t.buckets == 4100u
	              && t.applied == 4100u,
	      "a peer takes every bucket of the 4100, none counted full");
	n = 0;
	CHECK(fzn_buckets_list_all(&B, FZN_BUCKETS_MESSAGES, &all, &cap, &n) == FZN_BUCKETS_OK
	              && n == 4100u,
	      "and holds them all");
	free(all);
	store_a = kept_a;
	store_b = kept_b;
	big_clear(&big_a);
	big_clear(&big_b);
}

/* ONE BUCKET PAST 16384 IDS, the push's old room for the peer's ids of a
 * bucket (sec 791): B holds 16500 of A's 16503, and a push sends the
 * three it lacks -- not the bucket left unsent as one it could not
 * compare. */
#define DEEP_SHARED 16500u

static void test_a_push_past_16384_ids(void)
{
	const fzn_persist_ops_t kept_a = store_a, kept_b = store_b;
	fzn_reconcile_bucket_tally_t t;
	fzn_reconcile_err_t err;
	uint8_t s[FZN_PUBKEY_LEN];
	unsigned n;
	int ok = 1;

	big_a.rows = calloc(BIG_SLOTS, sizeof(struct big_row));
	big_b.rows = calloc(BIG_SLOTS, sizeof(struct big_row));
	if (!big_a.rows || !big_b.rows) {
		CHECK(0, "fixture: the big stores");
		big_clear(&big_a);
		big_clear(&big_b);
		return;
	}
	store_a.load = big_load;
	store_a.save = big_save;
	store_a.list = NULL;
	store_a.remove = big_remove;
	store_a.ctx = &big_a;
	store_a.each = big_each;
	store_b = store_a;
	store_b.ctx = &big_b;
	memset(sender_a, 0xa0, sizeof(sender_a));
	memset(refused_subject, 0xff, sizeof(refused_subject));
	memset(&receiving, 0, sizeof(receiving));
	receiving.taking = 1;
	wanted_months_below = 0;
	subject_of(s, 42);
	for (n = 0; n < DEEP_SHARED && ok; n++)
		ok = add_n(&A, s, 780u, n, 25u) && add_n(&B, s, 780u, n, 25u);
	for (n = DEEP_SHARED; n < DEEP_SHARED + 3u && ok; n++)
		ok = add_n(&A, s, 780u, n, 25u);
	CHECK(ok, "fixture: one bucket of 16503 items at A, 16500 of them at B");
	err = push_a_to_b(&t);
	if (err != FZN_RECONCILE_OK || t.sent != 3u)
		fprintf(stderr, "    %s: %zu buckets, %zu lacked, %zu sent, %zu full\n",
		        fzn_reconcile_err_str(err), t.buckets, t.lacked, t.sent, (size_t)t.full);
	CHECK(err == FZN_RECONCILE_OK && t.full == 0u && t.buckets == 1u && t.lacked == 3u
	              && t.sent == 3u,
	      "a push past 16384 ids did not send just the three B lacks");
	receiving.puts = 0;
	CHECK(push_a_to_b(&t) == FZN_RECONCILE_OK && t.buckets == 0u && receiving.puts == 0u,
	      "after it, the bucket's digests still differ");
	store_a = kept_a;
	store_b = kept_b;
	big_clear(&big_a);
	big_clear(&big_b);
}

/* A answering in room as large as a node's, its ids' and buckets' bytes counted. */
static size_t wide_bytes;

static int ask_wide(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply, size_t reply_cap,
                    size_t *reply_len)
{
	fzn_reconcile_server_t srv;

	(void)ctx;
	memset(&srv, 0, sizeof(srv));
	srv.store = &store_a;
	srv.hash = &HASH;
	*reply_len = fzn_reconcile_serve(&srv, request, request_len, reply, reply_cap);
	if (*reply_len && (reply[1] == FZN_RECONCILE_BUCKET_IDS || reply[1] == FZN_RECONCILE_BUCKETS))
		wide_bytes += *reply_len;
	return *reply_len != 0u;
}

/* WHAT A PAGE BRINGS IS USED, sec 2224: a node answers in 67 KiB, and what was not
 * taken of a page was asked for again. A list is sent about once, not thirty
 * times, for a month of many items and for many months of one. */
#define WIDE_ITEMS 3000u
#define WIDE_MONTHS 300u
static void test_a_page_is_used_whole(void)
{
	static uint8_t reply[67u * 1024u];
	const fzn_persist_ops_t kept_a = store_a, kept_b = store_b;
	fzn_reconcile_filer_t filer = { keep_it, NULL, (void *)&B, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
	fzn_reconcile_bucket_tally_t t;
	uint8_t s1[FZN_PUBKEY_LEN], s2[FZN_PUBKEY_LEN];
	fzn_reconcile_err_t err;
	unsigned i;
	int all = 1;

	big_a.rows = calloc(BIG_SLOTS, sizeof(struct big_row));
	big_b.rows = calloc(BIG_SLOTS, sizeof(struct big_row));
	if (!big_a.rows || !big_b.rows) {
		CHECK(0, "fixture: the big stores");
		big_clear(&big_a);
		big_clear(&big_b);
		return;
	}
	store_a.load = big_load;
	store_a.save = big_save;
	store_a.list = NULL;
	store_a.remove = big_remove;
	store_a.ctx = &big_a;
	store_a.each = big_each;
	store_b = store_a;
	store_b.ctx = &big_b;
	memset(refused_subject, 0xff, sizeof(refused_subject));
	subject_of(s1, 60);
	subject_of(s2, 61);
	for (i = 0; i < WIDE_ITEMS; i++)
		all &= add_n(&A, s1, 780u, i, 25u) && (i % 50u == 0u || add_n(&B, s1, 780u, i, 25u));
	CHECK(all, "fixture: a month of three thousand, sixty of them lacking");
	wide_bytes = 0;
	err = fzn_reconcile_buckets(&B, FZN_BUCKETS_MESSAGES, &filer, ask_wide, NULL, reply, sizeof(reply), &t);
	CHECK(err == FZN_RECONCILE_OK && t.applied == WIDE_ITEMS / 50u && same_buckets(),
	      "a month of many was not brought up");
	CHECK(wide_bytes < 2u * WIDE_ITEMS * FZN_BUCKETS_ID_LEN, "a month's ids were sent over and over");
	for (i = 0; i < WIDE_MONTHS; i++)
		all &= add_n(&A, s2, 1u + i, WIDE_ITEMS + i, 25u);
	wide_bytes = 0;
	err = fzn_reconcile_buckets(&B, FZN_BUCKETS_MESSAGES, &filer, ask_wide, NULL, reply, sizeof(reply), &t);
	CHECK(all && err == FZN_RECONCILE_OK && t.applied == WIDE_MONTHS, "many months were not brought up");
	CHECK(wide_bytes < 2u * WIDE_MONTHS * 150u, "the list of months was sent over and over");
	store_a = kept_a;
	store_b = kept_b;
	big_clear(&big_a);
	big_clear(&big_b);
}

/* ---- two talks at once, sec 2116 ------------------------------------------ */

/* WHAT TWO TALKS ASKED, by type, and the turns in which both had a request
 * out. */
static size_t asked_of_type[32];
static size_t both_out;

/* TWO TALKS SIDE BY SIDE, as the daemon runs a round's: each in turn given the
 * answer to its last request and asked its next, until both are over. */
static void side_by_side(fzn_reconcile_talk_t *t1, fzn_reconcile_talk_t *t2, fzn_reconcile_ask_t asker,
                         fzn_reconcile_err_t *e1, fzn_reconcile_err_t *e2)
{
	static uint8_t request[FZN_RECONCILE_REQUEST_MAX], replies[2][8192];
	fzn_reconcile_talk_t *talks[2] = { t1, t2 };
	fzn_reconcile_err_t *errs[2] = { e1, e2 };
	const uint8_t *reply[2] = { NULL, NULL };
	size_t reply_len[2] = { 0, 0 }, len = 0, i;
	int live[2] = { 1, 1 };

	memset(asked_of_type, 0, sizeof(asked_of_type));
	both_out = 0;
	while (live[0] || live[1]) {
		for (i = 0; i < 2u; i++) {
			if (!live[i])
				continue;
			live[i] = fzn_reconcile_talk_step(talks[i], reply[i], reply_len[i], request, sizeof(request), &len,
			                                  errs[i]);
			if (!live[i])
				continue;
			if (len > 1u && request[1] < 32u)
				asked_of_type[request[1]]++;
			reply_len[i] = 0;
			reply[i] = asker(&asked, request, len, replies[i], sizeof(replies[i]), &reply_len[i]) ? replies[i]
			                                                                                      : NULL;
		}
		both_out += live[0] && live[1];
	}
}

/* TWO PEERS' TALKS AT ONCE, both lacking the same: each item fetched once,
 * from whichever listed it first, and B brought up to A all the same. Asked
 * in turn, the second found the first's items held; at once, without the
 * claims, each was fetched from both. */
static void test_two_talks_at_once(void)
{
	fzn_reconcile_claims_t *claims = fzn_reconcile_claims_new();
	fzn_reconcile_talk_t *t1 = fzn_reconcile_talk_new(claims), *t2 = fzn_reconcile_talk_new(claims);
	fzn_reconcile_filer_t filer = { keep_it, NULL, (void *)&B, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
	fzn_reconcile_bucket_tally_t b1, b2;
	fzn_reconcile_err_t e1 = FZN_RECONCILE_ERR_MALFORMED, e2 = FZN_RECONCILE_ERR_MALFORMED;
	uint8_t s1[FZN_PUBKEY_LEN], s2[FZN_PUBKEY_LEN];
	unsigned i;
	int all = 1;

	fresh();
	memset(refused_subject, 0xff, sizeof(refused_subject));
	wanted_months_below = 0;
	asked.lie = 0;
	asked.store = &store_a;
	asked.cap = 0;
	asked.gate = NULL;
	subject_of(s1, 12);
	subject_of(s2, 13);
	for (i = 0; i < 40u; i++)
		all &= add_n(&A, s1, 740u, i, 25u);
	for (i = 0; i < 10u; i++)
		all &= add_n(&A, s2, 741u, 100u + i, 25u);
	CHECK(all && claims && t1 && t2, "fixture: fifty items at A in two buckets, and two talks");
	if (!claims || !t1 || !t2)
		goto out;
	CHECK(fzn_reconcile_buckets_begin(t1, &B, FZN_BUCKETS_MESSAGES, &filer, &b1) == FZN_RECONCILE_OK
	              && fzn_reconcile_buckets_begin(t2, &B, FZN_BUCKETS_MESSAGES, &filer, &b2) == FZN_RECONCILE_OK,
	      "two talks would not begin");
	side_by_side(t1, t2, ask, &e1, &e2);
	CHECK(e1 == FZN_RECONCILE_OK && e2 == FZN_RECONCILE_OK && same_buckets(),
	      "two talks at once did not bring B up to A");
	CHECK(both_out > 10u, "the two talks did not ask side by side");
	CHECK(asked_of_type[FZN_RECONCILE_ITEM_QUERY] == 50u && b1.applied + b2.applied == 50u && b1.refused + b2.refused == 0u
	              && b1.applied && b2.applied,
	      "items lacked from both talks were not each fetched once, by one or the other (sec 2116)");
	/* THE FORTY OF THE FIRST BUCKET, claimed by one talk at its first ask (sec 2253). */
	CHECK(fzn_reconcile_claims_passed(claims) >= 40u, "a talk did not pass over what the other was fetching");
	/* THE NEXT PASS, the claims cleared: nothing left to take. */
	fzn_reconcile_claims_clear(claims);
	CHECK(fzn_reconcile_buckets_begin(t1, &B, FZN_BUCKETS_MESSAGES, &filer, &b1) == FZN_RECONCILE_OK
	              && fzn_reconcile_buckets_begin(t2, &B, FZN_BUCKETS_MESSAGES, &filer, &b2) == FZN_RECONCILE_OK,
	      "two talks would not begin again");
	side_by_side(t1, t2, ask, &e1, &e2);
	CHECK(e1 == FZN_RECONCILE_OK && e2 == FZN_RECONCILE_OK && b1.lacked + b2.lacked == 0u
	              && asked_of_type[FZN_RECONCILE_ITEM_QUERY] == 0u,
	      "a second pass at once found something to take");
out:
	fzn_reconcile_talk_free(t1);
	fzn_reconcile_talk_free(t2);
	fzn_reconcile_claims_free(claims);
}

/* `t` RUN TO ITS END against A. */
static void alone(fzn_reconcile_talk_t *t, fzn_reconcile_err_t *err)
{
	static uint8_t request[FZN_RECONCILE_REQUEST_MAX], reply[8192];
	size_t len = 0, reply_len = 0;

	while (fzn_reconcile_talk_step(t, reply_len ? reply : NULL, reply_len, request, sizeof(request), &len, err)) {
		reply_len = 0;
		if (!ask(&asked, request, len, reply, sizeof(reply), &reply_len))
			reply_len = 0;
	}
}

/* A TALK WHOSE PEER STOPPED ANSWERING lets its claims go, sec 2139: what the
 * other passed over for it is counted as left, and the next talk to list it --
 * in the same pass -- fetches it. Kept until the pass ended, they waited a
 * round for one silent peer. */
static void test_a_failed_talk_s_claims(void)
{
	static uint8_t request[FZN_RECONCILE_REQUEST_MAX], reply[8192];
	fzn_reconcile_claims_t *claims = fzn_reconcile_claims_new();
	fzn_reconcile_talk_t *t1 = fzn_reconcile_talk_new(claims), *t2 = fzn_reconcile_talk_new(claims);
	fzn_reconcile_filer_t filer = { keep_it, NULL, (void *)&B, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
	fzn_reconcile_bucket_tally_t b1, b2;
	fzn_reconcile_err_t e1 = FZN_RECONCILE_ERR_MALFORMED, e2 = FZN_RECONCILE_ERR_MALFORMED;
	uint8_t s[FZN_PUBKEY_LEN];
	size_t len = 0, reply_len = 0;
	int all, asked_item = 0;

	fresh();
	memset(refused_subject, 0xff, sizeof(refused_subject));
	wanted_months_below = 0;
	asked.lie = 0;
	asked.store = &store_a;
	asked.cap = 0;
	asked.gate = NULL;
	subject_of(s, 14);
	all = add_n(&A, s, 742u, 1u, 25u);
	CHECK(all && claims && t1 && t2, "fixture: an item at A, and two talks");
	if (!claims || !t1 || !t2)
		goto out;
	CHECK(fzn_reconcile_buckets_begin(t1, &B, FZN_BUCKETS_MESSAGES, &filer, &b1) == FZN_RECONCILE_OK,
	      "the first talk would not begin");
	/* THE FIRST UP TO ITS REQUEST FOR THE ITEM, left without an answer. */
	while (fzn_reconcile_talk_step(t1, reply_len ? reply : NULL, reply_len, request, sizeof(request), &len, &e1)) {
		if ((asked_item = request[1] == FZN_RECONCILE_ITEM_QUERY))
			break;
		reply_len = 0;
		if (!ask(&asked, request, len, reply, sizeof(reply), &reply_len))
			break;
	}
	CHECK(asked_item, "the first talk never asked for the item");
	CHECK(fzn_reconcile_buckets_begin(t2, &B, FZN_BUCKETS_MESSAGES, &filer, &b2) == FZN_RECONCILE_OK,
	      "the second talk would not begin");
	alone(t2, &e2);
	CHECK(fzn_reconcile_claims_left(claims) == 0u && fzn_reconcile_claims_passed(claims) != 0u && !b2.applied,
	      "fixture: the second talk did not pass over what the first was fetching");
	(void)fzn_reconcile_talk_step(t1, NULL, 0u, request, sizeof(request), &len, &e1);
	fzn_reconcile_claims_let_go(claims, t1);
	CHECK(fzn_reconcile_claims_left(claims) == 1u,
	      "an item passed over for a talk that failed was not counted as left (sec 2139)");
	CHECK(fzn_reconcile_buckets_begin(t2, &B, FZN_BUCKETS_MESSAGES, &filer, &b2) == FZN_RECONCILE_OK,
	      "the second talk would not begin again");
	alone(t2, &e2);
	CHECK(e2 == FZN_RECONCILE_OK && b2.applied == 1u && same_buckets(),
	      "what a failed talk had claimed was not fetched by the next to list it (sec 2139)");
	CHECK(fzn_reconcile_claims_left(claims) == 0u, "what another talk then took is still counted as left");
out:
	fzn_reconcile_talk_free(t1);
	fzn_reconcile_talk_free(t2);
	fzn_reconcile_claims_free(claims);
}

/* MANY ITEMS IN ONE ASK, sec 2253. A host back after days is listed every item its peers' rules
 * have let go since, and asked for each to be told that nothing is behind it: thousands of asks,
 * which its two minutes a peer did not suffice for, begun anew at its next start. And each item
 * it did lack was an ask of its own. */
#define MANY_ITEMS 700u
#define MANY_HELD 100u
static void test_many_items_at_once(void)
{
	static uint8_t reply[8192];
	fzn_reconcile_filer_t filer = { keep_it, NULL, (void *)&B, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
	fzn_reconcile_settled_t settled;
	fzn_reconcile_bucket_tally_t t;
	uint8_t s[FZN_PUBKEY_LEN], id[FZN_BUCKETS_ID_LEN], item[FZN_BUCKETS_ITEM_MAX];
	unsigned i, round;
	size_t held;
	int all = 1;

	memset(refused_subject, 0xff, sizeof(refused_subject));
	wanted_months_below = 0;
	subject_of(s, 15);
	/* AN OLDER HOST FIRST, then one that answers it, then one whose answer holds few. */
	for (round = 0; round < 3u; round++) {
		fresh();
		memset(&settled, 0, sizeof(settled));
		settled.hash = &HASH;
		settled.now = 1000u;
		memset(settled.peer, 7, sizeof(settled.peer));
		filer.settled = &settled;
		memset(&asked, 0, sizeof(asked));
		asked.store = &store_a;
		asked.many = round > 0;
		asked.cap = round == 2u ? 2400u : 0;
		for (i = 0; i < MANY_ITEMS; i++) {
			const size_t len = item_of(item, i, 25u);

			all &= fzn_buckets_add(&A, FZN_BUCKETS_MESSAGES, s, 750u, item, len, NULL) == FZN_BUCKETS_OK;
			/* ITS RULES KEPT ONE IN SEVEN. */
			if (i % 7u)
				all &= fzn_buckets_id(&HASH, item, len, id)
				       && fzn_buckets_let_go(&A, FZN_BUCKETS_MESSAGES, id) == FZN_BUCKETS_OK;
		}
		CHECK(all, "fixture: seven hundred items at A, six in seven let go");
		CHECK(fzn_reconcile_buckets(&B, FZN_BUCKETS_MESSAGES, &filer, ask, &asked, reply, sizeof(reply), &t)
		              == FZN_RECONCILE_OK
		              && t.applied == MANY_HELD && t.nothing == MANY_ITEMS - MANY_HELD && t.refused == 0u,
		      "what A holds did not come, and what it let go was not found so");
		for (i = 0, held = 0; i < MANY_ITEMS; i++)
			held += fzn_buckets_id(&HASH, item, item_of(item, i, 25u), id)
			        && fzn_buckets_has(&B, FZN_BUCKETS_MESSAGES, id);
		CHECK(held == MANY_HELD, "B does not hold what A does");
		if (!round)
			CHECK(asked.many_asks == 1u && asked.asks > MANY_ITEMS,
			      "an older host was asked for many more than once, or not one by one after");
		else
			CHECK(asked.asks < (round == 1u ? 20u : 60u),
			      "seven hundred items of a bucket took an ask each (sec 2253)");
		/* AND THE NEXT ROUND ASKS FOR NONE of them. */
		asked.asks = asked.many_asks = 0;
		CHECK(fzn_reconcile_buckets(&B, FZN_BUCKETS_MESSAGES, &filer, ask, &asked, reply, sizeof(reply), &t)
		              == FZN_RECONCILE_OK
		              && t.lacked == 0u && asked.many_asks == 0u,
		      "what was found let go was asked for again the next round");
		fzn_reconcile_settled_free(&settled);
	}
	memset(&asked, 0, sizeof(asked));
	asked.store = &store_a;
}

/* THE LISTS OF MANY BUCKETS IN ONE ASK, sec 2278: an estate of hundreds has a bucket of records
 * a host, and nearly every one differs between any two of them at any moment; each was an ask of
 * its own, one after another, so a round with eight peers took longer than the next waited. */
#define LISTED 120u
static void test_many_lists_at_once(void)
{
	static uint8_t reply[8192];
	fzn_reconcile_filer_t filer = { keep_it, NULL, (void *)&B, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
	fzn_reconcile_settled_t settled;
	fzn_reconcile_bucket_tally_t t;
	uint8_t s[FZN_PUBKEY_LEN], id[FZN_BUCKETS_ID_LEN], item[FZN_BUCKETS_ITEM_MAX];
	unsigned i, round;
	size_t held;
	int all = 1;

	memset(refused_subject, 0xff, sizeof(refused_subject));
	wanted_months_below = 0;
	/* AN OLDER HOST FIRST, then one that answers it, then one whose answer holds few. */
	for (round = 0; round < 3u; round++) {
		fresh();
		memset(&settled, 0, sizeof(settled));
		settled.hash = &HASH;
		settled.now = 1000u;
		memset(settled.peer, 7, sizeof(settled.peer));
		filer.settled = &settled;
		memset(&asked, 0, sizeof(asked));
		asked.store = &store_a;
		asked.many = 1;
		asked.lists = round > 0;
		asked.cap = round == 2u ? 2400u : 0;
		for (i = 0; i < LISTED; i++) {
			subject_of(s, (uint8_t)i);
			s[1] = 0x77;
			all &= add_n(&A, s, 750u, 3u * i, 25u) && add_n(&A, s, 750u, 3u * i + 1u, 25u)
			       && add_n(&B, s, 750u, 3u * i, 25u) && add_n(&B, s, 750u, 3u * i + 2u, 25u);
		}
		/* ONE LIST TOO LONG for company, which is asked for alone. */
		subject_of(s, 200);
		for (i = 0; i < 2u * FZN_RECONCILE_LIST_SHORT; i++)
			all &= add_n(&A, s, 750u, 5000u + i, 25u);
		CHECK(all, "fixture: a hundred and twenty buckets that differ by one each way, and a long one");
		CHECK(fzn_reconcile_buckets(&B, FZN_BUCKETS_MESSAGES, &filer, ask, &asked, reply, sizeof(reply), &t)
		              == FZN_RECONCILE_OK
		              && t.applied == LISTED + 2u * FZN_RECONCILE_LIST_SHORT && t.refused == 0u,
		      "what A holds did not come");
		for (i = 0, held = 0; i < LISTED; i++)
			held += fzn_buckets_id(&HASH, item, item_of(item, 3u * i + 1u, 25u), id)
			        && fzn_buckets_has(&B, FZN_BUCKETS_MESSAGES, id);
		CHECK(held == LISTED, "B does not hold what A does");
		/* B HAS ONE MORE OF EACH NOW, and A nothing for it: the lists alone are asked for. */
		asked.asks = asked.lists_asks = 0;
		for (i = 0; i < LISTED; i++) {
			subject_of(s, (uint8_t)i);
			s[1] = 0x77;
			all &= add_n(&A, s, 750u, 9000u + i, 25u) && add_n(&B, s, 750u, 9000u + i, 25u);
		}
		CHECK(all && fzn_reconcile_buckets(&B, FZN_BUCKETS_MESSAGES, &filer, ask, &asked, reply, sizeof(reply), &t)
		                     == FZN_RECONCILE_OK
		              && t.lacked == 0u && t.buckets == LISTED,
		      "a second round lacked something, or did not go through every bucket");
		if (!round)
			CHECK(asked.lists_asks == 0u && asked.asks > LISTED, "an older host was asked for lists together again");
		else
			CHECK(asked.asks < (round == 1u ? 8u : 40u), "a hundred and twenty lists took an ask each (sec 2278)");
		/* AND A PUSH, which looks for what it sends in the same lists. */
		asked.asks = asked.lists_asks = 0;
		CHECK(fzn_reconcile_push(&B, FZN_BUCKETS_MESSAGES, NULL, &filer, NULL, ask, &asked, reply, sizeof(reply), &t)
		              == FZN_RECONCILE_OK
		              && t.buckets == LISTED && t.lacked == LISTED,
		      "a push did not find the one of each bucket that A lacks");
		CHECK(round ? asked.lists_asks > 0u : asked.lists_asks == 0u, "a push did not ask for the lists together");
		fzn_reconcile_settled_free(&settled);
	}
	memset(&asked, 0, sizeof(asked));
	asked.store = &store_a;
}

/* A ROUND OPENED IN ONE MESSAGE, sec 2141: what the opening answered is not
 * asked again -- by the kind's fetch, nor by its push -- and what comes of each
 * is what comes of asking alone. An answer that is none, a host's from before
 * it, leaves each asked as ever. */
static size_t opening_asks(fzn_reconcile_talk_t *t, int push, int open_first, fzn_reconcile_bucket_tally_t *tally,
                           fzn_reconcile_err_t *err)
{
	static uint8_t request[FZN_RECONCILE_REQUEST_MAX], reply[65536];
	static const uint8_t kinds[2] = { FZN_BUCKETS_MESSAGES, FZN_BUCKETS_RECORDS };
	fzn_reconcile_filer_t filer = { keep_it, NULL, (void *)&B, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
	size_t len, reply_len = 0, lists = 0;

	if (open_first) {
		len = fzn_reconcile_opening(kinds, 2u, request, sizeof(request));
		CHECK(len == 5u && ask(&asked, request, len, reply, sizeof(reply), &reply_len) && reply[1] == FZN_RECONCILE_OPENING,
		      "a round's opening was not answered (sec 2141)");
		CHECK(fzn_reconcile_talk_opened(t, kinds, 1u, reply, reply_len) == 0,
		      "an opening of another count of kinds than was asked was kept");
		CHECK(fzn_reconcile_talk_opened(t, kinds, 2u, reply, reply_len) == 1, "a round's opening was not kept");
	} else {
		CHECK(fzn_reconcile_talk_opened(t, kinds, 2u, (const uint8_t *)"\x11unsupported", 12u) == 0,
		      "words were kept as a round's opening");
	}
	*err = push ? fzn_reconcile_push_begin(t, &B, FZN_BUCKETS_MESSAGES, NULL, &filer, NULL, tally)
	            : fzn_reconcile_buckets_begin(t, &B, FZN_BUCKETS_MESSAGES, &filer, tally);
	CHECK(*err == FZN_RECONCILE_OK, "an exchange after the opening would not begin");
	reply_len = 0;
	while (fzn_reconcile_talk_step(t, reply_len ? reply : NULL, reply_len, request, sizeof(request), &len, err)) {
		lists += request[1] == FZN_RECONCILE_BUCKETS_QUERY;
		reply_len = 0;
		if (!ask(&asked, request, len, reply, sizeof(reply), &reply_len))
			reply_len = 0;
	}
	return lists;
}

static void test_a_round_opened_in_one_message(void)
{
	fzn_reconcile_talk_t *t = fzn_reconcile_talk_new(NULL);
	fzn_reconcile_err_t err = FZN_RECONCILE_ERR_MALFORMED;
	fzn_reconcile_bucket_tally_t got;
	uint8_t s[FZN_PUBKEY_LEN];
	unsigned i;
	int all = 1;

	fresh();
	memset(refused_subject, 0xff, sizeof(refused_subject));
	wanted_months_below = 0;
	asked.lie = 0;
	asked.store = &store_a;
	asked.cap = 0;
	asked.gate = NULL;
	subject_of(s, 15);
	for (i = 0; i < 12u; i++)
		all &= add_n(&A, s, 743u, i, 25u);
	CHECK(all && t, "fixture: twelve items at A, and a talk");
	if (!t)
		return;
	CHECK(opening_asks(t, 0, 1, &got, &err) == 0u && err == FZN_RECONCILE_OK && got.applied == 12u && same_buckets(),
	      "a kind answered in the opening was asked again, or did not come as asked alone (sec 2141)");
	CHECK(opening_asks(t, 1, 1, &got, &err) == 0u && err == FZN_RECONCILE_OK && got.sent == 0u,
	      "a kind's push asked again what the opening answered (sec 2141)");
	CHECK(opening_asks(t, 0, 0, &got, &err) == 1u && err == FZN_RECONCILE_OK && got.lacked == 0u,
	      "a host that answers no opening was not asked alone, once a kind (sec 2141)");
	fzn_reconcile_talk_free(t);
}

/* TWO LARGE ITEMS AT ONCE, from two talks: the kind has one place to put an
 * item together, so the second leaves its item rather than taking that place
 * from the first -- which refused the first's next piece -- and leaves it to
 * the first, which lists it too (sec 2130). Both are held after the one pass,
 * none refused. */
static void test_one_large_item_staged_at_once(void)
{
	static uint8_t big[LARGE_LEN];
	fzn_reconcile_claims_t *claims = fzn_reconcile_claims_new();
	fzn_reconcile_talk_t *t1 = fzn_reconcile_talk_new(claims), *t2 = fzn_reconcile_talk_new(claims);
	fzn_reconcile_bucket_tally_t b1, b2;
	fzn_reconcile_err_t e1 = FZN_RECONCILE_ERR_MALFORMED, e2 = FZN_RECONCILE_ERR_MALFORMED;
	uint8_t s1[FZN_PUBKEY_LEN], s2[FZN_PUBKEY_LEN], id1[FZN_BUCKETS_ID_LEN], id2[FZN_BUCKETS_ID_LEN];
	size_t i;
	int pass;

	large_fresh();
	subject_of(s2, 31);
	for (i = 0; i < sizeof(big); i++)
		big[i] = (uint8_t)(i * 7u + (i >> 8) + 3u);
	CHECK(claims && t1 && t2 && large_fixture(s1, id1) && fzn_buckets_id(&HASH, big, sizeof(big), id2)
	              && large_keep(&large_a, s2, 791u, big, sizeof(big), id2),
	      "fixture: two large items at A in two buckets, and two talks");
	if (!claims || !t1 || !t2)
		goto out;
	for (pass = 0; pass < 2; pass++) {
		fzn_reconcile_claims_clear(claims);
		CHECK(fzn_reconcile_buckets_begin(t1, &B, FZN_BUCKETS_LOGS, &LARGE_B, &b1) == FZN_RECONCILE_OK
		              && fzn_reconcile_buckets_begin(t2, &B, FZN_BUCKETS_LOGS, &LARGE_B, &b2) == FZN_RECONCILE_OK,
		      "two talks would not begin");
		side_by_side(t1, t2, large_ask, &e1, &e2);
		CHECK(e1 == FZN_RECONCILE_OK && e2 == FZN_RECONCILE_OK && b1.refused + b2.refused == 0u,
		      "a large item was refused: two talks staged at once (sec 2116)");
		if (pass == 0)
			CHECK(both_out > 0u && b1.applied + b2.applied == 3u && fzn_buckets_has(&B, FZN_BUCKETS_LOGS, id1)
			              && fzn_buckets_has(&B, FZN_BUCKETS_LOGS, id2),
			      "a large item left for the other talk's staging was not taken by that talk after it");
	}
	CHECK(fzn_buckets_has(&B, FZN_BUCKETS_LOGS, id1) && fzn_buckets_has(&B, FZN_BUCKETS_LOGS, id2),
	      "after two passes B does not hold both large items");
out:
	fzn_reconcile_talk_free(t1);
	fzn_reconcile_talk_free(t2);
	fzn_reconcile_claims_free(claims);
}

/* ---- a peer that lists and does not give, sec 2130 ------------------------- */

/* TWO TALKS SIDE BY SIDE, the first with a peer that lies, each asked through
 * its own. */
static void beside_a_liar(fzn_reconcile_talk_t *t1, fzn_reconcile_talk_t *t2, fzn_reconcile_ask_t liar,
                          fzn_reconcile_ask_t honest)
{
	static uint8_t request[FZN_RECONCILE_REQUEST_MAX], replies[2][8192];
	fzn_reconcile_talk_t *talks[2] = { t1, t2 };
	fzn_reconcile_ask_t asks[2] = { liar, honest };
	const uint8_t *answer[2] = { NULL, NULL };
	size_t answer_len[2] = { 0, 0 }, len = 0, i;
	int live[2] = { t1 != NULL, t2 != NULL };
	fzn_reconcile_err_t err;

	while (live[0] || live[1]) {
		for (i = 0; i < 2u; i++) {
			if (!live[i])
				continue;
			live[i] = fzn_reconcile_talk_step(talks[i], answer[i], answer_len[i], request, sizeof(request), &len, &err);
			if (!live[i])
				continue;
			answer_len[i] = 0;
			answer[i] = asks[i](&asked, request, len, replies[i], sizeof(replies[i]), &answer_len[i]) ? replies[i]
			                                                                                           : NULL;
		}
	}
}

/* HOW THE LIAR ANSWERS an item's query: 0 not at all, 1 that it has none; 2, an ask for many
 * (sec 2253) not at all. */
static int liar_says_none;

static int withholding_ask(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply, size_t reply_cap,
                           size_t *reply_len)
{
	if ((request[1] == FZN_RECONCILE_ITEM_QUERY && !liar_says_none)
	    || (request[1] == FZN_RECONCILE_ITEMS_QUERY && asked.many))
		return 0;
	if (!ask(ctx, request, request_len, reply, reply_cap, reply_len))
		return 0;
	if (request[1] == FZN_RECONCILE_ITEM_QUERY) {
		fzn_put_be32(reply + 35u, 0u);
		fzn_put_be16(reply + 43u, 0u);
		*reply_len = FZN_RECONCILE_ITEM_HEAD_LEN;
	}
	return 1;
}

/* A PEER THAT LISTS WHAT THIS NODE LACKS AND GIVES NONE OF IT, its talk the
 * first of each pass: the claims (sec 2116) gave it what it listed first, every
 * pass, so the honest peer beside it was never asked. Two passes, and all is
 * here. */
static void test_a_peer_that_withholds(void)
{
	fzn_reconcile_filer_t filer = { keep_it, NULL, (void *)&B, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
	uint8_t s1[FZN_PUBKEY_LEN], liar[FZN_PUBKEY_LEN], honest[FZN_PUBKEY_LEN];
	fzn_reconcile_bucket_tally_t b1, b2;
	unsigned i;
	int pass;

	subject_of(s1, 12);
	subject_of(liar, 200);
	subject_of(honest, 201);
	for (liar_says_none = 0; liar_says_none < 3; liar_says_none++) {
		fzn_reconcile_claims_t *claims = fzn_reconcile_claims_new();
		fzn_reconcile_talk_t *t1 = fzn_reconcile_talk_new(claims), *t2 = fzn_reconcile_talk_new(claims);
		int all = 1;

		fresh();
		memset(refused_subject, 0xff, sizeof(refused_subject));
		wanted_months_below = 0;
		asked.lie = 0;
		asked.store = &store_a;
		asked.cap = 0;
		asked.gate = NULL;
		asked.many = liar_says_none == 2;
		for (i = 0; i < 40u; i++)
			all &= add_n(&A, s1, 740u, i, 25u);
		CHECK(all && claims && t1 && t2, "fixture: forty items at A, and two talks");
		for (pass = 0; pass < 2; pass++) {
			fzn_reconcile_claims_clear(claims);
			fzn_reconcile_talk_with(t1, liar, &HASH, 1000u + (uint64_t)pass);
			fzn_reconcile_talk_with(t2, honest, &HASH, 1000u + (uint64_t)pass);
			CHECK(fzn_reconcile_buckets_begin(t1, &B, FZN_BUCKETS_MESSAGES, &filer, &b1) == FZN_RECONCILE_OK
			              && fzn_reconcile_buckets_begin(t2, &B, FZN_BUCKETS_MESSAGES, &filer, &b2) == FZN_RECONCILE_OK,
			      "two talks would not begin");
			beside_a_liar(t1, t2, withholding_ask, ask);
		}
		CHECK(same_buckets(), liar_says_none
		                              ? "a peer listing what it then says it has not kept it from being fetched from another"
		                              : "a peer listing what it then does not answer for kept it from being fetched from another");
		fzn_reconcile_talk_free(t1);
		fzn_reconcile_talk_free(t2);
		fzn_reconcile_claims_free(claims);
	}
	asked.many = 0;
}

/* A PEER LISTING ANOTHER BUCKET'S ITEMS as its own: month 740's as 741's. */
static int misplacing_ask(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply, size_t reply_cap,
                          size_t *reply_len)
{
	uint8_t asked_as[64];
	size_t i;

	if (request[1] == FZN_RECONCILE_BUCKET_IDS_QUERY && request_len <= sizeof(asked_as)) {
		memcpy(asked_as, request, request_len);
		fzn_put_be32(asked_as + 35u, 740u);
		request = asked_as;
	}
	if (!ask(ctx, request, request_len, reply, reply_cap, reply_len))
		return 0;
	if (request[1] == FZN_RECONCILE_BUCKET_IDS_QUERY)
		fzn_put_be32(reply + 35u, 741u);
	if (request[1] == FZN_RECONCILE_BUCKETS_QUERY)
		for (i = 0; i < fzn_get_be16(reply + 11u); i++)
			fzn_put_be32(reply + FZN_RECONCILE_BUCKETS_HEAD_LEN + i * FZN_RECONCILE_BUCKET_LEN + 32u, 741u);
	return 1;
}

static fzn_node_apply_outcome_t keep_740(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
                                         const uint8_t *item, size_t len)
{
	return month == 740u ? keep_it(ctx, subject, month, item, len) : FZN_NODE_APPLY_REFUSED;
}

/* THE SAME FROM A PEER THAT GIVES EACH ITEM, listed under a bucket that is not
 * its own, so that it is refused here: refused of that peer, and still to be had
 * of the honest one. */
static void test_a_peer_that_misplaces(void)
{
	fzn_reconcile_filer_t filer = { keep_740, NULL, (void *)&B, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
	fzn_reconcile_claims_t *claims = fzn_reconcile_claims_new();
	fzn_reconcile_talk_t *t1 = fzn_reconcile_talk_new(claims), *t2 = fzn_reconcile_talk_new(claims);
	uint8_t s1[FZN_PUBKEY_LEN], liar[FZN_PUBKEY_LEN], honest[FZN_PUBKEY_LEN];
	fzn_reconcile_bucket_tally_t b1, b2;
	size_t refused = 0;
	unsigned i;
	int pass, all = 1;

	subject_of(s1, 12);
	subject_of(liar, 200);
	subject_of(honest, 201);
	fresh();
	memset(refused_subject, 0xff, sizeof(refused_subject));
	wanted_months_below = 0;
	asked.lie = 0;
	asked.store = &store_a;
	asked.cap = 0;
	asked.gate = NULL;
	for (i = 0; i < 40u; i++)
		all &= add_n(&A, s1, 740u, i, 25u);
	CHECK(all && claims && t1 && t2, "fixture: forty items at A, and two talks");
	for (pass = 0; pass < 2; pass++) {
		fzn_reconcile_claims_clear(claims);
		fzn_reconcile_talk_with(t1, liar, &HASH, 1000u + (uint64_t)pass);
		fzn_reconcile_talk_with(t2, honest, &HASH, 1000u + (uint64_t)pass);
		CHECK(fzn_reconcile_buckets_begin(t1, &B, FZN_BUCKETS_MESSAGES, &filer, &b1) == FZN_RECONCILE_OK
		              && fzn_reconcile_buckets_begin(t2, &B, FZN_BUCKETS_MESSAGES, &filer, &b2) == FZN_RECONCILE_OK,
		      "two talks would not begin");
		beside_a_liar(t1, t2, misplacing_ask, ask);
		refused += b1.refused;
	}
	CHECK(refused > 0u, "fixture: the misplaced items were never refused");
	CHECK(same_buckets(), "a peer listing items under a bucket not theirs kept them from being fetched from another");
	fzn_reconcile_talk_free(t1);
	fzn_reconcile_talk_free(t2);
	fzn_reconcile_claims_free(claims);
}

/* A LARGE ITEM'S PIECES, `piece_len` bytes at most each, and no answer after
 * `pieces_left` of them. The offset first asked is kept. */
static size_t piece_len, pieces_left;
static uint32_t first_offset;
static int first_seen;

static int piecemeal_ask(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply, size_t reply_cap,
                         size_t *reply_len)
{
	size_t n;

	if (request[1] == FZN_RECONCILE_ITEM_QUERY && !first_seen) {
		first_offset = fzn_get_be32(request + 35u);
		first_seen = 1;
	}
	if (request[1] == FZN_RECONCILE_ITEM_QUERY && pieces_left == 0u)
		return 0;
	if (!large_ask(ctx, request, request_len, reply, reply_cap, reply_len))
		return 0;
	if (request[1] == FZN_RECONCILE_ITEM_QUERY) {
		pieces_left--;
		n = fzn_get_be16(reply + 43u);
		if (n > piece_len) {
			fzn_put_be16(reply + 43u, (uint16_t)piece_len);
			*reply_len = FZN_RECONCILE_ITEM_HEAD_LEN + piece_len;
		}
	}
	return 1;
}

/* A PEER THAT GIVES A LARGE ITEM A BYTE AT A TIME and never the end, first each
 * pass: it held the one place a large item is put together, and no other's was
 * taken. The second pass takes it over. */
static void test_a_peer_that_holds_the_staging(void)
{
	static uint8_t big[LARGE_LEN];
	fzn_reconcile_claims_t *claims = fzn_reconcile_claims_new();
	fzn_reconcile_talk_t *t1 = fzn_reconcile_talk_new(claims), *t2 = fzn_reconcile_talk_new(claims);
	uint8_t s1[FZN_PUBKEY_LEN], s2[FZN_PUBKEY_LEN], id1[FZN_BUCKETS_ID_LEN], id2[FZN_BUCKETS_ID_LEN];
	uint8_t liar[FZN_PUBKEY_LEN], honest[FZN_PUBKEY_LEN];
	fzn_reconcile_bucket_tally_t b1, b2;
	size_t i;
	int pass;

	subject_of(liar, 200);
	subject_of(honest, 201);
	large_fresh();
	subject_of(s2, 31);
	for (i = 0; i < sizeof(big); i++)
		big[i] = (uint8_t)(i * 7u + (i >> 8) + 3u);
	CHECK(claims && t1 && t2 && large_fixture(s1, id1) && fzn_buckets_id(&HASH, big, sizeof(big), id2)
	              && large_keep(&large_a, s2, 791u, big, sizeof(big), id2),
	      "fixture: two large items at A in two buckets, and two talks");
	for (pass = 0; pass < 2; pass++) {
		piece_len = 1u;
		pieces_left = 2000u;
		fzn_reconcile_claims_clear(claims);
		fzn_reconcile_talk_with(t1, liar, &HASH, 1000u + (uint64_t)pass);
		fzn_reconcile_talk_with(t2, honest, &HASH, 1000u + (uint64_t)pass);
		CHECK(fzn_reconcile_buckets_begin(t1, &B, FZN_BUCKETS_LOGS, &LARGE_B, &b1) == FZN_RECONCILE_OK
		              && fzn_reconcile_buckets_begin(t2, &B, FZN_BUCKETS_LOGS, &LARGE_B, &b2) == FZN_RECONCILE_OK,
		      "two talks would not begin");
		beside_a_liar(t1, t2, piecemeal_ask, large_ask);
	}
	CHECK(fzn_buckets_has(&B, FZN_BUCKETS_LOGS, id1) && fzn_buckets_has(&B, FZN_BUCKETS_LOGS, id2),
	      "a peer giving a large item a byte at a time kept every other's from being taken");
	fzn_reconcile_talk_free(t1);
	fzn_reconcile_talk_free(t2);
	fzn_reconcile_claims_free(claims);
}

/* A LARGE ITEM BROKEN OFF PART WAY -- a round has an end now, whatever is left
 * -- goes on from there, or one longer than a round has time for never comes. */
static void test_a_large_item_is_gone_on_with(void)
{
	fzn_reconcile_claims_t *claims = fzn_reconcile_claims_new();
	fzn_reconcile_talk_t *t = fzn_reconcile_talk_new(claims);
	uint8_t s1[FZN_PUBKEY_LEN], id[FZN_BUCKETS_ID_LEN], peer[FZN_PUBKEY_LEN];
	fzn_reconcile_bucket_tally_t b1;
	int pass, gone_on = 0;

	subject_of(peer, 201);
	large_fresh();
	CHECK(claims && t && large_fixture(s1, id), "fixture: a large item at A, and a talk");
	for (pass = 0; pass < 200 && !fzn_buckets_has(&B, FZN_BUCKETS_LOGS, id); pass++) {
		piece_len = 1000u;
		pieces_left = 3u;
		first_seen = 0;
		fzn_reconcile_claims_clear(claims);
		fzn_reconcile_talk_with(t, peer, &HASH, 1000u + (uint64_t)pass);
		CHECK(fzn_reconcile_buckets_begin(t, &B, FZN_BUCKETS_LOGS, &LARGE_B, &b1) == FZN_RECONCILE_OK,
		      "a talk would not begin");
		beside_a_liar(t, NULL, piecemeal_ask, NULL);
		gone_on += first_seen && first_offset == 3000u * (uint32_t)pass && pass > 0;
		if (pass == 4) {
			/* ANOTHER ITEM STAGED THERE SINCE: this one from its start, in
			 * the same pass. */
			large_b.staging_id[0] ^= 1u;
			break;
		}
	}
	CHECK(gone_on == 4, "a large item broken off was asked for again from its start");
	piece_len = LARGE_LEN;
	pieces_left = 1000u;
	fzn_reconcile_claims_clear(claims);
	fzn_reconcile_talk_with(t, peer, &HASH, 2000u);
	CHECK(fzn_reconcile_buckets_begin(t, &B, FZN_BUCKETS_LOGS, &LARGE_B, &b1) == FZN_RECONCILE_OK, "a talk would not begin");
	beside_a_liar(t, NULL, piecemeal_ask, NULL);
	CHECK(fzn_buckets_has(&B, FZN_BUCKETS_LOGS, id) && b1.refused == 0u,
	      "with the staging taken by another since, the item was refused, or never came");
	fzn_reconcile_talk_free(t);
	fzn_reconcile_claims_free(claims);
}

/* A PEER WHOSE LISTS HAVE NO END: buckets without end, this node's own among
 * them again and again, and one bucket's ids without end -- `lists_left` pages
 * of each, then no answer. */
static size_t lists_left;
static uint8_t endless_subject[FZN_PUBKEY_LEN];

static int endless_ask(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply, size_t reply_cap,
                       size_t *reply_len)
{
	static uint32_t n;
	size_t i, k;

	(void)ctx;
	(void)request_len;
	if (lists_left == 0u || reply_cap < 8192u)
		return 0;
	lists_left--;
	memset(reply, 0, reply_cap);
	if (request[1] == FZN_RECONCILE_ITEMS_QUERY || request[1] == FZN_RECONCILE_LISTS_QUERY) {
		*reply_len = 9u;
		return 1; /* no such ask here */
	}
	reply[0] = request[0];
	reply[1] = (uint8_t)(request[1] + 1u);
	reply[2] = request[2];
	if (request[1] == FZN_RECONCILE_BUCKETS_QUERY) {
		const uint32_t from = fzn_get_be32(request + 3u);
		const int over = from >= 64u * 500u;

		fzn_put_be32(reply + 3u, over ? from + 1u : 0xfffffff0u);
		fzn_put_be32(reply + 7u, from);
		k = over ? 1u : 64u;
		fzn_put_be16(reply + 11u, (uint16_t)k);
		for (i = 0; i < k; i++) {
			uint8_t *b = reply + FZN_RECONCILE_BUCKETS_HEAD_LEN + i * FZN_RECONCILE_BUCKET_LEN;

			memcpy(b, endless_subject, FZN_PUBKEY_LEN);
			if (i % 2u)
				b[0] = (uint8_t)(b[0] + i);
			fzn_put_be32(b + 32u, 740u);
			b[43] = 9u;
			fzn_put_be32(b + 44u, ++n);
		}
		*reply_len = FZN_RECONCILE_BUCKETS_HEAD_LEN + k * FZN_RECONCILE_BUCKET_LEN;
		return 1;
	}
	if (request[1] == FZN_RECONCILE_BUCKET_IDS_QUERY) {
		memcpy(reply + 3u, request + 3u, 36u);
		fzn_put_be32(reply + 39u, 0xfffffff0u);
		memcpy(reply + 43u, request + 39u, 4u);
		fzn_put_be16(reply + 47u, 64u);
		for (i = 0; i < 64u; i++)
			fzn_put_be32(reply + FZN_RECONCILE_BUCKET_IDS_HEAD_LEN + i * FZN_BUCKETS_ID_LEN, ++n);
		*reply_len = FZN_RECONCILE_BUCKET_IDS_HEAD_LEN + 64u * FZN_BUCKETS_ID_LEN;
		return 1;
	}
	if (request[1] == FZN_RECONCILE_ITEM_QUERY) {
		memcpy(reply + 3u, request + 3u, FZN_BUCKETS_ID_LEN);
		memcpy(reply + 39u, request + 35u, 4u);
		*reply_len = FZN_RECONCILE_ITEM_HEAD_LEN;
		return 1;
	}
	return 0;
}

static void test_a_peer_whose_lists_have_no_end(void)
{
	fzn_reconcile_talk_t *t = fzn_reconcile_talk_new(NULL);
	fzn_reconcile_settled_t noted;
	fzn_reconcile_filer_t filer = { keep_it, NULL, (void *)&B, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
	fzn_reconcile_bucket_tally_t b1;

	fresh();
	memset(refused_subject, 0xff, sizeof(refused_subject));
	wanted_months_below = 0;
	subject_of(endless_subject, 12);
	CHECK(t && add_n(&B, endless_subject, 740u, 1u, 25u), "fixture: one item at B, and a talk");
	/* PUSHED TO: some 32000 buckets and 640000 ids listed. */
	lists_left = 500u + 10000u;
	CHECK(fzn_reconcile_push_begin(t, &B, FZN_BUCKETS_MESSAGES, NULL, NULL, NULL, &b1) == FZN_RECONCILE_OK,
	      "a push would not begin");
	beside_a_liar(t, NULL, endless_ask, NULL);
	CHECK(lists_left == 0u, "fixture: the peer's lists were not all read");
	if (fzn_reconcile_talk_room(t) >= 512u * 1024u)
		fprintf(stderr, "    %zu bytes held\n", fzn_reconcile_talk_room(t));
	CHECK(fzn_reconcile_talk_room(t) < 512u * 1024u, "a peer's lists were kept as long as it made them");
	/* AND TAKEN FROM: 400000 ids listed, each said to be gone since, and noted. */
	memset(&noted, 0, sizeof(noted));
	noted.hash = &HASH;
	noted.now = 1000u;
	filer.settled = &noted;
	lists_left = 500u + (400000u / 64u) * 65u + 1u; /* and one for many, answered as no such ask */
	CHECK(fzn_reconcile_buckets_begin(t, &B, FZN_BUCKETS_MESSAGES, &filer, &b1) == FZN_RECONCILE_OK,
	      "a fetch would not begin");
	beside_a_liar(t, NULL, endless_ask, NULL);
	CHECK(b1.nothing > 390000u, "fixture: the peer's ids were not all asked for");
	CHECK(noted.cap <= 524288u, "what is noted of a peer's list grew as long as it made it");
	fzn_reconcile_settled_free(&noted);
	fzn_reconcile_talk_free(t);
}

/* A BUCKET BROKEN OFF PART WAY goes on where it was: its ids are not gone
 * through again from the first. */
static int items_left;

static int broken_off_ask(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply, size_t reply_cap,
                          size_t *reply_len)
{
	if (request[1] == FZN_RECONCILE_BUCKET_IDS_QUERY && !first_seen) {
		first_offset = fzn_get_be32(request + 39u);
		first_seen = 1;
	}
	if (request[1] == FZN_RECONCILE_ITEM_QUERY && items_left-- <= 0)
		return 0;
	return ask(ctx, request, request_len, reply, reply_cap, reply_len);
}

static void test_a_bucket_broken_off_is_gone_on_with(void)
{
	static uint8_t reply[8192];
	fzn_reconcile_settled_t noted;
	fzn_reconcile_filer_t filer = { keep_it, NULL, (void *)&B, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
	fzn_reconcile_bucket_tally_t b1;
	uint8_t s1[FZN_PUBKEY_LEN];
	unsigned i;
	int all = 1;

	fresh();
	memset(refused_subject, 0xff, sizeof(refused_subject));
	wanted_months_below = 0;
	asked.lie = 0;
	asked.store = &store_a;
	asked.cap = 0;
	asked.gate = NULL;
	memset(&noted, 0, sizeof(noted));
	noted.hash = &HASH;
	noted.now = 1000u;
	filer.settled = &noted;
	subject_of(s1, 12);
	for (i = 0; i < 300u; i++)
		all &= add_n(&A, s1, 740u, i, 25u);
	items_left = 200;
	CHECK(all && fzn_reconcile_buckets(&B, FZN_BUCKETS_MESSAGES, &filer, broken_off_ask, &asked, reply, sizeof(reply), &b1)
	                      == FZN_RECONCILE_ERR_NO_ANSWER
	              && b1.applied == 200u,
	      "fixture: a bucket of three hundred broken off after two hundred");
	items_left = 1000;
	first_seen = 0;
	CHECK(fzn_reconcile_buckets(&B, FZN_BUCKETS_MESSAGES, &filer, broken_off_ask, &asked, reply, sizeof(reply), &b1)
	                      == FZN_RECONCILE_OK
	              && b1.applied == 100u && same_buckets(),
	      "the rest of a bucket broken off did not come");
	CHECK(first_offset == 199u, "a bucket broken off was gone through again from its start");
	fzn_reconcile_settled_free(&noted);
}

int main(void)
{
	test_an_item_is_held_once();
	test_a_digest_is_the_set_s();
	test_ids_page_across_chunks();
	test_buckets_list_in_order();
	test_a_bucket_let_go_is_gone();
	test_a_crash_part_way_is_taken_once();
	test_a_crash_at_a_chunk_s_end();
	test_a_node_takes_a_peer_s_buckets();
	test_pieces_over_the_smallest_reply();
	test_what_is_not_taken();
	test_a_gate_serves_only_what_it_may();
	test_a_push_brings_a_peer_up();
	test_a_push_to_a_bucket_let_go();
	test_a_push_tells_its_kind();
	test_a_push_counted_for_the_peers_rule();
	test_a_push_passes_over_what_is_not_sent();
	test_what_is_settled_is_not_asked_again();
	test_a_bucket_is_gone_on_with();
	test_a_bucket_swept_between_two_rounds();
	test_ids_served_leave_the_buckets_room();
	test_what_a_push_does_not_leave();
	test_large_items_pulled_and_pushed();
	test_an_unreadable_item_keeps_nothing_back();
	test_what_is_settled_ends_when_the_clock_goes_back();
	test_an_item_let_go();
	test_a_walk_over_what_is_let_go();
	test_ids_let_go_of_share_rows();
	test_a_store_that_fails_to_read();
	test_heads_of_their_own_are_moved();
	test_a_damaged_bucket_is_mended();
	test_a_mending_waits_for_the_store();
	test_items_are_swept_out();
	test_past_any_fixed_room();
	test_a_push_past_16384_ids();
	test_a_page_is_used_whole();
	test_two_talks_at_once();
	test_a_failed_talk_s_claims();
	test_many_items_at_once();
	test_many_lists_at_once();
	test_a_round_opened_in_one_message();
	test_one_large_item_staged_at_once();
	test_a_peer_that_withholds();
	test_a_peer_that_misplaces();
	test_a_peer_that_holds_the_staging();
	test_a_large_item_is_gone_on_with();
	test_a_peer_whose_lists_have_no_end();
	test_a_bucket_broken_off_is_gone_on_with();
	printf("buckets_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
