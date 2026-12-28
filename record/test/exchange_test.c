/* Tests for record/exchange.c: the journal between two hosts. sec 501.
 *
 * TWO HOSTS IN ONE PROCESS. Each has a journal and an in-memory store; the
 * client's `ask` calls the server's `fzn_exchange_answer` directly, so what
 * travels is exactly the bytes a remote hop would carry, without the hop.
 *
 * THE SIGNER IS A KEYED MIXING FUNCTION, keyed by the first byte of the
 * public key, as record_test's is: a record verifies under the key it was
 * signed as and under no other, and a changed signed byte refuses it.
 */

#include "../exchange.h"
#include "../../wire/bytes.h"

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
			fprintf(stderr, "  FAIL exchange_test.c:%d: %s\n", __LINE__, what);     \
		}                                                                              \
	} while (0)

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

static uint8_t signing_as;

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

/* ---- an in-memory store ---------------------------------------------- */

#define SLOTS 32

struct slot {
	uint8_t issuer[FZN_PUBKEY_LEN];
	uint32_t stream;
	uint64_t seq;
	uint8_t bytes[FZN_RECORD_MAX_LEN];
	size_t len;
	int used;
};

struct host {
	struct slot slots[SLOTS];
	fzn_record_store_ops_t ops;
	fzn_record_store_t store;
	fzn_journal_entry_t entries[8];
	fzn_journal_t journal;
	size_t reply_cap;
};

static int mem_put(void *ctx, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq,
                   const uint8_t *bytes, size_t len)
{
	struct host *h = ctx;
	int i, free_one = -1;

	for (i = 0; i < SLOTS; i++) {
		if (!h->slots[i].used) {
			if (free_one < 0)
				free_one = i;
			continue;
		}
		if (h->slots[i].stream == stream && h->slots[i].seq == seq
		    && memcmp(h->slots[i].issuer, issuer, FZN_PUBKEY_LEN) == 0) {
			free_one = i;
			break;
		}
	}
	if (free_one < 0)
		return 0;
	memcpy(h->slots[free_one].issuer, issuer, FZN_PUBKEY_LEN);
	h->slots[free_one].stream = stream;
	h->slots[free_one].seq = seq;
	memcpy(h->slots[free_one].bytes, bytes, len);
	h->slots[free_one].len = len;
	h->slots[free_one].used = 1;
	return 1;
}

static int mem_get(void *ctx, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq,
                   uint8_t *out, size_t cap, size_t *len_out, int *found_out)
{
	struct host *h = ctx;
	int i;

	*found_out = 0;
	for (i = 0; i < SLOTS; i++)
		if (h->slots[i].used && h->slots[i].stream == stream && h->slots[i].seq == seq
		    && memcmp(h->slots[i].issuer, issuer, FZN_PUBKEY_LEN) == 0) {
			*found_out = 1;
			if (h->slots[i].len > cap)
				return 0;
			memcpy(out, h->slots[i].bytes, h->slots[i].len);
			*len_out = h->slots[i].len;
			return 1;
		}
	return 0;
}

static void host_init(struct host *h)
{
	memset(h, 0, sizeof(*h));
	h->ops.put = mem_put;
	h->ops.get = mem_get;
	h->ops.ctx = h;
	h->store.ops = &h->ops;
	h->store.log = NULL;
	fzn_journal_init(&h->journal, h->entries, 8);
	h->reply_cap = 4096u;
}

/* The client's asking: the server's answer, in this process. */
static int ask(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply,
               size_t reply_cap, size_t *reply_len)
{
	struct host *server = ctx;
	size_t cap = reply_cap < server->reply_cap ? reply_cap : server->reply_cap;

	*reply_len = fzn_exchange_answer(&server->journal, &server->store, request, request_len,
	                                 reply, cap);
	return *reply_len != 0u;
}

/* ---- fixtures ---------------------------------------------------------- */

static void key(uint8_t out[FZN_PUBKEY_LEN], uint8_t seed)
{
	size_t i;

	for (i = 0; i < FZN_PUBKEY_LEN; i++)
		out[i] = (uint8_t)(seed + i * 7u);
	out[0] = seed;
}

/* Record `seq` of `writer`'s stream 1, naming `prev`, with a body byte; into
 * `buf`, its length in `*len` and its id in `id`. */
static int make(uint8_t buf[FZN_RECORD_MAX_LEN], size_t *len, uint8_t writer, uint64_t seq,
                const uint8_t *prev, uint8_t body_byte, uint8_t id[FZN_RECORD_ID_LEN])
{
	uint8_t issuer[FZN_PUBKEY_LEN], subject[FZN_SUBJECT_LEN], body[40];

	key(issuer, writer);
	memset(subject, 0x5b, sizeof(subject));
	memset(body, body_byte, sizeof(body));
	signing_as = writer;
	return fzn_record_sign(issuer, subject, 1u, 9u, seq, prev, 100u + seq, body, sizeof(body),
	                       &SIGN, buf, FZN_RECORD_MAX_LEN, len) == FZN_RECORD_OK
	       && mix_hash(NULL, id, FZN_RECORD_ID_LEN, buf, *len);
}

/* Give `h` writer's chain 1..n, followed, admitted and stored. */
static int hold_chain(struct host *h, uint8_t writer, uint64_t n,
                      uint8_t ids[][FZN_RECORD_ID_LEN])
{
	uint8_t buf[FZN_RECORD_MAX_LEN], issuer[FZN_PUBKEY_LEN];
	uint64_t s;
	size_t len = 0;
	fzn_record_t r;

	key(issuer, writer);
	if (fzn_journal_anchor(&h->journal, issuer, 1u, 0) != FZN_JOURNAL_OK)
		return 0;
	for (s = 1; s <= n; s++) {
		if (!make(buf, &len, writer, s, s == 1u ? NULL : ids[s - 2u], (uint8_t)s, ids[s - 1u])
		    || fzn_record_open(buf, len, &r) != FZN_RECORD_OK
		    || fzn_journal_admit_chained(&h->journal, issuer, 1u, s, fzn_record_prev(r),
		                                 ids[s - 1u]) != FZN_JOURNAL_OK
		    || fzn_record_store_put(&h->store, r) != FZN_RECORD_STORE_OK)
			return 0;
	}
	return 1;
}

static uint8_t reply[8192];

static void test_a_follower_learns_the_chain(void)
{
	static struct host a, b;
	uint8_t ids[5][FZN_RECORD_ID_LEN], x_ids[2][FZN_RECORD_ID_LEN], w[FZN_PUBKEY_LEN];
	fzn_exchange_tally_t t;

	host_init(&a);
	host_init(&b);
	key(w, 0x41);
	CHECK(hold_chain(&a, 0x41, 5, ids) && hold_chain(&a, 0x58, 2, x_ids), "fixture: A holds two");
	CHECK(fzn_journal_anchor(&b.journal, w, 1u, 0) == FZN_JOURNAL_OK, "fixture: B follows W");

	/* ONE RECORD A PAGE: the reply buffer at its floor. */
	a.reply_cap = FZN_EXCHANGE_REPLY_MIN;
	CHECK(fzn_exchange_pull(&b.journal, &b.store, &SIGN, &HASH, 64u, ask, &a, reply,
	                        sizeof(reply), &t) == FZN_EXCHANGE_OK
	              && t.positions == 2u && t.requested == 1u && t.learned == 5u
	              && t.refused == 0u && t.forks == 0u,
	      "B did not learn W's five records from A, one a page");
	CHECK(fzn_journal_next(&b.journal, w, 1u) == 6u, "B's position is not past W's fifth");
	CHECK(fzn_record_store_stands(&b.store, &HASH, w, 1u, 5u, ids[4], 2u, ids[1]),
	      "a cut at W's fifth did not hold its second at B");
	{
		uint8_t x[FZN_PUBKEY_LEN];

		key(x, 0x58);
		CHECK(fzn_journal_next(&b.journal, x, 1u) == 1u,
		      "a stream B does not follow was fetched");
	}
	CHECK(fzn_exchange_pull(&b.journal, &b.store, &SIGN, &HASH, 64u, ask, &a, reply,
	                        sizeof(reply), &t) == FZN_EXCHANGE_OK
	              && t.learned == 0u,
	      "a second round learned something again");

	/* A SMALL WINDOW: three a request, still every record. */
	{
		static struct host c;

		host_init(&c);
		CHECK(fzn_journal_anchor(&c.journal, w, 1u, 0) == FZN_JOURNAL_OK
		              && fzn_exchange_pull(&c.journal, &c.store, &SIGN, &HASH, 3u, ask, &a,
		                                   reply, sizeof(reply), &t) == FZN_EXCHANGE_OK
		              && t.learned == 3u
		              && fzn_exchange_pull(&c.journal, &c.store, &SIGN, &HASH, 3u, ask, &a,
		                                   reply, sizeof(reply), &t) == FZN_EXCHANGE_OK
		              && t.learned == 2u && fzn_journal_next(&c.journal, w, 1u) == 6u,
		      "a window of three did not take the five in two rounds");
	}

	/* A PEER CUT BELOW ITS BASE, sec 547: A lets W's first two go. A
	 * newcomer asking from the first is sent nothing and counts the stream
	 * missing; B, already past the cut, still learns and misses nothing. */
	{
		static struct host d;
		uint8_t sixth[FZN_RECORD_MAX_LEN], six_id[FZN_RECORD_ID_LEN];
		size_t six_len = 0, i;
		fzn_record_t r;

		for (i = 0; i < SLOTS; i++)
			if (a.slots[i].used && a.slots[i].stream == 1u && a.slots[i].seq <= 2u
			    && memcmp(a.slots[i].issuer, w, FZN_PUBKEY_LEN) == 0)
				a.slots[i].used = 0;
		host_init(&d);
		CHECK(fzn_journal_anchor(&d.journal, w, 1u, 0) == FZN_JOURNAL_OK
		              && fzn_exchange_pull(&d.journal, &d.store, &SIGN, &HASH, 64u, ask, &a,
		                                   reply, sizeof(reply), &t) == FZN_EXCHANGE_OK
		              && t.learned == 0u && t.missing == 1u
		              && fzn_journal_next(&d.journal, w, 1u) == 1u,
		      "a peer cut below its base was not counted missing, or something was learned");
		CHECK(make(sixth, &six_len, 0x41, 6u, ids[4], 6u, six_id)
		              && fzn_record_open(sixth, six_len, &r) == FZN_RECORD_OK
		              && fzn_journal_admit_chained(&a.journal, w, 1u, 6u, fzn_record_prev(r),
		                                           six_id) == FZN_JOURNAL_OK
		              && fzn_record_store_put(&a.store, r) == FZN_RECORD_STORE_OK,
		      "fixture: W's sixth at A");
		CHECK(fzn_exchange_pull(&b.journal, &b.store, &SIGN, &HASH, 64u, ask, &a, reply,
		                        sizeof(reply), &t) == FZN_EXCHANGE_OK
		              && t.learned == 1u && t.missing == 0u,
		      "a follower past the cut did not learn the sixth, or was counted missing");
	}
}

/* ONE THAT SAYS IT IS LOST, sec 2178, sent to a host whose store has the record and whose journal
 * is not that far: the stream goes on, and what is there is not written over. */
static void test_a_lost_one_over_the_true_one(void)
{
	static struct host a, b;
	uint8_t ids[3][FZN_RECORD_ID_LEN], w[FZN_PUBKEY_LEN], buf[FZN_RECORD_MAX_LEN];
	fzn_exchange_tally_t t;
	fzn_record_t r;
	size_t len = 0;

	host_init(&a);
	host_init(&b);
	key(w, 0x41);
	CHECK(hold_chain(&a, 0x41, 3, ids) && hold_chain(&b, 0x41, 3, ids), "fixture: both hold three");
	signing_as = 0x41;
	CHECK(fzn_record_sign_nothing(w, 1u, FZN_RECORD_LOST, 2u, ids[1], ids[0], 102u, NULL, 0u, &SIGN, buf, sizeof(buf), &len)
	                      == FZN_RECORD_OK
	              && mem_put(&a, w, 1u, 2u, buf, len),
	      "fixture: A lost the second");
	fzn_journal_init(&b.journal, b.entries, 8);
	CHECK(fzn_journal_anchor(&b.journal, w, 1u, 0) == FZN_JOURNAL_OK
	              && fzn_exchange_pull(&b.journal, &b.store, &SIGN, &HASH, 64u, ask, &a, reply, sizeof(reply), &t) == FZN_EXCHANGE_OK
	              && t.learned == 3u && !t.forks && fzn_journal_next(&b.journal, w, 1u) == 4u,
	      "a stream with one that is lost is not taken whole");
	CHECK(fzn_record_store_get(&b.store, w, 1u, 2u, buf, sizeof(buf), &r) == FZN_RECORD_STORE_OK && !fzn_record_nothing(r),
	      "a record is let go for one that says it is lost");
}

/* THE PUSH, sec 512. The taker answers a digest as any server does, and
 * takes a PUSH through `fzn_exchange_take_push`. */
static int push_ask(void *ctx, const uint8_t *request, size_t request_len, uint8_t *out,
                    size_t out_cap, size_t *out_len)
{
	struct host *taker = ctx;
	size_t cap = out_cap < taker->reply_cap ? out_cap : taker->reply_cap;

	*out_len = fzn_exchange_take_push(&taker->journal, &taker->store, &SIGN, &HASH, request,
	                                  request_len, out, cap);
	if (*out_len)
		return 1;
	return ask(ctx, request, request_len, out, out_cap, out_len);
}

/* A holds W's five and X's two. B follows W and holds its first two. A pushes:
 * B takes W's third to fifth and is never offered X; a second push offers
 * nothing. At the floor buffer it goes over several messages. A PUSH carrying
 * X's record, which B does not follow, is refused; and C, holding a different
 * third record of W's, stops W at the fork. */
static void test_a_push(void)
{
	static struct host a, b, c, d;
	uint8_t ids[5][FZN_RECORD_ID_LEN], x_ids[2][FZN_RECORD_ID_LEN], w[FZN_PUBKEY_LEN];
	uint8_t x[FZN_PUBKEY_LEN];
	fzn_exchange_push_tally_t t;

	host_init(&a);
	host_init(&b);
	key(w, 0x41);
	key(x, 0x58);
	CHECK(hold_chain(&a, 0x41, 5, ids) && hold_chain(&a, 0x58, 2, x_ids)
	              && hold_chain(&b, 0x41, 2, ids),
	      "fixture: A holds W's five and X's two, B W's first two");
	CHECK(fzn_exchange_push(&a.journal, &a.store, push_ask, &b, reply, sizeof(reply), &t)
	                      == FZN_EXCHANGE_OK
	              && t.positions == 1u && t.offered == 3u && t.taken == 3u && t.held == 0u
	              && t.refused == 0u && t.forks == 0u,
	      "B did not take W's third to fifth, or was offered more");
	CHECK(fzn_journal_next(&b.journal, w, 1u) == 6u
	              && fzn_record_store_stands(&b.store, &HASH, w, 1u, 5u, ids[4], 1u, ids[0]),
	      "B's position is not past W's fifth, or the chain does not hold");
	CHECK(fzn_journal_next(&b.journal, x, 1u) == 1u, "B took a stream it does not follow");
	CHECK(fzn_exchange_push(&a.journal, &a.store, push_ask, &b, reply, sizeof(reply), &t)
	                      == FZN_EXCHANGE_OK
	              && t.offered == 0u,
	      "a second push offered what B holds");

	/* AT THE FLOOR BUFFER: room for one record of the largest size, so a
	 * stream goes over several messages. */
	host_init(&d);
	CHECK(fzn_journal_anchor(&d.journal, w, 1u, 0) == FZN_JOURNAL_OK
	              && fzn_exchange_push(&a.journal, &a.store, push_ask, &d, reply,
	                                   FZN_EXCHANGE_REPLY_MIN, &t) == FZN_EXCHANGE_OK
	              && t.offered == 5u && t.taken == 5u && fzn_journal_next(&d.journal, w, 1u) == 6u,
	      "at the floor buffer W's five did not all arrive");

	/* A STREAM THE TAKER DOES NOT FOLLOW, sent anyway: refused. */
	{
		uint8_t msg[FZN_EXCHANGE_PUSH_HEAD_LEN + 2u + FZN_RECORD_MAX_LEN], out[16];
		uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN];
		size_t len = 0, n;

		CHECK(make(buf, &len, 0x58, 1, NULL, 1, id), "fixture: X's first record");
		msg[0] = (uint8_t)FZN_CMD_EXCHANGE;
		msg[1] = (uint8_t)FZN_EXCHANGE_PUSH;
		msg[2] = 0u;
		msg[3] = 1u;
		msg[4] = (uint8_t)(len >> 8);
		msg[5] = (uint8_t)len;
		memcpy(msg + 6, buf, len);
		n = fzn_exchange_take_push(&b.journal, &b.store, &SIGN, &HASH, msg, 6u + len, out,
		                           sizeof(out));
		CHECK(n == FZN_EXCHANGE_PUSHED_LEN && out[3] == 0u && out[7] == 1u
		              && fzn_journal_next(&b.journal, x, 1u) == 1u,
		      "a pushed record of a stream B does not follow was taken");

		/* AND ONE B DOES FOLLOW, ITS SIGNATURE BROKEN: refused unread. */
		host_init(&d);
		CHECK(fzn_journal_anchor(&d.journal, w, 1u, 0) == FZN_JOURNAL_OK
		              && make(buf, &len, 0x41, 1, NULL, 1, id),
		      "fixture: W's first record, for a taker following W");
		buf[len - 1u] ^= 1u;
		msg[4] = (uint8_t)(len >> 8);
		msg[5] = (uint8_t)len;
		memcpy(msg + 6, buf, len);
		n = fzn_exchange_take_push(&d.journal, &d.store, &SIGN, &HASH, msg, 6u + len, out,
		                           sizeof(out));
		CHECK(n == FZN_EXCHANGE_PUSHED_LEN && out[3] == 0u && out[7] == 1u
		              && fzn_journal_next(&d.journal, w, 1u) == 1u,
		      "a pushed record whose signature fails was taken");
	}

	/* A FORK AT THE TAKER: C holds a different third record of W's. */
	{
		uint8_t buf[FZN_RECORD_MAX_LEN], other[FZN_RECORD_ID_LEN];
		size_t len = 0;
		fzn_record_t r;

		host_init(&c);
		CHECK(hold_chain(&c, 0x41, 2, ids) && make(buf, &len, 0x41, 3, ids[1], 0x77, other)
		              && fzn_record_open(buf, len, &r) == FZN_RECORD_OK
		              && fzn_journal_admit_chained(&c.journal, w, 1u, 3u, fzn_record_prev(r),
		                                           other) == FZN_JOURNAL_OK
		              && fzn_record_store_put(&c.store, r) == FZN_RECORD_STORE_OK,
		      "fixture: C holds a different third record of W's");
		CHECK(fzn_exchange_push(&a.journal, &a.store, push_ask, &c, reply,
		                        FZN_EXCHANGE_REPLY_MIN, &t) == FZN_EXCHANGE_OK
		              && t.offered == 2u && t.forks == 1u && t.taken == 0u
		              && fzn_journal_next(&c.journal, w, 1u) == 4u,
		      "a push past C's different third record was not stopped at the fork");
	}
	CHECK(fzn_exchange_take_push(NULL, &b.store, &SIGN, &HASH, reply, 4u, reply, sizeof(reply))
	              == 0u,
	      "take_push took no journal");
}

/* A SERVER THAT LIES, by rewriting what it was asked: one sequence further
 * on, or another issuer's stream. What comes back is well signed and is not
 * the record the client asked for. */
static int lie_seq, lie_issuer;
static uint8_t lie_to[FZN_PUBKEY_LEN];

static int lying_ask(void *ctx, const uint8_t *request, size_t request_len, uint8_t *out,
                     size_t out_cap, size_t *out_len)
{
	uint8_t bent[FZN_EXCHANGE_RECORDS_QUERY_LEN];

	if (request_len == sizeof(bent) && request[1] == (uint8_t)FZN_EXCHANGE_RECORDS_QUERY) {
		memcpy(bent, request, sizeof(bent));
		if (lie_seq)
			bent[45]++;
		if (lie_issuer)
			memcpy(bent + 2, lie_to, FZN_PUBKEY_LEN);
		return ask(ctx, bent, sizeof(bent), out, out_cap, out_len);
	}
	return ask(ctx, request, request_len, out, out_cap, out_len);
}

static void test_a_lying_server(void)
{
	static struct host a, b;
	uint8_t ids[3][FZN_RECORD_ID_LEN], x_ids[3][FZN_RECORD_ID_LEN], w[FZN_PUBKEY_LEN];
	fzn_exchange_tally_t t;

	host_init(&a);
	host_init(&b);
	key(w, 0x41);
	key(lie_to, 0x58);
	CHECK(hold_chain(&a, 0x41, 3, ids) && hold_chain(&a, 0x58, 3, x_ids)
	              && fzn_journal_anchor(&b.journal, w, 1u, 0) == FZN_JOURNAL_OK,
	      "fixture: A holds W and X, B follows W");
	lie_seq = 1;
	CHECK(fzn_exchange_pull(&b.journal, &b.store, &SIGN, &HASH, 64u, lying_ask, &a, reply,
	                        sizeof(reply), &t) == FZN_EXCHANGE_OK
	              && t.refused == 1u && t.learned == 0u,
	      "a record one past the one asked for was taken");
	lie_seq = 0;
	lie_issuer = 1;
	CHECK(fzn_exchange_pull(&b.journal, &b.store, &SIGN, &HASH, 64u, lying_ask, &a, reply,
	                        sizeof(reply), &t) == FZN_EXCHANGE_OK
	              && t.refused == 1u && t.learned == 0u
	              && fzn_journal_next(&b.journal, w, 1u) == 1u,
	      "another issuer's record was taken for W's");
	lie_issuer = 0;
}

/* A FORK AND A FORGERY. B holds W's first three. A serves a fourth whose
 * `prev` is not the third: a fork, counted, and B stays at three. A serves a
 * fourth with a broken signature: refused. The honest fourth is learned. */
static void test_a_fork_and_a_forgery(void)
{
	static struct host a, b;
	uint8_t ids[5][FZN_RECORD_ID_LEN], w[FZN_PUBKEY_LEN], other[FZN_RECORD_ID_LEN];
	uint8_t buf[FZN_RECORD_MAX_LEN], id4[FZN_RECORD_ID_LEN], honest[FZN_RECORD_MAX_LEN];
	size_t len = 0, honest_len = 0;
	fzn_exchange_tally_t t;
	fzn_record_t r;
	int i;

	host_init(&a);
	host_init(&b);
	key(w, 0x41);
	CHECK(hold_chain(&a, 0x41, 5, ids) && hold_chain(&b, 0x41, 3, ids),
	      "fixture: A holds five, B three");
	/* A's fourth swapped for one naming another predecessor. */
	memset(other, 0x99, sizeof(other));
	for (i = 0; i < SLOTS; i++)
		if (a.slots[i].used && a.slots[i].seq == 4u) {
			memcpy(honest, a.slots[i].bytes, a.slots[i].len);
			honest_len = a.slots[i].len;
		}
	CHECK(make(buf, &len, 0x41, 4u, other, 0x44, id4)
	              && fzn_record_open(buf, len, &r) == FZN_RECORD_OK
	              && fzn_record_store_put(&a.store, r) == FZN_RECORD_STORE_OK,
	      "fixture: a forked fourth at A");
	CHECK(fzn_exchange_pull(&b.journal, &b.store, &SIGN, &HASH, 64u, ask, &a, reply,
	                        sizeof(reply), &t) == FZN_EXCHANGE_OK
	              && t.forks == 1u && t.learned == 0u && fzn_journal_next(&b.journal, w, 1u) == 4u,
	      "a fourth naming another predecessor was taken, or not counted as a fork");

	/* THE HONEST FOURTH WITH ITS SIGNATURE BROKEN. */
	honest[honest_len - 1u] ^= 1u;
	CHECK(fzn_record_open(honest, honest_len, &r) == FZN_RECORD_OK
	              && fzn_record_store_put(&a.store, r) == FZN_RECORD_STORE_OK
	              && fzn_exchange_pull(&b.journal, &b.store, &SIGN, &HASH, 64u, ask, &a, reply,
	                                   sizeof(reply), &t) == FZN_EXCHANGE_OK
	              && t.refused == 1u && fzn_journal_next(&b.journal, w, 1u) == 4u,
	      "a fourth with a broken signature was taken");

	/* AND WHOLE: B catches up to five. */
	honest[honest_len - 1u] ^= 1u;
	CHECK(fzn_record_open(honest, honest_len, &r) == FZN_RECORD_OK
	              && fzn_record_store_put(&a.store, r) == FZN_RECORD_STORE_OK
	              && fzn_exchange_pull(&b.journal, &b.store, &SIGN, &HASH, 64u, ask, &a, reply,
	                                   sizeof(reply), &t) == FZN_EXCHANGE_OK
	              && t.learned == 2u && fzn_journal_next(&b.journal, w, 1u) == 6u,
	      "the honest fourth and fifth were not learned after the fork");
}

/* THE SERVER'S REFUSALS: another version, a query that does not parse, and
 * a reply buffer under the floor. */
/* A FORK ENDS THE STREAM FOR THE ROUND, not only its message: A holds V's
 * twenty, more than one floor-sized message carries, and C a different
 * third. A's first message forks at C, and nothing after it is offered --
 * every later record would be refused the same way. */
static void test_a_push_stopped_at_a_fork(void)
{
	static struct host a, c;
	uint8_t ids[20][FZN_RECORD_ID_LEN], buf[FZN_RECORD_MAX_LEN], other[FZN_RECORD_ID_LEN];
	uint8_t v[FZN_PUBKEY_LEN];
	size_t len = 0;
	fzn_record_t r;
	fzn_exchange_push_tally_t t;

	host_init(&a);
	host_init(&c);
	key(v, 0x6a);
	CHECK(hold_chain(&a, 0x6a, 20, ids) && hold_chain(&c, 0x6a, 2, ids)
	              && make(buf, &len, 0x6a, 3, ids[1], 0x77, other)
	              && fzn_record_open(buf, len, &r) == FZN_RECORD_OK
	              && fzn_journal_admit_chained(&c.journal, v, 1u, 3u, fzn_record_prev(r), other)
	                         == FZN_JOURNAL_OK
	              && fzn_record_store_put(&c.store, r) == FZN_RECORD_STORE_OK,
	      "fixture: A holds V's twenty, C a different third");
	CHECK(fzn_exchange_push(&a.journal, &a.store, push_ask, &c, reply, FZN_EXCHANGE_REPLY_MIN,
	                        &t) == FZN_EXCHANGE_OK
	              && t.forks == 1u && t.taken == 0u && t.offered > 0u && t.offered < 17u,
	      "a push went on offering V past the fork, or did not stop at it");
	CHECK(fzn_journal_next(&c.journal, v, 1u) == 4u, "C took something of V past its fork");
}

/* A digest one position a page: the server's digest answers capped there,
 * its other answers not. */
static int one_position_ask(void *ctx, const uint8_t *request, size_t request_len,
                            uint8_t *out, size_t out_cap, size_t *out_len)
{
	if (request_len > 1u && request[1] == (uint8_t)FZN_EXCHANGE_DIGEST_QUERY)
		out_cap = FZN_EXCHANGE_DIGEST_HEAD_LEN + FZN_EXCHANGE_POSITION_LEN;
	return ask(ctx, request, request_len, out, out_cap, out_len);
}

/* THE DIGEST PAGED: every page read before the plan, so a stream listed on
 * a later page is fetched too (sec 636). */
static void test_a_digest_of_several_pages(void)
{
	static struct host a, b;
	uint8_t ids[3][FZN_RECORD_ID_LEN], w[FZN_PUBKEY_LEN], x[FZN_PUBKEY_LEN];
	fzn_exchange_tally_t t;

	host_init(&a);
	host_init(&b);
	key(w, 0x41);
	key(x, 0x58);
	CHECK(hold_chain(&a, 0x41, 3, ids) && hold_chain(&a, 0x58, 2, ids), "fixture: A holds two");
	CHECK(fzn_journal_anchor(&b.journal, w, 1u, 0) == FZN_JOURNAL_OK
	              && fzn_journal_anchor(&b.journal, x, 1u, 0) == FZN_JOURNAL_OK,
	      "fixture: B follows both");
	CHECK(fzn_exchange_pull(&b.journal, &b.store, &SIGN, &HASH, 64u, one_position_ask, &a,
	                        reply, sizeof(reply), &t) == FZN_EXCHANGE_OK
	              && t.positions == 2u && t.learned == 5u,
	      "a digest of two pages did not plan from both");
	CHECK(fzn_journal_next(&b.journal, w, 1u) == 4u && fzn_journal_next(&b.journal, x, 1u) == 3u,
	      "a stream on a digest's second page was not fetched");
}

/* A DIGEST PAST THE OLD 8192, sec 992: a host following 9000 streams is read
 * whole by a pull, where the room for it was FZN_SYNC_MAX_POSITIONS set aside
 * at 8192 -- and a host past it was read in part. Room is grown now. */
static void test_a_digest_past_8192(void)
{
	enum { STREAMS = 9000 };
	static struct host a, b;
	static fzn_journal_entry_t a_entries[STREAMS], b_entries[STREAMS];
	static fzn_exchange_pulling_t p;
	uint8_t issuer[FZN_PUBKEY_LEN], request[FZN_EXCHANGE_RECORDS_QUERY_LEN + 64u];
	size_t i, len = 0, got = 0;
	int done = 0, ok = 1, steps = 0;

	host_init(&a);
	host_init(&b);
	a.reply_cap = sizeof(reply);
	fzn_journal_init(&a.journal, a_entries, STREAMS);
	fzn_journal_init(&b.journal, b_entries, STREAMS);
	for (i = 0; i < STREAMS && ok; i++) {
		key(issuer, 0x21);
		issuer[1] = (uint8_t)(i >> 8);
		issuer[2] = (uint8_t)i;
		ok = fzn_journal_anchor(&a.journal, issuer, 1u, 0) == FZN_JOURNAL_OK
		     && fzn_journal_anchor(&b.journal, issuer, 1u, 0) == FZN_JOURNAL_OK;
	}
	CHECK(ok, "fixture: both follow 9000 streams");
	CHECK(fzn_exchange_pull_begin(&p, &b.journal, &b.store, &SIGN, &HASH, 64u, request,
	                              sizeof(request), &len)
	              == FZN_EXCHANGE_OK,
	      "fixture: the pull begins");
	while (!done && steps++ < 100000) {
		if (!ask(&a, request, len, reply, sizeof(reply), &got)
		    || fzn_exchange_pull_step(&p, reply, got, request, sizeof(request), &len, &done)
		               != FZN_EXCHANGE_OK)
			break;
	}
	CHECK(done && p.tally.positions == STREAMS,
	      "a digest of 9000 positions was not read whole");
	fzn_exchange_pull_end(&p);
	CHECK(p.digest.theirs == NULL && p.plan_out == NULL, "an ended pull still holds its room");
}

/* THE PLAN'S ROOM, WHAT THERE IS, sec 2123: a pull whose peer is ahead on
 * more streams than the plan's first room plans every one of them -- made
 * again in room for all, and said so -- and the next pull, planning none,
 * holds the first room again rather than the largest it ever needed. The
 * room was a request a position of the peer's digest, kept by every talk. */
static void test_the_plan_room(void)
{
	enum { STREAMS = 70 };
	_Static_assert(STREAMS > FZN_EXCHANGE_PLAN_FIRST, "the test plans past the first room");
	static struct host a, b;
	static fzn_journal_entry_t a_entries[STREAMS], b_entries[STREAMS];
	static fzn_exchange_pulling_t p;
	uint8_t issuer[FZN_PUBKEY_LEN], request[FZN_EXCHANGE_RECORDS_QUERY_LEN + 64u];
	size_t i, len = 0, got = 0;
	int done = 0, steps = 0, pass;

	host_init(&a);
	host_init(&b);
	a.reply_cap = sizeof(reply);
	fzn_journal_init(&a.journal, a_entries, STREAMS);
	fzn_journal_init(&b.journal, b_entries, STREAMS);
	/* A CLAIMS A RECORD ON EACH and holds none: B plans a range a stream,
	 * and A, answering nothing, leaves them missing. */
	for (i = 0; i < STREAMS; i++) {
		key(issuer, 0x23);
		issuer[1] = (uint8_t)(i >> 8);
		issuer[2] = (uint8_t)i;
		memset(&a_entries[i], 0, sizeof(a_entries[i]));
		memcpy(a_entries[i].issuer, issuer, FZN_PUBKEY_LEN);
		a_entries[i].stream = 1u;
		a_entries[i].has_head = 1;
		b_entries[i] = a_entries[i];
		a_entries[i].received = 1u;
	}
	a.journal.used = b.journal.used = STREAMS;
	for (pass = 0; pass < 2; pass++) {
		done = 0;
		steps = 0;
		CHECK(fzn_exchange_pull_begin(&p, &b.journal, &b.store, &SIGN, &HASH, 64u, request,
		                              sizeof(request), &len)
		              == FZN_EXCHANGE_OK,
		      "fixture: the pull begins");
		while (!done && steps++ < 10000) {
			if (!ask(&a, request, len, reply, sizeof(reply), &got)
			    || fzn_exchange_pull_step(&p, reply, got, request, sizeof(request), &len, &done)
			               != FZN_EXCHANGE_OK)
				break;
		}
		if (pass == 0) {
			CHECK(done && p.tally.requested == STREAMS && p.tally.planned_again
			              && p.plan_room == STREAMS,
			      "a plan of more ranges than its first room did not plan them all, made again");
			for (i = 0; i < STREAMS; i++)
				a_entries[i].received = 0u;
		} else {
			CHECK(done && p.tally.requested == 0u && !p.tally.planned_again
			              && p.plan_room == FZN_EXCHANGE_PLAN_FIRST,
			      "a plan of no ranges kept the largest room a plan once needed");
		}
	}
	fzn_exchange_pull_end(&p);
}

/* A DIGEST PAST 65535, sec 1047: a host following 70000 streams is read whole,
 * where a digest's 16-bit total, place and length wrapped -- 70000 said 4464. */
static void test_a_digest_past_65535(void)
{
	enum { STREAMS = 70000 };
	static struct host a, b;
	static fzn_journal_entry_t a_entries[STREAMS], b_entries[STREAMS];
	static fzn_exchange_pulling_t p;
	uint8_t issuer[FZN_PUBKEY_LEN], request[FZN_EXCHANGE_RECORDS_QUERY_LEN + 64u];
	size_t i, len = 0, got = 0;
	int done = 0, ok = 1, steps = 0;

	host_init(&a);
	host_init(&b);
	a.reply_cap = sizeof(reply);
	fzn_journal_init(&a.journal, a_entries, STREAMS);
	fzn_journal_init(&b.journal, b_entries, STREAMS);
	/* FILLED AS fzn_journal_anchor FILLS A STREAM FOLLOWED FROM THE START, not
	 * anchored one by one: the journal finds a stream by a scan, so 70000
	 * anchors on each side cost 7.5 minutes (sec 1047). */
	for (i = 0; i < STREAMS; i++) {
		fzn_journal_entry_t *e = &a_entries[i];

		key(issuer, 0x22);
		issuer[1] = (uint8_t)(i >> 16);
		issuer[2] = (uint8_t)(i >> 8);
		issuer[3] = (uint8_t)i;
		memset(e, 0, sizeof(*e));
		memcpy(e->issuer, issuer, FZN_PUBKEY_LEN);
		e->stream = 1u;
		e->has_head = 1;
		b_entries[i] = *e;
	}
	a.journal.used = b.journal.used = STREAMS;
	CHECK(ok, "fixture: both follow 70000 streams");
	CHECK(fzn_exchange_pull_begin(&p, &b.journal, &b.store, &SIGN, &HASH, 64u, request,
	                              sizeof(request), &len)
	              == FZN_EXCHANGE_OK,
	      "fixture: the pull begins");
	while (!done && steps++ < 100000) {
		if (!ask(&a, request, len, reply, sizeof(reply), &got)
		    || fzn_exchange_pull_step(&p, reply, got, request, sizeof(request), &len, &done)
		               != FZN_EXCHANGE_OK)
			break;
	}
	CHECK(done && p.tally.positions == STREAMS,
	      "a digest of 70000 positions was not read whole");
	fzn_exchange_pull_end(&p);
}

/* THE PUSH BY ITS STEPS, against a taker whose digest comes one position a
 * page: both its streams offered to, and a step with no answer ending it
 * (sec 636). */
static void test_a_push_by_steps(void)
{
	static struct host a, b;
	static fzn_exchange_pushing_t ps;
	static uint8_t message[FZN_EXCHANGE_REPLY_MIN];
	uint8_t ids[5][FZN_RECORD_ID_LEN], w[FZN_PUBKEY_LEN], x[FZN_PUBKEY_LEN];
	size_t len = 0, got;
	int done = 0, turns = 0;
	fzn_exchange_err_t err;

	host_init(&a);
	host_init(&b);
	key(w, 0x41);
	key(x, 0x58);
	CHECK(hold_chain(&a, 0x41, 3, ids) && hold_chain(&a, 0x58, 2, ids)
	              && hold_chain(&b, 0x41, 1, ids)
	              && fzn_journal_anchor(&b.journal, x, 1u, 0) == FZN_JOURNAL_OK,
	      "fixture: A holds W's three and X's two, B W's first and follows X");
	err = fzn_exchange_push_begin(&ps, &a.journal, &a.store, message, sizeof(message), &len);
	while (err == FZN_EXCHANGE_OK && !done && ++turns < 100) {
		got = 0;
		if (len > 1u && message[1] == (uint8_t)FZN_EXCHANGE_DIGEST_QUERY)
			ask(&b, message, len, reply, FZN_EXCHANGE_DIGEST_HEAD_LEN + FZN_EXCHANGE_POSITION_LEN,
			    &got);
		else
			push_ask(&b, message, len, reply, sizeof(message), &got);
		err = fzn_exchange_push_step(&ps, reply, got, message, sizeof(message), &len, &done);
	}
	CHECK(err == FZN_EXCHANGE_OK && done && ps.tally.positions == 2u && ps.tally.offered == 4u
	              && ps.tally.taken == 4u,
	      "a push by steps over a digest of two pages did not offer to both");
	CHECK(fzn_journal_next(&b.journal, w, 1u) == 4u && fzn_journal_next(&b.journal, x, 1u) == 3u,
	      "a push by steps did not bring both of B's streams on");
	CHECK(fzn_exchange_push_begin(&ps, &a.journal, &a.store, message, sizeof(message), &len)
	                      == FZN_EXCHANGE_OK
	              && fzn_exchange_push_step(&ps, NULL, 0, message, sizeof(message), &len, &done)
	                         == FZN_EXCHANGE_ERR_NO_ANSWER
	              && fzn_exchange_push_step(&ps, reply, 8, message, sizeof(message), &len, &done)
	                         == FZN_EXCHANGE_ERR_MALFORMED,
	      "a push with no answer did not end, refusing a step after");
}

/* THE PUSH FROM A DIGEST ALREADY READ, sec 2067: B pulls from A, reading A's
 * whole digest, and B's push to A starts at its offers from it -- no digest
 * asked a second time -- and brings A's streams on as a push that read its
 * own would; one with nothing to offer is done at its begin, sending
 * nothing; a digest not read whole is refused. */
static void test_a_push_from_the_pulls_digest(void)
{
	static struct host a, b;
	static fzn_exchange_pulling_t pl;
	static fzn_exchange_pushing_t ps;
	static uint8_t message[FZN_EXCHANGE_REPLY_MIN];
	uint8_t ids[5][FZN_RECORD_ID_LEN], w[FZN_PUBKEY_LEN], x[FZN_PUBKEY_LEN];
	uint8_t req[FZN_EXCHANGE_RECORDS_QUERY_LEN];
	size_t len = 0, got;
	int done = 0, turns = 0, digests = 0;
	fzn_exchange_err_t err;
	fzn_exchange_digest_t part, again;

	host_init(&a);
	host_init(&b);
	key(w, 0x41);
	key(x, 0x58);
	CHECK(hold_chain(&a, 0x41, 1, ids) && hold_chain(&b, 0x41, 3, ids)
	              && hold_chain(&a, 0x58, 2, ids)
	              && fzn_journal_anchor(&b.journal, x, 1u, 0) == FZN_JOURNAL_OK,
	      "fixture: A holds W's first and X's two, B W's three and follows X");
	err = fzn_exchange_pull_begin(&pl, &b.journal, &b.store, &SIGN, &HASH, 64u, req, sizeof(req), &len);
	while (err == FZN_EXCHANGE_OK && !done && ++turns < 100) {
		got = 0;
		ask(&a, req, len, reply, sizeof(reply), &got);
		err = fzn_exchange_pull_step(&pl, reply, got, req, sizeof(req), &len, &done);
	}
	CHECK(err == FZN_EXCHANGE_OK && done && pl.digest.n == 2u && pl.digest.n == pl.digest.total
	              && fzn_journal_next(&b.journal, x, 1u) == 3u,
	      "fixture: B's pull read A's two positions and took X's two");
	done = 0;
	turns = 0;
	err = fzn_exchange_push_begin_read(&ps, &b.journal, &b.store, &pl.digest, message,
	                                   sizeof(message), &len, &done);
	while (err == FZN_EXCHANGE_OK && !done && ++turns < 100) {
		got = 0;
		if (len > 1u && message[1] == (uint8_t)FZN_EXCHANGE_DIGEST_QUERY)
			digests++;
		push_ask(&a, message, len, reply, sizeof(message), &got);
		err = fzn_exchange_push_step(&ps, reply, got, message, sizeof(message), &len, &done);
	}
	CHECK(err == FZN_EXCHANGE_OK && done && !digests && ps.tally.positions == 2u
	              && ps.tally.offered == 2u && ps.tally.taken == 2u,
	      "a push from the pull's digest asked a digest again, or did not offer W's two");
	CHECK(fzn_journal_next(&a.journal, w, 1u) == 4u,
	      "a push from the pull's digest did not bring A's W on");
	/* TAKEN, NOT COPIED, sec 2123: the pull left empty, the push holding
	 * the positions in the room the pull read them into. */
	CHECK(pl.digest.theirs == NULL && pl.digest.room == 0u && pl.digest.n == 0u
	              && pl.digest.total == 0u && ps.digest.theirs != NULL && ps.digest.n == 2u,
	      "the push copied the pull's digest, which the pull still holds");
	/* NOTHING TO OFFER: done at the begin. */
	done = 0;
	len = 0;
	again = ps.digest;
	again.theirs = malloc(2u * sizeof(*again.theirs));
	CHECK(again.theirs != NULL, "fixture: room for a digest of two");
	if (!again.theirs)
		return;
	memcpy(again.theirs, ps.digest.theirs, 2u * sizeof(*again.theirs));
	again.room = 2u;
	again.theirs[0].received = again.theirs[1].received = 3u;
	CHECK(fzn_exchange_push_begin_read(&ps, &b.journal, &b.store, &again, message,
	                                   sizeof(message), &len, &done) == FZN_EXCHANGE_OK
	              && done && len == 0u && ps.tally.offered == 0u && ps.tally.positions == 2u,
	      "a push from a digest with nothing to offer was not done at its begin");
	part = ps.digest;
	part.total = part.n + 1u;
	CHECK(fzn_exchange_push_begin_read(&ps, &b.journal, &b.store, &part, message,
	                                   sizeof(message), &len, &done) == FZN_EXCHANGE_ERR_MALFORMED
	              && part.theirs == ps.digest.theirs && part.n == 2u,
	      "a push from a digest not read whole was begun, or the digest not left as it was");
	fzn_exchange_pull_end(&pl);
	fzn_exchange_push_end(&ps);
}

/* A server that sums: the host's answer with its hash, sec 2075. Counts what
 * crossed: requests, the bytes of the answers, and positions sent in digests. */
static size_t hashed_bytes, hashed_positions, hashed_asked;

static int hashed_ask(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply_out,
                      size_t reply_cap, size_t *reply_len)
{
	struct host *server = ctx;
	size_t cap = reply_cap < server->reply_cap ? reply_cap : server->reply_cap;

	*reply_len = fzn_exchange_answer_hashed(&server->journal, &server->store, &HASH, request,
	                                        request_len, reply_out, cap);
	hashed_asked++;
	hashed_bytes += request_len + *reply_len;
	if (*reply_len >= FZN_EXCHANGE_DIGEST_HEAD_LEN && reply_out[1] == (uint8_t)FZN_EXCHANGE_DIGEST)
		hashed_positions += fzn_get_be32(reply_out + 10);
	return *reply_len != 0u;
}

/* AN OLDER HOST: no sums, and a message it does not know answered in words,
 * as a node's verbs answer a line they cannot read. */
static int older_ask(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply_out,
                     size_t reply_cap, size_t *reply_len)
{
	if (ask(ctx, request, request_len, reply_out, reply_cap, reply_len))
		return 1;
	memcpy(reply_out, "err 400 malformed\n", 18u);
	*reply_len = 18u;
	return 1;
}

static fzn_exchange_err_t pull_by(fzn_exchange_pulling_t *p, struct host *from, struct host *to,
                                  fzn_exchange_ask_t how, int sums, int *done)
{
	uint8_t request[FZN_EXCHANGE_BUCKET_DIGEST_QUERY_LEN];
	size_t len = 0, got;
	int steps = 0;
	fzn_exchange_err_t err = sums ? fzn_exchange_pull_begin_buckets(p, &to->journal, &to->store, &SIGN, &HASH,
	                                                                64u, request, sizeof(request), &len)
	                              : fzn_exchange_pull_begin(p, &to->journal, &to->store, &SIGN, &HASH, 64u,
	                                                        request, sizeof(request), &len);

	*done = 0;
	while (err == FZN_EXCHANGE_OK && !*done && steps++ < 10000) {
		int answered;

		/* ASKED FIRST, apart from the step, as `fzn_exchange_pull` asks. */
		got = 0;
		answered = how(from, request, len, reply, sizeof(reply), &got);
		err = fzn_exchange_pull_step(p, answered ? reply : NULL, got, request, sizeof(request), &len, done);
	}
	return err;
}

/* THE DIGEST BY BUCKETS, sec 2075: two hosts following the same 600 streams
 * and one more where A is ahead. B's pull by sums reads only the bucket that
 * differs, learns W's records, and holds A's whole digest -- 601 positions --
 * for its push; a second pull, nothing differing, crosses sums alone; the
 * whole digest crossed every position each time. An older host, answering
 * the sums in words, is read whole. */
static void test_a_pull_by_sums(void)
{
	enum { STREAMS = 600 };
	static struct host a, b;
	static fzn_journal_entry_t a_entries[STREAMS + 4], b_entries[STREAMS + 4];
	static fzn_exchange_pulling_t p;
	static fzn_exchange_pushing_t ps;
	static uint8_t message[FZN_EXCHANGE_REPLY_MIN];
	uint8_t issuer[FZN_PUBKEY_LEN], ids[3][FZN_RECORD_ID_LEN], w[FZN_PUBKEY_LEN];
	size_t i, whole_bytes, len = 0;
	int done = 0, ok = 1;
	fzn_exchange_err_t err;

	host_init(&a);
	host_init(&b);
	a.reply_cap = sizeof(reply);
	fzn_journal_init(&a.journal, a_entries, STREAMS + 4);
	fzn_journal_init(&b.journal, b_entries, STREAMS + 4);
	for (i = 0; i < STREAMS && ok; i++) {
		key(issuer, 0x31);
		issuer[1] = (uint8_t)(i >> 8);
		issuer[2] = (uint8_t)i;
		issuer[0] = (uint8_t)(i * 37u);
		ok = fzn_journal_anchor(&a.journal, issuer, 1u, 0) == FZN_JOURNAL_OK
		     && fzn_journal_anchor(&b.journal, issuer, 1u, 0) == FZN_JOURNAL_OK;
	}
	key(w, 0x41);
	CHECK(ok && hold_chain(&a, 0x41, 3, ids) && hold_chain(&b, 0x41, 1, ids),
	      "fixture: both follow 600 streams, and W, A three of W's and B one");

	/* THE WHOLE DIGEST, for the measure. */
	hashed_bytes = hashed_positions = hashed_asked = 0;
	err = pull_by(&p, &a, &b, hashed_ask, 0, &done);
	whole_bytes = hashed_bytes;
	CHECK(err == FZN_EXCHANGE_OK && done && hashed_positions == STREAMS + 1u,
	      "fixture: a whole digest crossed every position");
	host_init(&b);
	fzn_journal_init(&b.journal, b_entries, STREAMS + 4);
	for (i = 0, ok = 1; i < STREAMS && ok; i++) {
		key(issuer, 0x31);
		issuer[1] = (uint8_t)(i >> 8);
		issuer[2] = (uint8_t)i;
		issuer[0] = (uint8_t)(i * 37u);
		ok = fzn_journal_anchor(&b.journal, issuer, 1u, 0) == FZN_JOURNAL_OK;
	}
	CHECK(ok && hold_chain(&b, 0x41, 1, ids), "fixture: B again one of W's");

	hashed_bytes = hashed_positions = hashed_asked = 0;
	err = pull_by(&p, &a, &b, hashed_ask, 1, &done);
	CHECK(err == FZN_EXCHANGE_OK && done && p.tally.buckets > 1u && p.tally.buckets_differ == 1u
	              && !p.tally.buckets_refused,
	      "a pull by sums did not find the one bucket that differs");
	CHECK(fzn_journal_next(&b.journal, w, 1u) == 4u && p.tally.learned == 2u,
	      "a pull by sums did not bring W on");
	CHECK(hashed_positions > 0u && hashed_positions < 40u,
	      "a pull by sums crossed the positions of more than the bucket that differs");
	CHECK(p.digest.n == STREAMS + 1u && p.digest.n == p.digest.total,
	      "a pull by sums does not hold the peer's whole digest");
	CHECK(hashed_bytes * 4u < whole_bytes, "a pull by sums crossed a quarter of the whole digest or more");
	/* ITS PUSH FROM THAT DIGEST: nothing to offer, A being ahead or level. */
	done = 0;
	CHECK(fzn_exchange_push_begin_read(&ps, &b.journal, &b.store, &p.digest, message, sizeof(message),
	                                   &len, &done) == FZN_EXCHANGE_OK
	              && done && ps.tally.offered == 0u,
	      "a push from a digest by sums offered what A holds");
	/* LEVEL: sums alone. */
	hashed_bytes = hashed_positions = hashed_asked = 0;
	err = pull_by(&p, &a, &b, hashed_ask, 1, &done);
	CHECK(err == FZN_EXCHANGE_OK && done && p.tally.buckets_differ == 0u && hashed_positions == 0u
	              && hashed_asked == 1u && p.digest.n == STREAMS + 1u,
	      "a pull by sums between hosts level asked more than the sums");
	/* AN OLDER HOST: read whole. */
	err = pull_by(&p, &a, &b, older_ask, 1, &done);
	CHECK(err == FZN_EXCHANGE_OK && done && p.tally.buckets_refused && p.tally.positions == STREAMS + 1u,
	      "an older host's digest was not read whole when it answered no sums");
	fzn_exchange_pull_end(&p);
	fzn_exchange_push_end(&ps);
}

/* TWO PULLS IN FLIGHT AT ONCE, each its own struct, stepped by turns: what
 * the loop does with them (sec 636), and what statics shared between them
 * would break -- each learns its own writer and nothing of the other's. */
static void test_two_pulls_by_turns(void)
{
	static struct host a, b, c, d;
	static fzn_exchange_pulling_t pb, pc;
	static uint8_t reply_b[8192], reply_c[8192];
	uint8_t ids[4][FZN_RECORD_ID_LEN], w[FZN_PUBKEY_LEN], v[FZN_PUBKEY_LEN];
	uint8_t req_b[FZN_EXCHANGE_RECORDS_QUERY_LEN], req_c[FZN_EXCHANGE_RECORDS_QUERY_LEN];
	size_t len_b = 0, len_c = 0, got_b, got_c;
	int done_b = 0, done_c = 0, turns = 0;
	fzn_exchange_err_t err_b, err_c;

	host_init(&a);
	host_init(&b);
	host_init(&c);
	host_init(&d);
	key(w, 0x41);
	key(v, 0x63);
	CHECK(hold_chain(&a, 0x41, 3, ids) && hold_chain(&d, 0x63, 4, ids), "fixture: two servers");
	CHECK(fzn_journal_anchor(&b.journal, w, 1u, 0) == FZN_JOURNAL_OK
	              && fzn_journal_anchor(&c.journal, v, 1u, 0) == FZN_JOURNAL_OK,
	      "fixture: B follows W, C follows V");
	a.reply_cap = FZN_EXCHANGE_REPLY_MIN;
	d.reply_cap = FZN_EXCHANGE_REPLY_MIN;

	err_b = fzn_exchange_pull_begin(&pb, &b.journal, &b.store, &SIGN, &HASH, 64u, req_b,
	                                sizeof(req_b), &len_b);
	err_c = fzn_exchange_pull_begin(&pc, &c.journal, &c.store, &SIGN, &HASH, 64u, req_c,
	                                sizeof(req_c), &len_c);
	while (err_b == FZN_EXCHANGE_OK && err_c == FZN_EXCHANGE_OK && (!done_b || !done_c)
	       && ++turns < 100) {
		/* EACH ASKED BEFORE EITHER STEPS: both answers held at once. */
		got_b = got_c = 0;
		if (!done_b)
			ask(&a, req_b, len_b, reply_b, sizeof(reply_b), &got_b);
		if (!done_c)
			ask(&d, req_c, len_c, reply_c, sizeof(reply_c), &got_c);
		if (!done_b)
			err_b = fzn_exchange_pull_step(&pb, reply_b, got_b, req_b, sizeof(req_b),
			                               &len_b, &done_b);
		if (!done_c)
			err_c = fzn_exchange_pull_step(&pc, reply_c, got_c, req_c, sizeof(req_c),
			                               &len_c, &done_c);
	}
	CHECK(err_b == FZN_EXCHANGE_OK && err_c == FZN_EXCHANGE_OK && done_b && done_c,
	      "two pulls by turns did not both end well");
	CHECK(pb.tally.learned == 3u && pc.tally.learned == 4u,
	      "a pull by turns did not tally its own writer's records");
	CHECK(fzn_journal_next(&b.journal, w, 1u) == 4u && fzn_journal_next(&c.journal, v, 1u) == 5u,
	      "a pull by turns did not take its own writer's chain");
	CHECK(fzn_journal_next(&b.journal, v, 1u) == 1u && fzn_journal_next(&c.journal, w, 1u) == 1u,
	      "one pull's records reached the other's journal");

	/* NO ANSWER ends a pull, and says so. */
	CHECK(fzn_exchange_pull_begin(&pb, &b.journal, &b.store, &SIGN, &HASH, 64u, req_b,
	                              sizeof(req_b), &len_b) == FZN_EXCHANGE_OK
	              && fzn_exchange_pull_step(&pb, NULL, 0, req_b, sizeof(req_b), &len_b, &done_b)
	                         == FZN_EXCHANGE_ERR_NO_ANSWER
	              && fzn_exchange_pull_step(&pb, reply_b, 8, req_b, sizeof(req_b), &len_b,
	                                        &done_b) == FZN_EXCHANGE_ERR_MALFORMED,
	      "a pull with no answer did not end, refusing a step after");
}

static void test_the_edges(void)
{
	static struct host a;
	uint8_t q[FZN_EXCHANGE_RECORDS_QUERY_LEN], small[64];
	fzn_exchange_tally_t t;

	host_init(&a);
	memset(q, 0, sizeof(q));
	q[0] = 2u;
	q[1] = (uint8_t)FZN_EXCHANGE_DIGEST_QUERY;
	CHECK(fzn_exchange_answer(&a.journal, &a.store, q, FZN_EXCHANGE_DIGEST_QUERY_LEN, reply,
	                          sizeof(reply)) == 0u,
	      "another message version was answered");
	q[0] = (uint8_t)FZN_CMD_EXCHANGE;
	q[1] = (uint8_t)FZN_EXCHANGE_RECORDS_QUERY;
	CHECK(fzn_exchange_answer(&a.journal, &a.store, q, sizeof(q) - 1u, reply, sizeof(reply))
	              == 0u,
	      "a short records query was answered");
	CHECK(fzn_exchange_answer(&a.journal, &a.store, q, sizeof(q), reply, sizeof(reply)) == 0u,
	      "a records query from sequence zero was answered");
	CHECK(fzn_exchange_pull(&a.journal, &a.store, &SIGN, &HASH, 64u, ask, &a, small,
	                        sizeof(small), &t) == FZN_EXCHANGE_ERR_MALFORMED,
	      "a pull with a reply buffer under one record went ahead");
}

/* AN EMPTY JOURNAL ANSWERS AN EMPTY DIGEST, sec 992 -- run first, before
 * any digest has given the server its room: a host with nothing held had
 * none and answered nothing, and a pull from it failed. */
static void test_an_empty_digest(void)
{
	static struct host a;
	uint8_t q[FZN_EXCHANGE_DIGEST_QUERY_LEN];
	size_t len;

	host_init(&a);
	memset(q, 0, sizeof(q));
	q[0] = (uint8_t)FZN_CMD_EXCHANGE;
	q[1] = (uint8_t)FZN_EXCHANGE_DIGEST_QUERY;
	len = fzn_exchange_answer(&a.journal, &a.store, q, sizeof(q), reply, sizeof(reply));
	CHECK(len == FZN_EXCHANGE_DIGEST_HEAD_LEN && reply[1] == (uint8_t)FZN_EXCHANGE_DIGEST,
	      "an empty journal's digest was not answered");
}

int main(void)
{
	test_an_empty_digest();
	test_a_push();
	test_a_follower_learns_the_chain();
	test_a_lost_one_over_the_true_one();
	test_a_fork_and_a_forgery();
	test_a_lying_server();
	test_a_digest_of_several_pages();
	test_a_digest_past_8192();
	test_the_plan_room();
	test_a_digest_past_65535();
	test_two_pulls_by_turns();
	test_a_push_by_steps();
	test_a_push_from_the_pulls_digest();
	test_a_pull_by_sums();
	test_a_push_stopped_at_a_fork();
	test_the_edges();
	if (failures) {
		fprintf(stderr, "exchange_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("exchange_test: all %d checks passed\n", checks);
	return 0;
}
