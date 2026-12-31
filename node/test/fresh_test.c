/* fresh_test -- `node/fresh.h`, sec 2245: both ends come to one pair, its secrets gone; an ask
 * heard again answered the same; the offered in use at its first frame and the replaced heard a
 * minute more; what could not be opened believed of a frame sent of late alone; and each row
 * found by its lasting key, whatever is let go beside it. */
#include "../fresh.h"
#include "../../chain/chain.h"
#include "../../session/aead_monocypher.h"
#include "../../session/agree_monocypher.h"
#include "../../session/hash_monocypher.h"
#include "../../session/random_system.h"
#include "../../wire/seal.h"

#include <stdio.h>
#include <string.h>

static int failures, checks;

static void check_at(int ok, int line, const char *what)
{
	checks++;
	if (ok)
		return;
	failures++;
	fprintf(stderr, "  FAIL fresh_test.c:%d: %s\n", line, what);
}

#define CHECK(cond, what) check_at((cond) ? 1 : 0, __LINE__, what)

static fzn_hash_ops_t hash;
static fzn_random_ops_t rng;
static fzn_aead_ops_t aead;
static fzn_agree_ops_t agree;
static uint8_t lasting[FZN_AEAD_KEY_LEN];

static int blank(const uint8_t *at, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++)
		if (at[i])
			return 0;
	return 1;
}

static int same(const fzn_node_fresh_pair_t *a, const fzn_node_fresh_pair_t *b)
{
	return a && b && memcmp(a->key, b->key, sizeof(a->key)) == 0 && memcmp(a->ckey, b->ckey, sizeof(a->ckey)) == 0;
}

/* A FRAME UNDER `pair`, its nonce to `nonce`. */
static size_t frame_under(const fzn_node_fresh_pair_t *pair, uint8_t *out, size_t cap, uint8_t nonce[FZN_AEAD_NONCE_LEN])
{
	static const uint8_t who[FZN_PUBKEY_LEN] = { 7 }, cap_id[FZN_CAP_ID_LEN] = { 9 }, text[4] = "word";
	fzn_send_t what;
	fzn_peek_t head;
	size_t len = 0;

	memset(&what, 0, sizeof(what));
	what.sender = who;
	what.capability = cap_id;
	what.payload = text;
	what.payload_len = sizeof(text);
	what.expires_at = 99u;
	what.msg = 1u;
	what.chunks = 1u;
	what.kind = FZN_KIND_UNIT;
	CHECK(fzn_seal_build(out, cap, &len, &what, pair->key, pair->ckey, &hash, &rng, &aead) == FZN_SEAL_OK
	              && fzn_seal_peek(out, len, &head) == FZN_SEAL_OK,
	      "no frame under a pair");
	memcpy(nonce, head.nonce, FZN_AEAD_NONCE_LEN);
	return len;
}

/* ASKED AND ANSWERED at `now_ms`, neither having said anything under it. */
static void exchange(fzn_node_fresh_row_t *a, fzn_node_fresh_row_t *b, uint64_t now_ms)
{
	uint8_t ask[FZN_SESSION_ONCE_LEN], grant[FZN_NODE_FRESH_GRANT_LEN];

	CHECK(fzn_node_fresh_ask(a, &rng, &agree, ask), "no ask");
	CHECK(fzn_node_fresh_grant(b, ask, &hash, &rng, &agree, now_ms, grant), "an ask not answered");
	CHECK(fzn_node_fresh_granted(a, grant, &hash, &agree, now_ms), "an answer not taken");
}

static void test_an_exchange(void)
{
	fzn_node_fresh_t asks = { NULL, 0 }, asked = { NULL, 0 };
	fzn_node_fresh_row_t *a = fzn_node_fresh_row(&asks, lasting, 1), *b = fzn_node_fresh_row(&asked, lasting, 1);
	fzn_node_fresh_pair_t first, was;
	uint8_t ask[FZN_SESSION_ONCE_LEN], again[FZN_NODE_FRESH_GRANT_LEN], grant[FZN_NODE_FRESH_GRANT_LEN], frame[512], nonce[FZN_AEAD_NONCE_LEN];
	size_t len;

	CHECK(a && b && !fzn_node_fresh_sealing(a), "a row not made, or made with a key");
	CHECK(fzn_node_fresh_ask(a, &rng, &agree, ask) && fzn_node_fresh_ask(a, &rng, &agree, again)
	              && memcmp(ask, again, sizeof(ask)) == 0,
	      "two asks out, and one answer can be to only one");
	CHECK(!blank(a->secret, sizeof(a->secret)), "an ask with no secret behind it");
	CHECK(fzn_node_fresh_grant(b, ask, &hash, &rng, &agree, 1000u, grant)
	              && fzn_node_fresh_grant(b, ask, &hash, &rng, &agree, 1100u, again) && memcmp(grant, again, sizeof(grant)) == 0,
	      "an ask heard again answered with another half");
	CHECK(!fzn_node_fresh_sealing(b), "the asked uses what the asker may not have heard of");
	/* AN ANSWER TO ANOTHER ASK, late: this one's is still to come. */
	grant[FZN_SESSION_ONCE_LEN] ^= 1u;
	CHECK(!fzn_node_fresh_granted(a, grant, &hash, &agree, 1000u) && a->asking, "an answer to another ask taken for this one's");
	grant[FZN_SESSION_ONCE_LEN] ^= 1u;
	CHECK(fzn_node_fresh_granted(a, grant, &hash, &agree, 1000u), "the answer not taken");
	CHECK(!fzn_node_fresh_granted(a, grant, &hash, &agree, 1000u), "an answer taken that nothing asked for");
	CHECK(same(fzn_node_fresh_sealing(a), &b->next), "the two ends came to two pairs");
	CHECK(memcmp(a->now.key, a->now.ckey, FZN_AEAD_KEY_LEN) != 0 && memcmp(a->now.key, lasting, FZN_AEAD_KEY_LEN) != 0,
	      "the two keys are one, or the lasting one");
	CHECK(blank(a->secret, sizeof(a->secret)) && blank(b->secret, sizeof(b->secret)), "a secret outlived its keys");
	first = a->now;

	len = frame_under(&a->now, frame, sizeof(frame), nonce);
	CHECK(same(fzn_node_fresh_of(b, frame, len, &hash), &first), "a frame's pair not found");
	fzn_node_fresh_heard(b, first.ckey, 1200u);
	CHECK(same(fzn_node_fresh_sealing(b), &first) && !b->next.made_ms, "the offered not in use after a frame of it");
	/* THE FIRST ASK, LATE ONCE MORE: as it was answered, and what is in use stays. */
	CHECK(fzn_node_fresh_grant(b, ask, &hash, &rng, &agree, 1300u, again) && memcmp(grant, again, sizeof(grant)) == 0
	              && !b->next.made_ms,
	      "a late ask answered anew");

	exchange(a, b, 5000u);
	CHECK(!same(&a->now, &first) && same(&a->before, &first), "nothing made anew, or the one before gone at once");
	CHECK(same(fzn_node_fresh_pair(a, 0u), &a->now) && same(fzn_node_fresh_pair(a, 1u), &first) && !fzn_node_fresh_pair(a, 2u),
	      "not each pair once");
	len = frame_under(&first, frame, sizeof(frame), nonce);
	CHECK(same(fzn_node_fresh_of(b, frame, len, &hash), &first), "a frame on its way under the one before lost");
	fzn_node_fresh_heard(b, first.ckey, 5100u);
	CHECK(same(fzn_node_fresh_sealing(b), &first), "a frame of the old one put the offered in use");
	len = frame_under(&a->now, frame, sizeof(frame), nonce);
	was = a->now;
	fzn_node_fresh_heard(b, fzn_node_fresh_of(b, frame, len, &hash)->ckey, 5200u);
	CHECK(same(fzn_node_fresh_sealing(b), &was) && same(&b->before, &first), "the second not in use");

	/* A MINUTE, and a day. */
	fzn_node_fresh_age(&asks, 5000u + FZN_NODE_FRESH_BEFORE_MS - 1u, FZN_NODE_FRESH_MOST_MS);
	CHECK(a->before.made_ms, "the one before let go too soon");
	fzn_node_fresh_age(&asks, 5000u + FZN_NODE_FRESH_BEFORE_MS, FZN_NODE_FRESH_MOST_MS);
	CHECK(blank((const uint8_t *)&a->before, sizeof(a->before)) && a->now.made_ms, "the one before kept past its minute");
	fzn_node_fresh_age(&asks, 5000u + FZN_NODE_FRESH_MOST_MS, FZN_NODE_FRESH_MOST_MS);
	CHECK(!fzn_node_fresh_row(&asks, lasting, 0), "a key a day old kept");
	fzn_node_fresh_release(&asks);
	fzn_node_fresh_release(&asked);
}

static void test_refused(void)
{
	static const uint8_t none[FZN_SESSION_ONCE_LEN];
	fzn_node_fresh_t t = { NULL, 0 };
	fzn_node_fresh_row_t *row = fzn_node_fresh_row(&t, lasting, 1);
	uint8_t once[FZN_NODE_FRESH_GRANT_LEN], nothing[FZN_NODE_FRESH_GRANT_LEN] = { 0 };

	CHECK(!fzn_node_fresh_grant(row, none, &hash, &rng, &agree, 1u, once) && !fzn_node_fresh_pair(row, 0u),
	      "a half that agrees on nothing taken");
	CHECK(blank(row->secret, sizeof(row->secret)), "a refused ask left a secret");
	CHECK(fzn_node_fresh_ask(row, &rng, &agree, once)
	              && (memcpy(nothing + FZN_SESSION_ONCE_LEN, once, FZN_SESSION_ONCE_LEN), !fzn_node_fresh_granted(row, nothing, &hash, &agree, 1u))
	              && !fzn_node_fresh_pair(row, 0u) && !row->asking && blank(row->secret, sizeof(row->secret)),
	      "an answer that agrees on nothing taken");
	fzn_node_fresh_release(&t);
}

static void test_what_could_not_be_opened(void)
{
	fzn_node_fresh_t asks = { NULL, 0 }, asked = { NULL, 0 };
	fzn_node_fresh_row_t *a = fzn_node_fresh_row(&asks, lasting, 1), *b = fzn_node_fresh_row(&asked, lasting, 1);
	uint8_t nonce[FZN_AEAD_NONCE_LEN], other[FZN_AEAD_NONCE_LEN];
	size_t i;

	exchange(a, b, 1000u);
	memset(nonce, 1, sizeof(nonce));
	memset(other, 2, sizeof(other));
	fzn_node_fresh_sent(a, nonce, 1000u);
	CHECK(!fzn_node_fresh_unopened(a, other) && fzn_node_fresh_sealing(a), "a frame never sent believed");
	for (i = 1u; i < FZN_NODE_FRESH_SENT; i++)
		fzn_node_fresh_sent(a, other, 1000u);
	CHECK(fzn_node_fresh_unopened(a, nonce), "one of the last sent not believed");
	/* ANYBODY BETWEEN THE TWO can have the asked say it, by a copy of the frame spoilt. */
	CHECK(fzn_node_fresh_sealing(a) != NULL, "a word that a frame did not open put the two back on the lasting key");
	/* THE SAME WORD PLAYED BACK, once the two have another. */
	exchange(a, b, 2000u);
	CHECK(!fzn_node_fresh_unopened(a, nonce) && fzn_node_fresh_sealing(a), "an old word believed again");
	fzn_node_fresh_sent(a, nonce, 2000u);
	for (i = 0; i < FZN_NODE_FRESH_SENT; i++)
		fzn_node_fresh_sent(a, other, 2000u);
	CHECK(!fzn_node_fresh_unopened(a, nonce), "a frame long sent believed");
	/* SILENT SINCE THE FIRST of what went unanswered, and let go whole. */
	a->silent_ms = 0;
	fzn_node_fresh_sent(a, nonce, 3000u);
	fzn_node_fresh_sent(a, other, 4000u);
	CHECK(a->silent_ms == 3000u, "silent since the last sent and not the first");
	fzn_node_fresh_drop(a);
	CHECK(!fzn_node_fresh_pair(a, 0u) && !a->silent_ms && !fzn_node_fresh_unopened(a, nonce), "keys let go still there");
	fzn_node_fresh_release(&asks);
	fzn_node_fresh_release(&asked);
}

/* MANY ROWS WITH THE SAME FIRST BYTES, every other one let go: the rest still found. */
static void test_found_beside_what_is_let_go(void)
{
	fzn_node_fresh_t t = { NULL, 0 };
	uint8_t key[FZN_AEAD_KEY_LEN] = { 0 };
	unsigned i, found = 0, gone = 0;

	for (i = 0; i < 200u; i++) {
		fzn_node_fresh_row_t *row;

		key[20] = (uint8_t)i;
		row = fzn_node_fresh_row(&t, key, 1);
		CHECK(row && !row->now.made_ms, "a row not made, or another's");
		if (row)
			row->now.made_ms = i % 2u ? 1000u : 1u;
	}
	fzn_node_fresh_age(&t, 1000u, 999u);
	for (i = 0; i < 200u; i++) {
		key[20] = (uint8_t)i;
		found += i % 2u && fzn_node_fresh_row(&t, key, 0);
		gone += !(i % 2u) && !fzn_node_fresh_row(&t, key, 0);
	}
	CHECK(found == 100u && gone == 100u, "a row not found beside one let go");
	fzn_node_fresh_release(&t);
}

int main(void)
{
	fzn_hash_monocypher_init(&hash);
	fzn_random_system_init(&rng);
	fzn_aead_monocypher_init(&aead);
	fzn_agree_monocypher_init(&agree);
	memset(lasting, 0x5a, sizeof(lasting));
	test_an_exchange();
	test_refused();
	test_what_could_not_be_opened();
	test_found_beside_what_is_let_go();
	printf("fresh_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
