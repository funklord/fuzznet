/* Two in a call who share no keys, sec 2391: node/call_link.h. */
#include <stdio.h>
#include <string.h>

#include "../../session/aead_monocypher.h"
#include "../../session/agree_monocypher.h"
#include "../../session/hash_monocypher.h"
#include "../call_link.h"

static int checks, failures;
#define CHECK(cond, ...) \
	do { \
		checks++; \
		if (!(cond)) { \
			failures++; \
			fprintf(stderr, "%s:%d: ", __FILE__, __LINE__); \
			fprintf(stderr, __VA_ARGS__); \
			fputc('\n', stderr); \
		} \
	} while (0)

/* EVERY BYTE DRAWN ANOTHER, and the same each run. */
static int counted(void *ctx, uint8_t *out, size_t len)
{
	uint32_t *n = ctx;

	for (; len--; (*n)++)
		*out++ = (uint8_t)(*n * 167u + 13u + (*n >> 8));
	return 1;
}

static const uint8_t CALL[FZN_LIVE_CALL_LEN] = { 1, 2, 3, 4, 5, 6, 7, 8 }, OTHER[FZN_LIVE_CALL_LEN] = { 1, 2, 3, 4, 5, 6, 7, 9 };
static uint32_t drawn;
static const fzn_random_ops_t RNG = { counted, &drawn };
static fzn_hash_ops_t hash;
static fzn_agree_ops_t agree;
static fzn_aead_ops_t aead;
static uint8_t fay[FZN_PUBKEY_LEN], gus[FZN_PUBKEY_LEN];

/* ONE WORD FROM `a` TO `b`, and what opening it there said. */
static fzn_session_frame_err_t says(fzn_call_link_t *a, fzn_call_link_t *b, const char *word, uint8_t *frame, size_t *len)
{
	fzn_session_opened_t got;
	uint8_t copy[FZN_SESSION_FRAME_MAX];
	fzn_session_frame_err_t e;

	if (word && fzn_session_frame_seal(&a->end, 0u, 0u, (const uint8_t *)word, strlen(word), frame, FZN_SESSION_FRAME_MAX, len, &aead)
	                    != FZN_SESSION_FRAME_OK)
		return FZN_SESSION_FRAME_ERR_AEAD;
	memcpy(copy, frame, *len);
	e = fzn_session_frame_open(&b->end, copy, *len, &aead, &got);
	if (e == FZN_SESSION_FRAME_OK && word && (got.payload_len != strlen(word) || memcmp(got.payload, word, got.payload_len) != 0))
		return FZN_SESSION_FRAME_ERR_TAG;
	return e;
}

static void test_made(void)
{
	fzn_call_link_t a, b, c, old;
	uint8_t frame[FZN_SESSION_FRAME_MAX], low[FZN_CALL_LINK_HALF_LEN];
	size_t len = 0;
	uint32_t sent;
	unsigned i;

	CHECK(fzn_call_link_begin(&a, CALL, gus, &RNG, &agree) && fzn_call_link_begin(&b, CALL, fay, &RNG, &agree), "no half was drawn");
	CHECK(!a.up && memcmp(a.mine, b.mine, sizeof(a.mine)) != 0, "two drew one half, or one is up with no other");
	CHECK(fzn_call_link_take(&a, fay, b.mine, &hash, &agree) == 1 && fzn_call_link_take(&b, gus, a.mine, &hash, &agree) == 1 && a.up && b.up,
	      "a link was not made of two halves");
	CHECK(says(&a, &b, "one way", frame, &len) == FZN_SESSION_FRAME_OK && says(&b, &a, "and back", frame, &len) == FZN_SESSION_FRAME_OK,
	      "the two do not read each other");
	CHECK(says(&b, &a, NULL, frame, &len) != FZN_SESSION_FRAME_OK, "a frame was heard twice");

	/* THE SAME HALF AGAIN, as it is said until it is answered, changes nothing. */
	CHECK(fzn_call_link_take(&a, fay, b.mine, &hash, &agree) == 0 && says(&a, &b, "on", frame, &len) == FZN_SESSION_FRAME_OK,
	      "a half said again made the link anew");

	/* WHO PASSED THEM ON knows both halves and neither secret. */
	c = a;
	memset(c.secret, 0x55, sizeof(c.secret));
	c.up = 0;
	c.n_taken = 0;
	CHECK(fzn_call_link_take(&c, fay, b.mine, &hash, &agree) == 1, "a link was not made of two halves and another's secret");
	(void)says(&b, &a, "between the two", frame, &len);
	CHECK(says(&b, &c, NULL, frame, &len) != FZN_SESSION_FRAME_OK, "who passed the halves on reads what is said");

	/* THE OTHER STARTED AGAIN: another half, a link again, and the count goes on. */
	sent = a.end.sent;
	old = b;
	CHECK(fzn_call_link_begin(&b, CALL, fay, &RNG, &agree) && fzn_call_link_take(&a, fay, b.mine, &hash, &agree) == 1
	              && fzn_call_link_take(&b, gus, a.mine, &hash, &agree) == 1,
	      "the other's new half was not taken");
	CHECK(a.end.sent == sent && sent, "a link made anew counts from 0");
	CHECK(says(&a, &b, "again", frame, &len) == FZN_SESSION_FRAME_OK, "the two do not read each other again");
	/* AND NOT BACK TO THE HALF BEFORE: what was said under it could be played again. */
	CHECK(fzn_call_link_take(&a, fay, old.mine, &hash, &agree) == -1 && memcmp(a.theirs, b.mine, sizeof(a.theirs)) == 0,
	      "a half left for another was taken a second time, and all said under it is heard again");
	CHECK(says(&a, &b, "still", frame, &len) == FZN_SESSION_FRAME_OK, "a half that was refused undid the link");
	/* NOR ONE AFTER ANOTHER WITHOUT END, as each has to be remembered. */
	for (i = 2u; i < FZN_CALL_LINK_HALVES; i++)
		CHECK(fzn_call_link_begin(&b, CALL, fay, &RNG, &agree) && fzn_call_link_take(&a, fay, b.mine, &hash, &agree) == 1,
		      "half %u of a call was not taken", i + 1u);
	CHECK(fzn_call_link_begin(&old, CALL, fay, &RNG, &agree) && fzn_call_link_take(&a, fay, old.mine, &hash, &agree) == -1,
	      "more halves were taken than are remembered");

	/* ONE OF ANOTHER CALL, and keys that are none. */
	CHECK(fzn_call_link_begin(&c, OTHER, fay, &RNG, &agree), "no half was drawn");
	memcpy(c.mine, b.mine, sizeof(c.mine));
	memcpy(c.secret, b.secret, sizeof(c.secret));
	(void)fzn_call_link_begin(&b, CALL, fay, &RNG, &agree);
	memcpy(b.mine, c.mine, sizeof(b.mine));
	memcpy(b.secret, c.secret, sizeof(b.secret));
	(void)fzn_call_link_begin(&a, CALL, gus, &RNG, &agree);
	(void)fzn_call_link_take(&a, fay, b.mine, &hash, &agree);
	(void)fzn_call_link_take(&b, gus, a.mine, &hash, &agree);
	(void)fzn_call_link_take(&c, gus, a.mine, &hash, &agree);
	(void)says(&a, &b, "this call", frame, &len);
	CHECK(says(&a, &c, NULL, frame, &len) != FZN_SESSION_FRAME_OK, "one call's keys are another's");
	memset(low, 0, sizeof(low));
	CHECK(fzn_call_link_take(&a, fay, low, &hash, &agree) == -1, "a key everybody knows the answer to was taken");
	CHECK(fzn_call_link_take(&a, gus, b.mine, &hash, &agree) == -1, "a link to oneself was made");
}

static void test_takes(void)
{
	static const fzn_live_kind_t IS[] = { FZN_LIVE_ANSWER, FZN_LIVE_HANGUP, FZN_LIVE_FRAME, FZN_LIVE_HERE, FZN_LIVE_CARRIED, FZN_LIVE_VOUCH };
	fzn_call_link_t l;
	fzn_live_word_t w;
	size_t i;

	memset(&l, 0, sizeof(l));
	memset(&w, 0, sizeof(w));
	memcpy(l.call, CALL, sizeof(CALL));
	for (i = 0; i < sizeof(IS) / sizeof(IS[0]); i++) {
		w.kind = IS[i];
		memcpy(w.call, CALL, sizeof(CALL));
		CHECK(fzn_call_link_takes(&l, &w), "a word of the call, kind %d, is not taken", (int)IS[i]);
		memcpy(w.call, OTHER, sizeof(OTHER));
		CHECK(!fzn_call_link_takes(&l, &w), "a word of another call, kind %d, is taken", (int)IS[i]);
	}
	w.kind = FZN_LIVE_RING;
	memcpy(w.call, CALL, sizeof(CALL));
	CHECK(!fzn_call_link_takes(&l, &w), "one who is no contact rings");
	CHECK(fzn_call_link_tells(1, 1) && !fzn_call_link_tells(1, 0) && !fzn_call_link_tells(0, 1) && !fzn_call_link_tells(0, 0),
	      "where one is was told without both letting it");
}

int main(void)
{
	fzn_hash_monocypher_init(&hash);
	fzn_agree_monocypher_init(&agree);
	fzn_aead_monocypher_init(&aead);
	memset(fay, 0x11, sizeof(fay));
	memset(gus, 0x22, sizeof(gus));
	test_made();
	test_takes();
	printf("call_link_test: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
