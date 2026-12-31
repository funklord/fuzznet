/* The record store's delta: record/store_held.h. */

#include "../store_held.h"
#include "../../node/journal.h"

#include <stdio.h>
#include <string.h>

static int failures, checks;

#define CHECK(c, what)                                                      \
	do {                                                                    \
		checks++;                                                           \
		if (!(c)) {                                                         \
			failures++;                                                     \
			fprintf(stderr, "  FAIL held_test.c:%d: %s\n", __LINE__, what); \
		}                                                                   \
	} while (0)

static int refusing, refuse_after = -1, puts_seen, cut_asked;
static uint32_t refuse_stream; /* 0 for none */
static uint64_t written[64];
static size_t n_written;

static int b_put(void *ctx, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq,
                 const uint8_t *bytes, size_t len)
{
	(void)ctx;
	(void)issuer;
	(void)bytes;
	(void)len;
	puts_seen++;
	if (refusing || refuse_after == 0 || (refuse_stream && stream == refuse_stream))
		return 0;
	if (refuse_after > 0)
		refuse_after--;
	written[n_written++] = seq;
	return 1;
}

static int b_get(void *ctx, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq,
                 uint8_t *out, size_t cap, size_t *len_out, int *found_out)
{
	(void)ctx;
	(void)issuer;
	(void)stream;
	(void)seq;
	(void)out;
	(void)cap;
	(void)len_out;
	*found_out = 0;
	return 0;
}

static int b_cut(void *ctx, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint64_t from,
                 uint64_t below)
{
	(void)ctx;
	(void)issuer;
	(void)stream;
	(void)from;
	(void)below;
	cut_asked++;
	return 1;
}

static const fzn_record_store_ops_t BASE = { b_put, b_get, NULL, b_cut };

int main(void)
{
	static fzn_record_held_t h;
	uint8_t issuer[FZN_PUBKEY_LEN], out[64];
	size_t len = 0;
	int found = 0;

	memset(issuer, 0x41, sizeof(issuer));
	CHECK(FZN_RECORD_HELD_KEPT_STREAM == FZN_NODE_JOURNAL_STREAM, "the kept stream moved");
	fzn_record_held_init(&h, &BASE, 10u);

	CHECK(h.ops.put(h.ops.ctx, issuer, 1u, 1u, (const uint8_t *)"a", 1u) && h.rows == 0u,
	      "a working store's record was held");
	refusing = 1;
	puts_seen = 0;
	CHECK(h.ops.put(h.ops.ctx, issuer, 1u, 2u, (const uint8_t *)"two", 3u), "a refused record was not held");
	CHECK(h.ops.put(h.ops.ctx, issuer, 1u, 3u, (const uint8_t *)"three", 5u) && puts_seen == 1,
	      "the store was asked again after it refused");
	CHECK(h.ops.put(h.ops.ctx, issuer, 1u, 3u, (const uint8_t *)"three", 5u) && h.rows == 2u,
	      "a record put twice was held twice");
	CHECK(h.ops.get(h.ops.ctx, issuer, 1u, 2u, out, sizeof(out), &len, &found) && found && len == 3u
	              && memcmp(out, "two", 3u) == 0,
	      "a held record did not read");
	found = 1;
	CHECK(!h.ops.get(h.ops.ctx, issuer, 1u, 9u, out, sizeof(out), &len, &found) && !found,
	      "a record held nowhere read");

	/* THE BUDGET: the journal's stream stays, another's oldest goes. */
	CHECK(h.ops.put(h.ops.ctx, issuer, 4u, 1u, (const uint8_t *)"cc", 2u), "fixture: another stream");
	CHECK(!h.ops.put(h.ops.ctx, issuer, 4u, 2u, (const uint8_t *)"dddd", 4u) && h.refused == 1u
	              && h.dropped == 1u,
	      "a stream's record past the budget was taken, or shed none of its own");
	CHECK(h.ops.put(h.ops.ctx, issuer, 1u, 4u, (const uint8_t *)"a journal record past the budget", 32u),
	      "the journal's record was refused for want of budget");
	CHECK(h.ops.get(h.ops.ctx, issuer, 1u, 2u, out, sizeof(out), &len, &found) && found,
	      "the journal's record was shed");

	/* A CUT reaches what is held. */
	CHECK(h.ops.cut(h.ops.ctx, issuer, 1u, 2u, 3u) && cut_asked == 1, "a cut did not reach the store");
	found = 1;
	CHECK(!h.ops.get(h.ops.ctx, issuer, 1u, 2u, out, sizeof(out), &len, &found) && !found,
	      "a cut record still read");

	/* FLUSHED IN ORDER, stopping at a refusal. */
	refusing = 0;
	refuse_after = 1;
	n_written = 0;
	CHECK(fzn_record_held_flush(&h) == 1u && h.stuck, "a flush went past a refusal");
	CHECK(written[0] == 3u, "not the oldest went first");
	refuse_after = -1;
	(void)fzn_record_held_flush(&h);
	CHECK(h.rows == 0u && !h.stuck, "a flush left rows");

	/* ONE STREAM'S FILE THAT WILL NOT OPEN, sec 2219: the others' records go. */
	refuse_stream = 4u;
	n_written = 0;
	CHECK(h.ops.put(h.ops.ctx, issuer, 4u, 1u, (const uint8_t *)"a", 1u)
	              && h.ops.put(h.ops.ctx, issuer, 4u, 2u, (const uint8_t *)"b", 1u)
	              && h.ops.put(h.ops.ctx, issuer, 1u, 7u, (const uint8_t *)"c", 1u)
	              && h.ops.put(h.ops.ctx, issuer, 1u, 8u, (const uint8_t *)"d", 1u) && h.rows == 4u,
	      "fixture: two of a stream refused for good, and two of another");
	puts_seen = 0;
	CHECK(fzn_record_held_flush(&h) == 2u && n_written == 2u && written[0] == 7u && written[1] == 8u && h.rows == 2u,
	      "one stream refused kept another's records from the disk");
	CHECK(puts_seen == 3 && h.stuck, "a refused stream was asked twice, or the refusal forgotten");
	refuse_stream = 0;
	CHECK(fzn_record_held_flush(&h) == 2u && written[2] == 1u && written[3] == 2u && !h.stuck, "the rest did not go");
	/* A DISK THAT TAKES NOTHING is asked for some streams, not for each. */
	refusing = 1;
	h.budget = 1000u;
	for (len = 0; len < 40u; len++)
		(void)h.ops.put(h.ops.ctx, issuer, 10u + (uint32_t)len, 1u, (const uint8_t *)"e", 1u);
	puts_seen = 0;
	CHECK(fzn_record_held_flush(&h) == 0u && puts_seen == (int)FZN_RECORD_HELD_REFUSALS && h.rows == 40u,
	      "a disk that takes nothing was asked once a stream");
	fzn_record_held_free(&h);

	printf("held_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
