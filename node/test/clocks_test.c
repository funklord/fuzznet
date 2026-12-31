/* node/clocks.h, sec 717: a row a peer whose clock disagrees, refreshed
 * and turned, forgotten after its keeping, grown on ROOM, and `list clock`
 * paging every row once, with the refusals. */
#include "../clocks.h"
#include "../../session/hash_monocypher.h"
#include "../clocks_binary.h"
#include "../../wire/status.h"

#include <stdio.h>
#include <string.h>

static int failures;
static int checks;

static void check_at(int ok, int line, const char *what)
{
	checks++;
	if (!ok) {
		failures++;
		printf("  FAIL clocks_test.c:%d: %s\n", line, what);
	}
}

#define CHECK(cond, what) check_at((cond) ? 1 : 0, __LINE__, (what))

static char reply[FZN_REPLY_MAX];

static void key(uint8_t k[FZN_PUBKEY_LEN], uint8_t seed)
{
	memset(k, seed, FZN_PUBKEY_LEN);
}

static size_t listed(fzn_node_clocks_t *c, fzn_origin_t origin, const char *arg, uint64_t now)
{
	fzn_request_t req;

	memset(&req, 0, sizeof(req));
	req.parsed = FZN_VERB_LIST;
	req.arg = (const uint8_t *)arg;
	req.arg_len = strlen(arg);
	memset(reply, 0, sizeof(reply));
	return fzn_node_clocks_local(c, origin, &req, now, reply, sizeof(reply));
}

/* ROWS: new, refreshed, turned, forgotten; ROOM, and grown. */
static void test_the_rows(void)
{
	static fzn_node_clock_t small[1], big[4];
	fzn_node_clocks_t c;
	uint8_t a[FZN_PUBKEY_LEN], b[FZN_PUBKEY_LEN];

	key(a, 0xaa);
	key(b, 0xbb);
	fzn_node_clocks_init(&c, small, 1);
	CHECK(fzn_node_clocks_note(&c, a, 0, 400, 1000) == FZN_NODE_CLOCKS_NEW && c.used == 1u,
	      "a first refusal is not a new row");
	CHECK(fzn_node_clocks_note(&c, a, 0, 420, 1010) == FZN_NODE_CLOCKS_OK && c.used == 1u
	              && c.rows[0].seconds == 420u && c.rows[0].at == 1010u,
	      "the same peer the same way did not refresh its row");
	CHECK(fzn_node_clocks_note(&c, a, 1, 30, 1020) == FZN_NODE_CLOCKS_NEW && c.rows[0].ahead,
	      "a peer turned the other way is not said as new");
	CHECK(fzn_node_clocks_note(&c, b, 1, 90, 1030) == FZN_NODE_CLOCKS_ROOM && c.used == 1u,
	      "a second peer in a table of one was not ROOM");
	CHECK(fzn_node_clocks_use(&c, big, 4) && c.used == 1u
	              && memcmp(c.rows[0].peer, a, FZN_PUBKEY_LEN) == 0
	              && fzn_node_clocks_note(&c, b, 1, 90, 1030) == FZN_NODE_CLOCKS_NEW
	              && c.used == 2u,
	      "the move did not keep the row, or the second peer was not taken after it");
	CHECK(!fzn_node_clocks_use(&c, small, 1), "a move onto less than is held was taken");
	CHECK(fzn_node_clocks_note(&c, b, 1, 95, 1020 + FZN_NODE_CLOCKS_KEEP_S) == FZN_NODE_CLOCKS_OK
	              && c.used == 1u && memcmp(c.rows[0].peer, b, FZN_PUBKEY_LEN) == 0,
	      "a row past its keeping was not forgotten, or the one still kept was");
}

/* THE VERB: the rows in full, every one once over pages, the refusals. */
static void test_the_verb(void)
{
	static fzn_node_clock_t rows[40];
	static char seen[40];
	fzn_node_clocks_t c;
	uint8_t k[FZN_PUBKEY_LEN];
	size_t i, from = 0, total = 0, f = 0, pages = 0;
	char arg[32], want[200];

	fzn_node_clocks_init(&c, rows, 40);
	CHECK(listed(&c, FZN_ORIGIN_SAME_USER, "clock", 2000) > 0 && strcmp(reply, "ok 0 0\n") == 0,
	      "no rows is not ok 0 0");
	key(k, 0x11);
	(void)fzn_node_clocks_note(&c, k, 0, 412, 2000);
	snprintf(want, sizeof(want), "ok 1 0 %s,behind,412,2000\n",
	         "1111111111111111111111111111111111111111111111111111111111111111");
	CHECK(listed(&c, FZN_ORIGIN_SAME_USER, "clock", 2001) > 0 && strcmp(reply, want) == 0,
	      "a row is not its key in full, its direction, seconds and when");
	for (i = 1; i < 40; i++) {
		key(k, (uint8_t)(0x20 + i));
		(void)fzn_node_clocks_note(&c, k, (int)(i & 1u), i, 2000);
	}
	memset(seen, 0, sizeof(seen));
	for (;;) {
		char *at, *row;
		size_t got = 0;

		snprintf(arg, sizeof(arg), from ? "clock %zu" : "clock", from);
		if (!listed(&c, FZN_ORIGIN_SAME_USER, arg, 2001) || strlen(reply) >= sizeof(reply) - 1u
		    || sscanf(reply, "ok %zu %zu", &total, &f) != 2 || f != from)
			break;
		pages++;
		at = strchr(strchr(strchr(reply, ' ') + 1, ' ') + 1, ' ');
		for (row = at; row && *row == ' '; row = strchr(row + 1, ' ')) {
			unsigned v = 0;

			if (sscanf(row + 1, "%2x", &v) == 1) {
				size_t idx = v == 0x11u ? 0u : v - 0x20u;

				if (idx < 40u)
					seen[idx]++;
			}
			got++;
		}
		if (!got)
			break;
		from += got;
		if (pages > 40u)
			break;
	}
	for (i = 0; i < 40u && seen[i] == 1; i++)
		;
	CHECK(total == 40u && i == 40u && pages > 1u,
	      "over the pages, not every row once, or all in one reply");
	CHECK(listed(&c, FZN_ORIGIN_LOCAL, "clock", 2001) > 0 && strncmp(reply, "denied", 6u) == 0,
	      "another local user read the clocks");
	CHECK(listed(&c, FZN_ORIGIN_SAME_USER, "clock x", 2001) > 0
	              && strncmp(reply, "malformed", 9u) == 0,
	      "a malformed list clock was answered");
	CHECK(listed(NULL, FZN_ORIGIN_SAME_USER, "clock", 2001) > 0
	              && strncmp(reply, "error", 5u) == 0,
	      "a node keeping no clocks did not say so");
	CHECK(listed(&c, FZN_ORIGIN_SAME_USER, "clocks", 2001) == 0
	              && listed(&c, FZN_ORIGIN_SAME_USER, "contact", 2001) == 0,
	      "another subject was answered as list clock");
	CHECK(listed(&c, FZN_ORIGIN_SAME_USER, "clock", 2000 + FZN_NODE_CLOCKS_KEEP_S) > 0
	              && strcmp(reply, "ok 0 0\n") == 0,
	      "rows past their keeping are still listed");
}

/* THE PROBE, sec 719: an ask and its answer round trip; an answer to
 * another nonce, or bent, is not taken; the offset is the peer's time less
 * the midpoint, either sign. */
static void test_the_probe(void)
{
	uint8_t nonce[FZN_NODE_TIME_NONCE_LEN], other[FZN_NODE_TIME_NONCE_LEN];
	uint8_t ask[FZN_NODE_TIME_ASK_LEN], answer[FZN_NODE_TIME_ANSWER_LEN];
	int64_t offset = 0;
	uint64_t rtt = 0;
	size_t a, n;

	memset(nonce, 0x5c, sizeof(nonce));
	memset(other, 0x5d, sizeof(other));
	a = fzn_node_time_ask(nonce, ask, sizeof(ask));
	CHECK(a == FZN_NODE_TIME_ASK_LEN && fzn_node_time_is_ask(ask, a)
	              && !fzn_node_time_is_ask(ask, a - 1u),
	      "an ask is not one, or one cut short still is");
	n = fzn_node_time_answer(ask, a, 1000900000u, answer, sizeof(answer));
	CHECK(n == FZN_NODE_TIME_ANSWER_LEN
	              && fzn_node_time_take(answer, n, nonce, 1000000000u, 1000000020u, &offset, &rtt)
	              && offset == 899990 && rtt == 20u,
	      "a peer 900 s ahead, asked at 0 and answered at 20 ms, is not +899990 with 20");
	CHECK(fzn_node_time_take(answer, n, nonce, 1001800000u, 1001800010u, &offset, &rtt)
	              && offset == -900005 && rtt == 10u,
	      "a peer behind is not a negative offset");
	CHECK(!fzn_node_time_take(answer, n, other, 1000000000u, 1000000020u, &offset, &rtt),
	      "an answer to another nonce was taken");
	n = fzn_node_time_answer(ask, a, UINT64_MAX, answer, sizeof(answer));
	CHECK(!fzn_node_time_take(answer, n, nonce, 1000000000u, 1000000020u, &offset, &rtt),
	      "a time no clock keeps was taken, an offset past the signed range");
	n = fzn_node_time_answer(ask, a, 1000000010u + FZN_NODE_TIME_SPAN_MS, answer, sizeof(answer));
	CHECK(fzn_node_time_take(answer, n, nonce, 1000000000u, 1000000020u, &offset, &rtt)
	              && offset == (int64_t)FZN_NODE_TIME_SPAN_MS,
	      "a clock at the span's edge was not measured");
	answer[1] ^= 1u;
	CHECK(!fzn_node_time_take(answer, n, nonce, 1000000000u, 1000000020u, &offset, &rtt),
	      "an answer of another type was taken");
	CHECK(!fzn_node_time_take(answer, n, nonce, 20u, 10u, &offset, &rtt)
	              && fzn_node_time_answer(ask, a - 1u, 1u, answer, sizeof(answer)) == 0
	              && fzn_node_time_answer(ask, a, 1u, answer, n - 1u) == 0,
	      "a reply before its ask, a bad ask, or no room was answered");
}

/* OFFSETS: the filter takes the least round trip; rows forgotten; ROOM and
 * grown; `list offset` paged, signed, with the refusals. */
static void test_the_offsets(void)
{
	static fzn_node_offset_t small[1], big[64];
	fzn_node_offsets_t o;
	uint8_t a[FZN_PUBKEY_LEN], b[FZN_PUBKEY_LEN];
	int64_t off = 0;
	uint64_t rtt = 0;
	char want[200];
	size_t i;
	fzn_request_t req;

	key(a, 0xa1);
	key(b, 0xb2);
	fzn_node_offsets_init(&o, small, 1);
	CHECK(!fzn_node_offsets_of(&o, a, &off, &rtt) && fzn_node_offsets_at(&o, a) == 0u,
	      "a peer never sampled has an offset");
	CHECK(fzn_node_offsets_note(&o, a, 1, 5000, 40, 100) == FZN_NODE_CLOCKS_NEW
	              && fzn_node_offsets_note(&o, a, 1, 4990, 4, 101) == FZN_NODE_CLOCKS_OK
	              && fzn_node_offsets_note(&o, a, 1, 7000, 90, 102) == FZN_NODE_CLOCKS_OK
	              && fzn_node_offsets_of(&o, a, &off, &rtt) && off == 4990 && rtt == 4u
	              && fzn_node_offsets_at(&o, a) == 102u,
	      "the filter did not keep the sample of least round trip");
	for (i = 0; i < FZN_NODE_OFFSET_SAMPLES; i++)
		(void)fzn_node_offsets_note(&o, a, 1, 6000 + (int64_t)i, 50, 103);
	CHECK(fzn_node_offsets_of(&o, a, &off, &rtt) && off == 6007 && rtt == 50u,
	      "samples past the window were not let go, or of equals not the newest kept");
	/* ITS CLOCK MOVED, two hours on and back: what it says now, whatever the trip took. */
	(void)fzn_node_offsets_note(&o, a, 1, 7206007, 900, 103);
	CHECK(fzn_node_offsets_of(&o, a, &off, &rtt) && off == 7206007 && rtt == 900u,
	      "a clock that was moved is gone by as it read before");
	fzn_node_offsets_missed(&o, a);
	CHECK(!fzn_node_offsets_with_others(&o, a), "a clock not answered for is asked with other things again");
	(void)fzn_node_offsets_note(&o, a, 1, 6007, 50, 103);
	CHECK(fzn_node_offsets_of(&o, a, &off, &rtt) && off == 6007 && rtt == 50u && fzn_node_offsets_with_others(&o, a),
	      "a clock put right is gone by as it read while wrong, or not asked with other things again");
	CHECK(fzn_node_offsets_note(&o, b, 1, -2000, 3, 104) == FZN_NODE_CLOCKS_ROOM,
	      "a second peer in a table of one was not ROOM");
	CHECK(fzn_node_offsets_use(&o, big, 64)
	              && fzn_node_offsets_note(&o, b, 1, -2000, 3, 104) == FZN_NODE_CLOCKS_NEW,
	      "grown, the second peer was not taken");
	memset(&req, 0, sizeof(req));
	req.parsed = FZN_VERB_LIST;
	req.arg = (const uint8_t *)"offset";
	req.arg_len = 6u;
	snprintf(want, sizeof(want), "ok 2 0 %s,6007,50,103 %s,-2000,3,104\n",
	         "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
	         "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2");
	CHECK(fzn_node_offsets_local(&o, FZN_ORIGIN_SAME_USER, &req, 105, reply, sizeof(reply)) > 0
	              && strcmp(reply, want) == 0,
	      "list offset is not each peer, its offset signed, its round trip and when");
	CHECK(fzn_node_offsets_local(&o, FZN_ORIGIN_LOCAL, &req, 105, reply, sizeof(reply)) > 0
	              && strncmp(reply, "denied", 6u) == 0,
	      "another local user read the offsets");
	CHECK(fzn_node_offsets_local(&o, FZN_ORIGIN_SAME_USER, &req, 103 + FZN_NODE_CLOCKS_KEEP_S,
	                             reply, sizeof(reply)) > 0
	              && strncmp(reply, "ok 1 0 b2", 9u) == 0,
	      "a peer not sampled within the keeping is still listed");
}

/* ESTATE TIME, sec 719 stage 2: the median of this node's zero and its
 * estate devices' offsets; unsure under two others; a contact counts for
 * nothing; the holder's minute; and `get clock`. */
static void test_estate_time(void)
{
	static fzn_node_offset_t rows[8];
	fzn_node_offsets_t o;
	uint8_t k[FZN_PUBKEY_LEN];
	int64_t off = 0;
	size_t devices = 9;
	fzn_request_t req;

	fzn_node_offsets_init(&o, rows, 8);
	CHECK(fzn_node_clock_estate(&o, 100, &off, &devices) == FZN_NODE_CLOCK_UNSURE
	              && off == 0 && devices == 0u,
	      "a node with nothing measured is not unsure at zero");
	key(k, 0x01);
	(void)fzn_node_offsets_note(&o, k, 1, 900000, 5, 100);
	CHECK(fzn_node_clock_estate(&o, 100, &off, &devices) == FZN_NODE_CLOCK_UNSURE
	              && devices == 1u && off == 450000,
	      "one other device alone was not unsure, or the median of two not their mean");
	key(k, 0x02);
	(void)fzn_node_offsets_note(&o, k, 1, 899000, 5, 100);
	CHECK(fzn_node_clock_estate(&o, 100, &off, &devices) == FZN_NODE_CLOCK_WRONG
	              && devices == 2u && off == 899000,
	      "two devices 900 s ahead of this one did not make its clock wrong, at their median");
	key(k, 0x03);
	(void)fzn_node_offsets_note(&o, k, 0, -5000000, 5, 100);
	key(k, 0x04);
	(void)fzn_node_offsets_note(&o, k, 0, -5000000, 5, 100);
	CHECK(fzn_node_clock_estate(&o, 100, &off, &devices) == FZN_NODE_CLOCK_WRONG
	              && devices == 2u && off == 899000,
	      "a contact's clock moved estate time");
	key(k, 0x05);
	(void)fzn_node_offsets_note(&o, k, 1, 10, 5, 100);
	key(k, 0x06);
	(void)fzn_node_offsets_note(&o, k, 1, -20, 5, 100);
	CHECK(fzn_node_clock_estate(&o, 100, &off, &devices) == FZN_NODE_CLOCK_RIGHT
	              && devices == 4u && off == 10,
	      "with two devices agreeing and two 900 s ahead, this one is not right at the median, 10");
	fzn_node_offsets_init(&o, rows, 8);
	key(k, 0x07);
	(void)fzn_node_offsets_note(&o, k, 1, FZN_NODE_CLOCK_WRONG_MS, 5, 100);
	key(k, 0x08);
	(void)fzn_node_offsets_note(&o, k, 1, FZN_NODE_CLOCK_WRONG_MS, 5, 100);
	CHECK(fzn_node_clock_estate(&o, 100, &off, &devices) == FZN_NODE_CLOCK_RIGHT,
	      "a clock exactly a minute off was called wrong");
	fzn_node_offsets_init(&o, rows, 8);
	for (k[0] = 0x09; k[0] < 0x0c; k[0]++)
		(void)fzn_node_offsets_note(&o, k, 1, FZN_NODE_CLOCK_WRONG_MS + 1, 5, 100);
	CHECK(fzn_node_clock_estate(&o, 100, &off, &devices) == FZN_NODE_CLOCK_WRONG
	              && off == FZN_NODE_CLOCK_WRONG_MS + 1 && devices == 3u,
	      "three devices a minute and a millisecond ahead did not make this clock wrong");
	CHECK(fzn_node_clock_estate(&o, 100 + FZN_NODE_CLOCKS_KEEP_S, &off, &devices)
	              == FZN_NODE_CLOCK_UNSURE && devices == 0u,
	      "samples past their keeping still counted");
	{
		static fzn_node_offset_t behind_rows[4];
		fzn_node_offsets_t behind;

		fzn_node_offsets_init(&behind, behind_rows, 4);
		for (k[0] = 0x0c; k[0] < 0x0e; k[0]++)
			(void)fzn_node_offsets_note(&behind, k, 1, -FZN_NODE_CLOCK_WRONG_MS - 1, 5, 100);
		CHECK(fzn_node_clock_estate(&behind, 100, &off, &devices) == FZN_NODE_CLOCK_WRONG
		              && off == -FZN_NODE_CLOCK_WRONG_MS - 1 && devices == 2u,
		      "a clock a minute ahead of two devices was not wrong, at a negative offset");
	}
	memset(&req, 0, sizeof(req));
	req.parsed = FZN_VERB_GET;
	req.arg = (const uint8_t *)"clock";
	req.arg_len = 5u;
	CHECK(fzn_node_clock_local(&o, FZN_ORIGIN_SAME_USER, &req, 100, reply, sizeof(reply)) > 0
	              && strcmp(reply, "ok 60001 3 wrong\n") == 0,
	      "get clock is not the offset, the devices and the state");
	CHECK(fzn_node_clock_local(&o, FZN_ORIGIN_LOCAL, &req, 100, reply, sizeof(reply)) > 0
	              && strncmp(reply, "denied", 6u) == 0,
	      "another local user read this node's clock");
	req.arg = (const uint8_t *)"clock x";
	req.arg_len = 7u;
	CHECK(fzn_node_clock_local(&o, FZN_ORIGIN_SAME_USER, &req, 100, reply, sizeof(reply)) > 0
	              && strncmp(reply, "malformed", 9u) == 0,
	      "a malformed get clock was answered");
}

/* THE ANSWER IN BINARY, sec 1184, as the client reads it. */
static uint8_t said[4][FZN_NODE_CLOCKS_BINARY_MAX];
static size_t said_len[4], n_said;

static int put(void *ctx, const uint8_t *msg, size_t len)
{
	(void)ctx;
	if (n_said >= 4u || len > sizeof(said[0]))
		return 0;
	memcpy(said[n_said], msg, len);
	said_len[n_said++] = len;
	return 1;
}

/* `list clock` in one answer: a peer seen long ago forgotten first, as the
 * verb forgets it; the one left a row -- key, ahead, seconds, when -- then
 * an ok; a row sent as a request malformed. */
static void test_in_binary(void)
{
	static fzn_node_clock_t rows[4];
	static const uint8_t ask[] = { 0x0f, 0x80 };
	uint8_t wrong[51];
	fzn_node_clocks_t c;
	uint8_t old[FZN_PUBKEY_LEN], now_peer[FZN_PUBKEY_LEN];
	fzn_status_t code;
	const uint8_t *why;
	size_t why_len;

	memset(old, 0x11, sizeof(old));
	memset(now_peer, 0x22, sizeof(now_peer));
	fzn_node_clocks_init(&c, rows, 4u);
	/* NOTED WHILE BOTH ARE FRESH, so noting does not forget the old one:
	 * only the listing, a moment later, finds it past its keeping. */
	(void)fzn_node_clocks_note(&c, old, 0, 7u, 1000u);
	(void)fzn_node_clocks_note(&c, now_peer, 1, 42u, 999u + FZN_NODE_CLOCKS_KEEP_S);
	CHECK(c.used == 2u, "fixture: both peers held before the listing");
	n_said = 0;
	CHECK(fzn_node_clocks_binary(&c, 1001u + FZN_NODE_CLOCKS_KEEP_S, ask, sizeof(ask), put, NULL) && n_said == 2u
	              && said[0][0] == 0x0f && said[0][1] == 0x81 && memcmp(said[0] + 2, now_peer, 32) == 0
	              && said[0][34] == 1 && said[0][42] == 42 && said[1][0] == 0x13 && said[1][1] == 0,
	      "the clocks in binary were not the one peer kept, then an ok");
	/* A WHOLE ROW SENT AS A REQUEST, which parses: only its op says it is
	 * no request. */
	memcpy(wrong, said[0], sizeof(wrong));
	n_said = 0;
	CHECK(fzn_node_clocks_binary(&c, 1001u + FZN_NODE_CLOCKS_KEEP_S, wrong, sizeof(wrong), put, NULL)
	              && n_said == 1u && fzn_status_read(said[0], said_len[0], &code, &why, &why_len)
	              && code == FZN_STATUS_MALFORMED,
	      "a row sent as a request was answered as the listing");
}

/* ONE ROW, for what is kept over a restart. */
static fzn_hash_ops_t HASH;
static uint8_t kept_row[FZN_PUBKEY_LEN], kept_bytes[8];
static size_t kept_len;

static int kept_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out, size_t max, size_t *len)
{
	(void)ctx;
	if (slot != FZN_PERSIST_LINE_FROM || !kept_len || memcmp(subject, kept_row, sizeof(kept_row)) != 0 || max < kept_len)
		return 0;
	memcpy(out, kept_bytes, kept_len);
	*len = kept_len;
	return 1;
}

static int kept_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, const uint8_t *bytes, size_t len)
{
	(void)ctx;
	if (slot != FZN_PERSIST_LINE_FROM || len > sizeof(kept_bytes))
		return 0;
	memcpy(kept_row, subject, sizeof(kept_row));
	memcpy(kept_bytes, bytes, len);
	kept_len = len;
	return 1;
}

static int kept_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	(void)ctx;
	(void)slot;
	(void)subject;
	kept_len = 0;
	return 1;
}

/* A CLOCK MOVED, sec 2186: seen against the one that runs while a machine sleeps, and doubted
 * by as much until somebody says otherwise, however long that is; the estate's time goes on. */
static void test_a_clock_moved(void)
{
	static const uint8_t FAR_ONE[FZN_PUBKEY_LEN] = { 7 }, OTHER[FZN_PUBKEY_LEN] = { 8 }, STRANGER[FZN_PUBKEY_LEN] = { 9 };
	const uint64_t T = 1790000000000u;
	fzn_node_offset_t rows[4];
	fzn_node_offsets_t o;
	fzn_node_clock_watch_t w;
	fzn_node_clock_state_t was;
	int64_t offset = 0;
	size_t devices = 0;

	memset(&w, 0, sizeof(w));
	CHECK(fzn_node_clock_look(&w, T, 5000u) == 0 && fzn_node_clock_look(&w, T + 61000u, 65000u) == 0 && !fzn_node_clock_doubt(&w),
	      "a clock that ran as it should was said to be moved");
	/* AN HOUR ASLEEP is an hour on both; half a minute's correction is nobody's news. */
	CHECK(fzn_node_clock_look(&w, T + 3691000u, 3665000u) == 0 && !fzn_node_clock_doubt(&w),
	      "a machine that slept, or was put right by seconds, was said to be moved");
	CHECK(fzn_node_clock_look(&w, T + 3692000u + 86400000u, 3666000u) == 86400000 && fzn_node_clock_doubt(&w) == 86400000u
	              && fzn_node_clock_look(&w, T + 3693000u + 86400000u, 3667000u) == 0 && fzn_node_clock_doubt(&w) == 86400000u,
	      "a clock put a day forward was gone by at once");
	/* TWELVE HOURS ALONE, and it is as wrong. */
	CHECK(fzn_node_clock_look(&w, T + 3693000u + 86400000u + 43200000u, 3667000u + 43200000u) == 0
	              && fzn_node_clock_doubt(&w) == 86400000u,
	      "a clock nobody said was right was gone by after a while");
	fzn_node_clock_said(&w, -86399000);
	CHECK(fzn_node_clock_doubt(&w) == 86399000u, "one that disagrees let the clock be gone by");
	fzn_node_clock_said(&w, 900);
	CHECK(!fzn_node_clock_doubt(&w), "one that agrees did not let the clock be gone by");
	/* A DAY SLOW is nothing to wait longer for; and put forward by it, it is right. */
	fzn_node_clock_said(&w, 86400000);
	CHECK(!fzn_node_clock_doubt(&w) && fzn_node_clock_look(&w, T + 3694000u + 2u * 86400000u + 43200000u, 3668000u + 43200000u) == 86400000
	              && !fzn_node_clock_doubt(&w),
	      "a clock a day slow was waited for, or was not right once put forward by that");
	/* PUT FORWARD, AND BACK TO WHERE IT WAS. */
	(void)fzn_node_clock_look(&w, T + 3695000u + 3u * 86400000u + 43200000u, 3669000u + 43200000u);
	CHECK(fzn_node_clock_doubt(&w) == 86400000u
	              && fzn_node_clock_look(&w, T + 3696000u + 2u * 86400000u + 43200000u, 3670000u + 43200000u) == -86400000
	              && !fzn_node_clock_doubt(&w),
	      "a clock put back to where it was is doubted still");
	/* OVER A RESTART. */
	{
		fzn_persist_ops_t store;
		fzn_node_clock_watch_t after;
		uint8_t held[8];

		kept_len = 0;
		memset(&store, 0, sizeof(store));
		store.load = kept_load;
		store.save = kept_save;
		store.remove = kept_remove;
		fzn_node_clock_said(&w, -86400000);
		memset(&after, 0, sizeof(after));
		CHECK(fzn_node_clock_keep(&w, &store, &HASH) && kept_len == sizeof(held) && fzn_node_clock_kept(&after, &store, &HASH)
		              && fzn_node_clock_doubt(&after) == 86400000u,
		      "that a clock is a day ahead was forgotten over a restart");
		fzn_node_clock_said(&w, 0);
		memset(&after, 0, sizeof(after));
		CHECK(fzn_node_clock_keep(&w, &store, &HASH) && !kept_len && fzn_node_clock_kept(&after, &store, &HASH)
		              && !fzn_node_clock_doubt(&after),
		      "a clock said to be right is doubted after a restart");
	}

	/* THE ESTATE'S TIME, measured against two, is what it was. */
	fzn_node_offsets_init(&o, rows, 4u);
	CHECK(fzn_node_clock_ahead(&o, 1000000u, &devices) == 0u && devices == 0u, "a clock nobody was asked of is ahead");
	(void)fzn_node_offsets_note(&o, FAR_ONE, 1, 2000, 5u, 1000000u);
	(void)fzn_node_offsets_note(&o, STRANGER, 0, -9000000, 5u, 1000000u);
	CHECK(fzn_node_clock_ahead(&o, 1000000u, &devices) == 0u && devices == 1u, "a clock right by one device is ahead, or a contact's counts");
	fzn_node_offsets_stepped(&o, 86400000);
	CHECK(fzn_node_clock_ahead(&o, 1086400u, &devices) == 86398000u && devices == 1u
	              && fzn_node_clock_ahead(&o, 1086400u + FZN_NODE_CLOCKS_KEEP_S, &devices) == 0u && devices == 0u,
	      "a clock put a day forward is not said to be ahead of the one device asked");
	fzn_node_offsets_stepped(&o, -86400000);
	(void)fzn_node_offsets_note(&o, OTHER, 1, 4000, 5u, 1000000u);
	fzn_node_offsets_stepped(&o, 86400000);
	was = fzn_node_clock_estate(&o, 1086401u, &offset, &devices);
	/* THE MEDIAN is the other of the two now, its own clock no longer the slowest. */
	CHECK(was == FZN_NODE_CLOCK_WRONG && devices == 2u && offset == 4000 - 86400000, "a clock put a day forward took the estate's time with it");
	fzn_node_offsets_stepped(&o, -86400000);
	CHECK(fzn_node_clock_estate(&o, 1000001u, &offset, &devices) == FZN_NODE_CLOCK_RIGHT && offset == 2000,
	      "a clock put back again did not come to where it was");
}

static void test_the_suite_can_tell_pass_from_fail(void)
{
	int before = failures;

	CHECK(0, "deliberate");
	CHECK(failures == before + 1, "a failing check did not count");
	failures = before;
	checks -= 1;
}

static void test_just_back(void)
{
	fzn_node_back_t b;

	memset(&b, 0, sizeof(b));
	CHECK(!fzn_node_back_unheard(&b, 100u, 60000u), "a host not looked at yet waits");
	CHECK(fzn_node_back_look(&b, 100000u, 50000u, 1) && b.times == 1u && b.away_ms == 0u, "a start is not a coming back");
	CHECK(fzn_node_back_unheard(&b, 159999u, 60000u) && !fzn_node_back_unheard(&b, 160000u, 60000u),
	      "a host just started does not wait, or waits for ever");
	fzn_node_back_answered(&b, 0u);
	CHECK(fzn_node_back_unheard(&b, 101000u, 60000u), "an answer to what was asked before it was back counted");
	fzn_node_back_answered(&b, 1u);
	CHECK(!fzn_node_back_unheard(&b, 101000u, 60000u), "a round answered, it waits still");
	CHECK(!fzn_node_back_look(&b, 101000u, 51000u, 1) && !fzn_node_back_look(&b, 110999u, 60999u, 1), "a pass of some seconds was a sleep");
	CHECK(!fzn_node_back_look(&b, 111000u + 29998u, 61000u + 29998u, 0), "a long step of a round was a sleep");
	/* THE ONE CLOCK WENT ON, the other stood. */
	CHECK(!fzn_node_back_look(&b, 146000u, 91001u, 0), "less than five seconds asleep was a sleep");
	CHECK(fzn_node_back_look(&b, 152000u, 92000u, 0) && b.times == 2u && b.away_ms == 6000u && fzn_node_back_unheard(&b, 152000u, 60000u),
	      "a sleep of five seconds in a round was not one");
	fzn_node_back_answered(&b, 1u);
	CHECK(fzn_node_back_unheard(&b, 153000u, 60000u), "the answer of a round asked before the sleep counted");
	fzn_node_back_answered(&b, 2u);
	/* BOTH WENT ON, and the loop did not: stopped. */
	CHECK(fzn_node_back_look(&b, 162000u, 102000u, 1) && b.times == 3u, "a host stopped for ten seconds was not away");
	CHECK(fzn_node_back_look(&b, 192000u, 132000u, 0) && b.times == 4u, "one stopped for half a minute in a round was not away");
}

static void test_hearing(void)
{
	const uint64_t gap = FZN_NODE_HEARING_GAP_MS;
	fzn_node_hearing_t h;

	memset(&h, 0, sizeof(h));
	CHECK(!fzn_node_hearing_for(&h, 5000u, 1u, 0u), "a host that heard nobody has heard them");
	fzn_node_hearing_answered(&h, 10000u, 1u, 3u);
	CHECK(!fzn_node_hearing_for(&h, 10000u, 1u, 0u), "a round that brought more counts from the first");
	fzn_node_hearing_answered(&h, 20000u, 1u, 0u);
	fzn_node_hearing_answered(&h, 20000u + gap, 1u, 2u);
	CHECK(fzn_node_hearing_for(&h, 20000u + gap, 1u, gap) && !fzn_node_hearing_for(&h, 20000u + gap, 1u, gap + 1u),
	      "not heard for as long as it was, from the round that lacked nothing");
	CHECK(!fzn_node_hearing_for(&h, 20001u + 2u * gap, 1u, gap), "with nobody answering it is heard still");
	fzn_node_hearing_answered(&h, 20001u + 2u * gap, 1u, 0u);
	CHECK(!fzn_node_hearing_for(&h, 20001u + 2u * gap, 1u, 1u), "a gap did not begin it anew");
	CHECK(!fzn_node_hearing_for(&h, 20002u + 2u * gap, 2u, 1u), "what was heard before a sleep counts after it");
}

int main(void)
{
	test_just_back();
	test_hearing();
	test_the_rows();
	test_the_verb();
	test_the_probe();
	test_the_offsets();
	test_estate_time();
	test_in_binary();
	fzn_hash_monocypher_init(&HASH);
	test_a_clock_moved();
	test_the_suite_can_tell_pass_from_fail();

	printf("clocks_test: %d checks, %d failure(s)\n", checks, failures);
	return failures == 0 ? 0 : 1;
}
