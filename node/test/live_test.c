/* live_test -- `node/live.h`, sec 1019: a call's words read back as written, a
 * malformed one refused, and the calls a host keeps found, ended and expired. */
#include "../live.h"
#include "../types.h"

#include <stdio.h>
#include <string.h>

static int failures, checks;

static void check_at(int ok, int line, const char *what)
{
	checks++;
	if (ok)
		return;
	failures++;
	fprintf(stderr, "  FAIL live_test.c:%d: %s\n", line, what);
}

#define CHECK(cond, what) check_at((cond) ? 1 : 0, __LINE__, what)

static void test_words(void)
{
	uint8_t whom[FZN_PUBKEY_LEN], buf[96], media[20];
	fzn_live_word_t w, r;
	size_t n;

	memset(whom, 0x77, sizeof(whom));
	memset(media, 0x5e, sizeof(media));
	memset(&w, 0, sizeof(w));
	w.kind = FZN_LIVE_RING;
	memset(w.call, 0xc1, sizeof(w.call));
	w.kinds = FZN_LIVE_AUDIO | FZN_LIVE_VIDEO;
	w.whom = whom;
	n = fzn_live_write(&w, buf, sizeof(buf));
	/* A RING OF NO GROUP SAID SHORT, sec 2021: as a host from before sec 1984
	 * reads every ring, its length held strictly. */
	CHECK(n == FZN_LIVE_RING_SHORT_LEN && fzn_live_is_word(buf, n), "a ring of no group was not written short");
	CHECK(fzn_live_read(buf, n, &r) && r.kind == FZN_LIVE_RING && r.kinds == w.kinds
	              && memcmp(r.whom, whom, sizeof(whom)) == 0
	              && memcmp(r.call, w.call, sizeof(w.call)) == 0 && !r.group,
	      "a ring did not read back");
	/* A GROUP'S CALL, sec 1984: the group named in the ring, read back. */
	{
		uint8_t group[FZN_LIVE_GROUP_LEN], with[FZN_LIVE_RING_LEN];
		fzn_live_word_t gw = w;

		memset(group, 0x3c, sizeof(group));
		gw.group = group;
		CHECK(fzn_live_write(&gw, with, sizeof(with)) == FZN_LIVE_RING_LEN
		              && fzn_live_read(with, FZN_LIVE_RING_LEN, &r) && r.group
		              && memcmp(r.group, group, sizeof(group)) == 0,
		      "a group's ring did not read back with its group");
		with[FZN_LIVE_HEAD_LEN + 1u + FZN_PUBKEY_LEN] = 2u;
		CHECK(!fzn_live_read(with, FZN_LIVE_RING_LEN, &r), "a ring with a group flag of 2 was read");
		/* A LONG RING OF NO GROUP, as hosts between sec 1984 and sec 2021
		 * wrote: read, of no group. */
		memset(with + FZN_LIVE_HEAD_LEN + 1u + FZN_PUBKEY_LEN, 0, 1u + FZN_LIVE_GROUP_LEN);
		CHECK(fzn_live_read(with, FZN_LIVE_RING_LEN, &r) && !r.group && memcmp(r.whom, whom, sizeof(whom)) == 0,
		      "a long ring of no group was not read");
		/* AND ONE THAT SAYS SO and names one beside it, sec 2430. */
		with[FZN_LIVE_RING_LEN - 1u] = 1u;
		CHECK(!fzn_live_read(with, FZN_LIVE_RING_LEN, &r), "a ring of no group, with a group in it, was read");
	}
	/* THE SHORT RING READ IN PLACE, sec 2021: WHOM points into the bytes read,
	 * not a copy gone when the reader returns. */
	CHECK(fzn_live_read(buf, n, &r) && r.whom == buf + FZN_LIVE_HEAD_LEN + 1u,
	      "a short ring's whom did not point into its own bytes");
	buf[FZN_LIVE_HEAD_LEN] = 0u;
	CHECK(!fzn_live_read(buf, n, &r), "a short ring of no media was read");
	buf[FZN_LIVE_HEAD_LEN] = w.kinds;
	CHECK(!fzn_live_read(buf, n - 1u, &r), "a ring cut short was read");
	buf[FZN_LIVE_HEAD_LEN] = 4u;
	CHECK(!fzn_live_read(buf, n, &r), "a ring of an unknown kind of media was read");
	w.kinds = 0u;
	CHECK(fzn_live_write(&w, buf, sizeof(buf)) == 0u, "a ring of no media was written");

	memset(&w, 0, sizeof(w));
	w.kind = FZN_LIVE_HANGUP;
	memset(w.call, 0xc2, sizeof(w.call));
	n = fzn_live_write(&w, buf, sizeof(buf));
	CHECK(n == FZN_LIVE_HEAD_LEN && fzn_live_read(buf, n, &r) && r.kind == FZN_LIVE_HANGUP,
	      "a hang-up did not read back");
	CHECK(!fzn_live_read(buf, n + 1u, &r), "a hang-up with bytes after it was read");

	/* RINGING, sec 1062: the callee's answer to each ring, bare as a hang-up. */
	memset(&w, 0, sizeof(w));
	w.kind = FZN_LIVE_RINGING;
	memset(w.call, 0xc3, sizeof(w.call));
	n = fzn_live_write(&w, buf, sizeof(buf));
	CHECK(n == FZN_LIVE_HEAD_LEN && fzn_live_read(buf, n, &r) && r.kind == FZN_LIVE_RINGING
	              && r.call[0] == 0xc3u,
	      "a ringing did not read back");

	/* ANSWERED AND DECLINED ELSEWHERE, sec 1090, bare. */
	{
		static const fzn_live_kind_t elsewhere[] = { FZN_LIVE_ANSWERED_ELSEWHERE,
			                                     FZN_LIVE_DECLINED_ELSEWHERE };
		size_t e;

		for (e = 0; e < 2u; e++) {
			memset(&w, 0, sizeof(w));
			w.kind = elsewhere[e];
			memset(w.call, 0xc5, sizeof(w.call));
			n = fzn_live_write(&w, buf, sizeof(buf));
			CHECK(n == FZN_LIVE_HEAD_LEN && fzn_live_read(buf, n, &r) && r.kind == elsewhere[e]
			              && r.call[0] == 0xc5u,
			      "an elsewhere did not read back");
		}
	}

	/* NO_ANSWER, sec 1073: the callee's ring time passed, bare too. */
	memset(&w, 0, sizeof(w));
	w.kind = FZN_LIVE_NO_ANSWER;
	memset(w.call, 0xc4, sizeof(w.call));
	n = fzn_live_write(&w, buf, sizeof(buf));
	CHECK(n == FZN_LIVE_HEAD_LEN && fzn_live_read(buf, n, &r) && r.kind == FZN_LIVE_NO_ANSWER
	              && r.call[0] == 0xc4u,
	      "a no-answer did not read back");
	buf[n] = 0;
	CHECK(!fzn_live_read(buf, n + 1u, &r), "a no-answer with a byte after it was read");

	memset(&w, 0, sizeof(w));
	w.kind = FZN_LIVE_FRAME;
	memset(w.call, 0xc3, sizeof(w.call));
	w.stream = FZN_LIVE_VIDEO;
	w.from = 513u;
	w.seq = 70000u;
	w.at_ms = 123456u;
	w.piece = 2u;
	w.pieces = 3u;
	w.media = media;
	w.media_len = sizeof(media);
	n = fzn_live_write(&w, buf, sizeof(buf));
	CHECK(n == FZN_LIVE_FRAME_HEAD_LEN + sizeof(media), "a frame was not written");
	CHECK(fzn_live_read(buf, n, &r) && r.kind == FZN_LIVE_FRAME && r.stream == FZN_LIVE_VIDEO
	              && r.from == 513u && r.seq == 70000u && r.at_ms == 123456u && r.piece == 2u
	              && r.pieces == 3u
	              && r.media_len == sizeof(media) && memcmp(r.media, media, sizeof(media)) == 0,
	      "a frame did not read back");
	w.piece = 3u;
	CHECK(fzn_live_write(&w, buf, sizeof(buf)) == 0u, "a piece past its pieces was written");
	/* AND ONE COME OFF THE WIRE so: piece 3 of 3 refused as it is read. */
	buf[FZN_LIVE_HEAD_LEN + 11u] = 0u;
	buf[FZN_LIVE_HEAD_LEN + 12u] = 3u;
	CHECK(!fzn_live_read(buf, n, &r), "a piece past its pieces was read");
	CHECK(fzn_live_write(&w, buf, 10u) == 0u, "a word past the room was written");
	buf[0] = FZN_CMD_CALL + 1u;
	CHECK(!fzn_live_is_word(buf, n), "another CMD was taken for a call's word");

	/* A PARTICIPANT, sec 1024: who the hub numbers INDEX; 0 is the caller, never
	 * said. */
	{
		uint8_t named[FZN_PUBKEY_LEN];

		memset(named, 0x5a, sizeof(named));
		memset(&w, 0, sizeof(w));
		w.kind = FZN_LIVE_PARTICIPANT;
		memset(w.call, 0xc5, sizeof(w.call));
		w.from = 300u;
		w.whom = named;
		n = fzn_live_write(&w, buf, sizeof(buf));
		CHECK(n == FZN_LIVE_PARTICIPANT_LEN && fzn_live_read(buf, n, &r) && r.kind == FZN_LIVE_PARTICIPANT
		              && r.from == 300u && memcmp(r.whom, named, sizeof(named)) == 0,
		      "a participant did not read back");
		CHECK(!fzn_live_read(buf, n - 1u, &r), "a participant cut short was read");
		w.from = 0u;
		CHECK(fzn_live_write(&w, buf, sizeof(buf)) == 0u, "the caller's 0 was said as a participant");
	}

	/* WHO ELSE IS RUNG, sec 2054: the others read back, as many as were
	 * written of TOTAL; none, a part of one, or more than TOTAL refused. */
	{
		uint8_t others[2u * FZN_PUBKEY_LEN], word[FZN_SESSION_FRAME_PAYLOAD_MAX];

		memset(others, 0x61, FZN_PUBKEY_LEN);
		memset(others + FZN_PUBKEY_LEN, 0x62, FZN_PUBKEY_LEN);
		memset(&w, 0, sizeof(w));
		w.kind = FZN_LIVE_OTHERS;
		memset(w.call, 0xc6, sizeof(w.call));
		w.others = others;
		w.others_n = 2u;
		w.others_total = 5u;
		n = fzn_live_write(&w, word, sizeof(word));
		CHECK(n == FZN_LIVE_HEAD_LEN + 2u + sizeof(others) && fzn_live_read(word, n, &r)
		              && r.kind == FZN_LIVE_OTHERS && r.others_total == 5u && r.others_n == 2u
		              && memcmp(r.others, others, sizeof(others)) == 0 && r.call[0] == 0xc6u,
		      "who else is rung did not read back");
		CHECK(!fzn_live_read(word, n - 1u, &r), "a part of one other was read");
		CHECK(!fzn_live_read(word, FZN_LIVE_HEAD_LEN + 2u, &r), "others naming nobody were read");
		word[FZN_LIVE_HEAD_LEN + 1u] = 1u;
		CHECK(!fzn_live_read(word, n, &r), "more others than their total were read");
		w.others_total = 1u;
		CHECK(fzn_live_write(&w, word, sizeof(word)) == 0u, "more others than their total were written");
		w.others_total = 2u;
		w.others_n = 0u;
		CHECK(fzn_live_write(&w, word, sizeof(word)) == 0u, "others naming nobody were written");
		CHECK(FZN_LIVE_HEAD_LEN + 2u + FZN_LIVE_OTHERS_MAX * FZN_PUBKEY_LEN <= FZN_SESSION_FRAME_PAYLOAD_MAX,
		      "the most others do not fit one word");
	}
}

/* A REPORT, and what a receiver counts: a gap lost, a late piece taking one back,
 * and jitter rising with an uneven transit (sec 1021). */
/* WHO IS IN A CALL, sec 2350: said and read back, what it does not know of a
 * state read as out, and a word that names more than it says there are refused. */
static void test_going(void)
{
	static uint8_t rows[FZN_LIVE_PEOPLE_MAX * FZN_LIVE_PERSON_LEN];
	uint8_t word[FZN_SESSION_FRAME_PAYLOAD_MAX], group[FZN_LIVE_GROUP_LEN], one[FZN_LIVE_PERSON_LEN];
	fzn_live_person_t p, back;
	fzn_live_word_t w, r;
	size_t n, i;

	memset(&w, 0, sizeof(w));
	memset(group, 0xc1, sizeof(group));
	for (i = 0; i < FZN_LIVE_PEOPLE_MAX; i++) {
		memset(&p, 0, sizeof(p));
		p.index = (uint16_t)(i * 3u);
		p.state = i == 2u ? FZN_LIVE_TURNED_DOWN : FZN_LIVE_IN;
		p.lost_pct = (uint8_t)i;
		memset(p.whom, (int)i + 1, sizeof(p.whom));
		CHECK(fzn_live_person_write(&p, rows + i * FZN_LIVE_PERSON_LEN), "one of a call's people would not write");
	}
	/* WHY SOMEBODY IS NOT IN IT is for who rang them, and on no wire. */
	p.state = FZN_LIVE_LOST;
	CHECK(rows[2u * FZN_LIVE_PERSON_LEN + 2u] == FZN_LIVE_OUT && fzn_live_person_write(&p, one) && one[2] == FZN_LIVE_LEFT,
	      "everybody in a call would be told why somebody is not in it");
	w.kind = FZN_LIVE_GOING;
	memset(w.call, 7, sizeof(w.call));
	w.kinds = 3u;
	w.group = group;
	w.up_s = 90u;
	w.people_total = (uint16_t)(FZN_LIVE_PEOPLE_MAX + 4u);
	w.people_first = 4u;
	w.people = rows;
	w.people_n = FZN_LIVE_PEOPLE_MAX;
	n = fzn_live_write(&w, word, sizeof(word));
	CHECK(n && n <= FZN_SESSION_FRAME_PAYLOAD_MAX, "the most people one word names do not fit it");
	CHECK(fzn_live_read(word, n, &r) && r.kind == FZN_LIVE_GOING && r.kinds == 3u && r.up_s == 90u && r.group
	              && !memcmp(r.group, group, sizeof(group)) && r.people_first == 4u && r.people_n == FZN_LIVE_PEOPLE_MAX
	              && r.people_total == FZN_LIVE_PEOPLE_MAX + 4u,
	      "who is in a call did not read back");
	CHECK(fzn_live_person_read(&r, 1, &back) && back.index == 3u && back.state == FZN_LIVE_IN && back.lost_pct == 1u
	              && back.whom[0] == 2u && !fzn_live_person_read(&r, r.people_n, &back),
	      "one of a call's people did not read back, or one past the last did");
	CHECK(fzn_live_person_read(&r, 2, &back) && back.state == FZN_LIVE_OUT,
	      "a state past those said between hosts was not read as being out of the call");
	CHECK(!fzn_live_read(word, n - 1u, &r) && !fzn_live_read(word, FZN_LIVE_HEAD_LEN + FZN_LIVE_GOING_HEAD_LEN, &r),
	      "a word of people cut short was read");
	word[FZN_LIVE_HEAD_LEN + 2u] = 0;
	CHECK(!fzn_live_read(word, n, &r), "who is in a call of no group, with a group in it, was read");
	w.people_first = 5u;
	CHECK(!fzn_live_write(&w, word, sizeof(word)), "people past how many there are were written");
}

/* WHO CARRIES A CALL, AND WHO WOULD NEXT, sec 2390: the four words said and read back, and those
 * that say nothing that can be are refused. */
static void test_carry_words(void)
{
	static uint8_t rows[FZN_LIVE_CARRIERS_MAX * FZN_LIVE_CARRIER_LEN];
	uint8_t word[FZN_SESSION_FRAME_PAYLOAD_MAX], key[FZN_PUBKEY_LEN];
	fzn_live_carrier_t c, back;
	fzn_live_word_t w, r;
	size_t n, i;

	memset(&w, 0, sizeof(w));
	memset(w.call, 7, sizeof(w.call));
	for (i = 0; i < FZN_LIVE_CARRIERS_MAX; i++) {
		c.index = (uint16_t)(i * 5u);
		c.may = (uint8_t)(i % 3u);
		memset(c.host, (int)i + 1, sizeof(c.host));
		memset(c.whom, (int)i + 101, sizeof(c.whom));
		CHECK(fzn_live_carrier_write(&c, rows + i * FZN_LIVE_CARRIER_LEN), "a device in the call would not write");
	}
	w.kind = FZN_LIVE_CARRIERS;
	w.turn = 70000u;
	w.from = 9u;
	w.hosts = rows;
	w.hosts_n = FZN_LIVE_CARRIERS_MAX;
	w.hosts_first = 2u;
	w.hosts_total = (uint16_t)(FZN_LIVE_CARRIERS_MAX + 2u);
	n = fzn_live_write(&w, word, sizeof(word));
	CHECK(n && n <= FZN_SESSION_FRAME_PAYLOAD_MAX && fzn_live_read(word, n, &r) && r.kind == FZN_LIVE_CARRIERS && r.turn == 70000u
	              && r.from == 9u && r.hosts_first == 2u && r.hosts_n == FZN_LIVE_CARRIERS_MAX && r.hosts_total == w.hosts_total,
	      "the devices of a call did not read back");
	CHECK(fzn_live_carrier_read(&r, 4, &back) && back.index == 20u && back.may == 1u && back.host[0] == 5u && back.whom[31] == 105u
	              && !fzn_live_carrier_read(&r, r.hosts_n, &back),
	      "a device of the call did not read back, or one past the last did");
	CHECK(!fzn_live_read(word, n - 1u, &r) && !fzn_live_read(word, FZN_LIVE_HEAD_LEN + FZN_LIVE_CARRIERS_HEAD_LEN, &r),
	      "a list of devices cut short, or of none, was read");
	w.hosts_first = 3u;
	CHECK(!fzn_live_write(&w, word, sizeof(word)), "devices past how many there are were written");

	memset(&w, 0, sizeof(w));
	w.kind = FZN_LIVE_HERE;
	w.asks = 1u;
	w.turn = 3u;
	w.from = 4u;
	w.power = FZN_LIVE_POWER_MAINS;
	w.reaches = 2u;
	w.quiet_ms = 4100u;
	n = fzn_live_write(&w, word, sizeof(word));
	CHECK(n == FZN_LIVE_HERE_LEN && fzn_live_read(word, n, &r) && r.kind == FZN_LIVE_HERE && r.asks == 1u && r.turn == 3u && r.from == 4u
	              && r.power == FZN_LIVE_POWER_MAINS && r.reaches == 2u && r.quiet_ms == 4100u && !fzn_live_read(word, n - 1u, &r),
	      "that one is here did not read back, or cut short did");

	memset(key, 0x77, sizeof(key));
	memset(&w, 0, sizeof(w));
	w.kind = FZN_LIVE_CARRIED;
	w.how = FZN_LIVE_TAKEN;
	w.turn = 2u;
	w.from = 6u;
	CHECK(!fzn_live_write(&w, word, sizeof(word)), "a call was said to be taken by nobody");
	w.host = key;
	n = fzn_live_write(&w, word, sizeof(word));
	CHECK(n == FZN_LIVE_CARRIED_LEN && fzn_live_read(word, n, &r) && r.how == FZN_LIVE_TAKEN && r.turn == 2u && r.from == 6u
	              && !memcmp(r.host, key, sizeof(key)),
	      "who carries a call did not read back");
	w.how = FZN_LIVE_GONE;
	w.host = NULL;
	n = fzn_live_write(&w, word, sizeof(word));
	CHECK(n && fzn_live_read(word, n, &r) && r.how == FZN_LIVE_GONE, "that nobody here carries a call did not read back");
	w.how = 6u;
	w.host = key;
	n = fzn_live_write(&w, word, sizeof(word));
	CHECK(!n || !fzn_live_read(word, n, &r), "a way to carry a call that there is none of was read");

	memset(&w, 0, sizeof(w));
	w.kind = FZN_LIVE_BRING;
	CHECK(!fzn_live_write(&w, word, sizeof(word)), "nobody was asked to be rung");
	w.whom = key;
	n = fzn_live_write(&w, word, sizeof(word));
	CHECK(n == FZN_LIVE_BRING_LEN && fzn_live_read(word, n, &r) && !memcmp(r.whom, key, sizeof(key)), "whom to ring did not read back");

	/* KEYS FOR TWO WHO SHARE NONE, sec 2391. */
	{
		uint8_t half[FZN_LIVE_HALF_LEN], at[FZN_LIVE_ADDRESS_LEN] = { 10u, 9u, 0u, 2u };
		size_t b;

		for (b = 0; b < sizeof(half); b++)
			half[b] = (uint8_t)(b + 1u);
		memset(&w, 0, sizeof(w));
		w.kind = FZN_LIVE_VOUCH;
		w.host = key;
		CHECK(!fzn_live_write(&w, word, sizeof(word)), "keys were passed on with none there");
		w.half = half;
		w.tells = 1u;
		n = fzn_live_write(&w, word, sizeof(word));
		CHECK(n == FZN_LIVE_VOUCH_LEN && fzn_live_read(word, n, &r) && !memcmp(r.host, key, sizeof(key)) && !memcmp(r.half, half, sizeof(half))
		              && r.tells == 1u && !r.have && !r.family && !fzn_live_read(word, n - 1u, &r),
		      "keys for two did not read back, or cut short did");
		w.family = 4u;
		CHECK(!fzn_live_write(&w, word, sizeof(word)), "a place was said that is none");
		w.address = at;
		w.port = 48094u;
		w.have = 1u;
		n = fzn_live_write(&w, word, sizeof(word));
		CHECK(n && fzn_live_read(word, n, &r) && r.family == 4u && r.port == 48094u && !memcmp(r.address, at, sizeof(at)) && r.have == 1u,
		      "where one is did not read back");
		w.family = 5u;
		n = fzn_live_write(&w, word, sizeof(word));
		CHECK(!n || !fzn_live_read(word, n, &r), "an address of no kind there is was read");
	}
}

/* WHO TAKES A CALL OVER, AND WHEN, and which of two carriers stands. */
static void test_carry(void)
{
	const fzn_live_heir_t good = { .index = 5u, .may = FZN_LIVE_MAY_TAKE, .power = FZN_LIVE_POWER_MAINS, .reaches = 3u, .of = 3u };
	fzn_live_heir_t h = good;

	h.index = 6u;
	CHECK(fzn_live_heir_order(&good, &h) < 0 && fzn_live_heir_order(&h, &good) > 0 && fzn_live_heir_order(&good, &good) == 0,
	      "of two alike the lower number is not first");
	h.index = 1u;
	h.may = FZN_LIVE_MAY_OLDER;
	CHECK(fzn_live_heir_order(&good, &h) < 0, "one that cannot carry the call comes before one that can");
	h.may = FZN_LIVE_MAY_TAKE;
	h.reaches = 2u;
	CHECK(fzn_live_heir_order(&good, &h) < 0, "one that reaches fewer of the others comes before one that reaches all");
	h.reaches = FZN_LIVE_REACHES_UNKNOWN;
	CHECK(fzn_live_heir_order(&good, &h) > 0, "one whose reach is not known is taken to reach nobody");
	h.power = FZN_LIVE_POWER_BATTERY;
	CHECK(fzn_live_heir_order(&good, &h) < 0, "one on its battery comes before one on the mains");
	{
		fzn_live_heir_t unsaid = h;

		unsaid.index = 9u;
		unsaid.power = FZN_LIVE_POWER_UNKNOWN;
		CHECK(fzn_live_heir_order(&unsaid, &h) < 0 && fzn_live_heir_order(&good, &unsaid) < 0,
		      "one whose power is not known does not stand between the mains and a battery");
	}
	h.power = FZN_LIVE_POWER_MAINS;
	h.bad_line = 1;
	CHECK(fzn_live_heir_order(&good, &h) < 0, "one on a bad line comes before one on a good line");

	CHECK(fzn_live_reaches(0, 2, 3, 0) == FZN_LIVE_REACHES_UNKNOWN && fzn_live_reaches(1, 2, 3, 0) == 2u && fzn_live_reaches(1, 0, 3, 0) == 0u,
	      "how many of the others one hears is said before it is known, or not as it is");
	CHECK(fzn_live_reaches(0, 3, 3, 1) == 2u && fzn_live_reaches(0, 0, 1, 1) == 0u && fzn_live_reaches(1, 1, 3, 1) == 1u,
	      "one whose user blocked another in the call does not say that it reaches fewer");
	CHECK(!fzn_live_takes(0, FZN_LIVE_TAKE_MS - 1u, 3, 0) && fzn_live_takes(0, FZN_LIVE_TAKE_MS, 3, 0),
	      "the first does not take the call when its time is come");
	CHECK(!fzn_live_takes(2, FZN_LIVE_TAKE_MS + 2u * FZN_LIVE_TAKE_STEP_MS - 1u, 3, 0)
	              && fzn_live_takes(2, FZN_LIVE_TAKE_MS + 2u * FZN_LIVE_TAKE_STEP_MS, 3, 0),
	      "the third does not wait for the two before it");
	CHECK(!fzn_live_takes(0, 60000u, 0, 0), "one that hears nobody takes the call over, being the one cut off");
	CHECK(!fzn_live_takes(0, 60000u, 3, 1), "the call is taken from one that somebody hears still");

	CHECK(fzn_live_senior(1, 9, 2, 0) && !fzn_live_senior(2, 0, 1, 9) && fzn_live_senior(1, 2, 1, 3) && !fzn_live_senior(1, 3, 1, 2),
	      "of two carriers the earlier, then the lower number, is not the senior");
	{
		/* OF ONE THAT SAYS COME HERE, sec 2391: this host took the call as the 2nd after the first. */
		const fzn_live_stand_t led = { .turn = 0, .here = 2, .former = 1, .index = 0, .mine = 3, .others = 1, .led = 1, .led_turn = 0 };
		fzn_live_stand_t s = led;

		CHECK(fzn_live_stands_over(&s), "who carried the call before, and does since, does not stand");
		s.led_done = 1;
		CHECK(!fzn_live_stands_over(&s), "who handed the call on calls it back with the turn it had");
		s = led;
		s.others = 0;
		CHECK(!fzn_live_stands_over(&s), "who carried the call before has it back by its own word alone");
		s = led;
		s.led_turn = 1;
		CHECK(!fzn_live_stands_over(&s), "who carried the call stands with a turn before the one it had last");
		s = led;
		s.led = 0;
		CHECK(!fzn_live_stands_over(&s), "one this host never went with stands with a turn that was another's");
		s.turn = s.former = 1;
		CHECK(!fzn_live_stands_over(&s), "one with the turn of who carried it before stands");
		s.turn = 2;
		CHECK(fzn_live_stands_over(&s), "of two that took the same turn the lower number does not stand");
		s.index = 4;
		CHECK(!fzn_live_stands_over(&s), "of two that took the same turn the higher number stands");
		s.here = 4;
		CHECK(fzn_live_stands_over(&s), "who took it before this host does not stand");
		s.others = 0;
		CHECK(!fzn_live_stands_over(&s), "who says that it took it before this host stands by its own word alone");
		s.others = 1;
		s.led = s.led_done = 1;
		s.led_turn = 1;
		CHECK(fzn_live_stands_over(&s), "who handed it on, and took it again since, does not stand");
		s.turn = 5;
		CHECK(!fzn_live_stands_over(&s), "who took it after this host stands");
	}
	CHECK(fzn_live_meets(1, 0, 0, 0) == FZN_LIVE_MEET_JOIN && fzn_live_meets(0, 0, 0, 0) == FZN_LIVE_MEET_WAIT
	              && fzn_live_meets(0, 0, 0, FZN_LIVE_MEET_JUNIOR_MS) == FZN_LIVE_MEET_JOIN,
	      "of two carriers that nobody is with, not one alone goes to the other at once");
	CHECK(fzn_live_meets(1, 2, 2, FZN_LIVE_MEET_MS) == FZN_LIVE_MEET_STAND && fzn_live_meets(0, 2, 2, 60000u) == FZN_LIVE_MEET_WAIT
	              && fzn_live_meets(1, 2, 2, FZN_LIVE_MEET_MS - 1u) == FZN_LIVE_MEET_WAIT,
	      "the senior does not stand where others are with it, or the junior does");
	CHECK(fzn_live_meets(1, 2, 0, FZN_LIVE_MEET_MS) == FZN_LIVE_MEET_JOIN, "one whose people are heard no more does not go to the other");
}

static void test_reports(void)
{
	fzn_live_word_t w, r;
	fzn_live_stats_t st;
	uint8_t buf[64];
	size_t n;

	memset(&w, 0, sizeof(w));
	w.kind = FZN_LIVE_REPORT;
	memset(w.call, 0xc4, sizeof(w.call));
	w.stream = FZN_LIVE_AUDIO;
	w.received = 4000000u;
	w.lost = 12u;
	w.jitter_ms = 33u;
	w.last_at_ms = 0x80000001u;
	w.held_ms = 250u;
	n = fzn_live_write(&w, buf, sizeof(buf));
	CHECK(n == FZN_LIVE_REPORT_LEN && fzn_live_read(buf, n, &r) && r.kind == FZN_LIVE_REPORT
	              && r.stream == FZN_LIVE_AUDIO && r.received == 4000000u && r.lost == 12u
	              && r.jitter_ms == 33u && r.last_at_ms == 0x80000001u && r.held_ms == 250u,
	      "a report did not read back");
	CHECK(!fzn_live_read(buf, n - 1u, &r), "a report cut short was read");

	memset(&st, 0, sizeof(st));
	fzn_live_count(&st, 10u, 1000u, 5000u);
	fzn_live_count(&st, 11u, 1020u, 5020u);
	fzn_live_count(&st, 14u, 1080u, 5080u);
	CHECK(st.received == 3u && st.lost == 2u, "a gap of two not counted lost");
	CHECK(st.jitter16 == 0u, "an even transit made jitter");
	fzn_live_count(&st, 12u, 1040u, 5150u);
	CHECK(st.received == 4u && st.lost == 1u, "a late piece did not take one back");
	CHECK(st.jitter16 > 0u, "an uneven transit made no jitter");
	/* THE NEWEST TO ARRIVE, late or not, is what a round trip is read from:
	 * HELD runs from its arrival (sec 1026). */
	CHECK(st.last_at == 1040u && st.last_arrival_ms == 5150u,
	      "the newest piece's AT and arrival were not kept");
	/* COUNTED ONCE (sec 1793): a copy of frame 12, and of 14, and another
	 * piece of 14, change nothing -- not the count lost, which a picture's
	 * further pieces took one off each. */
	fzn_live_count(&st, 12u, 1040u, 5160u);
	fzn_live_count(&st, 14u, 1080u, 5170u);
	fzn_live_count(&st, 14u, 1080u, 5171u);
	CHECK(st.received == 4u && st.lost == 1u && st.last_arrival_ms == 5150u,
	      "a frame that came again, or in another piece, was counted again");
	/* AND THE ONE STILL MISSING, 13, takes the last one back. */
	fzn_live_count(&st, 13u, 1060u, 5180u);
	CHECK(st.received == 5u && st.lost == 0u, "the frame still missing, come late, was not taken back");
	/* FAR AHEAD: what was seen before is gone from the window. */
	fzn_live_count(&st, 200u, 4800u, 9000u);
	fzn_live_count(&st, 199u, 4780u, 9001u);
	CHECK(st.received == 7u && st.lost == 184u, "a frame far ahead, then one before it come late, was counted wrong");
	/* FROM FAR BACK AND SAID EARLIER, it is late still, and fills a gap. */
	fzn_live_count(&st, 100u, 2800u, 9002u);
	CHECK(st.received == 8u && st.lost == 183u && st.highest == 200u, "a frame very late was taken for a sender begun again");
	/* SAID LATER THAN THE HIGHEST (sec 2224): the sender's window started again, its loss counted as before. */
	fzn_live_count(&st, 0u, 6000u, 10200u);
	fzn_live_count(&st, 1u, 6020u, 10220u);
	fzn_live_count(&st, 4u, 6080u, 10280u);
	CHECK(st.received == 11u && st.lost == 185u, "the frames of a sender that numbers anew hid what was lost");
}

static size_t gone_n;

static void gone(void *ctx, const fzn_live_call_t *c)
{
	(void)ctx;
	(void)c;
	gone_n++;
}

/* A ROW'S OWN RING TIME, sec 1073: the receiver's value, FZN_LIVE_RING_S unset. */
static void test_ring_time(void)
{
	static fzn_live_calls_t t;
	uint8_t id[FZN_LIVE_CALL_LEN];
	fzn_live_call_t *set, *unset, *most;

	memset(id, 1, sizeof(id));
	set = fzn_live_open(&t, id);
	memset(id, 2, sizeof(id));
	unset = fzn_live_open(&t, id);
	memset(id, 3, sizeof(id));
	most = fzn_live_open(&t, id);
	CHECK(set && unset && most, "fixture: three ringing calls");
	if (!set || !unset || !most)
		return;
	set->state = FZN_LIVE_RINGING_IN;
	set->ring_s = 10u;
	unset->state = FZN_LIVE_RINGING_IN;
	most->state = FZN_LIVE_RINGING_OUT;
	most->ring_s = FZN_LIVE_RING_MAX_S;
	set->since_s = unset->since_s = most->since_s = 1000u;
	CHECK(fzn_live_expire(&t, 1009u, NULL, NULL) == 0u, "a call ended before its ring time");
	CHECK(fzn_live_expire(&t, 1010u, NULL, NULL) == 1u && !set->used && unset->used,
	      "a call set to ring 10 s did not end at 10 s");
	CHECK(fzn_live_expire(&t, 1000u + FZN_LIVE_RING_S, NULL, NULL) == 1u && !unset->used
	              && most->used,
	      "a call with no ring time did not end at FZN_LIVE_RING_S");
	CHECK(fzn_live_expire(&t, 1000u + FZN_LIVE_RING_MAX_S - 1u, NULL, NULL) == 0u
	              && fzn_live_expire(&t, 1000u + FZN_LIVE_RING_MAX_S, NULL, NULL) == 1u,
	      "a caller's call did not ring to the most a receiver may set");
	fzn_live_release(&t);
}

static void test_calls(void)
{
	static fzn_live_calls_t t;
	uint8_t id[FZN_LIVE_CALL_LEN];
	fzn_live_call_t *c, *ringing = NULL, *up = NULL;
	unsigned i;

	for (i = 0; i < 20u; i++) {
		memset(id, (int)i + 1, sizeof(id));
		c = fzn_live_open(&t, id);
		CHECK(c != NULL, "a call was not kept");
		if (!c)
			return;
		c->state = i % 2u ? FZN_LIVE_UP : FZN_LIVE_RINGING_OUT;
		c->since_s = 100u;
		c->heard_s = 100u;
	}
	CHECK(t.n == 20u, "twenty calls are not twenty rows");
	memset(id, 3, sizeof(id));
	CHECK(fzn_live_open(&t, id) == fzn_live_find(&t, id) && t.n == 20u,
	      "a call opened again took another row");
	memset(id, 99, sizeof(id));
	CHECK(fzn_live_find(&t, id) == NULL, "a call never opened was found");
	memset(id, 2, sizeof(id));
	up = fzn_live_find(&t, id);
	memset(id, 1, sizeof(id));
	ringing = fzn_live_find(&t, id);
	CHECK(up && ringing, "fixture: an up call and a ringing one");
	if (!up || !ringing)
		return;
	up->heard_s = 130u;
	/* AT 140: every call up and unheard since 100 is past its 30 s, and none
	 * ringing past its 45; the one heard at 130 stays. */
	CHECK(fzn_live_expire(&t, 140u, gone, NULL) == 9u && gone_n == 9u,
	      "expiry at 140 did not end the nine idle calls");
	CHECK(fzn_live_find(&t, id) == ringing && up->used, "a call within its time was ended");
	CHECK(fzn_live_expire(&t, 145u, gone, NULL) == 10u, "the ringing calls did not end at 145");
	CHECK(t.n == 1u && up->used, "the call heard at 130 did not stay");
	fzn_live_end(&t, up);
	CHECK(t.n == 0u, "an ended call stays counted");
	/* WHO SPEAKS ON in a call no longer held, sec 2304: one that has just ended here crossed
	 * with the word of its end; one never heard of here did not. */
	memset(id, 2, sizeof(id));
	CHECK(fzn_live_ended(&t, id), "a call just ended is not known to have been");
	memset(id, 99, sizeof(id));
	CHECK(!fzn_live_ended(&t, id) && !fzn_live_ended(NULL, id) && !fzn_live_ended(&t, NULL),
	      "a call never heard of reads as one that ended");
	/* ENDED AND REMEMBERED, sec 1039: a ring said again after a decline opens
	 * nothing; a new call opens; the oldest is forgotten past FZN_LIVE_ENDED. */
	memset(id, 2, sizeof(id));
	CHECK(fzn_live_open(&t, id) == NULL && t.n == 0u, "an ended call was opened again by its id");
	for (i = 0; i < FZN_LIVE_ENDED; i++) {
		memset(id, (int)(100u + i), sizeof(id));
		c = fzn_live_open(&t, id);
		CHECK(c != NULL, "a new call was refused among ended ones");
		if (c)
			fzn_live_end(&t, c);
	}
	memset(id, 2, sizeof(id));
	c = fzn_live_open(&t, id);
	CHECK(c != NULL, "the oldest ended call was not forgotten past FZN_LIVE_ENDED");
	if (c)
		fzn_live_end(&t, c);
	/* TAKEN UP AGAIN, sec 2350: by the call that asks it, and by no ring. */
	CHECK(fzn_live_ended(&t, id) && (c = fzn_live_reopen(&t, id)) != NULL && !fzn_live_ended(&t, id) && t.n == 1u,
	      "a call left that goes on was not taken up again");
	if (c)
		fzn_live_end(&t, c);
	CHECK(fzn_live_ended(&t, id), "a call taken up again and left was not remembered as ended");
	fzn_live_release(&t);
	CHECK(!t.rows && !t.cap, "a table let go still holds");
}

/* A FRAME SPLIT AND JOINED, sec 1113: in order, out of order and beside
 * another stream's, a lost piece's frame given up to newer ones, and the
 * pieces a split does not make refused. */
static fzn_live_join_t joiner;
static uint8_t frame_a[5000], frame_b[3000];

static fzn_live_word_t piece_of(const uint8_t *media, size_t len, uint8_t stream, uint32_t seq,
                                size_t piece)
{
	fzn_live_word_t w;
	size_t at = piece * FZN_LIVE_PIECE_MEDIA;

	memset(&w, 0, sizeof(w));
	w.kind = FZN_LIVE_FRAME;
	w.stream = stream;
	w.seq = seq;
	w.at_ms = 1000u + seq;
	w.piece = (uint16_t)piece;
	w.pieces = (uint16_t)fzn_live_pieces_of(len);
	w.media = media + at;
	w.media_len = len - at < FZN_LIVE_PIECE_MEDIA ? len - at : FZN_LIVE_PIECE_MEDIA;
	return w;
}

static void test_join(void)
{
	fzn_live_word_t w, whole;
	size_t i, n;
	int r = 0;

	for (i = 0; i < sizeof(frame_a); i++)
		frame_a[i] = (uint8_t)(i * 7u + 1u);
	for (i = 0; i < sizeof(frame_b); i++)
		frame_b[i] = (uint8_t)(i * 13u + 5u);
	CHECK(fzn_live_pieces_of(5000) == 6 && fzn_live_pieces_of(FZN_LIVE_PIECE_MEDIA) == 1
	              && fzn_live_pieces_of(0) == 0 && fzn_live_pieces_of(FZN_LIVE_MEDIA_MAX + 1u) == 0,
	      "the pieces a frame goes in were miscounted");

	/* IN ORDER: whole at the last piece, and not before. */
	n = fzn_live_pieces_of(sizeof(frame_a));
	for (i = 0; i < n; i++) {
		w = piece_of(frame_a, sizeof(frame_a), 2, 7, i);
		r = fzn_live_join(&joiner, &w, &whole);
		if (i + 1u < n)
			CHECK(r == 0, "a frame was whole before its last piece");
	}
	CHECK(r == 1 && whole.media_len == sizeof(frame_a) && whole.pieces == 1u && whole.seq == 7u
	              && memcmp(whole.media, frame_a, sizeof(frame_a)) == 0,
	      "a frame split in order was not joined whole");

	/* BACKWARD, AND BESIDE ANOTHER STREAM'S. */
	n = fzn_live_pieces_of(sizeof(frame_b));
	for (i = n; i > 0; i--) {
		w = piece_of(frame_b, sizeof(frame_b), 1, 8, i - 1u);
		r = fzn_live_join(&joiner, &w, &whole);
		if (i == 2u) {
			fzn_live_word_t other = piece_of(frame_a, sizeof(frame_a), 2, 9, 0);

			CHECK(fzn_live_join(&joiner, &other, &whole) == 0, "another stream's piece made a frame whole");
		}
	}
	CHECK(r == 1 && whole.media_len == sizeof(frame_b) && whole.stream == 1u
	              && memcmp(whole.media, frame_b, sizeof(frame_b)) == 0,
	      "a frame split backward, beside another, was not joined whole");

	/* A LOST PIECE: its frame gives way to newer ones, and never comes whole. */
	for (i = 0; i < 2 * FZN_LIVE_JOIN_SLOTS; i++) {
		w = piece_of(frame_a, sizeof(frame_a), 2, 100u + (uint32_t)i, 0);
		CHECK(fzn_live_join(&joiner, &w, &whole) == 0, "a first piece made a frame whole");
	}
	w = piece_of(frame_a, sizeof(frame_a), 2, 100u, 1);
	CHECK(fzn_live_join(&joiner, &w, &whole) == 0, "an evicted frame was joined from its later pieces");

	/* ONE PIECE IS THE FRAME. */
	w = piece_of(frame_b, 400, 1, 50, 0);
	CHECK(fzn_live_join(&joiner, &w, &whole) == 1 && whole.media_len == 400, "a frame of one piece was held");

	/* REFUSED: a short piece not last, a piece past its pieces, a frame past the most. */
	w = piece_of(frame_a, sizeof(frame_a), 2, 60, 0);
	w.media_len = 200;
	CHECK(fzn_live_join(&joiner, &w, &whole) == -1, "a short piece that is not the last was placed");
	w = piece_of(frame_a, sizeof(frame_a), 2, 61, 0);
	w.piece = w.pieces;
	CHECK(fzn_live_join(&joiner, &w, &whole) == -1, "a piece past its pieces was placed");
	w = piece_of(frame_a, sizeof(frame_a), 2, 62, 0);
	w.pieces = FZN_LIVE_PIECES_MAX + 1u;
	CHECK(fzn_live_join(&joiner, &w, &whole) == -1, "a frame past the most was taken");
}

/* THE LOCAL LEG'S MESSAGES, sec 1113: a whole frame and a channel's asking
 * read back by the local reader, and refused by the reader a host uses on
 * another host's words -- a host never takes them from another. */
/* NINE CAMERAS AT ONCE, sec 2350: each picture eight pieces, one of each sender's
 * in turn, and every one whole. */
static void test_join_many(void)
{
	static uint8_t pictures[9][7600];
	fzn_live_word_t w, whole;
	size_t i, s, done = 0;

	memset(&joiner, 0, sizeof(joiner));
	for (s = 0; s < 9u; s++)
		memset(pictures[s], (int)s + 1, sizeof(pictures[s]));
	for (i = 0; i < fzn_live_pieces_of(sizeof(pictures[0])); i++)
		for (s = 0; s < 9u; s++) {
			w = piece_of(pictures[s], sizeof(pictures[s]), 2, 5, i);
			w.from = (uint16_t)(s + 1u);
			if (fzn_live_join(&joiner, &w, &whole) == 1)
				done += whole.from == s + 1u && whole.media_len == sizeof(pictures[s])
				        && !memcmp(whole.media, pictures[s], sizeof(pictures[s]));
		}
	CHECK(done == 9u, "of nine pictures that came interleaved not every one was whole");
}

static void test_local_messages(void)
{
	uint8_t out[FZN_LIVE_HEAD_LEN + 32u + FZN_LIVE_MEDIA_MAX], media[3000];
	fzn_live_word_t w, r;
	size_t n, i;

	for (i = 0; i < sizeof(media); i++)
		media[i] = (uint8_t)(i * 3u);
	memset(&w, 0, sizeof(w));
	w.kind = FZN_LIVE_MEDIA;
	memset(w.call, 0x5a, sizeof(w.call));
	w.stream = 2;
	w.from = 3;
	w.seq = 77;
	w.at_ms = 1234;
	w.media = media;
	w.media_len = sizeof(media);
	n = fzn_live_write(&w, out, sizeof(out));
	CHECK(n && fzn_live_read_local(out, n, &r) == 1 && r.kind == FZN_LIVE_MEDIA && r.stream == 2u
	              && r.from == 3u && r.seq == 77u && r.at_ms == 1234u && r.media_len == sizeof(media)
	              && memcmp(r.media, media, sizeof(media)) == 0 && r.call[7] == 0x5a,
	      "a whole frame did not read back on the local leg");
	CHECK(!fzn_live_read(out, n, &r), "a host would take a local whole frame from another host");
	w.kind = FZN_LIVE_MEDIA_OPEN;
	n = fzn_live_write(&w, out, sizeof(out));
	CHECK(n == FZN_LIVE_HEAD_LEN && fzn_live_read_local(out, n, &r) == 1 && r.kind == FZN_LIVE_MEDIA_OPEN,
	      "a channel's asking did not read back");
	CHECK(!fzn_live_read(out, n, &r), "a host would take a channel's asking from another host");
	w.kind = FZN_LIVE_ANSWER;
	n = fzn_live_write(&w, out, sizeof(out));
	CHECK(n && !fzn_live_read_local(out, n, &r), "the local reader took a word between hosts");
	w.kind = FZN_LIVE_MEDIA;
	w.media_len = FZN_LIVE_MEDIA_MAX + 1u;
	CHECK(!fzn_live_write(&w, out, sizeof(out)), "a whole frame past the most was written");
}

int main(void)
{
	test_words();
	test_going();
	test_carry_words();
	test_carry();
	test_reports();
	test_calls();
	test_ring_time();
	test_join();
	test_join_many();
	test_local_messages();
	printf("live_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
