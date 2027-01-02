/*
 * A fuzz harness for what the other end of a call sends, sec 2430: a contact,
 * or whoever else is in a call of several.
 *
 *   word     a word of a call (`node/live.h`), every kind the schema has, and
 *            each person and device it lists;
 *   frames   frames' pieces in any order, put together as the host does, each
 *            counted as the quality of the line is;
 *   screen   a screen shown: a word of it read, and taken by the end that
 *            looks and the end that shows, as the call's window does;
 *   sound    frames by number into the buffer they are played from;
 *   ring     a device asked to ring, and what it answers.
 *
 * THE PROPERTIES: one encoding a word, so what reads writes back as exactly
 * its bytes; nothing read lies outside the bytes; a frame put together is what
 * its pieces say and no longer than one may be; the buffer holds no more than
 * its slots; and what the looking end asks for again is tiles its screen has.
 */
#include "../live.h"
#include "../ring.h"
#include "../../media/jitter.h"
#include "../../media/screen.h"
#include "../../wire/test/fuzz_drive.h"
#include "../../wire/bytes.h"

enum { WORD, FRAMES, SCREEN, SOUND, RING, RING_SAID, FUZZ_KINDS_N };
#define FUZZ_KINDS 6u
_Static_assert(FUZZ_KINDS == (unsigned)FUZZ_KINDS_N, "every reader has its name");
static const char *const fuzz_kind[FUZZ_KINDS] = { "word", "frames", "screen", "sound", "ring", "ring-said" };

/* WHETHER `n` at `p` lie in the `len` at `in`, or are none. */
static int within(const uint8_t *in, size_t len, const uint8_t *p, size_t n)
{
	return !n || (p >= in && n <= len && (size_t)(p - in) <= len - n);
}

static void word(const uint8_t *in, size_t len)
{
	static uint8_t again[FUZZ_IN_MAX];
	fzn_live_word_t w;
	size_t i, n;

	if (!fzn_live_read(in, len, &w))
		return;
	fuzz_took();
	if (!within(in, len, w.whom, w.whom ? FZN_PUBKEY_LEN : 0u) || !within(in, len, w.group, w.group ? FZN_LIVE_GROUP_LEN : 0u)
	    || !within(in, len, w.media, w.media_len) || !within(in, len, w.others, w.others_n * FZN_PUBKEY_LEN)
	    || !within(in, len, w.people, w.people_n * FZN_LIVE_PERSON_LEN)
	    || !within(in, len, w.hosts, w.hosts_n * FZN_LIVE_CARRIER_LEN) || !within(in, len, w.host, w.host ? FZN_PUBKEY_LEN : 0u))
		fuzz_fail("a word points outside its bytes");
	for (i = 0; i < w.people_n; i++) {
		fzn_live_person_t p;
		uint8_t one[FZN_LIVE_PERSON_LEN];

		if (fzn_live_person_read(&w, i, &p) && !fzn_live_person_write(&p, one))
			fuzz_fail("a person read cannot be written");
	}
	for (i = 0; i < w.hosts_n; i++) {
		fzn_live_carrier_t c;
		uint8_t one[FZN_LIVE_CARRIER_LEN];

		if (fzn_live_carrier_read(&w, i, &c)
		    && (!fzn_live_carrier_write(&c, one) || memcmp(one, w.hosts + i * FZN_LIVE_CARRIER_LEN, sizeof(one)) != 0))
			fuzz_fail("a device of the list is not its own bytes");
	}
	/* MORE THAN A DATAGRAM HOLDS came in no datagram, and the writer refuses it. */
	if (w.people_n > FZN_LIVE_PEOPLE_MAX || w.hosts_n > FZN_LIVE_CARRIERS_MAX || w.others_n > FZN_LIVE_OTHERS_MAX)
		return;
	n = fzn_live_write(&w, again, sizeof(again));
	/* A RING OF NO GROUP IN THE LONG FORM is what builds of a time said, the group
	 * all noughts (sec 2021): the one word with two spellings. */
	if (w.kind == FZN_LIVE_RING && !w.group && len == FZN_LIVE_RING_LEN)
		n = n == FZN_LIVE_RING_SHORT_LEN ? len : 0u;
	if (n != len || memcmp(again, in, n) != 0)
		fuzz_fail("a word has two spellings");
}

/* PIECES: stream, from, number, piece, of how many, and a length as the split makes it
 * or not, six bytes each, every byte of a piece its own number. */
static void frames(const uint8_t *in, size_t len)
{
	static fzn_live_join_t j;
	static uint8_t media[FZN_LIVE_PIECE_MEDIA + 8u];
	fzn_live_stats_t st;
	size_t i, k;
	uint64_t now = 1000u;

	memset(&j, 0, sizeof(j));
	memset(&st, 0, sizeof(st));
	for (i = 0; i + 6u <= len && i < 6u * 512u; i += 6u) {
		fzn_live_word_t w, whole;
		int r;

		memset(&w, 0, sizeof(w));
		w.kind = FZN_LIVE_FRAME;
		w.stream = in[i] & 3u;
		w.from = (uint16_t)(in[i] >> 6);
		w.seq = (uint32_t)((int32_t)(int8_t)in[i + 1u]);
		w.at_ms = (uint32_t)in[i + 2u] << 24 | in[i + 1u];
		w.piece = in[i + 3u];
		w.pieces = in[i + 4u];
		w.media_len = in[i + 5u] < 0x80u ? FZN_LIVE_PIECE_MEDIA : (size_t)(in[i + 5u] & 0x7fu) * sizeof(media) / 0x7fu;
		w.media = media;
		memset(media, (int)w.piece, sizeof(media));
		now += in[i + 2u];
		fzn_live_count(&st, w.seq, w.at_ms, now);
		r = fzn_live_join(&j, &w, &whole);
		if (r != 1)
			continue;
		fuzz_took();
		if (whole.media_len > FZN_LIVE_MEDIA_MAX) {
			fuzz_fail("a frame longer than one may be");
			continue;
		}
		for (k = 0; w.pieces > 1u && k < whole.media_len; k++)
			if (whole.media[k] != (uint8_t)(k / FZN_LIVE_PIECE_MEDIA)) {
				fuzz_fail("a frame is not its pieces in order");
				break;
			}
	}
}

static void screen(const uint8_t *in, size_t len)
{
	static uint8_t again[FUZZ_IN_MAX];
	static fzn_screen_out_t shows;
	fzn_screen_in_t looks;
	fzn_screen_word_t w, back;
	uint64_t now = 100000u;
	size_t at = 0, i, n;

	memset(&looks, 0, sizeof(looks));
	fzn_screen_out_begin(&shows, 0u);
	(void)fzn_screen_out_size(&shows, 700u, 500u);
	for (i = 0; i < 4u; i++)
		fzn_screen_out_sent(&shows, i, 900u, now);
	/* WORDS ONE AFTER THE OTHER, each behind its length. */
	while (len - at > 2u) {
		const size_t want = fzn_get_be16(in + at);
		const size_t one = want < len - at - 2u ? want : len - at - 2u;
		const uint8_t *const p = in + at + 2u;
		int took;

		at += 2u + one;
		now += 300u;
		if (!fzn_screen_read(p, one, &w))
			continue;
		fuzz_took();
		n = fzn_screen_write(&w, again, sizeof(again));
		if (n != one || memcmp(again, p, n) != 0)
			fuzz_fail("a word of a screen has two spellings");
		if (w.kind == FZN_SCREEN_SEEN) {
			(void)fzn_screen_out_heard(&shows, &w, now);
			if (shows.rate < FZN_SCREEN_RATE_LEAST || shows.rate > FZN_SCREEN_RATE_MOST)
				fuzz_fail("a screen is sent faster or slower than it may be");
			(void)fzn_screen_out_next(&shows, now);
			continue;
		}
		took = fzn_screen_in_take(&looks, &w, (uint32_t)at, now);
		if (!(took & FZN_SCREEN_TOOK_WORD))
			continue;
		if (w.kind == FZN_SCREEN_TILE) {
			unsigned x, y, wide, high;

			fzn_screen_tile_at(w.width, w.height, w.number, &x, &y, &wide, &high);
			if (!wide || !high || x + wide > w.width || y + high > w.height)
				fuzz_fail("a tile lies outside its screen");
			fzn_screen_in_drew(&looks, &w);
		}
		if (w.kind == FZN_SCREEN_STATE) {
			n = fzn_screen_in_seen(&looks, &w, again, FZN_SCREEN_WORD_MAX);
			if (!n || !fzn_screen_read(again, n, &back))
				fuzz_fail("what is seen of a screen cannot be said");
			for (i = 0; n && i < back.missing_n; i++)
				if (fzn_get_be16(back.missing + 2u * i) >= fzn_screen_tiles(w.width, w.height))
					fuzz_fail("a tile the screen has not is asked for");
		}
	}
}

/* FRAMES BY NUMBER, six bytes each: what to do, the number, and a length. */
static void sound(const uint8_t *in, size_t len)
{
	static fzn_jitter_t j;
	static uint8_t frame[FZN_JITTER_FRAME_MAX + 256u], out[FZN_JITTER_FRAME_MAX];
	size_t i, n;

	fzn_jitter_init(&j);
	for (i = 0; i + 6u <= len && i < 6u * 2048u; i += 6u) {
		const uint32_t seq = fzn_get_be32(in + i + 1u);

		if (in[i] & 1u) {
			n = (size_t)in[i + 5u] * 3u;
			memset(frame, (int)(seq & 0xffu), sizeof(frame));
			if (fzn_jitter_take(&j, seq, frame, n) && n > FZN_JITTER_FRAME_MAX)
				fuzz_fail("a frame longer than a slot is taken");
		} else if (fzn_jitter_pull(&j, out, sizeof(out), &n)) {
			fuzz_took();
			if (n > sizeof(out) || (n && out[0] != out[n - 1u]))
				fuzz_fail("what is played is no frame that came");
		}
		if (fzn_jitter_held(&j) > FZN_JITTER_SLOTS || fzn_jitter_target(&j) > FZN_JITTER_TARGET_MAX || !fzn_jitter_target(&j))
			fuzz_fail("the buffer is beyond its bounds");
	}
}

static void ring(const uint8_t *in, size_t len)
{
	static const uint8_t WHO[FZN_RING_KEY_LEN] = { 7 };
	char id[FZN_RING_ID_HEX + 1u], again[64];
	fzn_rings_here_t here;
	unsigned for_s, left_s;
	int what;
	size_t n;

	what = fzn_ring_ask_read(in, len, id, &for_s);
	if (!what)
		return;
	fuzz_took();
	n = fzn_ring_ask_write(what, id, for_s, again, sizeof(again));
	if (n != len || memcmp(again, in, n) != 0)
		fuzz_fail("an asking to ring has two spellings");
	memset(&here, 0, sizeof(here));
	(void)fzn_ring_here_begin(&here, WHO, id, for_s, 1000u);
	(void)fzn_ring_here_state(&here, WHO, id, 2000u, &left_s);
	(void)fzn_ring_here_stop(&here, WHO, id, 3000u);
	(void)fzn_ring_here_expire(&here, UINT64_MAX / 2u);
	if (fzn_ring_here_live(&here))
		fuzz_fail("a ring is there when its time is long past");
	fzn_rings_here_free(&here);
}

static void ring_said(const uint8_t *in, size_t len)
{
	static const uint8_t KEY[FZN_RING_KEY_LEN] = { 9 };
	fzn_rings_out_t out;
	fzn_ring_out_t *o;
	unsigned left_s;
	const fzn_ring_state_t said = fzn_ring_answer_read(in, len, &left_s);

	if (said == FZN_RING_NONE)
		return;
	fuzz_took();
	if (said >= FZN_RING_STATES || left_s > FZN_RING_REFUSE_3_S)
		fuzz_fail("an answer to a ring out of range");
	memset(&out, 0, sizeof(out));
	o = fzn_ring_out_begin(&out, KEY, &KEY, 1u, "0123456789abcdef", 1000u);
	if (o) {
		fzn_ring_leg_asked(o, 0u);
		fzn_ring_leg_said(o, 0u, said, left_s, 1200u);
		(void)fzn_ring_out_settle(o, 1300u);
		(void)fzn_ring_out_left(o, 1400u);
	}
	fzn_rings_out_free(&out);
}

static void fuzz_one(const uint8_t *in, size_t len)
{
	static void (*const READ[FUZZ_KINDS])(const uint8_t *in, size_t len) = { word, frames, screen, sound, ring, ring_said };

	READ[in[0] % FUZZ_KINDS](in + 1, len - 1u);
}

/* ---- the whole messages --------------------------------------------------- */

static size_t word_seed(unsigned which, uint8_t *out, size_t cap)
{
	static const fzn_live_kind_t KINDS[] = { FZN_LIVE_RING, FZN_LIVE_RING, FZN_LIVE_ANSWER, FZN_LIVE_DECLINE, FZN_LIVE_HANGUP,
		FZN_LIVE_FRAME, FZN_LIVE_REPORT, FZN_LIVE_PARTICIPANT, FZN_LIVE_RINGING, FZN_LIVE_NO_ANSWER, FZN_LIVE_BUSY,
		FZN_LIVE_ANSWERED_ELSEWHERE, FZN_LIVE_DECLINED_ELSEWHERE, FZN_LIVE_OTHERS, FZN_LIVE_GOING, FZN_LIVE_CARRIERS,
		FZN_LIVE_HERE, FZN_LIVE_CARRIED, FZN_LIVE_BRING };
	static const uint8_t KEYS[3u * FZN_PUBKEY_LEN] = { 1, 2, 3, 4 };
	static uint8_t people[2u * FZN_LIVE_PERSON_LEN], hosts[2u * FZN_LIVE_CARRIER_LEN];
	fzn_live_person_t p;
	fzn_live_carrier_t c;
	fzn_live_word_t w;
	unsigned i;

	if (which >= sizeof(KINDS) / sizeof(KINDS[0]))
		return 0;
	memset(&p, 0, sizeof(p));
	memset(&c, 0, sizeof(c));
	for (i = 0; i < 2u; i++) {
		p.index = c.index = (uint16_t)(i + 1u);
		p.state = (uint8_t)(FZN_LIVE_IN + i);
		c.may = (uint8_t)(1u + i);
		if (!fzn_live_person_write(&p, people + i * FZN_LIVE_PERSON_LEN)
		    || !fzn_live_carrier_write(&c, hosts + i * FZN_LIVE_CARRIER_LEN))
			return 0;
	}
	memset(&w, 0, sizeof(w));
	w.kind = KINDS[which];
	memcpy(w.call, "fuzzcall", FZN_LIVE_CALL_LEN);
	w.kinds = 3u;
	w.whom = w.host = KEYS;
	w.group = which == 1u || w.kind == FZN_LIVE_GOING ? KEYS + FZN_PUBKEY_LEN : NULL;
	w.stream = FZN_LIVE_AUDIO;
	w.from = 2u;
	w.seq = 77u;
	w.pieces = 2u;
	w.media = w.others = KEYS;
	w.media_len = 60u;
	w.others_total = w.people_total = w.hosts_total = 5u;
	w.others_n = 3u;
	w.people = people;
	w.hosts = hosts;
	w.people_n = w.hosts_n = 2u;
	w.turn = 4u;
	w.how = FZN_LIVE_TAKEN;
	w.power = FZN_LIVE_POWER_MAINS;
	return fzn_live_write(&w, out, cap);
}

static size_t screen_seed(uint8_t *out, size_t cap)
{
	static const uint8_t VERSIONS[] = { 1, 2, 0, 3, 1, 1, 1, 1, 1, 1, 1, 1 }, MISSING[] = { 0, 1, 0, 3 }, PICTURE[] = { 0xff, 0xd8, 9 };
	fzn_screen_word_t w;
	size_t at = 0, n;
	unsigned i;

	for (i = 0; i < 4u; i++) {
		static const fzn_screen_kind_t KINDS[] = { FZN_SCREEN_STATE, FZN_SCREEN_TILE, FZN_SCREEN_SEEN, FZN_SCREEN_OVER };

		memset(&w, 0, sizeof(w));
		w.kind = KINDS[i];
		w.share = 1u;
		w.width = 700u;
		w.height = 500u;
		w.versions = VERSIONS;
		w.number = 2u;
		w.version = 4u;
		w.picture = PICTURE;
		w.picture_len = sizeof(PICTURE);
		w.waited_ms = 30u;
		w.missing = MISSING;
		w.missing_n = 2u;
		if (!(n = fzn_screen_write(&w, out + at + 2u, cap - at - 2u)))
			return 0;
		fzn_put_be16(out + at, (uint16_t)n);
		at += 2u + n;
	}
	return at;
}

static size_t fuzz_seed(unsigned which, uint8_t *out, size_t cap)
{
	uint8_t *const p = out + 1;
	size_t n = word_seed(which, p, cap - 1u);
	unsigned i;

	out[0] = WORD;
	if (n)
		return 1u + n;
	which -= 19u;
	switch (which) {
	case 0: /* three frames of three, the second's pieces out of order */
		out[0] = FRAMES;
		for (i = 0; i < 9u; i++) {
			const uint8_t op[6] = { 2u, (uint8_t)(i / 3u), 20u, (uint8_t)(i / 3u == 1u ? 2u - i % 3u : i % 3u), 3u,
				(uint8_t)(i % 3u == 2u && i / 3u != 1u ? 0xa0u : 0u) };

			memcpy(p + 6u * i, op, sizeof(op));
		}
		return 1u + 54u;
	case 1:
		out[0] = SCREEN;
		n = screen_seed(p, cap - 1u);
		return n ? 1u + n : 0u;
	case 2: /* a frame in, one out, from number 5 on */
		out[0] = SOUND;
		for (i = 0; i < 40u; i++) {
			p[6u * i] = i < 4u || i % 2u ? 1u : 0u;
			fzn_put_be32(p + 6u * i + 1u, 5u + i);
			p[6u * i + 5u] = 30u;
		}
		return 1u + 240u;
	case 3:
	case 4:
		out[0] = RING;
		n = fzn_ring_ask_write(which == 3u ? 1 : 2, "0123456789abcdef", 120u, (char *)p, cap - 1u);
		return n ? 1u + n : 0u;
	case 5:
		out[0] = RING_SAID;
		memcpy(p, "rings 117", 9u);
		return 10u;
	case 6:
		out[0] = RING_SAID;
		memcpy(p, "denied 86000", 12u);
		return 13u;
	default:
		return 0;
	}
}

#include "../../wire/test/fuzz_drive.h"
