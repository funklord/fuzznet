/*
 * A fuzz harness for what somebody this host does not know sends it, sec 2430:
 * whoever has its address, a code of its, or the network it is on.
 *
 *   hello, enter, line     a visit by password or key (`node/visit.h`), at the
 *                          host: asking for the door, asking to be let in, and
 *                          a line said once in;
 *   door, entered, reply   the same at the visitor, of a host that lies;
 *   ask, answer, refusal   an invite's three words (`node/invite.h`), the card
 *                          in parts that come in any order;
 *   offer                  a host heard on the local network (`node/offer.h`);
 *   code, group-ask,       a group's code, an asking to be let in by one, and
 *   group-answer           what its host says to that (`node/group_code.h`);
 *   asked, opened          the questions an opening carries, at the host that
 *                          answers, and their answers (`node/opening.h`);
 *   notice                 a host of another age (`node/ages.h`).
 *
 * WHAT IS SEALED is given its seal here, by ciphers anybody can work, so that
 * the bytes tried are those behind it: a stranger seals what they like.
 *
 * THE PROPERTIES: what reads is written back as exactly its bytes, where one
 * can write it; a name, a word or a code read is whole and can be shown; what
 * is refused leaves an exchange where it was, so that the true answer behind it
 * is still taken; an answer is never longer than its room; and a host keeps no
 * row for anybody it has not let in.
 */
#include "../ages.h"
#include "../group_code.h"
#include "../invite.h"
#include "../offer.h"
#include "../opening.h"
#include "../visit.h"
#include "../../contact/contact.h"
#include "../../session/box.h"
#include "../../wire/bytes.h"
#include "../../wire/test/fuzz_drive.h"
#include "../../wire/test/fuzz_ops.h"

enum {
	HELLO, ENTER, LINE, DOOR, ENTERED, REPLY, ASK, ANSWER, REFUSAL, OFFER, CODE, GROUP_ASK, GROUP_ANSWER, ASKED, OPENED, NOTICE,
	FUZZ_KINDS_N
};
#define FUZZ_KINDS 16u
_Static_assert(FUZZ_KINDS == (unsigned)FUZZ_KINDS_N, "every reader has its name");
static const char *const fuzz_kind[FUZZ_KINDS] = { "hello", "enter", "line", "door", "entered", "reply", "ask", "answer",
	"refusal", "offer", "code", "group-ask", "group-answer", "asked", "opened", "notice" };

#define NOW 1000000u
static const fzn_visit_ops_t OPS = { &FUZZ_AGREE, &FUZZ_HASH, &FUZZ_AEAD, &FUZZ_RNG, &FUZZ_SIGN };
static const uint8_t SELF[32] = { 1 }, OTHER[32] = { 2 }, SECRET[FZN_INVITE_SECRET_LEN] = { 3 }, FROM[] = "192.0.2.9";
static const fzn_cap_id_t MEMBER = { { 4 } };

/* ---- a visit ---------------------------------------------------------------- */

static fzn_agree_secret_t box_secret;
static fzn_visit_host_t host;
static fzn_visit_t visit;
static uint8_t sent[FZN_UDP_DATAGRAM_MAX]; /* the true word this turn, sealed */
static size_t sent_len;

static size_t sealed(const uint8_t *to, const uint8_t *plain, size_t len, uint8_t *out)
{
	size_t n = 0;

	return fzn_box_seal(&FUZZ_AGREE, &FUZZ_HASH, &FUZZ_AEAD, &FUZZ_RNG, to, plain, len, out, FZN_UDP_DATAGRAM_MAX, &n)
	                       == FZN_BOX_OK
	               ? n
	               : 0u;
}

/* THE SAME EXCHANGE EVERY TIME, as far as the word a case is about: `to` is that
 * word's reader. 1 with the true word in `sent`. */
static int exchange(unsigned to)
{
	static uint8_t word[FZN_UDP_DATAGRAM_MAX], plain[FZN_UDP_DATAGRAM_MAX];
	fzn_visit_attempt_t a;
	fzn_visitor_t *who;
	fzn_visit_code_t code;
	uint8_t seed[32] = { 9 };
	const uint8_t *box;
	size_t box_len, n = 0;

	fuzz_drawn = 0;
	memset(&code, 0, sizeof(code));
	if (fzn_agree_secret_install(&box_secret, &FUZZ_AGREE, seed) != FZN_AGREE_OK)
		return 0;
	memcpy(code.host, SELF, sizeof(SELF));
	memcpy(code.box, fzn_agree_secret_public(&box_secret), sizeof(code.box));
	code.port = 1u;
	fzn_visit_host_init(&host, &OPS, SELF, code.box);
	memset(&visit, 0, sizeof(visit));
	sent_len = fzn_visit_begin(&visit, &OPS, &code, sent, sizeof(sent));
	if (to == HELLO)
		return 1;
	if (!fzn_visit_host_box(&host, sent, sent_len, &box, &box_len)
	    || fzn_box_open(&box_secret, &FUZZ_AGREE, &FUZZ_HASH, &FUZZ_AEAD, box, box_len, plain, sizeof(plain), &n) != FZN_BOX_OK)
		return 0;
	sent_len = fzn_visit_host_hello(&host, plain, n, FROM, sizeof(FROM), "config", NOW, sent, sizeof(sent));
	if (to == DOOR)
		return sent_len != 0u;
	if (!fzn_visit_take(&visit, &OPS, sent, sent_len))
		return 0;
	n = fzn_visit_enter(&visit, &OPS, "login:al", (const uint8_t *)"horse", 5u, NOW, word, sizeof(word));
	if (n <= FZN_VISIT_OUTSIDE_LEN)
		return 0;
	sent_len = n - FZN_VISIT_OUTSIDE_LEN;
	memcpy(sent, word + FZN_VISIT_OUTSIDE_LEN, sent_len);
	if (to == ENTER)
		return 1;
	if (fzn_visit_host_enter(&host, sent, sent_len, FROM, sizeof(FROM), NOW, &a, word, sizeof(word), &n) != 1)
		return 0;
	sent_len = fzn_visit_host_in(&host, &a, a.principal, "config", "kept", 60u, 600u, NOW, sent, sizeof(sent));
	if (to == ENTERED)
		return sent_len != 0u;
	if (!fzn_visit_take(&visit, &OPS, sent, sent_len))
		return 0;
	sent_len = fzn_visit_line(&visit, &OPS, "status", 6u, NOW + 50u, sent, sizeof(sent));
	if (to == LINE)
		return sent_len != 0u;
	if (fzn_visit_host_line(&host, sent, sent_len, NOW + 90u, &who, (char *)plain, sizeof(plain), &n) != 1
	    || !fzn_visit_host_reply(&host, who, "ok all well\n", 12u))
		return 0;
	memcpy(sent, who->reply, who->reply_len);
	sent_len = who->reply_len;
	return 1;
}

static void visit_done(void)
{
	fzn_visit_end(&visit);
	fzn_visit_host_release(&host);
}

/* WHAT WAS SEALED IN `sent`, for a seed: this harness's seal leaves it as it is. */
static size_t boxed_plain(uint8_t *out)
{
	const size_t n = sent_len - FZN_BOX_OVERHEAD;

	memcpy(out, sent + FZN_BOX_HEAD_LEN, n);
	return n;
}

static void hello(const uint8_t *in, size_t len)
{
	static uint8_t out[FZN_UDP_DATAGRAM_MAX];
	size_t n;

	if (!fzn_visit_is_hello(in, len))
		return;
	fuzz_took();
	n = fzn_visit_host_hello(&host, in, len, FROM, sizeof(FROM), "config", NOW, out, sizeof(out));
	if (!n || n > len + FZN_BOX_OVERHEAD + FZN_VISIT_OUTSIDE_LEN)
		fuzz_fail("a stranger is answered with more than they sent, or not at all");
}

static void enter(const uint8_t *in, size_t len)
{
	static uint8_t box[FZN_UDP_DATAGRAM_MAX], out[FZN_UDP_DATAGRAM_MAX];
	static fzn_visit_attempt_t a;
	const size_t name_at = 2u + FZN_VISIT_NONCE_LEN + 2u * 32u - FZN_VISIT_COOKIE_LEN + 2u;
	size_t n, out_len = 0;
	int got;

	if (len > FZN_UDP_DATAGRAM_MAX - FZN_BOX_OVERHEAD || !(n = sealed(visit.door_key, in, len, box)))
		return;
	got = fzn_visit_host_enter(&host, box, n, FROM, sizeof(FROM), NOW, &a, out, sizeof(out), &out_len);
	if (host.n_rows)
		fuzz_fail("somebody not let in has a row");
	if (!got)
		return;
	fuzz_took();
	if (!fzn_node_auth_principal_ok(a.principal, strlen(a.principal)) || a.credential_len > sizeof(a.credential))
		fuzz_fail("an asking to be let in by what is no name");
	/* THE NAME IS ALL OF IT: nothing of it behind a nought. */
	if (len < name_at || strlen(a.principal) != in[name_at - 1u])
		fuzz_fail("an asking to be let in is not of the whole name it says");
	out_len = fzn_visit_host_in(&host, &a, a.principal, "config", "kept", 60u, 600u, NOW, out, sizeof(out));
	if (!out_len || host.n_rows != 1u)
		fuzz_fail("one let in is not in");
	if (fzn_visit_host_enter(&host, box, n, FROM, sizeof(FROM), NOW, &a, out, sizeof(out), &out_len) != 2 || host.n_rows != 1u)
		fuzz_fail("the same asking, come again, is judged again");
	(void)fzn_visit_host_sweep(&host, NOW + 61000u, NULL, NULL);
	if (host.n_rows)
		fuzz_fail("a visit outlives its time");
}

static void line(const uint8_t *in, size_t len)
{
	static char text[FZN_UDP_DATAGRAM_MAX];
	fzn_visitor_t *who = NULL;
	size_t n = 0;

	if (fzn_visit_host_line(&host, in, len, NOW + 90u, &who, text, sizeof(text), &n) != 1)
		return;
	fuzz_took();
	if (!who || n >= sizeof(text) || text[n])
		fuzz_fail("a line has no end, or nobody said it");
	if (who && !fzn_visit_host_reply(&host, who, "ok\n", 3u))
		fuzz_fail("a line taken cannot be answered");
	if (fzn_visit_host_line(&host, in, len, NOW + 91u, &who, text, sizeof(text), &n) != 2)
		fuzz_fail("a line come again is run again");
}

/* A LIE refused leaves the true word to be taken; one taken moves on. */
static void told(const uint8_t *in, size_t len, fzn_visit_state_t was)
{
	static uint8_t box[FZN_UDP_DATAGRAM_MAX];
	size_t n;

	if (len > FZN_UDP_DATAGRAM_MAX - FZN_BOX_OVERHEAD
	    || !(n = sealed(fzn_agree_secret_public(&visit.reply), in, len, box)))
		return;
	if (fzn_visit_take(&visit, &OPS, box, n)) {
		fuzz_took();
		if (visit.state == was)
			fuzz_fail("a visitor told something is where they were");
		if (visit.state == FZN_VISIT_AT_DOOR && !fzn_node_auth_audience_ok(visit.audience, strlen(visit.audience)))
			fuzz_fail("a door for what is no audience");
		return;
	}
	if (visit.state != was || !fzn_visit_take(&visit, &OPS, sent, sent_len))
		fuzz_fail("a lie refused keeps the true word out");
}

static void reply(const uint8_t *in, size_t len)
{
	static char text[FZN_UDP_DATAGRAM_MAX];
	size_t n = 0;

	if (!fzn_visit_reply(&visit, &OPS, in, len, text, sizeof(text), &n))
		return;
	fuzz_took();
	if (n >= sizeof(text) || text[n])
		fuzz_fail("a reply has no end");
}

/* ---- an invite --------------------------------------------------------------- */

static int shown_whole(const char *s, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		if ((unsigned char)s[i] < 0x20u || s[i] == 0x7f)
			return 0;
	return strlen(s) == n;
}

static void ask(const uint8_t *in, size_t len)
{
	char name[FZN_INVITE_NAME_MAX + 1u];

	if (fzn_invite_kind(in, len) != 1)
		return;
	fuzz_took();
	if (!fzn_invite_ask_name(in, len, name))
		return;
	if (!shown_whole(name, in[FZN_INVITE_ASK_LEN]))
		fuzz_fail("a device asks by a name that cannot be shown");
}

/* PARTS ONE AFTER THE OTHER, each behind its length. */
static void answer(const uint8_t *in, size_t len)
{
	static fzn_invite_card_t c;
	size_t at = 0;

	memset(&c, 0, sizeof(c));
	while (len - at > 2u) {
		const size_t want = fzn_get_be16(in + at), one = want < len - at - 2u ? want : len - at - 2u;

		if (fzn_invite_card_take(&c, SECRET, in + at + 2u, one)) {
			char here[FZN_INVITE_HERE_MAX + 1u];
			size_t n = c.len;

			fuzz_took();
			if (!c.len || c.len > sizeof(c.bytes) || FZN_INVITE_PARTS(c.len) != c.parts)
				fuzz_fail("a card whole is not its parts");
			if (fzn_invite_here_take(c.bytes, &n, here) && (n >= c.len || strlen(here) != c.len - n - 1u))
				fuzz_fail("what a card says of its host is not all it says");
			return;
		}
		at += 2u + one;
	}
}

static void refusal(const uint8_t *in, size_t len)
{
	char why[FZN_INVITE_WHY_MAX + 1u];

	if (!fzn_invite_refusal_open(in, len, SECRET, SELF, OTHER, &FUZZ_SIGN, why))
		return;
	fuzz_took();
	if (!shown_whole(why, len - FZN_INVITE_REFUSAL_HEAD))
		fuzz_fail("a refusal's words cannot be shown");
}

static void offer(const uint8_t *in, size_t len)
{
	static const uint8_t nonce[FZN_OFFER_NONCE_LEN] = { 5 };
	uint8_t got[FZN_OFFER_NONCE_LEN], probe[FZN_OFFER_PROBE_LEN], out[FZN_OFFER_PROBE_LEN];
	fzn_offer_t o;

	if (fzn_offer_probe_read(in, len, got)) {
		fuzz_took();
		fzn_offer_probe(got, probe);
		if (memcmp(probe, in, len) != 0)
			fuzz_fail("a question on the network has two spellings");
	} else if (fzn_offer_answer_read(in, len, nonce, &o)) {
		fuzz_took();
		if (fzn_offer_answer(&o, out, sizeof(out)) != len || memcmp(out, in, len) != 0 || strlen(o.name) != o.name_len)
			fuzz_fail("an offer has two spellings");
	}
}

/* ---- a group's code ------------------------------------------------------------ */

static void code(const uint8_t *in, size_t len)
{
	static uint8_t out[FZN_GROUP_CODE_MAX];
	static char text[FZN_GROUP_CODE_TEXT_MAX + 1u];
	static fzn_group_code_t c, back;
	size_t n;

	if (!fzn_group_code_decode(in, len, &c))
		return;
	fuzz_took();
	n = fzn_group_code_encode(&c, out, sizeof(out));
	if (n != len || memcmp(out, in, n) != 0)
		fuzz_fail("a group's code has two spellings");
	n = fzn_group_code_text(&c, text, sizeof(text));
	if (!n || !fzn_group_code_from_text(text, n, &back) || memcmp(back.group, c.group, sizeof(c.group)) != 0)
		fuzz_fail("a group's code cannot be passed on");
}

static void group_ask(const uint8_t *in, size_t len)
{
	static uint8_t out[FZN_GROUP_ASK_MAX];
	static fzn_group_ask_t a;
	size_t n;

	if (fzn_group_code_kind(in, len) != 1 || !fzn_group_ask_read(in, len, &FUZZ_SIGN, &MEMBER, SELF, NOW, &a))
		return;
	fuzz_took();
	if (a.card.name_len && !fzn_contact_name_ok(a.card.name, a.card.name_len))
		fuzz_fail("somebody asks by what is no name");
	n = fzn_group_answer_make(&a, NULL, &FUZZ_SIGN, out, sizeof(out));
	if (!n || fzn_group_code_kind(out, n) != 2)
		fuzz_fail("an asking taken cannot be answered");
	if (len < FZN_SIG_LEN || (n = fzn_group_ask_make(&a, &FUZZ_SIGN, out, sizeof(out))) < FZN_SIG_LEN)
		return;
	/* THE EARLIER LAYOUT is the later one without when it was asked. */
	if (n == len ? memcmp(out, in, n - FZN_SIG_LEN) != 0 : n != len + 8u)
		fuzz_fail("an asking has two spellings");
}

static void group_answer(const uint8_t *in, size_t len)
{
	static const uint8_t group[FZN_GROUP_ID_LEN] = { 6 }, nonce[FZN_GROUP_CODE_NONCE_LEN] = { 7 };
	char why[FZN_GROUP_ANSWER_WHY_MAX + 1u];
	int got;

	if (!(got = fzn_group_answer_read(in, len, &FUZZ_SIGN, SELF, OTHER, group, nonce, why)))
		return;
	fuzz_took();
	if (!shown_whole(why, strlen(why)) || (got == 1) != !why[0])
		fuzz_fail("one let in is told why not, or one refused is not");
}

/* ---- an opening ------------------------------------------------------------------ */

static size_t served(void *ctx, const uint8_t *request, size_t len, uint8_t *out, size_t cap)
{
	size_t i;

	(void)ctx;
	if (request[0] & 0x80u)
		return 0;
	for (i = 0; i < len && i < cap; i++)
		out[i] = (uint8_t)~request[i];
	return i;
}

static void opening_two(fzn_opening_t *o)
{
	static const uint8_t ONE[] = { 0x10, 1, 2, 3 }, TWO[] = { 0x11, 9, 8 }, GUESS[] = { 0xef, 0xfe, 0xfd, 0xfc };

	memset(o, 0, sizeof(*o));
	(void)fzn_opening_ask(o, ONE, sizeof(ONE), GUESS, sizeof(GUESS));
	(void)fzn_opening_ask(o, TWO, sizeof(TWO), NULL, 0u);
}

static void asked(const uint8_t *in, size_t len)
{
	static uint8_t out[4096];
	uint32_t small;
	size_t n = fzn_opening_answer(in, len, &FUZZ_HASH, served, NULL, out, sizeof(out));

	if (!n)
		return;
	fuzz_took();
	if (n > sizeof(out) || out[2] != in[2])
		fuzz_fail("an opening's answer is of other questions, or past its room");
	/* A REPLY WITH LESS ROOM says of each still, or nothing of any. */
	for (small = 0; small < 64u; small += 9u)
		if (fzn_opening_answer(in, len, &FUZZ_HASH, served, NULL, out, small) > small)
			fuzz_fail("an answer past its room");
}

static void opened(const uint8_t *in, size_t len)
{
	static const uint8_t ONE[] = { 0x10, 1, 2, 3 };
	const uint8_t *at = NULL;
	fzn_opening_t o;
	size_t n = 0;

	opening_two(&o);
	if (fzn_opening_take(&o, in, len)) {
		fuzz_took();
		if (o.same + o.differed + o.alone != 2u)
			fuzz_fail("an opening's answers are not as many as its questions");
		if (fzn_opening_known(&o, ONE, sizeof(ONE), &at, &n) && (!at || !n))
			fuzz_fail("an answer known is none");
	} else if (fzn_opening_known(&o, ONE, sizeof(ONE), &at, &n)) {
		fuzz_fail("an opening refused answers a question");
	}
	fzn_opening_end(&o);
}

static void notice(const uint8_t *in, size_t len)
{
	static const uint8_t frame[64] = { 3, 1, 4, 1, 5 };
	static fzn_node_ages_t a;
	static fzn_node_age_t rows[2];
	uint8_t who[FZN_PUBKEY_LEN], speaks, out[FZN_AGE_NOTICE_LEN];

	memset(&a, 0, sizeof(a));
	(void)fzn_node_ages_use(&a, rows, 2u);
	fzn_node_ages_asked(&a, OTHER, frame, sizeof(frame));
	if (fzn_node_ages_read(&a, in, len, who, &speaks)) {
		fuzz_took();
		if (memcmp(who, OTHER, sizeof(who)) != 0 || fzn_node_ages_note(&a, who, speaks, NOW) != FZN_NODE_AGES_NEW)
			fuzz_fail("a notice is of a host that was not asked");
	}
	if (fzn_age_notice(in, len, out) > sizeof(out) || (len && fzn_age_notice(in, len, out) >= len))
		fuzz_fail("a notice is longer than what it answers");
}

static void fuzz_one(const uint8_t *in, size_t len)
{
	const unsigned which = in[0] % FUZZ_KINDS;

	in++;
	len--;
	if (which <= REPLY) {
		if (!exchange(which))
			fuzz_fail("fixture: a visit");
		else if (which == HELLO)
			hello(in, len);
		else if (which == ENTER)
			enter(in, len);
		else if (which == LINE)
			line(in, len);
		else if (which == REPLY)
			reply(in, len);
		else
			told(in, len, which == DOOR ? FZN_VISIT_ASKING : FZN_VISIT_ENTERING);
		visit_done();
		return;
	}
	switch (which) {
	case ASK: ask(in, len); break;
	case ANSWER: answer(in, len); break;
	case REFUSAL: refusal(in, len); break;
	case OFFER: offer(in, len); break;
	case CODE: code(in, len); break;
	case GROUP_ASK: group_ask(in, len); break;
	case GROUP_ANSWER: group_answer(in, len); break;
	case ASKED: asked(in, len); break;
	case OPENED: opened(in, len); break;
	case NOTICE: notice(in, len); break;
	default: break;
	}
}

/* ---- the whole messages ------------------------------------------------------- */

static int a_card(fzn_contact_card_t *c)
{
	uint8_t agree[FZN_PREKEY_LEN] = { 8 };

	memset(c, 0, sizeof(*c));
	memcpy(c->host.owner, OTHER, sizeof(OTHER));
	if (fzn_prekey_issue(OTHER, agree, NOW * 2u, &FUZZ_SIGN, c->host.record) != FZN_PREKEY_OK)
		return 0;
	memcpy(c->seeds[0].address, "192.0.2.7", 9u);
	c->seeds[0].address_len = 9u;
	c->seeds[0].port = 29300u;
	c->seeds[0].transport = 1u;
	c->n_seeds = 1u;
	memcpy(c->name, "carol", 5u);
	c->name_len = 5u;
	c->expires_at = NOW + 5000u;
	return fzn_contact_card_sign(c, &FUZZ_SIGN) == FZN_CONTACT_CARD_OK;
}

static size_t fuzz_seed(unsigned which, uint8_t *out, size_t cap)
{
	static uint8_t card[2u * FZN_INVITE_PART_MAX];
	static fzn_group_code_t c;
	static fzn_group_ask_t a;
	uint8_t record[FZN_PREKEY_LEN_TOTAL] = { 1 }, nonce[FZN_OFFER_NONCE_LEN] = { 5 }, *const p = out + 1;
	fzn_opening_t o;
	fzn_invite_t inv;
	fzn_offer_t off;
	size_t n = 0, k;

	cap--;
	if (which <= REPLY) {
		out[0] = (uint8_t)which;
		if (!exchange(which))
			return 0;
		if (which == LINE || which == REPLY)
			memcpy(p, sent, n = sent_len);
		else if (which == HELLO) {
			const uint8_t *box;

			n = fzn_visit_host_box(&host, sent, sent_len, &box, &k) ? k - FZN_BOX_OVERHEAD : 0u;
			memcpy(p, box + FZN_BOX_HEAD_LEN, n);
		} else
			n = boxed_plain(p);
		visit_done();
		return n ? 1u + n : 0u;
	}
	which -= 6u;
	fuzz_drawn = 0;
	memset(&c, 0, sizeof(c));
	memset(&a, 0, sizeof(a));
	c.group[0] = a.group[0] = 6u;
	c.expires_at = a.expires_at = NOW + 900u;
	memcpy(c.name, "walkers", 7u);
	c.name_len = 7u;
	a.asked_at = NOW;
	a.nonce[0] = 7u;
	memcpy(a.target, SELF, sizeof(SELF));
	if (!a_card(&c.card) || !a_card(&a.card))
		return 0;
	switch (which) {
	case 0: /* an invite asked for, by name */
		out[0] = ASK;
		n = fzn_invite_ask_named(SECRET, record, "kitchen", p);
		break;
	case 1: /* its card, in two parts, the last first */
		out[0] = ANSWER;
		k = fzn_invite_here_put(card, 1000u, "0123456789abcdef fuzznetd");
		n = fzn_invite_answer(SECRET, card, k, 1u, p + 2u);
		fzn_put_be16(p, (uint16_t)n);
		k = fzn_invite_answer(SECRET, card, k, 0u, p + 4u + n);
		fzn_put_be16(p + 2u + n, (uint16_t)k);
		n += 4u + k;
		break;
	case 2:
		out[0] = REFUSAL;
		n = fzn_invite_refusal(SECRET, OTHER, "the person there said no to this device", &FUZZ_SIGN, p);
		break;
	case 3:
		out[0] = OFFER;
		fzn_offer_probe(nonce, p);
		n = FZN_OFFER_PROBE_LEN;
		break;
	case 4:
		out[0] = OFFER;
		memset(&inv, 0, sizeof(inv));
		memset(&off, 0, sizeof(off));
		memcpy(inv.where, "192.0.2.7", inv.where_len = 9u);
		inv.port = 29300u;
		memcpy(off.nonce, nonce, sizeof(nonce));
		memcpy(off.name, "kitchen", off.name_len = 7u);
		off.code_len = fzn_invite_text(&inv, off.code, sizeof(off.code));
		n = fzn_offer_answer(&off, p, cap);
		break;
	case 5:
		out[0] = CODE;
		n = fzn_group_code_encode(&c, p, cap);
		break;
	case 6:
		out[0] = GROUP_ASK;
		n = fzn_group_ask_make(&a, &FUZZ_SIGN, p, cap);
		break;
	case 7:
		out[0] = GROUP_ASK;
		n = fzn_group_ask_make_first(&a, &FUZZ_SIGN, p, cap);
		break;
	case 8:
	case 9:
		out[0] = GROUP_ANSWER;
		n = fzn_group_answer_make(&a, which == 8u ? NULL : "the code has been ended", &FUZZ_SIGN, p, cap);
		break;
	case 10:
		out[0] = ASKED;
		opening_two(&o);
		n = fzn_opening_query(&o, &FUZZ_HASH, p, cap);
		fzn_opening_end(&o);
		break;
	case 11:
		out[0] = OPENED;
		opening_two(&o);
		k = fzn_opening_query(&o, &FUZZ_HASH, card, sizeof(card));
		n = fzn_opening_answer(card, k, &FUZZ_HASH, served, NULL, p, cap);
		fzn_opening_end(&o);
		break;
	case 12: {
		static const uint8_t frame[64] = { 3, 1, 4, 1, 5 };

		out[0] = NOTICE;
		n = fzn_age_notice(frame, sizeof(frame), p);
		p[2] = 9u; /* a host of another generation than ours */
		break;
	}
	default:
		return 0;
	}
	return n ? 1u + n : 0u;
}

#include "../../wire/test/fuzz_drive.h"
