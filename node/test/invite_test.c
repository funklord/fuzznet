/* node invite_test -- an invite, sec 896: its text, the exchange's boxes'
 * contents, a refusal's words (sec 2035), and what a host keeps of it.
 */

#include "../invite.h"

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
			fprintf(stderr, "  FAIL invite_test.c:%d: %s\n", __LINE__, what);       \
		}                                                                              \
	} while (0)

static void a_invite(fzn_invite_t *in)
{
	memset(in, 0, sizeof(*in));
	memset(in->host, 0x11, sizeof(in->host));
	memset(in->agree, 0x22, sizeof(in->agree));
	memset(in->secret, 0x33, sizeof(in->secret));
	memcpy(in->where, "192.168.1.20", 12u);
	in->where_len = 12u;
	in->port = 7001u;
}

static void test_text(void)
{
	fzn_invite_t in, back;
	char text[FZN_INVITE_TEXT_MAX], other[FZN_INVITE_TEXT_MAX];
	size_t n, i;

	a_invite(&in);
	n = fzn_invite_text(&in, text, sizeof(text));
	CHECK(n > FZN_INVITE_TEXT_PREFIX_LEN && n == strlen(text), "an invite writes as text");
	CHECK(memcmp(text, "FZI1:", 5u) == 0, "under its prefix");
	for (i = 0; i < n; i++)
		if (!strchr("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567:FI1", text[i]))
			break;
	CHECK(i == n, "in what a QR code's alphanumeric mode takes");
	CHECK(fzn_invite_parse(text, n, &back) && memcmp(&in, &back, sizeof(in)) == 0,
	      "and reads back whole");
	printf("invite_test: a text of %zu characters for a 12 byte address\n", n);

	/* THE LONGEST. */
	memset(in.where, 'a', FZN_INVITE_WHERE_MAX);
	in.where_len = FZN_INVITE_WHERE_MAX;
	n = fzn_invite_text(&in, text, sizeof(text));
	CHECK(n && n + 1u <= FZN_INVITE_TEXT_MAX && fzn_invite_parse(text, n, &back)
	              && back.where_len == FZN_INVITE_WHERE_MAX,
	      "the longest address fits its bound");

	/* REFUSED TO WRITE. */
	a_invite(&in);
	in.port = 0;
	CHECK(fzn_invite_text(&in, text, sizeof(text)) == 0, "no port, no invite");
	a_invite(&in);
	in.where[0] = ' ';
	CHECK(fzn_invite_text(&in, text, sizeof(text)) == 0, "an address out of shape");
	a_invite(&in);
	in.where_len = 0;
	CHECK(fzn_invite_text(&in, text, sizeof(text)) == 0, "no address");

	/* REFUSED TO READ. */
	a_invite(&in);
	n = fzn_invite_text(&in, text, sizeof(text));
	CHECK(!fzn_invite_parse("FZN4:AAAA", 9u, &back), "a card is no invite");
	CHECK(!fzn_invite_parse(text, FZN_INVITE_TEXT_PREFIX_LEN, &back), "the prefix alone");
	CHECK(!fzn_invite_parse(text, 40u, &back), "a text cut short");
	memcpy(other, text, n + 1u);
	other[20] = 'a';
	CHECK(!fzn_invite_parse(other, n, &back), "a letter out of the alphabet");
	other[20] = '\0';
	CHECK(!fzn_invite_parse(other, n, &back), "a NUL inside");
	memcpy(other, text, n + 1u);
	other[n] = 'A';
	other[n + 1u] = 'A';
	CHECK(!fzn_invite_parse(other, n + 2u, &back) || back.where_len == in.where_len + 1u,
	      "a text grown reads as nothing, or as its own address");
}

static void test_exchange(void)
{
	uint8_t secret[FZN_INVITE_SECRET_LEN], wrong[FZN_INVITE_SECRET_LEN];
	uint8_t record[FZN_PREKEY_LEN_TOTAL], ask[FZN_INVITE_ASK_LEN];
	uint8_t answer[FZN_INVITE_ANSWER_MAX];
	static uint8_t card[2000];
	static fzn_invite_card_t got;
	size_t i, n;

	memset(secret, 0x55, sizeof(secret));
	memset(wrong, 0x56, sizeof(wrong));
	memset(record, 0x66, sizeof(record));
	for (i = 0; i < sizeof(card); i++)
		card[i] = (uint8_t)(i * 7u);
	fzn_invite_ask(secret, record, ask);
	CHECK(fzn_invite_kind(ask, sizeof(ask)) == 1, "an ask is one");
	CHECK(fzn_invite_kind(ask, sizeof(ask) - 1u) == 0, "cut short it is nothing");
	CHECK(fzn_invite_kind((const uint8_t *)"\x01\x02\x03\x04", 4u) == 0, "nor is anything else");
	{
		/* THE MACHINE'S NAME, all of it, sec 2430: one with a nought in it was the name
		 * before the nought, and so that of the machine the invite was made for. */
		uint8_t named[FZN_INVITE_ASK_NAMED_MAX];
		char name[FZN_INVITE_NAME_MAX + 1u];

		n = fzn_invite_ask_named(secret, record, "hosts", named);
		CHECK(n && fzn_invite_ask_name(named, n, name) && !strcmp(name, "hosts"), "the name an ask carries");
		named[n - 1u] = '\0';
		CHECK(!fzn_invite_ask_name(named, n, name), "a name with a nought in it is the name before it");
		named[n - 1u] = 0x1bu;
		CHECK(!fzn_invite_ask_name(named, n, name), "a name no screen should show is one");
	}

	n = fzn_invite_answer(secret, card, sizeof(card), 2u, answer);
	CHECK(n == FZN_INVITE_ANSWER_HEAD + 200u && fzn_invite_kind(answer, n) == 2,
	      "the last part is what is left");
	CHECK(fzn_invite_answer(secret, card, sizeof(card), 3u, answer) == 0, "and none follows");
	CHECK(!fzn_invite_card_take(&got, wrong, answer, n), "another invite's answer is not taken");
	CHECK(got.parts == 0u, "and changes nothing");
	CHECK(!fzn_invite_card_take(&got, secret, answer, n), "out of order, it waits");
	n = fzn_invite_answer(secret, card, sizeof(card), 0u, answer);
	CHECK(!fzn_invite_card_take(&got, secret, answer, n), "for the rest");
	CHECK(!fzn_invite_card_take(&got, secret, answer, n), "and a part sent twice is one part");
	n = fzn_invite_answer(secret, card, sizeof(card), 1u, answer);
	CHECK(fzn_invite_card_take(&got, secret, answer, n) && got.len == sizeof(card)
	              && memcmp(got.bytes, card, sizeof(card)) == 0,
	      "whole, in any order");

	memset(&got, 0, sizeof(got));
	/* WHAT GOES WITH A CARD, sec 1771: put after it, and taken off as it was. */
	{
		static uint8_t with[FZN_INVITE_CARD_MAX];
		char here[FZN_INVITE_HERE_MAX + 1u], longest[FZN_INVITE_HERE_MAX + 2u];
		static const char *const good[] = { "", "0123456789abcdef", "0123456789abcdef se.vibes.fuzz-net_2" };
		static const char *const bad[] = { "0123456789abcde", "0123456789abcdeg", "0123456789abcdef ",
			                           "0123456789abcdefx", "0123456789abcdef a b", "0123456789abcdef a\nb" };
		size_t k, len;

		for (k = 0; k < 3u; k++) {
			memset(with, 7, sizeof(with));
			len = fzn_invite_here_put(with, 100u, good[k]);
			CHECK(len == 101u + strlen(good[k]) && fzn_invite_here_take(with, &len, here) && len == 100u
			              && !strcmp(here, good[k]),
			      "what is said of a host comes back, and the card's own length");
		}
		for (k = 0; k < 6u; k++) {
			CHECK(!fzn_invite_here_put(with, 100u, bad[k]), "and what may not be said of one is not put");
			memset(with, 7, 100u);
			memcpy(with + 100, bad[k], strlen(bad[k]));
			with[100u + strlen(bad[k])] = (uint8_t)strlen(bad[k]);
			len = 101u + strlen(bad[k]);
			CHECK(!fzn_invite_here_take(with, &len, here), "nor taken, however it was put");
		}
		memset(longest, 'a', sizeof(longest) - 1u);
		longest[16] = ' ';
		longest[sizeof(longest) - 1u] = '\0';
		CHECK(!fzn_invite_here_put(with, 100u, longest) && fzn_invite_here_put(with, FZN_PROVISION_MAX_LEN, longest + 1u) == 0,
		      "one past its bound is refused");
		/* WHAT LIES BEFORE THE CARD is none of it, however well it reads. */
		memcpy(with, "0123456789abcdef", 16u);
		with[16] = 16u;
		len = 4u;
		CHECK(!fzn_invite_here_take(with + 13, &len, here), "and one said to be longer than all there is");
	}
	n = fzn_invite_answer(secret, card, 100u, 0u, answer);
	CHECK(fzn_invite_card_take(&got, secret, answer, n) && got.len == 100u,
	      "a small card is one part");
	/* A PART PAST THE ROOM, a stranger's numbers. */
	memset(&got, 0, sizeof(got));
	n = fzn_invite_answer(secret, card, 1000u, 0u, answer);
	answer[FZN_INVITE_MARK_LEN + FZN_INVITE_SECRET_LEN] = 200u;
	answer[FZN_INVITE_MARK_LEN + FZN_INVITE_SECRET_LEN + 1u] = 255u;
	CHECK(!fzn_invite_card_take(&got, secret, answer, n) && got.parts == 0u,
	      "a part past the room is refused");
	answer[FZN_INVITE_MARK_LEN + FZN_INVITE_SECRET_LEN] = 3u;
	answer[FZN_INVITE_MARK_LEN + FZN_INVITE_SECRET_LEN + 1u] = 2u;
	CHECK(!fzn_invite_card_take(&got, secret, answer, n), "a part past its own count too");
	answer[FZN_INVITE_MARK_LEN + FZN_INVITE_SECRET_LEN] = 0u;
	answer[FZN_INVITE_MARK_LEN + FZN_INVITE_SECRET_LEN + 1u] = 0u;
	CHECK(!fzn_invite_card_take(&got, secret, answer, n), "no parts at all too");
}

static fzn_invite_open_t *row_lapsed(fzn_invite_open_t *r)
{
	r->claimed = 0;
	return r;
}

/* WHY NOT, sec 2189: said to whoever asks by a code that lets it in no more; and one a
 * device has joined by still answers that device, once every code is ended. */
static void test_ended(fzn_invites_t *t, uint8_t s[FZN_INVITE_SECRET_LEN], const uint8_t *dev, const uint8_t *other)
{
	const fzn_invite_open_t *row = fzn_invites_row(t, s);
	fzn_invite_open_t *r;
	const char *why;

	CHECK(row && (why = fzn_invite_why_not(row, dev, 800u)) != NULL && strstr(why, "ended there") && fzn_invite_why_final(why),
	      "a code ended is not said to be");
	CHECK(fzn_invites_add(t, (const uint8_t *)"another secret, of enough bytes.", 0, 0, 801u, 900u) != NULL
	              && fzn_invites_row(t, s) != NULL,
	      "an ended code's row went to a new one while its asker may ask still");
	s[2] = 0xccu;
	r = fzn_invites_add(t, s, 0, 1, 1000u, 90000u);
	CHECK(r && !fzn_invite_why_not(r, dev, 1001u), "an open code says no");
	if (!r)
		return;
	r->asked = 1;
	memcpy(r->device, dev, FZN_PUBKEY_LEN);
	CHECK(!fzn_invite_why_not(r, dev, 1001u) && (why = fzn_invite_why_not(r, other, 1001u)) != NULL
	              && strstr(why, "another device is waiting") && !fzn_invite_why_final(why)
	              && !fzn_invite_why_final("this device is already paired here") && !fzn_invite_why_final(NULL),
	      "one waiting is refused, or another is not told why");
	/* THE CODE ENDED while it waits is no word about the device. */
	{
		fzn_invite_open_t was = *r;

		fzn_invite_end(r, 0, 1001u);
		CHECK((why = fzn_invite_why_not(r, dev, 1002u)) != NULL && strstr(why, "ended there"),
		      "a device whose code was ended as it waited heard that a person had said no to it");
		*r = was;
	}
	fzn_invite_end(r, 1, 1001u);
	CHECK(!fzn_invites_waiting(t, dev, 1002u) && r->expires_at == 1001u + FZN_INVITE_ASK_FOR_S
	              && (why = fzn_invite_why_not(r, dev, 1002u)) != NULL && strstr(why, "said no to this device")
	              && fzn_invite_why_final(why),
	      "a device turned away waits on, or is not told");
	s[2] = 0xbbu;
	r = fzn_invites_add(t, s, 0, 0, 5000u, 90000u);
	CHECK(r != NULL, "fixture: a code to join by");
	if (!r)
		return;
	r->claimed = 1;
	memcpy(r->device, dev, FZN_PUBKEY_LEN);
	CHECK(fzn_invites_clear(t, 5001u) == 0u && fzn_invites_find(t, s, dev, 5001u) == r && !fzn_invite_why_not(r, dev, 5001u)
	              && (why = fzn_invite_why_not(r, other, 5001u)) != NULL && strstr(why, "used by another")
	              && fzn_invite_why_final(why),
	      "the device that joined is answered no more once every code is ended, or another is not told why");
	CHECK(fzn_invites_row(t, s) == r && !strcmp(fzn_invite_why_not(row_lapsed(r), other, 90001u),
	                                            "that code is past its time: ask for a new one")
	              && fzn_invite_why_final("that code is past its time: ask for a new one"),
	      "a code past its time is not said to be");
}

static void test_table(void)
{
	static fzn_invites_t t;
	uint8_t s[FZN_INVITE_SECRET_LEN], dev[FZN_PUBKEY_LEN], other[FZN_PUBKEY_LEN];
	fzn_invite_open_t *r;
	size_t i;

	memset(s, 1, sizeof(s));
	memset(dev, 2, sizeof(dev));
	memset(other, 3, sizeof(other));
	r = fzn_invites_add(&t, s, 1, 0, 100u, 700u);
	CHECK(r && r->delegable && fzn_invites_live(&t, 100u) == 1u, "an invite is open");
	CHECK(fzn_invites_find(&t, s, dev, 699u) == r, "found within its life");
	CHECK(fzn_invites_find(&t, s, dev, 700u) == NULL, "and not past it");
	r->claimed = 1;
	memcpy(r->device, dev, sizeof(dev));
	CHECK(fzn_invites_find(&t, s, dev, 900u) == r, "its device may ask again, even late");
	CHECK(fzn_invites_find(&t, s, other, 200u) == NULL, "ONE USE: another device may not");
	CHECK(fzn_invites_live(&t, 200u) == 0u, "and it is no longer open");

	memset(s, 9, sizeof(s));
	CHECK(fzn_invites_find(&t, s, dev, 200u) == NULL, "a secret nobody issued");

	/* AS MANY AS ARE MADE, sec 903. */
	for (i = 0; i < 5000u; i++) {
		s[0] = (uint8_t)i;
		s[1] = (uint8_t)(i >> 8);
		s[2] = 0xeeu;
		CHECK(fzn_invites_add(&t, s, 0, 0, 100u, 700u) != NULL, "room for every invite");
	}
	s[0] = 7u;
	s[1] = 0u;
	CHECK(fzn_invites_find(&t, s, dev, 200u) != NULL, "and the first still found past a growth");
	CHECK(fzn_invites_live(&t, 200u) == 5000u, "all of them open");
	{
		size_t cap = t.cap;

		s[2] = 0xddu;
		CHECK(fzn_invites_add(&t, s, 0, 0, 800u, 900u) != NULL && t.cap == cap,
		      "a lapsed one gives way before the table grows");
	}
	CHECK(fzn_invites_clear(&t, 800u) == 1u && fzn_invites_live(&t, 800u) == 0u
	              && fzn_invites_find(&t, s, dev, 800u) == NULL,
	      "ended, nobody comes in by it");
	test_ended(&t, s, dev, other);
}

/* A DEVICE WAITING ON A PERSON. */
static void test_confirmed(void)
{
	static fzn_invites_t t;
	uint8_t s[FZN_INVITE_SECRET_LEN], dev[FZN_PUBKEY_LEN], other[FZN_PUBKEY_LEN];
	fzn_invite_open_t *r;

	memset(s, 4, sizeof(s));
	memset(dev, 5, sizeof(dev));
	memset(other, 6, sizeof(other));
	r = fzn_invites_add(&t, s, 1, 1, 100u, 700u);
	CHECK(r && r->confirm && !r->approved, "a confirmed invite is open");
	CHECK(fzn_invites_waiting(&t, dev, 100u) == NULL, "and nobody waits on it yet");
	r->asked = 1;
	memcpy(r->device, dev, sizeof(dev));
	CHECK(fzn_invites_waiting(&t, dev, 200u) == r, "a device that asked waits");
	CHECK(fzn_invites_waiting(&t, other, 200u) == NULL, "no other does");
	CHECK(fzn_invites_find(&t, s, dev, 200u) == r, "it may go on asking");
	CHECK(fzn_invites_find(&t, s, other, 200u) == NULL, "and another may not ask past it");
	CHECK(fzn_invites_waiting(&t, dev, 700u) == NULL && fzn_invites_find(&t, s, dev, 700u) == NULL,
	      "a wait ends with the invite's life");

	/* MADE FOR ONE MACHINE, sec 1897, and asked first by one calling itself otherwise. */
	memset(s, 8, sizeof(s));
	r = fzn_invites_add(&t, s, 1, 0, 100u, 700u);
	CHECK(r != NULL, "another invite");
	if (!r)
		return;
	memcpy(r->machine, "box", 4u);
	CHECK(fzn_invites_named(&t, s, "box", 200u) == NULL, "one nobody holds is not freed");
	r->misnamed = r->asked = 1;
	memcpy(r->device, other, sizeof(other));
	CHECK(fzn_invites_find(&t, s, dev, 200u) == NULL, "held by the one that asked first");
	CHECK(!fzn_invites_named(&t, s, "", 200u) && !fzn_invites_named(&t, s, "nas", 200u)
	              && !fzn_invites_named(&t, s, "box", 700u) && r->asked,
	      "no other name frees it, nor the right one too late");
	CHECK(fzn_invites_named(&t, s, "box", 200u) == r && !r->asked && !r->misnamed
	              && fzn_invites_find(&t, s, dev, 200u) == r,
	      "the machine it is for does, and may have it");
	r->misnamed = r->asked = r->approved = 1;
	CHECK(!fzn_invites_named(&t, s, "box", 200u), "one a person let in keeps it");
	r->approved = 0;
	r->claimed = 1;
	CHECK(!fzn_invites_named(&t, s, "box", 200u), "and so does one that has joined");
}

/* A SIGNER STANDING FOR ONE: its key is its context's byte, and a signature is the
 * message's bytes summed under it -- enough to tell one key, one message, from another. */
static void fake_sig(uint8_t key, const uint8_t *msg, size_t len, uint8_t sig[FZN_SIG_LEN])
{
	size_t i;

	memset(sig, key, FZN_SIG_LEN);
	for (i = 0; i < len; i++)
		sig[i % FZN_SIG_LEN] = (uint8_t)(sig[i % FZN_SIG_LEN] * 31u + msg[i]);
}

static int fake_sign(void *ctx, uint8_t sig[FZN_SIG_LEN], const uint8_t *msg, size_t len)
{
	fake_sig(*(const uint8_t *)ctx, msg, len, sig);
	return 1;
}

static int fake_verify(void *ctx, const uint8_t pubkey[FZN_PUBKEY_LEN], const uint8_t *msg, size_t len,
                       const uint8_t sig[FZN_SIG_LEN])
{
	uint8_t want[FZN_SIG_LEN];

	(void)ctx;
	fake_sig(pubkey[0], msg, len, want);
	return memcmp(want, sig, FZN_SIG_LEN) == 0;
}

/* A REFUSAL, sec 2035: said with its words, believed only as the host's of this device's ask. */
static void test_refusal(void)
{
	uint8_t key = 0x11, other_key = 0x12;
	const fzn_sign_ops_t host = { fake_verify, fake_sign, &key }, stranger = { fake_verify, fake_sign, &other_key };
	uint8_t secret[FZN_INVITE_SECRET_LEN], wrong[FZN_INVITE_SECRET_LEN], host_key[FZN_PUBKEY_LEN],
	        device[FZN_PUBKEY_LEN], other[FZN_PUBKEY_LEN], out[FZN_INVITE_REFUSAL_MAX];
	char why[FZN_INVITE_WHY_MAX + 1u], longest[FZN_INVITE_WHY_MAX + 2u];
	const char *said = "this device is already paired here: reset it first, then join it with a new code";
	size_t n;

	memset(secret, 0x33, sizeof(secret));
	memset(wrong, 0x34, sizeof(wrong));
	memset(host_key, 0x11, sizeof(host_key));
	memset(device, 0x44, sizeof(device));
	memset(other, 0x45, sizeof(other));
	n = fzn_invite_refusal(secret, device, said, &host, out);
	CHECK(n == FZN_INVITE_REFUSAL_HEAD + strlen(said) && fzn_invite_kind(out, n) == 3, "a refusal is a third kind");
	CHECK(fzn_invite_refusal_open(out, n, secret, host_key, device, &host, why) && strcmp(why, said) == 0,
	      "read back by the device it refuses, with its words");
	CHECK(!fzn_invite_refusal_open(out, n, wrong, host_key, device, &host, why) && !why[0],
	      "another invite's refusal is not believed");
	CHECK(!fzn_invite_refusal_open(out, n, secret, host_key, other, &host, why), "nor one of another device's ask");
	CHECK(!fzn_invite_refusal_open(out, n, secret, other, device, &host, why), "nor one signed by another than the host");
	n = fzn_invite_refusal(secret, device, said, &stranger, out);
	CHECK(!fzn_invite_refusal_open(out, n, secret, host_key, device, &host, why),
	      "nor one a stranger who read the code signed");
	n = fzn_invite_refusal(secret, device, said, &host, out);
	out[n - 1u] ^= 0x01u;
	CHECK(!fzn_invite_refusal_open(out, n, secret, host_key, device, &host, why), "nor words changed on the way");
	out[n - 1u] ^= 0x01u;
	CHECK(fzn_invite_kind(out, n - 1u) == 0, "cut short it is nothing");
	CHECK(!fzn_invite_refusal(secret, device, "", &host, out), "no words, no refusal");
	CHECK(!fzn_invite_refusal(secret, device, "a line\nand another", &host, out), "words of one line only");
	memset(longest, 'a', sizeof(longest) - 1u);
	longest[sizeof(longest) - 1u] = '\0';
	CHECK(!fzn_invite_refusal(secret, device, longest, &host, out), "and no longer than a refusal holds");
	CHECK(fzn_invite_refusal(secret, device, longest + 1, &host, out) == FZN_INVITE_REFUSAL_MAX, "the longest");
}

int main(void)
{
	test_refusal();
	test_confirmed();
	test_text();
	test_exchange();
	test_table();
	printf("invite_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
