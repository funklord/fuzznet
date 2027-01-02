/* See ../visit.h, project.md sec 1835: both ends, with the real ciphers, the
 * clock and the wire this test's. */

#include "../visit.h"

#include "../../chain/sign_monocypher.h"
#include "../../session/aead_monocypher.h"
#include "../../session/agree_monocypher.h"
#include "../../session/box.h"
#include "../../session/hash_monocypher.h"
#include "../../session/random_system.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;
/* WHERE THE VISITOR IS, as the host's caller says it. */
static const uint8_t HERE[] = "192.0.2.9", THERE[] = "192.0.2.99";

#define CHECK(cond, what)                                                          \
	do {                                                                       \
		checks++;                                                          \
		if (!(cond)) {                                                     \
			failures++;                                                \
			printf("  FAIL visit_test.c:%d: %s\n", __LINE__, (what));  \
		}                                                                  \
	} while (0)

static fzn_agree_ops_t agree;
static fzn_hash_ops_t hash;
static fzn_aead_ops_t aead;
static fzn_random_ops_t rng;
static fzn_sign_monocypher_t signer_state, other_state;
static fzn_sign_ops_t signer, other;
static fzn_visit_ops_t ops, other_ops;
static uint8_t self[FZN_PUBKEY_LEN], stranger[FZN_PUBKEY_LEN];
static fzn_agree_secret_t box_secret;
static fzn_visit_code_t code;

static void setup(void)
{
	uint8_t seed[32];
	fzn_sign_seat_t seat;

	fzn_agree_monocypher_init(&agree);
	fzn_hash_monocypher_init(&hash);
	fzn_aead_monocypher_init(&aead);
	fzn_random_system_init(&rng);
	fzn_sign_monocypher_init(&signer, &signer_state);
	fzn_sign_monocypher_seat_init(&seat, &signer_state);
	memset(seed, 0x11, sizeof(seed));
	CHECK(seat.install(seat.ctx, seed, self), "the host has a key");
	fzn_sign_monocypher_init(&other, &other_state);
	fzn_sign_monocypher_seat_init(&seat, &other_state);
	memset(seed, 0x22, sizeof(seed));
	CHECK(seat.install(seat.ctx, seed, stranger), "and somebody between has theirs");
	memset(seed, 0x33, sizeof(seed));
	CHECK(fzn_agree_secret_install(&box_secret, &agree, seed) == FZN_AGREE_OK, "and a box key");
	ops.agree = &agree;
	ops.hash = &hash;
	ops.aead = &aead;
	ops.rng = &rng;
	ops.sign = &signer;
	other_ops = ops;
	other_ops.sign = &other;
	memset(&code, 0, sizeof(code));
	memcpy(code.host, self, sizeof(self));
	memcpy(code.box, fzn_agree_secret_public(&box_secret), sizeof(code.box));
	memcpy(code.where, "192.0.2.7", 9u);
	code.where_len = 9u;
	code.port = 29300u;
}

/* A HELLO TO ITS ANSWER, by `h`. */
static size_t knock(fzn_visit_host_t *h, fzn_visit_t *v, uint64_t now, uint8_t *answer)
{
	const uint8_t *box;
	size_t box_len;
	uint8_t d[FZN_UDP_DATAGRAM_MAX], plain[FZN_UDP_DATAGRAM_MAX];
	size_t n = fzn_visit_begin(v, &ops, &code, d, sizeof(d)), m = 0, got;

	if (!n || !fzn_visit_host_box(h, d, n, &box, &box_len)
	    || fzn_box_open(&box_secret, &agree, &hash, &aead, box, box_len, plain, sizeof(plain), &m) != FZN_BOX_OK
	    || !fzn_visit_is_hello(plain, m))
		return 0;
	got = fzn_visit_host_hello(h, plain, m, HERE, sizeof(HERE), "config", now, answer, FZN_UDP_DATAGRAM_MAX);
	CHECK(got <= n, "an answer to a stranger is never longer than what they sent");
	return got;
}

/* LET IN, from nothing. */
/* WHAT `fzn_visit_enter` MADE, its box alone, as the host's caller hands it on. */
static size_t bare(uint8_t *d, size_t n)
{
	if (n <= FZN_VISIT_OUTSIDE_LEN)
		return 0;
	memmove(d, d + FZN_VISIT_OUTSIDE_LEN, n - FZN_VISIT_OUTSIDE_LEN);
	return n - FZN_VISIT_OUTSIDE_LEN;
}

static int come_in(fzn_visit_host_t *h, fzn_visit_t *v, uint64_t now, uint32_t idle_s)
{
	uint8_t d[FZN_UDP_DATAGRAM_MAX], a[FZN_UDP_DATAGRAM_MAX];
	fzn_visit_attempt_t at;
	size_t n = knock(h, v, now, a), m = 0;

	if (!n || !fzn_visit_take(v, &ops, a, n))
		return 0;
	n = bare(d, fzn_visit_enter(v, &ops, "login:al", (const uint8_t *)"horse", 5u, now, d, sizeof(d)));
	if (!n || fzn_visit_host_enter(h, d, n, HERE, sizeof(HERE), now, &at, a, sizeof(a), &m) != 1)
		return 0;
	n = fzn_visit_host_in(h, &at, at.principal, "config", "kept", idle_s, FZN_VISIT_LIFE_S, now, a, sizeof(a));
	return n && fzn_visit_take(v, &ops, a, n) && v->state == FZN_VISIT_IN;
}

static void test_code(void)
{
	char text[FZN_VISIT_TEXT_MAX], bad[FZN_VISIT_TEXT_MAX];
	fzn_visit_code_t back, odd;
	size_t n = fzn_visit_code_text(&code, text, sizeof(text));

	CHECK(n && n == strlen(text) && !memcmp(text, "FZL1:", 5u), "a code is written");
	CHECK(fzn_visit_code_parse(text, n, &back) && !memcmp(back.host, code.host, 32u)
	              && !memcmp(back.box, code.box, 32u) && back.port == 29300u && !strcmp(back.where, "192.0.2.7"),
	      "and read back whole");
	memcpy(bad, text, n + 1u);
	bad[3] = '2';
	CHECK(!fzn_visit_code_parse(bad, n, &back), "a later kind of code is none of these");
	CHECK(!fzn_visit_code_parse(text, 60u, &back), "nor one cut short");
	/* ONE SPELLING: 74 bytes leave three bits over in the last letter. */
	odd = code;
	odd.where_len = 8u;
	n = fzn_visit_code_text(&odd, bad, sizeof(bad));
	CHECK(n && fzn_visit_code_parse(bad, n, &back), "a code whose last letter is part padding reads");
	bad[n - 1u] = bad[n - 1u] == '7' ? '6' : (char)(bad[n - 1u] + 1);
	CHECK(!fzn_visit_code_parse(bad, n, &back), "and with the padding other than nought does not");
	odd = code;
	odd.port = 0;
	CHECK(!fzn_visit_code_text(&odd, bad, sizeof(bad)), "no port is no way");
	odd = code;
	odd.where[3] = ' ';
	CHECK(!fzn_visit_code_text(&odd, bad, sizeof(bad)), "an address with a space in it is none");
}

static void test_door(void)
{
	static fzn_visit_host_t h, between;
	fzn_visit_t v, w;
	uint8_t a[FZN_UDP_DATAGRAM_MAX], keep[FZN_AGREE_PUBLIC_LEN];
	size_t n;

	fzn_visit_host_init(&h, &ops, self, code.box);
	memset(&v, 0, sizeof(v));
	memset(&w, 0, sizeof(w));
	n = knock(&h, &v, 1000u, a);
	CHECK(n && !fzn_visit_take(&w, &ops, a, n), "an answer is nobody's who did not ask");
	CHECK(fzn_visit_take(&v, &ops, a, n) && v.state == FZN_VISIT_AT_DOOR && !strcmp(v.audience, "config"),
	      "the host tells its door and what a login must be for");
	CHECK(!fzn_visit_take(&v, &ops, a, n), "once");
	memcpy(keep, v.door_key, sizeof(keep));
	n = knock(&h, &w, 1000u + 599000u, a);
	CHECK(fzn_visit_take(&w, &ops, a, n) && !memcmp(keep, w.door_key, sizeof(keep)), "one key for ten minutes");
	n = knock(&h, &w, 1000u + 600000u, a);
	CHECK(fzn_visit_take(&w, &ops, a, n) && memcmp(keep, w.door_key, sizeof(keep)) != 0, "and then another");
	/* SOMEBODY BETWEEN, whose door it would be. */
	fzn_visit_host_init(&between, &other_ops, self, code.box);
	n = knock(&between, &w, 1000u, a);
	CHECK(n && !fzn_visit_take(&w, &ops, a, n), "a door the code's host did not sign is none");
	fzn_visit_host_release(&between);
	fzn_visit_host_init(&between, &other_ops, stranger, code.box);
	n = knock(&between, &w, 1000u, a);
	CHECK(n && !fzn_visit_take(&w, &ops, a, n), "nor another host's, signed as its own");
	fzn_visit_host_release(&between);
	fzn_visit_host_release(&h);
}

static void test_enter(void)
{
	static fzn_visit_host_t h;
	fzn_visit_t v, late;
	fzn_visit_attempt_t at;
	uint8_t a[FZN_UDP_DATAGRAM_MAX], d[FZN_UDP_DATAGRAM_MAX], again[FZN_UDP_DATAGRAM_MAX];
	size_t n, m = 0, dn;

	fzn_visit_host_init(&h, &ops, self, code.box);
	memset(&v, 0, sizeof(v));
	memset(&late, 0, sizeof(late));
	n = knock(&h, &v, 1000u, a);
	CHECK(fzn_visit_take(&v, &ops, a, n), "at the door");
	CHECK(!fzn_visit_enter(&v, &ops, "al", (const uint8_t *)"horse", 5u, 1000u, d, sizeof(d)),
	      "a name that says no source is no principal");
	dn = bare(d, fzn_visit_enter(&v, &ops, "login:al", (const uint8_t *)"horse", 5u, 1000u, d, sizeof(d)));
	CHECK(dn && fzn_visit_host_enter(&h, d, dn, HERE, sizeof(HERE), 2000u, &at, a, sizeof(a), &m) == 1 && !strcmp(at.principal, "login:al")
	              && at.credential_len == 5u && !memcmp(at.credential, "horse", 5u),
	      "the host reads who and the password");
	n = fzn_visit_host_not(&h, &at, 7u, a, sizeof(a));
	CHECK(n && fzn_visit_take(&v, &ops, a, n) && v.state == FZN_VISIT_BUSY && v.again_s == 7u, "busy says when");
	CHECK(fzn_visit_host_enter(&h, d, dn, HERE, sizeof(HERE), 2000u, &at, a, sizeof(a), &m) == 1, "and may be judged yet");
	dn = bare(d, fzn_visit_enter(&v, &ops, "login:al", (const uint8_t *)"wrong", 5u, 1000u, d, sizeof(d)));
	CHECK(dn && fzn_visit_host_enter(&h, d, dn, HERE, sizeof(HERE), 3000u, &at, a, sizeof(a), &m) == 1, "tried again");
	n = fzn_visit_host_not(&h, &at, 0u, a, sizeof(a));
	CHECK(fzn_visit_host_enter(&h, d, dn, HERE, sizeof(HERE), 3000u, &at, again, sizeof(again), &m) == 2 && m,
	      "a refusal sent for again is sent, and no password checked twice");
	CHECK(fzn_visit_take(&v, &ops, again, m) && v.state == FZN_VISIT_REFUSED, "refused");
	CHECK(!h.n_rows, "nobody is in");
	/* IN, and its answer lost. */
	dn = bare(d, fzn_visit_enter(&v, &ops, "login:al", (const uint8_t *)"horse", 5u, 1000u, d, sizeof(d)));
	CHECK(fzn_visit_host_enter(&h, d, dn, HERE, sizeof(HERE), 4000u, &at, a, sizeof(a), &m) == 1
	              && fzn_visit_host_in(&h, &at, at.principal, "config", "kept", 60u, FZN_VISIT_LIFE_S, 4000u, a, sizeof(a)),
	      "let in");
	CHECK(fzn_visit_host_enter(&h, d, dn, HERE, sizeof(HERE), 5000u, &at, a, sizeof(a), &m) == 2 && h.n_rows == 1u
	              && fzn_visit_take(&v, &ops, a, m) && v.state == FZN_VISIT_IN && v.idle_s == 60u,
	      "the answer sent for again is the same visit, not another");
	fzn_visit_host_out(&h, h.rows[0]);
	CHECK(!h.n_rows && fzn_visit_host_enter(&h, d, dn, HERE, sizeof(HERE), 6000u, &at, a, sizeof(a), &m) == 2 && !h.n_rows,
	      "and once out, the same attempt lets nobody in");
	/* A PASSWORD RECORDED, and the machine taken later. */
	n = knock(&h, &late, 10000u, a);
	CHECK(fzn_visit_take(&late, &ops, a, n), "another at the door");
	dn = bare(d, fzn_visit_enter(&late, &ops, "login:al", (const uint8_t *)"horse", 5u, 1000u, d, sizeof(d)));
	CHECK(fzn_visit_host_enter(&h, d, dn, HERE, sizeof(HERE), 1199000u, &at, a, sizeof(a), &m) == 1, "the door's key stands twenty minutes");
	CHECK(!fzn_visit_host_enter(&h, d, dn, HERE, sizeof(HERE), 1202000u, &at, a, sizeof(a), &m), "and no longer");
	fzn_visit_host_sweep(&h, 1202000u, NULL, NULL);
	CHECK(!h.door[0].secret.live && !h.door[1].secret.live, "nor is it kept to be taken");
	fzn_visit_host_release(&h);
}

/* A STRANGER'S BYTES, of every length and with every byte altered: what is
 * read is whole, and nothing is read past the end (the sanitizers' to see). */
static void test_bent(void)
{
	static fzn_visit_host_t h;
	static const uint8_t BENT[] = { 0x00, 0x01, 0x7f, 0x80, 0xff };
	fzn_visit_t v;
	fzn_visit_attempt_t at;
	uint8_t a[FZN_UDP_DATAGRAM_MAX], d[FZN_UDP_DATAGRAM_MAX], plain[FZN_UDP_DATAGRAM_MAX];
	size_t n, m = 0, dn, whole = 0, i, j, taken = 0, refused = 0;

	fzn_visit_host_init(&h, &ops, self, code.box);
	memset(&v, 0, sizeof(v));
	n = knock(&h, &v, 1000u, a);
	CHECK(fzn_visit_take(&v, &ops, a, n), "at the door");
	dn = bare(d, fzn_visit_enter(&v, &ops, "login:al", (const uint8_t *)"horse", 5u, 1000u, d, sizeof(d)));
	CHECK(fzn_box_open(&h.door[0].secret, &agree, &hash, &aead, d, dn, plain, sizeof(plain), &whole) == FZN_BOX_OK,
	      "an attempt opened by the test");
	for (i = 0; i < whole; i++) {
		CHECK(fzn_box_seal(&agree, &hash, &aead, &rng, fzn_agree_secret_public(&h.door[0].secret), plain, i, d,
		                   sizeof(d), &dn) == FZN_BOX_OK
		              && !fzn_visit_host_enter(&h, d, dn, HERE, sizeof(HERE), 1000u, &at, a, sizeof(a), &m),
		      "an attempt cut short is none");
		CHECK(!fzn_visit_is_hello(plain, i), "nor a hello");
	}
	for (i = 0; i < whole; i++)
		for (j = 0; j < sizeof(BENT); j++) {
			const uint8_t was = plain[i];

			plain[i] ^= BENT[j];
			if (fzn_box_seal(&agree, &hash, &aead, &rng, fzn_agree_secret_public(&h.door[0].secret), plain, whole,
			                 d, sizeof(d), &dn) == FZN_BOX_OK) {
				if (fzn_visit_host_enter(&h, d, dn, HERE, sizeof(HERE), 1000u, &at, a, sizeof(a), &m) == 1) {
					taken++;
					CHECK(at.credential_len && at.credential_len <= sizeof(at.credential)
					              && fzn_node_auth_principal_ok(at.principal, strlen(at.principal)),
					      "one taken names a principal and a password of a length");
				} else {
					refused++;
				}
			}
			plain[i] = was;
		}
	/* A NOUGHT IN THE NAME, sec 2430: it is not the name before the nought. */
	for (i = 0; i + 8u < whole && memcmp(plain + i, "login:al", 8u) != 0; i++)
		;
	CHECK(i + 8u < whole, "the name is not in what the box holds, so nothing was tried");
	plain[i + 7u] = '\0';
	CHECK(fzn_box_seal(&agree, &hash, &aead, &rng, fzn_agree_secret_public(&h.door[0].secret), plain, whole, d, sizeof(d),
	                   &dn) == FZN_BOX_OK
	              && !fzn_visit_host_enter(&h, d, dn, HERE, sizeof(HERE), 1000u, &at, a, sizeof(a), &m),
	      "a name with a nought in it was tried as the name before it");
	CHECK(taken > 100u && refused > 10u, "some were taken and some were not, or this tested nothing");
	fzn_visit_host_release(&h);
}

/* BY A KEY, which signs the door it is at. */
static void test_key(void)
{
	static fzn_visit_host_t h, elsewhere;
	fzn_visit_t v, w;
	fzn_visit_attempt_t at;
	uint8_t a[FZN_UDP_DATAGRAM_MAX], d[FZN_UDP_DATAGRAM_MAX], plain[FZN_UDP_DATAGRAM_MAX];
	size_t n, m = 0, dn, whole = 0, i;

	fzn_visit_host_init(&h, &ops, self, code.box);
	fzn_visit_host_init(&elsewhere, &ops, self, code.box);
	memset(&v, 0, sizeof(v));
	memset(&w, 0, sizeof(w));
	n = knock(&h, &v, 1000u, a);
	CHECK(fzn_visit_take(&v, &ops, a, n), "at the door");
	dn = bare(d, fzn_visit_enter_key(&v, &other_ops, stranger, "fuzznet:22", 1000u, d, sizeof(d)));
	CHECK(dn && fzn_visit_host_enter(&h, d, dn, HERE, sizeof(HERE), 1000u, &at, a, sizeof(a), &m) == 1 && at.by_key
	              && at.credential_len == FZN_PUBKEY_LEN && !memcmp(at.credential, stranger, FZN_PUBKEY_LEN),
	      "a key that signed the door is told by its key");
	n = fzn_visit_host_in(&h, &at, "fuzznet:23", "config", "kept", 60u, FZN_VISIT_LIFE_S, 1000u, a, sizeof(a));
	CHECK(n && fzn_visit_take(&v, &ops, a, n) && v.state == FZN_VISIT_IN && h.rows[0]->by_key
	              && !memcmp(h.rows[0]->pubkey, stranger, FZN_PUBKEY_LEN) && !strcmp(h.rows[0]->principal, "fuzznet:23"),
	      "and who is in is kept with it");
	/* SOMEBODY ELSE'S KEY, named without holding it. */
	n = knock(&h, &w, 1000u, a);
	CHECK(fzn_visit_take(&w, &ops, a, n), "another at the door");
	dn = bare(d, fzn_visit_enter_key(&w, &ops, stranger, "fuzznet:22", 1000u, d, sizeof(d)));
	CHECK(dn && !fzn_visit_host_enter(&h, d, dn, HERE, sizeof(HERE), 1000u, &at, a, sizeof(a), &m), "a key nobody signed with is none");
	/* SIGNED FOR THIS DOOR and carried to another by the host it was said to. */
	n = knock(&h, &w, 1000u, a);
	CHECK(fzn_visit_take(&w, &ops, a, n), "and a third");
	dn = bare(d, fzn_visit_enter_key(&w, &other_ops, stranger, "fuzznet:22", 1000u, d, sizeof(d)));
	CHECK(fzn_box_open(&h.door[0].secret, &agree, &hash, &aead, d, dn, plain, sizeof(plain), &whole) == FZN_BOX_OK,
	      "the host reads it");
	n = knock(&elsewhere, &v, 1000u, a);
	/* WITH THAT DOOR'S COOKIE, so it is the signature that stands between. */
	CHECK(fzn_visit_take(&v, &ops, a, n), "at the other door");
	memcpy(plain + 50, v.cookie, sizeof(v.cookie));
	CHECK(n && fzn_box_seal(&agree, &hash, &aead, &rng, fzn_agree_secret_public(&elsewhere.door[0].secret), plain, whole,
	                        d, sizeof(d), &dn) == FZN_BOX_OK
	              && !fzn_visit_host_enter(&elsewhere, d, dn, HERE, sizeof(HERE), 1000u, &at, a, sizeof(a), &m),
	      "what was signed for one door opens another");
	memcpy(plain + 50, w.cookie, sizeof(w.cookie));
	/* NOT A BYTE OF IT ELSE. */
	for (i = 2u; i < 50u + 16u + 2u + 10u + 1u + 96u; i++) {
		plain[i] ^= 1u;
		if (fzn_box_seal(&agree, &hash, &aead, &rng, fzn_agree_secret_public(&h.door[0].secret), plain, whole, d,
		                 sizeof(d), &dn) == FZN_BOX_OK
		    && fzn_visit_host_enter(&h, d, dn, HERE, sizeof(HERE), 1000u, &at, a, sizeof(a), &m) == 1)
			CHECK(i >= 68u && i < 78u, "an attempt altered past the name it goes by was taken");
		plain[i] ^= 1u;
	}
	fzn_visit_host_release(&h);
	fzn_visit_host_release(&elsewhere);
}

static unsigned told;

static void out_told(void *ctx, const fzn_visitor_t *who)
{
	(void)ctx;
	told += who->principal[0] != 0;
}

/* WHAT AN OUTSIDER COULD MAKE OF IT, sec 1841: each of these was found by
 * somebody reading it to break it. */
static void test_outsider(void)
{
	static fzn_visit_host_t h;
	static char line[FZN_VISIT_TEXT_ROOM + 1u];
	static uint8_t first[FZN_UDP_DATAGRAM_MAX], d[FZN_UDP_DATAGRAM_MAX], a[FZN_UDP_DATAGRAM_MAX];
	fzn_visit_t v, w;
	fzn_visit_attempt_t at;
	fzn_visitor_t *who = NULL;
	size_t n, m = 0, dn, first_n, late_n, i;

	fzn_visit_host_init(&h, &ops, self, code.box);
	memset(&v, 0, sizeof(v));
	memset(&w, 0, sizeof(w));
	/* JUNK, and somebody who has another machine's code: told by one hash. */
	{
		fzn_visit_code_t other_code = code;
		const uint8_t *box;
		size_t box_len;

		n = fzn_visit_begin(&v, &ops, &code, d, sizeof(d));
		CHECK(n && fzn_visit_host_box(&h, d, n, &box, &box_len) && box == d + FZN_VISIT_OUTSIDE_LEN, "a knock with the code");
		d[n - 1u] ^= 1u;
		CHECK(!fzn_visit_host_box(&h, d, n, &box, &box_len), "junk behind a proof is opened");
		other_code.box[0] ^= 1u;
		n = fzn_visit_begin(&v, &ops, &other_code, d, sizeof(d));
		CHECK(n && !fzn_visit_host_box(&h, d, n, &box, &box_len), "one without this host's code has its box opened");
	}
	/* IN ANOTHER'S NAME: the door's answer went to HERE. */
	n = knock(&h, &v, 1000u, a);
	CHECK(fzn_visit_take(&v, &ops, a, n), "at the door");
	dn = bare(d, fzn_visit_enter(&v, &ops, "login:al", (const uint8_t *)"horse", 5u, 1000u, d, sizeof(d)));
	CHECK(!fzn_visit_host_enter(&h, d, dn, THERE, sizeof(THERE), 1000u, &at, a, sizeof(a), &m)
	              && fzn_visit_host_enter(&h, d, dn, HERE, sizeof(HERE), 1000u, &at, a, sizeof(a), &m) == 1,
	      "an attempt is judged from where its door was never told");
	/* ITS LENGTH SAYS NOTHING of the name or the password. */
	n = knock(&h, &w, 1000u, a);
	CHECK(fzn_visit_take(&w, &ops, a, n)
	              && fzn_visit_enter(&w, &ops, "login:somebody-else", (const uint8_t *)"a much longer password", 22u, 1000u, a,
	                                 sizeof(a))
	                         == dn + FZN_VISIT_OUTSIDE_LEN,
	      "the password's length is seen on the way");
	/* A REFUSAL RECORDED, and as many more as the host can make. */
	CHECK(fzn_visit_host_not(&h, &at, 0u, a, sizeof(a)) != 0u, "refused");
	for (i = 0; i + 1u < FZN_VISIT_REFUSALS; i++) {
		fzn_visit_attempt_t one_more = at;

		memcpy(one_more.nonce, &i, sizeof(i));
		(void)fzn_visit_host_not(&h, &one_more, 0u, a, sizeof(a));
	}
	CHECK(fzn_visit_host_enter(&h, d, dn, HERE, sizeof(HERE), 1000u, &at, a, sizeof(a), &m) == 2,
	      "an attempt refused is judged again once others were");
	/* A LINE HELD BACK while its visitor gave it up and went on. */
	CHECK(come_in(&h, &v, 1000u, 900u), "in");
	first_n = fzn_visit_line(&v, &ops, "set thing on", 12u, 2000u, first, sizeof(first));
	late_n = fzn_visit_line(&v, &ops, "set thing off", 13u, 8000u, d, sizeof(d));
	CHECK(first_n == late_n, "the length of a line is seen on the way");
	CHECK(!fzn_visit_host_line(&h, first, first_n, 2000u + FZN_VISIT_LATE_MS + 1u, &who, line, sizeof(line), &m),
	      "a line held back runs when whoever held it likes");
	CHECK(fzn_visit_host_line(&h, d, late_n, 9000u, &who, line, sizeof(line), &m) == 1 && !strcmp(line, "set thing off")
	              && fzn_visit_host_reply(&h, who, "ok\n", 3u),
	      "and the one after it does not");
	CHECK(!fzn_visit_host_line(&h, first, first_n, 9000u, &who, line, sizeof(line), &m), "nor the first after the second");
	/* ITS LAST LINE SENT AGAIN, for its long answer to go to somebody else. */
	for (i = 0, m = 0; i < 100u; i++) {
		size_t got = 0;

		m += fzn_visit_host_line(&h, d, late_n, 9000u, &who, line, sizeof(line), &got) == 2;
	}
	CHECK(m == FZN_VISIT_RESENDS, "a reply is sent as often as anybody asks");
	CHECK(!fzn_visit_host_reply(&h, who, "ok\0no", 5u), "a nought in a reply is taken for padding");
	fzn_visit_host_release(&h);
}

static void test_lines(void)
{
	static fzn_visit_host_t h;
	static char line[FZN_VISIT_TEXT_ROOM + 1u], reply[FZN_VISIT_TEXT_ROOM + 1u], big[FZN_VISIT_TEXT_ROOM + 1u];
	fzn_visit_t v, w;
	fzn_visitor_t *who = NULL;
	uint8_t d[FZN_UDP_DATAGRAM_MAX], first[FZN_UDP_DATAGRAM_MAX], old[FZN_UDP_DATAGRAM_MAX];
	size_t n, m = 0, first_n, old_n;

	fzn_visit_host_init(&h, &ops, self, code.box);
	memset(&v, 0, sizeof(v));
	memset(&w, 0, sizeof(w));
	CHECK(come_in(&h, &v, 1000u, 60u) && come_in(&h, &w, 1000u, 60u) && h.n_rows == 2u, "two are in");
	first_n = fzn_visit_line(&v, &ops, "get status", 10u, 2000u, first, sizeof(first));
	CHECK(fzn_visit_host_line(&h, first, first_n, 2000u, &who, line, sizeof(line), &m) == 1 && !strcmp(line, "get status")
	              && !strcmp(who->principal, "login:al"),
	      "a line is heard, and whose");
	CHECK(!fzn_visit_host_line(&h, first, first_n, 2000u, &who, line, sizeof(line), &m),
	      "come again while it runs, it does not run twice");
	CHECK(fzn_visit_host_reply(&h, who, "ok fine", 7u), "it is answered");
	old_n = who->reply_len;
	memcpy(old, who->reply, old_n);
	CHECK(fzn_visit_host_line(&h, first, first_n, 2000u, &who, line, sizeof(line), &m) == 2 && who->reply_len == old_n
	              && !memcmp(who->reply, old, old_n),
	      "come again after, its answer is the same");
	CHECK(!fzn_visit_reply(&w, &ops, old, old_n, reply, sizeof(reply), &m), "an answer is not another visit's");
	CHECK(fzn_visit_reply(&v, &ops, old, old_n, reply, sizeof(reply), &m) && m == 7u && !strcmp(reply, "ok fine"),
	      "the visitor reads it");
	CHECK(!fzn_visit_host_line(&h, old, old_n, 2000u, &who, line, sizeof(line), &m), "a reply is no line");
	n = fzn_visit_line(&v, &ops, "set thing a", 11u, 2000u, d, sizeof(d));
	CHECK(fzn_visit_host_line(&h, d, n, 2000u, &who, line, sizeof(line), &m) == 1, "a line taken at a bad moment");
	fzn_visit_host_later(who);
	CHECK(fzn_visit_host_find(&h, who->handle) == who && !fzn_visit_host_find(&h, 0u), "its visitor is found by handle");
	CHECK(!fzn_visit_reply(&v, &ops, old, old_n, reply, sizeof(reply), &m), "the last answer is not this line's");
	d[n - 1u] ^= 1u;
	CHECK(!fzn_visit_host_line(&h, d, n, 2000u, &who, line, sizeof(line), &m), "a line altered is none, put back or not");
	d[n - 1u] ^= 1u;
	CHECK(fzn_visit_host_line(&h, d, n, 2000u, &who, line, sizeof(line), &m) == 1, "and whole it is");
	CHECK(fzn_visit_host_reply(&h, who, "ok", 2u)
	              && !fzn_visit_host_line(&h, first, first_n, 2000u, &who, line, sizeof(line), &m),
	      "a line before the last is not run again");
	(void)fzn_visit_line(&v, &ops, "lost", 4u, 2000u, d, sizeof(d));
	n = fzn_visit_line(&v, &ops, "ahead", 5u, 2000u, d, sizeof(d));
	CHECK(fzn_visit_host_line(&h, d, n, 2000u, &who, line, sizeof(line), &m) == 1 && !strcmp(line, "ahead"),
	      "one whose visitor gave up on the line before is run");
	fzn_visit_host_later(who);
	CHECK(fzn_visit_host_line(&h, d, n, 2000u, &who, line, sizeof(line), &m) == 1, "and put back, taken again");
	memset(big, 'x', sizeof(big));
	CHECK(fzn_visit_line(&w, &ops, big, FZN_VISIT_TEXT_ROOM, 2000u, d, sizeof(d)) == sizeof(d), "a line fills a datagram");
	CHECK(fzn_visit_host_line(&h, d, sizeof(d), 2000u, &who, line, sizeof(line), &m) == 1 && m == FZN_VISIT_TEXT_ROOM
	              && !line[m],
	      "and is read whole");
	CHECK(!fzn_visit_line(&w, &ops, big, sizeof(big), 2000u, d, sizeof(d)), "one longer is not sent");
	/* ITS TIME: idle from the last line, not from entering. */
	CHECK(!fzn_visit_host_sweep(&h, 61000u, out_told, NULL) && h.n_rows == 2u, "heard from at 2 s, in at 61 s");
	n = fzn_visit_line(&w, &ops, "x", 1u, 2000u, d, sizeof(d));
	CHECK(!fzn_visit_host_line(&h, d, n, 62000u, &who, line, sizeof(line), &m), "quiet a minute, a visit is over unswept");
	CHECK(fzn_visit_host_sweep(&h, 62000u, out_told, NULL) == 2u && !h.n_rows && told == 2u, "and swept, each told of");
	fzn_visit_end(&v);
	CHECK(come_in(&h, &v, 1000u, 86400u), "in with a long idle time");
	CHECK(!fzn_visit_host_sweep(&h, 1000u + 43199000u, NULL, NULL) && fzn_visit_host_sweep(&h, 1000u + 43200000u, NULL, NULL) == 1u,
	      "twelve hours end it whatever is said");
	fzn_visit_host_release(&h);
}

/* sec 1850: an address that is some network's own, and one that is not. */
static void test_where_inside(void)
{
	static const char *const IN[] = { "10.0.0.3", "192.168.1.1", "172.16.0.1", "172.31.255.1", "169.254.1.1", "127.0.0.1",
		                          "100.64.0.1", "fd00:1:2::3", "fe80::1", "FEBF::1", "::1", "nas", "nas.local", "NAS.Lan",
		                          "router.home.arpa", "" },
	                         *const OUT[] = { "192.0.2.9", "172.15.0.1", "172.32.0.1", "100.63.0.1", "100.128.0.1", "11.0.0.1",
		                          "2001:db8::1", "fec0:1::1", "my.example.net", "local.example.net", "fe80.example.net",
		                          "10.example.net" };
	size_t i;

	for (i = 0; i < sizeof(IN) / sizeof(IN[0]); i++)
		CHECK(fzn_visit_where_inside(IN[i]), IN[i]);
	for (i = 0; i < sizeof(OUT) / sizeof(OUT[0]); i++)
		CHECK(!fzn_visit_where_inside(OUT[i]), OUT[i]);
}

int main(void)
{
	setup();
	test_where_inside();
	test_code();
	test_door();
	test_enter();
	test_bent();
	test_key();
	test_outsider();
	test_lines();
	printf("visit_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
