/* sessions_test -- `node/sessions.h`, sec 932: at most two a sender, an ask heard
 * again granted the same, and no replay reaches the session in use; sec 2005: one
 * asked anew, and the one it replaced heard in until the other end has moved. */
#include "../sessions.h"
#include "../../session/aead_monocypher.h"
#include "../../session/hash_monocypher.h"
#include "../../session/agree_monocypher.h"
#include "../../session/random_system.h"
#include "../../wire/bytes.h"

#include <stdio.h>
#include <string.h>

static int failures, checks;

static void check_at(int ok, int line, const char *what)
{
	checks++;
	if (ok)
		return;
	failures++;
	fprintf(stderr, "  FAIL sessions_test.c:%d: %s\n", line, what);
}

#define CHECK(cond, what) check_at((cond) ? 1 : 0, __LINE__, what)

static fzn_hash_ops_t hash;
static fzn_random_ops_t rng;
static fzn_aead_ops_t aead;
static fzn_node_sessions_t table;
static uint8_t capability[FZN_CAP_ID_LEN], root[FZN_AEAD_KEY_LEN];

static uint32_t handle_of(const uint8_t *grant)
{
	return fzn_get_be32(grant + FZN_SESSION_RANDOM_LEN);
}

static size_t used(void)
{
	size_t i, n = 0;

	for (i = 0; i < table.cap; i++)
		n += table.table[i].used;
	return n;
}

static int grant(const uint8_t *sender, uint8_t fill_with, uint8_t *out, uint8_t *ask_out)
{
	memset(ask_out, fill_with, FZN_SESSION_ASK_LEN);
	return fzn_node_sessions_grant(&table, sender, capability, root, ask_out, 5000u, &hash, &rng,
	                               out);
}

/* THE ASKER'S FIRST FRAME, opened at the table. */
static void first_frame(const uint8_t *ask, const uint8_t *g)
{
	fzn_session_end_t asker;
	fzn_session_opened_t got;
	fzn_node_session_t *s;
	uint8_t frame[FZN_SESSION_FRAME_MAX];
	size_t n = 0;

	CHECK(fzn_session_end_derive(&asker, &hash, root, ask, g, 1), "the asker did not derive");
	CHECK(fzn_session_frame_seal(&asker, 1u, 9u, NULL, 0u, frame, sizeof(frame), &n, &aead)
	              == FZN_SESSION_FRAME_OK,
	      "the asker did not seal");
	s = fzn_node_sessions_find(&table, handle_of(g));
	CHECK(s != NULL, "a grant is not in the table");
	if (!s)
		return;
	CHECK(fzn_session_frame_open(&s->end, frame, n, &aead, &got) == FZN_SESSION_FRAME_OK,
	      "the two ends do not agree");
	fzn_node_sessions_confirm(&table, s);
}

static int all_zero(const uint8_t *bytes, size_t len)
{
	uint8_t any = 0;

	while (len--)
		any |= *bytes++;
	return any == 0u;
}

/* A WORD FROM `end` OPENED at `to`: 1. */
static int opens(fzn_session_end_t *end, fzn_session_end_t *to)
{
	uint8_t frame[FZN_SESSION_FRAME_MAX];
	fzn_session_opened_t got;
	size_t n = 0;

	return fzn_session_frame_seal(end, 0u, 9u, (const uint8_t *)"hi", 2u, frame, sizeof(frame), &n, &aead)
	               == FZN_SESSION_FRAME_OK
	       && fzn_session_frame_open(to, frame, n, &aead, &got) == FZN_SESSION_FRAME_OK && got.payload_len == 2u;
}

/* A KEY MADE FOR THE SESSION ALONE, sec 2243. Whoever recorded the ask and the grant, and has
 * the pair's key as a stolen disk gives it, opens nothing said in the session; both ends open
 * each other's, and neither keeps the secret that made it so. */
static void test_a_key_for_the_session_alone(void)
{
	static fzn_node_sessions_t a_table, b_table;
	fzn_agree_ops_t agree;
	uint8_t a_key[FZN_PUBKEY_LEN], b_key[FZN_PUBKEY_LEN], to[4] = { 1, 2, 3, 4 };
	uint8_t ask[FZN_SESSION_ASK_LEN], g[FZN_SESSION_GRANT_LEN], again[FZN_SESSION_GRANT_LEN];
	uint8_t a_once[FZN_SESSION_ONCE_LEN], b_once[FZN_SESSION_ONCE_LEN], once_again[FZN_SESSION_ONCE_LEN];
	uint8_t none[FZN_SESSION_ONCE_LEN] = { 0 }, plain_ask[FZN_SESSION_ASK_LEN];
	fzn_session_end_t thief;
	fzn_node_session_t *at_a, *at_b;
	size_t i, n;

	fzn_agree_monocypher_init(&agree);
	memset(a_key, 0xAA, sizeof(a_key));
	memset(b_key, 0xBB, sizeof(b_key));
	CHECK(fzn_node_sessions_ask_once(&a_table, b_key, capability, root, &rng, &agree, ask, a_once)
	              && !all_zero(a_once, sizeof(a_once)),
	      "an ask with a key of its own was not made");
	CHECK(fzn_node_sessions_ask_once(&a_table, b_key, capability, root, &rng, &agree, again, once_again)
	              && memcmp(again, ask, sizeof(ask)) == 0 && memcmp(once_again, a_once, sizeof(a_once)) == 0,
	      "the ask made again was another");
	/* ONE THAT AGREES ON NOTHING, as every such pair's secret would be the same. */
	CHECK(!fzn_node_sessions_grant_once(&b_table, a_key, capability, root, ask, none, 1u, &hash, &rng, &agree, g, b_once),
	      "a key every secret agrees with alike was granted a session");
	for (i = 0, n = 0; i < b_table.cap; i++)
		n += b_table.table[i].used || !all_zero(b_table.table[i].secret, FZN_AGREE_SECRET_LEN);
	CHECK(n == 0u, "a grant refused left something behind");
	CHECK(!fzn_node_sessions_grant_once(&b_table, a_key, capability, root, ask, a_once, 1u, &hash, &rng, NULL, g, b_once),
	      "a key was agreed with nothing to agree by");
	CHECK(fzn_node_sessions_grant_once(&b_table, a_key, capability, root, ask, a_once, 1u, &hash, &rng, &agree, g, b_once),
	      "the ask was not granted");
	CHECK(fzn_node_sessions_grant_once(&b_table, a_key, capability, root, ask, a_once, 2u, &hash, &rng, &agree, again,
	                                   once_again)
	              && memcmp(again, g, sizeof(g)) == 0 && memcmp(once_again, b_once, sizeof(b_once)) == 0,
	      "the ask heard again was granted another session");
	at_b = fzn_node_sessions_find(&b_table, handle_of(g));
	CHECK(at_b && at_b->once && all_zero(at_b->secret, sizeof(at_b->secret)), "the granter kept its secret");
	CHECK(!fzn_node_sessions_asked(&a_table, b_key, g, &hash, to, sizeof(to)),
	      "a grant without a key was taken for an ask with one");
	CHECK(fzn_node_sessions_asked_once(&a_table, b_key, g, b_once, &hash, &agree, to, sizeof(to)), "the grant was not taken");
	at_a = fzn_node_sessions_of(&a_table, b_key);
	CHECK(at_a && at_a->once && all_zero(at_a->secret, sizeof(at_a->secret)), "the asker kept its secret");
	if (!at_a || !at_b)
		return;
	CHECK(opens(&at_a->end, &at_b->end) && opens(&at_b->end, &at_a->end), "the two ends do not agree");
	CHECK(fzn_session_end_derive(&thief, &hash, root, ask, g, 0) && !opens(&at_a->end, &thief),
	      "the pair's key and what was sent opened the session");
	/* AND ONE WHO KNOWS HOW IT IS DONE, and lacks only what the two keys agree on. */
	{
		uint8_t shared[2][32] = { { 0 }, { 1 } }, roots[2][FZN_AEAD_KEY_LEN];

		CHECK(fzn_session_root_once(roots[0], &hash, root, shared[0], a_once, b_once)
		              && fzn_session_root_once(roots[1], &hash, root, shared[1], a_once, b_once)
		              && memcmp(roots[0], roots[1], sizeof(roots[0])) != 0,
		      "what the two keys agree on is no part of the session's root");
		CHECK(fzn_session_end_derive(&thief, &hash, roots[0], ask, g, 0) && !opens(&at_a->end, &thief),
		      "all but what the two keys agree on opened the session");
	}
	/* AN ASK WITHOUT, the one with a key let go: another ask, and no key's grant taken for it. */
	CHECK(fzn_node_sessions_ask_once(&a_table, b_key, capability, root, &rng, &agree, ask, a_once)
	              && fzn_node_sessions_ask(&a_table, b_key, capability, root, &rng, plain_ask)
	              && memcmp(plain_ask, ask, sizeof(ask)) != 0
	              && !fzn_node_sessions_asked_once(&a_table, b_key, g, b_once, &hash, &agree, to, sizeof(to)),
	      "a grant with a key was taken for an ask without");
	fzn_node_sessions_release(&a_table);
	fzn_node_sessions_release(&b_table);
}

/* TWO HOSTS, sec 1018: A asks a session of B, B grants it, and each says a word the
 * other opens, each finding the session by the handle it hears under. An ask made
 * again before its grant is the same ask, and B's own grant to A leaves A's ask. */
static void test_a_host_asks_a_host(void)
{
	static fzn_node_sessions_t a_table, b_table;
	uint8_t a_key[FZN_PUBKEY_LEN], b_key[FZN_PUBKEY_LEN], to[4] = { 1, 2, 3, 4 };
	uint8_t ask[FZN_SESSION_ASK_LEN], again[FZN_SESSION_ASK_LEN], g[FZN_SESSION_GRANT_LEN];
	uint8_t other_ask[FZN_SESSION_ASK_LEN], other_grant[FZN_SESSION_GRANT_LEN];
	uint8_t frame[FZN_SESSION_FRAME_MAX];
	fzn_session_opened_t got;
	fzn_node_session_t *at_a, *at_b;
	size_t n = 0;

	memset(a_key, 0xAA, sizeof(a_key));
	memset(b_key, 0xBB, sizeof(b_key));
	CHECK(fzn_node_sessions_ask(&a_table, b_key, capability, root, &rng, ask)
	              && fzn_node_sessions_ask(&a_table, b_key, capability, root, &rng, again)
	              && memcmp(ask, again, sizeof(ask)) == 0,
	      "an ask made again before its grant was another ask");
	CHECK(fzn_node_sessions_of(&a_table, b_key) == NULL, "an ask unanswered stands as a session");
	/* B ASKS A TOO, and A grants it: A's own ask is not taken for an old one. */
	memset(other_ask, 0x31, sizeof(other_ask));
	CHECK(fzn_node_sessions_grant(&a_table, b_key, capability, root, other_ask, 1000u, &hash,
	                              &rng, other_grant),
	      "fixture: A grants B's own ask");
	CHECK(fzn_node_sessions_grant(&b_table, a_key, capability, root, ask, 2000u, &hash, &rng, g),
	      "B did not grant A's ask");
	CHECK(fzn_node_sessions_asked(&a_table, b_key, g, &hash, to, sizeof(to)),
	      "A did not take B's grant to its ask");
	at_a = fzn_node_sessions_of(&a_table, b_key);
	CHECK(at_a && at_a->initiator && at_a->from_len == sizeof(to), "A's session of B is not standing");
	if (!at_a)
		return;
	/* A SAYS, B OPENS by the handle B granted under. */
	CHECK(fzn_session_frame_seal(&at_a->end, 0u, 9u, (const uint8_t *)"hi", 2u, frame,
	                             sizeof(frame), &n, &aead)
	              == FZN_SESSION_FRAME_OK,
	      "A did not seal");
	at_b = fzn_node_sessions_find(&b_table, handle_of(g));
	CHECK(at_b && fzn_session_frame_open(&at_b->end, frame, n, &aead, &got) == FZN_SESSION_FRAME_OK
	              && got.payload_len == 2u && memcmp(got.payload, "hi", 2u) == 0,
	      "B did not open A's word");
	if (!at_b)
		return;
	fzn_node_sessions_confirm(&b_table, at_b);
	/* B SAYS BACK, A OPENS by the handle A asked under. */
	CHECK(fzn_session_frame_seal(&at_b->end, 0u, 9u, (const uint8_t *)"yo", 2u, frame,
	                             sizeof(frame), &n, &aead)
	              == FZN_SESSION_FRAME_OK,
	      "B did not seal");
	at_a = fzn_node_sessions_find(&a_table, fzn_get_be32(ask + FZN_SESSION_RANDOM_LEN));
	CHECK(at_a && fzn_session_frame_open(&at_a->end, frame, n, &aead, &got) == FZN_SESSION_FRAME_OK
	              && got.payload_len == 2u && memcmp(got.payload, "yo", 2u) == 0,
	      "A did not open B's word");
	CHECK(!fzn_node_sessions_asked(&a_table, b_key, g, &hash, NULL, 0u),
	      "a grant taken twice");
	fzn_node_sessions_release(&a_table);
	fzn_node_sessions_release(&b_table);
}

/* B'S WORD IN `b_end`, opened at A's table by its handle, and the session it opened in. */
static fzn_node_session_t *word_heard(fzn_node_sessions_t *a_table, uint32_t handle, uint8_t *frame, size_t n)
{
	fzn_session_opened_t got;
	fzn_node_session_t *const s = fzn_node_sessions_find(a_table, handle);

	if (!s || fzn_session_frame_open(&s->end, frame, n, &aead, &got) != FZN_SESSION_FRAME_OK)
		return NULL;
	fzn_node_sessions_confirm(a_table, s);
	return s;
}

static size_t word_said(fzn_session_end_t *end, uint8_t frame[FZN_SESSION_FRAME_MAX])
{
	size_t n = 0;

	return fzn_session_frame_seal(end, 0u, 9u, (const uint8_t *)"w", 1u, frame, FZN_SESSION_FRAME_MAX, &n, &aead) == FZN_SESSION_FRAME_OK
	               ? n
	               : 0u;
}

static fzn_node_session_t *heard_at(fzn_node_sessions_t *a_table, fzn_session_end_t *b_end)
{
	uint8_t frame[FZN_SESSION_FRAME_MAX];
	const size_t n = word_said(b_end, frame);

	return n ? word_heard(a_table, b_end->speaks_to, frame, n) : NULL;
}

/* A ASKS ANEW, sec 2005, of a B that was only silent: B speaks in the session it had until A's
 * first frame in the new one reaches it, so A hears in that one until B has moved, speaks in
 * the new one alone, and lets the old go at B's first frame in the new. An ask B made of A
 * meanwhile is left to its own first frame. */
static void test_asked_anew(void)
{
	static fzn_node_sessions_t a_table, b_table;
	uint8_t a_key[FZN_PUBKEY_LEN], b_key[FZN_PUBKEY_LEN], to[4] = { 1, 2, 3, 4 };
	uint8_t ask1[FZN_SESSION_ASK_LEN], g1[FZN_SESSION_GRANT_LEN];
	uint8_t ask2[FZN_SESSION_ASK_LEN], g2[FZN_SESSION_GRANT_LEN];
	uint8_t ask3[FZN_SESSION_ASK_LEN], g3[FZN_SESSION_GRANT_LEN];
	uint8_t b_ask[FZN_SESSION_ASK_LEN], b_grant[FZN_SESSION_GRANT_LEN];
	fzn_session_end_t b_first, b_second;
	fzn_node_session_t *s, *first;
	uint32_t first_handle;

	memset(a_key, 0xAA, sizeof(a_key));
	memset(b_key, 0xBB, sizeof(b_key));
	CHECK(fzn_node_sessions_ask(&a_table, b_key, capability, root, &rng, ask1)
	              && fzn_node_sessions_grant(&b_table, a_key, capability, root, ask1, 1000u, &hash,
	                                         &rng, g1)
	              && fzn_node_sessions_asked(&a_table, b_key, g1, &hash, to, sizeof(to))
	              && fzn_session_end_derive(&b_first, &hash, root, ask1, g1, 0),
	      "fixture: A's first session of B");
	first = fzn_node_sessions_of(&a_table, b_key);
	first_handle = first ? first->end.hears_as : 0u;
	CHECK(heard_at(&a_table, &b_first) == first, "A did not hear B in its first session");

	/* ASKED ANEW and granted: B has not heard of it yet. */
	CHECK(fzn_node_sessions_ask(&a_table, b_key, capability, root, &rng, ask2)
	              && fzn_node_sessions_grant(&b_table, a_key, capability, root, ask2, 2000u, &hash,
	                                         &rng, g2)
	              && fzn_node_sessions_asked(&a_table, b_key, g2, &hash, to, sizeof(to))
	              && fzn_session_end_derive(&b_second, &hash, root, ask2, g2, 0),
	      "fixture: A's session asked anew");
	s = fzn_node_sessions_of(&a_table, b_key);
	CHECK(s && s->end.hears_as == fzn_get_be32(ask2 + FZN_SESSION_RANDOM_LEN),
	      "A does not speak in the session asked anew");
	CHECK(heard_at(&a_table, &b_first) && heard_at(&a_table, &b_first),
	      "what B said in the session it had, not yet moved, was lost at A");
	CHECK(fzn_node_sessions_of(&a_table, b_key) == s, "a word in the old session took it back");

	/* B ASKS A meanwhile, and A grants it: left alone by what B says next. */
	memset(b_ask, 0x42, sizeof(b_ask));
	CHECK(fzn_node_sessions_grant(&a_table, b_key, capability, root, b_ask, 3000u, &hash, &rng,
	                              b_grant),
	      "fixture: A grants B's own ask");

	/* B HAS MOVED: its first word in the new one, and the old goes. */
	CHECK(heard_at(&a_table, &b_second) == s, "A did not hear B in the session asked anew");
	CHECK(!fzn_node_sessions_find(&a_table, first_handle),
	      "the replaced session outlived B's first word in the new one");
	CHECK(fzn_node_sessions_find(&a_table, fzn_get_be32(b_grant + FZN_SESSION_RANDOM_LEN)) != NULL,
	      "B's own ask, granted, was dropped by a word in A's session");
	CHECK(!heard_at(&a_table, &b_first), "a word in the replaced session opened after B moved");

	/* ASKED ANEW TWICE before B moved: the first replaced goes, one is heard in. */
	CHECK(fzn_node_sessions_ask(&a_table, b_key, capability, root, &rng, ask3)
	              && fzn_node_sessions_grant(&b_table, a_key, capability, root, ask3, 4000u, &hash,
	                                         &rng, g3)
	              && fzn_node_sessions_asked(&a_table, b_key, g3, &hash, to, sizeof(to)),
	      "fixture: A asks anew again");
	CHECK(heard_at(&a_table, &b_second) != NULL, "the second replaced session is not heard in");
	CHECK(fzn_node_sessions_ask(&a_table, b_key, capability, root, &rng, ask1)
	              && fzn_node_sessions_grant(&b_table, a_key, capability, root, ask1, 5000u, &hash,
	                                         &rng, g1)
	              && fzn_node_sessions_asked(&a_table, b_key, g1, &hash, to, sizeof(to)),
	      "fixture: A asks anew a third time");
	CHECK(!heard_at(&a_table, &b_second), "a session replaced twice over is still heard in");
	fzn_node_sessions_release(&a_table);
	fzn_node_sessions_release(&b_table);
}

/* BOTH ASK AT ONCE, sec 2390, as two do whose way to each other comes back: each takes the grant
 * of its own ask before it hears a word in the other's. Each speaks, in whichever order, and is
 * heard, and both end in the one session. Each used to let go of the one the other spoke in. */
static void test_both_ask_at_once(void)
{
	uint8_t key[2][FZN_PUBKEY_LEN], to[4] = { 1, 2, 3, 4 };
	uint8_t ask[2][FZN_SESSION_ASK_LEN], g[2][FZN_SESSION_GRANT_LEN];
	size_t turn, i;
	int lower_first[2] = { 0, 0 };

	memset(key[0], 0xAA, FZN_PUBKEY_LEN);
	memset(key[1], 0xBB, FZN_PUBKEY_LEN);
	for (turn = 0; turn < 40u; turn++) {
		static fzn_node_sessions_t at[2];
		const size_t speaks = turn % 2u, hears = 1u - speaks;
		fzn_node_session_t *s;

		for (i = 0; i < 2u; i++)
			CHECK(fzn_node_sessions_ask(&at[i], key[1u - i], capability, root, &rng, ask[i]), "fixture: an ask");
		for (i = 0; i < 2u; i++)
			CHECK(fzn_node_sessions_grant(&at[1u - i], key[i], capability, root, ask[i], 1000u, &hash, &rng, g[i]), "fixture: a grant");
		for (i = 0; i < 2u; i++)
			CHECK(fzn_node_sessions_asked(&at[i], key[1u - i], g[i], &hash, to, sizeof(to)), "fixture: a grant taken");
		lower_first[memcmp(ask[speaks], ask[hears], FZN_SESSION_ASK_LEN) < 0]++;
		/* A WORD EACH WAY, sent before the other's is there. */
		if (turn / 2u % 2u) {
			uint8_t frame[2][FZN_SESSION_FRAME_MAX];
			uint32_t to_handle[2] = { 0, 0 };
			size_t n[2] = { 0, 0 };

			for (i = 0; i < 2u; i++)
				if ((s = fzn_node_sessions_of(&at[i], key[1u - i])) != NULL) {
					n[i] = word_said(&s->end, frame[i]);
					to_handle[i] = s->end.speaks_to;
				}
			for (i = 0; i < 2u; i++)
				CHECK(n[i] && word_heard(&at[1u - i], to_handle[i], frame[i], n[i]), "of two words sent at once, one is not heard");
		}
		/* THREE WORDS EACH WAY, one end beginning. */
		for (i = 0; i < 6u; i++) {
			const size_t from = i % 2u ? hears : speaks;

			s = fzn_node_sessions_of(&at[from], key[1u - from]);
			CHECK(s && heard_at(&at[1u - from], &s->end), "of two that asked each other at once, one is not heard");
		}
		{
			const fzn_node_session_t *const a = fzn_node_sessions_of(&at[0], key[1]), *const b = fzn_node_sessions_of(&at[1], key[0]);

			CHECK(a && b && memcmp(a->ask, b->ask, FZN_SESSION_ASK_LEN) == 0, "two that asked each other at once speak in a session each");
		}
		for (i = 0; i < 2u; i++) {
			size_t j, kept = 0;

			for (j = 0; j < at[i].cap; j++)
				kept += at[i].table[j].used;
			CHECK(kept == 1u, "the session that did not stand is kept on");
			fzn_node_sessions_release(&at[i]);
		}
	}
	CHECK(lower_first[0] && lower_first[1], "fixture: one order of the two was never met");
}

int main(void)
{
	uint8_t alice[FZN_PUBKEY_LEN], bob[FZN_PUBKEY_LEN];
	uint8_t g1[FZN_SESSION_GRANT_LEN], g2[FZN_SESSION_GRANT_LEN], g3[FZN_SESSION_GRANT_LEN];
	uint8_t a1[FZN_SESSION_ASK_LEN], a2[FZN_SESSION_ASK_LEN], a3[FZN_SESSION_ASK_LEN];
	fzn_node_session_t *s;
	uint32_t old;
	size_t i;

	fzn_hash_monocypher_init(&hash);
	fzn_aead_monocypher_init(&aead);
	fzn_random_system_init(&rng);
	memset(alice, 0xA1, sizeof(alice));
	memset(bob, 0xB0, sizeof(bob));
	memset(capability, 0x0C, sizeof(capability));
	memset(root, 0x77, sizeof(root));

	/* GRANTED, and found. The time is in it. */
	CHECK(grant(alice, 1u, g1, a1), "an ask was not granted");
	CHECK(fzn_get_be64(g1 + FZN_SESSION_RANDOM_LEN + 4u) == 5000u, "the grant says no time");
	s = fzn_node_sessions_find(&table, handle_of(g1));
	CHECK(s && !s->confirmed && memcmp(s->sender, alice, sizeof(alice)) == 0
	              && memcmp(s->capability, capability, sizeof(capability)) == 0,
	      "a grant does not name its sender and capability");
	CHECK(!fzn_node_sessions_find(&table, handle_of(g1) ^ 0x80000000u),
	      "a handle's high bits were not read");
	CHECK(!fzn_node_sessions_find(&table, 0xFFFFFFFFu), "a slot past the table was read");

	/* THE SAME ASK AGAIN: its grant was lost, and the first still stands. */
	CHECK(grant(alice, 1u, g2, a1), "an ask heard again was not answered");
	CHECK(memcmp(g1, g2, sizeof(g1)) == 0, "an ask heard again was granted anew");
	CHECK(used() == 1u, "an ask heard again took a slot");

	/* ANOTHER ASK, none confirmed: the newest stands, and one slot. */
	CHECK(grant(alice, 2u, g2, a2), "a second ask was not granted");
	/* BY ITS ASK, not by the first handle: the new one takes the slot, and draws the
	 * same eight bits above it one time in 256. A frame of the old session is then
	 * refused by the keys, which is why that may stand. */
	s = fzn_node_sessions_find(&table, handle_of(g2));
	CHECK(used() == 1u && s && memcmp(s->ask, a2, sizeof(a2)) == 0,
	      "two unconfirmed sessions for one sender");

	/* CONFIRMED, by a frame. */
	first_frame(a2, g2);
	s = fzn_node_sessions_find(&table, handle_of(g2));
	CHECK(s && s->confirmed, "a frame did not confirm its session");

	/* AN OLD ASK REPLAYED reaches nothing: granted, unusable, and the session in
	 * use still there. */
	CHECK(grant(alice, 1u, g1, a1), "a replayed ask was not answered");
	CHECK(used() == 2u, "a replayed ask did not take the second slot");
	s = fzn_node_sessions_find(&table, handle_of(g2));
	CHECK(s && s->confirmed, "a replayed ask took the session in use");

	/* AND A REAL NEW ONE takes over only at its first frame. */
	CHECK(grant(alice, 3u, g3, a3), "a new ask was not granted");
	CHECK(used() == 2u, "more than two for one sender");
	CHECK(fzn_node_sessions_find(&table, handle_of(g2)) != NULL, "an ask dropped the session");
	first_frame(a3, g3);
	CHECK(used() == 1u && !fzn_node_sessions_find(&table, handle_of(g2)),
	      "a confirmed session left the old one standing");

	/* ANOTHER SENDER'S ARE ITS OWN. */
	CHECK(grant(bob, 4u, g1, a1), "a second sender was not granted");
	first_frame(a1, g1);
	CHECK(used() == 2u && fzn_node_sessions_find(&table, handle_of(g3)),
	      "a sender's session reached another's");

	/* A SLOT REUSED does not answer to the old handle. */
	s = fzn_node_sessions_find(&table, handle_of(g1));
	old = handle_of(g1);
	fzn_node_sessions_drop(s);
	CHECK(!fzn_node_sessions_find(&table, old), "a dropped session was found");
	for (i = 0; i < 4u; i++) {
		CHECK(grant(bob, (uint8_t)(5u + i), g1, a1), "an ask was not granted");
		if (handle_of(g1) != old)
			break;
	}
	CHECK(handle_of(g1) != old, "a reused slot kept its handle");
	CHECK(!fzn_node_sessions_find(&table, old), "an old handle found a new session");

	/* MANY SENDERS: the table grows, and what it held still finds its own. */
	old = handle_of(g3);
	for (i = 0; i < 3000u; i++) {
		uint8_t who[FZN_PUBKEY_LEN];

		memset(who, 0, sizeof(who));
		fzn_put_be32(who, (uint32_t)i + 1u);
		CHECK(grant(who, 9u, g2, a2), "an ask was not granted as the table grew");
		CHECK(fzn_node_sessions_find(&table, handle_of(g2)) != NULL, "a grant was lost");
	}
	s = fzn_node_sessions_find(&table, old);
	CHECK(s && memcmp(s->sender, alice, sizeof(alice)) == 0, "growing lost a session");

	fzn_node_sessions_release(&table);
	CHECK(!table.table && !table.cap, "a table let go still holds");
	test_a_host_asks_a_host();
	test_asked_anew();
	test_both_ask_at_once();
	test_a_key_for_the_session_alone();
	printf("sessions_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
