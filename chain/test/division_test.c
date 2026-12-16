/*
 * division_test -- THE SKELETON of user, host, machine and estate, sec 1854: the
 * judge the trust model proposes (tool/auth_division.py), made of real signed
 * records and the chain and revocation code as it stands. Nothing but this test
 * is it, and nothing running uses it: it is here to find what the division
 * breaks on before anybody decides on it.
 *
 * Every case is built -- keys, chains, revocations, a signed request -- and
 * judged. Alone it counts them against the model's totals; given the model's own
 * list on its input, `auth_division.py --cases | division_test -`, it compares
 * each verdict (`make model`).
 *
 * WHAT IT NEEDED THAT WAS NOT THERE: nothing. Three kinds of chain, one hop each:
 *
 *     the estate's root -> a machine's host     `division machine`
 *     a user's root     -> that user's host     `division host of`
 *     the estate's root -> a user's root        `division look`, `use`, `manage`
 */
#include "../chain.h"
#include "../revocation.h"
#include "../sign_monocypher.h"
#include "../../session/hash_monocypher.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, ...)                                                                                     \
	do {                                                                                                 \
		checks++;                                                                                    \
		if (!(cond)) {                                                                               \
			failures++;                                                                          \
			fprintf(stderr, "  FAIL division_test.c:%d: ", __LINE__);                            \
			fprintf(stderr, __VA_ARGS__);                                                        \
			fprintf(stderr, "\n");                                                               \
		}                                                                                            \
	} while (0)

#define NOW 2000u
/* The model's totals, pinned there too. */
#define CASES 3072u
#define LET_IN 62u

typedef struct party {
	uint8_t pub[FZN_PUBKEY_LEN];
	fzn_sign_monocypher_t state;
	fzn_sign_ops_t sign;
} party_t;

enum { ESTATE, USER, STRANGER, HOST, OTHER_HOST, PARTIES };
static party_t who[PARTIES];
static fzn_hash_ops_t hash;

/* WHAT EACH RECORD IS FOR, in the record: with one root for estate and person, who
 * signed says nothing of which kind it is. */
static const fzn_cap_id_t MACHINE = { "division machine" }, HOST_OF = { "division host of" },
                          LEVEL[4] = { { "division nothing" }, { "division look" }, { "division use" }, { "division manage" } };

/* ---- the judge, as a machine would hold it ------------------------------- */

typedef struct judge {
	const uint8_t *estate;			/* its root */
	const fzn_revocation_store_t *taken;	/* what the estate took back */
	const uint8_t *user;			/* a user's root, as a grant names it */
	const fzn_revocation_store_t *taken_by_user;
	const uint8_t *grant;			/* the grant held for that user, or NULL */
} judge_t;

/* A REQUEST: what its host's key signed, and the one record it shows that says
 * whose host it is. */
typedef struct request {
	const uint8_t *key;
	uint8_t asked[32], sig[FZN_SIG_LEN];
	const uint8_t *shown; /* FZN_HOP_LEN bytes, or NULL */
} request_t;

static int shows(const request_t *q, const uint8_t *root, const fzn_cap_id_t *kind, const fzn_revocation_store_t *taken)
{
	fzn_chain_hop_t hop;
	fzn_chain_t out;

	return q->shown && fzn_hop_open(q->shown, FZN_HOP_LEN, &hop) == FZN_CHAIN_OK
	       && fzn_chain_verify(&hop, 1u, root, kind, NOW, &who[ESTATE].sign, taken, NULL, &out) == FZN_CHAIN_OK
	       && memcmp(out.grantee, q->key, FZN_PUBKEY_LEN) == 0;
}

/* LET `want`, 1 to 3 of a person's levels or 0 for what machines do for each other. */
static int lets(const judge_t *j, const request_t *q, int want)
{
	fzn_chain_hop_t hop;
	fzn_chain_t out;
	int level;

	if (!who[ESTATE].sign.verify(who[ESTATE].sign.ctx, q->key, q->asked, sizeof(q->asked), q->sig))
		return 0;
	if (shows(q, j->estate, &MACHINE, j->taken))
		return want == 0;
	if (want == 0 || !shows(q, j->user, &HOST_OF, j->taken_by_user)
	    || fzn_revocation_covers(j->taken, j->estate, &HOST_OF, q->key))
		return 0;
	/* ONE PERSON, ONE ESTATE, one root: they manage, and nothing more is written. */
	if (memcmp(j->user, j->estate, FZN_PUBKEY_LEN) == 0)
		return 1;
	if (!j->grant || fzn_hop_open(j->grant, FZN_HOP_LEN, &hop) != FZN_CHAIN_OK)
		return 0;
	for (level = want; level <= 3; level++)
		if (fzn_chain_verify(&hop, 1u, j->estate, &LEVEL[level], NOW, &who[ESTATE].sign, j->taken, NULL, &out)
		            == FZN_CHAIN_OK
		    && memcmp(out.grantee, j->user, FZN_PUBKEY_LEN) == 0)
			return 1;
	return 0;
}

/* ---- a case built ---------------------------------------------------------- */

typedef struct a_case {
	int shown, own_key, right_signer, user_revoked, blocked, grant, grant_revoked, one_root, want;
} a_case_t;

static void hop(uint8_t out[FZN_HOP_LEN], int from, int to, const fzn_cap_id_t *kind)
{
	CHECK(fzn_chain_mint(who[from].pub, who[to].pub, kind, 1000u, FZN_CHAIN_NO_EXPIRY, 0, &who[from].sign, out) == FZN_CHAIN_OK,
	      "a record could not be signed");
}

static void take_back(fzn_revocation_store_t *store, int by, const fzn_cap_id_t *kind, int from)
{
	uint8_t bytes[FZN_REVOCATION_LEN];
	fzn_revocation_record_t rec;

	CHECK(fzn_revocation_issue(who[by].pub, kind, who[from].pub, 1500u, 0u, NULL, &who[by].sign, bytes) == FZN_CHAIN_OK
	              && fzn_revocation_open(bytes, sizeof(bytes), &rec) == FZN_CHAIN_OK
	              && fzn_revocation_admit(store, fzn_revocation_offer_root(rec), who[by].pub, &who[by].sign, &hash, NULL)
	                         == FZN_CHAIN_OK,
	      "a record could not be taken back");
}

static int judged(const a_case_t *c)
{
	uint8_t shown[FZN_HOP_LEN], grant[FZN_HOP_LEN];
	fzn_revocation_t e_rows[8], u_rows[8];
	fzn_revocation_store_t e_store, u_store;
	const int user = c->one_root ? ESTATE : USER;
	const fzn_cap_id_t *const kind = c->shown == 1 ? &MACHINE : &HOST_OF;
	judge_t j;
	request_t q;

	(void)fzn_revocation_store_init(&e_store, e_rows, 8u);
	(void)fzn_revocation_store_init(&u_store, u_rows, 8u);
	if (c->shown)
		hop(shown, !c->right_signer ? STRANGER : c->shown == 1 ? ESTATE : user, c->own_key ? HOST : OTHER_HOST, kind);
	if (c->user_revoked)
		take_back(c->one_root ? &e_store : &u_store, user, &HOST_OF, HOST);
	/* BLOCKED, whatever it shows; the same record as the line above with one root. */
	if (c->blocked && !(c->one_root && c->user_revoked && c->shown != 1))
		take_back(&e_store, ESTATE, kind, HOST);
	if (c->grant) {
		hop(grant, ESTATE, user, &LEVEL[c->grant]);
		if (c->grant_revoked)
			take_back(&e_store, ESTATE, &LEVEL[c->grant], user);
	}
	j.estate = who[ESTATE].pub;
	j.taken = &e_store;
	j.user = who[user].pub;
	j.taken_by_user = c->one_root ? &e_store : &u_store;
	j.grant = c->grant ? grant : NULL;
	q.key = who[HOST].pub;
	memset(q.asked, c->want, sizeof(q.asked));
	CHECK(who[HOST].sign.sign(who[HOST].sign.ctx, q.sig, q.asked, sizeof(q.asked)), "a request could not be signed");
	q.shown = c->shown ? shown : NULL;
	return lets(&j, &q, c->want);
}

static int read_case(FILE *f, a_case_t *c, int *want)
{
	return fscanf(f, "%d %d %d %d %d %d %d %d %d %d", &c->shown, &c->own_key, &c->right_signer, &c->user_revoked, &c->blocked,
	              &c->grant, &c->grant_revoked, &c->one_root, &c->want, want)
	       == 10;
}

/* ---- beyond the model's cases --------------------------------------------- */

/* A RECORD OF ONE KIND SHOWN AS THE OTHER, where one root signs both: a person's
 * host is no machine by it, nor a machine a person's. */
static void test_kinds_apart(void)
{
	a_case_t c = { 2, 1, 1, 0, 0, 0, 0, 1, 0 };

	CHECK(!judged(&c), "a person's host does what machines do for each other");
	c.shown = 1;
	c.want = 1;
	CHECK(!judged(&c), "a machine's host looks as a person does");
}

/* SOMEBODY ELSE'S REQUEST, its record shown by another host, and one altered. */
static void test_the_request_is_the_hosts(void)
{
	uint8_t shown[FZN_HOP_LEN];
	fzn_revocation_t rows[2];
	fzn_revocation_store_t store;
	judge_t j = { who[ESTATE].pub, &store, who[ESTATE].pub, &store, NULL };
	request_t q;

	(void)fzn_revocation_store_init(&store, rows, 2u);
	hop(shown, ESTATE, HOST, &HOST_OF);
	memset(q.asked, 3, sizeof(q.asked));
	q.key = who[HOST].pub;
	q.shown = shown;
	(void)who[HOST].sign.sign(who[HOST].sign.ctx, q.sig, q.asked, sizeof(q.asked));
	CHECK(lets(&j, &q, 3), "the fixture is refused");
	q.asked[0] ^= 1u;
	CHECK(!lets(&j, &q, 3), "a request altered on its way is let");
	q.asked[0] ^= 1u;
	(void)who[OTHER_HOST].sign.sign(who[OTHER_HOST].sign.ctx, q.sig, q.asked, sizeof(q.asked));
	CHECK(!lets(&j, &q, 3), "a request signed by another host is let");
	shown[FZN_HOP_OFF_GRANTEE] ^= 1u;
	(void)who[HOST].sign.sign(who[HOST].sign.ctx, q.sig, q.asked, sizeof(q.asked));
	CHECK(!lets(&j, &q, 3), "a record altered is taken");
}

int main(int argc, char **argv)
{
	size_t n = 0, in = 0, apart = 0;
	a_case_t c;
	int i, want;

	fzn_hash_monocypher_init(&hash);
	for (i = 0; i < PARTIES; i++) {
		uint8_t seed[FZN_SIGN_SEED_LEN];
		fzn_sign_seat_t seat;

		memset(seed, 0x40 + i, sizeof(seed));
		fzn_sign_monocypher_init(&who[i].sign, &who[i].state);
		fzn_sign_monocypher_seat_init(&seat, &who[i].state);
		CHECK(seat.install(seat.ctx, seed, who[i].pub), "a key could not be made");
	}
	test_kinds_apart();
	test_the_request_is_the_hosts();
	if (argc == 2 && strcmp(argv[1], "-") == 0) {
		while (read_case(stdin, &c, &want)) {
			const int got = judged(&c);

			if (got != want && apart++ < 5u)
				fprintf(stderr, "  shown %d own %d signer %d taken %d blocked %d grant %d gone %d one %d want %d: %d, the model %d\n",
				        c.shown, c.own_key, c.right_signer, c.user_revoked, c.blocked, c.grant, c.grant_revoked, c.one_root,
				        c.want, got, want);
			n++;
			in += (size_t)got;
		}
		CHECK(apart == 0u, "%zu case(s) judged otherwise than the trust model has them", apart);
	} else {
		for (i = 0; i < (int)CASES; i++) {
			int k = i;

			c.want = k % 4, k /= 4;
			c.one_root = k % 2, k /= 2;
			c.grant_revoked = k % 2, k /= 2;
			c.grant = k % 4, k /= 4;
			c.blocked = k % 2, k /= 2;
			c.user_revoked = k % 2, k /= 2;
			c.right_signer = k % 2, k /= 2;
			c.own_key = k % 2, k /= 2;
			c.shown = k;
			in += (size_t)judged(&c);
			n++;
		}
	}
	CHECK(n == CASES && in == LET_IN, "%zu cases and %zu let in, not the model's %u and %u", n, in, CASES, LET_IN);
	printf("division_test: %d checks, %d failure(s); %zu cases%s\n", checks, failures, n,
	       argc == 2 ? ", each as the trust model has it" : "");
	return failures ? 1 : 0;
}
