/* trusted_test -- an estate of several hosts with real keys, each with its own view of who
 * is in charge: founded, changed at the same moment, one stolen. sec 1868.
 *
 * THE HOSTS SHARE A JOURNAL, which is where an act is logged and a line asked about, and a
 * record is carried from one to another by hand: so each case says who has heard what.
 */
#define _POSIX_C_SOURCE 200809L

#include "../apply.h"
#include "../roots.h"
#include "../settings.h"
#include "../holdings.h"
#include "../journal.h"
#include "../revoke.h"
#include "../contact_devices.h"
#ifdef FZN_FLOG_ON
#include "flog.h"
#endif
#include "../../chain/sign_monocypher.h"
#include "../../session/hash_monocypher.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int checks, failures;

#define CHECK(cond, ...)                                                                       \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL trusted_test.c:%d: ", __LINE__);               \
			fprintf(stderr, __VA_ARGS__);                                          \
			fprintf(stderr, "\n");                                                 \
		}                                                                              \
	} while (0)

/* ---- keys, a store in memory, and the hosts ------------------------------------ */

enum { A, B, C, D, E, T, KEYS };

static struct party {
	uint8_t pub[FZN_PUBKEY_LEN];
	fzn_sign_monocypher_t state;
	fzn_sign_ops_t sign;
} who[KEYS];
static fzn_hash_ops_t hash;
static uint64_t now_us = 1000000u;

static uint64_t clock_us(void)
{
	return now_us;
}

static int count_up(void *ctx, uint8_t *out, size_t len)
{
	static uint8_t next;

	(void)ctx;
	memset(out, ++next, len);
	return 1;
}

static const fzn_random_ops_t RNG = { count_up, NULL };

/* `top` of them have been in use, and none past it is looked at. */
#define ROWS 500u
struct store {
	struct {
		int used;
		fzn_persist_slot_t slot;
		uint8_t subject[FZN_PUBKEY_LEN], bytes[4096];
		size_t len;
	} rows[ROWS];
	size_t top;
	int refuses;
	fzn_persist_ops_t ops;
};

static size_t row_at(const struct store *s, fzn_persist_slot_t slot, const uint8_t *subject)
{
	size_t i;

	for (i = 0; i < s->top && !(s->rows[i].used && s->rows[i].slot == slot && !memcmp(s->rows[i].subject, subject, FZN_PUBKEY_LEN)); i++)
		;
	return i < s->top ? i : ROWS;
}

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out, size_t cap, size_t *len)
{
	struct store *s = ctx;
	const size_t i = subject ? row_at(s, slot, subject) : ROWS;

	if (i == ROWS || s->rows[i].len > cap)
		return 0;
	memcpy(out, s->rows[i].bytes, s->rows[i].len);
	*len = s->rows[i].len;
	return 1;
}

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, const uint8_t *bytes, size_t len)
{
	struct store *s = ctx;
	size_t i = row_at(s, slot, subject);

	if (s->refuses || len > sizeof(s->rows[0].bytes))
		return 0;
	if (i == ROWS)
		for (i = 0; i < ROWS && s->rows[i].used; i++)
			;
	if (i == ROWS)
		return 0;
	s->top = i >= s->top ? i + 1u : s->top;
	s->rows[i].used = 1;
	s->rows[i].slot = slot;
	memcpy(s->rows[i].subject, subject, FZN_PUBKEY_LEN);
	memcpy(s->rows[i].bytes, bytes, len);
	s->rows[i].len = len;
	return 1;
}

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	struct store *s = ctx;
	const size_t i = row_at(s, slot, subject);

	if (i < ROWS)
		s->rows[i].used = 0;
	return 1;
}

static int mem_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max, size_t *count)
{
	struct store *s = ctx;
	size_t i;

	*count = 0;
	for (i = 0; i < s->top && *count < max; i++)
		if (s->rows[i].used && s->rows[i].slot == slot)
			memcpy(out + (*count)++ * FZN_PUBKEY_LEN, s->rows[i].subject, FZN_PUBKEY_LEN);
	return 1;
}

/* WHAT WAS LOGGED, in order: its signer and its bytes. */
static struct act {
	int by;
	uint8_t bytes[FZN_RECORD_BODY_MAX];
	size_t len;
} acts[128];
static size_t n_acts;
static fzn_node_journal_t journal;

static int logged(void *ctx, const uint8_t pub[FZN_PUBKEY_LEN], const fzn_sign_ops_t *sign, uint8_t kind,
                  const uint8_t act[FZN_ROOT_ACT_ID_LEN], const uint8_t *record, size_t len)
{
	struct act *const a = &acts[n_acts];

	(void)ctx;
	(void)kind;
	(void)act;
	for (a->by = 0; a->by < KEYS && memcmp(who[a->by].pub, pub, FZN_PUBKEY_LEN) != 0; a->by++)
		;
	if (n_acts == sizeof(acts) / sizeof(acts[0]) || a->by == KEYS || len > sizeof(a->bytes))
		return 0;
	memcpy(a->bytes, record, len);
	a->len = len;
	n_acts++;
	return fzn_node_journal_append_object(&journal, pub, sign, record, len, now_us / 1000u, NULL) == FZN_NODE_JOURNAL_OK;
}

struct host {
	struct store store;
	fzn_node_roots_t roots;
	size_t heard; /* of `acts` */
};

static struct host *host_new(int genesis)
{
	struct host *h = calloc(1, sizeof(*h));
	size_t count = 0;

	if (!h)
		exit(2);
	h->store.ops.load = mem_load;
	h->store.ops.save = mem_save;
	h->store.ops.remove = mem_remove;
	h->store.ops.list = mem_list;
	h->store.ops.ctx = &h->store;
	CHECK(fzn_node_roots_init(&h->roots, who[genesis].pub, &who[A].sign, &hash) == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_load(&h->roots, &h->store.ops, &count) == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_set_journal(&h->roots, &journal) == FZN_NODE_ROOTS_OK,
	      "fixture: a host");
	h->roots.logged = logged;
	h->roots.clock_us = clock_us;
	/* WHO IS IN CHARGE, and not yet when: test_power_waits asks that (sec 1936). */
	h->roots.waits_us = FZN_NODE_TRUSTED_NO_WAIT;
	return h;
}

static void host_free(struct host *h)
{
	fzn_node_roots_drop(&h->roots);
	free(h);
}

/* `h` HEARS what was logged since, all of it or up to `to`. */
static void hears_to(struct host *h, size_t to)
{
	for (; h->heard < to; h->heard++) {
		const struct act *const a = &acts[h->heard];
		const int set = a->bytes[1] == FZN_OBJECT_TRUSTED_FOUNDING || a->bytes[1] == FZN_OBJECT_TRUSTED_CHANGE
		                || a->bytes[1] == FZN_OBJECT_TRUSTED_HALT;
		const fzn_node_roots_err_t err = set ? fzn_node_roots_learn_trusted(&h->roots, &h->store.ops, a->bytes, a->len, who[a->by].pub)
		                                     : fzn_node_roots_learn(&h->roots, &h->store.ops, a->bytes, a->len);

		CHECK(err == FZN_NODE_ROOTS_OK, "act %zu was not taken: %s", h->heard, fzn_node_roots_err_str(err));
	}
}

static void hears(struct host *h)
{
	hears_to(h, n_acts);
}

static size_t tends(struct host *h, int as)
{
	return fzn_node_roots_tend(&h->roots, &h->store.ops, who[as].pub, &who[as].sign, &RNG);
}

/* `as`, at `h`, puts `subject` in charge or takes it out, at the last act of its held. */
static fzn_node_roots_err_t changes(struct host *h, int as, int remove, int subject)
{
	uint8_t cut[FZN_ROOT_ACT_ID_LEN];
	const int has = remove && fzn_node_roots_head(&h->roots, who[subject].pub, cut);

	return fzn_node_roots_change(&h->roots, &h->store.ops, who[as].pub, &who[as].sign, remove, who[subject].pub, has ? cut : NULL);
}

/* WHO STANDS at `h`, as bits. */
static unsigned standing(const struct host *h)
{
	unsigned out = 0;
	int i;

	for (i = 0; i < KEYS; i++)
		out |= fzn_node_roots_stands(&h->roots, who[i].pub) ? 1u << i : 0u;
	return out;
}

#define ONE(x) (1u << (x))

/* OTHER KEYS FOR EACH CASE, so that no act of one lies in another's streams. */
static uint8_t used[64u * KEYS][FZN_PUBKEY_LEN];
static size_t n_used;

static void new_keys(void)
{
	int i;

	for (i = 0; i < KEYS; i++) {
		uint8_t seed[FZN_SIGN_SEED_LEN];
		fzn_sign_seat_t seat;

		memset(seed, 0x30 + i, sizeof(seed));
		seed[0] = (uint8_t)n_used;
		seed[1] = (uint8_t)(n_used >> 8);
		fzn_sign_monocypher_init(&who[i].sign, &who[i].state);
		fzn_sign_monocypher_seat_init(&seat, &who[i].state);
		CHECK(n_used < sizeof(used) / sizeof(used[0]) && seat.install(seat.ctx, seed, who[i].pub)
		              && fzn_node_journal_follow(&journal, who[i].pub, NULL) == FZN_NODE_JOURNAL_OK,
		      "a key could not be made");
		memcpy(used[n_used++], who[i].pub, FZN_PUBKEY_LEN);
	}
}

/* AN ESTATE founded by A, with B and C in charge too, heard by every host of `h`. */
static void estate(struct host **h, size_t n)
{
	size_t i;

	n_acts = 0;
	new_keys();
	for (i = 0; i < n; i++)
		h[i] = host_new(A);
	CHECK(changes(h[0], A, 0, B) == FZN_NODE_ROOTS_OK && changes(h[0], A, 0, C) == FZN_NODE_ROOTS_OK && !h[0]->roots.trusted.now,
	      "the root log no longer decides before there is a set");
	CHECK(tends(h[0], A) == 1u && h[0]->roots.trusted.now && h[0]->roots.trusted.now->member_count == 3u, "the estate was not founded");
	CHECK(tends(h[0], A) == 0u, "an estate was founded twice");
	for (i = 0; i < n; i++) {
		if (i == 0)
			h[0]->heard = n_acts;
		hears(h[i]);
		CHECK(standing(h[i]) == (ONE(A) | ONE(B) | ONE(C)) && !fzn_node_roots_in_doubt(&h[i]->roots), "host %zu has %x in charge", i, standing(h[i]));
	}
}

static void done(struct host **h, size_t n)
{
	while (n)
		host_free(h[--n]);
}

/* ---- the cases ------------------------------------------------------------------- */

/* AN ORDINARY LIFE: let in and taken out from any of them, kept over a start. */
static void test_an_ordinary_life(void)
{
	struct host *h[2];
	fzn_node_roots_t again;
	uint8_t act[FZN_ROOT_ACT_ID_LEN];
	size_t count = 0, i;

	estate(h, 2u);
	CHECK(tends(h[1], B) == 0u && n_acts == 3u, "a host without the first key founds one, or asks for what is so");
	/* B, not the first, lets D in and takes the first out. */
	CHECK(changes(h[1], B, 0, D) == FZN_NODE_ROOTS_OK && changes(h[1], B, 0, D) == FZN_NODE_ROOTS_OK, "B could not let D in, or not say so twice");
	hears(h[0]);
	CHECK(standing(h[0]) == (ONE(A) | ONE(B) | ONE(C) | ONE(D)), "A has %x in charge", standing(h[0]));
	CHECK(hash.hash(hash.ctx, act, sizeof(act), acts[0].bytes, acts[0].len) && fzn_node_roots_counts(&h[1]->roots, who[A].pub, act),
	      "what A did while in charge does not count");
	CHECK(changes(h[1], B, 1, A) == FZN_NODE_ROOTS_OK, "B could not take the first device out");
	hears(h[0]);
	CHECK(standing(h[0]) == (ONE(B) | ONE(C) | ONE(D)) && standing(h[1]) == standing(h[0]), "%x and %x in charge", standing(h[0]), standing(h[1]));
	CHECK(fzn_node_roots_counts(&h[1]->roots, who[A].pub, act) && fzn_node_roots_member(&h[1]->roots, who[A].pub),
	      "what A did before it was taken out fell with it");
	memset(act, 0x5a, sizeof(act));
	CHECK(!fzn_node_roots_counts(&h[1]->roots, who[A].pub, act) && fzn_node_roots_counts(&h[1]->roots, who[B].pub, act)
	              && !fzn_node_roots_counts(&h[1]->roots, who[T].pub, act) && !fzn_node_roots_member(&h[1]->roots, who[T].pub),
	      "an act past the line counts, or one of somebody in charge does not, or a stranger's does");
	CHECK(changes(h[1], B, 0, A) == FZN_NODE_ROOTS_WAS_ONE, "one taken out is let in again by its old key");
	CHECK(changes(h[0], A, 0, E) == FZN_NODE_ROOTS_NOT_ROOT, "one taken out lets somebody in");
	/* STARTED AGAIN. */
	memset(&again, 0, sizeof(again));
	CHECK(fzn_node_roots_init(&again, who[A].pub, &who[A].sign, &hash) == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_load(&again, &h[1]->store.ops, &count) == FZN_NODE_ROOTS_OK && again.trusted.now
	              && again.trusted.now->member_count == 3u && !fzn_node_roots_stands(&again, who[A].pub)
	              && again.trusted.rows[0].heard_us == now_us,
	      "started again, the first device is in charge once more, or when a record came is forgotten");
	fzn_node_roots_drop(&again);
	/* IN ANOTHER ESTATE since: this one's records are no fault of its store, and go. */
	CHECK(fzn_node_roots_init(&again, who[T].pub, &who[A].sign, &hash) == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_load(&again, &h[0]->store.ops, &count) == FZN_NODE_ROOTS_OK && !again.trusted.count
	              && fzn_node_roots_stands(&again, who[T].pub),
	      "a host that joined another estate does not start, or is ruled by the one it left");
	for (i = 0; i < ROWS && !(h[0]->store.rows[i].used && h[0]->store.rows[i].slot == FZN_PERSIST_TRUSTED); i++)
		;
	CHECK(i == ROWS, "the records of an estate left behind stay");
	fzn_node_roots_drop(&again);
	/* THE LAST ONE. */
	CHECK(changes(h[1], B, 1, C) == FZN_NODE_ROOTS_OK && changes(h[1], B, 1, D) == FZN_NODE_ROOTS_OK
	              && changes(h[1], B, 1, B) == FZN_NODE_ROOTS_LAST && standing(h[1]) == ONE(B),
	      "the last in charge took itself out");
	done(h, 2u);
}

/* AT THE SAME MOMENT: A lets D in as B lets E in, neither having heard. Both are in after
 * a round, with nobody asked. */
static void test_two_at_once(void)
{
	struct host *h[3];
	unsigned all = ONE(A) | ONE(B) | ONE(C) | ONE(D) | ONE(E);
	size_t made;

	estate(h, 3u);
	CHECK(changes(h[0], A, 0, D) == FZN_NODE_ROOTS_OK && changes(h[1], B, 0, E) == FZN_NODE_ROOTS_OK, "fixture: two at once");
	hears(h[0]);
	hears(h[1]);
	hears(h[2]);
	CHECK(standing(h[0]) == standing(h[1]) && standing(h[2]) == standing(h[0]) && standing(h[0]) != all, "%x %x %x", standing(h[0]), standing(h[1]), standing(h[2]));
	made = tends(h[0], A) + tends(h[1], B);
	CHECK(made == 1u && tends(h[2], C) == 0u, "%zu asked again, where one's change went", made);
	hears(h[0]);
	hears(h[1]);
	hears(h[2]);
	CHECK(standing(h[0]) == all && standing(h[1]) == all && standing(h[2]) == all && tends(h[0], A) + tends(h[1], B) == 0u,
	      "after a round %x %x %x are in charge", standing(h[0]), standing(h[1]), standing(h[2]));
	done(h, 3u);
}

/* C IS STOLEN, lets a device of the thief's in and takes the other two out. A, out, says
 * where the line is: the set as it was then, less C, and nobody has to agree. */
static void test_one_stolen(void)
{
	struct host *h[3];
	uint8_t act[FZN_ROOT_ACT_ID_LEN], cut[FZN_ROOT_ACT_ID_LEN] = { 0 };
	size_t theft;

	estate(h, 3u);
	/* SOMETHING OF C'S OWN before that: it let E in. */
	CHECK(changes(h[2], C, 0, E) == FZN_NODE_ROOTS_OK && fzn_node_roots_head(&h[2]->roots, who[C].pub, cut), "fixture: C's own");
	theft = n_acts;
	CHECK(changes(h[2], C, 0, T) == FZN_NODE_ROOTS_OK && changes(h[2], C, 1, A) == FZN_NODE_ROOTS_OK && changes(h[2], C, 1, B) == FZN_NODE_ROOTS_OK,
	      "fixture: the theft");
	hears(h[0]);
	hears(h[1]);
	CHECK(standing(h[0]) == (ONE(C) | ONE(E) | ONE(T)), "the thief did not get their way at first: %x", standing(h[0]));
	CHECK(fzn_node_roots_change(&h[0]->roots, &h[0]->store.ops, who[A].pub, &who[A].sign, 1, who[C].pub, cut) == FZN_NODE_ROOTS_OK
	              && !fzn_node_roots_in_doubt(&h[0]->roots) && standing(h[0]) == (ONE(A) | ONE(B) | ONE(E)),
	      "answered from before the theft, %x are in charge", standing(h[0]));
	hears(h[1]);
	hears(h[2]);
	CHECK(standing(h[1]) == standing(h[0]) && standing(h[2]) == standing(h[0]), "%x and %x", standing(h[1]), standing(h[2]));
	CHECK(hash.hash(hash.ctx, act, sizeof(act), acts[theft].bytes, acts[theft].len) && !fzn_node_roots_member(&h[1]->roots, who[T].pub)
	              && !fzn_node_roots_counts(&h[1]->roots, who[T].pub, act) && !fzn_node_roots_counts(&h[1]->roots, who[C].pub, act),
	      "what the thief did counts still");
	CHECK(changes(h[0], A, 0, D) == FZN_NODE_ROOTS_OK && standing(h[0]) == (ONE(A) | ONE(B) | ONE(D) | ONE(E)), "A, back, lets nobody in");
	CHECK(changes(h[2], C, 0, T) == FZN_NODE_ROOTS_NOT_ROOT && tends(h[2], C) == 0u, "the thief goes on");
	done(h, 3u);
}

/* WHAT THE ROOTS SAID of a fight: how loudly, and that it was said. */
#ifdef FZN_FLOG_ON
static int warned;

static int roots_heard(flog_t *p, const flog_msg_t *m)
{
	(void)p;
	if (m->subsystem && !strcmp(m->subsystem, "node/roots") && m->type == FLOG_WARNING && m->text && strstr(m->text, "have no say"))
		warned++;
	return 0;
}
#endif

/* EACH TAKES THE OTHER OUT from the one set, so nobody can say who is the thief: neither has
 * a say until B signs one of the two. */
static void test_a_fight(void)
{
	struct host *h[4];
	const fzn_trusted_set_record_t *r;

	estate(h, 4u);
	CHECK(changes(h[2], C, 1, A) == FZN_NODE_ROOTS_OK && changes(h[0], A, 1, C) == FZN_NODE_ROOTS_OK, "fixture: a fight");
	hears(h[0]);
#ifdef FZN_FLOG_ON
	{
		flog_t log;

		init_flog_t(&log);
		log.output_func = roots_heard;
		log.accepted_msg_type = FLOG_ACCEPT_ALL;
		h[1]->roots.log = &log;
		hears(h[1]);
		h[1]->roots.log = NULL;
		CHECK(warned == 1, "a fight is not said aloud, or over and over: %d", warned);
	}
#endif
	hears(h[1]);
	hears(h[3]);
	CHECK(fzn_node_roots_in_doubt(&h[0]->roots) && standing(h[0]) == ONE(B) && standing(h[1]) == ONE(B), "in a fight %x and %x have a say",
	      standing(h[0]), standing(h[1]));
	CHECK(tends(h[1], B) == 0u && tends(h[0], A) == 0u, "somebody joins a fight unasked");
	CHECK(changes(h[0], A, 0, D) == FZN_NODE_ROOTS_NOT_ROOT, "one of the two lets somebody in");
	CHECK(changes(h[1], B, 1, C) == FZN_NODE_ROOTS_OK && !fzn_node_roots_in_doubt(&h[1]->roots) && standing(h[1]) == (ONE(A) | ONE(B)),
	      "two against one, and %x in charge", standing(h[1]));
	r = h[1]->roots.trusted.now;
	CHECK(r && r->signature_count == 2u, "B made a record of its own beside A's");
	hears(h[0]);
	hears(h[2]);
	hears(h[3]);
	CHECK(standing(h[0]) == (ONE(A) | ONE(B)) && standing(h[2]) == standing(h[0]) && standing(h[3]) == standing(h[0]), "%x %x %x",
	      standing(h[0]), standing(h[2]), standing(h[3]));
	CHECK(changes(h[0], A, 0, D) == FZN_NODE_ROOTS_OK && tends(h[2], C) == 0u, "with it settled A lets nobody in, or C goes on");
	done(h, 4u);
}

/* A THIRD THE THIEF PUT OUT SAYS WHICH SIDE IT IS ON, sec 2032: C, stolen while A and B were
 * off, takes A and then B out; A, not having heard, takes C out. Who hears both -- a friend --
 * has two in charge each leaving out the other. B, put out by C, signs A's side when it hears,
 * and then everybody who hears B has A and B; A, the signer, and C sign nothing more. */
static void test_put_out_signs(void)
{
	struct host *h[4];
	const fzn_trusted_set_record_t *r;
	size_t before;

	estate(h, 4u);
	CHECK(changes(h[2], C, 1, A) == FZN_NODE_ROOTS_OK && changes(h[2], C, 1, B) == FZN_NODE_ROOTS_OK
	              && changes(h[0], A, 1, C) == FZN_NODE_ROOTS_OK,
	      "fixture: the theft, and A's answer to it");
	before = n_acts;
	hears(h[3]);
	CHECK(fzn_node_roots_in_doubt(&h[3]->roots), "one who heard both sides is not in doubt: %x", standing(h[3]));
	hears(h[1]);
	CHECK(tends(h[1], B) == 1u && n_acts == before + 1u, "B, put out by C, did not sign A's taking C out");
	r = h[1]->roots.trusted.now;
	CHECK(!fzn_node_roots_in_doubt(&h[1]->roots) && standing(h[1]) == (ONE(A) | ONE(B)) && r && r->signature_count == 2u,
	      "with B's signature %x are in charge at B", standing(h[1]));
	CHECK(tends(h[1], B) == 0u, "B signed twice");
	hears(h[3]);
	hears(h[0]);
	CHECK(!fzn_node_roots_in_doubt(&h[3]->roots) && standing(h[3]) == (ONE(A) | ONE(B)) && standing(h[0]) == standing(h[3]),
	      "who heard B has %x and %x", standing(h[3]), standing(h[0]));
	CHECK(tends(h[0], A) == 0u && n_acts == before + 1u, "A, which made the record, signed it again");
	hears(h[2]);
	CHECK(tends(h[2], C) == 0u, "the thief signed something");
	done(h, 4u);
}

/* TWO, AND ONE IS STOLEN: a fight nobody settles, so neither has a say; and the person at
 * the other marks it lost there, which settles it there. */
static void test_marked_lost(void)
{
	struct host *h[2];
	uint8_t cut[FZN_ROOT_ACT_ID_LEN];
	size_t dropped = 0, removals = 0;

	estate(h, 2u);
	CHECK(changes(h[0], A, 1, C) == FZN_NODE_ROOTS_OK, "fixture: two in charge");
	hears(h[1]);
	CHECK(changes(h[1], B, 0, D) == FZN_NODE_ROOTS_OK && changes(h[1], B, 1, A) == FZN_NODE_ROOTS_OK, "fixture: the theft");
	hears(h[0]);
	CHECK(changes(h[0], A, 1, B) == FZN_NODE_ROOTS_OK && fzn_node_roots_in_doubt(&h[0]->roots) && standing(h[0]) == ONE(D), "%x have a say in a fight", standing(h[0]));
	/* LOST, THE LINE WHERE IT FIRST TURNED ON THIS HOST: D, let in before that, stays. */
	/* ONE ACT, the set's record, since the root log beside it was retired (sec 1937). */
	CHECK(fzn_node_roots_lost_cut(&h[0]->roots, who[B].pub, who[A].pub, 0u, cut, &dropped, &removals) && dropped == 1u,
	      "the line is not drawn at the change that put this host out: %zu dropped", dropped);
	CHECK(fzn_node_roots_lost(&h[0]->roots, &h[0]->store.ops, who[B].pub, cut, now_us) == FZN_NODE_ROOTS_OK
	              && !fzn_node_roots_in_doubt(&h[0]->roots) && standing(h[0]) == (ONE(A) | ONE(D)),
	      "marked lost, and %x in charge", standing(h[0]));
	CHECK(!fzn_node_roots_stands(&h[0]->roots, who[B].pub), "a device marked lost is in charge");
	CHECK(fzn_node_roots_found(&h[0]->roots, &h[0]->store.ops, who[B].pub) == FZN_NODE_ROOTS_OK && fzn_node_roots_in_doubt(&h[0]->roots),
	      "found again, the records do not say what they said");
	/* NONE OF ITS ACTS: what it let in goes too, and what this host did stays. */
	memset(cut, 0, sizeof(cut));
	CHECK(fzn_node_roots_lost(&h[0]->roots, &h[0]->store.ops, who[B].pub, cut, now_us) == FZN_NODE_ROOTS_OK && standing(h[0]) == ONE(A),
	      "with none of its acts kept %x are in charge", standing(h[0]));
	done(h, 2u);
}

/* THE FIRST DEVICE MARKED LOST (sec 1937): what it did after the line falls, and the set it
 * founded stays, with the others in charge. */
static void test_first_marked_lost(void)
{
	struct host *h[2];
	uint8_t cut[FZN_ROOT_ACT_ID_LEN];

	estate(h, 2u);
	/* NOTHING OF A's KEPT, its founding among it: the line before every act of its. */
	memset(cut, 0, sizeof(cut));
	CHECK(changes(h[0], A, 1, B) == FZN_NODE_ROOTS_OK && changes(h[0], A, 1, C) == FZN_NODE_ROOTS_OK, "fixture: the theft");
	hears(h[1]);
	CHECK(standing(h[1]) == ONE(A), "fixture: A alone at B's host");
	CHECK(fzn_node_roots_lost(&h[1]->roots, &h[1]->store.ops, who[A].pub, cut, now_us) == FZN_NODE_ROOTS_OK,
	      "fixture: A marked lost at B's host");
	CHECK(h[1]->roots.trusted.now && standing(h[1]) == (ONE(B) | ONE(C)),
	      "with the first device marked lost the set it founded is gone, or %x are in charge", standing(h[1]));
	done(h, 2u);
}

/* A AND C ALONE, each having put the other out, and B the spare A wrote down: typed in at A
 * it settles the two, and at D, a device never in charge, it does as much by itself. */
static void test_a_spare(void)
{
	struct host *h[3];

	estate(h, 3u);
	CHECK(changes(h[2], C, 1, A) == FZN_NODE_ROOTS_OK && changes(h[0], A, 1, C) == FZN_NODE_ROOTS_OK, "fixture: a fight");
	hears(h[0]);
	hears(h[1]);
	CHECK(fzn_node_roots_in_doubt(&h[0]->roots), "fixture: in doubt");
	memcpy(h[0]->roots.spare, who[B].pub, FZN_PUBKEY_LEN);
	h[0]->roots.spare_sign = &who[B].sign;
	CHECK(changes(h[0], A, 1, C) == FZN_NODE_ROOTS_OK && !fzn_node_roots_in_doubt(&h[0]->roots)
	              && standing(h[0]) == (ONE(A) | ONE(B)),
	      "the spare does not settle it: %x in charge", standing(h[0]));
	hears(h[1]);
	CHECK(standing(h[1]) == (ONE(A) | ONE(B)), "settled at one host, %x in charge at another", standing(h[1]));
	CHECK(changes(h[0], A, 0, D) == FZN_NODE_ROOTS_OK && h[0]->roots.trusted.now->signature_count == 1u
	              && standing(h[0]) == (ONE(A) | ONE(B) | ONE(D)),
	      "the spare has a word in letting somebody in: %x in charge", standing(h[0]));
	done(h, 3u);

	/* TYPED IN BEFORE A HAS HEARD that C put it out, sec 1881: C is gone already, as far as A
	 * knows, and the spare says so too, so that the fight is none when it comes. */
	estate(h, 3u);
	CHECK(changes(h[2], C, 1, A) == FZN_NODE_ROOTS_OK && changes(h[0], A, 1, C) == FZN_NODE_ROOTS_OK
	              && !fzn_node_roots_in_doubt(&h[0]->roots),
	      "fixture: a fight A has not heard of");
	memcpy(h[0]->roots.spare, who[B].pub, FZN_PUBKEY_LEN);
	h[0]->roots.spare_sign = &who[B].sign;
	CHECK(changes(h[0], A, 1, C) == FZN_NODE_ROOTS_OK && h[0]->roots.trusted.now->signature_count == 2u, "the spare says nothing of one gone already");
	hears(h[0]);
	hears(h[1]);
	CHECK(!fzn_node_roots_in_doubt(&h[0]->roots) && standing(h[0]) == (ONE(A) | ONE(B)) && standing(h[1]) == (ONE(A) | ONE(B)),
	      "and the fight comes all the same: %x in charge", standing(h[0]));
	done(h, 3u);

	estate(h, 3u);
	memcpy(h[1]->roots.spare, who[B].pub, FZN_PUBKEY_LEN);
	h[1]->roots.spare_sign = &who[B].sign;
	CHECK(changes(h[1], D, 1, C) == FZN_NODE_ROOTS_OK && standing(h[1]) == (ONE(A) | ONE(B)), "at a device with no say the spare has none");
	h[1]->roots.spare_sign = NULL;
	CHECK(changes(h[1], D, 1, A) == FZN_NODE_ROOTS_NOT_ROOT, "put away again, the spare signs still");
	done(h, 3u);
}

/* WHAT IS REFUSED: a founding of somebody else's, one not signed by whose stream it came
 * in, and one whose signature is none. And one gathered, come by itself, is taken whole. */
static void test_what_is_taken(void)
{
	struct host *h[2], *stranger = NULL;
	uint8_t bytes[FZN_NODE_TRUSTED_MAX];
	size_t at, founding, len;

	estate(h, 2u);
	for (founding = 0; founding < n_acts && acts[founding].bytes[1] != FZN_OBJECT_TRUSTED_FOUNDING; founding++)
		;
	CHECK(founding < n_acts, "no founding was logged");
	stranger = host_new(T);
	CHECK(fzn_node_roots_learn_trusted(&stranger->roots, &stranger->store.ops, acts[founding].bytes, acts[founding].len, who[A].pub)
	              == FZN_NODE_ROOTS_REFUSED,
	      "an estate takes another's founding for its own");
	memcpy(bytes, acts[founding].bytes, acts[founding].len);
	bytes[acts[founding].len - 1u] ^= 1u;
	CHECK(fzn_node_roots_learn_trusted(&stranger->roots, &stranger->store.ops, bytes, acts[founding].len, NULL) == FZN_NODE_ROOTS_REFUSED,
	      "a record whose signature is none is taken");
	CHECK(fzn_node_roots_learn_trusted(&h[1]->roots, &h[1]->store.ops, acts[founding].bytes, acts[founding].len, who[B].pub)
	              == FZN_NODE_ROOTS_REFUSED,
	      "a record is taken in a stream of somebody who did not sign it");
	host_free(stranger);
	/* A AND B BOTH ASK for C to go; a third host is handed the one record whole. */
	stranger = host_new(A);
	CHECK(changes(h[0], A, 1, C) == FZN_NODE_ROOTS_OK, "fixture: A's word");
	hears_to(h[1], n_acts);
	CHECK(changes(h[1], B, 1, C) == FZN_NODE_ROOTS_OK, "B's word after A's is refused");
	for (at = 0; at < h[0]->roots.trusted.count; at++) {
		len = h[0]->roots.trusted.rows[at].len;
		memcpy(bytes, h[0]->roots.trusted.rows[at].bytes, len);
		CHECK(fzn_node_roots_learn_trusted(&stranger->roots, &stranger->store.ops, bytes, len, NULL) == FZN_NODE_ROOTS_OK,
		      "row %zu, come by itself, is refused", at);
	}
	CHECK(standing(stranger) == (ONE(A) | ONE(B)), "handed the records alone, %x are in charge", standing(stranger));
	/* NOT SAVED is said, as it is forgotten by a start. */
	stranger->store.refuses = 1;
	CHECK(changes(stranger, A, 0, D) == FZN_NODE_ROOTS_NOT_SAVED, "a change that was not kept is said to be");
	host_free(stranger);
	done(h, 2u);
}

/* ---- settling, and the estate's objects ---------------------------------------------- */

static size_t listed;

static int list_one(void *ctx, const uint8_t id[FZN_HOLDINGS_ID_LEN], const uint8_t *object, size_t len)
{
	(void)id;
	(void)len;
	listed++;
	*(size_t *)ctx += object[1] == FZN_OBJECT_TRUSTED_FOUNDING || object[1] == FZN_OBJECT_TRUSTED_CHANGE
	                  || object[1] == FZN_OBJECT_TRUSTED_HALT;
	return 1;
}

/* A MONTH ON, what stood is not gone back on: C's key, sold with its laptop and never
 * erased, signs another history from the founding on, and it says nothing. */
static void test_settled(void)
{
	struct host *h[3];
	size_t ours = 0;

	estate(h, 3u);
	CHECK(changes(h[0], A, 1, C) == FZN_NODE_ROOTS_OK, "fixture: C goes");
	hears(h[1]);
	now_us += FZN_NODE_TRUSTED_SETTLES_US - 1u;
	(void)tends(h[1], B);
	CHECK(!h[1]->roots.trusted.now->settled, "settled before its time");
	now_us += 1u;
	(void)tends(h[1], B);
	CHECK(h[1]->roots.trusted.now->settled && tends(h[1], B) == 0u, "never settled");
	/* C, WHICH NEVER HEARD, takes both out, and has a friend sign it. */
	CHECK(changes(h[2], C, 0, T) == FZN_NODE_ROOTS_OK && changes(h[2], C, 1, B) == FZN_NODE_ROOTS_OK, "fixture: C's history");
	hears(h[0]);
	hears(h[1]);
	CHECK(standing(h[1]) == (ONE(A) | ONE(B)) && !fzn_node_roots_in_doubt(&h[1]->roots), "a key long gone puts %x in charge", standing(h[1]));
	/* THEY GO WITH THE ESTATE'S OTHER ROOT RECORDS, for a host that missed the journal. */
	listed = 0;
	CHECK(fzn_holdings_each(&h[0]->store.ops, &hash, FZN_HOLDINGS_ROOTS, list_one, &ours, NULL) == FZN_HOLDINGS_OK
	              && ours == h[0]->roots.trusted.count && listed > ours,
	      "%zu of %zu records of the set are among the %zu an estate reconciles", ours, h[0]->roots.trusted.count, listed);
	done(h, 3u);
}

static int heard_enough;

static int may_settle(void)
{
	return heard_enough;
}

/* OFF FOR THE MONTH, sec 2214: C's host heard B, stolen, take A out, and was off while A and B
 * fought. On again it settles nothing until it has heard the others, so A's answer counts. */
static void test_settled_after_hearing(void)
{
	struct host *h[3];

	estate(h, 3u);
	h[2]->roots.may_settle = may_settle;
	heard_enough = 0;
	CHECK(changes(h[1], B, 1, A) == FZN_NODE_ROOTS_OK, "fixture: B takes A out");
	hears(h[2]);
	CHECK(changes(h[0], A, 1, B) == FZN_NODE_ROOTS_OK, "fixture: A, which has not heard, takes B out");
	now_us += FZN_NODE_TRUSTED_SETTLES_US;
	(void)tends(h[2], C);
	CHECK(!h[2]->roots.trusted.now->settled, "settled what it heard a month ago, asking nobody what came of it");
	hears(h[2]);
	CHECK(fzn_node_roots_in_doubt(&h[2]->roots), "on again after a month, the answer to a thief is not heard: %x in charge", standing(h[2]));
	CHECK(changes(h[2], C, 1, B) == FZN_NODE_ROOTS_OK && standing(h[2]) == (ONE(A) | ONE(C)), "C does not settle the fight: %x",
	      standing(h[2]));
	heard_enough = 1;
	now_us += FZN_NODE_TRUSTED_SETTLES_US;
	(void)tends(h[2], C);
	CHECK(h[2]->roots.trusted.now->settled, "never settled, having heard the others");
	done(h, 3u);
}

/* A HOST NEW TO THE ESTATE, sec 1930: it has heard everything and settled nothing of its own,
 * and a device taken out long ago signs it another history. On the word of the host that let it
 * in, it is where that one is; without it, not. */
static void test_settled_by_sponsor(void)
{
	struct host *h[3], *fresh[2];
	uint8_t id[FZN_TRUSTED_SET_ID_LEN];
	int i;

	/* A TAKES B AND C OUT, and its host settles that a month on. */
	estate(h, 3u);
	CHECK(changes(h[0], A, 1, C) == FZN_NODE_ROOTS_OK && changes(h[0], A, 1, B) == FZN_NODE_ROOTS_OK
	              && standing(h[0]) == ONE(A),
	      "fixture: B and C go");
	now_us += FZN_NODE_TRUSTED_SETTLES_US;
	(void)tends(h[0], A);
	CHECK(fzn_node_roots_settled_id(&h[0]->roots, id) && !memcmp(id, h[0]->roots.trusted.now->id, sizeof(id)),
	      "the sponsor does not say what it settled");
	/* B AND C, LONG GONE, sign another history together where nobody heard of their going. */
	CHECK(changes(h[2], B, 1, A) == FZN_NODE_ROOTS_OK && changes(h[2], C, 1, A) == FZN_NODE_ROOTS_OK, "fixture: B and C's history");
	for (i = 0; i < 2; i++) {
		fresh[i] = host_new(A);
		hears(fresh[i]);
		CHECK(!fzn_node_roots_settled_id(&fresh[i]->roots, id) || memcmp(id, h[0]->roots.trusted.now->id, sizeof(id)),
		      "a host new to the estate has settled what it heard of its own");
	}
	CHECK(standing(fresh[1]) != ONE(A), "fixture: without the sponsor's word two keys long gone are not heard, %x",
	      standing(fresh[1]));
	CHECK(fzn_node_roots_settled_id(&h[0]->roots, id) && fzn_node_roots_settle_as(&fresh[0]->roots, &fresh[0]->store.ops, id) > 0u,
	      "the sponsor's word settles nothing");
	CHECK(standing(fresh[0]) == ONE(A) && !fzn_node_roots_in_doubt(&fresh[0]->roots),
	      "on the sponsor's word, two keys long gone put %x in charge", standing(fresh[0]));
	CHECK(fzn_node_roots_settle_as(&fresh[0]->roots, &fresh[0]->store.ops, id) == 0u, "settled twice");
	host_free(fresh[0]);
	host_free(fresh[1]);
	done(h, 3u);
}

/* THE ROOT LOG RETIRED, AND k RAISED, sec 1937: once the set is founded nothing more is written in
 * the log, a device in charge pairs by the set with no proof, and with k raised to 2 one device
 * alone takes nobody out; two do. */
static void test_k_raised(void)
{
	uint8_t proof[FZN_PROVISION_PROOF_MAX][FZN_PROVISION_PROOF_ITEM_LEN];
	fzn_node_authority_t authority;
	struct host *h[2];
	size_t logged;

	estate(h, 2u);
	logged = h[0]->roots.set.used;
	CHECK(changes(h[0], A, 0, D) == FZN_NODE_ROOTS_OK && h[0]->roots.set.used == logged
	              && standing(h[0]) == (ONE(A) | ONE(B) | ONE(C) | ONE(D)),
	      "a change by the set went into the root log too, or did not stand: %zu of %zu", h[0]->roots.set.used, logged);
	hears(h[1]);
	memset(&authority, 0, sizeof(authority));
	CHECK(fzn_node_roots_identity_root(&h[1]->roots, &h[1]->store.ops, who[B].pub, proof, &authority) == FZN_NODE_ROOTS_OK
	              && authority.by_set && authority.proof_count == 0u,
	      "a second device in charge cannot pair by the set with no proof");
	CHECK(fzn_node_roots_trusted_k(&h[0]->roots, &h[0]->store.ops, 5u, who[A].pub, &who[A].sign) == FZN_NODE_ROOTS_MALFORMED
	              && fzn_node_roots_trusted_k(&h[0]->roots, &h[0]->store.ops, 0u, who[A].pub, &who[A].sign) == FZN_NODE_ROOTS_MALFORMED,
	      "k of none, or past those in charge, was made");
	CHECK(fzn_node_roots_trusted_k(&h[0]->roots, &h[0]->store.ops, 2u, who[A].pub, &who[A].sign) == FZN_NODE_ROOTS_OK
	              && h[0]->roots.trusted.now->k == 2u && h[0]->roots.trusted.now->member_count == 4u,
	      "k was not raised to 2, or the members changed with it");
	CHECK(fzn_node_roots_trusted_k(&h[0]->roots, &h[0]->store.ops, 2u, who[A].pub, &who[A].sign) == FZN_NODE_ROOTS_OK
	              && h[0]->roots.trusted.count == 3u,
	      "k raised twice made a second record");
	hears(h[1]);
	CHECK(h[1]->roots.trusted.now->k == 2u, "B did not hear k raised");
	/* ONE ALONE, at k = 2: a stolen device takes nobody out. */
	CHECK(changes(h[0], A, 1, D) == FZN_NODE_ROOTS_OK && standing(h[0]) == (ONE(A) | ONE(B) | ONE(C) | ONE(D)),
	      "at k = 2 one device alone took D out: %x", standing(h[0]));
	hears(h[1]);
	CHECK(changes(h[1], B, 1, D) == FZN_NODE_ROOTS_OK, "fixture: B signs it too");
	hears(h[0]);
	CHECK(standing(h[0]) == (ONE(A) | ONE(B) | ONE(C)) && standing(h[1]) == standing(h[0]),
	      "two of k = 2 did not take D out: %x and %x", standing(h[0]), standing(h[1]));
	done(h, 2u);
}

/* A MACHINE'S OWN KEY AS A FALLBACK, sec 1939: A alone in charge puts D in as one. D taking A out
 * goes only a week on, unanswered; A answering within the week keeps the set; and a set with no
 * fallback is written as it always was. */
static void test_fallback(void)
{
	struct host *h[2];
	uint64_t until = 0;

	estate(h, 2u);
	CHECK(h[0]->roots.trusted.rows[0].bytes[0] == 1u, "a set with no fallback is not of the first version");
	CHECK(changes(h[0], A, 1, B) == FZN_NODE_ROOTS_OK && changes(h[0], A, 1, C) == FZN_NODE_ROOTS_OK && standing(h[0]) == ONE(A),
	      "fixture: A alone");
	CHECK(fzn_node_roots_fallback(&h[0]->roots, &h[0]->store.ops, who[D].pub, who[A].pub, &who[A].sign) == FZN_NODE_ROOTS_OK
	              && standing(h[0]) == (ONE(A) | ONE(D)) && fzn_trusted_set_fallback(h[0]->roots.trusted.now, who[D].pub)
	              && !fzn_trusted_set_fallback(h[0]->roots.trusted.now, who[A].pub),
	      "D was not put in as a fallback");
	hears(h[1]);
	CHECK(fzn_trusted_set_fallback(h[1]->roots.trusted.now, who[D].pub), "another host does not have D as a fallback");
	/* D, IN OTHER HANDS, takes A out: nothing, for a week. */
	CHECK(changes(h[1], D, 1, A) == FZN_NODE_ROOTS_OK && standing(h[1]) == (ONE(A) | ONE(D)),
	      "what a fallback alone signs went at once: %x", standing(h[1]));
	CHECK(fzn_node_trusted_slow_pending(&h[1]->roots.trusted, &until) && until == now_us + FZN_NODE_TRUSTED_FALLBACK_US,
	      "a fallback's change does not say when it would go: %llu", (unsigned long long)until);
	now_us += FZN_NODE_TRUSTED_FALLBACK_US - 1000000u;
	(void)tends(h[1], B);
	CHECK(standing(h[1]) == (ONE(A) | ONE(D)), "a fallback's change went before its week: %x", standing(h[1]));
	now_us += 2000000u;
	(void)tends(h[1], B);
	CHECK(standing(h[1]) == ONE(D), "a fallback's change unanswered for a week did not go: %x", standing(h[1]));
	/* AT A's OWN HOST, A answers within the week: D's change never goes. */
	now_us -= FZN_NODE_TRUSTED_FALLBACK_US + 1000000u;
	hears(h[0]);
	CHECK(changes(h[0], A, 0, E) == FZN_NODE_ROOTS_OK && standing(h[0]) == (ONE(A) | ONE(D) | ONE(E)), "A's answer did not go");
	now_us += FZN_NODE_TRUSTED_FALLBACK_US + 2000000u;
	(void)tends(h[0], A);
	CHECK(standing(h[0]) == (ONE(A) | ONE(D) | ONE(E)), "a fallback answered within its week went all the same: %x", standing(h[0]));
	done(h, 2u);
}

/* A MACHINE THAT TOOK OVER FROM A LOST PHONE, sec 2220. A is the only phone, D the machine as a
 * fallback. The phone is lost, D lets E in, and it stands a week and then a month. A year on
 * somebody finds the phone, which heard none of it, and makes a change of their own: an answer
 * to D's, and all that followed D's fell with it, for the finder's. */
static void test_a_fallbacks_word_settled(void)
{
	struct host *h[2];
	size_t mark;

	estate(h, 2u);
	CHECK(changes(h[0], A, 1, B) == FZN_NODE_ROOTS_OK && changes(h[0], A, 1, C) == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_fallback(&h[0]->roots, &h[0]->store.ops, who[D].pub, who[A].pub, &who[A].sign) == FZN_NODE_ROOTS_OK,
	      "fixture: A alone, and D for when it is gone");
	hears(h[1]);
	CHECK(changes(h[1], D, 0, E) == FZN_NODE_ROOTS_OK, "fixture: D lets E in");
	now_us += FZN_NODE_TRUSTED_FALLBACK_US + 2000000u;
	(void)tends(h[1], D);
	CHECK(changes(h[1], E, 1, A) == FZN_NODE_ROOTS_OK && standing(h[1]) == (ONE(D) | ONE(E)), "fixture: E takes the lost phone out: %x",
	      standing(h[1]));
	now_us += FZN_NODE_TRUSTED_SETTLES_US + 1000000u;
	(void)tends(h[1], E);
	(void)tends(h[1], E);
	CHECK(h[1]->roots.trusted.now->settled, "fixture: what has stood a month is not settled");
	mark = n_acts;
	CHECK(changes(h[0], A, 0, T) == FZN_NODE_ROOTS_OK, "fixture: whoever found the phone lets T in");
	h[1]->heard = mark;
	hears(h[1]);
	CHECK(standing(h[1]) == (ONE(D) | ONE(E)), "a phone lost a year ago took the estate back: %x in charge", standing(h[1]));
	done(h, 2u);
}

/* B IS STOLEN, and whoever has it signs change after change of who is in charge, sec 2220. A host
 * takes so many of one signer's and lets the rest wait; it takes A's all the same, and does what A
 * says, whichever it heard first. When A's has settled, B's are left behind and count no more. */
static void test_one_signer_and_no_end(void)
{
	static uint8_t bytes[FZN_NODE_TRUSTED_EACH_MAX + 40u][FZN_NODE_TRUSTED_MAX];
	static size_t len[FZN_NODE_TRUSTED_EACH_MAX + 40u];
	struct host *h[2];
	size_t i, k, theft, taken, waits;

	estate(h, 2u);
	theft = n_acts;
	CHECK(changes(h[0], A, 1, B) == FZN_NODE_ROOTS_OK && n_acts == theft + 1u, "fixture: A takes B out");
	for (i = 0; i < sizeof(len) / sizeof(len[0]); i++) {
		uint8_t members[2][FZN_PUBKEY_LEN];
		fzn_trusted_set_draft_t d;

		memset(&d, 0, sizeof(d));
		memset(members[0], 0x11, sizeof(members[0]));
		members[0][0] = (uint8_t)i;
		members[0][1] = (uint8_t)(i >> 8);
		memcpy(members[1], who[B].pub, FZN_PUBKEY_LEN);
		/* THE FOUNDING BOTH FOLLOW, and B alone kept of it. */
		memcpy(d.follows, h[1]->roots.trusted.now->id, sizeof(d.follows));
		d.k = 1u;
		d.members = members;
		d.member_count = 2u;
		CHECK(fzn_trusted_set_write(&d, bytes[i], sizeof(bytes[i]), &len[i]) == FZN_TRUSTED_SET_OK
		              && fzn_trusted_set_sign(bytes[i], sizeof(bytes[i]), &len[i], who[B].pub, &who[B].sign) == FZN_TRUSTED_SET_OK,
		      "fixture: change %zu of B's", i);
	}
	/* ONE HOST HAS A'S FIRST, the other B's. */
	for (k = 0; k < 2u; k++) {
		for (i = 0, taken = 0, waits = 0; i < sizeof(len) / sizeof(len[0]); i++) {
			const fzn_node_roots_err_t err = fzn_node_roots_learn_trusted(&h[k]->roots, &h[k]->store.ops, bytes[i], len[i], who[B].pub);

			taken += err == FZN_NODE_ROOTS_OK;
			waits += err == FZN_NODE_ROOTS_MANY;
		}
		CHECK(taken == FZN_NODE_TRUSTED_EACH_MAX && waits == sizeof(len) / sizeof(len[0]) - taken,
		      "host %zu took %zu changes of one signer's and has %zu waiting", k, taken, waits);
	}
	CHECK(changes(h[0], C, 1, B) == FZN_NODE_ROOTS_OK, "C, who agrees with A, had no room for saying so");
	hears(h[1]);
	for (k = 0; k < 2u; k++)
		CHECK(standing(h[k]) == (ONE(A) | ONE(C)), "at host %zu, %x in charge after B was taken out by two", k, standing(h[k]));
	now_us += FZN_NODE_TRUSTED_SETTLES_US + 1000000u;
	for (k = 0; k < 2u; k++) {
		(void)tends(h[k], A);
		CHECK(h[k]->roots.trusted.now->settled
		              && fzn_node_roots_learn_trusted(&h[k]->roots, &h[k]->store.ops, bytes[sizeof(len) / sizeof(len[0]) - 1u],
		                                              len[sizeof(len) / sizeof(len[0]) - 1u], who[B].pub)
		                         == FZN_NODE_ROOTS_REFUSED
		              && standing(h[k]) == (ONE(A) | ONE(C)),
		      "what B signed waits for ever at host %zu, and its stream with it", k);
	}
	done(h, 2u);
}

/* A HOST LET IN BY A SECOND DEVICE IN CHARGE, before the set reaches it (sec 1937): its sponsor
 * counts in charge on its own word, and nobody else; once the set is here, the set decides. */
static void test_sponsor_pinned(void)
{
	struct host *h[1], *fresh;

	estate(h, 1u);
	fresh = host_new(A);
	CHECK(!fzn_node_roots_stands(&fresh->roots, who[B].pub) && !fzn_node_roots_member(&fresh->roots, who[B].pub),
	      "fixture: with nothing heard, B is in charge");
	memcpy(fresh->roots.pinned, who[T].pub, FZN_PUBKEY_LEN);
	fresh->roots.pinned_set = 1;
	CHECK(fzn_node_roots_stands(&fresh->roots, who[T].pub) && fzn_node_roots_member(&fresh->roots, who[T].pub)
	              && !fzn_node_roots_stands(&fresh->roots, who[B].pub),
	      "the sponsor pinned is not in charge before the set is heard, or another is");
	hears(fresh);
	CHECK(fresh->roots.trusted.now && !fzn_node_roots_stands(&fresh->roots, who[T].pub)
	              && fzn_node_roots_stands(&fresh->roots, who[B].pub),
	      "with the set heard, a sponsor it never had in charge still is, or B is not");
	host_free(fresh);
	done(h, 1u);
}

/* WHAT GIVES POWER WAITS, sec 1936: A puts D in charge with B and C there to object, and D has
 * no say for 30 s, at A's host and at B's; B and C signing it too, E put in by all three waits
 * for nothing, and nor does one device making a second. */
static void test_power_waits(void)
{
	struct host *h[3];
	uint8_t act[FZN_ROOT_ACT_ID_LEN];
	uint64_t until = 0;
	int i;

	estate(h, 3u);
	for (i = 0; i < 3; i++)
		h[i]->roots.waits_us = 0;
	CHECK(changes(h[0], A, 0, D) == FZN_NODE_ROOTS_OK, "fixture: A lets D in");
	hears(h[1]);
	for (i = 0; i < 2; i++)
		CHECK(standing(h[i]) == (ONE(A) | ONE(B) | ONE(C)) && fzn_node_roots_waiting(&h[i]->roots, who[D].pub, &until)
		              && until == now_us + FZN_NODE_TRUSTED_WAITS_US && fzn_node_roots_in_charge(&h[i]->roots, who[D].pub),
		      "at host %d D has a say at once: %x", i, standing(h[i]));
	CHECK(!fzn_node_roots_waiting(&h[0]->roots, who[A].pub, NULL), "one founded in charge waits");
	memset(act, 0x5a, sizeof(act));
	CHECK(!fzn_node_roots_counts(&h[0]->roots, who[D].pub, act) && fzn_node_roots_counts(&h[0]->roots, who[B].pub, act),
	      "what D does while it waits counts, or B's does not");
	now_us += FZN_NODE_TRUSTED_WAITS_US - 1u;
	CHECK(standing(h[0]) == (ONE(A) | ONE(B) | ONE(C)), "D has a say before its time");
	now_us += 1u;
	CHECK(standing(h[0]) == (ONE(A) | ONE(B) | ONE(C) | ONE(D)) && standing(h[1]) == standing(h[0])
	              && !fzn_node_roots_waiting(&h[0]->roots, who[D].pub, NULL),
	      "D has no say when its time is over: %x", standing(h[0]));
	CHECK(fzn_node_roots_counts(&h[0]->roots, who[D].pub, act), "what D does past its wait does not count");
	/* SIGNED BY ALL THAT HAD A SAY: nobody left to object. */
	CHECK(changes(h[0], A, 0, E) == FZN_NODE_ROOTS_OK, "fixture: A lets E in");
	hears(h[1]);
	hears(h[2]);
	CHECK(changes(h[1], B, 0, E) == FZN_NODE_ROOTS_OK && changes(h[2], C, 0, E) == FZN_NODE_ROOTS_OK, "fixture: B and C sign it too");
	hears(h[0]);
	CHECK(fzn_node_roots_waiting(&h[0]->roots, who[E].pub, NULL), "fixture: D did not sign, and is there to object");
	done(h, 3u);
	/* ONE DEVICE MAKING A SECOND: the main case, waiting for nothing. */
	estate(h, 1u);
	h[0]->roots.waits_us = 0;
	CHECK(changes(h[0], A, 1, B) == FZN_NODE_ROOTS_OK && changes(h[0], A, 1, C) == FZN_NODE_ROOTS_OK && standing(h[0]) == ONE(A),
	      "fixture: A alone");
	CHECK(changes(h[0], A, 0, D) == FZN_NODE_ROOTS_OK && standing(h[0]) == (ONE(A) | ONE(D)) && !fzn_node_roots_waiting(&h[0]->roots, who[D].pub, NULL),
	      "a second device made by the only one waits: %x", standing(h[0]));
	done(h, 1u);
}

/* A PERSON'S BUTTON, sec 1931: C is stolen and A halts everything. Nothing C does counts, nor A
 * alone; A and B together take C out, at the line the halt drew. And pressed by mistake, A takes
 * it back. */
static void test_a_halt(void)
{
	struct host *h[3];
	uint8_t by[FZN_PUBKEY_LEN], cut[FZN_ROOT_ACT_ID_LEN];
	int i;

	estate(h, 3u);
	CHECK(fzn_node_roots_halt(&h[0]->roots, &h[0]->store.ops, who[A].pub, &who[A].sign) == FZN_NODE_ROOTS_OK, "A could not halt");
	for (i = 0; i < 3; i++) {
		hears(h[i]);
		CHECK(standing(h[i]) == 0u && fzn_node_roots_in_doubt(&h[i]->roots) && fzn_node_roots_halted(&h[i]->roots, by)
		              && !memcmp(by, who[A].pub, sizeof(by)),
		      "host %d is not halted: %x in charge", i, standing(h[i]));
	}
	CHECK(fzn_node_roots_halt(&h[0]->roots, &h[0]->store.ops, who[A].pub, &who[A].sign) == FZN_NODE_ROOTS_OK
	              && h[0]->roots.trusted.count == 2u,
	      "halted twice by one");
	/* C, IN OTHER HANDS, takes the others out and lets one of the thief's in: silence. */
	CHECK(changes(h[2], C, 1, A) == FZN_NODE_ROOTS_OK, "fixture: C's answer");
	hears(h[0]);
	hears(h[1]);
	CHECK(standing(h[0]) == 0u && standing(h[1]) == 0u, "C is heard through a halt: %x", standing(h[0]));
	/* A ALONE is not enough; A and B are, and C is cut where the halt drew its line. */
	CHECK(fzn_node_roots_halt_cut(&h[0]->roots, who[A].pub, cut) && !fzn_node_roots_halt_cut(&h[0]->roots, who[C].pub, cut),
	      "the halt drew no line for A, whose acts it holds, or one for C, whose it does not");
	CHECK(changes(h[0], A, 1, C) == FZN_NODE_ROOTS_OK && standing(h[0]) == 0u, "one device alone lifted the halt");
	hears(h[1]);
	CHECK(changes(h[1], B, 1, C) == FZN_NODE_ROOTS_OK && standing(h[1]) == (ONE(A) | ONE(B)) && !fzn_node_roots_halted(&h[1]->roots, NULL),
	      "two devices did not lift the halt: %x", standing(h[1]));
	hears(h[0]);
	hears(h[2]);
	CHECK(standing(h[0]) == (ONE(A) | ONE(B)) && standing(h[2]) == (ONE(A) | ONE(B)), "the lift is not heard: %x, %x", standing(h[0]),
	      standing(h[2]));
	done(h, 3u);

	/* C TOOK B OUT TOO, sec 2175: B, which outside a halt signs against who put it out by
	 * itself (sec 2032), leaves the lift to its person. */
	estate(h, 3u);
	CHECK(fzn_node_roots_halt(&h[0]->roots, &h[0]->store.ops, who[A].pub, &who[A].sign) == FZN_NODE_ROOTS_OK, "A could not halt");
	hears(h[1]);
	hears(h[2]);
	CHECK(changes(h[2], C, 1, A) == FZN_NODE_ROOTS_OK && changes(h[2], C, 1, B) == FZN_NODE_ROOTS_OK
	              && changes(h[0], A, 1, C) == FZN_NODE_ROOTS_OK,
	      "fixture: C's acts under the halt, and A's");
	hears(h[1]);
	CHECK(tends(h[1], B) == 0u && standing(h[1]) == 0u && fzn_node_roots_halted(&h[1]->roots, NULL),
	      "B signed the lift with nobody there: %x", standing(h[1]));
	CHECK(changes(h[1], B, 1, C) == FZN_NODE_ROOTS_OK && standing(h[1]) == (ONE(A) | ONE(B)), "B's person could not lift it: %x",
	      standing(h[1]));
	hears(h[0]);
	CHECK(tends(h[0], A) == 0u && standing(h[0]) == (ONE(A) | ONE(B)), "the lift is not heard at A: %x", standing(h[0]));
	done(h, 3u);

	/* PRESSED BY MISTAKE, and taken back by who pressed it; nobody else can. */
	estate(h, 3u);
	CHECK(fzn_node_roots_halt(&h[0]->roots, &h[0]->store.ops, who[A].pub, &who[A].sign) == FZN_NODE_ROOTS_OK, "A could not halt");
	hears(h[1]);
	CHECK(fzn_node_roots_unhalt(&h[1]->roots, &h[1]->store.ops, who[B].pub, &who[B].sign) == FZN_NODE_ROOTS_NOT_ROOT
	              && standing(h[1]) == 0u,
	      "one who did not press it took the halt back");
	CHECK(fzn_node_roots_unhalt(&h[0]->roots, &h[0]->store.ops, who[A].pub, &who[A].sign) == FZN_NODE_ROOTS_OK
	              && standing(h[0]) == (ONE(A) | ONE(B) | ONE(C)),
	      "who pressed it could not take it back: %x", standing(h[0]));
	hears(h[1]);
	CHECK(standing(h[1]) == (ONE(A) | ONE(B) | ONE(C)), "the halt taken back is not heard: %x", standing(h[1]));
	done(h, 3u);
}

/* A HALT AT k 2, sec 2034: A alone halts nothing and is told it wants one more; B pressing signs
 * beside A's, and it stands. Pressed at one moment by both, each made its own and neither stood:
 * whoever hears the other's signs the one both sign. Taken back by both at once, the two are one
 * record. And a device put in by one of two is said to wait. */
static void test_halt_at_k2(void)
{
	struct host *h[3];
	int i;

	estate(h, 3u);
	CHECK(fzn_node_roots_trusted_k(&h[0]->roots, &h[0]->store.ops, 2u, who[A].pub, &who[A].sign) == FZN_NODE_ROOTS_OK,
	      "fixture: A asks k 2");
	hears(h[1]);
	CHECK(fzn_node_roots_trusted_k(&h[1]->roots, &h[1]->store.ops, 2u, who[B].pub, &who[B].sign) == FZN_NODE_ROOTS_OK,
	      "fixture: B asks k 2");
	for (i = 0; i < 3; i++) {
		hears(h[i]);
		CHECK(h[i]->roots.trusted.now->k == 2u, "fixture: host %d has not k 2", i);
	}
	CHECK(fzn_node_roots_halt(&h[0]->roots, &h[0]->store.ops, who[A].pub, &who[A].sign) == FZN_NODE_ROOTS_OK
	              && !fzn_node_roots_halted(&h[0]->roots, NULL)
	              && fzn_node_roots_halt_wants(&h[0]->roots, 1, who[A].pub, &who[A].sign) == 1u,
	      "A alone at k 2 halted, or was not told it wants one more");
	hears(h[1]);
	CHECK(fzn_node_roots_halt(&h[1]->roots, &h[1]->store.ops, who[B].pub, &who[B].sign) == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_halted(&h[1]->roots, NULL) && fzn_node_roots_halt_wants(&h[1]->roots, 1, who[B].pub, &who[B].sign) == 0u,
	      "B pressing beside A did not halt");
	for (i = 0; i < 3; i++) {
		hears(h[i]);
		CHECK(fzn_node_roots_halted(&h[i]->roots, NULL) && standing(h[i]) == 0u, "host %d is not halted: %x", i, standing(h[i]));
	}
	/* TAKEN BACK by A alone, of the two that pressed it: it stands until B does too. */
	CHECK(fzn_node_roots_unhalt(&h[0]->roots, &h[0]->store.ops, who[A].pub, &who[A].sign) == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_halted(&h[0]->roots, NULL)
	              && fzn_node_roots_halt_wants(&h[0]->roots, 0, who[A].pub, &who[A].sign) == 1u,
	      "A alone lifted a halt B pressed too, or was not told it wants B");
	hears(h[1]);
	CHECK(fzn_node_roots_unhalt(&h[1]->roots, &h[1]->store.ops, who[B].pub, &who[B].sign) == FZN_NODE_ROOTS_OK
	              && !fzn_node_roots_halted(&h[1]->roots, NULL) && standing(h[1]) == (ONE(A) | ONE(B) | ONE(C)),
	      "A and B taking it back did not lift it: %x", standing(h[1]));
	done(h, 3u);

	/* PRESSED AT ONE MOMENT, neither having heard the other's. */
	estate(h, 3u);
	CHECK(fzn_node_roots_trusted_k(&h[0]->roots, &h[0]->store.ops, 2u, who[A].pub, &who[A].sign) == FZN_NODE_ROOTS_OK,
	      "fixture: A asks k 2");
	hears(h[1]);
	CHECK(fzn_node_roots_trusted_k(&h[1]->roots, &h[1]->store.ops, 2u, who[B].pub, &who[B].sign) == FZN_NODE_ROOTS_OK,
	      "fixture: B asks k 2");
	hears(h[0]);
	CHECK(fzn_node_roots_halt(&h[0]->roots, &h[0]->store.ops, who[A].pub, &who[A].sign) == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_halt(&h[1]->roots, &h[1]->store.ops, who[B].pub, &who[B].sign) == FZN_NODE_ROOTS_OK,
	      "fixture: A and B press at once");
	hears(h[0]);
	hears(h[1]);
	CHECK(!fzn_node_roots_halted(&h[0]->roots, NULL) && !fzn_node_roots_halted(&h[1]->roots, NULL),
	      "fixture: two halts of one signature each stood");
	(void)tends(h[0], A);
	hears(h[1]);
	(void)tends(h[1], B);
	hears(h[0]);
	hears(h[2]);
	for (i = 0; i < 3; i++)
		CHECK(fzn_node_roots_halted(&h[i]->roots, NULL), "host %d is not halted, pressed at once by two", i);
	/* AND TAKEN BACK AT ONE MOMENT. */
	CHECK(fzn_node_roots_unhalt(&h[0]->roots, &h[0]->store.ops, who[A].pub, &who[A].sign) == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_unhalt(&h[1]->roots, &h[1]->store.ops, who[B].pub, &who[B].sign) == FZN_NODE_ROOTS_OK,
	      "fixture: A and B take it back at once");
	/* ONE RECORD, the set as it is, whoever writes it: the two signatures meet in it. */
	for (i = 0; i < 3; i++) {
		hears(h[i]);
		CHECK(!fzn_node_roots_halted(&h[i]->roots, NULL), "host %d is halted still, taken back at once by both", i);
	}
	/* PUT IN BY ONE OF TWO: it waits for one more, and is in once B signs it. */
	CHECK(changes(h[0], A, 0, D) == FZN_NODE_ROOTS_OK && !fzn_node_roots_in_charge(&h[0]->roots, who[D].pub)
	              && fzn_node_trusted_in_wants(&h[0]->roots.trusted, who[D].pub) == 1u,
	      "D put in by A alone at k 2 is in charge, or is not said to want one more");
	hears(h[1]);
	CHECK(changes(h[1], B, 0, D) == FZN_NODE_ROOTS_OK && fzn_node_trusted_in_wants(&h[1]->roots.trusted, who[D].pub) == 0u
	              && fzn_trusted_set_member(h[1]->roots.trusted.now, who[D].pub),
	      "D put in by two is not in the set");
	done(h, 3u);
}

/* ---- a contact's view of it --------------------------------------------------------- */

struct told {
	struct store *contact;
	size_t n;
};

static int told_one(void *ctx, uint8_t kind, const uint8_t *record, size_t len, const uint8_t (*hops)[FZN_HOP_LEN],
                    size_t hop_count, int issued)
{
	static fzn_contact_estate_item_t item, back;
	struct told *t = ctx;
	uint8_t bytes[FZN_CONTACT_ESTATE_ITEM_MAX];
	size_t n = 0;

	(void)hops;
	(void)issued;
	memset(&item, 0, sizeof(item));
	item.kind = kind;
	item.record_len = len;
	memcpy(item.record, record, len < sizeof(item.record) ? len : sizeof(item.record));
	item.hop_count = hop_count;
	CHECK(fzn_contact_estate_item_encode(&item, bytes, sizeof(bytes), &n) == FZN_CONTACT_DEVICE_OK
	              && fzn_contact_estate_item_decode(bytes, n, &back) == FZN_CONTACT_DEVICE_OK
	              && fzn_contact_estate_keep(&t->contact->ops, &hash, &who[A].sign, who[A].pub, &back) == FZN_CONTACT_DEVICE_OK,
	      "a record of kind %u was not kept", (unsigned)kind);
	t->n++;
	return 1;
}

/* WHETHER A CONTACT OF `h`'s WOULD REFUSE a device `granted_by` let in; and `*first_gone`
 * whether the first device itself, once `votes` has voted it out (KEYS: nobody has). */
static int no_contact(const struct host *h, int granted_by, int votes, int *first_gone)
{
	uint8_t vote[FZN_REVOCATION_LEN];
	static const fzn_cap_id_t MEMBER = { { 7 } }, ADMIN = { { 8 } };
	struct store *contact = calloc(1, sizeof(*contact));
	struct told t = { contact, 0u };
	fzn_contact_device_t d;
	fzn_contact_estate_t *e;
	int out;

	if (!contact)
		exit(2);
	contact->ops.load = mem_load;
	contact->ops.save = mem_save;
	contact->ops.remove = mem_remove;
	contact->ops.list = mem_list;
	contact->ops.ctx = contact;
	CHECK(fzn_node_estate_records(&h->store.ops, told_one, &t) == FZN_PERSIST_OK && t.n, "nothing was told");
	if (votes < KEYS) {
		CHECK(fzn_revocation_issue(who[votes].pub, &MEMBER, who[A].pub, 1u, 1u, NULL, &who[votes].sign, vote) == FZN_CHAIN_OK, "fixture: a vote");
		(void)told_one(&t, (uint8_t)FZN_CONTACT_ESTATE_VOTE, vote, sizeof(vote), NULL, 0u, 0);
	}
	e = fzn_contact_estate_open(&contact->ops, who[A].pub, &MEMBER, &ADMIN, &who[A].sign, &hash);
	CHECK(e != NULL, "a contact's estate could not be built");
	memset(&d, 0, sizeof(d));
	memcpy(d.owner, who[A].pub, FZN_PUBKEY_LEN);
	d.hop_count = 1u;
	CHECK(fzn_chain_mint(who[granted_by].pub, who[E].pub, &MEMBER, 0u, FZN_NO_EXPIRY, 0, &who[granted_by].sign, d.hops[0]) == FZN_CHAIN_OK,
	      "fixture: a device");
	out = fzn_contact_estate_revoked(e, &d);
	*first_gone = fzn_contact_estate_first_gone(e);
	fzn_contact_estate_close(e);
	free(contact);
	return out;
}

/* A CONTACT, WHO KNOWS THEM BY THE FIRST DEVICE'S KEY, judges by the same set whose word it
 * is that the first one was stolen: of somebody in charge it is, and of one put out, or of
 * one a thief brought in and who went with the theft, it is not. And merely in charge no
 * more the first goes on, an old computer still in use. */
static void test_a_contact(void)
{
	struct host *h[3];
	uint8_t cut[FZN_ROOT_ACT_ID_LEN] = { 0 };
	int gone = 0;

	estate(h, 3u);
	CHECK(!no_contact(h[0], A, KEYS, &gone) && !gone, "with nothing wrong a contact refuses the first device");
	CHECK(changes(h[1], B, 1, A) == FZN_NODE_ROOTS_OK, "fixture: the first in charge no more");
	CHECK(!no_contact(h[1], B, KEYS, &gone) && !gone, "an old computer in charge no more is refused");
	(void)no_contact(h[1], B, B, &gone);
	CHECK(gone, "one the others voted out is the person still");
	done(h, 3u);

	estate(h, 3u);
	CHECK(fzn_node_roots_head(&h[0]->roots, who[A].pub, cut) && changes(h[0], A, 0, T) == FZN_NODE_ROOTS_OK
	              && changes(h[0], A, 1, B) == FZN_NODE_ROOTS_OK && changes(h[0], A, 1, C) == FZN_NODE_ROOTS_OK,
	      "fixture: the first device stolen");
	hears(h[1]);
	(void)no_contact(h[1], A, B, &gone);
	CHECK(!gone, "fixture: a thief who put B out is not heard past it");
	CHECK(fzn_node_roots_change(&h[1]->roots, &h[1]->store.ops, who[B].pub, &who[B].sign, 1, who[A].pub, cut) == FZN_NODE_ROOTS_OK
	              && standing(h[1]) == (ONE(B) | ONE(C)),
	      "fixture: answered, %x in charge", standing(h[1]));
	(void)no_contact(h[1], B, B, &gone);
	CHECK(gone, "a contact goes on with a stolen first device, B's answer told");
	(void)no_contact(h[1], B, T, &gone);
	CHECK(!gone, "one the thief brought in votes a person out");
	done(h, 3u);
}

/* WHAT A CONTACT OF `h`'s MAKES of a device `key`, let in by `granted_by` (KEYS: by
 * nobody, as one in charge needs no chain): by the first key's chain alone, and by the set. */
static void judged_signed(const struct host *h, int key, int granted_by, int signer, fzn_contact_device_err_t *by_chain,
                          fzn_contact_device_err_t *by_set)
{
	static const fzn_cap_id_t MEMBER = { { 7 } }, ADMIN = { { 8 } };
	struct store *contact = calloc(1, sizeof(*contact));
	struct told t = { contact, 0u };
	uint8_t agree[FZN_PREKEY_LEN];
	fzn_contact_device_t d;
	fzn_contact_estate_t *e;

	if (!contact)
		exit(2);
	contact->ops.load = mem_load;
	contact->ops.save = mem_save;
	contact->ops.remove = mem_remove;
	contact->ops.list = mem_list;
	contact->ops.ctx = contact;
	CHECK(fzn_node_estate_records(&h->store.ops, told_one, &t) == FZN_PERSIST_OK && t.n, "nothing was told");
	e = fzn_contact_estate_open(&contact->ops, who[A].pub, &MEMBER, &ADMIN, &who[A].sign, &hash);
	CHECK(e != NULL, "a contact's estate could not be built");
	memset(&d, 0, sizeof(d));
	memcpy(d.owner, who[A].pub, FZN_PUBKEY_LEN);
	memset(agree, 0x5a, sizeof(agree));
	CHECK(fzn_prekey_issue(who[key].pub, agree, 1u, &who[key].sign, d.record) == FZN_PREKEY_OK, "fixture: a device's record");
	if (granted_by < KEYS) {
		d.hop_count = 1u;
		CHECK(fzn_chain_mint(who[granted_by].pub, who[key].pub, &MEMBER, 0u, FZN_NO_EXPIRY, 0, &who[signer].sign, d.hops[0]) == FZN_CHAIN_OK,
		      "fixture: a device let in");
	}
	*by_chain = fzn_contact_device_verify(&d, &who[A].sign, &MEMBER, 2u);
	*by_set = fzn_contact_estate_device_verify(e, &d, &who[A].sign, &MEMBER, 2u);
	fzn_contact_estate_close(e);
	free(contact);
}

static void judged(const struct host *h, int key, int granted_by, fzn_contact_device_err_t *by_chain, fzn_contact_device_err_t *by_set)
{
	judged_signed(h, key, granted_by, granted_by, by_chain, by_set);
}

/* FAR FROM THE FIRST DEVICE, sec 1927: a chain from the first key is 8 hops at the most, so
 * a device let in by one in charge, and that one itself, are the person's by the set; once
 * it is taken out it vouches for nobody, and a key the set never had vouches for nobody. */
static void test_far_from_the_first(void)
{
	struct host *h[2];
	fzn_contact_device_err_t by_chain, by_set;

	estate(h, 2u);
	judged(h[0], E, B, &by_chain, &by_set);
	CHECK(by_chain == FZN_CONTACT_DEVICE_ERR_REFUSED, "fixture: B's device is A's by a chain from A");
	CHECK(by_set == FZN_CONTACT_DEVICE_OK, "a device B let in is nobody's to a contact");
	judged(h[0], B, KEYS, &by_chain, &by_set);
	CHECK(by_set == FZN_CONTACT_DEVICE_OK, "B, in charge, is nobody's to a contact");
	judged(h[0], T, KEYS, &by_chain, &by_set);
	CHECK(by_set == FZN_CONTACT_DEVICE_ERR_REFUSED, "a key never in charge stands for the person");
	judged(h[0], E, T, &by_chain, &by_set);
	CHECK(by_set == FZN_CONTACT_DEVICE_ERR_REFUSED, "a device let in by a stranger is the person's");
	judged_signed(h[0], E, B, T, &by_chain, &by_set);
	CHECK(by_set == FZN_CONTACT_DEVICE_ERR_REFUSED, "a grant in B's name that B never signed is taken");
	judged(h[0], A, KEYS, &by_chain, &by_set);
	CHECK(by_chain == FZN_CONTACT_DEVICE_OK && by_set == FZN_CONTACT_DEVICE_OK, "the first device is refused");
	CHECK(changes(h[0], A, 1, B) == FZN_NODE_ROOTS_OK && standing(h[0]) == (ONE(A) | ONE(C)), "fixture: B taken out");
	judged(h[0], E, B, &by_chain, &by_set);
	CHECK(by_set == FZN_CONTACT_DEVICE_ERR_REFUSED, "one taken out still vouches for a device");
	judged(h[0], B, KEYS, &by_chain, &by_set);
	CHECK(by_set == FZN_CONTACT_DEVICE_ERR_REFUSED, "one taken out stands for the person");
	judged(h[0], E, C, &by_chain, &by_set);
	CHECK(by_set == FZN_CONTACT_DEVICE_OK, "C's device went with B");
	done(h, 2u);
}

/* ---- who has a say, in every order, sec 2220 ------------------------------------- */

/* A HOST THAT JUDGES EVERYTHING: the estate's set, the votes, the grants and the parked, as a
 * daemon wires them. Its own journal is empty, so it holds only what a case gives it, in the
 * order it is given; what an act stands under is asked of the journal every host shares. */
struct judging {
	struct host *h;
	fzn_revocation_store_t revs;
	fzn_revocation_t entries[16];
	fzn_revocation_admin_t admins[16];
	fzn_revocation_confirm_t confirms[8];
	fzn_revocation_kept_t kept[128];
	fzn_node_settings_t settings;
	fzn_node_apply_t ap;
};

/* WHAT WAS MADE, for hosts to hear in one order and another. */
static struct act made[96];
static size_t n_made;
static size_t base_acts; /* of `acts`, those every host has heard first */
static fzn_cap_id_t member_cap, admin_cap;
static unsigned say_k;
static fzn_node_journal_t quiet;

static uint64_t secs(void)
{
	return 2000u;
}

/* THE TABLES, empty, beside `j->h`. */
static void judging_made(struct judging *j)
{
	CHECK(fzn_revocation_store_init(&j->revs, j->entries, 16u) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_kept(&j->revs, j->kept, 128u) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_quorum(&j->revs, say_k, &admin_cap, j->admins, 16u) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_confirmations(&j->revs, j->confirms, 8u, &hash) == FZN_CHAIN_OK
	              && fzn_node_roots_attach(&j->h->roots, &j->revs) == FZN_NODE_ROOTS_OK,
	      "fixture: the votes beside the set");
	j->settings.store = &j->h->store.ops;
	j->settings.hash = &hash;
	j->settings.verify = &who[A].sign;
	j->settings.apply = &j->ap;
	j->settings.estate = who[A].pub;
	j->ap.journal = &quiet;
	j->ap.revocations = &j->revs;
	j->ap.roots = &j->h->roots;
	j->ap.settings = &j->settings;
	j->ap.store = &j->h->store.ops;
	j->ap.root = who[A].pub;
	j->ap.capability = &member_cap;
	j->ap.admin_capability = &admin_cap;
	j->ap.sign = &who[A].sign;
	j->ap.hash = &hash;
	j->ap.now = secs;
}

static struct judging *judging_new(void)
{
	struct judging *const j = calloc(1, sizeof(*j));

	if (!j)
		exit(2);
	j->h = host_new(A);
	hears_to(j->h, base_acts);
	judging_made(j);
	return j;
}

/* STARTED AGAIN from what it saved: the votes in fresh tables, the set as it was. */
static void judging_again(struct judging *j)
{
	size_t count = 0;

	memset(j->entries, 0xa5, sizeof(j->entries));
	memset(j->admins, 0xa5, sizeof(j->admins));
	memset(j->kept, 0xa5, sizeof(j->kept));
	judging_made(j);
	CHECK(fzn_node_revocations_load(&j->h->store.ops, &j->revs, who[A].pub, NULL, NULL, &who[A].sign, &hash, &count) == FZN_PERSIST_OK,
	      "the votes would not load again");
}

static void judging_free(struct judging *j)
{
	host_free(j->h);
	free(j);
}

/* AN ACT OF `by`, logged and kept for the hosts to hear. */
static void say_made(int by, const uint8_t *bytes, size_t len)
{
	CHECK(n_made < sizeof(made) / sizeof(made[0]) && logged(NULL, who[by].pub, &who[by].sign, 0, NULL, bytes, len), "fixture: an act of %d", by);
	made[n_made++] = acts[n_acts - 1u];
}

static void say_grant(int by, int to, const fzn_cap_id_t *cap, uint64_t at)
{
	uint8_t b[FZN_HOP_LEN];

	CHECK(fzn_chain_mint(who[by].pub, who[to].pub, cap, at, FZN_NO_EXPIRY, 1, &who[by].sign, b) == FZN_CHAIN_OK, "fixture: a grant");
	say_made(by, b, sizeof(b));
}

static void say_revoke_at(int by, int whom, const fzn_cap_id_t *cap, const uint8_t *cut)
{
	uint8_t b[FZN_REVOCATION_LEN];

	CHECK(fzn_revocation_issue(who[by].pub, cap, who[whom].pub, 1500u, 1u, cut, &who[by].sign, b) == FZN_CHAIN_OK, "fixture: a vote");
	say_made(by, b, sizeof(b));
}

/* `by` undoes its own act `of`, a revocation among those made; or, with `again`, revokes
 * once more after it, naming it, in the epoch after. */
static void say_after(int by, size_t of, int again)
{
	uint8_t b[FZN_REVOCATION_LEN], id[FZN_REVOCATION_ID_LEN];
	fzn_revocation_record_t r;
	const int opened = of < n_made && fzn_revocation_open(made[of].bytes, made[of].len, &r) == FZN_CHAIN_OK
	                   && hash.hash(hash.ctx, id, sizeof(id), made[of].bytes, made[of].len);

	CHECK(opened, "fixture: act %zu is no revocation", of);
	if (!opened)
		return;
	CHECK((again ? fzn_revocation_reissue(who[by].pub, fzn_revocation_capability(r), fzn_revocation_grantee(r), 1600u,
	                                      fzn_revocation_epoch(r) + 1u, id, NULL, &who[by].sign, b)
	             : fzn_revocation_issue_withdrawal(who[by].pub, fzn_revocation_capability(r), fzn_revocation_grantee(r), 1600u,
	                                               fzn_revocation_epoch(r), id, &who[by].sign, b))
	              == FZN_CHAIN_OK,
	      "fixture: what follows act %zu", of);
	say_made(by, b, sizeof(b));
}

/* `by` takes the root `whom` out, at the last act of its there is now, or at `cut`. */
static void say_out(struct host *h, int by, int whom, const uint8_t *cut)
{
	uint8_t head[FZN_ROOT_ACT_ID_LEN];
	const size_t was = n_acts;

	h->heard = n_acts;
	CHECK((cut || fzn_node_journal_head(&journal, who[whom].pub, head))
	              && fzn_node_roots_change(&h->roots, &h->store.ops, who[by].pub, &who[by].sign, 1, who[whom].pub, cut ? cut : head)
	                         == FZN_NODE_ROOTS_OK
	              && n_acts == was + 1u,
	      "fixture: a root taken out");
	h->heard = n_acts;
	made[n_made++] = acts[n_acts - 1u];
}

static void say_revoke(int by, int whom, const fzn_cap_id_t *cap)
{
	say_revoke_at(by, whom, cap, NULL);
}

/* `by` sets `key` of the estate as an admin. */
static void say_set(int by, const char *key)
{
	uint8_t b[FZN_SETTING_MAX];
	size_t len = 0;

	CHECK(fzn_setting_issue_ranked(who[by].pub, &who[by].sign, FZN_SCOPE_ESTATE, who[A].pub, 1u, (const uint8_t *)key, strlen(key), 1,
	                               (const uint8_t *)"on", 2u, FZN_SETTING_RANK_ADMIN, b, &len) == FZN_SETTING_OK,
	      "fixture: a setting");
	say_made(by, b, len);
}

/* A CASE: an estate of A, B and C, and nothing made in it yet. */
static void say_start(struct host **h, unsigned k)
{
	estate(h, 1u);
	base_acts = n_acts;
	n_made = 0;
	say_k = k;
	memset(member_cap.b, 0x61, sizeof(member_cap.b));
	memset(admin_cap.b, 0x62, sizeof(admin_cap.b));
}

/* ONE HOST HEARS WHAT WAS MADE in `order`, what waited again, as a round does. */
static void say_hear(struct judging *j, const size_t *order)
{
	uint8_t taken[sizeof(made) / sizeof(made[0])] = { 0 };
	fzn_node_apply_tally_t t = { 0 };
	size_t i, news = 1u;

	while (news) {
		news = 0;
		for (i = 0; i < n_made; i++) {
			const struct act *const a = &made[order[i]];

			if (taken[order[i]] || fzn_node_apply_object(&j->ap, a->bytes, a->len, &t) != FZN_NODE_APPLY_APPLIED)
				continue;
			taken[order[i]] = 1u;
			news++;
		}
		CHECK(fzn_node_apply_round(&j->ap, &t) == FZN_NODE_PULL_OK, "a round failed");
	}
}

#define SAID 128u
typedef void (*say_fn)(struct judging *j, char out[SAID]);

/* THE SAME ANSWER AT EVERY HOST, whatever order it heard in: every order of up to six acts,
 * and 720 of more, from a fixed seed. Each is asked a second time from what it kept. */
static void say_in_every_order(const char *what, say_fn ask, const char *expected)
{
	size_t order[sizeof(made) / sizeof(made[0])], at[sizeof(made) / sizeof(made[0])] = { 0 }, i, n = 0, wrong = 0;
	uint64_t seed = 0x2220u;
	char said[SAID], first[SAID] = "";

	for (i = 0; i < n_made; i++)
		order[i] = i;
	for (;;) {
		struct judging *const j = judging_new();

		say_hear(j, order);
		ask(j, said);
		judging_free(j);
		if (strcmp(said, expected) != 0 && !wrong++)
			(void)snprintf(first, sizeof(first), "%s", said);
		/* ALL 720 OF SIX, and of more so many drawn. */
		if (++n == (n_made > 6u ? 240u : 720u))
			break;
		if (n_made > 6u) {
			for (i = n_made - 1u; i; i--) {
				size_t with, was = order[i];

				seed = seed * 6364136223846793005ull + 1442695040888963407ull;
				with = (size_t)(seed >> 33) % (i + 1u);
				order[i] = order[with];
				order[with] = was;
			}
			continue;
		}
		/* THE NEXT ORDER, by Heap's algorithm. */
		for (i = 1u; i < n_made && at[i] >= i; i++)
			at[i] = 0;
		if (i >= n_made)
			break;
		{
			const size_t with = i & 1u ? at[i] : 0u, was = order[i];

			order[i] = order[with];
			order[with] = was;
			at[i]++;
		}
	}
	CHECK(!wrong, "%s: %zu of %zu orders ended elsewhere: '%s', not '%s'", what, wrong, n, first, expected);
}

/* What `key` ranks as over its own cells and over the estate's: r, a, h or - each. */
static void say_rank(struct judging *j, int key, char out[3])
{
	static const char OF[] = { [FZN_SETTING_RANK_HOST] = 'h', [FZN_SETTING_RANK_ADMIN] = 'a', [FZN_SETTING_RANK_ROOT] = 'r' };
	fzn_setting_rank_t rank = FZN_SETTING_RANK_HOST;

	out[0] = fzn_node_apply_rank(&j->ap, who[key].pub, FZN_SCOPE_HOST, who[key].pub, &rank) == 1 ? OF[rank] : '-';
	out[1] = fzn_node_apply_rank(&j->ap, who[key].pub, FZN_SCOPE_ESTATE, who[A].pub, &rank) == 1 ? OF[rank] : '-';
	out[2] = '\0';
}

static void ask_ranks(struct judging *j, char out[SAID])
{
	char d[3], e[3];

	say_rank(j, D, d);
	say_rank(j, E, e);
	(void)snprintf(out, SAID, "D %s E %s", d, e);
}

/* Whether T, let in by A, is revoked: 1 or 0. */
static int out_now(const struct judging *j)
{
	uint8_t from[1][FZN_PUBKEY_LEN], to[1][FZN_PUBKEY_LEN], revoked[FZN_CHAIN_MAX_HOPS] = { 0 };

	memcpy(from[0], who[A].pub, FZN_PUBKEY_LEN);
	memcpy(to[0], who[T].pub, FZN_PUBKEY_LEN);
	fzn_revocation_covers_links(&j->revs, (const uint8_t (*)[FZN_PUBKEY_LEN])from, (const uint8_t (*)[FZN_PUBKEY_LEN])to, 1u, &member_cap,
	                            revoked);
	return revoked[0];
}

/* The one record a host hands another of what B said of T, and a build of before reads at its
 * start: R or W, or - for none. */
static char row_now(const struct judging *j)
{
	fzn_revocation_record_t r;
	size_t i;

	for (i = 0; i < ROWS; i++)
		if (j->h->store.rows[i].used && j->h->store.rows[i].slot == FZN_PERSIST_VOTE
		    && fzn_revocation_open(j->h->store.rows[i].bytes + FZN_PERSIST_HEAD_LEN, FZN_REVOCATION_LEN, &r) == FZN_CHAIN_OK
		    && memcmp(fzn_revocation_grantee(r), who[T].pub, FZN_PUBKEY_LEN) == 0)
			return fzn_revocation_is_withdrawal(r) ? 'W' : 'R';
	return '-';
}

static void ask_tablet(struct judging *j, char out[SAID])
{
	const int now = out_now(j);
	const char row = row_now(j);

	judging_again(j);
	(void)snprintf(out, SAID, "out %d, row %c, started again %d", now, row, out_now(j));
}

static void ask_settings(struct judging *j, char out[SAID])
{
	uint8_t value[FZN_SETTING_VALUE_MAX];
	fzn_setting_rank_t rank;
	size_t len = 0;
	const int before = fzn_node_settings_get(&j->settings, FZN_SCOPE_ESTATE, who[A].pub, (const uint8_t *)"t/before", 8u, value, &len, &rank);
	const int after = fzn_node_settings_get(&j->settings, FZN_SCOPE_ESTATE, who[A].pub, (const uint8_t *)"t/after", 7u, value, &len, &rank);
	char d[3];

	say_rank(j, D, d);
	(void)snprintf(out, SAID, "D %s before %d after %d", d, before == 1, after == 1);
}

/* AN ADMIN VOTED OUT HAS AN ADMIN'S SAY NO MORE: its chain is as well signed as ever, and was
 * all that was asked of it, so the one device most worth voting out went on ranking as an
 * admin where a plain member voted out beside it was nobody. */
#ifdef FZN_FLOG_ON
static int demoted;

static int apply_heard(flog_t *p, const flog_msg_t *m)
{
	(void)p;
	demoted += m->subsystem && !strcmp(m->subsystem, "node/apply") && m->type == FLOG_DEBUG && m->text
	           && strstr(m->text, "judged as a member");
	return 0;
}

/* WHY A HOST PASSES OVER WHAT AN ADMIN SAYS is in its log, where the admin was voted out. */
static void test_an_admin_voted_out_is_said(void)
{
	struct host *h[1];
	struct judging *j;
	size_t order[sizeof(made) / sizeof(made[0])], i;
	char ranks[3];
	flog_t log;

	init_flog_t(&log);
	log.output_func = apply_heard;
	log.accepted_msg_type = FLOG_ACCEPT_ALL;
	for (i = 0; i < sizeof(order) / sizeof(order[0]); i++)
		order[i] = i;
	say_start(h, 1u);
	say_grant(A, D, &member_cap, 1000u);
	say_grant(A, D, &admin_cap, 1001u);
	j = judging_new();
	fzn_revocation_store_set_log(&j->revs, &log);
	say_hear(j, order);
	say_rank(j, D, ranks);
	CHECK(!strcmp(ranks, "aa") && demoted == 0, "an admin that stands is said to be none: %s, %d", ranks, demoted);
	say_revoke(A, D, &admin_cap);
	say_hear(j, order);
	demoted = 0;
	say_rank(j, D, ranks);
	CHECK(!strcmp(ranks, "h-") && demoted > 0, "nothing says why an admin's word is a member's: %s, %d", ranks, demoted);
	fzn_revocation_store_set_log(&j->revs, NULL);
	judging_free(j);
	done(h, 1u);
}
static int filed_again;

static int refile_heard(flog_t *p, const flog_msg_t *m)
{
	(void)p;
	filed_again += m->subsystem && !strcmp(m->subsystem, "node/apply") && m->type == FLOG_INFO && m->text
	               && strstr(m->text, "count at another rank");
	return 0;
}

/* `by`'s own name, `value`, given as `rank` at `at`. */
static void say_name(int by, const char *value, uint64_t at, fzn_setting_rank_t rank)
{
	uint8_t b[FZN_SETTING_MAX];
	size_t len = 0;

	CHECK(fzn_setting_issue_ranked(who[by].pub, &who[by].sign, FZN_SCOPE_HOST, who[by].pub, at, (const uint8_t *)"host/name", 9u, 1,
	                               (const uint8_t *)value, strlen(value), rank, b, &len) == FZN_SETTING_OK,
	      "fixture: a name");
	say_made(by, b, len);
}

static int named(const struct judging *j, int key, const char *want, fzn_setting_rank_t at)
{
	uint8_t value[FZN_SETTING_VALUE_MAX];
	fzn_setting_rank_t rank = FZN_SETTING_RANK_ADMIN;
	size_t len = 0;

	return fzn_node_settings_get(&j->settings, FZN_SCOPE_HOST, who[key].pub, (const uint8_t *)"host/name", 9u, value, &len, &rank) == 1
	       && len == strlen(want) && !memcmp(value, want, len) && rank == at;
}

/* A HOST'S NAME FROM BEFORE IT JOINED, sec 2257, when it was its own root: what it says after stands
 * over it whichever comes first, and as it is put in charge and out again each host files the
 * one that counts at the same rank. */
static void test_a_name_from_before_the_join(void)
{
	static const size_t ORDERS[][3] = { { 0, 1, 2 }, { 0, 2, 1 } };
	struct host *h[1];
	flog_t log;
	size_t i;

	init_flog_t(&log);
	log.output_func = refile_heard;
	log.accepted_msg_type = FLOG_ACCEPT_ALL;
	for (i = 0; i < sizeof(ORDERS) / sizeof(ORDERS[0]); i++) {
		struct judging *j;
		int later;

		say_start(h, 1u);
		say_grant(A, D, &member_cap, 1000u);
		say_name(D, "first", 10u, FZN_SETTING_RANK_ROOT);
		say_name(D, "second", 20u, FZN_SETTING_RANK_HOST);
		j = judging_new();
		fzn_revocation_store_set_log(&j->revs, &log);
		say_hear(j, ORDERS[i]);
		CHECK(named(j, D, "second", FZN_SETTING_RANK_HOST), "%zu: a member goes by the name it had before it joined", i);
		CHECK(changes(j->h, A, 0, D) == FZN_NODE_ROOTS_OK, "fixture: D put in charge");
		j->h->heard = n_acts;
		say_hear(j, ORDERS[i]);
		CHECK(named(j, D, "second", FZN_SETTING_RANK_HOST), "%zu: put in charge, it goes by the name it had before", i);
		n_made = 1u;
		later = (int)n_made;
		say_name(D, "third", 30u, FZN_SETTING_RANK_ROOT);
		say_hear(j, (const size_t[]){ 0, 1 });
		CHECK(later == 1 && named(j, D, "third", FZN_SETTING_RANK_ROOT), "%zu: what it says in charge is not a root's", i);
		fzn_revocation_store_set_log(&j->revs, NULL);
		judging_free(j);
		done(h, 1u);
	}
	/* HEARD WHILE NO MORE THAN A MEMBER, and at a root's rank once it is known to be one. */
	{
		struct judging *j;

		say_start(h, 1u);
		say_grant(A, D, &member_cap, 1000u);
		say_name(D, "only", 10u, FZN_SETTING_RANK_ROOT);
		j = judging_new();
		fzn_revocation_store_set_log(&j->revs, &log);
		say_hear(j, (const size_t[]){ 0, 1 });
		filed_again = 0;
		CHECK(named(j, D, "only", FZN_SETTING_RANK_HOST), "a root's word of one that is none is a root's");
		CHECK(changes(j->h, A, 0, D) == FZN_NODE_ROOTS_OK, "fixture: D put in charge");
		j->h->heard = n_acts;
		n_made = 0;
		say_hear(j, (const size_t[]){ 0 });
		CHECK(named(j, D, "only", FZN_SETTING_RANK_ROOT) && filed_again == 1,
		      "a setting heard before its host was in charge is filed below one heard after, or nothing says it moved (%d)", filed_again);
		fzn_revocation_store_set_log(&j->revs, NULL);
		judging_free(j);
		done(h, 1u);
	}
}
#endif

static void test_an_admin_voted_out(void)
{
	struct host *h[1];

	say_start(h, 1u);
	say_grant(A, D, &member_cap, 1000u);
	say_grant(A, D, &admin_cap, 1001u);
	say_grant(A, E, &member_cap, 1002u);
	say_in_every_order("before any vote", ask_ranks, "D aa E h-");
	say_revoke(A, D, &admin_cap);
	say_in_every_order("an admin's say taken, a member still", ask_ranks, "D h- E h-");
	say_revoke(A, D, &member_cap);
	say_revoke(A, E, &member_cap);
	say_in_every_order("both voted out", ask_ranks, "D -- E --");
	done(h, 1u);

	/* AT k = 2 ONE ADMIN'S WORD MAKES NO ADMIN, and neither did it before: the grantee is
	 * the member it was until a second confirms. */
	say_start(h, 2u);
	say_grant(A, D, &member_cap, 1000u);
	say_grant(A, D, &admin_cap, 1001u);
	say_grant(A, E, &member_cap, 1002u);
	say_grant(D, E, &admin_cap, 1003u);
	say_in_every_order("an admin nobody confirmed", ask_ranks, "D aa E h-");
	done(h, 1u);

	/* AND WHAT IT DID WHILE IT STOOD stays, at a host that hears of it after the vote as at one
	 * that heard before: the line the vote drew decides, and the rank it has now does not. */
	say_start(h, 1u);
	say_grant(A, D, &member_cap, 1000u);
	say_grant(A, D, &admin_cap, 1001u);
	say_set(D, "t/before");
	{
		uint8_t cut[FZN_RECORD_ID_LEN];

		CHECK(fzn_node_journal_head(&journal, who[D].pub, cut), "fixture: D's last act");
		say_set(D, "t/after");
		say_revoke_at(A, D, &admin_cap, cut);
	}
	say_in_every_order("what it set while it stood", ask_settings, "D h- before 1 after 0");
	done(h, 1u);
}

/* A DEVICE LET IN TWICE. The thief who has B's key makes D a member and an admin, or B's person
 * did on the day it was stolen; B is taken out at a line before that, and A lets D in itself. A
 * host that had heard B's grants first went on judging D by them: no member and no admin, and its
 * revocation of T counted for nothing there, for good. */
static void ask_twice(struct judging *j, char out[SAID])
{
	fzn_node_apply_tally_t t = { 0 };
	const int now = out_now(j);
	char d[3];

	say_rank(j, D, d);
	judging_again(j);
	CHECK(fzn_node_apply_round(&j->ap, &t) == FZN_NODE_PULL_OK, "a round failed");
	(void)snprintf(out, SAID, "D %s, T out %d, started again %d", d, now, out_now(j));
}

static void test_a_device_let_in_twice(void)
{
	struct host *h[1];
	uint8_t line[FZN_ROOT_ACT_ID_LEN];

	say_start(h, 1u);
	say_grant(B, E, &member_cap, 900u);
	CHECK(fzn_node_journal_head(&journal, who[B].pub, line), "fixture: B's last act");
	say_grant(B, D, &member_cap, 1000u);
	say_grant(B, D, &admin_cap, 1001u);
	say_revoke(D, T, &member_cap);
	say_in_every_order("let in by B", ask_twice, "D aa, T out 1, started again 1");
	say_out(h[0], A, B, line);
	say_in_every_order("B out at a line before that", ask_twice, "D --, T out 0, started again 0");
	say_grant(A, D, &member_cap, 1700u);
	say_in_every_order("let in by A, as a member", ask_twice, "D h-, T out 0, started again 0");
	say_grant(A, D, &admin_cap, 1701u);
	say_in_every_order("and as an admin", ask_twice, "D aa, T out 1, started again 1");
	done(h, 1u);
}

/* A HOST THAT WAS OFF WHILE THE LINE WAS MOVED. A revokes the tablet T, moves the line back to
 * before it was stolen, revokes it whole, and lets it in again when it is found. Each names the
 * one before; `gap` is one that never comes to this host. It refused the third for naming one it
 * had not heard of, and the undo with it, and kept the tablet out for good. */
static void ask_gap(struct judging *j, char out[SAID])
{
	(void)snprintf(out, SAID, "out %d, row %c", out_now(j), row_now(j));
}

static void test_a_line_moved_unheard(void)
{
	struct host *h[1];
	size_t gap;

	for (gap = 1; gap < 3u; gap++) {
		say_start(h, 1u);
		say_revoke(A, T, &member_cap);
		say_after(A, 0u, 1);
		say_after(A, 1u, 1);
		if (gap == 2u)
			say_after(A, 2u, 1);
		say_after(A, n_made - 1u, 0);
		memmove(&made[1], &made[1u + gap], (n_made - 1u - gap) * sizeof(made[0]));
		n_made -= gap;
		say_in_every_order("let in again, a line or two unheard", ask_gap, "out 0, row W");
		n_made--;
		say_in_every_order("the last line, those before it unheard", ask_gap, "out 1, row R");
		done(h, 1u);
	}
}

/* WHAT A ROOT SAID BEFORE ITS LINE STANDS, whatever was signed with its key after. B revokes a
 * tablet; B is stolen, and whoever has it undoes that; A takes B out at the last thing B did
 * itself. The undo does not count, and what it was written over was the only copy of what does:
 * the tablet was let in again at every host that had heard the thief, for good. */
static void test_what_was_said_before_the_line(void)
{
	struct host *h[1];
	uint8_t line[FZN_ROOT_ACT_ID_LEN];

	say_start(h, 1u);
	say_revoke(B, T, &member_cap);
	CHECK(fzn_node_journal_head(&journal, who[B].pub, line), "fixture: B's last act");
	say_in_every_order("B's word", ask_tablet, "out 1, row R, started again 1");
	say_after(B, 0u, 0);
	say_in_every_order("the thief's undo, before anybody knows", ask_tablet, "out 0, row W, started again 0");
	say_out(h[0], A, B, line);
	say_in_every_order("B out at its line", ask_tablet, "out 1, row R, started again 1");
	/* AND HOWEVER MUCH THE THIEF SAID, of which the last is again an undo. */
	say_after(B, 0u, 1);
	say_after(B, 3u, 0);
	say_in_every_order("B out, and the thief going on", ask_tablet, "out 1, row R, started again 1");
	done(h, 1u);

	/* THE OTHER WAY ABOUT: B undid it itself, and the thief revokes the tablet anew. */
	say_start(h, 1u);
	say_revoke(B, T, &member_cap);
	say_after(B, 0u, 0);
	CHECK(fzn_node_journal_head(&journal, who[B].pub, line), "fixture: B's last act");
	say_after(B, 0u, 1);
	say_in_every_order("revoked anew", ask_tablet, "out 1, row R, started again 1");
	say_out(h[0], A, B, line);
	say_in_every_order("B out at its undo", ask_tablet, "out 0, row W, started again 0");
	done(h, 1u);

	/* AND A THIEF WHO GOES ON FOR EIGHTY: more than is kept of one device. Nothing B said gives
	 * way for it, the device ends as revoked, and a host started again says the same. */
	say_start(h, 1u);
	say_revoke(B, T, &member_cap);
	say_after(B, 0u, 0);
	CHECK(fzn_node_journal_head(&journal, who[B].pub, line), "fixture: B's last act");
	{
		size_t order[sizeof(made) / sizeof(made[0])], i;
		struct judging *j;
		char said[SAID];

		for (i = 0; i < 40u; i++) {
			say_after(B, 2u * i, 1);
			say_after(B, 2u * i + 2u, 0);
		}
		for (i = 0; i < sizeof(order) / sizeof(order[0]); i++)
			order[i] = i;
		j = judging_new();
		say_hear(j, order);
		ask_tablet(j, said);
		CHECK(strcmp(said, "out 1, row R, started again 1") == 0 && j->revs.kept_used == FZN_REVOCATION_KEPT_MAX,
		      "eighty things said of one device: %s, %zu kept", said, j->revs.kept_used);
		say_out(h[0], A, B, line);
		say_hear(j, order);
		ask_tablet(j, said);
		CHECK(strcmp(said, "out 0, row W, started again 0") == 0, "a thief who went on long enough pushed out what B said: %s", said);
		judging_free(j);
	}
	done(h, 1u);
}

static void cleared(const char *dir)
{
	static const char HEX[] = "0123456789abcdef";
	char path[256];
	size_t i, j, at;

	for (i = 0; i < n_used; i++) {
		at = (size_t)snprintf(path, sizeof(path), "%s/", dir);
		for (j = 0; j < FZN_PUBKEY_LEN; j++) {
			path[at++] = HEX[used[i][j] >> 4];
			path[at++] = HEX[used[i][j] & 15u];
		}
		(void)snprintf(path + at, sizeof(path) - at, "-%08lx.rec", (unsigned long)FZN_NODE_JOURNAL_STREAM);
		(void)unlink(path);
	}
	CHECK(rmdir(dir) == 0, "the scratch directory would not go: a file the suite did not name");
}

int main(void)
{
	char dir[] = "/tmp/fzn-trusted.XXXXXX", empty[] = "/tmp/fzn-trusted-quiet.XXXXXX";

	fzn_hash_monocypher_init(&hash);
	fzn_sign_monocypher_init(&who[A].sign, &who[A].state);
	CHECK(mkdtemp(dir) && fzn_node_journal_init(&journal, dir, &who[A].sign, &hash) == FZN_NODE_JOURNAL_OK, "fixture: a journal");
	CHECK(mkdtemp(empty) && fzn_node_journal_init(&quiet, empty, &who[A].sign, &hash) == FZN_NODE_JOURNAL_OK, "fixture: a quiet journal");
	test_an_ordinary_life();
	test_two_at_once();
	test_one_stolen();
	test_a_fight();
	test_put_out_signs();
	test_marked_lost();
	test_first_marked_lost();
	test_what_is_taken();
	test_settled();
	test_settled_after_hearing();
	test_settled_by_sponsor();
	test_a_halt();
	test_halt_at_k2();
	test_power_waits();
	test_k_raised();
	test_sponsor_pinned();
	test_fallback();
	test_a_fallbacks_word_settled();
	test_one_signer_and_no_end();
	test_a_spare();
	test_a_contact();
	test_far_from_the_first();
	test_an_admin_voted_out();
#ifdef FZN_FLOG_ON
	test_an_admin_voted_out_is_said();
	test_a_name_from_before_the_join();
#endif
	test_what_was_said_before_the_line();
	test_a_line_moved_unheard();
	test_a_device_let_in_twice();
	cleared(dir);
	CHECK(rmdir(empty) == 0, "the quiet journal wrote something");
	printf("trusted_test: %d checks, %d failure(s)\n", checks, failures);
	return failures != 0;
}
