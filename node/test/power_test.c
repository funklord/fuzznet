/* Told who has a say, sec 1874: what there is held against the last pass, by whom, seen
 * here and after a restart, and what a host finds on joining no news. */
#include "../power.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                            \
	do {                                                                         \
		checks++;                                                            \
		if (!(cond)) {                                                       \
			failures++;                                                  \
			fprintf(stderr, "  FAIL power_test.c:%d: %s\n", __LINE__, what); \
		}                                                                    \
	} while (0)

static struct row {
	int used;
	uint8_t subject[32];
	uint8_t *bytes;
	size_t len;
} rows[64];
static int refuse;

static struct row *row_of(const uint8_t *subject)
{
	size_t i;

	for (i = 0; i < 64u; i++)
		if (rows[i].used && !memcmp(rows[i].subject, subject, 32u))
			return &rows[i];
	return NULL;
}

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out, size_t cap,
                    size_t *len)
{
	const struct row *r = row_of(subject);

	(void)ctx;
	if (slot != FZN_PERSIST_POWER || !r || r->len > cap)
		return 0;
	memcpy(out, r->bytes, r->len);
	*len = r->len;
	return 1;
}

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, const uint8_t *in, size_t len)
{
	struct row *r = row_of(subject);
	size_t i;

	(void)ctx;
	for (i = 0; !r && i < 64u; i++)
		if (!rows[i].used)
			r = &rows[i];
	if (refuse || slot != FZN_PERSIST_POWER || !r)
		return 0;
	r->bytes = realloc(r->bytes, len);
	if (!r->bytes)
		return 0;
	r->used = 1;
	memcpy(r->subject, subject, 32u);
	memcpy(r->bytes, in, len);
	r->len = len;
	return 1;
}

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	struct row *r = row_of(subject);

	(void)ctx;
	(void)slot;
	if (r)
		r->used = 0;
	return r != NULL;
}

static int mem_each(void *ctx, fzn_persist_slot_t slot, int (*fn)(void *, const uint8_t *), void *arg)
{
	size_t i;

	(void)ctx;
	(void)slot;
	for (i = 0; i < 64u; i++)
		if (rows[i].used && !fn(arg, rows[i].subject))
			break;
	return 1;
}

/* Spreads its input over the output: enough to tell machines apart here. */
static int mix(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
	uint64_t h = 14695981039346656037ull;
	size_t i;

	(void)ctx;
	for (i = 0; i < in_len; i++)
		h = (h ^ in[i]) * 1099511628211ull;
	for (i = 0; i < out_len; i++, h = h * 6364136223846793005ull + 1u)
		out[i] = (uint8_t)(h >> 56);
	return 1;
}

static fzn_persist_ops_t store;
static const fzn_hash_ops_t hash = { mix, NULL };
static fzn_node_power_t p;
static uint8_t estate[32], self[32], other[32], phone[32], nas[32], rule[32];
static const uint8_t *did; /* who is said to have done what changed */
static unsigned asked;

static int who(void *ctx, fzn_power_kind_t kind, const uint8_t key[FZN_PUBKEY_LEN], int gone, uint8_t by[FZN_PUBKEY_LEN])
{
	(void)ctx;
	(void)kind;
	(void)key;
	(void)gone;
	asked++;
	if (did)
		memcpy(by, did, 32u);
	return did != NULL;
}

/* A PASS over the devices and the rule named: how many are to be told. */
static size_t pass(uint64_t now, const uint8_t *a, const uint8_t *b, const uint8_t *charge, const char *line)
{
	if (!fzn_node_power_begin(&p, &store, &hash, estate, now))
		return 99u;
	if (a)
		fzn_node_power_met(&p, FZN_POWER_DEVICE, a, NULL);
	if (b)
		fzn_node_power_met(&p, FZN_POWER_DEVICE, b, NULL);
	if (charge)
		fzn_node_power_met(&p, FZN_POWER_CHARGE, charge, NULL);
	if (line)
		fzn_node_power_met(&p, FZN_POWER_RULE, rule, line);
	return fzn_node_power_end(&p, self, 600u, who, NULL);
}

int main(void)
{
	const fzn_power_t *c;

	store.load = mem_load;
	store.save = mem_save;
	store.remove = mem_remove;
	store.each = mem_each;
	memset(estate, 1, 32);
	memset(self, 2, 32);
	memset(other, 3, 32);
	memset(phone, 4, 32);
	memset(nas, 5, 32);
	memcpy(rule, "01234567", 8);
	did = other;

	CHECK(!fzn_node_power_begin(&p, &store, &hash, estate, 0u), "a pass ran with no clock");
	/* AS IT WAS FOUND, over the first minutes: no news. */
	CHECK(pass(1000u, nas, NULL, nas, NULL) == 0u && pass(1300u, nas, other, nas, NULL) == 0u && !fzn_node_power_change(&p, 0)
	              && !fzn_node_power_unseen(&p),
	      "what a host finds on joining is told as news");
	asked = 0;
	CHECK(pass(2000u, nas, other, nas, NULL) == 0u && !asked, "an ordinary pass finds a change, or asks who did nothing");

	/* A DEVICE LET IN by another of theirs. */
	CHECK(pass(2100u, nas, phone, nas, NULL) == 2u && asked == 2u && fzn_node_power_unseen(&p) == 2u, "one let in and one gone are not told");
	CHECK(pass(2200u, nas, phone, nas, NULL) == 0u && fzn_node_power_unseen(&p) == 2u, "it is told twice, or no more though nobody saw it");
	CHECK((c = fzn_node_power_change(&p, 0)) && c->at_s == 2100u && !memcmp(c->by, other, 32u) && (c = fzn_node_power_change(&p, 1)) && c->at_s == 2100u
	              && !fzn_node_power_change(&p, 2),
	      "who did it, or when, is not kept");
	/* DONE HERE: known. */
	did = self;
	CHECK(pass(2300u, nas, phone, phone, NULL) == 0u && fzn_node_power_unseen(&p) == 2u && (c = fzn_node_power_change(&p, 0))
	              && c->at_s == 2300u && c->kind == FZN_POWER_CHARGE && c->seen,
	      "what was done on this host is news to it");
	did = NULL;
	/* A RULE, and one that says something else. */
	CHECK(pass(2400u, nas, phone, phone, "look everything all login:al") == 1u && pass(2500u, nas, phone, phone, "manage everything all login:al") == 1u
	              && (c = fzn_node_power_change(&p, 0)) && c->at_s == 2500u && !strncmp(c->text, "manage", 6) && c->present && c->by[0] == 0,
	      "a rule rewritten is not told");
	CHECK(pass(2600u, nas, phone, phone, NULL) == 1u && (c = fzn_node_power_change(&p, 0)) && !c->present && !strncmp(c->text, "manage", 6), "a rule ended is not told");

	/* COUNTED for halting by count, sec 1932: every change of the day, this host's own too. */
	CHECK(fzn_node_power_within(&p, 2600u, 86400u) == 5u && fzn_node_power_within(&p, 2600u, 301u) == 3u
	              && fzn_node_power_within(&p, 2600u + 86400u, 86400u) == 0u && fzn_node_power_within(&p, 2050u, 86400u) == 0u,
	      "the changes of a day are not counted, or one after the moment is");

	/* SEEN up to what was on the screen, and no further; and after a restart. */
	CHECK(fzn_node_power_see(&p, 2100u) == 2u && fzn_node_power_unseen(&p) == 1u, "what came while the person read is seen too");
	fzn_node_power_free(&p);
	CHECK(pass(2700u, nas, phone, phone, NULL) == 0u && fzn_node_power_unseen(&p) == 1u && (c = fzn_node_power_change(&p, 0)) && c->at_s == 2600u,
	      "started again, a change is forgotten, or told anew");
	/* CHANGED WHILE IT WAS OFF. */
	fzn_node_power_free(&p);
	CHECK(pass(9000000u, nas, phone, NULL, NULL) == 1u, "what changed while the host was off is not told");
	CHECK(fzn_node_power_see(&p, 9000000u) == 2u, "it is not seen");
	CHECK(pass(9000000u + FZN_POWER_KEPT_S + 1u, nas, phone, NULL, NULL) == 0u && (c = fzn_node_power_change(&p, 0)) && c->present && !fzn_node_power_change(&p, 1),
	      "one gone and seen is kept for ever, or one there is forgotten");

	/* ANOTHER ESTATE: nothing of the old one's, and no news. */
	memset(estate, 9, 32);
	CHECK(pass(20000000u, other, NULL, other, NULL) == 0u && !fzn_node_power_change(&p, 0) && p.count == 2u, "another estate's devices are news");
	/* A STORE THAT KEEPS NOTHING: told all the same. */
	refuse = 1;
	CHECK(pass(20001000u, other, phone, other, NULL) == 1u, "what could not be kept is not told");
	refuse = 0;
	fzn_node_power_free(&p);
	CHECK(pass(20002000u, other, phone, other, NULL) == 1u, "nor again after a restart");
	fzn_node_power_free(&p);
	{
		size_t i;

		for (i = 0; i < 64u; i++)
			free(rows[i].bytes);
	}
	printf("power_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
