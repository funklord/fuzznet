/* node newcomer_test -- a device of this person's that shows who it is to a host that does not
 * know it, sec 2380: its chain judged by what the host holds and nothing kept of one that fails,
 * the grants and the prekey of one that holds kept as they are in a round, and how long it is
 * asked and not served. */
#include "../newcomer.h"
#include "../siblings.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                   \
	do {                                                                                \
		checks++;                                                                   \
		if (!(cond)) {                                                              \
			failures++;                                                         \
			fprintf(stderr, "  FAIL newcomer_test.c:%d: %s\n", __LINE__, what); \
		}                                                                           \
	} while (0)

/* A KEY'S SIGNATURE, by its first byte. */
static uint8_t signing_as;
static size_t verified;

static void mac(uint8_t out[FZN_SIG_LEN], uint8_t key, const uint8_t *msg, size_t len)
{
	uint64_t h = 0xcbf29ce484222325ull ^ key;
	size_t i;

	for (i = 0; i < len; i++)
		h = (h ^ msg[i]) * 0x100000001b3ull;
	for (i = 0; i < FZN_SIG_LEN; i++) {
		h = (h ^ (uint64_t)i) * 0x100000001b3ull;
		out[i] = (uint8_t)(h >> 56);
	}
}

static int stub_sign(void *ctx, uint8_t sig[FZN_SIG_LEN], const uint8_t *msg, size_t len)
{
	(void)ctx;
	mac(sig, signing_as, msg, len);
	return 1;
}

static int stub_verify(void *ctx, const uint8_t pk[FZN_PUBKEY_LEN], const uint8_t *msg, size_t len,
                       const uint8_t sig[FZN_SIG_LEN])
{
	uint8_t want[FZN_SIG_LEN];

	(void)ctx;
	verified++;
	mac(want, pk[0], msg, len);
	return memcmp(want, sig, FZN_SIG_LEN) == 0;
}

static int mix_hash(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
	uint64_t h = 0x84222325cbf29ce4ull;
	size_t i;

	(void)ctx;
	for (i = 0; i < in_len; i++)
		h = (h ^ in[i]) * 0x100000001b3ull;
	for (i = 0; i < out_len; i++) {
		h = (h ^ (uint64_t)i) * 0x100000001b3ull;
		out[i] = (uint8_t)(h >> 40);
	}
	return 1;
}

static const fzn_sign_ops_t SIGN = { stub_verify, stub_sign, NULL };
static const fzn_hash_ops_t HASH = { mix_hash, NULL };

static struct row {
	fzn_persist_slot_t slot;
	uint8_t subject[FZN_PUBKEY_LEN], bytes[2048];
	size_t len;
} rows[32];
static size_t n_rows;
static int full;

static struct row *row_of(fzn_persist_slot_t slot, const uint8_t *subject)
{
	size_t i;

	for (i = 0; i < n_rows; i++)
		if (rows[i].slot == slot && memcmp(rows[i].subject, subject, FZN_PUBKEY_LEN) == 0)
			return &rows[i];
	return NULL;
}

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out, size_t cap, size_t *len)
{
	const struct row *const r = row_of(slot, subject);

	(void)ctx;
	if (!r || r->len > cap)
		return 0;
	memcpy(out, r->bytes, r->len);
	*len = r->len;
	return 1;
}

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, const uint8_t *bytes, size_t len)
{
	struct row *r = row_of(slot, subject);

	(void)ctx;
	if (full || len > sizeof(r->bytes) || (!r && n_rows == sizeof(rows) / sizeof(rows[0])))
		return 0;
	if (!r) {
		r = &rows[n_rows++];
		r->slot = slot;
		memcpy(r->subject, subject, FZN_PUBKEY_LEN);
	}
	memcpy(r->bytes, bytes, len);
	r->len = len;
	return 1;
}

static int mem_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max, size_t *count)
{
	size_t i;

	(void)ctx;
	*count = 0;
	for (i = 0; i < n_rows && *count < max; i++)
		if (rows[i].slot == slot)
			memcpy(out + (*count)++ * FZN_PUBKEY_LEN, rows[i].subject, FZN_PUBKEY_LEN);
	return 1;
}

static uint64_t clock_now(void)
{
	return 1000u;
}

static fzn_persist_ops_t store;
static fzn_node_apply_t ap;
static fzn_revocation_t revoked_rows[8];
static fzn_revocation_store_t revs;
static fzn_cap_id_t cap, other;
/* THE ROOT, a member it let in, and the newcomer that the member let in. */
static uint8_t root[FZN_PUBKEY_LEN], member[FZN_PUBKEY_LEN], laptop[FZN_PUBKEY_LEN], thief[FZN_PUBKEY_LEN];
static uint8_t hops[FZN_CHAIN_MAX_HOPS][FZN_HOP_LEN], record[FZN_PREKEY_LEN_TOTAL];

static void hop(uint8_t *out, const uint8_t *from, const uint8_t *to, const fzn_cap_id_t *what, uint64_t until, uint8_t by)
{
	signing_as = by;
	CHECK(fzn_chain_mint(from, to, what, 100u, until, 1, &SIGN, out) == FZN_CHAIN_OK, "fixture: a grant");
}

static void prekey_of(const uint8_t *host, uint8_t by)
{
	uint8_t secret[FZN_PREKEY_LEN];

	memset(secret, 0x5a, sizeof(secret));
	signing_as = by;
	CHECK(fzn_prekey_issue(host, secret, 200u, &SIGN, record) == FZN_PREKEY_OK, "fixture: a prekey");
}

static void begun(void)
{
	n_rows = 0;
	full = 0;
	memset(&ap, 0, sizeof(ap));
	memset(&store, 0, sizeof(store));
	store.load = mem_load;
	store.save = mem_save;
	store.list = mem_list;
	memset(&cap, 0x71, sizeof(cap));
	memset(&other, 0x72, sizeof(other));
	memset(root, 0xa1, sizeof(root));
	memset(member, 0xa2, sizeof(member));
	memset(laptop, 0xa3, sizeof(laptop));
	memset(thief, 0xa4, sizeof(thief));
	CHECK(fzn_revocation_store_init(&revs, revoked_rows, 8) == FZN_CHAIN_OK, "fixture: a revocation store");
	ap.revocations = &revs;
	ap.store = &store;
	ap.root = root;
	ap.capability = &cap;
	ap.sign = &SIGN;
	ap.hash = &HASH;
	ap.now = clock_now;
	hop(hops[0], root, member, &cap, FZN_NO_EXPIRY, 0xa1);
	hop(hops[1], member, laptop, &cap, FZN_NO_EXPIRY, 0xa2);
	prekey_of(laptop, 0xa3);
}

static fzn_node_newcomer_verdict_t take(size_t n)
{
	return fzn_node_newcomer_take(&ap, (const uint8_t (*)[FZN_HOP_LEN])hops, n, record);
}

static int nothing_kept(void)
{
	return n_rows == 0u && ap.grants_used == 0u;
}

static void test_taken(void)
{
	uint8_t kept[FZN_PREKEY_LEN_TOTAL];

	begun();
	CHECK(!fzn_node_apply_holds(&ap, laptop, &cap), "fixture: the laptop is known before it shows itself");
	CHECK(take(2u) == FZN_NODE_NEWCOMER_TAKEN, "a chain from the root was not taken");
	CHECK(fzn_node_apply_holds(&ap, laptop, &cap) && fzn_node_apply_holds(&ap, member, &cap),
	      "the newcomer, or who let it in, is no member though its chain was taken");
	CHECK(fzn_node_siblings_prekey(&store, laptop, kept) == FZN_NODE_SIBLINGS_OK && memcmp(kept, record, sizeof(kept)) == 0,
	      "the newcomer's prekey was not kept, and nothing can be asked of it");
	CHECK(take(2u) == FZN_NODE_NEWCOMER_TAKEN, "one shown again is refused");
}

static void test_refused(void)
{
	uint8_t revocation[FZN_REVOCATION_LEN];
	fzn_node_apply_tally_t t = { 0 };
	size_t i;

	begun();
	hop(hops[0], thief, member, &cap, FZN_NO_EXPIRY, 0xa4);
	CHECK(take(2u) == FZN_NODE_NEWCOMER_REFUSED && nothing_kept(), "a chain from a stranger was taken, or something of it kept");
	begun();
	hops[0][FZN_HOP_LEN - 1u] ^= 1u;
	CHECK(take(2u) == FZN_NODE_NEWCOMER_REFUSED && nothing_kept(), "a grant the root did not sign was taken, or kept");
	begun();
	hops[1][FZN_HOP_LEN - 1u] ^= 1u;
	CHECK(take(2u) == FZN_NODE_NEWCOMER_REFUSED && nothing_kept(), "a grant that holds was kept of a chain that does not");
	begun();
	hop(hops[1], member, laptop, &other, FZN_NO_EXPIRY, 0xa2);
	CHECK(take(2u) == FZN_NODE_NEWCOMER_REFUSED && nothing_kept(), "a grant of another capability let a newcomer in");
	begun();
	hop(hops[1], member, laptop, &cap, 900u, 0xa2);
	CHECK(take(2u) == FZN_NODE_NEWCOMER_REFUSED && nothing_kept(), "a grant that has run out let a newcomer in");
	begun();
	prekey_of(thief, 0xa4);
	CHECK(take(2u) == FZN_NODE_NEWCOMER_REFUSED && nothing_kept(), "somebody else's chain let the thief's prekey in");
	begun();
	record[FZN_PREKEY_LEN_TOTAL - 1u] ^= 1u;
	CHECK(take(2u) == FZN_NODE_NEWCOMER_REFUSED && nothing_kept(), "a prekey its host did not sign was taken, or its chain kept");
	begun();
	CHECK(take(0u) == FZN_NODE_NEWCOMER_REFUSED && take(FZN_CHAIN_MAX_HOPS) == FZN_NODE_NEWCOMER_REFUSED && nothing_kept(),
	      "no chain, or one too long, was taken");
	/* TAKEN BACK AS FAR AS IS KNOWN HERE: who let it in, in a stream this host has. */
	begun();
	CHECK(fzn_node_apply_object(&ap, hops[0], FZN_HOP_LEN, &t) == FZN_NODE_APPLY_APPLIED, "fixture: the member let in");
	signing_as = 0xa1;
	CHECK(fzn_revocation_issue(root, &cap, member, 150u, 0u, NULL, &SIGN, revocation) == FZN_CHAIN_OK
	              && fzn_node_apply_object(&ap, revocation, sizeof(revocation), &t) == FZN_NODE_APPLY_APPLIED,
	      "fixture: and taken out");
	i = ap.grants_used;
	CHECK(take(2u) == FZN_NODE_NEWCOMER_REFUSED && ap.grants_used == i && !fzn_node_apply_holds(&ap, laptop, &cap),
	      "a newcomer let in by one taken out since was taken");
	/* AND IT COSTS so much and no more. */
	begun();
	verified = 0;
	record[FZN_PREKEY_LEN_TOTAL - 1u] ^= 1u;
	(void)take(2u);
	CHECK(verified <= 3u, "a chain of two that fails cost more than its own signatures and the record's");
}

static void test_not_kept(void)
{
	begun();
	full = 1;
	CHECK(take(2u) == FZN_NODE_NEWCOMER_NOT_KEPT, "a store that would not write was not said");
	full = 0;
	CHECK(take(2u) == FZN_NODE_NEWCOMER_TAKEN && fzn_node_apply_holds(&ap, laptop, &cap), "nor could it be taken once it would");
}

static void test_waits(void)
{
	static fzn_node_newcomers_t all;
	uint8_t key[FZN_PUBKEY_LEN] = { 0 };
	size_t i;

	CHECK(!fzn_node_newcomer_waits(&all, laptop, 0, 0, 5000u, 130000u), "one known as any member waits to be served");
	CHECK(fzn_node_newcomers_note(&all, laptop, 5000u) && fzn_node_newcomers_note(&all, laptop, 90000u) && all.n == 1u,
	      "a newcomer was not noted, or twice");
	CHECK(fzn_node_newcomer_waits(&all, laptop, 0, 0, 5000u, 130000u)
	              && fzn_node_newcomer_waits(&all, laptop, 0, 0, 134999u, 130000u),
	      "a newcomer is served at once, before the others have had their say");
	CHECK(!fzn_node_newcomer_waits(&all, laptop, 0, 0, 135000u, 130000u), "a newcomer shown again waits anew, or for good");
	CHECK(!fzn_node_newcomer_waits(&all, laptop, 1, 1, 5000u, 130000u), "one served already is served no more");
	CHECK(fzn_node_newcomer_waits(&all, member, 0, 1, UINT64_C(900000), 130000u),
	      "a host put back serves one it never did before it has heard who was taken out");
	fzn_node_newcomers_drop(&all, laptop);
	CHECK(!all.n && !fzn_node_newcomers_find(&all, laptop), "one dropped is there still");
	for (i = 0; i < FZN_NODE_NEWCOMERS_MAX; i++) {
		key[0] = (uint8_t)(i + 1u);
		CHECK(fzn_node_newcomers_note(&all, key, 1u), "a newcomer had no room before the most there are");
	}
	CHECK(!fzn_node_newcomers_note(&all, laptop, 1u), "more newcomers were noted than there is room for");
	key[0] = 1u;
	fzn_node_newcomers_drop(&all, key);
	key[0] = (uint8_t)FZN_NODE_NEWCOMERS_MAX;
	CHECK(fzn_node_newcomers_find(&all, key) && fzn_node_newcomers_note(&all, laptop, 1u), "another went with the one dropped");
}

int main(void)
{
	test_taken();
	test_refused();
	test_not_kept();
	test_waits();
	printf("newcomer_test: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
