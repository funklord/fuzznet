/* Tests for node/apply.c: a node's journal applied to its subsystems.
 * sec 503.
 *
 * ONE NODE'S JOURNAL, filled by hand, in a scratch directory of its own under
 * /tmp, made and removed by name. The signer is a keyed mixing function keyed
 * by the first byte of the public key, as roster_test's is: an object verifies
 * under the key it was signed as and no other.
 */

#define _POSIX_C_SOURCE 200809L /* mkdtemp */

#include "../apply.h"
#include "../roots.h"
#include "../holdings.h"
#include "../roster.h"
#include "../schema.h"
#include "../settings.h"
#include "../siblings.h"
#include "../succession.h"
#include "../../hex/hex.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;
static int checks;

#define CHECK(cond, what)                                                                      \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL apply_test.c:%d: %s\n", __LINE__, what);        \
		}                                                                              \
	} while (0)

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

static uint8_t signing_as;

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

/* ---- an in-memory persist store ---------------------------------------- */

#define ROWS 64

static struct row {
	int used;
	fzn_persist_slot_t slot;
	uint8_t subject[FZN_PUBKEY_LEN];
	uint8_t bytes[2048];
	size_t len;
} rows[ROWS];

static struct row *row_of(fzn_persist_slot_t slot, const uint8_t *subject, int make)
{
	int i, free_one = -1;

	for (i = 0; i < ROWS; i++) {
		if (!rows[i].used) {
			if (free_one < 0)
				free_one = i;
			continue;
		}
		if (rows[i].slot == slot && memcmp(rows[i].subject, subject, FZN_PUBKEY_LEN) == 0)
			return &rows[i];
	}
	if (!make || free_one < 0)
		return NULL;
	rows[free_one].used = 1;
	rows[free_one].slot = slot;
	memcpy(rows[free_one].subject, subject, FZN_PUBKEY_LEN);
	return &rows[free_one];
}

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                    size_t cap, size_t *len)
{
	struct row *r = row_of(slot, subject, 0);

	(void)ctx;
	if (!r || r->len > cap)
		return 0;
	memcpy(out, r->bytes, r->len);
	*len = r->len;
	return 1;
}

/* Forget a row, for a case that planted one. */
static void mem_remove_row(fzn_persist_slot_t slot, const uint8_t *subject)
{
	struct row *r = row_of(slot, subject, 0);

	if (r)
		memset(r, 0, sizeof(*r));
}

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                    const uint8_t *bytes, size_t len)
{
	struct row *r;

	(void)ctx;
	if (len > sizeof(r->bytes))
		return 0;
	r = row_of(slot, subject, 1);
	if (!r)
		return 0;
	memcpy(r->bytes, bytes, len);
	r->len = len;
	return 1;
}

static int mem_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max, size_t *count)
{
	int i;

	(void)ctx;
	*count = 0;
	for (i = 0; i < ROWS && *count < max; i++)
		if (rows[i].used && rows[i].slot == slot)
			memcpy(out + (*count)++ * FZN_PUBKEY_LEN, rows[i].subject, FZN_PUBKEY_LEN);
	return 1;
}

/* ---- fixtures ---------------------------------------------------------- */

static void key(uint8_t out[FZN_PUBKEY_LEN], uint8_t seed)
{
	size_t i;

	for (i = 0; i < FZN_PUBKEY_LEN; i++)
		out[i] = (uint8_t)(seed + i * 3u);
	out[0] = seed;
}

static char dir[128];
/* EVERY WRITER THERE CAN BE, a `uint8_t`: eight once, and a ninth
 * distinct writer wrote past it (UBSan, `make sancheck`) and went
 * uncleaned at the end. */
static uint8_t used_writers[256];
static size_t n_used;

/* `writer` appends `object` to its estate stream in `nj`. */
static int put(fzn_node_journal_t *nj, uint8_t writer, const uint8_t *object, size_t len)
{
	uint8_t k[FZN_PUBKEY_LEN];
	size_t i;

	for (i = 0; i < n_used && used_writers[i] != writer; i++)
		;
	if (i == n_used)
		used_writers[n_used++] = writer;
	key(k, writer);
	signing_as = writer;
	return fzn_node_journal_append_object(nj, k, &SIGN, object, len, 1u, NULL)
	       == FZN_NODE_JOURNAL_OK;
}

/* AN EXTENSION'S HOOK, sec 675: each record it is handed counted, its
 * signer's seed and its kind noted, and answered `hook_says`. */
static int hook_calls, hook_says = 1;
static uint32_t hook_kind;
static uint8_t hook_signer;

static int hook(void *ctx, uint32_t kind, const uint8_t *body, size_t len,
                const uint8_t signer[FZN_PUBKEY_LEN])
{
	(void)ctx;
	(void)body;
	(void)len;
	hook_calls++;
	hook_kind = kind;
	hook_signer = signer[0];
	return hook_says;
}

static void test_the_journal_applied(void)
{
	static fzn_node_journal_t nj;
	static fzn_node_roster_t roster;
	static fzn_node_successions_t ns;
	static fzn_revocation_t rev_entries[8];
	static fzn_node_apply_t ap;
	fzn_revocation_store_t revs;
	fzn_persist_ops_t store = { 0 };
	fzn_node_apply_tally_t t;
	fzn_cap_id_t cap;
	uint8_t r[FZN_PUBKEY_LEN], m[FZN_PUBKEY_LEN], s[FZN_PUBKEY_LEN], alice[FZN_PUBKEY_LEN];
	uint8_t bob[FZN_PUBKEY_LEN], d[FZN_PUBKEY_LEN], d2[FZN_PUBKEY_LEN], now[FZN_PUBKEY_LEN];
	uint8_t hop[FZN_HOP_LEN], obj[FZN_ROSTER_MAX_LEN], inc[FZN_ROSTER_INCARNATION_LEN];
	uint8_t succ[FZN_SUCCESSION_LEN];
	size_t len = 0;

	store.load = mem_load;
	store.save = mem_save;
	store.list = mem_list;
	memset(&cap, 0x61, sizeof(cap));
	key(r, 0x10);
	key(m, 0x20);
	key(s, 0x30);
	key(alice, 0x40);
	key(bob, 0x50);
	key(d, 0x60);
	key(d2, 0x70);
	memset(inc, 0x0e, sizeof(inc));
	CHECK(fzn_node_journal_init(&nj, dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	              && fzn_revocation_store_init(&revs, rev_entries, 8) == FZN_CHAIN_OK
	              && fzn_node_roster_init(&roster, r, &cap, &SIGN, NULL, &HASH)
	                         == FZN_NODE_ROSTER_OK
	              && fzn_node_successions_init(&ns, &HASH) == FZN_NODE_REVOKE_OK,
	      "fixture: the journal and the subsystems");
	memset(&ap, 0, sizeof(ap));
	ap.journal = &nj;
	ap.revocations = &revs;
	ap.roster = &roster;
	ap.successions = &ns;
	ap.store = &store;
	ap.root = r;
	ap.capability = &cap;
	ap.sign = &SIGN;
	ap.hash = &HASH;

	/* M's STREAM FIRST, so its roster record meets no grant on the first
	 * pass: M adds alice. Then R's: the grant to M, and a succession. */
	signing_as = 0x20;
	CHECK(fzn_roster_issue_add(m, alice, inc, 1u, &SIGN, obj, sizeof(obj), &len)
	              == FZN_ROSTER_OK
	              && put(&nj, 0x20, obj, len),
	      "fixture: M's roster record in M's stream");
	signing_as = 0x10;
	CHECK(fzn_chain_mint(r, m, &cap, 100u, FZN_NO_EXPIRY, 0, &SIGN, hop) == FZN_CHAIN_OK
	              && put(&nj, 0x10, hop, sizeof(hop)),
	      "fixture: R's grant to M in R's stream");
	signing_as = 0x10;
	CHECK(fzn_succession_issue(r, d, d2, NULL, &SIGN, succ) == FZN_CHAIN_OK
	              && put(&nj, 0x10, succ, sizeof(succ)),
	      "fixture: R's succession of D in R's stream");

	CHECK(fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && t.grants == 1u
	              && t.applied == 2u && t.refused == 0u && t.waiting == 0u,
	      "one round did not apply R's grant and then M's record that waited on it");
	CHECK(fzn_node_roster_standing(&roster, alice, &revs, 2u) == FZN_ROSTER_ACTIVE,
	      "M's contact, applied from the journal, is not active");
	CHECK(fzn_node_successions_resolve(&ns, &revs, r, d, now)
	              && memcmp(now, d2, FZN_PUBKEY_LEN) == 0,
	      "R's succession, applied from the journal, does not read D through");
	{
		uint8_t hops[FZN_CHAIN_MAX_HOPS][FZN_HOP_LEN];
		size_t n = 9;

		CHECK(fzn_node_apply_chain(&ap, m, &cap, hops, &n) && n == 1u
		              && memcmp(hops[0], hop, FZN_HOP_LEN) == 0
		              && fzn_node_apply_chain(&ap, r, &cap, hops, &n) && n == 0u
		              && !fzn_node_apply_chain(&ap, s, &cap, hops, &n),
		      "the index did not rebuild M's chain, a root's empty one, and no stranger's");
		CHECK(fzn_node_apply_chain_from(&ap, m, &cap, r, hops, &n) && n == 1u && memcmp(hops[0], hop, FZN_HOP_LEN) == 0
		              && !fzn_node_apply_chain_from(&ap, m, &cap, s, hops, &n) && !fzn_node_apply_chain_from(&ap, r, &cap, m, hops, &n),
		      "a chain from one key ends at another, or does not reach it");
	}
	/* THE GRANTS KEPT, sec 545: a fresh context, with no journal round at
	 * all, rebuilds M's chain from the store alone. */
	{
		static fzn_node_apply_t fresh;
		uint8_t hops[FZN_CHAIN_MAX_HOPS][FZN_HOP_LEN];
		size_t n = 9, loaded = 9;

		fresh = ap;
		fresh.grants_used = 0;
		CHECK(!fzn_node_apply_chain(&fresh, m, &cap, hops, &n)
		              && fzn_node_apply_load_grants(&fresh, &loaded) && loaded == 1u
		              && fzn_node_apply_chain(&fresh, m, &cap, hops, &n) && n == 1u
		              && memcmp(hops[0], hop, FZN_HOP_LEN) == 0
		              && fzn_node_apply_load_grants(&fresh, &loaded) && loaded == 0u,
		      "a fresh context did not rebuild M's chain from the kept grants, or loaded "
		      "one twice");
		/* A HOP UNDER ANOTHER'S PLACE is passed by, and costs no other: M's
		 * chain is there, sec 2440. */
		{
			uint8_t wrong[FZN_PUBKEY_LEN];

			memset(wrong, 0x5c, sizeof(wrong));
			fresh.grants_used = 0;
			CHECK(mem_save(NULL, FZN_PERSIST_GRANT, wrong, hop, FZN_HOP_LEN)
			              && fzn_node_apply_load_grants(&fresh, &loaded) && loaded == 1u
			              && fresh.grants_used == 1u && fresh.grants_passed == 1u
			              && fzn_node_apply_chain(&fresh, m, &cap, hops, &n),
			      "a grant row filed under another hop's place was loaded, or cost the "
			      "grant that is whole, or was not counted");
			fresh.grants_used = 0;
			CHECK(mem_save(NULL, FZN_PERSIST_GRANT, wrong, hop, 7u)
			              && fzn_node_apply_load_grants(&fresh, &loaded) && loaded == 1u
			              && fresh.grants_passed == 1u,
			      "a grant row cut short cost the grant that is whole");
			mem_remove_row(FZN_PERSIST_GRANT, wrong);
			CHECK(fzn_node_apply_load_grants(&fresh, &loaded) && fresh.grants_passed == 0u,
			      "a row passed by was still counted once it was gone");
		}
	}

	/* A STRANGER'S RECORD, with no chain anywhere: it waits. */
	signing_as = 0x30;
	CHECK(fzn_roster_issue_add(s, bob, inc, 2u, &SIGN, obj, sizeof(obj), &len) == FZN_ROSTER_OK
	              && put(&nj, 0x30, obj, len)
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && t.waiting == 1u
	              && t.applied == 0u
	              && fzn_node_roster_standing(&roster, bob, &revs, 2u) == FZN_ROSTER_ABSENT,
	      "a record with no chain did not wait, or counted");

	/* A KIND THE BODY DOES NOT CARRY: refused, and the stream goes on. */
	{
		uint8_t subject[FZN_SUBJECT_LEN];

		memset(subject, 0x11, sizeof(subject));
		signing_as = 0x20;
		CHECK(fzn_node_journal_append(&nj, m, &SIGN, (uint32_t)FZN_OBJECT_SUCCESSION, subject,
		                              hop, sizeof(hop), 1u, NULL) == FZN_NODE_JOURNAL_OK
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && t.refused == 1u,
		      "a record whose kind its body's tag denies was not refused");
	}

	/* AND AGAIN: nothing new is applied. */
	CHECK(fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && t.applied == 0u
	              && t.grants == 0u && t.refused == 0u,
	      "a second round applied something again");

	/* AN EXTENSION'S KIND, sec 675: an object of the consumer half in M's
	 * stream, and M's next record after it. */
	{
		static const uint8_t mark[] = { FZN_SIGNED_VERSION, 5u, 'x' };
		uint8_t carol[FZN_PUBKEY_LEN];
		size_t i;

		key(carol, 0x80);
		signing_as = 0x20;
		CHECK(fzn_node_journal_append_object(&nj, m, &SIGN, mark, sizeof(mark), 1u, NULL)
		              == FZN_NODE_JOURNAL_MALFORMED
		              && fzn_node_journal_append_extension(&nj, m, &SIGN, hop, sizeof(hop), 1u,
		                                                   NULL) == FZN_NODE_JOURNAL_MALFORMED,
		      "an object of each half was written by the other half's writer");
		CHECK(fzn_node_journal_append_extension(&nj, m, &SIGN, mark, sizeof(mark), 1u, NULL)
		              == FZN_NODE_JOURNAL_OK
		              && fzn_roster_issue_add(m, carol, inc, 3u, &SIGN, obj, sizeof(obj), &len)
		                         == FZN_ROSTER_OK
		              && put(&nj, 0x20, obj, len),
		      "fixture: an extension's record in M's stream, and M's roster record after");
		/* NO EXTENSION: skipped, and the stream goes on past it. */
		/* THE STRANGER'S RECORD STILL WAITS, as above: the one waiting. */
		CHECK(fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && t.refused == 1u
		              && t.applied == 1u && t.waiting == 1u
		              && fzn_node_roster_standing(&roster, carol, &revs, 2u)
		                         == FZN_ROSTER_ACTIVE,
		      "an unknown kind stopped its stream, or was not skipped");
		/* A BUILD THAT KNOWS THE KIND, started again: the journal replays
		 * from the beginning, and the record is handed over. */
		fzn_node_journal_close(&nj);
		CHECK(fzn_node_journal_init(&nj, dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK,
		      "fixture: the journal opened again");
		for (i = 0; i < n_used; i++) {
			uint8_t k[FZN_PUBKEY_LEN];

			key(k, used_writers[i]);
			(void)fzn_node_journal_follow(&nj, k, NULL);
		}
		ap.extension = hook;
		hook_calls = 0;
		hook_says = 1;
		CHECK(fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && hook_calls == 1
		              && hook_kind == 5u && hook_signer == m[0] && t.waiting == 1u,
		      "after a start, the extension's record was not handed to it, as M's");
		/* A HOOK THAT WAITS stops the stream there: M's waits beside the
		 * stranger's, two where there was one. */
		fzn_node_journal_close(&nj);
		CHECK(fzn_node_journal_init(&nj, dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK,
		      "fixture: the journal opened once more");
		for (i = 0; i < n_used; i++) {
			uint8_t k[FZN_PUBKEY_LEN];

			key(k, used_writers[i]);
			(void)fzn_node_journal_follow(&nj, k, NULL);
		}
		hook_calls = 0;
		hook_says = -1;
		CHECK(fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && hook_calls >= 1
		              && t.waiting == 2u,
		      "an extension that waits did not stop its stream");
		ap.extension = NULL;
		hook_says = 1;
	}
	fzn_node_journal_close(&nj);
}

/* ---- settings, judged, sec 540 -------------------------------------------- */

static int setting_by(fzn_node_journal_t *nj, uint8_t setter, fzn_scope_t scope, uint8_t about,
                      uint64_t version, const char *k, int set, const char *value)
{
	uint8_t who[FZN_PUBKEY_LEN], subject[FZN_SUBJECT_LEN], obj[FZN_SETTING_MAX];
	size_t len = 0;

	key(who, setter);
	key(subject, about);
	signing_as = setter;
	return fzn_setting_issue(who, &SIGN, scope, subject, version, (const uint8_t *)k, strlen(k),
	                         set, (const uint8_t *)value, value ? strlen(value) : 0u, obj, &len)
	               == FZN_SETTING_OK
	       && put(nj, setter, obj, len);
}

/* The same, stating `rank` (sec 728), in `scope`. */
static int ranked_by(fzn_node_journal_t *nj, uint8_t setter, fzn_scope_t scope, uint8_t about,
                     uint64_t version, const char *k, const char *value,
                     fzn_setting_rank_t rank)
{
	uint8_t who[FZN_PUBKEY_LEN], subject[FZN_SUBJECT_LEN], obj[FZN_SETTING_MAX];
	size_t len = 0;

	key(who, setter);
	key(subject, about);
	signing_as = setter;
	return fzn_setting_issue_ranked(who, &SIGN, scope, subject, version,
	                                (const uint8_t *)k, strlen(k), 1, (const uint8_t *)value,
	                                strlen(value), rank, obj, &len)
	               == FZN_SETTING_OK
	       && put(nj, setter, obj, len);
}

static int in_force(const fzn_node_settings_t *ns, fzn_scope_t scope, uint8_t about,
                    const char *k, const char *want, fzn_setting_rank_t want_rank)
{
	uint8_t subject[FZN_SUBJECT_LEN], value[FZN_SETTING_VALUE_MAX];
	fzn_setting_rank_t rank = FZN_SETTING_RANK_HOST;
	size_t len = 0;

	key(subject, about);
	if (!fzn_node_settings_get(ns, scope, subject, (const uint8_t *)k, strlen(k), value, &len,
	                           &rank))
		return want == NULL;
	return want && len == strlen(want) && memcmp(value, want, len) == 0 && rank == want_rank;
}

/* Whether `n` bytes of `needle` occur in `hay`. */
static int holds(const uint8_t *hay, size_t len, const char *needle, size_t n)
{
	size_t i;

	for (i = 0; i + n <= len; i++)
		if (memcmp(hay + i, needle, n) == 0)
			return 1;
	return 0;
}

static size_t values_seen;

static void count_value(void *ctx, const fzn_setting_t *s, fzn_setting_rank_t rank)
{
	(void)ctx;
	(void)s;
	(void)rank;
	values_seen++;
}

/* Objects taken out of a store, in the order its holdings hand them. */
struct snap {
	uint8_t (*objects)[1024];
	size_t *lens;
	size_t max, n;
};

static int snap_one(void *ctx, const uint8_t id[FZN_HOLDINGS_ID_LEN], const uint8_t *object,
                    size_t len)
{
	struct snap *s = (struct snap *)ctx;

	(void)id;
	if (s->n >= s->max || len > 1024u)
		return 0;
	memcpy(s->objects[s->n], object, len);
	s->lens[s->n++] = len;
	return 1;
}

/* The settings' clock, which the clears case moves. */
static uint64_t clock_at = 1000u;

/* WHEN `message/pin/x` was written, of every setting that stands. */
static void at_of_pin(void *ctx, const fzn_setting_t *s, fzn_setting_rank_t rank)
{
	(void)rank;
	if (s->key_len == 13u && !memcmp(s->key, "message/pin/x", 13u))
		*(uint64_t *)ctx = s->version;
}

static uint64_t clock_now(void)
{
	return clock_at;
}

/* THE SAME CLOCK IN MS, for a rate gate's windows (sec 1034). */
static uint64_t clock_now_ms(void)
{
	return clock_at * 1000u;
}

/* A CLOCK A SECOND FURTHER each time it is read, sec 2278. */
static uint64_t cut_clock(void)
{
	static uint64_t at;

	return at += 1000u;
}

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	(void)ctx;
	mem_remove_row(slot, subject);
	return 1;
}

static char reply[2048];

/* A PROFILE GIVING `product/k` the value `on`, sec 2117, and what it was told. */
static char followed_seen[64];

static int follows_on(void *ctx, const uint8_t *key, size_t key_len, uint8_t *value, size_t cap,
                      size_t *value_len)
{
	(void)ctx;
	if (key_len != 9u || memcmp(key, "product/k", 9u) != 0 || cap < 2u)
		return 0;
	memcpy(value, "on", 2u);
	*value_len = 2u;
	return 1;
}

static void followed_note(void *ctx, const uint8_t *key, size_t key_len, const uint8_t *value,
                          size_t value_len)
{
	(void)ctx;
	(void)snprintf(followed_seen, sizeof(followed_seen), "%.*s=%.*s", (int)key_len, (const char *)key,
	               (int)value_len, (const char *)value);
}

/* A STUB UNSEAL, sec 874: `box:6f70656e` opens to "opened", nothing else. */
static size_t stub_unseal(void *ctx, const uint8_t *value, size_t len, uint8_t *out, size_t cap)
{
	(void)ctx;
	if (len != 12u || memcmp(value, "box:6f70656e", 12u) != 0 || cap < 6u)
		return 0;
	memcpy(out, "opened", 6u);
	return 6u;
}

static size_t said(fzn_node_settings_t *ns, fzn_origin_t origin, const char *line)
{
	fzn_request_t req;

	memset(reply, 0, sizeof(reply));
	if (!fzn_vocabulary_split((const uint8_t *)line, strlen(line), &req))
		return 0;
	return fzn_node_settings_local(ns, origin, &req, reply, sizeof(reply));
}

static int replied(const char *start)
{
	return strncmp(reply, start, strlen(start)) == 0;
}

/* A VOTE BEFORE ITS VOTER'S ADMIN GRANT, sec 737: M, a member, votes X's
 * grant away, and R's grant of admin to M arrives only after. The vote is
 * refused while M stands as a member alone -- a member's vote does not
 * count -- and must count once M stands as an admin. It was judged once and
 * confirmed: in the estate journey at 20% loss the successor's vote, cast
 * before its admin grant reached the root, never counted. */
static void test_a_vote_before_its_admin_grant(void)
{
	static fzn_node_journal_t nj;
	static fzn_revocation_t rev_entries[8];
	static fzn_revocation_admin_t admins[4];
	static fzn_node_apply_t ap;
	static fzn_node_settings_t ns;
	fzn_revocation_store_t revs;
	fzn_persist_ops_t store = { 0 };
	fzn_node_apply_tally_t t;
	fzn_cap_id_t cap, admin_cap;
	uint8_t r[FZN_PUBKEY_LEN], m[FZN_PUBKEY_LEN], x[FZN_PUBKEY_LEN], hop[FZN_HOP_LEN];
	uint8_t vote[FZN_REVOCATION_LEN];

	memset(rows, 0, sizeof(rows));
	store.load = mem_load;
	store.save = mem_save;
	store.list = mem_list;
	store.remove = mem_remove;
	memset(&cap, 0x61, sizeof(cap));
	memset(&admin_cap, 0x62, sizeof(admin_cap));
	key(r, 0xa1);
	key(m, 0xa2);
	key(x, 0xa3);
	CHECK(fzn_node_journal_init(&nj, dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	              && fzn_revocation_store_init(&revs, rev_entries, 8) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_quorum(&revs, 1u, &admin_cap, admins, 4u)
	                         == FZN_CHAIN_OK,
	      "fixture: a journal, and a revocation store that knows the admin capability");
	memset(&ap, 0, sizeof(ap));
	ap.journal = &nj;
	ap.revocations = &revs;
	ap.store = &store;
	ap.root = r;
	ap.capability = &cap;
	ap.admin_capability = &admin_cap;
	ap.sign = &SIGN;
	ap.hash = &HASH;
	ap.now = clock_now;
	/* WHERE A REFUSED VOTE IS PARKED: the settings' store, as sec 728's. */
	memset(&ns, 0, sizeof(ns));
	ns.store = &store;
	ns.hash = &HASH;
	ns.verify = &SIGN;
	ns.apply = &ap;
	ns.estate = r;
	ap.settings = &ns;
	signing_as = 0xa1;
	CHECK(fzn_chain_mint(r, m, &cap, 100u, FZN_NO_EXPIRY, 0, &SIGN, hop) == FZN_CHAIN_OK
	              && put(&nj, 0xa1, hop, sizeof(hop))
	              && fzn_chain_mint(r, x, &cap, 100u, FZN_NO_EXPIRY, 0, &SIGN, hop)
	                         == FZN_CHAIN_OK
	              && put(&nj, 0xa1, hop, sizeof(hop))
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK,
	      "fixture: R's grants to M and X, members");
	signing_as = 0xa2;
	CHECK(fzn_revocation_issue(m, &cap, x, 110u, 0u, NULL, &SIGN, vote) == FZN_CHAIN_OK
	              && put(&nj, 0xa2, vote, sizeof(vote))
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
	              && !fzn_revocation_known(&revs, m, &cap, x),
	      "a member's vote counted before it stood as an admin");
	signing_as = 0xa1;
	CHECK(fzn_chain_mint(r, m, &admin_cap, 120u, FZN_NO_EXPIRY, 0, &SIGN, hop) == FZN_CHAIN_OK
	              && put(&nj, 0xa1, hop, sizeof(hop))
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK,
	      "fixture: R makes M an admin, after M's vote");
	CHECK(fzn_revocation_known(&revs, m, &cap, x),
	      "a vote cast before its voter's admin grant did not count once the grant arrived");
	/* CONTROL: the admin grant first, and the same vote counts at once. */
	{
		uint8_t y[FZN_PUBKEY_LEN];

		key(y, 0xa4);
		signing_as = 0xa1;
		CHECK(fzn_chain_mint(r, y, &cap, 130u, FZN_NO_EXPIRY, 0, &SIGN, hop) == FZN_CHAIN_OK
		              && put(&nj, 0xa1, hop, sizeof(hop))
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK,
		      "fixture: R's grant to Y, a member");
		signing_as = 0xa2;
		CHECK(fzn_revocation_issue(m, &cap, y, 140u, 0u, NULL, &SIGN, vote) == FZN_CHAIN_OK
		              && put(&nj, 0xa2, vote, sizeof(vote))
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
		              && fzn_revocation_known(&revs, m, &cap, y),
		      "control: an admin's vote cast after its grant did not count");
	}
}

/* THE SAME, M'S MEMBER GRANT DELEGABLE, sec 781: M's vote is then admitted
 * under its member chain -- the chain it was taken under is the one it is
 * kept with -- and a member's vote revokes only what that member granted.
 * So X, granted by R, stood at the root for good, and a contact handed the
 * vote kept X too. Asked here of X's chain, as a store judges it, rather
 * than whether the store holds the vote. */
static int x_revoked(const fzn_revocation_store_t *revs, const uint8_t hop[FZN_HOP_LEN],
                     const fzn_cap_id_t *cap)
{
	fzn_chain_hop_t opened[1];
	uint8_t revoked[FZN_CHAIN_MAX_HOPS];

	if (fzn_hop_open(hop, FZN_HOP_LEN, &opened[0]) != FZN_CHAIN_OK)
		return -1;
	fzn_revocation_covers_chain(revs, opened, 1u, cap, revoked);
	return revoked[0];
}

static void test_a_delegable_members_vote_before_its_admin_grant(void)
{
	static fzn_node_journal_t nj;
	static fzn_revocation_t rev_entries[8];
	static fzn_revocation_admin_t admins[4];
	static fzn_revocation_confirm_t confirms[4];
	static fzn_node_apply_t ap;
	static fzn_node_settings_t ns;
	fzn_revocation_store_t revs;
	fzn_persist_ops_t store = { 0 };
	fzn_node_apply_tally_t t;
	fzn_cap_id_t cap, admin_cap;
	uint8_t r[FZN_PUBKEY_LEN], m[FZN_PUBKEY_LEN], x[FZN_PUBKEY_LEN], hop[FZN_HOP_LEN];
	uint8_t x_hop[FZN_HOP_LEN], vote[FZN_REVOCATION_LEN];

	memset(rows, 0, sizeof(rows));
	store.load = mem_load;
	store.save = mem_save;
	store.list = mem_list;
	store.remove = mem_remove;
	memset(&cap, 0x61, sizeof(cap));
	memset(&admin_cap, 0x62, sizeof(admin_cap));
	key(r, 0xb1);
	key(m, 0xb2);
	key(x, 0xb3);
	CHECK(fzn_node_journal_init(&nj, dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	              && fzn_revocation_store_init(&revs, rev_entries, 8) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_quorum(&revs, 1u, &admin_cap, admins, 4u)
	                         == FZN_CHAIN_OK
	              && fzn_revocation_store_set_confirmations(&revs, confirms, 4u, &HASH)
	                         == FZN_CHAIN_OK,
	      "fixture: a journal, and a store that knows the admin capability and keeps "
	      "confirmations, as fuzznetd's does");
	memset(&ap, 0, sizeof(ap));
	ap.journal = &nj;
	ap.revocations = &revs;
	ap.store = &store;
	ap.root = r;
	ap.capability = &cap;
	ap.admin_capability = &admin_cap;
	ap.sign = &SIGN;
	ap.hash = &HASH;
	ap.now = clock_now;
	memset(&ns, 0, sizeof(ns));
	ns.store = &store;
	ns.hash = &HASH;
	ns.verify = &SIGN;
	ns.apply = &ap;
	ns.estate = r;
	ap.settings = &ns;
	signing_as = 0xb1;
	CHECK(fzn_chain_mint(r, m, &cap, 100u, FZN_NO_EXPIRY, 1, &SIGN, hop) == FZN_CHAIN_OK
	              && put(&nj, 0xb1, hop, sizeof(hop))
	              && fzn_chain_mint(r, x, &cap, 100u, FZN_NO_EXPIRY, 0, &SIGN, x_hop)
	                         == FZN_CHAIN_OK
	              && put(&nj, 0xb1, x_hop, sizeof(x_hop))
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK,
	      "fixture: R's grants to M, delegable, and to X");
	signing_as = 0xb2;
	CHECK(fzn_revocation_issue(m, &cap, x, 110u, 0u, NULL, &SIGN, vote) == FZN_CHAIN_OK
	              && put(&nj, 0xb2, vote, sizeof(vote))
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
	              && x_revoked(&revs, x_hop, &cap) == 0,
	      "a delegable member's vote revoked X, which it did not grant");
	signing_as = 0xb1;
	CHECK(fzn_chain_mint(r, m, &admin_cap, 120u, FZN_NO_EXPIRY, 0, &SIGN, hop) == FZN_CHAIN_OK
	              && put(&nj, 0xb1, hop, sizeof(hop))
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK,
	      "fixture: R makes M an admin, after M's vote");
	CHECK(x_revoked(&revs, x_hop, &cap) == 1,
	      "a delegable member's vote, cast before its admin grant, did not count once it "
	      "arrived");
	/* AND THE ADMIN GRANT FIRST: Y, granted by R, falls by M's vote at once. */
	{
		uint8_t y[FZN_PUBKEY_LEN], y_hop[FZN_HOP_LEN];

		key(y, 0xb4);
		signing_as = 0xb1;
		CHECK(fzn_chain_mint(r, y, &cap, 130u, FZN_NO_EXPIRY, 0, &SIGN, y_hop) == FZN_CHAIN_OK
		              && put(&nj, 0xb1, y_hop, sizeof(y_hop))
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
		              && x_revoked(&revs, y_hop, &cap) == 0,
		      "fixture: R's grant to Y, standing");
		uint8_t line[FZN_REVOCATION_ID_LEN], cut_m[FZN_REVOCATION_ID_LEN];
		uint8_t rev_m[FZN_REVOCATION_LEN], undo_m[FZN_REVOCATION_LEN];
		uint8_t target[FZN_REVOCATION_ID_LEN];

		/* M REVOKED BY R AND RESTORED FIRST, as live_contacts' phase e
		 * revokes and restores R2 before phase f: a withdrawn vote's line
		 * must not hold back what M does after. */
		memset(cut_m, 0x3d, sizeof(cut_m));
		signing_as = 0xb1;
		CHECK(fzn_revocation_issue(r, &cap, m, 125u, 0u, cut_m, &SIGN, rev_m) == FZN_CHAIN_OK
		              && put(&nj, 0xb1, rev_m, sizeof(rev_m))
		              && HASH.hash(HASH.ctx, target, sizeof(target), rev_m, sizeof(rev_m))
		              && fzn_revocation_issue_withdrawal(r, &cap, m, 126u, 0u, target, &SIGN,
		                                                 undo_m)
		                         == FZN_CHAIN_OK
		              && put(&nj, 0xb1, undo_m, sizeof(undo_m))
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
		              && fzn_node_apply_holds(&ap, m, &cap),
		      "fixture: R revokes M with a line and restores it");
		/* WITH A LINE, as `revoke peer` draws one at Y's head: it keeps what
		 * Y did, never Y's own grant. */
		memset(line, 0x5c, sizeof(line));
		signing_as = 0xb2;
		CHECK(fzn_revocation_issue(m, &cap, y, 140u, 0u, line, &SIGN, vote) == FZN_CHAIN_OK
		              && put(&nj, 0xb2, vote, sizeof(vote))
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
		              && x_revoked(&revs, y_hop, &cap) == 1,
		      "a delegable member's vote, cast as an admin with a line, did not revoke Y");
		CHECK(!fzn_node_apply_holds(&ap, y, &cap),
		      "Y still holds the member capability, as `list grant` reads it");
	}
}

/* THE USER'S OTHER DEVICES, sec 811, as a daemon's digests would tell
 * them: each one's position on the stream asked of it. */
static struct {
	uint8_t host;
	uint64_t received, heard;
} siblings[16];
static size_t n_siblings;
static uint8_t sibling_issuer;

static int sibling_at(void *ctx, size_t i, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream,
                      uint8_t host[FZN_PUBKEY_LEN], uint64_t *received, uint64_t *heard_ms)
{
	(void)ctx;
	if (i >= n_siblings)
		return 0;
	memset(host, siblings[i].host, FZN_PUBKEY_LEN);
	*received = issuer[0] == sibling_issuer && stream == FZN_NODE_JOURNAL_STREAM
	                    ? siblings[i].received
	                    : 0u;
	*heard_ms = siblings[i].heard;
	return 1;
}

/* WHO HOLDS AN ESTATE SETTING, sec 811: one sibling whose position covers
 * the record that carried it, one a record short, one never heard; then
 * the record gone from the store, judged by the lowest one held. Its own
 * root and estate, so nothing it writes or cuts reaches another test. */
static void test_setting_holders(void)
{
	static fzn_node_journal_t nj;
	static fzn_revocation_t rev_entries[8];
	static fzn_revocation_admin_t admins[4];
	static fzn_node_apply_t ap;
	static fzn_node_settings_t ns;
	static fzn_node_identity_t me;
	fzn_revocation_store_t revs;
	fzn_persist_ops_t store = { 0 };
	fzn_cap_id_t cap, admin_cap;
	uint8_t r[FZN_PUBKEY_LEN], estate[FZN_SUBJECT_LEN], setter[FZN_PUBKEY_LEN];
	uint64_t head, version = 0, seq = 0, floor = 0;
	char want[512], a1[2u * FZN_PUBKEY_LEN + 1u], a2[2u * FZN_PUBKEY_LEN + 1u];
	char a3[2u * FZN_PUBKEY_LEN + 1u];

	memset(rows, 0, sizeof(rows));
	store.load = mem_load;
	store.save = mem_save;
	store.list = mem_list;
	memset(&cap, 0x61, sizeof(cap));
	memset(&admin_cap, 0x62, sizeof(admin_cap));
	key(r, 0x95);
	memcpy(estate, r, sizeof(estate));
	CHECK(fzn_node_journal_init(&nj, dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	              && fzn_revocation_store_init(&revs, rev_entries, 8) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_quorum(&revs, 1u, &admin_cap, admins, 4u)
	                         == FZN_CHAIN_OK,
	      "fixture: a journal for the holders");
	memset(&ap, 0, sizeof(ap));
	ap.journal = &nj;
	ap.revocations = &revs;
	ap.store = &store;
	ap.root = r;
	ap.capability = &cap;
	ap.admin_capability = &admin_cap;
	ap.sign = &SIGN;
	ap.hash = &HASH;
	ap.settings = &ns;
	ap.now = clock_now;
	memset(&ns, 0, sizeof(ns));
	ns.store = &store;
	ns.hash = &HASH;
	ns.verify = &SIGN;
	ns.apply = &ap;
	ns.estate = estate;
	ns.journal = &nj;
	ns.id = &me;
	ns.now = clock_now;
	memset(&me, 0, sizeof(me));
	me.sign = &SIGN;
	memcpy(me.pubkey, r, FZN_PUBKEY_LEN);
	signing_as = 0x95;
	CHECK(fzn_node_settings_write(&ns, FZN_SCOPE_ESTATE, estate, (const uint8_t *)"k", 1u, 1,
	                              (const uint8_t *)"v", 1u)
	              == FZN_NODE_SETTINGS_OK,
	      "fixture: the root sets the estate's k");
	head = fzn_node_journal_received(&nj, r, FZN_NODE_JOURNAL_STREAM);
	memset(a1, 0, sizeof(a1));
	memset(a1, 'a', sizeof(a1) - 1u);
	memcpy(a2, a1, sizeof(a1));
	memcpy(a3, a1, sizeof(a1));
	for (size_t i = 1; i < sizeof(a1) - 1u; i += 2u)
		a1[i] = '1', a2[i] = '2', a3[i] = '3';

	CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "list setting-holders k") && replied("unsupported"),
	      "with no siblings' positions the holders were listed");
	/* WHOSE WORD IT IS, sec 2197: this host's own, another's above it, and nobody's. */
	{
		char hex[2u * FZN_PUBKEY_LEN + 1u] = "";
		uint64_t at = 0;

		for (size_t i = 0; i < FZN_PUBKEY_LEN; i++)
			fzn_hex_byte(r[i], hex + 2u * i);
		CHECK(fzn_node_settings_standing_of(&ns, FZN_SCOPE_ESTATE, estate, (const uint8_t *)"k", 1u, &at, setter), "fixture: k's cell");
		(void)snprintf(want, sizeof(want), "ok above %s 1 %llu", hex, (unsigned long long)at);
		CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "get setting-by k") && replied(want), "the estate's value was not said to be this host's own word");
		me.pubkey[0] ^= 1u;
		(void)snprintf(want, sizeof(want), "ok above %s 0 %llu", hex, (unsigned long long)at);
		CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "get setting-by k") && replied(want), "another host's word was said to be this one's");
		me.pubkey[0] ^= 1u;
		CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "get setting-by other") && replied("ok default"), "a value nobody set was given a setter");
		CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "get setting-by k more") && replied("malformed"), "two keys were asked of at once");
		CHECK(said(&ns, FZN_ORIGIN_LOCAL, "get setting-by k") && replied("denied"), "another account was told who set a value");
	}
	ns.sibling_at = sibling_at;
	sibling_issuer = 0x95;
	n_siblings = 3u;
	siblings[0].host = 0xa1, siblings[0].received = head, siblings[0].heard = 5000u;
	siblings[1].host = 0xa2, siblings[1].received = head - 1u, siblings[1].heard = 6000u;
	siblings[2].host = 0xa3, siblings[2].received = head, siblings[2].heard = 0u;
	CHECK(fzn_node_settings_carried(&ns, (const uint8_t *)"k", 1u, &version, setter, &seq,
	                                &floor)
	              && version != 0u && seq == head && floor == 0u
	              && memcmp(setter, r, FZN_PUBKEY_LEN) == 0,
	      "the root's setting of k was not found at its record's sequence");
	/* A WORD LATER THAN ANOTHER'S, sec 2180, whatever this clock says; by it where it is
	 * ahead; and none later than the last there is. */
	{
		uint64_t at = 0;
		static const uint8_t KEY[] = "message/pin/x";

		CHECK(fzn_node_settings_write_after(&ns, FZN_SCOPE_HOST, r, KEY, sizeof(KEY) - 1u, 1, (const uint8_t *)"on", 2u, clock_at)
		                      == FZN_NODE_SETTINGS_OK
		              && fzn_node_settings_each(&ns, at_of_pin, &at) == FZN_NODE_SETTINGS_OK && at == clock_at + 1u,
		      "a word written in the second of another's was not later than it");
		CHECK(fzn_node_settings_write_after(&ns, FZN_SCOPE_HOST, r, KEY, sizeof(KEY) - 1u, 1, (const uint8_t *)"on", 2u, 9000000u)
		                      == FZN_NODE_SETTINGS_OK
		              && fzn_node_settings_each(&ns, at_of_pin, &at) == FZN_NODE_SETTINGS_OK && at == 9000001u,
		      "a word written after another's was not later than it");
		CHECK(fzn_node_settings_write_after(&ns, FZN_SCOPE_HOST, r, KEY, sizeof(KEY) - 1u, 1, (const uint8_t *)"off", 3u, 5u)
		                      == FZN_NODE_SETTINGS_OK
		              && fzn_node_settings_each(&ns, at_of_pin, &at) == FZN_NODE_SETTINGS_OK && at == 9000003u,
		      "a word was not later than the cell's own of before");
		/* ABOVE A STAGED CHANGE'S REVERT, sec 2214: written again in its own second, as a
		 * confirm writes it, it wins over the revert signed at one past it. */
		{
			uint8_t revert[FZN_SETTING_MAX];
			size_t revert_len = 0;
			static const uint8_t STAGED[] = "staged/x";
			uint8_t got[FZN_SETTING_VALUE_MAX];
			size_t got_len = 0;
			fzn_setting_rank_t got_rank;

			CHECK(fzn_node_settings_write_staged(&ns, FZN_SCOPE_ESTATE, estate, STAGED, sizeof(STAGED) - 1u, (const uint8_t *)"new",
			                                     3u, revert, &revert_len)
			              == FZN_NODE_SETTINGS_OK
			              && fzn_node_settings_write(&ns, FZN_SCOPE_ESTATE, estate, STAGED, sizeof(STAGED) - 1u, 1,
			                                         (const uint8_t *)"new", 3u)
			                         == FZN_NODE_SETTINGS_OK
			              && fzn_node_settings_learn(&ns, revert, revert_len, FZN_SETTING_RANK_ROOT) == FZN_NODE_SETTINGS_STALE
			              && fzn_node_settings_get(&ns, FZN_SCOPE_ESTATE, estate, STAGED, sizeof(STAGED) - 1u, got, &got_len,
			                                       &got_rank)
			              && got_len == 3u && memcmp(got, "new", 3u) == 0,
			      "a change written again was undone by the revert signed with it");
		}
		CHECK(fzn_node_settings_write_after(&ns, FZN_SCOPE_HOST, r, KEY, sizeof(KEY) - 1u, 1, (const uint8_t *)"on", 2u, UINT64_MAX)
		              == FZN_NODE_SETTINGS_MALFORMED,
		      "a word was written after the last there can be");
		head = fzn_node_journal_received(&nj, r, FZN_NODE_JOURNAL_STREAM);
		siblings[0].received = siblings[2].received = head;
		siblings[1].received = seq - 1u;
	}
	(void)snprintf(want, sizeof(want), "ok %llu 0 3 0 %s,%llu,5000 %s,0,6000 %s,0,0",
	               (unsigned long long)version, a1, (unsigned long long)version, a2, a3);
	CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "list setting-holders k") && replied(want),
	      "the holders were not: the covered one at the version, the one short and the "
	      "unheard at 0");
	(void)snprintf(want, sizeof(want), "ok %llu 2 1 0 %s,0,0", (unsigned long long)version, a3);
	CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "list setting-holders k 2") && replied(want),
	      "the holders' page from 2 was not the third alone");
	CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "list setting-holders nothing/here")
	              && replied("ok 0 0 3 0 "),
	      "a key with no setting in force was not version 0");
	CHECK(said(&ns, FZN_ORIGIN_LOCAL, "list setting-holders k") && replied("denied"),
	      "another user listed the holders");
	CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "list setting-holders") && replied("malformed")
	              && said(&ns, FZN_ORIGIN_SAME_USER, "list setting-holders k x")
	              && replied("malformed"),
	      "a holders listing with no key, or a FROM not a number, was answered");
	/* A FOURTH SIBLING, the page still whole: SHOWN 4, MORE 0. */
	{
		size_t shown = 0;
		int more = 1;
		unsigned long long v = 0, f = 0;

		n_siblings = 4u;
		siblings[3].host = 0xa4, siblings[3].received = head, siblings[3].heard = 7000u;
		CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "list setting-holders k")
		              && sscanf(reply, "ok %llu %llu %zu %d", &v, &f, &shown, &more) == 4
		              && shown == 4u && more == 0,
		      "four siblings did not fit one page");
	}
	/* SIXTEEN, more than one reply holds: the first page ends whole and
	 * says MORE, and the next from FROM + SHOWN has the rest. */
	{
		size_t shown = 0, rest = 0, i;
		int more = 0, more2 = 1;
		unsigned long long v = 0, f = 0;
		char line[64];

		for (i = 4; i < 16u; i++)
			siblings[i].host = (uint8_t)(0xb0u + i), siblings[i].received = head,
			siblings[i].heard = 8000u;
		n_siblings = 16u;
		CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "list setting-holders k")
		              && sscanf(reply, "ok %llu %llu %zu %d", &v, &f, &shown, &more) == 4
		              && more == 1 && shown > 0u && shown < 16u
		              && strlen(reply) <= FZN_REPLY_MAX,
		      "sixteen siblings did not page, or a page outgrew a reply");
		(void)snprintf(line, sizeof(line), "list setting-holders k %zu", shown);
		CHECK(said(&ns, FZN_ORIGIN_SAME_USER, line)
		              && sscanf(reply, "ok %llu %llu %zu %d", &v, &f, &rest, &more2) == 4
		              && shown + rest == 16u && more2 == 0,
		      "the second page did not hold the rest of the sixteen");
	}
	/* THE RECORD GONE from the store, and a later one held: a position at
	 * least one below the lowest held covers it. */
	n_siblings = 2u;
	CHECK(fzn_record_store_cut(&nj.store, r, FZN_NODE_JOURNAL_STREAM, 1u, head + 1u)
	                      == FZN_RECORD_STORE_OK
	              && fzn_node_settings_carried(&ns, (const uint8_t *)"k", 1u, &version, setter,
	                                           &seq, &floor)
	              && seq == 0u && floor == 0u,
	      "with the stream cut, the record was still found, or a floor named");
	signing_as = 0x95;
	CHECK(fzn_node_settings_write(&ns, FZN_SCOPE_ESTATE, estate, (const uint8_t *)"k2", 2u, 1,
	                              (const uint8_t *)"v", 1u)
	                      == FZN_NODE_SETTINGS_OK
	              && fzn_node_settings_carried(&ns, (const uint8_t *)"k", 1u, &version, setter,
	                                           &seq, &floor)
	              && seq == 0u && floor == head + 1u,
	      "with the setting's record gone and a later one held, the floor was not it");
	(void)snprintf(want, sizeof(want), "ok %llu 0 2 0 %s,%llu,5000 %s,0,6000",
	               (unsigned long long)version, a1, (unsigned long long)version, a2);
	CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "list setting-holders k") && replied(want),
	      "past the window, a position at the floor less one did not hold it, or one below "
	      "did");
	/* AND PAST ONE OF THIS HOST'S OWN THAT IS LOST, sec 2178, above the lowest held. */
	{
		nj.own = r;
		nj.own_sign = &SIGN;
		CHECK(fzn_node_settings_write(&ns, FZN_SCOPE_ESTATE, estate, (const uint8_t *)"k3", 2u, 1, (const uint8_t *)"v", 1u)
		                      == FZN_NODE_SETTINGS_OK
		              && fzn_node_settings_write(&ns, FZN_SCOPE_ESTATE, estate, (const uint8_t *)"k4", 2u, 1,
		                                         (const uint8_t *)"v", 1u)
		                         == FZN_NODE_SETTINGS_OK
		              && fzn_record_store_cut(&nj.store, r, FZN_NODE_JOURNAL_STREAM, head + 2u, head + 3u) == FZN_RECORD_STORE_OK
		              && fzn_node_journal_found_lost(&nj, FZN_NODE_JOURNAL_STREAM, head + 2u) && nj.lost.n == 1u,
		      "fixture: two more, the first of them lost");
		CHECK(fzn_node_settings_carried(&ns, (const uint8_t *)"k2", 2u, &version, setter, &seq, &floor) && seq == head + 1u
		              && fzn_node_settings_carried(&ns, (const uint8_t *)"k", 1u, &version, setter, &seq, &floor) && seq == 0u
		              && floor == head + 1u,
		      "a setting under a record that is lost is not found, and devices that hold it are said not to");
		nj.own = NULL;
		nj.own_sign = NULL;
		fzn_journal_lost_free(&nj.lost);
	}
	n_siblings = 0u;
}

static void test_settings_judged(void)
{
	static fzn_node_journal_t nj;
	static fzn_revocation_t rev_entries[8];
	static fzn_revocation_admin_t admins[4];
	static fzn_node_apply_t ap;
	static fzn_node_settings_t ns;
	static fzn_node_identity_t me;
	fzn_revocation_store_t revs;
	fzn_persist_ops_t store = { 0 };
	fzn_node_apply_tally_t t;
	fzn_cap_id_t cap, admin_cap;
	uint8_t r[FZN_PUBKEY_LEN], m[FZN_PUBKEY_LEN], a[FZN_PUBKEY_LEN], hop[FZN_HOP_LEN];
	uint8_t estate[FZN_SUBJECT_LEN];
	uint64_t before;

	/* THIS ESTATE'S ROWS ALONE: the journal test before left a grant from its
	 * own root here, whose grantor no root of this estate is, and since sec 700
	 * a node taking these rows by objects rightly holds that one back. */
	memset(rows, 0, sizeof(rows));
	store.load = mem_load;
	store.save = mem_save;
	store.list = mem_list;
	memset(&cap, 0x61, sizeof(cap));
	memset(&admin_cap, 0x62, sizeof(admin_cap));
	key(r, 0x91);
	key(m, 0x92);
	key(a, 0x93);
	memcpy(estate, r, sizeof(estate));
	CHECK(fzn_node_journal_init(&nj, dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	              && fzn_revocation_store_init(&revs, rev_entries, 8) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_quorum(&revs, 1u, &admin_cap, admins, 4u)
	                         == FZN_CHAIN_OK,
	      "fixture: a journal, and a revocation store that knows the admin capability");
	memset(&ap, 0, sizeof(ap));
	ap.journal = &nj;
	ap.revocations = &revs;
	ap.store = &store;
	ap.root = r;
	ap.capability = &cap;
	ap.admin_capability = &admin_cap;
	ap.sign = &SIGN;
	ap.hash = &HASH;
	ap.settings = &ns;
	ap.now = clock_now;
	memset(&ns, 0, sizeof(ns));
	ns.store = &store;
	ns.hash = &HASH;
	ns.verify = &SIGN;
	ns.apply = &ap;
	ns.estate = estate;

	/* THE GRANTS: R makes M a member and A an admin. */
	signing_as = 0x91;
	CHECK(fzn_chain_mint(r, m, &cap, 100u, FZN_NO_EXPIRY, 0, &SIGN, hop) == FZN_CHAIN_OK
	              && put(&nj, 0x91, hop, sizeof(hop))
	              && fzn_chain_mint(r, a, &admin_cap, 100u, FZN_NO_EXPIRY, 0, &SIGN, hop)
	                         == FZN_CHAIN_OK
	              && put(&nj, 0x91, hop, sizeof(hop)),
	      "fixture: R's grants to M, a member, and to A, an admin");
	CHECK(setting_by(&nj, 0x91, FZN_SCOPE_ESTATE, 0x91, 1u, "retention/a", 1,
	                 "prune messages age 30d")
	              && setting_by(&nj, 0x92, FZN_SCOPE_HOST, 0x92, 1u, "net/mtu", 1, "1500")
	              && setting_by(&nj, 0x92, FZN_SCOPE_ESTATE, 0x91, 1u, "net/mtu", 1, "9000")
	              && setting_by(&nj, 0x92, FZN_SCOPE_HOST, 0x93, 1u, "net/mtu", 1, "1")
	              && setting_by(&nj, 0x93, FZN_SCOPE_HOST, 0x92, 1u, "net/mtu", 1, "1400")
	              && setting_by(&nj, 0x94, FZN_SCOPE_HOST, 0x94, 1u, "net/mtu", 1, "7"),
	      "fixture: settings by the root, the member, the admin and a stranger");
	CHECK(fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && t.applied == 3u
	              && t.refused == 2u && t.waiting == 1u,
	      "the root's, the member's own and the admin's applied; the member's of the estate "
	      "and of another host refused; the stranger's waiting");
	CHECK(in_force(&ns, FZN_SCOPE_ESTATE, 0x91, "retention/a", "prune messages age 30d",
	               FZN_SETTING_RANK_ROOT),
	      "the root's estate setting is not in force at the root's rank");
	CHECK(in_force(&ns, FZN_SCOPE_HOST, 0x92, "net/mtu", "1400", FZN_SETTING_RANK_ADMIN)
	              && in_force(&ns, FZN_SCOPE_ESTATE, 0x91, "net/mtu", NULL, FZN_SETTING_RANK_HOST)
	              && in_force(&ns, FZN_SCOPE_HOST, 0x93, "net/mtu", NULL, FZN_SETTING_RANK_HOST),
	      "the admin's value is not in force over the member's own, or a refused one is");

	/* THE ADMIN'S CLEAR withdraws its layer and no more. */
	CHECK(setting_by(&nj, 0x93, FZN_SCOPE_HOST, 0x92, 2u, "net/mtu", 0, NULL)
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
	              && in_force(&ns, FZN_SCOPE_HOST, 0x92, "net/mtu", "1500", FZN_SETTING_RANK_HOST),
	      "the admin's clear did not leave the member's own value in force again");
	/* WITHIN A RANK THE HIGHER VERSION, and an older one is stale. */
	CHECK(setting_by(&nj, 0x92, FZN_SCOPE_HOST, 0x92, 3u, "net/mtu", 1, "1600")
	              && setting_by(&nj, 0x92, FZN_SCOPE_HOST, 0x92, 2u, "net/mtu", 1, "1700")
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && t.refused == 0u
	              && in_force(&ns, FZN_SCOPE_HOST, 0x92, "net/mtu", "1600", FZN_SETTING_RANK_HOST),
	      "an older version replaced a newer one at the member's rank");
	values_seen = 0;
	CHECK(fzn_node_settings_each(&ns, count_value, NULL) == FZN_NODE_SETTINGS_OK
	              && values_seen == 2u,
	      "the walk did not hand each value in force once: the estate's rule and the member's");

	/* A NODE'S OWN WRITE, judged before it is written: the root may set the
	 * estate's cell, and a member may not, and leaves nothing in its
	 * stream. */
	ns.journal = &nj;
	ns.id = &me;
	ns.now = clock_now;
	memset(&me, 0, sizeof(me));
	me.sign = &SIGN;
	memcpy(me.pubkey, r, FZN_PUBKEY_LEN);
	signing_as = 0x91;
	CHECK(fzn_node_settings_write(&ns, FZN_SCOPE_ESTATE, estate, (const uint8_t *)"k", 1u, 1,
	                              (const uint8_t *)"v", 1u)
	              == FZN_NODE_SETTINGS_OK
	              && in_force(&ns, FZN_SCOPE_ESTATE, 0x91, "k", "v", FZN_SETTING_RANK_ROOT),
	      "the root's own write is not in force at once");
	/* STAMPED IN MILLISECONDS, sec 561: the record the write appended
	 * carries the settings clock -- seconds -- times a thousand. */
	{
		static uint8_t buf[FZN_RECORD_MAX_LEN];
		fzn_record_t rec;

		CHECK(fzn_record_store_get(&nj.store, r, FZN_NODE_JOURNAL_STREAM,
		                           fzn_node_journal_received(&nj, r, FZN_NODE_JOURNAL_STREAM),
		                           buf, sizeof(buf), &rec) == FZN_RECORD_STORE_OK
		              && fzn_record_kind(rec) == (uint32_t)FZN_OBJECT_SETTING
		              && fzn_record_issued_at(rec) == clock_now() * 1000u,
		      "a setting's record was not stamped in milliseconds");
	}
	memcpy(me.pubkey, m, FZN_PUBKEY_LEN);
	signing_as = 0x92;
	before = fzn_node_journal_received(&nj, m, FZN_NODE_JOURNAL_STREAM);
	CHECK(fzn_node_settings_write(&ns, FZN_SCOPE_ESTATE, estate, (const uint8_t *)"k", 1u, 1,
	                              (const uint8_t *)"w", 1u)
	              == FZN_NODE_SETTINGS_REFUSED
	              && fzn_node_journal_received(&nj, m, FZN_NODE_JOURNAL_STREAM) == before
	              && in_force(&ns, FZN_SCOPE_ESTATE, 0x91, "k", "v", FZN_SETTING_RANK_ROOT),
	      "a member's write to the estate was not refused before its stream");
	CHECK(fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && t.refused == 0u
	              && in_force(&ns, FZN_SCOPE_ESTATE, 0x91, "k", "v", FZN_SETTING_RANK_ROOT),
	      "the root's own write, applied again from its stream, was not the same");

	/* THE VERBS, as the root's own user. */
	{
		static const char DIGITS[] = "0123456789abcdef";
		char line[256], m_hex[2u * FZN_PUBKEY_LEN + 1u];
		size_t i;

		for (i = 0; i < FZN_PUBKEY_LEN; i++) {
			m_hex[i * 2u] = DIGITS[m[i] >> 4];
			m_hex[(i * 2u) + 1u] = DIGITS[m[i] & 15u];
		}
		m_hex[2u * FZN_PUBKEY_LEN] = '\0';
		memcpy(me.pubkey, r, FZN_PUBKEY_LEN);
		signing_as = 0x91;
		CHECK(said(&ns, FZN_ORIGIN_SAME_USER,
		           "set setting estate retention/b prune messages age 60d")
		              && replied("ok")
		              && said(&ns, FZN_ORIGIN_SAME_USER, "get setting estate retention/b")
		              && strcmp(reply, "ok root prune%20messages%20age%2060d\n") == 0,
		      "a value set by the verb is not got back, at the root's rank, escaped");
		(void)snprintf(line, sizeof(line), "set setting host=%s net/mtu 1300", m_hex);
		CHECK(said(&ns, FZN_ORIGIN_SAME_USER, line) && replied("ok")
		              && in_force(&ns, FZN_SCOPE_HOST, 0x92, "net/mtu", "1300",
		                          FZN_SETTING_RANK_ROOT),
		      "the root did not set another host's cell over the host's own value");
		CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "list setting") && replied("ok 0 4 0 ")
		              && strstr(reply, ",retention/b,root,") && strstr(reply, ",net/mtu,root,")
		              && strstr(reply, "host,"),
		      "the listing does not hand the four values in force, each with its rank");
		CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "remove setting estate retention/b")
		              && replied("ok")
		              && said(&ns, FZN_ORIGIN_SAME_USER, "get setting estate retention/b")
		              && strcmp(reply, "ok absent\n") == 0,
		      "a removed setting is still got");
		/* HELD TO ITS WINDOW, sec 1034: with a rate gate, a cell's few quick writes
		 * go at once, two more are held -- `ok held`, the last written standing --
		 * and the newest is written as a window passes. */
		{
			static fzn_rate_slot_t gate_rows[8];
			static fzn_rate_t gate;

			fzn_rate_init(&gate, gate_rows, 8u);
			ns.rate = &gate;
			ns.now_ms = clock_now_ms;
			CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "set setting estate gate/k one")
			              && strcmp(reply, "ok\n") == 0
			              && said(&ns, FZN_ORIGIN_SAME_USER, "set setting estate gate/k two")
			              && strcmp(reply, "ok\n") == 0
			              && said(&ns, FZN_ORIGIN_SAME_USER, "remove setting estate gate/k")
			              && strcmp(reply, "ok\n") == 0
			              && said(&ns, FZN_ORIGIN_SAME_USER, "set setting estate gate/k four")
			              && strcmp(reply, "ok\n") == 0,
			      "a cell's few quick writes, a clear among them, were not each answered at once");
			CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "set setting estate gate/k five")
			              && replied("ok held")
			              && said(&ns, FZN_ORIGIN_SAME_USER, "set setting estate gate/k six")
			              && replied("ok held")
			              && said(&ns, FZN_ORIGIN_SAME_USER, "get setting estate gate/k")
			              && strcmp(reply, "ok root four\n") == 0,
			      "writes past a cell's passes were not held, the last written standing");
			CHECK(fzn_node_settings_due(&ns, clock_now_ms() + FZN_NODE_SETTINGS_EVERY_MS - 1u)
			              == 0u,
			      "a held write went inside its window");
			clock_at += 1u;
			CHECK(fzn_node_settings_due(&ns, clock_now_ms()) == 1u
			              && said(&ns, FZN_ORIGIN_SAME_USER, "get setting estate gate/k")
			              && strcmp(reply, "ok root six\n") == 0,
			      "the window's end did not write the newest held value");
			/* ITS OWN WINDOW, sec 1042: a key whose schema entry declares 5 s is held
			 * past the floor's 1 s, and written at its own window's end. */
			{
				static const fzn_schema_entry_t slow[] = {
					{ "gate/slow", FZN_SCHEMA_TEXT, FZN_SCHEMA_ESTATE, 0, 0, "", "", 0,
					  "a value declared slow", NULL, 5000u },
				};
				static const fzn_node_schema_t declared = { slow, 1u };
				const fzn_node_schema_t *was = ns.schema;
				int at, now = 0;

				ns.schema = &declared;
				for (at = 0; at < 4; at++) {
					char w[64];

					(void)snprintf(w, sizeof(w), "set setting estate gate/slow v%d", at);
					now += said(&ns, FZN_ORIGIN_SAME_USER, w) && strcmp(reply, "ok\n") == 0;
				}
				CHECK(now == 4 && said(&ns, FZN_ORIGIN_SAME_USER, "set setting estate gate/slow v9")
				              && replied("ok held"),
				      "a declared-slow key's fifth quick write was not held");
				CHECK(fzn_node_settings_due(&ns, clock_now_ms() + FZN_NODE_SETTINGS_EVERY_MS) == 0u,
				      "a key declared 5 s was written at the floor's 1 s");
				clock_at += 5u;
				CHECK(fzn_node_settings_due(&ns, clock_now_ms()) == 1u
				              && said(&ns, FZN_ORIGIN_SAME_USER, "get setting estate gate/slow")
				              && strcmp(reply, "ok root v9\n") == 0,
				      "a key's own window's end did not write its newest held value");
				ns.schema = was;
			}
			ns.rate = NULL;
			ns.now_ms = NULL;
		}
		/* FOLLOWING THE DEFAULT, sec 2117: a clear of this host's own cell of
		 * a key its profile gives a value writes that value, and tells the
		 * profile so it marks it its own; any other clear is a clear. Held
		 * by the rate gate, the same once written. Left a clear, the cell read
		 * as the setting's unset `off` where the product said `on`, and the
		 * next revision turned it on again (fuzzypickles, 20261226T1735Z). */
		{
			static fzn_rate_slot_t follow_rows[8];
			static fzn_rate_t follow_gate;
			int at, quick = 0;

			ns.follows = follows_on;
			ns.followed = followed_note;
			followed_seen[0] = '\0';
			CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "set setting host product/k off") && replied("ok")
			              && said(&ns, FZN_ORIGIN_SAME_USER, "remove setting host product/k") && replied("ok")
			              && in_force(&ns, FZN_SCOPE_HOST, 0x91, "product/k", "on", FZN_SETTING_RANK_ROOT)
			              && !strcmp(followed_seen, "product/k=on"),
			      "a clear of a key the profile gives a value did not write the profile's, marked");
			followed_seen[0] = '\0';
			CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "set setting host other/k off") && replied("ok")
			              && said(&ns, FZN_ORIGIN_SAME_USER, "remove setting host other/k") && replied("ok")
			              && in_force(&ns, FZN_SCOPE_HOST, 0x91, "other/k", NULL, FZN_SETTING_RANK_HOST)
			              && !followed_seen[0],
			      "a clear of a key the profile does not name was not a clear");
			(void)snprintf(line, sizeof(line), "remove setting host=%s product/k", m_hex);
			CHECK(said(&ns, FZN_ORIGIN_SAME_USER, line) && replied("ok") && !followed_seen[0],
			      "another host's cell followed this host's profile");
			fzn_rate_init(&follow_gate, follow_rows, 8u);
			ns.rate = &follow_gate;
			ns.now_ms = clock_now_ms;
			for (at = 0; at < 4; at++)
				quick += said(&ns, FZN_ORIGIN_SAME_USER, "set setting host product/k off")
				         && strcmp(reply, "ok\n") == 0;
			CHECK(quick == 4 && said(&ns, FZN_ORIGIN_SAME_USER, "remove setting host product/k")
			              && replied("ok held") && !followed_seen[0],
			      "a quick clear was not held");
			clock_at += 1u;
			CHECK(fzn_node_settings_due(&ns, clock_now_ms()) == 1u
			              && in_force(&ns, FZN_SCOPE_HOST, 0x91, "product/k", "on", FZN_SETTING_RANK_ROOT)
			              && !strcmp(followed_seen, "product/k=on"),
			      "a held clear was not written as the profile's value, marked");
			ns.rate = NULL;
			ns.now_ms = NULL;
			ns.follows = NULL;
			ns.followed = NULL;
		}
		CHECK(said(&ns, FZN_ORIGIN_LOCAL, "set setting estate x 1") && replied("denied")
		              && said(&ns, FZN_ORIGIN_SAME_USER, "set setting estate Bad 1")
		              && replied("malformed")
		              && said(&ns, FZN_ORIGIN_SAME_USER, "set setting nowhere x 1")
		              && replied("malformed")
		              && said(&ns, FZN_ORIGIN_SAME_USER, "set thing x 1") == 0u,
		      "another user, a bad key or scope, or another subject was not refused or passed");
		/* A GROUP OF HOSTS, sec 868: its cells set and got by name, and the
		 * value in force here this host's own, else its first listed group's
		 * that sets one, else the estate's. */
		CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "set setting estate wifi/ssid home") && replied("ok")
		              && said(&ns, FZN_ORIGIN_SAME_USER, "set setting group=zone1 wifi/ssid z1")
		              && replied("ok")
		              && said(&ns, FZN_ORIGIN_SAME_USER, "get setting group=zone1 wifi/ssid")
		              && strcmp(reply, "ok root z1\n") == 0
		              && said(&ns, FZN_ORIGIN_SAME_USER, "get setting here wifi/ssid")
		              && strcmp(reply, "ok estate root home\n") == 0,
		      "a group's cell was not set and got, or stood on a host not in the group");
		CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "set setting host group/member zone2%20zone1")
		              && replied("ok")
		              && said(&ns, FZN_ORIGIN_SAME_USER, "get setting here wifi/ssid")
		              && strcmp(reply, "ok group=zone1 root z1\n") == 0
		              && said(&ns, FZN_ORIGIN_SAME_USER, "set setting group=zone2 wifi/ssid z2")
		              && replied("ok")
		              && said(&ns, FZN_ORIGIN_SAME_USER, "get setting here wifi/ssid")
		              && strcmp(reply, "ok group=zone2 root z2\n") == 0
		              && said(&ns, FZN_ORIGIN_SAME_USER, "set setting host wifi/ssid mine")
		              && replied("ok")
		              && said(&ns, FZN_ORIGIN_SAME_USER, "get setting here wifi/ssid")
		              && strcmp(reply, "ok host root mine\n") == 0,
		      "the value in force here was not the host's, else its first group's, else the "
		      "estate's");
		CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "set setting group=Zone1 wifi/ssid x")
		              && replied("malformed")
		              && said(&ns, FZN_ORIGIN_SAME_USER, "set setting host group/member zone1%20zone1")
		              && replied("malformed")
		              && said(&ns, FZN_ORIGIN_SAME_USER, "set setting group=zone1 host/name x")
		              && strcmp(reply, "malformed host/name is a host setting\n") == 0
		              && said(&ns, FZN_ORIGIN_SAME_USER, "get setting here")
		              && replied("malformed"),
		      "a group name out of shape, a member list naming one twice, a host key at a "
		      "group, or `here` with no key was taken");
		/* A VALUE SEALED TO THIS HOST, sec 874: answered opened, and one
		 * this host cannot open refused, never read as its box. */
		ns.unseal = stub_unseal;
		CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "set setting host wifi/psk box:6f70656e")
		              && replied("ok")
		              && said(&ns, FZN_ORIGIN_SAME_USER, "get setting here wifi/psk")
		              && strcmp(reply, "ok host root opened\n") == 0
		              && said(&ns, FZN_ORIGIN_SAME_USER, "set setting host wifi/psk box:00")
		              && replied("ok")
		              && said(&ns, FZN_ORIGIN_SAME_USER, "get setting here wifi/psk")
		              && strcmp(reply, "error the value is sealed to a key this host lacks\n")
		                         == 0,
		      "a sealed value was not opened, or one that would not open was read as its box");
		ns.unseal = NULL;
		(void)said(&ns, FZN_ORIGIN_SAME_USER, "remove setting host wifi/psk");
		(void)said(&ns, FZN_ORIGIN_SAME_USER, "remove setting host wifi/ssid");
		(void)said(&ns, FZN_ORIGIN_SAME_USER, "remove setting host group/member");
		(void)said(&ns, FZN_ORIGIN_SAME_USER, "remove setting group=zone1 wifi/ssid");
		(void)said(&ns, FZN_ORIGIN_SAME_USER, "remove setting group=zone2 wifi/ssid");
		(void)said(&ns, FZN_ORIGIN_SAME_USER, "remove setting estate wifi/ssid");
		/* A DECLARED KEY'S VALUE, sec 686: refused as its reader would
		 * ignore it, and nothing written; at the wrong scope refused; an
		 * undeclared key written as before; a clear never refused. */
		CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "set setting estate journal/window abc")
		              && strcmp(reply, "malformed journal/window: not a count in its range\n") == 0
		              && said(&ns, FZN_ORIGIN_SAME_USER, "get setting estate journal/window")
		              && strcmp(reply, "ok absent\n") == 0,
		      "a declared key's bad value was written, or not refused by its reason");
		CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "set setting estate journal/window 36501")
		              && replied("malformed")
		              && said(&ns, FZN_ORIGIN_SAME_USER, "set setting estate journal/window 30")
		              && replied("ok") && fzn_node_settings_window_days(&ns) == 30u,
		      "a count past its bound was taken, or one inside it refused");
		(void)snprintf(line, sizeof(line), "set setting host=%s journal/window 30", m_hex);
		CHECK(said(&ns, FZN_ORIGIN_SAME_USER, line)
		              && strcmp(reply, "malformed journal/window is an estate setting\n") == 0
		              && said(&ns, FZN_ORIGIN_SAME_USER, "set setting estate net/address h 1")
		              && strcmp(reply, "malformed net/address is a host setting\n") == 0,
		      "a declared key was taken at a scope it may not stand at");
		CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "set setting estate x/undeclared any thing")
		              && replied("ok")
		              && said(&ns, FZN_ORIGIN_SAME_USER, "remove setting estate journal/window")
		              && replied("ok") && fzn_node_settings_window_days(&ns) == 60u,
		      "an undeclared key was refused, or a clear was");
		CHECK(said(&ns, FZN_ORIGIN_SAME_USER, "set setting estate archive/erasure 30+3")
		              && replied("malformed archive/erasure: not K+M")
		              && said(&ns, FZN_ORIGIN_SAME_USER, "set setting estate archive/gone 2w")
		              && replied("malformed archive/gone: not a duration")
		              && said(&ns, FZN_ORIGIN_SAME_USER, "set setting estate routing/public maybe")
		              && replied("malformed routing/public: a flag"),
		      "a text's own grammar, a duration's unit or a flag's spelling was not checked");
	}

	/* A ROUND CUT, sec 2278: with no time at all each call takes one object and says there is
	 * more, and the next goes on from there until nothing is left. */
	{
		size_t i, calls = 0, applied = 0;

		CHECK(fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && !t.more, "what was there did not apply");
		for (i = 0; i < 5u; i++)
			CHECK(setting_by(&nj, i % 2u ? 0x91 : 0x93, FZN_SCOPE_HOST, 0x91, clock_now() + 200u + i,
			                 "x/cut", 1, "v"),
			      "a setting was not journalled");
		ap.mono_ms = cut_clock;
		ap.slice_ms = 1u;
		do {
			CHECK(fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && t.applied <= 1u, "a cut round took more than one");
			applied += t.applied;
			calls++;
		} while (t.more && calls < 20u);
		CHECK(!t.more && applied == 5u && calls == 6u, "a cut round did not go on to the end");
		ap.slice_ms = 0;
		CHECK(fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && !t.more && !t.applied, "something was left");
	}

	/* ANOTHER HOST'S RECORD IS NEVER REFUSED FOR ITS VALUE, sec 686: held,
	 * its reader falling back (the window's checks below), so hosts of
	 * other declarations agree. */
	CHECK(setting_by(&nj, 0x91, FZN_SCOPE_HOST, 0x91, clock_now() + 100u, "location/every", 1,
	                 "abc")
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && t.refused == 0u
	              && in_force(&ns, FZN_SCOPE_HOST, 0x91, "location/every", "abc",
	                          FZN_SETTING_RANK_ROOT),
	      "another host's bad value of a declared key was refused");

	/* THE ESTATE'S k, sec 542: a root's to set. An admin's value is held
	 * at its rank and not counted; a root's is; a value that is no count
	 * leaves the fallback. */
	CHECK(setting_by(&nj, 0x93, FZN_SCOPE_ESTATE, 0x91, 1u, "revocation/k", 1, "5")
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
	              && in_force(&ns, FZN_SCOPE_ESTATE, 0x91, "revocation/k", "5",
	                          FZN_SETTING_RANK_ADMIN)
	              && fzn_node_settings_quorum(&ns, 2u) == 2u,
	      "an admin's k counted");
	CHECK(setting_by(&nj, 0x91, FZN_SCOPE_ESTATE, 0x91, 2u, "revocation/k", 1, "3")
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
	              && fzn_node_settings_quorum(&ns, 2u) == 3u,
	      "a root's k did not count");
	CHECK(setting_by(&nj, 0x91, FZN_SCOPE_ESTATE, 0x91, 3u, "revocation/k", 1, "0")
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
	              && fzn_node_settings_quorum(&ns, 2u) == 2u
	              && setting_by(&nj, 0x91, FZN_SCOPE_ESTATE, 0x91, 4u, "revocation/k", 1, "2x")
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
	              && fzn_node_settings_quorum(&ns, 2u) == 2u
	              && setting_by(&nj, 0x91, FZN_SCOPE_ESTATE, 0x91, 5u, "revocation/k", 1, "256")
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
	              && fzn_node_settings_quorum(&ns, 2u) == 2u,
	      "a k of 0, of no count, or past 255 was counted");

	/* THE JOURNAL'S WINDOW, sec 548: 60 days until set, an admin's value
	 * counts, and one that is no count of days leaves 60. */
	CHECK(fzn_node_settings_window_days(&ns) == 60u
	              && setting_by(&nj, 0x93, FZN_SCOPE_ESTATE, 0x91, 1u, "journal/window", 1, "30")
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
	              && fzn_node_settings_window_days(&ns) == 30u,
	      "the window was not 60 unset, or an admin's 30 did not count");
	CHECK(setting_by(&nj, 0x93, FZN_SCOPE_ESTATE, 0x91, 2u, "journal/window", 1, "0")
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
	              && fzn_node_settings_window_days(&ns) == 60u
	              && setting_by(&nj, 0x93, FZN_SCOPE_ESTATE, 0x91, 3u, "journal/window", 1,
	                            "36501")
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
	              && fzn_node_settings_window_days(&ns) == 60u
	              && setting_by(&nj, 0x93, FZN_SCOPE_ESTATE, 0x91, 4u, "journal/window", 1,
	                            "36500")
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
	              && fzn_node_settings_window_days(&ns) == 36500u,
	      "a window of 0 or past 36500 days counted, or 36500 did not");

	/* THE ARCHIVE'S REPLICAS, sec 592: 2 until set, 1 to 16 counted. */
	CHECK(fzn_node_settings_replicas(&ns) == 2u
	              && setting_by(&nj, 0x93, FZN_SCOPE_ESTATE, 0x91, 1u, "archive/replicas", 1, "3")
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
	              && fzn_node_settings_replicas(&ns) == 3u
	              && setting_by(&nj, 0x93, FZN_SCOPE_ESTATE, 0x91, 2u, "archive/replicas", 1, "17")
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
	              && fzn_node_settings_replicas(&ns) == 2u
	              && setting_by(&nj, 0x93, FZN_SCOPE_ESTATE, 0x91, 3u, "archive/replicas", 1, "16")
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
	              && fzn_node_settings_replicas(&ns) == 16u,
	      "replicas were not 2 unset, 3 set, 2 past 16, or 16 at the bound");

	/* HOW A FOSSIL IS CUT, sec 597: 4 + 2 until set, K+M counted, past 32
	 * in all or not of that shape the 4 + 2 again. */
	{
		unsigned k = 0, parity = 0;

		fzn_node_settings_erasure(&ns, &k, &parity);
		CHECK(k == 4u && parity == 2u, "the erasure was not 4 + 2 unset");
		CHECK(setting_by(&nj, 0x93, FZN_SCOPE_ESTATE, 0x91, 1u, "archive/erasure", 1, "1+1")
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK,
		      "fixture: archive/erasure 1+1");
		fzn_node_settings_erasure(&ns, &k, &parity);
		CHECK(k == 1u && parity == 1u, "an admin's 1+1 did not count");
		CHECK(setting_by(&nj, 0x93, FZN_SCOPE_ESTATE, 0x91, 2u, "archive/erasure", 1, "20+13")
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK,
		      "fixture: archive/erasure 20+13");
		fzn_node_settings_erasure(&ns, &k, &parity);
		CHECK(k == 4u && parity == 2u, "33 pieces in all counted");
		CHECK(setting_by(&nj, 0x93, FZN_SCOPE_ESTATE, 0x91, 3u, "archive/erasure", 1, "6+")
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK,
		      "fixture: archive/erasure 6+");
		fzn_node_settings_erasure(&ns, &k, &parity);
		CHECK(k == 4u && parity == 2u, "a value with no parity counted");
		CHECK(setting_by(&nj, 0x93, FZN_SCOPE_ESTATE, 0x91, 4u, "archive/erasure", 1, "20+12")
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK,
		      "fixture: archive/erasure 20+12");
		fzn_node_settings_erasure(&ns, &k, &parity);
		CHECK(k == 20u && parity == 12u, "32 pieces in all, the bound, did not count");
	}

	/* HOW LONG A KEEPER MAY BE SILENT, sec 601: 14 days until set, a count
	 * and a unit, at most ten years. */
	CHECK(fzn_node_settings_gone_s(&ns) == 14u * 86400u
	              && setting_by(&nj, 0x93, FZN_SCOPE_ESTATE, 0x91, 1u, "archive/gone", 1, "3s")
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
	              && fzn_node_settings_gone_s(&ns) == 3u
	              && setting_by(&nj, 0x93, FZN_SCOPE_ESTATE, 0x91, 2u, "archive/gone", 1, "36h")
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
	              && fzn_node_settings_gone_s(&ns) == 36u * 3600u
	              && setting_by(&nj, 0x93, FZN_SCOPE_ESTATE, 0x91, 3u, "archive/gone", 1, "3650d")
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
	              && fzn_node_settings_gone_s(&ns) == 3650u * 86400u,
	      "archive/gone was not 14d unset, or 3s, 36h and 3650d did not count");
	CHECK(setting_by(&nj, 0x93, FZN_SCOPE_ESTATE, 0x91, 4u, "archive/gone", 1, "3651d")
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
	              && fzn_node_settings_gone_s(&ns) == 14u * 86400u
	              && setting_by(&nj, 0x93, FZN_SCOPE_ESTATE, 0x91, 5u, "archive/gone", 1, "10")
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
	              && fzn_node_settings_gone_s(&ns) == 14u * 86400u
	              && setting_by(&nj, 0x93, FZN_SCOPE_ESTATE, 0x91, 6u, "archive/gone", 1, "0m")
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
	              && fzn_node_settings_gone_s(&ns) == 14u * 86400u,
	      "past ten years, no unit, or zero counted for archive/gone");

	/* A MEMBER'S ADDRESS, sec 579: its own host cell, `HOST PORT`. */
	{
		uint8_t member[FZN_SUBJECT_LEN];
		char host[FZN_NODE_SETTINGS_HOST_MAX + 1u];
		uint16_t port = 0;

		key(member, 0x92);
		CHECK(!fzn_node_settings_address(&ns, member, host, &port)
		              && setting_by(&nj, 0x92, FZN_SCOPE_HOST, 0x92, 1u, "net/address", 1,
		                            "fe80::1 47000")
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
		              && fzn_node_settings_address(&ns, member, host, &port)
		              && strcmp(host, "fe80::1") == 0 && port == 47000u,
		      "a member's address was found unset, or its own was not read");
		CHECK(setting_by(&nj, 0x92, FZN_SCOPE_HOST, 0x92, 2u, "net/address", 1, "a.example 0")
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
		              && !fzn_node_settings_address(&ns, member, host, &port)
		              && setting_by(&nj, 0x92, FZN_SCOPE_HOST, 0x92, 3u, "net/address", 1,
		                            "a.example 65536")
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
		              && !fzn_node_settings_address(&ns, member, host, &port)
		              && setting_by(&nj, 0x92, FZN_SCOPE_HOST, 0x92, 4u, "net/address", 1,
		                            "a/b 1")
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
		              && !fzn_node_settings_address(&ns, member, host, &port)
		              && setting_by(&nj, 0x92, FZN_SCOPE_HOST, 0x92, 5u, "net/address", 1,
		                            "a.example")
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
		              && !fzn_node_settings_address(&ns, member, host, &port)
		              && setting_by(&nj, 0x92, FZN_SCOPE_HOST, 0x92, 6u, "net/address", 1,
		                            " 1")
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
		              && !fzn_node_settings_address(&ns, member, host, &port)
		              && setting_by(&nj, 0x92, FZN_SCOPE_HOST, 0x92, 7u, "net/address", 1,
		                            "a.example 65535")
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
		              && fzn_node_settings_address(&ns, member, host, &port)
		              && strcmp(host, "a.example") == 0 && port == 65535u,
		      "a port of 0 or past 65535, a host with a slash, no port or no host was read, "
		      "or 65535 was not");
	}

	/* A SIBLING'S PREKEY, sec 579: kept when its carrier is its host and a
	 * member; the newest per host; a stranger's waits. */
	{
		uint8_t member[FZN_PUBKEY_LEN], other[FZN_PUBKEY_LEN], stranger[FZN_PUBKEY_LEN];
		uint8_t agree[FZN_PREKEY_LEN], pk[FZN_PREKEY_LEN_TOTAL], older[FZN_PREKEY_LEN_TOTAL];
		uint8_t newer[FZN_PREKEY_LEN_TOTAL], kept[FZN_PREKEY_LEN_TOTAL];
		uint8_t hosts[FZN_NODE_SIBLINGS_MAX][FZN_PUBKEY_LEN];
		size_t count = 0;

		key(member, 0x92);
		key(other, 0x94);
		key(stranger, 0x97);
		memset(agree, 0x5e, sizeof(agree));
		signing_as = 0x92;
		CHECK(fzn_prekey_issue(member, agree, 2000u, &SIGN, pk) == FZN_PREKEY_OK
		              && fzn_prekey_issue(member, agree, 1000u, &SIGN, older) == FZN_PREKEY_OK
		              && fzn_prekey_issue(member, agree, 3000u, &SIGN, newer) == FZN_PREKEY_OK,
		      "fixture: three of M's prekey records");
		CHECK(fzn_node_siblings_prekey(&store, member, kept) == FZN_NODE_SIBLINGS_BACKEND
		              && put(&nj, 0x92, pk, sizeof(pk))
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
		              && fzn_node_siblings_prekey(&store, member, kept) == FZN_NODE_SIBLINGS_OK
		              && memcmp(kept, pk, sizeof(pk)) == 0,
		      "a member's own prekey, carried in its stream, was not kept");
		signing_as = 0x94;
		CHECK(fzn_prekey_issue(other, agree, 2000u, &SIGN, kept) == FZN_PREKEY_OK
		              && put(&nj, 0x92, kept, sizeof(kept))
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
		              && fzn_node_siblings_prekey(&store, other, kept)
		                         == FZN_NODE_SIBLINGS_BACKEND,
		      "a prekey a member carried about another host was kept");
		signing_as = 0x97;
		CHECK(fzn_prekey_issue(stranger, agree, 2000u, &SIGN, kept) == FZN_PREKEY_OK
		              && put(&nj, 0x97, kept, sizeof(kept))
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && t.waiting >= 1u
		              && fzn_node_siblings_prekey(&store, stranger, kept)
		                         == FZN_NODE_SIBLINGS_BACKEND,
		      "a stranger's prekey did not wait for a chain");
		CHECK(put(&nj, 0x92, older, sizeof(older))
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
		              && fzn_node_siblings_prekey(&store, member, kept) == FZN_NODE_SIBLINGS_OK
		              && memcmp(kept, pk, sizeof(pk)) == 0
		              && put(&nj, 0x92, newer, sizeof(newer))
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
		              && fzn_node_siblings_prekey(&store, member, kept) == FZN_NODE_SIBLINGS_OK
		              && memcmp(kept, newer, sizeof(newer)) == 0,
		      "an older prekey replaced the newer, or a newer one did not");
		CHECK(fzn_node_siblings_list(&store, hosts, FZN_NODE_SIBLINGS_MAX, &count)
		                      == FZN_NODE_SIBLINGS_OK
		              && count == 1u && memcmp(hosts[0], member, FZN_PUBKEY_LEN) == 0,
		      "the siblings listed were not M alone");
	}

	/* A GRANT THAT MAY BE PASSED ON IS WALKED FIRST, sec 579: K joined
	 * through R with a delegable grant, and M, a sibling, paired K too. M's
	 * grant is indexed first; K's chain is still R's one hop. */
	{
		uint8_t k[FZN_PUBKEY_LEN], chain[FZN_CHAIN_MAX_HOPS][FZN_HOP_LEN];
		size_t n = 0;

		key(k, 0x96);
		signing_as = 0x92;
		CHECK(fzn_chain_mint(m, k, &cap, 100u, FZN_NO_EXPIRY, 0, &SIGN, hop) == FZN_CHAIN_OK
		              && put(&nj, 0x92, hop, sizeof(hop))
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK,
		      "fixture: M pairs K");
		signing_as = 0x91;
		CHECK(fzn_chain_mint(r, k, &cap, 100u, FZN_NO_EXPIRY, 1, &SIGN, hop) == FZN_CHAIN_OK
		              && put(&nj, 0x91, hop, sizeof(hop))
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK,
		      "fixture: R grants K a delegable grant, as a join is");
		CHECK(fzn_node_apply_chain(&ap, k, &cap, chain, &n) && n == 1u
		              && memcmp(chain[0], hop, FZN_HOP_LEN) == 0,
		      "K's chain was walked through a sibling's grant, not its own delegable one");
	}

	/* CLEARS FORGOTTEN, sec 549. The root sets c/x and clears it at 5000.
	 * Until the window has passed the clear stands against a late older
	 * set; once it has, the clear goes and the late set is taken. A set is
	 * never forgotten, and a clear in a row of the older shape starts its
	 * window when it is first found. A write's version is no lower than
	 * the clock. */
	{
		size_t forgot = 0, i;
		struct row *legacy = NULL;

		store.remove = mem_remove;
		clock_at = 5000u;
		CHECK(setting_by(&nj, 0x91, FZN_SCOPE_ESTATE, 0x91, 10u, "c/x", 1, "on")
		              && setting_by(&nj, 0x91, FZN_SCOPE_ESTATE, 0x91, 11u, "c/x", 0, NULL)
		              && setting_by(&nj, 0x91, FZN_SCOPE_ESTATE, 0x91, 10u, "c/y", 0, NULL)
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
		              && in_force(&ns, FZN_SCOPE_ESTATE, 0x91, "c/x", NULL,
		                          FZN_SETTING_RANK_HOST),
		      "fixture: the root sets c/x and clears it, and clears c/y, at 5000");
		for (i = 0; i < ROWS; i++)
			if (rows[i].used && rows[i].slot == FZN_PERSIST_SETTING
			    && holds(rows[i].bytes, rows[i].len, "c/y", 3u) && rows[i].len > 9u) {
				legacy = &rows[i];
				legacy->bytes[0] &= 0x7fu;
				memmove(legacy->bytes + 1u, legacy->bytes + 9u, legacy->len - 9u);
				legacy->len -= 8u;
			}
		CHECK(legacy != NULL, "fixture: c/y's clear rewritten in the older shape");
		clock_at = 6000u;
		CHECK(fzn_node_settings_forget_clears(&ns, 5000u, &forgot) == FZN_NODE_SETTINGS_OK
		              && setting_by(&nj, 0x91, FZN_SCOPE_ESTATE, 0x91, 9u, "c/x", 1, "late")
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
		              && in_force(&ns, FZN_SCOPE_ESTATE, 0x91, "c/x", NULL,
		                          FZN_SETTING_RANK_HOST),
		      "a clear inside the window was forgotten, and a late older set took the cell");
		CHECK(legacy->used && (legacy->bytes[0] & 0x80u) && legacy->len > 9u
		              && fzn_get_be64(legacy->bytes + 1u) == 6000u,
		      "a clear of the older shape did not start its window when first found");
		CHECK(fzn_node_settings_forget_clears(&ns, 5001u, &forgot) == FZN_NODE_SETTINGS_OK
		              && forgot >= 1u
		              && setting_by(&nj, 0x91, FZN_SCOPE_ESTATE, 0x91, 8u, "c/x", 1, "later")
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
		              && in_force(&ns, FZN_SCOPE_ESTATE, 0x91, "c/x", "later",
		                          FZN_SETTING_RANK_ROOT)
		              && legacy->used,
		      "a clear past the window stood, or the older-shaped one went before its window");
		CHECK(fzn_node_settings_forget_clears(&ns, UINT64_MAX, &forgot) == FZN_NODE_SETTINGS_OK
		              && !legacy->used
		              && in_force(&ns, FZN_SCOPE_ESTATE, 0x91, "c/x", "later",
		                          FZN_SETTING_RANK_ROOT)
		              && in_force(&ns, FZN_SCOPE_ESTATE, 0x91, "k", "v", FZN_SETTING_RANK_ROOT),
		      "a set was forgotten, or a clear past every window was not");
		memcpy(me.pubkey, r, FZN_PUBKEY_LEN);
		signing_as = 0x91;
		CHECK(fzn_node_settings_write(&ns, FZN_SCOPE_ESTATE, estate, (const uint8_t *)"c/w",
		                              3u, 1, (const uint8_t *)"1", 1u) == FZN_NODE_SETTINGS_OK
		              && said(&ns, FZN_ORIGIN_SAME_USER, "list setting")
		              && strstr(reply, ",c/w,root,6000,") != NULL,
		      "a write's version was below the clock");
		clock_at = 1000u;
	}

	/* A SETTING IN ANOTHER KEY'S STREAM: the root's object, carried as the
	 * admin's record, is judged by nobody's standing -- refused. */
	{
		uint8_t obj[FZN_SETTING_MAX];
		size_t len = 0;

		signing_as = 0x91;
		CHECK(fzn_setting_issue(r, &SIGN, FZN_SCOPE_ESTATE, estate, 1u, (const uint8_t *)"z",
		                        1u, 1, (const uint8_t *)"1", 1u, obj, &len)
		                      == FZN_SETTING_OK
		              && put(&nj, 0x93, obj, len) && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
		              && t.refused == 1u
		              && in_force(&ns, FZN_SCOPE_ESTATE, 0x91, "z", NULL, FZN_SETTING_RANK_HOST),
		      "a setting carried in another key's stream was applied");
	}
	/* AN ADMIN CHAIN THE INDEX FINDS AND THE STORE DOES NOT ADMIT: A, whose
	 * grant cannot be passed on, grants the admin capability to X. */
	{
		uint8_t x[FZN_PUBKEY_LEN];

		key(x, 0x95);
		signing_as = 0x93;
		CHECK(fzn_chain_mint(a, x, &admin_cap, 100u, FZN_NO_EXPIRY, 0, &SIGN, hop) == FZN_CHAIN_OK
		              && put(&nj, 0x93, hop, sizeof(hop))
		              && setting_by(&nj, 0x95, FZN_SCOPE_ESTATE, 0x91, 1u, "y", 1, "1")
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && t.refused == 1u
		              && in_force(&ns, FZN_SCOPE_ESTATE, 0x91, "y", NULL, FZN_SETTING_RANK_HOST),
		      "a chain under the admin capability that does not verify ranked as an admin's");
	}
	/* RECONCILED FROM NOTHING, sec 550: every object this node holds, by
	 * class, handed one at a time to a node that holds none -- a fresh
	 * apply context over an emptied store -- until a pass changes nothing.
	 * Every class's digest is then the source's, order of arrival
	 * notwithstanding; and a grant with one byte changed is refused and
	 * changes nothing. */
	{
		static uint8_t objects[128][1024];
		static size_t lens[128];
		static struct row saved[ROWS];
		static fzn_node_apply_t ap2;
		static fzn_node_settings_t ns2;
		static fzn_revocation_t rev_entries2[8];
		static fzn_revocation_admin_t admins2[4];
		uint8_t want[FZN_HOLDINGS_CLASSES][FZN_HOLDINGS_ID_LEN], got[FZN_HOLDINGS_ID_LEN];
		size_t want_count[FZN_HOLDINGS_CLASSES], got_count = 0, n = 0, i, pass, c;
		fzn_revocation_store_t revs2;
		struct snap s = { objects, lens, 128u, 0u };
		int ok = 1, same = 0;
		fzn_node_apply_outcome_t forged;

		/* THIS ESTATE'S STATE ONLY: the roster and succession rows an
		 * earlier case left in the shared store are another root's. */
		memcpy(saved, rows, sizeof(rows));
		for (i = 0; i < ROWS; i++)
			if (rows[i].used
			    && (rows[i].slot == FZN_PERSIST_ROSTER || rows[i].slot == FZN_PERSIST_SUCCESSION))
				memset(&rows[i], 0, sizeof(rows[i]));
		for (c = 0; c < FZN_HOLDINGS_CLASSES; c++)
			ok = ok
			     && fzn_holdings_digest(&store, &HASH, (fzn_holdings_class_t)c, want[c],
			                            &want_count[c]) == FZN_HOLDINGS_OK
			     && fzn_holdings_each(&store, &HASH, (fzn_holdings_class_t)c, snap_one, &s,
			                          NULL) == FZN_HOLDINGS_OK;
		n = s.n;
		CHECK(ok && n < 128u && want_count[FZN_HOLDINGS_GRANTS] >= 2u
		              && want_count[FZN_HOLDINGS_SETTINGS] >= 4u,
		      "fixture: this node's grants and settings, digested and taken out");
		memset(rows, 0, sizeof(rows));
		memset(&ap2, 0, sizeof(ap2));
		CHECK(fzn_revocation_store_init(&revs2, rev_entries2, 8) == FZN_CHAIN_OK
		              && fzn_revocation_store_set_quorum(&revs2, 1u, &admin_cap, admins2, 4u)
		                         == FZN_CHAIN_OK,
		      "fixture: a node that holds nothing");
		ap2.journal = &nj;
		ap2.revocations = &revs2;
		ap2.store = &store;
		ap2.root = r;
		ap2.capability = &cap;
		ap2.admin_capability = &admin_cap;
		ap2.sign = &SIGN;
		ap2.hash = &HASH;
		ap2.settings = &ns2;
		ap2.roots = ap.roots;
		ap2.roster = ap.roster;
		ap2.successions = ap.successions;
		ap2.now = clock_now;
		ns2 = ns;
		ns2.apply = &ap2;
		/* THE LAST FIRST, so a setting arrives before the grant that ranks
		 * its setter, and waits for it. */
		for (pass = 0; pass < 8u && !same; pass++) {
			for (i = n; i-- > 0u;)
				(void)fzn_node_apply_object(&ap2, objects[i], lens[i], &t);
			same = 1;
			for (c = 0; c < FZN_HOLDINGS_CLASSES; c++)
				same = same
				       && fzn_holdings_digest(&store, &HASH, (fzn_holdings_class_t)c, got,
				                              &got_count) == FZN_HOLDINGS_OK
				       && got_count == want_count[c] && memcmp(got, want[c], sizeof(got)) == 0;
		}
		CHECK(same && pass > 1u,
		      "a node holding nothing did not come to every class's digest by objects alone");
		memcpy(objects[n], objects[0], lens[0]);
		objects[n][lens[0] - 1u] ^= 1u;
		forged = fzn_node_apply_object(&ap2, objects[n], lens[0], &t);
		CHECK(forged == FZN_NODE_APPLY_REFUSED
		              && fzn_holdings_digest(&store, &HASH, FZN_HOLDINGS_GRANTS, got, &got_count)
		                         == FZN_HOLDINGS_OK
		              && memcmp(got, want[FZN_HOLDINGS_GRANTS], sizeof(got)) == 0,
		      "an object with a byte changed was taken, or changed the digest");
		memcpy(rows, saved, sizeof(rows));
	}
	/* A ROW UNDER ANOTHER CELL'S PLACE is not that cell's: the estate's
	 * rule copied over the root's row for the member's cell, which then
	 * falls to the member's own value. */
	{
		struct row *from = NULL, *to = NULL;
		size_t i;

		for (i = 0; i < ROWS; i++) {
			if (!rows[i].used || rows[i].slot != FZN_PERSIST_SETTING || rows[i].len < 2u
			    || (rows[i].bytes[0] & 0x7fu) != (uint8_t)FZN_SETTING_RANK_ROOT)
				continue;
			if (holds(rows[i].bytes, rows[i].len, "retention/a", 11u))
				from = &rows[i];
			else if (holds(rows[i].bytes, rows[i].len, "net/mtu", 7u))
				to = &rows[i];
		}
		CHECK(from && to, "fixture: the root's rows for the estate's rule and the member's cell");
		if (from && to) {
			memcpy(to->bytes, from->bytes, from->len);
			to->len = from->len;
			CHECK(in_force(&ns, FZN_SCOPE_HOST, 0x92, "net/mtu", "1600", FZN_SETTING_RANK_HOST),
			      "a row copied under another cell's place answered for that cell");
		}
	}
	/* UNDER THE CUT, sec 706: member W sets cut/a and then cut/b, both
	 * kept; R revokes W with the cut at cut/a's record. cut/a still stands
	 * and cut/b, kept before the vote arrived, stands no more. */
	{
		static fzn_act_log_ops_t acts;
		uint8_t w[FZN_PUBKEY_LEN], cut[FZN_RECORD_ID_LEN], vote[FZN_REVOCATION_LEN];

		key(w, 0x96);
		fzn_node_journal_acts(&nj, &acts);
		signing_as = 0x91;
		CHECK(fzn_revocation_store_set_acts(&revs, &acts) == FZN_CHAIN_OK
		              && fzn_chain_mint(r, w, &cap, 100u, FZN_NO_EXPIRY, 0, &SIGN, hop)
		                         == FZN_CHAIN_OK
		              && put(&nj, 0x91, hop, sizeof(hop))
		              && setting_by(&nj, 0x96, FZN_SCOPE_HOST, 0x96, 1u, "cut/a", 1, "1")
		              && fzn_node_journal_head(&nj, w, cut)
		              && setting_by(&nj, 0x96, FZN_SCOPE_HOST, 0x96, 1u, "cut/b", 1, "2")
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && t.refused == 0u,
		      "fixture: R grants W, which sets cut/a and then cut/b");
		CHECK(in_force(&ns, FZN_SCOPE_HOST, 0x96, "cut/a", "1", FZN_SETTING_RANK_HOST)
		              && in_force(&ns, FZN_SCOPE_HOST, 0x96, "cut/b", "2", FZN_SETTING_RANK_HOST),
		      "W's two settings were not in force before its revocation");
		signing_as = 0x91;
		CHECK(fzn_revocation_issue(r, &cap, w, 2000u, 0u, cut, &SIGN, vote) == FZN_CHAIN_OK
		              && put(&nj, 0x91, vote, sizeof(vote))
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && t.refused == 0u,
		      "fixture: R revokes W with the cut at cut/a");
		CHECK(in_force(&ns, FZN_SCOPE_HOST, 0x96, "cut/a", "1", FZN_SETTING_RANK_HOST),
		      "W's setting before its cut stands no more");
		CHECK(in_force(&ns, FZN_SCOPE_HOST, 0x96, "cut/b", NULL, FZN_SETTING_RANK_HOST),
		      "W's setting past its cut, kept before the vote arrived, still stands");
		CHECK(fzn_revocation_store_set_acts(&revs, NULL) == FZN_CHAIN_OK,
		      "fixture: the acts taken back from the store");
	}

	/* A RANK ITS SETTER STATES, sec 728: filed there once this node can
	 * confirm the setter held it, and parked until then -- never filed at
	 * what this node knew of the setter on arrival, never refused for it,
	 * and never holding the setter's stream.
	 * - S, a member, states admin on the estate's cell: parked, and once R
	 *   makes S an admin, taken at admin.
	 * - T, an admin, states root on the estate's cell, which no root set
	 *   says T ever was: parked; and T's next setting, behind it in T's
	 *   stream, is taken -- a device that was its own root before it
	 *   joined stopped its stream that way.
	 * - U, a member that was its own root before it joined, states root on
	 *   its own host cell: filed at the host's own rank, which is all its
	 *   own cell needs. */
	{
		uint8_t s_key[FZN_PUBKEY_LEN], t_key[FZN_PUBKEY_LEN], u_key[FZN_PUBKEY_LEN];

		key(s_key, 0xa6);
		key(t_key, 0xa7);
		key(u_key, 0xa8);
		signing_as = 0x91;
		CHECK(fzn_chain_mint(r, s_key, &cap, 100u, FZN_NO_EXPIRY, 0, &SIGN, hop) == FZN_CHAIN_OK
		              && put(&nj, 0x91, hop, sizeof(hop))
		              && fzn_chain_mint(r, t_key, &admin_cap, 100u, FZN_NO_EXPIRY, 0, &SIGN, hop)
		                         == FZN_CHAIN_OK
		              && put(&nj, 0x91, hop, sizeof(hop))
		              && fzn_chain_mint(r, u_key, &cap, 100u, FZN_NO_EXPIRY, 0, &SIGN, hop)
		                         == FZN_CHAIN_OK
		              && put(&nj, 0x91, hop, sizeof(hop))
		              && ranked_by(&nj, 0xa6, FZN_SCOPE_ESTATE, 0x91, 1u, "rank/s", "1",
		                           FZN_SETTING_RANK_ADMIN)
		              && ranked_by(&nj, 0xa7, FZN_SCOPE_ESTATE, 0x91, 1u, "rank/u", "1",
		                           FZN_SETTING_RANK_ROOT)
		              && ranked_by(&nj, 0xa7, FZN_SCOPE_HOST, 0xa7, 2u, "rank/v", "1",
		                           FZN_SETTING_RANK_HOST)
		              && ranked_by(&nj, 0xa8, FZN_SCOPE_HOST, 0xa8, 1u, "rank/w", "1",
		                           FZN_SETTING_RANK_ROOT)
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK,
		      "fixture: S stating admin, T root and then host, U root on its own cell");
		CHECK(in_force(&ns, FZN_SCOPE_ESTATE, 0x91, "rank/s", NULL, FZN_SETTING_RANK_HOST),
		      "a member's setting stating admin was taken before the member was one");
		CHECK(in_force(&ns, FZN_SCOPE_ESTATE, 0x91, "rank/u", NULL, FZN_SETTING_RANK_HOST),
		      "a setting stating a root's rank, by no root, was taken");
		CHECK(in_force(&ns, FZN_SCOPE_HOST, 0xa7, "rank/v", "1", FZN_SETTING_RANK_HOST),
		      "a setting behind one stating a rank never held was held up by it");
		CHECK(in_force(&ns, FZN_SCOPE_HOST, 0xa8, "rank/w", "1", FZN_SETTING_RANK_HOST),
		      "a former root's setting on its own host cell was not filed at the host's rank");
		signing_as = 0x91;
		CHECK(fzn_chain_mint(r, s_key, &admin_cap, 100u, FZN_NO_EXPIRY, 0, &SIGN, hop)
		                      == FZN_CHAIN_OK
		              && put(&nj, 0x91, hop, sizeof(hop))
		              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
		              && in_force(&ns, FZN_SCOPE_ESTATE, 0x91, "rank/s", "1",
		                          FZN_SETTING_RANK_ADMIN),
		      "the setting stating admin was not taken at admin once its setter was one");
	}
	fzn_node_journal_close(&nj);
}

/* Plant `n` bytes as a row of `slot` under a subject made from `seed`. */
static void plant(fzn_persist_slot_t slot, uint8_t seed, const uint8_t *bytes, size_t n)
{
	uint8_t subject[FZN_PUBKEY_LEN];

	memset(subject, seed, sizeof(subject));
	(void)mem_save(NULL, slot, subject, bytes, n);
}

/* A hop-shaped object: the right version, tag and length, `fill` behind. */
static void fake_hop(uint8_t out[FZN_HOP_LEN], uint8_t fill)
{
	memset(out, fill, FZN_HOP_LEN);
	out[0] = FZN_SIGNED_VERSION;
	out[1] = FZN_OBJECT_HOP;
}

/* A CLASS PAST THE OLD ROOM, sec 970: 5000 grants, made up from their row's
 * number as the store loads them, walked rather than listed. */
#define WIDE_ROWS 5000u

static size_t wide_loads;
static uint64_t wide_at;

static uint64_t wide_stamp(void *ctx, fzn_persist_slot_t slot)
{
	(void)ctx;
	(void)slot;
	return wide_at;
}

static int wide_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                     size_t cap, size_t *len)
{
	(void)ctx;
	wide_loads++;
	if (slot != FZN_PERSIST_GRANT || cap < FZN_HOP_LEN)
		return 0;
	fake_hop(out, 0x44);
	memcpy(out + 8, subject, 4);
	*len = FZN_HOP_LEN;
	return 1;
}

static int wide_each(void *ctx, fzn_persist_slot_t slot,
                     int (*fn)(void *arg, const uint8_t subject[FZN_PUBKEY_LEN]), void *arg)
{
	uint8_t subject[FZN_PUBKEY_LEN];
	size_t i;

	(void)ctx;
	for (i = 0; slot == FZN_PERSIST_GRANT && i < WIDE_ROWS; i++) {
		memset(subject, 0, sizeof(subject));
		fzn_put_be32(subject, (uint32_t)(i * 2654435761u));
		if (!fn(arg, subject))
			break;
	}
	return 1;
}

static void test_holdings_past_the_old_room(void)
{
	fzn_persist_ops_t store;
	uint8_t (*ids)[FZN_HOLDINGS_ID_LEN] = NULL, d[FZN_HOLDINGS_ID_LEN];
	size_t room = 0, n = 0, n_digest = 0, i;
	int ascending = 1;

	memset(&store, 0, sizeof(store));
	store.load = wide_load;
	store.each = wide_each;
	CHECK(fzn_holdings_digest(&store, &HASH, FZN_HOLDINGS_GRANTS, d, &n_digest)
	                      == FZN_HOLDINGS_OK
	              && n_digest == WIDE_ROWS,
	      "a class of 5000 grants was not digested whole");
	CHECK(fzn_holdings_ids_all(&store, &HASH, FZN_HOLDINGS_GRANTS, &ids, &room, &n)
	                      == FZN_HOLDINGS_OK
	              && n == WIDE_ROWS && room >= n,
	      "a class of 5000 grants was not listed whole");
	for (i = 1; ids && i < n; i++)
		ascending &= memcmp(ids[i - 1u], ids[i], FZN_HOLDINGS_ID_LEN) < 0;
	CHECK(ascending && n && fzn_holdings_among((const uint8_t(*)[FZN_HOLDINGS_ID_LEN])ids, n,
	                                           ids[n - 1u]),
	      "5000 ids were not ascending, or the last not found");
	free(ids);
}

/* A CLASS KEPT WHILE ITS SLOT STANDS, sec 971: a second digest and a listing
 * load nothing, a stamp moved loads it again, and a store that cannot say
 * is read each time. */
static void test_holdings_kept_while_the_slot_stands(void)
{
	fzn_persist_ops_t store;
	uint8_t (*ids)[FZN_HOLDINGS_ID_LEN] = NULL, d1[FZN_HOLDINGS_ID_LEN], d2[FZN_HOLDINGS_ID_LEN];
	size_t room = 0, n = 0, loads;

	memset(&store, 0, sizeof(store));
	store.load = wide_load;
	store.each = wide_each;
	store.stamp = wide_stamp;
	wide_at = 7u;
	wide_loads = 0;
	CHECK(fzn_holdings_digest(&store, &HASH, FZN_HOLDINGS_GRANTS, d1, &n) == FZN_HOLDINGS_OK
	              && n == WIDE_ROWS && wide_loads == WIDE_ROWS,
	      "fixture: the first digest read the class");
	loads = wide_loads;
	CHECK(fzn_holdings_digest(&store, &HASH, FZN_HOLDINGS_GRANTS, d2, &n) == FZN_HOLDINGS_OK
	              && n == WIDE_ROWS && memcmp(d1, d2, sizeof(d1)) == 0
	              && fzn_holdings_ids_all(&store, &HASH, FZN_HOLDINGS_GRANTS, &ids, &room, &n)
	                         == FZN_HOLDINGS_OK
	              && n == WIDE_ROWS && wide_loads == loads,
	      "a digest and a listing of a class whose slot stood read it again");
	wide_at = 8u;
	CHECK(fzn_holdings_digest(&store, &HASH, FZN_HOLDINGS_GRANTS, d2, &n) == FZN_HOLDINGS_OK
	              && memcmp(d1, d2, sizeof(d1)) == 0 && wide_loads == loads + WIDE_ROWS,
	      "a stamp moved did not read the class again");
	wide_at = 0;
	loads = wide_loads;
	CHECK(fzn_holdings_digest(&store, &HASH, FZN_HOLDINGS_GRANTS, d2, &n) == FZN_HOLDINGS_OK
	              && fzn_holdings_digest(&store, &HASH, FZN_HOLDINGS_GRANTS, d2, &n)
	                         == FZN_HOLDINGS_OK
	              && wide_loads == loads + 2u * WIDE_ROWS,
	      "a store that cannot say was not read each time");
	free(ids);
}

/* HOLDINGS, sec 550: a class is the rows of its slot that hold its object.
 * Three grants planted in one order and then in another give one digest; a
 * row of another tag or length is passed over; a different set gives a
 * different digest; the ids come back ascending and are found; a setting
 * row of either shape reads past its head. */
static void test_holdings(void)
{
	fzn_persist_ops_t store = { 0 };
	uint8_t hops[3][FZN_HOP_LEN], bad[FZN_HOP_LEN], d1[FZN_HOLDINGS_ID_LEN];
	uint8_t d2[FZN_HOLDINGS_ID_LEN], d3[FZN_HOLDINGS_ID_LEN], ids[8][FZN_HOLDINGS_ID_LEN];
	uint8_t setting[1u + 8u + 4u], old_shape[1u + 4u];
	size_t n1 = 0, n2 = 0, n = 0, i;
	int ascending = 1, found = 1;

	store.load = mem_load;
	store.save = mem_save;
	store.list = mem_list;
	memset(rows, 0, sizeof(rows));
	for (i = 0; i < 3u; i++)
		fake_hop(hops[i], (uint8_t)(0x10u + i));
	fake_hop(bad, 0x20);
	bad[1] = FZN_OBJECT_REVOCATION;
	for (i = 0; i < 3u; i++)
		plant(FZN_PERSIST_GRANT, (uint8_t)(1u + i), hops[i], FZN_HOP_LEN);
	plant(FZN_PERSIST_GRANT, 9u, bad, FZN_HOP_LEN);
	plant(FZN_PERSIST_GRANT, 10u, hops[0], FZN_HOP_LEN - 1u);
	CHECK(fzn_holdings_digest(&store, &HASH, FZN_HOLDINGS_GRANTS, d1, &n1) == FZN_HOLDINGS_OK
	              && n1 == 3u,
	      "the grants class was not the three grants alone");
	memset(rows, 0, sizeof(rows));
	plant(FZN_PERSIST_GRANT, 7u, hops[2], FZN_HOP_LEN);
	plant(FZN_PERSIST_GRANT, 5u, hops[0], FZN_HOP_LEN);
	plant(FZN_PERSIST_GRANT, 6u, hops[1], FZN_HOP_LEN);
	CHECK(fzn_holdings_digest(&store, &HASH, FZN_HOLDINGS_GRANTS, d2, &n2) == FZN_HOLDINGS_OK
	              && n2 == 3u && memcmp(d1, d2, sizeof(d1)) == 0,
	      "the same grants in another order gave another digest");
	CHECK(fzn_holdings_ids(&store, &HASH, FZN_HOLDINGS_GRANTS, ids, 8u, &n) == FZN_HOLDINGS_OK
	              && n == 3u,
	      "the grants' ids were not listed");
	for (i = 1; i < n; i++)
		ascending &= memcmp(ids[i - 1u], ids[i], FZN_HOLDINGS_ID_LEN) < 0;
	for (i = 0; i < n; i++)
		found &= fzn_holdings_among((const uint8_t(*)[FZN_HOLDINGS_ID_LEN])ids, n, ids[i]);
	CHECK(ascending && found
	              && !fzn_holdings_among((const uint8_t(*)[FZN_HOLDINGS_ID_LEN])ids, n, d1)
	              && fzn_holdings_ids(&store, &HASH, FZN_HOLDINGS_GRANTS, ids, 2u, &n)
	                         == FZN_HOLDINGS_FULL,
	      "the ids were not ascending and found, or a short list was not FULL");
	plant(FZN_PERSIST_GRANT, 8u, bad, FZN_HOP_LEN);
	bad[1] = FZN_OBJECT_HOP;
	plant(FZN_PERSIST_GRANT, 8u, bad, FZN_HOP_LEN);
	CHECK(fzn_holdings_digest(&store, &HASH, FZN_HOLDINGS_GRANTS, d3, &n) == FZN_HOLDINGS_OK
	              && n == 4u && memcmp(d3, d1, sizeof(d1)) != 0,
	      "a fourth grant left the digest as it was");
	/* SETTINGS: a stamped row and one of the older shape, each read past
	 * its head; the object itself is the same four bytes. */
	setting[0] = 0x80u | (uint8_t)FZN_SETTING_RANK_ROOT;
	memset(setting + 1, 0, 8);
	setting[9] = FZN_SIGNED_VERSION;
	setting[10] = FZN_OBJECT_SETTING;
	setting[11] = 0x41;
	setting[12] = 0x42;
	old_shape[0] = (uint8_t)FZN_SETTING_RANK_ROOT;
	memcpy(old_shape + 1, setting + 9, 4);
	plant(FZN_PERSIST_SETTING, 1u, setting, sizeof(setting));
	CHECK(fzn_holdings_digest(&store, &HASH, FZN_HOLDINGS_SETTINGS, d1, &n1) == FZN_HOLDINGS_OK
	              && n1 == 1u,
	      "a stamped setting row was not read");
	memset(rows, 0, sizeof(rows));
	plant(FZN_PERSIST_SETTING, 1u, old_shape, sizeof(old_shape));
	CHECK(fzn_holdings_digest(&store, &HASH, FZN_HOLDINGS_SETTINGS, d2, &n2) == FZN_HOLDINGS_OK
	              && n2 == 1u && memcmp(d1, d2, sizeof(d1)) == 0,
	      "a setting row of the older shape was read as another object");
	memset(rows, 0, sizeof(rows));
}

/* A CAPABILITY HELD, sec 567: a root holds it; a key granted it by a root,
 * its grant applied from the journal, holds it while the grant stands; a
 * stranger, a key granted another capability, and one whose grant has
 * expired do not. */
static void test_a_capability_held(void)
{
	static fzn_node_journal_t nj;
	static fzn_revocation_t rev_entries[8];
	static fzn_node_apply_t ap;
	fzn_revocation_store_t revs;
	fzn_persist_ops_t store = { 0 };
	fzn_node_apply_tally_t t;
	fzn_cap_id_t cap, retention;
	uint8_t r[FZN_PUBKEY_LEN], m[FZN_PUBKEY_LEN], o[FZN_PUBKEY_LEN], e[FZN_PUBKEY_LEN];
	uint8_t s[FZN_PUBKEY_LEN], hop[FZN_HOP_LEN];

	store.load = mem_load;
	store.save = mem_save;
	store.list = mem_list;
	memset(&cap, 0x71, sizeof(cap));
	memset(&retention, 0x72, sizeof(retention));
	key(r, 0xa1);
	key(m, 0xa2);
	key(o, 0xa3);
	key(e, 0xa4);
	key(s, 0xa5);
	CHECK(fzn_node_journal_init(&nj, dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	              && fzn_revocation_store_init(&revs, rev_entries, 8) == FZN_CHAIN_OK,
	      "fixture: a journal and a revocation store");
	memset(&ap, 0, sizeof(ap));
	ap.journal = &nj;
	ap.revocations = &revs;
	ap.store = &store;
	ap.root = r;
	ap.capability = &cap;
	ap.sign = &SIGN;
	ap.hash = &HASH;
	ap.now = clock_now;
	clock_at = 1000u;
	signing_as = 0xa1;
	CHECK(fzn_chain_mint(r, m, &retention, 100u, FZN_NO_EXPIRY, 0, &SIGN, hop) == FZN_CHAIN_OK
	              && put(&nj, 0xa1, hop, sizeof(hop))
	              && fzn_chain_mint(r, o, &cap, 100u, FZN_NO_EXPIRY, 0, &SIGN, hop)
	                         == FZN_CHAIN_OK
	              && put(&nj, 0xa1, hop, sizeof(hop))
	              && fzn_chain_mint(r, e, &retention, 100u, 500u, 0, &SIGN, hop) == FZN_CHAIN_OK
	              && put(&nj, 0xa1, hop, sizeof(hop)),
	      "fixture: R grants M the capability, O another, and E the capability until 500");
	CHECK(fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && t.grants == 3u,
	      "fixture: the three grants applied");
	CHECK(fzn_node_apply_holds(&ap, r, &retention) && fzn_node_apply_holds(&ap, m, &retention),
	      "the root, or the key it granted the capability, does not hold it");
	CHECK(!fzn_node_apply_holds(&ap, s, &retention) && !fzn_node_apply_holds(&ap, o, &retention)
	              && fzn_node_apply_holds(&ap, o, &cap),
	      "a stranger, or a key granted another capability, holds it");
	CHECK(!fzn_node_apply_holds(&ap, e, &retention),
	      "a key whose grant expired at 500 holds it at 1000");
	clock_at = 400u;
	CHECK(fzn_node_apply_holds(&ap, e, &retention), "and before 500 it does not hold it");

	/* A ROOT REMOVED, sec 1758, holds what its grants say and no more: S, a
	 * root with no grant, and O, a root that is a member too. */
	{
		static fzn_node_roots_t roots;
		static const uint8_t last[FZN_ROOT_ACT_ID_LEN] = { 7u };
		uint8_t shown[1][FZN_HOP_LEN];
		uint8_t hops[FZN_CHAIN_MAX_HOPS][FZN_HOP_LEN];
		fzn_setting_rank_t rank = FZN_SETTING_RANK_HOST;
		size_t n = 9u;

		CHECK(fzn_node_roots_init(&roots, r, &SIGN, &HASH) == FZN_NODE_ROOTS_OK
		              && fzn_node_roots_change(&roots, &store, r, &SIGN, 0, s, NULL) == FZN_NODE_ROOTS_OK
		              && fzn_node_roots_change(&roots, &store, r, &SIGN, 0, o, NULL) == FZN_NODE_ROOTS_OK,
		      "fixture: S and O made roots");
		ap.roots = &roots;
		CHECK(fzn_node_apply_holds(&ap, s, &cap) && fzn_node_apply_holds(&ap, s, &retention)
		              && fzn_node_apply_rank(&ap, s, FZN_SCOPE_ESTATE, r, &rank) == 1
		              && rank == FZN_SETTING_RANK_ROOT,
		      "a root added holds nothing, or ranks below one");
		signing_as = 0xa5;
		CHECK(fzn_chain_mint(s, e, &cap, 100u, FZN_NO_EXPIRY, 0, &SIGN, shown[0]) == FZN_CHAIN_OK
		              && fzn_node_apply_proves(&ap, e, (const uint8_t (*)[FZN_HOP_LEN])shown, 1u, &cap)
		              && !fzn_node_apply_proves(&ap, o, (const uint8_t (*)[FZN_HOP_LEN])shown, 1u, &cap)
		              && !fzn_node_apply_proves(&ap, e, (const uint8_t (*)[FZN_HOP_LEN])shown, 1u, &retention),
		      "a root's grant that is shown does not hold, or holds for another key or capability");
		signing_as = 0xa1;
		CHECK(fzn_node_roots_change(&roots, &store, r, &SIGN, 1, s, last) == FZN_NODE_ROOTS_OK
		              && fzn_node_roots_change(&roots, &store, r, &SIGN, 1, o, last)
		                         == FZN_NODE_ROOTS_OK,
		      "fixture: both removed, their acts kept to the last");
		/* NOR DOES WHAT IT GRANTS SINCE let anybody in who shows it, sec 2380. */
		CHECK(!fzn_node_apply_proves(&ap, e, (const uint8_t (*)[FZN_HOP_LEN])shown, 1u, &cap),
		      "a grant by a root, made after it was taken out, is shown and holds");
		CHECK(!fzn_node_apply_holds(&ap, s, &cap) && !fzn_node_apply_holds(&ap, s, &retention)
		              && fzn_node_apply_rank(&ap, s, FZN_SCOPE_HOST, s, &rank) == 0
		              && !fzn_node_apply_chain_now(&ap, s, &cap, hops, &n),
		      "a removed root is still one of the estate's");
		CHECK(fzn_node_apply_chain(&ap, s, &cap, hops, &n) && n == 0u,
		      "what a removed root signed while it stood is judged as no root's");
		CHECK(fzn_node_apply_holds(&ap, o, &cap) && !fzn_node_apply_holds(&ap, o, &retention)
		              && fzn_node_apply_rank(&ap, o, FZN_SCOPE_HOST, o, &rank) == 1
		              && rank == FZN_SETTING_RANK_HOST
		              && fzn_node_apply_rank(&ap, o, FZN_SCOPE_ESTATE, r, &rank) != 1,
		      "a removed root that is a member is not what its grant says, or is more");
	}
}

/* THE SETTINGS AT THOUSANDS, sec 704: 3000 cells set by the root and 300
 * clears, in a store that walks. Past 1024 rows the walk once failed, the
 * routing manifest came out empty, and clears were never forgotten again.
 * Forgetting 300 takes two of the walk's batches of 256. */
#define MANY_ROWS 3400u
/* THE ESTATE'S WORD, sec 1606, for the siblings' test: two named. */
static uint8_t estate_gone[FZN_PUBKEY_LEN], estate_gone_too[FZN_PUBKEY_LEN];

static int estate_says(void *ctx, const uint8_t host[FZN_PUBKEY_LEN])
{
	(void)ctx;
	return memcmp(host, estate_gone, FZN_PUBKEY_LEN) == 0
	       || memcmp(host, estate_gone_too, FZN_PUBKEY_LEN) == 0;
}

/* KEYED BY SLOT AND SUBJECT, as every backend is: the siblings' unlinked
 * marks (sec 1595) share their hosts' subjects with the prekeys. */
static struct {
	fzn_persist_slot_t slot;
	uint8_t subject[FZN_PUBKEY_LEN];
	uint8_t bytes[FZN_SETTING_MAX + 32u];
	size_t len;
	int used;
} many_rows[MANY_ROWS];

static int many_find(fzn_persist_slot_t slot, const uint8_t *subject, int make)
{
	size_t i, free_one = MANY_ROWS;

	for (i = 0; i < MANY_ROWS; i++) {
		if (!many_rows[i].used) {
			if (free_one == MANY_ROWS)
				free_one = i;
			continue;
		}
		if (many_rows[i].slot == slot && memcmp(many_rows[i].subject, subject, FZN_PUBKEY_LEN) == 0)
			return (int)i;
	}
	if (!make || free_one == MANY_ROWS)
		return -1;
	many_rows[free_one].used = 1;
	many_rows[free_one].slot = slot;
	memcpy(many_rows[free_one].subject, subject, FZN_PUBKEY_LEN);
	return (int)free_one;
}

static int many_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                     size_t cap, size_t *len)
{
	int i = many_find(slot, subject, 0);

	(void)ctx;
	if (i < 0 || many_rows[i].len > cap)
		return 0;
	memcpy(out, many_rows[i].bytes, many_rows[i].len);
	*len = many_rows[i].len;
	return 1;
}

static int many_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                     const uint8_t *bytes, size_t len)
{
	int i;

	(void)ctx;
	if (len > sizeof(many_rows[0].bytes))
		return 0;
	i = many_find(slot, subject, 1);
	if (i < 0)
		return 0;
	memcpy(many_rows[i].bytes, bytes, len);
	many_rows[i].len = len;
	return 1;
}

static int many_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	int i = many_find(slot, subject, 0);

	(void)ctx;
	if (i >= 0)
		many_rows[i].used = 0;
	return 1;
}

static int many_each(void *ctx, fzn_persist_slot_t slot,
                     int (*fn)(void *arg, const uint8_t subject[FZN_PUBKEY_LEN]), void *arg)
{
	size_t i;

	(void)ctx;
	for (i = 0; i < MANY_ROWS; i++)
		if (many_rows[i].used && many_rows[i].slot == slot && !fn(arg, many_rows[i].subject))
			break;
	return 1;
}

static void test_settings_at_thousands(void)
{
	static fzn_node_settings_t ns;
	fzn_persist_ops_t store;
	uint8_t who[FZN_PUBKEY_LEN], subject[FZN_SUBJECT_LEN], obj[FZN_SETTING_MAX];
	char k[16];
	size_t i, len = 0, learned = 0, forgot = 0, held = 0;

	memset(many_rows, 0, sizeof(many_rows));
	memset(&store, 0, sizeof(store));
	store.load = many_load;
	store.save = many_save;
	store.remove = many_remove;
	store.each = many_each;
	key(who, 0x91);
	key(subject, 0x91);
	memset(&ns, 0, sizeof(ns));
	ns.store = &store;
	ns.hash = &HASH;
	ns.verify = &SIGN;
	ns.estate = subject;
	ns.now = clock_now;
	clock_at = 1000u;
	signing_as = 0x91;
	for (i = 0; i < 3300u; i++) {
		int set = i < 3000u;

		snprintf(k, sizeof(k), "%s/%04zu", set ? "t" : "c", i);
		if (fzn_setting_issue(who, &SIGN, FZN_SCOPE_ESTATE, subject, 1u, (const uint8_t *)k,
		                      strlen(k), set, set ? (const uint8_t *)"v" : NULL, set ? 1u : 0u,
		                      obj, &len) == FZN_SETTING_OK
		    && fzn_node_settings_learn(&ns, obj, len, FZN_SETTING_RANK_ROOT)
		               == FZN_NODE_SETTINGS_OK)
			learned++;
	}
	CHECK(learned == 3300u, "fixture: 3000 settings and 300 clears learned");
	values_seen = 0;
	CHECK(fzn_node_settings_each(&ns, count_value, NULL) == FZN_NODE_SETTINGS_OK
	              && values_seen == 3000u,
	      "the settings past 1024 rows were not all walked");
	clock_at = 5000u;
	CHECK(fzn_node_settings_forget_clears(&ns, 2000u, &forgot) == FZN_NODE_SETTINGS_OK
	              && forgot == 300u,
	      "300 clears past their window were not all forgotten");
	for (i = 0; i < MANY_ROWS; i++)
		held += (size_t)many_rows[i].used;
	CHECK(held == 3000u, "what is left is not the 3000 set cells");
	clock_at = 1000u;
}

static fzn_setting_rank_t belongs_at;
static size_t belongs_asked;
static int belongs_stay;
static fzn_setting_rank_t belongs(void *ctx, const fzn_setting_t *s, const uint8_t act[FZN_SUBJECT_LEN], fzn_setting_rank_t rank)
{
	(void)ctx;
	(void)s;
	(void)act;
	belongs_asked++;
	return belongs_stay ? rank : belongs_at;
}

static size_t many_held(void)
{
	size_t i, n = 0;

	for (i = 0; i < MANY_ROWS; i++)
		n += (size_t)many_rows[i].used;
	return n;
}

/* ONE KEY'S WORDS FOR A CELL, sec 2257: the newest counts, whatever rank it held as it gave
 * each -- a host that was its own root before it joined went back to the name it had then,
 * the moment it was put in charge. */
static void test_one_setters_words_at_two_ranks(void)
{
	static fzn_node_settings_t ns;
	static uint8_t kept[FZN_SETTING_MAX + 64u];
	fzn_persist_ops_t store;
	uint8_t who[FZN_PUBKEY_LEN], other[FZN_PUBKEY_LEN], first[FZN_SETTING_MAX], second[FZN_SETTING_MAX], theirs[FZN_SETTING_MAX];
	uint8_t row[FZN_PUBKEY_LEN];
	size_t first_len = 0, second_len = 0, their_len = 0, kept_len = 0, moved = 9u, i;

	memset(many_rows, 0, sizeof(many_rows));
	memset(&store, 0, sizeof(store));
	store.load = many_load;
	store.save = many_save;
	store.remove = many_remove;
	store.each = many_each;
	key(who, 0x92);
	key(other, 0x93);
	memset(&ns, 0, sizeof(ns));
	ns.store = &store;
	ns.hash = &HASH;
	ns.verify = &SIGN;
	ns.estate = other;
	ns.now = clock_now;
	signing_as = 0x92;
	CHECK(fzn_setting_issue_ranked(who, &SIGN, FZN_SCOPE_HOST, who, 10u, (const uint8_t *)"host/name", 9u, 1,
	                               (const uint8_t *)"first", 5u, FZN_SETTING_RANK_ROOT, first, &first_len)
	                      == FZN_SETTING_OK
	              && fzn_setting_issue_ranked(who, &SIGN, FZN_SCOPE_HOST, who, 20u, (const uint8_t *)"host/name", 9u, 1,
	                                          (const uint8_t *)"second", 6u, FZN_SETTING_RANK_HOST, second, &second_len)
	                         == FZN_SETTING_OK,
	      "fixture: two names by one host");
	signing_as = 0x93;
	CHECK(fzn_setting_issue_ranked(other, &SIGN, FZN_SCOPE_HOST, who, 15u, (const uint8_t *)"host/name", 9u, 1,
	                               (const uint8_t *)"theirs", 6u, FZN_SETTING_RANK_ADMIN, theirs, &their_len)
	              == FZN_SETTING_OK,
	      "fixture: and one by another");

	CHECK(fzn_node_settings_learn(&ns, first, first_len, FZN_SETTING_RANK_ROOT) == FZN_NODE_SETTINGS_OK
	              && in_force(&ns, FZN_SCOPE_HOST, 0x92, "host/name", "first", FZN_SETTING_RANK_ROOT) && many_held() == 1u,
	      "the first is not in force");
	for (i = 0; i < MANY_ROWS; i++)
		if (many_rows[i].used) {
			memcpy(row, many_rows[i].subject, sizeof(row));
			kept_len = many_rows[i].len;
			memcpy(kept, many_rows[i].bytes, kept_len);
		}
	CHECK(fzn_node_settings_learn(&ns, second, second_len, FZN_SETTING_RANK_HOST) == FZN_NODE_SETTINGS_OK
	              && in_force(&ns, FZN_SCOPE_HOST, 0x92, "host/name", "second", FZN_SETTING_RANK_HOST) && many_held() == 1u,
	      "a host's later word does not stand over its earlier one at a higher rank");
	CHECK(fzn_node_settings_learn(&ns, first, first_len, FZN_SETTING_RANK_ROOT) == FZN_NODE_SETTINGS_STALE
	              && in_force(&ns, FZN_SCOPE_HOST, 0x92, "host/name", "second", FZN_SETTING_RANK_HOST) && many_held() == 1u,
	      "the earlier one, come late, stands over the later");
	CHECK(fzn_node_settings_learn(&ns, theirs, their_len, FZN_SETTING_RANK_ADMIN) == FZN_NODE_SETTINGS_OK
	              && in_force(&ns, FZN_SCOPE_HOST, 0x92, "host/name", "theirs", FZN_SETTING_RANK_ADMIN) && many_held() == 2u,
	      "what another of a higher rank says no longer stands over the host's own");

	/* A STORE FROM BEFORE has both, and is settled. */
	CHECK(many_save(NULL, FZN_PERSIST_SETTING, row, kept, kept_len)
	              && in_force(&ns, FZN_SCOPE_HOST, 0x92, "host/name", "first", FZN_SETTING_RANK_ROOT),
	      "fixture: a store with both");
	belongs_stay = 1;
	CHECK(fzn_node_settings_refile(&ns, belongs, NULL, &moved) == FZN_NODE_SETTINGS_OK && !moved && many_held() == 2u
	              && in_force(&ns, FZN_SCOPE_HOST, 0x92, "host/name", "theirs", FZN_SETTING_RANK_ADMIN),
	      "the earlier word is left in a store that has both");

	/* AND ONE FILED LOW, its setter not known to be in charge as it came, goes up; and down. */
	memset(many_rows, 0, sizeof(many_rows));
	belongs_asked = 0;
	belongs_stay = 0;
	belongs_at = FZN_SETTING_RANK_ROOT;
	CHECK(fzn_node_settings_learn(&ns, first, first_len, FZN_SETTING_RANK_HOST) == FZN_NODE_SETTINGS_OK
	              && fzn_node_settings_refile(&ns, belongs, NULL, &moved) == FZN_NODE_SETTINGS_OK && moved == 1u
	              && belongs_asked == 1u && many_held() == 1u
	              && in_force(&ns, FZN_SCOPE_HOST, 0x92, "host/name", "first", FZN_SETTING_RANK_ROOT),
	      "a setting filed low is not filed at the rank it belongs at");
	belongs_at = FZN_SETTING_RANK_HOST;
	CHECK(fzn_node_settings_refile(&ns, belongs, NULL, &moved) == FZN_NODE_SETTINGS_OK && moved == 1u && many_held() == 1u
	              && in_force(&ns, FZN_SCOPE_HOST, 0x92, "host/name", "first", FZN_SETTING_RANK_HOST)
	              && fzn_node_settings_refile(&ns, NULL, NULL, &moved) == FZN_NODE_SETTINGS_MALFORMED,
	      "a root's word that counts no more is not the host's");
}

/* A GRANT IS ITS GRANTOR'S ACT, sec 700: one carried in another key's
 * stream is not indexed, however it is signed -- R's own properly signed
 * grant included, since a grant travels in its grantor's stream -- and nor
 * is one its grantor never signed. Before, the journal's record vouched for
 * the hop it carried, and M's stream could index grants in R's name. */
static void test_a_grant_is_its_grantors(void)
{
	static fzn_node_journal_t nj;
	static fzn_revocation_t rev_entries[4];
	static fzn_node_apply_t ap;
	fzn_revocation_store_t revs;
	fzn_persist_ops_t store = { 0 };
	fzn_node_apply_tally_t t;
	fzn_cap_id_t cap, admin;
	uint8_t r[FZN_PUBKEY_LEN], m[FZN_PUBKEY_LEN], x[FZN_PUBKEY_LEN], y[FZN_PUBKEY_LEN];
	uint8_t hop[FZN_HOP_LEN], hops[FZN_CHAIN_MAX_HOPS][FZN_HOP_LEN];
	size_t n = 0;

	store.load = mem_load;
	store.save = mem_save;
	store.list = mem_list;
	memset(&cap, 0x61, sizeof(cap));
	memset(&admin, 0x62, sizeof(admin));
	key(r, 0x18);
	key(m, 0x28);
	key(x, 0x38);
	key(y, 0x48);
	CHECK(fzn_node_journal_init(&nj, dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	              && fzn_revocation_store_init(&revs, rev_entries, 4) == FZN_CHAIN_OK,
	      "fixture: the journal");
	memset(&ap, 0, sizeof(ap));
	ap.journal = &nj;
	ap.revocations = &revs;
	ap.store = &store;
	ap.root = r;
	ap.capability = &cap;
	ap.admin_capability = &admin;
	ap.sign = &SIGN;
	ap.hash = &HASH;

	signing_as = 0x18;
	CHECK(fzn_chain_mint(r, m, &cap, 100u, FZN_NO_EXPIRY, 1, &SIGN, hop) == FZN_CHAIN_OK
	              && put(&nj, 0x18, hop, sizeof(hop)),
	      "fixture: R's grant to M in R's stream");
	/* R's PROPER GRANT OF X, in M's stream. */
	signing_as = 0x18;
	CHECK(fzn_chain_mint(r, x, &admin, 100u, FZN_NO_EXPIRY, 0, &SIGN, hop) == FZN_CHAIN_OK
	              && put(&nj, 0x28, hop, sizeof(hop)),
	      "fixture: R's grant of X, carried in M's stream");
	/* A GRANT IN R's NAME that M signed. */
	signing_as = 0x28;
	CHECK(fzn_chain_mint(r, y, &admin, 100u, FZN_NO_EXPIRY, 0, &SIGN, hop) == FZN_CHAIN_OK
	              && put(&nj, 0x28, hop, sizeof(hop)),
	      "fixture: a grant in R's name signed by M, in M's stream");
	CHECK(fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && t.grants == 1u
	              && t.refused == 2u,
	      "the round indexed a grant carried in another's stream, or one its grantor never "
	      "signed");
	CHECK(fzn_node_apply_chain(&ap, m, &cap, hops, &n) && n == 1u
	              && !fzn_node_apply_chain(&ap, x, &admin, hops, &n)
	              && !fzn_node_apply_chain(&ap, y, &admin, hops, &n),
	      "M's chain is not there, or X or Y holds one from M's stream");
}

/* A ROSTER TABLE FULL, sec 704: the root's second contact meets a table of
 * one and the round stops with it unmarked; given room, the next round
 * takes it. Refused, it would be marked applied and lost for good. */
/* A SUCCESSION SET FULL, sec 704, as the roster above: the root's second
 * re-key meets a set of one and the round stops with it unmarked; given
 * room, the next round takes it. Refused, it was marked applied and lost. */
static void test_a_full_succession_set_waits(void)
{
	static fzn_node_journal_t nj;
	static fzn_node_successions_t ns;
	static fzn_revocation_t rev_entries[4];
	static fzn_node_apply_t ap;
	static fzn_succession_t one[1], room[8];
	fzn_revocation_store_t revs;
	fzn_persist_ops_t store = { 0 };
	fzn_node_apply_tally_t t;
	fzn_cap_id_t cap;
	uint8_t r[FZN_PUBKEY_LEN], d[FZN_PUBKEY_LEN], d2[FZN_PUBKEY_LEN], e[FZN_PUBKEY_LEN];
	uint8_t e2[FZN_PUBKEY_LEN], now[FZN_PUBKEY_LEN], succ[FZN_SUCCESSION_LEN];

	memset(rows, 0, sizeof(rows));
	store.load = mem_load;
	store.save = mem_save;
	store.list = mem_list;
	memset(&cap, 0x61, sizeof(cap));
	key(r, 0x1b);
	key(d, 0x6b);
	key(d2, 0x7b);
	key(e, 0x8b);
	key(e2, 0x9b);
	CHECK(fzn_node_journal_init(&nj, dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	              && fzn_revocation_store_init(&revs, rev_entries, 4) == FZN_CHAIN_OK
	              && fzn_node_successions_init(&ns, &HASH) == FZN_NODE_REVOKE_OK
	              && fzn_node_successions_use(&ns, one, 1u) == FZN_NODE_REVOKE_OK,
	      "fixture: the journal, and a succession set of one");
	memset(&ap, 0, sizeof(ap));
	ap.journal = &nj;
	ap.revocations = &revs;
	ap.successions = &ns;
	ap.store = &store;
	ap.root = r;
	ap.capability = &cap;
	ap.sign = &SIGN;
	ap.hash = &HASH;
	signing_as = 0x1b;
	CHECK(fzn_succession_issue(r, d, d2, NULL, &SIGN, succ) == FZN_CHAIN_OK
	              && put(&nj, 0x1b, succ, sizeof(succ))
	              && fzn_succession_issue(r, e, e2, NULL, &SIGN, succ) == FZN_CHAIN_OK
	              && put(&nj, 0x1b, succ, sizeof(succ)),
	      "fixture: R's two re-keys in R's stream");
	/* RESOLVED is what a key reads as: itself where nothing succeeds it. */
	CHECK(fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_REFUSED
	              && fzn_node_successions_resolve(&ns, &revs, r, d, now)
	              && memcmp(now, d2, FZN_PUBKEY_LEN) == 0
	              && fzn_node_successions_resolve(&ns, &revs, r, e, now)
	              && memcmp(now, e2, FZN_PUBKEY_LEN) != 0,
	      "a re-key meeting a full set was not held back");
	CHECK(fzn_node_successions_use(&ns, room, 8u) == FZN_NODE_REVOKE_OK
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK
	              && fzn_node_successions_resolve(&ns, &revs, r, e, now)
	              && memcmp(now, e2, FZN_PUBKEY_LEN) == 0,
	      "the re-key held back for room was not taken once the set had it");
	fzn_node_journal_close(&nj);
}

static void test_a_full_roster_waits(void)
{
	static fzn_node_journal_t nj;
	static fzn_node_roster_t roster;
	static fzn_revocation_t rev_entries[4];
	static fzn_node_apply_t ap;
	static fzn_roster_entry_t one[1], room[8];
	static fzn_roster_writer_t writer[1], writers[4];
	fzn_revocation_store_t revs;
	fzn_persist_ops_t store = { 0 };
	fzn_node_apply_tally_t t;
	fzn_cap_id_t cap;
	uint8_t r[FZN_PUBKEY_LEN], carol[FZN_PUBKEY_LEN], dave[FZN_PUBKEY_LEN];
	uint8_t obj[FZN_ROSTER_MAX_LEN], inc[FZN_ROSTER_INCARNATION_LEN];
	size_t len = 0, entries = 0, wanted_writers = 0;

	memset(rows, 0, sizeof(rows));
	store.load = mem_load;
	store.save = mem_save;
	store.list = mem_list;
	memset(&cap, 0x61, sizeof(cap));
	key(r, 0x1a);
	key(carol, 0x4a);
	key(dave, 0x5a);
	memset(inc, 0x0d, sizeof(inc));
	CHECK(fzn_node_journal_init(&nj, dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	              && fzn_revocation_store_init(&revs, rev_entries, 4) == FZN_CHAIN_OK
	              && fzn_node_roster_init(&roster, r, &cap, &SIGN, NULL, &HASH)
	                         == FZN_NODE_ROSTER_OK
	              && fzn_node_roster_use(&roster, one, 1u, writer, 1u) == FZN_NODE_ROSTER_OK,
	      "fixture: the journal, and a roster of one");
	memset(&ap, 0, sizeof(ap));
	ap.journal = &nj;
	ap.revocations = &revs;
	ap.roster = &roster;
	ap.store = &store;
	ap.root = r;
	ap.capability = &cap;
	ap.sign = &SIGN;
	ap.hash = &HASH;

	signing_as = 0x1a;
	CHECK(fzn_roster_issue_add(r, carol, inc, 1u, &SIGN, obj, sizeof(obj), &len)
	              == FZN_ROSTER_OK
	              && put(&nj, 0x1a, obj, len)
	              && (inc[0] = 0x0c, 1)
	              && fzn_roster_issue_add(r, dave, inc, 2u, &SIGN, obj, sizeof(obj), &len)
	                         == FZN_ROSTER_OK
	              && put(&nj, 0x1a, obj, len),
	      "fixture: R's two contacts in R's stream");
	CHECK(fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_REFUSED
	              && fzn_node_roster_standing(&roster, carol, &revs, 1u) == FZN_ROSTER_ACTIVE
	              && fzn_node_roster_standing(&roster, dave, &revs, 1u) == FZN_ROSTER_ABSENT
	              && fzn_node_roster_wants(&roster, &entries, &wanted_writers) && entries == 2u,
	      "a contact meeting a full roster was not held back, or the roster did not say so");
	CHECK(fzn_node_roster_use(&roster, room, 8u, writers, 4u) == FZN_NODE_ROSTER_OK
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && t.applied == 1u
	              && fzn_node_roster_standing(&roster, dave, &revs, 1u) == FZN_ROSTER_ACTIVE,
	      "the contact held back for room was not taken once the roster had it");
	fzn_node_journal_close(&nj);
}

/* AN INDEX OF THOUSANDS, sec 704: a root grants 1000 members in its
 * stream. On the context's own 256 the round stops at the 257th, unmarked,
 * and says how large the index must be; given room, the next round takes
 * the rest, and a fresh context loads all 1000 from the store once it has
 * room. Before, the 257th grant was refused, marked applied and lost. */
static void test_an_index_of_thousands(void)
{
	static fzn_node_journal_t nj;
	static fzn_revocation_t rev_entries[4];
	static fzn_node_apply_t ap, fresh;
	static fzn_node_grant_t *room, *again;
	fzn_revocation_store_t revs;
	fzn_persist_ops_t store;
	fzn_node_apply_tally_t t;
	fzn_cap_id_t cap;
	uint8_t r[FZN_PUBKEY_LEN], member[FZN_PUBKEY_LEN], hop[FZN_HOP_LEN];
	uint8_t hops[FZN_CHAIN_MAX_HOPS][FZN_HOP_LEN];
	size_t i, n = 0, loaded = 0;
	int minted = 1;

	memset(many_rows, 0, sizeof(many_rows));
	memset(&store, 0, sizeof(store));
	store.load = many_load;
	store.save = many_save;
	store.remove = many_remove;
	store.each = many_each;
	memset(&cap, 0x61, sizeof(cap));
	key(r, 0x1c);
	/* THE JOURNAL ON ROOM OF THE CALLER'S, sec 704, as fuzznetd moves it:
	 * a round reading the journal's own table would see nothing here. */
	static fzn_journal_entry_t moved[512];

	CHECK(fzn_node_journal_init(&nj, dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	              && fzn_node_journal_use(&nj, moved, 512u) == FZN_NODE_JOURNAL_OK
	              && fzn_revocation_store_init(&revs, rev_entries, 4) == FZN_CHAIN_OK,
	      "fixture: the journal, moved onto room of the caller's");
	memset(&ap, 0, sizeof(ap));
	ap.journal = &nj;
	ap.revocations = &revs;
	ap.store = &store;
	ap.root = r;
	ap.capability = &cap;
	ap.sign = &SIGN;
	ap.hash = &HASH;
	signing_as = 0x1c;
	for (i = 0; i < 1000u && minted; i++) {
		key(member, 0x2c);
		member[1] = (uint8_t)(i >> 8);
		member[2] = (uint8_t)i;
		minted = fzn_chain_mint(r, member, &cap, 100u, FZN_NO_EXPIRY, 0, &SIGN, hop)
		                 == FZN_CHAIN_OK
		         && put(&nj, 0x1c, hop, sizeof(hop));
	}
	CHECK(minted, "fixture: R's 1000 grants in R's stream");
	CHECK(fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_REFUSED && ap.grants_used == 256u
	              && ap.grants_wanted == 257u,
	      "the 257th grant did not stop the round for room, saying how much");
	room = calloc(2048u, sizeof(*room));
	CHECK(room && fzn_node_apply_use_grants(&ap, room, 2048u)
	              && fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && ap.grants_used == 1000u
	              && fzn_node_apply_chain(&ap, member, &cap, hops, &n) && n == 1u
	              && memcmp(hops[0], hop, FZN_HOP_LEN) == 0
	              && (member[1] = member[2] = 0, fzn_node_apply_chain(&ap, member, &cap, hops, &n)),
	      "given room, the round did not take the other 744 grants, or lost the first");
	/* THE INDEX ANSWERS AS THE SCAN, sec 969: each member's chain, and keys
	 * no grant names, walked by the index and then by every grant. */
	{
		uint8_t by_index[FZN_CHAIN_MAX_HOPS][FZN_HOP_LEN], by_scan[FZN_CHAIN_MAX_HOPS][FZN_HOP_LEN];
		size_t n_index = 0, n_scan = 0, same = 0, k;
		int in_use = ap.indexed_grants == ap.grants && ap.indexed_used == ap.grants_used;

		for (k = 0; k < 1020u; k++) {
			int a, b;

			key(member, k < 1000u ? 0x2c : 0x3d);
			member[1] = (uint8_t)(k >> 8);
			member[2] = (uint8_t)k;
			ap.indexed_grants = ap.grants;
			a = fzn_node_apply_chain(&ap, member, &cap, by_index, &n_index);
			ap.indexed_grants = NULL;
			b = fzn_node_apply_chain(&ap, member, &cap, by_scan, &n_scan);
			same += a == b && (k < 1000u) == a && (!a || (n_index == n_scan
			                                       && memcmp(by_index, by_scan,
			                                                 n_index * FZN_HOP_LEN) == 0));
		}
		ap.indexed_grants = ap.grants;
		CHECK(in_use && same == 1020u,
		      "the index was not built, or a chain walked by it was not the scan's");
		CHECK(fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && ap.grants_used == 1000u,
		      "a grant held already was indexed again");
	}
	memset(&fresh, 0, sizeof(fresh));
	fresh.store = &store;
	fresh.hash = &HASH;
	again = calloc(2048u, sizeof(*again));
	CHECK(!fzn_node_apply_load_grants(&fresh, &loaded) && fresh.grants_wanted == 257u
	              && again && fzn_node_apply_use_grants(&fresh, again, 2048u)
	              && fzn_node_apply_load_grants(&fresh, &loaded) && fresh.grants_used == 1000u,
	      "a fresh context did not ask for room for 1000 kept grants, or not load them in it");
	CHECK(fzn_node_apply_load_grants(&fresh, &loaded) && loaded == 0u
	              && fresh.grants_used == 1000u,
	      "grants loaded again were indexed again, by the index's hop chains (sec 969)");
	fzn_node_journal_close(&nj);
	free(room);
	free(again);
}

/* SIBLINGS OF HUNDREDS, sec 704: 300 of the estate's machines' prekeys
 * kept, listed into 64 -- told how many, where a 65th once read as a store
 * that would not list -- and into room for them all. */
static void test_siblings_of_hundreds(void)
{
	static uint8_t hosts[300][FZN_PUBKEY_LEN];
	fzn_persist_ops_t store;
	uint8_t member[FZN_PUBKEY_LEN], agree[FZN_PREKEY_LEN], pk[FZN_PREKEY_LEN_TOTAL];
	size_t i, count = 0;
	int kept = 1;

	memset(many_rows, 0, sizeof(many_rows));
	memset(&store, 0, sizeof(store));
	store.load = many_load;
	store.save = many_save;
	store.remove = many_remove;
	store.each = many_each;
	memset(agree, 0x42, sizeof(agree));
	signing_as = 0x2d;
	for (i = 0; i < 300u && kept; i++) {
		key(member, 0x2d);
		member[1] = (uint8_t)(i >> 8);
		member[2] = (uint8_t)i;
		kept = fzn_prekey_issue(member, agree, 2000u, &SIGN, pk) == FZN_PREKEY_OK
		       && fzn_node_siblings_learn(&store, &SIGN, pk, sizeof(pk), member)
		                  == FZN_NODE_SIBLINGS_OK;
	}
	CHECK(kept, "fixture: 300 siblings' prekeys kept");
	CHECK(fzn_node_siblings_list(&store, hosts, FZN_NODE_SIBLINGS_MAX, &count)
	                      == FZN_NODE_SIBLINGS_ROOM
	              && count == 300u
	              && fzn_node_siblings_list(&store, hosts, 300u, &count) == FZN_NODE_SIBLINGS_OK
	              && count == 300u,
	      "300 siblings into 64 did not say how many, or did not all list into room");
	/* UNLINKED, sec 1595: two of them unlinked are listed no more, the
	 * listing of the unlinked has them with when, and linked again they are
	 * back; relinking one never unlinked is no fault. */
	{
		static uint8_t gone[4][FZN_PUBKEY_LEN];
		uint64_t at = 0;
		size_t n_gone = 0;

		CHECK(fzn_node_siblings_unlink(&store, hosts[5], 1234u) == FZN_NODE_SIBLINGS_OK
		              && fzn_node_siblings_unlink(&store, hosts[200], 99u) == FZN_NODE_SIBLINGS_OK
		              && fzn_node_siblings_unlinked(&store, hosts[5], &at) && at == 1234u
		              && !fzn_node_siblings_unlinked(&store, hosts[6], NULL),
		      "an unlinked sibling was not marked, with when, or one not unlinked was");
		memcpy(member, hosts[5], sizeof(member));
		CHECK(fzn_node_siblings_list(&store, hosts, 300u, &count) == FZN_NODE_SIBLINGS_OK
		              && count == 298u,
		      "the siblings listed two unlinked ones");
		for (i = 0; i < count && memcmp(hosts[i], member, sizeof(member)) != 0; i++)
			;
		CHECK(i == count, "an unlinked sibling was listed");
		CHECK(fzn_node_siblings_list_unlinked(&store, gone, 4u, &n_gone) == FZN_NODE_SIBLINGS_OK
		              && n_gone == 2u,
		      "the unlinked were not listed as unlinked");
		CHECK(fzn_node_siblings_relink(&store, member) == FZN_NODE_SIBLINGS_OK
		              && fzn_node_siblings_relink(&store, hosts[6]) == FZN_NODE_SIBLINGS_OK
		              && !fzn_node_siblings_unlinked(&store, member, NULL)
		              && fzn_node_siblings_list(&store, hosts, 300u, &count) == FZN_NODE_SIBLINGS_OK
		              && count == 299u,
		      "a sibling linked again was not listed again");
	}
	/* UNLINKED BY THE ESTATE, sec 1606: a sibling the estate's word names is
	 * listed no more, and listed once among the unlinked though it is also
	 * marked here -- the one from above, this one and the estate's, three;
	 * with no word, every one but the first is listed again. */
	{
		static uint8_t gone[4][FZN_PUBKEY_LEN];
		size_t n_gone = 0;

		memcpy(estate_gone, hosts[7], sizeof(estate_gone));
		memcpy(estate_gone_too, hosts[9], sizeof(estate_gone_too));
		CHECK(fzn_node_siblings_unlink(&store, hosts[9], 5u) == FZN_NODE_SIBLINGS_OK,
		      "fixture: a sibling unlinked here and by the estate");
		fzn_node_siblings_estate(estate_says, NULL);
		CHECK(fzn_node_siblings_unlinked(&store, estate_gone, NULL)
		              && fzn_node_siblings_unlinked_estate(estate_gone)
		              && !fzn_node_siblings_unlinked_estate(hosts[8]),
		      "the estate's unlink was not read, or read of another");
		CHECK(fzn_node_siblings_list(&store, hosts, 300u, &count) == FZN_NODE_SIBLINGS_OK
		              && count == 297u,
		      "the siblings listed one the estate unlinked");
		CHECK(fzn_node_siblings_list_unlinked(&store, gone, 4u, &n_gone) == FZN_NODE_SIBLINGS_OK
		              && n_gone == 3u,
		      "the estate's unlinked were not listed among the unlinked, each once");
		fzn_node_siblings_estate(NULL, NULL);
		CHECK(fzn_node_siblings_relink(&store, estate_gone_too) == FZN_NODE_SIBLINGS_OK
		              && fzn_node_siblings_list(&store, hosts, 300u, &count) == FZN_NODE_SIBLINGS_OK
		              && count == 299u,
		      "with the estate's word gone, a sibling it named was not listed again");
	}
}

/* AN ACT OF THIS HOST'S OWN THAT IS LOST, sec 2178: those after it are applied. */
static void test_an_own_record_lost(void)
{
	static fzn_node_journal_t nj;
	static fzn_revocation_t rev_entries[8];
	static fzn_node_apply_t ap;
	static fzn_node_roster_t roster;
	fzn_revocation_store_t revs;
	fzn_persist_ops_t store = { 0 };
	fzn_node_apply_tally_t t;
	fzn_cap_id_t cap;
	uint8_t r[FZN_PUBKEY_LEN], m[FZN_PUBKEY_LEN], obj[FZN_ROSTER_MAX_LEN], inc[FZN_ROSTER_INCARNATION_LEN];
	uint8_t i;
	size_t len = 0;
	int ok = 1;

	memset(rows, 0, sizeof(rows));
	store.load = mem_load;
	store.save = mem_save;
	store.list = mem_list;
	memset(&cap, 0x61, sizeof(cap));
	key(r, 0xe7);
	memset(inc, 0x0e, sizeof(inc));
	CHECK(fzn_node_journal_init(&nj, dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	              && fzn_revocation_store_init(&revs, rev_entries, 8) == FZN_CHAIN_OK
	              && fzn_node_roster_init(&roster, r, &cap, &SIGN, NULL, &HASH) == FZN_NODE_ROSTER_OK,
	      "fixture: a journal");
	for (i = 0; i < 3u; i++) {
		key(m, (uint8_t)(0xe8u + i));
		signing_as = 0xe7;
		ok = ok && fzn_roster_issue_add(r, m, inc, 1u, &SIGN, obj, sizeof(obj), &len) == FZN_ROSTER_OK
		     && put(&nj, 0xe7, obj, len);
	}
	nj.own_sign = &SIGN;
	nj.own = r;
	CHECK(ok && fzn_record_store_cut(&nj.store, r, FZN_NODE_JOURNAL_STREAM, 2u, 3u) == FZN_RECORD_STORE_OK
	              && fzn_node_journal_found_lost(&nj, FZN_NODE_JOURNAL_STREAM, 2u) && nj.lost.n == 1u,
	      "fixture: three contacts, the second lost");
	memset(&ap, 0, sizeof(ap));
	ap.journal = &nj;
	ap.revocations = &revs;
	ap.roster = &roster;
	ap.store = &store;
	ap.root = r;
	ap.capability = &cap;
	ap.sign = &SIGN;
	ap.hash = &HASH;
	key(m, 0xea);
	CHECK(fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && t.contacts == 2u && t.refused == 0u
	              && fzn_node_roster_standing(&roster, m, &revs, 2u) == FZN_ROSTER_ACTIVE,
	      "what this host said after a record of its own that is lost is not applied");
	fzn_node_journal_close(&nj);
}

/* What `fzn_node_admin_log_roster` does in the daemon: the record in its writer's stream. */
static int into_the_stream(void *ctx, const uint8_t *record, size_t len)
{
	return put(ctx, record[FZN_ROSTER_OFF_WRITER], record, len);
}

static int any_act(void *ctx, const uint8_t act[FZN_REVOCATION_ID_LEN])
{
	(void)ctx;
	(void)act;
	return 1;
}

static size_t again_told, again_adds;

static void again(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN], size_t adds, int logged)
{
	(void)ctx;
	(void)subject;
	again_told += logged ? 1u : 100u;
	again_adds += adds;
}

/* A REMOVAL BY A HOST BACK FROM A BACKUP, sec 2192. Before it was lost it had added carol
 * (LOST); put back, it does not know that, adds her again (ANEW) and removes that one.
 * Mended, its stream has the three in this order. Then dave, removed and added again:
 * he stays. And erin, whom M added too: M's add stays, as nothing says when it was. */
static void test_a_removal_after_an_add_that_was_lost(void)
{
	static fzn_node_journal_t nj;
	static fzn_revocation_t rev_entries[8];
	static fzn_node_apply_t ap;
	static fzn_node_roster_t roster, fresh;
	fzn_node_identity_t id;
	fzn_revocation_store_t revs;
	fzn_persist_ops_t store = { 0 };
	fzn_node_apply_tally_t t;
	fzn_cap_id_t cap;
	uint8_t r[FZN_PUBKEY_LEN], m[FZN_PUBKEY_LEN], carol[FZN_PUBKEY_LEN], dave[FZN_PUBKEY_LEN], erin[FZN_PUBKEY_LEN];
	uint8_t obj[FZN_ROSTER_MAX_LEN], hop[FZN_HOP_LEN], inc[FZN_ROSTER_INCARNATION_LEN];
	uint64_t held;
	size_t len = 0, i, count = 0;
	int ok = 1;
	/* Who writes, 0 an add and 1 a removal, of whom, which incarnation. */
	const struct {
		uint8_t by, remove;
		const uint8_t *whom;
		uint8_t inc;
	} said[] = { { 0x9a, 0, carol, 1 }, { 0x9a, 0, carol, 2 }, { 0x9a, 1, carol, 2 }, { 0x9a, 0, dave, 3 },
		     { 0x9a, 1, dave, 3 },  { 0x9a, 0, dave, 4 },  { 0x9b, 0, erin, 5 },  { 0x9a, 0, erin, 6 },
		     { 0x9a, 1, erin, 6 } };

	memset(rows, 0, sizeof(rows));
	again_told = again_adds = 0;
	store.load = mem_load;
	store.save = mem_save;
	store.list = mem_list;
	memset(&cap, 0x61, sizeof(cap));
	key(r, 0x9a);
	key(m, 0x9b);
	key(carol, 0x9c);
	key(dave, 0x9d);
	key(erin, 0x9e);
	memset(&id, 0, sizeof(id));
	memcpy(id.pubkey, r, sizeof(r));
	id.sign = &SIGN;
	id.hash = &HASH;
	CHECK(fzn_node_journal_init(&nj, dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	              && fzn_revocation_store_init(&revs, rev_entries, 8) == FZN_CHAIN_OK
	              && fzn_node_roster_init(&roster, r, &cap, &SIGN, NULL, &HASH) == FZN_NODE_ROSTER_OK
	              && fzn_node_roster_init(&fresh, r, &cap, &SIGN, NULL, &HASH) == FZN_NODE_ROSTER_OK,
	      "fixture: a journal and a roster");
	nj.own_sign = &SIGN;
	nj.own = r;
	roster.wrote = into_the_stream;
	roster.wrote_ctx = &nj;
	memset(&ap, 0, sizeof(ap));
	ap.journal = &nj;
	ap.revocations = &revs;
	ap.roster = &roster;
	ap.store = &store;
	ap.root = r;
	ap.capability = &cap;
	ap.sign = &SIGN;
	ap.hash = &HASH;
	ap.id = &id;
	ap.removed_again = again;
	signing_as = 0x9a;
	ok = fzn_chain_mint(r, m, &cap, 100u, FZN_NO_EXPIRY, 0, &SIGN, hop) == FZN_CHAIN_OK
	     && put(&nj, 0x9a, hop, sizeof(hop));
	for (i = 0; ok && i < sizeof(said) / sizeof(said[0]); i++) {
		const uint8_t *by = said[i].by == 0x9a ? r : m;

		memset(inc, said[i].inc, sizeof(inc));
		signing_as = said[i].by;
		/* THE LOST ADD NUMBERED PAST THE REMOVAL: a host put back counts on from the
		 * backup, so the numbers do not say which came first. */
		ok = (said[i].remove ? fzn_roster_issue_remove(by, said[i].whom, inc, 2u + i, &SIGN, obj, sizeof(obj), &len)
		                     : fzn_roster_issue_add(by, said[i].whom, inc, i ? 2u + i : 90u, &SIGN, obj, sizeof(obj), &len))
		             == FZN_ROSTER_OK
		     && put(&nj, said[i].by, obj, len);
	}
	CHECK(ok, "fixture: the two hosts' streams");
	held = fzn_node_journal_received(&nj, r, FZN_NODE_JOURNAL_STREAM);

	/* WHILE NOTHING IS WRITTEN the removal waits, and with it what is after it. */
	nj.catching_up = 1;
	CHECK(fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && t.waiting == 1u && !again_told
	              && fzn_node_roster_standing(&roster, carol, &revs, 2u) == FZN_ROSTER_ACTIVE
	              && fzn_node_roster_standing(&roster, dave, &revs, 2u) == FZN_ROSTER_ABSENT,
	      "a removal was written by a host that is catching up, or passed over");
	nj.catching_up = 0;
	signing_as = 0x9a;
	CHECK(fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && t.waiting == 0u
	              && fzn_node_roster_standing(&roster, carol, &revs, 2u) == FZN_ROSTER_RETIRED,
	      "somebody removed is a contact again by an add this host had lost");
	CHECK(again_told == 1u && again_adds == 1u
	              && fzn_node_journal_received(&nj, r, FZN_NODE_JOURNAL_STREAM) == held + 1u,
	      "the add removed after all is not told of, or its removal is in no log");
	CHECK(fzn_node_roster_standing(&roster, dave, &revs, 2u) == FZN_ROSTER_ACTIVE,
	      "somebody removed and then added again was removed by the removal of before");
	CHECK(fzn_node_roster_standing(&roster, erin, &revs, 2u) == FZN_ROSTER_ACTIVE,
	      "another host's add was removed by a removal that had not heard of it");
	/* AND SO FROM THE STORE, and nothing more is said. */
	CHECK(fzn_node_apply_round(&ap, &t) == FZN_NODE_PULL_OK && again_told == 1u
	              && fzn_node_roster_load(&fresh, &store, &count) == FZN_NODE_ROSTER_OK
	              && fzn_node_roster_standing(&fresh, carol, &revs, 2u) == FZN_ROSTER_RETIRED
	              && fzn_node_roster_standing(&fresh, dave, &revs, 2u) == FZN_ROSTER_ACTIVE,
	      "the removal of the add that was lost did not come back from the store");
	/* STARTED AGAIN, the stream is walked from its beginning over a roster that has all
	 * of it: dave's removal meets the add made after it, which stands. */
	{
		static fzn_node_apply_t after;
		static fzn_revocation_t after_entries[8];
		fzn_revocation_store_t after_revs;
		size_t removed = 9;

		fresh.wrote = into_the_stream;
		fresh.wrote_ctx = &nj;
		memset(&after, 0, sizeof(after));
		after.journal = &nj;
		after.revocations = &after_revs;
		after.roster = &fresh;
		after.store = &store;
		after.root = r;
		after.capability = &cap;
		after.sign = &SIGN;
		after.hash = &HASH;
		after.id = &id;
		after.removed_again = again;
		/* WHERE A STREAM IS APPLIED TO is the open journal's own, so it is opened again. */
		fzn_node_journal_close(&nj);
		CHECK(fzn_node_journal_init(&nj, dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
		              && fzn_node_journal_follow(&nj, r, NULL) == FZN_NODE_JOURNAL_OK
		              && fzn_node_journal_follow(&nj, m, NULL) == FZN_NODE_JOURNAL_OK
		              && fzn_node_journal_received(&nj, r, FZN_NODE_JOURNAL_STREAM) == held + 1u,
		      "fixture: the journal opened again");
		nj.own_sign = &SIGN;
		nj.own = r;
		CHECK(fzn_revocation_store_init(&after_revs, after_entries, 8) == FZN_CHAIN_OK
		              && fzn_node_apply_round(&after, &t) == FZN_NODE_PULL_OK && t.applied && again_told == 1u
		              && fzn_node_roster_standing(&fresh, dave, &after_revs, 2u) == FZN_ROSTER_ACTIVE
		              && fzn_node_roster_standing(&fresh, erin, &after_revs, 2u) == FZN_ROSTER_ACTIVE,
		      "somebody added again after a removal was removed as the host started again");
		/* ITS OWN ADDS ALONE, whatever is answered of another's. */
		CHECK(fzn_node_roster_remove_before(&fresh, &store, &id, NULL, erin, &after_revs, 2u, any_act, NULL, &removed)
		                      == FZN_NODE_ROSTER_OK
		              && removed == 0u,
		      "another host's add was taken for this one's own");
	}
	fzn_node_journal_close(&nj);
}

int main(void)
{
	char path[512];
	size_t i;

	/* A NAME NO EARLIER RUN HOLDS, sec 1104: a killed run left its pid-named
	 * directory behind, the pid came round again, and mkdir failed the suite. */
	snprintf(dir, sizeof(dir), "/tmp/fzn-apply-test-XXXXXX");
	if (!mkdtemp(dir)) {
		fprintf(stderr, "apply_test: could not make %s\n", dir);
		return 1;
	}
	test_the_journal_applied();
	test_settings_judged();
	test_setting_holders();
	test_holdings();
	test_holdings_past_the_old_room();
	test_holdings_kept_while_the_slot_stands();
	test_a_capability_held();
	test_a_grant_is_its_grantors();
	test_settings_at_thousands();
	test_one_setters_words_at_two_ranks();
	test_a_full_roster_waits();
	test_a_full_succession_set_waits();
	test_an_index_of_thousands();
	test_siblings_of_hundreds();
	test_a_vote_before_its_admin_grant();
	test_a_delegable_members_vote_before_its_admin_grant();
	test_an_own_record_lost();
	test_a_removal_after_an_add_that_was_lost();
	/* EVERY STREAM FILE, BY NAME, then the directory. */
	for (i = 0; i < n_used; i++) {
		static const char DIGITS[] = "0123456789abcdef";
		uint8_t k[FZN_PUBKEY_LEN];
		char hex[FZN_PUBKEY_LEN * 2u + 1u];
		size_t j;

		key(k, used_writers[i]);
		for (j = 0; j < FZN_PUBKEY_LEN; j++) {
			hex[j * 2u] = DIGITS[k[j] >> 4];
			hex[j * 2u + 1u] = DIGITS[k[j] & 0x0fu];
		}
		hex[FZN_PUBKEY_LEN * 2u] = '\0';
		snprintf(path, sizeof(path), "%s/%s-%08lx.rec", dir, hex,
		         (unsigned long)FZN_NODE_JOURNAL_STREAM);
		(void)unlink(path);
	}
	CHECK(rmdir(dir) == 0, "the scratch directory would not go: a file the suite did not name");
	if (failures) {
		fprintf(stderr, "apply_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("apply_test: all %d checks passed\n", checks);
	return 0;
}
