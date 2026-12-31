/* Tests for chain/revocation.c: the record's canonical encoding, admission,
 * and that the store's contents are directly usable by fzn_chain_verify --
 * which is the reason the store keeps verified `fzn_revocation_t` rather
 * than the records it was given.
 *
 * THE STUB ANSWERS OVER THE MESSAGE NOW (2026-08-27), for the reason
 * chain/test/chain_test.c gives at length. A record used to carry decoded
 * fields beside an opaque signed region nothing compared them with, and
 * `fzn_revocation_admit` verified the region and then stored the FIELDS -- so
 * one genuine root-signed revocation could be replayed with `grantee`
 * rewritten to any host an attacker cared to name. Permanently, because
 * nothing here evicts or expires. A stub that threw the message away could
 * not see it.
 */

#include "../revocation.h"
#include "../manifest.h"
#include "../root_log.h"
#include "acts_stub.h"

#ifdef FZN_FLOG_ON
#include "flog.h"
#endif

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static int failures;
static int checks;

#if defined(__GNUC__)
#define FZN_CHECK_PRINTF __attribute__((format(printf, 3, 4)))
#else
#define FZN_CHECK_PRINTF
#endif


/* A HASH FOR RECORD IDENTITY. `fzn_revocation_admit` needs one to compute
 * what a withdrawal targets and what a reissue supersedes; this is the same
 * FNV expansion `mac` above uses, over the whole record. Deterministic and
 * dependent on every input byte, which is all identity comparison asks of
 * it -- a collision here would make two different records one record, so the
 * property under test is that different bytes give different answers rather
 * than anything cryptographic. */
static int stub_hash(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in,
                     size_t in_len)
{
	uint64_t h = 0xcbf29ce484222325ull;
	size_t i;

	(void)ctx;
	if (!out || !in || out_len == 0)
		return 0;
	for (i = 0; i < in_len; i++) {
		h ^= (uint64_t)in[i];
		h *= 0x100000001b3ull;
	}
	for (i = 0; i < out_len; i++) {
		h ^= (uint64_t)i + 1u;
		h *= 0x100000001b3ull;
		out[i] = (uint8_t)(h >> 56);
	}
	return 1;
}

static const fzn_hash_ops_t HASH_OPS = { stub_hash, NULL };

static void check_at(int ok, int line, const char *fmt, ...) FZN_CHECK_PRINTF;

static void check_at(int ok, int line, const char *fmt, ...)
{
	va_list ap;

	checks++;
	if (ok)
		return;

	failures++;
	fprintf(stderr, "  FAIL revocation_test.c:%d: ", line);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fprintf(stderr, "\n");
}

#define CHECK(cond, ...) check_at((cond) ? 1 : 0, __LINE__, __VA_ARGS__)

/* How many verifications this file can record the key of. The longest case
 * here merges a handful of records, one verification each. */
#define MAX_KEYS_SEEN 8

/* The same toy MAC chain_test.c uses, and the same argument for it: what a
 * test signer owes this suite is an answer that depends on every byte of the
 * message and on who signed. Identity is the key's first byte, and every key
 * here carries its seed there -- see `expand`. */
static void mac(uint8_t out[FZN_SIG_LEN], uint8_t identity, const uint8_t *msg, size_t len)
{
	uint64_t h = 0xcbf29ce484222325ull;

	h ^= (uint64_t)identity;
	h *= 0x100000001b3ull;
	for (size_t i = 0; i < len; i++) {
		h ^= (uint64_t)msg[i];
		h *= 0x100000001b3ull;
	}
	for (size_t i = 0; i < FZN_SIG_LEN; i++) {
		h ^= (uint64_t)i + 1u;
		h *= 0x100000001b3ull;
		out[i] = (uint8_t)(h >> 56);
	}
}

typedef struct stub {
	int calls;
	int can_sign;
	uint8_t identity;

	/* WHICH KEY EACH VERIFICATION USED, recorded in order.
	 *
	 * This stub opened `(void)pubkey;` and threw the key away, so the suite
	 * could count verifications but not see WHOSE signature was checked.
	 * revocation.c verifies under the record's issuer; mutating that to its
	 * grantee -- the party being revoked rather than the party revoking --
	 * lets a device sign its own revocation record, or refuse to, and this
	 * file was green on it. The issuer check above the verification pins
	 * the issuer to the root, so the return code and the call count are
	 * identical under the mutation: only the key tells them apart. */
	size_t keys_seen;
	uint8_t key_seen[MAX_KEYS_SEEN][FZN_PUBKEY_LEN];
} stub_t;

static int stub_verify(void *ctx, const uint8_t pubkey[FZN_PUBKEY_LEN], const uint8_t *msg,
                       size_t msg_len, const uint8_t sig[FZN_SIG_LEN])
{
	stub_t *s = (stub_t *)ctx;
	uint8_t want[FZN_SIG_LEN];

	if (!msg || msg_len == 0) {
		fprintf(stderr, "  FAIL revocation_test.c: verifier called with an empty signed region\n");
		failures++;
		return 0;
	}

	if (s->keys_seen < MAX_KEYS_SEEN) {
		memcpy(s->key_seen[s->keys_seen], pubkey, FZN_PUBKEY_LEN);
		s->keys_seen++;
	}
	s->calls++;

	mac(want, pubkey[0], msg, msg_len);
	return memcmp(want, sig, FZN_SIG_LEN) == 0;
}

static int stub_sign(void *ctx, uint8_t sig[FZN_SIG_LEN], const uint8_t *msg, size_t msg_len)
{
	stub_t *s = (stub_t *)ctx;

	if (!msg || msg_len == 0) {
		fprintf(stderr, "  FAIL revocation_test.c: signer called with an empty region\n");
		failures++;
		return 0;
	}
	if (!s->can_sign)
		return 0;
	mac(sig, s->identity, msg, msg_len);
	return 1;
}

/* Distinct 32-byte values, built from a single seed byte so a failure
 * message can name them.
 *
 * BYTE 0 IS THE SEED AND EVERY LATER BYTE VARIES WITH ITS POSITION. It used
 * to be thirty-two copies of the seed, and that left every length constant
 * in `chain/revocation.c` unobservable: a value of one repeated byte
 * answers any prefix exactly as it answers the whole, so `same()`'s three
 * comparisons could each be cut to a single byte and this file -- and the
 * rest of the suite, fuzz campaigns included -- stayed green.
 *
 * Byte 0 stays the seed because the stub above derives identity from
 * `pubkey[0]`. */
static void expand(uint8_t *out, size_t len, uint8_t seed)
{
	out[0] = seed;
	for (size_t i = 1; i < len; i++)
		out[i] = (uint8_t)(seed ^ (uint8_t)i);
}

/* The same value with only its LAST byte changed -- the pair that decides a
 * comparison's LENGTH.
 *
 * Position-varying values are not enough on their own: two built from equal
 * seeds are equal in every byte, so a truncated comparison still answers
 * what a full one would. A near miss agrees on every byte a short read
 * reaches and differs on one it does not, which settles every truncation
 * from one byte to thirty-one at once. Identity is untouched, so a near
 * miss can still be signed and verified and reach the comparison under
 * test. */
static void expand_near(uint8_t *out, size_t len, uint8_t seed)
{
	expand(out, len, seed);
	out[len - 1] = (uint8_t)(out[len - 1] ^ 0xffu);
}

static void key(uint8_t out[FZN_PUBKEY_LEN], uint8_t seed)
{
	expand(out, FZN_PUBKEY_LEN, seed);
}

static void key_near(uint8_t out[FZN_PUBKEY_LEN], uint8_t seed)
{
	expand_near(out, FZN_PUBKEY_LEN, seed);
}

static void capability_id(fzn_cap_id_t *out, uint8_t seed)
{
	expand(out->b, FZN_CAP_ID_LEN, seed);
}

static void capability_id_near(fzn_cap_id_t *out, uint8_t seed)
{
	expand_near(out->b, FZN_CAP_ID_LEN, seed);
}

struct fixture {
	fzn_revocation_store_t store;
	fzn_revocation_t entries[4];
	uint8_t root[FZN_PUBKEY_LEN];
	stub_t stub;
	fzn_sign_ops_t sign;
};

static void fixture_init(struct fixture *f)
{
	memset(f, 0, sizeof(*f));
	fzn_revocation_store_init(&f->store, f->entries, 4);
	key(f->root, 0);
	f->stub.can_sign = 1;
	f->sign.verify = stub_verify;
	f->sign.sign = stub_sign;
	f->sign.ctx = &f->stub;
}

static void stub_reset(stub_t *s)
{
	s->calls = 0;
	s->keys_seen = 0;
	memset(s->key_seen, 0, sizeof(s->key_seen));
}

/* Issue a real, signed revocation into `bytes` and open a view over it.
 *
 * THE FIXTURES BUILD REAL RECORDS NOW. They used to fill a struct and point
 * every one of them at a single shared `REGION` string literal, which was
 * possible only because nothing related a record's bytes to its fields --
 * the design defect wearing its test-suite costume. */
static void issue_keys(struct fixture *f, uint8_t *bytes, fzn_revocation_record_t *view,
                       const uint8_t *issuer_key, const fzn_cap_id_t *capability,
                       const uint8_t *grantee_key)
{
	f->stub.identity = issuer_key[0];

	if (fzn_revocation_issue(issuer_key, capability, grantee_key, 1000, 0u, NULL, &f->sign, bytes) !=
	    FZN_CHAIN_OK) {
		fprintf(stderr, "  FAIL revocation_test.c: the fixture could not issue a revocation\n");
		failures++;
		return;
	}
	if (fzn_revocation_open(bytes, FZN_REVOCATION_LEN, view) != FZN_CHAIN_OK) {
		fprintf(stderr, "  FAIL revocation_test.c: the fixture issued a record that will not open\n");
		failures++;
	}
	stub_reset(&f->stub);
}

/* A batch of ROOT-ISSUED offers over records the fixtures built.
 *
 * `fzn_revocation_merge` takes offers rather than records (2026-08-28),
 * because each member of a batch may be issued by a different key and so may
 * need a different chain. The cases below are the old world -- every record
 * the root's -- so they say so once, here, rather than at every call. The
 * grantor-issued cases build their offers by hand, which is the point of
 * them. */
static void offers_from(fzn_revocation_offer_t *out, const fzn_revocation_record_t *recs,
                        size_t count)
{
	for (size_t i = 0; i < count; i++)
		out[i] = fzn_revocation_offer_root(recs[i]);
}

/* The same, named by seed, which is what nearly every case here wants. */
static void issue(struct fixture *f, uint8_t *bytes, fzn_revocation_record_t *view,
                  uint8_t issuer, uint8_t cap, uint8_t grantee)
{
	uint8_t issuer_key[FZN_PUBKEY_LEN], grantee_key[FZN_PUBKEY_LEN];
	fzn_cap_id_t capability;

	key(issuer_key, issuer);
	key(grantee_key, grantee);
	capability_id(&capability, cap);
	issue_keys(f, bytes, view, issuer_key, &capability, grantee_key);
}

/* Mint one hop, signed by `grantor_seed`, and open a view over it.
 *
 * `fzn_chain_mint` is used for EVERY hop rather than `fzn_chain_delegate`
 * for the later ones, and the difference matters to what these cases can
 * build: mint signs a hop with whatever grantor it is handed and asks
 * nothing about the chain behind it, so a fixture can assemble a chain of
 * any depth without first holding one. Delegate would re-verify at each
 * step, which is a different function's contract and not what is under test
 * here. */
static void mint_hop(struct fixture *f, uint8_t *bytes, fzn_chain_hop_t *hop,
                     uint8_t grantor_seed, uint8_t grantee_seed, const fzn_cap_id_t *capability,
                     uint64_t issued_at, uint64_t expires_at, int delegable)
{
	uint8_t grantor[FZN_PUBKEY_LEN], grantee[FZN_PUBKEY_LEN];

	key(grantor, grantor_seed);
	key(grantee, grantee_seed);
	f->stub.identity = grantor_seed;

	if (fzn_chain_mint(grantor, grantee, capability, issued_at, expires_at, delegable,
	                   &f->sign, bytes) != FZN_CHAIN_OK) {
		fprintf(stderr, "  FAIL revocation_test.c: the fixture could not mint a hop\n");
		failures++;
		return;
	}
	if (fzn_hop_open(bytes, FZN_HOP_LEN, hop) != FZN_CHAIN_OK) {
		fprintf(stderr, "  FAIL revocation_test.c: the fixture minted a hop that will not open\n");
		failures++;
	}
	stub_reset(&f->stub);
}

/* ---- the layout ------------------------------------------------------- */

static void test_layout_and_round_trip(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN], again[FZN_REVOCATION_LEN];
	fzn_revocation_record_t rec;
	uint8_t issuer[FZN_PUBKEY_LEN], grantee[FZN_PUBKEY_LEN];
	fzn_cap_id_t cap;

	/* The table, written out here from the header's own offsets so that a
	 * layout change has to be made twice and agreed both times.
	 *
	 *    0    1  version
	 *    1    1  object       REVOCATION or WITHDRAWAL
	 *    2   32  capability
	 *   34   32  grantee
	 *   66   32  issuer
	 *   98    8  issued_at
	 *  106   32  supersedes   the record this one answers, or zero
	 *  138    8  epoch        the k-of-n cycle, sec 400
	 *  146   32  cut          the grantee's last act still trusted, sec 496
	 *  178   64  signature
	 */
	CHECK(FZN_REVOCATION_BODY_LEN == 178u, "revocation body is %u bytes, the table says 178",
	      (unsigned)FZN_REVOCATION_BODY_LEN);
	CHECK(FZN_REVOCATION_LEN == 242u, "revocation is %u bytes, the table says 242",
	      (unsigned)FZN_REVOCATION_LEN);
	CHECK(FZN_REV_OFF_CUT == 146u, "cut is at %u, the table says 146", (unsigned)FZN_REV_OFF_CUT);
	CHECK(FZN_REV_OFF_EPOCH == 138u, "epoch is at %u, the table says 138",
	      (unsigned)FZN_REV_OFF_EPOCH);
	CHECK(FZN_REV_OFF_SUPERSEDES == 106u, "supersedes is at %u, the table says 106",
	      (unsigned)FZN_REV_OFF_SUPERSEDES);
	CHECK(FZN_REV_OFF_SIGNATURE == FZN_REVOCATION_BODY_LEN,
	      "the signature does not begin where the body ends");
	/* IT IS SIGNED, and that is what makes it worth having: a supersedes a
	 * relay could rewrite would let one turn a chained re-revocation into
	 * an un-chained one in flight. */
	CHECK(FZN_REV_OFF_SUPERSEDES + FZN_REVOCATION_ID_LEN <= FZN_REV_OFF_SIGNATURE,
	      "supersedes lies outside the signed body");

	fixture_init(&f);
	key(issuer, 0);
	key(grantee, 5);
	capability_id(&cap, 0xc0);

	CHECK(fzn_revocation_encode(bytes, (uint8_t)FZN_OBJECT_REVOCATION, issuer, &cap,
	                            grantee, 0x0102030405060708ull, 0u, NULL, NULL) == FZN_CHAIN_OK,
	      "encoding a revocation failed");
	CHECK(bytes[FZN_REV_OFF_VERSION] == 1u, "version byte is %u, wanted 1",
	      bytes[FZN_REV_OFF_VERSION]);
	CHECK(bytes[FZN_REV_OFF_OBJECT] == 129u,
	      "object byte is %u, wanted FZN_OBJECT_REVOCATION", bytes[FZN_REV_OFF_OBJECT]);
	/* Big-endian, spelled out rather than only round-tripped through this
	 * library's own accessors -- which would pass just as happily on bytes
	 * nobody else can read. */
	CHECK(bytes[FZN_REV_OFF_ISSUED_AT] == 0x01u && bytes[FZN_REV_OFF_ISSUED_AT + 7u] == 0x08u,
	      "issued_at is not big-endian");

	/* encode -> open -> read reproduces the fields... */
	CHECK(fzn_revocation_open(bytes, FZN_REVOCATION_LEN, &rec) == FZN_CHAIN_OK, "open");
	CHECK(fzn_ct_memeq(fzn_revocation_issuer(rec), issuer, FZN_PUBKEY_LEN),
	      "issuer did not survive the round trip");
	CHECK(fzn_ct_memeq(fzn_revocation_grantee(rec), grantee, FZN_PUBKEY_LEN),
	      "grantee did not survive the round trip");
	CHECK(fzn_ct_memeq(fzn_revocation_capability(rec), cap.b, FZN_CAP_ID_LEN),
	      "capability did not survive the round trip");
	CHECK(fzn_revocation_issued_at(rec) == 0x0102030405060708ull,
	      "issued_at did not survive the round trip");

	/* ...and open -> re-encode reproduces the bytes, which is the half
	 * that says the accessors and the encoder describe one layout. */
	CHECK(fzn_revocation_encode(again, (uint8_t)FZN_OBJECT_REVOCATION,
	                            fzn_revocation_issuer(rec),
	                            fzn_revocation_capability(rec), fzn_revocation_grantee(rec),
	                            fzn_revocation_issued_at(rec), 0u,
	                            fzn_revocation_supersedes(rec), NULL) == FZN_CHAIN_OK,
	      "re-encoding from the accessors failed");
	CHECK(memcmp(again, bytes, FZN_REVOCATION_BODY_LEN) == 0,
	      "re-encoding what the accessors read did not reproduce the signed bytes");
}

/* THE COLLISION THE `supersedes` FIELD EXISTS FOR, AND IT IS REAL HERE.
 *
 * Reported by fuzzypickles from their own implementation: revoke a pair,
 * withdraw it, revoke it again, and the third record is byte-identical to
 * the first. Same capability, same grantee, same issuer, the same
 * `issued_at` at one-second resolution, and a deterministic signer -- so it
 * hashes to the record the withdrawal names, and any reader refusing "the
 * revocation this withdrawal undid" refuses it. The pair becomes revocable
 * once, withdrawable once, and never revocable again.
 *
 * Confirmed in this tree before the field was added: nothing in the record
 * varied between two revocations of one triple. This case pins BOTH halves
 * -- that the collision is real without chaining, and that naming the
 * earlier record removes it -- because a test of only the second half would
 * pass against a field nothing needed. */
static void test_a_reissue_is_a_different_record(void)
{
	struct fixture f;
	uint8_t first[FZN_REVOCATION_LEN], again[FZN_REVOCATION_LEN];
	uint8_t chained[FZN_REVOCATION_LEN];
	uint8_t issuer[FZN_PUBKEY_LEN], grantee[FZN_PUBKEY_LEN];
	uint8_t id[FZN_REVOCATION_ID_LEN];
	fzn_cap_id_t cap;
	size_t i;

	fixture_init(&f);
	key(issuer, 0);
	key(grantee, 5);
	capability_id(&cap, 0xc0);
	for (i = 0; i < sizeof(id); i++)
		id[i] = (uint8_t)(0xa0u + i);

	f.stub.identity = 0;
	CHECK(fzn_revocation_issue(issuer, &cap, grantee, 1000, 0u, NULL, &f.sign, first) ==
	              FZN_CHAIN_OK, "the first revocation was refused");
	CHECK(fzn_revocation_issue(issuer, &cap, grantee, 1000, 0u, NULL, &f.sign, again) ==
	              FZN_CHAIN_OK, "the second revocation was refused");

	/* THE HAZARD, ASSERTED RATHER THAN DESCRIBED. If this ever stops being
	 * true the field below has lost its reason and somebody should know. */
	CHECK(memcmp(first, again, FZN_REVOCATION_LEN) == 0,
	      "two revocations of one triple at one instant already differ, so the "
	      "chaining field is defending against something that is no longer there");

	CHECK(fzn_revocation_reissue(issuer, &cap, grantee, 1000, 0u, id, NULL, &f.sign, chained) ==
	              FZN_CHAIN_OK, "the chained reissue was refused");
	CHECK(memcmp(first, chained, FZN_REVOCATION_LEN) != 0,
	      "a reissue naming the record it supersedes is still byte-identical to it");

	/* And it differs in the field it is supposed to differ in, rather than
	 * anywhere else -- everything up to `supersedes` must still match. */
	CHECK(memcmp(first, chained, FZN_REV_OFF_SUPERSEDES) == 0,
	      "a reissue changed a field other than supersedes");

	/* A reissue that names nothing is `issue` spelled the long way, and a
	 * caller reaching for it believes it is chaining. */
	CHECK(fzn_revocation_reissue(issuer, &cap, grantee, 1000, 0u, NULL, NULL, &f.sign, chained) ==
	              FZN_CHAIN_ERR_MALFORMED, "a reissue naming nothing was accepted");
	memset(id, 0, sizeof(id));
	CHECK(fzn_revocation_reissue(issuer, &cap, grantee, 1000, 0u, id, NULL, &f.sign, chained) ==
	              FZN_CHAIN_ERR_MALFORMED, "a reissue naming all-zero was accepted");
}

/* A WITHDRAWAL IS THE SAME SHAPE AND THE OPPOSITE STATEMENT, so the tag is
 * the only thing between them and it is inside the signed range. */
/* A REISSUE OVER A LIVE REVOCATION ADVANCES THE STORED ID, and until this
 * case the line that does it had never run.
 *
 * Found by coverage 2026-09-04: `revocation.c`'s `memcpy(entry->id, id, ...)`
 * in the not-withdrawn branch was the only NEVER-EXECUTED line in the file,
 * and its own comment states what its absence costs -- "the pair would then
 * be revocable, reissuable, and unwithdrawable". project.md sec 65.
 *
 * WHY NOTHING REACHED IT. The branch needs a store already holding the pair
 * as LIVE, and a record that is neither the same one nor unchained: a reissue
 * naming the held id. The withdrawal cases build a WITHDRAWN entry, the
 * duplicate cases re-admit the SAME record, and the chaining cases exercise
 * the REFUSAL. This is the one arrangement that changes the store while
 * leaving the authorization answer alone -- which is exactly why it looks
 * like nothing worth storing, and is what the comment there says.
 *
 * THE CONTROL IS THE SUPERSEDED ID BEING REFUSED. Asserting only that a
 * withdrawal of the current record is admitted would pass against a store
 * that admits any withdrawal at all; the pair of assertions is what shows the
 * id MOVED rather than that the store is lax. */
static void test_a_reissue_over_a_live_revocation_advances_the_id(void)
{
	struct fixture f;
	uint8_t first[FZN_REVOCATION_LEN], again[FZN_REVOCATION_LEN];
	uint8_t wd[FZN_REVOCATION_LEN];
	uint8_t issuer[FZN_PUBKEY_LEN], grantee[FZN_PUBKEY_LEN];
	uint8_t id_first[FZN_REVOCATION_ID_LEN], id_again[FZN_REVOCATION_ID_LEN];
	fzn_revocation_record_t rec;
	fzn_cap_id_t cap;

	fixture_init(&f);
	key(issuer, 0);
	key(grantee, 5);
	capability_id(&cap, 0xc0);

	f.stub.identity = issuer[0];
	CHECK(fzn_revocation_issue(issuer, &cap, grantee, 1000, 0u, NULL, &f.sign, first) ==
	              FZN_CHAIN_OK,
	      "the first revocation was refused");
	stub_reset(&f.stub);
	CHECK(stub_hash(NULL, id_first, sizeof(id_first), first, FZN_REVOCATION_LEN),
	      "the fixture could not hash the first revocation");
	CHECK(fzn_revocation_open(first, FZN_REVOCATION_LEN, &rec) == FZN_CHAIN_OK,
	      "the first revocation will not open");
	{
		/* THE GENERATION, which is the only thing connecting this
		 * store to `chain/memo.h`. A memo caches a chain verdict and
		 * can only tell that a revocation has landed by this number
		 * moving; if it does not move, a revoked peer keeps a cached
		 * authorisation for as long as the entry lives. Asserted here
		 * rather than in memo_test because this is the suite that can
		 * admit a real record. sec 354. */
		uint64_t before = fzn_revocation_generation(&f.store);

		CHECK(before != 0,
		      "a store's generation starts at zero, which is the value "
		      "a memset memo entry carries");
		CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(rec),
		                           issuer, &f.sign, &HASH_OPS, NULL)
		          == FZN_CHAIN_OK,
		      "the first revocation was not admitted");
		CHECK(fzn_revocation_generation(&f.store) != before,
		      "admitting a revocation did not move the generation -- a "
		      "memo would go on authorising the peer it revoked");
	}

	/* THE REISSUE, CHAINED TO WHAT IS HELD. The pair was revoked and stays
	 * revoked, so nothing about authorisation changes across this. */
	f.stub.identity = issuer[0];
	CHECK(fzn_revocation_reissue(issuer, &cap, grantee, 2000, 0u, id_first, NULL, &f.sign, again) ==
	              FZN_CHAIN_OK,
	      "the chained reissue could not be minted");
	stub_reset(&f.stub);
	CHECK(stub_hash(NULL, id_again, sizeof(id_again), again, FZN_REVOCATION_LEN),
	      "the fixture could not hash the reissue");
	CHECK(memcmp(id_first, id_again, sizeof(id_first)) != 0,
	      "the reissue hashes to the same id as the record it supersedes, so this "
	      "case could not tell an advanced id from a stale one");
	CHECK(fzn_revocation_open(again, FZN_REVOCATION_LEN, &rec) == FZN_CHAIN_OK,
	      "the reissue will not open");
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(rec), issuer, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "a reissue chained to the revocation this store holds was refused");
	CHECK(f.store.used == 1,
	      "the reissue appended a second entry rather than advancing the one held");
	CHECK(fzn_revocation_covers(&f.store, issuer, &cap, grantee) == 1,
	      "the pair stopped being revoked across a reissue, which is not what a "
	      "reissue does");

	/* THE CONTROL. A withdrawal naming the SUPERSEDED record must be
	 * refused, or the admission below says nothing about which record the
	 * store thinks is current. */
	f.stub.identity = issuer[0];
	CHECK(fzn_revocation_issue_withdrawal(issuer, &cap, grantee, 3000, 0u, id_first, &f.sign,
	                                      wd) == FZN_CHAIN_OK,
	      "the withdrawal of the superseded record could not be minted");
	stub_reset(&f.stub);
	CHECK(fzn_revocation_open(wd, FZN_REVOCATION_LEN, &rec) == FZN_CHAIN_OK,
	      "that withdrawal will not open");
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(rec), issuer, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_ERR_UNKNOWN_TARGET,
	      "a withdrawal naming the SUPERSEDED revocation was applied, so the store "
	      "is not tracking which record is current");
	CHECK(fzn_revocation_covers(&f.store, issuer, &cap, grantee) == 1,
	      "and it un-revoked the pair on the strength of it");

	/* AND THE CURRENT ONE IS ADMITTED, which is the whole of what the
	 * advance buys. Without it this is refused as a mismatch too, and the
	 * pair is revocable, reissuable and unwithdrawable for ever -- nothing
	 * expires here. */
	f.stub.identity = issuer[0];
	CHECK(fzn_revocation_issue_withdrawal(issuer, &cap, grantee, 4000, 0u, id_again, &f.sign,
	                                      wd) == FZN_CHAIN_OK,
	      "the withdrawal of the current record could not be minted");
	stub_reset(&f.stub);
	CHECK(fzn_revocation_open(wd, FZN_REVOCATION_LEN, &rec) == FZN_CHAIN_OK,
	      "that withdrawal will not open");
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(rec), issuer, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "the issuer's withdrawal of its own CURRENT revocation was refused, so a "
	      "reissued pair can never be withdrawn");
	CHECK(fzn_revocation_covers(&f.store, issuer, &cap, grantee) == 0,
	      "the pair is still revoked after the record covering it was withdrawn");
}

/* THE RE-REVOCATION-OVER-A-WITHDRAWAL CHAIN BINDING READS THE WHOLE ID.
 *
 * A pair that has been revoked and then withdrawn keeps, in `entry->id`, the
 * id of the revocation the withdrawal undid. revocation.c requires a
 * genuinely new revocation over that withdrawal to NAME a predecessor: its
 * `supersedes` must not be zero. sec 326 wrote this case against the compare
 * that stood then -- `supersedes` had to equal `entry->id`, and a near miss
 * was the value that decided the read length. sec 359 removed that compare,
 * and the property came with it onto the one that now decides.
 *
 * The decisive value is therefore the other way round: a `supersedes` that is
 * zero in every byte BUT ITS LAST names something, and only a whole-length
 * compare against zero can tell. A prefix read calls it nothing, refuses the
 * record, drains the deficit, and leaves a pair the root revoked reading
 * unrevoked with nothing left asking -- which is the sec 358 failure reached
 * by a different route.
 *
 * The other cases drive this compare only with an all-zero `supersedes` and
 * with a full hash. This is the one-byte value that decides its length. */
static void test_a_re_revocation_over_a_withdrawal_reads_the_whole_id(void)
{
	struct fixture f;
	uint8_t first[FZN_REVOCATION_LEN], wd[FZN_REVOCATION_LEN];
	uint8_t again[FZN_REVOCATION_LEN], fresh[FZN_REVOCATION_LEN];
	uint8_t issuer[FZN_PUBKEY_LEN], grantee[FZN_PUBKEY_LEN];
	uint8_t id_first[FZN_REVOCATION_ID_LEN], id_again[FZN_REVOCATION_ID_LEN];
	uint8_t near_zero[FZN_REVOCATION_ID_LEN];
	fzn_revocation_record_t rec;
	fzn_cap_id_t cap;

	fixture_init(&f);
	key(issuer, 0); /* the root, so every record is entitled without a chain */
	key(grantee, 5);
	capability_id(&cap, 0xc0);

	/* Revoke, hashing the record to the id the withdrawal must name. */
	f.stub.identity = issuer[0];
	CHECK(fzn_revocation_issue(issuer, &cap, grantee, 1000, 0u, NULL, &f.sign, first) == FZN_CHAIN_OK,
	      "the revocation was refused");
	stub_reset(&f.stub);
	CHECK(stub_hash(NULL, id_first, sizeof(id_first), first, FZN_REVOCATION_LEN),
	      "the fixture could not hash the revocation");
	CHECK(fzn_revocation_open(first, FZN_REVOCATION_LEN, &rec) == FZN_CHAIN_OK, "open");
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(rec), issuer, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_OK, "admit");

	/* Withdraw it: the pair is no longer revoked, and `entry->id` still names
	 * `first` -- the record a re-revocation used to have to chain to. */
	f.stub.identity = issuer[0];
	CHECK(fzn_revocation_issue_withdrawal(issuer, &cap, grantee, 2000, 0u, id_first, &f.sign,
	                                      wd) == FZN_CHAIN_OK, "the withdrawal was refused");
	stub_reset(&f.stub);
	CHECK(fzn_revocation_open(wd, FZN_REVOCATION_LEN, &rec) == FZN_CHAIN_OK, "open withdrawal");
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(rec), issuer, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_OK, "admit withdrawal");
	CHECK(fzn_revocation_covers(&f.store, issuer, &cap, grantee) == 0,
	      "the pair is still revoked after its withdrawal, so nothing below is testing "
	      "a re-revocation over a withdrawal");

	/* A re-revocation naming a predecessor this host has never seen, in the
	 * one byte a prefix compare against zero would not read. It is not
	 * `id_first` and is not meant to be: sec 359 asks whether the record
	 * names anything, not whether it names ours. */
	memset(near_zero, 0, sizeof(near_zero));
	near_zero[FZN_REVOCATION_ID_LEN - 1u] = 0x01u;
	f.stub.identity = issuer[0];
	CHECK(fzn_revocation_reissue(issuer, &cap, grantee, 3000, 0u, near_zero, NULL, &f.sign, again) ==
	              FZN_CHAIN_OK, "the one-byte re-revocation could not be minted");
	stub_reset(&f.stub);
	CHECK(stub_hash(NULL, id_again, sizeof(id_again), again, FZN_REVOCATION_LEN),
	      "the fixture could not hash the re-revocation");
	CHECK(fzn_revocation_open(again, FZN_REVOCATION_LEN, &rec) == FZN_CHAIN_OK, "open one-byte");
	{
		/* NOT REVOKED becomes REVOKED here, which is the largest
		 * answer this store can change -- and it did not move the
		 * generation until sec 356, so a chain memo went on
		 * authorising a peer this record re-revokes. Asserted here
		 * because this is the one place a withdrawn entry is brought
		 * back. */
		uint64_t before = fzn_revocation_generation(&f.store);

		CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(rec),
		                           issuer, &f.sign, &HASH_OPS, NULL)
		          == FZN_CHAIN_OK,
		      "a re-revocation whose `supersedes` is non-zero only in its last "
		      "byte was read as naming nothing, so the zero compare stops short "
		      "of the whole id");
		CHECK(fzn_revocation_generation(&f.store) != before,
		      "un-withdrawing a revocation did not move the generation -- a "
		      "cache would keep authorising the pair it just re-revoked");
	}
	CHECK(fzn_revocation_covers(&f.store, issuer, &cap, grantee) == 1,
	      "the one-byte re-revocation did not re-revoke the pair");

	/* CONTROL: an ALL-zero `supersedes` over a withdrawal is refused, so the
	 * acceptance above was for the byte and not because everything is taken.
	 * Withdraw the record just admitted to reach the same branch again. */
	f.stub.identity = issuer[0];
	CHECK(fzn_revocation_issue_withdrawal(issuer, &cap, grantee, 4000, 0u, id_again, &f.sign,
	                                      wd) == FZN_CHAIN_OK,
	      "the second withdrawal could not be minted");
	stub_reset(&f.stub);
	CHECK(fzn_revocation_open(wd, FZN_REVOCATION_LEN, &rec) == FZN_CHAIN_OK, "open second");
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(rec), issuer, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_OK, "admit second withdrawal");
	CHECK(fzn_revocation_covers(&f.store, issuer, &cap, grantee) == 0,
	      "the second withdrawal did not restore the pair");
	f.stub.identity = issuer[0];
	CHECK(fzn_revocation_issue(issuer, &cap, grantee, 5000, 0u, NULL, &f.sign, fresh) == FZN_CHAIN_OK,
	      "the un-chained revocation could not be minted");
	stub_reset(&f.stub);
	CHECK(fzn_revocation_open(fresh, FZN_REVOCATION_LEN, &rec) == FZN_CHAIN_OK, "open fresh");
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(rec), issuer, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_ERR_UNKNOWN_TARGET,
	      "a revocation naming nothing was admitted over a withdrawal");
	CHECK(fzn_revocation_covers(&f.store, issuer, &cap, grantee) == 0,
	      "the un-chained revocation re-revoked the pair");
}

static void test_a_withdrawal_is_its_own_object(void)
{
	struct fixture f;
	uint8_t rev[FZN_REVOCATION_LEN], wd[FZN_REVOCATION_LEN];
	uint8_t issuer[FZN_PUBKEY_LEN], grantee[FZN_PUBKEY_LEN];
	uint8_t id[FZN_REVOCATION_ID_LEN];
	fzn_revocation_record_t rec;
	fzn_cap_id_t cap;
	size_t i;

	fixture_init(&f);
	key(issuer, 0);
	key(grantee, 5);
	capability_id(&cap, 0xc0);
	for (i = 0; i < sizeof(id); i++)
		id[i] = (uint8_t)(0xa0u + i);

	f.stub.identity = 0;
	CHECK(fzn_revocation_issue_withdrawal(issuer, &cap, grantee, 1000, 0u, id, &f.sign, wd) ==
	              FZN_CHAIN_OK, "a withdrawal was refused");
	CHECK(fzn_revocation_open(wd, FZN_REVOCATION_LEN, &rec) == FZN_CHAIN_OK,
	      "a withdrawal will not open");
	CHECK(fzn_revocation_is_withdrawal(rec) == 1, "a withdrawal does not say it is one");
	CHECK(memcmp(fzn_revocation_supersedes(rec), id, sizeof(id)) == 0,
	      "a withdrawal did not carry the record it names");

	/* The same triple as a revocation: every field but the tag agrees, and
	 * the two are still different bytes. A reader that ignored the tag
	 * would see one record. */
	CHECK(fzn_revocation_reissue(issuer, &cap, grantee, 1000, 0u, id, NULL, &f.sign, rev) ==
	              FZN_CHAIN_OK, "the revocation twin was refused");
	CHECK(memcmp(rev, wd, FZN_REVOCATION_LEN) != 0,
	      "a revocation and a withdrawal of the same pair are the same bytes");
	CHECK(memcmp(rev + FZN_REV_OFF_CAPABILITY, wd + FZN_REV_OFF_CAPABILITY,
	             FZN_REV_OFF_SIGNATURE - FZN_REV_OFF_CAPABILITY) == 0,
	      "they differ somewhere other than the object tag");
	CHECK(fzn_revocation_open(rev, FZN_REVOCATION_LEN, &rec) == FZN_CHAIN_OK &&
	              fzn_revocation_is_withdrawal(rec) == 0,
	      "a revocation reports itself a withdrawal");

	/* A WITHDRAWAL NAMING NOTHING NAMES NOTHING, refused by the encoder
	 * and by the parser. Stored, it would answer "not revoked" for a pair
	 * whose revocation it never undid -- a permanent grant nobody signed
	 * for. */
	memset(id, 0, sizeof(id));
	CHECK(fzn_revocation_issue_withdrawal(issuer, &cap, grantee, 1000, 0u, id, &f.sign, wd) ==
	              FZN_CHAIN_ERR_MALFORMED, "a withdrawal naming all-zero was minted");
	CHECK(fzn_revocation_encode(wd, (uint8_t)FZN_OBJECT_WITHDRAWAL, issuer, &cap, grantee,
	                            1000, 0u, NULL, NULL) == FZN_CHAIN_ERR_MALFORMED,
	      "a withdrawal naming nothing was encoded");

	/* And the parser refuses it independently, so a record arriving from a
	 * peer that used a different encoder is refused too. */
	CHECK(fzn_revocation_issue_withdrawal(issuer, &cap, grantee, 1000, 0u,
	                                      (const uint8_t[FZN_REVOCATION_ID_LEN]){ 1 },
	                                      &f.sign, wd) == FZN_CHAIN_OK,
	      "the fixture could not mint a withdrawal to corrupt");
	memset(wd + FZN_REV_OFF_SUPERSEDES, 0, FZN_REVOCATION_ID_LEN);
	CHECK(fzn_revocation_open(wd, FZN_REVOCATION_LEN, &rec) == FZN_CHAIN_ERR_SHAPE,
	      "a withdrawal whose target was zeroed in flight still opens");
}

static void test_open_refuses_what_is_not_our_shape(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN];
	fzn_revocation_record_t rec;

	fixture_init(&f);
	issue(&f, bytes, &rec, 0, 0xc0, 5);

	CHECK(fzn_revocation_open(bytes, FZN_REVOCATION_LEN, &rec) == FZN_CHAIN_OK,
	      "the positive control does not open, so every refusal below proves nothing");

	CHECK(fzn_revocation_open(bytes, FZN_REVOCATION_LEN - 1u, &rec) == FZN_CHAIN_ERR_SHAPE,
	      "a record one byte short was accepted");
	CHECK(fzn_revocation_open(bytes, FZN_REVOCATION_LEN + 1u, &rec) == FZN_CHAIN_ERR_SHAPE,
	      "a record with a trailing byte was accepted, so the length is not exact");

	bytes[FZN_REV_OFF_VERSION] = 2u;
	CHECK(fzn_revocation_open(bytes, FZN_REVOCATION_LEN, &rec) == FZN_CHAIN_ERR_SHAPE,
	      "a record claiming version 2 was accepted");
	bytes[FZN_REV_OFF_VERSION] = 1u;

	/* THE DOMAIN SEPARATION EARNING ITS PLACE. One root key signs hops and
	 * revocations through the same seam, so without this byte -- inside
	 * the signed range -- a signature made for one could be presented as
	 * the other wherever the encodings can be made to collide. */
	bytes[FZN_REV_OFF_OBJECT] = (uint8_t)FZN_OBJECT_HOP;
	CHECK(fzn_revocation_open(bytes, FZN_REVOCATION_LEN, &rec) == FZN_CHAIN_ERR_SHAPE,
	      "an otherwise valid revocation tagged as a hop was accepted as a revocation");
	bytes[FZN_REV_OFF_OBJECT] = (uint8_t)FZN_OBJECT_REVOCATION;
	CHECK(fzn_revocation_open(bytes, FZN_REVOCATION_LEN, &rec) == FZN_CHAIN_OK,
	      "putting the object byte back did not restore the control");

	CHECK(fzn_revocation_open(NULL, FZN_REVOCATION_LEN, &rec) == FZN_CHAIN_ERR_MALFORMED,
	      "null bytes");
	CHECK(fzn_revocation_open(bytes, FZN_REVOCATION_LEN, NULL) == FZN_CHAIN_ERR_MALFORMED,
	      "null out");
}

/* ---- admission -------------------------------------------------------- */

/* Mint a revocation, admit it, and hand back its identity. */
static int revoke_and_id(struct fixture *f, const uint8_t *issuer, const fzn_cap_id_t *cap,
                         const uint8_t *grantee, uint64_t at, uint8_t *bytes,
                         uint8_t id[FZN_REVOCATION_ID_LEN])
{
	fzn_revocation_record_t r;

	f->stub.identity = issuer[0];
	if (fzn_revocation_issue(issuer, cap, grantee, at, 0u, NULL, &f->sign, bytes) != FZN_CHAIN_OK)
		return 0;
	if (fzn_revocation_open(bytes, FZN_REVOCATION_LEN, &r) != FZN_CHAIN_OK)
		return 0;
	if (!stub_hash(NULL, id, FZN_REVOCATION_ID_LEN, bytes, FZN_REVOCATION_LEN))
		return 0;
	stub_reset(&f->stub);
	return fzn_revocation_admit(&f->store, fzn_revocation_offer_root(r), f->root, &f->sign,
	                            &HASH_OPS, NULL) == FZN_CHAIN_OK;
}

/* A WITHDRAWAL RESTORES, AND THE ENTRY STAYS.
 *
 * The whole point of the design: a revoked pair could not be brought back at
 * all, so a revoked host was locked out of that capability permanently.
 *
 * PRESENCE IS NOT THE ANSWER, AND THIS PINS BOTH HALVES. After the
 * withdrawal `fzn_revocation_covers` says no and `fzn_revocation_known` says
 * yes, because the entry is still there. Removing it instead would make a
 * re-relayed copy of the withdrawn revocation indistinguishable from a new
 * one -- re-admitted on every propagation round from every peer that had not
 * heard the withdrawal, which is a loop rather than a single resurrection. */
static void test_a_withdrawal_restores_and_the_entry_remains(void)
{
	struct fixture f;
	uint8_t rev[FZN_REVOCATION_LEN], wd[FZN_REVOCATION_LEN];
	uint8_t id[FZN_REVOCATION_ID_LEN];
	uint8_t grantee[FZN_PUBKEY_LEN];
	fzn_revocation_record_t r;
	fzn_cap_id_t cap;

	fixture_init(&f);
	key(grantee, 5);
	capability_id(&cap, 0xc0);

	CHECK(revoke_and_id(&f, f.root, &cap, grantee, 1000, rev, id),
	      "the fixture could not revoke");
	CHECK(fzn_revocation_covers(&f.store, f.root, &cap, grantee) == 1,
	      "a revocation this store just admitted does not cover its pair");

	f.stub.identity = f.root[0];
	CHECK(fzn_revocation_issue_withdrawal(f.root, &cap, grantee, 2000, 0u, id, &f.sign, wd) ==
	              FZN_CHAIN_OK, "the withdrawal was not minted");
	CHECK(fzn_revocation_open(wd, FZN_REVOCATION_LEN, &r) == FZN_CHAIN_OK,
	      "the withdrawal will not open");
	stub_reset(&f.stub);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "a withdrawal naming a held revocation was refused");

	CHECK(fzn_revocation_covers(&f.store, f.root, &cap, grantee) == 0,
	      "the pair is still revoked after its revocation was withdrawn");
	CHECK(fzn_revocation_known(&f.store, f.root, &cap, grantee) == 1,
	      "the entry was removed, so a stale copy of the withdrawn revocation "
	      "can no longer be told from a new one");
	CHECK(f.store.used == 1,
	      "the store holds %zu entries, wanted 1 -- a withdrawal must replace "
	      "rather than append", f.store.used);

	/* IDEMPOTENT. Two peers both telling you is what propagation looks
	 * like every time it works. */
	stub_reset(&f.stub);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "a second copy of the same withdrawal was refused");
	CHECK(f.store.used == 1 &&
	              fzn_revocation_covers(&f.store, f.root, &cap, grantee) == 0,
	      "a second copy of the withdrawal changed the answer");
}

/* THE STALE COPY, AND THE RE-REVOCATION THAT MUST NOT LOOK LIKE ONE.
 *
 * This is the case fuzzypickles found by running it, and it is why the
 * record carries `supersedes` at all. After a withdrawal:
 *
 *   - the SAME revocation arriving again is a peer that has not heard the
 *     withdrawal. It is ignored, not refused: nothing is wrong.
 *   - a NEW revocation minted with `fzn_revocation_issue` is byte-identical
 *     to the first, so it cannot be told apart -- and this is where that is
 *     refused rather than in a sentence somebody has to have read.
 *   - a reissue naming the withdrawn record is the real thing and revokes
 *     again.
 */
static void test_a_reissue_after_a_withdrawal(void)
{
	struct fixture f;
	uint8_t rev[FZN_REVOCATION_LEN], wd[FZN_REVOCATION_LEN];
	uint8_t again[FZN_REVOCATION_LEN], chained[FZN_REVOCATION_LEN];
	uint8_t id[FZN_REVOCATION_ID_LEN];
	uint8_t grantee[FZN_PUBKEY_LEN];
	fzn_revocation_record_t r;
	fzn_cap_id_t cap;

	fixture_init(&f);
	key(grantee, 5);
	capability_id(&cap, 0xc0);

	CHECK(revoke_and_id(&f, f.root, &cap, grantee, 1000, rev, id),
	      "the fixture could not revoke");
	f.stub.identity = f.root[0];
	CHECK(fzn_revocation_issue_withdrawal(f.root, &cap, grantee, 2000, 0u, id, &f.sign, wd) ==
	              FZN_CHAIN_OK, "the withdrawal was not minted");
	CHECK(fzn_revocation_open(wd, FZN_REVOCATION_LEN, &r) == FZN_CHAIN_OK, "open");
	stub_reset(&f.stub);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_OK, "withdrawal refused");

	/* THE STALE COPY. Ignored and not refused -- a peer being behind is
	 * the network converging, not a fault to raise an alarm on. */
	CHECK(fzn_revocation_open(rev, FZN_REVOCATION_LEN, &r) == FZN_CHAIN_OK, "reopen");
	stub_reset(&f.stub);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "a re-relayed copy of the withdrawn revocation was reported as an error");
	CHECK(fzn_revocation_covers(&f.store, f.root, &cap, grantee) == 0,
	      "a re-relayed copy of the withdrawn revocation re-revoked the pair, which "
	      "would happen again on every propagation round from every peer behind");

	/* THE UN-CHAINED RE-REVOCATION. `issue` writes a zero `supersedes`,
	 * and the record it produces is byte-identical to the first, so it
	 * cannot be distinguished from the stale copy above. Refused HERE,
	 * which is what makes the chaining rule a mechanism. */
	f.stub.identity = f.root[0];
	CHECK(fzn_revocation_issue(f.root, &cap, grantee, 1000, 0u, NULL, &f.sign, again) ==
	              FZN_CHAIN_OK, "minting an unchained re-revocation failed");
	CHECK(memcmp(again, rev, FZN_REVOCATION_LEN) == 0,
	      "the unchained re-revocation is not byte-identical to the first, so this "
	      "case is no longer testing what it was written for");

	/* AND ONE THAT IS NOT BYTE-IDENTICAL, WHICH IS THE CASE THAT REACHES
	 * THE CHAINING RULE. A later `issued_at` gives different bytes and so
	 * a different identity, so it is not the stale copy -- it is a new
	 * revocation that names nothing, and the rule refuses it here. Without
	 * this the guard is unreached: every un-chained reissue at the ORIGINAL
	 * instant is refused as a stale copy instead, by a different line, and
	 * the test would pass with the chaining check deleted. */
	f.stub.identity = f.root[0];
	CHECK(fzn_revocation_issue(f.root, &cap, grantee, 4000, 0u, NULL, &f.sign, again) ==
	              FZN_CHAIN_OK, "minting a later unchained re-revocation failed");
	CHECK(memcmp(again, rev, FZN_REVOCATION_LEN) != 0,
	      "a later re-revocation is byte-identical to the first, so it would be "
	      "refused as a stale copy and the chaining rule would go untested");
	CHECK(fzn_revocation_open(again, FZN_REVOCATION_LEN, &r) == FZN_CHAIN_OK, "open");
	stub_reset(&f.stub);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_ERR_UNKNOWN_TARGET,
	      "a re-revocation naming nothing was admitted over a withdrawal, so the "
	      "chaining rule is a sentence rather than a mechanism");
	CHECK(fzn_revocation_covers(&f.store, f.root, &cap, grantee) == 0,
	      "and it revoked the pair anyway");

	/* THE REAL ONE. Naming the record the withdrawal undid. */
	f.stub.identity = f.root[0];
	CHECK(fzn_revocation_reissue(f.root, &cap, grantee, 3000, 0u, id, NULL, &f.sign, chained) ==
	              FZN_CHAIN_OK, "the chained reissue was not minted");
	CHECK(fzn_revocation_open(chained, FZN_REVOCATION_LEN, &r) == FZN_CHAIN_OK, "open");
	stub_reset(&f.stub);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "a reissue naming the withdrawn revocation was refused");
	CHECK(fzn_revocation_covers(&f.store, f.root, &cap, grantee) == 1,
	      "a reissue did not revoke the pair again");
	CHECK(f.store.used == 1, "the reissue appended rather than replacing");
}

/* THE CHAIN WALK READS THE ACTION TOO, and it is a separate reader.
 *
 * `fzn_revocation_covers` and `fzn_revocation_covers_chain` both answer
 * authorization questions off this store, and both must stop at the entry's
 * action rather than its presence. Testing only the first would leave a
 * restored host locked out of every chain it appears in while the
 * single-triple query said it was fine -- two answers to one question,
 * which is the shape chain.h records a heap overflow for. Measured: with
 * the walk's check removed the rest of this suite stayed green. */
static void test_a_withdrawal_reaches_the_chain_walk(void)
{
	struct fixture f;
	uint8_t rev[FZN_REVOCATION_LEN], wd[FZN_REVOCATION_LEN];
	uint8_t hop_bytes[FZN_HOP_LEN];
	uint8_t id[FZN_REVOCATION_ID_LEN];
	uint8_t grantee[FZN_PUBKEY_LEN];
	uint8_t revoked[FZN_CHAIN_MAX_HOPS];
	fzn_chain_hop_t hop;
	fzn_revocation_record_t r;
	fzn_cap_id_t cap;

	fixture_init(&f);
	key(grantee, 2);
	capability_id(&cap, 0xc0);

	/* The root grants to key 2, then withdraws that capability from it. */
	mint_hop(&f, hop_bytes, &hop, 0, 2, &cap, 1000, FZN_NO_EXPIRY, 1);
	CHECK(revoke_and_id(&f, f.root, &cap, grantee, 1000, rev, id),
	      "the fixture could not revoke");

	memset(revoked, 0u, sizeof(revoked));
	fzn_revocation_covers_chain(&f.store, &hop, 1u, &cap, revoked);
	CHECK(revoked[0] == 1u,
	      "the chain walk does not see a revocation this store holds, so the "
	      "withdrawal below would prove nothing");

	f.stub.identity = f.root[0];
	CHECK(fzn_revocation_issue_withdrawal(f.root, &cap, grantee, 2000, 0u, id, &f.sign, wd) ==
	              FZN_CHAIN_OK, "the withdrawal was not minted");
	CHECK(fzn_revocation_open(wd, FZN_REVOCATION_LEN, &r) == FZN_CHAIN_OK, "open");
	stub_reset(&f.stub);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_OK, "withdrawal refused");

	memset(revoked, 0u, sizeof(revoked));
	fzn_revocation_covers_chain(&f.store, &hop, 1u, &cap, revoked);
	CHECK(revoked[0] == 0u,
	      "the chain walk still revokes a hop whose revocation was withdrawn, so a "
	      "restored host stays locked out of every chain it appears in");
}

/* THE WITHDRAWAL ARRIVES FIRST, WHICH ON A MESH IS ORDINARY.
 *
 * Whenever the withdrawing host has a shorter path to a peer than the
 * revoking host did, the withdrawal overtakes the revocation it undoes. This
 * store used to drop it: the revocation then landed, the host revoked, and
 * it stayed revoked until somebody re-sent the withdrawal. Reported by
 * fuzzypickles, whose own store keeps the unmatched record for this reason.
 *
 * Stored as a tombstone, the sequence needs no ordering at all. The
 * tombstone names one revocation by hash; that revocation arrives, its own
 * hash matches, and it is refused as the stale copy it is. THE HOST NEVER
 * BECOMES REVOKED -- which is stronger than un-revoking it afterwards,
 * because there is no window in which it was.
 *
 * AND IT IS NOT A BLANK CHEQUE, which is the half worth testing rather than
 * asserting: a genuinely new revocation of the same pair is a different
 * record with a different hash, and it applies. */
/* A HOST THAT MISSED ONE ROUND HEALS ON THE NEXT REVOCATION.
 *
 * Written to FAIL at sec 358, reported rather than fixed because the fix was
 * a choice about authorization behaviour; settled at sec 359 and it now
 * drives the behaviour it was written against.
 *
 * Until then a re-revocation over a WITHDRAWN entry was accepted only when it
 * superseded exactly the id that entry holds -- the one record the held
 * withdrawal undid. `entry->id` does not advance while the entry is
 * withdrawn, so the only record that could re-revoke was the one IMMEDIATELY
 * after it in the chain. Miss an intermediate round and every later record
 * was refused.
 *
 * It failed OPEN, which is what made it serious: the pair is revoked in truth
 * and this host answered `covers == 0`. sec 358 stopped the refusal path
 * draining the deficit, so the host at least reported INCOMPLETE rather than
 * authorising -- but it could not recover, because the record that would
 * bridge the gap is one NOTHING RETAINS. `fzn_revocation_t` is a pair, a hash
 * and a flag; no store anywhere holds R2, so no peer can be asked for it.
 *
 * sec 359 requires a re-revocation to NAME a predecessor rather than to name
 * ours. The sequence below is the case that decides it: R1, W1, R2, W2, R3,
 * with R2 and W2 lost. R3 names id2, this host holds id1, and R3 must take.
 *
 * `test_a_withdrawal_that_overtakes_its_revocation` below names the adjacent
 * property -- "which would make the tombstone a permanent grant" -- and only
 * ever offers the reissue that does chain exactly. */
static void test_a_missed_round_heals_on_the_next_revocation(void)
{
	struct fixture f;
	uint8_t r1[FZN_REVOCATION_LEN], w1[FZN_REVOCATION_LEN];
	uint8_t r2[FZN_REVOCATION_LEN], r3[FZN_REVOCATION_LEN];
	uint8_t w2[FZN_REVOCATION_LEN];
	uint8_t id1[FZN_REVOCATION_ID_LEN], id2[FZN_REVOCATION_ID_LEN];
	uint8_t grantee[FZN_PUBKEY_LEN];
	fzn_revocation_record_t r;
	fzn_cap_id_t cap;
	fzn_manifest_issuer_t missuers[2];
	fzn_manifest_deficit_t mdeficit[4];
	fzn_manifest_state_t mf;

	fixture_init(&f);
	key(grantee, 9);
	capability_id(&cap, 0xc7);
	CHECK(fzn_manifest_init(&mf, missuers, 2, mdeficit, 4)
	          == FZN_MANIFEST_OK, "the manifest would not initialise");

	/* R1, then the withdrawal of it. This host has both. */
	CHECK(revoke_and_id(&f, f.root, &cap, grantee, 1000, r1, id1),
	      "R1 was not admitted");
	f.stub.identity = f.root[0];
	CHECK(fzn_revocation_issue_withdrawal(f.root, &cap, grantee, 2000, 0u, id1,
	                                      &f.sign, w1) == FZN_CHAIN_OK,
	      "W1 could not be minted");
	stub_reset(&f.stub);
	CHECK(fzn_revocation_open(w1, FZN_REVOCATION_LEN, &r) == FZN_CHAIN_OK,
	      "W1 will not open");
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root,
	                           &f.sign, &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "W1 was not admitted");
	CHECK(fzn_revocation_covers(&f.store, f.root, &cap, grantee) == 0,
	      "the withdrawal did not restore the pair");

	/* The root revokes again (R2), withdraws again (W2), revokes again
	 * (R3). THIS HOST NEVER RECEIVES R2 OR W2 -- one lost round. */
	f.stub.identity = f.root[0];
	CHECK(fzn_revocation_reissue(f.root, &cap, grantee, 3000, 0u, id1, NULL, &f.sign,
	                             r2) == FZN_CHAIN_OK, "R2 could not be minted");
	stub_reset(&f.stub);
	CHECK(stub_hash(NULL, id2, FZN_REVOCATION_ID_LEN, r2, FZN_REVOCATION_LEN),
	      "R2 could not be hashed");
	f.stub.identity = f.root[0];
	CHECK(fzn_revocation_issue_withdrawal(f.root, &cap, grantee, 4000, 0u, id2,
	                                      &f.sign, w2) == FZN_CHAIN_OK,
	      "W2 could not be minted");
	CHECK(fzn_revocation_reissue(f.root, &cap, grantee, 5000, 0u, id2, NULL, &f.sign,
	                             r3) == FZN_CHAIN_OK, "R3 could not be minted");
	stub_reset(&f.stub);

	/* R3 arrives. The pair IS revoked in truth. */
	CHECK(fzn_revocation_open(r3, FZN_REVOCATION_LEN, &r) == FZN_CHAIN_OK,
	      "R3 will not open");
	/* A CONVERGED PEER, so the victim can learn it is behind. The peer
	 * holds all five records and therefore names the pair as revoked with
	 * the id of R3, which is not the id this host holds -- and that is
	 * what records the deficit. */
	{
		fzn_revocation_t peer_entries[8];
		fzn_revocation_store_t peer = { 0 };
		uint8_t mbuf[FZN_MANIFEST_MAX_LEN];
		size_t mlen = 0;
		fzn_manifest_record_t mrec;
		const uint8_t *seq[5];
		size_t k;

		CHECK(fzn_revocation_store_init(&peer, peer_entries, 8)
		          == FZN_CHAIN_OK, "the peer store would not initialise");
		seq[0] = r1; seq[1] = w1; seq[2] = r2; seq[3] = w2; seq[4] = r3;
		for (k = 0; k < 5; k++) {
			fzn_revocation_record_t pr;

			CHECK(fzn_revocation_open(seq[k], FZN_REVOCATION_LEN, &pr)
			          == FZN_CHAIN_OK, "a peer record will not open");
			CHECK(fzn_revocation_admit(&peer,
			                           fzn_revocation_offer_root(pr),
			                           f.root, &f.sign, &HASH_OPS, NULL)
			          == FZN_CHAIN_OK,
			      "the peer refused a record it should hold");
		}
		CHECK(fzn_revocation_covers(&peer, f.root, &cap, grantee) == 1,
		      "the converged peer does not hold the pair as revoked");

		f.stub.identity = f.root[0];
		CHECK(fzn_manifest_issue(f.root, &peer, &f.sign, mbuf,
		                         sizeof(mbuf), &mlen) == FZN_MANIFEST_OK,
		      "the peer could not issue a manifest");
		stub_reset(&f.stub);
		CHECK(fzn_manifest_open(mbuf, mlen, &mrec) == FZN_MANIFEST_OK,
		      "the peer's manifest will not open");
		CHECK(fzn_manifest_follow(&mf, f.root) == FZN_MANIFEST_OK,
		      "the issuer could not be followed");
		CHECK(fzn_manifest_admit(&mf, &f.store, mrec, &f.sign)
		          == FZN_MANIFEST_OK, "the manifest was not admitted");
		CHECK(fzn_manifest_pending(&mf, f.root) == 1,
		      "the victim did not learn it is behind");
	}

	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root,
	                           &f.sign, &HASH_OPS, &mf) == FZN_CHAIN_OK,
	      "R3 was refused across a gap it names a predecessor over, so a host "
	      "one round behind reads a revoked pair as unrevoked and nothing "
	      "retains the record that would fix it (sec 358, sec 359)");
	CHECK(fzn_revocation_covers(&f.store, f.root, &cap, grantee) == 1,
	      "R3 was admitted and the pair still reads unrevoked");
	CHECK(fzn_manifest_pending(&mf, f.root) == 0,
	      "the deficit survived the record that settled it, so this host asks "
	      "for ever for something it now holds");

	/* BACK IN SYNC, not merely revoked, and this is the half a rule that
	 * re-revoked WITHOUT advancing `entry->id` would fail: the root's next
	 * withdrawal names R3, so it must find R3's id here. Leaving id1 in
	 * place would make the pair revocable and unwithdrawable -- the fault
	 * `a reissue over a live revocation advances the id` exists for,
	 * reached by the other branch. */
	{
		uint8_t w3[FZN_REVOCATION_LEN];
		uint8_t id3[FZN_REVOCATION_ID_LEN];

		CHECK(stub_hash(NULL, id3, FZN_REVOCATION_ID_LEN, r3,
		                FZN_REVOCATION_LEN), "R3 could not be hashed");
		f.stub.identity = f.root[0];
		CHECK(fzn_revocation_issue_withdrawal(f.root, &cap, grantee, 6000, 0u,
		                                      id3, &f.sign, w3)
		          == FZN_CHAIN_OK, "W3 could not be minted");
		stub_reset(&f.stub);
		CHECK(fzn_revocation_open(w3, FZN_REVOCATION_LEN, &r) == FZN_CHAIN_OK,
		      "W3 will not open");
		CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r),
		                           f.root, &f.sign, &HASH_OPS, NULL)
		          == FZN_CHAIN_OK,
		      "the root's withdrawal of R3 was refused, so healing the gap "
		      "left the pair unwithdrawable");
		CHECK(fzn_revocation_covers(&f.store, f.root, &cap, grantee) == 0,
		      "W3 did not restore the pair");
	}

	/* THE CONTROL, and it is what stops sec 359 being a blank cheque: a
	 * record naming NOTHING is still refused. `fzn_revocation_issue` writes
	 * a zero `supersedes` -- a peer that never heard the withdrawal,
	 * revoking the pair afresh -- and that peer is behind US. Offered over
	 * the withdrawal just admitted, so it reaches the same branch R3 did. */
	{
		uint8_t fresh[FZN_REVOCATION_LEN];

		f.stub.identity = f.root[0];
		CHECK(fzn_revocation_issue(f.root, &cap, grantee, 7000, 0u, NULL, &f.sign,
		                           fresh) == FZN_CHAIN_OK,
		      "the un-chained revocation could not be minted");
		stub_reset(&f.stub);
		CHECK(fzn_revocation_open(fresh, FZN_REVOCATION_LEN, &r)
		          == FZN_CHAIN_OK, "the un-chained revocation will not open");
		CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r),
		                           f.root, &f.sign, &HASH_OPS, NULL)
		          == FZN_CHAIN_ERR_UNKNOWN_TARGET,
		      "a revocation naming no predecessor was admitted over a "
		      "withdrawal, so \"names a predecessor\" is not a rule");
		CHECK(fzn_revocation_covers(&f.store, f.root, &cap, grantee) == 0,
		      "the un-chained revocation re-revoked the pair");
	}
}

static void test_a_withdrawal_that_overtakes_its_revocation(void)
{
	struct fixture f;
	uint8_t rev[FZN_REVOCATION_LEN], wd[FZN_REVOCATION_LEN];
	uint8_t later[FZN_REVOCATION_LEN];
	uint8_t id[FZN_REVOCATION_ID_LEN];
	uint8_t grantee[FZN_PUBKEY_LEN];
	fzn_revocation_record_t r;
	fzn_cap_id_t cap;

	fixture_init(&f);
	key(grantee, 5);
	capability_id(&cap, 0xc0);

	/* Minted in order and DELIVERED in the other, which is the whole
	 * case: the withdrawal is well formed and names a real record. */
	f.stub.identity = f.root[0];
	CHECK(fzn_revocation_issue(f.root, &cap, grantee, 1000, 0u, NULL, &f.sign, rev) ==
	              FZN_CHAIN_OK, "the revocation was not minted");
	CHECK(stub_hash(NULL, id, sizeof(id), rev, FZN_REVOCATION_LEN), "hash");
	f.stub.identity = f.root[0];
	CHECK(fzn_revocation_issue_withdrawal(f.root, &cap, grantee, 2000, 0u, id, &f.sign,
	                                      wd) == FZN_CHAIN_OK,
	      "the withdrawal was not minted");

	/* The withdrawal, first. */
	CHECK(fzn_revocation_open(wd, FZN_REVOCATION_LEN, &r) == FZN_CHAIN_OK, "open");
	stub_reset(&f.stub);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "a withdrawal arriving before its revocation was dropped");
	CHECK(fzn_revocation_covers(&f.store, f.root, &cap, grantee) == 0,
	      "a tombstone reads as revoked");

	/* And now the revocation it undoes. It must not take effect -- not
	 * "take effect and then be undone", which would leave a window. */
	CHECK(fzn_revocation_open(rev, FZN_REVOCATION_LEN, &r) == FZN_CHAIN_OK, "open");
	stub_reset(&f.stub);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "the revocation the tombstone names was reported as an error rather than "
	      "recognised");
	CHECK(fzn_revocation_covers(&f.store, f.root, &cap, grantee) == 0,
	      "the revocation took effect despite the withdrawal that had already "
	      "arrived, so the host is revoked and must be un-revoked again");
	CHECK(f.store.used == 1, "it appended a second entry for one triple");

	/* NOT A BLANK CHEQUE. A different revocation of the same pair, chained
	 * to the one the tombstone names, applies normally. */
	f.stub.identity = f.root[0];
	CHECK(fzn_revocation_reissue(f.root, &cap, grantee, 3000, 0u, id, NULL, &f.sign, later) ==
	              FZN_CHAIN_OK, "the chained reissue was not minted");
	CHECK(fzn_revocation_open(later, FZN_REVOCATION_LEN, &r) == FZN_CHAIN_OK, "open");
	stub_reset(&f.stub);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "a new revocation was refused against a tombstone, which would make the "
	      "tombstone a permanent grant");
	CHECK(fzn_revocation_covers(&f.store, f.root, &cap, grantee) == 1,
	      "and it did not take effect");
}

/* A WITHDRAWAL MUST NAME SOMETHING THIS STORE HOLDS, and arriving early is
 * not the same as being wrong.
 *
 * Its own error code, because the right response is to fetch what is missing
 * rather than to raise an alarm: a withdrawal that overtakes the revocation
 * it undoes is ordinary propagation. */
static void test_a_withdrawal_naming_what_we_lack(void)
{
	struct fixture f;
	uint8_t rev[FZN_REVOCATION_LEN], wd[FZN_REVOCATION_LEN];
	uint8_t id[FZN_REVOCATION_ID_LEN], other[FZN_REVOCATION_ID_LEN];
	uint8_t grantee[FZN_PUBKEY_LEN], stranger[FZN_PUBKEY_LEN];
	fzn_revocation_record_t r;
	fzn_cap_id_t cap;
	size_t i;

	fixture_init(&f);
	key(grantee, 5);
	key(stranger, 9);
	capability_id(&cap, 0xc0);
	for (i = 0; i < sizeof(other); i++)
		other[i] = (uint8_t)(0x5au + i);

	/* No entry at all for this triple: STORED, as a tombstone. */
	f.stub.identity = f.root[0];
	CHECK(fzn_revocation_issue_withdrawal(f.root, &cap, stranger, 2000, 0u, other, &f.sign,
	                                      wd) == FZN_CHAIN_OK, "mint");
	CHECK(fzn_revocation_open(wd, FZN_REVOCATION_LEN, &r) == FZN_CHAIN_OK, "open");
	stub_reset(&f.stub);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "a withdrawal that overtook the revocation it undoes was dropped, which "
	      "forces an ordering a mesh does not provide");
	CHECK(f.store.used == 1 && fzn_revocation_known(&f.store, f.root, &cap, stranger),
	      "the tombstone was not stored");
	CHECK(fzn_revocation_covers(&f.store, f.root, &cap, stranger) == 0,
	      "a tombstone reads as revoked");

	/* An entry, but naming a different record than the one held. Accepting
	 * this would let a withdrawal of an OLD revocation undo a newer one
	 * that had already superseded it. */
	CHECK(revoke_and_id(&f, f.root, &cap, grantee, 1000, rev, id),
	      "the fixture could not revoke");
	f.stub.identity = f.root[0];
	CHECK(fzn_revocation_issue_withdrawal(f.root, &cap, grantee, 2000, 0u, other, &f.sign,
	                                      wd) == FZN_CHAIN_OK, "mint");
	CHECK(fzn_revocation_open(wd, FZN_REVOCATION_LEN, &r) == FZN_CHAIN_OK, "open");
	stub_reset(&f.stub);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_ERR_UNKNOWN_TARGET,
	      "a withdrawal naming a record other than the one held was applied");
	CHECK(fzn_revocation_covers(&f.store, f.root, &cap, grantee) == 1,
	      "and it restored the pair anyway");
}

/* WHERE EVERY RECORD IS KEPT, sec 2220: one hand's word on one device, ten long at the most --
 * revoked, the line moved, undone, revoked again -- and a host that hears any of it, in any
 * order. TWO THINGS HOLD OF WHATEVER WAS HEARD: the order does not matter, and a host that has
 * the last word says what it says, but for being revoked where it cannot know better. With all
 * of it, or all but the first, a host says what the last word says. */
static uint32_t dice(uint32_t n)
{
	static uint64_t seed = 2220u;

	seed = seed * 6364136223846793005ull + 1442695040888963407ull;
	return (uint32_t)(seed >> 33) % n;
}

struct word {
	uint8_t bytes[FZN_REVOCATION_LEN], id[FZN_REVOCATION_ID_LEN];
	int undo;
};

/* What a host makes of the `words` that `heard` has a bit for, in a random order. */
static void hear(struct fixture *f, const struct word *words, size_t n, unsigned heard, fzn_revocation_t *out)
{
	fzn_revocation_kept_t kept[16];
	fzn_revocation_record_t r;
	size_t order[10], i;

	memset(kept, 0xa5, sizeof(kept));
	CHECK(fzn_revocation_store_init(&f->store, f->entries, 4) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_kept(&f->store, kept, 16u) == FZN_CHAIN_OK,
	      "a store that keeps every record would not begin");
	for (i = 0; i < n; i++)
		order[i] = i;
	for (i = n; i > 1u; i--) {
		const size_t with = dice((uint32_t)i), was = order[i - 1u];

		order[i - 1u] = order[with];
		order[with] = was;
	}
	/* AND EACH TWICE, as a peer that is behind says a thing again. */
	for (i = 0; i < 2u * n; i++)
		if (heard >> order[i % n] & 1u)
			CHECK(fzn_revocation_open(words[order[i % n]].bytes, FZN_REVOCATION_LEN, &r) == FZN_CHAIN_OK
			              && fzn_revocation_admit(&f->store, fzn_revocation_offer_root(r), f->root, &f->sign, &HASH_OPS, NULL)
			                         == FZN_CHAIN_OK,
			      "word %zu of %zu was refused", order[i % n], n);
	memset(out, 0, sizeof(*out));
	if (f->store.used)
		*out = f->entries[0];
	out->kept = 0;
}

static void test_one_hands_words_in_any_order(void)
{
	struct fixture f;
	struct word w[10];
	fzn_cap_id_t cap;
	uint8_t grantee[FZN_PUBKEY_LEN], cut[FZN_REVOCATION_ID_LEN];
	size_t t, n, i, tries, wrong = 0, apart = 0, open = 0, shut = 0;

	fixture_init(&f);
	f.stub.identity = f.root[0];
	key(grantee, 5);
	capability_id(&cap, 7);
	for (t = 0; t < 400u; t++) {
		n = 1u + dice(10u);
		for (i = 0; i < n; i++) {
			fzn_chain_err_t err;

			memset(cut, (int)(i + 1u), sizeof(cut));
			w[i].undo = i && !w[i - 1u].undo && dice(2u);
			/* THE TIME IT STATES IS ANYTHING, and decides nothing. */
			if (!i)
				err = fzn_revocation_issue(f.root, &cap, grantee, dice(9000u), 1u, cut, &f.sign, w[i].bytes);
			else if (w[i].undo)
				err = fzn_revocation_issue_withdrawal(f.root, &cap, grantee, dice(9000u), 1u, w[i - 1u].id, &f.sign, w[i].bytes);
			else
				err = fzn_revocation_reissue(f.root, &cap, grantee, dice(9000u), 1u, w[i - 1u].undo ? w[i - 2u].id : w[i - 1u].id,
				                             cut, &f.sign, w[i].bytes);
			CHECK(err == FZN_CHAIN_OK && stub_hash(NULL, w[i].id, sizeof(w[i].id), w[i].bytes, FZN_REVOCATION_LEN), "fixture: word %zu", i);
		}
		for (tries = 0; tries < 20u; tries++) {
			const unsigned all = (1u << n) - 1u, last = 1u << (n - 1u);
			const unsigned heard = tries < 5u ? all : tries < 8u && n > 1u ? all & ~1u : dice(all) + 1u;
			fzn_revocation_t one, two;

			hear(&f, w, n, heard, &one);
			hear(&f, w, n, heard, &two);
			apart += memcmp(&one, &two, sizeof(one)) != 0;
			if (heard & last) {
				wrong += !w[n - 1u].undo && one.withdrawn;
				wrong += tries < 8u && (one.withdrawn != (uint8_t)w[n - 1u].undo || memcmp(one.held, w[n - 1u].id, sizeof(one.held)) != 0);
				wrong += tries < 5u && one.lives != (w[n - 1u].undo ? 0u : 1u);
			}
			open += one.withdrawn != 0;
			shut += one.withdrawn == 0;
		}
	}
	CHECK(!apart, "%zu times two orders of the same words came to two answers", apart);
	CHECK(!wrong, "%zu times a host that had the last word did not go by it", wrong);
	CHECK(open > 1000u && shut > 1000u, "%zu let in and %zu out is too few to say so", open, shut);

	/* A HOST THAT WAS OFF for the second of three, and heard the first, the third and its undo:
	 * the device is in, as at a host that heard them all, and not out for good. */
	{
		fzn_revocation_t one;

		CHECK(fzn_revocation_issue(f.root, &cap, grantee, 9u, 1u, NULL, &f.sign, w[0].bytes) == FZN_CHAIN_OK
		              && stub_hash(NULL, w[0].id, sizeof(w[0].id), w[0].bytes, FZN_REVOCATION_LEN)
		              && fzn_revocation_reissue(f.root, &cap, grantee, 8u, 1u, w[0].id, cut, &f.sign, w[1].bytes) == FZN_CHAIN_OK
		              && stub_hash(NULL, w[1].id, sizeof(w[1].id), w[1].bytes, FZN_REVOCATION_LEN)
		              && fzn_revocation_reissue(f.root, &cap, grantee, 7u, 1u, w[1].id, NULL, &f.sign, w[2].bytes) == FZN_CHAIN_OK
		              && stub_hash(NULL, w[2].id, sizeof(w[2].id), w[2].bytes, FZN_REVOCATION_LEN)
		              && fzn_revocation_issue_withdrawal(f.root, &cap, grantee, 6u, 1u, w[2].id, &f.sign, w[3].bytes) == FZN_CHAIN_OK,
		      "fixture: three and an undo");
		hear(&f, w, 4u, 0xdu, &one);
		CHECK(one.withdrawn, "a host that missed one of three keeps the device out that was let in again");
		hear(&f, w, 4u, 0x5u, &one);
		CHECK(!one.withdrawn && one.lives == 1u && memcmp(one.held, w[2].id, sizeof(one.held)) == 0,
		      "a host that missed one of three holds the device to the first line, not to the last");
	}
}

static void test_admits_a_signed_revocation(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN];
	fzn_revocation_record_t r;
	uint8_t grantee[FZN_PUBKEY_LEN];

	fixture_init(&f);
	issue(&f, bytes, &r, 0, 0xc0, 5);
	key(grantee, 5);

	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_OK,
	      "a properly signed revocation was refused");
	CHECK(f.store.used == 1, "used %zu, wanted 1", f.store.used);
	CHECK(fzn_revocation_covers(&f.store, fzn_revocation_issuer(r),
	                            fzn_revocation_capability(r), fzn_revocation_grantee(r)),
	      "the store does not report what it just admitted");
	CHECK(f.stub.calls == 1, "verified %d times, wanted 1", f.stub.calls);

	/* UNDER THE ISSUER'S KEY, which is the property the count cannot see.
	 *
	 * A revocation is the root saying "this grantee is done". Verified
	 * under the grantee instead, the revoked device is the one asked to
	 * vouch for its own revocation -- so it can withhold the signature and
	 * stay authorised, which is the whole failure revocation exists to
	 * prevent. */
	CHECK(f.stub.keys_seen == 1, "recorded %zu keys, wanted 1", f.stub.keys_seen);
	CHECK(f.stub.keys_seen == 1 && fzn_ct_memeq(f.stub.key_seen[0],
	                                            fzn_revocation_issuer(r), FZN_PUBKEY_LEN),
	      "the revocation was not verified under its issuer's key");
	/* And the fixture must be able to tell the two apart, or the check
	 * above is satisfied by a record whose issuer is its own grantee. */
	CHECK(!fzn_ct_memeq(fzn_revocation_issuer(r), fzn_revocation_grantee(r), FZN_PUBKEY_LEN),
	      "the fixture's issuer and grantee are the same key, so the check above "
	      "proves nothing");
}

static void test_a_carrier_cannot_invent_one(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN];
	fzn_revocation_record_t r;

	/* The whole reason a revocation is signed. Carried on contact means
	 * the peer handing it over is not the issuer, so a record from
	 * anybody but the root is refused however well-formed it looks -- and
	 * this one is genuinely signed by that peer, which is the point. */
	fixture_init(&f);
	issue(&f, bytes, &r, 7, 0xc0, 5); /* issued by some peer, not the root */

	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_ERR_WRONG_ROOT,
	      "a revocation issued by a carrier was accepted");
	CHECK(f.store.used == 0, "it was recorded anyway");
	CHECK(f.stub.calls == 0, "a signature was verified for an issuer already refused");

	/* And a forged signature under the right issuer is refused too. */
	fixture_init(&f);
	issue(&f, bytes, &r, 0, 0xc0, 5);
	bytes[FZN_REV_OFF_SIGNATURE] ^= 0x01u;
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_ERR_CHAIN_INVALID,
	      "a revocation with a bad signature was accepted");
	CHECK(f.store.used == 0, "it was recorded anyway");
}

static void test_hearing_it_twice_is_not_an_error(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN];
	fzn_revocation_record_t r;

	/* Two peers both telling you is what carried-on-contact looks like
	 * every time it works. A caller treating the second as a failure
	 * would alarm on the system behaving correctly. */
	fixture_init(&f);
	issue(&f, bytes, &r, 0, 0xc0, 5);

	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_OK, "first");
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_OK,
	      "hearing the same revocation twice was an error");
	CHECK(f.store.used == 1, "the duplicate took a second slot");
}

/* GIVEN ROOM, sec 704: a full store moved onto a larger table of the
 * caller's takes the record it refused, and answers as before for what it
 * held. Smaller than what is held is refused. */
static void test_a_full_store_moves_onto_room(void)
{
	struct fixture f;
	fzn_revocation_t room[8], tight[2];
	uint8_t bytes[FZN_REVOCATION_LEN], grantee[FZN_PUBKEY_LEN];
	fzn_revocation_record_t r;
	fzn_cap_id_t cap;
	uint64_t before;

	fixture_init(&f);
	capability_id(&cap, 0xc0);
	for (uint8_t i = 0; i < 4; i++) {
		issue(&f, bytes, &r, 0, 0xc0, (uint8_t)(10 + i));
		(void)fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign,
		                           &HASH_OPS, NULL);
	}
	issue(&f, bytes, &r, 0, 0xc0, 99);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_ERR_STORE_FULL,
	      "fixture: the store is not full at four");
	CHECK(fzn_revocation_store_use(&f.store, tight, 2) == FZN_CHAIN_ERR_MALFORMED
	              && f.store.entries == f.entries,
	      "a table smaller than what is held was taken");
	before = fzn_revocation_generation(&f.store);
	CHECK(fzn_revocation_store_use(&f.store, room, 8) == FZN_CHAIN_OK
	              && f.store.capacity == 8u && f.store.used == 4u
	              && fzn_revocation_generation(&f.store) != before,
	      "a full store would not move onto a larger table, or said nothing changed");
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "the store given room refused what it refused for want of room");
	key(grantee, 10);
	CHECK(fzn_revocation_covers(&f.store, f.root, &cap, grantee)
	              && (key(grantee, 99), fzn_revocation_covers(&f.store, f.root, &cap, grantee)),
	      "what the store held, or what it took once given room, is not revoked");
}

static void test_a_full_store_refuses_and_does_not_evict(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN];
	fzn_revocation_record_t r;

	/* Unlike the replay window, this refusal fails OPEN. Nothing is
	 * evicted, because a revocation that lapses un-revokes a device and
	 * every entry is protecting against something. */
	fixture_init(&f);
	for (uint8_t i = 0; i < 4; i++) {
		issue(&f, bytes, &r, 0, 0xc0, (uint8_t)(10 + i));
		CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
		                           NULL) == FZN_CHAIN_OK,
		      "filling entry %u", i);
	}

	issue(&f, bytes, &r, 0, 0xc0, 99);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_ERR_STORE_FULL,
	      "a full store admitted a fifth revocation");

	/* The first entry must still be there -- an evicting store would have
	 * silently un-revoked it. */
	{
		uint8_t grantee[FZN_PUBKEY_LEN];
		fzn_cap_id_t cap;

		capability_id(&cap, 0xc0);
		key(grantee, 10);
		CHECK(fzn_revocation_covers(&f.store, f.root, &cap, grantee),
		      "a full store evicted an earlier revocation, un-revoking a device");
	}
}

static void test_merge_keeps_going_past_a_bad_record(void)
{
	struct fixture f;
	uint8_t bytes[3][FZN_REVOCATION_LEN];
	fzn_revocation_record_t batch[3];
	fzn_revocation_offer_t offers[3];
	fzn_chain_err_t err = FZN_CHAIN_OK;
	size_t n;

	/* One forged record must not stop a host learning the genuine ones
	 * beside it, or appending rubbish to a batch becomes a free way to
	 * suppress revocation. */
	fixture_init(&f);
	issue(&f, bytes[0], &batch[0], 0, 0xc0, 1);
	issue(&f, bytes[1], &batch[1], 7, 0xc0, 2); /* forged: wrong issuer */
	issue(&f, bytes[2], &batch[2], 0, 0xc0, 3);

	offers_from(offers, batch, 3);
	n = fzn_revocation_merge(&f.store, offers, 3, f.root, &f.sign, &HASH_OPS, &err, NULL);
	CHECK(n == 2, "admitted %zu of a 3-record batch, wanted 2", n);
	CHECK(err == FZN_CHAIN_ERR_WRONG_ROOT, "the first failure was not reported back");
	CHECK(fzn_revocation_covers(&f.store, fzn_revocation_issuer(batch[2]),
	                            fzn_revocation_capability(batch[2]),
	                            fzn_revocation_grantee(batch[2])),
	      "a record after the bad one was skipped");

	/* A clean batch reports FZN_CHAIN_OK. */
	fixture_init(&f);
	issue(&f, bytes[1], &batch[1], 0, 0xc0, 2);
	offers_from(offers, batch, 3);
	n = fzn_revocation_merge(&f.store, offers, 3, f.root, &f.sign, &HASH_OPS, &err, NULL);
	CHECK(n == 3 && err == FZN_CHAIN_OK, "a clean batch reported %zu admitted, err %d",
	      n, (int)err);
}

static void test_the_store_feeds_chain_verify_directly(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN], hop_bytes[FZN_HOP_LEN];
	fzn_revocation_record_t r;
	fzn_chain_hop_t hops[1];
	fzn_chain_t out;
	uint8_t grantee[FZN_PUBKEY_LEN];
	fzn_cap_id_t cap;

	/* The reason the store keeps verified fzn_revocation_t rather than
	 * the records: `entries` and `used` go straight into chain verify,
	 * with no conversion step for the two to disagree about. */
	fixture_init(&f);
	capability_id(&cap, 0xc0);
	key(grantee, 5);

	f.stub.identity = 0;
	CHECK(fzn_chain_mint(f.root, grantee, &cap, 1000, FZN_NO_EXPIRY, 0, &f.sign,
	                     hop_bytes) == FZN_CHAIN_OK,
	      "minting the hop this case revokes failed");
	CHECK(fzn_hop_open(hop_bytes, FZN_HOP_LEN, &hops[0]) == FZN_CHAIN_OK, "open");

	CHECK(fzn_chain_verify(hops, 1, f.root, &cap, 2000, &f.sign, &f.store, NULL, &out) == FZN_CHAIN_OK,
	      "an unrevoked chain was refused with an empty store");

	issue(&f, bytes, &r, 0, 0xc0, 5);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_OK,
	      "admit");
	CHECK(fzn_chain_verify(hops, 1, f.root, &cap, 2000, &f.sign, &f.store, NULL, &out) == FZN_CHAIN_ERR_REVOKED,
	      "chain verify did not see the revocation the store had admitted");
}

/* AN ENTRY ANSWERS FOR THE ISSUER THAT SIGNED IT, AND FOR NO OTHER ROOT.
 *
 * What this protects. A host that anchors more than one root holds one
 * store, and an entry used to be `{capability, grantee}` alone -- the issuer
 * was verified on admission and then discarded, `fzn_revocation_covers` took
 * no root at all, and `fzn_chain_verify` takes `root` and the entries array
 * as independent parameters with nothing comparing them. So root B's
 * revocation answered a question about root A's realm, and any anchored peer
 * could disconnect any key in any other peer's tree. That is sec 4.2's own
 * named failure mode -- "inventing revocations is a denial of service
 * against exactly the hosts an attacker wants disconnected" -- closed for
 * unsigned revocations and open for cross-root ones, because the signature
 * was being checked against the wrong question.
 *
 * It is not theoretical: fuzzypickles is multi-root by design, its User
 * realm and its TOFU-pinned Registered realm being different keys.
 *
 * Every case elsewhere in this file uses ONE root, in both directions, which
 * is why the whole suite was green on it.
 *
 * Both directions are asserted. Under B the answer must still be `revoked`,
 * or this case is satisfied by a store that simply lost the entry. */
static void test_one_roots_revocation_does_not_answer_for_another(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN], hop_bytes[FZN_HOP_LEN];
	fzn_revocation_record_t r;
	fzn_chain_hop_t hops[1];
	fzn_chain_t out;
	uint8_t root_b[FZN_PUBKEY_LEN], grantee[FZN_PUBKEY_LEN];
	fzn_cap_id_t cap;

	fixture_init(&f); /* f.root is root A */
	key(root_b, 7);
	capability_id(&cap, 0xc0);
	key(grantee, 5);

	/* B revokes, and B is entitled to: the record is admitted against B's
	 * own root, which is correct on B's terms and is the whole point --
	 * nothing here is forged. */
	issue(&f, bytes, &r, 7, 0xc0, 5);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), root_b, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_OK,
	      "B's own revocation was refused under B's own root");

	CHECK(fzn_revocation_covers(&f.store, root_b, &cap, grantee) == 1,
	      "the store lost B's revocation, so the refusal below is not evidence");
	CHECK(fzn_revocation_covers(&f.store, f.root, &cap, grantee) == 0,
	      "root B's revocation answered a question about root A's realm");

	/* And the consequence end to end, since the store goes straight into
	 * fzn_chain_verify beside a root nothing used to relate them to. */
	f.stub.identity = 0;
	CHECK(fzn_chain_mint(f.root, grantee, &cap, 1000, FZN_NO_EXPIRY, 0, &f.sign,
	                     hop_bytes) == FZN_CHAIN_OK,
	      "minting the hop A granted failed");
	CHECK(fzn_hop_open(hop_bytes, FZN_HOP_LEN, &hops[0]) == FZN_CHAIN_OK, "open");
	CHECK(fzn_chain_verify(hops, 1, f.root, &cap, 2000, &f.sign, &f.store, NULL, &out) == FZN_CHAIN_OK,
	      "B revoked a key in A's realm, so any anchored peer can disconnect any host");
}

/* EVERY COMPARISON IN `same()` READS THE WHOLE FIELD, and until this nothing
 * in the tree could tell whether one did.
 *
 * A comparison's LENGTH is not decided by values that differ in their first
 * byte, and every value this file built was thirty-two copies of one seed.
 * Measured against the tree as it stood: cutting all three of `same()`'s
 * comparisons to a single byte left `make test` green, 200000 fuzz cases
 * included.
 *
 * A near miss -- the same value with only its last byte changed -- is what
 * decides a length, and one pair settles every truncation from one byte to
 * thirty-one at once.
 *
 * BOTH DIRECTIONS ARE ASSERTED, because `same()` is read as two different
 * questions and a short comparison fails a different way in each. Through
 * `fzn_revocation_covers` it answers "is this revoked?", and reporting a
 * near miss as a match refuses a chain nobody revoked. Through
 * `fzn_revocation_admit` it answers "do we hold this already?", and
 * reporting a near miss as a match makes a genuine revocation return
 * FZN_CHAIN_OK and be DROPPED -- the fail-open direction, and the one with
 * no alarm attached to it, since "already held" is what success looks like
 * every time carriage works. */
static void test_a_comparison_reads_the_whole_field(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN];
	fzn_revocation_record_t r;
	fzn_cap_id_t cap, near_cap;
	uint8_t grantee[FZN_PUBKEY_LEN], near_grantee[FZN_PUBKEY_LEN];
	uint8_t near_root[FZN_PUBKEY_LEN];

	fixture_init(&f);
	capability_id(&cap, 0xc0);
	capability_id_near(&near_cap, 0xc0);
	key(grantee, 5);
	key_near(near_grantee, 5);
	key_near(near_root, 0);

	issue(&f, bytes, &r, 0, 0xc0, 5);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_OK,
	      "the setup record was refused, so nothing below proves anything");
	CHECK(fzn_revocation_covers(&f.store, f.root, &cap, grantee) == 1,
	      "covers: the control fails, so the three legs below prove nothing");

	CHECK(fzn_revocation_covers(&f.store, near_root, &cap, grantee) == 0,
	      "an ISSUER matching the entry only in its first byte was reported revoked");
	CHECK(fzn_revocation_covers(&f.store, f.root, &near_cap, grantee) == 0,
	      "a CAPABILITY matching the entry only in its first byte was reported revoked");
	CHECK(fzn_revocation_covers(&f.store, f.root, &cap, near_grantee) == 0,
	      "a GRANTEE matching the entry only in its first byte was reported revoked");

	/* THE ADMISSION SIDE. The root revokes host 5 and then revokes a
	 * second host whose key differs from host 5's only in its last byte.
	 * That is two revocations, and a store holding one of them has
	 * silently dropped a real one. */
	issue_keys(&f, bytes, &r, f.root, &cap, near_grantee);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_OK,
	      "the second revocation was refused");
	CHECK(f.store.used == 2,
	      "the store holds %zu entries after two different revocations: a duplicate "
	      "test that reads a prefix reports a genuine revocation as already held and "
	      "drops it, which un-revokes a device and logs nothing",
	      f.store.used);
	CHECK(fzn_revocation_covers(&f.store, f.root, &cap, near_grantee) == 1,
	      "the second revocation is not in the store it reported admitting");

	/* And the same with the CAPABILITY as the byte that differs. */
	issue_keys(&f, bytes, &r, f.root, &near_cap, grantee);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_OK,
	      "the third revocation was refused");
	CHECK(f.store.used == 3,
	      "the store holds %zu entries after three different revocations", f.store.used);

	/* THE ROOT PIN, which reads the whole key for the same reason. A
	 * record issued by a key one byte from the root is not the root's. */
	fixture_init(&f);
	issue_keys(&f, bytes, &r, near_root, &cap, grantee);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_ERR_WRONG_ROOT,
	      "a record whose issuer matches the pinned root only in its first byte was "
	      "admitted");
	CHECK(f.store.used == 0, "it was recorded anyway");
}

/* ---- signature reuse: one mutation per field -------------------------- */

/* Each case takes a genuinely issued record, rewrites ONE field in place,
 * and leaves the 64 signature bytes byte-identical -- exactly what the old
 * design permitted, because the fields it stored were a separate struct
 * nothing compared with the signed bytes.
 *
 * Every case states its positive control, asserts the signature was not
 * touched, and asserts the verification was reached, for the reasons
 * chain_test.c's equivalent block sets out. */
static void assert_signature_kept(const uint8_t *forged, const uint8_t *genuine, const char *what)
{
	check_at(memcmp(forged + FZN_REV_OFF_SIGNATURE, genuine + FZN_REV_OFF_SIGNATURE,
	                FZN_SIG_LEN) == 0,
	         __LINE__, "%s: the case altered the signature, so it is not signature reuse",
	         what);
}

/* GRANTEE, and it is the headline for this module. The root revokes host 5.
 * An attacker replays that genuine record with the grantee rewritten to host
 * 9 and disconnects a host nobody revoked -- permanently, since the store
 * never evicts and nothing expires. */
static void test_forged_grantee_is_refused(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN], genuine[FZN_REVOCATION_LEN];
	fzn_revocation_record_t r;
	uint8_t victim[FZN_PUBKEY_LEN];
	fzn_cap_id_t cap;

	fixture_init(&f);
	issue(&f, bytes, &r, 0, 0xc0, 5);
	memcpy(genuine, bytes, FZN_REVOCATION_LEN);
	capability_id(&cap, 0xc0);
	key(victim, 9);

	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_OK,
	      "grantee: the control fails, so the refusal below proves nothing");

	fixture_init(&f);
	memcpy(bytes + FZN_REV_OFF_GRANTEE, victim, FZN_PUBKEY_LEN);
	assert_signature_kept(bytes, genuine, "grantee");
	CHECK(fzn_revocation_open(bytes, FZN_REVOCATION_LEN, &r) == FZN_CHAIN_OK, "open");
	stub_reset(&f.stub);

	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_ERR_CHAIN_INVALID,
	      "GRANTEE was rewritten on a genuinely signed revocation and it was admitted: "
	      "an attacker gets a permanent forged revocation against any host it names");
	CHECK(f.stub.calls == 1, "grantee: refused before the signature was reached");
	CHECK(f.store.used == 0, "grantee: the forged record was recorded anyway");
	CHECK(fzn_revocation_covers(&f.store, f.root, &cap, victim) == 0,
	      "grantee: a host nobody revoked is reported as revoked");
}

/* CAPABILITY. Capabilities are independent rather than a ladder, so
 * rewriting this field turns a revocation of one into a revocation of
 * another -- against a host that really was revoked, of something it should
 * have kept. */
static void test_forged_capability_is_refused(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN], genuine[FZN_REVOCATION_LEN];
	fzn_revocation_record_t r;

	fixture_init(&f);
	issue(&f, bytes, &r, 0, 0xc0, 5);
	memcpy(genuine, bytes, FZN_REVOCATION_LEN);

	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_OK,
	      "capability: the control fails, so the refusal below proves nothing");

	fixture_init(&f);
	capability_id((fzn_cap_id_t *)(bytes + FZN_REV_OFF_CAPABILITY), 0xff);
	assert_signature_kept(bytes, genuine, "capability");
	CHECK(fzn_revocation_open(bytes, FZN_REVOCATION_LEN, &r) == FZN_CHAIN_OK, "open");
	stub_reset(&f.stub);

	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_ERR_CHAIN_INVALID,
	      "CAPABILITY was rewritten on a genuinely signed revocation and it was "
	      "admitted: one revocation withdraws whatever an attacker chooses");
	CHECK(f.stub.calls == 1, "capability: refused before the signature was reached");
	CHECK(f.store.used == 0, "capability: the forged record was recorded anyway");
}

/* ISSUER, and it needs the same care chain_test.c's grantor case does.
 *
 * The issuer is both pinned against the root AND used as the verifying key,
 * so rewriting it to a different key would be refused by the pin -- and a
 * refusal that comes from the pin says nothing about whether the field is
 * signed. So the rewrite lands on a byte other than the first, and the root
 * is pinned to the rewritten value. The stub's identity is the key's first
 * byte, unchanged, so the same signer is asked and the only thing left that
 * can refuse is the message. */
static void test_forged_issuer_is_refused(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN], genuine[FZN_REVOCATION_LEN];
	fzn_revocation_record_t r;

	fixture_init(&f);
	issue(&f, bytes, &r, 0, 0xc0, 5);
	memcpy(genuine, bytes, FZN_REVOCATION_LEN);

	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_OK,
	      "issuer: the control fails, so the refusal below proves nothing");

	fixture_init(&f);
	bytes[FZN_REV_OFF_ISSUER + 1u] ^= 0x5au;
	memcpy(f.root, bytes + FZN_REV_OFF_ISSUER, FZN_PUBKEY_LEN);
	assert_signature_kept(bytes, genuine, "issuer");
	CHECK(fzn_revocation_open(bytes, FZN_REVOCATION_LEN, &r) == FZN_CHAIN_OK, "open");
	stub_reset(&f.stub);

	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_ERR_CHAIN_INVALID,
	      "ISSUER was rewritten on a genuinely signed revocation, with the root pinned "
	      "to the new value, and it was admitted: the field is outside the signed range");
	CHECK(f.stub.calls == 1,
	      "issuer: refused after %d verifications -- it must be the signature that "
	      "refused, not the issuer pin",
	      f.stub.calls);
	CHECK(f.store.used == 0, "issuer: the forged record was recorded anyway");
}

/* ISSUED_AT. Nothing here reads it, which is precisely why it belongs in
 * this list: its only protection is the signature, so a binding written to
 * cover "the fields that matter" leaves it out and nothing else notices. A
 * record whose date can be rewritten is a record whose ordering against
 * anything else is a fiction. */
static void test_forged_issued_at_is_refused(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN], genuine[FZN_REVOCATION_LEN];
	fzn_revocation_record_t r;

	fixture_init(&f);
	issue(&f, bytes, &r, 0, 0xc0, 5);
	memcpy(genuine, bytes, FZN_REVOCATION_LEN);

	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_OK,
	      "issued_at: the control fails, so the refusal below proves nothing");
	CHECK(fzn_revocation_issued_at(r) == 1000, "issued_at: the control is not 1000");

	fixture_init(&f);
	fzn_put_be64(bytes + FZN_REV_OFF_ISSUED_AT, 9999u);
	assert_signature_kept(bytes, genuine, "issued_at");
	CHECK(fzn_revocation_open(bytes, FZN_REVOCATION_LEN, &r) == FZN_CHAIN_OK, "open");
	stub_reset(&f.stub);

	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_ERR_CHAIN_INVALID,
	      "ISSUED_AT was rewritten on a genuinely signed revocation and it was "
	      "admitted: a record can be re-dated at will");
	CHECK(f.stub.calls == 1, "issued_at: refused before the signature was reached");
	CHECK(f.store.used == 0, "issued_at: the forged record was recorded anyway");
}

static void test_signed_bytes_are_the_whole_body(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN];
	fzn_revocation_record_t r;
	const uint8_t *at;
	size_t len;

	fixture_init(&f);
	issue(&f, bytes, &r, 0, 0xc0, 5);
	fzn_revocation_signed_bytes(r, &at, &len);

	CHECK(at == bytes,
	      "the signed range does not begin at the record's first byte, so the version "
	      "and object tags are outside it and separate nothing");
	CHECK(len == FZN_REVOCATION_BODY_LEN,
	      "the signed range is %zu bytes rather than %u, so some field at the end of "
	      "the body is unprotected",
	      len, (unsigned)FZN_REVOCATION_BODY_LEN);
	CHECK(at + len == bytes + FZN_REV_OFF_SIGNATURE,
	      "the signed range does not stop where the signature begins");
}

/* ---- arguments and the store's own integrity -------------------------- */

static void test_bad_arguments(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN];
	fzn_revocation_record_t r;
	fzn_revocation_store_t s = { 0 };

	fixture_init(&f);
	issue(&f, bytes, &r, 0, 0xc0, 5);

	CHECK(fzn_revocation_store_init(&s, f.entries, 0) == FZN_CHAIN_ERR_MALFORMED,
	      "a zero-capacity store was accepted, and would record nothing");
	CHECK(fzn_revocation_store_init(&s, NULL, 4) == FZN_CHAIN_ERR_MALFORMED, "null entries");
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, NULL, &HASH_OPS,
	                           NULL) == FZN_CHAIN_ERR_MALFORMED,
	      "a null signer was accepted");
	CHECK(fzn_revocation_covers(NULL, fzn_revocation_issuer(r),
	                            fzn_revocation_capability(r),
	                            fzn_revocation_grantee(r)) == 0,
	      "covers on a null store did not answer no");

	/* A view that was never opened. MALFORMED rather than SHAPE: nothing
	 * about any bytes is wrong, the caller skipped fzn_revocation_open. */
	{
		fzn_revocation_record_t unopened;

		unopened.base = NULL;
		CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(unopened), f.root, &f.sign, &HASH_OPS,
		                           NULL) ==
		              FZN_CHAIN_ERR_MALFORMED,
		      "a record that was never opened was accepted");
	}

	/* Issuing refuses the same way it verifies. */
	{
		uint8_t k[FZN_PUBKEY_LEN];

		key(k, 1);
		CHECK(fzn_revocation_issue(NULL, &(fzn_cap_id_t){ { 0 } }, k, 1, 0u, NULL, &f.sign, bytes) ==
		              FZN_CHAIN_ERR_MALFORMED,
		      "issuing with a null issuer");
		CHECK(fzn_revocation_issue(k, NULL, k, 1, 0u, NULL, &f.sign, bytes) ==
		              FZN_CHAIN_ERR_MALFORMED,
		      "issuing with a null capability");
		CHECK(fzn_revocation_issue(k, &(fzn_cap_id_t){ { 0 } }, NULL, 1, 0u, NULL, &f.sign, bytes) ==
		              FZN_CHAIN_ERR_MALFORMED,
		      "issuing with a null grantee");
		CHECK(fzn_revocation_issue(k, &(fzn_cap_id_t){ { 0 } }, k, 1, 0u, NULL, NULL, bytes) == FZN_CHAIN_ERR_MALFORMED,
		      "issuing with a null signer");
		CHECK(fzn_revocation_issue(k, &(fzn_cap_id_t){ { 0 } }, k, 1, 0u, NULL, &f.sign, NULL) == FZN_CHAIN_ERR_MALFORMED,
		      "issuing into a null buffer");
		CHECK(fzn_revocation_encode(NULL, (uint8_t)FZN_OBJECT_REVOCATION, k,
		                            &(fzn_cap_id_t){ { 0 } }, k, 1, 0u, NULL, NULL) ==
		              FZN_CHAIN_ERR_MALFORMED,
		      "encoding into a null buffer");

		/* A signer that refuses leaves nothing that opens behind. */
		f.stub.can_sign = 0;
		memset(bytes, 0xab, sizeof(bytes));
		CHECK(fzn_revocation_issue(k, &(fzn_cap_id_t){ { 0 } }, k, 1, 0u, NULL, &f.sign, bytes) ==
		              FZN_CHAIN_ERR_CHAIN_INVALID,
		      "a refusing signer still produced a record");
		CHECK(fzn_revocation_open(bytes, FZN_REVOCATION_LEN, &r) == FZN_CHAIN_ERR_SHAPE,
		      "a refused issue left something that opens as a revocation");
	}
}

static void test_merge_bad_arguments(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN];
	fzn_revocation_record_t r;
	fzn_revocation_offer_t one;
	fzn_chain_err_t err;

	/* Added because coverage said nothing reached them: the guard in
	 * fzn_revocation_merge was the only unexecuted code in the library,
	 * three lines of 41 in this file. `admit` had its bad arguments
	 * tested and `merge` did not, which is the shape a gap takes when
	 * two functions are written together and only one is thought about
	 * twice. */
	fixture_init(&f);
	issue(&f, bytes, &r, 0, 0xc0, 5);
	one = fzn_revocation_offer_root(r);

	err = FZN_CHAIN_OK;
	CHECK(fzn_revocation_merge(NULL, &one, 1, f.root, &f.sign, &HASH_OPS, &err, NULL) == 0,
	      "merge into a null store did not admit zero");
	CHECK(err == FZN_CHAIN_ERR_MALFORMED, "merge into a null store did not report why");

	err = FZN_CHAIN_OK;
	CHECK(fzn_revocation_merge(&f.store, NULL, 3, f.root, &f.sign, &HASH_OPS, &err, NULL) == 0,
	      "merge of a null batch with a nonzero count admitted something");
	CHECK(err == FZN_CHAIN_ERR_MALFORMED, "merge of a null batch did not report why");
	CHECK(f.store.used == 0, "a refused merge recorded something");

	/* A null `err` must be tolerated, since it is the caller's option
	 * and the guard writes through it. */
	CHECK(fzn_revocation_merge(NULL, &one, 1, f.root, &f.sign, &HASH_OPS, NULL, NULL) == 0,
	      "merge with a null err pointer did not return zero");

	/* An empty batch is not an error: a peer with nothing to tell us is
	 * the ordinary case, not a malformed one. */
	err = FZN_CHAIN_ERR_MALFORMED;
	CHECK(fzn_revocation_merge(&f.store, NULL, 0, f.root, &f.sign, &HASH_OPS, &err, NULL) == 0,
	      "an empty batch admitted something");
	CHECK(err == FZN_CHAIN_OK, "an empty batch was reported as an error");
}

/* THE FIRST failure, not the last, and not merely "a" failure.
 *
 * fzn_revocation_merge keeps the first error and reports it once the batch is
 * done. Every test above put exactly ONE bad record in a batch, which cannot
 * tell the first from the last -- the branch that skips the assignment on a
 * second failure had never run. So a batch with two failures OF DIFFERENT
 * KINDS is the only way the claim is observable.
 *
 * It matters because the two errors mean different things to a caller. A
 * forged record says somebody is lying to you; a full store says you may be
 * missing revocations you were told about. Reporting the last one would let a
 * sender who appends rubbish choose which of those a host sees. */
static void test_merge_reports_the_first_failure_not_the_last(void)
{
	struct fixture f;
	uint8_t bytes[6][FZN_REVOCATION_LEN];
	fzn_revocation_record_t batch[6];
	fzn_revocation_offer_t offers[6];
	fzn_chain_err_t err = FZN_CHAIN_OK;
	size_t n;

	fixture_init(&f); /* four entries of room */
	issue(&f, bytes[0], &batch[0], 7, 0xc0, 1); /* forged: wrong issuer */
	for (uint8_t i = 1; i < 6; i++)
		issue(&f, bytes[i], &batch[i], 0, 0xc0, (uint8_t)(i + 1u));

	offers_from(offers, batch, 6);
	n = fzn_revocation_merge(&f.store, offers, 6, f.root, &f.sign, &HASH_OPS, &err, NULL);
	CHECK(n == 4, "admitted %zu of five genuine records into a store of four", n);
	CHECK(err == FZN_CHAIN_ERR_WRONG_ROOT,
	      "reported %d; the first failure was WRONG_ROOT and the later one was a "
	      "full store, so this is the last error rather than the first",
	      (int)err);

	/* The reverse order, so the test cannot pass by preferring WRONG_ROOT
	 * over STORE_FULL for some reason other than order. */
	fixture_init(&f);
	for (uint8_t i = 0; i < 5; i++)
		issue(&f, bytes[i], &batch[i], 0, 0xc0, (uint8_t)(i + 1u));
	issue(&f, bytes[5], &batch[5], 7, 0xc0, 9); /* forged, last */

	offers_from(offers, batch, 6);
	n = fzn_revocation_merge(&f.store, offers, 6, f.root, &f.sign, &HASH_OPS, &err, NULL);
	CHECK(n == 4, "admitted %zu with the forged record last", n);
	CHECK(err == FZN_CHAIN_ERR_STORE_FULL,
	      "reported %d; the store filled before the forged record was reached, so "
	      "STORE_FULL is the first failure here",
	      (int)err);
}

/* A caller that does not want the error. `err` is optional and every test
 * above passed one, so the branch that skips writing it had never run -- and
 * an unguarded store through a null pointer is not a thing to discover from a
 * consumer's crash report. */
static void test_merge_without_an_error_out(void)
{
	struct fixture f;
	uint8_t bytes[2][FZN_REVOCATION_LEN];
	fzn_revocation_record_t batch[2];
	fzn_revocation_offer_t offers[2];
	size_t n;

	fixture_init(&f);
	issue(&f, bytes[0], &batch[0], 0, 0xc0, 1);
	issue(&f, bytes[1], &batch[1], 7, 0xc0, 2); /* forged, so there IS an error to drop */

	offers_from(offers, batch, 2);
	n = fzn_revocation_merge(&f.store, offers, 2, f.root, &f.sign, &HASH_OPS, NULL, NULL);
	CHECK(n == 1, "admitted %zu with no error pointer, wanted 1", n);

	/* And the malformed path, which writes through the same pointer. */
	n = fzn_revocation_merge(NULL, offers, 2, f.root, &f.sign, &HASH_OPS, NULL, NULL);
	CHECK(n == 0, "a null store with no error pointer admitted %zu", n);
}

/* A store whose `used` exceeds its `capacity`.
 *
 * `used` bounds a loop over `entries`, and the append writes at
 * `entries[used]` behind a test that was `used == capacity`. The refusal is
 * "revoked" rather than "not revoked" deliberately: this answers an
 * authorization question, and a store nobody can read is not evidence that a
 * capability is still good. */
static void test_a_store_whose_fields_disagree_denies(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN];
	fzn_revocation_record_t r;

	fixture_init(&f);
	issue(&f, bytes, &r, 0, 0xc0, 1);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_OK,
	      "the setup record was refused");

	f.store.used = 5; /* one past the four entries it was given */
	CHECK(fzn_revocation_covers(&f.store, fzn_revocation_issuer(r),
	                            fzn_revocation_capability(r),
	                            fzn_revocation_grantee(r)) == 1,
	      "a corrupt store was scanned");

	/* A capability the store never held must also come back covered: the
	 * answer is about the store being unreadable, not about this record. */
	{
		uint8_t other_grantee[FZN_PUBKEY_LEN];
		fzn_cap_id_t other_cap;

		capability_id(&other_cap, 0xc1);
		key(other_grantee, 9);
		CHECK(fzn_revocation_covers(&f.store, f.root, &other_cap, other_grantee) == 1,
		      "a corrupt store answered `not revoked`, which is the fail-open "
		      "direction");
	}

	/* And nothing is appended to it. */
	CHECK(f.store.used == 5, "a corrupt store was written to");
}

/* Both guard chains, one argument at a time. See chain_test.c's equivalent
 * for why the dull version is worth having: the first null in each chain was
 * tested and the rest rode along, and a chain missing one term reads exactly
 * like one that is not. */
static void test_every_guard_refuses_its_own_argument(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN];
	fzn_revocation_record_t r;
	fzn_sign_ops_t no_verify;
	fzn_revocation_store_t no_entries = { 0 };

	fixture_init(&f);
	issue(&f, bytes, &r, 0, 0xc0, 1);
	no_verify = f.sign;
	no_verify.verify = NULL;
	no_entries = f.store;
	no_entries.entries = NULL;

	CHECK(fzn_revocation_covers(NULL, fzn_revocation_issuer(r),
	                            fzn_revocation_capability(r),
	                            fzn_revocation_grantee(r)) == 0,
	      "a null store");
	CHECK(fzn_revocation_covers(&no_entries, fzn_revocation_issuer(r),
	                            fzn_revocation_capability(r),
	                            fzn_revocation_grantee(r)) == 0,
	      "a store with no entries");
	CHECK(fzn_revocation_covers(&f.store, NULL, fzn_revocation_capability(r),
	                            fzn_revocation_grantee(r)) == 0,
	      "a null issuer");
	CHECK(fzn_revocation_covers(&f.store, fzn_revocation_issuer(r), NULL,
	                            fzn_revocation_grantee(r)) == 0,
	      "a null capability");
	CHECK(fzn_revocation_covers(&f.store, fzn_revocation_issuer(r),
	                            fzn_revocation_capability(r), NULL) == 0,
	      "a null grantee");

	CHECK(fzn_revocation_admit(NULL, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_ERR_MALFORMED,
	      "admitting into a null store");
	CHECK(fzn_revocation_admit(&no_entries, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_ERR_MALFORMED,
	      "admitting into a store with no entries");
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), NULL, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_ERR_MALFORMED,
	      "admitting against a null root");
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, NULL, &HASH_OPS,
	                           NULL) == FZN_CHAIN_ERR_MALFORMED,
	      "admitting with a null signer");
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &no_verify, &HASH_OPS,
	                           NULL) == FZN_CHAIN_ERR_MALFORMED,
	      "admitting with a signer that cannot verify");
}

static void test_a_corrupt_store_refuses_rather_than_swallowing(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN];
	fzn_revocation_record_t r;
	size_t used_before;

	fixture_init(&f);
	issue(&f, bytes, &r, 0, 0xc0, 1);

	/* `fzn_revocation_covers` answers "is this revoked?" and says YES for a
	 * corrupt store, because denying is the safe reply to an authorization
	 * question. `fzn_revocation_admit` asks a different question, and it
	 * read that same yes as "we hold it already" -- returning OK, recording
	 * nothing, and never reaching STORE_FULL. revocation.h calls failing to
	 * record the failure that fails OPEN, so this suppressed the one alarm
	 * that exists for it.
	 *
	 * Both halves are asserted, because a version that refused AFTER
	 * appending would pass on the return value alone. */
	f.store.used = f.store.capacity + 1u;
	used_before = f.store.used;
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_ERR_MALFORMED,
	      "a corrupt store accepted a revocation");
	CHECK(f.store.used == used_before, "a refused admit moved the store's count");
	CHECK(fzn_revocation_covers(&f.store, fzn_revocation_issuer(r),
	                            fzn_revocation_capability(r),
	                            fzn_revocation_grantee(r)) == 1,
	      "a corrupt store must still deny, which is the other question");
}

/* ---- the admission bound, once grantors may revoke (2026-08-28) -------- */

/* project.md sec 13c is the design, and its reframing is what these cases
 * are about: the old root check did TWO jobs -- authorisation and an
 * admission bound -- and only the bound is left here, because what is
 * HONOURED is decided by `fzn_revocation_covers_chain` at verification time.
 * So the rule is deliberately coarse: admit a revocation from a key if and
 * only if `fzn_chain_delegate` would let that key grant the thing it is
 * withdrawing. */

/* The ordinary case, and its two boundaries. */
static void test_a_grantor_may_revoke_its_descendant(void)
{
	struct fixture f;
	uint8_t hop_bytes[FZN_HOP_LEN], bytes[FZN_REVOCATION_LEN];
	uint8_t issuer[FZN_PUBKEY_LEN], grantee[FZN_PUBKEY_LEN];
	fzn_cap_id_t cap;
	fzn_chain_hop_t hop;
	fzn_revocation_record_t r;

	fixture_init(&f);
	capability_id(&cap, 0xc0);
	key(issuer, 1);
	key(grantee, 2);

	/* The root grants the capability to key 1, delegably. */
	mint_hop(&f, hop_bytes, &hop, 0, 1, &cap, 1000, FZN_NO_EXPIRY, 1);

	/* Key 1 withdraws it from key 2, and presents the chain that makes it
	 * an ancestor. */
	issue_keys(&f, bytes, &r, issuer, &cap, grantee);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_chain(r, &hop, 1), f.root,
	                           &f.sign, &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "a delegable grantor could not withdraw a capability from its descendant");
	CHECK(f.store.used == 1, "used %zu after one grantor revocation, wanted 1",
	      f.store.used);
	CHECK(fzn_revocation_covers(&f.store, issuer, &cap, grantee) == 1,
	      "the entry does not answer under the ISSUER that signed it, so the store "
	      "has recorded somebody else as the revoker");

	/* THE SAME RECORD WITH NO CHAIN IS THE OLD WORLD, UNCHANGED. An offer
	 * of `hop_count == 0` says root-issued, and a record from anybody else
	 * is refused exactly as every admission before 2026-08-28 refused it. */
	fixture_init(&f);
	issue_keys(&f, bytes, &r, issuer, &cap, grantee);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_ERR_WRONG_ROOT,
	      "a non-root record with no chain was admitted, so hop_count == 0 no longer "
	      "means what it meant");
	CHECK(f.store.used == 0, "it was recorded anyway");
}

/* `delegable` IS NOT DECORATION, and this is the case that says so.
 *
 * A key can only be an ancestor if it appears as some hop's grantor, and
 * `fzn_chain_verify` refuses any such hop whose predecessor was not
 * `delegable`. So a non-delegable holder's revocations can never be
 * honoured, and admitting them is pure waste -- which excludes every leaf in
 * an estate, most keys, from spending a table that never evicts. */
static void test_a_non_delegable_holder_may_not_revoke(void)
{
	struct fixture f;
	uint8_t hop_bytes[FZN_HOP_LEN], bytes[FZN_REVOCATION_LEN];
	uint8_t issuer[FZN_PUBKEY_LEN], grantee[FZN_PUBKEY_LEN];
	fzn_cap_id_t cap;
	fzn_chain_hop_t hop;
	fzn_revocation_record_t r;

	fixture_init(&f);
	capability_id(&cap, 0xc0);
	key(issuer, 1);
	key(grantee, 2);
	issue_keys(&f, bytes, &r, issuer, &cap, grantee);

	/* The control: the same everything, delegable. */
	mint_hop(&f, hop_bytes, &hop, 0, 1, &cap, 1000, FZN_NO_EXPIRY, 1);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_chain(r, &hop, 1), f.root,
	                           &f.sign, &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "the control fails, so the refusal below proves nothing");

	fixture_init(&f);
	issue_keys(&f, bytes, &r, issuer, &cap, grantee);
	mint_hop(&f, hop_bytes, &hop, 0, 1, &cap, 1000, FZN_NO_EXPIRY, 0);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_chain(r, &hop, 1), f.root,
	                           &f.sign, &HASH_OPS, NULL) == FZN_CHAIN_ERR_NOT_DELEGABLE,
	      "a holder that may not delegate was allowed to revoke, so it can spend the "
	      "store with revocations nothing will ever honour");
	CHECK(f.store.used == 0, "it was recorded anyway");
}

/* THE CHAIN HAS TO BE THE ISSUER'S OWN, FOR THE CAPABILITY BEING WITHDRAWN,
 * AND ROOTED AT THE PIN. Three ways of presenting somebody else's standing,
 * and each has to be refused separately: a chain that verifies perfectly is
 * not evidence about whoever hands it over. */
static void test_the_chain_offered_must_be_the_issuers_own(void)
{
	struct fixture f;
	uint8_t hop_bytes[FZN_HOP_LEN], bytes[FZN_REVOCATION_LEN];
	fzn_cap_id_t cap, other_cap;
	uint8_t issuer[FZN_PUBKEY_LEN], grantee[FZN_PUBKEY_LEN], stranger[FZN_PUBKEY_LEN];
	fzn_chain_hop_t hop;
	fzn_revocation_record_t r;

	capability_id(&cap, 0xc0);
	capability_id(&other_cap, 0xff);
	key(issuer, 1);
	key(grantee, 2);
	key(stranger, 9);

	/* SOMEBODY ELSE'S CHAIN. The chain is the root's grant to key 1 and
	 * verifies; the record is signed by key 9, which the chain never
	 * mentions. */
	fixture_init(&f);
	issue_keys(&f, bytes, &r, stranger, &cap, grantee);
	mint_hop(&f, hop_bytes, &hop, 0, 1, &cap, 1000, FZN_NO_EXPIRY, 1);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_chain(r, &hop, 1), f.root,
	                           &f.sign, &HASH_OPS, NULL) == FZN_CHAIN_ERR_CHAIN_INVALID,
	      "a key revoked under a chain granted to somebody else, so any published "
	      "chain is standing for anybody who copies it");
	CHECK(f.store.used == 0, "it was recorded anyway");

	/* THE WRONG CAPABILITY. Key 1 holds a delegable grant of `other_cap`
	 * and withdraws `cap`, which it was never given. Capabilities are
	 * independent rather than a ladder, so holding one is no standing over
	 * another. */
	fixture_init(&f);
	issue_keys(&f, bytes, &r, issuer, &cap, grantee);
	mint_hop(&f, hop_bytes, &hop, 0, 1, &other_cap, 1000, FZN_NO_EXPIRY, 1);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_chain(r, &hop, 1), f.root,
	                           &f.sign, &HASH_OPS, NULL) == FZN_CHAIN_ERR_CHAIN_INVALID,
	      "a grant of one capability bought the standing to withdraw another");
	CHECK(f.store.used == 0, "it was recorded anyway");

	/* A CHAIN ROOTED SOMEWHERE ELSE, which gets its own code because on a
	 * shared network it is an ordinary event rather than an attack. */
	fixture_init(&f);
	issue_keys(&f, bytes, &r, issuer, &cap, grantee);
	mint_hop(&f, hop_bytes, &hop, 9, 1, &cap, 1000, FZN_NO_EXPIRY, 1);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_chain(r, &hop, 1), f.root,
	                           &f.sign, &HASH_OPS, NULL) == FZN_CHAIN_ERR_WRONG_ROOT,
	      "a chain under a foreign root bought standing in this realm");
	CHECK(f.store.used == 0, "it was recorded anyway");
}

/* THE ISSUER-AGAINST-CHAIN-GRANTEE COMPARISON READS THE WHOLE KEY.
 *
 * project.md sec 11's rule, applied to the comparison introduced above. The
 * near miss is a genuinely usable identity here: `key_near` leaves byte 0
 * alone, and byte 0 is what the stub signs and verifies under, so the record
 * really is signed by the key it names and reaches this comparison rather
 * than being turned away at the signature.
 *
 * A short read here fails OPEN in the worst way available to this function:
 * a key one byte from a delegable holder gets that holder's standing, and
 * every revocation it cares to sign enters a table nothing evicts. */
static void test_the_issuer_comparison_reads_the_whole_key(void)
{
	struct fixture f;
	uint8_t hop_bytes[FZN_HOP_LEN], bytes[FZN_REVOCATION_LEN];
	uint8_t grantee[FZN_PUBKEY_LEN];
	fzn_cap_id_t cap;
	uint8_t exact[FZN_PUBKEY_LEN], near[FZN_PUBKEY_LEN];
	fzn_chain_hop_t hop;
	fzn_revocation_record_t r;

	capability_id(&cap, 0xc0);
	key(grantee, 2);
	key(exact, 1);
	key_near(near, 1);

	CHECK(memcmp(exact, near, FZN_PUBKEY_LEN - 1u) == 0,
	      "the near miss does not share a prefix with the key it near-misses, so it "
	      "decides no comparison length");
	CHECK(exact[FZN_PUBKEY_LEN - 1u] != near[FZN_PUBKEY_LEN - 1u],
	      "the near miss is the same value, so it is a second copy of the control");
	CHECK(exact[0] == near[0],
	      "the near miss carries a different identity, so it would be turned away at "
	      "the signature rather than at the comparison under test");

	fixture_init(&f);
	issue_keys(&f, bytes, &r, exact, &cap, grantee);
	mint_hop(&f, hop_bytes, &hop, 0, 1, &cap, 1000, FZN_NO_EXPIRY, 1);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_chain(r, &hop, 1), f.root,
	                           &f.sign, &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "the control fails, so the refusal below proves nothing");

	fixture_init(&f);
	issue_keys(&f, bytes, &r, near, &cap, grantee);
	mint_hop(&f, hop_bytes, &hop, 0, 1, &cap, 1000, FZN_NO_EXPIRY, 1);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_chain(r, &hop, 1), f.root,
	                           &f.sign, &HASH_OPS, NULL) == FZN_CHAIN_ERR_CHAIN_INVALID,
	      "a key matching the chain's grantee only in its first byte was given that "
	      "grantee's standing to revoke");
	CHECK(f.store.used == 0, "it was recorded anyway");
}

/* ADMISSION IS CLOCK-BLIND, AND A MAGIC VALUE IS DOING THE WORK.
 *
 * `fzn_revocation_admit` takes no `now`, so no caller can supply one, and it
 * verifies the issuer's chain at `now = 0`. That refuses nothing only
 * because FZN_NO_EXPIRY IS ZERO: `fzn_chain_verify` reads an expiry as
 * `if (expires_at != FZN_NO_EXPIRY) { ... if (expires_at <= now) EXPIRED; }`,
 * so the one value that could satisfy `<= 0` is the one the outer test has
 * already excluded.
 *
 * It matters because refusing a revocation on the REVOKER'S OWN expiry would
 * silently re-connect a revoked device: the grant lapses, the withdrawal
 * stops being admissible, and the host it was withdrawn from is authorised
 * again with nothing logged. A withdrawal is a thing already done, not a
 * standing claim.
 *
 * The control is the same chain verified at a real clock, which must say
 * EXPIRED -- otherwise the fixture is not an expired grant and the case
 * below is about nothing. */
static void test_admission_is_clock_blind(void)
{
	struct fixture f;
	uint8_t hop_bytes[FZN_HOP_LEN], bytes[FZN_REVOCATION_LEN];
	uint8_t issuer[FZN_PUBKEY_LEN], grantee[FZN_PUBKEY_LEN];
	fzn_cap_id_t cap;
	fzn_chain_hop_t hop;
	fzn_revocation_record_t r;
	fzn_chain_t out;

	CHECK(FZN_NO_EXPIRY == 0u,
	      "FZN_NO_EXPIRY is not zero, so verifying at now = 0 expires every hop that "
	      "sets an expiry and admission has stopped being clock-blind");

	fixture_init(&f);
	capability_id(&cap, 0xc0);
	key(issuer, 1);
	key(grantee, 2);
	issue_keys(&f, bytes, &r, issuer, &cap, grantee);

	/* A grant that ran out long ago. */
	mint_hop(&f, hop_bytes, &hop, 0, 1, &cap, 100, 200, 1);
	CHECK(fzn_chain_verify(&hop, 1, f.root, &cap, 2000, &f.sign, NULL, NULL, &out) ==
	              FZN_CHAIN_ERR_EXPIRED,
	      "the fixture's grant has not expired at a real clock, so the case below is "
	      "about nothing");
	stub_reset(&f.stub);

	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_chain(r, &hop, 1), f.root,
	                           &f.sign, &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "a revocation was refused because the REVOKER'S own grant had lapsed, "
	      "which silently re-connects the device it was withdrawn from");
	CHECK(f.store.used == 1, "used %zu, wanted 1", f.store.used);
}

/* ADMISSION IS REVOCATION-BLIND, AND THE STORE IS THEREFORE ORDER-FREE.
 *
 * project.md sec 13b records what this protects: a standalone revocation
 * carries no sequence, revocation is monotone, and merge is set union, so
 * any number of holders of one replicated key may emit concurrently and
 * every host converges. That is a CRDT and it is exactly what a replicated
 * revoking key needs.
 *
 * Verifying the issuer's chain against the caller's store would end it. The
 * root's withdrawal from key 1 makes key 1's chain REVOKED, so a host that
 * heard the root first would refuse key 1's own earlier revocation and a
 * host that heard them the other way would hold both. Two honest hosts, the
 * same facts, different contents.
 *
 * The two orders are run into two stores and compared as SETS, which is the
 * property being claimed. */
static void test_admission_is_revocation_blind_and_order_free(void)
{
	struct fixture first, second;
	uint8_t hop_bytes[FZN_HOP_LEN];
	uint8_t root_bytes[FZN_REVOCATION_LEN], grantor_bytes[FZN_REVOCATION_LEN];
	uint8_t issuer[FZN_PUBKEY_LEN], grantee[FZN_PUBKEY_LEN];
	fzn_cap_id_t cap;
	fzn_chain_hop_t hop;
	fzn_revocation_record_t from_root, from_grantor;
	fzn_revocation_offer_t root_offer, grantor_offer;

	fixture_init(&first);
	capability_id(&cap, 0xc0);
	key(issuer, 1);
	key(grantee, 2);

	mint_hop(&first, hop_bytes, &hop, 0, 1, &cap, 1000, FZN_NO_EXPIRY, 1);
	/* The root withdraws the capability from key 1 -- the revoker. */
	issue_keys(&first, root_bytes, &from_root, first.root, &cap, issuer);
	/* And key 1 withdraws it from key 2, which is what the root's entry
	 * would make inadmissible if admission could see it. */
	issue_keys(&first, grantor_bytes, &from_grantor, issuer, &cap, grantee);

	root_offer = fzn_revocation_offer_root(from_root);
	grantor_offer = fzn_revocation_offer_chain(from_grantor, &hop, 1);

	fixture_init(&second);

	CHECK(fzn_revocation_admit(&first.store, root_offer, first.root, &first.sign, &HASH_OPS, NULL) ==
	              FZN_CHAIN_OK,
	      "the root's own withdrawal was refused");
	CHECK(fzn_revocation_admit(&first.store, grantor_offer, first.root, &first.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_OK,
	      "a grantor's revocation became inadmissible once the ROOT had revoked that "
	      "grantor, so admission is reading the store and the contents now depend on "
	      "which peer spoke first");

	CHECK(fzn_revocation_admit(&second.store, grantor_offer, second.root, &second.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_OK,
	      "the grantor's revocation was refused in the other order");
	CHECK(fzn_revocation_admit(&second.store, root_offer, second.root, &second.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_OK,
	      "the root's withdrawal was refused in the other order");

	CHECK(first.store.used == 2 && second.store.used == 2,
	      "the two orders left %zu and %zu entries, so the store is not a set",
	      first.store.used, second.store.used);
	CHECK(fzn_revocation_covers(&first.store, first.root, &cap, issuer) == 1 &&
	              fzn_revocation_covers(&second.store, second.root, &cap, issuer) == 1,
	      "the root's withdrawal is missing from one of the two orders");
	CHECK(fzn_revocation_covers(&first.store, issuer, &cap, grantee) == 1 &&
	              fzn_revocation_covers(&second.store, issuer, &cap, grantee) == 1,
	      "the grantor's withdrawal is missing from one of the two orders, so a host "
	      "that heard the root first has forgotten a fact the other holds");
}

/* THE STORE IS NOT A CACHE OF "THIS ISSUER CHECKED OUT ONCE".
 *
 * Skipping the chain walk for a triple already held looks free -- the store
 * cannot change, so what is there to decide? -- and it makes the ANSWER
 * depend on whether this host happened to see the record before. That is the
 * order dependence the two invariants above exist to prevent, reached from a
 * third side, and project.md sec 13c names it as a temptation to refuse.
 *
 * So the same record is offered twice: first with the chain that entitles
 * it, then with one that does not. The second must be refused even though
 * the entry is sitting in the store. */
static void test_the_store_is_not_a_cache(void)
{
	struct fixture f;
	uint8_t good_hop[FZN_HOP_LEN], bad_hop[FZN_HOP_LEN], bytes[FZN_REVOCATION_LEN];
	uint8_t issuer[FZN_PUBKEY_LEN], grantee[FZN_PUBKEY_LEN];
	fzn_cap_id_t cap;
	fzn_chain_hop_t good, bad;
	fzn_revocation_record_t r;

	fixture_init(&f);
	capability_id(&cap, 0xc0);
	key(issuer, 1);
	key(grantee, 2);
	issue_keys(&f, bytes, &r, issuer, &cap, grantee);
	mint_hop(&f, good_hop, &good, 0, 1, &cap, 1000, FZN_NO_EXPIRY, 1);
	mint_hop(&f, bad_hop, &bad, 0, 1, &cap, 1000, FZN_NO_EXPIRY, 0);

	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_chain(r, &good, 1), f.root,
	                           &f.sign, &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "the control fails, so the refusal below proves nothing");
	CHECK(f.store.used == 1, "used %zu, wanted 1", f.store.used);

	/* Hearing it again with the same standing is still success -- two
	 * peers both telling you is what carriage looks like when it works. */
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_chain(r, &good, 1), f.root,
	                           &f.sign, &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "re-admitting a revocation already held was an error");

	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_chain(r, &bad, 1), f.root,
	                           &f.sign, &HASH_OPS, NULL) == FZN_CHAIN_ERR_NOT_DELEGABLE,
	      "an unentitled offer was accepted because its triple was already in the "
	      "store, so the store is being used as a cache of who checked out");
	CHECK(f.store.used == 1, "the refused offer changed the store");
}

/* A CHAIN AT THE CEILING CAN NEVER MAKE ITS HOLDER AN ANCESTOR.
 *
 * FZN_CHAIN_MAX_HOPS bounds a chain, so a key at the end of a full one has
 * no room for the hop that would put it above somebody. Its revocations
 * could never be honoured, which is the same waste argument `delegable`
 * carries, and it is the same refusal `fzn_chain_delegate` makes for the
 * same reason.
 *
 * The control is the same chain one hop shorter, which must be admitted --
 * otherwise this passes because the fixture cannot build a long chain at
 * all. */
static void test_a_chain_at_the_ceiling_cannot_revoke(void)
{
	struct fixture f;
	uint8_t hop_bytes[FZN_CHAIN_MAX_HOPS][FZN_HOP_LEN];
	uint8_t bytes[FZN_REVOCATION_LEN];
	uint8_t issuer[FZN_PUBKEY_LEN], grantee[FZN_PUBKEY_LEN];
	fzn_cap_id_t cap;
	fzn_chain_hop_t hops[FZN_CHAIN_MAX_HOPS];
	fzn_revocation_record_t r;

	fixture_init(&f);
	capability_id(&cap, 0xc0);
	key(grantee, 0x40);

	for (uint8_t i = 0; i < (uint8_t)FZN_CHAIN_MAX_HOPS; i++)
		mint_hop(&f, hop_bytes[i], &hops[i], i, (uint8_t)(i + 1u), &cap, 1000,
		         FZN_NO_EXPIRY, 1);

	/* One hop short of the ceiling: the last grantee still has room to be
	 * somebody's grantor, so its withdrawal is worth recording. */
	key(issuer, (uint8_t)(FZN_CHAIN_MAX_HOPS - 1u));
	issue_keys(&f, bytes, &r, issuer, &cap, grantee);
	CHECK(fzn_revocation_admit(&f.store,
	                           fzn_revocation_offer_chain(r, hops, FZN_CHAIN_MAX_HOPS - 1u),
	                           f.root, &f.sign, &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "the control fails, so the refusal below proves nothing");

	fixture_init(&f);
	key(issuer, (uint8_t)FZN_CHAIN_MAX_HOPS);
	issue_keys(&f, bytes, &r, issuer, &cap, grantee);
	CHECK(fzn_revocation_admit(&f.store,
	                           fzn_revocation_offer_chain(r, hops, FZN_CHAIN_MAX_HOPS),
	                           f.root, &f.sign, &HASH_OPS, NULL) == FZN_CHAIN_ERR_MALFORMED,
	      "a key at the end of a full chain was allowed to spend the store on "
	      "revocations no chain could ever honour");
	CHECK(f.store.used == 0, "it was recorded anyway");
}

/* ONE SIGNATURE STANDS IN FRONT OF SEVEN.
 *
 * A chain may carry FZN_CHAIN_MAX_HOPS - 1 hops, so checking standing before
 * the record's own signature would let one unsigned scrap of bytes with a
 * long chain stapled to it buy seven signature verifications -- a receiver's
 * CPU for the price of a datagram, which project.md sec 4.4a's threat model
 * is explicit about.
 *
 * The count is what makes it observable: a refused record must cost exactly
 * one verification, its own. */
static void test_a_forged_record_costs_one_verification(void)
{
	struct fixture f;
	uint8_t hop_bytes[3][FZN_HOP_LEN], bytes[FZN_REVOCATION_LEN];
	uint8_t issuer[FZN_PUBKEY_LEN], grantee[FZN_PUBKEY_LEN];
	fzn_cap_id_t cap;
	fzn_chain_hop_t hops[3];
	fzn_revocation_record_t r;

	fixture_init(&f);
	capability_id(&cap, 0xc0);
	key(issuer, 3);
	key(grantee, 0x40);

	for (uint8_t i = 0; i < 3u; i++)
		mint_hop(&f, hop_bytes[i], &hops[i], i, (uint8_t)(i + 1u), &cap, 1000,
		         FZN_NO_EXPIRY, 1);

	issue_keys(&f, bytes, &r, issuer, &cap, grantee);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_chain(r, hops, 3), f.root,
	                           &f.sign, &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "the control fails, so the count below is a count of nothing");
	CHECK(f.stub.calls == 4,
	      "an admitted three-hop offer cost %d verifications, wanted 4 -- the "
	      "record's own and one per hop",
	      f.stub.calls);

	fixture_init(&f);
	issue_keys(&f, bytes, &r, issuer, &cap, grantee);
	bytes[FZN_REV_OFF_SIGNATURE] ^= 0x01u;
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_chain(r, hops, 3), f.root,
	                           &f.sign, &HASH_OPS, NULL) == FZN_CHAIN_ERR_CHAIN_INVALID,
	      "a record with a broken signature was admitted");
	CHECK(f.stub.calls == 1,
	      "a forged record with a three-hop chain stapled to it cost %d "
	      "verifications, wanted 1 -- the chain is being walked before the record's "
	      "own signature is checked",
	      f.stub.calls);
}

/* An offer that names a chain it does not carry. `hop_count == 0` with a
 * stale `hops` is harmless and is what the root path uses; a count without
 * an array is a read through a pointer nobody set, and it is the caller's
 * bug rather than a peer's bytes. */
static void test_an_offer_that_names_a_chain_it_does_not_carry(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN];
	fzn_revocation_record_t r;
	fzn_revocation_offer_t offer;

	fixture_init(&f);
	issue(&f, bytes, &r, 0, 0xc0, 5);

	offer = fzn_revocation_offer_chain(r, NULL, 2);
	CHECK(fzn_revocation_admit(&f.store, offer, f.root, &f.sign, &HASH_OPS, NULL) ==
	              FZN_CHAIN_ERR_MALFORMED,
	      "an offer with a hop count and no hops was walked");
	CHECK(f.store.used == 0, "it was recorded anyway");
	CHECK(f.stub.calls == 0, "it spent a verification on it");

	/* And the constructors agree about what they build, which is what
	 * keeps a caller from assembling half an offer. */
	CHECK(fzn_revocation_offer_root(r).hop_count == 0 &&
	              fzn_revocation_offer_root(r).hops == NULL,
	      "a root offer carries a chain");
	offer = fzn_revocation_offer_chain(r, NULL, 0);
	CHECK(fzn_revocation_admit(&f.store, offer, f.root, &f.sign, &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "a chain offer of zero hops is not the root path, so the two spellings of "
	      "'no chain' disagree");
}

/* A BATCH MAY CARRY MORE THAN ONE ISSUER, which is the whole reason
 * `fzn_revocation_merge` takes offers rather than records. A batch of
 * records with one chain beside it could only ever have carried the
 * standing of one key. */
static void test_a_batch_carries_each_issuers_own_chain(void)
{
	struct fixture f;
	uint8_t hop_bytes[FZN_HOP_LEN];
	uint8_t bytes[3][FZN_REVOCATION_LEN];
	uint8_t issuer[FZN_PUBKEY_LEN], grantee[FZN_PUBKEY_LEN];
	fzn_cap_id_t cap;
	uint8_t other[FZN_PUBKEY_LEN];
	fzn_chain_hop_t hop;
	fzn_revocation_record_t recs[3];
	fzn_revocation_offer_t batch[3];
	fzn_chain_err_t err = FZN_CHAIN_OK;
	size_t n;

	fixture_init(&f);
	capability_id(&cap, 0xc0);
	key(issuer, 1);
	key(grantee, 2);
	key(other, 5);
	mint_hop(&f, hop_bytes, &hop, 0, 1, &cap, 1000, FZN_NO_EXPIRY, 1);

	issue_keys(&f, bytes[0], &recs[0], f.root, &cap, other);   /* the root's */
	issue_keys(&f, bytes[1], &recs[1], issuer, &cap, grantee); /* a grantor's */
	issue_keys(&f, bytes[2], &recs[2], other, &cap, grantee);  /* nobody's */

	batch[0] = fzn_revocation_offer_root(recs[0]);
	batch[1] = fzn_revocation_offer_chain(recs[1], &hop, 1);
	batch[2] = fzn_revocation_offer_root(recs[2]);

	n = fzn_revocation_merge(&f.store, batch, 3, f.root, &f.sign, &HASH_OPS, &err, NULL);
	CHECK(n == 2, "a mixed batch admitted %zu, wanted 2", n);
	CHECK(err == FZN_CHAIN_ERR_WRONG_ROOT, "the batch reported %d, wanted WRONG_ROOT",
	      (int)err);
	CHECK(fzn_revocation_covers(&f.store, f.root, &cap, other) == 1,
	      "the root's record did not reach the store");
	CHECK(fzn_revocation_covers(&f.store, issuer, &cap, grantee) == 1,
	      "the grantor's record did not reach the store, so a batch cannot carry a "
	      "second issuer's standing");
}

/* Positive control: most cases above assert a refusal, and an admit that
 * refused everything would satisfy them. */
static void test_the_suite_can_tell_pass_from_fail(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN];
	fzn_revocation_record_t r;

	fixture_init(&f);
	issue(&f, bytes, &r, 0, 0xc0, 5);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign, &HASH_OPS,
	                           NULL) == FZN_CHAIN_OK,
	      "the positive control fails, so every refusal above proves nothing");
}

/* A FUNCTION WITH NO DIRECT TEST, and its guards are the reason it exists.
 *
 * `fzn_revocation_covers_chain` is reached by this suite only through
 * `fzn_chain_verify`, which hands it a store it just validated, a hop array
 * it just parsed and a count it already bounded -- so not one of its own
 * argument guards has ever fired. Its header names the caller they are for:
 * "a consumer doing its own walk", holding a chain it parsed itself. That
 * consumer is precisely the one this suite never plays.
 *
 * The three answers are the header's, and they are NOT all the same answer,
 * which is why each needs driving separately: a null store revokes nothing,
 * a CORRUPT store revokes everything, and a question with no subject -- no
 * hops, no capability, a zero or oversized count -- revokes nothing, because
 * the question is absent rather than the answer permissive. Getting the
 * corrupt case backwards would be a store that cannot be read silently
 * authorising every hop in a chain. */
static void test_the_chain_walk_answers_its_own_guards(void)
{
	fzn_revocation_store_t store = { 0 };
	fzn_revocation_t storage[2];
	fzn_chain_hop_t hops[FZN_CHAIN_MAX_HOPS];
	fzn_cap_id_t cap;
	uint8_t revoked[FZN_CHAIN_MAX_HOPS];
	size_t i;

	memset(&cap, 0x21, sizeof(cap));
	memset(hops, 0, sizeof(hops));
	CHECK(fzn_revocation_store_init(&store, storage, 2) == FZN_CHAIN_OK,
	      "store init refused");

	/* A NULL STORE REVOKES NOTHING -- what a consumer holding none relies
	 * on, and the answer `fzn_chain_verify` is built around. */
	memset(revoked, 0xff, sizeof(revoked));
	fzn_revocation_covers_chain(NULL, hops, 2u, &cap, revoked);
	for (i = 0; i < 2u; i++)
		CHECK(revoked[i] == 0u,
		      "a null store revoked hop %u", (unsigned)i);

	/* A CORRUPT STORE REVOKES EVERY HOP. `used` past `capacity` is a store
	 * whose entries cannot be scanned, and entries that cannot be read may
	 * hold the answer -- so denying is the safe reply to an authorisation
	 * question. This is the one answer that must NOT be the permissive
	 * one, and the direction a mistake would go unnoticed. */
	{
		fzn_revocation_store_t broken = store;

		broken.used = broken.capacity + 1u;
		memset(revoked, 0u, sizeof(revoked));
		fzn_revocation_covers_chain(&broken, hops, 2u, &cap, revoked);
		for (i = 0; i < 2u; i++)
			CHECK(revoked[i] == 1u,
			      "a store that cannot be scanned left hop %u authorised",
			      (unsigned)i);
	}

	/* A QUESTION WITH NO SUBJECT REVOKES NOTHING, and each way of having
	 * no subject is its own guard. */
	memset(revoked, 0xff, sizeof(revoked));
	fzn_revocation_covers_chain(&store, NULL, 2u, &cap, revoked);
	CHECK(revoked[0] == 0u, "a walk with no hops revoked one");

	memset(revoked, 0xff, sizeof(revoked));
	fzn_revocation_covers_chain(&store, hops, 0u, &cap, revoked);
	CHECK(revoked[0] == 0u, "a walk of zero hops revoked one");

	/* ONE PAST THE CEILING, which is a peer's number in a consumer that
	 * parsed the chain itself -- the exact caller the guard is for. */
	memset(revoked, 0xff, sizeof(revoked));
	fzn_revocation_covers_chain(&store, hops, FZN_CHAIN_MAX_HOPS + 1u, &cap,
	                            revoked);
	CHECK(revoked[0] == 0u, "a walk past the hop ceiling revoked one");

	memset(revoked, 0xff, sizeof(revoked));
	fzn_revocation_covers_chain(&store, hops, 2u, NULL, revoked);
	CHECK(revoked[0] == 0u, "a walk with no capability revoked one");

	/* A NULL OUTPUT HAS NOWHERE TO WRITE AN ANSWER, so it writes none --
	 * and must not fall over trying. */
	fzn_revocation_covers_chain(&store, hops, 2u, &cap, NULL);
	CHECK(1, "a walk with nowhere to answer returned");
}

/* THE CEILING, ASKED OF A STORE THAT HAS SOMETHING TO SAY.
 *
 * The case above drives `hop_count` one past FZN_CHAIN_MAX_HOPS and CANNOT
 * FAIL. Its store is freshly initialised, so `used` is zero, and the entry
 * loop the ceiling stands in front of never runs: nothing is written and
 * `revoked[0] == 0` holds whether the guard is there or not. Measured
 * 2026-09-03 with `sabotage.py --probe` -- removing the ceiling term leaves
 * the whole suite green.
 *
 * That is this file's own warning turned on itself. The case is headed "a
 * function with no direct test, and its guards are the reason it exists",
 * and it drives five guards that way; four of them refuse before the loop
 * and are held. This one only bites at the loop, so an empty store hides it.
 *
 * ONE ADMITTED ENTRY IS THE WHOLE DIFFERENCE. With `used == 1` the walk
 * runs, and an oversized count then reads `hops[]` and writes `revoked[]`
 * past the end of both -- on the authorisation path, in a consumer that
 * parsed the chain itself, which is the caller the guard's own comment
 * names and the one `fzn_chain_verify` never plays.
 *
 * THE ARRAYS CARRY ONE SLOT MORE THAN THE CEILING, so a sabotaged run is
 * measuring the library rather than wandering off the test's own stack.
 * `revoked[FZN_CHAIN_MAX_HOPS]` is a canary: the function clears exactly
 * FZN_CHAIN_MAX_HOPS bytes, so nothing legitimate reaches it.
 *
 * EVERY SLOT HOLDS A REAL OPENED HOP, the same one. Zeroed views would make
 * `fzn_hop_grantor` a pointer into nothing the moment the guard came out,
 * and a case whose sabotaged form dies on its own fixture has measured the
 * fixture. */
static void test_the_hop_ceiling_gates_a_walk_that_would_answer(void)
{
	struct fixture f;
	uint8_t hop_bytes[FZN_HOP_LEN], bytes[FZN_REVOCATION_LEN];
	fzn_chain_hop_t one, hops[FZN_CHAIN_MAX_HOPS + 1u];
	uint8_t revoked[FZN_CHAIN_MAX_HOPS + 1u];
	fzn_revocation_record_t r;
	fzn_cap_id_t cap;
	size_t i;

	fixture_init(&f);
	capability_id(&cap, 0xc0);

	/* The root grants to key 1, then withdraws it from key 1. */
	mint_hop(&f, hop_bytes, &one, 0, 1, &cap, 1000, FZN_NO_EXPIRY, 1);
	issue(&f, bytes, &r, 0, 0xc0, 1);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root,
	                           &f.sign, &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "the fixture's revocation was refused, so nothing below is asking a "
	      "store that can answer");
	CHECK(f.store.used == 1, "the store holds %zu entries, wanted 1", f.store.used);

	for (i = 0; i < FZN_CHAIN_MAX_HOPS + 1u; i++)
		hops[i] = one;

	/* THE POSITIVE CONTROL. Without it the refusal below is satisfied by a
	 * store that answers nothing to any question, which is exactly how the
	 * case above came to prove nothing. */
	memset(revoked, 0u, sizeof(revoked));
	revoked[FZN_CHAIN_MAX_HOPS] = 0xa5u;
	fzn_revocation_covers_chain(&f.store, hops, 1u, &cap, revoked);
	CHECK(revoked[0] == 1u,
	      "a one-hop chain was not revoked by an entry naming its grantor, its "
	      "capability and its grantee -- so this store answers nothing and the "
	      "ceiling case below would pass against silence");
	CHECK(revoked[FZN_CHAIN_MAX_HOPS] == 0xa5u,
	      "a walk of one hop wrote past FZN_CHAIN_MAX_HOPS");

	/* ONE PAST THE CEILING: the store that just revoked must now say
	 * nothing, and must not have read or written to say it. */
	memset(revoked, 0u, sizeof(revoked));
	revoked[FZN_CHAIN_MAX_HOPS] = 0xa5u;
	fzn_revocation_covers_chain(&f.store, hops, FZN_CHAIN_MAX_HOPS + 1u, &cap,
	                            revoked);
	CHECK(revoked[0] == 0u,
	      "a walk past the hop ceiling answered rather than refusing, so a peer's "
	      "count decides how far this reads");
	CHECK(revoked[FZN_CHAIN_MAX_HOPS] == 0xa5u,
	      "a walk past the hop ceiling wrote past the end of the caller's array");
}

/* A KEY THAT GRANTS TWICE IS ENTITLED FROM ITS FIRST APPEARANCE.
 *
 * `covers_chain` takes the SMALLEST `j` whose grantor is the entry's issuer,
 * and its comment calls that "the whole of the entitlement rule": a key is an
 * ancestor of every hop after where it grants and of nothing before it, so a
 * key deep in one branch must not reach back and withdraw the root's own
 * grant at hop 0. The `break` is what makes it the smallest.
 *
 * NO CASE IN THIS TREE BUILT A CHAIN WITH A REPEATED GRANTOR. Every fixture
 * here seeds grantor `i` and grantee `i + 1`, and `chain_fuzz` cannot make
 * one either -- a chain that verifies must be linked, so its grantors are
 * pairwise distinct by construction. With every grantor unique, smallest and
 * largest are the same `j` and the `break` is invisible. Measured 2026-09-03:
 * deleting it left the whole suite green.
 *
 * THE DIRECTION OF THE FAILURE IS FAIL-OPEN. Taking the last appearance
 * instead of the first moves entitlement later in the chain, so the hops
 * between the two appearances stop being revoked -- a chain that re-uses a
 * key escapes a withdrawal that should bite it.
 *
 * Hop 1 sits between the two appearances and names a different grantee, so
 * it is NOT revoked either way. It is there to prove the walk is selecting
 * on the grantee rather than painting everything from `first` onward. */
static void test_a_repeated_grantor_is_entitled_from_its_first_hop(void)
{
	struct fixture f;
	uint8_t hop_bytes[3][FZN_HOP_LEN], bytes[FZN_REVOCATION_LEN];
	fzn_chain_hop_t hops[3];
	uint8_t revoked[FZN_CHAIN_MAX_HOPS];
	fzn_revocation_record_t r;
	fzn_cap_id_t cap;

	fixture_init(&f);
	capability_id(&cap, 0xc0);

	/* The root grants to key 2, somebody else grants to key 3, and the
	 * root grants to key 2 again. Only `covers_chain` reads this array and
	 * it does not check linkage, which is what lets a case build the shape
	 * a verified chain cannot. */
	mint_hop(&f, hop_bytes[0], &hops[0], 0, 2, &cap, 1000, FZN_NO_EXPIRY, 1);
	mint_hop(&f, hop_bytes[1], &hops[1], 9, 3, &cap, 1000, FZN_NO_EXPIRY, 1);
	mint_hop(&f, hop_bytes[2], &hops[2], 0, 2, &cap, 1000, FZN_NO_EXPIRY, 1);

	issue(&f, bytes, &r, 0, 0xc0, 2);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root,
	                           &f.sign, &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "the fixture's revocation was refused, so nothing below is asking a "
	      "store that can answer");

	memset(revoked, 0u, sizeof(revoked));
	fzn_revocation_covers_chain(&f.store, hops, 3u, &cap, revoked);

	CHECK(revoked[0] == 1u,
	      "the root's withdrawal did not reach hop 0, so entitlement was taken "
	      "from the key's LAST appearance and the hops before it escaped");
	CHECK(revoked[2] == 1u,
	      "the root's withdrawal did not reach hop 2, so the control fails and "
	      "the check above proves nothing");
	CHECK(revoked[1] == 0u,
	      "a hop naming a different grantee was revoked, so the walk paints "
	      "every hop from the first rather than selecting on the grantee");
}

/*
 * EVERY OPERAND OF EVERY GUARD, not the first one of each.
 *
 * sec 88 measured what an unreached operand is worth: the operand after the
 * first is what stands between a partially initialised caller and a null
 * dereference.
 *
 * The interesting half of this file is not the null tests. `corrupt()` is
 * one definition with three readers, and each answers it with the value that
 * is conservative FOR ITS OWN QUESTION rather than with a shared default:
 *
 *   covers  -> 1   the capability is revoked. Failing open here means a
 *                  withdrawn capability keeps working, so an unreadable
 *                  store must deny rather than permit.
 *   known   -> 1   the triple is already known, so an unreadable store
 *                  generates no fetch traffic.
 *   lookup  -> 0   refuses outright, because its two out-parameters would
 *                  have to be invented and a caller comparing against
 *                  invented state is worse off than one told nothing.
 *
 * Two of those agree by value and NOT by reasoning, which is why the empty
 * store below is checked as well: without it, `covers` and `known` returning
 * 1 could be one behaviour rather than two, and a change collapsing them
 * would pass.
 */
/*
 * THE SOUNDNESS PREDICATE, AND THAT IT AGREES WITH THE GUARDS IT REPLACED.
 * sec 183. `covers` answers 1 for an unreadable store and `known` answers 1
 * as well -- both failing closed, which is right and which is why neither
 * could identify one. This asserts the relationship: a store the predicate
 * calls unsound is a store `covers` refuses to permit.
 */
static void test_soundness_is_public_and_agrees_with_the_guards(void)
{
	fzn_revocation_t entries[2];
	fzn_revocation_store_t store = { 0 };
	uint8_t issuer[FZN_PUBKEY_LEN];
	uint8_t grantee[FZN_PUBKEY_LEN];
	fzn_cap_id_t cap;

	memset(issuer, 0x41, sizeof(issuer));
	memset(grantee, 0x42, sizeof(grantee));
	memset(&cap, 0x43, sizeof(cap));
	memset(entries, 0, sizeof(entries));

	CHECK(fzn_revocation_store_sound(NULL), "a null store was called unreadable");

	CHECK(fzn_revocation_store_init(&store, entries, 2) == FZN_CHAIN_OK, "init");
	CHECK(fzn_revocation_store_sound(&store), "a fresh store was called unreadable");
	CHECK(!fzn_revocation_covers(&store, issuer, &cap, grantee),
	      "an empty store covered a triple");

	store.used = store.capacity + 1u;
	CHECK(!fzn_revocation_store_sound(&store), "a store counting past its array was sound");
	CHECK(fzn_revocation_covers(&store, issuer, &cap, grantee),
	      "covers did not fail closed on a store the predicate calls unreadable");

	CHECK(fzn_revocation_store_init(&store, entries, 2) == FZN_CHAIN_OK, "re-init");
	store.used = 1u;
	store.entries = NULL;
	CHECK(!fzn_revocation_store_sound(&store), "a store with a count and no array was sound");
	CHECK(fzn_revocation_covers(&store, issuer, &cap, grantee),
	      "covers did not fail closed on a store with no array");

	store.used = 0u;
	CHECK(fzn_revocation_store_sound(&store),
	      "an empty store with no array was called unreadable");
}

static void test_the_operands_the_first_one_hides(void)
{
	struct fixture f;
	fzn_revocation_store_t store = { 0 };
	fzn_revocation_t entries[2];
	fzn_cap_id_t cap;
	uint8_t grantee[FZN_PUBKEY_LEN], out[FZN_REVOCATION_LEN];
	uint8_t id[FZN_REVOCATION_ID_LEN], sup[FZN_REVOCATION_ID_LEN];
	int withdrawn = 0;
	fzn_sign_ops_t no_sign;

	fixture_init(&f);
	memset(&cap, 0x91, sizeof(cap));
	memset(grantee, 0x92, sizeof(grantee));
	memset(entries, 0, sizeof(entries));
	memset(sup, 0x93, sizeof(sup));
	no_sign = f.sign;
	no_sign.sign = NULL;

	/* ---- encode: four operands, then the object tag, which is not one. */
	CHECK(fzn_revocation_encode(NULL, (uint8_t)FZN_OBJECT_REVOCATION, f.root, &cap, grantee,
	                            1u, 0u, NULL, NULL) == FZN_CHAIN_ERR_MALFORMED,
	      "encode accepted a null out");
	CHECK(fzn_revocation_encode(out, (uint8_t)FZN_OBJECT_REVOCATION, NULL, &cap, grantee,
	                            1u, 0u, NULL, NULL) == FZN_CHAIN_ERR_MALFORMED,
	      "encode accepted a null issuer");
	CHECK(fzn_revocation_encode(out, (uint8_t)FZN_OBJECT_REVOCATION, f.root, NULL, grantee,
	                            1u, 0u, NULL, NULL) == FZN_CHAIN_ERR_MALFORMED,
	      "encode accepted a null capability");
	CHECK(fzn_revocation_encode(out, (uint8_t)FZN_OBJECT_REVOCATION, f.root, &cap, NULL,
	                            1u, 0u, NULL, NULL) == FZN_CHAIN_ERR_MALFORMED,
	      "encode accepted a null grantee");

	/* BOTH HALVES OF THE OBJECT TEST. A tag that is neither revocation nor
	 * withdrawal is refused, and the second operand is what refuses a tag
	 * that is only the first one's opposite. */
	CHECK(fzn_revocation_encode(out, (uint8_t)FZN_OBJECT_HOP, f.root, &cap, grantee, 1u, 0u, NULL, NULL)
	      == FZN_CHAIN_ERR_MALFORMED, "encode accepted a hop tag");
	CHECK(fzn_revocation_encode(out, 0xFFu, f.root, &cap, grantee, 1u, 0u, NULL, NULL)
	      == FZN_CHAIN_ERR_MALFORMED, "encode accepted an unassigned tag");

	/* ---- issue and its two siblings: the signer seam's second operand. */
	CHECK(fzn_revocation_issue(NULL, &cap, grantee, 1u, 0u, NULL, &f.sign, out)
	      == FZN_CHAIN_ERR_MALFORMED, "issue accepted a null issuer");
	CHECK(fzn_revocation_issue(f.root, NULL, grantee, 1u, 0u, NULL, &f.sign, out)
	      == FZN_CHAIN_ERR_MALFORMED, "issue accepted a null capability");
	CHECK(fzn_revocation_issue(f.root, &cap, NULL, 1u, 0u, NULL, &f.sign, out)
	      == FZN_CHAIN_ERR_MALFORMED, "issue accepted a null grantee");
	CHECK(fzn_revocation_issue(f.root, &cap, grantee, 1u, 0u, NULL, NULL, out)
	      == FZN_CHAIN_ERR_MALFORMED, "issue accepted a null signer");
	CHECK(fzn_revocation_issue(f.root, &cap, grantee, 1u, 0u, NULL, &no_sign, out)
	      == FZN_CHAIN_ERR_MALFORMED, "issue accepted a signer whose sign member is null");
	CHECK(fzn_revocation_issue(f.root, &cap, grantee, 1u, 0u, NULL, &f.sign, NULL)
	      == FZN_CHAIN_ERR_MALFORMED, "issue accepted a null out");
	CHECK(fzn_revocation_reissue(f.root, &cap, grantee, 1u, 0u, sup, NULL, &no_sign, out)
	      == FZN_CHAIN_ERR_MALFORMED, "reissue accepted a signer whose sign member is null");
	CHECK(fzn_revocation_issue_withdrawal(f.root, &cap, grantee, 1u, 0u, sup, &no_sign, out)
	      == FZN_CHAIN_ERR_MALFORMED,
	      "issue_withdrawal accepted a signer whose sign member is null");

	/* ---- the three readers of `corrupt()`, and their opposite answers.
	 *
	 * `used` past `capacity` cannot be reached through `store_init`, which
	 * refuses it. It is what a caller holds who restored a store from a
	 * file and got the count without the array. */
	fzn_revocation_store_init(&store, entries, 2u);
	store.used = 3u;

	CHECK(fzn_revocation_covers(&store, f.root, &cap, grantee) == 1,
	      "covers permitted from a store it could not scan -- failing open here means a "
	      "withdrawn capability keeps working");
	CHECK(fzn_revocation_known(&store, f.root, &cap, grantee) == 1,
	      "known reported unknown from a store it could not scan -- the unreadable case "
	      "must not generate fetch traffic");
	CHECK(fzn_revocation_lookup(&store, f.root, &cap, grantee, id, &withdrawn) == 0,
	      "lookup answered from a store it could not scan, so its outputs were invented");

	/* The other half of `corrupt()`: a count with no array at all. */
	fzn_revocation_store_init(&store, entries, 2u);
	store.entries = NULL;
	store.used = 1u;
	CHECK(fzn_revocation_covers(&store, f.root, &cap, grantee) == 1,
	      "covers permitted from a store whose entries are null");
	CHECK(fzn_revocation_known(&store, f.root, &cap, grantee) == 1,
	      "known reported unknown from a store whose entries are null");

	/* A SOUND BUT EMPTY STORE IS NOT CORRUPT, and must answer the other
	 * way round -- otherwise the cases above pass for the wrong reason. */
	fzn_revocation_store_init(&store, entries, 2u);
	CHECK(fzn_revocation_covers(&store, f.root, &cap, grantee) == 0,
	      "covers reported a revocation an empty SOUND store does not hold -- which is "
	      "what separates the corrupt answer above from a constant 1");
	CHECK(fzn_revocation_known(&store, f.root, &cap, grantee) == 0,
	      "known reported a triple an empty store has never seen");
	CHECK(fzn_revocation_lookup(&store, f.root, &cap, grantee, id, &withdrawn) == 0,
	      "lookup found a triple an empty store has never seen");

	/* ---- lookup's own out-parameters, and known's null store. */
	CHECK(fzn_revocation_lookup(NULL, f.root, &cap, grantee, id, &withdrawn) == 0,
	      "lookup accepted a null store");
	CHECK(fzn_revocation_lookup(&store, f.root, &cap, grantee, NULL, &withdrawn) == 0,
	      "lookup accepted a null id out");
	CHECK(fzn_revocation_lookup(&store, f.root, &cap, grantee, id, NULL) == 0,
	      "lookup accepted a null withdrawn out");
	CHECK(fzn_revocation_lookup(&store, NULL, &cap, grantee, id, &withdrawn) == 0,
	      "lookup accepted a null issuer");
	CHECK(fzn_revocation_lookup(&store, f.root, NULL, grantee, id, &withdrawn) == 0,
	      "lookup accepted a null capability");
	CHECK(fzn_revocation_lookup(&store, f.root, &cap, NULL, id, &withdrawn) == 0,
	      "lookup accepted a null grantee");
	CHECK(fzn_revocation_known(NULL, f.root, &cap, grantee) == 0,
	      "known answered from a null store");
	CHECK(fzn_revocation_known(&store, NULL, &cap, grantee) == 0,
	      "known accepted a null issuer");
	CHECK(fzn_revocation_known(&store, f.root, NULL, grantee) == 0,
	      "known accepted a null capability");
	CHECK(fzn_revocation_known(&store, f.root, &cap, NULL) == 0,
	      "known accepted a null grantee");

	/* ---- covers_chain writes, so its guards are about not writing. */
	{
		uint8_t revoked[FZN_CHAIN_MAX_HOPS];

		memset(revoked, 0xAA, sizeof(revoked));
		fzn_revocation_covers_chain(&store, NULL, 1u, &cap, revoked);
		CHECK(revoked[0] == 0u,
		      "covers_chain left the caller's stack bytes in place after refusing -- a "
		      "caller reading a position it did not ask about must read 0");

		fzn_revocation_covers_chain(&store, NULL, 1u, &cap, NULL);
		CHECK(1, "covers_chain survived a null out array");
	}
}

#ifdef FZN_FLOG_ON
/*
 * A FULL REVOCATION STORE IS NOT ONE FAILED ADMISSION. sec 211.
 *
 * This store never evicts -- a revocation does not expire, so no slot is ever
 * reclaimable, which the module chose deliberately because a lapsed
 * revocation un-revokes a device. The consequence is that once it is full it
 * refuses EVERY withdrawal from then on: the host has stopped being able to
 * learn about revocations at all.
 *
 * `FZN_CHAIN_ERR_STORE_FULL` says one admission failed. Nothing in the API
 * says the other thing, which is why it is FLOG_CRIT rather than a warning --
 * it is the one condition here that does not recover on its own.
 */
static struct {
	int calls;
	flog_msg_type_t type;
	char subsystem[64];
	char text[512];
} rev_log_seen;

static int rev_log_capture(flog_t *p, const flog_msg_t *m)
{
	(void)p;
	rev_log_seen.calls++;
	rev_log_seen.type = m->type;
	rev_log_seen.subsystem[0] = '\0';
	rev_log_seen.text[0] = '\0';
	if (m->subsystem)
		snprintf(rev_log_seen.subsystem, sizeof(rev_log_seen.subsystem), "%s",
		         m->subsystem);
	if (m->text)
		snprintf(rev_log_seen.text, sizeof(rev_log_seen.text), "%s", m->text);
	return 0;
}

static void test_a_full_revocation_store_says_it_can_never_learn_again(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN];
	fzn_revocation_record_t r;
	flog_t log;
	uint8_t i;

	init_flog_t(&log);
	log.name = NULL;
	log.accepted_msg_type = FLOG_ACCEPT_ALL;
	log.output_func = rev_log_capture;

	fixture_init(&f);

	/* QUIET UNTIL SOMEBODY ASKS, and the log is planted before the init
	 * that must clear it so the guard is what is tested. */
	fzn_revocation_store_set_log(&f.store, &log);
	fixture_init(&f);
	memset(&rev_log_seen, 0, sizeof(rev_log_seen));

	for (i = 0; i < 4; i++) {
		issue(&f, bytes, &r, 0, 0xc0, (uint8_t)(30 + i));
		CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root,
		                           &f.sign, &HASH_OPS, NULL) == FZN_CHAIN_OK,
		      "filling entry %u", i);
	}
	CHECK(rev_log_seen.calls == 0,
	      "a store nobody gave a log to emitted anyway, or filling one is worth "
	      "saying -- and an event on the ordinary path is one nobody reads");

	fzn_revocation_store_set_log(&f.store, &log);
	issue(&f, bytes, &r, 0, 0xc0, 98);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_ERR_STORE_FULL,
	      "a full store admitted another revocation");
	CHECK(rev_log_seen.calls == 1, "a store that can never learn again said nothing");
	CHECK(rev_log_seen.type == FLOG_CRIT,
	      "a condition that does not recover on its own was reported below critical");
	CHECK(strcmp(rev_log_seen.subsystem, "chain/revocation") == 0,
	      "the event did not name the subsystem it came from");
	CHECK(strstr(rev_log_seen.text, "nothing here expires") != NULL,
	      "the line reports a full store and not that the fullness is permanent, "
	      "which is the whole of why this one matters");
}
#endif /* FZN_FLOG_ON */

/* A FULL STORE REFUSES A WITHDRAWAL FOR A NEW PAIR, RATHER THAN WRITING PAST
 * THE ARRAY. A withdrawal for a triple the store has never held is recorded
 * as a tombstone -- and that append has its OWN full check, separate from the
 * one the revocation-add path takes. The full-store test above fills the store
 * and admits a fifth REVOCATION, driving the revocation-add full check; nothing
 * admitted a WITHDRAWAL for an unknown pair into a full store, so the
 * tombstone path's `used >= capacity` was the one full check no test reached at
 * its edge. With `>` in its place, used == capacity slips through and the
 * append lands at entries[capacity] -- one past the caller's array. */
static void test_a_full_store_refuses_a_withdrawal_for_a_new_pair(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN], wd[FZN_REVOCATION_LEN];
	fzn_revocation_record_t r, rec;
	uint8_t grantee[FZN_PUBKEY_LEN];
	uint8_t id[FZN_REVOCATION_ID_LEN];
	fzn_cap_id_t cap;
	uint8_t i;

	fixture_init(&f);
	for (i = 0; i < 4; i++) {
		issue(&f, bytes, &r, 0, 0xc0, (uint8_t)(10 + i));
		CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root,
		                           &f.sign, &HASH_OPS, NULL) == FZN_CHAIN_OK,
		      "filling entry %u", i);
	}

	/* A withdrawal from the root for a pair the full store has never held.
	 * The root needs no standing, so it is entitled and reaches the
	 * tombstone add, where the store is full. */
	key(grantee, 99);
	capability_id(&cap, 0xc0);
	for (i = 0; i < sizeof(id); i++)
		id[i] = (uint8_t)(0xe0u + i);
	f.stub.identity = f.root[0];
	CHECK(fzn_revocation_issue_withdrawal(f.root, &cap, grantee, 5000, 0u, id, &f.sign, wd)
	              == FZN_CHAIN_OK,
	      "a withdrawal for a new pair could not be minted");
	CHECK(fzn_revocation_open(wd, FZN_REVOCATION_LEN, &rec) == FZN_CHAIN_OK,
	      "that withdrawal will not open");
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(rec), f.root, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_ERR_STORE_FULL,
	      "a full store admitted a withdrawal for a pair it never held, so the "
	      "tombstone was written past the end of the array");
}

/* ---- k of n (sec 397) ------------------------------------------------- */

/* The chain these cases judge: root (0) grants key 1, key 1 grants key 2,
 * for the capability `cap`. Only the keys matter to the rule, so it is asked
 * in the links form and no hop needs minting. */
static void judge(const struct fixture *f, const fzn_cap_id_t *cap,
                  uint8_t revoked[FZN_CHAIN_MAX_HOPS])
{
	uint8_t grantors[2][FZN_PUBKEY_LEN], grantees[2][FZN_PUBKEY_LEN];

	key(grantors[0], 0);
	key(grantees[0], 1);
	key(grantors[1], 1);
	key(grantees[1], 2);
	fzn_revocation_covers_links(&f->store, (const uint8_t (*)[FZN_PUBKEY_LEN])grantors,
	                            (const uint8_t (*)[FZN_PUBKEY_LEN])grantees, 2u, cap,
	                            revoked);
}

/* One vote: `issuer` revokes `cap` from `grantee`, offered as the root's when
 * `admin_hop` is NULL and on that admin chain otherwise. The record's bytes
 * land in `bytes` and its identity in `id` when asked for. */
static fzn_chain_err_t vote(struct fixture *f, uint8_t *bytes, uint8_t issuer,
                            const fzn_cap_id_t *cap, uint8_t grantee,
                            const fzn_chain_hop_t *admin_hop, uint8_t *id)
{
	uint8_t issuer_key[FZN_PUBKEY_LEN], grantee_key[FZN_PUBKEY_LEN];
	fzn_revocation_record_t r;

	key(issuer_key, issuer);
	key(grantee_key, grantee);
	issue_keys(f, bytes, &r, issuer_key, cap, grantee_key);
	if (id)
		stub_hash(NULL, id, FZN_REVOCATION_ID_LEN, bytes, FZN_REVOCATION_LEN);
	return fzn_revocation_admit(&f->store,
	                            admin_hop ? fzn_revocation_offer_chain(r, admin_hop, 1)
	                                      : fzn_revocation_offer_root(r),
	                            f->root, &f->sign, &HASH_OPS, NULL);
}

/* `issuer` withdraws the revocation whose identity is `target`. */
static fzn_chain_err_t unvote(struct fixture *f, uint8_t issuer, const fzn_cap_id_t *cap,
                              uint8_t grantee, const uint8_t *target,
                              const fzn_chain_hop_t *admin_hop)
{
	uint8_t bytes[FZN_REVOCATION_LEN];
	uint8_t issuer_key[FZN_PUBKEY_LEN], grantee_key[FZN_PUBKEY_LEN];
	fzn_revocation_record_t r;

	key(issuer_key, issuer);
	key(grantee_key, grantee);
	f->stub.identity = issuer;
	if (fzn_revocation_issue_withdrawal(issuer_key, cap, grantee_key, 2000, 0u, target, &f->sign,
	                                    bytes) != FZN_CHAIN_OK ||
	    fzn_revocation_open(bytes, FZN_REVOCATION_LEN, &r) != FZN_CHAIN_OK)
		return FZN_CHAIN_ERR_MALFORMED;
	stub_reset(&f->stub);
	return fzn_revocation_admit(&f->store,
	                            admin_hop ? fzn_revocation_offer_chain(r, admin_hop, 1)
	                                      : fzn_revocation_offer_root(r),
	                            f->root, &f->sign, &HASH_OPS, NULL);
}

/* ---- epochs (sec 400) ------------------------------------------------ */

/* A vote in `epoch`: a first one when `prev` is NULL, else one superseding
 * the issuer's revocation `prev`, which is what admission asks of a
 * re-revocation over a withdrawal. Its identity lands in `id`. */
static fzn_chain_err_t cast(struct fixture *f, uint8_t issuer, const fzn_cap_id_t *cap,
                            uint8_t grantee, const fzn_chain_hop_t *admin_hop, uint64_t epoch,
                            const uint8_t *prev, uint8_t *id)
{
	uint8_t bytes[FZN_REVOCATION_LEN];
	uint8_t issuer_key[FZN_PUBKEY_LEN], grantee_key[FZN_PUBKEY_LEN];
	fzn_revocation_record_t r;
	fzn_chain_err_t err;

	key(issuer_key, issuer);
	key(grantee_key, grantee);
	f->stub.identity = issuer;
	err = prev ? fzn_revocation_reissue(issuer_key, cap, grantee_key, 3000, epoch, prev, NULL,
	                                    &f->sign, bytes)
	           : fzn_revocation_issue(issuer_key, cap, grantee_key, 3000, epoch, NULL, &f->sign,
	                                  bytes);
	if (err != FZN_CHAIN_OK || fzn_revocation_open(bytes, FZN_REVOCATION_LEN, &r) != FZN_CHAIN_OK)
		return FZN_CHAIN_ERR_MALFORMED;
	if (id)
		stub_hash(NULL, id, FZN_REVOCATION_ID_LEN, bytes, FZN_REVOCATION_LEN);
	stub_reset(&f->stub);
	return fzn_revocation_admit(&f->store,
	                            admin_hop ? fzn_revocation_offer_chain(r, admin_hop, 1)
	                                      : fzn_revocation_offer_root(r),
	                            f->root, &f->sign, &HASH_OPS, NULL);
}

/* The withdrawal of `target`, cast in `epoch`. */
static fzn_chain_err_t uncast(struct fixture *f, uint8_t issuer, const fzn_cap_id_t *cap,
                              uint8_t grantee, const uint8_t *target,
                              const fzn_chain_hop_t *admin_hop, uint64_t epoch)
{
	uint8_t bytes[FZN_REVOCATION_LEN];
	uint8_t issuer_key[FZN_PUBKEY_LEN], grantee_key[FZN_PUBKEY_LEN];
	fzn_revocation_record_t r;

	key(issuer_key, issuer);
	key(grantee_key, grantee);
	f->stub.identity = issuer;
	if (fzn_revocation_issue_withdrawal(issuer_key, cap, grantee_key, 4000, epoch, target,
	                                    &f->sign, bytes) != FZN_CHAIN_OK
	    || fzn_revocation_open(bytes, FZN_REVOCATION_LEN, &r) != FZN_CHAIN_OK)
		return FZN_CHAIN_ERR_MALFORMED;
	stub_reset(&f->stub);
	return fzn_revocation_admit(&f->store,
	                            admin_hop ? fzn_revocation_offer_chain(r, admin_hop, 1)
	                                      : fzn_revocation_offer_root(r),
	                            f->root, &f->sign, &HASH_OPS, NULL);
}

/* THE EPOCH IS ENCODED WHERE THE TABLE SAYS, big-endian, and read back. */
static void test_the_epoch_is_signed_where_the_table_says(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN], issuer[FZN_PUBKEY_LEN], grantee[FZN_PUBKEY_LEN];
	fzn_revocation_record_t r;
	fzn_cap_id_t cap;

	fixture_init(&f);
	capability_id(&cap, 0xc0);
	key(issuer, 0);
	key(grantee, 2);
	f.stub.identity = 0;
	CHECK(fzn_revocation_issue(issuer, &cap, grantee, 1000, 0x0102030405060708ull, NULL, &f.sign,
	                           bytes) == FZN_CHAIN_OK
	              && fzn_revocation_open(bytes, sizeof(bytes), &r) == FZN_CHAIN_OK,
	      "a revocation with an epoch would not mint");
	CHECK(bytes[138] == 0x01u && bytes[145] == 0x08u
	              && fzn_revocation_epoch(r) == 0x0102030405060708ull,
	      "the epoch is not big-endian at 138, or does not read back");
}

/* AN UNDO CLOSES ITS EPOCH, and a vote after it counts from one. The case
 * sec 399 found: at k = 2 two admins revoke, both withdraw, and one of
 * them alone then revoked the device again. With the epoch, admin 8's
 * new vote is cast in epoch 1 and is one of two; the admin's makes two. The
 * control casts the same vote in the closed epoch 0 and shows the latch
 * shutting on one vote -- so it is the epoch, and nothing else, that
 * separates the two. */
static void test_an_undo_closes_its_epoch(void)
{
	struct fixture f;
	fzn_revocation_admin_t admins[4];
	uint8_t admin_bytes[FZN_HOP_LEN];
	uint8_t id_eight[FZN_REVOCATION_ID_LEN], id_admin[FZN_REVOCATION_ID_LEN];
	uint8_t id_again[FZN_REVOCATION_ID_LEN];
	uint8_t revoked[FZN_CHAIN_MAX_HOPS];
	uint8_t grantee_key[FZN_PUBKEY_LEN];
	fzn_chain_hop_t admin_hop;
	uint8_t hop8_b[FZN_HOP_LEN];
	fzn_chain_hop_t hop8;
	fzn_cap_id_t cap, adm;
	int control;

	capability_id(&cap, 0xc0);
	capability_id(&adm, 0xad);
	key(grantee_key, 2);
	for (control = 0; control < 2; control++) {
		fixture_init(&f);
		fzn_revocation_store_set_quorum(&f.store, 2u, &adm, admins, 4u);
		mint_hop(&f, hop8_b, &hop8, 0, 8, &adm, 1000, FZN_NO_EXPIRY, 0);
		mint_hop(&f, admin_bytes, &admin_hop, 0, 5, &adm, 1000, FZN_NO_EXPIRY, 0);
		CHECK(fzn_revocation_current_epoch(&f.store, f.root, &cap, grantee_key) == 0u,
		      "a pair nothing names is not in epoch 0");
		CHECK(cast(&f, 8, &cap, 2, &hop8, 0u, NULL, id_eight) == FZN_CHAIN_OK
		              && cast(&f, 5, &cap, 2, &admin_hop, 0u, NULL, id_admin) == FZN_CHAIN_OK
		              && uncast(&f, 8, &cap, 2, id_eight, &hop8, 0u) == FZN_CHAIN_OK
		              && uncast(&f, 5, &cap, 2, id_admin, &admin_hop, 0u) == FZN_CHAIN_OK,
		      "two votes and two withdrawals in epoch 0 were not all admitted");
		judge(&f, &cap, revoked);
		CHECK(revoked[1] == 0u, "two withdrawals of two left the device revoked");
		CHECK(fzn_revocation_current_epoch(&f.store, f.root, &cap, grantee_key) == 1u,
		      "k withdrawals did not close epoch 0");

		CHECK(cast(&f, 8, &cap, 2, &hop8, control ? 0u : 1u, id_eight, id_again)
		              == FZN_CHAIN_OK,
		      "admin 8's vote after the undo was refused");
		judge(&f, &cap, revoked);
		if (control)
			CHECK(revoked[1] == 1u,
			      "the control: a vote cast in the closed epoch did not shut the latch, "
			      "so the case above proves nothing about the epoch");
		else
			CHECK(revoked[1] == 0u,
			      "one vote after a full undo revoked the device: the undo did not "
			      "close its epoch");
	}
	fixture_init(&f);
	fzn_revocation_store_set_quorum(&f.store, 2u, &adm, admins, 4u);
	mint_hop(&f, hop8_b, &hop8, 0, 8, &adm, 1000, FZN_NO_EXPIRY, 0);
	CHECK(cast(&f, 8, &cap, 2, &hop8, 0u, NULL, id_eight) == FZN_CHAIN_OK
	              && cast(&f, 5, &cap, 2, &admin_hop, 0u, NULL, id_admin) == FZN_CHAIN_OK
	              && uncast(&f, 8, &cap, 2, id_eight, &hop8, 0u) == FZN_CHAIN_OK
	              && uncast(&f, 5, &cap, 2, id_admin, &admin_hop, 0u) == FZN_CHAIN_OK
	              && cast(&f, 8, &cap, 2, &hop8, 1u, id_eight, NULL) == FZN_CHAIN_OK
	              && cast(&f, 5, &cap, 2, &admin_hop, 1u, id_admin, NULL) == FZN_CHAIN_OK,
	      "fixture: an undo and two votes in epoch 1");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 1u, "two votes in the new epoch did not revoke");

	/* A WITHDRAWAL IN ANOTHER EPOCH than its revocation is refused, and
	 * the latch stays as it was. */
	fixture_init(&f);
	fzn_revocation_store_set_quorum(&f.store, 2u, &adm, admins, 4u);
	mint_hop(&f, hop8_b, &hop8, 0, 8, &adm, 1000, FZN_NO_EXPIRY, 0);
	CHECK(cast(&f, 8, &cap, 2, &hop8, 0u, NULL, id_eight) == FZN_CHAIN_OK
	              && uncast(&f, 8, &cap, 2, id_eight, &hop8, 7u) == FZN_CHAIN_ERR_UNKNOWN_TARGET,
	      "a withdrawal naming its revocation from another epoch was not refused");
}

/* ONE ISSUER AT UINT64_MAX IS ONE ISSUER. At k = 3 admins 8, 5 and 6
 * revoke in epoch 0, and admin 8 withdraws: latched, one of three gone.
 * Admin 7 then votes and withdraws at UINT64_MAX, which leaves epoch 0 by
 * being past it -- two of three, and the latch holds. A third leaving closes
 * it. */
static void test_an_epoch_far_ahead_counts_once(void)
{
	struct fixture f;
	fzn_revocation_admin_t admins[4];
	uint8_t hop5_b[FZN_HOP_LEN], hop6_b[FZN_HOP_LEN], hop7_b[FZN_HOP_LEN];
	uint8_t id0[FZN_REVOCATION_ID_LEN], id5[FZN_REVOCATION_ID_LEN];
	uint8_t id6[FZN_REVOCATION_ID_LEN], id7[FZN_REVOCATION_ID_LEN];
	uint8_t revoked[FZN_CHAIN_MAX_HOPS];
	fzn_chain_hop_t hop5, hop6, hop7;
	uint8_t hop8_b[FZN_HOP_LEN];
	fzn_chain_hop_t hop8;
	fzn_cap_id_t cap, adm;

	fixture_init(&f);
	capability_id(&cap, 0xc0);
	capability_id(&adm, 0xad);
	fzn_revocation_store_set_quorum(&f.store, 3u, &adm, admins, 4u);
	mint_hop(&f, hop8_b, &hop8, 0, 8, &adm, 1000, FZN_NO_EXPIRY, 0);
	mint_hop(&f, hop5_b, &hop5, 0, 5, &adm, 1000, FZN_NO_EXPIRY, 0);
	mint_hop(&f, hop6_b, &hop6, 0, 6, &adm, 1000, FZN_NO_EXPIRY, 0);
	mint_hop(&f, hop7_b, &hop7, 0, 7, &adm, 1000, FZN_NO_EXPIRY, 0);
	CHECK(cast(&f, 8, &cap, 2, &hop8, 0u, NULL, id0) == FZN_CHAIN_OK
	              && cast(&f, 5, &cap, 2, &hop5, 0u, NULL, id5) == FZN_CHAIN_OK
	              && cast(&f, 6, &cap, 2, &hop6, 0u, NULL, id6) == FZN_CHAIN_OK
	              && uncast(&f, 8, &cap, 2, id0, &hop8, 0u) == FZN_CHAIN_OK,
	      "fixture: three votes and one withdrawal");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 1u, "one withdrawal of three undid the revocation");
	CHECK(cast(&f, 7, &cap, 2, &hop7, UINT64_MAX, NULL, id7) == FZN_CHAIN_OK
	              && uncast(&f, 7, &cap, 2, id7, &hop7, UINT64_MAX) == FZN_CHAIN_OK,
	      "fixture: admin 7 at UINT64_MAX");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 1u,
	      "one issuer at UINT64_MAX counted as more than one leaving epoch 0");
	CHECK(uncast(&f, 5, &cap, 2, id5, &hop5, 0u) == FZN_CHAIN_OK, "admin 5's withdrawal");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 0u, "three of three leaving epoch 0 did not close it");
}

/* THE QUIRK THE HOLDER ACCEPTED, pinned so it is a decision and not a
 * surprise: a vote withdrawn before any quorum still counts toward one in
 * its epoch, because nothing records the order. At k = 2 admin 8 votes and
 * withdraws, the admin votes, and the device is revoked. sec 400. */
static void test_a_vote_retracted_before_quorum_still_counts(void)
{
	struct fixture f;
	fzn_revocation_admin_t admins[4];
	uint8_t admin_bytes[FZN_HOP_LEN], id_eight[FZN_REVOCATION_ID_LEN];
	uint8_t revoked[FZN_CHAIN_MAX_HOPS];
	fzn_chain_hop_t admin_hop;
	uint8_t hop8_b[FZN_HOP_LEN];
	fzn_chain_hop_t hop8;
	fzn_cap_id_t cap, adm;

	fixture_init(&f);
	capability_id(&cap, 0xc0);
	capability_id(&adm, 0xad);
	fzn_revocation_store_set_quorum(&f.store, 2u, &adm, admins, 4u);
	mint_hop(&f, hop8_b, &hop8, 0, 8, &adm, 1000, FZN_NO_EXPIRY, 0);
	mint_hop(&f, admin_bytes, &admin_hop, 0, 5, &adm, 1000, FZN_NO_EXPIRY, 0);
	CHECK(cast(&f, 8, &cap, 2, &hop8, 0u, NULL, id_eight) == FZN_CHAIN_OK
	              && uncast(&f, 8, &cap, 2, id_eight, &hop8, 0u) == FZN_CHAIN_OK
	              && cast(&f, 5, &cap, 2, &admin_hop, 0u, NULL, NULL) == FZN_CHAIN_OK,
	      "fixture: a retracted vote and a later one");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 1u, "the accepted quirk changed: a retracted vote no longer counts");
}

/* ---- a root at full weight (sec 403) --------------------------------- */

/* A ROOT ACTS ALONE, at k = 2 with admins 5 and 6 standing by. Its live
 * revocation revokes by itself, where one admin's does not; it holds whatever
 * the admins have withdrawn; its revoke-and-withdraw undoes a latch two
 * admins shut, moving the next vote to epoch 1, where one admin is again one
 * of two; and revoking an admin's admin capability takes that admin's vote
 * away, alone. */
static void test_a_root_acts_alone(void)
{
	struct fixture f;
	fzn_revocation_admin_t admins[4];
	uint8_t hop5_b[FZN_HOP_LEN], hop6_b[FZN_HOP_LEN];
	uint8_t id0[FZN_REVOCATION_ID_LEN], id5[FZN_REVOCATION_ID_LEN];
	uint8_t id6[FZN_REVOCATION_ID_LEN];
	uint8_t revoked[FZN_CHAIN_MAX_HOPS];
	uint8_t grantee_key[FZN_PUBKEY_LEN];
	fzn_chain_hop_t hop5, hop6;
	fzn_cap_id_t cap, adm;

	capability_id(&cap, 0xc0);
	capability_id(&adm, 0xad);
	key(grantee_key, 2);

	/* ALONE, and the control that one admin is not. */
	fixture_init(&f);
	fzn_revocation_store_set_quorum(&f.store, 2u, &adm, admins, 4u);
	mint_hop(&f, hop5_b, &hop5, 0, 5, &adm, 1000, FZN_NO_EXPIRY, 0);
	CHECK(cast(&f, 5, &cap, 2, &hop5, 0u, NULL, id5) == FZN_CHAIN_OK, "fixture: admin 5");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 0u, "the control: one admin of two revoked");
	CHECK(cast(&f, 0, &cap, 2, NULL, 0u, NULL, id0) == FZN_CHAIN_OK, "fixture: the root");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 1u, "the root's own revocation did not revoke at k = 2");

	/* ITS LIVE REVOCATION HOLDS whatever the admins withdraw. */
	CHECK(uncast(&f, 5, &cap, 2, id5, &hop5, 0u) == FZN_CHAIN_OK, "fixture: admin 5 withdraws");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 1u, "an admin's withdrawal undid the root's revocation");

	/* ITS UNDO OPENS A LATCH two admins shut, and the next votes count
	 * from one in epoch 1. */
	fixture_init(&f);
	fzn_revocation_store_set_quorum(&f.store, 2u, &adm, admins, 4u);
	mint_hop(&f, hop5_b, &hop5, 0, 5, &adm, 1000, FZN_NO_EXPIRY, 0);
	mint_hop(&f, hop6_b, &hop6, 0, 6, &adm, 1000, FZN_NO_EXPIRY, 0);
	CHECK(cast(&f, 5, &cap, 2, &hop5, 0u, NULL, id5) == FZN_CHAIN_OK
	              && cast(&f, 6, &cap, 2, &hop6, 0u, NULL, id6) == FZN_CHAIN_OK,
	      "fixture: two admins revoke");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 1u, "fixture: two admins of two did not revoke");
	CHECK(cast(&f, 0, &cap, 2, NULL, 0u, NULL, id0) == FZN_CHAIN_OK
	              && uncast(&f, 0, &cap, 2, id0, NULL, 0u) == FZN_CHAIN_OK,
	      "fixture: the root revokes and withdraws");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 0u, "the root's undo did not open a latch two admins shut");
	CHECK(fzn_revocation_current_epoch(&f.store, f.root, &cap, grantee_key) == 1u,
	      "the next vote after the root's undo is not in epoch 1");
	CHECK(cast(&f, 5, &cap, 2, &hop5, 1u, id5, NULL) == FZN_CHAIN_OK, "admin 5 in epoch 1");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 0u, "one admin after the root's undo revoked alone");
	CHECK(cast(&f, 6, &cap, 2, &hop6, 1u, id6, NULL) == FZN_CHAIN_OK, "admin 6 in epoch 1");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 1u, "two admins in the epoch after the root's undo did not revoke");

	/* IT REMOVES AN ADMIN ALONE: revoking admin 5's admin capability leaves
	 * only admin 6's vote, one of two. */
	fixture_init(&f);
	fzn_revocation_store_set_quorum(&f.store, 2u, &adm, admins, 4u);
	mint_hop(&f, hop5_b, &hop5, 0, 5, &adm, 1000, FZN_NO_EXPIRY, 0);
	mint_hop(&f, hop6_b, &hop6, 0, 6, &adm, 1000, FZN_NO_EXPIRY, 0);
	CHECK(cast(&f, 5, &cap, 2, &hop5, 0u, NULL, NULL) == FZN_CHAIN_OK
	              && cast(&f, 6, &cap, 2, &hop6, 0u, NULL, NULL) == FZN_CHAIN_OK
	              && cast(&f, 0, &adm, 5, NULL, 0u, NULL, NULL) == FZN_CHAIN_OK,
	      "fixture: two admins revoke, and the root revokes admin 5");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 0u, "an admin the root revoked alone still voted");
}

/* AT k = 1 THE ROOT'S UNDO OVERRIDES A MEMBER. Key 1, which the root granted
 * delegably, revokes key 2; the root revokes and withdraws in the same epoch;
 * key 2 is restored. Before sec 403 key 1's live vote would have held it: the
 * root is now the estate's full authority, and key 1 votes again in epoch 1
 * if it still means it. */
static void test_a_roots_undo_overrides_a_member_at_k_1(void)
{
	struct fixture f;
	uint8_t hop_bytes[FZN_HOP_LEN], bytes[FZN_REVOCATION_LEN];
	uint8_t one[FZN_PUBKEY_LEN], two[FZN_PUBKEY_LEN], id0[FZN_REVOCATION_ID_LEN];
	uint8_t revoked[FZN_CHAIN_MAX_HOPS];
	fzn_chain_hop_t hop;
	fzn_revocation_record_t r;
	fzn_cap_id_t cap;

	fixture_init(&f);
	capability_id(&cap, 0xc0);
	key(one, 1);
	key(two, 2);
	mint_hop(&f, hop_bytes, &hop, 0, 1, &cap, 1000, FZN_NO_EXPIRY, 1);
	issue_keys(&f, bytes, &r, one, &cap, two);
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_chain(r, &hop, 1), f.root,
	                           &f.sign, &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "fixture: key 1 revokes key 2 through its chain");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 1u, "fixture: key 1's vote did not revoke at k = 1");
	CHECK(cast(&f, 0, &cap, 2, NULL, 0u, NULL, id0) == FZN_CHAIN_OK
	              && uncast(&f, 0, &cap, 2, id0, NULL, 0u) == FZN_CHAIN_OK,
	      "fixture: the root revokes and withdraws");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 0u, "the root's undo did not override a member's vote in its epoch");
}

/* ---- several roots (sec 406) ---------------------------------------- */

/* Log one act of key `root` after `prev`, naming `record`'s hash, in the
 * act-log stub (`acts_stub.h`, sec 509); the entry's id into `id`. */
static void log_act(acts_stub_t *log, uint8_t root, const uint8_t *prev, const uint8_t *record,
                    size_t len, uint8_t id[FZN_ROOT_ACT_ID_LEN])
{
	uint8_t k[FZN_PUBKEY_LEN], act[FZN_ROOT_ACT_ID_LEN];

	key(k, root);
	stub_hash(NULL, act, sizeof(act), record, len);
	CHECK(acts_stub_log(log, k, prev, act, id), "fixture: an act logged");
}

/* ---- what a revoked key did that still stands (sec 496) ---------------- */

/* A vote with a cut: `issuer` revokes `cap` from key 2, still trusting key
 * 2's acts up to the log entry `cut` (NULL for none), superseding `prev`
 * when given. Offered as the root's for issuer 0 and on the chain 0 -> 1
 * for issuer 1, the grantor of the hop it revokes. */
static fzn_chain_err_t vote_cut(struct fixture *f, uint8_t issuer, const fzn_cap_id_t *cap,
                                const fzn_chain_hop_t *first, const uint8_t *cut,
                                const uint8_t *prev, uint8_t id[FZN_REVOCATION_ID_LEN])
{
	uint8_t bytes[FZN_REVOCATION_LEN], issuer_key[FZN_PUBKEY_LEN], two[FZN_PUBKEY_LEN];
	fzn_revocation_record_t r;
	fzn_chain_err_t err;

	key(issuer_key, issuer);
	key(two, 2);
	f->stub.identity = issuer;
	err = prev ? fzn_revocation_reissue(issuer_key, cap, two, 1000, 0u, prev, cut, &f->sign, bytes)
	           : fzn_revocation_issue(issuer_key, cap, two, 1000, 0u, cut, &f->sign, bytes);
	stub_reset(&f->stub);
	if (err != FZN_CHAIN_OK || fzn_revocation_open(bytes, sizeof(bytes), &r) != FZN_CHAIN_OK)
		return FZN_CHAIN_ERR_MALFORMED;
	stub_hash(NULL, id, FZN_REVOCATION_ID_LEN, bytes, sizeof(bytes));
	return fzn_revocation_admit(&f->store,
	                            issuer == 0u ? fzn_revocation_offer_root(r)
	                                         : fzn_revocation_offer_chain(r, first, 1),
	                            f->root, &f->sign, &HASH_OPS, NULL);
}

/* Whether key 2's act `record` stands, on the chain 0 -> 1 -> 2 at hop 1. */
static int stands(const struct fixture *f, const fzn_cap_id_t *cap, const uint8_t *record,
                  size_t len)
{
	uint8_t grantors[2][FZN_PUBKEY_LEN], grantees[2][FZN_PUBKEY_LEN];
	uint8_t act[FZN_REVOCATION_ID_LEN];

	key(grantors[0], 0);
	key(grantees[0], 1);
	key(grantors[1], 1);
	key(grantees[1], 2);
	stub_hash(NULL, act, sizeof(act), record, len);
	return fzn_revocation_act_stands(&f->store, (const uint8_t (*)[FZN_PUBKEY_LEN])grantors,
	                                 (const uint8_t (*)[FZN_PUBKEY_LEN])grantees, 2u, cap, 1u,
	                                 act);
}

/* THE CUT TRAVELS SIGNED, AND A WITHDRAWAL DRAWS NONE. It reads back from
 * 146; a withdrawal carrying one does not open, and is not minted. */
static void test_the_cut_is_a_signed_field(void)
{
	struct fixture f;
	uint8_t bytes[FZN_REVOCATION_LEN], cut[FZN_REVOCATION_ID_LEN], target[FZN_REVOCATION_ID_LEN];
	uint8_t issuer[FZN_PUBKEY_LEN], grantee[FZN_PUBKEY_LEN];
	fzn_revocation_record_t r;
	fzn_cap_id_t cap;

	fixture_init(&f);
	key(issuer, 0);
	key(grantee, 2);
	capability_id(&cap, 0xd1);
	memset(cut, 0x5a, sizeof(cut));
	memset(target, 0x33, sizeof(target));
	f.stub.identity = 0;
	CHECK(fzn_revocation_issue(issuer, &cap, grantee, 1000, 0u, cut, &f.sign, bytes)
	              == FZN_CHAIN_OK
	              && fzn_revocation_open(bytes, sizeof(bytes), &r) == FZN_CHAIN_OK
	              && memcmp(fzn_revocation_cut(r), cut, sizeof(cut)) == 0
	              && bytes[146] == 0x5au && bytes[177] == 0x5au,
	      "the cut did not land at 146, or does not read back");
	CHECK(fzn_revocation_issue(issuer, &cap, grantee, 1000, 0u, NULL, &f.sign, bytes)
	              == FZN_CHAIN_OK
	              && fzn_revocation_open(bytes, sizeof(bytes), &r) == FZN_CHAIN_OK
	              && bytes[146] == 0u && bytes[177] == 0u,
	      "no cut is not all-zero");
	CHECK(fzn_revocation_encode(bytes, (uint8_t)FZN_OBJECT_WITHDRAWAL, issuer, &cap, grantee,
	                            1000, 0u, target, cut)
	              == FZN_CHAIN_ERR_MALFORMED,
	      "a withdrawal drawing a line was encoded");
	CHECK(fzn_revocation_issue_withdrawal(issuer, &cap, grantee, 1000, 0u, target, &f.sign,
	                                      bytes)
	              == FZN_CHAIN_OK
	              && fzn_revocation_open(bytes, sizeof(bytes), &r) == FZN_CHAIN_OK,
	      "fixture: a withdrawal");
	bytes[160] = 1u;
	CHECK(fzn_revocation_open(bytes, sizeof(bytes), &r) == FZN_CHAIN_ERR_SHAPE,
	      "a withdrawal carrying a cut opened");
	stub_reset(&f.stub);
}

/* A REVOKED KEY'S ACTS STAND UP TO THE CUT, sec 496. Key 2, on the chain
 * 0 -> 1 -> 2, logs three acts A, B, C. Revoked with the cut at B: A and B
 * stand, C does not, nor does an act never logged, nor an act on a fork at
 * B's seq. With no log, nothing stands. Two votes: the tighter cut holds,
 * and a reissue moves a voter's line. A vote with no cut keeps nothing.
 * Undone, every act counts again -- a device found unharmed. */
static void test_a_revoked_keys_acts_stand_to_the_cut(void)
{
	static acts_stub_t log;
	struct fixture f;
	fzn_act_log_ops_t acts;
	fzn_chain_hop_t first;
	fzn_cap_id_t cap;
	uint8_t hop[FZN_HOP_LEN];
	uint8_t a[] = "act A", b[] = "act B", c[] = "act C", never[] = "never logged",
	        forked[] = "the thief's B";
	uint8_t e_a[FZN_ROOT_ACT_ID_LEN], e_b[FZN_ROOT_ACT_ID_LEN], e_c[FZN_ROOT_ACT_ID_LEN];
	uint8_t e_fork[FZN_ROOT_ACT_ID_LEN];
	uint8_t root_vote[FZN_REVOCATION_ID_LEN], one_vote[FZN_REVOCATION_ID_LEN];
	uint8_t again[FZN_REVOCATION_ID_LEN];

	fixture_init(&f);
	capability_id(&cap, 0xd2);
	mint_hop(&f, hop, &first, 0, 1, &cap, 1000, FZN_NO_EXPIRY, 1);
	memset(&log, 0, sizeof(log));
	log_act(&log, 2, NULL, a, sizeof(a), e_a);
	log_act(&log, 2, e_a, b, sizeof(b), e_b);
	log_act(&log, 2, e_b, c, sizeof(c), e_c);
	log_act(&log, 2, e_a, forked, sizeof(forked), e_fork);
	acts_stub_ops(&log, &acts);

	CHECK(stands(&f, &cap, c, sizeof(c)) && stands(&f, &cap, never, sizeof(never)),
	      "an act of a key nobody revoked did not stand");
	CHECK(vote_cut(&f, 0, &cap, &first, e_b, NULL, root_vote) == FZN_CHAIN_OK,
	      "fixture: the root revokes key 2 at B");
	CHECK(!stands(&f, &cap, a, sizeof(a)), "with no log kept, a revoked key's act stood");
	CHECK(fzn_revocation_store_set_acts(&f.store, &acts) == FZN_CHAIN_OK,
	      "the act log was refused");
	CHECK(stands(&f, &cap, a, sizeof(a)) && stands(&f, &cap, b, sizeof(b)),
	      "an act before the cut did not stand");
	CHECK(!stands(&f, &cap, c, sizeof(c)), "an act after the cut stood");
	CHECK(!stands(&f, &cap, never, sizeof(never)), "an act never logged stood");
	CHECK(!stands(&f, &cap, forked, sizeof(forked)), "an act on a fork stood");

	/* THE TIGHTER CUT HOLDS: key 1 trusts only A. */
	CHECK(vote_cut(&f, 1, &cap, &first, e_a, NULL, one_vote) == FZN_CHAIN_OK,
	      "fixture: key 1 revokes key 2 at A");
	CHECK(stands(&f, &cap, a, sizeof(a)) && !stands(&f, &cap, b, sizeof(b)),
	      "a second vote's tighter cut did not hold");
	/* A REISSUE MOVES THE LINE: the root widens to C, key 1's A still holds;
	 * key 1 withdraws, and the root's C is the only line. */
	CHECK(vote_cut(&f, 0, &cap, &first, e_c, root_vote, again) == FZN_CHAIN_OK
	              && !stands(&f, &cap, b, sizeof(b)),
	      "a widened cut overrode another voter's tighter one");
	CHECK(unvote(&f, 1, &cap, 2, one_vote, &first) == FZN_CHAIN_OK
	              && stands(&f, &cap, c, sizeof(c)),
	      "the root's reissued cut did not move its line");
	/* NO CUT KEEPS NOTHING. */
	memcpy(root_vote, again, sizeof(root_vote));
	CHECK(vote_cut(&f, 0, &cap, &first, NULL, root_vote, again) == FZN_CHAIN_OK
	              && !stands(&f, &cap, a, sizeof(a)),
	      "a vote with no cut kept an act");
	/* UNDONE: the device was never in other hands, and all of it counts. */
	CHECK(unvote(&f, 0, &cap, 2, again, NULL) == FZN_CHAIN_OK
	              && stands(&f, &cap, c, sizeof(c)) && stands(&f, &cap, never, sizeof(never)),
	      "undoing the revocation did not bring every act back");
	CHECK(fzn_revocation_store_set_acts(NULL, &acts) == FZN_CHAIN_ERR_MALFORMED,
	      "set_acts took no store");

	/* TWO LINES OF ONE HAND, and nothing here to say which came last, sec 2220: each names a
	 * record that has not come. Both hold, whichever the entry is known by. */
	{
		fzn_revocation_kept_t kept[8];
		uint8_t lost[2][FZN_REVOCATION_ID_LEN], i;

		for (i = 0; i < 16u; i++) {
			memset(lost[0], 0x40 + i, sizeof(lost[0]));
			memset(lost[1], 0x80 + i, sizeof(lost[1]));
			CHECK(fzn_revocation_store_init(&f.store, f.entries, 4) == FZN_CHAIN_OK
			              && fzn_revocation_store_set_kept(&f.store, kept, 8u) == FZN_CHAIN_OK
			              && fzn_revocation_store_set_acts(&f.store, &acts) == FZN_CHAIN_OK
			              && vote_cut(&f, 0, &cap, &first, i & 1u ? e_a : e_c, lost[0], again) == FZN_CHAIN_OK
			              && vote_cut(&f, 0, &cap, &first, i & 1u ? e_c : e_a, lost[1], again) == FZN_CHAIN_OK
			              && f.store.used == 1u && f.entries[0].lives == 2u,
			      "fixture: two lines of one hand");
			CHECK(stands(&f, &cap, a, sizeof(a)) && !stands(&f, &cap, b, sizeof(b)),
			      "an act past one of two lines stood by the other");
		}
	}
}

/* AN UNDO HEARD BEFORE THE VOTE IT UNDOES, sec 2220: the vote's line is there all the same once
 * the vote has come, as at a host that heard them in the order they were made. Without it an act
 * the vote had let stand stood at one host and not at another, while other votes held. */
static void test_an_undo_before_its_vote_keeps_the_line(void)
{
	struct fixture f;
	fzn_revocation_kept_t kept[8];
	fzn_revocation_t in_order;
	fzn_chain_hop_t first;
	fzn_cap_id_t cap;
	uint8_t hop[FZN_HOP_LEN], one[FZN_REVOCATION_ID_LEN], line[FZN_REVOCATION_ID_LEN];
	int how;

	memset(line, 0x5a, sizeof(line));
	for (how = 0; how < 2; how++) {
		fixture_init(&f);
		capability_id(&cap, 0xd4);
		mint_hop(&f, hop, &first, 0, 1, &cap, 1000, FZN_NO_EXPIRY, 1);
		CHECK(!how || fzn_revocation_store_set_kept(&f.store, kept, 8u) == FZN_CHAIN_OK, "fixture: the records' table");
		CHECK(vote_cut(&f, 1, &cap, &first, line, NULL, one) == FZN_CHAIN_OK
		              && unvote(&f, 1, &cap, 2, one, &first) == FZN_CHAIN_OK && f.store.used == 1u,
		      "fixture: a vote and its undo");
		in_order = f.entries[0];
		CHECK(fzn_revocation_store_init(&f.store, f.entries, 4) == FZN_CHAIN_OK
		              && (!how || fzn_revocation_store_set_kept(&f.store, kept, 8u) == FZN_CHAIN_OK)
		              && unvote(&f, 1, &cap, 2, one, &first) == FZN_CHAIN_OK
		              && vote_cut(&f, 1, &cap, &first, line, NULL, one) == FZN_CHAIN_OK && f.store.used == 1u,
		      "fixture: the undo, and then the vote");
		CHECK(f.entries[0].withdrawn && in_order.withdrawn && f.entries[0].epoch == in_order.epoch
		              && !memcmp(f.entries[0].id, in_order.id, sizeof(in_order.id))
		              && !memcmp(f.entries[0].held, in_order.held, sizeof(in_order.held))
		              && !memcmp(f.entries[0].cut, in_order.cut, sizeof(in_order.cut))
		              && !memcmp(in_order.cut, line, sizeof(line)),
		      "an undo heard first leaves another entry than one heard last (%d)", how);
	}
}

/* EVERY RECORD AN ENTRY COMES TO REST ON moves the generation, sec 2220, and one heard twice
 * does not: a cache of verdicts asks nothing else. With every record kept and without. */
static void test_a_reissue_is_news_to_a_cache(void)
{
	struct fixture f;
	fzn_revocation_kept_t kept[8];
	fzn_chain_hop_t first;
	fzn_cap_id_t cap;
	uint8_t hop[FZN_HOP_LEN], one[FZN_REVOCATION_ID_LEN], two[FZN_REVOCATION_ID_LEN];
	uint64_t was;
	int how;

	for (how = 0; how < 2; how++) {
		fixture_init(&f);
		capability_id(&cap, 0xd3);
		mint_hop(&f, hop, &first, 0, 1, &cap, 1000, FZN_NO_EXPIRY, 1);
		CHECK(!how || fzn_revocation_store_set_kept(&f.store, kept, 8u) == FZN_CHAIN_OK, "fixture: the records' table");
		CHECK(vote_cut(&f, 0, &cap, &first, NULL, NULL, one) == FZN_CHAIN_OK, "fixture: a vote");
		was = fzn_revocation_generation(&f.store);
		CHECK(vote_cut(&f, 0, &cap, &first, NULL, one, two) == FZN_CHAIN_OK
		              && !memcmp(f.store.entries[0].held, two, sizeof(two)),
		      "fixture: the vote made again, at the same line");
		CHECK(fzn_revocation_generation(&f.store) != was, "a vote made again was no news to a cache (%d)", how);
		was = fzn_revocation_generation(&f.store);
		CHECK(vote_cut(&f, 0, &cap, &first, NULL, one, two) == FZN_CHAIN_OK && fzn_revocation_generation(&f.store) == was,
		      "a vote heard twice was news (%d)", how);
		CHECK(unvote(&f, 0, &cap, 2, two, NULL) == FZN_CHAIN_OK && fzn_revocation_generation(&f.store) != was,
		      "an undo was no news to a cache (%d)", how);
		was = fzn_revocation_generation(&f.store);
		CHECK(unvote(&f, 0, &cap, 2, two, NULL) == FZN_CHAIN_OK && fzn_revocation_generation(&f.store) == was,
		      "an undo heard twice was news (%d)", how);
	}
}

#ifdef FZN_FLOG_ON
/* WHAT THE KEPT RECORDS DECIDE IS SAID, sec 2220: that an admin stands by a second chain, that
 * two lines of one hand both hold, and that a hand has said as much of one device as is kept.
 * Each leaves a person asking why a device is out, or is not. */
static void test_what_the_records_decide_is_said(void)
{
	static fzn_revocation_kept_t kept[FZN_REVOCATION_KEPT_MAX + 8u];
	struct fixture f;
	fzn_revocation_admin_t admins[4];
	fzn_chain_hop_t first, by_root, by_six[2];
	fzn_cap_id_t cap, adm;
	uint8_t hop[FZN_HOP_LEN], direct[FZN_HOP_LEN], via[2][FZN_HOP_LEN], five[FZN_PUBKEY_LEN];
	uint8_t id[FZN_REVOCATION_ID_LEN], was[FZN_REVOCATION_ID_LEN], lost[FZN_REVOCATION_ID_LEN];
	flog_t log;
	unsigned i;

	init_flog_t(&log);
	log.accepted_msg_type = FLOG_ACCEPT_ALL;
	log.output_func = rev_log_capture;
	fixture_init(&f);
	capability_id(&cap, 0xd5);
	capability_id(&adm, 0xad);
	mint_hop(&f, hop, &first, 0, 1, &cap, 1000, FZN_NO_EXPIRY, 1);
	mint_hop(&f, direct, &by_root, 0, 5, &adm, 1000, FZN_NO_EXPIRY, 0);
	mint_hop(&f, via[0], &by_six[0], 0, 6, &adm, 1000, FZN_NO_EXPIRY, 1);
	mint_hop(&f, via[1], &by_six[1], 6, 5, &adm, 1000, FZN_NO_EXPIRY, 0);
	key(five, 5);
	CHECK(fzn_revocation_store_set_kept(&f.store, kept, sizeof(kept) / sizeof(kept[0])) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_quorum(&f.store, 1u, &adm, admins, 4u) == FZN_CHAIN_OK,
	      "fixture: a store that keeps every record");
	fzn_revocation_store_set_log(&f.store, &log);

	memset(&rev_log_seen, 0, sizeof(rev_log_seen));
	CHECK(fzn_revocation_admin_admit(&f.store, five, &by_root, 1, f.root, &f.sign) == FZN_CHAIN_OK && rev_log_seen.calls == 0,
	      "an admin's one chain was worth a line");
	CHECK(fzn_revocation_admin_admit(&f.store, five, by_six, 2, f.root, &f.sign) == FZN_CHAIN_OK && rev_log_seen.calls == 1
	              && rev_log_seen.type == FLOG_INFO && !strcmp(rev_log_seen.subsystem, "chain/revocation")
	              && strstr(rev_log_seen.text, "stands while one of them does"),
	      "an admin's second chain was not said: %s", rev_log_seen.text);

	memset(lost, 0x5a, sizeof(lost));
	memset(&rev_log_seen, 0, sizeof(rev_log_seen));
	CHECK(vote_cut(&f, 0, &cap, &first, NULL, NULL, was) == FZN_CHAIN_OK
	              && vote_cut(&f, 0, &cap, &first, NULL, was, id) == FZN_CHAIN_OK && rev_log_seen.calls == 0,
	      "a vote made again was worth a line: %s", rev_log_seen.text);
	CHECK(vote_cut(&f, 0, &cap, &first, NULL, lost, was) == FZN_CHAIN_OK && rev_log_seen.calls == 1
	              && rev_log_seen.type == FLOG_NOTE && strstr(rev_log_seen.text, "which came last"),
	      "two lines of one hand were not said: %s", rev_log_seen.text);

	/* AS MANY AS ARE KEPT, 64 of one hand of one device: one more is not taken, and is said. */
	for (i = 3u; i < FZN_REVOCATION_KEPT_MAX; i++) {
		memcpy(was, id, sizeof(was));
		CHECK(vote_cut(&f, 0, &cap, &first, NULL, was, id) == FZN_CHAIN_OK, "fixture: vote %u", i);
	}
	CHECK(f.store.kept_used == FZN_REVOCATION_KEPT_MAX, "fixture: %zu records kept", f.store.kept_used);
	memset(&rev_log_seen, 0, sizeof(rev_log_seen));
	CHECK(unvote(&f, 0, &cap, 2, id, NULL) == FZN_CHAIN_ERR_UNKNOWN_TARGET && rev_log_seen.calls == 1
	              && rev_log_seen.type == FLOG_WARN && strstr(rev_log_seen.text, "as many as are kept"),
	      "a hand past what is kept of it was not said: %s", rev_log_seen.text);
}
#endif /* FZN_FLOG_ON */

/* A ROOT THAT IS NOBODY'S ANCESTOR, sec 406. Genesis root 0 adds root 9,
 * which grants key 5 directly and revokes key 2 on the chain 0 -> 1 -> 2.
 * With the set on the store: root 9's grant verifies against a store pinned
 * to root 0, and its revocation revokes alone, where without the set it is
 * refused as the wrong root. Then root 0 removes root 9 at the cut between
 * the grant and the revocation: the grant still verifies and the revocation
 * no longer counts. Removed with no cut, the grant stops verifying too. */
static void test_several_roots(void)
{
	static acts_stub_t log;
	static fzn_root_change_t changes[4];
	fzn_act_log_ops_t acts;
	struct fixture f;
	fzn_root_set_t set;
	fzn_root_view_t view;
	fzn_root_ops_t ops;
	uint8_t add[FZN_ROOT_ADD_LEN], rem[FZN_ROOT_REMOVE_LEN];
	uint8_t hop_bytes[FZN_HOP_LEN], rev[FZN_REVOCATION_LEN];
	uint8_t e_add[FZN_ROOT_ACT_ID_LEN], e_hop[FZN_ROOT_ACT_ID_LEN];
	uint8_t e_rev[FZN_ROOT_ACT_ID_LEN], nine[FZN_PUBKEY_LEN], two[FZN_PUBKEY_LEN];
	uint8_t revoked[FZN_CHAIN_MAX_HOPS];
	fzn_chain_hop_t hop;
	fzn_revocation_record_t r;
	fzn_chain_t verdict;
	fzn_cap_id_t cap;

	fixture_init(&f);
	capability_id(&cap, 0xc0);
	key(nine, 9);
	key(two, 2);
	memset(&log, 0, sizeof(log));
	acts_stub_ops(&log, &acts);
	CHECK(fzn_root_set_init(&set, f.root, changes, 4) == FZN_ROOT_LOG_OK,
	      "fixture: the set and the log");
	f.stub.identity = 0;
	CHECK(fzn_root_add_issue(f.root, nine, &f.sign, add) == FZN_ROOT_LOG_OK
	              && fzn_root_set_admit(&set, add, sizeof(add), &f.sign, &HASH_OPS)
	                         == FZN_ROOT_LOG_OK,
	      "fixture: root 0 adds root 9");
	stub_reset(&f.stub);
	log_act(&log, 0, NULL, add, sizeof(add), e_add);
	mint_hop(&f, hop_bytes, &hop, 9, 5, &cap, 1000, FZN_NO_EXPIRY, 0);
	log_act(&log, 9, NULL, hop_bytes, sizeof(hop_bytes), e_hop);
	issue_keys(&f, rev, &r, nine, &cap, two);
	log_act(&log, 9, e_hop, rev, sizeof(rev), e_rev);

	/* THE CONTROLS, with no set: root 9 is somebody else's root. */
	CHECK(fzn_chain_verify(&hop, 1, f.root, &cap, 2000, &f.sign, &f.store, NULL, &verdict)
	              == FZN_CHAIN_ERR_WRONG_ROOT,
	      "the control: without the set a chain from root 9 verified");
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_ERR_WRONG_ROOT,
	      "the control: without the set root 9's revocation was admitted");

	CHECK(fzn_root_view_init(&view, &set, &acts) == FZN_ROOT_LOG_OK, "fixture: the view");
	fzn_root_view_ops(&view, &ops);
	CHECK(fzn_revocation_store_set_roots(&f.store, &ops, &HASH_OPS) == FZN_CHAIN_OK,
	      "set_roots refused a sound set");
	CHECK(fzn_chain_verify(&hop, 1, f.root, &cap, 2000, &f.sign, &f.store, NULL, &verdict)
	              == FZN_CHAIN_OK,
	      "a chain from an added root did not verify against the set");
	CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign,
	                           &HASH_OPS, NULL) == FZN_CHAIN_OK,
	      "an added root's revocation was not admitted");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 1u, "an added root that is nobody's ancestor did not revoke alone");

	/* REMOVED AT A CUT AFTER BOTH: its revocation still counts, judged by
	 * the record the store holds. */
	f.stub.identity = 0;
	CHECK(fzn_root_remove_issue(f.root, nine, e_rev, &f.sign, rem) == FZN_ROOT_LOG_OK
	              && fzn_root_set_admit(&set, rem, sizeof(rem), &f.sign, &HASH_OPS)
	                         == FZN_ROOT_LOG_OK
	              && fzn_root_view_init(&view, &set, &acts) == FZN_ROOT_LOG_OK,
	      "fixture: root 0 removes root 9 after its revocation");
	stub_reset(&f.stub);
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 1u, "a removed root's revocation before its cut stopped counting");

	/* REMOVED AGAIN, AT THE CUT BETWEEN ITS GRANT AND ITS REVOCATION: the
	 * tighter cut of the two is the one that holds. */
	f.stub.identity = 0;
	CHECK(fzn_root_remove_issue(f.root, nine, e_hop, &f.sign, rem) == FZN_ROOT_LOG_OK
	              && fzn_root_set_admit(&set, rem, sizeof(rem), &f.sign, &HASH_OPS)
	                         == FZN_ROOT_LOG_OK
	              && fzn_root_view_init(&view, &set, &acts) == FZN_ROOT_LOG_OK,
	      "fixture: root 0 removes root 9 at the cut");
	stub_reset(&f.stub);
	CHECK(fzn_chain_verify(&hop, 1, f.root, &cap, 2000, &f.sign, &f.store, NULL, &verdict)
	              == FZN_CHAIN_OK,
	      "a removed root's grant before its cut stopped verifying");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 0u, "a removed root's revocation after its cut still revoked");

	/* REMOVED WITH NO CUT: nothing of it stands. */
	f.stub.identity = 0;
	CHECK(fzn_root_remove_issue(f.root, nine, NULL, &f.sign, rem) == FZN_ROOT_LOG_OK
	              && fzn_root_set_admit(&set, rem, sizeof(rem), &f.sign, &HASH_OPS)
	                         == FZN_ROOT_LOG_OK
	              && fzn_root_view_init(&view, &set, &acts) == FZN_ROOT_LOG_OK,
	      "fixture: root 0 removes root 9 with no cut");
	stub_reset(&f.stub);
	CHECK(fzn_chain_verify(&hop, 1, f.root, &cap, 2000, &f.sign, &f.store, NULL, &verdict)
	              == FZN_CHAIN_ERR_WRONG_ROOT,
	      "under a removal with no cut a removed root's grant still verified");
	CHECK(fzn_revocation_store_set_roots(&f.store, &ops, NULL) == FZN_CHAIN_ERR_MALFORMED,
	      "a root set with no hash was accepted");
}

/* A DEVICE REMOVED BY HAND, sec 1831: no vote names it, and here it is revoked
 * of any capability, with what hangs under it, while what it did up to the
 * hand's cut stands and the rest does not. Another device is untouched, and
 * the hand dropped, all of it counts again. */
static void test_a_device_removed_by_hand(void)
{
	static acts_stub_t log;
	static fzn_root_change_t changes[1];
	fzn_act_log_ops_t acts;
	struct fixture f;
	fzn_root_set_t set;
	fzn_root_view_t view;
	fzn_root_ops_t ops;
	fzn_root_hand_t hand;
	uint8_t one[FZN_HOP_LEN], under[FZN_HOP_LEN], other[FZN_HOP_LEN], kept[40] = { 1 }, late[40] = { 2 };
	uint8_t e_kept[FZN_ROOT_ACT_ID_LEN], e_late[FZN_ROOT_ACT_ID_LEN], id[2][FZN_ROOT_ACT_ID_LEN];
	uint8_t from[1][FZN_PUBKEY_LEN], to[1][FZN_PUBKEY_LEN];
	fzn_chain_hop_t hops[2], apart;
	fzn_chain_t verdict;
	fzn_cap_id_t cap;

	fixture_init(&f);
	capability_id(&cap, 0xc0);
	memset(&log, 0, sizeof(log));
	acts_stub_ops(&log, &acts);
	log_act(&log, 5, NULL, kept, sizeof(kept), e_kept);
	log_act(&log, 5, e_kept, late, sizeof(late), e_late);
	mint_hop(&f, one, &hops[0], 0, 5, &cap, 1000, FZN_NO_EXPIRY, 1);
	mint_hop(&f, under, &hops[1], 5, 6, &cap, 1000, FZN_NO_EXPIRY, 0);
	mint_hop(&f, other, &apart, 0, 7, &cap, 1000, FZN_NO_EXPIRY, 0);
	memcpy(from[0], f.root, FZN_PUBKEY_LEN);
	key(to[0], 5);
	memcpy(hand.key, to[0], FZN_PUBKEY_LEN);
	memcpy(hand.cut, e_kept, FZN_ROOT_ACT_ID_LEN);
	CHECK(fzn_root_set_init(&set, f.root, changes, 1) == FZN_ROOT_LOG_OK
	              && fzn_root_view_init(&view, &set, &acts) == FZN_ROOT_LOG_OK
	              && HASH_OPS.hash(HASH_OPS.ctx, id[0], sizeof(id[0]), kept, sizeof(kept))
	              && HASH_OPS.hash(HASH_OPS.ctx, id[1], sizeof(id[1]), late, sizeof(late)),
	      "fixture: one root, its view");
	fzn_root_view_ops(&view, &ops);
	CHECK(fzn_revocation_store_set_roots(&f.store, &ops, &HASH_OPS) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_acts(&f.store, &acts) == FZN_CHAIN_OK
	              && fzn_chain_verify(hops, 2, f.root, &cap, 2000, &f.sign, &f.store, NULL, &verdict)
	                         == FZN_CHAIN_OK,
	      "the control: a chain through the device did not verify");

	set.hands = &hand;
	set.hands_used = 1;
	CHECK(fzn_chain_verify(hops, 1, f.root, &cap, 2000, &f.sign, &f.store, NULL, &verdict)
	                      == FZN_CHAIN_ERR_REVOKED
	              && fzn_chain_verify(hops, 2, f.root, &cap, 2000, &f.sign, &f.store, NULL, &verdict)
	                         == FZN_CHAIN_ERR_REVOKED,
	      "a device removed by hand, or one it let in, still verifies");
	CHECK(fzn_chain_verify(&apart, 1, f.root, &cap, 2000, &f.sign, &f.store, NULL, &verdict) == FZN_CHAIN_OK,
	      "another device fell with the one removed by hand");
	CHECK(fzn_revocation_act_stands(&f.store, (const uint8_t (*)[FZN_PUBKEY_LEN])from,
	                                (const uint8_t (*)[FZN_PUBKEY_LEN])to, 1, &cap, 0, id[0])
	              && !fzn_revocation_act_stands(&f.store, (const uint8_t (*)[FZN_PUBKEY_LEN])from,
	                                            (const uint8_t (*)[FZN_PUBKEY_LEN])to, 1, &cap, 0, id[1]),
	      "what the device did is not split at the hand's cut");

	set.hands_used = 0;
	CHECK(fzn_chain_verify(hops, 2, f.root, &cap, 2000, &f.sign, &f.store, NULL, &verdict) == FZN_CHAIN_OK,
	      "found again, the device is still refused");
}

/* A quorum of zero is refused rather than read as one: the struct reads 0 as
 * 1 so that a zeroed store behaves, but a caller ASKING for zero has made a
 * mistake. An admin table past the stack-flag bound is refused likewise. */
static void test_a_quorum_is_one_or_more(void)
{
	struct fixture f;
	static fzn_revocation_admin_t admins[FZN_REVOCATION_ADMINS_MAX + 1u];
	fzn_cap_id_t adm;

	fixture_init(&f);
	capability_id(&adm, 0xad);
	CHECK(f.store.quorum == 1u, "a fresh store's quorum is %zu, wanted 1", f.store.quorum);
	CHECK(fzn_revocation_store_set_quorum(&f.store, 0u, NULL, NULL, 0u) ==
	      FZN_CHAIN_ERR_MALFORMED, "a quorum of zero was accepted");
	CHECK(fzn_revocation_store_set_quorum(&f.store, 2u, &adm, NULL, 4u) ==
	      FZN_CHAIN_ERR_MALFORMED, "an admin capability with no table was accepted");
	CHECK(fzn_revocation_store_set_quorum(&f.store, 2u, &adm, admins, FZN_REVOCATION_ADMINS_MAX + 1u) ==
	      FZN_CHAIN_ERR_MALFORMED, "an admin table past its bound was accepted");
	CHECK(fzn_revocation_store_set_quorum(&f.store, 2u, &adm, admins, FZN_REVOCATION_ADMINS_MAX) == FZN_CHAIN_OK,
	      "an admin table of the most there may be was refused");
	CHECK(fzn_revocation_store_sound(&f.store), "a store with a quorum is not sound");
}

/* FORTY ADMINS, sec 2163, each of whom votes: 39 of a quorum of 40 take nothing out
 * and the fortieth's does. At 32 rows the thirty-third was refused, and what it
 * and those after it revoked did not count. */
static void test_admins_past_thirty_two(void)
{
	enum { MANY = 40 };
	static fzn_revocation_admin_t admins[MANY];
	static fzn_revocation_t entries[MANY];
	static uint8_t bytes[MANY][FZN_HOP_LEN];
	struct fixture f;
	uint8_t revoked[FZN_CHAIN_MAX_HOPS], last[FZN_PUBKEY_LEN];
	fzn_chain_hop_t hop;
	fzn_cap_id_t cap, adm;
	size_t i, taken = 0;

	capability_id(&cap, 0xc0);
	capability_id(&adm, 0xad);
	fixture_init(&f);
	(void)fzn_revocation_store_init(&f.store, entries, MANY);
	CHECK(fzn_revocation_store_set_quorum(&f.store, MANY, &adm, admins, MANY) == FZN_CHAIN_OK,
	      "a table of forty admins was refused");
	for (i = 0; i < MANY; i++) {
		mint_hop(&f, bytes[i], &hop, 0, (uint8_t)(20u + i), &adm, 1000, FZN_NO_EXPIRY, 0);
		if (i == MANY - 1u) {
			judge(&f, &cap, revoked);
			CHECK(!revoked[1], "39 votes of 40 took the device out");
		}
		taken += cast(&f, (uint8_t)(20u + i), &cap, 2, &hop, 0u, NULL, NULL) == FZN_CHAIN_OK;
	}
	CHECK(taken == MANY, "%zu of 40 admins' votes were taken", taken);
	judge(&f, &cap, revoked);
	CHECK(revoked[1], "the fortieth admin's vote did not count");
	key(last, 20u + MANY - 1u);
	CHECK(fzn_revocation_admin_stands(&f.store, last), "the fortieth admin does not stand");
}

/* K OF N, AND THE LATCH. At quorum 2 one entitled revocation does nothing,
 * two revoke -- two admins; a root is no longer one vote of k but acts
 * alone, sec 403 -- and once two have revoked, ONE withdrawal does not undo it: the
 * latch holds until two have withdrawn. A single entitled revoker that then
 * withdraws never reached the quorum, so its withdrawal restores nothing
 * that was taken. */
static void test_k_of_n_revokes_and_latches(void)
{
	struct fixture f;
	fzn_revocation_admin_t admins[4];
	uint8_t admin_bytes[FZN_HOP_LEN], rev[2][FZN_REVOCATION_LEN];
	uint8_t id_eight[FZN_REVOCATION_ID_LEN], id_admin[FZN_REVOCATION_ID_LEN];
	uint8_t revoked[FZN_CHAIN_MAX_HOPS];
	fzn_chain_hop_t admin_hop;
	uint8_t hop8_b[FZN_HOP_LEN];
	fzn_chain_hop_t hop8;
	fzn_cap_id_t cap, adm;

	fixture_init(&f);
	capability_id(&cap, 0xc0);
	capability_id(&adm, 0xad);
	CHECK(fzn_revocation_store_set_quorum(&f.store, 2u, &adm, admins, 4u) == FZN_CHAIN_OK,
	      "set_quorum refused a sound request");
	mint_hop(&f, hop8_b, &hop8, 0, 8, &adm, 1000, FZN_NO_EXPIRY, 0);
	mint_hop(&f, admin_bytes, &admin_hop, 0, 5, &adm, 1000, FZN_NO_EXPIRY, 0);

	CHECK(vote(&f, rev[0], 8, &cap, 2, &hop8, id_eight) == FZN_CHAIN_OK,
	      "admin 8's revocation was refused");
	judge(&f, &cap, revoked);
	CHECK(revoked[0] == 0u && revoked[1] == 0u,
	      "one revocation of two revoked: hops %u %u", revoked[0], revoked[1]);

	CHECK(vote(&f, rev[1], 5, &cap, 2, &admin_hop, id_admin) == FZN_CHAIN_OK,
	      "an admin's revocation on its admin chain was refused");
	CHECK(f.store.admins_used == 2u, "the two admins were not remembered: %zu",
	      f.store.admins_used);
	judge(&f, &cap, revoked);
	CHECK(revoked[0] == 0u && revoked[1] == 1u,
	      "two of two left hop 1 standing, or took hop 0: %u %u", revoked[0], revoked[1]);

	CHECK(unvote(&f, 8, &cap, 2, id_eight, &hop8) == FZN_CHAIN_OK,
	      "admin 8's withdrawal was refused");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 1u, "one withdrawal of two undid a revocation, so there is no latch");

	CHECK(unvote(&f, 5, &cap, 2, id_admin, &admin_hop) == FZN_CHAIN_OK,
	      "the admin's withdrawal was refused");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 0u, "two withdrawals of two left the latch shut");

	/* One revoker alone, then its withdrawal: never revoked, and nothing
	 * latched. */
	fixture_init(&f);
	CHECK(fzn_revocation_store_set_quorum(&f.store, 2u, &adm, admins, 4u) == FZN_CHAIN_OK,
	      "set_quorum refused a sound request");
	mint_hop(&f, hop8_b, &hop8, 0, 8, &adm, 1000, FZN_NO_EXPIRY, 0);
	CHECK(vote(&f, rev[0], 8, &cap, 2, &hop8, id_eight) == FZN_CHAIN_OK, "revocation refused");
	CHECK(unvote(&f, 8, &cap, 2, id_eight, &hop8) == FZN_CHAIN_OK, "withdrawal refused");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 0u, "a lone revoke-and-withdraw latched below the quorum");

	/* QUORUM 1 IS THE OLD RULE: one live entitled entry revokes and its
	 * withdrawal restores. */
	fixture_init(&f);
	CHECK(vote(&f, rev[0], 0, &cap, 2, NULL, id_eight) == FZN_CHAIN_OK, "revocation refused");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 1u, "quorum 1 did not revoke on one entry");
	CHECK(unvote(&f, 0, &cap, 2, id_eight, NULL) == FZN_CHAIN_OK, "withdrawal refused");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 0u, "quorum 1 latched, which the old rule never did");
}

/* WHO IS AN ADMIN. A store with no admin capability admits no admin vote --
 * the offered chain is not an ancestor's, so it is refused as it always was.
 * A chain naming somebody other than the issuer is refused. The same key on
 * a second, different chain stands on either, sec 2220, neither replacing the
 * other nor refused for it. A full table says so. */
static void test_an_admin_is_named_by_its_chain(void)
{
	struct fixture f;
	fzn_revocation_admin_t admins[2];
	uint8_t hop_a[FZN_HOP_LEN], hop_b[FZN_HOP_LEN], via[2][FZN_HOP_LEN];
	uint8_t rev[FZN_REVOCATION_LEN];
	uint8_t revoked[FZN_CHAIN_MAX_HOPS];
	fzn_chain_hop_t admin5, admin6, admin5_via6[2];
	fzn_revocation_record_t r;
	fzn_cap_id_t cap, adm;

	fixture_init(&f);
	capability_id(&cap, 0xc0);
	capability_id(&adm, 0xad);
	mint_hop(&f, hop_a, &admin5, 0, 5, &adm, 1000, FZN_NO_EXPIRY, 0);
	mint_hop(&f, hop_b, &admin6, 0, 6, &adm, 1000, FZN_NO_EXPIRY, 0);
	/* THE SAME ADMIN BY ANOTHER ROAD: root to 6, delegably, then 6 to 5.
	 * A row is the path's keys, so only a different path is a different
	 * chain -- a re-minted hop over the same two keys is the same one. */
	mint_hop(&f, via[0], &admin5_via6[0], 0, 6, &adm, 1000, FZN_NO_EXPIRY, 1);
	mint_hop(&f, via[1], &admin5_via6[1], 6, 5, &adm, 1000, FZN_NO_EXPIRY, 0);

	CHECK(vote(&f, rev, 5, &cap, 2, &admin5, NULL) != FZN_CHAIN_OK,
	      "an admin vote was admitted by a store that names no admin capability");
	CHECK(f.store.used == 0u, "it was recorded anyway");

	CHECK(fzn_revocation_store_set_quorum(&f.store, 1u, &adm, admins, 2u) == FZN_CHAIN_OK,
	      "set_quorum refused a sound request");
	CHECK(vote(&f, rev, 6, &cap, 2, &admin5, NULL) == FZN_CHAIN_ERR_CHAIN_INVALID,
	      "a vote on somebody else's admin chain was not refused as invalid");
	CHECK(f.store.used == 0u && f.store.admins_used == 0u, "it was recorded anyway");

	CHECK(vote(&f, rev, 5, &cap, 2, &admin5, NULL) == FZN_CHAIN_OK,
	      "an admin's vote was refused");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 1u, "an admin's vote at quorum 1 did not revoke");
	{
		uint8_t five[FZN_PUBKEY_LEN], one[FZN_PUBKEY_LEN];

		key(five, 5);
		key(one, 1);
		issue_keys(&f, rev, &r, five, &cap, one);
		CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_chain(r, admin5_via6, 2),
		                           f.root, &f.sign, &HASH_OPS, NULL) ==
		      FZN_CHAIN_OK && f.store.admins_used == 2u,
		      "a second chain for one admin was refused");
		CHECK(fzn_revocation_admin_admit(&f.store, five, admin5_via6, 2, f.root, &f.sign) == FZN_CHAIN_OK
		              && fzn_revocation_admin_admit(&f.store, five, &admin5, 1, f.root, &f.sign) == FZN_CHAIN_OK
		              && f.store.admins_used == 2u,
		      "a chain shown again took another row");
	}
	CHECK(vote(&f, rev, 6, &cap, 2, &admin6, NULL) == FZN_CHAIN_ERR_STORE_FULL,
	      "a third chain in a table of two was not refused as full");
	CHECK(f.store.used == 2u, "used %zu, wanted 2", f.store.used);
}

/* THE TWO STRATA. Admins 5 and 6 each revoke the other's admin capability at
 * quorum 1. Judged in one pass, whether either stands depends on which is
 * asked first; judged in strata, both admin chains are revoked counting
 * every admin, and a vote from either then counts for nothing -- so 5's
 * revocation of key 2 revokes nothing. Without the mutual revocation it
 * would. */
static void test_admins_that_revoke_each_other_both_fall(void)
{
	struct fixture f;
	fzn_revocation_admin_t admins[4];
	uint8_t hop_a[FZN_HOP_LEN], hop_b[FZN_HOP_LEN];
	uint8_t rev[3][FZN_REVOCATION_LEN];
	uint8_t revoked[FZN_CHAIN_MAX_HOPS];
	fzn_chain_hop_t admin5, admin6;
	fzn_cap_id_t cap, adm;

	fixture_init(&f);
	capability_id(&cap, 0xc0);
	capability_id(&adm, 0xad);
	CHECK(fzn_revocation_store_set_quorum(&f.store, 1u, &adm, admins, 4u) == FZN_CHAIN_OK,
	      "set_quorum refused a sound request");
	mint_hop(&f, hop_a, &admin5, 0, 5, &adm, 1000, FZN_NO_EXPIRY, 0);
	mint_hop(&f, hop_b, &admin6, 0, 6, &adm, 1000, FZN_NO_EXPIRY, 0);

	CHECK(vote(&f, rev[0], 5, &cap, 2, &admin5, NULL) == FZN_CHAIN_OK, "5's vote refused");
	CHECK(vote(&f, rev[1], 6, &adm, 5, &admin6, NULL) == FZN_CHAIN_OK,
	      "6's vote against 5 refused");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 0u, "a revoked admin's vote still counted");

	CHECK(vote(&f, rev[2], 5, &adm, 6, &admin5, NULL) == FZN_CHAIN_OK,
	      "5's vote against 6 refused");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 0u,
	      "with each admin revoking the other, 5's vote counted: the strata are one pass");
}

/* THE LINKS FORM HOLDS ITS OWN CEILING. The chain form refuses an oversized
 * count before it copies, so a suite reaching the links form only through it
 * never sees the bound -- and roster.c calls the links form directly. A count
 * one past the ceiling is a question with no answer, answered as none, even
 * where the store revokes hop 0. */
static void test_the_links_form_holds_the_ceiling(void)
{
	struct fixture f;
	uint8_t grantors[FZN_CHAIN_MAX_HOPS + 1][FZN_PUBKEY_LEN];
	uint8_t grantees[FZN_CHAIN_MAX_HOPS + 1][FZN_PUBKEY_LEN];
	uint8_t revoked[FZN_CHAIN_MAX_HOPS + 1];
	uint8_t rev[FZN_REVOCATION_LEN];
	fzn_cap_id_t cap;
	size_t i;

	fixture_init(&f);
	capability_id(&cap, 0xc0);
	for (i = 0; i <= (size_t)FZN_CHAIN_MAX_HOPS; i++) {
		key(grantors[i], (uint8_t)i);
		key(grantees[i], (uint8_t)(i + 1u));
	}
	CHECK(vote(&f, rev, 0, &cap, 1, NULL, NULL) == FZN_CHAIN_OK, "admin 8's vote refused");
	fzn_revocation_covers_links(&f.store, (const uint8_t (*)[FZN_PUBKEY_LEN])grantors,
	                            (const uint8_t (*)[FZN_PUBKEY_LEN])grantees,
	                            (size_t)FZN_CHAIN_MAX_HOPS, &cap, revoked);
	CHECK(revoked[0] == 1u, "the control: hop 0 is not revoked at the ceiling");
	memset(revoked, 0xee, sizeof(revoked));
	fzn_revocation_covers_links(&f.store, (const uint8_t (*)[FZN_PUBKEY_LEN])grantors,
	                            (const uint8_t (*)[FZN_PUBKEY_LEN])grantees,
	                            (size_t)FZN_CHAIN_MAX_HOPS + 1u, &cap, revoked);
	CHECK(revoked[0] == 0u, "a count past the ceiling was judged");
}

/* ORDER DOES NOT DECIDE. Quorum 2: admins 8 and 6 revoke key 2; admins 8
 * and 7 revoke admin 6. Admin 6 falls in the first stratum, so only admin
 * 8's vote on key 2 counts in the second and key 2 stands. The
 * four records are admitted in all 24 orders and every one must agree --
 * the admin table fills in arrival order, and nothing may read that order. */
static void test_k_of_n_is_order_free(void)
{
	static const uint8_t perms[24][4] = {
		{0,1,2,3},{0,1,3,2},{0,2,1,3},{0,2,3,1},{0,3,1,2},{0,3,2,1},
		{1,0,2,3},{1,0,3,2},{1,2,0,3},{1,2,3,0},{1,3,0,2},{1,3,2,0},
		{2,0,1,3},{2,0,3,1},{2,1,0,3},{2,1,3,0},{2,3,0,1},{2,3,1,0},
		{3,0,1,2},{3,0,2,1},{3,1,0,2},{3,1,2,0},{3,2,0,1},{3,2,1,0},
	};
	struct fixture f;
	fzn_revocation_admin_t admins[4];
	uint8_t hop_a[FZN_HOP_LEN], hop_b[FZN_HOP_LEN];
	uint8_t rev[FZN_REVOCATION_LEN];
	uint8_t revoked[FZN_CHAIN_MAX_HOPS];
	fzn_chain_hop_t admin6, admin7;
	uint8_t hop8_b[FZN_HOP_LEN];
	fzn_chain_hop_t hop8;
	fzn_cap_id_t cap, adm;
	size_t p, k, disagreed = 0;

	for (p = 0; p < 24u; p++) {
		fixture_init(&f);
		capability_id(&cap, 0xc0);
		capability_id(&adm, 0xad);
		fzn_revocation_store_set_quorum(&f.store, 2u, &adm, admins, 4u);
		mint_hop(&f, hop8_b, &hop8, 0, 8, &adm, 1000, FZN_NO_EXPIRY, 0);
		mint_hop(&f, hop_a, &admin6, 0, 6, &adm, 1000, FZN_NO_EXPIRY, 0);
		mint_hop(&f, hop_b, &admin7, 0, 7, &adm, 1000, FZN_NO_EXPIRY, 0);
		for (k = 0; k < 4u; k++) {
			fzn_chain_err_t err = FZN_CHAIN_OK;

			switch (perms[p][k]) {
			case 0: err = vote(&f, rev, 8, &cap, 2, &hop8, NULL); break;
			case 1: err = vote(&f, rev, 6, &cap, 2, &admin6, NULL); break;
			case 2: err = vote(&f, rev, 8, &adm, 6, &hop8, NULL); break;
			case 3: err = vote(&f, rev, 7, &adm, 6, &admin7, NULL); break;
			}
			CHECK(err == FZN_CHAIN_OK, "order %zu step %zu refused: %d", p, k, (int)err);
		}
		judge(&f, &cap, revoked);
		if (revoked[0] != 0u || revoked[1] != 0u)
			disagreed++;
	}
	CHECK(disagreed == 0u,
	      "%zu of 24 arrival orders revoked key 2 on a fallen admin's vote", disagreed);

	/* THE CONTROL: without admin 7's vote, admin 6 stands and key 2 falls.
	 * Otherwise the case above could pass by admin votes never counting. */
	fixture_init(&f);
	fzn_revocation_store_set_quorum(&f.store, 2u, &adm, admins, 4u);
	mint_hop(&f, hop8_b, &hop8, 0, 8, &adm, 1000, FZN_NO_EXPIRY, 0);
	mint_hop(&f, hop_a, &admin6, 0, 6, &adm, 1000, FZN_NO_EXPIRY, 0);
	CHECK(vote(&f, rev, 8, &cap, 2, &hop8, NULL) == FZN_CHAIN_OK, "admin 8's vote refused");
	CHECK(vote(&f, rev, 6, &cap, 2, &admin6, NULL) == FZN_CHAIN_OK, "admin vote refused");
	CHECK(vote(&f, rev, 8, &adm, 6, &hop8, NULL) == FZN_CHAIN_OK, "admin 8's vote refused");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 1u, "a standing admin's vote did not make the quorum");
}

/* ---- admin grant confirmations, sec 414 -------------------------------- */

/* `issuer` revokes `cap` from `grantee` on the admin chain `hops`. */
static fzn_chain_err_t vote_on(struct fixture *f, uint8_t issuer, const fzn_cap_id_t *cap,
                               uint8_t grantee, const fzn_chain_hop_t *hops, size_t n)
{
	uint8_t bytes[FZN_REVOCATION_LEN];
	uint8_t issuer_key[FZN_PUBKEY_LEN], grantee_key[FZN_PUBKEY_LEN];
	fzn_revocation_record_t r;

	key(issuer_key, issuer);
	key(grantee_key, grantee);
	issue_keys(f, bytes, &r, issuer_key, cap, grantee_key);
	return fzn_revocation_admit(&f->store,
	                            n ? fzn_revocation_offer_chain(r, hops, n)
	                              : fzn_revocation_offer_root(r),
	                            f->root, &f->sign, &HASH_OPS, NULL);
}

/* `confirmer` confirms the hop `granted`, showing its own admin chain `hops`
 * (none for a root). */
static fzn_chain_err_t confirm(struct fixture *f, uint8_t confirmer, const uint8_t *granted,
                               const fzn_chain_hop_t *hops, size_t n)
{
	uint8_t bytes[FZN_ADMIN_CONFIRM_LEN], who[FZN_PUBKEY_LEN], grant[FZN_REVOCATION_ID_LEN];
	fzn_chain_err_t err;

	key(who, confirmer);
	stub_hash(NULL, grant, sizeof(grant), granted, FZN_HOP_LEN);
	f->stub.identity = confirmer;
	err = fzn_admin_confirm_issue(who, grant, &f->sign, bytes);
	stub_reset(&f->stub);
	if (err != FZN_CHAIN_OK)
		return err;
	return fzn_revocation_confirm_admit(&f->store, bytes, sizeof(bytes), hops, n, f->root,
	                                    &f->sign);
}

/* THE GRANT PLUS k - 1. At k = 2 admins 5 and 6 hold grants from the root,
 * and 7 and 8 grants from 5. With confirmations kept, 7's vote counts for
 * nothing until an admin other than its grantor and itself confirms the hop
 * 5 -> 7; 6's does, and 6 and 7 then revoke key 2. 5 confirming its own grant
 * and 7 confirming itself do not; 7 and 8 confirming each other do not either,
 * since neither stands until the other does. A root's confirmation suffices
 * alone. When the root revokes 6's admin grant, 6's confirmation stops
 * holding 7 up, which 5's vote beside 7's makes visible. Without the table, 7's vote counts as it did before (the
 * control). */
/* `issuer`'s vote on `grantee` in `epoch`, on its admin chain `hops`. */
static fzn_chain_err_t vote_in(struct fixture *f, uint8_t issuer, const fzn_cap_id_t *cap,
                               uint8_t grantee, const fzn_chain_hop_t *hops, size_t n,
                               uint64_t epoch)
{
	uint8_t bytes[FZN_REVOCATION_LEN];
	uint8_t issuer_key[FZN_PUBKEY_LEN], grantee_key[FZN_PUBKEY_LEN];
	fzn_revocation_record_t r;

	key(issuer_key, issuer);
	key(grantee_key, grantee);
	f->stub.identity = issuer;
	if (fzn_revocation_issue(issuer_key, cap, grantee_key, 3000, epoch, NULL, &f->sign, bytes)
	            != FZN_CHAIN_OK
	    || fzn_revocation_open(bytes, FZN_REVOCATION_LEN, &r) != FZN_CHAIN_OK) {
		stub_reset(&f->stub);
		return FZN_CHAIN_ERR_MALFORMED;
	}
	stub_reset(&f->stub);
	return fzn_revocation_admit(&f->store, fzn_revocation_offer_chain(r, hops, n), f->root,
	                            &f->sign, &HASH_OPS, NULL);
}

/* AN ADMIN WHO DOES NOT STAND MOVES NO EPOCH, sec 481. At k = 2, 6 (root-
 * granted) votes on key 2 in epoch 0; 7 and 8, granted by 5 and confirmed by
 * nobody, vote in epoch 3. They count for nothing in the verdict, and they
 * must not close epoch 0 either: 5's vote, numbered by the store, has to
 * land beside 6's for the two to revoke. */
static void test_an_unstanding_admin_moves_no_epoch(void)
{
	static fzn_revocation_admin_t admins[8];
	static fzn_revocation_confirm_t confirms[8];
	static struct fixture f;
	uint8_t b5[FZN_HOP_LEN], b6[FZN_HOP_LEN], b57[FZN_HOP_LEN], b58[FZN_HOP_LEN];
	uint8_t revoked[FZN_CHAIN_MAX_HOPS], two[FZN_PUBKEY_LEN];
	fzn_chain_hop_t h5, h6, via7[2], via8[2];
	fzn_cap_id_t cap, adm;
	uint64_t epoch;

	capability_id(&cap, 0xc0);
	capability_id(&adm, 0xad);
	key(two, 2);
	fixture_init(&f);
	CHECK(fzn_revocation_store_set_quorum(&f.store, 2u, &adm, admins, 8u) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_confirmations(&f.store, confirms, 8u, &HASH_OPS)
	                         == FZN_CHAIN_OK,
	      "fixture: k = 2 with confirmations");
	mint_hop(&f, b5, &h5, 0, 5, &adm, 1000, FZN_NO_EXPIRY, 1);
	mint_hop(&f, b6, &h6, 0, 6, &adm, 1000, FZN_NO_EXPIRY, 0);
	mint_hop(&f, b57, &via7[1], 5, 7, &adm, 1000, FZN_NO_EXPIRY, 0);
	mint_hop(&f, b58, &via8[1], 5, 8, &adm, 1000, FZN_NO_EXPIRY, 0);
	via7[0] = h5;
	via8[0] = h5;
	CHECK(vote_in(&f, 6, &cap, 2, &h6, 1, 0u) == FZN_CHAIN_OK
	              && vote_in(&f, 7, &cap, 2, via7, 2, 3u) == FZN_CHAIN_OK
	              && vote_in(&f, 8, &cap, 2, via8, 2, 3u) == FZN_CHAIN_OK,
	      "fixture: 6 in epoch 0, the unconfirmed 7 and 8 in epoch 3");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 0u, "fixture: one standing admin and two unconfirmed revoked");
	epoch = fzn_revocation_current_epoch(&f.store, f.root, &cap, two);
	CHECK(epoch == 0u, "two admins who do not stand closed the epoch a standing admin votes in");
	CHECK(vote_in(&f, 5, &cap, 2, &h5, 1, epoch) == FZN_CHAIN_OK, "fixture: 5 votes as numbered");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 1u, "two standing admins, numbered by the store, did not revoke");
	(void)b6;
	(void)b57;
	(void)b58;
}

static void test_an_admin_grant_takes_confirmations(void)
{
	static fzn_revocation_admin_t admins[8];
	static fzn_revocation_confirm_t confirms[8];
	static struct fixture f;
	uint8_t b5[FZN_HOP_LEN], b6[FZN_HOP_LEN], b57[FZN_HOP_LEN], b58[FZN_HOP_LEN];
	uint8_t revoked[FZN_CHAIN_MAX_HOPS], bytes[FZN_ADMIN_CONFIRM_LEN];
	fzn_chain_hop_t h5, h6, via7[2], via8[2];
	fzn_cap_id_t cap, adm;

	capability_id(&cap, 0xc0);
	capability_id(&adm, 0xad);

	/* THE CONTROL: no table, and 5 -> 7 counts as granted. */
	fixture_init(&f);
	CHECK(fzn_revocation_store_set_quorum(&f.store, 2u, &adm, admins, 8u) == FZN_CHAIN_OK,
	      "set_quorum refused a sound request");
	mint_hop(&f, b5, &h5, 0, 5, &adm, 1000, FZN_NO_EXPIRY, 1);
	mint_hop(&f, b6, &h6, 0, 6, &adm, 1000, FZN_NO_EXPIRY, 0);
	mint_hop(&f, b57, &via7[1], 5, 7, &adm, 1000, FZN_NO_EXPIRY, 0);
	mint_hop(&f, b58, &via8[1], 5, 8, &adm, 1000, FZN_NO_EXPIRY, 0);
	via7[0] = h5;
	via8[0] = h5;
	CHECK(vote_on(&f, 6, &cap, 2, &h6, 1) == FZN_CHAIN_OK
	              && vote_on(&f, 7, &cap, 2, via7, 2) == FZN_CHAIN_OK,
	      "fixture: 6's and 7's votes");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 1u, "the control: with no confirmations kept, 7's vote did not count");

	/* WITH THE TABLE. */
	fixture_init(&f);
	CHECK(fzn_revocation_store_set_quorum(&f.store, 2u, &adm, admins, 8u) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_confirmations(&f.store, NULL, 8u, &HASH_OPS)
	                         == FZN_CHAIN_ERR_MALFORMED
	              && fzn_revocation_store_set_confirmations(&f.store, confirms, 8u, NULL)
	                         == FZN_CHAIN_ERR_MALFORMED
	              && fzn_revocation_store_set_confirmations(&f.store, confirms, 8u, &HASH_OPS)
	                         == FZN_CHAIN_OK,
	      "set_confirmations took a missing table or hash, or refused a sound one");
	CHECK(vote_on(&f, 6, &cap, 2, &h6, 1) == FZN_CHAIN_OK
	              && vote_on(&f, 7, &cap, 2, via7, 2) == FZN_CHAIN_OK,
	      "6's or 7's vote was refused");
	CHECK(fzn_revocation_store_set_confirmations(&f.store, confirms, 8u, &HASH_OPS)
	              == FZN_CHAIN_ERR_MALFORMED,
	      "confirmations were switched on over admins taken without their hop ids");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 0u, "an unconfirmed admin grant's vote counted");

	CHECK(confirm(&f, 5, b57, &h5, 1) == FZN_CHAIN_OK
	              && confirm(&f, 7, b57, via7, 2) == FZN_CHAIN_OK
	              && confirm(&f, 8, b57, via8, 2) == FZN_CHAIN_OK
	              && confirm(&f, 7, b58, via7, 2) == FZN_CHAIN_OK,
	      "fixture: 5's, 7's and 8's confirmations");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 0u,
	      "a grantor, the grantee, or two unconfirmed admins confirmed a grant into standing");

	CHECK(confirm(&f, 6, b57, &h6, 1) == FZN_CHAIN_OK, "6's confirmation was refused");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 1u, "7's grant, confirmed by 6, did not let its vote count");

	/* THE ROOT REVOKES 6's ADMIN GRANT, and 6's confirmation falls with it:
	 * 7 stands on nothing again. */
	{
		uint8_t six[FZN_PUBKEY_LEN];
		uint8_t rev[FZN_REVOCATION_LEN];
		fzn_revocation_record_t r;

		key(six, 6);
		issue_keys(&f, rev, &r, f.root, &adm, six);
		CHECK(fzn_revocation_admit(&f.store, fzn_revocation_offer_root(r), f.root, &f.sign,
		                           &HASH_OPS, NULL) == FZN_CHAIN_OK,
		      "fixture: the root's revocation of 6");
	}
	/* 5, root-granted, votes: with 6 out, 5 and 7 are the two -- so the
	 * answer turns on whether 7 still stands. */
	CHECK(vote_on(&f, 5, &cap, 2, &h5, 1) == FZN_CHAIN_OK, "fixture: 5's vote");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 0u, "a revoked admin's confirmation still held a grant up");

	/* k CHANGED IN PLACE, sec 418, keeps what the store holds -- set_quorum
	 * would clear the admins -- and 0 is refused. */
	CHECK(fzn_revocation_store_set_k(&f.store, 0u) == FZN_CHAIN_ERR_MALFORMED
	              && f.store.quorum == 2u,
	      "a k of 0 was taken");
	{
		size_t admins_before = f.store.admins_used, confirms_before = f.store.confirms_used;

		CHECK(fzn_revocation_store_set_k(&f.store, 3u) == FZN_CHAIN_OK && f.store.quorum == 3u
		              && admins_before > 0u && confirms_before > 0u
		              && f.store.admins_used == admins_before
		              && f.store.confirms_used == confirms_before,
		      "changing k lost the admins or confirmations held");
		(void)fzn_revocation_store_set_k(&f.store, 2u);
	}

	/* THE ROOT'S WORD ALONE stands 7, and 5 and 7 revoke. */
	CHECK(confirm(&f, 0, b57, NULL, 0) == FZN_CHAIN_OK, "the root's confirmation was refused");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 1u, "a root's confirmation alone did not stand 7");

	/* WHO MAY NOT CONFIRM, AND WHAT IS NOT A CONFIRMATION. */
	CHECK(confirm(&f, 9, b57, NULL, 0) == FZN_CHAIN_ERR_WRONG_ROOT,
	      "a key with no chain and no root confirmed");
	memset(bytes, 0, sizeof(bytes));
	CHECK(fzn_revocation_confirm_admit(&f.store, bytes, sizeof(bytes), NULL, 0, f.root,
	                                   &f.sign) == FZN_CHAIN_ERR_SHAPE,
	      "bytes that are not a confirmation were taken as one");
	CHECK(fzn_revocation_confirm_admit(&f.store, bytes, sizeof(bytes) - 1u, NULL, 0, f.root,
	                                   &f.sign) == FZN_CHAIN_ERR_SHAPE,
	      "a confirmation one byte short was taken");
}

/* A ROOT SET OF ONE MEMBER BESIDE THE PIN: seed 9, whose every act counts. */
static int member_nine(void *ctx, const uint8_t key_bytes[FZN_PUBKEY_LEN])
{
	uint8_t nine[FZN_PUBKEY_LEN];

	(void)ctx;
	key(nine, 9);
	return memcmp(key_bytes, nine, FZN_PUBKEY_LEN) == 0;
}

static int counts_nine(void *ctx, const uint8_t root[FZN_PUBKEY_LEN],
                       const uint8_t act[FZN_REVOCATION_ID_LEN])
{
	(void)act;
	return member_nine(ctx, root);
}

/* AN ADMIN CHAIN FROM A MEMBER ROOT, sec 416: 9 -> 5 for the admin
 * capability. Without the set, 5's vote on it is refused, since the chain
 * does not start at the pin (the control); with it, 5 is taken as an admin. */
static void test_an_admin_chain_from_a_member_root(void)
{
	static fzn_revocation_admin_t admins[4];
	static struct fixture f;
	static const fzn_root_ops_t SET = { member_nine, counts_nine, NULL, NULL };
	uint8_t hop_bytes[FZN_HOP_LEN];
	fzn_chain_hop_t hop;
	fzn_cap_id_t cap, adm;

	capability_id(&cap, 0xc0);
	capability_id(&adm, 0xad);
	fixture_init(&f);
	CHECK(fzn_revocation_store_set_quorum(&f.store, 2u, &adm, admins, 4u) == FZN_CHAIN_OK,
	      "set_quorum refused a sound request");
	mint_hop(&f, hop_bytes, &hop, 9, 5, &adm, 1000, FZN_NO_EXPIRY, 1);
	CHECK(vote_on(&f, 5, &cap, 2, &hop, 1) != FZN_CHAIN_OK && f.store.admins_used == 0u,
	      "the control: an admin chain from a key the pin does not name was taken");
	CHECK(fzn_revocation_store_set_roots(&f.store, &SET, &HASH_OPS) == FZN_CHAIN_OK
	              && vote_on(&f, 5, &cap, 2, &hop, 1) == FZN_CHAIN_OK
	              && f.store.admins_used == 1u,
	      "an admin chain from a member root was refused");
}

/* SEED 9 AS A MEMBER ROOT WHOSE ACTS COUNT WHILE `*ctx` IS 1: a removal whose
 * cut keeps none of them is the switch set to 0. sec 417. */
static int member_nine_while(void *ctx, const uint8_t key_bytes[FZN_PUBKEY_LEN])
{
	return member_nine(ctx, key_bytes);
}

/* With `*ctx` 2, removed at a cut that keeps exactly the act in `kept_act`. */
static uint8_t kept_act[FZN_REVOCATION_ID_LEN];

static int counts_nine_while(void *ctx, const uint8_t root[FZN_PUBKEY_LEN],
                             const uint8_t act[FZN_REVOCATION_ID_LEN])
{
	int mode = *(const int *)ctx;

	if (!member_nine(ctx, root))
		return 0;
	if (mode == 2)
		return memcmp(act, kept_act, sizeof(kept_act)) == 0;
	return mode;
}

/* AN ANCESTOR'S CHAIN FROM A MEMBER ROOT, and AN ADMIN'S FROM A REMOVED ONE.
 * 5 holds 9 -> 5, delegable, for the capability: refused without the set
 * (the control), admitted with it. Admin 6 holds 9 -> 6 for the admin
 * capability and revokes key 2 at k = 1: revoked while 9's grant counts, and
 * not once 9 is removed with nothing kept. */
static void test_member_root_chains_are_judged_by_the_set(void)
{
	static fzn_revocation_admin_t admins[4];
	static struct fixture f;
	static int nine_counts = 1;
	static const fzn_root_ops_t SET = { member_nine_while, counts_nine_while, &nine_counts, NULL };
	uint8_t b5[FZN_HOP_LEN], b6[FZN_HOP_LEN], revoked[FZN_CHAIN_MAX_HOPS];
	fzn_chain_hop_t h5, h6;
	fzn_cap_id_t cap, adm;

	capability_id(&cap, 0xc0);
	capability_id(&adm, 0xad);
	fixture_init(&f);
	mint_hop(&f, b5, &h5, 9, 5, &cap, 1000, FZN_NO_EXPIRY, 1);
	CHECK(vote_on(&f, 5, &cap, 2, &h5, 1) != FZN_CHAIN_OK && f.store.used == 0u,
	      "the control: an ancestor's chain from a key the pin does not name was taken");
	CHECK(fzn_revocation_store_set_roots(&f.store, &SET, &HASH_OPS) == FZN_CHAIN_OK
	              && vote_on(&f, 5, &cap, 2, &h5, 1) == FZN_CHAIN_OK,
	      "an ancestor's chain from a member root was refused");

	fixture_init(&f);
	nine_counts = 1;
	CHECK(fzn_revocation_store_set_quorum(&f.store, 1u, &adm, admins, 4u) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_roots(&f.store, &SET, &HASH_OPS) == FZN_CHAIN_OK,
	      "fixture: the store with the set");
	mint_hop(&f, b6, &h6, 9, 6, &adm, 1000, FZN_NO_EXPIRY, 1);
	CHECK(vote_on(&f, 6, &cap, 2, &h6, 1) == FZN_CHAIN_OK, "admin 6's vote was refused");
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 1u, "an admin of a standing member root did not revoke");
	nine_counts = 0;
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 0u, "an admin granted by a removed root, its grant cut, still revoked");
	/* REMOVED AT A CUT THAT KEEPS 9's GRANT OF 6: 6 still stands, which
	 * only the hash of that hop can say. */
	nine_counts = 2;
	stub_hash(NULL, kept_act, sizeof(kept_act), b6, FZN_HOP_LEN);
	judge(&f, &cap, revoked);
	CHECK(revoked[1] == 1u, "an admin whose grant its removed root's cut kept did not revoke");
	nine_counts = 1;
}

int main(void)
{
	test_layout_and_round_trip();
	test_a_reissue_is_a_different_record();
	test_a_withdrawal_is_its_own_object();
	test_a_reissue_over_a_live_revocation_advances_the_id();
	test_a_re_revocation_over_a_withdrawal_reads_the_whole_id();
	test_open_refuses_what_is_not_our_shape();
	test_a_withdrawal_restores_and_the_entry_remains();
	test_a_reissue_after_a_withdrawal();
	test_a_withdrawal_reaches_the_chain_walk();
	test_a_missed_round_heals_on_the_next_revocation();
	test_a_withdrawal_that_overtakes_its_revocation();
	test_a_withdrawal_naming_what_we_lack();
	test_one_hands_words_in_any_order();
	test_admits_a_signed_revocation();
	test_a_carrier_cannot_invent_one();
	test_hearing_it_twice_is_not_an_error();
	test_a_full_store_refuses_and_does_not_evict();
	test_a_full_store_moves_onto_room();
	test_a_full_store_refuses_a_withdrawal_for_a_new_pair();
	test_merge_keeps_going_past_a_bad_record();
	test_the_store_feeds_chain_verify_directly();
	test_one_roots_revocation_does_not_answer_for_another();
	test_a_comparison_reads_the_whole_field();
	test_forged_grantee_is_refused();
	test_forged_capability_is_refused();
	test_forged_issuer_is_refused();
	test_forged_issued_at_is_refused();
	test_signed_bytes_are_the_whole_body();
	test_bad_arguments();
	test_merge_bad_arguments();
	test_merge_reports_the_first_failure_not_the_last();
	test_merge_without_an_error_out();
	test_a_store_whose_fields_disagree_denies();
	test_every_guard_refuses_its_own_argument();
	test_a_corrupt_store_refuses_rather_than_swallowing();
	test_a_grantor_may_revoke_its_descendant();
	test_a_non_delegable_holder_may_not_revoke();
	test_the_chain_offered_must_be_the_issuers_own();
	test_the_issuer_comparison_reads_the_whole_key();
	test_admission_is_clock_blind();
	test_admission_is_revocation_blind_and_order_free();
	test_the_store_is_not_a_cache();
	test_a_chain_at_the_ceiling_cannot_revoke();
	test_a_forged_record_costs_one_verification();
	test_an_offer_that_names_a_chain_it_does_not_carry();
	test_a_batch_carries_each_issuers_own_chain();
	test_the_chain_walk_answers_its_own_guards();
	test_the_hop_ceiling_gates_a_walk_that_would_answer();
	test_a_repeated_grantor_is_entitled_from_its_first_hop();
	test_the_epoch_is_signed_where_the_table_says();
	test_an_undo_closes_its_epoch();
	test_an_epoch_far_ahead_counts_once();
	test_a_vote_retracted_before_quorum_still_counts();
	test_a_root_acts_alone();
	test_several_roots();
	test_a_device_removed_by_hand();
	test_the_cut_is_a_signed_field();
	test_a_revoked_keys_acts_stand_to_the_cut();
	test_a_reissue_is_news_to_a_cache();
	test_an_undo_before_its_vote_keeps_the_line();
	test_a_roots_undo_overrides_a_member_at_k_1();
	test_a_quorum_is_one_or_more();
	test_admins_past_thirty_two();
	test_k_of_n_revokes_and_latches();
	test_an_admin_is_named_by_its_chain();
	test_admins_that_revoke_each_other_both_fall();
	test_an_admin_grant_takes_confirmations();
	test_an_unstanding_admin_moves_no_epoch();
	test_an_admin_chain_from_a_member_root();
	test_member_root_chains_are_judged_by_the_set();
	test_the_links_form_holds_the_ceiling();
	test_k_of_n_is_order_free();
	test_the_suite_can_tell_pass_from_fail();

	test_the_operands_the_first_one_hides();
	test_soundness_is_public_and_agrees_with_the_guards();

#ifdef FZN_FLOG_ON
	test_a_full_revocation_store_says_it_can_never_learn_again();
	test_what_the_records_decide_is_said();
#endif

	printf("revocation_test: %d checks, %d failure(s)\n", checks, failures);
	return failures == 0 ? 0 : 1;
}
