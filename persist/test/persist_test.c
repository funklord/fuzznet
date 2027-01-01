/* Tests for persist/persist.c: the format, and what a restart must not lose.
 *
 * THE ASSERTIONS THAT MATTER ARE THE ONES ABOUT PROVENANCE AND ABOUT TAGS.
 * A round trip that returns the right key is the easy half; what a consumer
 * would actually be harmed by is an anchor that comes back with its source
 * changed -- a host claiming a user confirmed a key nobody confirmed -- or a
 * blob restored into the wrong slot and parsed as something else.
 */

#include "../persist.h"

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

static void check_at(int ok, int line, const char *fmt, ...) FZN_CHECK_PRINTF;

static void check_at(int ok, int line, const char *fmt, ...)
{
	va_list ap;

	checks++;
	if (ok)
		return;

	failures++;
	fprintf(stderr, "  FAIL persist_test.c:%d: ", line);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fprintf(stderr, "\n");
}

#define CHECK(cond, ...) check_at((cond) ? 1 : 0, __LINE__, __VA_ARGS__)
#define REQUIRE(cond, ...)                                   \
	do {                                                 \
		int require_ok = (cond) ? 1 : 0;             \
		check_at(require_ok, __LINE__, __VA_ARGS__); \
		if (!require_ok)                             \
			return;                              \
	} while (0)

static int stub_public(void *ctx, uint8_t out[FZN_AGREE_PUBLIC_LEN],
                       const uint8_t secret[FZN_AGREE_SECRET_LEN])
{
	unsigned i;

	(void)ctx;
	for (i = 0; i < FZN_AGREE_PUBLIC_LEN; i++)
		out[i] = (uint8_t)(secret[i] ^ 0x3cu);
	return 1;
}

static int stub_agree(void *ctx, uint8_t out[FZN_AGREE_SHARED_LEN],
                      const uint8_t secret[FZN_AGREE_SECRET_LEN],
                      const uint8_t peer[FZN_AGREE_PUBLIC_LEN])
{
	unsigned i;

	(void)ctx;
	for (i = 0; i < FZN_AGREE_SHARED_LEN; i++)
		out[i] = (uint8_t)(secret[i] ^ (peer[i] ^ 0x3cu));
	return 1;
}

static const fzn_agree_ops_t AGREE = { stub_public, stub_agree, NULL };

static void fill(uint8_t *p, size_t n, uint8_t seed)
{
	size_t i;

	for (i = 0; i < n; i++)
		p[i] = (uint8_t)(seed + (i * 7u));
}

/* ---- the cases -------------------------------------------------------- */

static void test_an_anchor_comes_back_with_its_provenance(void)
{
	fzn_trust_t adopted, pinned, back;
	uint8_t root[FZN_PUBKEY_LEN];
	uint8_t blob[FZN_PERSIST_MAX];
	size_t len = 0;

	fill(root, sizeof(root), 0x21);

	/* ADOPTED MUST COME BACK ADOPTED. A host that took a key on faith and
	 * restarted claiming its user had confirmed one has laundered its own
	 * provenance through a file -- the same thing `prekey/` refuses on
	 * rotation, by a different route. */
	fzn_trust_init(&adopted);
	REQUIRE(fzn_trust_adopt(&adopted, root, 7777u) == FZN_TRUST_OK, "adopt refused");
	REQUIRE(fzn_persist_trust_pack(&adopted, blob, sizeof(blob), &len) == FZN_PERSIST_OK,
	        "packing an adopted anchor refused");
	REQUIRE(fzn_persist_trust_open(blob, len, &back) == FZN_PERSIST_OK, "opening refused");
	REQUIRE(fzn_trust_root(&back) != NULL, "the restored anchor is empty");
	CHECK(memcmp(fzn_trust_root(&back), root, FZN_PUBKEY_LEN) == 0,
	      "the restored root is not the one stored");
	CHECK(fzn_trust_source_of(&back) == FZN_TRUST_ADOPTED,
	      "an adopted anchor came back claiming it was confirmed out of band");
	CHECK(fzn_trust_adopted_at(&back) == 7777u, "the adoption time did not survive");

	/* And confirmed must come back confirmed, which is the same property
	 * pointed the other way: a host must not forget that its user did
	 * check, or it will ask again and train them to click through. */
	fzn_trust_init(&pinned);
	REQUIRE(fzn_trust_pin(&pinned, root) == FZN_TRUST_OK, "pin refused");
	REQUIRE(fzn_persist_trust_pack(&pinned, blob, sizeof(blob), &len) == FZN_PERSIST_OK,
	        "packing a pinned anchor refused");
	REQUIRE(fzn_persist_trust_open(blob, len, &back) == FZN_PERSIST_OK, "opening refused");
	CHECK(fzn_trust_source_of(&back) == FZN_TRUST_PINNED,
	      "a confirmed anchor came back as merely adopted");

	/* AND A SELF-ROOT COMES BACK SELF-ROOTED, which is the same rule and
	 * the case where laundering costs the most: restored as PINNED it
	 * would look like a node an operator had already joined to an estate,
	 * and a pin is the one thing permitted to replace a self-root -- so
	 * the join path would close across a restart and nothing would open
	 * in its place. project.md sec 136. */
	fzn_trust_init(&pinned);
	REQUIRE(fzn_trust_self(&pinned, root) == FZN_TRUST_OK, "self refused");
	REQUIRE(fzn_persist_trust_pack(&pinned, blob, sizeof(blob), &len) == FZN_PERSIST_OK,
	        "packing a self-rooted anchor refused");
	REQUIRE(fzn_persist_trust_open(blob, len, &back) == FZN_PERSIST_OK, "opening refused");
	CHECK(fzn_trust_source_of(&back) == FZN_TRUST_SELF,
	      "a self-rooted anchor came back as something else");
	CHECK(fzn_trust_root(&back) != NULL
	              && memcmp(fzn_trust_root(&back), root, FZN_PUBKEY_LEN) == 0,
	      "a self-rooted anchor came back holding another key");
	/* AND NOT THE JOIN RULE, WHICH IS trust/'s AND NOT THIS MODULE'S.
	 * A `fzn_trust_pin` over the restored anchor was asserted here until
	 * 2026-09-06 and has been removed: it is permitted exactly when the
	 * source is SELF, so it re-tested the line above -- and because
	 * `make test` stops at the first failing suite and this one runs
	 * earlier, it FIRED FIRST and hid trust_test's own coverage of the
	 * same rule from `tool/sabotage.py`'s report. A test asserting another
	 * module's rule does not add coverage; it moves the credit.
	 * project.md sec 139. */
}

static void test_an_empty_anchor_is_not_stored(void)
{
	fzn_trust_t empty;
	uint8_t blob[FZN_PERSIST_MAX];
	size_t len = 0;

	fzn_trust_init(&empty);
	/* STORING "NO ANCHOR" IS WORSE THAN STORING NOTHING. A caller that
	 * saves an unanchored trust over a real one has destroyed the thing
	 * this module exists to keep, and the file would then restore
	 * cleanly -- an absence that parses. */
	CHECK(fzn_persist_trust_pack(&empty, blob, sizeof(blob), &len) == FZN_PERSIST_ERR_MALFORMED,
	      "an unanchored trust was packed, so a save can erase an anchor and succeed");
}

static void test_a_prekey_secret_survives_with_its_generation(void)
{
	fzn_agree_secret_t sk, back;
	uint8_t secret[FZN_AGREE_SECRET_LEN];
	uint8_t blob[FZN_PERSIST_MAX];
	size_t len = 0;

	fill(secret, sizeof(secret), 0x31);
	memset(&sk, 0, sizeof(sk));
	REQUIRE(fzn_agree_secret_install(&sk, &AGREE, secret) == FZN_AGREE_OK, "install refused");
	REQUIRE(fzn_agree_secret_install(&sk, &AGREE, secret) == FZN_AGREE_OK, "rotate refused");
	REQUIRE(fzn_agree_secret_generation(&sk) == 1u, "the fixture is not at generation 1");

	REQUIRE(fzn_persist_secret_pack(&sk, blob, sizeof(blob), &len) == FZN_PERSIST_OK,
	        "packing refused");
	REQUIRE(fzn_persist_secret_open(blob, len, &AGREE, &back) == FZN_PERSIST_OK,
	        "opening refused");

	REQUIRE(fzn_agree_secret_public(&back) != NULL, "the restored secret is not live");
	CHECK(memcmp(fzn_agree_secret_public(&back), fzn_agree_secret_public(&sk),
	             FZN_AGREE_PUBLIC_LEN) == 0,
	      "the public half re-derived to something else, so peers hold a stale key");
	/* THE GENERATION IS THE ONE A NAIVE RESTORE LOSES, because installing
	 * counts as a rotation. A host back at generation 0 publishes a record
	 * that looks older than the one its peers already hold. */
	CHECK(fzn_agree_secret_generation(&back) == 1u,
	      "the generation reset on restore, so a restarted host looks older than it is");
}

/* A REFUSED RESTORE LEAVES THE CALLER HOLDING WHAT IT HAD.
 *
 * `fzn_agree_secret_install` derives the public key before it destroys
 * anything, so a binding that refuses leaves the secret in place; agree.c
 * names the cost of breaking that as a host unable to decrypt its own queued
 * traffic. `fzn_persist_secret_open` used to `memset` the caller's struct
 * before calling it, which undid the guarantee from outside -- install was
 * careful on the way to refusing and the secret was already gone.
 *
 * It also made that one function disagree with itself: a null argument and a
 * header it does not recognise both leave `out` alone, and only the
 * binding's refusal cleared it. Two of three preserving is an accident, and
 * removing the clear failed no test, which is how `make sabotage` surfaced
 * it.
 *
 * THE REFUSAL IS DRIVEN WITH A NULL `agree`, which reaches install and is
 * turned into FZN_AGREE_ERR_OPS there -- `fzn_persist_secret_open` checks
 * `bytes` and `out` and deliberately does not check `agree`, so this is the
 * one refusal that happens INSIDE install rather than before it. That is the
 * path the guarantee is about; the two earlier refusals never touch `out` at
 * all and are covered by the guard sweep.
 *
 * The control is the copy comparison itself: `keep` is taken from a secret
 * that is live and at a known generation, so an implementation that wiped
 * `out` fails on the first differing byte rather than on a flag. */
static void test_a_refused_restore_keeps_the_secret_it_had(void)
{
	fzn_agree_secret_t sk, keep;
	uint8_t secret[FZN_AGREE_SECRET_LEN];
	uint8_t blob[FZN_PERSIST_MAX];
	size_t len = 0;

	fill(secret, sizeof(secret), 0x77);
	memset(&sk, 0, sizeof(sk));
	REQUIRE(fzn_agree_secret_install(&sk, &AGREE, secret) == FZN_AGREE_OK,
	        "the fixture's install refused");
	REQUIRE(fzn_persist_secret_pack(&sk, blob, sizeof(blob), &len) == FZN_PERSIST_OK,
	        "the fixture's pack refused");
	REQUIRE(fzn_agree_secret_public(&sk) != NULL,
	        "the fixture's secret is not live, so nothing below could be lost");
	keep = sk;

	/* A binding that cannot derive. The blob is good, so nothing before
	 * install can be what refuses. */
	CHECK(fzn_persist_secret_open(blob, len, NULL, &sk) == FZN_PERSIST_ERR_BACKEND,
	      "a restore with no binding was not refused");
	CHECK(memcmp(&sk, &keep, sizeof(sk)) == 0,
	      "a refused restore destroyed the secret the caller was holding");
	CHECK(fzn_agree_secret_public(&sk) != NULL,
	      "a refused restore left the caller's secret not live");

	/* AND THE SAME CALL WITH A WORKING BINDING MUST STILL RESTORE, or the
	 * assertion above is satisfied by an open that does nothing at all. */
	CHECK(fzn_persist_secret_open(blob, len, &AGREE, &sk) == FZN_PERSIST_OK,
	      "the same blob with a working binding was refused");
	CHECK(fzn_agree_secret_generation(&sk) == fzn_agree_secret_generation(&keep),
	      "the restore did not bring back the stored generation");
}

static void test_a_pinned_peer_and_a_chain_round_trip(void)
{
	fzn_prekey_peer_t peer, peer_back;
	fzn_ratchet_chain_t chain, chain_back;
	uint8_t root[FZN_PUBKEY_LEN], prekey[FZN_PREKEY_LEN], key[FZN_CHAIN_KEY_LEN];
	uint8_t blob[FZN_PERSIST_MAX];
	size_t len = 0;

	fill(root, sizeof(root), 0x41);
	fill(prekey, sizeof(prekey), 0x51);
	fill(key, sizeof(key), 0x61);

	fzn_prekey_peer_init(&peer);
	REQUIRE(fzn_trust_adopt(&peer.trust, root, 5u) == FZN_TRUST_OK, "adopt refused");
	memcpy(peer.prekey, prekey, FZN_PREKEY_LEN);
	peer.created_at = 1234u;

	REQUIRE(fzn_persist_peer_pack(&peer, blob, sizeof(blob), &len) == FZN_PERSIST_OK,
	        "packing a peer refused");
	REQUIRE(fzn_persist_peer_open(blob, len, &peer_back) == FZN_PERSIST_OK,
	        "opening a peer refused");
	REQUIRE(fzn_trust_root(&peer_back.trust) != NULL, "the peer came back unanchored");
	CHECK(memcmp(fzn_trust_root(&peer_back.trust), root, FZN_PUBKEY_LEN) == 0,
	      "the peer's anchor did not survive");
	CHECK(memcmp(peer_back.prekey, prekey, FZN_PREKEY_LEN) == 0,
	      "the peer's prekey did not survive");
	CHECK(peer_back.created_at == 1234u,
	      "the peer's timestamp did not survive, so a replayed older record would be "
	      "accepted as a rotation");

	fzn_ratchet_init(&chain, key, 99u);
	REQUIRE(fzn_persist_chain_pack(&chain, blob, sizeof(blob), &len) == FZN_PERSIST_OK,
	        "packing a chain refused");
	REQUIRE(fzn_persist_chain_open(blob, len, &chain_back) == FZN_PERSIST_OK,
	        "opening a chain refused");
	CHECK(memcmp(chain_back.key, key, FZN_CHAIN_KEY_LEN) == 0, "the chain key did not survive");
	CHECK(chain_back.seq == 99u,
	      "the chain position did not survive, which is a key reused or a message lost");
}

static void test_a_blob_does_not_open_as_another_kind(void)
{
	fzn_trust_t trust, trust_back;
	fzn_ratchet_chain_t chain, chain_back;
	uint8_t root[FZN_PUBKEY_LEN], key[FZN_CHAIN_KEY_LEN];
	uint8_t trust_blob[FZN_PERSIST_MAX], chain_blob[FZN_PERSIST_MAX];
	size_t tlen = 0, clen = 0;

	fill(root, sizeof(root), 0x71);
	fill(key, sizeof(key), 0x81);
	fzn_trust_init(&trust);
	REQUIRE(fzn_trust_adopt(&trust, root, 1u) == FZN_TRUST_OK, "adopt refused");
	fzn_ratchet_init(&chain, key, 0);
	REQUIRE(fzn_persist_trust_pack(&trust, trust_blob, sizeof(trust_blob), &tlen)
	                == FZN_PERSIST_OK, "packing refused");
	REQUIRE(fzn_persist_chain_pack(&chain, chain_blob, sizeof(chain_blob), &clen)
	                == FZN_PERSIST_OK, "packing refused");

	/* A BACKEND CAN RETURN THE WRONG ROW. It keys however it likes -- a
	 * filename, a table index, a column -- and a caller can ask the wrong
	 * slot. Neither must produce a trust anchor parsed out of a ratchet
	 * chain, which is `wire/bytes.h`'s object tag at a boundary where the
	 * bytes are ours on both sides. */
	CHECK(fzn_persist_trust_open(chain_blob, clen, &trust_back) != FZN_PERSIST_OK,
	      "a chain blob opened as a trust anchor");
	CHECK(fzn_persist_chain_open(trust_blob, tlen, &chain_back) != FZN_PERSIST_OK,
	      "a trust blob opened as a ratchet chain");

	/* AND THE PAIR WHERE THE TAG IS THE ONLY DIFFERENCE, which is the case
	 * the first draft of this test missed and a mutation found.
	 *
	 * The four blobs are 43, 42, 83 and 42 bytes: a SECRET and a CHAIN are
	 * the same length, because both are a 32-byte key and an 8-byte
	 * number. Every other cross-open above is caught by the length check
	 * before the tag is consulted -- so deleting the tag check failed
	 * nothing, and the guard looked redundant while being the only thing
	 * separating these two.
	 *
	 * Constructing the case where they would differ is the whole
	 * technique; a pair chosen to confirm the answer would have passed
	 * either way. */
	{
		fzn_agree_secret_t sk, sk_back;
		uint8_t secret[FZN_AGREE_SECRET_LEN];
		uint8_t secret_blob[FZN_PERSIST_MAX];
		size_t slen = 0;

		fill(secret, sizeof(secret), 0xa1);
		memset(&sk, 0, sizeof(sk));
		REQUIRE(fzn_agree_secret_install(&sk, &AGREE, secret) == FZN_AGREE_OK,
		        "install refused");
		REQUIRE(fzn_persist_secret_pack(&sk, secret_blob, sizeof(secret_blob), &slen)
		                == FZN_PERSIST_OK, "packing a secret refused");
		REQUIRE(slen == clen,
		        "a secret blob and a chain blob are no longer the same length, so "
		        "this case no longer isolates the tag -- find another pair");

		CHECK(fzn_persist_chain_open(secret_blob, slen, &chain_back) != FZN_PERSIST_OK,
		      "a prekey secret opened as a ratchet chain, so a backend returning the "
		      "wrong row would seed a session from the host's own long-term secret");
		CHECK(fzn_persist_secret_open(chain_blob, clen, &AGREE, &sk_back)
		              != FZN_PERSIST_OK,
		      "a ratchet chain opened as the host's prekey secret");
	}

	/* A version nobody wrote, and a length one byte off, are both
	 * refusals rather than things to repair -- half an anchor is worse
	 * than none, because it parses. */
	trust_blob[0] = (uint8_t)(FZN_PERSIST_VERSION + 1u);
	CHECK(fzn_persist_trust_open(trust_blob, tlen, &trust_back) == FZN_PERSIST_ERR_SHAPE,
	      "a blob from a future version was opened");
	trust_blob[0] = (uint8_t)FZN_PERSIST_VERSION;
	CHECK(fzn_persist_trust_open(trust_blob, tlen - 1u, &trust_back) == FZN_PERSIST_ERR_SHAPE,
	      "a blob one byte short was opened");
	CHECK(fzn_persist_trust_open(trust_blob, tlen + 1u, &trust_back) == FZN_PERSIST_ERR_SHAPE,
	      "a blob with a trailing byte was opened, so the length is not exact");
}

/* BYTES THAT ARE THE RIGHT SHAPE AND THE WRONG CONTENT.
 *
 * This is what `persist/` exists to refuse and what nothing had driven. Every
 * existing case here corrupts a blob's LENGTH or its TAG -- both caught before
 * the body is looked at. A blob whose header is perfect and whose body is
 * rubbish reaches further in, to `fzn_trust_pin` and `fzn_trust_adopt`, and
 * those refusals had never run: a stored anchor of all-zero bytes is not a
 * key anybody generated, and a `source` byte that names neither PINNED nor
 * ADOPTED is not a provenance at all.
 *
 * The header is explicit that the second is refused rather than defaulted --
 * quietly treating an unknown provenance as "adopted" would launder a pinned
 * anchor into an adopted one across a restart, which is the one direction
 * that must not happen. */
static void test_a_blob_with_the_right_shape_and_wrong_bytes_is_refused(void)
{
	fzn_trust_t trust, back;
	uint8_t root[FZN_PUBKEY_LEN];
	uint8_t blob[FZN_PERSIST_MAX];
	uint8_t broken[FZN_PERSIST_MAX];
	size_t len = 0, i;
	int found_source = 0;

	fill(root, sizeof(root), 0x63);
	fzn_trust_init(&trust);
	REQUIRE(fzn_trust_adopt(&trust, root, 7u) == FZN_TRUST_OK, "adopt refused");
	REQUIRE(fzn_persist_trust_pack(&trust, blob, sizeof(blob), &len) ==
	        FZN_PERSIST_OK, "packing refused");
	/* The control: unmodified, it opens. Without this every refusal below
	 * is satisfied by an opener that refuses everything. */
	REQUIRE(fzn_persist_trust_open(blob, len, &back) == FZN_PERSIST_OK,
	        "the control blob did not open");

	/* AN ALL-ZERO ROOT. The length and the tag are untouched, so this gets
	 * past both header checks and is refused by the trust layer beneath. */
	memcpy(broken, blob, len);
	for (i = 0; i + FZN_PUBKEY_LEN <= len; i++) {
		if (memcmp(broken + i, root, FZN_PUBKEY_LEN) == 0) {
			memset(broken + i, 0, FZN_PUBKEY_LEN);
			found_source = 1;
			break;
		}
	}
	REQUIRE(found_source, "the fixture could not find the root in the blob");
	CHECK(fzn_persist_trust_open(broken, len, &back) != FZN_PERSIST_OK,
	      "an anchor of all-zero bytes was restored as a key");

	/* A PROVENANCE THAT IS NONE OF THEM. Every byte value that is not one
	 * of the real sources, so this cannot pass by picking a lucky one --
	 * and it must be refused rather than defaulted, because defaulting is
	 * how a pinned anchor becomes an adopted one across a restart.
	 *
	 * The skip list is the ENUMERATORS rather than a written-out set of
	 * numbers, so a source added later is excluded here by being added
	 * there. FZN_TRUST_SELF arrived after this loop was written and was
	 * caught by it, which is the loop working. */
	for (i = 0; i < 256u; i++) {
		size_t at;

		if (i == (size_t)FZN_TRUST_PINNED || i == (size_t)FZN_TRUST_ADOPTED
		    || i == (size_t)FZN_TRUST_SELF)
			continue;
		memcpy(broken, blob, len);
		/* The source byte is whichever position holds the real one; find
		 * it by the value the pack just produced rather than by an
		 * offset this test would then be asserting twice. */
		for (at = 0; at < len; at++) {
			if (blob[at] == (uint8_t)FZN_TRUST_ADOPTED) {
				broken[at] = (uint8_t)i;
				break;
			}
		}
		REQUIRE(at < len, "the fixture could not find the source byte");
		if (fzn_persist_trust_open(broken, len, &back) == FZN_PERSIST_OK) {
			CHECK(0, "a source byte of %u was accepted as a provenance",
			      (unsigned)i);
			break;
		}
	}
	CHECK(1, "no unknown provenance byte was accepted");
}

/* A PEER BLOB OPENED AS SOMETHING ELSE, which the cross-open test above
 * covers for trust, chain and secret and not for peer -- an asymmetry in an
 * otherwise thorough test, and peer is the largest of the four so it is the
 * one whose length check hides the most. */
static void test_a_peer_blob_does_not_open_as_another_kind(void)
{
	fzn_prekey_peer_t peer, peer_back;
	fzn_trust_t trust_back;
	fzn_ratchet_chain_t chain_back;
	uint8_t blob[FZN_PERSIST_MAX], other[FZN_PERSIST_MAX];
	uint8_t root[FZN_PUBKEY_LEN], key[FZN_CHAIN_KEY_LEN];
	uint8_t prekey[FZN_PREKEY_LEN];
	fzn_ratchet_chain_t chain;
	fzn_prekey_peer_t bare;
	uint8_t scratch[FZN_PERSIST_MAX];
	size_t len = 0, olen = 0, blen = 0;

	fill(root, sizeof(root), 0x91);
	fill(key, sizeof(key), 0x92);
	fill(prekey, sizeof(prekey), 0x93);
	fzn_ratchet_init(&chain, key, 0);

	/* A PEER WHOSE TRUST WAS NEVER ANCHORED CANNOT BE PACKED, which is a
	 * refusal in its own right and one nothing drove -- found by writing
	 * this test with a zeroed peer and having it refused. A peer is its
	 * anchor plus a prekey; storing one without the anchor would put a
	 * prekey on disk with nothing saying whose it is. */
	fzn_prekey_peer_init(&bare);
	CHECK(fzn_persist_peer_pack(&bare, scratch, sizeof(scratch), &blen) !=
	      FZN_PERSIST_OK,
	      "a peer with no anchor was packed");

	fzn_prekey_peer_init(&peer);
	REQUIRE(fzn_trust_adopt(&peer.trust, root, 9u) == FZN_TRUST_OK,
	        "adopt refused");
	memcpy(peer.prekey, prekey, FZN_PREKEY_LEN);
	peer.created_at = 4321u;

	REQUIRE(fzn_persist_peer_pack(&peer, blob, sizeof(blob), &len) ==
	        FZN_PERSIST_OK, "packing a peer refused");
	REQUIRE(fzn_persist_chain_pack(&chain, other, sizeof(other), &olen) ==
	        FZN_PERSIST_OK, "packing a chain refused");

	CHECK(fzn_persist_peer_open(other, olen, &peer_back) != FZN_PERSIST_OK,
	      "a chain blob opened as a peer");
	CHECK(fzn_persist_trust_open(blob, len, &trust_back) != FZN_PERSIST_OK,
	      "a peer blob opened as a trust anchor");
	CHECK(fzn_persist_chain_open(blob, len, &chain_back) != FZN_PERSIST_OK,
	      "a peer blob opened as a ratchet chain");
	/* The control, so the three refusals above are not an opener that
	 * refuses everything. */
	CHECK(fzn_persist_peer_open(blob, len, &peer_back) == FZN_PERSIST_OK,
	      "a peer blob did not open as a peer");
}

static void test_every_guard_refuses_its_own_argument(void)
{
	fzn_trust_t t;
	uint8_t blob[FZN_PERSIST_MAX];
	size_t len = 0;
	uint8_t root[FZN_PUBKEY_LEN];

	fill(root, sizeof(root), 0x91);
	fzn_trust_init(&t);
	REQUIRE(fzn_trust_adopt(&t, root, 1u) == FZN_TRUST_OK, "adopt refused");

	CHECK(fzn_persist_trust_pack(NULL, blob, sizeof(blob), &len) == FZN_PERSIST_ERR_MALFORMED,
	      "null trust");
	CHECK(fzn_persist_trust_pack(&t, NULL, sizeof(blob), &len) == FZN_PERSIST_ERR_MALFORMED,
	      "null out");
	/* A buffer too small is the caller's bug and is refused BEFORE
	 * anything is written, so a short buffer cannot be left half filled. */
	CHECK(fzn_persist_trust_pack(&t, blob, 4u, &len) == FZN_PERSIST_ERR_MALFORMED,
	      "a buffer too small was written into");
	CHECK(fzn_persist_trust_open(NULL, 8u, &t) == FZN_PERSIST_ERR_MALFORMED, "null bytes");

	/*
	 * EVERY OPERAND OF EVERY GUARD, not the first one of each.
	 *
	 * These are conjunctions -- `if (!trust || !out || !len)` -- and a
	 * suite that fails the first operand never evaluates the rest, so
	 * `make coverage` reported them as never taken both ways while the
	 * guard above them looked tested. project.md sec 88 measured what the
	 * unreached ones are worth in `provision/`: removing any of the three
	 * there is a SIGSEGV, because the second operand is what stands
	 * between a partially initialised caller and a null dereference.
	 *
	 * The same holds here in the ordinary way -- a null `len` is written
	 * through, a null `out` is written into -- so these assert that a
	 * caller who filled a struct in two steps and got interrupted is
	 * REFUSED rather than crashing the process that persists their keys.
	 */
	CHECK(fzn_persist_trust_pack(&t, blob, sizeof(blob), NULL) == FZN_PERSIST_ERR_MALFORMED,
	      "trust_pack accepted a null length");
	CHECK(fzn_persist_trust_open(blob, 8u, NULL) == FZN_PERSIST_ERR_MALFORMED,
	      "trust_open accepted a null out");

	{
		fzn_agree_secret_t sk;
		fzn_prekey_peer_t peer;
		fzn_ratchet_chain_t chain;
		uint8_t secret[FZN_AGREE_SECRET_LEN];

		fill(secret, sizeof(secret), 0x5c);
		REQUIRE(fzn_agree_secret_install(&sk, &AGREE, secret) == FZN_AGREE_OK,
		        "the guard fixture's secret would not install");
		fzn_prekey_peer_init(&peer);
		memset(&chain, 0, sizeof(chain));

		CHECK(fzn_persist_secret_pack(NULL, blob, sizeof(blob), &len)
		              == FZN_PERSIST_ERR_MALFORMED, "secret_pack accepted a null secret");
		CHECK(fzn_persist_secret_pack(&sk, NULL, sizeof(blob), &len)
		              == FZN_PERSIST_ERR_MALFORMED, "secret_pack accepted a null out");
		CHECK(fzn_persist_secret_pack(&sk, blob, sizeof(blob), NULL)
		              == FZN_PERSIST_ERR_MALFORMED, "secret_pack accepted a null length");
		CHECK(fzn_persist_secret_open(NULL, 8u, &AGREE, &sk)
		              == FZN_PERSIST_ERR_MALFORMED, "secret_open accepted null bytes");
		CHECK(fzn_persist_secret_open(blob, 8u, &AGREE, NULL)
		              == FZN_PERSIST_ERR_MALFORMED, "secret_open accepted a null out");

		/* A SECRET WITH NO PUBLIC HALF, which is a wiped one -- the
		 * state after a rotation. Packing it would store an anchor
		 * nothing can agree with, and restoring that is
		 * indistinguishable from restoring a working key until the
		 * first session fails. */
		{
			fzn_agree_secret_t wiped = sk;

			fzn_agree_secret_wipe(&wiped);
			CHECK(fzn_agree_secret_public(&wiped) == NULL,
			      "a wiped secret still offers a public key, so the case below "
			      "is not the case it says");
			CHECK(fzn_persist_secret_pack(&wiped, blob, sizeof(blob), &len)
			              == FZN_PERSIST_ERR_MALFORMED,
			      "a secret with no public half was packed, and restoring it "
			      "gives a key nothing can agree with");
		}

		CHECK(fzn_persist_peer_pack(NULL, blob, sizeof(blob), &len)
		              == FZN_PERSIST_ERR_MALFORMED, "peer_pack accepted a null peer");
		CHECK(fzn_persist_peer_pack(&peer, NULL, sizeof(blob), &len)
		              == FZN_PERSIST_ERR_MALFORMED, "peer_pack accepted a null out");
		CHECK(fzn_persist_peer_pack(&peer, blob, sizeof(blob), NULL)
		              == FZN_PERSIST_ERR_MALFORMED, "peer_pack accepted a null length");
		CHECK(fzn_persist_peer_open(NULL, 8u, &peer) == FZN_PERSIST_ERR_MALFORMED,
		      "peer_open accepted null bytes");
		CHECK(fzn_persist_peer_open(blob, 8u, NULL) == FZN_PERSIST_ERR_MALFORMED,
		      "peer_open accepted a null out");

		CHECK(fzn_persist_chain_pack(NULL, blob, sizeof(blob), &len)
		              == FZN_PERSIST_ERR_MALFORMED, "chain_pack accepted a null chain");
		CHECK(fzn_persist_chain_pack(&chain, NULL, sizeof(blob), &len)
		              == FZN_PERSIST_ERR_MALFORMED, "chain_pack accepted a null out");
		CHECK(fzn_persist_chain_pack(&chain, blob, sizeof(blob), NULL)
		              == FZN_PERSIST_ERR_MALFORMED, "chain_pack accepted a null length");
		CHECK(fzn_persist_chain_open(NULL, 8u, &chain) == FZN_PERSIST_ERR_MALFORMED,
		      "chain_open accepted null bytes");
		CHECK(fzn_persist_chain_open(blob, 8u, NULL) == FZN_PERSIST_ERR_MALFORMED,
		      "chain_open accepted a null out");

		/* AND A BUFFER TOO SMALL AT EACH PACK, which is the other
		 * branch coverage named: `head_write` refusing propagates out
		 * rather than being swallowed, so a caller with a short buffer
		 * is told rather than handed a truncated blob. */
		CHECK(fzn_persist_secret_pack(&sk, blob, 4u, &len) == FZN_PERSIST_ERR_MALFORMED,
		      "secret_pack wrote into a buffer too small");
		CHECK(fzn_persist_peer_pack(&peer, blob, 4u, &len) == FZN_PERSIST_ERR_MALFORMED,
		      "peer_pack wrote into a buffer too small");
		CHECK(fzn_persist_chain_pack(&chain, blob, 4u, &len) == FZN_PERSIST_ERR_MALFORMED,
		      "chain_pack wrote into a buffer too small");
	}

	/*
	 * A STORED ANCHOR OF ZEROES, which is the last pair of branches
	 * coverage named here and is a real corruption rather than a
	 * contrivance: a truncated write, a wiped region, a filesystem that
	 * returned a hole. The bytes come back the right length and the right
	 * shape, and the anchor in them is nothing.
	 *
	 * `trust.h` refuses an all-zero root because "an absent key must not
	 * read as a key of zeroes", and this is the path by which a FILE can
	 * present one. Restoring it would give a peer an anchor that
	 * authenticates nothing while looking anchored, which is worse than
	 * refusing to start.
	 *
	 * The root is found in the blob by its own bytes rather than at a
	 * named offset, so this does not depend on a layout the header keeps
	 * to itself.
	 */
	{
		uint8_t stored[FZN_PERSIST_MAX];
		fzn_prekey_peer_t peer, back;
		uint8_t prekey[FZN_PREKEY_LEN];
		size_t plen = 0;
		size_t i;
		int zeroed = 0;

		/* A pinned trust, zeroed where its root sits. */
		REQUIRE(fzn_persist_trust_pack(&t, stored, sizeof(stored), &plen)
		                == FZN_PERSIST_OK,
		        "the corruption fixture would not pack");
		for (i = 0; i + FZN_PUBKEY_LEN <= plen; i++) {
			if (memcmp(stored + i, root, FZN_PUBKEY_LEN) == 0) {
				memset(stored + i, 0, FZN_PUBKEY_LEN);
				zeroed = 1;
				break;
			}
		}
		REQUIRE(zeroed, "the root was not found in the blob, so nothing was corrupted");
		CHECK(fzn_persist_trust_open(stored, plen, &t) == FZN_PERSIST_ERR_SHAPE,
		      "a stored anchor of zeroes was restored as an anchor");

		/* And the same corruption inside a PEER, where the refusal has
		 * to travel out through the nested open rather than being
		 * swallowed by it. */
		fill(prekey, sizeof(prekey), 0x52);
		fzn_prekey_peer_init(&peer);
		REQUIRE(fzn_trust_adopt(&peer.trust, root, 7u) == FZN_TRUST_OK,
		        "the peer fixture would not adopt");
		memcpy(peer.prekey, prekey, FZN_PREKEY_LEN);
		peer.created_at = 99u;
		REQUIRE(fzn_persist_peer_pack(&peer, stored, sizeof(stored), &plen)
		                == FZN_PERSIST_OK,
		        "the peer corruption fixture would not pack");
		zeroed = 0;
		for (i = 0; i + FZN_PUBKEY_LEN <= plen; i++) {
			if (memcmp(stored + i, root, FZN_PUBKEY_LEN) == 0) {
				memset(stored + i, 0, FZN_PUBKEY_LEN);
				zeroed = 1;
				break;
			}
		}
		REQUIRE(zeroed, "the peer's root was not found, so nothing was corrupted");
		CHECK(fzn_persist_peer_open(stored, plen, &back) == FZN_PERSIST_ERR_SHAPE,
		      "a peer whose stored anchor is zeroes was restored, and the nested "
		      "refusal was swallowed on the way out");

		/* AND THE PINNED PATH, which is a different line and a
		 * different rule. `fzn_persist_trust_open` restores provenance
		 * as it was stored -- pinned comes back pinned -- so the two
		 * sources take separate branches, and the case above exercised
		 * only the adopted one. A corrupted PINNED anchor is the worse
		 * of the two to restore: pinned means "authenticated by
		 * whatever put it there", so a caller shown zeroes under that
		 * label is being told the strongest thing this library says
		 * about a key. */
		{
			fzn_trust_t pinned;

			fzn_trust_init(&pinned);
			REQUIRE(fzn_trust_pin(&pinned, root) == FZN_TRUST_OK,
			        "the pinned fixture would not pin");
			REQUIRE(fzn_persist_trust_pack(&pinned, stored, sizeof(stored), &plen)
			                == FZN_PERSIST_OK,
			        "the pinned fixture would not pack");
			zeroed = 0;
			for (i = 0; i + FZN_PUBKEY_LEN <= plen; i++) {
				if (memcmp(stored + i, root, FZN_PUBKEY_LEN) == 0) {
					memset(stored + i, 0, FZN_PUBKEY_LEN);
					zeroed = 1;
					break;
				}
			}
			REQUIRE(zeroed, "the pinned root was not found, so nothing was corrupted");
			CHECK(fzn_persist_trust_open(stored, plen, &pinned)
			              == FZN_PERSIST_ERR_SHAPE,
			      "a stored PINNED anchor of zeroes was restored as a pin");
		}
	}

	CHECK(strcmp(fzn_persist_err_str(FZN_PERSIST_OK), "ok") == 0, "ok does not render");
	/* EVERY NAMED CODE, not two of six. These four are produced constantly
	 * as return values and never once fed back to the renderer, so the
	 * enum and its string table could drift apart silently -- the reader
	 * of a log line being the first to find out. */
	CHECK(strcmp(fzn_persist_err_str(FZN_PERSIST_ERR_MALFORMED), "unknown") != 0,
	      "MALFORMED does not render");
	CHECK(strcmp(fzn_persist_err_str(FZN_PERSIST_ERR_SHAPE), "unknown") != 0,
	      "SHAPE does not render");
	CHECK(strcmp(fzn_persist_err_str(FZN_PERSIST_ERR_BACKEND), "unknown") != 0,
	      "BACKEND does not render");
	CHECK(strcmp(fzn_persist_err_str(FZN_PERSIST_ERR_ABSENT), "unknown") != 0,
	      "ABSENT does not render");
	CHECK(strcmp(fzn_persist_err_str((fzn_persist_err_t)66), "unknown") == 0,
	      "a value that is not an enumerator does not render as unknown");
}

static void test_the_suite_can_tell_pass_from_fail(void)
{
	int before = failures;

	check_at(0, __LINE__, "deliberate");
	CHECK(failures == before + 1, "a failing check did not count");
	failures = before;
	checks -= 1;
}

/* THE IDENTITY SEED, sec 375. The seed is the host, so the properties are the
 * ones whose failure would silently make it somebody else. */
static void test_an_identity_seed_round_trips_and_zero_is_refused(void)
{
	uint8_t seed[FZN_SIGN_SEED_LEN], back[FZN_SIGN_SEED_LEN], keep[FZN_SIGN_SEED_LEN];
	uint8_t zero[FZN_SIGN_SEED_LEN];
	uint8_t blob[FZN_PERSIST_MAX], forged[FZN_PERSIST_MAX];
	size_t len = 0, zlen = 0;

	fill(seed, sizeof(seed), 0x5a);
	REQUIRE(fzn_persist_identity_pack(seed, blob, sizeof(blob), &len) == FZN_PERSIST_OK,
	        "an identity seed would not pack");
	CHECK(len == 2u + FZN_SIGN_SEED_LEN, "the identity blob is not head plus seed");
	memset(back, 0, sizeof(back));
	CHECK(fzn_persist_identity_open(blob, len, back) == FZN_PERSIST_OK,
	      "a packed identity seed would not open");
	CHECK(memcmp(back, seed, sizeof(seed)) == 0, "the seed did not survive");

	/* A ZERO SEED IS A KEY EVERYBODY HOLDS, refused on the way in and on
	 * the way out. The second blob is built by hand because pack will not
	 * make one, which is the first half working. */
	memset(zero, 0, sizeof(zero));
	CHECK(fzn_persist_identity_pack(zero, forged, sizeof(forged), &zlen)
	              == FZN_PERSIST_ERR_MALFORMED,
	      "an all-zero seed was packed");
	memcpy(forged, blob, len);
	memset(forged + 2u, 0, FZN_SIGN_SEED_LEN);
	memcpy(keep, back, sizeof(keep));
	CHECK(fzn_persist_identity_open(forged, len, back) == FZN_PERSIST_ERR_SHAPE,
	      "a stored all-zero seed opened, so a truncated file restores as a key "
	      "anybody can sign with");
	CHECK(memcmp(back, keep, sizeof(back)) == 0, "a refused open wrote the caller's seed");

	/* ONE NONZERO BYTE IS A SEED, so the refusal is of zero and not of
	 * "mostly zero" -- the comparison must not be a prefix. */
	forged[2u + FZN_SIGN_SEED_LEN - 1u] = 0x01;
	CHECK(fzn_persist_identity_open(forged, len, back) == FZN_PERSIST_OK,
	      "a seed whose only nonzero byte is its last was refused as zero");

	/* THE TAG, WHICH ONLY THIS CASE REACHES. No other blob is 34 bytes, so
	 * every cross-kind open is refused by length before the tag is read. */
	memcpy(forged, blob, len);
	forged[1] = 2u; /* BLOB_SECRET */
	CHECK(fzn_persist_identity_open(forged, len, back) == FZN_PERSIST_ERR_SHAPE,
	      "a 34-byte blob tagged as another kind opened as an identity");
	CHECK(fzn_persist_identity_open(blob, len - 1u, back) == FZN_PERSIST_ERR_SHAPE,
	      "a short identity blob opened");
	CHECK(fzn_persist_identity_open(NULL, len, back) == FZN_PERSIST_ERR_MALFORMED
	              && fzn_persist_identity_open(blob, len, NULL) == FZN_PERSIST_ERR_MALFORMED
	              && fzn_persist_identity_pack(NULL, blob, sizeof(blob), &len)
	                         == FZN_PERSIST_ERR_MALFORMED
	              && fzn_persist_identity_pack(seed, blob, 33u, &len)
	                         == FZN_PERSIST_ERR_MALFORMED,
	      "an identity guard let a null or an undersized buffer through");
}

/* ---- the route, sec 392 ------------------------------------------------ */

/* A backend that only counts which slots reached it. */
/* Past every slot persist.h names, so a counted slot never shares a cell with
 * another: at 16 cells and `slot & 15`, slot 16 counted into slot 0's. */
#define COUNTED_SLOTS FZN_PERSIST_SLOT_END

struct counting {
	unsigned calls[COUNTED_SLOTS];
	int has_optional;
};

static int count_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                      size_t cap, size_t *len)
{
	(void)subject; (void)out; (void)cap; (void)len;
	((struct counting *)ctx)->calls[slot < COUNTED_SLOTS ? slot : COUNTED_SLOTS - 1u]++;
	return 1;
}

static int count_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                      const uint8_t *bytes, size_t len)
{
	(void)subject; (void)bytes; (void)len;
	((struct counting *)ctx)->calls[slot < COUNTED_SLOTS ? slot : COUNTED_SLOTS - 1u]++;
	return 1;
}

static int count_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max,
                      size_t *count)
{
	(void)out; (void)max;
	((struct counting *)ctx)->calls[slot < COUNTED_SLOTS ? slot : COUNTED_SLOTS - 1u]++;
	*count = 0;
	return 1;
}

/* WHAT KEEPS AN ATTACKER OUT GOES TO THE CORE BACKEND, EVERYTHING ELSE TO
 * THE STORE. The holder's rule (sec 389, 7b), checked slot by slot with the
 * list written out here rather than read from the code under test: two
 * witnesses, not one. */
static void test_the_route_sends_each_slot_where_the_rule_says(void)
{
	static const fzn_persist_slot_t CORE[] = {
		FZN_PERSIST_TRUST, FZN_PERSIST_OWN_PREKEY, FZN_PERSIST_PEER,
		FZN_PERSIST_SEND_CHAIN, FZN_PERSIST_RECV_CHAIN, FZN_PERSIST_OWN_IDENTITY,
		FZN_PERSIST_ISSUED_REVOCATION,
		FZN_PERSIST_VOTE, FZN_PERSIST_VOTE_KEPT, FZN_PERSIST_ROOT_CHANGE,
		FZN_PERSIST_OWN_ROOT, FZN_PERSIST_ADMIN_CONFIRM, FZN_PERSIST_OWN_ADMIN,
		FZN_PERSIST_NOTE_SHARE, FZN_PERSIST_ROSTER,
		FZN_PERSIST_FILE_SHARE, FZN_PERSIST_SUCCESSION, FZN_PERSIST_NOTE_PURGED,
		FZN_PERSIST_NOTE_WRAP, FZN_PERSIST_CONVERSATION_KEY, FZN_PERSIST_SETTING,
		FZN_PERSIST_GRANT, FZN_PERSIST_JOURNAL_SPINE, FZN_PERSIST_JOURNAL_BASE,
		FZN_PERSIST_SIBLING_PREKEY, FZN_PERSIST_CONTACT_DEVICE, FZN_PERSIST_GROUP_ACT,
		FZN_PERSIST_GROUP, FZN_PERSIST_GROUP_EPOCH, FZN_PERSIST_STREAM_GRANT,
		FZN_PERSIST_FILE_REF, FZN_PERSIST_ROOT_AT, FZN_PERSIST_CONTACT_REVOCATION,
		FZN_PERSIST_CONTACT_ESTATE, FZN_PERSIST_HOST_UNLINKED, FZN_PERSIST_LOST,
		FZN_PERSIST_DOOR, FZN_PERSIST_TRUSTED, FZN_PERSIST_CONTACT_HEARD,
	};
	static const fzn_persist_slot_t BULK[] = { FZN_PERSIST_NODE_PEER,
		                                   FZN_PERSIST_PAIRED_NODE, FZN_PERSIST_NOTE,
		                                   FZN_PERSIST_NOTE_PURGE,
		                                   FZN_PERSIST_NOTE_PURGE_HOSTS,
		                                   FZN_PERSIST_NOTE_PARTNER, FZN_PERSIST_CONTACT,
		                                   FZN_PERSIST_SHARED_NOTE,
		                                   FZN_PERSIST_RECEIVED_SHARE,
		                                   FZN_PERSIST_LOG_RULE,
		                                   FZN_PERSIST_ADMIN_RETENTION,
		                                   FZN_PERSIST_OP_BYTES,
		                                   FZN_PERSIST_MESSAGE_STATE,
		                                   FZN_PERSIST_MESSAGE_INDEX,
		                                   FZN_PERSIST_MESSAGE_LINE, FZN_PERSIST_BUCKET,
		                                   FZN_PERSIST_BUCKET_IDS,
		                                   FZN_PERSIST_BUCKET_ITEM,
		                                   FZN_PERSIST_NOTE_HISTORY,
		                                   FZN_PERSIST_HOST_HEARD, FZN_PERSIST_DRAFT,
		                                   FZN_PERSIST_VISITED, FZN_PERSIST_POWER,
		                                   FZN_PERSIST_RING_REFUSED, FZN_PERSIST_LAST_WAY, FZN_PERSIST_NOTE_ASKED,
		                                   FZN_PERSIST_PERSON_PICTURE, FZN_PERSIST_GROUP_PICTURE, FZN_PERSIST_PERSON_NAME,
		                                   FZN_PERSIST_GROUP_CODE, FZN_PERSIST_GROUP_JOIN, FZN_PERSIST_CONTACT_MEET,
		                                   FZN_PERSIST_LINE_FROM, FZN_PERSIST_RULE_LOAD,
		                                   FZN_PERSIST_MESSAGE_LETGO,
		                                   FZN_PERSIST_MESSAGE_SLIP,
		                                   FZN_PERSIST_ROUTING,
		                                   FZN_PERSIST_CONTACT_REQUEST,
		                                   FZN_PERSIST_CONTACT_ASKED,
		                                   FZN_PERSIST_GROUP_LABEL,
		                                   FZN_PERSIST_GROUP_LINE,
		                                   FZN_PERSIST_GROUP_LINE_HEAD,
		                                   FZN_PERSIST_GROUP_LINE_SENDER,
		                                   FZN_PERSIST_STREAM_RECORD,
		                                   FZN_PERSIST_STREAM_HEAD,
		                                   FZN_PERSIST_FILE_HOLD,
		                                   FZN_PERSIST_ATTACHMENT,
		                                   FZN_PERSIST_CONTACT_REFUSED,
		                                   FZN_PERSIST_STAGE,
		                                   FZN_PERSIST_GROUP_LINE_WATER,
		                                   FZN_PERSIST_GROUP_LOST };
	struct counting core, bulk;
	fzn_persist_ops_t core_ops = { count_load, count_save, count_list, NULL, &core, NULL, NULL };
	fzn_persist_ops_t bulk_ops = { count_load, count_save, NULL, NULL, &bulk, NULL, NULL };
	fzn_persist_route_t route = { &core_ops, &bulk_ops };
	fzn_persist_ops_t ops;
	uint8_t subject[FZN_PUBKEY_LEN] = { 0 }, buf[4];
	size_t i, len = 0, n = 0;

	memset(&core, 0, sizeof(core));
	memset(&bulk, 0, sizeof(bulk));
	fzn_persist_route_ops(&route, &ops);
	for (i = 0; i < sizeof(CORE) / sizeof(CORE[0]); i++) {
		CHECK(fzn_persist_slot_is_core(CORE[i]), "slot %u is not core", (unsigned)CORE[i]);
		CHECK(ops.save(ops.ctx, CORE[i], subject, buf, 1) && core.calls[CORE[i]] == 1u
		              && bulk.calls[CORE[i]] == 0u,
		      "slot %u was not saved to the core backend", (unsigned)CORE[i]);
	}
	for (i = 0; i < sizeof(BULK) / sizeof(BULK[0]); i++) {
		CHECK(!fzn_persist_slot_is_core(BULK[i]), "slot %u is core", (unsigned)BULK[i]);
		CHECK(ops.load(ops.ctx, BULK[i], subject, buf, sizeof(buf), &len)
		              && bulk.calls[BULK[i]] == 1u && core.calls[BULK[i]] == 0u,
		      "slot %u was not loaded from the store backend", (unsigned)BULK[i]);
	}
	/* THE BOUND A WALK OF EVERY SLOT STOPS AT is one past the highest slot
	 * the two lists name, so a slot added to either moves it or fails. */
	{
		unsigned top = 0;

		for (i = 0; i < sizeof(CORE) / sizeof(CORE[0]); i++)
			top = (unsigned)CORE[i] > top ? (unsigned)CORE[i] : top;
		for (i = 0; i < sizeof(BULK) / sizeof(BULK[0]); i++)
			top = (unsigned)BULK[i] > top ? (unsigned)BULK[i] : top;
		CHECK(top + 1u == FZN_PERSIST_SLOT_END, "FZN_PERSIST_SLOT_END is %u, not one past %u",
		      (unsigned)FZN_PERSIST_SLOT_END, top);
	}
	/* WHOLE-HOST SLOTS are the five a host holds one of, under no subject. */
	{
		unsigned s, whole = 0;

		for (s = 1u; s < FZN_PERSIST_SLOT_END; s++)
			whole += (unsigned)fzn_persist_slot_whole_host((fzn_persist_slot_t)s);
		CHECK(whole == 5u && fzn_persist_slot_whole_host(FZN_PERSIST_TRUST)
		              && fzn_persist_slot_whole_host(FZN_PERSIST_OWN_ADMIN)
		              && !fzn_persist_slot_whole_host(FZN_PERSIST_CONTACT),
		      "%u whole-host slots, not the five", whole);
	}
	/* A SLOT NOBODY DECIDED ABOUT IS CORE: the guarded place. One past the
	 * end, which no list can name: two below the end was asked before, and
	 * once the end moved past slots 66 and 67, bulk, that was one of them
	 * (sec 795). */
	CHECK(fzn_persist_slot_is_core((fzn_persist_slot_t)(COUNTED_SLOTS + 1u)),
	      "a slot the rule does not name was sent somewhere less guarded");
	/* AN OPTIONAL OPERATION THE ROUTED-TO BACKEND LACKS ANSWERS 0, as that
	 * backend would alone -- it does not fall through to the other one. */
	CHECK(ops.list(ops.ctx, FZN_PERSIST_TRUST, buf, 0, &n) == 1,
	      "list did not reach the core backend that has it");
	CHECK(ops.list(ops.ctx, FZN_PERSIST_NODE_PEER, buf, 0, &n) == 0
	              && core.calls[FZN_PERSIST_NODE_PEER] == 0u,
	      "list for a store slot fell through to the core backend");
	CHECK(ops.remove(ops.ctx, FZN_PERSIST_TRUST, subject) == 0,
	      "remove answered for a backend that cannot remove");
}

int main(void)
{
	test_an_anchor_comes_back_with_its_provenance();
	test_an_empty_anchor_is_not_stored();
	test_a_prekey_secret_survives_with_its_generation();
	test_a_refused_restore_keeps_the_secret_it_had();
	test_a_pinned_peer_and_a_chain_round_trip();
	test_a_blob_does_not_open_as_another_kind();
	test_a_peer_blob_does_not_open_as_another_kind();
	test_an_identity_seed_round_trips_and_zero_is_refused();
	test_a_blob_with_the_right_shape_and_wrong_bytes_is_refused();
	test_every_guard_refuses_its_own_argument();
	test_the_route_sends_each_slot_where_the_rule_says();
	test_the_suite_can_tell_pass_from_fail();

	printf("persist_test: %d checks, %d failure(s)\n", checks, failures);
	return failures == 0 ? 0 : 1;
}
