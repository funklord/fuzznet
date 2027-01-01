/* See persist.h. */

#include "persist.h"
#include "../wire/generated/persist_wire.h"
#include "../wire/generated/persist_wire_build.h"

#include "../constant_time/constant_time.h"
#include "../wire/bytes.h"

#include <string.h>

/*
 * Every blob is `version | slot | payload`, so a blob restored into the wrong
 * slot is refused rather than reinterpreted.
 *
 * THE SLOT BYTE IS NOT REDUNDANT WITH THE FILENAME A BACKEND CHOSE. A backend
 * is free to key however it likes -- a directory, a table index, a database
 * column -- and a caller that asks the wrong slot, or a backend that returns
 * the wrong row, must not have a trust anchor parsed out of a ratchet chain.
 * It is the same argument `wire/bytes.h` makes for the signed-object tag, at
 * a boundary where the bytes are ours on both sides rather than a peer's.
 */
#define OFF_VERSION 0u
#define OFF_TAG 1u
#define OFF_BODY 2u

/*
 * THE BLOB TAG IS NOT THE KEY SLOT, and separating them is what the first
 * draft of this file got wrong.
 *
 * A KEY SLOT is how a backend files something -- send chain and receive
 * chain are different keys because a caller must never confuse them, per the
 * ordering rule in persist.h. A BLOB TAG is what the bytes ARE, and a send
 * chain and a receive chain are the same thing: a key and a sequence number.
 *
 * The first draft reused the key slot as the tag, which forced the chain
 * packer to write `SEND` into every blob and then carry a comment claiming
 * it wrote something neutral. It did not. Two concepts under one byte, and
 * the comment was the part that noticed.
 */
#define BLOB_TRUST 1u
#define BLOB_SECRET 2u
#define BLOB_PEER 3u
#define BLOB_CHAIN 4u
/* 5 is FZN_PERSIST_BLOB_NODE_PEER, packed in node/peer_persist.c, 7 is
 * FZN_PERSIST_BLOB_PAIRING, packed in node/pair.c, and 8 and 9 are
 * FZN_PERSIST_BLOB_REVOCATION and FZN_PERSIST_BLOB_VOTE, packed in
 * node/revoke.c, 10 is retired (sec 509), 11 and 12 are
 * FZN_PERSIST_BLOB_ROOT_ADD and FZN_PERSIST_BLOB_ROOT_REMOVE, and 13 is
 * FZN_PERSIST_BLOB_OWN_ROOT, all packed in node/roots.c, and 14 and 15 are
 * FZN_PERSIST_BLOB_ADMIN_CONFIRM and FZN_PERSIST_BLOB_OWN_ADMIN, packed in
 * node/revoke.c, and 16 is FZN_PERSIST_BLOB_QUORUM_SET, in node/roots.c, and
 * 17 is FZN_PERSIST_BLOB_NOTE, packed in notes/store.c, 18 is retired (sec
 * 517), 19 is FZN_PERSIST_BLOB_NOTE_PURGE, in notes/purge.c, and 20
 * is FZN_PERSIST_BLOB_NOTE_PARTNER, in notes/sync.c, and 21 is
 * FZN_PERSIST_BLOB_CONTACT, in contact/contact.c, and 22 is
 * FZN_PERSIST_BLOB_NOTE_SHARE, in notes/share.c, and 23 is
 * FZN_PERSIST_BLOB_SHARED_NOTE, in notes/received.c, and 24 is
 * FZN_PERSIST_BLOB_RECEIVED_SHARE, in node/received.c, and 25 is
 * retired (sec 626), and 26 is
 * FZN_PERSIST_BLOB_LOG_RULE, in log/rules.c, and 27 is
 * FZN_PERSIST_BLOB_RETENTION_SET, in node/roots.c, and 28 is
 * FZN_PERSIST_BLOB_ADMIN_RETENTION, in node/roots.c, and 29 is
 * FZN_PERSIST_BLOB_ROSTER, in node/roster.c, and 30 is
 * FZN_PERSIST_BLOB_FILE_SHARE, in node/files.c, and 31 is
 * FZN_PERSIST_BLOB_SUCCESSION, in node/succession.c. */
#define BLOB_IDENTITY 6u

#define TRUST_BODY (FZN_PUBKEY_LEN + 1u + 8u)                 /* root, source, adopted_at */
#define SECRET_BODY (FZN_AGREE_SECRET_LEN + 8u)               /* secret, generation */
#define PEER_BODY (TRUST_BODY + FZN_PREKEY_LEN + 8u)          /* trust, prekey, created_at */
#define CHAIN_BODY (FZN_CHAIN_KEY_LEN + 8u)                   /* key, seq */
#define IDENTITY_BODY ((size_t)FZN_SIGN_SEED_LEN)             /* seed */

_Static_assert(OFF_BODY + PEER_BODY <= FZN_PERSIST_MAX,
               "FZN_PERSIST_MAX is smaller than the largest blob packed here");
_Static_assert(OFF_BODY + TRUST_BODY <= FZN_PERSIST_MAX, "trust blob past the maximum");
_Static_assert(OFF_BODY + SECRET_BODY <= FZN_PERSIST_MAX, "secret blob past the maximum");
_Static_assert(OFF_BODY + CHAIN_BODY <= FZN_PERSIST_MAX, "chain blob past the maximum");
_Static_assert(OFF_BODY + IDENTITY_BODY <= FZN_PERSIST_MAX, "identity blob past the maximum");

fzn_persist_err_t fzn_persist_head_write(uint8_t *out, size_t cap, size_t body, uint8_t tag)
{
	if (cap < OFF_BODY + body)
		return FZN_PERSIST_ERR_MALFORMED;
	out[OFF_VERSION] = (uint8_t)FZN_PERSIST_VERSION;
	out[OFF_TAG] = tag;
	return FZN_PERSIST_OK;
}

fzn_persist_err_t fzn_persist_head_check(const uint8_t *bytes, size_t len, size_t body,
                                    uint8_t tag)
{
	/* EXACT, not "at least". A trailing byte is a second encoding of one
	 * blob, and this module refuses one for the reason every decoder here
	 * does: "ignore what you do not understand" is how one format becomes
	 * several. */
	if (len != OFF_BODY + body)
		return FZN_PERSIST_ERR_SHAPE;
	if (bytes[OFF_VERSION] != (uint8_t)FZN_PERSIST_VERSION)
		return FZN_PERSIST_ERR_SHAPE;
	if (bytes[OFF_TAG] != tag)
		return FZN_PERSIST_ERR_SHAPE;
	return FZN_PERSIST_OK;
}

/* A BODY'S BYTES AS A VIEW, sec 1396: `head_check` has held the version,
 * the tag and the exact length, so the view is over the body alone. */
static situ_err_t body_at(situ_msg_t *m, const uint8_t *bytes, size_t len)
{
	if (len > UINT32_MAX)
		return SITU_ERR_BOUNDS;
	situ_msg_init(m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);
	return SITU_OK;
}

/* ---- trust ------------------------------------------------------------ */

fzn_persist_err_t fzn_persist_trust_pack(const fzn_trust_t *trust, uint8_t *out, size_t cap,
                                          size_t *len)
{
	const uint8_t *root;
	fzn_persist_err_t err;

	if (!trust || !out || !len)
		return FZN_PERSIST_ERR_MALFORMED;
	/* AN UNANCHORED TRUST IS NOT PACKED. Storing "no anchor" and
	 * restoring it is indistinguishable from never having stored one, and
	 * a caller that writes an empty anchor over a real one has destroyed
	 * the thing this file exists to keep. */
	root = fzn_trust_root(trust);
	if (!root)
		return FZN_PERSIST_ERR_MALFORMED;

	err = fzn_persist_head_write(out, cap, TRUST_BODY, BLOB_TRUST);
	if (err != FZN_PERSIST_OK)
		return err;

	{
		uint32_t wrote = 0;

		/* THE BODY BUILT BY THE GENERATED BUILDER, sec 1396. */
		if (fzn_persist_wire_fzn_persist_trust_body_build(out + OFF_BODY, TRUST_BODY, root,
		                                                  (uint8_t)fzn_trust_source_of(trust),
		                                                  fzn_trust_adopted_at(trust), &wrote)
		    != SITU_OK)
			return FZN_PERSIST_ERR_MALFORMED;
	}
	*len = OFF_BODY + TRUST_BODY;
	return FZN_PERSIST_OK;
}

fzn_persist_err_t fzn_persist_trust_open(const uint8_t *bytes, size_t len, fzn_trust_t *out)
{
	fzn_persist_err_t err;
	fzn_trust_source_t source;
	uint64_t adopted_at;
	situ_msg_t m;
	situ_view_t b;
	const uint8_t *root;

	if (!bytes || !out)
		return FZN_PERSIST_ERR_MALFORMED;
	err = fzn_persist_head_check(bytes, len, TRUST_BODY, BLOB_TRUST);
	if (err != FZN_PERSIST_OK)
		return err;
	/* THE BODY READ THROUGH ITS VIEW, sec 1396. */
	if (body_at(&m, bytes, len) != SITU_OK
	    || fzn_persist_wire_fzn_persist_trust_body_view(&m, OFF_BODY, &b) != SITU_OK)
		return FZN_PERSIST_ERR_SHAPE;
	root = fzn_persist_wire_fzn_persist_trust_body_root_ptr(b);
	source = (fzn_trust_source_t)fzn_persist_wire_fzn_persist_trust_body_source_get(b);
	adopted_at = fzn_persist_wire_fzn_persist_trust_body_adopted_at_get(b);

	/* THE PROVENANCE IS RESTORED, NOT RE-DECIDED. A host that confirmed a
	 * key out of band and then restarted must not come back saying it
	 * merely adopted one, and one that adopted must not come back
	 * claiming confirmation -- which is the laundering `prekey/` refuses
	 * on rotation, arriving by way of a file. */
	/* ONE ENCODING PER ANCHOR, WHICH THIS DID NOT HAVE. `anchor()` in
	 * `trust/trust.c` stores `adopted_at` only for an ADOPTED source and
	 * zeroes it otherwise, so `pack` writes eight zero bytes for a pin and
	 * for a self-root -- and `open` passed them to nobody, because
	 * `fzn_trust_pin` and `fzn_trust_self` take no timestamp. Eight bytes
	 * of a stored anchor could therefore hold anything at all and the file
	 * still opened to the same struct and re-packed to the original bytes.
	 *
	 * That is exactly what `head_check` refuses a trailing byte for, in its
	 * own words: "a trailing byte is a second encoding of one blob, and
	 * this module refuses one for the reason every decoder here does:
	 * 'ignore what you do not understand' is how one format becomes
	 * several". A field this format writes and does not read is the same
	 * thing one position further in.
	 *
	 * Found by `persist/test/persist_fuzz.c` asking whether any single-byte
	 * mutation can be accepted AND re-pack identically. project.md sec 232.
	 */
	if (source != (uint8_t)FZN_TRUST_ADOPTED && adopted_at != 0u)
		return FZN_PERSIST_ERR_SHAPE;

	fzn_trust_init(out);
	if (source == FZN_TRUST_PINNED) {
		if (fzn_trust_pin(out, root) != FZN_TRUST_OK)
			return FZN_PERSIST_ERR_SHAPE;
	} else if (source == FZN_TRUST_ADOPTED) {
		if (fzn_trust_adopt(out, root, adopted_at) != FZN_TRUST_OK)
			return FZN_PERSIST_ERR_SHAPE;
	} else if (source == FZN_TRUST_SELF) {
		/* A self-root comes back self-rooted, by the same
		 * no-laundering rule as the two above: a node restored as
		 * PINNED would look like one an operator had joined to an
		 * estate, and a pin is the one thing permitted to replace a
		 * self-root -- so laundering it here would close the join path
		 * and open nothing in its place. project.md sec 136. */
		if (fzn_trust_self(out, root) != FZN_TRUST_OK)
			return FZN_PERSIST_ERR_SHAPE;
	} else {
		/* NONE, or a byte that is not a source at all. Refused rather
		 * than defaulted: an anchor whose provenance was corrupted is
		 * one nobody can answer a user about. */
		return FZN_PERSIST_ERR_SHAPE;
	}
	return FZN_PERSIST_OK;
}

/* ---- the host's own prekey secret ------------------------------------- */

fzn_persist_err_t fzn_persist_secret_pack(const fzn_agree_secret_t *secret, uint8_t *out,
                                           size_t cap, size_t *len)
{
	fzn_persist_err_t err;

	if (!secret || !out || !len)
		return FZN_PERSIST_ERR_MALFORMED;
	if (!fzn_agree_secret_public(secret))
		return FZN_PERSIST_ERR_MALFORMED;

	err = fzn_persist_head_write(out, cap, SECRET_BODY, BLOB_SECRET);
	if (err != FZN_PERSIST_OK)
		return err;

	/* THE PUBLIC HALF IS NOT STORED. It is derived from the secret on
	 * restore, so there is no second copy to disagree with it -- which is
	 * exactly why `fzn_agree_secret_install` takes the secret and derives
	 * rather than taking both. */
	{
		uint32_t wrote = 0;

		if (fzn_persist_wire_fzn_persist_secret_body_build(out + OFF_BODY, SECRET_BODY, secret->secret,
		                                                   fzn_agree_secret_generation(secret), &wrote)
		    != SITU_OK)
			return FZN_PERSIST_ERR_MALFORMED;
	}
	*len = OFF_BODY + SECRET_BODY;
	return FZN_PERSIST_OK;
}

fzn_persist_err_t fzn_persist_secret_open(const uint8_t *bytes, size_t len,
                                           const fzn_agree_ops_t *agree,
                                           fzn_agree_secret_t *out)
{
	fzn_persist_err_t err;
	uint64_t generation;
	situ_msg_t m;
	situ_view_t b;

	if (!bytes || !out)
		return FZN_PERSIST_ERR_MALFORMED;
	err = fzn_persist_head_check(bytes, len, SECRET_BODY, BLOB_SECRET);
	if (err != FZN_PERSIST_OK)
		return err;
	if (body_at(&m, bytes, len) != SITU_OK
	    || fzn_persist_wire_fzn_persist_secret_body_view(&m, OFF_BODY, &b) != SITU_OK)
		return FZN_PERSIST_ERR_SHAPE;

	/* NOT CLEARED FIRST, and that is the whole of this path's contract.
	 *
	 * `fzn_agree_secret_install` derives the public key BEFORE it destroys
	 * anything, so that a binding which refuses leaves the caller holding
	 * the secret it had -- agree.c says so above the check that makes it
	 * true, and names the cost: a host that cannot decrypt its own queued
	 * traffic because a key derivation failed. A `memset(out, 0, ...)`
	 * here undid that from outside. Install was careful on the way to
	 * refusing and this function had already wiped the secret before
	 * install was called.
	 *
	 * IT ALSO MADE THIS FUNCTION DISAGREE WITH ITSELF, which is what
	 * settled it. The two refusals above -- a null argument, and a header
	 * this is not -- leave `out` untouched. Only the binding's refusal
	 * destroyed it. Two of three preserving is an accident rather than a
	 * policy, and the odd one out was the one contradicting a documented
	 * promise.
	 *
	 * NOTHING IS LOST ON THE SUCCESS PATH. Install writes every field of
	 * `fzn_agree_secret_t` -- secret, public_key, generation, live -- so
	 * the clearing was never what made a restored secret whole. The only
	 * thing it influenced was install's `next`, computed from `sk->live`,
	 * and the line below overwrites the generation with the stored one
	 * regardless.
	 *
	 * Found by `make sabotage`: removing the clear failed nothing, which
	 * is how a guard that is not merely unheld but pointing the wrong way
	 * looks from inside a sweep. project.md sec 37 has the reasoning and
	 * the two readings that were not taken. */
	if (fzn_agree_secret_install(out, agree, fzn_persist_wire_fzn_persist_secret_body_secret_ptr(b))
	    != FZN_AGREE_OK)
		return FZN_PERSIST_ERR_BACKEND;

	/* THE GENERATION IS RESTORED AFTER INSTALLING, because installing
	 * counts as a rotation and would otherwise reset it to zero -- and a
	 * host that came back at generation 0 would publish a prekey record
	 * that looks older than the one its peers already hold. */
	generation = fzn_persist_wire_fzn_persist_secret_body_generation_get(b);
	out->generation = generation;
	return FZN_PERSIST_OK;
}

/* ---- the host's identity seed ----------------------------------------- */

static const uint8_t ZERO_SEED[FZN_SIGN_SEED_LEN];

fzn_persist_err_t fzn_persist_identity_pack(const uint8_t seed[FZN_SIGN_SEED_LEN], uint8_t *out,
                                             size_t cap, size_t *len)
{
	fzn_persist_err_t err;

	if (!seed || !out || !len)
		return FZN_PERSIST_ERR_MALFORMED;
	if (fzn_ct_memeq(seed, ZERO_SEED, FZN_SIGN_SEED_LEN))
		return FZN_PERSIST_ERR_MALFORMED;

	err = fzn_persist_head_write(out, cap, IDENTITY_BODY, BLOB_IDENTITY);
	if (err != FZN_PERSIST_OK)
		return err;
	{
		uint32_t wrote = 0;

		if (fzn_persist_wire_fzn_persist_identity_body_build(out + OFF_BODY, IDENTITY_BODY, seed, &wrote)
		    != SITU_OK)
			return FZN_PERSIST_ERR_MALFORMED;
	}
	*len = OFF_BODY + IDENTITY_BODY;
	return FZN_PERSIST_OK;
}

fzn_persist_err_t fzn_persist_identity_open(const uint8_t *bytes, size_t len,
                                             uint8_t seed_out[FZN_SIGN_SEED_LEN])
{
	fzn_persist_err_t err;
	situ_msg_t m;
	situ_view_t b;
	const uint8_t *seed;

	if (!bytes || !seed_out)
		return FZN_PERSIST_ERR_MALFORMED;
	err = fzn_persist_head_check(bytes, len, IDENTITY_BODY, BLOB_IDENTITY);
	if (err != FZN_PERSIST_OK)
		return err;
	if (body_at(&m, bytes, len) != SITU_OK
	    || fzn_persist_wire_fzn_persist_identity_body_view(&m, OFF_BODY, &b) != SITU_OK)
		return FZN_PERSIST_ERR_SHAPE;
	seed = fzn_persist_wire_fzn_persist_identity_body_seed_ptr(b);
	/* SHAPE, NOT MALFORMED: the caller asked properly and the stored
	 * bytes are the fault, which is what SHAPE means everywhere here. */
	if (fzn_ct_memeq(seed, ZERO_SEED, FZN_SIGN_SEED_LEN))
		return FZN_PERSIST_ERR_SHAPE;
	memcpy(seed_out, seed, FZN_SIGN_SEED_LEN);
	return FZN_PERSIST_OK;
}

/* ---- a pinned peer ---------------------------------------------------- */

fzn_persist_err_t fzn_persist_peer_pack(const fzn_prekey_peer_t *peer, uint8_t *out, size_t cap,
                                         size_t *len)
{
	fzn_persist_err_t err;

	if (!peer || !out || !len)
		return FZN_PERSIST_ERR_MALFORMED;

	err = fzn_persist_head_write(out, cap, PEER_BODY, BLOB_PEER);
	if (err != FZN_PERSIST_OK)
		return err;

	/* The peer's anchor goes through the TRUST packer and its two-byte
	 * head is dropped, so there is ONE encoding of a trust rather than
	 * two -- a second would drift the first time either moved. */
	{
		uint8_t inner[OFF_BODY + TRUST_BODY];
		size_t inner_len = 0;

		uint32_t wrote = 0;

		err = fzn_persist_trust_pack(&peer->trust, inner, sizeof(inner), &inner_len);
		if (err != FZN_PERSIST_OK)
			return err;
		/* THE BODY BUILT BY THE GENERATED BUILDER, sec 1396, the trust's
		 * body as the trust packer wrote it. */
		if (fzn_persist_wire_fzn_persist_peer_body_build(out + OFF_BODY, PEER_BODY, inner + OFF_BODY,
		                                                 TRUST_BODY, peer->prekey, peer->created_at,
		                                                 &wrote)
		    != SITU_OK)
			return FZN_PERSIST_ERR_MALFORMED;
	}
	*len = OFF_BODY + PEER_BODY;
	return FZN_PERSIST_OK;
}

fzn_persist_err_t fzn_persist_peer_open(const uint8_t *bytes, size_t len,
                                         fzn_prekey_peer_t *out)
{
	uint8_t trust_blob[OFF_BODY + TRUST_BODY];
	fzn_persist_err_t err;
	situ_msg_t m;
	situ_view_t b, t;

	if (!bytes || !out)
		return FZN_PERSIST_ERR_MALFORMED;
	err = fzn_persist_head_check(bytes, len, PEER_BODY, BLOB_PEER);
	if (err != FZN_PERSIST_OK)
		return err;
	/* THE BODY READ THROUGH ITS VIEW, sec 1396. */
	if (body_at(&m, bytes, len) != SITU_OK
	    || fzn_persist_wire_fzn_persist_peer_body_view(&m, OFF_BODY, &b) != SITU_OK
	    || fzn_persist_wire_fzn_persist_peer_body_trust_view(b, &t) != SITU_OK)
		return FZN_PERSIST_ERR_SHAPE;

	fzn_prekey_peer_init(out);

	trust_blob[OFF_VERSION] = (uint8_t)FZN_PERSIST_VERSION;
	trust_blob[OFF_TAG] = BLOB_TRUST;
	memcpy(trust_blob + OFF_BODY, situ_base(t), TRUST_BODY);
	err = fzn_persist_trust_open(trust_blob, sizeof(trust_blob), &out->trust);
	if (err != FZN_PERSIST_OK)
		return err;

	memcpy(out->prekey, fzn_persist_wire_fzn_persist_peer_body_prekey_ptr(b), FZN_PREKEY_LEN);
	out->created_at = fzn_persist_wire_fzn_persist_peer_body_created_at_get(b);
	return FZN_PERSIST_OK;
}

/* ---- a ratchet chain -------------------------------------------------- */

fzn_persist_err_t fzn_persist_chain_pack(const fzn_ratchet_chain_t *chain, uint8_t *out,
                                          size_t cap, size_t *len)
{
	fzn_persist_err_t err;

	if (!chain || !out || !len)
		return FZN_PERSIST_ERR_MALFORMED;

	/* TAGGED AS A CHAIN AND NOT AS A DIRECTION. A send chain and a receive
	 * chain are the same bytes; which one this is belongs to the KEY a
	 * caller stores it under, and persist.h's ordering rule is where
	 * getting that wrong costs a skipped key or key reuse. Putting the
	 * direction in the blob as well would let a caller store a send chain
	 * under the receive key and still open it, so the two would disagree
	 * with nothing to notice. */
	err = fzn_persist_head_write(out, cap, CHAIN_BODY, BLOB_CHAIN);
	if (err != FZN_PERSIST_OK)
		return err;

	{
		uint32_t wrote = 0;

		if (fzn_persist_wire_fzn_persist_chain_body_build(out + OFF_BODY, CHAIN_BODY, chain->key, chain->seq,
		                                                  &wrote)
		    != SITU_OK)
			return FZN_PERSIST_ERR_MALFORMED;
	}
	*len = OFF_BODY + CHAIN_BODY;
	return FZN_PERSIST_OK;
}

fzn_persist_err_t fzn_persist_chain_open(const uint8_t *bytes, size_t len,
                                          fzn_ratchet_chain_t *out)
{
	fzn_persist_err_t err;
	situ_msg_t m;
	situ_view_t b;

	if (!bytes || !out)
		return FZN_PERSIST_ERR_MALFORMED;
	err = fzn_persist_head_check(bytes, len, CHAIN_BODY, BLOB_CHAIN);
	if (err != FZN_PERSIST_OK)
		return err;
	if (body_at(&m, bytes, len) != SITU_OK
	    || fzn_persist_wire_fzn_persist_chain_body_view(&m, OFF_BODY, &b) != SITU_OK)
		return FZN_PERSIST_ERR_SHAPE;
	fzn_ratchet_init(out, fzn_persist_wire_fzn_persist_chain_body_key_ptr(b),
	                 fzn_persist_wire_fzn_persist_chain_body_seq_get(b));
	return FZN_PERSIST_OK;
}

/* See persist.h. No `default:`, so -Wswitch names a code added and not
 * rendered here. */
const char *fzn_persist_err_str(fzn_persist_err_t err)
{
	switch (err) {
	case FZN_PERSIST_OK:
		return "ok";
	case FZN_PERSIST_ERR_MALFORMED:
		return "malformed argument";
	case FZN_PERSIST_ERR_SHAPE:
		return "stored bytes are not this slot or version";
	case FZN_PERSIST_ERR_BACKEND:
		return "backend refused or absent";
	case FZN_PERSIST_ERR_ABSENT:
		return "nothing stored under that slot";
	case FZN_PERSIST_ERR_ROOM:
		return "more is stored than the caller has room for";
	}

	return "unknown";
}

int fzn_persist_slot_is_core(fzn_persist_slot_t slot)
{
	switch (slot) {
	case FZN_PERSIST_NODE_PEER:
	case FZN_PERSIST_PAIRED_NODE:
	case FZN_PERSIST_NOTE:
	case FZN_PERSIST_NOTE_PURGE:
	case FZN_PERSIST_NOTE_PURGE_HOSTS:
	case FZN_PERSIST_NOTE_ASKED:
	case FZN_PERSIST_NOTE_PARTNER:
	case FZN_PERSIST_CONTACT:
	case FZN_PERSIST_SHARED_NOTE:
	case FZN_PERSIST_RECEIVED_SHARE:
	case FZN_PERSIST_LOG_RULE:
	case FZN_PERSIST_ADMIN_RETENTION:
	case FZN_PERSIST_OP_BYTES:
	case FZN_PERSIST_MESSAGE_STATE:
	case FZN_PERSIST_MESSAGE_INDEX:
	case FZN_PERSIST_MESSAGE_LINE:
	case FZN_PERSIST_BUCKET:
	case FZN_PERSIST_BUCKET_IDS:
	case FZN_PERSIST_BUCKET_ITEM:
	case FZN_PERSIST_NOTE_HISTORY:
	case FZN_PERSIST_HOST_HEARD:
	case FZN_PERSIST_ROUTING:
	case FZN_PERSIST_CONTACT_REQUEST:
	case FZN_PERSIST_CONTACT_ASKED:
	case FZN_PERSIST_GROUP_LABEL:
	case FZN_PERSIST_GROUP_LINE:
	case FZN_PERSIST_GROUP_LINE_HEAD:
	case FZN_PERSIST_GROUP_LINE_SENDER:
	case FZN_PERSIST_STREAM_RECORD:
	case FZN_PERSIST_STREAM_HEAD:
	case FZN_PERSIST_FILE_HOLD:
	case FZN_PERSIST_ATTACHMENT:
	case FZN_PERSIST_CONTACT_REFUSED:
	case FZN_PERSIST_STAGE:
	case FZN_PERSIST_GROUP_LINE_WATER:
	case FZN_PERSIST_GROUP_LOST:
	case FZN_PERSIST_DRAFT:
	case FZN_PERSIST_VISITED:
	case FZN_PERSIST_POWER:
	case FZN_PERSIST_LINE_FROM:
	case FZN_PERSIST_RULE_LOAD:
	case FZN_PERSIST_MESSAGE_LETGO:
	case FZN_PERSIST_RING_REFUSED:
	case FZN_PERSIST_LAST_WAY:
	case FZN_PERSIST_PERSON_PICTURE:
	case FZN_PERSIST_GROUP_PICTURE:
	case FZN_PERSIST_PERSON_NAME:
	case FZN_PERSIST_GROUP_CODE:
	case FZN_PERSIST_GROUP_JOIN:
	case FZN_PERSIST_CONTACT_MEET:
	case FZN_PERSIST_MESSAGE_SLIP:
		return 0;
	default:
		return 1;	/* named or not: see persist.h */
	}
}

fzn_rank_t fzn_persist_slot_rank(fzn_persist_slot_t slot)
{
	switch (slot) {
	case FZN_PERSIST_HOST_HEARD:
	case FZN_PERSIST_ROUTING:
	case FZN_PERSIST_STREAM_RECORD:
	case FZN_PERSIST_STREAM_HEAD:
	case FZN_PERSIST_GROUP_LINE_WATER:
	case FZN_PERSIST_RULE_LOAD:
		return FZN_RANK_TRACE;
	case FZN_PERSIST_NOTE_HISTORY:
	case FZN_PERSIST_GROUP_LINE:
	case FZN_PERSIST_GROUP_LINE_HEAD:
	case FZN_PERSIST_GROUP_LINE_SENDER:
		return FZN_RANK_REFETCH;
	case FZN_PERSIST_NOTE:
	case FZN_PERSIST_NOTE_PURGE:
	case FZN_PERSIST_NOTE_PURGE_HOSTS:
	case FZN_PERSIST_NOTE_ASKED:
	case FZN_PERSIST_NOTE_PARTNER:
	case FZN_PERSIST_NOTE_SHARE:
	case FZN_PERSIST_SHARED_NOTE:
	case FZN_PERSIST_NOTE_PURGED:
	case FZN_PERSIST_RECEIVED_SHARE:
	case FZN_PERSIST_FILE_SHARE:
	case FZN_PERSIST_FILE_REF:
	case FZN_PERSIST_FILE_HOLD:
	case FZN_PERSIST_ATTACHMENT:
	case FZN_PERSIST_MESSAGE_STATE:
	case FZN_PERSIST_MESSAGE_INDEX:
	case FZN_PERSIST_MESSAGE_LINE:
	case FZN_PERSIST_BUCKET:
	case FZN_PERSIST_BUCKET_IDS:
	case FZN_PERSIST_BUCKET_ITEM:
	case FZN_PERSIST_GROUP_LABEL:
	case FZN_PERSIST_DRAFT:
	case FZN_PERSIST_VISITED:
	case FZN_PERSIST_POWER:
	case FZN_PERSIST_LINE_FROM:
	case FZN_PERSIST_MESSAGE_LETGO:
	case FZN_PERSIST_MESSAGE_SLIP:
	case FZN_PERSIST_PERSON_PICTURE:
	case FZN_PERSIST_GROUP_PICTURE:
	case FZN_PERSIST_PERSON_NAME:
	case FZN_PERSIST_GROUP_CODE:
	case FZN_PERSIST_GROUP_JOIN:
	case FZN_PERSIST_CONTACT_MEET:
		return FZN_RANK_USER;
	case FZN_PERSIST_PEER:
	case FZN_PERSIST_SEND_CHAIN:
	case FZN_PERSIST_RECV_CHAIN:
	case FZN_PERSIST_NODE_PEER:
	case FZN_PERSIST_PAIRED_NODE:
	case FZN_PERSIST_SETTING:
	case FZN_PERSIST_GRANT:
	case FZN_PERSIST_JOURNAL_SPINE:
	case FZN_PERSIST_JOURNAL_BASE:
	case FZN_PERSIST_OP_BYTES:
	case FZN_PERSIST_SIBLING_PREKEY:
	case FZN_PERSIST_CONTACT:
	case FZN_PERSIST_CONTACT_DEVICE:
	case FZN_PERSIST_CONTACT_HEARD:
	case FZN_PERSIST_CONTACT_ESTATE:
	case FZN_PERSIST_CONTACT_REQUEST:
	case FZN_PERSIST_CONTACT_ASKED:
	case FZN_PERSIST_CONTACT_REFUSED:
	case FZN_PERSIST_LOG_RULE:
	case FZN_PERSIST_ADMIN_RETENTION:
	case FZN_PERSIST_GROUP:
	case FZN_PERSIST_GROUP_ACT:
	case FZN_PERSIST_GROUP_EPOCH:
	case FZN_PERSIST_CONVERSATION_KEY:
	case FZN_PERSIST_NOTE_WRAP:
	case FZN_PERSIST_STREAM_GRANT:
	case FZN_PERSIST_STAGE:
	case FZN_PERSIST_GROUP_LOST:
	case FZN_PERSIST_HOST_UNLINKED:
	case FZN_PERSIST_LOST:
	case FZN_PERSIST_RING_REFUSED:
	case FZN_PERSIST_LAST_WAY:
		return FZN_RANK_CONTROL;
	default:
		return FZN_RANK_IDENTITY;
	}
}

static const fzn_persist_ops_t *route_for(void *ctx, fzn_persist_slot_t slot)
{
	const fzn_persist_route_t *route = (const fzn_persist_route_t *)ctx;

	if (!route)
		return NULL;
	return fzn_persist_slot_is_core(slot) ? route->core : route->store;
}

static int route_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                      size_t cap, size_t *len)
{
	const fzn_persist_ops_t *to = route_for(ctx, slot);

	return to && to->load ? to->load(to->ctx, slot, subject, out, cap, len) : 0;
}

static int route_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                      const uint8_t *bytes, size_t len)
{
	const fzn_persist_ops_t *to = route_for(ctx, slot);

	return to && to->save ? to->save(to->ctx, slot, subject, bytes, len) : 0;
}

static int route_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max,
                      size_t *count)
{
	const fzn_persist_ops_t *to = route_for(ctx, slot);

	return to && to->list ? to->list(to->ctx, slot, out, max, count) : 0;
}

static int route_each(void *ctx, fzn_persist_slot_t slot,
                      int (*fn)(void *arg, const uint8_t subject[FZN_PUBKEY_LEN]), void *arg)
{
	const fzn_persist_ops_t *to = route_for(ctx, slot);

	return to ? fzn_persist_each(to, slot, fn, arg) : 0;
}

/* THE FALLBACK'S ROOM, and whether a walk is in it: a walk begun from
 * inside another's `fn` would overwrite the subjects it is handing out. */
static uint8_t each_room[FZN_PERSIST_EACH_FALLBACK * FZN_PUBKEY_LEN];
static int each_in_room;

int fzn_persist_each(const fzn_persist_ops_t *ops, fzn_persist_slot_t slot,
                     int (*fn)(void *arg, const uint8_t subject[FZN_PUBKEY_LEN]), void *arg)
{
	size_t found = 0, i;

	if (!ops || !fn)
		return 0;
	if (ops->each)
		return ops->each(ops->ctx, slot, fn, arg);
	if (!ops->list || each_in_room
	    || !ops->list(ops->ctx, slot, each_room, FZN_PERSIST_EACH_FALLBACK, &found))
		return 0;
	each_in_room = 1;
	for (i = 0; i < found; i++)
		if (!fn(arg, each_room + (i * FZN_PUBKEY_LEN)))
			break;
	each_in_room = 0;
	return 1;
}

static int route_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	const fzn_persist_ops_t *to = route_for(ctx, slot);

	return to && to->remove ? to->remove(to->ctx, slot, subject) : 0;
}

/* The stamp of the store the slot is routed to, sec 971. */
static uint64_t route_stamp(void *ctx, fzn_persist_slot_t slot)
{
	const fzn_persist_ops_t *to = route_for(ctx, slot);

	return to && to->stamp ? to->stamp(to->ctx, slot) : 0;
}

void fzn_persist_route_ops(fzn_persist_route_t *route, fzn_persist_ops_t *ops)
{
	if (!ops)
		return;
	ops->load = route_load;
	ops->save = route_save;
	ops->list = route_list;
	ops->remove = route_remove;
	ops->ctx = route;
	ops->stamp = route_stamp;
	ops->each = route_each;
}
