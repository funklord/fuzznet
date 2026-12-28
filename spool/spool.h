#ifndef FZN_SPOOL_H
#define FZN_SPOOL_H

/*
 * Where a blob's sealed leaves live while it is being assembled, and after.
 *
 * THIS IS THE PART A CONSUMER SHOULD NOT HAVE TO WRITE. `blob/` gives a
 * Merkle tree, a keyless verifier and a per-leaf AEAD; what it does not give
 * is somewhere to put a leaf that arrived out of order, a way to know which
 * of a million are still missing, or a way to resume after a restart. Three
 * consumers each writing a sparse file, a completion bitmap and a resume
 * path is three chances to get resumption wrong, and the failure mode is a
 * transfer that silently restarts from zero.
 *
 * A SUBSYSTEM, NOT THE CORE. This allocates and it writes files -- both of
 * which `blob/` deliberately does not -- so it is separately compiled and
 * separately disableable, like `persist/persist_file.c`. A target with no
 * filesystem builds `blob/` and drops this; `blob/` neither includes nor
 * references it.
 *
 * IT DOES NOT KNOW HOW LEAVES ARRIVE, and that is what makes it buildable
 * before the transfer protocol exists. A leaf is bytes plus an index; where
 * they came from -- a datagram, a file, a peer that offered them -- is the
 * consumer's. This was nearly deferred on the belief that a store needs the
 * protocol first, which was the same assumption that nearly had a handshake
 * frame invented for the sender ephemeral, and was wrong the same way.
 *
 * WHAT IT REFUSES TO DO IS THE POINT. It never accepts a leaf it has not
 * verified against the root, so a peer cannot fill a host's disk with
 * garbage that later fails to assemble. That check is `blob/`'s and is
 * KEYLESS -- a relay running this store serves bytes it cannot read, which
 * is the property the whole ciphertext-Merkle ordering exists for.
 */

#include <stddef.h>
#include <stdint.h>

#include "../blob/blob.h"

/*
 * The largest blob this will assemble, and it is a POLICY rather than a
 * limit of the format.
 *
 * `blob/` bounds a tree at 2^40 leaves, a terabyte, because that is where a
 * crafted proof stops being able to make a verifier loop. A store has a
 * different question to answer: how much disk a single unfinished transfer
 * may occupy, and how large the completion bitmap it holds in memory grows.
 * At one bit per leaf, 2^40 leaves is a 128 GiB bitmap, which is not a
 * bound, it is an outage.
 *
 * 2^22 leaves is 4 GiB of content and a 512 KiB bitmap -- large enough for
 * anything these projects move and small enough that a host can hold several
 * transfers without thinking about it. A consumer wanting more raises it
 * deliberately and pays the bitmap.
 */
#define FZN_SPOOL_MAX_LEAVES (1u << 22)

typedef enum fzn_spool_err {
	FZN_SPOOL_OK = 0,
	FZN_SPOOL_ERR_MALFORMED,
	/* Past FZN_SPOOL_MAX_LEAVES, or a leaf index past the blob's own
	 * count. A peer's number, and refused before anything is allocated or
	 * written -- which is the whole reason the ceiling is checked here
	 * rather than at the first write. */
	FZN_SPOOL_ERR_TOO_LARGE,
	/* The leaf does not verify against the root. A peer's bytes, expected,
	 * and the reason this store cannot be filled with garbage. */
	FZN_SPOOL_ERR_UNVERIFIED,
	/* The backend refused: no space, no permission, a short write. */
	FZN_SPOOL_ERR_BACKEND,
	/* Asked for a leaf this store does not have yet. Ordinary during a
	 * transfer and its own code, so a caller can tell it from a read that
	 * failed. */
	FZN_SPOOL_ERR_ABSENT,
} fzn_spool_err_t;

const char *fzn_spool_err_str(fzn_spool_err_t err);

/*
 * The backend seam, so the store's POLICY -- verify, place, track, resume --
 * is separable from where the bytes physically go.
 *
 * `read_at` and `write_at` are positional and take no seek, because a store
 * with concurrent readers cannot share a file offset. A memory backend, a
 * plain file, a preallocated partition and an mmap all fit; the default is
 * `spool/spool_file.c`.
 *
 * `sync` is separate from `write_at` and is called at completion rather than
 * per leaf: a fsync per 1 KiB leaf would make a transfer disk-bound for a
 * durability nobody asked for, and a partially written spool is recoverable
 * by construction -- every leaf is re-fetchable and the bitmap says which.
 */
typedef struct fzn_spool_ops {
	int (*read_at)(void *ctx, uint64_t offset, uint8_t *out, size_t len);
	int (*write_at)(void *ctx, uint64_t offset, const uint8_t *bytes, size_t len);
	int (*sync)(void *ctx);
	void *ctx;
} fzn_spool_ops_t;

/*
 * One blob being assembled.
 *
 * `present` is the caller's bitmap, one bit per leaf, which is why this
 * struct allocates nothing itself: a consumer that wants three concurrent
 * transfers sizes three bitmaps and knows exactly what they cost. The
 * SUBSYSTEM may allocate -- `spool_file.c` does -- but the bookkeeping does
 * not, which keeps the resumable half usable on a target with no heap and a
 * fixed buffer.
 */
/* Declared, not included. sec 209. */
struct flog_t;

typedef struct fzn_spool {
	uint8_t root[FZN_BLOB_HASH_LEN];
	uint64_t leaves;
	uint64_t have;
	uint8_t *present;
	size_t present_len;
	const fzn_spool_ops_t *ops;
	/* Where this spool says what happened, or NULL for silence. */
	struct flog_t *log;
} fzn_spool_t;

/*
 * Give this spool somewhere to say what happened, or NULL to silence it.
 *
 * sec 214. `FZN_SPOOL_ERR_BACKEND` is the one refusal in this library that is
 * not about the protocol at all: the consumer's own storage said no. A full
 * disk, a revoked permission, a device that went away. The return value names
 * the layer and nothing else -- not which operation, not where -- and a
 * verified leaf that failed to land is the case where the spool's own
 * bookkeeping and the storage disagree from then on.
 *
 * Subsystem `spool/store`. The log is borrowed and must outlive the spool.
 */
void fzn_spool_set_log(fzn_spool_t *spool, struct flog_t *log);

/* Bytes of bitmap a blob of `leaves` leaves needs. */
#define FZN_SPOOL_BITMAP_LEN(leaves) (((size_t)(leaves) + 7u) / 8u)

/*
 * Opens a spool over a caller's bitmap.
 *
 * `present` may carry a PREVIOUS RUN'S bitmap, which is the resume path and
 * the reason it is the caller's: this module does not decide where a bitmap
 * is kept between restarts, and `persist/` is the obvious place. `have` is
 * recomputed from the bits rather than trusted from a caller, so a bitmap
 * that was truncated mid-write cannot claim a blob is complete.
 */
fzn_spool_err_t fzn_spool_open(fzn_spool_t *spool, const uint8_t root[FZN_BLOB_HASH_LEN],
                               uint64_t leaves, uint8_t *present, size_t present_len,
                               const fzn_spool_ops_t *ops);

/*
 * Places one sealed leaf, having verified it against the root first.
 *
 * VERIFICATION BEFORE PLACEMENT, ALWAYS, and it is the ordering that makes
 * this safe to point at a stranger. A store that wrote first and checked
 * later would let anyone fill a disk; one that checks first cannot be made
 * to write a byte it has not proved belongs to the blob the caller asked
 * for. `hash` and the proof are `blob/`'s keyless verifier, so a relay with
 * no content key runs this path unchanged.
 *
 * A leaf already present is accepted and NOT rewritten -- a duplicate is
 * ordinary on a lossy transport, and rewriting would turn a duplicate into
 * disk traffic.
 */
fzn_spool_err_t fzn_spool_place(fzn_spool_t *spool, const fzn_hash_ops_t *hash, uint64_t index,
                                const uint8_t *sealed, size_t sealed_len,
                                const uint8_t *proof, unsigned proof_len);

/*
 * Place a whole canonical span under ONE proof.
 *
 * WHY IT EXISTS, in one number: verifying 64 leaves as 64 separate proofs
 * costs 62% overhead at a gibibyte-sized blob, against 0.68% for one span
 * proof -- project.md sec 103 has the table. `fzn_spool_plan_want` already
 * emits canonical spans, so this is the placement side of the same decision;
 * without it the planning saving is given straight back.
 *
 * `sealed` and `sealed_len` are arrays of `count`, one per leaf, because a
 * receiver holds `count` datagrams rather than one buffer -- and because the
 * blob's last leaf may be short, so a single stride would be a lie about
 * where each leaf ends.
 *
 * NOTHING IS WRITTEN UNTIL EVERY LEAF HAS BEEN VERIFIED, which is stronger
 * than `fzn_spool_place`'s promise and is what a span costs: a span is
 * proved as a whole, so a partial write of a span that then fails to verify
 * would leave leaves this store cannot account for. Both are the same rule
 * -- verified before a byte is written -- applied at the granularity of the
 * thing being proved.
 *
 * A NON-CANONICAL SPAN IS REFUSED rather than verified leaf by leaf. It has
 * no single proof, so a peer offering one is describing a different set, and
 * quietly falling back would hide that.
 *
 * Duplicates inside the span are accepted and not rewritten, as
 * `fzn_spool_place` accepts a duplicate leaf: a span overlapping what this
 * store already holds is ordinary when several peers are answering.
 *
 * FZN_SPOOL_ERR_UNVERIFIED if the span does not prove against the root, and
 * the store is unchanged when it does not.
 */
fzn_spool_err_t fzn_spool_place_span(fzn_spool_t *spool, const fzn_hash_ops_t *hash,
                                     uint64_t first, uint64_t count,
                                     const uint8_t *const *sealed, const size_t *sealed_len,
                                     const uint8_t *proof, unsigned proof_len);

/*
 * THE SAME, ITS LEAVES' HASHES TOLD, sec 2171: `leaf_hashes`, `count` of
 * FZN_BLOB_HASH_LEN, holds each one proved under the root on
 * FZN_SPOOL_OK -- and on FZN_SPOOL_ERR_BACKEND, where they proved and the
 * storage refused some of them, `fzn_spool_has` saying which. A caller
 * keeping the tree beside the leaves has it from what was hashed anyway,
 * and reads none of them back.
 */
fzn_spool_err_t fzn_spool_place_span_hashed(fzn_spool_t *spool, const fzn_hash_ops_t *hash,
                                            uint64_t first, uint64_t count,
                                            const uint8_t *const *sealed, const size_t *sealed_len,
                                            const uint8_t *proof, unsigned proof_len,
                                            uint8_t *leaf_hashes);

/* Reads a leaf back, sealed, for a relay serving it on. FZN_SPOOL_ERR_ABSENT
 * if this store does not hold it yet. */
fzn_spool_err_t fzn_spool_read(const fzn_spool_t *spool, uint64_t index, uint8_t *out,
                               size_t cap, size_t *len);

/*
 * Gives a range of leaves back: clears their bits and corrects `have`.
 *
 * THE STORE'S JOB RATHER THAN A CALLER'S, because `have` and the bitmap must
 * agree and only this file knows they must. A caller clearing bits itself
 * would leave `fzn_spool_complete` answering yes over a blob with holes,
 * which is the one lie this struct must never tell.
 *
 * There is no other way to un-place something, and that is deliberate: the
 * only caller is `spool/scrub.h`, dropping leaves whose bytes no longer
 * match what the tree commits to. Leaves already absent are counted as
 * dropped by nobody -- the return is how many bits were actually cleared.
 *
 * Nothing is written to the backend. The bytes stay where they are and stop
 * being believed, which is what returns the range to `fzn_spool_plan_want`.
 */
uint64_t fzn_spool_forget(fzn_spool_t *spool, uint64_t first, uint64_t count);

int fzn_spool_has(const fzn_spool_t *spool, uint64_t index);
int fzn_spool_complete(const fzn_spool_t *spool);

/*
 * ---- integrity at rest, which is the CONSUMER'S and is already reachable --
 *
 * `fzn_spool_place` verifies a leaf against `root` before it writes a byte,
 * and nothing verifies it again. `fzn_spool_read` takes no hash and no proof
 * by design, so a leaf that was right when placed and has since rotted comes
 * back as good, and a relay serving from a spool serves what the medium now
 * says. The far end's own `place` refuses it -- but the relay cannot tell its
 * own bad sector from a hostile peer, cannot repair, and cannot report.
 *
 * THERE IS NO `fzn_spool_scrub` AND THAT IS DELIBERATE, because it would have
 * to learn something this module refuses to know. Re-hashing a leaf needs its
 * true sealed length, and the paragraph above says why a store does not have
 * one: the stride is what is read, the last leaf is short, and resolving the
 * length is the caller's with the length the manifest gave. A scrub here
 * would be a second copy of the manifest's lengths kept in step by hand.
 *
 * SO IT IS THE CONSUMER'S, AND EVERY PIECE ALREADY EXISTS. Written out
 * because nothing said so, and a reader who looks for at-rest detection and
 * finds an absence concludes it was not thought about:
 *
 *     fzn_blob_tree_t tree;
 *     uint8_t leaf[FZN_BLOB_HASH_LEN], got[FZN_BLOB_HASH_LEN];
 *
 *     fzn_blob_tree_init(&tree);
 *     for (i = 0; i < spool->leaves; i++) {
 *             fzn_spool_read(spool, i, buf, sizeof buf, &n);
 *             fzn_blob_leaf_hash(hash, buf, sealed_len[i], leaf);
 *             fzn_blob_tree_push(hash, &tree, leaf);
 *     }
 *     fzn_blob_tree_root(hash, &tree, got);
 *     -- compare `got` against `spool->root`, which is in the struct.
 *
 * `sealed_len[i]` is the manifest's, not this module's. The tree folds as
 * leaves arrive and holds at most FZN_BLOB_MAX_DEPTH hashes whatever the
 * blob's size, so this allocates nothing and is O(leaves) reads.
 *
 * IT REQUIRES A COMPLETE SPOOL, and the limit is arithmetic rather than a
 * missing feature: verifying leaf `i` needs the sibling hashes on its path,
 * and those are computed from leaves you do not have yet. `fzn_spool_complete`
 * is the precondition. An incomplete spool can only be re-verified against
 * retained per-leaf proofs, and whether to keep those is a storage decision
 * this module has no business making for a consumer.
 *
 * AND A SCRUB NOTHING CALLS IS NOT DETECTION. A library that does not
 * schedule cannot make this periodic -- sec 2 keeps timers out for the same
 * reason it keeps transport out -- so the consumer owns when. Named here so
 * that it is the obvious thing to reach for rather than something each
 * consumer has to invent, which is the argument `fzn_spool_next_missing`
 * already makes about resumption.
 */

/*
 * The next leaf this store still needs, at or after `from`. Returns
 * FZN_SPOOL_ERR_ABSENT when there are none left, which is how a caller walks
 * the gaps without asking about every index.
 */
fzn_spool_err_t fzn_spool_next_missing(const fzn_spool_t *spool, uint64_t from, uint64_t *out);

#endif /* FZN_SPOOL_H */
