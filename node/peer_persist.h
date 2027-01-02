/* Packing a remote peer the node serves, so a restart does not un-pair every
 * device.
 *
 * WHY THIS IS A FILE. `persist/persist.h` is the inventory of what must
 * survive a restart, and `fzn_node_peer_t` was in NEITHER of its lists --
 * not among the four that MUST be kept, not among the five recorded as
 * recoverable and deliberately unserved. That header opens by naming exactly
 * this hazard: "absence reading as not-required, where the absent thing is a
 * file". Its own table had the hole.
 *
 * WHAT LOSING ONE COSTS. `fuzznetd` binds the remote hop and serves nobody
 * until `fzn_node_state_t.peers` is filled, and nothing filled it from disk.
 * A peer's session keys and its capability chain come from an out-of-band
 * pairing card (`provision/provision.h`), so nothing re-derives them: losing
 * the set means pairing every device again. raidcfgd asked for the shape of
 * this on 2026-09-22 and reported finding none, which is how the gap
 * surfaced.
 *
 * WHY NOT IN `persist/`, WHERE THE OTHER FORMATS LIVE. `fzn_node_peer_t` is
 * declared in `node/remote.h`, which includes `wire/seal.h` -- the one module
 * in this library that depends on generated code, isolated there so every
 * other source builds and ships without situ. Including it from `persist.h`
 * would spend that isolation to save a file. So the SEAM and the inventory
 * stay there, the head format is shared from there, and the format for this
 * one type lives here beside the type.
 *
 * A PEER IS PACKED IN THE CLEAR, exactly as `persist.h` says of a prekey
 * secret, and for the same reason: what protects it is the backend's
 * permissions, a keystore or an enclave, and encrypting under a key stored
 * beside it would be theatre. This blob carries `recv_key` and `recv_ckey`,
 * so it deserves whatever the trust anchor and the agree secret get.
 */

#ifndef FZN_NODE_PEER_PERSIST_H
#define FZN_NODE_PEER_PERSIST_H

#include <stddef.h>
#include <stdint.h>

#include "remote.h"
#include "../persist/persist.h"

/* The longest blob `fzn_node_peer_pack` produces: the head, the identity and
 * the two session keys, the hop count, and up to FZN_CHAIN_MAX_HOPS hops.
 *
 * DELIBERATELY NOT FOLDED INTO FZN_PERSIST_MAX -- `persist.h` records why.
 * A host serving no remote peers should not carry a 1.5 KB buffer to store a
 * 42-byte trust anchor. */
#define FZN_NODE_PEER_BODY_FIXED \
	((size_t)FZN_PUBKEY_LEN + (size_t)FZN_AEAD_KEY_LEN + \
	 (size_t)FZN_COMMITMENT_KEY_LEN + 1u)
#define FZN_NODE_PEER_BLOB_MAX \
	((size_t)FZN_PERSIST_HEAD_LEN + FZN_NODE_PEER_BODY_FIXED + \
	 ((size_t)FZN_CHAIN_MAX_HOPS * (size_t)FZN_HOP_LEN))

/* THE ROOM A CALLER MAY START WITH, not a limit, sec 704: a node's peers are
 * its members and every contact's devices, thousands of them for a user
 * with hundreds of contacts. `fzn_node_peers_load` walks however many are
 * stored and answers FZN_PERSIST_ERR_ROOM with the count when the caller's
 * room is less -- never the first so many, because a node serving some of
 * its peers with nothing saying which are missing is worse than one that
 * refuses and says so. Past 64 this once kept fuzznetd from starting. */
#define FZN_NODE_PEERS_MAX 64u

/* Pack `peer` into `out`, writing the length. FZN_PERSIST_ERR_MALFORMED for a
 * null argument or a hop count past FZN_CHAIN_MAX_HOPS -- a peer this library
 * would refuse to verify is not one it will write down, because a blob that
 * cannot be opened is worse than an absent one: it reads as a peer that
 * exists and will not work. */
fzn_persist_err_t fzn_node_peer_pack(const fzn_node_peer_t *peer, uint8_t *out,
                                     size_t cap, size_t *len);

/* Open one. FZN_PERSIST_ERR_SHAPE for a wrong version, a wrong tag, a hop
 * count past the maximum, or a length that is not EXACTLY head plus body for
 * the hop count the blob declares.
 *
 * THE LENGTH IS CHECKED AGAINST THE DECLARED HOP COUNT, which is the only
 * interesting thing here: the count is inside the body, so it is read first
 * and then the whole record's length is required to agree with it. A blob
 * claiming eight hops and carrying two is refused rather than opened with
 * six hops of whatever followed it in the file. */
fzn_persist_err_t fzn_node_peer_open(const uint8_t *bytes, size_t len,
                                     fzn_node_peer_t *out);

/* Forget the peer whose identity is `sender`. OK when it is gone afterwards,
 * whether or not it was there; BACKEND when the backend cannot forget -- its
 * `remove` is NULL -- or refused. A node un-pairing a device. sec 379. */
fzn_persist_err_t fzn_node_peer_remove(const fzn_persist_ops_t *ops,
                                       const uint8_t sender[FZN_PUBKEY_LEN]);

/* Save one peer through a backend, keyed by its own identity. */
fzn_persist_err_t fzn_node_peer_save(const fzn_persist_ops_t *ops,
                                     const fzn_node_peer_t *peer);

/* Load every peer the backend holds into `out`, writing how many.
 *
 * THIS IS WHAT `fuzznetd` WAS MISSING. It binds the remote hop and serves
 * nobody until `fzn_node_state_t.peers` is filled, and a daemon starting up
 * does not know which peers it was told about -- `load` needs a subject it
 * does not have. `fzn_persist_ops_t.list` answers that, and this composes the
 * two.
 *
 * EVERY PEER STORED, walked (`fzn_persist_each`), into `out`'s `cap`:
 * FZN_PERSIST_ERR_ROOM with `*count` the number stored when that is more,
 * so the caller can give room and load again. sec 704.
 *
 * FZN_PERSIST_ERR_BACKEND when `ops` can neither list nor walk: a backend
 * that cannot enumerate is a real state -- a keystore addressed only by name -- and it is
 * reported rather than turned into an empty set. An empty set and "I cannot
 * tell you" look identical to a caller and mean opposite things: the first
 * says serve nobody, the second says something is wrong with the store.
 *
 * ONE UNREADABLE BLOB COSTS ITS OWN PEER, sec 2440, and is never passed by
 * quietly: `fzn_node_peers_passed` says how many were and names the first, and
 * the caller says so. It failed the whole load, and a daemon whose one file a
 * power cut had damaged did not start, so it served none of its peers. A peer
 * not loaded is refused, so passing it by opens nothing. A store that cannot
 * read just now (FZN_PERSIST_LOAD_FAILED) still fails the load. */
fzn_persist_err_t fzn_node_peers_load(const fzn_persist_ops_t *ops,
                                      fzn_node_peer_t *out, size_t cap,
                                      size_t *count);

/* How many stored peers the last load passed by, unreadable or filed under a
 * key they do not carry, and in `first`, when given, the key the first of them
 * is filed under. */
size_t fzn_node_peers_passed(uint8_t first[FZN_PUBKEY_LEN]);

#endif /* FZN_NODE_PEER_PERSIST_H */
