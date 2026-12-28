/* The estate's members, proved by their chains, so a note written by one
 * reaches a node that is not paired with it. sec 445.
 *
 * THE GAP, sec 432's: a node admits notes from itself and the nodes it is
 * paired with -- those it pulls from and those it serves. In an estate of
 * three, B pulling from R and C pulling from R, a note C wrote reaches R and
 * is refused at B: C is a member, and B has no way to know it.
 *
 * THE ANSWER IS PROOF-CARRYING, as sec 432 named it: B asks R for R's
 * members, each with the capability chain R holds for it, and B admits a key
 * only when that chain verifies against B's OWN estate root, for the remote
 * capability, with B's own revocations applied. R vouches for nothing; the
 * chain is the proof, so a node that lies about its members can name only
 * keys the estate's root actually granted.
 *
 * ASKED ONLY BY MEMBERS. The question rides the remote hop under the remote
 * capability; a contact's requests reach only the shared notes (sec 436) and
 * never this answer, and a contact is never listed, since a share's chain is
 * not membership.
 *
 * A CHAIN FROM ANOTHER ROOT OF THE ESTATE is admitted where B knows that
 * root: `fzn_chain_verify` reads the root set `revocations` carries (sec
 * 406). One from a root B has not learned is refused, and counted, until it
 * has.
 *
 * Two messages, FZN_CMD_MEMBERS's (9, sec 1085), types 11 and 12, as
 * `node/members_wire.situ` says (sec 1394):
 *
 *   MEMBERS_QUERY   version | type | from u16
 *   MEMBERS         version | type | total u16 | from u16 | count u8 |
 *                   count x ( key 32 | hop_count u8 | hop_count x hop 179 )
 */

#ifndef FZN_NODE_MEMBERS_H
#define FZN_NODE_MEMBERS_H

#include <stddef.h>
#include <stdint.h>

#include "remote.h"
#include "../wire/cmd.h" /* FZN_CMD_MEMBERS, sec 1085 */

#define FZN_NODE_MEMBERS_QUERY 11u
#define FZN_NODE_MEMBERS_REPLY 12u
#define FZN_NODE_MEMBERS_QUERY_LEN 4u
#define FZN_NODE_MEMBERS_HEAD_LEN 7u

/* THE MEMBERS BY BUCKETS, sec 2075 (`node/members_wire.situ`): the sums of
 * the members' keys by bucket, the asker left out, and the members of the
 * buckets whose sums differ, paged as MEMBERS. */
#define FZN_NODE_MEMBERS_SUMS_QUERY 14u
#define FZN_NODE_MEMBERS_SUMS 15u
#define FZN_NODE_MEMBERS_IN_QUERY 16u
#define FZN_NODE_MEMBERS_SUMS_QUERY_LEN 36u
#define FZN_NODE_MEMBERS_SUMS_HEAD_LEN 6u
#define FZN_NODE_MEMBERS_IN_QUERY_LEN 70u
#define FZN_NODE_MEMBERS_BUCKETS_MAX 256u
/* What a member takes to list, about -- its key and a chain of a hop -- where
 * the asker picks how many buckets, sec 2174. */
#define FZN_NODE_MEMBERS_LISTED_LEN (FZN_PUBKEY_LEN + 1u + FZN_HOP_LEN)
/* The largest request a pull writes. */
#define FZN_NODE_MEMBERS_REQUEST_MAX FZN_NODE_MEMBERS_IN_QUERY_LEN

/* THE SERVER: answer a MEMBERS_QUERY from the peers this node holds, a page
 * as large as `reply_cap` takes. Contacts are left out. 0 for anything else,
 * so a caller dispatching on the first byte falls through. A SUMS_QUERY is
 * answered with the sums, and an IN_QUERY with a page of the buckets it
 * names, both without the asker it names (sec 2075). */
size_t fzn_node_members_answer(const fzn_node_config_t *config, const fzn_node_peer_t *peers,
                               size_t peer_count, const uint8_t *request, size_t request_len,
                               uint8_t *reply, size_t reply_cap);

/* How a puller asks: send `request`, fill `reply`. Nonzero on an answer. */
typedef int (*fzn_node_members_ask_t)(void *ctx, const uint8_t *request, size_t request_len,
                                      uint8_t *reply, size_t reply_cap, size_t *reply_len);

typedef enum fzn_node_members_err {
	FZN_NODE_MEMBERS_OK = 0,
	FZN_NODE_MEMBERS_ERR_MALFORMED = -1,
	FZN_NODE_MEMBERS_ERR_NO_ANSWER = -2, /* the peer did not answer */
	FZN_NODE_MEMBERS_ERR_SHAPE = -3      /* it answered with something else */
} fzn_node_members_err_t;

const char *fzn_node_members_err_str(fzn_node_members_err_t err);

/* THE PULLER: every member the peer `ask` reaches lists, each admitted into
 * `out` only when its chain verifies against `root` for `capability` at
 * `now` under `revocations` and names that key. `*count` keys, at most
 * `cap`; `*refused` counts the entries that did not prove, and those past
 * `cap`. */
fzn_node_members_err_t fzn_node_members_pull(fzn_node_members_ask_t ask, void *ask_ctx,
                                             const uint8_t root[FZN_PUBKEY_LEN],
                                             const fzn_cap_id_t *capability, uint64_t now,
                                             const fzn_sign_ops_t *sign,
                                             const fzn_revocation_store_t *revocations,
                                             uint8_t (*out)[FZN_PUBKEY_LEN], size_t cap,
                                             size_t *count, size_t *refused);

/* ---- the pull as steps, sec 636 ------------------------------------------
 *
 * THE SAME PULL, its state in a struct, so the loop can await each page:
 * `fzn_node_members_pull_begin` writes the first request, and each
 * `fzn_node_members_pull_step` takes that request's answer -- NULL for
 * none -- and writes the next, setting `*done` instead when the pull is
 * over; its error is the step's return. `count` and `refused` are the
 * struct's. `fzn_node_members_pull` is these steps driven by its `ask`. The
 * reply each step takes may be as long as a page, 16384 bytes. */
typedef struct fzn_node_members_pulling {
	const uint8_t *root;
	const fzn_cap_id_t *capability;
	uint64_t now;
	const fzn_sign_ops_t *sign;
	const fzn_revocation_store_t *revocations;
	uint8_t (*out)[FZN_PUBKEY_LEN];
	size_t cap, count, refused;
	size_t from, total, pages;
	int phase;
	/* BY BUCKETS, sec 2075: the members the asker holds proved, which it
	 * sums as the peer sums its own, itself and the peer left out; how many
	 * buckets, which differed (only their members are then paged into
	 * `out`), and 1 where the peer answered no sums -- an older host --
	 * and was paged whole. */
	const uint8_t (*known)[FZN_PUBKEY_LEN];
	size_t n_known;
	uint8_t *known_listed;
	uint8_t self[FZN_PUBKEY_LEN], server[FZN_PUBKEY_LEN];
	uint32_t buckets;
	size_t buckets_differ;
	uint8_t wanted[FZN_NODE_MEMBERS_BUCKETS_MAX / 8u];
	int sums_refused;
	/* THE SOONEST A CHAIN PROVED HERE LAPSES, sec 2174, FZN_NO_EXPIRY where
	 * none does: until then, and while no revocation comes, what it proved
	 * holds without being listed again. */
	uint64_t lapses_at;
	/* THE CALLER'S TABLE, GROWN, or NULL: see `fzn_node_members_pull_grow`. */
	uint8_t (**grown)[FZN_PUBKEY_LEN];
	size_t *grown_room;
} fzn_node_members_pulling_t;

fzn_node_members_err_t fzn_node_members_pull_begin(
        fzn_node_members_pulling_t *p, const uint8_t root[FZN_PUBKEY_LEN],
        const fzn_cap_id_t *capability, uint64_t now, const fzn_sign_ops_t *sign,
        const fzn_revocation_store_t *revocations, uint8_t (*out)[FZN_PUBKEY_LEN], size_t cap,
        uint8_t *request, size_t request_cap, size_t *request_len);

/* THE SAME PULL BY SUMS FIRST, sec 2075: `known`, the `n_known` members this
 * host holds proved -- from every peer, kept between rounds -- summed with
 * `self` and `server` left out, against the peer's sums. Where none
 * differs the pull ends with nothing in `out` and every bucket agreeing;
 * where some do, their members are paged: one of `known` is marked in
 * `known_listed` (`n_known` bytes, the caller's, or NULL) and not proved
 * again, and any other is proved as ever into `out`. A
 * peer that answers no sums is paged whole, `sums_refused` set. Which
 * buckets agreed: `fzn_node_members_agreed`. */
fzn_node_members_err_t fzn_node_members_pull_begin_sums(
        fzn_node_members_pulling_t *p, const uint8_t root[FZN_PUBKEY_LEN],
        const fzn_cap_id_t *capability, uint64_t now, const fzn_sign_ops_t *sign,
        const fzn_revocation_store_t *revocations, uint8_t (*out)[FZN_PUBKEY_LEN], size_t cap,
        const uint8_t (*known)[FZN_PUBKEY_LEN], size_t n_known,
        const uint8_t self[FZN_PUBKEY_LEN], const uint8_t server[FZN_PUBKEY_LEN],
        uint8_t *known_listed, uint8_t *request, size_t request_cap, size_t *request_len);

/* WHAT `server` WOULD ANSWER to the sums query `request`, held to know the
 * members `known` and no other, sec 2174: itself and the asker left out. Its
 * length into `reply`, or 0 for another request or no room. */
size_t fzn_node_members_sums_expected(const uint8_t (*known)[FZN_PUBKEY_LEN], size_t n_known,
                                      const uint8_t server[FZN_PUBKEY_LEN], const uint8_t *request, size_t request_len,
                                      uint8_t *reply, size_t reply_cap);

/* 1 WHERE THE PULL, OVER, VOUCHES FOR `key` without listing it: a pull by
 * sums whose bucket for `key` agreed. 0 for a pull read whole. */
int fzn_node_members_agreed(const fzn_node_members_pulling_t *p, const uint8_t key[FZN_PUBKEY_LEN]);

/* EVERY MEMBER THAT PROVES, sec 2074, rather than `cap` of them: after
 * `fzn_node_members_pull_begin`, the pull takes `*table` -- `*room` rows,
 * allocated with malloc or NULL and 0 -- for its `out` and grows it with
 * realloc to what the peer's pages say it lists, setting both. The table
 * stays the caller's, to be pulled into again and freed. A member past
 * the room memory allows is still counted refused. */
void fzn_node_members_pull_grow(fzn_node_members_pulling_t *p, uint8_t (**table)[FZN_PUBKEY_LEN],
                                size_t *room);

fzn_node_members_err_t fzn_node_members_pull_step(fzn_node_members_pulling_t *p,
                                                  const uint8_t *reply, size_t reply_len,
                                                  uint8_t *request, size_t request_cap,
                                                  size_t *request_len, int *done);

#endif /* FZN_NODE_MEMBERS_H */
