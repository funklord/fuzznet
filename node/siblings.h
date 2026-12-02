/*
 * SIBLINGS: the other members of this node's estate, as this node reaches
 * them. sec 579.
 *
 * A member fetches from the peers it has an address for and a pairing to,
 * and siblings are paired with each other by hand or not at all. The holder
 * decided 2026-10-10 that siblings pair one another through the estate:
 * each member carries its own prekey record in its estate stream, and every
 * member keeps the newest one each sibling carried. This module keeps them.
 *
 * A PREKEY RECORD IS PUBLIC BY DESIGN -- a host's agreement key, signed by
 * the host -- so carrying it costs nothing a stranger could use. What makes
 * one worth keeping is who carried it: the record's host must be the key
 * whose stream it is in, and that key a member, which the caller judges
 * (`fzn_node_apply_rank`, as a member setting its own host cell).
 *
 * THE NEWEST PER HOST, by the record's own `created_at`: a clock the host
 * stated about itself, which `prekey/prekey.h` trusts only to order two of
 * one host's records, and that is all it is asked here. An older record
 * arriving late is STALE and changes nothing.
 *
 * Kept in persist slot FZN_PERSIST_SIBLING_PREKEY, one row per host keyed by
 * its key, holding the record as its host signed it (`prekey/prekey.situ`),
 * so the bytes kept are the bytes verified.
 */
#ifndef FZN_NODE_SIBLINGS_H
#define FZN_NODE_SIBLINGS_H

#include <stddef.h>
#include <stdint.h>

#include "../persist/persist.h"
#include "../prekey/prekey.h"
#include "../chain/chain.h" /* fzn_sign_ops_t, FZN_PUBKEY_LEN */

typedef enum fzn_node_siblings_err {
	FZN_NODE_SIBLINGS_OK = 0,
	/* A null argument, or a store without load, save or list. */
	FZN_NODE_SIBLINGS_MALFORMED = -1,
	/* Not a prekey record, its signature does not verify, or its host is
	 * not the key that carried it. */
	FZN_NODE_SIBLINGS_REFUSED = -2,
	/* A record no newer than the one kept for its host. */
	FZN_NODE_SIBLINGS_STALE = -3,
	/* The store would not read, write or list. */
	FZN_NODE_SIBLINGS_BACKEND = -4,
	/* More hosts kept than `cap`: `*count` says how many. sec 704. */
	FZN_NODE_SIBLINGS_ROOM = -5
} fzn_node_siblings_err_t;

const char *fzn_node_siblings_err_str(fzn_node_siblings_err_t err);

/* A FIRST ROOM for `fzn_node_siblings_list`, not a limit: the estate's own
 * machines and its automation, as many as the user has. sec 704. */
#define FZN_NODE_SIBLINGS_MAX 64u

/*
 * KEEP `bytes`, a prekey record carried by `carrier`: OK when it is now the
 * one kept for its host, or is that very record; STALE when the one kept is
 * newer; REFUSED for bytes that are not a record signed by `carrier` about
 * itself.
 */
fzn_node_siblings_err_t fzn_node_siblings_learn(const fzn_persist_ops_t *store,
                                                const fzn_sign_ops_t *verify,
                                                const uint8_t *bytes, size_t len,
                                                const uint8_t carrier[FZN_PUBKEY_LEN]);

/* The prekey record kept for `host`, into `out`: OK, or BACKEND when none is
 * kept or it would not read whole. */
fzn_node_siblings_err_t fzn_node_siblings_prekey(const fzn_persist_ops_t *store,
                                                 const uint8_t host[FZN_PUBKEY_LEN],
                                                 uint8_t out[FZN_PREKEY_LEN_TOTAL]);

/* Every host whose prekey is kept and is not unlinked here (sec 1595),
 * walked into `hosts`: BACKEND when the
 * store will not, ROOM with `*count` the number kept when more than `cap`
 * are. It was BACKEND past `cap`, and every caller read a 65th sibling as a
 * store that would not list. */
fzn_node_siblings_err_t fzn_node_siblings_list(const fzn_persist_ops_t *store,
                                               uint8_t (*hosts)[FZN_PUBKEY_LEN], size_t cap,
                                               size_t *count);

/*
 * UNLINKING A SIBLING, sec 1595: this host sends `host` nothing more, pairs
 * to it no more, and names it to nobody -- `fzn_node_siblings_list` passes
 * over it -- until it is linked again. It is what a lost device is SENT,
 * and only that: it revokes nothing, so the device may still ask for
 * whatever its grants allow (a revocation by k votes ends that), and it is
 * this host's alone, so the user's other hosts send to it until each is
 * told. `at_us` is when, kept for the listing. OK, MALFORMED for a store
 * that cannot save, BACKEND when it would not.
 */
fzn_node_siblings_err_t fzn_node_siblings_unlink(const fzn_persist_ops_t *store,
                                                 const uint8_t host[FZN_PUBKEY_LEN],
                                                 uint64_t at_us);

/* LINKED AGAIN: the mark gone, the host listed, paired and sent to as
 * before. OK when it is gone, never having been there included;
 * MALFORMED for a store that cannot forget. */
fzn_node_siblings_err_t fzn_node_siblings_relink(const fzn_persist_ops_t *store,
                                                 const uint8_t host[FZN_PUBKEY_LEN]);

/* UNLINKED BY THE ESTATE, sec 1606: whether the user's hosts were told to
 * send `host` nothing, `host/unlinked` on its cell, as fuzznetd reads its
 * settings. Set once by the daemon, NULL for none; a host it names is
 * unlinked as one marked here is, by every caller of the functions below. */
typedef int (*fzn_node_siblings_estate_fn)(void *ctx, const uint8_t host[FZN_PUBKEY_LEN]);
void fzn_node_siblings_estate(fzn_node_siblings_estate_fn unlinked, void *ctx);

/* 1 when the estate has unlinked `host` (sec 1606), 0 when not or none says. */
int fzn_node_siblings_unlinked_estate(const uint8_t host[FZN_PUBKEY_LEN]);

/* 1 when `host` is unlinked here or by the estate, with when it was
 * unlinked here into `at_us` (may be NULL; 0 for the estate's alone); 0
 * when it is not, or the mark will not read. */
int fzn_node_siblings_unlinked(const fzn_persist_ops_t *store, const uint8_t host[FZN_PUBKEY_LEN],
                               uint64_t *at_us);

/* Every host unlinked here, and every sibling the estate has unlinked
 * (sec 1606), walked into `hosts` as `fzn_node_siblings_list` walks the
 * linked: the hosts it passes over, for a listing that says so. */
fzn_node_siblings_err_t fzn_node_siblings_list_unlinked(const fzn_persist_ops_t *store,
                                                        uint8_t (*hosts)[FZN_PUBKEY_LEN],
                                                        size_t cap, size_t *count);

#endif /* FZN_NODE_SIBLINGS_H */
