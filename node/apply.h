/* What a node does with the journal it holds: each object applied to the
 * subsystem that keeps its kind. project.md sec 503, stage 3b of sec 500.
 *
 * `node/journal.h` keeps and moves the estate streams; since sec 502 each
 * record's body is a signed object whole, under its tag. This reads every
 * stream from what has been applied to what has been received and hands each
 * object on:
 *
 *     a grant's hop          to the grant index below
 *     a root change or a     to the roots (`fzn_node_roots_learn`)
 *       setting of k, or a root's retention setting
 *     a vote, a withdrawal,  to `fzn_node_votes_take`, with the signer's
 *       a confirmation, an     chain rebuilt from the index -- the
 *       admin's retention      admission the retired vote stream's items
 *       setting, a roster      took, sec 505
 *       record, a succession
 *
 * CHAINS ARE NOT CARRIED, THEY ARE REBUILT. A grant is itself an act, logged
 * by its grantor (sec 497) and so in the grantor's stream; the index holds
 * every grant applied, and a signer's chain is walked up through it, grantee
 * to grantor, until a root. A root needs none.
 *
 * AN OBJECT WHOSE CHAIN IS NOT HERE YET WAITS, its stream stopped there and
 * not marked applied, because a grant in another stream may arrive later in
 * this round or the next. One that has a chain and is still refused is marked
 * applied and skipped: asking again would refuse it again. Passes repeat
 * within a round while one makes progress, so a grant applied in one stream
 * releases a vote waiting in another.
 *
 * APPLYING IS IDEMPOTENT, as every subsystem's admission is, so a restart --
 * whose journal replays with nothing yet marked applied -- applies everything
 * again and changes nothing.
 *
 * ONE INDEX PER JOURNAL. A grant is marked applied in the journal once, and
 * only the context that applied it holds it in its index, so a second
 * context over the same journal never sees it and every vote under it waits
 * for ever. The daemon keeps one context; a caller wanting another over the
 * same journal carries the index across (sec 505).
 */

#ifndef FZN_NODE_APPLY_H
#define FZN_NODE_APPLY_H

#include <stddef.h>
#include <stdint.h>

#include "journal.h"
#include "revoke.h"
#include "../state/setting.h"

/* THE INDEX'S OWN ROOM, not a limit, sec 704: every pairing and admin
 * grant in the estate, each once, held here until the caller gives it
 * more (`fzn_node_apply_use_grants`), told it needs more by a round that
 * stops on a full index. Past 256 a grant was once refused and lost, and
 * every act under it waited for ever. */
#define FZN_NODE_APPLY_GRANTS_MAX 256u

/* The most passes over the streams one round makes. Each pass applies
 * whatever the last one released; this many releases a chain as deep as a
 * chain may be, with one to spare. */
#define FZN_NODE_APPLY_PASSES (FZN_CHAIN_MAX_HOPS + 1u)

typedef struct fzn_node_grant {
	uint8_t hop[FZN_HOP_LEN];
	uint8_t grantor[FZN_PUBKEY_LEN];
	uint8_t grantee[FZN_PUBKEY_LEN];
	fzn_cap_id_t capability;
	/* THE CHAIN WALK'S OWN: that the grantee reached no root with
	 * `dead_left` hops left, in walk `dead_walk`. sec 700, 704. */
	uint32_t dead_walk;
	size_t dead_left;
	/* THE INDEX'S OWN, sec 969: chains by grantee and by hop, each a
	 * grant's place plus one, 0 ending one. A slot holds the first and
	 * last of the chain hashed to its place, used or not, so the index
	 * needs no room but the table's. */
	uint32_t first_by_grantee, last_by_grantee, next_by_grantee;
	uint32_t first_by_hop, last_by_hop, next_by_hop;
} fzn_node_grant_t;

struct fzn_node_roots;
struct fzn_node_roster;
struct fzn_node_successions;
struct fzn_reconcile_settled;

typedef struct fzn_node_apply {
	fzn_node_journal_t *journal;
	fzn_revocation_store_t *revocations;
	struct fzn_node_roots *roots;        /* NULL: the pinned root alone */
	struct fzn_node_roster *roster;      /* NULL: roster records refused */
	struct fzn_node_successions *successions;  /* NULL: successions refused */
	struct fzn_node_settings *settings;  /* NULL: settings refused, sec 540 */
	/* The clock a member chain's expiry is judged at; NULL judges none
	 * expired. */
	uint64_t (*now)(void);
	const fzn_persist_ops_t *store;
	const uint8_t *root;                 /* the pinned root */
	const fzn_cap_id_t *capability;      /* a member's grant */
	const fzn_cap_id_t *admin_capability;  /* an admin's grant, or NULL */
	const fzn_sign_ops_t *sign;
	const fzn_hash_ops_t *hash;
	/* AN EXTENSION'S KINDS, sec 675, or NULL: an object of the consumer
	 * half (a tag of 1 to 127), signed by `signer`, handed over -- 1
	 * applied, 0 refused, -1 to wait, its stream stopped there until a
	 * later round. With none, such a record is skipped as any kind not
	 * applied here is, still kept and still served, and a host whose
	 * build learns the kind applies it at its next start, the journal
	 * replaying from the beginning. */
	int (*extension)(void *ctx, uint32_t kind, const uint8_t *body, size_t len,
	                 const uint8_t signer[FZN_PUBKEY_LEN]);
	void *extension_ctx;
	/* A STAGED CHANGE OR ITS CONFIRM, sec 873 (`node/stage.h`), signed by
	 * the record's issuer: 1 held or let go, 0 refused. NULL refuses it,
	 * as a build with no stages would. */
	int (*stage)(void *ctx, const uint8_t *body, size_t len,
	             const uint8_t signer[FZN_PUBKEY_LEN]);
	void *stage_ctx;
	/* THIS HOST, sec 2192, or NULL: where its own removal of a contact comes in its stream
	 * after an add of its own that it had lost, that add is removed too, by `id` under
	 * `authority`, and `removed_again` told of it unless NULL. */
	const fzn_node_identity_t *id;
	const fzn_node_authority_t *authority;
	void (*removed_again)(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN], size_t adds, int logged);
	void *removed_again_ctx;
	/* WHAT RECONCILING NEED NOT DO AGAIN, sec 1882 (`node/reconcile.h`); NULL
	 * does it every round. */
	struct fzn_reconcile_settled *settled;
	/* THE GRANT INDEX: `grants_own` until the caller gives it a larger
	 * table; NULL reads as that. `grants_wanted` is how large it must be
	 * when a grant found it full, 0 otherwise. */
	fzn_node_grant_t *grants;
	size_t grants_cap, grants_used, grants_wanted;
	size_t grants_passed; /* rows the last load passed by, sec 2440 */
	/* WHAT THE INDEX WAS BUILT OVER, sec 969: read only while these are
	 * the table's, else every grant is scanned as before. */
	const fzn_node_grant_t *indexed_grants;
	size_t indexed_used, indexed_cap;
	/* THE REVOCATIONS' GENERATION the votes were last put in order at, sec 2220
	 * (`fzn_node_votes_settle`): 0 for never. */
	uint64_t votes_at;
	/* THE ROOT RECORDS HELD when the settings were filed last, one more than
	 * counted, sec 2257. */
	size_t roots_at;
	size_t admins_of; /* the grants there were when admins' chains were last looked at */
	/* A ROUND CUT, sec 2278: with `slice_ms` and a clock a round stops once it has gone on for so
	 * long, one object at the least having been tried, and the next goes on from the same stream.
	 * 0 takes all there is. */
	uint64_t (*mono_ms)(void);
	uint32_t slice_ms;
	size_t cut_at;
	fzn_node_grant_t grants_own[FZN_NODE_APPLY_GRANTS_MAX];
} fzn_node_apply_t;

typedef struct fzn_node_apply_tally {
	size_t applied;   /* objects a subsystem took */
	size_t grants;    /* grants indexed */
	size_t contacts;  /* contacts added on another member, among the applied */
	size_t ways;      /* settings and prekeys among them: where a member is, what pairs with it */
	size_t refused;   /* objects refused with a chain, or of no kind applied */
	size_t waiting;   /* streams stopped at an object whose chain is not here */
	int more;         /* 1 where the round was cut, sec 2278: another goes on from there */
} fzn_node_apply_tally_t;

/* ONE ROUND: every followed stream, from applied to received, in passes until
 * one makes no progress. MALFORMED for a context missing its journal, store,
 * revocations, root, capability, signer or hash; NOT_SAVED when a subsystem
 * admitted an object and could not keep it; REFUSED when the revocation
 * store or the grant index is full, the object left unmarked for the next
 * round. */
fzn_node_pull_err_t fzn_node_apply_round(fzn_node_apply_t *ap, fzn_node_apply_tally_t *tally);

typedef enum fzn_node_apply_outcome {
	FZN_NODE_APPLY_APPLIED = 0,
	/* Its signer's chain is not here yet; offered again, it may apply. */
	FZN_NODE_APPLY_WAITING = 1,
	/* Judged and refused, or of no kind applied. */
	FZN_NODE_APPLY_REFUSED = 2,
	/* Admitted and not kept: the store would not, or a table is full. */
	FZN_NODE_APPLY_NOT_SAVED = 3
} fzn_node_apply_outcome_t;

/*
 * ONE OBJECT ALONE, sec 550: an estate object that came by reconciliation
 * rather than in a journal record, judged exactly as one in a record is --
 * by the same switch, under the chain of its OWN signer, read from the
 * object (a revocation's issuer, every other kind's byte 2). A record's
 * issuer and its object's signer are one key on every honest path, so the
 * object needs no record around it to say who signed it.
 */
fzn_node_apply_outcome_t fzn_node_apply_object(fzn_node_apply_t *ap, const uint8_t *object,
                                               size_t len, fzn_node_apply_tally_t *tally);

/*
 * THE GRANT INDEX FROM THE STORE, sec 545: every grant kept in slot
 * FZN_PERSIST_GRANT added to the index, so chains are rebuilt without
 * replaying a journal that may have been cut. Called before the first
 * round. 1 with `*loaded` counting the grants added; 0 when the store
 * cannot walk or read now, or the index is full -- `grants_wanted` then set,
 * and the load taken again once it is given room. A row that is no grant, or
 * is filed under another's place, is passed by and counted in
 * `grants_passed`, sec 2440: what it granted is not in force until the grant
 * comes again.
 */
int fzn_node_apply_load_grants(fzn_node_apply_t *ap, size_t *loaded);

/* A LARGER INDEX OF THE CALLER'S, sec 704: `grants` of `capacity`, which
 * must outlive `ap`, what is held copied over. 0 for one smaller than what
 * is held. */
int fzn_node_apply_use_grants(fzn_node_apply_t *ap, fzn_node_grant_t *grants, size_t capacity);

/* A SIGNER'S CHAIN for `capability`, from the index: the grants walked up
 * from `key` to a root, root first, into `hops`. 1 with `*hop_count` set --
 * zero for a root -- or 0 when the index does not reach a root from `key`. */
int fzn_node_apply_chain(const fzn_node_apply_t *ap, const uint8_t key[FZN_PUBKEY_LEN],
                         const fzn_cap_id_t *capability,
                         uint8_t hops[FZN_CHAIN_MAX_HOPS][FZN_HOP_LEN], size_t *hop_count);

/* THE SAME OF WHAT `key` IS NOW, sec 1758: a root removed since is none, and
 * reaches a root by its own grants or not at all. The one above answers of an
 * act made while its signer stood. */
int fzn_node_apply_chain_now(const fzn_node_apply_t *ap, const uint8_t key[FZN_PUBKEY_LEN],
                             const fzn_cap_id_t *capability,
                             uint8_t hops[FZN_CHAIN_MAX_HOPS][FZN_HOP_LEN], size_t *hop_count);

/* A CHAIN FROM `first` ITSELF and no other root, sec 1864: what is shown to somebody who
 * knows this estate by its first key alone -- a contact, a stranger handed a card, a group.
 * The two above stop at the first root they meet, and a device let in from a second
 * computer in charge was nobody's to any of them. 0 where no chain reaches so far. */
int fzn_node_apply_chain_from(const fzn_node_apply_t *ap, const uint8_t key[FZN_PUBKEY_LEN],
                              const fzn_cap_id_t *capability, const uint8_t first[FZN_PUBKEY_LEN],
                              uint8_t hops[FZN_CHAIN_MAX_HOPS][FZN_HOP_LEN], size_t *hop_count);

/* WHETHER `key` HOLDS `capability`, sec 567: a root standing now does; any other key by a
 * chain from a root among the grants this node indexed, verified now --
 * expired or revoked, it does not. */
int fzn_node_apply_holds(const fzn_node_apply_t *ap, const uint8_t key[FZN_PUBKEY_LEN],
                         const fzn_cap_id_t *capability);

/* WHETHER `hops`, `n` of them and the root's first, as somebody SHOWS them, grant `capability`
 * to `key` now, sec 2380: none of them need be in the index, and nothing is kept. The first is by
 * a root, and by one that stood as it made that grant; each is signed by the one before; none has
 * run out or is taken back. */
int fzn_node_apply_proves(const fzn_node_apply_t *ap, const uint8_t key[FZN_PUBKEY_LEN], const uint8_t (*hops)[FZN_HOP_LEN],
                          size_t n, const fzn_cap_id_t *capability);

/*
 * A SETTER'S RANK for a setting of `scope` about `about`, sec 540, as it stands
 * now (an act already made is judged here by what its signer was): ROOT for a
 * root; ADMIN for a key whose admin chain, from the index, the revocation
 * store admits and who stands as one (`fzn_revocation_admin_stands`: voted out
 * or not confirmed, it is judged as the member it may still be, sec 2220); HOST
 * for a key setting its own host-scoped cell whose member chain verifies. 1 with `*rank` set; 0 when no chain reaches a root yet, so
 * the setting waits; -1 when a chain is here and grants neither. A node's own
 * write is judged by this before it is written (`node/settings.h`).
 */
int fzn_node_apply_rank(const fzn_node_apply_t *ap, const uint8_t key[FZN_PUBKEY_LEN],
                        fzn_scope_t scope, const uint8_t about[FZN_SUBJECT_LEN],
                        fzn_setting_rank_t *rank);

/*
 * WHETHER AN ACT STILL STANDS, sec 706: `act` (the hash of an object `key`
 * signed, judged at `rank` when it arrived) under the cut of every
 * revocation on `key`'s chain, as the roster judges its writers. A root's
 * act counts as the root set says; 1 also where no chain is indexed now, or
 * no revocation store is kept, so nothing new is refused for want of one.
 */
int fzn_node_apply_act_stands(const fzn_node_apply_t *ap, const uint8_t key[FZN_PUBKEY_LEN],
                              fzn_setting_rank_t rank, const uint8_t act[FZN_SUBJECT_LEN]);

#endif /* FZN_NODE_APPLY_H */
