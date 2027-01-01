/*
 * RECONCILIATION: one node bringing what it holds of the estate's state up
 * to what a peer holds. project.md sec 551; `node/reconcile_wire.situ` is the
 * wire contract.
 *
 * Every round, with every pull peer -- the holder's "never merely a one-shot
 * process" (sec 550). A class whose digest agrees costs one message. One
 * that does not has its ids paged, and the objects this node lacks fetched
 * by id and applied by `fzn_node_apply_object`, which judges each exactly
 * as a journal record is judged. An object whose signer's chain is not here
 * yet is not kept, so it is lacked again and fetched again next round:
 * waiting is the steady state of an object that arrived early, not an
 * error.
 *
 * WHAT THIS CANNOT DO is take anything away. Reconciliation is a union of
 * signed objects, and what is superseded is decided by each class's own
 * rules where it is applied -- a newer setting over an older, a withdrawal
 * over its revocation. A peer holding less is never a reason to hold less.
 */
#ifndef FZN_NODE_RECONCILE_H
#define FZN_NODE_RECONCILE_H

#include "../wire/cmd.h"
#include <stddef.h>
#include <stdint.h>

#include "apply.h"
#include "buckets.h"
#include "holdings.h"


typedef enum fzn_reconcile_type {
	FZN_RECONCILE_DIGEST_QUERY = 1,
	FZN_RECONCILE_DIGEST = 2,
	FZN_RECONCILE_IDS_QUERY = 3,
	FZN_RECONCILE_IDS = 4,
	FZN_RECONCILE_OBJECTS_QUERY = 5,
	FZN_RECONCILE_OBJECTS = 6,
	FZN_RECONCILE_BASE_QUERY = 7,
	FZN_RECONCILE_BASE = 8,
	/* Append-only kinds by bucket, sec 564. */
	FZN_RECONCILE_BUCKETS_QUERY = 9,
	FZN_RECONCILE_BUCKETS = 10,
	FZN_RECONCILE_BUCKET_IDS_QUERY = 11,
	FZN_RECONCILE_BUCKET_IDS = 12,
	FZN_RECONCILE_ITEM_QUERY = 13,
	FZN_RECONCILE_ITEM = 14,
	/* The same items pushed, sec 569. */
	FZN_RECONCILE_ITEM_PUT = 15,
	FZN_RECONCILE_ITEM_TOOK = 16,
	/* Whether a host has what another is about to give up, sec 1883:
	 * `node/handover.h`'s. */
	FZN_RECONCILE_HELD_QUERY = 17,
	FZN_RECONCILE_HELD = 18,
	FZN_RECONCILE_CARD_QUERY = 19,
	FZN_RECONCILE_CARD = 20,
	FZN_RECONCILE_ROW_PUT = 21,
	/* A class by sums, sec 2093: its ids summed by bucket, and the ids of the
	 * buckets that differ, answered as IDS. */
	FZN_RECONCILE_CLASS_SUMS_QUERY = 22,
	FZN_RECONCILE_CLASS_SUMS = 23,
	FZN_RECONCILE_CLASS_BUCKET_IDS_QUERY = 24,
	/* A push asking for the rule that takes it, and the answer naming it,
	 * sec 2102. */
	FZN_RECONCILE_ITEM_PUT_RULED = 25,
	FZN_RECONCILE_ITEM_TOOK_RULED = 26,
	/* A round's first questions in one message, sec 2141. */
	FZN_RECONCILE_OPENING_QUERY = 27,
	FZN_RECONCILE_OPENING = 28,
	/* Many items of one bucket in one ask, sec 2253. */
	FZN_RECONCILE_ITEMS_QUERY = 29,
	FZN_RECONCILE_ITEMS = 30,
	/* A host's own going, sec 2256: `node/handover.h`'s. */
	FZN_RECONCILE_LEAVE_QUERY = 31,
	FZN_RECONCILE_LEAVE = 32,
	/* The lists of many buckets in one ask, sec 2278. */
	FZN_RECONCILE_LISTS_QUERY = 33,
	FZN_RECONCILE_LISTS = 34
} fzn_reconcile_type_t;

/* What a receiver says of a pushed item: `node/reconcile_wire.situ`'s
 * fzn_reconcile_took. */
typedef enum fzn_reconcile_took {
	FZN_RECONCILE_TOOK_MORE = 0,
	FZN_RECONCILE_TOOK_KEPT = 1,
	FZN_RECONCILE_TOOK_HELD = 2,
	FZN_RECONCILE_TOOK_REFUSED = 3,
	FZN_RECONCILE_TOOK_NOT_WANTED = 4
} fzn_reconcile_took_t;

/* Whether a host has a row: fzn_reconcile_has. */
typedef enum fzn_reconcile_has {
	FZN_RECONCILE_HAS_NO = 0,
	FZN_RECONCILE_HAS_ANOTHER = 1,
	FZN_RECONCILE_HAS_SAME = 2
} fzn_reconcile_has_t;

/* The fixed parts, from `node/reconcile_wire.situ.map`. */
#define FZN_RECONCILE_DIGEST_QUERY_LEN 2u
#define FZN_RECONCILE_DIGEST_HEAD_LEN 3u
#define FZN_RECONCILE_CLASS_LEN 37u
#define FZN_RECONCILE_IDS_QUERY_LEN 7u
#define FZN_RECONCILE_IDS_HEAD_LEN 13u
#define FZN_RECONCILE_OBJECTS_QUERY_HEAD_LEN 4u
#define FZN_RECONCILE_OBJECTS_HEAD_LEN 5u
#define FZN_RECONCILE_OBJECT_MAX 2048u
#define FZN_RECONCILE_BASE_QUERY_LEN 46u
#define FZN_RECONCILE_BASE_HEAD_LEN 52u
#define FZN_RECONCILE_BUCKETS_QUERY_LEN 7u
#define FZN_RECONCILE_BUCKETS_HEAD_LEN 13u
#define FZN_RECONCILE_BUCKET_LEN 76u
#define FZN_RECONCILE_BUCKET_IDS_QUERY_LEN 43u
#define FZN_RECONCILE_BUCKET_IDS_HEAD_LEN 49u
#define FZN_RECONCILE_ITEM_QUERY_LEN 39u
#define FZN_RECONCILE_ITEM_HEAD_LEN 45u
#define FZN_RECONCILE_ITEMS_QUERY_LEN 139u
#define FZN_RECONCILE_ITEMS_HEAD_LEN 9u
#define FZN_RECONCILE_ONE_HEAD_LEN 3u
/* The places of a bucket one ITEMS_QUERY covers, a bit each. */
#define FZN_RECONCILE_MANY_MAX 512u
#define FZN_RECONCILE_LISTS_QUERY_HEAD_LEN 4u
#define FZN_RECONCILE_LIST_FROM_LEN 40u
#define FZN_RECONCILE_LISTS_HEAD_LEN 3u
/* The buckets one LISTS_QUERY names, within a request; the longest list asked for
 * with others, and the most ids answered of one. */
#define FZN_RECONCILE_LISTS_MAX 48u
#define FZN_RECONCILE_LIST_SHORT 64u
#define FZN_RECONCILE_ITEM_PUT_HEAD_LEN 81u
#define FZN_RECONCILE_ITEM_TOOK_LEN 40u
#define FZN_RECONCILE_ITEM_TOOK_RULED_LEN 49u
/* A rule's id as a receiver names it, node/rule_load.h's FZN_RULE_ID_LEN. */
#define FZN_RECONCILE_RULE_LEN 8u
#define FZN_RECONCILE_CLASS_SUMS_QUERY_LEN 5u
#define FZN_RECONCILE_CLASS_SUMS_HEAD_LEN 9u
#define FZN_RECONCILE_CLASS_BUCKET_IDS_QUERY_LEN 137u
/* A CLASS'S IDS A BUCKET, about, when it is compared by sums (sec 2093): a
 * class of n ids is asked in n / 16 buckets, a power of two up to
 * FZN_BUCKET_SUM_MAX -- 16 bytes of sums for every 16 ids, where a differing
 * bucket lists its 16 at 32 bytes each. A class of 16 or fewer is listed
 * whole, as before. */
#define FZN_RECONCILE_CLASS_IDS_A_BUCKET 16u
/* The most bytes one pushed piece carries: a request is put back together
 * up to 32 KiB (sec 447), and this leaves its head and envelope room. */
#define FZN_RECONCILE_PIECE_MAX 2048u
/* Pushes a receiver holds part of at once, one per sender and item; past
 * it the oldest is let go and resent from its start. */
#define FZN_RECONCILE_STAGED_MAX 8u
/* The longest bridge of spine entries a rebase takes, 25 MB of them, asked for
 * and held a page at a time: a host that joins needs one for every act cut
 * since the stream began, which 4096 did not reach (sec 2224). */
#define FZN_RECONCILE_BRIDGE_MAX 262144u

/* The most ids one OBJECTS_QUERY names. */
#define FZN_RECONCILE_ASK_MAX 32u

/* The smallest reply buffer either side may use: a DIGEST of every class,
 * or one whole object of the largest size. */
#define FZN_RECONCILE_REPLY_MIN (FZN_RECONCILE_OBJECTS_HEAD_LEN + 2u + FZN_RECONCILE_OBJECT_MAX)

typedef enum fzn_reconcile_err {
	FZN_RECONCILE_OK = 0,
	/* A null argument, or a reply buffer under FZN_RECONCILE_REPLY_MIN. */
	FZN_RECONCILE_ERR_MALFORMED = -1,
	/* The peer did not answer. */
	FZN_RECONCILE_ERR_NO_ANSWER = -2,
	/* The peer answered something that is not one of these messages. */
	FZN_RECONCILE_ERR_SHAPE = -3,
	/* This node's own store would not list or keep. */
	FZN_RECONCILE_ERR_STORE = -4,
	/* A witness gave a different entry for a sequence of a bridge, sec
	 * 557: one of the two peers is not telling the stream as it was, and
	 * nothing moved. */
	FZN_RECONCILE_ERR_CONFLICT = -5,
	/* A stream said to begin further on, and nothing its key signed shown for it. */
	FZN_RECONCILE_ERR_UNSHOWN = -6
} fzn_reconcile_err_t;

const char *fzn_reconcile_err_str(fzn_reconcile_err_t err);

/* THE SERVER: answer one message from what `store` holds, and a stream's
 * base and spine from `journal` (NULL answers no BASE_QUERY). 0 when
 * `request` is not one of these messages, so a caller dispatching on the
 * first byte falls through. */
size_t fzn_reconcile_answer(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash,
                            fzn_node_journal_t *journal, const uint8_t *request,
                            size_t request_len, uint8_t *reply, size_t reply_cap);

/* WHICH BUCKETS ONE CALLER IS SERVED, sec 567: nonzero for a bucket of
 * `kind` about `subject` it may hold. A caller holding the retention
 * capability is served every bucket; one without it, only its own. */
typedef struct fzn_reconcile_gate {
	int (*serves)(void *ctx, fzn_buckets_kind_t kind, const uint8_t subject[FZN_PUBKEY_LEN]);
	void *ctx;
	/* ONE ITEM ASKED BY ID, sec 599, served where its bucket is not (may
	 * be NULL): a piece to the host whose item it is a piece of, which
	 * counts and rebuilds its pieces from their keepers. */
	int (*serves_item)(void *ctx, fzn_buckets_kind_t kind,
	                   const uint8_t subject[FZN_PUBKEY_LEN],
	                   const uint8_t id[FZN_BUCKETS_ID_LEN]);
	/* ONE THIS HOST IS ABOUT TO LET GO, sec 2217 (may be NULL): whoever asks
	 * whether it is held (`fzn_reconcile_peer_holds`), to let go of its own, is
	 * told that it is not. Its bytes are served for as long as they are here. */
	int (*going)(void *ctx, fzn_buckets_kind_t kind, const uint8_t id[FZN_BUCKETS_ID_LEN]);
} fzn_reconcile_gate_t;

/* `fzn_reconcile_answer`, with the buckets of append-only kinds answered
 * through `gate` (NULL serves every one): a bucket the caller may not hold
 * is not listed, names no ids, and its items answer as not held -- the
 * same answers a node that holds none of it gives. */
size_t fzn_reconcile_answer_gated(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash,
                                  fzn_node_journal_t *journal, const fzn_reconcile_gate_t *gate,
                                  const uint8_t *request, size_t request_len, uint8_t *reply,
                                  size_t reply_cap);

/* WHERE AN APPEND-ONLY KIND'S ITEM GOES, declared below; a server taking
 * pushed items files them through it. */
struct fzn_reconcile_filer;

/*
 * WHAT NEED NOT BE DONE AGAIN, sec 1882, in memory alone. Two nodes that let
 * different items go list different ids for good, so their buckets never
 * agree: each round asked the peer, one at a time, for every id it lists and
 * no longer has. And an object judged here and not kept -- a setting a newer
 * one had replaced -- was fetched and judged anew each round. So it is
 * noted, for FZN_RECONCILE_SETTLED_S:
 *
 *   - an item PEER listed and answered nothing for;
 *   - two digests of a bucket that were gone through with nothing to do;
 *   - an object judged and not kept, while who may say what, as this node
 *     holds it, does not change;
 *   - a class whose ids were gone through with none lacking, while the peer's
 *     digest of it is the same.
 *
 * AND HOW FAR A BUCKET WAS GONE THROUGH with PEER, sec 1884: its ids are listed
 * in the order they were taken, so where nothing before a place was lacking,
 * the next round goes on from there. One item a minute in a month of them had
 * every id of the month listed, twice for each peer, every round. Where the id
 * at that place is another now, the list is not the one it was, and it is
 * gone through from its start; as it is every FZN_RECONCILE_SETTLED_S.
 * AND THE LAST ID ALONE DOES NOT SAY SO, sec 2209: a line let go has the list's
 * newest put in its place, before the one gone on from. So the ids gone through are
 * summed, and where they with the rest do not make the bucket's digest, nothing is
 * noted of it, and the next round goes through it from its start.
 *
 * Forgetting costs one more ask, so a table that cannot grow is emptied.
 * Zeroed to begin with, and `hash` set; the caller sets `peer` (its key) and
 * `now` (seconds) before each peer is gone through.
 */
#define FZN_RECONCILE_SETTLED_S 21600u
typedef struct fzn_reconcile_settled {
	const fzn_hash_ops_t *hash;
	uint8_t peer[FZN_PUBKEY_LEN];
	uint64_t now;
	struct fzn_reconcile_settled_row {
		uint8_t key[32];
		uint64_t until; /* 0: an empty place */
	} *rows;
	size_t cap, used;
	struct fzn_reconcile_through {
		uint8_t key[32];
		uint64_t until;
		/* THE PEER'S IDS gone through, the last of them; and for what is pushed,
		 * this node's. */
		uint64_t theirs, mine;
		uint8_t last_theirs[32], last_mine[32];
		/* THE SUM of those ids, sec 2209: what a bucket's digest is of. */
		uint8_t sum_theirs[32], sum_mine[32];
	} *through;
	size_t through_cap, through_used;
} fzn_reconcile_settled_t;

/* Its memory given back, and nothing noted. */
void fzn_reconcile_settled_free(fzn_reconcile_settled_t *s);

/* EVERYTHING ONE CALLER'S REQUEST IS ANSWERED FROM, sec 569: the store,
 * the journal (NULL answers no BASE_QUERY), the gate (NULL serves every
 * bucket), and for pushed items the kind's filer -- NULL takes none -- and
 * the sender, whose pieces are staged apart from any other's. */
typedef struct fzn_reconcile_server {
	const fzn_persist_ops_t *store;
	const fzn_hash_ops_t *hash;
	fzn_node_journal_t *journal;
	const fzn_reconcile_gate_t *gate;
	/* EACH KIND'S FILER, sec 570: what takes its pushed items, and reads the
	 * items it keeps itself. NULL takes none, and serves no large item. */
	const struct fzn_reconcile_filer *takers[FZN_BUCKETS_KINDS];
	const uint8_t *sender;
} fzn_reconcile_server_t;

/* EVERY MESSAGE OF THE EXCHANGE, answered: the classes, the bases, the
 * buckets through the gate, and a pushed item staged, checked and filed
 * once whole. 0 for what is none of them. */
size_t fzn_reconcile_serve(const fzn_reconcile_server_t *srv, const uint8_t *request,
                           size_t request_len, uint8_t *reply, size_t reply_cap);

/* How a node reaches its peer: send `request`, fill `reply`, 1 for an
 * answer. The shape every pull here takes. */
typedef int (*fzn_reconcile_ask_t)(void *ctx, const uint8_t *request, size_t request_len,
                                   uint8_t *reply, size_t reply_cap, size_t *reply_len);

typedef struct fzn_reconcile_tally {
	size_t classes;  /* classes whose digest differed */
	size_t lacked;   /* ids the peer holds and this node does not */
	size_t applied;  /* objects fetched, applied and held since */
	size_t unkept;   /* objects judged good and not kept: a newer one stands */
	size_t waiting;  /* objects whose signer's chain is not here yet */
	size_t refused;  /* objects judged and refused, or not of their class */
	size_t full;     /* classes too large to list, here or there */
	/* THE LAST OBJECT REFUSED, sec 737, so a caller can say which: its
	 * class, and where it is a record its issuer's first bytes, stream and
	 * kind. `refused_class` 0 when none was. */
	uint8_t refused_class;
	uint8_t refused_issuer[4];
	uint32_t refused_stream;
	uint32_t refused_kind;
	/* BY SUMS, sec 2093: classes whose sums the peer answered, and of
	 * theirs, the buckets that differed and the ids those listed. */
	size_t summed, buckets_differ, ids_listed;
} fzn_reconcile_tally_t;

/* WHERE A NOTE CLAIM GOES, sec 555: one note record, filed by the notes
 * store's own path (`fzn_node_notes_file`), answered as an object applied
 * would be -- WAITING for a writer not admitted yet. */
typedef struct fzn_reconcile_notes {
	fzn_node_apply_outcome_t (*file)(void *ctx, const uint8_t *record, size_t len);
	void *ctx;
} fzn_reconcile_notes_t;

/* WHERE AN APPEND-ONLY KIND'S ITEM GOES, sec 564: one item of (subject,
 * month), judged and filed by its kind's own path -- a message line by its
 * writer's signature and the messages store (`fzn_node_messages_file`) --
 * answered as an object applied would be. WANTED (may be NULL) says
 * whether this node would hold a bucket, its retention rules asked (sec
 * 566); asked only of a bucket that differs from the peer's, and one not
 * wanted is neither listed nor fetched. */
typedef struct fzn_reconcile_filer {
	fzn_node_apply_outcome_t (*file)(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN],
	                                 uint32_t month, const uint8_t *item, size_t len);
	int (*wanted)(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month);
	void *ctx;
	/* AN ITEM PAST FZN_BUCKETS_ITEM_MAX, sec 570, the kind's to keep: its
	 * pieces handed to STAGE in order as they come, from 0, and FINISH once
	 * all `total` are there -- the kind checks the whole hashes to `id`,
	 * then judges and files it, answering as `file` does. READ gives
	 * `n` bytes from `offset` of one it holds, named by its ref, to serve
	 * or push. Each NULL where the kind has no large items. */
	int (*stage)(void *ctx, const uint8_t id[FZN_BUCKETS_ID_LEN], uint64_t total,
	             uint64_t offset, const uint8_t *bytes, size_t n);
	fzn_node_apply_outcome_t (*finish)(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN],
	                                   uint32_t month, const uint8_t id[FZN_BUCKETS_ID_LEN],
	                                   uint64_t total);
	int (*read)(void *ctx, const uint8_t *ref, size_t ref_len, uint64_t offset, uint8_t *out,
	            size_t n);
	/* A BUCKET `wanted` DECLINED, sec 792, with the items the peer holds
	 * of it: told so the kind can say what its rules kept off this node.
	 * NULL where nobody asks. */
	void (*passed_over)(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
	                    uint64_t count);
	/* WHAT NEED NOT BE DONE AGAIN, or NULL: not for a kind whose lost items
	 * are put back, which a peer may hold again in a minute. */
	fzn_reconcile_settled_t *settled;
	/* A BUCKET `wanted` TOOK, about to be fetched -- `begun` 1 -- and
	 * fetched -- 0 -- sec 2068: what is asked between is for it, so the
	 * kind can count it against the rule that wanted it. NULL where nobody
	 * counts. */
	void (*taking)(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month, int begun);
	/* A PIECE OF AN ITEM PUSHED HERE TAKEN, sec 2099: in order, of a bucket
	 * `wanted`, about to be kept. A push carries no rule -- the pusher does
	 * not know which of this node's rules wants it -- so the kind is told,
	 * to count the request that carried it against the rule that holds its
	 * bucket here. Not for a piece answered held, not wanted or out of
	 * order. 1 with that rule's id in `rule`, which a pusher that asked
	 * is answered (sec 2102); 0 names none. NULL where nobody counts. */
	int (*pushed)(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
	              uint8_t rule[FZN_RECONCILE_RULE_LEN]);
} fzn_reconcile_filer_t;

typedef struct fzn_reconcile_bucket_tally {
	size_t buckets;  /* buckets whose digest differed */
	size_t sent;     /* items pushed whole and kept there (push) */
	size_t held;     /* items the peer said it held already (push) */
	size_t passed;   /* buckets gone here, or not wanted */
	size_t lacked;   /* items the peer holds and this node does not */
	size_t nothing;  /* items asked for that the peer lists and no longer has */
	size_t applied;  /* items fetched and filed */
	size_t waiting;  /* items filed whose key, or writer, is not here yet */
	size_t refused;  /* items judged and refused, or not their id */
	size_t full;     /* 1 when either side has too many buckets to list */
	size_t moved;    /* buckets whose ids moved while gone through: from their start next (sec 2209) */
	size_t unread;   /* items kept by their kind whose bytes would not read here, passed over (push, sec 2224) */
	/* PUSHED FOR THE PEER'S RULES, sec 2102: pieces whose answer named the
	 * rule that took them, and 1 where the peer answered ITEM_PUT_RULED in
	 * words, a host from before. */
	size_t named, unnamed_peer;
} fzn_reconcile_bucket_tally_t;

/* ONE KIND WITH ONE PEER: its buckets compared, and where one differs, its
 * ids paged and the items this node lacks fetched -- whole, in pieces of
 * whatever fits a reply -- each hashed to the id it was asked by and handed
 * to `filer`. Only adds, as a class round does. */
fzn_reconcile_err_t fzn_reconcile_buckets(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                          const fzn_reconcile_filer_t *filer,
                                          fzn_reconcile_ask_t ask, void *ask_ctx,
                                          uint8_t *reply, size_t reply_cap,
                                          fzn_reconcile_bucket_tally_t *tally);

/* WHETHER THE PEER HOLDS the item `id` of `kind`, sec 592, into `*held`:
 * the item asked for at an offset past any item's end, so the answer
 * carries its length and none of its bytes, and a length of 0 is the
 * peer's "not held" -- an item it let go among them (sec 572), which its
 * bucket's ids still list. What the peer serves this node is all it can
 * be asked: a gate that keeps an item from this node answers 0 too. */
fzn_reconcile_err_t fzn_reconcile_peer_holds(fzn_buckets_kind_t kind,
                                             const uint8_t id[FZN_BUCKETS_ID_LEN],
                                             fzn_reconcile_ask_t ask, void *ask_ctx,
                                             uint8_t *reply, size_t reply_cap, int *held);

/* ONE ITEM FETCHED BY ID, whole, sec 600: into `out` (room for `cap`),
 * `*len` bytes, checked to hash to `id` under `hash`; `*len` 0 when the
 * peer does not hold it or will not serve it here. SHAPE for an answer not
 * an item's, longer than `cap`, or not its id's bytes. For a caller that
 * wants one item it knows by id -- a piece to rebuild from -- rather than
 * a bucket's worth. */
fzn_reconcile_err_t fzn_reconcile_fetch_one(fzn_buckets_kind_t kind,
                                            const uint8_t id[FZN_BUCKETS_ID_LEN],
                                            const fzn_hash_ops_t *hash, uint8_t *out,
                                            size_t cap, size_t *len, fzn_reconcile_ask_t ask,
                                            void *ask_ctx, uint8_t *reply, size_t reply_cap);

/* ONE ITEM PUSHED BY ID, sec 600: `id` of `kind`, held here in the bucket
 * (`subject`, `month`), sent as `fzn_reconcile_push` sends each item and
 * answered into `tally` the same way. For a peer found lacking one item
 * whose bucket it otherwise agrees on -- a keeper that lost a piece -- which
 * a push by bucket would pass over. */
fzn_reconcile_err_t fzn_reconcile_push_one(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                           const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
                                           const uint8_t id[FZN_BUCKETS_ID_LEN],
                                           const fzn_reconcile_filer_t *filer,
                                           fzn_reconcile_ask_t ask, void *ask_ctx,
                                           uint8_t *reply, size_t reply_cap,
                                           fzn_reconcile_bucket_tally_t *tally);

/* THE SAME KIND PUSHED, sec 569: for a peer that cannot reach this node.
 * The peer's buckets are listed once and each of this node's compared with
 * them; where the peer lacks a bucket or it differs, the peer's ids are
 * paged and each item it lacks is sent in pieces, resumed from what it
 * says it holds. `gate` (NULL for every bucket) is this node's view of
 * what the peer may be given -- the same gate a peer asking would meet.
 * `filer` (may be NULL) reads the items the kind keeps itself (sec 570);
 * without it those are not pushed.
 * The peer judges each item as one it fetched: tally's `sent` it kept,
 * `held` it had, `refused`, and `passed` its rules would not hold. */
/* WHAT A PUSHER IS TOLD OF EACH ITEM THE PEER KEPT, sec 569: what the
 * kind owes beside it -- for a line, its month's key, which the peer has
 * no stream of this node's to learn it from. KEPT may be NULL.
 *
 * AND OF EACH PIECE THE PEER TOOK FOR ONE OF ITS RULES, sec 2102: with
 * TOOK_FOR set the pieces are sent as ITEM_PUT_RULED, and for each the peer
 * answers naming the rule that took it, TOOK_FOR is told that rule's id,
 * the piece's bytes as sent and its answer's -- what the peer counts as
 * served for the rule -- so the pusher counts them for it too. A peer from
 * before, answering the message in words, is sent the piece again as
 * ITEM_PUT and the rest of that push as ever, and names nothing. NULL
 * pushes as ever. */
typedef struct fzn_reconcile_sent {
	void (*kept)(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
	             const uint8_t *item, size_t len);
	void *ctx;
	void (*took_for)(void *ctx, const uint8_t rule[FZN_RECONCILE_RULE_LEN], size_t sent, size_t answered);
	/* WHETHER `subject`'S MONTH IS PUSHED NOW, sec 2137: a bucket whose rule is
	 * suspended is passed over whole, since a small item offered and refused has
	 * crossed already. NULL pushes every one the gate lets. */
	int (*sends)(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month);
} fzn_reconcile_sent_t;

fzn_reconcile_err_t fzn_reconcile_push(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                       const fzn_reconcile_gate_t *gate,
                                       const fzn_reconcile_filer_t *filer,
                                       const fzn_reconcile_sent_t *sent,
                                       fzn_reconcile_ask_t ask, void *ask_ctx, uint8_t *reply,
                                       size_t reply_cap, fzn_reconcile_bucket_tally_t *tally);

/* ONE ROUND WITH ONE PEER: every class, in the order of
 * `fzn_holdings_class_t` -- grants first, so a chain is here before what it
 * entitles, and note claims last -- compared and, where it differs, brought
 * up to the peer's. `notes` NULL passes the note claims over. `reply` is
 * the caller's, at least FZN_RECONCILE_REPLY_MIN. */
fzn_reconcile_err_t fzn_reconcile_round(fzn_node_apply_t *ap, const fzn_reconcile_notes_t *notes,
                                        fzn_reconcile_ask_t ask, void *ask_ctx, uint8_t *reply,
                                        size_t reply_cap, fzn_reconcile_tally_t *tally);

/*
 * EACH EXCHANGE AS A CONVERSATION'S STEPS, sec 2116: the class round, a kind's
 * buckets fetched and pushed, run as `node/talk.h` runs one -- a request out,
 * the step called with its answer, the next request -- so a round asks all its
 * peers at once and waits about the slowest peer's trips rather than the sum
 * of every peer's. The calls above drive the same steps through their `ask`.
 *
 * A TALK is one peer's: begun with one exchange at a time (`_begin`, with what
 * the call above takes but the ask and its buffers), then stepped. Each step
 * is given the answer to the last request -- NULL for none, or for the first
 * step -- and says 1 with the next request in `request` (room `cap`, at least
 * FZN_RECONCILE_REQUEST_MAX) and its length, or 0 when the exchange is over,
 * its outcome in `*err` and the tally filled. What the exchange's arguments
 * point at is read until then. Kept between rounds: what it grows -- its ids,
 * the buckets listed -- is kept with it.
 *
 * CLAIMS, shared by the talks of one pass (NULL for none): an object or an
 * item lacked from several peers at once is fetched from the first talk to
 * list it, the others passing it over for the pass -- asked in turn, the
 * second found it held -- and one large item is staged at a time, as the
 * kinds have one place to put one together. Cleared at each pass's start; a
 * talk that failed lets its own go (`fzn_reconcile_claims_let_go`).
 */
#define FZN_RECONCILE_REQUEST_MAX (FZN_RECONCILE_ITEM_PUT_HEAD_LEN + FZN_RECONCILE_PIECE_MAX)

typedef struct fzn_reconcile_talk fzn_reconcile_talk_t;
typedef struct fzn_reconcile_claims fzn_reconcile_claims_t;

fzn_reconcile_claims_t *fzn_reconcile_claims_new(void);
void fzn_reconcile_claims_clear(fzn_reconcile_claims_t *c);
/* How often a talk found another's claim since the last clear. */
size_t fzn_reconcile_claims_passed(const fzn_reconcile_claims_t *c);
/* `t` FAILED, its peer silent: what it claimed is another talk's to fetch
 * from now on, sec 2139 -- the first to list it. What it had fetched is held,
 * and nobody lacks it. */
void fzn_reconcile_claims_let_go(fzn_reconcile_claims_t *c, const fzn_reconcile_talk_t *t);
/* What another talk passed over for one that then failed, and none has taken
 * since: another peer has it, and this pass did not fetch it. */
size_t fzn_reconcile_claims_left(const fzn_reconcile_claims_t *c);
void fzn_reconcile_claims_free(fzn_reconcile_claims_t *c);

/* NULL when there is no memory. */
fzn_reconcile_talk_t *fzn_reconcile_talk_new(fzn_reconcile_claims_t *claims);
void fzn_reconcile_talk_free(fzn_reconcile_talk_t *t);
/* How many bytes its lists hold, kept between rounds. */
size_t fzn_reconcile_talk_room(const fzn_reconcile_talk_t *t);

/* WHOSE THE TALK IS THIS PASS, sec 2130, said before its first exchange: what
 * `peer` lists and does not give is then noted as its, for
 * FZN_RECONCILE_SETTLED_S past the pass, and another talk that lists the same
 * takes it over -- first to list, a peer kept an object from this node for as
 * long as it cared to list it and give nothing. A large item it broke off part
 * way is gone on with from there. Not said, or a talk with no claims, notes
 * nothing. `now` in seconds. */
void fzn_reconcile_talk_with(fzn_reconcile_talk_t *t, const uint8_t peer[FZN_PUBKEY_LEN], const fzn_hash_ops_t *hash,
                             uint64_t now);

fzn_reconcile_err_t fzn_reconcile_round_begin(fzn_reconcile_talk_t *t, fzn_node_apply_t *ap,
                                              const fzn_reconcile_notes_t *notes, fzn_reconcile_tally_t *tally);
fzn_reconcile_err_t fzn_reconcile_buckets_begin(fzn_reconcile_talk_t *t, const fzn_buckets_t *b,
                                                fzn_buckets_kind_t kind, const fzn_reconcile_filer_t *filer,
                                                fzn_reconcile_bucket_tally_t *tally);
fzn_reconcile_err_t fzn_reconcile_push_begin(fzn_reconcile_talk_t *t, const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                             const fzn_reconcile_gate_t *gate, const fzn_reconcile_filer_t *filer,
                                             const fzn_reconcile_sent_t *sent, fzn_reconcile_bucket_tally_t *tally);
/*
 * A ROUND OPENED, sec 2141: the digest and the first page of the buckets of each
 * of `kinds` asked in one message, in place of a trip each. The request into
 * `request`, room for FZN_RECONCILE_OPENING_QUERY_MAX; its length, 0 where it
 * would not build. `fzn_reconcile_talk_opened` keeps the answer for the talk's
 * exchanges begun after it: what one of them would ask that is answered there is
 * read there, and not asked. 1 where it was kept, or 0 -- a host from before it,
 * no memory -- and each is asked alone, as ever. With a NULL reply what was kept
 * is let go, as is due at the pass's end: it is the peer as it stood then.
 */
#define FZN_RECONCILE_OPENING_KINDS 4u
#define FZN_RECONCILE_OPENING_QUERY_MAX (3u + FZN_RECONCILE_OPENING_KINDS)
size_t fzn_reconcile_opening(const uint8_t *kinds, size_t n, uint8_t *request, size_t cap);
int fzn_reconcile_talk_opened(fzn_reconcile_talk_t *t, const uint8_t *kinds, size_t n, const uint8_t *reply,
                              size_t reply_len);
int fzn_reconcile_talk_step(fzn_reconcile_talk_t *t, const uint8_t *reply, size_t reply_len, uint8_t *request,
                            size_t cap, size_t *request_len, fzn_reconcile_err_t *err);

/* ANOTHER PEER TO ASK the same bridge of: how, and its context. */
typedef struct fzn_reconcile_witness {
	fzn_reconcile_ask_t ask;
	void *ctx;
} fzn_reconcile_witness_t;

/*
 * A STREAM THIS NODE IS BEHIND A PEER'S BASE ON, sec 552: the peer's base,
 * the id below it, and -- for the estate stream -- its spine from this
 * journal's received + 1 up to it, paged, handed to
 * `fzn_node_journal_rebase`, which checks the bridge at both ends. `*base`
 * (may be NULL) is where the stream now starts, or 0 when nothing moved:
 * the peer is not ahead of this journal's position, or nothing was cut.
 *
 * THE SUBJECTS BETWEEN THE ENDS ARE CHECKED AGAINST `witnesses`, sec 557:
 * each other peer is asked for the same sequences, from its spine or from
 * the records it still holds, and every entry it gives must be the same.
 * CONFLICT, and nothing moved, when one is not. `*confirmed` (may be NULL)
 * counts the witnesses that gave at least one entry and agreed: 0 means the
 * bridge stood on the peer's word alone. STORE when the journal refused
 * the bridge; SHAPE for a reply that is not a BASE of the stream asked
 * about.
 *
 * THE BASE ITSELF IS SHOWN, sec 2203: the peer gives the record there, signed by
 * the stream's key and naming the one below as `below`. Where it gives none, the
 * stream moves only if a witness says the same base, or `n_witnesses` is 0; else
 * UNSHOWN, and nothing moved. A witness whose `ask` is NULL is one there is and
 * that is not to be asked now: with it, silence is not agreement.
 */
fzn_reconcile_err_t fzn_reconcile_rebase(fzn_node_journal_t *journal, fzn_reconcile_ask_t ask,
                                         void *ask_ctx, const fzn_reconcile_witness_t *witnesses,
                                         size_t n_witnesses, const uint8_t issuer[FZN_PUBKEY_LEN],
                                         uint32_t stream, uint8_t *reply, size_t reply_cap,
                                         uint64_t *base, size_t *confirmed);

#endif /* FZN_NODE_RECONCILE_H */
