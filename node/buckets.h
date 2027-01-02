/*
 * WHAT A NODE HOLDS OF AN APPEND-ONLY KIND, by bucket: project.md sec 564.
 *
 * The estate's state reconciles by class (`node/holdings.h`), every object
 * listed. Message lines, logs and telemetry cannot be: they grow without a
 * bound, and the holder's "we follow retention rules for how much to
 * fetch" means each node holds its own share of them. So they are held in
 * BUCKETS -- a kind, a subject and a month -- compared one bucket at a time
 * and listed only where two nodes differ.
 *
 * AN ITEM is a signed artifact kept whole, as its writer signed it -- for a
 * message line, its one or two records -- and its ID is the hash of its
 * bytes. Whoever hands it on hands on the writer's word, never its own.
 *
 * A BUCKET'S DIGEST is the hash of its kind, subject, month, count, and its
 * ids' sum modulo 2^256. The sum is kept as items are taken, so a digest
 * costs one row and no listing, and it does not depend on the order items
 * were learned in. It decides only whether two nodes differ: what a peer
 * holds is fetched and checked item by item, so a peer that lies about a
 * digest costs a listing and nothing else.
 *
 * GONE: a bucket this node's own rules let go is marked so, its items
 * removed, and it is never taken again nor offered. A peer that still
 * holds it is no reason to hold it here.
 */
#ifndef FZN_NODE_BUCKETS_H
#define FZN_NODE_BUCKETS_H

#include <stddef.h>
#include <stdint.h>

#include "../persist/persist.h"
#include "../session/commitment.h"

#define FZN_BUCKETS_ID_LEN 32u
/* The largest item a row keeps: a two-part line's records with room. */
#define FZN_BUCKETS_ITEM_MAX 4096u
/* Ids per chunk row. */
#define FZN_BUCKETS_CHUNK 64u
/* A ROOM SOME CALLERS STILL GIVE `fzn_buckets_list`; a node's every
 * bucket is listed by `fzn_buckets_list_all`, which has none (sec 791). */
#define FZN_BUCKETS_MAX 4096u
/* AN ITEM TOO LARGE FOR A ROW, sec 570: its kind keeps it, and the row names
 * it -- in at most this many bytes of the kind's choosing -- with its
 * length, at most FZN_BUCKETS_LARGE_MAX: a log copy's bound (sec 483). */
#define FZN_BUCKETS_REF_MAX 256u
#define FZN_BUCKETS_LARGE_MAX (64u * 1024u * 1024u)

/* `node/buckets_row.situ`'s fzn_buckets_kind. Logs and telemetry join here. */
typedef enum fzn_buckets_kind {
	FZN_BUCKETS_MESSAGES = 0,
	/* A host's packed log segments, its subject the source host. sec 570. */
	FZN_BUCKETS_LOGS = 1,
	/* Erasure-coded pieces of archived segments, its subject the host
	 * each was placed on to keep. sec 597. */
	FZN_BUCKETS_PIECES = 2,
	/* A host's records, its subject the observing host. sec 814. */
	FZN_BUCKETS_RECORDS = 3,
	/* A conversation's lines let go on another of this user's hosts and held
	 * back for a while, sec 2158: the ids alone, each item's row still under
	 * FZN_BUCKETS_MESSAGES. Kept by `fzn_buckets_sweep`, exchanged with nobody. */
	FZN_BUCKETS_ASIDE = 4
} fzn_buckets_kind_t;

/* THE KINDS EXCHANGED end here: a peer is never served, nor asks, past them. */
#define FZN_BUCKETS_KINDS 4u

typedef enum fzn_buckets_err {
	FZN_BUCKETS_OK = 0,
	FZN_BUCKETS_MALFORMED = -1,
	/* The store would not list, load or keep. */
	FZN_BUCKETS_BACKEND = -2,
	/* More buckets of the kind than the room given, or a list that could
	 * not grow. */
	FZN_BUCKETS_FULL = -3,
	/* The bucket was let go here. */
	FZN_BUCKETS_GONE = -4,
	/* No such item here. */
	FZN_BUCKETS_ABSENT = -5,
	/* The item is held, by its kind: `fzn_buckets_ref` names it. */
	FZN_BUCKETS_LARGE = -6
} fzn_buckets_err_t;

const char *fzn_buckets_err_str(fzn_buckets_err_t err);

typedef struct fzn_buckets {
	const fzn_persist_ops_t *store;
	const fzn_hash_ops_t *hash;
} fzn_buckets_t;

/* One bucket as a node holds it. */
typedef struct fzn_bucket {
	uint8_t subject[FZN_PUBKEY_LEN];
	uint32_t month;
	uint64_t count;
	uint8_t digest[FZN_BUCKETS_ID_LEN];
} fzn_bucket_t;

/* WHAT A BUCKET'S DIGEST IS OF, sec 2209: how many ids, and their sum modulo 2^256.
 * So whoever went through a bucket's list a part at a time, adding each to `sum`
 * (zeroed to begin with), can tell whether those were all of it. 1, or 0 where the
 * hash fails. */
void fzn_buckets_sum_add(uint8_t sum[FZN_BUCKETS_ID_LEN], const uint8_t id[FZN_BUCKETS_ID_LEN]);
int fzn_buckets_digest_of(const fzn_buckets_t *b, fzn_buckets_kind_t kind, const uint8_t subject[FZN_PUBKEY_LEN],
                          uint32_t month, uint64_t count, const uint8_t sum[FZN_BUCKETS_ID_LEN],
                          uint8_t digest[FZN_BUCKETS_ID_LEN]);

/* HOW MANY BUCKETS THIS PROCESS HAS MADE WHOLE, sec 2440: a row of one or of its ids was
 * damaged, and it stands again of what its other rows and its items say. */
uint64_t fzn_buckets_mended(void);

/* An item's id: the hash of its bytes. */
int fzn_buckets_id(const fzn_hash_ops_t *hash, const uint8_t *item, size_t len,
                   uint8_t id[FZN_BUCKETS_ID_LEN]);

/* THE ITEMS A BUCKET HOLDS, one after another, sec 2258. An item let go leaves its id for good
 * (sec 572), and a walk that asked of each had 65 rows to read for every 64 ever let go: a
 * host whose records are renewed each minute read all it had ever written at every trim. So
 * `let_go`, the caller's, remembers of each full chunk of ids which are let go, by what the
 * chunk is, so a chunk written anew is another. Zeroed to begin with; one store's alone; what
 * it holds is let go of with `fzn_buckets_let_go_free`. */
#define FZN_BUCKETS_CHUNK_NAME 16u
typedef struct fzn_buckets_spent {
	uint8_t chunk[FZN_BUCKETS_CHUNK_NAME]; /* of the hash of its ids */
	uint64_t items;                        /* a bit each, 0 an empty place */
} fzn_buckets_spent_t;

typedef struct fzn_buckets_let_go_memo {
	fzn_buckets_spent_t *rows;
	size_t n, cap;    /* a power of two, or 0 */
	/* THE HEADS FOUND of items let go before sec 2261, a file each: `fzn_buckets_heads_move`
	 * has them in the rows all share, some at a time. */
	uint8_t (*heads)[FZN_BUCKETS_ID_LEN];
	size_t n_heads, cap_heads;
	int heads_in_order;
	uint64_t revived; /* the count of items that came back when it was filled */
} fzn_buckets_let_go_memo_t;

typedef struct fzn_buckets_walk {
	fzn_buckets_kind_t kind;
	uint8_t subject[FZN_PUBKEY_LEN];
	uint32_t month;
	uint64_t at; /* the place after the item last given */
	/* THE CHUNK READ, and where the next is in it. */
	uint8_t ids[FZN_BUCKETS_CHUNK][FZN_BUCKETS_ID_LEN];
	size_t n, k;
	uint8_t chunk[FZN_BUCKETS_CHUNK_NAME];
	int named;
	uint64_t items;
} fzn_buckets_walk_t;

/* FROM PLACE `from` of a bucket. */
void fzn_buckets_walk_begin(fzn_buckets_walk_t *w, fzn_buckets_kind_t kind, const uint8_t subject[FZN_PUBKEY_LEN],
                            uint32_t month, uint64_t from);

/* THE NEXT ITEM HELD AS BYTES, into `out`, its id into `id`: 1, 0 at the end, -1 where the store
 * would not read. One that is large, or does not read, is passed. `memo` may be NULL. */
int fzn_buckets_walk_next(const fzn_buckets_t *b, fzn_buckets_let_go_memo_t *memo, fzn_buckets_walk_t *w,
                          uint8_t id[FZN_BUCKETS_ID_LEN], uint8_t *out, size_t cap, size_t *len);

/* THE SAME OF WHAT IS LARGE, sec 2264: its ref, for a kind that keeps the bytes itself. */
int fzn_buckets_walk_ref(const fzn_buckets_t *b, fzn_buckets_let_go_memo_t *memo, fzn_buckets_walk_t *w,
                         uint8_t id[FZN_BUCKETS_ID_LEN], uint8_t ref[FZN_BUCKETS_REF_MAX], size_t *len);

void fzn_buckets_let_go_free(fzn_buckets_let_go_memo_t *memo);

/* `most` of the heads `memo` found, moved, and how many: each is a file fewer. */
fzn_buckets_err_t fzn_buckets_heads_move(const fzn_buckets_t *b, fzn_buckets_kind_t kind, fzn_buckets_let_go_memo_t *memo,
                                         size_t most, size_t *moved);

/* TAKE AN ITEM into (kind, subject, month). `*added` (may be NULL) is 1
 * when it was not held, 0 when it was. GONE for a bucket let go, nothing
 * kept. The caller has judged the item: this keeps bytes. */
fzn_buckets_err_t fzn_buckets_add(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                  const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
                                  const uint8_t *item, size_t len, int *added);

/* TAKE AN ITEM ITS KIND KEEPS, sec 570: `id` -- the hash of its bytes, which
 * the kind checked -- of `size` bytes, named `ref` (`ref_len` bytes, the
 * kind's own name for it). Held, counted and listed as any item; served
 * through the kind. */
fzn_buckets_err_t fzn_buckets_add_ref(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                      const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
                                      const uint8_t id[FZN_BUCKETS_ID_LEN], uint64_t size,
                                      const uint8_t *ref, size_t ref_len, int *added);

/* THE ITEM A REF WAS LAST TAKEN AS, sec 571: its id and length, ABSENT for
 * a ref never taken. A kind that scans the files it keeps hashes only a
 * file whose ref is new or whose length moved. */
fzn_buckets_err_t fzn_buckets_by_ref(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                     const uint8_t *ref, size_t ref_len,
                                     uint8_t id[FZN_BUCKETS_ID_LEN], uint64_t *size);

/* WHERE ITS KIND KEEPS `id`: its ref and length. ABSENT for an item held in
 * a row, or none. */
fzn_buckets_err_t fzn_buckets_ref(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                  const uint8_t id[FZN_BUCKETS_ID_LEN],
                                  uint8_t ref[FZN_BUCKETS_REF_MAX], size_t *ref_len,
                                  uint64_t *size);

/* Whether the item `id` of `kind` is held, indexed. */
int fzn_buckets_has(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                    const uint8_t id[FZN_BUCKETS_ID_LEN]);

/* THE ITEM `id`, into `out` (room for `cap`), `*len` bytes, and its
 * bucket's subject and month (either may be NULL). ABSENT when not held;
 * LARGE, the subject and month given, for one its kind keeps. */
fzn_buckets_err_t fzn_buckets_item(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                   const uint8_t id[FZN_BUCKETS_ID_LEN], uint8_t *out,
                                   size_t cap, size_t *len, uint8_t subject[FZN_PUBKEY_LEN],
                                   uint32_t *month);

/* LET ONE ITEM GO, sec 572: its bytes, or the ref naming where its kind
 * kept them, given up, its id left in its bucket -- so the digest still
 * agrees with a peer holding it, and nothing fetches it back -- and served
 * as not held from now on. A month let go whole is `fzn_buckets_drop`'s.
 * ABSENT for an item not held; let go twice is OK. */
fzn_buckets_err_t fzn_buckets_let_go(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                     const uint8_t id[FZN_BUCKETS_ID_LEN]);

/* THE SAME OF MANY AT ONCE, sec 2261: those let go of share rows by how their ids begin, so a
 * thousand cost some dozens of rows written and not a thousand. One not held is passed;
 * `went` how many were. The store must be able to remove, as for one. */
fzn_buckets_err_t fzn_buckets_let_go_many(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                          const uint8_t (*ids)[FZN_BUCKETS_ID_LEN], size_t n, size_t *went);

/* THE BUCKET (kind, subject, month), its count 0 when nothing is held. */
fzn_buckets_err_t fzn_buckets_bucket(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                     const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
                                     fzn_bucket_t *out);

/* EVERY BUCKET OF `kind` held and not gone, ascending by subject and then
 * month, into `out` (room for `max`). FULL past `max`. */
fzn_buckets_err_t fzn_buckets_list(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                   fzn_bucket_t *out, size_t max, size_t *count);

/* THE SAME, INTO A LIST GROWN TO FIT, sec 791: a node keeps a bucket per
 * subject a month, for ever, so no fixed room holds them all. `*list`
 * (room `*room`, NULL and 0 to begin) is grown with realloc as needed and
 * kept by the caller for the next call, freed with free(). FULL only when
 * it could not grow. */
fzn_buckets_err_t fzn_buckets_list_all(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                       fzn_bucket_t **list, size_t *room, size_t *count);

/* THE IDS of a bucket from position `from`, in the order they were taken,
 * at most `max` into `ids`; `*total` is how many the bucket holds. */
fzn_buckets_err_t fzn_buckets_ids(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                  const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
                                  uint64_t from, uint8_t (*ids)[FZN_BUCKETS_ID_LEN], size_t max,
                                  size_t *count, uint64_t *total);

/* LET A BUCKET GO: marked gone first, so a crash part way never has it
 * fetched again, then its items, ids and count removed. */
fzn_buckets_err_t fzn_buckets_drop(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                   const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month);

/* THE ITEMS A BUCKET SHOULD NOT HOLD ANY MORE, TAKEN OUT OF IT, sec 2158: `judge`
 * is given each item of (`kind`, `subject`, `month`), and answers 1 for one that
 * stays and 0 for one that goes. `*went` how many went.
 *
 * NOT `fzn_buckets_let_go`, which leaves an item's id counted so that a peer
 * holding it agrees: a host that never held the item would then ask every peer
 * for it each round and be given it by none. Here the id goes too, count and
 * digest with it, and the caller sees to it that the item is refused if it comes
 * back.
 *
 * WHERE THEY GO is `to`: `kind` itself for nowhere, their rows removed; or
 * between FZN_BUCKETS_MESSAGES and FZN_BUCKETS_ASIDE, either way, listed there
 * instead, with their rows left as they are.
 *
 * COSTS the bucket's items read once, and a write a chunk of ids rather than an
 * item. A crash part way loses nothing that stays: the next taking into, or
 * sweep of, the bucket finds the writing cut and makes its ids again. `kind` is
 * FZN_BUCKETS_MESSAGES or FZN_BUCKETS_ASIDE. */
typedef int (*fzn_buckets_judge_fn)(void *ctx, const uint8_t id[FZN_BUCKETS_ID_LEN], const uint8_t *item,
                                    size_t len);
fzn_buckets_err_t fzn_buckets_sweep(const fzn_buckets_t *b, fzn_buckets_kind_t kind, fzn_buckets_kind_t to,
                                    const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
                                    fzn_buckets_judge_fn judge, void *ctx, size_t *went);
/* THE SAME A PART AT A TIME, sec 2170: a month of fifty thousand items is seconds of a
 * loop's time. `*at` UINT64_MAX to begin with and as this leaves it from then on, 0 once
 * every item has been judged; `most` how many a part judges, a chunk's ids more at the
 * most. Each part leaves the bucket whole; one the
 * store refused begins again from the last. An item that stays may be moved to another
 * place, and one taken in meanwhile is not judged. */
fzn_buckets_err_t fzn_buckets_sweep_part(const fzn_buckets_t *b, fzn_buckets_kind_t kind, fzn_buckets_kind_t to,
                                         const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
                                         fzn_buckets_judge_fn judge, void *ctx, uint64_t *at, uint64_t most, size_t *went);

/* Whether (kind, subject, month) was let go here. */
int fzn_buckets_gone(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                     const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month);

#endif /* FZN_NODE_BUCKETS_H */
