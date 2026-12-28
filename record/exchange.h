/* The journal between two hosts: what one asks for, what the other answers.
 * project.md sec 501.
 *
 * `record/sync.h` decides WHAT to ask for, from two sets of positions, and
 * says it does not send, encode or schedule. This is the encoding and the
 * asking, so that every consumer of the journal does not write its own -- the
 * shape `get vote` and `get root` each grew, paging and deduplicating and
 * ordering on their own, which sec 500 retires.
 *
 * SIX MESSAGES, BINARY, stated in `record/exchange_wire.situ`:
 *
 *     DIGEST_QUERY   "your positions, from this one"
 *     DIGEST         "these, of this many"
 *     RECORDS_QUERY  "this stream's records, from this sequence, at most n"
 *     RECORDS        "these"
 *     PUSH           "take these", unasked (sec 512)
 *     PUSHED         "taken, held, refused, forked"
 *
 * Binary because a record is up to 700 bytes and a reply line of hex is
 * bounded at 1024 characters. The first byte is the version, 7, below any
 * verb's first letter, so a node dispatching on it falls through to its
 * verbs when the message is not one of these.
 *
 * WHAT A PULL ADMITS. Only streams this host already follows -- the plan
 * comes from `fzn_sync_plan_fetch`, which never asks about a stranger -- and
 * of those, only a record that is exactly the next one asked for, signed by
 * its issuer, and extending the chain this host holds
 * (`fzn_journal_admit_chained`). A fork stops that stream for the round and
 * is counted; the record is not kept.
 *
 * A PUSH IS ADMITTED AS A PULL IS, and only on a stream the taker follows:
 * a hub pulls from nobody it is not paired to, so without a push a member's
 * records reached nobody but the members that pull it (sec 446's reason for
 * notes' push, met again). The pusher reads the taker's digest and sends
 * only what each listed stream lacks, so a stream the taker does not follow
 * is never offered, and one sent anyway is refused by the journal, which
 * adopts no issuer it was not told to follow.
 *
 * ADMITTED, THEN STORED. A record the journal refuses is never written, so a
 * fork at the head cannot overwrite the honest record at its sequence. A store
 * that refuses a write after admission leaves the journal ahead of the store
 * until the next start, when a consumer rebuilds its positions from what the
 * store holds; the pull says so with STORE.
 */

#ifndef FZN_EXCHANGE_H
#define FZN_EXCHANGE_H

#include "../wire/cmd.h"
#include <stddef.h>
#include <stdint.h>

#include "journal.h"
#include "store.h"
#include "sync.h"
#include "bucket_sum.h"
#include "../session/commitment.h"

/* 7 since sec 1047: a digest's count, place and length are 32 bits, an estate
 * past 65535 streams read whole. Not 6, which is reconciliation's
 * (`node/types.h`); 5, the 16-bit exchange, is retired. */

typedef enum fzn_exchange_type {
	FZN_EXCHANGE_DIGEST_QUERY = 1,
	FZN_EXCHANGE_DIGEST = 2,
	FZN_EXCHANGE_RECORDS_QUERY = 3,
	FZN_EXCHANGE_RECORDS = 4,
	FZN_EXCHANGE_PUSH = 5,
	FZN_EXCHANGE_PUSHED = 6,
	/* THE DIGEST BY BUCKETS, sec 2075: `record/bucket_sum.h`. */
	FZN_EXCHANGE_BUCKETS_QUERY = 7,
	FZN_EXCHANGE_BUCKETS = 8,
	FZN_EXCHANGE_BUCKET_DIGEST_QUERY = 9
} fzn_exchange_type_t;

#define FZN_EXCHANGE_DIGEST_QUERY_LEN 6u
#define FZN_EXCHANGE_POSITION_LEN 44u
#define FZN_EXCHANGE_DIGEST_HEAD_LEN 14u
#define FZN_EXCHANGE_RECORDS_QUERY_LEN 48u
#define FZN_EXCHANGE_RECORDS_HEAD_LEN 4u
/* A PUSH is laid out as RECORDS is; PUSHED is its four counts. */
#define FZN_EXCHANGE_PUSH_HEAD_LEN 4u
#define FZN_EXCHANGE_PUSHED_LEN 10u
#define FZN_EXCHANGE_BUCKETS_QUERY_LEN 4u
#define FZN_EXCHANGE_BUCKETS_HEAD_LEN 8u
#define FZN_EXCHANGE_BUCKET_DIGEST_QUERY_LEN (10u + FZN_BUCKET_SUM_WANTED_LEN)
/* The smallest reply buffer either side may use: one whole record and its
 * length in a RECORDS message. A smaller one could never carry the largest
 * record a stream may hold. */
#define FZN_EXCHANGE_REPLY_MIN (FZN_EXCHANGE_RECORDS_HEAD_LEN + 2u + FZN_RECORD_MAX_LEN)

typedef enum fzn_exchange_err {
	FZN_EXCHANGE_OK = 0,
	/* A null argument, or a reply buffer under FZN_EXCHANGE_REPLY_MIN. */
	FZN_EXCHANGE_ERR_MALFORMED = -1,
	/* The peer did not answer. */
	FZN_EXCHANGE_ERR_NO_ANSWER = -2,
	/* The peer answered something that is not one of these messages. */
	FZN_EXCHANGE_ERR_SHAPE = -3,
	/* A record was admitted and the store would not keep it. */
	FZN_EXCHANGE_ERR_STORE = -4
} fzn_exchange_err_t;

const char *fzn_exchange_err_str(fzn_exchange_err_t err);

/* THE SERVER: answer one message from what `journal` holds and `store`
 * keeps. A DIGEST page as large as `reply_cap` takes; RECORDS of the stream
 * asked about, as many as fit, up to what the journal has received. 0 when
 * `request` is not one of these messages -- not version 5, or a query that
 * does not parse -- so a caller dispatching on the first byte falls through. */
size_t fzn_exchange_answer(const fzn_journal_t *journal, fzn_record_store_t *store,
                           const uint8_t *request, size_t request_len, uint8_t *reply,
                           size_t reply_cap);

/* THE SAME, AND THE DIGEST BY BUCKETS, sec 2075: BUCKETS, each bucket's sum of
 * its positions' hashes by `hash`, and a DIGEST of the positions in the
 * buckets a BUCKET_DIGEST_QUERY names. A host without `hash` answers neither,
 * and the asker falls back to the whole digest. */
size_t fzn_exchange_answer_hashed(const fzn_journal_t *journal, fzn_record_store_t *store,
                                  const fzn_hash_ops_t *hash, const uint8_t *request,
                                  size_t request_len, uint8_t *reply, size_t reply_cap);

/* THIS JOURNAL'S SUMS in `buckets` buckets (a power of two, at most
 * FZN_BUCKET_SUM_MAX) into `sums`, FZN_BUCKET_SUM_LEN each, and how many
 * positions were summed. A position's hash is kept beside it until it moves,
 * so a round's many sums hash only what changed. 0 on a bad argument. */
int fzn_exchange_sums(const fzn_journal_t *journal, const fzn_hash_ops_t *hash, uint32_t buckets,
                      uint8_t *sums, size_t *positions);

/* How a puller reaches its peer: send `request`, fill `reply`, 1 for an
 * answer. The shape every pull here already takes. */
typedef int (*fzn_exchange_ask_t)(void *ctx, const uint8_t *request, size_t request_len,
                                  uint8_t *reply, size_t reply_cap, size_t *reply_len);

/* THE RECORD AT `seq` of `issuer`'s `stream`, asked of a peer by itself and signed by
 * its issuer, sec 2203: `prev`, the record it says came before it, 1 -- or 0 where the
 * peer gave none, or one that is not that. Nothing is admitted or kept: what it shows is
 * that the stream comes to that place, which no peer's word does. */
int fzn_exchange_record_shown(const fzn_sign_ops_t *sign, fzn_exchange_ask_t ask, void *ask_ctx,
                              const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq, uint8_t *reply,
                              size_t reply_cap, uint8_t prev[FZN_RECORD_ID_LEN]);

/* How many missing streams a tally names; past it they are counted only. */
#define FZN_EXCHANGE_MISSED_MAX 8u

typedef struct fzn_exchange_tally {
	size_t positions;   /* the peer's, read */
	size_t requested;   /* ranges planned */
	size_t learned;     /* records admitted and kept */
	size_t refused;     /* records not the next one, or not signed */
	size_t forks;       /* streams stopped at a fork */
	/* RANGES THE PEER CLAIMS AND SENT NOTHING OF: its position is past
	 * what this host holds and it no longer holds the next record --
	 * cut below its base (project.md sec 547), or a store that lost it.
	 * Either way no pull from this peer brings the stream on; it wants
	 * a state transfer. */
	size_t missing;
	/* WHICH: the first FZN_EXCHANGE_MISSED_MAX of them, so a caller can
	 * ask the peer where each starts now (`node/reconcile.h`, sec 552). */
	struct {
		uint8_t issuer[FZN_PUBKEY_LEN];
		uint32_t stream;
	} missed[FZN_EXCHANGE_MISSED_MAX];
	/* AND WHICH STOPPED AT A FORK, the first FZN_EXCHANGE_MISSED_MAX of
	 * `forks`: a caller may follow another's stream past one where the
	 * line it holds is wholly in the other (`node/fork_follow.h`, sec 1780). */
	struct {
		uint8_t issuer[FZN_PUBKEY_LEN];
		uint32_t stream;
	} forked[FZN_EXCHANGE_MISSED_MAX];
	/* BY BUCKETS, sec 2075: how many the sums were asked in (0 for a
	 * whole digest), how many of them differed, and 1 where the peer
	 * answered no sums -- an older host -- and the whole digest was read. */
	size_t buckets, buckets_differ;
	int buckets_refused;
	/* 1 WHERE THE PLAN WAS MADE TWICE, sec 2123: its first room was short
	 * of the ranges, and it was made again in room for every one. */
	int planned_again;
} fzn_exchange_tally_t;

/* THE TAKER: one PUSH, admitted record by record exactly as a pull admits
 * them -- each opened, verified by its issuer, the next of a stream this
 * journal follows, and extending its chain -- and stored once admitted. A
 * record already held is counted held; the first that is refused or forks
 * stops the rest of the message, since every record after it in one stream
 * would be refused the same way. PUSHED into `reply`, its length, or 0 when
 * `request` is not a PUSH. A store that will not keep an admitted record
 * stops the message and counts it refused. */
size_t fzn_exchange_take_push(fzn_journal_t *journal, fzn_record_store_t *store,
                              const fzn_sign_ops_t *sign, const fzn_hash_ops_t *hash,
                              const uint8_t *request, size_t request_len, uint8_t *reply,
                              size_t reply_cap);

typedef struct fzn_exchange_push_tally {
	size_t positions;   /* the peer's, read */
	size_t offered;     /* records sent */
	size_t taken;       /* of those, admitted and kept there */
	size_t held;        /* already held there */
	size_t refused;     /* refused there */
	size_t forks;       /* stopped there at a fork */
} fzn_exchange_push_tally_t;

/* THE PUSHER: read the peer's digest, and for every stream it lists that
 * this journal holds further, send the records it lacks, as many to a
 * message as fit in `reply_cap`, the stream stopping at the first message
 * that is not wholly taken. `reply` is the caller's, at least
 * FZN_EXCHANGE_REPLY_MIN, and carries both each PUSH and its answer. */
fzn_exchange_err_t fzn_exchange_push(fzn_journal_t *journal, fzn_record_store_t *store,
                                     fzn_exchange_ask_t ask, void *ask_ctx, uint8_t *reply,
                                     size_t reply_cap, fzn_exchange_push_tally_t *tally);

/* THE CLIENT: one round against one peer. Pages the peer's digest, plans with
 * `fzn_sync_plan_fetch` at `max_per_request`, and asks for each range until
 * it is filled or the peer has no more. `reply` is the caller's, at least
 * FZN_EXCHANGE_REPLY_MIN. */
fzn_exchange_err_t fzn_exchange_pull(fzn_journal_t *journal, fzn_record_store_t *store,
                                     const fzn_sign_ops_t *sign, const fzn_hash_ops_t *hash,
                                     uint64_t max_per_request, fzn_exchange_ask_t ask,
                                     void *ask_ctx, uint8_t *reply, size_t reply_cap,
                                     fzn_exchange_tally_t *tally);

/* ---- the pull as steps, sec 636 ------------------------------------------
 *
 * THE SAME PULL, ITS STATE IN A STRUCT rather than on a stack or in a
 * function's statics, so the loop can send each request, go on answering
 * others, and resume when the answer comes: the resumable round's second
 * stage. `fzn_exchange_pull` above is these steps driven by its `ask`.
 *
 * `fzn_exchange_pull_begin` writes the first request into `request`;
 * each `fzn_exchange_pull_step` takes that request's answer -- NULL for
 * none -- and writes the next, setting `*done` instead when the pull is
 * over. Any error ends it. The tally is the struct's.
 *
 * ZERO THE STRUCT BEFORE ITS FIRST BEGIN, and `fzn_exchange_pull_end` it
 * when done with it, sec 992: its room for the peer's digest and the plan
 * is grown to what the peer says and kept across begins, where it was
 * FZN_SYNC_MAX_POSITIONS of each held whether a digest came or not. */
/* THE PEER'S DIGEST, paged in: a pull's and a push's first requests. */
typedef struct fzn_exchange_digest {
	size_t n, total, pages;
	fzn_sync_position_t *theirs;
	size_t room;
	/* THE BUCKETS ITS PAGES ARE OF, sec 2075: 0 for every position. */
	uint32_t buckets;
	uint8_t wanted[FZN_BUCKET_SUM_WANTED_LEN];
} fzn_exchange_digest_t;

/* THE PLAN'S FIRST ROOM, in ranges, sec 2123: grown to what a plan needs
 * where it is short. */
#ifndef FZN_EXCHANGE_PLAN_FIRST
#define FZN_EXCHANGE_PLAN_FIRST 64u
#endif

typedef struct fzn_exchange_pulling {
	fzn_journal_t *journal;
	fzn_record_store_t *store;
	const fzn_sign_ops_t *sign;
	const fzn_hash_ops_t *hash;
	uint64_t max_per_request;
	int phase;
	fzn_exchange_digest_t digest;
	fzn_sync_request_t *plan_out;
	size_t plan_room;
	fzn_sync_plan_t plan;
	size_t want;            /* the plan's request being paged */
	uint64_t next, left;
	fzn_exchange_tally_t tally;
} fzn_exchange_pulling_t;

fzn_exchange_err_t fzn_exchange_pull_begin(fzn_exchange_pulling_t *p, fzn_journal_t *journal,
                                           fzn_record_store_t *store, const fzn_sign_ops_t *sign,
                                           const fzn_hash_ops_t *hash, uint64_t max_per_request,
                                           uint8_t *request, size_t cap, size_t *request_len);

fzn_exchange_err_t fzn_exchange_pull_step(fzn_exchange_pulling_t *p, const uint8_t *reply,
                                          size_t reply_len, uint8_t *request, size_t cap,
                                          size_t *request_len, int *done);

/* THE SAME PULL, ASKING SUMS FIRST, sec 2075: the peer's sums in as many
 * buckets as make them and one bucket's positions about as long (sec 2174);
 * where they agree with this host's, the positions there are this host's own
 * and are not sent; the others are read as a digest of those buckets alone.
 * The digest the pull then holds is the peer's whole, as a paged one is, so
 * the push may begin from it. A peer that answers no sums -- an older host --
 * is read whole instead, and the tally says so. */
fzn_exchange_err_t fzn_exchange_pull_begin_buckets(fzn_exchange_pulling_t *p, fzn_journal_t *journal,
                                                   fzn_record_store_t *store,
                                                   const fzn_sign_ops_t *sign,
                                                   const fzn_hash_ops_t *hash,
                                                   uint64_t max_per_request, uint8_t *request,
                                                   size_t cap, size_t *request_len);

/* Its room let go; zeroed, it may begin again. */
void fzn_exchange_pull_end(fzn_exchange_pulling_t *p);

/* ---- the push as steps, sec 636 ------------------------------------------
 *
 * THE SAME PUSH, its state in a struct, as the pull's is.
 * `fzn_exchange_push_begin` writes the first request -- the digest's --
 * into `message`; each `fzn_exchange_push_step` takes that message's answer
 * (NULL for none) and writes the next, a digest page or a PUSH of at most
 * `cap` bytes, setting `*done` instead when nothing is left to offer. `cap`
 * is what the peer can answer in as well, so a caller's reply buffer of the
 * same size carries every answer. Any error ends it. The tally is the
 * struct's. */
typedef struct fzn_exchange_pushing {
	fzn_journal_t *journal;
	fzn_record_store_t *store;
	int phase;
	fzn_exchange_digest_t digest;
	size_t at;          /* the peer's position being offered to */
	uint64_t seq, mine; /* its next record to offer, and this host's last */
	fzn_exchange_push_tally_t tally;
} fzn_exchange_pushing_t;

fzn_exchange_err_t fzn_exchange_push_begin(fzn_exchange_pushing_t *p, fzn_journal_t *journal,
                                           fzn_record_store_t *store, uint8_t *message,
                                           size_t cap, size_t *message_len);

fzn_exchange_err_t fzn_exchange_push_step(fzn_exchange_pushing_t *p, const uint8_t *reply,
                                          size_t reply_len, uint8_t *message, size_t cap,
                                          size_t *message_len, int *done);

/* THE PUSH FROM A DIGEST ALREADY READ WHOLE, sec 2067: the pull before it in
 * the same talk read the peer's whole digest, and the push read it again --
 * every position the peer holds crossed twice for every peer asked, the
 * larger part of an estate's journal traffic, which grows with its size. The
 * push starts at its offers from `read`, TAKEN (sec 2123): its positions
 * become the push's, and `read` is left empty, as an ended pull's -- a copy
 * held the peer's digest twice in every talk. A position the peer took from
 * a third host since is offered again and counted held there, never missed,
 * since a peer's positions only grow. `*done` set, and nothing in `message`,
 * when there is nothing to offer. `read` whole: `n == total`; one that is
 * not is refused and left as it was. */
fzn_exchange_err_t fzn_exchange_push_begin_read(fzn_exchange_pushing_t *p, fzn_journal_t *journal,
                                                fzn_record_store_t *store,
                                                fzn_exchange_digest_t *read, uint8_t *message,
                                                size_t cap, size_t *message_len, int *done);

/* The same for a push: zero it before its first begin, end it when done. */
void fzn_exchange_push_end(fzn_exchange_pushing_t *p);

#endif /* FZN_EXCHANGE_H */
