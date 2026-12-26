/* Notes between nodes: one node pulls what another holds. sec 432, phase 4
 * of the notes move.
 *
 * The bytes are `notes/sync_wire.situ`'s, written and read through the code
 * situ generates from it (secs 1392-1394). A pull asks a peer for the INDEX of what it holds -- each
 * claim's key and sequence -- and then for the RECORDS of only the claims it
 * lacks or holds older. Every record that arrives goes through `fzn_notes_put`,
 * the same admission and supersession a locally written note goes through,
 * so a peer can offer anything and this node keeps only what its policy
 * admits and nothing older than it has.
 *
 * NEITHER SIDE CARRIES A NOTE PENDING PURGE, which is the rule sec 427 left to
 * carriage. A server leaves such a note out of its index, so a sibling that
 * has just consented to erasing it is not handed it again in the same round
 * -- fuzzypickles' resurrection defect -- and a puller refuses one arriving,
 * since this node has already asked for it to go.
 *
 * WHO MAY BE ASKED is the transport's question: the remote hop has already
 * authenticated the asker under its session. What a node serves is records
 * its own store admitted, each signed by its writer, so serving one tells a
 * peer nothing it could not verify for itself.
 *
 * THE PURGE CONVERSATION, sec 433, IS DRIVEN BY THE PULLER, both ways,
 * because only the puller can reach the other: a node that serves and pulls
 * from nobody has no way to open a conversation.
 *
 *   - Its own purges: the puller sends PURGE, "erase this note", for each
 *     purge that pins the server, and the server answers PURGE_ACK.
 *   - The server's purges: the puller asks PURGES_QUERY, "which of yours pin
 *     me?", erases each, and tells the server with PURGE_ACK, which the
 *     server records and echoes.
 *
 * So a server must know who pulls from it, since they hold copies a purge
 * must ask about: an INDEX_QUERY from a node the server admits records it as
 * a PARTNER, and `fzn_notes_partners` lists them for a purge's pinned set.
 *
 * Erasing changes the erasing node, so each side erases only for a node its
 * own policy admits as a writer -- the hosts that could have written a note
 * are the hosts that may ask for it to go. A refusal, or a store that cannot
 * remove, is answered "not erased", never silence, so the asker learns why
 * it is still waiting rather than timing out.
 */

#ifndef FZN_NOTES_SYNC_H
#define FZN_NOTES_SYNC_H

#include "../wire/cmd.h"
#include <stddef.h>
#include <stdint.h>

#include "purge.h"


enum fzn_notes_sync_type {
	FZN_NOTES_SYNC_INDEX_QUERY = 1,
	FZN_NOTES_SYNC_INDEX = 2,
	FZN_NOTES_SYNC_RECORDS_QUERY = 3,
	FZN_NOTES_SYNC_RECORDS = 4,
	FZN_NOTES_SYNC_PURGE = 5,
	FZN_NOTES_SYNC_PURGE_ACK = 6,
	FZN_NOTES_SYNC_PURGES_QUERY = 7,
	FZN_NOTES_SYNC_PURGES = 8,
	FZN_NOTES_SYNC_WRITERS_QUERY = 9,
	FZN_NOTES_SYNC_WRITERS = 10,
	/* 11 and 12 are `node/members.h`'s. 13 and 14 were PUSH and PUSHED,
	 * retired in sec 519: members carry notes in the journal, whose
	 * exchange pushes. */
	/* 15 and 16 are `node/notes.h`'s, a pushed note's text. */
	FZN_NOTES_SYNC_TEXT_PUSH = 15,
	FZN_NOTES_SYNC_TEXT_PUSHED = 16,
	/* Wrap keys, sec 520: below. */
	FZN_NOTES_SYNC_WRAPS_QUERY = 17,
	FZN_NOTES_SYNC_WRAPS = 18,
	FZN_NOTES_SYNC_LACKS_QUERY = 19,
	FZN_NOTES_SYNC_LACKS = 20,
	FZN_NOTES_SYNC_GIVE = 21,
	FZN_NOTES_SYNC_GIVEN = 22
};

/*
 * WRAP KEYS, sec 520. A note's records carry its content keys wrapped under
 * a key kept beside the store and never in the journal, so a host that has a
 * note's records is given its wrap key over the session it pulls on:
 *
 *   - WRAPS_QUERY names up to FZN_NOTES_SYNC_WRAPS_MAX note ids, and WRAPS
 *     answers with the wrap keys held for them: to a member, any; to a
 *     contact, only those of notes in its share's scope. ids are
 *     head | count u8 | id[32]...; keys head | count u8 | (id[32] key[32])...
 *   - LACKS_QUERY asks a member which notes it indexes without a key, and
 *     LACKS names up to the same many; GIVE then hands it those keys, and
 *     GIVEN says how many it took. That is how a hub, which pulls from
 *     nobody, comes by its members' keys.
 *
 * A KEY IS TAKEN ONLY FOR A NOTE THE TAKER INDEXES, and not for one purged
 * there, and the first one held stands (`fzn_notes_wrap_put`): a peer cannot
 * use a gift to plant keys, nor to replace one.
 */
#define FZN_NOTES_SYNC_WRAPS_MAX 16u
#define FZN_NOTES_SYNC_WRAP_ENTRY_LEN ((size_t)FZN_TREE_ID_LEN + FZN_NOTE_WRAP_KEY_LEN)
#define FZN_NOTES_SYNC_WRAPS_REPLY_MAX                                                         \
	((size_t)FZN_NOTES_SYNC_LIST_HEAD_LEN                                                  \
	 + ((size_t)FZN_NOTES_SYNC_WRAPS_MAX * FZN_NOTES_SYNC_WRAP_ENTRY_LEN))

/* WHO WROTE WHAT IS SHARED, sec 437: the distinct writers of the notes a
 * share reaches, which a recipient admits in that sharer's tree and nowhere
 * else. A PAGE AT A TIME, sec 2088: as many as the share has, where at most
 * 64 were once named and a share written by more went unanswered. A query
 * names the first wanted; a page says how many there are, where it starts
 * and how many it holds. */
#define FZN_NOTES_SYNC_WRITERS_QUERY_LEN 6u
#define FZN_NOTES_SYNC_WRITERS_HEAD_LEN 12u

#define FZN_NOTES_SYNC_PURGE_LEN (2u + FZN_TREE_ID_LEN)
#define FZN_NOTES_SYNC_PURGE_ACK_LEN (2u + FZN_TREE_ID_LEN + 1u)
/* A PURGE_ACK's answer: erased, which counts toward consent, or not. */
#define FZN_NOTES_SYNC_NOT_ERASED 0u
#define FZN_NOTES_SYNC_ERASED 1u
#define FZN_NOTES_SYNC_PURGES_QUERY_LEN 2u
/* Purges a PURGES names at once; the rest come the next round. */
#define FZN_NOTES_SYNC_PURGES_MAX 16u

#define FZN_NOTES_SYNC_HEAD_LEN 2u
#define FZN_NOTES_SYNC_INDEX_QUERY_LEN 6u
#define FZN_NOTES_SYNC_INDEX_HEAD_LEN 12u
#define FZN_NOTES_SYNC_CLAIM_LEN (FZN_PUBKEY_LEN + 8u)
#define FZN_NOTES_SYNC_LIST_HEAD_LEN 3u
/* Records asked for, and sent, at once. */
#define FZN_NOTES_SYNC_KEYS_MAX 16u

/* The largest RECORDS a server sends, and so the reply buffer a puller needs
 * to take one whole. */
#define FZN_NOTES_SYNC_REPLY_MAX                                                               \
	((size_t)FZN_NOTES_SYNC_LIST_HEAD_LEN                                                  \
	 + ((size_t)FZN_NOTES_SYNC_KEYS_MAX * (2u + FZN_RECORD_MAX_LEN)))

/* THE SERVER: answer an INDEX_QUERY with a page of the index, a
 * RECORDS_QUERY with as many of the records asked for as fit `reply_cap`, and
 * a PURGE from `sender` -- erased only when `policy` admits `sender`. 0 when
 * `request` is no notes sync message, so a caller dispatching on the first
 * byte can fall through. `sender` may be NULL, and then nothing is erased. */
size_t fzn_notes_sync_answer(const fzn_notes_store_t *store, fzn_notes_policy_t policy,
                             const uint8_t *sender, uint64_t now_ms, const uint8_t *request,
                             size_t request_len, uint8_t *reply, size_t reply_cap);

/* What a SHARE reaches (sec 436): the note ids a contact's request may see. */
typedef struct fzn_notes_sync_scope {
	const uint8_t (*ids)[FZN_TREE_ID_LEN];
	size_t count;
	/* EACH NOTE'S FLOOR, beside `ids`, or NULL for none: a record issued
	 * before its note's floor is out of scope -- what a group share that
	 * does not catch up a later member serves it, sec 655. 0 is no floor. */
	const uint64_t *floor_ms;
	/* `ids` ARE IN ORDER, each once, so a note is looked up: every claim tried
	 * against every id was the square of a share, sec 942. 0 is read in turn. */
	int sorted;
} fzn_notes_sync_scope_t;

/* WHETHER `rec` IS WITHIN `scope`: its note in it, and the record no older
 * than the note's floor where the scope has one. NULL is every record. What
 * the server below answers by, and what a share's texts are judged by. */
int fzn_notes_sync_scope_admits(const fzn_notes_sync_scope_t *scope, fzn_record_t rec);

/* THE SERVER FOR A SHARE: the index, the records and the writers of only
 * the notes in `scope`, and nothing else -- no purge message is answered and
 * no partner recorded, since a contact is not a member and holds no copy a
 * purge is this node's to ask about. 0 for anything else. */
size_t fzn_notes_sync_answer_scoped(const fzn_notes_store_t *store,
                                    const fzn_notes_sync_scope_t *scope, const uint8_t *request,
                                    size_t request_len, uint8_t *reply, size_t reply_cap);

/* WHAT `scope` OFFERS, AS ONE NUMBER, sec 1911: the claims its index lists, each note's
 * writer and sequence, folded together. It changes when anything a share reaches is written,
 * and not for what it does not reach, so a sharer can tell whom an edit is news to. */
uint64_t fzn_notes_sync_scope_digest(const fzn_notes_store_t *store, const fzn_notes_sync_scope_t *scope);

/* The nodes that pull notes from this one, `cap` of them. */
fzn_notes_err_t fzn_notes_partners(const fzn_notes_store_t *store,
                                   uint8_t (*keys)[FZN_PUBKEY_LEN], size_t cap, size_t *count);

/* ALL OF THEM, sec 2088: into `*keys`, grown to `*room` as the walk finds
 * them, however many the estate has. BACKEND when the store cannot walk or
 * there is no memory, never a short list. The caller frees `*keys`. */
fzn_notes_err_t fzn_notes_partners_all(const fzn_notes_store_t *store,
                                       uint8_t (**keys)[FZN_PUBKEY_LEN], size_t *room,
                                       size_t *count);

/* When the partner `key` last pulled, by the clock of the node it pulled
 * from. ABSENT when it is no partner, SHAPE when its record will not read. */
fzn_notes_err_t fzn_notes_partner_seen_at(const fzn_notes_store_t *store,
                                          const uint8_t key[FZN_PUBKEY_LEN], uint64_t *ms);

/* The partner `key`'s time as `fzn_notes_partner_seen_at` gives it -- or,
 * when that is later than `now_ms`, `now_ms`, written back: a stamp in the
 * future was made by a clock since set back, and aging a partner from it
 * would keep a gone partner pinned for as long as the clock was wrong.
 * fuzzypickles met the shape in a purge's schedule (their sec 156). sec 470. */
fzn_notes_err_t fzn_notes_partner_seen_clamped(const fzn_notes_store_t *store,
                                               const uint8_t key[FZN_PUBKEY_LEN],
                                               uint64_t now_ms, uint64_t *ms);

/* How a puller asks a peer: send `request`, fill `reply`. Nonzero on an
 * answer. A test's is another store's `fzn_notes_sync_answer`. */
typedef int (*fzn_notes_sync_ask_t)(void *ctx, const uint8_t *request, size_t request_len,
                                    uint8_t *reply, size_t reply_cap, size_t *reply_len);

typedef struct fzn_notes_sync_tally {
	size_t offered;  /* claims the peer's index named */
	size_t fetched;  /* records asked for and received */
	size_t learned;  /* records the store took */
	size_t refused;  /* records the store refused, or pending purge here */
} fzn_notes_sync_tally_t;

typedef enum fzn_notes_sync_err {
	FZN_NOTES_SYNC_OK = 0,
	FZN_NOTES_SYNC_MALFORMED = -1,
	FZN_NOTES_SYNC_NO_ANSWER = -2, /* the peer did not answer */
	FZN_NOTES_SYNC_SHAPE = -3,     /* the peer answered with something else */
	FZN_NOTES_SYNC_STORE = -4      /* this node's store would not list or read */
} fzn_notes_sync_err_t;

const char *fzn_notes_sync_err_str(fzn_notes_sync_err_t err);

/* THE PULLER: take from the peer `ask` reaches every claim this store lacks
 * or holds older, admitted by `policy` as any record is. A record a peer
 * sends that it was not asked for is refused, so a peer cannot use a pull to
 * push. */
fzn_notes_sync_err_t fzn_notes_sync_pull(const fzn_notes_store_t *store,
                                         fzn_notes_policy_t policy, const fzn_sign_ops_t *sign,
                                         fzn_notes_sync_ask_t ask, void *ask_ctx,
                                         fzn_notes_sync_tally_t *tally);

/* THE RECIPIENT OF A SHARE, sec 437: ask the sharer who wrote what it
 * shares, then pull as `fzn_notes_sync_pull` does with exactly those writers
 * admitted. `store` is the sharer's tree (`notes/received.h`), so the writers
 * a sharer names are admitted there and nowhere else: the tree is the
 * boundary, and the sharer's node, which the share's grant names, is the
 * authority on who writes in it. SHAPE for a writers answer that will not
 * read. */
fzn_notes_sync_err_t fzn_notes_sync_pull_shared(const fzn_notes_store_t *store,
                                                const fzn_sign_ops_t *sign,
                                                fzn_notes_sync_ask_t ask, void *ask_ctx,
                                                fzn_notes_sync_tally_t *tally);

/* EITHER PULL AS STEPS, sec 636: begin writes the first request -- the
 * index's, or the sharer's writers' -- and each step takes its answer
 * (NULL for none) and writes the next, a page of the index or a batch of
 * records, or sets `*done`; its error is the step's return. `request` is
 * the caller's, at least FZN_NOTES_SYNC_PULL_REQUEST_MAX; an answer may be
 * FZN_NOTES_SYNC_REPLY_MAX. The tally is the struct's. */
#define FZN_NOTES_SYNC_PULL_REQUEST_MAX                                                        \
	(FZN_NOTES_SYNC_LIST_HEAD_LEN + (FZN_NOTES_SYNC_KEYS_MAX * FZN_PUBKEY_LEN))

typedef struct fzn_notes_pulling {
	const fzn_notes_store_t *store;
	const fzn_sign_ops_t *sign;
	fzn_notes_policy_t policy;
	/* A SHARE'S WRITERS, the policy's: on the heap, grown as pages
	 * arrive, sec 2088, and kept for the next pull as `want` is. */
	fzn_notes_writer_t *writers;
	size_t writers_cap, n_writers;
	int phase;
	size_t from, total, pages;             /* the index read so far */
	/* ON THE HEAP, grown as an index asks, sec 928: 64 share talks of these came to
	 * most of a daemon's static memory. Kept for the next pull, so a pulling must
	 * not be cleared. */
	uint8_t (*want)[FZN_PUBKEY_LEN];
	size_t want_cap;
	size_t n_want, at, batch;              /* the records asked so far */
	fzn_notes_sync_tally_t tally;
} fzn_notes_pulling_t;

fzn_notes_sync_err_t fzn_notes_sync_pull_begin(fzn_notes_pulling_t *p,
                                               const fzn_notes_store_t *store,
                                               fzn_notes_policy_t policy,
                                               const fzn_sign_ops_t *sign, uint8_t *request,
                                               size_t cap, size_t *request_len, int *done);

fzn_notes_sync_err_t fzn_notes_sync_pull_shared_begin(fzn_notes_pulling_t *p,
                                                      const fzn_notes_store_t *store,
                                                      const fzn_sign_ops_t *sign,
                                                      uint8_t *request, size_t cap,
                                                      size_t *request_len, int *done);

fzn_notes_sync_err_t fzn_notes_sync_pull_step(fzn_notes_pulling_t *p, const uint8_t *reply,
                                              size_t reply_len, uint8_t *request, size_t cap,
                                              size_t *request_len, int *done);

typedef struct fzn_notes_wrap_tally {
	size_t asked;   /* notes this store lacked a key for, asked about */
	size_t taken;   /* keys the peer gave that this store took */
	size_t refused; /* keys the peer gave that this store would not take */
	size_t given;   /* keys this store gave that the peer took */
} fzn_notes_wrap_tally_t;

/* ONE ROUND OF WRAP KEYS with the peer `ask` reaches: ask it for the key of
 * every note this store indexes without one; then, when `give`, ask which it
 * lacks and give those this store holds. `give` is for a member; a sharer's
 * tree only asks. sec 520. */
fzn_notes_sync_err_t fzn_notes_sync_wraps(const fzn_notes_store_t *store,
                                          fzn_notes_sync_ask_t ask, void *ask_ctx, int give,
                                          fzn_notes_wrap_tally_t *tally);

/* THE SAME ROUND AS STEPS, sec 636, its state in a struct so the loop can
 * await each answer: `fzn_notes_sync_wraps_begin` writes the first request,
 * or sets `*done` when there is nothing to ask; each
 * `fzn_notes_sync_wraps_step` takes that request's answer -- NULL for none
 * -- and writes the next or sets `*done`; its error is the step's return.
 * `request` is the caller's, at least FZN_NOTES_SYNC_WRAPS_REPLY_MAX, and
 * held between steps: a give's keys are written into it and wiped by the
 * step its answer comes to. The tally is the struct's. */
typedef struct fzn_notes_wrapping {
	const fzn_notes_store_t *store;
	int give, phase;
	uint8_t (*lacking)[FZN_TREE_ID_LEN]; /* as `want` is */
	size_t lacking_cap;
	size_t n_lacking, from, count; /* the page asked */
	size_t given_n, given_len;     /* the give sent */
	fzn_notes_wrap_tally_t tally;
} fzn_notes_wrapping_t;

fzn_notes_sync_err_t fzn_notes_sync_wraps_begin(fzn_notes_wrapping_t *w,
                                                const fzn_notes_store_t *store, int give,
                                                uint8_t *request, size_t cap,
                                                size_t *request_len, int *done);

fzn_notes_sync_err_t fzn_notes_sync_wraps_step(fzn_notes_wrapping_t *w, const uint8_t *reply,
                                               size_t reply_len, uint8_t *request, size_t cap,
                                               size_t *request_len, int *done);

/* What one round of the purge conversation did. */
typedef struct fzn_notes_purge_tally {
	size_t asked;    /* own purges sent to the host */
	size_t erased;   /* of those, answered erased */
	size_t refused;  /* of those, answered not erased */
	size_t finished; /* own purges whose consent completed, erased here too */
	size_t taken;    /* the host's purges this node erased and acknowledged */
	size_t declined; /* the host's purges this node would not erase */
} fzn_notes_purge_tally_t;

/* One round of the conversation with the node `host`, reached by `ask`: ask
 * it to erase each note this store has a purge pinning it for, finishing each
 * purge whose consent completes; then take its purges that pin this node,
 * erasing each when `policy` admits `host`, and acknowledge them.
 *
 * A PURGE EVERY PINNED HOST HAS ANSWERED, still queued, is finished first,
 * whichever host this round is with: its erase failed after the last answer,
 * no host is owed a question about it, and nothing else would retry it. It
 * counts in `finished`; a finish that fails again is STORE. */
fzn_notes_sync_err_t fzn_notes_sync_purges(const fzn_notes_store_t *store,
                                           fzn_notes_policy_t policy,
                                           const uint8_t host[FZN_PUBKEY_LEN],
                                           fzn_notes_sync_ask_t ask, void *ask_ctx,
                                           fzn_notes_purge_tally_t *tally);

/* THE SAME CONVERSATION AS STEPS, sec 636, as the wrap keys' are: begin
 * writes the first request, each step takes its answer -- NULL for none --
 * and writes the next or sets `*done`. `request` is the caller's, at least
 * FZN_NOTES_SYNC_PURGE_ACK_LEN; a reply may be as long as a purges list.
 * A purge another host's answer finished while this one was awaited is
 * passed over rather than answered again. The tally is the struct's. */
typedef struct fzn_notes_purging {
	const fzn_notes_store_t *store;
	fzn_notes_policy_t policy;
	uint8_t host[FZN_PUBKEY_LEN];
	int phase;
	uint8_t own[FZN_NOTES_PURGE_MAX][FZN_TREE_ID_LEN];
	uint8_t listed[FZN_NOTES_SYNC_PURGES_MAX][FZN_TREE_ID_LEN];
	size_t n_own, n_listed, at;
	fzn_notes_purge_tally_t tally;
} fzn_notes_purging_t;

fzn_notes_sync_err_t fzn_notes_sync_purges_begin(fzn_notes_purging_t *g,
                                                 const fzn_notes_store_t *store,
                                                 fzn_notes_policy_t policy,
                                                 const uint8_t host[FZN_PUBKEY_LEN],
                                                 uint8_t *request, size_t cap,
                                                 size_t *request_len, int *done);

fzn_notes_sync_err_t fzn_notes_sync_purges_step(fzn_notes_purging_t *g, const uint8_t *reply,
                                                size_t reply_len, uint8_t *request,
                                                size_t cap, size_t *request_len, int *done);

#endif /* FZN_NOTES_SYNC_H */
