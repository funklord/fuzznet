/*
 * ANOTHER'S STREAM FOLLOWED PAST A FORK, sec 1780.
 *
 * A device restored from a backup and gone on alone (`node/mend.h`, sec 1764)
 * writes records under numbers another device, asleep, holds others under.
 * When they meet it mends its own: takes its streams back, learns the true
 * line, and writes what it had written alone again after it. But a third
 * device that was awake meanwhile took what was written alone. Signed by the
 * same key as the true line, the two lines are a fork to it, and a fork stops
 * a stream for good: from then on it heard nothing of the restored device.
 *
 * WHICH LINE IS RIGHT IS NOT TAKEN ON ANYBODY'S WORD. A fork is what a key
 * signing in two places looks like -- a device copied, a key stolen -- and
 * the key's holder, whoever answers for it, is the one party who cannot be
 * believed about it. So a host follows the other line only where nothing is
 * lost by it: every act of the line it holds, from where the two part, is in
 * the other too -- the same kind, subject and body -- and the other holds
 * more. A mending leaves exactly that, every act written alone written again
 * after the true line; a copied key's line does not hold the device's acts,
 * and the fork stays, as it did. Once followed it is not followed back: the
 * line followed holds acts the other lacks.
 *
 * AS STEPS, a request and a reply at a time, as the exchange's own pull is:
 *   FIND  the records of the peer's line at the numbers this host holds, from
 *         the highest down a window at a time, against this host's own, until
 *         the highest the two have alike -- where they part;
 *   READ  the peer's line from there, each record signed by the stream's key,
 *         numbered next, and naming the one before, to its end;
 *   then  this host's line held against it, and taken back to where they
 *         part when the other holds it all. The exchange's next pull admits
 *         the other line as any.
 *
 * Bounded: FZN_FORK_FOLLOW_ASKS requests, FZN_FORK_FOLLOW_ACTS records of
 * the peer's line, and nothing below the stream's base, where records have
 * been cut and cannot be held against anything. The first record held names
 * the one before it, so a stream that parts right there -- at its beginning,
 * or at its base -- is told and followed as any (sec 2184).
 */
#ifndef FZN_NODE_FORK_FOLLOW_H
#define FZN_NODE_FORK_FOLLOW_H

#include "journal.h"

#include <stddef.h>
#include <stdint.h>

#define FZN_FORK_FOLLOW_ASKS 256u
#define FZN_FORK_FOLLOW_ACTS (1u << 16)
#define FZN_FORK_FOLLOW_ACT_LEN 32u

typedef enum fzn_fork_follow_result {
	FZN_FORK_FOLLOW_NONE = 0,     /* not begun, or not over */
	FZN_FORK_FOLLOWED = 1,        /* taken back to where the lines part */
	FZN_FORK_FOLLOW_KEPT = 2,     /* the other lacks an act of this line, or holds no more */
	FZN_FORK_FOLLOW_UNKNOWN = 3,  /* not found: unanswered, a record refused, past the
	                                * base, or past the bounds */
	FZN_FORK_TEACHES = 4,         /* asked by `fzn_fork_learn_begin`: the peer's line
	                                * holds an act this one lacks */
	FZN_FORK_FOLLOW_BELOW = 5     /* they part lower than the record before the first
	                                * held here, sec 2184: nothing taken back reaches it */
} fzn_fork_follow_result_t;

typedef struct fzn_fork_follow {
	fzn_node_journal_t *nj;
	uint8_t issuer[FZN_PUBKEY_LEN];
	uint32_t stream;
	uint16_t window;
	int phase;
	unsigned asks;
	uint64_t base, held, top, from, apart, next;
	uint8_t chain[FZN_RECORD_ID_LEN]; /* the last record of the peer's line read */
	uint8_t (*acts)[FZN_FORK_FOLLOW_ACT_LEN];
	size_t n, cap;
	uint64_t read; /* records of it, with those that say nothing is here */
	int learn; /* `fzn_fork_learn_begin`'s: asked, never taken back */
	fzn_fork_follow_result_t result;
} fzn_fork_follow_t;

/* BEGUN for `issuer`'s `stream`, which this journal holds forked, its first
 * request into `request`: 1, or 0 with nothing to ask -- a stream not
 * followed, not forked, or this node's own, which `node/mend.h` mends. */
int fzn_fork_follow_begin(fzn_fork_follow_t *f, fzn_node_journal_t *nj, const uint8_t issuer[FZN_PUBKEY_LEN],
                          uint32_t stream, uint16_t window, const uint8_t self[FZN_PUBKEY_LEN],
                          uint8_t *request, size_t cap, size_t *request_len);

/* WHETHER A FORK OF THIS NODE'S OWN STREAM TEACHES IT ANYTHING, sec 1780: the
 * same steps against `self`'s `stream` as the peer has it, forked here or not
 * -- a fork met in a push is said by the peer alone -- and nothing taken back.
 * TEACHES where the peer's line, from where the two part, holds an act this
 * one lacks; KEPT where it holds none, a peer holding only a copy of what this
 * node wrote alone and has written again since, which no mending of its own
 * mends (`node/mend.h`); BELOW where they part lower than anything a mending can
 * take back; UNKNOWN where it could not be told. */
int fzn_fork_learn_begin(fzn_fork_follow_t *f, fzn_node_journal_t *nj, const uint8_t self[FZN_PUBKEY_LEN],
                         uint32_t stream, uint16_t window, uint8_t *request, size_t cap, size_t *request_len);

/* THE PEER'S REPLY, NULL for none: 1 with the next request, 0 with `result`
 * set and nothing more to ask. */
int fzn_fork_follow_step(fzn_fork_follow_t *f, const uint8_t *reply, size_t reply_len, uint8_t *request,
                         size_t cap, size_t *request_len);

/* What it holds let go; the result stays. */
void fzn_fork_follow_end(fzn_fork_follow_t *f);

/* WHETHER A FORK THAT ENDED AS `r` SAYS, asked by `fzn_fork_learn_begin`, is one for
 * `fzn_mend_fork`: not one that teaches nothing, nor one parted below all a mending
 * takes back. One that could not be told is, and three in vain end it. */
int fzn_fork_learn_mends(fzn_fork_follow_result_t r);

const char *fzn_fork_follow_result_str(fzn_fork_follow_result_t r);

#endif /* FZN_NODE_FORK_FOLLOW_H */
