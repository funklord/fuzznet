/*
 * A ROUND'S FIRST QUESTIONS IN ONE MESSAGE, project.md sec 2174, laid out as
 * `node/opening_wire.situ`.
 *
 * WHY. A round asks each peer what it holds a dozen ways -- the journal's
 * positions, the members, each class and kind of reconciliation, the routing
 * manifest, the notes' purges -- each question and each answer sealed and sent
 * in a datagram of its own. In an estate where nothing happens every answer is
 * what the asker would have said itself, and every one crosses all the same.
 *
 * WHAT. The questions go together, each with a digest of the answer the asker
 * would itself give to it, and an answer of that digest comes back as one byte.
 * What two hosts agree on costs a round the same however much of it there is.
 *
 * NOTHING ELSE CHANGES. Each question is the very request its own exchange
 * sends, answered by what answers it alone, and each exchange is handed its
 * answer as if it had asked: `fzn_opening_known` gives it, once, to whoever is
 * about to send those bytes. An answer the asker did not expect comes whole; one
 * with no room is asked for alone; and a host from before this, which answers
 * in words, is asked everything alone.
 *
 * AN EXPECTED ANSWER THAT IS WRONG COSTS ONLY ITS SAVING: `same` is said of
 * bytes with that digest and no others, so what is handed on is always what the
 * peer would have sent.
 */
#ifndef FZN_NODE_OPENING_H
#define FZN_NODE_OPENING_H

#include <stddef.h>
#include <stdint.h>

#include "../session/commitment.h" /* fzn_hash_ops_t */
#include "../wire/cmd.h"

#define FZN_OPENING_QUERY 1u
#define FZN_OPENING_ANSWER 2u
#define FZN_OPENING_ASKS_MAX 16u
#define FZN_OPENING_EXPECT_LEN 16u
#define FZN_OPENING_REQUEST_MAX 2048u
#define FZN_OPENING_ASK_HEAD_LEN (FZN_OPENING_EXPECT_LEN + 2u)
#define FZN_OPENING_SAID_HEAD_LEN 5u
#define FZN_OPENING_HEAD_LEN 3u

/* ONE PEER'S QUESTIONS AND WHAT CAME. Zeroed, it may begin. */
typedef struct fzn_opening {
	struct fzn_opening_one {
		uint8_t *request;
		size_t request_len;
		/* WHAT IT WOULD BE ANSWERED HERE, or with none NULL; once answered, the
		 * answer, `known` set until it is taken. */
		uint8_t *answer;
		size_t answer_len;
		int known;
	} asks[FZN_OPENING_ASKS_MAX];
	size_t n;
	/* HOW THEY WERE ANSWERED, for whoever says it. */
	size_t same, differed, alone;
} fzn_opening_t;

/* A QUESTION ADDED, copied: `request` as it would go alone, and `expected`,
 * what this host would answer it, or NULL for no guess. 0 and nothing added for
 * one too short or long, past the last, or with no memory for it. */
int fzn_opening_ask(fzn_opening_t *o, const uint8_t *request, size_t request_len, const uint8_t *expected,
                    size_t expected_len);

/* THE MESSAGE of every question added, into `out`: its length, or 0 with none
 * or no room. */
size_t fzn_opening_query(const fzn_opening_t *o, const fzn_hash_ops_t *hash, uint8_t *out, size_t cap);

/* ITS ANSWER READ: 1, and each question answered is known until it is taken. 0
 * where it is no answer to these -- a host from before this -- and nothing is
 * known. */
int fzn_opening_take(fzn_opening_t *o, const uint8_t *reply, size_t reply_len);

/* WHETHER `request` WAS ANSWERED THERE, byte for byte: 1 with the answer, once.
 * It stays `o`'s, until the next `fzn_opening_end`. */
int fzn_opening_known(fzn_opening_t *o, const uint8_t *request, size_t request_len, const uint8_t **answer,
                      size_t *answer_len);

/* NOTHING OF IT KNOWN ANY MORE: whatever has not been taken is asked alone. */
void fzn_opening_forget(fzn_opening_t *o);

/* EVERYTHING LET GO: it may begin again. */
void fzn_opening_end(fzn_opening_t *o);

/* WHAT ANSWERS ONE QUESTION, as it would alone, into `reply`: its length, or 0
 * for one it does not answer. */
typedef size_t (*fzn_opening_serve_t)(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply,
                                      size_t reply_cap);

/* THE ANSWER to an opening: each question by `serve`, in order. A question that
 * is itself an opening, or that has no answer or no room for it, is to be asked
 * alone. 0 where `request` is no opening, or `reply_cap` holds no answer. */
size_t fzn_opening_answer(const uint8_t *request, size_t request_len, const fzn_hash_ops_t *hash,
                          fzn_opening_serve_t serve, void *ctx, uint8_t *reply, size_t reply_cap);

#endif /* FZN_NODE_OPENING_H */
