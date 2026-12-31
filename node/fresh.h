/*
 * THE KEYS TWO HOSTS TALK UNDER, MADE ANEW, project.md sec 2245.
 *
 * WHY. Two hosts that pair agree one key, and every full frame between them was
 * sealed under it for as long as the pairing stood. It is on the disk of both, so
 * whoever had recorded what went between them -- lines, notes, settings, a file --
 * could read all of it once they came by either device, years of it at once.
 *
 * WHAT. The asker makes a key and sends its public half, the asked makes one and
 * answers with its own, both under the pair's lasting key. What the two agree on,
 * with the lasting key, is what the asker's frames and their answers are sealed
 * under from then on, and the secrets are wiped. It is in the memory of the two and
 * nowhere else, and is made anew about hourly while it is used. The lasting key says
 * who it is, as ever; it no longer opens what was said.
 *
 * TWO TABLES, one of whom this host asks and one of who asks it, each row found by the
 * lasting key it stands beside -- so a pairing made anew has a row of its own, and
 * nothing here needs to know who a host is.
 *
 * THE ASKED KEEPS TWO FOR A MOMENT. It offers a key and goes on with the one in use
 * until a frame under the new one comes, since its answer may have been lost; and
 * either end hears frames under the replaced one for a minute, as they may be on
 * their way. An ask heard again is answered as before, or the asker would hold what
 * the first answer said and the asked what the second did.
 *
 * WHERE THE ASKED HAS NONE, having started again, it cannot open the frame, and says
 * so with the frame's nonce, where it is a message's first. The asker then asks for
 * others, and LETS NOTHING GO till it has them: whoever sits between the two can spoil a
 * copy of a frame and so have the asked say this of one it could open, and would else
 * put the two back on the lasting key at will. Only of a frame sent of late, or an old
 * answer played back would have it ask whenever somebody wished.
 *
 * NOT HERE: when to ask, and the sending of it, which are the daemon's; nor any clock.
 */
#ifndef FZN_NODE_FRESH_H
#define FZN_NODE_FRESH_H

#include <stddef.h>
#include <stdint.h>

#include "../frame/freshness.h"
#include "../session/agree.h"
#include "../session/commitment.h"
#include "../session/random.h"
#include "../wire/session_frame.h"

/* HOW LONG THE REPLACED IS HEARD UNDER, and any key kept at most: the asked a while
 * longer than the asker, who would else seal under one that is gone. */
#define FZN_NODE_FRESH_BEFORE_MS 60000u
#define FZN_NODE_FRESH_MOST_MS (24u * 3600000u)
#define FZN_NODE_FRESH_ASKED_MOST_MS (26u * 3600000u)
/* The nonces of the last frames sent, by their first bytes. */
#define FZN_NODE_FRESH_SENT 32u
#define FZN_NODE_FRESH_SENT_LEN 8u

typedef struct fzn_node_fresh_pair {
	uint8_t key[FZN_AEAD_KEY_LEN], ckey[FZN_COMMITMENT_KEY_LEN];
	uint64_t made_ms; /* 0 where there is none */
} fzn_node_fresh_pair_t;

typedef struct fzn_node_fresh_row {
	uint8_t lasting[FZN_AEAD_KEY_LEN];
	uint8_t used, asking;
	fzn_node_fresh_pair_t now, next, before;
	uint64_t until_ms; /* `before` is let go then */
	uint8_t secret[FZN_AGREE_SECRET_LEN];
	uint8_t ask_once[FZN_SESSION_ONCE_LEN], grant_once[FZN_SESSION_ONCE_LEN];
	uint8_t sent[FZN_NODE_FRESH_SENT][FZN_NODE_FRESH_SENT_LEN];
	size_t sent_at;
	/* THE ASKER'S, written and read by it alone: a frame last went under `now`, not to
	 * be asked before, how long the last try was put off, a host of before that takes
	 * no such ask, and one that has been heard under the lasting key since. */
	uint64_t sent_ms, wait_ms, put_off_ms;
	/* SINCE WHEN NOTHING UNDER `now` HAS BEEN ANSWERED, or 0: a host put back to a build from
	 * before this cannot say that it does not know the key. */
	uint64_t silent_ms;
	uint8_t wanted;
	/* HEARD LAST under any key, and asked last: a host silent since the ask is off, and is
	 * asked anew at its first word; one that speaks and does not answer the ask waits. */
	uint64_t heard_ms, asked_ms;
	uint8_t off;
} fzn_node_fresh_row_t;

typedef struct fzn_node_fresh {
	fzn_node_fresh_row_t *rows;
	size_t cap;
} fzn_node_fresh_t;

void fzn_node_fresh_release(fzn_node_fresh_t *t);

/* THE ROW BESIDE `lasting`, or NULL; with `make`, a new one where there is none. Good
 * until the next is made. */
fzn_node_fresh_row_t *fzn_node_fresh_row(fzn_node_fresh_t *t, const uint8_t lasting[FZN_AEAD_KEY_LEN], int make);

/* THE `nth` PAIR a frame may be under, from 0: that in use, which is what to seal under;
 * the one offered; the one replaced. NULL past the last, when the lasting key is what is
 * left to try. One that is not there is passed over, so `nth` counts what is; but with
 * none in use nothing is sealed under the others, see `fzn_node_fresh_sealing`. */
const fzn_node_fresh_pair_t *fzn_node_fresh_pair(const fzn_node_fresh_row_t *row, unsigned nth);

/* What to seal under, or NULL for the lasting key. */
const fzn_node_fresh_pair_t *fzn_node_fresh_sealing(const fzn_node_fresh_row_t *row);

/* AN ASK: this end's public half to `once_out`. The same one while an ask is out. 1, or 0
 * where no random was to be had. */
int fzn_node_fresh_ask(fzn_node_fresh_row_t *row, const fzn_random_ops_t *rng, const fzn_agree_ops_t *agree,
                       uint8_t once_out[FZN_SESSION_ONCE_LEN]);

/* ITS ANSWER, the other end's half and the half it answers: the key is in use from here. 0
 * where it answers no ask that is out, or the two agree on nothing. */
#define FZN_NODE_FRESH_GRANT_LEN (2u * FZN_SESSION_ONCE_LEN)
int fzn_node_fresh_granted(fzn_node_fresh_row_t *row, const uint8_t grant[FZN_NODE_FRESH_GRANT_LEN],
                           const fzn_hash_ops_t *hash, const fzn_agree_ops_t *agree, uint64_t now_ms);

/* AN ASK HEARD, answered: this end's half to `grant_out` and the ask's after it, the key offered and in use at its
 * first frame. The same answer to the same ask. */
int fzn_node_fresh_grant(fzn_node_fresh_row_t *row, const uint8_t ask_once[FZN_SESSION_ONCE_LEN],
                         const fzn_hash_ops_t *hash, const fzn_random_ops_t *rng, const fzn_agree_ops_t *agree,
                         uint64_t now_ms, uint8_t grant_out[FZN_NODE_FRESH_GRANT_LEN]);

/* WHICH PAIR `frame` SAYS IT IS UNDER, by its commitment, or NULL for none of the row's. */
const fzn_node_fresh_pair_t *fzn_node_fresh_of(const fzn_node_fresh_row_t *row, const uint8_t *frame, size_t len,
                                               const fzn_hash_ops_t *hash);

/* A FRAME UNDER `ckey` OPENED: the one offered takes the place of the one in use. */
void fzn_node_fresh_heard(fzn_node_fresh_row_t *row, const uint8_t ckey[FZN_COMMITMENT_KEY_LEN], uint64_t now_ms);

/* A FRAME WITH `nonce` SENT; and one the other end says it could not open: 1 where it is
 * one of the last sent under the keys in use, once for each such keys. They stay. */
void fzn_node_fresh_sent(fzn_node_fresh_row_t *row, const uint8_t nonce[FZN_AEAD_NONCE_LEN], uint64_t now_ms);
int fzn_node_fresh_unopened(fzn_node_fresh_row_t *row, const uint8_t nonce[FZN_AEAD_NONCE_LEN]);

/* THE ROW'S KEYS LET GO, so that the lasting one is sealed under. */
void fzn_node_fresh_drop(fzn_node_fresh_row_t *row);

/* WHAT IS PAST ITS TIME let go: the replaced, and any older than `most_ms`. A row with
 * nothing left is dropped, but for one whose asker is waiting. */
void fzn_node_fresh_age(fzn_node_fresh_t *t, uint64_t now_ms, uint64_t most_ms);

#endif /* FZN_NODE_FRESH_H */
