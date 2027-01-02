/*
 * TWO IN A CALL WHO SHARE NO KEYS, sec 2391: a call of several rung by somebody both know,
 * whose device goes off. What one says to the other is then sealed under a link between their
 * two devices, for this one call.
 *
 * MADE THROUGH WHO CARRIES THE CALL, which both trust for it already: each draws a half -- a
 * session ask's body, `wire/session_frame.h` -- and the carrier passes it on. The keys come of
 * both halves and of what the two one-time keys agree on, so the carrier, which passes them on
 * as they are, cannot read what is said after it is gone.
 *
 * A LINK IS NO SESSION. It names no peer, holds no capability and answers no request: what
 * comes by it is a word of its own call or is nothing (`fzn_call_link_takes`), and it is
 * kept beside the sessions for that reason, where everything they may ask would be open to it.
 * In memory alone, and wiped with the call.
 *
 * ITS FRAMES ARE A SESSION'S, so that a relay of any build carries them unread.
 */
#ifndef FZN_NODE_CALL_LINK_H
#define FZN_NODE_CALL_LINK_H

#include <stddef.h>
#include <stdint.h>

#include "../chain/chain.h" /* FZN_PUBKEY_LEN */
#include "../session/aead.h"
#include "../session/agree.h"
#include "../session/commitment.h"
#include "../session/random.h"
#include "../wire/session_frame.h"
#include "live.h"

/* WHAT EACH DRAWS: a random, the handle it hears under, and a one-time key's public half. */
#define FZN_CALL_LINK_HALF_LEN FZN_SESSION_ASK_MAX
/* HOW MANY HALVES of the other's one call takes: its program started again so often in it. */
#define FZN_CALL_LINK_HALVES 8u

typedef struct fzn_call_link {
	uint8_t call[FZN_LIVE_CALL_LEN];
	uint8_t host[FZN_PUBKEY_LEN]; /* the other device */
	uint8_t mine[FZN_CALL_LINK_HALF_LEN], secret[FZN_AGREE_SECRET_LEN];
	uint8_t theirs[FZN_CALL_LINK_HALF_LEN];
	/* THE ONE-TIME KEYS TAKEN, in this link's life: none a second time. */
	uint8_t taken[FZN_CALL_LINK_HALVES][FZN_AGREE_PUBLIC_LEN];
	unsigned n_taken;
	int up; /* both halves here, and `end` made of them */
	fzn_session_end_t end;
} fzn_call_link_t;

/* THIS DEVICE'S HALF DRAWN, for a link to `host` in `call`. 1, or 0 with `l` wiped. */
int fzn_call_link_begin(fzn_call_link_t *l, const uint8_t call[FZN_LIVE_CALL_LEN], const uint8_t host[FZN_PUBKEY_LEN],
                        const fzn_random_ops_t *rng, const fzn_agree_ops_t *agree);

/* THE OTHER'S HALF, and the keys made; `me` this device's key. 1 where the link is made or made
 * anew, 0 where it is the half it has already, -1 for one refused. Made anew, as where the other
 * end was started again, it counts on from where it was: no key and counter are used twice. A half
 * taken before is refused once another was since, as what was heard under it is not remembered any
 * more and would be heard again; and so is any past FZN_CALL_LINK_HALVES, for the same. */
int fzn_call_link_take(fzn_call_link_t *l, const uint8_t me[FZN_PUBKEY_LEN], const uint8_t theirs[FZN_CALL_LINK_HALF_LEN],
                       const fzn_hash_ops_t *hash, const fzn_agree_ops_t *agree);

/* WHETHER WORD `w` is one that is taken by link `l`: of its own call, and no ring. */
int fzn_call_link_takes(const fzn_call_link_t *l, const fzn_live_word_t *w);

/* WHETHER AN ADDRESS IS PASSED ON with a half: only where both have said it may be. */
int fzn_call_link_tells(int from_tells, int to_tells);

#endif /* FZN_NODE_CALL_LINK_H */
