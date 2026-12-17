/* WHICH WAY A CALL GOES, by how much of it is lost: project.md sec 1880, sec 1030's third gap.
 *
 * A call goes directly, and by a relay where the direct way does not answer (secs 1045 and
 * 1875). One that answers and loses much is worse than a relay may be, and nobody knows
 * without trying: so after ten seconds of it the relay is tried, for one look, and kept where
 * it loses no more than half as much. Else the call goes back, and five minutes pass before
 * another try. A margin and a wait in both directions, so that it does not swing to and fro.
 *
 * ONE END DECIDES, the caller's, for both directions at once, as a session's frames go back
 * the way they came: the worse of what it lost and what the other end says it lost.
 *
 * Says what to do and does nothing. */
#ifndef FZN_NODE_WAY_H
#define FZN_NODE_WAY_H

#include <stdint.h>

#define FZN_WAY_LOOK_MS 5000u	    /* one look */
#define FZN_WAY_FRAMES 30u	    /* fewer in it, and nothing is judged by it */
#define FZN_WAY_BAD_PERCENT 8u	    /* what Opus no longer hides well */
#define FZN_WAY_BAD_LOOKS 2u
#define FZN_WAY_ANSWER_MS 3500u	    /* for the relay to be the way, each of */
#define FZN_WAY_ASKS 3u		    /* so many asks: one is easily lost where much is */
#define FZN_WAY_AGAIN_MS 300000u    /* after a try that was no better */

typedef enum fzn_way_do {
	FZN_WAY_STAY = 0,
	FZN_WAY_TRY_RELAY = 1,
	FZN_WAY_GO_DIRECT = 2,
	FZN_WAY_KEEP_RELAY = 3 /* as it is; to be said */
} fzn_way_do_t;

/* What was counted since the call began, as it grows. */
typedef struct fzn_way_count {
	uint32_t here_received, here_lost;   /* of theirs, here */
	uint32_t there_received, there_lost; /* of ours, as they said last */
} fzn_way_count_t;

/* ZEROED TO BEGIN WITH, one a call and other end. */
typedef struct fzn_way {
	uint8_t state, bad;
	unsigned was, is; /* percent lost: before the try, and at the last look */
	uint64_t since_ms, not_before_ms;
	fzn_way_count_t from;
} fzn_way_t;

/* ASKED OFTEN. `relayed` whether the session there is now goes by a relay. */
fzn_way_do_t fzn_way_look(fzn_way_t *w, uint64_t now_ms, int relayed, const fzn_way_count_t *count);

#endif /* FZN_NODE_WAY_H */
