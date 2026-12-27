/*
 * A CONVERSATION WITH ONE PEER, awaited by the loop: project.md sec 636,
 * the resumable round. An exchange written as steps -- a request, its
 * answer, the next request -- is run here over `node/asks.h`: each request
 * sent and recorded, the loop going on answering others, and the step
 * called with the answer when it comes. One conversation per peer, many
 * at once, so a round asks its peers together rather than one after
 * another, each costing a timeout when it does not answer.
 *
 * THE STEP owns everything the exchange knows; the conversation holds only
 * where to send and the buffer the next request is written into. It says
 * 1 with the next request in `request` and its length in `*request_len`,
 * or 0 when the exchange is over, its outcome kept by the step itself. An
 * unanswered request is the step called with `reply` NULL; it ends the
 * exchange or asks again, as it chooses.
 *
 * `over` is called once, when the step says it is done or a request could
 * not be sent; the conversation is free again before it is called.
 */
#ifndef FZN_NODE_TALK_H
#define FZN_NODE_TALK_H

#include <stddef.h>
#include <stdint.h>

#include "asks.h"

typedef int (*fzn_node_talk_step_fn)(void *ctx, const uint8_t *reply, size_t reply_len,
                                     uint8_t *request, size_t cap, size_t *request_len);
typedef void (*fzn_node_talk_over_fn)(void *ctx);

typedef struct fzn_node_talk {
	fzn_node_asks_t *asks;
	fzn_caller_t *caller;
	uint64_t expires_at;   /* each request's frame, seconds */
	unsigned timeout_ms;   /* each answer's wait */
	fzn_node_talk_step_fn step;
	fzn_node_talk_over_fn over;
	/* TOLD AS EACH REQUEST LEAVES, or NULL: what the step set for its request
	 * to carry -- the rule it is made for, sec 2068 -- is read as it is sent,
	 * after the step has returned (sec 2116). */
	void (*told)(void *ctx);
	void *ctx;
	uint8_t *request;      /* the step's, written into for each request */
	size_t cap;
	size_t sent;           /* requests sent, the first counted */
	uint64_t until_ms;     /* the asks' clock past which it is cut, or 0 */
	int live;
	int cut;               /* its time was up: the step's last NULL says so */
} fzn_node_talk_t;

/* START: send `request_len` bytes already in `request` -- the exchange's
 * first request, written by its begin -- and carry the conversation on
 * from each answer. 0 when it could not be sent; `over` is then never
 * called and the conversation is not live. */
int fzn_node_talk_start(fzn_node_talk_t *talk, fzn_node_asks_t *asks, fzn_caller_t *caller,
                        uint64_t expires_at, unsigned timeout_ms, fzn_node_talk_step_fn step,
                        fzn_node_talk_over_fn over, void *ctx, uint8_t *request, size_t cap,
                        size_t request_len);

/* THE SAME, `sent` told as each request leaves (may be NULL). */
int fzn_node_talk_start_sent(fzn_node_talk_t *talk, fzn_node_asks_t *asks, fzn_caller_t *caller,
                             uint64_t expires_at, unsigned timeout_ms, fzn_node_talk_step_fn step,
                             fzn_node_talk_over_fn over, void (*sent)(void *ctx), void *ctx, uint8_t *request,
                             size_t cap, size_t request_len);

/* A LIVE CONVERSATION GIVEN AN END, `ms` from now: past it the next answer is
 * not read, the step is told as for one that never came, with `cut` set, and
 * the conversation is over. For one whose length the other host decides: it can
 * answer every request with another page to come (sec 2130). */
void fzn_node_talk_bound(fzn_node_talk_t *talk, uint64_t ms);

#endif /* FZN_NODE_TALK_H */
