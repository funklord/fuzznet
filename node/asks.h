/*
 * REQUESTS AWAITED BY THE LOOP, project.md sec 636: the first stage of the
 * resumable round the holder chose, 2026-10-16.
 *
 * WHY. A round asks its peers one request at a time and waits on each --
 * `fzn_caller_recv`, up to three seconds -- and while it waits this host
 * answers nobody: sec 424's "a fetch blocks the loop". Hosts mid-round
 * block on each other, and rounds of five hosts started together ran to
 * forty seconds (sec 635).
 *
 * WHAT. A request is SENT and RECORDED here, with what to do with its
 * answer; the loop polls the asking sockets beside the serving ones
 * (`fzn_node_state_t.asks`), hands each answer to its callback, and fails
 * one past its deadline. The asker has returned long before -- its state
 * is whatever it gave the callback, never its stack.
 *
 * NOT YET USED BY EVERY ASKER: a round converted to this answers while it
 * waits only if nothing it does still waits the old way. Sec 636 says
 * which are converted.
 */
#ifndef FZN_NODE_ASKS_H
#define FZN_NODE_ASKS_H

#include <stddef.h>
#include <stdint.h>

#include "caller.h"

#define FZN_NODE_ASKS_MAX 192u

/* AN ANSWER, or with `reply` NULL none -- the deadline passed, or the
 * request was cancelled. `reply` is borrowed for the call. */
typedef void (*fzn_node_answered_fn)(void *ctx, const uint8_t *reply, size_t reply_len);

typedef struct fzn_node_ask {
	fzn_caller_t *caller;
	uint32_t msg;
	uint64_t deadline_ms;
	fzn_node_answered_fn done;
	void *ctx;
	int used;
	/* RESENT WITHIN THE WAIT, sec 737: a copy of what `fzn_node_asks_send`
	 * sent, sent again when situ's driver says it is due (sec 1227). NULL
	 * for an ask only awaited here, whose request is its sender's to
	 * resend. */
	uint8_t *request;
	size_t request_len;
	uint64_t expires_at;
	/* RESENT BY ITS ASKER, sec 756, when set: called in place of the
	 * caller's own resend, at the same times and as often -- a request
	 * carried by a relay is sent again through the relay, which only its
	 * asker can do. */
	void (*again)(void *ctx);
	void *again_ctx;
	/* ITS MISSING PIECES ASKED FOR, sec 1214, in place of a whole resend
	 * once part of its reply is in: `wanted` set by the last resend being
	 * a want, and how many pieces were missing then. A want that brought
	 * none -- a host reading no want, or every piece lost -- is followed by
	 * a whole resend, and then a want again. */
	int wanted;
	size_t missing_at_want;
	/* ITS ANSWER HERE ALREADY, sec 2174: nothing was sent, and `done` is told
	 * at the next `fzn_node_asks_expire`, as of one that came. */
	uint8_t *held;
	size_t held_len;
	/* NOT SENT YET, sec 2245: waiting for the keys it is to go under, and sent when they
	 * are there, or as the first resend comes due, whichever is first. */
	int unsent;
	uint64_t unsent_ms; /* since when */
} fzn_node_ask_t;

/* WHETHER `request` THROUGH `caller` WAS ANSWERED ALREADY, sec 2174, in a
 * message that asked several at once: 1 with the answer, borrowed for the
 * call. */
typedef int (*fzn_node_known_fn)(void *ctx, const fzn_caller_t *caller, const uint8_t *request, size_t request_len,
                                 const uint8_t **reply, size_t *reply_len);

/* THE RESEND SCHEDULE'S STATE, sec 1227: situ's generated driver for
 * `wire/frame.situ`'s `reply_to`, one exchange per entry. Kept opaque here,
 * sized by `node/asks.c`, which checks it fits: this header reaches
 * consumers -- a Qt one among them -- that install fuzznet's headers and not
 * situ's generated ones. */
#define FZN_NODE_ASKS_DRIVE_WORDS (16u + FZN_NODE_ASKS_MAX * 11u)

typedef struct fzn_node_asks {
	/* ENTRIES, not `slots`: Qt defines `slots` as a macro, and this header
	 * reaches a Qt consumer through `node/admin.h` (raidcfgd's bridge, inbox
	 * 20261023T2023Z). */
	fzn_node_ask_t entries[FZN_NODE_ASKS_MAX];
	/* Where answers are put together: the caller's, lent for the call. */
	uint8_t *reply;
	size_t reply_cap;
	/* Milliseconds, for deadlines. */
	uint64_t (*clock_ms)(void);
	/* The time `fzn_node_asks_expire` is stepping the driver at, for the
	 * resend it calls back into. */
	uint64_t stepping_ms;
	/* ASKED BEFORE A REQUEST IS SENT, or NULL, sec 2174: one it knows the
	 * answer to is not sent. The answer is handed on by the next
	 * `fzn_node_asks_expire` and never from within the send, as an asker sets
	 * what its callback reads after it. `known_now` is 1 while it is, so the
	 * callback counts no trip to a peer that made none. */
	fzn_node_known_fn known;
	void *known_ctx;
	/* TOLD EACH ANSWER THAT CROSSED, with its request, before whoever asked
	 * is; or NULL. */
	void (*learn)(void *ctx, const uint8_t *request, size_t request_len, const uint8_t *reply, size_t reply_len);
	int known_now;
	/* WHETHER TO WAIT WITH ONE, sec 2245, or NULL: 1 where the keys `caller` seals under are
	 * being made, and `fzn_node_asks_release` or the first resend sends it. */
	int (*hold)(void *ctx, const fzn_caller_t *caller, const uint8_t *request, size_t request_len);
	void *hold_ctx;
	uint64_t drive[FZN_NODE_ASKS_DRIVE_WORDS];
} fzn_node_asks_t;

void fzn_node_asks_init(fzn_node_asks_t *asks, uint8_t *reply, size_t reply_cap,
                        uint64_t (*clock_ms)(void));

/* SEND `request` through `caller`, its frame valid until `expires_at`
 * (seconds), and record it: `done` is called with its answer, or with
 * NULL `timeout_ms` from now. 0 when it could not be sent or the table is
 * full -- `done` is then never called. */
int fzn_node_asks_send(fzn_node_asks_t *asks, fzn_caller_t *caller, const uint8_t *request,
                       size_t request_len, uint64_t expires_at, unsigned timeout_ms,
                       fzn_node_answered_fn done, void *ctx);

/* AWAIT THE ANSWER TO `msg`, a message the caller sent itself -- sealed
 * for one host and handed to another to relay, sec 622 -- arriving at
 * `caller`: `done` called with it, or with NULL `timeout_ms` from now. 0
 * when the table is full -- `done` is then never called. */
int fzn_node_asks_await(fzn_node_asks_t *asks, fzn_caller_t *caller, uint32_t msg,
                        unsigned timeout_ms, fzn_node_answered_fn done, void *ctx);

/* AS `fzn_node_asks_await`, RESENT by `again(again_ctx)` each
 * FZN_CALLER_RESEND_MS it stays unanswered, FZN_CALLER_RESENDS times at
 * most, as a request this table sent is (sec 756). */
int fzn_node_asks_await_again(fzn_node_asks_t *asks, fzn_caller_t *caller, uint32_t msg,
                              unsigned timeout_ms, fzn_node_answered_fn done, void *ctx,
                              void (*again)(void *again_ctx), void *again_ctx);
/* The distinct sockets awaited, into `fds`, `cap` of them: their count. */
size_t fzn_node_asks_fds(const fzn_node_asks_t *asks, int *fds, size_t cap);

/* SOCKET `fd` IS READABLE: every answer waiting on it read, each handed to
 * its request's callback. How many were answered. */
size_t fzn_node_asks_ready(fzn_node_asks_t *asks, int fd);

/* EVERY REQUEST PAST ITS DEADLINE failed, its callback told so. How many. */
size_t fzn_node_asks_expire(fzn_node_asks_t *asks);

/* WHAT WAITED FOR THE KEYS of the pair whose lasting key is `lasting`, sent now, sec 2245:
 * there or not to be had. With `again`, what is out too, which went under keys the other end
 * has not. How many. */
size_t fzn_node_asks_release(fzn_node_asks_t *asks, const uint8_t lasting[FZN_AEAD_KEY_LEN], int again);

/* WHERE THE LOOP IS HELD in a wait of its own, so that nothing resends: what has waited as long
 * as a resend for its keys is sent without. `*next_ms` how long until one is due, or -1. */
size_t fzn_node_asks_unsent_due(fzn_node_asks_t *asks, long *next_ms);

/* EVERY REQUEST THROUGH `caller` failed now: before its socket closes. */
size_t fzn_node_asks_cancel(fzn_node_asks_t *asks, const fzn_caller_t *caller);

/* How many requests are awaited. */
size_t fzn_node_asks_pending(const fzn_node_asks_t *asks);
/* HOW LONG UNTIL `fzn_node_asks_expire` HAS WORK, sec 1165: milliseconds to
 * the earliest resend due or deadline, 0 when one is due now, -1 when
 * nothing is awaited. A loop polls no longer than this, or a resend due in
 * 600 ms waits out the poll -- a second in fuzznetd, which left one resend
 * in a 3 s span's wait where three were meant. */
long fzn_node_asks_due_in(const fzn_node_asks_t *asks);

#endif /* FZN_NODE_ASKS_H */
