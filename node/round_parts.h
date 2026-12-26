/*
 * A ROUND'S PARTS, sec 2108: each step's own time and its wait, summed by
 * step over a round, so "a round's end, N ms" says where the time went.
 *
 * A step's wait is two things: the time from its end to the next step's
 * start (its peers' answers, the loop answering meanwhile), and the peers it
 * waited for in turn inside it -- a blocking ask, counted by the caller in
 * one running total of time waited in turn, which each step reads at its
 * start and end. The rest of a step's time is its own work. And work its
 * conversations did in its wait, as their answers came (sec 2116), is moved
 * from the wait to its own.
 *
 * The daemon's clock and its running total are the caller's: every call
 * takes them, so the sums can be checked from a test without a round (sec
 * 2118). Steps are numbered from 1; 0 is none, and a step at or past
 * FZN_ROUND_PARTS_STEPS is counted nowhere.
 */
#ifndef FZN_NODE_ROUND_PARTS_H
#define FZN_NODE_ROUND_PARTS_H

#include <stdint.h>
#include <string.h>

#define FZN_ROUND_PARTS_STEPS 64u

typedef struct fzn_round_parts {
	uint64_t own[FZN_ROUND_PARTS_STEPS], waited[FZN_ROUND_PARTS_STEPS];
	/* The step last run, and when it ended: 0 before the round's first. */
	int step;
	uint64_t step_ended;
	/* The running total of time waited in turn as the step began. */
	uint64_t in_turn_at;
} fzn_round_parts_t;

static inline int fzn_round_parts_counted(int step)
{
	return step > 0 && (unsigned)step < FZN_ROUND_PARTS_STEPS;
}

/* A ROUND BEGUN: nothing counted yet. */
static inline void fzn_round_parts_begin(fzn_round_parts_t *p)
{
	memset(p, 0, sizeof(*p));
}

/* A STEP BEGUN at `began`, `in_turn` the time waited in turn so far: the
 * wait since the last step's end is the last step's. */
static inline void fzn_round_parts_step(fzn_round_parts_t *p, int step, uint64_t began, uint64_t in_turn)
{
	if (fzn_round_parts_counted(p->step) && began >= p->step_ended)
		p->waited[p->step] += began - p->step_ended;
	p->step = step;
	p->in_turn_at = in_turn;
}

/* WORK DONE IN A STEP'S WAIT, `ms` of it: its own time, not its wait. Never
 * more than the wait it is taken from. */
static inline void fzn_round_parts_own_in_wait(fzn_round_parts_t *p, int step, uint64_t ms)
{
	if (!fzn_round_parts_counted(step))
		return;
	if (ms > p->waited[step])
		ms = p->waited[step];
	p->waited[step] -= ms;
	p->own[step] += ms;
}

/* A STEP DONE at `now`, begun at `began`, `in_turn` the time waited in turn so
 * far: its peers waited for in turn within it are its wait, the rest its own. */
static inline void fzn_round_parts_step_done(fzn_round_parts_t *p, int step, uint64_t began, uint64_t now,
                                             uint64_t in_turn)
{
	uint64_t waited = in_turn - p->in_turn_at;
	const uint64_t took = now >= began ? now - began : 0u;

	if (waited > took)
		waited = took;
	if (fzn_round_parts_counted(step)) {
		p->own[step] += took - waited;
		p->waited[step] += waited;
	}
	p->in_turn_at = in_turn;
	p->step_ended = now;
}

#endif
