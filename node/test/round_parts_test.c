/* round_parts_test -- a round's parts summed, sec 2108 and 2118: a step's own work,
 * its peers waited for in turn inside it, and the wait between it and the next. */
#include "../round_parts.h"

#include <stdio.h>

static int checks, failures;

#define CHECK(cond, what)                                                                      \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL round_parts_test.c:%d: %s\n", __LINE__, what); \
		}                                                                              \
	} while (0)

enum { JOURNAL = 2, RECONCILE = 4, GRANTS = 7, END = 23 };

int main(void)
{
	fzn_round_parts_t p;
	uint64_t in_turn = 5000u, total = 0;
	unsigned i;

	/* A STEP THAT ASKS ITS PEERS IN TURN: 1200 ms, of it 1000 waited on three peers
	 * one after another -- its wait, and 200 ms its own (the grants' push, sec 2116). */
	fzn_round_parts_begin(&p);
	fzn_round_parts_step(&p, GRANTS, 100000u, in_turn);
	in_turn += 400u + 500u + 100u;
	fzn_round_parts_step_done(&p, GRANTS, 100000u, 101200u, in_turn);
	CHECK(p.own[GRANTS] == 200u && p.waited[GRANTS] == 1000u, "a step's waits in turn read as its own work");

	/* THE WAIT TO THE NEXT STEP is the step's too, and the next starts clean. */
	fzn_round_parts_step(&p, END, 101500u, in_turn);
	CHECK(p.waited[GRANTS] == 1300u && p.own[GRANTS] == 200u, "the wait after a step is not the step's");
	fzn_round_parts_step_done(&p, END, 101500u, 101520u, in_turn);
	CHECK(p.own[END] == 20u && p.waited[END] == 0u, "one step's waits in turn counted again for the next");

	/* A WAIT IN TURN BETWEEN STEPS -- the loop's, not a step's -- is not the next step's. */
	fzn_round_parts_begin(&p);
	fzn_round_parts_step(&p, JOURNAL, 0u, in_turn);
	fzn_round_parts_step_done(&p, JOURNAL, 0u, 300u, in_turn);
	in_turn += 250u;
	fzn_round_parts_step(&p, RECONCILE, 600u, in_turn);
	fzn_round_parts_step_done(&p, RECONCILE, 600u, 700u, in_turn);
	CHECK(p.own[RECONCILE] == 100u && p.waited[RECONCILE] == 0u && p.waited[JOURNAL] == 300u,
	      "a wait in turn outside a step was put in the next one");

	/* NEVER MORE WAITED THAN THE STEP TOOK: a total read late is cut to the step. */
	fzn_round_parts_begin(&p);
	fzn_round_parts_step(&p, JOURNAL, 0u, in_turn);
	in_turn += 900u;
	fzn_round_parts_step_done(&p, JOURNAL, 0u, 600u, in_turn);
	CHECK(p.own[JOURNAL] == 0u && p.waited[JOURNAL] == 600u, "a step waited longer than it took");

	/* WORK IN A STEP'S WAIT, sec 2116: moved to its own, and no more than the wait. */
	fzn_round_parts_begin(&p);
	fzn_round_parts_step(&p, RECONCILE, 0u, in_turn);
	fzn_round_parts_step_done(&p, RECONCILE, 0u, 50u, in_turn);
	fzn_round_parts_step(&p, RECONCILE + 1, 2050u, in_turn);
	fzn_round_parts_own_in_wait(&p, RECONCILE, 300u);
	CHECK(p.own[RECONCILE] == 350u && p.waited[RECONCILE] == 1700u, "a step's own work in its wait not moved");
	fzn_round_parts_own_in_wait(&p, RECONCILE, 5000u);
	CHECK(p.own[RECONCILE] == 2050u && p.waited[RECONCILE] == 0u, "more moved from a wait than it held");

	/* EVERY PART TOGETHER IS THE ROUND: begun at 0, its last step over at 9000. */
	fzn_round_parts_begin(&p);
	for (i = 1; i < 10u; i++) {
		const uint64_t began = (i - 1u) * 1000u + 100u;

		fzn_round_parts_step(&p, (int)i, began, in_turn);
		in_turn += i * 50u;
		fzn_round_parts_step_done(&p, (int)i, began, began + 600u, in_turn);
	}
	for (i = 0; i < FZN_ROUND_PARTS_STEPS; i++)
		total += p.own[i] + p.waited[i];
	CHECK(total == 8000u + 600u, "a round's parts do not add up to its time from its first step's start");

	/* NO STEP, OR ONE PAST THE TABLE, counted nowhere. */
	fzn_round_parts_begin(&p);
	fzn_round_parts_step(&p, 0, 0u, in_turn);
	fzn_round_parts_step_done(&p, 0, 0u, 100u, in_turn);
	fzn_round_parts_step(&p, (int)FZN_ROUND_PARTS_STEPS, 100u, in_turn);
	fzn_round_parts_step_done(&p, (int)FZN_ROUND_PARTS_STEPS, 100u, 200u, in_turn);
	fzn_round_parts_own_in_wait(&p, (int)FZN_ROUND_PARTS_STEPS, 10u);
	for (i = 0, total = 0; i < FZN_ROUND_PARTS_STEPS; i++)
		total += p.own[i] + p.waited[i];
	CHECK(total == 0u, "a step with no place was counted");

	printf("round_parts_test: %d checks, %d failure(s)\n", checks, failures);
	return failures != 0;
}
