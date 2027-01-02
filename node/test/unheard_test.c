/* node unheard_test -- what a host has not heard yet, sec 2331: noted in the state's core and
 * read again by the next run, over by another device of the person's that answered the whole of
 * it after the journal was level, and by nobody else's silence but for one put back. */
#define _POSIX_C_SOURCE 200809L

#include "../unheard.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int checks, failures;

#define CHECK(cond, what)                                                                  \
	do {                                                                               \
		checks++;                                                                  \
		if (!(cond)) {                                                             \
			failures++;                                                        \
			fprintf(stderr, "  FAIL unheard_test.c:%d: %s\n", __LINE__, what); \
		}                                                                          \
	} while (0)

static char core[] = "/tmp/fzn-unheard.XXXXXX", file[64];

static fzn_node_unheard_t begun(int restored)
{
	fzn_node_unheard_t u;
	int noted = 0;

	fzn_node_unheard_begin(&u, core, restored, &noted);
	CHECK(noted, "what was not heard could not be noted");
	return u;
}

/* A ROUND: its journal, and its contact pass. */
static int late = 1;

static int round_of(fzn_node_unheard_t *u, int answered, size_t lacked, int catching_up, size_t heard, size_t unheard)
{
	fzn_node_unheard_pulled(u, answered, lacked);
	fzn_node_unheard_round(u, catching_up);
	return fzn_node_unheard_settled(u, core, FZN_NODE_UNHEARD_OTHERS_THERE, heard, unheard, late);
}

static void test_joined(void)
{
	fzn_node_unheard_t u = begun(0);

	CHECK(u.why == FZN_NODE_UNHEARD_NONE && !round_of(&u, 1, 0u, 0, 1u, 0u), "a host nothing was noted of waits, or ends a wait");
	CHECK(!fzn_node_unheard_mark(core, FZN_NODE_UNHEARD_NONE) && access(file, F_OK) != 0, "nothing to hear was noted");
	CHECK(fzn_node_unheard_mark(core, FZN_NODE_UNHEARD_JOINED), "a join was not noted");
	u = begun(0);
	CHECK(u.why == FZN_NODE_UNHEARD_JOINED, "a join was forgotten by the start after it");
	CHECK(!round_of(&u, 0, 0u, 0, 0u, 0u), "a joined host with nobody answering takes it that nobody was taken back");
	CHECK(!round_of(&u, 1, 40u, 0, 1u, 0u), "what came with a pull that brought much was taken for all of it");
	CHECK(begun(0).why == FZN_NODE_UNHEARD_JOINED, "a start midway forgot the wait");
	CHECK(!round_of(&u, 1, 3u, 0, 0u, 1u), "another that has yet to hear itself ended the wait");
	CHECK(round_of(&u, 1, 3u, 0, 1u, 0u) && u.why == FZN_NODE_UNHEARD_NONE && access(file, F_OK) != 0,
	      "another device told of all it knows, and the wait goes on, or is noted still");
	CHECK(!round_of(&u, 1, 0u, 0, 1u, 0u) && begun(0).why == FZN_NODE_UNHEARD_NONE, "the wait ended twice, or came back");

	/* LEVEL ONLY WHILE THE PASS RAN: what it was answered may be older. */
	(void)fzn_node_unheard_mark(core, FZN_NODE_UNHEARD_JOINED);
	u = begun(0);
	fzn_node_unheard_round(&u, 0);
	fzn_node_unheard_pulled(&u, 1, 0u);
	CHECK(!fzn_node_unheard_settled(&u, core, FZN_NODE_UNHEARD_OTHERS_THERE, 1u, 0u, 0), "a pass begun before the journal was level ended the wait");
	CHECK(!fzn_node_unheard_settled(&u, core, FZN_NODE_UNHEARD_OTHERS_UNKNOWN, 0u, 0u, 1) && begun(0).why == FZN_NODE_UNHEARD_JOINED,
	      "a joined host that has not been brought the one it joined takes it that there is none");
	CHECK(fzn_node_unheard_settled(&u, core, FZN_NODE_UNHEARD_OTHERS_OUT, 0u, 0u, 1), "a host whose every other device was taken out waits for one");
}

static void test_put_back(void)
{
	fzn_node_unheard_t u = begun(1);

	CHECK(u.why == FZN_NODE_UNHEARD_RESTORED && begun(0).why == FZN_NODE_UNHEARD_RESTORED,
	      "a host put back does not wait, or its next start does not");
	CHECK(!round_of(&u, 0, 0u, 1, 0u, 0u) && !fzn_node_unheard_settled(&u, core, FZN_NODE_UNHEARD_OTHERS_UNKNOWN, 0u, 0u, 1),
	      "a host put back ended its wait while it catches up");
	CHECK(round_of(&u, 0, 0u, 0, 0u, 0u), "a host put back whose others are gone waits for good");

	u = begun(1);
	fzn_node_unheard_round(&u, 0);
	CHECK(fzn_node_unheard_settled(&u, core, FZN_NODE_UNHEARD_OTHERS_UNKNOWN, 0u, 0u, 1), "a host put back that never had another waits for one");

	u = begun(1);
	CHECK(!round_of(&u, 1, 5u, 1, 0u, 1u) && !round_of(&u, 1, 0u, 0, 0u, 0u),
	      "a host put back did not wait for another that is there");
	CHECK(round_of(&u, 1, 0u, 0, 0u, 1u), "two put back together wait for each other");
	u = begun(1);
	CHECK(round_of(&u, 1, 0u, 0, 1u, 0u), "a host put back heard from another, and waits on");

	/* THE ONE DEVICE THE BACKUP KNOWS may be the one stolen since, and answers first. */
	u = begun(1);
	late = 0;
	CHECK(!u.told && !round_of(&u, 1, 0u, 0, 1u, 0u) && u.told && u.why == FZN_NODE_UNHEARD_RESTORED,
	      "a host put back ended its wait by the first to answer, or serves no contact after it");
	late = 1;
	CHECK(round_of(&u, 0, 0u, 0, 1u, 0u) && u.why == FZN_NODE_UNHEARD_NONE, "a host put back waits past the two rounds");

	/* CUT SHORT by a stop, or of a word nobody wrote: the one that waits longer. */
	(void)fzn_node_unheard_mark(core, FZN_NODE_UNHEARD_RESTORED);
	CHECK(truncate(file, 0) == 0 && begun(0).why == FZN_NODE_UNHEARD_JOINED, "a note cut short is no note");
	(void)unlink(file);
	CHECK(!fzn_node_unheard_mark("/nonexistent/fzn", FZN_NODE_UNHEARD_JOINED) && !fzn_node_unheard_mark(NULL, FZN_NODE_UNHEARD_JOINED),
	      "a note that could not be written was said to be");
}

int main(void)
{
	if (!mkdtemp(core)) {
		fprintf(stderr, "node unheard_test: no scratch directory\n");
		return 1;
	}
	(void)snprintf(file, sizeof(file), "%s/" FZN_NODE_UNHEARD_FILE, core);
	test_joined();
	test_put_back();
	CHECK(rmdir(core) == 0, "something was left in the core directory");
	if (failures) {
		fprintf(stderr, "node unheard_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("node unheard_test: all %d checks passed\n", checks);
	return 0;
}
