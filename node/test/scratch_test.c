/* scratch_test -- scratch tables given back when idle, sec 1828: allocated at
 * first use, kept while used, freed by a sweep once idle with the pointer and
 * its row count set back to none, and allocated again at the next use.
 *
 * No files, no forks, fixed loops; the one wait is 20 ms.
 */
#define _POSIX_C_SOURCE 200809L
#include "../scratch.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int checks, failures;

#define CHECK(cond, what)                                                                  \
	do {                                                                               \
		checks++;                                                                  \
		if (!(cond)) {                                                             \
			failures++;                                                        \
			fprintf(stderr, "  FAIL scratch_test.c:%d: %s\n", __LINE__, what); \
		}                                                                          \
	} while (0)

int main(void)
{
	static char *room, *other;
	static int *grown;
	static size_t grown_rows;
	const struct timespec wait = {0, 20 * 1000000L};
	char *first;

	CHECK(fzn_scratch_held() == 0u && fzn_scratch_sweep(0u) == 0u, "a table was held before any use");
	first = fzn_scratch((void **)&room, 4096u);
	CHECK(first && room == first && first[0] == 0 && first[4095] == 0, "a first use did not allocate it zeroed");
	CHECK(fzn_scratch((void **)&room, 4096u) == first, "a second use did not find the same table");
	CHECK(fzn_scratch((void **)&other, 100u) != NULL && fzn_scratch_held() == 2u, "two tables were not both held");

	/* A TABLE ITS CALLER GROWS: marked, and its rows set to none when freed. */
	grown = malloc(10u * sizeof(*grown));
	grown_rows = 10u;
	fzn_scratch_used((void **)&grown, &grown_rows);
	CHECK(fzn_scratch_held() == 3u, "a grown table was not held");

	/* IN USE, KEPT: a sweep for an hour's idleness frees nothing. */
	CHECK(fzn_scratch_sweep(3600000u) == 0u && room == first && grown && grown_rows == 10u,
	      "a table in use was freed");

	/* IDLE, GIVEN BACK -- all but the one used since. */
	nanosleep(&wait, NULL);
	(void)fzn_scratch((void **)&other, 100u);
	CHECK(fzn_scratch_sweep(10u) == 4096u && !room && !grown && grown_rows == 0u && other
	              && fzn_scratch_held() == 1u,
	      "idle tables were not given back with their rows, or a used one was");

	/* USED AGAIN, ALLOCATED AGAIN. */
	CHECK(fzn_scratch((void **)&room, 4096u) != NULL && room && fzn_scratch_held() == 2u,
	      "a freed table did not come back at its next use");
	CHECK(fzn_scratch_sweep(0u) == 4096u + 100u && !room && !other && fzn_scratch_held() == 0u,
	      "a sweep of no idleness did not free everything");

	if (failures) {
		fprintf(stderr, "scratch_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("scratch_test: all %d checks passed\n", checks);
	return 0;
}
