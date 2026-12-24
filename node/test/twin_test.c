/* twin_test -- two hosts running as one, sec 1967: a restore's own fork,
 * met once and mended, is not judged; two lines both written to, met minutes
 * apart, are, until nothing is met of them for the hold; a fork followed is
 * forgotten; and many keys grow the table. */
#include "../twin.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                  \
	do {                                                                               \
		checks++;                                                                  \
		if (!(cond)) {                                                             \
			failures++;                                                        \
			fprintf(stderr, "  FAIL twin_test.c:%d: %s\n", __LINE__, what);    \
		}                                                                          \
	} while (0)

#define APART 180000u
#define HOLD 1800000u

int main(void)
{
	fzn_twin_t t;
	uint8_t key[FZN_PUBKEY_LEN], other[FZN_PUBKEY_LEN], line[FZN_RECORD_ID_LEN], later[FZN_RECORD_ID_LEN];
	size_t i;
	int all = 1;

	memset(&t, 0, sizeof(t));
	memset(key, 0x11, sizeof(key));
	memset(other, 0x22, sizeof(other));
	memset(line, 0x33, sizeof(line));
	memset(later, 0x44, sizeof(later));

	/* A RESTORE'S FORK: met and met again at once, its line moving, and then
	 * over. Never judged. */
	CHECK(fzn_twin_met(&t, key, line, 1000u) && t.used == 1u, "a fork met is not noted");
	CHECK(fzn_twin_met(&t, key, later, 5000u) && t.used == 1u, "a key met again is noted twice");
	CHECK(!fzn_twin_judged(&t, 0, 6000u, APART, HOLD), "a line moving within the mending is judged two hosts");
	fzn_twin_over(&t, key);
	CHECK(t.used == 0u, "a fork followed is still held");

	/* THE SAME LINE MET FOR AN HOUR: a stale copy, nobody writing to it. */
	CHECK(fzn_twin_met(&t, key, line, 1000u), "a fork met is not noted");
	CHECK(fzn_twin_met(&t, key, line, 1000u + 3600000u)
	              && !fzn_twin_judged(&t, 0, 1000u + 3600000u, APART, HOLD),
	      "a line that never moves is judged two hosts");

	/* TWO LINES WRITTEN TO: moved on, minutes after it was first met. */
	CHECK(fzn_twin_met(&t, other, line, 10000u), "a second key is not noted");
	CHECK(t.used == 2u, "a second key took the first's row");
	CHECK(fzn_twin_met(&t, other, later, 10000u + APART) && fzn_twin_judged(&t, 1, 10000u + APART, APART, HOLD),
	      "a line written to minutes later is not judged two hosts");
	CHECK(fzn_twin_judged(&t, 1, 10000u + APART + HOLD - 1u, APART, HOLD), "judged, it is let go before the hold");
	CHECK(!fzn_twin_judged(&t, 1, 10000u + APART + HOLD, APART, HOLD), "nothing met for the hold, it is still judged");
	CHECK(!fzn_twin_judged(&t, 2, 10000u + APART, APART, HOLD), "a row past the table is judged");
	fzn_twin_forget(&t, 10000u + APART + HOLD, HOLD);
	CHECK(t.used == 1u && !memcmp(t.rows[0].key, key, sizeof(key)), "the hold forgot the wrong row, or none");
	fzn_twin_forget(&t, 1000u + 3600000u + HOLD, HOLD);
	CHECK(t.used == 0u, "a row past its hold is kept");

	/* MANY KEYS, grown and none lost. */
	for (i = 0; i < 100u; i++) {
		key[0] = (uint8_t)i;
		all &= fzn_twin_met(&t, key, line, 1u);
	}
	CHECK(all && t.used == 100u, "a table of many keys did not grow");
	CHECK(!fzn_twin_met(NULL, key, line, 1u) && !fzn_twin_met(&t, NULL, line, 1u), "nothing is noted as a fork");
	fzn_twin_free(&t);
	CHECK(!t.rows && !t.used, "a table let go holds rows");
	printf("twin_test: %d checks, %d failure(s)\n", checks, failures);
	return failures != 0;
}
