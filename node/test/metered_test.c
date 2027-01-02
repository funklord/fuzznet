/* Whose word a connection's being metered is, and what waits for it, project.md
 * sec 2400: a person's over a program's over the system's, nobody's for one
 * that is not, and the two lists of hosts. Exit 0 only if every check passes. */

#include "../metered.h"

#include <stdio.h>
#include <string.h>

static int checks, failed;

#define CHECK(ok, why) \
	do { \
		checks++; \
		if (!(ok)) { \
			failed++; \
			fprintf(stderr, "  FAIL metered_test.c:%d: %s\n", __LINE__, why); \
		} \
	} while (0)

static void test_whose_word(void)
{
	fzn_metered_t m = { 0 };
	fzn_metered_why_t why = FZN_METERED_BY_CHOICE;

	CHECK(!fzn_metered_by(&m, &why) && why == FZN_METERED_BY_NOBODY, "nobody's word was taken for a metered connection");
	m.system = FZN_METERED_PAID;
	CHECK(fzn_metered_by(&m, &why) && why == FZN_METERED_BY_SYSTEM, "the system's word was not taken");
	m.program = FZN_METERED_FREE;
	CHECK(!fzn_metered_by(&m, &why) && why == FZN_METERED_BY_PROGRAM, "a program's word did not go before the system's");
	m.chosen = FZN_METERED_PAID;
	CHECK(fzn_metered_by(&m, &why) && why == FZN_METERED_BY_CHOICE, "a person's choice did not go before both");
	m.chosen = FZN_METERED_FREE;
	m.program = FZN_METERED_PAID;
	CHECK(!fzn_metered_by(&m, NULL), "a person's never was passed over");
	CHECK(!fzn_metered_by(NULL, &why) && why == FZN_METERED_BY_NOBODY, "nothing was taken for a word");
}

static void test_what_waits(void)
{
	fzn_metered_t m = { 0 };

	CHECK(!fzn_metered_judge(&m, 5u) && m.since_ms == 5u, "the first judging was called a change, or was not dated");
	CHECK(!fzn_metered_waits(&m, 1u << 30, 100u, 0), "a file waits for a connection that is not metered");
	m.system = FZN_METERED_PAID;
	CHECK(fzn_metered_judge(&m, 9u) && m.since_ms == 9u && !fzn_metered_judge(&m, 10u) && m.since_ms == 9u,
	      "a change was not said once, when it was");
	CHECK(fzn_metered_waits(&m, 101u, 100u, 0) && !fzn_metered_waits(&m, 100u, 100u, 0),
	      "the size that waits is not the one over the limit");
	CHECK(!fzn_metered_waits(&m, 101u, 100u, 1), "what a person asked for waits");
	CHECK(fzn_metered_waits(&m, 1u, 0u, 0) && !fzn_metered_waits(&m, 0u, 0u, 0), "a limit of nothing is not one of nothing");
	m.now = 1;
	CHECK(!fzn_metered_judge(&m, 11u) && !fzn_metered_holding(&m) && !fzn_metered_waits(&m, 101u, 100u, 0),
	      "a person's choice not to wait was not one");
	m.system = FZN_METERED_FREE;
	CHECK(fzn_metered_judge(&m, 12u) && !m.now, "the choice outlived the connection it was made about");
	m.system = FZN_METERED_PAID;
	CHECK(fzn_metered_judge(&m, 13u) && fzn_metered_holding(&m), "the next metered connection does not hold");
}

static void test_the_hosts(void)
{
	fzn_metered_hosts_t h = { 0 };
	uint8_t key[FZN_PUBKEY_LEN];
	size_t i;

	memset(key, 0, sizeof(key));
	for (i = 0; i < 9u; i++) {
		key[0] = (uint8_t)i;
		CHECK(fzn_metered_hosts_note(&h, key, 100u + i) == 1, "a host was not noted");
	}
	CHECK(h.count == 9u && fzn_metered_hosts_note(&h, key, 200u) == 0 && h.count == 9u, "one noted twice is two");
	CHECK(fzn_metered_hosts_of(&h, key) && fzn_metered_hosts_of(&h, key)->at_ms == 200u, "its later time was not kept");
	CHECK(fzn_metered_hosts_expire(&h, 99u) == 0 && fzn_metered_hosts_expire(&h, 107u) == 8u && h.count == 1u
	              && fzn_metered_hosts_of(&h, key),
	      "not those whose time is over were forgotten, and those alone");
	key[0] = 3u;
	CHECK(!fzn_metered_hosts_of(&h, key) && !fzn_metered_hosts_forget(&h, key), "a host forgotten is still there");
	key[0] = 8u;
	CHECK(fzn_metered_hosts_forget(&h, key) && !h.count, "a host was not forgotten");
	fzn_metered_hosts_free(&h);
	CHECK(!h.rows && !h.room, "the list was not let go");
}

int main(void)
{
	test_whose_word();
	test_what_waits();
	test_the_hosts();
	printf("metered_test: %d check(s), %d failed\n", checks, failed);
	return failed ? 1 : 0;
}
