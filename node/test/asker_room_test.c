/* HOW MUCH A STRANGER IS ANSWERED, sec 2283. */
#include "../asker_room.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                  \
	do {                                                                               \
		checks++;                                                                  \
		if (!(cond)) {                                                             \
			failures++;                                                        \
			fprintf(stderr, "  FAIL asker_room_test.c:%d: %s\n", __LINE__, what); \
		}                                                                          \
	} while (0)

static const uint8_t *who(unsigned n)
{
	static uint8_t key[32];

	memset(key, 0, sizeof(key));
	key[0] = (uint8_t)(n + 1u);
	key[1] = (uint8_t)((n + 1u) >> 8);
	return key;
}

int main(void)
{
	fzn_asker_room_t r = { .burst = 1000u, .a_second = 100u };
	unsigned i;

	CHECK(fzn_asker_room_has(&r, who(0), 5000u) && !fzn_asker_room_any(&r, 5000u), "one never answered had no room");
	CHECK(fzn_asker_room_took(&r, who(0), 600u, 5000u) && fzn_asker_room_has(&r, who(0), 5000u), "600 of 1000 left no room");
	CHECK(!fzn_asker_room_any(&r, 5000u), "nobody was short of room, and it says so");
	CHECK(fzn_asker_room_took(&r, who(0), 600u, 5000u) && !fzn_asker_room_has(&r, who(0), 5000u), "1200 of 1000 left room");
	CHECK(fzn_asker_room_any(&r, 5000u), "one short of room was not said");
	CHECK(fzn_asker_room_has(&r, who(1), 5000u), "another person paid for it");
	/* 200 OVER, at 100 a second. */
	CHECK(!fzn_asker_room_has(&r, who(0), 6990u), "it was made up in less than two seconds");
	CHECK(fzn_asker_room_has(&r, who(0), 7010u) && !fzn_asker_room_any(&r, 7010u), "it was not made up in two seconds");
	/* WHAT WAS LEFT IS CARRIED, not begun again. */
	CHECK(fzn_asker_room_took(&r, who(0), 100u, 7010u) && !fzn_asker_room_has(&r, who(0), 7010u), "what was not made up was forgiven by the next answer");
	/* A CLOCK THAT WENT BACK makes up nothing and breaks nothing. */
	CHECK(!fzn_asker_room_has(&r, who(0), 10u), "a clock put back gave room");
	/* AS MANY AS THERE ARE, and a row whole again used again. */
	for (i = 0; i < 100u; i++)
		CHECK(fzn_asker_room_took(&r, who(i), 2000u, 20000u), "no row for one of a hundred");
	for (i = 0; i < 100u; i++)
		CHECK(!fzn_asker_room_has(&r, who(i), 20000u), "one of a hundred was not counted");
	CHECK(r.n == 100u, "a hundred people took another number of rows");
	CHECK(fzn_asker_room_took(&r, who(500u), 10u, 90000u) && r.n == 100u, "a row whole again was not used again");
	CHECK(fzn_asker_room_has(&r, who(500u), 90000u), "and it began with what the one before had taken");
	CHECK(fzn_asker_room_took(&r, who(500u), UINT64_MAX, 90000u) && !fzn_asker_room_has(&r, who(500u), 91000u), "a count past the end went round");
	CHECK(fzn_asker_room_has(&r, who(500u), UINT64_MAX), "a time far on went round");
	fzn_asker_room_free(&r);
	CHECK(!r.n && fzn_asker_room_has(&r, who(3), 1u), "freed, it holds somebody");

	printf("asker_room_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
