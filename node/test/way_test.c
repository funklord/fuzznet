/* Which way a call goes by what it loses, sec 1880. */
#include "../way.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                          \
	do {                                                                       \
		checks++;                                                          \
		if (!(cond)) {                                                     \
			failures++;                                                \
			fprintf(stderr, "  FAIL way_test.c:%d: %s\n", __LINE__, what); \
		}                                                                  \
	} while (0)

static fzn_way_t w;
static fzn_way_count_t n;
static uint64_t now;

/* `seconds` of a call at fifty frames a second, `here` and `there` percent of them lost: the
 * first thing it is told to do, or to stay. */
static fzn_way_do_t goes(unsigned seconds, int relayed, unsigned here, unsigned there)
{
	unsigned i;

	for (i = 0; i < 2u * seconds; i++) {
		fzn_way_do_t d;

		now += 500u;
		n.here_lost += here / 4u;
		n.here_received += 25u - here / 4u;
		n.there_lost += there / 4u;
		n.there_received += 25u - there / 4u;
		if ((d = fzn_way_look(&w, now, relayed, &n)) != FZN_WAY_STAY)
			return d;
	}
	return FZN_WAY_STAY;
}

static void begins(void)
{
	memset(&w, 0, sizeof(w));
	memset(&n, 0, sizeof(n));
	now = 1000000u;
}

int main(void)
{
	uint64_t at;

	begins();
	CHECK(goes(60, 0, 0, 4) == FZN_WAY_STAY, "a good way is left");
	at = now;
	CHECK(goes(60, 0, 0, 20) == FZN_WAY_TRY_RELAY && now - at >= 10000u && now - at <= 15500u, "what the other end loses is not looked at, or at once");
	CHECK(goes(1, 1, 0, 0) == FZN_WAY_STAY && goes(20, 1, 0, 4) == FZN_WAY_KEEP_RELAY, "a relay that loses little is not kept");
	CHECK(goes(120, 1, 40, 40) == FZN_WAY_STAY, "kept, it is left again without a way to go");
	/* THE DIRECT WAY BACK, as bad as it was. */
	at = now;
	CHECK(goes(30, 0, 20, 0) == FZN_WAY_TRY_RELAY && now - at < 11000u, "as bad again, the direct way has its ten seconds over");

	/* NO BETTER BY THE RELAY, and not tried again for a while. */
	begins();
	CHECK(goes(30, 0, 20, 20) == FZN_WAY_TRY_RELAY && goes(20, 1, 0, 12) == FZN_WAY_GO_DIRECT, "a relay not much better is kept");
	at = now;
	CHECK(goes(600, 0, 20, 20) == FZN_WAY_TRY_RELAY && now - at >= FZN_WAY_AGAIN_MS, "it swings to and fro");
	/* NO RELAY THERE IS. */
	at = now;
	CHECK(goes(30, 0, 20, 20) == FZN_WAY_TRY_RELAY && goes(30, 0, 20, 20) == FZN_WAY_TRY_RELAY && goes(30, 0, 20, 20) == FZN_WAY_GO_DIRECT
	              && now - at >= 3u * FZN_WAY_ANSWER_MS && now - at < 13000u,
	      "a relay is asked once, or for ever");
	/* THE RELAY WENT while it was tried: the direct way it is. */
	begins();
	CHECK(goes(30, 0, 20, 0) == FZN_WAY_TRY_RELAY && goes(2, 1, 0, 0) == FZN_WAY_STAY && goes(8, 0, 0, 0) == FZN_WAY_STAY, "a try cut short is judged");

	/* TOO FEW TO JUDGE BY: two people with nothing to say, and one frame in three lost. */
	begins();
	{
		unsigned i;
		int told = 0;

		for (i = 0; i < 100u; i++) {
			now += 1000u;
			n.here_received += 2u;
			n.here_lost += 1u;
			told |= fzn_way_look(&w, now, 0, &n) != FZN_WAY_STAY;
		}
		CHECK(!told, "three frames a second are judged by");
	}
	/* ONE BURST is no reason. */
	begins();
	CHECK(goes(5, 0, 40, 0) == FZN_WAY_STAY && goes(60, 0, 0, 0) == FZN_WAY_STAY, "one bad look moves it");
	/* A COUNT GOING BACK, one late and no longer lost. */
	n.here_lost = 0;
	CHECK(goes(20, 0, 0, 0) == FZN_WAY_STAY, "a count gone back is a great loss");
	printf("way_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
