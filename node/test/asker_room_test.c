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

static int toy_hash(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
	uint64_t h = 14695981039346656037u;
	size_t i;

	(void)ctx;
	for (i = 0; i < in_len; i++)
		h = (h ^ in[i]) * 1099511628211u;
	for (i = 0; i < out_len; i++) {
		h = (h ^ (i + 1u)) * 1099511628211u;
		out[i] = (uint8_t)(h >> 32);
	}
	return 1;
}

/* WHERE SOMEBODY IS, sec 2316: shown by giving back what was sent there. */
static void proofs(void)
{
	static const fzn_hash_ops_t hash = { toy_hash, NULL };
	fzn_asker_proofs_t p = { .hash = &hash, .key = { 7u } }, other = { .hash = &hash, .key = { 8u } };
	uint8_t c[FZN_ASKER_COOKIE_LEN], d[FZN_ASKER_COOKIE_LEN];
	const uint8_t none[FZN_ASKER_COOKIE_LEN] = { 0 };
	const uint64_t t = 100u * 600000u + 5u;
	char where[8] = "a:0";
	unsigned i;

	fzn_asker_cookie(&p, who(1), "a:1", 3u, t, c);
	CHECK(!fzn_asker_proved(&p, who(1), "a:1", 3u, t), "proved with nothing given back");
	CHECK(!fzn_asker_cookie_back(&p, who(1), "a:1", 3u, t, none), "zeros, as an older program sends, prove an address");
	CHECK(!fzn_asker_cookie_back(&p, who(1), "a:2", 3u, t, c), "what was sent to one address proves another");
	CHECK(!fzn_asker_cookie_back(&p, who(2), "a:1", 3u, t, c), "what was sent to one person proves another there");
	CHECK(!fzn_asker_cookie_back(&other, who(1), "a:1", 3u, t, c), "what one run sent proves something to another");
	CHECK(fzn_asker_cookie_back(&p, who(1), "a:1", 3u, t + 900u, c), "what was sent there proves nothing");
	CHECK(fzn_asker_proved(&p, who(1), "a:1", 3u, t + 900u) && !fzn_asker_proved(&p, who(1), "a:2", 3u, t + 900u)
	              && !fzn_asker_proved(&p, who(2), "a:1", 3u, t + 900u),
	      "it proves another person or address, or not its own");
	CHECK(fzn_asker_proved(&p, who(1), "a:1", 3u, t + 15899u) && !fzn_asker_proved(&p, who(1), "a:1", 3u, t + 15900u),
	      "it holds for another time than it says");
	CHECK(fzn_asker_cookie_back(&p, who(1), "a:1", 3u, t + 600000u, c), "one of the ten minutes before is refused");
	CHECK(!fzn_asker_cookie_back(&p, who(1), "a:1", 3u, t + 1200000u, c), "one is good for ever");
	fzn_asker_cookie(&p, who(1), "a:1", 3u, t + 600000u, d);
	CHECK(memcmp(c, d, sizeof(c)) != 0, "the same bytes are sent at every time");
	/* AS MANY AS THERE ARE, and a row of one gone used again. */
	for (i = 0; i < 50u; i++) {
		where[2] = (char)('0' + i);
		fzn_asker_cookie(&p, who(3), where, 3u, t, c);
		CHECK(fzn_asker_cookie_back(&p, who(3), where, 3u, t, c), "one of fifty addresses would not be proved");
	}
	where[2] = '0';
	CHECK(fzn_asker_proved(&p, who(3), where, 3u, t), "the first of fifty addresses was forgotten");
	i = (unsigned)p.n;
	fzn_asker_cookie(&p, who(4), "b", 1u, t + 60000u, c);
	CHECK(fzn_asker_cookie_back(&p, who(4), "b", 1u, t + 60000u, c) && p.n == i, "a row nobody needs was not used again");
	p.hash = NULL;
	fzn_asker_cookie(&p, who(4), "b", 1u, t, c);
	CHECK(memcmp(c, none, sizeof(c)) == 0 && !fzn_asker_cookie_back(&p, who(4), "b", 1u, t, c), "without a hash something is proved");
	fzn_asker_proofs_free(&p);
	CHECK(!p.n && !p.row, "freed, it holds something");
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

	proofs();

	printf("asker_room_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
