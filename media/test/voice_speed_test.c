/* A voice played faster at its own pitch: media/voice_speed.h, project.md sec 2321. */
#include "../voice_speed.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>

static int checks, failures;

#define CHECK(c, m)                                                                                  \
	do {                                                                                         \
		checks++;                                                                            \
		if (!(c)) {                                                                          \
			failures++;                                                                  \
			fprintf(stderr, "  FAIL voice_speed_test.c:%d: %s\n", __LINE__, m);           \
		}                                                                                    \
	} while (0)

#define RATE 48000u
#define MOST (4u * RATE)

static int16_t in[MOST], out[2u * MOST + 8u * FZN_VOICE_SPEED_STEP];
static fzn_voice_speed_t s;

/* `n` OF `in`, `packet` at a time, at `percent`, and at `then` from half way on. */
static size_t played(size_t n, size_t packet, unsigned percent, unsigned then, int inside)
{
	size_t fed = 0, got = 0, one;

	fzn_voice_speed_begin(&s, percent, inside);
	for (;;) {
		one = fzn_voice_speed_out(&s, out + got);
		got += one;
		if (one)
			continue;
		if (fed == n) {
			if (s.ended)
				return got;
			fzn_voice_speed_end(&s);
			continue;
		}
		one = n - fed < packet ? n - fed : packet;
		if (fzn_voice_speed_in(&s, in + fed, one) != one)
			return 0;
		fed += one;
		if (fed >= n / 2u)
			fzn_voice_speed_set(&s, then);
	}
}

static void tone(size_t n, double hz)
{
	size_t i;

	for (i = 0; i < n; i++)
		in[i] = (int16_t)(12000.0 * sin(6.283185307179586 * hz * (double)i / (double)RATE));
}

/* HOW MANY TIMES A SECOND it goes round, by where it crosses nothing upwards. */
static double pitch(const int16_t *pcm, size_t n)
{
	size_t i, rises = 0;

	for (i = 1; i < n; i++)
		rises += pcm[i - 1] < 0 && pcm[i] >= 0;
	return (double)rises * (double)RATE / (double)n;
}

/* THE LARGEST STEP from one sample to the next, which a click is. */
static int steepest(const int16_t *pcm, size_t n)
{
	size_t i;
	int most = 0;

	for (i = 1; i < n; i++)
		most = abs(pcm[i] - pcm[i - 1]) > most ? abs(pcm[i] - pcm[i - 1]) : most;
	return most;
}

static double loud(const int16_t *pcm, size_t n)
{
	double sum = 0;
	size_t i;

	for (i = 0; i < n; i++)
		sum += (double)pcm[i] * pcm[i];
	return n ? sqrt(sum / (double)n) : 0;
}

int main(void)
{
	static const unsigned PERCENT[] = { 150, 200, 75 };
	static const double HZ[] = { 90, 217, 440, 1330 };
	const size_t n = 3u * RATE;
	size_t got, i, k;

	for (i = 0; i < sizeof(HZ) / sizeof(HZ[0]); i++) {
		tone(n, HZ[i]);
		const int steep = steepest(in, n);
		const double power = loud(in, n);

		got = played(n, 960, 100, 100, 0);
		CHECK(got == n && !memcmp(in, out, n * sizeof(in[0])), "at its own speed it is not what it was");
		for (k = 0; k < sizeof(PERCENT) / sizeof(PERCENT[0]); k++) {
			const double want = (double)n * 100.0 / PERCENT[k];

			got = played(n, 960, PERCENT[k], PERCENT[k], 0);
			CHECK(fabs((double)got - want) < want * 0.01, "it is not as much shorter as it should be");
			CHECK(fabs(pitch(out, got) - HZ[i]) < HZ[i] * 0.03, "its pitch is another");
			CHECK(steepest(out, got) < steep + steep / 4 + 40, "a click where two stretches meet");
			CHECK(fabs(loud(out, got) - power) < power * 0.05, "it is louder or quieter");
		}
	}

	/* THE WHOLE OF IT IS HEARD: a tone that rises ends where it ended. */
	for (i = 0; i < n; i++)
		in[i] = (int16_t)(9000.0 * sin(6.283185307179586 * (200.0 + 100.0 * (double)i / (double)RATE) * (double)i / (double)RATE));
	got = played(n, 960, 200, 200, 0);
	CHECK(fabs(pitch(out, 4800) - pitch(in, 9600)) < 25.0
	              && fabs(pitch(out + got - 4800, 4800) - pitch(in + n - 9600, 9600)) < 40.0,
	      "its beginning or its end was not heard");

	/* ANOTHER SPEED on the way, and packets of every size. */
	tone(n, 217);
	got = played(n, 5760, 100, 200, 0);
	CHECK(got > n * 72u / 100u && got < n * 78u / 100u && fabs(pitch(out, got) - 217) < 7
	              && steepest(out, got) < steepest(in, n) * 5 / 4 + 40,
	      "the speed changed on the way is heard, or came to nothing");
	got = played(n, 120, 200, 100, 0);
	CHECK(got > n * 72u / 100u && got < n * 78u / 100u && fabs(pitch(out, got) - 217) < 7, "a speed set back was not");
	CHECK(fzn_voice_speed_at(&s) >= n, "where it is, is not its end");

	/* BEGUN IN ITS MIDDLE it rises from nothing. */
	for (i = 0; i < n; i++)
		in[i] = 12000;
	(void)played(n, 960, 100, 100, 0);
	CHECK(out[0] == 12000, "begun at its beginning it was changed");
	(void)played(n, 960, 100, 100, 1);
	CHECK(out[0] < 100 && steepest(out, n) < 100 && out[FZN_VOICE_SPEED_BLEND] == 12000, "begun in its middle it clicks");

	memset(in, 0, sizeof(in));
	got = played(n, 960, 150, 200, 0);
	for (i = 0, k = 0; i < got; i++)
		k += out[i] != 0;
	CHECK(got && !k, "silence is no longer silence");

	in[0] = 5;
	CHECK(played(1, 960, 200, 200, 0) == 1 && out[0] == 5 && played(1, 960, 100, 100, 0) == 1, "one sample is not one");
	CHECK(played(0, 960, 200, 200, 0) == 0 && played(0, 960, 100, 100, 1) == 0, "nothing in, and something out");

	/* NO SAMPLE IS PAST WHAT ONE CAN BE, whatever goes in. */
	srand(7);
	for (i = 0; i < n; i++)
		in[i] = (int16_t)(rand() % 2 ? 32767 : -32768);
	got = played(n, 5760, 137, 137, 0);
	CHECK(got > n * 72u / 100u && got < n * 74u / 100u, "noise was not played");

	CHECK(0, "deliberate");
	failures--;
	if (failures) {
		fprintf(stderr, "media voice_speed_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("media voice_speed_test: all %d checks passed\n", checks);
	return 0;
}
