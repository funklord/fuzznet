/*
 * media_test -- a call's codec and jitter buffer, fuzznet sec 1234: mu-law
 * against G.711's known values and back within its step; the buffer holding
 * until three, putting frames back in order, a gap played as lost, a late
 * frame dropped, a stall caught up to the newest three, and the order kept
 * across 2^32.
 */
#include "../ulaw.h"
#include "../jitter.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                  \
	do {                                                                               \
		checks++;                                                                  \
		if (!(cond)) {                                                             \
			failures++;                                                        \
			fprintf(stderr, "  FAIL media_test.c:%d: %s\n", __LINE__, what);  \
		}                                                                          \
	} while (0)

/* One frame of one byte, its value its sequence number's low byte. */
static int put(fzn_jitter_t *j, uint32_t seq)
{
	const uint8_t b = (uint8_t)seq;

	return fzn_jitter_take(j, seq, &b, 1u);
}

/* The next pull: -2 buffering, -1 a gap, else the frame's byte. */
static int pulled(fzn_jitter_t *j)
{
	uint8_t f[FZN_JITTER_FRAME_MAX];
	size_t len = 0;

	if (!fzn_jitter_pull(j, f, sizeof(f), &len))
		return -2;
	return len ? f[0] : -1;
}

/* HELD TO A TARGET, sec 1791: empty, a pull waits rather than losing; a delay
 * standing above the target a whole window loses one frame; and over ten
 * minutes of two clocks a hundred parts in a million apart, either way, the
 * sound has next to no gaps and no lasting delay -- where the buffer that
 * only played a frame a pull lost a fifth of a slower sender's call. */
static unsigned long sim_state;
static double sim_rand(void)
{
	sim_state = sim_state * 6364136223846793005ul + 1442695040888963407ul;
	return (double)(sim_state >> 11) / 9007199254740992.0;
}

/* Ten minutes: a sender every 20 ms on its own clock, each frame 30 ms plus
 * up to `jitter_ms` on the way, pulled every 20 ms. The share of pulls heard
 * as gaps, and the mean delay from sending to playing. */
static void simulate(double jitter_ms, double drift_ppm, double *gaps, double *delay)
{
	enum { FRAMES = 30000 };
	static double arrive[FRAMES];
	static fzn_jitter_t j;
	uint8_t f[4], out[16];
	size_t len;
	double now, sum = 0.0;
	unsigned long played = 0, gap = 0, got = 0;
	int i, k = 0;

	sim_state = 12345u;
	fzn_jitter_init(&j);
	for (i = 0; i < FRAMES; i++)
		arrive[i] = i * 20.0 * (1.0 + drift_ppm * 1e-6) + 30.0 + sim_rand() * jitter_ms;
	for (now = 0.0; now < FRAMES * 20.0; now += 20.0) {
		for (i = k > 64 ? k - 64 : 0; i < FRAMES && i < k + 64; i++)
			if (arrive[i] >= 0.0 && arrive[i] <= now) {
				memcpy(f, &i, sizeof(i));
				(void)fzn_jitter_take(&j, (uint32_t)i, f, sizeof(f));
				arrive[i] = -1.0;
			}
		if (!fzn_jitter_pull(&j, out, sizeof(out), &len))
			continue;
		played++;
		k++;
		if (len == sizeof(f)) {
			int sq;

			memcpy(&sq, out, sizeof(sq));
			sum += now - sq * 20.0 * (1.0 + drift_ppm * 1e-6);
			got++;
		} else {
			gap++;
		}
	}
	*gaps = played ? (double)gap / (double)played : 1.0;
	*delay = got ? sum / (double)got : 1e9;
}

static void test_held_to_a_target(void)
{
	static fzn_jitter_t j;
	double gaps, delay;
	uint32_t s;

	/* EMPTY, A PULL WAITS: the frame that comes next plays next. */
	fzn_jitter_init(&j);
	CHECK(put(&j, 1) && put(&j, 2) && put(&j, 3) && pulled(&j) == 1 && pulled(&j) == 2 && pulled(&j) == 3,
	      "three frames were not played");
	CHECK(pulled(&j) == -1 && pulled(&j) == -1 && fzn_jitter_lost(&j) == 0u && fzn_jitter_waited(&j) == 2u,
	      "an empty buffer counted its pulls lost, or did not wait");
	CHECK(put(&j, 4) && pulled(&j) == 4, "the frame that came after a wait was not played next");
	/* A DELAY STANDING A WHOLE WINDOW above the target loses one frame. */
	fzn_jitter_init(&j);
	for (s = 0; s < 8u; s++)
		(void)put(&j, s);
	for (s = 8; s < 8u + FZN_JITTER_WINDOW; s++) {
		(void)put(&j, s);
		(void)pulled(&j);
	}
	CHECK(fzn_jitter_trimmed(&j) == 1u && fzn_jitter_lost(&j) == 0u,
	      "a delay standing above the target a whole window was not brought down by a frame");
	/* CALM WINDOWS LOWER THE TARGET. */
	for (s = 8u + FZN_JITTER_WINDOW; s < 8u + FZN_JITTER_WINDOW * (FZN_JITTER_CALM + 1u); s++) {
		(void)put(&j, s);
		(void)pulled(&j);
	}
	CHECK(fzn_jitter_target(&j) == FZN_JITTER_TARGET_START - 1u, "calm windows did not lower the target");

	simulate(5.0, 100.0, &gaps, &delay);
	CHECK(gaps < 0.001 && delay < 80.0, "a sender 100 ppm slow was heard with gaps, or late");
	simulate(5.0, -100.0, &gaps, &delay);
	CHECK(gaps < 0.001 && delay < 80.0, "a sender 100 ppm fast was heard with gaps, or its delay grew");
	simulate(60.0, 0.0, &gaps, &delay);
	CHECK(gaps < 0.001 && delay < 110.0, "60 ms of jitter was heard with gaps, or too late");
}

int main(void)
{
	static fzn_jitter_t j;
	int worst = 0, s;

	/* MU-LAW, G.711's own values: silence is 0xFF, and back again within
	 * the step of the segment a sample falls in. */
	CHECK(fzn_ulaw_encode(0) == 0xffu && fzn_ulaw_decode(0xffu) == 0, "silence was not 0xFF and back");
	CHECK(fzn_ulaw_encode(32767) == 0x80u && fzn_ulaw_encode(-32768) == 0x00u,
	      "the loudest samples were not G.711's 0x80 and 0x00");
	for (s = -32768; s <= 32767; s += 7) {
		const int back = fzn_ulaw_decode(fzn_ulaw_encode((int16_t)s));
		const int err = abs(back - (s > 32635 ? 32635 : s < -32635 ? -32635 : s));
		const int step = abs(s) < 256 ? 16 : abs(s) / 16 + 16;

		if (err > step)
			worst = err > worst ? err : worst;
	}
	CHECK(worst == 0, "a sample came back further than its segment's step");
	{
		int16_t pcm[FZN_ULAW_FRAME_SAMPLES], back[FZN_ULAW_FRAME_SAMPLES];
		uint8_t frame[FZN_ULAW_FRAME_SAMPLES];

		for (s = 0; s < (int)FZN_ULAW_FRAME_SAMPLES; s++)
			pcm[s] = (int16_t)(s * 200 - 16000);
		fzn_ulaw_encode_frame(pcm, FZN_ULAW_FRAME_SAMPLES, frame);
		fzn_ulaw_decode_frame(frame, FZN_ULAW_FRAME_SAMPLES, back);
		CHECK(frame[0] == fzn_ulaw_encode(pcm[0]) && back[159] == fzn_ulaw_decode(frame[159]),
		      "a frame was not each sample encoded and decoded");
	}

	/* HELD UNTIL THREE, then in order, a missing one a gap. */
	fzn_jitter_init(&j);
	CHECK(put(&j, 11) && put(&j, 10) && pulled(&j) == -2, "two frames were played before three were held");
	CHECK(put(&j, 13) && pulled(&j) == 10 && pulled(&j) == 11, "frames were not played back in order");
	CHECK(pulled(&j) == -1 && fzn_jitter_lost(&j) == 1u, "frame 12, never come, was not a gap counted lost");
	CHECK(pulled(&j) == 13, "the frame after a gap was not played");
	/* LATE IS LOST -- and the target rises one, sec 1791. */
	CHECK(!put(&j, 12) && fzn_jitter_held(&j) == 0u, "a frame played past was taken");
	CHECK(fzn_jitter_late(&j) == 1u && fzn_jitter_target(&j) == FZN_JITTER_TARGET_START + 1u,
	      "a late frame was not counted, or did not raise the target");
	/* A STALL CAUGHT UP: eleven held, play moves to the newest three. */
	for (s = 14; s <= 24; s++)
		(void)put(&j, (uint32_t)s);
	CHECK(fzn_jitter_held(&j) == 3u && pulled(&j) == -1 && fzn_jitter_waited(&j) == 1u && pulled(&j) == 22
	              && pulled(&j) == 23 && pulled(&j) == 24,
	      "eleven held were not caught up to the newest three, after one pull waiting for the risen target");
	CHECK(fzn_jitter_lost(&j) == 1u + 8u, "the frames skipped in catching up were not counted lost");
	/* FAR AHEAD: play moves to it. */
	CHECK(put(&j, 100) && pulled(&j) == 100, "a frame far ahead was not played next");

	/* ACROSS 2^32: frame 0 comes after 0xFFFFFFFF. */
	fzn_jitter_init(&j);
	CHECK(put(&j, 0xfffffffeu) && put(&j, 0u) && put(&j, 0xffffffffu), "frames across 2^32 were not taken");
	CHECK(pulled(&j) == 0xfe && pulled(&j) == 0xff && pulled(&j) == 0x00,
	      "frames across 2^32 were not played in sequence order");

	/* TOO LONG IS REFUSED, not cut. */
	{
		static uint8_t big[FZN_JITTER_FRAME_MAX + 1u];

		CHECK(!fzn_jitter_take(&j, 1u, big, sizeof(big)), "a frame past FZN_JITTER_FRAME_MAX was taken");
	}

	test_held_to_a_target();
	CHECK(0, "deliberate");
	failures--;
	if (failures) {
		fprintf(stderr, "media_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("media_test: all %d checks passed\n", checks);
	return 0;
}
