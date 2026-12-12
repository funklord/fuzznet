/* A lost frame of sound concealed: media/conceal.h, fuzznet sec 1792. */
#include "conceal.h"

#include <string.h>

int fzn_conceal_init(fzn_conceal_t *c, unsigned rate)
{
	if (!c || rate < 8000u || rate > 48000u)
		return -1;
	memset(c, 0, sizeof(*c));
	c->rate = rate;
	return 0;
}

/* THE PITCH of the newest history, by normalised autocorrelation over 2.5 to
 * 15 ms of lag, on the newest 20 ms against the same shifted back: the lag
 * scoring best, or 0 where there is too little heard to say. */
static size_t pitch_of(const fzn_conceal_t *c)
{
	const size_t lo = c->rate / 400u, hi = c->rate * 15u / 1000u;
	const size_t win = c->rate / 50u;
	const int16_t *end = c->history + FZN_CONCEAL_HISTORY;
	double best = 0.0;
	size_t lag, best_lag = 0, i;

	if (c->held < win + hi)
		return c->held >= win ? win : 0u;
	for (lag = lo; lag <= hi; lag++) {
		double xy = 0.0, yy = 0.0, score;

		for (i = 1; i <= win; i++) {
			const double x = end[-(long)i], y = end[-(long)(i + lag)];

			xy += x * y;
			yy += y * y;
		}
		score = yy > 0.0 && xy > 0.0 ? xy * xy / yy : 0.0;
		if (score > best) {
			best = score;
			best_lag = lag;
		}
	}
	/* NOTHING PERIODIC -- silence, noise: the last 20 ms carried as they are. */
	return best_lag ? best_lag : win;
}

static int16_t clamp(double v)
{
	return (int16_t)(v > 32767.0 ? 32767 : v < -32768.0 ? -32768 : (int)v);
}

void fzn_conceal_heard(fzn_conceal_t *c, int16_t *pcm, size_t n)
{
	size_t i;

	if (!c || !pcm || !n)
		return;
	/* THE JOIN FROM WHAT WAS MADE UP, crossfaded. */
	for (i = 0; i < c->tail_n && i < n; i++) {
		const double w = (double)(i + 1u) / (double)(c->tail_n + 1u);

		pcm[i] = clamp(w * pcm[i] + (1.0 - w) * c->tail[i]);
	}
	c->tail_n = 0;
	c->concealed = 0;
	c->period = 0;
	if (n >= FZN_CONCEAL_HISTORY) {
		memcpy(c->history, pcm + n - FZN_CONCEAL_HISTORY, sizeof(c->history));
	} else {
		memmove(c->history, c->history + n, (FZN_CONCEAL_HISTORY - n) * sizeof(c->history[0]));
		memcpy(c->history + FZN_CONCEAL_HISTORY - n, pcm, n * sizeof(pcm[0]));
	}
	c->held = c->held + n > FZN_CONCEAL_HISTORY ? FZN_CONCEAL_HISTORY : c->held + n;
}

/* THE GAIN at sample `k` of the concealment: whole for the first 10 ms, then
 * a fifth less each 10 ms, none from FZN_CONCEAL_MAX_MS. */
static double gain_at(const fzn_conceal_t *c, size_t k)
{
	const double ms = 1000.0 * (double)k / (double)c->rate;
	double g;

	if (ms <= 10.0)
		return 1.0;
	g = 1.0 - 0.2 * (ms - 10.0) / 10.0;
	return ms >= (double)FZN_CONCEAL_MAX_MS || g < 0.0 ? 0.0 : g;
}

void fzn_conceal_lost(fzn_conceal_t *c, int16_t *out, size_t n)
{
	const int16_t *end;
	size_t i, fade;

	if (!out)
		return;
	if (!c || !c->held || c->concealed >= c->rate * FZN_CONCEAL_MAX_MS / 1000u) {
		memset(out, 0, n * sizeof(out[0]));
		if (c)
			c->concealed += n;
		return;
	}
	end = c->history + FZN_CONCEAL_HISTORY;
	if (!c->period) {
		c->period = pitch_of(c);
		if (!c->period || c->period > c->held) {
			memset(out, 0, n * sizeof(out[0]));
			c->concealed += n;
			return;
		}
		c->phase = 0;
	}
	fade = c->period / 4u;
	for (i = 0; i < n; i++) {
		/* THE PERIOD BEFORE THE LAST, crossfaded into the last at each wrap
		 * over a quarter-period, so the repeat has no step at its join. */
		double v = end[(long)c->phase - (long)c->period];

		if (c->phase < fade && c->held >= 2u * c->period) {
			const double w = (double)(c->phase + 1u) / (double)(fade + 1u);

			v = w * v + (1.0 - w) * end[(long)c->phase - 2L * (long)c->period];
		}
		out[i] = clamp(v * gain_at(c, c->concealed + i));
		if (++c->phase >= c->period)
			c->phase = 0;
	}
	c->concealed += n;
	/* WHAT THE NEXT HEARD IS CROSSFADED FROM: this carried on a quarter-period. */
	c->tail_n = fade < sizeof(c->tail) / sizeof(c->tail[0]) ? fade : sizeof(c->tail) / sizeof(c->tail[0]);
	for (i = 0; i < c->tail_n; i++) {
		const size_t p = (c->phase + i) % c->period;

		c->tail[i] = clamp(end[(long)p - (long)c->period] * gain_at(c, c->concealed + i));
	}
}
