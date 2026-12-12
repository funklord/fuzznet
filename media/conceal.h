/*
 * A LOST FRAME OF SOUND CONCEALED: fuzznet sec 1792, after roc-toolkit's
 * reading (sec 1791) found ours, like roc's, playing silence for a frame
 * that did not come -- a click and a hole in a vowel.
 *
 * G.711 Appendix I's way, in its simplest form: the pitch of what was heard
 * last found by autocorrelation (2.5 to 15 ms), and that one period repeated
 * on from where the sound left off, its joins crossfaded over a quarter of a
 * period; quieter by a fifth each 10 ms after the first, and silent from
 * FZN_CONCEAL_MAX_MS. When sound comes again, its first quarter-period is
 * crossfaded from the concealment, so the join does not click either.
 *
 * Codec-blind and allocation-free: 16-bit mono at any rate up to 48 kHz,
 * frames of up to FZN_CONCEAL_FRAME_MAX samples.
 */
#ifndef FZN_MEDIA_CONCEAL_H
#define FZN_MEDIA_CONCEAL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FZN_CONCEAL_FRAME_MAX 960u /* 20 ms at 48 kHz */
#define FZN_CONCEAL_HISTORY (2u * FZN_CONCEAL_FRAME_MAX)
#define FZN_CONCEAL_MAX_MS 60u

typedef struct fzn_conceal {
	unsigned rate;
	int16_t history[FZN_CONCEAL_HISTORY]; /* the last samples heard, newest last */
	size_t held;                          /* of them, how many are sound */
	size_t period;                        /* while concealing: the pitch, in samples */
	size_t phase;                         /* where in it the next sample comes from */
	size_t concealed;                     /* samples made up since the last heard */
	int16_t tail[FZN_CONCEAL_FRAME_MAX / 4u];
	size_t tail_n;                        /* made up, to crossfade the next heard into */
} fzn_conceal_t;

/* For sound at `rate` Hz (8000 to 48000): 0, or -1 for a rate outside. */
int fzn_conceal_init(fzn_conceal_t *c, unsigned rate);

/* `n` SAMPLES HEARD, in place: kept as history, and their first ones
 * crossfaded from the concealment where one came before them. */
void fzn_conceal_heard(fzn_conceal_t *c, int16_t *pcm, size_t n);

/* `n` SAMPLES MADE UP into `out` for a frame that did not come: the last
 * pitch period carried on, fading, silent past FZN_CONCEAL_MAX_MS or with
 * nothing heard yet. */
void fzn_conceal_lost(fzn_conceal_t *c, int16_t *out, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* FZN_MEDIA_CONCEAL_H */
