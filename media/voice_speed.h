/*
 * A VOICE PLAYED FASTER AT ITS OWN PITCH: project.md sec 2321. Samples at
 * 48 kHz mono go in, and fewer come out: a stretch of 20 ms is laid after
 * the last one from further on in the sound, as far on as the speed says,
 * and moved by up to 10 ms to where it goes on most like what would have
 * come next (WSOLA). So no wave is cut in its middle, which is heard as a
 * click, and none is made shorter, which is heard as a higher voice.
 *
 * AT 100 PER CENT WHAT COMES OUT IS WHAT WENT IN, sample for sample. The speed
 * may be changed on the way, and nothing is heard twice or left out for it.
 *
 * It allocates nothing, asks for no device and no library, and is all here,
 * so a program that plays by `media/voice_decode.h` uses it as the window
 * does. In, until it is full; out, until it gives 0; `end` once, and out
 * again until it gives 0.
 */
#ifndef FZN_MEDIA_VOICE_SPEED_H
#define FZN_MEDIA_VOICE_SPEED_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* WHAT COMES OUT AT A TIME, what of it is blended with the one before, and how
 * far one may be moved: 20, 10 and 10 ms. A voice's wave is 2.5 to 12 ms. */
#define FZN_VOICE_SPEED_STEP 960u
#define FZN_VOICE_SPEED_BLEND 480u
#define FZN_VOICE_SPEED_SEEK 480u
#define FZN_VOICE_SPEED_LEAST 50u
#define FZN_VOICE_SPEED_MOST 200u
/* ROOM for the longest packet beyond what a step still needs. */
#define FZN_VOICE_SPEED_ROOM 12288u

typedef struct fzn_voice_speed {
	int16_t pcm[FZN_VOICE_SPEED_ROOM];
	size_t n;       /* samples in `pcm` */
	uint64_t first; /* which of the sound the first of them is */
	uint64_t next;  /* what would come next, were nothing moved */
	uint64_t at;    /* where the next step is from, in hundredths of a sample */
	unsigned percent;
	int ended, rises;
} fzn_voice_speed_t;

static inline void fzn_voice_speed_set(fzn_voice_speed_t *s, unsigned percent)
{
	s->percent = percent < FZN_VOICE_SPEED_LEAST  ? FZN_VOICE_SPEED_LEAST
	             : percent > FZN_VOICE_SPEED_MOST ? FZN_VOICE_SPEED_MOST
	                                              : percent;
}

/* BEGIN. `inside` where the sound begins in its middle, as when somebody moved
 * within it: it then rises from silence over the first 10 ms. */
static inline void fzn_voice_speed_begin(fzn_voice_speed_t *s, unsigned percent, int inside)
{
	memset(s, 0, sizeof(*s));
	s->rises = inside != 0;
	fzn_voice_speed_set(s, percent);
}

/* HOW MANY of `n` were taken: all, where nothing was left to come out before. */
static inline size_t fzn_voice_speed_in(fzn_voice_speed_t *s, const int16_t *pcm, size_t n)
{
	const size_t room = FZN_VOICE_SPEED_ROOM - s->n;
	const size_t took = s->ended ? 0u : n < room ? n : room;

	if (took)
		memcpy(s->pcm + s->n, pcm, took * sizeof(s->pcm[0]));
	s->n += took;
	return took;
}

static inline void fzn_voice_speed_end(fzn_voice_speed_t *s) { s->ended = 1; }

/* WHICH SAMPLE OF THE SOUND comes next: where the one who listens is. */
static inline uint64_t fzn_voice_speed_at(const fzn_voice_speed_t *s) { return s->at / 100u; }

/* SAMPLE `i` OF THE SOUND, silence past its end. */
static inline int fzn_voice_speed_sample(const fzn_voice_speed_t *s, uint64_t i)
{
	return i >= s->first && i - s->first < s->n ? s->pcm[i - s->first] : 0;
}

/* HOW LIKE what would come next the sound from `c` on is, every `apart`th
 * sample of it asked: 0 for not at all. Its square, for which no root is taken. */
static inline double fzn_voice_speed_likeness(const fzn_voice_speed_t *s, uint64_t c, unsigned apart)
{
	int64_t with = 0, power = 0;

	for (unsigned i = 0; i < FZN_VOICE_SPEED_BLEND; i += apart) {
		const int b = fzn_voice_speed_sample(s, c + i);

		with += (int64_t)fzn_voice_speed_sample(s, s->next + i) * b;
		power += (int64_t)b * b;
	}
	return with > 0 && power ? (double)with * (double)with / (double)power : 0.0;
}

/* WHERE, within the seek of `want`, the sound goes on most like it would from
 * `s->next`: every fourth place first and then those about the best, which is
 * a sixth of the work of them all, and a phone plays from its battery.
 * Nowhere is `want` itself, so silence is not moved about. */
static inline uint64_t fzn_voice_speed_like(const fzn_voice_speed_t *s, uint64_t want)
{
	const uint64_t from = want - s->first > FZN_VOICE_SPEED_SEEK ? want - FZN_VOICE_SPEED_SEEK : s->first;
	uint64_t best = want, near;
	double most = 0.0;

	for (uint64_t c = from; c <= want + FZN_VOICE_SPEED_SEEK; c += 4u) {
		const double like = fzn_voice_speed_likeness(s, c, 6u);

		if (like > most) {
			most = like;
			best = c;
		}
	}
	if (most <= 0.0)
		return want;
	near = best;
	most = 0.0;
	for (uint64_t c = near > from + 3u ? near - 3u : from; c <= near + 3u && c <= want + FZN_VOICE_SPEED_SEEK; c++) {
		const double like = fzn_voice_speed_likeness(s, c, 3u);

		if (like > most) {
			most = like;
			best = c;
		}
	}
	return best;
}

/* THE NEXT STEP into `out`, which has room for FZN_VOICE_SPEED_STEP: how many
 * samples, or 0 where more must go in first, or all is out. */
static inline size_t fzn_voice_speed_out(fzn_voice_speed_t *s, int16_t *out)
{
	const uint64_t held = s->first + s->n, want = s->at / 100u;
	size_t gives = FZN_VOICE_SPEED_STEP;
	uint64_t from = s->next, keep;

	if (!s->ended
	    && (want + FZN_VOICE_SPEED_SEEK + FZN_VOICE_SPEED_STEP > held || s->next + FZN_VOICE_SPEED_STEP > held))
		return 0;
	/* AS LONG AS IT SHOULD BE, and no longer for the silence after it. */
	if (s->ended) {
		const uint64_t left = held * 100u > s->at ? (held * 100u - s->at + s->percent - 1u) / s->percent : 0u;

		gives = left < gives ? (size_t)left : gives;
		if (!gives)
			return 0;
	}
	if (s->percent != 100u)
		from = fzn_voice_speed_like(s, want);
	for (size_t i = 0; i < gives; i++) {
		const int b = fzn_voice_speed_sample(s, from + i);

		if (i < FZN_VOICE_SPEED_BLEND && (from != s->next || s->rises)) {
			const int a = s->rises ? 0 : fzn_voice_speed_sample(s, s->next + i);
			const int part = (int)i + 1, whole = (int)FZN_VOICE_SPEED_BLEND;

			out[i] = (int16_t)((a * (whole - part) + b * part) / whole);
		} else {
			out[i] = (int16_t)b;
		}
	}
	s->rises = 0;
	s->next = from + FZN_VOICE_SPEED_STEP;
	s->at = s->percent == 100u ? s->next * 100u : s->at + (uint64_t)FZN_VOICE_SPEED_STEP * s->percent;
	/* WHAT NO STEP LOOKS AT AGAIN goes. */
	keep = s->at / 100u > FZN_VOICE_SPEED_SEEK ? s->at / 100u - FZN_VOICE_SPEED_SEEK : 0u;
	keep = keep < s->next ? keep : s->next;
	if (keep > s->first) {
		const size_t gone = keep - s->first < s->n ? (size_t)(keep - s->first) : s->n;

		memmove(s->pcm, s->pcm + gone, (s->n - gone) * sizeof(s->pcm[0]));
		s->n -= gone;
		s->first += gone;
	}
	return gives;
}

#endif /* FZN_MEDIA_VOICE_SPEED_H */
