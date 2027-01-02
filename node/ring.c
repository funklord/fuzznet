#include "ring.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* HOW SOON A PROGRAM OF THE DEVICE IS ASKED AGAIN: soon while it is being taken
 * up, then so that somebody ending it there is known here within a few seconds;
 * one that says nothing, or can sound nothing, seldom. */
#define TOLD_EVERY_MS 1500u
#define RINGS_EVERY_MS 4000u
#define QUIET_EVERY_MS 10000u
/* AND ONE THAT REFUSES while it is being told to let us. */
#define INSIST_EVERY_MS 3000u
/* ONE THAT RANG and has said nothing this many times is no longer said to ring. */
#define GONE_AFTER 3u
#define STOPS 3u

static const char *const WORDS[FZN_RING_STATES] = {
	[FZN_RING_NONE] = "none",	 [FZN_RING_ASKING] = "asking",	   [FZN_RING_TOLD] = "told",
	[FZN_RING_SHOWN] = "shown",	 [FZN_RING_RINGS] = "rings",	   [FZN_RING_SILENT] = "silent",
	[FZN_RING_ENDED] = "ended",	 [FZN_RING_OVER] = "over",	   [FZN_RING_STOPPED] = "stopped",
	[FZN_RING_BUSY] = "busy",	 [FZN_RING_DENIED] = "denied",	   [FZN_RING_OLDER] = "older",
	[FZN_RING_UNREACHED] = "unreached",  [FZN_RING_REFUSED] = "refused", [FZN_RING_BARRED] = "barred",
};

const char *fzn_ring_word(fzn_ring_state_t state)
{
	return (unsigned)state < (unsigned)FZN_RING_STATES ? WORDS[state] : WORDS[FZN_RING_NONE];
}

fzn_ring_state_t fzn_ring_of(const char *word, size_t n)
{
	int s;

	for (s = FZN_RING_NONE + 1; s < FZN_RING_STATES; s++)
		if (strlen(WORDS[s]) == n && memcmp(WORDS[s], word, n) == 0)
			return (fzn_ring_state_t)s;
	return FZN_RING_NONE;
}

int fzn_ring_final(fzn_ring_state_t state)
{
	return state >= FZN_RING_ENDED;
}

static unsigned left_of(uint64_t until_ms, uint64_t now_ms)
{
	return until_ms > now_ms ? (unsigned)((until_ms - now_ms + 999u) / 1000u) : 0u;
}

/* ---- at the device ---- */

void fzn_rings_here_free(fzn_rings_here_t *r)
{
	free(r->rows);
	memset(r, 0, sizeof(*r));
}

static fzn_ring_here_t *here_of(const fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN])
{
	size_t i;

	for (i = 0; i < r->n; i++)
		if (memcmp(r->rows[i].who, who, FZN_RING_KEY_LEN) == 0)
			return &r->rows[i];
	return NULL;
}

/* ITS ROW, made where it has none: over, and naming no ring. NULL for no memory. */
static fzn_ring_here_t *here_row(fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN])
{
	fzn_ring_here_t *h = here_of(r, who);

	if (h)
		return h;
	if (r->n == r->cap) {
		const size_t cap = r->cap ? r->cap * 2u : 4u;
		fzn_ring_here_t *more = realloc(r->rows, cap * sizeof(*more));

		if (!more)
			return NULL;
		r->rows = more;
		r->cap = cap;
	}
	h = &r->rows[r->n++];
	memset(h, 0, sizeof(*h));
	memcpy(h->who, who, FZN_RING_KEY_LEN);
	h->ended = FZN_RING_OVER;
	return h;
}

int fzn_ring_here_known(const fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], const char *id)
{
	const fzn_ring_here_t *h = here_of(r, who);

	return h && strcmp(h->id, id) == 0;
}

int fzn_ring_here_begin(fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], const char *id, unsigned for_s,
                        uint64_t now_ms)
{
	fzn_ring_here_t *h = here_of(r, who);

	if (h && strcmp(h->id, id) == 0)
		return 0;
	if (!(h = here_row(r, who)))
		return -1;
	/* NOBODY HAS IT until a program says so of this one: what was said of a
	 * ring before it is no news. One that sounds already for another goes on. */
	h->ended = FZN_RING_OVER;
	if (!fzn_ring_here_live(r))
		r->taken_ms = 0;
	h->ended = FZN_RING_NONE;
	(void)snprintf(h->id, sizeof(h->id), "%s", id);
	if (for_s > FZN_RING_FOR_S)
		for_s = FZN_RING_FOR_S;
	h->since_ms = now_ms;
	h->until_ms = now_ms + 1000u * (uint64_t)for_s;
	h->taken = r->taken_ms != 0u;
	h->soon = h->forget_ms != 0u && now_ms < h->forget_ms;
	return 1;
}

int fzn_ring_here_like(fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], const uint8_t other[FZN_RING_KEY_LEN])
{
	fzn_ring_here_t *const h = here_row(r, who);
	const fzn_ring_here_t *const o = here_of(r, other);

	if (h && o && o->forget_ms > h->forget_ms) {
		h->forget_ms = o->forget_ms;
		h->step = o->step > h->step ? o->step : h->step;
	}
	return h != NULL;
}

static int here_ended(fzn_ring_here_t *h, fzn_ring_state_t how)
{
	if (h->ended != FZN_RING_NONE)
		return 0;
	h->ended = how;
	return 1;
}

int fzn_ring_here_stop(fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], const char *id, uint64_t now_ms)
{
	fzn_ring_here_t *h = here_row(r, who);

	(void)fzn_ring_here_expire(r, now_ms);
	/* A STOP THAT OVERTOOK ITS RING is remembered, or the ring, sent before it and heard after,
	 * would go on with nobody left to end it from there. Never in place of one that lives. */
	if (h && strcmp(h->id, id) != 0 && h->ended != FZN_RING_NONE) {
		(void)snprintf(h->id, sizeof(h->id), "%s", id);
		h->ended = FZN_RING_STOPPED;
	}
	return h && strcmp(h->id, id) == 0 && here_ended(h, FZN_RING_STOPPED);
}

static unsigned step_s(unsigned step)
{
	return step < 2u ? FZN_RING_REFUSE_1_S : step == 2u ? FZN_RING_REFUSE_2_S : FZN_RING_REFUSE_3_S;
}

size_t fzn_ring_here_end(fzn_rings_here_t *r, uint64_t now_ms)
{
	size_t i, ended = 0;

	(void)fzn_ring_here_expire(r, now_ms);
	for (i = 0; i < r->n; i++) {
		fzn_ring_here_t *const h = &r->rows[i];

		if (!here_ended(h, FZN_RING_ENDED))
			continue;
		ended++;
		/* FOUND, and nothing is held against who looked: the button that says so locked the owner
		 * out for ten minutes, then an hour, then a day. Asked again at once, it is something
		 * else, and longer each time. */
		if (!h->soon)
			h->step = 0;
		else if (h->step < FZN_RING_REFUSE_STEPS)
			h->step++;
		h->refused_ms = h->soon ? now_ms + 1000u * (uint64_t)step_s(h->step) : now_ms;
		h->forget_ms = h->refused_ms + 1000u * (uint64_t)FZN_RING_SOON_S;
		h->doubt_s = 0;
		h->unsaved |= h->soon;
	}
	return ended;
}

int fzn_ring_here_out(fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], uint64_t now_ms)
{
	fzn_ring_here_t *h = here_of(r, who);

	(void)fzn_ring_here_expire(r, now_ms);
	return h && here_ended(h, FZN_RING_DENIED);
}

int fzn_ring_here_bar(fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], uint64_t now_ms)
{
	fzn_ring_here_t *h = here_row(r, who);

	if (!h)
		return 0;
	(void)fzn_ring_here_out(r, who, now_ms);
	h->unsaved |= !h->barred;
	h->barred = 1;
	return 1;
}

void fzn_ring_here_allow(fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN])
{
	fzn_ring_here_t *h = here_of(r, who);

	if (!h)
		return;
	h->unsaved |= h->barred || h->step;
	h->barred = 0;
	h->step = 0;
	h->soon = 0;
	h->refused_ms = 0;
	h->forget_ms = 0;
	h->doubt_s = 0;
}

int fzn_ring_here_let(fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], uint64_t let)
{
	fzn_ring_here_t *h = here_row(r, who);

	if (!h || !let || h->let == let)
		return 0;
	h->let = let;
	h->unsaved = 1;
	return 1;
}

void fzn_ring_here_said(fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], uint64_t wall_ms)
{
	fzn_ring_here_t *h = here_of(r, who);

	if (!h)
		return;
	/* NEVER BEFORE THE LAST, the clock having been set back between. */
	h->said_ms = wall_ms > h->said_ms ? wall_ms : h->said_ms + 1u;
	h->unsaved = 1;
}

int fzn_ring_here_adopt(fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], unsigned step, int barred,
                        uint64_t until_s, uint64_t said_ms, uint64_t wall_s, uint64_t now_ms)
{
	fzn_ring_here_t *h = here_of(r, who);

	if ((h && said_ms <= h->said_ms) || !(h = here_row(r, who)))
		return 0;
	fzn_ring_here_allow(r, who);
	if (barred)
		(void)fzn_ring_here_bar(r, who, now_ms);
	else if (step && !fzn_ring_here_restore(r, who, step, 0, until_s, wall_s, now_ms))
		return 0;
	h->said_ms = said_ms;
	h->unsaved = 1;
	return 1;
}

fzn_ring_state_t fzn_ring_here_refused(const fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], uint64_t now_ms,
                                       unsigned *left_s)
{
	const fzn_ring_here_t *h = here_of(r, who);

	*left_s = 0;
	if (!h || (!h->barred && now_ms >= h->refused_ms))
		return FZN_RING_NONE;
	if (h->barred)
		return FZN_RING_BARRED;
	*left_s = left_of(h->refused_ms, now_ms);
	return FZN_RING_REFUSED;
}

int fzn_ring_here_restore(fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], unsigned step, int barred,
                          uint64_t until_s, uint64_t wall_s, uint64_t now_ms)
{
	fzn_ring_here_t *h = here_row(r, who);

	if (!h)
		return 0;
	h->barred = barred != 0;
	h->step = 0;
	h->doubt_s = 0;
	if (!step || wall_s >= until_s + FZN_RING_SOON_S)
		return 1;
	h->step = step < FZN_RING_REFUSE_STEPS ? step : FZN_RING_REFUSE_STEPS;
	/* FURTHER OFF THAN IT CAN BE: this clock is behind, as a machine's is that starts with no
	 * battery to it. A refusal long over came back for its whole day at each such start. */
	if (until_s > wall_s + step_s(h->step)) {
		h->doubt_s = until_s;
		until_s = wall_s + FZN_RING_REFUSE_1_S;
	}
	h->refused_ms = until_s > wall_s ? now_ms + 1000u * (until_s - wall_s) : 0u;
	h->forget_ms = now_ms + 1000u * (until_s + FZN_RING_SOON_S - wall_s);
	return 1;
}

void fzn_ring_here_clock(fzn_rings_here_t *r, uint64_t wall_s, uint64_t now_ms)
{
	size_t i;

	for (i = 0; i < r->n; i++) {
		fzn_ring_here_t *const h = &r->rows[i];
		const uint64_t until_s = h->doubt_s;

		if (!until_s || until_s > wall_s + step_s(h->step))
			continue;
		h->doubt_s = 0;
		h->refused_ms = until_s > wall_s ? now_ms + 1000u * (until_s - wall_s) : 0u;
		h->forget_ms = until_s + FZN_RING_SOON_S > wall_s ? now_ms + 1000u * (until_s + FZN_RING_SOON_S - wall_s) : 0u;
	}
}

int fzn_ring_here_stored(const fzn_ring_here_t *h, uint64_t wall_s, uint64_t now_ms, uint64_t *until_s)
{
	const uint64_t forget_s = h->step ? wall_s + left_of(h->forget_ms, now_ms) : 0u;

	/* IN DOUBT, as it was stored: this clock can say nothing of it. */
	*until_s = h->doubt_s ? h->doubt_s : forget_s > FZN_RING_SOON_S ? forget_s - FZN_RING_SOON_S : 0u;
	/* LET AGAIN is kept too: another program here may have said the contrary before, and the word
	 * that let it is not to do so twice. */
	return h->barred || h->let || h->doubt_s || (h->step && now_ms < h->forget_ms) || (h->said_ms && !h->step);
}

size_t fzn_ring_here_take(fzn_rings_here_t *r, int sounds, uint64_t now_ms)
{
	size_t i;

	(void)fzn_ring_here_expire(r, now_ms);
	/* ONE THAT SOUNDS is what is said, though another only shows it. */
	if (!sounds && r->sounds && r->taken_ms && now_ms < r->taken_ms + FZN_RING_TAKEN_MS)
		return fzn_ring_here_live(r);
	r->taken_ms = now_ms ? now_ms : 1u;
	r->sounds = sounds != 0;
	for (i = 0; i < r->n; i++)
		if (r->rows[i].ended == FZN_RING_NONE)
			r->rows[i].taken = 1;
	return fzn_ring_here_live(r);
}

fzn_ring_state_t fzn_ring_here_state(const fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], const char *id,
                                     uint64_t now_ms, unsigned *left_s)
{
	const fzn_ring_here_t *h = here_of(r, who);

	*left_s = 0;
	if (!h || strcmp(h->id, id) != 0)
		return FZN_RING_NONE;
	if (h->ended != FZN_RING_NONE) {
		if (h->ended == FZN_RING_ENDED)
			*left_s = left_of(h->refused_ms, now_ms);
		return h->ended;
	}
	if (now_ms >= h->until_ms)
		return h->taken ? FZN_RING_OVER : FZN_RING_SILENT;
	*left_s = left_of(h->until_ms, now_ms);
	if (r->taken_ms && now_ms < r->taken_ms + FZN_RING_TAKEN_MS)
		return r->sounds ? FZN_RING_RINGS : FZN_RING_SHOWN;
	return now_ms < h->since_ms + FZN_RING_TAKE_MS ? FZN_RING_TOLD : FZN_RING_SILENT;
}

size_t fzn_ring_here_expire(fzn_rings_here_t *r, uint64_t now_ms)
{
	size_t i, ended = 0;

	/* ONE NOTHING EVER SOUNDED FOR did not ring its time out: it ends as it
	 * stood. */
	for (i = 0; i < r->n; i++)
		if (now_ms >= r->rows[i].until_ms)
			ended += (size_t)here_ended(&r->rows[i], r->rows[i].taken ? FZN_RING_OVER : FZN_RING_SILENT);
	return ended;
}

size_t fzn_ring_here_live(const fzn_rings_here_t *r)
{
	size_t i, live = 0;

	for (i = 0; i < r->n; i++)
		live += r->rows[i].id[0] != '\0' && r->rows[i].ended == FZN_RING_NONE;
	return live;
}

/* ---- at the one who asks ---- */

static void out_clear(fzn_ring_out_t *o)
{
	free(o->legs);
	memset(o, 0, sizeof(*o));
}

void fzn_rings_out_free(fzn_rings_out_t *r)
{
	size_t i;

	for (i = 0; i < r->n; i++)
		free(r->rows[i].legs);
	free(r->rows);
	memset(r, 0, sizeof(*r));
}

fzn_ring_out_t *fzn_ring_out_of(fzn_rings_out_t *r, const uint8_t key[FZN_RING_KEY_LEN])
{
	size_t i;

	for (i = 0; i < r->n; i++)
		if (memcmp(r->rows[i].key, key, FZN_RING_KEY_LEN) == 0)
			return &r->rows[i];
	return NULL;
}

fzn_ring_out_t *fzn_ring_out_serial(fzn_rings_out_t *r, uint32_t serial)
{
	size_t i;

	for (i = 0; i < r->n; i++)
		if (r->rows[i].serial == serial)
			return &r->rows[i];
	return NULL;
}

fzn_ring_out_t *fzn_ring_out_begin(fzn_rings_out_t *r, const uint8_t key[FZN_RING_KEY_LEN],
                                   const uint8_t (*hosts)[FZN_RING_KEY_LEN], size_t n, const char *id, uint64_t now_ms)
{
	fzn_ring_out_t *o = fzn_ring_out_of(r, key);
	fzn_ring_leg_t *legs;
	size_t i;

	if (o && !o->ended_ms)
		return o;
	if (!n || !(legs = calloc(n, sizeof(*legs))))
		return NULL;
	if (!o) {
		if (r->n == r->cap) {
			const size_t cap = r->cap ? r->cap * 2u : 4u;
			fzn_ring_out_t *more = realloc(r->rows, cap * sizeof(*more));

			if (!more) {
				free(legs);
				return NULL;
			}
			r->rows = more;
			r->cap = cap;
		}
		o = &r->rows[r->n++];
		memset(o, 0, sizeof(*o));
	}
	out_clear(o);
	memcpy(o->key, key, FZN_RING_KEY_LEN);
	(void)snprintf(o->id, sizeof(o->id), "%s", id);
	if (!++r->serial)
		r->serial = 1u;
	o->serial = r->serial;
	o->began_ms = now_ms;
	o->state = FZN_RING_ASKING;
	o->legs = legs;
	o->n = n;
	for (i = 0; i < n; i++) {
		memcpy(legs[i].host, hosts[i], FZN_RING_KEY_LEN);
		legs[i].state = FZN_RING_ASKING;
		legs[i].next_ms = now_ms;
	}
	return o;
}

/* UNTIL WHEN leg `l` rings, by what this end knows of it. */
static uint64_t leg_until(const fzn_ring_leg_t *l)
{
	return l->heard_ms + 1000u * (uint64_t)FZN_RING_FOR_S;
}

int fzn_ring_leg_due(const fzn_ring_out_t *o, size_t i, uint64_t now_ms, unsigned *for_s)
{
	const fzn_ring_leg_t *l = &o->legs[i];

	*for_s = 0;
	if (l->waiting || now_ms < l->next_ms)
		return 0;
	if (o->ended_ms)
		return l->stops ? 2 : 0;
	if (fzn_ring_final(l->state))
		return 0;
	/* WHAT IS LEFT OF IT, so that a device started again in the middle rings
	 * for the rest, and one asked at the end hears how it ended. */
	*for_s = l->heard_ms ? left_of(leg_until(l), now_ms) : FZN_RING_FOR_S;
	if (!*for_s)
		*for_s = 1u;
	return 1;
}

void fzn_ring_leg_asked(fzn_ring_out_t *o, size_t i)
{
	o->legs[i].waiting = 1;
}

void fzn_ring_leg_said(fzn_ring_out_t *o, size_t i, fzn_ring_state_t said, unsigned left_s, uint64_t now_ms)
{
	fzn_ring_leg_t *l = &o->legs[i];

	l->waiting = 0;
	if (o->ended_ms) {
		/* TOLD TO STOP, and it answered: whatever it said, it knows. */
		l->stops = said != FZN_RING_ASKING || !l->stops ? 0u : l->stops - 1u;
		l->next_ms = now_ms;
		return;
	}
	if (said == FZN_RING_ASKING) {
		l->silences++;
		l->next_ms = now_ms + QUIET_EVERY_MS;
		if (l->heard_ms && l->silences < GONE_AFTER)
			l->next_ms = now_ms + RINGS_EVERY_MS;
		else if (!fzn_ring_final(l->state))
			l->state = FZN_RING_ASKING;
		return;
	}
	l->silences = 0;
	/* IT REFUSES, and is being told to let this one: asked again until it has heard. */
	if (o->insist_ms && now_ms < o->insist_ms && !l->heard_ms && (said == FZN_RING_DENIED || (said == FZN_RING_ENDED && left_s))) {
		l->state = FZN_RING_ASKING;
		l->next_ms = now_ms + INSIST_EVERY_MS;
		return;
	}
	l->state = said;
	l->again_ms = said == FZN_RING_ENDED && left_s ? now_ms + 1000u * (uint64_t)left_s : 0u;
	if (!l->heard_ms && !fzn_ring_final(said))
		l->heard_ms = now_ms ? now_ms : 1u;
	l->next_ms = now_ms + (said == FZN_RING_TOLD                               ? TOLD_EVERY_MS
	                       : said == FZN_RING_RINGS || said == FZN_RING_SHOWN ? RINGS_EVERY_MS
	                                                                          : QUIET_EVERY_MS);
}

/* WHAT IS TRUE OF THE WHOLE, the first of these any program of it says: while one
 * is not over, what is hoped for of it goes before what another said for good. */
static fzn_ring_state_t out_judged(const fzn_ring_out_t *o)
{
	static const fzn_ring_state_t FIRST[] = {
		FZN_RING_RINGS,	 FZN_RING_SHOWN, FZN_RING_TOLD,	  FZN_RING_ASKING, FZN_RING_OVER,
		FZN_RING_SILENT, FZN_RING_BUSY,	 FZN_RING_DENIED, FZN_RING_OLDER,  FZN_RING_UNREACHED,
	};
	size_t s, i;

	for (s = 0; s < sizeof(FIRST) / sizeof(FIRST[0]); s++)
		for (i = 0; i < o->n; i++)
			if (o->legs[i].state == FIRST[s])
				return FIRST[s];
	return FZN_RING_UNREACHED;
}

/* OVER: every other program of the device that may still ring told so. */
static void out_ended(fzn_ring_out_t *o, uint64_t now_ms)
{
	size_t i;

	o->ended_ms = now_ms ? now_ms : 1u;
	for (i = 0; i < o->n; i++) {
		fzn_ring_leg_t *l = &o->legs[i];

		/* ONE NEVER HEARD may have it too, its answer being what was lost. */
		if (!fzn_ring_final(l->state)) {
			l->stops = STOPS;
			l->next_ms = now_ms;
		}
	}
}

void fzn_ring_out_insist(fzn_ring_out_t *o, uint64_t now_ms)
{
	o->insist_ms = now_ms + 1000u * (uint64_t)FZN_RING_INSIST_S;
}

int fzn_ring_out_stop(fzn_ring_out_t *o, uint64_t now_ms)
{
	if (o->ended_ms)
		return 0;
	o->state = FZN_RING_STOPPED;
	out_ended(o, now_ms);
	return 1;
}

int fzn_ring_out_settle(fzn_ring_out_t *o, uint64_t now_ms)
{
	const fzn_ring_state_t was = o->state;
	size_t i, over = 0;

	if (o->ended_ms)
		return 0;
	for (i = 0; i < o->n; i++) {
		fzn_ring_leg_t *l = &o->legs[i];

		if (l->state == FZN_RING_ENDED) {
			o->state = FZN_RING_ENDED;
			out_ended(o, now_ms);
			return 1;
		}
		/* NOT REACHED in all the time it is asked; and one heard whose time is
		 * long out, by this end's clock, said nothing of how it ended. */
		if (!fzn_ring_final(l->state) && !l->waiting) {
			if (!l->heard_ms && now_ms >= o->began_ms + 1000u * (uint64_t)FZN_RING_TRY_S)
				l->state = FZN_RING_UNREACHED;
			else if (l->heard_ms && now_ms >= leg_until(l) + QUIET_EVERY_MS)
				l->state = l->state == FZN_RING_SILENT ? FZN_RING_SILENT : FZN_RING_OVER;
			else if (!(l->heard_ms && l->state == FZN_RING_SILENT && now_ms >= leg_until(l)))
				continue;
		}
		over += fzn_ring_final(l->state) || (l->state == FZN_RING_SILENT && now_ms >= leg_until(l));
	}
	o->state = out_judged(o);
	if (over == o->n)
		o->ended_ms = now_ms ? now_ms : 1u;
	return o->state != was || o->ended_ms != 0u;
}

unsigned fzn_ring_out_left(const fzn_ring_out_t *o, uint64_t now_ms)
{
	unsigned most = 0;
	size_t i;

	for (i = 0; i < o->n; i++) {
		const fzn_ring_leg_t *l = &o->legs[i];
		unsigned left = 0;

		/* OVER, NOTHING RINGS: what is left then is until it may be asked again. */
		if (o->ended_ms)
			left = o->state == FZN_RING_ENDED ? left_of(l->again_ms, now_ms) : 0u;
		else if (l->heard_ms && !fzn_ring_final(l->state))
			left = left_of(leg_until(l), now_ms);
		if (left > most)
			most = left;
	}
	return most;
}

void fzn_rings_out_expire(fzn_rings_out_t *r, uint64_t now_ms)
{
	size_t i = 0, k;

	while (i < r->n) {
		int busy = 0;

		for (k = 0; k < r->rows[i].n; k++)
			busy |= r->rows[i].legs[k].waiting;
		if (busy || !r->rows[i].ended_ms || now_ms < r->rows[i].ended_ms + 1000u * (uint64_t)FZN_RING_KEPT_S) {
			i++;
			continue;
		}
		free(r->rows[i].legs);
		r->rows[i] = r->rows[--r->n];
	}
}

/* ---- the words between them ---- */

static int id_ok(const uint8_t *id)
{
	size_t i;

	for (i = 0; i < FZN_RING_ID_HEX; i++)
		if (!((id[i] >= '0' && id[i] <= '9') || (id[i] >= 'a' && id[i] <= 'f')))
			return 0;
	return 1;
}

int fzn_ring_ask_read(const uint8_t *args, size_t len, char id[FZN_RING_ID_HEX + 1u], unsigned *for_s)
{
	const size_t head = 5u + FZN_RING_ID_HEX;
	size_t i;

	*for_s = 0;
	if (len < head || !id_ok(args + 5))
		return 0;
	memcpy(id, args + 5, FZN_RING_ID_HEX);
	id[FZN_RING_ID_HEX] = '\0';
	if (memcmp(args, "stop ", 5u) == 0)
		return len == head ? 2 : 0;
	/* FOR HOW LONG, as it is written: no noughts before it. */
	if (memcmp(args, "ring ", 5u) != 0 || len < head + 2u || len > head + 5u || args[head] != ' ' || args[head + 1u] == '0')
		return 0;
	for (i = head + 1u; i < len; i++) {
		if (args[i] < '0' || args[i] > '9')
			return 0;
		*for_s = *for_s * 10u + (unsigned)(args[i] - '0');
	}
	return *for_s ? 1 : 0;
}

size_t fzn_ring_ask_write(int what, const char *id, unsigned for_s, char *out, size_t cap)
{
	const int n = what == 2 ? snprintf(out, cap, "stop %s", id) : snprintf(out, cap, "ring %s %u", id, for_s);

	return n > 0 && (size_t)n < cap ? (size_t)n : 0u;
}

fzn_ring_state_t fzn_ring_answer_read(const uint8_t *answer, size_t len, unsigned *left_s)
{
	const uint8_t *space = len ? memchr(answer, ' ', len) : NULL;
	const fzn_ring_state_t said = space ? fzn_ring_of((const char *)answer, (size_t)(space - answer)) : FZN_RING_NONE;
	size_t i;

	*left_s = 0;
	/* WHAT IS LISTED THERE, and never an answer. */
	if (said == FZN_RING_NONE || said == FZN_RING_REFUSED || said == FZN_RING_BARRED)
		return FZN_RING_NONE;
	for (i = (size_t)(space - answer) + 1u; i < len && answer[i] >= '0' && answer[i] <= '9'; i++) {
		*left_s = *left_s * 10u + (unsigned)(answer[i] - '0');
		/* NONE IS LONGER THAN THE LONGEST REFUSAL, whatever a device says. */
		if (*left_s > FZN_RING_REFUSE_3_S)
			*left_s = FZN_RING_REFUSE_3_S;
	}
	return said;
}
