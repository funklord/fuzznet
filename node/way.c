/* See way.h. */
#include "way.h"

#include <stddef.h>

enum { PLAIN = 0, ASKED = 1, TRYING = 2, KEPT = 3 };

static void look_anew(fzn_way_t *w, uint64_t now_ms, const fzn_way_count_t *count)
{
	w->since_ms = now_ms ? now_ms : 1u;
	w->from = *count;
}

/* FROM ONE COUNT TO THE NEXT: one late and no longer lost takes a little off again. */
static uint32_t more(uint32_t now, uint32_t before) { return now > before ? now - before : 0u; }

static unsigned percent(uint32_t received, uint32_t lost, uint32_t *frames)
{
	*frames = received + lost;
	return *frames ? (unsigned)((100ull * lost) / *frames) : 0u;
}

/* A LOOK OVER: 1 with the worse of the two directions in `w->is`, 0 where it goes on or had
 * too little in it, and then the next has begun. */
static int looked(fzn_way_t *w, uint64_t now_ms, const fzn_way_count_t *count)
{
	uint32_t here = 0, there = 0;
	unsigned a, b;

	if (now_ms - w->since_ms < FZN_WAY_LOOK_MS)
		return 0;
	a = percent(more(count->here_received, w->from.here_received), more(count->here_lost, w->from.here_lost), &here);
	b = percent(more(count->there_received, w->from.there_received), more(count->there_lost, w->from.there_lost), &there);
	look_anew(w, now_ms, count);
	if (here < FZN_WAY_FRAMES)
		a = 0;
	if (there < FZN_WAY_FRAMES)
		b = 0;
	if (here < FZN_WAY_FRAMES && there < FZN_WAY_FRAMES)
		return 0;
	w->is = a > b ? a : b;
	return 1;
}

fzn_way_do_t fzn_way_look(fzn_way_t *w, uint64_t now_ms, int relayed, const fzn_way_count_t *count)
{
	if (!w || !count)
		return FZN_WAY_STAY;
	if (!w->since_ms || now_ms < w->since_ms) {
		look_anew(w, now_ms, count);
		return FZN_WAY_STAY;
	}
	switch (w->state) {
	case PLAIN:
		if (!looked(w, now_ms, count))
			return FZN_WAY_STAY;
		w->bad = w->is >= FZN_WAY_BAD_PERCENT ? (uint8_t)(w->bad + (w->bad < FZN_WAY_BAD_LOOKS)) : 0u;
		if (w->bad < FZN_WAY_BAD_LOOKS || relayed || now_ms < w->not_before_ms)
			return FZN_WAY_STAY;
		w->bad = 0;
		w->was = w->is;
		w->state = ASKED;
		return FZN_WAY_TRY_RELAY;
	case ASKED:
		if (relayed) {
			w->state = TRYING;
			w->bad = 0;
			look_anew(w, now_ms, count);
		} else if (now_ms - w->since_ms >= FZN_WAY_ANSWER_MS) {
			if (++w->bad >= FZN_WAY_ASKS)
				break;
			look_anew(w, now_ms, count);
			return FZN_WAY_TRY_RELAY;
		}
		return FZN_WAY_STAY;
	case TRYING:
		if (!relayed) {
			w->state = PLAIN;
			return FZN_WAY_STAY;
		}
		if (!looked(w, now_ms, count))
			return FZN_WAY_STAY;
		if (2u * w->is > w->was)
			break;
		w->state = KEPT;
		return FZN_WAY_KEEP_RELAY;
	default:
		/* THE DIRECT WAY ASKED AGAIN in its time and granted (sec 1052): where it is as
		 * bad as it was, one look is enough. */
		if (!relayed) {
			w->state = PLAIN;
			w->bad = FZN_WAY_BAD_LOOKS - 1u;
			look_anew(w, now_ms, count);
		}
		return FZN_WAY_STAY;
	}
	/* NO RELAY, or none better. */
	w->state = PLAIN;
	w->bad = 0;
	w->not_before_ms = now_ms + FZN_WAY_AGAIN_MS;
	look_anew(w, now_ms, count);
	return FZN_WAY_GO_DIRECT;
}
