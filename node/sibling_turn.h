/*
 * WHICH OF AN ESTATE'S HOSTS A ROUND ASKS, secs 964 and 2234: so many of them, from where the last
 * round's ended, wrapping past the last to the first.
 *
 * ONE THAT GAVE NO ANSWER AND HAS NOT BEEN HEARD SINCE is AWAY, and has a turn of its own. In turn
 * with the rest, an estate mostly switched off had rounds that asked nobody who was there, each
 * some seconds, and what was new waited for one that did. The away have a quarter of a round's
 * places, or all that the others leave; and none in a round begun because there is news (`news`),
 * unless nobody else can be asked. What wakes or comes back asks others itself, and is heard so.
 *
 * Header-only: `fzn_sibling_turn_begin`, then `fzn_sibling_turn_next` for each index to try, told
 * how many of those tried could be asked, until it returns 0.
 */
#ifndef FZN_NODE_SIBLING_TURN_H
#define FZN_NODE_SIBLING_TURN_H

#include <stddef.h>
#include <stdint.h>

typedef struct fzn_sibling_turn {
	const uint8_t *away; /* `n` of them, 1 for away */
	size_t n, places, away_places;
	size_t from, away_from;     /* the first index looked at, of each turn */
	size_t walked, away_walked; /* how many were looked at */
	size_t n_away;
	int news, phase;
} fzn_sibling_turn_t;

static inline void fzn_sibling_turn_begin(fzn_sibling_turn_t *t, const uint8_t *away, size_t n, size_t places,
                                          size_t from, size_t away_from, int news)
{
	size_t i;

	t->away = away;
	t->n = n;
	t->places = places;
	t->from = n ? from % n : 0u;
	t->away_from = n ? away_from % n : 0u;
	t->walked = t->away_walked = t->n_away = 0;
	t->phase = 0;
	t->news = news;
	for (i = 0; away && i < n; i++)
		t->n_away += away[i] != 0;
	/* OF ONE PLACE NONE IS KEPT, or the rest would have no turn. */
	t->away_places = news || places < 2u ? 0u : places < 8u ? 1u : places / 4u;
	if (t->away_places > t->n_away)
		t->away_places = t->n_away;
}

/* THE NEXT TO TRY into `*i`, `asked` of those before it being asked. 0 at the round's end. */
static inline int fzn_sibling_turn_next(fzn_sibling_turn_t *t, size_t asked, size_t *i)
{
	for (; t->phase < 3; t->phase++) {
		const int of_away = t->phase == 1;
		size_t *const walked = of_away ? &t->away_walked : &t->walked;
		const size_t most = t->phase ? t->places : t->places - t->away_places;

		if (of_away && t->news && asked)
			continue;
		while (*walked < t->n && asked < most) {
			const size_t at = ((of_away ? t->away_from : t->from) + (*walked)++) % t->n;

			if ((t->away && t->away[at]) == of_away) {
				*i = at;
				return 1;
			}
		}
	}
	return 0;
}

/* WHETHER ANY WAS LEFT OUT, once it has ended. */
static inline int fzn_sibling_turn_left(const fzn_sibling_turn_t *t)
{
	return t->walked < t->n || (t->n_away && t->away_walked < t->n);
}

#endif /* FZN_NODE_SIBLING_TURN_H */
