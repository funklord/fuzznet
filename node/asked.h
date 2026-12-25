/*
 * WRITES ASKED AGAIN, sec 2027: what a caller's asked id made, kept a while.
 *
 * A client that waited out its answer cannot tell a note or a group not made
 * from one made slowly, and a person asks again. Asked under the same 16
 * bytes, the node answers what it made the first time and makes nothing.
 * A line needs none of this -- its id is the line's own, held in the
 * conversation's index -- but a note's id and a group's are the node's to
 * draw, so the caller's asked id is kept beside what it made.
 *
 * IN MEMORY, FOR FZN_NODE_ASKED_KEEP_MS: a repeat comes within the seconds a
 * client waits, not days later. A node restarted between the two asks has
 * forgotten the first, and makes the note again (a group's name is refused
 * as held) -- what every write did before. The table grows as asks come and
 * is pruned of what is past its time at each look.
 */
#ifndef FZN_NODE_ASKED_H
#define FZN_NODE_ASKED_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define FZN_NODE_ASKED_LEN 16u
#define FZN_NODE_ASKED_MADE_LEN 32u
#define FZN_NODE_ASKED_KEEP_MS (10u * 60u * 1000u)

typedef struct fzn_node_asked_row {
	uint8_t asked[FZN_NODE_ASKED_LEN];
	uint8_t made[FZN_NODE_ASKED_MADE_LEN];
	uint64_t at_ms;
} fzn_node_asked_row_t;

typedef struct fzn_node_asked {
	fzn_node_asked_row_t *rows;
	size_t count, room;
} fzn_node_asked_t;

/* What `asked` made, into `made`: 1, or 0 for an ask not seen lately. What
 * is past its time at `now_ms`, the caller's clock, goes first, oldest at
 * the front; a clock gone back keeps what it has. */
static inline int fzn_node_asked_find(fzn_node_asked_t *t, const uint8_t asked[FZN_NODE_ASKED_LEN],
                                      uint64_t now_ms, uint8_t made[FZN_NODE_ASKED_MADE_LEN])
{
	size_t gone = 0, i;

	while (gone < t->count && now_ms > t->rows[gone].at_ms
	       && now_ms - t->rows[gone].at_ms > FZN_NODE_ASKED_KEEP_MS)
		gone++;
	if (gone) {
		memmove(t->rows, t->rows + gone, (t->count - gone) * sizeof(*t->rows));
		t->count -= gone;
	}
	for (i = t->count; i > 0; i--)
		if (memcmp(t->rows[i - 1u].asked, asked, FZN_NODE_ASKED_LEN) == 0) {
			memcpy(made, t->rows[i - 1u].made, FZN_NODE_ASKED_MADE_LEN);
			return 1;
		}
	return 0;
}

/* `asked` made `made`, kept: 1, or 0 where no memory was had for it -- the
 * write stands, and a repeat of it is a second one. */
static inline int fzn_node_asked_keep(fzn_node_asked_t *t, const uint8_t asked[FZN_NODE_ASKED_LEN],
                                      const uint8_t made[FZN_NODE_ASKED_MADE_LEN], uint64_t now_ms)
{
	if (t->count == t->room) {
		const size_t grown = t->room ? 2u * t->room : 16u;
		fzn_node_asked_row_t *more = (fzn_node_asked_row_t *)realloc(t->rows, grown * sizeof(*more));

		if (!more)
			return 0;
		t->rows = more;
		t->room = grown;
	}
	memcpy(t->rows[t->count].asked, asked, FZN_NODE_ASKED_LEN);
	memcpy(t->rows[t->count].made, made, FZN_NODE_ASKED_MADE_LEN);
	t->rows[t->count].at_ms = now_ms;
	t->count++;
	return 1;
}

#endif /* FZN_NODE_ASKED_H */
