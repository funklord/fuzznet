/*
 * HOW MUCH A PERSON NOBODY HERE CHOSE IS ANSWERED, sec 2283: a group's member who is no
 * contact may ask for what is the group's, and an answer may be hundreds of times its asking.
 * A datagram's source is its sender's word, so such a member could have hosts answer in full at
 * an address that asked for nothing, and push out of `node/replies.h` what others wait for.
 *
 * SO MANY BYTES AT ONCE, and then as many a second: `burst` and `a_second`. Counted by person,
 * whichever of their hosts asked, and after the answer, whose length is known only then: the one
 * that goes past the room is given, and the next not until what it took has been made up.
 *
 * A ROW FOR EACH PERSON WHO IS SHORT OF IT, as many as there are: one whose room is whole again
 * needs none, and gives its row to the next.
 */
#ifndef FZN_NODE_ASKER_ROOM_H
#define FZN_NODE_ASKER_ROOM_H

#include <stddef.h>
#include <stdint.h>

typedef struct fzn_asker_row {
	uint8_t who[32];
	uint64_t at_ms; /* when `spent` was counted */
	uint64_t spent; /* bytes not yet made up */
} fzn_asker_row_t;

typedef struct fzn_asker_room {
	uint64_t burst, a_second;
	fzn_asker_row_t *row;
	size_t n, cap;
} fzn_asker_room_t;

/* WHETHER `who` may be answered at `now_ms`. */
int fzn_asker_room_has(const fzn_asker_room_t *r, const uint8_t who[32], uint64_t now_ms);

/* `bytes` ANSWERED them: 0 where there was no memory to count it, and nothing is held back. */
int fzn_asker_room_took(fzn_asker_room_t *r, const uint8_t who[32], uint64_t bytes, uint64_t now_ms);

/* WHETHER ANYBODY may be short of room, which spares asking who somebody is. */
int fzn_asker_room_any(const fzn_asker_room_t *r, uint64_t now_ms);

void fzn_asker_room_free(fzn_asker_room_t *r);

#endif /* FZN_NODE_ASKER_ROOM_H */
