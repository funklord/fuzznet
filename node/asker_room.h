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

#include "../session/commitment.h"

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

/* WHO IS AT THE ADDRESS THEY ASK FROM, sec 2316: a few bytes sent there, which only somebody who
 * gets what is sent there can give back, as the asker of a file does with each asking. What they
 * are answered there for `FZN_ASKER_PROVED_MS` after needs no room. The bytes are made of a key of
 * this run's, of the asker, the address and the time, so nothing is kept for one who never
 * gives them back; they are good for ten to twenty minutes. */
#define FZN_ASKER_COOKIE_LEN 16u
#define FZN_ASKER_PROVED_MS 15000u

typedef struct fzn_asker_proved {
	uint8_t of[FZN_ASKER_COOKIE_LEN]; /* the asker and the address, by their hash */
	uint64_t at_ms;
} fzn_asker_proved_t;

typedef struct fzn_asker_proofs {
	const fzn_hash_ops_t *hash;
	uint8_t key[32]; /* random, this run's */
	fzn_asker_proved_t *row;
	size_t n, cap;
} fzn_asker_proofs_t;

/* THE BYTES for `who` at `where`; all zero, which prove nothing, where they would not be made. */
void fzn_asker_cookie(const fzn_asker_proofs_t *p, const uint8_t who[32], const void *where, size_t where_len,
                      uint64_t now_ms, uint8_t cookie[FZN_ASKER_COOKIE_LEN]);

/* `cookie` CAME BACK from `who` at `where`: 1 where it is one sent there. */
int fzn_asker_cookie_back(fzn_asker_proofs_t *p, const uint8_t who[32], const void *where, size_t where_len,
                          uint64_t now_ms, const uint8_t cookie[FZN_ASKER_COOKIE_LEN]);

/* WHETHER `who` proved lately that `where` is theirs. */
int fzn_asker_proved(const fzn_asker_proofs_t *p, const uint8_t who[32], const void *where, size_t where_len,
                     uint64_t now_ms);

void fzn_asker_proofs_free(fzn_asker_proofs_t *p);

#endif /* FZN_NODE_ASKER_ROOM_H */
