/* A conversation line and a mark on one: the record bodies, and the sealing
 * of a line's text. project.md sec 526; `messages/line_record.situ` is the
 * contract.
 *
 * A LINE IS A RECORD on the writing device's FZN_MESSAGE_STREAM, its subject
 * the contact's key, so a user's devices carry each other's lines by the one
 * journal sync and the direction travels with the line. Its text is sealed
 * under the conversation's key for the month it was written in (its epoch),
 * which is kept beside the store and never in the journal: a record is
 * never forgotten, so a rule that trims a month (none is built, and none
 * runs by default -- the holder, 2026-10-08) destroys that month's key and
 * leaves the records as shells.
 *
 * A TEXT LONGER THAN ONE RECORD HOLDS IS TWO PARTS, each its own record, its
 * own nonce and its own tag, written one after the other. The additional
 * data binds each part to its conversation, its id, its direction, its
 * place among the parts and its sender's time, so no part opens anywhere it
 * was not sealed for.
 *
 * A MARK sets a line's state after it was written: delivered, settled,
 * handed over to another of the user's devices, or not delivered. The
 * latest mark is the line's state.
 *
 * A READ POSITION, sec 528, says a conversation was read up to a line; the
 * latest is the conversation's, wherever it was written.
 */

#ifndef FZN_MESSAGES_LINE_H
#define FZN_MESSAGES_LINE_H

#include <stddef.h>
#include <stdint.h>

#include "../record/record.h"
#include "../session/aead.h"

/* The stream, in fuzznet's reserved range: 0 notes, 1 estate, 2 the
 * operation journal's own. */
#define FZN_MESSAGE_STREAM 3u
#define FZN_MESSAGE_LINE_KIND 0x37u
#define FZN_MESSAGE_MARK_KIND 0x137u
/* A conversation read up to a line, sec 528. */
#define FZN_MESSAGE_READ_KIND 0x237u
/* The contact read up to a line, sec 1269. */
#define FZN_MESSAGE_SEEN_KIND 0x437u
/* A call that ended, the user's call history, sec 1255. */
#define FZN_MESSAGE_CALL_KIND 0x337u
/* A group's member read up to a time, sec 1273. */
#define FZN_MESSAGE_MEMBER_SEEN_KIND 0x537u

/* A line let go, and a conversation cleared, secs 2158 and 2159. */
#define FZN_MESSAGE_LET_GO_KIND 0x637u
#define FZN_MESSAGE_CLEAR_KIND 0x737u
/* A line's words kept apart from its conversation, and such words ended, sec 2185. */
#define FZN_MESSAGE_SLIP_RECORD_KIND 0x837u
#define FZN_MESSAGE_SLIP_END_RECORD_KIND 0x937u
/* A voice message that came in, heard by this user, sec 2360. */
#define FZN_MESSAGE_HEARD_KIND 0xa37u

#define FZN_MESSAGE_VERSION 1u
#define FZN_MESSAGE_ID_LEN 16u
/* fuzzypickles' FZP_PEER_TEXT_MAX: a line holds what a peer may send. */
#define FZN_MESSAGE_TEXT_MAX 512u

#define FZN_MESSAGE_OUT 1u
#define FZN_MESSAGE_IN 2u

#define FZN_MESSAGE_DELIVERED 1u
#define FZN_MESSAGE_SETTLED 2u
#define FZN_MESSAGE_HANDED_OVER 3u
#define FZN_MESSAGE_NOT_DELIVERED 4u
/* ITS SENDER TOOK IT BACK, sec 1284: the line's text let go here, its head
 * kept, and no later mark moves it. */
#define FZN_MESSAGE_UNSENT 5u
/* SENT FROM A DEVICE TAKEN OUT, sec 2043: a line in this user's name that a device of
 * theirs wrote after it was taken out -- a thief's, as a rule -- which a contact filed and
 * told back. Never this user's own: never sent, never owed, and no later mark moves it. */
#define FZN_MESSAGE_TAKEN_OUT 6u
/* DISOWNED BY ITS WRITER'S PERSON, sec 2062: a line that came in from a contact, who has since
 * said a device they took out sent it and not they. Kept, its text too, said so wherever it is
 * shown, and no later mark moves it: what to do with it is this user's own choice. */
#define FZN_MESSAGE_DISOWNED 7u

/* `messages/line_record.situ`. */
#define FZN_MESSAGE_LINE_OFF_VERSION 0u
#define FZN_MESSAGE_LINE_OFF_DIRECTION 1u
#define FZN_MESSAGE_LINE_OFF_PART 2u
#define FZN_MESSAGE_LINE_OFF_PARTS 3u
#define FZN_MESSAGE_LINE_OFF_ID 4u
#define FZN_MESSAGE_LINE_OFF_STIME 20u
#define FZN_MESSAGE_LINE_OFF_EPOCH 28u
#define FZN_MESSAGE_LINE_OFF_NONCE 32u
#define FZN_MESSAGE_LINE_OFF_TAG 56u
#define FZN_MESSAGE_LINE_HEAD 72u
/* The most sealed text one record carries, and so the parts a text takes. */
#define FZN_MESSAGE_PART_MAX (FZN_RECORD_BODY_MAX - FZN_MESSAGE_LINE_HEAD)
#define FZN_MESSAGE_PARTS_MAX 2u

#define FZN_MESSAGE_MARK_OFF_VERSION 0u
#define FZN_MESSAGE_MARK_OFF_DIRECTION 1u
#define FZN_MESSAGE_MARK_OFF_STATE 2u
#define FZN_MESSAGE_MARK_OFF_ID 3u
#define FZN_MESSAGE_MARK_LEN 19u

#define FZN_MESSAGE_READ_OFF_VERSION 0u
#define FZN_MESSAGE_READ_OFF_ID 1u
#define FZN_MESSAGE_SEEN_OFF_VERSION 0u
#define FZN_MESSAGE_SEEN_OFF_ID 1u
#define FZN_MESSAGE_SEEN_OFF_STIME 17u
#define FZN_MESSAGE_SEEN_LEN 25u
#define FZN_MESSAGE_MEMBER_SEEN_OFF_VERSION 0u
#define FZN_MESSAGE_MEMBER_SEEN_OFF_MEMBER 1u
#define FZN_MESSAGE_MEMBER_SEEN_OFF_STIME 33u
#define FZN_MESSAGE_MEMBER_SEEN_LEN 41u
#define FZN_MESSAGE_CALL_OFF_VERSION 0u
#define FZN_MESSAGE_CALL_OFF_DIRECTION 1u
#define FZN_MESSAGE_CALL_OFF_KINDS 2u
#define FZN_MESSAGE_CALL_OFF_OUTCOME 3u
#define FZN_MESSAGE_CALL_OFF_ID 4u
#define FZN_MESSAGE_CALL_OFF_STARTED 12u
#define FZN_MESSAGE_CALL_OFF_SECONDS 20u
#define FZN_MESSAGE_CALL_LEN 24u
/* VERSION 2, sec 2054: version 1 and the user who rang after it. */
#define FZN_MESSAGE_CALL_OFF_CALLER 24u
#define FZN_MESSAGE_CALL2_LEN 56u
#define FZN_MESSAGE_CALL_MAX_LEN FZN_MESSAGE_CALL2_LEN
#define FZN_MESSAGE_CALL_ID_LEN 8u
#define FZN_MESSAGE_CALL_ANSWERED 1u
#define FZN_MESSAGE_CALL_MISSED 2u
#define FZN_MESSAGE_CALL_DECLINED 3u
#define FZN_MESSAGE_CALL_BUSY 4u
#define FZN_MESSAGE_CALL_NO_ANSWER 5u
#define FZN_MESSAGE_CALL_ELSEWHERE 6u
#define FZN_MESSAGE_CALL_FAILED 7u
#define FZN_MESSAGE_READ_LEN 17u

/* WHO LET A LINE GO: its sender, taking it back, or this user, for themselves. */
#define FZN_MESSAGE_LET_GO_SENDER 1u
#define FZN_MESSAGE_LET_GO_READER 2u
#define FZN_MESSAGE_LET_GO_LEN 23u
#define FZN_MESSAGE_HEARD_LEN 21u
/* WHOSE STREAM A CLEAR'S PLACE IS IN: a device of this user's, or a group
 * member's host as it sealed the group's lines. */
#define FZN_MESSAGE_PLACE_DEVICE 1u
#define FZN_MESSAGE_PLACE_SEALER 2u
#define FZN_MESSAGE_PLACE_KEY_LEN 8u
#define FZN_MESSAGE_CLEAR_PLACES_MAX 29u /* of one read, and of one whose places have no head */
#define FZN_MESSAGE_CLEAR_HEADED_MAX 20u
#define FZN_MESSAGE_CLEAR_VERSION 2u /* with heads; without, FZN_MESSAGE_VERSION */
#define FZN_MESSAGE_CLEAR_FIRST_LEN(n) (6u + 17u * (n))
#define FZN_MESSAGE_CLEAR_LEN(n) (6u + 25u * (n))

/* WHY WORDS ARE KEPT APART FROM THEIR CONVERSATION, sec 2185: this user keeps the line.
 * And how such words stand: they do; this user let them go; or the line's sender took
 * the line back. `messages/line_record.situ`. */
#define FZN_MESSAGE_SLIP_KEPT 1u
/* Or it is one written to be sent at a time, sec 2186. */
#define FZN_MESSAGE_SLIP_LATER 2u
#define FZN_MESSAGE_SLIP_STANDS 0u
#define FZN_MESSAGE_SLIP_BY_PERSON 1u
#define FZN_MESSAGE_SLIP_TAKEN_BACK 2u
/* How one written for later ended: sent; or not, its words still here to be sent or let go. */
#define FZN_MESSAGE_SLIP_SENT 3u
#define FZN_MESSAGE_SLIP_GONE 4u
#define FZN_MESSAGE_SLIP_BARRED 5u
#define FZN_MESSAGE_SLIP_DEVICE_OUT 6u
/* THE MONTH THEY ARE SEALED AND HANDED ON UNDER: none, so that no rule lets it go. */
#define FZN_MESSAGE_SLIP_EPOCH 0u
#define FZN_MESSAGE_SLIP_HEAD 113u
#define FZN_MESSAGE_SLIP_OFF_NONCE 73u
#define FZN_MESSAGE_SLIP_OFF_TAG 97u
#define FZN_MESSAGE_SLIP_PART_MAX (FZN_RECORD_BODY_MAX - FZN_MESSAGE_SLIP_HEAD)
#define FZN_MESSAGE_SLIP_END_LEN 28u

/* A conversation's key for one epoch. */
#define FZN_CONVERSATION_KEY_LEN FZN_AEAD_KEY_LEN

/* One part of a line, as its record body says. `text` points into the
 * body it was opened from, sealed. */
typedef struct fzn_message_part {
	uint8_t direction;
	uint8_t part;
	uint8_t parts;
	uint8_t id[FZN_MESSAGE_ID_LEN];
	uint64_t stime;
	uint32_t epoch;
	uint8_t nonce[FZN_AEAD_NONCE_LEN];
	uint8_t tag[FZN_AEAD_TAG_LEN];
	const uint8_t *text;
	size_t text_len;
} fzn_message_part_t;

typedef struct fzn_message_mark {
	uint8_t direction;
	uint8_t state;
	uint8_t id[FZN_MESSAGE_ID_LEN];
} fzn_message_mark_t;

/* A CALL THAT ENDED, sec 1255: `direction` FZN_MESSAGE_OUT where this user
 * rang; `kinds` audio 1, video 2; `outcome` a FZN_MESSAGE_CALL_ word;
 * `started` when it was rung, seconds since 1970; `seconds` how long it
 * was up, 0 where it never was. `caller` the user who rang where
 * `has_caller` (sec 2054): said where the subject and `direction` do not
 * say it -- a group's call rung by a member -- and then written as
 * version 2; 0 otherwise, and read so from a version 1. */
typedef struct fzn_message_call {
	uint8_t direction;
	uint8_t kinds;
	uint8_t outcome;
	uint8_t id[FZN_MESSAGE_CALL_ID_LEN];
	uint64_t started;
	uint32_t seconds;
	uint8_t has_caller;
	uint8_t caller[32];
} fzn_message_call_t;

/* A LINE LET GO, sec 2158: `messages/line_record.situ`'s fzn_message_let_go. */
typedef struct fzn_message_let_go {
	uint8_t by;
	uint8_t direction;
	uint8_t id[FZN_MESSAGE_ID_LEN];
	uint32_t epoch;
} fzn_message_let_go_t;

/* A PLACE IN A STREAM, sec 2159: whose, by the first of its key, the last
 * sequence at or before which a line is let go, and the first of the id of the
 * record there, zeros where that is not said. A device put back from a backup
 * uses its numbers again, so a number alone names a line of one of its two
 * histories (sec 2184). */
typedef struct fzn_message_place {
	uint8_t of;
	uint8_t key[FZN_MESSAGE_PLACE_KEY_LEN];
	uint64_t upto;
	uint8_t head[FZN_MESSAGE_PLACE_KEY_LEN];
} fzn_message_place_t;

/* WORDS KEPT APART, one part of them, as its record says: `text` as `fzn_message_part_t`'s. */
typedef struct fzn_message_slip_part {
	uint8_t what, direction, part, parts;
	uint8_t id[FZN_MESSAGE_ID_LEN];
	uint64_t at;
	uint32_t epoch;
	uint8_t who[32];
	const uint8_t *text;
	size_t text_len;
	uint64_t said; /* when, ms, which the record written again keeps */
} fzn_message_slip_part_t;

typedef struct fzn_message_slip_end {
	uint8_t what, direction, how;
	uint8_t id[FZN_MESSAGE_ID_LEN];
	uint64_t said;
} fzn_message_slip_end_t;

/* How many parts a text of `len` bytes takes: 1 or 2, 0 past the most. */
size_t fzn_message_parts_for(size_t len);

/* THE EPOCH of a time: whole months since January 1970, UTC. A month
 * because "keep a year" is the shape a trimming rule takes, and the key it
 * destroys must not hold anything younger than what the rule names. */
uint32_t fzn_message_epoch_of(uint64_t ms);

/* When epoch `epoch` begins: its month's first millisecond, UTC. */
uint64_t fzn_message_epoch_start(uint32_t epoch);

/*
 * SEAL part `part` of `parts` of `text` (`len` bytes in all) into `body`,
 * FZN_RECORD_BODY_MAX bytes, `*body_len` of them, under `key` for `contact`
 * and `nonce`. Nonzero on success; zero for a malformed part or a seal that
 * refused, `body` wiped.
 */
int fzn_message_line_seal(const fzn_aead_ops_t *aead, const uint8_t key[FZN_CONVERSATION_KEY_LEN],
                           const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                           const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t stime, uint32_t epoch,
                           const uint8_t nonce[FZN_AEAD_NONCE_LEN], const uint8_t *text,
                           size_t len, uint8_t part, uint8_t parts, uint8_t *body,
                           size_t *body_len);

/* Read a line record's body. Nonzero when it is a line part this version
 * writes; the text stays sealed. */
int fzn_message_line_read(const uint8_t *body, size_t len, fzn_message_part_t *out);

/* Open one part's text into `out`, `cap` bytes, `*out_len` of them, under
 * `key` for `contact`. Nonzero only when it opens. */
int fzn_message_line_open(const fzn_aead_ops_t *aead, const uint8_t key[FZN_CONVERSATION_KEY_LEN],
                          const uint8_t contact[FZN_PUBKEY_LEN], const fzn_message_part_t *p,
                          uint8_t *out, size_t cap, size_t *out_len);

int fzn_message_mark_write(const fzn_message_mark_t *m, uint8_t out[FZN_MESSAGE_MARK_LEN]);
int fzn_message_mark_read(const uint8_t *body, size_t len, fzn_message_mark_t *out);

/* A read position's body: the id of the line read up to. */
int fzn_message_position_write(const uint8_t id[FZN_MESSAGE_ID_LEN],
                               uint8_t out[FZN_MESSAGE_READ_LEN]);
int fzn_message_position_read(const uint8_t *body, size_t len, uint8_t id[FZN_MESSAGE_ID_LEN]);

/* The contact's read position's body, `messages/line_record.situ`'s
 * fzn_message_seen: the line's id and its sender's time, ms. */
int fzn_message_seen_write(const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t stime, uint8_t out[FZN_MESSAGE_SEEN_LEN]);
int fzn_message_seen_read(const uint8_t *body, size_t len, uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t *stime);
/* A group member's read position's body, `messages/line_record.situ`'s
 * fzn_message_member_seen: the member's root and the time read up to, ms. */
int fzn_message_member_seen_write(const uint8_t member[32], uint64_t stime, uint8_t out[FZN_MESSAGE_MEMBER_SEEN_LEN]);
int fzn_message_member_seen_read(const uint8_t *body, size_t len, uint8_t member[32], uint64_t *stime);

/* A call's body, `messages/line_record.situ`'s fzn_message_call, or its
 * fzn_message_call2 where `has_caller` (sec 2054): the length written, 0
 * for one out of its ranges or past `cap`. Read is either version by its
 * length, 1 or 0. */
size_t fzn_message_call_write(const fzn_message_call_t *c, uint8_t *out, size_t cap);
int fzn_message_call_read(const uint8_t *body, size_t len, fzn_message_call_t *out);
/* THE LENGTH OF THE CALL at the start of `len` bytes, by its version byte:
 * FZN_MESSAGE_CALL_LEN, FZN_MESSAGE_CALL2_LEN, or 0 for neither or too
 * few bytes -- so a row of calls of both versions is walked one by one. */
size_t fzn_message_call_len(const uint8_t *body, size_t len);

/* A line let go's body: 1 or 0. */
int fzn_message_let_go_write(const fzn_message_let_go_t *g, uint8_t out[FZN_MESSAGE_LET_GO_LEN]);
int fzn_message_let_go_read(const uint8_t *body, size_t len, fzn_message_let_go_t *out);

/* A voice message heard, `messages/line_record.situ`'s fzn_message_heard: 1 or 0. */
int fzn_message_heard_write(const uint8_t id[FZN_MESSAGE_ID_LEN], uint32_t epoch, uint8_t out[FZN_MESSAGE_HEARD_LEN]);
int fzn_message_heard_read(const uint8_t *body, size_t len, uint8_t id[FZN_MESSAGE_ID_LEN], uint32_t *epoch);

/* A clear's body: its length, or 0. Of at most FZN_MESSAGE_CLEAR_PLACES_MAX places where
 * none has a head, written as builds before sec 2184 wrote and read it, and else of at most
 * FZN_MESSAGE_CLEAR_HEADED_MAX. Either is read.
 * Read, `places` has room for as many and `*n` says how many there are. */
size_t fzn_message_clear_write(uint32_t epoch, const fzn_message_place_t *places, size_t n, uint8_t *out, size_t cap);
int fzn_message_clear_read(const uint8_t *body, size_t len, uint32_t *epoch,
                           fzn_message_place_t places[FZN_MESSAGE_CLEAR_PLACES_MAX], size_t *n);

/* WORDS KEPT APART, sec 2185, as `fzn_message_line_seal`, `_read` and `_open` do a line's:
 * SEAL takes `p` with its text the whole text in the open, and writes part `part` of it. */
size_t fzn_message_slip_parts_for(size_t len);
int fzn_message_slip_seal(const fzn_aead_ops_t *aead, const uint8_t key[FZN_CONVERSATION_KEY_LEN],
                           const uint8_t contact[FZN_PUBKEY_LEN], const fzn_message_slip_part_t *p,
                           const uint8_t nonce[FZN_AEAD_NONCE_LEN], uint8_t *body, size_t *body_len);
int fzn_message_slip_read(const uint8_t *body, size_t len, fzn_message_slip_part_t *out);
int fzn_message_slip_open(const fzn_aead_ops_t *aead, const uint8_t key[FZN_CONVERSATION_KEY_LEN],
                           const uint8_t contact[FZN_PUBKEY_LEN], const uint8_t *body, size_t len, uint8_t *out,
                           size_t cap, size_t *out_len);
int fzn_message_slip_end_write(const fzn_message_slip_end_t *e, uint8_t out[FZN_MESSAGE_SLIP_END_LEN]);
int fzn_message_slip_end_read(const uint8_t *body, size_t len, fzn_message_slip_end_t *out);

#endif /* FZN_MESSAGES_LINE_H */
