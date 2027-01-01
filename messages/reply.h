/*
 * A LINE ABOUT ANOTHER LINE, sec 1282: a reply, which answers one, and a
 * reaction, which marks one; and sec 1284's unsend, which takes one back.
 * Each names the line by its 16-byte id -- one to one, the id both ends
 * hold, the one a line is delivered under (`messages/deliver_wire.situ`). IN A
 * GROUP the ids differ, sec 1284: a member's line is filed on every other
 * member's node under a hash of its sealing host and its id
 * (`fzn_group_lines_filed_id`), while its author's devices hold it by the
 * id itself, so a reference to an author's own line and one to another's
 * do not yet resolve alike. They ride the ordinary text, as a sticker's
 * and an attachment's references do:
 *
 *     fzn:reply/<id hex> <text>
 *     fzn:react/<id hex> <reaction>
 *     fzn:react/<id hex>
 *     fzn:unsend/<id hex>
 *     fzn:edit/<id hex> <text>
 *     fzn:vote/<id hex> <choices>
 *     fzn:poll-end/<id hex>
 *     fzn:pin/<id hex>
 *
 * So both inherit delivery, settlement, a group's sealing and the buckets,
 * and nothing a node stores or lists changes. THE CLIENT READS THEM: a
 * reply is shown with the line it answers, when that line is at hand, and
 * a reaction is folded under the line it names rather than shown as a line
 * of its own -- each sender's newest reaction to a line standing, and one
 * with no reaction taking the sender's back. A client that knows neither
 * shows the text as it is, prefix and all.
 *
 * ONE SPELLING: the id in lower-case hex, one space before what follows.
 * A REPLY'S TEXT is whatever follows, at least one byte, which may itself
 * be a sticker's reference. A REACTION is 1 to FZN_MESSAGE_REACTION_MAX bytes with
 * no space and no control byte -- an emoji, or a short word.
 */
#ifndef FZN_MESSAGES_REPLY_H
#define FZN_MESSAGES_REPLY_H

#include <stddef.h>
#include <stdint.h>

#include "line.h"

#define FZN_MESSAGE_REPLY_SCHEME "fzn:reply/"
#define FZN_MESSAGE_REACTION_SCHEME "fzn:react/"
/* The scheme, the id in hex and the space before the text. */
#define FZN_MESSAGE_REPLY_HEAD_LEN (10u + 2u * FZN_MESSAGE_ID_LEN + 1u)
#define FZN_MESSAGE_REACTION_MAX 32u
#define FZN_MESSAGE_UNSEND_SCHEME "fzn:unsend/"
#define FZN_MESSAGE_UNSEND_LEN (11u + 2u * FZN_MESSAGE_ID_LEN)
/* HOW LONG AFTER IT WAS SENT A LINE MAY BE TAKEN BACK, sec 1284, the
 * holder's: an hour, by the sender's own times for both. */
#define FZN_MESSAGE_UNSEND_WINDOW_MS (60u * 60u * 1000u)

#ifdef __cplusplus
extern "C" {
#endif

/* A REPLY TO `id`: `fzn:reply/ID TEXT` into `out`, NUL ended -- its length,
 * or 0 for no text or a room too small. */
size_t fzn_message_reply_write(const uint8_t id[FZN_MESSAGE_ID_LEN], const char *text, size_t text_len,
                               char *out, size_t cap);

/* `text` READ AS A REPLY: 1 with the line answered in `id` and its own
 * text from `*at`, or 0 -- the text is then the ordinary line it is. */
int fzn_message_reply_parse(const char *text, size_t len, uint8_t id[FZN_MESSAGE_ID_LEN], size_t *at);

/* A LINE'S OWN TEXT, sec 1355: a reply's or an edit's (sec 1783) after its
 * head, any other line's whole -- what a sticker's or a file's reference is read from, so a reply
 * carrying one is granted and fetched as the plain line is. A reaction's
 * text is never a reference, and is handed back whole. */
const char *fzn_message_own_text(const char *text, size_t len, size_t *own_len);

/* THE WORDS THAT COME WITH A FILE, sec 2290: a line's own text that begins as a file's
 * reference does (`messages/attachment.h`) and goes on after a newline. Where they begin in
 * `text`; `len` for a file sent with none; 0 for a text that names no file. Whether the
 * reference itself can be read is `fzn_attachment_parse`'s to say. */
size_t fzn_message_caption_at(const char *text, size_t len);

/* THE REFERENCE `ref` WITH `words`: `REF\nWORDS` into `out`, NUL ended, or the reference as
 * it is where there are none. Its length, or 0 for a room too small. */
size_t fzn_message_caption_write(const char *ref, size_t ref_len, const char *words, size_t words_len, char *out,
                                 size_t cap);

/* A LINE'S OWN TEXT AS AN EDIT LEAVES IT, NUL ended: the edit's, except that A LINE THAT SENT
 * A FILE KEEPS IT, and only its words are the edit's. An edit that names a file itself gives
 * what words come with that one, and the file it names counts for nothing: so the bare
 * reference takes the words away, and no edit puts another file in the place of the one sent.
 * Its length, or 0 for a room too small. `out` is neither of the two. */
size_t fzn_message_edited(const char *own, size_t own_len, const char *edit, size_t edit_len, char *out, size_t cap);

/* A REACTION TO `id`: `fzn:react/ID REACTION` into `out`, NUL ended, or with
 * no reaction (`reaction_len` 0) the sender's taken back -- its length, or 0
 * for a reaction this format does not carry or a room too small. */
size_t fzn_message_reaction_write(const uint8_t id[FZN_MESSAGE_ID_LEN], const char *reaction,
                                  size_t reaction_len, char *out, size_t cap);

/* `text` READ AS A REACTION: 1 with the line in `id` and the reaction from
 * `*at`, `*reaction_len` bytes, 0 of them for one taken back; or 0. */
int fzn_message_reaction_parse(const char *text, size_t len, uint8_t id[FZN_MESSAGE_ID_LEN], size_t *at,
                               size_t *reaction_len);

/* AN UNSEND, sec 1284: unlike a reply or a reaction it is NOT the client's
 * to read. It asks the node that receives it to let the line `id` go -- the
 * sender's own, sent within FZN_MESSAGE_UNSEND_WINDOW_MS of it -- and that
 * node honours it only where its user has unsend on (`message/unsend`); it
 * is never filed or listed as a line. `fzn:unsend/ID` into `out`, NUL
 * ended: its length, or 0 for a room too small. */
size_t fzn_message_unsend_write(const uint8_t id[FZN_MESSAGE_ID_LEN], char *out, size_t cap);

/* `text` READ AS AN UNSEND, exactly: 1 with the line in `id`, or 0. */
int fzn_message_unsend_parse(const char *text, size_t len, uint8_t id[FZN_MESSAGE_ID_LEN]);

/* `text` READ AS ANY LINE ABOUT ANOTHER -- a reply, a reaction, an unsend, an edit, a vote,
 * a poll's end or a pin: 1 with
 * the line it names in `id`, or 0. And the same text made to name `id` instead: as long as it
 * was, 1, or 0 where it names none. */
int fzn_message_about(const char *text, size_t len, uint8_t id[FZN_MESSAGE_ID_LEN]);
int fzn_message_about_set(char *text, size_t len, const uint8_t id[FZN_MESSAGE_ID_LEN]);

/* AN EDIT, sec 1783: the sender's own line `id` said again as `text`, within
 * FZN_MESSAGE_EDIT_WINDOW_MS of it by the sender's own times. Like a reply
 * and a reaction it is THE CLIENT'S TO READ: the line is shown with its
 * newest edit's words, marked edited, and the edit is never shown as a line
 * of its own. A CLIENT HONOURS AN EDIT ONLY FROM THE LINE'S OWN WRITER --
 * this user's of this user's line, the contact's of the contact's, one
 * member's of that member's -- since anybody can send the text. Nothing is
 * taken from anybody's store: the first words stay where they were held. */
#define FZN_MESSAGE_EDIT_SCHEME "fzn:edit/"
#define FZN_MESSAGE_EDIT_HEAD_LEN (9u + 2u * FZN_MESSAGE_ID_LEN + 1u)
#define FZN_MESSAGE_EDIT_WINDOW_MS (24u * 60u * 60u * 1000u)
/* HOW FAR AHEAD a word of which the last by its stamp stands may be stamped, sec 2203:
 * further is a clock years off, or not its writer's, and nothing said later would count. */
#define FZN_MESSAGE_AHEAD_MAX_MS (24u * 60u * 60u * 1000u)

/* `fzn:edit/ID TEXT` into `out`, NUL ended: its length, or 0 for no text or
 * a room too small. */
size_t fzn_message_edit_write(const uint8_t id[FZN_MESSAGE_ID_LEN], const char *text, size_t text_len, char *out,
                              size_t cap);

/* `text` READ AS AN EDIT: 1 with the line in `id` and its new words from
 * `*at`, or 0. */
int fzn_message_edit_parse(const char *text, size_t len, uint8_t id[FZN_MESSAGE_ID_LEN], size_t *at);

/*
 * A POLL, sec 2272: a question and what may be answered, a line of its own whose lines are
 * the question and then each option:
 *
 *     fzn:poll/one QUESTION
 *     OPTION
 *     OPTION
 *
 * `one` where each person chooses one, `any` where they may choose several. Like a reaction
 * it is THE CLIENT'S TO READ, and so is what is said of it: a VOTE, `fzn:vote/<id> 1,3`, the
 * options by their places from 1 in rising order, each person's newest standing and one with
 * no choices taking theirs back; and its END, `fzn:poll-end/<id>`, which counts from whoever
 * asked and from nobody else, no vote after it counting. An unknowing client shows the
 * question and the options as they were written, under the scheme.
 *
 * A POLL IS NOT EDITED: changed words under votes already given would say of people what
 * they never answered, so a client passes an edit of one over.
 */
#define FZN_MESSAGE_POLL_SCHEME "fzn:poll/"
#define FZN_MESSAGE_VOTE_SCHEME "fzn:vote/"
#define FZN_MESSAGE_POLL_END_SCHEME "fzn:poll-end/"
#define FZN_MESSAGE_POLL_OPTIONS_MAX 12u
#define FZN_MESSAGE_POLL_OPTION_MAX 100u

typedef struct fzn_message_poll {
	int any; /* several may be chosen */
	const char *question;
	size_t question_len;
	const char *option[FZN_MESSAGE_POLL_OPTIONS_MAX];
	size_t option_len[FZN_MESSAGE_POLL_OPTIONS_MAX];
	size_t options;
} fzn_message_poll_t;

/* `poll` INTO `out`, NUL ended: its length, or 0 for one this format does not carry -- no
 * question, fewer than two options or too many, two that read the same, a control byte, a
 * space at either end -- or a room too small. */
size_t fzn_message_poll_write(const fzn_message_poll_t *poll, char *out, size_t cap);
/* `text` READ AS A POLL, which then points into it: 1, or 0. */
int fzn_message_poll_parse(const char *text, size_t len, fzn_message_poll_t *poll);

/* A VOTE in the poll `id`: `choices` a bit for each option, the first the lowest; 0 takes
 * this user's back. */
size_t fzn_message_vote_write(const uint8_t id[FZN_MESSAGE_ID_LEN], uint32_t choices, char *out, size_t cap);
int fzn_message_vote_parse(const char *text, size_t len, uint8_t id[FZN_MESSAGE_ID_LEN], uint32_t *choices);
/* 1 where `choices` answers `poll`: none past its options, and one only where one is asked. */
int fzn_message_vote_fits(const fzn_message_poll_t *poll, uint32_t choices);

/* THE END of the poll `id`. */
size_t fzn_message_poll_end_write(const uint8_t id[FZN_MESSAGE_ID_LEN], char *out, size_t cap);
int fzn_message_poll_end_parse(const char *text, size_t len, uint8_t id[FZN_MESSAGE_ID_LEN]);

/* `text` SHOWN ON THE LINE IT NAMES and never as one of its own: a reaction, an edit, a vote,
 * a poll's end. */
int fzn_message_folded(const char *text, size_t len);

/* WHAT WAS SAID OF ONE POLL, oldest first, for the count: `who` a number the caller gives
 * each person in the order they are first met, from 0. */
typedef struct fzn_message_poll_said {
	size_t who;
	uint32_t choices;
	uint8_t end;
	uint8_t asker;  /* said by who asked the poll */
	uint8_t stands; /* written: this vote counts */
	size_t newest;  /* the count's own */
} fzn_message_poll_said_t;

/* THE COUNT: which votes stand, how many chose each option and how many people voted, and
 * whether it has ended. Every client that holds the same lines counts the same. */
typedef struct fzn_message_poll_count {
	size_t votes[FZN_MESSAGE_POLL_OPTIONS_MAX];
	size_t people;
	int ended;
} fzn_message_poll_count_t;
void fzn_message_poll_tally(const fzn_message_poll_t *poll, fzn_message_poll_said_t *said, size_t n,
                            fzn_message_poll_count_t *count);

/*
 * HOW LONG THE LINES OF A CONVERSATION STAY, sec 2160, said to the other side as a
 * line of its own: `fzn:fade/SECONDS`, "mine go after this", 0 for "mine stay". A
 * contact's says what their devices do, and asks this user's for nothing: whether
 * theirs do the same is this user's alone. In a group an admin's says what the group
 * wants, and each member's devices do it where that member has said so.
 */
#define FZN_MESSAGE_FADE_SCHEME "fzn:fade/"
/* The least a program offers, and takes from its own user; any is read. */
#define FZN_MESSAGE_FADE_MIN_S 300u
#define FZN_MESSAGE_FADE_MAX_S 31536000u

/* Write one to `out`, ended with a zero: its length, or 0 where `cap` is short or
 * the time is past the bounds. */
size_t fzn_message_fade_write(uint32_t seconds, char *out, size_t cap);
/* 1 where `text` is one, exactly as written above. */
int fzn_message_fade_parse(const char *text, size_t len, uint32_t *seconds);

/*
 * A LINE PINNED FOR EVERYBODY in the conversation, sec 2277: `fzn:pin/<id>`, and
 * `fzn:pin/none` for no line any more. Anybody in it may say so, and the newest by its
 * writer's stamp stands: one line is pinned at a time.
 */
#define FZN_MESSAGE_PIN_SCHEME "fzn:pin/"
/* `id` NULL for none: its length, NUL ended, or 0 where `cap` is short. */
size_t fzn_message_pin_write(const uint8_t *id, char *out, size_t cap);
/* 1 where `text` pins the line `id`, 2 where it pins none, 0 for any other text. */
int fzn_message_pin_parse(const char *text, size_t len, uint8_t id[FZN_MESSAGE_ID_LEN]);

/*
 * SOMEBODY INTRODUCED, sec 2284: `fzn:person/<root> NAME`, a contact of the writer's by the
 * key that is them and the name the writer has them by. It says nothing of where they are.
 * Whoever it is said to may ask that person to be a contact, and the writer's hosts carry
 * the asking (`node/contact_meet.h`).
 */
#define FZN_MESSAGE_PERSON_SCHEME "fzn:person/"
#define FZN_MESSAGE_PERSON_NAME_MAX 32u
/* Its length, NUL ended, or 0 for a name that is none or a room too small. */
size_t fzn_message_person_write(const uint8_t root[32], const char *name, size_t name_len, char *out, size_t cap);
/* 1 where `text` is one, `*name` within it. */
int fzn_message_person_parse(const char *text, size_t len, uint8_t root[32], const char **name, size_t *name_len);

/* 1 for a line no edit changes: a poll, whose votes would answer something else (sec 2272),
 * and somebody introduced, who would be another than was asked for. */
int fzn_message_stands(const char *text, size_t len);

/* WHAT A USER HAS SAID OF THEIR OWN DEVICES in one conversation: a line stamped from
 * `since` on goes `seconds` after it, 0 staying. Oldest first, each until the next,
 * so a line keeps the time that stood when it was written, whatever is said later. */
typedef struct fzn_message_term {
	uint64_t since; /* ms */
	uint32_t seconds;
} fzn_message_term_t;

#define FZN_MESSAGE_TERMS_MAX 6u
/* How long a term is kept past the last line under it, for one still on its way: as long
 * as a line nobody took is tried. */
#define FZN_MESSAGE_TERMS_LATE_MS (7u * 24u * 60u * 60u * 1000u)
#define FZN_MESSAGE_TERMS_LEN_MAX (FZN_MESSAGE_TERMS_MAX * 32u)

/* As a setting keeps them: `SECONDS@SINCE`, a space between two. A length, or 0. */
size_t fzn_message_terms_write(const fzn_message_term_t *t, size_t n, char *out, size_t cap);
/* 1 with `n` of them, in order; 0 for a text that is none. */
int fzn_message_terms_read(const char *text, size_t len, fzn_message_term_t t[FZN_MESSAGE_TERMS_MAX], size_t *n);
/* `seconds` FROM `now` ON put after those of `t`, those no line can be under any more
 * let go; past the most kept, the two oldest are one, of the longer time. */
void fzn_message_terms_say(fzn_message_term_t t[FZN_MESSAGE_TERMS_MAX], size_t *n, uint32_t seconds, uint64_t now);

#ifdef __cplusplus
}
#endif

#endif /* FZN_MESSAGES_REPLY_H */
