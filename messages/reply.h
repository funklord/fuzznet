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

/* `text` READ AS ANY LINE ABOUT ANOTHER -- a reply, a reaction, an unsend or an edit: 1 with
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
