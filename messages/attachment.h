/*
 * A FILE SENT IN A CONVERSATION, sec 794: the reference a line's text
 * carries, fuzznet's since the holder's word of 2026-10-31 ("fuzznet owns
 * the attachment reference"), where it was fuzzypickles' own token.
 *
 *     fzn:file/<root hex>/<key hex>/<size> <name>
 *     <words>
 *
 * WORDS MAY COME WITH IT, sec 2290: a newline and then whatever its sender
 * wrote of it, as much a line's own words as any line's are. They are read by
 * `fzn_message_caption_at` (reply.h), not here: nothing of a file is in them.
 * A newline with no words after it is refused, so a file has one spelling.
 *
 * It rides the ordinary text field, as a sticker's reference does (sec
 * 679): so it inherits delivery, settlement, a group's sealing and the
 * buckets, and a client that knows nothing of it still shows a line that
 * says what was sent and how big it is. fuzzypickles' `fzp:file/...`, the
 * same grammar under its own scheme, is still read, so an attachment
 * already sent still resolves; only `fzn:` is written.
 *
 * THE FILE IS NOT FETCHED FOR BEING NAMED. A file can be a gigabyte, and
 * fetching every one anybody sends spends the receiver's bandwidth and
 * disk for them; the size is in the reference so a client can ask first.
 * It is the SENDER'S CLAIM -- a fetch checks the blob's own tree, so a lie
 * fails the fetch -- and a client shows it as one.
 *
 * THE NAME IS FOR DISPLAY AND FOR A DEFAULT, NEVER A PATH TO WRITE: 1 to
 * 64 bytes, no `/` or `\`, no control byte or 0x7f, no leading dot, no
 * space at either end. One that breaks any of those is refused, not
 * cleaned: a name altered unseen is a file saved under something its
 * sender never wrote. The size has no leading zero, so a file has one
 * spelling.
 */
#ifndef FZN_MESSAGES_ATTACHMENT_H
#define FZN_MESSAGES_ATTACHMENT_H

#include <stddef.h>
#include <stdint.h>

#define FZN_ATTACHMENT_ROOT_LEN 32u
#define FZN_ATTACHMENT_KEY_LEN 32u
#define FZN_ATTACHMENT_NAME_MAX 64u
/* "fzn:file/", two hex fields and their separators, at most twenty digits
 * of size, a space and the name: within a line's 512 bytes. */
#define FZN_ATTACHMENT_REF_MAX (9u + 64u + 1u + 64u + 1u + 20u + 1u + FZN_ATTACHMENT_NAME_MAX)

typedef struct fzn_attachment {
	uint8_t root[FZN_ATTACHMENT_ROOT_LEN];
	uint8_t key[FZN_ATTACHMENT_KEY_LEN];
	uint64_t size; /* the sender's claim */
	char name[FZN_ATTACHMENT_NAME_MAX + 1u];
	size_t name_len;
} fzn_attachment_t;

/* THE MOST WORDS A FILE GOES WITH, their marks of whom they name counted: what is left of a
 * line by the longest reference there is, the newline, and a reply's head -- so words that are
 * taken go with any file, in an answer too, and nobody is told a length that hangs on a name. */
#define FZN_ATTACHMENT_WORDS_MAX (512u - 43u - FZN_ATTACHMENT_REF_MAX - 1u)

/* `fzn:file/...` into `out`, NUL ended: 1 with `*len`, or 0 for a name
 * this format does not carry or a room too small. */
int fzn_attachment_format(const fzn_attachment_t *a, char *out, size_t cap, size_t *len);

/* `fzn:file/...` or fuzzypickles' `fzp:file/...` back, whether or not words
 * come with it: 1, or 0 for anything not a whole, well-formed reference --
 * the text is then the ordinary message it is. Every attachment a client
 * shows passes here. */
int fzn_attachment_parse(const char *text, size_t len, fzn_attachment_t *out);

/* A REFERENCE REFUSED FOR ITS NAME HIDING, sec 2089: whole and well formed
 * in every way but that its name holds a sign that turns the writing or
 * draws nothing (`fzn_text_hides`, sec 2071), so `fzn_attachment_parse`
 * refuses it and it is never a file to open. Without this a view showed it
 * as its raw `fzn:file/...` text. `name_shown` is the name with every such
 * sign written as `<U+XXXX>`, so a view may say what was sent without
 * drawing what hides; at most four bytes for each byte of the name. */
#define FZN_ATTACHMENT_NAME_SHOWN_MAX (4u * FZN_ATTACHMENT_NAME_MAX)
typedef struct fzn_attachment_hidden {
	uint64_t size; /* the sender's claim */
	char name_shown[FZN_ATTACHMENT_NAME_SHOWN_MAX + 1u];
	size_t name_shown_len;
} fzn_attachment_hidden_t;

/* 1 where `text` is such a reference, into `out`; 0 for anything else, a
 * reference `fzn_attachment_parse` reads included. */
int fzn_attachment_hidden(const char *text, size_t len, fzn_attachment_hidden_t *out);

/* A REFERENCE REFUSED FOR ANYTHING ELSE, sec 2094: the scheme, `fzn:` or
 * `fzp:`, then two whole fields of 64 lower-case hex digits each ended by
 * `/` -- a file's root and key, written as only a sender writing a
 * reference writes them -- and then what neither `fzn_attachment_parse` nor
 * `fzn_attachment_hidden` reads: a size with a leading zero, a name that is
 * a path, no name at all. 1 for such a reference, never a file to open and
 * no longer shown as its raw text; 0 for anything else, anything less than
 * the scheme and two whole fields included, which is somebody's words. */
int fzn_attachment_unreadable(const char *text, size_t len);

/* A FILE'S KIND BY ITS NAME, sec 1574: the media type its extension
 * says, for the common photographs, tunes, videos and documents -- what a
 * library sorts and filters by when a received file enters it, as a
 * client names a file it adds. NULL for a name this does not know. */
const char *fzn_attachment_kind(const char *name, size_t len);

/* WHETHER A FILE IS A VOICE MESSAGE, by what one is called (sec 1768): `voice-12s.opus`. */
int fzn_attachment_voice(const char *name, size_t len);

/* FROM WHEN WHETHER ONE WAS HEARD IS KEPT, sec 2360, in estate time: 2027-01-02. Of one that came
 * before, a view says nothing, as nobody wrote down whether it was: every old one would be new. */
#define FZN_ATTACHMENT_HEARD_SINCE_MS 1798848000000ull

/* THE NAME FITTED TO `max` BYTES, at most FZN_ATTACHMENT_NAME_MAX, the one rule for the window
 * and the command line (sec 2106): a name that fits is as it is; past it the end of the stem
 * goes, whole characters at a time, and the extension stays -- a short last part after a dot,
 * 16 bytes at most with the dot -- so the receiver still sees what kind of file it is; the stem
 * ends in no space or dot. `name` is UTF-8, already shown as it is (fzn_text_unhidden). Its
 * length written to `out` (`cap` of at least `max`), or (size_t)-1 for a name that is not
 * UTF-8 or a `max` of 0. */
size_t fzn_attachment_name_fit(const char *name, size_t len, size_t max, char *out, size_t cap);

#endif /* FZN_MESSAGES_ATTACHMENT_H */
