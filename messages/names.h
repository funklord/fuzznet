/*
 * WHOM A GROUP'S LINE NAMES, sec 2156: `@anna` in its words and, after them,
 * the member each stands for by key. A name is each user's own for another
 * (sec 516), so the words alone name nobody: the one named would not know it,
 * and two who call one member differently would read two people.
 *
 *     WORDS fzn:names/<hex of a fzn_message_names, messages/names_record.situ>
 *
 * It rides the text, as a reply and a file do (`messages/reply.h`), so it is
 * sealed, delivered and kept as the line is; and it comes AFTER the words,
 * where theirs come before, so that a client that knows none of this shows
 * what was said first and the mark after it. In a reply or an edit it is the
 * end of that line's own text.
 *
 * ANYBODY IN THE GROUP WRITES THESE, so a mark is read whole or not at all:
 * each inside the words and after the one before it, at an `@`, its two ends
 * at a letter's boundary. One that is not is no mark, and the line is the
 * words it came as. What it may still do is say `@anna` of somebody else's
 * key: a reader shows its own name for the key, never the writer's word for it.
 */
#ifndef FZN_MESSAGES_NAMES_H
#define FZN_MESSAGES_NAMES_H

#include <stddef.h>
#include <stdint.h>

#define FZN_MESSAGE_NAMES_SCHEME "fzn:names/"
/* The most a line names: ten take 395 of its 512 bytes. */
#define FZN_MESSAGE_NAMES_MAX 10u
/* The first bytes of the member's root key, which stand for it. */
#define FZN_MESSAGE_NAMES_KEY_LEN 16u
/* What `n` names add after a line's words, the space before them counted. */
#define FZN_MESSAGE_NAMES_TAIL_LEN(n) (1u + 10u + 2u * (2u + 19u * (n)))

/* `len` bytes of the text from `at`, its `@` the first, that stand for the
 * member whose root key begins with `key`. */
typedef struct fzn_message_name {
	uint16_t at;
	uint8_t len;
	uint8_t key[FZN_MESSAGE_NAMES_KEY_LEN];
} fzn_message_name_t;

typedef struct fzn_message_names {
	size_t words_len; /* the text without the marks */
	size_t n;
	fzn_message_name_t mark[FZN_MESSAGE_NAMES_MAX];
} fzn_message_names_t;

/* `text`, A LINE'S OWN (`fzn_message_own_text`), READ FOR ITS MARKS: 1 with
 * them, each `at` from the beginning of `text`, where what is written counts from
 * the words a file came with if it sent one (sec 2290), or 0 with none and `words_len` the whole of it. */
int fzn_message_names_parse(const char *text, size_t len, fzn_message_names_t *out);

/* THE WORDS AND THEIR MARKS as one text into `out`, NUL ended: its length,
 * or 0 where a mark is none that would be read, or there is no room. No
 * marks, and it is the words. */
size_t fzn_message_names_write(const char *words, size_t len, const fzn_message_name_t *marks, size_t n, char *out,
                               size_t cap);

/* WHETHER THE LINE `text` NAMES the user whose root key is `user`: a whole
 * line as stored, a reply's head and all. */
int fzn_message_names_user(const char *text, size_t len, const uint8_t user[32]);

/* A LINE'S OWN WORDS, without a reply's or an edit's head or any marks: what
 * is searched and quoted. */
const char *fzn_message_own_words(const char *text, size_t len, size_t *words_len);

/* WHAT THE READER CALLS the member of `key`, whom the writer called `as`,
 * both without the `@`, into `out`: its length, or 0 to leave what was
 * written. */
typedef size_t (*fzn_message_name_of_t)(void *ctx, const uint8_t key[FZN_MESSAGE_NAMES_KEY_LEN], const char *as,
                                        size_t as_len, char *out, size_t cap);

/* FOR ONE THE READER HAS NO NAME FOR: the writer's word and the first of the
 * key's digits, `anna (1a2b3c4d)`, so that a member cannot pass a stranger's
 * key off as somebody the reader knows. 0 where there is no room. */
size_t fzn_message_name_unknown(const uint8_t key[FZN_MESSAGE_NAMES_KEY_LEN], const char *as, size_t as_len, char *out,
                                size_t cap);

/* Room for any line said, each name in it as long as a contact's may be. */
#define FZN_MESSAGE_NAMES_SAID_MAX (512u + 80u * FZN_MESSAGE_NAMES_MAX)

/* THE WORDS AS THIS READER READS THEM: `text`, a line's own, its marks gone
 * and each name in it the reader's own, into `out`, NUL ended. Its length.
 * With no room for a reader's longer names, the words as they were written,
 * cut at a letter where even they do not fit. */
size_t fzn_message_names_say(const char *text, size_t len, fzn_message_name_of_t name_of, void *ctx, char *out,
                             size_t cap);

/* SOMEBODY WHO MAY BE NAMED: a member as this user's names go. */
typedef struct fzn_message_person {
	const char *name;
	size_t name_len;
	const uint8_t *key; /* the root key, its first 16 bytes read */
} fzn_message_person_t;

/* WHOM `words` NAME AMONG `people`, as a person types it: each `@` at a
 * word's start followed by a whole name of one of them -- the longest that
 * fits, whatever its case. A NAME TWO OF THEM HAVE stands for whichever was
 * chosen for it: `chosen`, keys in the order they were chosen, each taken
 * once and the last kept; for nobody where none was. The marks into `out`, at
 * most `cap`, in order; how many there are in all. */
size_t fzn_message_names_find(const char *words, size_t len, const fzn_message_person_t *people, size_t n_people,
                              const uint8_t *const *chosen, size_t n_chosen, fzn_message_name_t *out, size_t cap);

/* `words` AS THEY ARE SENT: with the marks of whom they name, as `_find` finds
 * them, into `out`, NUL ended. Its length, the words' own where they name
 * nobody; 0 where they name more than a line does, or there is no room. */
size_t fzn_message_names_mark(const char *words, size_t len, const fzn_message_person_t *people, size_t n_people,
                              const uint8_t *const *chosen, size_t n_chosen, char *out, size_t cap);

#endif /* FZN_MESSAGES_NAMES_H */
