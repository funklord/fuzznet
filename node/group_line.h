/*
 * A GROUP LINE IN TRANSIT, project.md sec 628: step 5b's second part on
 * sec 627's epochs, laid out as `node/group_line.situ`.
 *
 * WHAT IT SAYS, in the clear: the group, the group epoch it is sealed in,
 * the member who wrote it (a user's root), the host that sealed it, the
 * line's id and when it was written. Sealed: the text.
 *
 * THE KEY is the hash of a label, the epoch's secret and the sealing host:
 * one key per host per epoch, so two hosts of one user -- one sender --
 * never share a key, and a random 24-byte nonce per line keeps a key from
 * repeating one. Every member's host holds the epoch's secret, so every
 * member reads every line of an epoch it was given, and none of an epoch
 * after it left.
 *
 * NOT SIGNED, fuzzypickles' deniability decision for group lines (sec
 * 625): whoever holds the secret could seal a line naming any member. What
 * a receiver checks is that the line opens under the epoch's secret, and
 * for the current epoch that its host is a host the log lists for the
 * member it names (`fzn_group_line_admit`). An older epoch's host may have
 * left the log since, so there the line's opening is the whole check.
 *
 * HOW MANY LINES A HOST HAS NUMBERED IS SIGNED, sec 2203, by the host itself
 * and apart from any line (`fzn_group_last_t`): a line's place is no part of
 * what is sealed, and whoever passed the line on could say any. The word
 * names no line and no text, so it proves none was written by anybody.
 *
 * The group epoch is a count of membership changes (`node/group_log.h`),
 * not the month `messages/` calls an epoch.
 */
#ifndef FZN_NODE_GROUP_LINE_H
#define FZN_NODE_GROUP_LINE_H

#include <stddef.h>
#include <stdint.h>

#include "group_log.h"
#include "../session/aead.h"
#include "../session/random.h"

#define FZN_GROUP_LINE_VERSION 1u
#define FZN_GROUP_LINE_ID_LEN 16u
/* The most text a line carries: as much as `messages/` files. */
#define FZN_GROUP_LINE_TEXT_MAX 512u
#define FZN_GROUP_LINE_HEAD_LEN                                                             \
	(1u + FZN_GROUP_ID_LEN + 4u + FZN_PUBKEY_LEN + FZN_PUBKEY_LEN + FZN_GROUP_LINE_ID_LEN + 8u)
#define FZN_GROUP_LINE_MAX                                                                  \
	(FZN_GROUP_LINE_HEAD_LEN + FZN_AEAD_NONCE_LEN + 2u + FZN_GROUP_LINE_TEXT_MAX         \
	 + FZN_AEAD_TAG_LEN)

typedef enum fzn_group_line_err {
	FZN_GROUP_LINE_OK = 0,
	FZN_GROUP_LINE_ERR_MALFORMED = -1, /* a null, a field out of range, no room */
	FZN_GROUP_LINE_ERR_SHAPE = -2,     /* bytes that are not a group line */
	FZN_GROUP_LINE_ERR_OPEN = -3,      /* not sealed under this secret, or altered */
	FZN_GROUP_LINE_ERR_STRANGER = -4,  /* its sender or host is not the group's */
	FZN_GROUP_LINE_ERR_OPS = -5        /* the hash, the AEAD or the randomness refused */
} fzn_group_line_err_t;

const char *fzn_group_line_err_str(fzn_group_line_err_t err);

typedef struct fzn_group_line {
	uint8_t group[FZN_GROUP_ID_LEN];
	uint32_t epoch;
	uint8_t sender[FZN_PUBKEY_LEN]; /* the member who wrote it */
	uint8_t host[FZN_PUBKEY_LEN];   /* the host that sealed it */
	uint8_t id[FZN_GROUP_LINE_ID_LEN];
	uint64_t stime;
	uint8_t text[FZN_GROUP_LINE_TEXT_MAX];
	size_t text_len;
} fzn_group_line_t;

/* SEAL `line`'s text under epoch `line->epoch`'s `secret`, a nonce drawn
 * from `rng`, into `out`. */
fzn_group_line_err_t fzn_group_line_seal(const fzn_group_line_t *line,
                                         const uint8_t secret[FZN_GROUP_SECRET_LEN],
                                         const fzn_hash_ops_t *hash, const fzn_aead_ops_t *aead,
                                         const fzn_random_ops_t *rng, uint8_t *out, size_t cap,
                                         size_t *len);

/* THE CLEAR HEAD of a line's bytes -- group, epoch, sender, host, id,
 * stime -- into `out`, its text empty: what a receiver needs to find the
 * secret it opens under. */
fzn_group_line_err_t fzn_group_line_peek(const uint8_t *bytes, size_t len,
                                         fzn_group_line_t *out);

/* OPEN a line's bytes under `secret` into `out`, head and text. */
fzn_group_line_err_t fzn_group_line_open(const uint8_t *bytes, size_t len,
                                         const uint8_t secret[FZN_GROUP_SECRET_LEN],
                                         const fzn_hash_ops_t *hash, const fzn_aead_ops_t *aead,
                                         fzn_group_line_t *out);

/* WHETHER GROUP `g` TAKES `line` as its sender's: the group's, sent in an
 * epoch the group has reached, and in the current epoch its sender a
 * member and its host one the log lists for that member. A line of an
 * older epoch is history: its sender may have left since. STRANGER
 * otherwise. */
fzn_group_line_err_t fzn_group_line_admit(const fzn_group_t *g, const fzn_group_line_t *line);

/* HOW MANY LINES `host` HAS NUMBERED in `group`, by its own signature, sec 2203:
 * `last` of them at `at`, its clock, ms. */
#define FZN_GROUP_LAST_VERSION 1u
#define FZN_GROUP_LAST_LEN (1u + FZN_GROUP_ID_LEN + FZN_PUBKEY_LEN + 4u + 8u + FZN_SIG_LEN)

typedef struct fzn_group_last {
	uint8_t group[FZN_GROUP_ID_LEN];
	uint8_t host[FZN_PUBKEY_LEN];
	uint32_t last;
	uint64_t at;
} fzn_group_last_t;

/* SAID by `said->host`, whose key `sign` signs with, into `out`. 1, or 0. */
int fzn_group_last_sign(const fzn_group_last_t *said, const fzn_sign_ops_t *sign, uint8_t out[FZN_GROUP_LAST_LEN]);

/* READ, exactly its length. With `sign`, 0 too where its host did not sign it;
 * NULL is for one read back from this host's own store. */
int fzn_group_last_read(const uint8_t *bytes, size_t len, const fzn_sign_ops_t *sign, fzn_group_last_t *out);

/* ---- A GROUP'S TYPING, sec 1796 ------------------------------------------
 *
 * A MEMBER TYPING is told to the group as a WORD: a group line whose text
 * is one byte, 1 typing or 0 stopped, sealed as any line is, so it opens
 * only to members and its host is one the log lists for its sender. It is
 * never filed. Member hosts pass the words they hold to each other in a
 * line round's talk, GROUPS TYPING (`node/group_line_wire.situ`), and a
 * host hearing a word new to it starts a round, so a word goes a hop in
 * seconds. Each host holds a word FZN_GROUP_TYPING_HEARD_MS from when it
 * heard it, then remembers only its time until FZN_GROUP_TYPING_KEPT_MS,
 * so a word coming round again is not taken as new; one written more than
 * FZN_GROUP_TYPING_OLD_MS ago, or stamped as far ahead, is not taken at all. Only a group of at most
 * FZN_GROUP_TYPING_MEMBERS_MAX members is told -- the holder, 2026-12-12. */
#define FZN_GROUP_TYPING_WORD_LEN                                                           \
	(FZN_GROUP_LINE_HEAD_LEN + FZN_AEAD_NONCE_LEN + 2u + 1u + FZN_AEAD_TAG_LEN)
#define FZN_GROUP_TYPING_WORDS_MAX 64u
#define FZN_GROUP_TYPING_MEMBERS_MAX 50u
#define FZN_GROUP_TYPING_HEARD_MS 15000u
#define FZN_GROUP_TYPING_OLD_MS 60000u
#define FZN_GROUP_TYPING_KEPT_MS 120000u
#define FZN_GROUP_TYPING_HEAD_LEN (2u + FZN_GROUP_ID_LEN + 1u)
#define FZN_GROUP_TYPING_MAX                                                                \
	(FZN_GROUP_TYPING_HEAD_LEN + FZN_GROUP_TYPING_WORDS_MAX * FZN_GROUP_TYPING_WORD_LEN)
/* How many words a table holds and remembers at most, against a flood. */
#define FZN_GROUP_TYPING_HELD_MAX 65536u

/* GROUPS TYPING for `group`: `n` words of FZN_GROUP_TYPING_WORD_LEN, one
 * after another in `words`, at most FZN_GROUP_TYPING_WORDS_MAX. Its length,
 * or 0 when it does not fit `cap` or a word is not a line's shape. */
size_t fzn_group_typing_write(const uint8_t group[FZN_GROUP_ID_LEN], const uint8_t *words, size_t n,
                              uint8_t *out, size_t cap);

/* READ GROUPS TYPING, exactly its length: the group, and `*words` pointing
 * at `*n` words in `bytes`. 1, or 0 for anything else. */
int fzn_group_typing_read(const uint8_t *bytes, size_t len, uint8_t group[FZN_GROUP_ID_LEN],
                          const uint8_t **words, size_t *n);

/* WHETHER an opened line is a typing word: its text one byte, 0 or 1. */
int fzn_group_typing_is_word(const fzn_group_line_t *line);

typedef struct fzn_group_typing_held {
	uint8_t group[FZN_GROUP_ID_LEN];
	uint8_t host[FZN_PUBKEY_LEN];
	uint8_t sender[FZN_PUBKEY_LEN];
	uint64_t stime;    /* the sender's time, which only grows */
	uint64_t heard_ms; /* this host's, when it took the word */
	int typing;
	int lapsed; /* its HEARD_MS ran out, and the sweep has seen it */
	uint8_t word[FZN_GROUP_TYPING_WORD_LEN];
} fzn_group_typing_held_t;

typedef struct fzn_group_typing_table {
	fzn_group_typing_held_t *held;
	size_t n, cap;
} fzn_group_typing_table_t;

void fzn_group_typing_free(fzn_group_typing_table_t *t);

/* TAKE the word `word`, opened into `line` and admitted by the caller, heard
 * at `now_ms`: 1 when it is new here, for the caller to pass on; 0 when it
 * is not a word, is older than one held from its host, is too old, or there
 * is no room. `*changed`, when not NULL, is set when whether its sender is
 * shown typing in the group changed. */
int fzn_group_typing_take(fzn_group_typing_table_t *t, const fzn_group_line_t *line,
                          const uint8_t *word, uint64_t now_ms, int *changed);

/* A LINE CAME from `sender` in `group`: its typing there is over. 1 when it
 * had been shown typing. */
int fzn_group_typing_drop(fzn_group_typing_table_t *t, const uint8_t group[FZN_GROUP_ID_LEN],
                          const uint8_t sender[FZN_PUBKEY_LEN], uint64_t now_ms);

/* FORGET what is past FZN_GROUP_TYPING_KEPT_MS, and call `told` once for
 * each group and sender no longer shown typing since the last sweep: a
 * word whose FZN_GROUP_TYPING_HEARD_MS ran out. */
void fzn_group_typing_sweep(fzn_group_typing_table_t *t, uint64_t now_ms,
                            void (*told)(void *ctx, const uint8_t *group, const uint8_t *sender),
                            void *ctx);

/* THE WORDS HELD for `group` still to pass on, those whose host is
 * `except_host` left out when it is not NULL, into `out` (room for `cap`
 * words). How many. */
size_t fzn_group_typing_words(const fzn_group_typing_table_t *t, const uint8_t group[FZN_GROUP_ID_LEN],
                              const uint8_t *except_host, uint64_t now_ms, uint8_t *out, size_t cap);

/* THE GROUPS somebody but `except_sender` is typing in now, each once, into
 * `out`, room for `cap`. How many in all. */
size_t fzn_group_typing_groups(const fzn_group_typing_table_t *t, const uint8_t *except_sender,
                               uint64_t now_ms, uint8_t (*out)[FZN_GROUP_ID_LEN], size_t cap);

/* WHO IS TYPING in `group` now, each sender once, `except_sender` left out
 * when not NULL: into `out`, room for `cap`. How many in all. */
size_t fzn_group_typing_who(const fzn_group_typing_table_t *t, const uint8_t group[FZN_GROUP_ID_LEN],
                            const uint8_t *except_sender, uint64_t now_ms, uint8_t (*out)[FZN_PUBKEY_LEN],
                            size_t cap);

#endif /* FZN_NODE_GROUP_LINE_H */
