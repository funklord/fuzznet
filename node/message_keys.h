/*
 * WHICH CONVERSATION KEYS THE JOURNAL'S LINES WANT, kept across a start, project.md sec
 * 2178.
 *
 * A start has to know which keys it lacks, to ask this user's other devices for them, and
 * which of its own it gives them (`node/messages.h`). It learned that by reading every line
 * the journal holds, in steps from the loop (sec 2170): of a hundred thousand, 135 MB read
 * from the disk and more than half a second's work at each start, for a list with a row to a
 * conversation, a month and a device. So the rows are written down, with how far into each
 * device's lines they speak for.
 *
 * WHAT A ROW SAYS is only that a line is under that key. Whether the key is held, the
 * conversation kept and its month still there is asked of the store when the row is taken
 * in, exactly as of a line read, so nothing here goes stale by any of those moving.
 *
 * BELIEVED FOR A DEVICE whose record at the place it ends has the id it had: that id says
 * what every record under it is (`node/journal_place.h`). Of any other device the lines are
 * read. A row whose last line has been cut from the journal is let go, as reading would not
 * find it. Signed by this host's own key.
 */
#ifndef FZN_NODE_MESSAGE_KEYS_H
#define FZN_NODE_MESSAGE_KEYS_H

#include <stddef.h>
#include <stdint.h>

#include "../chain/chain.h"
#include "../record/record.h"
#include "../session/commitment.h"

typedef struct fzn_message_keys_mark {
	uint8_t device[FZN_PUBKEY_LEN];
	uint64_t seq; /* its lines looked through to here */
	uint8_t id[FZN_RECORD_ID_LEN];
} fzn_message_keys_mark_t;

typedef struct fzn_message_keys_place {
	uint8_t contact[FZN_PUBKEY_LEN];
	uint32_t epoch;
	uint8_t device[FZN_PUBKEY_LEN];
	uint64_t newest; /* the last record of a line under it */
	int told;        /* FZN_MESSAGE_KEYS_*, of a row taken from the file */
} fzn_message_keys_place_t;

#define FZN_MESSAGE_KEYS_TOLD 0   /* seen by this run */
#define FZN_MESSAGE_KEYS_WAITS 1  /* its device not come to yet */
#define FZN_MESSAGE_KEYS_UNTOLD 2 /* to be handed out by `fzn_message_keys_next` */

typedef struct fzn_message_keys {
	fzn_message_keys_mark_t *marks;
	size_t n_marks;
	fzn_message_keys_place_t *rows; /* by contact, month and device */
	size_t n, room;
	size_t last;   /* the row last noted: a run of lines has the same */
	size_t untold; /* rows of FZN_MESSAGE_KEYS_UNTOLD */
	size_t at;     /* where `fzn_message_keys_next` is */
	int lost;      /* one was not noted, for no memory: not to be saved */
} fzn_message_keys_t;

/* Bounds on a file's counts, as FZN_JOURNAL_PLACES_MAX is. */
#define FZN_MESSAGE_KEYS_MARKS_MAX (1u << 20)
#define FZN_MESSAGE_KEYS_MAX (1u << 24)

/* A LINE OF `device`'s, record `seq`, is under `contact`'s key of `epoch`. */
void fzn_message_keys_note(fzn_message_keys_t *k, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                           const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq);

/* What the file says of `device`, or NULL. */
const fzn_message_keys_mark_t *fzn_message_keys_mark_of(const fzn_message_keys_t *k,
                                                        const uint8_t device[FZN_PUBKEY_LEN]);

/* THE FILE'S ROWS OF `device`: those with a line from `base` on to be handed out, the
 * others let go; all of them let go where it is not `believed`. */
void fzn_message_keys_device(fzn_message_keys_t *k, const uint8_t device[FZN_PUBKEY_LEN], int believed,
                             uint64_t base);

/* The next row to be handed out, or NULL. */
const fzn_message_keys_place_t *fzn_message_keys_next(fzn_message_keys_t *k);

/* EVERY ROW THIS RUN HAS SEEN handed out once more, as who took them lost some. */
void fzn_message_keys_again(fzn_message_keys_t *k);

/* EVERY ROW and the `n` marks, signed, whole over `path`: 1, or 0. */
int fzn_message_keys_save(const fzn_message_keys_t *k, const fzn_message_keys_mark_t *marks, size_t n,
                          const char *path, const fzn_sign_ops_t *sign, const fzn_hash_ops_t *hash);

/* What `path` says, signed by `own`, into an empty `k`: 1, or 0 with `k` empty still. */
int fzn_message_keys_load(fzn_message_keys_t *k, const char *path, const uint8_t own[FZN_PUBKEY_LEN],
                          const fzn_sign_ops_t *sign, const fzn_hash_ops_t *hash);

void fzn_message_keys_free(fzn_message_keys_t *k);

#endif /* FZN_NODE_MESSAGE_KEYS_H */
