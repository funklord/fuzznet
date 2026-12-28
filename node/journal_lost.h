/*
 * WHICH RECORDS ARE LOST HERE, project.md sec 2178: where a stream has a signed "nothing
 * here" (`record/record.h`) in the place of a record that could not be read, a row each.
 *
 * The stream itself says it, and is what is believed: this is the list of those, so that
 * they can be asked of other devices without a stream being read through for them. A row
 * that is gone comes again as its stream is read, once a week at the latest.
 *
 * FOR THIS HOST'S OWN STREAMS IT IS WRITTEN FIRST. What a slot is about to say is in this
 * file, synced and read back, before the slot is touched, so a program stopped between
 * goes on from here: a row whose slot reads as nothing is written again, and one whose
 * slot has a record with another id than the row's was written over by a build that
 * knows nothing of this (`fzn_node_journal_over`).
 *
 * SIGNED BY THIS HOST'S OWN KEY over a hash of the whole, as `journal_place.h`'s file is.
 */
#ifndef FZN_NODE_JOURNAL_LOST_H
#define FZN_NODE_JOURNAL_LOST_H

#include <stddef.h>
#include <stdint.h>

#include "../chain/chain.h"
#include "../record/record.h"
#include "../session/commitment.h"

typedef struct fzn_journal_lost {
	uint8_t key[FZN_PUBKEY_LEN];
	uint32_t stream;
	uint64_t at; /* where the stream says it */
	uint64_t seq; /* the number it had: `at`, but for one that was put aside and lost */
	uint8_t id[FZN_RECORD_ID_LEN]; /* its own, and the one's before it, or unknown */
	uint8_t before[FZN_RECORD_ID_LEN];
	uint64_t when; /* not written after this, milliseconds since 1970 */
	int gone; /* put aside and lost: FZN_RECORD_GONE's */
	uint64_t found, said; /* when it was, seconds since 1970, and when the person was told, or 0 */
	int old; /* not in the file: an earlier run listed it */
} fzn_journal_lost_t;

typedef struct fzn_journal_lost_list {
	fzn_journal_lost_t *rows; /* by key, stream and `at` */
	size_t n, room;
	int unsaved;
} fzn_journal_lost_list_t;

/* A FILE claiming more is not read: a bound on a corrupt count. */
#define FZN_JOURNAL_LOST_MAX (1u << 24)

/* THE FIRST ROW at or after (`key`, `stream`, `at`), its index: `n` past the last. */
size_t fzn_journal_lost_from(const fzn_journal_lost_list_t *l, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream,
                             uint64_t at);

/* THE ROW of record `at`, or NULL. */
fzn_journal_lost_t *fzn_journal_lost_of(const fzn_journal_lost_list_t *l, const uint8_t key[FZN_PUBKEY_LEN],
                                        uint32_t stream, uint64_t at);

/* ONE MORE, or in the place of the one there, said if that was: NULL for no memory. Every
 * row got before may have moved. */
fzn_journal_lost_t *fzn_journal_lost_add(fzn_journal_lost_list_t *l, const fzn_journal_lost_t *row);

/* THOSE of `key`'s `stream` in [`from`, `below`) let go: how many. */
size_t fzn_journal_lost_drop(fzn_journal_lost_list_t *l, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream,
                             uint64_t from, uint64_t below);

/* ALL OF THEM over `path`, signed, synced and read back: 1, or 0 with what was there left. */
int fzn_journal_lost_save(fzn_journal_lost_list_t *l, const char *path, const uint8_t own[FZN_PUBKEY_LEN],
                          const fzn_sign_ops_t *sign, const fzn_hash_ops_t *hash);

/* WHAT `path` SAYS, signed by `own`: how many, 0 where it is absent or not as saved. */
size_t fzn_journal_lost_load(fzn_journal_lost_list_t *l, const char *path, const uint8_t own[FZN_PUBKEY_LEN],
                             const fzn_sign_ops_t *sign, const fzn_hash_ops_t *hash);

void fzn_journal_lost_free(fzn_journal_lost_list_t *l);

#endif /* FZN_NODE_JOURNAL_LOST_H */
