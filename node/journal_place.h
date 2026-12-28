/*
 * WHERE A HOST'S STREAMS STOOD, kept across a start, project.md sec 2178.
 *
 * A start read every record the journal holds before it answered anything, and
 * proved each: at two hundred thousand, two to five seconds on the ml350, whatever
 * had come since. Now what a run has read through and proved is written down, a row a
 * stream: from which record to which, the last one's id, and the file as it stood.
 *
 * WHAT A ROW IS WORTH AT THE NEXT START, `node/journal.c` decides, by the store:
 *
 * - the record it ends at is in the store and has that id. Each record names the one
 *   before it by its hash, so that id says what every record under it must be, and a
 *   store of an earlier day, of another host or put right since (`node/mend.h`)
 *   does not have it;
 * - and the file is the one that was read through: its number, its length and both
 *   its times. A file written since, by an older build or a hand, copied, or put back
 *   from a backup has another change time, which no program sets.
 *
 * With both, nothing under the row is read at the start: no program changed it. What a
 * medium lost by itself is looked for later and slowly, `whole` saying when it last was.
 * With the first alone the records under it
 * can still be damaged or missing, though never others, and they are read again:
 * at once, or for a stream whose reader proves what it reads, in steps from the loop.
 *
 * SIGNED BY THIS HOST'S OWN KEY, as `node/verify_memo.h` is, over a hash of the whole:
 * a file that does not read or does not verify is none, and every record is read.
 */
#ifndef FZN_NODE_JOURNAL_PLACE_H
#define FZN_NODE_JOURNAL_PLACE_H

#include <stddef.h>
#include <stdint.h>

#include "../chain/chain.h"
#include "../record/record.h"
#include "../session/commitment.h"

/* A FILE as it stood, all zero for one not known. */
typedef struct fzn_journal_file_state {
	uint64_t inode, size;
	uint64_t modified, changed; /* nanoseconds */
} fzn_journal_file_state_t;

typedef struct fzn_journal_place {
	uint8_t key[FZN_PUBKEY_LEN];
	uint32_t stream;
	uint64_t base, seq; /* the records it speaks of; `seq` 0 for a row passed over */
	uint8_t id[FZN_RECORD_ID_LEN]; /* record `seq`'s */
	fzn_journal_file_state_t file;
	/* WHEN IT WAS LAST READ FROM ITS BASE TO HERE, seconds since 1970, 0 for not known: a
	 * medium that loses a byte moves no time, so once in a while it is read all the same. */
	uint64_t whole;
	/* HOW FAR SUCH A READING HAS COME: the next record, 0 for none begun, and the id the
	 * one before it has. */
	uint64_t at;
	uint8_t before[FZN_RECORD_ID_LEN];
	/* NOT IN THE FILE. `checking`: what is from `at` on is not proved yet. `began`: the
	 * file when the reading began. `synced`: how far the stream went when its file was
	 * last synced, and `fresh` the file then. */
	int checking;
	fzn_journal_file_state_t began, fresh;
	uint64_t synced;
} fzn_journal_place_t;

/* RECORDS OF THIS HOST'S OWN THAT BROKE, `n` of them from `from` on: gone from the disk or
 * changed there, with nobody yet to give them back. Kept in the file, as each is said once
 * and not at every start, and as the stream is not read again for them. */
typedef struct fzn_journal_break {
	uint32_t stream;
	uint64_t from, n;
	uint8_t before[FZN_RECORD_ID_LEN]; /* the record's before the first */
	int said;
} fzn_journal_break_t;

typedef struct fzn_journal_places {
	fzn_journal_place_t *rows; /* by key and stream */
	size_t n, room;
	fzn_journal_break_t *breaks;
	size_t n_breaks, breaks_room;
} fzn_journal_places_t;

/* A FILE claiming more than this is not read, as FZN_VERIFY_MEMO_HELD_MAX: a bound on a
 * corrupt count, and not on what a host may follow. */
#define FZN_JOURNAL_PLACES_MAX (1u << 24)

/* `key`'s `stream`'s row, or NULL. */
fzn_journal_place_t *fzn_journal_place_of(const fzn_journal_places_t *p, const uint8_t key[FZN_PUBKEY_LEN],
                                          uint32_t stream);

/* A ROW FOR IT, all zero but its key and stream where there was none: NULL for no memory.
 * Every row got before may have moved. */
fzn_journal_place_t *fzn_journal_place_add(fzn_journal_places_t *p, const uint8_t key[FZN_PUBKEY_LEN],
                                           uint32_t stream);

/* THE BREAK record `seq` of this host's `stream` is in, or NULL. */
fzn_journal_break_t *fzn_journal_break_of(const fzn_journal_places_t *p, uint32_t stream, uint64_t seq);

/* THOSE `n` BROKE, any they overlap in their place: said already only where the same were.
 * NULL for no memory. */
fzn_journal_break_t *fzn_journal_break_add(fzn_journal_places_t *p, uint32_t stream, uint64_t from, uint64_t n,
                                           const uint8_t before[FZN_RECORD_ID_LEN]);

/* THOSE OF `stream` that begin in [`from`, `below`) let go. */
void fzn_journal_breaks_drop(fzn_journal_places_t *p, uint32_t stream, uint64_t from, uint64_t below);

/* THE `n` ROWS IN ORDER, as `fzn_journal_place_of` wants them. */
void fzn_journal_places_sort(fzn_journal_place_t *rows, size_t n);

int fzn_journal_file_state_same(const fzn_journal_file_state_t *a, const fzn_journal_file_state_t *b);
int fzn_journal_file_state_known(const fzn_journal_file_state_t *a);

/* EVERY ROW, signed with `sign`, written whole over `path`. 1, or 0 with whatever was
 * there left alone. */
int fzn_journal_places_save(const fzn_journal_places_t *p, const char *path, const fzn_sign_ops_t *sign,
                            const fzn_hash_ops_t *hash);

/* WHAT `path` SAYS, signed by `own`: how many rows, 0 when it is absent or any of it is
 * not as it was saved. */
size_t fzn_journal_places_load(fzn_journal_places_t *p, const char *path, const uint8_t own[FZN_PUBKEY_LEN],
                               const fzn_sign_ops_t *sign, const fzn_hash_ops_t *hash);

void fzn_journal_places_free(fzn_journal_places_t *p);

/* A FILE A START GOES BY, whose last FZN_SIG_LEN bytes are this host's signature over a
 * hash of the rest: signed and written whole over `path`, synced, 1 or 0. */
int fzn_journal_signed_write(const char *path, uint8_t *file, size_t len, const fzn_sign_ops_t *sign,
                             const fzn_hash_ops_t *hash);

/* AND READ: `*len` bytes for the caller to free, from `least` to `most`, once the
 * signature is `own`'s, or NULL. What they say is not looked at. */
uint8_t *fzn_journal_signed_read(const char *path, uint64_t least, uint64_t most, const uint8_t own[FZN_PUBKEY_LEN],
                                 const fzn_sign_ops_t *sign, const fzn_hash_ops_t *hash, size_t *len);

#endif /* FZN_NODE_JOURNAL_PLACE_H */
