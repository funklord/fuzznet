/*
 * THE ROWS A START READS, in one file, project.md sec 2281.
 *
 * A store has a file to a row. A start reads a few rows for every host of the estate, and
 * every record held: on a disk that has to move its head for each, and after a boot none of
 * them is in memory, 20,000 rows were four minutes before the first answer. Asking how
 * 20,000 files stand, in the order of their numbers, is four to ten seconds, as those
 * answers lie together. So what a start read is written into one file, read whole by the
 * next one, and a row is given from it WHERE ITS OWN FILE STANDS AS IT DID: its number,
 * its size, and when it was last changed.
 *
 * THE ROWS' OWN FILES STAY THE STORE. Nothing is found here that they do not hold; a power
 * cut, a backup put back or a copy of the directory leaves rows that do not match, which
 * are read from their own. Each entry has a check of its own, as the file is not synced.
 *
 * ONLY THE KINDS ITS CALLER NAMES, and a device's own secrets are not to be among them: a
 * row changed or let go is blanked here as it happens, and still it is a second copy.
 *
 * WHICH ROWS is found by watching: what is loaded while the start is on, and what is saved
 * later of a kind a start reads all of, `FZN_START_ROWS_ALL`. Of one it reads a part of,
 * `FZN_START_ROWS_GATHERED`, what is loaded while `gathering` is set.
 */
#ifndef FZN_PERSIST_START_ROWS_H
#define FZN_PERSIST_START_ROWS_H

#include <stdio.h>

#include "persist_file.h"
#include "../session/commitment.h"

/* A longer row is left to its own file, and so is what would make this one longer. */
#define FZN_START_ROW_MAX 4096u
#define FZN_START_ROWS_FILE_MAX (64u * 1024u * 1024u)

typedef enum fzn_start_rows_kind {
	FZN_START_ROWS_NOT = 0,
	FZN_START_ROWS_ALL = 1,
	FZN_START_ROWS_GATHERED = 2
} fzn_start_rows_kind_t;

struct fzn_start_row_at;

typedef struct fzn_start_rows {
	fzn_persist_file_t *store;
	const fzn_persist_ops_t *base;
	const fzn_hash_ops_t *hash;
	uint8_t kinds[FZN_PERSIST_FILE_SLOT_MAX + 1u];
	char path[512];
	struct fzn_start_row_at *rows;
	uint32_t *index; /* a row's place in `rows` and one, by its slot and subject */
	size_t n, room, index_len;
	uint8_t *bytes; /* the file, while the start is on */
	int fd;         /* and open, to blank what changes */
	int starting;
	int gathering; /* set by the caller round what reads a gathered kind's rows */
	int lost;              /* the file is gone from under the rows it holds, and is to be written */
	size_t held, short_of; /* rows the file has as they are, and rows it ought to have */
	size_t served;         /* given from it in this run */
	FILE *out;             /* the next one, being written */
	size_t next;
	uint32_t out_len;
} fzn_start_rows_t;

/* `start/rows` of `store`'s directory read, and every row it has held against its own file:
 * `ops` are `store`'s, with what stands given from memory until `fzn_start_rows_over`.
 * `kinds` is copied. Works with no file there, and with no memory as `store` alone. */
void fzn_start_rows_open(fzn_start_rows_t *r, fzn_persist_file_t *store, const fzn_hash_ops_t *hash,
                         const uint8_t kinds[FZN_PERSIST_FILE_SLOT_MAX + 1u], fzn_persist_ops_t *ops);

/* THE START IS OVER: the file's memory let go, and no row given from it any more. */
void fzn_start_rows_over(fzn_start_rows_t *r);

/* THE FILE WRITTEN ANEW, for the next start, `budget_ms` of it at a time: 1 while there is
 * more, 0 once it is there, -1 where it could not be written. */
int fzn_start_rows_write(fzn_start_rows_t *r, unsigned budget_ms);

/* A write given up, and everything closed and let go. */
void fzn_start_rows_close(fzn_start_rows_t *r);

#endif /* FZN_PERSIST_START_ROWS_H */
