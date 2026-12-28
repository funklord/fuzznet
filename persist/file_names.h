/*
 * THE NAMES A STORE'S WALKS ASK FOR, kept across a start, project.md sec 2178.
 *
 * A store has a file to a row, and `persist/persist_file.h`'s index knows which rows
 * there are by reading the directory once (sec 936): at a hundred thousand lines that is
 * four hundred thousand names, read and sorted before a start's first answer, for walks of
 * slots that hold a dozen between them. The lines' own rows are found by name and never
 * walked. So the names of the slots that are walked go into a file, and a start takes the
 * index from there.
 *
 * IT SPEAKS OF ONE DIRECTORY AT ONE MOMENT: its number and both its times, which every
 * file made, renamed or removed in it moves, by whatever program, and a copy or a store
 * put back from a backup does not have. Anything else and it is passed over, and the
 * directory read as before. It is removed before this run's next write as well: a clock
 * that has not ticked since would let a changed directory pass for this one.
 *
 * NOT SYNCED, being worth nothing but time: a hash of the whole says that it is whole.
 */
#ifndef FZN_PERSIST_FILE_NAMES_H
#define FZN_PERSIST_FILE_NAMES_H

#include "persist_file.h"
#include "../session/commitment.h"

/* THE MOST NAMES IN IT, as it is written again after every few writes: a slot that would
 * take it past them is left out, and read with the directory. */
#define FZN_FILE_NAMES_MAX 65536u

typedef struct fzn_file_names_file {
	fzn_persist_file_t *store;
	const fzn_hash_ops_t *hash;
	char path[512];
	int there; /* it stands as the store does */
} fzn_file_names_file_t;

/* `store`'s INDEX TAKEN FROM ITS FILE, `start/names` in its directory, a directory made
 * here so that writing it moves nothing of the store's: 1, or 0 where there is none that speaks of the directory as it stands.
 * `store` has its index on, and `f` must not move. */
int fzn_file_names_load(fzn_file_names_file_t *f, fzn_persist_file_t *store, const fzn_hash_ops_t *hash);

/* WRITTEN AS THE INDEX STANDS: 1 when it is there and right, 0 where the directory was
 * moved by another, its time is one a change could leave alone (`file_time.h`), or it would
 * not be written. May wait two ticks of the clock. */
int fzn_file_names_save(fzn_file_names_file_t *f);

#endif /* FZN_PERSIST_FILE_NAMES_H */
