/* Declared beside the backend, as session/aead_monocypher.h is. */
#ifndef FZN_PERSIST_FILE_H
#define FZN_PERSIST_FILE_H

#include "persist.h"

/*
 * A POSIX file-backed store, and the DEFAULT one -- a consumer should not
 * have to write this to use the library.
 *
 * `dir` must outlive the ops and must exist; this creates files inside it and
 * never the directory itself, because creating a directory tree is a policy
 * question (which mode, which owner, whose umask) that belongs to whoever
 * runs the daemon.
 *
 * SEPARATELY COMPILED AND SEPARATELY DISABLEABLE. A target with no filesystem
 * builds without this translation unit and loses nothing else; `persist.h`
 * and everything above it neither include nor reference it.
 */
/* Declared, not included. sec 209. */
struct flog_t;

/* The highest slot this backend can name: two decimal digits. A slot past it
 * is refused by every call rather than folded into another's file. sec 382. */
#define FZN_PERSIST_FILE_SLOT_MAX 99u

typedef struct fzn_persist_file {
	const char *dir;
	fzn_persist_ops_t ops;
	/* Where this store says what happened, or NULL for silence. */
	struct flog_t *log;
	/* WHAT THE DIRECTORY HOLDS, once `fzn_persist_file_index_on` is asked. */
	struct fzn_persist_file_index *index;
	/* WHAT IT DID since it was opened, sec 2260: rows read, rows written, and how long the
	 * writing took, most of it a wait for the disk. For whoever asks what held it. */
	uint64_t rows_read, rows_written, writing_us;
} fzn_persist_file_t;

/*
 * LISTING A SLOT WITHOUT READING THE DIRECTORY, sec 936. Every slot lives in one
 * directory, so a walk of any slot read the names of all of them: a host's whole
 * store, thousands of files, for a slot of two. It was 70 per cent of a group's
 * `add member`, through a walk of one's own siblings.
 *
 * ASKED FOR, as this holds the subjects in memory, 33 bytes a file, for the life of
 * the store: a daemon's. Read in one pass at the first list or walk, and from then
 * on a save and a remove keep it. A directory that changed some other way, as its
 * own time says, is read again, so it can be slower and not wrong; two writers
 * within one tick of that clock are what the claim (`claim/`) already forbids.
 * No memory leaves it off, and the directory is read as before.
 */
void fzn_persist_file_index_on(fzn_persist_file_t *store);

/* ITS MEMORY LET GO, and listing goes back to the directory. */
/* THE INDEX CARRIED OVER A START, sec 2178, by `persist/file_names.h`, which writes it
 * and reads it. What the directory's own number and times are says whether it is as it
 * was then: any file made, renamed or removed in it moves them. */
typedef struct fzn_persist_file_stand {
	uint64_t inode, modified, changed; /* the times in nanoseconds */
} fzn_persist_file_stand_t;

/* HOW THE DIRECTORY STANDS, where the index follows it: 1, or 0 where it does not, or
 * the directory moved by another's doing. */
int fzn_persist_file_index_stands(fzn_persist_file_t *store, fzn_persist_file_stand_t *stand);

/* `slot`'s subjects, sorted, where they have been asked for by this run or the one it
 * took them from: 1, or 0 for a slot nobody walks, whose names are not worth carrying. */
int fzn_persist_file_index_slot(fzn_persist_file_t *store, unsigned slot, const uint8_t (**rows)[FZN_PUBKEY_LEN],
                                size_t *n);

/* THE INDEX AS ANOTHER RUN LEFT IT: slot `slots[i]` holds `rows[i]`, `n` of them sorted by
 * slot and subject, for the slots `known` has a 1 for. A slot not among them is found by
 * reading the directory, when it is walked. 1 when taken, 0 where the directory does not
 * stand as `stand` says, or for no memory: it is read then, as ever. */
int fzn_persist_file_index_take(fzn_persist_file_t *store, const fzn_persist_file_stand_t *stand,
                                const uint8_t known[FZN_PERSIST_FILE_SLOT_MAX + 1u], const uint8_t *slots,
                                const uint8_t (*rows)[FZN_PUBKEY_LEN], size_t n);

/* `fn` CALLED BEFORE THE NEXT ROW IS WRITTEN OR REMOVED, once. */
void fzn_persist_file_index_moving(fzn_persist_file_t *store, void (*fn)(void *ctx), void *ctx);

/* A FILE OF THE CALLER'S OWN written or removed in the directory, which is no row: said
 * before with `done` 0 and after with 1, so that the index does not take it for another's
 * doing, and read every name again. */
void fzn_persist_file_index_beside(fzn_persist_file_t *store, int done);

/* HOW A ROW'S OWN FILE STANDS: its number, when it was last changed in nanoseconds, and how
 * long it is. 1, or 0 where there is none or it cannot be said. A row written again has
 * another file, as every save renames one over the last. */
int fzn_persist_file_row_stands(const fzn_persist_file_t *store, fzn_persist_slot_t slot,
                                const uint8_t *subject, uint64_t *inode, uint64_t *changed, uint64_t *len);

/* How many times the directory was read whole. */
uint64_t fzn_persist_file_index_reads(const fzn_persist_file_t *store);

void fzn_persist_file_index_off(fzn_persist_file_t *store);

/* OUT OF DESCRIPTORS, sec 2263, a store is read and written all the same: the first
 * `fzn_persist_file_init` of a process opens /dev/null, one for all its stores, closed when
 * there is no other to be had and opened again after. A program that closes every
 * descriptor it did not open may close it: there is none kept back then, and no harm. */

/*
 * Give this store somewhere to say what happened, or NULL to silence it.
 *
 * sec 220, and THIS IS THE SEAM WITH THE WIDEST GAP BETWEEN WHAT IT KNOWS AND
 * WHAT IT RETURNS. `load` and `save` are `int`: eleven distinct failures in
 * the save path and five in the load path all leave as `0`, and `errno` --
 * which says whether the disk is full, the directory read-only, or the
 * filesystem out of inodes -- is discarded at the boundary.
 *
 * THE PAIR THAT MATTERS MOST IS IN `load`, and it is not an error at all in
 * one direction. A slot with no file yet and a slot holding a file LARGER
 * THAN THE CALLER'S BUFFER both return `0`. The first is a host's first run.
 * The second is a file in this store's directory, under this store's naming,
 * that this library did not write -- and the comment on that refusal already
 * says "a caller sizing at FZN_PERSIST_MAX should never see this unless the
 * file is not ours". So the module knows the difference and has had no way to
 * say it. ENOENT is reported at INFO and everything else at ERR or WARN.
 *
 * WHAT IS PERSISTED IS WHAT MAKES THE SEVERITIES WHAT THEY ARE: a trust
 * anchor and a prekey secret. A save that fails leaves the previous bytes
 * intact -- the rename is atomic and that is the point -- so nothing is
 * corrupted and the new state is simply not durable, which a host discovers
 * on its next start by re-anchoring. At ERR.
 *
 * Subsystem `persist/file`. The log is borrowed and must outlive this one,
 * and `fzn_persist_file_init` clears it, so set it after init.
 *
 * AN INIT FAILURE IS NOT REPORTED HERE, and the limit is worth stating rather
 * than working around. `fzn_persist_file_init` returns NULL for an absent
 * `dir` or one too deep for a bounded path, and at that moment there is
 * nowhere to put a line: the caller cannot have set a log on a struct whose
 * fields are still whatever its memory held. The NULL is unambiguous -- those
 * are the only two things it means -- which is why this costs nothing.
 */
void fzn_persist_file_set_log(fzn_persist_file_t *store, struct flog_t *log);

/* Point `store` at `dir`. Returns its ops, or NULL if `dir` is absent or too
 * long for a bounded path -- nothing here allocates, so a path has a
 * ceiling and a caller is told rather than truncated. */
const fzn_persist_ops_t *fzn_persist_file_init(fzn_persist_file_t *store, const char *dir);

/*
 * Whether this store holds `slot` for `subject`: FZN_PERSIST_OK when it does,
 * FZN_PERSIST_ERR_ABSENT when it does not, and FZN_PERSIST_ERR_BACKEND when it
 * cannot tell -- a directory it cannot read, a name that is not a file.
 *
 * THE ONE PLACE THIS LIBRARY PRODUCES ABSENT. `load` answers 0 for a slot that
 * is missing and for one it could not read, and the copyright holder decided
 * on 2026-09-04 not to widen that seam (sec 61). So the distinction is asked
 * of the backend that can make it, and only ENOENT is taken to mean absent:
 * every other failure is "could not tell", because the caller's next act on
 * ABSENT may be to generate an identity, and doing that over one that was
 * merely unreadable destroys it. `node/identity.h` is the caller. sec 375.
 */
fzn_persist_err_t fzn_persist_file_holds(const fzn_persist_file_t *store,
                                         fzn_persist_slot_t slot, const uint8_t *subject);

#endif /* FZN_PERSIST_FILE_H */
