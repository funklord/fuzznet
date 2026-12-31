/*
 * A HOST'S WHOLE STATE IN ONE FILE, sec 1761, sealed by a passphrase, for a
 * person whose only device may be lost: on a phone there is no directory to
 * back up into, and a file can be kept anywhere -- with a friend, in a mail, in
 * somebody's cloud -- as nobody reads it without the passphrase.
 *
 *     put backup-file PATH PASSPHRASE   ->  ok FILES BYTES
 *     put restore PATH PASSPHRASE       ->  ok FILES, and the node starts again
 *                                           as the host the file is of
 *
 * both escaped, PATH absolute. The file is made anew, mode 0600, and is there
 * whole or not at all. `node/backup_file.situ` is its layout: the passphrase
 * stretched by Argon2id at a cost the file states, then XChaCha20-Poly1305 a
 * piece at a time, the pieces numbered and the last marked, so one cut short,
 * reordered or changed is refused.
 *
 * A RESTORE IS WHOLE OR NOTHING. The file is unpacked beside the state and read
 * to its end before anything there is touched, then put in place at the next
 * start, before any of it is opened; a start cut short is gone on with at the
 * next.
 *
 * THE FIRST ENTRY SAYS WHAT IT IS (sec 2192), `.backup-of`: the version of fuzznet that made
 * it, when, and the room it takes on a disk. So one of a newer version than this is refused
 * before anything is written, as is one there is no room for, and when it was made is not
 * the file's own time, which a copy of it moves. One from before has none of these, and the
 * file's time is taken.
 *
 * MADE WHILE THE HOST GOES ON, all of it once; then the host is asked to stand still
 * (`fzn_backup_t.step`), what is not as it was is named and sealed again, and the file is of
 * that one moment. With no `step` it is sealed once, by a host that does nothing else.
 *
 * THE HOST IT IS OF MUST BE GONE: two running with one identity each write
 * what the other did not, and neither is believed after.
 */
#ifndef FZN_NODE_BACKUP_FILE_H
#define FZN_NODE_BACKUP_FILE_H

#include <stddef.h>
#include <stdint.h>

#include "../session/aead.h"
#include "../session/random.h"

/* RFC 9106's second recommendation: whoever finds the file may guess at it for
 * as long as they like. */
#define FZN_BACKUP_KIB 65536u
#define FZN_BACKUP_PASSES 3u
#define FZN_BACKUP_SALT_LEN 16u

/* A passphrase stretched into `key`: 1, or 0 for a cost it will not take. */
typedef int (*fzn_backup_stretch_fn)(const uint8_t *password, size_t len,
                                     const uint8_t salt[FZN_BACKUP_SALT_LEN], uint32_t kib, uint32_t passes,
                                     uint8_t key[FZN_AEAD_KEY_LEN]);

#define FZN_BACKUP_STAND 1
#define FZN_BACKUP_GO_ON 2

typedef struct fzn_backup {
	const char *core;  /* the state directory */
	const char *apart; /* the store kept apart from it, or NULL */
	fzn_backup_stretch_fn stretch;
	const fzn_aead_ops_t *aead;
	const fzn_random_ops_t *rng; /* for making one */
	uint32_t kib, passes;        /* the same; 0 for the two above */
	const char *version; /* this fuzznet's, or NULL to say none and refuse none */
	uint64_t now;        /* seconds, for making one: when it is made, 0 not said */
	/* HOW FAR, now and then: bytes of `total`. While one is made, `quiet` is once
	 * FZN_BACKUP_STAND, where 1 answered says that nothing under the two directories changes
	 * until FZN_BACKUP_GO_ON. 0 ends it, with nothing left behind. NULL for a host that does
	 * nothing else meanwhile. */
	int (*step)(void *ctx, uint64_t done, uint64_t total, int quiet);
	void *step_ctx;
} fzn_backup_t;

/* EVERYTHING KEPT, into a new file at `path`: 1 with how many files and bytes;
 * 0 with `*why`, and no file. */
int fzn_backup_file_make(const fzn_backup_t *b, const char *path, const uint8_t *password, size_t len,
                         size_t *files, uint64_t *bytes, const char **why);

/* THE FILE AT `path` UNPACKED, to be in place at the next start: 1, or 0 with
 * `*why` and the state as it was. */
int fzn_backup_file_unpack(const fzn_backup_t *b, const char *path, const uint8_t *password, size_t len,
                           size_t *files, const char **why);

/* WHAT WAS UNPACKED and is not wanted after all: gone, by its name first and then its files, so
 * that a host killed anywhere in it starts as what it is and never as half of a backup (sec 2222).
 * 1; 0 where the name would not go, and all of it is there still, for the next start to put in
 * place. */
int fzn_backup_file_drop(const char *core, const char *apart);

/* AT A START, before anything in either is opened: what was unpacked put in
 * place of what is there. 1 when there was one, 0 when not, -1 with `*why` when
 * it would not go, to be asked again. ONLY BY WHO HOLDS THE CLAIM on the state
 * directory, sec 2219: half a restore still being unpacked is taken for one
 * cut short, and goes; and what is there is taken from under who runs on it. */
int fzn_backup_file_settle(const char *core, const char *apart, const char **why);

/* WHETHER THERE IS ONE TO PUT IN PLACE, or half put in place: 1, and the state
 * is not to be read by anybody else. Nothing is touched. */
int fzn_backup_file_pending(const char *core);

/* RESTORED, AND NOT YET CAUGHT UP: a mark in the state directory from the
 * settling on, across restarts, until it is taken away. A backup made meanwhile
 * has none. */
int fzn_backup_file_fresh(const char *core);
void fzn_backup_file_caught_up(const char *core);

/* WHEN THE BACKUP RESTORED HERE WAS MADE, seconds, from the settling on until it is said; 0
 * for none. As the file says, or one from before sec 2192 by its own time. `_waiting` is of
 * one unpacked, which the next start puts in place. */
uint64_t fzn_backup_file_waiting(const char *core);
uint64_t fzn_backup_file_made(const char *core);
void fzn_backup_file_made_said(const char *core);

#endif /* FZN_NODE_BACKUP_FILE_H */
