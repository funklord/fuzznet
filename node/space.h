/*
 * WHAT TAKES SPACE, sec 2301: what this host keeps and how much room it
 * takes, by kind and by conversation, and one conversation's files, the
 * largest first.
 *
 * COUNTED IN STEPS, as every long walk here is (sec 2209): a store of fifty
 * thousand files is some hundred thousand names to look at, and nobody else
 * would be answered meanwhile. `fzn_space_step` goes on until the time it is
 * given is up, and the caller comes back. What came of it is kept in memory
 * until it is forgotten or counted again.
 *
 * ROOM IS WHAT THE DISK GIVES UP: the blocks of each name in the store, a
 * file's tree and marks with it, and one still on its way as far as it has
 * come. A row of ten bytes takes a block, and a million of them is how a
 * store fills.
 *
 * EACH FILE IS OF ONE KIND: one a conversation sent is a conversation's,
 * whatever else names it, so the kinds add up to what is there. Sent in two
 * conversations it is in the sum of each, as letting go of it in either lets
 * go of the one copy here.
 */
#ifndef FZN_NODE_SPACE_H
#define FZN_NODE_SPACE_H

#include <dirent.h>
#include <stddef.h>
#include <stdint.h>

#include "../log/retain.h"
#include "attachments.h"

/* As node/files_local.situ's space_row numbers them. */
typedef enum fzn_space_what {
	FZN_SPACE_TALK = 0,
	FZN_SPACE_TALKS = 1,
	FZN_SPACE_LIBRARY = 2,
	FZN_SPACE_BACKUPS = 3,
	FZN_SPACE_STICKERS = 4,
	FZN_SPACE_MESSAGES = 5,
	FZN_SPACE_NOTES = 6,
	FZN_SPACE_LOGS = 7,
	FZN_SPACE_REST = 8,
	FZN_SPACE_WHATS = 9
} fzn_space_what_t;

/* A DIRECTORY TO LOOK THROUGH. `what` FZN_SPACE_REST is a state directory,
 * each name in it told apart by what it is; any other, everything below it. */
typedef struct fzn_space_dir {
	const char *path;
	fzn_space_what_t what;
} fzn_space_dir_t;

#define FZN_SPACE_DIRS_MAX 8u
#define FZN_SPACE_DEPTH_MAX 16u
#define FZN_SPACE_NOT_THERE UINT32_MAX

typedef struct fzn_space_talk {
	uint8_t key[32];
	size_t first, n; /* its entries */
	uint64_t files, bytes;
} fzn_space_talk_t;

typedef struct fzn_space_entry {
	uint8_t root[32];
	uint64_t size;
	uint32_t epoch, talk, held;
} fzn_space_entry_t;

typedef struct fzn_space_held {
	uint8_t root[32];
	uint64_t bytes;
	uint32_t talks;     /* conversations it was sent in */
	uint32_t sent;      /* and lines, which is how many holds they have on it */
	uint32_t last_talk; /* the last counted for, one more */
	uint32_t row;       /* in the list, one more; 0 not in it */
	uint16_t pin;       /* the rule keeping it here, one more */
	uint8_t what, gone;
} fzn_space_held_t;

typedef struct fzn_space_row {
	uint32_t held;
	uint32_t name, name_len;
	uint32_t sender, sender_len;
	uint64_t sent_ms; /* the month's start until its line is found */
	int outgoing, named;
} fzn_space_row_t;

typedef struct fzn_space fzn_space_t;

typedef struct fzn_space_ops {
	void *ctx;
	/* WHAT a file no conversation sent is. */
	fzn_space_what_t (*what_of)(void *ctx, const uint8_t root[32]);
	/* THE NEXT LINES of `key`'s conversation, the newest first and from the
	 * newest where `first`: each that sent a file told to `fzn_space_line`.
	 * 1 where more follow, 0 where none do or they would not read. */
	int (*lines)(void *ctx, const uint8_t key[32], int first, fzn_space_t *s);
	uint64_t (*mono_ms)(void);
} fzn_space_ops_t;

struct fzn_space {
	const fzn_attachments_t *a;
	fzn_space_ops_t ops;
	/* WHAT IT COMES TO, whole once `counted`. `when` changes with every
	 * count and with every file let go since. */
	int counted, failed;
	uint64_t when, done, total;
	uint64_t number[FZN_SPACE_WHATS], bytes[FZN_SPACE_WHATS];
	fzn_space_talk_t *talks; /* most room first once counted */
	size_t n_talks;
	/* ONE CONVERSATION'S FILES, once `listed`: of `list_key`. */
	int listing, listed;
	uint8_t list_key[32];
	fzn_space_row_t *rows;
	size_t n_rows;
	char *words; /* what the rows' `name` and `sender` are places in */

	/* The rest is the walk's own. */
	int stage, first_lines;
	size_t talks_cap, rows_cap, words_cap, words_n, unnamed;
	fzn_space_entry_t *entries;
	size_t n_entries, entries_cap;
	fzn_space_held_t *held;
	size_t n_held, held_cap;
	uint32_t *table; /* of `held` by root, one more; a power of two */
	size_t table_cap;
	uint64_t at_talk, at_entry, of_talk;
	size_t at;
	char paths[FZN_SPACE_DIRS_MAX][4096];
	fzn_space_dir_t dirs[FZN_SPACE_DIRS_MAX];
	uint64_t dev[FZN_SPACE_DIRS_MAX], ino[FZN_SPACE_DIRS_MAX];
	size_t n_dirs, at_dir, depth;
	struct {
		DIR *d;
		int how;
	} stack[FZN_SPACE_DEPTH_MAX];
	fzn_retain_rule_t *rules;
	size_t n_rules;
	uint64_t pinned_at;
	int pins_read;
};

/* COUNTED ANEW from the next step: what was counted before is forgotten. 1,
 * or 0 where it cannot be. A directory given twice, or that is not there, is
 * looked through once or not at all. */
int fzn_space_begin(fzn_space_t *s, const fzn_attachments_t *a, const fzn_space_dir_t *dirs, size_t n_dirs,
                    const fzn_space_ops_t *ops, uint64_t when);

/* GONE ON WITH for about `budget_ms`: 1 while there is more to do. */
int fzn_space_step(fzn_space_t *s, uint64_t budget_ms);
int fzn_space_busy(const fzn_space_t *s);

/* `key`'s FILES LISTED, where they are not already: 1 once `rows` are
 * theirs, 0 while the lines that sent them are looked for, -1 where the
 * count is not done or no such conversation has a file here. */
int fzn_space_list(fzn_space_t *s, const uint8_t key[32]);

/* A LINE that sent `root`, for `lines` to tell. */
void fzn_space_line(fzn_space_t *s, const uint8_t root[32], uint64_t sent_ms, int outgoing, const char *sender,
                    size_t sender_len, const char *name, size_t name_len);

/* WHICH FILES A RULE KEEPS HERE: the attachment rules that reach this host,
 * weighed as the trim weighs them, a whole month staying where any of it
 * does. Into each `held`'s `pin`. 1, or 0 where there was no memory. */
int fzn_space_pins(fzn_space_t *s, const fzn_retain_rule_t *rules, size_t n_rules, uint64_t now_ms);

/* THE FILE `root` as counted, or NULL; and whether `key`'s conversation sent it. */
const fzn_space_held_t *fzn_space_file(const fzn_space_t *s, const uint8_t root[32]);
int fzn_space_sent_in(const fzn_space_t *s, const uint8_t key[32], const uint8_t root[32]);

/* `root` LET GO OF HERE, taken out of every sum. */
void fzn_space_gone(fzn_space_t *s, const uint8_t root[32]);

void fzn_space_forget(fzn_space_t *s);

/* WHAT A ROW OF THE STORE IS OF, by its slot (persist/persist.h). */
fzn_space_what_t fzn_space_slot(unsigned slot);

#endif /* FZN_NODE_SPACE_H */
