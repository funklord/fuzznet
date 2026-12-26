/*
 * THE FILE CATALOG'S CHANGE JOURNAL, project.md sec 2072: what moved in a
 * tree between two scans, so that a scan stats what changed and not the
 * whole tree. The layout is catalog_journal.situ.
 *
 * KEPT ONLY WHILE ASKED: a watcher (`fzn_file_catalog_watch`, which
 * `fuzznet catalog-watch` runs, or the node, or a program) hears the tree
 * and writes marks into `journal` in the store until it is told to stop,
 * and then removes it. A scan asks the watcher over its socket for what it
 * has heard, reads the marks since the cut the scan before it left, and
 * walks the whole tree as before wherever the journal cannot say: no
 * watcher, the watcher begun since, the kernel's queue overflowed, a
 * filesystem mounted in the tree, a directory not watched, the journal past
 * its bound.
 *
 * HOW IT HEARS: fanotify over the whole filesystem with file handles
 * (FAN_REPORT_DFID_NAME, FAN_MARK_FILESYSTEM) where the watcher may -- root,
 * a kernel that has it -- and otherwise an inotify watch on each directory,
 * at most `watches_max` of them. Every name made, removed or moved marks the
 * name's tree and its directory; every write or attribute set marks the
 * path; every open and close that wrote nothing marks the path `opened`, as
 * that is how inode flags change (chattr) and no event says so.
 *
 * AS SENSITIVE AS THE CATALOG: the journal names every path that moved, so
 * it is the store's owner's alone, mode 0600 in the 0700 store, and the
 * socket is in the store too.
 */
#ifndef FZN_FILE_CATALOG_JOURNAL_H
#define FZN_FILE_CATALOG_JOURNAL_H

#include "file_catalog.h"

#include <signal.h>

typedef enum fzn_file_catalog_hearing {
	FZN_FILE_CATALOG_HEAR_ANY = 0, /* fanotify where it can, else inotify */
	FZN_FILE_CATALOG_HEAR_FANOTIFY = 1,
	FZN_FILE_CATALOG_HEAR_INOTIFY = 2
} fzn_file_catalog_hearing_t;

/* What a mark asks of the next scan, weakest first (catalog_journal.situ). */
#define FZN_FILE_CATALOG_MARK_OPENED 1
#define FZN_FILE_CATALOG_MARK_CHANGED 2
#define FZN_FILE_CATALOG_MARK_TREE 3

/* Why a journal could not say what moved (catalog_journal.situ's `loss`). */
#define FZN_FILE_CATALOG_LOST_OVERFLOW 1
#define FZN_FILE_CATALOG_LOST_MOUNTS 2
#define FZN_FILE_CATALOG_LOST_UNWATCHED 3
#define FZN_FILE_CATALOG_LOST_FULL 4
#define FZN_FILE_CATALOG_LOST_STOPPED 5

/* The bounds a watcher keeps unless told others. */
#define FZN_FILE_CATALOG_JOURNAL_MAX (256u * 1024u * 1024u)
#define FZN_FILE_CATALOG_WATCHES_MAX (1024u * 1024u)

typedef struct fzn_file_catalog_watch_state {
	fzn_file_catalog_hearing_t how;
	uint64_t watched;   /* directories watched (inotify) */
	uint64_t unwatched; /* directories that could not be */
	uint64_t marks, losses, syncs, trims;
} fzn_file_catalog_watch_state_t;

/* Told once the watcher hears everything: from then a scan's cut holds. */
typedef void (*fzn_file_catalog_watch_ready_fn)(void *ctx, const fzn_file_catalog_watch_state_t *state);

/* Every this many directories watched while inotify's watches are put on
 * the tree, `progress` is told (sec 2083): a tree of millions takes a
 * while, and whoever runs the watcher says how far it has come. */
#define FZN_FILE_CATALOG_WATCH_PROGRESS 1024u

typedef struct fzn_file_catalog_watch_opts {
	fzn_file_catalog_hearing_t hearing;
	uint64_t journal_max; /* bytes of marks, 0 for FZN_FILE_CATALOG_JOURNAL_MAX */
	uint64_t watches_max; /* inotify's directories, 0 for FZN_FILE_CATALOG_WATCHES_MAX */
	fzn_file_catalog_watch_ready_fn progress; /* NULL for none; given the watch's ctx */
} fzn_file_catalog_watch_opts_t;

/*
 * WATCH `root` for the store until `*stop` is set (a signal handler's
 * flag; the wait is woken by the signal), then remove the journal and the
 * socket. BUSY where another watcher holds the store, ROOT where the store
 * keeps another root, MALFORMED where the root is not a directory, STORE
 * where neither fanotify nor inotify could be set up or the store refused.
 */
fzn_file_catalog_err_t fzn_file_catalog_watch(fzn_file_catalog_store_t *store, const char *root,
                                              const fzn_file_catalog_watch_opts_t *opts,
                                              volatile sig_atomic_t *stop, fzn_file_catalog_watch_ready_fn ready,
                                              void *ctx, fzn_file_catalog_watch_state_t *state);

/* ------------------------------------------------- what a scan reads */

typedef struct fzn_file_catalog_mark {
	char *path;
	size_t path_len;
	int depth;
} fzn_file_catalog_mark_t;

/* WHY A SCAN WALKED THE WHOLE TREE, as its result says. */
typedef enum fzn_file_catalog_walk_why {
	FZN_FILE_CATALOG_WALK_JOURNALED = 0, /* it did not: the journal said */
	FZN_FILE_CATALOG_WALK_ASKED = 1,     /* the caller asked for a walk */
	FZN_FILE_CATALOG_WALK_NO_VERSION = 2,
	FZN_FILE_CATALOG_WALK_NO_WATCHER = 3,
	FZN_FILE_CATALOG_WALK_NOT_READY = 4,
	FZN_FILE_CATALOG_WALK_OTHER_ROOT = 5,
	FZN_FILE_CATALOG_WALK_NO_CUT = 6, /* the first scan the watcher has heard for */
	FZN_FILE_CATALOG_WALK_INCOMPLETE = 7,
	FZN_FILE_CATALOG_WALK_LOST = 8, /* `lost` says why */
	FZN_FILE_CATALOG_WALK_DAMAGED = 9,
	FZN_FILE_CATALOG_WALK_TOO_MANY = 10, /* no longer said: the bound went with sec 2103 */
	FZN_FILE_CATALOG_WALK_RELINKED = 11  /* inodes' names moved while it read them, twice */
} fzn_file_catalog_walk_why_t;

/* WHY, in words: `lost` says which loss for WALK_LOST; "unknown" for a
 * value that is none. */
const char *fzn_file_catalog_walk_why_str(int why, int lost);

/* A SCAN'S HOLD ON THE WATCHER, from its ask to its cut. */
typedef struct fzn_file_catalog_journal {
	int fd; /* the socket, -1 for none */
	int ready, complete, how;
	uint8_t session[16];
	uint64_t offset, device, inode;
	char root[4097];
	struct flog_t *log;
} fzn_file_catalog_journal_t;

/* ASKED of the watcher, if there is one: 1 with `j` holding its answer and
 * the socket kept, 0 with `*why` saying why not. */
int fzn_file_catalog_journal_ask(const fzn_file_catalog_store_t *store, fzn_file_catalog_journal_t *j, int *why);

/* THE MARKS since the cut the last scan left, sorted in the walk's order,
 * each path once at its deepest asking and none inside a tree marked:
 * 1, or 0 with `*why` (and `*lost` for WALK_LOST). */
int fzn_file_catalog_journal_marks(const fzn_file_catalog_store_t *store, const fzn_file_catalog_journal_t *j,
                                   fzn_file_catalog_mark_t **marks, size_t *n, int *why, int *lost);
void fzn_file_catalog_marks_free(fzn_file_catalog_mark_t *marks, size_t n);
/* The marks sorted, each path once at its deepest, none inside a tree. */
void fzn_file_catalog_marks_settle(fzn_file_catalog_mark_t *marks, size_t *n);

/* THE CUT LEFT once a scan's version (or none) stands: the next reads from
 * where this one's ask ended; the records before it are trimmed. 1, or 0
 * where it could not be written, said. */
int fzn_file_catalog_journal_cut(const fzn_file_catalog_store_t *store, fzn_file_catalog_journal_t *j);
void fzn_file_catalog_journal_close(fzn_file_catalog_journal_t *j);

#endif /* FZN_FILE_CATALOG_JOURNAL_H */
