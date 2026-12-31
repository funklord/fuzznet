/*
 * THE FILE CATALOG, project.md sec 2049: what a tree of files held --
 * every attribute of every path, and its bytes by reference into the
 * blob store -- kept as versions, each made by a scan the owner asked
 * for, queryable over history and restored exactly into an empty
 * directory. Stage 1 of dirigent task 45 (sec 2049); its pull between
 * hosts is sync.h (sec 2056), its change journal journal.h (sec 2072).
 *
 * NOT `catalog/`, which is the media library's attribute catalogue (sec
 * 144, 314): one word per concept, and a file catalog is a different one.
 *
 * WHAT IS RECORDED, as the holder defined it (2026-12-23): type, mode,
 * uid and gid and their names, every extended attribute -- ACLs, default
 * ACLs included, are system.posix_acl_access and system.posix_acl_default
 * -- the inode flags (`chattr`), the times to the nanosecond, ctime and
 * birth as facts, hard links by inode within the scan, a symlink's
 * target, a device's numbers, fifos and sockets, and a sparse file's
 * layout. A change to any of these is a new version; a change in the
 * access time alone, or in a fact alone (ctime, birth, inode, the link
 * count), is recorded by the next version that has another reason to be
 * and makes none itself.
 *
 * WHERE IT IS KEPT, a store directory of its own, mode 0700, owned by
 * whoever scans:
 *
 *     versions/000000000001   one file per version, mode 0400, never
 *                             changed once written (file_catalog_row.situ)
 *     blobs/                  the bytes, `node/files`, each piece sealed
 *                             under a key derived from its own digest
 *     lock                    held by a scan
 *
 * THE CATALOG IS AS SENSITIVE AS THE FILES (the holder): a store that
 * another user could read or write is refused, and nothing here sends a
 * byte anywhere.
 *
 * A LIBRARY, silent without a log its caller hands it; `cli/catalog_cli.c`
 * is the command line over it.
 */
#ifndef FZN_FILE_CATALOG_H
#define FZN_FILE_CATALOG_H

#include <stddef.h>
#include <stdint.h>

#include "../node/files.h"

struct flog_t;

/* The longest path the catalog keeps, relative to the root, and the
 * longest store directory. */
#define FZN_FILE_CATALOG_PATH_MAX 65535u
#define FZN_FILE_CATALOG_DIR_MAX 3000u
/* A piece of a file's data: one blob each, under node/files' 4 GiB. */
#define FZN_FILE_CATALOG_PIECE_MAX (1024u * 1024u * 1024u)

typedef enum fzn_file_catalog_err {
	FZN_FILE_CATALOG_OK = 0,
	FZN_FILE_CATALOG_ERR_MALFORMED = -1, /* the caller's: a null, a relative root */
	FZN_FILE_CATALOG_ERR_STORE = -2,     /* the disk refused */
	FZN_FILE_CATALOG_ERR_DAMAGED = -3,   /* a version file is not whole */
	FZN_FILE_CATALOG_ERR_ROOT = -4,      /* the store keeps another root */
	FZN_FILE_CATALOG_ERR_ABSENT = -5,    /* no such version, or no store */
	FZN_FILE_CATALOG_ERR_EXPOSED = -6,   /* the store is another's, or others may reach it */
	FZN_FILE_CATALOG_ERR_MEMORY = -7,
	FZN_FILE_CATALOG_ERR_TARGET = -8,    /* a restore's target is not an empty directory */
	FZN_FILE_CATALOG_ERR_BUSY = -9,      /* another scan holds the store */
	FZN_FILE_CATALOG_ERR_INCOMPLETE = -10, /* done, but something was not read or not set */
	FZN_FILE_CATALOG_ERR_STOPPED = -11,  /* its caller asked it to stop, sec 2114 */
	FZN_FILE_CATALOG_ERR_NO_PATH = -12   /* the version has no such path, sec 2134 */
} fzn_file_catalog_err_t;

const char *fzn_file_catalog_err_str(fzn_file_catalog_err_t err);

typedef enum fzn_file_catalog_type {
	FZN_FILE_CATALOG_REGULAR = 1,
	FZN_FILE_CATALOG_DIRECTORY = 2,
	FZN_FILE_CATALOG_SYMLINK = 3,
	FZN_FILE_CATALOG_CHAR_DEVICE = 4,
	FZN_FILE_CATALOG_BLOCK_DEVICE = 5,
	FZN_FILE_CATALOG_FIFO = 6,
	FZN_FILE_CATALOG_SOCKET = 7
} fzn_file_catalog_type_t;

typedef enum fzn_file_catalog_content {
	FZN_FILE_CATALOG_CONTENT_NONE = 0,
	FZN_FILE_CATALOG_CONTENT_PRESENT = 1,
	FZN_FILE_CATALOG_CONTENT_DIGEST_ONLY = 2,
	FZN_FILE_CATALOG_CONTENT_UNREAD = 3
} fzn_file_catalog_content_t;

/* Which step could not read a path, as an `unread` frame says. */
typedef enum fzn_file_catalog_step {
	FZN_FILE_CATALOG_STEP_PATH = 1,
	FZN_FILE_CATALOG_STEP_NAMES = 2,
	FZN_FILE_CATALOG_STEP_XATTRS = 3,
	FZN_FILE_CATALOG_STEP_FLAGS = 4,
	FZN_FILE_CATALOG_STEP_CONTENT = 5,
	FZN_FILE_CATALOG_STEP_CHANGED = 6
} fzn_file_catalog_step_t;

typedef struct fzn_file_catalog_time {
	int64_t s;
	uint32_t ns;
} fzn_file_catalog_time_t;

typedef struct fzn_file_catalog_xattr {
	char *name; /* NUL-terminated */
	uint8_t *value;
	size_t value_len;
} fzn_file_catalog_xattr_t;

typedef struct fzn_file_catalog_extent {
	uint64_t offset, length;
} fzn_file_catalog_extent_t;

typedef struct fzn_file_catalog_piece {
	int present;
	uint64_t length;
	uint8_t digest[32], root[32], key[32];
} fzn_file_catalog_piece_t;

/*
 * ONE ITEM OF A VERSION: an entry, or -- where `step` is not 0 -- a note
 * that something of `path` could not be read, `error` the system's number.
 * Strings are NUL-terminated; arrays are the entry's own, freed by
 * `fzn_file_catalog_entry_free`, or the reader's while it is on that item.
 */
typedef struct fzn_file_catalog_entry {
	char *path; /* "" for the root */
	size_t path_len;
	int step;
	uint32_t error;
	fzn_file_catalog_type_t type;
	uint32_t mode, uid, gid;
	char user[256], group[256];
	uint64_t nlink, link_group, inode, device;
	uint32_t rdev_major, rdev_minor;
	uint64_t size;
	fzn_file_catalog_time_t atime, mtime, ctime, birth;
	int birth_known, flags_known, mount, sparse;
	uint32_t flags;
	fzn_file_catalog_content_t content;
	char *target;
	size_t target_len;
	fzn_file_catalog_xattr_t *xattrs;
	size_t n_xattrs;
	fzn_file_catalog_extent_t *extents;
	size_t n_extents;
	fzn_file_catalog_piece_t *pieces;
	size_t n_pieces;
} fzn_file_catalog_entry_t;

void fzn_file_catalog_entry_free(fzn_file_catalog_entry_t *e);

/* THE WALK'S ORDER: parts compared byte by byte, a `/` before any other
 * byte, so a directory comes before what is in it and a version can be
 * merged with another as two sorted lists. */
int fzn_file_catalog_path_cmp(const char *a, size_t a_len, const char *b, size_t b_len);

/* WHAT DIFFERS between two entries of one path, one bit each. STATE is the
 * union of the bits a new version is made for; the rest are recorded. */
#define FZN_FILE_CATALOG_DIFF_TYPE 0x0001u
#define FZN_FILE_CATALOG_DIFF_MODE 0x0002u
#define FZN_FILE_CATALOG_DIFF_OWNER 0x0004u
#define FZN_FILE_CATALOG_DIFF_NAMES 0x0008u
#define FZN_FILE_CATALOG_DIFF_XATTRS 0x0010u
#define FZN_FILE_CATALOG_DIFF_FLAGS 0x0020u
#define FZN_FILE_CATALOG_DIFF_MTIME 0x0040u
#define FZN_FILE_CATALOG_DIFF_SIZE 0x0080u
#define FZN_FILE_CATALOG_DIFF_CONTENT 0x0100u
#define FZN_FILE_CATALOG_DIFF_LAYOUT 0x0200u
#define FZN_FILE_CATALOG_DIFF_TARGET 0x0400u
#define FZN_FILE_CATALOG_DIFF_DEVICE 0x0800u
#define FZN_FILE_CATALOG_DIFF_LINK 0x1000u
#define FZN_FILE_CATALOG_DIFF_MOUNT 0x2000u
#define FZN_FILE_CATALOG_DIFF_UNREAD 0x4000u
#define FZN_FILE_CATALOG_DIFF_STATE 0x7fffu
#define FZN_FILE_CATALOG_DIFF_ATIME 0x10000u
#define FZN_FILE_CATALOG_DIFF_FACTS 0x20000u
/* The inode flags a restore can set (the kernel's user-modifiable set);
 * the others are the filesystem's, facts, compared as such. */
#define FZN_FILE_CATALOG_FLAGS_SETTABLE 0x000380FFu

uint32_t fzn_file_catalog_differs(const fzn_file_catalog_entry_t *a, const fzn_file_catalog_entry_t *b);

/* THE STORE, opened over `dir` -- made, mode 0700, when `create` and it is
 * not there. EXPOSED when it is not the caller's or group or others have
 * any access to it. */
typedef struct fzn_file_catalog_store {
	char dir[FZN_FILE_CATALOG_DIR_MAX];
	fzn_node_files_t files;
	const fzn_hash_ops_t *hash;
	struct flog_t *log;
	uint64_t latest; /* the newest version, 0 for none */
	/* How long a piece may be: FZN_FILE_CATALOG_PIECE_MAX unless a test
	 * makes it short. */
	uint64_t piece_max;
	/* A VERSION AS A DELTA (sec 2083): a scan writes the paths that differ
	 * from the newest version, read against it, until `deltas_max` deltas
	 * stand on one whole version (0: every version whole), or the paths
	 * written pass `delta_share` per cent of the version's, when it is
	 * written whole. FZN_FILE_CATALOG_DELTAS_MAX and _DELTA_SHARE unless
	 * the caller sets others after the store is opened. */
	uint32_t deltas_max, delta_share;
} fzn_file_catalog_store_t;

#define FZN_FILE_CATALOG_DELTAS_MAX 16u
#define FZN_FILE_CATALOG_DELTA_SHARE 25u
/* At most, as the layout bounds a delta's depth. */
#define FZN_FILE_CATALOG_DELTAS_LIMIT 255u

fzn_file_catalog_err_t fzn_file_catalog_store_open(fzn_file_catalog_store_t *store, const char *dir, int create,
                                                   const fzn_hash_ops_t *hash, const fzn_aead_ops_t *aead,
                                                   const fzn_random_ops_t *rng);
void fzn_file_catalog_store_close(fzn_file_catalog_store_t *store);
void fzn_file_catalog_set_log(fzn_file_catalog_store_t *store, struct flog_t *log);

/* A VERSION READ ITEM BY ITEM. `next` gives 1 with an item in `*e` (the
 * reader's until the next call), 0 at the end -- the end's digest checked
 * against every frame before it -- or an error.
 *
 * A VERSION WRITTEN AS A DELTA (sec 2083) is read the same: its base read
 * beside it, as a reader of its own, and each path given from the delta
 * where the delta has it, else from the base, its `gone` skipped -- so
 * every caller reads a whole version. Each file's own chain is checked to
 * its end, and the base's end against the digest the delta names. */
typedef struct fzn_file_catalog_reader {
	int fd;
	uint8_t *buf; /* the chain state, then a frame */
	size_t cap;
	uint8_t *in; /* read ahead */
	size_t in_len, in_at, in_cap;
	uint64_t at; /* the file offset of the next frame */
	uint64_t item_at; /* and of the item last given */
	uint64_t number, made_us, device, entries;
	char root[4097];
	int ended;
	fzn_file_catalog_entry_t item;
	size_t xattr_cap, extent_cap, piece_cap;
	char *path_buf, *target_buf;
	const fzn_hash_ops_t *hash;
	struct flog_t *log;
	/* A DELTA'S: the version read against, how many deltas stand on the
	 * whole version under it (0 for a whole one), and the digest its end
	 * carried; and this file's own end's digest, once read. */
	uint64_t base_number;
	uint32_t depth;
	uint8_t base_digest[32], end_digest[32];
	/* A DELTA READ WHOLE: `delta` this version's own file, `base` the
	 * version under it (a delta read whole itself, or a whole version);
	 * NULL for a whole version, read from `fd`. The merge's state: each
	 * side's item, and the path whose items are being given, and from
	 * which side (1 the delta, 2 the base, 0 none). */
	struct fzn_file_catalog_reader *delta, *base;
	fzn_file_catalog_entry_t *delta_item, *base_item;
	char *group;
	size_t group_len;
	int from, primed;
} fzn_file_catalog_reader_t;

fzn_file_catalog_err_t fzn_file_catalog_reader_open(const fzn_file_catalog_store_t *store, uint64_t number,
                                                    fzn_file_catalog_reader_t *r);
int fzn_file_catalog_reader_next(fzn_file_catalog_reader_t *r, fzn_file_catalog_entry_t **e);
/* THE ITEM AT `offset`, as `item_at` gave it, read again without the chain:
 * a restore's second pass, after a first that read the file whole. Of a
 * delta read whole, the top byte of `item_at` says how many bases down the
 * item's file is. */
int fzn_file_catalog_reader_at(fzn_file_catalog_reader_t *r, uint64_t offset, fzn_file_catalog_entry_t **e);
void fzn_file_catalog_reader_close(fzn_file_catalog_reader_t *r);

/* WHEN VERSION `number` WAS MADE, off its head alone: two of one number made at another time are of
 * two catalogs, sec 2222; one made whole or as a delta is the same. OK, or as reader_open answers. */
fzn_file_catalog_err_t fzn_file_catalog_version_made(const fzn_file_catalog_store_t *store, uint64_t number,
                                                     uint64_t *made_us);

/* WHAT VERSION `number` COSTS ON DISK: its own file's bytes, and those of
 * every version under it a reading of it opens; how many deltas stand on
 * its whole version (0 where it is one). OK, or as reader_open answers. */
fzn_file_catalog_err_t fzn_file_catalog_version_size(const fzn_file_catalog_store_t *store, uint64_t number,
                                                     uint64_t *own, uint64_t *read, uint32_t *depth);

/* A SCAN of `root`, an absolute path to a directory, into a new version --
 * or none, `number` then 0, where nothing but access times and facts moved
 * since the newest. A store standing in the tree it keeps is left out of
 * its versions. `digest_only` keeps the bytes' digests and not the
 * bytes. Every path or part of one not read goes to `unread` as it is met,
 * and ends it INCOMPLETE, the version written all the same. */
typedef struct fzn_file_catalog_scan_result {
	uint64_t number, entries, unread, changed, removed, pieces_put, reused, bytes_read;
	/* THE JOURNAL'S PART (sec 2072): the paths stat()ed, the marks read, and
	 * why the tree was walked whole -- FZN_FILE_CATALOG_WALK_JOURNALED (0)
	 * where it was not, `lost` saying why for WALK_LOST (journal.h). */
	uint64_t visited, marks;
	int walk_why, lost;
	/* THE VERSION WRITTEN (sec 2083): its file's bytes, and how many
	 * deltas stand on its whole version, 0 where it is whole; `delta` where
	 * it was begun as one (a delta past its share is written whole). */
	uint64_t bytes;
	uint32_t depth;
	int delta;
	/* HOW OFTEN THE LAST VERSION WAS READ from its start (sec 2103): once
	 * by a walk and by the journal, twice where an inode was touched after
	 * a name of it was copied, 0 where there was none. */
	uint32_t reads;
} fzn_file_catalog_scan_result_t;

typedef void (*fzn_file_catalog_unread_fn)(void *ctx, const char *path, int step, int error);

fzn_file_catalog_err_t fzn_file_catalog_scan(fzn_file_catalog_store_t *store, const char *root, int digest_only,
                                             fzn_file_catalog_unread_fn unread, void *ctx,
                                             fzn_file_catalog_scan_result_t *result);

/* A SCAN THAT READS THE CHANGE JOURNAL where a watcher keeps one (sec 2072):
 * `fzn_file_catalog_scan` stats only the paths marked since the last scan
 * and their directories, and makes the version a walk would; it walks the
 * whole tree where the journal cannot say. This one walks whatever the
 * journal says, and leaves the cut for the next as the other does. */
fzn_file_catalog_err_t fzn_file_catalog_scan_walk(fzn_file_catalog_store_t *store, const char *root, int digest_only,
                                                  fzn_file_catalog_unread_fn unread, void *ctx,
                                                  fzn_file_catalog_scan_result_t *result);

/* HOW FAR A SCAN IS, sec 2133: the paths of the new version so far -- read,
 * or taken from the last version where the journal says nothing moved --
 * and the bytes read of files. Nobody knows the total before the end; the
 * last version's own count is the caller's to set beside it. `finishing`
 * once every path is in and the version is being written out, when it is no
 * longer stopped. */
typedef struct fzn_file_catalog_scan_progress {
	uint64_t entries, bytes_read;
	int finishing;
} fzn_file_catalog_scan_progress_t;

/* Told at each path and each MiB read, on the thread that scans; a value not
 * 0 stops the scan there, which ends STOPPED: no version is written, the
 * store's versions and its journal's cut are as they were, and the next scan
 * reads what this one would have. Bytes already put in the store stay, and
 * are taken as they are when a later scan reads the same bytes. */
typedef int (*fzn_file_catalog_scan_step_fn)(void *ctx, const fzn_file_catalog_scan_progress_t *progress);

/* EITHER SCAN WITH ITS PROGRESS TOLD to `step`, which may stop it; `walk` 1
 * walks the whole tree as `_scan_walk`, 0 reads the journal where there is
 * one; `ctx` is both callbacks'. */
fzn_file_catalog_err_t fzn_file_catalog_scan_stepped(fzn_file_catalog_store_t *store, const char *root, int digest_only,
                                                     int walk, fzn_file_catalog_unread_fn unread,
                                                     fzn_file_catalog_scan_step_fn step, void *ctx,
                                                     fzn_file_catalog_scan_result_t *result);

/* WHAT A RESTORE COULD NOT SET, one call each: the path, which attribute,
 * a detail (an extended attribute's name), and the system's error number,
 * 0 where the call answered and the attribute read back otherwise. */
typedef enum fzn_file_catalog_unset {
	FZN_FILE_CATALOG_UNSET_MAKE = 1,    /* the path itself */
	FZN_FILE_CATALOG_UNSET_CONTENT = 2, /* its bytes */
	FZN_FILE_CATALOG_UNSET_OWNER = 3,
	FZN_FILE_CATALOG_UNSET_MODE = 4,
	FZN_FILE_CATALOG_UNSET_XATTR = 5,
	FZN_FILE_CATALOG_UNSET_FLAGS = 6,
	FZN_FILE_CATALOG_UNSET_TIMES = 7,
	FZN_FILE_CATALOG_UNSET_LINK = 8,
	FZN_FILE_CATALOG_UNSET_UNREAD = 9 /* the version never had it */
} fzn_file_catalog_unset_t;

typedef void (*fzn_file_catalog_unset_fn)(void *ctx, const char *path, fzn_file_catalog_unset_t what,
                                          const char *detail, int error);

typedef struct fzn_file_catalog_restore_result {
	uint64_t entries, unset;
} fzn_file_catalog_restore_result_t;

/* VERSION `number` made again under `target`, an empty directory or none;
 * INCOMPLETE where anything was not set, each said to `unset`. */
fzn_file_catalog_err_t fzn_file_catalog_restore(fzn_file_catalog_store_t *store, uint64_t number,
                                                const char *target, fzn_file_catalog_unset_fn unset, void *ctx,
                                                fzn_file_catalog_restore_result_t *result);

/* HOW FAR A RESTORE IS, sec 2114, for a caller that shows it -- the GUI's
 * catalog view, whose restore runs while the person goes on. `checking`
 * while the version is read whole first, nothing made yet; then the paths
 * made of the version's, and the bytes written of its regular files'. */
typedef struct fzn_file_catalog_restore_progress {
	int checking;
	uint64_t entries, entries_total;
	uint64_t bytes, bytes_total;
} fzn_file_catalog_restore_progress_t;

/* Told after each path read or made, and each MiB written; a value not 0
 * stops the restore there, which ends STOPPED. Stopped while it checks,
 * nothing is made; after, what is made stays under the target, as it is the
 * caller's own directory and a restore removes nothing. */
typedef int (*fzn_file_catalog_restore_step_fn)(void *ctx, const fzn_file_catalog_restore_progress_t *progress);

/* `fzn_file_catalog_restore` with its progress told to `step`, which may
 * stop it; `ctx` is both callbacks'. */
fzn_file_catalog_err_t fzn_file_catalog_restore_stepped(fzn_file_catalog_store_t *store, uint64_t number,
                                                        const char *target, fzn_file_catalog_unset_fn unset,
                                                        fzn_file_catalog_restore_step_fn step, void *ctx,
                                                        fzn_file_catalog_restore_result_t *result);

/* ONE PATH OF VERSION `number` MADE AGAIN AS `target`, sec 2134: `path` as
 * the version names it, relative to its root -- a file, a symlink, or a
 * directory with everything in it; "" is the whole version. NEVER OVER
 * ANYTHING: `target` itself must not be there, in a directory that is --
 * for a directory's path an empty directory does too -- else TARGET, and
 * nothing is made. A name hard-linked to one outside `path` is a file of
 * its own. NO_PATH where the version has none. What was not set is said by
 * its path within `target`, "" for the directory itself, a file by the
 * last part of `target`. */
fzn_file_catalog_err_t fzn_file_catalog_restore_part(fzn_file_catalog_store_t *store, uint64_t number,
                                                     const char *path, const char *target,
                                                     fzn_file_catalog_unset_fn unset,
                                                     fzn_file_catalog_restore_step_fn step, void *ctx,
                                                     fzn_file_catalog_restore_result_t *result);

#endif /* FZN_FILE_CATALOG_H */
