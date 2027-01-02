/* The node's files: blobs of any size, kept sealed in spool files. sec 490.
 *
 * WHAT IT IS FOR. The holder decided 2026-10-06 that fuzzypickles' file
 * storage moves onto fuzznet's `spool/` and `blob/`, reversing the decline
 * of 2026-09-01, and that a file referenced by an old-shape root is
 * invalidated rather than translated. This module is that store's first
 * half: putting a file, exporting it, listing what is held and deleting it.
 * Carrying files between hosts, tiers and the scrub follow (sec 490).
 *
 * IT IS THE SHELF'S SHAPE MADE TO SCALE. `node/shelf.h` keeps note texts of
 * at most 256 KiB, whose every leaf hash fits in memory. A file goes to
 * FZN_SPOOL_MAX_LEAVES leaves, 4 GiB, so its tree is kept on disk beside it
 * (`blob/levels.h`) and a file is sealed by streaming it twice: once to the
 * root, once to place every leaf through the spool's own verification.
 *
 * ON DISK, under one directory, one blob per root:
 *
 *     <root hex>        the sealed leaves       (`spool/spool_file.h`)
 *     <root hex>.bits   which are present       (its sidecar)
 *     <root hex>.len    the file's length, be64
 *     <root hex>.tree   its perfect subtrees    (`blob/levels.h`)
 *
 * A BLOB IS HELD WHEN ITS SIDECAR SAYS IT IS WHOLE. The sidecar is written
 * last when a file is put, and removed first when one is deleted, so a blob
 * is never held without its leaves, length and tree.
 *
 * THE CONTENT KEY IS NOT HERE. A put answers a reference -- root, key and
 * length, the 72 bytes `notes/note.h` lays out for a text -- and whoever
 * keeps the reference can open the file. The store holds ciphertext.
 *
 * DELETION, the holder's sixth requirement, as fuzzypickles stated it: one
 * device at a time, every file of the blob gone, never while a transfer of
 * it is running, and nothing done to whatever references it elsewhere. A
 * transfer marks its root busy for as long as it runs.
 */

#ifndef FZN_NODE_FILES_H
#define FZN_NODE_FILES_H

#include <stddef.h>
#include <stdint.h>

#include "../local/vocabulary.h"
#include "../persist/persist.h"
#include "../chain/authz.h"
#include "../blob/blob.h"
#include "../blob/levels.h"
#include "../session/aead.h"
#include "../session/random.h"
#include "../spool/message.h"
#include "../spool/spool_file.h"
#include "../spool/transfer.h"

/* The directory's length, leaving room for "/<64 hex>.bits" and more. */
#define FZN_NODE_FILES_DIR_MAX (FZN_SPOOL_FILE_PATH_MAX - 80u)
/* A file's reference: root, content key, length. */
#define FZN_NODE_FILE_REF_LEN (FZN_BLOB_HASH_LEN + FZN_BLOB_KEY_LEN + 8u)
/* The largest file: as many leaves as a spool holds. */
#define FZN_NODE_FILE_MAX ((uint64_t)FZN_SPOOL_MAX_LEAVES * FZN_BLOB_LEAF_SIZE)
/* Roots a transfer may hold busy at once. */
#define FZN_NODE_FILES_BUSY_MAX 16u
/* Leaves one DATA carries: the most `spool/message.h` allows, about 68 KB a
 * reply in 67 datagrams. FEWER REQUESTS FOR THE SAME BYTES is the point, sec
 * 494: every request a node admits holds a slot of its replay window for the
 * request's 300 s lifetime, and at 16 leaves a request a sustained fetch
 * asked about 240 times a second -- a 32768-slot window full in about 2.3
 * minutes, the serving node then refusing everybody. At 64 the same bytes
 * are a quarter of the requests. */
#define FZN_NODE_FILES_SPAN 64u
#define FZN_NODE_FILES_REPLY_MAX                                                               \
	((size_t)FZN_MSG_DATA_OFF_PROOF + ((size_t)FZN_MSG_MAX_PROOF * FZN_BLOB_HASH_LEN)      \
	 + ((size_t)FZN_NODE_FILES_SPAN * (4u + FZN_BLOB_SEALED_MAX)))
/* Files wanted and not here yet that one listing tells of. HOW MANY MAY BE WANTED is
 * not bounded, sec 1922, but by a `small` build (sec 922), which may set
 * FZN_NODE_FILES_WANTED_MOST. */
#define FZN_NODE_FILES_WANTS_MAX 64u
/* The words a fetch stopped short with, sec 1998, its terminator counted:
 * "the disk refused: " and the system's own words for the write. */
#define FZN_NODE_FILES_WHY_MAX 120u

typedef enum fzn_node_files_err {
	FZN_NODE_FILES_OK = 0,
	FZN_NODE_FILES_ERR_MALFORMED = -1,
	/* Not held here, or not all of it. */
	FZN_NODE_FILES_ERR_ABSENT = -2,
	/* The disk refused. */
	FZN_NODE_FILES_ERR_STORE = -3,
	/* Empty, or past FZN_NODE_FILE_MAX. */
	FZN_NODE_FILES_ERR_SIZE = -4,
	/* Sealing or opening refused: the key is not this file's, or a leaf
	 * on disk is not what was sealed. */
	FZN_NODE_FILES_ERR_CRYPTO = -5,
	/* A transfer of the blob is running. */
	FZN_NODE_FILES_ERR_BUSY = -6,
	/* An export's destination exists already. */
	FZN_NODE_FILES_ERR_EXISTS = -7,
	/* The peer did not answer. */
	FZN_NODE_FILES_ERR_NO_ANSWER = -8,
	/* The peer answered with something that is not the answer. */
	FZN_NODE_FILES_ERR_SHAPE = -9,
	/* The peer's leaves did not prove against the root. Nothing written. */
	FZN_NODE_FILES_ERR_UNVERIFIED = -10,
	/* The peer holds none of it, or not all. */
	FZN_NODE_FILES_ERR_NOT_THERE = -11,
	/* As many wants, or shares, as this node keeps (sec 846). */
	FZN_NODE_FILES_ERR_FULL = -12,
	/* A file put changed while it was read -- shortened, or written to
	 * between its two passes (sec 1998): nothing kept. */
	FZN_NODE_FILES_ERR_CHANGED = -13
} fzn_node_files_err_t;

const char *fzn_node_files_err_str(fzn_node_files_err_t err);

typedef struct fzn_node_file_ref {
	uint8_t root[FZN_BLOB_HASH_LEN];
	uint8_t key[FZN_BLOB_KEY_LEN];
	uint64_t length;
} fzn_node_file_ref_t;

/* The 72 bytes, root then key then length big-endian, and back. */
void fzn_node_file_ref_write(const fzn_node_file_ref_t *ref, uint8_t out[FZN_NODE_FILE_REF_LEN]);
int fzn_node_file_ref_read(const uint8_t in[FZN_NODE_FILE_REF_LEN], fzn_node_file_ref_t *ref);

/* How a store lets go what is large, sec 2171: `letting` below. */
typedef enum {
	FZN_NODE_FILES_LETTING_AT_ONCE = 0,
	FZN_NODE_FILES_LETTING_NONE,
	FZN_NODE_FILES_LETTING_SOME
} fzn_node_files_letting_t;

enum fzn_node_files_suspect {
	FZN_NODE_FILES_SUSPECT_NONE = 0,
	FZN_NODE_FILES_SUSPECT_WAITING,
	FZN_NODE_FILES_SUSPECT_GIVEN_UP
};

/* WHO PUTS, sec 2179: the queue of files a person adds, a request kept until
 * its files are put, and the work done in one call. */
typedef enum fzn_node_files_put_lane {
	FZN_NODE_FILES_PUT_QUEUE,
	FZN_NODE_FILES_PUT_REQUEST,
	FZN_NODE_FILES_PUT_CALL,
	FZN_NODE_FILES_PUT_LANES
} fzn_node_files_put_lane_t;

/* HOW LONG THE END of a check somebody asked for is kept, sec 2189. */
#define FZN_NODE_FILES_ENDED_MS 60000u

typedef struct fzn_node_files {
	char dir[FZN_NODE_FILES_DIR_MAX];
	const fzn_hash_ops_t *hash;
	const fzn_aead_ops_t *aead;
	const fzn_random_ops_t *rng;
	uint8_t busy[FZN_NODE_FILES_BUSY_MAX][FZN_BLOB_HASH_LEN];
	size_t n_busy;
	/* Set when a file is wanted, for a caller that fetches on a timer to
	 * fetch now instead; the caller clears it. sec 491. */
	/* WHAT A WORD THAT A FILE IS HERE CARRIES, FZN_MSG_COOKIE_LEN bytes the asking for it gives
	 * back; NULL for none. Set by whoever calls the answer, for that call. */
	const uint8_t *cookie;
	int fresh;
	/* Moves as a file is wanted or let go, sec 2205: a list of the wanted is good until then. */
	unsigned wants;
	/* Where the scrub left off, sec 492: the root it checked last. */
	uint8_t scrub_after[FZN_BLOB_HASH_LEN];
	/* THE SHARES' STORE, sec 493 -- the node's, where contacts and groups
	 * live too -- or NULL: then no file is served to a contact and the
	 * share verbs are unsupported. Set by the caller after init. */
	const fzn_persist_ops_t *store;
	/* THE SHARES BY ROOT, sec 954, read from `store` at first use and kept
	 * as shares are made and taken back here: every writer of the rows is
	 * this module. `fzn_node_files_release` lets it go. */
	struct fzn_node_files_shares *shares;
	/* THIS USER, as a group knows one, sec 2286: a file shared with a group is for its
	 * members while this user is one. NULL, whatever group is held. */
	const uint8_t *(*self)(void);
	/* WHETHER `who` IS A CONTACT OF THIS USER'S NOW, sec 2289: a public file is every
	 * contact's, and one shared with somebody by name theirs while they are one; a group's
	 * goes by who is in it. NULL, whoever asks. */
	int (*stands)(const uint8_t who[FZN_PUBKEY_LEN]);
	/* THE FILES HELD, by root, sec 955: read from `dir` and kept while
	 * the directory is unchanged since, by its time. */
	struct fzn_node_files_roots *roots;
	/* WHERE EACH FILE IS BEING PLAYED FROM, sec 998: a leaf, by root, that
	 * its fetch asks from first and wraps round from -- sec 29's streaming
	 * policy, which the daemon's fetch never used. In memory: after a start
	 * a file is fetched from its start until asked again. */
	struct fzn_node_files_playhead {
		uint8_t root[FZN_BLOB_HASH_LEN];
		uint64_t leaf;
	} *playheads;
	size_t n_playheads, playheads_room;
	/* THE PUTS RUNNING, sec 1707, one a lane or NULL. */
	struct fzn_node_files_put *put[FZN_NODE_FILES_PUT_LANES];
	/* A CHECK AT REST RUNNING A STEP AT A TIME, sec 1708, or NULL. */
	struct fzn_node_files_verifying *verifying;
	/* THOSE SET ASIDE for a check somebody asked, sec 2189, longest there first:
	 * gone on with at their own asker's next ask, or once none runs. As many as are
	 * asked for: with room for eight, ten asked for in turn each ended another. */
	struct fzn_node_files_verifying **aside;
	size_t n_aside, aside_room;
	/* HOW EACH CHECK ASKED FOR ENDED, sec 2189, whoever took it to its end: kept
	 * FZN_NODE_FILES_ENDED_MS, `told` once an asker who said nothing of an
	 * earlier answer has had it. `err` is what ended it, OK where it was
	 * checked to its end. */
	struct fzn_node_files_ended {
		uint8_t root[FZN_BLOB_HASH_LEN];
		int on, told, err;
		uint64_t dropped, at_ms;
	} *ended;
	size_t n_ended;
	/* WHAT IS LARGE LET GO A PART AT A TIME, sec 2171: a file's blocks are
	 * freed in the call that removes it, 0.2 s a GiB in memory and 0.4 on a
	 * disk. FZN_NODE_FILES_LETTING_AT_ONCE for a caller with no loop; a caller
	 * that calls `fzn_node_files_let_go_step` sets _SOME once, and what a run
	 * before left is let go too. `gone` is the one being let go. */
	fzn_node_files_letting_t letting;
	char gone[2u * FZN_BLOB_HASH_LEN + 16u];
	/* A FILE WHOSE PROOF DID NOT HOLD when a peer asked for it, sec 2179: the
	 * next this store's scrub checks, out of its turn. _GIVEN_UP is one whose
	 * check found nothing or could not mend it, not taken up again for the
	 * same file until another is suspected or the store is opened again. */
	struct {
		uint8_t root[FZN_BLOB_HASH_LEN];
		enum fzn_node_files_suspect state;
	} suspect;
	/* THE LAST CHECK ENDED, sec 2179: of `root`, `tree_mended` where its tree
	 * was damaged and made again, and `unread` the leaves let go as the disk would
	 * not read them (sec 2222), for a caller to say; the caller clears both. */
	struct {
		uint8_t root[FZN_BLOB_HASH_LEN];
		int tree_mended;
		uint64_t unread;
	} checked;
	/* THE FETCH RUNNING HERE, sec 1601: the spool its leaves are placed in,
	 * by root. Its bitmap reaches the sidecar only when the fetch's turn
	 * ends, so what is read and said held reads this beside the sidecar --
	 * a leaf is playable once placed, not once its turn of 4096 is done.
	 * Set and cleared by the fetching steps; NULL when none runs. */
	const fzn_spool_t *receiving;
	/* A FILE ALSO SERVED TO `sender` BY SOMETHING ELSE, sec 1000: the notes,
	 * whose attachment naming `root` a share reaches. NULL for nothing else. */
	int (*also_shared)(void *ctx, const uint8_t root[FZN_BLOB_HASH_LEN],
	                   const uint8_t sender[FZN_PUBKEY_LEN]);
	void *also_shared_ctx;
	/* SHARED OR UNSHARED BY HAND with `grantee`, sec 1885: told once the row is
	 * written or gone, for the user's other devices to hear. NULL tells nobody. */
	/* The estate's time in ms, or null for this machine's. */
	uint64_t (*now_ms)(void);
	void (*share_told)(const uint8_t root[FZN_BLOB_HASH_LEN], const uint8_t grantee[FZN_PUBKEY_LEN], int add);
	/* WHAT A VERB ASKED THAT TAKES LONG, sec 2171, offered to the node's loop
	 * before it is done in the one call: an export or a range of one, `len`
	 * bytes from `offset`, and a `put file`. 1 when the loop takes it,
	 * and answers whoever asked when it is done -- with
	 * `fzn_node_files_exported_said` and `fzn_node_files_put_said`, so the
	 * answer is the verb's -- 0 and it is done here. NULL where there is no
	 * loop to do it. */
	int (*export_later)(const fzn_node_file_ref_t *ref, uint64_t offset, uint64_t len, int ranged,
	                    const char *path);
	int (*put_later)(const char *path, int public_);
	/* WHY A FETCH STOPPED SHORT HERE, sec 1998, by root: a write this host's
	 * disk refused, in the write's own words, kept until a leaf of it lands
	 * again or it is whole -- so `get file` says why a file stands still,
	 * where the log said only that the peer's leaves did not prove. The
	 * oldest gives way past FZN_NODE_FILES_BUSY_MAX. */
	struct {
		uint8_t root[FZN_BLOB_HASH_LEN];
		char why[FZN_NODE_FILES_WHY_MAX];
	} stopped[FZN_NODE_FILES_BUSY_MAX];
	size_t n_stopped;
} fzn_node_files_t;

/* WHY A FETCH OF `root` STOPPED SHORT HERE, sec 1998, or NULL for nothing
 * said: the words `get file ROOT` gives after its state. */
const char *fzn_node_files_stopped(const fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN]);

/* THE PLAYHEAD OF `root`, sec 998: the leaf its fetch asks from first, 0
 * when none was set. `fzn_node_files_play` sets it, MALFORMED past the
 * file's end or for no room. */
uint64_t fzn_node_files_playhead(const fzn_node_files_t *files,
                                 const uint8_t root[FZN_BLOB_HASH_LEN]);
fzn_node_files_err_t fzn_node_files_play(fzn_node_files_t *files,
                                         const uint8_t root[FZN_BLOB_HASH_LEN], uint64_t offset,
                                         uint64_t length);

/* Over `dir`, created mode 0700 when it is not there. */
fzn_node_files_err_t fzn_node_files_init(fzn_node_files_t *files, const char *dir,
                                         const fzn_hash_ops_t *hash, const fzn_aead_ops_t *aead,
                                         const fzn_random_ops_t *rng);

/* What `files` holds in memory let go; it may be used again after. */
void fzn_node_files_release(fzn_node_files_t *files);

/* SEAL THE FILE AT `path` under a fresh key, and say what references it. A
 * working name holds it until it is whole and named by its root, so a crash
 * leaves the working name, which the next put replaces. */
/* A PUT A STEP AT A TIME, sec 1707: begun on the file at `path` (with a
 * caller's key, or NULL for a fresh one), then stepped `budget` leaves at
 * a time until `*finished`, `ref` then set; one at a time, a second begin
 * refused BUSY. Progress is leaves done of twice the file's leaves, the
 * two passes. Any failure ends it, its working files gone; cancel ends it
 * by choice. The file at `path` must stay until it is finished. */
fzn_node_files_err_t fzn_node_files_put_begin(fzn_node_files_t *files, const char *path,
                                              const uint8_t *given);
fzn_node_files_err_t fzn_node_files_put_step(fzn_node_files_t *files, uint64_t budget, int *finished,
                                             fzn_node_file_ref_t *ref);
void fzn_node_files_put_progress(const fzn_node_files_t *files, uint64_t *done, uint64_t *total);
void fzn_node_files_put_cancel(fzn_node_files_t *files);
/* THE SAME IN A LANE, sec 2179: a put in each runs beside those of the others,
 * its working names its own. The four above are the QUEUE's. */
fzn_node_files_err_t fzn_node_files_put_lane_begin(fzn_node_files_t *files, fzn_node_files_put_lane_t lane,
                                                   const char *path, const uint8_t *given);
fzn_node_files_err_t fzn_node_files_put_lane_step(fzn_node_files_t *files, fzn_node_files_put_lane_t lane,
                                                  uint64_t budget, int *finished, fzn_node_file_ref_t *ref);
void fzn_node_files_put_lane_progress(const fzn_node_files_t *files, fzn_node_files_put_lane_t lane,
                                      uint64_t *done, uint64_t *total);
void fzn_node_files_put_lane_cancel(fzn_node_files_t *files, fzn_node_files_put_lane_t lane);
/* AND IN ONE CALL, never refused for one in steps. */
fzn_node_files_err_t fzn_node_files_put(fzn_node_files_t *files, const char *path,
                                        fzn_node_file_ref_t *ref);

/* THE SAME, SEALED UNDER `key`, sec 1278: a key derived from the file's own
 * bytes, so the same content put on any node has the same root and a peer
 * already holding it moves nothing -- the convergent key sec 16 left to
 * the holder, who decided it for sticker packs on 2026-11-18 ("the
 * sticker ID is the binary data"). Safe for the AEAD only as long as the
 * key is a function of the content: two different files under one key
 * repeat (key, index) pairs (`blob/blob.h`). Anyone holding the content
 * can derive the key and confirm a node holds it, which for a published
 * pack reveals only that two users keep the same pack. */
fzn_node_files_err_t fzn_node_files_put_keyed(fzn_node_files_t *files, const char *path,
                                              const uint8_t key[FZN_BLOB_KEY_LEN],
                                              fzn_node_file_ref_t *ref);

/* Whether the whole of `root` is here, and its length. */
fzn_node_files_err_t fzn_node_files_held(const fzn_node_files_t *files,
                                         const uint8_t root[FZN_BLOB_HASH_LEN],
                                         uint64_t *length);

/* THE SAME BY THE STORE'S LAST LISTING, `fzn_node_files_list` or `_wanted` having just read
 * it: 1 and the length, with nothing opened. For a caller that asks of thousands. */
int fzn_node_files_listed(const fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN], uint64_t *length);

/* EXPORT the file `ref` names to a new file at `path`, opening every leaf
 * with its key. EXISTS when `path` does; a partial export is removed. */
fzn_node_files_err_t fzn_node_files_export(const fzn_node_files_t *files,
                                           const fzn_node_file_ref_t *ref, const char *path);

/* A RANGE OF THE FILE INTO MEMORY, sec 2179, `len` bytes from `offset` at
 * `out`: each leaf it touches opened with the key, no file made. ABSENT where
 * one of them is not here; what was read of a range that failed is wiped. */
fzn_node_files_err_t fzn_node_files_read_into(const fzn_node_files_t *files, const fzn_node_file_ref_t *ref,
                                              uint64_t offset, size_t len, uint8_t *out);

/* AN EXPORT A STEP AT A TIME, sec 2171, whole (`offset` 0, `len` the file's
 * length) or `fzn_node_files_read_range`'s range, with its rules and its
 * answers: begun, its file made; then `budget` leaves a step until
 * `*finished`, `*whole` then whether the file is held whole. Any failure ends
 * it, the file gone, or a continuation cut back to where it began; cancel
 * ends it so by choice. It is the caller's, so several may run at once. */
typedef struct fzn_node_files_exporting {
	int fd; /* -1 when it is not running */
	fzn_node_file_ref_t ref;
	uint64_t offset, len, first, at, last; /* bytes, and leaves */
	uint64_t shift, asked, settled;
	char path[FZN_SPOOL_FILE_PATH_MAX];
} fzn_node_files_exporting_t;

fzn_node_files_err_t fzn_node_files_exporting_begin(const fzn_node_files_t *files,
                                                    fzn_node_files_exporting_t *x,
                                                    const fzn_node_file_ref_t *ref, uint64_t offset,
                                                    uint64_t len, const char *path);
fzn_node_files_err_t fzn_node_files_exporting_step(const fzn_node_files_t *files,
                                                   fzn_node_files_exporting_t *x, uint64_t budget,
                                                   int *finished, int *whole);
void fzn_node_files_exporting_cancel(fzn_node_files_exporting_t *x);

/* WHAT THE VERBS ANSWER, for one the loop took: `ok`, or a range's `ok
 * whole|partial`, or why not; and a put's `ok REF TIER`, the tier read back. */
size_t fzn_node_files_exported_said(fzn_node_files_err_t err, int ranged, int whole, char *reply,
                                    size_t reply_cap);
size_t fzn_node_files_put_said(const fzn_node_files_t *files, fzn_node_files_err_t err,
                               const fzn_node_file_ref_t *ref, char *reply, size_t reply_cap);

/* DELETE every file of `root`: the sidecar first, so it stops being held
 * before its leaves go. ABSENT when nothing of it is here; BUSY while a
 * transfer of it runs. */
/* THE NEXT PART of what was removed and is not yet off the disk, sec 2171:
 * FZN_NODE_FILES_LET_GO_STEP bytes of one file. 1 while there is more, 0 when
 * there is none, -1 with errno where the disk will not remove it. A stop in
 * the middle leaves the rest under a name no file is held by, for the next run. */
#define FZN_NODE_FILES_LET_GO_STEP ((uint64_t)32u << 20)
int fzn_node_files_let_go_step(fzn_node_files_t *files);

fzn_node_files_err_t fzn_node_files_remove(fzn_node_files_t *files,
                                           const uint8_t root[FZN_BLOB_HASH_LEN]);

/* The whole blobs held, `cap` at most, in order of root; `*count` how many
 * there are in all. */
fzn_node_files_err_t fzn_node_files_list(const fzn_node_files_t *files,
                                         uint8_t (*roots)[FZN_BLOB_HASH_LEN], size_t cap,
                                         size_t *count);

/* THE SAME A PAGE AT A TIME BY NUMBER, sec 2209: `w`, zeroed to begin, holds the files as
 * they were at the first page, and a later one, from where the last ended -- which the
 * caller puts in `w->next` -- is of those. A file removed between two pages moved all after
 * it down one, and the next was passed by. Any other `from` is of the files as they are
 * now. A root of it may be gone since. */
typedef struct fzn_node_files_walk {
	uint8_t (*roots)[FZN_BLOB_HASH_LEN];
	size_t n, cap, next;
} fzn_node_files_walk_t;
fzn_node_files_err_t fzn_node_files_page(const fzn_node_files_t *files, fzn_node_files_walk_t *w, size_t from);

/* A TRANSFER'S ROOT, held busy while it runs so it is not deleted under it,
 * and let go. FULL past FZN_NODE_FILES_BUSY_MAX is MALFORMED. */
fzn_node_files_err_t fzn_node_files_busy(fzn_node_files_t *files,
                                         const uint8_t root[FZN_BLOB_HASH_LEN], int busy);

/* ---- carrying files between hosts, sec 491 ----------------------------
 *
 * THE SHELF'S CONVERSATION (`spool/message.h`'s four messages over the
 * remote hop), with the proofs read from the blob's tree on disk: a HAVE
 * query first, so a peer holding nothing costs one round trip, then a WANT
 * for each canonical span still missing and a DATA answering it, every span
 * verified against the root before a byte of it is written.
 *
 * A WANT IS ITS LENGTH ON DISK. Wanting a file writes its `.len` first, so a
 * `.len` with no whole blob beside it is a file this node is fetching, and a
 * restart picks it up from what the sidecar says is here. Nothing else keeps
 * a list. `remove file` takes a want back as it deletes a file.
 *
 * WHO MAY ASK is the caller's: the node answers the members its remote hop
 * admits, as the shelf does. A contact is served no file; tiers are open
 * (sec 490). Only a WHOLE blob is served -- its tree is built when the last
 * leaf lands, from the leaves read back -- so a host part way through a
 * fetch answers as if it held nothing.
 */

/* THE SERVER: a HAVE_QUERY or a WANT for a file held here whole, answered;
 * 0 for anything else, a root not held included, so a caller can ask the
 * shelf next. NO PROOF IS SENT THAT DOES NOT HOLD, sec 2179: a span whose
 * kept hashes do not fold to the root is answered absent, and the file is
 * `suspect`. */
size_t fzn_node_files_answer(fzn_node_files_t *files, const uint8_t *request,
                             size_t request_len, uint8_t *reply, size_t reply_cap);

/* How a fetch asks a peer: send `request`, fill `reply`. Nonzero on an
 * answer. */
typedef int (*fzn_node_files_ask_t)(void *ctx, const uint8_t *request, size_t request_len,
                                    uint8_t *reply, size_t reply_cap, size_t *reply_len);

/* WANT the file `root` of `length`: its length written down, so it is
 * fetched until it is here. OK at once when it is held already. */
fzn_node_files_err_t fzn_node_files_want(fzn_node_files_t *files,
                                         const uint8_t root[FZN_BLOB_HASH_LEN], uint64_t length);

/* The files wanted and not yet whole, `cap` at most. */
size_t fzn_node_files_wanted(const fzn_node_files_t *files, uint8_t (*roots)[FZN_BLOB_HASH_LEN],
                             uint64_t *lengths, size_t cap);

/* THE FETCHER: up to `budget` leaves of the wanted file `root` from the peer
 * `ask` reaches, resuming what is here, the root held busy while it runs.
 * `*placed` counts leaves placed; OK when the file is whole -- its tree
 * built -- and ABSENT when it is not whole yet, the budget spent. */
fzn_node_files_err_t fzn_node_files_fetch(fzn_node_files_t *files,
                                          const uint8_t root[FZN_BLOB_HASH_LEN],
                                          fzn_node_files_ask_t ask, void *ask_ctx,
                                          uint64_t budget, uint64_t *placed);

/* ---- the scrub, sec 492 -------------------------------------------------
 *
 * RE-VERIFY A FILE AT REST: every leaf read back and hashed at the length
 * the file's length gives it. A leaf placed was proved when it arrived and
 * never again, so this is the only thing that sees a bad sector or a file
 * changed underneath (`spool/spool.h`, "integrity at rest").
 *
 * THE TREE SAYS WHICH LEAF WENT BAD. Each leaf's hash is compared with the
 * tree's level 0, and when the tree itself still folds to the root, exactly
 * the leaves that differ are forgotten. When the tree does not, every leaf
 * goes, and the tree with it; when only the tree is wrong, it is rebuilt
 * from the leaves.
 *
 * REPAIR IS A FETCH. A leaf forgotten stops the blob being whole, and its
 * length stays, so it is a want (sec 491): the next fetch asks for exactly
 * what was dropped. Nothing is deleted -- the bytes stay until overwritten.
 *
 * `*dropped` counts leaves forgotten; ABSENT when the blob is not here
 * whole, which is not checked and not touched. */
fzn_node_files_err_t fzn_node_files_verify(fzn_node_files_t *files,
                                           const uint8_t root[FZN_BLOB_HASH_LEN],
                                           uint64_t *dropped);

/* ONE STEP: the next whole file after the one checked last, in order of
 * root and wrapping, so steps taken on a timer cover the store in turn.
 * `*checked` is 0 or 1. */
fzn_node_files_err_t fzn_node_files_scrub_step(fzn_node_files_t *files, int *checked,
                                               uint64_t *dropped);
/* THE SAME A SLICE AT A TIME, sec 1708: a check running is taken on by
 * `budget` leaves, or the next file in turn begun and taken that far;
 * `*checked` 1 once a file's check ends. */
fzn_node_files_err_t fzn_node_files_scrub_slice(fzn_node_files_t *files, uint64_t budget, int *checked,
                                                uint64_t *dropped);
/* Leaves a person's `get file ROOT check` takes a request, sec 1708: 16
 * MiB -- and no more than fit in FZN_NODE_FILES_CHECK_MS, sec 2171, since 16
 * MiB took 184 ms of a busy machine. */
#define FZN_NODE_FILES_CHECK_SLICE 16384u
#define FZN_NODE_FILES_CHECK_STEP 512u
#define FZN_NODE_FILES_CHECK_MS 20u
/* A CHECK AT REST A STEP AT A TIME, sec 1708: begun on a whole file held,
 * stepped `budget` leaves at a time until `*finished`, `*dropped` then
 * what its repair let go, as fzn_node_files_verify says. One at a time, a
 * second refused BUSY; a file removed, or busy, between steps ends it.
 * Progress says whether one runs, its root and how far. */
fzn_node_files_err_t fzn_node_files_verify_begin(fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN]);
fzn_node_files_err_t fzn_node_files_verify_step(fzn_node_files_t *files, uint64_t budget, int *finished,
                                                uint64_t *dropped);
int fzn_node_files_verify_progress(const fzn_node_files_t *files, uint8_t root[FZN_BLOB_HASH_LEN], uint64_t *done,
                                   uint64_t *total);
void fzn_node_files_verify_cancel(fzn_node_files_t *files);

/* ---- tiers: who besides the members may fetch a file, sec 493 -----------
 *
 * THE HOLDER'S DECISION, 2026-10-07: a PRIVATE file is served to this
 * estate's members and to the contacts and groups it is shared with; a
 * PUBLIC one to every contact of this node as well. A file is private until
 * it is shared or made public.
 *
 * A SHARE IS A ROW in persist slot 29 -- the root and a grantee: a
 * contact's key, a group's id, or FZN_NODE_FILES_EVERY_CONTACT -- filed
 * under a hash of the two, and CORE: a row rolled back is a contact
 * fetching a file after it was unshared. A group's membership is read at the
 * request, as a notes share's is (sec 471). Deleting a file deletes its
 * rows; forgetting a grantee -- a group removed -- deletes its rows, so a
 * group made again under the name reaches nothing it did not share (sec
 * 478's rule).
 *
 * THE CONTACT ASKING has already been found a contact and served by the
 * share capability (`node/admin.c`); this answers only which files.
 *
 * AS MANY AS THE STORE HOLDS, sec 954: a library of 4096 files shared once
 * was a fixed table's whole, and each share listed every row before it. A
 * `small` build (sec 922) may set FZN_NODE_FILES_SHARES_MAX to bound them. */

/* A grantee meaning every contact of this node. */
extern const uint8_t FZN_NODE_FILES_EVERY_CONTACT[FZN_PUBKEY_LEN];

/* Share the file `root`, held here, with `grantee` -- or with `add` 0,
 * stop. ABSENT when the file is not held (sharing) or the share was not
 * there (stopping). */
fzn_node_files_err_t fzn_node_files_share(fzn_node_files_t *files,
                                          const uint8_t root[FZN_BLOB_HASH_LEN],
                                          const uint8_t grantee[FZN_PUBKEY_LEN], int add,
                                          uint64_t now_ms);

/* WHEN THE SHARE WAS MADE, 0 where there is none; and the row's time set back to `at_ms` where it
 * says a later one, as `fzn_notes_share_since` does, sec 2231. */
int fzn_node_files_share_made(const fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN],
                              const uint8_t grantee[FZN_PUBKEY_LEN], uint64_t *at_ms);
int fzn_node_files_share_since(const fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN],
                               const uint8_t grantee[FZN_PUBKEY_LEN], uint64_t at_ms);

/* THE SHARE filed as `row`, sec 1883: 1 with what is shared and with whom. */
int fzn_node_files_share_read(const fzn_node_files_t *files, const uint8_t row[FZN_PUBKEY_LEN],
                              uint8_t root[FZN_BLOB_HASH_LEN], uint8_t grantee[FZN_PUBKEY_LEN]);

/* The grantees of `root`, `cap` at most; `*count` how many. */
fzn_node_files_err_t fzn_node_files_shares_of(const fzn_node_files_t *files,
                                              const uint8_t root[FZN_BLOB_HASH_LEN],
                                              uint8_t (*grantees)[FZN_PUBKEY_LEN], size_t cap,
                                              size_t *count);

/* Whether the contact `sender` may fetch `root`: the file is public, or
 * shared with it, or with a group it is in. */
int fzn_node_files_shared_with(const fzn_node_files_t *files,
                               const uint8_t root[FZN_BLOB_HASH_LEN],
                               const uint8_t sender[FZN_PUBKEY_LEN]);

/* Every row for `grantee` deleted, `*removed` of them. */
fzn_node_files_err_t fzn_node_files_forget(fzn_node_files_t *files,
                                           const uint8_t grantee[FZN_PUBKEY_LEN],
                                           size_t *removed);

/* THE SERVER FOR A CONTACT: `fzn_node_files_answer` for a HAVE_QUERY or a
 * WANT whose root `sender` may fetch, and 0 for any other -- the root read
 * from the request itself, so the question asked and the one permitted are
 * one. */
size_t fzn_node_files_answer_shared(fzn_node_files_t *files, const uint8_t *sender,
                                    const uint8_t *request, size_t request_len,
                                    uint8_t *reply, size_t reply_cap);

/* ---- several peers at once, sec 494 ------------------------------------
 *
 * fuzzypickles' second requirement: parallel batches and an adaptive
 * window. A fetch asks every peer whether it holds the file whole, then
 * keeps spans in flight across all that do, `spool/transfer.h` deciding
 * which: two peers are never sent the same span, a span a peer does not
 * answer in time goes back to be asked of another, and the window opens by
 * one a window of deliveries and halves on a loss (AIMD, no slow start).
 * AND A SPAN SHRINKS ON A LOSS TOO, sec 839: a reply of many pieces comes
 * only if every piece does -- 31 at 20 per cent loss arrive together one
 * time in a thousand -- so a span not answered halves what that peer is
 * asked next, down to one leaf, and a span delivered doubles it back.
 * A peer that fails three times running -- spans that did not prove, or
 * did not come -- is asked nothing more this fetch.
 *
 * A PEER IS TWO CALLS: send a request, saying which message it went out as;
 * and poll for the reply to any of them, saying which it answers. The node's
 * are a caller's (`fzn_caller_send`, `fzn_caller_recv_any`); a test's are
 * another store's answer, queued. No socket here.
 */
#define FZN_NODE_FILES_PEERS_MAX 16u
/* How long a span may be out before it is asked of somebody else. */
#define FZN_NODE_FILES_SPAN_DEADLINE_MS 3000u

typedef struct fzn_node_files_peer {
	int (*send)(void *ctx, const uint8_t *request, size_t request_len, uint32_t *msg);
	/* 1 with a reply to one of this peer's messages, 0 when none came in
	 * `timeout_ms`. */
	int (*poll)(void *ctx, uint8_t *reply, size_t reply_cap, size_t *reply_len, uint32_t *msg,
	            unsigned timeout_ms);
	void *ctx;
} fzn_node_files_peer_t;

/* THE FETCHER OVER SEVERAL PEERS: up to `budget` leaves of the wanted file
 * `root`, `now_ms` the caller's clock, at most `window` spans out at once --
 * the window's ceiling, which a peer's reassembly must have the slots for,
 * up to FZN_TRANSFER_MAX_ASSIGNS. `*placed` counts leaves placed and
 * `*holders` the peers that said they hold it whole. OK when the file is
 * whole, ABSENT when the budget ran out first, NOT_THERE when no peer holds
 * it, and otherwise why the last peer was given up on. */
fzn_node_files_err_t fzn_node_files_fetch_many(fzn_node_files_t *files,
                                               const uint8_t root[FZN_BLOB_HASH_LEN],
                                               const fzn_node_files_peer_t *peers, size_t n_peers,
                                               uint64_t (*now_ms)(void), size_t window,
                                               uint64_t budget, uint64_t *placed,
                                               size_t *holders);

/* ---- the fetch as steps, sec 694 ---------------------------------------
 *
 * THE SAME FETCH, ITS STATE IN A STRUCT, so the loop sends each request,
 * goes on answering its own clients, and hands the fetch each answer when
 * it comes -- the holder's choice, 2026-10-22, after sec 693 measured a
 * fetch keeping a host's local socket waiting 22.7 s. The resumable
 * round's shape (sec 636), and `fzn_node_files_fetch_many` above is these
 * steps driven by its peers' blocking `poll`.
 *
 * A REQUEST IS NAMED BY A TAG, which its answer is handed back with: a
 * peer's "do you hold it whole" while the fetch learns who holds it, and a
 * span asked of a holder after. A tag carries a generation, so the answer
 * to a span since asked of somebody else is told apart and dropped.
 *
 *   `fzn_node_files_fetching_begin`  the file claimed: OK, or why not --
 *                                    OK and over at once when it is held
 *   `fzn_node_files_fetching_next`   1 with the next request to send, its
 *                                    peer and its tag; 0 for none now --
 *                                    the window full, the budget spent, or
 *                                    the holders not all answered
 *   `fzn_node_files_fetching_take`   a tag's answer, or with `reply` NULL
 *                                    none: the deadline passed, or it could
 *                                    not be sent
 *   `fzn_node_files_fetching_over`   1 when nothing more will be asked
 *   `fzn_node_files_fetching_tree`   once over, the tree made where it was
 *                                    not kept, a step at a time: 1 while
 *                                    there is more (sec 2171)
 *   `fzn_node_files_fetching_end`    the fetch closed: OK when the file is
 *                                    whole, as `fetch_many` answers
 *
 * A FILE'S TREE IS KEPT AS ITS LEAVES LAND, sec 2171, from the hashes that
 * proved them, so a fetch ends whole with nothing read back. One whose leaves
 * landed with no tree kept -- begun by a node from before that, or stopped
 * with a tree it could not write -- has its tree made from them at the end:
 * by `fzn_node_files_fetching_tree`, a slice of the caller's loop at a time,
 * or by the end itself in one call, some 10 s a gigabyte. A stop meanwhile
 * loses the tree so far and no leaf: every leaf is here, so the next begin is
 * over at once, with no peer needed, and the tree is begun again.
 *
 * ONE FETCH AT A TIME IN A PROCESS, of those keeping what has arrived in
 * the module's one bitmap, sized for the largest file. A fetch handed a
 * bitmap of its own (`fzn_node_files_fetching_own`, after begin) runs beside
 * it and beside others so handed -- a file catalog's pull keeps several
 * pieces in flight that way while the node's own fetch runs, sec 2059. */
#define FZN_NODE_FILES_TAG_HOLDS 0x80000000u

/* A FETCH YIELDS TO THE ESTATE'S OTHER TRAFFIC ON A SLOW LINK, sec 1996.
 * A peer's spans are asked so that what the fetch has out is about its
 * delivery rate times the round trip and FZN_NODE_FILES_QUEUE_MS -- the
 * most a round's ask, a call's word or an ack crossing the same link
 * waits behind the fetch -- and no one span is more than that delay's
 * worth. The rate is the highest of the last FZN_NODE_FILES_PACE_SAMPLES
 * spans', each the leaves delivered while it was out over the time it was
 * out; until a span has come there is none, and the span is asked whole.
 * On a fast link the pace asks what the window and the span did before. */
#define FZN_NODE_FILES_QUEUE_MS 100u
#define FZN_NODE_FILES_PACE_SAMPLES 8u

typedef struct fzn_node_files_open {
	fzn_spool_file_t file;
	fzn_spool_t spool;
	uint64_t length;
	uint64_t leaves;
	size_t last;
} fzn_node_files_open_t;

/* A tree being made again from the leaves on disk, sec 2171. */
typedef struct fzn_node_files_tree {
	int on, fd;
	uint64_t leaves, settled;
	fzn_blob_levels_builder_t builder;
} fzn_node_files_tree_t;

typedef struct fzn_node_files_fetching {
	fzn_node_files_t *files;
	uint8_t root[FZN_BLOB_HASH_LEN];
	size_t n_peers, window;
	uint64_t budget, placed, steps;
	uint64_t began_ms; /* the first request's time, sec 2440 */
	int phase; /* 0 asking who holds it, 1 fetching, 2 over */
	int opened, busy;
	fzn_node_files_err_t err, last;
	fzn_node_files_open_t h;
	fzn_transfer_t transfer;
	fzn_transfer_assign_t assigns[FZN_TRANSFER_MAX_ASSIGNS];
	struct {
		int live;
		size_t peer;
		uint32_t transfer;
		uint32_t gen;
		fzn_spool_range_t range;
		/* WHEN IT WENT, and what its peer had delivered by then: its
		 * answer's time and the rate it was delivered at, sec 1996. */
		uint64_t sent_ms, delivered_then;
	} out[FZN_TRANSFER_MAX_ASSIGNS];
	uint8_t cookies[FZN_NODE_FILES_PEERS_MAX][FZN_MSG_COOKIE_LEN];
	unsigned failures[FZN_NODE_FILES_PEERS_MAX];
	/* THE LEAVES A WANT ASKS OF EACH PEER, sec 839: FZN_NODE_FILES_SPAN at
	 * first, halved by a span that does not come and doubled again by one
	 * that does. */
	uint32_t span[FZN_NODE_FILES_PEERS_MAX];
	int alive[FZN_NODE_FILES_PEERS_MAX];
	int asked[FZN_NODE_FILES_PEERS_MAX];  /* 0 not, 1 out, 2 answered */
	size_t live_peers, holders, n_out, turn;
	uint32_t next_transfer, gen;
	unsigned since_checkpoint;
	/* THE PACE OF EACH PEER, sec 1996: the leaves it has out and has
	 * delivered, the round trip with nothing of the fetch's ahead -- its
	 * holds question's, or a span's, the shorter -- and the last
	 * FZN_NODE_FILES_PACE_SAMPLES rates its spans were delivered at, in
	 * leaves a second. From them, what it is asked and how much at once. */
	uint64_t pace_out[FZN_NODE_FILES_PEERS_MAX];
	uint64_t pace_delivered[FZN_NODE_FILES_PEERS_MAX];
	uint64_t pace_base_ms[FZN_NODE_FILES_PEERS_MAX];
	uint64_t pace_asked_ms[FZN_NODE_FILES_PEERS_MAX];
	uint32_t pace_rates[FZN_NODE_FILES_PEERS_MAX][FZN_NODE_FILES_PACE_SAMPLES];
	unsigned pace_samples[FZN_NODE_FILES_PEERS_MAX];
	/* THE WRITE'S OWN ERROR, sec 1998: errno of the write this host's disk
	 * refused, 0 for none seen; and whether the fetch's end recorded words
	 * not recorded before, for a caller that warns once and not each turn. */
	int store_errno;
	int stopped_anew;
	/* A BITMAP OF ITS OWN, sec 2059, or NULL for the module's. */
	uint8_t *own_present;
	size_t own_present_cap;
	/* THE TREE AS THE LEAVES LAND, sec 2171, -1 where it is not kept; the
	 * asking's end taken, once; the tree made again; and the leaves let go
	 * where those on the disk were not the blob's. */
	int tree_fd, landed;
	fzn_node_files_tree_t again;
	uint64_t lost;
} fzn_node_files_fetching_t;

/* What a peer may be asked now: the leaves one span of it may carry, at
 * most `want`, or 0 while what it has out fills its pace. */
uint64_t fzn_node_files_pace_room(const fzn_node_files_fetching_t *f, size_t peer,
                                  uint64_t want);
/* What `peer`'s spans were last delivered at, leaves a second, 0 before
 * one came; and its round trip in `*base_ms` (may be NULL), 0 unmeasured. */
uint64_t fzn_node_files_pace_rate(const fzn_node_files_fetching_t *f, size_t peer,
                                  uint64_t *base_ms);

fzn_node_files_err_t fzn_node_files_fetching_begin(fzn_node_files_fetching_t *f,
                                                   fzn_node_files_t *files,
                                                   const uint8_t root[FZN_BLOB_HASH_LEN],
                                                   size_t n_peers, size_t window,
                                                   uint64_t budget);

/* THE BYTES A BITMAP OF ITS OWN NEEDS for the fetch begun, 0 where it asks
 * nothing (over at once); and that bitmap handed to it, the caller's until
 * the fetch is ended: 1, or 0 where it is too small or the fetch has opened
 * its file already. */
size_t fzn_node_files_fetching_bitmap_len(const fzn_node_files_fetching_t *f);
int fzn_node_files_fetching_own(fzn_node_files_fetching_t *f, uint8_t *bitmap, size_t cap);

int fzn_node_files_fetching_next(fzn_node_files_fetching_t *f, uint64_t now_ms, size_t *peer,
                                 uint32_t *tag, uint8_t *request, size_t cap,
                                 size_t *request_len);

void fzn_node_files_fetching_take(fzn_node_files_fetching_t *f, uint32_t tag,
                                  const uint8_t *reply, size_t reply_len, uint64_t now_ms);
/* A TURN OVER FOR BEING SLOW, sec 2440, asked where other files wait: 1 when the
 * fetch has gone on `turn_ms` and, at the rate its leaves came, what its budget
 * or the file has left would take longer than that again. It asks no more then,
 * and is over once what is out has come or is given up, every leaf kept, to go
 * on when its turn comes back. A budget of leaves alone let one holder behind a
 * slow line keep the fetch for a quarter of an hour. 0 where it goes on. */
int fzn_node_files_fetching_turn(fzn_node_files_fetching_t *f, uint64_t now_ms, uint64_t turn_ms);
/* WHICH OF THE FETCH'S PEERS `tag` asked: SIZE_MAX for a question no longer out. */
size_t fzn_node_files_fetching_peer(const fzn_node_files_fetching_t *f, uint32_t tag);

/* `tag`'S PEER ANSWERED THAT IT WILL LATER, sec 2400: what was asked is to be asked anew, and the
 * peer is not charged as one that is silent is. Until when is the caller's, who asks nothing
 * meanwhile. */
void fzn_node_files_fetching_back(fzn_node_files_fetching_t *f, uint32_t tag);

int fzn_node_files_fetching_over(const fzn_node_files_fetching_t *f);

/* ONCE IT IS OVER, its tree a step of `budget` leaves on, sec 2171: 1 while
 * there is more to do, 0 when the fetch is to be ended. How far, 0 where no
 * tree is being made. And a fetch stopped as it stands, its tree unmade, for
 * a removal: the end is then at once. */
int fzn_node_files_fetching_tree(fzn_node_files_fetching_t *f, uint64_t budget);
/* Every leaf of a file still wanted is here, only its tree is not: a fetch of
 * it asks no peer. */
int fzn_node_files_all_here(const fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN]);
int fzn_node_files_fetching_tree_progress(const fzn_node_files_fetching_t *f, uint64_t *done, uint64_t *total);
void fzn_node_files_fetching_stop(fzn_node_files_fetching_t *f);

fzn_node_files_err_t fzn_node_files_fetching_end(fzn_node_files_fetching_t *f, uint64_t *placed,
                                                 size_t *holders);

/* How long a span may be out before it is asked of somebody else, in
 * milliseconds: FZN_NODE_FILES_SPAN_DEADLINE_MS, or sec 692's bench's in a
 * test build -- the deadline a stepped fetch's caller gives each request. */
unsigned long fzn_node_files_span_deadline_ms(void);

/* ---- what the clients ask of a file, sec 495 --------------------------
 *
 * fuzzypickles' clients, measured against what they call today: progress
 * while a file arrives, a ranged read of what has arrived, the tier a file
 * was actually stored under, and a check at rest on request. */

typedef struct fzn_node_file_status {
	uint64_t length;  /* bytes */
	uint64_t held;    /* leaves here */
	uint64_t total;   /* leaves in all */
	int whole;        /* held whole, its tree beside it: served and exported */
	int wanted;       /* being fetched */
	int busy;         /* a transfer is running on it now */
	int public_;      /* served to every contact */
	size_t shares;    /* contacts and groups it is shared with */
	/* Why its fetch stopped short here, sec 1998: fzn_node_files_stopped's
	 * words, empty for none. */
	char why[FZN_NODE_FILES_WHY_MAX];
} fzn_node_file_status_t;

/* WHERE A FILE STANDS: held whole, or wanted and how much is here. ABSENT
 * when it is neither. */
fzn_node_files_err_t fzn_node_files_status(const fzn_node_files_t *files,
                                           const uint8_t root[FZN_BLOB_HASH_LEN],
                                           fzn_node_file_status_t *status);

/* A RANGED READ of the file `ref` names: `len` bytes from `offset` opened
 * with its key into a new file at `path`, WHILE IT ARRIVES -- every leaf the
 * range touches must be here, and each was proved against the root as it
 * landed. ABSENT, with nothing written, when the fetch has not reached the
 * range; MALFORMED past the file's end. `*whole` says whether the file is. */
fzn_node_files_err_t fzn_node_files_read_range(const fzn_node_files_t *files,
                                               const fzn_node_file_ref_t *ref, uint64_t offset,
                                               uint64_t len, const char *path, int *whole);

/* THE NODE'S VERBS, for `node/admin.h`'s hook; 0 when `request` is not one:
 *
 *     put file PATH [public] seal the file at PATH; answers its reference and
 *                            the tier written: `ok REF private|public`
 *     get file REF PATH      export it to PATH, a file that is not there
 *     get file REF OFFSET LENGTH PATH
 *                            that range, while the file arrives, sec 495:
 *                            `ok whole|partial`; a PATH of two numbers is
 *                            read as a range, so name one absolutely
 *     get file ROOT          `ok HELD TOTAL LENGTH whole|partial|fetching
 *                            private|public SHARES [busy]`, sec 495
 *     get file ROOT check [DONE]
 *                            the check at rest, a slice an ask: `ok checking
 *                            DONE TOTAL` until `ok intact` or `ok dropped N`,
 *                            sec 495; DONE as last answered, so that a check
 *                            ended since is told rather than begun again
 *     fetch file REF [at OFFSET]
 *                            fetch it from the pull peers, the contacts
 *                            sharing with this node and the siblings it
 *                            reaches, secs 491, 493, 579; AT a byte, the
 *                            leaves from there first, then the rest --
 *                            asked again while it arrives, a seek (sec 998)
 *     remove file ROOT       delete it here, or stop fetching it
 *     list file [FROM]       `ok TOTAL FROM ROOT,LENGTH[,public][,shared] ...`,
 *                            files arriving after the whole ones, marked
 *                            `,fetching=HELD/TOTAL`, sec 495
 *     set file ROOT public|private
 *     grant file ROOT NAME|@GROUP     share it with a contact or a group
 *     revoke file ROOT NAME|@GROUP    stop
 *
 * REF is the reference in hex, ROOT the root. All need this node's own
 * user: a put reads a file as the node, an export writes one. */
size_t fzn_node_files_local(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
                            char *reply, size_t reply_cap);

/* WHY A PATH A PERSON NAMED WOULD NOT OPEN, sec 2327, of `error`, an errno: the system's own words but
 * for one that is not there. Good until the next call. */
const char *fzn_node_files_path_refused(int error);

#endif /* FZN_NODE_FILES_H */
