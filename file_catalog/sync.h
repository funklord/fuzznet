/*
 * A FILE CATALOG PULLED FROM ANOTHER HOST, project.md sec 2056: stage 2 of
 * the file catalog (sec 2049), one way, for a backup -- diskcfgd-backup's
 * case: a host pulls another's catalog, a version a run, and keeps what it
 * pulled as versions that are never changed.
 *
 * THE CATALOG IS AS SENSITIVE AS THE FILES (the holder). So a source serves
 * one only to a host it was GRANTED to by name (`fzn_file_catalog_grants`),
 * kept in a file beside the node's state that only the node's own user --
 * root, on a machine backed up whole -- writes through the local leg; it is
 * READ only when asked, and nothing is pushed. It crosses inside the
 * session the two hosts already have, which is encrypted.
 *
 * WHAT CROSSES (file_catalog/catalog_sync.situ): the puller asks for a
 * version of ROOT -- the catalog's root, or a directory in it, a PART of the
 * tree -- and the source makes that version's file a blob of its catalog's
 * store, under a key derived from its bytes, and answers its reference;
 * for a part it first writes a version holding that directory alone, its
 * paths made relative to it. Making ready is done a slice per ask, so a
 * large catalog never holds the source's loop: the puller is told "not
 * yet" and asks again. Then the version's blob and every piece of bytes it
 * names are fetched as node/files fetches a file -- the same steps, so the
 * same pace (sec 1996) that leaves room on the link for the estate's
 * control traffic -- each request wrapped as `blob` so the source answers
 * it from the catalog's store and from nothing else.
 *
 * RESUMABLE: a piece wanted has its length on disk and every leaf placed is
 * in its sidecar (node/files), so a pull cut off -- the node stopped, the
 * link gone -- and asked again fetches only what is not here. A piece
 * already held, by this pull or any before, is not asked for at all: the
 * pieces' keys are derived from their bytes (sec 1278), so the same bytes
 * are the same blob in every store.
 *
 * WHERE THE VERSION GOES: the pulled version's file is opened and read
 * whole -- its chain checked to its end, its head naming the ROOT and the
 * number asked -- before anything it names is asked for, and it is put
 * into the store's `versions/` under the source's number, by link(), only
 * once every piece it names is here. A store keeps one root, as a scanned
 * one does.
 *
 * A LIBRARY, silent without a log its caller hands it; the daemon serves
 * and pulls with it, and `tool/live_catalog_pull.py` is its live test.
 */
#ifndef FZN_FILE_CATALOG_SYNC_H
#define FZN_FILE_CATALOG_SYNC_H

#include <stddef.h>
#include <stdint.h>

#include "file_catalog.h"
#include "version.h"

struct flog_t;

/* The longest ROOT a grant or an ask names, its terminator not counted. */
#define FZN_FILE_CATALOG_SYNC_ROOT_MAX 4096u
/* A SOURCE THAT ANSWERS NONE OF SO MANY ASKS in a row, about a minute of
 * them, is given up on: the pull ends saying so. */
#define FZN_FILE_CATALOG_SYNC_UNANSWERED 20u
/* The longest words a pull's failure is said in. */
#define FZN_FILE_CATALOG_SYNC_WHY_MAX 300u
/* WHAT A SOURCE DOES FOR ONE ASK while it makes a version ready: so many
 * bytes read, digested or sealed, some tens of milliseconds, before it
 * answers "not yet". */
#define FZN_FILE_CATALOG_SYNC_SLICE (8u * 1024u * 1024u)

/* ROOT AS A GRANT OR AN ASK NAMES IT: absolute, no empty, `.` or `..` part,
 * no `/` at its end but for "/" itself, at most FZN_FILE_CATALOG_SYNC_ROOT_MAX. */
int fzn_file_catalog_sync_root_ok(const char *root, size_t len);
/* Whether `inner` is `outer` or lies under it; both as root_ok has them. */
int fzn_file_catalog_sync_within(const char *outer, const char *inner);

/* ---- the grants, on the source ------------------------------------------ */

typedef struct fzn_file_catalog_grant {
	uint8_t host[32];
	char root[FZN_FILE_CATALOG_SYNC_ROOT_MAX + 1u];
	char store[FZN_FILE_CATALOG_DIR_MAX];
} fzn_file_catalog_grant_t;

typedef struct fzn_file_catalog_grants {
	char path[FZN_FILE_CATALOG_DIR_MAX + 64u];
	fzn_file_catalog_grant_t *list;
	size_t n, cap;
	struct flog_t *log;
} fzn_file_catalog_grants_t;

/* THE GRANTS KEPT AT `path`, a file of this user's alone; none where it is
 * not there. DAMAGED where it does not read whole, and nothing is granted. */
fzn_file_catalog_err_t fzn_file_catalog_grants_load(fzn_file_catalog_grants_t *g, const char *path,
                                                    struct flog_t *log);
/* A GRANT ADDED, or with `add` 0 taken back -- by its host and root -- and
 * the file written again whole, mode 0600, before it is said done. ABSENT
 * for a grant to take back that was never made; one made twice is one. */
fzn_file_catalog_err_t fzn_file_catalog_grants_put(fzn_file_catalog_grants_t *g, const fzn_file_catalog_grant_t *grant,
                                                   int add);
void fzn_file_catalog_grants_free(fzn_file_catalog_grants_t *g);
/* THE GRANT letting `host` pull `root` -- one whose root `root` is within --
 * or NULL. */
const fzn_file_catalog_grant_t *fzn_file_catalog_grants_find(const fzn_file_catalog_grants_t *g, const uint8_t host[32],
                                                             const char *root);

/* ---- serving, on the source --------------------------------------------- */

typedef struct fzn_file_catalog_serve {
	fzn_file_catalog_store_t store;
	int open;
	const fzn_hash_ops_t *hash;
	const fzn_aead_ops_t *aead;
	const fzn_random_ops_t *rng;
	struct flog_t *log;
	/* THE VERSION BEING MADE READY, or made ready: 0 none, 1 cutting a part
	 * out, 2 digesting, 3 sealing, 4 ready. */
	int stage;
	uint64_t number;
	char root[FZN_FILE_CATALOG_SYNC_ROOT_MAX + 1u];
	char path[FZN_FILE_CATALOG_DIR_MAX + 128u];
	fzn_file_catalog_store_t part;
	fzn_file_catalog_reader_t reader;
	fzn_file_catalog_writer_t writer;
	int reading, writing;
	char *rel;
	size_t rel_len;
	int found; /* the part's own directory met in the version */
	fzn_file_catalog_digest_t digest;
	int digesting, fd;
	uint64_t size, at, done;
	uint8_t key[32];
	fzn_node_file_ref_t ref;
	/* THE BYTES ONE ASK MAKES READY, FZN_FILE_CATALOG_SYNC_SLICE unless a
	 * test makes it small. */
	uint64_t slice;
} fzn_file_catalog_serve_t;

void fzn_file_catalog_serve_init(fzn_file_catalog_serve_t *s, const fzn_hash_ops_t *hash, const fzn_aead_ops_t *aead,
                                 const fzn_random_ops_t *rng, struct flog_t *log);
void fzn_file_catalog_serve_close(fzn_file_catalog_serve_t *s);
/* A `version_ask` ANSWERED for `grant`, which the caller found lets the
 * asker pull `root`: version `at` (0 the newest) made ready a slice further,
 * and answered as `version` -- ready with its reference, or not yet -- or
 * refused as a STATUS. The reply's length, 0 for no room. */
size_t fzn_file_catalog_serve_version(fzn_file_catalog_serve_t *s, const fzn_file_catalog_grant_t *grant, const char *root,
                                      uint64_t at, uint8_t *reply, size_t cap);
/* A `blob`'s spool message answered from `grant`'s store, as node/files
 * answers one; a STATUS where the store will not open, 0 where the message
 * is none node/files reads. */
size_t fzn_file_catalog_serve_blob(fzn_file_catalog_serve_t *s, const fzn_file_catalog_grant_t *grant,
                                   const uint8_t *inner, size_t inner_len, uint8_t *reply, size_t cap);
/* A REQUEST FROM THE HOST `sender`, one of this estate's, ANSWERED: 0 when
 * it is no FZN_CMD_CATALOG request between hosts, else the reply's length --
 * a version, a blob's answer, or a STATUS: DENIED where nothing granted to
 * `sender` reaches what it asks, the grant read from `grants` at each ask. */
size_t fzn_file_catalog_serve_answer(fzn_file_catalog_serve_t *s, const fzn_file_catalog_grants_t *grants,
                                     const uint8_t sender[32], const uint8_t *request, size_t request_len,
                                     uint8_t *reply, size_t cap);

/* ---- pulling, on the backup host ---------------------------------------- */

typedef enum fzn_file_catalog_pull_stage {
	FZN_FILE_CATALOG_PULL_IDLE = 0,
	FZN_FILE_CATALOG_PULL_ASKING = 1,
	FZN_FILE_CATALOG_PULL_VERSION = 2,
	FZN_FILE_CATALOG_PULL_PIECES = 3,
	FZN_FILE_CATALOG_PULL_DONE = 4,
	FZN_FILE_CATALOG_PULL_FAILED = 5
} fzn_file_catalog_pull_stage_t;

/* WHAT A REQUEST OF THE PULL IS, which its answer is handed back with. */
typedef enum fzn_file_catalog_pull_kind {
	FZN_FILE_CATALOG_PULL_ASK_VERSION = 1,
	FZN_FILE_CATALOG_PULL_ASK_BLOB = 2
} fzn_file_catalog_pull_kind_t;

typedef struct fzn_file_catalog_pull_piece {
	uint8_t root[32], key[32];
	uint64_t length;
	int done; /* 0 to fetch, 1 held before the pull asked, 2 fetched by it */
} fzn_file_catalog_pull_piece_t;

typedef struct fzn_file_catalog_pull {
	fzn_file_catalog_pull_stage_t stage;
	fzn_file_catalog_store_t into;
	int open, lock_fd;
	struct flog_t *log;
	char root[FZN_FILE_CATALOG_SYNC_ROOT_MAX + 1u];
	uint64_t at, number;
	fzn_node_file_ref_t version_ref;
	/* THE VERSION ASK: out, and when to ask again; how many in a row went
	 * unanswered, FZN_FILE_CATALOG_SYNC_UNANSWERED ending the pull. */
	int asking;
	unsigned unanswered;
	uint64_t ask_at_ms, waited_ms, waiting_since_ms;
	/* THE PIECES THE VERSION NAMES, each fetched in turn from `next`. */
	fzn_file_catalog_pull_piece_t *pieces;
	size_t n_pieces, cap_pieces, next;
	uint64_t held, fetched, bytes, bytes_fetched;
	/* THE FETCH OF ONE BLOB, the version's or a piece's: node/files' steps,
	 * one peer, the source. */
	fzn_node_files_fetching_t fetching;
	int fetching_on;
	const uint8_t *fetching_root;
	uint64_t fetching_length;
	unsigned failures;
	size_t window;
	/* THE SOURCE'S PACE, sec 1996, carried from one blob's fetch to the
	 * next: each would otherwise ask its first span whole, before it knew
	 * the link, and a pull of many pieces is many fetches. */
	uint32_t pace_rates[FZN_NODE_FILES_PACE_SAMPLES];
	unsigned pace_samples;
	uint64_t pace_base_ms;
	char why[FZN_FILE_CATALOG_SYNC_WHY_MAX + 1u];
} fzn_file_catalog_pull_t;

/* A PULL BEGUN of version `at` (0 the newest) of `root` on the source, into
 * the store at `into`, made where it is not there: OK, or why not -- the
 * store refused, or another pull or scan holds it (BUSY). `window` is the
 * most spans a fetch keeps out. */
fzn_file_catalog_err_t fzn_file_catalog_pull_begin(fzn_file_catalog_pull_t *p, const char *into, const char *root,
                                                   uint64_t at, size_t window, const fzn_hash_ops_t *hash,
                                                   const fzn_aead_ops_t *aead, const fzn_random_ops_t *rng,
                                                   struct flog_t *log);
/* THE NEXT REQUEST for the source: 1 with it in `request`, its kind and its
 * tag; 0 for none now. `may_fetch` 0 while something else in the process
 * holds node/files' one fetch: then no fetch of a blob is begun. */
int fzn_file_catalog_pull_next(fzn_file_catalog_pull_t *p, uint64_t now_ms, int may_fetch, int *kind, uint32_t *tag,
                               uint8_t *request, size_t cap, size_t *request_len);
/* A REQUEST'S ANSWER, or with `reply` NULL none -- not answered in time,
 * or not sent. */
void fzn_file_catalog_pull_take(fzn_file_catalog_pull_t *p, int kind, uint32_t tag, const uint8_t *reply,
                                size_t reply_len, uint64_t now_ms);
/* 1 once the pull is done or has failed. */
int fzn_file_catalog_pull_over(const fzn_file_catalog_pull_t *p);
/* 1 while a fetch of the pull's holds node/files' one fetch. */
int fzn_file_catalog_pull_fetching(const fzn_file_catalog_pull_t *p);
/* STOPPED, `why` said: its fetch ended, what arrived kept for the next. */
void fzn_file_catalog_pull_stop(fzn_file_catalog_pull_t *p, const char *why);
/* THE PULL CLOSED: its store let go. Its stage and counts stay readable. */
void fzn_file_catalog_pull_end(fzn_file_catalog_pull_t *p);

#endif /* FZN_FILE_CATALOG_SYNC_H */
