/* A FILE CATALOG VERSION WRITTEN, and a piece's digest: what the scan and
 * the tests write versions with, beside file_catalog.h's reader. project.md
 * sec 2049; the layout is file_catalog_row.situ. */
#ifndef FZN_FILE_CATALOG_VERSION_H
#define FZN_FILE_CATALOG_VERSION_H

#include "file_catalog.h"

/* A frame's body at most, as the schema bounds it, and the room a whole
 * frame takes after the 32 bytes of chain state it is hashed beside. */
#define FZN_FILE_CATALOG_BODY_MAX 200000u
#define FZN_FILE_CATALOG_FRAME_ROOM (32u + 5u + FZN_FILE_CATALOG_BODY_MAX)
#define FZN_FILE_CATALOG_MAGIC "FZNFCAT\n"

/* The chain's first state, then each frame folded in: state = BLAKE2b(state
 * || frame). `buf` holds the state in its first 32 bytes and the frame
 * after it. 1, or 0 where the hash refused. */
int fzn_file_catalog_chain_start(const fzn_hash_ops_t *hash, uint8_t state[32]);
int fzn_file_catalog_chain_fold(const fzn_hash_ops_t *hash, uint8_t *buf, size_t frame_len);

typedef struct fzn_file_catalog_writer {
	int fd;
	uint8_t *buf;  /* chain state, then the frame being written */
	uint8_t *body; /* a frame's body as it is built */
	uint8_t *out;  /* written in large pieces */
	size_t out_len;
	uint64_t entries;
	const fzn_hash_ops_t *hash;
	struct flog_t *log;
	char path[FZN_FILE_CATALOG_DIR_MAX + 64u];
	int failed;
	/* A DELTA (sec 2083): the items of one path held as frames in `group`
	 * until the path ends, and written only where one differs from the
	 * base's or the base had one this version has not. `offered` counts
	 * the new version's entries, `paths` the paths written or gone. */
	int delta, holding, group_open, group_changed;
	uint64_t base, offered, paths, group_entries;
	uint32_t depth;
	uint8_t *group;
	size_t group_len, group_cap;
	char *group_path;
	size_t group_path_len;
	uint64_t made_us, device;
	char root[4097];
} fzn_file_catalog_writer_t;

/* THE STORE'S NEWEST VERSION LOOKED FOR AGAIN, `store->latest`, once its lock is held, sec 2222:
 * the one read as the store was opened is older than a scan that ended before the lock was had. */
void fzn_file_catalog_store_look(fzn_file_catalog_store_t *store);

int fzn_file_catalog_writer_open(fzn_file_catalog_writer_t *w, const fzn_file_catalog_store_t *store, uint64_t number, uint64_t made_us,
                   uint64_t device, const char *root);
/* THE NEXT VERSION, `number`, read against `base` (0 for none): a delta
 * where the store's setting allows one on that base, else whole -- `delta`
 * says which. 1, or 0. */
int fzn_file_catalog_writer_open_after(fzn_file_catalog_writer_t *w, const fzn_file_catalog_store_t *store, uint64_t number,
                                       uint64_t made_us, uint64_t device, const char *root, uint64_t base);
/* THE NEXT VERSION, `number`, AS A DELTA ON `base` -- a version another
 * store may hold rather than this one's (sec 2104): `depth` how many deltas
 * stand on the whole version under it with this one (1 on a whole base),
 * `digest` the one `base`'s end carries. 1, or 0. */
int fzn_file_catalog_writer_open_delta(fzn_file_catalog_writer_t *w, const fzn_file_catalog_store_t *store, uint64_t number,
                                       uint64_t made_us, uint64_t device, const char *root, uint64_t base,
                                       uint32_t depth, const uint8_t digest[32]);
int fzn_file_catalog_writer_entry(fzn_file_catalog_writer_t *w, const fzn_file_catalog_entry_t *e);
/* AN ITEM OF THE NEW VERSION, in the walk's order, beside the base's item
 * of the same path and step, `was` (NULL where it had none): written by a
 * whole version, held by a delta until its path ends. And an item of the
 * base the new version has not, met in the same order. 1, or 0. */
int fzn_file_catalog_writer_item(fzn_file_catalog_writer_t *w, const fzn_file_catalog_entry_t *e,
                                 const fzn_file_catalog_entry_t *was);
int fzn_file_catalog_writer_gone(fzn_file_catalog_writer_t *w, const fzn_file_catalog_entry_t *was);
int fzn_file_catalog_writer_unread(fzn_file_catalog_writer_t *w, const char *path, size_t path_len, int step, int error);
/* The end written, the file made durable and named version `number`, mode
 * 0400. 1, or 0 with the working file gone. A delta whose paths passed the
 * store's share is written whole instead, from itself and its base. */
int fzn_file_catalog_writer_finish(fzn_file_catalog_writer_t *w, const fzn_file_catalog_store_t *store, uint64_t number);
void fzn_file_catalog_writer_abandon(fzn_file_catalog_writer_t *w);

/* A PIECE'S DIGEST, over its bytes as they are pushed: BLAKE2b of a word of
 * this purpose, the length, and the BLAKE2b of each MiB in turn, so a
 * piece of a GiB is hashed through the one-shot seam with 32 KiB kept.
 * Its KEY is BLAKE2b of another word and the digest: the same bytes are
 * the same blob in any store (node/files' convergent key, sec 1278). */
#define FZN_FILE_CATALOG_CHUNK (1024u * 1024u)

typedef struct fzn_file_catalog_digest {
	const fzn_hash_ops_t *hash;
	uint8_t *chunk;
	size_t chunk_len;
	uint8_t *hashes;
	size_t n_hashes, cap_hashes;
	uint64_t length;
	int failed;
} fzn_file_catalog_digest_t;

int fzn_file_catalog_digest_begin(fzn_file_catalog_digest_t *d, const fzn_hash_ops_t *hash);
void fzn_file_catalog_digest_push(fzn_file_catalog_digest_t *d, const uint8_t *data, size_t len);
/* The digest and key; the state let go either way. 1, or 0. */
int fzn_file_catalog_digest_end(fzn_file_catalog_digest_t *d, uint8_t digest[32], uint8_t key[32]);
void fzn_file_catalog_digest_drop(fzn_file_catalog_digest_t *d);

/* A VERSION'S DEPTH AND THE DIGEST ITS OWN END CARRIES, read from its head
 * and its last frame -- the chain is checked by whoever reads it whole: what
 * a puller tells its source of the version it holds, and what the source
 * sets it beside (sec 2104). 1, or 0. */
int fzn_file_catalog_version_tail(const fzn_file_catalog_store_t *store, uint64_t number, uint32_t *depth,
                                  uint8_t digest[32]);
/* THE VERSION A DELTA IS READ AGAINST, from its head: 0 for a whole one.
 * 1, or 0 where it will not open. */
int fzn_file_catalog_version_base(const fzn_file_catalog_store_t *store, uint64_t number, uint64_t *base);

/* A store's paths: `dir/what`, 1 when it fits. */
int fzn_file_catalog_store_path(const fzn_file_catalog_store_t *store, char *out, size_t cap, const char *what);
/* Version `number`'s file. */
int fzn_file_catalog_version_path(const fzn_file_catalog_store_t *store, char *out, size_t cap, uint64_t number);

/* An entry's copy, its arrays its own: 1, or 0 out of memory. */
int fzn_file_catalog_entry_copy(fzn_file_catalog_entry_t *to, const fzn_file_catalog_entry_t *from);

#endif /* FZN_FILE_CATALOG_VERSION_H */
