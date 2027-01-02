/* See files.h. */

#define _GNU_SOURCE 1 /* sync_file_range */

#include "files.h"
#include "../wire/generated/persist_wire.h"
#include "../wire/generated/persist_wire_build.h"
#include "../fault/fault.h"

#include "../contact/contact.h"
#include "groups.h"
#include "../constant_time/constant_time.h"
#include "../spool/plan.h"
#include "../spool/transfer.h"
#include "../wire/bytes.h"
#include "../hex/hex.h"
#include "scratch.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* A GROUP'S ROOM, allocated at its function's first call and kept (sec
 * 1826): fzn_group_t is 7 MiB. NULL when there is no memory, which the caller
 * refuses. */
static inline fzn_group_t *group_room(fzn_group_t **room)
{
	/* GIVEN BACK when idle (sec 1828): each caller loads it before reading. */
	return fzn_scratch((void **)room, sizeof(**room));
}

#define ROOT_HEX (FZN_BLOB_HASH_LEN * 2u)
#define REF_HEX (FZN_NODE_FILE_REF_LEN * 2u)
/* Leaves placed under one proof when a file is put: a span is proved as a
 * whole, so the proof is read once for each (`spool/spool.h`). */
#define PUT_SPAN 64u

static void stopped_clear(fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN]);
static void checks_forget(fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN]);

/* A SLOW DISK, for a test only: each leaf this much longer, so a pass over a
 * file outlasts what a test waits for at a size it can hold (secs 1982, 2171). */
#ifdef FZN_TEST_FAULTS
static void slow_leaf(unsigned long us)
{
	const struct timespec nap = { 0, (long)us * 1000L };

	if (us)
		(void)nanosleep(&nap, NULL);
}
#define FILES_FAULT_SLOW_LEAF(name) slow_leaf(FZN_TUNE(name, 0u, 100000u))
#else
#define FILES_FAULT_SLOW_LEAF(name) ((void)0)
#endif

const char *fzn_node_files_err_str(fzn_node_files_err_t err)
{
	switch (err) {
	case FZN_NODE_FILES_OK:
		return "ok";
	case FZN_NODE_FILES_ERR_MALFORMED:
		return "malformed";
	case FZN_NODE_FILES_ERR_ABSENT:
		return "not all here";
	case FZN_NODE_FILES_ERR_STORE:
		return "the disk refused";
	case FZN_NODE_FILES_ERR_SIZE:
		return "empty, or past the largest file a spool holds";
	case FZN_NODE_FILES_ERR_CRYPTO:
		return "the key does not open it, or a leaf is not what was sealed";
	case FZN_NODE_FILES_ERR_BUSY:
		return "a transfer of it is running";
	case FZN_NODE_FILES_ERR_EXISTS:
		return "the destination exists";
	case FZN_NODE_FILES_ERR_NO_ANSWER:
		return "the peer did not answer";
	case FZN_NODE_FILES_ERR_SHAPE:
		return "the peer's answer does not parse";
	case FZN_NODE_FILES_ERR_UNVERIFIED:
		return "the peer's leaves do not prove";
	case FZN_NODE_FILES_ERR_NOT_THERE:
		return "the peer does not hold it";
	case FZN_NODE_FILES_ERR_FULL:
		return "as many as this node keeps";
	case FZN_NODE_FILES_ERR_CHANGED:
		return "it changed while it was read";
	}
	return "unknown";
}

void fzn_node_file_ref_write(const fzn_node_file_ref_t *ref, uint8_t out[FZN_NODE_FILE_REF_LEN])
{
	memcpy(out, ref->root, FZN_BLOB_HASH_LEN);
	memcpy(out + FZN_BLOB_HASH_LEN, ref->key, FZN_BLOB_KEY_LEN);
	fzn_put_be64(out + FZN_BLOB_HASH_LEN + FZN_BLOB_KEY_LEN, ref->length);
}

int fzn_node_file_ref_read(const uint8_t in[FZN_NODE_FILE_REF_LEN], fzn_node_file_ref_t *ref)
{
	if (!in || !ref)
		return 0;
	memcpy(ref->root, in, FZN_BLOB_HASH_LEN);
	memcpy(ref->key, in + FZN_BLOB_HASH_LEN, FZN_BLOB_KEY_LEN);
	ref->length = fzn_get_be64(in + FZN_BLOB_HASH_LEN + FZN_BLOB_KEY_LEN);
	return ref->length > 0u && ref->length <= FZN_NODE_FILE_MAX;
}

static void to_hex(const uint8_t *bytes, size_t len, char *out)
{
	size_t i;

	for (i = 0; i < len; i++) {
		fzn_hex_byte(bytes[i], out + i * 2u);
	}
	out[len * 2u] = '\0';
}

static int from_hex(const uint8_t *text, size_t text_len, uint8_t *out, size_t len)
{
	size_t i;

	if (text_len != len * 2u)
		return 0;
	for (i = 0; i < text_len; i++) {
		const int at = fzn_hex_digit_lower(text[i]);

		if (at < 0)
			return 0;
		if (i % 2u == 0u)
			out[i / 2u] = (uint8_t)(at << 4);
		else
			out[i / 2u] |= (uint8_t)at;
	}
	return 1;
}

/* `<dir>/<root hex><suffix>`, or `<dir>/<name>` with no root. */
static int path_of(const fzn_node_files_t *files, const uint8_t *root, const char *suffix,
                   char out[FZN_SPOOL_FILE_PATH_MAX])
{
	char hex[ROOT_HEX + 1u];
	int n;

	if (root)
		to_hex(root, FZN_BLOB_HASH_LEN, hex);
	n = snprintf(out, FZN_SPOOL_FILE_PATH_MAX, "%s/%s%s", files->dir, root ? hex : "",
	             suffix);
	return n > 0 && (size_t)n < FZN_SPOOL_FILE_PATH_MAX;
}

fzn_node_files_err_t fzn_node_files_init(fzn_node_files_t *files, const char *dir,
                                         const fzn_hash_ops_t *hash, const fzn_aead_ops_t *aead,
                                         const fzn_random_ops_t *rng)
{
	size_t n;

	if (!files || !dir || !hash || !hash->hash || !aead || !rng || !rng->fill)
		return FZN_NODE_FILES_ERR_MALFORMED;
	n = strlen(dir);
	if (n == 0u || n >= sizeof(files->dir))
		return FZN_NODE_FILES_ERR_MALFORMED;
	memset(files, 0, sizeof(*files));
	memcpy(files->dir, dir, n + 1u);
	files->hash = hash;
	files->aead = aead;
	files->rng = rng;
	/* Owner-only: what a host stores says what it holds. */
	if (mkdir(dir, 0700) != 0 && errno != EEXIST)
		return FZN_NODE_FILES_ERR_STORE;
	return FZN_NODE_FILES_OK;
}

void fzn_node_files_release(fzn_node_files_t *files);

/* ---- a file descriptor as the levels' storage --------------------------- */

static int fd_read(void *ctx, uint64_t offset, uint8_t *out, size_t len)
{
	int fd = *(const int *)ctx;
	size_t at = 0;

	while (at < len) {
		ssize_t n = pread(fd, out + at, len - at, (off_t)(offset + at));

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return 0;
		at += (size_t)n;
	}
	return 1;
}

static int fd_write(void *ctx, uint64_t offset, const uint8_t *in, size_t len)
{
	int fd = *(const int *)ctx;
	size_t at = 0;

	while (at < len) {
		ssize_t n = pwrite(fd, in + at, len - at, (off_t)(offset + at));

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return 0;
		at += (size_t)n;
	}
	return 1;
}

static int write_length(const fzn_node_files_t *files, const uint8_t *root, uint64_t length)
{
	char path[FZN_SPOOL_FILE_PATH_MAX], tmp[FZN_SPOOL_FILE_PATH_MAX];
	uint8_t bytes[8];
	int fd, ok;

	if (!path_of(files, root, ".len", path) || !path_of(files, root, ".len.new", tmp))
		return 0;
	fzn_put_be64(bytes, length);
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0)
		return 0;
	ok = fd_write(&fd, 0, bytes, sizeof(bytes)) && fsync(fd) == 0;
	ok = (close(fd) == 0) && ok;
	return ok && rename(tmp, path) == 0;
}

static int read_length(const char *path, uint64_t *length)
{
	uint8_t bytes[8];
	int fd = open(path, O_RDONLY), ok;

	if (fd < 0)
		return 0;
	ok = fd_read(&fd, 0, bytes, sizeof(bytes));
	(void)close(fd);
	if (ok)
		*length = fzn_get_be64(bytes);
	return ok;
}

/* The bitmap a whole blob of FZN_SPOOL_MAX_LEAVES needs: 512 KiB, kept once
 * rather than on the stack. TWO OF THEM, one for a blob being read or served
 * and one for a blob being received, since a fetch asks a peer that may be
 * this process -- a test's, or a node answering itself -- while its own
 * blob is open. */
static uint8_t present[FZN_SPOOL_BITMAP_LEN(FZN_SPOOL_MAX_LEAVES)];
static uint8_t receiving[FZN_SPOOL_BITMAP_LEN(FZN_SPOOL_MAX_LEAVES)];

typedef fzn_node_files_open_t held_t;

/* A BLOB'S TREE BEFORE IT IS WHOLE, sec 2171. TREE_LANDING holds the hash of
 * every leaf the sidecar says is here, and every perfect node over them: it
 * is on the disk before a sidecar naming those leaves is, so where it stands
 * beside one it is whole for them, and a blob's last leaf completes it.
 * TREE_AGAIN is one being made from the leaves on disk, where there is none. */
#define TREE_LANDING ".tree.part"
#define TREE_AGAIN ".tree.new"

/* The blob `root` opened for reading, WHOLE: its sidecar, its length and
 * its tree agreeing with each other. ABSENT without opening anything when
 * any of it is missing or disagrees. */
static fzn_node_files_err_t open_whole(const fzn_node_files_t *files,
                                       const uint8_t root[FZN_BLOB_HASH_LEN], held_t *h)
{
	char path[FZN_SPOOL_FILE_PATH_MAX], len_path[FZN_SPOOL_FILE_PATH_MAX];
	char tree_path[FZN_SPOOL_FILE_PATH_MAX];
	const fzn_spool_ops_t *ops;
	uint64_t leaves = 0;
	struct stat st;

	memset(h, 0, sizeof(*h));
	h->file.fd = -1;
	if (!path_of(files, root, "", path) || !path_of(files, root, ".len", len_path)
	    || !path_of(files, root, ".tree", tree_path))
		return FZN_NODE_FILES_ERR_MALFORMED;
	if (fzn_spool_file_leaves(path, root, &leaves) != FZN_SPOOL_OK
	    || !read_length(len_path, &h->length) || h->length == 0u
	    || h->length > FZN_NODE_FILE_MAX
	    || fzn_blob_geometry(h->length, &h->leaves, &h->last) != FZN_BLOB_OK
	    || h->leaves != leaves || stat(tree_path, &st) != 0
	    || (uint64_t)st.st_size != fzn_blob_levels_bytes(leaves))
		return FZN_NODE_FILES_ERR_ABSENT;
	ops = fzn_spool_file_reopen(&h->file, path);
	if (!ops)
		return FZN_NODE_FILES_ERR_STORE;
	(void)fzn_spool_file_resume(&h->file, root, leaves, present,
	                            FZN_SPOOL_BITMAP_LEN(leaves));
	if (fzn_spool_open(&h->spool, root, leaves, present, FZN_SPOOL_BITMAP_LEN(leaves), ops)
	            != FZN_SPOOL_OK
	    || !fzn_spool_complete(&h->spool)) {
		fzn_spool_file_close(&h->file);
		return FZN_NODE_FILES_ERR_ABSENT;
	}
	return FZN_NODE_FILES_OK;
}

static int is_busy(const fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN])
{
	size_t i;

	for (i = 0; i < files->n_busy; i++)
		if (memcmp(files->busy[i], root, FZN_BLOB_HASH_LEN) == 0)
			return 1;
	return 0;
}

fzn_node_files_err_t fzn_node_files_busy(fzn_node_files_t *files,
                                         const uint8_t root[FZN_BLOB_HASH_LEN], int busy)
{
	size_t i;

	if (!files || !root)
		return FZN_NODE_FILES_ERR_MALFORMED;
	for (i = 0; i < files->n_busy; i++)
		if (memcmp(files->busy[i], root, FZN_BLOB_HASH_LEN) == 0)
			break;
	if (busy) {
		if (i < files->n_busy)
			return FZN_NODE_FILES_OK;
		if (files->n_busy >= FZN_NODE_FILES_BUSY_MAX)
			return FZN_NODE_FILES_ERR_MALFORMED;
		memcpy(files->busy[files->n_busy++], root, FZN_BLOB_HASH_LEN);
	} else if (i < files->n_busy) {
		memmove(files->busy[i], files->busy[i + 1u],
		        (files->n_busy - i - 1u) * (size_t)FZN_BLOB_HASH_LEN);
		files->n_busy--;
	}
	return FZN_NODE_FILES_OK;
}

/* ---- a large file settled on the disk a window at a time, sec 2171 ------ */

/* WHAT ONE STEP WAITS FOR of a large file's writing: the fsync that ends a
 * file of a gigabyte waited for all of it in one call, the node answering
 * nobody. Asked for as it is written and then waited for a window at a time,
 * it leaves that fsync the last of it. */
#define SETTLE_WINDOW ((uint64_t)4u << 20)

/* THE WRITING OF WHAT WAS WRITTEN BEGUN, not waited for: `at` as far as the
 * file is written, `*asked` as far as this has asked. A hint, whose refusal
 * costs only the wait at the end. */
static void settle_ask(int fd, uint64_t at, uint64_t *asked)
{
#ifdef SYNC_FILE_RANGE_WRITE
	if (at - *asked < SETTLE_WINDOW)
		return;
	(void)sync_file_range(fd, (off_t)*asked, (off_t)(at - *asked), SYNC_FILE_RANGE_WRITE);
	*asked = at;
#else
	(void)fd;
	(void)at;
	(void)asked;
#endif
}

/* ONE WINDOW WAITED FOR: 1 once all `length` bytes were, `*settled` how far
 * it has got. The caller's fsync still says whether they are safe. */
static int settle(int fd, uint64_t length, uint64_t *settled)
{
#ifdef SYNC_FILE_RANGE_WRITE
	if (*settled < length) {
		const uint64_t n = length - *settled < SETTLE_WINDOW ? length - *settled : SETTLE_WINDOW;

		(void)sync_file_range(fd, (off_t)*settled, (off_t)n,
		                      SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE
		                              | SYNC_FILE_RANGE_WAIT_AFTER);
		*settled += n;
	}
	return *settled >= length;
#else
	(void)fd;
	(void)length;
	(void)settled;
	return 1;
#endif
}

/* ---- putting a file ---------------------------------------------------- */

/* Leaf `index` of the file behind `fd`, `length` long, sealed under `key`. */
static int seal_at(const fzn_node_files_t *files, int fd, uint64_t length, const uint8_t *key,
                   uint64_t index, uint8_t out[FZN_BLOB_SEALED_MAX], size_t *out_len)
{
	uint8_t plain[FZN_BLOB_LEAF_SIZE];
	uint64_t at = index * FZN_BLOB_LEAF_SIZE;
	size_t take = length - at < FZN_BLOB_LEAF_SIZE ? (size_t)(length - at)
	                                               : (size_t)FZN_BLOB_LEAF_SIZE;
	int ok;

	ok = fd_read(&fd, at, plain, take)
	     && fzn_blob_leaf_seal(files->hash, files->aead, key, index, plain, take, out,
	                           FZN_BLOB_SEALED_MAX, out_len) == FZN_BLOB_OK;
	fzn_wipe(plain, sizeof(plain));
	return ok;
}

/* A PUT TAKEN A STEP AT A TIME, sec 1707: two passes over every leaf --
 * sealed and hashed for the root, then placed under the root's name -- with
 * the state between steps here, so a daemon can take a large file in over
 * many rounds and answer others between. One at a time, its working names
 * being fixed. Its own bitmap: the static one is reused by every read of a
 * held file, which may run between two steps. */
struct fzn_node_files_put {
	int fd, tree_fd, given, placing;
	uint64_t length, leaves, i;
	/* As far as the disk was asked for the leaves placed, and as far as they
	 * and their tree were waited for, sec 2171. */
	uint64_t asked, settled, tree_settled;
	/* THE FILE AS IT STOOD WHEN BEGUN, sec 1998: its time, held against it
	 * after each pass and at a refusal, so a file shortened or written to
	 * meanwhile is said to have changed -- the key was not why. */
	struct timespec mtime;
	size_t last;
	uint8_t key[FZN_BLOB_KEY_LEN], root[FZN_BLOB_HASH_LEN];
	fzn_blob_levels_builder_t builder;
	fzn_blob_levels_io_t io;
	fzn_blob_levels_t levels;
	fzn_blob_tree_t tree;
	fzn_spool_file_t file;
	fzn_spool_t spool;
	uint8_t *present;
	char work[FZN_SPOOL_FILE_PATH_MAX], work_bits[FZN_SPOOL_FILE_PATH_MAX];
	char work_tree[FZN_SPOOL_FILE_PATH_MAX];
};

/* THE NAME of what is removed and not yet off the disk, sec 2171. */
#define GONE ".gone"

/* `path` removed, as remove() says it: at once, or, being large where the caller
 * lets go a part at a time, under a name nothing is held by. */
static int let_go(fzn_node_files_t *files, const char *path)
{
	char gone[FZN_SPOOL_FILE_PATH_MAX];
	struct stat st;
	int n;

	if (files->letting == FZN_NODE_FILES_LETTING_AT_ONCE || lstat(path, &st) != 0 || !S_ISREG(st.st_mode)
	    || (uint64_t)st.st_size <= FZN_NODE_FILES_LET_GO_STEP)
		return remove(path);
	n = snprintf(gone, sizeof(gone), "%s%s", path, GONE);
	if (n < 0 || (size_t)n >= sizeof(gone) || rename(path, gone) != 0)
		return remove(path);
	files->letting = FZN_NODE_FILES_LETTING_SOME;
	return 0;
}

int fzn_node_files_let_go_step(fzn_node_files_t *files)
{
	char path[FZN_SPOOL_FILE_PATH_MAX];
	struct stat st;
	int n;

	if (!files || files->letting != FZN_NODE_FILES_LETTING_SOME)
		return 0;
	if (!files->gone[0]) {
		DIR *d = opendir(files->dir);
		struct dirent *e;

		while (d && (e = readdir(d)) != NULL) {
			const size_t len = strlen(e->d_name);

			if (len > sizeof(GONE) - 1u && len < sizeof(files->gone)
			    && strcmp(e->d_name + len - (sizeof(GONE) - 1u), GONE) == 0) {
				memcpy(files->gone, e->d_name, len + 1u);
				break;
			}
		}
		if (d)
			(void)closedir(d);
		if (!files->gone[0]) {
			files->letting = FZN_NODE_FILES_LETTING_NONE;
			return 0;
		}
	}
	n = snprintf(path, sizeof(path), "%s/%s", files->dir, files->gone);
	if (n > 0 && (size_t)n < sizeof(path) && lstat(path, &st) == 0
	    && (uint64_t)st.st_size > FZN_NODE_FILES_LET_GO_STEP
	    && truncate(path, st.st_size - (off_t)FZN_NODE_FILES_LET_GO_STEP) == 0)
		return 1;
	/* THE LAST OF IT, or a disk that will not cut it: the name goes, and one
	 * that cannot even be removed is not asked again in this run. */
	files->gone[0] = '\0';
	if (n > 0 && (size_t)n < sizeof(path) && remove(path) != 0 && errno != ENOENT) {
		files->letting = FZN_NODE_FILES_LETTING_NONE;
		return -1;
	}
	return 1;
}

/* Let a put go, its working names with it when it did not finish. */
static void put_end(fzn_node_files_t *files, fzn_node_files_put_lane_t lane, int finished)
{
	struct fzn_node_files_put *p = files ? files->put[lane] : NULL;

	if (!p)
		return;
	fzn_wipe(p->key, sizeof(p->key));
	fzn_spool_file_close(&p->file);
	if (p->tree_fd >= 0)
		(void)close(p->tree_fd);
	if (p->fd >= 0)
		(void)close(p->fd);
	if (!finished) {
		(void)let_go(files, p->work);
		(void)remove(p->work_bits);
		(void)remove(p->work_tree);
	}
	free(p->present);
	fzn_wipe(p, sizeof(*p));
	free(p);
	files->put[lane] = NULL;
}

void fzn_node_files_put_lane_cancel(fzn_node_files_t *files, fzn_node_files_put_lane_t lane)
{
	put_end(files, lane, 0);
}

fzn_node_files_err_t fzn_node_files_put_lane_begin(fzn_node_files_t *files, fzn_node_files_put_lane_t lane,
                                                   const char *path, const uint8_t *given)
{
	/* EACH ITS OWN WORKING NAMES, or one would write into another's. */
	static const char *const WORK[FZN_NODE_FILES_PUT_LANES][3] = {
		{ "put", "put.bits", "put.tree" },
		{ "put-request", "put-request.bits", "put-request.tree" },
		{ "put-call", "put-call.bits", "put-call.tree" },
	};
	struct fzn_node_files_put *p;
	struct stat st;

	if (!files || !path)
		return FZN_NODE_FILES_ERR_MALFORMED;
	if (files->put[lane])
		return FZN_NODE_FILES_ERR_BUSY;
	p = calloc(1u, sizeof(*p));
	if (!p)
		return FZN_NODE_FILES_ERR_STORE;
	p->fd = p->tree_fd = -1;
	p->file.fd = -1;
	files->put[lane] = p;
	if (!path_of(files, NULL, WORK[lane][0], p->work) || !path_of(files, NULL, WORK[lane][1], p->work_bits)
	    || !path_of(files, NULL, WORK[lane][2], p->work_tree)) {
		put_end(files, lane, 0);
		return FZN_NODE_FILES_ERR_MALFORMED;
	}
	p->fd = open(path, O_RDONLY);
	if (p->fd < 0 || fstat(p->fd, &st) != 0 || !S_ISREG(st.st_mode)) {
		put_end(files, lane, 0);
		return FZN_NODE_FILES_ERR_ABSENT;
	}
	p->length = (uint64_t)st.st_size;
	p->mtime = st.st_mtim;
	if (p->length == 0u || p->length > FZN_NODE_FILE_MAX
	    || fzn_blob_geometry(p->length, &p->leaves, &p->last) != FZN_BLOB_OK || p->leaves == 0u
	    || p->leaves > FZN_SPOOL_MAX_LEAVES) {
		put_end(files, lane, 0);
		return FZN_NODE_FILES_ERR_SIZE;
	}
	/* A WORKING NAME LEFT BY A CRASH is replaced, never resumed: it is a
	 * blob under a key nobody kept. */
	(void)let_go(files, p->work);
	(void)remove(p->work_bits);
	(void)remove(p->work_tree);
	/* A FRESH KEY: one key over two files breaks the AEAD (`blob.h`) --
	 * or the caller's, one only this file's content gives (sec 1278). */
	p->given = given != NULL;
	if (given)
		memcpy(p->key, given, sizeof(p->key));
	else if (!files->rng->fill(files->rng->ctx, p->key, sizeof(p->key))) {
		put_end(files, lane, 0);
		return FZN_NODE_FILES_ERR_CRYPTO;
	}
	p->present = calloc(1u, FZN_SPOOL_BITMAP_LEN(p->leaves));
	p->tree_fd = open(p->work_tree, O_RDWR | O_CREAT | O_TRUNC, 0600);
	if (!p->present || p->tree_fd < 0) {
		put_end(files, lane, 0);
		return FZN_NODE_FILES_ERR_STORE;
	}
	p->io.read = fd_read;
	p->io.write = fd_write;
	p->io.ctx = &p->tree_fd;
	fzn_blob_tree_init(&p->tree);
	if (fzn_blob_levels_begin(&p->builder, p->leaves) != FZN_BLOB_OK) {
		put_end(files, lane, 0);
		return FZN_NODE_FILES_ERR_CRYPTO;
	}
	return FZN_NODE_FILES_OK;
}

void fzn_node_files_put_lane_progress(const fzn_node_files_t *files, fzn_node_files_put_lane_t lane,
                                      uint64_t *done, uint64_t *total)
{
	const struct fzn_node_files_put *p = files ? files->put[lane] : NULL;

	*done = p ? (p->placing ? p->leaves : 0u) + p->i : 0u;
	*total = p ? 2u * p->leaves : 0u;
}

/* CHANGED SINCE IT WAS BEGUN, sec 1998: another length or another time. A
 * rewrite inside one tick of the clock keeps both, which the second pass's
 * proof catches instead. */
static int put_changed(const struct fzn_node_files_put *p)
{
	struct stat st;

	if (fstat(p->fd, &st) != 0)
		return 1;
	return (uint64_t)st.st_size != p->length || st.st_mtim.tv_sec != p->mtime.tv_sec
	       || st.st_mtim.tv_nsec != p->mtime.tv_nsec;
}

/* THE SAME BLOB UNDER THE SAME KEY held already, sec 1278, `ref` then it. */
static int put_held(const fzn_node_files_t *files, const struct fzn_node_files_put *p, fzn_node_file_ref_t *ref)
{
	uint64_t held_len = 0;

	if (!p->given || fzn_node_files_held(files, p->root, &held_len) != FZN_NODE_FILES_OK || held_len != p->length)
		return 0;
	memcpy(ref->root, p->root, sizeof(p->root));
	memcpy(ref->key, p->key, sizeof(p->key));
	ref->length = p->length;
	return 1;
}

/* THE ROOT KNOWN: a caller's key meeting a blob held answers it (sec 1278);
 * otherwise the store is opened to place the leaves into. */
static fzn_node_files_err_t put_turn(const fzn_node_files_t *files, struct fzn_node_files_put *p, int *finished,
                                     fzn_node_file_ref_t *ref)
{
	const fzn_spool_ops_t *ops;

	if (fzn_blob_tree_root(files->hash, &p->tree, p->root) != FZN_BLOB_OK)
		return FZN_NODE_FILES_ERR_CRYPTO;
	/* THE SAME CONTENT UNDER THE SAME KEY IS THE SAME BLOB, sec 1278: one
	 * already held is answered, never written over -- a transfer of it may
	 * be running. Only a caller's key can meet one. */
	if (put_held(files, p, ref)) {
		*finished = 1;
		return FZN_NODE_FILES_OK;
	}
	ops = fzn_spool_file_open(&p->file, p->work);
	if (!ops
	    || fzn_spool_open(&p->spool, p->root, p->leaves, p->present, FZN_SPOOL_BITMAP_LEN(p->leaves), ops)
	               != FZN_SPOOL_OK)
		return FZN_NODE_FILES_ERR_STORE;
	p->levels.hash = files->hash;
	p->levels.io = &p->io;
	p->levels.leaves = p->leaves;
	p->placing = 1;
	p->i = 0;
	return FZN_NODE_FILES_OK;
}

fzn_node_files_err_t fzn_node_files_put_lane_step(fzn_node_files_t *files, fzn_node_files_put_lane_t lane,
                                                  uint64_t budget, int *finished, fzn_node_file_ref_t *ref)
{
	static uint8_t sealed[PUT_SPAN][FZN_BLOB_SEALED_MAX];
	const uint8_t *spans[PUT_SPAN];
	size_t span_len[PUT_SPAN], sealed_len = 0;
	uint8_t leaf[FZN_BLOB_HASH_LEN], proof[FZN_BLOB_MAX_DEPTH * FZN_BLOB_HASH_LEN];
	char name[FZN_SPOOL_FILE_PATH_MAX], bits[FZN_SPOOL_FILE_PATH_MAX], tree_name[FZN_SPOOL_FILE_PATH_MAX];
	char len_name[FZN_SPOOL_FILE_PATH_MAX];
	struct fzn_node_files_put *p;
	fzn_node_files_err_t err = FZN_NODE_FILES_OK;
	unsigned siblings = 0;
	uint64_t spent = 0, n, k;
	int wanted;

	if (!files || !finished || !ref || !files->put[lane] || budget == 0u)
		return FZN_NODE_FILES_ERR_MALFORMED;
	*finished = 0;
	p = files->put[lane];
	/* THE ROOT AND THE TREE, one pass: every leaf sealed and hashed, the
	 * root folded and the perfect subtrees written. */
	while (!p->placing && p->i < p->leaves && spent < budget) {
		if (!seal_at(files, p->fd, p->length, p->key, p->i, sealed[0], &sealed_len)
		    || fzn_blob_leaf_hash(files->hash, sealed[0], sealed_len, leaf) != FZN_BLOB_OK
		    || fzn_blob_tree_push(files->hash, &p->tree, leaf) != FZN_BLOB_OK) {
			/* A SHORT READ is a file shortened since it was begun. */
			err = put_changed(p) ? FZN_NODE_FILES_ERR_CHANGED : FZN_NODE_FILES_ERR_CRYPTO;
			goto failed;
		}
		if (fzn_blob_levels_push(files->hash, &p->builder, &p->io, leaf) != FZN_BLOB_OK) {
			err = FZN_NODE_FILES_ERR_STORE;
			goto failed;
		}
		p->i++;
		spent++;
		FILES_FAULT_SLOW_LEAF("PUT_LEAF_US");
	}
	if (!p->placing && p->i == p->leaves) {
		if (put_changed(p)) {
			err = FZN_NODE_FILES_ERR_CHANGED;
			goto failed;
		}
		err = put_turn(files, p, finished, ref);
		if (err != FZN_NODE_FILES_OK)
			goto failed;
		if (*finished) {
			put_end(files, lane, 0);
			return FZN_NODE_FILES_OK;
		}
	}
	/* EVERY LEAF PLACED AS A STRANGER'S WOULD BE, a span at a time under
	 * the proof the tree on disk gives: through the spool's verification
	 * against the root, so neither a sealing bug nor a tree written wrong
	 * can put down a leaf that would not prove. */
	while (p->placing && p->i < p->leaves && spent < budget) {
		n = fzn_blob_span_largest_at(p->leaves, p->i, PUT_SPAN);
		if (n == 0u) {
			err = FZN_NODE_FILES_ERR_STORE;
			goto failed;
		}
		for (k = 0; k < n; k++) {
			if (!seal_at(files, p->fd, p->length, p->key, p->i + k, sealed[k], &span_len[k])) {
				err = put_changed(p) ? FZN_NODE_FILES_ERR_CHANGED : FZN_NODE_FILES_ERR_CRYPTO;
				goto failed;
			}
			spans[k] = sealed[k];
		}
		if (fzn_blob_levels_span_proof(&p->levels, p->i, n, proof, sizeof(proof), &siblings) != FZN_BLOB_OK) {
			err = FZN_NODE_FILES_ERR_CRYPTO;
			goto failed;
		}
		{
			const fzn_spool_err_t placed = fzn_spool_place_span(&p->spool, files->hash, p->i, n, spans,
			                                                    span_len, proof, siblings);

			/* NOT PROVED UNDER THE ROOT THE FIRST PASS FOLDED: the same key
			 * seals the same bytes the same way, so the bytes read now are
			 * not the bytes read then (sec 1998) -- said as a key that does
			 * not open it, it sent the person looking for a key. */
			if (placed == FZN_SPOOL_ERR_UNVERIFIED) {
				err = FZN_NODE_FILES_ERR_CHANGED;
				goto failed;
			}
			if (placed != FZN_SPOOL_OK) {
				err = FZN_NODE_FILES_ERR_STORE;
				goto failed;
			}
		}
		p->i += n;
		spent += n;
		settle_ask(p->file.fd, p->i * FZN_BLOB_SEALED_MAX, &p->asked);
	}
	if (!p->placing || p->i < p->leaves)
		return FZN_NODE_FILES_OK;
	/* ON THE DISK A WINDOW A STEP, where steps are bounded, sec 2171. */
	if (budget != UINT64_MAX
	    && (!settle(p->file.fd, p->leaves * FZN_BLOB_SEALED_MAX, &p->settled)
	        || !settle(p->tree_fd, fzn_blob_levels_bytes(p->leaves), &p->tree_settled)))
		return FZN_NODE_FILES_OK;
	/* WRITTEN TO WHILE THE SECOND PASS READ IT, behind where it had read:
	 * both passes agree, but on bytes the file may never have held at once. */
	if (put_changed(p)) {
		err = FZN_NODE_FILES_ERR_CHANGED;
		goto failed;
	}
	/* PUT BY ANOTHER LANE since the root was known: never written over. */
	if (put_held(files, p, ref)) {
		*finished = 1;
		put_end(files, lane, 0);
		return FZN_NODE_FILES_OK;
	}
	err = FZN_NODE_FILES_ERR_STORE;
	if (!fzn_spool_complete(&p->spool) || fzn_spool_file_checkpoint(&p->file, &p->spool) != FZN_SPOOL_OK
	    || fsync(p->tree_fd) != 0)
		goto failed;
	/* THE LENGTH, THE TREE AND THE LEAVES, THEN THE SIDECAR: a blob is held
	 * from the moment its sidecar appears under its root, so that is last. */
	if (!path_of(files, p->root, "", name) || !path_of(files, p->root, ".bits", bits)
	    || !path_of(files, p->root, ".tree", tree_name) || !path_of(files, p->root, ".len", len_name))
		goto failed;
	wanted = access(len_name, F_OK) == 0;
	if (!write_length(files, p->root, p->length) || rename(p->work_tree, tree_name) != 0
	    || rename(p->work, name) != 0 || rename(p->work_bits, bits) != 0) {
		/* A LENGTH WITH NO SIDECAR IS A FILE WANTED, sec 2222: of one no other host has, asked for
		 * at each round from then on. What was put under the root is taken away again, but not
		 * from a file that was wanted already. */
		if (!wanted) {
			(void)remove(len_name);
			(void)remove(tree_name);
			(void)remove(name);
			files->wants++;
		}
		goto failed;
	}
	memcpy(ref->root, p->root, sizeof(p->root));
	memcpy(ref->key, p->key, sizeof(p->key));
	ref->length = p->length;
	*finished = 1;
	put_end(files, lane, 1);
	return FZN_NODE_FILES_OK;
failed:
	put_end(files, lane, 0);
	return err;
}

/* THE FIRST LANE, for a store that puts one file at a time. */
fzn_node_files_err_t fzn_node_files_put_begin(fzn_node_files_t *files, const char *path, const uint8_t *given)
{
	return fzn_node_files_put_lane_begin(files, FZN_NODE_FILES_PUT_QUEUE, path, given);
}

fzn_node_files_err_t fzn_node_files_put_step(fzn_node_files_t *files, uint64_t budget, int *finished,
                                             fzn_node_file_ref_t *ref)
{
	return fzn_node_files_put_lane_step(files, FZN_NODE_FILES_PUT_QUEUE, budget, finished, ref);
}

void fzn_node_files_put_progress(const fzn_node_files_t *files, uint64_t *done, uint64_t *total)
{
	fzn_node_files_put_lane_progress(files, FZN_NODE_FILES_PUT_QUEUE, done, total);
}

void fzn_node_files_put_cancel(fzn_node_files_t *files) { put_end(files, FZN_NODE_FILES_PUT_QUEUE, 0); }

/* THE WHOLE PUT IN ONE CALL, its steps without a budget, in a lane of its own:
 * whoever puts a file so meets none being put in steps, sec 2179. */
static fzn_node_files_err_t put_under(fzn_node_files_t *files, const char *path,
                                      const uint8_t *given, fzn_node_file_ref_t *ref)
{
	fzn_node_files_err_t err;
	int finished = 0;

	if (!files || !path || !ref)
		return FZN_NODE_FILES_ERR_MALFORMED;
	err = fzn_node_files_put_lane_begin(files, FZN_NODE_FILES_PUT_CALL, path, given);
	while (err == FZN_NODE_FILES_OK && !finished)
		err = fzn_node_files_put_lane_step(files, FZN_NODE_FILES_PUT_CALL, UINT64_MAX, &finished, ref);
	return err;
}

fzn_node_files_err_t fzn_node_files_put(fzn_node_files_t *files, const char *path,
                                        fzn_node_file_ref_t *ref)
{
	return put_under(files, path, NULL, ref);
}

fzn_node_files_err_t fzn_node_files_put_keyed(fzn_node_files_t *files, const char *path,
                                              const uint8_t key[FZN_BLOB_KEY_LEN],
                                              fzn_node_file_ref_t *ref)
{
	if (!key)
		return FZN_NODE_FILES_ERR_MALFORMED;
	return put_under(files, path, key, ref);
}

/* ---- reading, exporting, deleting -------------------------------------- */

fzn_node_files_err_t fzn_node_files_held(const fzn_node_files_t *files,
                                         const uint8_t root[FZN_BLOB_HASH_LEN],
                                         uint64_t *length)
{
	static held_t h;
	fzn_node_files_err_t err;

	if (!files || !root || !length)
		return FZN_NODE_FILES_ERR_MALFORMED;
	err = open_whole(files, root, &h);
	if (err != FZN_NODE_FILES_OK)
		return err;
	*length = h.length;
	fzn_spool_file_close(&h.file);
	return FZN_NODE_FILES_OK;
}

static fzn_node_files_err_t forget_rows(fzn_node_files_t *files, const uint8_t *match,
                                        int by_root, size_t *removed);

static int by_root(const void *a, const void *b)
{
	return memcmp(a, b, FZN_BLOB_HASH_LEN);
}

/* THE FILES HELD, sec 955: every one, where 1024 were read and the rest
 * were in no listing and never scrubbed. Read again when the directory's
 * time has moved, or moved within a second of the last read, as a change
 * in the same tick of a coarse clock would not move it. */
struct fzn_node_files_roots {
	uint8_t (*roots)[FZN_BLOB_HASH_LEN];
	size_t n, cap;
	int held;
	struct timespec dir_time, read_at;
	/* EACH WHOLE ONE'S SIDECAR AND LENGTH, sec 2205, by root: a sidecar is replaced and
	 * never written in place, so the same one says what it said, and a directory of
	 * thousands is not opened file by file for the one that came. */
	struct whole_one {
		uint8_t root[FZN_BLOB_HASH_LEN];
		uint64_t length;
		ino_t sidecar;
	} *whole, *before;
	size_t n_whole, cap_whole, cap_before;
	/* AND THOSE WANTED, the same way: a `.len` with no whole blob beside it, its number in
	 * `sidecar`, and the length 0 until it is read. Ten thousand read at every look were most of
	 * what asking how many wait cost (sec 2400). */
	struct whole_one *wanted, *wanted_before;
	size_t n_wanted, cap_wanted, cap_wanted_before;
};

static const struct whole_one *whole_at(const struct whole_one *of, size_t n, const uint8_t root[FZN_BLOB_HASH_LEN])
{
	return n ? bsearch(root, of, n, sizeof(*of), by_root) : NULL;
}

/* `root`'S SIDECAR SAYS LESS from now: looked into at the next read, whatever number the new
 * one has -- a file system gives out the one just let go. */
static void whole_doubted(fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN])
{
	struct whole_one *w = files->roots ? (struct whole_one *)(uintptr_t)whole_at(files->roots->whole,
	                                                                           files->roots->n_whole, root)
	                                   : NULL;

	if (w)
		w->sidecar = 0;
}

/* `root`'S LENGTH IS ANOTHER, or none, from now. */
static void wanted_doubted(fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN])
{
	struct whole_one *w = files->roots ? (struct whole_one *)(uintptr_t)whole_at(files->roots->wanted,
	                                                                           files->roots->n_wanted, root)
	                                   : NULL;

	if (w)
		w->length = w->sidecar = 0;
}

static int whole_into(struct whole_one **of, size_t *n, size_t *cap, const uint8_t root[FZN_BLOB_HASH_LEN],
                      uint64_t length, ino_t sidecar)
{
	if (*n == *cap) {
		const size_t more_cap = *cap ? *cap * 2u : 256u;
		struct whole_one *more = realloc(*of, more_cap * sizeof(*more));

		if (!more)
			return 0;
		*of = more;
		*cap = more_cap;
	}
	memcpy((*of)[*n].root, root, FZN_BLOB_HASH_LEN);
	(*of)[*n].length = length;
	(*of)[(*n)++].sidecar = sidecar;
	return 1;
}

/* THE LAST READ'S kept in root order beside what the next one makes: how many it was. */
static size_t whole_set_by(struct whole_one **of, size_t *n, size_t *cap, struct whole_one **before, size_t *cap_before)
{
	struct whole_one *const swap = *before;
	const size_t swap_cap = *cap_before, was = *n;

	*before = *of;
	*cap_before = *cap;
	*of = swap;
	*cap = swap_cap;
	*n = 0;
	return was;
}

fzn_node_files_err_t fzn_node_files_remove(fzn_node_files_t *files,
                                           const uint8_t root[FZN_BLOB_HASH_LEN])
{
	/* A TREE PART WAY, with the rest: kept as leaves land, or being made
	 * again (sec 2171). */
	static const char *const AFTER[] = { "", ".tree", TREE_LANDING, TREE_AGAIN, ".len" };
	char path[FZN_SPOOL_FILE_PATH_MAX];
	size_t i, gone = 0;

	if (!files || !root)
		return FZN_NODE_FILES_ERR_MALFORMED;
	if (is_busy(files, root))
		return FZN_NODE_FILES_ERR_BUSY;
	/* THE SIDECAR FIRST: once it is gone the blob is not held, not
	 * served and not opened, whatever happens to the rest. A file wanted
	 * and not yet begun has none, only its length. */
	if (!path_of(files, root, ".bits", path))
		return FZN_NODE_FILES_ERR_MALFORMED;
	files->wants++;
	whole_doubted(files, root);
	wanted_doubted(files, root);
	if (remove(path) == 0)
		gone++;
	else if (errno != ENOENT)
		return FZN_NODE_FILES_ERR_STORE;
	for (i = 0; i < sizeof(AFTER) / sizeof(AFTER[0]); i++) {
		if (!path_of(files, root, AFTER[i], path))
			return FZN_NODE_FILES_ERR_MALFORMED;
		if (let_go(files, path) == 0)
			gone++;
		else if (errno != ENOENT)
			return FZN_NODE_FILES_ERR_STORE;
	}
	/* AND ITS SHARES: a file made again under the root -- the same bytes
	 * put again -- starts private. */
	{
		size_t rows = 0;

		if (forget_rows(files, root, 1, &rows) != FZN_NODE_FILES_OK)
			return FZN_NODE_FILES_ERR_STORE;
		gone += rows;
	}
	/* AND WHY IT STOOD, sec 1998: nothing of it stands now. */
	stopped_clear(files, root);
	checks_forget(files, root);
	return gone ? FZN_NODE_FILES_OK : FZN_NODE_FILES_ERR_ABSENT;
}

static int root_into(uint8_t (**list)[FZN_BLOB_HASH_LEN], size_t *n, size_t *cap,
                     const uint8_t root[FZN_BLOB_HASH_LEN])
{
	if (*n == *cap) {
		size_t more_cap = *cap ? *cap * 2u : 256u;
		void *more = realloc(*list, more_cap * FZN_BLOB_HASH_LEN);

		if (!more)
			return 0;
		*list = more;
		*cap = more_cap;
	}
	memcpy((*list)[(*n)++], root, FZN_BLOB_HASH_LEN);
	return 1;
}

static int held_roots(const fzn_node_files_t *files, const uint8_t (**roots)[FZN_BLOB_HASH_LEN],
                      size_t *count)
{
	struct fzn_node_files_roots *x = files->roots;
	struct stat st;
	struct timespec now;
	struct dirent *e;
	size_t n_before, n_wanted_before;
	DIR *d;

	if (!x) {
		x = calloc(1u, sizeof(*x));
		if (!x)
			return 0;
		/* KEPT FROM A CONST CALLER as a cache is: read from the directory,
		 * which says the same either way. */
		((fzn_node_files_t *)files)->roots = x;
	}
	if (stat(files->dir, &st) != 0 || clock_gettime(CLOCK_REALTIME, &now) != 0)
		return 0;
	if (x->held && st.st_mtim.tv_sec == x->dir_time.tv_sec
	    && st.st_mtim.tv_nsec == x->dir_time.tv_nsec
	    && x->read_at.tv_sec > x->dir_time.tv_sec + 1) {
		*roots = (const uint8_t(*)[FZN_BLOB_HASH_LEN])x->roots;
		*count = x->n;
		return 1;
	}
	x->held = 0;
	x->n = 0;
	d = opendir(files->dir);
	if (!d)
		return 0;
	n_before = whole_set_by(&x->whole, &x->n_whole, &x->cap_whole, &x->before, &x->cap_before);
	n_wanted_before = whole_set_by(&x->wanted, &x->n_wanted, &x->cap_wanted, &x->wanted_before, &x->cap_wanted_before);
	/* A NAME OF THE STORE'S OWN SHAPE, `<64 hex>.bits`, and only those
	 * whole: a blob part way through a transfer is not listed. Each
	 * `<64 hex>.len` too, the wanted among them sorted out after. */
	while ((e = readdir(d)) != NULL) {
		uint64_t length = 0;
		uint8_t root[FZN_BLOB_HASH_LEN];
		size_t name = strlen(e->d_name);

		if (name == ROOT_HEX + 4u && strcmp(e->d_name + ROOT_HEX, ".len") == 0
		    && from_hex((const uint8_t *)e->d_name, ROOT_HEX, root, FZN_BLOB_HASH_LEN)) {
			const struct whole_one *was = whole_at(x->wanted_before, n_wanted_before, root);

			if (!whole_into(&x->wanted, &x->n_wanted, &x->cap_wanted, root,
			                was && was->sidecar == e->d_ino ? was->length : 0u, e->d_ino)) {
				(void)closedir(d);
				x->n_whole = x->n_wanted = 0; /* not in root order */
				return 0;
			}
			continue;
		}
		if (name != ROOT_HEX + 5u || strcmp(e->d_name + ROOT_HEX, ".bits") != 0
		    || !from_hex((const uint8_t *)e->d_name, ROOT_HEX, root, FZN_BLOB_HASH_LEN))
			continue;
		{
			const struct whole_one *was = whole_at(x->before, n_before, root);

			if (was && was->sidecar && was->sidecar == e->d_ino)
				length = was->length;
			else if (fzn_node_files_held(files, root, &length) != FZN_NODE_FILES_OK)
				continue;
		}
		if (!root_into(&x->roots, &x->n, &x->cap, root)
		    || !whole_into(&x->whole, &x->n_whole, &x->cap_whole, root, length, e->d_ino)) {
			(void)closedir(d);
			x->n_whole = x->n_wanted = 0; /* not in root order */
			return 0;
		}
	}
	(void)closedir(d);
	/* NONE HELD leaves `roots` NULL, which qsort may not be handed. */
	if (x->n)
		qsort(x->roots, x->n, sizeof(x->roots[0]), by_root);
	if (x->n_whole)
		qsort(x->whole, x->n_whole, sizeof(x->whole[0]), by_root);
	{
		size_t i, kept = 0;

		for (i = 0; i < x->n_wanted; i++)
			if (!x->n || !bsearch(x->wanted[i].root, x->roots, x->n, sizeof(x->roots[0]), by_root))
				x->wanted[kept++] = x->wanted[i];
		x->n_wanted = kept;
		if (kept)
			qsort(x->wanted, kept, sizeof(x->wanted[0]), by_root);
	}
	x->dir_time = st.st_mtim;
	x->read_at = now;
	x->held = 1;
	*roots = (const uint8_t(*)[FZN_BLOB_HASH_LEN])x->roots;
	*count = x->n;
	return 1;
}

int fzn_node_files_listed(const fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN], uint64_t *length)
{
	const struct whole_one *w = files && files->roots ? whole_at(files->roots->whole, files->roots->n_whole, root)
	                                                  : NULL;

	if (!w || !w->sidecar)
		return 0;
	*length = w->length;
	return 1;
}

fzn_node_files_err_t fzn_node_files_list(const fzn_node_files_t *files,
                                         uint8_t (*roots)[FZN_BLOB_HASH_LEN], size_t cap,
                                         size_t *count)
{
	const uint8_t(*found)[FZN_BLOB_HASH_LEN] = NULL;
	size_t n = 0, i;

	if (!files || (cap && !roots) || !count)
		return FZN_NODE_FILES_ERR_MALFORMED;
	*count = 0;
	if (!held_roots(files, &found, &n))
		return FZN_NODE_FILES_ERR_STORE;
	for (i = 0; i < n && i < cap; i++)
		memcpy(roots[i], found[i], FZN_BLOB_HASH_LEN);
	*count = n;
	return FZN_NODE_FILES_OK;
}

fzn_node_files_err_t fzn_node_files_page(const fzn_node_files_t *files, fzn_node_files_walk_t *w, size_t from)
{
	fzn_node_files_err_t err;
	size_t held = 0;

	if (!files || !w)
		return FZN_NODE_FILES_ERR_MALFORMED;
	if (from && w->roots && from == w->next)
		return FZN_NODE_FILES_OK;
	w->n = w->next = 0;
	if ((err = fzn_node_files_list(files, NULL, 0u, &held)) != FZN_NODE_FILES_OK)
		return err;
	if (held > w->cap) {
		uint8_t (*more)[FZN_BLOB_HASH_LEN] = realloc(w->roots, held * sizeof(*more));

		if (!more)
			return FZN_NODE_FILES_ERR_STORE;
		w->roots = more;
		w->cap = held;
	}
	if (held && (err = fzn_node_files_list(files, w->roots, w->cap, &held)) != FZN_NODE_FILES_OK)
		return err;
	w->n = held < w->cap ? held : w->cap;
	return FZN_NODE_FILES_OK;
}

/* ---- carrying files between hosts, sec 491 ------------------------------ */

static size_t say_absent(uint8_t *reply, size_t reply_cap)
{
	static const char ABSENT[] = "absent";

	if (reply_cap < sizeof(ABSENT) - 1u)
		return 0;
	memcpy(reply, ABSENT, sizeof(ABSENT) - 1u);
	return sizeof(ABSENT) - 1u;
}

/* A leaf's true sealed length, which a spool does not keep. */
static size_t sealed_len_of(const held_t *h, uint64_t index)
{
	return (index + 1u == h->leaves ? h->last : (size_t)FZN_BLOB_LEAF_SIZE)
	       + FZN_BLOB_LEAF_OVERHEAD;
}

/* The levels of the blob `h` holds open, behind the tree's descriptor. */
static int tree_open(const fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN],
                     int *fd)
{
	char path[FZN_SPOOL_FILE_PATH_MAX];

	*fd = -1;
	if (!path_of(files, root, ".tree", path))
		return 0;
	*fd = open(path, O_RDONLY);
	return *fd >= 0;
}

/* `root`'s proof did not hold: its check is wanted next. */
static void suspect(fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN])
{
	if (files->suspect.state == FZN_NODE_FILES_SUSPECT_WAITING
	    || (files->suspect.state == FZN_NODE_FILES_SUSPECT_GIVEN_UP
	        && memcmp(files->suspect.root, root, FZN_BLOB_HASH_LEN) == 0))
		return;
	memcpy(files->suspect.root, root, FZN_BLOB_HASH_LEN);
	files->suspect.state = FZN_NODE_FILES_SUSPECT_WAITING;
}

/* WHETHER `proof` PROVES THE SPAN under `root`, as its asker will see it, by the
 * leaf hashes the tree keeps. The leaves are not hashed: that is three times
 * the work of answering, and their asker's to do. */
static int span_proves(const fzn_node_files_t *files, int tree_fd, uint64_t leaves,
                       const uint8_t root[FZN_BLOB_HASH_LEN], uint64_t first, uint64_t n, const uint8_t *proof,
                       unsigned siblings)
{
	uint8_t hashes[FZN_NODE_FILES_SPAN * FZN_BLOB_HASH_LEN], span[FZN_BLOB_HASH_LEN];

	return n <= FZN_NODE_FILES_SPAN && fd_read(&tree_fd, first * FZN_BLOB_HASH_LEN, hashes, (size_t)n * FZN_BLOB_HASH_LEN)
	       && fzn_blob_span_root(files->hash, hashes, n, span) == FZN_BLOB_OK
	       && fzn_blob_span_proof_verify(files->hash, span, first, n, leaves, proof, siblings, root) == FZN_BLOB_OK;
}

static size_t answer_want(fzn_node_files_t *files, const uint8_t *request,
                          size_t request_len, uint8_t *reply, size_t reply_cap)
{
	static held_t h;
	static uint8_t leaves[FZN_NODE_FILES_SPAN][FZN_BLOB_SEALED_MAX];
	const uint8_t *sealed[FZN_NODE_FILES_SPAN];
	size_t sealed_len[FZN_NODE_FILES_SPAN];
	uint8_t proof[FZN_MSG_MAX_PROOF * FZN_BLOB_HASH_LEN];
	uint8_t cookie[FZN_MSG_COOKIE_LEN], root[FZN_BLOB_HASH_LEN];
	fzn_blob_levels_io_t io;
	fzn_blob_levels_t levels;
	uint64_t first = 0, count = 0, i, n;
	uint32_t transfer = 0;
	unsigned siblings = 0;
	size_t len = 0, got = 0;
	int tree_fd = -1;

	if (fzn_msg_want_parse(request, request_len, &transfer, cookie, root, &first, &count)
	    != FZN_MSG_OK)
		return 0;
	/* NOT A FILE HELD WHOLE HERE: not this store's to answer. */
	if (open_whole(files, root, &h) != FZN_NODE_FILES_OK)
		return 0;
	if (!tree_open(files, root, &tree_fd))
		goto absent;
	io.read = fd_read;
	io.write = fd_write;
	io.ctx = &tree_fd;
	levels.hash = files->hash;
	levels.io = &io;
	levels.leaves = h.leaves;
	/* THE LARGEST CANONICAL SPAN at `first` that was asked for, a span
	 * allows, and the reply holds -- halved until it fits. */
	if (first >= h.leaves)
		goto absent;
	n = fzn_blob_span_largest_at(h.leaves, first,
	                             count < FZN_NODE_FILES_SPAN ? count : FZN_NODE_FILES_SPAN);
	for (; n > 0u; n = fzn_blob_span_largest_at(h.leaves, first, n / 2u)) {
		fzn_msg_err_t err;

		for (i = 0; i < n; i++) {
			if (fzn_spool_read(&h.spool, first + i, leaves[i], sizeof(leaves[i]), &got)
			    != FZN_SPOOL_OK)
				goto absent;
			sealed[i] = leaves[i];
			sealed_len[i] = sealed_len_of(&h, first + i);
		}
		if (fzn_blob_levels_span_proof(&levels, first, n, proof, sizeof(proof), &siblings)
		    != FZN_BLOB_OK)
			goto absent;
		err = fzn_msg_data_encode(transfer, first, n, proof, siblings, sealed, sealed_len,
		                          reply, reply_cap, &len);
		if (err == FZN_MSG_OK) {
			/* A NODE OF THE TREE CHANGED ON THE DISK, sec 2179: not sent,
			 * since its asker would refuse every leaf of it, all good, and
			 * hold this host for one that lies. */
			if (!span_proves(files, tree_fd, h.leaves, root, first, n, proof, siblings)) {
				suspect(files, root);
				goto absent;
			}
			(void)close(tree_fd);
			fzn_spool_file_close(&h.file);
			return len;
		}
		if (err != FZN_MSG_ERR_TOO_LARGE)
			break;
	}
absent:
	if (tree_fd >= 0)
		(void)close(tree_fd);
	fzn_spool_file_close(&h.file);
	return say_absent(reply, reply_cap);
}

size_t fzn_node_files_answer(fzn_node_files_t *files, const uint8_t *request,
                             size_t request_len, uint8_t *reply, size_t reply_cap)
{
	static const uint8_t none[FZN_MSG_COOKIE_LEN];
	fzn_msg_type_t type;
	uint8_t root[FZN_BLOB_HASH_LEN];
	uint64_t length = 0, leaves = 0;
	size_t last = 0, len = 0;
	fzn_spool_range_t all;

	if (!files || !request || !reply || fzn_msg_peek(request, request_len, &type) != FZN_MSG_OK)
		return 0;
	if (type == FZN_MSG_WANT)
		return answer_want(files, request, request_len, reply, reply_cap);
	if (type != FZN_MSG_HAVE_QUERY
	    || fzn_msg_have_query_parse(request, request_len, root) != FZN_MSG_OK
	    || fzn_node_files_held(files, root, &length) != FZN_NODE_FILES_OK
	    || fzn_blob_geometry(length, &leaves, &last) != FZN_BLOB_OK)
		return 0;
	/* THE COOKIE CARRIES NOTHING unless the daemon gave one: the remote hop authenticated the
	 * asker under its session, as the shelf's does (`node/shelf.h`). Who they are is not where
	 * they are, which a cookie given back shows (sec 2316). */
	all.first = 0;
	all.count = leaves;
	if (fzn_msg_have_encode(root, leaves, files->cookie ? files->cookie : none, &all, 1u, reply, reply_cap, &len)
	    != FZN_MSG_OK)
		return 0;
	return len;
}

fzn_node_files_err_t fzn_node_files_want(fzn_node_files_t *files,
                                         const uint8_t root[FZN_BLOB_HASH_LEN], uint64_t length)
{
	char len_path[FZN_SPOOL_FILE_PATH_MAX];
	uint64_t have = 0, leaves = 0, before = 0;
	size_t last = 0;

	if (!files || !root || length == 0u || length > FZN_NODE_FILE_MAX
	    || fzn_blob_geometry(length, &leaves, &last) != FZN_BLOB_OK
	    || leaves > FZN_SPOOL_MAX_LEAVES)
		return FZN_NODE_FILES_ERR_MALFORMED;
	if (fzn_node_files_held(files, root, &have) == FZN_NODE_FILES_OK)
		return have == length ? FZN_NODE_FILES_OK : FZN_NODE_FILES_ERR_MALFORMED;
	if (!path_of(files, root, ".len", len_path))
		return FZN_NODE_FILES_ERR_MALFORMED;
	/* WANTED ALREADY at this length, or wanted at another and not begun:
	 * a length only the last leaf proves, so one never placed is replaced
	 * (`fzn_node_files_fetch` refuses it once that leaf is here). */
	if (read_length(len_path, &before) && before == length)
		return FZN_NODE_FILES_OK;
#ifdef FZN_NODE_FILES_WANTED_MOST
	/* FULL, said as full, sec 846: it read as "malformed" to the user. */
	if (fzn_node_files_wanted(files, NULL, NULL, 0) >= FZN_NODE_FILES_WANTED_MOST)
		return FZN_NODE_FILES_ERR_FULL;
#endif
	files->wants++;
	wanted_doubted(files, root);
	return write_length(files, root, length) ? FZN_NODE_FILES_OK : FZN_NODE_FILES_ERR_STORE;
}

size_t fzn_node_files_wanted(const fzn_node_files_t *files, uint8_t (*roots)[FZN_BLOB_HASH_LEN],
                             uint64_t *lengths, size_t cap)
{
	const uint8_t(*whole)[FZN_BLOB_HASH_LEN] = NULL;
	size_t n = 0, n_whole = 0, i;

	if (!files)
		return 0;
	/* FROM THE DIRECTORY AS LAST READ, sec 955: every page of `list file`
	 * asks this, and reading it each time read every file. */
	if (!held_roots(files, &whole, &n_whole))
		return 0;
	for (i = 0; i < files->roots->n_wanted; i++) {
		struct whole_one *w = &files->roots->wanted[i];
		char len_path[FZN_SPOOL_FILE_PATH_MAX];

		/* NOT WHOLE: the read sorted those out, and a blob made whole is
		 * named into the directory, which moves its time. */
		if (!w->length && (!path_of(files, w->root, ".len", len_path) || !read_length(len_path, &w->length)))
			continue;
		if (roots && n < cap) {
			memcpy(roots[n], w->root, FZN_BLOB_HASH_LEN);
			lengths[n] = w->length;
		}
		n++;
	}
	return n;
}

/* ---- a blob's tree, kept as its leaves land or made again, sec 2171 ----- */

/* Whether the `n` leaves from `lo` are all here: a byte of the bitmap at a
 * time past its edges. */
static int leaves_here(void *ctx, uint64_t lo, uint64_t n)
{
	const fzn_spool_t *spool = ctx;

	for (; n && (lo & 7u); lo++, n--)
		if (!fzn_spool_has(spool, lo))
			return 0;
	for (; n >= 8u; lo += 8u, n -= 8u)
		if (spool->present[lo >> 3] != 0xffu)
			return 0;
	for (; n; lo++, n--)
		if (!fzn_spool_has(spool, lo))
			return 0;
	return 1;
}

/* THE TREE BEHIND `fd` FOLDS TO `root`, by the nodes at its top alone: each
 * was written once every leaf beneath it was here, so a gap shows. */
static int tree_folds(const fzn_node_files_t *files, int fd, const uint8_t root[FZN_BLOB_HASH_LEN],
                      uint64_t leaves)
{
	uint8_t folded[FZN_BLOB_HASH_LEN];
	fzn_blob_levels_io_t io;
	fzn_blob_levels_t levels;

	io.read = fd_read;
	io.write = fd_write;
	io.ctx = &fd;
	levels.hash = files->hash;
	levels.io = &io;
	levels.leaves = leaves;
	return fzn_blob_levels_subtree(&levels, 0u, leaves, folded) == FZN_BLOB_OK
	       && fzn_blob_apex_root(files->hash, folded, leaves, folded) == FZN_BLOB_OK
	       && memcmp(folded, root, FZN_BLOB_HASH_LEN) == 0;
}

/* A TREE MADE AGAIN, A STEP AT A TIME, from the leaves on disk read back and
 * hashed at the lengths the blob's length gives: written aside, checked to
 * fold to the root, then named. In one call it was some 10 s a gigabyte of
 * the node answering nobody. */
static void tree_again_end(const fzn_node_files_t *files, fzn_node_files_tree_t *t,
                           const uint8_t root[FZN_BLOB_HASH_LEN])
{
	char work[FZN_SPOOL_FILE_PATH_MAX];

	if (!t->on)
		return;
	(void)close(t->fd);
	if (path_of(files, root, TREE_AGAIN, work))
		(void)remove(work);
	memset(t, 0, sizeof(*t));
}

static fzn_node_files_err_t tree_again_begin(const fzn_node_files_t *files, fzn_node_files_tree_t *t,
                                             const uint8_t root[FZN_BLOB_HASH_LEN], uint64_t leaves)
{
	char work[FZN_SPOOL_FILE_PATH_MAX];

	memset(t, 0, sizeof(*t));
	if (!path_of(files, root, TREE_AGAIN, work)
	    || fzn_blob_levels_begin(&t->builder, leaves) != FZN_BLOB_OK)
		return FZN_NODE_FILES_ERR_MALFORMED;
	t->fd = open(work, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (t->fd < 0)
		return FZN_NODE_FILES_ERR_STORE;
	t->leaves = leaves;
	t->on = 1;
	return FZN_NODE_FILES_OK;
}

/* `budget` leaves of it on, `*finished` once it is named. `h` holds the blob
 * open, every leaf here. An end of either kind lets it go. UNVERIFIED where
 * the leaves on disk do not fold to the root. */
static fzn_node_files_err_t tree_again_step(const fzn_node_files_t *files, fzn_node_files_tree_t *t,
                                            held_t *h, const uint8_t root[FZN_BLOB_HASH_LEN],
                                            uint64_t budget, int *finished)
{
	char work[FZN_SPOOL_FILE_PATH_MAX], name[FZN_SPOOL_FILE_PATH_MAX];
	uint8_t sealed[FZN_BLOB_SEALED_MAX], leaf[FZN_BLOB_HASH_LEN], folded[FZN_BLOB_HASH_LEN];
	fzn_node_files_err_t err = FZN_NODE_FILES_ERR_STORE;
	fzn_blob_levels_io_t io;
	uint64_t spent;
	size_t got = 0;
	int ok = 1;

	*finished = 0;
	io.read = fd_read;
	io.write = fd_write;
	io.ctx = &t->fd;
	for (spent = 0; t->builder.pushed < t->leaves && spent < budget && ok; spent++) {
		const uint64_t i = t->builder.pushed;

		FILES_FAULT_SLOW_LEAF("TREE_LEAF_US");
		ok = fzn_spool_read(&h->spool, i, sealed, sizeof(sealed), &got) == FZN_SPOOL_OK
		     && got >= sealed_len_of(h, i)
		     && fzn_blob_leaf_hash(files->hash, sealed, sealed_len_of(h, i), leaf) == FZN_BLOB_OK
		     && fzn_blob_levels_push(files->hash, &t->builder, &io, leaf) == FZN_BLOB_OK;
	}
	if (ok && t->builder.pushed < t->leaves)
		return FZN_NODE_FILES_OK;
	/* A TREE THAT DOES NOT FOLD TO THE ROOT is not kept: every leaf was
	 * proved as it landed, so this is the disk, not the peer. */
	if (ok
	    && (fzn_blob_levels_root(files->hash, &t->builder, folded) != FZN_BLOB_OK
	        || memcmp(folded, root, FZN_BLOB_HASH_LEN) != 0)) {
		ok = 0;
		err = FZN_NODE_FILES_ERR_UNVERIFIED;
	}
	if (ok && budget != UINT64_MAX && !settle(t->fd, fzn_blob_levels_bytes(t->leaves), &t->settled))
		return FZN_NODE_FILES_OK;
	if (!ok || fsync(t->fd) != 0 || !path_of(files, root, TREE_AGAIN, work)
	    || !path_of(files, root, ".tree", name) || rename(work, name) != 0) {
		const int why = errno;

		tree_again_end(files, t, root);
		errno = why;
		return err;
	}
	(void)close(t->fd);
	memset(t, 0, sizeof(*t));
	*finished = 1;
	return FZN_NODE_FILES_OK;
}

/* ---- why a fetch stopped short, sec 1998 ------------------------------- */

static int stopped_at(const fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN])
{
	size_t i;

	for (i = 0; i < files->n_stopped; i++)
		if (memcmp(files->stopped[i].root, root, FZN_BLOB_HASH_LEN) == 0)
			return (int)i;
	return -1;
}

const char *fzn_node_files_stopped(const fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN])
{
	const int at = files && root ? stopped_at(files, root) : -1;

	return at < 0 ? NULL : files->stopped[at].why;
}

/* `why` kept for `root`, the oldest given way for it where all are taken;
 * whether the words are new for it. */
static int stopped_set(fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN], const char *why)
{
	int at = stopped_at(files, root);

	if (at >= 0 && strcmp(files->stopped[at].why, why) == 0)
		return 0;
	if (at < 0) {
		if (files->n_stopped == FZN_NODE_FILES_BUSY_MAX) {
			memmove(&files->stopped[0], &files->stopped[1],
			        (FZN_NODE_FILES_BUSY_MAX - 1u) * sizeof(files->stopped[0]));
			files->n_stopped--;
		}
		at = (int)files->n_stopped++;
		memcpy(files->stopped[at].root, root, FZN_BLOB_HASH_LEN);
	}
	(void)snprintf(files->stopped[at].why, sizeof(files->stopped[at].why), "%s", why);
	return 1;
}

static void stopped_clear(fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN])
{
	const int at = stopped_at(files, root);

	if (at < 0)
		return;
	memmove(&files->stopped[at], &files->stopped[at + 1],
	        (files->n_stopped - (size_t)at - 1u) * sizeof(files->stopped[0]));
	files->n_stopped--;
}

/* THE TREE KEPT AS LEAVES LAND, sec 2171. Opened with the file: empty for a
 * blob none of which is here, taken on beside a sidecar it was kept with, and
 * the whole tree of one whose check let some leaves go (sec 492), which is
 * the same tree. None for a blob begun by a node from before it was kept:
 * its tree is made at the end, from its leaves. */
static void landing_drop(fzn_node_files_fetching_t *f)
{
	char path[FZN_SPOOL_FILE_PATH_MAX];

	if (f->tree_fd >= 0)
		(void)close(f->tree_fd);
	f->tree_fd = -1;
	if (path_of(f->files, f->root, TREE_LANDING, path))
		(void)remove(path);
}

static void landing_open(fzn_node_files_fetching_t *f)
{
	char path[FZN_SPOOL_FILE_PATH_MAX], whole[FZN_SPOOL_FILE_PATH_MAX];
	struct stat st;

	if (!path_of(f->files, f->root, TREE_LANDING, path) || !path_of(f->files, f->root, ".tree", whole))
		return;
	if (!f->h.spool.have) {
		f->tree_fd = open(path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
		return;
	}
	if (stat(whole, &st) == 0 && (uint64_t)st.st_size == fzn_blob_levels_bytes(f->h.leaves)
	    && rename(whole, path) != 0)
		return;
	f->tree_fd = open(path, O_RDWR | O_CLOEXEC);
}

/* WHAT IS HERE WRITTEN DOWN: the tree on the disk first, then the leaves,
 * then the sidecar that says they are here (`spool/spool_file.h`), so no
 * sidecar names a leaf whose hash a stop could lose. */
static int checkpoint(fzn_node_files_fetching_t *f)
{
	if (f->tree_fd >= 0 && fsync(f->tree_fd) != 0)
		landing_drop(f);
	errno = 0;
	if (fzn_spool_file_checkpoint(&f->h.file, &f->h.spool) == FZN_SPOOL_OK)
		return 1;
	f->store_errno = errno;
	return 0;
}

/* One DATA for the span asked, placed. A write the disk refused is
 * FZN_NODE_FILES_ERR_STORE, its errno in `f->store_errno` (0 where the write
 * set none): the peer's leaves proved, and it was this host that could not
 * keep them (sec 1998). */
static fzn_node_files_err_t place_data(fzn_node_files_fetching_t *f,
                                       const uint8_t *data, size_t data_len,
                                       const fzn_spool_range_t *asked, uint32_t asked_transfer)
{
	held_t *const h = &f->h;
	uint8_t hashes[FZN_NODE_FILES_SPAN * FZN_BLOB_HASH_LEN];
	fzn_spool_err_t put;
	const uint8_t *proof = NULL, *sealed[FZN_NODE_FILES_SPAN];
	size_t sealed_len[FZN_NODE_FILES_SPAN];
	uint64_t first = 0, count = 0, i;
	uint32_t transfer = 0;
	unsigned siblings = 0;

	if (fzn_msg_data_parse(data, data_len, &transfer, &first, &count, &proof, &siblings, sealed,
	                       sealed_len, FZN_NODE_FILES_SPAN)
	            != FZN_MSG_OK
	    || count == 0u || first >= h->leaves || count > h->leaves - first
	    || transfer != asked_transfer || first != asked->first || count > asked->count)
		return FZN_NODE_FILES_ERR_SHAPE;
	/* EVERY LEAF AT THE LENGTH THE FILE'S LENGTH GIVES IT: the proof binds
	 * the lengths the peer sent, so a span proving at these lengths proves
	 * the length written down here. */
	for (i = 0; i < count; i++)
		if (sealed_len[i] != sealed_len_of(h, first + i))
			return FZN_NODE_FILES_ERR_UNVERIFIED;
	errno = 0;
	put = fzn_spool_place_span_hashed(&h->spool, f->files->hash, first, count, sealed, sealed_len, proof,
	                                  siblings, hashes);
	if (put == FZN_SPOOL_ERR_BACKEND)
		f->store_errno = errno;
	else if (put != FZN_SPOOL_OK)
		return FZN_NODE_FILES_ERR_UNVERIFIED;
	/* THEIR HASHES INTO THE TREE, sec 2171, just made to prove them -- a
	 * refused write's too, some of whose leaves are here. A tree that cannot
	 * be kept is let go, and made at the end from the leaves. */
	if (f->tree_fd >= 0) {
		fzn_blob_levels_io_t io;

		io.read = fd_read;
		io.write = fd_write;
		io.ctx = &f->tree_fd;
		if (fzn_blob_levels_land(f->files->hash, &io, h->leaves, first, count, hashes, leaves_here, &h->spool)
		    != FZN_BLOB_OK)
			landing_drop(f);
	}
	if (put != FZN_SPOOL_OK)
		return FZN_NODE_FILES_ERR_STORE;
	f->placed += count;
	return FZN_NODE_FILES_OK;
}

/* ---- several peers at once, sec 494, as steps, sec 694 ------------------ */

unsigned long fzn_node_files_span_deadline_ms(void)
{
	static unsigned long ms;

	/* FZN_NODE_FILES_SPAN_DEADLINE_MS, or sec 692's bench's in a test
	 * build: read once. */
	if (!ms)
		ms = FZN_TUNE("SPAN_DEADLINE_MS", FZN_NODE_FILES_SPAN_DEADLINE_MS, 600000u);
	return ms;
}

/* Whether the transfer still holds the span out in `slot`: an assignment
 * that expired is not delivered or failed again. */
static int still_assigned(const fzn_node_files_fetching_t *f, size_t slot)
{
	size_t i;

	for (i = 0; i < f->transfer.cap; i++)
		if (f->transfer.assigns[i].live && f->transfer.assigns[i].peer == (uint32_t)f->out[slot].peer
		    && f->transfer.assigns[i].first == f->out[slot].range.first
		    && f->transfer.assigns[i].count == f->out[slot].range.count)
			return 1;
	return 0;
}

/* A PEER GIVEN UP ON after three failures running: for its silence, said
 * as NO_ANSWER, or -- `silent` 0 -- for what it sent, whose reason `last`
 * already holds. */
static void charge(fzn_node_files_fetching_t *f, size_t peer, int silent)
{
	/* A SPAN THAT DID NOT COME, sec 839: what the peer is asked halves, and
	 * only a peer silent at a span of one leaf is counted toward giving it
	 * up. A reply of many pieces is lost whole by losing any one of them,
	 * and a peer given up on for that never finished a file at 20 per cent
	 * loss -- one of 31 pieces lost in nearly every try. */
	if (silent && f->span[peer] > 1u) {
		f->span[peer] /= 2u;
		return;
	}
	if (f->alive[peer] && ++f->failures[peer] >= 3u) {
		f->alive[peer] = 0;
		f->live_peers--;
		if (silent)
			f->last = FZN_NODE_FILES_ERR_NO_ANSWER;
	}
}

/* WHAT WAS ASKED, before a silence halves it (sec 839): a span shorter
 * than the most, the file's last or a small file's whole, halves from its
 * own length, not from a ceiling it never reached -- 64 halved twice is
 * still a whole 30-leaf file asked again. */
static void asked(fzn_node_files_fetching_t *f, size_t peer, uint64_t count)
{
	if (count && f->span[peer] > count)
		f->span[peer] = (uint32_t)count;
}

static void drop_out(fzn_node_files_fetching_t *f, size_t slot)
{
	const size_t k = f->out[slot].peer;

	if (k < FZN_NODE_FILES_PEERS_MAX)
		f->pace_out[k] = f->pace_out[k] > f->out[slot].range.count
		                         ? f->pace_out[k] - f->out[slot].range.count
		                         : 0u;
	f->out[slot].live = 0;
	f->n_out--;
}

/* HOW LONG THE ESTATE'S OTHER TRAFFIC MAY WAIT BEHIND A FETCH, sec 1996:
 * FZN_NODE_FILES_QUEUE_MS, or in a test build what FZN_TUNE_FETCH_QUEUE_MS
 * says, read once. */
static uint64_t queue_ms(void)
{
	static unsigned long ms;

	if (!ms)
		ms = FZN_TUNE("FETCH_QUEUE_MS", FZN_NODE_FILES_QUEUE_MS, 600000u);
	return ms ? ms : 1u;
}

/* THE PEER'S RATE, leaves a second: the highest of its last spans', or 0
 * before one has come. The highest, as a link's rate is what it carries
 * when nothing waits -- a span that waited behind a loss is slower than the
 * link, never faster. */
static uint64_t pace_rate(const fzn_node_files_fetching_t *f, size_t k)
{
	unsigned i, n = f->pace_samples[k] < FZN_NODE_FILES_PACE_SAMPLES ? f->pace_samples[k]
	                                                                 : FZN_NODE_FILES_PACE_SAMPLES;
	uint64_t most = 0;

	for (i = 0; i < n; i++)
		if (f->pace_rates[k][i] > most)
			most = f->pace_rates[k][i];
	return most;
}

uint64_t fzn_node_files_pace_rate(const fzn_node_files_fetching_t *f, size_t peer,
                                  uint64_t *base_ms)
{
	if (base_ms)
		*base_ms = f && peer < FZN_NODE_FILES_PEERS_MAX ? f->pace_base_ms[peer] : 0u;
	return f && peer < FZN_NODE_FILES_PEERS_MAX ? pace_rate(f, peer) : 0u;
}

uint64_t fzn_node_files_pace_room(const fzn_node_files_fetching_t *f, size_t peer,
                                  uint64_t want)
{
	uint64_t rate, q, one, most, cap, room;

	if (!f || peer >= FZN_NODE_FILES_PEERS_MAX || !want)
		return 0;
	rate = pace_rate(f, peer);
	/* NOTHING DELIVERED YET: one span, asked whole, and no other until it
	 * has come and said what the link carries. */
	if (!rate)
		return f->pace_out[peer] ? 0u : want;
	q = queue_ms();
	/* ONE SPAN NO MORE THAN THE DELAY'S WORTH, a power of two so its proof
	 * stays a span's: a reply leaves its host at once, every piece of it,
	 * and whatever follows it on the link waits for the whole. */
	/* WHAT IS OUT, its round trip's worth and the delay's: the link kept
	 * busy, and no more than the delay waiting in its queue. */
	cap = rate * (f->pace_base_ms[peer] + q) / 1000u;
	if (!cap)
		cap = 1u;
	/* AND HALF OF IT AT MOST IN ONE SPAN, so that one is asked while the
	 * other comes and the link is not left idle between them. */
	most = rate * q / 1000u < cap / 2u ? rate * q / 1000u : cap / 2u;
	for (one = 1u; one * 2u <= most && one * 2u <= want; one *= 2u)
		;
	if (one > want)
		one = want;
	if (cap < one)
		cap = one;
	if (f->pace_out[peer] >= cap)
		return 0;
	room = cap - f->pace_out[peer];
	/* A SPAN'S WHOLE ROOM, while others are out: asked a leaf at a time as
	 * each came, a span's proof would be paid for every leaf. */
	if (f->pace_out[peer] && room < one)
		return 0;
	return room < one ? room : one;
}

/* A SPAN DELIVERED BY `k`: `n` leaves of it placed at `now_ms`, the rate it
 * came at kept and the round trip lowered to its time where that is less. */
static void pace_delivered(fzn_node_files_fetching_t *f, size_t k, size_t slot, uint64_t n,
                           uint64_t now_ms)
{
	uint64_t took, rate;

	f->pace_delivered[k] += n;
	if (!n || now_ms < f->out[slot].sent_ms)
		return;
	took = now_ms - f->out[slot].sent_ms;
	if (!took)
		took = 1u;
	rate = (f->pace_delivered[k] - f->out[slot].delivered_then) * 1000u / took;
	f->pace_rates[k][f->pace_samples[k]++ % FZN_NODE_FILES_PACE_SAMPLES] =
	        rate > UINT32_MAX ? UINT32_MAX : (uint32_t)rate;
	if (!f->pace_base_ms[k] || took < f->pace_base_ms[k])
		f->pace_base_ms[k] = took;
}

static int open_any(const fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN],
                    held_t *h, int *opened);

/* The blob `root` opened into `h` with every leaf here, its tree or none:
 * 1, `h` the caller's to close, or 0 with nothing open. */
static int open_leaves(const fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN], held_t *h)
{
	int opened = 0;

	if (!open_any(files, root, h, &opened) || !opened)
		return 0;
	if (fzn_spool_complete(&h->spool))
		return 1;
	fzn_spool_file_close(&h->file);
	return 0;
}

int fzn_node_files_all_here(const fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN])
{
	static held_t h;

	if (!open_leaves(files, root, &h))
		return 0;
	fzn_spool_file_close(&h.file);
	return 1;
}

fzn_node_files_err_t fzn_node_files_fetching_begin(fzn_node_files_fetching_t *f,
                                                   fzn_node_files_t *files,
                                                   const uint8_t root[FZN_BLOB_HASH_LEN],
                                                   size_t n_peers, size_t window,
                                                   uint64_t budget)
{
	char len_path[FZN_SPOOL_FILE_PATH_MAX];
	uint64_t have = 0;

	if (!f)
		return FZN_NODE_FILES_ERR_MALFORMED;
	memset(f, 0, sizeof(*f));
	f->phase = 2;
	f->h.file.fd = f->tree_fd = -1;
	f->err = f->last = FZN_NODE_FILES_ERR_NOT_THERE;
	if (!files || !root || n_peers > FZN_NODE_FILES_PEERS_MAX || window == 0u
	    || window > FZN_TRANSFER_MAX_ASSIGNS)
		return f->err = FZN_NODE_FILES_ERR_MALFORMED;
	f->files = files;
	memcpy(f->root, root, FZN_BLOB_HASH_LEN);
	f->n_peers = n_peers;
	f->window = window;
	f->budget = budget;
	f->next_transfer = 1;
	{
		size_t k;

		for (k = 0; k < FZN_NODE_FILES_PEERS_MAX; k++)
			f->span[k] = FZN_NODE_FILES_SPAN;
	}
	if (fzn_node_files_held(files, root, &have) == FZN_NODE_FILES_OK)
		return f->err = FZN_NODE_FILES_OK;
	if (!path_of(files, root, ".len", len_path))
		return f->err = FZN_NODE_FILES_ERR_MALFORMED;
	if (!read_length(len_path, &f->h.length))
		return f->err = FZN_NODE_FILES_ERR_ABSENT;
	if (f->h.length == 0u || f->h.length > FZN_NODE_FILE_MAX
	    || fzn_blob_geometry(f->h.length, &f->h.leaves, &f->h.last) != FZN_BLOB_OK
	    || f->h.leaves > FZN_SPOOL_MAX_LEAVES)
		return f->err = FZN_NODE_FILES_ERR_MALFORMED;
	if (fzn_node_files_busy(files, root, 1) != FZN_NODE_FILES_OK)
		return f->err = FZN_NODE_FILES_ERR_BUSY;
	f->busy = 1;
	/* EVERY LEAF HERE AND NO TREE, sec 2171: stopped between the two, or by
	 * a stop while the tree was made. Nothing is asked of anybody, and what
	 * is left is `fzn_node_files_fetching_tree`'s, or the end's. */
	if (fzn_node_files_all_here(files, root)) {
		f->err = FZN_NODE_FILES_OK;
		return FZN_NODE_FILES_OK;
	}
	f->phase = 0;
	return FZN_NODE_FILES_OK;
}

/* EVERY HOLDER ANSWERED: the file opened to receive, RESUMED, so a fetch
 * cut off part way asks only for the rest. */
size_t fzn_node_files_fetching_bitmap_len(const fzn_node_files_fetching_t *f)
{
	return f && f->phase == 0 ? FZN_SPOOL_BITMAP_LEN(f->h.leaves) : 0u;
}

int fzn_node_files_fetching_own(fzn_node_files_fetching_t *f, uint8_t *bitmap, size_t cap)
{
	if (!f || !bitmap || f->phase != 0 || f->opened || cap < FZN_SPOOL_BITMAP_LEN(f->h.leaves))
		return 0;
	f->own_present = bitmap;
	f->own_present_cap = cap;
	return 1;
}

static void start_fetching(fzn_node_files_fetching_t *f)
{
	char path[FZN_SPOOL_FILE_PATH_MAX];
	const fzn_spool_ops_t *ops;
	/* THE MODULE'S BITMAP, or the fetch's own, sec 2059. */
	uint8_t *const bits = f->own_present ? f->own_present : receiving;

	f->phase = 2;
	if (!f->live_peers) {
		f->err = f->last;
		return;
	}
	if (!path_of(f->files, f->root, "", path) || !(ops = fzn_spool_file_open(&f->h.file, path))) {
		f->err = FZN_NODE_FILES_ERR_STORE;
		return;
	}
	f->opened = 1;
	(void)fzn_spool_file_resume(&f->h.file, f->root, f->h.leaves, bits,
	                            FZN_SPOOL_BITMAP_LEN(f->h.leaves));
	if (fzn_spool_open(&f->h.spool, f->root, f->h.leaves, bits,
	                   FZN_SPOOL_BITMAP_LEN(f->h.leaves), ops)
	            != FZN_SPOOL_OK
	    || fzn_transfer_open(&f->transfer, &f->h.spool, f->assigns, f->window) != FZN_TRANSFER_OK) {
		f->err = FZN_NODE_FILES_ERR_STORE;
		return;
	}
	landing_open(f);
	f->err = FZN_NODE_FILES_OK;
	f->phase = 1;
	/* READ AS IT LANDS, sec 1601: the store's one fetch so read, the first
	 * of several running in it (sec 2059); the others' leaves are read once
	 * their turn's checkpoint has them. */
	if (!f->files->receiving)
		f->files->receiving = &f->h.spool;
}

int fzn_node_files_fetching_turn(fzn_node_files_fetching_t *f, uint64_t now_ms, uint64_t turn_ms)
{
	uint64_t left, gone;

	if (!f || f->phase != 1 || !f->began_ms || !turn_ms || f->placed >= f->budget || now_ms < f->began_ms
	    || (gone = now_ms - f->began_ms) < turn_ms)
		return 0;
	left = f->h.leaves - f->h.spool.have;
	if (left > f->budget - f->placed)
		left = f->budget - f->placed;
	if (f->placed && (long double)left * (long double)gone <= (long double)turn_ms * (long double)f->placed)
		return 0;
	f->budget = f->placed;
	return 1;
}

int fzn_node_files_fetching_next(fzn_node_files_fetching_t *f, uint64_t now_ms, size_t *peer,
                                 uint32_t *tag, uint8_t *request, size_t cap,
                                 size_t *request_len)
{
	size_t j, k, slot;

	if (!f || !peer || !tag || !request || !request_len || f->phase == 2)
		return 0;
	if (!f->began_ms)
		f->began_ms = now_ms;
	if (f->phase == 0) {
		/* WHO HOLDS IT, WHOLE AND AT THIS SIZE: one question each. */
		for (k = 0; k < f->n_peers; k++)
			if (!f->asked[k]) {
				f->asked[k] = 1;
				if (fzn_msg_have_query_encode(f->root, request, cap, request_len)
				    != FZN_MSG_OK) {
					f->asked[k] = 2;
					continue;
				}
				*peer = k;
				*tag = FZN_NODE_FILES_TAG_HOLDS | (uint32_t)k;
				f->pace_asked_ms[k] = now_ms;
				return 1;
			}
		for (k = 0; k < f->n_peers; k++)
			if (f->asked[k] == 1)
				return 0;
		start_fetching(f);
		if (f->phase != 1)
			return 0;
	}
	if (fzn_spool_complete(&f->h.spool) || !f->live_peers
	    || ++f->steps > (f->h.leaves * 4u) + 1000u) {
		f->phase = 2;
		return 0;
	}
	/* SPANS THAT DID NOT COME: their peers charged, the spans freed. */
	if (fzn_transfer_expire(&f->transfer, now_ms))
		for (slot = 0; slot < FZN_TRANSFER_MAX_ASSIGNS; slot++)
			if (f->out[slot].live && !still_assigned(f, slot)) {
				asked(f, f->out[slot].peer, f->out[slot].range.count);
				charge(f, f->out[slot].peer, 1);
				drop_out(f, slot);
			}
	if (!f->live_peers) {
		f->phase = 2;
		return 0;
	}
	/* ASK, ROUND THE PEERS, WHILE THE WINDOW HAS ROOM AND THE BUDGET IS
	 * LEFT -- starting a peer further on each time, so a window of one
	 * does not always go to the first. */
	if (f->placed < f->budget)
		for (j = 0; j < f->n_peers; j++) {
			fzn_spool_range_t range;
			uint64_t room;

			k = (j + f->turn) % f->n_peers;
			if (!f->alive[k])
				continue;
			/* WHAT ITS PACE LEAVES ROOM FOR, sec 1996: none while what it
			 * has out is its link's share. */
			room = fzn_node_files_pace_room(f, k, f->span[k]);
			if (!room)
				continue;
			/* FROM THE PLAYHEAD, sec 998: the leaves a player needs next
			 * first, the rest after as the plan wraps; 0 when none is set. */
			if (fzn_transfer_next_want(&f->transfer, (uint32_t)k,
			                           fzn_node_files_playhead(f->files, f->root), room,
			                           now_ms + fzn_node_files_span_deadline_ms(), &range)
			    != FZN_TRANSFER_OK)
				break;
			for (slot = 0; slot < FZN_TRANSFER_MAX_ASSIGNS && f->out[slot].live; slot++)
				;
			if (slot == FZN_TRANSFER_MAX_ASSIGNS
			    || fzn_msg_want_encode(f->next_transfer, f->cookies[k], f->root, range.first,
			                           range.count, request, cap, request_len)
			               != FZN_MSG_OK) {
				(void)fzn_transfer_failed(&f->transfer, (uint32_t)k, range.first, range.count);
				continue;
			}
			f->gen = (f->gen + 1u) & 0x007fffffu;
			f->out[slot].live = 1;
			f->out[slot].peer = k;
			f->out[slot].gen = f->gen;
			f->out[slot].transfer = f->next_transfer++;
			f->out[slot].range = range;
			f->out[slot].sent_ms = now_ms;
			f->out[slot].delivered_then = f->pace_delivered[k];
			f->pace_out[k] += range.count;
			f->n_out++;
			f->turn++;
			*peer = k;
			*tag = (f->gen << 8) | (uint32_t)slot;
			return 1;
		}
	/* NOTHING OUT AND NOTHING TO ASK: the budget is spent, or every span
	 * left is held by peers given up on. */
	if (!f->n_out)
		f->phase = 2;
	return 0;
}

size_t fzn_node_files_fetching_peer(const fzn_node_files_fetching_t *f, uint32_t tag)
{
	const size_t at = tag & 0xffu;

	if (!f || f->phase == 2)
		return SIZE_MAX;
	if (tag & FZN_NODE_FILES_TAG_HOLDS)
		return at < f->n_peers ? at : SIZE_MAX;
	return at < FZN_TRANSFER_MAX_ASSIGNS && f->out[at].live && f->out[at].gen == tag >> 8 ? f->out[at].peer
	                                                                                      : SIZE_MAX;
}

void fzn_node_files_fetching_back(fzn_node_files_fetching_t *f, uint32_t tag)
{
	const size_t k = fzn_node_files_fetching_peer(f, tag), slot = tag & 0xffu;

	if (k == SIZE_MAX)
		return;
	if (tag & FZN_NODE_FILES_TAG_HOLDS) {
		if (f->phase == 0 && f->asked[k] == 1)
			f->asked[k] = 0;
		return;
	}
	if (still_assigned(f, slot))
		(void)fzn_transfer_failed(&f->transfer, (uint32_t)k, f->out[slot].range.first, f->out[slot].range.count);
	drop_out(f, slot);
}

void fzn_node_files_fetching_take(fzn_node_files_fetching_t *f, uint32_t tag,
                                  const uint8_t *reply, size_t reply_len, uint64_t now_ms)
{
	size_t k, slot;

	if (!f || f->phase == 2)
		return;
	if (tag & FZN_NODE_FILES_TAG_HOLDS) {
		uint8_t their_root[FZN_BLOB_HASH_LEN];
		fzn_spool_range_t offered[1];
		uint64_t their_leaves = 0;
		size_t n_offered = 0;
		fzn_msg_type_t type;

		k = tag & 0xffu;
		if (f->phase != 0 || k >= f->n_peers || f->asked[k] != 1)
			return;
		f->asked[k] = 2;
		if (!reply) {
			f->last = FZN_NODE_FILES_ERR_NO_ANSWER;
			return;
		}
		if (fzn_msg_peek(reply, reply_len, &type) != FZN_MSG_OK)
			return;
		if (type != FZN_MSG_HAVE
		    || fzn_msg_have_parse(reply, reply_len, their_root, &their_leaves, f->cookies[k],
		                          offered, 1u, &n_offered)
		               != FZN_MSG_OK
		    || memcmp(their_root, f->root, FZN_BLOB_HASH_LEN) != 0
		    || their_leaves != f->h.leaves) {
			f->last = FZN_NODE_FILES_ERR_SHAPE;
			return;
		}
		f->alive[k] = 1;
		f->live_peers++;
		f->holders++;
		/* ITS ROUND TRIP, with nothing of the fetch's out yet, sec 1996. */
		f->pace_base_ms[k] = now_ms > f->pace_asked_ms[k] ? now_ms - f->pace_asked_ms[k] : 1u;
		return;
	}
	slot = tag & 0xffu;
	/* A LATE ANSWER, to a span since given to somebody else. */
	if (f->phase != 1 || slot >= FZN_TRANSFER_MAX_ASSIGNS || !f->out[slot].live
	    || f->out[slot].gen != (tag >> 8))
		return;
	k = f->out[slot].peer;
	if (!still_assigned(f, slot)) {
		drop_out(f, slot);
		return;
	}
	if (!reply) {
		(void)fzn_transfer_failed(&f->transfer, (uint32_t)k, f->out[slot].range.first,
		                          f->out[slot].range.count);
		asked(f, k, f->out[slot].range.count);
		drop_out(f, slot);
		charge(f, k, 1);
		return;
	}
	{
		uint64_t before = f->placed;
		fzn_node_files_err_t got = place_data(f, reply, reply_len, &f->out[slot].range,
		                                      f->out[slot].transfer);

		/* THIS HOST'S DISK REFUSED, sec 1998: no peer is to blame and none
		 * charged, and nothing more is asked that could not be kept either
		 * -- the fetch ends, saying the write's own error. */
		if (got == FZN_NODE_FILES_ERR_STORE) {
			(void)fzn_transfer_failed(&f->transfer, (uint32_t)k, f->out[slot].range.first,
			                          f->out[slot].range.count);
			drop_out(f, slot);
			f->err = FZN_NODE_FILES_ERR_STORE;
			f->phase = 2;
			return;
		}
		if (got == FZN_NODE_FILES_OK) {
			pace_delivered(f, k, slot, f->placed - before, now_ms);
			/* LANDING AGAIN: what stopped it before no longer stands. */
			stopped_clear(f->files, f->root);
			/* THE SPAN ASKED, OR A SMALLER ONE THE REPLY HAD ROOM FOR: the
			 * rest is planned again, the peer not charged. */
			if (f->placed - before == f->out[slot].range.count)
				(void)fzn_transfer_delivered(&f->transfer, (uint32_t)k,
				                             f->out[slot].range.first,
				                             f->out[slot].range.count);
			else
				(void)fzn_transfer_failed(&f->transfer, (uint32_t)k,
				                          f->out[slot].range.first,
				                          f->out[slot].range.count);
			f->failures[k] = 0;
			/* DELIVERED: the span doubles back toward the most a want
			 * asks, sec 839. */
			if (f->span[k] < FZN_NODE_FILES_SPAN)
				f->span[k] = f->span[k] * 2u < FZN_NODE_FILES_SPAN ? f->span[k] * 2u
				                                                  : FZN_NODE_FILES_SPAN;
		} else {
			(void)fzn_transfer_failed(&f->transfer, (uint32_t)k, f->out[slot].range.first,
			                          f->out[slot].range.count);
			f->last = got == FZN_NODE_FILES_ERR_SHAPE ? FZN_NODE_FILES_ERR_NOT_THERE : got;
			charge(f, k, 0);
		}
		drop_out(f, slot);
	}
	/* A CHECKPOINT NOW AND THEN, not each span. */
	if (++f->since_checkpoint >= 64u) {
		f->since_checkpoint = 0;
		if (!checkpoint(f)) {
			f->err = FZN_NODE_FILES_ERR_STORE;
			f->phase = 2;
		}
	}
}

int fzn_node_files_fetching_over(const fzn_node_files_fetching_t *f)
{
	return !f || f->phase == 2;
}

/* THE ASKING'S END: what came written down, and the tree named where it was
 * kept as the leaves landed -- or, `f->again` begun, to be made. Once. */
static void landed(fzn_node_files_fetching_t *f)
{
	char part[FZN_SPOOL_FILE_PATH_MAX], name[FZN_SPOOL_FILE_PATH_MAX];
	uint64_t leaves = f->h.leaves;

	if (f->landed)
		return;
	f->landed = 1;
	if (f->files && f->files->receiving == &f->h.spool)
		f->files->receiving = NULL;
	if (f->opened) {
		if (!checkpoint(f) && f->err == FZN_NODE_FILES_OK)
			f->err = FZN_NODE_FILES_ERR_STORE;
		if (f->err == FZN_NODE_FILES_OK && !fzn_spool_complete(&f->h.spool))
			f->err = f->live_peers ? FZN_NODE_FILES_ERR_ABSENT : f->last;
	} else if (f->busy && f->err == FZN_NODE_FILES_OK) {
		/* STOPPED BEFORE ITS TREE WAS NAMED, and taken up here. */
		if (path_of(f->files, f->root, TREE_LANDING, part))
			f->tree_fd = open(part, O_RDWR | O_CLOEXEC);
	}
	fzn_spool_file_close(&f->h.file);
	if (!f->busy || f->err != FZN_NODE_FILES_OK) {
		if (f->tree_fd >= 0)
			(void)close(f->tree_fd);
		f->tree_fd = -1;
		return;
	}
	if (f->tree_fd >= 0 && tree_folds(f->files, f->tree_fd, f->root, leaves)
	    && path_of(f->files, f->root, TREE_LANDING, part) && path_of(f->files, f->root, ".tree", name)
	    && rename(part, name) == 0) {
		(void)close(f->tree_fd);
		f->tree_fd = -1;
		return;
	}
	landing_drop(f);
	errno = 0;
	f->err = tree_again_begin(f->files, &f->again, f->root, leaves);
	if (f->err == FZN_NODE_FILES_ERR_STORE)
		f->store_errno = errno;
}

int fzn_node_files_fetching_tree(fzn_node_files_fetching_t *f, uint64_t budget)
{
	static held_t h;
	int finished = 0;

	if (!f || f->phase != 2 || budget == 0u)
		return 0;
	landed(f);
	if (!f->again.on)
		return 0;
	if (!open_leaves(f->files, f->root, &h)) {
		tree_again_end(f->files, &f->again, f->root);
		f->err = FZN_NODE_FILES_ERR_ABSENT;
		return 0;
	}
	errno = 0;
	f->err = tree_again_step(f->files, &f->again, &h, f->root, budget, &finished);
	if (f->err == FZN_NODE_FILES_ERR_STORE)
		f->store_errno = errno;
	/* WHAT IS ON THE DISK IS NOT THE BLOB, and nothing says which leaf is
	 * wrong: all are let go, and asked for again. Kept, they were hashed again
	 * at each turn and refused each time, for ever. */
	if (f->err == FZN_NODE_FILES_ERR_UNVERIFIED) {
		f->lost = fzn_spool_forget(&h.spool, 0, h.leaves);
		(void)fzn_spool_file_checkpoint(&h.file, &h.spool);
		f->err = FZN_NODE_FILES_ERR_STORE;
	}
	fzn_spool_file_close(&h.file);
	return f->err == FZN_NODE_FILES_OK && !finished;
}

int fzn_node_files_fetching_tree_progress(const fzn_node_files_fetching_t *f, uint64_t *done, uint64_t *total)
{
	const int on = f && f->again.on;

	*done = on ? f->again.builder.pushed : 0u;
	*total = on ? f->again.leaves : 0u;
	return on;
}

void fzn_node_files_fetching_stop(fzn_node_files_fetching_t *f)
{
	if (!f || !f->files)
		return;
	f->phase = 2;
	if (f->err == FZN_NODE_FILES_OK && f->busy)
		f->err = FZN_NODE_FILES_ERR_ABSENT;
	if (f->again.on)
		tree_again_end(f->files, &f->again, f->root);
}

fzn_node_files_err_t fzn_node_files_fetching_end(fzn_node_files_fetching_t *f, uint64_t *placed,
                                                 size_t *holders)
{
	fzn_node_files_err_t err;

	if (!f)
		return FZN_NODE_FILES_ERR_MALFORMED;
	f->phase = 2;
	while (fzn_node_files_fetching_tree(f, UINT64_MAX))
		;
	err = f->err;
	/* WHY IT STANDS, sec 1998: a disk that refused said in the write's own
	 * words, kept for `get file`; whole, nothing stands in its way. */
	f->stopped_anew = 0;
	if (f->files && err == FZN_NODE_FILES_ERR_STORE) {
		char why[FZN_NODE_FILES_WHY_MAX];

		if (f->store_errno)
			(void)snprintf(why, sizeof(why), "%s: %s", fzn_node_files_err_str(err), strerror(f->store_errno));
		else
			(void)snprintf(why, sizeof(why), "%s", fzn_node_files_err_str(err));
		f->stopped_anew = stopped_set(f->files, f->root, why);
	} else if (f->files && err == FZN_NODE_FILES_OK) {
		stopped_clear(f->files, f->root);
	}
	if (f->busy)
		(void)fzn_node_files_busy(f->files, f->root, 0);
	f->busy = 0;
	f->opened = 0;
	f->phase = 2;
	if (placed)
		*placed = f->placed;
	if (holders)
		*holders = f->holders;
	return err;
}

/* THE BLOCKING FETCH, the steps driven by each peer's `poll`: what every
 * caller of it ran before sec 694, unchanged for them. */
fzn_node_files_err_t fzn_node_files_fetch_many(fzn_node_files_t *files,
                                               const uint8_t root[FZN_BLOB_HASH_LEN],
                                               const fzn_node_files_peer_t *peers, size_t n_peers,
                                               uint64_t (*now_ms)(void), size_t window,
                                               uint64_t budget, uint64_t *placed,
                                               size_t *holders)
{
	static fzn_node_files_fetching_t f;
	static uint8_t reply[FZN_NODE_FILES_REPLY_MAX];
	static struct {
		int live;
		size_t peer;
		uint32_t msg, tag;
		uint64_t sent;
	} pend[FZN_TRANSFER_MAX_ASSIGNS + FZN_NODE_FILES_PEERS_MAX];
	uint8_t request[FZN_MSG_WANT_LEN];
	fzn_node_files_err_t err;
	uint64_t deadline = fzn_node_files_span_deadline_ms(), bound;
	size_t i, k, n_pend = 0, len;
	uint32_t tag, msg;

	if (!files || !root || !peers || !now_ms || !placed || !holders)
		return FZN_NODE_FILES_ERR_MALFORMED;
	*placed = 0;
	*holders = 0;
	err = fzn_node_files_fetching_begin(&f, files, root, n_peers, window, budget);
	if (err != FZN_NODE_FILES_OK || fzn_node_files_fetching_over(&f))
		return fzn_node_files_fetching_end(&f, placed, holders) == FZN_NODE_FILES_OK
		               && err == FZN_NODE_FILES_OK
		               ? FZN_NODE_FILES_OK
		               : err;
	memset(pend, 0, sizeof(pend));
	/* BOUNDED BY THE WORK, as the steps are: every pass sends, takes or
	 * expires something, or the fetch is over. */
	for (bound = 0; bound < 4u * FZN_SPOOL_MAX_LEAVES; bound++) {
		uint64_t now = now_ms();

		while (fzn_node_files_fetching_next(&f, now, &k, &tag, request, sizeof(request), &len)) {
			for (i = 0; i < sizeof(pend) / sizeof(pend[0]) && pend[i].live; i++)
				;
			if (i == sizeof(pend) / sizeof(pend[0]) || !peers[k].send(peers[k].ctx, request, len,
			                                                          &msg)) {
				fzn_node_files_fetching_take(&f, tag, NULL, 0, now);
				continue;
			}
			pend[i].live = 1;
			pend[i].peer = k;
			pend[i].msg = msg;
			pend[i].tag = tag;
			pend[i].sent = now;
			n_pend++;
		}
		if (fzn_node_files_fetching_over(&f) || !n_pend)
			break;
		/* WHAT CAME, from each peer with something out. */
		for (k = 0; k < n_peers; k++) {
			size_t reply_len = 0;
			int any = 0;

			for (i = 0; i < sizeof(pend) / sizeof(pend[0]); i++)
				any |= pend[i].live && pend[i].peer == k;
			if (!any || !peers[k].poll(peers[k].ctx, reply, sizeof(reply), &reply_len, &msg,
			                           n_peers > 1u ? 20u : (unsigned)(deadline / 8u)))
				continue;
			for (i = 0; i < sizeof(pend) / sizeof(pend[0]); i++)
				if (pend[i].live && pend[i].peer == k && pend[i].msg == msg) {
					pend[i].live = 0;
					n_pend--;
					fzn_node_files_fetching_take(&f, pend[i].tag, reply, reply_len, now_ms());
					break;
				}
		}
		/* WHAT DID NOT, past its deadline. */
		now = now_ms();
		for (i = 0; i < sizeof(pend) / sizeof(pend[0]); i++)
			if (pend[i].live && now >= pend[i].sent + deadline) {
				pend[i].live = 0;
				n_pend--;
				fzn_node_files_fetching_take(&f, pend[i].tag, NULL, 0, now);
			}
	}
	return fzn_node_files_fetching_end(&f, placed, holders);
}

/* ONE PEER THAT ANSWERS AS IT IS ASKED: an `ask` made a peer, its reply
 * held for the poll that follows. */
struct asking_peer {
	fzn_node_files_ask_t ask;
	void *ctx;
	uint32_t next;
	int held;
	uint32_t held_msg;
	size_t held_len;
	uint8_t held_reply[FZN_NODE_FILES_REPLY_MAX];
};

static int asking_send(void *ctx, const uint8_t *request, size_t request_len, uint32_t *msg)
{
	struct asking_peer *a = (struct asking_peer *)ctx;

	*msg = ++a->next;
	a->held = a->ask(a->ctx, request, request_len, a->held_reply, sizeof(a->held_reply),
	                 &a->held_len);
	a->held_msg = *msg;
	return 1;
}

static int asking_poll(void *ctx, uint8_t *reply, size_t reply_cap, size_t *reply_len,
                       uint32_t *msg, unsigned timeout_ms)
{
	struct asking_peer *a = (struct asking_peer *)ctx;

	(void)timeout_ms;
	if (!a->held || a->held_len > reply_cap)
		return 0;
	a->held = 0;
	memcpy(reply, a->held_reply, a->held_len);
	*reply_len = a->held_len;
	*msg = a->held_msg;
	return 1;
}

static uint64_t files_clock_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_REALTIME, &ts) != 0 || ts.tv_sec < 0)
		return 0u;
	return ((uint64_t)ts.tv_sec * 1000u) + ((uint64_t)ts.tv_nsec / 1000000u);
}

fzn_node_files_err_t fzn_node_files_fetch(fzn_node_files_t *files,
                                          const uint8_t root[FZN_BLOB_HASH_LEN],
                                          fzn_node_files_ask_t ask, void *ask_ctx,
                                          uint64_t budget, uint64_t *placed)
{
	static struct asking_peer a;
	fzn_node_files_peer_t peer;
	size_t holders = 0;

	if (!ask)
		return FZN_NODE_FILES_ERR_MALFORMED;
	memset(&a, 0, sizeof(a));
	a.ask = ask;
	a.ctx = ask_ctx;
	peer.send = asking_send;
	peer.poll = asking_poll;
	peer.ctx = &a;
	/* A WINDOW OF ONE: an `ask` answers before it returns, and its peer
	 * holds one reply. */
	return fzn_node_files_fetch_many(files, root, &peer, 1u, files_clock_ms, 1u, budget, placed,
	                                 &holders);
}

/* ---- the scrub, sec 492 ------------------------------------------------- */

/* A CHECK AT REST TAKEN A STEP AT A TIME, sec 1708: every leaf hashed and
 * held against the tree, two roots folded -- for a 512 MB file 2.6 s in
 * one call, the node answering nobody, and the scrub reached every file in
 * turn on its own. Between steps only the folding is kept; each step opens
 * the file afresh, so nothing holds the bitmap every read reuses, and a
 * file gone between steps ends its check. What is found wrong is repaired
 * in the last step, as it was. One at a time. */
struct fzn_node_files_verifying {
	uint8_t root[FZN_BLOB_HASH_LEN];
	uint64_t leaves, i, differ;
	fzn_blob_tree_t leaves_tree;
	/* THE TREE'S OWN LEAVES FOLDED AGAIN, sec 2179, each node they make held
	 * beside the one kept: `wrong_nodes` of them differ. */
	fzn_blob_levels_builder_t from_tree;
	uint64_t wrong_nodes;
	/* WHICH LEAVES DIFFER from the tree, a bit each, once one does: what the
	 * repair lets go, with no second pass to find them (sec 2171). */
	uint8_t *differs;
	/* HOW MANY OF THOSE WOULD NOT READ, sec 2222: with one, what was read
	 * folds to nothing. */
	uint64_t unread;
	/* A LEAF'S HASH IN THE TREE WOULD NOT: the tree is made again, where the leaves fold. */
	int tree_unread;
	/* THE TREE MADE AGAIN, in steps too, where it alone is wrong. */
	fzn_node_files_tree_t again;
	/* SOMEBODY ASKED for it, sec 2189: its end is kept for them. */
	int asked;
};

/* WHETHER A READ REFUSED IS THE FAULT OF WHAT IS READ: the medium's, a checksum's, or, with no
 * error at all, a file that ends before it. Any other -- no memory, a handle gone -- says nothing
 * of the leaf. */
static int of_the_leaf(int error)
{
	switch (error) {
	case 0:
	case EIO:
#ifdef ENODATA
	case ENODATA:
#endif
#ifdef EBADMSG
	case EBADMSG:
#endif
#ifdef EUCLEAN
	case EUCLEAN:
#endif
#ifdef EILSEQ
	case EILSEQ:
#endif
#ifdef EREMOTEIO
	case EREMOTEIO:
#endif
		return 1;
	default:
		return 0;
	}
}

/* THE BUILDER'S WRITES, compared with what is kept there instead. */
struct node_compare {
	int fd;
	uint64_t leaves, wrong;
};

static int compare_node(void *ctx, uint64_t offset, const uint8_t *bytes, size_t len)
{
	struct node_compare *c = (struct node_compare *)ctx;
	uint8_t kept[FZN_BLOB_HASH_LEN];

	/* THE LEVEL OF LEAVES is where these came from. */
	if (offset < c->leaves * FZN_BLOB_HASH_LEN)
		return 1;
	errno = 0;
	if (len != sizeof(kept))
		return 0;
	/* A NODE THAT WILL NOT READ is a wrong one, sec 2222. */
	if (!fd_read(&c->fd, offset, kept, len)) {
		c->wrong++;
		return of_the_leaf(errno);
	}
	c->wrong += memcmp(kept, bytes, len) != 0;
	return 1;
}

/* A CHECK ENDED: what it found is told, and a file suspected is no longer, or
 * is given up where nothing was found or it could not be mended. */
static void verify_told(fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN], int found, int tree)
{
	memcpy(files->checked.root, root, FZN_BLOB_HASH_LEN);
	files->checked.tree_mended |= tree;
	if (files->suspect.state != FZN_NODE_FILES_SUSPECT_NONE && memcmp(files->suspect.root, root, FZN_BLOB_HASH_LEN) == 0)
		files->suspect.state = found ? FZN_NODE_FILES_SUSPECT_NONE : FZN_NODE_FILES_SUSPECT_GIVEN_UP;
}

static uint64_t files_mono_ms(void);

static void verifying_free(fzn_node_files_t *files, struct fzn_node_files_verifying *v)
{
	tree_again_end(files, &v->again, v->root);
	free(v->differs);
	fzn_wipe(v, sizeof(*v));
	free(v);
}

/* THE CHECK SET ASIDE AT `at` taken out of the row. */
static struct fzn_node_files_verifying *aside_take(fzn_node_files_t *files, size_t at)
{
	struct fzn_node_files_verifying *v = files->aside[at];

	files->n_aside--;
	memmove(&files->aside[at], &files->aside[at + 1u], (files->n_aside - at) * sizeof(files->aside[0]));
	return v;
}

/* THE CHECK RUNNING ENDED, and the one longest set aside goes on, sec 2189. */
static void verify_end(fzn_node_files_t *files)
{
	if (!files || !files->verifying)
		return;
	verifying_free(files, files->verifying);
	files->verifying = files->n_aside ? aside_take(files, 0) : NULL;
}

/* AN EARLIER END OF `root` FORGOTTEN: what it dropped may be back, or the file is another
 * copy of the same bytes. */
static void ended_forget(fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN])
{
	size_t i;

	for (i = 0; i < files->n_ended; i++)
		if (files->ended[i].on && memcmp(files->ended[i].root, root, FZN_BLOB_HASH_LEN) == 0)
			files->ended[i].on = 0;
}

/* `root`'S CHECK THE ONE RUNNING, for somebody who asked, sec 2189: the running
 * one, one set aside gone on with, or one begun. What ran is set aside where it
 * was: cancelled, two people checking two files each began the other's again at
 * every ask, and neither heard of an end. */
static fzn_node_files_err_t verify_turn(fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN])
{
	struct fzn_node_files_verifying *was = files->verifying, *mine = NULL;
	fzn_node_files_err_t err = FZN_NODE_FILES_OK;
	size_t i;

	if (was && memcmp(was->root, root, FZN_BLOB_HASH_LEN) == 0) {
		/* THE SCRUB'S, begun after the last end kept: that is not this one's. */
		if (!was->asked)
			ended_forget(files, root);
		was->asked = 1;
		return FZN_NODE_FILES_OK;
	}
	/* ROOM TO SET IT ASIDE first, so that nothing is ended for want of it. */
	if (was && files->n_aside == files->aside_room) {
		const size_t room = files->aside_room ? files->aside_room * 2u : 8u;
		struct fzn_node_files_verifying **more = realloc(files->aside, room * sizeof(*more));

		if (!more)
			return FZN_NODE_FILES_ERR_STORE;
		files->aside = more;
		files->aside_room = room;
	}
	for (i = 0; i < files->n_aside && !mine; i++)
		if (memcmp(files->aside[i]->root, root, FZN_BLOB_HASH_LEN) == 0)
			mine = aside_take(files, i);
	files->verifying = mine;
	if (!mine)
		err = fzn_node_files_verify_begin(files, root);
	if (err != FZN_NODE_FILES_OK) {
		files->verifying = was;
		return err;
	}
	files->verifying->asked = 1;
	/* AN EARLIER END IS NOT THIS ONE'S. */
	if (!mine)
		ended_forget(files, root);
	if (was)
		files->aside[files->n_aside++] = was;
	return FZN_NODE_FILES_OK;
}

/* `root` IS GONE FROM HERE: its check, running or set aside, and what was kept of one end
 * with it. Gone on with over another copy of the same bytes, a check let go of the leaves
 * that had been bad in the first. */
static void checks_forget(fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN])
{
	size_t i;

	if (files->verifying && memcmp(files->verifying->root, root, FZN_BLOB_HASH_LEN) == 0)
		verify_end(files);
	for (i = files->n_aside; i-- > 0;)
		if (memcmp(files->aside[i]->root, root, FZN_BLOB_HASH_LEN) == 0)
			verifying_free(files, aside_take(files, i));
	ended_forget(files, root);
}

/* HOW AN ASKED CHECK ENDED, kept, `err` what stopped it or OK: over the same file's, else in
 * one whose minute is over, else beside the others. */
static void ended_keep(fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN], uint64_t dropped,
                       fzn_node_files_err_t err)
{
	const uint64_t now = files_mono_ms();
	size_t i, at = files->n_ended;

	for (i = 0; i < files->n_ended; i++) {
		if (files->ended[i].on && memcmp(files->ended[i].root, root, FZN_BLOB_HASH_LEN) == 0) {
			at = i;
			break;
		}
		if (!files->ended[i].on || now - files->ended[i].at_ms >= FZN_NODE_FILES_ENDED_MS)
			at = i;
	}
	if (at == files->n_ended) {
		struct fzn_node_files_ended *more = realloc(files->ended, (at + 1u) * sizeof(*more));

		if (!more)
			return;
		files->ended = more;
		files->n_ended++;
	}
	memcpy(files->ended[at].root, root, FZN_BLOB_HASH_LEN);
	files->ended[at].on = 1;
	files->ended[at].told = 0;
	files->ended[at].err = (int)err;
	files->ended[at].dropped = dropped;
	files->ended[at].at_ms = now;
}

/* THE END KEPT FOR `root` that an asker at `from` leaves is to have: with an
 * answer behind them, how the check they are in ended; with none, only one
 * nobody was told, as they may be asking for a new one. 1 with `*dropped`, and
 * `*err` where something stopped it. */
static int ended_tell(fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN], uint64_t from,
                      uint64_t *dropped, fzn_node_files_err_t *err)
{
	size_t i;

	for (i = 0; i < files->n_ended; i++) {
		if (!files->ended[i].on || memcmp(files->ended[i].root, root, FZN_BLOB_HASH_LEN) != 0)
			continue;
		if (files_mono_ms() - files->ended[i].at_ms >= FZN_NODE_FILES_ENDED_MS)
			files->ended[i].on = 0;
		if (!files->ended[i].on || (!from && files->ended[i].told))
			return 0;
		files->ended[i].told = 1;
		*dropped = files->ended[i].dropped;
		*err = (fzn_node_files_err_t)files->ended[i].err;
		return 1;
	}
	return 0;
}

void fzn_node_files_verify_cancel(fzn_node_files_t *files) { verify_end(files); }

int fzn_node_files_verify_progress(const fzn_node_files_t *files, uint8_t root[FZN_BLOB_HASH_LEN], uint64_t *done,
                                   uint64_t *total)
{
	const struct fzn_node_files_verifying *v = files ? files->verifying : NULL;

	/* A TREE MADE AGAIN is as many leaves over. */
	*done = v ? v->i + (v->again.on ? v->again.builder.pushed : 0u) : 0u;
	*total = v ? v->leaves * (v->again.on ? 2u : 1u) : 0u;
	if (v && root)
		memcpy(root, v->root, FZN_BLOB_HASH_LEN);
	return v != NULL;
}

fzn_node_files_err_t fzn_node_files_verify_begin(fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN])
{
	static held_t h;
	struct fzn_node_files_verifying *v;
	fzn_node_files_err_t err;

	if (!files || !root)
		return FZN_NODE_FILES_ERR_MALFORMED;
	if (files->verifying || is_busy(files, root))
		return FZN_NODE_FILES_ERR_BUSY;
	err = open_whole(files, root, &h);
	if (err != FZN_NODE_FILES_OK)
		return err;
	fzn_spool_file_close(&h.file);
	v = calloc(1u, sizeof(*v));
	if (!v)
		return FZN_NODE_FILES_ERR_STORE;
	memcpy(v->root, root, sizeof(v->root));
	v->leaves = h.leaves;
	fzn_blob_tree_init(&v->leaves_tree);
	(void)fzn_blob_levels_begin(&v->from_tree, v->leaves);
	files->verifying = v;
	return FZN_NODE_FILES_OK;
}

/* LEAF `i` AS IT IS ON THE DISK, read a second time where the first was refused: 1; 0 for one that
 * would not read either time by a fault of its own, which is not held, whatever the sidecar says
 * -- taken for the disk refusing the check, it stayed held and the file broken for good, with
 * whole copies a fetch away (sec 2222); -1 for a refusal that is not the leaf's. */
static int leaf_at_rest(const held_t *h, uint64_t i, uint8_t *sealed, size_t cap)
{
	unsigned tries;

	for (tries = 0; tries < 2u; tries++) {
		size_t got = 0;
		fzn_spool_err_t err;

		errno = 0;
		err = fzn_spool_read(&h->spool, i, sealed, cap, &got);
		if (err == FZN_SPOOL_OK && got >= sealed_len_of(h, i))
			return 1;
		if ((err != FZN_SPOOL_OK && err != FZN_SPOOL_ERR_BACKEND) || !of_the_leaf(errno))
			return -1;
	}
	return 0;
}

/* THE CHECK RUNNING STOPPED BY `err` before a leaf was looked at, whoever asked for it told
 * so: only an end was kept, and an asker whose check the scrub was on when the disk refused
 * heard that it had begun again. */
static fzn_node_files_err_t verify_stopped(fzn_node_files_t *files, fzn_node_files_err_t err)
{
	if (files->verifying->asked)
		ended_keep(files, files->verifying->root, 0, err);
	verify_end(files);
	return err;
}

fzn_node_files_err_t fzn_node_files_verify_step(fzn_node_files_t *files, uint64_t budget, int *finished,
                                                uint64_t *dropped)
{
	static held_t h;
	uint8_t sealed[FZN_BLOB_SEALED_MAX], leaf[FZN_BLOB_HASH_LEN], kept[FZN_BLOB_HASH_LEN];
	uint8_t folded[FZN_BLOB_HASH_LEN], by_tree[FZN_BLOB_HASH_LEN];
	char tree_path[FZN_SPOOL_FILE_PATH_MAX];
	struct fzn_node_files_verifying *v;
	fzn_blob_levels_io_t io, compare;
	struct node_compare nodes;
	fzn_blob_levels_t levels;
	fzn_node_files_err_t err;
	uint64_t i, spent = 0;
	int tree_fd = -1, tree_ok, leaves_ok, tree_mended = 0;

	if (!files || !finished || !dropped || !files->verifying || budget == 0u)
		return FZN_NODE_FILES_ERR_MALFORMED;
	*finished = 0;
	*dropped = 0;
	v = files->verifying;
	if (is_busy(files, v->root))
		return verify_stopped(files, FZN_NODE_FILES_ERR_BUSY);
	err = open_whole(files, v->root, &h);
	if (err == FZN_NODE_FILES_OK && h.leaves != v->leaves) {
		fzn_spool_file_close(&h.file);
		err = FZN_NODE_FILES_ERR_ABSENT;
	}
	if (err != FZN_NODE_FILES_OK)
		return verify_stopped(files, err);
	if (!tree_open(files, v->root, &tree_fd)) {
		fzn_spool_file_close(&h.file);
		return verify_stopped(files, FZN_NODE_FILES_ERR_ABSENT);
	}
	io.read = fd_read;
	io.write = fd_write;
	io.ctx = &tree_fd;
	levels.hash = files->hash;
	levels.io = &io;
	levels.leaves = h.leaves;

	nodes.fd = tree_fd;
	nodes.leaves = h.leaves;
	nodes.wrong = 0;
	compare.read = NULL;
	compare.write = compare_node;
	compare.ctx = &nodes;

	/* EVERY LEAF HASHED, and the tree's own level 0 beside it: two roots
	 * folded, one from what is on disk and one from what the tree says --
	 * the second making every node over it, each compared with the one kept,
	 * since a proof is made of those and no leaf tells of them (sec 2179). */
	err = FZN_NODE_FILES_OK;
	if (v->again.on) {
		err = tree_again_step(files, &v->again, &h, v->root, budget, finished);
		tree_mended = *finished;
		goto out;
	}
	for (; v->i < h.leaves && spent < budget && err == FZN_NODE_FILES_OK; v->i++, spent++) {
		const int read = leaf_at_rest(&h, v->i, sealed, sizeof(sealed));

		/* ONE THAT WOULD NOT READ is as one that changed, by a hash no leaf has here. */
		memset(leaf, 0, sizeof(leaf));
		v->unread += read == 0;
		errno = 0;
		if (fzn_blob_levels_leaf(&levels, v->i, kept) != FZN_BLOB_OK) {
			if (!of_the_leaf(errno)) {
				err = FZN_NODE_FILES_ERR_STORE;
				break;
			}
			v->tree_unread = 1;
			memset(kept, 0, sizeof(kept));
		}
		/* BOTH FILES REFUSED is the disk's, and nothing is let go for it. */
		if (v->unread && v->tree_unread) {
			err = FZN_NODE_FILES_ERR_STORE;
			break;
		}
		if (read < 0
		    || (read && fzn_blob_leaf_hash(files->hash, sealed, sealed_len_of(&h, v->i), leaf) != FZN_BLOB_OK)
		    || fzn_blob_tree_push(files->hash, &v->leaves_tree, leaf) != FZN_BLOB_OK
		    || fzn_blob_levels_push(files->hash, &v->from_tree, &compare, kept) != FZN_BLOB_OK)
			err = FZN_NODE_FILES_ERR_STORE;
		else if (!read || memcmp(leaf, kept, sizeof(leaf)) != 0) {
			if (!v->differs && !(v->differs = calloc(1u, FZN_SPOOL_BITMAP_LEN(h.leaves)))) {
				err = FZN_NODE_FILES_ERR_STORE;
				break;
			}
			v->differs[v->i >> 3] |= (uint8_t)(1u << (v->i & 7u));
			v->differ++;
		}
	}
	v->wrong_nodes += nodes.wrong;
	if (err != FZN_NODE_FILES_OK || v->i < h.leaves)
		goto out;
	*finished = 1;
	leaves_ok = !v->unread && fzn_blob_tree_root(files->hash, &v->leaves_tree, folded) == FZN_BLOB_OK
	            && memcmp(folded, v->root, FZN_BLOB_HASH_LEN) == 0;
	tree_ok = !v->tree_unread && fzn_blob_levels_root(files->hash, &v->from_tree, by_tree) == FZN_BLOB_OK
	          && memcmp(by_tree, v->root, FZN_BLOB_HASH_LEN) == 0;
	if (leaves_ok && !v->tree_unread && v->differ == 0u && v->wrong_nodes == 0u)
		goto out;
	if (leaves_ok) {
		/* ONLY THE TREE IS WRONG: made again from leaves that fold. */
		err = tree_again_begin(files, &v->again, v->root, h.leaves);
		if (err != FZN_NODE_FILES_OK)
			goto out;
		err = tree_again_step(files, &v->again, &h, v->root, budget - spent, finished);
		tree_mended = *finished;
		goto out;
	}
	if (tree_ok) {
		/* THE TREE STANDS: exactly the leaves that differ from it go. */
		for (i = 0; i < h.leaves; i++)
			if (v->differs[i >> 3] & (1u << (i & 7u)))
				*dropped += fzn_spool_forget(&h.spool, i, 1u);
		/* AND A NODE OVER THEM WRONG: the tree goes too, and is made from the
		 * leaves once those let go are here again. Kept, the fetch would
		 * carry it on, and fold no more of it than its top. */
		if (v->wrong_nodes != 0u && (!path_of(files, v->root, ".tree", tree_path) || remove(tree_path) != 0))
			err = FZN_NODE_FILES_ERR_STORE;
	} else {
		/* NEITHER FOLDS: nothing on disk can say which leaf is right, so
		 * every leaf goes, and the tree with them. */
		*dropped = fzn_spool_forget(&h.spool, 0, h.leaves);
		if (!path_of(files, v->root, ".tree", tree_path) || remove(tree_path) != 0)
			err = FZN_NODE_FILES_ERR_STORE;
	}
	whole_doubted(files, v->root);
	if (fzn_spool_file_checkpoint(&h.file, &h.spool) != FZN_SPOOL_OK)
		err = FZN_NODE_FILES_ERR_STORE;
out:
	if (tree_fd >= 0)
		(void)close(tree_fd);
	fzn_spool_file_close(&h.file);
	if (*finished || err != FZN_NODE_FILES_OK) {
		verify_told(files, v->root, err == FZN_NODE_FILES_OK && (tree_mended || *dropped != 0u),
		            err == FZN_NODE_FILES_OK && tree_mended);
		if (err == FZN_NODE_FILES_OK)
			files->checked.unread += v->unread;
		if (v->asked)
			ended_keep(files, v->root, *dropped, err);
		verify_end(files);
	}
	return err;
}

/* THE WHOLE CHECK IN ONE CALL, its steps without a budget. One already
 * running a step at a time is not waited for: BUSY. */
fzn_node_files_err_t fzn_node_files_verify(fzn_node_files_t *files,
                                           const uint8_t root[FZN_BLOB_HASH_LEN],
                                           uint64_t *dropped)
{
	fzn_node_files_err_t err;
	int finished = 0;

	if (!files || !root || !dropped)
		return FZN_NODE_FILES_ERR_MALFORMED;
	*dropped = 0;
	err = fzn_node_files_verify_begin(files, root);
	while (err == FZN_NODE_FILES_OK && !finished)
		err = fzn_node_files_verify_step(files, UINT64_MAX, &finished, dropped);
	return err;
}

fzn_node_files_err_t fzn_node_files_scrub_step(fzn_node_files_t *files, int *checked,
                                               uint64_t *dropped)
{
	return fzn_node_files_scrub_slice(files, UINT64_MAX, checked, dropped);
}

fzn_node_files_err_t fzn_node_files_scrub_slice(fzn_node_files_t *files, uint64_t budget, int *checked,
                                                uint64_t *dropped)
{
	const uint8_t(*roots)[FZN_BLOB_HASH_LEN] = NULL;
	fzn_node_files_err_t err;
	size_t count = 0, i, lo, hi;
	int finished = 0;

	if (!files || !checked || !dropped || budget == 0u)
		return FZN_NODE_FILES_ERR_MALFORMED;
	*checked = 0;
	*dropped = 0;
	/* A CHECK RUNNING, the scrub's or a person's, goes on (sec 1708). */
	if (files->verifying) {
		err = fzn_node_files_verify_step(files, budget, &finished, dropped);
		if (err == FZN_NODE_FILES_ERR_BUSY || err == FZN_NODE_FILES_ERR_ABSENT)
			return FZN_NODE_FILES_OK;
		*checked = finished;
		return err;
	}
	if (!held_roots(files, &roots, &count))
		return FZN_NODE_FILES_ERR_STORE;
	if (count == 0u)
		return FZN_NODE_FILES_OK;
	/* ONE WHOSE PROOF DID NOT HOLD, out of its turn, sec 2179; the turn goes
	 * on after it from where it was. */
	if (files->suspect.state == FZN_NODE_FILES_SUSPECT_WAITING) {
		err = fzn_node_files_verify_begin(files, files->suspect.root);
		if (err == FZN_NODE_FILES_OK)
			err = fzn_node_files_verify_step(files, budget, &finished, dropped);
		else if (err != FZN_NODE_FILES_ERR_BUSY)
			files->suspect.state = FZN_NODE_FILES_SUSPECT_NONE; /* not held whole any more */
		*checked = err == FZN_NODE_FILES_OK && finished;
		return err == FZN_NODE_FILES_ERR_BUSY || err == FZN_NODE_FILES_ERR_ABSENT ? FZN_NODE_FILES_OK : err;
	}
	/* THE NEXT AFTER THE LAST, wrapping: the list is in order of root, so
	 * found by halves, every file in its turn however many there are. */
	for (lo = 0, hi = count; lo < hi;) {
		size_t mid = lo + (hi - lo) / 2u;

		if (memcmp(roots[mid], files->scrub_after, FZN_BLOB_HASH_LEN) <= 0)
			lo = mid + 1u;
		else
			hi = mid;
	}
	i = lo;
	if (i == count)
		i = 0;
	memcpy(files->scrub_after, roots[i], FZN_BLOB_HASH_LEN);
	err = fzn_node_files_verify_begin(files, roots[i]);
	if (err == FZN_NODE_FILES_OK)
		err = fzn_node_files_verify_step(files, budget, &finished, dropped);
	if (err == FZN_NODE_FILES_ERR_BUSY)
		return FZN_NODE_FILES_OK;
	if (err == FZN_NODE_FILES_OK)
		*checked = finished;
	return err;
}

/* ---- tiers, sec 493 ----------------------------------------------------- */

const uint8_t FZN_NODE_FILES_EVERY_CONTACT[FZN_PUBKEY_LEN] = {
	0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu,
	0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu,
	0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu, 0xffu
};

#define SHARE_BODY (FZN_BLOB_HASH_LEN + FZN_PUBKEY_LEN + 8u)
#define SHARE_BLOB ((size_t)FZN_PERSIST_HEAD_LEN + SHARE_BODY)

/* A row's key: the hash of a label, the root and the grantee, so one share
 * is one row and a row copied under another key reads as nobody's. */
static int share_key(const fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN],
                     const uint8_t grantee[FZN_PUBKEY_LEN], uint8_t key[FZN_PUBKEY_LEN])
{
	static const char LABEL[] = "fuzznet-file-share-v1";
	uint8_t in[sizeof(LABEL) - 1u + FZN_BLOB_HASH_LEN + FZN_PUBKEY_LEN];

	memcpy(in, LABEL, sizeof(LABEL) - 1u);
	memcpy(in + sizeof(LABEL) - 1u, root, FZN_BLOB_HASH_LEN);
	memcpy(in + sizeof(LABEL) - 1u + FZN_BLOB_HASH_LEN, grantee, FZN_PUBKEY_LEN);
	return files->hash->hash(files->hash->ctx, key, FZN_PUBKEY_LEN, in, sizeof(in));
}

/* Row `key`'s root and grantee, refused when it is not filed under its own
 * key. */
static int share_read(const fzn_node_files_t *files, const uint8_t key[FZN_PUBKEY_LEN],
                      uint8_t root[FZN_BLOB_HASH_LEN], uint8_t grantee[FZN_PUBKEY_LEN])
{
	uint8_t blob[SHARE_BLOB], again[FZN_PUBKEY_LEN];
	size_t len = 0;
	situ_msg_t m;
	situ_view_t b;

	/* THE BODY READ THROUGH ITS VIEW, sec 1398. */
	if (!files->store->load(files->store->ctx, FZN_PERSIST_FILE_SHARE, key, blob, sizeof(blob),
	                        &len)
	    || fzn_persist_head_check(blob, len, SHARE_BODY, FZN_PERSIST_BLOB_FILE_SHARE)
	               != FZN_PERSIST_OK)
		return 0;
	situ_msg_init(&m, blob, (uint32_t)len);
	if (fzn_persist_wire_fzn_persist_file_share_body_view(&m, FZN_PERSIST_HEAD_LEN, &b) != SITU_OK)
		return 0;
	memcpy(root, fzn_persist_wire_fzn_persist_file_share_body_root_ptr(b), FZN_BLOB_HASH_LEN);
	memcpy(grantee, fzn_persist_wire_fzn_persist_file_share_body_grantee_ptr(b), FZN_PUBKEY_LEN);
	return share_key(files, root, grantee, again) && memcmp(again, key, FZN_PUBKEY_LEN) == 0;
}

int fzn_node_files_share_read(const fzn_node_files_t *files, const uint8_t row[FZN_PUBKEY_LEN],
                              uint8_t root[FZN_BLOB_HASH_LEN], uint8_t grantee[FZN_PUBKEY_LEN])
{
	return files && files->store && row && root && grantee && share_read(files, row, root, grantee);
}

/* ---- the shares by root, sec 954 ------------------------------------------ */

struct share_row {
	uint8_t root[FZN_BLOB_HASH_LEN];
	uint8_t grantee[FZN_PUBKEY_LEN];
	size_t next; /* the row before it of its root, or SIZE_MAX */
};

struct fzn_node_files_shares {
	int built;
	struct share_row *rows;
	size_t n, cap;
	size_t *heads; /* by root: its newest row + 1, 0 empty */
	size_t slots;  /* a power of two, at least twice the rows */
};

uint64_t fzn_node_files_playhead(const fzn_node_files_t *files,
                                 const uint8_t root[FZN_BLOB_HASH_LEN])
{
	size_t i;

	if (!files || !root)
		return 0;
	for (i = 0; i < files->n_playheads; i++)
		if (memcmp(files->playheads[i].root, root, FZN_BLOB_HASH_LEN) == 0)
			return files->playheads[i].leaf;
	return 0;
}

fzn_node_files_err_t fzn_node_files_play(fzn_node_files_t *files,
                                         const uint8_t root[FZN_BLOB_HASH_LEN], uint64_t offset,
                                         uint64_t length)
{
	size_t i;

	if (!files || !root || length == 0u || offset >= length)
		return FZN_NODE_FILES_ERR_MALFORMED;
	for (i = 0; i < files->n_playheads; i++)
		if (memcmp(files->playheads[i].root, root, FZN_BLOB_HASH_LEN) == 0)
			break;
	if (i == files->n_playheads) {
		if (files->n_playheads == files->playheads_room) {
			size_t room = files->playheads_room ? files->playheads_room * 2u : 8u;
			struct fzn_node_files_playhead *more =
			        realloc(files->playheads, room * sizeof(*more));

			if (!more)
				return FZN_NODE_FILES_ERR_MALFORMED;
			files->playheads = more;
			files->playheads_room = room;
		}
		memcpy(files->playheads[i].root, root, FZN_BLOB_HASH_LEN);
		files->n_playheads++;
	}
	files->playheads[i].leaf = offset / FZN_BLOB_LEAF_SIZE;
	return FZN_NODE_FILES_OK;
}

void fzn_node_files_release(fzn_node_files_t *files)
{
	int lane;

	for (lane = 0; lane < FZN_NODE_FILES_PUT_LANES; lane++)
		put_end(files, (fzn_node_files_put_lane_t)lane, 0);
	if (!files)
		return;
	while (files->verifying)
		verify_end(files);
	free(files->aside);
	files->aside = NULL;
	files->n_aside = files->aside_room = 0;
	free(files->ended);
	files->ended = NULL;
	files->n_ended = 0;
	free(files->playheads);
	files->playheads = NULL;
	files->n_playheads = files->playheads_room = 0;
	if (files->roots) {
		free(files->roots->roots);
		free(files->roots->wanted);
		free(files->roots->wanted_before);
		free(files->roots->whole);
		free(files->roots->before);
		free(files->roots);
		files->roots = NULL;
	}
	if (!files->shares)
		return;
	free(files->shares->rows);
	free(files->shares->heads);
	free(files->shares);
	files->shares = NULL;
}

static size_t head_slot(const struct fzn_node_files_shares *x, const uint8_t root[FZN_BLOB_HASH_LEN])
{
	uint64_t h = 14695981039346656037ull;
	size_t i, at;

	for (i = 0; i < FZN_BLOB_HASH_LEN; i++) {
		h ^= root[i];
		h *= 1099511628211ull;
	}
	at = (size_t)h & (x->slots - 1u);
	while (x->heads[at] && memcmp(x->rows[x->heads[at] - 1u].root, root, FZN_BLOB_HASH_LEN) != 0)
		at = (at + 1u) & (x->slots - 1u);
	return at;
}

/* ONE ROW MORE into the index: 0 when memory ran out, and then the index
 * is let go, to be read again. */
static int index_add(struct fzn_node_files_shares *x, const uint8_t root[FZN_BLOB_HASH_LEN],
                     const uint8_t grantee[FZN_PUBKEY_LEN])
{
	size_t at, i;

	if (x->n == x->cap) {
		size_t cap = x->cap ? x->cap * 2u : 64u;
		struct share_row *more = realloc(x->rows, cap * sizeof(*more));

		if (!more)
			return 0;
		x->rows = more;
		x->cap = cap;
	}
	if (2u * (x->n + 1u) > x->slots) {
		size_t slots = x->slots ? x->slots * 2u : 128u;
		size_t *heads = calloc(slots, sizeof(*heads));

		if (!heads)
			return 0;
		free(x->heads);
		x->heads = heads;
		x->slots = slots;
		/* EACH ROOT'S NEWEST heads its chain, as when it was added. */
		for (i = 0; i < x->n; i++)
			x->heads[head_slot(x, x->rows[i].root)] = i + 1u;
	}
	memcpy(x->rows[x->n].root, root, FZN_BLOB_HASH_LEN);
	memcpy(x->rows[x->n].grantee, grantee, FZN_PUBKEY_LEN);
	at = head_slot(x, root);
	x->rows[x->n].next = x->heads[at] ? x->heads[at] - 1u : SIZE_MAX;
	x->heads[at] = x->n + 1u;
	x->n++;
	return 1;
}

/* A ROW TAKEN BACK: the index is read again at its next use, as a row goes
 * seldom -- a share stopped, a file deleted, a group forgotten. */
static void index_forget(const fzn_node_files_t *files)
{
	if (files->shares) {
		files->shares->built = 0;
		files->shares->n = 0;
		if (files->shares->heads)
			memset(files->shares->heads, 0, files->shares->slots * sizeof(*files->shares->heads));
	}
}

/* THE INDEX, read from the store's rows when it is not held: NULL when the
 * store could not be listed or memory ran out. */
static struct fzn_node_files_shares *shares_index(const fzn_node_files_t *files)
{
	struct fzn_node_files_shares *x = files->shares;
	uint8_t *keys = NULL, r[FZN_BLOB_HASH_LEN], g[FZN_PUBKEY_LEN];
	size_t max = 256u, n = 0, i;

	if (!files->store || !files->store->load || !files->store->list)
		return NULL;
	if (!x) {
		x = calloc(1u, sizeof(*x));
		if (!x)
			return NULL;
		/* KEPT FROM A CONST CALLER as a cache is: what it holds is read
		 * from the store, which says the same either way. */
		((fzn_node_files_t *)files)->shares = x;
	}
	if (x->built)
		return x;
	/* AS MANY AS ARE HELD: a list holding more than it was asked for fails. */
	for (;;) {
		uint8_t *more = realloc(keys, max * FZN_PUBKEY_LEN);

		if (!more) {
			free(keys);
			return NULL;
		}
		keys = more;
		if (files->store->list(files->store->ctx, FZN_PERSIST_FILE_SHARE, keys, max, &n))
			break;
		if (max > ((size_t)1 << 24)) {
			free(keys);
			return NULL;
		}
		max *= 2u;
	}
	x->n = 0;
	if (x->heads)
		memset(x->heads, 0, x->slots * sizeof(*x->heads));
	for (i = 0; i < n; i++)
		if (share_read(files, keys + i * FZN_PUBKEY_LEN, r, g) && !index_add(x, r, g)) {
			free(keys);
			index_forget(files);
			return NULL;
		}
	free(keys);
	x->built = 1;
	return x;
}

/* WHETHER (root, grantee) IS A ROW, read by its key alone. */
static int row_held(const fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN],
                    const uint8_t grantee[FZN_PUBKEY_LEN])
{
	uint8_t key[FZN_PUBKEY_LEN], r[FZN_BLOB_HASH_LEN], g[FZN_PUBKEY_LEN];

	return files->store && files->store->load && share_key(files, root, grantee, key)
	       && share_read(files, key, r, g);
}

/* A ROW WRITTEN, its body by the generated builder, sec 1398. */
static int share_save(const fzn_node_files_t *files, const uint8_t key[FZN_PUBKEY_LEN], const uint8_t root[FZN_BLOB_HASH_LEN],
                      const uint8_t grantee[FZN_PUBKEY_LEN], uint64_t at_ms)
{
	uint8_t blob[SHARE_BLOB];
	uint32_t wrote = 0;

	return fzn_persist_head_write(blob, sizeof(blob), SHARE_BODY, FZN_PERSIST_BLOB_FILE_SHARE) == FZN_PERSIST_OK
	       && fzn_persist_wire_fzn_persist_file_share_body_build(blob + FZN_PERSIST_HEAD_LEN, SHARE_BODY, root, grantee, at_ms,
	                                                             &wrote)
	                  == SITU_OK
	       && files->store->save(files->store->ctx, FZN_PERSIST_FILE_SHARE, key, blob, sizeof(blob));
}

int fzn_node_files_share_made(const fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN],
                              const uint8_t grantee[FZN_PUBKEY_LEN], uint64_t *at_ms)
{
	uint8_t key[FZN_PUBKEY_LEN], blob[SHARE_BLOB];
	size_t len = 0;
	situ_msg_t m;
	situ_view_t b;

	if (!files || !root || !grantee || !at_ms || !files->store || !files->store->load || !share_key(files, root, grantee, key)
	    || !files->store->load(files->store->ctx, FZN_PERSIST_FILE_SHARE, key, blob, sizeof(blob), &len)
	    || fzn_persist_head_check(blob, len, SHARE_BODY, FZN_PERSIST_BLOB_FILE_SHARE) != FZN_PERSIST_OK)
		return 0;
	situ_msg_init(&m, blob, (uint32_t)len);
	if (fzn_persist_wire_fzn_persist_file_share_body_view(&m, FZN_PERSIST_HEAD_LEN, &b) != SITU_OK)
		return 0;
	*at_ms = fzn_persist_wire_fzn_persist_file_share_body_shared_at_ms_get(b);
	return 1;
}

int fzn_node_files_share_since(const fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN],
                               const uint8_t grantee[FZN_PUBKEY_LEN], uint64_t at_ms)
{
	uint8_t key[FZN_PUBKEY_LEN];
	uint64_t held = 0;

	if (!fzn_node_files_share_made(files, root, grantee, &held))
		return 0;
	return held <= at_ms || (files->store->save && share_key(files, root, grantee, key) && share_save(files, key, root, grantee, at_ms));
}

fzn_node_files_err_t fzn_node_files_share(fzn_node_files_t *files,
                                          const uint8_t root[FZN_BLOB_HASH_LEN],
                                          const uint8_t grantee[FZN_PUBKEY_LEN], int add,
                                          uint64_t now_ms)
{
	uint8_t key[FZN_PUBKEY_LEN], r[FZN_BLOB_HASH_LEN], g[FZN_PUBKEY_LEN];
	uint64_t length = 0;
	struct fzn_node_files_shares *x;

	if (!files || !root || !grantee || !files->store || !files->store->save
	    || !files->store->load || !share_key(files, root, grantee, key))
		return FZN_NODE_FILES_ERR_MALFORMED;
	if (!add) {
		if (!files->store->remove)
			return FZN_NODE_FILES_ERR_MALFORMED;
		if (!share_read(files, key, r, g))
			return FZN_NODE_FILES_ERR_ABSENT;
		index_forget(files);
		return files->store->remove(files->store->ctx, FZN_PERSIST_FILE_SHARE, key)
		               ? FZN_NODE_FILES_OK
		               : FZN_NODE_FILES_ERR_STORE;
	}
	/* A FILE HELD HERE, so a typo is refused rather than shared and
	 * served nothing. */
	if (fzn_node_files_held(files, root, &length) != FZN_NODE_FILES_OK)
		return FZN_NODE_FILES_ERR_ABSENT;
	/* SHARED AGAIN KEEPS THE ROW AND ITS TIME: one row read, not all. */
	if (share_read(files, key, r, g))
		return FZN_NODE_FILES_OK;
	x = shares_index(files);
	if (!x)
		return FZN_NODE_FILES_ERR_STORE;
#ifdef FZN_NODE_FILES_SHARES_MAX
	/* FULL, said as full, sec 846: a `small` build's bound, sec 922. */
	if (x->n >= FZN_NODE_FILES_SHARES_MAX)
		return FZN_NODE_FILES_ERR_FULL;
#endif
	if (!share_save(files, key, root, grantee, now_ms))
		return FZN_NODE_FILES_ERR_STORE;
	if (!index_add(x, root, grantee))
		index_forget(files);
	return FZN_NODE_FILES_OK;
}

fzn_node_files_err_t fzn_node_files_shares_of(const fzn_node_files_t *files,
                                              const uint8_t root[FZN_BLOB_HASH_LEN],
                                              uint8_t (*grantees)[FZN_PUBKEY_LEN], size_t cap,
                                              size_t *count)
{
	struct fzn_node_files_shares *x;
	size_t at, i;

	if (!files || !root || (cap && !grantees) || !count)
		return FZN_NODE_FILES_ERR_MALFORMED;
	*count = 0;
	if (!files->store)
		return FZN_NODE_FILES_ERR_MALFORMED;
	x = shares_index(files);
	if (!x)
		return FZN_NODE_FILES_ERR_STORE;
	if (!x->slots)
		return FZN_NODE_FILES_OK;
	at = head_slot(x, root);
	for (i = x->heads[at] ? x->heads[at] - 1u : SIZE_MAX; i != SIZE_MAX; i = x->rows[i].next) {
		if (*count < cap)
			memcpy(grantees[*count], x->rows[i].grantee, FZN_PUBKEY_LEN);
		(*count)++;
	}
	return FZN_NODE_FILES_OK;
}

/* WHETHER A SHARE TO GROUP `id` REACHES `sender`, sec 905: always while the group
 * backfills; otherwise a member gets what was granted after it joined, as a
 * line and a note share do. A row or a group that will not read reaches nobody. */
static int group_reaches(const fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN],
                         const uint8_t id[FZN_PUBKEY_LEN], const uint8_t sender[FZN_PUBKEY_LEN])
{
	static fzn_group_t *held_room; /* 7 MiB, allocated at first use (sec 1826) */
	fzn_group_t *const held = group_room(&held_room);
	uint64_t made = 0;

	if (!held)
		return 0;

	if (fzn_group_log_get(files->store, id, held) != FZN_GROUP_LOG_OK)
		return 0;
	if (held->backfill)
		return 1;
	return fzn_node_files_share_made(files, root, id, &made)
	       && made >= fzn_node_group_joined_ms(files->store, files->hash, id, held, sender);
}

/* THE ROWS THAT COULD LET `sender` HAVE `root`, each read by its key: the
 * file public, shared with it, or with a group it is in -- not every row. */
int fzn_node_files_shared_with(const fzn_node_files_t *files,
                               const uint8_t root[FZN_BLOB_HASH_LEN],
                               const uint8_t sender[FZN_PUBKEY_LEN])
{
	static fzn_group_held_t in;
	size_t j;

	if (!files || !root || !sender)
		return 0;
	/* AN ATTACHMENT A SHARE REACHES, sec 1000: a file in a shared folder is
	 * the folder's, served to whom the folder is. */
	if (files->also_shared && files->also_shared(files->also_shared_ctx, root, sender))
		return 1;
	if (!files->store)
		return 0;
	/* A CONTACT'S, sec 2289, while whoever asks is one: a member of a common group asks here
	 * too, who was removed, or never was a contact. */
	if ((!files->stands || files->stands(sender))
	    && (row_held(files, root, FZN_NODE_FILES_EVERY_CONTACT) || row_held(files, root, sender)))
		return 1;
	/* AND EVERY GROUP IT IS IN, read now, at the request. */
	if (fzn_node_group_ids_shared(files->store, files->self ? files->self() : NULL, sender, &in) != FZN_CONTACT_OK)
		return 0;
	for (j = 0; j < in.n; j++)
		if (row_held(files, root, in.ids[j]) && group_reaches(files, root, in.ids[j], sender))
			return 1;
	return 0;
}

/* Every row whose root or grantee is `match`, the one `by_root` names. */
static fzn_node_files_err_t forget_rows(fzn_node_files_t *files, const uint8_t *match,
                                        int by_root, size_t *removed)
{
	struct fzn_node_files_shares *x;
	uint8_t key[FZN_PUBKEY_LEN];
	size_t i;
	fzn_node_files_err_t err = FZN_NODE_FILES_OK;

	*removed = 0;
	if (!files->store)
		return FZN_NODE_FILES_OK;
	x = shares_index(files);
	if (!x || !files->store->remove)
		return FZN_NODE_FILES_ERR_STORE;
	for (i = 0; i < x->n; i++) {
		if (memcmp(by_root ? x->rows[i].root : x->rows[i].grantee, match, FZN_PUBKEY_LEN) != 0)
			continue;
		if (!share_key(files, x->rows[i].root, x->rows[i].grantee, key)
		    || !files->store->remove(files->store->ctx, FZN_PERSIST_FILE_SHARE, key)) {
			err = FZN_NODE_FILES_ERR_STORE;
			break;
		}
		(*removed)++;
	}
	if (*removed || err != FZN_NODE_FILES_OK)
		index_forget(files);
	return err;
}

fzn_node_files_err_t fzn_node_files_forget(fzn_node_files_t *files,
                                           const uint8_t grantee[FZN_PUBKEY_LEN],
                                           size_t *removed)
{
	if (!files || !grantee || !removed)
		return FZN_NODE_FILES_ERR_MALFORMED;
	return forget_rows(files, grantee, 0, removed);
}

size_t fzn_node_files_answer_shared(fzn_node_files_t *files, const uint8_t *sender,
                                    const uint8_t *request, size_t request_len,
                                    uint8_t *reply, size_t reply_cap)
{
	uint8_t root[FZN_BLOB_HASH_LEN], cookie[FZN_MSG_COOKIE_LEN];
	uint64_t first = 0, count = 0;
	uint32_t transfer = 0;
	fzn_msg_type_t type;

	if (!files || !sender || !request || fzn_msg_peek(request, request_len, &type) != FZN_MSG_OK)
		return 0;
	if (type == FZN_MSG_HAVE_QUERY) {
		if (fzn_msg_have_query_parse(request, request_len, root) != FZN_MSG_OK)
			return 0;
	} else if (type == FZN_MSG_WANT) {
		if (fzn_msg_want_parse(request, request_len, &transfer, cookie, root, &first, &count)
		    != FZN_MSG_OK)
			return 0;
	} else {
		return 0;
	}
	if (!fzn_node_files_shared_with(files, root, sender))
		return 0;
	return fzn_node_files_answer(files, request, request_len, reply, reply_cap);
}

/* ---- what the clients ask, sec 495 -------------------------------------- */

/* The blob `root` opened as far as it is here, whole or not: its length, and
 * its sidecar's bitmap when it has one. 0 when it has no length. */
static int open_any(const fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN],
                    held_t *h, int *opened)
{
	char path[FZN_SPOOL_FILE_PATH_MAX], len_path[FZN_SPOOL_FILE_PATH_MAX];
	const fzn_spool_ops_t *ops;
	uint64_t leaves = 0;
	int running;

	memset(h, 0, sizeof(*h));
	h->file.fd = -1;
	*opened = 0;
	if (!path_of(files, root, "", path) || !path_of(files, root, ".len", len_path)
	    || !read_length(len_path, &h->length) || h->length == 0u
	    || h->length > FZN_NODE_FILE_MAX
	    || fzn_blob_geometry(h->length, &h->leaves, &h->last) != FZN_BLOB_OK)
		return 0;
	running = files->receiving && files->receiving->leaves == h->leaves
	          && files->receiving->present_len >= FZN_SPOOL_BITMAP_LEN(h->leaves)
	          && memcmp(files->receiving->root, root, FZN_BLOB_HASH_LEN) == 0;
	/* NO SIDECAR YET: wanted and not begun, nothing here -- unless its
	 * fetch is running and has placed leaves its first turn has not yet
	 * checkpointed (sec 1601). */
	if (!running
	    && (fzn_spool_file_leaves(path, root, &leaves) != FZN_SPOOL_OK || leaves != h->leaves))
		return 1;
	leaves = h->leaves;
	ops = fzn_spool_file_reopen(&h->file, path);
	if (!ops)
		return 1;
	(void)fzn_spool_file_resume(&h->file, root, leaves, present, FZN_SPOOL_BITMAP_LEN(leaves));
	/* THE RUNNING FETCH'S LEAVES BESIDE THE SIDECAR'S, sec 1601: placed in
	 * the file already (the page cache serves them to this reader before
	 * the turn's fsync), and only the bitmap saying so waits for the turn's
	 * end. A leaf the sidecar holds the fetch holds too, having resumed
	 * from it, so this only adds. */
	if (running) {
		size_t b;

		for (b = 0; b < FZN_SPOOL_BITMAP_LEN(leaves); b++)
			present[b] |= files->receiving->present[b];
	}
	if (fzn_spool_open(&h->spool, root, leaves, present, FZN_SPOOL_BITMAP_LEN(leaves), ops)
	    != FZN_SPOOL_OK) {
		fzn_spool_file_close(&h->file);
		return 1;
	}
	*opened = 1;
	return 1;
}

fzn_node_files_err_t fzn_node_files_status(const fzn_node_files_t *files,
                                           const uint8_t root[FZN_BLOB_HASH_LEN],
                                           fzn_node_file_status_t *status)
{
	static held_t h;
	uint64_t length = 0;
	int opened = 0;

	if (!files || !root || !status)
		return FZN_NODE_FILES_ERR_MALFORMED;
	memset(status, 0, sizeof(*status));
	if (!open_any(files, root, &h, &opened))
		return FZN_NODE_FILES_ERR_ABSENT;
	status->length = h.length;
	status->total = h.leaves;
	status->held = opened ? h.spool.have : 0u;
	if (opened)
		fzn_spool_file_close(&h.file);
	status->whole = fzn_node_files_held(files, root, &length) == FZN_NODE_FILES_OK;
	status->wanted = !status->whole;
	status->busy = is_busy(files, root);
	{
		const char *why = status->whole ? NULL : fzn_node_files_stopped(files, root);

		(void)snprintf(status->why, sizeof(status->why), "%s", why ? why : "");
	}
	if (files->store
	    && fzn_node_files_shares_of(files, root, NULL, 0u, &status->shares) == FZN_NODE_FILES_OK
	    && row_held(files, root, FZN_NODE_FILES_EVERY_CONTACT)) {
		status->public_ = 1;
		status->shares--;
	}
	return FZN_NODE_FILES_OK;
}

/* AN EXPORT, WHOLE OR A RANGE, A STEP AT A TIME, sec 2171: its file made
 * and its leaves looked for at begin, then `budget` leaves opened and
 * written a step. Each step opens the blob afresh, as a check's does (sec
 * 1708), so nothing holds the bitmap every read reuses, and a file removed
 * between two steps ends its export. */
fzn_node_files_err_t fzn_node_files_read_into(const fzn_node_files_t *files, const fzn_node_file_ref_t *ref,
                                              uint64_t offset, size_t len, uint8_t *out)
{
	static held_t h;
	uint8_t sealed[FZN_BLOB_SEALED_MAX], plain[FZN_BLOB_LEAF_SIZE];
	fzn_node_files_err_t err = FZN_NODE_FILES_OK;
	size_t done = 0;
	int opened = 0;

	if (!files || !ref || !out || len == 0u)
		return FZN_NODE_FILES_ERR_MALFORMED;
	if (!open_any(files, ref->root, &h, &opened) || !opened)
		return FZN_NODE_FILES_ERR_ABSENT;
	if (h.length != ref->length)
		err = FZN_NODE_FILES_ERR_ABSENT;
	else if (offset >= h.length || len > h.length - offset)
		err = FZN_NODE_FILES_ERR_MALFORMED;
	while (err == FZN_NODE_FILES_OK && done < len) {
		const uint64_t i = (offset + done) / FZN_BLOB_LEAF_SIZE;
		const size_t skip = (size_t)((offset + done) % FZN_BLOB_LEAF_SIZE);
		size_t got = 0, plain_len = 0, n;

		FILES_FAULT_SLOW_LEAF("READ_LEAF_US");
		if (!fzn_spool_has(&h.spool, i))
			err = FZN_NODE_FILES_ERR_ABSENT;
		else if (fzn_spool_read(&h.spool, i, sealed, sizeof(sealed), &got) != FZN_SPOOL_OK
		         || got < sealed_len_of(&h, i))
			err = FZN_NODE_FILES_ERR_STORE;
		else if (fzn_blob_leaf_open(files->hash, files->aead, ref->key, i, sealed, sealed_len_of(&h, i), plain,
		                            sizeof(plain), &plain_len) != FZN_BLOB_OK
		         || plain_len <= skip)
			err = FZN_NODE_FILES_ERR_CRYPTO;
		else {
			n = plain_len - skip < len - done ? plain_len - skip : len - done;
			memcpy(out + done, plain + skip, n);
			done += n;
		}
	}
	fzn_wipe(plain, sizeof(plain));
	fzn_spool_file_close(&h.file);
	if (err != FZN_NODE_FILES_OK)
		fzn_wipe(out, done);
	return err;
}

fzn_node_files_err_t fzn_node_files_exporting_begin(const fzn_node_files_t *files,
                                                    fzn_node_files_exporting_t *x,
                                                    const fzn_node_file_ref_t *ref, uint64_t offset,
                                                    uint64_t len, const char *path)
{
	static held_t h;
	uint64_t i;
	int opened = 0;
	struct stat st;

	if (!x)
		return FZN_NODE_FILES_ERR_MALFORMED;
	memset(x, 0, sizeof(*x));
	x->fd = -1;
	if (!files || !ref || !path || len == 0u || strlen(path) >= sizeof(x->path))
		return FZN_NODE_FILES_ERR_MALFORMED;
	if (!open_any(files, ref->root, &h, &opened))
		return FZN_NODE_FILES_ERR_ABSENT;
	if (h.length != ref->length || offset >= h.length || len > h.length - offset) {
		if (opened)
			fzn_spool_file_close(&h.file);
		return h.length != ref->length ? FZN_NODE_FILES_ERR_ABSENT
		                               : FZN_NODE_FILES_ERR_MALFORMED;
	}
	x->at = offset / FZN_BLOB_LEAF_SIZE;
	x->last = (offset + len - 1u) / FZN_BLOB_LEAF_SIZE;
	/* EVERY LEAF THE RANGE TOUCHES, HERE, before anything is written: a
	 * fetch that has not reached the range says so and leaves nothing. */
	for (i = x->at; i <= x->last && opened; i++)
		if (!fzn_spool_has(&h.spool, i))
			break;
	if (opened)
		fzn_spool_file_close(&h.file);
	if (!opened || i <= x->last)
		return FZN_NODE_FILES_ERR_ABSENT;
	/* A NEW FILE, never one written over, and held by its writer while it is
	 * being written, sec 2179: two continuations begun at one place were both
	 * let in, and the one given up cut the file under the other, which was
	 * then answered whole over a hole. A file system without locks has none. */
	x->fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	/* A CONTINUATION, sec 1706: a range past the start written on to the
	 * file the ranges before it made -- regular, this user's, and exactly
	 * OFFSET long, so nothing else is written into or over -- and a large
	 * export goes a range a request, the node answering others between.
	 * Any other file there is still refused. */
	if (x->fd < 0 && errno == EEXIST && offset > 0u) {
		x->fd = open(path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
		if (x->fd >= 0
		    && ((flock(x->fd, LOCK_EX | LOCK_NB) != 0 && errno == EWOULDBLOCK) || fstat(x->fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid()
		        || (uint64_t)st.st_size != offset)) {
			(void)close(x->fd);
			x->fd = -1;
			errno = EEXIST;
		} else if (x->fd >= 0) {
			x->shift = offset;
		} else {
			errno = EEXIST;
		}
	} else if (x->fd >= 0) {
		(void)flock(x->fd, LOCK_EX | LOCK_NB);
	}
	if (x->fd < 0)
		return errno == EEXIST ? FZN_NODE_FILES_ERR_EXISTS : FZN_NODE_FILES_ERR_STORE;
	x->ref = *ref;
	x->offset = offset;
	x->len = len;
	x->first = x->at;
	x->asked = x->settled = x->shift;
	memcpy(x->path, path, strlen(path) + 1u);
	return FZN_NODE_FILES_OK;
}

/* THE EXPORT LET GO, done or not: a continuation that fails leaves the file
 * as the ranges before it left it; a first range, and a whole export, leaves
 * nothing. */
static fzn_node_files_err_t exporting_end(fzn_node_files_exporting_t *x, fzn_node_files_err_t err)
{
	struct stat made, named;
	int ours;

	if (x->fd >= 0) {
		if (err == FZN_NODE_FILES_OK && fsync(x->fd) != 0)
			err = FZN_NODE_FILES_ERR_STORE;
		if (err != FZN_NODE_FILES_OK && x->shift)
			(void)ftruncate(x->fd, (off_t)x->shift);
		/* STILL THE FILE MADE, and not another's of that name: its owner may
		 * have deleted this one and had it written anew, sec 2179. */
		ours = fstat(x->fd, &made) == 0 && lstat(x->path, &named) == 0 && made.st_dev == named.st_dev
		       && made.st_ino == named.st_ino;
		/* LET GO BY WORD, as a child of this host's may hold a copy of it. */
		(void)flock(x->fd, LOCK_UN);
		if (close(x->fd) != 0 && err == FZN_NODE_FILES_OK)
			err = FZN_NODE_FILES_ERR_STORE;
		if (err != FZN_NODE_FILES_OK && !x->shift && ours)
			(void)remove(x->path);
	}
	fzn_wipe(x, sizeof(*x));
	x->fd = -1;
	return err;
}

void fzn_node_files_exporting_cancel(fzn_node_files_exporting_t *x)
{
	if (x && x->fd >= 0)
		(void)exporting_end(x, FZN_NODE_FILES_ERR_ABSENT);
}

fzn_node_files_err_t fzn_node_files_exporting_step(const fzn_node_files_t *files,
                                                   fzn_node_files_exporting_t *x, uint64_t budget,
                                                   int *finished, int *whole)
{
	static held_t h;
	uint8_t sealed[FZN_BLOB_SEALED_MAX], plain[FZN_BLOB_LEAF_SIZE];
	fzn_node_files_err_t err = FZN_NODE_FILES_OK;
	uint64_t spent, length = 0;
	int opened = 0;

	if (!files || !x || x->fd < 0 || !finished || !whole || budget == 0u)
		return FZN_NODE_FILES_ERR_MALFORMED;
	*finished = 0;
	*whole = 0;
	if (x->at <= x->last) {
		if (!open_any(files, x->ref.root, &h, &opened) || !opened || h.length != x->ref.length) {
			if (opened)
				fzn_spool_file_close(&h.file);
			return exporting_end(x, FZN_NODE_FILES_ERR_ABSENT);
		}
		for (spent = 0; x->at <= x->last && spent < budget && err == FZN_NODE_FILES_OK; x->at++, spent++) {
			const uint64_t base = x->at * FZN_BLOB_LEAF_SIZE;
			size_t got = 0, opened_len = 0, from, to;

			FILES_FAULT_SLOW_LEAF("EXPORT_LEAF_US");
			if (fzn_spool_read(&h.spool, x->at, sealed, sizeof(sealed), &got) != FZN_SPOOL_OK
			    || got < sealed_len_of(&h, x->at))
				err = FZN_NODE_FILES_ERR_STORE;
			else if (fzn_blob_leaf_open(files->hash, files->aead, x->ref.key, x->at, sealed,
			                            sealed_len_of(&h, x->at), plain, sizeof(plain), &opened_len)
			         != FZN_BLOB_OK)
				err = FZN_NODE_FILES_ERR_CRYPTO;
			else {
				/* THIS LEAF'S PART OF THE RANGE. */
				from = x->offset > base ? (size_t)(x->offset - base) : 0u;
				to = x->offset + x->len < base + opened_len ? (size_t)(x->offset + x->len - base) : opened_len;
				if (!fd_write(&x->fd, base + from - x->offset + x->shift, plain + from, to - from))
					err = FZN_NODE_FILES_ERR_STORE;
			}
		}
		fzn_wipe(plain, sizeof(plain));
		fzn_spool_file_close(&h.file);
		if (err != FZN_NODE_FILES_OK)
			return exporting_end(x, err);
		if (x->at <= x->last) {
			settle_ask(x->fd, x->at * FZN_BLOB_LEAF_SIZE - x->offset + x->shift, &x->asked);
			return FZN_NODE_FILES_OK;
		}
	}
	if (budget != UINT64_MAX && !settle(x->fd, x->shift + x->len, &x->settled))
		return FZN_NODE_FILES_OK;
	*finished = 1;
	*whole = fzn_node_files_held(files, x->ref.root, &length) == FZN_NODE_FILES_OK;
	err = exporting_end(x, FZN_NODE_FILES_OK);
	if (err != FZN_NODE_FILES_OK)
		*whole = 0;
	return err;
}

/* THE RANGE IN ONE CALL, its steps without a budget. */
fzn_node_files_err_t fzn_node_files_read_range(const fzn_node_files_t *files,
                                               const fzn_node_file_ref_t *ref, uint64_t offset,
                                               uint64_t len, const char *path, int *whole)
{
	fzn_node_files_exporting_t x;
	fzn_node_files_err_t err;
	int finished = 0;

	if (!whole)
		return FZN_NODE_FILES_ERR_MALFORMED;
	*whole = 0;
	err = fzn_node_files_exporting_begin(files, &x, ref, offset, len, path);
	while (err == FZN_NODE_FILES_OK && !finished)
		err = fzn_node_files_exporting_step(files, &x, UINT64_MAX, &finished, whole);
	return err;
}

/* AND THE WHOLE FILE, held whole: one still arriving is not all here. */
fzn_node_files_err_t fzn_node_files_export(const fzn_node_files_t *files,
                                           const fzn_node_file_ref_t *ref, const char *path)
{
	fzn_node_files_err_t err;
	uint64_t length = 0;
	int whole = 0;

	if (!files || !ref || !path)
		return FZN_NODE_FILES_ERR_MALFORMED;
	err = fzn_node_files_held(files, ref->root, &length);
	if (err != FZN_NODE_FILES_OK)
		return err;
	if (length != ref->length)
		return FZN_NODE_FILES_ERR_ABSENT;
	return fzn_node_files_read_range(files, ref, 0u, length, path, &whole);
}

/* ---- the verbs ---------------------------------------------------------- */

static size_t answer(char *reply, size_t cap, fzn_reply_t kind, const char *detail)
{
	size_t len = 0;

	if (fzn_reply_compose((uint8_t *)reply, cap, &len, kind, (const uint8_t *)detail,
	                      detail ? strlen(detail) : 0u)
	    != FZN_COMPOSE_OK)
		return 0;
	return len;
}

const char *fzn_node_files_path_refused(int error)
{
	static char said[160];

	(void)snprintf(said, sizeof(said), "cannot open that path: %s",
	               error == ENOENT || error == ENOTDIR ? "no such file" : strerror(error));
	return said;
}

static size_t refused(char *reply, size_t cap, fzn_node_files_err_t err)
{
	return answer(reply, cap,
	              err == FZN_NODE_FILES_ERR_MALFORMED ? FZN_REPLY_MALFORMED : FZN_REPLY_ERROR,
	              fzn_node_files_err_str(err));
}

size_t fzn_node_files_exported_said(fzn_node_files_err_t err, int ranged, int whole, char *reply,
                                    size_t reply_cap)
{
	if (ranged && err == FZN_NODE_FILES_ERR_ABSENT)
		return answer(reply, reply_cap, FZN_REPLY_ERROR, "the fetch has not reached that range yet");
	if (err != FZN_NODE_FILES_OK)
		return refused(reply, reply_cap, err);
	return answer(reply, reply_cap, FZN_REPLY_OK, !ranged ? NULL : whole ? "whole" : "partial");
}

size_t fzn_node_files_put_said(const fzn_node_files_t *files, fzn_node_files_err_t err,
                               const fzn_node_file_ref_t *ref, char *reply, size_t reply_cap)
{
	uint8_t bytes[FZN_NODE_FILE_REF_LEN];
	char hex[REF_HEX + 1u], line[REF_HEX + 10u];
	fzn_node_file_status_t st;
	size_t n;

	if (err != FZN_NODE_FILES_OK)
		return refused(reply, reply_cap, err);
	/* THE TIER AS WRITTEN, read back rather than echoed: sec 495. */
	if (fzn_node_files_status(files, ref->root, &st) != FZN_NODE_FILES_OK)
		return answer(reply, reply_cap, FZN_REPLY_ERROR, "put, and its tier unread");
	fzn_node_file_ref_write(ref, bytes);
	to_hex(bytes, sizeof(bytes), hex);
	(void)snprintf(line, sizeof(line), "%s %s", hex, st.public_ ? "public" : "private");
	n = answer(reply, reply_cap, FZN_REPLY_OK, line);
	fzn_wipe(bytes, sizeof(bytes));
	fzn_wipe(hex, sizeof(hex));
	fzn_wipe(line, sizeof(line));
	return n;
}

/* A PATH ARGUMENT, absolute only, sec 662: a relative one resolves in the
 * daemon's working directory, which no client sees -- every verb that takes
 * a file, `put file` as well as an export (sec 650). */
static int path_arg(const uint8_t *arg, size_t len, char out[FZN_SPOOL_FILE_PATH_MAX])
{
	if (len == 0u || len >= FZN_SPOOL_FILE_PATH_MAX || memchr(arg, '\0', len) || arg[0] != '/')
		return 0;
	memcpy(out, arg, len);
	out[len] = '\0';
	return 1;
}

static uint64_t files_mono_ms(void)
{
	struct timespec t;

	(void)clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u;
}

static uint64_t files_now_ms(const fzn_node_files_t *files)
{
	struct timespec ts;

	/* THE ESTATE'S TIME where the node says it, sec 2231: a group's later member is judged
	 * against it. */
	if (files->now_ms)
		return files->now_ms();

	if (clock_gettime(CLOCK_REALTIME, &ts) != 0 || ts.tv_sec < 0)
		return 0u;
	return ((uint64_t)ts.tv_sec * 1000u) + ((uint64_t)ts.tv_nsec / 1000000u);
}

/* `set file ROOT public|private`, `grant file ROOT NAME|@GROUP`, `revoke
 * file ROOT NAME|@GROUP`. sec 493. */
static size_t change_share(fzn_node_files_t *files, fzn_verb_t verb, const uint8_t *arg,
                           size_t arg_len, char *reply, size_t cap)
{
	uint8_t root[FZN_BLOB_HASH_LEN], grantee[FZN_PUBKEY_LEN];
	const uint8_t *word;
	size_t word_len;
	fzn_node_files_err_t err;
	int add = verb != FZN_VERB_REVOKE;

	if (!files->store)
		return answer(reply, cap, FZN_REPLY_UNSUPPORTED, "no store for tiers");
	if (arg_len < ROOT_HEX + 2u || arg[ROOT_HEX] != ' ' || !from_hex(arg, ROOT_HEX, root, sizeof(root)))
		return answer(reply, cap, FZN_REPLY_MALFORMED,
		              verb == FZN_VERB_SET ? "set file ROOT public|private"
		              : add                ? "grant file ROOT NAME|@GROUP"
		                                   : "revoke file ROOT NAME|@GROUP");
	word = arg + ROOT_HEX + 1u;
	word_len = arg_len - ROOT_HEX - 1u;
	if (verb == FZN_VERB_SET) {
		if (word_len == 6u && memcmp(word, "public", 6u) == 0)
			add = 1;
		else if (word_len == 7u && memcmp(word, "private", 7u) == 0)
			add = 0;
		else
			return answer(reply, cap, FZN_REPLY_MALFORMED, "set file ROOT public|private");
		memcpy(grantee, FZN_NODE_FILES_EVERY_CONTACT, sizeof(grantee));
		err = fzn_node_files_share(files, root, grantee, add, files_now_ms(files));
		/* PRIVATE ALREADY is what was asked for. */
		if (!add && err == FZN_NODE_FILES_ERR_ABSENT)
			err = FZN_NODE_FILES_OK;
		if (err == FZN_NODE_FILES_OK && files->share_told)
			files->share_told(root, grantee, add);
	} else {
		/* `@NAME` IS A GROUP, found by its name; a revocation also takes
		 * the grantee as 64 hex, as a notes share does (sec 516). */
		if (!add && word_len == 2u * sizeof(grantee)
		    && from_hex(word, word_len, grantee, sizeof(grantee))) {
			/* The grantee as given. */
		} else if (word_len > 1u && word[0] == '@') {
			fzn_contact_err_t cerr = fzn_node_group_find(
			        files->store, (const char *)word + 1, word_len - 1u, grantee);

			if (cerr != FZN_CONTACT_OK)
				return answer(reply, cap, FZN_REPLY_ERROR, fzn_contact_err_str(cerr));
		} else {
			fzn_contact_t contact;
			fzn_contact_err_t cerr =
			        fzn_contact_find(files->store, (const char *)word, word_len, &contact);

			if (cerr != FZN_CONTACT_OK)
				return answer(reply, cap,
				              cerr == FZN_CONTACT_ERR_NAME ? FZN_REPLY_MALFORMED
				                                           : FZN_REPLY_ERROR,
				              fzn_contact_err_str(cerr));
			memcpy(grantee, contact.key, sizeof(grantee));
		}
		err = fzn_node_files_share(files, root, grantee, add, files_now_ms(files));
		/* ONE SENT THEM IN A CONVERSATION is theirs to fetch with no row, and what
		 * ends that is the telling. */
		if (!add && err == FZN_NODE_FILES_ERR_ABSENT && files->share_told && files->also_shared
		    && files->also_shared(files->also_shared_ctx, root, grantee))
			err = FZN_NODE_FILES_OK;
		if (err == FZN_NODE_FILES_OK && files->share_told)
			files->share_told(root, grantee, add);
	}
	return err == FZN_NODE_FILES_OK ? answer(reply, cap, FZN_REPLY_OK, NULL)
	                                : refused(reply, cap, err);
}

static size_t list_files(const fzn_node_files_t *files, const uint8_t *arg, size_t arg_len,
                         char *reply, size_t cap)
{
	const uint8_t(*roots)[FZN_BLOB_HASH_LEN] = NULL;
	char detail[FZN_REPLY_MAX + 1u];
	size_t limit = fzn_reply_ok_room(cap);
	size_t count = 0, from = 0, used, i;
	int n;

	for (i = 0; i < arg_len; i++) {
		if (arg[i] < '0' || arg[i] > '9' || from > ((size_t)1 << 30))
			return answer(reply, cap, FZN_REPLY_MALFORMED, "not an index");
		from = (from * 10u) + (size_t)(arg[i] - '0');
	}
	/* EVERY FILE, sec 955, and the directory read once while it stands. */
	if (!held_roots(files, &roots, &count))
		return refused(reply, cap, FZN_NODE_FILES_ERR_STORE);
	if (from > count)
		return answer(reply, cap, FZN_REPLY_MALFORMED, "past the last file");
	n = snprintf(detail, sizeof(detail), "%zu %zu", count, from);
	if (n < 0 || (size_t)n >= limit)
		return 0;
	used = (size_t)n;
	for (i = from; i < count; i++) {
		char hex[ROOT_HEX + 1u], item[ROOT_HEX + 40u];
		uint64_t length = 0;
		int m;

		if (fzn_node_files_held(files, roots[i], &length) != FZN_NODE_FILES_OK)
			continue;
		to_hex(roots[i], FZN_BLOB_HASH_LEN, hex);
		{
			size_t shares = 0;
			int public_ = 0;

			if (files->store
			    && fzn_node_files_shares_of(files, roots[i], NULL, 0u, &shares)
			               == FZN_NODE_FILES_OK)
				public_ = row_held(files, roots[i], FZN_NODE_FILES_EVERY_CONTACT);
			m = snprintf(item, sizeof(item), " %s,%llu%s%s", hex,
			             (unsigned long long)length, public_ ? ",public" : "",
			             shares > (size_t)public_ ? ",shared" : "");
		}
		if (m < 0 || limit - used < (size_t)m)
			break;
		memcpy(detail + used, item, (size_t)m);
		used += (size_t)m;
	}
	/* AND WHAT IS ARRIVING, sec 495, after the whole ones. */
	{
		static uint8_t wanted[FZN_NODE_FILES_WANTS_MAX][FZN_BLOB_HASH_LEN];
		static uint64_t lengths[FZN_NODE_FILES_WANTS_MAX];
		size_t nw = fzn_node_files_wanted(files, wanted, lengths, FZN_NODE_FILES_WANTS_MAX), w;

		for (w = 0; w < nw && w < FZN_NODE_FILES_WANTS_MAX; w++) {
			fzn_node_file_status_t st;
			char hex[ROOT_HEX + 1u], item[ROOT_HEX + 64u];
			int m;

			if (fzn_node_files_status(files, wanted[w], &st) != FZN_NODE_FILES_OK)
				continue;
			to_hex(wanted[w], FZN_BLOB_HASH_LEN, hex);
			m = snprintf(item, sizeof(item), " %s,%llu,fetching=%llu/%llu", hex,
			             (unsigned long long)st.length, (unsigned long long)st.held,
			             (unsigned long long)st.total);
			if (m < 0 || limit - used < (size_t)m)
				break;
			memcpy(detail + used, item, (size_t)m);
			used += (size_t)m;
		}
	}
	detail[used] = '\0';
	return answer(reply, cap, FZN_REPLY_OK, detail);
}

size_t fzn_node_files_local(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
                            char *reply, size_t reply_cap)
{
	static const uint8_t FILE_[] = "file";
	fzn_node_files_t *files = (fzn_node_files_t *)ctx;
	const uint8_t *arg;
	size_t arg_len;
	char path[FZN_SPOOL_FILE_PATH_MAX];
	fzn_node_file_ref_t ref;
	fzn_node_files_err_t err;

	if (!files || !request || !reply || !request->arg
	    || request->arg_len < sizeof(FILE_) - 1u
	    || memcmp(request->arg, FILE_, sizeof(FILE_) - 1u) != 0
	    || (request->arg_len > sizeof(FILE_) - 1u && request->arg[sizeof(FILE_) - 1u] != ' '))
		return 0;
	if (request->parsed != FZN_VERB_PUT && request->parsed != FZN_VERB_GET
	    && request->parsed != FZN_VERB_REMOVE && request->parsed != FZN_VERB_LIST
	    && request->parsed != FZN_VERB_FETCH && request->parsed != FZN_VERB_SET
	    && request->parsed != FZN_VERB_GRANT && request->parsed != FZN_VERB_REVOKE)
		return 0;
	if (origin != FZN_ORIGIN_SAME_USER)
		return answer(reply, reply_cap, FZN_REPLY_DENIED, "a file needs this node's own user");
	arg = request->arg + sizeof(FILE_) - 1u;
	arg_len = request->arg_len - (sizeof(FILE_) - 1u);
	if (arg_len) {
		arg++;
		arg_len--;
	}
	if (request->parsed == FZN_VERB_LIST)
		return list_files(files, arg, arg_len, reply, reply_cap);
	if (request->parsed == FZN_VERB_SET || request->parsed == FZN_VERB_GRANT
	    || request->parsed == FZN_VERB_REVOKE)
		return change_share(files, request->parsed, arg, arg_len, reply, reply_cap);
	if (request->parsed == FZN_VERB_PUT) {
		int public_ = 0;

		/* `put file PATH public`: a path holding " public" at its end is
		 * one nobody names, so the word is taken as the tier. */
		if (arg_len > 7u && memcmp(arg + arg_len - 7u, " public", 7u) == 0) {
			public_ = 1;
			arg_len -= 7u;
		}
		if (!path_arg(arg, arg_len, path))
			return answer(reply, reply_cap, FZN_REPLY_MALFORMED, "put file PATH [public]");
		if (public_ && !files->store)
			return answer(reply, reply_cap, FZN_REPLY_UNSUPPORTED, "no store for tiers");
		/* THE PATH NAMED, asked first, sec 865: a path that names no
		 * readable file was answered `not all here`, which sends a person
		 * looking for a partial download rather than at their own disk. */
		{
			struct stat sb;

			if (stat(path, &sb) != 0)
				return answer(reply, reply_cap, FZN_REPLY_ERROR, fzn_node_files_path_refused(errno));
			if (!S_ISREG(sb.st_mode))
				return answer(reply, reply_cap, FZN_REPLY_ERROR,
				              "cannot open that path: not a regular file");
		}
		/* TAKEN BY THE LOOP, sec 2171, which answers when it is in. */
		if (files->put_later && files->put_later(path, public_))
			return answer(reply, reply_cap, FZN_REPLY_OK, NULL);
		err = fzn_node_files_put(files, path, &ref);
		if (err == FZN_NODE_FILES_OK && public_)
			err = fzn_node_files_share(files, ref.root, FZN_NODE_FILES_EVERY_CONTACT, 1,
			                           files_now_ms(files));
		if (err == FZN_NODE_FILES_OK && public_ && files->share_told)
			files->share_told(ref.root, FZN_NODE_FILES_EVERY_CONTACT, 1);
		{
			const size_t n = fzn_node_files_put_said(files, err, &ref, reply, reply_cap);

			fzn_wipe(&ref, sizeof(ref));
			return n;
		}
	}
	if (request->parsed == FZN_VERB_FETCH) {
		uint8_t bytes[FZN_NODE_FILE_REF_LEN];

		const uint8_t *at_word = memchr(arg, ' ', arg_len);
		size_t ref_len = at_word ? (size_t)(at_word - arg) : arg_len;
		uint64_t offset = 0;
		int play = 0;

		/* `at OFFSET`, sec 998: a playhead, the bytes a player is at. */
		if (at_word) {
			size_t i = (size_t)(at_word - arg) + 1u;

			if (arg_len - i < 4u || memcmp(arg + i, "at ", 3u) != 0)
				return answer(reply, reply_cap, FZN_REPLY_MALFORMED, "fetch file REF [at OFFSET]");
			for (i += 3u; i < arg_len; i++) {
				if (arg[i] < '0' || arg[i] > '9' || offset > (UINT64_MAX - 9u) / 10u)
					return answer(reply, reply_cap, FZN_REPLY_MALFORMED,
					              "fetch file REF [at OFFSET]");
				offset = offset * 10u + (uint64_t)(arg[i] - '0');
			}
			play = 1;
		}
		if (!from_hex(arg, ref_len, bytes, sizeof(bytes)) || !fzn_node_file_ref_read(bytes, &ref)) {
			fzn_wipe(bytes, sizeof(bytes));
			return answer(reply, reply_cap, FZN_REPLY_MALFORMED, "fetch file REF [at OFFSET]");
		}
		fzn_wipe(bytes, sizeof(bytes));
		if (play && fzn_node_files_play(files, ref.root, offset, ref.length) != FZN_NODE_FILES_OK) {
			fzn_wipe(&ref, sizeof(ref));
			return answer(reply, reply_cap, FZN_REPLY_MALFORMED, "the offset is past the file");
		}
		err = fzn_node_files_want(files, ref.root, ref.length);
		fzn_wipe(&ref, sizeof(ref));
		if (err == FZN_NODE_FILES_OK)
			files->fresh = 1;
		return err == FZN_NODE_FILES_OK ? answer(reply, reply_cap, FZN_REPLY_OK, NULL)
		                                : refused(reply, reply_cap, err);
	}
	if (request->parsed == FZN_VERB_REMOVE) {
		uint8_t root[FZN_BLOB_HASH_LEN];

		if (!from_hex(arg, arg_len, root, sizeof(root)))
			return answer(reply, reply_cap, FZN_REPLY_MALFORMED, "remove file ROOT");
		err = fzn_node_files_remove(files, root);
		return err == FZN_NODE_FILES_OK ? answer(reply, reply_cap, FZN_REPLY_OK, NULL)
		                                : refused(reply, reply_cap, err);
	}
	/* `get file ROOT [check [DONE]]`: where it stands, or its check at rest. */
	if (arg_len == ROOT_HEX
	    || (arg_len >= ROOT_HEX + 6u && memcmp(arg + ROOT_HEX, " check", 6u) == 0
	        && (arg_len == ROOT_HEX + 6u || arg[ROOT_HEX + 6u] == ' '))) {
		uint8_t root[FZN_BLOB_HASH_LEN];
		char line[160 + FZN_NODE_FILES_WHY_MAX];

		if (!from_hex(arg, ROOT_HEX, root, sizeof(root)))
			return answer(reply, reply_cap, FZN_REPLY_MALFORMED, "get file ROOT [check [DONE]]");
		if (arg_len > ROOT_HEX) {
			uint64_t dropped = 0, done = 0, total = 0, from = 0;
			fzn_node_file_status_t now_st;
			int finished = 0;
			size_t i;

			for (i = ROOT_HEX + 7u; i < arg_len; i++) {
				if (arg[i] < '0' || arg[i] > '9' || from > UINT64_MAX / 10u - 1u)
					return answer(reply, reply_cap, FZN_REPLY_MALFORMED, "get file ROOT [check [DONE]]");
				from = from * 10u + (uint64_t)(arg[i] - '0');
			}
			/* ENDED SINCE THEY LAST ASKED, by the scrub or for another who
			 * asked, sec 2189: begun again instead, a busy host's asker never
			 * heard of an end. LET GO SINCE, it is said as any not here is. */
			err = fzn_node_files_status(files, root, &now_st);
			if (err == FZN_NODE_FILES_OK && ended_tell(files, root, from, &dropped, &err))
				goto told;
			/* A SLICE A REQUEST, sec 1708: asked again until it is said
			 * intact or dropped, the node answering others between. A check
			 * of another file running is set aside meanwhile. */
			err = verify_turn(files, root);
			if (err != FZN_NODE_FILES_OK)
				return refused(reply, reply_cap, err);
			{
				const uint64_t began = files_mono_ms();
				uint64_t taken = 0;

				do {
					err = fzn_node_files_verify_step(files, FZN_NODE_FILES_CHECK_STEP, &finished, &dropped);
					taken += FZN_NODE_FILES_CHECK_STEP;
				} while (err == FZN_NODE_FILES_OK && !finished && taken < FZN_NODE_FILES_CHECK_SLICE
				         && files_mono_ms() - began < FZN_NODE_FILES_CHECK_MS);
			}
			if (err == FZN_NODE_FILES_OK && !finished) {
				(void)fzn_node_files_verify_progress(files, NULL, &done, &total);
				(void)snprintf(line, sizeof(line), "checking %llu %llu", (unsigned long long)done,
				               (unsigned long long)total);
				return answer(reply, reply_cap, FZN_REPLY_OK, line);
			}
			/* TOLD NOW, so the next ask that says nothing of this one is of a new check. */
			{
				uint64_t same = 0;
				fzn_node_files_err_t too = err;

				(void)ended_tell(files, root, 0, &same, &too);
			}
		told:
			if (err != FZN_NODE_FILES_OK)
				return refused(reply, reply_cap, err);
			if (dropped)
				files->fresh = 1;
			if (dropped)
				(void)snprintf(line, sizeof(line), "dropped %llu", (unsigned long long)dropped);
			else
				(void)snprintf(line, sizeof(line), "intact");
			return answer(reply, reply_cap, FZN_REPLY_OK, line);
		}
		{
			fzn_node_file_status_t st;

			err = fzn_node_files_status(files, root, &st);
			if (err != FZN_NODE_FILES_OK)
				return refused(reply, reply_cap, err);
			/* WHY IT STANDS STILL, last, after `stopped` (sec 1998): words
			 * to the line's end, which a reader of the fields before ignores. */
			(void)snprintf(line, sizeof(line), "%llu %llu %llu %s %s %zu%s%s%s",
			               (unsigned long long)st.held, (unsigned long long)st.total,
			               (unsigned long long)st.length,
			               st.whole ? "whole" : st.held ? "partial" : "fetching",
			               st.public_ ? "public" : "private", st.shares,
			               st.busy ? " busy" : "", st.why[0] ? " stopped " : "", st.why);
			return answer(reply, reply_cap, FZN_REPLY_OK, line);
		}
	}
	/* `get file REF PATH`, or `get file REF OFFSET LENGTH PATH`. */
	{
		uint8_t bytes[FZN_NODE_FILE_REF_LEN];
		const uint8_t *rest = arg + REF_HEX + 1u;
		size_t rest_len = arg_len > REF_HEX + 1u ? arg_len - REF_HEX - 1u : 0u;
		uint64_t numbers[2] = { 0, 0 };
		size_t n_numbers = 0, at = 0;

		if (arg_len < REF_HEX + 2u || arg[REF_HEX] != ' '
		    || !from_hex(arg, REF_HEX, bytes, sizeof(bytes)) || !fzn_node_file_ref_read(bytes, &ref)) {
			fzn_wipe(bytes, sizeof(bytes));
			return answer(reply, reply_cap, FZN_REPLY_MALFORMED, "get file REF [OFFSET LENGTH] PATH");
		}
		fzn_wipe(bytes, sizeof(bytes));
		/* TWO NUMBERS FIRST ARE A RANGE. */
		while (n_numbers < 2u) {
			size_t d = 0;
			uint64_t v = 0;

			while (at + d < rest_len && rest[at + d] >= '0' && rest[at + d] <= '9'
			       && v <= (UINT64_MAX - 9u) / 10u)
				v = (v * 10u) + (uint64_t)(rest[at + d++] - '0');
			if (d == 0u || at + d >= rest_len || rest[at + d] != ' ')
				break;
			numbers[n_numbers++] = v;
			at += d + 1u;
		}
		if (n_numbers == 1u)
			at = 0;
		if (!path_arg(rest + (n_numbers == 2u ? at : 0u),
		              rest_len - (n_numbers == 2u ? at : 0u), path)) {
			fzn_wipe(&ref, sizeof(ref));
			return answer(reply, reply_cap, FZN_REPLY_MALFORMED, "get file REF [OFFSET LENGTH] PATH");
		}
		/* AN ABSOLUTE PATH ONLY: a relative one lands in the daemon's
		 * working directory, which no client sees -- how `get file ROOT
		 * check`, misread as an export, put a plaintext at `./check`. sec
		 * 650. */
		if (path[0] != '/') {
			fzn_wipe(&ref, sizeof(ref));
			return answer(reply, reply_cap, FZN_REPLY_MALFORMED,
			              "get file REF [OFFSET LENGTH] PATH, PATH absolute");
		}
		/* TAKEN BY THE LOOP, sec 2171, which answers when the file is
		 * written; one it does not take is written here. */
		{
			const int ranged = n_numbers == 2u;
			uint64_t length = 0;
			int whole = 0;

			err = ranged ? FZN_NODE_FILES_OK : fzn_node_files_held(files, ref.root, &length);
			if (err == FZN_NODE_FILES_OK && !ranged && length != ref.length)
				err = FZN_NODE_FILES_ERR_ABSENT;
			if (err == FZN_NODE_FILES_OK && files->export_later
			    && files->export_later(&ref, ranged ? numbers[0] : 0u, ranged ? numbers[1] : length, ranged,
			                           path)) {
				fzn_wipe(&ref, sizeof(ref));
				return answer(reply, reply_cap, FZN_REPLY_OK, NULL);
			}
			if (err == FZN_NODE_FILES_OK)
				err = fzn_node_files_read_range(files, &ref, ranged ? numbers[0] : 0u,
				                                ranged ? numbers[1] : length, path, &whole);
			fzn_wipe(&ref, sizeof(ref));
			return fzn_node_files_exported_said(err, ranged, whole, reply, reply_cap);
		}
	}
}
