/* The file catalog's store and its version files: see file_catalog.h and
 * project.md sec 2049. */
#define _GNU_SOURCE

#include "version.h"

/* Diagnostics through flog, vendored and possibly absent. sec 209. */
#ifdef FZN_FLOG_ON
#include "flog.h"
#define CATALOG_LOG(lg, sub, sev, ...)                                                    \
	do {                                                                              \
		if (lg)                                                                   \
			flog_printf((lg), sub, sev, FLOG_MSG_NONE, __VA_ARGS__);         \
	} while (0)
#else
#define CATALOG_LOG(lg, sub, sev, ...) ((void)0)
#endif

#include "../wire/generated/file_catalog_row.h"
#include "../wire/generated/file_catalog_row_build.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define IN_CAP (1024u * 1024u)
/* A head and a base frame, read without the version: its root at most. */
#define HEAD_AHEAD 8192u

static fzn_file_catalog_err_t open_file(const fzn_file_catalog_store_t *store, const char *path, uint64_t number,
                                        fzn_file_catalog_reader_t *r, size_t ahead);
static fzn_file_catalog_err_t open_whole(const fzn_file_catalog_store_t *store, const char *path, uint64_t number,
                                         fzn_file_catalog_reader_t *r, unsigned below);

const char *fzn_file_catalog_err_str(fzn_file_catalog_err_t err)
{
	switch (err) {
	case FZN_FILE_CATALOG_OK: return "ok";
	case FZN_FILE_CATALOG_ERR_MALFORMED: return "malformed";
	case FZN_FILE_CATALOG_ERR_STORE: return "the disk refused";
	case FZN_FILE_CATALOG_ERR_DAMAGED: return "a version is damaged";
	case FZN_FILE_CATALOG_ERR_ROOT: return "the store keeps another root";
	case FZN_FILE_CATALOG_ERR_ABSENT: return "no such version";
	case FZN_FILE_CATALOG_ERR_EXPOSED: return "the store is not the caller's alone";
	case FZN_FILE_CATALOG_ERR_MEMORY: return "out of memory";
	case FZN_FILE_CATALOG_ERR_TARGET: return "the target is not an empty directory";
	case FZN_FILE_CATALOG_ERR_BUSY: return "another scan holds the store";
	case FZN_FILE_CATALOG_ERR_INCOMPLETE: return "not everything was read or set";
	case FZN_FILE_CATALOG_ERR_STOPPED: return "stopped as asked";
	case FZN_FILE_CATALOG_ERR_NO_PATH: return "the version has no such path";
	}
	return "unknown";
}

void fzn_file_catalog_entry_free(fzn_file_catalog_entry_t *e)
{
	if (!e)
		return;
	for (size_t i = 0; i < e->n_xattrs; i++) {
		free(e->xattrs[i].name);
		free(e->xattrs[i].value);
	}
	free(e->xattrs);
	free(e->extents);
	free(e->pieces);
	free(e->path);
	free(e->target);
	memset(e, 0, sizeof(*e));
}

int fzn_file_catalog_entry_copy(fzn_file_catalog_entry_t *to, const fzn_file_catalog_entry_t *from)
{
	*to = *from;
	to->path = NULL;
	to->target = NULL;
	to->xattrs = NULL;
	to->extents = NULL;
	to->pieces = NULL;
	to->n_xattrs = to->n_extents = to->n_pieces = 0;
	if (!(to->path = malloc(from->path_len + 1u)))
		goto fail;
	memcpy(to->path, from->path, from->path_len + 1u);
	if (!(to->target = malloc(from->target_len + 1u)))
		goto fail;
	memcpy(to->target, from->target ? from->target : "", from->target_len + 1u);
	if (from->n_xattrs) {
		if (!(to->xattrs = calloc(from->n_xattrs, sizeof(*to->xattrs))))
			goto fail;
		for (size_t i = 0; i < from->n_xattrs; i++, to->n_xattrs++) {
			size_t n = strlen(from->xattrs[i].name) + 1u;

			if (!(to->xattrs[i].name = malloc(n))
			    || !(to->xattrs[i].value = malloc(from->xattrs[i].value_len + 1u))) {
				free(to->xattrs[i].name);
				goto fail;
			}
			memcpy(to->xattrs[i].name, from->xattrs[i].name, n);
			memcpy(to->xattrs[i].value, from->xattrs[i].value, from->xattrs[i].value_len);
			to->xattrs[i].value_len = from->xattrs[i].value_len;
		}
	}
	if (from->n_extents) {
		if (!(to->extents = malloc(from->n_extents * sizeof(*to->extents))))
			goto fail;
		memcpy(to->extents, from->extents, from->n_extents * sizeof(*to->extents));
		to->n_extents = from->n_extents;
	}
	if (from->n_pieces) {
		if (!(to->pieces = malloc(from->n_pieces * sizeof(*to->pieces))))
			goto fail;
		memcpy(to->pieces, from->pieces, from->n_pieces * sizeof(*to->pieces));
		to->n_pieces = from->n_pieces;
	}
	return 1;
fail:
	fzn_file_catalog_entry_free(to);
	return 0;
}

int fzn_file_catalog_path_cmp(const char *a, size_t a_len, const char *b, size_t b_len)
{
	size_t n = a_len < b_len ? a_len : b_len;

	for (size_t i = 0; i < n; i++) {
		unsigned x = (unsigned char)a[i], y = (unsigned char)b[i];

		if (x == '/')
			x = 0u;
		if (y == '/')
			y = 0u;
		if (x != y)
			return x < y ? -1 : 1;
	}
	return a_len == b_len ? 0 : a_len < b_len ? -1 : 1;
}

static int time_eq(fzn_file_catalog_time_t a, fzn_file_catalog_time_t b)
{
	return a.s == b.s && a.ns == b.ns;
}

static int xattrs_eq(const fzn_file_catalog_entry_t *a, const fzn_file_catalog_entry_t *b)
{
	if (a->n_xattrs != b->n_xattrs)
		return 0;
	for (size_t i = 0; i < a->n_xattrs; i++)
		if (strcmp(a->xattrs[i].name, b->xattrs[i].name) != 0 || a->xattrs[i].value_len != b->xattrs[i].value_len
		    || (a->xattrs[i].value_len
		        && memcmp(a->xattrs[i].value, b->xattrs[i].value, a->xattrs[i].value_len) != 0))
			return 0;
	return 1;
}

uint32_t fzn_file_catalog_differs(const fzn_file_catalog_entry_t *a, const fzn_file_catalog_entry_t *b)
{
	uint32_t d = 0;

	if (a->step || b->step) {
		if (a->step != b->step || a->error != b->error)
			d |= FZN_FILE_CATALOG_DIFF_UNREAD;
		return d;
	}
	if (a->type != b->type)
		d |= FZN_FILE_CATALOG_DIFF_TYPE;
	if (a->mode != b->mode)
		d |= FZN_FILE_CATALOG_DIFF_MODE;
	if (a->uid != b->uid || a->gid != b->gid)
		d |= FZN_FILE_CATALOG_DIFF_OWNER;
	if (strcmp(a->user, b->user) != 0 || strcmp(a->group, b->group) != 0)
		d |= FZN_FILE_CATALOG_DIFF_NAMES;
	if (!xattrs_eq(a, b))
		d |= FZN_FILE_CATALOG_DIFF_XATTRS;
	/* What a restore can set is the state; the filesystem's own flags --
	 * extents, inline data -- are facts of where the file lives. */
	if (a->flags_known != b->flags_known
	    || ((a->flags ^ b->flags) & FZN_FILE_CATALOG_FLAGS_SETTABLE) != 0)
		d |= FZN_FILE_CATALOG_DIFF_FLAGS;
	else if (a->flags != b->flags)
		d |= FZN_FILE_CATALOG_DIFF_FACTS;
	if (!time_eq(a->mtime, b->mtime))
		d |= FZN_FILE_CATALOG_DIFF_MTIME;
	if (a->size != b->size)
		d |= FZN_FILE_CATALOG_DIFF_SIZE;
	/* THE BYTES BY THEIR DIGESTS: held or only digested is where they are
	 * kept, not what they are. */
	if ((a->content == FZN_FILE_CATALOG_CONTENT_UNREAD) != (b->content == FZN_FILE_CATALOG_CONTENT_UNREAD)
	    || a->n_pieces != b->n_pieces)
		d |= FZN_FILE_CATALOG_DIFF_CONTENT;
	else
		for (size_t i = 0; i < a->n_pieces; i++)
			if (a->pieces[i].length != b->pieces[i].length
			    || memcmp(a->pieces[i].digest, b->pieces[i].digest, 32u) != 0)
				d |= FZN_FILE_CATALOG_DIFF_CONTENT;
	if (a->sparse != b->sparse || a->n_extents != b->n_extents
	    || (a->n_extents && memcmp(a->extents, b->extents, a->n_extents * sizeof(*a->extents)) != 0))
		d |= FZN_FILE_CATALOG_DIFF_LAYOUT;
	if (a->target_len != b->target_len || (a->target_len && memcmp(a->target, b->target, a->target_len) != 0))
		d |= FZN_FILE_CATALOG_DIFF_TARGET;
	if (a->rdev_major != b->rdev_major || a->rdev_minor != b->rdev_minor)
		d |= FZN_FILE_CATALOG_DIFF_DEVICE;
	if (a->link_group != b->link_group)
		d |= FZN_FILE_CATALOG_DIFF_LINK;
	if (a->mount != b->mount)
		d |= FZN_FILE_CATALOG_DIFF_MOUNT;
	if (!time_eq(a->atime, b->atime))
		d |= FZN_FILE_CATALOG_DIFF_ATIME;
	if (!time_eq(a->ctime, b->ctime) || a->birth_known != b->birth_known || !time_eq(a->birth, b->birth)
	    || a->inode != b->inode || a->device != b->device || a->nlink != b->nlink)
		d |= FZN_FILE_CATALOG_DIFF_FACTS;
	return d;
}

/* ---------------------------------------------------------------- hashes */

#define CHAIN_WORD "fuzznet file catalog chain"
#define PIECE_WORD "fuzznet file catalog piece"
#define KEY_WORD "fuzznet file catalog key"

int fzn_file_catalog_chain_start(const fzn_hash_ops_t *hash, uint8_t state[32])
{
	return hash->hash(hash->ctx, state, 32u, (const uint8_t *)CHAIN_WORD, sizeof(CHAIN_WORD) - 1u) == 1;
}

int fzn_file_catalog_chain_fold(const fzn_hash_ops_t *hash, uint8_t *buf, size_t frame_len)
{
	uint8_t next[32];

	if (hash->hash(hash->ctx, next, 32u, buf, 32u + frame_len) != 1)
		return 0;
	memcpy(buf, next, 32u);
	return 1;
}

int fzn_file_catalog_digest_begin(fzn_file_catalog_digest_t *d, const fzn_hash_ops_t *hash)
{
	memset(d, 0, sizeof(*d));
	d->hash = hash;
	d->cap_hashes = 64u;
	d->chunk = malloc(FZN_FILE_CATALOG_CHUNK);
	d->hashes = malloc(d->cap_hashes * 32u);
	if (!d->chunk || !d->hashes) {
		fzn_file_catalog_digest_drop(d);
		return 0;
	}
	return 1;
}

static void digest_chunk(fzn_file_catalog_digest_t *d)
{
	if (d->n_hashes == d->cap_hashes) {
		uint8_t *grown = realloc(d->hashes, d->cap_hashes * 2u * 32u);

		if (!grown) {
			d->failed = 1;
			return;
		}
		d->hashes = grown;
		d->cap_hashes *= 2u;
	}
	if (d->hash->hash(d->hash->ctx, d->hashes + d->n_hashes * 32u, 32u, d->chunk, d->chunk_len) != 1)
		d->failed = 1;
	d->n_hashes++;
	d->chunk_len = 0;
}

void fzn_file_catalog_digest_push(fzn_file_catalog_digest_t *d, const uint8_t *data, size_t len)
{
	while (len && !d->failed) {
		size_t room = FZN_FILE_CATALOG_CHUNK - d->chunk_len, n = len < room ? len : room;

		memcpy(d->chunk + d->chunk_len, data, n);
		d->chunk_len += n;
		d->length += n;
		data += n;
		len -= n;
		if (d->chunk_len == FZN_FILE_CATALOG_CHUNK)
			digest_chunk(d);
	}
}

int fzn_file_catalog_digest_end(fzn_file_catalog_digest_t *d, uint8_t digest[32], uint8_t key[32])
{
	uint8_t *all = NULL, word[sizeof(KEY_WORD) - 1u + 32u];
	size_t n, head = sizeof(PIECE_WORD) - 1u + 8u;
	int ok = 0;

	if (d->chunk_len)
		digest_chunk(d);
	n = head + d->n_hashes * 32u;
	if (!d->failed && (all = malloc(n))) {
		memcpy(all, PIECE_WORD, sizeof(PIECE_WORD) - 1u);
		for (unsigned i = 0; i < 8u; i++)
			all[sizeof(PIECE_WORD) - 1u + i] = (uint8_t)(d->length >> (56u - 8u * i));
		if (d->n_hashes)
			memcpy(all + head, d->hashes, d->n_hashes * 32u);
		memcpy(word, KEY_WORD, sizeof(KEY_WORD) - 1u);
		ok = d->hash->hash(d->hash->ctx, digest, 32u, all, n) == 1
		     && (memcpy(word + sizeof(KEY_WORD) - 1u, digest, 32u),
		         d->hash->hash(d->hash->ctx, key, 32u, word, sizeof(word)) == 1);
	}
	free(all);
	fzn_file_catalog_digest_drop(d);
	return ok;
}

void fzn_file_catalog_digest_drop(fzn_file_catalog_digest_t *d)
{
	free(d->chunk);
	free(d->hashes);
	d->chunk = d->hashes = NULL;
}

/* ----------------------------------------------------------------- store */

int fzn_file_catalog_store_path(const fzn_file_catalog_store_t *store, char *out, size_t cap, const char *what)
{
	int n = snprintf(out, cap, "%s/%s", store->dir, what);

	return n > 0 && (size_t)n < cap;
}

int fzn_file_catalog_version_path(const fzn_file_catalog_store_t *store, char *out, size_t cap, uint64_t number)
{
	int n = snprintf(out, cap, "%s/versions/%012llu", store->dir, (unsigned long long)number);

	return n > 0 && (size_t)n < cap;
}

void fzn_file_catalog_set_log(fzn_file_catalog_store_t *store, struct flog_t *log)
{
	if (store)
		store->log = log;
}

/* THE STORE IS THE CALLER'S ALONE, or it is not used: owned by the
 * effective uid and no access for group or others, since the catalog says
 * as much as the files do. */
static fzn_file_catalog_err_t private_dir(const fzn_file_catalog_store_t *store, const char *path, int create)
{
	struct stat st;

	(void)store; /* its log alone, which a build without flog has not */
	if (lstat(path, &st) != 0) {
		if (errno != ENOENT || !create) {
			/* errno KEPT BEFORE THE LOG, which may change it, sec 2065. */
			const int why = errno;

			CATALOG_LOG(store->log, "file_catalog/store", FLOG_ERR, "could not look at the store %s: %s",
			            path, strerror(why));
			return why == ENOENT ? FZN_FILE_CATALOG_ERR_ABSENT : FZN_FILE_CATALOG_ERR_STORE;
		}
		if (mkdir(path, 0700) != 0 || lstat(path, &st) != 0) {
			CATALOG_LOG(store->log, "file_catalog/store", FLOG_ERR, "could not make the store %s: %s",
			            path, strerror(errno));
			return FZN_FILE_CATALOG_ERR_STORE;
		}
		CATALOG_LOG(store->log, "file_catalog/store", FLOG_INFO, "made the store %s, mode 0700", path);
	}
	if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 077u) != 0) {
		CATALOG_LOG(store->log, "file_catalog/store", FLOG_ERR,
		            "refused the store %s: %s, uid %u, mode %04o; it must be a directory of uid %u, mode 0700",
		            path, S_ISDIR(st.st_mode) ? "a directory" : "not a directory", (unsigned)st.st_uid,
		            (unsigned)(st.st_mode & 07777u), (unsigned)geteuid());
		return FZN_FILE_CATALOG_ERR_EXPOSED;
	}
	return FZN_FILE_CATALOG_OK;
}

static uint64_t latest_version(const fzn_file_catalog_store_t *store, const char *dir)
{
	DIR *d = opendir(dir);
	struct dirent *de;
	uint64_t most = 0;

	(void)store;
	if (!d)
		return 0;
	while ((de = readdir(d)) != NULL) {
		char *end;
		unsigned long long n;

		if (strlen(de->d_name) != 12u)
			continue;
		n = strtoull(de->d_name, &end, 10);
		if (*end == '\0' && n > most)
			most = n;
	}
	closedir(d);
	CATALOG_LOG(store->log, "file_catalog/store", FLOG_DEBUG, "the store's newest version is %llu",
	            (unsigned long long)most);
	return most;
}

fzn_file_catalog_err_t fzn_file_catalog_store_open(fzn_file_catalog_store_t *store, const char *dir, int create,
                                                   const fzn_hash_ops_t *hash, const fzn_aead_ops_t *aead,
                                                   const fzn_random_ops_t *rng)
{
	char path[FZN_FILE_CATALOG_DIR_MAX + 32u];
	fzn_file_catalog_err_t err;
	struct flog_t *log;

	if (!store || !dir || dir[0] != '/' || !hash || !aead || !rng || strlen(dir) >= FZN_FILE_CATALOG_DIR_MAX)
		return FZN_FILE_CATALOG_ERR_MALFORMED;
	log = store->log;
	memset(store, 0, sizeof(*store));
	store->log = log;
	strcpy(store->dir, dir);
	store->hash = hash;
	store->piece_max = FZN_FILE_CATALOG_PIECE_MAX;
	store->deltas_max = FZN_FILE_CATALOG_DELTAS_MAX;
	store->delta_share = FZN_FILE_CATALOG_DELTA_SHARE;
	if ((err = private_dir(store, dir, create)) != FZN_FILE_CATALOG_OK)
		return err;
	if (!fzn_file_catalog_store_path(store, path, sizeof(path), "versions")
	    || (err = private_dir(store, path, 1)) != FZN_FILE_CATALOG_OK)
		return err ? err : FZN_FILE_CATALOG_ERR_MALFORMED;
	store->latest = latest_version(store, path);
	if (!fzn_file_catalog_store_path(store, path, sizeof(path), "blobs")
	    || (err = private_dir(store, path, 1)) != FZN_FILE_CATALOG_OK)
		return err ? err : FZN_FILE_CATALOG_ERR_MALFORMED;
	if (fzn_node_files_init(&store->files, path, hash, aead, rng) != FZN_NODE_FILES_OK) {
		CATALOG_LOG(store->log, "file_catalog/store", FLOG_ERR, "could not open the blobs of %s", dir);
		return FZN_FILE_CATALOG_ERR_STORE;
	}
	return FZN_FILE_CATALOG_OK;
}

void fzn_file_catalog_store_look(fzn_file_catalog_store_t *store)
{
	char path[FZN_FILE_CATALOG_DIR_MAX + 32u];
	uint64_t was;

	if (!store || !fzn_file_catalog_store_path(store, path, sizeof(path), "versions"))
		return;
	was = store->latest;
	store->latest = latest_version(store, path);
	if (store->latest != was)
		CATALOG_LOG(store->log, "file_catalog/store", FLOG_INFO,
		            "the version %llu of %s was made while its lock was waited for; it was %llu as the store was opened",
		            (unsigned long long)store->latest, store->dir, (unsigned long long)was);
}

void fzn_file_catalog_store_close(fzn_file_catalog_store_t *store)
{
	if (store)
		fzn_node_files_release(&store->files);
}

/* ---------------------------------------------------------------- writer */

#define OUT_CAP (1024u * 1024u)

static int flush_out(fzn_file_catalog_writer_t *w)
{
	size_t at = 0;

	while (at < w->out_len) {
		ssize_t n = write(w->fd, w->out + at, w->out_len - at);

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0) {
			CATALOG_LOG(w->log, "file_catalog/store", FLOG_ERR, "could not write the version %s: %s",
			            w->path, n < 0 ? strerror(errno) : "nothing written");
			w->failed = 1;
			return 0;
		}
		at += (size_t)n;
	}
	w->out_len = 0;
	return 1;
}

/* A FRAME BUILT at `w->buf + 32`, folded into the chain and queued. */
static int emit_frame(fzn_file_catalog_writer_t *w, uint32_t wrote)
{
	if (!fzn_file_catalog_chain_fold(w->hash, w->buf, wrote)) {
		w->failed = 1;
		return 0;
	}
	if (w->out_len + wrote > OUT_CAP && !flush_out(w))
		return 0;
	memcpy(w->out + w->out_len, w->buf + 32u, wrote);
	w->out_len += wrote;
	return 1;
}

/* A FRAME of `kind` round the body built in `w->body`, folded into the
 * chain and queued -- or, while a delta holds a path's items, kept beside
 * them until the path ends. */
static int put_frame(fzn_file_catalog_writer_t *w, fzn_file_catalog_row_frame_kind_t kind, uint32_t body_len)
{
	uint32_t wrote = 0;

	if (w->failed)
		return 0;
	if (fzn_file_catalog_row_frame_build(w->buf + 32u, FZN_FILE_CATALOG_FRAME_ROOM - 32u, kind, w->body, body_len, &wrote)
	    != SITU_OK) {
		w->failed = 1;
		return 0;
	}
	if (!w->holding)
		return emit_frame(w, wrote);
	if (w->group_len + wrote > w->group_cap) {
		size_t cap = w->group_cap ? w->group_cap : 4096u;
		uint8_t *grown;

		while (cap < w->group_len + wrote)
			cap *= 2u;
		if (!(grown = realloc(w->group, cap))) {
			w->failed = 1;
			return 0;
		}
		w->group = grown;
		w->group_cap = cap;
	}
	memcpy(w->group + w->group_len, w->buf + 32u, wrote);
	w->group_len += wrote;
	return 1;
}

int fzn_file_catalog_writer_open(fzn_file_catalog_writer_t *w, const fzn_file_catalog_store_t *store, uint64_t number, uint64_t made_us,
                   uint64_t device, const char *root)
{
	uint32_t wrote = 0;
	size_t root_len = strlen(root);

	memset(w, 0, sizeof(*w));
	w->fd = -1;
	w->hash = store->hash;
	w->log = store->log;
	w->made_us = made_us;
	w->device = device;
	if (root_len >= sizeof(w->root))
		return 0;
	memcpy(w->root, root, root_len + 1u);
	if (!fzn_file_catalog_store_path(store, w->path, sizeof(w->path), "versions/.making"))
		return 0;
	w->buf = malloc(FZN_FILE_CATALOG_FRAME_ROOM);
	w->body = malloc(FZN_FILE_CATALOG_BODY_MAX);
	w->out = malloc(OUT_CAP);
	if (!w->buf || !w->body || !w->out || !fzn_file_catalog_chain_start(w->hash, w->buf)) {
		fzn_file_catalog_writer_abandon(w);
		return 0;
	}
	(void)unlink(w->path);
	if ((w->fd = open(w->path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600)) < 0) {
		CATALOG_LOG(w->log, "file_catalog/store", FLOG_ERR, "could not make the working version %s: %s",
		            w->path, strerror(errno));
		fzn_file_catalog_writer_abandon(w);
		return 0;
	}
	if (fzn_file_catalog_row_head_build(w->body, FZN_FILE_CATALOG_BODY_MAX, (const uint8_t *)FZN_FILE_CATALOG_MAGIC, 1u, number, made_us,
	                                    device, (const uint8_t *)root, (uint32_t)root_len, &wrote)
	            != SITU_OK
	    || !put_frame(w, FZN_FILE_CATALOG_ROW_FRAME_KIND_HEAD, wrote)) {
		fzn_file_catalog_writer_abandon(w);
		return 0;
	}
	return 1;
}

int fzn_file_catalog_writer_entry(fzn_file_catalog_writer_t *w, const fzn_file_catalog_entry_t *e)
{
	uint32_t wrote = 0;

	if (w->failed || e->n_xattrs > 65535u || e->n_extents > 0xffffffffu || e->n_pieces > 0xffffffffu)
		return 0;
	if (fzn_file_catalog_row_entry_build(
	            w->body, FZN_FILE_CATALOG_BODY_MAX, (fzn_file_catalog_row_kind_of_t)e->type, (uint16_t)e->mode, e->uid, e->gid,
	            e->nlink, e->link_group, e->inode, e->device, e->rdev_major, e->rdev_minor, e->size, e->atime.s,
	            e->atime.ns, e->mtime.s, e->mtime.ns, e->ctime.s, e->ctime.ns, (uint8_t)e->birth_known,
	            e->birth.s, e->birth.ns, (uint8_t)e->flags_known, e->flags, (uint8_t)e->mount,
	            (uint8_t)e->sparse, (fzn_file_catalog_row_content_t)e->content, (uint16_t)e->n_xattrs,
	            (uint32_t)e->n_extents, (uint32_t)e->n_pieces, (const uint8_t *)e->user,
	            (uint32_t)strlen(e->user), (const uint8_t *)e->group, (uint32_t)strlen(e->group),
	            (const uint8_t *)(e->target ? e->target : ""), (uint32_t)e->target_len, (const uint8_t *)e->path,
	            (uint32_t)e->path_len, &wrote)
	            != SITU_OK
	    || !put_frame(w, FZN_FILE_CATALOG_ROW_FRAME_KIND_ENTRY, wrote))
		return w->failed = 1, 0;
	for (size_t i = 0; i < e->n_xattrs; i++)
		if (fzn_file_catalog_row_xattr_build(w->body, FZN_FILE_CATALOG_BODY_MAX, (const uint8_t *)e->xattrs[i].name,
		                                     (uint32_t)strlen(e->xattrs[i].name), e->xattrs[i].value,
		                                     (uint32_t)e->xattrs[i].value_len, &wrote)
		            != SITU_OK
		    || !put_frame(w, FZN_FILE_CATALOG_ROW_FRAME_KIND_XATTR, wrote))
			return w->failed = 1, 0;
	for (size_t i = 0; i < e->n_extents; i++)
		if (fzn_file_catalog_row_extent_build(w->body, FZN_FILE_CATALOG_BODY_MAX, e->extents[i].offset, e->extents[i].length,
		                                      &wrote)
		            != SITU_OK
		    || !put_frame(w, FZN_FILE_CATALOG_ROW_FRAME_KIND_EXTENT, wrote))
			return w->failed = 1, 0;
	for (size_t i = 0; i < e->n_pieces; i++)
		if (fzn_file_catalog_row_piece_build(w->body, FZN_FILE_CATALOG_BODY_MAX, (uint8_t)(e->pieces[i].present ? 1 : 0),
		                                     e->pieces[i].length, e->pieces[i].digest, e->pieces[i].root,
		                                     e->pieces[i].key, &wrote)
		            != SITU_OK
		    || !put_frame(w, FZN_FILE_CATALOG_ROW_FRAME_KIND_PIECE, wrote))
			return w->failed = 1, 0;
	if (w->holding)
		w->group_entries++;
	else
		w->entries++;
	return 1;
}

int fzn_file_catalog_writer_unread(fzn_file_catalog_writer_t *w, const char *path, size_t path_len, int step, int error)
{
	uint32_t wrote = 0;

	if (fzn_file_catalog_row_unread_build(w->body, FZN_FILE_CATALOG_BODY_MAX, (uint32_t)error, (uint8_t)step,
	                                      (const uint8_t *)path, (uint32_t)path_len, &wrote)
	            != SITU_OK
	    || !put_frame(w, FZN_FILE_CATALOG_ROW_FRAME_KIND_UNREAD, wrote))
		return w->failed = 1, 0;
	return 1;
}

/* ------------------------------------------------------------- a delta */

/* EVERY FIELD A VERSION WRITES the same in both: a delta leaves a path to
 * its base only where a reading of it gives the very items a whole version
 * would. */
static int entry_same(const fzn_file_catalog_entry_t *a, const fzn_file_catalog_entry_t *b)
{
	if (a->step != b->step || a->error != b->error || a->path_len != b->path_len
	    || memcmp(a->path, b->path, a->path_len) != 0)
		return 0;
	if (a->step)
		return 1;
	if (a->type != b->type || a->mode != b->mode || a->uid != b->uid || a->gid != b->gid || a->nlink != b->nlink
	    || a->link_group != b->link_group || a->inode != b->inode || a->device != b->device
	    || a->rdev_major != b->rdev_major || a->rdev_minor != b->rdev_minor || a->size != b->size
	    || a->atime.s != b->atime.s || a->atime.ns != b->atime.ns || a->mtime.s != b->mtime.s
	    || a->mtime.ns != b->mtime.ns || a->ctime.s != b->ctime.s || a->ctime.ns != b->ctime.ns
	    || a->birth_known != b->birth_known || a->birth.s != b->birth.s || a->birth.ns != b->birth.ns
	    || a->flags_known != b->flags_known || a->flags != b->flags || a->mount != b->mount || a->sparse != b->sparse
	    || a->content != b->content || strcmp(a->user, b->user) != 0 || strcmp(a->group, b->group) != 0
	    || a->target_len != b->target_len
	    || (a->target_len && memcmp(a->target, b->target, a->target_len) != 0) || a->n_xattrs != b->n_xattrs
	    || a->n_extents != b->n_extents || a->n_pieces != b->n_pieces)
		return 0;
	for (size_t i = 0; i < a->n_xattrs; i++)
		if (strcmp(a->xattrs[i].name, b->xattrs[i].name) != 0 || a->xattrs[i].value_len != b->xattrs[i].value_len
		    || memcmp(a->xattrs[i].value, b->xattrs[i].value, a->xattrs[i].value_len) != 0)
			return 0;
	for (size_t i = 0; i < a->n_extents; i++)
		if (a->extents[i].offset != b->extents[i].offset || a->extents[i].length != b->extents[i].length)
			return 0;
	for (size_t i = 0; i < a->n_pieces; i++)
		if (!a->pieces[i].present != !b->pieces[i].present || a->pieces[i].length != b->pieces[i].length
		    || memcmp(a->pieces[i].digest, b->pieces[i].digest, 32u) != 0
		    || memcmp(a->pieces[i].root, b->pieces[i].root, 32u) != 0
		    || memcmp(a->pieces[i].key, b->pieces[i].key, 32u) != 0)
			return 0;
	return 1;
}

/* THE PATH HELD, ended: its items written where one differed or the base
 * had one no longer here, a `gone` where it has none left. */
static int group_end(fzn_file_catalog_writer_t *w)
{
	uint32_t wrote = 0;

	if (!w->group_open)
		return 1;
	w->group_open = 0;
	if (w->group_changed && !w->failed) {
		w->paths++;
		if (w->group_len) {
			size_t at = 0;

			while (at < w->group_len) {
				uint32_t n = 5u + (((uint32_t)w->group[at + 1u] << 24) | ((uint32_t)w->group[at + 2u] << 16)
				                   | ((uint32_t)w->group[at + 3u] << 8) | (uint32_t)w->group[at + 4u]);

				memcpy(w->buf + 32u, w->group + at, n);
				if (!emit_frame(w, n))
					break;
				at += n;
			}
			w->entries += w->group_entries;
		} else if (fzn_file_catalog_row_gone_build(w->body, FZN_FILE_CATALOG_BODY_MAX, (const uint8_t *)w->group_path,
		                                           (uint32_t)w->group_path_len, &wrote)
		                   != SITU_OK
		           || !put_frame(w, FZN_FILE_CATALOG_ROW_FRAME_KIND_GONE, wrote)) {
			w->failed = 1;
		}
	}
	w->group_len = 0;
	w->group_entries = 0;
	w->group_changed = 0;
	return !w->failed;
}

/* THE PATH OF THE NEXT ITEM: the one held goes on, or ends and this one is
 * held. */
static int group_at(fzn_file_catalog_writer_t *w, const char *path, size_t len)
{
	if (w->group_open && w->group_path_len == len && memcmp(w->group_path, path, len) == 0)
		return 1;
	if (!group_end(w))
		return 0;
	if (!w->group_path && !(w->group_path = malloc(FZN_FILE_CATALOG_PATH_MAX + 1u)))
		return w->failed = 1, 0;
	if (len > FZN_FILE_CATALOG_PATH_MAX)
		return w->failed = 1, 0;
	memcpy(w->group_path, path, len);
	w->group_path[len] = '\0';
	w->group_path_len = len;
	w->group_open = 1;
	return 1;
}

int fzn_file_catalog_writer_item(fzn_file_catalog_writer_t *w, const fzn_file_catalog_entry_t *e,
                                 const fzn_file_catalog_entry_t *was)
{
	int ok;

	if (w->failed)
		return 0;
	if (!w->delta)
		return e->step ? fzn_file_catalog_writer_unread(w, e->path, e->path_len, e->step, (int)e->error)
		               : fzn_file_catalog_writer_entry(w, e);
	if (!group_at(w, e->path, e->path_len))
		return 0;
	if (!e->step)
		w->offered++;
	if (!was || !entry_same(e, was))
		w->group_changed = 1;
	w->holding = 1;
	ok = e->step ? fzn_file_catalog_writer_unread(w, e->path, e->path_len, e->step, (int)e->error)
	             : fzn_file_catalog_writer_entry(w, e);
	w->holding = 0;
	return ok;
}

int fzn_file_catalog_writer_gone(fzn_file_catalog_writer_t *w, const fzn_file_catalog_entry_t *was)
{
	if (w->failed)
		return 0;
	if (!w->delta)
		return 1;
	if (!group_at(w, was->path, was->path_len))
		return 0;
	w->group_changed = 1;
	return 1;
}

int fzn_file_catalog_version_base(const fzn_file_catalog_store_t *store, uint64_t number, uint64_t *base)
{
	char path[FZN_FILE_CATALOG_DIR_MAX + 64u];
	fzn_file_catalog_reader_t r;

	if (!fzn_file_catalog_version_path(store, path, sizeof(path), number)
	    || open_file(store, path, number, &r, HEAD_AHEAD) != FZN_FILE_CATALOG_OK)
		return 0;
	*base = r.base_number;
	fzn_file_catalog_reader_close(&r);
	return 1;
}

int fzn_file_catalog_version_tail(const fzn_file_catalog_store_t *store, uint64_t number, uint32_t *depth,
                                  uint8_t digest[32])
{
	char path[FZN_FILE_CATALOG_DIR_MAX + 64u];
	fzn_file_catalog_reader_t r;
	uint8_t tail[5u + FZN_FILE_CATALOG_ROW_END_SIZE_FIXED];
	situ_msg_t msg;
	situ_view_t v;
	struct stat st;
	int ok = 0;

	if (!fzn_file_catalog_version_path(store, path, sizeof(path), number)
	    || open_file(store, path, number, &r, HEAD_AHEAD) != FZN_FILE_CATALOG_OK)
		return 0;
	if (fstat(r.fd, &st) == 0 && (uint64_t)st.st_size >= sizeof(tail)
	    && pread(r.fd, tail, sizeof(tail), st.st_size - (off_t)sizeof(tail)) == (ssize_t)sizeof(tail)
	    && tail[0] == FZN_FILE_CATALOG_ROW_FRAME_KIND_END) {
		situ_msg_init(&msg, tail + 5u, FZN_FILE_CATALOG_ROW_END_SIZE_FIXED);
		if (fzn_file_catalog_row_end_view(&msg, 0u, &v) == SITU_OK) {
			memcpy(digest, fzn_file_catalog_row_end_digest_ptr(v), 32u);
			*depth = r.depth;
			ok = 1;
		}
	}
	fzn_file_catalog_reader_close(&r);
	return ok;
}

int fzn_file_catalog_writer_open_after(fzn_file_catalog_writer_t *w, const fzn_file_catalog_store_t *store, uint64_t number,
                                       uint64_t made_us, uint64_t device, const char *root, uint64_t base)
{
	uint8_t digest[32];
	uint32_t depth = 0;
	const char *whole = NULL;

	if (!base)
		whole = "it is the first";
	else if (!store->deltas_max)
		whole = "every version is written whole here";
	else if (!fzn_file_catalog_version_tail(store, base, &depth, digest))
		whole = "the version under it would not read";
	else if (depth + 1u > store->deltas_max || depth + 1u > FZN_FILE_CATALOG_DELTAS_LIMIT)
		whole = "as many deltas as are kept stand on the last whole version";
	if (whole) {
		if (!fzn_file_catalog_writer_open(w, store, number, made_us, device, root))
			return 0;
		CATALOG_LOG(store->log, "file_catalog/store", FLOG_DEBUG, "writing the version %llu whole: %s",
		            (unsigned long long)number, whole);
		return 1;
	}
	return fzn_file_catalog_writer_open_delta(w, store, number, made_us, device, root, base, depth + 1u, digest);
}

int fzn_file_catalog_writer_open_delta(fzn_file_catalog_writer_t *w, const fzn_file_catalog_store_t *store, uint64_t number,
                                       uint64_t made_us, uint64_t device, const char *root, uint64_t base,
                                       uint32_t depth, const uint8_t digest[32])
{
	uint32_t wrote = 0;

	if (!base || base >= number || !depth || depth > FZN_FILE_CATALOG_DELTAS_LIMIT
	    || !fzn_file_catalog_writer_open(w, store, number, made_us, device, root))
		return 0;
	if (fzn_file_catalog_row_base_build(w->body, FZN_FILE_CATALOG_BODY_MAX, base, depth, digest, &wrote) != SITU_OK
	    || !put_frame(w, FZN_FILE_CATALOG_ROW_FRAME_KIND_BASE, wrote)) {
		fzn_file_catalog_writer_abandon(w);
		return 0;
	}
	w->delta = 1;
	w->base = base;
	w->depth = depth;
	CATALOG_LOG(store->log, "file_catalog/store", FLOG_DEBUG, "writing the version %llu as a delta on %llu, %u deep",
	            (unsigned long long)number, (unsigned long long)base, (unsigned)w->depth);
	return 1;
}

/* A DELTA THAT HELD TOO MUCH, written whole: version `number` read from
 * the delta just written (at `from`) and its base, into a whole version's
 * working file, named `number`. 1, or 0. */
static int write_whole(const fzn_file_catalog_store_t *store, const char *from, uint64_t number)
{
	fzn_file_catalog_writer_t whole;
	fzn_file_catalog_reader_t r;
	fzn_file_catalog_entry_t *e;
	int rc, ok;

	if (open_whole(store, from, number, &r, 0u) != FZN_FILE_CATALOG_OK)
		return 0;
	if (!fzn_file_catalog_writer_open(&whole, store, number, r.made_us, r.device, r.root)) {
		fzn_file_catalog_reader_close(&r);
		return 0;
	}
	while ((rc = fzn_file_catalog_reader_next(&r, &e)) == 1)
		if (!(e->step ? fzn_file_catalog_writer_unread(&whole, e->path, e->path_len, e->step, (int)e->error)
		              : fzn_file_catalog_writer_entry(&whole, e)))
			break;
	fzn_file_catalog_reader_close(&r);
	if (rc != 0) {
		fzn_file_catalog_writer_abandon(&whole);
		return 0;
	}
	ok = fzn_file_catalog_writer_finish(&whole, store, number);
	return ok;
}

int fzn_file_catalog_writer_finish(fzn_file_catalog_writer_t *w, const fzn_file_catalog_store_t *store, uint64_t number)
{
	char named[FZN_FILE_CATALOG_DIR_MAX + 64u], dir[FZN_FILE_CATALOG_DIR_MAX + 32u];
	uint32_t wrote = 0;
	uint8_t digest[32];
	int dfd;

	if (w->delta)
		(void)group_end(w);
	memcpy(digest, w->buf, 32u);
	if (w->failed
	    || fzn_file_catalog_row_end_build(w->body, FZN_FILE_CATALOG_BODY_MAX, w->entries, digest, &wrote) != SITU_OK
	    || !put_frame(w, FZN_FILE_CATALOG_ROW_FRAME_KIND_END, wrote) || !flush_out(w)
	    || !fzn_file_catalog_version_path(store, named, sizeof(named), number) || fsync(w->fd) != 0
	    || fchmod(w->fd, 0400) != 0) {
		CATALOG_LOG(w->log, "file_catalog/store", FLOG_ERR, "could not finish the version %llu in %s: %s",
		            (unsigned long long)number, w->path, strerror(errno));
		fzn_file_catalog_writer_abandon(w);
		return 0;
	}
	/* A DELTA PAST ITS SHARE of the version's paths is written whole: each
	 * reading of it, and of every delta on it, would read both. */
	if (w->delta && w->paths * 100u > (uint64_t)store->delta_share * (w->offered ? w->offered : 1u)) {
		char held[FZN_FILE_CATALOG_DIR_MAX + 64u];
		int ok;

		CATALOG_LOG(w->log, "file_catalog/store", FLOG_INFO,
		            "the version %llu as a delta holds %llu paths of %llu, past %u%%: written whole",
		            (unsigned long long)number, (unsigned long long)w->paths, (unsigned long long)w->offered,
		            (unsigned)store->delta_share);
		ok = fzn_file_catalog_store_path(store, held, sizeof(held), "versions/.delta") && (unlink(held) == 0 || errno == ENOENT)
		     && rename(w->path, held) == 0;
		(void)close(w->fd);
		w->fd = -1;
		free(w->buf);
		free(w->body);
		free(w->out);
		free(w->group);
		free(w->group_path);
		w->buf = w->body = w->out = w->group = NULL;
		w->group_path = NULL;
		if (!ok) {
			CATALOG_LOG(w->log, "file_catalog/store", FLOG_ERR, "could not set the delta %s aside: %s", w->path,
			            strerror(errno));
			(void)unlink(w->path);
			return 0;
		}
		ok = write_whole(store, held, number);
		(void)unlink(held);
		return ok;
	}
	/* NEVER OVER ONE THAT IS THERE: a version once written is not changed. */
	if (link(w->path, named) != 0) {
		CATALOG_LOG(w->log, "file_catalog/store", FLOG_ERR, "could not name the version %s: %s", named,
		            strerror(errno));
		fzn_file_catalog_writer_abandon(w);
		return 0;
	}
	(void)unlink(w->path);
	(void)close(w->fd);
	w->fd = -1;
	if (fzn_file_catalog_store_path(store, dir, sizeof(dir), "versions") && (dfd = open(dir, O_RDONLY | O_DIRECTORY)) >= 0) {
		(void)fsync(dfd);
		(void)close(dfd);
	}
	free(w->buf);
	free(w->body);
	free(w->out);
	free(w->group);
	free(w->group_path);
	w->buf = w->body = w->out = w->group = NULL;
	w->group_path = NULL;
	if (w->delta)
		CATALOG_LOG(w->log, "file_catalog/store", FLOG_INFO,
		            "wrote the version %llu as a delta on %llu, %u deep: %llu paths of %llu, as %s",
		            (unsigned long long)number, (unsigned long long)w->base, (unsigned)w->depth,
		            (unsigned long long)w->paths, (unsigned long long)w->offered, named);
	else
		CATALOG_LOG(w->log, "file_catalog/store", FLOG_INFO, "wrote the version %llu, %llu entries, as %s",
		            (unsigned long long)number, (unsigned long long)w->entries, named);
	return 1;
}

void fzn_file_catalog_writer_abandon(fzn_file_catalog_writer_t *w)
{
	if (w->fd >= 0) {
		(void)close(w->fd);
		(void)unlink(w->path);
		CATALOG_LOG(w->log, "file_catalog/store", FLOG_NOTE, "let go of the working version %s", w->path);
	}
	w->fd = -1;
	free(w->buf);
	free(w->body);
	free(w->out);
	free(w->group);
	free(w->group_path);
	w->buf = w->body = w->out = w->group = NULL;
	w->group_path = NULL;
}

/* ---------------------------------------------------------------- reader */

/* A `gone` frame as the merge sees it: no step a version's notes take. */
#define GONE_STEP 0x100

static int damaged(fzn_file_catalog_reader_t *r, const char *why)
{
	CATALOG_LOG(r->log, "file_catalog/store", FLOG_ERR, "the version %llu is damaged at byte %llu: %s",
	            (unsigned long long)r->number, (unsigned long long)r->at, why);
	(void)r;
	(void)why;
	return FZN_FILE_CATALOG_ERR_DAMAGED;
}

/* `n` bytes into `r->buf + 32 + have`: 1, 0 at a clean end of file, -1. */
static int take(fzn_file_catalog_reader_t *r, size_t have, size_t n)
{
	while (n) {
		size_t k;

		if (r->in_at == r->in_len) {
			ssize_t got;

			do
				got = read(r->fd, r->in, r->in_cap);
			while (got < 0 && errno == EINTR);
			if (got < 0)
				return -1;
			if (got == 0)
				return 0;
			r->in_len = (size_t)got;
			r->in_at = 0;
		}
		k = r->in_len - r->in_at < n ? r->in_len - r->in_at : n;
		memcpy(r->buf + 32u + have, r->in + r->in_at, k);
		r->in_at += k;
		have += k;
		n -= k;
	}
	return 1;
}

/* THE NEXT FRAME into `r->buf + 32`: its kind and body. 1, or an error. */
static int next_frame(fzn_file_catalog_reader_t *r, int chain, fzn_file_catalog_row_frame_kind_t *kind,
                      situ_view_t *body, situ_msg_t *msg)
{
	uint32_t need = 0;
	situ_view_t v;
	int got;

	if ((got = take(r, 0, 5u)) != 1)
		return damaged(r, got == 0 ? "it ends before its end" : "it could not be read");
	got = (int)fzn_file_catalog_row_frame_required(r->buf + 32u, 5u, &need);
	if (got != SITU_OK && got != SITU_ERR_TRUNCATED)
		return damaged(r, "a frame's length is not one");
	if (need > 5u + FZN_FILE_CATALOG_BODY_MAX)
		return damaged(r, "a frame is longer than any");
	if (need > 5u && (got = take(r, 5u, need - 5u)) != 1)
		return damaged(r, "it ends inside a frame");
	situ_msg_init(msg, r->buf + 32u, need);
	if (fzn_file_catalog_row_frame_view(msg, 0u, need, &v) != SITU_OK
	    || fzn_file_catalog_row_frame_validate(v) != SITU_OK)
		return damaged(r, "a frame is not one");
	*kind = fzn_file_catalog_row_frame_what_get(v);
	situ_msg_init(msg, r->buf + 32u + 5u, need - 5u);
	body->base = r->buf + 32u + 5u;
	body->limit = need - 5u;
	r->at += need;
	if (chain && *kind != FZN_FILE_CATALOG_ROW_FRAME_KIND_END && !fzn_file_catalog_chain_fold(r->hash, r->buf, need))
		return damaged(r, "it could not be hashed");
	return 1;
}

/* A PATH AS A RESTORE MAY USE IT: relative, its parts neither empty, `.`
 * nor `..`, no NUL in it. */
static int path_ok(const uint8_t *p, size_t n)
{
	size_t at = 0;

	if (n == 0)
		return 1;
	while (at <= n) {
		size_t end = at;

		while (end < n && p[end] != '/') {
			if (p[end] == 0)
				return 0;
			end++;
		}
		if (end == at || (end - at == 1u && p[at] == '.')
		    || (end - at == 2u && p[at] == '.' && p[at + 1u] == '.'))
			return 0;
		at = end + 1u;
	}
	return 1;
}

/* THE NEXT FRAME'S KIND, not taken: 0 at the end of the file or where it
 * could not be read. */
static int peek_kind(fzn_file_catalog_reader_t *r)
{
	if (r->in_at == r->in_len) {
		ssize_t got;

		do
			got = read(r->fd, r->in, r->in_cap);
		while (got < 0 && errno == EINTR);
		if (got <= 0)
			return 0;
		r->in_len = (size_t)got;
		r->in_at = 0;
	}
	return r->in[r->in_at];
}

/* ONE VERSION'S OWN FILE opened at `path`: its head read, and a delta's
 * base frame after it. */
/* A VERSION'S FILE OPENED, its head read (and its base frame, a delta's),
 * reading ahead at most `ahead` bytes at a time: IN_CAP for a reading,
 * HEAD_AHEAD where only the head is wanted (sec 2103). */
static fzn_file_catalog_err_t open_file(const fzn_file_catalog_store_t *store, const char *path, uint64_t number,
                                        fzn_file_catalog_reader_t *r, size_t ahead)
{
	fzn_file_catalog_row_frame_kind_t kind;
	situ_view_t body, v;
	situ_msg_t msg;
	struct stat st;
	int rc;

	memset(r, 0, sizeof(*r));
	r->fd = -1;
	r->hash = store->hash;
	r->log = store->log;
	r->number = number;
	if ((r->fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)) < 0) {
		/* errno KEPT BEFORE THE LOG, which may change it, sec 2065. */
		const int why = errno;

		CATALOG_LOG(store->log, "file_catalog/store", FLOG_NOTE, "no version %llu to read at %s: %s",
		            (unsigned long long)number, path, strerror(why));
		return why == ENOENT ? FZN_FILE_CATALOG_ERR_ABSENT : FZN_FILE_CATALOG_ERR_STORE;
	}
	/* A DELTA IS SMALL: a read-ahead no larger than its file, since a
	 * reading of a version holds one for every file under it. */
	r->in_cap = fstat(r->fd, &st) == 0 && st.st_size >= 0 && (uint64_t)st.st_size < ahead ? (size_t)st.st_size + 1u
	                                                                                       : ahead;
	r->cap = FZN_FILE_CATALOG_FRAME_ROOM;
	r->buf = malloc(r->cap);
	r->in = malloc(r->in_cap);
	r->path_buf = malloc(FZN_FILE_CATALOG_PATH_MAX + 1u);
	r->target_buf = malloc(4096u);
	if (!r->buf || !r->in || !r->path_buf || !r->target_buf || !fzn_file_catalog_chain_start(r->hash, r->buf)) {
		fzn_file_catalog_reader_close(r);
		return FZN_FILE_CATALOG_ERR_MEMORY;
	}
	if ((rc = next_frame(r, 1, &kind, &body, &msg)) != 1) {
		fzn_file_catalog_reader_close(r);
		return (fzn_file_catalog_err_t)rc;
	}
	if (kind != FZN_FILE_CATALOG_ROW_FRAME_KIND_HEAD
	    || fzn_file_catalog_row_head_view(&msg, 0u, body.limit, &v) != SITU_OK
	    || fzn_file_catalog_row_head_validate(v) != SITU_OK
	    || memcmp(fzn_file_catalog_row_head_magic_ptr(v), FZN_FILE_CATALOG_MAGIC, 8u) != 0
	    || fzn_file_catalog_row_head_number_get(v) != number) {
		rc = damaged(r, "its head is not a file catalog version's");
		fzn_file_catalog_reader_close(r);
		return (fzn_file_catalog_err_t)rc;
	}
	r->made_us = fzn_file_catalog_row_head_made_us_get(v);
	r->device = fzn_file_catalog_row_head_device_get(v);
	memcpy(r->root, fzn_file_catalog_row_head_root_ptr(v), fzn_file_catalog_row_head_root_len(v));
	r->root[fzn_file_catalog_row_head_root_len(v)] = '\0';
	if (peek_kind(r) == FZN_FILE_CATALOG_ROW_FRAME_KIND_BASE) {
		if ((rc = next_frame(r, 1, &kind, &body, &msg)) != 1) {
			fzn_file_catalog_reader_close(r);
			return (fzn_file_catalog_err_t)rc;
		}
		if (body.limit != FZN_FILE_CATALOG_ROW_BASE_SIZE_FIXED || fzn_file_catalog_row_base_view(&msg, 0u, &v) != SITU_OK
		    || fzn_file_catalog_row_base_validate(v) != SITU_OK || fzn_file_catalog_row_base_number_get(v) >= number) {
			rc = damaged(r, "its base is not one");
			fzn_file_catalog_reader_close(r);
			return (fzn_file_catalog_err_t)rc;
		}
		r->base_number = fzn_file_catalog_row_base_number_get(v);
		r->depth = fzn_file_catalog_row_base_depth_get(v);
		memcpy(r->base_digest, fzn_file_catalog_row_base_digest_ptr(v), 32u);
	}
	return FZN_FILE_CATALOG_OK;
}

static fzn_file_catalog_err_t open_whole(const fzn_file_catalog_store_t *store, const char *path, uint64_t number,
                                         fzn_file_catalog_reader_t *r, unsigned below)
{
	fzn_file_catalog_reader_t *d, *b;
	fzn_file_catalog_err_t err;
	char base_path[FZN_FILE_CATALOG_DIR_MAX + 64u];
	uint32_t base_depth;

	if ((err = open_file(store, path, number, r, IN_CAP)) != FZN_FILE_CATALOG_OK || !r->base_number)
		return err;
	/* A DELTA: its own file read beside its base, read whole in turn. */
	if (below >= FZN_FILE_CATALOG_DELTAS_LIMIT) {
		err = (fzn_file_catalog_err_t)damaged(r, "more deltas stand under it than any version has");
		fzn_file_catalog_reader_close(r);
		return err;
	}
	d = malloc(sizeof(*d));
	b = malloc(sizeof(*b));
	if (!d || !b) {
		free(d);
		free(b);
		fzn_file_catalog_reader_close(r);
		return FZN_FILE_CATALOG_ERR_MEMORY;
	}
	*d = *r;
	memset(r, 0, sizeof(*r));
	r->fd = -1;
	r->hash = d->hash;
	r->log = d->log;
	r->number = number;
	r->made_us = d->made_us;
	r->device = d->device;
	memcpy(r->root, d->root, sizeof(r->root));
	r->base_number = d->base_number;
	r->depth = d->depth;
	memcpy(r->base_digest, d->base_digest, 32u);
	r->delta = d;
	if (!(r->group = malloc(FZN_FILE_CATALOG_PATH_MAX + 1u))) {
		free(b);
		fzn_file_catalog_reader_close(r);
		return FZN_FILE_CATALOG_ERR_MEMORY;
	}
	if (!fzn_file_catalog_version_path(store, base_path, sizeof(base_path), d->base_number)
	    || (err = open_whole(store, base_path, d->base_number, b, below + 1u)) != FZN_FILE_CATALOG_OK) {
		CATALOG_LOG(store->log, "file_catalog/store", FLOG_ERR,
		            "the version %llu is a delta on the version %llu, which would not read: %s",
		            (unsigned long long)number, (unsigned long long)d->base_number,
		            fzn_file_catalog_err_str(err ? err : FZN_FILE_CATALOG_ERR_MALFORMED));
		free(b);
		fzn_file_catalog_reader_close(r);
		return err == FZN_FILE_CATALOG_ERR_ABSENT || !err ? FZN_FILE_CATALOG_ERR_DAMAGED : err;
	}
	r->base = b;
	base_depth = b->delta ? b->depth : 0u;
	if (d->depth != base_depth + 1u || strcmp(b->root, d->root) != 0) {
		err = (fzn_file_catalog_err_t)damaged(r, "its base is not the version it names");
		fzn_file_catalog_reader_close(r);
		return err;
	}
	return FZN_FILE_CATALOG_OK;
}

fzn_file_catalog_err_t fzn_file_catalog_reader_open(const fzn_file_catalog_store_t *store, uint64_t number,
                                                    fzn_file_catalog_reader_t *r)
{
	char path[FZN_FILE_CATALOG_DIR_MAX + 64u];

	if (!store || !r)
		return FZN_FILE_CATALOG_ERR_MALFORMED;
	memset(r, 0, sizeof(*r));
	r->fd = -1;
	r->number = number;
	r->log = store->log;
	if (!number || !fzn_file_catalog_version_path(store, path, sizeof(path), number))
		return FZN_FILE_CATALOG_ERR_ABSENT;
	return open_whole(store, path, number, r, 0u);
}

fzn_file_catalog_err_t fzn_file_catalog_version_made(const fzn_file_catalog_store_t *store, uint64_t number,
                                                     uint64_t *made_us)
{
	char path[FZN_FILE_CATALOG_DIR_MAX + 64u];
	fzn_file_catalog_reader_t r;
	fzn_file_catalog_err_t err;

	if (!store || !number || !made_us || !fzn_file_catalog_version_path(store, path, sizeof(path), number))
		return FZN_FILE_CATALOG_ERR_MALFORMED;
	if ((err = open_file(store, path, number, &r, HEAD_AHEAD)) != FZN_FILE_CATALOG_OK)
		return err;
	*made_us = r.made_us;
	fzn_file_catalog_reader_close(&r);
	return FZN_FILE_CATALOG_OK;
}

fzn_file_catalog_err_t fzn_file_catalog_version_size(const fzn_file_catalog_store_t *store, uint64_t number,
                                                     uint64_t *own, uint64_t *read, uint32_t *depth)
{
	fzn_file_catalog_reader_t r;
	fzn_file_catalog_err_t err;
	uint64_t total = 0, first = 0;
	uint32_t d = 0;
	int top = 1;

	if (!store)
		return FZN_FILE_CATALOG_ERR_MALFORMED;
	while (number) {
		char path[FZN_FILE_CATALOG_DIR_MAX + 64u];
		struct stat st;
		uint64_t next;

		if (!fzn_file_catalog_version_path(store, path, sizeof(path), number))
			return FZN_FILE_CATALOG_ERR_MALFORMED;
		if ((err = open_file(store, path, number, &r, HEAD_AHEAD)) != FZN_FILE_CATALOG_OK)
			return err;
		if (fstat(r.fd, &st) != 0) {
			fzn_file_catalog_reader_close(&r);
			return FZN_FILE_CATALOG_ERR_STORE;
		}
		if (top) {
			first = (uint64_t)st.st_size;
			d = r.depth;
			top = 0;
		}
		total += (uint64_t)st.st_size;
		next = r.base_number;
		fzn_file_catalog_reader_close(&r);
		number = next;
	}
	if (own)
		*own = first;
	if (read)
		*read = total;
	if (depth)
		*depth = d;
	return FZN_FILE_CATALOG_OK;
}

static int grow(void **p, size_t *cap, size_t want, size_t size)
{
	void *grown;
	size_t n = *cap ? *cap : 8u;

	if (want <= *cap)
		return 1;
	while (n < want)
		n *= 2u;
	if (!(grown = realloc(*p, n * size)))
		return 0;
	*p = grown;
	*cap = n;
	return 1;
}

static void clear_xattrs(fzn_file_catalog_reader_t *r)
{
	for (size_t i = 0; i < r->item.n_xattrs; i++) {
		free(r->item.xattrs[i].name);
		free(r->item.xattrs[i].value);
		r->item.xattrs[i].name = NULL;
		r->item.xattrs[i].value = NULL;
	}
	r->item.n_xattrs = 0;
}

static int read_parts(fzn_file_catalog_reader_t *r, int chain, size_t xattrs, size_t extents, size_t pieces)
{
	fzn_file_catalog_entry_t *e = &r->item;
	fzn_file_catalog_row_frame_kind_t kind;
	situ_view_t body, v;
	situ_msg_t msg;
	int rc;

	/* ROOM MADE AS EACH IS READ, not for as many as the entry says: that is a
	 * number the version's maker wrote, and 4 thousand million pieces that are
	 * not there asked for 448 GB (sec 2132). */
	for (size_t i = 0; i < xattrs; i++) {
		fzn_file_catalog_xattr_t *x;
		size_t nl, vl;

		if (!grow((void **)&e->xattrs, &r->xattr_cap, i + 1u, sizeof(*e->xattrs)))
			return FZN_FILE_CATALOG_ERR_MEMORY;
		x = &e->xattrs[i];
		if ((rc = next_frame(r, chain, &kind, &body, &msg)) != 1)
			return rc;
		if (kind != FZN_FILE_CATALOG_ROW_FRAME_KIND_XATTR
		    || fzn_file_catalog_row_xattr_view(&msg, 0u, body.limit, &v) != SITU_OK
		    || fzn_file_catalog_row_xattr_validate(v) != SITU_OK)
			return damaged(r, "an entry's extended attribute is not one");
		nl = fzn_file_catalog_row_xattr_name_len(v);
		vl = fzn_file_catalog_row_xattr_value_len(v);
		if (memchr(fzn_file_catalog_row_xattr_name_ptr(v), 0, nl))
			return damaged(r, "an extended attribute's name holds a NUL");
		x->name = malloc(nl + 1u);
		x->value = malloc(vl + 1u);
		e->n_xattrs++;
		if (!x->name || !x->value)
			return FZN_FILE_CATALOG_ERR_MEMORY;
		memcpy(x->name, fzn_file_catalog_row_xattr_name_ptr(v), nl);
		x->name[nl] = '\0';
		memcpy(x->value, fzn_file_catalog_row_xattr_value_ptr(v), vl);
		x->value_len = vl;
	}
	for (size_t i = 0; i < extents; i++) {
		if (!grow((void **)&e->extents, &r->extent_cap, i + 1u, sizeof(*e->extents)))
			return FZN_FILE_CATALOG_ERR_MEMORY;
		if ((rc = next_frame(r, chain, &kind, &body, &msg)) != 1)
			return rc;
		if (kind != FZN_FILE_CATALOG_ROW_FRAME_KIND_EXTENT || body.limit != FZN_FILE_CATALOG_ROW_EXTENT_SIZE_FIXED
		    || fzn_file_catalog_row_extent_view(&msg, 0u, &v) != SITU_OK
		    || fzn_file_catalog_row_extent_validate(v) != SITU_OK)
			return damaged(r, "an entry's extent is not one");
		e->extents[i].offset = fzn_file_catalog_row_extent_offset_get(v);
		e->extents[i].length = fzn_file_catalog_row_extent_length_get(v);
	}
	e->n_extents = extents;
	for (size_t i = 0; i < pieces; i++) {
		if (!grow((void **)&e->pieces, &r->piece_cap, i + 1u, sizeof(*e->pieces)))
			return FZN_FILE_CATALOG_ERR_MEMORY;
		if ((rc = next_frame(r, chain, &kind, &body, &msg)) != 1)
			return rc;
		if (kind != FZN_FILE_CATALOG_ROW_FRAME_KIND_PIECE || body.limit != FZN_FILE_CATALOG_ROW_PIECE_SIZE_FIXED
		    || fzn_file_catalog_row_piece_view(&msg, 0u, &v) != SITU_OK
		    || fzn_file_catalog_row_piece_validate(v) != SITU_OK)
			return damaged(r, "an entry's piece is not one");
		e->pieces[i].present = fzn_file_catalog_row_piece_present_get(v);
		e->pieces[i].length = fzn_file_catalog_row_piece_length_get(v);
		memcpy(e->pieces[i].digest, fzn_file_catalog_row_piece_digest_ptr(v), 32u);
		memcpy(e->pieces[i].root, fzn_file_catalog_row_piece_root_ptr(v), 32u);
		memcpy(e->pieces[i].key, fzn_file_catalog_row_piece_key_ptr(v), 32u);
	}
	e->n_pieces = pieces;
	return 1;
}

static void read_entry(fzn_file_catalog_entry_t *e, situ_view_t v)
{
	size_t n;

	e->step = 0;
	e->error = 0;
	e->type = (fzn_file_catalog_type_t)fzn_file_catalog_row_entry_type_get(v);
	e->mode = fzn_file_catalog_row_entry_mode_get(v);
	e->uid = fzn_file_catalog_row_entry_uid_get(v);
	e->gid = fzn_file_catalog_row_entry_gid_get(v);
	e->nlink = fzn_file_catalog_row_entry_nlink_get(v);
	e->link_group = fzn_file_catalog_row_entry_link_group_get(v);
	e->inode = fzn_file_catalog_row_entry_inode_get(v);
	e->device = fzn_file_catalog_row_entry_device_get(v);
	e->rdev_major = fzn_file_catalog_row_entry_rdev_major_get(v);
	e->rdev_minor = fzn_file_catalog_row_entry_rdev_minor_get(v);
	e->size = fzn_file_catalog_row_entry_size_get(v);
	e->atime.s = fzn_file_catalog_row_entry_atime_s_get(v);
	e->atime.ns = fzn_file_catalog_row_entry_atime_ns_get(v);
	e->mtime.s = fzn_file_catalog_row_entry_mtime_s_get(v);
	e->mtime.ns = fzn_file_catalog_row_entry_mtime_ns_get(v);
	e->ctime.s = fzn_file_catalog_row_entry_ctime_s_get(v);
	e->ctime.ns = fzn_file_catalog_row_entry_ctime_ns_get(v);
	e->birth_known = fzn_file_catalog_row_entry_birth_known_get(v);
	e->birth.s = fzn_file_catalog_row_entry_birth_s_get(v);
	e->birth.ns = fzn_file_catalog_row_entry_birth_ns_get(v);
	e->flags_known = fzn_file_catalog_row_entry_flags_known_get(v);
	e->flags = fzn_file_catalog_row_entry_flags_get(v);
	e->mount = fzn_file_catalog_row_entry_mount_get(v);
	e->sparse = fzn_file_catalog_row_entry_sparse_get(v);
	e->content = (fzn_file_catalog_content_t)fzn_file_catalog_row_entry_content_get(v);
	n = fzn_file_catalog_row_entry_user_len(v);
	memcpy(e->user, fzn_file_catalog_row_entry_user_ptr(v), n);
	e->user[n] = '\0';
	n = fzn_file_catalog_row_entry_group_len(v);
	memcpy(e->group, fzn_file_catalog_row_entry_group_ptr(v), n);
	e->group[n] = '\0';
	e->target_len = fzn_file_catalog_row_entry_target_len(v);
	memcpy(e->target, fzn_file_catalog_row_entry_target_ptr(v), e->target_len);
	e->target[e->target_len] = '\0';
	e->path_len = fzn_file_catalog_row_entry_path_len(v);
	memcpy(e->path, fzn_file_catalog_row_entry_path_ptr(v), e->path_len);
	e->path[e->path_len] = '\0';
}

static int next_item(fzn_file_catalog_reader_t *r, int chain, fzn_file_catalog_entry_t **out)
{
	fzn_file_catalog_entry_t *e = &r->item;
	fzn_file_catalog_row_frame_kind_t kind;
	situ_view_t body, v;
	situ_msg_t msg;
	uint8_t digest[32];
	uint64_t start;
	int rc;

	if (r->ended)
		return 0;
	clear_xattrs(r);
	e->n_extents = e->n_pieces = 0;
	e->path = r->path_buf;
	e->target = r->target_buf;
	memcpy(digest, r->buf, 32u);
	start = r->at;
	if ((rc = next_frame(r, chain, &kind, &body, &msg)) != 1)
		return rc;
	if (kind == FZN_FILE_CATALOG_ROW_FRAME_KIND_END) {
		if (body.limit != FZN_FILE_CATALOG_ROW_END_SIZE_FIXED || fzn_file_catalog_row_end_view(&msg, 0u, &v) != SITU_OK)
			return damaged(r, "its end is not one");
		if (chain && (memcmp(fzn_file_catalog_row_end_digest_ptr(v), digest, 32u) != 0
		              || fzn_file_catalog_row_end_entries_get(v) != r->entries))
			return damaged(r, "its end does not match what came before it");
		memcpy(r->end_digest, fzn_file_catalog_row_end_digest_ptr(v), 32u);
		r->ended = 1;
		return 0;
	}
	if (kind == FZN_FILE_CATALOG_ROW_FRAME_KIND_GONE) {
		/* A DELTA'S PATH GONE, given to the merge alone. */
		if (!r->base_number || fzn_file_catalog_row_gone_view(&msg, 0u, body.limit, &v) != SITU_OK
		    || fzn_file_catalog_row_gone_validate(v) != SITU_OK
		    || !path_ok(fzn_file_catalog_row_gone_path_ptr(v), fzn_file_catalog_row_gone_path_len(v)))
			return damaged(r, "a path said gone is not one, or not in a delta");
		clear_xattrs(r);
		e->n_extents = e->n_pieces = 0;
		e->path = r->path_buf;
		e->target = r->target_buf;
		e->target[0] = '\0';
		r->item_at = start;
		e->step = GONE_STEP;
		e->error = 0;
		e->path_len = fzn_file_catalog_row_gone_path_len(v);
		memcpy(e->path, fzn_file_catalog_row_gone_path_ptr(v), e->path_len);
		e->path[e->path_len] = '\0';
		*out = e;
		return 1;
	}
	if (kind == FZN_FILE_CATALOG_ROW_FRAME_KIND_UNREAD) {
		if (fzn_file_catalog_row_unread_view(&msg, 0u, body.limit, &v) != SITU_OK
		    || fzn_file_catalog_row_unread_validate(v) != SITU_OK
		    || !path_ok(fzn_file_catalog_row_unread_path_ptr(v), fzn_file_catalog_row_unread_path_len(v)))
			return damaged(r, "a note of what was not read is not one");
		{
			fzn_file_catalog_xattr_t *keep_x = e->xattrs;
			fzn_file_catalog_extent_t *keep_e = e->extents;
			fzn_file_catalog_piece_t *keep_p = e->pieces;

			memset(e, 0, sizeof(*e));
			e->xattrs = keep_x;
			e->extents = keep_e;
			e->pieces = keep_p;
		}
		e->path = r->path_buf;
		e->target = r->target_buf;
		e->target[0] = '\0';
		r->item_at = start;
		e->step = fzn_file_catalog_row_unread_step_get(v);
		e->error = fzn_file_catalog_row_unread_error_get(v);
		e->path_len = fzn_file_catalog_row_unread_path_len(v);
		memcpy(e->path, fzn_file_catalog_row_unread_path_ptr(v), e->path_len);
		e->path[e->path_len] = '\0';
		*out = e;
		return 1;
	}
	if (kind != FZN_FILE_CATALOG_ROW_FRAME_KIND_ENTRY || fzn_file_catalog_row_entry_view(&msg, 0u, body.limit, &v) != SITU_OK
	    || fzn_file_catalog_row_entry_validate(v) != SITU_OK
	    || !path_ok(fzn_file_catalog_row_entry_path_ptr(v), fzn_file_catalog_row_entry_path_len(v))
	    || memchr(fzn_file_catalog_row_entry_target_ptr(v), 0, fzn_file_catalog_row_entry_target_len(v)))
		return damaged(r, "an entry is not one");
	{
		size_t xattrs = fzn_file_catalog_row_entry_xattrs_get(v), extents = fzn_file_catalog_row_entry_extents_get(v),
		       pieces = fzn_file_catalog_row_entry_pieces_get(v);
		fzn_file_catalog_xattr_t *keep_x = e->xattrs;
		fzn_file_catalog_extent_t *keep_e = e->extents;
		fzn_file_catalog_piece_t *keep_p = e->pieces;

		read_entry(e, v);
		e->xattrs = keep_x;
		e->extents = keep_e;
		e->pieces = keep_p;
		if ((rc = read_parts(r, chain, xattrs, extents, pieces)) != 1)
			return rc;
	}
	r->entries++;
	r->item_at = start;
	*out = e;
	return 1;
}

/* ------------------------------------------------- a delta read whole */

#define LAYER_SHIFT 56u
#define LAYER_ONE ((uint64_t)1u << LAYER_SHIFT)

/* ONE SIDE ONE ITEM ON: 1, 0 at its end, or an error. */
static int side_next(fzn_file_catalog_reader_t *r, int base)
{
	fzn_file_catalog_entry_t *x = NULL;
	int rc = fzn_file_catalog_reader_next(base ? r->base : r->delta, &x);

	if (rc < 0)
		return rc;
	if (base)
		r->base_item = rc == 1 ? x : NULL;
	else
		r->delta_item = rc == 1 ? x : NULL;
	return rc;
}

static int in_group(const fzn_file_catalog_reader_t *r, const fzn_file_catalog_entry_t *x)
{
	return x && x->path_len == r->group_len && memcmp(x->path, r->group, r->group_len) == 0;
}

static int give(fzn_file_catalog_reader_t *r, int base, fzn_file_catalog_entry_t **out)
{
	fzn_file_catalog_entry_t *x = base ? r->base_item : r->delta_item;

	r->item_at = base ? r->base->item_at + LAYER_ONE : r->delta->item_at;
	r->at = r->delta->at + r->base->at;
	if (!x->step)
		r->entries++;
	*out = x;
	return 1;
}

static void group_from(fzn_file_catalog_reader_t *r, const fzn_file_catalog_entry_t *x, int from)
{
	memcpy(r->group, x->path, x->path_len);
	r->group[x->path_len] = '\0';
	r->group_len = x->path_len;
	r->from = from;
}

/* THE NEXT ITEM OF A DELTA READ WHOLE: each path from the delta where it
 * has the path -- its items in full, or gone -- else from the base. */
static int merge_next(fzn_file_catalog_reader_t *r, fzn_file_catalog_entry_t **out)
{
	int rc, c;

	if (r->ended)
		return 0;
	if (!r->primed) {
		if ((rc = side_next(r, 0)) < 0 || (rc = side_next(r, 1)) < 0)
			return rc;
		r->primed = 1;
	}
	for (;;) {
		if (r->from) {
			const int base = r->from == 2;

			if ((rc = side_next(r, base)) < 0)
				return rc;
			if (in_group(r, base ? r->base_item : r->delta_item)
			    && (base || r->delta_item->step != GONE_STEP))
				return give(r, base, out);
			r->from = 0;
		}
		if (!r->delta_item && !r->base_item) {
			/* BOTH AT THEIR ENDS, each chain checked: the base must be the
			 * version the delta was written against. */
			if (memcmp(r->base->end_digest, r->base_digest, 32u) != 0)
				return damaged(r, "its base's end is not the one it was written against");
			memcpy(r->end_digest, r->delta->end_digest, 32u);
			r->at = r->delta->at + r->base->at;
			r->ended = 1;
			return 0;
		}
		c = !r->delta_item ? 1
		    : !r->base_item
		            ? -1
		            : fzn_file_catalog_path_cmp(r->delta_item->path, r->delta_item->path_len, r->base_item->path,
		                                        r->base_item->path_len);
		if (c > 0) {
			group_from(r, r->base_item, 2);
			return give(r, 1, out);
		}
		if (c == 0) {
			/* THE BASE'S ITEMS OF THIS PATH, all of them, stood for by the
			 * delta's. */
			group_from(r, r->delta_item, 0);
			while (in_group(r, r->base_item))
				if ((rc = side_next(r, 1)) < 0)
					return rc;
		}
		if (r->delta_item->step == GONE_STEP) {
			if (c != 0)
				return damaged(r, "it says a path is gone that its base has not");
			if ((rc = side_next(r, 0)) < 0)
				return rc;
			continue;
		}
		group_from(r, r->delta_item, 1);
		return give(r, 0, out);
	}
}

int fzn_file_catalog_reader_next(fzn_file_catalog_reader_t *r, fzn_file_catalog_entry_t **e)
{
	int rc;

	if (r->delta)
		return merge_next(r, e);
	/* A FILE READ ALONE gives a `gone` only to the merge over it. */
	if ((rc = next_item(r, 1, e)) == 1 && (*e)->step == GONE_STEP && !r->base_number)
		return damaged(r, "a path said gone in a whole version");
	return rc;
}

int fzn_file_catalog_reader_at(fzn_file_catalog_reader_t *r, uint64_t offset, fzn_file_catalog_entry_t **e)
{
	if (r->delta) {
		if (offset < LAYER_ONE)
			return fzn_file_catalog_reader_at(r->delta, offset, e);
		return fzn_file_catalog_reader_at(r->base, offset - LAYER_ONE, e);
	}
	if (offset >= LAYER_ONE)
		return FZN_FILE_CATALOG_ERR_MALFORMED;
	if (lseek(r->fd, (off_t)offset, SEEK_SET) != (off_t)offset)
		return FZN_FILE_CATALOG_ERR_STORE;
	r->in_len = r->in_at = 0;
	r->at = offset;
	r->ended = 0;
	return next_item(r, 0, e);
}

void fzn_file_catalog_reader_close(fzn_file_catalog_reader_t *r)
{
	if (!r)
		return;
	if (r->delta) {
		fzn_file_catalog_reader_close(r->delta);
		free(r->delta);
	}
	if (r->base) {
		fzn_file_catalog_reader_close(r->base);
		free(r->base);
	}
	free(r->group);
	clear_xattrs(r);
	free(r->item.xattrs);
	free(r->item.extents);
	free(r->item.pieces);
	free(r->buf);
	free(r->in);
	free(r->path_buf);
	free(r->target_buf);
	if (r->fd >= 0)
		(void)close(r->fd);
	memset(r, 0, sizeof(*r));
	r->fd = -1;
}
