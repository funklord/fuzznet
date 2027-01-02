/* A file catalog pulled from another host: see sync.h and project.md sec
 * 2056. */
#define _GNU_SOURCE

#include "sync.h"

#ifdef FZN_FLOG_ON
#include "flog.h"
#define SYNC_LOG(lg, sub, sev, ...)                                                       \
	do {                                                                              \
		if (lg)                                                                   \
			flog_printf((lg), sub, sev, FLOG_MSG_NONE, __VA_ARGS__);         \
	} while (0)
#else
#define SYNC_LOG(lg, sub, sev, ...) ((void)0)
#endif

#include "../wire/cmd.h"
#include "../wire/status.h"
#include "../wire/generated/catalog_sync.h"
#include "../wire/generated/catalog_sync_build.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* The most a grants file may be: some thousands of grants. */
#define GRANTS_FILE_MAX (16u * 1024u * 1024u)
/* How long a source that said "not yet" is left before it is asked again,
 * and one that said it is busy. */
#define ASK_AGAIN_MS 150u
#define BUSY_AGAIN_MS 1000u
/* A blob's fetch given up after this many ends that placed nothing. */
#define FETCH_TRIES 3u
/* HOW LONG THE CALLER'S LOOP STANDS for one step of a version's list, sec
 * 2135: a want is a file made, and FZN_FILE_CATALOG_SYNC_LIST_STEP of them
 * took 0.3 s on a busy disk. And how much of its file is laid out a step. */
#define LIST_STEP_MS 10u
#define LAY_STEP (256u * 1024u)
/* The leaves one fetch of a blob may place before it is begun again: a
 * piece's whole, 1 GiB. */
#define FETCH_BUDGET (1024u * 1024u)

int fzn_file_catalog_sync_root_ok(const char *root, size_t len)
{
	size_t at = 1;

	if (!root || len == 0u || len > FZN_FILE_CATALOG_SYNC_ROOT_MAX || root[0] != '/' || memchr(root, '\0', len))
		return 0;
	if (len == 1u)
		return 1;
	if (root[len - 1u] == '/')
		return 0;
	while (at < len) {
		size_t end = at;

		while (end < len && root[end] != '/')
			end++;
		if (end == at || (end - at == 1u && root[at] == '.') || (end - at == 2u && root[at] == '.' && root[at + 1u] == '.'))
			return 0;
		at = end + 1u;
	}
	return 1;
}

int fzn_file_catalog_sync_within(const char *outer, const char *inner)
{
	size_t n = strlen(outer);

	if (n == 1u && outer[0] == '/')
		return inner[0] == '/';
	return strncmp(outer, inner, n) == 0 && (inner[n] == '\0' || inner[n] == '/');
}

/* ------------------------------------------------------------------ grants */

static int grant_message(const fzn_file_catalog_grant_t *g, uint8_t *out, size_t cap, uint32_t *len)
{
	static uint8_t body[32u + 2u + FZN_FILE_CATALOG_SYNC_ROOT_MAX + 2u + FZN_FILE_CATALOG_DIR_MAX];
	uint32_t body_len = 0;

	return fzn_catalog_sync_grant_build(body, sizeof(body), g->host, (const uint8_t *)g->root, (uint32_t)strlen(g->root),
	                                    (const uint8_t *)g->store, (uint32_t)strlen(g->store), &body_len)
	               == SITU_OK
	       && fzn_catalog_sync_message_build_grant_row(out, (uint32_t)cap, (uint8_t)FZN_CMD_CATALOG, body, body_len, len)
	                  == SITU_OK;
}

static int grant_read(const uint8_t *msg, size_t len, fzn_file_catalog_grant_t *g)
{
	situ_msg_t m;
	situ_view_t v, b;
	size_t root_len, store_len;

	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (fzn_catalog_sync_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK || fzn_catalog_sync_message_validate(v) != SITU_OK
	    || fzn_catalog_sync_message_op_get(v) != FZN_CATALOG_SYNC_OP_GRANT_ROW
	    || fzn_catalog_sync_message_body_grant_row_view(v, &b) != SITU_OK)
		return 0;
	root_len = fzn_catalog_sync_grant_root_len(b);
	store_len = fzn_catalog_sync_grant_store_len(b);
	if (store_len >= sizeof(g->store))
		return 0;
	memcpy(g->host, fzn_catalog_sync_grant_host_ptr(b), 32u);
	memcpy(g->root, fzn_catalog_sync_grant_root_ptr(b), root_len);
	g->root[root_len] = '\0';
	memcpy(g->store, fzn_catalog_sync_grant_store_ptr(b), store_len);
	g->store[store_len] = '\0';
	return fzn_file_catalog_sync_root_ok(g->root, root_len) && g->store[0] == '/';
}

static int grants_room(fzn_file_catalog_grants_t *g)
{
	fzn_file_catalog_grant_t *more;
	size_t cap = g->cap ? 2u * g->cap : 4u;

	if (g->n < g->cap)
		return 1;
	if (!(more = realloc(g->list, cap * sizeof(*more))))
		return 0;
	g->list = more;
	g->cap = cap;
	return 1;
}

fzn_file_catalog_err_t fzn_file_catalog_grants_load(fzn_file_catalog_grants_t *g, const char *path, struct flog_t *log)
{
	uint8_t *buf;
	struct stat st;
	size_t at = 0, have = 0;
	int fd;

	if (!g || !path || strlen(path) >= sizeof(g->path))
		return FZN_FILE_CATALOG_ERR_MALFORMED;
	memset(g, 0, sizeof(*g));
	g->log = log;
	strcpy(g->path, path);
	if ((fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)) < 0) {
		if (errno == ENOENT)
			return FZN_FILE_CATALOG_OK;
		SYNC_LOG(log, "file_catalog/grants", FLOG_ERR, "could not read the grants %s: %s", path, strerror(errno));
		return FZN_FILE_CATALOG_ERR_STORE;
	}
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 077u)
	    || (uint64_t)st.st_size > GRANTS_FILE_MAX) {
		SYNC_LOG(log, "file_catalog/grants", FLOG_ERR,
		         "refused the grants %s: it must be a file of uid %u, mode 0600, under %u bytes", path,
		         (unsigned)geteuid(), GRANTS_FILE_MAX);
		(void)close(fd);
		return FZN_FILE_CATALOG_ERR_EXPOSED;
	}
	if (!(buf = malloc((size_t)st.st_size + 1u))) {
		(void)close(fd);
		return FZN_FILE_CATALOG_ERR_MEMORY;
	}
	while (have < (size_t)st.st_size) {
		ssize_t n = read(fd, buf + have, (size_t)st.st_size - have);

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			break;
		have += (size_t)n;
	}
	(void)close(fd);
	while (at < have) {
		size_t n;

		if (have - at < 2u || (n = (size_t)buf[at] << 8 | buf[at + 1u]) == 0u || have - at - 2u < n || !grants_room(g)
		    || !grant_read(buf + at + 2u, n, &g->list[g->n])) {
			SYNC_LOG(log, "file_catalog/grants", FLOG_ERR,
			         "the grants %s do not read past byte %zu of %zu: nothing is granted", path, at, have);
			free(buf);
			free(g->list);
			g->list = NULL;
			g->n = g->cap = 0;
			return FZN_FILE_CATALOG_ERR_DAMAGED;
		}
		g->n++;
		at += 2u + n;
	}
	free(buf);
	SYNC_LOG(log, "file_catalog/grants", FLOG_DEBUG, "%zu catalog grant(s) read from %s", g->n, path);
	return FZN_FILE_CATALOG_OK;
}

static fzn_file_catalog_err_t grants_write(const fzn_file_catalog_grants_t *g)
{
	static uint8_t msg[2u + 64u + FZN_FILE_CATALOG_SYNC_ROOT_MAX + FZN_FILE_CATALOG_DIR_MAX];
	char work[sizeof(g->path) + 8u];
	int fd;

	(void)snprintf(work, sizeof(work), "%s.new", g->path);
	(void)unlink(work);
	if ((fd = open(work, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600)) < 0) {
		SYNC_LOG(g->log, "file_catalog/grants", FLOG_ERR, "could not write the grants %s: %s", work, strerror(errno));
		return FZN_FILE_CATALOG_ERR_STORE;
	}
	for (size_t i = 0; i < g->n; i++) {
		uint32_t len = 0;

		if (!grant_message(&g->list[i], msg + 2u, sizeof(msg) - 2u, &len) || len > 0xffffu)
			goto failed;
		msg[0] = (uint8_t)(len >> 8);
		msg[1] = (uint8_t)len;
		if (write(fd, msg, 2u + len) != (ssize_t)(2u + len))
			goto failed;
	}
	if (fsync(fd) != 0 || close(fd) != 0) {
		fd = -1;
		goto failed;
	}
	if (rename(work, g->path) != 0) {
		fd = -1;
		goto failed;
	}
	return FZN_FILE_CATALOG_OK;
failed:
	SYNC_LOG(g->log, "file_catalog/grants", FLOG_ERR, "could not write the grants %s: %s", work, strerror(errno));
	if (fd >= 0)
		(void)close(fd);
	(void)unlink(work);
	return FZN_FILE_CATALOG_ERR_STORE;
}

fzn_file_catalog_err_t fzn_file_catalog_grants_put(fzn_file_catalog_grants_t *g, const fzn_file_catalog_grant_t *grant,
                                                   int add)
{
	size_t i;
	fzn_file_catalog_grant_t was;
	fzn_file_catalog_err_t err;

	if (!g || !grant || !fzn_file_catalog_sync_root_ok(grant->root, strlen(grant->root))
	    || (add && grant->store[0] != '/'))
		return FZN_FILE_CATALOG_ERR_MALFORMED;
	for (i = 0; i < g->n; i++)
		if (memcmp(g->list[i].host, grant->host, 32u) == 0 && strcmp(g->list[i].root, grant->root) == 0)
			break;
	if (!add) {
		if (i == g->n)
			return FZN_FILE_CATALOG_ERR_ABSENT;
		was = g->list[i];
		g->list[i] = g->list[--g->n];
		if ((err = grants_write(g)) != FZN_FILE_CATALOG_OK) {
			g->list[g->n++] = was;
			return err;
		}
		SYNC_LOG(g->log, "file_catalog/grants", FLOG_INFO, "the catalog of %s is no longer granted to %02x%02x%02x%02x",
		         grant->root, grant->host[0], grant->host[1], grant->host[2], grant->host[3]);
		return FZN_FILE_CATALOG_OK;
	}
	if (i < g->n) {
		was = g->list[i];
		g->list[i] = *grant;
		if ((err = grants_write(g)) != FZN_FILE_CATALOG_OK)
			g->list[i] = was;
		return err;
	}
	if (!grants_room(g))
		return FZN_FILE_CATALOG_ERR_MEMORY;
	g->list[g->n++] = *grant;
	if ((err = grants_write(g)) != FZN_FILE_CATALOG_OK) {
		g->n--;
		return err;
	}
	SYNC_LOG(g->log, "file_catalog/grants", FLOG_INFO, "the catalog of %s, kept in %s, granted to %02x%02x%02x%02x",
	         grant->root, grant->store, grant->host[0], grant->host[1], grant->host[2], grant->host[3]);
	return FZN_FILE_CATALOG_OK;
}

void fzn_file_catalog_grants_free(fzn_file_catalog_grants_t *g)
{
	if (!g)
		return;
	free(g->list);
	g->list = NULL;
	g->n = g->cap = 0;
}

const fzn_file_catalog_grant_t *fzn_file_catalog_grants_find(const fzn_file_catalog_grants_t *g, const uint8_t host[32],
                                                             const char *root)
{
	for (size_t i = 0; g && root && i < g->n; i++)
		if (memcmp(g->list[i].host, host, 32u) == 0 && fzn_file_catalog_sync_within(g->list[i].root, root))
			return &g->list[i];
	return NULL;
}

/* ----------------------------------------------------------------- serving */

void fzn_file_catalog_serve_init(fzn_file_catalog_serve_t *s, const fzn_hash_ops_t *hash, const fzn_aead_ops_t *aead,
                                 const fzn_random_ops_t *rng, struct flog_t *log)
{
	memset(s, 0, sizeof(*s));
	s->base.fd = -1;
	s->hash = hash;
	s->aead = aead;
	s->rng = rng;
	s->log = log;
	s->fd = -1;
	s->slice = FZN_FILE_CATALOG_SYNC_SLICE;
}

/* WHAT WAS BEING MADE READY let go: a cut abandoned, a digest dropped, a
 * seal cancelled. */
static void serve_reset(fzn_file_catalog_serve_t *s)
{
	if (s->reading)
		fzn_file_catalog_reader_close(&s->reader);
	if (s->base_reading)
		fzn_file_catalog_reader_close(&s->base);
	if (s->writing)
		fzn_file_catalog_writer_abandon(&s->writer);
	if (s->digesting)
		fzn_file_catalog_digest_drop(&s->digest);
	if (s->fd >= 0)
		(void)close(s->fd);
	if (s->open && s->stage == 3)
		fzn_node_files_put_cancel(&s->store.files);
	free(s->rel);
	s->rel = NULL;
	s->rel_len = 0;
	s->found = 0;
	s->have = 0;
	s->have_depth = 0;
	memset(s->have_digest, 0, sizeof(s->have_digest));
	s->delta = s->own = s->base_reading = s->base_has = 0;
	s->reading = s->writing = s->digesting = 0;
	s->fd = -1;
	s->stage = 0;
	s->at = s->done = s->size = 0;
}

void fzn_file_catalog_serve_close(fzn_file_catalog_serve_t *s)
{
	if (!s)
		return;
	serve_reset(s);
	if (s->open)
		fzn_file_catalog_store_close(&s->store);
	s->open = 0;
}

/* THE GRANT'S STORE, open: the one open already, or that let go and this
 * opened -- which ends whatever the other was making ready. */
static fzn_file_catalog_err_t serve_store(fzn_file_catalog_serve_t *s, const char *dir, int fresh)
{
	fzn_file_catalog_err_t err;

	if (s->open && strcmp(s->store.dir, dir) == 0 && !fresh)
		return FZN_FILE_CATALOG_OK;
	if (s->open && strcmp(s->store.dir, dir) != 0)
		serve_reset(s);
	if (s->open)
		fzn_file_catalog_store_close(&s->store);
	s->open = 0;
	s->store.log = s->log;
	if ((err = fzn_file_catalog_store_open(&s->store, dir, 0, s->hash, s->aead, s->rng)) != FZN_FILE_CATALOG_OK)
		return err;
	s->open = 1;
	return FZN_FILE_CATALOG_OK;
}

static size_t version_reply(const fzn_file_catalog_serve_t *s, uint8_t *reply, size_t cap)
{
	uint8_t body[1u + 32u + 72u], ref[FZN_NODE_FILE_REF_LEN];
	uint32_t body_len = 0, len = 0;
	const int ready = s->stage == 4;
	uint64_t total = (s->rel ? s->size : 0u) + 3u * s->size;

	memset(ref, 0, sizeof(ref));
	if (ready)
		fzn_node_file_ref_write(&s->ref, ref);
	if (fzn_catalog_sync_version_build(body, sizeof(body), (uint8_t)ready, s->number, s->store.latest,
	                                   ready ? total : s->done, total, ref, &body_len)
	            != SITU_OK
	    || fzn_catalog_sync_message_build_version(reply, (uint32_t)cap, (uint8_t)FZN_CMD_CATALOG, body, body_len, &len)
	               != SITU_OK)
		return 0;
	return len;
}

/* THE NEXT ITEM OF `r`, and where it is at or under the part `rel` (every
 * item for ""), that item with its path made relative to the part in
 * `*moved`: 1, 2 for an item outside the part, 0 at the end, or an error.
 * `*found` is set where the part's own directory is met. */
static int part_next(fzn_file_catalog_reader_t *r, const char *rel, size_t rel_len, fzn_file_catalog_entry_t *moved,
                     int *found)
{
	fzn_file_catalog_entry_t *e;
	size_t skip;
	int rc;

	if ((rc = fzn_file_catalog_reader_next(r, &e)) != 1)
		return rc;
	if (!rel_len) {
		/* THE WHOLE VERSION, a delta written out whole (sec 2083). */
		skip = 0;
		*found |= !e->path_len && !e->step && e->type == FZN_FILE_CATALOG_DIRECTORY;
	} else if (e->path_len == rel_len && memcmp(e->path, rel, rel_len) == 0) {
		skip = e->path_len;
		*found |= !e->step && e->type == FZN_FILE_CATALOG_DIRECTORY;
	} else if (e->path_len > rel_len && memcmp(e->path, rel, rel_len) == 0 && e->path[rel_len] == '/') {
		skip = rel_len + 1u;
	} else {
		return 2;
	}
	*moved = *e;
	moved->path = e->path + skip;
	moved->path_len = e->path_len - skip;
	return 1;
}

/* A PART CUT OUT, a slice further: the entries at or under `rel`, their
 * paths made relative to it, into a version of the part's own store. 1
 * when the part is written, 0 when there is more, -1 on a failure. */
static int cut_slice(fzn_file_catalog_serve_t *s)
{
	const uint64_t until = s->reader.at + s->slice;
	fzn_file_catalog_entry_t moved;
	int rc = 1;

	while (s->reader.at < until) {
		if ((rc = part_next(&s->reader, s->rel, s->rel_len, &moved, &s->found)) == 2)
			continue;
		if (rc == 0)
			break;
		if (rc < 0)
			return -1;
		if (!(moved.step ? fzn_file_catalog_writer_unread(&s->writer, moved.path, moved.path_len, moved.step,
		                                                  (int)moved.error)
		                 : fzn_file_catalog_writer_entry(&s->writer, &moved)))
			return -1;
	}
	s->done = s->reader.at;
	if (rc != 0)
		return 0;
	fzn_file_catalog_reader_close(&s->reader);
	s->reading = 0;
	if (!s->found) {
		fzn_file_catalog_writer_abandon(&s->writer);
		s->writing = 0;
		return -2;
	}
	if (!fzn_file_catalog_writer_finish(&s->writer, &s->part, s->number)) {
		s->writing = 0;
		return -1;
	}
	s->writing = 0;
	return 1;
}

/* THE ASKER'S VERSION ONE ITEM ON, within the part: 1, 0 at its end, or
 * an error. */
static int base_next(fzn_file_catalog_serve_t *s)
{
	int rc, found = 0;

	while ((rc = part_next(&s->base, s->rel, s->rel_len, &s->base_item, &found)) == 2)
		;
	s->base_has = rc == 1;
	return rc;
}

static int item_order(const fzn_file_catalog_entry_t *a, const fzn_file_catalog_entry_t *b)
{
	const int c = fzn_file_catalog_path_cmp(a->path, a->path_len, b->path, b->path_len);

	return c ? c : a->step - b->step;
}

/* THE ASKER'S VERSION DOES NOT READ HERE, sec 2440: no reason to refuse the
 * one it asks for, which goes whole. */
static int base_damaged(const fzn_file_catalog_serve_t *s)
{
	SYNC_LOG(s->log, "file_catalog/serve", FLOG_WARN,
	         "version %llu of %s, which the asker holds, does not read to its end here: version %llu sent whole",
	         (unsigned long long)s->have, s->root, (unsigned long long)s->number);
	return -3;
}

/* A DELTA FOR THE ASKER, a slice further (sec 2104): the version asked read
 * beside the one the asker holds, a path written where any item of it
 * differs, and said gone where only the asker's has it. 1 when written, 0
 * when there is more, -1 on a failure, -2 where the part is no directory
 * of the version, -3 where the delta holds past the store's share of the
 * paths, or the asker's does not read, and the version is to be sent whole. */
static int delta_slice(fzn_file_catalog_serve_t *s)
{
	const uint64_t until = s->reader.at + s->slice;
	fzn_file_catalog_entry_t moved;
	int rc = 1;

	while (s->reader.at < until) {
		const fzn_file_catalog_entry_t *was;

		if ((rc = part_next(&s->reader, s->rel, s->rel_len, &moved, &s->found)) == 2)
			continue;
		if (rc == 0)
			break;
		if (rc < 0)
			return -1;
		/* THE ASKER'S ITEMS BEFORE IT are in no version it is sent. */
		while (s->base_has && item_order(&s->base_item, &moved) < 0) {
			if (!fzn_file_catalog_writer_gone(&s->writer, &s->base_item))
				return -1;
			if (base_next(s) < 0)
				return base_damaged(s);
		}
		was = s->base_has && item_order(&s->base_item, &moved) == 0 ? &s->base_item : NULL;
		if (!fzn_file_catalog_writer_item(&s->writer, &moved, was))
			return -1;
		if (was && base_next(s) < 0)
			return base_damaged(s);
	}
	s->done = s->reader.at;
	if (rc != 0)
		return 0;
	while (s->base_has) {
		if (!fzn_file_catalog_writer_gone(&s->writer, &s->base_item))
			return -1;
		if (base_next(s) < 0)
			return base_damaged(s);
	}
	fzn_file_catalog_reader_close(&s->reader);
	fzn_file_catalog_reader_close(&s->base);
	s->reading = s->base_reading = 0;
	if (!s->found) {
		fzn_file_catalog_writer_abandon(&s->writer);
		s->writing = 0;
		return -2;
	}
	s->writing = 0;
	if (!fzn_file_catalog_writer_finish(&s->writer, &s->part, s->number))
		return -1;
	/* PAST THE STORE'S SHARE, the version goes whole: every reading of it,
	 * and of what stands on it, would read both (sec 2083). */
	if (s->writer.paths * 100u > (uint64_t)s->store.delta_share * (s->writer.offered ? s->writer.offered : 1u)) {
		SYNC_LOG(s->log, "file_catalog/serve", FLOG_INFO,
		         "version %llu of %s as a delta on %llu holds %llu paths of %llu, past %u%%: sent whole",
		         (unsigned long long)s->number, s->root, (unsigned long long)s->have,
		         (unsigned long long)s->writer.paths, (unsigned long long)s->writer.offered,
		         (unsigned)s->store.delta_share);
		(void)unlink(s->path);
		return -3;
	}
	SYNC_LOG(s->log, "file_catalog/serve", FLOG_INFO, "version %llu of %s made a delta on %llu: %llu paths of %llu",
	         (unsigned long long)s->number, s->root, (unsigned long long)s->have, (unsigned long long)s->writer.paths,
	         (unsigned long long)s->writer.offered);
	return 1;
}

/* A HASH'S FIRST 16 BYTES, as hex. */
static void hex16(const uint8_t h[32], char out[33])
{
	static const char digits[] = "0123456789abcdef";

	for (unsigned i = 0; i < 16u; i++) {
		out[2u * i] = digits[h[i] >> 4];
		out[2u * i + 1u] = digits[h[i] & 15u];
	}
	out[32] = '\0';
}

/* WHAT NAMES A DELTA'S STORE, or a sent file's mark: the root, then the
 * version's number and a digest. Its length. */
static size_t root_and(const char *root, uint64_t number, const uint8_t digest[32], uint8_t *out, size_t cap)
{
	const size_t n = strlen(root);

	if (n + 1u + 8u + 32u > cap)
		return 0;
	memcpy(out, root, n);
	out[n] = '\0';
	for (unsigned i = 0; i < 8u; i++)
		out[n + 1u + i] = (uint8_t)(number >> (56u - 8u * i));
	memcpy(out + n + 9u, digest, 32u);
	return n + 41u;
}

/* THE PART'S STORE, `dir/parts/HEX` with HEX the first 16 bytes of the
 * part's BLAKE2b -- or of `key`, a delta's (sec 2104): made where it is not
 * there, mode 0700. */
static int part_store_of(fzn_file_catalog_serve_t *s, const uint8_t *key, size_t key_len)
{
	uint8_t h[32];
	char dir[FZN_FILE_CATALOG_DIR_MAX];
	int n;

	if (s->hash->hash(s->hash->ctx, h, sizeof(h), key, key_len) != 1)
		return 0;
	memset(&s->part, 0, sizeof(s->part));
	s->part.hash = s->hash;
	s->part.log = s->log;
	n = snprintf(dir, sizeof(dir), "%s/parts", s->store.dir);
	if (n <= 0 || (size_t)n >= sizeof(dir) || (mkdir(dir, 0700) != 0 && errno != EEXIST))
		return 0;
	n = snprintf(s->part.dir, sizeof(s->part.dir),
	             "%s/parts/%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x", s->store.dir, h[0],
	             h[1], h[2], h[3], h[4], h[5], h[6], h[7], h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]);
	if (n <= 0 || (size_t)n >= sizeof(s->part.dir) || (mkdir(s->part.dir, 0700) != 0 && errno != EEXIST))
		return 0;
	n = snprintf(dir, sizeof(dir), "%s/versions", s->part.dir);
	return n > 0 && (size_t)n < sizeof(dir) && (mkdir(dir, 0700) == 0 || errno == EEXIST);
}

static int part_store(fzn_file_catalog_serve_t *s)
{
	return part_store_of(s, (const uint8_t *)s->root, strlen(s->root));
}

/* THE MARK OF A FILE SENT as version `number` of `root`, whose end carries
 * `digest`: `dir/sent/HEX`, an empty file, so that an asker naming that
 * file is known to hold what this store holds under that number. */
static int sent_mark(const fzn_file_catalog_serve_t *s, const char *root, uint64_t number, const uint8_t digest[32],
                     char *out, size_t cap)
{
	uint8_t key[FZN_FILE_CATALOG_SYNC_ROOT_MAX + 64u], h[32];
	char hex[33];
	const size_t n = root_and(root, number, digest, key, sizeof(key));
	int w;

	if (!n || s->hash->hash(s->hash->ctx, h, sizeof(h), key, n) != 1)
		return 0;
	hex16(h, hex);
	w = snprintf(out, cap, "%s/sent/%s", s->store.dir, hex);
	return w > 0 && (size_t)w < cap;
}

/* THE ASKER HOLDS WHAT THIS STORE HOLDS as version `have` of `root`: the
 * file it names is one this store sent it -- marked when sent; the store's
 * own whole version, sent as it is; or a part or a delta written out whole,
 * cut once per number (those sent before sec 2104 carry no mark). */
static int asker_holds(fzn_file_catalog_serve_t *s, const char *root, uint64_t have, const uint8_t digest[32])
{
	char mark[FZN_FILE_CATALOG_DIR_MAX + 64u];
	uint8_t d[32];
	uint32_t depth = 0;
	struct stat st;

	if (sent_mark(s, root, have, digest, mark, sizeof(mark)) && stat(mark, &st) == 0)
		return 1;
	if (strcmp(s->reader.root, root) == 0 && fzn_file_catalog_version_tail(&s->store, have, &depth, d) && !depth
	    && memcmp(d, digest, 32u) == 0)
		return 1;
	return part_store(s) && fzn_file_catalog_version_tail(&s->part, have, &depth, d) && memcmp(d, digest, 32u) == 0;
}

/* THE FILE MADE READY, marked as sent (sec 2104): an asker naming it later
 * may be sent a delta on it. A mark not made costs that asker the version
 * whole, and is said. */
static void mark_sent(fzn_file_catalog_serve_t *s)
{
	char mark[FZN_FILE_CATALOG_DIR_MAX + 64u], dir[FZN_FILE_CATALOG_DIR_MAX + 32u];
	uint8_t digest[32];
	uint32_t depth = 0;
	int fd;

	if (!fzn_file_catalog_version_tail(s->own ? &s->store : &s->part, s->number, &depth, digest)
	    || !sent_mark(s, s->root, s->number, digest, mark, sizeof(mark))
	    || !fzn_file_catalog_store_path(&s->store, dir, sizeof(dir), "sent") || (mkdir(dir, 0700) != 0 && errno != EEXIST)
	    || ((fd = open(mark, O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600)) < 0)) {
		SYNC_LOG(s->log, "file_catalog/serve", FLOG_WARN,
		         "version %llu of %s was not marked as sent; a delta on it will not be made: %s",
		         (unsigned long long)s->number, s->root, strerror(errno));
		return;
	}
	(void)close(fd);
	SYNC_LOG(s->log, "file_catalog/serve", FLOG_DEBUG, "version %llu of %s marked as sent, %u deep",
	         (unsigned long long)s->number, s->root, (unsigned)depth);
}

/* A PART OR A DELTA MADE BEFORE, at `s->path`, is of the version in hand: one of a catalog the store
 * kept before it was begun again (sec 2222) is let go, to be made anew. */
static int made_before(fzn_file_catalog_serve_t *s)
{
	struct stat st;
	uint64_t made = 0;

	if (stat(s->path, &st) != 0)
		return 0;
	if (fzn_file_catalog_version_made(&s->part, s->number, &made) == FZN_FILE_CATALOG_OK && made == s->made_us)
		return 1;
	SYNC_LOG(s->log, "file_catalog/serve", FLOG_NOTE,
	         "what was made of version %llu of %s before is of another catalog, or does not read: made anew",
	         (unsigned long long)s->number, s->root);
	(void)unlink(s->path);
	return 0;
}

/* THE VERSION'S FILE BEGUN BEING MADE READY AS A DELTA on the one the
 * asker holds (sec 2104), `s->reader` open on the version asked: 1, or 0
 * where it is sent whole -- the asker's version is not one this store sent
 * it, or will not be read here. */
static int delta_begin(fzn_file_catalog_serve_t *s, const char *root)
{
	uint8_t key[FZN_FILE_CATALOG_SYNC_ROOT_MAX + 64u];
	const size_t outer = strlen(s->reader.root);
	const char *rel = strcmp(s->reader.root, root) == 0 ? "" : root + (outer == 1u ? 1u : outer + 1u);
	size_t key_len;

	if (!s->have || s->have >= s->number || s->have_depth + 1u > FZN_FILE_CATALOG_DELTAS_LIMIT)
		return 0;
	if (!asker_holds(s, root, s->have, s->have_digest)) {
		SYNC_LOG(s->log, "file_catalog/serve", FLOG_INFO,
		         "the asker's version %llu of %s is not one sent from here: version %llu sent whole",
		         (unsigned long long)s->have, root, (unsigned long long)s->number);
		return 0;
	}
	s->rel_len = strlen(rel);
	free(s->rel);
	if (!(s->rel = strdup(rel)) || !(key_len = root_and(root, s->have, s->have_digest, key, sizeof(key)))
	    || !part_store_of(s, key, key_len)
	    || !fzn_file_catalog_version_path(&s->part, s->path, sizeof(s->path), s->number))
		return 0;
	/* ITS OWN FILE'S SHARE IS CHECKED HERE, not by the writer: a delta past
	 * it is sent whole, never written whole over a base this store lacks. */
	s->part.delta_share = UINT32_MAX;
	s->delta = 1;
	/* MADE BEFORE for this asker's version: a version never changes. */
	if (made_before(s)) {
		fzn_file_catalog_reader_close(&s->reader);
		s->reading = 0;
		s->stage = 2;
		SYNC_LOG(s->log, "file_catalog/serve", FLOG_INFO, "version %llu of %s as a delta on %llu made before",
		         (unsigned long long)s->number, root, (unsigned long long)s->have);
		return 1;
	}
	if (fzn_file_catalog_reader_open(&s->store, s->have, &s->base) != FZN_FILE_CATALOG_OK) {
		s->base.fd = -1;
		s->delta = 0;
		return 0;
	}
	s->base_reading = 1;
	if (base_next(s) < 0
	    || !fzn_file_catalog_writer_open_delta(&s->writer, &s->part, s->number, s->reader.made_us, s->reader.device, root,
	                                           s->have, s->have_depth + 1u, s->have_digest)) {
		fzn_file_catalog_reader_close(&s->base);
		s->base_reading = 0;
		s->delta = 0;
		return 0;
	}
	s->writing = 1;
	{
		uint64_t read = 0;

		if (fzn_file_catalog_version_size(&s->store, s->number, NULL, &read, NULL) == FZN_FILE_CATALOG_OK)
			s->size = read;
	}
	s->stage = 1;
	SYNC_LOG(s->log, "file_catalog/serve", FLOG_INFO, "making version %llu of %s a delta on %llu, which the asker holds",
	         (unsigned long long)s->number, root, (unsigned long long)s->have);
	return 1;
}

/* THE VERSION'S FILE BEGUN BEING MADE READY: a delta on the asker's where
 * `as_delta` and it may be, else the store's own, or a part cut out of it
 * first. 0 with a STATUS's words in `*why`. */
static int serve_begin(fzn_file_catalog_serve_t *s, const char *root, uint64_t number, uint64_t have,
                       const uint8_t have_digest[32], uint32_t have_depth, int as_delta, const char **why)
{
	fzn_file_catalog_err_t err;

	serve_reset(s);
	s->number = number;
	s->have = have;
	s->have_depth = have_depth;
	if (have_digest)
		memcpy(s->have_digest, have_digest, 32u);
	(void)snprintf(s->root, sizeof(s->root), "%s", root);
	if ((err = fzn_file_catalog_reader_open(&s->store, number, &s->reader)) != FZN_FILE_CATALOG_OK) {
		*why = err == FZN_FILE_CATALOG_ERR_ABSENT ? "no such version of that catalog here"
		                                          : "that version of the catalog would not read here";
		return 0;
	}
	s->reading = 1;
	s->made_us = s->reader.made_us;
	if (!fzn_file_catalog_sync_within(s->reader.root, root)) {
		*why = "that path is not in the catalog the grant names";
		serve_reset(s);
		return 0;
	}
	if (as_delta && delta_begin(s, root))
		return 1;
	/* NOT AS A DELTA: what was begun for one let go. */
	free(s->rel);
	s->rel = NULL;
	s->rel_len = 0;
	s->delta = 0;
	if (strcmp(s->reader.root, root) == 0 && !s->reader.delta) {
		fzn_file_catalog_reader_close(&s->reader);
		s->reading = 0;
		s->own = 1;
		if (!fzn_file_catalog_version_path(&s->store, s->path, sizeof(s->path), number)) {
			*why = "the store's path is too long";
			return 0;
		}
	} else {
		/* A PART, or the whole of a version kept as a delta: a puller is
		 * sent a whole version, never a delta it holds no base for. Cut
		 * once per number into the part's store as a part is. */
		const size_t outer = strlen(s->reader.root);
		const char *rel = strcmp(s->reader.root, root) == 0 ? "" : root + (outer == 1u ? 1u : outer + 1u);

		s->rel_len = strlen(rel);
		if (!(s->rel = strdup(rel)) || !part_store(s)
		    || !fzn_file_catalog_version_path(&s->part, s->path, sizeof(s->path), number)) {
			*why = "the part's version could not be made here";
			serve_reset(s);
			return 0;
		}
		/* MADE BEFORE, for this part and number: a version is never changed,
		 * so neither is a part cut out of one. */
		if (made_before(s)) {
			fzn_file_catalog_reader_close(&s->reader);
			s->reading = 0;
		} else {
			if (!fzn_file_catalog_writer_open(&s->writer, &s->part, number, s->reader.made_us, s->reader.device,
			                                  root)) {
				*why = "the part's version could not be made here";
				serve_reset(s);
				return 0;
			}
			s->writing = 1;
			/* ITS PROGRESS against the whole version's length. */
			{
				uint64_t read = 0;

				if (fzn_file_catalog_version_size(&s->store, number, NULL, &read, NULL) == FZN_FILE_CATALOG_OK)
					s->size = read;
			}
			s->stage = 1;
			SYNC_LOG(s->log, "file_catalog/serve", FLOG_INFO, "cutting %s out of version %llu of %s", root,
			         (unsigned long long)number, s->reader.root);
			return 1;
		}
	}
	s->stage = 2;
	return 1;
}

/* THE NEXT SLICE of making the version ready: 0 with a STATUS's words in
 * `*why` on a failure. */
static int serve_slice(fzn_file_catalog_serve_t *s, const char **why)
{
	struct stat st;
	uint8_t digest[32];

	if (s->stage == 1) {
		const int rc = s->delta ? delta_slice(s) : cut_slice(s);

		if (rc == -3) {
			/* PAST THE SHARE: the version whole, as the asker still asks. */
			char root[sizeof(s->root)];
			uint8_t have_digest[32];

			memcpy(root, s->root, sizeof(root));
			memcpy(have_digest, s->have_digest, 32u);
			return serve_begin(s, root, s->number, s->have, have_digest, s->have_depth, 0, why);
		}
		if (rc < 0) {
			*why = rc == -2 ? "that path is no directory in that version of the catalog"
			                : "the part's version could not be made here";
			return 0;
		}
		if (rc == 0)
			return 1;
		s->stage = 2;
		return 1;
	}
	if (s->stage == 2) {
		static uint8_t buf[64u * 1024u];
		uint64_t until;

		if (!s->digesting) {
			if ((s->fd = open(s->path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)) < 0 || fstat(s->fd, &st) != 0
			    || !fzn_file_catalog_digest_begin(&s->digest, s->hash)) {
				*why = "the version's file would not read here";
				return 0;
			}
			s->digesting = 1;
			s->size = (uint64_t)st.st_size;
			s->at = 0;
		}
		until = s->at + s->slice;
		while (s->at < until) {
			ssize_t n = read(s->fd, buf, sizeof(buf));

			if (n < 0 && errno == EINTR)
				continue;
			if (n < 0) {
				*why = "the version's file would not read here";
				return 0;
			}
			if (n == 0) {
				(void)close(s->fd);
				s->fd = -1;
				s->digesting = 0;
				if (s->at != s->size || !fzn_file_catalog_digest_end(&s->digest, digest, s->key)) {
					*why = "the version's file changed while it was read";
					return 0;
				}
				s->stage = 3;
				break;
			}
			fzn_file_catalog_digest_push(&s->digest, buf, (size_t)n);
			s->at += (uint64_t)n;
		}
		s->done = (s->rel ? s->size : 0u) + s->at;
		if (s->stage == 3) {
			const fzn_node_files_err_t err = fzn_node_files_put_begin(&s->store.files, s->path, s->key);

			if (err != FZN_NODE_FILES_OK) {
				s->stage = 2;
				*why = "the version could not be sealed here";
				SYNC_LOG(s->log, "file_catalog/serve", FLOG_ERR, "could not begin sealing version %llu of %s: %s",
				         (unsigned long long)s->number, s->root, fzn_node_files_err_str(err));
				return 0;
			}
		}
		return 1;
	}
	if (s->stage == 3) {
		uint64_t done = 0, total = 0;
		int finished = 0;
		const fzn_node_files_err_t err = fzn_node_files_put_step(&s->store.files, s->slice / FZN_BLOB_LEAF_SIZE + 1u,
		                                                         &finished, &s->ref);

		if (err != FZN_NODE_FILES_OK) {
			s->stage = 0;
			*why = "the version could not be sealed here";
			SYNC_LOG(s->log, "file_catalog/serve", FLOG_ERR, "could not seal version %llu of %s: %s",
			         (unsigned long long)s->number, s->root, fzn_node_files_err_str(err));
			return 0;
		}
		if (finished) {
			s->stage = 4;
			mark_sent(s);
			SYNC_LOG(s->log, "file_catalog/serve", FLOG_INFO, "version %llu of %s ready to be pulled, %llu bytes",
			         (unsigned long long)s->number, s->root, (unsigned long long)s->size);
			return 1;
		}
		fzn_node_files_put_progress(&s->store.files, &done, &total);
		s->done = (s->rel ? s->size : 0u) + s->size + (total ? done * s->size / total * 2u : 0u);
		return 1;
	}
	return 1;
}

/* ANOTHER'S VERSION IS IN HAND: that is taken a slice further by this ask too,
 * and the asker told to ask again. Else a puller gone part way -- switched off,
 * or its grant taken back -- whose asks alone went on with it, kept every other
 * waiting for as long as this host ran (sec 2132). */
static size_t serve_busy(fzn_file_catalog_serve_t *s, const char *words, uint8_t *reply, size_t cap)
{
	const char *why = NULL;

	if (!serve_slice(s, &why)) {
		SYNC_LOG(s->log, "file_catalog/serve", FLOG_NOTE,
		         "version %llu of %s, being made ready for another, is given up: %s", (unsigned long long)s->number,
		         s->root, why ? why : "no reason given");
		serve_reset(s);
	}
	return fzn_status_write(reply, cap, FZN_STATUS_BUSY, words);
}

size_t fzn_file_catalog_serve_version(fzn_file_catalog_serve_t *s, const fzn_file_catalog_grant_t *grant, const char *root,
                                      uint64_t at, uint8_t *reply, size_t cap)
{
	return fzn_file_catalog_serve_version_from(s, grant, root, at, 0u, NULL, 0u, reply, cap);
}

size_t fzn_file_catalog_serve_version_from(fzn_file_catalog_serve_t *s, const fzn_file_catalog_grant_t *grant,
                                           const char *root, uint64_t at, uint64_t have, const uint8_t digest[32],
                                           uint32_t depth, uint8_t *reply, size_t cap)
{
	const char *why = NULL;
	fzn_file_catalog_err_t err;
	uint64_t number, made = 0;
	int idle;

	if (!s || !grant || !root || !reply)
		return 0;
	/* READ ONLY PAST THE GUARD, sec 2065: as the declaration's initialiser
	 * it read the stage through a null serve before the guard could say no. */
	idle = s->stage == 0 || s->stage == 4;
	/* ANOTHER STORE'S VERSION BEING MADE READY is not dropped for this one:
	 * the asker waits its turn, its asks going on with it. */
	if (!idle && strcmp(s->store.dir, grant->store) != 0)
		return serve_busy(s, "another catalog is being made ready here; ask again", reply, cap);
	/* THE STORE READ AGAIN when nothing is under way, for its newest. */
	if ((err = serve_store(s, grant->store, idle)) != FZN_FILE_CATALOG_OK) {
		SYNC_LOG(s->log, "file_catalog/serve", FLOG_WARN, "the catalog store %s granted would not open: %s",
		         grant->store, fzn_file_catalog_err_str(err));
		return fzn_status_write(reply, cap, FZN_STATUS_ERROR,
		                        err == FZN_FILE_CATALOG_ERR_EXPOSED ? "the catalog's store here is not private"
		                                                            : "the catalog's store here would not open");
	}
	number = at ? at : s->store.latest;
	/* WHAT IS READY IS OF ANOTHER CATALOG, sec 2222, where the store was begun again since, and this
	 * host has run on: its reference was named as the new version's. */
	if (s->stage == 4 && number == s->number
	    && (fzn_file_catalog_version_made(&s->store, number, &made) != FZN_FILE_CATALOG_OK || made != s->made_us)) {
		SYNC_LOG(s->log, "file_catalog/serve", FLOG_NOTE,
		         "version %llu of %s made ready here is not the store's any more: its catalog was begun again",
		         (unsigned long long)number, s->root);
		serve_reset(s);
	}
	if (!number)
		return fzn_status_write(reply, cap, FZN_STATUS_ERROR, "that catalog has no version here yet");
	if (!digest)
		have = 0;
	/* THE ASKER'S OWN VERSION is part of what it asks: another's makes
	 * another file. */
	if (s->stage == 0 || s->number != number || strcmp(s->root, root) != 0 || s->have != have
	    || (have && memcmp(s->have_digest, digest, 32u) != 0)) {
		if (!idle)
			return serve_busy(s, "another version is being made ready here; ask again", reply, cap);
		if (!serve_begin(s, root, number, have, digest, depth, have != 0, &why))
			return fzn_status_write(reply, cap, FZN_STATUS_ERROR, why);
	}
	if (s->stage != 4 && !serve_slice(s, &why)) {
		serve_reset(s);
		return fzn_status_write(reply, cap, FZN_STATUS_ERROR, why);
	}
	return version_reply(s, reply, cap);
}

size_t fzn_file_catalog_serve_blob(fzn_file_catalog_serve_t *s, const fzn_file_catalog_grant_t *grant,
                                   const uint8_t *inner, size_t inner_len, uint8_t *reply, size_t cap)
{
	fzn_file_catalog_err_t err;

	if (!s || !grant || !inner || !reply)
		return 0;
	if (s->open && strcmp(s->store.dir, grant->store) != 0 && s->stage != 0 && s->stage != 4)
		return serve_busy(s, "another catalog is being made ready here; ask again", reply, cap);
	if ((err = serve_store(s, grant->store, 0)) != FZN_FILE_CATALOG_OK)
		return fzn_status_write(reply, cap, FZN_STATUS_ERROR, "the catalog's store here would not open");
	return fzn_node_files_answer(&s->store.files, inner, inner_len, reply, cap);
}

size_t fzn_file_catalog_serve_answer(fzn_file_catalog_serve_t *s, const fzn_file_catalog_grants_t *grants,
                                     const uint8_t sender[32], const uint8_t *request, size_t request_len,
                                     uint8_t *reply, size_t cap)
{
	char root[FZN_FILE_CATALOG_SYNC_ROOT_MAX + 1u];
	const fzn_file_catalog_grant_t *grant = NULL;
	situ_msg_t m;
	situ_view_t v, b;
	fzn_catalog_sync_op_t op;

	if (!s || !sender || !request || request_len < 2u || request[0] != FZN_CMD_CATALOG || request_len > UINT32_MAX)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_catalog_sync_message_view(&m, 0u, (uint32_t)request_len, &v) != SITU_OK
	    || fzn_catalog_sync_message_validate(v) != SITU_OK)
		return fzn_status_write(reply, cap, FZN_STATUS_MALFORMED, "not a catalog's request");
	op = fzn_catalog_sync_message_op_get(v);
	if (op == FZN_CATALOG_SYNC_OP_VERSION_ASK && fzn_catalog_sync_message_body_version_ask_view(v, &b) == SITU_OK) {
		const size_t len = fzn_catalog_sync_version_ask_root_len(b);

		memcpy(root, fzn_catalog_sync_version_ask_root_ptr(b), len);
		root[len] = '\0';
		if (!fzn_file_catalog_sync_root_ok(root, len))
			return fzn_status_write(reply, cap, FZN_STATUS_MALFORMED, "not an absolute path");
		/* NOTHING SAID OF WHAT IS NOT GRANTED: whether a catalog of that path
		 * is kept here at all is the catalog's to keep. */
		if (!(grant = fzn_file_catalog_grants_find(grants, sender, root))) {
			SYNC_LOG(s->log, "file_catalog/serve", FLOG_NOTE,
			         "refused %02x%02x%02x%02x the catalog of %s: nothing here grants it that", sender[0],
			         sender[1], sender[2], sender[3], root);
			return fzn_status_write(reply, cap, FZN_STATUS_DENIED, "no catalog of that path is granted to this host");
		}
		return fzn_file_catalog_serve_version(s, grant, root, fzn_catalog_sync_version_ask_at_get(b), reply, cap);
	}
	if (op == FZN_CATALOG_SYNC_OP_VERSION_FROM && fzn_catalog_sync_message_body_version_from_view(v, &b) == SITU_OK) {
		const size_t len = fzn_catalog_sync_version_from_root_len(b);

		memcpy(root, fzn_catalog_sync_version_from_root_ptr(b), len);
		root[len] = '\0';
		if (!fzn_file_catalog_sync_root_ok(root, len))
			return fzn_status_write(reply, cap, FZN_STATUS_MALFORMED, "not an absolute path");
		if (!(grant = fzn_file_catalog_grants_find(grants, sender, root))) {
			SYNC_LOG(s->log, "file_catalog/serve", FLOG_NOTE,
			         "refused %02x%02x%02x%02x the catalog of %s: nothing here grants it that", sender[0],
			         sender[1], sender[2], sender[3], root);
			return fzn_status_write(reply, cap, FZN_STATUS_DENIED, "no catalog of that path is granted to this host");
		}
		return fzn_file_catalog_serve_version_from(s, grant, root, fzn_catalog_sync_version_from_at_get(b),
		                                           fzn_catalog_sync_version_from_have_get(b),
		                                           fzn_catalog_sync_version_from_digest_ptr(b),
		                                           fzn_catalog_sync_version_from_depth_get(b), reply, cap);
	}
	if (op == FZN_CATALOG_SYNC_OP_BLOB && fzn_catalog_sync_message_body_blob_view(v, &b) == SITU_OK) {
		/* THE STORE THE ASKER WAS GRANTED: the one open, where it is, so the
		 * blob is the one its version names. */
		for (size_t i = 0; grants && i < grants->n; i++)
			if (memcmp(grants->list[i].host, sender, 32u) == 0
			    && (!grant || (s->open && strcmp(grants->list[i].store, s->store.dir) == 0)))
				grant = &grants->list[i];
		if (!grant) {
			SYNC_LOG(s->log, "file_catalog/serve", FLOG_NOTE,
			         "refused %02x%02x%02x%02x a catalog's blob: nothing here is granted to it", sender[0], sender[1],
			         sender[2], sender[3]);
			return fzn_status_write(reply, cap, FZN_STATUS_DENIED, "no catalog is granted to this host");
		}
		{
			const size_t n = fzn_file_catalog_serve_blob(s, grant, fzn_catalog_sync_blob_inner_ptr(b),
			                                             fzn_catalog_sync_blob_inner_len(b), reply, cap);

			/* NOT HELD HERE WHOLE: said as node/files' peers say it. */
			if (!n && cap >= 6u) {
				memcpy(reply, "absent", 6u);
				return 6u;
			}
			return n;
		}
	}
	return fzn_status_write(reply, cap, FZN_STATUS_UNSUPPORTED, "no such catalog request between hosts");
}

/* ----------------------------------------------------------------- pulling */

/* THE HEAD OF A VERSION'S FILE, to be compared: its root's path is at most FZN_FILE_CATALOG_SYNC_ROOT_MAX. */
#define HEAD_COMPARED ((uint64_t)FZN_FILE_CATALOG_SYNC_ROOT_MAX + 4096u)

/* WHAT A PERSON IS TO DO of a source whose catalog is another than the one pulled before. */
#define BEGUN_AGAIN(what)                                                                                        \
	what ": its catalog was begun again there. This store keeps what it has; pull into another directory "    \
	     "to have the source's from now on"

/* A FETCH OF THE PULL'S ENDED: its pace's share given back, what it placed
 * in `*placed`, node/files' word on whether its blob is whole. */
static fzn_node_files_err_t slot_end(fzn_file_catalog_pull_t *p, fzn_file_catalog_pull_slot_t *s, uint64_t *placed)
{
	size_t holders = 0;
	fzn_node_files_err_t err;

	*placed = 0;
	if (!s->on)
		return FZN_NODE_FILES_ERR_ABSENT;
	err = fzn_node_files_fetching_end(&s->fetching, placed, &holders);
	p->pace_out = p->pace_out > s->out ? p->pace_out - s->out : 0u;
	s->out = 0;
	s->on = 0;
	p->in_flight--;
	return err;
}

static void pull_fail(fzn_file_catalog_pull_t *p, const char *format, ...) __attribute__((format(printf, 2, 3)));

/* EVERY FETCH ENDED, and the version's list let go of: what arrived is on
 * disk, each leaf placed in its blob's sidecar, for the next pull. */
static void pull_halt(fzn_file_catalog_pull_t *p)
{
	uint64_t placed = 0;

	for (size_t i = 0; i < FZN_FILE_CATALOG_SYNC_FLIGHT; i++)
		(void)slot_end(p, &p->places[i], &placed);
	if (p->reading)
		fzn_file_catalog_reader_close(&p->reader);
	p->reading = 0;
}

static void pull_fail(fzn_file_catalog_pull_t *p, const char *format, ...)
{
	va_list ap;

	va_start(ap, format);
	(void)vsnprintf(p->why, sizeof(p->why), format, ap);
	va_end(ap);
	pull_halt(p);
	p->stage = FZN_FILE_CATALOG_PULL_FAILED;
	SYNC_LOG(p->log, "file_catalog/pull", FLOG_WARN, "the pull of %s stopped: %s", p->root, p->why);
}

static int kept_root(fzn_file_catalog_pull_t *p, char *out, size_t cap);

fzn_file_catalog_err_t fzn_file_catalog_pull_begin(fzn_file_catalog_pull_t *p, const char *into, const char *root,
                                                   uint64_t at, size_t window, const fzn_hash_ops_t *hash,
                                                   const fzn_aead_ops_t *aead, const fzn_random_ops_t *rng,
                                                   struct flog_t *log)
{
	char kept[FZN_FILE_CATALOG_SYNC_ROOT_MAX + 1u];
	char path[FZN_FILE_CATALOG_DIR_MAX + 32u];
	fzn_file_catalog_err_t err;

	if (!p || !into || !root || !fzn_file_catalog_sync_root_ok(root, strlen(root)) || window == 0u)
		return FZN_FILE_CATALOG_ERR_MALFORMED;
	memset(p, 0, sizeof(*p));
	p->lock_fd = -1;
	p->log = log;
	p->window = window;
	p->into.log = log;
	if ((err = fzn_file_catalog_store_open(&p->into, into, 1, hash, aead, rng)) != FZN_FILE_CATALOG_OK)
		return err;
	p->open = 1;
	/* ONE AT A TIME IN A STORE, a scan or a pull: the scan's own lock. */
	if (!fzn_file_catalog_store_path(&p->into, path, sizeof(path), "lock")
	    || (p->lock_fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600)) < 0
	    || flock(p->lock_fd, LOCK_EX | LOCK_NB) != 0) {
		err = p->lock_fd >= 0 && errno == EWOULDBLOCK ? FZN_FILE_CATALOG_ERR_BUSY : FZN_FILE_CATALOG_ERR_STORE;
		fzn_file_catalog_pull_end(p);
		return err;
	}
	fzn_file_catalog_store_look(&p->into);
	/* A STORE KEEPS ONE ROOT, as a scanned one does. */
	if (!kept_root(p, kept, sizeof(kept)) || (kept[0] && strcmp(kept, root) != 0)) {
		SYNC_LOG(log, "file_catalog/pull", FLOG_WARN, "not pulling %s into %s, which keeps the catalog of %s", root,
		         into, kept[0] ? kept : "a version that does not read");
		fzn_file_catalog_pull_end(p);
		return FZN_FILE_CATALOG_ERR_ROOT;
	}
	(void)snprintf(p->root, sizeof(p->root), "%s", root);
	p->at = at;
	/* THE VERSION HELD, told the source (sec 2104): the newest, where a
	 * delta may stand on it here. */
	if (p->into.latest && (!at || at > p->into.latest) && p->into.deltas_max
	    && fzn_file_catalog_version_tail(&p->into, p->into.latest, &p->have_depth, p->have_digest)
	    && p->have_depth + 1u <= p->into.deltas_max && p->have_depth + 1u <= FZN_FILE_CATALOG_DELTAS_LIMIT)
		p->have = p->into.latest;
	p->flight = FZN_FILE_CATALOG_SYNC_FLIGHT;
	for (size_t i = 0; i < FZN_FILE_CATALOG_SYNC_FLIGHT; i++)
		p->places[i].piece = FZN_FILE_CATALOG_PULL_FREE;
	p->stage = FZN_FILE_CATALOG_PULL_ASKING;
	if (p->have)
		SYNC_LOG(log, "file_catalog/pull", FLOG_INFO,
		         "pulling version %llu of %s into %s, as a delta on the version %llu held here where the source may",
		         (unsigned long long)at, root, into, (unsigned long long)p->have);
	else
		SYNC_LOG(log, "file_catalog/pull", FLOG_INFO, "pulling version %llu of %s into %s",
		         (unsigned long long)at, root, into);
	return FZN_FILE_CATALOG_OK;
}

static int ask_version(fzn_file_catalog_pull_t *p, uint8_t *request, size_t cap, size_t *len)
{
	uint8_t body[8u + 8u + 32u + 1u + 2u + FZN_FILE_CATALOG_SYNC_ROOT_MAX];
	uint32_t body_len = 0, wrote = 0;

	/* THE VERSION HELD NAMED, so that a delta on it may come: a source
	 * before sec 2104 refuses the ask, and is asked whole. */
	if (p->have && !p->whole_only) {
		if (fzn_catalog_sync_version_from_build(body, sizeof(body), p->at, p->have, p->have_digest,
		                                        (uint8_t)p->have_depth, (const uint8_t *)p->root,
		                                        (uint32_t)strlen(p->root), &body_len)
		            != SITU_OK
		    || fzn_catalog_sync_message_build_version_from(request, (uint32_t)cap, (uint8_t)FZN_CMD_CATALOG, body,
		                                                   body_len, &wrote)
		               != SITU_OK)
			return 0;
		*len = wrote;
		return 1;
	}
	if (fzn_catalog_sync_version_ask_build(body, sizeof(body), p->at, (const uint8_t *)p->root, (uint32_t)strlen(p->root),
	                                       &body_len)
	            != SITU_OK
	    || fzn_catalog_sync_message_build_version_ask(request, (uint32_t)cap, (uint8_t)FZN_CMD_CATALOG, body, body_len,
	                                                  &wrote)
	               != SITU_OK)
		return 0;
	*len = wrote;
	return 1;
}

/* THE INCOMING VERSION'S STORE: `into/incoming`, its own `versions/`. */
static int incoming(const fzn_file_catalog_pull_t *p, fzn_file_catalog_store_t *in)
{
	char dir[FZN_FILE_CATALOG_DIR_MAX + 32u];

	memset(in, 0, sizeof(*in));
	in->hash = p->into.hash;
	in->log = p->log;
	if (!fzn_file_catalog_store_path(&p->into, in->dir, sizeof(in->dir), "incoming")
	    || (mkdir(in->dir, 0700) != 0 && errno != EEXIST) || !fzn_file_catalog_store_path(in, dir, sizeof(dir), "versions")
	    || (mkdir(dir, 0700) != 0 && errno != EEXIST))
		return 0;
	return 1;
}

static int piece_add(fzn_file_catalog_pull_t *p, const fzn_file_catalog_piece_t *piece)
{
	if (p->n_pieces == p->cap_pieces) {
		size_t cap = p->cap_pieces ? 2u * p->cap_pieces : 64u;
		fzn_file_catalog_pull_piece_t *more = realloc(p->pieces, cap * sizeof(*more));

		if (!more)
			return 0;
		p->pieces = more;
		p->cap_pieces = cap;
	}
	memcpy(p->pieces[p->n_pieces].root, piece->root, 32u);
	memcpy(p->pieces[p->n_pieces].key, piece->key, 32u);
	p->pieces[p->n_pieces].length = piece->length;
	p->pieces[p->n_pieces].done = 0;
	p->n_pieces++;
	return 1;
}

/* THE ROOT THE STORE KEEPS ALREADY, "" for none. */
static int kept_root(fzn_file_catalog_pull_t *p, char *out, size_t cap)
{
	fzn_file_catalog_reader_t r;

	out[0] = '\0';
	if (!p->into.latest)
		return 1;
	/* THE NEWEST THAT OPENS, sec 2440: each of the store's is of one root, and
	 * a newest whose head is damaged refused every pull after it. */
	for (uint64_t n = p->into.latest; n; n--) {
		if (fzn_file_catalog_reader_open(&p->into, n, &r) != FZN_FILE_CATALOG_OK)
			continue;
		(void)snprintf(out, cap, "%s", r.root);
		fzn_file_catalog_reader_close(&r);
		return 1;
	}
	return 0;
}

/* THE VERSION HELD, and every version under it, linked into `incoming`
 * beside a delta on it -- a reading finds a delta's base beside it -- or
 * those links taken away again. 1, or 0 with errno. */
static int base_link(fzn_file_catalog_pull_t *p, int on)
{
	char from[FZN_FILE_CATALOG_DIR_MAX + 64u], to[FZN_FILE_CATALOG_DIR_MAX + 64u];
	uint64_t n = p->have, next = 0;

	if (!p->have || (!on && !p->based))
		return 1;
	p->based = on;
	for (unsigned depth = 0; n && depth <= FZN_FILE_CATALOG_DELTAS_LIMIT; depth++, n = next) {
		if (!fzn_file_catalog_version_path(&p->into, from, sizeof(from), n)
		    || !fzn_file_catalog_version_path(&p->incoming, to, sizeof(to), n)
		    || !fzn_file_catalog_version_base(&p->into, n, &next)) {
			errno = ENOENT;
			return !on;
		}
		(void)unlink(to);
		if (on && link(from, to) != 0)
			return 0;
	}
	return 1;
}

static uint64_t ms_now(void)
{
	struct timespec t;

	return clock_gettime(CLOCK_MONOTONIC, &t) == 0 ? (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u : 0u;
}

/* THE VERSION'S FILE, whole here: opened out of its blob into `incoming`,
 * its head checked -- the root and number asked -- and its list then read a
 * step a call (`list_step`). */
static void version_arrived(fzn_file_catalog_pull_t *p)
{
	char path[FZN_FILE_CATALOG_DIR_MAX + 64u], kept[FZN_FILE_CATALOG_SYNC_ROOT_MAX + 1u];

	if (!kept_root(p, kept, sizeof(kept))) {
		pull_fail(p, "the store's newest version would not read");
		return;
	}
	if (kept[0] && strcmp(kept, p->root) != 0) {
		pull_fail(p, "the store keeps the catalog of %s, not of %s", kept, p->root);
		return;
	}
	if (!incoming(p, &p->incoming) || !fzn_file_catalog_version_path(&p->incoming, path, sizeof(path), p->number)) {
		pull_fail(p, "the store's incoming directory could not be made");
		return;
	}
	(void)chmod(path, 0600);
	(void)unlink(path);
	p->laid = 0;
	p->n_pieces = p->next = 0;
	p->held = p->fetched = p->bytes = p->bytes_fetched = 0;
	p->stage = FZN_FILE_CATALOG_PULL_LISTING;
}

/* WHETHER THE VERSION HELD UNDER THE SOURCE'S NUMBER IS THE SOURCE'S, sec 2222, off the head of its
 * file, which is here before the rest: made at the same instant, it is. A number alone says it of a
 * catalog that was begun again there -- its store lost, or the directory's -- and whose first
 * versions were then called held here, with nothing pulled, for as many scans as there had been.
 * 1 once the pull is over with it, 0 while the head is not here. */
static int compared(fzn_file_catalog_pull_t *p)
{
	const uint64_t n = p->version_ref.length < HEAD_COMPARED ? p->version_ref.length : HEAD_COMPARED;
	char path[FZN_FILE_CATALOG_DIR_MAX + 64u];
	uint64_t here = 0, there = 0, length = 0;
	fzn_file_catalog_err_t err;
	fzn_node_files_err_t ferr;
	int whole = 0;

	if (!incoming(p, &p->incoming) || !fzn_file_catalog_version_path(&p->incoming, path, sizeof(path), p->number)) {
		pull_fail(p, "the store's incoming directory could not be made");
		return 1;
	}
	(void)unlink(path);
	ferr = fzn_node_files_read_range(&p->into.files, &p->version_ref, 0, n, path, &whole);
	if (ferr == FZN_NODE_FILES_ERR_ABSENT)
		return 0;
	if (ferr != FZN_NODE_FILES_OK) {
		pull_fail(p, "the head of the source's version would not open here: %s", fzn_node_files_err_str(ferr));
		return 1;
	}
	err = fzn_file_catalog_version_made(&p->incoming, p->number, &there);
	(void)unlink(path);
	if (err != FZN_FILE_CATALOG_OK) {
		pull_fail(p, "the version pulled does not read: %s", fzn_file_catalog_err_str(err));
		return 1;
	}
	if ((err = fzn_file_catalog_version_made(&p->into, p->number, &here)) != FZN_FILE_CATALOG_OK) {
		pull_fail(p, "version %llu held here does not read: %s", (unsigned long long)p->number,
		          fzn_file_catalog_err_str(err));
		return 1;
	}
	if (here != there) {
		pull_fail(p, BEGUN_AGAIN("the source's version %llu is not the version %llu held here"),
		          (unsigned long long)p->number, (unsigned long long)p->number);
	} else {
		pull_halt(p);
		(void)snprintf(p->why, sizeof(p->why), "version %llu was held here already", (unsigned long long)p->number);
		p->stage = FZN_FILE_CATALOG_PULL_DONE;
		SYNC_LOG(p->log, "file_catalog/pull", FLOG_INFO, "version %llu of %s is held here already; nothing pulled",
		         (unsigned long long)p->number, p->root);
	}
	/* THE HEAD ALONE WAS WANTED: what came of the rest is let go. */
	if (fzn_node_files_held(&p->into.files, p->version_ref.root, &length) != FZN_NODE_FILES_OK
	    && (ferr = fzn_node_files_remove(&p->into.files, p->version_ref.root)) != FZN_NODE_FILES_OK)
		SYNC_LOG(p->log, "file_catalog/pull", FLOG_NOTE,
		         "what came of the source's version %llu of %s, only its head being wanted, would not go: %s",
		         (unsigned long long)p->number, p->root, fzn_node_files_err_str(ferr));
	return 1;
}

/* A STEP OF THE VERSION'S FILE, LAY_STEP of it, opened out of its blob, sec 2135: of a million
 * paths the whole took three seconds, and the node's loop stood for them. Its
 * bytes are sent on to the disk as they come, so that the flush before the
 * version is put in the store finds little left. */
static void lay_step(fzn_file_catalog_pull_t *p)
{
	char path[FZN_FILE_CATALOG_DIR_MAX + 64u];
	const uint64_t left = p->version_ref.length - p->laid, n = left < LAY_STEP ? left : LAY_STEP;
	fzn_node_files_err_t ferr = FZN_NODE_FILES_ERR_MALFORMED;
	int whole = 0, fd;

	if (!fzn_file_catalog_version_path(&p->incoming, path, sizeof(path), p->number)
	    || (ferr = fzn_node_files_read_range(&p->into.files, &p->version_ref, p->laid, n, path, &whole))
	               != FZN_NODE_FILES_OK) {
		pull_fail(p, "the version's file would not open here: %s", fzn_node_files_err_str(ferr));
		return;
	}
	if ((fd = open(path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC)) >= 0) {
		(void)sync_file_range(fd, (off_t)p->laid, (off_t)n, SYNC_FILE_RANGE_WRITE);
		(void)close(fd);
	}
	p->laid += n;
}

/* A DELTA THAT DOES NOT READ beside the version held, sec 2440: that one is
 * damaged, and every pull ended so from then on. The source is asked for the
 * version whole, once: 1, or 0 where it was. */
static int whole_instead(fzn_file_catalog_pull_t *p, const char *why)
{
	char path[FZN_FILE_CATALOG_DIR_MAX + 64u];

	if (!p->have || p->whole_only)
		return 0;
	SYNC_LOG(p->log, "file_catalog/pull", FLOG_WARN,
	         "version %llu of %s does not read beside the version %llu held here (%s): asked for whole",
	         (unsigned long long)p->number, p->root, (unsigned long long)p->have, why);
	if (fzn_file_catalog_version_path(&p->incoming, path, sizeof(path), p->number))
		(void)unlink(path);
	(void)base_link(p, 0);
	p->whole_only = 1;
	p->delta = 0;
	p->n_pieces = p->next = 0;
	p->held = p->bytes = p->laid = 0;
	p->waiting_since_ms = p->ask_at_ms = 0;
	p->stage = FZN_FILE_CATALOG_PULL_ASKING;
	return 1;
}

/* THE VERSION'S FILE, all of it here: opened for its list. */
static void version_laid(fzn_file_catalog_pull_t *p)
{
	char path[FZN_FILE_CATALOG_DIR_MAX + 64u];
	fzn_file_catalog_err_t err;

	if (fzn_file_catalog_version_path(&p->incoming, path, sizeof(path), p->number))
		(void)chmod(path, 0400);
	/* A DELTA ON THE VERSION HELD is read beside it (sec 2104). */
	if (p->have && !p->whole_only && !base_link(p, 1)) {
		const int why = errno;

		if (whole_instead(p, strerror(why)))
			return;
		errno = why;
		pull_fail(p, "the version held here could not be read beside the one pulled: %s", strerror(errno));
		return;
	}
	if ((err = fzn_file_catalog_reader_open(&p->incoming, p->number, &p->reader)) != FZN_FILE_CATALOG_OK) {
		if (whole_instead(p, fzn_file_catalog_err_str(err)))
			return;
		pull_fail(p, "the version pulled does not read: %s", fzn_file_catalog_err_str(err));
		return;
	}
	p->reading = 1;
	p->delta = p->reader.delta != NULL;
	if (p->delta && p->reader.base_number != p->have) {
		pull_fail(p, "the version pulled is a delta on %llu, not on the %llu held here",
		          (unsigned long long)p->reader.base_number, (unsigned long long)p->have);
		return;
	}
	SYNC_LOG(p->log, "file_catalog/pull", FLOG_INFO, "version %llu of %s came %s, %llu bytes",
	         (unsigned long long)p->number, p->root, p->delta ? "as a delta on the version held" : "whole",
	         (unsigned long long)p->version_ref.length);
	if (strcmp(p->reader.root, p->root) != 0) {
		pull_fail(p, "the version pulled is of %s, not of %s", p->reader.root, p->root);
		return;
	}
}

/* A STEP OF READING THE VERSION'S LIST, sec 2059: at most
 * FZN_FILE_CATALOG_SYNC_LIST_STEP items, each piece they name listed and
 * wanted where it is not held; at its end -- the chain checked to the last
 * frame -- the pieces are fetched. A version of millions of paths is read
 * over many passes of the caller's loop, never in one. */
static void list_step(fzn_file_catalog_pull_t *p)
{
	fzn_file_catalog_entry_t *e;
	const uint64_t began = ms_now();
	unsigned n = 0;
	int rc = 1;

	if (!p->reading) {
		if (p->laid < p->version_ref.length)
			lay_step(p);
		else
			version_laid(p);
		return;
	}
	while (n++ < FZN_FILE_CATALOG_SYNC_LIST_STEP && ms_now() - began < LIST_STEP_MS && (rc = fzn_file_catalog_reader_next(&p->reader, &e)) == 1) {
		if (e->step || e->content != FZN_FILE_CATALOG_CONTENT_PRESENT)
			continue;
		for (size_t i = 0; i < e->n_pieces; i++) {
			uint64_t length = 0;

			if (!e->pieces[i].present)
				continue;
			if (!piece_add(p, &e->pieces[i])) {
				pull_fail(p, "out of memory for the pieces' list");
				return;
			}
			p->bytes += e->pieces[i].length;
			if (fzn_node_files_held(&p->into.files, e->pieces[i].root, &length) == FZN_NODE_FILES_OK) {
				p->pieces[p->n_pieces - 1u].done = 1;
				p->held++;
			}
			else if (fzn_node_files_want(&p->into.files, e->pieces[i].root, e->pieces[i].length)
			         != FZN_NODE_FILES_OK) {
				pull_fail(p, "a piece could not be wanted here");
				return;
			}
		}
	}
	if (rc == 1)
		return;
	fzn_file_catalog_reader_close(&p->reader);
	p->reading = 0;
	if (rc < 0 && p->delta && whole_instead(p, fzn_file_catalog_err_str((fzn_file_catalog_err_t)rc)))
		return;
	if (rc < 0) {
		pull_fail(p, "the version pulled is damaged: %s", fzn_file_catalog_err_str((fzn_file_catalog_err_t)rc));
		return;
	}
	SYNC_LOG(p->log, "file_catalog/pull", FLOG_INFO,
	         "version %llu of %s read: %zu piece(s), %llu bytes, %llu piece(s) held here already",
	         (unsigned long long)p->number, p->root, p->n_pieces, (unsigned long long)p->bytes,
	         (unsigned long long)p->held);
	p->stage = FZN_FILE_CATALOG_PULL_PIECES;
}

/* EVERY PIECE HERE: the version named into `versions/`, never over one. */
static void pull_finish(fzn_file_catalog_pull_t *p)
{
	char from[FZN_FILE_CATALOG_DIR_MAX + 64u], to[FZN_FILE_CATALOG_DIR_MAX + 64u];
	int fd;

	if (p->lacked) {
		pull_fail(p, "the source does not hold %llu of the %zu pieces its version names; the others are here, and it is put in "
		          "the store once they all are", (unsigned long long)p->lacked, p->n_pieces);
		return;
	}
	if (!fzn_file_catalog_version_path(&p->incoming, from, sizeof(from), p->number)
	    || !fzn_file_catalog_version_path(&p->into, to, sizeof(to), p->number)) {
		pull_fail(p, "the store's paths are too long");
		return;
	}
	/* ON THE DISK before the store names it as the newest. */
	if ((fd = open(from, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)) < 0 || fsync(fd) != 0) {
		pull_fail(p, "the version's file would not be written out: %s", strerror(errno));
		if (fd >= 0)
			(void)close(fd);
		return;
	}
	(void)close(fd);
	if (link(from, to) != 0) {
		pull_fail(p, "the version could not be put in the store: %s", strerror(errno));
		return;
	}
	(void)unlink(from);
	(void)base_link(p, 0);
	p->stage = FZN_FILE_CATALOG_PULL_DONE;
	SYNC_LOG(p->log, "file_catalog/pull", FLOG_INFO,
	         "version %llu of %s pulled: %zu piece(s), %llu held already, %llu fetched, %llu of %llu bytes fetched, "
	         "%zu fetch(es) in flight at most",
	         (unsigned long long)p->number, p->root, p->n_pieces, (unsigned long long)p->held,
	         (unsigned long long)p->fetched, (unsigned long long)p->bytes_fetched, (unsigned long long)p->bytes,
	         p->most_in_flight);
}

/* THE PULL'S PACE LENT TO ONE OF ITS FETCHES before a step of it, sec 1996:
 * what all of them have out, all have been delivered, the rates and the
 * round trip -- so that fetch asks only what the link has room for beside
 * the others, and a span's rate is measured against what the link carried
 * for all of them meanwhile. `pace_back` takes back what the step changed. */
static uint64_t pace_in(fzn_file_catalog_pull_t *p, fzn_file_catalog_pull_slot_t *s)
{
	fzn_node_files_fetching_t *f = &s->fetching;

	f->pace_out[0] = p->pace_out;
	f->pace_delivered[0] = p->pace_delivered;
	if (p->pace_samples) {
		memcpy(f->pace_rates[0], p->pace_rates, sizeof(p->pace_rates));
		f->pace_samples[0] = p->pace_samples;
	}
	if (p->pace_base_ms)
		f->pace_base_ms[0] = p->pace_base_ms;
	return f->pace_out[0];
}

static void pace_back(fzn_file_catalog_pull_t *p, fzn_file_catalog_pull_slot_t *s, uint64_t out_before)
{
	const fzn_node_files_fetching_t *f = &s->fetching;

	/* WHAT THIS FETCH ASKED, or was answered, in the step: its own share. */
	if (f->pace_out[0] >= out_before) {
		s->out += f->pace_out[0] - out_before;
		p->pace_out += f->pace_out[0] - out_before;
		if (p->pace_out > p->pace_out_most)
			p->pace_out_most = p->pace_out;
	} else {
		const uint64_t gone = out_before - f->pace_out[0];

		s->out = s->out > gone ? s->out - gone : 0u;
		p->pace_out = p->pace_out > gone ? p->pace_out - gone : 0u;
	}
	p->pace_delivered = f->pace_delivered[0];
	if (f->pace_samples[0] > p->pace_samples || (f->pace_samples[0] && f->pace_samples[0] != p->pace_samples)) {
		memcpy(p->pace_rates, f->pace_rates[0], sizeof(p->pace_rates));
		p->pace_samples = f->pace_samples[0];
	}
	/* THE ROUND TRIP WITH NOTHING AHEAD is the shortest any measured: a
	 * holds question answered behind another fetch's span is no measure of
	 * the link. */
	if (f->pace_base_ms[0] && (!p->pace_base_ms || f->pace_base_ms[0] < p->pace_base_ms))
		p->pace_base_ms = f->pace_base_ms[0];
}

/* A FETCH OVER: its blob whole -- a piece counted, or the version's list
 * begun -- or begun again, or the pull given up on. */
static void fetch_over(fzn_file_catalog_pull_t *p, fzn_file_catalog_pull_slot_t *s)
{
	uint64_t placed = 0;
	const fzn_node_files_err_t err = slot_end(p, s, &placed);

	if (err == FZN_NODE_FILES_OK) {
		s->failures = 0;
		if (s->piece == FZN_FILE_CATALOG_PULL_OWN) {
			s->piece = FZN_FILE_CATALOG_PULL_FREE;
			if (!p->comparing)
				version_arrived(p);
			else if (!compared(p))
				pull_fail(p, "the source's version %llu came, and its head is not here", (unsigned long long)p->number);
			return;
		}
		if (s->piece < p->n_pieces) {
			p->pieces[s->piece].done = 2;
			p->fetched++;
			p->bytes_fetched += s->length;
		}
		s->piece = FZN_FILE_CATALOG_PULL_FREE;
		return;
	}
	if (placed)
		s->failures = 0;
	else if (++s->failures >= FETCH_TRIES) {
		/* ONE PIECE GONE FROM THE SOURCE'S STORE costs the others nothing, sec
		 * 2440: the pull ended there, at each run, and nothing after that piece
		 * was ever backed up. */
		if (err == FZN_NODE_FILES_ERR_NOT_THERE && s->piece < p->n_pieces) {
			const uint8_t *root = p->pieces[s->piece].root;

			(void)root; /* for the entry, which a build may leave out */
			if (!p->lacked++)
				SYNC_LOG(p->log, "file_catalog/pull", FLOG_WARN, "the source does not hold a piece its version %llu of "
				         "%s names, %02x%02x%02x%02x, %llu bytes: on with the others", (unsigned long long)p->number,
				         p->root, root[0], root[1], root[2], root[3], (unsigned long long)s->length);
			p->pieces[s->piece].done = 3;
			s->piece = FZN_FILE_CATALOG_PULL_FREE;
			s->failures = 0;
			return;
		}
		if (err == FZN_NODE_FILES_ERR_NOT_THERE)
			pull_fail(p, "the source does not hold all its version names");
		else
			pull_fail(p, "the source's answers stopped coming: %s", fzn_node_files_err_str(err));
		return;
	}
	SYNC_LOG(p->log, "file_catalog/pull", FLOG_DEBUG, "a blob's fetch ended %s, %llu leaf(s) placed; asked again",
	         fzn_node_files_err_str(err), (unsigned long long)placed);
}

/* A FETCH BEGUN IN `s` of the blob it holds: running, or over at once where
 * the blob is here already, or put off where another fetch has it (the same
 * bytes named twice in a version) -- 0 then, the slot keeping its piece. */
static int slot_begin(fzn_file_catalog_pull_t *p, fzn_file_catalog_pull_slot_t *s)
{
	const uint8_t *root = s->piece == FZN_FILE_CATALOG_PULL_OWN ? p->version_ref.root : p->pieces[s->piece].root;
	fzn_node_files_err_t err;
	size_t need;

	s->length = s->piece == FZN_FILE_CATALOG_PULL_OWN ? p->version_ref.length : p->pieces[s->piece].length;
	err = fzn_node_files_fetching_begin(&s->fetching, &p->into.files, root, 1u, p->window, FETCH_BUDGET);
	if (err == FZN_NODE_FILES_ERR_BUSY)
		return 0;
	if (err != FZN_NODE_FILES_OK) {
		pull_fail(p, "a fetch could not begin here: %s", fzn_node_files_err_str(err));
		return 0;
	}
	s->on = 1;
	s->out = 0;
	s->epoch = ++p->epochs;
	if (++p->in_flight > p->most_in_flight)
		p->most_in_flight = p->in_flight;
	if (fzn_node_files_fetching_over(&s->fetching)) {
		fetch_over(p, s);
		return 1;
	}
	/* WHAT HAS ARRIVED OF IT, in a bitmap of its own (sec 2059). */
	need = fzn_node_files_fetching_bitmap_len(&s->fetching);
	if (need > s->bitmap_cap) {
		uint8_t *more = realloc(s->bitmap, need);

		if (!more) {
			pull_fail(p, "out of memory for a fetch's bitmap");
			return 0;
		}
		s->bitmap = more;
		s->bitmap_cap = need;
	}
	if (!fzn_node_files_fetching_own(&s->fetching, s->bitmap, s->bitmap_cap)) {
		pull_fail(p, "a fetch would not take a bitmap of its own");
		return 0;
	}
	return 1;
}

/* FETCHES BEGUN in the places free, while pieces are left: the version's own
 * blob alone first, then a piece each. A piece here already -- by this pull,
 * or another, since the list was read -- is counted fetched and passed. */
static void fill(fzn_file_catalog_pull_t *p)
{
	uint64_t have = 0;

	for (size_t i = 0; i < p->flight; i++) {
		fzn_file_catalog_pull_slot_t *s = &p->places[i];

		if (p->stage != FZN_FILE_CATALOG_PULL_VERSION && p->stage != FZN_FILE_CATALOG_PULL_PIECES)
			return;
		if (s->on)
			continue;
		if (s->piece == FZN_FILE_CATALOG_PULL_FREE) {
			if (p->stage == FZN_FILE_CATALOG_PULL_VERSION) {
				if (i)
					return;
				s->piece = FZN_FILE_CATALOG_PULL_OWN;
			} else {
				while (p->next < p->n_pieces
				       && (p->pieces[p->next].done
				           || fzn_node_files_held(&p->into.files, p->pieces[p->next].root, &have)
				                      == FZN_NODE_FILES_OK)) {
					if (!p->pieces[p->next].done) {
						p->pieces[p->next].done = 2;
						p->fetched++;
					}
					p->next++;
				}
				if (p->next == p->n_pieces)
					continue;
				s->piece = p->next++;
			}
		}
		(void)slot_begin(p, s);
	}
}

/* WHETHER EVERY PIECE IS HERE: none left to give a fetch, none held by one. */
static int all_here(const fzn_file_catalog_pull_t *p)
{
	if (p->next < p->n_pieces)
		return 0;
	for (size_t i = 0; i < FZN_FILE_CATALOG_SYNC_FLIGHT; i++)
		if (p->places[i].on || p->places[i].piece != FZN_FILE_CATALOG_PULL_FREE)
			return 0;
	return 1;
}

/* A REQUEST OF FETCH `i`'s KEPT, its tag the pull's: 1, or 0 with no room. */
static int ask_kept(fzn_file_catalog_pull_t *p, size_t i, uint32_t inner, uint32_t *tag)
{
	for (size_t n = 0; n < FZN_FILE_CATALOG_SYNC_ASKS; n++) {
		const size_t at = (p->ask_seq + n) % FZN_FILE_CATALOG_SYNC_ASKS;

		if (p->asks[at].live)
			continue;
		p->ask_seq = (uint32_t)(at + 1u);
		p->asks[at].live = 1;
		p->asks[at].slot = (uint8_t)i;
		p->asks[at].epoch = p->places[i].epoch;
		p->asks[at].inner = inner;
		/* A TAG NOT SEEN AGAIN SOON: the place, and a count above it. */
		p->asks[at].tag = (uint32_t)at | (++p->epochs << 9);
		p->asks_live++;
		*tag = p->asks[at].tag;
		return 1;
	}
	return 0;
}

int fzn_file_catalog_pull_next(fzn_file_catalog_pull_t *p, uint64_t now_ms, int may_fetch, int *kind, uint32_t *tag,
                               uint8_t *request, size_t cap, size_t *request_len)
{
	if (!p || !kind || !tag || !request || !request_len)
		return 0;
	for (;;) {
		int reaped = 0;

		if (p->stage == FZN_FILE_CATALOG_PULL_ASKING) {
			if (p->asking || now_ms < p->ask_at_ms || !ask_version(p, request, cap, request_len))
				return 0;
			p->asking = 1;
			*kind = FZN_FILE_CATALOG_PULL_ASK_VERSION;
			*tag = 0;
			return 1;
		}
		/* A STEP OF THE LIST, and the caller's loop goes on. */
		if (p->stage == FZN_FILE_CATALOG_PULL_LISTING) {
			list_step(p);
			return 0;
		}
		if (p->stage != FZN_FILE_CATALOG_PULL_VERSION && p->stage != FZN_FILE_CATALOG_PULL_PIECES)
			return 0;
		/* THE FETCHES OVER, ended. */
		for (size_t i = 0; i < FZN_FILE_CATALOG_SYNC_FLIGHT && p->stage != FZN_FILE_CATALOG_PULL_FAILED; i++)
			if (p->places[i].on && fzn_node_files_fetching_over(&p->places[i].fetching)) {
				fetch_over(p, &p->places[i]);
				reaped = 1;
			}
		if (p->stage != FZN_FILE_CATALOG_PULL_VERSION && p->stage != FZN_FILE_CATALOG_PULL_PIECES)
			continue;
		if (p->comparing && p->places[0].on && p->places[0].fetching.placed != p->compared_at) {
			p->compared_at = p->places[0].fetching.placed;
			if (compared(p))
				return 0;
		}
		if (may_fetch)
			fill(p);
		if (p->stage != FZN_FILE_CATALOG_PULL_VERSION && p->stage != FZN_FILE_CATALOG_PULL_PIECES)
			continue;
		if (p->stage == FZN_FILE_CATALOG_PULL_PIECES && all_here(p)) {
			pull_finish(p);
			return 0;
		}
		/* WHAT THE FETCHES WOULD ASK, a turn each, while the pace has room. */
		if (p->asks_live < FZN_FILE_CATALOG_SYNC_ASKS)
			for (size_t j = 0; j < p->flight; j++) {
				const size_t i = (p->turn + j) % p->flight;
				fzn_file_catalog_pull_slot_t *s = &p->places[i];
				uint8_t inner[2048];
				size_t inner_len = 0, peer = 0;
				uint8_t body[2u + sizeof(inner)];
				uint32_t body_len = 0, wrote = 0, inner_tag = 0;
				uint64_t before;
				int asks;

				if (!s->on)
					continue;
				/* NO MORE LEAVES OUT TOGETHER THAN ONE FETCH'S WINDOW OF SPANS:
				 * what the caller's socket buffers, sec 494. A question of who
				 * holds a blob carries none, and is asked regardless; a fetch
				 * alone in flight is bounded by its own window, as stage 2's
				 * was -- counting its leaves here would cut a large piece's
				 * smaller spans short of it. */
				if (s->fetching.phase == 1 || (s->fetching.phase == 0 && s->fetching.asked[0] == 2)) {
					const uint64_t want = s->fetching.span[0] < s->fetching.h.leaves ? s->fetching.span[0]
					                                                                 : s->fetching.h.leaves;

					if (p->pace_out > s->out && p->pace_out + want > (uint64_t)p->window * FZN_NODE_FILES_SPAN)
						continue;
					/* NOR WHILE THE PACE IS FULL with nothing of its own out:
					 * node/files would read that as nothing left to ask, and
					 * end the fetch. */
					if (!s->fetching.n_out) {
						before = pace_in(p, s);
						if (!fzn_node_files_pace_room(&s->fetching, 0, s->fetching.span[0])) {
							pace_back(p, s, before);
							continue;
						}
						pace_back(p, s, before);
					}
				}
				before = pace_in(p, s);
				asks = fzn_node_files_fetching_next(&s->fetching, now_ms, &peer, &inner_tag, inner, sizeof(inner),
				                                    &inner_len);
				pace_back(p, s, before);
				if (!asks) {
					reaped |= fzn_node_files_fetching_over(&s->fetching);
					continue;
				}
				if (fzn_catalog_sync_blob_build(body, sizeof(body), inner, (uint32_t)inner_len, &body_len) != SITU_OK
				    || fzn_catalog_sync_message_build_blob(request, (uint32_t)cap, (uint8_t)FZN_CMD_CATALOG, body,
				                                           body_len, &wrote)
				               != SITU_OK
				    || !ask_kept(p, i, inner_tag, tag)) {
					before = pace_in(p, s);
					fzn_node_files_fetching_take(&s->fetching, inner_tag, NULL, 0, now_ms);
					pace_back(p, s, before);
					reaped = 1;
					continue;
				}
				p->turn = i + 1u;
				*request_len = wrote;
				*kind = FZN_FILE_CATALOG_PULL_ASK_BLOB;
				return 1;
			}
		/* A FETCH THAT ENDED IN ITS STEP is ended and the slot filled again
		 * now, not a pass of the caller's loop later. */
		if (!reaped)
			return 0;
	}
}

static void version_taken(fzn_file_catalog_pull_t *p, const uint8_t *reply, size_t reply_len, uint64_t now_ms)
{
	fzn_status_t code;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	uint64_t length = 0;

	p->asking = 0;
	if (!reply) {
		/* NOT ANSWERED: asked again soon, and a source that answers nothing
		 * for a minute given up on. */
		if (++p->unanswered >= FZN_FILE_CATALOG_SYNC_UNANSWERED) {
			pull_fail(p, "the source did not answer %u asks", p->unanswered);
			return;
		}
		p->ask_at_ms = now_ms + ASK_AGAIN_MS;
		return;
	}
	p->unanswered = 0;
	if (reply_len && reply[0] == FZN_CMD_STATUS && fzn_status_read(reply, reply_len, &code, &why, &why_len)) {
		if (code == FZN_STATUS_BUSY || code == FZN_STATUS_SHEDDING || code == FZN_STATUS_METERED) {
			p->ask_at_ms = now_ms + BUSY_AGAIN_MS;
			return;
		}
		/* A SOURCE BEFORE SEC 2104 reads no ask naming the version held: it
		 * is asked whole, at once. */
		if (p->have && !p->whole_only && (code == FZN_STATUS_MALFORMED || code == FZN_STATUS_UNSUPPORTED)) {
			p->whole_only = 1;
			p->ask_at_ms = now_ms;
			SYNC_LOG(p->log, "file_catalog/pull", FLOG_INFO,
			         "the source of %s reads no ask for a delta (%.*s): asked for the version whole", p->root,
			         (int)why_len, why ? (const char *)why : "no reason given");
			return;
		}
		pull_fail(p, "the source refused: %.*s", (int)why_len, why ? (const char *)why : "no reason given");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
	if (fzn_catalog_sync_message_view(&m, 0u, (uint32_t)reply_len, &v) != SITU_OK
	    || fzn_catalog_sync_message_validate(v) != SITU_OK || fzn_catalog_sync_message_op_get(v) != FZN_CATALOG_SYNC_OP_VERSION
	    || fzn_catalog_sync_message_body_version_view(v, &b) != SITU_OK) {
		pull_fail(p, "the source's answer is not a version's");
		return;
	}
	if (!fzn_catalog_sync_version_ready_get(b)) {
		if (!p->waiting_since_ms)
			p->waiting_since_ms = now_ms;
		p->waited_ms = now_ms - p->waiting_since_ms;
		p->ask_at_ms = now_ms + ASK_AGAIN_MS;
		return;
	}
	if (p->waiting_since_ms)
		p->waited_ms = now_ms - p->waiting_since_ms;
	p->number = fzn_catalog_sync_version_number_get(b);
	if (!fzn_node_file_ref_read(fzn_catalog_sync_version_ref_ptr(b), &p->version_ref) || !p->number
	    || (p->at && p->number != p->at)) {
		pull_fail(p, "the source named a version that is not the one asked");
		return;
	}
	{
		char path[FZN_FILE_CATALOG_DIR_MAX + 64u];
		struct stat st;

		p->comparing = fzn_file_catalog_version_path(&p->into, path, sizeof(path), p->number) && stat(path, &st) == 0;
		p->compared_at = 0;
		/* ITS NEWEST, OLDER THAN THE ONE HERE, and not here: put in, it would
		 * stand under a newer one of another catalog, which every list and
		 * restore goes on taking. One asked for by its number is taken. */
		if (!p->comparing && !p->at && p->number < p->into.latest) {
			pull_fail(p, BEGUN_AGAIN("the source's newest version is %llu, and here is %llu"),
			          (unsigned long long)p->number, (unsigned long long)p->into.latest);
			return;
		}
	}
	if (fzn_node_files_held(&p->into.files, p->version_ref.root, &length) != FZN_NODE_FILES_OK
	    && fzn_node_files_want(&p->into.files, p->version_ref.root, p->version_ref.length) != FZN_NODE_FILES_OK) {
		pull_fail(p, "the version's file could not be wanted here");
		return;
	}
	SYNC_LOG(p->log, "file_catalog/pull", FLOG_DEBUG, "the source named version %llu of %s, %llu bytes, after %llu ms",
	         (unsigned long long)p->number, p->root, (unsigned long long)p->version_ref.length,
	         (unsigned long long)p->waited_ms);
	p->stage = FZN_FILE_CATALOG_PULL_VERSION;
}

void fzn_file_catalog_pull_take(fzn_file_catalog_pull_t *p, int kind, uint32_t tag, const uint8_t *reply,
                                size_t reply_len, uint64_t now_ms)
{
	fzn_file_catalog_pull_slot_t *s;
	fzn_status_t code = FZN_STATUS_OK;
	const uint8_t *why = NULL;
	size_t why_len = 0, at;
	uint32_t inner;
	uint64_t before;

	if (!p)
		return;
	if (kind == FZN_FILE_CATALOG_PULL_ASK_VERSION) {
		if (p->stage == FZN_FILE_CATALOG_PULL_ASKING)
			version_taken(p, reply, reply_len, now_ms);
		return;
	}
	/* THE FETCH THAT ASKED, by the tag: none where it has ended since. */
	at = tag % FZN_FILE_CATALOG_SYNC_ASKS;
	if (!p->asks[at].live || p->asks[at].tag != tag)
		return;
	p->asks[at].live = 0;
	p->asks_live--;
	s = &p->places[p->asks[at].slot];
	inner = p->asks[at].inner;
	if (!s->on || s->epoch != p->asks[at].epoch)
		return;
	/* A REFUSAL is the source's word, not a blob's: said, and the pull
	 * stopped -- but a source taking turns is only not answering now. */
	if (reply && reply_len && reply[0] == FZN_CMD_STATUS && fzn_status_read(reply, reply_len, &code, &why, &why_len)) {
		if (code != FZN_STATUS_BUSY && code != FZN_STATUS_SHEDDING && code != FZN_STATUS_METERED) {
			pull_fail(p, "the source refused a piece: %.*s", (int)why_len, why ? (const char *)why : "no reason given");
			return;
		}
		reply = NULL;
		reply_len = 0;
	}
	before = pace_in(p, s);
	/* ON A CONNECTION PAID BY AMOUNT, sec 2400, each ask out at once is refused, as many as would
	 * give a silent source up: none of them counts as that. */
	if (code == FZN_STATUS_METERED && !reply)
		fzn_node_files_fetching_back(&s->fetching, inner);
	else
		fzn_node_files_fetching_take(&s->fetching, inner, reply, reply_len, now_ms);
	pace_back(p, s, before);
}

int fzn_file_catalog_pull_over(const fzn_file_catalog_pull_t *p)
{
	return !p || p->stage == FZN_FILE_CATALOG_PULL_DONE || p->stage == FZN_FILE_CATALOG_PULL_FAILED
	       || p->stage == FZN_FILE_CATALOG_PULL_STOPPED || p->stage == FZN_FILE_CATALOG_PULL_IDLE;
}

size_t fzn_file_catalog_pull_fetching(const fzn_file_catalog_pull_t *p)
{
	return p ? p->in_flight : 0u;
}

void fzn_file_catalog_pull_stop(fzn_file_catalog_pull_t *p, const char *why)
{
	if (p && !fzn_file_catalog_pull_over(p))
		pull_fail(p, "%s", why ? why : "stopped");
}

void fzn_file_catalog_pull_cancel(fzn_file_catalog_pull_t *p)
{
	if (!p || fzn_file_catalog_pull_over(p))
		return;
	(void)snprintf(p->why, sizeof(p->why), "stopped as asked");
	pull_halt(p);
	p->stage = FZN_FILE_CATALOG_PULL_STOPPED;
	SYNC_LOG(p->log, "file_catalog/pull", FLOG_NOTE,
	         "the pull of %s stopped as asked: %llu piece(s) held before it and %llu fetched, of %zu, kept for the next",
	         p->root, (unsigned long long)p->held, (unsigned long long)p->fetched, p->n_pieces);
}

void fzn_file_catalog_pull_end(fzn_file_catalog_pull_t *p)
{
	uint64_t placed = 0;

	if (!p)
		return;
	for (size_t i = 0; i < FZN_FILE_CATALOG_SYNC_FLIGHT; i++) {
		(void)slot_end(p, &p->places[i], &placed);
		free(p->places[i].bitmap);
		p->places[i].bitmap = NULL;
		p->places[i].bitmap_cap = 0;
	}
	if (p->reading)
		fzn_file_catalog_reader_close(&p->reader);
	p->reading = 0;
	(void)base_link(p, 0);
	if (p->lock_fd >= 0)
		(void)close(p->lock_fd);
	p->lock_fd = -1;
	if (p->open)
		fzn_file_catalog_store_close(&p->into);
	p->open = 0;
	/* THE LIST LET GO, its count kept with the rest, readable after. */
	free(p->pieces);
	p->pieces = NULL;
	p->cap_pieces = p->next = 0;
}
