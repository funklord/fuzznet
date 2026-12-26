/* The file catalog's change journal: its file, its cut, a scan's ask and
 * the watcher that keeps it. See journal.h and project.md sec 2072.
 *
 * HOW THE WATCHER STAYS BOUNDED: it holds one inotify watch a directory, at
 * most `watches_max` (fanotify, one mark for the filesystem); its journal
 * at most `journal_max` bytes of marks before it writes a loss and keeps
 * nothing more until a scan asks; its set of paths already marked at most
 * DEDUPE_MAX before it is emptied. It ends when `*stop` is set. */
#define _GNU_SOURCE

#include "journal.h"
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

#include "../wire/generated/catalog_journal.h"
#include "../wire/generated/catalog_journal_build.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/openat2.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__has_include)
#if __has_include(<sys/fanotify.h>)
#define FZN_CATALOG_FANOTIFY 1
#include <sys/fanotify.h>
#endif
#endif
#ifndef FZN_CATALOG_FANOTIFY
#define FZN_CATALOG_FANOTIFY 0
#endif
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define JOURNAL_MAGIC "FZNFCJN\n"
#define CUT_MAGIC "FZNFCUT\n"
#define RECORD_ROOM (5u + 70000u)
#define HEAD_ROOM (8u + 1u + 16u + 8u + 1u + 8u + 8u + 2u + 4096u)
#define ANSWER_ROOM (1u + 1u + 16u + 8u + 1u + 8u + 8u + 2u + 4096u)
#define DEDUPE_MAX (256u * 1024u)
#define OUT_CAP (256u * 1024u)
#define SUB "file_catalog/journal"

const char *fzn_file_catalog_walk_why_str(int why, int lost)
{
	switch (why) {
	case FZN_FILE_CATALOG_WALK_JOURNALED: return "the journal said what moved";
	case FZN_FILE_CATALOG_WALK_ASKED: return "a walk was asked for";
	case FZN_FILE_CATALOG_WALK_NO_VERSION: return "there was no version to begin from";
	case FZN_FILE_CATALOG_WALK_NO_WATCHER: return "no watcher keeps a journal of the tree";
	case FZN_FILE_CATALOG_WALK_NOT_READY: return "the watcher was still setting its watches";
	case FZN_FILE_CATALOG_WALK_OTHER_ROOT: return "the watcher watches another root";
	case FZN_FILE_CATALOG_WALK_NO_CUT: return "the journal does not reach back to the last scan";
	case FZN_FILE_CATALOG_WALK_INCOMPLETE: return "some directory is not watched";
	case FZN_FILE_CATALOG_WALK_DAMAGED: return "the journal, or the last version, could not be read";
	case FZN_FILE_CATALOG_WALK_TOO_MANY: return "the marks reached half the tree";
	case FZN_FILE_CATALOG_WALK_RELINKED: return "names of an inode moved while the journal's scan read them";
	case FZN_FILE_CATALOG_WALK_LOST:
		switch (lost) {
		case FZN_FILE_CATALOG_LOST_OVERFLOW: return "the kernel's queue of events overflowed";
		case FZN_FILE_CATALOG_LOST_MOUNTS: return "a filesystem was mounted or unmounted in the tree";
		case FZN_FILE_CATALOG_LOST_UNWATCHED: return "a directory could not be watched";
		case FZN_FILE_CATALOG_LOST_FULL: return "the journal grew past its bound";
		case FZN_FILE_CATALOG_LOST_STOPPED: return "the watcher stopped";
		}
		return "the journal lost what moved";
	}
	return "unknown";
}

/* ---------------------------------------------------------- the marks */

static int mark_cmp(const void *a, const void *b)
{
	const fzn_file_catalog_mark_t *x = a, *y = b;
	int c = fzn_file_catalog_path_cmp(x->path, x->path_len, y->path, y->path_len);

	return c ? c : y->depth - x->depth; /* the deepest first */
}

/* `p` at or under `tree`. */
static int within(const char *p, size_t p_len, const char *tree, size_t tree_len)
{
	if (tree_len == 0)
		return 1;
	return p_len >= tree_len && memcmp(p, tree, tree_len) == 0 && (p_len == tree_len || p[tree_len] == '/');
}

void fzn_file_catalog_marks_settle(fzn_file_catalog_mark_t *marks, size_t *n)
{
	size_t out = 0;
	const fzn_file_catalog_mark_t *tree = NULL;

	if (*n > 1u)
		qsort(marks, *n, sizeof(*marks), mark_cmp);
	for (size_t i = 0; i < *n; i++) {
		fzn_file_catalog_mark_t *m = &marks[i];

		if ((out && marks[out - 1u].path_len == m->path_len && memcmp(marks[out - 1u].path, m->path, m->path_len) == 0)
		    || (tree && within(m->path, m->path_len, tree->path, tree->path_len))) {
			free(m->path);
			m->path = NULL;
			continue;
		}
		marks[out] = *m;
		if (marks[out].depth == FZN_FILE_CATALOG_MARK_TREE)
			tree = &marks[out];
		out++;
	}
	*n = out;
}

void fzn_file_catalog_marks_free(fzn_file_catalog_mark_t *marks, size_t n)
{
	for (size_t i = 0; i < n; i++)
		free(marks[i].path);
	free(marks);
}

/* A MARK'S PATH as the walk could have it: no empty, `.` or `..` part. */
static int path_ok(const uint8_t *p, size_t n)
{
	size_t start = 0;

	if (n == 0)
		return 1;
	for (size_t i = 0; i <= n; i++) {
		if (i < n && p[i] == '\0')
			return 0;
		if (i == n || p[i] == '/') {
			size_t len = i - start;

			if (len == 0 || (len == 1 && p[start] == '.') || (len == 2 && p[start] == '.' && p[start + 1] == '.'))
				return 0;
			start = i + 1u;
		}
	}
	return 1;
}

/* ------------------------------------------------------- the store's files */

static int store_file(const fzn_file_catalog_store_t *store, char *out, size_t cap, const char *what)
{
	return fzn_file_catalog_store_path(store, out, cap, what);
}

static int read_all(int fd, uint8_t *p, size_t n)
{
	while (n) {
		ssize_t k = read(fd, p, n);

		if (k < 0 && errno == EINTR)
			continue;
		if (k <= 0)
			return 0;
		p += k;
		n -= (size_t)k;
	}
	return 1;
}

static int write_all(int fd, const uint8_t *p, size_t n)
{
	while (n) {
		ssize_t k = write(fd, p, n);

		if (k < 0 && errno == EINTR)
			continue;
		if (k <= 0)
			return 0;
		p += k;
		n -= (size_t)k;
	}
	return 1;
}

/* ONE RECORD from `fd`: its kind and body in `buf` (RECORD_ROOM), 1; 0 at
 * the end; -1 where it is not one. */
static int read_record(int fd, uint8_t *buf, uint8_t *what, uint32_t *len)
{
	ssize_t k;

	do
		k = read(fd, buf, 5u);
	while (k < 0 && errno == EINTR);
	if (k == 0)
		return 0;
	if (k != 5 && !(k > 0 && read_all(fd, buf + k, 5u - (size_t)k)))
		return -1;
	*what = buf[0];
	*len = ((uint32_t)buf[1] << 24) | ((uint32_t)buf[2] << 16) | ((uint32_t)buf[3] << 8) | buf[4];
	if (*len > 70000u || !read_all(fd, buf + 5u, *len))
		return -1;
	return 1;
}

typedef struct head_info {
	uint8_t session[16];
	uint64_t base, device, inode;
	int how;
	char root[4097];
	size_t size; /* the head record's bytes */
} head_info_t;

static int parse_head(const uint8_t *body, uint32_t len, head_info_t *h)
{
	situ_msg_t msg;
	situ_view_t v;

	situ_msg_init(&msg, (uint8_t *)body, len);
	if (fzn_catalog_journal_head_view(&msg, 0u, len, &v) != SITU_OK || fzn_catalog_journal_head_validate(v) != SITU_OK
	    || memcmp(fzn_catalog_journal_head_magic_ptr(v), JOURNAL_MAGIC, 8u) != 0)
		return 0;
	memcpy(h->session, fzn_catalog_journal_head_session_ptr(v), 16u);
	h->base = fzn_catalog_journal_head_base_get(v);
	h->how = (int)fzn_catalog_journal_head_how_get(v);
	h->device = fzn_catalog_journal_head_device_get(v);
	h->inode = fzn_catalog_journal_head_inode_get(v);
	memcpy(h->root, fzn_catalog_journal_head_root_ptr(v), fzn_catalog_journal_head_root_len(v));
	h->root[fzn_catalog_journal_head_root_len(v)] = '\0';
	h->size = 5u + len;
	return 1;
}

/* A HEAD RECORD into `out` (HEAD_ROOM + 5): its length, or 0. */
static size_t build_head(uint8_t *out, const uint8_t session[16], uint64_t base, int how, uint64_t device,
                         uint64_t inode, const char *root)
{
	uint8_t body[HEAD_ROOM];
	uint32_t n = 0, m = 0;

	if (fzn_catalog_journal_head_build(body, sizeof(body), (const uint8_t *)JOURNAL_MAGIC, 1u, session, base,
	                                   (fzn_catalog_journal_hearing_t)how, device, inode, (const uint8_t *)root,
	                                   (uint32_t)strlen(root), &n)
	            != SITU_OK
	    || fzn_catalog_journal_record_build(out, HEAD_ROOM + 5u, FZN_CATALOG_JOURNAL_RECORD_KIND_HEAD, body, n, &m)
	               != SITU_OK)
		return 0;
	return m;
}

/* ------------------------------------------------------ a scan's side */

static int send_ask(int fd, int what, uint64_t offset)
{
	uint8_t buf[2u + 16u];
	uint32_t n = 0;

	if (fzn_catalog_journal_ask_build(buf + 2u, sizeof(buf) - 2u, (fzn_catalog_journal_op_t)what, offset, &n)
	    != SITU_OK)
		return 0;
	buf[0] = (uint8_t)(n >> 8);
	buf[1] = (uint8_t)n;
	return write_all(fd, buf, 2u + n);
}

/* The watcher's answer, waited for at most `ms`. */
static int read_answer(int fd, fzn_file_catalog_journal_t *j, int ms)
{
	uint8_t buf[ANSWER_ROOM];
	struct pollfd p = { fd, POLLIN, 0 };
	situ_msg_t msg;
	situ_view_t v;
	size_t len;

	if (poll(&p, 1, ms) != 1 || !read_all(fd, buf, 2u))
		return 0;
	len = ((size_t)buf[0] << 8) | buf[1];
	if (len > sizeof(buf) || !read_all(fd, buf, len))
		return 0;
	situ_msg_init(&msg, buf, (uint32_t)len);
	if (fzn_catalog_journal_answer_view(&msg, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_catalog_journal_answer_validate(v) != SITU_OK)
		return 0;
	j->ready = fzn_catalog_journal_answer_ready_get(v);
	j->complete = fzn_catalog_journal_answer_complete_get(v);
	memcpy(j->session, fzn_catalog_journal_answer_session_ptr(v), 16u);
	j->offset = fzn_catalog_journal_answer_offset_get(v);
	j->how = (int)fzn_catalog_journal_answer_how_get(v);
	j->device = fzn_catalog_journal_answer_device_get(v);
	j->inode = fzn_catalog_journal_answer_inode_get(v);
	memcpy(j->root, fzn_catalog_journal_answer_root_ptr(v), fzn_catalog_journal_answer_root_len(v));
	j->root[fzn_catalog_journal_answer_root_len(v)] = '\0';
	return 1;
}

/* THE SOCKET'S ADDRESS through the store's descriptor, as the store's path
 * may be longer than an address holds. */
static int socket_address(int dir_fd, struct sockaddr_un *a)
{
	memset(a, 0, sizeof(*a));
	a->sun_family = AF_UNIX;
	return snprintf(a->sun_path, sizeof(a->sun_path), "/proc/self/fd/%d/watch.sock", dir_fd)
	       < (int)sizeof(a->sun_path);
}

int fzn_file_catalog_journal_ask(const fzn_file_catalog_store_t *store, fzn_file_catalog_journal_t *j, int *why)
{
	struct sockaddr_un a;
	int dir_fd, fd;

	memset(j, 0, sizeof(*j));
	j->fd = -1;
	j->log = store->log;
	if ((dir_fd = open(store->dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)) < 0) {
		*why = FZN_FILE_CATALOG_WALK_NO_WATCHER;
		return 0;
	}
	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0 || !socket_address(dir_fd, &a) || connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
		CATALOG_LOG(store->log, SUB, FLOG_INFO, "no watcher answers for the store %s (%s); the tree is walked whole",
		            store->dir, strerror(errno));
		if (fd >= 0)
			(void)close(fd);
		(void)close(dir_fd);
		*why = FZN_FILE_CATALOG_WALK_NO_WATCHER;
		return 0;
	}
	(void)close(dir_fd);
	/* Ten seconds: the watcher reads what is queued before it answers, and a
	 * loaded machine is slow; past that the walk is the answer. */
	if (!send_ask(fd, FZN_CATALOG_JOURNAL_OP_SYNC, 0) || !read_answer(fd, j, 10000)) {
		CATALOG_LOG(store->log, SUB, FLOG_WARN, "the watcher of the store %s did not answer; the tree is walked whole",
		            store->dir);
		(void)close(fd);
		*why = FZN_FILE_CATALOG_WALK_NO_WATCHER;
		return 0;
	}
	j->fd = fd;
	if (!j->ready) {
		*why = FZN_FILE_CATALOG_WALK_NOT_READY;
		return 0;
	}
	CATALOG_LOG(store->log, SUB, FLOG_DEBUG, "the watcher of %s by %s answered: the journal ends at %llu%s", j->root,
	            j->how == FZN_FILE_CATALOG_HEAR_FANOTIFY ? "fanotify" : "inotify", (unsigned long long)j->offset,
	            j->complete ? "" : ", some directory not watched");
	return 1;
}

typedef struct cut_info {
	uint8_t session[16];
	uint64_t offset, version;
} cut_info_t;

static int read_cut(const fzn_file_catalog_store_t *store, cut_info_t *c)
{
	char path[FZN_FILE_CATALOG_DIR_MAX + 32u];
	uint8_t buf[64];
	situ_msg_t msg;
	situ_view_t v;
	ssize_t n;
	int fd;

	if (!store_file(store, path, sizeof(path), "journal.cut")
	    || (fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)) < 0)
		return 0;
	n = read(fd, buf, sizeof(buf));
	(void)close(fd);
	if (n != (ssize_t)FZN_CATALOG_JOURNAL_CUT_SIZE_FIXED)
		return 0;
	situ_msg_init(&msg, buf, (uint32_t)n);
	if (fzn_catalog_journal_cut_view(&msg, 0u, &v) != SITU_OK || fzn_catalog_journal_cut_validate(v) != SITU_OK
	    || memcmp(fzn_catalog_journal_cut_magic_ptr(v), CUT_MAGIC, 8u) != 0)
		return 0;
	memcpy(c->session, fzn_catalog_journal_cut_session_ptr(v), 16u);
	c->offset = fzn_catalog_journal_cut_offset_get(v);
	c->version = fzn_catalog_journal_cut_version_get(v);
	return 1;
}

static int add_mark(fzn_file_catalog_mark_t **marks, size_t *n, size_t *cap, const uint8_t *path, size_t len,
                    int depth)
{
	if (*n == *cap) {
		size_t c = *cap ? *cap * 2u : 256u;
		fzn_file_catalog_mark_t *grown = realloc(*marks, c * sizeof(*grown));

		if (!grown)
			return 0;
		*marks = grown;
		*cap = c;
	}
	if (!((*marks)[*n].path = malloc(len + 1u)))
		return 0;
	memcpy((*marks)[*n].path, path, len);
	(*marks)[*n].path[len] = '\0';
	(*marks)[*n].path_len = len;
	(*marks)[*n].depth = depth;
	(*n)++;
	return 1;
}

int fzn_file_catalog_journal_marks(const fzn_file_catalog_store_t *store, const fzn_file_catalog_journal_t *j,
                                   fzn_file_catalog_mark_t **marks, size_t *n, int *why, int *lost)
{
	char path[FZN_FILE_CATALOG_DIR_MAX + 32u];
	uint8_t *buf;
	cut_info_t cut;
	head_info_t head;
	uint8_t what;
	uint32_t len;
	uint64_t at;
	size_t cap = 0;
	int fd = -1, ok = 0, rc;

	*marks = NULL;
	*n = 0;
	*lost = 0;
	if (!j->complete) {
		*why = FZN_FILE_CATALOG_WALK_INCOMPLETE;
		return 0;
	}
	if (!read_cut(store, &cut) || memcmp(cut.session, j->session, 16u) != 0 || cut.version != store->latest
	    || cut.offset > j->offset) {
		CATALOG_LOG(store->log, SUB, FLOG_INFO,
		            "the journal of %s does not reach back to the last scan's (no cut of this watcher's for the version %llu); the tree is walked whole",
		            j->root, (unsigned long long)store->latest);
		*why = FZN_FILE_CATALOG_WALK_NO_CUT;
		return 0;
	}
	if (!(buf = malloc(RECORD_ROOM))) {
		*why = FZN_FILE_CATALOG_WALK_DAMAGED;
		return 0;
	}
	*why = FZN_FILE_CATALOG_WALK_DAMAGED;
	if (!store_file(store, path, sizeof(path), "journal") || (fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)) < 0
	    || read_record(fd, buf, &what, &len) != 1 || what != FZN_CATALOG_JOURNAL_RECORD_KIND_HEAD
	    || !parse_head(buf + 5u, len, &head) || memcmp(head.session, j->session, 16u) != 0) {
		CATALOG_LOG(store->log, SUB, FLOG_WARN, "the journal %s could not be read; the tree is walked whole", path);
		goto out;
	}
	if (cut.offset < head.base) {
		*why = FZN_FILE_CATALOG_WALK_NO_CUT;
		CATALOG_LOG(store->log, SUB, FLOG_INFO, "the journal %s begins at %llu, after the last scan's cut at %llu",
		            path, (unsigned long long)head.base, (unsigned long long)cut.offset);
		goto out;
	}
	if (lseek(fd, (off_t)(head.size + (cut.offset - head.base)), SEEK_SET) < 0)
		goto out;
	at = cut.offset;
	while (at < j->offset) {
		situ_msg_t msg;
		situ_view_t v;

		if ((rc = read_record(fd, buf, &what, &len)) != 1) {
			CATALOG_LOG(store->log, SUB, FLOG_WARN,
			            "the journal %s ends at %llu, before the %llu the watcher said; the tree is walked whole", path,
			            (unsigned long long)at, (unsigned long long)j->offset);
			goto out;
		}
		at += 5u + len;
		situ_msg_init(&msg, buf + 5u, len);
		if (what == FZN_CATALOG_JOURNAL_RECORD_KIND_LOST) {
			if (fzn_catalog_journal_lost_view(&msg, 0u, &v) == SITU_OK && len == 1u)
				*lost = (int)fzn_catalog_journal_lost_why_get(v);
			*why = FZN_FILE_CATALOG_WALK_LOST;
			CATALOG_LOG(store->log, SUB, FLOG_NOTE, "the journal of %s lost what moved (%s); the tree is walked whole",
			            j->root, fzn_file_catalog_walk_why_str(FZN_FILE_CATALOG_WALK_LOST, *lost));
			goto out;
		}
		if (what != FZN_CATALOG_JOURNAL_RECORD_KIND_MARK
		    || fzn_catalog_journal_mark_view(&msg, 0u, len, &v) != SITU_OK
		    || fzn_catalog_journal_mark_validate(v) != SITU_OK
		    || !path_ok(fzn_catalog_journal_mark_path_ptr(v), fzn_catalog_journal_mark_path_len(v))) {
			CATALOG_LOG(store->log, SUB, FLOG_WARN, "the journal %s has a record that is not one at %llu", path,
			            (unsigned long long)(at - 5u - len));
			goto out;
		}
		if (!add_mark(marks, n, &cap, fzn_catalog_journal_mark_path_ptr(v), fzn_catalog_journal_mark_path_len(v),
		              (int)fzn_catalog_journal_mark_kind_get(v)))
			goto out;
	}
	fzn_file_catalog_marks_settle(*marks, n);
	*why = FZN_FILE_CATALOG_WALK_JOURNALED;
	ok = 1;
	CATALOG_LOG(store->log, SUB, FLOG_INFO, "the journal of %s names %zu paths since the version %llu", j->root, *n,
	            (unsigned long long)store->latest);
out:
	if (fd >= 0)
		(void)close(fd);
	free(buf);
	if (!ok) {
		fzn_file_catalog_marks_free(*marks, *n);
		*marks = NULL;
		*n = 0;
	}
	return ok;
}

int fzn_file_catalog_journal_cut(const fzn_file_catalog_store_t *store, fzn_file_catalog_journal_t *j)
{
	char path[FZN_FILE_CATALOG_DIR_MAX + 32u], work[FZN_FILE_CATALOG_DIR_MAX + 32u];
	uint8_t buf[64];
	uint32_t n = 0;
	int fd;

	if (j->fd < 0 || !j->ready)
		return 0;
	if (fzn_catalog_journal_cut_build(buf, sizeof(buf), (const uint8_t *)CUT_MAGIC, 1u, j->session, j->offset,
	                                  store->latest, &n)
	        != SITU_OK
	    || !store_file(store, path, sizeof(path), "journal.cut") || !store_file(store, work, sizeof(work), ".journal.cut"))
		return 0;
	(void)unlink(work);
	if ((fd = open(work, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600)) < 0 || !write_all(fd, buf, n)
	    || fsync(fd) != 0 || close(fd) != 0 || rename(work, path) != 0) {
		CATALOG_LOG(store->log, SUB, FLOG_ERR, "could not leave the cut %s: %s; the next scan walks the tree whole",
		            path, strerror(errno));
		(void)unlink(work);
		return 0;
	}
	/* The records before the cut are no scan's now. */
	if (!send_ask(j->fd, FZN_CATALOG_JOURNAL_OP_TRIM, j->offset)) {
		CATALOG_LOG(store->log, SUB, FLOG_WARN, "could not ask the watcher to trim its journal before %llu",
		            (unsigned long long)j->offset);
	} else {
		fzn_file_catalog_journal_t answer;

		memset(&answer, 0, sizeof(answer));
		(void)read_answer(j->fd, &answer, 10000);
	}
	CATALOG_LOG(store->log, SUB, FLOG_DEBUG, "left the cut at %llu for the version %llu", (unsigned long long)j->offset,
	            (unsigned long long)store->latest);
	return 1;
}

void fzn_file_catalog_journal_close(fzn_file_catalog_journal_t *j)
{
	if (j->fd >= 0)
		(void)close(j->fd);
	j->fd = -1;
}

/* ===================================================== the watcher */

/* A DIRECTORY inotify watches: its parent's node and its name there. */
typedef struct node {
	int wd;
	long parent; /* index, -1 for the root */
	char *name;
	int live;
} node_t;

typedef struct moved {
	uint32_t cookie;
	long node;
} moved_t;

typedef struct watcher {
	fzn_file_catalog_store_t *store;
	struct flog_t *log;
	const char *root;
	size_t root_len;
	int root_fd, dir_fd;
	uint64_t device, inode;
	int how, notify_fd, listen_fd, client_fd, mounts_fd;
	pid_t client_pid;
	pid_t reading_pid; /* the scan whose opens are its reading, from its ask on */
	int journal_fd;
	char journal_path[FZN_FILE_CATALOG_DIR_MAX + 32u];
	uint8_t session[16];
	uint64_t base, end;   /* logical offsets: the first record kept, and past the last */
	size_t head_size;
	uint8_t *out;
	size_t out_len;
	uint64_t journal_max, watches_max;
	int quiet; /* a loss written: nothing more until a scan asks */
	int ready;
	fzn_file_catalog_watch_ready_fn progress;
	void *ctx;
	/* inotify */
	node_t *nodes;
	size_t n_nodes, cap_nodes;
	long *by_wd; /* open addressing, wd -> node index, -1 empty */
	size_t wd_cap;
	moved_t *moves;
	size_t n_moves, cap_moves;
	/* what has been marked since the last scan's trim */
	char **seen;
	int *seen_depth;
	size_t seen_cap, seen_n;
	char *mounts; /* the mount points in the tree, as last read */
	char *path;  /* PATH_MAX-ish scratch */
	fzn_file_catalog_watch_state_t *state;
} watcher_t;

/* ---------------------------------------------- the journal written */

static int flush_out(watcher_t *w)
{
	if (!w->out_len)
		return 1;
	if (!write_all(w->journal_fd, w->out, w->out_len)) {
		CATALOG_LOG(w->log, SUB, FLOG_ERR, "could not write the journal %s: %s", w->journal_path, strerror(errno));
		w->out_len = 0;
		return 0;
	}
	w->out_len = 0;
	return 1;
}

static void put_record(watcher_t *w, int what, const uint8_t *body, uint32_t len)
{
	uint32_t n = 0;

	if (w->out_len + RECORD_ROOM > OUT_CAP)
		(void)flush_out(w);
	if (fzn_catalog_journal_record_build(w->out + w->out_len, (uint32_t)(OUT_CAP - w->out_len),
	                                     (fzn_catalog_journal_record_kind_t)what, body, len, &n)
	    != SITU_OK)
		return;
	w->out_len += n;
	w->end += n;
}

static void lose(watcher_t *w, int why)
{
	uint8_t body[1] = { (uint8_t)why };

	if (w->quiet)
		return;
	put_record(w, FZN_CATALOG_JOURNAL_RECORD_KIND_LOST, body, 1u);
	w->quiet = 1;
	w->state->losses++;
	CATALOG_LOG(w->log, SUB, FLOG_WARN, "the journal of %s lost what moved: %s; the next scan walks the tree whole",
	            w->root, fzn_file_catalog_walk_why_str(FZN_FILE_CATALOG_WALK_LOST, why));
}

static size_t str_hash(const char *p, size_t n)
{
	uint64_t h = 1469598103934665603ull;

	for (size_t i = 0; i < n; i++)
		h = (h ^ (unsigned char)p[i]) * 1099511628211ull;
	return (size_t)(h ^ (h >> 29));
}

/* 1 where the path is already marked at least this deep since the trim. */
static int seen_before(watcher_t *w, const char *p, size_t n, int depth)
{
	size_t at;

	if (w->seen_n * 2u >= w->seen_cap) {
		size_t cap = w->seen_cap ? w->seen_cap * 2u : 4096u;

		if (cap > DEDUPE_MAX * 2u) {
			/* EMPTIED, not grown: past its bound the set marks again what it
			 * forgot, which costs bytes and loses nothing. */
			for (size_t i = 0; i < w->seen_cap; i++)
				free(w->seen[i]);
			memset(w->seen, 0, w->seen_cap * sizeof(*w->seen));
			w->seen_n = 0;
		} else {
			char **s = calloc(cap, sizeof(*s));
			int *d = calloc(cap, sizeof(*d));

			if (!s || !d) {
				free(s);
				free(d);
				return 0;
			}
			for (size_t i = 0; i < w->seen_cap; i++)
				if (w->seen[i]) {
					size_t j = str_hash(w->seen[i], strlen(w->seen[i])) & (cap - 1u);

					while (s[j])
						j = (j + 1u) & (cap - 1u);
					s[j] = w->seen[i];
					d[j] = w->seen_depth[i];
				}
			free(w->seen);
			free(w->seen_depth);
			w->seen = s;
			w->seen_depth = d;
			w->seen_cap = cap;
		}
	}
	at = str_hash(p, n) & (w->seen_cap - 1u);
	while (w->seen[at]) {
		if (strlen(w->seen[at]) == n && memcmp(w->seen[at], p, n) == 0) {
			if (w->seen_depth[at] >= depth)
				return 1;
			w->seen_depth[at] = depth;
			return 0;
		}
		at = (at + 1u) & (w->seen_cap - 1u);
	}
	if ((w->seen[at] = malloc(n + 1u))) {
		memcpy(w->seen[at], p, n);
		w->seen[at][n] = '\0';
		w->seen_depth[at] = depth;
		w->seen_n++;
	}
	return 0;
}

static void forget_seen(watcher_t *w)
{
	for (size_t i = 0; i < w->seen_cap; i++) {
		free(w->seen[i]);
		w->seen[i] = NULL;
	}
	w->seen_n = 0;
}

static void mark(watcher_t *w, const char *p, size_t n, int depth)
{
	uint8_t *body;
	uint32_t len = 0;

	if (w->quiet || n > FZN_FILE_CATALOG_PATH_MAX || seen_before(w, p, n, depth))
		return;
	if (w->end - w->base > w->journal_max) {
		lose(w, FZN_FILE_CATALOG_LOST_FULL);
		return;
	}
	if (!(body = malloc(5u + n + 1u)))
		return;
	if (fzn_catalog_journal_mark_build(body, (uint32_t)(5u + n + 1u), (fzn_catalog_journal_depth_t)depth,
	                                   (const uint8_t *)p, (uint32_t)n, &len)
	    == SITU_OK) {
		put_record(w, FZN_CATALOG_JOURNAL_RECORD_KIND_MARK, body, len);
		w->state->marks++;
		CATALOG_LOG(w->log, SUB, FLOG_DEEP_DEBUG, "marked \"%.*s\" (%s)", (int)n, p,
		            depth == FZN_FILE_CATALOG_MARK_TREE ? "tree" : depth == FZN_FILE_CATALOG_MARK_CHANGED ? "changed" : "opened");
	}
	free(body);
}

/* A NAME in the directory `dir` marked, and the directory with it where a
 * name came or went. */
static void mark_child(watcher_t *w, const char *dir, size_t dir_len, const char *name, int depth, int dir_too)
{
	size_t nl = strlen(name), n = dir_len + (dir_len ? 1u : 0u) + nl;

	if (n > FZN_FILE_CATALOG_PATH_MAX) {
		lose(w, FZN_FILE_CATALOG_LOST_UNWATCHED);
		return;
	}
	memcpy(w->path, dir, dir_len);
	if (dir_len)
		w->path[dir_len] = '/';
	memcpy(w->path + dir_len + (dir_len ? 1u : 0u), name, nl);
	mark(w, w->path, n, depth);
	if (dir_too)
		mark(w, dir, dir_len, FZN_FILE_CATALOG_MARK_CHANGED);
}

/* --------------------------------------------------- the journal kept */

static int journal_begin(watcher_t *w)
{
	char work[FZN_FILE_CATALOG_DIR_MAX + 32u];
	uint8_t head[HEAD_ROOM + 5u];
	size_t n;
	int fd;

	if (getrandom(w->session, sizeof(w->session), 0) != (ssize_t)sizeof(w->session))
		return 0;
	w->base = w->end = 0;
	if (!(n = build_head(head, w->session, 0, w->how, w->device, w->inode, w->root))
	    || !store_file(w->store, w->journal_path, sizeof(w->journal_path), "journal")
	    || !store_file(w->store, work, sizeof(work), ".journal"))
		return 0;
	(void)unlink(work);
	if ((fd = open(work, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600)) < 0 || !write_all(fd, head, n)
	    || rename(work, w->journal_path) != 0) {
		CATALOG_LOG(w->log, SUB, FLOG_ERR, "could not begin the journal %s: %s", w->journal_path, strerror(errno));
		if (fd >= 0)
			(void)close(fd);
		(void)unlink(work);
		return 0;
	}
	w->journal_fd = fd;
	w->head_size = n;
	return 1;
}

/* THE RECORDS BEFORE `offset` dropped: the journal written again from it. */
static void journal_trim(watcher_t *w, uint64_t offset)
{
	char work[FZN_FILE_CATALOG_DIR_MAX + 32u];
	uint8_t head[HEAD_ROOM + 5u], *buf = NULL;
	size_t n;
	int in = -1, out = -1;

	if (!flush_out(w) || offset < w->base || offset > w->end) {
		CATALOG_LOG(w->log, SUB, FLOG_WARN, "did not trim the journal at %llu: it holds %llu to %llu",
		            (unsigned long long)offset, (unsigned long long)w->base, (unsigned long long)w->end);
		return;
	}
	if (!(n = build_head(head, w->session, offset, w->how, w->device, w->inode, w->root))
	    || !store_file(w->store, work, sizeof(work), ".journal") || !(buf = malloc(1u << 20)))
		goto fail;
	(void)unlink(work);
	if ((out = open(work, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600)) < 0 || !write_all(out, head, n)
	    || (in = open(w->journal_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)) < 0
	    || lseek(in, (off_t)(w->head_size + (offset - w->base)), SEEK_SET) < 0)
		goto fail;
	for (;;) {
		ssize_t k = read(in, buf, 1u << 20);

		if (k < 0 && errno == EINTR)
			continue;
		if (k < 0)
			goto fail;
		if (k == 0)
			break;
		if (!write_all(out, buf, (size_t)k))
			goto fail;
	}
	if (rename(work, w->journal_path) != 0)
		goto fail;
	(void)close(in);
	(void)close(w->journal_fd);
	w->journal_fd = out;
	w->head_size = n;
	CATALOG_LOG(w->log, SUB, FLOG_DEBUG, "trimmed the journal of %s to %llu..%llu", w->root, (unsigned long long)offset,
	            (unsigned long long)w->end);
	w->base = offset;
	w->state->trims++;
	free(buf);
	return;
fail:
	CATALOG_LOG(w->log, SUB, FLOG_WARN, "could not trim the journal %s: %s; it keeps what it had", w->journal_path,
	            strerror(errno));
	if (in >= 0)
		(void)close(in);
	if (out >= 0)
		(void)close(out);
	(void)unlink(work);
	free(buf);
}

/* ------------------------------------------------------------ inotify */

#define IN_MASK                                                                                                    \
	(IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO | IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE | IN_OPEN       \
	 | IN_CLOSE_NOWRITE | IN_DELETE_SELF | IN_MOVE_SELF | IN_EXCL_UNLINK | IN_ONLYDIR)

static long node_of_wd(watcher_t *w, int wd)
{
	size_t at;

	if (!w->wd_cap)
		return -1;
	at = ((size_t)wd * 2654435761u) & (w->wd_cap - 1u);
	while (w->by_wd[at] != -1) {
		if (w->by_wd[at] >= 0 && w->nodes[w->by_wd[at]].wd == wd && w->nodes[w->by_wd[at]].live)
			return w->by_wd[at];
		at = (at + 1u) & (w->wd_cap - 1u);
	}
	return -1;
}

static int index_wd(watcher_t *w, long node)
{
	size_t at;

	if ((w->n_nodes + 1u) * 2u >= w->wd_cap) {
		size_t cap = w->wd_cap ? w->wd_cap * 2u : 1024u;
		long *t = malloc(cap * sizeof(*t));

		if (!t)
			return 0;
		for (size_t i = 0; i < cap; i++)
			t[i] = -1;
		free(w->by_wd);
		w->by_wd = t;
		w->wd_cap = cap;
		for (size_t i = 0; i < w->n_nodes; i++)
			if (w->nodes[i].live && (long)i != node) {
				size_t j = ((size_t)w->nodes[i].wd * 2654435761u) & (cap - 1u);

				while (t[j] != -1)
					j = (j + 1u) & (cap - 1u);
				t[j] = (long)i;
			}
	}
	at = ((size_t)w->nodes[node].wd * 2654435761u) & (w->wd_cap - 1u);
	while (w->by_wd[at] != -1 && w->by_wd[at] != -2)
		at = (at + 1u) & (w->wd_cap - 1u);
	w->by_wd[at] = node;
	return 1;
}

static void drop_node(watcher_t *w, long node)
{
	size_t at = ((size_t)w->nodes[node].wd * 2654435761u) & (w->wd_cap - 1u);

	while (w->by_wd[at] != -1) {
		if (w->by_wd[at] == node) {
			w->by_wd[at] = -2; /* a tombstone, so later probes go on */
			break;
		}
		at = (at + 1u) & (w->wd_cap - 1u);
	}
	w->nodes[node].live = 0;
	free(w->nodes[node].name);
	w->nodes[node].name = NULL;
	if (w->state->watched)
		w->state->watched--;
}

/* A NODE'S PATH relative to the root into `out`: its length. */
static size_t node_path(watcher_t *w, long node, char *out)
{
	size_t len = 0, depth = 0;
	long chain[4096];

	for (long at = node; at >= 0 && w->nodes[at].parent >= 0; at = w->nodes[at].parent) {
		if (depth == 4096u) {
			/* Deeper than kept here: the path would be wrong, so nothing
			 * after can be trusted. */
			lose(w, FZN_FILE_CATALOG_LOST_UNWATCHED);
			break;
		}
		chain[depth++] = at;
	}
	for (size_t i = depth; i-- > 0;) {
		size_t nl = strlen(w->nodes[chain[i]].name);

		if (len + nl + 1u > FZN_FILE_CATALOG_PATH_MAX)
			break;
		if (len)
			out[len++] = '/';
		memcpy(out + len, w->nodes[chain[i]].name, nl);
		len += nl;
	}
	out[len] = '\0';
	return len;
}

static void watch_tree(watcher_t *w, int at_fd, long parent, const char *name);

/* ONE DIRECTORY WATCHED, and those in it: by descriptor, never following a
 * symlink or entering another filesystem, as the scan walks. */
static void watch_tree(watcher_t *w, int at_fd, long parent, const char *name)
{
	char proc[64];
	struct stat st;
	DIR *d;
	struct dirent *de;
	long node;
	int fd, wd;

	fd = name ? openat(at_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : dup(at_fd);
	if (fd < 0)
		return; /* gone, or not a directory: its own mark says so */
	if (fstat(fd, &st) != 0 || (uint64_t)st.st_dev != w->device) {
		(void)close(fd);
		return;
	}
	if (w->state->watched >= w->watches_max) {
		w->state->unwatched++;
		CATALOG_LOG(w->log, SUB, FLOG_WARN, "a directory of %s is not watched: %llu already are, the bound", w->root,
		            (unsigned long long)w->watches_max);
		lose(w, FZN_FILE_CATALOG_LOST_UNWATCHED);
		(void)close(fd);
		return;
	}
	(void)snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
	wd = inotify_add_watch(w->notify_fd, proc, IN_MASK);
	if (wd >= 0 && (node = node_of_wd(w, wd)) >= 0 && w->nodes[node].parent == parent
	    && strcmp(w->nodes[node].name, name ? name : "") == 0) {
		/* WATCHED ALREADY, HERE: a directory made just after its parent
		 * was watched is found twice -- by the parent's reading, which
		 * watched it and what was in it, and by its own making, which
		 * the parent's watch told of after. Nothing is missing. */
		CATALOG_LOG(w->log, SUB, FLOG_DEBUG,
		            "a directory of %s made beside its parent's watch is watched already, at the same place", w->root);
		(void)close(fd);
		return;
	}
	if (wd < 0 || node_of_wd(w, wd) >= 0) {
		w->state->unwatched++;
		CATALOG_LOG(w->log, SUB, FLOG_WARN, "a directory of %s could not be watched: %s", w->root,
		            wd < 0 ? strerror(errno) : "it is watched already under another name");
		if (wd < 0 && errno == ENOSPC)
			CATALOG_LOG(w->log, SUB, FLOG_WARN, "the system's bound is fs.inotify.max_user_watches");
		lose(w, FZN_FILE_CATALOG_LOST_UNWATCHED);
		(void)close(fd);
		return;
	}
	if (w->n_nodes == w->cap_nodes) {
		size_t cap = w->cap_nodes ? w->cap_nodes * 2u : 1024u;
		node_t *grown = realloc(w->nodes, cap * sizeof(*grown));

		if (!grown) {
			(void)close(fd);
			lose(w, FZN_FILE_CATALOG_LOST_UNWATCHED);
			return;
		}
		w->nodes = grown;
		w->cap_nodes = cap;
	}
	node = (long)w->n_nodes;
	w->nodes[node].wd = wd;
	w->nodes[node].parent = parent;
	w->nodes[node].name = strdup(name ? name : "");
	w->nodes[node].live = 1;
	w->n_nodes++;
	if (!w->nodes[node].name || !index_wd(w, node)) {
		w->nodes[node].live = 0;
		(void)close(fd);
		lose(w, FZN_FILE_CATALOG_LOST_UNWATCHED);
		return;
	}
	w->state->watched++;
	if (w->progress && !w->ready && w->state->watched % FZN_FILE_CATALOG_WATCH_PROGRESS == 0u)
		w->progress(w->ctx, w->state);
	if (!(d = fdopendir(fd))) {
		(void)close(fd);
		return;
	}
	while ((de = readdir(d)) != NULL) {
		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
			continue;
		if (de->d_type == DT_DIR || de->d_type == DT_UNKNOWN)
			watch_tree(w, dirfd(d), node, de->d_name);
	}
	closedir(d);
}

/* A NEW DIRECTORY at `rel` watched with what is in it, by a descriptor
 * opened beneath the root. */
static void watch_new(watcher_t *w, long parent, const char *rel, const char *name)
{
	int fd;
	char dir[FZN_FILE_CATALOG_PATH_MAX + 1u];
	size_t n = node_path(w, parent, dir);

	(void)rel;
	if (n) {
		struct open_how how;

		memset(&how, 0, sizeof(how));
		how.flags = O_PATH | O_DIRECTORY | O_CLOEXEC;
		how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
		fd = (int)syscall(SYS_openat2, w->root_fd, dir, &how, sizeof(how));
	} else {
		fd = dup(w->root_fd);
	}
	if (fd < 0)
		return;
	watch_tree(w, fd, parent, name);
	(void)close(fd);
}

/* EVERY NODE AT OR UNDER `node`, watches taken away: it left the tree. */
static void unwatch_tree(watcher_t *w, long node)
{
	for (size_t i = 0; i < w->n_nodes; i++) {
		long at = (long)i;

		if (!w->nodes[i].live)
			continue;
		while (at >= 0 && at != node)
			at = w->nodes[at].parent;
		if (at == node) {
			(void)inotify_rm_watch(w->notify_fd, w->nodes[i].wd);
			drop_node(w, (long)i);
		}
	}
}

static long child_node(watcher_t *w, long parent, const char *name)
{
	for (size_t i = 0; i < w->n_nodes; i++)
		if (w->nodes[i].live && w->nodes[i].parent == parent && strcmp(w->nodes[i].name, name) == 0)
			return (long)i;
	return -1;
}

static void inotify_event(watcher_t *w, const struct inotify_event *ev)
{
	char dir[FZN_FILE_CATALOG_PATH_MAX + 1u];
	long node;
	size_t n;
	int isdir = (ev->mask & IN_ISDIR) != 0;

	if (ev->mask & IN_Q_OVERFLOW) {
		lose(w, FZN_FILE_CATALOG_LOST_OVERFLOW);
		return;
	}
	if ((node = node_of_wd(w, ev->wd)) < 0)
		return; /* a watch taken away, its last events */
	if (ev->mask & IN_IGNORED) {
		drop_node(w, node);
		return;
	}
	if (ev->mask & IN_UNMOUNT) {
		lose(w, FZN_FILE_CATALOG_LOST_MOUNTS);
		return;
	}
	n = node_path(w, node, dir);
	if (!ev->len || !ev->name[0]) {
		/* The directory's own: an attribute, an open. Its going is told by
		 * its parent's watch. */
		if (ev->mask & IN_ATTRIB)
			mark(w, dir, n, FZN_FILE_CATALOG_MARK_CHANGED);
		else if (ev->mask & (IN_OPEN | IN_CLOSE_NOWRITE))
			mark(w, dir, n, FZN_FILE_CATALOG_MARK_OPENED);
		return;
	}
	if (ev->mask & (IN_CREATE | IN_MOVED_TO)) {
		mark_child(w, dir, n, ev->name, FZN_FILE_CATALOG_MARK_TREE, 1);
		if (isdir) {
			long moved = -1;

			if (ev->mask & IN_MOVED_TO)
				for (size_t i = 0; i < w->n_moves; i++)
					if (w->moves[i].cookie == ev->cookie) {
						moved = w->moves[i].node;
						w->moves[i] = w->moves[--w->n_moves];
						break;
					}
			if (moved >= 0 && w->nodes[moved].live) {
				char *name = strdup(ev->name);

				if (name) {
					free(w->nodes[moved].name);
					w->nodes[moved].name = name;
					w->nodes[moved].parent = node;
				}
			} else {
				watch_new(w, node, dir, ev->name);
			}
		}
	} else if (ev->mask & (IN_DELETE | IN_MOVED_FROM)) {
		mark_child(w, dir, n, ev->name, FZN_FILE_CATALOG_MARK_TREE, 1);
		if (isdir && (ev->mask & IN_MOVED_FROM)) {
			long gone = child_node(w, node, ev->name);

			if (gone >= 0) {
				if (w->n_moves == w->cap_moves) {
					size_t cap = w->cap_moves ? w->cap_moves * 2u : 16u;
					moved_t *grown = realloc(w->moves, cap * sizeof(*grown));

					if (!grown) {
						unwatch_tree(w, gone);
						return;
					}
					w->moves = grown;
					w->cap_moves = cap;
				}
				w->moves[w->n_moves].cookie = ev->cookie;
				w->moves[w->n_moves].node = gone;
				w->n_moves++;
			}
		}
	} else if (ev->mask & (IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE)) {
		mark_child(w, dir, n, ev->name, FZN_FILE_CATALOG_MARK_CHANGED, 0);
	} else if (ev->mask & (IN_OPEN | IN_CLOSE_NOWRITE)) {
		mark_child(w, dir, n, ev->name, FZN_FILE_CATALOG_MARK_OPENED, 0);
	}
}

/* WHAT IS QUEUED, read and marked: 1, or 0 where the descriptor failed. */
static int inotify_drain(watcher_t *w)
{
	char buf[64 * 1024] __attribute__((aligned(__alignof__(struct inotify_event))));

	for (;;) {
		ssize_t k = read(w->notify_fd, buf, sizeof(buf));

		if (k < 0 && errno == EINTR)
			continue;
		if (k < 0 && errno == EAGAIN)
			break;
		if (k <= 0)
			return 0;
		for (char *p = buf; p < buf + k;) {
			const struct inotify_event *ev = (const struct inotify_event *)p;

			inotify_event(w, ev);
			p += sizeof(*ev) + ev->len;
		}
	}
	/* A directory moved out of the tree in what was read: its watches
	 * would tell of a place no longer in it. */
	for (size_t i = 0; i < w->n_moves; i++)
		unwatch_tree(w, w->moves[i].node);
	w->n_moves = 0;
	return 1;
}

#if FZN_CATALOG_FANOTIFY
/* ----------------------------------------------------------- fanotify */

#define FAN_MASK                                                                                                   \
	(FAN_CREATE | FAN_DELETE | FAN_MOVED_FROM | FAN_MOVED_TO | FAN_MODIFY | FAN_ATTRIB | FAN_CLOSE_WRITE | FAN_OPEN \
	 | FAN_CLOSE_NOWRITE | FAN_ONDIR)

/* A FILE HANDLE'S PATH relative to the root, or -1 where it is not under it
 * or cannot be opened (gone: its going is marked by its own event). */
static long handle_path(watcher_t *w, struct file_handle *h, char *out)
{
	char proc[64], full[PATH_MAX + 1];
	ssize_t n;
	int fd = open_by_handle_at(w->root_fd, h, O_PATH | O_CLOEXEC | O_NOFOLLOW);

	if (fd < 0)
		return -1;
	(void)snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
	n = readlink(proc, full, PATH_MAX);
	(void)close(fd);
	if (n <= 0)
		return -1;
	full[n] = '\0';
	if ((size_t)n == w->root_len && memcmp(full, w->root, w->root_len) == 0) {
		out[0] = '\0';
		return 0;
	}
	if ((size_t)n <= w->root_len + 1u || memcmp(full, w->root, w->root_len) != 0
	    || (w->root_len > 1u && full[w->root_len] != '/'))
		return -1;
	{
		size_t skip = w->root_len > 1u ? w->root_len + 1u : 1u;

		memcpy(out, full + skip, (size_t)n - skip + 1u);
		return (long)((size_t)n - skip);
	}
}

static void fanotify_event(watcher_t *w, const struct fanotify_event_metadata *m)
{
	char dir[PATH_MAX + 1];
	const char *name = NULL;
	struct file_handle *dir_handle = NULL, *self_handle = NULL;
	long n;
	uint64_t mask = m->mask;

	if (mask & FAN_Q_OVERFLOW) {
		lose(w, FZN_FILE_CATALOG_LOST_OVERFLOW);
		return;
	}
	/* OUR OWN, AND A SCAN'S READING: no change. Only its opens -- a
	 * program that scans may also write, and what it writes is marked. */
	if (m->pid == getpid()
	    || (w->reading_pid && m->pid == w->reading_pid && !(mask & ~(uint64_t)(FAN_OPEN | FAN_CLOSE_NOWRITE | FAN_ONDIR))))
		return;
	for (size_t at = m->metadata_len; at + sizeof(struct fanotify_event_info_header) <= m->event_len;) {
		const struct fanotify_event_info_header *hd = (const void *)((const char *)m + at);
		const struct fanotify_event_info_fid *fid = (const void *)hd;

		if (hd->len == 0)
			break;
		if (hd->info_type == FAN_EVENT_INFO_TYPE_DFID_NAME) {
			dir_handle = (struct file_handle *)fid->handle;
			name = (const char *)dir_handle->f_handle + dir_handle->handle_bytes;
		} else if (hd->info_type == FAN_EVENT_INFO_TYPE_DFID) {
			dir_handle = (struct file_handle *)fid->handle;
		} else if (hd->info_type == FAN_EVENT_INFO_TYPE_FID) {
			self_handle = (struct file_handle *)fid->handle;
		}
		at += hd->len;
	}
	if (dir_handle && name && strcmp(name, ".") != 0) {
		if ((n = handle_path(w, dir_handle, dir)) < 0)
			return;
		if (mask & (FAN_CREATE | FAN_MOVED_TO | FAN_DELETE | FAN_MOVED_FROM))
			mark_child(w, dir, (size_t)n, name, FZN_FILE_CATALOG_MARK_TREE, 1);
		else if (mask & (FAN_MODIFY | FAN_ATTRIB | FAN_CLOSE_WRITE))
			mark_child(w, dir, (size_t)n, name, FZN_FILE_CATALOG_MARK_CHANGED, 0);
		else if (mask & (FAN_OPEN | FAN_CLOSE_NOWRITE))
			mark_child(w, dir, (size_t)n, name, FZN_FILE_CATALOG_MARK_OPENED, 0);
		return;
	}
	/* The object's own, without a name: a directory, or a file whose
	 * attribute changed where no name was used (its link count). */
	if (!self_handle)
		self_handle = dir_handle;
	if (!self_handle || (n = handle_path(w, self_handle, dir)) < 0)
		return;
	if (mask & (FAN_MODIFY | FAN_ATTRIB | FAN_CLOSE_WRITE))
		mark(w, dir, (size_t)n, FZN_FILE_CATALOG_MARK_CHANGED);
	else if (mask & (FAN_OPEN | FAN_CLOSE_NOWRITE))
		mark(w, dir, (size_t)n, FZN_FILE_CATALOG_MARK_OPENED);
}

static int fanotify_drain(watcher_t *w)
{
	char buf[64 * 1024] __attribute__((aligned(__alignof__(struct fanotify_event_metadata))));

	for (;;) {
		ssize_t k = read(w->notify_fd, buf, sizeof(buf));
		const struct fanotify_event_metadata *m = (const void *)buf;

		if (k < 0 && errno == EINTR)
			continue;
		if (k < 0 && errno == EAGAIN)
			break;
		if (k <= 0)
			return 0;
		while (FAN_EVENT_OK(m, k)) {
			if (m->vers == FANOTIFY_METADATA_VERSION)
				fanotify_event(w, m);
			if (m->fd >= 0)
				(void)close(m->fd);
			m = FAN_EVENT_NEXT(m, k);
		}
	}
	return 1;
}

#endif

static int drain(watcher_t *w)
{
#if FZN_CATALOG_FANOTIFY
	int ok = w->how == FZN_FILE_CATALOG_HEAR_FANOTIFY ? fanotify_drain(w) : inotify_drain(w);
#else
	int ok = inotify_drain(w);
#endif

	return flush_out(w) && ok;
}

/* ------------------------------------------------------------ mounts */

/* THE MOUNT POINTS AT OR UNDER THE ROOT, one a line, from mountinfo's fifth
 * field: a change in them is what the journal cannot follow. */
static char *mounts_in_tree(watcher_t *w)
{
	char *all = NULL, *out = NULL, *line, *save = NULL;
	size_t len = 0, cap = 0, out_len = 0;

	if (lseek(w->mounts_fd, 0, SEEK_SET) < 0)
		return NULL;
	for (;;) {
		ssize_t k;

		if (len + 65536u + 1u > cap) {
			char *grown = realloc(all, cap = (cap ? cap * 2u : 131072u));

			if (!grown) {
				free(all);
				return NULL;
			}
			all = grown;
		}
		k = read(w->mounts_fd, all + len, cap - len - 1u);
		if (k < 0 && errno == EINTR)
			continue;
		if (k < 0) {
			free(all);
			return NULL;
		}
		if (k == 0)
			break;
		len += (size_t)k;
	}
	all[len] = '\0';
	if (!(out = malloc(len + 1u))) {
		free(all);
		return NULL;
	}
	for (line = strtok_r(all, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		char *field = line;

		for (int i = 0; i < 4 && field; i++)
			field = strchr(field, ' ') ? strchr(field, ' ') + 1 : NULL;
		if (!field)
			continue;
		{
			size_t fl = strcspn(field, " ");

			if (fl >= w->root_len && memcmp(field, w->root, w->root_len) == 0
			    && (fl == w->root_len || field[w->root_len] == '/' || w->root_len == 1u)) {
				memcpy(out + out_len, field, fl);
				out_len += fl;
				out[out_len++] = '\n';
			}
		}
	}
	out[out_len] = '\0';
	free(all);
	return out;
}

static void mounts_moved(watcher_t *w)
{
	char *now = mounts_in_tree(w);

	if (!now || !w->mounts || strcmp(now, w->mounts) != 0) {
		CATALOG_LOG(w->log, SUB, FLOG_NOTE, "the filesystems mounted in %s changed", w->root);
		lose(w, FZN_FILE_CATALOG_LOST_MOUNTS);
	}
	free(w->mounts);
	w->mounts = now;
}

/* ----------------------------------------------------------- the socket */

static void answer(watcher_t *w, int fd)
{
	uint8_t buf[2u + ANSWER_ROOM];
	uint32_t n = 0;

	if (fzn_catalog_journal_answer_build(buf + 2u, ANSWER_ROOM, (uint8_t)w->ready,
	                                     (uint8_t)(w->state->unwatched == 0), w->session, w->end,
	                                     (fzn_catalog_journal_hearing_t)w->how, w->device, w->inode,
	                                     (const uint8_t *)w->root, (uint32_t)w->root_len, &n)
	    != SITU_OK)
		return;
	buf[0] = (uint8_t)(n >> 8);
	buf[1] = (uint8_t)n;
	(void)write_all(fd, buf, 2u + n);
}

/* ONE ASK from the scan connected: 0 where it went. */
static int serve(watcher_t *w)
{
	uint8_t buf[2u + 16u];
	situ_msg_t msg;
	situ_view_t v;
	size_t len;

	if (!read_all(w->client_fd, buf, 2u) || (len = ((size_t)buf[0] << 8) | buf[1]) != FZN_CATALOG_JOURNAL_ASK_SIZE_FIXED
	    || !read_all(w->client_fd, buf, len))
		return 0;
	situ_msg_init(&msg, buf, (uint32_t)len);
	if (fzn_catalog_journal_ask_view(&msg, 0u, &v) != SITU_OK || fzn_catalog_journal_ask_validate(v) != SITU_OK)
		return 0;
	if (fzn_catalog_journal_ask_what_get(v) == FZN_CATALOG_JOURNAL_OP_SYNC) {
		/* EVERYTHING HEARD BEFORE THE ASK, written before the answer: the
		 * kernel queued each event in the call that made it. */
		(void)drain(w);
		w->state->syncs++;
		/* WHAT MOVES FROM HERE is the next scan's whatever was marked
		 * before: a path this scan has read and that moves again while it
		 * runs must be marked again. */
		forget_seen(w);
		/* ITS OPENS FROM HERE are its reading; what it opened before its
		 * ask -- a chattr of its own -- was drained above and marked. */
		w->reading_pid = w->client_pid;
		/* From this offset on the scan's walk answers nothing: a loss is
		 * told again if it holds still. */
		w->quiet = 0;
		if (w->state->unwatched)
			lose(w, FZN_FILE_CATALOG_LOST_UNWATCHED), (void)flush_out(w);
		CATALOG_LOG(w->log, SUB, FLOG_DEBUG, "a scan asked: the journal of %s ends at %llu", w->root,
		            (unsigned long long)w->end);
	} else {
		journal_trim(w, fzn_catalog_journal_ask_offset_get(v));
	}
	answer(w, w->client_fd);
	return 1;
}

static int listen_on(watcher_t *w)
{
	struct sockaddr_un a;
	char path[FZN_FILE_CATALOG_DIR_MAX + 32u];

	if (!store_file(w->store, path, sizeof(path), "watch.sock") || !socket_address(w->dir_fd, &a))
		return 0;
	(void)unlink(path); /* the last watcher's: the lock says none runs */
	if ((w->listen_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)) < 0
	    || bind(w->listen_fd, (struct sockaddr *)&a, sizeof(a)) != 0 || chmod(path, 0600) != 0
	    || listen(w->listen_fd, 4) != 0) {
		CATALOG_LOG(w->log, SUB, FLOG_ERR, "could not listen at %s: %s", path, strerror(errno));
		return 0;
	}
	return 1;
}

/* ------------------------------------------------------------ the watch */

static int begin_hearing(watcher_t *w, fzn_file_catalog_hearing_t want)
{
#if FZN_CATALOG_FANOTIFY
	if (want != FZN_FILE_CATALOG_HEAR_INOTIFY) {
		w->notify_fd = fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK | FAN_REPORT_DFID_NAME
		                                     | FAN_REPORT_FID,
		                             O_RDONLY | O_LARGEFILE | O_CLOEXEC);
		if (w->notify_fd >= 0
		    && fanotify_mark(w->notify_fd, FAN_MARK_ADD | FAN_MARK_FILESYSTEM, FAN_MASK, w->root_fd, NULL) == 0) {
			w->how = FZN_FILE_CATALOG_HEAR_FANOTIFY;
			CATALOG_LOG(w->log, SUB, FLOG_INFO, "hearing %s by fanotify over its whole filesystem", w->root);
			return 1;
		}
		CATALOG_LOG(w->log, SUB, want == FZN_FILE_CATALOG_HEAR_FANOTIFY ? FLOG_ERR : FLOG_INFO,
		            "fanotify over the filesystem of %s could not be set up (%s)%s", w->root, strerror(errno),
		            want == FZN_FILE_CATALOG_HEAR_FANOTIFY ? "" : "; an inotify watch on each directory instead");
		if (w->notify_fd >= 0)
			(void)close(w->notify_fd);
		w->notify_fd = -1;
		if (want == FZN_FILE_CATALOG_HEAR_FANOTIFY)
			return 0;
	}
#else
	/* A C library without fanotify (Android's bionic): inotify alone. */
	if (want == FZN_FILE_CATALOG_HEAR_FANOTIFY) {
		CATALOG_LOG(w->log, SUB, FLOG_ERR, "fanotify asked for %s, and this build has none", w->root);
		return 0;
	}
#endif
	if ((w->notify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC)) < 0) {
		CATALOG_LOG(w->log, SUB, FLOG_ERR, "inotify could not be set up: %s", strerror(errno));
		return 0;
	}
	w->how = FZN_FILE_CATALOG_HEAR_INOTIFY;
	return 1;
}

fzn_file_catalog_err_t fzn_file_catalog_watch(fzn_file_catalog_store_t *store, const char *root,
                                              const fzn_file_catalog_watch_opts_t *opts,
                                              volatile sig_atomic_t *stop, fzn_file_catalog_watch_ready_fn ready,
                                              void *ctx, fzn_file_catalog_watch_state_t *state)
{
	char lock_path[FZN_FILE_CATALOG_DIR_MAX + 32u], sock_path[FZN_FILE_CATALOG_DIR_MAX + 32u];
	fzn_file_catalog_err_t err = FZN_FILE_CATALOG_ERR_STORE;
	watcher_t w;
	struct stat st;
	int lock_fd = -1;

	if (!store || !root || root[0] != '/' || !stop || !state || strlen(root) > 4096u)
		return FZN_FILE_CATALOG_ERR_MALFORMED;
	memset(state, 0, sizeof(*state));
	memset(&w, 0, sizeof(w));
	w.store = store;
	w.log = store->log;
	w.root = root;
	w.root_len = strlen(root);
	w.root_fd = w.dir_fd = w.notify_fd = w.listen_fd = w.client_fd = w.mounts_fd = w.journal_fd = -1;
	w.state = state;
	w.journal_max = opts && opts->journal_max ? opts->journal_max : FZN_FILE_CATALOG_JOURNAL_MAX;
	w.watches_max = opts && opts->watches_max ? opts->watches_max : FZN_FILE_CATALOG_WATCHES_MAX;
	w.progress = opts ? opts->progress : NULL;
	w.ctx = ctx;
	/* ONE WATCHER A STORE: a second would write the same journal. */
	if (!store_file(store, lock_path, sizeof(lock_path), "watch.lock")
	    || !store_file(store, sock_path, sizeof(sock_path), "watch.sock"))
		return FZN_FILE_CATALOG_ERR_MALFORMED;
	if ((lock_fd = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600)) < 0
	    || flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
		int busy = lock_fd >= 0 && errno == EWOULDBLOCK;

		CATALOG_LOG(store->log, SUB, busy ? FLOG_WARN : FLOG_ERR, "could not hold the store %s to watch %s: %s",
		            store->dir, root, busy ? "another watcher holds it" : strerror(errno));
		if (lock_fd >= 0)
			(void)close(lock_fd);
		return busy ? FZN_FILE_CATALOG_ERR_BUSY : FZN_FILE_CATALOG_ERR_STORE;
	}
	if (store->latest) {
		fzn_file_catalog_reader_t r;

		if (fzn_file_catalog_reader_open(store, store->latest, &r) == FZN_FILE_CATALOG_OK) {
			int other = strcmp(r.root, root) != 0;

			if (other)
				CATALOG_LOG(store->log, SUB, FLOG_ERR, "refused to watch %s for the store %s, which keeps %s", root,
				            store->dir, r.root);
			fzn_file_catalog_reader_close(&r);
			if (other) {
				err = FZN_FILE_CATALOG_ERR_ROOT;
				goto out;
			}
		}
	}
	if ((w.root_fd = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)) < 0 || fstat(w.root_fd, &st) != 0) {
		CATALOG_LOG(store->log, SUB, FLOG_ERR, "could not open the root %s to watch: %s", root, strerror(errno));
		err = FZN_FILE_CATALOG_ERR_MALFORMED;
		goto out;
	}
	w.device = (uint64_t)st.st_dev;
	w.inode = (uint64_t)st.st_ino;
	if ((w.dir_fd = open(store->dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)) < 0
	    || !(w.out = malloc(OUT_CAP)) || !(w.path = malloc(FZN_FILE_CATALOG_PATH_MAX + 1u)))
		goto out;
	if (!begin_hearing(&w, opts ? opts->hearing : FZN_FILE_CATALOG_HEAR_ANY))
		goto out;
	state->how = (fzn_file_catalog_hearing_t)w.how;
	if (!journal_begin(&w) || !listen_on(&w))
		goto out;
	if ((w.mounts_fd = open("/proc/self/mountinfo", O_RDONLY | O_CLOEXEC)) >= 0)
		w.mounts = mounts_in_tree(&w);
	else
		CATALOG_LOG(store->log, SUB, FLOG_WARN, "could not open /proc/self/mountinfo (%s): a mount in %s goes unseen",
		            strerror(errno), root);
	if (w.how == FZN_FILE_CATALOG_HEAR_INOTIFY) {
		watch_tree(&w, w.root_fd, -1, NULL);
		CATALOG_LOG(store->log, SUB, FLOG_INFO, "watching %s by inotify: %llu directories%s", root,
		            (unsigned long long)state->watched, state->unwatched ? ", some not" : "");
	}
	(void)flush_out(&w);
	w.ready = 1;
	if (ready)
		ready(ctx, state);
	err = FZN_FILE_CATALOG_OK;
	while (!*stop) {
		struct pollfd p[4];
		int np = 0, at_notify, at_listen, at_client = -1, at_mounts = -1;

		at_notify = np;
		p[np++] = (struct pollfd){ w.notify_fd, POLLIN, 0 };
		at_listen = np;
		p[np++] = (struct pollfd){ w.listen_fd, POLLIN, 0 };
		if (w.client_fd >= 0) {
			at_client = np;
			p[np++] = (struct pollfd){ w.client_fd, POLLIN, 0 };
		}
		if (w.mounts_fd >= 0) {
			at_mounts = np;
			p[np++] = (struct pollfd){ w.mounts_fd, POLLPRI, 0 };
		}
		if (poll(p, (nfds_t)np, 1000) < 0) {
			if (errno == EINTR)
				continue;
			CATALOG_LOG(store->log, SUB, FLOG_ERR, "the watcher's wait failed: %s", strerror(errno));
			err = FZN_FILE_CATALOG_ERR_STORE;
			break;
		}
		if (at_mounts >= 0 && (p[at_mounts].revents & (POLLPRI | POLLERR)))
			mounts_moved(&w);
		/* THE SCAN'S ASK OR ITS GOING FIRST: once it has gone, its opens
		 * still queued are another's as far as anyone can tell. */
		if (at_client >= 0 && (p[at_client].revents & (POLLIN | POLLHUP | POLLERR)) && !serve(&w)) {
			(void)close(w.client_fd);
			w.client_fd = -1;
			w.reading_pid = 0;
		}
		if (p[at_notify].revents & POLLIN) {
			if (!drain(&w)) {
				CATALOG_LOG(store->log, SUB, FLOG_ERR, "the watcher could not read its events: %s", strerror(errno));
				err = FZN_FILE_CATALOG_ERR_STORE;
				break;
			}
		}
		if (p[at_listen].revents & POLLIN) {
			int fd = accept4(w.listen_fd, NULL, NULL, SOCK_CLOEXEC);

			if (fd >= 0) {
				struct ucred cred;
				socklen_t cl = sizeof(cred);

				/* ONE SCAN AT A TIME, as the store's lock lets one; a later
				 * asker is the one that counts. Only the store's owner. */
				if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &cl) != 0 || cred.uid != geteuid()) {
					CATALOG_LOG(store->log, SUB, FLOG_WARN, "refused an ask of the watcher by another user");
					(void)close(fd);
				} else {
					if (w.client_fd >= 0)
						(void)close(w.client_fd);
					w.client_fd = fd;
					w.client_pid = cred.pid;
					w.reading_pid = 0;
				}
			}
		}
	}
	if (*stop)
		CATALOG_LOG(store->log, SUB, FLOG_INFO, "stopped watching %s: %llu marks, %llu losses, %llu scans asked", root,
		            (unsigned long long)state->marks, (unsigned long long)state->losses,
		            (unsigned long long)state->syncs);
out:
	/* THE JOURNAL GOES WITH ITS WATCHER: what it would say after now is
	 * not known, and it names every path that moved. */
	if (w.journal_fd >= 0) {
		(void)close(w.journal_fd);
		(void)unlink(w.journal_path);
	}
	if (w.listen_fd >= 0) {
		(void)close(w.listen_fd);
		(void)unlink(sock_path);
	}
	if (w.client_fd >= 0)
		(void)close(w.client_fd);
	if (w.notify_fd >= 0)
		(void)close(w.notify_fd);
	if (w.mounts_fd >= 0)
		(void)close(w.mounts_fd);
	if (w.root_fd >= 0)
		(void)close(w.root_fd);
	if (w.dir_fd >= 0)
		(void)close(w.dir_fd);
	for (size_t i = 0; i < w.n_nodes; i++)
		free(w.nodes[i].name);
	free(w.nodes);
	free(w.by_wd);
	free(w.moves);
	forget_seen(&w);
	free(w.seen);
	free(w.seen_depth);
	free(w.mounts);
	free(w.out);
	free(w.path);
	(void)close(lock_fd);
	return err;
}
