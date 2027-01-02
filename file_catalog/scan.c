/* THE SCAN: a tree walked into a new version of its catalog. See
 * file_catalog.h and project.md sec 2049.
 *
 * HOW IT STAYS BOUNDED: no symlink is followed (every open is O_NOFOLLOW
 * and every stat AT_SYMLINK_NOFOLLOW), no other filesystem is entered (a
 * directory on another device is recorded as a mount point and not
 * read), a path past FZN_FILE_CATALOG_PATH_MAX is said rather than kept,
 * and it holds one descriptor per directory deep, refused by the system
 * past its limit and said as a directory whose names were not read. It
 * ends when the tree's last name is visited, each once. */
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

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/fs.h>
#include <linux/openat2.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#define IO_CAP (1024u * 1024u)
#define NAME_CACHE 64u

/* AN INODE MET UNDER MORE THAN ONE NAME: its group, and once its first
 * name's bytes are read, the entry that has them, so the others take them
 * rather than reading the same bytes again. */
typedef struct link_slot {
	uint64_t device, inode, group;
	fzn_file_catalog_entry_t *read;
} link_slot_t;

typedef struct name_slot {
	uint32_t id;
	int used, failed;
	char name[256];
} name_slot_t;

typedef struct scan {
	fzn_file_catalog_store_t *store;
	fzn_file_catalog_writer_t w;
	fzn_file_catalog_reader_t prev;
	int have_prev;
	fzn_file_catalog_entry_t *prev_item; /* the prev cursor, NULL past its end */
	int digest_only;
	fzn_file_catalog_unread_fn unread;
	void *ctx;
	fzn_file_catalog_scan_result_t *result;
	uint64_t root_device;
	link_slot_t *links;
	size_t n_links, cap_links;
	uint64_t next_group;
	name_slot_t users[NAME_CACHE], groups[NAME_CACHE];
	unsigned next_user, next_group_slot;
	uint8_t *io;
	char *path; /* the item's path, relative to the root */
	char piece_path[FZN_FILE_CATALOG_DIR_MAX + 32u];
	int failed; /* the store refused, or stopped: the version is not written */
	/* ITS CALLER'S, sec 2133: told how far, and may stop it. */
	fzn_file_catalog_scan_step_fn step;
	fzn_file_catalog_scan_progress_t progress;
	int stopped;
	char *own; /* the store's path in the tree it keeps, or NULL */
	size_t own_len;
	/* THE SCAN BY THE JOURNAL (sec 2072, read once by sec 2103).
	 * `marking`: a mark is being read again, so a directory's names are
	 * read only where `recurse`; `given`: the previous version's entry of
	 * the mark's own path where the cursor has gone past it, `given_used`
	 * once the new version set an entry beside it; `old_touch`: the last
	 * version's items the cursor meets at (1) or under (2) the mark's
	 * path, `mark`, touch their inodes; `first_set`/`first_dir`: the
	 * first item the mark's reading wrote, and whether it was a
	 * directory's entry. */
	int marking, recurse, recursed, reading_again;
	const fzn_file_catalog_entry_t *given;
	int given_used, old_touch, first_set, first_dir;
	const char *mark;
	size_t mark_len;
	uint64_t *touched; /* (device, inode) pairs, open addressing */
	size_t touched_n, touched_cap;
	/* EVERY NAME COPIED from the last version unread, as a filter of its
	 * inodes: an inode touched after a name of it was copied makes the
	 * version be written again (sec 2103). `copied_bits` a power of 2. */
	uint64_t *copied;
	size_t copied_bits;
	uint64_t copies;
	int root_fd;
	int writing; /* the writer is open: what the cursor passes is gone */
	int reads; /* the last version read from its start, sec 2103 */
	int prev_damaged; /* it would not read to its end */
} scan_t;

/* HOW FAR, told to the caller that asked; whether it is to go on. A stop is
 * a failure to every loop here, so that nothing more is read or written. */
static int going_on(scan_t *s)
{
	if (s->failed)
		return 0;
	if (s->step) {
		s->progress.entries = s->result->entries;
		s->progress.bytes_read = s->result->bytes_read;
		if (s->step(s->ctx, &s->progress) != 0 && !s->progress.finishing)
			s->stopped = s->failed = 1;
	}
	return !s->failed;
}

/* ---------------------------------------------------------- the cursor */

static int prev_next(scan_t *s)
{
	int rc;

	if (!s->have_prev || !s->prev_item)
		return 1;
	rc = fzn_file_catalog_reader_next(&s->prev, &s->prev_item);
	if (rc == 1)
		return 1;
	s->prev_item = NULL;
	if (rc < 0) {
		s->prev_damaged = 1;
		CATALOG_LOG(s->store->log, "file_catalog/scan", FLOG_WARN,
		            "the version %llu could not be read to its end (%s); every path after is taken as new",
		            (unsigned long long)s->prev.number, fzn_file_catalog_err_str((fzn_file_catalog_err_t)rc));
	}
	return 1;
}

static int item_cmp(const char *a, size_t a_len, int a_step, const fzn_file_catalog_entry_t *b)
{
	int c = fzn_file_catalog_path_cmp(a, a_len, b->path, b->path_len);

	return c ? c : a_step - b->step;
}

static int touch(scan_t *s, uint64_t device, uint64_t inode);

static int under(const char *p, size_t p_len, const char *tree, size_t tree_len)
{
	if (tree_len == 0)
		return 1;
	return p_len >= tree_len && memcmp(p, tree, tree_len) == 0 && (p_len == tree_len || p[tree_len] == '/');
}

/* THE STORE WHERE IT STANDS IN THE TREE IT KEEPS, sec 2133: `~/.local` is in
 * a home, and a version holding the store held every version before it, and
 * the next one twice that. It is left out, as if it were not there. */
static void find_own(scan_t *s, const char *root)
{
	char *dir = realpath(s->store->dir, NULL), *top = realpath(root, NULL);
	const size_t n = top ? strlen(top) : 0;
	/* `/` ends in its own separator. */
	const size_t at = n == 1u ? 1u : n + 1u;

	if (dir && top && strncmp(dir, top, n) == 0 && (n == 1u || dir[n] == '/') && dir[at] && (s->own = strdup(dir + at))) {
		s->own_len = strlen(s->own);
		CATALOG_LOG(s->store->log, "file_catalog/scan", FLOG_INFO, "the store \"%s\" is in %s, the tree it keeps: left out of the version",
		            s->own, root);
	}
	free(dir);
	free(top);
}

static int in_own(const scan_t *s, const char *path, size_t len)
{
	return s->own_len && under(path, len, s->own, s->own_len);
}

/* AN ITEM OF THE LAST VERSION met while a mark is read again: an inode of
 * several names at the mark (or under it, for a tree) is touched, so every
 * other name of it is read again -- a link made or taken away under one
 * name moves the others' link count and group and tells no watch of
 * theirs. */
static void touch_old(scan_t *s, const fzn_file_catalog_entry_t *x)
{
	if (!s->old_touch || x->step || x->type == FZN_FILE_CATALOG_DIRECTORY || x->nlink <= 1u)
		return;
	if (s->old_touch == 1 ? x->path_len == s->mark_len && memcmp(x->path, s->mark, s->mark_len) == 0
	                      : under(x->path, x->path_len, s->mark, s->mark_len))
		if (!touch(s, x->device, x->inode))
			s->failed = 1;
}

/* THE LAST VERSION'S ITEM, gone from the new one. */
static void prev_gone(scan_t *s, const fzn_file_catalog_entry_t *x)
{
	touch_old(s, x);
	if (s->writing && !fzn_file_catalog_writer_gone(&s->w, x))
		s->failed = 1;
	s->result->removed++;
	s->result->changed++;
	CATALOG_LOG(s->store->log, "file_catalog/scan", FLOG_DEBUG, "gone since the version %llu: \"%s\"",
	            (unsigned long long)s->prev.number, x->path);
}

/* THE PREVIOUS VERSION'S ITEM AT (path, step), or NULL: what it had before
 * goes past, each a path removed. */
static const fzn_file_catalog_entry_t *prev_at(scan_t *s, const char *path, size_t len, int step)
{
	while (s->prev_item && item_cmp(path, len, step, s->prev_item) > 0) {
		prev_gone(s, s->prev_item);
		prev_next(s);
	}
	if (s->prev_item && item_cmp(path, len, step, s->prev_item) == 0) {
		touch_old(s, s->prev_item);
		return s->prev_item;
	}
	return NULL;
}

/* ------------------------------------------------------------- writing */

/* WHAT A MARK'S READING WROTE FIRST: the mark's own path, or nothing. */
static void mark_wrote(scan_t *s, int dir)
{
	if (s->marking && !s->first_set) {
		s->first_set = 1;
		s->first_dir = dir;
	}
}

/* A NOTE WRITTEN, set beside what the previous version had. */
static void put_unread(scan_t *s, const char *path, size_t len, int step, int error)
{
	const fzn_file_catalog_entry_t *was = prev_at(s, path, len, step);

	fzn_file_catalog_entry_t note;

	mark_wrote(s, 0);
	if (!was || (uint32_t)error != was->error)
		s->result->changed++;
	memset(&note, 0, sizeof(note));
	note.path = (char *)path;
	note.path_len = len;
	note.step = step;
	note.error = (uint32_t)error;
	/* Beside the last version's before the cursor moves past it. */
	if (!fzn_file_catalog_writer_item(&s->w, &note, was))
		s->failed = 1;
	if (was)
		prev_next(s);
	s->result->unread++;
}

static void note_unread(scan_t *s, const char *path, size_t len, int step, int error)
{
	CATALOG_LOG(s->store->log, "file_catalog/scan", FLOG_WARN, "could not read \"%s\" (step %d): %s", path,
	            step, error ? strerror(error) : "it changed while it was read");
	if (s->unread)
		s->unread(s->ctx, path, step, error);
	put_unread(s, path, len, step, error);
}

/* ---------------------------------------------------------- attributes */

/* THE NAME AN OWNER HAS HERE: 1 with it, or with none where the system has
 * none; 0 where the system could not be asked (its passwd or group file
 * gone a moment, a directory service down), `out` empty, the failure kept
 * for the rest of the scan -- said once, not at every path -- and the
 * caller keeping what the version before knew. */
static int name_of(scan_t *s, int group, uint32_t id, char out[256])
{
	name_slot_t *cache = group ? s->groups : s->users;
	unsigned *next = group ? &s->next_group_slot : &s->next_user;
	char buf[16384];
	name_slot_t *slot;
	int rc;

	for (unsigned i = 0; i < NAME_CACHE; i++)
		if (cache[i].used && cache[i].id == id) {
			memcpy(out, cache[i].name, 256u);
			return !cache[i].failed;
		}
	slot = &cache[*next % NAME_CACHE];
	(*next)++;
	slot->used = 1;
	slot->failed = 0;
	slot->id = id;
	slot->name[0] = '\0';
	/* NOT FOUND IS 0 WITH NO ENTRY; an error number is a lookup that could
	 * not be made -- glibc's ENOENT for a passwd file not there. */
	if (group) {
		struct group g, *got = NULL;

		rc = getgrgid_r((gid_t)id, &g, buf, sizeof(buf), &got);
		if (rc == 0 && got && strlen(got->gr_name) < 256u)
			strcpy(slot->name, got->gr_name);
	} else {
		struct passwd p, *got = NULL;

		rc = getpwuid_r((uid_t)id, &p, buf, sizeof(buf), &got);
		if (rc == 0 && got && strlen(got->pw_name) < 256u)
			strcpy(slot->name, got->pw_name);
	}
	if (rc != 0) {
		CATALOG_LOG(s->store->log, "file_catalog/scan", FLOG_WARN,
		            "%s %u's name could not be looked up (%s); each path keeps the name the version before had",
		            group ? "the group" : "the user", (unsigned)id, strerror(rc));
		slot->failed = 1;
		slot->name[0] = '\0';
		out[0] = '\0';
		return 0;
	}
	if (!slot->name[0])
		CATALOG_LOG(s->store->log, "file_catalog/scan", FLOG_DEBUG, "%s %u has no name here; kept by number",
		            group ? "the group" : "the user", (unsigned)id);
	memcpy(out, slot->name, 256u);
	return 1;
}

static link_slot_t *link_group_of(scan_t *s, uint64_t device, uint64_t inode)
{
	size_t mask, at;

	if (s->n_links * 2u >= s->cap_links) {
		size_t cap = s->cap_links ? s->cap_links * 2u : 1024u;
		link_slot_t *grown = calloc(cap, sizeof(*grown));

		if (!grown)
			return NULL;
		for (size_t i = 0; i < s->cap_links; i++)
			if (s->links[i].group) {
				size_t j = (size_t)((s->links[i].inode * 0x9e3779b97f4a7c15ull) ^ s->links[i].device) & (cap - 1u);

				while (grown[j].group)
					j = (j + 1u) & (cap - 1u);
				grown[j] = s->links[i];
			}
		free(s->links);
		s->links = grown;
		s->cap_links = cap;
	}
	mask = s->cap_links - 1u;
	at = (size_t)((inode * 0x9e3779b97f4a7c15ull) ^ device) & mask;
	while (s->links[at].group) {
		if (s->links[at].inode == inode && s->links[at].device == device)
			return &s->links[at];
		at = (at + 1u) & mask;
	}
	s->links[at].device = device;
	s->links[at].inode = inode;
	s->links[at].group = ++s->next_group;
	s->links[at].read = NULL;
	s->n_links++;
	return &s->links[at];
}

static int xattr_cmp(const void *a, const void *b)
{
	return strcmp(((const fzn_file_catalog_xattr_t *)a)->name, ((const fzn_file_catalog_xattr_t *)b)->name);
}

/* EVERY EXTENDED ATTRIBUTE, by `fd` or else by the path through the
 * directory's descriptor, never following a symlink: 0, or the error. */
static int read_xattrs(fzn_file_catalog_entry_t *e, int fd, const char *proc)
{
	ssize_t n = fd >= 0 ? flistxattr(fd, NULL, 0) : llistxattr(proc, NULL, 0);
	char *names;
	size_t count = 0;

	if (n < 0)
		return errno == ENOTSUP || errno == ENOSYS ? 0 : errno;
	if (n == 0)
		return 0;
	if (!(names = malloc((size_t)n + 1u)))
		return ENOMEM;
	n = fd >= 0 ? flistxattr(fd, names, (size_t)n) : llistxattr(proc, names, (size_t)n);
	if (n < 0) {
		int err = errno;

		free(names);
		return err == ERANGE ? EAGAIN : err;
	}
	for (ssize_t i = 0; i < n; i += (ssize_t)strlen(names + i) + 1)
		count++;
	if (!(e->xattrs = calloc(count, sizeof(*e->xattrs)))) {
		free(names);
		return ENOMEM;
	}
	for (ssize_t i = 0; i < n; i += (ssize_t)strlen(names + i) + 1) {
		fzn_file_catalog_xattr_t *x = &e->xattrs[e->n_xattrs];
		ssize_t len = fd >= 0 ? fgetxattr(fd, names + i, NULL, 0) : lgetxattr(proc, names + i, NULL, 0);
		size_t nl = strlen(names + i);

		if (len < 0 || len > 65536 || nl > 255u) {
			int err = len < 0 ? errno : E2BIG;

			free(names);
			return err == ENODATA ? EAGAIN : err;
		}
		x->name = malloc(nl + 1u);
		x->value = malloc((size_t)len + 1u);
		e->n_xattrs++;
		if (!x->name || !x->value) {
			free(names);
			return ENOMEM;
		}
		memcpy(x->name, names + i, nl + 1u);
		len = fd >= 0 ? fgetxattr(fd, names + i, x->value, (size_t)len)
		              : lgetxattr(proc, names + i, x->value, (size_t)len);
		if (len < 0) {
			int err = errno;

			free(names);
			return err == ERANGE || err == ENODATA ? EAGAIN : err;
		}
		x->value_len = (size_t)len;
	}
	free(names);
	qsort(e->xattrs, e->n_xattrs, sizeof(*e->xattrs), xattr_cmp);
	return 0;
}

/* --------------------------------------------------------------- bytes */

static int add_extent(fzn_file_catalog_entry_t *e, size_t *cap, uint64_t offset, uint64_t length)
{
	if (e->n_extents == *cap) {
		size_t n = *cap ? *cap * 2u : 8u;
		fzn_file_catalog_extent_t *grown = realloc(e->extents, n * sizeof(*grown));

		if (!grown)
			return 0;
		e->extents = grown;
		*cap = n;
	}
	e->extents[e->n_extents].offset = offset;
	e->extents[e->n_extents].length = length;
	e->n_extents++;
	return 1;
}

/* THE DATA'S EXTENTS, by SEEK_DATA and SEEK_HOLE; one of the whole file
 * where the filesystem keeps no holes. 0, or the error. */
static int read_layout(fzn_file_catalog_entry_t *e, int fd)
{
	size_t cap = 0;
	off_t at = 0, size = (off_t)e->size;

	while (at < size) {
		off_t data = lseek(fd, at, SEEK_DATA), hole;

		if (data < 0) {
			if (errno == ENXIO)
				break;
			if (errno == EINVAL && e->n_extents == 0) {
				/* No holes kept here: one extent of it all. */
				return add_extent(e, &cap, 0, e->size) ? 0 : ENOMEM;
			}
			return errno;
		}
		if ((hole = lseek(fd, data, SEEK_HOLE)) < 0)
			return errno;
		if (hole > size)
			hole = size;
		if (hole > data && !add_extent(e, &cap, (uint64_t)data, (uint64_t)(hole - data)))
			return ENOMEM;
		at = hole;
	}
	e->sparse = !(e->n_extents == 1u && e->extents[0].offset == 0 && e->extents[0].length == e->size);
	if (!e->sparse) {
		free(e->extents);
		e->extents = NULL;
		e->n_extents = 0;
	}
	return 0;
}

static int add_piece(fzn_file_catalog_entry_t *e, size_t *cap)
{
	if (e->n_pieces == *cap) {
		size_t n = *cap ? *cap * 2u : 4u;
		fzn_file_catalog_piece_t *grown = realloc(e->pieces, n * sizeof(*grown));

		if (!grown)
			return 0;
		e->pieces = grown;
		*cap = n;
	}
	memset(&e->pieces[e->n_pieces], 0, sizeof(*e->pieces));
	e->n_pieces++;
	return 1;
}

/* A PIECE ENDED: its digest and key, and -- unless only digests are kept --
 * the working file put into the store as the blob of that key. */
static int end_piece(scan_t *s, fzn_file_catalog_entry_t *e, fzn_file_catalog_digest_t *d, int out)
{
	fzn_file_catalog_piece_t *p = &e->pieces[e->n_pieces - 1u];
	fzn_node_file_ref_t ref;
	fzn_node_files_err_t err;

	p->length = d->length;
	if (!fzn_file_catalog_digest_end(d, p->digest, p->key))
		return ENOMEM;
	if (s->digest_only)
		return 0;
	if (fsync(out) != 0) {
		int e2 = errno;

		return e2;
	}
	if ((err = fzn_node_files_put_keyed(&s->store->files, s->piece_path, p->key, &ref)) != FZN_NODE_FILES_OK
	    || ref.length != p->length) {
		CATALOG_LOG(s->store->log, "file_catalog/scan", FLOG_ERR,
		            "could not put a piece of \"%s\", %llu bytes, into the store: %s", s->path,
		            (unsigned long long)p->length, fzn_node_files_err_str(err));
		s->failed = 1;
		return EIO;
	}
	memcpy(p->root, ref.root, 32u);
	p->present = 1;
	s->result->pieces_put++;
	CATALOG_LOG(s->store->log, "file_catalog/scan", FLOG_DEEP_DEBUG, "put a piece of \"%s\", %llu bytes",
	            s->path, (unsigned long long)p->length);
	return 0;
}

static int open_piece(scan_t *s)
{
	int fd;

	(void)unlink(s->piece_path);
	if ((fd = open(s->piece_path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600)) < 0)
		CATALOG_LOG(s->store->log, "file_catalog/scan", FLOG_ERR, "could not make the working piece %s: %s",
		            s->piece_path, strerror(errno));
	return fd;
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

/* THE BYTES of the data extents, in order, cut into pieces: 0, or the
 * error. The file is read through `fd`, never by name again. */
static int read_content(scan_t *s, fzn_file_catalog_entry_t *e, int fd)
{
	fzn_file_catalog_extent_t whole = { 0, e->size };
	const fzn_file_catalog_extent_t *ext = e->sparse ? e->extents : &whole;
	size_t n_ext = e->sparse ? e->n_extents : 1u, cap = 0;
	fzn_file_catalog_digest_t d;
	int out = -1, err = 0, open_d = 0;

	for (size_t i = 0; i < n_ext && !err; i++) {
		uint64_t at = ext[i].offset, left = ext[i].length;

		while (left && !err) {
			size_t want = left < IO_CAP ? (size_t)left : IO_CAP;
			ssize_t got;

			if (!open_d) {
				if (!add_piece(e, &cap) || !fzn_file_catalog_digest_begin(&d, s->store->hash)) {
					err = ENOMEM;
					break;
				}
				open_d = 1;
				if (!s->digest_only && (out = open_piece(s)) < 0) {
					err = errno;
					s->failed = 1;
					break;
				}
			}
			if (want > s->store->piece_max - d.length)
				want = (size_t)(s->store->piece_max - d.length);
			got = pread(fd, s->io, want, (off_t)at);
			if (got < 0 && errno == EINTR)
				continue;
			if (got <= 0) {
				err = got < 0 ? errno : EAGAIN; /* shorter than it said: changed */
				break;
			}
			fzn_file_catalog_digest_push(&d, s->io, (size_t)got);
			if (out >= 0 && !write_all(out, s->io, (size_t)got)) {
				err = errno ? errno : EIO;
				s->failed = 1;
				break;
			}
			s->result->bytes_read += (uint64_t)got;
			if (!going_on(s)) {
				err = ECANCELED;
				break;
			}
			at += (uint64_t)got;
			left -= (uint64_t)got;
			if (d.length == s->store->piece_max) {
				open_d = 0;
				err = end_piece(s, e, &d, out);
				if (out >= 0)
					(void)close(out);
				out = -1;
			}
		}
	}
	if (open_d) {
		if (!err)
			err = end_piece(s, e, &d, out);
		else
			fzn_file_catalog_digest_drop(&d);
	}
	if (out >= 0)
		(void)close(out);
	(void)unlink(s->piece_path);
	return err;
}

/* THE PREVIOUS VERSION'S BYTES, where the file is the same inode, size and
 * times as then and its pieces are still held (or only digests are asked
 * for): taken without reading the file. 1 when taken. */
static int reuse_content(scan_t *s, fzn_file_catalog_entry_t *e, const fzn_file_catalog_entry_t *was)
{
	if (!was || was->step || was->type != FZN_FILE_CATALOG_REGULAR || was->inode != e->inode
	    || was->device != e->device || was->size != e->size || was->mtime.s != e->mtime.s
	    || was->mtime.ns != e->mtime.ns || was->ctime.s != e->ctime.s || was->ctime.ns != e->ctime.ns)
		return 0;
	if (was->content != FZN_FILE_CATALOG_CONTENT_PRESENT
	    && !(s->digest_only && was->content == FZN_FILE_CATALOG_CONTENT_DIGEST_ONLY))
		return 0;
	for (size_t i = 0; i < was->n_pieces; i++) {
		uint64_t length = 0;

		if (was->pieces[i].present
		    && (fzn_node_files_held(&s->store->files, was->pieces[i].root, &length) != FZN_NODE_FILES_OK
		        || length != was->pieces[i].length)) {
			CATALOG_LOG(s->store->log, "file_catalog/scan", FLOG_NOTE,
			            "a piece of \"%s\" is no longer held; reading it again", e->path);
			return 0;
		}
	}
	free(e->extents);
	free(e->pieces);
	e->extents = NULL;
	e->pieces = NULL;
	e->n_extents = e->n_pieces = 0;
	if ((was->n_extents && !(e->extents = malloc(was->n_extents * sizeof(*e->extents))))
	    || (was->n_pieces && !(e->pieces = malloc(was->n_pieces * sizeof(*e->pieces)))))
		return 0;
	if (was->n_extents)
		memcpy(e->extents, was->extents, was->n_extents * sizeof(*e->extents));
	if (was->n_pieces)
		memcpy(e->pieces, was->pieces, was->n_pieces * sizeof(*e->pieces));
	e->n_extents = was->n_extents;
	e->n_pieces = was->n_pieces;
	e->sparse = was->sparse;
	e->content = was->content;
	s->result->reused++;
	CATALOG_LOG(s->store->log, "file_catalog/scan", FLOG_DEEP_DEBUG, "\"%s\" unchanged since the version %llu; its bytes not read",
	            e->path, (unsigned long long)s->prev.number);
	return 1;
}

/* ---------------------------------------------------------------- walk */

static int name_cmp(const void *a, const void *b)
{
	return strcmp(*(char *const *)a, *(char *const *)b);
}

/* THE NAMES IN A DIRECTORY, sorted: 0, or the error. */
static int read_names(int fd, char ***out, size_t *count)
{
	int dup_fd = dup(fd);
	DIR *d;
	struct dirent *de;
	size_t cap = 0;
	char **names = NULL;
	int err = 0;

	*out = NULL;
	*count = 0;
	if (dup_fd < 0)
		return errno;
	if (!(d = fdopendir(dup_fd))) {
		err = errno;
		(void)close(dup_fd);
		return err;
	}
	rewinddir(d);
	errno = 0;
	while ((de = readdir(d)) != NULL) {
		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
			continue;
		if (*count == cap) {
			size_t n = cap ? cap * 2u : 32u;
			char **grown = realloc(names, n * sizeof(*grown));

			if (!grown) {
				err = ENOMEM;
				break;
			}
			names = grown;
			cap = n;
		}
		if (!(names[*count] = strdup(de->d_name))) {
			err = ENOMEM;
			break;
		}
		(*count)++;
		errno = 0;
	}
	if (!err && errno)
		err = errno;
	closedir(d);
	if (err) {
		for (size_t i = 0; i < *count; i++)
			free(names[i]);
		free(names);
		*count = 0;
		return err;
	}
	if (*count)
		qsort(names, *count, sizeof(*names), name_cmp);
	*out = names;
	return 0;
}

static fzn_file_catalog_type_t type_of(mode_t m)
{
	if (S_ISREG(m))
		return FZN_FILE_CATALOG_REGULAR;
	if (S_ISDIR(m))
		return FZN_FILE_CATALOG_DIRECTORY;
	if (S_ISLNK(m))
		return FZN_FILE_CATALOG_SYMLINK;
	if (S_ISCHR(m))
		return FZN_FILE_CATALOG_CHAR_DEVICE;
	if (S_ISBLK(m))
		return FZN_FILE_CATALOG_BLOCK_DEVICE;
	if (S_ISFIFO(m))
		return FZN_FILE_CATALOG_FIFO;
	return FZN_FILE_CATALOG_SOCKET;
}

static void visit(scan_t *s, int dirfd, const char *name, size_t len);

/* THE PREVIOUS VERSION'S ENTRY of the path being visited: the one given
 * for the mark's own path, where the cursor is past it, else the cursor's. */
static const fzn_file_catalog_entry_t *prev_of(scan_t *s, size_t len)
{
	if (s->given && s->given->path_len == len && memcmp(s->given->path, s->path, len) == 0)
		return s->given;
	return prev_at(s, s->path, len, 0);
}

/* AN ENTRY WRITTEN, set beside `was`, the previous version's -- the
 * cursor's item, which it then moves past, or one held apart from it. 1,
 * or 0 with the scan failed. */
static int put_entry(scan_t *s, const fzn_file_catalog_entry_t *e, const fzn_file_catalog_entry_t *was)
{
	mark_wrote(s, e->type == FZN_FILE_CATALOG_DIRECTORY);
	if (s->marking && !s->reading_again) {
		/* READ AGAIN, of several names: its other names are read again. */
		if (e->type != FZN_FILE_CATALOG_DIRECTORY && e->nlink > 1u && !touch(s, e->device, e->inode)) {
			s->failed = 1;
			return 0;
		}
	}
	if (!was) {
		s->result->changed++;
		CATALOG_LOG(s->store->log, "file_catalog/scan", FLOG_DEBUG, "new: \"%s\"", e->path);
	} else {
		uint32_t d = fzn_file_catalog_differs(e, was);

		if (d & FZN_FILE_CATALOG_DIFF_STATE) {
			s->result->changed++;
			CATALOG_LOG(s->store->log, "file_catalog/scan", FLOG_DEBUG, "changed: \"%s\" (0x%x)", e->path,
			            (unsigned)d);
		}
	}
	/* Beside the last version's before the cursor moves past it: a delta
	 * keeps the path to its base where every item is the same. */
	if (!fzn_file_catalog_writer_item(&s->w, e, was)) {
		s->failed = 1;
		return 0;
	}
	if (was && was == s->given)
		s->given_used = 1;
	else if (was)
		prev_next(s);
	s->result->entries++;
	return 1;
}

/* ONE PATH: its attributes into an entry, written, and a directory's names
 * visited in order. `name` NULL is the root, `dirfd` then its own. */
static void visit(scan_t *s, int dirfd, const char *name, size_t len)
{
	fzn_file_catalog_entry_t e;
	struct statx sx;
	const fzn_file_catalog_entry_t *was;
	char proc[64];
	char **names = NULL;
	size_t n_names = 0;
	int fd = -1, xerr = 0, ferr = 0, cerr = 0, nerr = 0, changed_while_read = 0, user_known, group_known;
	char *target = NULL;
	link_slot_t *slot = NULL;
	fzn_file_catalog_entry_t shared;
	int deep = !s->marking || s->recurse, was_recursing = s->recurse;

	if (!going_on(s) || in_own(s, s->path, len))
		return;
	memset(&e, 0, sizeof(e));
	if (statx(dirfd, name ? name : "", (name ? 0 : AT_EMPTY_PATH) | AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT,
	          STATX_BASIC_STATS | STATX_BTIME, &sx)
	    != 0) {
		note_unread(s, s->path, len, FZN_FILE_CATALOG_STEP_PATH, errno);
		return;
	}
	s->result->visited++;
	e.path = s->path;
	e.path_len = len;
	e.type = type_of(sx.stx_mode);
	e.mode = sx.stx_mode & 07777u;
	e.uid = sx.stx_uid;
	e.gid = sx.stx_gid;
	user_known = name_of(s, 0, e.uid, e.user);
	group_known = name_of(s, 1, e.gid, e.group);
	e.nlink = sx.stx_nlink;
	e.inode = sx.stx_ino;
	e.device = makedev(sx.stx_dev_major, sx.stx_dev_minor);
	e.rdev_major = sx.stx_rdev_major;
	e.rdev_minor = sx.stx_rdev_minor;
	e.size = sx.stx_size;
	e.atime.s = sx.stx_atime.tv_sec;
	e.atime.ns = sx.stx_atime.tv_nsec;
	e.mtime.s = sx.stx_mtime.tv_sec;
	e.mtime.ns = sx.stx_mtime.tv_nsec;
	e.ctime.s = sx.stx_ctime.tv_sec;
	e.ctime.ns = sx.stx_ctime.tv_nsec;
	if (sx.stx_mask & STATX_BTIME) {
		e.birth_known = 1;
		e.birth.s = sx.stx_btime.tv_sec;
		e.birth.ns = sx.stx_btime.tv_nsec;
	}
	e.content = FZN_FILE_CATALOG_CONTENT_NONE;
	if (e.type != FZN_FILE_CATALOG_DIRECTORY && e.nlink > 1u) {
		if (!(slot = link_group_of(s, e.device, e.inode))) {
			s->failed = 1;
			return;
		}
		e.link_group = slot->group;
	}
	if (e.type == FZN_FILE_CATALOG_DIRECTORY && e.device != s->root_device)
		e.mount = 1;
	/* A DESCRIPTOR for what has one worth reading: a directory, or a regular
	 * file -- never a device, which opening could act on. */
	if (e.type == FZN_FILE_CATALOG_DIRECTORY) {
		fd = name ? openat(dirfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : dup(dirfd);
		if (fd < 0)
			nerr = errno;
	} else if (e.type == FZN_FILE_CATALOG_REGULAR) {
		fd = openat(dirfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOATIME);
		if (fd < 0 && errno == EPERM)
			fd = openat(dirfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
		if (fd < 0)
			cerr = errno;
	}
	if (fd >= 0) {
		struct stat st;

		if (fstat(fd, &st) != 0 || st.st_ino != e.inode || (uint64_t)st.st_dev != e.device) {
			/* Replaced between the stat and the open. */
			(void)close(fd);
			fd = -1;
			changed_while_read = 1;
		}
	}
	(void)snprintf(proc, sizeof(proc), "/proc/self/fd/%d/", dirfd);
	{
		char full[64 + 256];

		(void)snprintf(full, sizeof(full), "%s%s", proc, name ? name : "");
		if (!changed_while_read)
			xerr = read_xattrs(&e, fd, full);
	}
	if (fd >= 0) {
		int flags = 0;

		if (ioctl(fd, FS_IOC_GETFLAGS, &flags) == 0) {
			e.flags_known = 1;
			e.flags = (uint32_t)flags;
		} else if (errno != ENOTTY && errno != EOPNOTSUPP && errno != EINVAL && errno != ENOSYS) {
			ferr = errno;
		}
	}
	if (e.type == FZN_FILE_CATALOG_SYMLINK) {
		ssize_t n;

		if (!(target = malloc(4096u))) {
			s->failed = 1;
			goto done;
		}
		n = readlinkat(dirfd, name, target, 4096u);
		if (n < 0 || n >= 4096) {
			cerr = n < 0 ? errno : ENAMETOOLONG;
			n = 0;
		}
		target[n] = '\0';
		e.target = target;
		e.target_len = (size_t)n;
	}
	if (!deep && e.type == FZN_FILE_CATALOG_DIRECTORY) {
		const fzn_file_catalog_entry_t *before = prev_of(s, len);

		/* A DIRECTORY READ AGAIN ALONE stands for what is under it only
		 * while nothing that decides what is there or what may be read
		 * there moved: otherwise what is under it is walked, as a walk
		 * would find it (sec 2072). */
		if (nerr || !before || before->step || before->type != FZN_FILE_CATALOG_DIRECTORY
		    || (fzn_file_catalog_differs(&e, before)
		        & (FZN_FILE_CATALOG_DIFF_TYPE | FZN_FILE_CATALOG_DIFF_MODE | FZN_FILE_CATALOG_DIFF_OWNER
		           | FZN_FILE_CATALOG_DIFF_XATTRS | FZN_FILE_CATALOG_DIFF_MOUNT))) {
			deep = 1;
			s->recursed = 1;
			CATALOG_LOG(s->store->log, "file_catalog/scan", FLOG_DEBUG,
			            "\"%s\" is not the directory it was: what is under it is walked", s->path);
		}
	}
	if (deep && e.type == FZN_FILE_CATALOG_DIRECTORY && fd >= 0 && !e.mount)
		nerr = read_names(fd, &names, &n_names);
	if (e.type == FZN_FILE_CATALOG_REGULAR) {
		if (changed_while_read) {
			e.content = FZN_FILE_CATALOG_CONTENT_UNREAD;
		} else if (fd < 0) {
			e.content = FZN_FILE_CATALOG_CONTENT_UNREAD;
		} else if (e.size > 0 && slot && slot->read && slot->read->size == e.size
		           && slot->read->mtime.s == e.mtime.s && slot->read->mtime.ns == e.mtime.ns) {
			/* Its bytes, read under the inode's first name in this scan. */
			free(e.extents);
			e.extents = slot->read->extents;
			e.pieces = slot->read->pieces;
			e.n_extents = slot->read->n_extents;
			e.n_pieces = slot->read->n_pieces;
			e.sparse = slot->read->sparse;
			e.content = slot->read->content;
			if (!fzn_file_catalog_entry_copy(&shared, &e)) {
				e.extents = NULL;
				e.pieces = NULL;
				s->failed = 1;
				goto done;
			}
			e.extents = shared.extents;
			e.pieces = shared.pieces;
			shared.extents = NULL;
			shared.pieces = NULL;
			shared.n_extents = shared.n_pieces = 0;
			fzn_file_catalog_entry_free(&shared);
			s->result->reused++;
		} else if (e.size > 0) {
			was = prev_of(s, len);
			if (!reuse_content(s, &e, was)) {
				free(e.extents);
				e.extents = NULL;
				e.n_extents = 0;
				if (!(cerr = read_layout(&e, fd)) && !(cerr = read_content(s, &e, fd))) {
					struct stat st;

					if (fstat(fd, &st) != 0 || (uint64_t)st.st_size != e.size
					    || st.st_mtim.tv_sec != e.mtime.s || (uint32_t)st.st_mtim.tv_nsec != e.mtime.ns
					    || st.st_ctim.tv_sec != e.ctime.s || (uint32_t)st.st_ctim.tv_nsec != e.ctime.ns)
						changed_while_read = 1;
				}
				if (cerr || changed_while_read) {
					free(e.pieces);
					e.pieces = NULL;
					e.n_pieces = 0;
					e.content = FZN_FILE_CATALOG_CONTENT_UNREAD;
				} else {
					e.content = e.n_pieces == 0 ? FZN_FILE_CATALOG_CONTENT_NONE
					            : s->digest_only ? FZN_FILE_CATALOG_CONTENT_DIGEST_ONLY
					                             : FZN_FILE_CATALOG_CONTENT_PRESENT;
				}
			}
		}
	}
	if (s->failed)
		goto done;
	/* WRITTEN, and set beside what the previous version had. */
	was = prev_of(s, len);
	/* A NAME NOT LOOKED UP is the one the version before had for the same
	 * number: a lookup that failed is not an owner renamed, and a version
	 * written for it would say every path's owner lost its name. */
	if (was && !was->step && !user_known && was->uid == e.uid)
		memcpy(e.user, was->user, sizeof(e.user));
	if (was && !was->step && !group_known && was->gid == e.gid)
		memcpy(e.group, was->group, sizeof(e.group));
	if (!put_entry(s, &e, was))
		goto done;
	if (slot && !slot->read && e.type == FZN_FILE_CATALOG_REGULAR && e.content != FZN_FILE_CATALOG_CONTENT_UNREAD) {
		if (!(slot->read = calloc(1, sizeof(*slot->read))) || !fzn_file_catalog_entry_copy(slot->read, &e)) {
			free(slot->read);
			slot->read = NULL;
			s->failed = 1;
			goto done;
		}
	}
	if (nerr)
		note_unread(s, s->path, len, FZN_FILE_CATALOG_STEP_NAMES, nerr);
	if (xerr)
		note_unread(s, s->path, len, FZN_FILE_CATALOG_STEP_XATTRS, xerr);
	if (ferr)
		note_unread(s, s->path, len, FZN_FILE_CATALOG_STEP_FLAGS, ferr);
	if (changed_while_read)
		note_unread(s, s->path, len, FZN_FILE_CATALOG_STEP_CHANGED, 0);
	else if (cerr)
		note_unread(s, s->path, len, FZN_FILE_CATALOG_STEP_CONTENT, cerr);
	if (e.mount)
		CATALOG_LOG(s->store->log, "file_catalog/scan", FLOG_INFO,
		            "\"%s\" is another filesystem's; kept as a mount point, not entered", s->path);
	s->recurse = 1;
	for (size_t i = 0; i < n_names && !s->failed; i++) {
		size_t nl = strlen(names[i]), child = len + (len ? 1u : 0u) + nl;

		if (child > FZN_FILE_CATALOG_PATH_MAX) {
			note_unread(s, s->path, len, FZN_FILE_CATALOG_STEP_NAMES, ENAMETOOLONG);
			continue;
		}
		if (len)
			s->path[len] = '/';
		memcpy(s->path + len + (len ? 1u : 0u), names[i], nl + 1u);
		visit(s, fd, names[i], child);
		s->path[len] = '\0';
	}
	s->recurse = was_recursing;
done:
	for (size_t i = 0; i < n_names; i++)
		free(names[i]);
	free(names);
	if (fd >= 0)
		(void)close(fd);
	e.path = NULL;
	fzn_file_catalog_entry_free(&e);
}

static uint64_t now_us(void)
{
	struct timespec ts;

	(void)clock_gettime(CLOCK_REALTIME, &ts);
	return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

/* ===================================================== the journal's way */

static size_t inode_slot(uint64_t device, uint64_t inode, size_t cap)
{
	return (size_t)((inode * 0x9e3779b97f4a7c15ull) ^ (device * 0xc2b2ae3d27d4eb4full)) & (cap - 1u);
}

/* AN INODE OF MORE THAN ONE NAME whose names a mark touched: every other
 * name of it is read again too, as a link made or taken away under one
 * name moves the others' link count and group and tells no watch of
 * theirs. */
static int touch(scan_t *s, uint64_t device, uint64_t inode)
{
	size_t at;

	if ((s->touched_n + 1u) * 2u >= s->touched_cap) {
		size_t cap = s->touched_cap ? s->touched_cap * 2u : 256u;
		uint64_t *t = calloc(cap * 2u, sizeof(*t));

		if (!t)
			return 0;
		for (size_t i = 0; i < s->touched_cap; i++)
			if (s->touched[2u * i] || s->touched[2u * i + 1u]) {
				size_t j = inode_slot(s->touched[2u * i], s->touched[2u * i + 1u], cap);

				while (t[2u * j] || t[2u * j + 1u])
					j = (j + 1u) & (cap - 1u);
				t[2u * j] = s->touched[2u * i];
				t[2u * j + 1u] = s->touched[2u * i + 1u];
			}
		free(s->touched);
		s->touched = t;
		s->touched_cap = cap;
	}
	at = inode_slot(device, inode, s->touched_cap);
	while (s->touched[2u * at] || s->touched[2u * at + 1u]) {
		if (s->touched[2u * at] == device && s->touched[2u * at + 1u] == inode)
			return 1;
		at = (at + 1u) & (s->touched_cap - 1u);
	}
	s->touched[2u * at] = device;
	s->touched[2u * at + 1u] = inode;
	s->touched_n++;
	return 1;
}

static int touched(const scan_t *s, uint64_t device, uint64_t inode)
{
	size_t at;

	if (!s->touched_n)
		return 0;
	at = inode_slot(device, inode, s->touched_cap);
	while (s->touched[2u * at] || s->touched[2u * at + 1u]) {
		if (s->touched[2u * at] == device && s->touched[2u * at + 1u] == inode)
			return 1;
		at = (at + 1u) & (s->touched_cap - 1u);
	}
	return 0;
}

/* THE DIRECTORY HOLDING `path`, opened beneath the root without following
 * a symlink, as the walk would reach it; -1 where the walk could not. */
static int open_parent(scan_t *s, const char *path, size_t len, const char **name)
{
	struct open_how how;
	char *dir;
	size_t cut = len;
	struct stat st;
	int fd;

	while (cut > 0 && path[cut - 1u] != '/')
		cut--;
	*name = path + cut;
	if (cut == 0)
		return dup(s->root_fd);
	if (!(dir = malloc(cut)))
		return -1;
	memcpy(dir, path, cut - 1u);
	dir[cut - 1u] = '\0';
	memset(&how, 0, sizeof(how));
	how.flags = O_PATH | O_DIRECTORY | O_CLOEXEC;
	how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
	fd = (int)syscall(SYS_openat2, s->root_fd, dir, &how, sizeof(how));
	free(dir);
	if (fd >= 0 && (fstat(fd, &st) != 0 || (uint64_t)st.st_dev != s->root_device)) {
		/* Another filesystem's: the walk records its mount point and does
		 * not enter it. */
		(void)close(fd);
		errno = EXDEV;
		return -1;
	}
	return fd;
}

/* AN INODE'S BITS in the filter of names copied: four of `bits`. */
static size_t copied_bit(uint64_t device, uint64_t inode, unsigned k, size_t bits)
{
	uint64_t h = (inode * 0x9e3779b97f4a7c15ull) ^ (device * 0xc2b2ae3d27d4eb4full);

	h ^= h >> 31;
	h *= 0xbf58476d1ce4e5b9ull;
	h ^= h >> 29;
	return (size_t)((h >> 32) + k * ((h & 0xffffffffull) | 1u)) & (bits - 1u);
}

/* A NAME COPIED from the last version without being read: its inode put in
 * the filter. 1, or 0 out of memory. */
static int copied_put(scan_t *s, uint64_t device, uint64_t inode)
{
	if (!s->copied) {
		uint64_t read = 0;
		size_t bits = 1u << 16;

		/* ABOUT SIXTEEN BITS A PATH: a version's file holds a hundred bytes
		 * or more of each. */
		(void)fzn_file_catalog_version_size(s->store, s->store->latest, NULL, &read, NULL);
		while (bits < read / 16u && bits < ((size_t)1u << 30))
			bits <<= 1;
		if (!(s->copied = calloc(bits / 64u, sizeof(*s->copied))))
			return 0;
		s->copied_bits = bits;
	}
	for (unsigned k = 0; k < 4u; k++) {
		const size_t at = copied_bit(device, inode, k, s->copied_bits);

		s->copied[at / 64u] |= (uint64_t)1u << (at % 64u);
	}
	s->copies++;
	return 1;
}

static int copied_maybe(const scan_t *s, uint64_t device, uint64_t inode)
{
	if (!s->copied)
		return 0;
	for (unsigned k = 0; k < 4u; k++) {
		const size_t at = copied_bit(device, inode, k, s->copied_bits);

		if (!(s->copied[at / 64u] & ((uint64_t)1u << (at % 64u))))
			return 0;
	}
	return 1;
}

/* AN INODE TOUCHED AFTER A NAME OF IT WAS COPIED: the copy kept the link
 * count and group the last version had, which the touch says moved. */
static int touched_late(const scan_t *s)
{
	for (size_t i = 0; i < s->touched_cap; i++)
		if ((s->touched[2u * i] || s->touched[2u * i + 1u])
		    && copied_maybe(s, s->touched[2u * i], s->touched[2u * i + 1u]))
			return 1;
	return 0;
}

/* ONE PATH READ AGAIN, as the walk would read it, its items written beside
 * the last version's: 1 with `*tree` saying whether everything the last
 * version had under the path is the reading's to say, or 0 where the path
 * is as the last version has it and nothing was written. `given` is the
 * last version's entry of the path where the cursor has gone past it. */
static int read_mark(scan_t *s, const char *path, size_t path_len, int depth, const fzn_file_catalog_entry_t *given,
                     int *tree)
{
	const char *name;
	struct statx sx;
	int pfd;

	*tree = depth == FZN_FILE_CATALOG_MARK_TREE;
	if ((pfd = open_parent(s, path, path_len, &name)) < 0) {
		if (errno == EXDEV)
			return 0;
		/* NOT THERE FOR THE WALK -- gone, or under what is now a symlink
		 * or no directory: nothing at or under it. */
		*tree = 1;
		return 1;
	}
	if (statx(pfd, path_len ? name : "", (path_len ? 0 : AT_EMPTY_PATH) | AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT,
	          STATX_BASIC_STATS | STATX_BTIME, &sx)
	    != 0) {
		if (errno == ENOENT || errno == ENOTDIR) {
			(void)close(pfd);
			s->result->visited++;
			*tree = 1;
			return 1;
		}
		depth = FZN_FILE_CATALOG_MARK_CHANGED; /* the visit says what refused */
	}
	memcpy(s->path, path, path_len);
	s->path[path_len] = '\0';
	s->given = given;
	s->given_used = 0;
	if (depth == FZN_FILE_CATALOG_MARK_OPENED) {
		/* The cursor is at the path or past it: nothing goes by here. */
		const fzn_file_catalog_entry_t *was = given ? given : prev_at(s, s->path, path_len, 0);

		s->result->visited++;
		/* ONLY OPENED, AND NOTHING MOVED: the ctime moves with every change
		 * to the inode, so the entry is the last version's -- copied as any
		 * unmarked one, its access time as last read: a walk after a walk
		 * opened every file, and the scan after it holds nothing for that. */
		if (was && !was->step && was->inode == sx.stx_ino
		    && was->device == makedev(sx.stx_dev_major, sx.stx_dev_minor) && was->size == sx.stx_size
		    && was->ctime.s == sx.stx_ctime.tv_sec && was->ctime.ns == sx.stx_ctime.tv_nsec
		    && was->mtime.s == sx.stx_mtime.tv_sec && was->mtime.ns == sx.stx_mtime.tv_nsec
		    && was->type == type_of(sx.stx_mode) && was->nlink == sx.stx_nlink) {
			(void)close(pfd);
			s->given = NULL;
			return 0;
		}
		depth = FZN_FILE_CATALOG_MARK_CHANGED;
	}
	s->marking = 1;
	s->recurse = depth == FZN_FILE_CATALOG_MARK_TREE;
	s->recursed = 0;
	s->first_set = 0;
	visit(s, pfd, path_len ? name : NULL, path_len);
	if (s->recursed)
		*tree = 1;
	/* What is now no directory had nothing under it. */
	if (!*tree && (!s->first_set || !s->first_dir))
		*tree = 1;
	s->marking = 0;
	s->recurse = 0;
	(void)close(pfd);
	return 1;
}

/* A PATH MARKED, read again where the walk would find it moved: `depth`
 * the mark's, `given` the last version's entry of it where the cursor is
 * past it. What the last version had there (and under it, for a tree)
 * that the reading did not find is gone. 1 with `*tree`, or 0 where the
 * path was not read and is the last version's. */
static int mark_region(scan_t *s, const char *path, size_t path_len, int depth, const fzn_file_catalog_entry_t *given,
                       int *tree)
{
	int read;

	s->mark = path;
	s->mark_len = path_len;
	/* THE LAST VERSION'S INODES of several names at a mark that is more
	 * than an open, and under a tree's: their other names are read again. */
	s->old_touch = depth == FZN_FILE_CATALOG_MARK_TREE ? 2 : depth == FZN_FILE_CATALOG_MARK_CHANGED ? 1 : 0;
	if (given)
		touch_old(s, given);
	read = read_mark(s, path, path_len, depth, given, tree);
	if (read) {
		if (given && !s->given_used)
			prev_gone(s, given);
		while (!s->failed && s->prev_item
		       && (*tree ? under(s->prev_item->path, s->prev_item->path_len, path, path_len)
		                 : s->prev_item->path_len == path_len && memcmp(s->prev_item->path, path, path_len) == 0)) {
			prev_gone(s, s->prev_item);
			prev_next(s);
		}
	}
	s->given = NULL;
	s->old_touch = 0;
	s->mark = NULL;
	return read;
}

/* AN ENTRY OF THE LAST VERSION, not marked, written as it was -- or, where
 * a name of its inode was marked, read again. `x` is held apart from the
 * cursor. */
static void copy_entry(scan_t *s, const fzn_file_catalog_entry_t *x)
{
	fzn_file_catalog_entry_t e;
	char user[256], group[256];

	if (!going_on(s))
		return;
	if (x->type != FZN_FILE_CATALOG_DIRECTORY && touched(s, x->device, x->inode)) {
		int tree;

		s->reading_again = 1;
		CATALOG_LOG(s->store->log, "file_catalog/scan", FLOG_DEBUG,
		            "\"%s\" read again: another name of its inode was marked", x->path);
		/* Beyond the filesystem now, it is not entered, as the walk. */
		if (!mark_region(s, x->path, x->path_len, FZN_FILE_CATALOG_MARK_CHANGED, x, &tree))
			prev_gone(s, x);
		s->reading_again = 0;
		return;
	}
	e = *x;
	/* THE NAMES AS THEY ARE NOW, as a walk looks them up; where a lookup
	 * fails, the last version's. */
	if (name_of(s, 0, e.uid, user))
		memcpy(e.user, user, sizeof(user));
	if (name_of(s, 1, e.gid, group))
		memcpy(e.group, group, sizeof(group));
	if (e.type != FZN_FILE_CATALOG_DIRECTORY && !copied_put(s, e.device, e.inode)) {
		s->failed = 1;
		return;
	}
	if (e.type != FZN_FILE_CATALOG_DIRECTORY && e.nlink > 1u) {
		link_slot_t *slot = link_group_of(s, e.device, e.inode);

		if (!slot) {
			s->failed = 1;
			return;
		}
		e.link_group = slot->group;
	} else {
		e.link_group = 0;
	}
	s->given = x;
	(void)put_entry(s, &e, x);
	s->given = NULL;
}

/* AN ENTRY HELD apart from the cursor, its arrays its own. 1, or 0. */
static int hold(fzn_file_catalog_entry_t *held, const fzn_file_catalog_entry_t *x)
{
	fzn_file_catalog_entry_free(held);
	return fzn_file_catalog_entry_copy(held, x);
}

/* THE PATHS EVERY MARK OF MORE THAN AN OPEN NAMES, as they are now: an
 * inode of several names there is touched before any other name of it is
 * met, so a name added, or bytes written under another, reads the names
 * the walk meets first again without the version being written twice. */
static int touch_marked(scan_t *s, const fzn_file_catalog_mark_t *marks, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		struct statx sx;

		if (marks[i].depth == FZN_FILE_CATALOG_MARK_OPENED || !marks[i].path_len)
			continue;
		if (statx(s->root_fd, marks[i].path, AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT, STATX_TYPE | STATX_NLINK | STATX_INO,
		          &sx)
		            == 0
		    && !S_ISDIR(sx.stx_mode) && sx.stx_nlink > 1u
		    && !touch(s, makedev(sx.stx_dev_major, sx.stx_dev_minor), sx.stx_ino))
			return 0;
	}
	return 1;
}

/* THE NEW VERSION BY THE JOURNAL, the last one read once beside it (sec
 * 2103): its items in the walk's order, each copied where no mark is, and
 * each mark read again where it falls -- as a walk would read the path,
 * set beside the last version's items there by the same cursor a walk
 * uses. 1 when written, 0 where the scan failed, -1 where an inode was
 * touched after a name of it was copied, so the version must be written
 * again, -2 where the last version would not read to its end. */
static int journal_scan(scan_t *s, const fzn_file_catalog_mark_t *marks, size_t n)
{
	fzn_file_catalog_entry_t held;
	char *tree_path = NULL;
	size_t mi = 0, tree_len = 0;
	int tree, have_tree = 0, rc = 1;

	memset(&held, 0, sizeof(held));
	if (!touch_marked(s, marks, n) || !(tree_path = malloc(FZN_FILE_CATALOG_PATH_MAX + 1u))) {
		free(tree_path);
		return 0;
	}
	while (!s->failed) {
		const fzn_file_catalog_entry_t *x = s->prev_item;

		/* Inside a region read whole already: a directory found other than
		 * it was, or gone. */
		while (mi < n && have_tree && under(marks[mi].path, marks[mi].path_len, tree_path, tree_len))
			mi++;
		if (mi < n && (!x || fzn_file_catalog_path_cmp(marks[mi].path, marks[mi].path_len, x->path, x->path_len) <= 0)) {
			const fzn_file_catalog_mark_t *m = &marks[mi++];

			if (mark_region(s, m->path, m->path_len, m->depth, NULL, &tree) && tree) {
				memcpy(tree_path, m->path, m->path_len + 1u);
				tree_len = m->path_len;
				have_tree = 1;
			}
			continue;
		}
		if (!x)
			break;
		if (x->step) {
			/* NOT READ LAST TIME, and no entry of it then: read again, as a
			 * walk would. */
			if (!hold(&held, x)) {
				s->failed = 1;
				break;
			}
			CATALOG_LOG(s->store->log, "file_catalog/scan", FLOG_DEBUG,
			            "\"%s\" was not read whole at the version %llu: read again", held.path,
			            (unsigned long long)s->store->latest);
			if (mark_region(s, held.path, held.path_len,
			                held.step == FZN_FILE_CATALOG_STEP_NAMES ? FZN_FILE_CATALOG_MARK_TREE
			                                                         : FZN_FILE_CATALOG_MARK_CHANGED,
			                NULL, &tree)) {
				if (tree) {
					memcpy(tree_path, held.path, held.path_len + 1u);
					tree_len = held.path_len;
					have_tree = 1;
				}
			} else if (s->prev_item && s->prev_item->step && s->prev_item->path_len == held.path_len
			           && memcmp(s->prev_item->path, held.path, held.path_len) == 0) {
				/* Beyond the filesystem now: the note goes, as the walk's. */
				prev_gone(s, s->prev_item);
				prev_next(s);
			}
			continue;
		}
		/* AN ENTRY, held while the cursor looks past it for notes of what
		 * was not read of it last time. */
		if (!hold(&held, x)) {
			s->failed = 1;
			break;
		}
		prev_next(s);
		if (s->prev_item && s->prev_item->step && s->prev_item->path_len == held.path_len
		    && memcmp(s->prev_item->path, held.path, held.path_len) == 0) {
			CATALOG_LOG(s->store->log, "file_catalog/scan", FLOG_DEBUG,
			            "\"%s\" was not read whole at the version %llu: read again", held.path,
			            (unsigned long long)s->store->latest);
			if (mark_region(s, held.path, held.path_len,
			                s->prev_item->step == FZN_FILE_CATALOG_STEP_NAMES ? FZN_FILE_CATALOG_MARK_TREE
			                                                                  : FZN_FILE_CATALOG_MARK_CHANGED,
			                &held, &tree)) {
				if (tree) {
					memcpy(tree_path, held.path, held.path_len + 1u);
					tree_len = held.path_len;
					have_tree = 1;
				}
				continue;
			}
		}
		copy_entry(s, &held);
	}
	fzn_file_catalog_entry_free(&held);
	free(tree_path);
	if (s->failed)
		return 0;
	/* WHAT THE LAST VERSION HAD past where it would read is unknown here,
	 * where a walk would find it. */
	if (s->prev_damaged)
		return -2;
	if (touched_late(s)) {
		CATALOG_LOG(s->store->log, "file_catalog/scan", FLOG_INFO,
		            "an inode was touched after a name of it was copied from the version %llu (%llu names copied, "
		            "%zu inodes touched): written again, the version read again",
		            (unsigned long long)s->store->latest, (unsigned long long)s->copies, s->touched_n);
		rc = -1;
	}
	return rc;
}
static void reset_links(scan_t *s)
{
	for (size_t i = 0; i < s->cap_links; i++)
		if (s->links[i].read) {
			fzn_file_catalog_entry_free(s->links[i].read);
			free(s->links[i].read);
		}
	free(s->links);
	s->links = NULL;
	s->n_links = s->cap_links = 0;
	s->next_group = 0;
}

/* THE PREVIOUS VERSION'S CURSOR at its start again. */
static int rewind_prev(scan_t *s)
{
	fzn_file_catalog_reader_close(&s->prev);
	s->have_prev = 0;
	if (fzn_file_catalog_reader_open(s->store, s->store->latest, &s->prev) != FZN_FILE_CATALOG_OK)
		return 0;
	s->reads++;
	s->have_prev = 1;
	s->prev_item = &s->prev.item;
	prev_next(s);
	return 1;
}

/* ============================================================ the scan */

fzn_file_catalog_err_t fzn_file_catalog_scan_stepped(fzn_file_catalog_store_t *store, const char *root, int digest_only,
                                                     int walk, fzn_file_catalog_unread_fn unread,
                                                     fzn_file_catalog_scan_step_fn step, void *ctx,
                                                     fzn_file_catalog_scan_result_t *result)
{
	char lock_path[FZN_FILE_CATALOG_DIR_MAX + 32u];
	fzn_file_catalog_err_t err = FZN_FILE_CATALOG_OK;
	fzn_file_catalog_journal_t j;
	fzn_file_catalog_mark_t *marks = NULL;
	size_t n_marks = 0;
	scan_t *s;
	struct stat st;
	int root_fd, lock_fd, have_journal = 0, journaled = 0;
	fzn_file_catalog_scan_result_t begun;

	if (!store || !root || root[0] != '/' || !result || strlen(root) > 4096u)
		return FZN_FILE_CATALOG_ERR_MALFORMED;
	memset(result, 0, sizeof(*result));
	memset(&j, 0, sizeof(j));
	j.fd = -1;
	if (!(s = calloc(1, sizeof(*s))))
		return FZN_FILE_CATALOG_ERR_MEMORY;
	s->store = store;
	s->digest_only = digest_only;
	s->unread = unread;
	s->step = step;
	s->ctx = ctx;
	s->result = result;
	s->w.fd = -1;
	s->prev.fd = -1;
	s->root_fd = -1;
	if (!fzn_file_catalog_store_path(store, lock_path, sizeof(lock_path), "lock")
	    || !fzn_file_catalog_store_path(store, s->piece_path, sizeof(s->piece_path), ".piece")) {
		free(s);
		return FZN_FILE_CATALOG_ERR_MALFORMED;
	}
	/* ONE SCAN AT A TIME: a second would write the same working file. */
	if ((lock_fd = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600)) < 0
	    || flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
		int busy = lock_fd >= 0 && errno == EWOULDBLOCK;

		if (busy)
			CATALOG_LOG(store->log, "file_catalog/scan", FLOG_WARN,
			            "could not hold the store %s for a scan: another scan holds it", store->dir);
		else
			CATALOG_LOG(store->log, "file_catalog/scan", FLOG_ERR, "could not hold the store %s for a scan: %s",
			            store->dir, strerror(errno));
		if (lock_fd >= 0)
			(void)close(lock_fd);
		free(s);
		return busy ? FZN_FILE_CATALOG_ERR_BUSY : FZN_FILE_CATALOG_ERR_STORE;
	}
	/* THE NEWEST VERSION UNDER THE LOCK: a scan that ended since the store was opened had this one
	 * read all of the tree and then lose it, its number being taken. */
	fzn_file_catalog_store_look(store);
	if ((root_fd = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)) < 0 || fstat(root_fd, &st) != 0) {
		/* errno KEPT BEFORE THE LOG, which may change it, sec 2065. */
		const int why = errno;

		CATALOG_LOG(store->log, "file_catalog/scan", FLOG_ERR, "could not open the root %s: %s", root,
		            strerror(why));
		err = why == ENOENT || why == ENOTDIR || why == ELOOP ? FZN_FILE_CATALOG_ERR_MALFORMED
		                                                      : FZN_FILE_CATALOG_ERR_STORE;
		goto out;
	}
	s->root_fd = root_fd;
	s->root_device = (uint64_t)st.st_dev;
	find_own(s, root);
	if (store->latest) {
		fzn_file_catalog_err_t perr = fzn_file_catalog_reader_open(store, store->latest, &s->prev);

		if (perr == FZN_FILE_CATALOG_OK) {
			if (strcmp(s->prev.root, root) != 0) {
				CATALOG_LOG(store->log, "file_catalog/scan", FLOG_ERR,
				            "refused to scan %s into the store %s, which keeps %s", root, store->dir,
				            s->prev.root);
				/* Closed here: a delta's reading has no descriptor of its own
				 * for the end to see. */
				fzn_file_catalog_reader_close(&s->prev);
				err = FZN_FILE_CATALOG_ERR_ROOT;
				goto out;
			}
			s->have_prev = 1;
			s->reads++;
			s->prev_item = &s->prev.item;
			prev_next(s);
		} else {
			CATALOG_LOG(store->log, "file_catalog/scan", FLOG_WARN,
			            "the version %llu could not be opened (%s); this scan reads every file",
			            (unsigned long long)store->latest, fzn_file_catalog_err_str(perr));
		}
	}
	if (!(s->io = malloc(IO_CAP)) || !(s->path = malloc(FZN_FILE_CATALOG_PATH_MAX + 1u))) {
		err = FZN_FILE_CATALOG_ERR_MEMORY;
		goto out;
	}
	s->path[0] = '\0';
	/* THE WATCHER ASKED FIRST, walk or not: what it heard from here on is
	 * the next scan's, so its answer is this scan's cut. */
	result->walk_why = walk ? FZN_FILE_CATALOG_WALK_ASKED : FZN_FILE_CATALOG_WALK_NO_VERSION;
	if (fzn_file_catalog_journal_ask(store, &j, &result->walk_why)) {
		if (strcmp(j.root, root) != 0 || j.device != (uint64_t)st.st_dev || j.inode != (uint64_t)st.st_ino) {
			CATALOG_LOG(store->log, "file_catalog/scan", FLOG_WARN,
			            "the store's watcher watches %s, not the %s scanned; it leaves no cut", j.root, root);
			result->walk_why = FZN_FILE_CATALOG_WALK_OTHER_ROOT;
		} else {
			have_journal = 1;
			if (walk)
				result->walk_why = FZN_FILE_CATALOG_WALK_ASKED;
			else if (!s->have_prev)
				result->walk_why = FZN_FILE_CATALOG_WALK_NO_VERSION;
			else if (fzn_file_catalog_journal_marks(store, &j, &marks, &n_marks, &result->walk_why, &result->lost))
				journaled = 1;
		}
	} else if (walk) {
		result->walk_why = FZN_FILE_CATALOG_WALK_ASKED;
	} else if (!s->have_prev) {
		result->walk_why = FZN_FILE_CATALOG_WALK_NO_VERSION;
	}
	if (journaled)
		result->marks = n_marks;
	/* A DELTA on the newest version where the store's setting allows one
	 * (sec 2083); whole where there is none to read against. */
	if (!fzn_file_catalog_writer_open_after(&s->w, store, store->latest + 1u, now_us(), s->root_device, root,
	                                        s->have_prev ? store->latest : 0u)) {
		err = FZN_FILE_CATALOG_ERR_STORE;
		goto out;
	}
	s->writing = 1;
	result->delta = s->w.delta;
	begun = *result;
	if (journaled) {
		CATALOG_LOG(store->log, "file_catalog/scan", FLOG_INFO,
		            "scanning %s into %s after the version %llu by its journal: %zu marks%s", root, store->dir,
		            (unsigned long long)store->latest, n_marks, digest_only ? ", digests only" : "");
		for (int round = 0;; round++) {
			const int rc = journal_scan(s, marks, n_marks);

			if (rc == 1)
				break;
			fzn_file_catalog_writer_abandon(&s->w);
			s->writing = 0;
			if (rc == 0) {
				err = FZN_FILE_CATALOG_ERR_STORE;
				goto out;
			}
			/* The last version damaged: walked below. */
			if (rc == -2)
				break;
			/* WRITTEN AGAIN, read again from its start, the touches kept: a
			 * name of a touched inode is read again wherever it falls. */
			*result = begun;
			reset_links(s);
			free(s->copied);
			s->copied = NULL;
			s->copied_bits = 0;
			s->copies = 0;
			if (!rewind_prev(s)) {
				err = FZN_FILE_CATALOG_ERR_DAMAGED;
				goto out;
			}
			if (!fzn_file_catalog_writer_open_after(&s->w, store, store->latest + 1u, now_us(), s->root_device,
			                                        root, store->latest)) {
				err = FZN_FILE_CATALOG_ERR_STORE;
				goto out;
			}
			s->writing = 1;
			if (round == 1) {
				/* Touched late again: the tree's links moved while it was
				 * read. */
				journaled = 0;
				result->walk_why = FZN_FILE_CATALOG_WALK_RELINKED;
				CATALOG_LOG(store->log, "file_catalog/scan", FLOG_INFO, "scanning %s into %s, after the version %llu%s: %s",
				            root, store->dir, (unsigned long long)store->latest, digest_only ? ", digests only" : "",
				            fzn_file_catalog_walk_why_str(result->walk_why, result->lost));
				visit(s, root_fd, NULL, 0);
				break;
			}
		}
	} else {
		CATALOG_LOG(store->log, "file_catalog/scan", FLOG_INFO, "scanning %s into %s, after the version %llu%s: %s",
		            root, store->dir, (unsigned long long)store->latest, digest_only ? ", digests only" : "",
		            fzn_file_catalog_walk_why_str(result->walk_why, result->lost));
		visit(s, root_fd, NULL, 0);
	}
	/* What the previous version had past the walk's last path is gone. */
	while (!s->failed && s->prev_item) {
		if (!fzn_file_catalog_writer_gone(&s->w, s->prev_item))
			s->failed = 1;
		result->removed++;
		result->changed++;
		prev_next(s);
	}
	/* THE LAST VERSION DAMAGED, sec 2440: nothing may stand on it. A delta on it
	 * could not be read, and one past its share is written out whole by reading
	 * it, which failed at every scan from then on: one bad byte ended the
	 * backups of a tree for good. Nor is what it says of a file believed, as
	 * only its end tells which byte is wrong. So the tree is walked as though
	 * there were no version before, into a whole one. */
	if (!s->failed && s->prev_damaged) {
		CATALOG_LOG(store->log, "file_catalog/scan", FLOG_WARN,
		            "the version %llu is damaged, so nothing is built on it: %s is read again into a whole version",
		            (unsigned long long)store->latest, root);
		if (s->writing)
			fzn_file_catalog_writer_abandon(&s->w);
		s->writing = 0;
		fzn_file_catalog_reader_close(&s->prev);
		s->have_prev = 0;
		*result = begun;
		reset_links(s);
		free(s->copied);
		s->copied = NULL;
		s->copied_bits = 0;
		s->copies = 0;
		journaled = 0;
		result->walk_why = FZN_FILE_CATALOG_WALK_DAMAGED;
		if (!fzn_file_catalog_writer_open_after(&s->w, store, store->latest + 1u, now_us(), s->root_device, root, 0u)) {
			err = FZN_FILE_CATALOG_ERR_STORE;
			goto out;
		}
		s->writing = 1;
		result->delta = s->w.delta;
		visit(s, root_fd, NULL, 0);
	}
	if (s->failed) {
		fzn_file_catalog_writer_abandon(&s->w);
		err = FZN_FILE_CATALOG_ERR_STORE;
		goto out;
	}
	/* EVERY PATH IS IN: what is left is the version written out, which is
	 * said and no longer stopped. */
	s->progress.finishing = 1;
	(void)going_on(s);
	if (store->latest && !result->changed) {
		fzn_file_catalog_writer_abandon(&s->w);
		CATALOG_LOG(store->log, "file_catalog/scan", FLOG_INFO,
		            "%s unchanged since the version %llu but for access times and facts; no version written",
		            root, (unsigned long long)store->latest);
	} else if (!fzn_file_catalog_writer_finish(&s->w, store, store->latest + 1u)) {
		err = FZN_FILE_CATALOG_ERR_STORE;
		goto out;
	} else {
		result->number = ++store->latest;
		(void)fzn_file_catalog_version_size(store, result->number, &result->bytes, NULL, &result->depth);
	}
	result->reads = (uint32_t)s->reads;
	CATALOG_LOG(store->log, "file_catalog/scan", FLOG_INFO,
	            "%s: %llu paths stat()ed of %llu, %s; the version before read %d time(s)", root,
	            (unsigned long long)result->visited, (unsigned long long)result->entries,
	            journaled ? "by the journal" : "walked whole", s->reads);
	if (have_journal)
		(void)fzn_file_catalog_journal_cut(store, &j);
	if (result->unread)
		err = FZN_FILE_CATALOG_ERR_INCOMPLETE;
out:
	/* STOPPED BY ITS CALLER, and not refused by the store: no version, and
	 * no cut, so what the journal marked is the next scan's to read. */
	if (s->stopped) {
		err = FZN_FILE_CATALOG_ERR_STOPPED;
		CATALOG_LOG(store->log, "file_catalog/scan", FLOG_NOTE,
		            "stopped as asked scanning %s into %s: %llu paths and %llu bytes read so far, no version written; "
		            "the newest is still %llu",
		            root, store->dir, (unsigned long long)result->entries, (unsigned long long)result->bytes_read,
		            (unsigned long long)store->latest);
	}
	fzn_file_catalog_journal_close(&j);
	fzn_file_catalog_marks_free(marks, n_marks);
	if (root_fd >= 0)
		(void)close(root_fd);
	if (s->have_prev || s->prev.fd >= 0)
		fzn_file_catalog_reader_close(&s->prev);
	if (s->w.fd >= 0)
		fzn_file_catalog_writer_abandon(&s->w);
	reset_links(s);
	free(s->touched);
	free(s->copied);
	free(s->io);
	free(s->path);
	free(s->own);
	free(s);
	(void)close(lock_fd);
	return err;
}

fzn_file_catalog_err_t fzn_file_catalog_scan(fzn_file_catalog_store_t *store, const char *root, int digest_only,
                                             fzn_file_catalog_unread_fn unread, void *ctx,
                                             fzn_file_catalog_scan_result_t *result)
{
	return fzn_file_catalog_scan_stepped(store, root, digest_only, 0, unread, NULL, ctx, result);
}

fzn_file_catalog_err_t fzn_file_catalog_scan_walk(fzn_file_catalog_store_t *store, const char *root, int digest_only,
                                                  fzn_file_catalog_unread_fn unread, void *ctx,
                                                  fzn_file_catalog_scan_result_t *result)
{
	return fzn_file_catalog_scan_stepped(store, root, digest_only, 1, unread, NULL, ctx, result);
}
