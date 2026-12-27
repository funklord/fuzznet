/* THE RESTORE: a version made again under an empty directory, every
 * attribute it records set and read back. See file_catalog.h and project.md
 * sec 2049.
 *
 * IN THREE READINGS OF THE VERSION: the first checks it whole, so nothing
 * is made from a damaged one; the second makes every path in the walk's
 * order and sets what does not stop the rest -- a file's bytes, owner,
 * mode, extended attributes and times; the third goes back over the
 * directories, and the files with inode flags, from the last to the first,
 * so a directory's own mode, times and flags are set once nothing more is
 * made in it and its children are done before it closes to them.
 *
 * NOTHING IS REFUSED IN SILENCE: whatever the system will not set -- an
 * owner, a device, a trusted.* attribute, the immutable flag, all without
 * privilege -- and whatever reads back otherwise than set is said, path
 * and attribute, and the restore ends INCOMPLETE. ctime, birth and the
 * inode are facts and nobody can set them; they are not said. Every path
 * is opened beneath the target, no symlink followed. */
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

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/openat2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/xattr.h>
#include <unistd.h>

#define IO_CAP (1024u * 1024u)

/* THE HARD LINKS' GROUPS MET, by number: a table hashed by it, never an array
 * indexed by it. The number is what the version says, and a pulled version says
 * what its source wrote: a group of 2^61 + k made an array of no bytes, written
 * at its place k, and one past 2^63 a loop with no end (sec 2132). */
struct group_row {
	uint64_t group; /* 0: an empty place, as no path of a group has it */
	char *path;     /* the path made first, where one was */
};

typedef struct group_map {
	struct group_row *rows;
	size_t cap, used;
} group_map_t;

typedef struct restore {
	fzn_file_catalog_store_t *store;
	int target;
	fzn_file_catalog_unset_fn unset;
	void *ctx;
	fzn_file_catalog_restore_result_t *result;
	group_map_t made; /* each group's path made first */
	uint64_t *later; /* offsets of entries the last reading finishes */
	size_t n_later, cap_later;
	uint8_t *io;
	char piece_path[FZN_FILE_CATALOG_DIR_MAX + 32u];
	int failed;
	/* ITS CALLER'S, sec 2114: told how far, and may stop it. */
	fzn_file_catalog_restore_step_fn step;
	fzn_file_catalog_restore_progress_t progress;
	int stopped;
	/* ONE PATH OF THE VERSION, sec 2134: `part` its name there, NULL for the
	 * whole; `as` the last part of the target where what is made is no
	 * directory, which goes by that name in the target's directory. */
	const char *part;
	size_t part_len;
	char *as;
} restore_t;

/* WHERE AN ITEM IS OF THE PART RESTORED: 0 in it, below 0 before it in the
 * walk's order, above 0 past it -- nothing after which is in it. */
static int beside_part(const restore_t *r, const fzn_file_catalog_entry_t *e)
{
	if (!r->part)
		return 0;
	if (e->path_len > r->part_len && e->path[r->part_len] == '/' && memcmp(e->path, r->part, r->part_len) == 0)
		return 0;
	return fzn_file_catalog_path_cmp(e->path, e->path_len, r->part, r->part_len);
}

/* AN ITEM AS IT IS MADE: the version's, its path from the target rather
 * than from the version's root. The reader's own is not touched, which a
 * delta's reading still compares by. */
static fzn_file_catalog_entry_t placed(const restore_t *r, const fzn_file_catalog_entry_t *e)
{
	fzn_file_catalog_entry_t x = *e;

	if (!r->part)
		return x;
	if (e->path_len > r->part_len) {
		x.path = e->path + r->part_len + 1u;
		x.path_len = e->path_len - r->part_len - 1u;
	} else if (r->as) {
		x.path = r->as;
		x.path_len = strlen(r->as);
	} else {
		x.path = e->path + e->path_len;
		x.path_len = 0;
	}
	return x;
}

/* HOW FAR, told to the caller that asked; whether it is to go on. */
static int going_on(restore_t *r)
{
	if (r->stopped)
		return 0;
	if (r->step && r->step(r->ctx, &r->progress) != 0)
		r->stopped = 1;
	return !r->stopped;
}

static void say(restore_t *r, const char *path, fzn_file_catalog_unset_t what, const char *detail, int error)
{
	r->result->unset++;
	CATALOG_LOG(r->store->log, "file_catalog/restore", FLOG_WARN, "could not set %d%s%s of \"%s\": %s",
	            (int)what, detail ? " " : "", detail ? detail : "", path,
	            error ? strerror(error) : "it read back otherwise");
	if (r->unset)
		r->unset(r->ctx, path, what, detail, error);
}

/* `rel` beneath the target, no symlink and no magic link followed, nothing
 * outside it reached. */
static int open_beneath(restore_t *r, const char *rel, uint64_t flags)
{
	struct open_how how;

	memset(&how, 0, sizeof(how));
	how.flags = flags | O_CLOEXEC;
	how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV;
	return (int)syscall(SYS_openat2, r->target, rel[0] ? rel : ".", &how, sizeof(how));
}

/* The parent of `path` opened, `*name` its last part. */
static int open_parent(restore_t *r, char *path, const char **name)
{
	char *slash = strrchr(path, '/');
	int fd;

	if (!slash) {
		*name = path;
		return open_beneath(r, "", O_PATH | O_DIRECTORY);
	}
	*slash = '\0';
	fd = open_beneath(r, path, O_PATH | O_DIRECTORY);
	*slash = '/';
	*name = slash + 1;
	return fd;
}

/* ----------------------------------------------------------- attributes */

static int has_xattr(const fzn_file_catalog_entry_t *e, const char *name)
{
	for (size_t i = 0; i < e->n_xattrs; i++)
		if (strcmp(e->xattrs[i].name, name) == 0)
			return 1;
	return 0;
}

/* EVERY RECORDED EXTENDED ATTRIBUTE SET, and every other one there taken
 * away -- by `fd`, or by the path through the parent's descriptor. */
static void set_xattrs(restore_t *r, const fzn_file_catalog_entry_t *e, int fd, const char *proc)
{
	ssize_t n;
	char *names;

	for (size_t i = 0; i < e->n_xattrs; i++) {
		const fzn_file_catalog_xattr_t *x = &e->xattrs[i];
		int rc = fd >= 0 ? fsetxattr(fd, x->name, x->value, x->value_len, 0)
		                 : lsetxattr(proc, x->name, x->value, x->value_len, 0);

		if (rc != 0)
			say(r, e->path, FZN_FILE_CATALOG_UNSET_XATTR, x->name, errno);
	}
	n = fd >= 0 ? flistxattr(fd, NULL, 0) : llistxattr(proc, NULL, 0);
	if (n <= 0 || !(names = malloc((size_t)n)))
		return;
	n = fd >= 0 ? flistxattr(fd, names, (size_t)n) : llistxattr(proc, names, (size_t)n);
	for (ssize_t i = 0; n > 0 && i < n; i += (ssize_t)strlen(names + i) + 1)
		if (!has_xattr(e, names + i)
		    && (fd >= 0 ? fremovexattr(fd, names + i) : lremovexattr(proc, names + i)) != 0)
			say(r, e->path, FZN_FILE_CATALOG_UNSET_XATTR, names + i, errno);
	free(names);
}

static void set_owner_mode(restore_t *r, const fzn_file_catalog_entry_t *e, int fd, int pfd, const char *name)
{
	struct stat st;
	int symlink = e->type == FZN_FILE_CATALOG_SYMLINK;

	if ((fd >= 0 ? fchown(fd, e->uid, e->gid) : fchownat(pfd, name, e->uid, e->gid, AT_SYMLINK_NOFOLLOW)) != 0)
		say(r, e->path, FZN_FILE_CATALOG_UNSET_OWNER, NULL, errno);
	/* A symlink's mode is the system's, 0777 on Linux, and is not set. */
	if (symlink)
		return;
	if ((fd >= 0 ? fchmod(fd, e->mode) : fchmodat(pfd, name, e->mode, 0)) != 0) {
		say(r, e->path, FZN_FILE_CATALOG_UNSET_MODE, NULL, errno);
		return;
	}
	/* READ BACK: the kernel clears a set-group-id bit it will not grant,
	 * and says nothing. */
	if ((fd >= 0 ? fstat(fd, &st) : fstatat(pfd, name, &st, AT_SYMLINK_NOFOLLOW)) == 0
	    && (st.st_mode & 07777u) != e->mode)
		say(r, e->path, FZN_FILE_CATALOG_UNSET_MODE, NULL, 0);
}

static void set_times(restore_t *r, const fzn_file_catalog_entry_t *e, int fd, int pfd, const char *name)
{
	struct timespec t[2];

	t[0].tv_sec = (time_t)e->atime.s;
	t[0].tv_nsec = (long)e->atime.ns;
	t[1].tv_sec = (time_t)e->mtime.s;
	t[1].tv_nsec = (long)e->mtime.ns;
	if ((fd >= 0 ? futimens(fd, t) : utimensat(pfd, name, t, AT_SYMLINK_NOFOLLOW)) != 0)
		say(r, e->path, FZN_FILE_CATALOG_UNSET_TIMES, NULL, errno);
}

static void set_flags(restore_t *r, const fzn_file_catalog_entry_t *e, int fd)
{
	uint32_t want = e->flags & FZN_FILE_CATALOG_FLAGS_SETTABLE;
	int cur = 0, next;

	if (!e->flags_known)
		return;
	if (ioctl(fd, FS_IOC_GETFLAGS, &cur) != 0) {
		if (want)
			say(r, e->path, FZN_FILE_CATALOG_UNSET_FLAGS, NULL, errno);
		return;
	}
	next = (int)(((uint32_t)cur & ~FZN_FILE_CATALOG_FLAGS_SETTABLE) | want);
	if (next == cur)
		return;
	if (ioctl(fd, FS_IOC_SETFLAGS, &next) != 0) {
		say(r, e->path, FZN_FILE_CATALOG_UNSET_FLAGS, NULL, errno);
		return;
	}
	if (ioctl(fd, FS_IOC_GETFLAGS, &cur) == 0 && ((uint32_t)cur & FZN_FILE_CATALOG_FLAGS_SETTABLE) != want)
		say(r, e->path, FZN_FILE_CATALOG_UNSET_FLAGS, NULL, 0);
}

/* ---------------------------------------------------------------- bytes */

static int write_at(int fd, const uint8_t *p, size_t n, uint64_t at)
{
	while (n) {
		ssize_t k = pwrite(fd, p, n, (off_t)at);

		if (k < 0 && errno == EINTR)
			continue;
		if (k <= 0)
			return 0;
		p += k;
		n -= (size_t)k;
		at += (uint64_t)k;
	}
	return 1;
}

/* THE FILE'S BYTES from its pieces, each exported from the store, its
 * digest checked again, and laid into the data extents: 0, or the error. */
static int put_content(restore_t *r, const fzn_file_catalog_entry_t *e, int fd)
{
	fzn_file_catalog_extent_t whole = { 0, e->size };
	const fzn_file_catalog_extent_t *ext = e->sparse ? e->extents : &whole;
	size_t n_ext = e->sparse ? e->n_extents : 1u, x = 0;
	uint64_t in_ext = 0;

	if (e->content == FZN_FILE_CATALOG_CONTENT_NONE)
		return 0;
	if (e->content != FZN_FILE_CATALOG_CONTENT_PRESENT)
		return ENODATA;
	for (size_t i = 0; i < e->n_pieces; i++) {
		const fzn_file_catalog_piece_t *p = &e->pieces[i];
		fzn_node_file_ref_t ref;
		uint8_t digest[32], key[32];
		fzn_file_catalog_digest_t d;
		uint64_t left = p->length;
		int in, err = 0;

		if (!p->present)
			return ENODATA;
		memcpy(ref.root, p->root, 32u);
		memcpy(ref.key, p->key, 32u);
		ref.length = p->length;
		(void)unlink(r->piece_path);
		if (fzn_node_files_export(&r->store->files, &ref, r->piece_path) != FZN_NODE_FILES_OK) {
			CATALOG_LOG(r->store->log, "file_catalog/restore", FLOG_ERR,
			            "the store could not give a piece of \"%s\", %llu bytes", e->path,
			            (unsigned long long)p->length);
			return ENODATA;
		}
		if ((in = open(r->piece_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)) < 0 || !fzn_file_catalog_digest_begin(&d, r->store->hash)) {
			err = in < 0 ? errno : ENOMEM;
			if (in >= 0)
				(void)close(in);
			(void)unlink(r->piece_path);
			return err;
		}
		while (left && !err) {
			ssize_t got = read(in, r->io, left < IO_CAP ? (size_t)left : IO_CAP);
			size_t at = 0;

			if (got < 0 && errno == EINTR)
				continue;
			if (got <= 0) {
				err = got < 0 ? errno : EIO;
				break;
			}
			fzn_file_catalog_digest_push(&d, r->io, (size_t)got);
			left -= (uint64_t)got;
			while (at < (size_t)got && !err) {
				uint64_t room;
				size_t n;

				while (x < n_ext && in_ext == ext[x].length) {
					x++;
					in_ext = 0;
				}
				if (x == n_ext) {
					err = EIO; /* more bytes than extents: a damaged version */
					break;
				}
				room = ext[x].length - in_ext;
				n = (size_t)got - at < room ? (size_t)got - at : (size_t)room;
				if (!write_at(fd, r->io + at, n, ext[x].offset + in_ext))
					err = errno ? errno : EIO;
				at += n;
				in_ext += n;
			}
			r->progress.bytes += (uint64_t)got;
			/* STOPPED MID-FILE: its bytes so far stay, and it is said not written. */
			if (!err && !going_on(r))
				err = ECANCELED;
		}
		(void)close(in);
		(void)unlink(r->piece_path);
		if (err) {
			fzn_file_catalog_digest_drop(&d);
			return err;
		}
		if (!fzn_file_catalog_digest_end(&d, digest, key) || memcmp(digest, p->digest, 32u) != 0) {
			CATALOG_LOG(r->store->log, "file_catalog/restore", FLOG_ERR,
			            "a piece of \"%s\" from the store is not the bytes its digest names", e->path);
			return EBADMSG;
		}
	}
	return 0;
}

/* ---------------------------------------------------------------- making */

static int later(restore_t *r, uint64_t offset)
{
	if (r->n_later == r->cap_later) {
		size_t n = r->cap_later ? r->cap_later * 2u : 256u;
		uint64_t *grown = realloc(r->later, n * sizeof(*grown));

		if (!grown)
			return 0;
		r->later = grown;
		r->cap_later = n;
	}
	r->later[r->n_later++] = offset;
	return 1;
}

/* `group`'s place, or the empty one it would take. The table is never full. */
static size_t group_at(const struct group_row *rows, size_t cap, uint64_t group)
{
	uint64_t h = group;
	size_t at;

	h = (h ^ (h >> 30)) * 0xbf58476d1ce4e5b9ull;
	h = (h ^ (h >> 27)) * 0x94d049bb133111ebull;
	for (at = (size_t)(h ^ (h >> 31)) & (cap - 1u); rows[at].group && rows[at].group != group; at = (at + 1u) & (cap - 1u))
		;
	return at;
}

/* `group`'s row, made where there is none with `make`; NULL where there is
 * none, or no memory for one. */
static struct group_row *group_of(group_map_t *m, uint64_t group, int make)
{
	size_t at;

	if (!group || (!make && !m->cap))
		return NULL;
	if (make && (m->used + 1u) * 2u > m->cap) {
		const size_t cap = m->cap ? m->cap * 2u : 64u;
		struct group_row *grown = calloc(cap, sizeof(*grown));

		if (!grown)
			return NULL;
		for (size_t i = 0; i < m->cap; i++)
			if (m->rows[i].group)
				grown[group_at(grown, cap, m->rows[i].group)] = m->rows[i];
		free(m->rows);
		m->rows = grown;
		m->cap = cap;
	}
	at = group_at(m->rows, m->cap, group);
	if (!m->rows[at].group) {
		if (!make)
			return NULL;
		m->rows[at].group = group;
		m->used++;
	}
	return &m->rows[at];
}

static void group_free(group_map_t *m)
{
	for (size_t i = 0; i < m->cap; i++)
		free(m->rows[i].path);
	free(m->rows);
	memset(m, 0, sizeof(*m));
}

static int remember_made(restore_t *r, uint64_t group, const char *path)
{
	struct group_row *g = group_of(&r->made, group, 1);

	return g && (g->path || (g->path = strdup(path)) != NULL);
}

static void make_one(restore_t *r, fzn_file_catalog_entry_t *e, uint64_t offset)
{
	const char *name;
	const struct group_row *linked = e->type != FZN_FILE_CATALOG_DIRECTORY ? group_of(&r->made, e->link_group, 0) : NULL;
	char proc[64 + 256];
	int pfd, fd = -1, made = 0;
	mode_t kind = 0;

	r->result->entries++;
	if (e->path_len == 0) {
		if (e->type != FZN_FILE_CATALOG_DIRECTORY)
			say(r, "", FZN_FILE_CATALOG_UNSET_MAKE, NULL, ENOTDIR);
		else if (!later(r, offset))
			r->failed = 1;
		return;
	}
	if ((pfd = open_parent(r, e->path, &name)) < 0) {
		say(r, e->path, FZN_FILE_CATALOG_UNSET_MAKE, NULL, errno);
		return;
	}
	/* A SECOND NAME OF ONE INODE: linked to the first, whose attributes
	 * it shares. */
	if (linked && linked->path) {
		const char *first_name;
		char *first = linked->path;
		int ffd = open_parent(r, first, &first_name);

		if (ffd < 0 || linkat(ffd, first_name, pfd, name, 0) != 0)
			say(r, e->path, FZN_FILE_CATALOG_UNSET_LINK, first, errno);
		if (ffd >= 0)
			(void)close(ffd);
		(void)close(pfd);
		return;
	}
	switch (e->type) {
	case FZN_FILE_CATALOG_DIRECTORY:
		/* Its own mode, owner, attributes, times and flags at the end. */
		if (mkdirat(pfd, name, 0700) != 0)
			say(r, e->path, FZN_FILE_CATALOG_UNSET_MAKE, NULL, errno);
		else if (!later(r, offset))
			r->failed = 1;
		(void)close(pfd);
		return;
	case FZN_FILE_CATALOG_REGULAR: {
		int err;

		if ((fd = openat(pfd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600)) < 0) {
			say(r, e->path, FZN_FILE_CATALOG_UNSET_MAKE, NULL, errno);
			(void)close(pfd);
			return;
		}
		made = 1;
		if ((err = put_content(r, e, fd)) != 0)
			say(r, e->path, FZN_FILE_CATALOG_UNSET_CONTENT, NULL, err);
		else if (ftruncate(fd, (off_t)e->size) != 0)
			say(r, e->path, FZN_FILE_CATALOG_UNSET_CONTENT, NULL, errno);
		break;
	}
	case FZN_FILE_CATALOG_SYMLINK:
		if (symlinkat(e->target, pfd, name) != 0)
			say(r, e->path, FZN_FILE_CATALOG_UNSET_MAKE, NULL, errno);
		else
			made = 1;
		break;
	case FZN_FILE_CATALOG_CHAR_DEVICE: kind = S_IFCHR; goto node;
	case FZN_FILE_CATALOG_BLOCK_DEVICE: kind = S_IFBLK; goto node;
	case FZN_FILE_CATALOG_FIFO: kind = S_IFIFO; goto node;
	case FZN_FILE_CATALOG_SOCKET:
		kind = S_IFSOCK;
	node:
		if (mknodat(pfd, name, kind | 0600, makedev(e->rdev_major, e->rdev_minor)) != 0)
			say(r, e->path, FZN_FILE_CATALOG_UNSET_MAKE, NULL, errno);
		else
			made = 1;
		break;
	}
	if (made) {
		(void)snprintf(proc, sizeof(proc), "/proc/self/fd/%d/%s", pfd, name);
		set_owner_mode(r, e, fd, pfd, name);
		set_xattrs(r, e, fd, proc);
		set_times(r, e, fd, pfd, name);
		if (e->link_group && !remember_made(r, e->link_group, e->path))
			r->failed = 1;
		if (e->type == FZN_FILE_CATALOG_REGULAR && e->flags_known
		    && (e->flags & FZN_FILE_CATALOG_FLAGS_SETTABLE) && !later(r, offset))
			r->failed = 1;
	}
	if (fd >= 0)
		(void)close(fd);
	(void)close(pfd);
}

/* A DIRECTORY'S OWN ATTRIBUTES, or a file's inode flags, once all before
 * it in the walk -- and so everything in it -- is done. */
static void finish_one(restore_t *r, const fzn_file_catalog_entry_t *e)
{
	int fd;

	if (e->type == FZN_FILE_CATALOG_DIRECTORY) {
		if ((fd = open_beneath(r, e->path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)) < 0) {
			say(r, e->path, FZN_FILE_CATALOG_UNSET_MAKE, NULL, errno);
			return;
		}
		set_owner_mode(r, e, fd, -1, NULL);
		set_xattrs(r, e, fd, NULL);
		set_times(r, e, fd, -1, NULL);
	} else if ((fd = open_beneath(r, e->path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)) < 0) {
		say(r, e->path, FZN_FILE_CATALOG_UNSET_FLAGS, NULL, errno);
		return;
	}
	set_flags(r, e, fd);
	(void)close(fd);
}

/* WHETHER `group` IS MET FIRST, for the bytes a restore will write: 1 for
 * a path with no hard link or the first name of one, 0 for another name of
 * it, -1 out of memory. */
static int first_of_group(group_map_t *seen, uint64_t group)
{
	const size_t before = seen->used;

	if (!group)
		return 1;
	if (!group_of(seen, group, 1))
		return -1;
	return seen->used > before;
}

/* THE TARGET: an empty directory, or none, then made mode 0700. */
static int open_target(fzn_file_catalog_store_t *store, const char *target)
{
	DIR *d;
	struct dirent *de;
	int fd = open(target, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC), empty = 1;

	if (fd < 0 && errno == ENOENT) {
		if (mkdir(target, 0700) != 0)
			return -1;
		fd = open(target, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	}
	if (fd < 0)
		return -1;
	if (!(d = fdopendir(dup(fd)))) {
		(void)close(fd);
		return -1;
	}
	while ((de = readdir(d)) != NULL)
		if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0)
			empty = 0;
	closedir(d);
	if (!empty) {
		CATALOG_LOG(store->log, "file_catalog/restore", FLOG_ERR, "refused to restore into %s: it is not empty",
		            target);
		(void)close(fd);
		errno = ENOTEMPTY;
		return -1;
	}
	(void)store;
	return fd;
}

/* THE DIRECTORY OF `target`, for a path that is no directory, and the name
 * it is made by, in `*as`: refused, errno EEXIST, where anything goes by
 * that name already. */
static int open_place(fzn_file_catalog_store_t *store, const char *target, char **as)
{
	const char *slash = strrchr(target, '/'), *name = slash ? slash + 1 : target;
	char *dir = slash ? strndup(target, slash == target ? 1u : (size_t)(slash - target)) : strdup(".");
	struct stat st;
	int fd;

	if (!dir || !(*as = strdup(name))) {
		free(dir);
		errno = ENOMEM;
		return -1;
	}
	if (!name[0] || strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
		free(dir);
		errno = EEXIST;
		return -1;
	}
	fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	free(dir);
	if (fd < 0)
		return -1;
	if (fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
		CATALOG_LOG(store->log, "file_catalog/restore", FLOG_ERR, "refused to restore as %s: it is there already",
		            target);
		(void)close(fd);
		errno = EEXIST;
		return -1;
	}
	return fd;
}

fzn_file_catalog_err_t fzn_file_catalog_restore(fzn_file_catalog_store_t *store, uint64_t number,
                                                const char *target, fzn_file_catalog_unset_fn unset, void *ctx,
                                                fzn_file_catalog_restore_result_t *result)
{
	return fzn_file_catalog_restore_stepped(store, number, target, unset, NULL, ctx, result);
}

fzn_file_catalog_err_t fzn_file_catalog_restore_stepped(fzn_file_catalog_store_t *store, uint64_t number,
                                                        const char *target, fzn_file_catalog_unset_fn unset,
                                                        fzn_file_catalog_restore_step_fn step, void *ctx,
                                                        fzn_file_catalog_restore_result_t *result)
{
	return fzn_file_catalog_restore_part(store, number, "", target, unset, step, ctx, result);
}

fzn_file_catalog_err_t fzn_file_catalog_restore_part(fzn_file_catalog_store_t *store, uint64_t number,
                                                     const char *path, const char *target,
                                                     fzn_file_catalog_unset_fn unset,
                                                     fzn_file_catalog_restore_step_fn step, void *ctx,
                                                     fzn_file_catalog_restore_result_t *result)
{
	fzn_file_catalog_reader_t rd;
	fzn_file_catalog_entry_t *e;
	fzn_file_catalog_err_t err;
	restore_t r;
	group_map_t counted = { NULL, 0, 0 };
	int rc, dir = !path || !path[0], entry = 0;

	if (!store || !path || !target || !result || strlen(path) > FZN_FILE_CATALOG_PATH_MAX)
		return FZN_FILE_CATALOG_ERR_MALFORMED;
	memset(result, 0, sizeof(*result));
	memset(&r, 0, sizeof(r));
	r.store = store;
	r.unset = unset;
	r.ctx = ctx;
	r.result = result;
	r.step = step;
	r.progress.checking = 1;
	r.part = path[0] ? path : NULL;
	r.part_len = strlen(path);
	if (!fzn_file_catalog_store_path(store, r.piece_path, sizeof(r.piece_path), ".restore"))
		return FZN_FILE_CATALOG_ERR_MALFORMED;
	/* THE FIRST READING: whole, its end matching, before anything is made. */
	if ((err = fzn_file_catalog_reader_open(store, number, &rd)) != FZN_FILE_CATALOG_OK)
		return err;
	while ((rc = fzn_file_catalog_reader_next(&rd, &e)) == 1) {
		if (beside_part(&r, e) != 0) {
			if (!going_on(&r))
				break;
			continue;
		}
		/* THE WHOLE of a version is made in a directory, whatever it says its
		 * root is: one saying a file, from a damaged store or another
		 * host's, had the target's own directory opened and every path
		 * made there, beside the target. */
		if (r.part && !e->step && e->path_len == r.part_len) {
			entry = 1;
			dir = e->type == FZN_FILE_CATALOG_DIRECTORY;
		} else if (entry && !dir) {
			CATALOG_LOG(store->log, "file_catalog/restore", FLOG_ERR,
			            "nothing restored into %s: the version %llu has \"%s\" beneath \"%s\", which is no directory",
			            target, (unsigned long long)number, e->path, path);
			rc = FZN_FILE_CATALOG_ERR_DAMAGED;
			break;
		}
		r.progress.entries_total++;
		/* THE BYTES THE RESTORE WILL WRITE: its pieces', once an inode. */
		if (!e->step && e->type == FZN_FILE_CATALOG_REGULAR && e->content == FZN_FILE_CATALOG_CONTENT_PRESENT) {
			const int first = first_of_group(&counted, e->link_group);

			if (first < 0) {
				rc = FZN_FILE_CATALOG_ERR_MEMORY;
				break;
			}
			for (size_t i = 0; first && i < e->n_pieces; i++)
				r.progress.bytes_total += e->pieces[i].length;
		}
		if (!going_on(&r))
			break;
	}
	group_free(&counted);
	fzn_file_catalog_reader_close(&rd);
	if (rc < 0)
		return (fzn_file_catalog_err_t)rc;
	if (r.stopped) {
		CATALOG_LOG(store->log, "file_catalog/restore", FLOG_NOTE,
		            "stopped as asked before restoring the version %llu into %s: nothing was made",
		            (unsigned long long)number, target);
		return FZN_FILE_CATALOG_ERR_STOPPED;
	}
	r.progress.checking = 0;
	if (r.part && !r.progress.entries_total) {
		CATALOG_LOG(store->log, "file_catalog/restore", FLOG_ERR,
		            "nothing restored into %s: the version %llu has no \"%s\"", target, (unsigned long long)number, path);
		return FZN_FILE_CATALOG_ERR_NO_PATH;
	}
	if (r.part && !entry) {
		/* THE VERSION KNOWS OF IT ONLY THAT IT WAS NOT READ: nothing to make. */
		say(&r, "", FZN_FILE_CATALOG_UNSET_UNREAD, "path", 0);
		return FZN_FILE_CATALOG_ERR_INCOMPLETE;
	}
	if ((r.target = dir ? open_target(store, target) : open_place(store, target, &r.as)) < 0) {
		/* errno KEPT BEFORE THE LOG, which may change it, sec 2065. */
		const int why = errno;

		free(r.as);

		CATALOG_LOG(store->log, "file_catalog/restore", FLOG_ERR, "could not restore into %s: %s", target,
		            strerror(why));
		return why == ENOTEMPTY || why == ENOTDIR || why == EEXIST ? FZN_FILE_CATALOG_ERR_TARGET
		                                                            : FZN_FILE_CATALOG_ERR_STORE;
	}
	if (!(r.io = malloc(IO_CAP))) {
		(void)close(r.target);
		free(r.as);
		return FZN_FILE_CATALOG_ERR_MEMORY;
	}
	CATALOG_LOG(store->log, "file_catalog/restore", FLOG_INFO, "restoring \"%s\" of the version %llu of %s as %s", path,
	            (unsigned long long)number, store->dir, target);
	/* THE SECOND: every path made. */
	if ((err = fzn_file_catalog_reader_open(store, number, &rd)) == FZN_FILE_CATALOG_OK) {
		while (!r.failed && !r.stopped && (rc = fzn_file_catalog_reader_next(&rd, &e)) == 1) {
			const int beside = beside_part(&r, e);
			fzn_file_catalog_entry_t x;

			/* PAST THE PART, nothing more is in it: the walk's order. */
			if (beside > 0)
				break;
			if (beside < 0) {
				(void)going_on(&r);
				continue;
			}
			x = placed(&r, e);
			r.progress.entries++;
			if (x.step) {
				static const char *const steps[] = { "", "path", "names", "xattrs", "flags", "content", "changed" };

				say(&r, x.path, FZN_FILE_CATALOG_UNSET_UNREAD, steps[x.step], (int)x.error);
			} else {
				make_one(&r, &x, rd.item_at);
			}
			(void)going_on(&r);
		}
		/* THE THIRD: from the last to the first -- not after a stop, as
		 * what it sets is what closes a directory to its children. */
		for (size_t i = r.n_later; i-- > 0 && !r.failed && !r.stopped;) {
			if (fzn_file_catalog_reader_at(&rd, r.later[i], &e) != 1) {
				r.failed = 1;
				break;
			}
			{
				const fzn_file_catalog_entry_t x = placed(&r, e);

				finish_one(&r, &x);
			}
		}
		fzn_file_catalog_reader_close(&rd);
		if (rc < 0)
			err = (fzn_file_catalog_err_t)rc;
	}
	(void)unlink(r.piece_path);
	group_free(&r.made);
	free(r.later);
	free(r.io);
	free(r.as);
	(void)close(r.target);
	if (err == FZN_FILE_CATALOG_OK && r.failed)
		err = FZN_FILE_CATALOG_ERR_MEMORY;
	if (err == FZN_FILE_CATALOG_OK && r.stopped) {
		CATALOG_LOG(store->log, "file_catalog/restore", FLOG_NOTE,
		            "stopped as asked restoring the version %llu into %s: %llu of %llu paths made, left there",
		            (unsigned long long)number, target, (unsigned long long)r.progress.entries,
		            (unsigned long long)r.progress.entries_total);
		return FZN_FILE_CATALOG_ERR_STOPPED;
	}
	if (err == FZN_FILE_CATALOG_OK && result->unset)
		err = FZN_FILE_CATALOG_ERR_INCOMPLETE;
	if (err)
		CATALOG_LOG(store->log, "file_catalog/restore", FLOG_WARN,
		            "restored the version %llu into %s only in part (%s): %llu entries, %llu not set",
		            (unsigned long long)number, target, fzn_file_catalog_err_str(err),
		            (unsigned long long)result->entries, (unsigned long long)result->unset);
	else
		CATALOG_LOG(store->log, "file_catalog/restore", FLOG_INFO,
		            "restored the version %llu into %s: %llu entries, every attribute set",
		            (unsigned long long)number, target, (unsigned long long)result->entries);
	return err;
}
