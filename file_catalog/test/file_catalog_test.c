/* file_catalog_test -- the file catalog, project.md sec 2049: every
 * attribute through a version file and back, a tree with every kind of
 * path scanned, restored and scanned again to the same, a history of
 * versions queried, and the refusals. Over real files under a scratch
 * directory this test makes with mkdtemp and removes whole at its end,
 * failing when anything is left. What the filesystem or a test run without
 * root cannot make -- extended attributes, ACLs, inode flags, devices -- is
 * skipped with a word saying so, never passed in silence. */
#define _GNU_SOURCE

#include "../file_catalog.h"
#include "../journal.h"
#include "../version.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <linux/fs.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "../../session/aead_monocypher.h"
#include "../../session/hash_monocypher.h"
#include "../../session/random_system.h"

#ifdef FZN_FLOG_ON
#include "flog.h"
#endif

static int checks, failures;

#define CHECK(cond, what)                                                                     \
	do {                                                                                  \
		checks++;                                                                     \
		if (!(cond)) {                                                                \
			failures++;                                                           \
			fprintf(stderr, "  FAIL file_catalog_test.c:%d: %s\n", __LINE__, what); \
		}                                                                             \
	} while (0)

static char base[256];
static fzn_hash_ops_t hash;
static fzn_aead_ops_t aead;
static fzn_random_ops_t rng;
static int have_xattr, have_acl, have_flags, have_sparse;

static const char *at(const char *rel)
{
	static char p[16][512];
	static unsigned k;

	k = (k + 1u) % 16u;
	(void)snprintf(p[k], sizeof(p[k]), "%s/%s", base, rel);
	return p[k];
}

static void skip(const char *what)
{
	printf("  skip: %s\n", what);
}

/* ------------------------------------------------------------- the log */

#ifdef FZN_FLOG_ON
static struct {
	int calls;
	int store_err, store_warn_or_note, store_debug, scan_warn, scan_info, scan_debug, scan_trace, restore_warn,
	    restore_err;
} seen;

static int capture(flog_t *p, const flog_msg_t *m)
{
	(void)p;
	seen.calls++;
	/* A SINK MAY TOUCH errno, as one whose write failed does, sec 2065: the
	 * library may not read an errno a log call stood between. */
	errno = EIO;
	if (!m->subsystem)
		return 0;
	if (strcmp(m->subsystem, "file_catalog/store") == 0 && m->type == FLOG_ERR)
		seen.store_err++;
	if (strcmp(m->subsystem, "file_catalog/store") == 0 && (m->type == FLOG_NOTE || m->type == FLOG_WARN))
		seen.store_warn_or_note++;
	if (strcmp(m->subsystem, "file_catalog/scan") == 0 && m->type == FLOG_WARN)
		seen.scan_warn++;
	if (strcmp(m->subsystem, "file_catalog/scan") == 0 && m->type == FLOG_INFO)
		seen.scan_info++;
	if (strcmp(m->subsystem, "file_catalog/scan") == 0 && m->type == FLOG_DEBUG)
		seen.scan_debug++;
	if (strcmp(m->subsystem, "file_catalog/scan") == 0 && m->type == FLOG_DEEP_DEBUG)
		seen.scan_trace++;
	if (strcmp(m->subsystem, "file_catalog/store") == 0 && m->type == FLOG_DEBUG)
		seen.store_debug++;
	if (strcmp(m->subsystem, "file_catalog/restore") == 0 && m->type == FLOG_WARN)
		seen.restore_warn++;
	if (strcmp(m->subsystem, "file_catalog/restore") == 0 && m->type == FLOG_ERR)
		seen.restore_err++;
	return 0;
}

static flog_t the_log;
#define LOG_OF (&the_log)
#else
#define LOG_OF NULL
#endif

/* ------------------------------------------------------------ fixtures */

static int open_store(fzn_file_catalog_store_t *s, const char *rel)
{
	memset(s, 0, sizeof(*s));
	s->log = LOG_OF;
	if (fzn_file_catalog_store_open(s, at(rel), 1, &hash, &aead, &rng) != FZN_FILE_CATALOG_OK)
		return 0;
	s->piece_max = 4096u; /* so a 10 KB file is three pieces */
	return 1;
}

static void put(const char *rel, const void *bytes, size_t n)
{
	int fd = open(at(rel), O_WRONLY | O_CREAT | O_TRUNC, 0644);

	if (fd >= 0) {
		if (write(fd, bytes, n) != (ssize_t)n)
			fprintf(stderr, "  short write to %s\n", rel);
		(void)close(fd);
	}
}

static void set_times(const char *rel, int64_t as, uint32_t ans, int64_t ms, uint32_t mns)
{
	struct timespec t[2] = { { (time_t)as, (long)ans }, { (time_t)ms, (long)mns } };

	(void)utimensat(AT_FDCWD, at(rel), t, AT_SYMLINK_NOFOLLOW);
}

/* AN ACL in the kernel's own form, system.posix_acl_*: version 2, then
 * (tag, perm, id) each, little-endian. */
static size_t acl_bytes(uint8_t *out, uid_t user)
{
	static const struct {
		uint16_t tag, perm;
		int with_id;
	} e[] = { { 0x01, 6, 0 }, { 0x02, 4, 1 }, { 0x04, 4, 0 }, { 0x10, 4, 0 }, { 0x20, 0, 0 } };
	size_t n = 0;

	out[n++] = 2; out[n++] = 0; out[n++] = 0; out[n++] = 0;
	for (size_t i = 0; i < 5u; i++) {
		uint32_t id = e[i].with_id ? (uint32_t)user : 0xffffffffu;

		out[n++] = (uint8_t)e[i].tag; out[n++] = (uint8_t)(e[i].tag >> 8);
		out[n++] = (uint8_t)e[i].perm; out[n++] = (uint8_t)(e[i].perm >> 8);
		out[n++] = (uint8_t)id; out[n++] = (uint8_t)(id >> 8);
		out[n++] = (uint8_t)(id >> 16); out[n++] = (uint8_t)(id >> 24);
	}
	return n;
}

static int set_flag(const char *rel, int flag)
{
	int fd = open(at(rel), O_RDONLY | O_NONBLOCK | O_NOFOLLOW), f = 0, ok = 0;

	if (fd < 0)
		return 0;
	if (ioctl(fd, FS_IOC_GETFLAGS, &f) == 0) {
		f |= flag;
		ok = ioctl(fd, FS_IOC_SETFLAGS, &f) == 0;
	}
	(void)close(fd);
	return ok;
}

/* EVERY KIND OF PATH, under `src`. */
static void make_tree(void)
{
	static uint8_t big[10000], sparse_a[4096], sparse_b[5000];
	uint8_t acl[64];
	size_t acl_len = acl_bytes(acl, getuid());
	int fd;

	for (size_t i = 0; i < sizeof(big); i++)
		big[i] = (uint8_t)(i * 131u >> 2);
	memset(sparse_a, 'a', sizeof(sparse_a));
	memset(sparse_b, 'b', sizeof(sparse_b));
	(void)mkdir(at("src"), 0750);
	(void)mkdir(at("src/sub"), 0700);
	(void)mkdir(at("src/sticky"), 01777);
	(void)chmod(at("src/sticky"), 01777);
	(void)mkdir(at("src/sub/deeper"), 0555);
	put("src/plain", "a file\n", 7);
	put("src/empty", "", 0);
	put("src/big", big, sizeof(big));
	put("src/sub/x", "x", 1);
	(void)chmod(at("src/plain"), 0640);
	put("src/setid", "#!/bin/sh\n", 10);
	(void)chmod(at("src/setid"), 06755);
	/* SPARSE: data at 0 and at 1 MiB, a hole between and after. */
	if ((fd = open(at("src/sparse"), O_WRONLY | O_CREAT | O_TRUNC, 0600)) >= 0) {
		struct stat st;

		if (pwrite(fd, sparse_a, sizeof(sparse_a), 0) != (ssize_t)sizeof(sparse_a)
		    || pwrite(fd, sparse_b, sizeof(sparse_b), 1048576) != (ssize_t)sizeof(sparse_b)
		    || ftruncate(fd, 3 * 1048576) != 0)
			fprintf(stderr, "  the sparse file was not made\n");
		(void)fsync(fd);
		have_sparse = fstat(fd, &st) == 0 && (uint64_t)st.st_blocks * 512u < 3u * 1048576u
		              && lseek(fd, 0, SEEK_HOLE) < 3 * 1048576;
		(void)close(fd);
	}
	if (!have_sparse)
		skip("the filesystem keeps no holes; the sparse file is all data here");
	/* HARD LINKS: three names, one in another directory. */
	(void)link(at("src/plain"), at("src/plain-again"));
	(void)link(at("src/plain"), at("src/sub/plain-third"));
	(void)symlink("../plain", at("src/sub/link"));
	(void)symlink("nowhere/at/all", at("src/dangling"));
	(void)mkfifo(at("src/fifo"), 0620);
	(void)mknod(at("src/socket"), S_IFSOCK | 0600, 0);
	if (mknod(at("src/null"), S_IFCHR | 0666, makedev(1, 3)) != 0
	    || mknod(at("src/loop"), S_IFBLK | 0660, makedev(7, 0)) != 0) {
		(void)unlink(at("src/null"));
		skip("devices need root to make: none in the tree");
	}
	have_xattr = setxattr(at("src/plain"), "user.fuzznet", "\x01\x02 bytes", 8, 0) == 0
	             && lsetxattr(at("src/sub"), "user.empty", "", 0, 0) == 0;
	if (!have_xattr)
		skip("no user.* extended attributes on this filesystem");
	have_acl = setxattr(at("src/big"), "system.posix_acl_access", acl, acl_len, 0) == 0
	           && setxattr(at("src/sub"), "system.posix_acl_default", acl, acl_len, 0) == 0;
	if (!have_acl)
		skip("no ACLs on this filesystem");
	have_flags = set_flag("src/empty", FS_NODUMP_FL) && set_flag("src/sub", FS_NODUMP_FL);
	if (!have_flags)
		skip("no settable inode flags on this filesystem");
	set_times("src/plain", 1600000000, 987654321, 1700000000, 123456789);
	set_times("src/sub/link", 1600000001, 1, 1700000001, 2);
	set_times("src/fifo", 1600000002, 3, 1700000002, 4);
	set_times("src/sub/deeper", 1600000003, 5, 1700000003, 6);
	set_times("src/sub", 1600000004, 7, 1700000004, 8);
	set_times("src", 1600000005, 9, 1700000005, 10);
}

/* ----------------------------------------------------- remove what we made */

static int rm_one(const char *path, const struct stat *st, int flag, struct FTW *ftw)
{
	(void)st;
	(void)ftw;
	if (flag == FTW_DP || flag == FTW_D) {
		(void)chmod(path, 0700);
		return rmdir(path) == 0 ? 0 : (fprintf(stderr, "  left %s: %s\n", path, strerror(errno)), 1);
	}
	return unlink(path) == 0 ? 0 : (fprintf(stderr, "  left %s: %s\n", path, strerror(errno)), 1);
}

static int open_up(const char *path, const struct stat *st, int flag, struct FTW *ftw)
{
	int fd, f = 0;

	(void)ftw;
	if (flag == FTW_D || flag == FTW_DNR)
		(void)chmod(path, 0700);
	if ((S_ISREG(st->st_mode) || S_ISDIR(st->st_mode))
	    && (fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW)) >= 0) {
		if (ioctl(fd, FS_IOC_GETFLAGS, &f) == 0 && (f & (FS_IMMUTABLE_FL | FS_APPEND_FL))) {
			f &= ~(FS_IMMUTABLE_FL | FS_APPEND_FL);
			(void)ioctl(fd, FS_IOC_SETFLAGS, &f);
		}
		(void)close(fd);
	}
	return 0;
}

/* THE SCRATCH DIRECTORY, mkdtemp's of this run and nothing else, removed
 * whole: 1 when nothing is left. */
static int remove_scratch(void)
{
	struct stat st;

	if (!strstr(base, "/fzn-catalog-") || strlen(base) < 20u)
		return 0;
	(void)nftw(base, open_up, 32, FTW_PHYS);
	(void)nftw(base, rm_one, 32, FTW_PHYS | FTW_DEPTH);
	return lstat(base, &st) != 0;
}

/* ------------------------------------------------------------- the tests */

static void fill(fzn_file_catalog_entry_t *e, const char *path, fzn_file_catalog_type_t type)
{
	memset(e, 0, sizeof(*e));
	e->path = (char *)path;
	e->path_len = strlen(path);
	e->target = (char *)"";
	e->type = type;
	e->mode = 0644;
	e->uid = 1000;
	e->gid = 1001;
	strcpy(e->user, "someone");
	strcpy(e->group, "some");
	e->nlink = 1;
	e->inode = 77;
	e->device = 0x803;
	e->size = 5;
	e->atime.s = -5;
	e->atime.ns = 999999999u;
	e->mtime.s = 1700000000;
	e->mtime.ns = 1;
	e->ctime.s = 1700000001;
	e->ctime.ns = 2;
	e->birth_known = 1;
	e->birth.s = 1600000000;
	e->birth.ns = 3;
	e->flags_known = 1;
	e->flags = FS_NODUMP_FL | 0x80000u;
}

/* EACH ATTRIBUTE THROUGH A VERSION FILE AND BACK, one entry of each kind
 * with every field set apart from the others. */
static void test_round_trip(void)
{
	fzn_file_catalog_store_t s;
	fzn_file_catalog_writer_t w;
	fzn_file_catalog_reader_t r;
	fzn_file_catalog_entry_t want[8], *got;
	fzn_file_catalog_xattr_t x[3] = { { (char *)"system.posix_acl_access", (uint8_t *)"\x02\x00\x00\x00", 4 },
	                                  { (char *)"trusted.x", (uint8_t *)"", 0 },
	                                  { (char *)"user.a", (uint8_t *)"\x00\xff", 2 } };
	fzn_file_catalog_extent_t ext[2] = { { 0, 4096 }, { 1048576, 5000 } };
	fzn_file_catalog_piece_t pc[2];
	int n = 0, rc;

	CHECK(open_store(&s, "rt"), "a store would not open");
	fill(&want[n++], "", FZN_FILE_CATALOG_DIRECTORY);
	fill(&want[n], "dir", FZN_FILE_CATALOG_DIRECTORY);
	want[n].mode = 01777;
	want[n].mount = 1;
	want[n].xattrs = x;
	want[n++].n_xattrs = 3;
	fill(&want[n], "dir/file", FZN_FILE_CATALOG_REGULAR);
	want[n].mode = 06755;
	want[n].link_group = 4;
	want[n].nlink = 3;
	want[n].sparse = 1;
	want[n].extents = ext;
	want[n].n_extents = 2;
	want[n].size = 3 * 1048576;
	memset(pc, 0, sizeof(pc));
	pc[0].present = 1;
	pc[0].length = 4096;
	memset(pc[0].digest, 0x11, 32);
	memset(pc[0].root, 0x22, 32);
	memset(pc[0].key, 0x33, 32);
	pc[1].length = 5000;
	memset(pc[1].digest, 0x44, 32);
	want[n].pieces = pc;
	want[n].n_pieces = 2;
	want[n++].content = FZN_FILE_CATALOG_CONTENT_PRESENT;
	fill(&want[n], "dir/link", FZN_FILE_CATALOG_SYMLINK);
	want[n].mode = 0777;
	want[n].target = (char *)"../somewhere else";
	want[n++].target_len = 17;
	fill(&want[n], "null", FZN_FILE_CATALOG_CHAR_DEVICE);
	want[n].rdev_major = 1;
	want[n++].rdev_minor = 3;
	fill(&want[n], "sda", FZN_FILE_CATALOG_BLOCK_DEVICE);
	want[n].rdev_major = 8;
	want[n].rdev_minor = 0;
	want[n].user[0] = '\0';
	want[n++].birth_known = 0;
	fill(&want[n], "fifo", FZN_FILE_CATALOG_FIFO);
	want[n++].flags_known = 0;
	fill(&want[n++], "socket", FZN_FILE_CATALOG_SOCKET);
	CHECK(fzn_file_catalog_writer_open(&w, &s, 1, 123456, 0x803, "/somewhere"), "a version would not begin");
	for (int i = 0; i < n; i++)
		CHECK(fzn_file_catalog_writer_entry(&w, &want[i]), "an entry would not be written");
	CHECK(fzn_file_catalog_writer_unread(&w, "socket", 6, FZN_FILE_CATALOG_STEP_XATTRS, EACCES), "a note would not be written");
	CHECK(fzn_file_catalog_writer_finish(&w, &s, 1), "the version would not be finished");
	CHECK(fzn_file_catalog_reader_open(&s, 1, &r) == FZN_FILE_CATALOG_OK, "the version would not open");
	CHECK(r.made_us == 123456 && r.device == 0x803 && strcmp(r.root, "/somewhere") == 0,
	      "the head did not come back as written");
	for (int i = 0; i < n; i++) {
		char what[96];

		rc = fzn_file_catalog_reader_next(&r, &got);
		(void)snprintf(what, sizeof(what), "entry %d (%s) did not come back with every attribute", i,
		               want[i].path);
		CHECK(rc == 1 && got && fzn_file_catalog_differs(&want[i], got) == 0
		              && strcmp(got->path, want[i].path) == 0 && got->flags == want[i].flags
		              && got->content == want[i].content
		              && (!got->n_pieces || (got->pieces[0].present && !got->pieces[1].present
		                                     && got->pieces[0].root[0] == 0x22 && got->pieces[0].key[31] == 0x33)),
		      what);
	}
	CHECK(fzn_file_catalog_reader_next(&r, &got) == 1 && got->step == FZN_FILE_CATALOG_STEP_XATTRS
	              && got->error == EACCES && strcmp(got->path, "socket") == 0,
	      "the note of what was not read did not come back");
	CHECK(fzn_file_catalog_reader_next(&r, &got) == 0, "the version did not end where it was written to");
	fzn_file_catalog_reader_close(&r);
	{
		struct stat st;

		CHECK(stat(at("rt/versions/000000000001"), &st) == 0 && (st.st_mode & 0777) == 0400,
		      "a version is not mode 0400");
	}
	/* A PATH THAT CLIMBS OUT, as a damaged or crafted version might hold,
	 * is refused before a restore could use it. */
	{
		fzn_file_catalog_entry_t bad;

		fill(&bad, "a/../../b", FZN_FILE_CATALOG_REGULAR);
		CHECK(fzn_file_catalog_writer_open(&w, &s, 2, 1, 1, "/somewhere") && fzn_file_catalog_writer_entry(&w, &bad)
		              && fzn_file_catalog_writer_finish(&w, &s, 2),
		      "a version with a climbing path would not be written");
		CHECK(fzn_file_catalog_reader_open(&s, 2, &r) == FZN_FILE_CATALOG_OK
		              && fzn_file_catalog_reader_next(&r, &got) == FZN_FILE_CATALOG_ERR_DAMAGED,
		      "a path climbing out of the root was read as one");
		fzn_file_catalog_reader_close(&r);
	}
	/* EACH ATTRIBUTE MOVED ALONE is the bit it should be, and only the
	 * state's bits make a version. */
	{
		fzn_file_catalog_entry_t a, b;
		uint32_t d;

		fill(&a, "f", FZN_FILE_CATALOG_REGULAR);
#define MOVED(change, bit, what)                                         \
	do {                                                             \
		b = a;                                                   \
		change;                                                  \
		d = fzn_file_catalog_differs(&a, &b);                    \
		CHECK(d == (bit), what);                                 \
	} while (0)
		MOVED(b.type = FZN_FILE_CATALOG_FIFO, FZN_FILE_CATALOG_DIFF_TYPE, "type");
		MOVED(b.mode = 0600, FZN_FILE_CATALOG_DIFF_MODE, "mode");
		MOVED(b.gid = 7, FZN_FILE_CATALOG_DIFF_OWNER, "owner");
		MOVED(strcpy(b.user, "other"), FZN_FILE_CATALOG_DIFF_NAMES, "names");
		MOVED((b.xattrs = x, b.n_xattrs = 1), FZN_FILE_CATALOG_DIFF_XATTRS, "xattrs");
		MOVED(b.flags ^= FS_NODUMP_FL, FZN_FILE_CATALOG_DIFF_FLAGS, "a settable flag");
		MOVED(b.flags ^= 0x80000u, FZN_FILE_CATALOG_DIFF_FACTS, "the filesystem's own flag is a fact");
		MOVED(b.mtime.ns++, FZN_FILE_CATALOG_DIFF_MTIME, "mtime to the nanosecond");
		MOVED(b.size++, FZN_FILE_CATALOG_DIFF_SIZE, "size");
		MOVED((b.pieces = pc, b.n_pieces = 1), FZN_FILE_CATALOG_DIFF_CONTENT, "bytes");
		MOVED((b.sparse = 1, b.extents = ext, b.n_extents = 1), FZN_FILE_CATALOG_DIFF_LAYOUT, "holes");
		MOVED((b.target = (char *)"t", b.target_len = 1), FZN_FILE_CATALOG_DIFF_TARGET, "target");
		MOVED(b.rdev_minor = 9, FZN_FILE_CATALOG_DIFF_DEVICE, "device numbers");
		MOVED(b.link_group = 2, FZN_FILE_CATALOG_DIFF_LINK, "hard links");
		MOVED(b.mount = 1, FZN_FILE_CATALOG_DIFF_MOUNT, "mount point");
		MOVED(b.atime.ns--, FZN_FILE_CATALOG_DIFF_ATIME, "atime alone is no state");
		MOVED(b.ctime.s++, FZN_FILE_CATALOG_DIFF_FACTS, "ctime alone is a fact");
		MOVED(b.birth.ns++, FZN_FILE_CATALOG_DIFF_FACTS, "birth alone is a fact");
		MOVED(b.inode++, FZN_FILE_CATALOG_DIFF_FACTS, "the inode is a fact");
		MOVED(b.nlink++, FZN_FILE_CATALOG_DIFF_FACTS, "the link count is a fact");
		CHECK(!(FZN_FILE_CATALOG_DIFF_STATE & (FZN_FILE_CATALOG_DIFF_ATIME | FZN_FILE_CATALOG_DIFF_FACTS)),
		      "access times or facts would make a version");
		/* HELD OR DIGESTED is where the bytes are, not what they are. */
		b = a;
		a.pieces = pc;
		a.n_pieces = 1;
		pc[1] = pc[0];
		pc[1].present = 0;
		b.pieces = pc + 1;
		b.n_pieces = 1;
		a.content = FZN_FILE_CATALOG_CONTENT_PRESENT;
		b.content = FZN_FILE_CATALOG_CONTENT_DIGEST_ONLY;
		CHECK(fzn_file_catalog_differs(&a, &b) == 0, "the same bytes held or digested read as a change");
	}
	fzn_file_catalog_store_close(&s);
}

static uint64_t scan(fzn_file_catalog_store_t *s, const char *rel, int digest_only, fzn_file_catalog_err_t *err,
                     fzn_file_catalog_scan_result_t *res)
{
	char root[512];

	(void)snprintf(root, sizeof(root), "%s", at(rel));
	*err = fzn_file_catalog_scan(s, root, digest_only, NULL, NULL, res);
	return res->number;
}

/* TWO VERSIONS THE SAME, item by item, in every attribute a restore sets
 * and in access times. */
static int same_versions(fzn_file_catalog_store_t *a, uint64_t na, fzn_file_catalog_store_t *b, uint64_t nb)
{
	fzn_file_catalog_reader_t ra, rb;
	fzn_file_catalog_entry_t *ea, *eb;
	int x, y, same = 1;

	if (fzn_file_catalog_reader_open(a, na, &ra) != FZN_FILE_CATALOG_OK)
		return 0;
	if (fzn_file_catalog_reader_open(b, nb, &rb) != FZN_FILE_CATALOG_OK) {
		fzn_file_catalog_reader_close(&ra);
		return 0;
	}
	for (;;) {
		uint32_t d;

		x = fzn_file_catalog_reader_next(&ra, &ea);
		y = fzn_file_catalog_reader_next(&rb, &eb);
		if (x != 1 || y != 1)
			break;
		d = fzn_file_catalog_differs(ea, eb) & (FZN_FILE_CATALOG_DIFF_STATE | FZN_FILE_CATALOG_DIFF_ATIME);
		if (strcmp(ea->path, eb->path) != 0 || d) {
			fprintf(stderr, "  differs: \"%s\" against \"%s\": 0x%x\n", ea->path, eb->path, (unsigned)d);
			same = 0;
		}
	}
	if (x != 0 || y != 0) {
		fprintf(stderr, "  the versions end apart (%d, %d)\n", x, y);
		same = 0;
	}
	fzn_file_catalog_reader_close(&ra);
	fzn_file_catalog_reader_close(&rb);
	return same;
}

static void on_unset(void *ctx, const char *path, fzn_file_catalog_unset_t what, const char *detail, int error)
{
	(void)ctx;
	fprintf(stderr, "  not set: \"%s\" %d %s: %s\n", path, (int)what, detail ? detail : "", strerror(error));
}

static int find(fzn_file_catalog_store_t *s, uint64_t n, const char *path, fzn_file_catalog_entry_t *out)
{
	fzn_file_catalog_reader_t r;
	fzn_file_catalog_entry_t *e;
	int found = 0;

	if (fzn_file_catalog_reader_open(s, n, &r) != FZN_FILE_CATALOG_OK)
		return 0;
	while (!found && fzn_file_catalog_reader_next(&r, &e) == 1)
		if (!e->step && strcmp(e->path, path) == 0)
			found = fzn_file_catalog_entry_copy(out, e);
	fzn_file_catalog_reader_close(&r);
	return found;
}

/* SCANNED, RESTORED, SCANNED AGAIN: the same in everything restorable. */
static void test_identity(void)
{
	fzn_file_catalog_store_t s, t;
	fzn_file_catalog_scan_result_t res;
	fzn_file_catalog_restore_result_t rr;
	fzn_file_catalog_err_t err;
	fzn_file_catalog_entry_t e;
	uint64_t n;

	make_tree();
	CHECK(open_store(&s, "store"), "the store would not open");
	n = scan(&s, "src", 0, &err, &res);
	CHECK(err == FZN_FILE_CATALOG_OK && n == 1, "the first scan did not write version 1");
	CHECK(res.entries >= 16u && res.unread == 0 && res.pieces_put >= 5u, "the first scan did not read the tree");
	CHECK(find(&s, 1, "sub/plain-third", &e) && e.link_group && e.nlink == 3, "a hard link was not kept");
	fzn_file_catalog_entry_free(&e);
	CHECK(find(&s, 1, "big", &e) && e.n_pieces == 3 && e.pieces[2].length == 10000u - 8192u
	              && e.content == FZN_FILE_CATALOG_CONTENT_PRESENT,
	      "a file of three pieces was not three pieces");
	CHECK(!have_acl || (e.n_xattrs == 1 && strcmp(e.xattrs[0].name, "system.posix_acl_access") == 0),
	      "the access ACL was not kept");
	fzn_file_catalog_entry_free(&e);
	CHECK(find(&s, 1, "plain", &e) && e.mtime.s == 1700000000 && e.mtime.ns == 123456789
	              && e.atime.s == 1600000000 && e.atime.ns == 987654321 && e.mode == 0640,
	      "times to the nanosecond or the mode were not kept");
	CHECK(!have_xattr || (e.n_xattrs == 1 && e.xattrs[0].value_len == 8), "a binary user.* attribute was not kept");
	fzn_file_catalog_entry_free(&e);
	CHECK(find(&s, 1, "setid", &e) && e.mode == 06755, "set-user-id and set-group-id were not kept");
	fzn_file_catalog_entry_free(&e);
	CHECK(find(&s, 1, "sticky", &e) && e.mode == 01777, "the sticky bit was not kept");
	fzn_file_catalog_entry_free(&e);
	CHECK(find(&s, 1, "dangling", &e) && e.type == FZN_FILE_CATALOG_SYMLINK && strcmp(e.target, "nowhere/at/all") == 0,
	      "a symlink's target was not kept");
	fzn_file_catalog_entry_free(&e);
	CHECK(find(&s, 1, "fifo", &e) && e.type == FZN_FILE_CATALOG_FIFO, "a fifo was not kept");
	fzn_file_catalog_entry_free(&e);
	CHECK(find(&s, 1, "socket", &e) && e.type == FZN_FILE_CATALOG_SOCKET, "a socket was not kept");
	fzn_file_catalog_entry_free(&e);
	if (have_sparse) {
		CHECK(find(&s, 1, "sparse", &e) && e.sparse && e.n_extents == 2 && e.extents[1].offset == 1048576u
		              && e.size == 3u * 1048576u,
		      "a sparse file's holes were not kept");
		fzn_file_catalog_entry_free(&e);
	}
	if (have_acl) {
		CHECK(find(&s, 1, "sub", &e) && e.n_xattrs >= 1, "a default ACL was not kept");
		fzn_file_catalog_entry_free(&e);
	}
	if (have_flags) {
		CHECK(find(&s, 1, "empty", &e) && e.flags_known && (e.flags & FS_NODUMP_FL), "an inode flag was not kept");
		fzn_file_catalog_entry_free(&e);
	}
	if (find(&s, 1, "null", &e)) {
		CHECK(e.type == FZN_FILE_CATALOG_CHAR_DEVICE && e.rdev_major == 1 && e.rdev_minor == 3,
		      "a device's numbers were not kept");
		fzn_file_catalog_entry_free(&e);
	}
	err = fzn_file_catalog_restore(&s, 1, at("dst"), on_unset, NULL, &rr);
	CHECK(err == FZN_FILE_CATALOG_OK && rr.unset == 0 && rr.entries == res.entries,
	      "the restore did not set everything");
	CHECK(open_store(&t, "store-of-dst"), "the second store would not open");
	n = scan(&t, "dst", 0, &err, &res);
	CHECK(err == FZN_FILE_CATALOG_OK && n == 1, "the restored tree would not scan");
	CHECK(same_versions(&s, 1, &t, 1), "the restored tree is not the tree it was restored from");
	{
		struct stat a, b;

		CHECK(stat(at("dst/plain"), &a) == 0 && stat(at("dst/sub/plain-third"), &b) == 0 && a.st_ino == b.st_ino
		              && a.st_nlink == 3,
		      "the restored hard links are not one inode");
	}
	/* NOT INTO WHAT IS THERE. */
	CHECK(fzn_file_catalog_restore(&s, 1, at("dst"), NULL, NULL, &rr) == FZN_FILE_CATALOG_ERR_TARGET,
	      "a restore went into a directory that is not empty");
	fzn_file_catalog_store_close(&t);
	fzn_file_catalog_store_close(&s);
}

/* A HISTORY: versions made for what changed and for nothing else, each
 * still asked of after. */
static void test_history(void)
{
	fzn_file_catalog_store_t s;
	fzn_file_catalog_scan_result_t res;
	fzn_file_catalog_restore_result_t rr;
	fzn_file_catalog_err_t err;
	fzn_file_catalog_entry_t e;
	struct stat st;

	CHECK(open_store(&s, "store"), "the store would not open again");
	CHECK(s.latest == 1, "the store did not know its newest version");
	CHECK(scan(&s, "src", 0, &err, &res) == 0 && err == FZN_FILE_CATALOG_OK && res.changed == 0,
	      "a scan of an unchanged tree wrote a version");
	CHECK(res.reused >= 4u && res.pieces_put == 0, "an unchanged file was read again");
	{
		struct timespec t[2] = { { 1650000000, 1 }, { 0, UTIME_OMIT } };

		(void)utimensat(AT_FDCWD, at("src/big"), t, 0);
	}
	CHECK(scan(&s, "src", 0, &err, &res) == 0 && err == FZN_FILE_CATALOG_OK,
	      "an access time alone made a version");
	(void)chmod(at("src/plain"), 0600);
	CHECK(scan(&s, "src", 0, &err, &res) == 2 && res.changed == 3,
	      "a mode changed on three names of one inode was not version 2");
	/* plain's one piece once for its three names; big's three again, as
	 * the access time set by hand moved its ctime and no version since has
	 * the new one; the other four files' and plain's two other names
	 * taken without reading. */
	CHECK(res.pieces_put == 4 && res.reused == 5u && res.bytes_read == 7u + 10000u,
	      "a mode change on one inode of three names did not read its bytes once, the rest unread");
	/* SAME SIZE, SAME MTIME, OTHER BYTES: the ctime says to read it. */
	CHECK(stat(at("src/sub/x"), &st) == 0, "the fixture lost a file");
	put("src/sub/x", "y", 1);
	{
		struct timespec t[2] = { st.st_atim, st.st_mtim };

		(void)utimensat(AT_FDCWD, at("src/sub/x"), t, 0);
	}
	CHECK(scan(&s, "src", 0, &err, &res) == 3 && res.changed == 1 && res.pieces_put == 1,
	      "new bytes behind the old mtime were not version 3");
	put("src/new", "new", 3);
	CHECK(scan(&s, "src", 0, &err, &res) == 4 && res.changed >= 1, "a new file was not version 4");
	(void)unlink(at("src/new"));
	CHECK(scan(&s, "src", 0, &err, &res) == 5 && res.removed == 1, "a removed file was not version 5");
	CHECK(find(&s, 1, "plain", &e) && e.mode == 0640, "version 1 forgot what plain was");
	fzn_file_catalog_entry_free(&e);
	CHECK(find(&s, 2, "plain", &e) && e.mode == 0600, "version 2 did not say what plain became");
	fzn_file_catalog_entry_free(&e);
	CHECK(find(&s, 4, "new", &e), "a file was not in version 4");
	fzn_file_catalog_entry_free(&e);
	CHECK(!find(&s, 5, "new", &e), "a file removed was still in version 5");
	{
		fzn_file_catalog_entry_t x2, x3;

		CHECK(find(&s, 2, "sub/x", &x2) && find(&s, 3, "sub/x", &x3)
		              && (fzn_file_catalog_differs(&x2, &x3) & FZN_FILE_CATALOG_DIFF_STATE) == FZN_FILE_CATALOG_DIFF_CONTENT,
		      "new bytes behind the old mtime are not the one difference between 2 and 3");
		fzn_file_catalog_entry_free(&x2);
		fzn_file_catalog_entry_free(&x3);
	}
	/* THE OLD VERSION RESTORED after the tree moved on. */
	CHECK(fzn_file_catalog_restore(&s, 2, at("old"), on_unset, NULL, &rr) == FZN_FILE_CATALOG_OK,
	      "version 2 would not restore");
	{
		char b[4] = "";
		int fd = open(at("old/sub/x"), O_RDONLY);

		CHECK(fd >= 0 && read(fd, b, 3) == 1 && b[0] == 'x', "version 2's bytes were not version 2's");
		if (fd >= 0)
			(void)close(fd);
		CHECK(stat(at("old/plain"), &st) == 0 && (st.st_mode & 07777) == 0600, "version 2's mode was not restored");
	}
	CHECK(fzn_file_catalog_restore(&s, 9, at("never"), NULL, NULL, &rr) == FZN_FILE_CATALOG_ERR_ABSENT,
	      "a version never made was restored");
	fzn_file_catalog_store_close(&s);
}

/* TWO VERSIONS THE SAME in every attribute a version is made for and in
 * every fact: what a delta read whole must give, against the same tree
 * scanned into a store that keeps every version whole. */
static int same_but_atime(fzn_file_catalog_store_t *a, uint64_t na, fzn_file_catalog_store_t *b, uint64_t nb,
                          uint64_t *entries)
{
	fzn_file_catalog_reader_t ra, rb;
	fzn_file_catalog_entry_t *ea, *eb;
	int x, y, same = 1;

	*entries = 0;
	if (fzn_file_catalog_reader_open(a, na, &ra) != FZN_FILE_CATALOG_OK)
		return 0;
	if (fzn_file_catalog_reader_open(b, nb, &rb) != FZN_FILE_CATALOG_OK) {
		fzn_file_catalog_reader_close(&ra);
		return 0;
	}
	for (;;) {
		uint32_t d;

		x = fzn_file_catalog_reader_next(&ra, &ea);
		y = fzn_file_catalog_reader_next(&rb, &eb);
		if (x != 1 || y != 1)
			break;
		d = fzn_file_catalog_differs(ea, eb) & (FZN_FILE_CATALOG_DIFF_STATE | FZN_FILE_CATALOG_DIFF_FACTS);
		if (strcmp(ea->path, eb->path) != 0 || ea->step != eb->step || d) {
			fprintf(stderr, "  differs: \"%s\" (%d) against \"%s\" (%d): 0x%x\n", ea->path, ea->step, eb->path,
			        eb->step, (unsigned)d);
			same = 0;
		}
		if (!ea->step)
			(*entries)++;
	}
	if (x != 0 || y != 0) {
		fprintf(stderr, "  the versions end apart (%d, %d)\n", x, y);
		same = 0;
	}
	fzn_file_catalog_reader_close(&ra);
	fzn_file_catalog_reader_close(&rb);
	return same;
}

static uint64_t own_bytes(fzn_file_catalog_store_t *s, uint64_t n)
{
	uint64_t own = 0;

	return fzn_file_catalog_version_size(s, n, &own, NULL, NULL) == FZN_FILE_CATALOG_OK ? own : 0;
}

/* VERSIONS AS DELTAS, sec 2083: each read whole as the same tree scanned
 * into a store keeping every version whole reads; a whole one every N; one
 * past its share written whole; a base written over refused; a delta
 * restored. */
/* A RESTORE TOLD HOW FAR AND STOPPED, sec 2114: the progress reaches the
 * version's totals, a stop while it checks makes nothing, and a stop after
 * the first path leaves what it made and ends STOPPED. */
struct stepping {
	int stop_at; /* 0 never; 1 while checking; 2 after the first path made */
	int calls, saw_checking, saw_making;
	fzn_file_catalog_restore_progress_t last;
};

static int on_step(void *ctx, const fzn_file_catalog_restore_progress_t *p)
{
	struct stepping *s = ctx;

	s->calls++;
	s->last = *p;
	if (p->checking)
		s->saw_checking = 1;
	else
		s->saw_making = 1;
	return (s->stop_at == 1 && p->checking) || (s->stop_at == 2 && !p->checking && p->entries >= 1u);
}

static void test_stepped(void)
{
	fzn_file_catalog_store_t s;
	fzn_file_catalog_restore_result_t rr;
	struct stepping st;
	struct stat sb;

	CHECK(open_store(&s, "store"), "the store would not open again");
	memset(&st, 0, sizeof(st));
	CHECK(fzn_file_catalog_restore_stepped(&s, 2, at("stepped"), NULL, on_step, &st, &rr) == FZN_FILE_CATALOG_OK,
	      "a restore told how far did not restore");
	CHECK(st.saw_checking && st.saw_making && !st.last.checking && st.last.entries_total > 4u
	              && st.last.entries == st.last.entries_total && st.last.bytes_total >= 10000u
	              && st.last.bytes == st.last.bytes_total,
	      "a restore's progress did not reach the version's paths and bytes");
	memset(&st, 0, sizeof(st));
	st.stop_at = 1;
	CHECK(fzn_file_catalog_restore_stepped(&s, 2, at("stopped-early"), NULL, on_step, &st, &rr)
	              == FZN_FILE_CATALOG_ERR_STOPPED
	              && stat(at("stopped-early"), &sb) != 0 && errno == ENOENT,
	      "a restore stopped while it checked did not end STOPPED, or made its target");
	memset(&st, 0, sizeof(st));
	st.stop_at = 2;
	CHECK(fzn_file_catalog_restore_stepped(&s, 2, at("stopped-late"), NULL, on_step, &st, &rr)
	              == FZN_FILE_CATALOG_ERR_STOPPED
	              && st.last.entries < st.last.entries_total && stat(at("stopped-late"), &sb) == 0,
	      "a restore stopped after its first path did not stop there, or took away what it made");
	fzn_file_catalog_store_close(&s);
}

/* A VERSION'S LINK GROUPS ARE WHATEVER ITS WRITER SAID, a pulled one's source: numbers past any
 * array -- 2^61 + 3, whose array of pointers is 0 bytes long mod 2^64, and one past 2^63 -- restored
 * as the links they say (sec 2132). */
static void test_link_groups_unbounded(void)
{
	static const uint64_t groups[] = { ((uint64_t)1u << 61) + 3u, ((uint64_t)1u << 63) + 1u, UINT64_MAX };
	static const char *const names[] = { "a", "b", "c", "d", "e", "f" };
	fzn_file_catalog_store_t s;
	fzn_file_catalog_writer_t w;
	fzn_file_catalog_entry_t e;
	fzn_file_catalog_restore_result_t rr;
	fzn_file_catalog_err_t err;
	struct stat one, two;

	CHECK(open_store(&s, "groups") && fzn_file_catalog_writer_open(&w, &s, 1, 1, 1, "/somewhere"),
	      "a store for the link groups would not open");
	fill(&e, "", FZN_FILE_CATALOG_DIRECTORY);
	e.mode = 0755;
	CHECK(fzn_file_catalog_writer_entry(&w, &e), "the root would not be written");
	for (int i = 0; i < 6; i++) {
		fill(&e, names[i], FZN_FILE_CATALOG_REGULAR);
		e.link_group = groups[i / 2];
		e.nlink = 2;
		e.size = 0;
		CHECK(fzn_file_catalog_writer_entry(&w, &e), "a linked path would not be written");
	}
	CHECK(fzn_file_catalog_writer_finish(&w, &s, 1), "the version of the link groups would not be finished");
	/* BOUNDED: with an array by group the restore of the second never ends. */
	(void)alarm(60);
	err = fzn_file_catalog_restore(&s, 1, at("groups-out"), NULL, NULL, &rr);
	(void)alarm(0);
	CHECK(err == FZN_FILE_CATALOG_OK || err == FZN_FILE_CATALOG_ERR_INCOMPLETE,
	      "a version with link groups past any array was not restored");
	for (int i = 0; i < 3; i++) {
		char p1[64], p2[64];

		(void)snprintf(p1, sizeof(p1), "groups-out/%s", names[2 * i]);
		(void)snprintf(p2, sizeof(p2), "groups-out/%s", names[2 * i + 1]);
		CHECK(stat(at(p1), &one) == 0 && stat(at(p2), &two) == 0 && one.st_ino == two.st_ino && one.st_nlink == 2,
		      "two paths of one link group were not restored as one inode, or with another group's");
	}
	fzn_file_catalog_store_close(&s);
}

/* A SCAN TOLD HOW FAR AND STOPPED, sec 2133: its progress reaches the
 * version's paths and bytes and then says it is finishing; stopped at a
 * path, or among a file's bytes, it writes no version and leaves none of
 * its working files, the versions there read as before, and the next scan
 * finds everything. */
struct scan_stepping {
	uint64_t stop_entries, stop_bytes; /* 0 never */
	int stop_finishing, calls, finishing, after_finishing, unread;
	fzn_file_catalog_scan_progress_t last;
};

static int on_scan_step(void *ctx, const fzn_file_catalog_scan_progress_t *p)
{
	struct scan_stepping *s = ctx;

	s->calls++;
	s->after_finishing += s->finishing;
	s->finishing |= p->finishing;
	s->last = *p;
	return (s->stop_entries && p->entries >= s->stop_entries) || (s->stop_bytes && p->bytes_read >= s->stop_bytes)
	       || (s->stop_finishing && p->finishing);
}

static void on_scan_unread(void *ctx, const char *path, int step, int error)
{
	(void)path;
	(void)step;
	(void)error;
	((struct scan_stepping *)ctx)->unread++;
}

/* TWO SCANS OF ONE STORE, the second begun before the first ended and let in after it, sec 2222:
 * a timer's beside a person's. It read the whole tree and then lost it, its version's number being
 * the first's. */
static void test_a_scan_that_waited(void)
{
	fzn_file_catalog_store_t first, second;
	fzn_file_catalog_scan_result_t res;
	fzn_file_catalog_err_t err;

	(void)mkdir(at("waited"), 0755);
	put("waited/a", "one", 3);
	CHECK(open_store(&first, "waited-store") && open_store(&second, "waited-store"), "fixture: a store opened twice");
	memset(&res, 0, sizeof(res));
	CHECK(scan(&first, "waited", 0, &err, &res) == 1u && err == FZN_FILE_CATALOG_OK, "fixture: the first scan");
	put("waited/b", "two", 3);
	memset(&res, 0, sizeof(res));
	CHECK(scan(&second, "waited", 0, &err, &res) == 2u && err == FZN_FILE_CATALOG_OK,
	      "a scan let in after another had ended lost what it read");
	fzn_file_catalog_store_close(&first);
	fzn_file_catalog_store_close(&second);
}

static void test_scan_stepped(void)
{
	static uint8_t large[5u * 1048576u];
	fzn_file_catalog_store_t s;
	fzn_file_catalog_scan_result_t res;
	fzn_file_catalog_restore_result_t rr;
	fzn_file_catalog_err_t err;
	struct scan_stepping st;
	struct stat sb;
	char root[512], name[64];

	for (size_t i = 0; i < sizeof(large); i++)
		large[i] = (uint8_t)(i * 2654435761u >> 13);
	CHECK(mkdir(at("st"), 0755) == 0, "the tree to stop in would not be made");
	for (int i = 0; i < 20; i++) {
		(void)snprintf(name, sizeof(name), "st/f%02d", i);
		put(name, name, strlen(name));
	}
	put("st/z-large", large, sizeof(large));
	(void)snprintf(root, sizeof(root), "%s", at("st"));
	CHECK(open_store(&s, "ststore"), "the store to stop in would not open");
	s.piece_max = 2u * 1048576u;
	/* THE FIRST SCAN, stopped at its fifth path: a store with no version. */
	memset(&st, 0, sizeof(st));
	st.stop_entries = 5u;
	CHECK(fzn_file_catalog_scan_stepped(&s, root, 0, 0, NULL, on_scan_step, &st, &res) == FZN_FILE_CATALOG_ERR_STOPPED
	              && res.number == 0 && s.latest == 0 && st.last.entries == 5u,
	      "a first scan stopped at a path did not stop there, or kept a version");
	/* AMONG A FILE'S BYTES: heard at the next MiB. */
	memset(&st, 0, sizeof(st));
	st.stop_bytes = 3u * 1048576u;
	CHECK(fzn_file_catalog_scan_stepped(&s, root, 0, 0, on_scan_unread, on_scan_step, &st, &res)
	                      == FZN_FILE_CATALOG_ERR_STOPPED
	              && s.latest == 0 && st.last.bytes_read < 4u * 1048576u + 4096u && st.unread == 0,
	      "a scan stopped among a file's bytes read on, or said the file unread");
	CHECK(stat(at("ststore/.piece"), &sb) != 0 && stat(at("ststore/versions/.making"), &sb) != 0
	              && stat(at("ststore/versions/000000000001"), &sb) != 0,
	      "a scan stopped left a working file, or a version");
	/* TO ITS END, its progress the version's; a stop at the finish is late. */
	memset(&st, 0, sizeof(st));
	st.stop_finishing = 1;
	CHECK(fzn_file_catalog_scan_stepped(&s, root, 0, 0, NULL, on_scan_step, &st, &res) == FZN_FILE_CATALOG_OK
	              && res.number == 1 && res.entries == 22u,
	      "the scan after two stopped did not write version 1");
	CHECK(st.last.entries == res.entries && st.last.bytes_read == res.bytes_read && res.bytes_read > sizeof(large)
	              && st.finishing && st.after_finishing == 0 && st.calls >= 22,
	      "a scan's progress did not reach the version's paths and bytes");
	/* A SECOND, stopped: version 1 is there, reads whole and restores. */
	put("st/f03", "moved", 5);
	put("st/z-new", "new", 3);
	memset(&st, 0, sizeof(st));
	st.stop_entries = 10u;
	CHECK(fzn_file_catalog_scan_stepped(&s, root, 0, 1, NULL, on_scan_step, &st, &res) == FZN_FILE_CATALOG_ERR_STOPPED
	              && s.latest == 1,
	      "a second scan stopped kept a version");
	CHECK(fzn_file_catalog_restore(&s, 1, at("st-back"), on_unset, NULL, &rr) == FZN_FILE_CATALOG_OK && rr.entries == 22u,
	      "the version before a scan stopped no longer restores whole");
	CHECK(scan(&s, "st", 0, &err, &res) == 2 && err == FZN_FILE_CATALOG_OK && res.changed == 3u && res.entries == 23u,
	      "the scan after one stopped did not find what moved: the root, f03 and z-new");
	fzn_file_catalog_store_close(&s);
}

/* A STORE IN THE TREE IT KEEPS, sec 2133: left out of its versions, so an
 * unchanged tree makes none; only the store, and not a name like it. */
static void test_own_store(void)
{
	fzn_file_catalog_store_t s;
	fzn_file_catalog_scan_result_t res;
	fzn_file_catalog_err_t err;
	fzn_file_catalog_entry_t e;

	CHECK(mkdir(at("home"), 0755) == 0 && mkdir(at("home/kept"), 0755) == 0 && mkdir(at("home/kept/vault-too"), 0755) == 0,
	      "fixture: a tree to keep its own store");
	put("home/a", "one", 3);
	put("home/kept/vault-too/b", "two", 3);
	CHECK(open_store(&s, "home/kept/vault"), "the store in its tree would not open");
	CHECK(scan(&s, "home", 0, &err, &res) == 1 && err == FZN_FILE_CATALOG_OK && res.entries == 5u,
	      "a store in the tree it keeps was put in its version, or more was left out");
	memset(&e, 0, sizeof(e));
	CHECK(!find(&s, 1, "kept/vault", &e) && find(&s, 1, "kept/vault-too/b", &e), "the store is in its own version");
	fzn_file_catalog_entry_free(&e);
	CHECK(scan(&s, "home", 0, &err, &res) == 0 && err == FZN_FILE_CATALOG_OK && res.changed == 0u,
	      "a tree unchanged but for its own store made a version");
	fzn_file_catalog_store_close(&s);
}

/* ONE PATH OF A VERSION MADE AGAIN, sec 2134: a file and a directory each
 * by itself as a target that was not there, their attributes with them;
 * never over what is; a hard link out of the part a file of its own; one
 * the version has not refused; and out of a delta. */
static void test_part(void)
{
	fzn_file_catalog_store_t s, t;
	fzn_file_catalog_restore_result_t rr;
	fzn_file_catalog_scan_result_t res;
	fzn_file_catalog_err_t err;
	fzn_file_catalog_entry_t was, now;
	struct stepping st;
	struct stat sb, first;
	char buf[64];
	int fd, n;

	CHECK(open_store(&s, "store"), "the store would not open again");
	CHECK(mkdir(at("place"), 0755) == 0 && mkdir(at("place/busy"), 0755) == 0, "fixture: a place to restore to");
	put("place/there", "mine", 4);
	put("place/busy/x", "mine too", 8);
	/* A FILE: its bytes, mode and times, by the name given. */
	memset(&st, 0, sizeof(st));
	CHECK(fzn_file_catalog_restore_part(&s, 1, "plain", at("place/plain (version 1)"), NULL, on_step, &st, &rr)
	                      == FZN_FILE_CATALOG_OK
	              && rr.entries == 1u && st.last.entries_total == 1u && st.last.bytes == 7u && st.last.bytes_total == 7u,
	      "one file of a version was not restored, or its progress is not its own");
	CHECK(stat(at("place/plain (version 1)"), &sb) == 0 && (sb.st_mode & 07777) == 0640 && sb.st_nlink == 1
	              && sb.st_mtim.tv_sec == 1700000000 && sb.st_mtim.tv_nsec == 123456789,
	      "the one file restored has not the mode, times or bytes the version has");
	/* NEVER OVER WHAT IS THERE: a file, a directory in use, a dangling link. */
	CHECK(fzn_file_catalog_restore_part(&s, 1, "plain", at("place/there"), NULL, NULL, NULL, &rr)
	                      == FZN_FILE_CATALOG_ERR_TARGET
	              && fzn_file_catalog_restore_part(&s, 1, "sub", at("place/busy"), NULL, NULL, NULL, &rr)
	                         == FZN_FILE_CATALOG_ERR_TARGET
	              && fzn_file_catalog_restore_part(&s, 1, "sub", at("place/there"), NULL, NULL, NULL, &rr)
	                         == FZN_FILE_CATALOG_ERR_TARGET
	              && fzn_file_catalog_restore_part(&s, 1, "plain", at("place/busy"), NULL, NULL, NULL, &rr)
	                         == FZN_FILE_CATALOG_ERR_TARGET,
	      "a path was restored over something there");
	CHECK(symlink("nowhere", at("place/gone")) == 0
	              && fzn_file_catalog_restore_part(&s, 1, "plain", at("place/gone"), NULL, NULL, NULL, &rr)
	                         == FZN_FILE_CATALOG_ERR_TARGET
	              && lstat(at("place/nowhere"), &sb) != 0,
	      "a file was restored through a symlink there");
	n = 0;
	if ((fd = open(at("place/there"), O_RDONLY)) >= 0) {
		n = (int)read(fd, buf, sizeof(buf));
		(void)close(fd);
	}
	CHECK(n == 4 && memcmp(buf, "mine", 4) == 0, "what was there was written over");
	CHECK(fzn_file_catalog_restore_part(&s, 1, "pla", at("place/none"), NULL, NULL, NULL, &rr)
	                      == FZN_FILE_CATALOG_ERR_NO_PATH
	              && fzn_file_catalog_restore_part(&s, 1, "sub/no", at("place/none"), NULL, NULL, NULL, &rr)
	                         == FZN_FILE_CATALOG_ERR_NO_PATH
	              && fzn_file_catalog_restore_part(&s, 1, "plain", at("place/no/such"), NULL, NULL, NULL, &rr)
	                         == FZN_FILE_CATALOG_ERR_STORE
	              && lstat(at("place/none"), &sb) != 0,
	      "a path the version has not, or a place that is not there, was not refused, or something was made");
	/* A DIRECTORY, everything in it and nothing beside: scanned again it is
	 * that directory of the version, in every attribute. */
	CHECK(fzn_file_catalog_restore_part(&s, 1, "sub", at("place/sub"), on_unset, NULL, NULL, &rr) == FZN_FILE_CATALOG_OK
	              && rr.entries == 5u,
	      "a directory of a version was not restored alone");
	CHECK(stat(at("place/sub/plain-third"), &sb) == 0 && sb.st_nlink == 1 && sb.st_size == 7
	              && lstat(at("place/plain"), &first) != 0,
	      "a name hard-linked out of the directory is not a file of its own, or something beside it was made");
	CHECK(open_store(&t, "part-store") && scan(&t, "place/sub", 0, &err, &res) == 1, "the directory restored did not scan");
	{
		static const char *const INSIDE[][2] = {
			{ "sub", "" }, { "sub/deeper", "deeper" }, { "sub/link", "link" }, { "sub/x", "x" }
		};

		for (size_t i = 0; i < 4u; i++) {
			memset(&was, 0, sizeof(was));
			memset(&now, 0, sizeof(now));
			CHECK(find(&s, 1, INSIDE[i][0], &was) && find(&t, 1, INSIDE[i][1], &now)
			              && !(fzn_file_catalog_differs(&was, &now) & FZN_FILE_CATALOG_DIFF_STATE),
			      "a path of the directory restored is not as the version has it");
			fzn_file_catalog_entry_free(&was);
			fzn_file_catalog_entry_free(&now);
		}
	}
	fzn_file_catalog_store_close(&t);
	/* INTO AN EMPTY DIRECTORY for a directory, as the whole version goes. */
	CHECK(mkdir(at("place/empty"), 0755) == 0
	              && fzn_file_catalog_restore_part(&s, 1, "sub/deeper", at("place/empty"), on_unset, NULL, NULL, &rr)
	                         == FZN_FILE_CATALOG_OK
	              && stat(at("place/empty"), &sb) == 0 && (sb.st_mode & 07777) == 0555,
	      "a directory was not restored into an empty one, its own mode set");
	fzn_file_catalog_store_close(&s);
}

/* ONE LETTER OF `name` CHANGED in a version's file, which every frame's own
 * checks let pass. */
static int damage(const char *version, const char *name)
{
	static uint8_t all[1 << 20];
	uint8_t *hit = NULL;
	ssize_t n;
	int fd;

	(void)chmod(at(version), 0600);
	if ((fd = open(at(version), O_RDWR)) < 0)
		return 0;
	n = pread(fd, all, sizeof(all), 0);
	if (n > 0 && (hit = memmem(all, (size_t)n, name, strlen(name)))) {
		*hit ^= 1u;
		if (pwrite(fd, hit, 1, hit - all) != 1)
			hit = NULL;
	}
	(void)close(fd);
	return hit != NULL;
}

/* THE LAST VERSION DAMAGED, sec 2440: every scan after it failed, or wrote a
 * delta nobody could read; now the next is whole, and the one after it goes on
 * from there. */
static void test_a_damaged_last(void)
{
	fzn_file_catalog_store_t d, w;
	fzn_file_catalog_scan_result_t rd, rw;
	fzn_file_catalog_restore_result_t rr;
	fzn_file_catalog_err_t err;
	uint64_t entries = 0;
	char name[64];

	CHECK(mkdir(at("dl"), 0755) == 0, "the damaged tree would not be made");
	for (int i = 0; i < 40; i++) {
		(void)snprintf(name, sizeof(name), "dl/file%02d", i);
		put(name, name, strlen(name));
	}
	CHECK(open_store(&d, "dlstore") && open_store(&w, "dlwhole"), "the damaged tree's stores would not open");
	CHECK(scan(&d, "dl", 0, &err, &rd) == 1, "the damaged tree's first scan");
	CHECK(damage("dlstore/versions/000000000001", "file39"), "the last version would not be damaged");
	put("dl/file05", "other bytes", 11);
	CHECK(scan(&d, "dl", 0, &err, &rd) == 2 && err == FZN_FILE_CATALOG_OK && !rd.delta
	              && rd.walk_why == FZN_FILE_CATALOG_WALK_DAMAGED,
	      "a scan after a damaged version made no whole one, or did not say why");
	CHECK(scan(&w, "dl", 0, &err, &rw) == 1 && same_but_atime(&d, 2, &w, 1, &entries) && entries == 41u,
	      "the version after a damaged one is not what a first scan writes");
	CHECK(fzn_file_catalog_restore(&d, 2, at("dl-back"), NULL, NULL, &rr) == FZN_FILE_CATALOG_OK,
	      "the version after a damaged one was not restored");
	put("dl/file06", "other bytes", 11);
	CHECK(scan(&d, "dl", 0, &err, &rd) == 3 && rd.delta && rd.depth == 1, "no delta stands on the whole version written");
	/* DAMAGED WITH NOTHING CHANGED in the tree: still replaced. */
	CHECK(damage("dlstore/versions/000000000002", "file20"), "the whole version would not be damaged");
	CHECK(scan(&d, "dl", 0, &err, &rd) == 4 && !rd.delta, "a damaged version under the last was not replaced");
	fzn_file_catalog_store_close(&d);
	fzn_file_catalog_store_close(&w);
}

static void test_deltas(void)
{
	fzn_file_catalog_store_t d, w;
	fzn_file_catalog_scan_result_t rd, rw;
	fzn_file_catalog_restore_result_t rr;
	fzn_file_catalog_err_t err;
	uint64_t entries = 0;
	char name[64];

	CHECK(mkdir(at("dt"), 0755) == 0, "the delta tree would not be made");
	for (int i = 0; i < 4; i++) {
		(void)snprintf(name, sizeof(name), "dt/d%d", i);
		CHECK(mkdir(at(name), 0755) == 0, "a directory of the delta tree would not be made");
		for (int k = 0; k < 15; k++) {
			(void)snprintf(name, sizeof(name), "dt/d%d/f%02d", i, k);
			put(name, name, strlen(name));
		}
	}
	CHECK(open_store(&d, "dstore") && open_store(&w, "wstore"), "the delta stores would not open");
	d.deltas_max = 2u;
	d.delta_share = 50u;
	w.deltas_max = 0u;
	CHECK(scan(&d, "dt", 0, &err, &rd) == 1 && rd.depth == 0 && scan(&w, "dt", 0, &err, &rw) == 1,
	      "the first scans were not whole versions");
	/* A FILE'S BYTES, A MODE, ONE GONE, ONE NEW, AND ONE NOT READ. */
	put("dt/d1/f03", "other bytes", 11);
	(void)chmod(at("dt/d2/f07"), 0600);
	(void)unlink(at("dt/d0/f00"));
	put("dt/d3/new", "new", 3);
	if (geteuid() != 0)
		(void)chmod(at("dt/d3/f14"), 0);
	err = FZN_FILE_CATALOG_OK;
	CHECK(scan(&d, "dt", 0, &err, &rd) == 2 && rd.delta && rd.depth == 1, "version 2 was not a delta on 1");
	CHECK(scan(&w, "dt", 0, &err, &rw) == 2 && !rw.delta && rw.depth == 0, "the whole store's version 2 was a delta");
	CHECK(same_but_atime(&d, 2, &w, 2, &entries) && entries == 65u,
	      "a delta read whole is not the version a whole scan writes");
	CHECK(own_bytes(&d, 2) * 4u < own_bytes(&w, 2), "a delta of a few paths was not a fraction of the whole");
	{
		fzn_file_catalog_reader_t r;
		fzn_file_catalog_entry_t *e;

		CHECK(fzn_file_catalog_reader_open(&d, 2, &r) == FZN_FILE_CATALOG_OK && r.base_number == 1 && r.depth == 1,
		      "version 2 did not say its base");
		while (fzn_file_catalog_reader_next(&r, &e) == 1)
			CHECK(strcmp(e->path, "d0/f00") != 0, "a path gone in the delta was read from its base");
		fzn_file_catalog_reader_close(&r);
	}
	(void)chmod(at("dt/d3/f14"), 0644);
	/* A SECOND DELTA, ON THE FIRST; THEN WHOLE, AS TWO ARE KEPT. */
	(void)chmod(at("dt/d2/f07"), 0640);
	CHECK(scan(&d, "dt", 0, &err, &rd) == 3 && rd.depth == 2 && scan(&w, "dt", 0, &err, &rw) == 3,
	      "version 3 was not a delta two deep");
	CHECK(same_but_atime(&d, 3, &w, 3, &entries), "a delta on a delta read whole is not the whole version");
	(void)chmod(at("dt/d2/f07"), 0644);
	CHECK(scan(&d, "dt", 0, &err, &rd) == 4 && rd.depth == 0 && scan(&w, "dt", 0, &err, &rw) == 4,
	      "version 4 was not whole after two deltas");
	CHECK(same_but_atime(&d, 4, &w, 4, &entries), "the whole version after deltas is not the whole scan's");
	/* PAST THE SHARE: half the files' modes moved. */
	(void)chmod(at("dt/d2/f07"), 0600);
	CHECK(scan(&d, "dt", 0, &err, &rd) == 5 && rd.depth == 1 && scan(&w, "dt", 0, &err, &rw) == 5,
	      "version 5 was not a delta");
	for (int i = 0; i < 3; i++)
		for (int k = 0; k < 15; k++) {
			(void)snprintf(name, sizeof(name), "dt/d%d/f%02d", i, k);
			(void)chmod(at(name), 0604);
		}
	CHECK(scan(&d, "dt", 0, &err, &rd) == 6 && rd.delta && rd.depth == 0 && scan(&w, "dt", 0, &err, &rw) == 6,
	      "a delta past its share of the paths was not written whole");
	CHECK(same_but_atime(&d, 6, &w, 6, &entries), "a delta written whole is not the whole scan's version");
	{
		struct stat st;

		CHECK(stat(at("dstore/versions/.delta"), &st) != 0 && stat(at("dstore/versions/.making"), &st) != 0,
		      "a delta written whole left a working file");
	}
	/* EVERY EARLIER VERSION STILL READ AS IT WAS. */
	CHECK(same_but_atime(&d, 2, &w, 2, &entries) && same_but_atime(&d, 5, &w, 5, &entries),
	      "an earlier delta no longer reads as it was");
	/* A DELTA RESTORED, and its tree scanned again the same. */
	CHECK(fzn_file_catalog_restore(&d, 3, at("dt-back"), on_unset, NULL, &rr) == FZN_FILE_CATALOG_OK
	              && rr.entries == 65u,
	      "a delta two deep would not restore");
	{
		fzn_file_catalog_store_t t;
		fzn_file_catalog_scan_result_t rt;

		CHECK(open_store(&t, "dback-store") && scan(&t, "dt-back", 0, &err, &rt) == 1,
		      "the restored delta would not scan");
		CHECK(same_versions(&d, 3, &t, 1), "a delta restored is not the tree it was");
		fzn_file_catalog_store_close(&t);
	}
	/* ONE DIRECTORY OF THAT DELTA, sec 2134. */
	{
		struct stat st;

		CHECK(fzn_file_catalog_restore_part(&d, 3, "d2", at("dt-part"), on_unset, NULL, NULL, &rr)
		                      == FZN_FILE_CATALOG_OK
		              && rr.entries == 16u && stat(at("dt-part/f07"), &st) == 0 && (st.st_mode & 07777) == 0640
		              && stat(at("dt-part/f14"), &st) == 0,
		      "a directory was not restored out of a delta");
	}
	/* A BASE WRITTEN OVER: the delta on it refused, not read as another. */
	{
		char from[512], to[512];
		int in, out;
		ssize_t n;
		uint8_t buf[65536];
		fzn_file_catalog_reader_t r;
		fzn_file_catalog_entry_t *e;
		int rc;

		(void)snprintf(from, sizeof(from), "%s", at("wstore/versions/000000000001"));
		(void)snprintf(to, sizeof(to), "%s", at("dstore/versions/000000000001"));
		(void)chmod(to, 0600);
		in = open(from, O_RDONLY);
		out = open(to, O_WRONLY | O_TRUNC);
		while (in >= 0 && out >= 0 && (n = read(in, buf, sizeof(buf))) > 0)
			if (write(out, buf, (size_t)n) != n)
				break;
		if (in >= 0)
			(void)close(in);
		if (out >= 0)
			(void)close(out);
		CHECK(fzn_file_catalog_reader_open(&d, 2, &r) == FZN_FILE_CATALOG_OK, "the delta would not open");
		while ((rc = fzn_file_catalog_reader_next(&r, &e)) == 1)
			;
		CHECK(rc == FZN_FILE_CATALOG_ERR_DAMAGED, "a delta read over a base written over was not refused");
		fzn_file_catalog_reader_close(&r);
		CHECK(fzn_file_catalog_restore(&d, 2, at("dt-never"), NULL, NULL, &rr) == FZN_FILE_CATALOG_ERR_DAMAGED,
		      "a delta over a base written over was restored");
	}
	fzn_file_catalog_store_close(&d);
	fzn_file_catalog_store_close(&w);
}

/* WHAT IS REFUSED, and what is said. */
static void test_refusals(void)
{
	fzn_file_catalog_store_t s;
	fzn_file_catalog_scan_result_t res;
	fzn_file_catalog_restore_result_t rr;
	fzn_file_catalog_err_t err;
	uint64_t whole;
	char whole_path[64];
	int fd;

	/* ANOTHER ROOT into the same store. */
	CHECK(open_store(&s, "store"), "the store would not open");
	(void)mkdir(at("elsewhere"), 0700);
	CHECK(scan(&s, "elsewhere", 0, &err, &res) == 0 && err == FZN_FILE_CATALOG_ERR_ROOT,
	      "a second root went into one store");
	/* A ROOT NOT THERE is the caller's mistake, whatever the log did to
	 * errno on the way, sec 2065. */
	CHECK(scan(&s, "not-there", 0, &err, &res) == 0 && err == FZN_FILE_CATALOG_ERR_MALFORMED,
	      "a root not there was not called malformed");
	fzn_file_catalog_store_close(&s);
	/* A STORE NOT THERE, not to be made: absent, not a store fault. */
	{
		fzn_file_catalog_store_t none;

		memset(&none, 0, sizeof(none));
		none.log = LOG_OF;
		CHECK(fzn_file_catalog_store_open(&none, at("no-store"), 0, &hash, &aead, &rng)
		              == FZN_FILE_CATALOG_ERR_ABSENT,
		      "a store not there was not called absent");
	}
	/* A STORE OTHERS CAN READ. */
	(void)chmod(at("store"), 0750);
#ifdef FZN_FLOG_ON
	seen.store_err = 0;
#endif
	CHECK(!open_store(&s, "store"), "a store others can reach was opened");
#ifdef FZN_FLOG_ON
	CHECK(seen.store_err >= 1, "a store refused was not logged as an error under file_catalog/store");
#endif
	(void)chmod(at("store"), 0700);
	/* A DAMAGED VERSION: refused, and nothing restored from it. */
	CHECK(open_store(&s, "store"), "the store would not open");
	/* THE WHOLE VERSION UNDER 5, a delta (sec 2083): which one depends on
	 * what the scans' access times put past the share. */
	{
		fzn_file_catalog_reader_t r;
		uint32_t depth = 0;

		whole = 5;
		while (fzn_file_catalog_reader_open(&s, whole, &r) == FZN_FILE_CATALOG_OK && r.base_number) {
			whole = r.base_number;
			fzn_file_catalog_reader_close(&r);
		}
		fzn_file_catalog_reader_close(&r);
		CHECK(fzn_file_catalog_version_size(&s, 5, NULL, NULL, &depth) == FZN_FILE_CATALOG_OK && depth >= 1
		              && whole < 5,
		      "version 5 of the history is not a delta");
		(void)snprintf(whole_path, sizeof(whole_path), "store/versions/%012llu", (unsigned long long)whole);
	}
	(void)chmod(at(whole_path), 0600);
	/* ONE LETTER OF A NAME, which every frame's own checks let pass:
	 * only the chain to the end can see it. */
	if ((fd = open(at(whole_path), O_RDWR)) >= 0) {
		static uint8_t all[1 << 20];
		ssize_t n = pread(fd, all, sizeof(all), 0);
		uint8_t *hit = n > 0 ? memmem(all, (size_t)n, "plain-again", 11) : NULL;

		CHECK(hit != NULL, "the version holds no name to change");
		if (hit) {
			*hit = 'q';
			(void)pwrite(fd, hit, 1, hit - all);
		}
		(void)close(fd);
	}
	CHECK(fzn_file_catalog_restore(&s, whole, at("from-damaged"), NULL, NULL, &rr) == FZN_FILE_CATALOG_ERR_DAMAGED
	              && access(at("from-damaged"), F_OK) != 0,
	      "a damaged version was restored, or something made from it");
	/* AND A DELTA ON IT, which reads it. */
	CHECK(fzn_file_catalog_restore(&s, 5, at("from-damaged"), NULL, NULL, &rr) == FZN_FILE_CATALOG_ERR_DAMAGED
	              && access(at("from-damaged"), F_OK) != 0,
	      "a delta on a damaged version was restored, or something made from it");
	fzn_file_catalog_store_close(&s);
	/* WHAT CANNOT BE READ is said, and the version says so. */
	(void)mkdir(at("locked"), 0700);
	put("locked/secret", "s", 1);
	(void)chmod(at("locked/secret"), 0);
	CHECK(open_store(&s, "store-locked"), "a store would not open");
#ifdef FZN_FLOG_ON
	seen.scan_warn = 0;
#endif
	scan(&s, "locked", 0, &err, &res);
	if (geteuid() == 0) {
		skip("root reads a file of mode 0: no unread path to see");
	} else {
		fzn_file_catalog_entry_t e;

		CHECK(err == FZN_FILE_CATALOG_ERR_INCOMPLETE && res.number == 1 && res.unread == 1,
		      "a file that could not be read was not said");
#ifdef FZN_FLOG_ON
		CHECK(seen.scan_warn >= 1, "a path not read was not logged as a warning under file_catalog/scan");
		seen.restore_warn = 0;
#endif
		CHECK(find(&s, 1, "secret", &e) && e.content == FZN_FILE_CATALOG_CONTENT_UNREAD,
		      "the unread file's entry does not say its bytes were not read");
		fzn_file_catalog_entry_free(&e);
		CHECK(fzn_file_catalog_restore(&s, 1, at("locked-again"), NULL, NULL, &rr) == FZN_FILE_CATALOG_ERR_INCOMPLETE
		              && rr.unset >= 2,
		      "a restore of what was not read did not say so");
#ifdef FZN_FLOG_ON
		CHECK(seen.restore_warn >= 2, "what a restore did not set was not logged under file_catalog/restore");
#endif
	}
	fzn_file_catalog_store_close(&s);
	/* DIGESTS ONLY: nothing put, and a restore says the bytes are not here. */
	CHECK(open_store(&s, "store-digests"), "a store would not open");
	scan(&s, "src", 1, &err, &res);
	CHECK(err == FZN_FILE_CATALOG_OK && res.number == 1 && res.pieces_put == 0 && res.bytes_read > 0,
	      "a scan of digests only put bytes");
	CHECK(fzn_file_catalog_restore(&s, 1, at("from-digests"), NULL, NULL, &rr) == FZN_FILE_CATALOG_ERR_INCOMPLETE
	              && rr.unset >= 4,
	      "a restore from digests said nothing of the missing bytes");
	fzn_file_catalog_store_close(&s);
}

int main(void)
{
	const char *tmp = getenv("TMPDIR");

	(void)snprintf(base, sizeof(base), "%s/fzn-catalog-XXXXXX", tmp && *tmp ? tmp : "/tmp");
	if (!mkdtemp(base)) {
		fprintf(stderr, "file_catalog_test: no scratch directory\n");
		return 1;
	}
#ifdef FZN_FLOG_ON
	init_flog_t(&the_log);
	the_log.name = NULL;
	the_log.accepted_msg_type = FLOG_ACCEPT_DEEP_DEBUG;
	the_log.output_func = capture;
#endif
	fzn_hash_monocypher_init(&hash);
	fzn_aead_monocypher_init(&aead);
	fzn_random_system_init(&rng);
	umask(022);
	test_round_trip();
	test_identity();
	test_history();
	test_stepped();
	test_link_groups_unbounded();
	test_scan_stepped();
	test_a_scan_that_waited();
	test_own_store();
	test_deltas();
	test_a_damaged_last();
	test_part();
	test_refusals();
#ifdef FZN_FLOG_ON
	CHECK(seen.scan_info >= 1, "a scan was not logged at info under file_catalog/scan");
	CHECK(seen.scan_debug >= 1, "a path new or changed was not logged at debug under file_catalog/scan");
	CHECK(seen.scan_trace >= 1, "a piece put was not logged at trace under file_catalog/scan");
	CHECK(seen.store_debug >= 1, "the newest version found was not logged at debug under file_catalog/store");
	CHECK(seen.store_warn_or_note >= 1, "a working version let go was not logged under file_catalog/store");
#endif
	CHECK(remove_scratch(), "the scratch directory was not removed whole");
	printf("file_catalog_test: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
