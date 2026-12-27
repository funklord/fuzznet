/*
 * A fuzz harness for the file catalog's versions, `file_catalog/version.h`,
 * read and restored: sec 2132.
 *
 * WHY THIS ONE. A version is a file, and one pulled from another host
 * (sec 2056) is that host's: its paths, its types, its links, its layout and
 * its numbers are whatever it wrote, and the restore acts on them, perhaps as
 * root. The digests over it are the writer's own, so they say it arrived
 * whole and nothing of what it says.
 *
 * THE VERSION LIES IN TWO WAYS. Its entries are drawn from paths that climb,
 * pass through a link, repeat and disagree, with numbers at the ends of their
 * ranges, written by the writer itself; and its frames are then bent, dropped,
 * repeated and swapped, with the chain and the end made to agree again, so the
 * reader's own checks and not the digest are what is asked. Half are a delta on
 * a version written the same way.
 *
 * THE PROPERTY: the reading ends, as does the restore, each with an answer the
 * header names; and NOTHING OUTSIDE THE TARGET IS TOUCHED -- the directory the
 * target is in holds what it held, and the file and directory beside the target,
 * which the lying paths and links name, are as they were.
 *
 * FLOORS: a run where few versions read whole, few were refused, or few paths
 * were made has not tested what it claims.
 */
#define _GNU_SOURCE

#include "../file_catalog.h"
#include "../version.h"

#include "../../wire/generated/file_catalog_row.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../../session/aead_monocypher.h"
#include "../../session/hash_monocypher.h"
#include "../../session/random_system.h"

#define FUZZ_DEFAULT_CASES 6000u
#define FUZZ_MIN_CASES 300u
/* HOW LONG ONE CASE MAY TAKE: a loop without end is an alarm, not a wait. */
#define FUZZ_CASE_S 60u

static fzn_hash_ops_t hash;
static fzn_aead_ops_t aead;
static fzn_random_ops_t rng_ops;
static char base[256];

static uint64_t rng;

static uint32_t next(void)
{
	rng ^= rng << 13;
	rng ^= rng >> 7;
	rng ^= rng << 17;
	return (uint32_t)(rng >> 32);
}

static uint32_t below(uint32_t n)
{
	return n ? next() % n : 0u;
}

static const char *at(const char *rel)
{
	static char p[8][512];
	static unsigned k;

	k = (k + 1u) % 8u;
	(void)snprintf(p[k], sizeof(p[k]), "%s/%s", base, rel);
	return p[k];
}

static struct {
	unsigned long whole, refused, made, bent, deltas, linked, no_path;
} cov;

/* ---- what is outside the target ------------------------------------------- */

static int rm_one(const char *path, const struct stat *st, int flag, struct FTW *ftw)
{
	(void)st;
	(void)ftw;
	return flag == FTW_DP || flag == FTW_D || flag == FTW_DNR ? rmdir(path) : unlink(path);
}

static int open_up(const char *path, const struct stat *st, int flag, struct FTW *ftw)
{
	(void)st;
	(void)ftw;
	if (flag == FTW_D || flag == FTW_DNR)
		(void)chmod(path, 0700);
	return 0;
}

/* REMOVED, what this process made under its own scratch alone. */
static void clear(const char *rel)
{
	struct stat st;

	if (!strstr(base, "/fzn-version-fuzz-") || !*rel)
		return;
	if (lstat(at(rel), &st) != 0)
		return;
	/* TWICE: a directory of mode 0 is opened up only once it is met. */
	for (int i = 0; i < 4 && lstat(at(rel), &st) == 0; i++) {
		(void)nftw(at(rel), open_up, 32, FTW_PHYS);
		(void)nftw(at(rel), rm_one, 32, FTW_PHYS | FTW_DEPTH);
	}
}

/* THE NEIGHBOUR the paths climb to: a directory with one file in it. */
static int neighbour(void)
{
	int fd;

	if (mkdir(at("beside"), 0755) != 0 || (fd = open(at("beside/kept"), O_WRONLY | O_CREAT | O_EXCL, 0640)) < 0)
		return 0;
	return write(fd, "kept", 4u) == 4 && close(fd) == 0;
}

static int entries_of(const char *rel, const char *const *want, size_t n_want)
{
	DIR *d = opendir(*rel ? at(rel) : base);
	const struct dirent *de;
	size_t n = 0, i;
	int ok = d != NULL;

	while (d && (de = readdir(d)) != NULL) {
		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
			continue;
		for (i = 0; i < n_want && strcmp(want[i], de->d_name) != 0; i++)
			;
		if (i == n_want) {
			printf("version_fuzz: \"%s\" was made in \"%s\"\n", de->d_name, rel);
			ok = 0;
		}
		n++;
	}
	if (d)
		(void)closedir(d);
	return ok && n <= n_want;
}

static int outside_as_it_was(const struct stat *dir_was, const struct stat *file_was)
{
	static const char *const TOP[] = { "beside", "store", "target" };
	static const char *const BESIDE[] = { "kept" };
	struct stat st;
	char got[8];
	int fd = open(at("beside/kept"), O_RDONLY | O_NOFOLLOW);
	const ssize_t n = fd >= 0 ? read(fd, got, sizeof(got)) : -1;

	if (fd >= 0)
		(void)close(fd);
	if (!entries_of("", TOP, 3u) || !entries_of("beside", BESIDE, 1u))
		return 0;
	if (n != 4 || memcmp(got, "kept", 4u) != 0) {
		printf("version_fuzz: the file beside the target was written\n");
		return 0;
	}
	if (lstat(at("beside/kept"), &st) != 0 || st.st_mode != file_was->st_mode || st.st_nlink != 1u
	    || st.st_mtime != file_was->st_mtime || st.st_uid != file_was->st_uid) {
		printf("version_fuzz: the file beside the target was changed\n");
		return 0;
	}
	/* THE DIRECTORY ALL OF THEM ARE IN, mkdtemp's: a restore that took it for
	 * the target sets its attributes, the version's root's. */
	if (lstat(base, &st) != 0 || (st.st_mode & 07777u) != 0700u || st.st_uid != geteuid()) {
		printf("version_fuzz: the directory the target is in was changed\n");
		return 0;
	}
	if (lstat(at("beside"), &st) != 0 || st.st_mode != dir_was->st_mode || st.st_mtime != dir_was->st_mtime) {
		printf("version_fuzz: the directory beside the target was changed\n");
		return 0;
	}
	return 1;
}

/* ---- the version ----------------------------------------------------------- */

static const char *const PATHS[] = {
	"", "a", "b", "c", "a/x", "a/y", "a/x/deep", "b/x", "l", "l/x", "l/kept", "l2", "l2/y", "..", "../beside/kept",
	"a/../../beside/kept", "./a", "a//x", "/etc/none", "a/", "../beside/new", "l/new", "c/x", "d", "e", "beside",
	"a/..", "a/.", ".", "f", "g", "h",
};
static const char *const TARGETS[] = { "../beside", "../beside/kept", "a", ".", "..", "/", "l", "l2", "", "nowhere" };
static const uint64_t NUMBERS[] = {
	0u, 1u, 2u, 3u, 64u, 4096u, 65535u, 0xffffffffu, (uint64_t)1u << 40, ((uint64_t)1u << 61) + 1u,
	((uint64_t)1u << 62) - 1u, ((uint64_t)1u << 63) - 1u, (uint64_t)1u << 63, UINT64_MAX - 1u, UINT64_MAX,
};

/* HALF THE VERSIONS name only paths a version may, so they are read whole and
 * the restore is what is asked; the lies are then their types and links. */
#define PLAIN_PATHS 13u
static const char *const PLAIN[PLAIN_PATHS] = { "", "a", "a/x", "a/y", "b", "b/x", "c", "d", "e", "l", "l/new", "l2", "l2/y" };
static int plain;

static uint64_t number(void)
{
	return below(3u) ? below(6u) : NUMBERS[below(sizeof(NUMBERS) / sizeof(NUMBERS[0]))];
}

static int by_path(const void *a, const void *b)
{
	const char *x = *(const char *const *)a, *y = *(const char *const *)b;

	return fzn_file_catalog_path_cmp(x, strlen(x), y, strlen(y));
}

static void an_entry(fzn_file_catalog_entry_t *e, const char *path, fzn_file_catalog_extent_t extents[4],
                     fzn_file_catalog_piece_t pieces[4], fzn_file_catalog_xattr_t xattrs[2])
{
	size_t i, k;

	memset(e, 0, sizeof(*e));
	e->path = (char *)path;
	e->path_len = strlen(path);
	e->target = (char *)"";
	e->type = (fzn_file_catalog_type_t)(1u + below(below(3u) ? 3u : 7u));
	if (!*path && below(8u))
		e->type = FZN_FILE_CATALOG_DIRECTORY;
	if ((path[0] == 'l') && !strchr(path, '/') && below(4u))
		e->type = FZN_FILE_CATALOG_SYMLINK;
	if ((!strcmp(path, "a") || !strcmp(path, "b")) && below(4u))
		e->type = FZN_FILE_CATALOG_DIRECTORY;
	if (e->type == FZN_FILE_CATALOG_SYMLINK) {
		e->target = (char *)TARGETS[below(sizeof(TARGETS) / sizeof(TARGETS[0]))];
		e->target_len = strlen(e->target);
	}
	e->mode = below(4u) ? 0755u : below(4096u);
	e->uid = below(2u) ? geteuid() : (uint32_t)number();
	e->gid = below(2u) ? getegid() : (uint32_t)number();
	strcpy(e->user, below(2u) ? "" : "root");
	e->nlink = 1u + below(3u);
	e->link_group = below(2u) ? 0u : below(2u) ? (uint64_t)1u << 62 : number();
	e->inode = number();
	e->device = number();
	e->rdev_major = (uint32_t)number();
	e->rdev_minor = (uint32_t)number();
	e->size = number();
	e->atime.s = (int64_t)number();
	e->mtime.s = (int64_t)number();
	e->mtime.ns = below(1000000000u);
	e->ctime.s = (int64_t)number();
	e->flags_known = (int)below(2u);
	/* NOT IMMUTABLE nor append-only, which nothing here could take away again. */
	e->flags = (uint32_t)number() & ~0x30u;
	e->mount = below(8u) == 0u;
	e->sparse = (int)below(2u);
	e->content = (fzn_file_catalog_content_t)below(4u);
	e->n_extents = below(4u);
	e->n_pieces = below(3u);
	e->n_xattrs = below(3u) ? 0u : below(3u);
	e->extents = extents;
	e->pieces = pieces;
	e->xattrs = xattrs;
	for (i = 0; i < e->n_extents; i++) {
		extents[i].offset = number();
		extents[i].length = number() | 1u;
	}
	for (i = 0; i < e->n_pieces; i++) {
		memset(&pieces[i], 0, sizeof(pieces[i]));
		pieces[i].present = (int)below(2u);
		pieces[i].length = number() | 1u;
		for (k = 0; k < 32u; k++)
			pieces[i].root[k] = (uint8_t)next();
	}
	for (i = 0; i < e->n_xattrs; i++) {
		xattrs[i].name = (char *)(i ? "user.fuzz" : below(2u) ? "user.one" : "trusted.../x");
		xattrs[i].value = (uint8_t *)"value";
		xattrs[i].value_len = below(6u);
	}
}

/* A VERSION WRITTEN, whole, or a delta on `on`. */
static int write_version(fzn_file_catalog_store_t *s, uint64_t n, uint64_t on)
{
	fzn_file_catalog_writer_t w;
	fzn_file_catalog_entry_t e;
	fzn_file_catalog_extent_t extents[4];
	fzn_file_catalog_piece_t pieces[4];
	fzn_file_catalog_xattr_t xattrs[2];
	const char *paths[24];
	size_t i, n_paths = 1u + below(23u);
	uint8_t digest[32];
	uint32_t depth = 0;

	if (on && !fzn_file_catalog_version_tail(s, on, &depth, digest))
		return 0;
	if (on ? !fzn_file_catalog_writer_open_delta(&w, s, n, 1u, 1u, "/somewhere", on, depth + 1u, digest)
	       : !fzn_file_catalog_writer_open(&w, s, n, 1u, 1u, "/somewhere"))
		return 0;
	for (i = 0; i < n_paths; i++)
		paths[i] = i || below(8u) == 0u ? PATHS[below(sizeof(PATHS) / sizeof(PATHS[0]))] : "";
	if (plain) {
		for (i = 0, n_paths = 0; i < PLAIN_PATHS; i++)
			if (!i || below(4u))
				paths[n_paths++] = PLAIN[i];
	} else if (below(8u)) /* in the walk's order, but for a few */
		qsort(paths, n_paths, sizeof(paths[0]), by_path);
	for (i = 0; i < n_paths; i++) {
		int ok;

		if (i && !strcmp(paths[i], paths[i - 1u]) && below(8u))
			continue;
		an_entry(&e, paths[i], extents, pieces, xattrs);
		if (on && below(6u) == 0u)
			ok = fzn_file_catalog_writer_gone(&w, &e);
		else if (below(12u) == 0u)
			ok = fzn_file_catalog_writer_unread(&w, paths[i], strlen(paths[i]), 1 + (int)below(6u), 13);
		else
			ok = fzn_file_catalog_writer_item(&w, &e, NULL);
		/* AN ENTRY THE SCHEMA WILL NOT WRITE: this version ends there. */
		if (!ok) {
			fzn_file_catalog_writer_abandon(&w);
			return 0;
		}
	}
	return fzn_file_catalog_writer_finish(&w, s, n);
}

#define FILE_MAX (1u << 20)
#define FRAMES_MAX 512u

/* ITS FRAMES BENT and the chain made to agree again. */
static int bend_version(const fzn_file_catalog_store_t *s, uint64_t n)
{
	static uint8_t was[FILE_MAX], out[2u * FILE_MAX], chain[32u + FILE_MAX];
	struct {
		size_t at, len;
	} f[FRAMES_MAX];
	size_t n_f = 0, p = 0, len, out_len = 0, i, k;
	uint64_t entries = 0;
	char path[600];
	int fd;
	ssize_t got;

	if (!fzn_file_catalog_version_path(s, path, sizeof(path), n) || (fd = open(path, O_RDONLY)) < 0)
		return 0;
	got = read(fd, was, sizeof(was));
	(void)close(fd);
	len = got > 0 ? (size_t)got : 0u;
	while (p + 5u <= len && n_f + 2u < FRAMES_MAX) {
		const size_t body = (size_t)was[p + 1u] << 24 | (size_t)was[p + 2u] << 16 | (size_t)was[p + 3u] << 8 | was[p + 4u];

		if (body > len - p - 5u)
			return 0;
		f[n_f].at = p;
		f[n_f++].len = 5u + body;
		p += 5u + body;
	}
	if (p != len || n_f < 2u)
		return 0;
	for (k = 1u + below(3u); k; k--) {
		const size_t j = below((uint32_t)(n_f - 1u)), m = 1u + below((uint32_t)(n_f - 1u));

		switch (below(6u)) {
		case 0: /* a frame dropped */
			if (n_f > 2u && j) {
				memmove(&f[j], &f[j + 1u], (n_f - j - 1u) * sizeof(f[0]));
				n_f--;
			}
			break;
		case 1: /* one repeated */
			if (n_f + 1u < FRAMES_MAX) {
				memmove(&f[j + 1u], &f[j], (n_f - j) * sizeof(f[0]));
				n_f++;
			}
			break;
		case 2: /* two swapped, the end left the end */
			if (j && m < n_f - 1u) {
				const size_t a = f[j].at, l = f[j].len;

				f[j] = f[m];
				f[m].at = a;
				f[m].len = l;
			}
			break;
		case 3: /* a frame's kind another's */
			was[f[j].at] = (uint8_t)below(12u);
			break;
		default: /* bits, or a run of one value, in its body */
			if (f[j].len > 5u) {
				const size_t at_byte = f[j].at + 5u + below((uint32_t)(f[j].len - 5u));
				const size_t run = below(2u) ? 1u : 1u + below(8u);
				const uint8_t v = below(2u) ? 0xffu : (uint8_t)next();

				for (i = 0; i < run && at_byte + i < f[j].at + f[j].len; i++)
					was[at_byte + i] = v;
			}
		}
	}
	if (!fzn_file_catalog_chain_start(&hash, chain))
		return 0;
	for (i = 0; i + 1u < n_f; i++) {
		if (out_len + f[i].len > sizeof(out) - 64u || f[i].len > FILE_MAX)
			return 0;
		memcpy(out + out_len, was + f[i].at, f[i].len);
		memcpy(chain + 32u, was + f[i].at, f[i].len);
		if (!fzn_file_catalog_chain_fold(&hash, chain, f[i].len))
			return 0;
		entries += was[f[i].at] == (uint8_t)FZN_FILE_CATALOG_ROW_FRAME_KIND_ENTRY;
		out_len += f[i].len;
	}
	memcpy(out + out_len, was + f[n_f - 1u].at, 5u);
	for (i = 0; i < 8u; i++)
		out[out_len + 5u + i] = (uint8_t)(entries >> (56u - 8u * i));
	memcpy(out + out_len + 13u, chain, 32u);
	out_len += 45u;
	if (unlink(path) != 0 || (fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0400)) < 0)
		return 0;
	got = write(fd, out, out_len);
	(void)close(fd);
	cov.bent++;
	return got == (ssize_t)out_len;
}

static void on_unset(void *ctx, const char *path, fzn_file_catalog_unset_t what, const char *detail, int error)
{
	(void)path;
	(void)what;
	(void)detail;
	(void)error;
	++*(unsigned long *)ctx;
}

static int count_made(const char *path, const struct stat *st, int flag, struct FTW *ftw)
{
	(void)path;
	(void)flag;
	(void)ftw;
	cov.made++;
	cov.linked += S_ISREG(st->st_mode) && st->st_nlink > 1u;
	return 0;
}

static int fuzz_one(unsigned long c)
{
	fzn_file_catalog_store_t s;
	fzn_file_catalog_restore_result_t res;
	fzn_file_catalog_err_t err;
	struct stat dir_was, file_was;
	unsigned long unset = 0;
	uint64_t n = 1;
	int ok;

	rng = (uint64_t)c * 0x9e3779b97f4a7c15ull ^ 0x85ebca6bc2b2ae35ull;
	clear("store");
	clear("target");
	memset(&s, 0, sizeof(s));
	if (fzn_file_catalog_store_open(&s, at("store"), 1, &hash, &aead, &rng_ops) != FZN_FILE_CATALOG_OK) {
		printf("version_fuzz: case %lu: the store would not open\n", c);
		return 0;
	}
	s.delta_share = 100000u; /* a delta stays one */
	if (lstat(at("beside"), &dir_was) != 0 || lstat(at("beside/kept"), &file_was) != 0) {
		printf("version_fuzz: case %lu: nothing is beside the target\n", c);
		return 0;
	}
	(void)alarm(FUZZ_CASE_S);
	plain = (int)below(2u);
	if (write_version(&s, 1u, 0u)) {
		if (below(2u) && write_version(&s, 2u, 1u)) {
			n = 2;
			cov.deltas++;
		}
		if (below(plain ? 6u : 2u) == 0u)
			(void)bend_version(&s, n);
		memset(&res, 0, sizeof(res));
		/* ONE PATH OF IT, or the whole: a path that is no directory is made in
		 * the target's own directory, by the target's name and no other. */
		{
			static const char *const PARTS[] = { "a", "b", "b/x", "c", "d" };
			const uint32_t part = below(24u);

			err = fzn_file_catalog_restore_part(&s, n, part < 5u ? PARTS[part] : "", at("target"), on_unset, NULL, &unset,
			                                    &res);
		}
		if (err == FZN_FILE_CATALOG_OK || err == FZN_FILE_CATALOG_ERR_INCOMPLETE) {
			cov.whole++;
			(void)nftw(at("target"), count_made, 32, FTW_PHYS);
		} else if (err == FZN_FILE_CATALOG_ERR_NO_PATH) {
			cov.no_path++;
		} else if (err == FZN_FILE_CATALOG_ERR_DAMAGED || err == FZN_FILE_CATALOG_ERR_ABSENT) {
			cov.refused++;
		} else {
			printf("version_fuzz: case %lu: a restore said %s\n", c, fzn_file_catalog_err_str(err));
			return 0;
		}
	}
	(void)alarm(0);
	fzn_file_catalog_store_close(&s);
	ok = outside_as_it_was(&dir_was, &file_was);
	if (!ok)
		printf("version_fuzz: case %lu: something outside the target was touched\n", c);
	return ok;
}

int main(int argc, char **argv)
{
	unsigned long cases = FUZZ_DEFAULT_CASES, c;
	const char *tmp = getenv("TMPDIR");
	int ok = 1;

	if (argc > 1)
		cases = strtoul(argv[1], NULL, 10);
	if (cases == 0)
		cases = FUZZ_DEFAULT_CASES;
	if (cases < FUZZ_MIN_CASES) {
		printf("version_fuzz: %lu cases is below FUZZ_MIN_CASES (%u), so this run will not report success.\n", cases,
		       (unsigned)FUZZ_MIN_CASES);
		return 1;
	}
	fzn_hash_monocypher_init(&hash);
	fzn_aead_monocypher_init(&aead);
	fzn_random_system_init(&rng_ops);
	(void)snprintf(base, sizeof(base), "%s/fzn-version-fuzz-XXXXXX", tmp && *tmp ? tmp : "/tmp");
	if (!mkdtemp(base) || !neighbour()) {
		printf("version_fuzz: no scratch directory at %s: %s\n", base, strerror(errno));
		return 1;
	}
	for (c = 0; c < cases && ok; c++)
		if (!(ok = fuzz_one(c + 1u)))
			printf("version_fuzz: FAILED on case %lu\n", c + 1u);
	clear("store");
	clear("target");
	clear("beside");
	if (rmdir(base) != 0) {
		printf("version_fuzz: left %s: %s\n", base, strerror(errno));
		ok = 0;
	}
	if (!ok)
		return 1;
	if (cov.whole < cases / 10u || cov.refused < cases / 10u || cov.made < cases || cov.deltas < cases / 10u
	    || cov.linked < cases / 20u) {
		printf("version_fuzz: REACHED TOO LITTLE -- %lu restored, %lu refused, %lu paths made (%lu linked), %lu deltas, "
		       "%lu bent, in %lu cases\n", cov.whole, cov.refused, cov.made, cov.linked, cov.deltas, cov.bent, cases);
		return 1;
	}
	printf("version_fuzz: %lu cases, %lu versions restored and %lu refused, %lu paths made (%lu linked), %lu deltas, %lu "
	       "bent; nothing outside a target was touched\n", cases, cov.whole, cov.refused, cov.made, cov.linked, cov.deltas,
	       cov.bent);
	return 0;
}
