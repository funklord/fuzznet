/* node backup_file_test -- a host's state in one sealed file and back, sec
 * 1761, over real files in a scratch directory this test makes and removes by
 * name, failing when anything is left. The passphrase is stretched at the
 * least cost there is, so that the suite is not. */
#define _POSIX_C_SOURCE 200809L

#include "../backup_file.h"

#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../../session/aead_monocypher.h"
#include "../../wire/generated/backup_file.h"
#include "../../wire/generated/backup_file_build.h"
#include "../password_monocypher.h"

static int checks, failures;

#define CHECK(cond, what)                                                                 \
	do {                                                                              \
		checks++;                                                                 \
		if (!(cond)) {                                                            \
			failures++;                                                       \
			fprintf(stderr, "  FAIL backup_file_test.c:%d: %s\n", __LINE__, what); \
		}                                                                         \
	} while (0)

/* A PROCESS KILLED AT ANY CALL THAT CHANGES WHAT IS ON THE DISK, sec 2222: each such call of what
 * is under test comes here first, and the `die_at`th is not made, the process ending there. By
 * `unsynced`, how often something was deleted while a name just given was not on the disk: a power
 * cut there may keep the one and lose the other. 0 for the test's own calls. */
static unsigned die_at, calls, unsynced;
static int name_given;

static void changes(int deletes)
{
	if (!die_at)
		return;
	if (deletes && name_given)
		unsynced++;
	if (++calls == die_at)
		_exit(7);
}

int rename(const char *from, const char *to)
{
	changes(0);
	if (die_at)
		name_given = 1;
	return renameat(AT_FDCWD, from, AT_FDCWD, to);
}

int unlink(const char *path)
{
	changes(1);
	return unlinkat(AT_FDCWD, path, 0);
}

int rmdir(const char *path)
{
	changes(1);
	return unlinkat(AT_FDCWD, path, AT_REMOVEDIR);
}

int mkdir(const char *path, mode_t mode)
{
	changes(0);
	return mkdirat(AT_FDCWD, path, mode);
}

int open(const char *path, int flags, ...)
{
	mode_t mode = 0;

	if (flags & O_CREAT) {
		va_list ap;

		va_start(ap, flags);
		mode = (mode_t)va_arg(ap, unsigned);
		va_end(ap);
		changes(0);
	}
	return openat(AT_FDCWD, path, flags, mode);
}

ssize_t write(int fd, const void *bytes, size_t n)
{
	union {
		const void *in;
		void *out;
	} p = { bytes };
	const struct iovec v = { p.out, n };

	changes(0);
	return writev(fd, &v, 1);
}

int fsync(int fd)
{
	name_given = 0;
	return fdatasync(fd);
}

static char base[256];

static const char *at(const char *rel)
{
	static char p[8][512];
	static unsigned k;

	k = (k + 1u) % 8u;
	(void)snprintf(p[k], sizeof(p[k]), "%s/%s", base, rel);
	return p[k];
}

static void put(const char *rel, const void *bytes, size_t n)
{
	FILE *f = fopen(at(rel), "w");

	if (f) {
		(void)fwrite(bytes, 1, n, f);
		(void)fclose(f);
	}
}

static int holds(const char *rel, const void *bytes, size_t n)
{
	uint8_t *buf = malloc(n + 1u);
	FILE *f = fopen(at(rel), "r");
	const int same = f && buf && fread(buf, 1, n + 1u, f) == n && !memcmp(buf, bytes, n);

	if (f)
		(void)fclose(f);
	free(buf);
	return same;
}

/* HOW OFTEN A PASSPHRASE WAS STRETCHED: a taken name is refused before it is. */
static unsigned stretched;

static int stretch_counting(const uint8_t *password, size_t len, const uint8_t salt[FZN_BACKUP_SALT_LEN], uint32_t kib,
                            uint32_t passes, uint8_t key[FZN_AEAD_KEY_LEN])
{
	stretched++;
	return fzn_password_monocypher_key(password, len, salt, kib, passes, key);
}

/* THE NAME TO DROP A FILE AT while a backup is made, as another program might. */
static const char *late_path;

static int stretch_dropping(const uint8_t *password, size_t len, const uint8_t salt[FZN_BACKUP_SALT_LEN], uint32_t kib,
                            uint32_t passes, uint8_t key[FZN_AEAD_KEY_LEN])
{
	FILE *f = fopen(late_path, "w");

	if (f) {
		(void)fputs("mine", f);
		fclose(f);
	}
	return fzn_password_monocypher_key(password, len, salt, kib, passes, key);
}

static int there(const char *rel)
{
	struct stat st;

	return lstat(at(rel), &st) == 0;
}

static int counting(void *ctx, uint8_t *out, size_t n)
{
	static uint8_t next;

	(void)ctx;
	while (n--)
		*out++ = next++;
	return 1;
}

static const char *why;
static size_t files;

/* A HOST THAT GOES ON while its backup is made, sec 2192: what it does as it is asked to stand
 * still, and what is asked of it. */
static int moves_on, stands, went_on, stop_at_stand, stop_at;
static uint64_t last_done, last_total;

static int stepping(void *ctx, uint64_t done, uint64_t total, int quiet)
{
	(void)ctx;
	last_done = done;
	last_total = total;
	if (quiet == FZN_BACKUP_GO_ON) {
		went_on++;
		return 1;
	}
	if (quiet == FZN_BACKUP_STAND) {
		stands++;
		if (moves_on) {
			put("goes/changed", "after", 5u);
			(void)unlink(at("goes/went"));
			(void)unlink(at("goes/dir/inside"));
			(void)rmdir(at("goes/dir"));
			put("goes/new", "new", 3u);
			(void)mkdir(at("goes/dir2"), 0700);
			put("goes/dir2/inside", "two", 3u);
		}
		return !stop_at_stand;
	}
	return !stop_at;
}

/* A FILE AS SOMEBODY WHO KNOWS THE PASSPHRASE MIGHT MAKE ONE BY HAND, of one
 * small file put at `place`. */
static void forged_of(const char *rel, const fzn_aead_ops_t *aead, const char *place, const char *held)
{
	static const uint8_t magic[8] = { 'F', 'Z', 'N', 'B', 'K', 'U', 'P', '\n' }, salt[16] = { 1 };
	uint8_t key[FZN_AEAD_KEY_LEN], nonce[FZN_AEAD_NONCE_LEN] = { 0 }, tag[FZN_AEAD_TAG_LEN], text[512], out[1024];
	uint32_t head = 0, n = 0, m = 0, wrote = 0;
	uint8_t aad[FZN_BACKUP_FILE_HEAD_SIZE_FIXED + 1u];

	(void)fzn_password_monocypher_key((const uint8_t *)"pass", 4u, salt, 8u, 1u, key);
	(void)fzn_backup_file_head_build(out, sizeof(out), magic, 1u, 8u, 1u, salt, &head);
	(void)fzn_backup_file_entry_build(text, sizeof(text), FZN_BACKUP_FILE_KIND_FILE, 0u, strlen(held), (const uint8_t *)place,
	                                  (uint32_t)strlen(place), &n);
	memcpy(text + n, held, strlen(held));
	n += (uint32_t)strlen(held);
	(void)fzn_backup_file_entry_build(text + n, sizeof(text) - n, FZN_BACKUP_FILE_KIND_END, 0u, 0u,
	                                  (const uint8_t *)"", 0u, &m);
	n += m;
	memcpy(aad, out, head);
	aad[head] = 1u;
	(void)aead->seal(aead->ctx, key, nonce, aad, sizeof(aad), text, n, tag);
	(void)fzn_backup_file_piece_build(out + head, sizeof(out) - head, 1u, tag, text, n, &wrote);
	put(rel, out, head + wrote);
}

static void forged(const char *rel, const fzn_aead_ops_t *aead, const char *place)
{
	forged_of(rel, aead, place, "hi");
}

static int unpack(const fzn_backup_t *b, const char *file, const char *pass)
{
	why = NULL;
	return fzn_backup_file_unpack(b, at(file), (const uint8_t *)pass, strlen(pass), &files, &why);
}

/* The file at `from` with byte `i` changed, or cut to `cut`, as `to`. */
static void bent(const char *from, const char *to, size_t i, size_t cut)
{
	static uint8_t all[400000];
	FILE *f = fopen(at(from), "r");
	size_t n = f ? fread(all, 1, sizeof(all), f) : 0u;

	if (f)
		(void)fclose(f);
	if (i < n)
		all[i] ^= 1u;
	put(to, all, cut && cut < n ? cut : n);
}

/* ---- killed at every call, sec 2222 -------------------------------------- */

/* THE THREE STATES there may be after a start, each four files: the host as it was, the backup
 * put aside, and an older one that was waiting. */
static void state_put(const char *core, const char *apart, const char *who)
{
	static const char *const F[] = { "identity", "rows/a", "rows/b", "line" };
	char rel[128], text[64];
	size_t i;

	(void)mkdir(at(core), 0700);
	(void)snprintf(rel, sizeof(rel), "%s/rows", core);
	(void)mkdir(at(rel), 0700);
	(void)mkdir(at(apart), 0700);
	for (i = 0; i < 4u; i++) {
		(void)snprintf(rel, sizeof(rel), "%s/%s", i == 3u ? apart : core, F[i]);
		(void)snprintf(text, sizeof(text), "%s %s", who, F[i]);
		put(rel, text, strlen(text));
	}
	/* AND ONE ONLY IT HAS, which a mixture would show. */
	(void)snprintf(rel, sizeof(rel), "%s/only-%s", core, who);
	put(rel, who, strlen(who));
}

static int state_is(const char *core, const char *apart, const char *who)
{
	static const char *const F[] = { "identity", "rows/a", "rows/b", "line" };
	static const char *const WHO[] = { "was", "new", "older" };
	char rel[128], text[64];
	size_t i;

	for (i = 0; i < 4u; i++) {
		(void)snprintf(rel, sizeof(rel), "%s/%s", i == 3u ? apart : core, F[i]);
		(void)snprintf(text, sizeof(text), "%s %s", who, F[i]);
		if (!holds(rel, text, strlen(text)))
			return 0;
	}
	for (i = 0; i < 3u; i++) {
		(void)snprintf(rel, sizeof(rel), "%s/only-%s", core, WHO[i]);
		if (there(rel) != !strcmp(WHO[i], who))
			return 0;
	}
	return 1;
}

/* WHAT NO START LEAVES: a restore's own directories, in either. */
static int state_tidy(const char *core, const char *apart)
{
	static const char *const D[] = { ".restore-new", ".restore-old", ".restored", ".restoring" };
	char rel[128];
	size_t i;

	for (i = 0; i < 8u; i++) {
		(void)snprintf(rel, sizeof(rel), "%s/%s", i < 4u ? core : apart, D[i % 4u]);
		if (there(rel))
			return 0;
	}
	return 1;
}

/* `dir` and all under it gone, by the names these tests give and no other. */
static void state_gone(const char *core, const char *apart)
{
	static const char *const IN[] = { "", "/.restore-new", "/.restore-old", "/.restored", "/.restoring" };
	static const char *const F[] = { "identity", "rows/a", "rows/b", "rows", "line", "only-was", "only-new", "only-older",
		                         ".backup-made", ".restored-fresh", ".unheard" };
	char rel[160];
	size_t i, k;

	for (i = sizeof(IN) / sizeof(IN[0]); i--;) {
		for (k = 0; k < 2u * (sizeof(F) / sizeof(F[0])); k++) {
			(void)snprintf(rel, sizeof(rel), "%s%s/%s", k & 1u ? apart : core, IN[i], F[k / 2u]);
			(void)unlinkat(AT_FDCWD, at(rel), !strcmp(F[k / 2u], "rows") ? AT_REMOVEDIR : 0);
		}
		(void)snprintf(rel, sizeof(rel), "%s%s", core, IN[i]);
		(void)rmdir(at(rel));
		(void)snprintf(rel, sizeof(rel), "%s%s", apart, IN[i]);
		(void)rmdir(at(rel));
	}
}

enum killed_in { KILLED_UNPACKING, KILLED_DROPPING, KILLED_SETTLING };

/* A HOST WITH `waiting` a backup put aside, killed at the `n`th call of what `in` says: 1 while
 * there is an `n`th. `*ends` counts what the start after it came to: the host as it was, or one
 * of the backups, and 0 for anything between. */
static int killed_at(const fzn_backup_t *like, enum killed_in in, int two, int waiting, unsigned n, unsigned ends[4],
                     unsigned *cut_short)
{
	char core[300], apart[300];
	fzn_backup_t b = *like;
	int status = 0, died;
	pid_t pid;

	state_put("kill", two ? "kill-store" : "kill", "was");
	(void)snprintf(core, sizeof(core), "%s/kill", base);
	(void)snprintf(apart, sizeof(apart), "%s/kill-store", base);
	b.core = core;
	b.apart = two ? apart : NULL;
	if (waiting)
		CHECK(unpack(&b, two ? "kill-older-2" : "kill-older-1", "pass"), "fixture: a backup put aside");
	pid = fork();
	if (!pid) {
		int ok;

		die_at = n;
		ok = in == KILLED_UNPACKING ? unpack(&b, two ? "kill-new-2" : "kill-new-1", "pass")
		     : in == KILLED_DROPPING
		             ? fzn_backup_file_drop(core, b.apart)
		             : fzn_backup_file_settle(core, b.apart, &why) == 1;
		_exit(!ok ? 9 : unsynced ? 8 : 0);
	}
	if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) {
		CHECK(0, "fixture: the process to be killed did not run");
		return 0;
	}
	died = WEXITSTATUS(status) == 7;
	*cut_short += WEXITSTATUS(status) == 8;
	CHECK(WEXITSTATUS(status) != 9, "fixture: what was not killed did not end well");
	/* THE NEXT START, and the one after it finds nothing more to do. */
	if (fzn_backup_file_settle(core, b.apart, &why) < 0 || fzn_backup_file_settle(core, b.apart, &why) != 0
	    || !state_tidy("kill", two ? "kill-store" : "kill"))
		ends[0]++;
	else if (state_is("kill", two ? "kill-store" : "kill", "was"))
		ends[1]++;
	else if (state_is("kill", two ? "kill-store" : "kill", "new"))
		ends[2]++;
	else if (state_is("kill", two ? "kill-store" : "kill", "older"))
		ends[3]++;
	else
		ends[0]++;
	state_gone("kill", "kill-store");
	CHECK(!there("kill") && !there("kill-store"), "fixture: something a host killed left was not known by name");
	return died;
}

static void killed_everywhere(const fzn_backup_t *like)
{
	static const char *const MADE[] = { "kill-older-1", "kill-older-2", "kill-new-1", "kill-new-2" };
	char core[300], apart[300];
	unsigned i, n;
	int two;

	(void)snprintf(core, sizeof(core), "%s/from", base);
	(void)snprintf(apart, sizeof(apart), "%s/from-store", base);
	for (i = 0; i < 4u; i++) {
		fzn_backup_t b = *like;
		uint64_t bytes = 0;

		two = (int)(i & 1u);
		state_put("from", two ? "from-store" : "from", i < 2u ? "older" : "new");
		b.core = core;
		b.apart = two ? apart : NULL;
		CHECK(fzn_backup_file_make(&b, at(MADE[i]), (const uint8_t *)"pass", 4u, &files, &bytes, &why),
		      "fixture: a backup of four files");
		state_gone("from", "from-store");
	}
	for (two = 0; two < 2; two++) {
		unsigned ends[4], cut = 0;

		/* A RESTORE'S HOST USED WHILE IT WAS UNPACKED: let go, and killed in it. Deleted under
		 * the name that says it is whole, half of it was put in the host's place. */
		memset(ends, 0, sizeof(ends));
		for (n = 1u; killed_at(like, KILLED_DROPPING, two, 1, n, ends, &cut); n++)
			;
		CHECK(n > 5u && !ends[0], "a host killed as it let a restore go started as half a backup");
		CHECK(ends[1] && !ends[2] && ends[3] == 1u, "a restore let go was put in place all the same");

		/* A SECOND RESTORE over one that waits. */
		memset(ends, 0, sizeof(ends));
		for (n = 1u; killed_at(like, KILLED_UNPACKING, two, 1, n, ends, &cut); n++)
			;
		CHECK(n > 20u && !ends[0], "a host killed as one restore went for another started as half of one");
		CHECK(ends[2] && ends[1] && ends[3], "a restore over another did not take its place whole");

		/* AND PUT IN PLACE: gone on with, whatever it was killed at. */
		memset(ends, 0, sizeof(ends));
		for (n = 1u; killed_at(like, KILLED_SETTLING, two, 1, n, ends, &cut); n++)
			;
		CHECK(n > 10u && !ends[0] && !ends[1] && !ends[2] && ends[3] == n,
		      "a host killed as it put a restore in place did not end as the backup");
		CHECK(!cut, "something was deleted before the name that lets it go was on the disk");
	}
	for (i = 0; i < 4u; i++)
		(void)unlink(at(MADE[i]));
}

int main(void)
{
	static uint8_t big[150000], one_piece[65536];
	const fzn_random_ops_t rng = { counting, NULL };
	fzn_aead_ops_t aead;
	fzn_backup_t b, two, small;
	uint64_t bytes = 0;
	struct stat st;
	char core[300], apart[300], other[300], other_apart[300];
	size_t i;

	(void)snprintf(base, sizeof(base), "%s/fzn-backup-XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(base)) {
		fprintf(stderr, "backup_file_test: no scratch directory\n");
		return 1;
	}
	for (i = 0; i < sizeof(big); i++)
		big[i] = (uint8_t)(i * 31u >> 3);
	fzn_aead_monocypher_init(&aead);
	(void)mkdir(at("old"), 0700);
	(void)mkdir(at("old/rows"), 0700);
	(void)mkdir(at("old/empty"), 0700);
	(void)mkdir(at("old-store"), 0700);
	(void)mkdir(at("new"), 0700);
	(void)mkdir(at("new/rows"), 0700);
	(void)mkdir(at("new-store"), 0700);
	put("old/identity", "seed", 4u);
	put("old/rows/big", big, sizeof(big));
	put("old/rows/none", "", 0u);
	put("old-store/line", "hello", 5u);
	put("new/identity", "other", 5u);
	put("new/rows/mine", "gone", 4u);
	(void)snprintf(core, sizeof(core), "%s/old", base);
	(void)snprintf(apart, sizeof(apart), "%s/old-store", base);
	(void)snprintf(other, sizeof(other), "%s/new", base);
	(void)snprintf(other_apart, sizeof(other_apart), "%s/new-store", base);
	memset(&b, 0, sizeof(b));
	b.core = core;
	b.stretch = fzn_password_monocypher_key;
	b.aead = &aead;
	b.rng = &rng;
	b.kib = 8u;
	b.passes = 1u;

	/* MADE. */
	CHECK(fzn_backup_file_make(&b, at("file"), (const uint8_t *)"pass", 4u, &files, &bytes, &why) && files == 3u
	              && bytes == 4u + sizeof(big) && stat(at("file"), &st) == 0 && (st.st_mode & 0777) == 0600,
	      "a backup was not made of three files, for this user alone");
	CHECK(!fzn_backup_file_make(&b, at("file"), (const uint8_t *)"pass", 4u, &files, &bytes, &why)
	              && strstr(why, "there already") && there("file"),
	      "a backup went over another, or took it away");
	CHECK(!there("file.part"), "a backup made left its part-written file beside it");
	/* A NAME THAT COMES WHILE IT IS MADE, after the look: dropped there by the passphrase's
	 * stretching, which runs once the name was looked for. Not gone over, nor left beside. */
	{
		fzn_backup_t late = b;

		late_path = at("file-late");
		late.stretch = stretch_dropping;
		CHECK(!fzn_backup_file_make(&late, late_path, (const uint8_t *)"pass", 4u, &files, &bytes, &why)
		              && strstr(why, "there already") && !there("file-late.part"),
		      "a backup went over a file that came to its name while it was made");
		{
			char held[16] = { 0 };
			FILE *f = fopen(late_path, "r");

			CHECK(f && fread(held, 1, sizeof(held) - 1u, f) == 4u && !strcmp(held, "mine"),
			      "the file that came to the name was not left as it was");
			if (f)
				fclose(f);
		}
		(void)unlink(late_path);
		late.stretch = stretch_counting;
		stretched = 0;
		CHECK(!fzn_backup_file_make(&late, at("file"), (const uint8_t *)"pass", 4u, &files, &bytes, &why)
		              && strstr(why, "there already") && !stretched,
		      "a taken name was refused only once the backup was made");
		/* NOR FOR A PLACE no file can be made in, sec 2192. */
		CHECK(!fzn_backup_file_make(&late, at("none/file"), (const uint8_t *)"pass", 4u, &files, &bytes, &why)
		              && strstr(why, "would not be made") && !stretched,
		      "the passphrase was stretched before the file could be made");
	}
	/* ONE CUT SHORT BEFORE: its part is left as it is, and said. */
	put("file3.part", "half", 4u);
	CHECK(!fzn_backup_file_make(&b, at("file3"), (const uint8_t *)"pass", 4u, &files, &bytes, &why)
	              && strstr(why, "cut short") && !there("file3") && there("file3.part"),
	      "a backup went over one cut short, or was put in place beside it");
	(void)unlink(at("file3.part"));
	CHECK(!fzn_backup_file_make(&b, at("file2"), (const uint8_t *)"", 0u, &files, &bytes, &why) && !there("file2"),
	      "a backup with no passphrase");
	CHECK(!fzn_backup_file_make(&b, at("old/rows/file"), (const uint8_t *)"pass", 4u, &files, &bytes, &why)
	              && !there("old/rows/file"),
	      "a backup inside what it is of");
	CHECK(symlink("identity", at("old/link")) == 0
	              && !fzn_backup_file_make(&b, at("file2"), (const uint8_t *)"pass", 4u, &files, &bytes, &why)
	              && !there("file2"),
	      "a state with a link in it was backed up as whole, or half a file left");
	CHECK(!there("file2.part"), "a backup refused left its part-written file");
	(void)unlink(at("old/link"));
	{
		static uint8_t all[400000];
		FILE *f = fopen(at("file"), "r");
		const size_t n = f ? fread(all, 1, sizeof(all), f) : 0u;
		int clear = 0;

		if (f)
			(void)fclose(f);
		for (i = 0; i + 8u < n; i++)
			clear += !memcmp(all + i, "identity", 8u) || !memcmp(all + i, "rows", 4u);
		CHECK(n > sizeof(big) && !clear, "what is in it is read without the passphrase");
	}

	/* REFUSED, and what is there is left as it was. */
	b.core = other;
	CHECK(!unpack(&b, "file", "past") && strstr(why, "wrong passphrase"), "another passphrase opened it");
	CHECK(!unpack(&b, "identity", "pass") && !unpack(&b, "old/rows/big", "pass") && strstr(why, "not a backup"),
	      "a file that is none was taken for one");
	for (i = 8u; i < 150000u; i += i < 80u ? 1u : 9973u) {
		bent("file", "bent", i, 0u);
		if (unpack(&b, "bent", "pass"))
			break;
	}
	CHECK(i >= 150000u, "a file with a byte changed was taken");
	bent("file", "bent", (size_t)-1, 65536u + 21u + 33u);
	CHECK(!unpack(&b, "bent", "pass") && strstr(why, "cut short"), "a file cut at a piece's end was taken for whole");
	/* ONE CUT SHORT WHILE IT WAS MADE, by its part's name: said so. */
	bent("file", "bent.part", (size_t)-1, 65536u + 21u + 33u);
	CHECK(!unpack(&b, "bent.part", "pass") && strstr(why, "stopped while it was made"),
	      "a part of a backup stopped half way was not said to be one");
	(void)unlink(at("bent.part"));
	{
		FILE *f;

		bent("file", "bent", (size_t)-1, 0u);
		if ((f = fopen(at("bent"), "a")) != NULL) {
			(void)fputc('x', f);
			(void)fclose(f);
		}
		CHECK(!unpack(&b, "bent", "pass"), "a file with more after it was taken");
	}
	CHECK(!there("new/.restored") && !there("new/.restore-new") && holds("new/identity", "other", 5u)
	              && fzn_backup_file_settle(other, NULL, &why) == 0 && holds("new/rows/mine", "gone", 4u),
	      "a restore refused left something, or took something");

	/* MADE BY HAND: one that keeps to the directory opens, and none that does
	 * not. */
	{
		static const char *const OUT[] = { "../climbed", "/tmp/fzn-climbed", "rows/../../climbed", "./x", "a//b",
			                           "rows/" };

		forged("bent", &aead, "fine");
		CHECK(unpack(&b, "bent", "pass") && files == 1u && there("new/.restored/fine"), "fixture: one made by hand opens");
		(void)unlink(at("new/.restored/fine"));
		(void)rmdir(at("new/.restored"));
		for (i = 0; i < sizeof(OUT) / sizeof(OUT[0]); i++) {
			forged("bent", &aead, OUT[i]);
			if (unpack(&b, "bent", "pass"))
				break;
		}
		CHECK(i == sizeof(OUT) / sizeof(OUT[0]) && !there("climbed") && !there("new/climbed"),
		      "a backup wrote outside the directory it is restored into");
	}

	/* RESTORED at the next start, and only then. */
	CHECK(unpack(&b, "file", "pass") && files == 3u && holds("new/identity", "other", 5u),
	      "the backup did not open, or went over a running host's state");
	CHECK(fzn_backup_file_settle(other, NULL, &why) == 1 && holds("new/identity", "seed", 4u)
	              && holds("new/rows/big", big, sizeof(big)) && holds("new/rows/none", "", 0u) && there("new/empty")
	              && !there("new/rows/mine") && !there("new/.restored") && !there("new/.restoring"),
	      "what was restored is not what was backed up");
	CHECK(fzn_backup_file_settle(other, NULL, &why) == 0 && holds("new/identity", "seed", 4u), "or not twice");
	CHECK(fzn_backup_file_fresh(other) && !fzn_backup_file_fresh(core), "a restored host is not marked as one");
	fzn_backup_file_caught_up(other);
	CHECK(!fzn_backup_file_fresh(other), "or is for ever");
	/* WHEN ITS BACKUP WAS MADE, the file's own time, until it is said. */
	CHECK(stat(at("file"), &st) == 0 && fzn_backup_file_made(other) == (uint64_t)st.st_mtime
	              && fzn_backup_file_made(other) && !fzn_backup_file_made(core),
	      "a host restored does not know when its backup was made");
	fzn_backup_file_made_said(other);
	CHECK(!fzn_backup_file_made(other), "or says it for ever");

	/* A START CUT SHORT, half moved in: gone on with. */
	CHECK(unpack(&b, "file", "pass") && rename(at("new/.restored"), at("new/.restoring")) == 0
	              && unlink(at("new/identity")) == 0 && rename(at("new/.restoring/identity"), at("new/identity")) == 0,
	      "fixture: one file moved, and a crash");
	(void)unlink(at("new/rows/big"));
	(void)unlink(at("new/rows/none"));
	CHECK(fzn_backup_file_settle(other, NULL, &why) == 1 && holds("new/identity", "seed", 4u)
	              && holds("new/rows/big", big, sizeof(big)) && !there("new/.restoring"),
	      "a restore cut short lost what it had moved, or never ended");

	/* THE CLAIM IS THE PROCESS'S, sec 2219: the file it locks stays that file through a
	 * settling, is in no backup, and one in a backup of before goes over nothing. */
	{
		struct stat held, after;

		put("new/claim", "", 0u);
		put("old/claim", "", 0u);
		(void)mkdir(at("old/.restore-old"), 0700); /* what is left of a restore let go */
		put("old/.restore-old/half", "half", 4u);
		CHECK(stat(at("new/claim"), &held) == 0
		              && fzn_backup_file_make(&(fzn_backup_t){ .core = core, .stretch = b.stretch, .aead = b.aead, .rng = b.rng,
		                                                       .kib = b.kib, .passes = b.passes },
		                                      at("claimed"), (const uint8_t *)"pass", 4u, &files, &bytes, &why)
		              && files == 3u,
		      "a backup holds the claim of the host it is of, or half a restore");
		(void)unlink(at("old/.restore-old/half"));
		(void)rmdir(at("old/.restore-old"));
		CHECK(unpack(&b, "claimed", "pass") && !there("new/.restored/claim")
		              && fzn_backup_file_settle(other, NULL, &why) == 1 && stat(at("new/claim"), &after) == 0
		              && after.st_ino == held.st_ino,
		      "a restore took away the file a running host's claim is on");
		forged("bent", &aead, "claim");
		CHECK(unpack(&b, "bent", "pass") && there("new/.restored/claim") && fzn_backup_file_settle(other, NULL, &why) == 1
		              && stat(at("new/claim"), &after) == 0 && after.st_ino == held.st_ino && holds("new/claim", "", 0u)
		              && !there("new/.restoring"),
		      "the claim in a backup of before went over the running host's");
		/* AND WHAT ANOTHER PROCESS MAY ASK, touching nothing: half a restore is none yet. */
		(void)mkdir(at("new/.restore-new"), 0700);
		CHECK(!fzn_backup_file_pending(other) && there("new/.restore-new"), "a restore being unpacked is taken for whole");
		CHECK(rename(at("new/.restore-new"), at("new/.restored")) == 0 && fzn_backup_file_pending(other)
		              && rename(at("new/.restored"), at("new/.restoring")) == 0 && fzn_backup_file_pending(other),
		      "one to be put in place, or half in place, is not said to be");
		(void)rmdir(at("new/.restoring"));
		(void)unlink(at("new/claim"));
		(void)unlink(at("old/claim"));
		(void)unlink(at("claimed"));
		CHECK(unpack(&b, "file", "pass") && fzn_backup_file_settle(other, NULL, &why) == 1, "fixture: as it was");
	}

	/* THE STORE APART. */
	two = b;
	two.core = core;
	two.apart = apart;
	CHECK(fzn_backup_file_make(&two, at("both"), (const uint8_t *)"pass", 4u, &files, &bytes, &why) && files == 4u,
	      "a backup of both directories");
	CHECK(!unpack(&b, "both", "pass") && strstr(why, "with a --fuzznet-store"), "two directories put into one");
	two.core = other;
	two.apart = other_apart;
	CHECK(!unpack(&two, "file", "pass") && strstr(why, "with no --fuzznet-store") && !there("new-store/.restored"),
	      "one directory's put into two");
	CHECK(unpack(&two, "both", "pass") && fzn_backup_file_settle(other, other_apart, &why) == 1
	              && holds("new-store/line", "hello", 5u) && holds("new/identity", "seed", 4u)
	              && !there("new-store/.restored"),
	      "two directories did not come back as two");

	/* MADE WHILE THE HOST GOES ON, sec 2192: what it was as it stood still, and nothing of
	 * before that -- a file written after it was sealed, one gone, a directory gone and one
	 * new. */
	{
		fzn_backup_t going = b;
		char goes[300], goes_to[300];

		(void)snprintf(goes, sizeof(goes), "%s/goes", base);
		(void)snprintf(goes_to, sizeof(goes_to), "%s/goes-to", base);
		(void)mkdir(goes, 0700);
		(void)mkdir(goes_to, 0700);
		(void)mkdir(at("goes/dir"), 0700);
		put("goes/changed", "befor", 5u); /* as long as after: its length tells nothing */
		put("goes/went", "went", 4u);
		put("goes/dir/inside", "one", 3u);
		put("goes/stays", big, sizeof(big));
		/* LONG ENOUGH AGO that a look at it says whether it changed. */
		(void)sleep(4);
		going.core = goes;
		going.step = stepping;
		going.version = "1.05-003";
		going.now = 1790000000u;
		moves_on = 1;
		CHECK(fzn_backup_file_make(&going, at("goes-file"), (const uint8_t *)"pass", 4u, &files, &bytes, &why) && stands == 1
		              && went_on == 1 && files == 4u && bytes == sizeof(big) + 5u + 3u + 3u,
		      "a backup of a host that goes on was not made, or counted what is not in it");
		CHECK(last_total && last_done == bytes, "how far it is was not said");
		/* ITS FORM, the byte after the magic: a build of before gives back what went, so it is to refuse this;
		 * one of the first, `forged`, is read yet. */
		{
			FILE *const f = fopen(at("goes-file"), "rb");

			CHECK(f && fseek(f, 8, SEEK_SET) == 0 && fgetc(f) == 2, "a backup that names what went has the form of one that cannot");
			if (f)
				(void)fclose(f);
		}
		CHECK(stat(at("goes-file"), &st) == 0 && (size_t)st.st_size < sizeof(big) + 1000u,
		      "what had not changed was sealed twice");
		moves_on = 0;
		/* STOPPED, at any of its steps: nothing left. */
		stop_at_stand = 1;
		CHECK(!fzn_backup_file_make(&going, at("goes-2"), (const uint8_t *)"pass", 4u, &files, &bytes, &why)
		              && strstr(why, "stopped") && !there("goes-2") && !there("goes-2.part"),
		      "a backup stopped as the host was to stand still was made, or left something");
		stop_at_stand = 0;
		stop_at = 1;
		CHECK(!fzn_backup_file_make(&going, at("goes-2"), (const uint8_t *)"pass", 4u, &files, &bytes, &why)
		              && strstr(why, "stopped") && !there("goes-2") && !there("goes-2.part"),
		      "a backup stopped at its end was put in place");
		going.core = goes_to;
		CHECK(!unpack(&going, "goes-file", "pass") && strstr(why, "stopped") && !there("goes-to/.restored")
		              && !there("goes-to/.restore-new"),
		      "a restore nobody waits for was left for the next start");
		stop_at = 0;
		CHECK(unpack(&going, "goes-file", "pass") && files == 4u && fzn_backup_file_waiting(goes_to) == 1790000000u,
		      "it does not open, or does not say when it was made");
		fzn_backup_file_drop(goes_to, NULL);
		CHECK(!there("goes-to/.restored") && !fzn_backup_file_waiting(goes_to), "one not wanted after all was not let go");
		CHECK(unpack(&going, "goes-file", "pass") && fzn_backup_file_settle(goes_to, NULL, &why) == 1
		              && holds("goes-to/changed", "after", 5u) && !there("goes-to/went") && !there("goes-to/dir")
		              && holds("goes-to/new", "new", 3u) && holds("goes-to/dir2/inside", "two", 3u)
		              && holds("goes-to/stays", big, sizeof(big)) && !there("goes-to/.backup-of")
		              && !there("goes-to/.backup-went"),
		      "what was restored is not the host as it stood still");
		/* WHEN IT WAS MADE as it says, and not by a copy's own time. */
		CHECK(fzn_backup_file_made(goes_to) == 1790000000u, "a backup copied was said made when it was copied");
		fzn_backup_file_caught_up(goes_to);
		fzn_backup_file_made_said(goes_to);

		/* OF A NEWER VERSION: refused, both named; a build of the same, or an older, not. */
		going.version = "1.04";
		CHECK(!unpack(&going, "goes-file", "pass") && strstr(why, "1.05-003") && strstr(why, "1.04")
		              && strstr(why, "update this device") && !there("goes-to/.restore-new"),
		      "a backup of a newer version was taken, or not said to be one");
		going.version = "1.05";
		CHECK(unpack(&going, "goes-file", "pass"), "a backup of a later build of this version was refused");
		going.version = "2.00";
		CHECK(unpack(&going, "goes-file", "pass"), "a backup of an older version was refused");
		fzn_backup_file_drop(goes_to, NULL);

		/* NO ROOM, said with how much there is to be, before anything is written. */
		forged_of("bent", &aead, ".backup-of", "version 1.05\nmade 5\nroom 4000000000000000000 0\n");
		CHECK(!unpack(&going, "bent", "pass") && strstr(why, "there is no room") && strstr(why, "4000000000000 MB")
		              && !there("goes-to/.restore-new"),
		      "a restore there is no room for was begun, or not said to be one");
		forged_of("bent", &aead, ".backup-of", "room for all\n");
		CHECK(!unpack(&going, "bent", "pass") && strstr(why, "damaged"), "a backup that does not say what it is was taken");
		{
			static const char *const FILES[] = { "goes/changed", "goes/new", "goes/dir2/inside", "goes/stays",
				                             "goes-to/changed", "goes-to/new", "goes-to/dir2/inside", "goes-to/stays",
				                             "goes-file" };

			for (i = 0; i < sizeof(FILES) / sizeof(FILES[0]); i++)
				(void)unlink(at(FILES[i]));
			(void)rmdir(at("goes/dir2"));
			(void)rmdir(at("goes-to/dir2"));
			(void)rmdir(goes);
			(void)rmdir(goes_to);
		}
	}

	killed_everywhere(&b);

	/* ENTRIES ENDING JUST WHERE A PIECE DOES: the last piece is then empty. */
	(void)mkdir(at("edge"), 0700);
	small = b;
	small.core = at("edge");
	{
		char edge[300], edge_to[300];

		(void)snprintf(edge, sizeof(edge), "%s/edge", base);
		(void)snprintf(edge_to, sizeof(edge_to), "%s/edge-to", base);
		(void)mkdir(edge_to, 0700);
		/* What it is, an entry of ten letters and a line each; then the entry's head, its
		 * one-letter name, and the end's head. */
		put("edge/f", one_piece,
		    sizeof(one_piece) - 12u - 10u - (sizeof("version -\nmade 0\nroom 65536 0\n") - 1u) - 12u - 1u - 12u);
		small.core = edge;
		CHECK(fzn_backup_file_make(&small, at("edge-file"), (const uint8_t *)"pass", 4u, &files, &bytes, &why),
		      "fixture: a backup of one piece");
		CHECK(stat(at("edge-file"), &st) == 0
		              && (size_t)st.st_size == FZN_BACKUP_FILE_HEAD_SIZE_FIXED + 2u * 21u + sizeof(one_piece),
		      "fixture: a piece filled to the byte, and an empty one");
		small.core = edge_to;
		CHECK(unpack(&small, "edge-file", "pass") && fzn_backup_file_settle(edge_to, NULL, &why) == 1
		              && there("edge-to/f"),
		      "a backup that fills its last piece does not open");
		fzn_backup_file_caught_up(edge_to);
		fzn_backup_file_made_said(edge_to);
		(void)unlink(at("edge/f"));
		(void)unlink(at("edge-to/f"));
		(void)unlink(at("edge-file"));
		(void)rmdir(edge);
		(void)rmdir(edge_to);
	}

	{
		static const char *const GONE[] = {
			"file", "both", "bent", "old/identity", "old/rows/big", "old/rows/none", "old-store/line",
			"new/.restored-fresh", "new/.backup-made", "new/identity", "new/rows/big", "new/rows/none", "new-store/line",
		};
		static const char *const DIRS[] = { "old/rows", "old/empty", "old", "old-store", "new/rows",
			                            "new/empty", "new", "new-store" };

		for (i = 0; i < sizeof(GONE) / sizeof(GONE[0]); i++)
			(void)unlink(at(GONE[i]));
		for (i = 0; i < sizeof(DIRS) / sizeof(DIRS[0]); i++)
			(void)rmdir(at(DIRS[i]));
		CHECK(rmdir(base) == 0, "something was left in the scratch directory");
	}
	printf("backup_file_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
