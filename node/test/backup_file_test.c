/* node backup_file_test -- a host's state in one sealed file and back, sec
 * 1761, over real files in a scratch directory this test makes and removes by
 * name, failing when anything is left. The passphrase is stretched at the
 * least cost there is, so that the suite is not. */
#define _POSIX_C_SOURCE 200809L

#include "../backup_file.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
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

/* A FILE AS SOMEBODY WHO KNOWS THE PASSPHRASE MIGHT MAKE ONE BY HAND, of one
 * small file put at `place`. */
static void forged(const char *rel, const fzn_aead_ops_t *aead, const char *place)
{
	static const uint8_t magic[8] = { 'F', 'Z', 'N', 'B', 'K', 'U', 'P', '\n' }, salt[16] = { 1 };
	uint8_t key[FZN_AEAD_KEY_LEN], nonce[FZN_AEAD_NONCE_LEN] = { 0 }, tag[FZN_AEAD_TAG_LEN], text[512], out[1024];
	uint32_t head = 0, n = 0, m = 0, wrote = 0;
	uint8_t aad[FZN_BACKUP_FILE_HEAD_SIZE_FIXED + 1u];

	(void)fzn_password_monocypher_key((const uint8_t *)"pass", 4u, salt, 8u, 1u, key);
	(void)fzn_backup_file_head_build(out, sizeof(out), magic, 1u, 8u, 1u, salt, &head);
	(void)fzn_backup_file_entry_build(text, sizeof(text), FZN_BACKUP_FILE_KIND_FILE, 0u, 2u, (const uint8_t *)place,
	                                  (uint32_t)strlen(place), &n);
	memcpy(text + n, "hi", 2u);
	n += 2u;
	(void)fzn_backup_file_entry_build(text + n, sizeof(text) - n, FZN_BACKUP_FILE_KIND_END, 0u, 0u,
	                                  (const uint8_t *)"", 0u, &m);
	n += m;
	memcpy(aad, out, head);
	aad[head] = 1u;
	(void)aead->seal(aead->ctx, key, nonce, aad, sizeof(aad), text, n, tag);
	(void)fzn_backup_file_piece_build(out + head, sizeof(out) - head, 1u, tag, text, n, &wrote);
	put(rel, out, head + wrote);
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

	/* ENTRIES ENDING JUST WHERE A PIECE DOES: the last piece is then empty. */
	(void)mkdir(at("edge"), 0700);
	small = b;
	small.core = at("edge");
	{
		char edge[300], edge_to[300];

		(void)snprintf(edge, sizeof(edge), "%s/edge", base);
		(void)snprintf(edge_to, sizeof(edge_to), "%s/edge-to", base);
		(void)mkdir(edge_to, 0700);
		/* The entry's head, its one-letter name, and the end's head. */
		put("edge/f", one_piece, sizeof(one_piece) - 12u - 1u - 12u);
		small.core = edge;
		CHECK(fzn_backup_file_make(&small, at("edge-file"), (const uint8_t *)"pass", 4u, &files, &bytes, &why),
		      "fixture: a piece filled to the byte");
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
