/* Tests for node/files.c: the node's files, blobs of any size. sec 490.
 *
 * WHAT IS ASKED: a file put comes back byte for byte under its key, and
 * under no other; a file past a text's 256 KiB and across several spans is
 * put as readily as one byte; the store holds exactly its four files per
 * blob and lists only the whole ones; a delete removes every one, and not
 * while a transfer holds the root; a leaf changed on disk is not exported.
 *
 * The stubs are shelf_test.c's: a mixing hash and a stream cipher with a
 * tag, which are not cryptography and need not be -- what is checked is that
 * the right bytes reach the right calls and come back.
 */

#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1 /* preadv */

#include "../files.h"
#include "../stickers.h"
#include "../stickers_binary.h"
#include "../../wire/generated/stickers_local.h"
#include "../../wire/generated/stickers_local_build.h"
#include "../../sticker/pack.h"
#include "../../hex/hex.h"
#include "../../contact/contact.h"
#include "group_fixture.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <sys/resource.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

static int failures;
static int checks;

/* A DISK THAT WILL NOT READ, sec 2222: of the files with these inodes, any read that meets the
 * bytes FROM up to TO is refused with ERROR, for the first TIMES of them. */
static struct {
	ino_t inode;
	long from, to;
	int error;
	unsigned times;
} bad[2];

ssize_t pread(int fd, void *buf, size_t len, off_t at)
{
	struct iovec v;
	struct stat st;
	size_t i;

	for (i = 0; i < 2u; i++)
		if (bad[i].times && fstat(fd, &st) == 0 && st.st_ino == bad[i].inode && at < bad[i].to
		    && at + (off_t)len > bad[i].from) {
			bad[i].times--;
			errno = bad[i].error;
			return -1;
		}
	v.iov_base = buf;
	v.iov_len = len;
	return preadv(fd, &v, 1, at);
}

/* A NAME THE DISK WILL NOT GIVE, sec 2222: a file renamed to a root with this after it is refused, and
 * one renamed to a put's working name is not. */
static const char *no_name;

int rename(const char *from, const char *to)
{
	const char *name = strrchr(to, '/') ? strrchr(to, '/') + 1 : to;

	if (no_name && strlen(name) > 2u * FZN_BLOB_HASH_LEN && !strcmp(name + 2u * FZN_BLOB_HASH_LEN, no_name)) {
		errno = ENOSPC;
		return -1;
	}
	return renameat(AT_FDCWD, from, AT_FDCWD, to);
}

static void check_at(int ok, int line, const char *what)
{
	checks++;
	if (ok)
		return;
	failures++;
	fprintf(stderr, "  FAIL files_test.c:%d: %s\n", line, what);
}

#define CHECK(cond, what) check_at((cond) ? 1 : 0, __LINE__, what)

/* BYTES HASHED so far, so a pass over a file's leaves can be seen (sec 2171). */
static uint64_t hashed_bytes;

static int stub_hash(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
	uint64_t h = 0xcbf29ce484222325ull;
	size_t i;

	(void)ctx;
	if (!out || !in)
		return 0;

	h ^= (uint64_t)out_len;
	h *= 0x100000001b3ull;
	hashed_bytes += in_len;
	for (i = 0; i < in_len; i++) {
		h ^= in[i];
		h *= 0x100000001b3ull;
	}
	for (i = 0; i < out_len; i++) {
		h ^= (uint64_t)i + 0x9e3779b97f4a7c15ull;
		h *= 0x100000001b3ull;
		out[i] = (uint8_t)(h >> 32);
	}
	return 1;
}

static void stream(const uint8_t *key, const uint8_t *nonce, uint8_t *text, size_t len)
{
	uint64_t h = 0x243f6a8885a308d3ull;
	size_t i;

	for (i = 0; i < FZN_AEAD_KEY_LEN; i++) {
		h ^= key[i];
		h *= 0x100000001b3ull;
	}
	for (i = 0; i < FZN_AEAD_NONCE_LEN; i++) {
		h ^= nonce[i];
		h *= 0x100000001b3ull;
	}
	for (i = 0; i < len; i++) {
		h ^= (uint64_t)i;
		h *= 0x100000001b3ull;
		text[i] ^= (uint8_t)(h >> 24);
	}
}

static void tag_over(const uint8_t *key, const uint8_t *nonce, const uint8_t *aad,
                     size_t aad_len, const uint8_t *text, size_t text_len,
                     uint8_t tag[FZN_AEAD_TAG_LEN])
{
	uint64_t h = 0xff51afd7ed558ccdull;
	size_t i;

	for (i = 0; i < FZN_AEAD_KEY_LEN; i++) {
		h ^= key[i];
		h *= 0x100000001b3ull;
	}
	for (i = 0; i < FZN_AEAD_NONCE_LEN; i++) {
		h ^= nonce[i];
		h *= 0x100000001b3ull;
	}
	for (i = 0; i < aad_len; i++) {
		h ^= aad[i];
		h *= 0x100000001b3ull;
	}
	for (i = 0; i < text_len; i++) {
		h ^= text[i];
		h *= 0x100000001b3ull;
	}
	for (i = 0; i < FZN_AEAD_TAG_LEN; i++) {
		h ^= (uint64_t)i + 0x2545f4914f6cdd1dull;
		h *= 0x100000001b3ull;
		tag[i] = (uint8_t)(h >> 40);
	}
}

static int stub_seal(void *ctx, const uint8_t key[FZN_AEAD_KEY_LEN],
                     const uint8_t nonce[FZN_AEAD_NONCE_LEN], const uint8_t *aad,
                     size_t aad_len, uint8_t *text, size_t text_len,
                     uint8_t tag[FZN_AEAD_TAG_LEN])
{
	(void)ctx;
	stream(key, nonce, text, text_len);
	tag_over(key, nonce, aad, aad_len, text, text_len, tag);
	return 1;
}

/* LEAVES OPENED so far, so what a reader reads can be counted (sec 2179). */
static uint64_t opened_leaves;

static int stub_open(void *ctx, const uint8_t key[FZN_AEAD_KEY_LEN],
                     const uint8_t nonce[FZN_AEAD_NONCE_LEN], const uint8_t *aad,
                     size_t aad_len, uint8_t *text, size_t text_len,
                     const uint8_t tag[FZN_AEAD_TAG_LEN])
{
	uint8_t want[FZN_AEAD_TAG_LEN];

	(void)ctx;
	opened_leaves++;
	tag_over(key, nonce, aad, aad_len, text, text_len, want);
	if (memcmp(want, tag, FZN_AEAD_TAG_LEN) != 0)
		return 0;
	stream(key, nonce, text, text_len);
	return 1;
}

static const fzn_hash_ops_t HASH = { stub_hash, NULL };
static const fzn_aead_ops_t AEAD = { stub_seal, stub_open, NULL };

/* A random source that never repeats itself. */
static uint64_t counter = 1;

static int counter_fill(void *ctx, uint8_t *out, size_t len)
{
	size_t i;

	(void)ctx;
	for (i = 0; i < len; i++)
		out[i] = (uint8_t)((counter * 131u + i * 7u) >> (i % 8u));
	counter++;
	return 1;
}


static const fzn_random_ops_t RNG = { counter_fill, NULL };


static char top[64], dir[96], src_path[128], out_path[128];

/* A source file of `len` bytes that do not repeat, so a leaf in the wrong
 * place reads back wrong. */
static int make_source(const char *path, size_t len)
{
	FILE *f = fopen(path, "wb");
	uint32_t s = 7u;
	size_t i;

	if (!f)
		return 0;
	for (i = 0; i < len; i++) {
		s = (s * 1103515245u) + 12345u;
		(void)fputc((int)(s >> 16), f);
	}
	return fclose(f) == 0;
}

static int same_files(const char *a, const char *b)
{
	FILE *fa = fopen(a, "rb"), *fb = fopen(b, "rb");
	int ca, cb, same = fa && fb;

	while (same) {
		ca = fgetc(fa);
		cb = fgetc(fb);
		if (ca != cb)
			same = 0;
		if (ca == EOF || cb == EOF)
			break;
	}
	if (fa)
		(void)fclose(fa);
	if (fb)
		(void)fclose(fb);
	return same;
}

static size_t entries(const char *path)
{
	DIR *d = opendir(path);
	struct dirent *e;
	size_t n = 0;

	if (!d)
		return 0;
	while ((e = readdir(d)) != NULL)
		if (strcmp(e->d_name, ".") && strcmp(e->d_name, ".."))
			n++;
	(void)closedir(d);
	return n;
}

static size_t verb(fzn_node_files_t *files, fzn_verb_t parsed, fzn_origin_t origin,
                   const char *arg, char *reply, size_t cap)
{
	fzn_request_t r;

	memset(&r, 0, sizeof(r));
	r.parsed = parsed;
	r.arg = (const uint8_t *)arg;
	r.arg_len = strlen(arg);
	return fzn_node_files_local(files, origin, &r, reply, cap);
}

/* THIS USER, a member of the group below or not. */
static const uint8_t *self_carol(void)
{
	static uint8_t key[FZN_PUBKEY_LEN];

	memset(key, 0xc4, sizeof(key));
	return key;
}

static int stands_not(const uint8_t who[FZN_PUBKEY_LEN])
{
	(void)who;
	return 0;
}

static const uint8_t *self_nobody(void)
{
	static uint8_t key[FZN_PUBKEY_LEN];

	memset(key, 0xee, sizeof(key));
	return key;
}

/* A STORE IN MEMORY, for the contacts, the groups and the share rows. */
struct mem_entry {
	int used;
	fzn_persist_slot_t slot;
	uint8_t subject[FZN_PUBKEY_LEN];
	uint8_t bytes[512];
	size_t len;
};
/* ROOM FOR SHARES PAST THE 4096 A TABLE HELD, and the rows beside them
 * (secs 846, 954). */
static struct mem_entry mem[8192];

static struct mem_entry *mem_find(fzn_persist_slot_t slot, const uint8_t *subject, int make)
{
	size_t i;
	struct mem_entry *free_one = NULL;

	for (i = 0; i < sizeof(mem) / sizeof(mem[0]); i++) {
		if (!mem[i].used) {
			if (!free_one)
				free_one = &mem[i];
			continue;
		}
		if (mem[i].slot == slot && memcmp(mem[i].subject, subject, FZN_PUBKEY_LEN) == 0)
			return &mem[i];
	}
	if (!make || !free_one)
		return NULL;
	memset(free_one, 0, sizeof(*free_one));
	free_one->used = 1;
	free_one->slot = slot;
	memcpy(free_one->subject, subject, FZN_PUBKEY_LEN);
	return free_one;
}

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                    size_t cap, size_t *len)
{
	struct mem_entry *x = mem_find(slot, subject, 0);

	(void)ctx;
	if (!x || x->len > cap)
		return 0;
	memcpy(out, x->bytes, x->len);
	*len = x->len;
	return 1;
}

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                    const uint8_t *bytes, size_t len)
{
	struct mem_entry *x;

	(void)ctx;
	if (len > sizeof(x->bytes) || !(x = mem_find(slot, subject, 1)))
		return 0;
	memcpy(x->bytes, bytes, len);
	x->len = len;
	return 1;
}

static int mem_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max, size_t *count)
{
	size_t i, n = 0;

	(void)ctx;
	for (i = 0; i < sizeof(mem) / sizeof(mem[0]); i++)
		if (mem[i].used && mem[i].slot == slot) {
			if (n >= max)
				return 0;
			memcpy(out + (n * FZN_PUBKEY_LEN), mem[i].subject, FZN_PUBKEY_LEN);
			n++;
		}
	*count = n;
	return 1;
}

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	struct mem_entry *x = mem_find(slot, subject, 0);

	(void)ctx;
	if (x)
		x->used = 0;
	return 1;
}

static const fzn_persist_ops_t STORE = { mem_load, mem_save, mem_list, mem_remove, NULL, NULL, NULL };

static size_t rows(fzn_persist_slot_t slot)
{
	size_t i, n = 0;

	for (i = 0; i < sizeof(mem) / sizeof(mem[0]); i++)
		n += (size_t)(mem[i].used && mem[i].slot == slot);
	return n;
}

/* The root at the head of a reference in hex. */
static int hex_root(const char *hex, uint8_t root[FZN_BLOB_HASH_LEN])
{
	size_t i;
	unsigned v;

	for (i = 0; i < FZN_BLOB_HASH_LEN; i++) {
		if (sscanf(hex + (2u * i), "%2x", &v) != 1)
			return 0;
		root[i] = (uint8_t)v;
	}
	return 1;
}

/* Flip one byte of `<dir>/<root hex><suffix>` at `offset`. */
static int flip(const char *in, const uint8_t root[FZN_BLOB_HASH_LEN], const char *suffix,
                long offset)
{
	char path[300], hex[FZN_BLOB_HASH_LEN * 2u + 1u];
	uint8_t b = 0;
	size_t i;
	int fd, ok;

	for (i = 0; i < FZN_BLOB_HASH_LEN; i++)
		(void)snprintf(hex + (2u * i), 3u, "%02x", root[i]);
	(void)snprintf(path, sizeof(path), "%s/%s%s", in, hex, suffix);
	fd = open(path, O_RDWR);
	if (fd < 0)
		return 0;
	ok = pread(fd, &b, 1u, offset) == 1;
	b ^= 0x5au;
	ok = ok && pwrite(fd, &b, 1u, offset) == 1;
	return close(fd) == 0 && ok;
}

/* A PEER: another store answering as the node would, the shelf's "absent"
 * for a root it does not hold; a byte of every DATA flipped when `lie`. */
struct peer {
	fzn_node_files_t *files;
	int lie;
	size_t asked;
};

static int peer_ask(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply,
                    size_t reply_cap, size_t *reply_len)
{
	struct peer *p = (struct peer *)ctx;

	p->asked++;
	*reply_len = fzn_node_files_answer(p->files, request, request_len, reply, reply_cap);
	if (*reply_len == 0u && reply_cap >= 6u) {
		memcpy(reply, "absent", 6u);
		*reply_len = 6u;
	}
	if (p->lie && *reply_len > 200u && reply[0] != 'a')
		reply[*reply_len - 9u] ^= 1u;
	return 1;
}

/* A QUEUED PEER, sec 494: answers at once from a store and holds replies
 * until polled, so several requests are really out at once. `silent` answers
 * the HAVE and nothing after; `lie` flips a byte of every DATA. */
#define QUEUE 64u
struct queued {
	fzn_node_files_t *files;
	int silent, lie;
	uint32_t next;
	size_t head, tail, deepest, wants;
	uint32_t msg[QUEUE];
	size_t len[QUEUE];
	uint8_t reply[QUEUE][FZN_NODE_FILES_REPLY_MAX];
};

/* Replies held across every queued peer, and the most there ever were. */
static size_t out_now, out_most;

static int queued_send(void *ctx, const uint8_t *request, size_t request_len, uint32_t *msg)
{
	struct queued *q = (struct queued *)ctx;
	size_t at = q->tail % QUEUE, n;
	fzn_msg_type_t type;

	*msg = ++q->next;
	if (fzn_msg_peek(request, request_len, &type) == FZN_MSG_OK && type == FZN_MSG_WANT) {
		q->wants++;
		if (q->silent)
			return 1;
	}
	n = fzn_node_files_answer(q->files, request, request_len, q->reply[at],
	                          sizeof(q->reply[at]));
	if (n == 0u || q->tail - q->head >= QUEUE)
		return 1;
	if (q->lie && n > 200u)
		q->reply[at][n - 9u] ^= 1u;
	q->msg[at] = *msg;
	q->len[at] = n;
	q->tail++;
	if (q->tail - q->head > q->deepest)
		q->deepest = q->tail - q->head;
	if (++out_now > out_most)
		out_most = out_now;
	return 1;
}

static int queued_poll(void *ctx, uint8_t *reply, size_t cap, size_t *len, uint32_t *msg,
                       unsigned timeout_ms)
{
	struct queued *q = (struct queued *)ctx;
	size_t at = q->head % QUEUE;

	(void)timeout_ms;
	if (q->head == q->tail || q->len[at] > cap)
		return 0;
	memcpy(reply, q->reply[at], q->len[at]);
	*len = q->len[at];
	*msg = q->msg[at];
	q->head++;
	out_now--;
	return 1;
}

/* A clock that moves half a second a reading, so a deadline passes within a
 * test's few calls. */
static uint64_t fake_ms;
static uint64_t fake_clock(void)
{
	return fake_ms += 500u;
}

/* A verb of this node's own user, its reply as a string without the line's
 * end. 0 when nothing was answered. */
static size_t said(fzn_node_files_t *files, fzn_verb_t parsed, const char *arg, char *reply,
                   size_t cap)
{
	size_t n = verb(files, parsed, FZN_ORIGIN_SAME_USER, arg, reply, cap - 1u);

	while (n && (reply[n - 1u] == '\n' || reply[n - 1u] == '\r'))
		n--;
	reply[n] = '\0';
	return n;
}

/* EVERY FILE HELD, sec 955: 1100 files, past the 1024 a listing read, each
 * listed by `fzn_node_files_list` and once in `list file` read a page at a
 * time; the scrub reaches one past 1024; a file put shows at once in the
 * listing, and one deleted goes from it. All removed after. */
#define MANY_FILES 1100u

static void test_every_file_is_listed(fzn_node_files_t *F)
{
	static fzn_node_file_ref_t made[MANY_FILES + 1u];
	static uint8_t roots[MANY_FILES + 8u][FZN_BLOB_HASH_LEN];
	static char reply[FZN_REPLY_MAX + 2u];
	size_t i, before = 0, count = 0, from = 0, rows = 0, pages = 0, wrong = 0;
	int checked = 0;
	uint64_t dropped = 0;
	char arg[32];

	(void)fzn_node_files_list(F, NULL, 0u, &before);
	for (i = 0; i < MANY_FILES; i++) {
		FILE *f = fopen(src_path, "wb");

		if (!f)
			break;
		fprintf(f, "file %zu\n", i);
		fclose(f);
		wrong += fzn_node_files_put(F, src_path, &made[i]) != FZN_NODE_FILES_OK;
	}
	CHECK(wrong == 0u && fzn_node_files_list(F, roots, MANY_FILES + 8u, &count) == FZN_NODE_FILES_OK
	              && count == before + MANY_FILES,
	      "past 1024 files, the listing did not hold every one");
	for (;;) {
		char *at;
		unsigned long total = 0, f0 = 0;

		snprintf(arg, sizeof(arg), "file %zu", from);
		if (!said(F, FZN_VERB_LIST, arg, reply, sizeof(reply))
		    || sscanf(reply, "ok %lu %lu", &total, &f0) != 2 || f0 != from)
			break;
		pages++;
		for (at = strchr(reply + 3, ' '), at = at ? strchr(at + 1, ' ') : NULL; at;
		     at = strchr(at + 1, ' '))
			rows++;
		if (rows <= from || rows >= total)
			break;
		from = rows;
	}
	CHECK(rows >= count && pages > 1u, "list file a page at a time did not reach every file");
	/* THE SCRUB past 1024: after the 1050th root, the 1051st. */
	memcpy(F->scrub_after, roots[1050], FZN_BLOB_HASH_LEN);
	CHECK(fzn_node_files_scrub_step(F, &checked, &dropped) == FZN_NODE_FILES_OK && checked
	              && memcmp(F->scrub_after, roots[1051], FZN_BLOB_HASH_LEN) == 0,
	      "the scrub did not go on past 1024 files");
	/* AT ONCE, both ways, and from a listing kept: the directory's time set
	 * a minute back, so a listing read now is trusted, until a put moves
	 * it. */
	{
		struct timespec back[2];
		FILE *f;

		(void)clock_gettime(CLOCK_REALTIME, &back[0]);
		back[0].tv_sec -= 60;
		back[1] = back[0];
		CHECK(utimensat(AT_FDCWD, dir, back, 0) == 0
		              && fzn_node_files_list(F, NULL, 0u, &count) == FZN_NODE_FILES_OK
		              && fzn_node_files_list(F, NULL, 0u, &count) == FZN_NODE_FILES_OK
		              && count == before + MANY_FILES,
		      "fixture: a listing kept, the directory a minute old");
		f = fopen(src_path, "wb");
		if (f) {
			fprintf(f, "one more\n");
			fclose(f);
		}
	}
	CHECK(fzn_node_files_put(F, src_path, &made[MANY_FILES]) == FZN_NODE_FILES_OK
	              && fzn_node_files_list(F, NULL, 0u, &count) == FZN_NODE_FILES_OK
	              && count == before + MANY_FILES + 1u
	              && fzn_node_files_remove(F, made[MANY_FILES].root) == FZN_NODE_FILES_OK
	              && fzn_node_files_list(F, NULL, 0u, &count) == FZN_NODE_FILES_OK
	              && count == before + MANY_FILES,
	      "a file put or deleted was not seen by the next listing");
	/* A PAGE AT A TIME BY NUMBER, sec 2209, and one of the first page removed before the
	 * second: the second goes on where the first ended. */
	{
		static fzn_node_files_walk_t walk;
		uint8_t next[FZN_BLOB_HASH_LEN];

		CHECK(fzn_node_files_page(F, &walk, 0u) == FZN_NODE_FILES_OK && walk.n > 10u, "fixture: the first page");
		memcpy(next, walk.roots[10], sizeof(next));
		walk.next = 10u;
		CHECK(fzn_node_files_remove(F, walk.roots[3]) == FZN_NODE_FILES_OK && fzn_node_files_page(F, &walk, 10u) == FZN_NODE_FILES_OK
		              && memcmp(walk.roots[10], next, sizeof(next)) == 0,
		      "a file was passed by, one before it having gone between two pages");
		count = walk.n;
		CHECK(fzn_node_files_page(F, &walk, 0u) == FZN_NODE_FILES_OK && walk.n == count - 1u, "a walk begun again is of the files held before");
		free(walk.roots);
		memset(&walk, 0, sizeof(walk));
	}
	for (i = 0; i < MANY_FILES; i++)
		(void)fzn_node_files_remove(F, made[i].root);
	CHECK(fzn_node_files_list(F, NULL, 0u, &count) == FZN_NODE_FILES_OK && count == before,
	      "the files removed were still listed");
}

/* THE FETCH AS STEPS, sec 694: several spans out at once and answered in
 * the reverse order they were asked, a stale tag ignored, an answer that
 * never came charged and the span asked again, and the file whole at the
 * end -- what the daemon's loop does, and the blocking driver never does. */
static void test_the_fetch_as_steps(fzn_node_files_t *A, const fzn_node_file_ref_t *ref)
{
	static fzn_node_files_t B;
	static fzn_node_files_fetching_t f;
	static uint8_t reply[FZN_NODE_FILES_REPLY_MAX], stale[FZN_NODE_FILES_REPLY_MAX];
	uint8_t requests[8][FZN_MSG_WANT_LEN];
	size_t lens[8], peer, n, i, most = 0, holders = 0, stale_len = 0, passes = 0;
	uint32_t tags[8], stale_tag = 0;
	uint64_t placed = 0, length = 0, before;
	char dir_s[160], out_s[160];
	int dropped = 0, stale_checked = 0;

	(void)snprintf(dir_s, sizeof(dir_s), "%s/steps", top);
	(void)snprintf(out_s, sizeof(out_s), "%s/steps_out", top);
	CHECK(fzn_node_files_init(&B, dir_s, &HASH, &AEAD, &RNG) == FZN_NODE_FILES_OK
	              && fzn_node_files_want(&B, ref->root, ref->length) == FZN_NODE_FILES_OK
	              && fzn_node_files_fetching_begin(&f, &B, ref->root, 1u, 4u, UINT64_MAX)
	                         == FZN_NODE_FILES_OK
	              && !fzn_node_files_fetching_over(&f),
	      "fixture: a stepped fetch of a file A holds, begun at B");
	while (!fzn_node_files_fetching_over(&f) && passes++ < 10000u) {
		for (n = 0; n < 8u && fzn_node_files_fetching_next(&f, 1000u, &peer, &tags[n], requests[n],
		                                                   sizeof(requests[n]), &lens[n]);
		     n++)
			;
		most = n > most ? n : most;
		/* THE DROPPED SPAN'S ANSWER, LATE, once its slot is asked again:
		 * its tag is stale, and it neither places nor takes the span now
		 * out in that slot. */
		if (dropped && !stale_checked && stale_len && n) {
			size_t out_before = f.n_out;

			before = f.placed;
			fzn_node_files_fetching_take(&f, stale_tag, stale, stale_len, 1000u);
			CHECK(f.placed == before && f.n_out == out_before
			              && f.out[stale_tag & 0xffu].live,
			      "a late answer to a span given up on was taken in its slot's place");
			stale_checked = 1;
		}
		/* ANSWERED IN THE REVERSE ORDER ASKED. */
		for (i = n; i-- > 0;) {
			size_t len = fzn_node_files_answer(A, requests[i], lens[i], reply, sizeof(reply));

			/* ONE NEVER ANSWERED: charged, and its span asked again. */
			if (!dropped && !(tags[i] & FZN_NODE_FILES_TAG_HOLDS)) {
				dropped = 1;
				memcpy(stale, reply, len);
				stale_len = len;
				stale_tag = tags[i];
				fzn_node_files_fetching_take(&f, tags[i], NULL, 0, 1000u);
				continue;
			}
			fzn_node_files_fetching_take(&f, tags[i], len ? reply : NULL, len, 1000u);
		}
	}
	CHECK(most >= 2u && most <= 4u, "never several spans out at once, or more than the window");
	CHECK(dropped && stale_checked, "the dropped answer and the stale tag were not tried");
	CHECK(fzn_node_files_fetching_end(&f, &placed, &holders) == FZN_NODE_FILES_OK
	              && holders == 1u && placed > 0u
	              && fzn_node_files_held(&B, ref->root, &length) == FZN_NODE_FILES_OK
	              && length == ref->length
	              && fzn_node_files_export(&B, ref, out_s) == FZN_NODE_FILES_OK
	              && same_files(src_path, out_s),
	      "a stepped fetch did not end whole, byte for byte");
	(void)remove(out_s);
	(void)fzn_node_files_remove(&B, ref->root);
	CHECK(entries(dir_s) == 0u && rmdir(dir_s) == 0, "the stepped fetch's store did not empty");
}

/* A STEPPED FETCH OF `ref` FROM A INTO B driven to its end, every span
 * answered; its end's error. */
static fzn_node_files_err_t fetch_through(fzn_node_files_t *A, fzn_node_files_t *B,
                                          const fzn_node_file_ref_t *ref, fzn_node_files_fetching_t *f)
{
	static uint8_t reply[FZN_NODE_FILES_REPLY_MAX];
	uint8_t request[FZN_MSG_WANT_LEN];
	size_t peer, len, passes = 0;
	uint32_t tag;
	uint64_t placed = 0;

	if (fzn_node_files_fetching_begin(f, B, ref->root, 1u, 4u, UINT64_MAX) != FZN_NODE_FILES_OK)
		return FZN_NODE_FILES_ERR_MALFORMED;
	while (!fzn_node_files_fetching_over(f) && passes++ < 10000u)
		while (fzn_node_files_fetching_next(f, 1000u, &peer, &tag, request, sizeof(request), &len)) {
			const size_t got = fzn_node_files_answer(A, request, len, reply, sizeof(reply));

			fzn_node_files_fetching_take(f, tag, got ? reply : NULL, got, 1000u);
		}
	return fzn_node_files_fetching_end(f, &placed, NULL);
}

static void part_path(char *out, size_t cap, const char *in, const uint8_t root[FZN_BLOB_HASH_LEN], const char *suffix)
{
	char hex[2u * FZN_BLOB_HASH_LEN + 1u];
	size_t i;

	for (i = 0; i < FZN_BLOB_HASH_LEN; i++)
		(void)snprintf(hex + 2u * i, 3u, "%02x", root[i]);
	(void)snprintf(out, cap, "%s/%s%s", in, hex, suffix);
}

static int is_there(const char *path)
{
	return access(path, F_OK) == 0;
}

/* THE FETCH'S STEPS TO ITS END, not ended: `budget` leaves of it. */
static int fetch_until_over(fzn_node_files_t *A, fzn_node_files_t *B, const fzn_node_file_ref_t *ref,
                            fzn_node_files_fetching_t *f, uint64_t budget)
{
	static uint8_t reply[FZN_NODE_FILES_REPLY_MAX];
	uint8_t request[FZN_MSG_WANT_LEN];
	size_t peer, len, passes = 0;
	uint32_t tag;

	if (fzn_node_files_fetching_begin(f, B, ref->root, 1u, 4u, budget) != FZN_NODE_FILES_OK)
		return 0;
	while (!fzn_node_files_fetching_over(f) && passes++ < 10000u)
		while (fzn_node_files_fetching_next(f, 1000u, &peer, &tag, request, sizeof(request), &len)) {
			const size_t got = fzn_node_files_answer(A, request, len, reply, sizeof(reply));

			fzn_node_files_fetching_take(f, tag, got ? reply : NULL, got, 1000u);
		}
	return fzn_node_files_fetching_over(f);
}

/* A FILE'S TREE KEPT AS ITS LEAVES LAND, sec 2171. A fetch ending whole read
 * every leaf back and hashed it again, 10 s a gigabyte in one call: now it
 * hashes the top of the tree. And where no tree was kept, it is made from the
 * leaves a step at a time, with no peer; stopped, it loses no leaf; and
 * leaves that are not the blob's are let go rather than refused for ever. */
static void test_the_tree_is_kept(fzn_node_files_t *A, const fzn_node_file_ref_t *ref)
{
	static fzn_node_files_t B;
	static fzn_node_files_fetching_t f;
	const uint64_t sealed = ref->length + 301u * 32u;
	char in[160], at_a[300], tree[300], part[300], again[300];
	uint64_t placed = 0, length = 0, before, done = 0, total = 0;
	fzn_node_file_status_t st;
	size_t steps;

	(void)snprintf(in, sizeof(in), "%s/kept", top);
	part_path(at_a, sizeof(at_a), dir, ref->root, ".tree");
	part_path(tree, sizeof(tree), in, ref->root, ".tree");
	part_path(part, sizeof(part), in, ref->root, ".tree.part");
	part_path(again, sizeof(again), in, ref->root, ".tree.new");

	/* IN TWO TURNS, the tree kept between them. */
	CHECK(fzn_node_files_init(&B, in, &HASH, &AEAD, &RNG) == FZN_NODE_FILES_OK
	              && fzn_node_files_want(&B, ref->root, ref->length) == FZN_NODE_FILES_OK
	              && fetch_until_over(A, &B, ref, &f, 100u)
	              && fzn_node_files_fetching_end(&f, &placed, NULL) == FZN_NODE_FILES_ERR_ABSENT
	              && placed >= 100u && placed < 301u && is_there(part) && !is_there(tree)
	              && !fzn_node_files_all_here(&B, ref->root),
	      "fixture: part of a file fetched, its tree so far beside it");
	CHECK(fetch_until_over(A, &B, ref, &f, UINT64_MAX), "fixture: the rest fetched");
	before = hashed_bytes;
	CHECK(!fzn_node_files_fetching_tree(&f, 1u) && !fzn_node_files_fetching_tree_progress(&f, &done, &total)
	              && hashed_bytes - before < sealed / 20u,
	      "a fetch ending whole hashed its leaves over again");
	CHECK(fzn_node_files_fetching_end(&f, &placed, NULL) == FZN_NODE_FILES_OK
	              && fzn_node_files_held(&B, ref->root, &length) == FZN_NODE_FILES_OK && same_files(at_a, tree)
	              && !is_there(part) && !is_there(again) && entries(in) == 4u,
	      "the tree kept as the leaves landed is not the one its maker built");

	/* EVERY LEAF AND NO TREE: made a step at a time, stopped part way, taken
	 * up again, nobody asked. */
	CHECK(remove(tree) == 0 && fzn_node_files_held(&B, ref->root, &length) == FZN_NODE_FILES_ERR_ABSENT
	              && fzn_node_files_all_here(&B, ref->root)
	              && fzn_node_files_fetching_begin(&f, &B, ref->root, 0u, 4u, 10u) == FZN_NODE_FILES_OK
	              && fzn_node_files_fetching_over(&f) && fzn_node_files_fetching_tree(&f, 50u)
	              && fzn_node_files_fetching_tree_progress(&f, &done, &total) && done == 50u && total == 301u
	              && is_there(again) && !is_there(tree),
	      "a file with every leaf here was not taken up alone, or its tree not made in steps");
	CHECK(fzn_node_files_remove(&B, ref->root) == FZN_NODE_FILES_ERR_BUSY, "a file was removed under its tree's making");
	before = hashed_bytes;
	fzn_node_files_fetching_stop(&f);
	CHECK(fzn_node_files_fetching_end(&f, NULL, NULL) == FZN_NODE_FILES_ERR_ABSENT && hashed_bytes == before
	              && !is_there(again) && !is_there(tree) && fzn_node_files_all_here(&B, ref->root),
	      "a tree's making stopped went on, left its part, or lost a leaf");
	CHECK(fzn_node_files_fetching_begin(&f, &B, ref->root, 0u, 4u, 10u) == FZN_NODE_FILES_OK, "fixture: taken up again");
	for (steps = 1; fzn_node_files_fetching_tree(&f, 50u) && steps < 100u; steps++)
		;
	CHECK(steps == 7u && fzn_node_files_fetching_end(&f, NULL, NULL) == FZN_NODE_FILES_OK
	              && fzn_node_files_held(&B, ref->root, &length) == FZN_NODE_FILES_OK && same_files(at_a, tree)
	              && entries(in) == 4u,
	      "a tree made in steps is not the one its maker built, or its steps miscounted");

	/* A TREE KEPT THAT IS WRONG -- cut short by a disk -- is not believed. */
	CHECK(rename(tree, part) == 0 && truncate(part, 64) == 0
	              && fzn_node_files_fetching_begin(&f, &B, ref->root, 0u, 4u, 10u) == FZN_NODE_FILES_OK
	              && fzn_node_files_fetching_tree(&f, 50u)
	              && fzn_node_files_fetching_end(&f, NULL, NULL) == FZN_NODE_FILES_OK && same_files(at_a, tree)
	              && !is_there(part),
	      "a kept tree that does not fold was believed, or not made again");

	/* A LEAF ON THE DISK NOT THE BLOB'S, no tree to say which: all let go. */
	CHECK(remove(tree) == 0 && flip(in, ref->root, "", 9L * 1056L + 3L)
	              && fzn_node_files_fetching_begin(&f, &B, ref->root, 0u, 4u, 10u) == FZN_NODE_FILES_OK
	              && fzn_node_files_fetching_end(&f, NULL, NULL) == FZN_NODE_FILES_ERR_STORE && f.lost == 301u
	              && fzn_node_files_status(&B, ref->root, &st) == FZN_NODE_FILES_OK && st.held == 0u && st.wanted
	              && !is_there(tree) && !is_there(again),
	      "leaves that are not the file's were kept, and would be refused at each turn for ever");
	CHECK(fetch_through(A, &B, ref, &f) == FZN_NODE_FILES_OK && same_files(at_a, tree),
	      "a file let go was not fetched whole again");

	/* ITS REMOVAL takes a tree part way too. */
	CHECK(rename(tree, part) == 0 && fzn_node_files_remove(&B, ref->root) == FZN_NODE_FILES_OK && entries(in) == 0u,
	      "a removal left part of a tree");
	CHECK(rmdir(in) == 0, "the kept tree's store did not empty");
	fzn_node_files_release(&B);
}

/* HOW FAR a check asked for says it is, 0 where it says anything else. */
static unsigned long checking(const char *reply)
{
	unsigned long done = 0;

	return sscanf(reply, "ok checking %lu", &done) == 1 ? done : 0u;
}

/* `file ROOT check` for `ref`, and with how far it was said to be where `done`. */
static void check_words(char out[200], const fzn_node_file_ref_t *ref, unsigned long done)
{
	size_t n = (size_t)snprintf(out, 200u, "file "), i;

	for (i = 0; i < FZN_BLOB_HASH_LEN; i++)
		n += (size_t)snprintf(out + n, 200u - n, "%02x", ref->root[i]);
	n += (size_t)snprintf(out + n, 200u - n, " check");
	if (done)
		(void)snprintf(out + n, 200u - n, " %lu", done);
}

/* A FILE COME, AND THE OTHERS NOT OPENED FOR IT, sec 2205: a store of thousands was read file by
 * file at each one that landed. And what is let go is not listed by what it was. */
static void test_a_listing_opens_what_is_new(fzn_node_files_t *files, const char *in)
{
	fzn_node_file_ref_t a, b, c;
	char path[FZN_SPOOL_FILE_PATH_MAX], bits[FZN_SPOOL_FILE_PATH_MAX + 8u], kept[FZN_SPOOL_FILE_PATH_MAX + 8u];
	char tree[FZN_SPOOL_FILE_PATH_MAX + 8u], name[200];
	uint64_t length = 0, dropped = 0;
	size_t before = 0, count = 0, i;
	int finished = 0;

	(void)fzn_node_files_list(files, NULL, 0u, &before);
	CHECK(make_source(src_path, 5000u) && fzn_node_files_put(files, src_path, &a) == FZN_NODE_FILES_OK
	              && make_source(src_path, 6000u) && fzn_node_files_put(files, src_path, &b) == FZN_NODE_FILES_OK
	              && fzn_node_files_list(files, NULL, 0u, &count) == FZN_NODE_FILES_OK && count == before + 2u
	              && fzn_node_files_listed(files, b.root, &length) && length == 6000u,
	      "two files put are not listed with their lengths");
	check_words(name, &a, 0);
	(void)snprintf(path, sizeof(path), "%s/%.*s", in, (int)(2u * FZN_BLOB_HASH_LEN), name + 5);
	(void)snprintf(bits, sizeof(bits), "%s.bits", path);
	(void)snprintf(kept, sizeof(kept), "%s.kept", path);
	(void)snprintf(tree, sizeof(tree), "%s.tree", path);
	CHECK(truncate(tree, 0) == 0 && fzn_node_files_held(files, a.root, &length) == FZN_NODE_FILES_ERR_ABSENT,
	      "fixture: a file that will not open");
	CHECK(make_source(src_path, 7000u) && fzn_node_files_put(files, src_path, &c) == FZN_NODE_FILES_OK
	              && fzn_node_files_list(files, NULL, 0u, &count) == FZN_NODE_FILES_OK && count == before + 3u,
	      "every file was opened again for one that came");
	/* ONE REMOVED, and a sidecar of the same number there again with less beside it. */
	CHECK(link(bits, kept) == 0 && fzn_node_files_remove(files, a.root) == FZN_NODE_FILES_OK
	              && !fzn_node_files_listed(files, a.root, &length) && rename(kept, bits) == 0
	              && fzn_node_files_list(files, NULL, 0u, &count) == FZN_NODE_FILES_OK && count == before + 2u,
	      "a file removed and begun again is listed whole by the number its sidecar had");
	/* A LEAF LET GO by a check: no longer whole, without another read. */
	CHECK(flip(in, b.root, "", 40L) && fzn_node_files_verify_begin(files, b.root) == FZN_NODE_FILES_OK, "fixture: a leaf changed");
	for (i = 0; i < 8u && !finished; i++)
		if (fzn_node_files_verify_step(files, 64u, &finished, &dropped) != FZN_NODE_FILES_OK)
			break;
	CHECK(finished && dropped == 1u && !fzn_node_files_listed(files, b.root, &length),
	      "a file with a leaf let go is said to be whole here");
	(void)remove(bits);
	(void)fzn_node_files_remove(files, b.root);
	(void)fzn_node_files_remove(files, c.root);
	(void)remove(src_path);
}

/* A CHECK OVER ANOTHER COPY, a scrub's taken over, one the disk stops, and more at once than
 * eight: what a second reading of sec 2189 found. */
#define CHECKS_AT_ONCE 12u
static void test_checks_that_lost_an_answer(fzn_node_files_t *files, const char *in)
{
	static uint8_t key[32] = { 9 };
	fzn_node_file_ref_t large, other, many[CHECKS_AT_ONCE];
	char ask[200], reply[256], path[FZN_SPOOL_FILE_PATH_MAX], away[FZN_SPOOL_FILE_PATH_MAX + 8u];
	const size_t two_slices = (size_t)FZN_NODE_FILES_CHECK_SLICE * 5u / 2u * 1024u;
	unsigned long far[CHECKS_AT_ONCE], done;
	struct stat st;
	uint64_t gone = 0;
	int checked = 0, ended = 0, again = 0;
	size_t i, round;

	/* THE FIRST COPY'S BAD LEAF IS NOT THE SECOND'S: set aside, the file removed, and the
	 * same bytes under the same key here again. */
	CHECK(make_source(src_path, two_slices)
	              && fzn_node_files_put_keyed(files, src_path, key, &large) == FZN_NODE_FILES_OK
	              && flip(in, large.root, "", 3L * 1056L + 40L),
	      "fixture: a file with a leaf changed");
	check_words(ask, &large, 0);
	(void)said(files, FZN_VERB_GET, ask, reply, sizeof(reply));
	done = checking(reply);
	CHECK(done != 0u && make_source(src_path, two_slices + 1024u)
	              && fzn_node_files_put(files, src_path, &other) == FZN_NODE_FILES_OK,
	      "fixture: the check past the changed leaf, and another file");
	check_words(ask, &other, 0);
	(void)said(files, FZN_VERB_GET, ask, reply, sizeof(reply));
	CHECK(checking(reply) != 0u && fzn_node_files_remove(files, large.root) == FZN_NODE_FILES_OK
	              && make_source(src_path, two_slices)
	              && fzn_node_files_put_keyed(files, src_path, key, &large) == FZN_NODE_FILES_OK,
	      "fixture: the first set aside, its file removed, and here again");
	/* AS MANY ASKS AS IT TAKES: a slice ends by the clock too, and this machine may be busy. */
	for (i = 0; i < 2000u; i++) {
		check_words(ask, &large, 0);
		(void)said(files, FZN_VERB_GET, ask, reply, sizeof(reply));
		if (!checking(reply))
			break;
	}
	CHECK(!strcmp(reply, "ok intact"), "a check of a copy removed went on over the next, and let a good leaf go");

	/* AN END KEPT, and the scrub's new check of the same file asked into. */
	for (i = 0; i < 1000u && files->verifying; i++)
		if (fzn_node_files_scrub_slice(files, FZN_NODE_FILES_CHECK_SLICE, &checked, &gone) != FZN_NODE_FILES_OK)
			break;
	CHECK(!files->verifying && flip(in, large.root, "", 3L * 1056L + 40L)
	              && fzn_node_files_verify_begin(files, large.root) == FZN_NODE_FILES_OK
	              && fzn_node_files_scrub_slice(files, 100u, &checked, &gone) == FZN_NODE_FILES_OK && !checked,
	      "fixture: a leaf changed since, and the scrub on it");
	check_words(ask, &large, 0);
	(void)said(files, FZN_VERB_GET, ask, reply, sizeof(reply));
	for (i = 0; i < 2000u && (done = checking(reply)) != 0u; i++) {
		check_words(ask, &large, done);
		(void)said(files, FZN_VERB_GET, ask, reply, sizeof(reply));
	}
	CHECK(!strcmp(reply, "ok dropped 1"), "a check the scrub had begun was answered by the end of the one before");

	/* THE DISK STOPS IT while the scrub is on it: the asker hears that, whoever met it. */
	check_words(ask, &other, 0);
	for (done = 0, i = 0; i < 2u && !done; i++) { /* its earlier check's end first */
		(void)said(files, FZN_VERB_GET, ask, reply, sizeof(reply));
		done = checking(reply);
	}
	(void)snprintf(path, sizeof(path), "%s/%.*s", in, (int)(2u * FZN_BLOB_HASH_LEN), ask + 5);
	memset(bad, 0, sizeof(bad));
	CHECK(done != 0u && stat(path, &st) == 0
	              && (bad[0].inode = st.st_ino, bad[0].from = (long)(done + 10u) * 1056L, bad[0].to = LONG_MAX,
	                  bad[0].error = ENOMEM, bad[0].times = UINT_MAX)
	              && fzn_node_files_scrub_slice(files, FZN_NODE_FILES_CHECK_SLICE, &checked, &gone) != FZN_NODE_FILES_OK,
	      "fixture: the scrub met a read refused");
	memset(bad, 0, sizeof(bad));
	check_words(ask, &other, done);
	(void)said(files, FZN_VERB_GET, ask, reply, sizeof(reply));
	CHECK(!strncmp(reply, "error ", 6u), "a check the disk stopped under the scrub was begun again, its asker told nothing");
	/* AND ONE NOT TO BE OPENED for a moment, there again when its asker comes back. */
	CHECK(fzn_node_files_remove(files, large.root) == FZN_NODE_FILES_OK && make_source(src_path, two_slices)
	              && fzn_node_files_put_keyed(files, src_path, key, &large) == FZN_NODE_FILES_OK,
	      "fixture: the large file whole again");
	check_words(ask, &large, 0);
	(void)said(files, FZN_VERB_GET, ask, reply, sizeof(reply));
	done = checking(reply);
	(void)snprintf(path, sizeof(path), "%s/%.*s", in, (int)(2u * FZN_BLOB_HASH_LEN), ask + 5);
	(void)snprintf(away, sizeof(away), "%s.away", path);
	CHECK(done != 0u && rename(path, away) == 0
	              && fzn_node_files_scrub_slice(files, FZN_NODE_FILES_CHECK_SLICE, &checked, &gone) != FZN_NODE_FILES_OK
	              && rename(away, path) == 0,
	      "fixture: the scrub met a file that would not open");
	check_words(ask, &large, done);
	(void)said(files, FZN_VERB_GET, ask, reply, sizeof(reply));
	CHECK(!strncmp(reply, "error ", 6u), "a check whose file would not open under the scrub was begun again in silence");
	CHECK(fzn_node_files_remove(files, large.root) == FZN_NODE_FILES_OK
	              && fzn_node_files_remove(files, other.root) == FZN_NODE_FILES_OK,
	      "fixture: both removed");

	/* TWELVE ASKED FOR IN TURN: each ends, none begun again. */
	for (i = 0; i < CHECKS_AT_ONCE; i++) {
		far[i] = 0;
		CHECK(make_source(src_path, two_slices + i * 1024u) && fzn_node_files_put(files, src_path, &many[i]) == FZN_NODE_FILES_OK,
		      "fixture: twelve files");
	}
	for (round = 0; round < 2000u && ended < (int)CHECKS_AT_ONCE && !again; round++)
		for (i = 0; i < CHECKS_AT_ONCE && !again; i++) {
			if (far[i] == ULONG_MAX)
				continue;
			check_words(ask, &many[i], far[i]);
			(void)said(files, FZN_VERB_GET, ask, reply, sizeof(reply));
			done = checking(reply);
			again = done <= far[i] && strcmp(reply, "ok intact") != 0;
			far[i] = done ? done : ULONG_MAX;
			ended += !done;
		}
	CHECK(!again && ended == (int)CHECKS_AT_ONCE, "of twelve checks asked for in turn one began again");
	for (i = 0; i < CHECKS_AT_ONCE; i++)
		(void)fzn_node_files_remove(files, many[i].root);
	(void)remove(src_path);
}

/* A CHECK ASKED FOR A SLICE AT A TIME, sec 2189: another file's asked between, and
 * the scrub ending it while nobody asks. */
static void test_a_check_is_told_to_whoever_asked(fzn_node_files_t *files, const char *in)
{
	fzn_node_file_ref_t large, little;
	char hex[2u * FZN_BLOB_HASH_LEN + 1u], ask_large[160], ask_little[160], reply[256];
	unsigned long first, second;
	uint64_t gone = 0;
	int checked = 0, i;

	CHECK(make_source(src_path, 5000u) && fzn_node_files_put(files, src_path, &little) == FZN_NODE_FILES_OK
	              && make_source(src_path, ((size_t)FZN_NODE_FILES_CHECK_SLICE * 5u / 2u) * 1024u)
	              && fzn_node_files_put(files, src_path, &large) == FZN_NODE_FILES_OK,
	      "fixture: a file of more than two slices, and a little one");
	for (i = 0; i < (int)FZN_BLOB_HASH_LEN; i++)
		(void)snprintf(hex + 2 * i, 3u, "%02x", large.root[i]);
	(void)snprintf(ask_large, sizeof(ask_large), "file %s check", hex);
	for (i = 0; i < (int)FZN_BLOB_HASH_LEN; i++)
		(void)snprintf(hex + 2 * i, 3u, "%02x", little.root[i]);
	(void)snprintf(ask_little, sizeof(ask_little), "file %s check", hex);

	(void)said(files, FZN_VERB_GET, ask_large, reply, sizeof(reply));
	first = checking(reply);
	CHECK(first != 0u, "fixture: the large file was checked in one ask");
	(void)said(files, FZN_VERB_GET, ask_little, reply, sizeof(reply));
	CHECK(!strcmp(reply, "ok intact"), "a little file asked for while a large one is checked");
	(void)said(files, FZN_VERB_GET, ask_large, reply, sizeof(reply));
	second = checking(reply);
	CHECK(second > first, "a check another file's was asked in the midst of began again");

	/* THE SCRUB ENDS IT, and two asked: each is told, and a third ask checks anew. */
	for (i = 0; i < 1000 && !checked; i++)
		if (fzn_node_files_scrub_slice(files, FZN_NODE_FILES_CHECK_SLICE, &checked, &gone) != FZN_NODE_FILES_OK)
			break;
	CHECK(checked && gone == 0u, "fixture: the scrub ended the check asked for");
	(void)said(files, FZN_VERB_GET, ask_large, reply, sizeof(reply));
	CHECK(!strcmp(reply, "ok intact"), "how a check the scrub ended came out was told to nobody");
	{
		char on[200];

		(void)snprintf(on, sizeof(on), "%s %lu", ask_large, second);
		(void)said(files, FZN_VERB_GET, on, reply, sizeof(reply));
		CHECK(!strcmp(reply, "ok intact"), "the second who asked for the check was not told, as the first had been");
	}
	(void)said(files, FZN_VERB_GET, ask_large, reply, sizeof(reply));
	CHECK(checking(reply) != 0u, "one told how it ended asked again, and was told the same end");
	/* THE NEW ONE IS NOT ANSWERED BY THE OLD: a leaf of its end changed now. */
	{
		char on[200];

		(void)snprintf(on, sizeof(on), "%s %lu", ask_large, checking(reply));
		CHECK(flip(in, large.root, "", (long)((large.length / 1024u) - 2u) * 1056L + 40L), "fixture: a leaf changed");
		for (i = 0; i < 1000; i++) {
			(void)said(files, FZN_VERB_GET, on, reply, sizeof(reply));
			if (!checking(reply))
				break;
		}
		CHECK(!strcmp(reply, "ok dropped 1"), "a check asked for anew was answered by the one before it");
	}
	(void)said(files, FZN_VERB_GET, ask_large, reply, sizeof(reply));
	CHECK(fzn_node_files_remove(files, large.root) == FZN_NODE_FILES_OK
	              && fzn_node_files_remove(files, little.root) == FZN_NODE_FILES_OK,
	      "the checked files were not removed");
	(void)remove(src_path);
}

/* AN EXPORT A STEP AT A TIME, sec 2171: whole as the one call writes it;
 * cancelled, nothing left; a range's continuation cancelled, the ranges
 * before it left; and a file removed between two steps ends it. */
static struct {
	int exports, puts, ranged, public_;
	uint64_t offset, len;
	char path[200];
} later;

static int export_kept(const fzn_node_file_ref_t *ref, uint64_t offset, uint64_t len, int ranged, const char *path)
{
	(void)ref;
	later.exports++;
	later.offset = offset;
	later.len = len;
	later.ranged = ranged;
	(void)snprintf(later.path, sizeof(later.path), "%s", path);
	return 1;
}

static int put_kept(const char *path, int public_)
{
	later.puts++;
	later.public_ = public_;
	(void)snprintf(later.path, sizeof(later.path), "%s", path);
	return 1;
}

static void test_an_export_in_steps(fzn_node_files_t *files)
{
	static fzn_node_files_exporting_t x, y;
	fzn_node_file_ref_t ref, gone;
	uint8_t bytes[FZN_NODE_FILE_REF_LEN];
	char out[200], arg[500], reply[500], hex[2u * FZN_NODE_FILE_REF_LEN + 1u];
	int finished = 0, whole = 0;
	size_t steps, i;
	struct stat sb;
	fzn_node_files_err_t e = FZN_NODE_FILES_OK;

	(void)snprintf(out, sizeof(out), "%s/stepped_out", top);
	CHECK(make_source(src_path, (300u * 1024u) + 5u) && fzn_node_files_put(files, src_path, &ref) == FZN_NODE_FILES_OK,
	      "fixture: a file of 301 leaves to write out");
	CHECK(fzn_node_files_exporting_begin(files, &x, &ref, 0u, ref.length, out) == FZN_NODE_FILES_OK
	              && fzn_node_files_exporting_begin(files, &y, &ref, 0u, ref.length, out) == FZN_NODE_FILES_ERR_EXISTS
	              && fzn_node_files_exporting_step(files, &x, 50u, &finished, &whole) == FZN_NODE_FILES_OK
	              && !finished && x.at == 50u && is_there(out),
	      "an export did not go a step at a time, or wrote over a file");
	fzn_node_files_exporting_cancel(&x);
	CHECK(!is_there(out) && x.fd < 0, "an export cancelled left part of a file");
	/* ITS FIRST RANGE BEING WRITTEN, a second begun where it has come to. */
	CHECK(fzn_node_files_exporting_begin(files, &x, &ref, 0u, 200u * 1024u, out) == FZN_NODE_FILES_OK
	              && fzn_node_files_exporting_step(files, &x, 50u, &finished, &whole) == FZN_NODE_FILES_OK
	              && fzn_node_files_exporting_begin(files, &y, &ref, 50u * 1024u, 1024u, out) == FZN_NODE_FILES_ERR_EXISTS,
	      "a range was begun in a file whose first is being written");
	fzn_node_files_exporting_cancel(&y);
	fzn_node_files_exporting_cancel(&x);
	CHECK(fzn_node_files_exporting_begin(files, &x, &ref, 0u, ref.length, out) == FZN_NODE_FILES_OK, "fixture: begun again");
	for (steps = 0; e == FZN_NODE_FILES_OK && !finished && steps < 100u; steps++)
		e = fzn_node_files_exporting_step(files, &x, 50u, &finished, &whole);
	CHECK(e == FZN_NODE_FILES_OK && finished && whole && steps >= 7u && same_files(src_path, out),
	      "an export in steps is not the file");
	(void)remove(out);
	/* A CONTINUATION cut back to where it began. */
	CHECK(fzn_node_files_read_range(files, &ref, 0u, 100u * 1024u + 3u, out, &whole) == FZN_NODE_FILES_OK
	              && fzn_node_files_exporting_begin(files, &x, &ref, 100u * 1024u + 3u, 150u * 1024u, out)
	                         == FZN_NODE_FILES_OK
	              && fzn_node_files_exporting_step(files, &x, 20u, &finished, &whole) == FZN_NODE_FILES_OK && !finished,
	      "fixture: a second range part way");
	fzn_node_files_exporting_cancel(&x);
	CHECK(stat(out, &sb) == 0 && sb.st_size == (off_t)(100u * 1024u + 3u),
	      "a range cancelled took the ranges before it, or left its own part");
	/* TWO AT ONE PLACE, sec 2179: the second refused, so its end cuts nothing. */
	CHECK(fzn_node_files_exporting_begin(files, &x, &ref, 100u * 1024u + 3u, 150u * 1024u, out) == FZN_NODE_FILES_OK
	              && fzn_node_files_exporting_begin(files, &y, &ref, 100u * 1024u + 3u, 150u * 1024u, out)
	                         == FZN_NODE_FILES_ERR_EXISTS,
	      "a range was begun in a file another is being written on to");
	fzn_node_files_exporting_cancel(&y);
	for (finished = 0, e = FZN_NODE_FILES_OK, steps = 0; e == FZN_NODE_FILES_OK && !finished && steps < 100u; steps++)
		e = fzn_node_files_exporting_step(files, &x, 20u, &finished, &whole);
	CHECK(e == FZN_NODE_FILES_OK && finished
	              && fzn_node_files_read_range(files, &ref, 250u * 1024u + 3u, ref.length - (250u * 1024u + 3u), out, &whole)
	                         == FZN_NODE_FILES_OK
	              && same_files(src_path, out),
	      "ranges written one after another are not the file, or one ended keeps the next out");
	(void)remove(out);
	/* ANOTHER'S FILE BY NOW, sec 2179: deleted by its owner and made anew while
	 * the first was being written, it is not the first's to remove. */
	CHECK(fzn_node_files_exporting_begin(files, &x, &ref, 0u, ref.length, out) == FZN_NODE_FILES_OK
	              && fzn_node_files_exporting_step(files, &x, 50u, &finished, &whole) == FZN_NODE_FILES_OK
	              && remove(out) == 0 && fzn_node_files_export(files, &ref, out) == FZN_NODE_FILES_OK,
	      "fixture: a file written where another's was being");
	fzn_node_files_exporting_cancel(&x);
	CHECK(same_files(src_path, out), "an export given up removed the file another had finished in its place");
	(void)remove(out);
	/* THE FILE REMOVED between two steps. */
	CHECK(make_source(src_path, (200u * 1024u) + 9u) && fzn_node_files_put(files, src_path, &gone) == FZN_NODE_FILES_OK
	              && fzn_node_files_exporting_begin(files, &x, &gone, 0u, gone.length, out) == FZN_NODE_FILES_OK
	              && fzn_node_files_exporting_step(files, &x, 50u, &finished, &whole) == FZN_NODE_FILES_OK
	              && fzn_node_files_remove(files, gone.root) == FZN_NODE_FILES_OK
	              && fzn_node_files_exporting_step(files, &x, 50u, &finished, &whole) == FZN_NODE_FILES_ERR_ABSENT
	              && !is_there(out),
	      "an export went on, or left its part, once its file was removed");

	/* THE LOOP OFFERED THEM, with what was asked, and what it then answers. */
	fzn_node_file_ref_write(&ref, bytes);
	for (i = 0; i < sizeof(bytes); i++)
		(void)snprintf(hex + 2u * i, 3u, "%02x", bytes[i]);
	files->export_later = export_kept;
	files->put_later = put_kept;
	memset(&later, 0, sizeof(later));
	(void)snprintf(arg, sizeof(arg), "file %s %s", hex, out);
	CHECK(verb(files, FZN_VERB_GET, FZN_ORIGIN_SAME_USER, arg, reply, sizeof(reply)) == 3u && later.exports == 1
	              && !later.ranged && later.offset == 0u && later.len == ref.length && !strcmp(later.path, out)
	              && !is_there(out),
	      "an export was not offered to the loop, or was done all the same");
	(void)snprintf(arg, sizeof(arg), "file %s 1024 2048 %s", hex, out);
	CHECK(verb(files, FZN_VERB_GET, FZN_ORIGIN_SAME_USER, arg, reply, sizeof(reply)) == 3u && later.exports == 2
	              && later.ranged && later.offset == 1024u && later.len == 2048u,
	      "a range was not offered to the loop as asked");
	(void)snprintf(arg, sizeof(arg), "file %s", src_path);
	CHECK(verb(files, FZN_VERB_PUT, FZN_ORIGIN_SAME_USER, arg, reply, sizeof(reply)) == 3u && later.puts == 1
	              && !later.public_ && !strcmp(later.path, src_path),
	      "a put was not offered to the loop");
	files->export_later = NULL;
	files->put_later = NULL;
	(void)snprintf(arg, sizeof(arg), "ok %s private\n", hex);
	reply[fzn_node_files_put_said(files, FZN_NODE_FILES_OK, &ref, reply, sizeof(reply) - 1u)] = '\0';
	CHECK(!strcmp(reply, arg), "what a put taken by the loop answers is not the verb's answer");
	reply[fzn_node_files_exported_said(FZN_NODE_FILES_OK, 1, 1, reply, sizeof(reply) - 1u)] = '\0';
	CHECK(!strcmp(reply, "ok whole\n"), "a range's answer is not the verb's");
	reply[fzn_node_files_exported_said(FZN_NODE_FILES_ERR_ABSENT, 1, 0, reply, sizeof(reply) - 1u)] = '\0';
	CHECK(!strncmp(reply, "error the fetch has not reached", 31u), "a range not here is not said as the verb says it");
	(void)fzn_node_files_remove(files, ref.root);
}

/* WHAT IS LARGE LET GO A PART AT A TIME, sec 2171: out of the store at once, off
 * the disk by the steps, and what a run before left with it. */
static void test_a_large_file_let_go(fzn_node_files_t *files)
{
	char data[300], gone[320], large[256], left[300];
	fzn_node_file_ref_t ref;
	uint64_t length = 0;
	size_t before = entries(dir);
	int steps = 0, more;

	(void)snprintf(large, sizeof(large), "%s/large", top);
	(void)snprintf(left, sizeof(left), "%s/left.gone", dir);
	CHECK(make_source(large, 5000u) && fzn_node_files_put(files, large, &ref) == FZN_NODE_FILES_OK, "fixture: a file held");
	part_path(data, sizeof(data), dir, ref.root, "");
	(void)snprintf(gone, sizeof(gone), "%s.gone", data);
	CHECK(truncate(data, (off_t)(100u << 20)) == 0 && make_source(left, 10u), "fixture: the file large, another left");
	files->letting = FZN_NODE_FILES_LETTING_NONE;
	CHECK(!fzn_node_files_let_go_step(files) && is_there(left), "the disk looked over with nothing to let go");
	CHECK(fzn_node_files_remove(files, ref.root) == FZN_NODE_FILES_OK && is_there(gone) && !is_there(data)
	              && fzn_node_files_held(files, ref.root, &length) == FZN_NODE_FILES_ERR_ABSENT,
	      "a large file removed is held still, or was let go in the one call");
	while ((more = fzn_node_files_let_go_step(files)) > 0 && steps < 100)
		steps++;
	CHECK(more == 0 && steps == 5 && files->letting == FZN_NODE_FILES_LETTING_NONE && entries(dir) == before,
	      "a large file was not let go in its four parts and what was left in one, or is on the disk still");
	files->letting = FZN_NODE_FILES_LETTING_AT_ONCE;
	CHECK(fzn_node_files_put(files, large, &ref) == FZN_NODE_FILES_OK, "fixture: one for a caller with no loop");
	part_path(data, sizeof(data), dir, ref.root, "");
	CHECK(truncate(data, (off_t)(100u << 20)) == 0 && fzn_node_files_remove(files, ref.root) == FZN_NODE_FILES_OK
	              && entries(dir) == before,
	      "a caller with no loop is left with a file under a name it never lets go");
	(void)remove(large);
}

static int copy_file(const char *from, const char *to)
{
	static uint8_t bytes[1u << 19];
	FILE *a = fopen(from, "rb"), *b = fopen(to, "wb");
	size_t n = a ? fread(bytes, 1u, sizeof(bytes), a) : 0u;
	int ok = a && b && n != 0u && n < sizeof(bytes) && fwrite(bytes, 1u, n, b) == n;

	if (a)
		(void)fclose(a);
	return (!b || fclose(b) == 0) && ok;
}

/* What `files` answers a WANT for `n` leaves from `first`: 1 for leaves, 0 for absent. */
static int serves(fzn_node_files_t *files, const uint8_t root[FZN_BLOB_HASH_LEN], uint64_t first, uint64_t n)
{
	static uint8_t reply[FZN_NODE_FILES_REPLY_MAX];
	static const uint8_t cookie[FZN_MSG_COOKIE_LEN];
	uint8_t want[256];
	size_t len = 0, got;

	if (fzn_msg_want_encode(1u, cookie, root, first, n, want, sizeof(want), &len) != FZN_MSG_OK)
		return -1;
	got = fzn_node_files_answer(files, want, len, reply, sizeof(reply));
	return got == 6u && memcmp(reply, "absent", 6u) == 0 ? 0 : got != 0u ? 1 : -1;
}

/* A LEAF THE DISK WILL NOT READ, sec 2222: let go and fetched again as one that changed is, where
 * the check gave up each time it met it and the file stayed held, broken for good. */
/* A PUT THE DISK REFUSES AT ITS LAST NAMES, sec 2222, leaves nothing wanted: its length was there
 * already, and one with no sidecar is a file to be fetched, which no other host has. One wanted
 * before the put is wanted after it. */
static void test_a_put_refused_at_its_names(fzn_node_files_t *files, const char *src)
{
	static const char *const ends[] = { ".tree", ".bits" };
	const size_t wants = fzn_node_files_wanted(files, NULL, NULL, 0);
	uint8_t key[FZN_BLOB_KEY_LEN];
	fzn_node_file_ref_t ref;
	uint64_t length = 0;
	size_t i;

	memset(key, 0x5c, sizeof(key));
	CHECK(make_source(src, 5000u), "fixture: a file to put");
	for (i = 0; i < 2u; i++) {
		no_name = ends[i];
		CHECK(fzn_node_files_put_keyed(files, src, key, &ref) == FZN_NODE_FILES_ERR_STORE, "fixture: the names refused");
		no_name = NULL;
		CHECK(fzn_node_files_wanted(files, NULL, NULL, 0) == wants, "a file whose put the disk refused is wanted of others");
	}
	CHECK(fzn_node_files_put_keyed(files, src, key, &ref) == FZN_NODE_FILES_OK
	              && fzn_node_files_remove(files, ref.root) == FZN_NODE_FILES_OK
	              && fzn_node_files_want(files, ref.root, ref.length) == FZN_NODE_FILES_OK,
	      "fixture: the same file wanted");
	no_name = ".bits";
	CHECK(fzn_node_files_put_keyed(files, src, key, &ref) == FZN_NODE_FILES_ERR_STORE
	              && fzn_node_files_wanted(files, NULL, NULL, 0) == wants + 1u,
	      "a file wanted before a put of it was refused is not wanted any more");
	no_name = NULL;
	CHECK(fzn_node_files_put_keyed(files, src, key, &ref) == FZN_NODE_FILES_OK
	              && fzn_node_files_held(files, ref.root, &length) == FZN_NODE_FILES_OK && length == 5000u
	              && fzn_node_files_remove(files, ref.root) == FZN_NODE_FILES_OK
	              && fzn_node_files_wanted(files, NULL, NULL, 0) == wants,
	      "and put once the disk takes it, it is held");
}

static void test_a_leaf_that_will_not_read(fzn_node_files_t *B, const fzn_node_file_ref_t *big, const char *in,
                                           struct peer *from)
{
	char data[300], tree[300], kept[300];
	uint64_t dropped = 9, length = 0, placed = 0;
	struct stat st, over;

	part_path(data, sizeof(data), in, big->root, "");
	part_path(tree, sizeof(tree), in, big->root, ".tree");
	(void)snprintf(kept, sizeof(kept), "%s/kept-data", top);
	CHECK(copy_file(data, kept) && stat(data, &st) == 0 && stat(tree, &over) == 0, "fixture: the file kept beside");
	memset(bad, 0, sizeof(bad));
	bad[0].inode = st.st_ino;
	bad[0].from = 30L * 1056L + 512L;
	bad[0].to = bad[0].from + 512L;
	bad[0].error = EIO;
	bad[0].times = UINT_MAX;
	B->checked.unread = 0;
	CHECK(fzn_node_files_verify(B, big->root, &dropped) == FZN_NODE_FILES_OK && dropped == 1u && B->checked.unread == 1u
	              && fzn_node_files_held(B, big->root, &length) == FZN_NODE_FILES_ERR_ABSENT
	              && fzn_node_files_wanted(B, NULL, NULL, 0) == 1u,
	      "a leaf that will not read stayed held, and its file whole");
	/* WRITTEN AGAIN, a sector is another. */
	memset(bad, 0, sizeof(bad));
	CHECK(fzn_node_files_fetch(B, big->root, peer_ask, from, 1000u, &placed) == FZN_NODE_FILES_OK && placed == 1u
	              && same_files(data, kept),
	      "the leaf that would not read was not fetched back alone");
	/* THE FILE'S END GONE: the leaves past it, and no others. */
	B->checked.unread = 0;
	CHECK(truncate(data, 298L * 1056L + 9L) == 0 && fzn_node_files_verify(B, big->root, &dropped) == FZN_NODE_FILES_OK
	              && dropped == 3u && B->checked.unread == 3u
	              && fzn_node_files_fetch(B, big->root, peer_ask, from, 1000u, &placed) == FZN_NODE_FILES_OK && placed == 3u
	              && same_files(data, kept),
	      "a file cut short was not mended");
	/* REFUSED ONCE and read the second time: nothing let go. */
	bad[0].inode = st.st_ino;
	bad[0].from = 0;
	bad[0].to = LONG_MAX;
	bad[0].error = EIO;
	bad[0].times = 1u;
	B->checked.unread = 0;
	CHECK(fzn_node_files_verify(B, big->root, &dropped) == FZN_NODE_FILES_OK && dropped == 0u && !B->checked.unread
	              && !bad[0].times,
	      "a leaf read the second time was let go");
	/* NOT THE LEAF'S OWN: nothing let go, and said to be the store's. */
	bad[0].error = ENOMEM;
	bad[0].times = UINT_MAX;
	CHECK(fzn_node_files_verify(B, big->root, &dropped) == FZN_NODE_FILES_ERR_STORE
	              && fzn_node_files_held(B, big->root, &length) == FZN_NODE_FILES_OK,
	      "a leaf was let go for want of memory");
	/* ITS TREE'S LEAF, OR A NODE OVER THEM, THAT WILL NOT READ: made again. */
	memset(bad, 0, sizeof(bad));
	bad[0].inode = over.st_ino;
	bad[0].from = 7L * 32L;
	bad[0].to = bad[0].from + 32L;
	bad[0].error = EIO;
	bad[0].times = UINT_MAX;
	B->checked.tree_mended = 0;
	CHECK(fzn_node_files_verify(B, big->root, &dropped) == FZN_NODE_FILES_OK && dropped == 0u && B->checked.tree_mended
	              && fzn_node_files_held(B, big->root, &length) == FZN_NODE_FILES_OK && stat(tree, &over) == 0,
	      "a tree with a leaf that will not read was not made again");
	bad[0].inode = over.st_ino;
	bad[0].from = 305L * 32L;
	bad[0].to = bad[0].from + 32L;
	B->checked.tree_mended = 0;
	CHECK(fzn_node_files_verify(B, big->root, &dropped) == FZN_NODE_FILES_OK && dropped == 0u && B->checked.tree_mended
	              && stat(tree, &over) == 0,
	      "a tree with a node that will not read was not made again");
	/* BOTH REFUSED EVERYWHERE is a disk gone, and no leaf's own: nothing let go. */
	bad[0].inode = over.st_ino;
	bad[0].from = 0;
	bad[0].to = LONG_MAX;
	bad[1] = bad[0];
	bad[1].inode = st.st_ino;
	CHECK(fzn_node_files_verify(B, big->root, &dropped) == FZN_NODE_FILES_ERR_STORE && is_there(tree)
	              && fzn_node_files_held(B, big->root, &length) == FZN_NODE_FILES_OK,
	      "a file was let go as the whole disk refused");
	memset(bad, 0, sizeof(bad));
	CHECK(fzn_node_files_verify(B, big->root, &dropped) == FZN_NODE_FILES_OK && dropped == 0u && same_files(data, kept),
	      "the file is not as it was once the disk reads again");
	B->checked.unread = 0;
	B->checked.tree_mended = 0;
	(void)remove(kept);
}

/* A NODE OVER THE LEAVES CHANGED ON THE DISK, sec 2179: every one of them
 * found and mended, none sent in a proof meanwhile. */
static void test_a_node_over_the_leaves(fzn_node_files_t *B, const fzn_node_file_ref_t *big, const char *in,
                                        struct peer *from)
{
	const long nodes = (long)(fzn_blob_levels_bytes(301u) / 32u);
	char tree[300], kept[300];
	uint64_t dropped = 9, length = 0;
	fzn_node_files_err_t e = FZN_NODE_FILES_OK;
	/* A key of its own: one drawn moves every later draw of the suite's. */
	static const uint8_t a_key[FZN_BLOB_KEY_LEN] = { 0x79 };
	fzn_node_file_ref_t other;
	int checked = 0, steps, missed = 0;
	long at;

	part_path(tree, sizeof(tree), in, big->root, ".tree");
	(void)snprintf(kept, sizeof(kept), "%s/kept-tree", top);
	CHECK(copy_file(tree, kept), "fixture: the tree kept beside");
	for (at = 301; at < nodes; at++) {
		B->checked.tree_mended = 0;
		missed += !(flip(in, big->root, ".tree", at * 32L + 5L)
		            && fzn_node_files_verify(B, big->root, &dropped) == FZN_NODE_FILES_OK && dropped == 0u
		            && B->checked.tree_mended && same_files(tree, kept));
	}
	CHECK(nodes == 301 + 150 + 75 + 37 + 18 + 9 + 4 + 2 + 1 && missed == 0,
	      "a node over the leaves changed was not found, or not mended");

	/* NOT SENT MEANWHILE: node 3 of level 1 is leaves 6 and 7, a sibling in the
	 * proof of 4 and 5 and in no proof of leaves past them. The check is the
	 * scrub's next, though its turn is another's, a step at a time. */
	(void)snprintf(kept, sizeof(kept), "%s/other", top);
	CHECK(make_source(kept, 5000u) && fzn_node_files_put_keyed(B, kept, a_key, &other) == FZN_NODE_FILES_OK,
	      "fixture: another file");
	(void)remove(kept);
	(void)snprintf(kept, sizeof(kept), "%s/kept-tree", top);
	for (steps = 0; steps < 100 && memcmp(B->scrub_after, big->root, FZN_BLOB_HASH_LEN) != 0; steps++)
		CHECK(fzn_node_files_scrub_slice(B, UINT64_MAX, &checked, &dropped) == FZN_NODE_FILES_OK, "fixture: the turn moved on");
	checked = 0;
	B->checked.tree_mended = 0;
	CHECK(serves(B, big->root, 4u, 2u) == 1 && B->suspect.state == FZN_NODE_FILES_SUSPECT_NONE
	              && flip(in, big->root, ".tree", (301L + 3L) * 32L) && serves(B, big->root, 4u, 2u) == 0
	              && B->suspect.state == FZN_NODE_FILES_SUSPECT_WAITING
	              && memcmp(B->suspect.root, big->root, FZN_BLOB_HASH_LEN) == 0 && serves(B, big->root, 128u, 64u) == 1,
	      "a proof with a changed node was sent, or the file not suspected, or a good span refused");
	for (steps = 0; e == FZN_NODE_FILES_OK && !checked && steps < 100; steps++) {
		e = fzn_node_files_scrub_slice(B, 50u, &checked, &dropped);
		missed += !checked && serves(B, big->root, 4u, 2u) != 0;
	}
	CHECK(e == FZN_NODE_FILES_OK && checked && steps == 13 && dropped == 0u && missed == 0 && B->checked.tree_mended
	              && B->suspect.state == FZN_NODE_FILES_SUSPECT_NONE && serves(B, big->root, 4u, 2u) == 1
	              && same_files(tree, kept),
	      "a file suspected was not checked and mended in steps, or its damage sent meanwhile");

	/* A LEAF AND A NODE OVER THE LEAVES: the leaf alone goes, the tree with it,
	 * and the tree is made again once the leaf is back. */
	CHECK(flip(in, big->root, "", (200L * 1056L) + 9L) && flip(in, big->root, ".tree", (301L + 20L) * 32L)
	              && fzn_node_files_verify(B, big->root, &dropped) == FZN_NODE_FILES_OK && dropped == 1u && !is_there(tree)
	              && fzn_node_files_fetch(B, big->root, peer_ask, from, 1000u, &length) == FZN_NODE_FILES_OK
	              && length == 1u && same_files(tree, kept),
	      "with a node wrong too, more than the leaf went, or the wrong node was kept past its fetch");

	/* SUSPECTED AND FOUND WHOLE is not checked for it again and again. */
	B->suspect.state = FZN_NODE_FILES_SUSPECT_WAITING;
	CHECK(fzn_node_files_scrub_slice(B, UINT64_MAX, &checked, &dropped) == FZN_NODE_FILES_OK && checked
	              && B->suspect.state == FZN_NODE_FILES_SUSPECT_GIVEN_UP,
	      "a file suspected and found whole is still suspected");
	B->suspect.state = FZN_NODE_FILES_SUSPECT_NONE;
	CHECK(fzn_node_files_remove(B, other.root) == FZN_NODE_FILES_OK, "fixture: the other file removed");
	(void)remove(kept);
}

/* A FULL DISK AT THE RECEIVER, sec 1998: a write refused part way is the
 * write's own error -- not the peer's leaves, which proved -- kept where
 * `get file` says it, the fetch ended rather than asking again what could
 * not be kept; with room again it goes on from where it stood, and the
 * words go. fuzzypickles' walk saw "the peer's leaves do not prove" over and
 * over, the file at 49% for good, under `ulimit -f`. */
static void test_a_full_disk_is_said(fzn_node_files_t *A, const fzn_node_file_ref_t *ref)
{
	static fzn_node_files_t B;
	static fzn_node_files_fetching_t f;
	fzn_node_file_status_t st;
	struct rlimit was, small;
	char dir_s[160], reply[400], line[80];
	char arg[FZN_BLOB_HASH_LEN * 2u + 1u];
	const char *why;
	fzn_node_files_err_t err;
	uint64_t length = 0;
	size_t i;
	void (*xfsz)(int);

	(void)snprintf(dir_s, sizeof(dir_s), "%s/full", top);
	for (i = 0; i < FZN_BLOB_HASH_LEN; i++)
		(void)snprintf(arg + (2u * i), 3u, "%02x", ref->root[i]);
	CHECK(fzn_node_files_init(&B, dir_s, &HASH, &AEAD, &RNG) == FZN_NODE_FILES_OK
	              && fzn_node_files_want(&B, ref->root, ref->length) == FZN_NODE_FILES_OK
	              && getrlimit(RLIMIT_FSIZE, &was) == 0,
	      "fixture: a store wanting a file A holds");
	/* ROOM FOR ABOUT A THIRD OF IT, as `ulimit -f` with SIGXFSZ ignored. */
	small = was;
	small.rlim_cur = 100u * 1024u;
	xfsz = signal(SIGXFSZ, SIG_IGN);
	CHECK(setrlimit(RLIMIT_FSIZE, &small) == 0, "fixture: a file size limit");
	err = fetch_through(A, &B, ref, &f);
	(void)setrlimit(RLIMIT_FSIZE, &was);
	(void)signal(SIGXFSZ, xfsz);
	why = fzn_node_files_stopped(&B, ref->root);
	CHECK(err == FZN_NODE_FILES_ERR_STORE && f.store_errno == EFBIG && f.stopped_anew && why
	              && strstr(why, "the disk refused") && strstr(why, strerror(EFBIG)),
	      "a write refused at the receiver was not said as the disk's, in the write's own words");
	CHECK(fzn_node_files_status(&B, ref->root, &st) == FZN_NODE_FILES_OK && !st.whole && st.held > 0u
	              && st.held < st.total && why && !strcmp(st.why, why),
	      "the file's state did not say why it stood part way");
	(void)snprintf(line, sizeof(line), "file %s", arg);
	CHECK(said(&B, FZN_VERB_GET, line, reply, sizeof(reply)) && strstr(reply, " partial ")
	              && strstr(reply, " stopped the disk refused: "),
	      "`get file` did not say why the file stood part way");
	/* ASKED AGAIN, THE SAME WORDS are not new. */
	CHECK(setrlimit(RLIMIT_FSIZE, &small) == 0 && (signal(SIGXFSZ, SIG_IGN), 1)
	              && fetch_through(A, &B, ref, &f) == FZN_NODE_FILES_ERR_STORE && !f.stopped_anew,
	      "the same refusal asked again was said as new");
	(void)setrlimit(RLIMIT_FSIZE, &was);
	(void)signal(SIGXFSZ, xfsz);
	/* ROOM AGAIN: on from where it stood, whole, nothing standing. */
	CHECK(fetch_through(A, &B, ref, &f) == FZN_NODE_FILES_OK
	              && fzn_node_files_held(&B, ref->root, &length) == FZN_NODE_FILES_OK && length == ref->length
	              && !fzn_node_files_stopped(&B, ref->root)
	              && fzn_node_files_status(&B, ref->root, &st) == FZN_NODE_FILES_OK && !st.why[0],
	      "with room again the file did not come whole, or why it had stood was still said");
	(void)fzn_node_files_remove(&B, ref->root);
	CHECK(entries(dir_s) == 0u && rmdir(dir_s) == 0, "the full disk's store did not empty");
}

/* A FILE CHANGED WHILE IT IS PUT, sec 1998: shortened in the first pass, or
 * written to behind it with its time put back, it is refused as changed --
 * "the key does not open it" sent the person looking for a key -- and leaves
 * nothing behind. */
static void test_a_file_changed_while_put(void)
{
	static fzn_node_files_t E;
	fzn_node_file_ref_t none;
	char dir_e[160], path[200];
	fzn_node_files_err_t e;
	struct stat st;
	int finished = 0, steps = 0, fd;
	uint8_t b = 0;

	(void)snprintf(dir_e, sizeof(dir_e), "%s/changed", top);
	(void)snprintf(path, sizeof(path), "%s/changing", top);
	CHECK(fzn_node_files_init(&E, dir_e, &HASH, &AEAD, &RNG) == FZN_NODE_FILES_OK
	              && make_source(path, 300u * 1024u) && fzn_node_files_put_begin(&E, path, NULL) == FZN_NODE_FILES_OK
	              && fzn_node_files_put_step(&E, 50u, &finished, &none) == FZN_NODE_FILES_OK && !finished,
	      "fixture: a put part way through its first pass");
	e = truncate(path, 100u * 1024u) == 0 ? FZN_NODE_FILES_OK : FZN_NODE_FILES_ERR_MALFORMED;
	while (e == FZN_NODE_FILES_OK && !finished && steps++ < 100)
		e = fzn_node_files_put_step(&E, 50u, &finished, &none);
	CHECK(e == FZN_NODE_FILES_ERR_CHANGED && !strcmp(fzn_node_files_err_str(e), "it changed while it was read"),
	      "a file shortened while it was put was not said to have changed");
	/* THE TIME PUT BACK: only the second pass's proof can tell. */
	finished = 0;
	steps = 0;
	CHECK(make_source(path, 300u * 1024u) && stat(path, &st) == 0
	              && fzn_node_files_put_begin(&E, path, NULL) == FZN_NODE_FILES_OK
	              && fzn_node_files_put_step(&E, 300u, &finished, &none) == FZN_NODE_FILES_OK && !finished,
	      "fixture: a put through its first pass");
	{
		const struct timespec times[2] = { st.st_atim, st.st_mtim };

		fd = open(path, O_RDWR);
		CHECK(fd >= 0 && pread(fd, &b, 1u, 10) == 1 && (b ^= 0x5au, 1) && pwrite(fd, &b, 1u, 10) == 1
		              && futimens(fd, times) == 0 && close(fd) == 0,
		      "fixture: a byte the first pass read changed, its time put back");
	}
	e = FZN_NODE_FILES_OK;
	while (e == FZN_NODE_FILES_OK && !finished && steps++ < 100)
		e = fzn_node_files_put_step(&E, 50u, &finished, &none);
	CHECK(e == FZN_NODE_FILES_ERR_CHANGED, "a file written to between the passes was not said to have changed");
	(void)remove(path);
	fzn_node_files_release(&E);
	CHECK(entries(dir_e) == 0u && rmdir(dir_e) == 0, "a put refused as changed left its working files");
}

/* READ AS IT LANDS, sec 1601: part way through a fetch's turn, before its
 * bitmap is checkpointed, the leaves placed are said held and read, those
 * not placed refused; once the turn ends the store no longer looks at it.
 * Before, nothing was held until the turn's end -- 37 s for 4096 leaves at
 * 20 per cent loss, every one of them arrived but none playable. */
static void test_a_leaf_is_read_as_it_lands(fzn_node_files_t *A,
                                            const fzn_node_file_ref_t *ref)
{
	static fzn_node_files_t B;
	static fzn_node_files_fetching_t f;
	static uint8_t reply[FZN_NODE_FILES_REPLY_MAX];
	uint8_t request[FZN_MSG_WANT_LEN];
	size_t len, peer, passes = 0, holders = 0;
	uint32_t tag;
	uint64_t placed = 0;
	fzn_node_file_status_t st;
	char dir_s[160], part[160];
	int whole = 1;

	(void)snprintf(dir_s, sizeof(dir_s), "%s/landing", top);
	(void)snprintf(part, sizeof(part), "%s/landing_part", top);
	CHECK(fzn_node_files_init(&B, dir_s, &HASH, &AEAD, &RNG) == FZN_NODE_FILES_OK
	              && fzn_node_files_want(&B, ref->root, ref->length) == FZN_NODE_FILES_OK
	              && fzn_node_files_fetching_begin(&f, &B, ref->root, 1u, 1u, UINT64_MAX)
	                         == FZN_NODE_FILES_OK,
	      "fixture: a stepped fetch begun at B");
	/* ONE SPAN PLACED, the rest of the turn still to come. */
	while (!fzn_node_files_fetching_over(&f) && f.placed == 0u && passes++ < 100u
	       && fzn_node_files_fetching_next(&f, 1000u, &peer, &tag, request, sizeof(request), &len)) {
		size_t got = fzn_node_files_answer(A, request, len, reply, sizeof(reply));

		fzn_node_files_fetching_take(&f, tag, got ? reply : NULL, got, 1000u);
	}
	CHECK(!fzn_node_files_fetching_over(&f) && f.placed > 0u && f.placed < 301u,
	      "fixture: the fetch is part way, a span placed");
	CHECK(fzn_node_files_status(&B, ref->root, &st) == FZN_NODE_FILES_OK && st.held == f.placed
	              && !st.whole,
	      "the leaves placed in the running turn not said held");
	CHECK(fzn_node_files_read_range(&B, ref, 0u, 1024u, part, &whole) == FZN_NODE_FILES_OK
	              && !whole,
	      "a leaf placed in the running turn was not read");
	{
		FILE *a = fopen(src_path, "rb"), *b = fopen(part, "rb");
		uint8_t want[1024], got[1024];

		CHECK(a && b && fread(want, 1u, sizeof(want), a) == sizeof(want)
		              && fread(got, 1u, sizeof(got), b) == sizeof(got)
		              && memcmp(want, got, sizeof(got)) == 0,
		      "the leaf read as it landed was not those bytes of the file");
		if (a)
			(void)fclose(a);
		if (b)
			(void)fclose(b);
	}
	(void)remove(part);
	CHECK(fzn_node_files_read_range(&B, ref, 299u * 1024u, 100u, part, &whole)
	              == FZN_NODE_FILES_ERR_ABSENT
	              && access(part, F_OK) != 0,
	      "a leaf the running turn had not placed was read");
	(void)fzn_node_files_fetching_end(&f, &placed, &holders);
	CHECK(B.receiving == NULL, "the store still looks at a fetch that has ended");
	(void)fzn_node_files_remove(&B, ref->root);
	CHECK(entries(dir_s) == 0u && rmdir(dir_s) == 0, "the landing fetch's store did not empty");
}

/* A PEER WHOSE LARGE ANSWERS ARE LOST, sec 839: a reply of more than four
 * leaves never arrives, as one of 31 pieces at 20 per cent loss nearly
 * never does. The span asked of it shrinks to what comes, and the file is
 * whole at the end; asked 64 leaves a time, the peer was given up on after
 * three silences and the fetch ended with nothing. */
static void test_a_lossy_peer_is_asked_less(fzn_node_files_t *A,
                                            const fzn_node_file_ref_t *ref)
{
	static fzn_node_files_t B;
	static fzn_node_files_fetching_t f;
	static uint8_t reply[FZN_NODE_FILES_REPLY_MAX];
	uint8_t requests[8][FZN_MSG_WANT_LEN];
	size_t lens[8], peer, n, i, holders = 0, passes = 0, lost = 0;
	uint32_t tags[8];
	uint64_t placed = 0, length = 0;
	char dir_s[160], out_s[160];

	(void)snprintf(dir_s, sizeof(dir_s), "%s/lossy", top);
	(void)snprintf(out_s, sizeof(out_s), "%s/lossy_out", top);
	CHECK(fzn_node_files_init(&B, dir_s, &HASH, &AEAD, &RNG) == FZN_NODE_FILES_OK
	              && fzn_node_files_want(&B, ref->root, ref->length) == FZN_NODE_FILES_OK
	              && fzn_node_files_fetching_begin(&f, &B, ref->root, 1u, 4u, UINT64_MAX)
	                         == FZN_NODE_FILES_OK,
	      "fixture: a fetch from a lossy peer, begun at B");
	while (!fzn_node_files_fetching_over(&f) && passes++ < 20000u) {
		for (n = 0; n < 8u && fzn_node_files_fetching_next(&f, 1000u, &peer, &tags[n], requests[n],
		                                                   sizeof(requests[n]), &lens[n]);
		     n++)
			;
		for (i = 0; i < n; i++) {
			size_t len = fzn_node_files_answer(A, requests[i], lens[i], reply, sizeof(reply));

			if (!(tags[i] & FZN_NODE_FILES_TAG_HOLDS)
			    && f.out[tags[i] & 0xffu].range.count > 4u) {
				lost++;
				fzn_node_files_fetching_take(&f, tags[i], NULL, 0, 1000u);
				continue;
			}
			fzn_node_files_fetching_take(&f, tags[i], len ? reply : NULL, len, 1000u);
		}
	}
	CHECK(lost > 0u, "fixture: no answer large enough to lose was asked for");
	CHECK(fzn_node_files_fetching_end(&f, &placed, &holders) == FZN_NODE_FILES_OK
	              && fzn_node_files_held(&B, ref->root, &length) == FZN_NODE_FILES_OK
	              && length == ref->length
	              && fzn_node_files_export(&B, ref, out_s) == FZN_NODE_FILES_OK
	              && same_files(src_path, out_s),
	      "a fetch from a peer losing large answers did not end whole");
	(void)remove(out_s);
	(void)fzn_node_files_remove(&B, ref->root);
	CHECK(entries(dir_s) == 0u && rmdir(dir_s) == 0, "the lossy fetch's store did not empty");
}

/* A FETCH OVER A LINK OF `rate` LEAVES A SECOND and `base_ms` of round
 * trip, simulated: each reply enters the link's one queue when its request
 * arrives, leaves it at the link's rate, and comes half a round trip later.
 * `*waited_ms` is the longest anything else entering the queue just after a
 * span -- a round's ask, a call's word -- waited to leave it, once the
 * fetch's first span had come; `*took_ms` the fetch's time, `*largest` its
 * largest span asked. 1 when the file ended whole. */
static uint64_t turn_of; /* a turn's length for the next such fetch, 0 for none, sec 2440 */
static int turn_ended;
static uint64_t turn_placed;
static int fetch_over_a_link(fzn_node_files_t *A, const fzn_node_file_ref_t *ref,
                             const char *name, uint64_t rate, uint64_t base_ms,
                             uint64_t *waited_ms, uint64_t *took_ms, uint64_t *largest)
{
	static fzn_node_files_t B;
	static fzn_node_files_fetching_t f;
	static uint8_t reply[FZN_NODE_FILES_REPLY_MAX];
	static struct {
		uint8_t request[FZN_MSG_WANT_LEN];
		size_t len;
		uint32_t tag;
		uint64_t at_us;
	} out[16];
	const uint64_t start_us = 1000000u, half_us = base_ms * 500u;
	uint64_t now_us = start_us, free_us = 0, placed = 0;
	size_t n_out = 0, peer, i, holders = 0, passes = 0;
	char dir_s[160];
	int whole;

	*waited_ms = *took_ms = *largest = 0;
	turn_ended = 0;
	(void)snprintf(dir_s, sizeof(dir_s), "%s/%s", top, name);
	if (fzn_node_files_init(&B, dir_s, &HASH, &AEAD, &RNG) != FZN_NODE_FILES_OK
	    || fzn_node_files_want(&B, ref->root, ref->length) != FZN_NODE_FILES_OK
	    || fzn_node_files_fetching_begin(&f, &B, ref->root, 1u, 2u, UINT64_MAX)
	               != FZN_NODE_FILES_OK)
		return 0;
	while (!fzn_node_files_fetching_over(&f) && passes++ < 100000u) {
		size_t first = 0;

		if (turn_of && fzn_node_files_fetching_turn(&f, now_us / 1000u, turn_of))
			turn_ended++;
		/* WHAT THE FETCH ASKS NOW, each reply queued on the link. */
		while (n_out < 16u
		       && fzn_node_files_fetching_next(&f, now_us / 1000u, &peer, &out[n_out].tag,
		                                       out[n_out].request, sizeof(out[n_out].request),
		                                       &out[n_out].len)) {
			const uint64_t enter_us = now_us + half_us;
			uint64_t leaves = 1u;

			if (!(out[n_out].tag & FZN_NODE_FILES_TAG_HOLDS)) {
				leaves = f.out[out[n_out].tag & 0xffu].range.count;
				if (leaves > *largest)
					*largest = leaves;
			}
			free_us = (free_us > enter_us ? free_us : enter_us) + leaves * 1000000u / rate;
			if (f.placed && (free_us - enter_us) / 1000u > *waited_ms)
				*waited_ms = (free_us - enter_us) / 1000u;
			out[n_out].at_us = free_us + half_us;
			n_out++;
		}
		if (!n_out) {
			/* NOTHING OUT AND NOTHING ASKED: a span's deadline to wait. */
			now_us += 100000u;
			continue;
		}
		for (i = 1; i < n_out; i++)
			if (out[i].at_us < out[first].at_us)
				first = i;
		now_us = out[first].at_us;
		{
			size_t len = fzn_node_files_answer(A, out[first].request, out[first].len, reply,
			                                   sizeof(reply));

			fzn_node_files_fetching_take(&f, out[first].tag, len ? reply : NULL, len,
			                             now_us / 1000u);
		}
		out[first] = out[--n_out];
	}
	*took_ms = (now_us - start_us) / 1000u;
	whole = fzn_node_files_fetching_end(&f, &placed, &holders) == FZN_NODE_FILES_OK;
	turn_placed = placed;
	(void)fzn_node_files_remove(&B, ref->root);
	return entries(dir_s) == 0u && rmdir(dir_s) == 0 && whole;
}

/* A FETCH YIELDS TO THE ESTATE ON A SLOW LINK, sec 1996: over a link of 100
 * leaves a second, about 0.8 Mbit, with 40 ms of round trip, what else
 * crosses it waits a few hundred milliseconds behind the fetch at the most,
 * and the link is kept busy -- the file in a fifth longer than the
 * link takes to carry it. Before, two spans of 64 leaves were kept out
 * whatever the link: 1.3 s of queue, and each of them burst at once. On a
 * fast link the spans are asked whole, as they were. */
static void test_a_fetch_yields_on_a_slow_link(fzn_node_files_t *A,
                                               const fzn_node_file_ref_t *ref)
{
	uint64_t waited = 0, took = 0, largest = 0, carry_ms = ref->length / 1024u * 10u;

	CHECK(fetch_over_a_link(A, ref, "slow", 100u, 40u, &waited, &took, &largest),
	      "a fetch over a slow link did not end whole");
	if (waited > 400u || took > carry_ms + carry_ms / 5u + 200u)
		fprintf(stderr, "  over 100 leaves/s: waited %llu ms behind the fetch, %llu ms for "
		        "the file, the link carries it in %llu ms, largest span %llu\n",
		        (unsigned long long)waited, (unsigned long long)took,
		        (unsigned long long)carry_ms, (unsigned long long)largest);
	CHECK(waited <= 400u, "over a slow link the fetch kept everything else waiting");
	CHECK(took <= carry_ms + carry_ms / 5u + 200u, "over a slow link the fetch left the link idle");
	CHECK(fetch_over_a_link(A, ref, "fast", 1000000u, 1u, &waited, &took, &largest)
	              && largest == FZN_NODE_FILES_SPAN,
	      "over a fast link the fetch did not ask its spans whole");
}

/* A SLOW HOLDER GIVES UP ITS TURN, sec 2440, where others wait: what came by then is kept and
 * nothing more is asked. One that would be done in as long again goes on, and so does a fast. */
static void test_a_slow_fetch_ends_its_turn(fzn_node_files_t *A, const fzn_node_file_ref_t *ref)
{
	uint64_t waited = 0, took = 0, largest = 0, carry_ms = ref->length / 1024u * 10u;

	turn_of = carry_ms / 10u;
	CHECK(!fetch_over_a_link(A, ref, "turn", 100u, 40u, &waited, &took, &largest) && turn_ended == 1
	              && turn_placed > 0u && took >= turn_of && took < carry_ms / 2u,
	      "a slow fetch kept the others waiting until it was whole");
	turn_of = carry_ms * 2u / 3u;
	CHECK(fetch_over_a_link(A, ref, "nearly", 100u, 40u, &waited, &took, &largest) && turn_ended == 0,
	      "a fetch nearly done was put off for its turn");
	turn_of = 20000u;
	CHECK(fetch_over_a_link(A, ref, "quick", 1000000u, 1u, &waited, &took, &largest) && turn_ended == 0,
	      "a fast fetch had its turn ended");
	turn_of = 0;
}

/* A SHORT FILE FROM A LOSSY PEER, sec 839: a 30-leaf file's first span is
 * its largest canonical one, 16 leaves, and a silence halves what was
 * asked -- 8, then 4, which comes: two silences. Halved from the ceiling
 * of 64 instead, 32 still asks 16 again, and it is four. One span out at
 * a time, so the silences before the first answer are counted. */
static void test_a_short_file_halves_what_was_asked(fzn_node_files_t *A,
                                                    const fzn_node_file_ref_t *ref)
{
	static fzn_node_files_t B;
	static fzn_node_files_fetching_t f;
	static uint8_t reply[FZN_NODE_FILES_REPLY_MAX];
	uint8_t request[FZN_MSG_WANT_LEN];
	size_t len_req, peer, holders = 0, passes = 0, silences = 0;
	uint32_t tag;
	uint64_t placed = 0, length = 0;
	char dir_s[160];
	int answered = 0;

	(void)snprintf(dir_s, sizeof(dir_s), "%s/short", top);
	CHECK(fzn_node_files_init(&B, dir_s, &HASH, &AEAD, &RNG) == FZN_NODE_FILES_OK
	              && fzn_node_files_want(&B, ref->root, ref->length) == FZN_NODE_FILES_OK
	              && fzn_node_files_fetching_begin(&f, &B, ref->root, 1u, 1u, UINT64_MAX)
	                         == FZN_NODE_FILES_OK,
	      "fixture: a fetch of a 30-leaf file, a span at a time");
	while (!fzn_node_files_fetching_over(&f) && passes++ < 5000u) {
		size_t len;

		if (!fzn_node_files_fetching_next(&f, 1000u, &peer, &tag, request, sizeof(request),
		                                  &len_req))
			continue;
		len = fzn_node_files_answer(A, request, len_req, reply, sizeof(reply));
		if (!(tag & FZN_NODE_FILES_TAG_HOLDS) && f.out[tag & 0xffu].range.count > 4u) {
			if (!answered)
				silences++;
			fzn_node_files_fetching_take(&f, tag, NULL, 0, 1000u);
			continue;
		}
		if (!(tag & FZN_NODE_FILES_TAG_HOLDS))
			answered = 1;
		fzn_node_files_fetching_take(&f, tag, len ? reply : NULL, len, 1000u);
	}
	CHECK(silences == 2u, "a short file's span did not halve from what was asked");
	CHECK(fzn_node_files_fetching_end(&f, &placed, &holders) == FZN_NODE_FILES_OK
	              && fzn_node_files_held(&B, ref->root, &length) == FZN_NODE_FILES_OK
	              && length == ref->length,
	      "a short file from a lossy peer did not end whole");
	(void)fzn_node_files_remove(&B, ref->root);
	CHECK(entries(dir_s) == 0u && rmdir(dir_s) == 0, "the short fetch's store did not empty");
}

/* AS MANY WANTED AS ASKED FOR, sec 1922: the 65th was refused, and 70 pictures sent at once
 * lost some on a busy host. In a `small` build the bound stands, and says so (sec 846). */
#ifdef FZN_NODE_FILES_WANTED_MOST
#define WANTED_HERE FZN_NODE_FILES_WANTED_MOST
#else
#define WANTED_HERE (3u * FZN_NODE_FILES_WANTS_MAX)
#endif
static void test_as_many_wanted_as_asked_for(void)
{
	static fzn_node_files_t W;
	uint8_t root[FZN_BLOB_HASH_LEN];
	char dir_w[160];
	size_t k;
	fzn_node_files_err_t err = FZN_NODE_FILES_OK;

	(void)snprintf(dir_w, sizeof(dir_w), "%s/wants", top);
	CHECK(fzn_node_files_init(&W, dir_w, &HASH, &AEAD, &RNG) == FZN_NODE_FILES_OK,
	      "fixture: a store for wants");
	for (k = 0; k < WANTED_HERE && err == FZN_NODE_FILES_OK; k++) {
		memset(root, 0x7a, sizeof(root));
		root[0] = (uint8_t)k;
		err = fzn_node_files_want(&W, root, 5000u);
	}
	CHECK(err == FZN_NODE_FILES_OK && fzn_node_files_wanted(&W, NULL, NULL, 0)
	                                          == WANTED_HERE,
	      "a file wanted beside many others was refused");
#ifdef FZN_NODE_FILES_WANTED_MOST
	memset(root, 0x7b, sizeof(root));
	CHECK(fzn_node_files_want(&W, root, 5000u) == FZN_NODE_FILES_ERR_FULL,
	      "a want past the bound was taken, or refused as something else");
#endif
	memset(root, 0x7a, sizeof(root));
	root[0] = 0u;
	CHECK(fzn_node_files_want(&W, root, 5000u) == FZN_NODE_FILES_OK,
	      "a file wanted again at the bound was refused");
	for (k = 0; k < WANTED_HERE; k++) {
		memset(root, 0x7a, sizeof(root));
		root[0] = (uint8_t)k;
		(void)fzn_node_files_remove(&W, root);
	}
	CHECK(entries(dir_w) == 0u && rmdir(dir_w) == 0, "the wants' store did not empty");
}

/* THE SETTINGS THE STICKER VERBS READ, held in memory: a few cells, so
 * this test need not link the settings and the journal behind them, and
 * the conversion of a kept pack (sec 1278) has cells to find and change. */
static struct cell {
	fzn_scope_t scope;
	uint8_t about[FZN_SUBJECT_LEN];
	uint8_t key[FZN_SETTING_KEY_MAX];
	size_t key_len;
	uint8_t value[FZN_SETTING_VALUE_MAX];
	size_t value_len;
	int set;
} cells[320];

static struct cell *cell_of(fzn_scope_t scope, const uint8_t *about, const uint8_t *key, size_t key_len)
{
	size_t i;

	for (i = 0; i < sizeof(cells) / sizeof(cells[0]); i++)
		if (cells[i].key_len == key_len && cells[i].scope == scope
		    && !memcmp(cells[i].about, about, FZN_SUBJECT_LEN) && !memcmp(cells[i].key, key, key_len))
			return &cells[i];
	return NULL;
}

int fzn_node_settings_get(const fzn_node_settings_t *ns, fzn_scope_t scope,
                          const uint8_t about[FZN_SUBJECT_LEN], const uint8_t *key,
                          size_t key_len, uint8_t *value, size_t *value_len,
                          fzn_setting_rank_t *rank)
{
	const struct cell *c = cell_of(scope, about, key, key_len);

	(void)ns, (void)rank;
	if (!c || !c->set)
		return 0;
	memcpy(value, c->value, c->value_len);
	*value_len = c->value_len;
	return 1;
}

fzn_node_settings_err_t fzn_node_settings_each(const fzn_node_settings_t *ns,
                                               fzn_node_settings_each_fn each, void *ctx)
{
	fzn_setting_t one;
	size_t i;

	(void)ns;
	for (i = 0; i < sizeof(cells) / sizeof(cells[0]); i++) {
		if (!cells[i].set)
			continue;
		memset(&one, 0, sizeof(one));
		one.scope = cells[i].scope;
		one.about = cells[i].about;
		one.key = cells[i].key;
		one.key_len = cells[i].key_len;
		one.set = 1;
		one.value = cells[i].value;
		one.value_len = cells[i].value_len;
		each(ctx, &one, FZN_SETTING_RANK_ROOT);
	}
	return FZN_NODE_SETTINGS_OK;
}

fzn_node_settings_err_t fzn_node_settings_write(const fzn_node_settings_t *ns,
                                                fzn_scope_t scope,
                                                const uint8_t about[FZN_SUBJECT_LEN],
                                                const uint8_t *key, size_t key_len, int set,
                                                const uint8_t *value, size_t value_len)
{
	struct cell *c = cell_of(scope, about, key, key_len);
	size_t i;

	(void)ns;
	if (!c)
		for (i = 0; i < sizeof(cells) / sizeof(cells[0]) && !c; i++)
			if (!cells[i].set && !cells[i].key_len)
				c = &cells[i];
	if (!c || key_len > sizeof(c->key) || value_len > sizeof(c->value))
		return FZN_NODE_SETTINGS_REFUSED;
	c->scope = scope;
	memcpy(c->about, about, FZN_SUBJECT_LEN);
	memcpy(c->key, key, key_len);
	c->key_len = key_len;
	c->set = set;
	/* NOTHING COPIED FROM NULL: an unset value comes as NULL, and a copy of
	 * none from it is still undefined (UBSan stopped the sanitized suite). */
	if (set && value_len)
		memcpy(c->value, value, value_len);
	c->value_len = set ? value_len : 0u;
	return FZN_NODE_SETTINGS_OK;
}

#ifdef FZN_STICKERS_ON
/* THE ANSWERS A BINARY PACKS REQUEST WROTE (sec 1172). */
static struct {
	uint8_t m[2][FZN_NODE_STICKERS_BINARY_MAX];
	size_t n;
} sbin;

static int sbin_put(void *ctx, const uint8_t *msg, size_t len)
{
	(void)ctx;
	if (sbin.n == 2u || len > sizeof(sbin.m[0]))
		return 0;
	memcpy(sbin.m[sbin.n++], msg, len);
	return 1;
}

/* THE STICKER VERBS, ANOTHER USER'S, sec 689's authorization bar (sec
 * 845): every one refused, reads included, before anything is read. */
static void test_the_sticker_verbs_are_this_users(fzn_node_files_t *files)
{
	static const struct {
		fzn_verb_t verb;
		const char *arg;
	} OTHERS[] = {
		{ FZN_VERB_LIST, "sticker" },
		{ FZN_VERB_LIST, "sticker 0" },
		{ FZN_VERB_GET, "sticker 00 1" },
		{ FZN_VERB_PUT, "sticker /tmp/x.spec" },
		{ FZN_VERB_ADD, "sticker 00" },
		{ FZN_VERB_REMOVE, "sticker 00" },
	};
	fzn_node_stickers_t st;
	fzn_request_t r;
	char reply[256];
	size_t i, n;

	memset(&st, 0, sizeof(st));
	st.files = files;
	for (i = 0; i < sizeof(OTHERS) / sizeof(OTHERS[0]); i++) {
		memset(&r, 0, sizeof(r));
		r.parsed = OTHERS[i].verb;
		r.arg = (const uint8_t *)OTHERS[i].arg;
		r.arg_len = strlen(OTHERS[i].arg);
		n = fzn_node_stickers_local(&st, FZN_ORIGIN_LOCAL, &r, reply, sizeof(reply));
		CHECK(n > 7u && memcmp(reply, "denied ", 7u) == 0,
		      "another user was not refused a sticker verb");
	}
	/* IN BINARY, sec 1172: a row sent as a request is no request, and is
	 * refused as malformed rather than answered as the listing. */
	{
		uint8_t row[2 + 32 + 8 + 3] = { 0x16, 0x81 };

		memset(&sbin, 0, sizeof(sbin));
		CHECK(fzn_node_stickers_binary(&st, row, sizeof(row), sbin_put, NULL) && sbin.n == 1u
		              && sbin.m[0][0] == 0x13 && sbin.m[0][1] == 2,
		      "a pack row sent as a request was answered as the listing");
	}
}

/* A PACK UNDER ITS OWN KEY, sec 1278: one file put twice under one key is
 * one blob, answered without being written again; another file under its
 * own key is another. */
static void test_a_key_from_the_content(fzn_node_files_t *files)
{
	fzn_node_file_ref_t a, b, c;
	uint8_t key[FZN_BLOB_KEY_LEN];
	memset(key, 0x5c, sizeof(key));
	CHECK(make_source(src_path, 3000u) && fzn_node_files_put_keyed(files, src_path, key, &a) == FZN_NODE_FILES_OK,
	      "a file under the caller's key was not put");
	CHECK(fzn_node_files_put_keyed(files, src_path, key, &b) == FZN_NODE_FILES_OK
	              && !memcmp(a.root, b.root, sizeof(a.root)) && !memcmp(b.key, key, sizeof(key)),
	      "one file put twice under one key was two blobs");
	key[0] ^= 1u;
	CHECK(fzn_node_files_put_keyed(files, src_path, key, &c) == FZN_NODE_FILES_OK
	              && memcmp(a.root, c.root, sizeof(a.root)) != 0,
	      "one file under two keys was one blob");
	CHECK(fzn_node_files_put_keyed(files, src_path, NULL, &c) == FZN_NODE_FILES_ERR_MALFORMED,
	      "a keyed put took no key");
	(void)fzn_node_files_remove(files, a.root);
	(void)fzn_node_files_remove(files, c.root);
}

/* `arg` asked of the stickers as their own user: 1 with an answer. */
static int said_stickers(fzn_node_stickers_t *st, fzn_verb_t verb, const char *arg, char *reply, size_t cap)
{
	fzn_request_t r;
	size_t n;

	memset(&r, 0, sizeof(r));
	r.parsed = verb;
	r.arg = (const uint8_t *)arg;
	r.arg_len = strlen(arg);
	n = fzn_node_stickers_local(st, FZN_ORIGIN_SAME_USER, &r, reply, cap - 1u);
	reply[n < cap ? n : 0u] = '\0';
	return n != 0u;
}

/* A RANGE READ INTO MEMORY, sec 2179: any of it as the file has it, and none
 * of one that is damaged or past its end. */
static void test_a_range_is_read_into_memory(fzn_node_files_t *files, const char *in)
{
	static const struct {
		uint64_t at;
		size_t len;
	} RANGES[] = { { 0u, 9000u }, { 0u, 1u }, { 1023u, 2u }, { 1500u, 4000u }, { 8999u, 1u } };
	static uint8_t whole[9000], out[9000];
	static const uint8_t none[9000];
	fzn_node_file_ref_t ref;
	size_t i, wrong = 0;
	FILE *f;

	CHECK(make_source(src_path, sizeof(whole)) && (f = fopen(src_path, "rb")) != NULL
	              && fread(whole, 1u, sizeof(whole), f) == sizeof(whole) && fclose(f) == 0
	              && fzn_node_files_put_keyed(files, src_path, (const uint8_t *)"a key of this test's own, 32 byte", &ref)
	                         == FZN_NODE_FILES_OK,
	      "fixture: a file to read from");
	for (i = 0; i < sizeof(RANGES) / sizeof(RANGES[0]); i++)
		wrong += fzn_node_files_read_into(files, &ref, RANGES[i].at, RANGES[i].len, out) != FZN_NODE_FILES_OK
		         || memcmp(out, whole + RANGES[i].at, RANGES[i].len) != 0;
	CHECK(wrong == 0u && fzn_node_files_read_into(files, &ref, 8999u, 2u, out) == FZN_NODE_FILES_ERR_MALFORMED,
	      "a range read into memory was not the file's, or one past its end was read");
	memset(out, 0, sizeof(out));
	CHECK(flip(in, ref.root, "", (3L * 1056L) + 100L)
	              && fzn_node_files_read_into(files, &ref, 0u, 9000u, out) == FZN_NODE_FILES_ERR_CRYPTO
	              && memcmp(out, none, sizeof(out)) == 0
	              && fzn_node_files_read_into(files, &ref, 4096u, 4000u, out) == FZN_NODE_FILES_OK
	              && memcmp(out, whole + 4096, 4000u) == 0,
	      "a range over a damaged leaf was given, or the rest of the file refused for it");
	(void)fzn_node_files_remove(files, ref.root);
}

/* What `put_apart` is made to say, and how often it was asked. */
static struct {
	fzn_node_stickers_put_how_t how;
	unsigned asked;
	fzn_node_file_ref_t ref;
} apart;

static fzn_node_stickers_put_how_t put_apart(void *ctx, const char *path, fzn_node_sticker_built_t *built,
                                             fzn_node_file_ref_t *ref, char *reply, size_t cap)
{
	(void)ctx;
	(void)path;
	apart.asked++;
	if (apart.how == FZN_NODE_STICKERS_PUT_REFUSED)
		(void)snprintf(reply, cap, "malformed as the child said\n");
	(void)snprintf(built->name, sizeof(built->name), "a large pack");
	built->name_len = strlen(built->name);
	*ref = apart.ref;
	return apart.how;
}

/* What `read_apart` answers, and how often it was asked. */
static int read_later;
static unsigned read_asked;

static int read_apart(void *ctx)
{
	(void)ctx;
	read_asked++;
	return read_later;
}

/* A LARGE PACK, sec 2179: what it says of its stickers read past the first
 * piece, its art only where it is asked for, and put by somebody else. */
#define PACK_STICKERS 60u
static void test_a_large_pack_reads_only_what_is_asked(fzn_node_files_t *files, const char *in)
{
	static uint8_t art_bytes[PACK_STICKERS][4096], drawn[4097], large[(1u << 20) + 7u], large_drawn[sizeof(large) + 1u];
	static const uint8_t *art[PACK_STICKERS][FZN_STICKER_RENDITIONS_MAX];
	static uint32_t art_len[PACK_STICKERS][FZN_STICKER_RENDITIONS_MAX];
	static const uint8_t *sound[PACK_STICKERS];
	static uint32_t sound_len[PACK_STICKERS];
	static char spec[256u * 1024u], reply[FZN_REPLY_MAX + 2u];
	static uint8_t estate[FZN_PUBKEY_LEN], host[FZN_PUBKEY_LEN];
	static fzn_node_settings_t ns;
	fzn_sticker_manifest_t m;
	fzn_node_stickers_t st;
	char err[160], root[65], arg[400], out[300];
	uint8_t *pack = NULL;
	size_t at, i, k, len = 0;
	uint64_t before;
	FILE *f;

	memset(cells, 0, sizeof(cells));
	memset(estate, 0xe5, sizeof(estate));
	memset(host, 0x40, sizeof(host));
	ns.estate = estate;
	memset(&st, 0, sizeof(st));
	st.files = files;
	st.settings = &ns;
	st.host = host;
	st.hash = &HASH;
	at = (size_t)snprintf(spec, sizeof(spec), "name a large pack\n");
	for (i = 0; i < PACK_STICKERS; i++) {
		at += (size_t)snprintf(spec + at, sizeof(spec) - at, "sticker %zu static\n", i + 1u);
		for (k = 0; k < 8u; k++)
			at += (size_t)snprintf(spec + at, sizeof(spec) - at, "keyword %zu %0200zu\n", k, i);
		at += (size_t)snprintf(spec + at, sizeof(spec) - at, "main png 8 8 art/a.png\n");
		memset(art_bytes[i], (int)(i + 1u), sizeof(art_bytes[i]));
		art[i][0] = art_bytes[i];
		art_len[i][0] = sizeof(art_bytes[i]);
	}
	memset(large, 0x5b, sizeof(large));
	art[1][0] = large;
	art_len[1][0] = sizeof(large);
	memset(&m, 0, sizeof(m));
	m.entries = calloc(PACK_STICKERS, sizeof(m.entries[0]));
	m.cap = PACK_STICKERS;
	CHECK(m.entries && fzn_sticker_spec_parse(spec, at, &m, err, sizeof(err)), "fixture: a spec of sixty stickers");
	m.id = 78u;
	CHECK(fzn_sticker_pack_build(&m, (const uint8_t *const(*)[FZN_STICKER_RENDITIONS_MAX])art,
	                             (const uint32_t(*)[FZN_STICKER_RENDITIONS_MAX])art_len, (const uint8_t *const *)sound,
	                             sound_len, NULL, 0, &len)
	              && (pack = malloc(len)) != NULL
	              && fzn_sticker_pack_build(&m, (const uint8_t *const(*)[FZN_STICKER_RENDITIONS_MAX])art,
	                                        (const uint32_t(*)[FZN_STICKER_RENDITIONS_MAX])art_len,
	                                        (const uint8_t *const *)sound, sound_len, pack, len, &len)
	              && len > 64u * 1024u + sizeof(art_bytes) && (f = fopen(src_path, "wb")) != NULL
	              && fwrite(pack, 1u, len, f) == len && fclose(f) == 0,
	      "fixture: its pack, what it says of them past the first piece read");
	free(pack);
	free(m.entries);

	/* PUT BY SOMEBODY ELSE: not here until they say it is, and then kept. */
	(void)snprintf(arg, sizeof(arg), "sticker %s", src_path);
	CHECK(fzn_node_files_put_keyed(files, src_path, (const uint8_t *)"another key of this test, 32 byte", &apart.ref)
	              == FZN_NODE_FILES_OK,
	      "fixture: the pack put");
	st.put_apart = put_apart;
	apart.asked = 0;
	apart.how = FZN_NODE_STICKERS_PUT_LATER;
	CHECK(said_stickers(&st, FZN_VERB_PUT, arg, reply, sizeof(reply)) && !strncmp(reply, "error ", 6u)
	              && said_stickers(&st, FZN_VERB_LIST, "sticker", reply, sizeof(reply)) && !strncmp(reply, "ok 0 ", 5u),
	      "a pack being put apart was answered as put, or kept before it was");
	apart.how = FZN_NODE_STICKERS_PUT_REFUSED;
	CHECK(said_stickers(&st, FZN_VERB_PUT, arg, reply, sizeof(reply)) && !strcmp(reply, "malformed as the child said\n"),
	      "why a pack was not built was not said");
	apart.how = FZN_NODE_STICKERS_PUT_DONE;
	CHECK(said_stickers(&st, FZN_VERB_PUT, arg, reply, sizeof(reply)) && !strncmp(reply, "ok ", 3u) && apart.asked == 3u,
	      "a pack put apart was not kept");
	memcpy(root, reply + 3, 64u);
	root[64] = '\0';

	/* WHAT IT SAYS, and no more: a page of its stickers, the art unread. */
	(void)snprintf(arg, sizeof(arg), "sticker %s", root);
	before = opened_leaves;
	CHECK(said_stickers(&st, FZN_VERB_LIST, arg, reply, sizeof(reply)) && !strncmp(reply, "ok 60 0 1,", 10u),
	      "a pack whose stickers run past the first piece was not listed");
	CHECK(opened_leaves - before > 64u && opened_leaves - before < (len / 1024u) - 80u,
	      "a pack's art was read to list its stickers");
	/* A LARGE ONE'S ART WRITTEN BY SOMEBODY ELSE, and not here as well; a small
	 * one's in the call. */
	(void)snprintf(out, sizeof(out), "%s/drawn", top);
	(void)snprintf(arg, sizeof(arg), "sticker %s 2 main %s", root, out);
	st.read_apart = read_apart;
	read_later = 1;
	read_asked = 0;
	before = opened_leaves;
	CHECK(said_stickers(&st, FZN_VERB_GET, arg, reply, sizeof(reply)) && !strncmp(reply, "error ", 6u) && read_asked == 1u
	              && access(out, F_OK) != 0 && opened_leaves - before < 500u,
	      "a large rendition being written by somebody else was read or written here too");
	read_later = 0;
	CHECK(said_stickers(&st, FZN_VERB_GET, arg, reply, sizeof(reply)) && !strncmp(reply, "ok ", 3u) && read_asked == 2u
	              && (f = fopen(out, "rb")) != NULL && fread(large_drawn, 1u, sizeof(large_drawn), f) == sizeof(large)
	              && fclose(f) == 0 && !memcmp(large_drawn, large, sizeof(large)) && remove(out) == 0,
	      "a large rendition nobody else writes was not written here");
	read_later = 1;
	(void)snprintf(arg, sizeof(arg), "sticker %s 3 main %s", root, out);
	CHECK(said_stickers(&st, FZN_VERB_GET, arg, reply, sizeof(reply)) && !strncmp(reply, "ok ", 3u) && read_asked == 2u
	              && remove(out) == 0,
	      "a small rendition was not written in the call");
	read_later = 0;
	/* THE LAST ONE'S ART DAMAGED: the first one's is written out all the same. */
	(void)snprintf(arg, sizeof(arg), "sticker %s 1 main %s", root, out);
	CHECK(flip(in, apart.ref.root, "", (long)((len - 100u) / 1024u) * 1056L + 40L)
	              && said_stickers(&st, FZN_VERB_GET, arg, reply, sizeof(reply)) && !strncmp(reply, "ok ", 3u)
	              && (f = fopen(out, "rb")) != NULL && fread(drawn, 1u, sizeof(drawn), f) == 4096u && fclose(f) == 0
	              && memcmp(drawn, art_bytes[0], 4096u) == 0 && remove(out) == 0,
	      "one sticker's art was not written out as it is, or refused for another's");
	(void)snprintf(arg, sizeof(arg), "sticker %s 60 main %s", root, out);
	CHECK(said_stickers(&st, FZN_VERB_GET, arg, reply, sizeof(reply)) && !strncmp(reply, "error the rendition", 19u)
	              && access(out, F_OK) != 0,
	      "a sticker's damaged art was written out");
	(void)fzn_node_files_remove(files, apart.ref.root);
}

/* WHAT ONE STICKER TAKES IN A PACK at its least: 64 bytes, no phrase, one
 * rendition of the data's one byte. */
static size_t least_sticker(uint8_t *at, uint64_t id)
{
	memset(at, 0, 64u);
	fzn_put_be64(at, id);
	at[16] = FZN_STICKER_STATIC;
	at[49] = 1u;
	at[50] = FZN_STICKER_MAIN;
	at[51] = FZN_STICKER_PNG;
	at[53] = at[55] = 8u;
	at[63] = 1u;
	return 64u;
}

/* The resident set at its largest so far, in KiB. */
static long rss_most(void)
{
	struct rusage u;

	return getrusage(RUSAGE_SELF, &u) == 0 ? u.ru_maxrss : 0;
}

static struct {
	size_t n, wrong;
} walked;

static void count_one(void *ctx, const struct fzn_sticker_entry *e, unsigned main_w, unsigned main_h)
{
	(void)ctx;
	walked.n++;
	walked.wrong += e->id != walked.n || e->keyword_count != 0u || main_w != 8u || main_h != 8u;
}

/* A PACK OF MANY SMALL STICKERS, sec 2224: a quarter of a MiB a contact sends
 * is read in room of its own size, not in 68 KiB for each of its stickers. */
#define MANY_SMALL 4000u
static void test_many_small_stickers_take_no_room(fzn_node_files_t *files)
{
	static uint8_t pack[22u + MANY_SMALL * 64u + 5u];
	static char reply[FZN_REPLY_MAX + 2u];
	static uint8_t estate[FZN_PUBKEY_LEN], host[FZN_PUBKEY_LEN];
	static fzn_node_settings_t ns;
	uint8_t raw[FZN_NODE_FILE_REF_LEN];
	fzn_node_file_ref_t ref;
	fzn_node_stickers_t st;
	char arg[400], hex[2u * FZN_NODE_FILE_REF_LEN + 1u];
	size_t at = 22u, i;
	long before;
	FILE *f;

	memset(cells, 0, sizeof(cells));
	memset(estate, 0xe5, sizeof(estate));
	memset(host, 0x40, sizeof(host));
	ns.estate = estate;
	memset(&st, 0, sizeof(st));
	st.files = files;
	st.settings = &ns;
	st.host = host;
	st.hash = &HASH;
	pack[0] = FZN_STICKER_VERSION;
	pack[8] = 7u;
	fzn_put_be32(pack + 18, MANY_SMALL);
	for (i = 0; i < MANY_SMALL; i++)
		at += least_sticker(pack + at, i + 1u);
	fzn_put_be32(pack + at, 1u);
	CHECK((f = fopen(src_path, "wb")) != NULL && fwrite(pack, 1u, sizeof(pack), f) == sizeof(pack) && fclose(f) == 0
	              && fzn_node_files_put_keyed(files, src_path, (const uint8_t *)"a third key of this test's, 32 b.", &ref)
	                         == FZN_NODE_FILES_OK,
	      "fixture: a pack of many small stickers");
	fzn_node_file_ref_write(&ref, raw);
	for (i = 0; i < sizeof(raw); i++)
		(void)snprintf(hex + 2u * i, 3u, "%02x", raw[i]);

	before = rss_most();
	(void)snprintf(arg, sizeof(arg), "sticker %s 4000", hex);
	CHECK(said_stickers(&st, FZN_VERB_GET, arg, reply, sizeof(reply)) && !strncmp(reply, "ok fzn:sticker", 14u),
	      "a sticker of many was not given");
	(void)snprintf(arg, sizeof(arg), "sticker %s 4001", hex);
	CHECK(said_stickers(&st, FZN_VERB_GET, arg, reply, sizeof(reply)) && !strncmp(reply, "error that pack has no", 22u),
	      "a sticker the pack has not was given");
	(void)snprintf(arg, sizeof(arg), "sticker %s 3999", hex);
	CHECK(said_stickers(&st, FZN_VERB_LIST, arg, reply, sizeof(reply))
	              && !strcmp(reply, "ok 4000 3999 4000,1,0,,0,0,0,0,0,00000000,00000000,0,8,8\n"),
	      "the last sticker of many was not listed");
	(void)snprintf(arg, sizeof(arg), "sticker %s", hex);
	CHECK(said_stickers(&st, FZN_VERB_LIST, arg, reply, sizeof(reply)) && !strncmp(reply, "ok 4000 0 1,1,0,,", 17u)
	              && reply[strlen(reply) - 1u] == '\n',
	      "the first page of many stickers was not listed");
	CHECK(said_stickers(&st, FZN_VERB_ADD, arg, reply, sizeof(reply)) && !strncmp(reply, "ok ", 3u)
	              && fzn_node_stickers_items(&st, ref.root, count_one, NULL) == 1 && walked.n == MANY_SMALL
	              && walked.wrong == 0u,
	      "a pack of many stickers kept was not gone through, each once and in order");
	CHECK(rss_most() - before < 32L * 1024L, "a pack of a quarter of a MiB was read in tens of MiB of memory");
	(void)fzn_node_files_remove(files, ref.root);
}

/* EVERY PACK KEPT IS LISTED, sec 2184: three hundred, a page at a time, each
 * once and the total true on every page. The list ended at 256 and said so many. */
static void test_every_pack_kept_is_listed(fzn_node_files_t *files)
{
	static uint8_t estate[FZN_PUBKEY_LEN], host[FZN_PUBKEY_LEN], seen[300];
	static fzn_node_settings_t ns;
	static char reply[FZN_REPLY_MAX + 2u];
	fzn_node_stickers_t st;
	char arg[80], value[400], root[65];
	size_t i, from = 0, pages, total = 0, start = 0, once = 0;

	memset(cells, 0, sizeof(cells));
	memset(seen, 0, sizeof(seen));
	memset(estate, 0xe5, sizeof(estate));
	memset(host, 0x40, sizeof(host));
	ns.estate = estate;
	memset(&st, 0, sizeof(st));
	st.files = files;
	st.settings = &ns;
	st.host = host;
	st.hash = &HASH;
	for (i = 0; i < 300u; i++) {
		(void)snprintf(root, sizeof(root), "%016zx%048d", i + 1u, 0);
		/* A REFERENCE of 144 digits: the root, a key and a length. */
		(void)snprintf(value, sizeof(value), "%s%064d%016x pack%%20%0*zu", root, 0, 4096u, (int)(i * 37u % 100u) + 1, i);
		(void)snprintf(arg, sizeof(arg), "sticker/%.56s", root);
		CHECK(fzn_node_settings_write(&ns, FZN_SCOPE_ESTATE, estate, (const uint8_t *)arg, strlen(arg), 1,
		                              (const uint8_t *)value, strlen(value))
		              == FZN_NODE_SETTINGS_OK,
		      "fixture: a pack kept");
	}
	for (pages = 0; pages < 301u; pages++) {
		const char *at = reply;
		int n = 0;

		(void)snprintf(arg, sizeof(arg), "sticker %zu", from);
		if (!said_stickers(&st, FZN_VERB_LIST, arg, reply, FZN_REPLY_MAX)
		    || sscanf(reply, "ok %zu %zu%n", &total, &start, &n) != 2 || total != 300u || start != from)
			break;
		for (at += n; *at == ' '; from++) {
			char head[17];
			unsigned long which;

			(void)snprintf(head, sizeof(head), "%.16s", at + 1u);
			which = strtoul(head, NULL, 16);

			/* IN THE ORDER KEPT: a short row after one too long for the page waits. */
			if (which == from + 1u && !seen[which - 1u]++)
				once++;
			at += strcspn(at + 1u, " \n") + 1u;
		}
		if (from >= total || from == start)
			break;
	}
	CHECK(total == 300u && from == 300u && once == 300u && pages > 20u,
	      "three hundred packs kept were not listed, each once, a page at a time");
	CHECK(said_stickers(&st, FZN_VERB_LIST, "sticker 300", reply, FZN_REPLY_MAX) && !strcmp(reply, "ok 300 300\n"),
	      "a page past the last pack was not empty");
	memset(cells, 0, sizeof(cells));
}

/* A PACK FILE KEPT BY ITS BYTES, sec 1278: put by path twice, one root;
 * one of version 4 refused, the converter named; a name past its cell
 * kept cut at a character. */
static void test_a_pack_file_is_kept_by_its_bytes(fzn_node_files_t *files)
{
	static const char SPEC[] = "name an old pack\nsticker 3 static\nkeyword hello there\n"
	                           "main png 8 8 art/a.png\n";
	static fzn_sticker_entry_t room[1];
	static uint8_t estate[FZN_PUBKEY_LEN], host[FZN_PUBKEY_LEN];
	static fzn_node_settings_t ns;
	fzn_sticker_manifest_t m = { "", 0, 0, room, 1u, 0, 0 };
	const uint8_t *art[1][FZN_STICKER_RENDITIONS_MAX] = { { (const uint8_t *)"PNGBYTES" } };
	const uint32_t art_len[1][FZN_STICKER_RENDITIONS_MAX] = { { 8u } };
	const uint8_t *sound[1] = { NULL };
	const uint32_t sound_len[1] = { 0u };
	uint8_t pack[512], raw[FZN_NODE_FILE_REF_LEN];
	char err[96], ref_hex[2u * FZN_NODE_FILE_REF_LEN + 1u], line[300], reply[600];
	fzn_node_file_ref_t old;
	fzn_node_stickers_t st;
	fzn_request_t r;
	size_t len = 0, i;
	FILE *f;

	memset(cells, 0, sizeof(cells));
	memset(estate, 0xe5, sizeof(estate));
	memset(host, 0x40, sizeof(host));
	ns.estate = estate;
	memset(&st, 0, sizeof(st));
	st.files = files;
	st.settings = &ns;
	st.host = host;
	st.hash = &HASH;
	CHECK(fzn_sticker_spec_parse(SPEC, sizeof(SPEC) - 1u, &m, err, sizeof(err)), err);
	m.id = 77u;
	CHECK(fzn_sticker_pack_build(&m, (const uint8_t *const(*)[FZN_STICKER_RENDITIONS_MAX])art,
	                             (const uint32_t(*)[FZN_STICKER_RENDITIONS_MAX])art_len,
	                             (const uint8_t *const *)sound, sound_len, pack, sizeof(pack), &len)
	              && pack[0] == FZN_STICKER_VERSION,
	      "fixture: a pack");
	/* A PACK FILE PUT BY PATH, twice with a forget between: one root, its
	 * key its bytes'. */
	f = fopen(src_path, "wb");
	CHECK(f && fwrite(pack, 1u, len, f) == len && fclose(f) == 0, "fixture: the pack's file");
	(void)snprintf(line, sizeof(line), "sticker %s", src_path);
	memset(&r, 0, sizeof(r));
	r.parsed = FZN_VERB_PUT;
	r.arg = (const uint8_t *)line;
	r.arg_len = strlen(line);
	CHECK(fzn_node_stickers_local(&st, FZN_ORIGIN_SAME_USER, &r, reply, sizeof(reply)) > 67u
	              && !strncmp(reply, "ok ", 3u),
	      "a pack file put by path was not kept");
	{
		char first[65], forget[80];
		fzn_request_t rr;

		memcpy(first, reply + 3u, 64u);
		first[64] = '\0';
		(void)snprintf(forget, sizeof(forget), "sticker %s", first);
		memset(&rr, 0, sizeof(rr));
		rr.parsed = FZN_VERB_REMOVE;
		rr.arg = (const uint8_t *)forget;
		rr.arg_len = strlen(forget);
		CHECK(fzn_node_stickers_local(&st, FZN_ORIGIN_SAME_USER, &rr, err, sizeof(err))
		              && !strncmp(err, "ok", 2u),
		      "fixture: the pack forgotten");
		CHECK(fzn_node_stickers_local(&st, FZN_ORIGIN_SAME_USER, &r, reply, sizeof(reply)) > 67u
		              && !strncmp(reply + 3u, first, 64u),
		      "one pack file put twice was two blobs");
	}
	/* THE STICKERS FITTING A LINE, IN BINARY, sec 1402: the kept pack's
	 * sticker for "hello there", a match row and then ok. */
	{
		uint8_t ask[64], req[80];
		uint32_t ask_len = 0, req_len = 0;
		situ_msg_t sm;
		situ_view_t sv, sb;

		memset(&sbin, 0, sizeof(sbin));
		CHECK(fzn_stickers_local_match_ask_build(ask, sizeof(ask), NULL, 0u, (const uint8_t *)"hello there", 11u,
		                                         &ask_len)
		                      == SITU_OK
		              && fzn_stickers_local_message_build_match(req, sizeof(req), 22u, ask, ask_len, &req_len)
		                         == SITU_OK
		              && fzn_node_stickers_binary(&st, req, req_len, sbin_put, NULL) && sbin.n == 2u
		              && sbin.m[0][1] == 143u && sbin.m[1][0] == 0x13 && sbin.m[1][1] == 0,
		      "a line asked in binary was not answered a match row and ok");
		situ_msg_init(&sm, sbin.m[0], FZN_NODE_STICKERS_BINARY_MAX);
		CHECK(fzn_stickers_local_message_view(&sm, 0u, FZN_NODE_STICKERS_BINARY_MAX, &sv) == SITU_OK
		              && fzn_stickers_local_message_body_match_row_view(sv, &sb) == SITU_OK
		              && fzn_stickers_local_match_row_id_get(sb) == 3u
		              && fzn_stickers_local_match_row_score_get(sb) > 0u,
		      "the match row was not sticker 3 with a score");
	}
	/* A PACK KEPT BY ITS WHOLE REFERENCE, IN BINARY (sec 1531): the kept
	 * row answered. Its root was read after the bytes holding it left
	 * scope -- every KEEP aborted a sanitized node (fuzzypickles' inbox
	 * 20261127T1734Z); a sanitized build of this test sees it. */
	{
		fzn_node_file_ref_t kept;
		uint8_t whole[72], ask[96], req[112];
		uint32_t ask_len = 0, req_len = 0;
		uint64_t length = 0;

		memset(&sbin, 0, sizeof(sbin));
		CHECK(fzn_node_files_put(files, src_path, &kept) == FZN_NODE_FILES_OK, "fixture: the pack's reference");
		fzn_node_file_ref_write(&kept, whole);
		for (i = 0; i < 8u; i++)
			length = length << 8 | whole[64 + i];
		CHECK(fzn_stickers_local_keep_ask_build(ask, sizeof(ask), whole, whole + 32, length, &ask_len) == SITU_OK
		              && fzn_stickers_local_message_build_keep(req, sizeof(req), 22u, ask, ask_len, &req_len)
		                         == SITU_OK
		              && fzn_node_stickers_binary(&st, req, req_len, sbin_put, NULL) && sbin.n >= 1u
		              && sbin.m[sbin.n - 1u][0] == 0x13 && sbin.m[sbin.n - 1u][1] == 0,
		      "a pack kept by its whole reference in binary was not answered ok");
		/* LET GO AGAIN, so what follows holds what it did. */
		{
			char forget[80], gone[64];
			fzn_request_t rf;
			size_t n;

			n = (size_t)snprintf(forget, sizeof(forget), "sticker ");
			for (i = 0; i < 32u; i++)
				n += (size_t)snprintf(forget + n, sizeof(forget) - n, "%02x", whole[i]);
			memset(&rf, 0, sizeof(rf));
			rf.parsed = FZN_VERB_REMOVE;
			rf.arg = (const uint8_t *)forget;
			rf.arg_len = n;
			CHECK(fzn_node_stickers_local(&st, FZN_ORIGIN_SAME_USER, &rf, gone, sizeof(gone))
			              && !strncmp(gone, "ok", 2u),
			      "fixture: the pack kept in binary let go");
		}
		(void)fzn_node_files_remove(files, kept.root);
	}
	/* AN OLD PACK IS THE CONVERTER'S, sec 1278: by path or by reference,
	 * refused, the program named. */
	pack[0] = 4u;
	f = fopen(src_path, "wb");
	CHECK(f && fwrite(pack, 1u, len, f) == len && fclose(f) == 0
	              && fzn_node_files_put(files, src_path, &old) == FZN_NODE_FILES_OK,
	      "fixture: a version 4 pack's file");
	CHECK(fzn_node_stickers_local(&st, FZN_ORIGIN_SAME_USER, &r, err, sizeof(err))
	              && !strncmp(err, "malformed", 9u) && strstr(err, "sticker_convert"),
	      "a version 4 pack file was not refused with the converter named");
	fzn_node_file_ref_write(&old, raw);
	for (i = 0; i < sizeof(raw); i++)
		fzn_hex_byte(raw[i], ref_hex + 2u * i);
	ref_hex[2u * sizeof(raw)] = '\0';
	{
		char add[200];
		fzn_request_t ra;

		(void)snprintf(add, sizeof(add), "sticker %s", ref_hex);
		memset(&ra, 0, sizeof(ra));
		ra.parsed = FZN_VERB_ADD;
		ra.arg = (const uint8_t *)add;
		ra.arg_len = strlen(add);
		CHECK(fzn_node_stickers_local(&st, FZN_ORIGIN_SAME_USER, &ra, err, sizeof(err))
		              && !strncmp(err, "error", 5u),
		      "a version 4 pack was kept by reference");
	}
	memset(&r, 0, sizeof(r));
	r.parsed = FZN_VERB_LIST;
	r.arg = (const uint8_t *)"sticker";
	r.arg_len = 7u;
	CHECK(fzn_node_stickers_local(&st, FZN_ORIGIN_SAME_USER, &r, reply, sizeof(reply))
	              && !strncmp(reply, "ok 1 0 ", 7u) && strstr(reply, ",an%20old%20pack,1,estate"),
	      "the one pack kept was not listed");
	/* A NAME PAST WHAT A CELL HOLDS is kept, cut, never refused. */
	{
		char path_line[300];
		uint8_t named[1024];
		size_t named_len = 0;
		fzn_node_file_ref_t gone;

		/* AN ODD BYTE, THEN TWO-BYTE CHARACTERS: where the cell is full
		 * falls inside one, and the cut goes back to its start. */
		m.name[0] = 'x';
		for (i = 1u; i + 2u <= FZN_STICKER_NAME_MAX; i += 2u)
			memcpy(m.name + i, "\xc3\xa9", 2u);
		m.name_len = i;
		CHECK(fzn_sticker_pack_build(&m, (const uint8_t *const(*)[FZN_STICKER_RENDITIONS_MAX])art,
		                             (const uint32_t(*)[FZN_STICKER_RENDITIONS_MAX])art_len,
		                             (const uint8_t *const *)sound, sound_len, named, sizeof(named),
		                             &named_len),
		      "fixture: a pack of the longest name");
		f = fopen(src_path, "wb");
		CHECK(f && fwrite(named, 1u, named_len, f) == named_len && fclose(f) == 0, "fixture: its file");
		(void)snprintf(path_line, sizeof(path_line), "sticker %s", src_path);
		memset(&r, 0, sizeof(r));
		r.parsed = FZN_VERB_PUT;
		r.arg = (const uint8_t *)path_line;
		r.arg_len = strlen(path_line);
		CHECK(fzn_node_stickers_local(&st, FZN_ORIGIN_SAME_USER, &r, line, sizeof(line)) > 67u
		              && !strncmp(line, "ok ", 3u),
		      "a pack of a 255-byte name was not kept");
		{
			char listed[1024], root64[65];
			const char *row, *end;

			memcpy(root64, line + 3u, 64u);
			root64[64] = '\0';

			memset(&r, 0, sizeof(r));
			r.parsed = FZN_VERB_LIST;
			r.arg = (const uint8_t *)"sticker";
			r.arg_len = 7u;
			CHECK(fzn_node_stickers_local(&st, FZN_ORIGIN_SAME_USER, &r, listed, sizeof(listed))
			              && (row = strstr(listed, root64)) != NULL
			              && (row = strchr(row + 65, ',')) != NULL && (end = strchr(row + 1, ',')) != NULL
			              && end - row > 60 && ((unsigned char)end[-1] & 0xC0u) == 0x80u,
			      "a long name was not kept cut at a character's start");
		}
		for (i = 0; i < FZN_BLOB_HASH_LEN && !strncmp(line, "ok ", 3u); i++) {
			int hi = line[3u + 2u * i] <= '9' ? line[3u + 2u * i] - '0' : line[3u + 2u * i] - 'a' + 10;
			int lo = line[4u + 2u * i] <= '9' ? line[4u + 2u * i] - '0' : line[4u + 2u * i] - 'a' + 10;

			gone.root[i] = (uint8_t)(hi << 4 | lo);
		}
		(void)fzn_node_files_remove(files, gone.root);
	}
	{
		uint8_t now[FZN_BLOB_HASH_LEN];
		int hi, lo;

		for (i = 0; i < sizeof(now) && !strncmp(reply, "ok 1 0 ", 7u); i++) {
			hi = reply[7u + 2u * i] <= '9' ? reply[7u + 2u * i] - '0' : reply[7u + 2u * i] - 'a' + 10;
			lo = reply[8u + 2u * i] <= '9' ? reply[8u + 2u * i] - '0' : reply[8u + 2u * i] - 'a' + 10;
			now[i] = (uint8_t)(hi << 4 | lo);
		}
		(void)fzn_node_files_remove(files, now);
	}
	(void)fzn_node_files_remove(files, old.root);
	memset(cells, 0, sizeof(cells));
}
#endif

int main(void)
{
	static const size_t SIZES[] = { 1u, 1024u, 1025u, (70u * 1024u) + 17u, 300u * 1024u };
	static fzn_node_files_t F;
	fzn_node_file_ref_t refs[5], wrong;
	uint8_t roots[8][FZN_BLOB_HASH_LEN];
	char path[256], reply[600], line[400];
	size_t i, count = 0;
	uint64_t length = 0;
	int all = 1;

	(void)snprintf(top, sizeof(top), "/tmp/fzn-files-test-XXXXXX");
	if (!mkdtemp(top)) {
		fprintf(stderr, "  FAIL files_test.c: no scratch directory\n");
		return 1;
	}
	(void)snprintf(dir, sizeof(dir), "%s/files", top);
	(void)snprintf(src_path, sizeof(src_path), "%s/source", top);
	(void)snprintf(out_path, sizeof(out_path), "%s/out", top);
	CHECK(fzn_node_files_init(&F, dir, &HASH, &AEAD, &RNG) == FZN_NODE_FILES_OK,
	      "the store opens");

	/* PUT AND EXPORTED, every size, byte for byte. */
	for (i = 0; i < sizeof(SIZES) / sizeof(SIZES[0]); i++) {
		all = all && make_source(src_path, SIZES[i])
		      && fzn_node_files_put(&F, src_path, &refs[i]) == FZN_NODE_FILES_OK
		      && refs[i].length == SIZES[i]
		      && fzn_node_files_held(&F, refs[i].root, &length) == FZN_NODE_FILES_OK
		      && length == SIZES[i]
		      && fzn_node_files_export(&F, &refs[i], out_path) == FZN_NODE_FILES_OK
		      && same_files(src_path, out_path);
		(void)remove(out_path);
	}
	CHECK(all, "a file of 1 byte to 300 KiB did not come back byte for byte");
	CHECK(entries(dir) == 4u * (sizeof(SIZES) / sizeof(SIZES[0])),
	      "the store does not hold four files a blob and nothing else");
	CHECK(fzn_node_files_list(&F, roots, 8u, &count) == FZN_NODE_FILES_OK && count == 5u
	              && memcmp(roots[0], roots[1], FZN_BLOB_HASH_LEN) < 0
	              && memcmp(roots[3], roots[4], FZN_BLOB_HASH_LEN) < 0,
	      "the list is not every whole blob, in order of root");

	/* UNDER NO OTHER KEY, and not over a file that is there. */
	wrong = refs[3];
	wrong.key[0] ^= 1u;
	CHECK(fzn_node_files_export(&F, &wrong, out_path) == FZN_NODE_FILES_ERR_CRYPTO
	              && access(out_path, F_OK) != 0,
	      "a file opened under another key, or a partial export was left");
	CHECK(make_source(out_path, 3u)
	              && fzn_node_files_export(&F, &refs[3], out_path) == FZN_NODE_FILES_ERR_EXISTS,
	      "an export wrote over a file that was there");
	(void)remove(out_path);

	/* REFUSED TO PUT: an empty file, a missing one. */
	CHECK(make_source(src_path, 0u)
	              && fzn_node_files_put(&F, src_path, &wrong) == FZN_NODE_FILES_ERR_SIZE
	              && fzn_node_files_put(&F, "/nonexistent/x", &wrong) == FZN_NODE_FILES_ERR_ABSENT
	              && entries(dir) == 20u,
	      "an empty or missing file was put, or left something behind");

	/* A LEAF CHANGED ON DISK is not exported as the file. */
	{
		char hex[FZN_BLOB_HASH_LEN * 2u + 1u];
		int fd;
		uint8_t b = 0;

		for (i = 0; i < FZN_BLOB_HASH_LEN; i++)
			(void)snprintf(hex + (2u * i), 3u, "%02x", refs[2].root[i]);
		(void)snprintf(path, sizeof(path), "%s/%s", dir, hex);
		fd = open(path, O_RDWR);
		CHECK(fd >= 0 && pread(fd, &b, 1u, 100) == 1 && (b ^= 0x5au, 1)
		              && pwrite(fd, &b, 1u, 100) == 1 && close(fd) == 0,
		      "fixture: a byte of the first leaf changed");
		CHECK(fzn_node_files_export(&F, &refs[2], out_path) == FZN_NODE_FILES_ERR_CRYPTO
		              && access(out_path, F_OK) != 0,
		      "a leaf changed on disk was exported, or left half");
	}

	/* NOT HELD WITHOUT ITS TREE: a blob whose tree is gone cannot prove
	 * a span, so it is not whole. */
	{
		char hex[FZN_BLOB_HASH_LEN * 2u + 1u], aside[300];

		for (i = 0; i < FZN_BLOB_HASH_LEN; i++)
			(void)snprintf(hex + (2u * i), 3u, "%02x", refs[3].root[i]);
		(void)snprintf(path, sizeof(path), "%s/%s.tree", dir, hex);
		(void)snprintf(aside, sizeof(aside), "%s/aside", top);
		{
			int moved = rename(path, aside) == 0;
			int held_without = fzn_node_files_held(&F, refs[3].root, &length)
			                   != FZN_NODE_FILES_ERR_ABSENT;

			/* BACK WHATEVER WAS SEEN, so a failure here leaves no file
			 * outside the store for the cleanup to trip on. */
			CHECK(moved && !held_without && rename(aside, path) == 0
			              && fzn_node_files_held(&F, refs[3].root, &length)
			                         == FZN_NODE_FILES_OK,
			      "a blob was held with its tree gone, or not when it came back");
			(void)rename(aside, path);
		}
	}

	/* DELETED, every file, and not while a transfer holds it. */
	CHECK(fzn_node_files_busy(&F, refs[4].root, 1) == FZN_NODE_FILES_OK
	              && fzn_node_files_remove(&F, refs[4].root) == FZN_NODE_FILES_ERR_BUSY
	              && fzn_node_files_held(&F, refs[4].root, &length) == FZN_NODE_FILES_OK,
	      "a blob a transfer holds was deleted");
	CHECK(fzn_node_files_busy(&F, refs[4].root, 0) == FZN_NODE_FILES_OK
	              && fzn_node_files_remove(&F, refs[4].root) == FZN_NODE_FILES_OK
	              && fzn_node_files_held(&F, refs[4].root, &length) == FZN_NODE_FILES_ERR_ABSENT
	              && entries(dir) == 16u
	              && fzn_node_files_remove(&F, refs[4].root) == FZN_NODE_FILES_ERR_ABSENT,
	      "a delete left a file of the blob, or deleted it twice");

	/* THE VERBS. */
	CHECK(make_source(src_path, 5000u)
	              && verb(&F, FZN_VERB_PUT, FZN_ORIGIN_LOCAL, "file x", reply, sizeof(reply))
	              && strncmp(reply, "denied", 6) == 0,
	      "a put by another user was taken");
	/* A PATH THAT NAMES NO FILE, sec 865: said so, not `not all here`;
	 * and a directory is not a file. */
	CHECK(said(&F, FZN_VERB_PUT, "file /nonexistent/definitely-not-here.txt", reply,
	           sizeof(reply))
	              && strcmp(reply, "error cannot open that path: no such file") == 0
	              && said(&F, FZN_VERB_PUT, "file /tmp", reply, sizeof(reply))
	              && strcmp(reply, "error cannot open that path: not a regular file") == 0,
	      "a put of a path naming no file was not answered about the path");
	/* AND WHY, where it is there, sec 2327: looked for in the wrong place otherwise. */
	(void)snprintf(line, sizeof(line), "%s-round", src_path);
	(void)unlink(line);
	CHECK(symlink(line, line) == 0, "no link to itself was made");
	{
		char asked[600];

		(void)snprintf(asked, sizeof(asked), "file %s", line);
		CHECK(said(&F, FZN_VERB_PUT, asked, reply, sizeof(reply)) && strncmp(reply, "error cannot open that path: ", 29) == 0
		              && !strstr(reply, "no such file"),
		      "a path that would not open for another reason was said not to be there");
	}
	(void)unlink(line);
	(void)snprintf(line, sizeof(line), "file %s", src_path);
	CHECK(said(&F, FZN_VERB_PUT, line, reply, sizeof(reply))
	              && strncmp(reply, "ok ", 3) == 0 && strlen(reply) == 3u + 144u + 8u
	              && strcmp(reply + 3u + 144u, " private") == 0,
	      "put file did not answer a reference and the tier written");
	{
		char ref_hex[145];

		memcpy(ref_hex, reply + 3, 144u);
		ref_hex[144] = '\0';
		(void)snprintf(line, sizeof(line), "file %s %s", ref_hex, out_path);
		CHECK(said(&F, FZN_VERB_GET, line, reply, sizeof(reply))
		              && strncmp(reply, "ok", 2) == 0 && same_files(src_path, out_path),
		      "get file did not export what put file sealed");
		(void)remove(out_path);
		/* A RELATIVE PATH IS REFUSED, sec 650: it lands in the daemon's
		 * working directory, which no client sees. */
		(void)snprintf(line, sizeof(line), "file %s fzn-files-test-relative", ref_hex);
		CHECK(said(&F, FZN_VERB_GET, line, reply, sizeof(reply))
		              && strncmp(reply, "malformed", 9) == 0
		              && access("fzn-files-test-relative", F_OK) != 0,
		      "an export to a relative path was not refused");
		/* AND A PUT FROM ONE, sec 662. */
		CHECK(said(&F, FZN_VERB_PUT, "file fzn-files-test-relative", reply, sizeof(reply))
		              && strncmp(reply, "malformed", 9) == 0,
		      "a put from a relative path was not refused");
		CHECK(said(&F, FZN_VERB_LIST, "file", reply, sizeof(reply))
		              && strncmp(reply, "ok 5 0 ", 7) == 0 && strstr(reply, ",5000") != NULL,
		      "list file did not name the five whole blobs and their lengths");
		/* A RANGE OF IT, sec 495: bytes 1000 to 3999, and past the end refused. */
		(void)snprintf(line, sizeof(line), "file %s 1000 3000 %s", ref_hex, out_path);
		{
			FILE *a = fopen(src_path, "rb"), *b;
			uint8_t want[3000], got[3000];
			int same = 0;

			if (a && fseek(a, 1000L, SEEK_SET) == 0 && fread(want, 1u, 3000u, a) == 3000u)
				same = 1;
			if (a)
				(void)fclose(a);
			CHECK(said(&F, FZN_VERB_GET, line, reply, sizeof(reply))
			              && strcmp(reply, "ok whole") == 0 && (b = fopen(out_path, "rb")) != NULL
			              && fread(got, 1u, sizeof(got) + 1u, b) == 3000u && fclose(b) == 0
			              && same && memcmp(want, got, sizeof(got)) == 0,
			      "a range of a whole file was not those bytes");
			(void)remove(out_path);
		}
		(void)snprintf(line, sizeof(line), "file %s 4000 2000 %s", ref_hex, out_path);
		CHECK(said(&F, FZN_VERB_GET, line, reply, sizeof(reply))
		              && strncmp(reply, "malformed", 9) == 0 && access(out_path, F_OK) != 0,
		      "a range past the file's end was read");
		ref_hex[64] = '\0';
		/* WHERE IT STANDS, and its check at rest, sec 495. */
		(void)snprintf(line, sizeof(line), "file %s", ref_hex);
		CHECK(said(&F, FZN_VERB_GET, line, reply, sizeof(reply))
		              && strcmp(reply, "ok 5 5 5000 whole private 0") == 0,
		      "get file ROOT did not say five of five leaves, whole and private");
		(void)snprintf(line, sizeof(line), "file %s check", ref_hex);
		CHECK(said(&F, FZN_VERB_GET, line, reply, sizeof(reply))
		              && strcmp(reply, "ok intact") == 0,
		      "get file ROOT check did not find an intact file intact");
		(void)snprintf(line, sizeof(line), "file %s", ref_hex);
		CHECK(verb(&F, FZN_VERB_REMOVE, FZN_ORIGIN_SAME_USER, line, reply, sizeof(reply))
		              && strncmp(reply, "ok", 2) == 0 && entries(dir) == 16u,
		      "remove file did not delete it");
	}
	CHECK(verb(&F, FZN_VERB_GET, FZN_ORIGIN_SAME_USER, "file 00", reply, sizeof(reply))
	              && strncmp(reply, "malformed", 9) == 0
	              && verb(&F, FZN_VERB_GET, FZN_ORIGIN_SAME_USER, "text 00", reply, sizeof(reply))
	                         == 0u
	              && verb(&F, FZN_VERB_GET, FZN_ORIGIN_SAME_USER, "files", reply, sizeof(reply))
	                         == 0u,
	      "a malformed reference was not said, or another subject was taken");

	/* ---- CARRIED, sec 491: B fetches what A holds. */
	{
		static fzn_node_files_t B;
		char dir_b[128], b_out[160];
		struct peer a_peer = { &F, 0, 0 };
		uint8_t want_roots[4][FZN_BLOB_HASH_LEN];
		uint64_t want_lengths[4], placed = 0, total = 0;
		fzn_node_file_ref_t big;

		(void)snprintf(dir_b, sizeof(dir_b), "%s/b", top);
		(void)snprintf(b_out, sizeof(b_out), "%s/b_out", top);
		CHECK(make_source(src_path, (300u * 1024u) + 5u)
		              && fzn_node_files_put(&F, src_path, &big) == FZN_NODE_FILES_OK
		              && fzn_node_files_init(&B, dir_b, &HASH, &AEAD, &RNG) == FZN_NODE_FILES_OK,
		      "fixture: A holds a file of 301 leaves, B an empty store");
		/* A PUT A STEP AT A TIME (sec 1707): 301 leaves 100 at a time, both
		 * passes counted; a second begun meanwhile refused; the same blob
		 * as the put in one call under the same key; and one cancelled half
		 * way leaving no working file, another begun after it. */
		{
			static fzn_node_files_t E, G;
			char dir_e[160], dir_g[160], e_out[160], work[200];
			uint8_t key[FZN_BLOB_KEY_LEN];
			fzn_node_file_ref_t by_steps, whole_put, none;
			uint64_t done = 0, of = 0;
			int finished = 0, steps = 0;
			fzn_node_files_err_t e = FZN_NODE_FILES_OK;
			struct stat st;

			memset(key, 0x5a, sizeof(key));
			(void)snprintf(dir_e, sizeof(dir_e), "%s/e", top);
			(void)snprintf(dir_g, sizeof(dir_g), "%s/g", top);
			(void)snprintf(e_out, sizeof(e_out), "%s/e_out", top);
			(void)snprintf(work, sizeof(work), "%s/put", dir_e);
			CHECK(fzn_node_files_init(&E, dir_e, &HASH, &AEAD, &RNG) == FZN_NODE_FILES_OK
			              && fzn_node_files_init(&G, dir_g, &HASH, &AEAD, &RNG) == FZN_NODE_FILES_OK
			              && fzn_node_files_put_keyed(&G, src_path, key, &whole_put) == FZN_NODE_FILES_OK,
			      "fixture: two stores, one holding the file put in one call");
			CHECK(fzn_node_files_put_begin(&E, src_path, key) == FZN_NODE_FILES_OK
			              && fzn_node_files_put_begin(&E, src_path, key) == FZN_NODE_FILES_ERR_BUSY,
			      "a second put was begun while one ran");
			while (e == FZN_NODE_FILES_OK && !finished && steps < 100) {
				e = fzn_node_files_put_step(&E, 100u, &finished, &by_steps);
				steps++;
				/* A READ OF A HELD FILE BETWEEN STEPS, which reuses the
				 * static bitmap the put must not share. */
				{
					fzn_node_file_status_t between;
					(void)fzn_node_files_status(&G, whole_put.root, &between);
				}
				if (steps == 1)
					fzn_node_files_put_progress(&E, &done, &of);
			}
			CHECK(e == FZN_NODE_FILES_OK && finished && done == 100u && of == 602u && steps > 3
			              && memcmp(by_steps.root, whole_put.root, FZN_BLOB_HASH_LEN) == 0
			              && by_steps.length == whole_put.length
			              && fzn_node_files_export(&E, &by_steps, e_out) == FZN_NODE_FILES_OK
			              && same_files(src_path, e_out),
			      "a put a step at a time was not the blob the put in one call makes, or its steps miscounted");
			if (failures)
				fprintf(stderr, "    e=%d finished=%d done=%llu of=%llu steps=%d same=%d\n", (int)e, finished,
				        (unsigned long long)done, (unsigned long long)of, steps,
				        memcmp(by_steps.root, whole_put.root, FZN_BLOB_HASH_LEN) == 0);
			(void)remove(e_out);
			/* ANOTHER IN ONE CALL, AND A REQUEST'S, WHILE ONE RUNS, sec 2179:
			 * each its own working names, and each the file; the same
			 * content under the same key put by two is the one blob. */
			{
				fzn_node_file_ref_t in_call, asked, first;
				int done_asked = 0;

				finished = 0;
				CHECK(fzn_node_files_put_begin(&E, src_path, NULL) == FZN_NODE_FILES_OK
				              && fzn_node_files_put_step(&E, 350u, &finished, &first) == FZN_NODE_FILES_OK && !finished
				              && fzn_node_files_put_lane_begin(&E, FZN_NODE_FILES_PUT_REQUEST, src_path, NULL)
				                         == FZN_NODE_FILES_OK
				              && fzn_node_files_put_lane_step(&E, FZN_NODE_FILES_PUT_REQUEST, 350u, &done_asked, &asked)
				                         == FZN_NODE_FILES_OK
				              && !done_asked && fzn_node_files_put(&E, src_path, &in_call) == FZN_NODE_FILES_OK
				              && fzn_node_files_export(&E, &in_call, e_out) == FZN_NODE_FILES_OK
				              && same_files(src_path, e_out) && remove(e_out) == 0,
				      "a put in one call was refused while others ran in steps, or was not the file");
				while (!done_asked
				       && fzn_node_files_put_lane_step(&E, FZN_NODE_FILES_PUT_REQUEST, 100u, &done_asked, &asked)
				                  == FZN_NODE_FILES_OK)
					;
				while (!finished && fzn_node_files_put_step(&E, 100u, &finished, &first) == FZN_NODE_FILES_OK)
					;
				CHECK(done_asked && finished && fzn_node_files_export(&E, &asked, e_out) == FZN_NODE_FILES_OK
				              && same_files(src_path, e_out) && remove(e_out) == 0
				              && fzn_node_files_export(&E, &first, e_out) == FZN_NODE_FILES_OK
				              && same_files(src_path, e_out) && remove(e_out) == 0,
				      "two puts in steps at once are not each the file");
				{
					uint8_t both[FZN_BLOB_KEY_LEN];
					char hex_root[2u * FZN_BLOB_HASH_LEN + 1u], blob[320];
					struct stat before, after;
					fzn_node_file_ref_t kept, again;
					size_t k;

					memset(both, 0x77, sizeof(both));
					finished = 0;
					CHECK(fzn_node_files_put_begin(&E, src_path, both) == FZN_NODE_FILES_OK
					              && fzn_node_files_put_step(&E, 350u, &finished, &again) == FZN_NODE_FILES_OK && !finished
					              && fzn_node_files_put_keyed(&E, src_path, both, &kept) == FZN_NODE_FILES_OK,
					      "fixture: one content put by two under one key");
					for (k = 0; k < FZN_BLOB_HASH_LEN; k++)
						(void)snprintf(hex_root + 2u * k, 3u, "%02x", kept.root[k]);
					(void)snprintf(blob, sizeof(blob), "%s/%s", dir_e, hex_root);
					CHECK(stat(blob, &before) == 0, "fixture: its blob");
					while (!finished && fzn_node_files_put_step(&E, 100u, &finished, &again) == FZN_NODE_FILES_OK)
						;
					CHECK(finished && !memcmp(&again, &kept, sizeof(kept)) && stat(blob, &after) == 0
					              && after.st_ino == before.st_ino && stat(work, &after) != 0,
					      "a blob another put was written over, or the second's working file left");
					(void)fzn_node_files_remove(&E, kept.root);
				}
				(void)fzn_node_files_remove(&E, in_call.root);
				(void)fzn_node_files_remove(&E, asked.root);
				(void)fzn_node_files_remove(&E, first.root);
			}
			fzn_node_files_put_progress(&E, &done, &of);
			CHECK(done == 0u && of == 0u, "a finished put still said progress");
			finished = 0;
			CHECK(fzn_node_files_put_begin(&E, src_path, NULL) == FZN_NODE_FILES_OK
			              && fzn_node_files_put_step(&E, 50u, &finished, &none) == FZN_NODE_FILES_OK
			              && !finished && stat(work, &st) != 0,
			      "fixture: a second put half way through its first pass");
			fzn_node_files_put_cancel(&E);
			{
				char tree[210];
				(void)snprintf(tree, sizeof(tree), "%s/put.tree", dir_e);
				CHECK(stat(tree, &st) != 0 && fzn_node_files_put_begin(&E, src_path, NULL) == FZN_NODE_FILES_OK,
				      "a cancelled put left its working file, or no other could begin");
			}
			/* LET GO WITH A PUT RUNNING: its working files go too. */
			fzn_node_files_release(&E);
			(void)fzn_node_files_remove(&E, by_steps.root);
			(void)fzn_node_files_remove(&G, whole_put.root);
			fzn_node_files_release(&G);
			CHECK(entries(dir_e) == 0u && rmdir(dir_e) == 0 && entries(dir_g) == 0u && rmdir(dir_g) == 0,
			      "a store let go with a put running kept its working files, or a blob was left");
		}
		CHECK(fzn_node_files_fetch(&B, big.root, peer_ask, &a_peer, 1000u, &placed)
		              == FZN_NODE_FILES_ERR_ABSENT,
		      "a file never wanted was fetched");
		CHECK(fzn_node_files_want(&B, big.root, big.length) == FZN_NODE_FILES_OK
		              && fzn_node_files_wanted(&B, want_roots, want_lengths, 4u) == 1u
		              && memcmp(want_roots[0], big.root, FZN_BLOB_HASH_LEN) == 0
		              && want_lengths[0] == big.length,
		      "the want is not its length on disk");
		/* WANTED AT ANOTHER LENGTH after it was listed, sec 2400: a length is kept once read. */
		CHECK(fzn_node_files_want(&B, big.root, big.length + 1u) == FZN_NODE_FILES_OK
		              && fzn_node_files_wanted(&B, want_roots, want_lengths, 4u) == 1u && want_lengths[0] == big.length + 1u
		              && fzn_node_files_remove(&B, big.root) == FZN_NODE_FILES_OK
		              && fzn_node_files_wanted(&B, want_roots, want_lengths, 4u) == 0u
		              && fzn_node_files_want(&B, big.root, big.length) == FZN_NODE_FILES_OK
		              && fzn_node_files_wanted(&B, want_roots, want_lengths, 4u) == 1u && want_lengths[0] == big.length,
		      "a length wanted anew, or a want let go, was listed as it was before");

		/* A PEER CHANGING A LEAF: nothing placed. */
		a_peer.lie = 1;
		CHECK(fzn_node_files_fetch(&B, big.root, peer_ask, &a_peer, 1000u, &placed)
		              == FZN_NODE_FILES_ERR_UNVERIFIED
		              && placed == 0u,
		      "a span changed on the way was placed");
		a_peer.lie = 0;

		/* A BUDGET, THEN THE REST: resumed, not begun again. */
		CHECK(fzn_node_files_fetch(&B, big.root, peer_ask, &a_peer, 50u, &placed)
		              == FZN_NODE_FILES_ERR_ABSENT
		              && placed >= 50u && placed < 301u
		              && fzn_node_files_held(&B, big.root, &length) == FZN_NODE_FILES_ERR_ABSENT,
		      "a fetch past its budget, or a part held as whole");
		total = placed;
		/* WHILE IT ARRIVES, sec 495: where it stands, what is listed, and a
		 * range read from what is here and refused past it. */
		{
			fzn_node_file_status_t st;
			int whole = 1;
			char part[160];

			(void)snprintf(part, sizeof(part), "%s/part", top);
			CHECK(fzn_node_files_status(&B, big.root, &st) == FZN_NODE_FILES_OK
			              && st.held == total && st.total == 301u && !st.whole && st.wanted
			              && st.length == big.length,
			      "a file part way not said as part way");
			CHECK(said(&B, FZN_VERB_LIST, "file", reply, sizeof(reply))
			              && strstr(reply, ",fetching=") != NULL,
			      "a file arriving was not listed as fetching");
			CHECK(fzn_node_files_read_range(&B, &big, 10u, 20000u, part, &whole)
			              == FZN_NODE_FILES_OK
			              && !whole,
			      "a range of what had arrived was not read");
			{
				FILE *a = fopen(src_path, "rb"), *b = fopen(part, "rb");
				uint8_t want[20000], got[20000];

				CHECK(a && b && fseek(a, 10L, SEEK_SET) == 0
				              && fread(want, 1u, sizeof(want), a) == sizeof(want)
				              && fread(got, 1u, sizeof(got), b) == sizeof(got)
				              && memcmp(want, got, sizeof(got)) == 0,
				      "the range read was not those bytes of the file");
				if (a)
					(void)fclose(a);
				if (b)
					(void)fclose(b);
			}
			(void)remove(part);
			CHECK(fzn_node_files_read_range(&B, &big, 299u * 1024u, 100u, part, &whole)
			              == FZN_NODE_FILES_ERR_ABSENT
			              && access(part, F_OK) != 0,
			      "a range the fetch had not reached was read, or left a file");
		}
		a_peer.asked = 0;
		CHECK(fzn_node_files_fetch(&B, big.root, peer_ask, &a_peer, 1000u, &placed)
		              == FZN_NODE_FILES_OK
		              && total + placed == 301u
		              && fzn_node_files_held(&B, big.root, &length) == FZN_NODE_FILES_OK
		              && length == big.length
		              && fzn_node_files_wanted(&B, NULL, NULL, 0) == 0u,
		      "the rest was not fetched, or what was here was fetched again");
		CHECK(fzn_node_files_export(&B, &big, b_out) == FZN_NODE_FILES_OK
		              && same_files(src_path, b_out),
		      "the fetched file did not export as the one put");
		(void)remove(b_out);
		/* IN RANGES, EACH CONTINUING THE FILE BEFORE IT (sec 1706): the
		 * same file out; a range at any other length of it refused and
		 * the file left as it was; a first range never over a file. */
		{
			int whole = 0;
			struct stat st;
			const uint64_t cut1 = 100000u, cut2 = 200000u;

			CHECK(fzn_node_files_read_range(&B, &big, 0u, cut1, b_out, &whole) == FZN_NODE_FILES_OK
			              && fzn_node_files_read_range(&B, &big, cut1, cut2 - cut1, b_out, &whole)
			                         == FZN_NODE_FILES_OK
			              && fzn_node_files_read_range(&B, &big, cut2, big.length - cut2, b_out, &whole)
			                         == FZN_NODE_FILES_OK
			              && whole && same_files(src_path, b_out),
			      "an export in continuing ranges did not come out as the file put");
			CHECK(fzn_node_files_read_range(&B, &big, cut1, 10u, b_out, &whole) == FZN_NODE_FILES_ERR_EXISTS
			              && stat(b_out, &st) == 0 && (uint64_t)st.st_size == big.length
			              && same_files(src_path, b_out),
			      "a range at another length than the file's was written into it");
			CHECK(fzn_node_files_read_range(&B, &big, 0u, 10u, b_out, &whole) == FZN_NODE_FILES_ERR_EXISTS
			              && same_files(src_path, b_out),
			      "a first range was written over a file");
			(void)remove(b_out);
		}

		/* A PLAYHEAD, sec 998: a store fetching a little from leaf 250 holds
		 * that range, and not the file's start, which the plan reaches only
		 * as it wraps. A positive control: with no playhead, the start. */
		{
			static fzn_node_files_t D;
			char dir_d[160], part[160];
			int whole = 1;

			(void)snprintf(dir_d, sizeof(dir_d), "%s/d", top);
			(void)snprintf(part, sizeof(part), "%s/dpart", top);
			a_peer.asked = 0;
			CHECK(fzn_node_files_init(&D, dir_d, &HASH, &AEAD, &RNG) == FZN_NODE_FILES_OK
			              && fzn_node_files_want(&D, big.root, big.length) == FZN_NODE_FILES_OK
			              && fzn_node_files_play(&D, big.root, 250u * 1024u + 7u, big.length)
			                         == FZN_NODE_FILES_OK
			              && fzn_node_files_playhead(&D, big.root) == 250u,
			      "fixture: D wants the file, played from leaf 250");
			CHECK(fzn_node_files_play(&D, big.root, big.length, big.length)
			              == FZN_NODE_FILES_ERR_MALFORMED,
			      "a playhead past the file was taken");
			CHECK(fzn_node_files_fetch(&D, big.root, peer_ask, &a_peer, 10u, &placed)
			              == FZN_NODE_FILES_ERR_ABSENT
			              && placed >= 10u && placed <= 51u,
			      "fixture: a little of it fetched, no further than the file's end");
			CHECK(fzn_node_files_read_range(&D, &big, 250u * 1024u, 1024u, part, &whole)
			              == FZN_NODE_FILES_OK,
			      "the leaves at the playhead were not fetched first");
			(void)remove(part);
			CHECK(fzn_node_files_read_range(&D, &big, 0u, 1024u, part, &whole)
			              == FZN_NODE_FILES_ERR_ABSENT,
			      "the file's start came before the playhead's leaves");
			(void)remove(part);
			CHECK(fzn_node_files_play(&D, big.root, 0u, big.length) == FZN_NODE_FILES_OK
			              && fzn_node_files_fetch(&D, big.root, peer_ask, &a_peer, 10u, &placed)
			                         == FZN_NODE_FILES_ERR_ABSENT
			              && fzn_node_files_read_range(&D, &big, 0u, 1024u, part, &whole)
			                         == FZN_NODE_FILES_OK,
			      "a seek to the start did not bring the start next");
			(void)remove(part);
			CHECK(fzn_node_files_remove(&D, big.root) == FZN_NODE_FILES_OK && rmdir(dir_d) == 0,
			      "D's directory empties");
			fzn_node_files_release(&D);
		}

		/* ---- THE SCRUB, sec 492, over B's copy. */
		{
			uint64_t dropped = 9;
			int checked = 0;

			CHECK(fzn_node_files_verify(&B, big.root, &dropped) == FZN_NODE_FILES_OK
			              && dropped == 0u
			              && fzn_node_files_held(&B, big.root, &length) == FZN_NODE_FILES_OK,
			      "an intact file was not found intact");
			/* ONE LEAF CHANGED: exactly it dropped, and fetched back alone. */
			CHECK(flip(dir_b, big.root, "", (5L * 1056L) + 40L)
			              && fzn_node_files_verify(&B, big.root, &dropped) == FZN_NODE_FILES_OK
			              && dropped == 1u
			              && fzn_node_files_held(&B, big.root, &length)
			                         == FZN_NODE_FILES_ERR_ABSENT
			              && fzn_node_files_wanted(&B, NULL, NULL, 0) == 1u,
			      "a changed leaf was not the one leaf dropped, or the file stayed held");
			CHECK(fzn_node_files_fetch(&B, big.root, peer_ask, &a_peer, 1000u, &placed)
			              == FZN_NODE_FILES_OK
			              && placed == 1u
			              && fzn_node_files_export(&B, &big, b_out) == FZN_NODE_FILES_OK
			              && same_files(src_path, b_out),
			      "the dropped leaf was not fetched back alone, or the file did not export");
			(void)remove(b_out);
			/* A STEP AT A TIME (sec 1708): 301 leaves 50 at a time, a read of
			 * another store between steps, intact; a second refused, and the
			 * whole check too, while it runs; a changed leaf found and
			 * dropped alone the same way; and the scrub's slice taking on a
			 * check already running. */
			{
				uint64_t done = 0, of = 0, gone = 9;
				uint8_t running[FZN_BLOB_HASH_LEN];
				int finished = 0, steps = 0;
				fzn_node_files_err_t e = FZN_NODE_FILES_OK;

				CHECK(fzn_node_files_verify_begin(&B, big.root) == FZN_NODE_FILES_OK
				              && fzn_node_files_verify_begin(&B, big.root) == FZN_NODE_FILES_ERR_BUSY
				              && fzn_node_files_verify(&B, big.root, &gone) == FZN_NODE_FILES_ERR_BUSY,
				      "a second check was begun while one ran");
				while (e == FZN_NODE_FILES_OK && !finished && steps < 100) {
					fzn_node_file_status_t between;

					e = fzn_node_files_verify_step(&B, 50u, &finished, &gone);
					if (++steps == 1)
						(void)fzn_node_files_verify_progress(&B, running, &done, &of);
					(void)fzn_node_files_status(&F, big.root, &between);
				}
				CHECK(e == FZN_NODE_FILES_OK && finished && gone == 0u && steps == 7 && done == 50u && of == 301u
				              && memcmp(running, big.root, FZN_BLOB_HASH_LEN) == 0
				              && !fzn_node_files_verify_progress(&B, NULL, &done, &of),
				      "an intact file checked a step at a time was not found intact, or its steps miscounted");
				finished = 0;
				e = FZN_NODE_FILES_OK;
				CHECK(flip(dir_b, big.root, "", (20L * 1056L) + 40L)
				              && fzn_node_files_verify_begin(&B, big.root) == FZN_NODE_FILES_OK,
				      "fixture: leaf 20 changed, a check begun");
				for (steps = 0; e == FZN_NODE_FILES_OK && !finished && steps < 100; steps++)
					e = fzn_node_files_verify_step(&B, 64u, &finished, &gone);
				CHECK(e == FZN_NODE_FILES_OK && gone == 1u
				              && fzn_node_files_fetch(&B, big.root, peer_ask, &a_peer, 1000u, &placed)
				                         == FZN_NODE_FILES_OK
				              && placed == 1u,
				      "a changed leaf checked a step at a time was not the one leaf dropped");
				checked = 0;
				e = FZN_NODE_FILES_OK;
				CHECK(fzn_node_files_verify_begin(&B, big.root) == FZN_NODE_FILES_OK
				              && fzn_node_files_scrub_slice(&B, 100u, &checked, &gone) == FZN_NODE_FILES_OK
				              && !checked && fzn_node_files_verify_progress(&B, running, &done, &of) && done == 100u
				              && memcmp(running, big.root, FZN_BLOB_HASH_LEN) == 0,
				      "the scrub's slice did not take on the check running");
				for (steps = 0; e == FZN_NODE_FILES_OK && !checked && steps < 100; steps++)
					e = fzn_node_files_scrub_slice(&B, 100u, &checked, &gone);
				CHECK(e == FZN_NODE_FILES_OK && checked && gone == 0u, "the scrub did not finish the check it took on");
			}
			test_a_leaf_that_will_not_read(&B, &big, dir_b, &a_peer);
			/* ONLY THE TREE CHANGED: rebuilt, nothing dropped. */
			CHECK(flip(dir_b, big.root, ".tree", 7L * 32L)
			              && fzn_node_files_verify(&B, big.root, &dropped) == FZN_NODE_FILES_OK
			              && dropped == 0u
			              && fzn_node_files_verify(&B, big.root, &dropped) == FZN_NODE_FILES_OK
			              && dropped == 0u
			              && fzn_node_files_held(&B, big.root, &length) == FZN_NODE_FILES_OK,
			      "a changed tree was not rebuilt from leaves that fold");
			/* REBUILT, NOT ONLY PASSED OVER: a leaf changed now is found by
			 * the tree, which it could not be with a node of it wrong. */
			CHECK(flip(dir_b, big.root, "", (12L * 1056L) + 40L)
			              && fzn_node_files_verify(&B, big.root, &dropped) == FZN_NODE_FILES_OK
			              && dropped == 1u
			              && fzn_node_files_fetch(&B, big.root, peer_ask, &a_peer, 1000u, &placed)
			                         == FZN_NODE_FILES_OK
			              && placed == 1u,
			      "the tree was passed over rather than rebuilt");
			test_a_node_over_the_leaves(&B, &big, dir_b, &a_peer);
			/* A LEAF AND THE TREE: nothing says which is right, so all goes. */
			CHECK(flip(dir_b, big.root, "", (9L * 1056L) + 40L)
			              && flip(dir_b, big.root, ".tree", 3L * 32L)
			              && fzn_node_files_verify(&B, big.root, &dropped) == FZN_NODE_FILES_OK
			              && dropped == 301u
			              && fzn_node_files_fetch(&B, big.root, peer_ask, &a_peer, 1000u, &placed)
			                         == FZN_NODE_FILES_OK
			              && placed == 301u,
			      "with the tree wrong too every leaf was not dropped, or not fetched back");
			/* THE STEP moves on, wrapping. */
			{
				uint8_t first[FZN_BLOB_HASH_LEN];

				CHECK(fzn_node_files_scrub_step(&F, &checked, &dropped) == FZN_NODE_FILES_OK
				              && checked == 1
				              && (memcpy(first, F.scrub_after, sizeof(first)), 1)
				              && fzn_node_files_scrub_step(&F, &checked, &dropped)
				                         == FZN_NODE_FILES_OK
				              && checked == 1
				              && memcmp(first, F.scrub_after, sizeof(first)) != 0,
				      "two scrub steps did not check two files");
			}
		}

		/* ---- SEVERAL PEERS AT ONCE, sec 494. */
		{
			static struct queued good, good2, silent, liar;
			fzn_node_files_peer_t peers[2];
			size_t holders = 0;

			memset(&good, 0, sizeof(good));
			memset(&good2, 0, sizeof(good2));
			good.files = good2.files = &F;
			peers[0].send = queued_send;
			peers[0].poll = queued_poll;
			peers[0].ctx = &good;
			peers[1] = peers[0];
			peers[1].ctx = &good2;
			(void)fzn_node_files_remove(&B, big.root);
			out_now = out_most = 0;
			CHECK(fzn_node_files_want(&B, big.root, big.length) == FZN_NODE_FILES_OK
			              && fzn_node_files_fetch_many(&B, big.root, peers, 2u, fake_clock,
			                                           16u, 1000u, &placed, &holders)
			                         == FZN_NODE_FILES_OK
			              && placed == 301u && holders == 2u && good.wants >= 1u
			              && good2.wants >= 1u && out_most > 1u,
			      "two peers did not both serve spans, or never more than one was out");

			/* ONE SILENT: its spans expire and go to the other. */
			memset(&silent, 0, sizeof(silent));
			memset(&good, 0, sizeof(good));
			silent.files = good.files = &F;
			silent.silent = 1;
			peers[0].ctx = &silent;
			peers[1].ctx = &good;
			(void)fzn_node_files_remove(&B, big.root);
			CHECK(fzn_node_files_want(&B, big.root, big.length) == FZN_NODE_FILES_OK
			              && fzn_node_files_fetch_many(&B, big.root, peers, 2u, fake_clock,
			                                           16u, 1000u, &placed, &holders)
			                         == FZN_NODE_FILES_OK
			              && placed == 301u && silent.wants >= 1u && silent.wants <= 8u,
			      "a silent peer stopped the fetch, or was asked without end");

			/* ONE LYING: its spans refused and asked of the other. */
			memset(&liar, 0, sizeof(liar));
			memset(&good, 0, sizeof(good));
			liar.files = good.files = &F;
			liar.lie = 1;
			peers[0].ctx = &liar;
			(void)fzn_node_files_remove(&B, big.root);
			CHECK(fzn_node_files_want(&B, big.root, big.length) == FZN_NODE_FILES_OK
			              && fzn_node_files_fetch_many(&B, big.root, peers, 2u, fake_clock,
			                                           16u, 1000u, &placed, &holders)
			                         == FZN_NODE_FILES_OK
			              && placed == 301u && liar.wants >= 1u && liar.wants <= 3u
			              && fzn_node_files_export(&B, &big, b_out) == FZN_NODE_FILES_OK
			              && same_files(src_path, b_out),
			      "a lying peer put a leaf down, or the file did not come whole from the other");
			(void)remove(b_out);
		}

		/* B SERVES IT ON, from the tree it built. */
		{
			static fzn_node_files_t C;
			char dir_c[128];
			struct peer b_peer = { &B, 0, 0 };

			(void)snprintf(dir_c, sizeof(dir_c), "%s/c", top);
			CHECK(fzn_node_files_init(&C, dir_c, &HASH, &AEAD, &RNG) == FZN_NODE_FILES_OK
			              && fzn_node_files_want(&C, big.root, big.length) == FZN_NODE_FILES_OK
			              && fzn_node_files_fetch(&C, big.root, peer_ask, &b_peer, 1000u,
			                                      &placed) == FZN_NODE_FILES_OK
			              && placed == 301u,
			      "C did not fetch the file from B, which fetched it");
			(void)fzn_node_files_remove(&C, big.root);
			CHECK(rmdir(dir_c) == 0, "C's directory empties");
		}

		/* A PEER HOLDING NOTHING, and a want taken back. */
		{
			uint8_t nobody[FZN_BLOB_HASH_LEN];

			memset(nobody, 0x77, sizeof(nobody));
			CHECK(fzn_node_files_want(&B, nobody, 5000u) == FZN_NODE_FILES_OK
			              && fzn_node_files_fetch(&B, nobody, peer_ask, &a_peer, 1000u, &placed)
			                         == FZN_NODE_FILES_ERR_NOT_THERE
			              && fzn_node_files_remove(&B, nobody) == FZN_NODE_FILES_OK
			              && fzn_node_files_wanted(&B, NULL, NULL, 0) == 0u,
			      "a peer holding nothing was not said, or the want stayed");
		}
		(void)fzn_node_files_remove(&B, big.root);
		(void)fzn_node_files_remove(&F, big.root);
		CHECK(rmdir(dir_b) == 0, "B's directory empties");
	}

	/* ---- TIERS, sec 493: who besides the members may fetch a file. */
	{
		uint8_t bob[FZN_PUBKEY_LEN], carol[FZN_PUBKEY_LEN], fam[FZN_PUBKEY_LEN];
		static fzn_group_t fam_group;
		uint8_t q[FZN_MSG_WANT_LEN], answer_[FZN_NODE_FILES_REPLY_MAX];
		uint8_t pub_root[FZN_BLOB_HASH_LEN];
		fzn_node_file_ref_t t;
		size_t qlen = 0, n = 0;
		char root_hex[FZN_BLOB_HASH_LEN * 2u + 1u];

		memset(bob, 0xb0, sizeof(bob));
		memset(carol, 0xc4, sizeof(carol));
		F.store = &STORE;
		CHECK(make_source(src_path, 4000u) && fzn_node_files_put(&F, src_path, &t)
		                                              == FZN_NODE_FILES_OK
		              && fzn_contact_add(&STORE, bob, "bob", 3u, 1u) == FZN_CONTACT_OK
		              && fzn_contact_add(&STORE, carol, "carol", 5u, 1u) == FZN_CONTACT_OK
		              && group_make(&STORE, "fam", 0xfau, &fam_group)
		              && group_join(&STORE, &fam_group, carol)
		              && memcpy(fam, fam_group.id, sizeof(fam)) != NULL
		              && fzn_msg_have_query_encode(t.root, q, sizeof(q), &qlen) == FZN_MSG_OK,
		      "fixture: a file, bob, carol in the group fam, and a question for the file");
		for (i = 0; i < FZN_BLOB_HASH_LEN; i++)
			(void)snprintf(root_hex + (2u * i), 3u, "%02x", t.root[i]);

		CHECK(!fzn_node_files_shared_with(&F, t.root, bob)
		              && fzn_node_files_answer_shared(&F, bob, q, qlen, answer_, sizeof(answer_))
		                         == 0u
		              && fzn_node_files_answer(&F, q, qlen, answer_, sizeof(answer_)) > 0u,
		      "a private file was served to a contact, or not to a member");
		/* ONE ANSWER FOR PRIVATE AND FOR NEVER HEARD OF, sec 884: the same
		 * nothing, so a contact asking cannot tell what this host holds. */
		{
			uint8_t nobody_root[FZN_BLOB_HASH_LEN], q2[FZN_MSG_WANT_LEN];
			size_t q2_len = 0;

			memset(nobody_root, 0x5a, sizeof(nobody_root));
			CHECK(fzn_msg_have_query_encode(nobody_root, q2, sizeof(q2), &q2_len) == FZN_MSG_OK
			              && q2_len == qlen
			              && fzn_node_files_answer_shared(&F, bob, q2, q2_len, answer_,
			                                              sizeof(answer_))
			                         == fzn_node_files_answer_shared(&F, bob, q, qlen, answer_,
			                                                         sizeof(answer_)),
			      "a private file was answered otherwise than one never heard of");
		}
		(void)snprintf(line, sizeof(line), "file %s public", root_hex);
		CHECK(said(&F, FZN_VERB_SET, line, reply, sizeof(reply)) && strcmp(reply, "ok") == 0
		              && fzn_node_files_shared_with(&F, t.root, bob)
		              && fzn_node_files_shared_with(&F, t.root, carol)
		              && fzn_node_files_answer_shared(&F, bob, q, qlen, answer_, sizeof(answer_))
		                         > 0u,
		      "a public file was not served to every contact");
		(void)snprintf(line, sizeof(line), "file %s private", root_hex);
		CHECK(said(&F, FZN_VERB_SET, line, reply, sizeof(reply)) && strcmp(reply, "ok") == 0
		              && !fzn_node_files_shared_with(&F, t.root, bob)
		              && said(&F, FZN_VERB_SET, line, reply, sizeof(reply))
		              && strcmp(reply, "ok") == 0,
		      "made private, the file was still served, or private twice refused");
		(void)snprintf(line, sizeof(line), "file %s bob", root_hex);
		CHECK(said(&F, FZN_VERB_GRANT, line, reply, sizeof(reply)) && strcmp(reply, "ok") == 0
		              && fzn_node_files_shared_with(&F, t.root, bob)
		              && !fzn_node_files_shared_with(&F, t.root, carol)
		              && said(&F, FZN_VERB_LIST, "file", reply, sizeof(reply))
		              && strstr(reply, ",4000,shared") != NULL,
		      "shared with bob, it was not bob's alone, or not listed as shared");
		(void)snprintf(line, sizeof(line), "file %s @fam", root_hex);
		CHECK(said(&F, FZN_VERB_GRANT, line, reply, sizeof(reply)) && strcmp(reply, "ok") == 0
		              && fzn_node_files_shared_with(&F, t.root, carol)
		              && fzn_node_files_shares_of(&F, t.root, NULL, 0, &n) == FZN_NODE_FILES_OK
		              && n == 2u,
		      "shared with the group, carol in it could not fetch it");
		/* THIS USER IN IT, and not (sec 2286). */
		F.self = self_carol;
		CHECK(fzn_node_files_shared_with(&F, t.root, carol), "this user in the group, its member could not fetch what it was given");
		F.self = self_nobody;
		CHECK(!fzn_node_files_shared_with(&F, t.root, carol), "this user out of the group, its members still had what it was given");
		F.self = NULL;
		/* A CONTACT OR NOT, sec 2289: what a file's rows say of somebody by name, and of every
		 * contact, is a contact's; what the group is given is its member's all the same. */
		F.stands = stands_not;
		CHECK(!fzn_node_files_shared_with(&F, t.root, bob), "removed as a contact, bob still had the file shared with him");
		CHECK(fzn_node_files_shared_with(&F, t.root, carol), "carol, no contact, lost what the group is given");
		(void)snprintf(line, sizeof(line), "file %s public", root_hex);
		CHECK(said(&F, FZN_VERB_SET, line, reply, sizeof(reply)) && strcmp(reply, "ok") == 0
		              && !fzn_node_files_shared_with(&F, t.root, bob),
		      "a public file was given to somebody who is no contact");
		F.stands = NULL;
		CHECK(fzn_node_files_shared_with(&F, t.root, bob), "a contact again, bob was not given the public file");
		(void)snprintf(line, sizeof(line), "file %s private", root_hex);
		CHECK(said(&F, FZN_VERB_SET, line, reply, sizeof(reply)) && strcmp(reply, "ok") == 0
		              && fzn_node_files_shared_with(&F, t.root, bob),
		      "fixture: the file private again, and bob's");
		{
			uint64_t made = 0, then = 0;

			CHECK(fzn_node_files_share_made(&F, t.root, fam, &made) && made > 9u
			              && fzn_node_files_share_since(&F, t.root, fam, made + 9u)
			              && fzn_node_files_share_made(&F, t.root, fam, &then) && then == made
			              && fzn_node_files_share_since(&F, t.root, fam, 9u)
			              && fzn_node_files_share_made(&F, t.root, fam, &then) && then == 9u
			              && !fzn_node_files_share_since(&F, t.root, FZN_NODE_FILES_EVERY_CONTACT, 9u),
			      "a file's share is set back to when another device made it, and never on");
		}
		CHECK(fzn_node_files_forget(&F, fam, &n) == FZN_NODE_FILES_OK && n == 1u
		              && !fzn_node_files_shared_with(&F, t.root, carol)
		              && fzn_node_files_shared_with(&F, t.root, bob),
		      "a group forgotten still reached its member, or took bob's share with it");
		(void)snprintf(line, sizeof(line), "file %s bob", root_hex);
		CHECK(said(&F, FZN_VERB_REVOKE, line, reply, sizeof(reply)) && strcmp(reply, "ok") == 0
		              && !fzn_node_files_shared_with(&F, t.root, bob)
		              && said(&F, FZN_VERB_REVOKE, line, reply, sizeof(reply))
		              && strncmp(reply, "error", 5) == 0,
		      "revoked, bob still fetched it, or revoking twice was not said");
		(void)snprintf(line, sizeof(line), "file %s dave", root_hex);
		CHECK(said(&F, FZN_VERB_GRANT, line, reply, sizeof(reply))
		              && strncmp(reply, "error", 5) == 0,
		      "a file was shared with a name that is no contact");
		/* PUT PUBLIC, and deleting a file deletes its rows. */
		(void)snprintf(line, sizeof(line), "file %s public", src_path);
		CHECK(said(&F, FZN_VERB_PUT, line, reply, sizeof(reply)) && strncmp(reply, "ok ", 3) == 0
		              && hex_root(reply + 3, pub_root)
		              && said(&F, FZN_VERB_LIST, "file", reply, sizeof(reply))
		              && strstr(reply, ",public") != NULL && rows(FZN_PERSIST_FILE_SHARE) == 1u,
		      "put public did not make the file public");
		(void)snprintf(line, sizeof(line), "file %s bob", root_hex);
		CHECK(said(&F, FZN_VERB_GRANT, line, reply, sizeof(reply))
		              && rows(FZN_PERSIST_FILE_SHARE) == 2u
		              && fzn_node_files_remove(&F, t.root) == FZN_NODE_FILES_OK
		              && rows(FZN_PERSIST_FILE_SHARE) == 1u,
		      "a file deleted left its share rows");
		/* A ROW FILED UNDER ANOTHER KEY reaches nobody. */
		{
			size_t k, before = 0;


			CHECK(fzn_node_files_shares_of(&F, pub_root, NULL, 0, &before) == FZN_NODE_FILES_OK
			              && before == 1u,
			      "fixture: the public file's one row");
			for (k = 0; k < sizeof(mem) / sizeof(mem[0]); k++)
				if (mem[k].used && mem[k].slot == FZN_PERSIST_FILE_SHARE)
					mem[k].subject[0] ^= 1u;
			/* READ AGAIN, as at a start: the store was written behind the
			 * module's back, which only a start may see. */
			fzn_node_files_release(&F);
			CHECK(fzn_node_files_shares_of(&F, pub_root, NULL, 0, &n) == FZN_NODE_FILES_OK
			              && n == 0u,
			      "a row copied under another key was read as a share");
		}
#ifdef FZN_NODE_FILES_SHARES_MAX
		/* THE SHARES AT A `small` BUILD'S BOUND, secs 846 and 922: taken to
		 * the last, the next refused as full -- "the disk refused" before --
		 * and one held shared again still taken. */
		{
			uint8_t grantee[FZN_PUBKEY_LEN];
			size_t held = 0, k;
			fzn_node_files_err_t serr = FZN_NODE_FILES_OK;
			fzn_node_file_ref_t many;

			CHECK(make_source(src_path, 3000u)
			              && fzn_node_files_put(&F, src_path, &many) == FZN_NODE_FILES_OK,
			      "fixture: a file held, to share many times");

			for (k = 0; k < sizeof(mem) / sizeof(mem[0]); k++)
				held += mem[k].used && mem[k].slot == FZN_PERSIST_FILE_SHARE;
			for (k = 0; held + k < FZN_NODE_FILES_SHARES_MAX; k++) {
				memset(grantee, 0x5e, sizeof(grantee));
				grantee[0] = (uint8_t)k;
				grantee[1] = (uint8_t)(k >> 8);
				if ((serr = fzn_node_files_share(&F, many.root, grantee, 1, 1000u))
				    != FZN_NODE_FILES_OK)
					break;
			}
			CHECK(serr == FZN_NODE_FILES_OK, "a share inside the bound was refused");
			memset(grantee, 0x6f, sizeof(grantee));
			CHECK(fzn_node_files_share(&F, many.root, grantee, 1, 1000u) == FZN_NODE_FILES_ERR_FULL,
			      "a share past the bound was taken, or refused as something else");
			memset(grantee, 0x5e, sizeof(grantee));
			grantee[0] = grantee[1] = 0u;
			CHECK(fzn_node_files_share(&F, many.root, grantee, 1, 1000u) == FZN_NODE_FILES_OK,
			      "a share held, shared again at the bound, was refused");
			(void)fzn_node_files_remove(&F, many.root);
		}
#else
		/* PAST THE TABLE THAT WAS, sec 954: 4200 shares of one file, past the
		 * 4096 rows a fixed table held, every one taken and counted, the
		 * last served, and the same read again as at a start. Deleting the
		 * file takes every row. */
		{
			uint8_t grantee[FZN_PUBKEY_LEN];
			size_t k, refused = 0, shares = 0, again = 0;
			fzn_node_file_ref_t many;

			CHECK(make_source(src_path, 3000u)
			              && fzn_node_files_put(&F, src_path, &many) == FZN_NODE_FILES_OK,
			      "fixture: a file held, to share many times");
			for (k = 0; k < 4200u; k++) {
				memset(grantee, 0x5e, sizeof(grantee));
				grantee[0] = (uint8_t)k;
				grantee[1] = (uint8_t)(k >> 8);
				refused += fzn_node_files_share(&F, many.root, grantee, 1, 1000u)
				           != FZN_NODE_FILES_OK;
			}
			CHECK(refused == 0u
			              && fzn_node_files_shares_of(&F, many.root, NULL, 0, &shares)
			                         == FZN_NODE_FILES_OK
			              && shares == 4200u && fzn_node_files_shared_with(&F, many.root, grantee),
			      "a share past 4096 was refused, not counted, or not served");
			fzn_node_files_release(&F);
			CHECK(fzn_node_files_shares_of(&F, many.root, NULL, 0, &again) == FZN_NODE_FILES_OK
			              && again == 4200u,
			      "the shares read again were not the shares made");
			(void)fzn_node_files_remove(&F, many.root);
			CHECK(fzn_node_files_shares_of(&F, many.root, NULL, 0, &shares) == FZN_NODE_FILES_OK
			              && shares == 0u,
			      "a file deleted kept its shares");
		}
#endif
		F.store = NULL;
		for (i = 0; i < sizeof(mem) / sizeof(mem[0]); i++)
			mem[i].used = 0;
		count = 0;
		if (fzn_node_files_list(&F, roots, 8u, &count) == FZN_NODE_FILES_OK)
			for (i = 0; i < count && i < 8u; i++)
				if (memcmp(roots[i], refs[0].root, FZN_BLOB_HASH_LEN)
				    && memcmp(roots[i], refs[1].root, FZN_BLOB_HASH_LEN)
				    && memcmp(roots[i], refs[2].root, FZN_BLOB_HASH_LEN)
				    && memcmp(roots[i], refs[3].root, FZN_BLOB_HASH_LEN))
					(void)fzn_node_files_remove(&F, roots[i]);
	}

	/* THE FETCH AS STEPS, of a file of its own at A, removed after. */
	{
		fzn_node_file_ref_t stepped;

		CHECK(make_source(src_path, (300u * 1024u) + 5u)
		              && fzn_node_files_put(&F, src_path, &stepped) == FZN_NODE_FILES_OK,
		      "fixture: A holds a file of 301 leaves for the stepped fetch");
		test_the_fetch_as_steps(&F, &stepped);
		test_a_leaf_is_read_as_it_lands(&F, &stepped);
		test_a_lossy_peer_is_asked_less(&F, &stepped);
		test_a_fetch_yields_on_a_slow_link(&F, &stepped);
		test_a_slow_fetch_ends_its_turn(&F, &stepped);
		test_a_full_disk_is_said(&F, &stepped);
		test_the_tree_is_kept(&F, &stepped);
		test_an_export_in_steps(&F);
		test_a_check_is_told_to_whoever_asked(&F, dir);
		test_a_put_refused_at_its_names(&F, src_path);
		test_checks_that_lost_an_answer(&F, dir);
		test_a_listing_opens_what_is_new(&F, dir);
		test_a_large_file_let_go(&F);
		test_a_file_changed_while_put();
#ifdef FZN_STICKERS_ON
		test_the_sticker_verbs_are_this_users(&F);
		test_a_range_is_read_into_memory(&F, dir);
		test_a_large_pack_reads_only_what_is_asked(&F, dir);
		test_many_small_stickers_take_no_room(&F);
		test_a_key_from_the_content(&F);
		test_a_pack_file_is_kept_by_its_bytes(&F);
		test_every_pack_kept_is_listed(&F);
#endif
		test_as_many_wanted_as_asked_for();
		(void)fzn_node_files_remove(&F, stepped.root);
	}
	/* AND OF A SHORT ONE, 30 leaves, as live_groups' phase f sends. */
	{
		fzn_node_file_ref_t short_ref;

		CHECK(make_source(src_path, (30u * 1024u) - 100u)
		              && fzn_node_files_put(&F, src_path, &short_ref) == FZN_NODE_FILES_OK,
		      "fixture: A holds a file of 30 leaves");
		test_a_short_file_halves_what_was_asked(&F, &short_ref);
		(void)fzn_node_files_remove(&F, short_ref.root);
	}

	test_every_file_is_listed(&F);

	/* REMOVED BY NAME, and what is left is an assertion. */
	for (i = 0; i < 4u; i++)
		(void)fzn_node_files_remove(&F, refs[i].root);
	(void)remove(src_path);
	CHECK(entries(dir) == 0u && rmdir(dir) == 0 && rmdir(top) == 0,
	      "the scratch directories empty, and go");
	if (failures) {
		fprintf(stderr, "files_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("files_test: all %d checks passed\n", checks);
	return 0;
}
