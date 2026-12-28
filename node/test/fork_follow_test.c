/* fork_follow_test -- another's stream followed past a fork, sec 1780: a third
 * device that took what a restored one wrote alone follows the line it was
 * mended to, which holds all of it and more; it keeps its own against a line
 * lacking any act of it, as a copied key's would, and against one no longer;
 * it is not followed back; it finds where the lines part a window at a time
 * and reads the other across several; and a record not signed by the stream's
 * key ends it not known. Journals over real files in a scratch directory this
 * test makes and removes by name, failing when anything is left. */
#define _POSIX_C_SOURCE 200809L

#include "../fork_follow.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;
static int checks;

#define CHECK(cond, what)                                                                      \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL fork_follow_test.c:%d: %s\n", __LINE__, what); \
		}                                                                              \
	} while (0)

static void mac(uint8_t out[FZN_SIG_LEN], uint8_t key, const uint8_t *msg, size_t len)
{
	uint64_t h = 0xcbf29ce484222325ull ^ key;
	size_t i;

	for (i = 0; i < len; i++)
		h = (h ^ msg[i]) * 0x100000001b3ull;
	for (i = 0; i < FZN_SIG_LEN; i++) {
		h = (h ^ (uint64_t)i) * 0x100000001b3ull;
		out[i] = (uint8_t)(h >> 56);
	}
}

static int stub_sign(void *ctx, uint8_t sig[FZN_SIG_LEN], const uint8_t *msg, size_t len)
{
	(void)ctx;
	mac(sig, 0x31, msg, len);
	return 1;
}

static int stub_verify(void *ctx, const uint8_t pk[FZN_PUBKEY_LEN], const uint8_t *msg, size_t len,
                       const uint8_t sig[FZN_SIG_LEN])
{
	uint8_t want[FZN_SIG_LEN];

	(void)ctx;
	mac(want, pk[0], msg, len);
	return memcmp(want, sig, FZN_SIG_LEN) == 0;
}

static int mix_hash(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
	uint64_t h = 0x84222325cbf29ce4ull;
	size_t i;

	(void)ctx;
	for (i = 0; i < in_len; i++)
		h = (h ^ in[i]) * 0x100000001b3ull;
	for (i = 0; i < out_len; i++) {
		h = (h ^ (uint64_t)i) * 0x100000001b3ull;
		out[i] = (uint8_t)(h >> 40);
	}
	return 1;
}

static const fzn_sign_ops_t SIGN = { stub_verify, stub_sign, NULL };
static const fzn_hash_ops_t HASH = { mix_hash, NULL };

#define LINES 8
static char base[200], dir[LINES][300];
static uint8_t w[FZN_PUBKEY_LEN], self[FZN_PUBKEY_LEN];
static fzn_node_journal_t line[LINES];
static int tamper;

static int ask(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply, size_t reply_cap,
               size_t *reply_len)
{
	*reply_len = fzn_node_journal_answer((fzn_node_journal_t *)ctx, request, request_len, reply, reply_cap);
	/* A RECORD ALTERED ON THE WAY: its last byte, in its signature. */
	if (tamper && *reply_len > FZN_EXCHANGE_RECORDS_HEAD_LEN + 2u)
		reply[*reply_len - 1u] ^= 0x40u;
	return *reply_len != 0u;
}

/* An act of W's saying `what`, at `nj`. */
static int act(fzn_node_journal_t *nj, uint8_t what)
{
	uint8_t subject[FZN_SUBJECT_LEN];

	memset(subject, what, sizeof(subject));
	return fzn_node_journal_append(nj, w, &SIGN, (uint32_t)FZN_OBJECT_HOP, subject, &what, 1u, 1000u, NULL)
	       == FZN_NODE_JOURNAL_OK;
}

static int acts(fzn_node_journal_t *nj, const char *what)
{
	for (; *what; what++)
		if (!act(nj, (uint8_t)*what))
			return 0;
	return 1;
}

static int says(fzn_node_journal_t *nj, const char *what)
{
	uint8_t buf[FZN_RECORD_MAX_LEN];
	fzn_record_t rec;
	size_t i;

	if (fzn_node_journal_received(nj, w, FZN_NODE_JOURNAL_STREAM) != strlen(what))
		return 0;
	for (i = 0; what[i]; i++)
		if (fzn_record_store_get(&nj->store, w, FZN_NODE_JOURNAL_STREAM, i + 1u, buf, sizeof(buf), &rec)
		            != FZN_RECORD_STORE_OK
		    || fzn_record_body(rec)[0] != (uint8_t)what[i])
			return 0;
	return 1;
}

/* `to` pulls from `from`: what it learnt, its forks in `t`. */
static size_t pulled(fzn_node_journal_t *to, fzn_node_journal_t *from, fzn_exchange_tally_t *t)
{
	static uint8_t reply[16384];

	memset(t, 0, sizeof(*t));
	if (fzn_node_journal_pull(to, ask, from, reply, sizeof(reply), t) != FZN_EXCHANGE_OK)
		return 999u;
	return t->learned;
}

/* `at` follows W's stream as `from` has it, a request and its reply at a time. */
static fzn_fork_follow_result_t followed(fzn_node_journal_t *at, fzn_node_journal_t *from, uint16_t window,
                                         unsigned *asks)
{
	static uint8_t reply[16384];
	uint8_t request[FZN_EXCHANGE_RECORDS_QUERY_LEN];
	size_t request_len = 0, reply_len = 0;
	fzn_fork_follow_t f;
	fzn_fork_follow_result_t r;
	int going;

	going = fzn_fork_follow_begin(&f, at, w, FZN_NODE_JOURNAL_STREAM, window, self, request, sizeof(request),
	                              &request_len);
	while (going) {
		if (!ask(from, request, request_len, reply, sizeof(reply), &reply_len))
			reply_len = 0;
		going = fzn_fork_follow_step(&f, reply_len ? reply : NULL, reply_len, request, sizeof(request),
		                             &request_len);
	}
	r = f.result;
	if (asks)
		*asks = f.asks;
	fzn_fork_follow_end(&f);
	return r;
}

/* `at` asks whether W's stream as `from` has it teaches it anything, as W. */
static fzn_fork_follow_result_t learned(fzn_node_journal_t *at, fzn_node_journal_t *from)
{
	static uint8_t reply[16384];
	uint8_t request[FZN_EXCHANGE_RECORDS_QUERY_LEN];
	size_t request_len = 0, reply_len = 0;
	fzn_fork_follow_t f;
	fzn_fork_follow_result_t r;
	int going;

	going = fzn_fork_learn_begin(&f, at, w, FZN_NODE_JOURNAL_STREAM, 8u, request, sizeof(request), &request_len);
	while (going) {
		if (!ask(from, request, request_len, reply, sizeof(reply), &reply_len))
			reply_len = 0;
		going = fzn_fork_follow_step(&f, reply_len ? reply : NULL, reply_len, request, sizeof(request),
		                             &request_len);
	}
	r = f.result;
	fzn_fork_follow_end(&f);
	return r;
}

/* A line of W's saying `first`, as the true one has it, then `then`. */
static int made(int i, const char *first, const char *then)
{
	fzn_exchange_tally_t t;

	return fzn_node_journal_init(&line[i], dir[i], &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	       && fzn_node_journal_follow(&line[i], w, NULL) == FZN_NODE_JOURNAL_OK && pulled(&line[i], &line[0], &t) != 999u
	       && fzn_node_journal_received(&line[i], w, FZN_NODE_JOURNAL_STREAM) >= strlen(first) && acts(&line[i], then);
}

/* WHERE A STREAM'S BASE AND ITS SPINE ARE KEPT, for a cut. */
static struct {
	uint8_t key[FZN_PUBKEY_LEN], bytes[2048];
	size_t len;
	int slot;
} rows[8];

static int row_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *key, uint8_t *bytes, size_t cap, size_t *len)
{
	size_t i;

	(void)ctx;
	for (i = 0; i < 8u; i++)
		if (rows[i].len && rows[i].slot == (int)slot && !memcmp(rows[i].key, key, FZN_PUBKEY_LEN)
		    && rows[i].len <= cap) {
			memcpy(bytes, rows[i].bytes, rows[i].len);
			*len = rows[i].len;
			return 1;
		}
	return 0;
}

static int row_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *key, const uint8_t *bytes, size_t len)
{
	size_t i;

	(void)ctx;
	for (i = 0; i < 8u; i++)
		if (!rows[i].len || (rows[i].slot == (int)slot && !memcmp(rows[i].key, key, FZN_PUBKEY_LEN)))
			break;
	if (i == 8u || len > sizeof(rows[i].bytes))
		return 0;
	memcpy(rows[i].key, key, FZN_PUBKEY_LEN);
	memcpy(rows[i].bytes, bytes, len);
	rows[i].slot = (int)slot;
	rows[i].len = len;
	return 1;
}

int main(void)
{
	enum { TRUE_ = 0, ALONE = 1, MENDED = 2, THIRD = 3, CLONE = 4, SHORT = 5, EVEN = 6, DEEP = 7 };
	fzn_exchange_tally_t t;
	unsigned asks = 0;
	char path[700];
	size_t i, k;

	(void)snprintf(base, sizeof(base), "%s/fzn-follow-XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(base)) {
		fprintf(stderr, "fork_follow_test: no scratch directory\n");
		return 1;
	}
	for (i = 0; i < LINES; i++) {
		(void)snprintf(dir[i], sizeof(dir[i]), "%s/%zu", base, i);
		(void)mkdir(dir[i], 0700);
	}
	for (i = 0; i < FZN_PUBKEY_LEN; i++) {
		w[i] = (uint8_t)(0x31u + i * 5u);
		self[i] = (uint8_t)(0x77u + i);
	}
	w[0] = 0x31;

	/* THE TRUE LINE: "ab" before the backup, "c" after it, the device then lost. */
	CHECK(fzn_node_journal_init(&line[TRUE_], dir[TRUE_], &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	              && fzn_node_journal_follow(&line[TRUE_], w, NULL) == FZN_NODE_JOURNAL_OK && acts(&line[TRUE_], "ab"),
	      "fixture: the line before the backup");
	/* RESTORED, ALONE: "ab" then "de", which the third took while the true slept. */
	CHECK(made(ALONE, "ab", "de") && made(EVEN, "ab", "ed") && acts(&line[TRUE_], "c"),
	      "fixture: the line written alone, and one of the same acts in another order");
	CHECK(fzn_node_journal_init(&line[THIRD], dir[THIRD], &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	              && fzn_node_journal_follow(&line[THIRD], w, NULL) == FZN_NODE_JOURNAL_OK
	              && pulled(&line[THIRD], &line[ALONE], &t) == 4u && says(&line[THIRD], "abde"),
	      "fixture: the third took what was written alone");
	/* MENDED: the true "abc", then "de" written again after it. */
	CHECK(made(MENDED, "abc", "de") && says(&line[MENDED], "abcde"), "fixture: the mended line");

	/* MET: a fork, named, and no line followed for this node's own. */
	CHECK(pulled(&line[THIRD], &line[MENDED], &t) == 0u && t.forks == 1u
	              && !memcmp(t.forked[0].issuer, w, FZN_PUBKEY_LEN) && t.forked[0].stream == FZN_NODE_JOURNAL_STREAM
	              && fzn_node_journal_forked(&line[THIRD], w),
	      "the fork was not met, or not named");
	{
		uint8_t request[FZN_EXCHANGE_RECORDS_QUERY_LEN];
		size_t len = 0;
		fzn_fork_follow_t f;

		CHECK(!fzn_fork_follow_begin(&f, &line[THIRD], w, FZN_NODE_JOURNAL_STREAM, 8u, w, request,
		                             sizeof(request), &len),
		      "a node's own stream was followed, which its mending is for");
		CHECK(!fzn_fork_follow_begin(&f, &line[MENDED], w, FZN_NODE_JOURNAL_STREAM, 8u, self, request,
		                             sizeof(request), &len),
		      "a stream not forked was followed");
	}

	/* WHAT A FORK OF ITS OWN TEACHES THE RESTORED DEVICE: the true line, an act
	 * its own lacks; the third's copy of what it wrote alone and wrote again,
	 * nothing, and nothing is taken back for asking. */
	CHECK(learned(&line[ALONE], &line[TRUE_]) == FZN_FORK_TEACHES && says(&line[ALONE], "abde"),
	      "the true line was not found to teach the restored device what it lacks");
	CHECK(learned(&line[MENDED], &line[THIRD]) == FZN_FORK_FOLLOW_KEPT && says(&line[MENDED], "abcde"),
	      "a copy of what the restored device wrote alone was found to teach it something");

	/* A COPIED KEY'S LINE: "abc" and an act of its own, none of "de". Kept. */
	CHECK(made(CLONE, "abc", "xyz") && followed(&line[THIRD], &line[CLONE], 8u, NULL) == FZN_FORK_FOLLOW_KEPT
	              && says(&line[THIRD], "abde") && fzn_node_journal_forked(&line[THIRD], w),
	      "a line lacking the acts held here was followed");
	/* ONE OF THEM ONLY: "abcd". Kept. */
	CHECK(made(SHORT, "abc", "d") && followed(&line[THIRD], &line[SHORT], 8u, NULL) == FZN_FORK_FOLLOW_KEPT
	              && says(&line[THIRD], "abde"),
	      "a line lacking one act held here was followed");
	/* THE SAME ACTS AND NO MORE: "abed" from "ab", as long, in another order. Kept. */
	CHECK(followed(&line[THIRD], &line[EVEN], 8u, NULL) == FZN_FORK_FOLLOW_KEPT
	              && says(&line[THIRD], "abde"),
	      "a line holding no more than this one was followed");
	/* A RECORD ALTERED ON THE WAY: not known, nothing changed. */
	tamper = 1;
	CHECK(followed(&line[THIRD], &line[MENDED], 8u, NULL) == FZN_FORK_FOLLOW_UNKNOWN && says(&line[THIRD], "abde"),
	      "a record not signed by the stream's key was read");
	tamper = 0;

	/* WITH TWO LOST BELOW where they part, sec 2178, of the first of which not even the id is known: no
	 * fork there, and it is not taken back to that. */
	line[MENDED].own = w;
	line[MENDED].own_sign = &SIGN;
	CHECK(fzn_record_store_cut(&line[MENDED].store, w, FZN_NODE_JOURNAL_STREAM, 1u, 3u) == FZN_RECORD_STORE_OK
	              && fzn_node_journal_found_lost(&line[MENDED], FZN_NODE_JOURNAL_STREAM, 1u) && line[MENDED].lost.n == 2u,
	      "fixture: the first two of the mended line lost");
	line[MENDED].own = NULL;

	/* THE MENDED LINE: followed, taken back to "ab", and the next pull brings it all. */
	CHECK(followed(&line[THIRD], &line[MENDED], 8u, NULL) == FZN_FORK_FOLLOWED && says(&line[THIRD], "ab")
	              && !fzn_node_journal_forked(&line[THIRD], w) && pulled(&line[THIRD], &line[MENDED], &t) == 3u
	              && t.forks == 0u && says(&line[THIRD], "abcde"),
	      "the line a restored device was mended to was not followed");
	/* AND NOT FOLLOWED BACK: the line written alone, gone on longer, lacks "c". */
	CHECK(acts(&line[ALONE], "fg") && pulled(&line[THIRD], &line[ALONE], &t) == 0u && t.forks == 1u
	              && followed(&line[THIRD], &line[ALONE], 8u, NULL) == FZN_FORK_FOLLOW_KEPT
	              && says(&line[THIRD], "abcde"),
	      "the line followed was left for the one written alone");

	/* A WINDOW OF TWO: where they part found two windows down, and the other
	 * read across several. Forty alike, then "pqmn" here against "rspqmn" there. */
	{
		fzn_node_journal_t here;
		char here_dir[320], forty[41];

		memset(forty, 'k', 40);
		forty[40] = '\0';
		(void)snprintf(here_dir, sizeof(here_dir), "%s/here", base);
		(void)mkdir(here_dir, 0700);
		CHECK(acts(&line[TRUE_], forty) && made(DEEP, "abc", "rspqmn") && says(&line[DEEP], "abc" "kkkkkkkkkk"
		              "kkkkkkkkkkkkkkkkkkkkkkkkkkkkkk" "rspqmn"),
		      "fixture: a long line, and a mended one past it");
		CHECK(fzn_node_journal_init(&here, here_dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
		              && fzn_node_journal_follow(&here, w, NULL) == FZN_NODE_JOURNAL_OK
		              && pulled(&here, &line[TRUE_], &t) == 43u && acts(&here, "pqmn")
		              && pulled(&here, &line[DEEP], &t) == 0u && t.forks == 1u,
		      "fixture: the long line forked");
		CHECK(followed(&here, &line[DEEP], 2u, &asks) == FZN_FORK_FOLLOWED && asks == 7u
		              && fzn_node_journal_received(&here, w, FZN_NODE_JOURNAL_STREAM) == 43u
		              && pulled(&here, &line[DEEP], &t) == 6u,
		      "the parting was not found a window at a time, or the other not read across them");
		fzn_node_journal_close(&here);
		{
			int at = snprintf(path, sizeof(path), "%s/", here_dir);

			for (k = 0; k < FZN_PUBKEY_LEN; k++)
				at += snprintf(path + at, sizeof(path) - (size_t)at, "%02x", w[k]);
			(void)snprintf(path + at, sizeof(path) - (size_t)at, "-%08x.rec", (unsigned)FZN_NODE_JOURNAL_STREAM);
			(void)unlink(path);
		}
		(void)rmdir(here_dir);
	}

	/* PARTED BEFORE ANY RECORD THIS HOST HOLDS, sec 2184: the streams empty at the
	 * backup, and the streams cut since. The first held names the one before it,
	 * so the two are alike up to there where the peer's names the same. */
	for (i = 0; i < 3u; i++) {
		static const char *const SHARED[] = { "", "ab", "ab" };
		static const char *const MENDED_SAYS[] = { "cde", "abcde", "abcde" };
		static const uint64_t CUT[] = { 1u, 3u, 4u };
		static const fzn_persist_ops_t KEEP = { row_load, row_save, NULL, NULL, NULL, NULL, NULL };
		fzn_node_journal_t part[4]; /* the true line, that written alone, the mended, the third */
		char part_dir[4][320];
		const size_t shared = strlen(SHARED[i]);
		int ok = 1;

		for (k = 0; k < 4u; k++) {
			(void)snprintf(part_dir[k], sizeof(part_dir[k]), "%s/part%zu", base, k);
			ok &= mkdir(part_dir[k], 0700) == 0
			      && fzn_node_journal_init(&part[k], part_dir[k], &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
			      && fzn_node_journal_follow(&part[k], w, NULL) == FZN_NODE_JOURNAL_OK
			      && acts(&part[k], SHARED[i]);
		}
		ok &= acts(&part[0], "c") && acts(&part[1], "de") && acts(&part[2], "cde") && acts(&part[3], "de");
		/* CUT THE SAME AT THE ONE WRITTEN ALONE AND AT THE THIRD. */
		memset(rows, 0, sizeof(rows));
		part[1].keep = part[3].keep = &KEEP;
		ok &= CUT[i] == 1u
		      || (fzn_node_journal_cut(&part[3], w, FZN_NODE_JOURNAL_STREAM, CUT[i], NULL) == FZN_NODE_JOURNAL_OK
		          && fzn_node_journal_base(&part[1], w, FZN_NODE_JOURNAL_STREAM) == CUT[i]);
		CHECK(ok && pulled(&part[3], &part[2], &t) == 0u && t.forks == 1u, "fixture: parted lines met");
		if (i < 2u) {
			CHECK(learned(&part[1], &part[0]) == FZN_FORK_TEACHES
			              && learned(&part[2], &part[3]) == FZN_FORK_FOLLOW_KEPT,
			      "lines parting before the first held: what the other teaches was not told");
			CHECK(followed(&part[3], &part[2], 8u, NULL) == FZN_FORK_FOLLOWED
			              && fzn_node_journal_received(&part[3], w, FZN_NODE_JOURNAL_STREAM) == shared
			              && pulled(&part[3], &part[2], &t) == 3u && t.forks == 0u
			              && (CUT[i] != 1u || says(&part[3], MENDED_SAYS[i])),
			      "a line parting before the first held was not followed");
		} else {
			/* LOWER YET: nothing taken back reaches it, so nothing is mended
			 * or followed for it, round after round. */
			CHECK(learned(&part[1], &part[0]) == FZN_FORK_FOLLOW_KEPT && learned(&part[1], &part[2]) == FZN_FORK_FOLLOW_BELOW
			              && followed(&part[3], &part[2], 8u, NULL) == FZN_FORK_FOLLOW_BELOW
			              && fzn_node_journal_received(&part[3], w, FZN_NODE_JOURNAL_STREAM) == 4u,
			      "lines parting below what is held were not told as that");
			CHECK(!fzn_fork_learn_mends(FZN_FORK_FOLLOW_BELOW) && !fzn_fork_learn_mends(FZN_FORK_FOLLOW_KEPT)
			              && fzn_fork_learn_mends(FZN_FORK_TEACHES) && fzn_fork_learn_mends(FZN_FORK_FOLLOW_UNKNOWN),
			      "a fork no taking back reaches is one to start again for, or one that teaches is not");
		}
		for (k = 0; k < 4u; k++) {
			size_t b;
			int at = snprintf(path, sizeof(path), "%s/", part_dir[k]);

			fzn_node_journal_close(&part[k]);
			for (b = 0; b < FZN_PUBKEY_LEN; b++)
				at += snprintf(path + at, sizeof(path) - (size_t)at, "%02x", w[b]);
			(void)snprintf(path + at, sizeof(path) - (size_t)at, "-%08x.rec", (unsigned)FZN_NODE_JOURNAL_STREAM);
			(void)unlink(path);
			(void)rmdir(part_dir[k]);
		}
	}

	for (i = 0; i < LINES; i++) {
		int at;

		fzn_node_journal_close(&line[i]);
		at = snprintf(path, sizeof(path), "%s/", dir[i]);
		for (k = 0; k < FZN_PUBKEY_LEN; k++)
			at += snprintf(path + at, sizeof(path) - (size_t)at, "%02x", w[k]);
		(void)snprintf(path + at, sizeof(path) - (size_t)at, "-%08x.rec", (unsigned)FZN_NODE_JOURNAL_STREAM);
		(void)unlink(path);
		(void)rmdir(dir[i]);
	}
	CHECK(rmdir(base) == 0, "something was left in the scratch directory");
	if (failures) {
		fprintf(stderr, "fork_follow_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("fork_follow_test: all %d checks passed\n", checks);
	return 0;
}
