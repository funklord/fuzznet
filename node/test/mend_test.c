/* mend_test -- a restored host's own stream mended, sec 1764: what it wrote
 * while another device slept put after what that one holds, with a stop at
 * every step of it. Two journals over real files in a scratch directory this
 * test makes and removes by name, failing when anything is left. */
#define _POSIX_C_SOURCE 200809L

#include "../mend.h"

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
			fprintf(stderr, "  FAIL mend_test.c:%d: %s\n", __LINE__, what);      \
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

static uint8_t signing_as;
/* A signer that gives out, for a write refused half way. */
static unsigned signs_left = 1000u;

static int stub_sign(void *ctx, uint8_t sig[FZN_SIG_LEN], const uint8_t *msg, size_t len)
{
	(void)ctx;
	if (signs_left == 0)
		return 0;
	signs_left--;
	mac(sig, signing_as, msg, len);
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

static void key(uint8_t out[FZN_PUBKEY_LEN], uint8_t seed)
{
	size_t i;

	for (i = 0; i < FZN_PUBKEY_LEN; i++)
		out[i] = (uint8_t)(seed + i * 5u);
	out[0] = seed;
}

static char base[200], core[256], here_dir[300], there_dir[300], copy_dir[300];
static uint8_t w[FZN_PUBKEY_LEN];
static fzn_node_journal_t here, there, copy;
static fzn_mend_t *mending_here;

static uint64_t told_after;

static int told_back(void *ctx, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream, uint64_t after)
{
	(void)ctx;
	(void)key;
	(void)stream;
	told_after = after;
	return 0;
}

/* THE DAEMON'S HOOK while taken back, sec 1781. */
static int refuse_aside(void *ctx, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq,
                        const uint8_t id[FZN_RECORD_ID_LEN])
{
	(void)ctx;
	return fzn_mend_refuses(mending_here, issuer, stream, seq, id);
}

static int ask(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply, size_t reply_cap,
               size_t *reply_len)
{
	*reply_len = fzn_node_journal_answer((fzn_node_journal_t *)ctx, request, request_len, reply, reply_cap);
	return *reply_len != 0u;
}

/* An act of W's saying `what`. */
static int act(fzn_node_journal_t *nj, uint8_t what)
{
	uint8_t subject[FZN_SUBJECT_LEN];

	memset(subject, what, sizeof(subject));
	return fzn_node_journal_append(nj, w, &SIGN, (uint32_t)FZN_OBJECT_HOP, subject, &what, 1u, 1000u, NULL)
	       == FZN_NODE_JOURNAL_OK;
}

/* A START: the journal closed and read again from its files. */
static int again(void)
{
	fzn_node_journal_close(&here);
	return fzn_node_journal_init(&here, here_dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	       && fzn_node_journal_follow(&here, w, NULL) == FZN_NODE_JOURNAL_OK;
}

/* Whether the stream at `nj` says `acts`, in order, and no more. */
static int says(fzn_node_journal_t *nj, const char *acts)
{
	uint8_t buf[FZN_RECORD_MAX_LEN];
	fzn_record_t rec;
	size_t i;

	if (fzn_node_journal_received(nj, w, FZN_NODE_JOURNAL_STREAM) != strlen(acts))
		return 0;
	for (i = 0; acts[i]; i++)
		if (fzn_record_store_get(&nj->store, w, FZN_NODE_JOURNAL_STREAM, i + 1u, buf, sizeof(buf), &rec)
		            != FZN_RECORD_STORE_OK
		    || fzn_record_body(rec)[0] != (uint8_t)acts[i] || fzn_record_subject(rec)[0] != (uint8_t)acts[i])
			return 0;
	return 1;
}

static size_t pulled(fzn_node_journal_t *to, fzn_node_journal_t *from, size_t *forks)
{
	static uint8_t reply[8192];
	fzn_exchange_tally_t t;

	memset(&t, 0, sizeof(t));
	if (fzn_node_journal_pull(to, ask, from, reply, sizeof(reply), &t) != FZN_EXCHANGE_OK)
		return 999u;
	*forks = t.forks;
	return t.learned;
}

/* `from`'s record `seq` alone taken at `to`, as a device that goes to sleep in the
 * middle of telling gives it. */
static int given(fzn_node_journal_t *to, fzn_node_journal_t *from, uint64_t seq)
{
	uint8_t message[FZN_RECORD_MAX_LEN + 8u], reply[64], buf[FZN_RECORD_MAX_LEN];
	fzn_record_t rec;

	if (fzn_record_store_get(&from->store, w, FZN_NODE_JOURNAL_STREAM, seq, buf, sizeof(buf), &rec)
	    != FZN_RECORD_STORE_OK)
		return 0;
	message[0] = (uint8_t)FZN_CMD_EXCHANGE;
	message[1] = (uint8_t)FZN_EXCHANGE_PUSH;
	message[2] = 0;
	message[3] = 1u;
	message[4] = (uint8_t)(rec.len >> 8);
	message[5] = (uint8_t)rec.len;
	memcpy(message + 6, rec.base, rec.len);
	return fzn_exchange_take_push(&to->journal, &to->store, &SIGN, &HASH, message, 6u + rec.len, reply, sizeof(reply))
	       == FZN_EXCHANGE_PUSHED_LEN;
}

static int there_is(const char *name)
{
	char path[600];
	struct stat st;

	(void)snprintf(path, sizeof(path), "%s/%s", core, name);
	return lstat(path, &st) == 0;
}

int main(void)
{
	fzn_mend_t m = { core, &here, w, &SIGN };
	size_t forks = 0, n = 0, vain, laid;
	char path[700], notes[700];
	FILE *f;

	(void)snprintf(base, sizeof(base), "%s/fzn-mend-XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(base)) {
		fprintf(stderr, "mend_test: no scratch directory\n");
		return 1;
	}
	(void)snprintf(core, sizeof(core), "%s/core", base);
	(void)snprintf(here_dir, sizeof(here_dir), "%s/records", core);
	(void)snprintf(there_dir, sizeof(there_dir), "%s/there", base);
	(void)snprintf(copy_dir, sizeof(copy_dir), "%s/copy", base);
	(void)mkdir(copy_dir, 0700);
	mending_here = &m;
	(void)mkdir(core, 0700);
	(void)mkdir(here_dir, 0700);
	(void)mkdir(there_dir, 0700);
	key(w, 0x31);
	signing_as = 0x31;
	CHECK(fzn_node_journal_init(&here, here_dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	              && fzn_node_journal_init(&there, there_dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	              && fzn_node_journal_follow(&here, w, NULL) == FZN_NODE_JOURNAL_OK
	              && fzn_node_journal_follow(&there, w, NULL) == FZN_NODE_JOURNAL_OK && act(&here, 'a')
	              && act(&here, 'b') && pulled(&there, &here, &forks) == 2u,
	      "fixture: two acts here, the backup's, and there");
	/* THE OTHER DEVICE HOLDS TWO MORE, from before this one was restored. */
	CHECK(act(&there, 'c') && act(&there, 'd'), "fixture: two there from after the backup");

	CHECK(fzn_mend_state(core) == FZN_MEND_NONE && !fzn_mend_fork(&m) && !fzn_mend_take_back(&m, &n)
	              && !fzn_mend_put_again(&m, 1u, &n),
	      "with nothing noted there was something to mend");
	CHECK(fzn_mend_note(&m) && fzn_mend_state(core) == FZN_MEND_NOTED, "where the stream ends was not noted");
	CHECK(!fzn_mend_take_back(&m, &n) && says(&here, "ab"), "a stream not forked was taken back");
	CHECK(act(&here, 'x') && act(&here, 'y') && act(&here, 'z') && pulled(&here, &there, &forks) == 0u
	              && pulled(&there, &here, &forks) == 0u && forks == 1u,
	      "fixture: three written alone, and a fork");
	/* A THIRD DEVICE, awake meanwhile, takes what was written alone. */
	CHECK(fzn_node_journal_init(&copy, copy_dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	              && fzn_node_journal_follow(&copy, w, NULL) == FZN_NODE_JOURNAL_OK && pulled(&copy, &here, &forks) == 5u,
	      "fixture: the third took the line written alone");
	CHECK(fzn_mend_fork(&m) && fzn_mend_state(core) == FZN_MEND_FORKED && again() && says(&here, "abxyz"),
	      "a fork was not marked across a start");

	CHECK(fzn_mend_take_back(&m, &n) && n == 3u && says(&here, "ab") && fzn_mend_state(core) == FZN_MEND_TAKEN,
	      "the three were not put aside");
	/* STOPPED BETWEEN the streams taken back and that being said. */
	(void)snprintf(notes, sizeof(notes), "%s/%s", core, FZN_MEND_NOTES);
	if ((f = fopen(notes, "r+")) != NULL) {
		char rest[200];
		size_t got;

		got = fread(rest, 1, sizeof(rest), f);
		(void)fclose(f);
		if ((f = fopen(notes, "w")) != NULL) {
			(void)fputs("forked 0\n", f);
			if (got > 8u)
				(void)fwrite(rest + 8, 1, got - 8u, f);
			(void)fclose(f);
		}
	}
	CHECK(again() && fzn_mend_state(core) == FZN_MEND_FORKED && fzn_mend_take_back(&m, &n) && n == 3u
	              && says(&here, "ab"),
	      "a start cut short half way forgot what it had put aside");
	/* OFFERED BACK BY THE THIRD WHILE TAKEN, sec 1781: refused, the true line
	 * learnt after it. Without the hook the third's copy would be learnt as the
	 * true line, and written again after itself. */
	here.journal.refuse = refuse_aside;
	CHECK(pulled(&here, &copy, &forks) == 0u && says(&here, "ab") && fzn_mend_state(core) == FZN_MEND_TAKEN,
	      "a copy of what was put aside was learnt back as the true line");
	here.journal.refuse = NULL;
	CHECK(pulled(&here, &copy, &forks) == 3u && says(&here, "abxyz") && fzn_node_journal_take_back(&here, w,
	              FZN_NODE_JOURNAL_STREAM, 2u) == FZN_NODE_JOURNAL_OK && says(&here, "ab"),
	      "fixture: without the hook the copy is learnt, and taken back again");
	here.journal.refuse = refuse_aside;
	/* WHO KEEPS A PLACE IN IT is told before anything goes, and may refuse it, sec 2184. */
	here.taking_back = told_back;
	CHECK(fzn_node_journal_take_back(&here, w, FZN_NODE_JOURNAL_STREAM, 1u) == FZN_NODE_JOURNAL_STORE && told_after == 1u
	              && says(&here, "ab"),
	      "a stream is taken back before who reads it has written that down");
	here.taking_back = NULL;
	/* STOPPED WITH THE TRUE LINE LEARNT, and nothing put again. */
	CHECK(pulled(&here, &there, &forks) == 2u && !forks && says(&here, "abcd") && again()
	              && !fzn_mend_take_back(&m, &n) && says(&here, "abcd") && fzn_mend_state(core) == FZN_MEND_TAKEN,
	      "the true line was not learnt, or was put aside as the other had been");

	/* STOPPED WITH ONE OF THE THREE WRITTEN. */
	signs_left = 1u;
	CHECK(!fzn_mend_put_again(&m, 2000u, &n) && n == 1u && says(&here, "abcdx")
	              && fzn_mend_state(core) == FZN_MEND_PUTTING,
	      "a write refused was taken for the end");
	signs_left = 1000u;
	CHECK(again() && fzn_mend_put_again(&m, 2000u, &n) && n == 2u && says(&here, "abcdxyz"),
	      "the rest were not written, or one twice");
	CHECK(fzn_mend_state(core) == FZN_MEND_NOTED && there_is(FZN_MEND_NOTES), "mended, it is not noted still");
	fzn_mend_over(core);
	CHECK(fzn_mend_state(core) == FZN_MEND_NONE && !there_is(FZN_MEND_NOTES) && !there_is(FZN_MEND_ASIDE),
	      "over, and something of it is left");
	CHECK(pulled(&there, &here, &forks) == 3u && !forks && says(&there, "abcdxyz"), "the two are not one line");
	CHECK(act(&here, 'e') && pulled(&there, &here, &forks) == 1u && says(&there, "abcdxyze"), "or not after it");

	/* ASLEEP A SECOND TIME: put again with nobody's word, and noted from the
	 * same place still. */
	CHECK(fzn_mend_note(&m) && act(&here, 'p') && act(&there, 'q') && fzn_mend_fork(&m)
	              && fzn_mend_take_back(&m, &n) && n == 1u && fzn_mend_put_again(&m, 3000u, &n) && n == 1u
	              && says(&here, "abcdxyzep") && fzn_mend_state(core) == FZN_MEND_NOTED,
	      "put again with nobody answering, it is not noted still");
	CHECK(fzn_mend_fork(&m) && fzn_mend_take_back(&m, &n) && n == 1u && pulled(&here, &there, &forks) == 1u
	              && fzn_mend_put_again(&m, 3000u, &n) && says(&here, "abcdxyzeqp"),
	      "and not mended the second time");

	/* CUT OFF WITH PART OF THE TRUE LINE LEARNT, sec 1776: the part is the other
	 * device's, and is not put aside the next time as this one's. */
	CHECK(pulled(&there, &here, &forks) == 1u, "fixture: level again");
	fzn_mend_over(core);
	CHECK(fzn_mend_note(&m) && act(&there, 'r') && act(&there, 's') && act(&here, 'u') && fzn_mend_fork(&m)
	              && fzn_mend_take_back(&m, &n) && n == 1u && given(&here, &there, 11u) && says(&here, "abcdxyzeqpr")
	              && fzn_mend_put_again(&m, 4000u, &n) && n == 1u && says(&here, "abcdxyzeqpru"),
	      "fixture: one of two learnt, and gone on");
	CHECK(fzn_mend_fork(&m) && fzn_mend_take_back(&m, &n) && n == 1u && says(&here, "abcdxyzeqpr")
	              && pulled(&here, &there, &forks) == 1u && fzn_mend_put_again(&m, 4000u, &n)
	              && says(&here, "abcdxyzeqprsu"),
	      "an act of the true line was written a second time");

	/* KILLED BETWEEN THE WRITING AND ITS BEING SAID: nothing twice, wherever. */
	CHECK(pulled(&there, &here, &forks) == 1u && act(&there, 't') && act(&here, '1') && act(&here, '2')
	              && act(&here, '3') && fzn_mend_fork(&m) && fzn_mend_take_back(&m, &n) && n == 4u
	              && pulled(&here, &there, &forks) == 2u,
	      "fixture: three to put again");
	signs_left = 2u;
	CHECK(!fzn_mend_put_again(&m, 5000u, &n) && n == 2u && again(), "fixture: killed after the second");
	signs_left = 1000u;
	CHECK(fzn_mend_state(core) == FZN_MEND_PUTTING && !fzn_mend_fork(&m) && fzn_mend_put_again(&m, 5000u, &n) && n == 2u
	              && says(&here, "abcdxyzeqprsutu123"),
	      "what had been written was written again");

	/* AND WHERE ANOTHER TAKES WHAT IS PUT AGAIN EACH TIME, sec 2184: put again
	 * after nothing learnt they are the records they were, so the other's copy is
	 * no line of its own, learnt back the next time as one. Signed anew each made
	 * a fork of its own, and taught this host its own acts every second mending. */
	fzn_mend_over(core);
	CHECK(pulled(&there, &here, &forks) != 999u && !forks && fzn_mend_note(&m) && act(&here, 'm') && act(&here, 'n')
	              && pulled(&there, &here, &forks) == 2u && !forks,
	      "fixture: two written since the note, and taken by the other");
	for (n = 0, vain = 0, laid = 0; vain < 10u && fzn_mend_fork(&m); vain++) {
		if (!fzn_mend_take_back(&m, &n))
			break;
		here.journal.refuse = refuse_aside;
		(void)pulled(&here, &there, &forks);
		here.journal.refuse = NULL;
		if (!fzn_mend_put_again(&m, 7000u + vain, &n))
			break;
		laid += n;
		(void)pulled(&there, &here, &forks);
	}
	CHECK(vain == 3u && laid == 6u && says(&here, "abcdxyzeqprsutu123mn") && says(&there, "abcdxyzeqprsutu123mn"),
	      "a mending that teaches nothing makes a fork of its own, and the node starts again without end");
	/* A FORK NO TAKING BACK MENDS: given up after three that taught nothing. */
	fzn_mend_over(core);
	CHECK(fzn_mend_note(&m), "fixture: noted again");
	for (n = 0, vain = 0; vain < 10u && act(&here, 'v') && fzn_mend_fork(&m); vain++)
		if (!fzn_mend_take_back(&m, &n) || !fzn_mend_put_again(&m, 6000u, &n))
			break;
	CHECK(vain == 3u && fzn_mend_state(core) == FZN_MEND_NONE && !there_is(FZN_MEND_NOTES),
	      "a fork that nothing mends starts the node again for ever, or was never tried");

	fzn_node_journal_close(&here);
	fzn_node_journal_close(&there);
	fzn_node_journal_close(&copy);
	for (n = 0; n < 3u; n++) {
		size_t i;
		int at = snprintf(path, sizeof(path), "%s/", n == 2u ? copy_dir : n ? there_dir : here_dir);

		for (i = 0; i < FZN_PUBKEY_LEN; i++)
			at += snprintf(path + at, sizeof(path) - (size_t)at, "%02x", w[i]);
		(void)snprintf(path + at, sizeof(path) - (size_t)at, "-%08x.rec", (unsigned)FZN_NODE_JOURNAL_STREAM);
		(void)unlink(path);
	}
	(void)rmdir(here_dir);
	(void)rmdir(there_dir);
	(void)rmdir(copy_dir);
	(void)rmdir(core);
	CHECK(rmdir(base) == 0, "something was left in the scratch directory");
	if (failures) {
		fprintf(stderr, "mend_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("mend_test: all %d checks passed\n", checks);
	return 0;
}
