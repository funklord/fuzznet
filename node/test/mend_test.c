/* mend_test -- a restored host's own stream mended, sec 1764: what it wrote
 * while another device slept put after what that one holds, with a stop at
 * every step of it. Two journals over real files in a scratch directory this
 * test makes and removes by name, failing when anything is left. */
#define _GNU_SOURCE /* syscall, over the POSIX of 2008 */

#include "../mend.h"
#include "../../record/store_file.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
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

static char base[200], core[256], here_dir[300], there_dir[300], copy_dir[300], aside_dir[300];
static uint8_t w[FZN_PUBKEY_LEN];
static fzn_node_journal_t here, there, copy;
static fzn_mend_t *mending_here;

/* A RECORD HERE THE DISK FAILS TO READ, its number or 0: this program's own `pread`. */
static uint64_t here_unread;

ssize_t pread(int fd, void *out, size_t len, off_t at)
{
	if (here_unread && fd == here.file.fd && (uint64_t)at / FZN_RECORD_STORE_FILE_SLOT + 1u == here_unread) {
		errno = EIO;
		return -1;
	}
	return syscall(SYS_pread64, fd, out, len, at);
}

static uint64_t told_after;
static size_t lost;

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

static char losing[300];

/* THE JOURNAL HERE OPENED as the daemon's: whose it is, and what is lost of it. */
static int begun(void)
{
	if (fzn_node_journal_init(&here, here_dir, &SIGN, &HASH) != FZN_NODE_JOURNAL_OK)
		return 0;
	here.own = w;
	here.own_sign = &SIGN;
	here.lost_path = losing;
	(void)fzn_journal_lost_load(&here.lost, losing, w, &SIGN, &HASH);
	return 1;
}

/* A START: the journal closed and read again from its files. */
static int again(void)
{
	fzn_node_journal_close(&here);
	return begun()
	       && fzn_node_journal_follow(&here, w, NULL) == FZN_NODE_JOURNAL_OK;
}

/* Whether the stream at `nj` says `acts`, in order, and no more: `-` for one that is lost there,
 * `?` for one put aside and lost, `=` for a bridge. */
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
		    || fzn_record_nothing(rec) != (acts[i] == '-'   ? FZN_RECORD_LOST
		                                   : acts[i] == '?' ? FZN_RECORD_GONE
		                                   : acts[i] == '=' ? FZN_RECORD_BRIDGE
		                                                    : 0u)
		    || (!fzn_record_nothing(rec)
		        && (fzn_record_body(rec)[0] != (uint8_t)acts[i] || fzn_record_subject(rec)[0] != (uint8_t)acts[i])))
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

static void file_of(char *path, size_t cap, const char *dir)
{
	int at = snprintf(path, cap, "%s/", dir);
	size_t i;

	for (i = 0; i < FZN_PUBKEY_LEN; i++)
		at += snprintf(path + at, cap - (size_t)at, "%02x", w[i]);
	(void)snprintf(path + at, cap - (size_t)at, "-%08x.rec", (unsigned)FZN_NODE_JOURNAL_STREAM);
}

/* RECORD `seq` IN `dir` gone from the disk, or a byte of what it says changed there. */
static int spoilt_in(const char *dir, uint64_t seq, int gone)
{
	const off_t at = (off_t)((seq - 1u) * FZN_RECORD_STORE_FILE_SLOT);
	static const uint8_t none[FZN_RECORD_STORE_FILE_SLOT];
	char path[700];
	uint8_t b;
	int fd, ok;

	file_of(path, sizeof(path), dir);
	if ((fd = open(path, O_RDWR)) < 0)
		return 0;
	if (gone)
		ok = pwrite(fd, none, sizeof(none), at) == (ssize_t)sizeof(none);
	else
		ok = pread(fd, &b, 1u, at + 2 + (off_t)FZN_RECORD_OFF_BODY) == 1 && (b ^= 1u, 1)
		     && pwrite(fd, &b, 1u, at + 2 + (off_t)FZN_RECORD_OFF_BODY) == 1;
	return close(fd) == 0 && ok;
}

static int spoilt(uint64_t seq, int gone) { return spoilt_in(here_dir, seq, gone); }

/* A START AS THE DAEMON'S, which goes on past an own record that broke. */
static fzn_journal_places_t places;

static int again_past(void)
{
	const fzn_journal_entry_t *e = fzn_journal_entry(&here.journal, w, FZN_NODE_JOURNAL_STREAM);
	const fzn_journal_entry_t was = e ? *e : (fzn_journal_entry_t){ .received = 0 };
	fzn_journal_place_t *p;

	fzn_node_journal_close(&here);
	fzn_journal_places_free(&places);
	/* HOW FAR IT WENT is what `followed` says of a stream whose last record broke. */
	if (!begun() || !(p = fzn_journal_place_add(&places, w, FZN_NODE_JOURNAL_STREAM)))
		return 0;
	p->base = 1u;
	p->seq = was.received;
	memcpy(p->id, was.head, sizeof(p->id));
	here.places = &places;
	return fzn_node_journal_follow(&here, w, NULL) == FZN_NODE_JOURNAL_OK;
}

/* `from`'s records `seq` on, `n` of them, as an answer has them. */
static size_t answer_of(fzn_node_journal_t *from, uint64_t seq, size_t n, uint8_t *out, size_t cap)
{
	uint8_t buf[FZN_RECORD_MAX_LEN];
	fzn_record_t rec;
	size_t at = 0;

	for (; n--; seq++) {
		if (fzn_record_store_get(&from->store, w, FZN_NODE_JOURNAL_STREAM, seq, buf, sizeof(buf), &rec)
		            != FZN_RECORD_STORE_OK
		    || rec.len + 2u > cap - at)
			return 0;
		out[at] = (uint8_t)(rec.len >> 8);
		out[at + 1u] = (uint8_t)rec.len;
		memcpy(out + at + 2u, rec.base, rec.len);
		at += rec.len + 2u;
	}
	return at;
}

/* Every journal anew, of `ab` here and there, the note made, `cd` there alone and `xyzuv`
 * here, which the third takes; then the two from `y` on, or `z` alone, broken. */
static int broken_alone(const fzn_mend_t *m, int gone, uint64_t first, size_t n)
{
	fzn_node_journal_t *all[3] = { &here, &there, &copy };
	const char *dirs[3] = { here_dir, there_dir, copy_dir };
	char path[700];
	size_t i, forks = 0;
	int ok = 1;

	fzn_mend_over(core);
	for (i = 0; i < 3u; i++) {
		fzn_node_journal_close(all[i]);
		file_of(path, sizeof(path), dirs[i]);
		(void)unlink(path);
		ok = ok && (i == 0u || (fzn_node_journal_init(all[i], dirs[i], &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
		                        && fzn_node_journal_follow(all[i], w, NULL) == FZN_NODE_JOURNAL_OK));
	}
	(void)unlink(losing);
	ok = ok && begun() && again_past()
	     && act(&here, 'a') && act(&here, 'b') && pulled(&there, &here, &forks) == 2u && fzn_mend_note(m)
	     && act(&there, 'c') && act(&there, 'd') && act(&here, 'x') && act(&here, 'y') && act(&here, 'z')
	     && act(&here, 'u') && act(&here, 'v') && pulled(&copy, &here, &forks) == 7u;
	for (i = 0; ok && i < n; i++)
		ok = spoilt(first + i, gone);
	return ok && again_past() && fzn_mend_fork(m) && again_past() && here.lost.n == n;
}

/* A FILE'S BYTES, and a file of them. */
static size_t bytes_of(const char *path, uint8_t *out, size_t cap)
{
	FILE *f = fopen(path, "rb");
	const size_t n = f ? fread(out, 1u, cap, f) : 0u;

	if (f)
		(void)fclose(f);
	return n;
}

static int bytes_to(const char *path, const uint8_t *in, size_t n)
{
	FILE *f = fopen(path, "wb");
	int ok = f && fwrite(in, 1u, n, f) == n;

	return f && fclose(f) == 0 && ok;
}

static int count_act(void *ctx, int spine, const uint8_t *bytes, size_t len)
{
	(void)spine;
	(void)bytes;
	(void)len;
	(*(size_t *)ctx)++;
	return 1;
}

/* `from`'s records `seq` on given for what is lost here in run `which`, from its row `past`: how
 * many were taken. */
static size_t filled(fzn_node_journal_t *from, int which, uint64_t past, uint64_t seq, size_t count)
{
	uint8_t bytes[8192];
	fzn_journal_lost_t run, *row;
	const size_t len = answer_of(from, seq, count, bytes, sizeof(bytes));
	uint64_t many = 0;

	memset(&run, 0, sizeof(run));
	do {
		if (!fzn_node_journal_lost_next(&here, &run, &many))
			return 99u;
	} while (which--);
	row = fzn_journal_lost_of(&here.lost, run.key, run.stream, run.at + past);
	run = row ? *row : run;
	return len ? fzn_node_journal_fill(&here, &run, bytes, len, NULL, NULL) : 98u;
}

/* WRITTEN ALONE AND BROKEN SINCE, sec 2178: never signed again as it reads now, and no
 * end to the mending; what else was written alone is written again, and what is lost is
 * said so in the stream itself until another device gives it. */
static void broken_ones(fzn_mend_t *m)
{
	size_t n = 0, forks = 0;
	int gone;

	for (gone = 0; gone < 2; gone++) {
		CHECK(broken_alone(m, gone, 4u, 2u) && says(&here, "abx--uv"), "fixture: two broken of five written alone");
		CHECK(fzn_mend_take_back(m, &n) && n == 5u && says(&here, "ab") && fzn_mend_state(core) == FZN_MEND_TAKEN,
		      "one that broke among those written alone, and nothing is taken back ever");
		CHECK(pulled(&here, &there, &forks) == 2u, "fixture: the true line learnt");
		signs_left = 1u;
		CHECK(!fzn_mend_put_again(m, &n, &lost) && n == 1u, "fixture: stopped after the first");
		signs_left = 1000u;
		CHECK(again_past() && act(&here, 'w') && fzn_mend_put_again(m, &n, &lost) && n == 4u && lost == 2u
		              && says(&here, "abcdxw??uv") && here.lost.n == 2u,
		      "what stood was not written again after what was written meanwhile, or what broke was, signed as genuine");
		CHECK(filled(&there, 0, 0u, 3u, 2u) == 0u && filled(&copy, 0, 0u, 5u, 2u) == 0u && filled(&copy, 0, 1u, 4u, 1u) == 0u
		              && says(&here, "abcdxw??uv"),
		      "taken for what was lost: other records");
		CHECK(filled(&copy, 0, 1u, 5u, 1u) == 1u && says(&here, "abcdxw??uvz") && here.lost.n == 1u,
		      "the second of two that were lost is not taken alone");
		/* AND OF ONE THAT WENT ANOTHER WAY within them, where that was is not known. */
		CHECK(fzn_node_journal_take_back(&copy, w, FZN_NODE_JOURNAL_STREAM, 4u) == FZN_NODE_JOURNAL_OK && act(&copy, 'q')
		              && filled(&copy, 0, 0u, 4u, 2u) == 0u && here.lost.n == 1u && filled(&copy, 0, 0u, 4u, 1u) == 1u
		              && says(&here, "abcdxw??uvzy") && !here.lost.n,
		      "taken for what was lost: a line that parts from it half way");
		CHECK(pulled(&there, &here, &forks) == 8u && !forks && says(&there, "abcdxw??uvzy"), "and not sound to another");
		CHECK(again_past() && says(&here, "abcdxw??uvzy") && fzn_mend_state(core) == FZN_MEND_NOTED, "nor here after a start");
	}
	/* READ PAST IT, by what looks for an act down from the head: only where a bridge at or under
	 * the cut covers it, as the word of the writer alone would let a thief hide what is there. */
	CHECK(broken_alone(m, 0, 4u, 2u), "fixture: two broken");
	{
		uint8_t ids[9][FZN_RECORD_ID_LEN], act_of[FZN_SUBJECT_LEN], buf[FZN_RECORD_MAX_LEN], reply[8192];
		fzn_exchange_tally_t t;
		size_t i, acts = 0;

		for (i = 1; i < 8u; i++)
			CHECK(fzn_node_journal_id_at(&copy, w, FZN_NODE_JOURNAL_STREAM, i, ids[i]), "fixture: the ids");
		memset(act_of, 'a', sizeof(act_of));
		CHECK(!fzn_node_journal_stands(&here, w, ids[7], act_of) && fzn_node_journal_stands(&here, w, ids[2], act_of),
		      "an act under two that are lost stands on their word alone");
		CHECK(here.bridge && fzn_node_journal_bridge(&here) == 1u && !here.bridge && says(&here, "abx--uv=")
		              && fzn_node_journal_id_at(&here, w, FZN_NODE_JOURNAL_STREAM, 8u, ids[8]) && !fzn_node_journal_bridge(&here),
		      "no bridge over two that are lost, or two");
		CHECK(fzn_node_journal_stands(&here, w, ids[8], act_of) && !fzn_node_journal_stands(&here, w, ids[7], act_of)
		              && fzn_node_journal_stands(&here, w, ids[2], act_of),
		      "an act under two that are lost does not stand with a bridge over them, or with one above the cut");
		memset(act_of, 'y', sizeof(act_of));
		CHECK(!fzn_node_journal_stands(&here, w, ids[8], act_of), "one that is lost is said to stand");
		memset(act_of, 'u', sizeof(act_of));
		CHECK(fzn_node_journal_stands(&here, w, ids[7], act_of) && fzn_node_journal_stands(&here, w, ids[8], act_of)
		              && !fzn_node_journal_stands(&here, w, ids[5], act_of),
		      "a cut at one that is lost lets what is above it stand");
		CHECK(fzn_node_journal_act_log(&here, w, count_act, &acts) && acts >= 5u, "the acts under two that are lost are not told");
		/* AND TOLD TO ONE THAT HAS NOTHING, whole, which says it so too and has them given. */
		fzn_node_journal_close(&there);
		file_of((char *)buf, sizeof(buf), there_dir);
		(void)unlink((char *)buf);
		memset(&t, 0, sizeof(t));
		CHECK(fzn_node_journal_init(&there, there_dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
		              && fzn_node_journal_follow(&there, w, NULL) == FZN_NODE_JOURNAL_OK
		              && fzn_node_journal_pull(&there, ask, &here, reply, sizeof(reply), &t) == FZN_EXCHANGE_OK
		              && t.learned == 8u && t.refused == 0u && says(&there, "abx--uv=") && there.lost.n == 2u
		              && fzn_node_journal_stands(&there, w, ids[8], act_of),
		      "a stream with two that are lost is not taken by another device whole");
		/* AND TO ONE THAT HAS THEM ALL, which goes on from its own and lets none of them go. */
		CHECK(pulled(&copy, &here, &forks) == 1u && !forks && says(&copy, "abxyzuv=") && !copy.lost.n
		              && fzn_node_journal_stands(&copy, w, ids[8], act_of),
		      "who has the records does not go on with a stream that lost them, or let them go for that");
		CHECK(filled(&copy, 0, 0u, 4u, 2u) == 2u && says(&here, "abxyzuv=") && !here.lost.n, "and does not give them back");
	}
	/* THE LAST ONES LOST, a line is not drawn at them (sec 706): the last that is here is where. */
	CHECK(broken_alone(m, 0, 6u, 2u) && says(&here, "abxyz--"), "fixture: the last two broken");
	{
		uint8_t at[FZN_RECORD_ID_LEN], id[FZN_RECORD_ID_LEN];

		CHECK(fzn_node_journal_id_at(&here, w, FZN_NODE_JOURNAL_STREAM, 5u, id) && fzn_node_journal_head(&here, w, at)
		              && memcmp(at, id, sizeof(id)) == 0,
		      "a line is drawn at one that is lost");
	}
	/* THE POWER GONE as they were put back: noted as not done, and one of them did not last. */
	{
		static uint8_t notes[4096], aside[16384];
		char note[700], file[700];
		size_t noted = 0, kept = 0;

		(void)snprintf(note, sizeof(note), "%s/%s", core, FZN_MEND_NOTES);
		file_of(file, sizeof(file), aside_dir);
		CHECK(broken_alone(m, 0, 0u, 0u) && fzn_mend_take_back(m, &n) && (noted = bytes_of(note, notes, sizeof(notes))) != 0u
		              && (kept = bytes_of(file, aside, sizeof(aside))) != 0u && fzn_mend_put_again(m, &n, &lost) && n == 5u
		              && says(&here, "abxyzuv"),
		      "fixture: put back");
		CHECK(bytes_to(note, notes, noted) && bytes_to(file, aside, kept) && spoilt(4u, 1) && again_past() && says(&here, "abx-zuv")
		              && fzn_mend_put_again(m, &n, &lost) && says(&here, "abxyzuv") && !here.lost.n && !lost,
		      "one that was put back and did not last is not put back in its place, or is there twice");
	}
	/* NOBODY TELLS ANYTHING: as it was, so that a third that holds it all holds the same line. */
	for (gone = 0; gone < 2; gone++) {
		const uint64_t first = gone ? 6u : 4u;

		CHECK(broken_alone(m, !gone, first, 2u) && fzn_mend_take_back(m, &n) && fzn_mend_put_again(m, &n, &lost) && n == 5u
		              && lost == 2u && says(&here, gone ? "abxyz--" : "abx--uv") && here.lost.n == 2u,
		      "put back with nobody's word, the numbers that broke are used for others");
		CHECK(act(&here, 'w') && pulled(&copy, &here, &forks) == 1u && !forks && says(&copy, "abxyzuvw"),
		      "which is a fork of what a third holds");
		CHECK(filled(&copy, 0, 0u, first, 2u) == 2u && says(&here, "abxyzuvw") && !here.lost.n, "and that is not given back in its place");
	}
	/* THE NOTE'S OWN LAST RECORD BROKEN, under everything written alone. */
	CHECK(broken_alone(m, 1, 2u, 1u) && fzn_mend_take_back(m, &n) && fzn_mend_state(core) == FZN_MEND_TAKEN && says(&here, "a-")
	              && pulled(&here, &there, &forks) == 2u && !forks && fzn_mend_put_again(m, &n, &lost) && n == 5u && !lost
	              && says(&here, "a-cdxyzuv") && filled(&there, 0, 0u, 2u, 1u) == 1u && says(&here, "abcdxyzuv"),
	      "the record a stream is taken back to broke, and it is never mended");
	CHECK(broken_alone(m, 1, 2u, 2u) && fzn_mend_take_back(m, &n) && says(&here, "a-")
	              && pulled(&here, &there, &forks) == 2u && !forks && fzn_mend_put_again(m, &n, &lost) && n == 5u && lost == 1u
	              && says(&here, "a-cd?yzuv") && filled(&there, 0, 0u, 2u, 1u) == 1u && filled(&copy, 0, 0u, 3u, 1u) == 1u
	              && says(&here, "abcd?yzuvx") && !here.lost.n,
	      "with the next one broken too");
	/* A COPY PUT ASIDE BROKEN THERE, between: said to be lost, as one that broke before. */
	for (gone = 0; gone < 2; gone++) {
		CHECK(broken_alone(m, 1, 0u, 0u) && fzn_mend_take_back(m, &n) && n == 5u && spoilt_in(aside_dir, 4u, gone)
		              && spoilt_in(aside_dir, 7u, gone),
		      "fixture: two broken where they were put aside");
		CHECK((!gone || pulled(&here, &there, &forks) == 2u) && fzn_mend_put_again(m, &n, &lost) && n == 5u && lost == 2u
		              && says(&here, gone ? "abcdx?zu?" : "abx-zu-") && here.lost.n == 2u && fzn_mend_state(core) == FZN_MEND_NOTED,
		      "what broke where it was put aside is gone with not a word");
		CHECK(filled(&copy, 0, 0u, 4u, 1u) == 1u && filled(&copy, 0, 0u, 7u, 1u) == 1u && !here.lost.n
		              && says(&here, gone ? "abcdx?zu?yv" : "abxyzuv"),
		      "and is not taken back");
	}
	/* NOT PUT ASIDE WHOLE, nothing is taken back: a copy lets nothing go before it reads. */
	CHECK(broken_alone(m, 1, 0u, 0u) && (here_unread = 5u) && !fzn_mend_take_back(m, &n) && !(here_unread = 0u) && says(&here, "abxyzuv")
	              && fzn_mend_state(core) == FZN_MEND_FORKED,
	      "a stream is taken back with one of its records in neither place");
	/* AND ONE THAT BROKE SINCE THE START, not looked at yet. */
	CHECK(spoilt(5u, 0) && fzn_mend_take_back(m, &n) && n == 5u && says(&here, "ab") && fzn_mend_put_again(m, &n, &lost)
	              && lost == 1u && says(&here, "abxy-uv"),
	      "one that broke unseen keeps a stream from being taken back");
	fzn_mend_over(core);
	fzn_journal_places_free(&places);
	here.places = NULL;
}

/* NOTED WITH NO RESTORE, sec 2178: one stream, as an older build wrote over it. */
static void noted_by_itself(fzn_mend_t *m)
{
	size_t n = 0, forks = 0;
	uint32_t i;

	CHECK(broken_alone(m, 1, 4u, 1u), "fixture: the lines part after the second");
	fzn_mend_over(core);
	CHECK(fzn_mend_note_at(core, FZN_NODE_JOURNAL_STREAM, 4u) && fzn_mend_note_at(core, FZN_NODE_JOURNAL_STREAM, 3u)
	              && fzn_mend_state(core) == FZN_MEND_NOTED && fzn_mend_fork(m)
	              && fzn_mend_note_at(core, FZN_NODE_JOURNAL_STREAM, 2u) && fzn_mend_state(core) == FZN_MEND_FORKED
	              && fzn_mend_take_back(m, &n) && !fzn_mend_note_at(core, FZN_NODE_JOURNAL_STREAM, 1u) && n == 5u
	              && says(&here, "ab") && pulled(&here, &there, &forks) == 2u && fzn_mend_put_again(m, &n, &lost)
	              && says(&here, "abcdx?zuv"),
	      "a stream noted by itself is not mended from the lowest place it was noted at");
	fzn_mend_over(core);
	for (i = 1; i <= 40u; i++)
		CHECK(fzn_mend_note_at(core, 100u + i, i), "more streams than some count, and one is not noted");
	fzn_mend_over(core);
	(void)again();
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
	(void)snprintf(aside_dir, sizeof(aside_dir), "%s/%s", core, FZN_MEND_ASIDE);
	(void)snprintf(losing, sizeof(losing), "%s/lost", base);
	(void)mkdir(copy_dir, 0700);
	mending_here = &m;
	(void)mkdir(core, 0700);
	(void)mkdir(here_dir, 0700);
	(void)mkdir(there_dir, 0700);
	key(w, 0x31);
	signing_as = 0x31;
	CHECK(begun()
	              && fzn_node_journal_init(&there, there_dir, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	              && fzn_node_journal_follow(&here, w, NULL) == FZN_NODE_JOURNAL_OK
	              && fzn_node_journal_follow(&there, w, NULL) == FZN_NODE_JOURNAL_OK && act(&here, 'a')
	              && act(&here, 'b') && pulled(&there, &here, &forks) == 2u,
	      "fixture: two acts here, the backup's, and there");
	/* THE OTHER DEVICE HOLDS TWO MORE, from before this one was restored. */
	CHECK(act(&there, 'c') && act(&there, 'd'), "fixture: two there from after the backup");

	CHECK(fzn_mend_state(core) == FZN_MEND_NONE && !fzn_mend_fork(&m) && !fzn_mend_take_back(&m, &n)
	              && !fzn_mend_put_again(&m, &n, &lost),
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
	CHECK(again() && fzn_mend_state(core) == FZN_MEND_TAKING && fzn_mend_take_back(&m, &n) && n == 3u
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
	CHECK(!fzn_mend_put_again(&m, &n, &lost) && n == 1u && says(&here, "abcdx")
	              && fzn_mend_state(core) == FZN_MEND_PUTTING,
	      "a write refused was taken for the end");
	signs_left = 1000u;
	CHECK(again() && fzn_mend_put_again(&m, &n, &lost) && n == 2u && says(&here, "abcdxyz"),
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
	              && fzn_mend_take_back(&m, &n) && n == 1u && fzn_mend_put_again(&m, &n, &lost) && n == 1u
	              && says(&here, "abcdxyzep") && fzn_mend_state(core) == FZN_MEND_NOTED,
	      "put again with nobody answering, it is not noted still");
	CHECK(fzn_mend_fork(&m) && fzn_mend_take_back(&m, &n) && n == 1u && pulled(&here, &there, &forks) == 1u
	              && fzn_mend_put_again(&m, &n, &lost) && says(&here, "abcdxyzeqp"),
	      "and not mended the second time");

	/* CUT OFF WITH PART OF THE TRUE LINE LEARNT, sec 1776: the part is the other
	 * device's, and is not put aside the next time as this one's. */
	CHECK(pulled(&there, &here, &forks) == 1u, "fixture: level again");
	fzn_mend_over(core);
	CHECK(fzn_mend_note(&m) && act(&there, 'r') && act(&there, 's') && act(&here, 'u') && fzn_mend_fork(&m)
	              && fzn_mend_take_back(&m, &n) && n == 1u && given(&here, &there, 11u) && says(&here, "abcdxyzeqpr")
	              && fzn_mend_put_again(&m, &n, &lost) && n == 1u && says(&here, "abcdxyzeqpru"),
	      "fixture: one of two learnt, and gone on");
	CHECK(fzn_mend_fork(&m) && fzn_mend_take_back(&m, &n) && n == 1u && says(&here, "abcdxyzeqpr")
	              && pulled(&here, &there, &forks) == 1u && fzn_mend_put_again(&m, &n, &lost)
	              && says(&here, "abcdxyzeqprsu"),
	      "an act of the true line was written a second time");

	/* KILLED BETWEEN THE WRITING AND ITS BEING SAID: nothing twice, wherever. */
	CHECK(pulled(&there, &here, &forks) == 1u && act(&there, 't') && act(&here, '1') && act(&here, '2')
	              && act(&here, '3') && fzn_mend_fork(&m) && fzn_mend_take_back(&m, &n) && n == 4u
	              && pulled(&here, &there, &forks) == 2u,
	      "fixture: three to put again");
	signs_left = 2u;
	CHECK(!fzn_mend_put_again(&m, &n, &lost) && n == 2u && again(), "fixture: killed after the second");
	signs_left = 1000u;
	CHECK(fzn_mend_state(core) == FZN_MEND_PUTTING && !fzn_mend_fork(&m) && fzn_mend_put_again(&m, &n, &lost) && n == 1u
	              && says(&here, "abcdxyzeqprsut123"),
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
		if (!fzn_mend_put_again(&m, &n, &lost))
			break;
		laid += n;
		(void)pulled(&there, &here, &forks);
	}
	CHECK(vain == 3u && laid == 6u && says(&here, "abcdxyzeqprsut123mn") && says(&there, "abcdxyzeqprsut123mn"),
	      "a mending that teaches nothing makes a fork of its own, and the node starts again without end");
	/* A FORK NO TAKING BACK MENDS: given up after three that taught nothing. */
	fzn_mend_over(core);
	CHECK(fzn_mend_note(&m), "fixture: noted again");
	for (n = 0, vain = 0; vain < 10u && act(&here, 'v') && fzn_mend_fork(&m); vain++)
		if (!fzn_mend_take_back(&m, &n) || !fzn_mend_put_again(&m, &n, &lost))
			break;
	CHECK(vain == 3u && fzn_mend_state(core) == FZN_MEND_NONE && !there_is(FZN_MEND_NOTES),
	      "a fork that nothing mends starts the node again for ever, or was never tried");

	broken_ones(&m);
	noted_by_itself(&m);
	(void)unlink(losing);
	fzn_node_journal_close(&here);
	fzn_node_journal_close(&there);
	fzn_node_journal_close(&copy);
	for (n = 0; n < 3u; n++) {
		file_of(path, sizeof(path), n == 2u ? copy_dir : n ? there_dir : here_dir);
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
