/* Tests for persist/persist_file.c, the default POSIX backend.
 *
 * GATED, because the backend is a subsystem: a target without a filesystem
 * builds neither it nor this file. `make test` says so when it is off, for
 * the reason the Monocypher notice exists -- an absent test and a passing
 * one look identical in a green run.
 *
 * WHAT IS WORTH TESTING HERE IS NOT THE ROUND TRIP. It is the two properties
 * a consumer would have got wrong writing this themselves: that a save is
 * atomic, so a crash cannot leave a half-written trust anchor that PARSES;
 * and that a secret is never briefly world-readable. Both are invisible in a
 * working run and both are why this ships rather than being left to three
 * consumers.
 */

#define _POSIX_C_SOURCE 200809L /* nanosleep */

#include "../persist_file.h"

#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <time.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;
static int checks;

static void expect_at(int ok, int line, const char *what)
{
	checks++;
	if (!ok) {
		failures++;
		fprintf(stderr, "  FAIL persist_file_test.c:%d: %s\n", line, what);
	}
}

#define expect(ok, what) expect_at((ok) ? 1 : 0, __LINE__, (what))

/* A directory this test makes and removes. Named for the process so two
 * runs cannot collide, and removed by NAME rather than by pattern -- an
 * atexit sweep over a prefix deletes a concurrent run's scratch, which on a
 * machine running many sessions is somebody else's live state. */
static char dir[256];
static char made[8][320];
static size_t made_len;

static void note(const char *slot_name)
{
	if (made_len < 8u)
		snprintf(made[made_len++], sizeof(made[0]), "%s/%s", dir, slot_name);
}


/* THE PATHS A WORKING FILESYSTEM DOES NOT TAKE.
 *
 * Everything above runs against a directory that behaves. These are the
 * refusals -- a directory that cannot be written, a name already taken by a
 * directory, a write the kernel will not accept -- and each is produced by
 * the real kernel rather than by a stub, because a stub for `open` would
 * assert that this file handles a case the filesystem is what decides.
 *
 * Two techniques do the work and neither needs privilege. A directory at
 * mode 0500 makes `open(..., O_CREAT)` fail inside it; and RLIMIT_FSIZE set
 * to zero makes the flush fail with EFBIG while the create still succeeds,
 * which is the shape of a full disk arriving part way through a save.
 *
 * THE LIMIT IS RESTORED IMMEDIATELY and the restore is asserted. Left in
 * place it would fail every later write in this process, including gcov's
 * own .gcda at exit -- so a case that forgot to restore it would corrupt the
 * measurement that justified writing it.
 */
static void test_the_filesystem_refusing(const char *scratch)
{
	fzn_persist_file_t store;
	const fzn_persist_ops_t *ops;
	uint8_t bytes[8], out[FZN_PERSIST_MAX];
	size_t len = 0;
	char deep[600];
	char ro[320], target[320], blocker[400];
	size_t i;

	memset(bytes, 0x5a, sizeof(bytes));

	ops = fzn_persist_file_init(&store, scratch);
	expect(ops != NULL, "the backend refused the scratch directory");
	if (!ops)
		return;

	/* ---- the operands each entry point guards, past the first. */
	expect(!ops->load(NULL, FZN_PERSIST_TRUST, NULL, out, sizeof(out), &len),
	       "load accepted a null store");
	expect(!ops->load(ops->ctx, FZN_PERSIST_TRUST, NULL, NULL, sizeof(out), &len),
	       "load accepted a null out");
	expect(!ops->load(ops->ctx, FZN_PERSIST_TRUST, NULL, out, sizeof(out), NULL),
	       "load accepted a null length");
	expect(!ops->save(NULL, FZN_PERSIST_TRUST, NULL, bytes, sizeof(bytes)),
	       "save accepted a null store");
	expect(!ops->save(ops->ctx, FZN_PERSIST_TRUST, NULL, NULL, sizeof(bytes)),
	       "save accepted null bytes");
	/* A ZERO-LENGTH SAVE IS REFUSED, not written. An empty file reads back
	 * as absent, so accepting one would let a host quietly re-anchor. */
	expect(!ops->save(ops->ctx, FZN_PERSIST_TRUST, NULL, bytes, 0u),
	       "save accepted a zero length, which would write a file that reads as absent");

	/* ---- a store whose directory is gone. `_init` refuses a null and a
	 * path too long, so neither reaches `path_for` through the front door;
	 * a struct filled by hand is what a caller has who memcpy'd one. */
	{
		fzn_persist_file_t hollow = store;

		hollow.dir = NULL;
		hollow.ops.ctx = &hollow;
		expect(!hollow.ops.load(hollow.ops.ctx, FZN_PERSIST_TRUST, NULL, out,
		                        sizeof(out), &len),
		       "load accepted a store with no directory");
		expect(!hollow.ops.save(hollow.ops.ctx, FZN_PERSIST_TRUST, NULL, bytes,
		                        sizeof(bytes)),
		       "save accepted a store with no directory");
	}

	/* ---- a directory too deep for the bounded path buffer. Refused at
	 * init, which is the promise: a caller learns at start-up rather than
	 * on the day it first pins a peer. */
	for (i = 0; i < sizeof(deep) - 1u; i++)
		deep[i] = 'd';
	deep[sizeof(deep) - 1u] = '\0';
	expect(fzn_persist_file_init(&store, deep) == NULL,
	       "a directory too long for the path buffer was accepted at init");
	/* And through the ops, where the same refusal has to hold rather than
	 * truncating -- a truncated path names a different file. */
	{
		fzn_persist_file_t hollow;

		/* ZEROED FIRST, AND IT CRASHED THE SUITE ABOUT HALF THE TIME
		 * WITHOUT THIS.
		 *
		 * This store is built by hand precisely because `init` refuses
		 * it, so nothing sets the fields `init` would -- and `log` is
		 * one of them. `file_load` takes the path-too-long branch here
		 * and LOGS, through `store->log`, which held whatever was on
		 * the stack. The pointer gdb reported was 0x6464646464646464 --
		 * "dddddddd" -- which is `deep` above, filled with 'd' a few
		 * lines earlier. Measured at 21 crashes in 40 runs, and it
		 * varies with the stack, which is why `make test` passed
		 * anyway and why three runs by hand looked clean.
		 *
		 * The general shape: a struct partially assigned rather than
		 * zeroed is a struct whose remaining fields are live garbage,
		 * and a field the callee only reads on an ERROR path is one no
		 * passing test ever touches. */
		memset(&hollow, 0, sizeof(hollow));
		hollow.dir = deep;
		hollow.ops.load = ops->load;
		hollow.ops.save = ops->save;
		hollow.ops.ctx = &hollow;
		expect(!hollow.ops.load(hollow.ops.ctx, FZN_PERSIST_TRUST, NULL, out,
		                        sizeof(out), &len),
		       "load built a truncated path from an over-long directory");
		expect(!hollow.ops.save(hollow.ops.ctx, FZN_PERSIST_TRUST, NULL, bytes,
		                        sizeof(bytes)),
		       "save built a truncated path from an over-long directory");
	}

	ops = fzn_persist_file_init(&store, scratch);
	if (!ops)
		return;

	/* ---- a directory that cannot be written into. */
	snprintf(ro, sizeof(ro), "%s/ro", scratch);
	if (mkdir(ro, 0500) == 0) {
		fzn_persist_file_t rostore;
		const fzn_persist_ops_t *roops = fzn_persist_file_init(&rostore, ro);

		if (roops) {
			expect(!roops->save(roops->ctx, FZN_PERSIST_TRUST, NULL, bytes,
			                    sizeof(bytes)),
			       "save reported success into a directory it cannot create in");
			/* AND LEFT NOTHING BEHIND. A refused save that has
			 * dropped a temporary is a leak the next run inherits. */
			expect(access(ro, W_OK) != 0, "the read-only directory became writable");
		}
		(void)rmdir(ro);
	}

	/* ---- the target name already taken by a directory, so the rename at
	 * the end fails after everything before it succeeded. This is the one
	 * case that exercises the unwind AFTER the bytes are safely on disk. */
	/* The name is the slot's own digit -- `name_for` writes
	 * '0' + slot % 10 -- so the blocker has to be built from the slot
	 * rather than from a literal. Blocking the wrong name lets the save
	 * succeed, and the case then passes for having tested nothing. */
	snprintf(target, sizeof(target), "%s/%u-h", scratch, (unsigned)FZN_PERSIST_PEER % 10u);
	if (mkdir(target, 0700) == 0) {
		expect(!ops->save(ops->ctx, FZN_PERSIST_PEER, NULL, bytes, sizeof(bytes)),
		       "save reported success when the rename could not replace a directory");
		snprintf(blocker, sizeof(blocker), "%s/%u-h.tmp", scratch,
		         (unsigned)FZN_PERSIST_PEER % 10u);
		expect(access(blocker, F_OK) != 0,
		       "a failed rename left its temporary behind, which the next run inherits");
		(void)unlink(blocker);
		(void)rmdir(target);
	}

	/* ---- a write the kernel refuses part way through. */
	{
		struct rlimit old, zero;

		if (getrlimit(RLIMIT_FSIZE, &old) == 0) {
			void (*prev)(int) = signal(SIGXFSZ, SIG_IGN);

			zero.rlim_cur = 0;
			zero.rlim_max = old.rlim_max;
			if (setrlimit(RLIMIT_FSIZE, &zero) == 0) {
				expect(!ops->save(ops->ctx, FZN_PERSIST_OWN_PREKEY, NULL, bytes,
				                  sizeof(bytes)),
				       "save reported success for a write the kernel refused");
				expect(setrlimit(RLIMIT_FSIZE, &old) == 0,
				       "the file-size limit could not be restored, so every "
				       "later write in this process is unreliable");
			}
			(void)signal(SIGXFSZ, prev);
			/* The restore is proved by writing, not by the return
			 * code above: a limit still at zero fails here. */
			expect(ops->save(ops->ctx, FZN_PERSIST_OWN_PREKEY, NULL, bytes, sizeof(bytes)),
			       "a save after the limit was restored still failed");
			snprintf(blocker, sizeof(blocker), "%s/%u-h", scratch,
			         (unsigned)FZN_PERSIST_OWN_PREKEY % 10u);
			(void)unlink(blocker);
			snprintf(blocker, sizeof(blocker), "%s/%u-h.tmp", scratch,
			         (unsigned)FZN_PERSIST_OWN_PREKEY % 10u);
			(void)unlink(blocker);
		}
	}

	/* ---- NO DESCRIPTOR LEFT, sec 2263: a row there is read, and one written, twice over. */
	{
		struct rlimit old, few;
		int taken[256], n_taken = 0, fd;
		uint8_t more[sizeof(bytes)];

		memset(more, 0x6b, sizeof(more));
		expect(ops->save(ops->ctx, FZN_PERSIST_OWN_PREKEY, NULL, bytes, sizeof(bytes)), "fixture: a row");
		if (getrlimit(RLIMIT_NOFILE, &old) == 0) {
			few = old;
			few.rlim_cur = 128u;
			expect(setrlimit(RLIMIT_NOFILE, &few) == 0, "fixture: few descriptors");
			while (n_taken < 256 && (fd = open("/dev/null", O_RDONLY)) >= 0)
				taken[n_taken++] = fd;
			expect(n_taken > 0 && n_taken < 256, "fixture: none left");
			for (i = 0; i < 2u; i++) {
				expect(ops->load(ops->ctx, FZN_PERSIST_OWN_PREKEY, NULL, out, sizeof(out), &len)
				               && len == sizeof(bytes) && !memcmp(out, i ? more : bytes, len),
				       "with no descriptor left a row that is there was not read");
				expect(ops->save(ops->ctx, FZN_PERSIST_OWN_PREKEY, NULL, more, sizeof(more)),
				       "with no descriptor left a row was not written");
				expect(open("/dev/null", O_RDONLY) < 0, "the store gave away the one it keeps back");
			}
			while (n_taken)
				(void)close(taken[--n_taken]);
			expect(setrlimit(RLIMIT_NOFILE, &old) == 0, "the limit could not be restored");
		}
		expect(ops->remove(ops->ctx, FZN_PERSIST_OWN_PREKEY, NULL), "fixture: the row gone");
	}

	/* ---- A DIRECTORY THAT FITS THE PATH AND NOT THE TEMPORARY. The
	 * window is four characters wide: `path_for` is called twice, once
	 * bare and once with ".tmp", and a directory long enough for the
	 * first and not the second must be refused BEFORE anything is
	 * created. Otherwise a save writes a file it can never rename into
	 * place. `_init` refuses this at start-up -- it probes with ".tmp"
	 * for exactly this reason -- so reaching it needs a struct filled by
	 * hand, which is what a caller has who memcpy'd one. */
	{
		static char window[520];
		fzn_persist_file_t hollow;
		size_t n;

		/* dir + '/' + "0-h" + '\0' must fit 512, and the same with
		 * ".tmp" must not: 504 through 507 inclusive. */
		for (n = 0; n < 505u; n++)
			window[n] = 'w';
		window[505] = '\0';

		memset(&hollow, 0, sizeof(hollow));
		hollow.dir = window;
		hollow.ops.load = ops->load;
		hollow.ops.save = ops->save;
		hollow.ops.ctx = &hollow;
		expect(hollow.ops.load(hollow.ops.ctx, FZN_PERSIST_TRUST, NULL, out,
		                       sizeof(out), &len) == 0,
		       "load accepted a directory at the edge of the path buffer");
		expect(!hollow.ops.save(hollow.ops.ctx, FZN_PERSIST_TRUST, NULL, bytes,
		                        sizeof(bytes)),
		       "save accepted a directory whose path fits but whose temporary "
		       "does not, which would write a file it can never rename");
	}

	/* ---- A WRITE TOO BIG TO BUFFER, so the failure lands in `fwrite`
	 * itself rather than in the flush after it. FZN_PERSIST_MAX is 96
	 * bytes and stdio buffers 8192, so every save this library makes is
	 * buffered and `fwrite` cannot fail -- but the seam takes a length
	 * from its caller and this function is written to handle one. */
	{
		struct rlimit old, zero;
		static uint8_t big[16384];

		memset(big, 0x3c, sizeof(big));
		if (getrlimit(RLIMIT_FSIZE, &old) == 0) {
			void (*prev)(int) = signal(SIGXFSZ, SIG_IGN);

			zero.rlim_cur = 0;
			zero.rlim_max = old.rlim_max;
			if (setrlimit(RLIMIT_FSIZE, &zero) == 0) {
				expect(!ops->save(ops->ctx, FZN_PERSIST_SEND_CHAIN, NULL, big,
				                  sizeof(big)),
				       "save reported success for a write that could not be "
				       "buffered and that the kernel refused");
				expect(setrlimit(RLIMIT_FSIZE, &old) == 0,
				       "the file-size limit could not be restored");
			}
			(void)signal(SIGXFSZ, prev);
			expect(ops->save(ops->ctx, FZN_PERSIST_SEND_CHAIN, NULL, bytes,
			                 sizeof(bytes)),
			       "a save after the limit was restored still failed");
			snprintf(blocker, sizeof(blocker), "%s/%u-h", scratch,
			         (unsigned)FZN_PERSIST_SEND_CHAIN % 10u);
			(void)unlink(blocker);
			snprintf(blocker, sizeof(blocker), "%s/%u-h.tmp", scratch,
			         (unsigned)FZN_PERSIST_SEND_CHAIN % 10u);
			(void)unlink(blocker);
		}
	}
}

#ifdef FZN_FLOG_ON
#include "flog.h"

/* Borrowed strings, so anything kept is copied. */
static struct {
	int calls;
	flog_msg_type_t type;
	char subsystem[64];
	char text[512];
} diag_seen;

static int diag_capture(flog_t *p, const flog_msg_t *m)
{
	(void)p;
	diag_seen.calls++;
	diag_seen.type = m->type;
	diag_seen.subsystem[0] = '\0';
	diag_seen.text[0] = '\0';
	if (m->subsystem)
		snprintf(diag_seen.subsystem, sizeof(diag_seen.subsystem), "%s", m->subsystem);
	if (m->text)
		snprintf(diag_seen.text, sizeof(diag_seen.text), "%s", m->text);
	return 0;
}

/*
 * WHAT THIS SEAM SAYS THAT AN `int` CANNOT. sec 220.
 *
 * `load` and `save` return 0 or 1, so sixteen distinct failures share one
 * value and `errno` is discarded at the boundary. THE PAIR THAT MATTERS MOST
 * IS NOT AN ERROR IN ONE DIRECTION: a slot with no file yet is a host's first
 * run, and a slot holding a file too large for the caller's buffer is a file
 * in this directory, under this naming, that this library did not write. The
 * cases below hold the return value FIXED at 0 and require the LINES to
 * differ, because that is the whole claim.
 */
static void test_the_backend_says_which_failure_it_was(const char *scratch)
{
	fzn_persist_file_t store;
	const fzn_persist_ops_t *ops;
	uint8_t out[FZN_PERSIST_MAX], bytes[8];
	size_t len = 0;
	char path[400], ro[320];
	flog_t diag;
	FILE *f;

	init_flog_t(&diag);
	diag.name = NULL;
	diag.accepted_msg_type = FLOG_ACCEPT_ALL;
	diag.output_func = diag_capture;
	memset(bytes, 0x33, sizeof(bytes));

	/* QUIET UNTIL ASKED, planted before the init that clears it. */
	fzn_persist_file_set_log(&store, &diag);
	ops = fzn_persist_file_init(&store, scratch);
	expect(ops != NULL, "the backend refused the scratch directory");
	if (!ops)
		return;
	memset(&diag_seen, 0, sizeof(diag_seen));
	expect(!ops->load(ops->ctx, FZN_PERSIST_RECV_CHAIN, NULL, out, sizeof(out), &len),
	       "a slot nothing has written answered a load");
	expect(diag_seen.calls == 0, "a store nobody gave a diagnostic sink to emitted");

	fzn_persist_file_set_log(&store, &diag);

	/* ---- ABSENT, which is a host's first run and not a fault. */
	memset(&diag_seen, 0, sizeof(diag_seen));
	expect(!ops->load(ops->ctx, FZN_PERSIST_RECV_CHAIN, NULL, out, sizeof(out), &len),
	       "a slot nothing has written answered a load");
	expect(diag_seen.calls == 1, "an absent slot said nothing at all");
	expect(diag_seen.type == FLOG_INFO,
	       "a slot nothing has written yet was reported as a problem, which would alarm "
	       "on every first run");
	expect(strcmp(diag_seen.subsystem, "persist/file") == 0,
	       "the event did not name its subsystem");
	expect(strstr(diag_seen.text, "nothing stored") != NULL,
	       "the line does not say the slot is empty rather than unreadable");

	/* ---- A FILE THIS LIBRARY DID NOT WRITE, at the same slot, returning
	 * the same 0. `name_for` writes '0' + slot % 10 and 'h' for a null
	 * subject, so the name has to be built from the slot rather than from
	 * a literal -- blocking the wrong name lets the load succeed and the
	 * case then passes for having tested nothing. */
	snprintf(path, sizeof(path), "%s/%u-h", scratch,
	         (unsigned)FZN_PERSIST_RECV_CHAIN % 10u);
	f = fopen(path, "wb");
	if (f) {
		size_t i;

		for (i = 0; i < FZN_PERSIST_MAX + 16u; i++)
			(void)fputc(0x41, f);
		expect(fclose(f) == 0, "the oversized fixture could not be written");

		memset(&diag_seen, 0, sizeof(diag_seen));
		expect(!ops->load(ops->ctx, FZN_PERSIST_RECV_CHAIN, NULL, out, sizeof(out),
		                  &len),
		       "a file larger than the buffer was accepted");
		expect(diag_seen.calls == 1, "a foreign file at one of our names said nothing");
		expect(diag_seen.type == FLOG_WARN,
		       "a file this library did not write was reported at the same severity as "
		       "an empty slot, which is the pair this seam exists to separate");
		expect(strstr(diag_seen.text, "not one this library wrote") != NULL,
		       "the line does not say WHOSE file it is, which is the whole difference "
		       "from the absent case above");
		(void)unlink(path);
	}

	/* ---- A SAVE THE FILESYSTEM REFUSES, which names the step. A 0500
	 * directory makes the create fail while everything before it succeeds,
	 * and it needs no privilege. */
	snprintf(ro, sizeof(ro), "%s/rodiag", scratch);
	if (mkdir(ro, 0500) == 0) {
		fzn_persist_file_t rostore;
		const fzn_persist_ops_t *roops;

		roops = fzn_persist_file_init(&rostore, ro);
		if (roops) {
			fzn_persist_file_set_log(&rostore, &diag);
			memset(&diag_seen, 0, sizeof(diag_seen));
			expect(!roops->save(roops->ctx, FZN_PERSIST_TRUST, NULL, bytes,
			                    sizeof(bytes)),
			       "save reported success into a directory it cannot create in");
			expect(diag_seen.calls == 1, "a refused save said nothing");
			expect(diag_seen.type == FLOG_ERR,
			       "a trust anchor that was not persisted was reported below error");
			/* THE VERB, not merely that something failed. The four
			 * steps of a save fail for reasons a person acts on
			 * differently, and the return value names none of
			 * them. */
			expect(strstr(diag_seen.text, "create at mode 0600") != NULL,
			       "the line does not name WHICH step of the save failed");
		}
		(void)rmdir(ro);
	}
}
#endif

/* A SLOT WALKED PAST ANY ROOM A LIST IS GIVEN, sec 704: 5000 subjects,
 * more than FZN_PERSIST_EACH_FALLBACK, walked whole by the backend's own
 * `each`, a walker stopping where it says, and the fallback through `list`
 * refusing rather than walking short -- and walking a slot that fits,
 * though not from inside another of its walks, which share its room. */
#define WALKED 5000u
struct walked {
	size_t n, stop_at, nested;
	unsigned sum;
	const fzn_persist_ops_t *inner;
};

static int walk_one(void *arg, const uint8_t subject[FZN_PUBKEY_LEN])
{
	struct walked *w = arg;

	w->n++;
	w->sum += (unsigned)subject[0] | ((unsigned)subject[1] << 8);
	if (w->inner && w->n == 1u)
		w->nested = (size_t)fzn_persist_each(w->inner, FZN_PERSIST_CONTACT, walk_one, w);
	return !w->stop_at || w->n < w->stop_at;
}

static void walk_key(uint8_t subject[FZN_PUBKEY_LEN], size_t i)
{
	memset(subject, 0x5a, FZN_PUBKEY_LEN);
	subject[0] = (uint8_t)i;
	subject[1] = (uint8_t)(i >> 8);
}

static void test_a_slot_walked_past_any_list(void)
{
	static char where[320];
	static uint8_t room[WALKED * FZN_PUBKEY_LEN];
	fzn_persist_file_t store;
	fzn_persist_ops_t fallback;
	const fzn_persist_ops_t *ops;
	struct walked w;
	uint8_t subject[FZN_PUBKEY_LEN], byte = 1u;
	unsigned want = 0;
	size_t i, saved = 0, few = 0, count = 0;

	snprintf(where, sizeof(where), "%s/walk", dir);
	if (mkdir(where, 0700) != 0) {
		expect(0, "fixture: the walk's directory");
		return;
	}
	ops = fzn_persist_file_init(&store, where);
	expect(ops != NULL && ops->each != NULL, "the file backend has no walk");
	if (!ops)
		goto gone;
	for (i = 0; i < WALKED; i++) {
		walk_key(subject, i);
		saved += (size_t)ops->save(ops->ctx, FZN_PERSIST_PEER, subject, &byte, 1u);
		want += (unsigned)subject[0] | ((unsigned)subject[1] << 8);
	}
	for (i = 0; i < 100u; i++) {
		walk_key(subject, i);
		few += (size_t)ops->save(ops->ctx, FZN_PERSIST_CONTACT, subject, &byte, 1u);
	}
	expect(saved == WALKED && few == 100u, "fixture: the subjects saved");
	expect(!ops->list(ops->ctx, FZN_PERSIST_PEER, room, FZN_PERSIST_EACH_FALLBACK, &count),
	       "a list given less room than the slot holds did not refuse");
	memset(&w, 0, sizeof(w));
	expect(fzn_persist_each(ops, FZN_PERSIST_PEER, walk_one, &w) == 1 && w.n == WALKED
	               && w.sum == want,
	       "the walk did not hand over every subject once");
	memset(&w, 0, sizeof(w));
	w.stop_at = 10u;
	expect(fzn_persist_each(ops, FZN_PERSIST_PEER, walk_one, &w) == 1 && w.n == 10u,
	       "a walker that stopped was walked on");
	fallback = *ops;
	fallback.each = NULL;
	memset(&w, 0, sizeof(w));
	expect(fzn_persist_each(&fallback, FZN_PERSIST_PEER, walk_one, &w) == 0 && w.n == 0u,
	       "the fallback walked a slot past its room, or walked it short");
	memset(&w, 0, sizeof(w));
	w.inner = &fallback;
	w.nested = 9u;
	expect(fzn_persist_each(&fallback, FZN_PERSIST_CONTACT, walk_one, &w) == 1 && w.n == 100u
	               && w.nested == 0u,
	       "the fallback did not walk a slot that fits, or walked again inside itself");
	for (i = 0; i < WALKED; i++) {
		walk_key(subject, i);
		(void)ops->remove(ops->ctx, FZN_PERSIST_PEER, subject);
		if (i < 100u)
			(void)ops->remove(ops->ctx, FZN_PERSIST_CONTACT, subject);
	}
gone:
	expect(rmdir(where) == 0, "the walk's directory would not go: a file it did not name");
}

/* A WALKER THAT REMOVES WHAT IT IS HANDED, as a sweep does. */
static int walk_and_remove(void *arg, const uint8_t subject[FZN_PUBKEY_LEN])
{
	const fzn_persist_ops_t *ops = arg;

	return ops->remove(ops->ctx, FZN_PERSIST_PEER, subject);
}

/* HOW MANY `ops` WALKS IN `slot`, and that the sum of their first bytes is right. */
static size_t walked_in(const fzn_persist_ops_t *ops, fzn_persist_slot_t slot)
{
	struct walked w;

	memset(&w, 0, sizeof(w));
	expect(fzn_persist_each(ops, slot, walk_one, &w) == 1, "a walk refused");
	return w.n;
}

/* A ROW PUT IN `where` BY HAND, as another process would; its name left in `path`. */
static void row_beside(const char *where, size_t key, char *path, size_t cap)
{
	uint8_t subject[FZN_PUBKEY_LEN];
	size_t i;
	FILE *f;

	walk_key(subject, key);
	snprintf(path, cap, "%s/%u-", where, (unsigned)FZN_PERSIST_PEER);
	for (i = 0; i < FZN_PUBKEY_LEN; i++)
		snprintf(path + strlen(path), 3u, "%02x", subject[i]);
	f = fopen(path, "wb");
	expect(f != NULL, "fixture: a row written beside it");
	if (f) {
		(void)fputc(1, f);
		(void)fclose(f);
	}
}

/* sec 971: a slot's stamp moves with the store's own saves and removes of it, stands
 * otherwise, and cannot be said while the directory moved some other way. */
static void test_a_slot_stamped(void)
{
	static char where[320], path[448];
	fzn_persist_file_t store;
	const fzn_persist_ops_t *ops;
	uint8_t subject[FZN_PUBKEY_LEN], byte = 1u;
	struct timespec tick = { 0, 30000000 };
	uint64_t peer, contact, again;

	snprintf(where, sizeof(where), "%s/stamped", dir);
	if (mkdir(where, 0700) != 0 || !(ops = fzn_persist_file_init(&store, where))) {
		expect(0, "fixture: the stamped directory");
		return;
	}
	walk_key(subject, 1u);
	expect(ops->save(ops->ctx, FZN_PERSIST_PEER, subject, &byte, 1u) == 1, "save refused");
	expect(ops->stamp && ops->stamp(ops->ctx, FZN_PERSIST_PEER) == 0u,
	       "a store with no index said a stamp");
	fzn_persist_file_index_on(&store);
	expect(ops->stamp(ops->ctx, FZN_PERSIST_PEER) == 0u, "an index never read said a stamp");
	expect(walked_in(ops, FZN_PERSIST_PEER) == 1u, "fixture: the index read");
	peer = ops->stamp(ops->ctx, FZN_PERSIST_PEER);
	contact = ops->stamp(ops->ctx, FZN_PERSIST_CONTACT);
	expect(peer && contact && ops->stamp(ops->ctx, FZN_PERSIST_PEER) == peer,
	       "a read index said no stamp, or one that moved by itself");
	walk_key(subject, 2u);
	expect(ops->save(ops->ctx, FZN_PERSIST_PEER, subject, &byte, 1u) == 1, "save refused");
	again = ops->stamp(ops->ctx, FZN_PERSIST_PEER);
	expect(again && again != peer && ops->stamp(ops->ctx, FZN_PERSIST_CONTACT) == contact,
	       "a save did not move its slot's stamp, or moved another's");
	expect(ops->remove(ops->ctx, FZN_PERSIST_PEER, subject) == 1, "remove refused");
	expect(ops->stamp(ops->ctx, FZN_PERSIST_PEER) != again, "a remove did not move the stamp");
	again = ops->stamp(ops->ctx, FZN_PERSIST_PEER);
	/* A ROW BESIDE IT: no stamp until it reads again, and then another. */
	(void)nanosleep(&tick, NULL);
	row_beside(where, 9u, path, sizeof(path));
	expect(ops->stamp(ops->ctx, FZN_PERSIST_PEER) == 0u, "a row beside it left a stamp standing");
	expect(walked_in(ops, FZN_PERSIST_PEER) == 2u, "fixture: read again");
	expect(ops->stamp(ops->ctx, FZN_PERSIST_PEER) != 0u
	               && ops->stamp(ops->ctx, FZN_PERSIST_PEER) != again,
	       "read again, the stamp did not move");
	fzn_persist_file_index_off(&store);
	walk_key(subject, 1u);
	expect(ops->remove(ops->ctx, FZN_PERSIST_PEER, subject) == 1 && unlink(path) == 0
	               && rmdir(where) == 0,
	       "fixture: the stamped directory emptied");
}

/* sec 936: what the directory holds, kept in memory, says what the directory says. */
/* WHAT IT DID IS COUNTED, sec 2260: rows read and written, and the time the writing took. */
static void test_what_it_did(void)
{
	static fzn_persist_file_t f;
	const fzn_persist_ops_t *ops = fzn_persist_file_init(&f, dir);
	uint8_t subject[FZN_PUBKEY_LEN], got[8];
	size_t len = 0;

	memset(subject, 0x6e, sizeof(subject));
	expect(ops && f.rows_read == 0u && f.rows_written == 0u && f.writing_us == 0u, "a store just opened has done something");
	if (!ops)
		return;
	expect(!ops->load(ops->ctx, FZN_PERSIST_BUCKET, subject, got, sizeof(got), &len) && f.rows_read == 0u,
	       "a row that is not there was counted as read");
	expect(ops->save(ops->ctx, FZN_PERSIST_BUCKET, subject, (const uint8_t *)"abc", 3u) && f.rows_written == 1u && f.writing_us > 0u,
	       "a row written was not counted, or took no time");
	expect(ops->load(ops->ctx, FZN_PERSIST_BUCKET, subject, got, sizeof(got), &len) && len == 3u && f.rows_read == 1u,
	       "a row read was not counted once");
	expect(ops->remove(ops->ctx, FZN_PERSIST_BUCKET, subject), "the row would not go");
}

static void test_the_directory_held(void)
{
	static char where[320], path[448];
	static uint8_t room[64 * FZN_PUBKEY_LEN];
	fzn_persist_file_t store;
	const fzn_persist_ops_t *ops;
	uint8_t subject[FZN_PUBKEY_LEN], byte = 1u;
	struct timespec tick = { 0, 30000000 };
	size_t i, count = 0;
	struct timespec times[2];
	struct stat st;

	snprintf(where, sizeof(where), "%s/held", dir);
	if (mkdir(where, 0700) != 0 || !(ops = fzn_persist_file_init(&store, where))) {
		expect(0, "fixture: the held directory");
		return;
	}
	/* A ROW BEFORE IT WAS ASKED FOR, read at the first walk. */
	walk_key(subject, 0u);
	expect(ops->save(ops->ctx, FZN_PERSIST_PEER, subject, &byte, 1u) == 1, "save refused");
	expect(ops->save(ops->ctx, FZN_PERSIST_TRUST, NULL, &byte, 1u) == 1, "save refused");
	fzn_persist_file_index_on(&store);
	expect(store.index != NULL, "no index");
	expect(walked_in(ops, FZN_PERSIST_PEER) == 1u, "a row saved before was not read");
	expect(walked_in(ops, FZN_PERSIST_CONTACT) == 0u, "another slot's row was walked");

	/* SAVED AND REMOVED THROUGH IT, in any order, and said back in the list. */
	for (i = 20u; i-- > 1u;) {
		walk_key(subject, i);
		expect(ops->save(ops->ctx, FZN_PERSIST_PEER, subject, &byte, 1u) == 1, "save refused");
	}
	expect(walked_in(ops, FZN_PERSIST_PEER) == 20u, "a saved row was not walked");
	/* SAVED AGAIN IS ONE ROW, changed or not. */
	walk_key(subject, 3u);
	byte = 2u;
	expect(ops->save(ops->ctx, FZN_PERSIST_PEER, subject, &byte, 1u) == 1, "save refused");
	byte = 1u;
	expect(walked_in(ops, FZN_PERSIST_PEER) == 20u, "a row saved again counted twice");
	expect(ops->remove(ops->ctx, FZN_PERSIST_PEER, subject) == 1, "remove refused");
	expect(walked_in(ops, FZN_PERSIST_PEER) == 19u, "a removed row was walked");
	expect(ops->remove(ops->ctx, FZN_PERSIST_PEER, subject) == 1, "a second remove refused");
	expect(walked_in(ops, FZN_PERSIST_PEER) == 19u, "removing nothing moved the rows");
	expect(ops->list(ops->ctx, FZN_PERSIST_PEER, room, 64u, &count) == 1 && count == 19u,
	       "a list did not agree with the walk");
	expect(!ops->list(ops->ctx, FZN_PERSIST_PEER, room, 18u, &count),
	       "a list with too little room did not refuse");

	/* REMOVED IN A ROW, one of them saved again, one put in, and the list after each,
	 * sec 2170: rows removed wait to be taken out, and nobody sees that. */
	for (i = 5u; i < 9u; i++) {
		walk_key(subject, i);
		expect(ops->remove(ops->ctx, FZN_PERSIST_PEER, subject) == 1, "remove refused");
	}
	walk_key(subject, 6u);
	expect(ops->save(ops->ctx, FZN_PERSIST_PEER, subject, &byte, 1u) == 1, "save refused");
	expect(walked_in(ops, FZN_PERSIST_PEER) == 16u, "a row removed and saved again was not walked, or one removed was");
	walk_key(subject, 7u);
	expect(ops->remove(ops->ctx, FZN_PERSIST_PEER, subject) == 1, "a row removed twice refused");
	for (i = 10u; i < 13u; i++) {
		walk_key(subject, i);
		expect(ops->remove(ops->ctx, FZN_PERSIST_PEER, subject) == 1, "remove refused");
	}
	for (i = 5u; i < 9u; i++) {
		walk_key(subject, i);
		expect(ops->save(ops->ctx, FZN_PERSIST_PEER, subject, &byte, 1u) == 1, "save refused");
	}
	expect(ops->list(ops->ctx, FZN_PERSIST_PEER, room, 64u, &count) == 1 && count == 16u, "a row put in after some were removed");
	for (i = 1u; i < count; i++)
		expect(memcmp(room + (i - 1u) * FZN_PUBKEY_LEN, room + i * FZN_PUBKEY_LEN, FZN_PUBKEY_LEN) < 0,
		       "the rows are out of order, or one is there twice");
	for (i = 10u; i < 13u; i++) {
		walk_key(subject, i);
		expect(ops->save(ops->ctx, FZN_PERSIST_PEER, subject, &byte, 1u) == 1, "save refused");
	}
	expect(walked_in(ops, FZN_PERSIST_PEER) == 19u, "fixture: as before");

	/* THE DIRECTORY CHANGED BEHIND IT: read again. */
	(void)nanosleep(&tick, NULL);
	row_beside(where, 40u, path, sizeof(path));
	expect(walked_in(ops, FZN_PERSIST_PEER) == 20u, "a row written beside it was not seen");
	(void)nanosleep(&tick, NULL);
	expect(unlink(path) == 0, "fixture: a row removed beside it");
	expect(walked_in(ops, FZN_PERSIST_PEER) == 19u, "a row removed beside it was still walked");

	/* ITS OWN SAVE IS NOT THE DIRECTORY MOVING: nothing is read after one. Read again,
	 * every walk would be right and as slow as before, so what shows it is a row no
	 * read has been told of, the directory's time put back. */
	(void)nanosleep(&tick, NULL);
	walk_key(subject, 41u);
	expect(ops->save(ops->ctx, FZN_PERSIST_PEER, subject, &byte, 1u) == 1, "save refused");
	expect(stat(where, &st) == 0, "fixture: the directory's time");
	row_beside(where, 42u, path, sizeof(path));
	times[0] = st.st_atim;
	times[1] = st.st_mtim;
	expect(utimensat(AT_FDCWD, where, times, 0) == 0, "fixture: the time put back");
	expect(walked_in(ops, FZN_PERSIST_PEER) == 20u, "a save of its own read the directory again");

	/* AND SOMEBODY ELSE'S ROW BEFORE A SAVE IS NOT TAKEN FOR THAT SAVE. */
	(void)nanosleep(&tick, NULL);
	expect(unlink(path) == 0, "fixture: a row removed beside it");
	row_beside(where, 43u, path, sizeof(path));
	(void)nanosleep(&tick, NULL);
	walk_key(subject, 44u);
	expect(ops->save(ops->ctx, FZN_PERSIST_PEER, subject, &byte, 1u) == 1, "save refused");
	expect(walked_in(ops, FZN_PERSIST_PEER) == 22u, "a row beside a save was lost to it");
	for (i = 41u; i <= 44u; i++) {
		walk_key(subject, i);
		expect(ops->remove(ops->ctx, FZN_PERSIST_PEER, subject) == 1, "remove refused");
	}
	expect(walked_in(ops, FZN_PERSIST_PEER) == 19u, "what was added stayed");

	/* A WALKER MAY CHANGE WHAT IT WALKS. */
	expect(fzn_persist_each(ops, FZN_PERSIST_PEER, walk_and_remove, (void *)ops) == 1,
	       "a walk that removes refused");
	expect(walked_in(ops, FZN_PERSIST_PEER) == 0u, "a walk that removed left rows");

	/* OFF, it says what the directory says. */
	walk_key(subject, 1u);
	expect(ops->save(ops->ctx, FZN_PERSIST_PEER, subject, &byte, 1u) == 1, "save refused");
	fzn_persist_file_index_off(&store);
	expect(store.index == NULL && walked_in(ops, FZN_PERSIST_PEER) == 1u, "off did not go back");
	(void)ops->remove(ops->ctx, FZN_PERSIST_PEER, subject);
	(void)ops->remove(ops->ctx, FZN_PERSIST_TRUST, NULL);
	expect(rmdir(where) == 0, "the held directory would not go: a file it did not name");
}

int main(void)
{
	fzn_persist_file_t store;
	const fzn_persist_ops_t *ops;
	uint8_t in[16], out[FZN_PERSIST_MAX];
	uint8_t subject[32];
	size_t len = 0;
	struct stat st;
	size_t i;
	int left = 0;

	/* THE SCRATCH LIVES IN /tmp, NOT IN THE REPOSITORY.
	 *
	 * It was `persist-test-%ld`, a relative path -- so the SOURCE TREE. A
	 * run that finishes removes it; one that crashes or is interrupted
	 * does not, and the tree is then carrying untracked directories that
	 * look like somebody's work in progress. `CLAUDE.md` warns that a
	 * blanket `git add` sweeps exactly those in, and sec 371 left 73 of
	 * them in the root while a crash was being reproduced.
	 *
	 * `local/test/socket_test.c` already wrote to /tmp, so this is the
	 * tree's own convention rather than a new one. sec 372. */
	/* A NAME NO EARLIER RUN HOLDS, sec 1104: a killed run left its pid-named
	 * directory behind, the pid came round again, and mkdir failed the suite. */
	snprintf(dir, sizeof(dir), "/tmp/fzn-persist-test-XXXXXX");
	if (!mkdtemp(dir)) {
		fprintf(stderr, "  FAIL persist_file_test.c: could not make the scratch directory\n");
		return 1;
	}

	ops = fzn_persist_file_init(&store, dir);
	expect(ops != NULL, "the backend refused a directory it should accept");
	if (!ops)
		goto out;

	test_a_slot_walked_past_any_list();
	test_the_directory_held();
	test_what_it_did();
	test_a_slot_stamped();

	for (i = 0; i < sizeof(in); i++)
		in[i] = (uint8_t)(i + 1u);
	memset(subject, 0xab, sizeof(subject));

	/* ABSENT IS NOT AN ERROR AND MUST BE DISTINGUISHABLE. A first run has
	 * no files; a caller that cannot tell that from a broken disk does not
	 * know whether to mint a fresh prekey or to stop and shout. */
	expect(!ops->load(ops->ctx, FZN_PERSIST_TRUST, NULL, out, sizeof(out), &len),
	       "loading a slot that was never saved reported success");

	expect(ops->save(ops->ctx, FZN_PERSIST_TRUST, NULL, in, sizeof(in)) == 1,
	       "saving refused");
	note("1-h");
	expect(ops->load(ops->ctx, FZN_PERSIST_TRUST, NULL, out, sizeof(out), &len) == 1,
	       "loading what was just saved refused");
	expect(len == sizeof(in) && memcmp(out, in, sizeof(in)) == 0,
	       "the bytes did not survive the round trip");
	{
		/* THE SAME BYTES AGAIN ARE NOT WRITTEN, sec 786: the file stays
		 * the one that was there -- a save writes a temporary and renames
		 * it over, so a write shows as another inode. Other bytes are. */
		char path[320];
		struct stat before, after;

		snprintf(path, sizeof(path), "%s/1-h", dir);
		expect(stat(path, &before) == 0
		               && ops->save(ops->ctx, FZN_PERSIST_TRUST, NULL, in, sizeof(in)) == 1
		               && stat(path, &after) == 0 && after.st_ino == before.st_ino,
		       "saving the bytes already there wrote them again");
		in[0] ^= 1u;
		expect(ops->save(ops->ctx, FZN_PERSIST_TRUST, NULL, in, sizeof(in)) == 1
		               && stat(path, &after) == 0 && after.st_ino != before.st_ino
		               && ops->load(ops->ctx, FZN_PERSIST_TRUST, NULL, out, sizeof(out), &len)
		                          == 1
		               && len == sizeof(in) && memcmp(out, in, sizeof(in)) == 0,
		       "other bytes were not written");
		in[0] ^= 1u;
		expect(ops->save(ops->ctx, FZN_PERSIST_TRUST, NULL, in, sizeof(in)) == 1,
		       "the first bytes would not save back");
	}

	/* HOLDS: THE ABSENT THAT `load` CANNOT SAY. Asked beside `load` so the
	 * two answers are about the same file. sec 375. */
	expect(fzn_persist_file_holds(&store, FZN_PERSIST_TRUST, NULL) == FZN_PERSIST_OK,
	       "a slot just saved is not reported as held");
	expect(fzn_persist_file_holds(&store, FZN_PERSIST_OWN_IDENTITY, NULL)
	               == FZN_PERSIST_ERR_ABSENT,
	       "a slot never saved is not reported as absent");
	expect(fzn_persist_file_holds(NULL, FZN_PERSIST_TRUST, NULL) == FZN_PERSIST_ERR_MALFORMED,
	       "a null store was answered");
	{
		/* A DIRECTORY UNDER THE SLOT'S NAME is neither held nor absent:
		 * `load` would refuse it, so a caller must not be told "absent"
		 * and go on to generate over it. */
		char blocker[320];

		snprintf(blocker, sizeof(blocker), "%s/%u-h", dir,
		         (unsigned)FZN_PERSIST_OWN_IDENTITY);
		expect(mkdir(blocker, 0700) == 0, "could not make the blocking directory");
		expect(fzn_persist_file_holds(&store, FZN_PERSIST_OWN_IDENTITY, NULL)
		               == FZN_PERSIST_ERR_BACKEND,
		       "a directory under a slot's name was reported held or absent");
		(void)rmdir(blocker);
	}
	{
		/* SLOTS PAST NINE, named without moving any name that existed.
		 * sec 382. Slot numbers here are cast, since no slot that high is
		 * defined yet -- which is the point: it has to work before one is. */
		char path[320];
		uint8_t listed[4 * 32];
		size_t n = 9;
		const fzn_persist_slot_t ten = (fzn_persist_slot_t)10u;
		const fzn_persist_slot_t thirty = (fzn_persist_slot_t)30u;
		const fzn_persist_slot_t top = (fzn_persist_slot_t)FZN_PERSIST_FILE_SLOT_MAX;
		const fzn_persist_slot_t past = (fzn_persist_slot_t)(FZN_PERSIST_FILE_SLOT_MAX + 1u);

		expect(ops->save(ops->ctx, ten, NULL, in, 4u) == 1, "slot 10 would not save");
		snprintf(path, sizeof(path), "%s/10-h", dir);
		expect(stat(path, &st) == 0, "slot 10 is not stored as 10-h");
		snprintf(path, sizeof(path), "%s/1-h", dir);
		expect(stat(path, &st) == 0,
		       "slot 1's existing name moved -- a widening that orphans every file "
		       "already written");
		expect(ops->load(ops->ctx, FZN_PERSIST_TRUST, NULL, out, sizeof(out), &len) == 1
		               && len == sizeof(in) && memcmp(out, in, sizeof(in)) == 0,
		       "slot 1 no longer reads back what it stored before slot 10 existed");

		/* THE WHOLE PREFIX: slot 3's listing must not take slot 30's
		 * file, whose name also begins with a 3. */
		expect(ops->save(ops->ctx, thirty, subject, in, 4u) == 1, "slot 30 would not save");
		expect(ops->list(ops->ctx, FZN_PERSIST_PEER, listed, 4, &n) == 1 && n == 0u,
		       "slot 3's listing picked up slot 30's file");
		expect(ops->list(ops->ctx, thirty, listed, 4, &n) == 1 && n == 1u
		               && memcmp(listed, subject, 32) == 0,
		       "slot 30's listing did not return its own subject");
		/* AND ONE OF THE SAME WIDTH: slots 30 and 31 differ only in their
		 * second digit, so the name's length cannot tell them apart and
		 * only the whole prefix can. */
		expect(ops->save(ops->ctx, (fzn_persist_slot_t)31u, subject, in, 4u) == 1
		               && ops->list(ops->ctx, thirty, listed, 4, &n) == 1 && n == 1u,
		       "slot 30's listing picked up slot 31's file");
		(void)ops->remove(ops->ctx, (fzn_persist_slot_t)31u, subject);

		expect(ops->save(ops->ctx, top, NULL, in, 4u) == 1, "the highest slot would not save");
		expect(ops->save(ops->ctx, past, NULL, in, 4u) == 0
		               && ops->list(ops->ctx, past, listed, 4, &n) == 0,
		       "a slot past the maximum was named rather than refused");

		(void)ops->remove(ops->ctx, ten, NULL);
		(void)ops->remove(ops->ctx, thirty, subject);
		(void)ops->remove(ops->ctx, top, NULL);
	}
	{
		/* REMOVE: gone afterwards, gone again, and a refusal where the
		 * directory will not let go. sec 379. */
		char ro[320];
		fzn_persist_file_t ro_store;
		const fzn_persist_ops_t *ro_ops;

		expect(ops->remove != NULL, "the file backend offers no remove");
		expect(ops->save(ops->ctx, FZN_PERSIST_NODE_PEER, subject, in, 8u) == 1,
		       "fixture: save refused");
		expect(ops->remove(ops->ctx, FZN_PERSIST_NODE_PEER, subject) == 1,
		       "removing a stored slot failed");
		expect(fzn_persist_file_holds(&store, FZN_PERSIST_NODE_PEER, subject)
		               == FZN_PERSIST_ERR_ABSENT,
		       "a removed slot is still held");
		expect(ops->remove(ops->ctx, FZN_PERSIST_NODE_PEER, subject) == 1,
		       "removing an absent slot answered failure, so a retry after a lost "
		       "reply looks like a fault");

		snprintf(ro, sizeof(ro), "%s/ro-remove", dir);
		expect(mkdir(ro, 0700) == 0, "fixture: could not make the read-only store");
		ro_ops = fzn_persist_file_init(&ro_store, ro);
		if (ro_ops && ro_ops->save(ro_ops->ctx, FZN_PERSIST_NODE_PEER, subject, in, 8u)
		    && geteuid() != 0 && chmod(ro, 0500) == 0) {
			expect(ro_ops->remove(ro_ops->ctx, FZN_PERSIST_NODE_PEER, subject) == 0,
			       "a slot the directory would not let go of was reported removed");
			(void)chmod(ro, 0700);
		}
		if (ro_ops)
			(void)ro_ops->remove(ro_ops->ctx, FZN_PERSIST_NODE_PEER, subject);
		(void)rmdir(ro);
	}
	{
		/* AN UNSEARCHABLE STORE CANNOT TELL, and that is the case the
		 * function exists for: stat fails with EACCES, not ENOENT, and
		 * answering "absent" there is how a node that could not read its
		 * disk generates itself a new identity. Skipped for root, whom
		 * the mode does not stop. */
		char shut[320];
		fzn_persist_file_t shut_store;

		snprintf(shut, sizeof(shut), "%s/shut", dir);
		expect(mkdir(shut, 0700) == 0, "could not make the unsearchable directory");
		if (fzn_persist_file_init(&shut_store, shut) && geteuid() != 0
		    && chmod(shut, 0000) == 0) {
			expect(fzn_persist_file_holds(&shut_store, FZN_PERSIST_OWN_IDENTITY, NULL)
			               == FZN_PERSIST_ERR_BACKEND,
			       "a store that cannot be searched answered absent, so a node "
			       "that cannot read its disk would generate a new identity");
			{
				/* AND A ROW THERE IS SAID NOT TO HAVE BEEN READ, sec 2261: one
				 * about to write it anew would lose what it held. */
				uint8_t row[FZN_PUBKEY_LEN] = { 0 };
				size_t n = 7u;
				const int got = shut_store.ops.load(shut_store.ops.ctx, FZN_PERSIST_BUCKET_IDS, row, row, sizeof(row), &n);

				expect(!got && n == FZN_PERSIST_LOAD_FAILED, "a row that could not be opened reads as none");
			}
			(void)chmod(shut, 0700);
		}
		(void)rmdir(shut);
	}

	/* MODE 0600, AND AT CREATION RATHER THAN AFTER. Creating with the
	 * umask and chmod'ing afterwards leaves a prekey secret readable for
	 * exactly as long as the write takes. */
	{
		char path[320];

		snprintf(path, sizeof(path), "%s/1-h", dir);
		expect(stat(path, &st) == 0, "the saved file is not where the backend says");
		expect((st.st_mode & 07777) == 0600,
		       "a stored secret is not owner-only, so anything on the box can read it");
	}

	/* NO TEMPORARY SURVIVES A SUCCESSFUL SAVE. A leftover .tmp is the
	 * visible end of a rename that did not happen, and it is how a
	 * directory fills up unnoticed. */
	{
		char path[320];

		snprintf(path, sizeof(path), "%s/1-h.tmp", dir);
		expect(stat(path, &st) != 0, "a successful save left its temporary behind");
	}

	/* THE SUBJECT IS PART OF THE KEY, WHOLE. Two peers differing only in
	 * their last byte must not share a file -- the same length mistake a
	 * comparison reading a prefix makes, and this tree has had one. */
	{
		uint8_t other[32];
		uint8_t got[FZN_PERSIST_MAX];
		size_t got_len = 0;

		memset(other, 0xab, sizeof(other));
		other[31] = 0xac;
		expect(ops->save(ops->ctx, FZN_PERSIST_PEER, subject, in, 8u) == 1, "save refused");
		note("3-abababababababababababababababababababababababababababababababab");
		expect(!ops->load(ops->ctx, FZN_PERSIST_PEER, other, got, sizeof(got), &got_len),
		       "two subjects differing in their last byte share a file");
	}

	/* A FILE LARGER THAN THE CALLER'S BUFFER IS REFUSED, not truncated --
	 * a truncated read would be refused by the format anyway, but this
	 * says which layer found it. */
	{
		uint8_t small[4];
		size_t small_len = 0;

		expect(!ops->load(ops->ctx, FZN_PERSIST_TRUST, NULL, small, sizeof(small),
		                  &small_len),
		       "a file larger than the buffer was read into it");
	}

	/* A directory too deep for a bounded path is refused at init rather
	 * than at the first save, so a caller learns at start-up. */
	{
		fzn_persist_file_t deep;
		char long_dir[600];

		memset(long_dir, 'd', sizeof(long_dir) - 1u);
		long_dir[sizeof(long_dir) - 1u] = '\0';
		expect(fzn_persist_file_init(&deep, long_dir) == NULL,
		       "a path too long for the bounded buffer was accepted, so it would be "
		       "truncated into a different file");
	}

	expect(fzn_persist_file_init(&store, NULL) == NULL, "a null directory was accepted");

	test_the_filesystem_refusing(dir);
#ifdef FZN_FLOG_ON
	test_the_backend_says_which_failure_it_was(dir);
#endif

out:
	/* CLEANED UP BY NAME, AND THE LEFTOVER COUNT IS AN ASSERTION. A
	 * cleanup nobody checks is one that silently stops working --
	 * `running-code.md` records 31 directories accumulating under a suite
	 * that printed "all passed" directly above the failure. */
	for (i = 0; i < made_len; i++)
		(void)unlink(made[i]);
	if (rmdir(dir) != 0)
		left = 1;
	expect(!left, "the test could not remove its scratch directory, so it left files");

	printf("persist_file_test: %d checks, %d failure(s)\n", checks, failures);
	return failures == 0 ? 0 : 1;
}
