/* node apart_test -- a host's store set aside and put back, sec 1883, over real
 * files in scratch directories this test makes and removes by name, failing
 * when anything is left. */
#define _POSIX_C_SOURCE 200809L

#include "../apart.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int checks, failures;

#define CHECK(cond, what)                                                                     \
	do {                                                                                  \
		checks++;                                                                     \
		if (!(cond)) {                                                                \
			failures++;                                                           \
			fprintf(stderr, "  FAIL apart_test.c:%d: %s\n", __LINE__, what);      \
		}                                                                             \
	} while (0)

static char core[256], store[256];

static const char *at(const char *dir, const char *rel)
{
	static char p[8][512];
	static unsigned k;

	k = (k + 1u) % 8u;
	(void)snprintf(p[k], sizeof(p[k]), "%s/%s", dir, rel);
	return p[k];
}

static void put(const char *dir, const char *rel, const char *text)
{
	FILE *f = fopen(at(dir, rel), "w");

	if (f) {
		fputs(text, f);
		fclose(f);
	}
}

static int holds(const char *dir, const char *rel, const char *text)
{
	char buf[64];
	FILE *f = fopen(at(dir, rel), "r");
	size_t n;

	if (!f)
		return 0;
	n = fread(buf, 1, sizeof(buf) - 1u, f);
	fclose(f);
	buf[n] = '\0';
	return strcmp(buf, text) == 0;
}

static int there(const char *dir, const char *rel)
{
	struct stat st;

	return lstat(at(dir, rel), &st) == 0;
}

/* THE PERSON'S HOST in place, whole. */
static int persons(void)
{
	return holds(core, "7-key", "old key") && holds(core, "log/one", "old log") && holds(store, "37-line", "line")
	       && holds(core, "claim", "");
}

static void test_leave_and_return(void)
{
	char path[512];
	const char *why = NULL;

	CHECK(fzn_apart_state(core) == FZN_APART_NONE && fzn_apart_settle(core, store, &why) == 0, "nothing under way");
	CHECK(!fzn_apart_leave(core, store, &why), "no leaving with no new host made");
	CHECK(!fzn_apart_return(core, store, &why), "no coming back from nowhere");
	CHECK(fzn_apart_prepare(core, path, sizeof(path), &why) && !strcmp(path, at(core, "apart-new")), "a place made");
	put(path, "7-key", "new key");
	CHECK(fzn_apart_prepare(core, path, sizeof(path), &why) && !there(core, "apart-new/7-key"),
	      "made again, with nothing of the one before");
	put(path, "7-key", "new key");
	CHECK(persons(), "all still in place until the start");
	CHECK(!fzn_apart_pending(core), "nothing to settle yet");
	CHECK(fzn_apart_leave(core, store, &why) && fzn_apart_state(core) == FZN_APART_LEAVING, "to leave");
	CHECK(fzn_apart_pending(core), "and that is to be settled, for whoever would read the store meanwhile");
	CHECK(fzn_apart_settle(core, store, &why) == 1 && fzn_apart_state(core) == FZN_APART_IS, "apart");
	CHECK(!fzn_apart_pending(core), "and is");
	CHECK(holds(core, "7-key", "new key") && !there(core, "log") && !there(store, "37-line"),
	      "the new host's, and nothing of the person's in its place");
	CHECK(holds(core, "apart-old/7-key", "old key") && holds(core, "apart-old/log/one", "old log")
	              && holds(store, "apart-old/37-line", "line"),
	      "the person's whole beside it");
	CHECK(there(core, "claim") && !there(core, "apart-new"), "the claim where it was");
	CHECK(!fzn_apart_prepare(core, path, sizeof(path), &why), "not twice over");

	put(core, "38-setting", "new setting");
	put(store, "37-other", "other line");
	CHECK(fzn_apart_return(core, store, &why) && fzn_apart_settle(core, store, &why) == 1, "and back");
	CHECK(persons() && fzn_apart_state(core) == FZN_APART_NONE, "the person's host as it was");
	CHECK(!there(core, "38-setting") && !there(store, "37-other") && !there(core, "apart-old")
	              && !there(core, "apart-new") && !there(store, "apart-old") && !there(store, "apart-new"),
	      "nothing left of the other");
}

/* CUT SHORT at each step, and gone on with. */
static void test_cut_short(void)
{
	char path[512];
	const char *why = NULL;

	CHECK(fzn_apart_prepare(core, path, sizeof(path), &why), "a place");
	put(path, "7-key", "new key");
	CHECK(fzn_apart_leave(core, store, &why), "to leave");
	/* HALF MOVED, as a start stopped there leaves it. */
	(void)mkdir(at(core, "apart-old"), 0700);
	CHECK(rename(at(core, "log"), at(core, "apart-old/log")) == 0, "one moved");
	CHECK(fzn_apart_settle(core, store, &why) == 1 && holds(core, "apart-old/log/one", "old log")
	              && holds(core, "apart-old/7-key", "old key") && holds(core, "7-key", "new key"),
	      "leaving gone on with");

	put(core, "apart", "arriving\n");
	(void)mkdir(at(core, "apart-new"), 0700);
	CHECK(rename(at(core, "7-key"), at(core, "apart-new/7-key")) == 0, "as if not yet arrived");
	CHECK(fzn_apart_settle(core, store, &why) == 1 && holds(core, "7-key", "new key")
	              && holds(core, "apart-old/7-key", "old key"),
	      "arriving gone on with, and the old one's key not put among the new one's");

	put(core, "apart", "restoring\n");
	(void)mkdir(at(core, "apart-new"), 0700);
	CHECK(rename(at(core, "7-key"), at(core, "apart-new/7-key")) == 0
	              && rename(at(core, "apart-old/7-key"), at(core, "7-key")) == 0,
	      "as if half restored");
	CHECK(fzn_apart_settle(core, store, &why) == 1 && persons() && !there(core, "apart-new"), "restoring gone on with");

	put(core, "apart", "neither\n");
	CHECK(fzn_apart_settle(core, store, &why) == -1 && persons(), "a mark that does not read moves nothing");
	(void)unlink(at(core, "apart"));
}

static void test_let_go(void)
{
	char path[512];
	const char *why = NULL;
	size_t files = 0;

	CHECK(!fzn_apart_end(core, &why) && fzn_apart_let_go(core, store, 9u, &files, &why) == -1 && persons(),
	      "nothing let go where none is aside");
	CHECK(fzn_apart_prepare(core, path, sizeof(path), &why), "a place");
	put(path, "7-key", "new key");
	CHECK(fzn_apart_leave(core, store, &why) && !fzn_apart_end(core, &why) && persons(),
	      "nor while it is still to leave");
	CHECK(fzn_apart_settle(core, store, &why) == 1, "apart");
	CHECK(symlink(at(core, "7-key"), at(core, "apart-old/link")) == 0, "a link there");
	CHECK(fzn_apart_let_go(core, store, 9u, &files, &why) == -1 && there(core, "apart-old/7-key"),
	      "nothing goes before that is said");
	CHECK(fzn_apart_end(core, &why) && !fzn_apart_return(core, store, &why), "said, and no way back from there");
	CHECK(fzn_apart_settle(core, store, &why) == 0 && there(core, "apart-old/7-key"), "a start does not wait for it");
	CHECK(fzn_apart_let_go(core, store, 3u, &files, &why) == 0 && files == 3u, "a few at a time");
	CHECK(fzn_apart_let_go(core, store, 3u, &files, &why) == 1 && files == 1u, "to the last");
	CHECK(!there(core, "apart-old") && !there(store, "apart-old") && fzn_apart_state(core) == FZN_APART_NONE,
	      "nothing of it left");
	CHECK(holds(core, "7-key", "new key"), "the new host's own there, by a link too");
	CHECK(!fzn_apart_return(core, store, &why), "and no way back");
}

static void test_carry(void)
{
	char line[16];

	CHECK(fzn_apart_carry_next(core, line, sizeof(line)) == 0u, "nothing to say");
	put(core, "carry-card", "FZC1:");
	put(core, "carry", "one\na line too long for anybody\ntwo\n");
	CHECK(fzn_apart_carry_next(core, line, sizeof(line)) == 3u && !strcmp(line, "one"), "the first");
	CHECK(fzn_apart_carry_next(core, line, sizeof(line)) == 3u && !strcmp(line, "one"), "until it is done");
	CHECK(fzn_apart_carry_done(core), "done");
	CHECK(fzn_apart_carry_next(core, line, sizeof(line)) == 1u && !strcmp(line, "two"), "one too long passed over");
	CHECK(there(core, "carry-card"), "the card kept until the last");
	CHECK(fzn_apart_carry_done(core) && !there(core, "carry") && !there(core, "carry-card"), "and both gone");
	CHECK(!fzn_apart_carry_done(core), "with none to strike out");
	/* ONE THAT CANNOT BE DONE YET goes after the others, sec 2440. */
	put(core, "carry", "one\ntwo\nthree\n");
	CHECK(fzn_apart_carry_later(core) && holds(core, "carry", "two\nthree\none\n"), "the first moved to the last");
	put(core, "carry", "one\ntwo");
	CHECK(fzn_apart_carry_later(core) && holds(core, "carry", "two\none\n"), "past a last line cut short");
	CHECK(fzn_apart_carry_done(core) && !fzn_apart_carry_later(core) && holds(core, "carry", "one\n"),
	      "the only one stays");
	CHECK(fzn_apart_carry_done(core) && !fzn_apart_carry_later(core), "and none has nothing after it");
}

int main(void)
{
	const char *tmp = getenv("TMPDIR");

	(void)snprintf(core, sizeof(core), "%s/fzn-apart-core.XXXXXX", tmp && *tmp ? tmp : "/tmp");
	(void)snprintf(store, sizeof(store), "%s/fzn-apart-store.XXXXXX", tmp && *tmp ? tmp : "/tmp");
	if (!mkdtemp(core) || !mkdtemp(store)) {
		fprintf(stderr, "apart_test: no scratch directory\n");
		return 1;
	}
	(void)mkdir(at(core, "log"), 0700);
	put(core, "log/one", "old log");
	put(core, "7-key", "old key");
	put(core, "claim", "");
	put(store, "37-line", "line");

	test_leave_and_return();
	test_cut_short();
	test_let_go();
	test_carry();

	(void)unlink(at(core, "7-key"));
	(void)unlink(at(core, "claim"));
	CHECK(rmdir(core) == 0 && rmdir(store) == 0, "the scratch directories empty, and gone");
	printf("apart_test: %d checks, %d failures\n", checks, failures);
	return failures != 0;
}
