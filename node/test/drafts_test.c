/*
 * drafts_test -- what a person typed and has not sent, sec 1760: set, added to
 * a piece at a time, got a piece at a time, listed and removed.
 */
#include "../drafts.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                            \
	do {                                                                         \
		checks++;                                                            \
		if (!(cond)) {                                                       \
			failures++;                                                  \
			fprintf(stderr, "  FAIL drafts_test.c:%d: %s\n", __LINE__, what); \
		}                                                                    \
	} while (0)

static struct row {
	int used;
	uint8_t subject[32];
	uint8_t *bytes;
	size_t len;
} rows[16];
static int refuse;

static struct row *row_of(const uint8_t *subject)
{
	size_t i;

	for (i = 0; i < 16u; i++)
		if (rows[i].used && !memcmp(rows[i].subject, subject, 32u))
			return &rows[i];
	return NULL;
}

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out, size_t cap,
                    size_t *len)
{
	const struct row *r = row_of(subject);

	(void)ctx;
	if (slot != FZN_PERSIST_DRAFT || !r || r->len > cap)
		return 0;
	memcpy(out, r->bytes, r->len);
	*len = r->len;
	return 1;
}

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, const uint8_t *in, size_t len)
{
	struct row *r = row_of(subject);
	size_t i;

	(void)ctx;
	for (i = 0; !r && i < 16u; i++)
		if (!rows[i].used)
			r = &rows[i];
	if (refuse || slot != FZN_PERSIST_DRAFT || !r)
		return 0;
	r->bytes = realloc(r->bytes, len);
	if (!r->bytes)
		return 0;
	r->used = 1;
	memcpy(r->subject, subject, 32u);
	memcpy(r->bytes, in, len);
	r->len = len;
	return 1;
}

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	struct row *r = row_of(subject);

	(void)ctx;
	(void)slot;
	if (r)
		r->used = 0;
	return r != NULL;
}

static int mem_each(void *ctx, fzn_persist_slot_t slot, int (*fn)(void *, const uint8_t *), void *arg)
{
	size_t i;

	(void)ctx;
	(void)slot;
	for (i = 0; i < 16u; i++)
		if (rows[i].used && !fn(arg, rows[i].subject))
			break;
	return 1;
}

/* Spreads its input over the output: enough to tell places apart here. */
static int mix(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
	uint64_t h = 14695981039346656037ull;
	size_t i;

	(void)ctx;
	for (i = 0; i < in_len; i++)
		h = (h ^ in[i]) * 1099511628211ull;
	for (i = 0; i < out_len; i++, h = h * 6364136223846793005ull + 1u)
		out[i] = (uint8_t)(h >> 56);
	return 1;
}

static fzn_persist_ops_t store;
static const fzn_hash_ops_t hash = { mix, NULL };
static int changed;

static const char *say_as(fzn_origin_t origin, fzn_verb_t verb, const char *arg, uint64_t now)
{
	static char reply[1024];
	fzn_request_t r;
	size_t n;

	memset(&r, 0, sizeof(r));
	r.parsed = verb;
	r.arg = (const uint8_t *)arg;
	r.arg_len = strlen(arg);
	changed = 0;
	n = fzn_node_drafts_local(&store, &hash, origin, &r, now * 1000000u, reply, sizeof(reply), &changed);
	if (!n)
		return "";
	reply[n < sizeof(reply) ? n : sizeof(reply) - 1u] = '\0';
	return reply;
}

static const char *say(fzn_verb_t verb, const char *arg, uint64_t now)
{
	return say_as(FZN_ORIGIN_SAME_USER, verb, arg, now);
}

int main(void)
{
	static char long_text[3000], got[3000], line[512];
	size_t at, i;

	store.load = mem_load;
	store.save = mem_save;
	store.remove = mem_remove;
	store.each = mem_each;

	CHECK(!strcmp(say(FZN_VERB_GET, "draft chat/ada", 5u), "ok none\n"), "something was typed before anything was");
	CHECK(!strcmp(say(FZN_VERB_SET, "draft chat/ada see%20you%0athere", 5u), "ok\n") && changed, "a draft was not kept");
	CHECK(!strcmp(say(FZN_VERB_GET, "draft chat/ada", 9u), "ok 5 13 0 see%20you%0athere\n") && !changed,
	      "a draft did not come back as typed");
	CHECK(!strcmp(say(FZN_VERB_GET, "draft chat/ad", 9u), "ok none\n"), "one person's draft shown to another");
	CHECK(!strcmp(say(FZN_VERB_SET, "draft chat/ada no", 6u), "ok\n")
	              && !strcmp(say(FZN_VERB_GET, "draft chat/ada", 9u), "ok 6 2 0 no\n"),
	      "a draft set again is not the new one");

	/* A LONG ONE, in pieces, each escaped three for one. */
	for (i = 0; i < sizeof(long_text) - 1u; i++)
		long_text[i] = i % 3u ? '%' : (char)('a' + i % 26u);
	for (at = 0; at < sizeof(long_text) - 1u; at += 100u) {
		int n = at ? snprintf(line, sizeof(line), "draft note %zu ", at) : snprintf(line, sizeof(line), "draft note ");

		for (i = at; i < at + 100u && i < sizeof(long_text) - 1u; i++)
			n += snprintf(line + n, sizeof(line) - (size_t)n, long_text[i] == '%' ? "%%25" : "%c", long_text[i]);
		if (strcmp(say(at ? FZN_VERB_ADD : FZN_VERB_SET, line, 7u), "ok\n") != 0)
			break;
	}
	CHECK(at >= sizeof(long_text) - 1u, "a piece of a long draft was refused");
	CHECK(strstr(say(FZN_VERB_ADD, line, 7u), "ends elsewhere") && !changed, "a piece sent twice was put in twice");
	for (at = 0; at < sizeof(long_text) - 1u;) {
		const char *r, *t;

		(void)snprintf(line, sizeof(line), "draft note %zu", at);
		r = say(FZN_VERB_GET, line, 8u);
		t = strrchr(r, ' ');
		if (strncmp(r, "ok 7 2999 ", 10u) != 0 || !t || t[1] == '\n')
			break;
		for (t++; *t && *t != '\n'; at++) {
			got[at] = *t == '%' ? '%' : *t;
			t += *t == '%' ? 3 : 1;
		}
	}
	CHECK(at == sizeof(long_text) - 1u && !memcmp(got, long_text, at), "a long draft did not come back whole");

	/* WHERE THERE ARE ANY. */
	CHECK(!strncmp(say(FZN_VERB_LIST, "draft", 9u), "ok 2 0 ", 7u) && strstr(say(FZN_VERB_LIST, "draft", 9u), " chat/ada,6,2")
	              && strstr(say(FZN_VERB_LIST, "draft", 9u), " note,7,2999"),
	      "the two are not listed");
	CHECK(!strncmp(say(FZN_VERB_LIST, "draft 1", 9u), "ok 2 1 ", 7u) && !strstr(say(FZN_VERB_LIST, "draft 1", 9u), "chat/ada"),
	      "the second page starts with the first");
	CHECK(!strcmp(say(FZN_VERB_REMOVE, "draft chat/ada", 9u), "ok\n") && changed
	              && !strcmp(say(FZN_VERB_GET, "draft chat/ada", 9u), "ok none\n")
	              && !strcmp(say(FZN_VERB_REMOVE, "draft chat/ada", 9u), "ok\n") && !changed,
	      "a draft sent stayed, or one that is gone is an error");
	CHECK(strstr(say(FZN_VERB_ADD, "draft chat/ada 0 x", 9u), "nothing is held"), "added to nothing");

	/* WHO, AND WHAT IS NO REQUEST. */
	CHECK(!strncmp(say_as(FZN_ORIGIN_LOCAL, FZN_VERB_GET, "draft note", 9u), "denied", 6u)
	              && !strncmp(say_as(FZN_ORIGIN_REMOTE, FZN_VERB_LIST, "draft", 9u), "denied", 6u),
	      "what was typed was told to another user");
	CHECK(!strncmp(say(FZN_VERB_SET, "draft", 9u), "malformed", 9u) && !strncmp(say(FZN_VERB_SET, "draft a", 9u), "malformed", 9u)
	              && !strncmp(say(FZN_VERB_SET, "draft a b c", 9u), "malformed", 9u)
	              && !strncmp(say(FZN_VERB_GET, "draft a x", 9u), "malformed", 9u)
	              && !strncmp(say(FZN_VERB_LIST, "draft x", 9u), "malformed", 9u)
	              && !strncmp(say(FZN_VERB_ADD, "draft a x y", 9u), "malformed", 9u),
	      "a request that is none was taken");
	CHECK(!*say(FZN_VERB_LIST, "drafts", 9u) && !*say(FZN_VERB_GRANT, "draft a", 9u), "another's request was answered");
	refuse = 1;
	CHECK(!strncmp(say(FZN_VERB_SET, "draft a b", 9u), "error", 5u) && !changed, "a draft the disk refused is said to be kept");
	refuse = 0;

	/* A ROW THAT IS NOT ONE. */
	(void)say(FZN_VERB_SET, "draft bad b", 9u);
	for (i = 0; i < 16u; i++)
		if (rows[i].used && rows[i].len == 18u)
			rows[i].len--;
	CHECK(!strcmp(say(FZN_VERB_GET, "draft bad", 9u), "ok none\n"), "a row cut short was read");

	printf("drafts_test: %d checks, %d failure(s)\n", checks, failures);
	for (i = 0; i < 16u; i++)
		free(rows[i].bytes);
	return failures ? 1 : 0;
}
