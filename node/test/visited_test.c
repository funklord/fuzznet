/*
 * visited_test -- where somebody here has logged in, sec 1845: kept as they are
 * let in, found by the machine's key, listed, named and forgotten; each local
 * user's their own.
 */
#include "../visited.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                            \
	do {                                                                         \
		checks++;                                                            \
		if (!(cond)) {                                                       \
			failures++;                                                  \
			fprintf(stderr, "  FAIL visited_test.c:%d: %s\n", __LINE__, what); \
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
	if (slot != FZN_PERSIST_VISITED || !r || r->len > cap)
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
	if (refuse || slot != FZN_PERSIST_VISITED || !r)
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

/* Spreads its input over the output: enough to tell machines apart here. */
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

#define ONE "1111111111111111111111111111111111111111111111111111111111111111"
#define TWO "2222222222222222222222222222222222222222222222222222222222222222"

static char reply[2048];

static const char *say_in(uint32_t uid, fzn_verb_t verb, const char *arg, size_t cap)
{
	fzn_request_t r;
	size_t n;

	memset(&r, 0, sizeof(r));
	r.parsed = verb;
	r.arg = (const uint8_t *)arg;
	r.arg_len = strlen(arg);
	n = fzn_node_visited_local(&store, &hash, uid, &r, reply, cap);
	reply[n < sizeof(reply) ? n : sizeof(reply) - 1u] = '\0';
	return n ? reply : "";
}

static const char *say(uint32_t uid, fzn_verb_t verb, const char *arg)
{
	return say_in(uid, verb, arg, sizeof(reply));
}

static fzn_visit_code_t code_of(uint8_t host, uint8_t box, const char *where, uint16_t port)
{
	fzn_visit_code_t c;

	memset(&c, 0, sizeof(c));
	memset(c.host, host, sizeof(c.host));
	memset(c.box, box, sizeof(c.box));
	c.where_len = strlen(where);
	memcpy(c.where, where, c.where_len);
	c.port = port;
	return c;
}

int main(void)
{
	char longest[FZN_VISIT_WHERE_MAX + 1u], who[FZN_AUTH_PRINCIPAL_MAX + 1u], line[512], as[FZN_AUTH_PRINCIPAL_MAX + 1u];
	fzn_visit_code_t c = code_of(0x11, 0xa1, "10.0.0.1", 930u), got;
	uint8_t host[32];
	size_t i, n;

	store.load = mem_load;
	store.save = mem_save;
	store.remove = mem_remove;
	store.each = mem_each;
	memset(host, 0x11, sizeof(host));

	CHECK(!strcmp(say(5u, FZN_VERB_LIST, "visited"), "ok 0 0 0\n") && !fzn_node_visited_find(&store, &hash, 5u, host, &got, NULL),
	      "a machine is known before one was");
	CHECK(fzn_node_visited_keep(&store, &hash, 5u, &c, "login:al", 1765756800u)
	              && fzn_node_visited_find(&store, &hash, 5u, host, &got, NULL) && !memcmp(got.box, c.box, sizeof(c.box))
	              && !strcmp(got.where, "10.0.0.1") && got.where_len == 8u && got.port == 930u,
	      "the code of a machine logged in at did not come back");
	CHECK(!strcmp(say(5u, FZN_VERB_LIST, "visited"), "ok 0 1 0 " ONE ",login:al,10.0.0.1:930,1765756800,-\n"),
	      "it is not listed as it was");

	CHECK(fzn_node_visited_find(&store, &hash, 5u, host, &got, as) && !strcmp(as, "login:al"), "as whom is not said");

	/* EACH LOCAL USER THEIR OWN. */
	CHECK(!fzn_node_visited_find(&store, &hash, 6u, host, &got, NULL) && !strcmp(say(6u, FZN_VERB_LIST, "visited"), "ok 0 0 0\n")
	              && !strncmp(say(6u, FZN_VERB_SET, "visited " ONE " mine"), "error", 5u)
	              && !strncmp(say(6u, FZN_VERB_REMOVE, "visited " ONE), "error", 5u),
	      "one local user's machine is another's");

	/* ITS NAME, kept as it is logged in at again by another code. */
	CHECK(!strcmp(say(5u, FZN_VERB_SET, "visited " ONE " the%20office%2c%20up"), "ok\n")
	              && strstr(say(5u, FZN_VERB_LIST, "visited"), ",the%20office%2c%20up\n"),
	      "what they call it was not kept");
	c = code_of(0x11, 0xa2, "host.example", 6280u);
	CHECK(fzn_node_visited_keep(&store, &hash, 5u, &c, "fuzznet:" TWO, 1765756900u)
	              && !strcmp(say(5u, FZN_VERB_LIST, "visited"),
	                         "ok 0 1 0 " ONE ",fuzznet:" TWO ",host.example:6280,1765756900,the%20office%2c%20up\n")
	              && fzn_node_visited_find(&store, &hash, 5u, host, &got, NULL) && got.box[0] == 0xa2,
	      "in again by another code, it is two machines, or the old one, or has no name");
	CHECK(!strcmp(say(5u, FZN_VERB_SET, "visited " ONE), "ok\n") && strstr(say(5u, FZN_VERB_LIST, "visited"), ",-\n"),
	      "a name could not be taken away");

	/* THE LONGEST of everything, and a page that does not hold them all. */
	memset(longest, 'h', sizeof(longest) - 1u);
	longest[sizeof(longest) - 1u] = '\0';
	memset(who, ' ', sizeof(who) - 1u);
	memcpy(who, "login:", 6u);
	who[sizeof(who) - 1u] = '\0';
	c = code_of(0x22, 0xa3, longest, 65535u);
	CHECK(fzn_node_visited_keep(&store, &hash, 5u, &c, who, UINT64_MAX), "the longest is not kept");
	n = (size_t)snprintf(line, sizeof(line), "visited " TWO " ");
	for (i = 0; i < FZN_VISITED_NAME_MAX; i++)
		n += (size_t)snprintf(line + n, sizeof(line) - n, "%%2c");
	CHECK(!strcmp(say(5u, FZN_VERB_SET, line), "ok\n") && !strncmp(say(5u, FZN_VERB_LIST, "visited"), "ok 0 2 0 ", 9u),
	      "the longest name is not kept or not listed");
	(void)snprintf(line + n, sizeof(line) - n, "x");
	CHECK(!strncmp(say(5u, FZN_VERB_SET, line), "malformed", 9u), "a name too long was taken");
	CHECK(!strncmp(say_in(5u, FZN_VERB_LIST, "visited", 500u), "ok 0 1 1 ", 9u)
	              && !strncmp(say_in(5u, FZN_VERB_LIST, "visited 1", sizeof(reply)), "ok 1 1 0 ", 9u),
	      "a page does not say there is more, or the next is not it");

	/* WHAT IS NO REQUEST. */
	CHECK(!strncmp(say(5u, FZN_VERB_SET, "visited"), "malformed", 9u) && !strncmp(say(5u, FZN_VERB_SET, "visited 11"), "malformed", 9u)
	              && !strncmp(say(5u, FZN_VERB_SET, "visited " ONE " a b"), "malformed", 9u)
	              && !strncmp(say(5u, FZN_VERB_SET, "visited " ONE " a%0ab"), "malformed", 9u)
	              && !strncmp(say(5u, FZN_VERB_LIST, "visited x"), "malformed", 9u)
	              && !strncmp(say(5u, FZN_VERB_REMOVE, "visited " ONE " x"), "malformed", 9u),
	      "a request that is none was taken");
	CHECK(!*say(5u, FZN_VERB_LIST, "visit") && !*say(5u, FZN_VERB_GET, "visited"), "another's request was answered");
	refuse = 1;
	CHECK(!fzn_node_visited_keep(&store, &hash, 5u, &c, "login:al", 1u)
	              && !strncmp(say(5u, FZN_VERB_SET, "visited " ONE " x"), "error", 5u),
	      "what the disk refused is said to be kept");
	refuse = 0;

	/* FORGOTTEN, one and then all of this user's. */
	c = code_of(0x11, 0xa1, "10.0.0.1", 930u);
	CHECK(fzn_node_visited_keep(&store, &hash, 6u, &c, "login:bo", 1u), "a second user's was not kept");
	CHECK(!strcmp(say(5u, FZN_VERB_REMOVE, "visited " ONE), "ok 1\n") && !fzn_node_visited_find(&store, &hash, 5u, host, &got, NULL)
	              && !strncmp(say(5u, FZN_VERB_REMOVE, "visited " ONE), "error", 5u),
	      "a machine forgotten is still known");
	CHECK(!strcmp(say(5u, FZN_VERB_REMOVE, "visited all"), "ok 1\n") && !strcmp(say(5u, FZN_VERB_LIST, "visited"), "ok 0 0 0\n")
	              && fzn_node_visited_find(&store, &hash, 6u, host, &got, NULL),
	      "all forgotten left one, or took another user's");
	for (i = 0; i < 16u; i++)
		if (rows[i].used)
			rows[i].len--;
	CHECK(!fzn_node_visited_find(&store, &hash, 6u, host, &got, NULL), "a row cut short was read");

	printf("visited_test: %d checks, %d failure(s)\n", checks, failures);
	for (i = 0; i < 16u; i++)
		free(rows[i].bytes);
	return failures ? 1 : 0;
}
