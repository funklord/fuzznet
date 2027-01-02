/*
 * A fuzz harness for one search asked of another host, sec 2430: an ask comes
 * from a contact or a group's member (sec 1291), and is run over this host's
 * stores with a filter of the asker's making; an answer comes from a host asked.
 *
 *   ask      read, run over a store of a few lines, and answered;
 *   answer   read, and merged with what was found here;
 *   typed    words a person types, which become a filter another host reads.
 *
 * THE PROPERTIES: an answer given fits its room, reads, and holds no more hits
 * than were asked for, none of a store the ask does not name; an ask and an answer
 * read are written back as their bytes, and a hit's strings end, within their room;
 * and a filter typed is one the ask takes.
 */
#include "../filter.h"
#include "../remote.h"
#include "../../wire/test/fuzz_drive.h"

enum { ASK, ANSWER, TYPED, FUZZ_KINDS_N };
#define FUZZ_KINDS 3u
_Static_assert(FUZZ_KINDS == (unsigned)FUZZ_KINDS_N, "every reader has its name");
static const char *const fuzz_kind[FUZZ_KINDS] = { "ask", "answer", "typed" };

static const uint8_t ASKER[32] = { 9 };

/* ---- a store of three lines ------------------------------------------------------ */

static int lines_run(void *ctx, const fzn_search_query_t *q, const uint8_t *asker, fzn_search_emit_t emit, void *emit_ctx)
{
	static const char *const TEXT[] = { "the key is under the stone", "walk at ten, by the stone bridge", "nothing" };
	static const char *const WHO[] = { "carol", "henri", "carol" };
	fzn_search_hit_t h;
	size_t i;

	if (asker != ASKER)
		fuzz_fail("a store is not told who asks");
	for (i = 0; i < 3u; i++) {
		memset(&h, 0, sizeof(h));
		strcpy(h.store, (const char *)ctx);
		h.key[0] = (uint8_t)i;
		h.key_len = 32u;
		h.time_ms = 1000u + i;
		if (!fzn_search_facet_add(&h, "from", WHO[i], 5u) || (h.score = fzn_search_score(&q->words, TEXT[i], strlen(TEXT[i]))) == 0)
			continue;
		fzn_search_snippet(q, TEXT[i], strlen(TEXT[i]), &h);
		if (!emit(emit_ctx, &h))
			return 0;
	}
	return 1;
}

static const fzn_search_store_t STORES[] = { { "lines", lines_run, (void *)(uintptr_t)"lines", 1 },
	{ "notes", lines_run, (void *)(uintptr_t)"notes", 0 } };

static void hits_ok(const fzn_search_hit_t *h, size_t n)
{
	size_t i, k;

	for (i = 0; i < n; i++) {
		if (!memchr(h[i].store, 0, sizeof(h[i].store)) || h[i].key_len > FZN_SEARCH_KEY_MAX
		    || h[i].snippet_len > FZN_SEARCH_SNIPPET_MAX || h[i].snippet[h[i].snippet_len] != '\0'
		    || h[i].n_facets > FZN_SEARCH_FACETS_MAX)
			fuzz_fail("a hit past its room");
		for (k = 0; k < h[i].n_facets && k < FZN_SEARCH_FACETS_MAX; k++)
			if (h[i].facets[k].dim[h[i].facets[k].dim_len] || h[i].facets[k].value[h[i].facets[k].value_len])
				fuzz_fail("a hit's facet does not end");
	}
}

static void ask(const uint8_t *in, size_t len)
{
	static const size_t ROOM[] = { FZN_SEARCH_ANSWER_MAX, 300u, 4u };
	static uint8_t out[FZN_SEARCH_ANSWER_MAX];
	static fzn_search_hit_t hits[FZN_SEARCH_K_MAX];
	static fzn_search_ask_t a;
	size_t i, k, s, n, got;
	int more;

	if (!fzn_search_ask_read(in, len, &a)) {
		if (fzn_search_answer_ask(STORES, 2u, in, len, ASKER, out, sizeof(out)))
			fuzz_fail("what does not read is answered");
		return;
	}
	fuzz_took();
	n = fzn_search_ask_write(a.words, a.words_len, &a.query, out, sizeof(out));
	if (n != len || memcmp(out, in, len) != 0)
		fuzz_fail("an ask has two spellings");
	for (i = 0; i < 3u; i++) {
		n = fzn_search_answer_ask(STORES, 2u, in, len, ASKER, out, ROOM[i]);
		if (n > ROOM[i])
			fuzz_fail("an answer past its room");
		if (!n)
			continue;
		if (!fzn_search_answer_read(out, n, hits, FZN_SEARCH_K_MAX, &got, &more) || got > a.query.k)
			fuzz_fail("an answer given does not read, or is more than was asked for");
		hits_ok(hits, got);
		for (k = 0; a.query.n_stores && k < got; k++) {
			for (s = 0; s < a.query.n_stores && strcmp(a.query.stores[s], hits[k].store) != 0; s++)
				;
			if (s == a.query.n_stores)
				fuzz_fail("a store not asked is answered of");
		}
	}
}

static void answer(const uint8_t *in, size_t len)
{
	static uint8_t out[FZN_SEARCH_ANSWER_MAX];
	static fzn_search_hit_t hits[FZN_SEARCH_K_MAX], merged[FZN_SEARCH_K_MAX];
	fzn_search_query_t q;
	size_t n = 0, count = 0, wrote;
	int more = 0;

	if (!fzn_search_answer_read(in, len, hits, FZN_SEARCH_K_MAX, &n, &more))
		return;
	fuzz_took();
	hits_ok(hits, n);
	wrote = fzn_search_answer_write(hits, n, more, out, sizeof(out));
	if (wrote != len || memcmp(out, in, len) != 0)
		fuzz_fail("an answer has two spellings");
	if (fzn_search_query_init(&q, "stone", 5u, 10u) && fzn_search_merge(&q, hits, n, more, merged, &count, &more) && count > 10u)
		fuzz_fail("more is merged than asked for");
}

static void typed(const uint8_t *in, size_t len)
{
	static uint8_t keep[FZN_SEARCH_FILTER_MAX], drop[FZN_SEARCH_FILTER_MAX];
	static fzn_search_ask_t a;
	static fzn_search_filter_named_t named;
	char *const line = malloc(len + 1u), *const words = malloc(len + 1u), *const where = malloc(3u * len + 16u);
	size_t n = 0, m = 0;
	int bad;

	if (line && words && where) {
		memcpy(line, in, len);
		line[len] = '\0';
		bad = fzn_search_filter_typed(line, words, len + 1u, where, 3u * len + 16u);
		if (!bad && strlen(words) > len)
			fuzz_fail("words typed are more than they were");
		if (!bad && where[0]
		    && fzn_search_filter_line_parts(where, strlen(where), keep, sizeof(keep), &n, drop, sizeof(drop), &m)) {
			if (n + m)
				fuzz_took();
			memset(&a, 0, sizeof(a));
			/* BUT A SPAN, `bpm:120..130`, of what has no order here, which the ask is refused for. */
			if (((n && !fzn_search_ask_filter(&a, keep, n)) || (m && !fzn_search_ask_exclude(&a, drop, m)))
			    && !strstr(where, ".."))
				fuzz_fail("a filter typed is none an ask takes");
			fzn_search_filter_named_read(&named, keep, n);
			(void)fzn_search_filter_names(&named, "from", 4u, "carol", 5u);
		}
	}
	free(line);
	free(words);
	free(where);
}

static void fuzz_one(const uint8_t *in, size_t len)
{
	static void (*const READ[FUZZ_KINDS])(const uint8_t *in, size_t len) = { ask, answer, typed };

	READ[in[0] % FUZZ_KINDS](in + 1, len - 1u);
}

/* ---- the whole messages ------------------------------------------------------------ */

static size_t fuzz_seed(unsigned which, uint8_t *out, size_t cap)
{
	static const char *const LINES[] = { "stone from:carol", "-from:henri stone kind:list", "from:carol from:henri" };
	static const char *const NAMED[] = { "lines" };
	static uint8_t keep[FZN_SEARCH_FILTER_MAX], drop[FZN_SEARCH_FILTER_MAX];
	static fzn_search_hit_t hits[2];
	fzn_search_query_t q;
	size_t n = 0, k = 0, d = 0;

	cap--;
	if (!fzn_search_query_init(&q, "stone", 5u, 10u))
		return 0;
	out[0] = ASK;
	switch (which) {
	case 0: n = fzn_search_ask_write("stone", 5u, &q, out + 1, cap); break;
	case 1:
	case 2:
		q.stores = NAMED;
		q.n_stores = 1u;
		q.from_ms = 5u;
		q.within = ASKER;
		if (!fzn_search_filter_line_parts(which == 1u ? "where from=carol" : "not from=carol", which == 1u ? 16u : 14u, keep, sizeof(keep),
		                                  &k, drop, sizeof(drop), &d))
			return 0;
		q.filter = k ? keep : NULL;
		q.filter_len = k;
		q.exclude = d ? drop : NULL;
		q.exclude_len = d;
		n = fzn_search_ask_write("stone", 5u, &q, out + 1, cap);
		break;
	case 3:
	case 4:
		out[0] = ANSWER;
		memset(hits, 0, sizeof(hits));
		strcpy(hits[0].store, "lines");
		strcpy(hits[1].store, "notes");
		hits[0].key_len = 32u;
		hits[1].key_len = 16u;
		hits[0].score = hits[1].score = 7u;
		fzn_search_snippet(&q, "under the stone", 15u, &hits[0]);
		n = fzn_search_answer_write(hits, which == 3u ? 2u : 1u, which == 3u, out + 1, cap);
		break;
	default:
		if (which > 7u)
			return 0;
		out[0] = TYPED;
		n = strlen(LINES[which - 5u]);
		memcpy(out + 1, LINES[which - 5u], n);
		break;
	}
	if (!n) {
		fprintf(stderr, "the whole message %u cannot be written\n", which);
		exit(1);
	}
	return 1u + n;
}

#include "../../wire/test/fuzz_drive.h"
