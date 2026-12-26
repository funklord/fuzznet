/* A search filter as typed: search/filter.h, sec 1324. */
#include "filter.h"

#include <string.h>

#include "../facet/codec.h"
#include "../local/per_thread.h"

int fzn_search_filter_word(fzn_search_filter_words_t *f, int negated, const char *word, size_t n)
{
	fzn_facet_term_t *t;
	const uint8_t *w = (const uint8_t *)word;
	const uint8_t *eq = w ? memchr(w, '=', n) : NULL, *v, *end = w + n;
	size_t dim_len, first;

	if (!f || !eq || eq == w || eq + 1 == end || (negated ? f->n_neg : f->n_pos) == FZN_SEARCH_FILTER_TERMS)
		return 0;
	/* READ AFTER THE CHECK, not in the declaration above it: there a null
	 * `f` was dereferenced before it was refused (gcc -fanalyzer). */
	first = f->n_members;
	dim_len = (size_t)(eq - w);
	t = negated ? &f->neg[f->n_neg++] : &f->pos[f->n_pos++];
	memset(t, 0, sizeof(*t));
	/* A SPAN, `DIM=LO..HI`, sec 1585: either end left open, both inclusive,
	 * under the dimension's root, which is named by the dimension. */
	for (v = eq + 1; v + 1 < end; v++)
		if (v[0] == '.' && v[1] == '.') {
			const uint8_t *lo = eq + 1, *hi = v + 2;

			if ((lo == v && hi == end) || memchr(lo, '|', (size_t)(end - lo)))
				return 0;
			t->kind = FZN_FACET_RANGE;
			t->node = (fzn_facet_node_t){ w, dim_len, w, dim_len };
			if (lo != v)
				t->lo = (fzn_facet_bound_t){ lo, (size_t)(v - lo), 1 };
			if (hi != end)
				t->hi = (fzn_facet_bound_t){ hi, (size_t)(end - hi), 1 };
			return 1;
		}
	for (v = eq + 1; v < end;) {
		const uint8_t *bar = memchr(v, '|', (size_t)(end - v)), *stop = bar ? bar : end;

		if (stop == v || f->n_members == FZN_SEARCH_FILTER_MEMBERS)
			return 0;
		f->members[f->n_members++] = (fzn_facet_node_t){ w, dim_len, v, (size_t)(stop - v) };
		v = bar ? bar + 1 : end;
	}
	if (f->n_members - first == 1u) {
		t->kind = FZN_FACET_PREFIX;
		t->node = f->members[--f->n_members];
	} else {
		t->kind = FZN_FACET_ALT;
		t->node.dim = w; /* F8: an alternation's dimension, its members' */
		t->node.dim_len = dim_len;
		t->members = &f->members[first];
		t->member_count = f->n_members - first;
	}
	return 1;
}

size_t fzn_search_filter_encode(fzn_search_filter_words_t *f, uint8_t *out, size_t cap)
{
	uint8_t scratch[2u * 600u];
	fzn_facet_expr_t e;
	size_t len = 0;

	if (!f || !out || !f->n_pos)
		return 0;
	if (fzn_facet_normalize(f->pos, &f->n_pos, f->neg, &f->n_neg) != FZN_FACET_OK
	    || fzn_facet_expr_sort(f->pos, &f->n_pos, f->neg, &f->n_neg, scratch, sizeof(scratch)) != FZN_FACET_OK)
		return 0;
	e = (fzn_facet_expr_t){ f->pos, f->n_pos, f->neg, f->n_neg };
	return fzn_facet_expr_encode(&e, out, cap, &len) == FZN_FACET_OK ? len : 0u;
}

static int filter_words_read(fzn_search_filter_words_t *f, const char *line, size_t len);

size_t fzn_search_filter_exclude_encode(fzn_search_filter_words_t *f, uint8_t *out, size_t cap)
{
	static FZN_PER_THREAD fzn_search_filter_words_t x;

	if (!f || !out || f->n_pos || !f->n_neg)
		return 0;
	/* THE `not` TERMS AS WHAT THE EXCLUSION SELECTS, sec 1591: its P,
	 * which a hit it matches is taken out by. Members still point into
	 * `f`'s room. */
	memset(&x, 0, sizeof(x));
	memcpy(x.pos, f->neg, f->n_neg * sizeof(f->neg[0]));
	x.n_pos = f->n_neg;
	return fzn_search_filter_encode(&x, out, cap);
}

int fzn_search_filter_line_parts(const char *line, size_t len, uint8_t *keep, size_t keep_cap, size_t *keep_len,
                                 uint8_t *drop, size_t drop_cap, size_t *drop_len)
{
	static FZN_PER_THREAD fzn_search_filter_words_t f;

	if (!line || !keep || !keep_len || !drop || !drop_len)
		return 0;
	*keep_len = *drop_len = 0;
	if (!filter_words_read(&f, line, len))
		return 0;
	if (f.n_pos)
		return (*keep_len = fzn_search_filter_encode(&f, keep, keep_cap)) != 0;
	return f.n_neg && (*drop_len = fzn_search_filter_exclude_encode(&f, drop, drop_cap)) != 0;
}

/* THE WORDS OF A FILTER LINE read into `f`: 1, or 0 for any other word, a
 * `where` or `not` with nothing after, or a word that is no term. */
static int filter_words_read(fzn_search_filter_words_t *f, const char *line, size_t len)
{
	size_t at = 0;

	memset(f, 0, sizeof(*f));
	for (;;) {
		size_t w, n, v;
		int negated;

		while (at < len && line[at] == ' ')
			at++;
		if (at == len)
			break;
		for (w = at; at < len && line[at] != ' '; at++)
			;
		n = at - w;
		if (!((n == 5u && !memcmp(line + w, "where", 5u)) || (n == 3u && !memcmp(line + w, "not", 3u))))
			return 0;
		negated = n == 3u;
		while (at < len && line[at] == ' ')
			at++;
		for (v = at; at < len && line[at] != ' '; at++)
			;
		if (at == v || !fzn_search_filter_word(f, negated, line + v, at - v))
			return 0;
	}
	return 1;
}

size_t fzn_search_filter_line(const char *line, size_t len, uint8_t *out, size_t cap)
{
	static FZN_PER_THREAD fzn_search_filter_words_t f;

	if (!line || !out || !filter_words_read(&f, line, len))
		return 0;
	return fzn_search_filter_encode(&f, out, cap);
}

void fzn_search_filter_named_read(fzn_search_filter_named_t *f, const uint8_t *filter, size_t len)
{
	if (!f)
		return;
	f->any = filter && len
	         && fzn_facet_expr_decode(filter, len, f->pos, FZN_SEARCH_FILTER_TERMS, f->neg, FZN_SEARCH_FILTER_TERMS,
	                                  f->members, FZN_SEARCH_FILTER_MEMBERS, &f->expr, NULL)
	                    == FZN_FACET_OK;
}

static int node_names(const fzn_facet_node_t *n, const char *dim, size_t dim_len, const char *value, size_t value_len,
                      int any_value)
{
	return n->dim_len == dim_len && !memcmp(n->dim, dim, dim_len)
	       && (any_value || !value || (n->id_len == value_len && !memcmp(n->id, value, value_len)));
}

static int term_names(const fzn_facet_term_t *t, const char *dim, size_t dim_len, const char *value, size_t value_len)
{
	size_t m;

	if (t->kind != FZN_FACET_ALT)
		return node_names(&t->node, dim, dim_len, value, value_len, t->kind == FZN_FACET_RANGE);
	for (m = 0; m < t->member_count; m++)
		if (node_names(&t->members[m], dim, dim_len, value, value_len, 0))
			return 1;
	return 0;
}

int fzn_search_filter_names(const fzn_search_filter_named_t *f, const char *dim, size_t dim_len, const char *value,
                            size_t value_len)
{
	size_t i;

	if (!f || !f->any || !dim)
		return 0;
	for (i = 0; i < f->expr.pos_count; i++)
		if (term_names(&f->expr.pos[i], dim, dim_len, value, value_len))
			return 1;
	for (i = 0; i < f->expr.neg_count; i++)
		if (term_names(&f->expr.neg[i], dim, dim_len, value, value_len))
			return 1;
	return 0;
}

/* THE ORDERED DIMENSIONS, sec 1585: the library's numbers, each in natural
 * order with every digit run padded to twelve -- a duration in ms, a size
 * in bytes, a tempo, a year -- so `bpm=120..130` orders 99 before 100 alike
 * on every host. A dimension not here has no order a span could be asked
 * by, and a span over it is refused. */
static const fzn_facet_dimension_t ordered[] = {
	{ (const uint8_t *)"bpm", 3u, FZN_FACET_COLLATE_NATURAL, 12u },
	{ (const uint8_t *)"disc", 4u, FZN_FACET_COLLATE_NATURAL, 12u },
	{ (const uint8_t *)"duration", 8u, FZN_FACET_COLLATE_NATURAL, 12u },
	{ (const uint8_t *)"height", 6u, FZN_FACET_COLLATE_NATURAL, 12u },
	{ (const uint8_t *)"size", 4u, FZN_FACET_COLLATE_NATURAL, 12u },
	{ (const uint8_t *)"track", 5u, FZN_FACET_COLLATE_NATURAL, 12u },
	{ (const uint8_t *)"width", 5u, FZN_FACET_COLLATE_NATURAL, 12u },
	{ (const uint8_t *)"year", 4u, FZN_FACET_COLLATE_NATURAL, 12u },
};

const fzn_facet_dimension_t *fzn_search_dimensions(size_t *count)
{
	if (count)
		*count = sizeof(ordered) / sizeof(ordered[0]);
	return ordered;
}

/* A TYPED TERM, sec 1588: `NAME:VALUE` or `-NAME:VALUE`, NAME one or more of
 * a-z and _, VALUE at least one byte -- so "10:30" stays a word. NAME IN
 * EITHER CASE, sec 1596: a phone's keyboard capitalises a field's first
 * letter, so `kind:text/plain` typed first arrived as `Kind:text/plain` and
 * was searched as words; no two filter names differ by case, and the name
 * is written lowered. */
static int typed_term(const char *w, size_t n, size_t *colon)
{
	size_t i = w[0] == '-' ? 1u : 0u, start = i;

	while (i < n && ((w[i] >= 'a' && w[i] <= 'z') || (w[i] >= 'A' && w[i] <= 'Z') || w[i] == '_'))
		i++;
	if (i == start || i >= n || w[i] != ':' || i + 1u == n)
		return 0;
	*colon = i;
	return 1;
}

/* One more piece onto `out` (`*used` of `cap`), a space before it unless
 * first: 0, or -1 where it does not fit with its terminator. */
static int put(char *out, size_t cap, size_t *used, const char *a, size_t a_len, const char *b, size_t b_len)
{
	const size_t sep = *used ? 1u : 0u;

	if (*used + sep + a_len + b_len + 1u > cap)
		return -1;
	if (sep)
		out[(*used)++] = ' ';
	memcpy(out + *used, a, a_len);
	*used += a_len;
	memcpy(out + *used, b, b_len);
	*used += b_len;
	out[*used] = '\0';
	return 0;
}

int fzn_search_filter_typed(const char *text, char *words, size_t words_cap, char *where, size_t where_cap)
{
	size_t at = 0, len, w_used = 0, f_used = 0;

	if (!text || !words || !words_cap || !where || !where_cap)
		return -1;
	words[0] = '\0';
	where[0] = '\0';
	len = strlen(text);
	while (at < len) {
		size_t from, n, colon;

		while (at < len && (text[at] == ' ' || text[at] == '\t'))
			at++;
		if (at == len)
			break;
		for (from = at; at < len && text[at] != ' ' && text[at] != '\t'; at++)
			;
		n = at - from;
		if (typed_term(text + from, n, &colon)) {
			const int negated = text[from] == '-';
			const size_t name = from + (negated ? 1u : 0u);
			char term[512]; /* a typed term, as long as a filter is (512) */

			/* `where NAME=VALUE`, or `not NAME=VALUE`. */
			if (n + 6u > sizeof(term))
				return -1;
			memcpy(term, negated ? "not " : "where ", negated ? 4u : 6u);
			memcpy(term + (negated ? 4u : 6u), text + name, colon - (name - from));
			{
				const size_t k = (negated ? 4u : 6u) + colon - (name - from);
				size_t c;

				for (c = negated ? 4u : 6u; c < k; c++)
					if (term[c] >= 'A' && term[c] <= 'Z')
						term[c] = (char)(term[c] - 'A' + 'a');

				term[k] = '=';
				if (put(where, where_cap, &f_used, term, k + 1u, text + from + colon + 1u, n - colon - 1u))
					return -1;
			}
		} else if (put(words, words_cap, &w_used, text + from, n, "", 0u)) {
			return -1;
		}
	}
	return 0;
}
