/*
 * A SEARCH FILTER AS A PERSON TYPES IT, sec 1319 and 1324: the words of
 * `where DIM=VALUE` and `not DIM=VALUE` turned into the facet expression a
 * query carries (`search/search.h`'s FILTER). Apart from `search/remote.h`
 * so a client links it with `facet` alone, not the engine.
 */
#ifndef FZN_SEARCH_FILTER_H
#define FZN_SEARCH_FILTER_H

#include <stddef.h>
#include <stdint.h>

#include "../facet/facet.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A FILTER'S MOST TERMS on each side, and alternation members in all. */
#define FZN_SEARCH_FILTER_TERMS 8u
#define FZN_SEARCH_FILTER_MEMBERS 16u

/* A FILTER AS TYPED, sec 1319 and 1324: each word `DIM=VALUE` -- a term a
 * hit must be at, or with NEGATED one it must not -- `DIM=A|B` for any of
 * several; `fzn_search_filter_word` adds one, 1 or 0 for a word that is
 * none or past the room; `fzn_search_filter_encode` writes them as
 * `facet/codec.h`'s canonical encoding (F16-F19), its length, or 0 -- for
 * no term a hit must be at among them (F14) included. The words are
 * borrowed: they must outlive the encode. Shared by fuzznetd's verb and the
 * client, so a filter is typed one way. */
typedef struct fzn_search_filter_words {
	fzn_facet_term_t pos[FZN_SEARCH_FILTER_TERMS], neg[FZN_SEARCH_FILTER_TERMS];
	fzn_facet_node_t members[FZN_SEARCH_FILTER_MEMBERS];
	size_t n_pos, n_neg, n_members;
} fzn_search_filter_words_t;
int fzn_search_filter_word(fzn_search_filter_words_t *f, int negated, const char *w, size_t n);
size_t fzn_search_filter_encode(fzn_search_filter_words_t *f, uint8_t *out, size_t cap);

/* A FILTER FROM A LINE OF WORDS, as the verb and the client take it:
 * `where DIM=VALUE`, `not DIM=VALUE`, in any order, as `out`'s encoding --
 * its length; 0 for any other word, a `where` or `not` with nothing after,
 * or no `where` at all. `line` is borrowed until the call returns. */
size_t fzn_search_filter_line(const char *line, size_t len, uint8_t *out, size_t cap);

/* AN EXCLUSION, sec 1591: words with only `not` terms -- "heron
 * -kind:list" -- select nothing by F14, but beside a search's words they
 * take from the words' hits. `fzn_search_filter_exclude_encode` writes the
 * `not` terms as an expression of their own, the one a query's EXCLUDE
 * carries: its length, or 0 where `f` has a term it keeps (then the
 * `not` terms ride in FILTER) or none at all. `fzn_search_filter_line_parts`
 * reads a line as `fzn_search_filter_line` does into whichever fits --
 * FILTER where a term is kept, EXCLUDE where only `not` terms are, the
 * other's length 0: 1, or 0 for a line that is no filter. */
size_t fzn_search_filter_exclude_encode(fzn_search_filter_words_t *f, uint8_t *out, size_t cap);
int fzn_search_filter_line_parts(const char *line, size_t len, uint8_t *keep, size_t keep_cap, size_t *keep_len,
                                 uint8_t *drop, size_t drop_cap, size_t *drop_len);

/* A SEARCH AS A PERSON TYPES IT, sec 1588: `text` split into the words
 * searched and the filter, the one rule every client reads it by -- a term
 * `NAME:VALUE` (NAME letters and _, in either case and written lowered,
 * sec 1596; VALUE one byte or more, as typed) is `where NAME=VALUE`, `-NAME:VALUE` is `not NAME=VALUE`, and anything else is a
 * word, so "10:30" stays one. `words` the words, single-spaced; `where`
 * the filter as `fzn_rpc_search_fetch_where` takes it; either may come out
 * empty. 0, or -1 for a buffer too small or a NULL. */
int fzn_search_filter_typed(const char *text, char *words, size_t words_cap, char *where, size_t where_cap);

/* THE DIMENSIONS A SPAN ORDERS, sec 1585: `DIM=LO..HI` (either end empty
 * for open, both inclusive) is a RANGE under the dimension's root, and
 * answered only over these -- the library's numbers, each in natural order
 * -- by the same table on every host. `*count` its length. */
const fzn_facet_dimension_t *fzn_search_dimensions(size_t *count);

/* WHAT A FILTER NAMES, sec 1468: a query's filter read once, so a store
 * tags a hit first with the facets the filter asks about -- a hit holds
 * FZN_SEARCH_FACETS_MAX, and one filled in a store's own order can leave
 * off the very facet the filter selects by, dropping an item that holds
 * it. `fzn_search_filter_named_read` decodes `filter` (none, or one that
 * does not decode, names nothing); `fzn_search_filter_names` is 1 where a
 * term on either side names dimension `dim` -- and, `value` not NULL,
 * that value: a node, an alternation's member, or any value of a RANGE's
 * dimension, which only evaluation can order. `filter` is borrowed while
 * `f` is used. */
typedef struct fzn_search_filter_named {
	fzn_facet_term_t pos[FZN_SEARCH_FILTER_TERMS], neg[FZN_SEARCH_FILTER_TERMS];
	fzn_facet_node_t members[FZN_SEARCH_FILTER_MEMBERS];
	fzn_facet_expr_t expr;
	int any;
} fzn_search_filter_named_t;
void fzn_search_filter_named_read(fzn_search_filter_named_t *f, const uint8_t *filter, size_t len);
int fzn_search_filter_names(const fzn_search_filter_named_t *f, const char *dim, size_t dim_len, const char *value,
                            size_t value_len);

#ifdef __cplusplus
}
#endif

#endif /* FZN_SEARCH_FILTER_H */
