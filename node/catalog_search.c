/* The library's files as a store of the one search: catalog_search.h, sec 1299. */
#include "catalog_search.h"

#include <stdint.h>
#include <string.h>

#include "../search/filter.h"

static int named(const fzn_node_catalog_entry_t *e, const char *name, size_t len)
{
	return e->name_len == len && memcmp(e->name, name, len) == 0;
}

/* WHAT THE WORDS READ, sec 1453's correction of sec 1447: a file's name and
 * kind, and what it says of itself in words (sec 1447's names) -- so music
 * is found by its artist or album and a photograph by its camera -- and the
 * key a host heard (sec 1457), "8A Am", by its wheel's place or its name.
 * Numbers, sizes, places and times -- a tempo among them -- are facets to
 * filter by, not words to find. */
static int searched(const fzn_node_catalog_entry_t *e)
{
	/* AND A PERSON'S WORD ON ONE (sec 1715). */
	static const char *const words[] = { "name", "kind", "title", "artist", "album",
		                             "album_artist", "genre", "composer", "camera", "key",
		                             "said/title", "said/artist", "said/album",
		                             "said/album_artist", "said/genre", "said/composer" };
	size_t i;

	for (i = 0; i < sizeof(words) / sizeof(words[0]); i++)
		if (named(e, words[i], strlen(words[i])))
			return 1;
	return 0;
}

/* THE FILE'S NAME, a live `name` claim about `entity`: 1 with `*name`,
 * `*len`, borrowed from `c`, or 0. */
static int name_of(const fzn_node_catalog_t *c, const uint8_t *entity, const uint8_t **name, size_t *len)
{
	static fzn_catalog_assertion_t about[256];
	const size_t n = fzn_node_catalog_assertions(c, entity, about, sizeof(about) / sizeof(about[0]));
	size_t k;

	for (k = 0; k < n; k++)
		if (about[k].live && about[k].name_len == 4u && memcmp(about[k].name, "name", 4u) == 0
		    && about[k].value_len) {
			*name = about[k].value;
			*len = about[k].value_len;
			return 1;
		}
	return 0;
}

/* ITS FACETS, sec 1331: the file's live claims, each a dimension and its
 * value as the catalogue keeps them -- `kind` first, then those the
 * query's filter names (sec 1468), then the rest while the hit has room
 * (FZN_SEARCH_FACETS_MAX) -- so a search filters the library by the
 * dimensions `facet` was made for. Its name is no facet: the words find
 * it. */
static void facets_of(const fzn_node_catalog_t *c, const uint8_t *entity, const fzn_search_filter_named_t *d,
                      const fzn_search_filter_named_t *x, fzn_search_hit_t *h)
{
	static fzn_catalog_assertion_t about[256];
	const size_t n = fzn_node_catalog_assertions(c, entity, about, sizeof(about) / sizeof(about[0]));
	size_t k;
	int pass;

	for (pass = 0; pass < 3; pass++)
		for (k = 0; k < n; k++) {
			const int kind = about[k].name_len == 4u && memcmp(about[k].name, "kind", 4u) == 0;
			/* ASKED BY THE FILTER OR THE EXCLUSION (sec 1591): either
			 * must see the claim it weighs. */
			const int asked = !kind
			                  && (fzn_search_filter_names(d, (const char *)about[k].name, about[k].name_len, NULL, 0u)
			                      || fzn_search_filter_names(x, (const char *)about[k].name, about[k].name_len, NULL,
			                                                 0u));
			char dim[FZN_SEARCH_FACET_DIM_MAX + 1u];

			if (!about[k].live || (pass == 0) != kind || (pass == 1) != asked
			    || (about[k].name_len == 4u && !memcmp(about[k].name, "name", 4u))
			    || about[k].name_len > FZN_SEARCH_FACET_DIM_MAX || about[k].value_len > FZN_SEARCH_FACET_VALUE_MAX)
				continue;
			memcpy(dim, about[k].name, about[k].name_len);
			dim[about[k].name_len] = '\0';
			(void)fzn_search_facet_add(h, dim, (const char *)about[k].value, about[k].value_len);
		}
}

/* THE ENTRY A LISTING SHOWS ITS FILE BY (sec 1582): the first live one the
 * words would read, so each file is emitted once however many claims it
 * has. */
static int first_shown(const fzn_node_catalog_t *c, size_t i)
{
	size_t j = c->entries[i].same_entity;

	for (; j != SIZE_MAX && j < c->count; j = c->entries[j].same_entity)
		if (c->entries[j].live && c->entries[j].value_len && searched(&c->entries[j]))
			return 0;
	return 1;
}

int fzn_node_catalog_search(void *ctx, const fzn_search_query_t *q, const uint8_t *asker, fzn_search_emit_t emit,
                            void *emit_ctx)
{
	const fzn_node_catalog_t *c = ctx;
	static fzn_search_filter_named_t dims, excluded;
	size_t i;

	if (!c || !q || !emit)
		return 0;
	/* NOTHING FOR A CONTACT, nor within a conversation (sec 1400): a
	 * library file is in none. */
	if (asker || q->within)
		return 1;
	fzn_search_filter_named_read(&dims, q->filter, q->filter_len);
	fzn_search_filter_named_read(&excluded, q->exclude, q->exclude_len);
	for (i = 0; i < c->count; i++) {
		const fzn_node_catalog_entry_t *e = &c->entries[i];
		const uint8_t *shown;
		size_t shown_len;
		fzn_search_hit_t h;
		unsigned s;

		if (!e->live || !e->value_len || !searched(e))
			continue;
		/* A LISTING, sec 1582: every file once, scored alike, the filter
		 * choosing which; its facets are what it is chosen by. */
		s = q->words.n ? fzn_search_score(&q->words, (const char *)e->value, e->value_len)
		               : (unsigned)first_shown(c, i);
		if (!s)
			continue;
		memset(&h, 0, sizeof(h));
		memcpy(h.store, "files", 6u);
		memcpy(h.key, e->entity, 32u);
		h.key_len = 32u;
		h.score = s;
		/* SHOWN BY ITS NAME, whichever claim was found. */
		if (!name_of(c, e->entity, &shown, &shown_len)) {
			shown = e->value;
			shown_len = e->value_len;
		}
		fzn_search_snippet(q, (const char *)shown, shown_len, &h);
		facets_of(c, e->entity, &dims, &excluded, &h);
		if (!emit(emit_ctx, &h))
			return 1;
	}
	return 1;
}
