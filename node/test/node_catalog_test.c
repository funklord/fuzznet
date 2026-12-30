/* node node_catalog_test -- the catalogue as a node's journal says it, sec
 * 633: an issuer's latest record of an attribute stands, a retraction takes
 * it back, an older record changes nothing, and who holds a file is read as
 * `catalog/` reads it. */

#include "../catalog.h"
#include "../catalog_search.h"
#include "../../search/filter.h"
#include "../../search/remote.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                    \
	do {                                                                                 \
		checks++;                                                                    \
		if (!(cond)) {                                                               \
			failures++;                                                          \
			fprintf(stderr, "  FAIL node_catalog_test.c:%d: %s\n", __LINE__, what); \
		}                                                                            \
	} while (0)

static fzn_node_catalog_t cat;

/* An ATTRIBUTE body: `name` = `value`, a label each host may hold. */
static size_t attribute(const char *name, const char *value, uint8_t *out, size_t cap)
{
	fzn_catalog_assertion_t a;
	size_t len = 0;

	memset(&a, 0, sizeof(a));
	a.name = (const uint8_t *)name;
	a.name_len = strlen(name);
	a.value = (const uint8_t *)value;
	a.value_len = strlen(value);
	a.attr_class = FZN_CATALOG_LABEL;
	a.scope = FZN_CATALOG_ESTATE;
	a.merge = FZN_CATALOG_DISTINCT;
	a.capability = FZN_CATALOG_CAP_HOLDER;
	return fzn_catalog_attribute_encode(&a, out, cap, &len) == FZN_CATALOG_OK ? len : 0u;
}

static size_t holders_of(const uint8_t *entity)
{
	static fzn_catalog_assertion_t set[16];
	fzn_catalog_issuer_t who[4];
	size_t n = fzn_node_catalog_assertions(&cat, entity, set, 16u), count = 0, dropped = 0;

	if (fzn_catalog_holders(set, n, entity, 32u, who, 4u, &count, &dropped) != FZN_CATALOG_OK)
		return 99u;
	return count;
}

static uint8_t gone[32];

static int gone_issuer(const uint8_t issuer[32])
{
	return !memcmp(issuer, gone, 32u);
}

static void test_the_latest_record_stands(void)
{
	uint8_t a[32], b[32], song[32], body[256];
	fzn_catalog_assertion_t set[8];
	size_t len, n;

	memset(a, 0xaa, sizeof(a));
	memset(b, 0xbb, sizeof(b));
	memset(song, 0x50, sizeof(song));
	fzn_node_catalog_init(&cat);
	len = attribute("name", "first", body, sizeof(body));
	CHECK(len && fzn_node_catalog_take(&cat, a, song, 5u, FZN_CATALOG_ATTRIBUTE_KIND, body, len)
	                     == FZN_NODE_CATALOG_OK,
	      "an attribute was not taken");
	len = attribute("name", "second", body, sizeof(body));
	CHECK(fzn_node_catalog_take(&cat, a, song, 7u, FZN_CATALOG_ATTRIBUTE_KIND, body, len)
	              == FZN_NODE_CATALOG_OK,
	      "a later attribute was not taken");
	len = attribute("name", "older", body, sizeof(body));
	CHECK(fzn_node_catalog_take(&cat, a, song, 6u, FZN_CATALOG_ATTRIBUTE_KIND, body, len)
	              == FZN_NODE_CATALOG_ERR_STALE,
	      "an older record replaced a later one");
	n = fzn_node_catalog_assertions(&cat, song, set, 8u);
	CHECK(n == 1u && set[0].live && set[0].value_len == 6u
	              && memcmp(set[0].value, "second", 6u) == 0,
	      "the latest value did not stand alone");
	len = attribute("name", "mine", body, sizeof(body));
	(void)fzn_node_catalog_take(&cat, b, song, 2u, FZN_CATALOG_ATTRIBUTE_KIND, body, len);
	CHECK(fzn_node_catalog_assertions(&cat, song, set, 8u) == 2u && holders_of(song) == 2u,
	      "two issuers' assertions were not two holders");
	CHECK(fzn_node_catalog_take(&cat, a, song, 8u, FZN_CATALOG_RETRACT_KIND,
	                            (const uint8_t *)"name", 4u)
	                      == FZN_NODE_CATALOG_OK
	              && holders_of(song) == 1u,
	      "a retraction did not take the issuer's assertion back");
	/* A HOST TAKEN OUT holds nothing for anybody; what it called the file stands. */
	cat.issuer_gone = gone_issuer;
	memcpy(gone, b, 32u);
	CHECK(holders_of(song) == 0u && fzn_node_catalog_assertions(&cat, song, set, 8u) == 2u && set[1].live
	              && set[1].value_len == 4u && !memcmp(set[1].value, "mine", 4u),
	      "a host out of the estate still holds a file, or its name went with it");
	gone[0] ^= 1u;
	CHECK(holders_of(song) == 1u, "one that is in it does not");
	/* NOR DOES WHAT IT MEASURED STAND, sec 2213: another holder does it again. */
	{
		uint8_t other[32];
		const size_t was = cat.live;

		memset(other, 0x5a, sizeof(other));
		len = attribute("printed", "1", body, sizeof(body));
		CHECK(fzn_node_catalog_take(&cat, b, other, 20u, FZN_CATALOG_ATTRIBUTE_KIND, body, len) == FZN_NODE_CATALOG_OK
		              && fzn_node_catalog_assertions(&cat, other, set, 8u) == 1u && set[0].live
		              && fzn_node_catalog_live(&cat) == was + 1u,
		      "what a host of the estate measured does not stand");
		gone[0] ^= 1u;
		CHECK(fzn_node_catalog_assertions(&cat, other, set, 8u) == 1u && !set[0].live && fzn_node_catalog_live(&cat) == was,
		      "what a host taken out measured of a file still counts");
		gone[0] ^= 1u;
	}
	cat.issuer_gone = NULL;
	len = attribute("name", "back", body, sizeof(body));
	CHECK(fzn_node_catalog_take(&cat, a, song, 7u, FZN_CATALOG_ATTRIBUTE_KIND, body, len)
	                      == FZN_NODE_CATALOG_ERR_STALE
	              && holders_of(song) == 1u,
	      "a record from before the retraction brought it back");
	CHECK(fzn_node_catalog_take(&cat, a, song, 9u, 0x36u, body, len)
	              == FZN_NODE_CATALOG_ERR_MALFORMED,
	      "a record of another kind was taken");
}

/* A LIBRARY, sec 953: 20000 files of three attributes each, held by two
 * hosts, every one kept and found -- a fixed 1024 listed about 340 files.
 * Retracting a third of the names leaves them counted dead; a later record
 * of an entry changes it in place. */
#define LIBRARY 20000u

static void test_a_library_is_kept_whole(void)
{
	static const char *const NAMES[] = { "name", "kind", "duration" };
	uint8_t a[32], b[32], file[32], body[256];
	fzn_catalog_assertion_t set[8], one;
	size_t i, k, len, wrong = 0, live = 0;
	char value[32];

	fzn_node_catalog_free(&cat);
	memset(a, 0xaa, sizeof(a));
	memset(b, 0xbb, sizeof(b));
	memset(file, 0, sizeof(file));
	for (i = 0; i < LIBRARY; i++) {
		memcpy(file, &i, sizeof(i));
		for (k = 0; k < 3u; k++) {
			snprintf(value, sizeof(value), "%s%zu", NAMES[k], i);
			len = attribute(NAMES[k], value, body, sizeof(body));
			wrong += fzn_node_catalog_take(&cat, i % 2u ? a : b, file, i + 1u,
			                               FZN_CATALOG_ATTRIBUTE_KIND, body, len)
			         != FZN_NODE_CATALOG_OK;
		}
	}
	CHECK(wrong == 0u && cat.count == 3u * LIBRARY && cat.live == 3u * LIBRARY,
	      "a library past any table was not kept whole");
	for (i = 0; i < LIBRARY; i += 3u) {
		memcpy(file, &i, sizeof(i));
		wrong += fzn_node_catalog_take(&cat, i % 2u ? a : b, file, i + 2u,
		                               FZN_CATALOG_RETRACT_KIND, (const uint8_t *)"name", 4u)
		         != FZN_NODE_CATALOG_OK;
	}
	for (i = 0; i < LIBRARY; i++) {
		memcpy(file, &i, sizeof(i));
		snprintf(value, sizeof(value), "kind%zu", i);
		if (fzn_node_catalog_count_of(&cat, file) != 3u
		    || fzn_node_catalog_assertions(&cat, file, set, 8u) != 3u
		    || set[0].name_len != 4u || memcmp(set[0].name, "name", 4u) != 0
		    || set[0].live != (i % 3u != 0u) || set[1].value_len != strlen(value)
		    || memcmp(set[1].value, value, set[1].value_len) != 0)
			wrong++;
	}
	for (i = 0; i < cat.count; i++) {
		fzn_node_catalog_assertion_at(&cat, i, &one);
		live += one.live != 0;
	}
	CHECK(wrong == 0u && cat.count == 3u * LIBRARY && cat.live == live
	              && live == 3u * LIBRARY - (LIBRARY + 2u) / 3u,
	      "a file's entries were not found by it, in order, or the live count drifted");
	/* THE FIRST `cap` TAKEN, when fewer are asked for than there are. */
	memset(file, 0, sizeof(file));
	i = 7u;
	memcpy(file, &i, sizeof(i));
	memset(set, 0, sizeof(set));
	CHECK(fzn_node_catalog_assertions(&cat, file, set, 2u) == 2u && set[0].name_len == 4u
	              && memcmp(set[0].name, "name", 4u) == 0 && set[1].name_len == 4u
	              && memcmp(set[1].name, "kind", 4u) == 0 && !set[2].name,
	      "a short read of a file's entries was not its first ones");
	fzn_node_catalog_free(&cat);
}

/* THE LIBRARY'S FILES AS A SEARCH STORE, sec 1299: a file by its name or
 * its kind, keyed by its root and shown by its name; one file once, though
 * two hosts claim it; a retracted name not found; a contact told nothing. */
static void test_the_files_are_searched(void)
{
	static fzn_search_hit_t hits[FZN_SEARCH_K_MAX];
	fzn_search_store_t store = { "files", fzn_node_catalog_search, &cat, 1 };
	fzn_search_query_t q;
	uint8_t a[32], b[32], song[32], talk[32], body[512];
	size_t len, count = 0;
	int more = 0;

	fzn_node_catalog_init(&cat);
	memset(a, 0xa1, sizeof(a));
	memset(b, 0xb2, sizeof(b));
	memset(song, 0x50, sizeof(song));
	memset(talk, 0x70, sizeof(talk));
	len = attribute("name", "Harbour Lights.ogg", body, sizeof(body));
	CHECK(len && fzn_node_catalog_take(&cat, a, song, 1u, FZN_CATALOG_ATTRIBUTE_KIND, body, len) == FZN_NODE_CATALOG_OK
	              && fzn_node_catalog_take(&cat, b, song, 1u, FZN_CATALOG_ATTRIBUTE_KIND, body, len)
	                         == FZN_NODE_CATALOG_OK,
	      "fixture: a song both hosts name");
	len = attribute("kind", "audio/ogg", body, sizeof(body));
	CHECK(len && fzn_node_catalog_take(&cat, a, song, 2u, FZN_CATALOG_ATTRIBUTE_KIND, body, len) == FZN_NODE_CATALOG_OK,
	      "fixture: its kind");
	len = attribute("name", "harbour tour.webm", body, sizeof(body));
	CHECK(len && fzn_node_catalog_take(&cat, a, talk, 3u, FZN_CATALOG_ATTRIBUTE_KIND, body, len) == FZN_NODE_CATALOG_OK
	              && fzn_node_catalog_take(&cat, a, talk, 4u, FZN_CATALOG_RETRACT_KIND, (const uint8_t *)"name", 4u)
	                         == FZN_NODE_CATALOG_OK,
	      "fixture: a talk whose name was taken back");

	CHECK(fzn_search_query_init(&q, "harbour", 7u, 10u)
	              && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 1u
	              && hits[0].key_len == 32u && !memcmp(hits[0].key, song, 32u)
	              && !strcmp(hits[0].snippet, "Harbour Lights.ogg") && hits[0].time_ms == 0u,
	      "a file was not found once by its name, keyed by its root, or a retracted name was");
	CHECK(fzn_search_query_init(&q, "ogg", 3u, 10u) && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more)
	              && count == 1u && !strcmp(hits[0].snippet, "Harbour Lights.ogg"),
	      "a file found by its kind was not shown by its name");
	CHECK(fzn_search_query_init(&q, "harbour", 7u, 10u) && fzn_search_run(&store, 1u, &q, a, hits, &count, &more)
	              && count == 0u,
	      "a contact was answered this user's library");
	/* ITS CLAIMS AS FACETS, sec 1331: the song's kind tags its hit, its name
	 * does not. */
	CHECK(fzn_search_query_init(&q, "harbour", 7u, 10u) && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more)
	              && count == 1u && hits[0].n_facets == 1u && !strcmp(hits[0].facets[0].dim, "kind")
	              && !strcmp(hits[0].facets[0].value, "audio/ogg"),
	      "a file's kind did not tag its hit, or its name did");
	/* WHAT A FILE SAYS OF ITSELF IS FOUND TOO (sec 1447): the song by its
	 * artist, once, shown by its name; a year is no word to find. */
	len = attribute("artist", "Bill Evans", body, sizeof(body));
	CHECK(len && fzn_node_catalog_take(&cat, a, song, 5u, FZN_CATALOG_ATTRIBUTE_KIND, body, len) == FZN_NODE_CATALOG_OK,
	      "fixture: its artist");
	len = attribute("year", "1961", body, sizeof(body));
	CHECK(len && fzn_node_catalog_take(&cat, a, song, 6u, FZN_CATALOG_ATTRIBUTE_KIND, body, len) == FZN_NODE_CATALOG_OK,
	      "fixture: its year");
	CHECK(fzn_search_query_init(&q, "evans", 5u, 10u) && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more)
	              && count == 1u && !memcmp(hits[0].key, song, 32u) && !strcmp(hits[0].snippet, "Harbour Lights.ogg"),
	      "a file was not found by its artist, once, shown by its name");
	CHECK(fzn_search_query_init(&q, "1961", 4u, 10u) && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more)
	              && count == 0u,
	      "a year was found as a word");
	/* AND BY THE KEY A HOST HEARD, sec 1457, its tempo no word. */
	len = attribute("key", "8A Am", body, sizeof(body));
	CHECK(len && fzn_node_catalog_take(&cat, a, song, 7u, FZN_CATALOG_ATTRIBUTE_KIND, body, len) == FZN_NODE_CATALOG_OK,
	      "fixture: its key");
	len = attribute("bpm", "128.00", body, sizeof(body));
	CHECK(len && fzn_node_catalog_take(&cat, a, song, 8u, FZN_CATALOG_ATTRIBUTE_KIND, body, len) == FZN_NODE_CATALOG_OK,
	      "fixture: its tempo");
	CHECK(fzn_search_query_init(&q, "8a", 2u, 10u) && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more)
	              && count == 1u && !memcmp(hits[0].key, song, 32u),
	      "a file was not found by the key heard");
	CHECK(fzn_search_query_init(&q, "128.00", 6u, 10u) && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more)
	              && count == 0u,
	      "a tempo was found as a word");
	/* A FILTER'S DIMENSIONS FIRST, sec 1468: the song holds kind, artist,
	 * year, key and tempo, one more than a hit carries; unfiltered its
	 * tempo is the one left off, and a filter naming it brings it on. */
	{
		static uint8_t filter[FZN_SEARCH_FILTER_MAX];
		const char line[] = "where bpm=128.00";
		size_t i, flen;
		int tempo = 0;

		CHECK(fzn_search_query_init(&q, "harbour", 7u, 10u)
		              && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 1u
		              && hits[0].n_facets == FZN_SEARCH_FACETS_MAX && strcmp(hits[0].facets[3].dim, "bpm"),
		      "fixture: unfiltered, the tempo is past the hit's facets");
		flen = fzn_search_filter_line(line, sizeof(line) - 1u, filter, sizeof(filter));
		CHECK(flen && fzn_search_query_init(&q, "harbour", 7u, 10u), "fixture: a filter on the tempo");
		q.filter = filter;
		q.filter_len = flen;
		CHECK(fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 1u, "the filtered search ran");
		for (i = 0; count && i < hits[0].n_facets; i++)
			tempo |= !strcmp(hits[0].facets[i].dim, "bpm") && !strcmp(hits[0].facets[i].value, "128.00");
		CHECK(tempo && !strcmp(hits[0].facets[0].dim, "kind"),
		      "a claim the filter names was left off the hit, so the filter could never see it");
	}
	/* A LISTING, sec 1582: no words and a filter -- a kind alone -- gives
	 * every file of that kind once, however many claims it has; a file of
	 * another kind not; and both, where the filter names both. */
	{
		static fzn_search_ask_t ask;
		static uint8_t filter[FZN_SEARCH_FILTER_MAX];
		uint8_t photo[32];
		size_t flen;

		memset(photo, 0x60, sizeof(photo));
		len = attribute("name", "pier.jpg", body, sizeof(body));
		CHECK(len && fzn_node_catalog_take(&cat, a, photo, 9u, FZN_CATALOG_ATTRIBUTE_KIND, body, len)
		                     == FZN_NODE_CATALOG_OK,
		      "fixture: a photograph");
		len = attribute("kind", "image/jpeg", body, sizeof(body));
		CHECK(len && fzn_node_catalog_take(&cat, a, photo, 10u, FZN_CATALOG_ATTRIBUTE_KIND, body, len)
		                     == FZN_NODE_CATALOG_OK,
		      "fixture: its kind");
		flen = fzn_search_filter_line("where kind=audio/ogg", 20u, filter, sizeof(filter));
		CHECK(flen && fzn_search_query_init(&ask.query, "", 0u, 10u) && fzn_search_ask_filter(&ask, filter, flen),
		      "fixture: a listing of a kind");
		CHECK(fzn_search_run(&store, 1u, &ask.query, NULL, hits, &count, &more) && count == 1u
		              && !memcmp(hits[0].key, song, 32u) && !strcmp(hits[0].snippet, "Harbour Lights.ogg")
		              && hits[0].score == 1u,
		      "a kind listed alone was not every file of it once, shown by its name");
		flen = fzn_search_filter_line("where kind=audio/ogg|image/jpeg", 31u, filter, sizeof(filter));
		CHECK(flen && fzn_search_query_init(&ask.query, "", 0u, 10u) && fzn_search_ask_filter(&ask, filter, flen)
		              && fzn_search_run(&store, 1u, &ask.query, NULL, hits, &count, &more) && count == 2u,
		      "a listing of two kinds did not give each named file once");
		CHECK(fzn_search_run(&store, 1u, &ask.query, a, hits, &count, &more) && count == 0u,
		      "a contact was listed this user's library");
		/* BY A SPAN, sec 1585: the song's tempo, 128.00, within 120..130
		 * and not within 129..; a span over a dimension with no order
		 * here refused. */
		flen = fzn_search_filter_line("where bpm=120..130", 18u, filter, sizeof(filter));
		CHECK(flen && fzn_search_query_init(&ask.query, "", 0u, 10u) && fzn_search_ask_filter(&ask, filter, flen)
		              && fzn_search_run(&store, 1u, &ask.query, NULL, hits, &count, &more) && count == 1u
		              && !memcmp(hits[0].key, song, 32u),
		      "a tempo within a span was not listed");
		flen = fzn_search_filter_line("where bpm=129..", 15u, filter, sizeof(filter));
		CHECK(flen && fzn_search_query_init(&ask.query, "", 0u, 10u) && fzn_search_ask_filter(&ask, filter, flen)
		              && fzn_search_run(&store, 1u, &ask.query, NULL, hits, &count, &more) && count == 0u,
		      "a tempo below a span was listed");
		flen = fzn_search_filter_line("where loudness=1..2", 19u, filter, sizeof(filter));
		CHECK(flen && !fzn_search_ask_filter(&ask, filter, flen), "a span over an unordered dimension was taken");
		/* AN EXCLUSION BESIDE WORDS, sec 1591: "harbour" finds the song;
		 * with its own kind excluded nothing, with another's the song. */
		{
			uint8_t keep[FZN_SEARCH_FILTER_MAX], drop[FZN_SEARCH_FILTER_MAX];
			size_t keep_len = 0, drop_len = 0;

			CHECK(fzn_search_filter_line_parts("not kind=audio/ogg", 18u, keep, sizeof(keep), &keep_len, drop,
			                                   sizeof(drop), &drop_len)
			              && !keep_len && drop_len && fzn_search_query_init(&ask.query, "harbour", 7u, 10u)
			              && fzn_search_ask_filter(&ask, NULL, 0u) && fzn_search_ask_exclude(&ask, drop, drop_len)
			              && fzn_search_run(&store, 1u, &ask.query, NULL, hits, &count, &more) && count == 0u,
			      "a file of an excluded kind was found by its words");
			CHECK(fzn_search_filter_line_parts("not kind=image/jpeg", 19u, keep, sizeof(keep), &keep_len, drop,
			                                   sizeof(drop), &drop_len)
			              && fzn_search_query_init(&ask.query, "harbour", 7u, 10u)
			              && fzn_search_ask_exclude(&ask, drop, drop_len)
			              && fzn_search_run(&store, 1u, &ask.query, NULL, hits, &count, &more) && count == 1u
			              && !memcmp(hits[0].key, song, 32u),
			      "a file found by its words was taken out by another kind's exclusion");
			CHECK(fzn_search_query_init(&ask.query, "", 0u, 10u) && fzn_search_ask_exclude(&ask, drop, drop_len)
			              && !fzn_search_run(&store, 1u, &ask.query, NULL, hits, &count, &more),
			      "an exclusion with no words ran");
		}
	}
	fzn_node_catalog_free(&cat);
}

static void test_the_suite_can_tell_pass_from_fail(void)
{
	int before = failures;

	CHECK(0, "deliberate");
	CHECK(failures == before + 1, "a failure counts");
	failures = before;
	checks -= 1;
}

int main(void)
{
	test_the_suite_can_tell_pass_from_fail();
	test_the_latest_record_stands();
	test_a_library_is_kept_whole();
	test_the_files_are_searched();
	if (failures) {
		fprintf(stderr, "node node_catalog_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("node node_catalog_test: all %d checks passed\n", checks);
	return 0;
}
