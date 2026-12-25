/* node/rule_load.h, sec 2068: a rule's id is what it says, a rule's load is
 * counted against it and no other, its windows are an hour and a day, its
 * rows are kept and read back whole, and the verbs list and price them. */
#include "../rule_load.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
static int checks;

static void check_at(int ok, int line, const char *what)
{
	checks++;
	if (!ok) {
		failures++;
		printf("  FAIL rule_load_test.c:%d: %s\n", line, what);
	}
}

#define CHECK(cond, what) check_at((cond) ? 1 : 0, __LINE__, (what))

/* A DAY OF 2026-12-25, at 10:30. */
#define NOW (1798192800u + 1800u)

static size_t ask(const fzn_rule_load_t *t, uint64_t now, fzn_origin_t origin, fzn_verb_t verb, const char *arg,
                  char *reply, size_t cap)
{
	fzn_request_t r;

	memset(&r, 0, sizeof(r));
	r.parsed = verb;
	r.arg = (const uint8_t *)arg;
	r.arg_len = strlen(arg);
	return fzn_rule_load_local(t, now, origin, &r, reply, cap);
}

static void test_ids(void)
{
	static const char A[] = "keep log copy 30d", B[] = "keep log copy 31d";
	uint8_t a[FZN_RULE_ID_LEN], a2[FZN_RULE_ID_LEN], b[FZN_RULE_ID_LEN], n[FZN_RULE_ID_LEN];
	uint8_t back[FZN_RULE_ID_LEN];
	char hex[FZN_RULE_ID_HEX + 1u];

	fzn_rule_id_of(FZN_RULE_RETAIN, A, strlen(A), a);
	fzn_rule_id_of(FZN_RULE_RETAIN, A, strlen(A), a2);
	fzn_rule_id_of(FZN_RULE_RETAIN, B, strlen(B), b);
	fzn_rule_id_of(FZN_RULE_NAMED, A, strlen(A), n);
	CHECK(memcmp(a, a2, sizeof(a)) == 0, "one rule's text gives one id, wherever it is made");
	CHECK(memcmp(a, b, sizeof(a)) != 0, "a rule changed is another id");
	CHECK(memcmp(a, n, sizeof(a)) != 0, "the same words as another class's rule are another id");
	fzn_rule_id_hex(a, hex);
	CHECK(strlen(hex) == FZN_RULE_ID_HEX && fzn_rule_id_parse(hex, strlen(hex), back)
	              && memcmp(back, a, sizeof(a)) == 0,
	      "an id read back from its hex");
	CHECK(!fzn_rule_id_parse(hex, strlen(hex) - 1u, back) && !fzn_rule_id_parse("zz34567890abcdef", 16u, back),
	      "an id a digit short, or not hex, is refused");
}

/* A RULE'S BYTES ARE ITS OWN: two rules counted side by side, each reads
 * what was counted against it and nothing of the other's. */
static void test_counted_apart(void)
{
	static fzn_rule_load_t t;
	uint8_t a[FZN_RULE_ID_LEN], b[FZN_RULE_ID_LEN];
	uint64_t hour[FZN_RULE_COUNTS], day[FZN_RULE_COUNTS];
	const fzn_rule_load_row_t *ra, *rb;

	fzn_rule_id_of(FZN_RULE_RETAIN, "a", 1u, a);
	fzn_rule_id_of(FZN_RULE_RETAIN, "b", 1u, b);
	(void)fzn_rule_load_note(&t, a, FZN_RULE_RETAIN, "keep log copy", 13u, NOW);
	fzn_rule_load_count(&t, a, FZN_RULE_ASKS, 1u, NOW);
	fzn_rule_load_count(&t, a, FZN_RULE_UP, 100u, NOW);
	fzn_rule_load_count(&t, a, FZN_RULE_DOWN, 4000u, NOW);
	fzn_rule_load_count(&t, b, FZN_RULE_SERVED_IN, 7u, NOW);
	fzn_rule_load_count(&t, b, FZN_RULE_SERVED_OUT, 70u, NOW);
	ra = fzn_rule_load_get(&t, a);
	rb = fzn_rule_load_get(&t, b);
	CHECK(ra && rb && t.n == 2u, "each rule counted has its own row");
	fzn_rule_load_window(ra, NOW, hour, day);
	CHECK(ra && hour[FZN_RULE_ASKS] == 1u && hour[FZN_RULE_UP] == 100u && hour[FZN_RULE_DOWN] == 4000u
	              && day[FZN_RULE_DOWN] == 4000u && hour[FZN_RULE_SERVED_IN] == 0u
	              && hour[FZN_RULE_SERVED_OUT] == 0u && ra->totals[FZN_RULE_DOWN] == 4000u,
	      "the first rule reads its asks and bytes, and none of the second's");
	fzn_rule_load_window(rb, NOW, hour, day);
	CHECK(rb && hour[FZN_RULE_SERVED_IN] == 7u && hour[FZN_RULE_SERVED_OUT] == 70u && hour[FZN_RULE_UP] == 0u
	              && hour[FZN_RULE_DOWN] == 0u && rb->cls == FZN_RULE_UNKNOWN,
	      "the second reads what it served, none of the first's, and is unknown until noted");
	CHECK(ra && strcmp(ra->label, "keep log copy") == 0 && ra->cls == FZN_RULE_RETAIN,
	      "a noted rule keeps its class and words");
	fzn_rule_load_free(&t);
}

/* THE WINDOWS: an hour is this one and what of the one before it is within
 * sixty minutes; a day is 24 of them; a count older is in neither. */
static void test_windows(void)
{
	static fzn_rule_load_t t;
	uint8_t a[FZN_RULE_ID_LEN];
	uint64_t hour[FZN_RULE_COUNTS], day[FZN_RULE_COUNTS];
	const uint64_t top = (NOW / 3600u) * 3600u;
	const fzn_rule_load_row_t *r;

	fzn_rule_id_of(FZN_RULE_DEFAULT, "log", 3u, a);
	fzn_rule_load_count(&t, a, FZN_RULE_STORED, 3600u, top - 3600u * 30u); /* a day and more ago */
	fzn_rule_load_count(&t, a, FZN_RULE_STORED, 1000u, top - 3600u * 5u);  /* five hours ago */
	fzn_rule_load_count(&t, a, FZN_RULE_STORED, 3600u, top - 10u);          /* the hour before */
	fzn_rule_load_count(&t, a, FZN_RULE_STORED, 50u, top + 10u);            /* this hour */
	r = fzn_rule_load_get(&t, a);
	/* A QUARTER INTO THIS HOUR: three quarters of the hour before count. */
	fzn_rule_load_window(r, top + 900u, hour, day);
	CHECK(hour[FZN_RULE_STORED] == 50u + 2700u, "the last hour is this one and the part of the one before");
	CHECK(day[FZN_RULE_STORED] == 50u + 3600u + 1000u, "the last day is 24 hours, the older left out");
	CHECK(r && r->totals[FZN_RULE_STORED] == 3600u + 1000u + 3600u + 50u, "the total keeps everything");
	/* READ A DAY LATER, NOTHING COUNTED SINCE: nothing in either window. */
	fzn_rule_load_window(r, top + 86400u + 1u, hour, day);
	CHECK(hour[FZN_RULE_STORED] == 0u && day[FZN_RULE_STORED] == 0u,
	      "a row read a day later holds nothing in its windows, without being moved");
	fzn_rule_load_count(&t, a, FZN_RULE_STORED, 5u, top + 86400u + 1u);
	fzn_rule_load_window(r, top + 86400u + 1u, hour, day);
	CHECK(day[FZN_RULE_STORED] == 5u && hour[FZN_RULE_STORED] == 5u, "and counted then, only the new");
	fzn_rule_load_free(&t);
}

/* KEPT AND READ BACK WHOLE. */
static void test_kept(void)
{
	static fzn_rule_load_t t, back;
	static fzn_rule_load_row_t row;
	static uint8_t bytes[FZN_RULE_LOAD_ROW_BYTES_MAX];
	uint8_t a[FZN_RULE_ID_LEN];
	const fzn_rule_load_row_t *r;
	size_t n;

	fzn_rule_id_of(FZN_RULE_NAMED, "wlan-allow", 10u, a);
	(void)fzn_rule_load_note(&t, a, FZN_RULE_NAMED, "wlan-allow", 10u, NOW);
	fzn_rule_load_count(&t, a, FZN_RULE_DOWN, 12345u, NOW - 7200u);
	fzn_rule_load_count(&t, a, FZN_RULE_LOOP_US, 999u, NOW);
	r = fzn_rule_load_get(&t, a);
	n = fzn_rule_load_pack(r, bytes, sizeof(bytes));
	CHECK(n > 0u && n <= FZN_RULE_LOAD_ROW_BYTES_MAX, "a row packs within its bound");
	CHECK(n && fzn_rule_load_unpack(bytes, n, a, &row) && fzn_rule_load_restore(&back, &row)
	              && memcmp(&back.rows[0].hours, &r->hours, sizeof(r->hours)) == 0
	              && memcmp(back.rows[0].totals, r->totals, sizeof(r->totals)) == 0
	              && back.rows[0].hour == r->hour && back.rows[0].cls == FZN_RULE_NAMED
	              && strcmp(back.rows[0].label, "wlan-allow") == 0 && back.rows[0].first_s == r->first_s
	              && back.rows[0].last_s == r->last_s && !back.rows[0].dirty,
	      "and reads back whole, its hours, totals, class, words and times");
	CHECK(!fzn_rule_load_unpack(bytes, n - 1u, a, &row) && !fzn_rule_load_unpack(bytes, n + 1u, a, &row),
	      "a row a byte short or long is refused");
	CHECK(fzn_rule_load_restore(&back, &row) && back.n == 1u
	              && back.rows[0].totals[FZN_RULE_DOWN] == 2u * 12345u && back.rows[0].dirty,
	      "a row counted already since the start has the kept one added, not a second row");
	fzn_rule_load_free(&t);
	fzn_rule_load_free(&back);
}

/* BOUNDED: past the rows held the least recently counted gives its place,
 * its totals into the evicted ones. */
static void test_bound(void)
{
	static fzn_rule_load_t t;
	uint8_t id[FZN_RULE_ID_LEN];
	uint64_t sum = 0;
	size_t i, k;

	for (i = 0; i <= FZN_RULE_LOAD_ROWS_MAX; i++) {
		fzn_rule_id_of(FZN_RULE_UNKNOWN, &i, sizeof(i), id);
		fzn_rule_load_count(&t, id, FZN_RULE_SERVED_IN, 10u, NOW + i);
	}
	for (i = 0; i < t.n; i++)
		sum += t.rows[i].totals[FZN_RULE_SERVED_IN];
	CHECK(t.n == FZN_RULE_LOAD_ROWS_MAX && t.evictions == 1u, "rows past the bound evict one");
	CHECK(sum + t.evicted[FZN_RULE_SERVED_IN] == 10u * (FZN_RULE_LOAD_ROWS_MAX + 1u),
	      "and the evicted totals keep the table's sum whole");
	k = 0;
	fzn_rule_id_of(FZN_RULE_UNKNOWN, &k, sizeof(k), id);
	CHECK(fzn_rule_load_get(&t, id) == NULL, "the one given up is the least recently counted");
	fzn_rule_load_free(&t);
}

static void test_verbs(void)
{
	static fzn_rule_load_t t;
	static char reply[65536];
	uint8_t a[FZN_RULE_ID_LEN], b[FZN_RULE_ID_LEN];
	char ha[FZN_RULE_ID_HEX + 1u], hb[FZN_RULE_ID_HEX + 1u], arg[64];
	size_t i;

	fzn_rule_id_of(FZN_RULE_RETAIN, "light", 5u, a);
	fzn_rule_id_of(FZN_RULE_RETAIN, "heavy", 5u, b);
	(void)fzn_rule_load_note(&t, a, FZN_RULE_RETAIN, "keep log 1d", 11u, NOW);
	(void)fzn_rule_load_note(&t, b, FZN_RULE_RETAIN, "keep log copy, all", 18u, NOW);
	fzn_rule_load_count(&t, a, FZN_RULE_DOWN, 10u, NOW);
	fzn_rule_load_count(&t, b, FZN_RULE_DOWN, 10000u, NOW);
	fzn_rule_id_hex(a, ha);
	fzn_rule_id_hex(b, hb);
	CHECK(ask(&t, NOW, FZN_ORIGIN_SAME_USER, FZN_VERB_LIST, "rule-load", reply, sizeof(reply)) > 0
	              && strncmp(reply, "ok 2 0 ", 7u) == 0 && strstr(reply, hb) && strstr(reply, ha)
	              && strstr(reply, hb) < strstr(reply, ha),
	      "list rule-load: both rules, the heavier first");
	CHECK(strstr(reply, ",keep%20log%20copy%2c%20all") != NULL, "the words escaped as one field");
	CHECK(ask(&t, NOW, FZN_ORIGIN_SAME_USER, FZN_VERB_LIST, "rule-load 1", reply, sizeof(reply)) > 0
	              && strncmp(reply, "ok 2 1 ", 7u) == 0 && strstr(reply, ha) && !strstr(reply, hb),
	      "from the second, the second alone");
	(void)snprintf(arg, sizeof(arg), "rule-cost %s", hb);
	CHECK(ask(&t, NOW, FZN_ORIGIN_SAME_USER, FZN_VERB_GET, arg, reply, sizeof(reply)) > 0
	              && strncmp(reply, "ok ", 3u) == 0 && strstr(reply, hb) == reply + 3
	              && strstr(reply, " retain 0,0,10000,0,0,0,0,0,0 ") != NULL,
	      "get rule-cost: its class and its day's counts");
	CHECK(ask(&t, NOW, FZN_ORIGIN_SAME_USER, FZN_VERB_GET, "rule-cost 0000000000000000", reply, sizeof(reply)) > 0
	              && strncmp(reply, "error ", 6u) == 0,
	      "a rule nothing was counted for is said to be none");
	CHECK(ask(&t, NOW, FZN_ORIGIN_SAME_USER, FZN_VERB_GET, "rule-cost abc", reply, sizeof(reply)) > 0
	              && strncmp(reply, "malformed ", 10u) == 0
	              && ask(&t, NOW, FZN_ORIGIN_SAME_USER, FZN_VERB_LIST, "rule-load x", reply, sizeof(reply)) > 0
	              && strncmp(reply, "malformed ", 10u) == 0,
	      "an id that is none and a FROM that is no number are refused");
	CHECK(ask(&t, NOW, FZN_ORIGIN_LOCAL, FZN_VERB_LIST, "rule-load", reply, sizeof(reply)) > 0
	              && strncmp(reply, "denied ", 7u) == 0,
	      "another user of the machine is refused");
	CHECK(ask(&t, NOW, FZN_ORIGIN_SAME_USER, FZN_VERB_LIST, "transfer", reply, sizeof(reply)) == 0,
	      "another subject is left to its own verb");
	/* PAGES WITHIN ONE REPLY, each row once. */
	for (i = 0; i < 300u; i++) {
		uint8_t id[FZN_RULE_ID_LEN];

		fzn_rule_id_of(FZN_RULE_UNKNOWN, &i, sizeof(i), id);
		fzn_rule_load_count(&t, id, FZN_RULE_UP, i + 1u, NOW);
	}
	{
		size_t from = 0, seen = 0, total = 0, pages = 0;

		while (pages++ < 100u) {
			char *p;
			size_t got = 0;

			(void)snprintf(arg, sizeof(arg), "rule-load %zu", from);
			if (!ask(&t, NOW, FZN_ORIGIN_SAME_USER, FZN_VERB_LIST, arg, reply, 4096u)
			    || sscanf(reply, "ok %zu", &total) != 1)
				break;
			for (p = strchr(reply + 3, ' '); p && (p = strchr(p + 1, ' ')) != NULL;)
				got++;
			if (!got)
				break;
			seen += got;
			from += got;
		}
		CHECK(total == 302u && seen == 302u, "paged within a small reply, every row once");
	}
	fzn_rule_load_free(&t);
}

int main(void)
{
	test_ids();
	test_counted_apart();
	test_windows();
	test_kept();
	test_bound();
	test_verbs();
	if (failures) {
		printf("rule_load_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("rule_load_test: all %d checks passed\n", checks);
	return 0;
}
