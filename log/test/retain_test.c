/* retain_test -- the prune and keep rules: their lines, and the plan over a
 * program's closed segments. sec 460. Entries by level and subsystem, and
 * the walk over them, sec 474. */

#include "../retain.h"
#include "../thin.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                      \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL retain_test.c:%d: %s\n", __LINE__, what);      \
		}                                                                              \
	} while (0)

#define DAY (86400ull * 1000000ull)

static fzn_retain_rule_t rule(const char *line)
{
	fzn_retain_rule_t r;

	if (fzn_retain_parse(line, strlen(line), &r) != FZN_RETAIN_OK)
		memset(&r, 0, sizeof(r));
	return r;
}

/* Which of `n` go, as a string of 0 and 1 in the segments' own order. */
static const char *plan(const fzn_retain_segment_t *s, size_t n, const fzn_retain_rule_t *r,
                        size_t nr, uint64_t now)
{
	static char out[64];
	uint8_t gone[16];
	size_t i;

	if (fzn_retain_plan("netcfgd", s, n, r, nr, now, gone) != FZN_RETAIN_OK)
		return "refused";
	for (i = 0; i < n; i++)
		out[i] = (char)('0' + gone[i]);
	out[n] = '\0';
	return out;
}

static void test_lines(void)
{
	fzn_retain_rule_t r;

	CHECK(fzn_retain_parse("prune * age 30d", 15u, &r) == FZN_RETAIN_OK
	              && r.kind == FZN_RETAIN_PRUNE && strcmp(r.program, "*") == 0
	              && r.limit == FZN_RETAIN_AGE && r.value == 30u * DAY,
	      "prune every program older than 30 days");
	CHECK(fzn_retain_parse("keep netcfgd size 100M\n", 23u, &r) == FZN_RETAIN_OK
	              && r.kind == FZN_RETAIN_KEEP && strcmp(r.program, "netcfgd") == 0
	              && r.limit == FZN_RETAIN_SIZE && r.value == 100u * 1024u * 1024u,
	      "keep netcfgd's newest 100 MiB, with its newline");
	CHECK(fzn_retain_parse("prune fuzznetd count 5", 22u, &r) == FZN_RETAIN_OK
	              && r.limit == FZN_RETAIN_COUNT && r.value == 5u,
	      "prune past fuzznetd's newest 5 segments");
	CHECK(fzn_retain_parse("prune * age 90", 14u, &r) == FZN_RETAIN_OK
	              && r.value == 90u * 1000000u,
	      "a bare age is seconds");
	{
		static const char *const BAD[] = {
			"trim * age 1d",         "prune * age",           "prune * age 1d extra",
			"prune * count 5d",      "prune * size 5d",       "prune * age 5K",
			"prune a/b age 1d",      "prune * age 99999999999999999999d",
			"prune * age d",         "",                      "prune * weight 1",
		};
		size_t i;
		int all = 1;

		for (i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++)
			all = all && fzn_retain_parse(BAD[i], strlen(BAD[i]), &r) == FZN_RETAIN_ERR_MALFORMED;
		CHECK(all, "an unknown kind or limit, a missing or extra word, a unit the limit does "
		           "not take, a slash in the program, an overflow and an empty line are refused");
	}
}

static void test_plans(void)
{
	const uint64_t now = 100u * DAY;
	/* Closed 1, 5 and 10 days ago, 100 bytes each, oldest first. */
	const fzn_retain_segment_t s[3] = { { now - (10u * DAY), 100u },
		                            { now - (5u * DAY), 100u },
		                            { now - (1u * DAY), 100u } };
	fzn_retain_rule_t r[3];

	memset(r, 0, sizeof(r));
	CHECK(strcmp(plan(s, 3u, r, 0u, now), "000") == 0, "no rules, nothing goes");
	r[0] = rule("prune * age 7d");
	CHECK(strcmp(plan(s, 3u, r, 1u, now), "100") == 0,
	      "prune older than 7 days takes the ten-day-old segment");
	/* THE HOLDER'S EXAMPLE: keep expands. */
	r[1] = rule("keep * age 30d");
	CHECK(strcmp(plan(s, 3u, r, 2u, now), "000") == 0,
	      "with keep 30 days beside it, the ten-day-old segment stays: keep expands");
	r[0] = rule("prune * count 2");
	CHECK(strcmp(plan(s, 3u, r, 1u, now), "100") == 0, "prune past the newest two");
	r[0] = rule("prune * size 150");
	CHECK(strcmp(plan(s, 3u, r, 1u, now), "100") == 0,
	      "prune past the newest 150 bytes keeps the segment straddling the limit");
	/* EVERY PRUNE RULE APPLIES: the strictest decides. */
	r[0] = rule("prune * age 30d");
	r[1] = rule("prune * count 1");
	CHECK(strcmp(plan(s, 3u, r, 2u, now), "110") == 0,
	      "two prune rules both apply, so the stricter decides");
	r[2] = rule("keep * count 2");
	CHECK(strcmp(plan(s, 3u, r, 3u, now), "100") == 0,
	      "and a keep rule protects what it covers from both");
	r[0] = rule("prune fuzznetd age 0");
	CHECK(strcmp(plan(s, 3u, r, 1u, now), "000") == 0, "a rule for another program does not apply");
	r[0] = rule("prune netcfgd age 0");
	CHECK(strcmp(plan(s, 3u, r, 1u, now), "111") == 0, "one naming this program does");
	/* ORDER DOES NOT MATTER: the same segments shuffled. */
	{
		const fzn_retain_segment_t t[3] = { s[2], s[0], s[1] };

		r[0] = rule("prune * count 2");
		CHECK(strcmp(plan(t, 3u, r, 1u, now), "010") == 0,
		      "the segments shuffled, the oldest is still the one that goes");
	}
	r[0].kind = (fzn_retain_kind_t)3;
	CHECK(strcmp(plan(s, 3u, r, 1u, now), "refused") == 0, "a rule that is not one is refused");
}

/* ENTRY RULES, sec 474. */
static void test_entries(void)
{
	const uint64_t now = 100u * DAY;
	fzn_retain_rule_t r[4];
	fzn_retain_walk_t w;
	fzn_retain_segment_t s[2] = { { now - (40u * DAY), 1000u }, { now - DAY, 1000u } };
	uint8_t marks[2];

	r[0] = rule("prune netcfgd level=DT age 1d");
	CHECK(r[0].kind == FZN_RETAIN_PRUNE
	              && r[0].levels == ((1u << FZN_ENTRY_DEBUG) | (1u << FZN_ENTRY_TRACE))
	              && !r[0].subsystem[0] && r[0].value == DAY
	              && fzn_retain_rule_selects_entries(&r[0]),
	      "a level set selects entries");
	r[1] = rule("keep * subsystem=notes/sync level=E count 3");
	CHECK(r[1].kind == FZN_RETAIN_KEEP && strcmp(r[1].subsystem, "notes/sync") == 0
	              && r[1].levels == (1u << FZN_ENTRY_ERROR) && r[1].limit == FZN_RETAIN_COUNT,
	      "a subsystem and a level, in either order");
	{
		static const char *const BAD[] = {
			"prune * level= age 1d",      "prune * level=X age 1d",
			"prune * level=DD age 1d",    "prune * subsystem=/a age 1d",
			"prune * subsystem=a//b age 1d", "prune * subsystem=a/ age 1d",
			"prune * level=D level=T age 1d", "prune * age 1d level=D",
			"prune * level=D subsystem=a subsystem=b age 1d",
		};
		fzn_retain_rule_t x;
		size_t i;
		int all = 1;

		for (i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++)
			all = all && fzn_retain_parse(BAD[i], strlen(BAD[i]), &x) == FZN_RETAIN_ERR_MALFORMED;
		CHECK(all, "an empty or unknown level, a level twice, a subsystem with an empty "
		           "step, a selector twice and one after the limit are refused");
	}
	CHECK(fzn_retain_reads_entries("netcfgd", r, 1u) && !fzn_retain_reads_entries("other", r, 1u),
	      "only a program an entry rule names has its segments read");
	CHECK(strcmp(plan(s, 2u, r, 1u, now), "00") == 0, "the segment plan does not weigh it");

	/* AGE BY ENTRY: a debug line two days old goes, an info line stays. */
	CHECK(fzn_retain_walk_init(&w, "netcfgd", r, 1u, now) == FZN_RETAIN_OK
	              && fzn_retain_walk_entry(&w, 0u, now - (2u * DAY), FZN_ENTRY_DEBUG, "apply", NULL, 0u, 60u)
	              && !fzn_retain_walk_entry(&w, 0u, now - (2u * DAY), FZN_ENTRY_INFO, "apply", NULL, 0u, 60u)
	              && !fzn_retain_walk_entry(&w, 0u, now - 1000u, FZN_ENTRY_TRACE, "apply", NULL, 0u, 60u),
	      "an old debug entry goes, an old info entry and a new trace entry stay");

	/* A SEGMENT RULE AND AN ENTRY KEEP: the segment is pruned, its errors kept. */
	r[0] = rule("prune netcfgd age 30d");
	r[1] = rule("keep netcfgd level=CEW age 90d");
	CHECK(fzn_retain_marks("netcfgd", s, 2u, r, 2u, now, marks) == FZN_RETAIN_OK
	              && marks[0] == FZN_RETAIN_MARK_PRUNED && marks[1] == 0u,
	      "the segment rule marks the old segment, and only it");
	CHECK(fzn_retain_walk_init(&w, "netcfgd", r, 2u, now) == FZN_RETAIN_OK
	              && !fzn_retain_walk_entry(&w, marks[0], now - (41u * DAY), FZN_ENTRY_ERROR, "a",
	                                        NULL, 0u, 60u)
	              && fzn_retain_walk_entry(&w, marks[0], now - (41u * DAY), FZN_ENTRY_INFO, "a",
	                                       NULL, 0u, 60u)
	              && !fzn_retain_walk_entry(&w, marks[1], now - DAY, FZN_ENTRY_INFO, "a", NULL, 0u, 60u),
	      "in the pruned segment an error is kept by the entry rule and an info entry goes; "
	      "the unmarked segment keeps all");
	r[1] = rule("keep netcfgd level=CEW age 30d");
	CHECK(fzn_retain_walk_init(&w, "netcfgd", r, 2u, now) == FZN_RETAIN_OK
	              && fzn_retain_walk_entry(&w, marks[0], now - (41u * DAY), FZN_ENTRY_ERROR, "a",
	                                       NULL, 0u, 60u),
	      "a keep rule whose age the error is past keeps nothing");

	/* COUNT AND SIZE COUNT ONLY WHAT THE RULE SELECTS, newest first. */
	r[0] = rule("prune * subsystem=notes count 2");
	CHECK(fzn_retain_walk_init(&w, "netcfgd", r, 1u, now) == FZN_RETAIN_OK
	              && !fzn_retain_walk_entry(&w, 0u, now, FZN_ENTRY_INFO, "notes", NULL, 0u, 60u)
	              && !fzn_retain_walk_entry(&w, 0u, now, FZN_ENTRY_INFO, "notesx", NULL, 0u, 60u)
	              && !fzn_retain_walk_entry(&w, 0u, now, FZN_ENTRY_INFO, "notes/sync", NULL, 0u, 60u)
	              && fzn_retain_walk_entry(&w, 0u, now, FZN_ENTRY_INFO, "notes/sync/x", NULL, 0u, 60u)
	              && !fzn_retain_walk_entry(&w, 0u, now, FZN_ENTRY_INFO, "apply", NULL, 0u, 60u),
	      "the newest two under notes stay, the third goes, and notesx and apply are not "
	      "under it");
	r[0] = rule("prune * level=I size 100");
	CHECK(fzn_retain_walk_init(&w, "netcfgd", r, 1u, now) == FZN_RETAIN_OK
	              && !fzn_retain_walk_entry(&w, 0u, now, FZN_ENTRY_INFO, "a", NULL, 0u, 60u)
	              && !fzn_retain_walk_entry(&w, 0u, now, FZN_ENTRY_INFO, "a", NULL, 0u, 60u)
	              && !fzn_retain_walk_entry(&w, 0u, now, FZN_ENTRY_DEBUG, "a", NULL, 0u, 60u)
	              && fzn_retain_walk_entry(&w, 0u, now, FZN_ENTRY_INFO, "a", NULL, 0u, 60u),
	      "the newest 100 bytes of info entries keep an entry that begins within them");
	r[0] = rule("prune other level=I age 0");
	CHECK(fzn_retain_walk_init(&w, "netcfgd", r, 1u, now) == FZN_RETAIN_OK
	              && !fzn_retain_walk_entry(&w, 0u, 0u, FZN_ENTRY_INFO, "a", NULL, 0u, 60u),
	      "a rule for another program does not apply");
	CHECK(fzn_retain_walk_init(&w, "*", r, 1u, now) == FZN_RETAIN_ERR_MALFORMED
	              && fzn_retain_walk_init(&w, "netcfgd", r, FZN_RETAIN_RULES_MAX + 1u, now)
	                         == FZN_RETAIN_ERR_MALFORMED,
	      "a walk over every program, or past the rule bound, is refused");
}

/* TEXT AS A SELECTOR, sec 477. */
static void test_text_selector(void)
{
	static const char *const BAD[] = {
		"prune * text= age 1d",     "prune * text=%00 age 1d", "prune * text=%2 age 1d",
		"prune * text=%zz age 1d",  "prune * text=a,b age 1d", "prune * text=a text=b age 1d",
		"prune * text=0123456789012345678901234567890123456789012345678901234567890123x age 1d",
	};
	fzn_retain_rule_t r[1], x;
	fzn_retain_walk_t w;
	const uint8_t up[] = "eth0 link up now", down[] = "eth0 link down";
	size_t i;
	int all = 1;

	r[0] = rule("prune * text=link%20up age 0");
	CHECK(r[0].match_len == 7u && memcmp(r[0].match, "link up", 7u) == 0
	              && fzn_retain_rule_selects_entries(&r[0]),
	      "a text match is unescaped and selects entries");
	for (i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++)
		all = all && fzn_retain_parse(BAD[i], strlen(BAD[i]), &x) == FZN_RETAIN_ERR_MALFORMED;
	CHECK(all, "an empty match, a NUL, a short or bad escape, a bare comma, a match twice and "
	           "one past 64 bytes are refused");
	CHECK(fzn_retain_walk_init(&w, "netcfgd", r, 1u, 100u) == FZN_RETAIN_OK
	              && fzn_retain_walk_entry(&w, 0u, 1u, FZN_ENTRY_INFO, "a", up, sizeof(up) - 1u,
	                                       60u)
	              && !fzn_retain_walk_entry(&w, 0u, 1u, FZN_ENTRY_INFO, "a", down,
	                                        sizeof(down) - 1u, 60u)
	              && !fzn_retain_walk_entry(&w, 0u, 1u, FZN_ENTRY_INFO, "a", NULL, 0u, 60u),
	      "an entry holding the text goes; one without it, and one with no text, stay");
}

/* SCOPE, sec 480: where a rule applies. */
static void test_scope(void)
{
	static const char *const BAD[] = {
		"prune * host=aa age 1d",
		"prune * host=AAaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa age 1d",
		"prune * machine=0B0B age 1d",
		"prune * machine=0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b machine=0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b age 1d",
	};
	fzn_retain_rule_t in[3], out[3], x;
	uint8_t host[32], other[32], machine[FZN_ENTRY_MACHINE_LEN];
	char t[FZN_RETAIN_TEXT_MAX];
	size_t i, len = 0;
	int all = 1;

	memset(host, 0xaa, sizeof(host));
	memset(other, 0xab, sizeof(other));
	memset(machine, 0x0b, sizeof(machine));
	in[0] = rule("prune * machine=0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b host=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa level=D age 1d");
	CHECK(in[0].has_host && in[0].has_machine && memcmp(in[0].host, host, 32u) == 0
	              && memcmp(in[0].machine, machine, sizeof(machine)) == 0
	              && fzn_retain_rule_selects_entries(&in[0]),
	      "a host and a machine are read, in either order");
	CHECK(fzn_retain_text(&in[0], t, sizeof(t), &len) == FZN_RETAIN_OK
	              && strcmp(t, "prune * host=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa machine=0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b level=D age 1d") == 0,
	      "the scope's text is host then machine, after the program");
	for (i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++)
		all = all && fzn_retain_parse(BAD[i], strlen(BAD[i]), &x) == FZN_RETAIN_ERR_MALFORMED;
	CHECK(all, "a short key, upper-case hex, a short machine and a scope twice are refused");
	CHECK(fzn_retain_reaches(&in[0], host, machine) && !fzn_retain_reaches(&in[0], other, machine)
	              && !fzn_retain_reaches(&in[0], NULL, machine),
	      "a host-scoped rule reaches its node alone, and nothing where no key is known");
	in[1] = rule("prune * machine=0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b age 1d");
	in[2] = rule("prune * age 1d");
	machine[0] ^= 1u;
	CHECK(fzn_retain_select_here(in, 3u, host, machine, out) == 1u && out[0].value == in[2].value
	              && !out[0].has_machine && !out[0].has_host,
	      "on another machine only the unscoped rule reaches");
	machine[0] ^= 1u;
	CHECK(fzn_retain_select_here(in, 3u, other, machine, out) == 2u && out[0].has_machine
	              && !out[0].has_host,
	      "on another node of the machine the machine's rule and the unscoped one reach");
}

/* COPY RULES, sec 483: they reach copies, and only copies. */
static void test_copy_rules(void)
{
	fzn_retain_rule_t in[3], out[3], x;
	uint8_t host[32], machine[FZN_ENTRY_MACHINE_LEN];
	char t[FZN_RETAIN_TEXT_MAX];
	size_t len = 0;

	memset(host, 0xaa, sizeof(host));
	memset(machine, 0x0b, sizeof(machine));
	in[0] = rule("prune * copy age 30d");
	in[1] = rule("prune * age 7d");
	in[2] = rule("keep netcfgd copy count 3");
	CHECK(in[0].copy && !in[1].copy && in[2].copy && !fzn_retain_rule_selects_entries(&in[0]),
	      "the copy word is read, and a copy rule is a segment rule");
	CHECK(fzn_retain_parse("prune * copy level=D age 1d", 27u, &x) == FZN_RETAIN_ERR_MALFORMED
	              && fzn_retain_parse("prune * copy text=a age 1d", 26u, &x)
	                         == FZN_RETAIN_ERR_MALFORMED
	              && fzn_retain_parse("prune * copy copy age 1d", 24u, &x)
	                         == FZN_RETAIN_ERR_MALFORMED,
	      "a copy rule naming a selector, or copy twice, is refused");
	CHECK(fzn_retain_text(&in[0], t, sizeof(t), &len) == FZN_RETAIN_OK
	              && strcmp(t, "prune * copy age 30d") == 0,
	      "copy is written after the program");
	CHECK(fzn_retain_select_here(in, 3u, host, machine, out) == 1u && !out[0].copy
	              && fzn_retain_select_copies(in, 3u, host, machine, out) == 2u && out[0].copy
	              && out[1].copy,
	      "the node's own log takes the plain rule, its copies the two copy rules");
}

/* WHOSE COPIES, sec 487: a copy rule naming a source applies to that host's
 * copies alone; whoever applies it is still `host=`. */
static void test_source(void)
{
	static const char B[] = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
	static const char A[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
	fzn_retain_rule_t in[3], out[3], x;
	uint8_t a[32], b[32];
	char line[FZN_RETAIN_TEXT_MAX], t[FZN_RETAIN_TEXT_MAX];
	size_t len = 0, n;

	memset(a, 0xaa, sizeof(a));
	memset(b, 0xbb, sizeof(b));
	(void)snprintf(line, sizeof(line), "prune * host=%s copy source=%s age 7d", A, B);
	in[0] = rule(line);
	in[1] = rule("prune * copy age 30d");
	(void)snprintf(line, sizeof(line), "keep * copy source=%s count 2", A);
	in[2] = rule(line);
	CHECK(in[0].copy && in[0].has_source && memcmp(in[0].source, b, 32u) == 0
	              && in[0].has_host && memcmp(in[0].host, a, 32u) == 0,
	      "a source and a host read apart, in either order");
	(void)snprintf(line, sizeof(line), "prune * copy source=%s host=%s age 7d", B, A);
	CHECK(fzn_retain_text(&in[0], t, sizeof(t), &len) == FZN_RETAIN_OK && strcmp(t, line) == 0,
	      "the source written after copy and before the host");
	(void)snprintf(line, sizeof(line), "prune * source=%s age 7d", B);
	n = strlen(line);
	CHECK(fzn_retain_parse(line, n, &x) == FZN_RETAIN_ERR_MALFORMED,
	      "a source on a rule that is not a copy rule is refused");
	(void)snprintf(line, sizeof(line), "prune * copy source=%s source=%s age 7d", B, B);
	n = strlen(line);
	CHECK(fzn_retain_parse(line, n, &x) == FZN_RETAIN_ERR_MALFORMED
	              && fzn_retain_parse("prune * copy source=bb age 7d", 29u, &x)
	                         == FZN_RETAIN_ERR_MALFORMED,
	      "a source twice, or a short one, is refused");
	x = in[1];
	x.has_source = 1;
	x.copy = 0;
	CHECK(fzn_retain_text(&x, t, sizeof(t), &len) == FZN_RETAIN_ERR_MALFORMED,
	      "a rule holding a source and no copy is not written");
	CHECK(fzn_retain_select_source(in, 3u, b, out) == 2u && out[0].has_source
	              && !out[1].has_source,
	      "B's copies take B's rule and the rule naming no source");
	CHECK(fzn_retain_select_source(in, 3u, a, out) == 2u && !out[0].has_source
	              && out[1].has_source && memcmp(out[1].source, a, 32u) == 0,
	      "A's copies take A's rule and the rule naming no source, not B's");
}

/* ONE SPELLING, sec 475: a rule kept under its text is kept once. */
static void test_text(void)
{
	static const char *const PAIRS[][2] = {
		{ "prune * age 720h", "prune * age 30d" },
		{ "keep netcfgd level=TD subsystem=notes count 5",
		  "keep netcfgd level=DT subsystem=notes count 5" },
		{ "prune * subsystem=a/b level=E age 90", "prune * level=E subsystem=a/b age 90s" },
		{ "keep * size 1048576", "keep * size 1M" },
		{ "keep * size 1000", "keep * size 1000" },
		{ "prune x age 0", "prune x age 0d" },
		{ "prune * text=link%20up%2c level=D age 1d",
		  "prune * level=D text=link%20up%2C age 1d" },
	};
	size_t i;
	int all = 1;

	for (i = 0; i < sizeof(PAIRS) / sizeof(PAIRS[0]); i++) {
		fzn_retain_rule_t a = rule(PAIRS[i][0]), back;
		char t[FZN_RETAIN_TEXT_MAX];
		size_t len = 0;

		if (fzn_retain_text(&a, t, sizeof(t), &len) != FZN_RETAIN_OK
		    || strcmp(t, PAIRS[i][1]) != 0 || len != strlen(t)
		    || fzn_retain_parse(t, len, &back) != FZN_RETAIN_OK
		    || memcmp(&a, &back, sizeof(a)) != 0) {
			fprintf(stderr, "  text of \"%s\" was \"%s\"\n", PAIRS[i][0], t);
			all = 0;
		}
	}
	CHECK(all, "every rule has one text, the largest unit dividing it, the levels and "
	           "selectors in order, and it parses back to the same rule");
	{
		fzn_retain_rule_t a = rule("prune * age 1d");
		char t[8], big[FZN_RETAIN_TEXT_MAX];
		size_t len = 0;

		CHECK(fzn_retain_text(&a, t, sizeof(t), &len) == FZN_RETAIN_ERR_MALFORMED,
		      "a text that does not fit is refused, not cut");
		a.value += 1u;
		CHECK(fzn_retain_text(&a, big, sizeof(big), &len) == FZN_RETAIN_ERR_MALFORMED,
		      "an age the parser could not have given is refused");
	}
}

/* SEC 793: attachments their own data; one contact, each, or all
 * together; and a default, which gives way to a rule naming a contact. */
static void test_contacts_each_all_and_default(void)
{
	static const char *const SAME[][2] = {
		{ "prune messages contact=* size 1G", "prune messages size 1G" },
		{ "prune attachments contact=all size 5G", "prune attachments contact=all size 5G" },
		{ "prune messages default size 1G", "prune messages default size 1G" },
		{ "keep attachments default age 30d", "keep attachments default age 30d" },
		{ "policy attachments drop", "policy attachments drop" },
		{ "prune log attachments age 1d", "prune log attachments age 1d" },
	};
	static const char *const BAD[] = {
		"prune messages default contact=all size 1G",
		"prune history contact=all count 3",
		"prune history default count 3",
		"prune * default age 1d",
		"prune * contact=all age 1d",
		"prune messages contact=all contact=* size 1G",
		"prune messages default default size 1G",
		"policy attachments drop contact=all",
		"prune attachments level=D age 1d",
		"prune messages contact=al size 1G",
	};
	static const char A[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
	fzn_retain_rule_t r[4], x;
	uint8_t host[32], machine[FZN_ENTRY_MACHINE_LEN], a[32], b[32];
	char line[FZN_RETAIN_TEXT_MAX], t[FZN_RETAIN_TEXT_MAX];
	size_t i, len = 0;
	int all = 1;

	for (i = 0; i < sizeof(SAME) / sizeof(SAME[0]); i++) {
		int ok = fzn_retain_parse(SAME[i][0], strlen(SAME[i][0]), &x) == FZN_RETAIN_OK
		         && fzn_retain_text(&x, t, sizeof(t), &len) == FZN_RETAIN_OK
		         && strcmp(t, SAME[i][1]) == 0;

		if (!ok)
			printf("    %s -> %s\n", SAME[i][0], t);
		all &= ok;
	}
	CHECK(all, "each, all, a default and the attachments read and write in one spelling");
	x = rule("prune log attachments age 1d");
	CHECK(x.data == FZN_RETAIN_LOG && strcmp(x.program, "attachments") == 0,
	      "a program called attachments is a log rule, written with its data word");
	x = rule("prune attachments contact=all size 5G");
	CHECK(x.data == FZN_RETAIN_ATTACHMENTS && x.all_contacts && !x.has_contact && !x.is_default,
	      "contact=all is every contact's together");
	all = 1;
	for (i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++) {
		int bad = fzn_retain_parse(BAD[i], strlen(BAD[i]), &x) == FZN_RETAIN_ERR_MALFORMED;

		if (!bad)
			printf("    taken: %s\n", BAD[i]);
		all &= bad;
	}
	CHECK(all, "a default naming all, each or all on a rule not of conversations, a contact "
	           "twice and a word not a key are refused");
	/* WHICH APPLY to whom. */
	memset(a, 0xaa, sizeof(a));
	memset(b, 0xbb, sizeof(b));
	r[0] = rule("prune messages default size 1G");
	snprintf(line, sizeof(line), "keep messages contact=%s age 3650d", A);
	r[1] = rule(line);
	r[2] = rule("prune messages contact=all count 1000");
	r[3] = rule("prune attachments size 2G");
	CHECK(!fzn_retain_applies_to(r, 4u, 0u, FZN_RETAIN_MESSAGES, a)
	              && fzn_retain_applies_to(r, 4u, 0u, FZN_RETAIN_MESSAGES, b),
	      "a default gives way where a rule names the contact, and holds where none does");
	CHECK(fzn_retain_applies_to(r, 4u, 1u, FZN_RETAIN_MESSAGES, a)
	              && !fzn_retain_applies_to(r, 4u, 1u, FZN_RETAIN_MESSAGES, b),
	      "a rule naming a contact is that contact's alone");
	CHECK(fzn_retain_applies_to(r, 4u, 2u, FZN_RETAIN_MESSAGES, a)
	              && fzn_retain_applies_to(r, 4u, 2u, FZN_RETAIN_MESSAGES, b),
	      "all together reaches every contact");
	CHECK(!fzn_retain_applies_to(r, 4u, 3u, FZN_RETAIN_MESSAGES, a)
	              && fzn_retain_applies_to(r, 4u, 3u, FZN_RETAIN_ATTACHMENTS, a),
	      "an attachment rule is not a message rule");
	memset(host, 0xbb, sizeof(host));
	memset(machine, 0x0b, sizeof(machine));
	{
		fzn_retain_rule_t out[4];

		CHECK(fzn_retain_select_attachments(r, 4u, host, machine, out) == 1u
		              && out[0].data == FZN_RETAIN_ATTACHMENTS
		              && fzn_retain_select_messages(r, 4u, host, machine, out) == 3u,
		      "attachments and messages are selected apart");
	}
}

/* WHAT DATA, sec 531: message rules in the same grammar, kept apart from
 * the log's; and every log rule written before reads and writes as it did. */
static void test_message_rules(void)
{
	static const char *const BAD[] = {
		"prune messages level=D age 1d",
		"prune messages subsystem=notes age 1d",
		"prune messages text=hi age 1d",
		"prune messages copy age 1d",
		"prune * contact=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa age 1d",
		"prune messages contact=aa age 1d",
		"prune messages",
	};
	static const char C[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
	fzn_retain_rule_t in[4], out[4], x;
	uint8_t host[32], machine[FZN_ENTRY_MACHINE_LEN];
	char line[FZN_RETAIN_TEXT_MAX], t[FZN_RETAIN_TEXT_MAX];
	size_t i, len = 0;
	int all = 1;

	memset(host, 0xbb, sizeof(host));
	memset(machine, 0x0b, sizeof(machine));
	snprintf(line, sizeof(line), "keep messages contact=%s count 100", C);
	in[0] = rule(line);
	CHECK(in[0].data == FZN_RETAIN_MESSAGES && in[0].has_contact && in[0].contact[0] == 0xaau
	              && in[0].kind == FZN_RETAIN_KEEP && in[0].limit == FZN_RETAIN_COUNT
	              && in[0].value == 100u && in[0].program[0] == '\0',
	      "a message rule reads, its contact named");
	CHECK(fzn_retain_text(&in[0], t, sizeof(t), &len) == FZN_RETAIN_OK && strcmp(t, line) == 0,
	      "and writes back as it was given");
	in[1] = rule("prune messages age 360d");
	CHECK(in[1].data == FZN_RETAIN_MESSAGES && !in[1].has_contact
	              && fzn_retain_text(&in[1], t, sizeof(t), &len) == FZN_RETAIN_OK
	              && strcmp(t, "prune messages age 360d") == 0,
	      "and one for every conversation");
	for (i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++)
		all = all && fzn_retain_parse(BAD[i], strlen(BAD[i]), &x) == FZN_RETAIN_ERR_MALFORMED;
	CHECK(all, "a message rule naming a log selector is refused, and a contact on a log rule");
	in[2] = rule("prune log messages age 1d");
	CHECK(in[2].data == FZN_RETAIN_LOG && strcmp(in[2].program, "messages") == 0
	              && fzn_retain_text(&in[2], t, sizeof(t), &len) == FZN_RETAIN_OK
	              && strcmp(t, "prune log messages age 1d") == 0,
	      "a program called messages is a log rule, written with its data word");
	in[3] = rule("prune log netcfgd age 1d");
	CHECK(in[3].data == FZN_RETAIN_LOG && strcmp(in[3].program, "netcfgd") == 0
	              && fzn_retain_text(&in[3], t, sizeof(t), &len) == FZN_RETAIN_OK
	              && strcmp(t, "prune netcfgd age 1d") == 0,
	      "and any other log rule keeps the text it always had");
	CHECK(fzn_retain_select_here(in, 4u, host, machine, out) == 2u
	              && out[0].data == FZN_RETAIN_LOG && out[1].data == FZN_RETAIN_LOG,
	      "the log's selection leaves the message rules out");
	CHECK(fzn_retain_select_messages(in, 4u, host, machine, out) == 2u
	              && out[0].data == FZN_RETAIN_MESSAGES && out[1].data == FZN_RETAIN_MESSAGES,
	      "and the messages' takes them alone");
	snprintf(line, sizeof(line), "prune messages host=%s age 1d",
	         "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc");
	in[0] = rule(line);
	CHECK(in[0].data == FZN_RETAIN_MESSAGES && in[0].has_host
	              && fzn_retain_select_messages(in, 4u, host, machine, out) == 1u
	              && !out[0].has_host,
	      "a message rule scoped to another host is that host's, not this one's");
	{
		fzn_retain_segment_t s[1] = { { 0u, 10u } };
		uint8_t gone[1] = { 9u };

		CHECK(fzn_retain_plan("messages", s, 1u, &in[1], 1u, 400u * DAY, gone)
		                      == FZN_RETAIN_OK
		              && gone[0] == 0u,
		      "nor does a log plan weigh a message rule, whatever its program is called");
	}
}

/* A NOTE'S HISTORY, sec 581: its rules in the same grammar, a scope at most,
 * kept apart from the log's and the messages'; a log program called
 * history is written with its data word. */
/* A HOST'S STREAMS' RULES, sec 1609: whose and a text within the name, a
 * count or an age, a policy; a log's selectors, a contact, a list and a
 * size refused; a program called streams a log rule. */
static void test_streams_rules(void)
{
	static const char *const BAD[] = {
		"prune streams level=D age 1d",
		"prune streams subsystem=x age 1d",
		"prune streams copy age 1d",
		"prune streams list=x age 1d",
		"prune streams size 1k",
		"prune streams contact=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa age 1d",
	};
	fzn_retain_rule_t in[3], out[3], x;
	uint8_t host[32], machine[FZN_ENTRY_MACHINE_LEN];
	char t[FZN_RETAIN_TEXT_MAX];
	size_t i, len = 0;
	int all = 1;

	memset(host, 0xbb, sizeof(host));
	memset(machine, 0x0b, sizeof(machine));
	in[0] = rule("prune streams source=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc "
	             "text=location age 2h");
	CHECK(in[0].data == FZN_RETAIN_STREAMS && in[0].kind == FZN_RETAIN_PRUNE && in[0].has_source
	              && in[0].match_len == 8u && in[0].limit == FZN_RETAIN_AGE
	              && fzn_retain_text(&in[0], t, sizeof(t), &len) == FZN_RETAIN_OK
	              && fzn_retain_parse(t, len, &x) == FZN_RETAIN_OK && x.data == FZN_RETAIN_STREAMS
	              && x.has_source && x.value == in[0].value,
	      "a streams rule did not read, or write back as it reads");
	in[1] = rule("policy streams drop");
	CHECK(in[1].data == FZN_RETAIN_STREAMS && in[1].kind == FZN_RETAIN_POLICY && in[1].drop
	              && fzn_retain_text(&in[1], t, sizeof(t), &len) == FZN_RETAIN_OK
	              && strcmp(t, "policy streams drop") == 0
	              && fzn_retain_policy_drops(in, 2u, FZN_RETAIN_STREAMS)
	              && !fzn_retain_policy_drops(in, 2u, FZN_RETAIN_RECORDS),
	      "a streams policy reads, writes back, and is streams' alone");
	for (i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++)
		all = all && fzn_retain_parse(BAD[i], strlen(BAD[i]), &x) == FZN_RETAIN_ERR_MALFORMED;
	CHECK(all, "a streams rule naming a log selector, a contact, a list or a size was taken");
	in[2] = rule("prune log streams age 1d");
	CHECK(in[2].data == FZN_RETAIN_LOG && strcmp(in[2].program, "streams") == 0
	              && fzn_retain_text(&in[2], t, sizeof(t), &len) == FZN_RETAIN_OK
	              && strcmp(t, "prune log streams age 1d") == 0,
	      "a program called streams is a log rule, written with its data word");
	CHECK(fzn_retain_select_streams(in, 3u, host, machine, out) == 2u
	              && out[0].data == FZN_RETAIN_STREAMS && out[1].data == FZN_RETAIN_STREAMS,
	      "the streams rules were not the ones selected");
}

/* THIN RULES, sec 1615: an entry rule over this node's own log, by a
 * subsystem past an age, every so long; written back in one spelling; the
 * coarsest step an entry's age has reached; none for an entry kept. */
static void test_thin_rules(void)
{
	static const char *const BAD[] = {
		"thin netcfgd age 1d every 1m",
		"thin netcfgd subsystem=metric size 1M every 1m",
		"thin netcfgd subsystem=metric count 9 every 1m",
		"thin netcfgd subsystem=metric age 1d",
		"thin netcfgd subsystem=metric age 1d every 0",
		"thin netcfgd subsystem=metric age 1d each 1m",
		"thin netcfgd copy age 1d every 1m",
		"thin netcfgd archived subsystem=metric age 1d every 1m",
		"thin messages age 1d every 1m",
		"thin streams age 1d every 1m",
		"thin netcfgd subsystem=metric age 1d every 1m extra",
		"prune netcfgd subsystem=metric age 1d every 1m",
	};
	fzn_retain_rule_t r[3], x;
	fzn_retain_walk_t walk;
	char t[FZN_RETAIN_TEXT_MAX];
	size_t i, len = 0;
	uint64_t step = 9, now = 100u * DAY;
	int all = 1;

	r[0] = rule("thin log netcfgd subsystem=metric/leg age 24h every 60m");
	CHECK(r[0].kind == FZN_RETAIN_THIN && r[0].data == FZN_RETAIN_LOG
	              && r[0].step == 3600u * 1000000ull && r[0].value == DAY
	              && fzn_retain_text(&r[0], t, sizeof(t), &len) == FZN_RETAIN_OK
	              && strcmp(t, "thin netcfgd subsystem=metric/leg age 1d every 1h") == 0
	              && fzn_retain_parse(t, len, &x) == FZN_RETAIN_OK && x.step == r[0].step,
	      "a thin rule reads, and writes back in the largest units");
	for (i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++)
		all = all && fzn_retain_parse(BAD[i], strlen(BAD[i]), &x) == FZN_RETAIN_ERR_MALFORMED;
	CHECK(all, "a thin rule with no subsystem, no age, no step, a copy, another kind's data, or a "
	           "step on another rule was taken");

	r[0] = rule("thin * subsystem=metric age 1d every 1m");
	r[1] = rule("thin * subsystem=metric age 30d every 1h");
	r[2] = rule("keep * level=E age 90d");
	CHECK(fzn_retain_walk_init(&walk, "netcfgd", r, 3u, now) == FZN_RETAIN_OK
	              && !fzn_retain_walk_judge(&walk, 0u, now - 1000u, FZN_ENTRY_INFO, "metric/leg",
	                                        (const uint8_t *)"a,1", 3u, 10u, &step)
	              && step == 0u
	              && !fzn_retain_walk_judge(&walk, 0u, now - (2u * DAY), FZN_ENTRY_INFO, "metric/leg",
	                                        (const uint8_t *)"a,1", 3u, 10u, &step)
	              && step == 60u * 1000000ull
	              && !fzn_retain_walk_judge(&walk, 0u, now - (40u * DAY), FZN_ENTRY_INFO, "metric",
	                                        (const uint8_t *)"a,1", 3u, 10u, &step)
	              && step == 3600u * 1000000ull
	              && !fzn_retain_walk_judge(&walk, 0u, now - (40u * DAY), FZN_ENTRY_ERROR,
	                                        "metric/leg", (const uint8_t *)"a,1", 3u, 10u, &step)
	              && step == 0u
	              && !fzn_retain_walk_judge(&walk, 0u, now - (40u * DAY), FZN_ENTRY_INFO, "apply",
	                                        (const uint8_t *)"a,1", 3u, 10u, &step)
	              && step == 0u,
	      "the step is none within a day, the minute past it, the hour past thirty days, and "
	      "none for a line kept or another subsystem's");
}

/* THE SUMMARY ITSELF, sec 1615: what log/thin.h reads and writes at its
 * edges. */
static void test_thin_summary(void)
{
	static fzn_thin_t acc, again;
	char t[FZN_ENTRY_TEXT_MAX], wide[400];
	size_t len = 0, i, k;

	fzn_thin_init(&acc);
	CHECK(fzn_thin_add(&acc, (const uint8_t *)"lamp", 4u, 1u)
	              && fzn_thin_add(&acc, (const uint8_t *)"lamp", 4u, 2u)
	              && fzn_thin_text(&acc, 60000000u, t, sizeof(t), &len)
	              && strcmp(t, "lamp thin n=2 every=60 from=1 to=2 min=- max=- sum=- count=-") == 0,
	      "an entry of no fields is counted");
	fzn_thin_init(&again);
	CHECK(fzn_thin_add(&again, (const uint8_t *)t, len, 5u) && again.n == 2u
	              && fzn_thin_text(&again, 60000000u, t, sizeof(t), &len)
	              && strcmp(t, "lamp thin n=2 every=60 from=1 to=2 min=- max=- sum=- count=-") == 0,
	      "and its summary reads back as itself");
	fzn_thin_init(&acc);
	CHECK(!fzn_thin_add(&acc, (const uint8_t *)"k,1 thin n=x", 12u, 1u) && acc.n == 0u
	              && !fzn_thin_add(&acc, (const uint8_t *)"k,1 thin n=1 from=1 to=1 min=1 max=1 sum=1",
	                               42u, 1u)
	              && !fzn_thin_add(&acc, (const uint8_t *)",1", 2u, 1u),
	      "a summary missing a part, or an entry with no key, is not summed up");
	CHECK(fzn_thin_add(&acc, (const uint8_t *)"k,9223372036854775807", 21u, 1u)
	              && fzn_thin_add(&acc, (const uint8_t *)"k,9223372036854775807", 21u, 2u)
	              && !fzn_thin_add(&acc, (const uint8_t *)"other,1", 7u, 3u)
	              && acc.n == 2u && acc.field[0].sum == INT64_MAX && acc.field[0].count == 2u,
	      "a sum stays at the bound, and another key's entry is not taken");
	k = (size_t)snprintf(wide, sizeof(wide), "w");
	for (i = 0; i <= FZN_THIN_FIELDS_MAX; i++)
		k += (size_t)snprintf(wide + k, sizeof(wide) - k, ",%zu", i);
	fzn_thin_init(&acc);
	CHECK(!fzn_thin_add(&acc, (const uint8_t *)wide, k, 1u) && acc.n == 0u,
	      "an entry past the fields a summary keeps stays as written");
}

static void test_history_rules(void)
{
	static const char *const BAD[] = {
		"prune history level=D age 1d",
		"prune history subsystem=notes age 1d",
		"prune history text=hi age 1d",
		"prune history copy age 1d",
		"prune history contact=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa age 1d",
		"prune history",
		"policy history maybe",
	};
	fzn_retain_rule_t in[4], out[4], x;
	uint8_t host[32], machine[FZN_ENTRY_MACHINE_LEN];
	char t[FZN_RETAIN_TEXT_MAX];
	size_t i, len = 0;
	int all = 1;

	memset(host, 0xbb, sizeof(host));
	memset(machine, 0x0b, sizeof(machine));
	in[0] = rule("keep history count 20");
	CHECK(in[0].data == FZN_RETAIN_HISTORY && in[0].kind == FZN_RETAIN_KEEP
	              && in[0].limit == FZN_RETAIN_COUNT && in[0].value == 20u
	              && in[0].program[0] == '\0'
	              && fzn_retain_text(&in[0], t, sizeof(t), &len) == FZN_RETAIN_OK
	              && strcmp(t, "keep history count 20") == 0,
	      "a history rule reads and writes back as it was given");
	in[1] = rule("policy history drop");
	CHECK(in[1].data == FZN_RETAIN_HISTORY && in[1].kind == FZN_RETAIN_POLICY && in[1].drop
	              && fzn_retain_text(&in[1], t, sizeof(t), &len) == FZN_RETAIN_OK
	              && strcmp(t, "policy history drop") == 0
	              && fzn_retain_policy_drops(in, 2u, FZN_RETAIN_HISTORY)
	              && !fzn_retain_policy_drops(in, 2u, FZN_RETAIN_MESSAGES),
	      "a history policy reads, writes back, and is history's alone");
	for (i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++)
		all = all && fzn_retain_parse(BAD[i], strlen(BAD[i]), &x) == FZN_RETAIN_ERR_MALFORMED;
	CHECK(all, "a history rule naming a selector or a contact, or no limit, is refused");
	in[2] = rule("prune log history age 1d");
	CHECK(in[2].data == FZN_RETAIN_LOG && strcmp(in[2].program, "history") == 0
	              && fzn_retain_text(&in[2], t, sizeof(t), &len) == FZN_RETAIN_OK
	              && strcmp(t, "prune log history age 1d") == 0,
	      "a program called history is a log rule, written with its data word");
	in[3] = rule("prune messages age 1d");
	CHECK(fzn_retain_select_history(in, 4u, host, machine, out) == 2u
	              && out[0].data == FZN_RETAIN_HISTORY && out[1].data == FZN_RETAIN_HISTORY
	              && fzn_retain_select_messages(in, 4u, host, machine, out) == 1u
	              && fzn_retain_select_here(in, 4u, host, machine, out) == 1u
	              && out[0].data == FZN_RETAIN_LOG,
	      "history's selection takes its rules alone, and the others leave them out");
}

/* THE FOSSIL CLASS, sec 588: an archive rule over this node's own log
 * segments, whole; archive wins over prune, keep over both, and nothing
 * archived is in the removal plan. */
static void test_archive_rules(void)
{
	static const char *const BAD[] = {
		"archive messages age 1d",  "archive history age 1d", "archive * level=E age 1d",
		"archive * text=x age 1d",  "archive *",
	};
	fzn_retain_segment_t seg[3] = { { 1u * DAY, 10u }, { 2u * DAY, 10u }, { 3u * DAY, 10u } };
	fzn_retain_rule_t r[3], x;
	uint8_t marks[3], gone[3];
	char t[FZN_RETAIN_TEXT_MAX];
	size_t i, len = 0;
	int all = 1;

	r[0] = rule("archive * age 30d");
	CHECK(r[0].kind == FZN_RETAIN_ARCHIVE && r[0].data == FZN_RETAIN_LOG
	              && fzn_retain_text(&r[0], t, sizeof(t), &len) == FZN_RETAIN_OK
	              && strcmp(t, "archive * age 30d") == 0,
	      "an archive rule reads and writes back as it was given");
	r[0] = rule("archive log netcfgd count 5");
	CHECK(r[0].kind == FZN_RETAIN_ARCHIVE && strcmp(r[0].program, "netcfgd") == 0
	              && fzn_retain_text(&r[0], t, sizeof(t), &len) == FZN_RETAIN_OK
	              && strcmp(t, "archive netcfgd count 5") == 0,
	      "and one naming a program");
	for (i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++)
		all = all && fzn_retain_parse(BAD[i], strlen(BAD[i]), &x) == FZN_RETAIN_ERR_MALFORMED;
	CHECK(all, "an archive rule of another kind's data or an entry selector was taken");
	/* OF COPIES, sec 590: the copies' selection takes it, the live log's
	 * does not. */
	{
		uint8_t host[32], machine[FZN_ENTRY_MACHINE_LEN];
		fzn_retain_rule_t in[2], out[2];

		memset(host, 0xbb, sizeof(host));
		memset(machine, 0x0b, sizeof(machine));
		in[0] = rule("archive * copy age 30d");
		in[1] = rule("archive * copy source=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa "
		             "age 30d");
		CHECK(in[0].kind == FZN_RETAIN_ARCHIVE && in[0].copy
		              && fzn_retain_text(&in[0], t, sizeof(t), &len) == FZN_RETAIN_OK
		              && strcmp(t, "archive * copy age 30d") == 0 && in[1].has_source
		              && fzn_retain_select_copies(in, 2u, host, machine, out) == 2u
		              && fzn_retain_select_here(in, 2u, host, machine, out) == 0u,
		      "an archive rule of copies did not read back, or was not the copies' alone");
	}
	x = rule("archive * age 1d");
	x.levels = 2u;
	CHECK(fzn_retain_marks("netcfgd", seg, 3u, &x, 1u, 4u * DAY, marks)
	              == FZN_RETAIN_ERR_MALFORMED,
	      "an archive rule built with an entry selector was weighed");

	/* NEWEST FIRST: the third segment is the newest. */
	r[0] = rule("archive * count 1");
	CHECK(fzn_retain_marks("netcfgd", seg, 3u, r, 1u, 4u * DAY, marks) == FZN_RETAIN_OK
	              && marks[0] == FZN_RETAIN_MARK_ARCHIVED && marks[1] == FZN_RETAIN_MARK_ARCHIVED
	              && marks[2] == 0u,
	      "archive count 1 did not mark the two older segments archived");
	r[1] = rule("prune * count 1");
	CHECK(fzn_retain_marks("netcfgd", seg, 3u, r, 2u, 4u * DAY, marks) == FZN_RETAIN_OK
	              && marks[0] == FZN_RETAIN_MARK_ARCHIVED && marks[1] == FZN_RETAIN_MARK_ARCHIVED,
	      "a segment both an archive and a prune rule take was marked pruned");
	CHECK(fzn_retain_plan("netcfgd", seg, 3u, r, 2u, 4u * DAY, gone) == FZN_RETAIN_OK
	              && gone[0] == 0u && gone[1] == 0u && gone[2] == 0u,
	      "a segment marked archived is in the removal plan");
	r[2] = rule("keep * count 2");
	CHECK(fzn_retain_marks("netcfgd", seg, 3u, r, 3u, 4u * DAY, marks) == FZN_RETAIN_OK
	              && marks[1] == (FZN_RETAIN_MARK_ARCHIVED | FZN_RETAIN_MARK_KEPT)
	              && marks[0] == FZN_RETAIN_MARK_ARCHIVED,
	      "a keep rule's segment was not marked kept beside archived");

	/* THE ARCHIVE'S OWN RULES, sec 589: prune and keep of whole segments,
	 * selected apart from the live log's, and no policy among them. */
	{
		static const char *const NOT[] = {
			"archive * archived age 1d",       "prune * archived level=E age 1d",
			"prune messages archived age 1d",
			"prune history archived age 1d",   "prune * archived text=x age 1d",
		};
		uint8_t host[32], machine[FZN_ENTRY_MACHINE_LEN];
		fzn_retain_rule_t in[4], out[4];

		memset(host, 0xbb, sizeof(host));
		memset(machine, 0x0b, sizeof(machine));
		in[0] = rule("prune * archived age 1825d");
		CHECK(in[0].archived && in[0].kind == FZN_RETAIN_PRUNE
		              && fzn_retain_text(&in[0], t, sizeof(t), &len) == FZN_RETAIN_OK
		              && strcmp(t, "prune * archived age 1825d") == 0,
		      "a rule over the archive reads and writes back as it was given");
		in[1] = rule("keep log netcfgd archived count 10");
		CHECK(in[1].archived && strcmp(in[1].program, "netcfgd") == 0
		              && fzn_retain_text(&in[1], t, sizeof(t), &len) == FZN_RETAIN_OK
		              && strcmp(t, "keep netcfgd archived count 10") == 0,
		      "and a keep naming a program");
		for (i = 0, all = 1; i < sizeof(NOT) / sizeof(NOT[0]); i++)
			all = all && fzn_retain_parse(NOT[i], strlen(NOT[i]), &x) == FZN_RETAIN_ERR_MALFORMED;
		CHECK(all, "an archive rule over the archive, a selector, or another kind's data was "
		           "taken over it");
		/* ITS COPIES TOO, sec 591: their own selection, out of the live
		 * copies' and the own archive's. */
		{
			fzn_retain_rule_t c[2], o[2];

			c[0] = rule("prune * copy archived age 1825d");
			c[1] = rule("keep * copy archived count 3");
			CHECK(c[0].copy && c[0].archived
			              && fzn_retain_text(&c[0], t, sizeof(t), &len) == FZN_RETAIN_OK
			              && strcmp(t, "prune * copy archived age 1825d") == 0
			              && fzn_retain_select_archived_copies(c, 2u, host, machine, o) == 2u
			              && fzn_retain_select_copies(c, 2u, host, machine, o) == 0u
			              && fzn_retain_select_archived(c, 2u, host, machine, o) == 0u,
			      "a rule over archived copies did not read back, or was not theirs alone");
		}
		in[2] = rule("prune * age 1d");
		in[3] = rule("policy log drop");
		CHECK(fzn_retain_select_archived(in, 4u, host, machine, out) == 2u
		              && out[0].archived && out[1].archived
		              && fzn_retain_select_here(in, 4u, host, machine, out) == 2u
		              && !out[0].archived && !out[1].archived,
		      "the archive's selection did not take its rules alone, a policy among none of "
		      "them, or the live log's took them");
	}
}

/* A DEFAULT POLICY PER KIND, sec 566: everything and nothing, each one
 * line; keep wins where two disagree; under drop only a keep rule holds. */
static void test_policies(void)
{
	static const char *const BAD[] = {
		"policy messages drop age 1d",  "policy log drop netcfgd",
		"policy log copy drop",         "policy notes drop",
		"policy messages maybe",        "policy messages",
		"policy log keep level=D",
		"policy messages drop contact=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	};
	static const char H[] = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
	const uint64_t now = 100u * DAY;
	const fzn_retain_segment_t s[3] = { { now - (10u * DAY), 100u },
		                            { now - (5u * DAY), 100u },
		                            { now - (1u * DAY), 100u } };
	fzn_retain_rule_t r[4], out[4], x;
	uint8_t host[32], machine[FZN_ENTRY_MACHINE_LEN], other[32];
	char line[FZN_RETAIN_TEXT_MAX], t[FZN_RETAIN_TEXT_MAX];
	size_t i, len = 0;
	int all = 1;

	memset(host, 0xbb, sizeof(host));
	memset(other, 0xcc, sizeof(other));
	memset(machine, 0x0b, sizeof(machine));
	r[0] = rule("policy messages drop");
	r[1] = rule("policy log keep");
	CHECK(r[0].kind == FZN_RETAIN_POLICY && r[0].data == FZN_RETAIN_MESSAGES && r[0].drop
	              && r[1].kind == FZN_RETAIN_POLICY && r[1].data == FZN_RETAIN_LOG
	              && !r[1].drop,
	      "a policy reads, its kind and its default");
	snprintf(line, sizeof(line), "policy log drop host=%s", H);
	r[2] = rule(line);
	CHECK(r[2].kind == FZN_RETAIN_POLICY && r[2].has_host
	              && fzn_retain_text(&r[2], t, sizeof(t), &len) == FZN_RETAIN_OK
	              && strcmp(t, line) == 0 && fzn_retain_parse(t, len, &x) == FZN_RETAIN_OK
	              && memcmp(&x, &r[2], sizeof(x)) == 0,
	      "a scoped policy writes back as it was given, and parses to itself");
	for (i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++)
		all = all && fzn_retain_parse(BAD[i], strlen(BAD[i]), &x) == FZN_RETAIN_ERR_MALFORMED;
	CHECK(all, "a policy with a limit, a program, a selector or a contact, of an unknown kind "
	           "or with no default, is refused");
	x = rule("prune * age 1d");
	x.drop = 1;
	CHECK(fzn_retain_text(&x, t, sizeof(t), &len) == FZN_RETAIN_ERR_MALFORMED,
	      "a prune rule carrying a drop is not a rule");

	/* KEEP WINS, and a policy of another kind is not this kind's. */
	CHECK(fzn_retain_policy_drops(r, 1u, FZN_RETAIN_MESSAGES)
	              && !fzn_retain_policy_drops(r, 1u, FZN_RETAIN_LOG)
	              && !fzn_retain_policy_drops(r, 0u, FZN_RETAIN_MESSAGES),
	      "a drop policy drops its own kind, not another, and none is keep");
	r[3] = rule("policy messages keep");
	CHECK(!fzn_retain_policy_drops(r, 4u, FZN_RETAIN_MESSAGES),
	      "where a keep policy and a drop policy meet, keep wins");

	/* THE LOG UNDER DROP: everything goes but what a keep rule covers. */
	r[0] = rule("policy log drop");
	CHECK(strcmp(plan(s, 3u, r, 1u, now), "111") == 0,
	      "under a drop policy alone every closed segment goes");
	r[1] = rule("keep * age 7d");
	CHECK(strcmp(plan(s, 3u, r, 2u, now), "100") == 0,
	      "and a keep rule holds what it covers");
	r[2] = rule("policy log keep");
	CHECK(strcmp(plan(s, 3u, r, 3u, now), "000") == 0,
	      "a keep policy beside the drop holds everything, as no policy does");
	{
		fzn_retain_walk_t w;
		uint8_t marks[3];

		r[1] = rule("keep * level=E age 30d");
		CHECK(fzn_retain_marks("netcfgd", s, 3u, r, 2u, now, marks) == FZN_RETAIN_OK
		              && marks[0] == FZN_RETAIN_MARK_PRUNED
		              && fzn_retain_walk_init(&w, "netcfgd", r, 2u, now) == FZN_RETAIN_OK
		              && fzn_retain_walk_entry(&w, marks[0], now - DAY, FZN_ENTRY_DEBUG, "a",
		                                       (const uint8_t *)"x", 1u, 10u)
		              && !fzn_retain_walk_entry(&w, marks[0], now - DAY, FZN_ENTRY_ERROR, "a",
		                                        (const uint8_t *)"x", 1u, 10u),
		      "under drop, an entry goes unless an entry keep rule holds it");
	}

	/* ONE POLICY PER KIND reaches the log and its copies alike; scoped,
	 * only where it is scoped to. */
	r[0] = rule("policy log drop");
	r[1] = rule("prune * copy age 30d");
	snprintf(line, sizeof(line), "policy messages drop host=%s", H);
	r[2] = rule(line);
	r[3] = rule("policy messages keep");
	CHECK(fzn_retain_select_here(r, 4u, host, machine, out) == 1u
	              && out[0].kind == FZN_RETAIN_POLICY
	              && fzn_retain_select_copies(r, 4u, host, machine, out) == 2u
	              && fzn_retain_select_source(out, 2u, other, out) == 2u,
	      "a log policy is not reaching the log and every source's copies");
	CHECK(fzn_retain_select_messages(r, 4u, host, machine, out) == 1u
	              && !out[0].drop
	              && fzn_retain_select_messages(r, 4u, other, machine, out) == 2u
	              && !fzn_retain_policy_drops(out, 2u, FZN_RETAIN_MESSAGES),
	      "a policy scoped to another host reaches only it, and keep still wins there");
}

/* ---- what a rule weighs, sec 2069 ---------------------------------------- */

#define HOUR (3600ull * 1000000ull)
#define SIM_MAX 4096u

static uint32_t sim_seed;

/* A SEGMENT'S BYTES, a megabyte give or take a fifth, as a daemon's vary. */
static uint64_t jittered(void)
{
	sim_seed = sim_seed * 1103515245u + 12345u;
	return 838861u + (uint64_t)((sim_seed >> 8) % 419430u);
}

/* THE FIXTURE STORE: `hours` of segments, one an hour, ending at `now`. */
static size_t fixture(fzn_retain_segment_t *s, size_t hours, uint64_t now)
{
	size_t i;

	for (i = 0; i < hours; i++) {
		s[i].closed_us = now - (uint64_t)(hours - 1u - i) * HOUR;
		s[i].bytes = jittered();
	}
	return hours;
}

/* MEASURED: the rules run for `days` more on the fixture, a segment written
 * each hour and the plan applied after it, as the daemon's rounds do --
 * what is held at the end. */
static uint64_t run_for(fzn_retain_segment_t *s, size_t n, const fzn_retain_rule_t *r, size_t nr,
                        uint64_t now, size_t days)
{
	uint8_t gone[SIM_MAX];
	uint64_t held = 0;
	size_t h, i, k;

	for (h = 1; h <= days * 24u; h++) {
		if (n == SIM_MAX)
			return UINT64_MAX; /* held more than the run can: grows */
		s[n].closed_us = now + (uint64_t)h * HOUR;
		s[n].bytes = jittered();
		n++;
		if (fzn_retain_plan("fuzznetd", s, n, r, nr, now + (uint64_t)h * HOUR, gone) != FZN_RETAIN_OK)
			return 0;
		for (i = 0, k = 0; i < n; i++)
			if (!gone[i])
				s[k++] = s[i];
		n = k;
	}
	for (i = 0; i < n; i++)
		held += s[i].bytes;
	return held;
}

/* WITHIN A FACTOR of 1.25 either way: the estimate's stated accuracy. */
static int near(uint64_t estimate, uint64_t measured)
{
	return estimate * 4u <= measured * 5u && measured * 4u <= estimate * 5u;
}

/* A HEAVY RULE'S REFUSAL FITS A STATUS, sec 2086: at 4cd065f7 it was the
 * whole estimate and the bounds after it, and a STATUS's 200 bytes ended
 * at "1.0 GB more m", its force lost. The force first, every figure kept,
 * within 200 bytes for the longest figures there are. */
static void test_heavy_words(void)
{
	char out[512];
	size_t n;

	n = fzn_retain_heavy_words(9ull << 20, 1ull << 30, 3ull << 20, 1ull << 20, 1ull << 30, out, sizeof(out));
	CHECK(n == strlen(out) && strncmp(out, "too heavy: add it with force", 28) == 0,
	      "a heavy rule's refusal does not begin with its force");
	CHECK(strstr(out, "9.0 MB more held (weigh/stored is 1.0 MB)") && strstr(out, "1.0 GB more moved a day")
	              && strstr(out, "(weigh/moved is 1.0 GB)") && strstr(out, "growing 3.0 MB a day without end"),
	      "a heavy rule's refusal lost a figure");
	n = fzn_retain_heavy_words(1023u, 1023u, 1023u, 1023u, 1023u, out, sizeof(out));
	CHECK(n <= FZN_RETAIN_HEAVY_WORDS_MAX && n <= 200u && strstr(out, "without end"),
	      "a heavy rule's refusal with its longest figures passes a STATUS's 200 bytes");
	n = fzn_retain_heavy_words(UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, out, sizeof(out));
	CHECK(n <= 200u, "a heavy rule's refusal of the largest figures passes a STATUS's 200 bytes");
	n = fzn_retain_heavy_words(5u, 0u, 0u, 1u, 1u, out, sizeof(out));
	CHECK(!strstr(out, "growing"), "growth said where none rises");
}

static void test_weigh(void)
{
	static fzn_retain_segment_t s[SIM_MAX];
	const uint64_t now = 400ull * DAY;
	fzn_retain_rule_t now_rules[4], then_rules[4];
	fzn_retain_weight_t w;
	size_t n;

	/* NO RULES NOW, `prune * age 3d` THEN: ten days held, three kept. */
	sim_seed = 7u;
	n = fixture(s, 240u, now);
	then_rules[0] = rule("prune * age 3d");
	CHECK(fzn_retain_weigh("fuzznetd", s, n, 0, 0, now_rules, 0, then_rules, 1, now, &w) == FZN_RETAIN_OK
	              && w.kept_now == w.held && w.kept_then < w.held / 3u && w.kept_then > w.held / 4u
	              && w.grows_now >= w.rate * 9u / 10u && w.grows_now <= w.rate && !w.grows_then && !w.bound,
	      "a prune by age weighed: everything kept and growing now, a third of ten days kept then, and "
	      "the growth gone");
	{
		const uint64_t steady = w.steady_then, measured = run_for(s, n, then_rules, 1, now, 30u);

		CHECK(near(steady, measured), "the long run of `prune * age 3d` within a factor of 1.25 of 30 "
		                              "days of the rules run on the fixture store");
	}
	/* A SIZE: what is held stops at it. */
	sim_seed = 11u;
	n = fixture(s, 240u, now);
	then_rules[0] = rule("prune * size 100M");
	CHECK(fzn_retain_weigh("fuzznetd", s, n, 0, 0, now_rules, 0, then_rules, 1, now, &w) == FZN_RETAIN_OK
	              && !w.grows_then && near(w.steady_then, run_for(s, n, then_rules, 1, now, 30u)),
	      "a prune by size: bounded, and the long run within a factor of 1.25 of the rules run");
	/* A COUNT. */
	sim_seed = 13u;
	n = fixture(s, 240u, now);
	then_rules[0] = rule("prune * count 48");
	CHECK(fzn_retain_weigh("fuzznetd", s, n, 0, 0, now_rules, 0, then_rules, 1, now, &w) == FZN_RETAIN_OK
	              && near(w.steady_then, run_for(s, n, then_rules, 1, now, 30u)),
	      "a prune by count: the long run within a factor of 1.25 of the rules run");
	/* A KEEP UNDER A DROP POLICY: a month held, where a week is now. */
	sim_seed = 17u;
	n = fixture(s, 240u, now);
	now_rules[0] = rule("policy log drop");
	now_rules[1] = rule("keep * age 7d");
	then_rules[0] = now_rules[0];
	then_rules[1] = now_rules[1];
	then_rules[2] = rule("keep * age 30d");
	CHECK(fzn_retain_weigh("fuzznetd", s, n, 0, 0, now_rules, 2, then_rules, 3, now, &w) == FZN_RETAIN_OK
	              && !w.grows_now && !w.grows_then && w.steady_then > 3u * w.steady_now
	              && near(w.steady_then, run_for(s, n, then_rules, 3, now, 40u)),
	      "a keep of a month under a drop policy weighs four times a week's, within 1.25 of the rules run");
	/* A KEEP FOR TEN YEARS beside a prune of a week: the keep wins, and the
	 * long run is ten years' worth, simulated coarsely. */
	sim_seed = 19u;
	n = fixture(s, 240u, now);
	now_rules[0] = rule("prune * age 7d");
	then_rules[0] = now_rules[0];
	then_rules[1] = rule("keep * age 3650d");
	CHECK(fzn_retain_weigh("fuzznetd", s, n, 0, 0, now_rules, 1, then_rules, 2, now, &w) == FZN_RETAIN_OK
	              && !w.grows_then && w.steady_then / w.rate >= 3600u && w.steady_then / w.rate <= 3700u
	              && w.steady_now / w.rate >= 6u && w.steady_now / w.rate <= 8u,
	      "a keep of ten years over a prune of a week: ten years' worth then, a week now");
	/* AN ENTRY RULE is weighed as its segments: a bound. */
	then_rules[0] = rule("prune * level=DT age 1d");
	CHECK(fzn_retain_weigh("fuzznetd", s, n, 0, 0, now_rules, 1, then_rules, 1, now, &w) == FZN_RETAIN_OK && w.bound,
	      "a rule over entries is weighed as a bound");
	/* NOTHING HELD: the hints. */
	then_rules[0] = rule("keep * age 30d");
	CHECK(fzn_retain_weigh("fuzznetd", s, 0, 1000000u, 65536u, now_rules, 0, then_rules, 1, now, &w) == FZN_RETAIN_OK
	              && w.rate == 1000000u && !w.held && w.grows_then >= 900000u,
	      "with nothing held the rate given stands in, and everything kept grows");
	CHECK(fzn_retain_weigh("fuzznetd", s, 0, 0, 0, now_rules, 0, then_rules, 1, now, &w) == FZN_RETAIN_OK
	              && !w.rate && !w.steady_then && !w.grows_then,
	      "with nothing held and no rate there is nothing to weigh");
	CHECK(fzn_retain_weigh("fuzznetd", s, 1, 0, 0, NULL, 1, then_rules, 1, now, &w) == FZN_RETAIN_ERR_MALFORMED,
	      "no rules where some are counted is refused");
}

/* A SERIES OF ANOTHER KIND WEIGHED, sec 2138: its items are what is counted, a month is let go
 * whole and the current one never, a ring grows no further, merged items count for what they
 * stand for, and one item says no rate. */
static void test_weigh_series(void)
{
	static fzn_retain_segment_t s[SIM_MAX];
	const uint64_t now = 400ull * DAY;
	fzn_retain_series_t how;
	fzn_retain_rule_t r[2];
	fzn_retain_weight_t w;
	size_t i;

	/* TEN A DAY FOR A HUNDRED DAYS, a hundred bytes each. */
	memset(s, 0, sizeof(s));
	memset(&how, 0, sizeof(how));
	for (i = 0; i < 1000u; i++) {
		s[i].closed_us = now - (uint64_t)i * (DAY / 10u);
		s[i].bytes = 100u;
	}
	r[0] = rule("prune messages contact=5858585858585858585858585858585858585858585858585858585858585858 count 50");
	CHECK(fzn_retain_weigh_series(s, 1000u, &how, NULL, 0, r, 1, now, &w) == FZN_RETAIN_OK && w.kept_now == 100000u
	              && w.kept_then == 5000u && w.steady_then == 5000u && w.grows_now >= 900u && !w.grows_then,
	      "a count of fifty lines did not weigh fifty lines, or everything kept now did not grow");
	r[0] = rule("prune records text=seen/ age 10d");
	CHECK(fzn_retain_weigh_series(s, 1000u, &how, NULL, 0, r, 1, now, &w) == FZN_RETAIN_OK && w.steady_then >= 9900u
	              && w.steady_then <= 10200u && !w.bound,
	      "a records rule naming a text was not weighed as reaching its series whole");
	r[0] = rule("policy messages drop");
	r[1] = rule("keep messages age 10d");
	CHECK(fzn_retain_weigh_series(s, 1000u, &how, r, 1, r, 2, now, &w) == FZN_RETAIN_OK && !w.kept_now && !w.steady_now
	              && w.kept_then >= 9900u && w.kept_then <= 10200u && !w.grows_now && !w.grows_then,
	      "a policy that drops was not weighed as holding nothing, or a keep over it as its ten days");
	/* THE CURRENT MONTH, begun twenty days ago. */
	how.month_us = now - 20u * DAY;
	r[0] = rule("prune messages age 1d");
	CHECK(fzn_retain_weigh_series(s, 1000u, &how, NULL, 0, r, 1, now, &w) == FZN_RETAIN_OK && w.kept_then >= 20000u
	              && w.kept_then <= 20200u && w.steady_then >= 29000u && w.steady_then <= 31000u,
	      "a day's age was weighed as letting the current month go, or as holding less than a month");
	r[0] = rule("policy messages drop");
	CHECK(fzn_retain_weigh_series(s, 1000u, &how, NULL, 0, r, 1, now, &w) == FZN_RETAIN_OK && w.steady_then && w.comes_now
	              && !w.comes_then,
	      "a policy that drops was weighed as taking lines from other hosts for the month it cannot let go");
	how.month_us = 0;
	/* EACH ITEM OF FOUR: fifty lines are thirteen of them. */
	how.merged = 4u;
	r[0] = rule("prune messages count 50");
	CHECK(fzn_retain_weigh_series(s, 1000u, &how, NULL, 0, r, 1, now, &w) == FZN_RETAIN_OK && w.kept_then == 1300u,
	      "a count over merged items was not weighed by what each stands for");
	how.merged = 0;
	/* A RING of 1024. */
	how.ring = 1024u;
	CHECK(fzn_retain_weigh_series(s, 1000u, &how, NULL, 0, NULL, 0, now, &w) == FZN_RETAIN_OK && !w.grows_now
	              && w.steady_now == 102400u,
	      "a ring everything is kept in was weighed as growing, or past what it holds");
	how.ring = 0;
	/* ONE ITEM: held, and no rate to grow by. */
	r[0] = rule("prune records count 1");
	CHECK(fzn_retain_weigh_series(s, 1u, &how, NULL, 0, r, 1, now, &w) == FZN_RETAIN_OK && w.steady_now == 100u
	              && w.steady_then == 100u && !w.grows_now,
	      "one item was weighed as nothing held, or as growing");
}

int main(void)
{
	test_lines();
	test_plans();
	test_entries();
	test_text();
	test_text_selector();
	test_scope();
	test_copy_rules();
	test_source();
	test_message_rules();
	test_contacts_each_all_and_default();
	test_history_rules();
	test_streams_rules();
	test_thin_rules();
	test_thin_summary();
	test_archive_rules();
	test_policies();
	test_weigh();
	test_weigh_series();
	test_heavy_words();
	if (failures) {
		fprintf(stderr, "retain_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("retain_test: all %d checks passed\n", checks);
	return 0;
}
