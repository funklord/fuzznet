/* state/schema.h and node/schema.h, sec 686: the parsers a reader and a
 * writer share, a family found and its edges, overlap, fuzznet's own
 * declarations each sound, an extension's refused where it claims a cell,
 * and the verbs paged within one reply. */
#define _POSIX_C_SOURCE 200809L /* setenv, for the nights the clocks are moved */
#include "../schema.h"
#include "../../state/schema.h"
#include "../../state/setting.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int failures;
static int checks;

static void check_at(int ok, int line, const char *what)
{
	checks++;
	if (!ok) {
		failures++;
		printf("  FAIL schema_test.c:%d: %s\n", line, what);
	}
}

#define CHECK(cond, what) check_at((cond) ? 1 : 0, __LINE__, (what))

#define B(s) (const uint8_t *)(s), strlen(s)

static void test_the_parsers(void)
{
	uint64_t n = 0;
	char host[16];
	uint16_t port = 0;

	CHECK(fzn_schema_flag(B("on")) == 1 && fzn_schema_flag(B("1")) == 1
	              && fzn_schema_flag(B("off")) == 0 && fzn_schema_flag(B("0")) == 0
	              && fzn_schema_flag(B("yes")) == -1 && fzn_schema_flag(B("01")) == -1
	              && fzn_schema_flag(B("")) == -1,
	      "a flag is not on, 1, off or 0 alone");
	CHECK(fzn_schema_count(B("255"), 1u, 255u, &n) && n == 255u
	              && !fzn_schema_count(B("256"), 1u, 255u, &n)
	              && !fzn_schema_count(B("0"), 1u, 255u, &n)
	              && fzn_schema_count(B("0"), 0u, 255u, &n) && n == 0u
	              && !fzn_schema_count(B("0001"), 0u, 255u, &n)
	              && !fzn_schema_count(B("1a"), 0u, 255u, &n) && !fzn_schema_count(B(""), 0u, 9u, &n),
	      "a count's bounds, its digit limit or its digits are wrong");
	CHECK(fzn_schema_count(B("1000000000000000000"), 0u, 1000000000000000000u, &n)
	              && n == 1000000000000000000u
	              && !fzn_schema_count(B("9999999999999999999"), 0u, 1000000000000000000u, &n),
	      "a count near the 64-bit edge overflowed or was taken past its bound");
	CHECK(fzn_schema_duration(B("14d"), 1u, 315360000u, &n) && n == 14u * 86400u
	              && fzn_schema_duration(B("90m"), 1u, 315360000u, &n) && n == 5400u
	              && fzn_schema_duration(B("30s"), 1u, 315360000u, &n) && n == 30u
	              && !fzn_schema_duration(B("3651d"), 1u, 315360000u, &n)
	              && !fzn_schema_duration(B("2w"), 1u, 315360000u, &n)
	              && !fzn_schema_duration(B("d"), 1u, 315360000u, &n)
	              && !fzn_schema_duration(B("0s"), 1u, 315360000u, &n),
	      "a duration's units, its bound or its shape are wrong");
	CHECK(fzn_schema_address(B("10.0.0.1 2947"), host, sizeof(host), &port)
	              && strcmp(host, "10.0.0.1") == 0 && port == 2947u
	              && fzn_schema_address(B("::1 9"), host, sizeof(host), &port) && port == 9u
	              && !fzn_schema_address(B("host"), host, sizeof(host), &port)
	              && !fzn_schema_address(B("h 0"), host, sizeof(host), &port)
	              && !fzn_schema_address(B("h 65536"), host, sizeof(host), &port)
	              && !fzn_schema_address(B("a_b 1"), host, sizeof(host), &port)
	              && !fzn_schema_address(B("averyveryverylonghost 1"), host, sizeof(host), &port)
	              && !fzn_schema_address(B("averyveryverylonghost 1"), NULL, 10u, NULL)
	              && fzn_schema_address(B("averyveryverylonghost 1"), NULL, 0u, NULL),
	      "an address's host, its port or its bound is read wrongly");
}

static const fzn_schema_entry_t TABLE[] = {
	{ "a/b", FZN_SCHEMA_COUNT, FZN_SCHEMA_ESTATE, 1u, 9u, "1", "", 0u, "an a", NULL, 0u },
	{ "fam/", FZN_SCHEMA_TEXT, FZN_SCHEMA_HOST, 1u, 4u, "", "", FZN_SCHEMA_VERB, "a family", NULL, 0u },
};

static void test_find_and_overlap(void)
{
	CHECK(fzn_schema_find(TABLE, 2u, B("a/b")) == &TABLE[0]
	              && fzn_schema_find(TABLE, 2u, B("a/bc")) == NULL
	              && fzn_schema_find(TABLE, 2u, B("a/")) == NULL,
	      "an exact key was found by a prefix of it, or a longer key found it");
	CHECK(fzn_schema_find(TABLE, 2u, B("fam/0af3")) == &TABLE[1]
	              && fzn_schema_find(TABLE, 2u, B("fam/")) == NULL
	              && fzn_schema_find(TABLE, 2u, B("fam/x/y")) == NULL
	              && fzn_schema_find(TABLE, 2u, B("fam/A")) == NULL,
	      "a family's instance is not one word of a-z and 0-9");
	CHECK(fzn_schema_overlap("a/b", "a/b") && fzn_schema_overlap("fam/", "fam/x")
	              && fzn_schema_overlap("fam/x", "fam/") && fzn_schema_overlap("fam/", "fam/sub/")
	              && !fzn_schema_overlap("a/b", "a/bc") && !fzn_schema_overlap("a/b", "b/a")
	              && fzn_schema_overlap("a/", "a/b"),
	      "two declarations claiming one cell were not seen, or two apart were");
	CHECK(fzn_schema_check(&TABLE[1], B("abcd")) == NULL
	              && fzn_schema_check(&TABLE[1], B("abcde")) != NULL
	              && fzn_schema_check(&TABLE[1], (const uint8_t *)"a\tb", 3u) != NULL,
	      "a text's length or printability was not checked");
}

/* FUZZNET'S OWN, each sound: a key that is a key, a type, a scope, a
 * default its own check takes, and no two claiming one cell. */
static void test_fuzznets_declarations(void)
{
	size_t i, j, bad = 0, overlapping = 0;

	for (i = 0; i < fzn_node_schema_own_n; i++) {
		const fzn_schema_entry_t *e = &fzn_node_schema_own()[i];

		if (!fzn_setting_key_ok((const uint8_t *)e->key, strlen(e->key)) || !e->scopes
		    || !e->summary || !e->summary[0]
		    || (e->def[0] && fzn_schema_check(e, B(e->def)) != NULL)) {
			printf("  declaration %s is not sound\n", e->key);
			bad++;
		}
		for (j = i + 1u; j < fzn_node_schema_own_n; j++)
			overlapping += fzn_schema_overlap(e->key, fzn_node_schema_own()[j].key) ? 1u : 0u;
	}
	CHECK(fzn_node_schema_own_n >= 20u && bad == 0u && overlapping == 0u,
	      "one of fuzznet's declarations is not sound, or two claim one cell");
	CHECK(fzn_node_schema_find(NULL, B("archive/erasure")) != NULL
	              && fzn_schema_check(fzn_node_schema_find(NULL, B("archive/erasure")), B("30+3"))
	                         != NULL
	              && fzn_schema_check(fzn_node_schema_find(NULL, B("archive/erasure")), B("31+1"))
	                         == NULL,
	      "the erasure's K+M is not checked as its reader reads it");
	/* A CONVERSATION'S MUTE, sec 2153: on, off, or until a time, asked for
	 * so long; what does not read is refused as it is written. */
	{
		static const struct {
			const char *value;
			int is;
			uint64_t until, span;
		} mutes[] = {
			{ "on", 1, 0, 0 }, { "1", 1, 0, 0 }, { "off", 0, 0, 0 },
			{ "until 1700003600 for 3600", 1, 1700003600u, 3600u },
			{ "until 1700003600 for 31622400", 1, 1700003600u, 31622400u },
			{ "until 1700003600 for 31622401", -1, 0, 0 }, { "until 1700003600 for 0", -1, 0, 0 },
			{ "until 0 for 60", -1, 0, 0 }, { "until 1700003600", -1, 0, 0 },
			{ "until 1700003600 for ", -1, 0, 0 }, { "until 1700003600 for 60 ", -1, 0, 0 },
			{ "until 99999999999999999999 for 60", -1, 0, 0 }, { "until x for 60", -1, 0, 0 },
			{ "tomorrow", -1, 0, 0 }, { "", -1, 0, 0 },
		};
		const fzn_schema_entry_t *e = fzn_node_schema_find(NULL, B("message/mute/ab"));
		const fzn_schema_entry_t *every = fzn_node_schema_find(NULL, B("message/muteall/ab"));
		uint64_t until, span, left = 7;

		CHECK(every && strlen(every->key) + 48u <= FZN_SETTING_KEY_MAX, "a mute of every host has no room for whose it is");

		for (i = 0; i < sizeof(mutes) / sizeof(mutes[0]); i++) {
			const int is = fzn_node_mute_read(B(mutes[i].value), &until, &span);

			CHECK(is == mutes[i].is && (is < 0 || (until == mutes[i].until && span == mutes[i].span)),
			      mutes[i].value[0] ? mutes[i].value : "an empty mute was read as one");
			CHECK(e && (fzn_schema_check(e, B(mutes[i].value)) == NULL) == (mutes[i].is >= 0),
			      "a mute was taken or refused where its reader does otherwise");
			CHECK(every && (fzn_schema_check(every, B(mutes[i].value)) == NULL) == (mutes[i].is >= 0),
			      "a mute of every host was taken or refused where its reader does otherwise");
		}
		CHECK(fzn_node_mute_stands(B("on"), 1, &left) && left == 0 && !fzn_node_mute_stands(B("off"), 1, &left),
		      "a mute for good did not stand, or none did");
#define HOUR "until 1700003600 for 3600"
		CHECK(fzn_node_mute_stands(B(HOUR), 1700000000u, &left) && left == 3600u
		              && fzn_node_mute_stands(B(HOUR), 1700003599u, &left) && left == 1u
		              && !fzn_node_mute_stands(B(HOUR), 1700003600u, &left) && left == 0
		              && !fzn_node_mute_stands(B(HOUR), 1800000000u, &left),
		      "an hour's mute did not end by itself as the hour did");
		/* THE CLOCK SET BACK SINCE: an hour's mute is at most two long. */
		CHECK(fzn_node_mute_stands(B(HOUR), 1700003600u - 7200u, &left) && left == 7200u
		              && !fzn_node_mute_stands(B(HOUR), 1700003600u - 7201u, &left)
		              && !fzn_node_mute_stands(B(HOUR), 0u, &left),
		      "an hour's mute outlasted two hours for a clock set back");
#undef HOUR
	}
	/* A CONVERSATION PUT AWAY, sec 2168: written, read back and taken as a
	 * setting; one of any other shape refused as it is written. */
	{
		static const char *const not[] = {
			"on", "off", "", "away", "back", "back 0", "back x", "back 5 ", "away 5", "away 5 after 0",
			"away 5 after 0 of ", "away 5 after 0 of ab",
			"away 0 after 0 of 7777777777777777777777777777777777777777777777777777777777777777",
			"away 5 after 0 of 777777777777777777777777777777777777777777777777777777777777777G",
			"away 5 after 0 of 7777777777777777777777777777777777777777777777777777777777777777 ",
			"away 5 before 0 of 777777777777777777777777777777777777777777777777777777777777777",
		};
		const fzn_schema_entry_t *e = fzn_node_schema_find(NULL, B("message/away/ab"));
		const fzn_schema_entry_t *blocked = fzn_node_schema_find(NULL, B("contact/blocked/ab"));
		const uint8_t *called = NULL;
		size_t called_len = 0;
		const fzn_schema_entry_t *refused = fzn_node_schema_find(NULL, B("contact/refused/ab"));
		uint8_t key[FZN_PUBKEY_LEN], got[FZN_PUBKEY_LEN];
		char value[FZN_NODE_AWAY_LEN];
		uint64_t at = 0, after = 0;
		size_t n;

		memset(key, 0xa7, sizeof(key));
		n = fzn_node_away_write(value, 1700000000123u, 1700000000001u, key);
		CHECK(n && e && !fzn_schema_check(e, (const uint8_t *)value, n)
		              && fzn_node_away_read((const uint8_t *)value, n, &at, &after, got) == 1 && at == 1700000000123u
		              && after == 1700000000001u && !memcmp(got, key, sizeof(key)),
		      "a conversation put away was not read as it was written");
		/* A LINE'S TIME IS ITS WRITER'S WORD, the longest among them. */
		n = fzn_node_away_write(value, 5u, UINT64_MAX, key);
		CHECK(n && e && !fzn_schema_check(e, (const uint8_t *)value, n)
		              && fzn_node_away_read((const uint8_t *)value, n, &at, &after, got) == 1
		              && fzn_node_away_stays(after, UINT64_MAX, 0),
		      "a line from the end of time could not be put away");
		n = fzn_node_away_write(value, 7u, 0, NULL);
		CHECK(n && e && !fzn_schema_check(e, (const uint8_t *)value, n)
		              && fzn_node_away_read((const uint8_t *)value, n, &at, &after, got) == 0 && at == 7u,
		      "one brought back was not read as it was written");
		CHECK(!fzn_node_away_write(value, 0, 0, key), "one put away at no time was written");
		for (i = 0; i < sizeof(not) / sizeof(not[0]); i++)
			CHECK(fzn_node_away_read(B(not[i]), &at, &after, got) == -1 && e && fzn_schema_check(e, B(not[i])),
			      not[i][0] ? not[i] : "an empty value was read as one put away");
		/* A PERSON BLOCKED, sec 2293: who, and what they were called. */
#define SEVENS "7777777777777777777777777777777777777777777777777777777777777777"
		CHECK(blocked && !fzn_schema_check(blocked, B(SEVENS " Our family")) && !fzn_schema_check(blocked, B(SEVENS))
		              && !fzn_schema_check(blocked, B("off")) && fzn_schema_check(blocked, B("on"))
		              && fzn_schema_check(blocked, B(SEVENS " ")) && fzn_schema_check(blocked, B(SEVENS "x"))
		              && fzn_schema_check(blocked, B("777")),
		      "the word of somebody blocked is taken wrongly");
		CHECK(fzn_node_blocked_read(B(SEVENS " Our family"), got, &called, &called_len) == 1 && got[0] == 0x77 && got[31] == 0x77
		              && called_len == 10u && !memcmp(called, "Our family", 10u)
		              && fzn_node_blocked_read(B(SEVENS), got, &called, &called_len) == 1 && !called_len
		              && fzn_node_blocked_read(B("off"), got, &called, &called_len) == 0
		              /* A KEY CUT SHORT, whose rest is whatever lies after it. */
		              && fzn_node_blocked_read((const uint8_t *)SEVENS, 50u, got, &called, &called_len) == -1,
		      "somebody blocked is not read as they were written");
		/* A REQUEST REFUSED, sec 2292: by when it runs out, one that says it knows this user apart. */
		CHECK(refused && !fzn_schema_check(refused, B("until 1700000000")) && !fzn_schema_check(refused, B("until 1700000000 known"))
		              && fzn_schema_check(refused, B("until 0")) && fzn_schema_check(refused, B("until 17 "))
		              && fzn_schema_check(refused, B("until 17 knowing")) && fzn_schema_check(refused, B("1700000000")),
		      "a refused request's word is read wrongly");
		CHECK(fzn_node_refused_covers(B("until 100"), 100u, 0) && !fzn_node_refused_covers(B("until 100"), 101u, 0)
		              && !fzn_node_refused_covers(B("until 100"), 100u, 1) && fzn_node_refused_covers(B("until 100 known"), 900u, 1)
		              && !fzn_node_refused_covers(B("until 100 known"), 900u, 0) && !fzn_node_refused_covers(B("off"), 0u, 0),
		      "a refusal covers another request than it was of, or not its own");
		CHECK(fzn_node_away_stays(10u, 10u, 0) && !fzn_node_away_stays(10u, 11u, 0) && fzn_node_away_stays(10u, 11u, 1)
		              && fzn_node_away_stays(0, 0, 0) && !fzn_node_away_stays(0, 1u, 0),
		      "one put away did not come back by a later line, or came back by another");
	}
	/* THE LOG'S CELLS, sec 735, as `--log-level` and `--log-scope` read
	 * them: names and letters, and nothing else. */
	CHECK(fzn_node_schema_log_level(B("critical")) == 1 && fzn_node_schema_log_level(B("T")) == 8
	              && fzn_node_schema_log_level(B("info")) == 5
	              && fzn_node_schema_log_level(B("i")) == 0
	              && fzn_node_schema_log_level(B("infos")) == 0
	              && fzn_node_schema_log_level(B("")) == 0,
	      "a log level's name or letter is read wrongly");
	CHECK(fzn_schema_check(fzn_node_schema_find(NULL, B("log/level")), B("debug")) == NULL
	              && fzn_schema_check(fzn_node_schema_find(NULL, B("log/level")), B("loud"))
	                         != NULL
	              && fzn_schema_check(fzn_node_schema_find(NULL, B("log/scope")), B("estate"))
	                         == NULL
	              && fzn_schema_check(fzn_node_schema_find(NULL, B("log/scope")),
	                                  B("host-private"))
	                         == NULL
	              && fzn_schema_check(fzn_node_schema_find(NULL, B("log/scope")), B("public"))
	                         != NULL
	              && fzn_schema_check(fzn_node_schema_find(NULL, B("log/segment")), B("4096"))
	                         == NULL
	              && fzn_schema_check(fzn_node_schema_find(NULL, B("log/segment")), B("4095"))
	                         != NULL,
	      "a log cell takes a value its reader would not, or refuses one it would");
	/* THE SAFE DIRECTION, sec 981: off over on where off is safer, the larger
	 * k, nothing of a cell declaring none or of a value it does not take. */
	{
		const fzn_schema_entry_t *pub = fzn_node_schema_find(NULL, B("routing/public"));
		const fzn_schema_entry_t *k = fzn_node_schema_find(NULL, B("revocation/k"));
		const fzn_schema_entry_t *conf = fzn_node_schema_find(NULL, B("invite/confirm"));
		const fzn_schema_entry_t *win = fzn_node_schema_find(NULL, B("journal/window"));

		CHECK(fzn_schema_safer(pub, B("on"), B("off")) && !fzn_schema_safer(pub, B("off"), B("on"))
		              && fzn_schema_safer(pub, B("1"), B("0"))
		              && !fzn_schema_safer(pub, B("off"), B("off"))
		              && fzn_schema_safer(k, B("2"), B("3")) && !fzn_schema_safer(k, B("3"), B("2"))
		              && fzn_schema_safer(conf, B("off"), B("on"))
		              && !fzn_schema_safer(win, B("60"), B("30"))
		              && !fzn_schema_safer(k, B("2"), B("x")),
		      "a safe direction chose the wrong side, or one a cell does not declare");
	}
}

/* WHO DECIDES A LOGIN, sec 1737: refused as it is written, where its
 * reader would refuse every login after. */
static int takes(const char *key, const char *value)
{
	const fzn_schema_entry_t *e = fzn_node_schema_find(NULL, B(key));

	return e && fzn_schema_check(e, B(value)) == NULL;
}

static void test_the_logins(void)
{
#define K64(c) c c c c c c c c c c c c c c c c
#define A64 K64("aaaa")
#define B64_ K64("bbbb")
	static const char *const good[] = { "local", A64, A64 " " B64_, A64 " k=1", A64 " " B64_ " k=2",
		                            "group=deciders", "group=deciders k=12" };
	static const char *const bad[] = { "locals", "local k=1", "nonsense", A64 " " A64, A64 " k=2", A64 " k=0",
		                           A64 " k=x", A64 "  " B64_, A64 " ", " " A64, A64 " k=1 " B64_,
		                           "group=", "group=a b", "group=a " A64, A64 " group=a", "k=1",
		                           "group=a k=100", K64("AAAA") };
	size_t i;

	for (i = 0; i < sizeof(good) / sizeof(good[0]); i++)
		CHECK(takes("auth/decide", good[i]), good[i]);
	for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
		CHECK(!takes("auth/decide", bad[i]), bad[i]);
	CHECK(takes("auth/offline", "1d") && takes("auth/offline", "0s") && takes("auth/offline", "90m")
	              && !takes("auth/offline", "00s") && !takes("auth/offline", "1week") && !takes("auth/offline", "d"),
	      "an offline bound is not checked as its reader reads it");
	CHECK(takes("auth/password/00", "a2$1$1$x$y"), "a password's own cell is not declared");
	/* TWO WORDS PAST ITS PREFIX, so no family's instance: undeclared. */
	CHECK(!fzn_node_schema_find(NULL, B("auth/login/network/00")), "a login's cell was answered as another's");
}

static const fzn_schema_entry_t EXTRA[] = {
	{ "app/theme", FZN_SCHEMA_TEXT, FZN_SCHEMA_HOST, 1u, 16u, "dark", "", 0u, "a theme", NULL, 0u },
};

static void test_an_extensions(void)
{
	static const fzn_schema_entry_t claims[] = {
		{ "location/enabled", FZN_SCHEMA_FLAG, FZN_SCHEMA_HOST, 0u, 0u, "", "", 0u, "x", NULL, 0u },
	};
	static const fzn_schema_entry_t inside[] = {
		{ "sticker/abc", FZN_SCHEMA_TEXT, FZN_SCHEMA_HOST, 0u, 0u, "", "", 0u, "x", NULL, 0u },
	};
	static const fzn_schema_entry_t twice[] = {
		{ "app/", FZN_SCHEMA_TEXT, FZN_SCHEMA_HOST, 0u, 0u, "", "", 0u, "x", NULL, 0u },
		{ "app/x", FZN_SCHEMA_TEXT, FZN_SCHEMA_HOST, 0u, 0u, "", "", 0u, "x", NULL, 0u },
	};
	static const fzn_schema_entry_t scopeless[] = {
		{ "app/x", FZN_SCHEMA_TEXT, 0u, 0u, 0u, "", "", 0u, "x", NULL, 0u },
	};
	fzn_node_schema_t s = { EXTRA, 1u };

	CHECK(fzn_node_schema_refused(EXTRA, 1u) == NULL, "a sound extension's table was refused");
	CHECK(fzn_node_schema_refused(claims, 1u) && fzn_node_schema_refused(inside, 1u)
	              && fzn_node_schema_refused(twice, 2u) && fzn_node_schema_refused(scopeless, 1u),
	      "an extension claiming fuzznet's cell, inside its family, twice, or with no scope "
	      "was taken");
	CHECK(fzn_node_schema_find(&s, B("app/theme")) == &EXTRA[0]
	              && fzn_node_schema_find(&s, B("location/every")) != NULL
	              && fzn_node_schema_find(&s, B("app/other")) == NULL,
	      "an extension's key, or fuzznet's beside it, was not found");
}

static size_t ask(const fzn_node_schema_t *s, fzn_verb_t verb, const char *arg, char *reply,
                  size_t cap)
{
	fzn_request_t r;

	memset(&r, 0, sizeof(r));
	r.parsed = verb;
	r.arg = (const uint8_t *)arg;
	r.arg_len = strlen(arg);
	return fzn_node_schema_local((void *)s, FZN_ORIGIN_LOCAL, &r, reply, cap);
}

static void test_the_verbs(void)
{
	fzn_node_schema_t s = { EXTRA, 1u };
	/* TWICE THE CAP ASKED WITH, so a page past it is a failed check. */
	char reply[2048];
	const size_t cap = 1024u;
	size_t from = 0, seen = 0, pages = 0, total = fzn_node_schema_own_n + 1u, n;
	char want[16];
	int theme = 0;

	(void)snprintf(want, sizeof(want), "ok %zu ", total);
	for (;;) {
		char arg[32];
		size_t rows = 0;
		const char *w;

		(void)snprintf(arg, sizeof(arg), "schema %zu", from);
		n = ask(&s, FZN_VERB_LIST, arg, reply, cap);
		CHECK(n > 0 && n < cap && strncmp(reply, want, strlen(want)) == 0,
		      "a page is not within one reply, or does not say the total");
		if (!n || strncmp(reply, want, strlen(want)) != 0)
			return;
		w = strchr(reply + strlen(want), ' ');
		while (w && w[1] && w[1] != '\n') {
			rows++;
			theme |= strncmp(w + 1, "app/theme,text,host,1,16,dark,-,-,a%20theme", 43) == 0;
			w = strchr(w + 1, ' ');
		}
		if (!rows)
			break;
		seen += rows;
		from += rows;
		if (++pages > 50u)
			break;
	}
	CHECK(seen == total && pages >= 2u && theme,
	      "the pages did not give every declaration once, the extension's among them");
	CHECK(ask(&s, FZN_VERB_LIST, "schema location/", reply, cap) > 0
	              && strncmp(reply, "ok 8 0 location/enabled,flag,host,0,0,off,-,safe-lower,", 55)
	                         == 0,
	      "a prefix did not narrow the listing");
	CHECK(ask(&s, FZN_VERB_LIST, "schema location/ 3", reply, cap) > 0
	              && strncmp(reply, "ok 8 3 location/accuracy,count,host,0,61440,100,metres,-,",
	                         57) == 0,
	      "a prefix and a FROM together were not read");
	/* WHAT PEERS SEE AND WHICH WAY IS SAFER, in a row's flags, sec 984. */
	CHECK(ask(&s, FZN_VERB_GET, "schema net/address", reply, cap) > 0
	              && strncmp(reply, "ok net/address,address,host,0,253,-,-,advertised,", 49) == 0
	              && ask(&s, FZN_VERB_GET, "schema routing/public", reply, cap) > 0
	              && strncmp(reply, "ok routing/public,flag,estate,0,0,off,-,safe-lower+advertised,",
	                         62) == 0,
	      "a row does not say what peers see, or which way is safer");
	/* A VALUE THIS HOST CANNOT USE, arriving, sec 984: said for the cells it
	 * reads, and only for a value its declaration refuses. */
	{
		static const uint8_t own[FZN_PUBKEY_LEN] = { 1 }, other[FZN_PUBKEY_LEN] = { 2 };
		const fzn_schema_entry_t *e = NULL;
		fzn_setting_t set;

		memset(&set, 0, sizeof(set));
		set.scope = FZN_SCOPE_ESTATE;
		set.key = (const uint8_t *)"journal/window";
		set.key_len = 14u;
		set.set = 1;
		set.value = (const uint8_t *)"abc";
		set.value_len = 3u;
		CHECK(fzn_node_schema_unusable(NULL, &set, own, &e) != NULL && e
		              && strcmp(e->def, "60") == 0,
		      "an estate value its declaration refuses is not said, with its default");
		set.value = (const uint8_t *)"30";
		set.value_len = 2u;
		CHECK(fzn_node_schema_unusable(NULL, &set, own, &e) == NULL, "a usable value is said");
		set.set = 0;
		CHECK(fzn_node_schema_unusable(NULL, &set, own, &e) == NULL, "a clear is said");
		set.set = 1;
		set.scope = FZN_SCOPE_HOST;
		set.key = (const uint8_t *)"location/accuracy";
		set.key_len = 17u;
		set.value = (const uint8_t *)"70000";
		set.value_len = 5u;
		set.about = other;
		CHECK(fzn_node_schema_unusable(NULL, &set, own, &e) == NULL,
		      "another host's own cell, which this host never reads, is said");
		set.about = own;
		CHECK(fzn_node_schema_unusable(NULL, &set, own, &e) != NULL,
		      "this host's own cell past its bound is not said");
		/* HOW IT IS SWITCHED ON FROM AFAR, sec 2198: said where it is set, not on the night it is needed. */
		{
			static const char *const GOOD[] = { "lan 52:54:00:12:34:56", "lan 52-54-00-12-34-56 10.9.0.255:9", "object plug_1" };
			static const char *const BAD[] = { "52:54:00:12:34:56", "lan nas.local", "backup plug", "object Plug" };
			size_t i;

			set.key = (const uint8_t *)"host/wake";
			set.key_len = 9u;
			for (i = 0; i < sizeof(GOOD) / sizeof(GOOD[0]); i++) {
				set.value = (const uint8_t *)GOOD[i];
				set.value_len = (uint32_t)strlen(GOOD[i]);
				CHECK(fzn_node_schema_unusable(NULL, &set, own, &e) == NULL, GOOD[i]);
			}
			for (i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++) {
				set.value = (const uint8_t *)BAD[i];
				set.value_len = (uint32_t)strlen(BAD[i]);
				CHECK(fzn_node_schema_unusable(NULL, &set, own, &e) != NULL, BAD[i]);
			}
		}
		set.key = (const uint8_t *)"nobody/declares";
		set.key_len = 15u;
		CHECK(fzn_node_schema_unusable(NULL, &set, own, &e) == NULL, "an undeclared key is said");
	}
	CHECK(ask(&s, FZN_VERB_GET, "schema sticker/0aff", reply, cap) > 0
	              && strncmp(reply, "ok sticker/,text,estate+host,1,256,-,-,verb,", 44) == 0
	              && ask(&s, FZN_VERB_GET, "schema nope", reply, cap) > 0
	              && strcmp(reply, "error no such setting is declared\n") == 0,
	      "a family's instance was not answered as its family, or an undeclared key was");
	CHECK(ask(&s, FZN_VERB_LIST, "schema a b c", reply, cap) > 0
	              && strncmp(reply, "malformed", 9) == 0
	              && ask(&s, FZN_VERB_GET, "schema", reply, cap) > 0
	              && strncmp(reply, "malformed", 9) == 0
	              && ask(&s, FZN_VERB_LIST, "setting", reply, cap) == 0u,
	      "a bad listing or get was not refused, or another subject was answered");
}

/* QUIET HOURS, sec 2288: read and written as they were, and which hour of the week they hold. */
static void test_quiet_hours(void)
{
	static const char *const BAD[] = { "", "22:00", "22:00-07:0", "24:00-07:00", "22:60-07:00", "22:00 07:00", "22:00-07:00 mtwt---x",
		                           "22:00-07:00 -------", "22:00-07:00 tmwtfss", "22:00-07:00mtwtfss-", "on" };
	static const struct {
		const char *hours;
		unsigned day, hour, minute;
		int held;
		unsigned left_min, since_min, next_min;
	} AT[] = {
		/* NIGHTS: before, within either side of midnight, and as they end. */
		{ "22:00-07:00", 2, 21, 59, 0, 0, 0, 1 },
		{ "22:00-07:00", 2, 22, 0, 1, 540, 0, 0 },
		{ "22:00-07:00", 0, 6, 59, 1, 1, 539, 0 },
		{ "22:00-07:00", 2, 7, 0, 0, 0, 0, 900 },
		/* BEGUN ON WEEKDAYS: Friday's run on into Saturday, and Sunday has none of its own. */
		{ "22:00-07:00 mtwtf--", 5, 6, 0, 1, 60, 480, 0 },
		{ "22:00-07:00 mtwtf--", 5, 23, 0, 0, 0, 0, 47 * 60 },
		{ "22:00-07:00 mtwtf--", 0, 6, 0, 0, 0, 0, 960 },
		/* WHOLE DAYS that follow each other are one. */
		{ "00:00-00:00 -----ss", 5, 12, 0, 1, 36 * 60, 720, 0 },
		{ "00:00-00:00 m-----s", 6, 1, 0, 1, 47 * 60, 60, 0 },
		/* ONCE A WEEK, asked as they have ended. */
		{ "09:00-10:00 m------", 0, 10, 0, 0, 0, 0, 7 * 1440 - 60 },
	};
	fzn_node_hours_t h;
	char back[FZN_NODE_HOURS_LEN];
	size_t i;

	for (i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++)
		CHECK(fzn_node_hours_read((const uint8_t *)BAD[i], strlen(BAD[i]), &h) == -1, BAD[i]);
	CHECK(fzn_node_hours_read((const uint8_t *)"off", 3u, &h) == 0 && !h.days && !fzn_node_hours_write(back, &h),
	      "off was not read as no hours");
	for (i = 0; i < sizeof(AT) / sizeof(AT[0]); i++) {
		uint32_t left = 1u, since = 1u, next = 1u;
		const size_t len = strlen(AT[i].hours);

		CHECK(fzn_node_hours_read((const uint8_t *)AT[i].hours, len, &h) == 1 && fzn_node_hours_write(back, &h) == len
		              && !strcmp(back, AT[i].hours),
		      AT[i].hours);
		CHECK(fzn_node_hours_stand(&h, AT[i].day, (AT[i].hour * 60u + AT[i].minute) * 60u, &left, &since, &next) == AT[i].held
		              && left == AT[i].left_min * 60u && since == AT[i].since_min * 60u && next == AT[i].next_min * 60u,
		      AT[i].hours);
	}
	CHECK(fzn_node_hours_read((const uint8_t *)"00:00-00:00", 11u, &h) == 1, "a whole day was no hours");
	{
		uint32_t left = 0, since, next;

		CHECK(fzn_node_hours_stand(&h, 3u, 60u, &left, &since, &next) == 1 && left == 7u * 86400u,
		      "hours with no gap in the week are not a week's, which is the most");
	}
}

/* THE SECONDS THAT PASS over a change of summer time, sec 2288: in Stockholm the clocks go forward
 * on 2027-03-28 at 02:00, and back on 2027-10-31 at 03:00. */
static void test_the_clocks_are_moved(void)
{
	static const struct {
		const char *what;
		int month, day, hour, summer, by_min, passes_min;
	} AT[] = {
		{ "the night they go forward is no hour shorter", 3, 27, 22, 0, 9 * 60, 8 * 60 },
		{ "what began before they went forward began an hour too early", 3, 28, 5, 1, -7 * 60, 6 * 60 },
		{ "the night they go back is no hour longer", 10, 30, 22, 1, 9 * 60, 10 * 60 },
		{ "what began before they went back began an hour too late", 10, 31, 5, 0, -7 * 60, 8 * 60 },
		{ "an ordinary night is not nine hours", 6, 1, 22, 1, 9 * 60, 9 * 60 },
		{ "the hours of a week on are not a week on", 6, 1, 22, 1, 7 * 1440, 7 * 1440 },
		{ "over the new year", 12, 31, 22, 0, 9 * 60, 9 * 60 },
	};
	size_t i;

	CHECK(setenv("TZ", "CET-1CEST,M3.5.0,M10.5.0/3", 1) == 0, "no time zone could be set");
	tzset();
	for (i = 0; i < sizeof(AT) / sizeof(AT[0]); i++) {
		struct tm t;
		time_t now;

		memset(&t, 0, sizeof(t));
		t.tm_year = 127;
		t.tm_mon = AT[i].month - 1;
		t.tm_mday = AT[i].day;
		t.tm_hour = AT[i].hour;
		t.tm_sec = 17;
		t.tm_isdst = AT[i].summer;
		now = mktime(&t);
		CHECK(fzn_node_wall_away(&t, (uint64_t)now, AT[i].by_min * 60) == (uint64_t)AT[i].passes_min * 60u, AT[i].what);
	}
	(void)unsetenv("TZ");
	tzset();
}

static void test_the_suite_can_tell_pass_from_fail(void)
{
	int before = failures;

	CHECK(0, "deliberate");
	CHECK(failures == before + 1, "a failing check did not count");
	failures = before;
	checks -= 1;
}

int main(void)
{
	test_the_parsers();
	test_find_and_overlap();
	test_fuzznets_declarations();
	test_the_logins();
	test_quiet_hours();
	test_the_clocks_are_moved();
	test_an_extensions();
	test_the_verbs();
	test_the_suite_can_tell_pass_from_fail();

	printf("schema_test: %d checks, %d failure(s)\n", checks, failures);
	return failures == 0 ? 0 : 1;
}
