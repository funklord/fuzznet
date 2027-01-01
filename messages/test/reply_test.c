/* reply_test -- a line about another line, sec 1282: a reply and a
 * reaction written with the id of the line they name, read back, and every
 * spelling but the one refused, so an ordinary line is never taken for
 * either. */
#include "../reply.h"

#include <stdio.h>
#include <string.h>

static int failures;
static int checks;

static void check_at(int ok, int line, const char *what)
{
	checks++;
	if (!ok) {
		failures++;
		printf("  FAIL reply_test.c:%d: %s\n", line, what);
	}
}

#define CHECK(cond, what) check_at((cond) ? 1 : 0, __LINE__, (what))

#define ID "00112233445566778899aabbccddeeff"

static const uint8_t THE_ID[FZN_MESSAGE_ID_LEN] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
	                                                 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };

static int is_reply(const char *text)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t at = 0;

	return fzn_message_reply_parse(text, strlen(text), id, &at);
}

static int is_reaction(const char *text)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t at = 0, n = 0;

	return fzn_message_reaction_parse(text, strlen(text), id, &at, &n);
}

static fzn_message_poll_t lunch(void)
{
	fzn_message_poll_t p;

	memset(&p, 0, sizeof(p));
	p.question = "Lunch?";
	p.question_len = 6u;
	p.option[0] = "Pizza";
	p.option_len[0] = 5u;
	p.option[1] = "Sushi";
	p.option_len[1] = 5u;
	p.option[2] = "Nothing at all";
	p.option_len[2] = 14u;
	p.options = 3u;
	return p;
}

static void test_a_poll(void)
{
	static const char *const NOT[] = {
		"fzn:poll/one Lunch?\nPizza",                /* one option */
		"fzn:poll/one Lunch?",                       /* none */
		"fzn:poll/one \nPizza\nSushi",               /* no question */
		"fzn:poll/two Lunch?\nPizza\nSushi",         /* neither one nor any */
		"fzn:poll/one Lunch?\nPizza\nPizza",         /* two that read the same */
		"fzn:poll/one Lunch?\nPizza\n Sushi",        /* a space nobody sees */
		"fzn:poll/one Lunch?\nPizza\nSushi\n",       /* an empty option */
		"fzn:poll/one Lunch?\nPizza\nSu\tshi",       /* a control byte */
		"fzn:poll/one Q\n1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n13", /* too many */
		"fzn:poll/one ",
		"",
	};
	char out[FZN_MESSAGE_TEXT_MAX + 1u], longest[FZN_MESSAGE_POLL_OPTION_MAX + 2u];
	fzn_message_poll_t p = lunch(), got;
	size_t n, i;

	n = fzn_message_poll_write(&p, out, sizeof(out));
	CHECK(n && !strcmp(out, "fzn:poll/one Lunch?\nPizza\nSushi\nNothing at all"), "a poll was not written as its lines");
	CHECK(fzn_message_poll_parse(out, n, &got) && !got.any && got.options == 3u && got.question_len == 6u
	              && !memcmp(got.question, "Lunch?", 6u) && got.option_len[2] == 14u
	              && !memcmp(got.option[2], "Nothing at all", 14u),
	      "a poll did not read back with its question and its options");
	CHECK(fzn_message_poll_write(&p, out, n + 1u) == n && !fzn_message_poll_write(&p, out, n),
	      "a poll was written past its room, or refused where it fits");
	p.any = 1;
	n = fzn_message_poll_write(&p, out, sizeof(out));
	CHECK(fzn_message_poll_parse(out, n, &got) && got.any, "a poll of several answers each was not read as one");
	for (i = 0; i < sizeof(NOT) / sizeof(NOT[0]); i++)
		CHECK(!fzn_message_poll_parse(NOT[i], strlen(NOT[i]), &got), NOT[i]);
	p.options = 1u;
	CHECK(!fzn_message_poll_write(&p, out, sizeof(out)), "a poll of one option was written");
	p.options = FZN_MESSAGE_POLL_OPTIONS_MAX + 1u;
	CHECK(!fzn_message_poll_write(&p, out, sizeof(out)), "a poll of more options than it has room for was written");
	p.options = 2u;
	memset(longest, 'x', sizeof(longest));
	p.option[1] = longest;
	p.option_len[1] = FZN_MESSAGE_POLL_OPTION_MAX;
	CHECK(fzn_message_poll_write(&p, out, sizeof(out)), "the longest option was refused");
	p.option_len[1]++;
	CHECK(!fzn_message_poll_write(&p, out, sizeof(out)), "an option past the longest was written");
}

static void test_a_vote(void)
{
	static const char *const NOT[] = {
		"fzn:vote/" ID " ",     "fzn:vote/" ID " 0",   "fzn:vote/" ID " 2,1", "fzn:vote/" ID " 1,1",
		"fzn:vote/" ID " 13",   "fzn:vote/" ID " 1,",  "fzn:vote/" ID " 01",  "fzn:vote/" ID ",1",
		"fzn:vote/" ID " 1, 2", "fzn:vote/" ID " 111", "fzn:vote/" ID "1",    "fzn:vote/0011 1",
	};
	char out[FZN_MESSAGE_TEXT_MAX + 1u];
	uint8_t id[FZN_MESSAGE_ID_LEN];
	const fzn_message_poll_t one = lunch();
	fzn_message_poll_t any = lunch();
	uint32_t c = 0;
	size_t n, i;

	any.any = 1;
	n = fzn_message_vote_write(THE_ID, 0x805u, out, sizeof(out));
	CHECK(n && !strcmp(out, "fzn:vote/" ID " 1,3,12"), "a vote was not written by its options' places");
	CHECK(fzn_message_vote_parse(out, n, id, &c) && c == 0x805u && !memcmp(id, THE_ID, sizeof(id)),
	      "a vote did not read back");
	CHECK(fzn_message_vote_write(THE_ID, 0x805u, out, n + 1u) == n && !fzn_message_vote_write(THE_ID, 0x805u, out, n),
	      "a vote was written past its room, or refused where it fits");
	n = fzn_message_vote_write(THE_ID, 0u, out, sizeof(out));
	c = 7u;
	CHECK(!strcmp(out, "fzn:vote/" ID) && fzn_message_vote_parse(out, n, id, &c) && !c, "a vote taken back did not read back");
	CHECK(!fzn_message_vote_write(THE_ID, 1u << FZN_MESSAGE_POLL_OPTIONS_MAX, out, sizeof(out)),
	      "a vote past the last option there can be was written");
	for (i = 0; i < sizeof(NOT) / sizeof(NOT[0]); i++)
		CHECK(!fzn_message_vote_parse(NOT[i], strlen(NOT[i]), id, &c), NOT[i]);
	CHECK(fzn_message_vote_fits(&one, 4u) && !fzn_message_vote_fits(&one, 3u) && !fzn_message_vote_fits(&one, 8u)
	              && !fzn_message_vote_fits(&one, 0u) && fzn_message_vote_fits(&any, 7u) && !fzn_message_vote_fits(&any, 8u),
	      "a vote was fitted to a poll it does not answer, or refused one it does");
	n = fzn_message_poll_end_write(THE_ID, out, sizeof(out));
	CHECK(!strcmp(out, "fzn:poll-end/" ID) && fzn_message_poll_end_parse(out, n, id) && !memcmp(id, THE_ID, sizeof(id)),
	      "a poll's end did not read back");
	CHECK(!fzn_message_poll_end_write(THE_ID, out, n) && !fzn_message_poll_end_parse("fzn:poll-end/" ID " ", n + 1u, id),
	      "a poll's end was written past its room, or read with more after it");
	/* BOTH NAME A LINE, and are made to name another. */
	(void)fzn_message_vote_write(THE_ID, 1u, out, sizeof(out));
	memset(id, 0xab, sizeof(id));
	CHECK(fzn_message_about_set(out, strlen(out), id) && !strcmp(out, "fzn:vote/abababababababababababababababab 1"),
	      "a vote was not made to name the copy of its poll held here");
	(void)fzn_message_poll_end_write(THE_ID, out, sizeof(out));
	CHECK(fzn_message_about_set(out, strlen(out), id) && !strcmp(out, "fzn:poll-end/abababababababababababababababab"),
	      "a poll's end was not made to name the copy of its poll held here");
	CHECK(fzn_message_folded("fzn:vote/" ID, 41u) && fzn_message_folded(out, strlen(out))
	              && fzn_message_folded("fzn:react/" ID, 42u) && fzn_message_folded("fzn:edit/" ID " hi", 44u)
	              && !fzn_message_folded("fzn:reply/" ID " hi", 45u) && !fzn_message_folded("fzn:poll/one Q\n1\n2", 18u),
	      "what is shown on another line was taken for a line of its own, or a line for what is not");
}

static void test_the_count(void)
{
	/* who, choices, end, asker: 0 asks. */
	fzn_message_poll_said_t said[] = {
		{ 0, 1u, 0, 1, 0, 0 }, { 1, 1u, 0, 0, 0, 0 }, { 2, 2u, 0, 0, 0, 0 }, { 1, 2u, 0, 0, 0, 0 },  /* 1 changes theirs */
		{ 2, 0u, 0, 0, 0, 0 },                                                                       /* 2 takes theirs back */
		{ 1, 3u, 0, 0, 0, 0 },                                                                       /* two where one is asked */
		{ 2, 0u, 1, 0, 0, 0 },                                                                       /* an end by another than the asker */
		{ 3, 4u, 0, 0, 0, 0 }, { 0, 0u, 1, 1, 0, 0 }, { 2, 1u, 0, 0, 0, 0 },                          /* ended, and a vote after it */
	};
	const fzn_message_poll_t p = lunch();
	fzn_message_poll_count_t count;

	fzn_message_poll_tally(&p, said, sizeof(said) / sizeof(said[0]), &count);
	CHECK(count.votes[0] == 1u && count.votes[1] == 1u && count.votes[2] == 1u && count.people == 3u,
	      "the newest vote of each person was not what was counted");
	CHECK(count.ended, "a poll its asker ended was counted as going on");
	CHECK(said[0].stands && !said[1].stands && said[3].stands && !said[5].stands && said[7].stands && !said[9].stands,
	      "a vote was said to stand that does not, or the other way round");
	fzn_message_poll_tally(&p, said, 8u, &count);
	CHECK(!count.ended, "a poll was ended by somebody who did not ask it");
}

static void test_a_reply(void)
{
	char out[FZN_MESSAGE_TEXT_MAX + 1u];
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t n, at = 0;

	n = fzn_message_reply_write(THE_ID, "see you there", 13u, out, sizeof(out));
	CHECK(n == FZN_MESSAGE_REPLY_HEAD_LEN + 13u && !strcmp(out, "fzn:reply/" ID " see you there"),
	      "a reply was not written as fzn:reply/ID TEXT");
	CHECK(fzn_message_reply_parse(out, n, id, &at) && !memcmp(id, THE_ID, sizeof(id)) && at == FZN_MESSAGE_REPLY_HEAD_LEN
	              && !strcmp(out + at, "see you there"),
	      "a reply did not read back with its id and its text");
	CHECK(!fzn_message_reply_write(THE_ID, "", 0u, out, sizeof(out)), "a reply of no text was written");
	CHECK(!fzn_message_reply_write(THE_ID, "see you there", 13u, out, FZN_MESSAGE_REPLY_HEAD_LEN + 13u),
	      "a reply was written past its room");
	CHECK(fzn_message_reply_write(THE_ID, "see you there", 13u, out, FZN_MESSAGE_REPLY_HEAD_LEN + 14u) == FZN_MESSAGE_REPLY_HEAD_LEN + 13u,
	      "a reply that fits exactly was refused");
	/* A STICKER IN REPLY is a reply whose text is the reference. */
	CHECK(is_reply("fzn:reply/" ID " fzn:sticker/aa/bb/1/2"), "a sticker sent in reply was not a reply");
}

static void test_what_a_reply_is_not(void)
{
	static const char *const NOT[] = {
		"fzn:reply/" ID,                                         /* no text */
		"fzn:reply/" ID " ",                                     /* a space, nothing after */
		"fzn:reply/" ID "x hello",                               /* no space after the id */
		"fzn:reply/00112233445566778899AABBCCDDEEFF hello",      /* upper case */
		"fzn:reply/00112233445566778899aabbccddee hello",        /* short */
		"fzn:reply/g0112233445566778899aabbccddeeff hello",      /* not hex */
		"fzn:reply/",                                            /* nothing */
		"reply/" ID " hello",                                    /* no scheme */
		"Fzn:reply/" ID " hello",                                /* a scheme spelt otherwise */
		"hello fzn:reply/" ID " there",                          /* not at the start */
	};
	size_t i;

	for (i = 0; i < sizeof(NOT) / sizeof(NOT[0]); i++)
		CHECK(!is_reply(NOT[i]), NOT[i]);
}

static void test_a_reaction(void)
{
	char out[FZN_MESSAGE_TEXT_MAX + 1u], big[FZN_MESSAGE_REACTION_MAX + 2u];
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t n, at = 0, r = 0;

	n = fzn_message_reaction_write(THE_ID, "\xf0\x9f\x91\x8d", 4u, out, sizeof(out));
	CHECK(n && !strcmp(out, "fzn:react/" ID " \xf0\x9f\x91\x8d"), "a reaction was not written as fzn:react/ID R");
	CHECK(fzn_message_reaction_parse(out, n, id, &at, &r) && !memcmp(id, THE_ID, sizeof(id)) && r == 4u
	              && !memcmp(out + at, "\xf0\x9f\x91\x8d", 4u),
	      "a reaction did not read back with its id and itself");
	/* TAKEN BACK: no reaction at all. */
	n = fzn_message_reaction_write(THE_ID, NULL, 0u, out, sizeof(out));
	CHECK(n && !strcmp(out, "fzn:react/" ID) && fzn_message_reaction_parse(out, n, id, &at, &r) && r == 0u,
	      "a reaction taken back was not written as fzn:react/ID and read as none");
	memset(big, 'w', sizeof(big));
	CHECK(fzn_message_reaction_write(THE_ID, big, FZN_MESSAGE_REACTION_MAX, out, sizeof(out)),
	      "a reaction of the longest was refused");
	CHECK(!fzn_message_reaction_write(THE_ID, big, FZN_MESSAGE_REACTION_MAX + 1u, out, sizeof(out)),
	      "a reaction past the longest was written");
	CHECK(!fzn_message_reaction_write(THE_ID, "two words", 9u, out, sizeof(out)), "a reaction with a space was written");
	CHECK(!is_reaction("fzn:react/" ID " "), "a reaction of a space alone was read");
	CHECK(!is_reaction("fzn:react/" ID " two words"), "a reaction with a space was read");
	CHECK(!is_reaction("fzn:react/" ID "x"), "a reaction with no space after the id was read");
	CHECK(!is_reaction("fzn:reply/" ID " ok"), "a reply was read as a reaction");
	CHECK(!is_reply("fzn:react/" ID " ok"), "a reaction was read as a reply");
}

/* AN UNSEND, sec 1284: written and read back exactly, nothing after it. */
static void test_an_unsend(void)
{
	char out[FZN_MESSAGE_TEXT_MAX + 1u];
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t n = fzn_message_unsend_write(THE_ID, out, sizeof(out));

	CHECK(n == FZN_MESSAGE_UNSEND_LEN && !strcmp(out, "fzn:unsend/" ID)
	              && fzn_message_unsend_parse(out, n, id) && !memcmp(id, THE_ID, sizeof(id)),
	      "an unsend was not written as fzn:unsend/ID and read back");
	CHECK(!fzn_message_unsend_write(THE_ID, out, FZN_MESSAGE_UNSEND_LEN), "an unsend was written past its room");
	CHECK(!fzn_message_unsend_parse("fzn:unsend/" ID " ", n + 1u, id), "an unsend with more after it was read");
	CHECK(!fzn_message_unsend_parse("fzn:react/" ID, n - 1u, id), "a reaction was read as an unsend");
	CHECK(!fzn_message_unsend_parse("fzn:unsend/00112233445566778899AABBCCDDEEFF", n, id),
	      "an unsend in upper case was read");
}

/* A LINE'S OWN TEXT, sec 1355: a reply's after its head, so a sticker it
 * carries is read as the plain line's; anything else whole. */
static void test_own_text(void)
{
	static const uint8_t id[FZN_MESSAGE_ID_LEN] = { 0x42 };
	static const char ref[] = "fzn:sticker/5a5a/6b6b/4096/7%20waving";
	char line[256];
	size_t n = fzn_message_reply_write(id, ref, sizeof(ref) - 1u, line, sizeof(line)), own_len = 0;
	const char *own = fzn_message_own_text(line, n, &own_len);

	CHECK(n && own_len == sizeof(ref) - 1u && memcmp(own, ref, own_len) == 0,
	      "a reply's own text was not the sticker it carries");
	own = fzn_message_own_text(ref, sizeof(ref) - 1u, &own_len);
	CHECK(own == ref && own_len == sizeof(ref) - 1u, "a plain line's own text was not the line");
	own = fzn_message_own_text("fzn:reply/zz hi", 15u, &own_len);
	CHECK(own_len == 15u, "a line looking like a reply's head and not one was cut");
}

/* AN EDIT, sec 1783: written and read back, its words after the head; its
 * own text the new words; none, an upper-case id, no space, a reply's or a
 * reaction's scheme, and a room too small refused. */
static void test_an_edit(void)
{
	char out[128];
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t at = 0, own_len = 0, n = fzn_message_edit_write(THE_ID, "see you at 6", 12u, out, sizeof(out));
	const char *own;

	CHECK(n == FZN_MESSAGE_EDIT_HEAD_LEN + 12u && !strcmp(out, "fzn:edit/" ID " see you at 6")
	              && fzn_message_edit_parse(out, n, id, &at) && at == FZN_MESSAGE_EDIT_HEAD_LEN
	              && !memcmp(id, THE_ID, sizeof(id)) && !memcmp(out + at, "see you at 6", 12u),
	      "an edit was not written as fzn:edit/ID TEXT and read back");
	own = fzn_message_own_text(out, n, &own_len);
	CHECK(own == out + FZN_MESSAGE_EDIT_HEAD_LEN && own_len == 12u, "an edit's own text was not its new words");
	CHECK(!fzn_message_edit_write(THE_ID, "", 0u, out, sizeof(out)), "an edit with no words was written");
	CHECK(!fzn_message_edit_write(THE_ID, "see you at 6", 12u, out, FZN_MESSAGE_EDIT_HEAD_LEN + 12u),
	      "an edit was written past its room");
	CHECK(!fzn_message_edit_parse("fzn:edit/" ID, n - 13u, id, &at), "an edit with no words was read");
	CHECK(!fzn_message_edit_parse("fzn:edit/" ID " ", n - 12u, id, &at), "an edit of a bare space was read");
	CHECK(!fzn_message_edit_parse("fzn:edit/" ID "x hi", n - 9u, id, &at), "an edit with no space was read");
	CHECK(!fzn_message_edit_parse("fzn:edit/00112233445566778899AABBCCDDEEFF hi", 44u, id, &at),
	      "an edit in upper case was read");
	CHECK(!fzn_message_edit_parse("fzn:reply/" ID " hi", 45u, id, &at)
	              && !fzn_message_reply_parse(out, n, id, &at),
	      "a reply was read as an edit, or an edit as a reply");
}

/* HOW LONG LINES STAY, sec 2160: the line that says it, and what a user has said. */
static int fade_is(const char *text, uint32_t want)
{
	uint32_t s = 7u;

	return fzn_message_fade_parse(text, strlen(text), &s) && s == want;
}

/* THE LINE NAMED BY ANY OF THEM, sec 2186, and made another where the one meant is held under
 * another id: nothing else of the words changes. */
static void test_named_and_renamed(void)
{
	static const char *const OF[] = { "fzn:reply/" ID " yes", "fzn:react/" ID " ok", "fzn:react/" ID, "fzn:unsend/" ID,
		                          "fzn:edit/" ID " no" };
	uint8_t id[FZN_MESSAGE_ID_LEN], other[FZN_MESSAGE_ID_LEN];
	char out[128], want[128];
	size_t i, at;

	memset(other, 0xbe, sizeof(other));
	for (i = 0; i < sizeof(OF) / sizeof(OF[0]); i++) {
		(void)snprintf(out, sizeof(out), "%s", OF[i]);
		at = (size_t)(strstr(OF[i], ID) - OF[i]);
		(void)snprintf(want, sizeof(want), "%.*sbebebebebebebebebebebebebebebebe%s", (int)at, OF[i], OF[i] + at + 32u);
		CHECK(fzn_message_about(out, strlen(out), id) && !memcmp(id, THE_ID, sizeof(id))
		              && fzn_message_about_set(out, strlen(out), other) && !strcmp(out, want)
		              && fzn_message_about(out, strlen(out), id) && !memcmp(id, other, sizeof(id)),
		      "a line about another was not made to name a third");
	}
	(void)snprintf(out, sizeof(out), "see fzn:edit/" ID " no");
	CHECK(!fzn_message_about(out, strlen(out), id) && !fzn_message_about_set(out, strlen(out), other) && !strstr(out, "bebe"),
	      "a line that only quotes a reference was changed");
}

/* A LINE PINNED, sec 2277, and none: exactly as written, and the line it names told. */
static void test_a_pin(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN], got[FZN_MESSAGE_ID_LEN];
	char out[64], other[64];
	size_t n;

	memset(id, 0xab, sizeof(id));
	n = fzn_message_pin_write(id, out, sizeof(out));
	CHECK(n == 40u && !strcmp(out, "fzn:pin/abababababababababababababababab") && fzn_message_pin_parse(out, n, got) == 1
	              && !memcmp(got, id, sizeof(id)),
	      "a line pinned did not come back as it was said");
	CHECK(fzn_message_about(out, n, got) && !memcmp(got, id, sizeof(id)), "a pin names no line");
	memset(id, 0xcd, sizeof(id));
	CHECK(fzn_message_about_set(out, n, id) && fzn_message_pin_parse(out, n, got) == 1 && !memcmp(got, id, sizeof(id)),
	      "a pin was not made to name another line");
	n = fzn_message_pin_write(NULL, other, sizeof(other));
	CHECK(n == 12u && !strcmp(other, "fzn:pin/none") && fzn_message_pin_parse(other, n, got) == 2 && !fzn_message_about(other, n, got),
	      "no line pinned did not come back as it was said");
	CHECK(!fzn_message_pin_write(id, other, 40u) && !fzn_message_pin_parse(out, 39u, got) && !fzn_message_pin_parse("fzn:pin/", 8u, got)
	              && !fzn_message_pin_parse("fzn:pin/none ", 13u, got) && !fzn_message_pin_parse("fzn:pin/nine", 12u, got)
	              && !fzn_message_folded(out, 40u),
	      "words that pin nothing pinned a line");
}

static void test_a_fade(void)
{
	char out[FZN_MESSAGE_TERMS_LEN_MAX];
	fzn_message_term_t t[FZN_MESSAGE_TERMS_MAX], got[FZN_MESSAGE_TERMS_MAX];
	uint32_t s = 0;
	size_t n = 0, k, len;

	CHECK(fzn_message_fade_write(86400u, out, sizeof(out)) == 14u && !strcmp(out, "fzn:fade/86400") && fade_is(out, 86400u)
	              && fade_is("fzn:fade/0", 0u) && fade_is("fzn:fade/31536000", 31536000u),
	      "how long lines stay did not come back as it was said");
	CHECK(!fzn_message_fade_write(31536001u, out, sizeof(out)) && !fzn_message_fade_write(86400u, out, 14u)
	              && !fzn_message_fade_parse("fzn:fade/", 9u, &s) && !fzn_message_fade_parse("fzn:fade/031", 12u, &s)
	              && !fzn_message_fade_parse("fzn:fade/31536001", 17u, &s) && !fzn_message_fade_parse("fzn:fade/60 ", 12u, &s)
	              && !fzn_message_fade_parse("fzn:fade/18446744073709551676", 29u, &s)
	              && !fzn_message_fade_parse("fzn:fades/60", 12u, &s),
	      "words that are none said how long lines stay");
	/* KEPT AGAIN, WITH NOTHING BEFORE, is nothing to keep; the same twice, once. */
	fzn_message_terms_say(t, &n, 0u, 100u);
	CHECK(n == 0u, "lines that stay, as they did, were a term");
	fzn_message_terms_say(t, &n, 3600u, 1000u);
	fzn_message_terms_say(t, &n, 3600u, 2000u);
	fzn_message_terms_say(t, &n, 0u, 3000u);
	CHECK(n == 2u && t[0].since == 1000u && t[0].seconds == 3600u && t[1].since == 3000u && !t[1].seconds,
	      "what was said of lines did not stand from when it was said");
	len = fzn_message_terms_write(t, n, out, sizeof(out));
	CHECK(len && !strcmp(out, "3600@1000 0@3000") && fzn_message_terms_read(out, len, got, &k) && k == 2u
	              && got[1].since == 3000u && got[0].seconds == 3600u,
	      "what a user said did not come back from its setting");
	CHECK(!fzn_message_terms_read("3600@1000 0@1000", 16u, got, &k) && !fzn_message_terms_read("3600@", 5u, got, &k)
	              && !fzn_message_terms_read("3600@1 ", 7u, got, &k) && !fzn_message_terms_read("", 0u, got, &k)
	              && !fzn_message_terms_read("1@1 1@2 1@3 1@4 1@5 1@6 1@7", 27u, got, &k),
	      "a text that is no terms was read as some");
	/* A WEEK AND AN HOUR PAST THE HOUR, nothing under the first is left, nor what followed it. */
	memcpy(got, t, sizeof(got));
	k = n;
	fzn_message_terms_say(got, &k, 86400u, 3000u + 3600000u + 604800000u - 1u);
	CHECK(k == 3u && got[0].since == 1000u && got[0].seconds == 3600u && got[2].seconds == 86400u,
	      "a term was let go while a line under it may still be on its way");
	fzn_message_terms_say(t, &n, 86400u, 3000u + 3600000u + 604800000u);
	CHECK(n == 1u && t[0].seconds == 86400u, "a term no line can be under was kept");
	/* MORE THAN ARE KEPT: no line goes sooner than was said of it. */
	n = 0;
	for (k = 0; k < FZN_MESSAGE_TERMS_MAX + 1u; k++)
		fzn_message_terms_say(t, &n, 90000u - 100u * (uint32_t)k, 1000u + k);
	CHECK(n == FZN_MESSAGE_TERMS_MAX && t[0].since == 1000u && t[0].seconds == 90000u && t[1].since == 1002u,
	      "the two oldest were not one of the longer time");
}

/* SOMEBODY INTRODUCED, sec 2284: written and read back, and what is none. */
static void test_a_person(void)
{
	uint8_t root[32], got[32];
	char out[FZN_MESSAGE_TEXT_MAX + 1u], small[20];
	const char *name = NULL;
	size_t n, i, name_len = 0;

	for (i = 0; i < sizeof(root); i++)
		root[i] = (uint8_t)(0xf0u + i);
	n = fzn_message_person_write(root, "Carol B", 7u, out, sizeof(out));
	CHECK(n == 11u + 64u + 1u + 7u && !out[n] && strncmp(out, "fzn:person/f0f1", 15u) == 0, "somebody introduced was not written");
	CHECK(fzn_message_person_parse(out, n, got, &name, &name_len) && memcmp(got, root, sizeof(got)) == 0 && name_len == 7u
	              && memcmp(name, "Carol B", 7u) == 0,
	      "or not read back");
	CHECK(fzn_message_stands(out, n) && !fzn_message_folded(out, n) && fzn_message_stands("fzn:poll/one Lunch?\nPizza\nSushi", 31u)
	              && !fzn_message_stands("hello", 5u),
	      "a line no edit changes was not told from one that one does");
	CHECK(!fzn_message_person_write(root, "", 0u, out, sizeof(out)) && !fzn_message_person_write(root, " a", 2u, out, sizeof(out))
	              && !fzn_message_person_write(root, "a\nb", 3u, out, sizeof(out)) && !fzn_message_person_write(root, "ab", 2u, small, sizeof(small))
	              && !fzn_message_person_write(root, "123456789012345678901234567890123", 33u, out, sizeof(out)),
	      "a name that is none was written");
	n = fzn_message_person_write(root, "Carol B", 7u, out, sizeof(out));
	CHECK(!fzn_message_person_parse(out, 76u, got, &name, &name_len) && !fzn_message_person_parse(out, 40u, got, &name, &name_len),
	      "one with no name, or half a key, was read");
	out[20] = 'g';
	CHECK(!fzn_message_person_parse(out, n, got, &name, &name_len), "a key that is none was read");
	out[20] = '0';
	out[75] = '/';
	CHECK(!fzn_message_person_parse(out, n, got, &name, &name_len), "a key with more behind it was read");
}

/* WHAT AN EDIT LEAVES OF A LINE THAT SENT A FILE, sec 2290: the file, and the edit's words. */
#define FILE_OF(d) "fzn:file/" d d d d "/" d d d d "/12 a.jpg"
#define SIXTEEN "0123456789abcdef"
static int edited(const char *own, const char *edit, const char *want)
{
	char out[FZN_MESSAGE_TEXT_MAX + 1u];
	const size_t n = fzn_message_edited(own, strlen(own), edit, strlen(edit), out, sizeof(out));

	return n == strlen(want) && !strcmp(out, want);
}

static void test_an_edit_of_a_file(void)
{
	static const char REF[] = FILE_OF(SIXTEEN), OTHER[] = FILE_OF("ffffffffffffffff");
	char out[300];

	CHECK(edited("first", "second", "second"), "a line of words was not the edit's");
	CHECK(edited(FILE_OF(SIXTEEN) "\nfirst", "second", FILE_OF(SIXTEEN) "\nsecond") && edited(REF, "second", FILE_OF(SIXTEEN) "\nsecond"),
	      "an edit took the file with it, or its words did not come to one sent with none");
	CHECK(edited(FILE_OF(SIXTEEN) "\nfirst", REF, REF), "the bare reference did not take the words away");
	CHECK(edited(FILE_OF(SIXTEEN) "\nfirst", OTHER, REF)
	              && edited(FILE_OF(SIXTEEN) "\nfirst", FILE_OF("ffffffffffffffff") "\nsecond", FILE_OF(SIXTEEN) "\nsecond"),
	      "an edit put another file in the place of the one sent");
	CHECK(edited(FILE_OF(SIXTEEN) "\n", "second", FILE_OF(SIXTEEN) "\nsecond"), "a newline with nothing after it was kept");
	CHECK(!fzn_message_edited(REF, strlen(REF), "second", 6u, out, strlen(REF) + 7u)
	              && fzn_message_edited(REF, strlen(REF), "second", 6u, out, strlen(REF) + 8u)
	              && !fzn_message_edited("first", 5u, "second", 6u, out, 6u),
	      "the room asked for was not the line's and its NUL");
}

int main(void)
{
	test_own_text();
	test_a_poll();
	test_a_vote();
	test_the_count();
	test_a_reply();
	test_what_a_reply_is_not();
	test_a_reaction();
	test_an_unsend();
	test_an_edit();
	test_an_edit_of_a_file();
	test_a_fade();
	test_a_pin();
	test_a_person();
	test_named_and_renamed();
	/* THE SUITE CAN FAIL: a check that cannot fail proves nothing. */
	{
		const int before = failures;

		CHECK(0, "deliberate");
		if (failures != before + 1) {
			printf("reply_test: the suite cannot fail\n");
			return 1;
		}
		failures = before;
	}
	if (failures) {
		printf("reply_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("reply_test: all %d checks passed\n", checks - 1);
	return 0;
}
