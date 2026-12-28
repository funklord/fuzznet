/*
 * ages_test -- hosts that speak another generation of frames, sec 1759: who is
 * owed a notice, whose a notice is, and `list version`. And hosts that talk and
 * miss something of each other, sec 2167: the levels' words, when one is asked,
 * what is held of it, and `list version part`.
 */
#include "../ages.h"
#include "../../wire/level.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                          \
	do {                                                                       \
		checks++;                                                          \
		if (!(cond)) {                                                     \
			failures++;                                                \
			fprintf(stderr, "  FAIL ages_test.c:%d: %s\n", __LINE__, what); \
		}                                                                  \
	} while (0)

static const char *said(fzn_node_ages_t *a, fzn_origin_t origin, const char *line, uint64_t now)
{
	static char reply[4096];
	fzn_request_t r;
	size_t n;

	memset(&r, 0, sizeof(r));
	r.parsed = FZN_VERB_LIST;
	r.arg = (const uint8_t *)line;
	r.arg_len = strlen(line);
	n = fzn_node_ages_local(a, origin, &r, now, reply, sizeof(reply));
	if (!n)
		return NULL;
	if (n >= sizeof(reply))
		n = sizeof(reply) - 1u;
	reply[n] = '\0';
	return reply;
}

static const char *said_part(const fzn_node_apart_t *rows, size_t n, fzn_origin_t origin, const char *line, size_t cap)
{
	static char reply[4096];
	fzn_request_t r;
	size_t len;

	memset(&r, 0, sizeof(r));
	r.parsed = FZN_VERB_LIST;
	r.arg = (const uint8_t *)line;
	r.arg_len = strlen(line);
	len = fzn_node_levels_local(rows, n, 2u, origin, &r, reply, cap);
	if (!len)
		return NULL;
	reply[len < sizeof(reply) ? len : sizeof(reply) - 1u] = '\0';
	return reply;
}

/* THE LEVELS, `wire/level.h`: a word for each, and which of them stand between two. */
static void test_the_levels(void)
{
	unsigned l;

	for (l = 1u; l <= FZN_WIRE_LEVEL; l++)
		CHECK(fzn_wire_level_broke(l) && fzn_wire_level_broke(l)[0], "a level has no word for what it broke");
	CHECK(!fzn_wire_level_broke(0u) && !fzn_wire_level_broke(FZN_WIRE_LEVEL + 1u), "a level that broke nothing has a word");
	CHECK(FZN_WIRE_LEVEL >= 2u && !strcmp(fzn_wire_level_broke(1u), "groups")
	              && !strcmp(fzn_wire_level_broke(2u), "shared notes")
	              && !strcmp(fzn_wire_level_broke(FZN_WIRE_LEVEL_LOST), "what comes after something lost"),
	      "the first two levels do not say groups and shared notes");
	CHECK(fzn_wire_level_between(2u, 0u, 1u) && fzn_wire_level_between(2u, 0u, 2u) && fzn_wire_level_between(0u, 2u, 2u)
	              && !fzn_wire_level_between(2u, 1u, 1u) && fzn_wire_level_between(1u, 2u, 2u)
	              && !fzn_wire_level_between(2u, 2u, 2u) && !fzn_wire_level_between(2u, 0u, 3u)
	              && !fzn_wire_level_between(3u, 2u, 2u),
	      "what stands between two levels is not what is above the lower, up to the higher");
	CHECK(fzn_wire_level_known(FZN_WIRE_LEVEL, 0u) && !fzn_wire_level_known(FZN_WIRE_LEVEL, FZN_WIRE_LEVEL + 1u),
	      "a newer build's breaks are taken as known here");
}

static void test_what_hosts_said(void)
{
	static fzn_node_levels_t l;
	fzn_node_level_t rows[3];
	fzn_node_apart_t apart[40];
	uint8_t ann[FZN_PUBKEY_LEN], bo[FZN_PUBKEY_LEN], cy[FZN_PUBKEY_LEN], di[FZN_PUBKEY_LEN];
	char line[400];
	const char *r;
	size_t i, listed = 0;

	memset(ann, 0xa1, sizeof(ann));
	memset(bo, 0xb2, sizeof(bo));
	memset(cy, 0xc3, sizeof(cy));
	memset(di, 0xd4, sizeof(di));
	/* ONCE A START, and a day; an unanswered one after ten minutes. */
	CHECK(fzn_node_levels_note(&l, ann, 2u, 1000u) == FZN_NODE_AGES_ROOM && !fzn_node_levels_asked(&l, ann, 1000u),
	      "what a host said was kept with no room");
	l.rows = rows;
	l.cap = 3u;
	CHECK(fzn_node_levels_due(&l, ann, 1000u), "a host never asked is not asked");
	CHECK(fzn_node_levels_asked(&l, ann, 1000u) && !fzn_node_levels_due(&l, ann, 1000u + FZN_NODE_LEVELS_AGAIN_S - 1u)
	              && fzn_node_levels_due(&l, ann, 1000u + FZN_NODE_LEVELS_AGAIN_S) && !fzn_node_levels_of(&l, ann),
	      "one asked and silent is asked each round, or never again, or taken as having said");
	CHECK(fzn_node_levels_note(&l, ann, 0u, 2000u) == FZN_NODE_AGES_NEW
	              && fzn_node_levels_note(&l, ann, 0u, 3000u) == FZN_NODE_AGES_OK
	              && fzn_node_levels_note(&l, ann, 2u, 4000u) == FZN_NODE_AGES_NEW && fzn_node_levels_of(&l, ann)
	              && fzn_node_levels_of(&l, ann)->level == 2u && l.used == 1u,
	      "a host's level first said, said again, and another are not told apart");
	CHECK(!fzn_node_levels_due(&l, ann, 4000u + FZN_NODE_LEVELS_ASK_S - 1u)
	              && fzn_node_levels_due(&l, ann, 4000u + FZN_NODE_LEVELS_ASK_S) && fzn_node_levels_due(&l, ann, 3999u),
	      "one that said is not asked once a day, or not at all with the clock put back");
	/* ONE NOT HEARD OF makes way. */
	CHECK(fzn_node_levels_note(&l, bo, 1u, 5000u) == FZN_NODE_AGES_NEW
	              && fzn_node_levels_note(&l, cy, 1u, 200000u) == FZN_NODE_AGES_NEW && !fzn_node_levels_of(&l, ann)
	              && !fzn_node_levels_of(&l, bo) && fzn_node_levels_of(&l, cy) && l.used == 1u,
	      "hosts not asked for two days are held, or one asked lately is not");
	/* ITS SETTING FIRST, then what it answered; and neither is not old. */
	rows[0].level = 1u;
	rows[0].known = 1u;
	CHECK(fzn_node_level_is((const uint8_t *)"2", 1u, &rows[0]) == 2 && fzn_node_level_is(NULL, 0u, &rows[0]) == 1
	              && fzn_node_level_is(NULL, 0u, NULL) == -1 && fzn_node_level_is((const uint8_t *)"x", 1u, NULL) == -1
	              && fzn_node_level_is((const uint8_t *)"256", 3u, NULL) == -1,
	      "a host's level is not its setting's, else its answer's, or one that said nothing is taken as old");
	rows[0].known = 0u;
	CHECK(fzn_node_level_is(NULL, 0u, &rows[0]) == -1, "one asked and silent is taken as old");

	/* LISTED: a contact's with whose, this user's own with none; a page at a time. */
	memset(apart, 0, sizeof(apart));
	memcpy(apart[0].host, bo, FZN_PUBKEY_LEN);
	apart[0].at = 77u;
	memcpy(apart[1].host, cy, FZN_PUBKEY_LEN);
	memcpy(apart[1].whose, di, FZN_PUBKEY_LEN);
	apart[1].level = 1u;
	apart[1].at = 88u;
	(void)snprintf(line, sizeof(line), "ok 2 2 0 %.64s,0,77,- %.64s,1,88,%.64s\n",
	               "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
	               "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3",
	               "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4");
	r = said_part(apart, 2u, FZN_ORIGIN_SAME_USER, "version part", 4096u);
	CHECK(r && !strcmp(r, line), "the hosts that miss something are not listed as the header says");
	r = said_part(apart, 2u, FZN_ORIGIN_SAME_USER, "version part 1", 4096u);
	CHECK(r && !strncmp(r, "ok 2 2 1 c3c3", 13u), "a page past the first does not start where asked");
	r = said_part(apart, 2u, FZN_ORIGIN_LOCAL, "version part", 4096u);
	CHECK(r && !strncmp(r, "denied", 6u), "another user was told who runs an old fuzznet");
	r = said_part(apart, 2u, FZN_ORIGIN_SAME_USER, "version part x", 4096u);
	CHECK(r && !strncmp(r, "malformed", 9u) && !said_part(apart, 2u, FZN_ORIGIN_SAME_USER, "version", 4096u)
	              && !said_part(apart, 2u, FZN_ORIGIN_SAME_USER, "version party", 4096u),
	      "a page that is no number, or another list, was answered");
	r = said_part(NULL, 0u, FZN_ORIGIN_SAME_USER, "version part", 4096u);
	CHECK(r && !strcmp(r, "ok 2 0 0\n"), "with none the list is not empty");
	/* MORE THAN A REPLY HOLDS: whole rows, and the total said. */
	r = said_part(apart, 40u, FZN_ORIGIN_SAME_USER, "version part", 600u);
	for (i = 0; r && r[i]; i++)
		listed += r[i] == ',';
	CHECK(r && !strncmp(r, "ok 2 40 0 ", 10u) && listed && listed % 3u == 0u && listed < 120u && r[strlen(r) - 1u] == '\n',
	      "more than a reply holds is cut in a row, or its total not said");
}

int main(void)
{
	static fzn_node_ages_t a;
	fzn_node_age_t two[2], four[4];
	uint8_t frame[64], notice[FZN_AGE_NOTICE_LEN], host[FZN_PUBKEY_LEN], ann[FZN_PUBKEY_LEN],
	        bo[FZN_PUBKEY_LEN], cy[FZN_PUBKEY_LEN], speaks = 0;
	char line[160];
	size_t i;

	memset(ann, 0xa1, sizeof(ann));
	memset(bo, 0xb2, sizeof(bo));
	memset(cy, 0xc3, sizeof(cy));
	for (i = 0; i < sizeof(frame); i++)
		frame[i] = (uint8_t)(i + 40u);

	/* WHO IS OWED ONE. */
	frame[0] = FZN_WIRE_GENERATION;
	CHECK(fzn_age_notice(frame, sizeof(frame), notice) == 0u, "a frame this host speaks was answered");
	frame[0] = FZN_AGE_MARK;
	CHECK(fzn_age_notice(frame, sizeof(frame), notice) == 0u, "a notice was answered, as two hosts would for ever");
	frame[0] = 0xF0u;
	CHECK(fzn_age_notice(frame, sizeof(frame), notice) == 0u, "a mark that is no frame's was answered");
	frame[0] = 0u;
	CHECK(fzn_age_notice(frame, sizeof(frame), notice) == 0u, "a datagram of zeros was answered");
	frame[0] = FZN_WIRE_GENERATION + 1u;
	CHECK(fzn_age_notice(frame, FZN_AGE_NOTICE_LEN, notice) == 0u,
	      "a notice as long as what it answers: a forged sender is sent more than was spent");
	CHECK(fzn_age_notice(frame, sizeof(frame), notice) == FZN_AGE_NOTICE_LEN && notice[0] == FZN_AGE_MARK
	              && notice[1] == 1u && notice[2] == FZN_WIRE_GENERATION
	              && !memcmp(notice + 3, frame, FZN_AGE_HEAD_LEN),
	      "a newer host's frame was not told what this one speaks");

	/* WHOSE IT IS: the host whose question it repeats. */
	frame[0] = FZN_WIRE_GENERATION;
	memcpy(notice + 3, frame, FZN_AGE_HEAD_LEN);
	notice[2] = FZN_WIRE_GENERATION + 1u;
	CHECK(!fzn_node_ages_read(&a, notice, sizeof(notice), host, &speaks), "a notice of nothing asked was taken");
	fzn_node_ages_asked(&a, ann, frame, sizeof(frame));
	CHECK(fzn_node_ages_read(&a, notice, sizeof(notice), host, &speaks) && !memcmp(host, ann, sizeof(ann))
	              && speaks == FZN_WIRE_GENERATION + 1u,
	      "the host asked was not known by its answer");
	notice[FZN_AGE_NOTICE_LEN - 1u] ^= 1u;
	CHECK(!fzn_node_ages_read(&a, notice, sizeof(notice), host, &speaks), "a notice with another head was taken");
	notice[FZN_AGE_NOTICE_LEN - 1u] ^= 1u;
	CHECK(!fzn_node_ages_read(&a, notice, sizeof(notice) - 1u, host, &speaks), "a notice cut short was taken");
	notice[1] = 2u;
	CHECK(!fzn_node_ages_read(&a, notice, sizeof(notice), host, &speaks), "a notice of another form was taken");
	notice[1] = 1u;
	notice[2] = FZN_WIRE_GENERATION;
	CHECK(!fzn_node_ages_read(&a, notice, sizeof(notice), host, &speaks),
	      "a host was called of another generation by its saying it is of this one");

	/* THE ROWS. */
	CHECK(!strcmp(said(&a, FZN_ORIGIN_SAME_USER, "version", 1000u), "ok 1 0 0\n"), "an empty list, not so");
	CHECK(fzn_node_ages_note(&a, ann, 2u, 1000u) == FZN_NODE_AGES_ROOM, "a row was kept with no room");
	CHECK(fzn_node_ages_use(&a, two, 2u) && fzn_node_ages_note(&a, ann, 2u, 1000u) == FZN_NODE_AGES_NEW
	              && fzn_node_ages_note(&a, ann, 2u, 1100u) == FZN_NODE_AGES_OK
	              && fzn_node_ages_note(&a, ann, 3u, 1200u) == FZN_NODE_AGES_NEW
	              && fzn_node_ages_note(&a, bo, 0u, 1300u) == FZN_NODE_AGES_NEW
	              && fzn_node_ages_note(&a, cy, 2u, 1300u) == FZN_NODE_AGES_ROOM,
	      "a host new, seen again, updated, and one past the room");
	CHECK(!fzn_node_ages_use(&a, four, 1u) && fzn_node_ages_use(&a, four, 4u)
	              && fzn_node_ages_note(&a, cy, 2u, 1300u) == FZN_NODE_AGES_NEW,
	      "the rows did not move to more room");
	CHECK(fzn_node_ages_note(&a, cy, FZN_WIRE_GENERATION, 1300u) == FZN_NODE_AGES_MALFORMED,
	      "a host of this generation was listed as of another");
	CHECK(!strncmp(said(&a, FZN_ORIGIN_SAME_USER, "version", 1300u), "ok 1 3 0 a1a1", 13u), "the three are not listed");
	(void)snprintf(line, sizeof(line), "%s", said(&a, FZN_ORIGIN_SAME_USER, "version 1", 1300u));
	CHECK(!strncmp(line, "ok 1 3 1 b2b2", 13u) && strstr(line, "b2,0,1300 c3"), "a page from the second is not that");
	CHECK(fzn_node_ages_answered(&a, bo) && !fzn_node_ages_answered(&a, bo)
	              && !strncmp(said(&a, FZN_ORIGIN_SAME_USER, "version", 1300u), "ok 1 2 0 ", 9u),
	      "a host that answered is still said to speak another");
	CHECK(!strcmp(said(&a, FZN_ORIGIN_SAME_USER, "version", 2000u), "ok 1 0 0\n"), "a host not heard of since is kept");
	CHECK(!strncmp(said(&a, FZN_ORIGIN_LOCAL, "version", 1300u), "denied", 6u), "another user was told");
	CHECK(!strncmp(said(&a, FZN_ORIGIN_SAME_USER, "version x", 1300u), "malformed", 9u)
	              && !said(&a, FZN_ORIGIN_SAME_USER, "versions", 1300u)
	              && !said(&a, FZN_ORIGIN_SAME_USER, "clock", 1300u),
	      "a page that is no number, or another list, was answered");

	test_the_levels();
	test_what_hosts_said();
	printf("ages_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
