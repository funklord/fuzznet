/*
 * ages_test -- hosts that speak another generation of frames, sec 1759: who is
 * owed a notice, whose a notice is, and `list version`.
 */
#include "../ages.h"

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

	printf("ages_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
