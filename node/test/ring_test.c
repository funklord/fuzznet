/* A device made to ring, sec 2183: what each end decides, the clock given. */
#include "../ring.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                              \
	do {                                                                           \
		checks++;                                                              \
		if (!(cond)) {                                                         \
			failures++;                                                    \
			fprintf(stderr, "  FAIL ring_test.c:%d: %s\n", __LINE__, what); \
		}                                                                      \
	} while (0)

#define ONE "0123456789abcdef"
#define TWO "fedcba9876543210"
#define S 1000u

static uint8_t laptop[32], tablet[32], phone[32], root[32];

static fzn_ring_state_t here(const fzn_rings_here_t *r, const uint8_t *who, const char *id, uint64_t at)
{
	unsigned left;

	return fzn_ring_here_state(r, who, id, at, &left);
}

static void the_device(void)
{
	fzn_rings_here_t r;
	unsigned left = 0;
	const uint64_t t = 100u * S;

	memset(&r, 0, sizeof(r));
	CHECK(fzn_ring_here_begin(&r, laptop, ONE, 9999u, t) == 1, "a new ring rings");
	CHECK(fzn_ring_here_state(&r, laptop, ONE, t, &left) == FZN_RING_TOLD && left == FZN_RING_FOR_S,
	      "told, and never longer than its time");
	/* ASKED AGAIN, as an asker does who heard nothing. */
	CHECK(fzn_ring_here_begin(&r, laptop, ONE, 120u, t + 60u * S) == 0 && fzn_ring_here_known(&r, laptop, ONE),
	      "one known is no new ring");
	CHECK(fzn_ring_here_state(&r, laptop, ONE, t + 60u * S, &left) == FZN_RING_SILENT && left == 60u,
	      "and its time is not made longer; nobody took it up, so nothing sounds");
	CHECK(here(&r, laptop, ONE, t + FZN_RING_TAKE_MS - 1u) == FZN_RING_TOLD, "until then it is only told");
	CHECK(here(&r, tablet, ONE, t) == FZN_RING_NONE && here(&r, laptop, TWO, t) == FZN_RING_NONE,
	      "another's, or another id, is not known");

	/* A PROGRAM TAKES IT UP. */
	CHECK(fzn_ring_here_take(&r, 0, t + 61u * S) == 1u && here(&r, laptop, ONE, t + 61u * S) == FZN_RING_SHOWN,
	      "shown without a sound is said so");
	CHECK(fzn_ring_here_take(&r, 1, t + 62u * S) == 1u && here(&r, laptop, ONE, t + 62u * S) == FZN_RING_RINGS, "and sounding");
	(void)fzn_ring_here_take(&r, 0, t + 63u * S);
	CHECK(here(&r, laptop, ONE, t + 63u * S) == FZN_RING_RINGS, "one that sounds stands over one that only shows it");
	CHECK(here(&r, laptop, ONE, t + 62u * S + FZN_RING_TAKEN_MS) == FZN_RING_SILENT,
	      "a program that says so no more has gone, and its sound with it");
	CHECK(fzn_ring_here_expire(&r, t + 119u * S) == 0u && fzn_ring_here_expire(&r, t + 120u * S) == 1u
	              && here(&r, laptop, ONE, t + 121u * S) == FZN_RING_OVER,
	      "it ends by itself, having rung");
	CHECK(fzn_ring_here_begin(&r, laptop, ONE, 120u, t + 130u * S) == 0 && fzn_ring_here_live(&r) == 0u,
	      "and asked for again late, does not ring again");

	/* ENDED BY WHO ASKED, by their own id alone. */
	CHECK(fzn_ring_here_begin(&r, laptop, TWO, 120u, t + 200u * S) == 1, "a new one after it");
	CHECK(here(&r, laptop, TWO, t + 200u * S) == FZN_RING_TOLD, "taken up by nobody yet, whatever the last was");
	CHECK(!fzn_ring_here_stop(&r, tablet, TWO, t + 201u * S) && !fzn_ring_here_stop(&r, laptop, ONE, t + 201u * S)
	              && fzn_ring_here_live(&r) == 1u,
	      "another device, or an old id, ends nothing");
	CHECK(fzn_ring_here_stop(&r, laptop, TWO, t + 202u * S) && here(&r, laptop, TWO, t + 202u * S) == FZN_RING_STOPPED,
	      "the one who asked ends it");
	CHECK(here(&r, laptop, TWO, t + 500u * S) == FZN_RING_STOPPED, "and so it stays said");

	/* TWO AT ONCE, ended by the person there together. */
	(void)fzn_ring_here_begin(&r, laptop, ONE, 120u, t + 600u * S);
	(void)fzn_ring_here_take(&r, 1, t + 601u * S);
	CHECK(fzn_ring_here_begin(&r, tablet, TWO, 120u, t + 602u * S) == 1 && here(&r, tablet, TWO, t + 602u * S) == FZN_RING_RINGS,
	      "a second asker finds it sounding");
	CHECK(fzn_ring_here_end(&r, t + 603u * S) == 2u && here(&r, laptop, ONE, t + 603u * S) == FZN_RING_ENDED
	              && here(&r, tablet, TWO, t + 603u * S) == FZN_RING_ENDED && !fzn_ring_here_end(&r, t + 604u * S),
	      "one press ends both, once");

	/* A SERVER: nothing ever takes it. */
	(void)fzn_ring_here_begin(&r, laptop, TWO, 10u, t + 700u * S);
	(void)fzn_ring_here_expire(&r, t + 710u * S);
	CHECK(here(&r, laptop, TWO, t + 711u * S) == FZN_RING_SILENT, "what never sounded did not ring its time out");
	fzn_rings_here_free(&r);
}

static fzn_ring_out_t *asked(fzn_rings_out_t *r, size_t legs, const char *id, uint64_t at)
{
	uint8_t hosts[2][32];

	memcpy(hosts[0], phone, 32);
	memcpy(hosts[1], root, 32);
	return fzn_ring_out_begin(r, phone, (const uint8_t (*)[32])hosts, legs, id, at);
}

static void the_asker(void)
{
	fzn_rings_out_t r;
	fzn_ring_out_t *o;
	unsigned for_s = 0;
	uint64_t t = 100u * S;

	memset(&r, 0, sizeof(r));
	o = asked(&r, 1u, ONE, t);
	CHECK(o && o->state == FZN_RING_ASKING && !strcmp(o->id, ONE), "asked");
	CHECK(asked(&r, 1u, TWO, t + S) == o && !strcmp(o->id, ONE), "a request sent twice is one ring");
	CHECK(fzn_ring_leg_due(o, 0, t, &for_s) == 1 && for_s == FZN_RING_FOR_S, "and due at once");
	fzn_ring_leg_asked(o, 0);
	CHECK(!fzn_ring_leg_due(o, 0, t + S, &for_s), "one ask at a time");
	fzn_ring_leg_said(o, 0, FZN_RING_ASKING, t + 3u * S);
	CHECK(!fzn_ring_out_settle(o, t + 3u * S) && !fzn_ring_leg_due(o, 0, t + 12u * S, &for_s)
	              && fzn_ring_leg_due(o, 0, t + 13u * S, &for_s) == 1,
	      "not reached, asked again in ten seconds");

	/* REACHED, and rings: the time is the device's, from when it was heard. */
	fzn_ring_leg_asked(o, 0);
	fzn_ring_leg_said(o, 0, FZN_RING_TOLD, t + 14u * S);
	CHECK(fzn_ring_out_settle(o, t + 14u * S) && o->state == FZN_RING_TOLD && fzn_ring_out_left(o, t + 14u * S) == 120u, "told");
	fzn_ring_leg_said(o, 0, FZN_RING_RINGS, t + 16u * S);
	CHECK(fzn_ring_out_settle(o, t + 16u * S) && o->state == FZN_RING_RINGS && !fzn_ring_out_settle(o, t + 17u * S), "rings, told once");
	CHECK(fzn_ring_leg_due(o, 0, t + 34u * S, &for_s) == 1 && for_s == 100u, "one that began again rings for the rest");
	fzn_ring_leg_said(o, 0, FZN_RING_ASKING, t + 24u * S);
	(void)fzn_ring_out_settle(o, t + 24u * S);
	CHECK(o->state == FZN_RING_RINGS, "one silence is no news");
	fzn_ring_leg_said(o, 0, FZN_RING_ASKING, t + 31u * S);
	fzn_ring_leg_said(o, 0, FZN_RING_ASKING, t + 38u * S);
	CHECK(fzn_ring_out_settle(o, t + 38u * S) && o->state == FZN_RING_ASKING, "three are: it is no longer said to ring");
	fzn_ring_leg_said(o, 0, FZN_RING_ENDED, t + 45u * S);
	CHECK(fzn_ring_out_settle(o, t + 45u * S) && o->state == FZN_RING_ENDED && o->ended_ms && !fzn_ring_out_left(o, t + 45u * S)
	              && !fzn_ring_leg_due(o, 0, t + 99u * S, &for_s),
	      "ended there, and asked no more");

	/* ANEW, and ended from here: the device is told, again while it says nothing. */
	o = asked(&r, 1u, TWO, t + 50u * S);
	CHECK(o && !strcmp(o->id, TWO) && !o->ended_ms && r.n == 1u, "one that ended is begun anew in its place");
	CHECK(fzn_ring_out_stop(o, t + 51u * S) && o->state == FZN_RING_STOPPED && !fzn_ring_out_stop(o, t + 51u * S), "ended here");
	{
		int told = 0, k;

		for (k = 0; k < 9; k++)
			if (fzn_ring_leg_due(o, 0, t + 52u * S + (uint64_t)k * S, &for_s) == 2) {
				told++;
				fzn_ring_leg_asked(o, 0);
				fzn_ring_leg_said(o, 0, FZN_RING_ASKING, t + 52u * S + (uint64_t)k * S);
			}
		CHECK(told == 3, "told three times, though never heard: what was lost may be its answer");
	}
	fzn_rings_out_expire(&r, t + 51u * S + 599u * S);
	CHECK(r.n == 1u, "how it ended is read a while");
	fzn_rings_out_expire(&r, t + 51u * S + 600u * S);
	CHECK(r.n == 0u, "and then dropped");

	/* NEVER REACHED. */
	o = asked(&r, 1u, ONE, t);
	(void)fzn_ring_out_settle(o, t + 299u * S);
	CHECK(o->state == FZN_RING_ASKING && !o->ended_ms, "asked for five minutes");
	CHECK(fzn_ring_out_settle(o, t + 300u * S) && o->state == FZN_RING_UNREACHED && o->ended_ms, "and given up, said");

	/* TWO PROGRAMS ON IT: a server's service that cannot sound, an app that can. */
	o = asked(&r, 2u, TWO, t + 400u * S);
	fzn_ring_leg_said(o, 1, FZN_RING_SILENT, t + 401u * S);
	(void)fzn_ring_out_settle(o, t + 401u * S);
	CHECK(o->state == FZN_RING_ASKING, "one that cannot sound does not speak for one still asked");
	fzn_ring_leg_said(o, 0, FZN_RING_OLDER, t + 402u * S);
	CHECK(fzn_ring_out_settle(o, t + 402u * S) && o->state == FZN_RING_SILENT && !o->ended_ms,
	      "nothing there can sound, and somebody may still open a program that can");
	fzn_ring_leg_said(o, 0, FZN_RING_RINGS, t + 403u * S);
	(void)fzn_ring_out_settle(o, t + 403u * S);
	CHECK(o->state == FZN_RING_RINGS, "the one that rings is what is said");
	fzn_ring_leg_said(o, 0, FZN_RING_ENDED, t + 404u * S);
	(void)fzn_ring_out_settle(o, t + 404u * S);
	CHECK(o->state == FZN_RING_ENDED && fzn_ring_leg_due(o, 1, t + 404u * S, &for_s) == 2, "ended on one, the other is told");

	/* EACH REFUSAL for good. */
	{
		static const fzn_ring_state_t NO[] = { FZN_RING_OLDER, FZN_RING_DENIED, FZN_RING_BUSY };
		size_t k;

		for (k = 0; k < 3u; k++) {
			fzn_rings_out_free(&r);
			o = asked(&r, 1u, ONE, t);
			fzn_ring_leg_said(o, 0, NO[k], t + S);
			CHECK(fzn_ring_out_settle(o, t + S) && o->state == NO[k] && o->ended_ms, fzn_ring_word(NO[k]));
		}
	}
	/* A SERVER ALONE: said, and over when its time is. */
	fzn_rings_out_free(&r);
	o = asked(&r, 1u, ONE, t);
	fzn_ring_leg_said(o, 0, FZN_RING_SILENT, t + S);
	CHECK(fzn_ring_out_settle(o, t + S) && o->state == FZN_RING_SILENT && !o->ended_ms, "a server says so at once");
	CHECK(fzn_ring_out_settle(o, t + 121u * S) && o->ended_ms && o->state == FZN_RING_SILENT, "and is over with its time");
	fzn_rings_out_free(&r);
}

static void the_words(void)
{
	char id[FZN_RING_ID_HEX + 1u], out[64];
	unsigned for_s = 0;
	size_t n, k;
	static const char *const BAD[] = {
		"",
		"ring",
		"ring 0123456789abcdef",
		"ring 0123456789abcdef ",
		"ring 0123456789abcdef 0",
		"ring 0123456789abcdef 12x",
		"ring 0123456789abcdef 12345",
		"ring 0123456789ABCDEF 120",
		"stop 0123456789abcdef 1",
		"halt 0123456789abcdef 120",
	};

	n = fzn_ring_ask_write(1, ONE, 120u, out, sizeof(out));
	CHECK(fzn_ring_ask_read((const uint8_t *)out, n, id, &for_s) == 1 && !strcmp(id, ONE) && for_s == 120u, "ring");
	n = fzn_ring_ask_write(2, TWO, 0u, out, sizeof(out));
	CHECK(fzn_ring_ask_read((const uint8_t *)out, n, id, &for_s) == 2 && !strcmp(id, TWO), "stop");
	CHECK(!fzn_ring_ask_write(1, ONE, 120u, out, 10u), "none cut short");
	for (k = 0; k < sizeof(BAD) / sizeof(BAD[0]); k++)
		CHECK(!fzn_ring_ask_read((const uint8_t *)BAD[k], strlen(BAD[k]), id, &for_s), BAD[k]);
	CHECK(fzn_ring_answer_read((const uint8_t *)"rings 113\n", 10u) == FZN_RING_RINGS, "an answer");
	CHECK(fzn_ring_answer_read((const uint8_t *)"rings", 5u) == FZN_RING_NONE
	              && fzn_ring_answer_read((const uint8_t *)"denied no", 9u) == FZN_RING_DENIED
	              && fzn_ring_answer_read((const uint8_t *)"what 1", 6u) == FZN_RING_NONE
	              && fzn_ring_answer_read(NULL, 0u) == FZN_RING_NONE,
	      "and what is none");
	for (k = 1u; k < FZN_RING_STATES; k++)
		CHECK(fzn_ring_of(fzn_ring_word((fzn_ring_state_t)k), strlen(fzn_ring_word((fzn_ring_state_t)k))) == (fzn_ring_state_t)k,
		      "each word reads back");
}

int main(void)
{
	memset(laptop, 1, sizeof(laptop));
	memset(tablet, 2, sizeof(tablet));
	memset(phone, 3, sizeof(phone));
	memset(root, 4, sizeof(root));
	the_device();
	the_asker();
	the_words();
	printf("ring: %d check(s), %d failure(s)\n", checks, failures);
	return failures != 0;
}
