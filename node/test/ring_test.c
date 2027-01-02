/* A device made to ring, sec 2183: what each end decides, the clock given. */
#include "../guard.h"
#include "../ring.h"
#include "../ring_held.h"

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
	CHECK(!fzn_ring_here_stop(&r, phone, TWO, t + 201u * S) && !fzn_ring_here_stop(&r, laptop, ONE, t + 201u * S)
	              && fzn_ring_here_live(&r) == 1u,
	      "another device, or an old id, ends nothing");
	CHECK(fzn_ring_here_stop(&r, laptop, TWO, t + 202u * S) && here(&r, laptop, TWO, t + 202u * S) == FZN_RING_STOPPED,
	      "the one who asked ends it");
	CHECK(here(&r, laptop, TWO, t + 500u * S) == FZN_RING_STOPPED, "and so it stays said");

	/* THE STOP HEARD BEFORE ITS RING, which was sent first and comes after. */
	CHECK(!fzn_ring_here_stop(&r, root, ONE, t + 550u * S) && !fzn_ring_here_begin(&r, root, ONE, 120u, t + 551u * S)
	              && !fzn_ring_here_live(&r) && here(&r, root, ONE, t + 551u * S) == FZN_RING_STOPPED,
	      "a ring its asker has ended already rings for two minutes");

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

/* A DAY OF ONE ASKING once in `every_s` with a new id each time, ten in the first: how many rang and
 * for how many seconds. ENDED each within the second, or left alone. */
static unsigned a_day(int ended, unsigned every_s, unsigned refills, unsigned long *on)
{
	fzn_guard_slot_t slots[4];
	fzn_rings_here_t r;
	fzn_guard_t g;
	unsigned rang = 0, left;
	unsigned long s;
	char id[FZN_RING_ID_HEX + 1u];
	int first;

	*on = 0;
	memset(&r, 0, sizeof(r));
	memset(slots, 0, sizeof(slots));
	fzn_guard_init(&g, slots, 4u);
	for (s = 1; s <= 86400u; s++) {
		if (s % every_s == 1u || (s < 60u && every_s == 60u)) {
			(void)snprintf(id, sizeof(id), "%016lx", s);
			if (fzn_ring_here_refused(&r, laptop, s * S, &left) == FZN_RING_NONE
			    && fzn_guard_ask(&g, laptop, s * S, 10u, 60000u * (uint64_t)refills, 86400000u, &first) == FZN_GUARD_ADMIT
			    && fzn_ring_here_begin(&r, laptop, id, 120u, s * S) == 1)
				rang++;
		}
		(void)fzn_ring_here_take(&r, 1, s * S);
		*on += fzn_ring_here_live(&r) != 0u;
		if (ended)
			(void)fzn_ring_here_end(&r, s * S);
	}
	fzn_rings_here_free(&r);
	return rang;
}

/* ENDED BY HAND, REFUSED, sec 2194. */
static void refused(void)
{
	fzn_rings_here_t r;
	unsigned left = 0, rang;
	unsigned long on = 0;
	uint64_t until_s = 0, t = 1000u * S;

	rang = a_day(1, 60u, FZN_RING_REFILLS, &on);
	CHECK(rang == 4u && on == 4u, "ended by hand each time, and asked again at once, it rang more than four times in a day");
	/* AND ONE THAT WAITS until it is no longer at once is held by the count alone. */
	rang = a_day(1, 180u, FZN_RING_REFILLS, &on);
	CHECK(rang <= 70u, "ended each time and asked again three minutes later, it rang more than seventy times in a day");
	rang = a_day(0, 60u, FZN_RING_REFILLS, &on);
	CHECK(rang <= 60u && on < 3600u, "left alone, one device sounded it for more than an hour of a day");
	printf("ring: asked once a minute with nobody there: %u rings and %lu s of a day; ", rang, on);
	rang = a_day(0, 60u, 1u, &on);
	printf("by a call's refill %u and %lu s\n", rang, on);

	memset(&r, 0, sizeof(r));
	(void)fzn_ring_here_begin(&r, laptop, ONE, 120u, t);
	(void)fzn_ring_here_begin(&r, tablet, ONE, 120u, t);
	(void)fzn_ring_here_stop(&r, tablet, ONE, t);
	(void)fzn_ring_here_end(&r, t);
	/* FOUND, each evening and twice in one: nothing is held against who looked. */
	CHECK(fzn_ring_here_refused(&r, laptop, t, &left) == FZN_RING_NONE && !left && !r.rows[0].unsaved
	              && !fzn_ring_here_stored(&r.rows[0], 5000000u, t, &until_s),
	      "ended once because it was found, its owner may not make it ring again");
	t += 1000u * FZN_RING_SOON_S;
	(void)fzn_ring_here_begin(&r, laptop, TWO, 120u, t);
	(void)fzn_ring_here_end(&r, t);
	CHECK(fzn_ring_here_refused(&r, laptop, t, &left) == FZN_RING_NONE, "mislaid again two minutes later, the same");
	/* ASKED AGAIN AT ONCE, and ended again. */
	t += 1000u;
	(void)fzn_ring_here_begin(&r, laptop, ONE, 120u, t);
	CHECK(here(&r, laptop, ONE, t) == FZN_RING_TOLD, "asked again at once, it rings once more");
	(void)fzn_ring_here_end(&r, t);
	CHECK(fzn_ring_here_refused(&r, laptop, t + 599u * S, &left) == FZN_RING_REFUSED && left == 1u
	              && fzn_ring_here_refused(&r, laptop, t + 600u * S, &left) == FZN_RING_NONE && !left,
	      "asked again at once and ended again, it is not refused ten minutes");
	CHECK(fzn_ring_here_state(&r, laptop, ONE, t + S, &left) == FZN_RING_ENDED && left == 599u, "and that is what is answered");
	CHECK(fzn_ring_here_refused(&r, tablet, t + S, &left) == FZN_RING_NONE, "one that ended its own is refused nothing");
	/* AGAIN SOON AFTER: an hour, a day, and a day each time from there. */
	t += 600u * S;
	(void)fzn_ring_here_begin(&r, laptop, TWO, 120u, t);
	(void)fzn_ring_here_end(&r, t);
	(void)fzn_ring_here_refused(&r, laptop, t, &left);
	CHECK(left == 3600u, "an hour the second");
	/* NO LONGER AT ONCE: as if it had never been. */
	t += 3600u * S + FZN_RING_SOON_S * (uint64_t)S;
	(void)fzn_ring_here_begin(&r, laptop, ONE, 120u, t);
	(void)fzn_ring_here_end(&r, t);
	(void)fzn_ring_here_refused(&r, laptop, t, &left);
	CHECK(!left, "long after, it was found, and that is all");
	(void)fzn_ring_here_begin(&r, laptop, TWO, 120u, t);
	(void)fzn_ring_here_end(&r, t);
	(void)fzn_ring_here_refused(&r, laptop, t, &left);
	CHECK(left == 600u, "and ten minutes the first time it asks at once");
	/* ANOTHER PROGRAM OF ITS MACHINE is at once where that one would be. */
	CHECK(fzn_ring_here_like(&r, root, laptop) && fzn_ring_here_begin(&r, root, ONE, 120u, t + 600u * S) == 1
	              && fzn_ring_here_end(&r, t + 600u * S) == 1u && fzn_ring_here_refused(&r, root, t + 600u * S, &left) == FZN_RING_REFUSED
	              && left == 3600u,
	      "asked by the other program of the same machine, it began anew");

	/* STORED AND READ BACK by a daemon that starts again, its own clock from nothing. */
	CHECK(r.rows[0].unsaved && fzn_ring_here_stored(&r.rows[0], 5000000u, t + 100u * S, &until_s) && until_s == 5000500u, "what is stored");
	CHECK(!r.rows[1].unsaved && !fzn_ring_here_stored(&r.rows[1], 5000000u, t, &until_s), "and of one nothing is held against, nothing");
	fzn_rings_here_free(&r);
	CHECK(fzn_ring_here_restore(&r, laptop, 2u, 0, 5000500u, 5000200u, 7u * S)
	              && fzn_ring_here_refused(&r, laptop, 7u * S, &left) == FZN_RING_REFUSED && left == 300u && !fzn_ring_here_live(&r),
	      "a restart does not set it free");
	(void)fzn_ring_here_restore(&r, tablet, 1u, 0, 9000000u, 5000200u, 7u * S);
	(void)fzn_ring_here_refused(&r, tablet, 7u * S, &left);
	CHECK(left == 600u, "stored by a clock ahead of this one, no longer than it is long");
	/* THIS CLOCK BEHIND, as at a start with no battery to it: a day's refusal, long over. */
	(void)fzn_ring_here_restore(&r, tablet, 3u, 0, 9000000u, 1000u, 7u * S);
	(void)fzn_ring_here_refused(&r, tablet, 7u * S, &left);
	CHECK(left == 600u, "started at a clock of 1970, a refusal is back for its whole day");
	CHECK(fzn_ring_here_stored(&r.rows[1], 1000u, 7u * S, &until_s) && until_s == 9000000u, "and is stored as if that clock knew");
	fzn_ring_here_clock(&r, 1001u, 8u * S);
	CHECK(fzn_ring_here_refused(&r, tablet, 8u * S, &left) == FZN_RING_REFUSED && left == 599u, "looked at again before the clock is set");
	fzn_ring_here_clock(&r, 9003600u, 9u * S);
	CHECK(fzn_ring_here_refused(&r, tablet, 9u * S, &left) == FZN_RING_NONE, "the clock set, one long over is refused still");
	(void)fzn_ring_here_restore(&r, tablet, 3u, 0, 9000000u, 1000u, 7u * S);
	fzn_ring_here_clock(&r, 9000000u - 7200u, 9u * S);
	(void)fzn_ring_here_refused(&r, tablet, 9u * S, &left);
	CHECK(left == 7200u, "and one that is not over is refused as long as it was meant to be");
	(void)fzn_ring_here_restore(&r, phone, 1u, 0, 5000100u, 5000200u, 7u * S);
	CHECK(fzn_ring_here_refused(&r, phone, 7u * S, &left) == FZN_RING_NONE, "over while it was off, it is over");
	(void)fzn_ring_here_begin(&r, phone, ONE, 120u, 8u * S);
	(void)fzn_ring_here_end(&r, 8u * S);
	(void)fzn_ring_here_refused(&r, phone, 8u * S, &left);
	CHECK(left == 3600u, "and the next soon after is still the second");
	(void)fzn_ring_here_restore(&r, root, 3u, 0, 5000200u - FZN_RING_SOON_S, 5000200u, 7u * S);
	CHECK(!r.rows[3].step && !fzn_ring_here_stored(&r.rows[3], 5000200u, 7u * S, &until_s), "one long over is forgotten");
	fzn_rings_here_free(&r);

	/* NO MORE FROM ONE, and the other rings on. */
	t = 100u * S;
	(void)fzn_ring_here_begin(&r, laptop, ONE, 120u, t);
	(void)fzn_ring_here_begin(&r, tablet, ONE, 120u, t);
	CHECK(fzn_ring_here_bar(&r, laptop, t) && fzn_ring_here_live(&r) == 1u && here(&r, laptop, ONE, t) == FZN_RING_DENIED
	              && here(&r, tablet, ONE, t) == FZN_RING_TOLD,
	      "barred, its own ring ends and no other");
	CHECK(fzn_ring_here_refused(&r, laptop, t + 9000000u * (uint64_t)S, &left) == FZN_RING_BARRED && !left && r.rows[0].unsaved
	              && fzn_ring_here_stored(&r.rows[0], 5000000u, t, &until_s) && !until_s,
	      "for good");
	r.rows[0].unsaved = 0;
	fzn_ring_here_allow(&r, laptop);
	CHECK(fzn_ring_here_refused(&r, laptop, t, &left) == FZN_RING_NONE && r.rows[0].unsaved
	              && !fzn_ring_here_stored(&r.rows[0], 5000000u, t, &until_s) && fzn_ring_here_begin(&r, laptop, TWO, 120u, t) == 1,
	      "until it is let again");
	CHECK(fzn_ring_here_bar(&r, phone, t) && fzn_ring_here_refused(&r, phone, t, &left) == FZN_RING_BARRED, "one that never rang is barred too");
	/* LET BY ONE IN CHARGE, once for each time it is said. */
	CHECK(fzn_ring_here_let(&r, phone, 77u) && !fzn_ring_here_let(&r, phone, 77u) && fzn_ring_here_let(&r, phone, 78u)
	              && !fzn_ring_here_let(&r, phone, 0u),
	      "the same word taken twice would let again whom the person here barred since");
	fzn_ring_here_allow(&r, phone);
	CHECK(fzn_ring_here_stored(&r.rows[2], 5000000u, t, &until_s), "and it is not kept that it was taken");
	/* MARKED LOST while it rings. */
	CHECK(fzn_ring_here_out(&r, tablet, t) && !fzn_ring_here_out(&r, tablet, t) && here(&r, tablet, ONE, t) == FZN_RING_DENIED
	              && here(&r, laptop, TWO, t) == FZN_RING_TOLD,
	      "one that is no more this user's rings no longer");
	fzn_rings_here_free(&r);
}

/* WHAT IS HELD AGAINST ONE, as the machine's other program reads it. */
static void its_other_program(void)
{
	static const char *const BAD[] = { "barred", "barred ", "barred x", "barred 1 2", "refused 1 2", "refused 0 2 3", "refused 4 2 3",
	                                   "refused 1 2 3 4", "refused 1  2 3", "let", "let 1234567890123456789", "Barred 1", "" };
	fzn_rings_here_t r, o;
	fzn_ring_held_t held = { 2u, 0, 5000500u, 5000000123u }, got;
	unsigned left = 0;
	char text[80];
	size_t i, n;

	n = fzn_ring_held_write(&held, text, sizeof(text));
	CHECK(n && !strcmp(text, "refused 2 5000500 5000000123") && fzn_ring_held_read((const uint8_t *)text, n, &got)
	              && got.step == 2u && !got.barred && got.until_s == 5000500u && got.said_ms == 5000000123u,
	      "a refusal in words");
	held.barred = 1;
	n = fzn_ring_held_write(&held, text, sizeof(text));
	CHECK(!strcmp(text, "barred 5000000123") && fzn_ring_held_read((const uint8_t *)text, n, &got) && got.barred && !got.step, "a bar in words");
	held.barred = 0;
	held.step = 0;
	n = fzn_ring_held_write(&held, text, sizeof(text));
	CHECK(!strcmp(text, "let 5000000123") && fzn_ring_held_read((const uint8_t *)text, n, &got) && !got.barred && !got.step, "and let");
	n = 5u;
	CHECK(!fzn_ring_held_write(&held, text, fzn_ring_held_read((const uint8_t *)"let 1", n, &got) ? n : 0u), "half a word is none");
	for (i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++)
		CHECK(!fzn_ring_held_read((const uint8_t *)BAD[i], strlen(BAD[i]), &got), BAD[i]);
	CHECK(FZN_RING_HELD_STEPS == FZN_RING_REFUSE_STEPS, "as many steps in words as there are");

	memset(&r, 0, sizeof(r));
	memset(&o, 0, sizeof(o));
	(void)fzn_ring_here_begin(&r, laptop, ONE, 120u, 5u * S);
	(void)fzn_ring_here_begin(&o, laptop, ONE, 120u, 5u * S);
	(void)fzn_ring_here_bar(&r, laptop, 6u * S);
	fzn_ring_here_said(&r, laptop, 9000u);
	CHECK(fzn_ring_here_adopt(&o, laptop, 0, 1, 0, 9000u, 9u, 6u * S) && !fzn_ring_here_live(&o)
	              && fzn_ring_here_refused(&o, laptop, 7u * S, &left) == FZN_RING_BARRED,
	      "said \"no more\" at one program, the other rings on");
	CHECK(!fzn_ring_here_adopt(&o, laptop, 0, 1, 0, 9000u, 9u, 6u * S), "and takes it again each time it looks");
	fzn_ring_here_allow(&o, laptop);
	fzn_ring_here_said(&o, laptop, 8000u);
	CHECK(o.rows[0].said_ms == 9001u, "said later, with the clock set back between, it is the earlier");
	CHECK(!fzn_ring_here_adopt(&o, laptop, 0, 1, 0, 9000u, 9u, 7u * S) && fzn_ring_here_refused(&o, laptop, 7u * S, &left) == FZN_RING_NONE,
	      "let again here, what the other said before bars it once more");
	CHECK(fzn_ring_here_adopt(&r, laptop, 0, 0, 0, 9001u, 9u, 7u * S)
	              && fzn_ring_here_refused(&r, laptop, 7u * S, &left) == FZN_RING_NONE,
	      "let again at the one, the other refuses still");
	CHECK(fzn_ring_here_adopt(&r, phone, 1u, 0, 5000300u, 1u, 5000000u, 7u * S)
	              && fzn_ring_here_refused(&r, phone, 7u * S, &left) == FZN_RING_REFUSED && left == 300u,
	      "refused a while there, it is not here");
	fzn_rings_here_free(&r);
	fzn_rings_here_free(&o);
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
	fzn_ring_leg_said(o, 0, FZN_RING_ASKING, 0u, t + 3u * S);
	CHECK(!fzn_ring_out_settle(o, t + 3u * S) && !fzn_ring_leg_due(o, 0, t + 12u * S, &for_s)
	              && fzn_ring_leg_due(o, 0, t + 13u * S, &for_s) == 1,
	      "not reached, asked again in ten seconds");

	/* REACHED, and rings: the time is the device's, from when it was heard. */
	fzn_ring_leg_asked(o, 0);
	fzn_ring_leg_said(o, 0, FZN_RING_TOLD, 0u, t + 14u * S);
	CHECK(fzn_ring_out_settle(o, t + 14u * S) && o->state == FZN_RING_TOLD && fzn_ring_out_left(o, t + 14u * S) == 120u, "told");
	fzn_ring_leg_said(o, 0, FZN_RING_RINGS, 0u, t + 16u * S);
	CHECK(fzn_ring_out_settle(o, t + 16u * S) && o->state == FZN_RING_RINGS && !fzn_ring_out_settle(o, t + 17u * S), "rings, told once");
	CHECK(fzn_ring_leg_due(o, 0, t + 34u * S, &for_s) == 1 && for_s == 100u, "one that began again rings for the rest");
	fzn_ring_leg_said(o, 0, FZN_RING_ASKING, 0u, t + 24u * S);
	(void)fzn_ring_out_settle(o, t + 24u * S);
	CHECK(o->state == FZN_RING_RINGS, "one silence is no news");
	fzn_ring_leg_said(o, 0, FZN_RING_ASKING, 0u, t + 31u * S);
	fzn_ring_leg_said(o, 0, FZN_RING_ASKING, 0u, t + 38u * S);
	CHECK(fzn_ring_out_settle(o, t + 38u * S) && o->state == FZN_RING_ASKING, "three are: it is no longer said to ring");
	fzn_ring_leg_said(o, 0, FZN_RING_ENDED, 600u, t + 45u * S);
	CHECK(fzn_ring_out_settle(o, t + 45u * S) && o->state == FZN_RING_ENDED && o->ended_ms
	              && !fzn_ring_leg_due(o, 0, t + 99u * S, &for_s),
	      "ended there, and asked no more");
	CHECK(fzn_ring_out_left(o, t + 46u * S) == 599u && !fzn_ring_out_left(o, t + 645u * S), "and until when it is refused there is held");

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
				fzn_ring_leg_said(o, 0, FZN_RING_ASKING, 0u, t + 52u * S + (uint64_t)k * S);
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
	fzn_ring_leg_said(o, 1, FZN_RING_SILENT, 0u, t + 401u * S);
	(void)fzn_ring_out_settle(o, t + 401u * S);
	CHECK(o->state == FZN_RING_ASKING, "one that cannot sound does not speak for one still asked");
	fzn_ring_leg_said(o, 0, FZN_RING_OLDER, 0u, t + 402u * S);
	CHECK(fzn_ring_out_settle(o, t + 402u * S) && o->state == FZN_RING_SILENT && !o->ended_ms,
	      "nothing there can sound, and somebody may still open a program that can");
	fzn_ring_leg_said(o, 0, FZN_RING_RINGS, 0u, t + 403u * S);
	(void)fzn_ring_out_settle(o, t + 403u * S);
	CHECK(o->state == FZN_RING_RINGS, "the one that rings is what is said");
	fzn_ring_leg_said(o, 0, FZN_RING_ENDED, 0u, t + 404u * S);
	(void)fzn_ring_out_settle(o, t + 404u * S);
	CHECK(o->state == FZN_RING_ENDED && fzn_ring_leg_due(o, 1, t + 404u * S, &for_s) == 2, "ended on one, the other is told");

	/* EACH REFUSAL for good. */
	{
		static const fzn_ring_state_t NO[] = { FZN_RING_OLDER, FZN_RING_DENIED, FZN_RING_BUSY };
		size_t k;

		for (k = 0; k < 3u; k++) {
			fzn_rings_out_free(&r);
			o = asked(&r, 1u, ONE, t);
			fzn_ring_leg_said(o, 0, NO[k], 0u, t + S);
			CHECK(fzn_ring_out_settle(o, t + S) && o->state == NO[k] && o->ended_ms, fzn_ring_word(NO[k]));
		}
	}
	/* TOLD BY ONE IN CHARGE TO LET THIS ONE: refused until it has heard that, then it rings. */
	fzn_rings_out_free(&r);
	o = asked(&r, 1u, ONE, t);
	fzn_ring_out_insist(o, t);
	fzn_ring_leg_said(o, 0, FZN_RING_DENIED, 0u, t + S);
	CHECK(!fzn_ring_out_settle(o, t + S) && o->state == FZN_RING_ASKING && !fzn_ring_leg_due(o, 0, t + 3u * S, &for_s)
	              && fzn_ring_leg_due(o, 0, t + 4u * S, &for_s) == 1,
	      "told to let this one, its refusal from before it heard is the end of it");
	fzn_ring_leg_said(o, 0, FZN_RING_ENDED, 500u, t + 4u * S);
	(void)fzn_ring_out_settle(o, t + 4u * S);
	CHECK(o->state == FZN_RING_ASKING, "refused for a while, the same");
	fzn_ring_leg_said(o, 0, FZN_RING_TOLD, 0u, t + 8u * S);
	fzn_ring_leg_said(o, 0, FZN_RING_ENDED, 600u, t + 9u * S);
	CHECK(fzn_ring_out_settle(o, t + 9u * S) && o->state == FZN_RING_ENDED, "ended once it rang, it is asked on");
	o = asked(&r, 1u, TWO, t + 20u * S);
	fzn_ring_leg_said(o, 0, FZN_RING_DENIED, 0u, t + 21u * S);
	CHECK(fzn_ring_out_settle(o, t + 21u * S) && o->state == FZN_RING_DENIED, "and the next, not insisted, is refused at once");
	fzn_rings_out_free(&r);
	o = asked(&r, 1u, ONE, t);
	fzn_ring_out_insist(o, t);
	fzn_ring_leg_said(o, 0, FZN_RING_DENIED, 0u, t + 1000u * (uint64_t)FZN_RING_INSIST_S);
	CHECK(fzn_ring_out_settle(o, t + 1000u * (uint64_t)FZN_RING_INSIST_S) && o->state == FZN_RING_DENIED, "and not for ever");
	/* A SERVER ALONE: said, and over when its time is. */
	fzn_rings_out_free(&r);
	o = asked(&r, 1u, ONE, t);
	fzn_ring_leg_said(o, 0, FZN_RING_SILENT, 0u, t + S);
	CHECK(fzn_ring_out_settle(o, t + S) && o->state == FZN_RING_SILENT && !o->ended_ms, "a server says so at once");
	CHECK(fzn_ring_out_settle(o, t + 121u * S) && o->ended_ms && o->state == FZN_RING_SILENT, "and is over with its time");
	fzn_rings_out_free(&r);
}

static void the_words(void)
{
	char id[FZN_RING_ID_HEX + 1u], out[64];
	unsigned for_s = 0, left = 0;
	size_t n, k;
	static const char *const BAD[] = {
		"",
		"ring",
		"ring 0123456789abcdef",
		"ring 0123456789abcdef ",
		"ring 0123456789abcdef 0",
		"ring 0123456789abcdef 0120",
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
	CHECK(fzn_ring_answer_read((const uint8_t *)"rings 113\n", 10u, &left) == FZN_RING_RINGS && left == 113u, "an answer");
	CHECK(fzn_ring_answer_read((const uint8_t *)"ended 3600\n", 11u, &left) == FZN_RING_ENDED && left == 3600u
	              && fzn_ring_answer_read((const uint8_t *)"ended 99999999999999999999\n", 27u, &left) == FZN_RING_ENDED
	              && left == FZN_RING_REFUSE_3_S,
	      "and how long it is refused, never longer than the longest");
	CHECK(fzn_ring_answer_read((const uint8_t *)"rings", 5u, &left) == FZN_RING_NONE
	              && fzn_ring_answer_read((const uint8_t *)"denied no", 9u, &left) == FZN_RING_DENIED && !left
	              && fzn_ring_answer_read((const uint8_t *)"what 1", 6u, &left) == FZN_RING_NONE
	              && fzn_ring_answer_read((const uint8_t *)"barred 0", 8u, &left) == FZN_RING_NONE
	              && fzn_ring_answer_read(NULL, 0u, &left) == FZN_RING_NONE,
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
	refused();
	its_other_program();
	the_asker();
	the_words();
	printf("ring: %d check(s), %d failure(s)\n", checks, failures);
	return failures != 0;
}
