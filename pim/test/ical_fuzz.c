/*
 * A fuzz harness for a repeating event's occurrences and the three edits
 * made of one, pim/alarm.c: skip (sec 1670), detach (sec 1684) and split
 * (sec 1685), each in the zone the occurrence was given in (sec 1686).
 * An event comes from another person's calendar, so its start's form, its
 * rule, its RDATEs and its end are whatever they wrote. Each case builds
 * one from those shapes -- a start in UTC, floating, in Stockholm, in New
 * York or a date; a rule by day, week, month or year, with a COUNT, an
 * UNTIL or neither; RDATEs in its zone, another or UTC; an end or a
 * duration; a UID or none -- and asks, over a window of a year and more:
 *
 *   1. THE OCCURRENCES ARE IN ORDER, each later than the one before.
 *   2. A SKIP TAKES ONE OUT: the event with one occurrence skipped has
 *      exactly the others, and skipping it again finds nothing.
 *   3. A DETACHED OCCURRENCE IS THAT ONE: its RECURRENCE-ID names the
 *      occurrence's instant, and it occurs exactly once, then.
 *   4. A SPLIT LOSES AND ADDS NOTHING: the old series' occurrences then
 *      the new one's are the event's, the old ones all before the
 *      occurrence split at, the new ones from it; a split at the first is
 *      refused. Done on a skipped event too, so a COUNT that counted the
 *      skipped one is reduced right.
 *
 * Floors: enough cases must reach each edit, or the run tested little.
 */

#define _POSIX_C_SOURCE 200809L

#include "../alarm.h"
#include "../event.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FUZZ_DEFAULT_CASES 4000u
#define FUZZ_MIN_CASES 500u
#define OCC_MAX 600u

static uint32_t rng;

static uint32_t next(void)
{
	rng ^= rng << 13;
	rng ^= rng >> 17;
	rng ^= rng << 5;
	return rng;
}

static uint32_t pick(uint32_t n)
{
	return next() % n;
}

static uint8_t body[16384];
static size_t body_len;

static int take(void *ctx, const uint8_t *s, size_t sn, const uint8_t *l, size_t ln, const uint8_t *b, size_t bn,
                size_t left_out)
{
	(void)ctx;
	(void)left_out;
	(void)s;
	(void)sn;
	(void)l;
	(void)ln;
	if (bn <= sizeof(body)) {
		memcpy(body, b, bn);
		body_len = bn;
	}
	return 0;
}

struct occ {
	int64_t at[OCC_MAX];
	size_t n;
	int over;
};

static int told(void *ctx, int64_t start, int64_t end, int all_day)
{
	struct occ *o = ctx;

	(void)end;
	(void)all_day;
	if (o->n == OCC_MAX) {
		o->over = 1;
		return 0;
	}
	o->at[o->n++] = start;
	return 0;
}

static void occurrences(const uint8_t *b, size_t n, int64_t from, int64_t to, struct occ *o)
{
	o->n = 0;
	o->over = 0;
	(void)fzn_item_occurrences(b, n, 0, NULL, from, to, told, o);
}

/* Days since 1970-01-01 as `YYYYMMDD`, Howard Hinnant's civil_from_days. */
static void day_of(int64_t days, char out[16])
{
	const int64_t z = days + 719468, era = (z >= 0 ? z : z - 146096) / 146097;
	const int64_t doe = z - era * 146097;
	const int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
	const int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
	const int64_t mp = (5 * doy + 2) / 153;
	const int64_t d = doy - (153 * mp + 2) / 5 + 1;
	const int64_t m = mp < 10 ? mp + 3 : mp - 9;

	snprintf(out, 16, "%04d%02d%02d", (int)(yoe + era * 400 + (m <= 2)), (int)m, (int)d);
}

/* A time `wall` seconds since 1970 in the form `form`: 0 UTC, 1 floating
 * or zoned (no `Z`), 4 a date. */
static void time_of(int64_t wall, int form, char *out, size_t cap)
{
	char day[16];

	day_of(wall / 86400, day);
	if (form == 4)
		snprintf(out, cap, "%s", day);
	else
		snprintf(out, cap, "%sT%02d%02d%02d%s", day, (int)(wall % 86400 / 3600), (int)(wall % 3600 / 60),
		         (int)(wall % 60), form == 0 ? "Z" : "");
}

/* A start's line head: `form` 0 UTC, 1 floating, 2 Stockholm, 3 New York,
 * 4 a date. */
static const char *head_of(int form)
{
	static const char *const heads[] = { "", "", ";TZID=Europe/Stockholm", ";TZID=America/New_York",
		                             ";VALUE=DATE" };

	return heads[form];
}

struct coverage {
	unsigned long built, skips, detaches, splits, split_skipped, firsts;
};

/* A failing case's occurrences, said. */
static void show(const char *whose, const struct occ *o)
{
	size_t i;

	printf("  %s %zu:", whose, o->n);
	for (i = 0; i < o->n && i < 12u; i++)
		printf(" %lld", (long long)o->at[i]);
	printf("\n");
}

static int fail(uint32_t seed, const char *what, const char *ics)
{
	printf("ical_fuzz: FAILED on seed %lu: %s\n%s\n", (unsigned long)seed, what, ics);
	return 1;
}

static int fuzz_one(uint32_t seed, struct coverage *cov)
{
	static const char *const rules[] = { "FREQ=DAILY", "FREQ=DAILY;INTERVAL=3", "FREQ=WEEKLY;BYDAY=MO,WE,FR",
		                             "FREQ=WEEKLY;INTERVAL=2", "FREQ=MONTHLY;BYMONTHDAY=31",
		                             "FREQ=MONTHLY;BYDAY=-1FR", "FREQ=YEARLY", "FREQ=WEEKLY" };
	static char ics[4096];
	static uint8_t one[16384], two[16384], three[16384], work[16384], held[16384];
	static struct occ all, after, mine, head, tail;
	char start[24], value[24];
	size_t k = 0, one_len = 0, two_len = 0, three_len = 0, held_len, i, at;
	int64_t wall, from, to, moved = 0;
	int form, named, got;

	/* SEEDED FIRST, so a case is its seed's alone. */
	rng = seed * 2654435761u + 1u;
	form = (int)pick(5u);
	wall = (int64_t)(20089 + pick(365u)) * 86400 + (form == 4 ? 0 : (int64_t)pick(24u) * 3600 + 1800);
	from = wall / 86400 * 86400 - 2 * 86400;
	to = from + 420 * 86400;
	named = pick(10u) < 7u;
	time_of(wall, form == 0 ? 0 : form == 4 ? 4 : 1, start, sizeof(start));
	k += (size_t)snprintf(ics + k, sizeof(ics) - k, "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:Case %lu\r\n",
	                      (unsigned long)seed);
	if (named)
		k += (size_t)snprintf(ics + k, sizeof(ics) - k, "UID:case-%lu@x\r\n", (unsigned long)seed);
	k += (size_t)snprintf(ics + k, sizeof(ics) - k, "DTSTART%s:%s\r\n", head_of(form), start);
	switch (pick(3u)) {
	case 0:
		time_of(wall + (form == 4 ? 86400 : 3600 * (1 + (int64_t)pick(3u))), form == 0 ? 0 : form == 4 ? 4 : 1, value,
		        sizeof(value));
		k += (size_t)snprintf(ics + k, sizeof(ics) - k, "DTEND%s:%s\r\n", head_of(form), value);
		break;
	case 1:
		k += (size_t)snprintf(ics + k, sizeof(ics) - k, "DURATION:%s\r\n", form == 4 ? "P1D" : "PT90M");
		break;
	default:
		break;
	}
	if (pick(8u)) {
		k += (size_t)snprintf(ics + k, sizeof(ics) - k, "RRULE:%s", rules[pick(sizeof(rules) / sizeof(rules[0]))]);
		if (pick(3u) == 0) {
			k += (size_t)snprintf(ics + k, sizeof(ics) - k, ";COUNT=%u", 2u + pick(12u));
		} else if (pick(2u) == 0) {
			/* AN UNTIL AS RFC 5545 has it: UTC for a zoned or UTC start,
			 * floating for a floating one, a date for a date. */
			time_of(wall + (int64_t)(20 + pick(200u)) * 86400, form == 1 ? 1 : form == 4 ? 4 : 0, value,
			        sizeof(value));
			k += (size_t)snprintf(ics + k, sizeof(ics) - k, ";UNTIL=%s", value);
		}
		k += (size_t)snprintf(ics + k, sizeof(ics) - k, "\r\n");
	}
	for (i = pick(3u); i > 0; i--) {
		/* AN RDATE in the start's zone, another, or UTC; a date for a
		 * date. */
		const int rform = form == 4 ? 4 : (int)pick(4u);

		time_of(wall + (int64_t)(1 + pick(300u)) * 86400 + (form == 4 ? 0 : (int64_t)pick(5u) * 3600), rform == 0 ? 0 : rform == 4 ? 4 : 1,
		        value, sizeof(value));
		k += (size_t)snprintf(ics + k, sizeof(ics) - k, "RDATE%s:%s\r\n", head_of(rform), value);
	}
	k += (size_t)snprintf(ics + k, sizeof(ics) - k, "END:VEVENT\r\nEND:VCALENDAR\r\n");
	if (k >= sizeof(ics))
		return fail(seed, "the case did not fit", "");
	body_len = 0;
	(void)fzn_event_from_ical((const uint8_t *)ics, k, take, NULL, NULL, NULL);
	if (!body_len)
		return fail(seed, "a built event was not read", ics);
	cov->built++;
	held_len = body_len;
	memcpy(held, body, held_len);
	occurrences(held, held_len, from, to, &all);
	if (all.over)
		return 0;
	/* 1. IN ORDER. */
	for (i = 1; i < all.n; i++)
		if (all.at[i] <= all.at[i - 1])
			return fail(seed, "occurrences out of order or given twice", ics);
	if (all.n < 2)
		return 0;
	/* 2. A SKIP TAKES ONE OUT. */
	at = pick((uint32_t)all.n);
	got = fzn_item_skip(held, held_len, NULL, all.at[at], work, sizeof(work), one, sizeof(one), &one_len);
	if (got != 1)
		return fail(seed, "an occurrence listed was not skipped", ics);
	occurrences(one, one_len, from, to, &after);
	if (after.n != all.n - 1)
		return fail(seed, "a skip did not take exactly one out", ics);
	for (i = 0; i < after.n; i++)
		if (after.at[i] != all.at[i < at ? i : i + 1])
			return fail(seed, "a skip took out another occurrence", ics);
	if (fzn_item_skip(one, one_len, NULL, all.at[at], work, sizeof(work), two, sizeof(two), &two_len) != 0)
		return fail(seed, "an occurrence skipped was found again", ics);
	cov->skips++;
	/* 3. A DETACHED OCCURRENCE IS THAT ONE. */
	at = pick((uint32_t)all.n);
	got = fzn_item_detach(held, held_len, NULL, all.at[at], work, sizeof(work), two, sizeof(two), &two_len);
	if (got != (named ? 1 : -3))
		return fail(seed, named ? "an occurrence was not detached" : "a series with no UID was detached", ics);
	if (named) {
		if (!fzn_item_recurrence_id(two, two_len, 0, NULL, &moved) || moved != all.at[at])
			return fail(seed, "a detached occurrence names another instant", ics);
		occurrences(two, two_len, from, to, &mine);
		if (mine.n != 1 || mine.at[0] != all.at[at])
			return fail(seed, "a detached occurrence is not once, at its own start", ics);
		cov->detaches++;
	}
	/* 4. A SPLIT LOSES AND ADDS NOTHING, on the event and on it skipped. */
	for (i = 0; i < 2; i++) {
		const uint8_t *b = i ? one : held;
		const size_t n = i ? one_len : held_len;
		const struct occ *o = i ? &after : &all;
		size_t j;

		if (o->n < 2)
			continue;
		if (fzn_item_split(b, n, NULL, o->at[0], work, sizeof(work), two, sizeof(two), &two_len, three,
		                   sizeof(three), &three_len)
		    != -4)
			return fail(seed, "a split at the first was not refused", ics);
		cov->firsts++;
		at = 1u + pick((uint32_t)(o->n - 1u));
		got = fzn_item_split(b, n, NULL, o->at[at], work, sizeof(work), two, sizeof(two), &two_len, three,
		                     sizeof(three), &three_len);
		if (got != 1)
			return fail(seed, i ? "the skipped event was not split" : "the event was not split", ics);
		occurrences(two, two_len, from, to, &head);
		occurrences(three, three_len, from, to, &tail);
		if (head.n != at || head.n + tail.n != o->n) {
			show("the event's", o);
			printf("  split at %lld (%zu)\n", (long long)o->at[at], at);
			show("the old series'", &head);
			show("the new series'", &tail);
		}
		if (head.n != at || head.n + tail.n != o->n)
			return fail(seed, i ? "a split of the skipped event lost or added occurrences"
			                    : "a split lost or added occurrences",
			            ics);
		for (j = 0; j < head.n; j++)
			if (head.at[j] != o->at[j])
				return fail(seed, "the old series' occurrences are not the event's before", ics);
		for (j = 0; j < tail.n; j++)
			if (tail.at[j] != o->at[at + j])
				return fail(seed, "the new series' occurrences are not the event's from then", ics);
		if (i)
			cov->split_skipped++;
		else
			cov->splits++;
	}
	return 0;
}

static unsigned long floor_of(unsigned long cases, unsigned long per)
{
	return cases / per;
}

int main(int argc, char **argv)
{
	unsigned long cases = FUZZ_DEFAULT_CASES, c;
	struct coverage cov = { 0, 0, 0, 0, 0, 0 };

	if (argc > 1) {
		cases = strtoul(argv[1], NULL, 10);
		if (cases == 0)
			cases = FUZZ_DEFAULT_CASES;
	}
	if (cases < FUZZ_MIN_CASES) {
		printf("ical_fuzz: %lu cases is below FUZZ_MIN_CASES (%u), so this run will not report success. "
		       "Re-run with %u or more.\n",
		       cases, (unsigned)FUZZ_MIN_CASES, (unsigned)FUZZ_MIN_CASES);
		return 1;
	}
	for (c = 0; c < cases; c++)
		if (fuzz_one((uint32_t)c + 1u, &cov))
			return 1;
	if (cov.skips < floor_of(cases, 2u) || cov.detaches < floor_of(cases, 4u) || cov.splits < floor_of(cases, 2u)
	    || cov.split_skipped < floor_of(cases, 4u)) {
		printf("ical_fuzz: REACHED TOO LITTLE -- %lu built, %lu skipped, %lu detached, %lu split, %lu split "
		       "after a skip, in %lu cases.\n",
		       cov.built, cov.skips, cov.detaches, cov.splits, cov.split_skipped, cases);
		return 1;
	}
	printf("ical_fuzz: %lu cases, %lu events built, %lu skipped one out, %lu detached once at their own start, "
	       "%lu split whole (%lu after a skip), %lu splits at the first refused\n",
	       cases, cov.built, cov.skips, cov.detaches, cov.splits, cov.split_skipped, cov.firsts);
	return 0;
}
