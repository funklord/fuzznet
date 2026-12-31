/*
 * alarm_test -- when an alarm fires, project.md sec 1630: durations read;
 * a weekly meeting in Stockholm with an alarm fifteen minutes before, its
 * EXDATE's week passed over and the alarm moving with summer time; an
 * absolute trigger; one counted from the end; a task's the day before it
 * is due; and none for an item with no alarm. Run from the tree's root.
 */
#define _POSIX_C_SOURCE 200809L

#include "../alarm.h"
#include "../person.h"
#include "../event.h"
#include "../task.h"
#include "../tz.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int checks, failures;

#define CHECK(cond, what)                                                               \
	do {                                                                            \
		checks++;                                                               \
		if (!(cond)) {                                                          \
			failures++;                                                     \
			fprintf(stderr, "  FAIL alarm_test.c:%d: %s\n", __LINE__, what); \
		}                                                                       \
	} while (0)

/* THE FILES OPENED, the zones' being the only ones: counted here, `pim/tz.c` having no use for it. */
static size_t opened;

FILE *fopen(const char *path, const char *mode)
{
	const int fd = open(path, O_RDONLY);

	(void)mode;
	opened++;
	return fd < 0 ? NULL : fdopen(fd, "rb");
}

static uint8_t body[8192];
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

/* The one item of `ics`, an event's or with `task` a task's. */
static int item(const char *ics, int task)
{
	body_len = 0;
	if (task)
		(void)fzn_task_from_ical((const uint8_t *)ics, strlen(ics), take, NULL, NULL, NULL);
	else
		(void)fzn_event_from_ical((const uint8_t *)ics, strlen(ics), take, NULL, NULL, NULL);
	return body_len != 0;
}

static void test_durations(void)
{
	int64_t s = 0;

	CHECK(fzn_alarm_duration((const uint8_t *)"-PT15M", 6u, &s) && s == -900, "-PT15M");
	CHECK(fzn_alarm_duration((const uint8_t *)"P1D", 3u, &s) && s == 86400, "P1D");
	CHECK(fzn_alarm_duration((const uint8_t *)"PT1H30M", 7u, &s) && s == 5400, "PT1H30M");
	CHECK(fzn_alarm_duration((const uint8_t *)"-P1W", 4u, &s) && s == -604800, "-P1W");
	CHECK(fzn_alarm_duration((const uint8_t *)"P1DT2H", 6u, &s) && s == 93600, "P1DT2H");
	CHECK(!fzn_alarm_duration((const uint8_t *)"PT", 2u, &s) && !fzn_alarm_duration((const uint8_t *)"P1H", 3u, &s)
	              && !fzn_alarm_duration((const uint8_t *)"15M", 3u, &s)
	              && !fzn_alarm_duration((const uint8_t *)"P1DT1D", 6u, &s),
	      "forms that are no duration refused");
}

static void test_event(void)
{
	static const char ics[] =
	        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:Planning\r\n"
	        "DTSTART;TZID=Europe/Stockholm:20250310T090000\r\nDTEND;TZID=Europe/Stockholm:20250310T100000\r\n"
	        "RRULE:FREQ=WEEKLY;BYDAY=MO;COUNT=10\r\nEXDATE;TZID=Europe/Stockholm:20250317T090000\r\n"
	        "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n"
	        "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER;RELATED=END:PT0S\r\nEND:VALARM\r\n"
	        "END:VEVENT\r\nEND:VCALENDAR\r\n";
	int64_t fire = 0;
	size_t which = 9;

	CHECK(setenv("TZDIR", "pim/test/zoneinfo", 1) == 0 && item(ics, 0), "fixture: a weekly meeting");
	CHECK(fzn_alarm_next(body, body_len, 0, NULL, 0, &fire, &which) && fire == 1741592700 && which == 0u,
	      "the first: 08:45 in Stockholm, 07:45 UTC, on 10 March");
	CHECK(fzn_alarm_next(body, body_len, 0, NULL, 1741592700, &fire, &which) && fire == 1741597200 && which == 1u,
	      "then the one counted from the end: 10:00, 09:00 UTC");
	CHECK(fzn_alarm_next(body, body_len, 0, NULL, 1741597200, &fire, &which) && fire == 1742802300 && which == 0u,
	      "then 24 March: the 17th's week is an exception");
	CHECK(fzn_alarm_next(body, body_len, 0, NULL, 1742806800, &fire, &which) && fire == 1743403500,
	      "and 31 March at 06:45 UTC, summer time begun");
	CHECK(!fzn_alarm_next(body, body_len, 0, NULL, 1900000000, &fire, &which), "none after the tenth meeting");
}

/* ONE OCCURRENCE MOVED OUT, sec 1660: the instant a RECURRENCE-ID names,
 * in its zone, and a series walked with it left out. */
static int moved_24th(void *ctx, int64_t start)
{
	(void)ctx;
	return start == 1742803200; /* 24 March, 09:00 in Stockholm */
}

static int count_one(void *ctx, int64_t start, int64_t end, int all_day)
{
	(void)start;
	(void)end;
	(void)all_day;
	++*(int *)ctx;
	return 0;
}

static void test_moved(void)
{
	static const char series[] =
	        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:Planning\r\n"
	        "DTSTART;TZID=Europe/Stockholm:20250310T090000\r\nDTEND;TZID=Europe/Stockholm:20250310T100000\r\n"
	        "RRULE:FREQ=WEEKLY;BYDAY=MO;COUNT=10\r\nEXDATE;TZID=Europe/Stockholm:20250317T090000\r\n"
	        "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n"
	        "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER;RELATED=END:PT0S\r\nEND:VALARM\r\n"
	        "END:VEVENT\r\nEND:VCALENDAR\r\n";
	static const char *const ids[] = {
		"RECURRENCE-ID;TZID=Europe/Stockholm:20250324T090000",
		"RECURRENCE-ID;TZID=\"Europe/Stockholm\":20250324T090000",
		"RECURRENCE-ID:20250324T080000Z",
	};
	char ics[512];
	int64_t at = 0, fire = 0;
	size_t i, which = 9;
	int n = 0;

	for (i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
		snprintf(ics, sizeof(ics),
		         "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:p@x\r\n%s\r\n"
		         "DTSTART;TZID=Europe/Stockholm:20250325T090000\r\nSUMMARY:Planning\r\nEND:VEVENT\r\n"
		         "END:VCALENDAR\r\n",
		         ids[i]);
		CHECK(item(ics, 0) && fzn_item_recurrence_id(body, body_len, 0, NULL, &at) && at == 1742803200,
		      "a RECURRENCE-ID names 24 March, 08:00 UTC, its zone read, quoted or not, or as UTC");
	}
	CHECK(item("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:p@x\r\nRECURRENCE-ID;VALUE=DATE:20250324\r\n"
	           "DTSTART;VALUE=DATE:20250325\r\nSUMMARY:Day\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
	           0)
	              && fzn_item_recurrence_id(body, body_len, 0, NULL, &at) && at == 1742774400,
	      "a day's RECURRENCE-ID is its midnight in the floating zone");
	CHECK(item(series, 0) && !fzn_item_recurrence_id(body, body_len, 0, NULL, &at), "a series names none");
	CHECK(fzn_alarm_next_except(body, body_len, 0, NULL, 1741597200, moved_24th, NULL, &fire, &which)
	              && fire == 1743403500 && which == 0u,
	      "a series' alarms pass over its moved occurrence: 31 March next, not the 24th");
	CHECK(fzn_alarm_next_except(body, body_len, 0, NULL, 1741597200, NULL, NULL, &fire, &which)
	              && fire == 1742802300,
	      "with nothing moved, the 24th rings");
	CHECK(fzn_item_occurrences_except(body, body_len, 0, NULL, 1741392000, 1743465600, moved_24th, NULL,
	                                  count_one, &n)
	                      == 2u
	              && n == 2,
	      "March holds the 10th and the 31st: the 17th excepted, the 24th moved out");
}

/* CALLED OFF, sec 1661: a cancelled meeting, or task, rings no alarm. */
static void test_cancelled(void)
{
	static const char ev[] =
	        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:Planning\r\nSTATUS:%s\r\n"
	        "DTSTART:20300101T120000Z\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n"
	        "END:VEVENT\r\nEND:VCALENDAR\r\n";
	static const char td[] =
	        "BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nSUMMARY:Rent\r\nSTATUS:CANCELLED\r\n"
	        "DUE;VALUE=DATE:20300102\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-P1D\r\nEND:VALARM\r\n"
	        "END:VTODO\r\nEND:VCALENDAR\r\n";
	char ics[512];
	int64_t fire = 0;
	size_t which = 0;

	snprintf(ics, sizeof(ics), ev, "CONFIRMED");
	CHECK(item(ics, 0) && !fzn_item_cancelled(body, body_len, 0)
	              && fzn_alarm_next(body, body_len, 0, NULL, 0, &fire, &which) && fire == 1893498300,
	      "a confirmed meeting rings fifteen minutes before");
	snprintf(ics, sizeof(ics), ev, "cancelled");
	CHECK(item(ics, 0) && fzn_item_cancelled(body, body_len, 0)
	              && !fzn_alarm_next(body, body_len, 0, NULL, 0, &fire, &which),
	      "a cancelled one, any case, rings none");
	CHECK(item(td, 1) && fzn_item_cancelled(body, body_len, 1) && !fzn_alarm_next(body, body_len, 1, NULL, 0, &fire, &which),
	      "nor a cancelled task");
}

static void test_absolute_and_task(void)
{
	static const char absolute[] = "BEGIN:VEVENT\r\nDTSTART:20250101T130000Z\r\n"
	                               "BEGIN:VALARM\r\nTRIGGER;VALUE=DATE-TIME:20250101T120000Z\r\nEND:VALARM\r\n"
	                               "END:VEVENT\r\n";
	static const char due[] = "BEGIN:VTODO\r\nSUMMARY:Taxes\r\nDUE;VALUE=DATE:20250120\r\n"
	                          "BEGIN:VALARM\r\nTRIGGER;RELATED=END:-P1D\r\nEND:VALARM\r\nEND:VTODO\r\n";
	static const char none[] = "BEGIN:VEVENT\r\nDTSTART:20250101T130000Z\r\nEND:VEVENT\r\n";
	int64_t fire = 0;
	size_t which = 9;

	CHECK(item(absolute, 0) && fzn_alarm_next(body, body_len, 0, NULL, 0, &fire, &which) && fire == 1735732800,
	      "an absolute trigger fires at its own instant");
	CHECK(!fzn_alarm_next(body, body_len, 0, NULL, 1735732800, &fire, &which), "and once");
	CHECK(item(due, 1) && fzn_alarm_next(body, body_len, 1, NULL, 0, &fire, &which) && fire == 1737244800,
	      "a task's alarm the day before it is due, the date read in UTC with no floating zone");
	CHECK(item(none, 0) && !fzn_alarm_next(body, body_len, 0, NULL, 0, &fire, &which), "no alarm, none fires");
}

/* WHAT THE WALK TOLD, sec 1637. */
static int64_t starts[16], ends[16];
static int days[16];
static size_t told;

static int occurrence(void *ctx, int64_t start, int64_t end, int all_day)
{
	(void)ctx;
	if (told < 16u) {
		starts[told] = start;
		ends[told] = end;
		days[told] = all_day;
	}
	told++;
	return 0;
}

static void test_occurrences(void)
{
	static const char weekly[] =
	        "BEGIN:VEVENT\r\nSUMMARY:Planning\r\n"
	        "DTSTART;TZID=Europe/Stockholm:20250310T090000\r\nDTEND;TZID=Europe/Stockholm:20250310T100000\r\n"
	        "RRULE:FREQ=WEEKLY;BYDAY=MO;COUNT=10\r\nEXDATE;TZID=Europe/Stockholm:20250317T090000\r\n"
	        "END:VEVENT\r\n";
	static const char day[] = "BEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20250120\r\nEND:VEVENT\r\n";
	static const char due[] = "BEGIN:VTODO\r\nSUMMARY:Taxes\r\nDUE;VALUE=DATE:20250120\r\nEND:VTODO\r\n";
	static const char none[] = "BEGIN:VTODO\r\nSUMMARY:Someday\r\nEND:VTODO\r\n";
	const char *const due_task_text = due;

	told = 0;
	CHECK(item(weekly, 0) && fzn_item_occurrences(body, body_len, 0, NULL, 1740787200, 1743465600, occurrence, NULL) == 3u
	              && told == 3u && starts[0] == 1741593600 && ends[0] == 1741597200 && starts[1] == 1742803200
	              && starts[2] == 1743404400 && ends[2] == 1743408000 && !days[0],
	      "March's meetings: the 10th, the 24th (the 17th an exception), and the 31st an hour earlier in UTC");
	told = 0;
	CHECK(fzn_item_occurrences(body, body_len, 0, NULL, 1741597200, 1742803200, occurrence, NULL) == 0u,
	      "a window from one's end to the next's start holds none");
	told = 0;
	CHECK(item(day, 0) && fzn_item_occurrences(body, body_len, 0, NULL, 1737331200 + 3600, 1737331200 + 7200, occurrence,
	                                           NULL) == 1u
	              && starts[0] == 1737331200 && ends[0] == 1737417600 && days[0],
	      "an all-day event with no end is the whole day");
	told = 0;
	CHECK(item(due, 1) && fzn_item_occurrences(body, body_len, 1, NULL, 1737331200, 1737417600, occurrence, NULL) == 1u
	              && starts[0] == 1737331200,
	      "a task with only a due day is on that day");
	CHECK(item(none, 1) && fzn_item_occurrences(body, body_len, 1, NULL, 0, 1900000000, occurrence, NULL) == 0u,
	      "a task with no date is on no day");
	{
		int64_t at = 0;

		CHECK(item(due_task_text, 1) && fzn_task_due(body, body_len, NULL, &at) && at == 1737331200,
		      "a task's due day is its midnight (sec 1642)");
		CHECK(item(none, 1) && !fzn_task_due(body, body_len, NULL, &at), "and one with none has none");
	}
}

/* ---- the occurrence set, sec 1664 ---- */

/* RDATEs add to a rule's occurrences, in order: one before the start, a
 * PERIOD with its own length, one the rule gives already given once, one
 * an EXDATE takes back. */
static void test_rdates(void)
{
	static const char extra[] =
	        "BEGIN:VEVENT\r\nSUMMARY:Review\r\nDTSTART:20250310T090000Z\r\nDTEND:20250310T100000Z\r\n"
	        "RRULE:FREQ=WEEKLY;COUNT=2\r\nRDATE:20250320T150000Z,20250310T090000Z\r\n"
	        "RDATE;VALUE=PERIOD:20250314T120000Z/PT30M\r\nRDATE:20250301T080000Z\r\n"
	        "RDATE:20250325T070000Z\r\nEXDATE:20250325T070000Z\r\n"
	        "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n"
	        "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER;RELATED=END:PT0S\r\nEND:VALARM\r\n"
	        "END:VEVENT\r\n";
	static const char days_only[] = "BEGIN:VEVENT\r\nSUMMARY:Fair\r\nDTSTART;VALUE=DATE:20250601\r\n"
	                                "RDATE;VALUE=DATE:20250608,20250615\r\nEND:VEVENT\r\n";
	int64_t fire = 0;
	size_t which = 9;

	told = 0;
	CHECK(item(extra, 0) && fzn_item_occurrences(body, body_len, 0, NULL, 1740787200, 1743465600, occurrence, NULL) == 5u
	              && told == 5u && starts[0] == 1740816000 && ends[0] == 1740819600 && starts[1] == 1741597200
	              && starts[2] == 1741953600 && ends[2] == 1741955400 && starts[3] == 1742202000
	              && starts[4] == 1742482800 && ends[4] == 1742486400,
	      "March: the 1st, the 10th once, the 14th for half an hour, the 17th, the 20th; the 25th excepted");
	CHECK(fzn_alarm_next(body, body_len, 0, NULL, 1741600800, &fire, &which) && fire == 1741952700 && which == 0u,
	      "after the 10th ends, the 14th's alarm rings next, an RDATE's");
	CHECK(fzn_alarm_next(body, body_len, 0, NULL, 1741953000, &fire, &which) && fire == 1741955400 && which == 1u,
	      "its alarm at the end rings at the PERIOD's end, not an hour on");
	CHECK(!fzn_alarm_next(body, body_len, 0, NULL, 1742486400, &fire, &which),
	      "and after the 20th none: the 25th is excepted");
	told = 0;
	CHECK(item(days_only, 0) && fzn_item_occurrences(body, body_len, 0, NULL, 1748736000, 1751328000, occurrence, NULL) == 3u
	              && starts[0] == 1748736000 && starts[1] == 1749340800 && starts[2] == 1749945600
	              && ends[2] == 1750032000 && days[2],
	      "with no rule, its start and each RDATE's day, whole days");
}

/* ---- one occurrence skipped, sec 1670 ---- */

/* A weekly meeting in Stockholm skipped on the 24th, then on the 31st
 * after summer time began: each written as 09:00 in its zone, the others
 * kept; a skip of no occurrence, or one skipped already, refused; an event
 * that does not repeat has nothing to skip; an all-day RDATE's day skipped
 * as a date. */
static void test_skip(void)
{
	static const char weekly[] =
	        "BEGIN:VEVENT\r\nSUMMARY:Planning\r\n"
	        "DTSTART;TZID=Europe/Stockholm:20250310T090000\r\nDTEND;TZID=Europe/Stockholm:20250310T100000\r\n"
	        "RRULE:FREQ=WEEKLY;BYDAY=MO;COUNT=10\r\nEND:VEVENT\r\n";
	static const char once[] = "BEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20250120\r\nEND:VEVENT\r\n";
	static const char fair[] = "BEGIN:VEVENT\r\nSUMMARY:Fair\r\nDTSTART;VALUE=DATE:20250601\r\n"
	                           "RDATE;VALUE=DATE:20250608,20250615\r\nEND:VEVENT\r\n";
	static uint8_t one[8192], two[8192], work[8192];
	static char ics[8192];
	size_t one_len = 0, two_len = 0, ics_len = 0;

	CHECK(item(weekly, 0)
	              && fzn_item_skip(body, body_len, NULL, 1742803200, work, sizeof(work), one, sizeof(one), &one_len)
	                         == 1,
	      "the 24th's meeting skipped");
	told = 0;
	CHECK(fzn_item_occurrences(one, one_len, 0, NULL, 1740787200, 1743465600, occurrence, NULL) == 3u
	              && starts[0] == 1741593600 && starts[1] == 1742198400 && starts[2] == 1743404400,
	      "March then holds the 10th, the 17th and the 31st");
	CHECK(fzn_event_to_ical((const uint8_t *)"Planning", 8u, NULL, 0u, one, one_len, ics, sizeof(ics), &ics_len)
	              && strstr(ics, "EXDATE;TZID=Europe/Stockholm:20250324T090000\r\n"),
	      "written out as 09:00 in Stockholm, as the start is");
	CHECK(fzn_item_skip(one, one_len, NULL, 1743404400, work, sizeof(work), two, sizeof(two), &two_len) == 1
	              && fzn_event_to_ical((const uint8_t *)"Planning", 8u, NULL, 0u, two, two_len, ics, sizeof(ics),
	                                   &ics_len)
	              && strstr(ics, "EXDATE;TZID=Europe/Stockholm:20250331T090000\r\n")
	              && strstr(ics, "EXDATE;TZID=Europe/Stockholm:20250324T090000\r\n"),
	      "the 31st, in summer time, is 09:00 too, and the 24th's skip kept");
	CHECK(fzn_item_skip(one, one_len, NULL, 1742803200, work, sizeof(work), two, sizeof(two), &two_len) == 0,
	      "the 24th skipped again: nothing starts then any more");
	CHECK(fzn_item_skip(one, one_len, NULL, 1742803200 + 60, work, sizeof(work), two, sizeof(two), &two_len) == 0,
	      "a minute after an occurrence's start is no occurrence");
	CHECK(item(once, 0)
	              && fzn_item_skip(body, body_len, NULL, 1737331200, work, sizeof(work), two, sizeof(two), &two_len)
	                         == -1,
	      "an event that does not repeat has nothing to skip");
	told = 0;
	CHECK(item(fair, 0)
	              && fzn_item_skip(body, body_len, NULL, 1749340800, work, sizeof(work), two, sizeof(two), &two_len)
	                         == 1
	              && fzn_item_occurrences(two, two_len, 0, NULL, 1748736000, 1751328000, occurrence, NULL) == 2u
	              && starts[0] == 1748736000 && starts[1] == 1749945600
	              && fzn_event_to_ical((const uint8_t *)"Fair", 4u, NULL, 0u, two, two_len, ics, sizeof(ics), &ics_len)
	              && strstr(ics, "EXDATE;VALUE=DATE:20250608\r\n"),
	      "an all-day RDATE's day skipped as a date");
}

/* ---- one occurrence made its own, sec 1684 ---- */

static void test_detach(void)
{
	static const char weekly[] =
	        "BEGIN:VEVENT\r\nUID:plan@example.org\r\nSUMMARY:Planning\r\n"
	        "DTSTART;TZID=Europe/Stockholm:20250310T090000\r\nDTEND;TZID=Europe/Stockholm:20250310T100000\r\n"
	        "RRULE:FREQ=WEEKLY;BYDAY=MO;COUNT=10\r\nEXDATE;TZID=Europe/Stockholm:20250317T090000\r\n"
	        "END:VEVENT\r\n";
	static const char nameless[] =
	        "BEGIN:VEVENT\r\nSUMMARY:Planning\r\nDTSTART:20250310T090000Z\r\n"
	        "RRULE:FREQ=WEEKLY;COUNT=3\r\nEND:VEVENT\r\n";
	static const char once[] = "BEGIN:VEVENT\r\nUID:o@example.org\r\nDTSTART;VALUE=DATE:20250120\r\nEND:VEVENT\r\n";
	static const char fair[] = "BEGIN:VEVENT\r\nUID:fair@example.org\r\nSUMMARY:Fair\r\n"
	                           "DTSTART;VALUE=DATE:20250601\r\nDTEND;VALUE=DATE:20250602\r\n"
	                           "RDATE;VALUE=DATE:20250608,20250615\r\nEND:VEVENT\r\n";
	static uint8_t one[8192], work[8192];
	static char ics[8192];
	size_t one_len = 0, ics_len = 0;
	int64_t moved_from = 0;

	CHECK(item(weekly, 0)
	              && fzn_item_detach(body, body_len, NULL, 1743404400, work, sizeof(work), one, sizeof(one), &one_len)
	                         == 1
	              && fzn_event_to_ical((const uint8_t *)"Planning", 8u, NULL, 0u, one, one_len, ics, sizeof(ics),
	                                   &ics_len),
	      "the 31st's meeting made its own");
	CHECK(strstr(ics, "DTSTART;TZID=Europe/Stockholm:20250331T090000\r\n")
	              && strstr(ics, "DTEND;TZID=Europe/Stockholm:20250331T100000\r\n"),
	      "at 09:00 to 10:00 in Stockholm, in summer time as the series is");
	CHECK(strstr(ics, "RECURRENCE-ID;TZID=Europe/Stockholm:20250331T090000\r\n")
	              && strstr(ics, "UID:plan@example.org\r\n") && strstr(ics, "SUMMARY:Planning\r\n"),
	      "standing in for the 31st by the series' UID, its summary kept");
	CHECK(!strstr(ics, "RRULE") && !strstr(ics, "EXDATE"), "and repeating no more");
	CHECK(fzn_item_recurrence_id(one, one_len, 0, NULL, &moved_from) && moved_from == 1743404400,
	      "its RECURRENCE-ID read back as the occurrence's instant");
	told = 0;
	CHECK(fzn_item_occurrences(one, one_len, 0, NULL, 1743379200, 1743465600, occurrence, NULL) == 1u
	              && starts[0] == 1743404400,
	      "and it occurs once, then");
	CHECK(fzn_item_detach(body, body_len, NULL, 1742198400, work, sizeof(work), one, sizeof(one), &one_len) == 0,
	      "the 17th, skipped already, is no occurrence to make its own");
	CHECK(fzn_item_detach(body, body_len, NULL, 1743404400 + 60, work, sizeof(work), one, sizeof(one), &one_len)
	              == 0,
	      "nor is a minute past one");
	CHECK(item(nameless, 0)
	              && fzn_item_detach(body, body_len, NULL, 1741597200, work, sizeof(work), one, sizeof(one),
	                                 &one_len)
	                         == -3,
	      "a series with no UID is named first");
	CHECK(item(once, 0)
	              && fzn_item_detach(body, body_len, NULL, 1737331200, work, sizeof(work), one, sizeof(one),
	                                 &one_len)
	                         == -1,
	      "an event that does not repeat has no occurrence to make its own");
	CHECK(item(fair, 0)
	              && fzn_item_detach(body, body_len, NULL, 1749340800, work, sizeof(work), one, sizeof(one), &one_len)
	                         == 1
	              && fzn_event_to_ical((const uint8_t *)"Fair", 4u, NULL, 0u, one, one_len, ics, sizeof(ics),
	                                   &ics_len)
	              && strstr(ics, "DTSTART;VALUE=DATE:20250608\r\n") && strstr(ics, "DTEND;VALUE=DATE:20250609\r\n")
	              && strstr(ics, "RECURRENCE-ID;VALUE=DATE:20250608\r\n") && !strstr(ics, "RDATE"),
	      "an all-day RDATE's day made its own as a date, a day long");
}

/* ---- a series split at one occurrence, sec 1685 ---- */

static void test_split(void)
{
	static const char weekly[] =
	        "BEGIN:VEVENT\r\nUID:plan@example.org\r\nSUMMARY:Planning\r\n"
	        "DTSTART;TZID=Europe/Stockholm:20250310T090000\r\nDTEND;TZID=Europe/Stockholm:20250310T100000\r\n"
	        "RRULE:FREQ=WEEKLY;BYDAY=MO;COUNT=10\r\nEXDATE;TZID=Europe/Stockholm:20250317T090000\r\n"
	        "END:VEVENT\r\n";
	static const char floating[] = "BEGIN:VEVENT\r\nSUMMARY:Drill\r\nDTSTART:20250310T090000\r\n"
	                               "RRULE:FREQ=DAILY;UNTIL=20250320T090000\r\nEND:VEVENT\r\n";
	static const char fair[] = "BEGIN:VEVENT\r\nUID:fair@example.org\r\nSUMMARY:Fair\r\n"
	                           "DTSTART;VALUE=DATE:20250601\r\nDTEND;VALUE=DATE:20250602\r\n"
	                           "RDATE;VALUE=DATE:20250608,20250615\r\nEND:VEVENT\r\n";
	static uint8_t head[8192], tail[8192], work[8192];
	static char ics[8192];
	size_t head_len = 0, tail_len = 0, ics_len = 0;

	CHECK(item(weekly, 0)
	              && fzn_item_split(body, body_len, NULL, 1743404400, work, sizeof(work), head, sizeof(head), &head_len,
	                                tail, sizeof(tail), &tail_len)
	                         == 1,
	      "the planning split at the 31st");
	CHECK(fzn_event_to_ical((const uint8_t *)"Planning", 8u, NULL, 0u, head, head_len, ics, sizeof(ics), &ics_len)
	              && strstr(ics, "RRULE:FREQ=WEEKLY;BYDAY=MO;COUNT=3\r\n")
	              && strstr(ics, "EXDATE;TZID=Europe/Stockholm:20250317T090000\r\n")
	              && strstr(ics, "DTSTART;TZID=Europe/Stockholm:20250310T090000\r\n")
	              && strstr(ics, "UID:plan@example.org\r\n"),
	      "the head counts the three it keeps, the skipped one among them as COUNT counts it, its skip kept");
	told = 0;
	CHECK(fzn_item_occurrences(head, head_len, 0, NULL, 1740787200, 1746057600, occurrence, NULL) == 2u
	              && starts[0] == 1741593600 && starts[1] == 1742803200,
	      "and holds the 10th and the 24th only");
	CHECK(fzn_event_to_ical((const uint8_t *)"Planning", 8u, NULL, 0u, tail, tail_len, ics, sizeof(ics), &ics_len)
	              && strstr(ics, "DTSTART;TZID=Europe/Stockholm:20250331T090000\r\n")
	              && strstr(ics, "DTEND;TZID=Europe/Stockholm:20250331T100000\r\n")
	              && strstr(ics, "RRULE:FREQ=WEEKLY;BYDAY=MO;COUNT=7\r\n") && !strstr(ics, "EXDATE")
	              && strstr(ics, "UID:plan@example.org-R20250331T090000\r\n"),
	      "the tail starts the 31st, counts the seven left, and has a UID of its own");
	told = 0;
	CHECK(fzn_item_occurrences(tail, tail_len, 0, NULL, 1740787200, 1746057600, occurrence, NULL) == 5u
	              && starts[0] == 1743404400 && starts[4] == 1745823600,
	      "and holds the 31st to the 28th of April");
	CHECK(fzn_item_split(body, body_len, NULL, 1741593600, work, sizeof(work), head, sizeof(head), &head_len, tail,
	                     sizeof(tail), &tail_len)
	              == -4,
	      "split at the first is every one");
	/* WITH NO COUNT the head ends by an UNTIL a second before, in UTC as
	 * RFC 5545 has it for a zoned start. */
	CHECK(item("BEGIN:VEVENT\r\nUID:open@example.org\r\nDTSTART;TZID=Europe/Stockholm:20250310T090000\r\n"
	           "RRULE:FREQ=WEEKLY\r\nEND:VEVENT\r\n",
	           0)
	              && fzn_item_split(body, body_len, NULL, 1743404400, work, sizeof(work), head, sizeof(head),
	                                &head_len, tail, sizeof(tail), &tail_len)
	                         == 1
	              && fzn_event_to_ical((const uint8_t *)"Open", 4u, NULL, 0u, head, head_len, ics, sizeof(ics),
	                                   &ics_len)
	              && strstr(ics, "RRULE:FREQ=WEEKLY;UNTIL=20250331T065959Z\r\n"),
	      "an open series ends a second before, in UTC");
	told = 0;
	CHECK(fzn_item_occurrences(head, head_len, 0, NULL, 1740787200, 1746057600, occurrence, NULL) == 3u
	              && starts[2] == 1742803200,
	      "and its last is the 24th, though the UNTIL is a UTC instant and the start Stockholm's (sec 1688)");
	CHECK(item(weekly, 0), "fixture: the planning again");
	CHECK(fzn_item_split(body, body_len, NULL, 1742198400, work, sizeof(work), head, sizeof(head), &head_len, tail,
	                     sizeof(tail), &tail_len)
	              == 0,
	      "a skipped week is no occurrence to split at");
	CHECK(item(floating, 0)
	              && fzn_item_split(body, body_len, NULL, 1742029200, work, sizeof(work), head, sizeof(head),
	                                &head_len, tail, sizeof(tail), &tail_len)
	                         == 1
	              && fzn_event_to_ical((const uint8_t *)"Drill", 5u, NULL, 0u, head, head_len, ics, sizeof(ics),
	                                   &ics_len)
	              && strstr(ics, "RRULE:FREQ=DAILY;UNTIL=20250315T085959\r\n"),
	      "a floating series ends floating");
	CHECK(fzn_event_to_ical((const uint8_t *)"Drill", 5u, NULL, 0u, tail, tail_len, ics, sizeof(ics), &ics_len)
	              && strstr(ics, "RRULE:FREQ=DAILY;UNTIL=20250320T090000\r\n") && strstr(ics, "DTSTART:20250315T090000\r\n")
	              && !strstr(ics, "UID"),
	      "and its tail keeps the series' own end, and no UID where it had none");
	CHECK(item(fair, 0)
	              && fzn_item_split(body, body_len, NULL, 1749340800, work, sizeof(work), head, sizeof(head),
	                                &head_len, tail, sizeof(tail), &tail_len)
	                         == 1
	              && fzn_event_to_ical((const uint8_t *)"Fair", 4u, NULL, 0u, head, head_len, ics, sizeof(ics),
	                                   &ics_len)
	              && !strstr(ics, "RDATE") && strstr(ics, "DTSTART;VALUE=DATE:20250601\r\n"),
	      "an all-day fair split at its second day keeps its first alone");
	CHECK(fzn_event_to_ical((const uint8_t *)"Fair", 4u, NULL, 0u, tail, tail_len, ics, sizeof(ics), &ics_len)
	              && strstr(ics, "DTSTART;VALUE=DATE:20250608\r\n") && strstr(ics, "DTEND;VALUE=DATE:20250609\r\n")
	              && strstr(ics, "RDATE;VALUE=DATE:20250615\r\n") && strstr(ics, "UID:fair@example.org-R20250608\r\n"),
	      "and its tail the rest");
}

/* ---- an occurrence named in its RDATE's own zone, sec 1686 ---- */

/* A Stockholm weekly planning with one extra date given in New York and
 * one in UTC: each skipped, made its own or split at in the zone and form
 * it was given in. 20 March, 09:00 in New York (summer time from the 9th)
 * is 13:00 UTC; 09:00 in Stockholm (winter time) would be 08:00. */
static void test_other_zone(void)
{
	static const char planning[] =
	        "BEGIN:VEVENT\r\nUID:plan@example.org\r\nSUMMARY:Planning\r\n"
	        "DTSTART;TZID=Europe/Stockholm:20250310T090000\r\nDTEND;TZID=Europe/Stockholm:20250310T100000\r\n"
	        "RRULE:FREQ=WEEKLY;COUNT=2\r\nRDATE;TZID=America/New_York:20250320T090000\r\n"
	        "RDATE:20250322T120000Z\r\nEND:VEVENT\r\n";
	static uint8_t one[8192], two[8192], work[8192];
	static char ics[8192];
	size_t one_len = 0, two_len = 0, ics_len = 0;
	int64_t moved_from = 0;

	/* AN UNTIL IN UTC IS AN INSTANT, sec 1688: the last start written as
	 * 08:00Z is the 24th's 09:00 in Stockholm, and is kept; New York's
	 * 09:00 on the 20th of March is 13:00Z, so an UNTIL at 12:00Z ends
	 * before it. */
	told = 0;
	CHECK(item("BEGIN:VEVENT\r\nDTSTART;TZID=Europe/Stockholm:20250310T090000\r\n"
	           "RRULE:FREQ=WEEKLY;UNTIL=20250324T080000Z\r\nEND:VEVENT\r\n",
	           0)
	              && fzn_item_occurrences(body, body_len, 0, NULL, 1741392000, 1743465600, occurrence, NULL) == 3u
	              && starts[2] == 1742803200,
	      "a Stockholm series' last start, its UNTIL in UTC, is kept");
	told = 0;
	CHECK(item("BEGIN:VEVENT\r\nDTSTART;TZID=America/New_York:20250306T090000\r\n"
	           "RRULE:FREQ=WEEKLY;UNTIL=20250320T120000Z\r\nEND:VEVENT\r\n",
	           0)
	              && fzn_item_occurrences(body, body_len, 0, NULL, 1741219200, 1743465600, occurrence, NULL) == 2u,
	      "and a New York one's ends before 09:00 on the 20th, which is 13:00 in UTC");
	/* AN EXDATE NAMES AN INSTANT, sec 1688: a daily 03:30 UTC series with
	 * an extra date at 03:30 in Stockholm (01:30 UTC) on the 2nd of June
	 * -- skipping the series' 2nd leaves Stockholm's. */
	CHECK(item("BEGIN:VEVENT\r\nUID:early@example.org\r\nDTSTART:20250530T033000Z\r\n"
	           "RRULE:FREQ=DAILY;COUNT=9\r\nRDATE;TZID=Europe/Stockholm:20250602T033000\r\nEND:VEVENT\r\n",
	           0)
	              && fzn_item_skip(body, body_len, NULL, 1748835000, work, sizeof(work), one, sizeof(one), &one_len)
	                         == 1,
	      "fixture: the series' 2nd of June skipped");
	told = 0;
	CHECK(fzn_item_occurrences(one, one_len, 0, NULL, 1748822400, 1748908800, occurrence, NULL) == 1u
	              && starts[0] == 1748827800,
	      "and Stockholm's 03:30 that day, at the same wall clock, is left");
	/* A SPLIT AT AN RDATE KEEPS THE RULE's PHASE, sec 1688: a fortnightly
	 * Tuesday with an extra Saturday, split there, goes on on Tuesdays. */
	CHECK(item("BEGIN:VEVENT\r\nUID:fort@example.org\r\nDTSTART:20250304T090000Z\r\n"
	           "RRULE:FREQ=WEEKLY;INTERVAL=2;COUNT=4\r\nRDATE:20250322T090000Z\r\nEND:VEVENT\r\n",
	           0)
	              && fzn_item_split(body, body_len, NULL, 1742634000, work, sizeof(work), one, sizeof(one), &one_len,
	                                two, sizeof(two), &two_len)
	                         == 1
	              && fzn_event_to_ical((const uint8_t *)"Fort", 4u, NULL, 0u, two, two_len, ics, sizeof(ics),
	                                   &ics_len)
	              && strstr(ics, "DTSTART:20250401T090000Z\r\n") && strstr(ics, "RDATE:20250322T090000Z\r\n")
	              && strstr(ics, "COUNT=2"),
	      "split at the Saturday, the new series starts on the next Tuesday, the Saturday an RDATE");
	told = 0;
	CHECK(fzn_item_occurrences(two, two_len, 0, NULL, 1740787200, 1746057600, occurrence, NULL) == 3u
	              && starts[0] == 1742634000 && starts[1] == 1743498000 && starts[2] == 1744707600,
	      "and holds the Saturday and the two Tuesdays left");
	/* A SPLIT AFTER THE COUNT RAN OUT leaves the old rule as it was. */
	CHECK(item("BEGIN:VEVENT\r\nUID:short@example.org\r\nDTSTART:20250304T090000Z\r\n"
	           "RRULE:FREQ=WEEKLY;COUNT=2\r\nRDATE:20250401T090000Z\r\nEND:VEVENT\r\n",
	           0)
	              && fzn_item_split(body, body_len, NULL, 1743498000, work, sizeof(work), one, sizeof(one), &one_len,
	                                two, sizeof(two), &two_len)
	                         == 1,
	      "fixture: split at an RDATE after the rule's two");
	told = 0;
	CHECK(fzn_item_occurrences(one, one_len, 0, NULL, 1740787200, 1746057600, occurrence, NULL) == 2u,
	      "the old series keeps its two, no third");
	told = 0;
	CHECK(item(planning, 0) && fzn_item_occurrences(body, body_len, 0, NULL, 1741392000, 1743465600, occurrence, NULL) == 4u
	              && starts[2] == 1742475600 && starts[3] == 1742644800,
	      "fixture: New York's 09:00 is 13:00 UTC, and the UTC date noon");
	CHECK(fzn_item_skip(body, body_len, NULL, 1742475600, work, sizeof(work), one, sizeof(one), &one_len) == 1
	              && fzn_event_to_ical((const uint8_t *)"Planning", 8u, NULL, 0u, one, one_len, ics, sizeof(ics),
	                                   &ics_len)
	              && strstr(ics, "EXDATE;TZID=America/New_York:20250320T090000\r\n"),
	      "New York's date skipped in New York's zone, not Stockholm's");
	CHECK(fzn_item_skip(body, body_len, NULL, 1742644800, work, sizeof(work), two, sizeof(two), &two_len) == 1
	              && fzn_event_to_ical((const uint8_t *)"Planning", 8u, NULL, 0u, two, two_len, ics, sizeof(ics),
	                                   &ics_len)
	              && strstr(ics, "EXDATE:20250322T120000Z\r\n"),
	      "the UTC date skipped in UTC");
	told = 0;
	CHECK(fzn_item_occurrences(one, one_len, 0, NULL, 1741392000, 1743465600, occurrence, NULL) == 3u
	              && starts[2] == 1742644800,
	      "and New York's is gone");
	CHECK(fzn_item_detach(body, body_len, NULL, 1742475600, work, sizeof(work), one, sizeof(one), &one_len) == 1
	              && fzn_event_to_ical((const uint8_t *)"Planning", 8u, NULL, 0u, one, one_len, ics, sizeof(ics),
	                                   &ics_len)
	              && strstr(ics, "DTSTART;TZID=America/New_York:20250320T090000\r\n")
	              && strstr(ics, "DTEND;TZID=America/New_York:20250320T100000\r\n")
	              && strstr(ics, "RECURRENCE-ID;TZID=America/New_York:20250320T090000\r\n"),
	      "New York's date made its own in New York's zone, an hour long");
	CHECK(fzn_item_recurrence_id(one, one_len, 0, NULL, &moved_from) && moved_from == 1742475600,
	      "naming 13:00 UTC");
	CHECK(fzn_item_split(body, body_len, NULL, 1742475600, work, sizeof(work), one, sizeof(one), &one_len, two,
	                     sizeof(two), &two_len)
	                      == 1
	              && fzn_event_to_ical((const uint8_t *)"Planning", 8u, NULL, 0u, two, two_len, ics, sizeof(ics),
	                                   &ics_len)
	              && strstr(ics, "DTSTART;TZID=America/New_York:20250320T090000\r\n"),
	      "and split at in New York's zone");
}

/* ---- a globally unique TZID, sec 1667 ---- */

/* A vendor's `/`-prefixed TZID read as the IANA zone it ends in; one that
 * ends in none read in the floating zone, here UTC. */
static void test_prefixed_zone(void)
{
	static const char *const zones[] = {
		"/freeassociation.sourceforge.net/Europe/Stockholm",
		"/freeassociation.sourceforge.net/Tzfile/Europe/Stockholm",
		"/mozilla.org/20070129_1/Europe/Stockholm",
		"\"/freeassociation.sourceforge.net/Europe/Stockholm\"",
	};
	char ics[512];
	size_t i;

	for (i = 0; i < sizeof(zones) / sizeof(zones[0]); i++) {
		snprintf(ics, sizeof(ics),
		         "BEGIN:VEVENT\r\nSUMMARY:Planning\r\nDTSTART;TZID=%s:20250310T090000\r\nEND:VEVENT\r\n", zones[i]);
		told = 0;
		CHECK(item(ics, 0) && fzn_item_occurrences(body, body_len, 0, NULL, 1741392000, 1741651200, occurrence, NULL) == 1u
		              && starts[0] == 1741593600,
		      "a vendor's prefixed TZID read as Stockholm: 09:00 is 08:00 UTC");
	}
	told = 0;
	CHECK(item("BEGIN:VEVENT\r\nSUMMARY:Planning\r\nDTSTART;TZID=/example.org/Nowhere/At/All:20250310T090000\r\n"
	           "END:VEVENT\r\n",
	           0)
	              && fzn_item_occurrences(body, body_len, 0, NULL, 1741392000, 1741651200, occurrence, NULL) == 1u
	              && starts[0] == 1741597200,
	      "one ending in no zone read in the floating zone");
	told = 0;
	CHECK(item("BEGIN:VEVENT\r\nSUMMARY:Planning\r\nDTSTART;TZID=Nowhere/Europe/Stockholm:20250310T090000\r\n"
	           "END:VEVENT\r\n",
	           0)
	              && fzn_item_occurrences(body, body_len, 0, NULL, 1741392000, 1741651200, occurrence, NULL) == 1u
	              && starts[0] == 1741597200,
	      "and one without the prefix is not cut: its name is the zone's or none");
}

/* ---- an alarm dismissed or put off, sec 1665 ---- */

/* A daily lunch with an alarm fifteen minutes before and one at its end:
 * put off ten minutes as the first rings, the snooze rings and the end's
 * alarm still does; dismissed, the snooze is gone; the next day rings. */
/* A ZONE IS READ ONCE A WALK, sec 2222, where it was read for each occurrence: a daily event of ten
 * years opened its zone's file four thousand times at each note written. An item of more zones than
 * a walk keeps has each time in its own, as `pim/tz.h` says it. */
static void test_a_zone_read_once(void)
{
	static const char *const zones[] = { "Europe/Stockholm",
		                             "America/New_York",
		                             "Asia/Kolkata",
		                             "Australia/Sydney",
		                             "/example.org/1/Europe/Stockholm",
		                             "/example.org/2/Australia/Sydney",
		                             "Nowhere/None" };
	const size_t count = sizeof(zones) / sizeof(zones[0]);
	char ics[2048];
	size_t at, i, k, round;
	int64_t fire = 0;
	size_t which = 9;
	fzn_tz_t home;

	CHECK(item("BEGIN:VEVENT\r\nDTSTART;TZID=Europe/Stockholm:20160104T090000\r\n"
	           "DTEND;TZID=Europe/Stockholm:20160104T091500\r\nRRULE:FREQ=DAILY\r\n"
	           "EXDATE;TZID=Europe/Stockholm:20261214T090000\r\n"
	           "BEGIN:VALARM\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\nEND:VEVENT\r\n",
	           0),
	      "fixture: a daily event of ten years");
	opened = 0;
	CHECK(fzn_alarm_next(body, body_len, 0, NULL, 1797235200, &fire, &which) && fire == 1797320700 && opened == 1u,
	      "its next alarm, the 14th passed over, and its zone's file opened once");
	opened = 0;
	told = 0;
	CHECK(fzn_item_occurrences(body, body_len, 0, NULL, 1797235200, 1797494400, occurrence, NULL) == 2u && opened == 1u,
	      "and once for its days on the agenda");
	CHECK(fzn_tz_load("America/New_York", &home) == FZN_TZ_OK, "fixture: a floating zone");
	at = (size_t)snprintf(ics, sizeof(ics), "BEGIN:VEVENT\r\nDTSTART;TZID=Asia/Kolkata:20250101T000000\r\n");
	for (round = 0; round < 2u; round++)
		for (i = 0; i < count; i++)
			at += (size_t)snprintf(ics + at, sizeof(ics) - at, "RDATE;TZID=%s:2025%02u%02uT1%u3000\r\n", zones[i],
			                       (unsigned)(round * 6u + 1u), (unsigned)(i + 2u), (unsigned)i);
	(void)snprintf(ics + at, sizeof(ics) - at, "END:VEVENT\r\n");
	told = 0;
	CHECK(item(ics, 0)
	              && fzn_item_occurrences(body, body_len, 0, &home, 1735600000, 1767200000, occurrence, NULL)
	                         == 1u + 2u * count,
	      "an event's extra dates in seven zones, each summer and winter");
	for (k = 1u, round = 0; round < 2u; round++)
		for (i = 0; i < count && k < told; i++, k++) {
			const char *name = i == 4u ? zones[0] : i == 5u ? zones[3] : i == 6u ? "America/New_York" : zones[i];
			/* 2025-01-01, and 2025-07-01, at 10:30 and an hour later each. */
			const int64_t wall = (round ? 1751328000 : 1735689600) + (int64_t)(i + 1u) * 86400
			                     + (int64_t)(10u + i) * 3600 + 1800;
			fzn_tz_t zone;
			char what[96];

			(void)snprintf(what, sizeof(what), "its date in %s, %s", zones[i], round ? "July" : "January");
			CHECK(fzn_tz_load(name, &zone) == FZN_TZ_OK, "fixture: the zone");
			CHECK(starts[k] == fzn_tz_to_utc(&zone, wall), what);
			fzn_tz_free(&zone);
		}
	fzn_tz_free(&home);
}

static void test_put_off(void)
{
	static const char lunch[] =
	        "BEGIN:VEVENT\r\nUID:lunch@x\r\nSUMMARY:Lunch\r\nDTSTART:20300101T120000Z\r\nDTEND:20300101T130000Z\r\n"
	        "RRULE:FREQ=DAILY;COUNT=2\r\n"
	        "BEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:Lunch\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n"
	        "BEGIN:VALARM\r\nACTION:DISPLAY\r\nUID:at-end@x\r\nTRIGGER;RELATED=END:PT0S\r\nEND:VALARM\r\n"
	        "END:VEVENT\r\n";
	static const char none[] = "BEGIN:VEVENT\r\nSUMMARY:Quiet\r\nDTSTART:20300101T120000Z\r\nEND:VEVENT\r\n";
	static uint8_t put[8192], again[8192], work[8192];
	static char ics[8192];
	const int64_t rang = 1893498300, now = rang + 10, until = now + 600;
	size_t put_len = 0, again_len = 0, ics_len = 0, which = 9;
	int64_t fire = 0;

	CHECK(item(lunch, 0) && fzn_alarm_next(body, body_len, 0, NULL, rang - 1, &fire, &which) && fire == rang,
	      "the lunch's first alarm rings at 11:45");
	CHECK(fzn_alarm_put_off(body, body_len, 0, now, until, "stem", work, sizeof(work), put, sizeof(put),
	                        &put_len)
	                      == 1
	              && fzn_alarm_next(put, put_len, 0, NULL, now, &fire, &which) && fire == until && which == 2u,
	      "put off ten minutes, a third alarm rings at 11:55:10");
	CHECK(fzn_event_to_ical((const uint8_t *)"Lunch", 5u, NULL, 0u, put, put_len, ics, sizeof(ics), &ics_len)
	              && strstr(ics, "ACKNOWLEDGED:20300101T114510Z\r\n") && strstr(ics, "UID:stem-1\r\n")
	              && strstr(ics, "RELATED-TO;RELTYPE=SNOOZE:stem-1\r\n")
	              && strstr(ics, "RELATED-TO;RELTYPE=SNOOZE:at-end@x\r\n")
	              && strstr(ics, "TRIGGER;VALUE=DATE-TIME:20300101T115510Z\r\n") && !strstr(ics, "UID:stem-2"),
	      "written out: each alarm acknowledged, the first given a UID, the snooze related to both");
	CHECK(fzn_alarm_next(put, put_len, 0, NULL, 0, &fire, &which) && fire == until,
	      "an acknowledged alarm does not ring again, even asked from before it");
	CHECK(fzn_alarm_next(put, put_len, 0, NULL, until, &fire, &which) && fire == 1893502800 && which == 1u,
	      "after the snooze, the end's alarm at 13:00");
	CHECK(fzn_alarm_put_off(put, put_len, 0, until + 5, 0, "stem", work, sizeof(work), again, sizeof(again),
	                        &again_len)
	                      == 1
	              && fzn_event_to_ical((const uint8_t *)"Lunch", 5u, NULL, 0u, again, again_len, ics, sizeof(ics),
	                                   &ics_len)
	              && !strstr(ics, "SNOOZE") && !strstr(ics, "UID:stem-2") && strstr(ics, "UID:stem-1\r\n")
	              && strstr(ics, "ACKNOWLEDGED:20300101T115515Z\r\n") && !strstr(ics, "T114510Z"),
	      "dismissed once the snooze rang: the snooze gone, the stamp moved on, the UID kept");
	CHECK(fzn_alarm_next(again, again_len, 0, NULL, 1893502800, &fire, &which) && fire == 1893584700 && which == 0u,
	      "the next day's alarm rings");
	CHECK(fzn_alarm_put_off(body, body_len, 0, now, now, "stem", work, sizeof(work), put, sizeof(put),
	                        &put_len)
	              == 0,
	      "put off to now refused");
	CHECK(item(none, 0)
	              && fzn_alarm_put_off(body, body_len, 0, now, until, "stem", work, sizeof(work), put,
	                                   sizeof(put), &put_len)
	                         == -1
	              && fzn_alarm_put_off(body, body_len, 0, now, 0, "stem", work, sizeof(work), put, sizeof(put),
	                                   &put_len)
	                         == -1,
	      "an event with no alarm has none to put off or dismiss");
}

/* ---- a repeating task done, sec 1647 ---- */

static uint8_t moved[8192], scratch[8192];
static size_t moved_len;

/* The value of the `index`-th field of `kind` in `moved`, as a string; ""
 * for none. Its type (a TZID) into `type` where asked. */
static const char *moved_field(int kind, char *type)
{
	static char value[256];
	fzn_item_field_t f;
	size_t i;

	value[0] = '\0';
	if (type)
		type[0] = '\0';
	for (i = 0; fzn_item_field(moved, moved_len, i, &f); i++)
		if (f.kind == kind && f.value_len < sizeof(value)) {
			memcpy(value, f.value, f.value_len);
			value[f.value_len] = '\0';
			if (type && f.type_len < 64u) {
				memcpy(type, f.type, f.type_len);
				type[f.type_len] = '\0';
			}
			break;
		}
	return value;
}

static void test_task_advance(void)
{
	static const char weekly[] = "BEGIN:VTODO\r\nSUMMARY:Bins\r\nDUE;VALUE=DATE:20300105\r\n"
	                             "RRULE:FREQ=WEEKLY;COUNT=3\r\nSTATUS:NEEDS-ACTION\r\nEND:VTODO\r\n";
	static const char timed[] = "BEGIN:VTODO\r\nSUMMARY:Standup notes\r\n"
	                            "DTSTART;TZID=Europe/Stockholm:20300131T090000\r\n"
	                            "DUE;TZID=Europe/Stockholm:20300131T170000\r\n"
	                            "RRULE:FREQ=MONTHLY;BYMONTHDAY=31\r\nEND:VTODO\r\n";
	static const char last[] = "BEGIN:VTODO\r\nSUMMARY:Once more\r\nDUE;VALUE=DATE:20300105\r\n"
	                           "RRULE:FREQ=DAILY;COUNT=1\r\nEND:VTODO\r\n";
	static const char hourly[] = "BEGIN:VTODO\r\nSUMMARY:Ping\r\nDUE:20300105T100000Z\r\n"
	                             "RRULE:FREQ=HOURLY\r\nEND:VTODO\r\n";
	static const char once[] = "BEGIN:VTODO\r\nSUMMARY:Taxes\r\nDUE;VALUE=DATE:20300105\r\nEND:VTODO\r\n";
	char type[64];

	CHECK(item(weekly, 1)
	              && fzn_task_advance(body, body_len, scratch, sizeof(scratch), moved, sizeof(moved), &moved_len) == 1
	              && !strcmp(moved_field(FZN_TASK_DUE, NULL), "20300112")
	              && !strcmp(moved_field(FZN_TASK_RULE, NULL), "FREQ=WEEKLY;COUNT=2")
	              && !strcmp(moved_field(FZN_TASK_STATUS, NULL), "NEEDS-ACTION")
	              && !fzn_task_done(moved, moved_len),
	      "a weekly task done moves a week by its due day, one fewer to go, still open");
	CHECK(item(timed, 1)
	              && fzn_task_advance(body, body_len, scratch, sizeof(scratch), moved, sizeof(moved), &moved_len) == 1
	              && !strcmp(moved_field(FZN_TASK_START, type), "20300331T090000")
	              && !strcmp(type, "Europe/Stockholm")
	              && !strcmp(moved_field(FZN_TASK_DUE, NULL), "20300331T170000")
	              && !strcmp(moved_field(FZN_TASK_RULE, NULL), "FREQ=MONTHLY;BYMONTHDAY=31"),
	      "the 31st skips a month that has none, from its start, its time and zone kept and its due moved with it");
	CHECK(item(last, 1)
	              && fzn_task_advance(body, body_len, scratch, sizeof(scratch), moved, sizeof(moved), &moved_len) == 0,
	      "the last of its COUNT has nothing to move to");
	CHECK(item(hourly, 1)
	              && fzn_task_advance(body, body_len, scratch, sizeof(scratch), moved, sizeof(moved), &moved_len) == 0,
	      "a rule not read here moves nothing");
	CHECK(item(once, 1)
	              && fzn_task_advance(body, body_len, scratch, sizeof(scratch), moved, sizeof(moved), &moved_len) == 0,
	      "nor does a task that does not repeat");
	CHECK(item(weekly, 1)
	              && fzn_task_advance(body, body_len, scratch, sizeof(scratch), moved, 8u, &moved_len) == -1,
	      "no room said, not a task done");
}

/* ---- birthdays, sec 1648 ---- */

/* An entry named `name` born `bday` (none where NULL) into `body`. */
static int person(const char *name, const char *bday)
{
	static uint8_t built[1024];
	fzn_item_builder_t b;

	fzn_item_begin(&b, built, sizeof(built));
	fzn_item_add(&b, FZN_PERSON_NAME, 0u, NULL, 0u, (const uint8_t *)name, strlen(name));
	if (bday)
		fzn_item_add(&b, FZN_PERSON_BIRTHDAY, 0u, NULL, 0u, (const uint8_t *)bday, strlen(bday));
	return fzn_item_finish(&b, body, sizeof(body), &body_len);
}

static void test_birthdays(void)
{
	told = 0;
	CHECK(person("Anna", "19850412")
	              && fzn_person_birthdays(body, body_len, NULL, 1893456000, 1924992000, occurrence, NULL) == 1
	              && starts[0] == 1902182400 && ends[0] == 1902182400 + 86400 && days[0],
	      "a birthday is a whole day in the year asked");
	told = 0;
	CHECK(person("Anna", "1985-04-12")
	              && fzn_person_birthdays(body, body_len, NULL, 1902225600, 1902225601, occurrence, NULL) == 1,
	      "written with dashes, and overlapping a window inside it");
	told = 0;
	CHECK(person("Leap", "--0229")
	              && fzn_person_birthdays(body, body_len, NULL, 1861920000, 1988150400, occurrence, NULL) == 4
	              && starts[0] == 1866931200 && starts[3] == 1961625600,
	      "with no year, every year; the 29th of February on the 28th in a year without one");
	told = 0;
	CHECK(person("Young", "2031-06-01")
	              && fzn_person_birthdays(body, body_len, NULL, 1893456000, 1956528000, occurrence, NULL) == 1
	              && starts[0] == 1938038400,
	      "none before the year of birth");
	CHECK(person("Odd", "sometime in May")
	              && fzn_person_birthdays(body, body_len, NULL, 1893456000, 1924992000, occurrence, NULL) == 0,
	      "a birthday that does not read is on no day");
	CHECK(person("None", NULL)
	              && fzn_person_birthdays(body, body_len, NULL, 1893456000, 1924992000, occurrence, NULL) == 0,
	      "nor is an entry with none");
}

int main(void)
{
	test_durations();
	test_event();
	test_moved();
	test_cancelled();
	test_absolute_and_task();
	test_occurrences();
	test_rdates();
	test_skip();
	test_detach();
	test_split();
	test_other_zone();
	test_a_zone_read_once();
	test_put_off();
	test_prefixed_zone();
	test_task_advance();
	test_birthdays();
	if (failures) {
		fprintf(stderr, "alarm_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("alarm_test: all %d checks passed\n", checks);
	return 0;
}
