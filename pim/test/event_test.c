/*
 * event_test -- a calendar event, project.md sec 1626: an iCalendar file read
 * event by event -- a zoned weekly meeting with its organiser, an attendee,
 * an exception, an alarm and a property this build does not map; an
 * all-day event; one with no start refused; a VTIMEZONE and a VTODO passed
 * over -- then each event written out and read back the same byte for
 * byte; the start, rule and zone a stored event keeps walked by sec 1619's
 * recurrence and placed by sec 1620's zones, across a change to summer
 * time; and the file cut at every length and mangled, in buffers of
 * exactly its length for `sancheck`. Run from the tree's root.
 */
#define _POSIX_C_SOURCE 200809L

#include "../event.h"
#include "../task.h"
#include "../item_lines.h"
#include "../recur.h"
#include "../tz.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                               \
	do {                                                                            \
		checks++;                                                               \
		if (!(cond)) {                                                          \
			failures++;                                                     \
			fprintf(stderr, "  FAIL event_test.c:%d: %s\n", __LINE__, what); \
		}                                                                       \
	} while (0)

static int is(const uint8_t *b, size_t n, const char *want)
{
	return n == strlen(want) && (n == 0 || memcmp(b, want, n) == 0);
}

static struct taken {
	uint8_t summary[256], labels[512], body[8192];
	size_t summary_len, labels_len, body_len;
} got[8];
static size_t n_got, n_refused;

static size_t last_left_out;

static int take(void *ctx, const uint8_t *s, size_t sn, const uint8_t *l, size_t ln, const uint8_t *b, size_t bn,
                size_t left_out)
{
	struct taken *t = &got[n_got % 8u];

	(void)ctx;
	last_left_out = left_out;
	n_got++;
	if (sn > sizeof(t->summary) || ln > sizeof(t->labels) || bn > sizeof(t->body))
		return 0;
	memcpy(t->summary, s, sn);
	memcpy(t->labels, l, ln);
	memcpy(t->body, b, bn);
	t->summary_len = sn;
	t->labels_len = ln;
	t->body_len = bn;
	return 0;
}

static void refused(void *ctx, fzn_event_refusal_t why, const uint8_t *s, size_t sn)
{
	(void)ctx;
	(void)why;
	(void)s;
	(void)sn;
	n_refused++;
}

static const char ICS[] =
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Example//Calendar//EN\r\n"
        "BEGIN:VTIMEZONE\r\nTZID:Europe/Stockholm\r\nBEGIN:STANDARD\r\nDTSTART:19701025T030000\r\n"
        "TZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n"
        "BEGIN:VEVENT\r\n"
        "UID:abc@example.org\r\n"
        "DTSTAMP:20250101T120000Z\r\n"
        "DTSTART;TZID=Europe/Stockholm:20250310T090000\r\n"
        "DTEND;TZID=Europe/Stockholm:20250310T100000\r\n"
        "RRULE:FREQ=WEEKLY;BYDAY=MO;COUNT=10\r\n"
        "SUMMARY:Weekly planning\\, team\r\n"
        "LOCATION:Room 4\r\n"
        "DESCRIPTION:Agenda:\\n1. news\r\n"
        "CATEGORIES:work,meetings\r\n"
        "ORGANIZER;CN=Anna:mailto:anna@example.org\r\n"
        "ATTENDEE;ROLE=REQ-PARTICIPANT;CN=Erik:mailto:erik@example.org\r\n"
        "EXDATE;TZID=Europe/Stockholm:20250317T090000\r\n"
        "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nDESCRIPTION:Soon\r\nEND:VALARM\r\n"
        "X-WR-COLOR;X-A=1:red\r\n"
        "END:VEVENT\r\n"
        "BEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20251224\r\nRDATE;VALUE=DATE:20261224,20271224\r\n"
        "SUMMARY:Christmas Eve\r\nEND:VEVENT\r\n"
        "BEGIN:VEVENT\r\nSUMMARY:No start\r\nEND:VEVENT\r\n"
        "BEGIN:VTODO\r\nSUMMARY:A task\r\nDTSTART:20250101T000000Z\r\nDUE;VALUE=DATE:20250120\r\nEND:VTODO\r\n"
        "END:VCALENDAR\r\n";

static int field(const struct taken *t, int kind, fzn_item_field_t *out)
{
	size_t i;

	for (i = 0; fzn_item_field(t->body, t->body_len, i, out); i++)
		if (out->kind == kind)
			return 1;
	return 0;
}

static void test_read(void)
{
	fzn_item_field_t f;

	n_got = n_refused = 0;
	CHECK(fzn_event_from_ical((const uint8_t *)ICS, sizeof(ICS) - 1u, take, NULL, refused, NULL) && n_got == 2u
	              && n_refused == 1u,
	      "two events taken, the one with no start refused, the VTIMEZONE and VTODO passed over");
	CHECK(is(got[0].summary, got[0].summary_len, "Weekly planning, team") && got[0].labels_len == 13u
	              && memcmp(got[0].labels, "work\0meetings", 13u) == 0,
	      "SUMMARY the title, CATEGORIES the labels");
	CHECK(field(&got[0], FZN_EVENT_START, &f) && is(f.type, f.type_len, "Europe/Stockholm")
	              && is(f.value, f.value_len, "20250310T090000")
	              && field(&got[0], FZN_EVENT_RULE, &f) && is(f.value, f.value_len, "FREQ=WEEKLY;BYDAY=MO;COUNT=10"),
	      "the start's wall-clock time and its zone; the rule as written");
	CHECK(field(&got[0], FZN_EVENT_DESCRIPTION, &f) && is(f.value, f.value_len, "Agenda:\n1. news")
	              && field(&got[0], FZN_EVENT_ORGANIZER, &f) && is(f.type, f.type_len, "CN=Anna")
	              && is(f.value, f.value_len, "mailto:anna@example.org")
	              && field(&got[0], FZN_EVENT_ATTENDEE, &f) && is(f.type, f.type_len, "ROLE=REQ-PARTICIPANT;CN=Erik"),
	      "a description's newline read; an organiser's and an attendee's parameters kept");
	CHECK(field(&got[0], FZN_EVENT_ALARM, &f) && is(f.value, f.value_len, "ACTION:DISPLAY\nTRIGGER:-PT15M\nDESCRIPTION:Soon")
	              && field(&got[0], FZN_EVENT_OTHER, &f) && is(f.type, f.type_len, "DTSTAMP"),
	      "an alarm's lines kept whole; DTSTAMP kept as it came");
	CHECK(is(got[1].summary, got[1].summary_len, "Christmas Eve") && field(&got[1], FZN_EVENT_START, &f)
	              && f.type_len == 0u && is(f.value, f.value_len, "20251224"),
	      "an all-day event, its date as written");
}

static void test_round_trip(void)
{
	static char out[16384], cal[16500];
	static struct taken first[2];
	size_t i, len = 0;
	int same = 1;

	n_got = n_refused = 0;
	(void)fzn_event_from_ical((const uint8_t *)ICS, sizeof(ICS) - 1u, take, NULL, refused, NULL);
	memcpy(first, got, sizeof(first));
	for (i = 0; i < 2u; i++) {
		size_t before = n_got, n;

		if (!fzn_event_to_ical(first[i].summary, first[i].summary_len, first[i].labels, first[i].labels_len,
		                       first[i].body, first[i].body_len, out, sizeof(out), &len)) {
			same = 0;
			continue;
		}
		n = (size_t)snprintf(cal, sizeof(cal), "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n%sEND:VCALENDAR\r\n", out);
		(void)fzn_event_from_ical((const uint8_t *)cal, n, take, NULL, refused, NULL);
		same = same && n_got == before + 1u && got[before].body_len == first[i].body_len
		       && memcmp(got[before].body, first[i].body, first[i].body_len) == 0
		       && got[before].summary_len == first[i].summary_len
		       && memcmp(got[before].summary, first[i].summary, first[i].summary_len) == 0
		       && got[before].labels_len == first[i].labels_len;
	}
	CHECK(same, "each event written out and read back is the same event, byte for byte");
	CHECK(fzn_event_to_ical(first[0].summary, first[0].summary_len, first[0].labels, first[0].labels_len, first[0].body,
	                        first[0].body_len, out, sizeof(out), &len)
	              && strstr(out, "DTSTART;TZID=Europe/Stockholm:20250310T090000\r\n")
	              && strstr(out, "SUMMARY:Weekly planning\\, team\r\n")
	              && strstr(out, "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nDESCRIPTION:Soon\r\nEND:VALARM\r\n")
	              && strstr(out, "ATTENDEE;ROLE=REQ-PARTICIPANT;CN=Erik:mailto:erik@example.org\r\n")
	              && strstr(out, "X-WR-COLOR;X-A=1:red\r\n"),
	      "written as iCalendar writes it: the zone, the escaped summary, the alarm, parameters as they came");
	CHECK(fzn_event_to_ical(first[1].summary, first[1].summary_len, first[1].labels, first[1].labels_len, first[1].body,
	                        first[1].body_len, out, sizeof(out), &len)
	              && strstr(out, "DTSTART;VALUE=DATE:20251224\r\n"),
	      "a start with no time is written VALUE=DATE, as RFC 5545 3.3.4 wants (sec 1628)");
	CHECK(strstr(out, "RDATE;VALUE=DATE:20261224,20271224\r\n") != NULL,
	      "and so is a list of dates: RDATE's own default is a date-time");
	/* A TZID HOLDING ; WRITTEN QUOTED, sec 1690, or it ends the parameter. */
	{
		static const char quoted[] = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART;TZID=\"My;Zone\":20250101T090000\r\n"
		                             "SUMMARY:Q\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

		n_got = n_refused = 0;
		CHECK(fzn_event_from_ical((const uint8_t *)quoted, sizeof(quoted) - 1u, take, NULL, refused, NULL)
		              && n_got == 1u
		              && fzn_event_to_ical(got[0].summary, got[0].summary_len, NULL, 0u, got[0].body,
		                                   got[0].body_len, out, sizeof(out), &len)
		              && strstr(out, "DTSTART;TZID=\"My;Zone\":20250101T090000\r\n"),
		      "a TZID read quoted is written quoted");
	}
}

/* THE PIECES TOGETHER: the stored start and rule walked, each occurrence
 * placed in its zone -- the clocks went forward on 2025-03-30, so 09:00 is
 * 08:00 UTC before and 07:00 after. */
static void test_with_recurrence_and_zones(void)
{
	fzn_item_field_t start, rule;
	fzn_content_time_t s, t;
	fzn_recur_rule_t r;
	fzn_recur_walk_t w;
	fzn_tz_t tz;
	int64_t utc[4];
	int i, ok;

	n_got = 0;
	(void)fzn_event_from_ical((const uint8_t *)ICS, sizeof(ICS) - 1u, take, NULL, NULL, NULL);
	ok = field(&got[0], FZN_EVENT_START, &start) && field(&got[0], FZN_EVENT_RULE, &rule)
	     && fzn_content_line_time(start.value, start.value_len, &s)
	     && fzn_recur_parse(rule.value, rule.value_len, &r) == FZN_RECUR_OK && fzn_recur_begin(&w, &r, &s) == FZN_RECUR_OK
	     && setenv("TZDIR", "pim/test/zoneinfo", 1) == 0 && fzn_tz_load("Europe/Stockholm", &tz) == FZN_TZ_OK;
	for (i = 0; ok && i < 4; i++) {
		uint64_t days;

		ok = fzn_recur_next(&w, &t);
		t.utc = 1;
		days = fzn_content_time_utc_ms(&t) / 1000u;
		utc[i] = fzn_tz_to_utc(&tz, (int64_t)days);
	}
	CHECK(ok && utc[0] == 1741593600 && utc[2] == 1742803200 && utc[3] == 1743404400,
	      "Mondays at 09:00 in Stockholm: 08:00 UTC in March, 07:00 once summer time began");
	if (ok)
		fzn_tz_free(&tz);
}

/* AS LINES, sec 1626: what the notebook and a terminal edit, through one
 * formatter and parser -- written and read back the same, a line that is
 * no field refused by its number, and a kind a newer host wrote kept. */
static void test_lines(void)
{
	static char text[16384];
	static uint8_t scratch[16384], back[16384], body[256];
	fzn_item_builder_t b;
	size_t len = 0, back_len = 0, line = 0, body_len = 0;
	fzn_item_lines_why_t why;

	n_got = 0;
	(void)fzn_event_from_ical((const uint8_t *)ICS, sizeof(ICS) - 1u, take, NULL, NULL, NULL);
	CHECK(fzn_item_lines_write(got[0].body, got[0].body_len, fzn_event_kind_names, FZN_EVENT_KIND_NAMES, text,
	                           sizeof(text), &len)
	              && strstr(text, "start (Europe/Stockholm): 20250310T090000\n")
	              && strstr(text, "description: Agenda:\\n1. news\n")
	              && strstr(text, "alarm: ACTION:DISPLAY\\nTRIGGER:-PT15M\\nDESCRIPTION:Soon"),
	      "an event's fields as lines, its newlines written \\n");
	CHECK(fzn_item_lines_read(text, len, fzn_event_kind_names, FZN_EVENT_KIND_NAMES, fzn_event_kind_known, scratch,
	                          sizeof(scratch), back, sizeof(back), &back_len, &line, &why)
	              && back_len == got[0].body_len && memcmp(back, got[0].body, back_len) == 0,
	      "and read back the same event, byte for byte");
	CHECK(!fzn_item_lines_read("start: 20250101\n\nno colon here", 31u, fzn_event_kind_names, FZN_EVENT_KIND_NAMES,
	                           fzn_event_kind_known, scratch, sizeof(scratch), back, sizeof(back), &back_len, &line,
	                           &why)
	              && line == 3u && why == FZN_ITEM_LINES_NO_COLON,
	      "a line with no colon is named by its number, the empty one counted");
	CHECK(!fzn_item_lines_read("colour: red", 11u, fzn_event_kind_names, FZN_EVENT_KIND_NAMES, fzn_event_kind_known,
	                           scratch, sizeof(scratch), back, sizeof(back), &back_len, &line, &why)
	              && line == 1u && why == FZN_ITEM_LINES_NO_KIND,
	      "a kind the event does not name is refused");
	/* A KIND A NEWER HOST WROTE, 20: shown `#20`, and kept by an edit. */
	fzn_item_begin(&b, scratch, sizeof(scratch));
	fzn_item_add(&b, FZN_EVENT_START, 0, NULL, 0u, (const uint8_t *)"20250101", 8u);
	fzn_item_add(&b, 20, 0, NULL, 0u, (const uint8_t *)"later", 5u);
	CHECK(fzn_item_finish(&b, body, sizeof(body), &body_len)
	              && fzn_item_lines_write(body, body_len, fzn_event_kind_names, FZN_EVENT_KIND_NAMES, text, sizeof(text),
	                                      &len)
	              && strcmp(text, "start: 20250101\n#20: later") == 0
	              && fzn_item_lines_read(text, len, fzn_event_kind_names, FZN_EVENT_KIND_NAMES, fzn_event_kind_known,
	                                     scratch, sizeof(scratch), back, sizeof(back), &back_len, &line, &why)
	              && back_len == body_len && memcmp(back, body, body_len) == 0,
	      "a kind a newer host wrote is shown as #20 and kept by an edit");
	/* WHAT AN EDIT LOST, sec 1691: a type holding ": ", a value's own
	 * edge blanks and tab, and a preference's rank. */
	fzn_item_begin(&b, scratch, sizeof(scratch));
	fzn_item_add(&b, FZN_EVENT_ATTENDEE, 0, (const uint8_t *)"CN=\"Sales: Ann\\B\"", 17u,
	             (const uint8_t *)"mailto:ann@example.org", 22u);
	fzn_item_add(&b, FZN_EVENT_LOCATION, 0, NULL, 0u, (const uint8_t *)" Home\tRoom ", 11u);
	fzn_item_add(&b, FZN_EVENT_URL, 5, NULL, 0u, (const uint8_t *)"https://x", 9u);
	CHECK(fzn_item_finish(&b, body, sizeof(body), &body_len)
	              && fzn_item_lines_write(body, body_len, fzn_event_kind_names, FZN_EVENT_KIND_NAMES, text, sizeof(text),
	                                      &len)
	              && strstr(text, "attendee (CN=\"Sales\\: Ann\\\\B\"): mailto:ann@example.org\n")
	              && strstr(text, "location: \\sHome\\tRoom\\s\n") && strstr(text, "url *5: https://x"),
	      "a type's : and \\ escaped, a value's edge spaces and tab written \\s and \\t, a rank *5");
	CHECK(fzn_item_lines_read(text, len, fzn_event_kind_names, FZN_EVENT_KIND_NAMES, fzn_event_kind_known, scratch,
	                          sizeof(scratch), back, sizeof(back), &back_len, &line, &why)
	              && back_len == body_len && memcmp(back, body, body_len) == 0,
	      "and read back the same, byte for byte (vcal_fuzz)");
	CHECK(fzn_item_lines_read("url *: https://x", 16u, fzn_event_kind_names, FZN_EVENT_KIND_NAMES, fzn_event_kind_known,
	                          scratch, sizeof(scratch), back, sizeof(back), &back_len, &line, &why)
	              && fzn_item_lines_write(back, back_len, fzn_event_kind_names, FZN_EVENT_KIND_NAMES, text, sizeof(text),
	                                      &len)
	              && !strcmp(text, "url *: https://x"),
	      "a bare * is still rank 1");
}

/* A TASK, sec 1629: the file's VTODO read through the same component
 * reader, its start kept with its kind, written back as a VTODO and read
 * again the same, and shown as lines in a task's kinds. */
static void test_task(void)
{
	static char out[4096], cal[4200], text[1024];
	static struct taken first;
	fzn_item_field_t f;
	size_t len = 0, n;

	n_got = n_refused = 0;
	CHECK(fzn_task_from_ical((const uint8_t *)ICS, sizeof(ICS) - 1u, take, NULL, refused, NULL) && n_got == 1u
	              && n_refused == 0u && is(got[0].summary, got[0].summary_len, "A task")
	              && field(&got[0], FZN_TASK_START, &f) && is(f.value, f.value_len, "20250101T000000Z")
	              && field(&got[0], FZN_TASK_DUE, &f) && f.type_len == 0u && is(f.value, f.value_len, "20250120"),
	      "the VTODO read as a task, its start and its due day, the events passed over");
	first = got[0];
	CHECK(fzn_task_to_ical(first.summary, first.summary_len, first.labels, first.labels_len, first.body, first.body_len,
	                       out, sizeof(out), &len)
	              && !strncmp(out, "BEGIN:VTODO\r\n", 13u) && strstr(out, "DUE;VALUE=DATE:20250120\r\n")
	              && strstr(out, "END:VTODO\r\n"),
	      "written as a VTODO, its due day a date");
	n = (size_t)snprintf(cal, sizeof(cal), "BEGIN:VCALENDAR\r\n%sEND:VCALENDAR\r\n", out);
	n_got = 0;
	CHECK(fzn_task_from_ical((const uint8_t *)cal, n, take, NULL, refused, NULL) && n_got == 1u
	              && got[0].body_len == first.body_len && memcmp(got[0].body, first.body, first.body_len) == 0,
	      "and read back the same task");
	CHECK(fzn_item_lines_write(first.body, first.body_len, fzn_task_kind_names, FZN_TASK_KIND_NAMES, text, sizeof(text),
	                           &len)
	              && strcmp(text, "start: 20250101T000000Z\ndue: 20250120") == 0,
	      "shown as lines in a task's kinds");
}

static uint32_t next_rand(uint32_t *seed)
{
	*seed = (*seed * 1103515245u) + 12345u;
	return (*seed >> 16) & 0x7fffu;
}

static void test_mangled(void)
{
	static const char with[] = "\r\n :;,=\"\\\0A";
	const size_t len = sizeof(ICS) - 1u;
	size_t cut, i, j, bad = 0;
	uint32_t seed = 5u;

	for (cut = 0; cut <= len; cut++) {
		uint8_t *m = malloc(cut ? cut : 1u);

		if (!m)
			break;
		memcpy(m, ICS, cut);
		n_got = 0;
		(void)fzn_event_from_ical(m, cut, take, NULL, refused, NULL);
		for (j = 0; j < n_got && j < 8u; j++)
			bad += (size_t)(!fzn_event_valid(got[j].body, got[j].body_len));
		bad += (size_t)(n_got > 2u);
		free(m);
	}
	for (i = 0; i < 20000u; i++) {
		uint8_t *m = malloc(len);
		unsigned k, rounds = 1u + next_rand(&seed) % 4u;

		if (!m)
			break;
		memcpy(m, ICS, len);
		for (k = 0; k < rounds; k++)
			m[next_rand(&seed) % len] = (uint8_t)with[next_rand(&seed) % (sizeof(with) - 1u)];
		n_got = 0;
		(void)fzn_event_from_ical(m, len, take, NULL, refused, NULL);
		for (j = 0; j < n_got && j < 8u; j++)
			bad += (size_t)(!fzn_event_valid(got[j].body, got[j].body_len));
		free(m);
	}
	CHECK(bad == 0u, "cut and mangled, every event taken is valid, and no more than the file holds");
}

/* A body's field of `kind`, its first. */
static int body_field(const uint8_t *body, size_t len, int kind, fzn_item_field_t *out)
{
	size_t i;

	for (i = 0; fzn_item_field(body, len, i, out); i++)
		if (out->kind == kind)
			return 1;
	return 0;
}

/* A TASK DONE AND UNDONE, sec 1641. */
static void test_task_done(void)
{
	static uint8_t scratch[4096], body[4096], marked[4096], again[4096];
	fzn_item_builder_t b;
	fzn_item_field_t f;
	size_t len = 0, mlen = 0, alen = 0;

	fzn_item_begin(&b, scratch, sizeof(scratch));
	fzn_item_add(&b, FZN_TASK_DUE, 0u, NULL, 0u, (const uint8_t *)"20250120", 8u);
	fzn_item_add(&b, FZN_TASK_STATUS, 0u, NULL, 0u, (const uint8_t *)"IN-PROCESS", 10u);
	fzn_item_add(&b, FZN_TASK_DESCRIPTION, 0u, NULL, 0u, (const uint8_t *)"forms", 5u);
	CHECK(fzn_item_finish(&b, body, sizeof(body), &len) && !fzn_task_done(body, len), "fixture: a task under way");
	CHECK(fzn_task_mark(body, len, 1, 1737380700, scratch, sizeof(scratch), marked, sizeof(marked), &mlen)
	              && fzn_task_done(marked, mlen) && fzn_item_count(marked, mlen) == 4u
	              && body_field(marked, mlen, FZN_TASK_COMPLETED, &f) && is(f.value, f.value_len, "20250120T134500Z")
	              && body_field(marked, mlen, FZN_TASK_DUE, &f) && body_field(marked, mlen, FZN_TASK_DESCRIPTION, &f),
	      "done: status COMPLETED, completed now in UTC, its other fields kept");
	CHECK(fzn_task_mark(marked, mlen, 0, 1737380700, scratch, sizeof(scratch), again, sizeof(again), &alen)
	              && !fzn_task_done(again, alen) && !body_field(again, alen, FZN_TASK_COMPLETED, &f)
	              && body_field(again, alen, FZN_TASK_STATUS, &f) && is(f.value, f.value_len, "NEEDS-ACTION")
	              && fzn_item_count(again, alen) == 3u,
	      "undone: needs action, no completion");
	CHECK(!fzn_task_mark((const uint8_t *)"plain", 5u, 1, 0, scratch, sizeof(scratch), marked, sizeof(marked), &mlen),
	      "a text that is no item refused");
}

/* A SUBTASK's PARENT, sec 1669: RELATED-TO with no RELTYPE, or PARENT in
 * any case or quoted; a SIBLING or CHILD names none. */
static void test_task_parent(void)
{
	static const struct {
		const char *head;
		int parent;
	} cases[] = {
		{ "RELATED-TO", 1 },
		{ "related-to;RELTYPE=PARENT", 1 },
		{ "RELATED-TO;X-A=b;reltype=\"parent\"", 1 },
		{ "RELATED-TO;RELTYPE=SIBLING", 0 },
		{ "RELATED-TO;RELTYPE=PARENTAL", 0 },
		{ "RELATED-TOO", 0 },
		{ "X-RELATED-TO", 0 },
	};
	static uint8_t scratch[1024], body[1024];
	fzn_item_builder_t b;
	const uint8_t *uid = NULL;
	size_t i, len = 0, uid_len = 0;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		fzn_item_begin(&b, scratch, sizeof(scratch));
		fzn_item_add(&b, FZN_TASK_UID, 0u, NULL, 0u, (const uint8_t *)"child@x", 7u);
		fzn_item_add(&b, FZN_TASK_OTHER, 0u, (const uint8_t *)cases[i].head, strlen(cases[i].head),
		             (const uint8_t *)"mother@x", 8u);
		uid_len = 0;
		CHECK(fzn_item_finish(&b, body, sizeof(body), &len)
		              && fzn_task_parent(body, len, &uid, &uid_len) == cases[i].parent
		              && (!cases[i].parent || is(uid, uid_len, "mother@x")),
		      "a RELATED-TO names a parent with no RELTYPE or PARENT, and only then");
	}
	fzn_item_begin(&b, scratch, sizeof(scratch));
	fzn_item_add(&b, FZN_TASK_UID, 0u, NULL, 0u, (const uint8_t *)"alone@x", 7u);
	CHECK(fzn_item_finish(&b, body, sizeof(body), &len) && !fzn_task_parent(body, len, &uid, &uid_len),
	      "a task with none has no parent");
}

/* AN ATTACHMENT PAST AN ITEM's BOUND, sec 1700: left out and counted, the
 * event kept; any other property that long still refuses it. */
static void test_big_attachment(void)
{
	static char cal[90000];
	size_t k, at;
	int i;

	for (i = 0; i < 2; i++) {
		at = (size_t)snprintf(cal, sizeof(cal),
		                      "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:big@x\r\nDTSTART:20241204T120000Z\r\n"
		                      "SUMMARY:Lunch\r\n%s:",
		                      i ? "X-BIG" : "ATTACH;FMTTYPE=image/jpeg;ENCODING=BASE64;VALUE=BINARY");
		for (k = 0; k < 70000u; k++)
			cal[at++] = 'A';
		at += (size_t)snprintf(cal + at, sizeof(cal) - at, "\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n");
		n_got = 0;
		n_refused = 0;
		last_left_out = 99;
		(void)fzn_event_from_ical((const uint8_t *)cal, at, take, NULL, refused, NULL);
		if (!i)
			CHECK(n_got == 1u && n_refused == 0u && last_left_out == 1u && got[0].body_len < 1000u,
			      "an event with an attachment past the bound refused, or the attachment kept, or not counted");
		else
			CHECK(n_got == 0u && n_refused == 1u, "another property past the bound not refused");
	}
}

int main(void)
{
	test_big_attachment();
	test_read();
	test_round_trip();
	test_with_recurrence_and_zones();
	test_lines();
	test_task();
	test_task_done();
	test_task_parent();
	test_mangled();
	if (failures) {
		fprintf(stderr, "event_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("event_test: all %d checks passed\n", checks);
	return 0;
}
