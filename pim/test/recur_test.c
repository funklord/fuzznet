/*
 * recur_test -- RRULE walked, project.md sec 1619: RFC 5545 section
 * 3.8.5.3's own examples, each compared day for day with the RFC's list;
 * the start counted first; UNTIL as a date and as a date-time; a rule that
 * can never occur again ends; the parts not read are said UNSUPPORTED and
 * malformed ones MALFORMED; and every walk ends.
 */
#include "../recur.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                               \
	do {                                                                            \
		checks++;                                                               \
		if (!(cond)) {                                                          \
			failures++;                                                     \
			fprintf(stderr, "  FAIL recur_test.c:%d: %s\n", __LINE__, what); \
		}                                                                       \
	} while (0)

/* The first `max` occurrences of `rule` from `start`, as `YYYYMMDD` words,
 * or the error. */
static const char *walk(const char *rule, const char *start, unsigned max)
{
	static char out[4096];
	fzn_recur_rule_t r;
	fzn_recur_walk_t w;
	fzn_content_time_t s, t;
	fzn_recur_err_t e;
	size_t k = 0;
	unsigned i;

	out[0] = '\0';
	if ((e = fzn_recur_parse((const uint8_t *)rule, strlen(rule), &r)) != FZN_RECUR_OK)
		return e == FZN_RECUR_UNSUPPORTED ? "UNSUPPORTED" : "MALFORMED";
	if (!fzn_content_line_time((const uint8_t *)start, strlen(start), &s)
	    || fzn_recur_begin(&w, &r, &s) != FZN_RECUR_OK)
		return "BAD START";
	for (i = 0; i < max && fzn_recur_next(&w, &t); i++)
		k += (size_t)snprintf(out + k, sizeof(out) - k, "%s%04u%02u%02u", i ? " " : "",
		                      (unsigned)t.year, (unsigned)t.month, (unsigned)t.day);
	return out;
}

static void expect(const char *rule, const char *start, unsigned max, const char *want,
                   const char *what)
{
	const char *got = walk(rule, start, max);

	if (strcmp(got, want) != 0)
		fprintf(stderr, "    %s from %s\n    got  %s\n    want %s\n", rule, start, got, want);
	CHECK(strcmp(got, want) == 0, what);
}

static void test_rfc_examples(void)
{
	expect("FREQ=DAILY;COUNT=10", "19970902T090000", 99,
	       "19970902 19970903 19970904 19970905 19970906 19970907 19970908 19970909 19970910 "
	       "19970911",
	       "daily for 10 occurrences");
	{
		const char *got = walk("FREQ=DAILY;UNTIL=19971224T000000Z", "19970902T090000", 999);
		size_t n = strlen(got);

		CHECK(n == (113u * 9u) - 1u && strcmp(got + n - 8u, "19971223") == 0,
		      "daily until December 24: 113 days, the 23rd the last");
	}
	expect("FREQ=DAILY;INTERVAL=10;COUNT=5", "19970902T090000", 99,
	       "19970902 19970912 19970922 19971002 19971012", "every 10 days, 5 occurrences");
	expect("FREQ=WEEKLY;COUNT=10", "19970902T090000", 99,
	       "19970902 19970909 19970916 19970923 19970930 19971007 19971014 19971021 19971028 "
	       "19971104",
	       "weekly for 10 occurrences");
	expect("FREQ=WEEKLY;UNTIL=19971007T000000Z;WKST=SU;BYDAY=TU,TH", "19970902T090000", 99,
	       "19970902 19970904 19970909 19970911 19970916 19970918 19970923 19970925 19970930 "
	       "19971002",
	       "weekly on Tuesday and Thursday for five weeks");
	expect("FREQ=WEEKLY;INTERVAL=2;UNTIL=19971224T000000Z;WKST=SU;BYDAY=MO,WE,FR",
	       "19970901T090000", 99,
	       "19970901 19970903 19970905 19970915 19970917 19970919 19970929 19971001 19971003 "
	       "19971013 19971015 19971017 19971027 19971029 19971031 19971110 19971112 19971114 "
	       "19971124 19971126 19971128 19971208 19971210 19971212 19971222",
	       "every other week on Monday, Wednesday and Friday until December 24");
	expect("FREQ=WEEKLY;INTERVAL=2;COUNT=4;BYDAY=TU,SU;WKST=MO", "19970805T090000", 99,
	       "19970805 19970810 19970819 19970824", "WKST=MO: Tuesday and Sunday, every other week");
	expect("FREQ=WEEKLY;INTERVAL=2;COUNT=4;BYDAY=TU,SU;WKST=SU", "19970805T090000", 99,
	       "19970805 19970817 19970819 19970831", "WKST=SU changes which Sundays");
	expect("FREQ=MONTHLY;COUNT=10;BYDAY=1FR", "19970905T090000", 99,
	       "19970905 19971003 19971107 19971205 19980102 19980206 19980306 19980403 19980501 "
	       "19980605",
	       "monthly on the first Friday for 10 occurrences");
	expect("FREQ=MONTHLY;INTERVAL=2;COUNT=10;BYDAY=1SU,-1SU", "19970907T090000", 99,
	       "19970907 19970928 19971102 19971130 19980104 19980125 19980301 19980329 19980503 "
	       "19980531",
	       "every other month on the first and last Sunday");
	expect("FREQ=MONTHLY;COUNT=6;BYDAY=-2MO", "19970922T090000", 99,
	       "19970922 19971020 19971117 19971222 19980119 19980216",
	       "monthly on the second-to-last Monday for 6 months");
	expect("FREQ=MONTHLY;BYMONTHDAY=-3", "19970928T090000", 6,
	       "19970928 19971029 19971128 19971229 19980129 19980226",
	       "monthly on the third-to-last day");
	expect("FREQ=MONTHLY;COUNT=10;BYMONTHDAY=1,-1", "19970930T090000", 99,
	       "19970930 19971001 19971031 19971101 19971130 19971201 19971231 19980101 19980131 "
	       "19980201",
	       "monthly on the first and last day");
	expect("FREQ=MONTHLY;BYDAY=FR;BYMONTHDAY=13", "19970902T090000", 6,
	       "19970902 19980213 19980313 19981113 19990813 20001013",
	       "every Friday the 13th (the start first, as RFC 5545 counts it)");
	expect("FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1", "19970930T090000", 7,
	       "19970930 19971031 19971128 19971231 19980130 19980227 19980331",
	       "the last work day of the month");
	expect("FREQ=MONTHLY;COUNT=3;BYDAY=TU,WE,TH;BYSETPOS=3", "19970904T090000", 99,
	       "19970904 19971007 19971106", "the third Tuesday, Wednesday or Thursday");
	expect("FREQ=MONTHLY;BYMONTHDAY=15,30;COUNT=5", "20070115T090000", 99,
	       "20070115 20070130 20070215 20070315 20070330", "the 30th of February is passed over");
	expect("FREQ=YEARLY;COUNT=10;BYMONTH=6,7", "19970610T090000", 99,
	       "19970610 19970710 19980610 19980710 19990610 19990710 20000610 20000710 20010610 "
	       "20010710",
	       "yearly in June and July for 10 occurrences");
	expect("FREQ=YEARLY;BYDAY=20MO", "19970519T090000", 3, "19970519 19980518 19990517",
	       "every 20th Monday of the year");
	expect("FREQ=YEARLY;BYMONTH=3;BYDAY=TH", "19970313T090000", 11,
	       "19970313 19970320 19970327 19980305 19980312 19980319 19980326 19990304 19990311 "
	       "19990318 19990325",
	       "every Thursday in March");
	expect("FREQ=YEARLY;INTERVAL=4;BYMONTH=11;BYDAY=TU;BYMONTHDAY=2,3,4,5,6,7,8",
	       "19961105T090000", 3, "19961105 20001107 20041102",
	       "every four years, the first Tuesday after a Monday in November");
}

static void test_edges(void)
{
	expect("FREQ=YEARLY", "20000229", 4, "20000229 20040229 20080229 20120229",
	       "a yearly 29th of February passes the years without one");
	expect("FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=30", "20000101", 9, "20000101",
	       "a rule that can never occur again ends after its start");
	expect("FREQ=DAILY;UNTIL=19970904", "19970902T090000", 99, "19970902 19970903 19970904",
	       "an UNTIL that is a date takes its whole day");
	expect("FREQ=DAILY;COUNT=1", "19970902", 99, "19970902", "a count of one is the start");
	expect("FREQ=DAILY;UNTIL=19970901", "19970902", 99, "", "an UNTIL before the start: none");
	expect("FREQ=DAILY", "99991230", 9, "99991230 99991231", "the walk ends at the year 9999");
	expect("FREQ=HOURLY;COUNT=2", "19970902", 9, "UNSUPPORTED", "an hourly rule is said");
	expect("FREQ=DAILY;BYHOUR=9", "19970902", 9, "UNSUPPORTED", "BYHOUR is said");
	expect("FREQ=YEARLY;BYWEEKNO=20", "19970902", 9, "UNSUPPORTED", "BYWEEKNO is said");
	expect("COUNT=2", "19970902", 9, "MALFORMED", "no FREQ");
	expect("FREQ=DAILY;COUNT=2;UNTIL=19970910", "19970902", 9, "MALFORMED", "COUNT and UNTIL");
	expect("FREQ=DAILY;FREQ=DAILY", "19970902", 9, "MALFORMED", "a part twice");
	expect("FREQ=WEEKLY;BYDAY=1MO", "19970902", 9, "MALFORMED", "an ordinal in a weekly rule");
	expect("FREQ=MONTHLY;BYDAY=6MO", "19970902", 9, "MALFORMED", "a sixth Monday of a month");
	expect("FREQ=MONTHLY;BYMONTHDAY=0", "19970902", 9, "MALFORMED", "a day 0");
	expect("FREQ=MONTHLY;BYSETPOS=1", "19970902", 9, "MALFORMED", "BYSETPOS alone");
	expect("FREQ=DAILY;BYDAY=XX", "19970902", 9, "MALFORMED", "no such weekday");
	expect("FREQ=DAILY;X-NAME=1", "19970902", 9, "MALFORMED", "a part not in the RFC");
}

int main(void)
{
	test_rfc_examples();
	test_edges();
	if (failures) {
		fprintf(stderr, "recur_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("recur_test: all %d checks passed\n", checks);
	return 0;
}
