/*
 * RECURRENCE, project.md sec 1619: an iCalendar RRULE (RFC 5545 section
 * 3.3.10) read, and its occurrences walked from a start one at a time --
 * the part sec 1616 names that events, tasks and alarms share.
 *
 * Walked in the start's own terms: a date or a date-time, floating, UTC
 * or in a zone the caller resolves. Turning a wall-clock occurrence into
 * an instant is the time zones' work, not this.
 *
 * THE RULE PARTS READ, the ones calendars write:
 *     FREQ=DAILY|WEEKLY|MONTHLY|YEARLY   INTERVAL=n   COUNT=n   UNTIL=
 *     BYDAY=[+-n]MO,...   BYMONTHDAY=[+-]n,...   BYMONTH=n,...
 *     BYSETPOS=[+-]n,...   WKST=MO|...|SU
 * A rule naming another part (FREQ=SECONDLY to HOURLY, BYWEEKNO,
 * BYYEARDAY, BYHOUR, BYMINUTE, BYSECOND) is UNSUPPORTED rather than read
 * as something it does not say: an event that recurs wrongly is worse than
 * one the caller shows once and names as not understood.
 *
 * THE START IS THE FIRST OCCURRENCE, counted by COUNT, whether or not the
 * rule would make it (RFC 5545 section 3.8.5.3: "the 'DTSTART' property
 * value always counts as the first occurrence").
 */
#ifndef FZN_PIM_RECUR_H
#define FZN_PIM_RECUR_H

#include "content_line.h"

#include <stddef.h>
#include <stdint.h>

typedef enum fzn_recur_err {
	FZN_RECUR_OK = 0,
	FZN_RECUR_MALFORMED = -1,  /* not a rule */
	FZN_RECUR_UNSUPPORTED = -2 /* a rule naming a part not read here */
} fzn_recur_err_t;

typedef enum fzn_recur_freq {
	FZN_RECUR_DAILY = 1,
	FZN_RECUR_WEEKLY = 2,
	FZN_RECUR_MONTHLY = 3,
	FZN_RECUR_YEARLY = 4
} fzn_recur_freq_t;

#define FZN_RECUR_LIST_MAX 31u

/* A weekday 0 Monday to 6 Sunday, and its ordinal: 0 for every one,
 * otherwise the nth (negative from the end) in the month or year. */
typedef struct fzn_recur_day {
	int8_t ordinal;
	uint8_t weekday;
} fzn_recur_day_t;

typedef struct fzn_recur_rule {
	fzn_recur_freq_t freq;
	uint32_t interval; /* 1 when not given */
	uint32_t count;    /* 0 for none */
	int has_until;
	fzn_content_time_t until;
	uint8_t wkst; /* 0 Monday, the default */
	fzn_recur_day_t by_day[FZN_RECUR_LIST_MAX];
	size_t n_by_day;
	int8_t by_month_day[FZN_RECUR_LIST_MAX];
	size_t n_by_month_day;
	uint8_t by_month[12];
	size_t n_by_month;
	int16_t by_set_pos[FZN_RECUR_LIST_MAX];
	size_t n_by_set_pos;
} fzn_recur_rule_t;

/* An RRULE's value, `FREQ=...;...`, into `out`. */
fzn_recur_err_t fzn_recur_parse(const uint8_t *value, size_t len, fzn_recur_rule_t *out);

/* THE WALK. Periods (a day, a week, a month, a year) are visited from the
 * start's, and each period's occurrences handed out in order. */
typedef struct fzn_recur_walk {
	fzn_recur_rule_t rule;
	fzn_content_time_t start;
	int64_t period;     /* days from 1970-01-01 at the period's first day */
	int32_t year, month; /* the period's, for MONTHLY and YEARLY */
	int64_t set[372];   /* the current period's days, sorted */
	size_t n_set, at;
	uint32_t emitted;
	int started, done;
} fzn_recur_walk_t;

/* Start `walk` at `start` (a date or a date-time; its time of day is
 * every occurrence's). MALFORMED for a start that is not a date. */
fzn_recur_err_t fzn_recur_begin(fzn_recur_walk_t *walk, const fzn_recur_rule_t *rule,
                                const fzn_content_time_t *start);

/* THE NEXT OCCURRENCE into `*out`: 1, or 0 when the rule has ended (its
 * COUNT, its UNTIL, or a year 9999 passed) -- or when ten thousand
 * periods passed without one, which only a rule that can never occur again
 * does (`BYMONTH=2;BYMONTHDAY=30`). */
int fzn_recur_next(fzn_recur_walk_t *walk, fzn_content_time_t *out);

#endif /* FZN_PIM_RECUR_H */
