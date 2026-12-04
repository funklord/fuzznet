/*
 * WHEN AN ALARM FIRES, project.md sec 1630: an event's or a task's VALARMs
 * (pim/event.h, pim/task.h) read, and the next instant one of them fires
 * after a given one -- the piece a host's alarm queue asks of each item.
 *
 * A TRIGGER is a duration before or after the item's start (an event's
 * DTSTART, a task's DTSTART or, by RELATED=END, an event's end or a task's
 * DUE), or an absolute UTC time (`TRIGGER;VALUE=DATE-TIME:...Z`). A
 * repeating item's alarm fires for each occurrence its rule walks
 * (`pim/recur.h`) and each its RDATEs add (sec 1664; a PERIOD's end its
 * own), an EXDATE's occurrence left out, each placed in its
 * TZID's zone (`pim/tz.h`); a time with no zone, or a date, is read in the
 * caller's `floating` zone, NULL for UTC.
 */
#ifndef FZN_PIM_ALARM_H
#define FZN_PIM_ALARM_H

#include "tz.h"

#include <stddef.h>
#include <stdint.h>

/* An RFC 5545 duration (`-PT15M`, `P1D`, `PT1H30M`, `-P1W`) as signed
 * seconds: 1, or 0 for one that is not. */
int fzn_alarm_duration(const uint8_t *text, size_t len, int64_t *seconds);

/* THE NEXT FIRING strictly after `after` (seconds since 1970 UTC) of the
 * item `body` -- an event's when `task` is 0, a task's when 1 -- into
 * `*fire`, and which of its alarms in `*which` (0 the first). 1, or 0 for
 * none: no alarm, no time to fire by, or none left. Zones are loaded from
 * TZDIR as `fzn_tz_load` loads them. */
int fzn_alarm_next(const uint8_t *body, size_t len, int task, const fzn_tz_t *floating, int64_t after,
                   int64_t *fire, size_t *which);

/* ONE OCCURRENCE: its start and end (seconds since 1970 UTC; the end the
 * start for an instant) and whether it is a whole day. Nonzero stops the
 * walk. */
typedef int (*fzn_item_occurrence_fn)(void *ctx, int64_t start, int64_t end, int all_day);

/* EVERY OCCURRENCE of an event or (with `task`) a task that overlaps
 * [`from`, `to`), in order, to `fn` -- sec 1637's agenda. An event's own
 * start; a task's start, or else its due day. Its rule walked and an
 * event's RDATEs added (sec 1664), one given twice told once and a PERIOD
 * as long as it says, EXDATEs left out, each placed in its TZID's zone or
 * `floating`; an all-day one a day long where it says no end. How many
 * were told. */
size_t fzn_item_occurrences(const uint8_t *body, size_t len, int task, const fzn_tz_t *floating, int64_t from,
                            int64_t to, fzn_item_occurrence_fn fn, void *ctx);

/* AN OCCURRENCE MOVED OUT OF ITS SERIES, sec 1660 (RFC 5545 3.8.4.4): an
 * item carrying a RECURRENCE-ID stands in for the occurrence of the series
 * of its UID that would have started at the instant it names, placed in
 * its TZID's zone or `floating`. 1 with that instant, or 0 for an item
 * naming none. */
int fzn_item_recurrence_id(const uint8_t *body, size_t len, int task, const fzn_tz_t *floating, int64_t *at);

/* CANCELLED, sec 1661: whether an event's or (with `task`) a task's STATUS
 * is CANCELLED, as an organiser's cancellation and an occurrence called
 * off say (RFC 5545 3.8.1.11). Such an item rings no alarm. */
int fzn_item_cancelled(const uint8_t *body, size_t len, int task);

/* Whether a series' occurrence starting at `start` was moved out of it:
 * nonzero leaves it out. */
typedef int (*fzn_item_moved_fn)(void *ctx, int64_t start);

/* As `fzn_item_occurrences` and `fzn_alarm_next`, each occurrence `moved`
 * names left out as an EXDATE's is; `moved` NULL for none. */
size_t fzn_item_occurrences_except(const uint8_t *body, size_t len, int task, const fzn_tz_t *floating,
                                   int64_t from, int64_t to, fzn_item_moved_fn moved, void *moved_ctx,
                                   fzn_item_occurrence_fn fn, void *ctx);
int fzn_alarm_next_except(const uint8_t *body, size_t len, int task, const fzn_tz_t *floating, int64_t after,
                          fzn_item_moved_fn moved, void *moved_ctx, int64_t *fire, size_t *which);

/* A TASK's DUE INSTANT, sec 1642: its DUE placed in its zone, a date at
 * its midnight. 1, or 0 for a task with no due day that reads. */
int fzn_task_due(const uint8_t *body, size_t len, const fzn_tz_t *floating, int64_t *due);

/* AN ADDRESS-BOOK ENTRY's BIRTHDAY on the calendar, sec 1648: its BDAY
 * (`19850412`, `1985-04-12`, or with no year `--0412`, `--04-12`; a time
 * after it passed over) as a whole day each year that overlaps [`from`,
 * `to`), in order -- none before the year of birth where it is given, and
 * the 29th of February on the 28th in a year without one. Placed at
 * midnight in `floating`. How many were told. */
size_t fzn_person_birthdays(const uint8_t *body, size_t len, const fzn_tz_t *floating, int64_t from, int64_t to,
                            fzn_item_occurrence_fn fn, void *ctx);

/* A REPEATING TASK DONE, sec 1647: moved to its next occurrence and kept
 * open, as a to-do list does -- its rule walked from its START, or else
 * its DUE, to the occurrence after it; START and DUE moved by the whole
 * days between, each keeping its time of day and its zone; a COUNT one
 * less; STATUS NEEDS-ACTION and no COMPLETED. 1 with the body in `out`
 * (built in `scratch`); 0 where there is nothing to move to -- no rule,
 * nothing to walk it from, a rule not read here, or one that has ended --
 * and the task is marked done as one that does not repeat; -1 for no
 * room. */
int fzn_task_advance(const uint8_t *body, size_t len, uint8_t *scratch, size_t scratch_cap, uint8_t *out, size_t cap,
                     size_t *out_len);

/* AN ALARM DISMISSED, or PUT OFF, sec 1665 (RFC 9074): each of the item's
 * alarms acknowledged at `now` -- what it rang for up to then does not
 * ring again -- and a snooze alarm that has rung taken away. With `until`
 * after `now`, a snooze alarm added that rings then, RELATED-TO each alarm
 * put off by its UID; an alarm with none is given `UID_STEM-N`. Every
 * other field kept. 1 with the item in `out`, 0 where the item does not
 * read or does not fit, -1 where it has no alarm to put off. */
int fzn_alarm_put_off(const uint8_t *body, size_t len, int task, int64_t now, int64_t until, const char *uid_stem,
                      uint8_t *scratch, size_t scratch_cap, uint8_t *out, size_t cap, size_t *out_len);

/* ONE OCCURRENCE OF A REPEATING EVENT SKIPPED, sec 1670: the occurrence
 * starting at instant `at` -- as `fzn_item_occurrences` gives it -- left
 * out by an EXDATE written as its start is, the wall-clock time in the
 * start's TZID, a date for an all-day one, so the event's own zone rules
 * which day it was. Every other field kept. 1 with the event in `out`
 * (built in `scratch`); 0 where no occurrence starts at `at`, or it is
 * left out already; -1 for an event with no rule and no RDATE, which
 * nothing is skipped of; -2 where the event does not read or fit. */
int fzn_item_skip(const uint8_t *body, size_t len, const fzn_tz_t *floating, int64_t at, uint8_t *scratch,
                  size_t scratch_cap, uint8_t *out, size_t cap, size_t *out_len);

/* ONE OCCURRENCE OF A REPEATING EVENT MADE ITS OWN, sec 1684: the
 * occurrence starting at `at`, as `fzn_item_skip` finds it, written as an
 * event of its own that stands in for it (sec 1660) -- the series' UID, a
 * RECURRENCE-ID and a start both written as the start is, its end moved
 * by as much, and no rule, RDATE, EXDATE or EXRULE. Every other field
 * kept, so it is the series' until it is edited. 1 with it in `out`
 * (built in `scratch`); 0 where no occurrence starts at `at`, or it is
 * left out; -1 for an event that does not repeat; -2 where it does not
 * read or fit; -3 for a series with no UID, which nothing could name it
 * by. */
int fzn_item_detach(const uint8_t *body, size_t len, const fzn_tz_t *floating, int64_t at, uint8_t *scratch,
                    size_t scratch_cap, uint8_t *out, size_t cap, size_t *out_len);

/* A REPEATING EVENT SPLIT AT ONE OCCURRENCE, sec 1685: "this and every
 * later one". `head` is the series ending before the occurrence starting
 * at `at` -- its RRULE's COUNT dropped and an UNTIL written just before,
 * its RDATEs and EXDATEs from then on dropped. `tail` is a series of its
 * own from that occurrence: its start (and its DTEND, moved as far) the
 * occurrence's, its COUNT less the occurrences before, the RDATEs and
 * EXDATEs from then on, and the series' UID with `-R` and the start's
 * value after it (none for a series with none). 1 with both, each built
 * in `scratch` in turn; 0 where no occurrence starts at `at`, or it is
 * left out; -1 for an event that does not repeat; -2 where it does not
 * read or fit; -4 at the first occurrence, which is every one. */
int fzn_item_split(const uint8_t *body, size_t len, const fzn_tz_t *floating, int64_t at, uint8_t *scratch,
                   size_t scratch_cap, uint8_t *head, size_t head_cap, size_t *head_len, uint8_t *tail,
                   size_t tail_cap, size_t *tail_len);

#endif /* FZN_PIM_ALARM_H */
