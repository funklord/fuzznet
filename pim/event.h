/*
 * A CALENDAR EVENT, project.md sec 1626: kept as a note of the EVENT type
 * (notes/note.h), the holder's one item store (sec 1616) after the address
 * book. The note's title is the event's summary, its labels the event's
 * categories, and its text the event's fields -- an item, `pim/item.h`,
 * with the kinds below.
 *
 * A START, END, EXDATE or RDATE keeps its value as iCalendar writes it
 * (`20250310T090000`, `20250310T090000Z`, `20250310`) and its TZID as the
 * field's type, so the time is the wall-clock time the organiser meant and
 * the zone turns it into an instant where one is wanted (`pim/tz.h`); a
 * RULE is an RRULE's value (`pim/recur.h`). An ALARM keeps a VALARM's
 * lines whole, one a line. A property this build does not map is kept as
 * OTHER, its head and value as written, and written back as it came.
 *
 * iCalendar (RFC 5545) is read in and written out here: one event per
 * VEVENT. A VTIMEZONE is not kept -- a TZID names an IANA zone, which the
 * host's own data describes (sec 1620) -- and a calendar's VTODO and
 * VJOURNAL are other items' (KNotes' journals are notes, sec 429).
 */
#ifndef FZN_PIM_EVENT_H
#define FZN_PIM_EVENT_H

#include "item.h"

#include <stddef.h>
#include <stdint.h>

enum fzn_event_field_kind {
	FZN_EVENT_START = 1,
	FZN_EVENT_END = 2,
	FZN_EVENT_DURATION = 3,
	FZN_EVENT_RULE = 4,
	FZN_EVENT_LOCATION = 5,
	FZN_EVENT_DESCRIPTION = 6,
	FZN_EVENT_STATUS = 7,
	FZN_EVENT_UID = 8,
	FZN_EVENT_ORGANIZER = 9,
	FZN_EVENT_ATTENDEE = 10,
	FZN_EVENT_URL = 11,
	FZN_EVENT_EXDATE = 12,
	FZN_EVENT_RDATE = 13,
	FZN_EVENT_ALARM = 14,
	FZN_EVENT_OTHER = 15
};

/* The kinds an event writes; a builder refuses the rest. And their names,
 * as an event's lines write them (`pim/item_lines.h`), [0] unused. */
int fzn_event_kind_known(int kind);
#define FZN_EVENT_KIND_NAMES 16u
extern const char *const fzn_event_kind_names[FZN_EVENT_KIND_NAMES];

/* Whether `len` bytes are an event: one item, with a start. */
int fzn_event_valid(const uint8_t *body, size_t len);

typedef enum fzn_event_refusal {
	FZN_EVENT_UNPARSED = 1, /* no start, no END, a line not in the grammar */
	FZN_EVENT_TOO_LONG = 2  /* a line or a value past what an item holds */
} fzn_event_refusal_t;

/* One event read: its summary, its categories NUL-separated, its body.
 * Return nonzero to stop. */
typedef int (*fzn_event_take_fn)(void *ctx, const uint8_t *summary, size_t summary_len, const uint8_t *labels,
                                 size_t labels_len, const uint8_t *body, size_t body_len);
typedef void (*fzn_event_refused_fn)(void *ctx, fzn_event_refusal_t why, const uint8_t *summary,
                                     size_t summary_len);

/* Each VEVENT of `len` bytes of iCalendar, taken or refused; 1, or 0 when
 * `take` stopped it. */
int fzn_event_from_ical(const uint8_t *ics, size_t len, fzn_event_take_fn take, void *ctx,
                        fzn_event_refused_fn refused, void *refused_ctx);

/* An event as one VEVENT, BEGIN to END, CRLF lines folded at 75 octets --
 * the caller wraps it in a VCALENDAR: 1 with `*len` bytes in `out`,
 * NUL-terminated, or 0 when it does not fit or the body is not an event. */
int fzn_event_to_ical(const uint8_t *summary, size_t summary_len, const uint8_t *labels, size_t labels_len,
                      const uint8_t *body, size_t body_len, char *out, size_t cap, size_t *len);

#endif /* FZN_PIM_EVENT_H */
