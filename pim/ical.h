/*
 * AN iCALENDAR COMPONENT READ AND WRITTEN, project.md sec 1629: what an
 * event (VEVENT, sec 1626) and a task (VTODO) share -- one reader and one
 * writer, each item type a table saying which property is which of its
 * kinds. Through `pim/content_line.h`, iCalendar's strict reader.
 *
 * A mapped property's value is kept unescaped where it is TEXT, as written
 * otherwise; a time keeps its TZID as the field's type; a property whose
 * parameters matter (an organiser's CN) keeps them whole as the type. A
 * VALARM keeps its lines. Anything else -- a property not in the table, or
 * one with a parameter not read -- is kept as the type's OTHER, head and
 * value as written, and written back as it came.
 */
#ifndef FZN_PIM_ICAL_H
#define FZN_PIM_ICAL_H

#include "item.h"

#include <stddef.h>
#include <stdint.h>

/* One property an item type maps: its name, the kind it is, and how its
 * value is kept (`text` unescaped; `zoned` a time with its TZID as the
 * type; `params` its parameters kept whole as the type). */
typedef struct fzn_ical_map {
	const char *name;
	int kind, text, zoned, params;
} fzn_ical_map_t;

/* An item type's component: its name (`VEVENT`), its table, the kinds its
 * alarm and its anything-else are kept as, and whether a body is one of it
 * (`valid`, NULL for any item). */
typedef struct fzn_ical_component {
	const char *name;
	const fzn_ical_map_t *map;
	size_t n_map;
	int alarm, other;
	int (*valid)(const uint8_t *body, size_t len);
} fzn_ical_component_t;

typedef enum fzn_ical_refusal {
	FZN_ICAL_UNPARSED = 1, /* not valid, no END, a line not in the grammar */
	FZN_ICAL_TOO_LONG = 2  /* a line or a value past what an item holds */
} fzn_ical_refusal_t;

/* One item read: its SUMMARY, its CATEGORIES NUL-separated, its body.
 * Return nonzero to stop. */
/* `left_out`: how many inline attachments and images (ATTACH, IMAGE) were
 * past what an item holds and left out, the rest kept (sec 1700). */
typedef int (*fzn_ical_take_fn)(void *ctx, const uint8_t *summary, size_t summary_len, const uint8_t *labels,
                                size_t labels_len, const uint8_t *body, size_t body_len, size_t left_out);
typedef void (*fzn_ical_refused_fn)(void *ctx, fzn_ical_refusal_t why, const uint8_t *summary,
                                    size_t summary_len);

/* Each of `c`'s components in `len` bytes of iCalendar, taken or refused;
 * 1, or 0 when `take` stopped it. Other components are passed over. */
int fzn_ical_from(const fzn_ical_component_t *c, const uint8_t *ics, size_t len, fzn_ical_take_fn take, void *ctx,
                  fzn_ical_refused_fn refused, void *refused_ctx);

/* An item as one of `c`'s components, BEGIN to END, CRLF lines folded --
 * the caller wraps it in a VCALENDAR: 1 with `*len` bytes in `out`,
 * NUL-terminated, or 0 when it does not fit or the body is not one. */
int fzn_ical_to(const fzn_ical_component_t *c, const uint8_t *summary, size_t summary_len, const uint8_t *labels,
                size_t labels_len, const uint8_t *body, size_t body_len, char *out, size_t cap, size_t *len);

#endif /* FZN_PIM_ICAL_H */
