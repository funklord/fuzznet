/*
 * A TASK, project.md sec 1629: kept as a note of the TASK type
 * (notes/note.h), beside events in the one item store (sec 1616). The
 * note's title is the task's summary, its labels its categories, and its
 * text an item (`pim/item.h`) with the kinds below. A task needs no date:
 * a to-do with no due day is still one.
 *
 * Times keep their wall-clock values and TZIDs as an event's do (sec
 * 1626); a COMPLETED time is UTC by RFC 5545. iCalendar's VTODO is read in
 * and written out through `pim/ical.h`.
 */
#ifndef FZN_PIM_TASK_H
#define FZN_PIM_TASK_H

#include "item.h"
#include "ical.h"

#include <stddef.h>
#include <stdint.h>

enum fzn_task_field_kind {
	FZN_TASK_DUE = 1,
	FZN_TASK_START = 2,
	FZN_TASK_COMPLETED = 3,
	FZN_TASK_STATUS = 4,      /* NEEDS-ACTION, IN-PROCESS, COMPLETED, CANCELLED */
	FZN_TASK_PRIORITY = 5,    /* 1 highest to 9, 0 none */
	FZN_TASK_PERCENT = 6,
	FZN_TASK_RULE = 7,
	FZN_TASK_DESCRIPTION = 8,
	FZN_TASK_LOCATION = 9,
	FZN_TASK_UID = 10,
	FZN_TASK_URL = 11,
	FZN_TASK_ALARM = 12,
	FZN_TASK_OTHER = 13
};

int fzn_task_kind_known(int kind);
#define FZN_TASK_KIND_NAMES 14u
extern const char *const fzn_task_kind_names[FZN_TASK_KIND_NAMES];

/* Whether `len` bytes are a task: one item. */
int fzn_task_valid(const uint8_t *body, size_t len);

/* WHETHER IT IS DONE, sec 1641: its STATUS says COMPLETED. */
int fzn_task_done(const uint8_t *body, size_t len);

/* ITS PRIORITY, sec 1668: PRIORITY's 1 (highest) to 9, or 0 for none or
 * one that is no such number. */
int fzn_task_priority(const uint8_t *body, size_t len);

/* ITS PARENT, sec 1669: the UID a `RELATED-TO` names, its RELTYPE PARENT
 * or none (RFC 5545's default) -- kept as an OTHER line. 1 with the UID
 * in `*uid`, or 0 for a task with none. */
int fzn_task_parent(const uint8_t *body, size_t len, const uint8_t **uid, size_t *uid_len);

/* MARKED DONE, or not, sec 1641: `body` with its STATUS and COMPLETED
 * fields replaced -- STATUS COMPLETED and COMPLETED at `now` (seconds since
 * 1970 UTC) when `done`, STATUS NEEDS-ACTION and no COMPLETED when not --
 * every other field kept in its order, built in `scratch`. 1 with
 * `*out_len`, or 0 for a body that is no item or no room. */
int fzn_task_mark(const uint8_t *body, size_t len, int done, int64_t now, uint8_t *scratch, size_t scratch_cap,
                  uint8_t *out, size_t cap, size_t *out_len);

/* VTODO as `pim/ical.h` reads and writes it, and the two calls an event
 * has, for a task. */
extern const fzn_ical_component_t fzn_task_ical;
int fzn_task_from_ical(const uint8_t *ics, size_t len, fzn_ical_take_fn take, void *ctx, fzn_ical_refused_fn refused,
                       void *refused_ctx);
int fzn_task_to_ical(const uint8_t *summary, size_t summary_len, const uint8_t *labels, size_t labels_len,
                     const uint8_t *body, size_t body_len, char *out, size_t cap, size_t *len);

#endif /* FZN_PIM_TASK_H */
