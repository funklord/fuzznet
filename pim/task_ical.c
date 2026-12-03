/* iCalendar in and out for a task: pim/task.h, sec 1629 -- a VTODO's table
 * for pim/ical.h's reader and writer. */
#include "task.h"

static const fzn_ical_map_t TASK_MAP[] = {
	{ "DUE", FZN_TASK_DUE, 0, 1, 0 },              { "DTSTART", FZN_TASK_START, 0, 1, 0 },
	{ "COMPLETED", FZN_TASK_COMPLETED, 0, 1, 0 },  { "STATUS", FZN_TASK_STATUS, 0, 0, 0 },
	{ "PRIORITY", FZN_TASK_PRIORITY, 0, 0, 0 },    { "PERCENT-COMPLETE", FZN_TASK_PERCENT, 0, 0, 0 },
	{ "RRULE", FZN_TASK_RULE, 0, 0, 0 },           { "DESCRIPTION", FZN_TASK_DESCRIPTION, 1, 0, 0 },
	{ "LOCATION", FZN_TASK_LOCATION, 1, 0, 0 },    { "UID", FZN_TASK_UID, 0, 0, 0 },
	{ "URL", FZN_TASK_URL, 0, 0, 0 },
};

const fzn_ical_component_t fzn_task_ical = { "VTODO", TASK_MAP, sizeof(TASK_MAP) / sizeof(TASK_MAP[0]),
	                                     FZN_TASK_ALARM, FZN_TASK_OTHER, fzn_task_valid };

int fzn_task_from_ical(const uint8_t *ics, size_t len, fzn_ical_take_fn take, void *ctx, fzn_ical_refused_fn refused,
                       void *refused_ctx)
{
	return fzn_ical_from(&fzn_task_ical, ics, len, take, ctx, refused, refused_ctx);
}

int fzn_task_to_ical(const uint8_t *summary, size_t summary_len, const uint8_t *labels, size_t labels_len,
                     const uint8_t *body, size_t body_len, char *out, size_t cap, size_t *len)
{
	return fzn_ical_to(&fzn_task_ical, summary, summary_len, labels, labels_len, body, body_len, out, cap, len);
}
