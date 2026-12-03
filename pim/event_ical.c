/* iCalendar in and out for a calendar event: pim/event.h, sec 1626 -- a
 * VEVENT's table for pim/ical.h's reader and writer (sec 1629). */
#include "event.h"

static const fzn_ical_map_t EVENT_MAP[] = {
	{ "DTSTART", FZN_EVENT_START, 0, 1, 0 },        { "DTEND", FZN_EVENT_END, 0, 1, 0 },
	{ "DURATION", FZN_EVENT_DURATION, 0, 0, 0 },     { "RRULE", FZN_EVENT_RULE, 0, 0, 0 },
	{ "LOCATION", FZN_EVENT_LOCATION, 1, 0, 0 },     { "DESCRIPTION", FZN_EVENT_DESCRIPTION, 1, 0, 0 },
	{ "STATUS", FZN_EVENT_STATUS, 0, 0, 0 },         { "UID", FZN_EVENT_UID, 0, 0, 0 },
	{ "ORGANIZER", FZN_EVENT_ORGANIZER, 0, 0, 1 },   { "ATTENDEE", FZN_EVENT_ATTENDEE, 0, 0, 1 },
	{ "URL", FZN_EVENT_URL, 0, 0, 0 },               { "EXDATE", FZN_EVENT_EXDATE, 0, 1, 0 },
	{ "RDATE", FZN_EVENT_RDATE, 0, 1, 0 },
};

const fzn_ical_component_t fzn_event_ical = { "VEVENT", EVENT_MAP, sizeof(EVENT_MAP) / sizeof(EVENT_MAP[0]),
	                                      FZN_EVENT_ALARM, FZN_EVENT_OTHER, fzn_event_valid };

int fzn_event_from_ical(const uint8_t *ics, size_t len, fzn_event_take_fn take, void *ctx,
                        fzn_event_refused_fn refused, void *refused_ctx)
{
	return fzn_ical_from(&fzn_event_ical, ics, len, take, ctx, refused, refused_ctx);
}

int fzn_event_to_ical(const uint8_t *summary, size_t summary_len, const uint8_t *labels, size_t labels_len,
                      const uint8_t *body, size_t body_len, char *out, size_t cap, size_t *len)
{
	return fzn_ical_to(&fzn_event_ical, summary, summary_len, labels, labels_len, body, body_len, out, cap, len);
}
