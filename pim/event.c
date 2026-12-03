/* A calendar event: pim/event.h, sec 1626. Apart from pim/event_ical.c, so
 * the notes' shape check links no iCalendar. */
#include "event.h"

const char *const fzn_event_kind_names[FZN_EVENT_KIND_NAMES] = {
	"", "start", "end", "duration", "rule", "location", "description", "status", "uid", "organizer", "attendee",
	"url", "exdate", "rdate", "alarm", "other"
};

int fzn_event_kind_known(int kind)
{
	return kind >= FZN_EVENT_START && kind <= FZN_EVENT_OTHER;
}

int fzn_event_valid(const uint8_t *body, size_t len)
{
	fzn_item_field_t f;
	size_t i;

	if (!fzn_item_valid(body, len))
		return 0;
	/* AN EVENT HAS A START: without one it is on no day at all. */
	for (i = 0; fzn_item_field(body, len, i, &f); i++)
		if (f.kind == FZN_EVENT_START)
			return 1;
	return 0;
}
