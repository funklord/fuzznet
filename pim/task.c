/* A task: pim/task.h, sec 1629. Apart from pim/task_ical.c, so the notes'
 * shape check links no iCalendar. */
#include "task.h"

const char *const fzn_task_kind_names[FZN_TASK_KIND_NAMES] = {
	"", "due", "start", "completed", "status", "priority", "percent", "rule", "description", "location", "uid",
	"url", "alarm", "other"
};

int fzn_task_kind_known(int kind)
{
	return kind >= FZN_TASK_DUE && kind <= FZN_TASK_OTHER;
}

int fzn_task_valid(const uint8_t *body, size_t len)
{
	return fzn_item_valid(body, len);
}
