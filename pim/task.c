/* A task: pim/task.h, sec 1629. Apart from pim/task_ical.c, so the notes'
 * shape check links no iCalendar. */
#include "task.h"

#include <stdio.h>
#include <string.h>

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

int fzn_task_done(const uint8_t *body, size_t len)
{
	fzn_item_field_t f;
	size_t i;

	for (i = 0; fzn_item_field(body, len, i, &f); i++)
		if (f.kind == FZN_TASK_STATUS)
			return f.value_len == 9u && !memcmp(f.value, "COMPLETED", 9u);
	return 0;
}

int fzn_task_priority(const uint8_t *body, size_t len)
{
	fzn_item_field_t f;
	size_t i;

	for (i = 0; fzn_item_field(body, len, i, &f); i++)
		if (f.kind == FZN_TASK_PRIORITY)
			return f.value_len == 1u && f.value[0] >= '1' && f.value[0] <= '9' ? f.value[0] - '0' : 0;
	return 0;
}

/* `now` as `YYYYMMDDTHHMMSSZ`, from days since 1970 (Howard Hinnant's
 * civil_from_days), no locale and no libc time. */
static void utc_stamp(int64_t now, char out[17])
{
	const int64_t days = now / 86400, secs = now % 86400;
	const int64_t z = days + 719468, era = z / 146097;
	const int64_t doe = z - era * 146097;
	const int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
	const int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
	const int64_t mp = (5 * doy + 2) / 153;
	const int64_t d = doy - (153 * mp + 2) / 5 + 1;
	const int64_t m = mp < 10 ? mp + 3 : mp - 9;
	const int64_t y = yoe + era * 400 + (m <= 2);

	(void)snprintf(out, 17u, "%04d%02d%02dT%02d%02d%02dZ", (int)y, (int)m, (int)d, (int)(secs / 3600),
	               (int)((secs / 60) % 60), (int)(secs % 60));
}

int fzn_task_mark(const uint8_t *body, size_t len, int done, int64_t now, uint8_t *scratch, size_t scratch_cap,
                  uint8_t *out, size_t cap, size_t *out_len)
{
	fzn_item_builder_t b;
	fzn_item_field_t f;
	char when[17];
	size_t i;

	if (!fzn_item_valid(body, len) || !out_len || now < 0)
		return 0;
	fzn_item_begin(&b, scratch, scratch_cap);
	for (i = 0; fzn_item_field(body, len, i, &f); i++)
		if (f.kind != FZN_TASK_STATUS && f.kind != FZN_TASK_COMPLETED)
			fzn_item_add(&b, f.kind, f.pref, f.type, f.type_len, f.value, f.value_len);
	if (done) {
		utc_stamp(now, when);
		fzn_item_add(&b, FZN_TASK_STATUS, 0u, NULL, 0u, (const uint8_t *)"COMPLETED", 9u);
		fzn_item_add(&b, FZN_TASK_COMPLETED, 0u, NULL, 0u, (const uint8_t *)when, 16u);
	} else {
		fzn_item_add(&b, FZN_TASK_STATUS, 0u, NULL, 0u, (const uint8_t *)"NEEDS-ACTION", 12u);
	}
	return fzn_item_finish(&b, out, cap, out_len);
}
