/* When an alarm fires: pim/alarm.h, sec 1630. */
#include "alarm.h"
#include "content_line.h"
#include "event.h"
#include "item.h"
#include "recur.h"
#include "task.h"

#include <string.h>

/* WALKED THIS FAR at most for one alarm: a rule's occurrences past it are
 * past any alarm a person is waiting on. */
#define OCCURRENCES_MAX 100000u

int fzn_alarm_duration(const uint8_t *t, size_t n, int64_t *seconds)
{
	size_t i = 0;
	int negative = 0, in_time = 0, any = 0;
	int64_t total = 0;

	if (!t || !seconds)
		return 0;
	if (i < n && (t[i] == '+' || t[i] == '-'))
		negative = t[i++] == '-';
	if (i == n || t[i++] != 'P')
		return 0;
	while (i < n) {
		int64_t v = 0;
		size_t start;

		if (t[i] == 'T') {
			if (in_time)
				return 0;
			in_time = 1;
			i++;
			continue;
		}
		for (start = i; i < n && t[i] >= '0' && t[i] <= '9' && i - start < 9u; i++)
			v = (v * 10) + (t[i] - '0');
		if (i == start || i == n)
			return 0;
		switch (t[i++]) {
		case 'W':
			if (in_time)
				return 0;
			total += v * 604800;
			break;
		case 'D':
			if (in_time)
				return 0;
			total += v * 86400;
			break;
		case 'H':
			if (!in_time)
				return 0;
			total += v * 3600;
			break;
		case 'M':
			if (!in_time)
				return 0;
			total += v * 60;
			break;
		case 'S':
			if (!in_time)
				return 0;
			total += v;
			break;
		default:
			return 0;
		}
		any = 1;
	}
	if (!any)
		return 0;
	*seconds = negative ? -total : total;
	return 1;
}

/* A time's wall-clock seconds, as if its zone were UTC; `*utc` 1 where it
 * ends `Z`. */
static int wall_of(const fzn_content_time_t *t, int64_t *wall)
{
	fzn_content_time_t u = *t;

	u.has_time = 1;
	u.utc = 1;
	*wall = (int64_t)(fzn_content_time_utc_ms(&u) / 1000u);
	return *wall != 0 || (t->year == 1970u && t->month == 1u && t->day == 1u);
}

/* A wall-clock time in `tzid` (empty for the caller's floating zone, or
 * UTC where it ends `Z`) as an instant. */
static int64_t instant(const fzn_content_time_t *t, int64_t wall, const uint8_t *tzid, size_t tzid_len,
                       const fzn_tz_t *floating)
{
	char name[130];
	fzn_tz_t zone;
	int64_t at;

	if (t->utc)
		return wall;
	if (tzid_len && tzid_len < sizeof(name)) {
		memcpy(name, tzid, tzid_len);
		name[tzid_len] = '\0';
		if (fzn_tz_load(name, &zone) == FZN_TZ_OK) {
			at = fzn_tz_to_utc(&zone, wall);
			fzn_tz_free(&zone);
			return at;
		}
	}
	return floating ? fzn_tz_to_utc(floating, wall) : wall;
}

struct item {
	const uint8_t *start, *start_tz, *end, *end_tz, *rule, *duration;
	size_t start_len, start_tz_len, end_len, end_tz_len, rule_len, duration_len;
};

static int read_item(const uint8_t *body, size_t len, int task, struct item *it)
{
	fzn_item_field_t f;
	size_t i;

	memset(it, 0, sizeof(*it));
	for (i = 0; fzn_item_field(body, len, i, &f); i++) {
		int k = f.kind;

		if ((!task && k == FZN_EVENT_START) || (task && k == FZN_TASK_START)) {
			it->start = f.value;
			it->start_len = f.value_len;
			it->start_tz = f.type;
			it->start_tz_len = f.type_len;
		} else if ((!task && k == FZN_EVENT_END) || (task && k == FZN_TASK_DUE)) {
			it->end = f.value;
			it->end_len = f.value_len;
			it->end_tz = f.type;
			it->end_tz_len = f.type_len;
		} else if ((!task && k == FZN_EVENT_RULE) || (task && k == FZN_TASK_RULE)) {
			it->rule = f.value;
			it->rule_len = f.value_len;
		} else if (!task && k == FZN_EVENT_DURATION) {
			it->duration = f.value;
			it->duration_len = f.value_len;
		}
	}
	return fzn_item_valid(body, len);
}

/* Whether the occurrence at wall-clock `wall` is one an EXDATE removes. */
static int excluded(const uint8_t *body, size_t len, int task, int64_t wall)
{
	fzn_item_field_t f;
	size_t i, at, start;

	if (task)
		return 0;
	for (i = 0; fzn_item_field(body, len, i, &f); i++) {
		if (f.kind != FZN_EVENT_EXDATE)
			continue;
		/* A LIST, comma-separated, each a date or a date-time. */
		for (at = 0, start = 0; at <= f.value_len; at++) {
			fzn_content_time_t t;
			int64_t w;

			if (at < f.value_len && f.value[at] != ',')
				continue;
			if (fzn_content_line_time(f.value + start, at - start, &t) && wall_of(&t, &w)) {
				if (t.has_time ? w == wall : w == wall - (wall % 86400))
					return 1;
			}
			start = at + 1u;
		}
	}
	return 0;
}

/* One alarm's TRIGGER: an offset and which end it counts from, or an
 * absolute instant. 1, or 0 for an alarm with none that reads. */
static int trigger_of(const uint8_t *lines, size_t n, int *absolute, int64_t *value, int *from_end)
{
	static uint8_t buf[4096];
	size_t at = 0;

	*absolute = 0;
	*from_end = 0;
	while (at < n) {
		fzn_content_line_t l;
		size_t from = at, sub = 0;

		while (at < n && lines[at] != '\n')
			at++;
		if (fzn_content_line_next(lines + from, at - from, &sub, buf, sizeof(buf), &l) == FZN_CONTENT_LINE_OK
		    && fzn_content_line_is(&l, "TRIGGER")) {
			const fzn_content_param_t *rel = fzn_content_line_param(&l, "RELATED");
			const fzn_content_param_t *val = fzn_content_line_param(&l, "VALUE");
			const uint8_t *v;
			size_t vn, k = 0;
			fzn_content_time_t t;

			if (val && fzn_content_line_param_value(val, &k, &v, &vn) && vn == 9u && !memcmp(v, "DATE-TIME", 9u)) {
				if (!fzn_content_line_time(l.value, l.value_len, &t) || !t.utc || !wall_of(&t, value))
					return 0;
				*absolute = 1;
				return 1;
			}
			k = 0;
			if (rel && fzn_content_line_param_value(rel, &k, &v, &vn) && vn == 3u && !memcmp(v, "END", 3u))
				*from_end = 1;
			return fzn_alarm_duration(l.value, l.value_len, value);
		}
		at++;
	}
	return 0;
}

int fzn_alarm_next(const uint8_t *body, size_t len, int task, const fzn_tz_t *floating, int64_t after,
                   int64_t *fire, size_t *which)
{
	struct item it;
	fzn_item_field_t f;
	fzn_content_time_t start, end, t;
	int64_t start_wall = 0, length = 0, best = 0;
	size_t i, alarm = 0;
	int have_start, have_end, found = 0;

	if (!fire || !which || !read_item(body, len, task, &it))
		return 0;
	have_start = it.start && fzn_content_line_time(it.start, it.start_len, &start) && wall_of(&start, &start_wall);
	have_end = it.end && fzn_content_line_time(it.end, it.end_len, &end);
	/* THE LENGTH a RELATED=END alarm adds: the end less the start, or
	 * the event's DURATION. A task's due day stands alone. */
	if (have_start && have_end && !task) {
		int64_t end_wall;

		if (wall_of(&end, &end_wall))
			length = instant(&end, end_wall, it.end_tz, it.end_tz_len, floating)
			         - instant(&start, start_wall, it.start_tz, it.start_tz_len, floating);
	} else if (have_start && it.duration) {
		(void)fzn_alarm_duration(it.duration, it.duration_len, &length);
	}
	for (i = 0; fzn_item_field(body, len, i, &f); i++) {
		int absolute, from_end;
		int64_t value, at = 0;

		if (f.kind != (task ? FZN_TASK_ALARM : FZN_EVENT_ALARM))
			continue;
		alarm++;
		if (!trigger_of(f.value, f.value_len, &absolute, &value, &from_end))
			continue;
		if (absolute) {
			at = value;
		} else if (task && from_end) {
			/* A TASK's END IS ITS DUE DAY. */
			int64_t due_wall;

			if (!have_end || !wall_of(&end, &due_wall))
				continue;
			at = instant(&end, due_wall, it.end_tz, it.end_tz_len, floating) + value;
			if (at <= after)
				continue;
		} else if (have_start) {
			/* EACH OCCURRENCE in turn, the first whose alarm is after. */
			fzn_recur_rule_t r;
			fzn_recur_walk_t w;
			size_t n = 0;
			int walked = it.rule && fzn_recur_parse(it.rule, it.rule_len, &r) == FZN_RECUR_OK
			             && fzn_recur_begin(&w, &r, &start) == FZN_RECUR_OK;

			at = 0;
			for (;;) {
				int64_t wall, when;

				if (walked) {
					if (n++ >= OCCURRENCES_MAX || !fzn_recur_next(&w, &t))
						break;
				} else {
					if (n++)
						break;
					t = start;
				}
				if (!wall_of(&t, &wall) || excluded(body, len, task, wall))
					continue;
				when = instant(&t, wall, it.start_tz, it.start_tz_len, floating) + value
				       + (from_end ? length : 0);
				if (when > after) {
					at = when;
					break;
				}
			}
			if (!at)
				continue;
		} else {
			continue;
		}
		if (at > after && (!found || at < best)) {
			best = at;
			*which = alarm - 1u;
			found = 1;
		}
	}
	if (found)
		*fire = best;
	return found;
}

/* ---- occurrences, sec 1637 ----------------------------------------------- */

size_t fzn_item_occurrences(const uint8_t *body, size_t len, int task, const fzn_tz_t *floating, int64_t from,
                            int64_t to, fzn_item_occurrence_fn fn, void *ctx)
{
	struct item it;
	fzn_content_time_t anchor, end, t;
	const uint8_t *tz;
	size_t tz_len, n = 0, told = 0;
	int64_t anchor_wall, length = 0;
	fzn_recur_rule_t r;
	fzn_recur_walk_t w;
	int walked, all_day;

	if (!fn || from >= to || !read_item(body, len, task, &it))
		return 0;
	/* WHEN IT IS: an event's start; a task's start, or else its due day. */
	if (it.start && fzn_content_line_time(it.start, it.start_len, &anchor) && wall_of(&anchor, &anchor_wall)) {
		tz = it.start_tz;
		tz_len = it.start_tz_len;
	} else if (task && it.end && fzn_content_line_time(it.end, it.end_len, &anchor) && wall_of(&anchor, &anchor_wall)) {
		tz = it.end_tz;
		tz_len = it.end_tz_len;
		it.start = NULL;
	} else {
		return 0;
	}
	all_day = !anchor.has_time;
	/* HOW LONG: an event's end less its start, or its DURATION; a day for
	 * an all-day one that says neither; a task is an instant, or its day. */
	if (!task && it.end && fzn_content_line_time(it.end, it.end_len, &end)) {
		int64_t end_wall;

		if (wall_of(&end, &end_wall))
			length = instant(&end, end_wall, it.end_tz, it.end_tz_len, floating)
			         - instant(&anchor, anchor_wall, tz, tz_len, floating);
	} else if (!task && it.duration) {
		(void)fzn_alarm_duration(it.duration, it.duration_len, &length);
	}
	if (length <= 0 && all_day)
		length = 86400;
	if (length < 0)
		length = 0;
	walked = it.rule && it.start && fzn_recur_parse(it.rule, it.rule_len, &r) == FZN_RECUR_OK
	         && fzn_recur_begin(&w, &r, &anchor) == FZN_RECUR_OK;
	for (;;) {
		int64_t wall, start;

		if (walked) {
			if (n++ >= OCCURRENCES_MAX || !fzn_recur_next(&w, &t))
				break;
		} else {
			if (n++)
				break;
			t = anchor;
		}
		if (!wall_of(&t, &wall))
			continue;
		start = instant(&t, wall, tz, tz_len, floating);
		/* A RULE WALKS FORWARD: past the window, nothing later is in it. */
		if (start >= to)
			break;
		if (excluded(body, len, task, wall) || start + (length ? length : 1) <= from)
			continue;
		told++;
		if (fn(ctx, start, start + length, all_day))
			break;
	}
	return told;
}

/* ---- a task's due instant, sec 1642 -------------------------------------- */

int fzn_task_due(const uint8_t *body, size_t len, const fzn_tz_t *floating, int64_t *due)
{
	struct item it;
	fzn_content_time_t t;
	int64_t wall;

	if (!due || !read_item(body, len, 1, &it) || !it.end || !fzn_content_line_time(it.end, it.end_len, &t)
	    || !wall_of(&t, &wall))
		return 0;
	*due = instant(&t, wall, it.end_tz, it.end_tz_len, floating);
	return 1;
}
