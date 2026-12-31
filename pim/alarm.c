/* When an alarm fires: pim/alarm.h, sec 1630. */
#include "alarm.h"
#include "content_line.h"
#include "event.h"
#include "item.h"
#include "recur.h"
#include "person.h"
#include "task.h"

#include <stdio.h>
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

/* THE ZONES A WALK PLACES ITS TIMES IN, sec 2222: the floating one, the caller's, and those its
 * item names, each read once for as long as the walk is. Read for each time instead, a daily event
 * of ten years was its zone's file opened four thousand times, and that at every note written.
 * No longer than the walk, so that a zone changed on this host is read at the next. */
#define ZONES_KEPT 4u
struct zones {
	const fzn_tz_t *floating;
	size_t count, turn;
	struct {
		char name[130];
		fzn_tz_t zone;
		int held; /* 0 for a name this host holds no zone by */
	} kept[ZONES_KEPT];
};

static void zones_begin(struct zones *z, const fzn_tz_t *floating)
{
	z->floating = floating;
	z->count = z->turn = 0;
}

static void zones_end(struct zones *z)
{
	size_t i;

	for (i = 0; i < z->count; i++)
		if (z->kept[i].held)
			fzn_tz_free(&z->kept[i].zone);
	z->count = 0;
}

/* The zone a TZID names, or NULL for none. */
static const fzn_tz_t *zone_of(struct zones *z, const uint8_t *tzid, size_t tzid_len)
{
	const char *tail;
	size_t i;

	for (i = 0; i < z->count; i++)
		if (strlen(z->kept[i].name) == tzid_len && !memcmp(z->kept[i].name, tzid, tzid_len))
			return z->kept[i].held ? &z->kept[i].zone : NULL;
	/* AN ITEM OF MORE ZONES THAN ARE KEPT has the oldest's place taken. */
	if (z->count < ZONES_KEPT) {
		i = z->count++;
	} else {
		i = z->turn++ % ZONES_KEPT;
		if (z->kept[i].held)
			fzn_tz_free(&z->kept[i].zone);
	}
	memcpy(z->kept[i].name, tzid, tzid_len);
	z->kept[i].name[tzid_len] = '\0';
	z->kept[i].held = 0;
	/* A GLOBALLY UNIQUE TZID, sec 1667 (RFC 5545 sec 3.2.19's `/`
	 * prefix): a vendor's path ending in the zone's IANA name, as
	 * `/freeassociation.sourceforge.net/Europe/Stockholm` (Evolution,
	 * libical) or `/mozilla.org/20070129_1/Europe/Berlin`. Each
	 * shorter tail is tried, longest first, until one is a zone. */
	for (tail = z->kept[i].name; tail && !z->kept[i].held;) {
		z->kept[i].held = fzn_tz_load(tail, &z->kept[i].zone) == FZN_TZ_OK;
		tail = z->kept[i].name[0] == '/' ? strchr(tail + 1, '/') : NULL;
		if (tail)
			tail++;
	}
	return z->kept[i].held ? &z->kept[i].zone : NULL;
}

/* A wall-clock time in `tzid` (empty for the caller's floating zone, or
 * UTC where it ends `Z`) as an instant. */
static int64_t instant(const fzn_content_time_t *t, int64_t wall, const uint8_t *tzid, size_t tzid_len,
                       struct zones *zones)
{
	const fzn_tz_t *zone = NULL;

	if (t->utc)
		return wall;
	if (tzid_len && tzid_len < sizeof(zones->kept[0].name) && !memchr(tzid, '\0', tzid_len))
		zone = zone_of(zones, tzid, tzid_len);
	if (!zone)
		zone = zones->floating;
	return zone ? fzn_tz_to_utc(zone, wall) : wall;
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

/* Whether the occurrence at wall-clock `wall`, instant `at`, is one an
 * EXDATE removes. A date removes the day's; a time removes the instant it
 * names in its own zone, sec 1688 -- matched by wall clock alone, a skip
 * of 03:30 UTC took out an RDATE at 03:30 in Stockholm too. A floating
 * time, no TZID and no `Z`, is read in the floating zone, as a floating
 * RDATE is (`extra_after`), so a skip of one finds it. */
static int excluded(const uint8_t *body, size_t len, int task, struct zones *zones, int64_t wall, int64_t at)
{
	fzn_item_field_t f;
	size_t i, k, start;

	if (task)
		return 0;
	for (i = 0; fzn_item_field(body, len, i, &f); i++) {
		if (f.kind != FZN_EVENT_EXDATE)
			continue;
		/* A LIST, comma-separated, each a date or a date-time. */
		for (k = 0, start = 0; k <= f.value_len; k++) {
			fzn_content_time_t t;
			int64_t w;

			if (k < f.value_len && f.value[k] != ',')
				continue;
			if (fzn_content_line_time(f.value + start, k - start, &t) && wall_of(&t, &w)) {
				if (!t.has_time ? w == wall - (wall % 86400) : instant(&t, w, f.type, f.type_len, zones) == at)
					return 1;
			}
			start = k + 1u;
		}
	}
	return 0;
}

/* ---- the occurrence set, sec 1664 ---------------------------------------- */

/* The earliest RDATE occurrence after `after` (any, where `any`): its time,
 * wall, instant and length -- a PERIOD's own, else -1 for the item's. Each
 * value is a date, a date-time, or a PERIOD (`start/end`, `start/PT2H`),
 * placed in its own TZID, floating without one. Scanned afresh each time,
 * so an item's dates need no table, however many it gives. */
static int extra_after(const uint8_t *body, size_t len, struct zones *zones, int any, int64_t after,
                       fzn_content_time_t *out, int64_t *out_wall, int64_t *out_at, int64_t *out_len)
{
	fzn_item_field_t f;
	size_t i, at, start;
	int found = 0;

	for (i = 0; fzn_item_field(body, len, i, &f); i++) {
		if (f.kind != FZN_EVENT_RDATE)
			continue;
		for (at = 0, start = 0; at <= f.value_len; at++) {
			fzn_content_time_t t, e;
			int64_t w, when, ew, length = -1;
			size_t slash;

			if (at < f.value_len && f.value[at] != ',')
				continue;
			for (slash = start; slash < at && f.value[slash] != '/'; slash++)
				;
			if (fzn_content_line_time(f.value + start, slash - start, &t) && wall_of(&t, &w)) {
				when = instant(&t, w, f.type, f.type_len, zones);
				if (slash < at) {
					/* A PERIOD: its end, or its length. */
					const uint8_t *p = f.value + slash + 1u;
					size_t pn = at - slash - 1u;

					if (pn && p[0] == 'P') {
						if (!fzn_alarm_duration(p, pn, &length) || length < 0)
							length = -1;
					} else if (fzn_content_line_time(p, pn, &e) && wall_of(&e, &ew)) {
						length = instant(&e, ew, f.type, f.type_len, zones) - when;
						if (length < 0)
							length = -1;
					}
				}
				if ((any || when > after) && (!found || when < *out_at)) {
					*out = t;
					*out_wall = w;
					*out_at = when;
					*out_len = length;
					found = 1;
				}
			}
			start = at + 1u;
		}
	}
	return found;
}

/* AN ITEM'S OCCURRENCES IN ORDER: its start, or each its rule walks, and
 * each RDATE adds, merged by instant, one given twice given once (RFC
 * 5545 sec 3.8.5.2). A task gives no RDATE. */
struct occurrences {
	const uint8_t *body;
	size_t len;
	struct zones *zones;
	const uint8_t *tz;
	size_t tz_len;
	fzn_content_time_t anchor;
	fzn_recur_walk_t w;
	int walked, extras;
	size_t n;
	int have_rule, have_extra, extra_any;
	fzn_content_time_t rule_t, extra_t;
	int64_t rule_wall, rule_at, extra_wall, extra_at, extra_len;
	/* A UTC UNTIL on a start that is not UTC, sec 1688: ended by instant
	 * here, the walk knowing no zone. */
	int until_by_instant;
	int64_t until_at;
};

static void rule_pull(struct occurrences *o)
{
	o->have_rule = 0;
	for (;;) {
		fzn_content_time_t t;

		if (o->walked) {
			if (o->n++ >= OCCURRENCES_MAX || !fzn_recur_next(&o->w, &t))
				return;
		} else {
			if (o->n++)
				return;
			t = o->anchor;
		}
		if (!wall_of(&t, &o->rule_wall))
			continue;
		o->rule_t = t;
		o->rule_at = instant(&t, o->rule_wall, o->tz, o->tz_len, o->zones);
		/* IN ORDER, so the first past the UNTIL ends the rule. */
		if (o->until_by_instant && o->rule_at > o->until_at)
			return;
		o->have_rule = 1;
		return;
	}
}

static void extra_pull(struct occurrences *o)
{
	int64_t last = o->extra_at;

	o->have_extra = o->extras
	                && extra_after(o->body, o->len, o->zones, o->extra_any, last, &o->extra_t, &o->extra_wall,
	                               &o->extra_at, &o->extra_len);
	o->extra_any = 0;
}

static void occurrences_begin(struct occurrences *o, const uint8_t *body, size_t len, int task,
                              struct zones *zones, const fzn_content_time_t *anchor, const uint8_t *tz,
                              size_t tz_len, const uint8_t *rule, size_t rule_len)
{
	fzn_recur_rule_t r;

	memset(o, 0, sizeof(*o));
	o->body = body;
	o->len = len;
	o->zones = zones;
	o->anchor = *anchor;
	o->tz = tz;
	o->tz_len = tz_len;
	o->walked = rule && fzn_recur_parse(rule, rule_len, &r) == FZN_RECUR_OK;
	/* A UTC UNTIL IS AN INSTANT, RFC 5545 sec 3.3.10, and is how a zoned
	 * start's is written. The walk compares wall clocks, so in Stockholm
	 * an UNTIL at the last start, 08:00Z, ended the rule before that
	 * 09:00 occurrence. Compared here by instant instead, its own form
	 * kept for a date or a UTC start. */
	if (o->walked && r.has_until && r.until.utc && r.until.has_time && anchor->has_time && !anchor->utc
	    && wall_of(&r.until, &o->until_at)) {
		o->until_by_instant = 1;
		r.has_until = 0;
	}
	o->walked = o->walked && fzn_recur_begin(&o->w, &r, anchor) == FZN_RECUR_OK;
	o->extras = !task;
	o->extra_any = 1;
	rule_pull(o);
	extra_pull(o);
}

/* The next occurrence: 1 with its time, wall, instant and length (-1 for
 * the item's own), or 0 past the last. */
static int occurrences_next(struct occurrences *o, fzn_content_time_t *t, int64_t *wall, int64_t *at,
                            int64_t *length)
{
	if (o->have_rule && (!o->have_extra || o->rule_at <= o->extra_at)) {
		*t = o->rule_t;
		*wall = o->rule_wall;
		*at = o->rule_at;
		*length = -1;
		if (o->have_extra && o->extra_at == o->rule_at) {
			*length = o->extra_len;
			extra_pull(o);
		}
		rule_pull(o);
		return 1;
	}
	if (o->have_extra) {
		*t = o->extra_t;
		*wall = o->extra_wall;
		*at = o->extra_at;
		*length = o->extra_len;
		extra_pull(o);
		return 1;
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

/* An alarm's line named `name`, any case, read into `l` (its value in
 * `buf`). 1, or 0 for none that reads. */
static int alarm_line(const uint8_t *lines, size_t n, const char *name, fzn_content_line_t *l, uint8_t *buf,
                      size_t cap)
{
	size_t at = 0;

	while (at < n) {
		size_t from = at, sub = 0;

		while (at < n && lines[at] != '\n')
			at++;
		if (fzn_content_line_next(lines + from, at - from, &sub, buf, cap, l) == FZN_CONTENT_LINE_OK
		    && fzn_content_line_is(l, name))
			return 1;
		at++;
	}
	return 0;
}

/* An alarm's ACKNOWLEDGED, a UTC date-time, as an instant. */
static int acknowledged_of(const uint8_t *lines, size_t n, int64_t *at)
{
	static uint8_t buf[512];
	fzn_content_line_t l;
	fzn_content_time_t t;

	return alarm_line(lines, n, "ACKNOWLEDGED", &l, buf, sizeof(buf))
	       && fzn_content_line_time(l.value, l.value_len, &t) && t.utc && t.has_time && wall_of(&t, at);
}

int fzn_alarm_next(const uint8_t *body, size_t len, int task, const fzn_tz_t *floating, int64_t after,
                   int64_t *fire, size_t *which)
{
	return fzn_alarm_next_except(body, len, task, floating, after, NULL, NULL, fire, which);
}

static int alarm_next_except_in(const uint8_t *body, size_t len, int task, struct zones *zones, int64_t after,
                                fzn_item_moved_fn moved, void *moved_ctx, int64_t *fire, size_t *which)
{
	struct item it;
	fzn_item_field_t f;
	fzn_content_time_t start, end, t;
	int64_t start_wall = 0, length = 0, best = 0;
	size_t i, alarm = 0;
	int have_start, have_end, found = 0;

	/* CALLED OFF, sec 1661: a cancelled meeting does not ring. */
	if (!fire || !which || !read_item(body, len, task, &it) || fzn_item_cancelled(body, len, task))
		return 0;
	have_start = it.start && fzn_content_line_time(it.start, it.start_len, &start) && wall_of(&start, &start_wall);
	have_end = it.end && fzn_content_line_time(it.end, it.end_len, &end);
	/* THE LENGTH a RELATED=END alarm adds: the end less the start, or
	 * the event's DURATION. A task's due day stands alone. */
	if (have_start && have_end && !task) {
		int64_t end_wall;

		if (wall_of(&end, &end_wall))
			length = instant(&end, end_wall, it.end_tz, it.end_tz_len, zones)
			         - instant(&start, start_wall, it.start_tz, it.start_tz_len, zones);
	} else if (have_start && it.duration) {
		(void)fzn_alarm_duration(it.duration, it.duration_len, &length);
	}
	for (i = 0; fzn_item_field(body, len, i, &f); i++) {
		int absolute, from_end;
		int64_t value, at = 0, floor = after, acked;

		if (f.kind != (task ? FZN_TASK_ALARM : FZN_EVENT_ALARM))
			continue;
		alarm++;
		if (!trigger_of(f.value, f.value_len, &absolute, &value, &from_end))
			continue;
		/* ACKNOWLEDGED, sec 1665 (RFC 9074): what it rang for up to
		 * then was dismissed, and does not ring again. */
		if (acknowledged_of(f.value, f.value_len, &acked) && acked > floor)
			floor = acked;
		if (absolute) {
			at = value;
		} else if (task && from_end) {
			/* A TASK's END IS ITS DUE DAY. */
			int64_t due_wall;

			if (!have_end || !wall_of(&end, &due_wall))
				continue;
			at = instant(&end, due_wall, it.end_tz, it.end_tz_len, zones) + value;
			if (at <= floor)
				continue;
		} else if (have_start) {
			/* EACH OCCURRENCE in turn, its rule's and its RDATEs'
			 * (sec 1664), the first whose alarm is after. */
			struct occurrences o;
			int64_t wall, when, own;

			occurrences_begin(&o, body, len, task, zones, &start, it.start_tz, it.start_tz_len, it.rule,
			                  it.rule_len);
			at = 0;
			while (occurrences_next(&o, &t, &wall, &when, &own)) {
				if (excluded(body, len, task, zones, wall, when))
					continue;
				/* MOVED OUT, sec 1660: the occurrence standing in for
				 * it rings for itself. */
				if (moved && moved(moved_ctx, when))
					continue;
				when += value + (from_end ? (own >= 0 ? own : length) : 0);
				if (when > floor) {
					at = when;
					break;
				}
			}
			if (!at)
				continue;
		} else {
			continue;
		}
		if (at > floor && (!found || at < best)) {
			best = at;
			*which = alarm - 1u;
			found = 1;
		}
	}
	if (found)
		*fire = best;
	return found;
}

int fzn_alarm_next_except(const uint8_t *body, size_t len, int task, const fzn_tz_t *floating, int64_t after,
                          fzn_item_moved_fn moved, void *moved_ctx, int64_t *fire, size_t *which)
{
	struct zones zones;
	int told;

	zones_begin(&zones, floating);
	told = alarm_next_except_in(body, len, task, &zones, after, moved, moved_ctx, fire, which);
	zones_end(&zones);
	return told;
}

/* ---- occurrences, sec 1637 ----------------------------------------------- */

size_t fzn_item_occurrences(const uint8_t *body, size_t len, int task, const fzn_tz_t *floating, int64_t from,
                            int64_t to, fzn_item_occurrence_fn fn, void *ctx)
{
	return fzn_item_occurrences_except(body, len, task, floating, from, to, NULL, NULL, fn, ctx);
}

static size_t item_occurrences_except_in(const uint8_t *body, size_t len, int task, struct zones *zones,
                                         int64_t from, int64_t to, fzn_item_moved_fn moved, void *moved_ctx,
                                         fzn_item_occurrence_fn fn, void *ctx)
{
	struct item it;
	fzn_content_time_t anchor, end, t;
	const uint8_t *tz;
	size_t tz_len, told = 0;
	int64_t anchor_wall, length = 0, wall, start, own;
	struct occurrences o;
	int all_day;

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
			length = instant(&end, end_wall, it.end_tz, it.end_tz_len, zones)
			         - instant(&anchor, anchor_wall, tz, tz_len, zones);
	} else if (!task && it.duration) {
		(void)fzn_alarm_duration(it.duration, it.duration_len, &length);
	}
	if (length <= 0 && all_day)
		length = 86400;
	if (length < 0)
		length = 0;
	/* ITS RULE'S AND ITS RDATEs' (sec 1664), in order. */
	occurrences_begin(&o, body, len, task, zones, &anchor, tz, tz_len, it.start ? it.rule : NULL,
	                  it.rule_len);
	while (occurrences_next(&o, &t, &wall, &start, &own)) {
		int64_t span = own >= 0 ? own : length;

		/* IN ORDER: past the window, nothing later is in it. */
		if (start >= to)
			break;
		if (excluded(body, len, task, zones, wall, start) || start + (span ? span : 1) <= from
		    || (moved && moved(moved_ctx, start)))
			continue;
		told++;
		if (fn(ctx, start, start + span, all_day))
			break;
	}
	return told;
}

size_t fzn_item_occurrences_except(const uint8_t *body, size_t len, int task, const fzn_tz_t *floating,
                                   int64_t from, int64_t to, fzn_item_moved_fn moved, void *moved_ctx,
                                   fzn_item_occurrence_fn fn, void *ctx)
{
	struct zones zones;
	size_t told;

	zones_begin(&zones, floating);
	told = item_occurrences_except_in(body, len, task, &zones, from, to, moved, moved_ctx, fn, ctx);
	zones_end(&zones);
	return told;
}

/* ---- an occurrence moved out, sec 1660 ----------------------------------- */

/* Whether a kept head names `name`: its name, any case, up to a parameter. */
static int head_is(const uint8_t *h, size_t n, const char *name)
{
	size_t i, len = strlen(name);

	if (n < len || (n > len && h[len] != ';'))
		return 0;
	for (i = 0; i < len; i++)
		if ((h[i] | 0x20) != (name[i] | 0x20))
			return 0;
	return 1;
}

int fzn_item_cancelled(const uint8_t *body, size_t len, int task)
{
	static const char word[] = "CANCELLED";
	fzn_item_field_t f;
	size_t i, k;

	for (i = 0; fzn_item_field(body, len, i, &f); i++) {
		if (f.kind != (task ? FZN_TASK_STATUS : FZN_EVENT_STATUS))
			continue;
		if (f.value_len != sizeof(word) - 1u)
			return 0;
		for (k = 0; k < f.value_len; k++)
			if ((f.value[k] | 0x20) != (word[k] | 0x20))
				return 0;
		return 1;
	}
	return 0;
}

int fzn_item_recurrence_id(const uint8_t *body, size_t len, int task, const fzn_tz_t *floating, int64_t *at)
{
	struct zones zones;
	fzn_item_field_t f;
	size_t i;

	if (!at)
		return 0;
	for (i = 0; fzn_item_field(body, len, i, &f); i++) {
		const uint8_t *tz = NULL, *p, *end;
		size_t tz_len = 0;
		fzn_content_time_t t;
		int64_t wall;

		if (f.kind != (task ? FZN_TASK_OTHER : FZN_EVENT_OTHER)
		    || !head_is(f.type, f.type_len, "RECURRENCE-ID"))
			continue;
		/* ITS TZID, a parameter of the head kept as it came. */
		for (p = f.type + 13u, end = f.type + f.type_len; p + 6u <= end; p++) {
			if (*p == ';' && (p[1] | 0x20) == 't' && (p[2] | 0x20) == 'z' && (p[3] | 0x20) == 'i'
			    && (p[4] | 0x20) == 'd' && p[5] == '=') {
				tz = p + 6u;
				for (tz_len = 0; tz + tz_len < end && tz[tz_len] != ';'; tz_len++)
					;
				if (tz_len >= 2u && tz[0] == '"' && tz[tz_len - 1u] == '"') {
					tz++;
					tz_len -= 2u;
				}
				break;
			}
		}
		if (!fzn_content_line_time(f.value, f.value_len, &t) || !wall_of(&t, &wall))
			return 0;
		zones_begin(&zones, floating);
		*at = instant(&t, wall, tz, tz_len, &zones);
		zones_end(&zones);
		return 1;
	}
	return 0;
}

/* ---- a task's due instant, sec 1642 -------------------------------------- */

int fzn_task_due(const uint8_t *body, size_t len, const fzn_tz_t *floating, int64_t *due)
{
	struct zones zones;
	struct item it;
	fzn_content_time_t t;
	int64_t wall;

	if (!due || !read_item(body, len, 1, &it) || !it.end || !fzn_content_line_time(it.end, it.end_len, &t)
	    || !wall_of(&t, &wall))
		return 0;
	zones_begin(&zones, floating);
	*due = instant(&t, wall, it.end_tz, it.end_tz_len, &zones);
	zones_end(&zones);
	return 1;
}

/* ---- a repeating task done, sec 1647 ------------------------------------- */

/* `n` as `digits` decimal digits at `out`. */
static void put_digits(char *out, unsigned n, unsigned digits)
{
	while (digits--) {
		out[digits] = (char)('0' + (n % 10u));
		n /= 10u;
	}
}

/* `t` moved `days` whole days, written as it was read: `YYYYMMDD`, or
 * `YYYYMMDDTHHMMSS` with its `Z`. Its length, or 0 for one past 9999. */
static size_t shifted(const fzn_content_time_t *t, int64_t days, char out[17])
{
	int64_t wall;
	size_t k = 8u;

	if (!wall_of(t, &wall))
		return 0;
	{
		/* Howard Hinnant's civil_from_days. */
		const int64_t z = (wall / 86400) + days + 719468, era = (z >= 0 ? z : z - 146096) / 146097;
		const int64_t doe = z - era * 146097;
		const int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
		const int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
		const int64_t mp = (5 * doy + 2) / 153;
		const int64_t d = doy - (153 * mp + 2) / 5 + 1;
		const int64_t m = mp < 10 ? mp + 3 : mp - 9;
		const int64_t y = yoe + era * 400 + (m <= 2);

		if (y < 0 || y > 9999)
			return 0;
		put_digits(out, (unsigned)y, 4u);
		put_digits(out + 4, (unsigned)m, 2u);
		put_digits(out + 6, (unsigned)d, 2u);
	}
	if (t->has_time) {
		out[k++] = 'T';
		put_digits(out + k, t->hour, 2u);
		put_digits(out + k + 2u, t->minute, 2u);
		put_digits(out + k + 4u, t->second, 2u);
		k += 6u;
		if (t->utc)
			out[k++] = 'Z';
	}
	return k;
}

/* The rule with its COUNT one less, into `out`: its length, or 0 for no
 * room. A rule with no COUNT is copied as it is. */
static size_t rule_counted_down(const uint8_t *rule, size_t len, uint32_t count, uint8_t *out, size_t cap)
{
	size_t at, k = 0, end;

	for (at = 0; at + 6u <= len; at++) {
		size_t c;
		int same = 1;

		if (at && rule[at - 1u] != ';')
			continue;
		for (c = 0; c < 6u; c++)
			if ((rule[at + c] | 0x20) != (uint8_t)"count="[c] && !(c == 5u && rule[at + c] == '='))
				same = 0;
		if (!same)
			continue;
		for (end = at + 6u; end < len && rule[end] != ';'; end++)
			;
		if (at + 6u + 10u + (len - end) > cap)
			return 0;
		memcpy(out, rule, at + 6u);
		k = at + 6u;
		{
			char digits[10];
			unsigned n = count - 1u, d = 0;

			do
				digits[d++] = (char)('0' + (n % 10u));
			while ((n /= 10u) && d < sizeof(digits));
			while (d)
				out[k++] = (uint8_t)digits[--d];
		}
		memcpy(out + k, rule + end, len - end);
		return k + (len - end);
	}
	if (len > cap)
		return 0;
	memcpy(out, rule, len);
	return len;
}

int fzn_task_advance(const uint8_t *body, size_t len, uint8_t *scratch, size_t scratch_cap, uint8_t *out, size_t cap,
                     size_t *out_len)
{
	static fzn_recur_walk_t walk;
	fzn_recur_rule_t rule;
	fzn_content_time_t anchor, first, next;
	fzn_item_builder_t b;
	fzn_item_field_t f;
	struct item it;
	int64_t from, to, days;
	uint8_t counted[512];
	size_t i, counted_len = 0;

	if (!body || !out_len || !read_item(body, len, 1, &it) || !it.rule)
		return 0;
	/* WALKED FROM ITS START, or else its due day, as the agenda places it. */
	if (!(it.start ? fzn_content_line_time(it.start, it.start_len, &anchor)
	               : it.end && fzn_content_line_time(it.end, it.end_len, &anchor))
	    || fzn_recur_parse(it.rule, it.rule_len, &rule) != FZN_RECUR_OK
	    || fzn_recur_begin(&walk, &rule, &anchor) != FZN_RECUR_OK || !fzn_recur_next(&walk, &first)
	    || !fzn_recur_next(&walk, &next) || !wall_of(&anchor, &from) || !wall_of(&next, &to))
		return 0;
	/* EVERY RULE READ HERE IS A DAY OR LONGER, keeping the time of day: the
	 * move is whole days. */
	days = (to / 86400) - (from / 86400);
	if (days <= 0)
		return 0;
	if (rule.count && !(counted_len = rule_counted_down(it.rule, it.rule_len, rule.count, counted, sizeof(counted))))
		return -1;
	fzn_item_begin(&b, scratch, scratch_cap);
	for (i = 0; fzn_item_field(body, len, i, &f); i++) {
		fzn_content_time_t t;
		char moved[17];
		size_t moved_len;

		if (f.kind == FZN_TASK_STATUS || f.kind == FZN_TASK_COMPLETED)
			continue;
		if ((f.kind == FZN_TASK_START || f.kind == FZN_TASK_DUE) && fzn_content_line_time(f.value, f.value_len, &t)) {
			if (!(moved_len = shifted(&t, days, moved)))
				return 0;
			fzn_item_add(&b, f.kind, f.pref, f.type, f.type_len, (const uint8_t *)moved, moved_len);
		} else if (f.kind == FZN_TASK_RULE && counted_len) {
			fzn_item_add(&b, f.kind, f.pref, f.type, f.type_len, counted, counted_len);
		} else {
			fzn_item_add(&b, f.kind, f.pref, f.type, f.type_len, f.value, f.value_len);
		}
	}
	fzn_item_add(&b, FZN_TASK_STATUS, 0u, NULL, 0u, (const uint8_t *)"NEEDS-ACTION", 12u);
	return fzn_item_finish(&b, out, cap, out_len) ? 1 : -1;
}

/* ---- the form an occurrence is written in, sec 1686 --------------------- */

/* AN OCCURRENCE NAMED AS IT WAS GIVEN: an RDATE's own zone and form (its
 * TZID, its `Z`, a date) where an RDATE gives it, else the start's. An
 * EXDATE, a RECURRENCE-ID or a start written for it in the start's zone
 * named the wrong instant wherever the two zones differ. `form` takes the
 * `utc` and `has_time` to write; `tz` the TZID, none for a floating or
 * UTC one. */
static void occurrence_form(const uint8_t *body, size_t len, struct zones *zones, int64_t at, int64_t wall,
                            const struct item *it, const fzn_content_time_t *anchor, fzn_content_time_t *form,
                            const uint8_t **tz, size_t *tz_len)
{
	fzn_item_field_t f;
	size_t i, k, start;

	form->utc = anchor->utc;
	form->has_time = anchor->has_time;
	*tz = it->start_tz;
	*tz_len = it->start_tz_len;
	for (i = 0; fzn_item_field(body, len, i, &f); i++) {
		if (f.kind != FZN_EVENT_RDATE)
			continue;
		for (k = 0, start = 0; k <= f.value_len; k++) {
			fzn_content_time_t e;
			size_t slash;
			int64_t w;

			if (k < f.value_len && f.value[k] != ',')
				continue;
			for (slash = start; slash < k && f.value[slash] != '/'; slash++)
				;
			if (fzn_content_line_time(f.value + start, slash - start, &e) && wall_of(&e, &w) && w == wall
			    && instant(&e, w, f.type, f.type_len, zones) == at) {
				form->utc = e.utc;
				form->has_time = e.has_time;
				*tz = f.type;
				*tz_len = f.type_len;
				return;
			}
			start = k + 1u;
		}
	}
}

/* Whether a field's TZID is the start's, so it moves with the start's. */
static int zone_is_start(const fzn_item_field_t *f, const struct item *it)
{
	return f->type_len == it->start_tz_len && (!f->type_len || !memcmp(f->type, it->start_tz, f->type_len));
}

/* ---- one occurrence skipped, sec 1670 ------------------------------------ */

static int item_skip_in(const uint8_t *body, size_t len, struct zones *zones, int64_t at, uint8_t *scratch,
                        size_t scratch_cap, uint8_t *out, size_t cap, size_t *out_len)
{
	struct occurrences o;
	struct item it;
	fzn_content_time_t anchor, t, form;
	fzn_item_builder_t b;
	fzn_item_field_t f;
	const uint8_t *tz;
	int64_t wall, start, own;
	int repeats = 0, found = 0;
	char value[17];
	size_t value_len, tz_len, i;

	if (!body || !out_len || !read_item(body, len, 0, &it) || !it.start
	    || !fzn_content_line_time(it.start, it.start_len, &anchor))
		return -2;
	for (i = 0; fzn_item_field(body, len, i, &f); i++)
		if (f.kind == FZN_EVENT_RULE || f.kind == FZN_EVENT_RDATE)
			repeats = 1;
	if (!repeats)
		return -1;
	/* THE OCCURRENCE AS THE AGENDA GAVE IT: walked in order, so one past
	 * `at` ends the search. */
	occurrences_begin(&o, body, len, 0, zones, &anchor, it.start_tz, it.start_tz_len, it.rule, it.rule_len);
	while (occurrences_next(&o, &t, &wall, &start, &own)) {
		if (start > at)
			break;
		if (start == at && !excluded(body, len, 0, zones, wall, start)) {
			found = 1;
			break;
		}
	}
	if (!found)
		return 0;
	/* AS THE OCCURRENCE IS WRITTEN: the same wall-clock form, its `Z` or
	 * a date, in the start's zone or its RDATE's (sec 1686). */
	occurrence_form(body, len, zones, at, wall, &it, &anchor, &form, &tz, &tz_len);
	t.utc = form.utc;
	t.has_time = form.has_time;
	if (!(value_len = shifted(&t, 0, value)))
		return -2;
	fzn_item_begin(&b, scratch, scratch_cap);
	for (i = 0; fzn_item_field(body, len, i, &f); i++)
		fzn_item_add(&b, f.kind, f.pref, f.type, f.type_len, f.value, f.value_len);
	fzn_item_add(&b, FZN_EVENT_EXDATE, 0u, tz, tz_len, (const uint8_t *)value, value_len);
	return fzn_item_finish(&b, out, cap, out_len) ? 1 : -2;
}

int fzn_item_skip(const uint8_t *body, size_t len, const fzn_tz_t *floating, int64_t at, uint8_t *scratch,
                  size_t scratch_cap, uint8_t *out, size_t cap, size_t *out_len)
{
	struct zones zones;
	int told;

	zones_begin(&zones, floating);
	told = item_skip_in(body, len, &zones, at, scratch, scratch_cap, out, cap, out_len);
	zones_end(&zones);
	return told;
}

/* ---- one occurrence made its own, sec 1684 ------------------------------- */

/* `t` moved `seconds` on, written as it was read: `YYYYMMDD`, or
 * `YYYYMMDDTHHMMSS` with its `Z`. Its length, or 0 for one past 9999. */
static size_t moved_by(const fzn_content_time_t *t, int64_t seconds, char out[17])
{
	fzn_content_time_t u = *t;
	int64_t wall, days, of_day;

	if (!wall_of(t, &wall))
		return 0;
	wall += seconds;
	days = wall >= 0 ? wall / 86400 : -((-wall + 86399) / 86400);
	of_day = wall - days * 86400;
	u.hour = (uint8_t)(of_day / 3600);
	u.minute = (uint8_t)((of_day / 60) % 60);
	u.second = (uint8_t)(of_day % 60);
	/* SHIFTED FROM THE EPOCH'S DAY: its own day and time are the ones read
	 * above, not `t`'s. */
	u.year = 1970u;
	u.month = 1u;
	u.day = 1u;
	return shifted(&u, days, out);
}

static int item_detach_in(const uint8_t *body, size_t len, struct zones *zones, int64_t at, uint8_t *scratch,
                          size_t scratch_cap, uint8_t *out, size_t cap, size_t *out_len)
{
	struct occurrences o;
	struct item it;
	fzn_content_time_t anchor, t, end, form;
	fzn_item_builder_t b;
	fzn_item_field_t f;
	const uint8_t *tz;
	int64_t wall, start, own, anchor_wall;
	int repeats = 0, found = 0, named = 0;
	char value[17], ended[17], head[160];
	size_t value_len, ended_len, head_len, tz_len, i;

	if (!body || !out_len || !read_item(body, len, 0, &it) || !it.start
	    || !fzn_content_line_time(it.start, it.start_len, &anchor) || !wall_of(&anchor, &anchor_wall))
		return -2;
	for (i = 0; fzn_item_field(body, len, i, &f); i++) {
		if (f.kind == FZN_EVENT_RULE || f.kind == FZN_EVENT_RDATE)
			repeats = 1;
		if (f.kind == FZN_EVENT_UID && f.value_len)
			named = 1;
	}
	if (!repeats)
		return -1;
	if (!named)
		return -3;
	occurrences_begin(&o, body, len, 0, zones, &anchor, it.start_tz, it.start_tz_len, it.rule, it.rule_len);
	while (occurrences_next(&o, &t, &wall, &start, &own)) {
		if (start > at)
			break;
		if (start == at && !excluded(body, len, 0, zones, wall, start)) {
			found = 1;
			break;
		}
	}
	if (!found)
		return 0;
	occurrence_form(body, len, zones, at, wall, &it, &anchor, &form, &tz, &tz_len);
	t.utc = form.utc;
	t.has_time = form.has_time;
	if (!(value_len = shifted(&t, 0, value)))
		return -2;
	/* ITS RECURRENCE-ID's HEAD, the occurrence's zone and form said in
	 * it. */
	if (tz_len > 128u)
		return -2;
	for (i = 0; i < tz_len; i++)
		if (tz[i] == ';' || tz[i] == ':' || tz[i] == ',' || tz[i] == '"')
			return -2;
	head_len = (size_t)snprintf(head, sizeof(head), "RECURRENCE-ID%s%s%.*s", form.has_time ? "" : ";VALUE=DATE",
	                            tz_len ? ";TZID=" : "", (int)tz_len, tz_len ? (const char *)tz : "");
	fzn_item_begin(&b, scratch, scratch_cap);
	for (i = 0; fzn_item_field(body, len, i, &f); i++) {
		if (f.kind == FZN_EVENT_RULE || f.kind == FZN_EVENT_RDATE || f.kind == FZN_EVENT_EXDATE
		    || (f.kind == FZN_EVENT_OTHER
		        && (head_is(f.type, f.type_len, "EXRULE") || head_is(f.type, f.type_len, "RECURRENCE-ID"))))
			continue;
		if (f.kind == FZN_EVENT_START) {
			fzn_item_add(&b, f.kind, f.pref, tz, tz_len, (const uint8_t *)value, value_len);
			continue;
		}
		/* THE END MOVED AS FAR AS THE START, in wall-clock time -- into the
		 * occurrence's zone where it was in the start's. */
		if (f.kind == FZN_EVENT_END && fzn_content_line_time(f.value, f.value_len, &end)) {
			if (!(ended_len = moved_by(&end, wall - anchor_wall, ended)))
				return -2;
			fzn_item_add(&b, f.kind, f.pref, zone_is_start(&f, &it) ? tz : f.type,
			             zone_is_start(&f, &it) ? tz_len : f.type_len, (const uint8_t *)ended, ended_len);
			continue;
		}
		fzn_item_add(&b, f.kind, f.pref, f.type, f.type_len, f.value, f.value_len);
	}
	fzn_item_add(&b, FZN_EVENT_OTHER, 0u, (const uint8_t *)head, head_len, (const uint8_t *)value, value_len);
	return fzn_item_finish(&b, out, cap, out_len) ? 1 : -2;
}

int fzn_item_detach(const uint8_t *body, size_t len, const fzn_tz_t *floating, int64_t at, uint8_t *scratch,
                    size_t scratch_cap, uint8_t *out, size_t cap, size_t *out_len)
{
	struct zones zones;
	int told;

	zones_begin(&zones, floating);
	told = item_detach_in(body, len, &zones, at, scratch, scratch_cap, out, cap, out_len);
	zones_end(&zones);
	return told;
}

/* ---- a series split at one occurrence, sec 1685 -------------------------- */

/* An RRULE with its COUNT dropped, and its UNTIL too where `drop_until`,
 * and `extra` (`COUNT=N` or `UNTIL=...`, or empty) after it, into `out`:
 * its length, or 0 for no room. */
static size_t rule_ended(const uint8_t *rule, size_t len, int drop_until, const char *extra, uint8_t *out,
                         size_t cap)
{
	size_t at = 0, k = 0, end, extra_len = strlen(extra);

	while (at < len) {
		for (end = at; end < len && rule[end] != ';'; end++)
			;
		if (!(end - at >= 6u && head_is(rule + at, 6u, "COUNT="))
		    && !(drop_until && end - at >= 6u && head_is(rule + at, 6u, "UNTIL=")) && end > at) {
			if (k && k < cap)
				out[k++] = ';';
			if (k + (end - at) > cap)
				return 0;
			memcpy(out + k, rule + at, end - at);
			k += end - at;
		}
		at = end + 1u;
	}
	if (extra_len) {
		if (k + 1u + extra_len > cap)
			return 0;
		if (k)
			out[k++] = ';';
		memcpy(out + k, extra, extra_len);
		k += extra_len;
	}
	return k;
}

/* One RDATE's or EXDATE's list, its values read in `tz` (sec 1688: by
 * instant, a value in another zone than the start's being common), cut
 * at instant `at`: the values before it (`later` 0) or after it (1) --
 * the occurrence itself is the tail's start -- into `out`, comma
 * separated. Its length, 0 for none kept, or -1 for one that does not
 * read or fit. */
static long dates_cut(const uint8_t *v, size_t n, const uint8_t *tz, size_t tz_len, struct zones *zones,
                      int64_t at, int later, uint8_t *out, size_t cap)
{
	size_t from = 0, end, k = 0;

	while (from < n) {
		fzn_content_time_t t;
		int64_t w, when;

		for (end = from; end < n && v[end] != ','; end++)
			;
		if (!fzn_content_line_time(v + from, end - from, &t) || !wall_of(&t, &w))
			return -1;
		when = instant(&t, w, tz, tz_len, zones);
		if (later ? when > at : when < at) {
			if (k + 1u + (end - from) > cap)
				return -1;
			if (k)
				out[k++] = ',';
			memcpy(out + k, v + from, end - from);
			k += end - from;
		}
		from = end + 1u;
	}
	return (long)k;
}

static int item_split_in(const uint8_t *body, size_t len, struct zones *zones, int64_t at, uint8_t *scratch,
                         size_t scratch_cap, uint8_t *head, size_t head_cap, size_t *head_len, uint8_t *tail,
                         size_t tail_cap, size_t *tail_len)
{
	static fzn_recur_walk_t walk;
	static uint8_t cut[FZN_ITEM_TEXT_MAX];
	struct occurrences o;
	struct item it;
	fzn_recur_rule_t rule;
	fzn_content_time_t anchor, t, end, r, form;
	fzn_item_builder_t b;
	fzn_item_field_t f;
	const uint8_t *tz;
	size_t tz_len;
	int64_t wall = 0, start, own, anchor_wall, w;
	int repeats = 0, found = 0, before = 0, has_rule = 0, half, have_next = 0, from_rule, until_by_instant = 0;
	uint32_t earlier = 0;
	char value[17], ended[17], until[24], counted[24], first[17];
	size_t value_len, ended_len, first_len = 0, first_tz_len, i;
	fzn_content_time_t next_r;
	int64_t next_at = 0, next_wall = 0, until_at = 0, tail_wall;
	const uint8_t *first_tz;

	if (!body || !head_len || !tail_len || !read_item(body, len, 0, &it) || !it.start
	    || !fzn_content_line_time(it.start, it.start_len, &anchor) || !wall_of(&anchor, &anchor_wall))
		return -2;
	for (i = 0; fzn_item_field(body, len, i, &f); i++)
		if (f.kind == FZN_EVENT_RULE || f.kind == FZN_EVENT_RDATE)
			repeats = 1;
	if (!repeats)
		return -1;
	occurrences_begin(&o, body, len, 0, zones, &anchor, it.start_tz, it.start_tz_len, it.rule, it.rule_len);
	while (occurrences_next(&o, &t, &w, &start, &own)) {
		if (start > at)
			break;
		if (start == at && !excluded(body, len, 0, zones, w, start)) {
			found = 1;
			wall = w;
			break;
		}
		if (start < at && !excluded(body, len, 0, zones, w, start))
			before = 1;
	}
	if (!found)
		return 0;
	if (!before)
		return -4;
	occurrence_form(body, len, zones, at, wall, &it, &anchor, &form, &tz, &tz_len);
	t.utc = form.utc;
	t.has_time = form.has_time;
	if (!(value_len = shifted(&t, 0, value)))
		return -2;
	/* THE RULE's OCCURRENCES BEFORE IT, which its COUNT counted, left out
	 * or not (RFC 5545 sec 3.3.10), and its first from it on: the tail's
	 * start, so the tail keeps the rule's phase where the occurrence
	 * split at is an RDATE's (sec 1688). A UTC UNTIL ends it by instant,
	 * as `occurrences_begin` has it. */
	if (it.rule && fzn_recur_parse(it.rule, it.rule_len, &rule) == FZN_RECUR_OK) {
		fzn_recur_rule_t walked = rule;

		has_rule = 1;
		if (walked.has_until && walked.until.utc && walked.until.has_time && anchor.has_time && !anchor.utc
		    && wall_of(&walked.until, &until_at)) {
			until_by_instant = 1;
			walked.has_until = 0;
		}
		if (fzn_recur_begin(&walk, &walked, &anchor) != FZN_RECUR_OK)
			return -2;
		while (fzn_recur_next(&walk, &r) && wall_of(&r, &w)) {
			const int64_t when = instant(&r, w, it.start_tz, it.start_tz_len, zones);

			if (until_by_instant && when > until_at)
				break;
			if (when < at) {
				earlier++;
				continue;
			}
			have_next = 1;
			next_r = r;
			next_at = when;
			next_wall = w;
			break;
		}
	}
	from_rule = have_next && next_at == at;
	/* THE TAIL's START: the occurrence where the rule gives it or gives
	 * none later; else the rule's next, in the start's form and zone, the
	 * occurrence kept as the RDATE it is. */
	if (from_rule || !have_next) {
		memcpy(first, value, value_len);
		first_len = value_len;
		first_tz = tz;
		first_tz_len = tz_len;
		tail_wall = wall;
	} else {
		next_r.utc = anchor.utc;
		next_r.has_time = anchor.has_time;
		if (!(first_len = shifted(&next_r, 0, first)))
			return -2;
		first_tz = it.start_tz;
		first_tz_len = it.start_tz_len;
		tail_wall = next_wall;
	}
	/* THE HEAD's UNTIL, as RFC 5545 has it: a date for an all-day start,
	 * UTC for a zoned or UTC one, floating for a floating one. A second
	 * before the occurrence, so it is not among them. */
	{
		fzn_content_time_t epoch = { 1970u, 1u, 1u, 0u, 0u, 0u, 1, 1 };
		size_t n;

		if (!anchor.has_time) {
			n = shifted(&t, -1, until + 6);
		} else if (anchor.utc || it.start_tz_len) {
			n = moved_by(&epoch, at - 1, until + 6);
		} else {
			epoch.utc = 0;
			n = moved_by(&epoch, wall - 1, until + 6);
		}
		if (!n)
			return -2;
		memcpy(until, "UNTIL=", 6u);
		until[6u + n] = '\0';
	}
	counted[0] = '\0';
	if (has_rule && rule.count) {
		if (rule.count > earlier)
			(void)snprintf(counted, sizeof(counted), "COUNT=%u", (unsigned)(rule.count - earlier));
		/* THE HEAD COUNTS WHAT IT KEEPS, its own end being the nearer
		 * where the rule ends before the split. */
		(void)snprintf(until, sizeof(until), "COUNT=%u", (unsigned)earlier);
	}
	for (half = 0; half < 2; half++) {
		uint8_t *out = half ? tail : head;
		size_t cap = half ? tail_cap : head_cap, *out_len = half ? tail_len : head_len;

		fzn_item_begin(&b, scratch, scratch_cap);
		for (i = 0; fzn_item_field(body, len, i, &f); i++) {
			long kept;
			size_t n;

			if (f.kind == FZN_EVENT_RULE && !half && (!earlier || !have_next)) {
				/* THE HEAD's RULE AS IT WAS where it gives nothing from the
				 * split on, and none where it gave nothing before. */
				if (earlier)
					fzn_item_add(&b, f.kind, f.pref, f.type, f.type_len, f.value, f.value_len);
			} else if (f.kind == FZN_EVENT_RULE) {
				/* THE TAIL's RULE ENDED ALREADY where its COUNT was used, or
				 * it gives no occurrence from then on. */
				if (half && has_rule && ((rule.count && !counted[0]) || !have_next))
					continue;
				if (!(n = rule_ended(f.value, f.value_len, !half, half ? counted : until, cut, sizeof(cut))))
					return -2;
				fzn_item_add(&b, f.kind, f.pref, f.type, f.type_len, cut, n);
			} else if (f.kind == FZN_EVENT_RDATE || f.kind == FZN_EVENT_EXDATE) {
				/* AN RDATE SPLIT AT stays one where the tail starts later. */
				if ((kept = dates_cut(f.value, f.value_len, f.type, f.type_len, zones,
				                      half && f.kind == FZN_EVENT_RDATE && !from_rule && have_next ? at - 1 : at,
				                      half, cut, sizeof(cut)))
				    < 0)
					return -2;
				if (kept)
					fzn_item_add(&b, f.kind, f.pref, f.type, f.type_len, cut, (size_t)kept);
			} else if (half && f.kind == FZN_EVENT_START) {
				fzn_item_add(&b, f.kind, f.pref, first_tz, first_tz_len, (const uint8_t *)first, first_len);
			} else if (half && f.kind == FZN_EVENT_END && fzn_content_line_time(f.value, f.value_len, &end)) {
				if (!(ended_len = moved_by(&end, tail_wall - anchor_wall, ended)))
					return -2;
				fzn_item_add(&b, f.kind, f.pref, zone_is_start(&f, &it) ? first_tz : f.type,
				             zone_is_start(&f, &it) ? first_tz_len : f.type_len, (const uint8_t *)ended,
				             ended_len);
			} else if (half && f.kind == FZN_EVENT_UID) {
				if (f.value_len + 2u + value_len > sizeof(cut))
					return -2;
				memcpy(cut, f.value, f.value_len);
				memcpy(cut + f.value_len, "-R", 2u);
				memcpy(cut + f.value_len + 2u, value, value_len);
				fzn_item_add(&b, f.kind, f.pref, f.type, f.type_len, cut, f.value_len + 2u + value_len);
			} else {
				fzn_item_add(&b, f.kind, f.pref, f.type, f.type_len, f.value, f.value_len);
			}
		}
		if (!fzn_item_finish(&b, out, cap, out_len))
			return -2;
	}
	return 1;
}

int fzn_item_split(const uint8_t *body, size_t len, const fzn_tz_t *floating, int64_t at, uint8_t *scratch,
                   size_t scratch_cap, uint8_t *head, size_t head_cap, size_t *head_len, uint8_t *tail,
                   size_t tail_cap, size_t *tail_len)
{
	struct zones zones;
	int told;

	zones_begin(&zones, floating);
	told = item_split_in(body, len, &zones, at, scratch, scratch_cap, head, head_cap, head_len, tail, tail_cap, tail_len);
	zones_end(&zones);
	return told;
}

/* ---- birthdays, sec 1648 -------------------------------------------------- */

/* `n` digits at `s` as a number, or -1. */
static int digits_of(const uint8_t *s, size_t n)
{
	int v = 0;
	size_t i;

	for (i = 0; i < n; i++) {
		if (s[i] < '0' || s[i] > '9')
			return -1;
		v = (v * 10) + (s[i] - '0');
	}
	return v;
}

/* A BDAY's year (0 for none), month and day: 1, or 0 for one that does not
 * read. */
static int birthday_of(const uint8_t *v, size_t n, int *year, int *month, int *day)
{
	size_t end;

	/* A TIME AFTER IT, `T...`, is no part of the day. */
	for (end = 0; end < n && v[end] != 'T'; end++)
		;
	*year = 0;
	if (end == 8u && v[0] != '-') {
		*year = digits_of(v, 4u);
		*month = digits_of(v + 4, 2u);
		*day = digits_of(v + 6, 2u);
	} else if (end == 10u && v[4] == '-' && v[7] == '-') {
		*year = digits_of(v, 4u);
		*month = digits_of(v + 5, 2u);
		*day = digits_of(v + 8, 2u);
	} else if (end == 6u && v[0] == '-' && v[1] == '-') {
		*month = digits_of(v + 2, 2u);
		*day = digits_of(v + 4, 2u);
	} else if (end == 7u && v[0] == '-' && v[1] == '-' && v[4] == '-') {
		*month = digits_of(v + 2, 2u);
		*day = digits_of(v + 5, 2u);
	} else {
		return 0;
	}
	return *year >= 0 && *month >= 1 && *month <= 12 && *day >= 1 && *day <= 31;
}

static int leap(int y)
{
	return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
}

size_t fzn_person_birthdays(const uint8_t *body, size_t len, const fzn_tz_t *floating, int64_t from, int64_t to,
                            fzn_item_occurrence_fn fn, void *ctx)
{
	struct zones zones;
	static const uint8_t days_in[12] = { 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
	fzn_item_field_t f;
	size_t i, told = 0;
	int born = 0, month = 0, day = 0, found = 0, y, first, last;

	if (!body || !fn || to <= from || !fzn_item_valid(body, len))
		return 0;
	for (i = 0; !found && fzn_item_field(body, len, i, &f); i++)
		if (f.kind == FZN_PERSON_BIRTHDAY)
			found = birthday_of(f.value, f.value_len, &born, &month, &day);
	if (!found || day > days_in[month - 1])
		return 0;
	/* THE YEARS THE WINDOW TOUCHES, a day either side for the zone. */
	first = (int)(1970 + ((from - 86400) / 86400) / 366);
	last = (int)(1970 + ((to + 86400) / 86400) / 365) + 1;
	if (first < 1970)
		first = 1970;
	if (born > first)
		first = born;
	if (last > 9999)
		last = 9999;
	for (y = first; y <= last; y++) {
		fzn_content_time_t t;
		int64_t wall, start, end;
		const int d = month == 2 && day == 29 && !leap(y) ? 28 : day;

		memset(&t, 0, sizeof(t));
		t.year = (uint16_t)y;
		t.month = (uint8_t)month;
		t.day = (uint8_t)d;
		if (!wall_of(&t, &wall))
			continue;
		zones_begin(&zones, floating); /* it names none of its own */
		start = instant(&t, wall, NULL, 0u, &zones);
		end = instant(&t, wall + 86400, NULL, 0u, &zones);
		if (start >= to || end <= from)
			continue;
		told++;
		if (fn(ctx, start, end, 1))
			break;
	}
	return told;
}

/* ---- an alarm dismissed or put off, sec 1665 ----------------------------- */

/* `now` as `YYYYMMDDTHHMMSSZ`. */
static void stamp_utc(int64_t now, char out[17])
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
	char wide[64];

	/* WIDE ENOUGH for any int, so the compiler need not prove the
	 * fields' ranges; a time from year 0 to 9999 fills 16. */
	(void)snprintf(wide, sizeof(wide), "%04d%02d%02dT%02d%02d%02dZ", (int)y, (int)m, (int)d, (int)(secs / 3600),
	               (int)((secs / 60) % 60), (int)(secs % 60));
	memcpy(out, wide, 16u);
	out[16] = '\0';
}

/* A raw alarm line's name, up to its first `;` or `:`, is `name`, any case. */
static int raw_named(const uint8_t *line, size_t n, const char *name)
{
	size_t i, len = strlen(name);

	if (n <= len || (line[len] != ';' && line[len] != ':'))
		return 0;
	for (i = 0; i < len; i++)
		if ((line[i] | 0x20) != (name[i] | 0x20))
			return 0;
	return 1;
}

/* Whether an alarm is a snooze, its RELATED-TO's RELTYPE=SNOOZE. */
static int is_snooze(const uint8_t *lines, size_t n)
{
	static uint8_t buf[1024];
	fzn_content_line_t l;
	const fzn_content_param_t *rel;
	const uint8_t *v;
	size_t vn, k = 0;

	if (!alarm_line(lines, n, "RELATED-TO", &l, buf, sizeof(buf)))
		return 0;
	rel = fzn_content_line_param(&l, "RELTYPE");
	if (!rel || !fzn_content_line_param_value(rel, &k, &v, &vn) || vn != 6u)
		return 0;
	for (k = 0; k < 6u; k++)
		if ((v[k] | 0x20) != ("snooze"[k]))
			return 0;
	return 1;
}

/* `a` then `bn` bytes of `b` onto `buf`, a line apart from what is there.
 * 0 past `cap`. */
static int put_line(uint8_t *buf, size_t cap, size_t *len, const char *a, const uint8_t *b, size_t bn)
{
	const size_t an = strlen(a), need = (*len ? 1u : 0u) + an + bn;

	if (*len + need > cap)
		return 0;
	if (*len)
		buf[(*len)++] = '\n';
	memcpy(buf + *len, a, an);
	*len += an;
	if (bn)
		memcpy(buf + *len, b, bn);
	*len += bn;
	return 1;
}

int fzn_alarm_put_off(const uint8_t *body, size_t len, int task, int64_t now, int64_t until, const char *uid_stem,
                      uint8_t *scratch, size_t scratch_cap, uint8_t *out, size_t cap, size_t *out_len)
{
	static uint8_t lines[8192], snooze[8192];
	const int kind = task ? FZN_TASK_ALARM : FZN_EVENT_ALARM;
	fzn_item_builder_t b;
	fzn_item_field_t f;
	char when[17], uid[160];
	size_t i, snooze_len = 0, alarms = 0;
	int related = 0;

	if (!fzn_item_valid(body, len) || !out_len || !uid_stem || now < 0 || (until && until <= now))
		return 0;
	stamp_utc(now, when);
	fzn_item_begin(&b, scratch, scratch_cap);
	if (until) {
		char at[17];

		stamp_utc(until, at);
		if (!put_line(snooze, sizeof(snooze), &snooze_len, "ACTION:DISPLAY", NULL, 0u)
		    || !put_line(snooze, sizeof(snooze), &snooze_len, "DESCRIPTION:Reminder", NULL, 0u)
		    || !put_line(snooze, sizeof(snooze), &snooze_len, "TRIGGER;VALUE=DATE-TIME:", (const uint8_t *)at, 16u))
			return 0;
	}
	for (i = 0; fzn_item_field(body, len, i, &f); i++) {
		size_t at = 0, lines_len = 0;
		int has_uid = 0, absolute, from_end;
		int64_t value;
		const int snoozed = f.kind == kind && is_snooze(f.value, f.value_len);

		if (f.kind != kind) {
			fzn_item_add(&b, f.kind, f.pref, f.type, f.type_len, f.value, f.value_len);
			continue;
		}
		alarms++;
		/* A SNOOZE THAT HAS RUNG goes once dismissed (RFC 9074 sec 5). */
		if (snoozed && trigger_of(f.value, f.value_len, &absolute, &value, &from_end) && absolute && value <= now)
			continue;
		/* ITS LINES, a stale ACKNOWLEDGED left out. */
		while (at < f.value_len) {
			size_t from = at;

			while (at < f.value_len && f.value[at] != '\n')
				at++;
			if (raw_named(f.value + from, at - from, "UID")) {
				const uint8_t *colon = memchr(f.value + from, ':', at - from);
				const size_t un = colon ? (size_t)(f.value + at - colon - 1) : 0u;

				has_uid = 1;
				if (!snoozed && un && un < sizeof(uid)) {
					memcpy(uid, colon + 1, un);
					uid[un] = '\0';
					if (until && !put_line(snooze, sizeof(snooze), &snooze_len, "RELATED-TO;RELTYPE=SNOOZE:",
					                       (const uint8_t *)uid, un))
						return 0;
					related = 1;
				}
			}
			if (at > from && !raw_named(f.value + from, at - from, "ACKNOWLEDGED")
			    && !put_line(lines, sizeof(lines), &lines_len, "", f.value + from, at - from))
				return 0;
			at++;
		}
		/* ONE TO RELATE TO: an alarm with no UID is given one. */
		if (!has_uid && !snoozed) {
			const int un = snprintf(uid, sizeof(uid), "%s-%u", uid_stem, (unsigned)alarms);

			if (un <= 0 || (size_t)un >= sizeof(uid)
			    || !put_line(lines, sizeof(lines), &lines_len, "UID:", (const uint8_t *)uid, (size_t)un)
			    || (until && !put_line(snooze, sizeof(snooze), &snooze_len, "RELATED-TO;RELTYPE=SNOOZE:",
			                           (const uint8_t *)uid, (size_t)un)))
				return 0;
			related = 1;
		}
		if (!put_line(lines, sizeof(lines), &lines_len, "ACKNOWLEDGED:", (const uint8_t *)when, 16u))
			return 0;
		fzn_item_add(&b, f.kind, f.pref, f.type, f.type_len, lines, lines_len);
	}
	if (!alarms)
		return -1;
	if (until) {
		if (!related)
			return -1;
		fzn_item_add(&b, kind, 0u, NULL, 0u, snooze, snooze_len);
	}
	return fzn_item_finish(&b, out, cap, out_len);
}
