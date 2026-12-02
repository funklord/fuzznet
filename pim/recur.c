/* Recurrence: pim/recur.h, sec 1619. */
#include "recur.h"

#include <string.h>

/* PERIODS WITHOUT AN OCCURRENCE before the walk calls the rule ended: a
 * daily rule for the 29th of February passes 1460 between two. */
#define IDLE_PERIODS_MAX 10000u

static const char *const WEEKDAY[7] = { "MO", "TU", "WE", "TH", "FR", "SA", "SU" };

/* ---- days ---------------------------------------------------------------- */

/* Days from 1970-01-01, Howard Hinnant's civil algorithm. */
static int64_t days_from(int32_t y, int32_t m, int32_t d)
{
	int64_t era, yoe, doy, doe;

	y -= m <= 2;
	era = (y >= 0 ? y : y - 399) / 400;
	yoe = y - (era * 400);
	doy = ((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1;
	doe = (yoe * 365) + (yoe / 4) - (yoe / 100) + doy;
	return (era * 146097) + doe - 719468;
}

static void civil(int64_t z, int32_t *y, int32_t *m, int32_t *d)
{
	int64_t era, doe, yoe, doy, mp;

	z += 719468;
	era = (z >= 0 ? z : z - 146096) / 146097;
	doe = z - (era * 146097);
	yoe = (doe - (doe / 1460) + (doe / 36524) - (doe / 146096)) / 365;
	doy = doe - ((365 * yoe) + (yoe / 4) - (yoe / 100));
	mp = ((5 * doy) + 2) / 153;
	*d = (int32_t)(doy - (((153 * mp) + 2) / 5) + 1);
	*m = (int32_t)(mp < 10 ? mp + 3 : mp - 9);
	*y = (int32_t)(yoe + (era * 400) + (*m <= 2));
}

/* 0 Monday to 6 Sunday. */
static int weekday(int64_t z)
{
	int64_t w = (z + 3) % 7;

	return (int)(w < 0 ? w + 7 : w);
}

static int leap(int32_t y)
{
	return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
}

static int month_days(int32_t y, int32_t m)
{
	static const uint8_t n[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };

	return m == 2 && leap(y) ? 29 : n[m - 1];
}

/* ---- the rule ------------------------------------------------------------ */

static int is(const uint8_t *w, size_t n, const char *word)
{
	return n == strlen(word) && memcmp(w, word, n) == 0;
}

/* A signed whole number of `n` bytes within [lo, hi]. */
static int number(const uint8_t *w, size_t n, long lo, long hi, long *out)
{
	long v = 0;
	size_t i = 0;
	int negative = 0;

	if (n && (w[0] == '+' || w[0] == '-')) {
		negative = w[0] == '-';
		i = 1;
	}
	if (i == n || n - i > 9u)
		return 0;
	for (; i < n; i++) {
		if (w[i] < '0' || w[i] > '9')
			return 0;
		v = (v * 10) + (w[i] - '0');
	}
	v = negative ? -v : v;
	if (v < lo || v > hi)
		return 0;
	*out = v;
	return 1;
}

static int weekday_of(const uint8_t *w, size_t n)
{
	int i;

	for (i = 0; i < 7; i++)
		if (n == 2u && memcmp(w, WEEKDAY[i], 2u) == 0)
			return i;
	return -1;
}

/* Each comma-separated item of `[v, v + n)` handed to `item`. */
static fzn_recur_err_t each(const uint8_t *v, size_t n, fzn_recur_rule_t *r,
                            fzn_recur_err_t (*item)(fzn_recur_rule_t *, const uint8_t *, size_t))
{
	size_t i = 0;

	if (!n)
		return FZN_RECUR_MALFORMED;
	while (i <= n) {
		size_t start = i;
		fzn_recur_err_t e;

		while (i < n && v[i] != ',')
			i++;
		if ((e = item(r, v + start, i - start)) != FZN_RECUR_OK)
			return e;
		i++;
	}
	return FZN_RECUR_OK;
}

static fzn_recur_err_t by_day(fzn_recur_rule_t *r, const uint8_t *w, size_t n)
{
	long ord = 0;
	int wd;

	if (n < 2u || r->n_by_day == FZN_RECUR_LIST_MAX || (wd = weekday_of(w + n - 2u, 2u)) < 0
	    || (n > 2u && (!number(w, n - 2u, -53, 53, &ord) || ord == 0)))
		return FZN_RECUR_MALFORMED;
	r->by_day[r->n_by_day].ordinal = (int8_t)ord;
	r->by_day[r->n_by_day++].weekday = (uint8_t)wd;
	return FZN_RECUR_OK;
}

static fzn_recur_err_t by_month_day(fzn_recur_rule_t *r, const uint8_t *w, size_t n)
{
	long v;

	if (r->n_by_month_day == FZN_RECUR_LIST_MAX || !number(w, n, -31, 31, &v) || v == 0)
		return FZN_RECUR_MALFORMED;
	r->by_month_day[r->n_by_month_day++] = (int8_t)v;
	return FZN_RECUR_OK;
}

static fzn_recur_err_t by_month(fzn_recur_rule_t *r, const uint8_t *w, size_t n)
{
	long v;

	if (r->n_by_month == 12u || !number(w, n, 1, 12, &v) || w[0] == '-' || w[0] == '+')
		return FZN_RECUR_MALFORMED;
	r->by_month[r->n_by_month++] = (uint8_t)v;
	return FZN_RECUR_OK;
}

static fzn_recur_err_t by_set_pos(fzn_recur_rule_t *r, const uint8_t *w, size_t n)
{
	long v;

	if (r->n_by_set_pos == FZN_RECUR_LIST_MAX || !number(w, n, -366, 366, &v) || v == 0)
		return FZN_RECUR_MALFORMED;
	r->by_set_pos[r->n_by_set_pos++] = (int16_t)v;
	return FZN_RECUR_OK;
}

fzn_recur_err_t fzn_recur_parse(const uint8_t *value, size_t len, fzn_recur_rule_t *out)
{
	fzn_recur_rule_t r;
	size_t i = 0;
	unsigned seen = 0;

	if (!value || !out)
		return FZN_RECUR_MALFORMED;
	memset(&r, 0, sizeof(r));
	r.interval = 1u;
	while (i < len) {
		size_t start = i, eq, end;
		const uint8_t *k, *v;
		size_t kn, vn;
		unsigned bit;
		long num;
		fzn_recur_err_t e = FZN_RECUR_OK;

		while (i < len && value[i] != ';')
			i++;
		end = i++;
		for (eq = start; eq < end && value[eq] != '='; eq++)
			;
		if (eq == end)
			return FZN_RECUR_MALFORMED;
		k = value + start;
		kn = eq - start;
		v = value + eq + 1u;
		vn = end - eq - 1u;
		if (is(k, kn, "FREQ")) {
			bit = 1u;
			if (is(v, vn, "DAILY"))
				r.freq = FZN_RECUR_DAILY;
			else if (is(v, vn, "WEEKLY"))
				r.freq = FZN_RECUR_WEEKLY;
			else if (is(v, vn, "MONTHLY"))
				r.freq = FZN_RECUR_MONTHLY;
			else if (is(v, vn, "YEARLY"))
				r.freq = FZN_RECUR_YEARLY;
			else if (is(v, vn, "SECONDLY") || is(v, vn, "MINUTELY") || is(v, vn, "HOURLY"))
				return FZN_RECUR_UNSUPPORTED;
			else
				return FZN_RECUR_MALFORMED;
		} else if (is(k, kn, "INTERVAL")) {
			bit = 2u;
			if (!number(v, vn, 1, 100000, &num) || v[0] == '+')
				return FZN_RECUR_MALFORMED;
			r.interval = (uint32_t)num;
		} else if (is(k, kn, "COUNT")) {
			bit = 4u;
			if (!number(v, vn, 1, 100000000, &num) || v[0] == '+')
				return FZN_RECUR_MALFORMED;
			r.count = (uint32_t)num;
		} else if (is(k, kn, "UNTIL")) {
			bit = 8u;
			if (!fzn_content_line_time(v, vn, &r.until))
				return FZN_RECUR_MALFORMED;
			r.has_until = 1;
		} else if (is(k, kn, "WKST")) {
			int wd = weekday_of(v, vn);

			bit = 16u;
			if (wd < 0)
				return FZN_RECUR_MALFORMED;
			r.wkst = (uint8_t)wd;
		} else if (is(k, kn, "BYDAY")) {
			bit = 32u;
			e = each(v, vn, &r, by_day);
		} else if (is(k, kn, "BYMONTHDAY")) {
			bit = 64u;
			e = each(v, vn, &r, by_month_day);
		} else if (is(k, kn, "BYMONTH")) {
			bit = 128u;
			e = each(v, vn, &r, by_month);
		} else if (is(k, kn, "BYSETPOS")) {
			bit = 256u;
			e = each(v, vn, &r, by_set_pos);
		} else if (is(k, kn, "BYWEEKNO") || is(k, kn, "BYYEARDAY") || is(k, kn, "BYHOUR")
		           || is(k, kn, "BYMINUTE") || is(k, kn, "BYSECOND")) {
			return FZN_RECUR_UNSUPPORTED;
		} else {
			return FZN_RECUR_MALFORMED;
		}
		if (e != FZN_RECUR_OK)
			return e;
		/* EACH PART ONCE (RFC 5545: "MUST NOT occur more than once"). */
		if (seen & bit)
			return FZN_RECUR_MALFORMED;
		seen |= bit;
	}
	/* A FREQ, and not both COUNT and UNTIL; an ordinal day only where a
	 * month or a year holds it; BYSETPOS only beside another BY part. */
	if (!(seen & 1u) || ((seen & 4u) && (seen & 8u)))
		return FZN_RECUR_MALFORMED;
	for (i = 0; i < r.n_by_day; i++)
		if (r.by_day[i].ordinal
		    && (r.freq == FZN_RECUR_DAILY || r.freq == FZN_RECUR_WEEKLY
		        || (r.freq == FZN_RECUR_MONTHLY && (r.by_day[i].ordinal > 5 || r.by_day[i].ordinal < -5))))
			return FZN_RECUR_MALFORMED;
	if (r.n_by_set_pos && !(r.n_by_day || r.n_by_month_day || r.n_by_month))
		return FZN_RECUR_MALFORMED;
	*out = r;
	return FZN_RECUR_OK;
}

/* ---- the walk ------------------------------------------------------------ */

static int in_months(const fzn_recur_rule_t *r, int32_t m)
{
	size_t i;

	if (!r->n_by_month)
		return 1;
	for (i = 0; i < r->n_by_month; i++)
		if (r->by_month[i] == m)
			return 1;
	return 0;
}

static int month_day_matches(const fzn_recur_rule_t *r, int32_t y, int32_t m, int32_t d)
{
	int n = month_days(y, m);
	size_t i;

	if (!r->n_by_month_day)
		return 1;
	for (i = 0; i < r->n_by_month_day; i++) {
		int want = r->by_month_day[i] > 0 ? r->by_month_day[i] : n + 1 + r->by_month_day[i];

		if (want == d)
			return 1;
	}
	return 0;
}

/* Whether day `z` is one BYDAY names, its ordinal counted within
 * [first, last] -- the month, or the year. */
static int day_matches(const fzn_recur_rule_t *r, int64_t z, int64_t first, int64_t last)
{
	int wd = weekday(z);
	size_t i;

	if (!r->n_by_day)
		return 1;
	for (i = 0; i < r->n_by_day; i++) {
		const fzn_recur_day_t *b = &r->by_day[i];

		if (b->weekday != wd)
			continue;
		if (!b->ordinal)
			return 1;
		if (b->ordinal > 0 && (z - first) / 7 + 1 == b->ordinal)
			return 1;
		if (b->ordinal < 0 && -((last - z) / 7 + 1) == b->ordinal)
			return 1;
	}
	return 0;
}

static void add(fzn_recur_walk_t *w, int64_t z)
{
	size_t i, j;

	for (i = 0; i < w->n_set && w->set[i] < z; i++)
		;
	if ((i < w->n_set && w->set[i] == z) || w->n_set == sizeof(w->set) / sizeof(w->set[0]))
		return;
	for (j = w->n_set; j > i; j--)
		w->set[j] = w->set[j - 1u];
	w->set[i] = z;
	w->n_set++;
}

/* A month's days the rule makes, its BYDAY ordinals counted in
 * [first, last]. */
static void month_set(fzn_recur_walk_t *w, int32_t y, int32_t m, int64_t first, int64_t last)
{
	const fzn_recur_rule_t *r = &w->rule;
	int64_t z0 = days_from(y, m, 1);
	int d, n = month_days(y, m);

	if (!in_months(r, m))
		return;
	if (!r->n_by_day && !r->n_by_month_day) {
		if (w->start.day <= n)
			add(w, days_from(y, m, w->start.day));
		return;
	}
	for (d = 1; d <= n; d++)
		if (month_day_matches(r, y, m, d) && day_matches(r, z0 + d - 1, first, last))
			add(w, z0 + d - 1);
}

/* THE PERIOD's days into `w->set`, BYSETPOS applied. */
static void fill(fzn_recur_walk_t *w)
{
	const fzn_recur_rule_t *r = &w->rule;
	int64_t z, set[sizeof(w->set) / sizeof(w->set[0])];
	int32_t y, m, d;
	size_t i, n;

	w->n_set = 0;
	w->at = 0;
	switch (r->freq) {
	case FZN_RECUR_DAILY:
		civil(w->period, &y, &m, &d);
		if (in_months(r, m) && month_day_matches(r, y, m, d) && day_matches(r, w->period, 0, 0))
			add(w, w->period);
		break;
	case FZN_RECUR_WEEKLY:
		for (z = w->period; z < w->period + 7; z++) {
			civil(z, &y, &m, &d);
			if (!in_months(r, m))
				continue;
			/* BYDAY's weekdays, or the start's. */
			if (r->n_by_day ? day_matches(r, z, 0, 0)
			                : weekday(z) == weekday(days_from(w->start.year, w->start.month, w->start.day)))
				add(w, z);
		}
		break;
	case FZN_RECUR_MONTHLY:
		month_set(w, w->year, w->month, days_from(w->year, w->month, 1),
		          days_from(w->year, w->month, month_days(w->year, w->month)));
		break;
	case FZN_RECUR_YEARLY:
		if (!r->n_by_month && !r->n_by_month_day && !r->n_by_day) {
			if (w->start.day <= month_days(w->year, w->start.month))
				add(w, days_from(w->year, w->start.month, w->start.day));
		} else if (!r->n_by_month && !r->n_by_month_day) {
			/* BYDAY ALONE: its ordinals count within the year. */
			int64_t first = days_from(w->year, 1, 1), last = days_from(w->year, 12, 31);

			for (z = first; z <= last; z++)
				if (day_matches(r, z, first, last))
					add(w, z);
		} else {
			int32_t mm;

			for (mm = 1; mm <= 12; mm++) {
				int64_t first = days_from(w->year, mm, 1), last = days_from(w->year, mm, month_days(w->year, mm));

				/* BYMONTH ALONE: the start's day in each; otherwise each
				 * month's days, every month where BYMONTHDAY stands
				 * without BYMONTH (RFC 5545's table: it expands YEARLY),
				 * BYDAY's ordinals counted within the month. */
				if (!r->n_by_month_day && !r->n_by_day) {
					if (in_months(r, mm) && w->start.day <= month_days(w->year, mm))
						add(w, days_from(w->year, mm, w->start.day));
					continue;
				}
				month_set(w, w->year, mm, first, last);
			}
		}
		break;
	}
	if (!r->n_by_set_pos || !w->n_set)
		return;
	n = w->n_set;
	memcpy(set, w->set, n * sizeof(set[0]));
	w->n_set = 0;
	for (i = 0; i < r->n_by_set_pos; i++) {
		long p = r->by_set_pos[i];

		if (p > 0 && (size_t)p <= n)
			add(w, set[p - 1]);
		else if (p < 0 && (size_t)(-p) <= n)
			add(w, set[(long)n + p]);
	}
}

static void advance(fzn_recur_walk_t *w)
{
	const fzn_recur_rule_t *r = &w->rule;
	int64_t months;

	switch (r->freq) {
	case FZN_RECUR_DAILY:
		w->period += r->interval;
		break;
	case FZN_RECUR_WEEKLY:
		w->period += 7 * (int64_t)r->interval;
		break;
	case FZN_RECUR_MONTHLY:
		months = (int64_t)w->year * 12 + (w->month - 1) + r->interval;
		w->year = (int32_t)(months / 12);
		w->month = (int32_t)(months % 12) + 1;
		break;
	case FZN_RECUR_YEARLY:
		w->year += (int32_t)r->interval;
		break;
	}
}

fzn_recur_err_t fzn_recur_begin(fzn_recur_walk_t *walk, const fzn_recur_rule_t *rule,
                                const fzn_content_time_t *start)
{
	int64_t z;

	if (!walk || !rule || !start || start->month < 1u || start->month > 12u || start->day < 1u
	    || start->day > month_days(start->year, start->month) || start->year == 0u
	    || rule->interval == 0u || rule->freq < FZN_RECUR_DAILY || rule->freq > FZN_RECUR_YEARLY)
		return FZN_RECUR_MALFORMED;
	memset(walk, 0, sizeof(*walk));
	walk->rule = *rule;
	walk->start = *start;
	z = days_from(start->year, start->month, start->day);
	walk->year = start->year;
	walk->month = start->month;
	walk->period = rule->freq == FZN_RECUR_WEEKLY ? z - ((weekday(z) - rule->wkst + 7) % 7) : z;
	return FZN_RECUR_OK;
}

/* Whether `t` is past the rule's UNTIL. */
static int past_until(const fzn_recur_rule_t *r, const fzn_content_time_t *t)
{
	const fzn_content_time_t *u = &r->until;
	uint64_t a, b;

	if (!r->has_until)
		return 0;
	a = ((((((uint64_t)t->year * 13u + t->month) * 32u + t->day) * 24u + t->hour) * 60u + t->minute) * 61u) + t->second;
	b = ((((((uint64_t)u->year * 13u + u->month) * 32u + u->day) * 24u + (u->has_time ? u->hour : 23u)) * 60u
	      + (u->has_time ? u->minute : 59u)) * 61u)
	    + (u->has_time ? u->second : 60u);
	return a > b;
}

int fzn_recur_next(fzn_recur_walk_t *walk, fzn_content_time_t *out)
{
	int64_t start_day;
	unsigned idle = 0;

	if (!walk || !out || walk->done)
		return 0;
	if (walk->rule.count && walk->emitted >= walk->rule.count) {
		walk->done = 1;
		return 0;
	}
	start_day = days_from(walk->start.year, walk->start.month, walk->start.day);
	/* THE START FIRST, always. */
	if (!walk->started) {
		walk->started = 1;
		fill(walk);
		if (past_until(&walk->rule, &walk->start)) {
			walk->done = 1;
			return 0;
		}
		walk->emitted++;
		*out = walk->start;
		return 1;
	}
	for (;;) {
		while (walk->at < walk->n_set) {
			int64_t z = walk->set[walk->at++];
			int32_t y, m, d;
			fzn_content_time_t t;

			if (z <= start_day)
				continue;
			civil(z, &y, &m, &d);
			if (y > 9999) {
				walk->done = 1;
				return 0;
			}
			t = walk->start;
			t.year = (uint16_t)y;
			t.month = (uint8_t)m;
			t.day = (uint8_t)d;
			if (past_until(&walk->rule, &t)) {
				walk->done = 1;
				return 0;
			}
			walk->emitted++;
			*out = t;
			return 1;
		}
		if (++idle > IDLE_PERIODS_MAX || walk->year > 9999) {
			walk->done = 1;
			return 0;
		}
		advance(walk);
		fill(walk);
		if (walk->n_set)
			idle = 0;
	}
}
