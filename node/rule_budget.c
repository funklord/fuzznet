/* What one rule may cost, and when it is heavy or to be suspended: sec 2081. */
#include "rule_budget.h"

#include <stdlib.h>
#include <string.h>

#include "../log/retain.h"

const char *fzn_rule_measure_name(fzn_rule_measure_t m)
{
	switch (m) {
	case FZN_RULE_MOVED:
		return "moved";
	case FZN_RULE_KEPT:
		return "stored";
	case FZN_RULE_HELD:
		return "held";
	default:
		return "none";
	}
}

const char *fzn_rule_state_name(fzn_rule_state_t s)
{
	switch (s) {
	case FZN_RULE_HEAVY:
		return "heavy";
	case FZN_RULE_SUSPENDED:
		return "suspended";
	default:
		return "ok";
	}
}

static uint64_t sum(uint64_t a, uint64_t b)
{
	return UINT64_MAX - a < b ? UINT64_MAX : a + b;
}

static void measures_of(const uint64_t c[FZN_RULE_COUNTS], uint64_t out[FZN_RULE_MEASURES])
{
	out[FZN_RULE_MOVED] = sum(sum(c[FZN_RULE_UP], c[FZN_RULE_DOWN]), sum(c[FZN_RULE_SERVED_IN], c[FZN_RULE_SERVED_OUT]));
	out[FZN_RULE_KEPT] = c[FZN_RULE_STORED];
	out[FZN_RULE_HELD] = c[FZN_RULE_LOOP_US];
}

void fzn_rule_budget_measure(const fzn_rule_load_row_t *row, uint64_t now_s, fzn_rule_measured_t *out)
{
	uint64_t hour[FZN_RULE_COUNTS], day[FZN_RULE_COUNTS];

	memset(out, 0, sizeof(*out));
	if (!row)
		return;
	fzn_rule_load_window(row, now_s, hour, day);
	measures_of(day, out->day);
	measures_of(hour, out->hour);
}

void fzn_rule_watches_free(fzn_rule_watches_t *w)
{
	if (!w)
		return;
	free(w->rows);
	memset(w, 0, sizeof(*w));
}

void fzn_rule_watches_forget(fzn_rule_watches_t *w, uint64_t before_s)
{
	size_t i, kept = 0;

	if (!w)
		return;
	for (i = 0; i < w->n; i++)
		if (w->rows[i].judged_s >= before_s)
			w->rows[kept++] = w->rows[i];
	w->n = kept;
}

static fzn_rule_watch_t *watch_of(fzn_rule_watches_t *w, const uint8_t id[FZN_RULE_ID_LEN], int make)
{
	size_t i;

	for (i = 0; i < w->n; i++)
		if (memcmp(w->rows[i].id, id, FZN_RULE_ID_LEN) == 0)
			return &w->rows[i];
	if (!make)
		return NULL;
	if (w->n == w->cap) {
		const size_t cap = w->cap ? 2u * w->cap : 16u;
		fzn_rule_watch_t *rows = realloc(w->rows, cap * sizeof(*rows));

		if (!rows)
			return NULL;
		w->rows = rows;
		w->cap = cap;
	}
	memset(&w->rows[w->n], 0, sizeof(w->rows[0]));
	memcpy(w->rows[w->n].id, id, FZN_RULE_ID_LEN);
	return &w->rows[w->n++];
}

void fzn_rule_watches_restart(fzn_rule_watches_t *w, const uint8_t id[FZN_RULE_ID_LEN], uint64_t now_s)
{
	fzn_rule_watch_t *r;

	if (w && id && (r = watch_of(w, id, 0)) != NULL && r->over_since_s)
		r->over_since_s = now_s ? now_s : 1u;
}

/* `a / b` against `c / d`, in whole bytes: 1 where the first is more. */
static int more_past(uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
	/* a*d > c*b, without overflow: as long doubles, the precision of a
	 * comparison and not of a sum. */
	return (long double)a * (long double)d > (long double)c * (long double)b;
}

int fzn_rule_budget_judge(fzn_rule_watches_t *w, const uint8_t id[FZN_RULE_ID_LEN],
                          const fzn_rule_measured_t *m, const fzn_rule_budget_t *budget, int suspended,
                          int may_suspend, uint64_t now_s, fzn_rule_verdict_t *out)
{
	fzn_rule_watch_t *watch = NULL, once;
	int racing = 0, remembered = 1;
	size_t k;

	memset(out, 0, sizeof(*out));
	out->worst = FZN_RULE_MEASURES;
	if (!m || !budget)
		return 1;
	for (k = 0; k < FZN_RULE_MEASURES; k++) {
		const uint64_t b = budget->day[k];

		if (!b)
			continue;
		if (out->worst == FZN_RULE_MEASURES || more_past(m->day[k], b, out->measured, out->budget)) {
			out->worst = (fzn_rule_measure_t)k;
			out->measured = m->day[k];
			out->budget = b;
		}
		/* THE HOUR'S PACE AS A DAY, against `over` times the day's budget. */
		if (budget->over && (long double)m->hour[k] * 24.0L >= (long double)b * (long double)budget->over)
			racing = 1;
	}
	if (out->worst != FZN_RULE_MEASURES && out->measured > out->budget)
		out->state = FZN_RULE_HEAVY;
	if (w && id)
		watch = watch_of(w, id, 1);
	if (!watch) {
		memset(&once, 0, sizeof(once));
		watch = &once;
		remembered = !(w && id);
	}
	watch->judged_s = now_s;
	if (!racing)
		watch->over_since_s = 0;
	else if (!watch->over_since_s)
		watch->over_since_s = now_s ? now_s : 1u;
	out->racing = racing;
	out->racing_since_s = racing ? watch->over_since_s : 0u;
	if (suspended) {
		out->state = FZN_RULE_SUSPENDED;
		return remembered;
	}
	out->suspend = racing && may_suspend && budget->over && now_s >= watch->over_since_s
	               && now_s - watch->over_since_s >= budget->after_s;
	return remembered;
}

int fzn_rule_budget_spares(const struct fzn_retain_rule *r)
{
	if (!r)
		return 0;
	return r->kind == FZN_RETAIN_PRUNE || r->kind == FZN_RETAIN_THIN || (r->kind == FZN_RETAIN_POLICY && r->drop);
}

int fzn_rule_budget_confirms(const fzn_rule_measured_t *own, const fzn_rule_budget_t *budget, size_t others_heavy)
{
	int k;

	if (others_heavy)
		return 1;
	if (!own || !budget)
		return 0;
	for (k = 0; k < FZN_RULE_MEASURES; k++)
		if (budget->day[k] && own->day[k] > budget->day[k])
			return 1;
	return 0;
}
