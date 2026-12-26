/* node/rule_budget.h, sec 2081: a rule's day judged against its budget --
 * heavy past it, warned only; suspended only when its hour's pace is far
 * past it for long enough, never for a rule that lets go or one kept
 * running, and counted afresh when it is resumed. */
#include "../rule_budget.h"
#include "../../log/retain.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
static int checks;

static void check_at(int ok, int line, const char *what)
{
	checks++;
	if (!ok) {
		failures++;
		printf("  FAIL rule_budget_test.c:%d: %s\n", line, what);
	}
}

#define CHECK(cond, what) check_at((cond) ? 1 : 0, __LINE__, (what))

/* A DAY OF 2026-12-25, at 10:30. */
#define NOW (1798192800u + 1800u)

static const fzn_rule_budget_t BUDGET = { { 1000u, 5000u, 2000000u }, 10u, 3600u };

static void test_measures(void)
{
	fzn_rule_load_t t;
	fzn_rule_measured_t m;
	uint8_t id[FZN_RULE_ID_LEN];

	memset(&t, 0, sizeof(t));
	fzn_rule_id_of(FZN_RULE_RETAIN, "keep * copy", 11u, id);
	/* TWO HOURS AGO, counted first as time runs: in the day, not in the hour. */
	fzn_rule_load_count(&t, id, FZN_RULE_DOWN, 100u, NOW - 2u * 3600u);
	fzn_rule_load_count(&t, id, FZN_RULE_UP, 10u, NOW);
	fzn_rule_load_count(&t, id, FZN_RULE_DOWN, 20u, NOW);
	fzn_rule_load_count(&t, id, FZN_RULE_SERVED_IN, 30u, NOW);
	fzn_rule_load_count(&t, id, FZN_RULE_SERVED_OUT, 40u, NOW);
	fzn_rule_load_count(&t, id, FZN_RULE_ASKS, 999u, NOW);
	fzn_rule_load_count(&t, id, FZN_RULE_STORED, 7u, NOW);
	fzn_rule_load_count(&t, id, FZN_RULE_PRUNED, 888u, NOW);
	fzn_rule_load_count(&t, id, FZN_RULE_LOOP_US, 55u, NOW);
	fzn_rule_budget_measure(fzn_rule_load_get(&t, id), NOW, &m);
	CHECK(m.day[FZN_RULE_MOVED] == 200u, "moved is the bytes asked and answered, and served each way, in the day");
	CHECK(m.hour[FZN_RULE_MOVED] == 100u, "and in the hour, without what was moved two hours before");
	CHECK(m.day[FZN_RULE_KEPT] == 7u && m.day[FZN_RULE_HELD] == 55u,
	      "stored and held are the rule's stored bytes and its loop time; asks and pruned are no cost");
	fzn_rule_load_free(&t);
}

static void test_heavy_warns(void)
{
	fzn_rule_watches_t w;
	fzn_rule_measured_t m;
	fzn_rule_verdict_t v;
	uint8_t id[FZN_RULE_ID_LEN];
	fzn_rule_budget_t warn_only = BUDGET;

	memset(&w, 0, sizeof(w));
	memset(&m, 0, sizeof(m));
	memset(id, 7, sizeof(id));
	m.day[FZN_RULE_MOVED] = 1000u;
	(void)fzn_rule_budget_judge(&w, id, &m, &BUDGET, 0, 1, NOW, &v);
	CHECK(v.state == FZN_RULE_OK, "a day at its budget is not heavy");
	m.day[FZN_RULE_MOVED] = 1001u;
	m.day[FZN_RULE_KEPT] = 9000u;
	(void)fzn_rule_budget_judge(&w, id, &m, &BUDGET, 0, 1, NOW, &v);
	CHECK(v.state == FZN_RULE_HEAVY && v.worst == FZN_RULE_KEPT && v.measured == 9000u && v.budget == 5000u,
	      "past its budget it is heavy, the measure named the one furthest past");
	CHECK(!v.suspend && !v.racing, "a day past its budget at a slow hour is warned of, not suspended");
	m.day[FZN_RULE_MOVED] = 0;
	m.day[FZN_RULE_KEPT] = 0;
	m.hour[FZN_RULE_MOVED] = 1000u; /* a pace of 24000 a day, 24 times */
	warn_only.over = 0;
	(void)fzn_rule_budget_judge(&w, id, &m, &warn_only, 0, 1, NOW + 7200u, &v);
	(void)fzn_rule_budget_judge(&w, id, &m, &warn_only, 0, 1, NOW + 7200u * 2u, &v);
	CHECK(!v.suspend && !v.racing, "with `over` 0 nothing is ever suspended");
	{
		fzn_rule_budget_t none = BUDGET;

		memset(none.day, 0, sizeof(none.day));
		m.day[FZN_RULE_MOVED] = UINT64_MAX;
		(void)fzn_rule_budget_judge(&w, id, &m, &none, 0, 1, NOW, &v);
		CHECK(v.state == FZN_RULE_OK && v.worst == FZN_RULE_MEASURES && !v.suspend,
		      "a budget of 0 is none: nothing is heavy against it");
	}
	fzn_rule_watches_free(&w);
}

static void test_suspends_when_sustained(void)
{
	fzn_rule_watches_t w;
	fzn_rule_measured_t m;
	fzn_rule_verdict_t v;
	uint8_t id[FZN_RULE_ID_LEN];

	memset(&w, 0, sizeof(w));
	memset(&m, 0, sizeof(m));
	memset(id, 9, sizeof(id));
	/* NINE TIMES ITS BUDGET at the hour's pace: heavy, not racing. */
	m.hour[FZN_RULE_MOVED] = 375u;
	m.day[FZN_RULE_MOVED] = 9000u;
	(void)fzn_rule_budget_judge(&w, id, &m, &BUDGET, 0, 1, NOW, &v);
	CHECK(v.state == FZN_RULE_HEAVY && !v.racing, "nine times its budget is heavy and no more");
	/* TEN TIMES: racing from now; not suspended until an hour of it. */
	m.hour[FZN_RULE_MOVED] = 417u;
	(void)fzn_rule_budget_judge(&w, id, &m, &BUDGET, 0, 1, NOW, &v);
	CHECK(v.racing && v.racing_since_s == NOW && !v.suspend, "ten times its budget races, and is not suspended at once");
	(void)fzn_rule_budget_judge(&w, id, &m, &BUDGET, 0, 1, NOW + 3599u, &v);
	CHECK(v.racing && !v.suspend, "nor a second short of `after`");
	(void)fzn_rule_budget_judge(&w, id, &m, &BUDGET, 0, 1, NOW + 3600u, &v);
	CHECK(v.suspend && v.racing_since_s == NOW, "sustained for `after`, it is to be suspended");
	/* A JUDGING BELOW breaks it: counted afresh. */
	m.hour[FZN_RULE_MOVED] = 10u;
	(void)fzn_rule_budget_judge(&w, id, &m, &BUDGET, 0, 1, NOW + 3601u, &v);
	m.hour[FZN_RULE_MOVED] = 417u;
	(void)fzn_rule_budget_judge(&w, id, &m, &BUDGET, 0, 1, NOW + 3602u, &v);
	CHECK(!v.suspend && v.racing_since_s == NOW + 3602u, "one judging under the pace starts its hour again");
	(void)fzn_rule_budget_judge(&w, id, &m, &BUDGET, 0, 1, NOW + 3602u + 3600u, &v);
	CHECK(v.suspend, "and an hour more of it suspends it");
	/* ALREADY SUSPENDED: said, not suspended again. */
	(void)fzn_rule_budget_judge(&w, id, &m, &BUDGET, 1, 1, NOW + 3602u + 3601u, &v);
	CHECK(v.state == FZN_RULE_SUSPENDED && !v.suspend, "a rule suspended is said so, and not suspended again");
	/* RESUMED BY A PERSON: its hour counted from the resume. */
	fzn_rule_watches_restart(&w, id, NOW + 9000u);
	(void)fzn_rule_budget_judge(&w, id, &m, &BUDGET, 0, 1, NOW + 9001u, &v);
	CHECK(!v.suspend && v.racing_since_s == NOW + 9000u, "a rule resumed is not suspended again at the next judging");
	(void)fzn_rule_budget_judge(&w, id, &m, &BUDGET, 0, 1, NOW + 9000u + 3600u, &v);
	CHECK(v.suspend, "but an hour of the same pace after it suspends it again");
	fzn_rule_watches_free(&w);
}

static void test_never_suspended(void)
{
	fzn_rule_watches_t w;
	fzn_rule_measured_t m;
	fzn_rule_verdict_t v;
	fzn_retain_rule_t r;
	uint8_t id[FZN_RULE_ID_LEN];
	static const struct {
		const char *rule;
		int spares;
	} rules[] = {
		{ "prune * age 3d", 1 },         { "prune * copy count 5", 1 }, { "policy log drop", 1 },
		{ "keep * copy count 40", 0 },   { "policy log keep", 0 },      { "keep * age 30d", 0 },
	};
	size_t i;

	for (i = 0; i < sizeof(rules) / sizeof(rules[0]); i++) {
		const int parsed = fzn_retain_parse(rules[i].rule, strlen(rules[i].rule), &r) == FZN_RETAIN_OK;

		CHECK(parsed, rules[i].rule);
		CHECK(parsed && fzn_rule_budget_spares(&r) == rules[i].spares,
		      rules[i].spares ? "a rule that lets go is spared" : "a rule that keeps is not spared");
	}
	memset(&w, 0, sizeof(w));
	memset(&m, 0, sizeof(m));
	memset(id, 3, sizeof(id));
	m.hour[FZN_RULE_MOVED] = 1000000u;
	m.day[FZN_RULE_MOVED] = 1000000u;
	(void)fzn_rule_budget_judge(&w, id, &m, &BUDGET, 0, 0, NOW, &v);
	(void)fzn_rule_budget_judge(&w, id, &m, &BUDGET, 0, 0, NOW + 86400u, &v);
	CHECK(v.state == FZN_RULE_HEAVY && v.racing && !v.suspend,
	      "a rule that may not be suspended -- one that lets go, one kept running -- is heavy and never suspended");
	fzn_rule_watches_forget(&w, NOW + 86401u);
	CHECK(w.n == 0, "a rule not judged since is let go");
	fzn_rule_watches_free(&w);
}

/* A DEVICE'S LONE SUSPENSION TAKEN UP only where this host's own judgement
 * agrees: its own day past a budget, or another host saying it heavy. */
static void test_confirms(void)
{
	fzn_rule_measured_t own;
	fzn_rule_budget_t none;

	memset(&own, 0, sizeof(own));
	memset(&none, 0, sizeof(none));
	CHECK(!fzn_rule_budget_confirms(NULL, &BUDGET, 0), "a rule this host counts nothing for is not taken up on a device's word");
	CHECK(!fzn_rule_budget_confirms(&own, &BUDGET, 0), "nor one this host counts nothing of in a day");
	own.day[FZN_RULE_MOVED] = 1000u;
	own.day[FZN_RULE_KEPT] = 5000u;
	own.day[FZN_RULE_HELD] = 2000000u;
	CHECK(!fzn_rule_budget_confirms(&own, &BUDGET, 0), "nor one at its budget on every measure, not past it");
	own.hour[FZN_RULE_MOVED] = 1000000u;
	CHECK(!fzn_rule_budget_confirms(&own, &BUDGET, 0), "nor by an hour's pace this host's day does not hold");
	own.day[FZN_RULE_KEPT] = 5001u;
	CHECK(fzn_rule_budget_confirms(&own, &BUDGET, 0), "a day past one budget here confirms it");
	own.day[FZN_RULE_KEPT] = 0u;
	own.day[FZN_RULE_HELD] = 2000001u;
	CHECK(fzn_rule_budget_confirms(&own, &BUDGET, 0), "the time held as well");
	CHECK(!fzn_rule_budget_confirms(&own, &none, 0), "but no budget is never past");
	memset(&own, 0, sizeof(own));
	CHECK(fzn_rule_budget_confirms(&own, &BUDGET, 1), "another host besides the device saying it heavy confirms it");
	CHECK(fzn_rule_budget_confirms(NULL, &BUDGET, 2), "even where this host counts nothing for it");
}

int main(void)
{
	test_measures();
	test_heavy_warns();
	test_suspends_when_sustained();
	test_never_suspended();
	test_confirms();
	if (failures) {
		printf("rule_budget_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("rule_budget_test: all %d checks passed\n", checks);
	return 0;
}
