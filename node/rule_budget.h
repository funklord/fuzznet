/*
 * WHAT ONE RULE MAY COST, AND WHAT IS DONE WHEN IT COSTS MORE, sec 2081: the
 * holder's estates run to hundreds of machines and two to four times as
 * many hosts, and asked for "evaluation and panic deactivation of
 * impossible (too heavy) rules". Each rule's load is counted against it
 * (sec 2068, `node/rule_load.h`); this judges a rule's counted day against
 * the estate's budget for one rule, and says when it is heavy -- an alarm,
 * warn only -- and when it has run so far past it for so long that it is
 * to be suspended.
 *
 * THREE MEASURES, each a day: MOVED, the bytes asked for the rule and their
 * answers', with what other hosts asked here for it and were answered;
 * STORED, the bytes it had kept here; HELD, the time its work held this
 * host's rounds. A budget of 0 for a measure is no budget for it.
 *
 * HEAVY is a day past its budget. SUSPENDED takes more: the last hour's
 * pace -- the hour's measure as a day -- `over` times the budget or more,
 * at every judging for `after_s`. A day's window would hold a burst long
 * past it, and suspend a rule for an hour's work it no longer does; the
 * hour's pace is what the rule does now.
 *
 * NEVER SUSPENDED by its load: a rule that lets go -- a prune, a drop
 * policy, a thin -- since stopping one makes the load grow; and a rule the
 * person marked to keep running. Both are still said heavy.
 *
 * Nothing here reads a setting or writes one: the daemon reads the budget
 * and keeps the suspensions as the estate's settings.
 */
#ifndef FZN_NODE_RULE_BUDGET_H
#define FZN_NODE_RULE_BUDGET_H

#include <stddef.h>
#include <stdint.h>

#include "rule_load.h"

struct fzn_retain_rule;

typedef enum fzn_rule_measure {
	FZN_RULE_MOVED = 0,
	FZN_RULE_KEPT,
	FZN_RULE_HELD,
	FZN_RULE_MEASURES
} fzn_rule_measure_t;

/* The measure's word, as the listings and the alarm say it: moved, stored,
 * held. */
const char *fzn_rule_measure_name(fzn_rule_measure_t m);

typedef struct fzn_rule_budget {
	/* A DAY'S, each: bytes moved, bytes stored, microseconds held. 0 is
	 * none. */
	uint64_t day[FZN_RULE_MEASURES];
	/* TIMES ITS BUDGET, sustained, that suspends it; 0 never suspends. */
	uint64_t over;
	/* SUSTAINED this long, seconds. */
	uint64_t after_s;
} fzn_rule_budget_t;

typedef struct fzn_rule_measured {
	uint64_t day[FZN_RULE_MEASURES];
	/* THE LAST HOUR'S, as `fzn_rule_load_window` gives it. */
	uint64_t hour[FZN_RULE_MEASURES];
} fzn_rule_measured_t;

/* A ROW'S MEASURES at `now_s`. */
void fzn_rule_budget_measure(const fzn_rule_load_row_t *row, uint64_t now_s, fzn_rule_measured_t *out);

typedef enum fzn_rule_state {
	FZN_RULE_OK = 0,
	FZN_RULE_HEAVY,
	FZN_RULE_SUSPENDED
} fzn_rule_state_t;

/* ok, heavy, suspended. */
const char *fzn_rule_state_name(fzn_rule_state_t s);

/* WHAT THE JUDGING REMEMBERS of each rule: since when its pace has been past
 * `over` times its budget, at each judging. Zeroed, it is ready; rows are
 * grown as rules are judged, and let go by `fzn_rule_watches_forget`. */
typedef struct fzn_rule_watch {
	uint8_t id[FZN_RULE_ID_LEN];
	uint64_t over_since_s; /* 0 while it is not */
	uint64_t judged_s;
} fzn_rule_watch_t;

typedef struct fzn_rule_watches {
	fzn_rule_watch_t *rows;
	size_t n, cap;
} fzn_rule_watches_t;

void fzn_rule_watches_free(fzn_rule_watches_t *w);
/* Rows not judged since `before_s`, let go. */
void fzn_rule_watches_forget(fzn_rule_watches_t *w, uint64_t before_s);
/* A RULE RESUMED: its sustained pace counted afresh from `now_s`, so a
 * rule a person has just resumed is not suspended again at the next
 * judging for the pace that suspended it. */
void fzn_rule_watches_restart(fzn_rule_watches_t *w, const uint8_t id[FZN_RULE_ID_LEN], uint64_t now_s);

typedef struct fzn_rule_verdict {
	fzn_rule_state_t state;
	/* THE MEASURE FURTHEST PAST ITS BUDGET, by how many times: its day and
	 * its budget. FZN_RULE_MEASURES where none has a budget. */
	fzn_rule_measure_t worst;
	uint64_t measured, budget;
	/* PAST `over` TIMES ITS BUDGET at the hour's pace, since when (0: not). */
	int racing;
	uint64_t racing_since_s;
	/* TO BE SUSPENDED NOW: racing for `after_s`, `over` not 0, may be. */
	int suspend;
} fzn_rule_verdict_t;

/* `id`'s measures judged at `now_s` against `budget`: `suspended` 1 where it
 * is already, `may_suspend` 0 for a rule never suspended by its load. 0
 * only where no memory could be had to remember it, the verdict then
 * judging this once alone. */
int fzn_rule_budget_judge(fzn_rule_watches_t *w, const uint8_t id[FZN_RULE_ID_LEN],
                          const fzn_rule_measured_t *m, const fzn_rule_budget_t *budget, int suspended,
                          int may_suspend, uint64_t now_s, fzn_rule_verdict_t *out);

/* WHETHER ANOTHER HOST'S LONE SUSPENSION IS TAKEN UP for the estate, sec
 * 2081: a root or an admin takes up a device's word only where its own
 * judgement of the rule agrees -- its OWN day past the budget on a measure
 * that has one, or `others_heavy` hosts besides the one that suspended it
 * saying the rule heavy in their own alarms, the part of the estate's sum
 * this host can see. A device alone, stolen or wrong, stops nothing
 * estate-wide; where this answers 0 the rule runs on and the person is told.
 * `own` NULL where this host counts nothing for the rule. */
int fzn_rule_budget_confirms(const fzn_rule_measured_t *own, const fzn_rule_budget_t *budget, size_t others_heavy);

/* 1 for a retention rule that lets go -- a prune, a drop policy, a thin --
 * which its load never suspends: stopping it makes the load grow. */
int fzn_rule_budget_spares(const struct fzn_retain_rule *r);

#endif /* FZN_NODE_RULE_BUDGET_H */
