/*
 * A TASK, project.md sec 2212: something to be done once by the best host of
 * the estate there is, and by the next one where that fails. The holder's,
 * 2026-12-30: "it is fuzznets job to delegate among its hundreds of nodes who
 * does what. so it happens once and only the best node to do it (until
 * failure when the task gets reassigned to the next candidate)".
 *
 * This file is the part with no store and no clock of its own: what a task
 * says, who may do it, in which order, and where it stands by what its hosts
 * have said. Every host computes the same from the same records, so nobody is
 * in charge of handing out. `node/tasks.h` keeps, claims and tells.
 *
 * WHAT IT SAYS, words apart by single spaces, each NAME=VALUE, a space, a `%`
 * and a control written %XX in a value. What fuzznet cannot know it refuses
 * to guess: all of the first nine are to be there.
 *
 *     do=OPERATION       what is done, as a program offers it (a-z 0-9 . _ -)
 *     needs=COND,...     what a host must have, or `nothing`. COND is FACT=V,
 *                        FACT!=V, FACT>=N, FACT<=N, or FACT alone: has it
 *     best=WISH,...      the order of those, or `any`. WISH is most:FACT,
 *                        least:FACT or is:FACT=V, the first deciding first
 *     wake=TIME|no       how long a better host that is off is given to come on
 *     until=TIME|never   how long after its start it is still worth beginning
 *     next=TIME          how long each host is given to take it before the next
 *     alive=TIME         a host silent this long has lost its turn
 *     longest=TIME       a turn this long is ended
 *     twice=harmless     two hosts may be at it at once where the estate is cut
 *          |harmful      in two; or never, so that it waits for most of the
 *                        hosts named as its `voters` to agree
 *
 *     with=ARG           an argument of the operation; as many as there are
 *     from=02:00         not before: the next such time by the clock of the host that takes
 *          |2027-01-05T02:00  the statement, or that day's; or ms since 1970. Else when it
 *          |MS           was stated
 *     every=TIME         again each so often, counted from `from`
 *     after=NAME         once each time the task NAME has been done, the last time it was before
 *                        this was stated among them; and not while NAME is being done again. In
 *                        place of `from` and `every`: the other says when
 *     phase=MS           put there by the host that takes the statement: what `from` was for it,
 *                        or, stated again, what the runs were counted from before
 *     voters=ID,...      put there by it as well
 *
 * TIME is a number and s, m, h or d. AND WITH NOTHING THAT TIES: hosts equal
 * by every wish are ordered by `fzn_responsible_order` of the task and run, so
 * no two hosts ever share a place.
 */
#ifndef FZN_NODE_TASK_H
#define FZN_NODE_TASK_H

#include <stddef.h>
#include <stdint.h>

#include "../session/commitment.h"

#define FZN_TASK_NAME_MAX 64u
#define FZN_TASK_WORD_MAX 64u  /* an operation's, a fact's name or its value */
#define FZN_TASK_TEXT_MAX 4096u
#define FZN_TASK_TERMS_MAX 32u
#define FZN_TASK_VOTERS_MAX 5u
#define FZN_TASK_ID_LEN 8u /* of a host's key, and of a task's name's hash */

/* THE LEAST OF `alive`: records reach a large estate in some rounds, and a host
 * whose word is still on its way is no silent one. */
#define FZN_TASK_ALIVE_LEAST_MS 180000u
#define FZN_TASK_NEXT_LEAST_MS 10000u
/* HOW LONG ONE WORD MAY HOLD THE OTHERS UP by a time it names, sec 2460: when to try again, and
 * until when a program may be at a statement before this one, whose `alive` nobody knows any more. */
#define FZN_TASK_HOLDS_MOST_MS (7u * 86400000u)

typedef struct fzn_task_term {
	char how; /* needs: `=` `!` `>` `<` `?`; best: `m`ost `l`east `i`s */
	char fact[FZN_TASK_WORD_MAX + 1u];
	char value[FZN_TASK_WORD_MAX + 1u];
	int64_t number;
} fzn_task_term_t;

typedef struct fzn_task {
	char text[FZN_TASK_TEXT_MAX + 1u];
	char does[FZN_TASK_WORD_MAX + 1u];
	fzn_task_term_t needs[FZN_TASK_TERMS_MAX], best[FZN_TASK_TERMS_MAX];
	size_t n_needs, n_best;
	uint64_t from_ms, every_ms, until_ms, wake_ms, next_ms, alive_ms, longest_ms; /* 0: none */
	/* `from` AS A CLOCK HAS IT, for whoever takes the statement to say which moment that is;
	 * `from_ms` is 0 until `phase` says it. The day is 0 where only the time is said. */
	struct fzn_task_clock {
		int said, year, month, day, hour, minute;
	} clock;
	int phased; /* `phase` is there */
	/* THE ONE IT COMES AFTER, sec 2226; "" for none. `after_ms` is the reader's: when that was done last,
	 * by its words, 0 where it is not, and `after_gone` that there is no such task. A RUN IS THAT
	 * MOMENT, so that every host counts the same, also where the other was stated anew. */
	char after[FZN_TASK_NAME_MAX + 1u];
	uint64_t after_ms;
	uint64_t owed_ms; /* since when a run of it has waited and none was begun, as this host saw */
	int after_gone; /* 2 where that one comes itself after this */
	int harmful;
	uint8_t voters[FZN_TASK_VOTERS_MAX][FZN_TASK_ID_LEN];
	size_t n_voters;
	/* NOT IN THE TEXT, the reader's: whose name it is under, and when it was stated. */
	char name[FZN_TASK_NAME_MAX + 1u];
	uint8_t id[FZN_TASK_ID_LEN];
	uint64_t at_ms;
} fzn_task_t;

/* `text` READ into `t`: 1; or 0 with `why` in words -- every word that is
 * missing named with what it is for, so that it is written once and not
 * nine times. `name`, `id` and `at_ms` are left alone. */
int fzn_task_read(const char *text, size_t len, fzn_task_t *t, char *why, size_t cap);

/* A task's or an operation's name: a-z 0-9 `.` `_` `-`, 1 to 64. */
int fzn_task_name_ok(const char *name, size_t len);

/* A HOST as a task sees it: its facts, words NAME=VALUE apart by spaces, every
 * source's joined. `do.OPERATION` is how many of it it does at once. */
typedef struct fzn_task_host {
	uint8_t key[32];
	const char *facts;
	uint64_t heard_ms; /* when it was last heard, 0 never; now for this host */
	size_t underway;   /* how many tasks it is at */
	size_t busy;       /* how many of this operation, of its `do.OPERATION` */
	uint64_t from_ms;  /* when it last became able to take one: heard again, its offer changed, a turn of it over */
} fzn_task_host_t;

/* `fact` OF `facts`: 1 with its value unescaped, 0 where there is none. */
int fzn_task_fact(const char *facts, const char *fact, char value[FZN_TASK_WORD_MAX + 1u]);

/* HOW MUCH IS FREE, as this host is to say it, GiB: `said` again, what it said last (UINT64_MAX
 * nothing yet), until an eighth of that has come or gone, or a quarter of a GiB where that is more.
 * A disk in use never stands still, and each change is a record sent to every host. */
uint64_t fzn_task_free_said(uint64_t said, uint64_t free_bytes);

/* WHETHER `h` MAY DO IT, and `why` not where it may not (may be NULL). */
int fzn_task_may(const fzn_task_t *t, const fzn_task_host_t *h, char *why, size_t cap);

/* WHICH OF TWO is better for it, by its wishes alone: below 0 for `a`, above
 * for `b`, 0 where they are alike. */
int fzn_task_better(const fzn_task_t *t, const fzn_task_host_t *a, const fzn_task_host_t *b);

/* THOSE WHO MAY, the best first, into `order` (room for `n`): how many, or
 * SIZE_MAX where the hash or the memory failed. */
size_t fzn_task_order(const fzn_task_t *t, uint64_t run, const fzn_hash_ops_t *hash, const fzn_task_host_t *hosts,
                      size_t n, size_t *order);

/* WHAT A HOST SAID LAST of a task, each a letter of its record: c w d f l x o. */
typedef enum fzn_task_says {
	FZN_TASK_SAYS_CLAIMED = 0x63, /* it would do it, and waits for the voters */
	FZN_TASK_SAYS_WORKING = 0x77,
	FZN_TASK_SAYS_DONE = 0x64,
	FZN_TASK_SAYS_FAILED = 0x66, /* this host could not: the next one */
	FZN_TASK_SAYS_LATER = 0x6c,  /* no host could just now: again after `again_ms` */
	FZN_TASK_SAYS_WRONG = 0x78,  /* no host ever could: the task itself is wrong */
	FZN_TASK_SAYS_OVER = 0x6f    /* its turn went to another */
} fzn_task_says_t;

typedef struct fzn_task_word {
	uint8_t task[FZN_TASK_ID_LEN];
	uint8_t host[FZN_TASK_ID_LEN];
	fzn_task_says_t says;
	uint64_t stated_ms; /* of the statement it is about: of another, it says nothing */
	uint64_t run, turn; /* from 1 */
	uint64_t began_ms, said_ms, again_ms; /* heard for FZN_TASK_HOLDS_MOST_MS at most; `began_ms` 0: a claim given up, nothing begun */
	/* A PROGRAM MAY BE AT IT until then, by that host's clock, and for no longer: also after the
	 * word itself says it is over, where the program has not said so. 0: none is. */
	uint64_t until_ms;
	/* HOW MANY TIMES IN A ROW a program has said LATER by then, whichever host's, in this run and
	 * those before; `text` is the last's, also while the next try is under way. */
	uint64_t put_off;
	char text[FZN_TASK_WORD_MAX * 2u + 1u];
} fzn_task_word_t;

typedef struct fzn_task_vote {
	uint8_t task[FZN_TASK_ID_LEN], voter[FZN_TASK_ID_LEN], claimer[FZN_TASK_ID_LEN];
	uint64_t stated_ms, run, turn;
	uint64_t beat_ms; /* the claimer's word it answers, by its `said_ms` */
	uint64_t held_ms; /* until when the voter holds to it, by its own clock */
} fzn_task_vote_t;

typedef enum fzn_task_state {
	FZN_TASK_WAITING = 1, /* for its time: `since_ms` when */
	FZN_TASK_OPEN,        /* to be taken, since `since_ms` */
	FZN_TASK_CLAIMED,
	FZN_TASK_WORKING,
	FZN_TASK_DONE,
	FZN_TASK_WRONG,
	FZN_TASK_LATE /* not begun within its `until`, of its time or of its statement, the later */
} fzn_task_state_t;

typedef struct fzn_task_standing {
	fzn_task_state_t state;
	uint64_t run, turn; /* the one it is at, or the one to be taken */
	uint64_t since_ms;
	const fzn_task_word_t *by; /* who is at it, did it, or failed last; or NULL */
	uint64_t next_run_ms;      /* 0: none */
} fzn_task_standing_t;

/* UNTIL WHEN `w`, of a host at it, holds: `alive` from its last word, not past `longest`, which
 * a host that waits for the voters has not begun to use. */
uint64_t fzn_task_good_until(const fzn_task_t *t, const fzn_task_word_t *w);

/* WHERE IT STANDS by its hosts' words. `better`, for two hosts at one turn as an
 * estate cut in two may have, says which goes on: below 0 the first. NULL goes
 * by the greater key. */
void fzn_task_stands(const fzn_task_t *t, const fzn_task_word_t *words, size_t n, uint64_t now,
                     int (*better)(void *ctx, const uint8_t a[FZN_TASK_ID_LEN], const uint8_t b[FZN_TASK_ID_LEN]),
                     void *ctx, fzn_task_standing_t *out);

/* WHEN `t` WAS LAST DONE, by its hosts' words: of its latest run, and where two did that one the
 * first of them. 0 where it was not, or a later run was begun and is not done. */
uint64_t fzn_task_done_ms(const fzn_task_t *t, const fzn_task_word_t *words, size_t n, uint64_t now);

/* SAID BY A CLOCK THAT WAS WRONG, sec 2249: `w` is of a time, or of a run whose time, is ahead of
 * `now` by more than clocks set alike may be apart -- a quarter of `alive`, a minute at least. It
 * says nothing yet. */
int fzn_task_ahead(const fzn_task_t *t, const fzn_task_word_t *w, uint64_t now);

/* THE NEWEST WORD of this statement, of any run: NULL for none. */
const fzn_task_word_t *fzn_task_newest(const fzn_task_t *t, const fzn_task_word_t *words, size_t n, uint64_t now);

/* WHETHER THE RUN BEFORE the one it is at went by with nobody having begun it, nor this one yet. */
int fzn_task_passed(const fzn_task_t *t, const fzn_task_word_t *words, size_t n, const fzn_task_standing_t *s, uint64_t now);

/* WHETHER `host` HAD ITS TURN in this run and lost it: it is passed over. */
int fzn_task_spent(const fzn_task_t *t, const fzn_task_word_t *words, size_t n, const fzn_task_standing_t *s,
                   const uint8_t host[FZN_TASK_ID_LEN]);

/* WHEN host `self` (an index of `hosts`) should take the turn that is open: UINT64_MAX for
 * never. Each better one that is there gets `next` from when it could take it, or those
 * after it would all begin as it comes on; one that is off gets `wake`; one heard longer ago
 * than `there_ms` is off. */
uint64_t fzn_task_take_at(const fzn_task_t *t, const fzn_task_standing_t *s, const fzn_task_word_t *words, size_t n_words,
                          const fzn_task_host_t *hosts, const size_t *order, size_t n_order, size_t self,
                          uint64_t now, uint64_t there_ms);

/* WHERE TWO AT ONCE ARE HARMFUL. The claimer's word is good until `alive` after the last of
 * its words that most voters answered: that word's time, or 0 where most have not. */
uint64_t fzn_task_agreed(const fzn_task_t *t, const fzn_task_vote_t *votes, size_t n, const fzn_task_word_t *claim);

/* UNTIL WHEN A VOTER HOLDS to a vote given at `now`: what the claimer may go on for by it, and
 * a quarter of `alive` to spare. */
uint64_t fzn_task_vote_until(const fzn_task_t *t, uint64_t now);

/* UNTIL WHEN A PROGRAM MAY BE AT AN OLDER STATEMENT of the same task, by the words of hosts
 * other than `self`, with that to spare: 0 where none is. */
uint64_t fzn_task_older_until(const fzn_task_t *t, const fzn_task_word_t *words, size_t n,
                              const uint8_t self[FZN_TASK_ID_LEN], uint64_t now);

/* WHETHER A VOTER whose last vote is `mine` (NULL for none) may answer `claim`: its own
 * claimer again; or another, once the program of the one it answered has said that it is over,
 * or cannot be at it any longer. A turn behind the one voted for is never answered, nor any
 * while a program may be at an older statement. */
int fzn_task_may_vote(const fzn_task_t *t, const fzn_task_vote_t *mine, const fzn_task_word_t *words, size_t n,
                      const fzn_task_word_t *claim, uint64_t now);

#endif /* FZN_NODE_TASK_H */
