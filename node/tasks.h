/*
 * THE ESTATE'S TASKS, project.md sec 2212: kept, handed to one host at a time,
 * and told. What a task says and who comes next is `node/task.h`'s, the same
 * on every host; this is what a host does about it.
 *
 * IN THE LISTS OF THE RECORDS (sec 854), as holds and alarms are, so that they
 * reach every host and nothing here is a second store. ID is the first eight
 * bytes of the SHA-256 of the task's name, HOST of a host's key, in hex:
 *
 *     task      ID.HOST.NN `N M STATED OVER DIGEST TEXT`: the Nth of M parts of
 *                          what that host stated, as a record holds 256
 *                          bytes, and OVER the statement it put it in place
 *                          of. Read once all of it are there. The latest
 *                          stands; the same words put in place of the same
 *                          statement by two hosts are one, the earlier
 *     taskword  ID.HOST    `SAYS STATED RUN TURN BEGAN SAID AGAIN UNTIL PUTOFF TEXT`:
 *                          what that host said last of it (`fzn_task_word_t`)
 *     taskvote  ID.HOST    `CLAIMER STATED RUN TURN BEAT HELD`, a voter's
 *     fact      HOST.SOURCE  `NAME=VALUE ...`: what is so of that host, by
 *                          `fuzznet` itself, by `do` for what is offered
 *                          there, and by any program under its own name
 *
 * A WORD, A VOTE OR A FACT COUNTS ONLY FROM THE HOST IT IS OF, though a list
 * itself takes any host's.
 *
 * NO HOST CAN HAVE ANOTHER RUN ANYTHING IT DOES NOT OFFER: a task names an
 * operation, and what that is there is said by the program that offers it.
 */
#ifndef FZN_NODE_TASKS_H
#define FZN_NODE_TASKS_H

#include <stddef.h>
#include <stdint.h>

#include "../log/entry.h"
#include "records.h"
#include "task.h"

#define FZN_NODE_TASK_LIST "task"
#define FZN_NODE_TASK_WORD_LIST "taskword"
#define FZN_NODE_TASK_VOTE_LIST "taskvote"
#define FZN_NODE_FACT_LIST "fact"
#define FZN_NODE_FACT_SOURCE_MAX 37u /* what a record's key has left */

/* SO MANY TIMES IN A ROW a program may say that it cannot be done just now, before a person is told. */
#define FZN_NODE_TASKS_PUT_OFF_MOST 12u
/* WORK THAT IS NOT OFFERED HERE is weighed so seldom: for who is to be woken, and whether it is nobody's.
 * Every host weighs every task, against every host. */
#define FZN_NODE_TASKS_WEIGH_MS 15000u
/* WHAT THIS HOST SAID OF A TASK there is no more is taken back after so long. */
#define FZN_NODE_TASKS_GONE_MS 604800000u
/* A PROGRAM that has not asked for work this long offers it no longer. */
#define FZN_NODE_TASKS_OFFER_MS 90000u
/* A HOST NOT HEARD THIS LONG is off: in a large estate each is heard from in its
 * turn alone, as sec 2166 has it. */
#define FZN_NODE_TASKS_THERE_MS 3600000u
/* WORDS THAT OTHERS STAND IN PLACE OF are taken back after so long. */
#define FZN_NODE_TASKS_OLD_MS 3600000u

typedef struct fzn_node_tasks {
	const fzn_node_records_t *records;
	/* THE CLOCK TASKS GO BY, ms: the estate's time where there is one (sec 2249), as each host's
	 * own word is weighed by the others' clocks. NULL: the records'. */
	uint64_t (*now_ms)(void);
	const fzn_hash_ops_t *hash;
	const uint8_t *self; /* this host's key */
	/* THE ESTATE'S HOSTS, this one among them: the i'th, when it was last heard
	 * (0 never; now for this one) and its name as a person gave it, "" for
	 * none. 0 past the last. */
	int (*host_at)(void *ctx, size_t i, uint8_t key[32], uint64_t *heard_ms, char name[FZN_TASK_WORD_MAX + 1u]);
	void (*changed)(void *ctx, const char *name); /* written here, or a turn to hand out: may be NULL */
	/* `key` KEPT ON, or woken, for `for_ms`: may be NULL. */
	void (*keep_on)(void *ctx, const uint8_t key[32], uint64_t for_ms);
	/* FOR HOW LONG THIS HOST IS BACK, started or awake again, and has the records of no other
	 * since, in ms and 1 at least; 0 where it has heard one, or there is none. May be NULL. */
	uint64_t (*unheard_ms)(void *ctx);
	/* A TASK NOBODY DOES, told at every pass for as long as it is so: may be NULL. */
	void (*undone)(void *ctx, const fzn_task_t *t, const char *why);
	/* WHAT WAS DECIDED, a line for the caller's log: may be NULL. */
	void (*said)(void *ctx, fzn_entry_level_t level, const char *line);
	void *ctx;
	uint64_t there_ms; /* 0: FZN_NODE_TASKS_THERE_MS */
	int clock_known;   /* 1 where `now_ms` is the estate's time by the word of others */
	struct fzn_node_tasks_state *state; /* this module's, NULL at first */
} fzn_node_tasks_t;

typedef enum fzn_node_tasks_err {
	FZN_NODE_TASKS_OK = 0,
	FZN_NODE_TASKS_SAME = 1,       /* stated already, in the same words */
	FZN_NODE_TASKS_UNDER_WAY = 2,  /* left as it is */
	FZN_NODE_TASKS_MALFORMED = -1, /* `why` says what */
	FZN_NODE_TASKS_ABSENT = -2,
	FZN_NODE_TASKS_BACKEND = -3,
	FZN_NODE_TASKS_OVER = -4 /* the turn is another's now, or ended */
} fzn_node_tasks_err_t;

void fzn_node_tasks_free(fzn_node_tasks_t *n);
/* `now_ms` WAS PUT `step_ms` ON, or back: this host's turns and offers are of the same moments by
 * it as before, and what is under way here goes on. */
void fzn_node_tasks_clock_moved(fzn_node_tasks_t *n, int64_t step_ms);
/* A RECORD OF THESE LISTS CAME from another host: looked at in the next pass. */
void fzn_node_tasks_moved(fzn_node_tasks_t *n);

/* STATED: `text` as `node/task.h` has it, without `phase` and `voters`. The same name again in the
 * same words is the same task and changes nothing; in others it begins anew. */
fzn_node_tasks_err_t fzn_node_tasks_state(fzn_node_tasks_t *n, const char *name, size_t name_len, const char *text,
                                          size_t text_len, char *why, size_t cap);
/* STATED AGAIN in the words it has: a task done, or that nobody could do, is to be done now, and
 * one of `every` after that when it would have been. */
fzn_node_tasks_err_t fzn_node_tasks_again(fzn_node_tasks_t *n, const char *name, size_t name_len, char *why, size_t cap);
/* AND ONLY WHERE THAT ENDS NOTHING, sec 2242: UNDER_WAY, and nothing changed, where it is to be
 * done already or somebody is at it, as this host knows. */
fzn_node_tasks_err_t fzn_node_tasks_again_unless(fzn_node_tasks_t *n, const char *name, size_t name_len, char *why, size_t cap);
fzn_node_tasks_err_t fzn_node_tasks_drop(fzn_node_tasks_t *n, const char *name, size_t name_len);

typedef struct fzn_node_task_row {
	const fzn_task_t *task;
	fzn_task_standing_t stands; /* its `by` good while the row is */
	uint8_t by[32];             /* that word's host in full, zeros for none */
	size_t able, tried;         /* how many may do it, and of them had their turn */
	const char *undone;         /* why nobody does it, or NULL; good while the row is */
} fzn_node_task_row_t;

/* EACH TASK by name: 1, or 0 where the records could not be read. */
int fzn_node_tasks_each(fzn_node_tasks_t *n, void (*each)(void *ctx, const fzn_node_task_row_t *row), void *ctx);

typedef struct fzn_node_task_place {
	uint8_t host[32];
	size_t place;   /* 1 the best, 0 for one that may not */
	int there, spent;
	uint64_t since_ms; /* when the task is open, or was */
	uint64_t after_ms; /* how long after that its turn comes */
	const char *why;   /* it may not, or "" */
	const char *facts;
} fzn_node_task_place_t;

/* WHO WOULD DO IT, before it is stated or after: `text`, or where it is empty the task
 * `name` as it stands. The best first, then those who may not, with why. */
fzn_node_tasks_err_t fzn_node_tasks_plan(fzn_node_tasks_t *n, const char *name, size_t name_len, const char *text,
                                         size_t text_len, char *why, size_t cap,
                                         void (*each)(void *ctx, const fzn_node_task_place_t *p), void *ctx);

typedef struct fzn_node_task_turn {
	char name[FZN_TASK_NAME_MAX + 1u];
	uint64_t stated_ms, run, turn; /* said with every word of it, or it is another turn's */
	uint64_t alive_ms;
	uint64_t left_ms; /* of `longest`, as it is given */
	const char *text; /* what the task says, its `with` words in order */
} fzn_node_task_turn_t;

/* A PROGRAM ASKS FOR WORK, and by that offers `operation`, `places` at once: `*found` 1
 * with a turn, that is this program's from then on. To be asked again within
 * FZN_NODE_TASKS_OFFER_MS; `places` 0 takes the offer back. */
fzn_node_tasks_err_t fzn_node_tasks_take(fzn_node_tasks_t *n, const char *operation, size_t len, uint32_t places,
                                         fzn_node_task_turn_t *turn, int *found);
/* STILL AT IT, to be said each third of `alive`: OVER, and the program stops. IT STOPS OF ITSELF,
 * and is gone, before `alive` has passed since this last said OK, and where the task says
 * `twice=harmful` before `left_ms` has since it was given: the others begin after that. */
fzn_node_tasks_err_t fzn_node_tasks_alive(fzn_node_tasks_t *n, const char *name, size_t name_len, uint64_t stated_ms,
                                          uint64_t run, uint64_t turn);
/* HOW IT ENDED: DONE, FAILED, LATER with `after_ms`, or WRONG, and a line about it. To be said of
 * a turn that is over too, OVER the answer: nobody begins a harmful one beside a program that
 * may be at it yet. */
fzn_node_tasks_err_t fzn_node_tasks_ended(fzn_node_tasks_t *n, const char *name, size_t name_len, uint64_t stated_ms,
                                          uint64_t run, uint64_t turn, fzn_task_says_t how, uint64_t after_ms,
                                          const char *text, size_t text_len);

/* WHAT IS SO OF THIS HOST, by `source`: words NAME=VALUE, none to take them back. `own` 1
 * for the daemon's own, which alone may use the sources `fuzznet` and `do`. */
fzn_node_tasks_err_t fzn_node_tasks_fact(fzn_node_tasks_t *n, const char *source, size_t source_len, const char *text,
                                         size_t text_len, int own, char *why, size_t cap);

/* A PASS: turns taken, given up, voted on and lost. Every second at most does it look. */
void fzn_node_tasks_pass(fzn_node_tasks_t *n);

#endif /* FZN_NODE_TASKS_H */
