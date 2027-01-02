#ifndef FZN_RPC_CLIENT_CALLS_H
#define FZN_RPC_CLIENT_CALLS_H

#include <stddef.h>
#include <stdint.h>

#include "../log/entry.h"
#include "rpc_types.h"
#include "../messages/attachment.h" /* fuzznet's file reference, a line's attachment */
#include "../sticker/pack.h" /* fuzznet's sticker reference and manifest, which a node's stickers fill */
#include "rpc_sticker_read.h"   /* fzn_rpc_sticker_manifest_release, for fzn_rpc_sticker_manifest */

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Typed calls to the node (project.md sec 281), one function per request,
 * for both clients.
 *
 * WHY. Each client hand-encoded its requests -- 247 sites across 85 kinds --
 * and decoded the answers itself, and the two turned a refusal into words
 * differently. The cut-over to fuzznetd (sec 271, fuzznet sec 608 step 7)
 * rewrites what every request is; with the requests behind these functions
 * it rewrites them here, once, and the widgets do not change.
 *
 * WHAT A CALL DOES. Asks the node one verb -- a line to fuzznetd's local
 * socket and a line back -- and reads the answer into `out`. FZN_RPC_OK, or the
 * failure's code with `c->error` saying why in words: the node's own where it
 * gave some, otherwise what went wrong getting an answer at all.
 *
 * FROM SEVERAL THREADS, sec 2090: each thread calls on a handle of its own,
 * and then any call may be made from any thread at once -- every room a call
 * writes, a request built or an answer read, is its thread's own
 * (local/per_thread.h), and what a thread keeps on the heap between calls is
 * freed as it ends. ONE HANDLE used from two threads at once is the caller's
 * to serialize: its error, its reply and its answerer are its own. The
 * program's log (fzn_rpc_log_to) is set before a thread asks. The node's
 * command line, fzn_node_cli_main, and the address book's and calendar's
 * readers in pim/ are a program's, called from one thread.
 */
/* Answers a node's request in place of a socket: `reply` takes the reply line
 * and `*reply_len` its length, as fuzznetd would send it. For what must reach
 * no node at all -- the store listing's demo -- and for a test's scripted
 * node; FZN_RPC_OK, or a negative fzn_rpc_err_t if there is no answer. */
typedef int (*fzn_rpc_answer_t)(void *ctx, const char *verb, const char *arg, size_t arg_len,
                                 uint8_t *reply, size_t reply_cap, size_t *reply_len);

/* Answers a BINARY request in place of a socket (fuzznet sec 1152): `reply`
 * takes every answer message, each framed as the node frames it (two bytes
 * of length first). For a test's scripted node; FZN_RPC_OK, or a negative
 * fzn_rpc_err_t if there is no answer. */
typedef int (*fzn_rpc_binary_answer_t)(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply,
                                        size_t reply_cap, size_t *reply_len);

/* Room for fuzznetd's longest reply, which calls.c asserts. */
#define FZN_RPC_REPLY_MAX 16384

typedef struct fzn_rpc_call {
	/* The last failure, in words; empty after a success. */
	char error[256];
	/* The last failure's code, 0 after a success. */
	int error_code;
	/* Whether the last call got a well-formed answer back, refusal or not:
	 * "the daemon is there and said no" and "nothing answered" want
	 * different things from a person. */
	int answered;
	/* Whether the daemon ACCEPTED it and only its answer did not parse: the
	 * work was done and the report of it was lost. A caller may want to say
	 * that differently from "no" -- emptying the trash, say, has started
	 * erasing either way. Never set for a refusal or a broken frame. */
	int unreadable;
	/* Whether the last `set` was taken and HELD rather than written: a value
	 * changed faster than the node stores and carries it is answered `ok
	 * held`, and the newest held value is written about a second later, the
	 * ones before it dropped (fuzznet sec 1037). A read straight after still
	 * shows the last written value, so a caller says the chosen value is on
	 * its way rather than reading back and appearing to have lost it. */
	int held;
	/* THE SEARCH LAST FETCHED through this, sec 2189, which `fzn_rpc_search_get` asks
	 * for: another client searching meanwhile changes nothing of it. 0 for none,
	 * or from a node that names none. */
	uint32_t search_id;
	/* The reply, here rather than on each caller's stack. */
	uint8_t resp[FZN_RPC_REPLY_MAX];
	/* Where fuzznetd answers (sec 284). A path rather than a descriptor: fuzznet's client
	 * opens one connection per request, and fuzznetd restarts in place on
	 * a join, so a held descriptor would go stale. */
	char node_socket[108];
	/* Set, it answers every request and no socket is opened. */
	fzn_rpc_answer_t answer;
	void *answer_ctx;
	/* Set, it answers every binary request (local/rpc_binary.h); with `answer`
	 * set and this not, a call speaks text, as its scripted node does. */
	fzn_rpc_binary_answer_t binary_answer;
	void *binary_ctx;
	/* WHERE FAILURES ARE TOLD, the caller's and NULL until set: every call that
	 * fails is an entry under `local/rpc`, with what was asked -- its verb and
	 * subject, never what follows, which may be a password -- of which node, the
	 * code and its words. At error where nothing answered, warning where an
	 * answer did not parse or the request could not be made, and note where the
	 * node said no, which is often a person asking for what is not there. Each
	 * request is one at debug, and each binary answer at trace. A client made
	 * by fzn_rpc_init_at tells where `through` does. */
	void (*log)(void *ctx, fzn_entry_level_t level, const char *subsystem, const char *text);
	void *log_ctx;
	char asked[48]; /* its own: the request under way, for those entries */
	/* HOW LONG A CALL WAITS for its answer, in ms: 0 for the 10 s every call
	 * waits unless it says otherwise. One that waited it out returns
	 * FZN_RPC_ERR_TIMEOUT (sec 2027), the request having been written: the
	 * node may yet do it, so a write is asked again by the same id. */
	unsigned wait_ms;
	/* When what is sent next is to go, 0 for at once (`fzn_rpc_send_later`). */
	uint64_t later_ms;
} fzn_rpc_t;

void fzn_rpc_init(fzn_rpc_t *c);
/* THE PROGRAM'S LOG for every client made from here on, the widgets' own among
 * them, which no caller reaches to set one by one; NULL for none, as it is until
 * told. A client's own `log` may be set to another after. Set as the program
 * starts, before a thread makes a client: it is the one setting all share. */
void fzn_rpc_log_to(void (*log)(void *ctx, fzn_entry_level_t level, const char *subsystem, const char *text),
                    void *ctx);

int fzn_rpc_status(fzn_rpc_t *c, fzn_rpc_status_resp_t *out);
/* WHETHER THE NODE'S STORE IS IN MEMORY, fuzznet sec 1981: `*in_memory` 1 where
 * its disk takes none of its writes, and `*held` how many rows wait in RAM for
 * room -- lost if the node stops before there is some. Read from `get node`'s
 * `store` and `held`; 0 and 0 where the node does not say. FZN_RPC_OK, or the
 * call's failure. */
int fzn_rpc_store_held(fzn_rpc_t *c, int *in_memory, size_t *held);
/* Named objects (fuzznet sec 948). `values` is the allowed words, space
 * separated, empty for any word. `get` leaves *found 0 for an object not there. */
int fzn_rpc_object_add(fzn_rpc_t *c, const char *name, const char *values);
int fzn_rpc_object_set(fzn_rpc_t *c, const char *name, const char *value);
int fzn_rpc_object_get(fzn_rpc_t *c, const char *name, fzn_rpc_object_t *out, int *found);
/* A PROCEDURE CALLED IN BINARY on the node, fuzznet sec 1411: `name`, 1 to
 * FZN_RPC_PROCEDURE_NAME_MAX of a-z and 0-9, with `args` as bytes; its answer
 * into `out`, `*out_len` its length. FZN_RPC_ERR_BUFFER_TOO_SMALL when the
 * answer is longer than `cap`, `*out_len` then the whole answer's length;
 * FZN_RPC_ERR_UNKNOWN_MSG_TYPE for no such procedure, or a node from before
 * the binary call, whose text `call` is the caller's to ask.
 *
 * From several threads, each on a handle of its own, as every call (sec 2090):
 * its request and its answer are built and read in its thread's own room. */
#define FZN_RPC_PROCEDURE_NAME_MAX 32u
int fzn_rpc_procedure(fzn_rpc_t *c, const char *name, const uint8_t *args, size_t args_len, uint8_t *out,
                      size_t cap, size_t *out_len);
/* THE SAME OF ANOTHER HOST'S, sec 1901, `host` its key: at most FZN_RPC_PROCEDURE_AT_MAX
 * bytes of arguments, the node asking that host within its 3 s. The answer is as wide as
 * both hosts' `rrpc/answer-max` let, 64 KiB unless set lower, in one call (sec 2082); a
 * host from before sec 2082 answers 4096 at most, and its procedure pages as in text. A
 * procedure that pages, paging by `fzn_daemon_call_room`, is read whole here in one call
 * where it took a call a line's worth. A host this user is logged in at (sec 1835) is
 * asked in text, and said so. */
#define FZN_RPC_PROCEDURE_AT_MAX 4096u
int fzn_rpc_procedure_at(fzn_rpc_t *c, const uint8_t host[32], const char *name, const uint8_t *args, size_t args_len,
                         uint8_t *out, size_t cap, size_t *out_len);
int fzn_rpc_object_list(fzn_rpc_t *c, fzn_rpc_object_list_resp_t *out);
int fzn_rpc_object_remove(fzn_rpc_t *c, const char *name);

/* TASKS, fuzznet sec 2212: work any of an estate's hosts could do, done once, by the best of
 * them, and by the next where that one fails. What a task says is `node/task.h`'s words:
 * `do=backup needs=disk>=100 best=most:disk wake=5m until=never next=1m alive=5m longest=6h
 * twice=harmless`, all nine of those, and `with= from= every=` where wanted. A row's
 * strings are good for its call alone. */
typedef enum fzn_rpc_task_state {
	FZN_RPC_TASK_WAITING = 1, /* for its time, `since_ms` */
	FZN_RPC_TASK_OPEN,        /* to be begun */
	FZN_RPC_TASK_CLAIMED,     /* a host would begin it, and asks the others first */
	FZN_RPC_TASK_WORKING,
	FZN_RPC_TASK_DONE,
	FZN_RPC_TASK_WRONG, /* no host could ever do it, said one that tried */
	FZN_RPC_TASK_LATE   /* nobody began it in time */
} fzn_rpc_task_state_t;
typedef struct fzn_rpc_task {
	char name[65];
	fzn_rpc_task_state_t state;
	uint64_t run, turn;
	uint64_t stated_ms, since_ms, next_ms; /* next_ms: when it is to be done again, 0 never */
	char by[65];                           /* the host whose word it stands by, "" none */
	uint32_t able, tried;                  /* how many hosts may do it, and how many of them did try */
	char undone[256];                      /* why nobody does it, "" where somebody does or will */
	char said[257];                        /* what the last to end it said of it */
	char text[4097];                       /* as stated, and after that ` phase=MS`, when `from=` is, and ` voters=` */
} fzn_rpc_task_t;
typedef struct fzn_rpc_task_place {
	char host[65];
	uint32_t place; /* 1 the best, 0: it may not, and `why` */
	int there, spent;
	uint64_t since_ms; /* when the task is to be done, or was */
	uint64_t after_ms; /* and how long after that its turn comes */
	char why[256];
	char facts[8193];
} fzn_rpc_task_place_t;
typedef struct fzn_rpc_task_turn {
	char name[65];
	uint64_t stated_ms, run, turn;
	uint64_t alive_ms;
	uint64_t left_ms; /* of the time it may take, as it is given */
	char text[4097];
} fzn_rpc_task_turn_t;
/* STATED: the same name in the same words is the same task, and changes nothing. Words that
 * are not a task's: FZN_RPC_ERR_MALFORMED, and all that is wrong with them into `why`. */
int fzn_rpc_task_add(fzn_rpc_t *c, const char *name, const char *text, char *why, size_t why_cap);
int fzn_rpc_task_again(fzn_rpc_t *c, const char *name);
/* AND ONLY WHERE THAT ENDS NOTHING: `*under_way` 1, and nothing changed, where it is to be done
 * already or somebody is at it. For what asks each hour, as cron does. */
int fzn_rpc_task_again_unless(fzn_rpc_t *c, const char *name, int *under_way);
int fzn_rpc_task_drop(fzn_rpc_t *c, const char *name);
int fzn_rpc_task_list(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_task_t *t), void *ctx);
/* WHO WOULD DO IT, the best first and those who may not after, each with what is so of it:
 * `text` before it is stated, NULL for the task as it stands. */
int fzn_rpc_task_plan(fzn_rpc_t *c, const char *name, const char *text, char *why, size_t why_cap,
                      void (*each)(void *ctx, const fzn_rpc_task_place_t *p), void *ctx);
/* A PROGRAM THAT DOES `operation` asks for work, and by asking offers to do it, `places` at
 * once: at least once a minute, `places` 0 to stop. `*found` 1: this program has the turn. */
int fzn_rpc_task_take(fzn_rpc_t *c, const char *operation, uint32_t places, fzn_rpc_task_turn_t *turn, int *found);
/* IT IS AT `turn` YET, said each third of `alive_ms` or oftener. `*over` 1: the turn is another
 * host's now, or longer than it may be, or of what the task said before: the program stops its
 * work. IT STOPS OF ITSELF, and is gone, before `alive_ms` have passed since this last said that
 * it may go on, and where the task says twice=harmful before `left_ms` have since it was given:
 * another host begins after that. */
int fzn_rpc_task_alive(fzn_rpc_t *c, const fzn_rpc_task_turn_t *turn, int *over);
typedef enum fzn_rpc_task_how {
	FZN_RPC_TASK_ENDED_DONE = 3,
	FZN_RPC_TASK_ENDED_FAILED = 4, /* this host could not: the next one is to try */
	FZN_RPC_TASK_ENDED_LATER = 5,  /* no host could just now: again after `after_ms`, 0 its `next` */
	FZN_RPC_TASK_ENDED_WRONG = 6   /* no host ever could: told to the person, tried no more */
} fzn_rpc_task_how_t;
/* HOW `turn` ENDED, said of one that is `*over` too, once its program has stopped: nobody begins
 * what two may never do at once beside a program that may be at it yet. */
int fzn_rpc_task_ended(fzn_rpc_t *c, const fzn_rpc_task_turn_t *turn, fzn_rpc_task_how_t how, uint64_t after_ms,
                       const char *said, int *over);
/* WHAT IS SO OF THIS HOST, said by `source` (a program's name): words NAME=VALUE apart by
 * spaces, "" to take them back. fuzznet says system, arch, cores, memory (MiB), power, host
 * and name itself. */
int fzn_rpc_fact_set(fzn_rpc_t *c, const char *source, const char *text, char *why, size_t why_cap);

/* HOSTUP, fuzznet sec 1815: a machine held up while it is needed. TARGET is
 * `self`, a host's name, or sixteen hex digits or more of its key; times in
 * seconds since 1970, 0 for none. */
typedef struct fzn_rpc_hostup_hold {
	char target[17], holder[17]; /* the first 16 hex digits of each key */
	char tag[257]; /* within a record's 256-byte value, with the times */
	uint64_t from_s, for_s, every_s; /* every_s 0: once */
	uint64_t until_s;                /* the end of the window it stands in now; 0 not standing */
} fzn_rpc_hostup_hold_t;
typedef struct fzn_rpc_hostup_state {
	int held;
	uint64_t until_s; /* held: until when the last hold stands */
	size_t count;     /* held: how many */
	uint64_t next_s;  /* idle: when the next starts, 0 none */
	int heard_known;  /* 0: never heard, or not known */
	uint64_t heard_s; /* seconds since any peer of its machine was heard */
} fzn_rpc_hostup_state_t;
int fzn_rpc_hostup_add(fzn_rpc_t *c, const char *target, const char *tag, uint64_t seconds,
                       uint64_t at_s, uint64_t every_s);
/* `holder` the 16 hex digits of another host's hold, NULL for this host's. */
int fzn_rpc_hostup_remove(fzn_rpc_t *c, const char *target, const char *tag, const char *holder);
/* THE PLAIN SWITCH (sec 1827). `on` is no hold: a request that wakes TARGET
 * if it is off, once, and keeps it on until it is turned off -- as a machine
 * a person switched on stays on -- writing nothing `hostup-list` shows.
 * `off` ends that: off now if nothing holds it, else kept up for the holds,
 * and hostup's idle time rules it again; never an off kept to fire later.
 * FZN_RPC_OK either way; `*held` (NULL for none wanted) how many holds keep
 * it up, 0 for none. */
int fzn_rpc_hostup_switch(fzn_rpc_t *c, const char *target, int on, size_t *held);
int fzn_rpc_hostup_get(fzn_rpc_t *c, const char *target, fzn_rpc_hostup_state_t *out);

/* ANOTHER OF THIS USER'S MACHINES, spoken to through this one's node (fuzznet
 * sec 1834): `c` asks every call of `host`, 64 hex digits, by `through` -- a
 * client already pointed at this machine's node. There `remote/admin` must be
 * on and this machine an admin or a root of the estate; refused, the call
 * fails in that machine's words, and FZN_RPC_ERR_SEND_FAILED is only this
 * machine's own node not answering. A procedure (`rrpc NAME ARGS`) is called
 * there by name, under that machine's rules for calls. Text, one request and answer of a line's
 * length each, so what streams -- events, a file's bytes -- is not for it.
 * `at` and `through` must outlive `c`. FZN_RPC_OK, or malformed. */
typedef struct fzn_rpc_at {
	fzn_rpc_t *through;
	char host[65];
} fzn_rpc_at_t;
int fzn_rpc_init_at(fzn_rpc_t *c, fzn_rpc_at_t *at, fzn_rpc_t *through, const char *host);

/* A MACHINE REACHED BY A LOGIN (fuzznet sec 1835): one that is none of this
 * user's, where somebody gave them a name and a password. `visit_code` is what
 * this machine gives out to be found by, `FZL1:...`, no secret; on the other,
 * `visit` takes it with the name (`login:alice`) and the password, and says
 * only that it has begun -- the host's key into `host` -- so a machine that is
 * off holds nobody's window. `principal` NULL goes in as oneself, by this
 * device's key and no password, where that machine's owner gave a contact the
 * login (`fuzznet:KEY`, KEY the contact's). `visits` says how each goes; once one is
 * FZN_RPC_VISIT_IN, `fzn_rpc_init_at` by its host speaks to that machine.
 * What may be done there is that machine's to say: its settings `visit/admin`
 * and `visit/permit/SUBJECT`. `visit_who`, asked OF a machine visited, says
 * which: `*all` 1 for everything, 0 for what was granted; refused or
 * unsupported where the machine is spoken to in any other way.
 *
 * `visitors` is who is in at this machine, and `visitor_out` puts one out,
 * every visit of theirs; `visit_leave` is the visitor's own end, NULL every one. */
#define FZN_RPC_VISIT_CODE_MAX 219
#define FZN_RPC_VISIT_ASKING 1
#define FZN_RPC_VISIT_IN 2
#define FZN_RPC_VISIT_REFUSED 3	/* that name and password, and no more is told */
#define FZN_RPC_VISIT_BUSY 4	/* too many at that door: again in `again_s` */
#define FZN_RPC_VISIT_SILENT 5	/* off, out of reach, or it lets nobody visit */
typedef struct fzn_rpc_visit {
	char host[65];
	char principal[114];
	char where[80]; /* HOST:PORT */
	char audience[17];
	int state;
	uint32_t again_s;
	uint64_t in_s, quiet_s;
} fzn_rpc_visit_t;
typedef struct fzn_rpc_visitor {
	char principal[114];
	char source[17]; /* what let them in: `kept`, `outside` */
	uint64_t in_s, quiet_s;
} fzn_rpc_visitor_t;
int fzn_rpc_visit_code(fzn_rpc_t *c, char *out, size_t cap);
/* ANOTHER CODE, sec 1844, into `out`: every one given before opens nothing from
 * now on, and whoever is in stays in. */
int fzn_rpc_visit_code_new(fzn_rpc_t *c, char *out, size_t cap);
/* WHERE THE CODE SAYS THIS MACHINE IS, sec 1850, HOST PORT into `where`; `*inside`
 * where that is an address only its own network reaches, so that the code is of
 * no use beyond it. `visit_outside_set` says another for people outside: the
 * address of the router before it and the port that passes on, "HOST PORT"; NULL
 * takes it away. `visit_outside` is the one set, or "". */
#define FZN_RPC_VISIT_WHERE_MAX 260
int fzn_rpc_visit_where(fzn_rpc_t *c, char where[FZN_RPC_VISIT_WHERE_MAX + 1], int *inside);
int fzn_rpc_visit_outside(fzn_rpc_t *c, char where[FZN_RPC_VISIT_WHERE_MAX + 1]);
int fzn_rpc_visit_outside_set(fzn_rpc_t *c, const char *where);
int fzn_rpc_visit(fzn_rpc_t *c, const char *code, const char *principal, const char *password, char host[65]);
int fzn_rpc_visits(fzn_rpc_t *c, fzn_rpc_visit_t *rows, size_t cap, size_t *count);
/* WHERE THIS USER WAS LET IN BEFORE, sec 1845, the password never among it:
 * `fzn_rpc_visit` takes a row's `host` in place of the code. `visited_name` is what
 * they call it, "" for nothing; `visited_forget` a machine's key, NULL every one. */
typedef struct fzn_rpc_visited {
	char host[65];
	char principal[114];
	char where[80]; /* HOST:PORT */
	char name[65];	/* "" for none */
	uint64_t at_s;	/* last let in, since 1970 */
} fzn_rpc_visited_t;
int fzn_rpc_visited(fzn_rpc_t *c, fzn_rpc_visited_t *rows, size_t cap, size_t *count);
int fzn_rpc_visited_name(fzn_rpc_t *c, const char *host, const char *name);
int fzn_rpc_visited_forget(fzn_rpc_t *c, const char *host);
int fzn_rpc_visit_leave(fzn_rpc_t *c, const char *host);
int fzn_rpc_visit_who(fzn_rpc_t *c, char principal[114], int *all);
int fzn_rpc_visitors(fzn_rpc_t *c, fzn_rpc_visitor_t *rows, size_t cap, size_t *count);
int fzn_rpc_visitor_out(fzn_rpc_t *c, const char *principal);
/* THE DOOR ITSELF, this machine's: whose logins may visit -- an audience of
 * `fzn_rpc_login_list` -- or "" while nobody's may, as it comes; NULL shuts it,
 * and whoever is in is out. `door_admins` are the principals who may then do
 * everything this machine's own user may; `door_admin_set` adds or takes one. */
#define FZN_RPC_DOOR_ADMINS_MAX 64
typedef char fzn_rpc_door_admin_t[114];
int fzn_rpc_door(fzn_rpc_t *c, char audience[17]);
int fzn_rpc_door_set(fzn_rpc_t *c, const char *audience);
int fzn_rpc_door_admins(fzn_rpc_t *c, fzn_rpc_door_admin_t *rows, size_t cap, size_t *count);
int fzn_rpc_door_admin_set(fzn_rpc_t *c, const char *principal, int on);
/* ONE PROGRAM'S, sec 1840: what each principal may of `subject` -- its procedure,
 * or a verb's subject -- in `r`, `w` and `x` as `visit/permit/SUBJECT` has them,
 * `any` a principal too for everybody let in. `rights` "" takes a grant away. */
typedef struct fzn_rpc_door_grant {
	char principal[114];
	char rights[4];
} fzn_rpc_door_grant_t;
int fzn_rpc_door_grants(fzn_rpc_t *c, const char *subject, fzn_rpc_door_grant_t *rows, size_t cap, size_t *count);
int fzn_rpc_door_grant_set(fzn_rpc_t *c, const char *subject, const char *principal, const char *rights);
/* WHICH PROCEDURES HERE TAKE A VISITOR, sec 1847, as the programs at this node
 * said: each a subject a grant may name. None where none does. */
typedef struct fzn_rpc_door_subject {
	char name[33];
} fzn_rpc_door_subject_t;
int fzn_rpc_door_subjects(fzn_rpc_t *c, fzn_rpc_door_subject_t *rows, size_t cap, size_t *count);
/* ONE LEVEL of every subject in `subjects` at once, as a program that answers by
 * several procedures is of no use by one of them. What is taken away goes first. */
#define FZN_RPC_LET_NOTHING 0
#define FZN_RPC_LET_LOOK 1
#define FZN_RPC_LET_CHANGE 2
#define FZN_RPC_LET_ALL 3 /* everything on this machine */
int fzn_rpc_visitor_allow(fzn_rpc_t *c, const char *principal, int level, const fzn_rpc_door_subject_t *subjects,
                          size_t n);
/* SOMEBODY LET IN, all that takes: a login for the door, `level` of `subjects`, a
 * password where they have none, and then the door opened if it was shut. What
 * they then need is `fzn_rpc_visit_code`'s code, their name and the password,
 * which `told` holds once and nothing keeps: SO IT IS SHOWN WHATEVER IS ANSWERED, as
 * a failure after it was set leaves it theirs.
 * One whose password the door will not take is told by `password_state` and keeps
 * it: another made here would be the wifi's new one too.
 * A PASSWORD MADE AND NOT ANSWERED FOR (sec 2028) is kept in `password` with
 * `password_state` FZN_RPC_PASSWORD_NONE: it may be set or not, and is theirs if
 * it was. One the node refused is wiped. */
typedef struct fzn_rpc_let {
	char audience[17];  /* whose logins the door is for */
	int opened;	    /* it was shut until now */
	int password_state; /* FZN_RPC_PASSWORD_*, as it stands after; KEPT for a key's */
	char password[24];  /* made now, or "" */
} fzn_rpc_let_t;
int fzn_rpc_visitor_let(fzn_rpc_t *c, const char *principal, int level, const fzn_rpc_door_subject_t *subjects, size_t n,
                        fzn_rpc_let_t *told);
/* A RULE OF THE ESTATE'S, sec 1871: what one person may do on every machine of theirs, or
 * on those named, said once. It adds to what each machine lets them do by itself, or with
 * the level NOTHING takes away what the estate's other rules give (below); a machine a rule
 * reaches opens its door to them. `list` gives each rule to
 * `each`; `add` makes one and answers its name in `id`, its own `id` not read. A login they
 * come in by is another thing: `everywhere` makes both, as `visitor_let` does for one
 * machine, its password too where they have none. */
#define FZN_RPC_RULE_MACHINES 8
enum { FZN_RPC_RULE_NOTHING = 0, FZN_RPC_RULE_LOOK = 1, FZN_RPC_RULE_USE = 2, FZN_RPC_RULE_MANAGE = 3 };
typedef struct fzn_rpc_visit_rule {
	char id[9];
	int level;
	char what[33];					/* empty for everything */
	char machines[FZN_RPC_RULE_MACHINES][17];	/* by `fzn_rpc_machines`' name for each */
	size_t machine_count;				/* 0 for all */
	uint64_t until_s;				/* since 1970, 0 for no end */
	char who[128];
	int still;	/* an exception: gives over what a rule of NOTHING takes away (sec 1935) */
} fzn_rpc_visit_rule_t;
int fzn_rpc_visit_rules(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_visit_rule_t *r), void *ctx);
int fzn_rpc_visit_rule_add(fzn_rpc_t *c, const fzn_rpc_visit_rule_t *r, char id[9]);
/* WHY SOMEBODY MAY, at this machine, of `what` or (empty) of everything: the level and the one
 * line that gives it, or that nothing does. And the two usual reasons why not: that its door
 * is shut, and that they have no login. */
typedef struct fzn_rpc_visit_why {
	int level;	 /* 0 for nothing, else FZN_RPC_RULE_* */
	char by[33];	 /* "visit/admin" or "visit/permit", this machine's own settings; else empty */
	char rule[9];	 /* or the rule's name */
	int open, login;
} fzn_rpc_visit_why_t;
int fzn_rpc_visit_why(fzn_rpc_t *c, const char *principal, const char *what, fzn_rpc_visit_why_t *out);
int fzn_rpc_visit_rule_remove(fzn_rpc_t *c, const char *id);
/* WHERE THE ESTATE'S RULES START FROM, sec 1888: everything let, and rules of NOTHING take
 * away; nothing let, and rules give; or NONE, each machine's own settings, as before there
 * was a choice. An estate that never chose follows the build, which lets everything (sec
 * 1935): `_chosen` says which, and setting FZN_RPC_RULE_FROM_BUILT goes back to following it.
 * A rule of NOTHING wins over any rule that gives, but one marked `still`. To start from nothing
 * somebody must already be given everything, or it is refused as denied: make that
 * rule first. WHO may also be `machine:` and a machine's sixteen digits, or `machine:all`;
 * a person is `fuzznet:` and their key, as a visit by key is. */
enum { FZN_RPC_RULE_FROM_BUILT = -2, FZN_RPC_RULE_FROM_NONE = -1, FZN_RPC_RULE_FROM_DENY = 0, FZN_RPC_RULE_FROM_ALLOW = 1 };
int fzn_rpc_visit_rule_default(fzn_rpc_t *c, int *from);
int fzn_rpc_visit_rule_default_chosen(fzn_rpc_t *c, int *from, int *chosen);
int fzn_rpc_visit_rule_default_set(fzn_rpc_t *c, int from);
/* AND AS A PERSON DOES IT: to start from nothing, first a rule that this host's person
 * manages everything, where there is none, its name in `made` ("" for none made). */
int fzn_rpc_visit_rule_start(fzn_rpc_t *c, int from, char made[9]);
/* THE ESTATE'S GROUPS, sec 1892: a rule for `group:NAME` holds for each member of NAME, one
 * at a time added, by WHO as a rule names them (a person, a login, or `machine:DIGITS`). A
 * member taken out while it alone kept a person managing everything is refused, as a rule
 * ended would be. */
typedef struct fzn_rpc_visit_member {
	char id[9];
	char group[33];
	char who[128];
} fzn_rpc_visit_member_t;
int fzn_rpc_visit_member_add(fzn_rpc_t *c, const char *group, const char *who, char id[9]);
int fzn_rpc_visit_member_remove(fzn_rpc_t *c, const char *id);
int fzn_rpc_visit_members(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_visit_member_t *m), void *ctx);
/* A HOST REACHED OVER SSH, sec 1893: this host runs a bridge, `ssh -J jump far`, to reach
 * `host`. `jump` empty or NULL for none; `far` empty or NULL ends it. Read back as set, both
 * empty where none is. */
int fzn_rpc_ssh_way_set(fzn_rpc_t *c, const uint8_t host[32], const char *jump, const char *far);
int fzn_rpc_ssh_way(fzn_rpc_t *c, const uint8_t host[32], char jump[128], char far[128]);
/* TOLD WHO HAS A SAY, sec 1874: each device let in or taken out, each put in charge or no
 * more, each rule made, rewritten or ended, the last first. `seen` is this machine's alone:
 * what was done on it is, and the rest once `power_seen` says so, for every change up to
 * `at_s` -- the newest shown, so one that comes meanwhile is told yet. The node publishes
 * `power` as there is news. */
enum fzn_rpc_power_kind { FZN_RPC_POWER_DEVICE = 1, FZN_RPC_POWER_CHARGE = 2, FZN_RPC_POWER_RULE = 3 };
typedef struct fzn_rpc_power {
	int kind;
	char key[65];	 /* the device's, or the rule's name */
	int present;	 /* there now, or gone */
	uint64_t at_s;	 /* since 1970, when this machine learned it */
	char by[65];	 /* whose doing, "" for not known */
	int seen;
	char line[201];	 /* a rule's: LEVEL WHAT WHERE [until=S] WHO */
} fzn_rpc_power_t;
/* `unseen` may be NULL, and so may `each`, for the count alone. */
int fzn_rpc_power(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_power_t *p), void *ctx, size_t *unseen);
int fzn_rpc_power_seen(fzn_rpc_t *c, uint64_t at_s);
int fzn_rpc_visit_rule_everywhere(fzn_rpc_t *c, const fzn_rpc_visit_rule_t *r, char id[9], fzn_rpc_let_t *told);

/* A MACHINE OUT OF ITS PERSON'S ESTATE, sec 1883, into one of the machines' own, so that
 * its root reads none of the person's notes. Asked of the machine, `there`; `host` the
 * device it is to ask whether it has everything, 64 hex, NULL for any in charge.
 *
 * `ask` begins that and `apart` says how it stands. `leave` goes once it is FZN_RPC_APART_ALL
 * -- beside the machine whose invite `code` is, or on its own for NULL -- saying the new
 * host's key and what it is visited by. `back` undoes it, whole; `end` lets go for good of
 * what the machine held of the person's, with no way back: begun when it answers, and
 * over when `apart` is FZN_RPC_APART_NONE again. */
enum fzn_rpc_apart_state {
	FZN_RPC_APART_NONE = 0,	   /* nobody asked anything */
	FZN_RPC_APART_ASKING = 1,  /* `asked` so far */
	FZN_RPC_APART_ALL = 2,	   /* `host` has everything: it may leave */
	FZN_RPC_APART_LACKING = 3, /* `host` lacks `lacking`, by kind */
	FZN_RPC_APART_FAILED = 4,  /* `why` */
	FZN_RPC_APART_IS = 5,	   /* it has left: it was `was`, with `left` still to be told */
	FZN_RPC_APART_ENDING = 6,  /* what it held as `was` goes: `asked` files so far */
	FZN_RPC_APART_OUT = 7	   /* out of the estate by `host`, and its node stops: sec 2256 */
};
#define FZN_RPC_APART_KINDS 24
typedef struct fzn_rpc_apart {
	int state;
	char host[65], was[65];
	size_t asked, lacking, left;
	struct {
		char what[48]; /* "notes' keys", in English: a listing's word */
		size_t count;
	} kinds[FZN_RPC_APART_KINDS];
	size_t kind_count;
	char why[200];
} fzn_rpc_apart_t;
#define FZN_RPC_APART_CODE_MAX FZN_RPC_VISIT_CODE_MAX
int fzn_rpc_apart(fzn_rpc_t *there, fzn_rpc_apart_t *out);
/* AS IT STANDS FOR `key`, 64 hex, which this client asked about: FAILED, with why, where
 * what came of it is another device's, asked about from elsewhere since (sec 2189). That
 * one holding everything says nothing of this one. */
int fzn_rpc_apart_of(fzn_rpc_t *there, const char *key, fzn_rpc_apart_t *out);
int fzn_rpc_apart_ask(fzn_rpc_t *there, const char *host);
/* WHETHER `there` REFUSED THE LAST ASK only as another device is being asked about: asked
 * again in a moment it is taken, and nothing is wrong. */
int fzn_rpc_apart_waits(const fzn_rpc_t *there);
int fzn_rpc_apart_leave(fzn_rpc_t *there, const char *code, char key[65], char visit[FZN_RPC_APART_CODE_MAX + 1]);
/* THIS HOST OUT OF ITS ESTATE FOR GOOD, sec 2256, and not on as another: asked once more
 * whether the device `fzn_rpc_apart_ask` asked has everything, taken out by it, and reset,
 * its node stopping. `anyway` where that device lacks something, which goes with it. Taken
 * only after an asking that ended ALL, or LACKING with `anyway`; `fzn_rpc_apart` says how it
 * goes on, FAILED with why and nothing let go, or OUT, once, before the node stops. */
int fzn_rpc_apart_out(fzn_rpc_t *there, int anyway);
int fzn_rpc_apart_back(fzn_rpc_t *there);
int fzn_rpc_apart_end(fzn_rpc_t *there);

/* THE WHOLE OF IT FROM THE PERSON'S OWN DEVICE, `here`, which is to be in charge: a step a
 * second or so, none waiting on the machine for longer than one request.
 *
 * Zeroed, with `name` what the machine is to be called here. `tend` asks, brings here what
 * only the machine has -- its files fetched, what it shares shared here -- and asks again,
 * until `at` is FZN_RPC_APART_READY; `told` says what is still lacking meanwhile. `go` is
 * the person's word. After it `there` answers nobody: `tend` is given NULL, says yes to the
 * new host as a contact, logs in to it, and is done at FZN_RPC_APART_IN, from when the
 * machine is spoken to by `key` (`fzn_rpc_init_at`). `error` is why nothing goes on.
 *
 * `forget` is after `end`: the key the machine had, `was`, out of the estate. That one and
 * no other of the same machine, where the person may have a host of their own. */
enum fzn_rpc_apart_at {
	FZN_RPC_APART_BEGIN = 0,
	FZN_RPC_APART_CHECKING = 1,
	FZN_RPC_APART_READY = 2,
	FZN_RPC_APART_GOING = 3,
	FZN_RPC_APART_IN = 4,
	FZN_RPC_APART_STOPPED = 5
};
typedef struct fzn_rpc_apart_move {
	int at;
	char name[33];
	char key[65];
	char code[FZN_RPC_APART_CODE_MAX + 1];
	int beside;		/* it joins another, and asks to be nobody's contact */
	int known, visiting;
	uint64_t next_ms;	/* not asked again before */
	size_t brought;		/* files and shares seen to here */
	char of[65];		/* this device's key, which the machine is asked about; "" not yet */
	fzn_rpc_apart_t told;
	char error[200];
} fzn_rpc_apart_move_t;
int fzn_rpc_apart_tend(fzn_rpc_t *here, fzn_rpc_t *there, fzn_rpc_apart_move_t *m);
int fzn_rpc_apart_go(fzn_rpc_t *there, fzn_rpc_apart_move_t *m, const char *code);
int fzn_rpc_apart_forget(fzn_rpc_t *here, const char *was);
/* NO MORE THAN `level`, NOTHING or LOOK, of any subject granted to them here by name,
 * a follower's among them, which `door_subjects` does not list. */
int fzn_rpc_visitor_narrow(fzn_rpc_t *c, const char *principal, int level);
/* AND NO LONGER: no login for the door, or for `config` where it is shut, and
 * nothing granted by their name. They are out. */
int fzn_rpc_visitor_forbid(fzn_rpc_t *c, const char *principal, const fzn_rpc_door_subject_t *subjects, size_t n);
/* HOW A LOGIN'S PASSWORD STANDS, never what it is: none, good at a machine's door,
 * or good for the wifi alone, being under 15 characters or set by somebody let
 * manage the logins and no more. */
#define FZN_RPC_PASSWORD_NONE 0
#define FZN_RPC_PASSWORD_KEPT 1
#define FZN_RPC_PASSWORD_SHORT 2
#define FZN_RPC_PASSWORD_MANAGED 3
int fzn_rpc_login_password_state(fzn_rpc_t *c, const char *principal, int *state);
/* A PASSWORD NOBODY GUESSES, a hundred bits of it, none of its letters one that
 * reads as another: 0 where the system gives no randomness. */
int fzn_rpc_password_make(char out[24]);

/* A DEVICE LOST OR STOLEN, marked by hand on this one (fuzznet sec 1831):
 * `key` (64 hex digits) and every other host of its machine refused here, and
 * what it did since it was last its owner's undone here -- the roots it
 * removed stand again. It binds this device alone, so a person does the same
 * on each of the others, and is taken back by `fzn_rpc_lost_found`.
 *
 * `since_s`, seconds since 1970, is when it was last in its owner's hands, by
 * the times it signed itself; 0 for no such time: then all it did is kept up
 * to where it removed this device as a root, if it did. `keep_nothing` keeps
 * none of it. */
typedef struct fzn_rpc_lost_told {
	size_t marked;   /* hosts of the machine marked, or found */
	size_t left;     /* those the node would not */
	size_t removals; /* roots it removed, whose removal still counts here */
	size_t roots;    /* roots that stand on this device now */
	int acting;      /* this device is one of them */
} fzn_rpc_lost_told_t;
int fzn_rpc_lost_mark(fzn_rpc_t *c, const char *key, uint64_t since_s, int keep_nothing,
                      fzn_rpc_lost_told_t *told);
int fzn_rpc_lost_found(fzn_rpc_t *c, const char *key, fzn_rpc_lost_told_t *told);
/* EVERY KEY MARKED HERE, page by page, each to `each`. */
typedef struct fzn_rpc_lost {
	char key[65];
	uint64_t at_s;     /* when it was marked, seconds since 1970 */
	int keeps_nothing; /* none of what it did counts here */
} fzn_rpc_lost_t;
int fzn_rpc_lost_list(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_lost_t *l), void *ctx);

/* A DEVICE OF THIS USER'S MADE TO RING, so that it is found (fuzznet sec 2183): `key`, one of its
 * hosts' 64 hex digits, and every program of that machine asked with it. It rings two minutes at
 * the most; one not reached is asked again for five. What comes of it is told by `event ring KEY`
 * and read by `fzn_rpc_ring_list`. A node from before this says FZN_RPC_ERR_UNKNOWN_MSG_TYPE.
 *
 * STATES, as node/ring.h numbers them. Those from ENDED on are the last of a ring. */
#define FZN_RPC_RING_ASKING 1     /* not reached yet, or no longer: asked again */
#define FZN_RPC_RING_TOLD 2       /* reached; no program there has taken it up yet */
#define FZN_RPC_RING_SHOWN 3      /* a program there shows it and cannot sound */
#define FZN_RPC_RING_RINGS 4      /* it sounds */
#define FZN_RPC_RING_SILENT 5     /* nothing there can sound */
#define FZN_RPC_RING_ENDED 6      /* ended by somebody at the device */
#define FZN_RPC_RING_OVER 7       /* it rang its time out */
#define FZN_RPC_RING_STOPPED 8    /* ended by the one who asked */
#define FZN_RPC_RING_BUSY 9       /* asked too often: refused */
#define FZN_RPC_RING_DENIED 10    /* it lets this device make it ring no more */
#define FZN_RPC_RING_OLDER 11     /* a fuzznet from before this */
#define FZN_RPC_RING_UNREACHED 12 /* never reached, and given up */
/* AND OF ONE THAT MAKES THIS DEVICE RING NO MORE (sec 2194), `here` 1: */
#define FZN_RPC_RING_REFUSED 13   /* for `left_s`, having been ended by hand */
#define FZN_RPC_RING_BARRED 14    /* until it is let again */
typedef struct fzn_rpc_ring {
	char key[65];
	int here;        /* 1: `key` makes this device ring; 0: this one asks `key` to */
	int state;       /* FZN_RPC_RING_ */
	unsigned left_s; /* it still rings; of ENDED and REFUSED, until it may again */
	int lost;        /* `key` is marked lost here */
	int placed;      /* a position of it is held: the three below */
	int32_t lat_e7, lon_e7;
	uint64_t at_s;
	char name[257]; /* its own name, empty for none */
} fzn_rpc_ring_t;
int fzn_rpc_ring_start(fzn_rpc_t *c, const char *key, fzn_rpc_ring_t *out);
/* AND ONE THAT REFUSES THIS ONE, told to let it by this device being in charge of the estate, and
 * asked for a minute and a half until it has heard. Denied where this one is not in charge. */
int fzn_rpc_ring_insist(fzn_rpc_t *c, const char *key, fzn_rpc_ring_t *out);
int fzn_rpc_ring_stop(fzn_rpc_t *c, const char *key);
int fzn_rpc_ring_list(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_ring_t *r), void *ctx);
/* AND AT THE DEVICE THAT RINGS: ended by its person, whoever asks; and said by a program there that
 * has it, `sounds` 1 where it makes a noise and 0 where it only shows it, when it begins and again
 * every few seconds: what the device that asks is told is this, and nothing else. */
int fzn_rpc_ring_end(fzn_rpc_t *c);
/* NO MORE FROM `key`, which ends what it rings here (`bar` 1); or let it again, `bar` 0, which also
 * ends the while it is refused for having been ended by hand. */
int fzn_rpc_ring_bar(fzn_rpc_t *c, const char *key, int bar);
int fzn_rpc_ring_take(fzn_rpc_t *c, int sounds);
/* EVERY HOLD, page by page, each to `each`. */
int fzn_rpc_hostup_list(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_hostup_hold_t *h), void *ctx);

/* ALARMS, fuzznet sec 1817: what is wrong on a machine, raised and cleared by
 * checks. `level` is critical, error, warning or note. */
typedef struct fzn_rpc_alarm {
	char host[17];    /* the raising host's first 16 hex digits */
	char subject[257]; /* with the text, within a record's 256-byte value */
	char level[9];
	uint64_t since_s;
	int seen;
	char text[257];
} fzn_rpc_alarm_t;
/* WHOM AN ALARM IS ABOUT, sec 2198: its key's first 16 hex digits into `about`, 1 where that is
 * another machine than the one that says it -- one gone silent, or older, or not waking, which
 * the subject ends with. A list by the sayer put the cellar's silence on the phone. */
int fzn_rpc_alarm_about(const fzn_rpc_alarm_t *a, char about[17]);
int fzn_rpc_alarm_list(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_alarm_t *a), void *ctx);
int fzn_rpc_alarm_seen(fzn_rpc_t *c, const char *host, const char *subject);
/* A PROGRAM'S OWN, raised by its own check and cleared by it: never `fzn.`. */
int fzn_rpc_alarm_raise(fzn_rpc_t *c, const char *subject, const char *level, const char *text);
int fzn_rpc_alarm_clear(fzn_rpc_t *c, const char *subject);

/* NAMED FILES, fuzznet sec 1821: a file published under a name, landed by
 * rename at the path a host sets in `named/NAME`. `add` answers the file's
 * SHA-256 in hex and its length; `here` is landed, waiting, refused, or `-`
 * where this host does not want it. */
typedef struct fzn_rpc_named {
	char name[54];
	char sha256[65];
	uint64_t length;
	char by[17];
	uint64_t at_s;
	char here[9];
} fzn_rpc_named_t;
int fzn_rpc_named_add(fzn_rpc_t *c, const char *name, const char *path, char sha256[65], uint64_t *length);
int fzn_rpc_named_remove(fzn_rpc_t *c, const char *name);
int fzn_rpc_named_list(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_named_t *n), void *ctx);

/* What waits to cross and whether the rounds drain it (fuzznet sec 966):
 * `get sync-load`. LOAD is the last round's length as a share of its period,
 * per cent; VERDICT `ok`, `busy` (every round took its whole period) or
 * `growing` (a queue the rounds do not drain), which the holder wants said to
 * the person as a sign to write better rules. Each queue -- files, file-bytes,
 * asks, round-ms today -- its value now, peak and mean over sixteen rounds,
 * and its trend word. More queues are meant to come; past FZN_RPC_SYNC_QUEUES_MAX
 * the rest are not read. */
#define FZN_RPC_SYNC_QUEUES_MAX 16
typedef struct fzn_rpc_sync_queue {
	char name[24];
	uint64_t now, peak, mean;
	char trend[16]; /* `steady`, `growing`, as the node says it */
} fzn_rpc_sync_queue_t;
typedef struct fzn_rpc_sync_load {
	uint64_t load_pct;
	char verdict[16];
	fzn_rpc_sync_queue_t queues[FZN_RPC_SYNC_QUEUES_MAX];
	size_t count;
} fzn_rpc_sync_load_t;
int fzn_rpc_sync_load(fzn_rpc_t *c, fzn_rpc_sync_load_t *out);
/* What to tell a person about a verdict, or NULL when it is `ok`. */
const char *fzn_rpc_sync_load_advice(const fzn_rpc_sync_load_t *v);

/* A file one device of this user's alone has, sec 2215: `host` the first eight bytes of that
 * device's key, this one's too. */
typedef struct {
	uint8_t root[FZN_RPC_BLOB_HASH_LEN];
	uint8_t host[8];
} fzn_rpc_library_sole_entry_t;
typedef struct {
	fzn_rpc_library_sole_entry_t *entries;
	size_t count;
	size_t room;
} fzn_rpc_library_sole_t;

/* A list's room, given back; a static one held for the program's life need not. */
void fzn_rpc_peer_list_release(fzn_rpc_peer_list_resp_t *v);
void fzn_rpc_group_list_release(fzn_rpc_group_list_resp_t *v);
void fzn_rpc_group_show_release(fzn_rpc_group_show_resp_t *v);
void fzn_rpc_notes_list_release(fzn_rpc_notes_list_resp_t *v);
void fzn_rpc_library_list_release(fzn_rpc_library_list_all_t *v);
void fzn_rpc_music_list_release(fzn_rpc_music_list_t *v);
void fzn_rpc_photo_list_release(fzn_rpc_photo_list_t *v);
void fzn_rpc_gone_release(fzn_rpc_gone_t *v);
void fzn_rpc_library_sole_release(fzn_rpc_library_sole_t *v);
int fzn_rpc_peer_list(fzn_rpc_t *c, fzn_rpc_peer_list_resp_t *out);
/* Whether location is shared with each contact, filled into a list read above:
 * one listing, of who holds the stream. FZN_RPC_OK, or why the grants could
 * not be read, the node's words in c->error -- every contact then shown as
 * unshared, which a caller must not say (sec 2024). */
int fzn_rpc_peer_shares(fzn_rpc_t *c, fzn_rpc_peer_list_resp_t *out);
int fzn_rpc_group_list(fzn_rpc_t *c, fzn_rpc_group_list_resp_t *out);
/* What to call a group member the roster gives no name, member `i` of `v`:
 * a member is named by this user's contact for it, so a nameless row is this
 * user or somebody who is not a contact. Who this user is was read with the
 * roster: asking the node once per row cost a request for every member of a
 * group of strangers (2026-11-10). Static text. */
const char *fzn_rpc_group_nameless_label(const fzn_rpc_group_show_resp_t *v, size_t i);
/* `group` IN EACH CALL BELOW, and in each fzn_rpc_group_ call: this host's name for it, or its
 * chat id in 64 hex, which another device's rename does not move (fuzznet sec 2177). What is shown
 * says the name either way. */
int fzn_rpc_group_show(fzn_rpc_t *c, const char *group, size_t group_len,
                        fzn_rpc_group_show_resp_t *out);
/* The same with `chat_id` left unread, for a caller walking a listing that has it:
 * finding it costs a listing, so a walk of every group cost groups squared. */
int fzn_rpc_group_members(fzn_rpc_t *c, const char *group, size_t group_len,
                           fzn_rpc_group_show_resp_t *out);
/* What each member of `out`, read by fzn_rpc_group_show, holds of this host's
 * lines, and how many it has written: asked apart, a roster wanting it and most
 * readers of a group not. */
int fzn_rpc_group_water(fzn_rpc_t *c, const char *group, size_t group_len,
                         fzn_rpc_group_show_resp_t *out);
/* A group's lines, newest first, at most `cap`, in one walk of the group: every
 * sender, a member with no contact here too. `seq` is the line's send time in
 * milliseconds, what a read mark compares. */
typedef struct fzn_rpc_group_line {
	fzn_rpc_inbox_entry_t line;
	uint64_t seq;
	/* THE MEMBERS WHO READ this user's line, where they tell of their
	 * reading (fuzznet sec 1273); 0 over the text listing, which says only
	 * `read`. */
	unsigned read_by;
} fzn_rpc_group_line_t;
int fzn_rpc_group_lines(fzn_rpc_t *c, const char *group, size_t group_len, fzn_rpc_group_line_t *out,
                         size_t cap, size_t *count);
/*
 * WHERE A PAGE OF LINES ENDED (fuzznet sec 2006): the last line given, as the
 * node names it -- the caller's only to keep and hand back. Zeroed asks from
 * the newest. GIVEN counts the lines given so far, so a node from before the
 * request is asked by offset.
 */
typedef struct fzn_rpc_lines_place {
	uint8_t begun;
	uint64_t at;
	uint8_t device[32];
	uint64_t seq;
	size_t given;
} fzn_rpc_lines_place_t;
/* A CONVERSATION'S NEXT PAGE (fuzznet sec 2006): at most `cap` lines after
 * `*place`, newest first, `*place` left at the last given and `*more` 1 where
 * older ones follow. Asked by the line it ended at rather than an offset, so a
 * page costs the node its own lines however deep: a reader showing older lines
 * asks for the next page alone, never everything again. PEER a contact's name
 * or root key in hex -- everyone's when empty, a group's line then left out
 * as fzn_rpc_inbox_lines leaves it -- or for the group call a group's name or
 * id, without its `@`. A node from before the request is asked by offset,
 * which costs it the lines before. */
int fzn_rpc_inbox_lines_after(fzn_rpc_t *c, const char *peer, size_t peer_len, fzn_rpc_lines_place_t *place,
                               fzn_rpc_inbox_entry_t *out, size_t cap, size_t *count, int *more);
int fzn_rpc_group_lines_after(fzn_rpc_t *c, const char *group, size_t group_len, fzn_rpc_lines_place_t *place,
                               fzn_rpc_group_line_t *out, size_t cap, size_t *count, int *more);
/* A PAGE OF THEM, fuzznet sec 2007: from `from` lines past the newest, at
 * most `cap`, `*more` 1 when there are older still. GROUP a name or an id
 * in 64 hex, asked in binary by either, by the verb only where the node
 * cannot place it -- so its refusal is the verb's -- or reads no binary. */
int fzn_rpc_group_lines_page(fzn_rpc_t *c, const char *group, size_t group_len, size_t from,
                             fzn_rpc_group_line_t *out, size_t cap, size_t *count, int *more);
/* `peer` NULL or empty asks for this host's own stream. */
int fzn_rpc_group_history_show(fzn_rpc_t *c, const char *group, size_t group_len,
                                const char *peer, size_t peer_len,
                                fzn_rpc_group_history_show_resp_t *out);

/* ---- step 2 (sec 281): files, config, siblings, pairing, sending ---- */

/* Delete this device's copy of the file `root` (`remove file ROOT`): its
 * bytes go, and with them what this host said of it in the catalogue (fuzznet
 * sec 1009 -- a holder is a host describing the file), so the library lists
 * it while another device still does. Other devices' copies stay, and it can
 * be fetched again from one. One device at a time, as the holder scoped
 * deletion (project.md sec 181's context). Refused while a transfer of it
 * runs, and when nothing of it is here. */
int fzn_rpc_file_remove(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN]);
/* Who may fetch a stored file from this node (fuzznet sec 493): `to` a
 * contact's name, `@NAME` a group, or NULL for every contact at once (`set
 * file ROOT public|private`); `share` 0 takes it back (`revoke file`). A
 * file shared is fetchable by its reference; who holds the reference is
 * still the sender's to decide. */
int fzn_rpc_file_share(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], const char *to,
                        int share);
/* Whom the file is shared with (`get file ROOT shares`, fuzznet sec 1016):
 * every contact, a contact or a group, each by its key or id and this host's
 * name for it -- empty for one no longer a contact or group. `*out` is
 * grown by the call and kept. A share is taken back by fzn_rpc_file_share
 * with the key as 64 hex, whichever kind it is. */
typedef struct fzn_rpc_file_share {
	uint8_t kind; /* FZN_RPC_FILE_SHARE_EVERYONE, _CONTACT or _GROUP */
	uint8_t key[32];
	char name[FZN_RPC_PEER_NAME_MAX + 1];
} fzn_rpc_file_share_t;
#define FZN_RPC_FILE_SHARE_EVERYONE 0
#define FZN_RPC_FILE_SHARE_CONTACT 1
#define FZN_RPC_FILE_SHARE_GROUP 2
int fzn_rpc_file_shares(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN],
                         fzn_rpc_file_share_t **out, size_t *room, size_t *count);
/* What one contact may fetch from this node (`get file shared CONTACT`,
 * fuzznet sec 1028): every file held that it may -- by name, through a
 * group it is in, or as everyone -- by root. `*roots` grown and kept. */
typedef uint8_t fzn_rpc_root_t[FZN_RPC_BLOB_HASH_LEN];
int fzn_rpc_file_shared_with(fzn_rpc_t *c, const char *contact, fzn_rpc_root_t **roots, size_t *room,
                              size_t *count);
int fzn_rpc_blob_status(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN],
                         fzn_rpc_blob_status_resp_t *out);
int fzn_rpc_blob_fetch(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN],
                        fzn_rpc_blob_fetch_resp_t *out);
/* The same by the file's whole reference, as a message names one: fetched
 * from whoever holds it, by the root, key and size (sec 284). */
/* FROM WHERE A PLAYER IS (fuzznet sec 998): `fetch file REF at OFFSET`
 * sets the file's playhead, so the fetch asks from the leaf holding
 * `offset` and wraps to the rest; asked again while the file arrives it is
 * a seek. The reference is the one this node holds for `root`. */
int fzn_rpc_blob_fetch_at(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], uint64_t offset);
/* THE SAME FOR A PROGRAM THAT SHOWS IT, sec 2400, asked for by no person: on a connection paid by
 * amount a large one waits. By a host from before, as fzn_rpc_blob_fetch_ref. */
int fzn_rpc_blob_fetch_itself(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN],
                              const uint8_t key[32], uint64_t size, fzn_rpc_blob_fetch_resp_t *out);
int fzn_rpc_blob_fetch_ref(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN],
                            const uint8_t key[32], uint64_t size, fzn_rpc_blob_fetch_resp_t *out);
/* `key` NULL exports a blob this host can open without being told one. */
int fzn_rpc_blob_export(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], const uint8_t *key,
                         const char *path, size_t path_len, fzn_rpc_blob_export_resp_t *out);
/* A FILE ADDED A STEP AT A TIME, sec 1707, in the node's queue, sec 1709:
 * begun, its id kept, then polled by it until it is DONE (`added` its
 * reference, as fzn_rpc_blob_add answers) or FAILED (`why`); QUEUED says its
 * place (1 next), RUNNING how far, leaves of both passes. The file at `path`
 * must stay until it is done. NONE when the node knows no such add -- it
 * was cancelled, or ended more than ten minutes ago. An id of 0, from a node
 * before ids, means the node's newest add. */
enum {
	FZN_RPC_BLOB_ADD_NONE = 0,
	FZN_RPC_BLOB_ADD_RUNNING = 1,
	FZN_RPC_BLOB_ADD_DONE = 2,
	FZN_RPC_BLOB_ADD_FAILED = 3,
	FZN_RPC_BLOB_ADD_QUEUED = 4
};
typedef struct fzn_rpc_blob_add_progress {
	int state;
	uint64_t done, total, place;
	char name[256];
	char why[128];
	fzn_rpc_blob_add_resp_t added;
} fzn_rpc_blob_add_progress_t;
int fzn_rpc_blob_add_begin(fzn_rpc_t *c, const char *path, size_t path_len, uint8_t tier, uint64_t *id);
int fzn_rpc_blob_add_poll(fzn_rpc_t *c, uint64_t id, fzn_rpc_blob_add_progress_t *out);
int fzn_rpc_blob_add_cancel(fzn_rpc_t *c, uint64_t id);
/* The add being taken in now cancelled, whichever it is (sec 1802): what a
 * progress view knows is the work, not its id. FZN_RPC_OK, or the node's
 * words when nothing is being added. */
int fzn_rpc_blob_add_cancel_now(fzn_rpc_t *c);
/* EACH HOST OF CONTACT `who` (a name or a key) this node knows, the first 16
 * hex digits of its key into `hosts`, room for `cap`; `*n` how many there
 * are, FZN_RPC_ERR_BUFFER_TOO_SMALL with the first `cap` written when that is
 * more (sec 1825). `who` empty, this host itself. What a view names a host
 * by where a report gives its key (sec 1803). */
int fzn_rpc_contact_hosts(fzn_rpc_t *c, const char *who, size_t who_len, char hosts[][17], size_t cap,
                          size_t *n);

/* ONE PART OF AN EXPORT, sec 1706: up to FZN_RPC_BLOB_EXPORT_PART bytes
 * from `offset`, the first part a new file at `path` and each after it
 * continuing it, so a large file goes out a part a request and the node
 * answers others between. `*next` is the offset to ask with next, 0 when
 * the file is all out. Start at 0, with no file at `path`.
 *
 * SMALL ENOUGH FOR A SLOW CARD: a part is answered once it is written, and a call waits 10 s,
 * so at 32 MiB one failed below 3.3 MB a second (sec 2233). `fzn_rpc_blob_export` goes by the
 * same parts, returning when the whole is out. */
#define FZN_RPC_BLOB_EXPORT_PART (2u * 1024u * 1024u)
int fzn_rpc_blob_export_part(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], const uint8_t *key,
                             const char *path, size_t path_len, uint64_t offset, uint64_t *next,
                             fzn_rpc_blob_export_resp_t *out);
int fzn_rpc_blob_add(fzn_rpc_t *c, const char *path, size_t path_len, uint8_t tier,
                      fzn_rpc_blob_add_resp_t *out);
/* `instance` NULL or empty for a key with no instance. */
int fzn_rpc_config_get(fzn_rpc_t *c, const char *key, size_t key_len, fzn_rpc_config_get_resp_t *out);
/* THE FIRST FZN_RPC_SIBLING_LIST_MAX, `total` saying how many there were. */
int fzn_rpc_sibling_list(fzn_rpc_t *c, fzn_rpc_sibling_list_resp_t *out);
/* EVERY SIBLING, each to `each`, however many the estate has (sec 1825). */
int fzn_rpc_siblings_each(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_sibling_entry_t *e), void *ctx);
/* HOW HARD EACH MACHINE OF THE ESTATE WORKS, sec 1867: this one first, then one for each
 * other, by the name of a host on it. ASKING IS WATCHING: the node has the others send
 * theirs every `every_s` seconds (1 to 60) for as long as it is asked again, and lets go
 * some seconds after it no longer is. So the first answer says little of them, and a view
 * asks every `every_s` while it is seen. */
#define FZN_RPC_LOAD_UNKNOWN 255u /* a share in percent that is not known */
#define FZN_RPC_LOAD_NO_LOAD 0xffffffffu /* and a `load_100` that is not */
#define FZN_RPC_LOAD_CARDS_MAX 16u
enum {
	FZN_RPC_LOAD_SILENT = 0, /* nothing came from it yet */
	FZN_RPC_LOAD_SAID = 1,
	FZN_RPC_LOAD_CANNOT = 2, /* its fuzznet is older, or its system shows it none of the figures */
};
typedef struct fzn_rpc_load_card {
	uint8_t number, busy;
	uint64_t memory, memory_used; /* bytes; `memory` 0 where not known */
} fzn_rpc_load_card_t;
typedef struct fzn_rpc_load {
	uint8_t host[32];
	char name[33]; /* empty for none */
	int own, state;
	uint32_t age_s; /* since it said so */
	/* ASKED IN TURNS, sec 2053: an estate past what a round asks at once is watched a turn at
	 * a time, and this one's turn is not now. What it said is the last it said, and not a
	 * silence; with `state` SILENT, its turn has not come. */
	int waits;
	/* A MACHINE THIS NODE'S USER VISITS (sec 1835), of no estate of theirs, whose host lets
	 * them see its load. */
	int visited;
	/* WHERE `state` IS SAID, and nothing otherwise: */
	uint32_t load_100; /* the last minute's load, in hundredths */
	uint8_t busy;      /* the processors together */
	uint64_t memory, memory_used;
	const uint8_t *cpus; /* each by its number; the answer's own bytes, for the call alone */
	size_t cpu_count;
	fzn_rpc_load_card_t cards[FZN_RPC_LOAD_CARDS_MAX];
	size_t card_count;
} fzn_rpc_load_t;
int fzn_rpc_loads(fzn_rpc_t *c, unsigned every_s, void (*each)(void *ctx, const fzn_rpc_load_t *l), void *ctx);

/* A CONNECTION PAID BY AMOUNT, fuzznet sec 2400: whether this host's is one, who says so, and what
 * waits for another. A word is what one of those who may know said. */
typedef enum { FZN_RPC_METERED_UNKNOWN = 0, FZN_RPC_METERED_FREE = 1, FZN_RPC_METERED_PAID = 2 } fzn_rpc_metered_word_t;
typedef enum {
	FZN_RPC_METERED_BY_NOBODY = 0,
	FZN_RPC_METERED_BY_SYSTEM = 1,  /* the network manager */
	FZN_RPC_METERED_BY_PROGRAM = 2, /* a program here, as a phone's tells it: fzn_rpc_metered_say */
	FZN_RPC_METERED_BY_CHOICE = 3,  /* the setting net/metered */
} fzn_rpc_metered_by_t;
typedef struct fzn_rpc_metered {
	int metered;
	fzn_rpc_metered_by_t by;
	fzn_rpc_metered_word_t system, program, chosen;
	int now;             /* a person chose not to wait, for this connection */
	uint64_t limit;      /* a file over this many bytes waits, where nobody asked for it in person */
	uint32_t waiting;    /* files that wait for this host's connection, and their bytes */
	uint64_t waiting_bytes;
	uint32_t there;      /* and for the connection of the estate's host that has them */
	uint64_t there_bytes;
	uint64_t asked_s;    /* since when others of the estate wait for this one, seconds ago; 0 they do not */
} fzn_rpc_metered_t;
/* A host before sec 2400 answers FZN_RPC_ERR_UNKNOWN_MSG_TYPE to each of the three. */
int fzn_rpc_metered(fzn_rpc_t *c, fzn_rpc_metered_t *out);
/* WHAT THE DEVICE'S SYSTEM SAYS, by a program it tells and fuzznet cannot ask: kept until said
 * anew, UNKNOWN taking it back. */
int fzn_rpc_metered_say(fzn_rpc_t *c, fzn_rpc_metered_word_t word);
/* NOT TO WAIT, or to wait after all, until the connection is another. Refused on one that is not
 * paid by amount. */
int fzn_rpc_metered_now(fzn_rpc_t *c, int on);
int fzn_rpc_peer_request_list(fzn_rpc_t *c, fzn_rpc_peer_request_list_resp_t *out);
/* THE USERS THIS ONE ASKED, sec 1986: each sent a request by a card
 * (fzn_rpc_peer_request_send) and not yet answered, into `out` -- which
 * starts zeroed, as a static is, is grown by the call and kept for the
 * next, and is released by the matching _release. Expired
 * ones are listed too. A node from before answers
 * FZN_RPC_ERR_UNKNOWN_MSG_TYPE, count 0: it cannot say who waits. */
int fzn_rpc_contact_asked_list(fzn_rpc_t *c, fzn_rpc_contact_asked_list_resp_t *out);
void fzn_rpc_contact_asked_list_release(fzn_rpc_contact_asked_list_resp_t *out);
/* A MEMBER OF A GROUP WHO IS NO CONTACT, asked to be one, sec 2266: as fzn_rpc_peer_request_send
 * by a card, with what the group knows of them in its place. GROUP its id, MEMBER their key;
 * NAME this user's for them, SELF the name this user gives itself, which is all they see besides
 * a key and the groups the two share. A node from before answers FZN_RPC_ERR_UNKNOWN_MSG_TYPE. */
int fzn_rpc_member_ask(fzn_rpc_t *c, const uint8_t group[32], const uint8_t member[32], const char *name, size_t name_len,
                       const char *self, size_t self_len);
/* SOMEBODY THE CONTACT BY INTRODUCED, sec 2284, asked to be a contact: LINE the id of their line
 * that says so, WHO the key it says (`fzn_message_person_parse`), NAME and SELF as above. The asking goes by BY's
 * hosts, and the person decides. A node from before answers FZN_RPC_ERR_UNKNOWN_MSG_TYPE. */
int fzn_rpc_meet_ask(fzn_rpc_t *c, const uint8_t by[32], const uint8_t line[16], const uint8_t who[32], const char *name,
                     size_t name_len, const char *self, size_t self_len);
/* SOMEBODY THIS USER ASKED WHO NEVER ANSWERED, sec 2337, asked anew once the asking has run out
 * (`expires_at` in `_contact_asked_list`): KEY theirs, NAME this user's for them. Refused in the node's
 * words while it stands. A node from before answers FZN_RPC_ERR_UNKNOWN_MSG_TYPE. */
int fzn_rpc_ask_again(fzn_rpc_t *c, const uint8_t key[32], const char *name, size_t name_len);
/* WHO INTRODUCED the one who asks by KEY, their root in BY and *IS 1; or 0 for nobody. */
int fzn_rpc_meet_by(fzn_rpc_t *c, const uint8_t key[32], uint8_t by[32], int *is);
/* THE GROUPS KEY IS IN WITH THIS USER, for who a stranger asking may be: *OUT for the caller to
 * free, NULL for none. */
typedef struct fzn_rpc_group_with {
	uint8_t id[32];
	char name[FZN_RPC_PEER_NAME_MAX + 1];
} fzn_rpc_group_with_t;
int fzn_rpc_groups_with(fzn_rpc_t *c, const uint8_t key[32], fzn_rpc_group_with_t **out, size_t *count);
/* KEY BLOCKED, sec 2293, or no more: nothing they ask reaches this user on any device of theirs, what
 * they write in a group is counted unread by nobody, and where they are a contact they are one no
 * longer -- FZN_RPC_ERR_DENIED where this device may not take a contact off, and then nothing is
 * changed. They are told nothing. `_list` says who is, by key: *OUT for the caller to free, NULL for
 * nobody, NAME what they were called, empty for nothing, AT seconds since 1970. A node from before
 * answers FZN_RPC_ERR_UNKNOWN_MSG_TYPE to both. */
typedef struct fzn_rpc_blocked {
	uint8_t key[32];
	uint64_t at;
	char name[FZN_RPC_PEER_NAME_MAX + 1];
} fzn_rpc_blocked_t;
int fzn_rpc_block(fzn_rpc_t *c, const uint8_t key[32], int on);
int fzn_rpc_blocked_list(fzn_rpc_t *c, fzn_rpc_blocked_t **out, size_t *count);
int fzn_rpc_card_show(fzn_rpc_t *c, const char *display_name, size_t display_name_len,
                       fzn_rpc_card_show_resp_t *out);
/*
 * A PERSON'S PICTURE, sec 2225: a JPEG or a PNG of at most
 * FZN_RPC_PICTURE_MAX bytes, this person's own -- KEY all zeros -- on every
 * device of theirs, and each contact's by their root key. `_list` says whose
 * the node holds, a row each, `len` 0 for one who has none: `*count` how many
 * there are, the first `cap` written; the hash tells one picture from the
 * next, so a view asks for the bytes where it has another. `_get` writes them
 * into `out`, `*len` 0 where they have none. `_set` makes `bytes` this
 * person's: refused with the node's words where they are neither, are too
 * many, or carry more than what draws them, such as where a photograph was
 * taken -- whoever chooses one writes it again without. `_clear` takes it
 * away, on every device and for every contact. `event picture KEY` says one
 * changed, `event picture own` this person's. A node from before answers
 * FZN_RPC_ERR_UNKNOWN_MSG_TYPE. A CONTACT'S BYTES ARE THEIRS, and may be
 * anything that begins as a picture does: decode them with limits.
 */
#define FZN_RPC_PICTURE_MAX 49152u
typedef struct fzn_rpc_picture_row {
	uint8_t key[32]; /* zeros for this person's own; a group's id, sec 2265 */
	uint8_t hash[32];
	uint32_t len;
} fzn_rpc_picture_row_t;
int fzn_rpc_picture_list(fzn_rpc_t *c, fzn_rpc_picture_row_t *rows, size_t cap, size_t *count);
int fzn_rpc_picture_get(fzn_rpc_t *c, const uint8_t key[32], uint8_t *out, size_t cap, size_t *len);
int fzn_rpc_picture_set(fzn_rpc_t *c, const uint8_t *bytes, size_t len);
int fzn_rpc_picture_clear(fzn_rpc_t *c);
/* WHAT PEOPLE CALL THEMSELVES, sec 2267: this person's, KEY all zeros, and each of those in a
 * group with them who said one. `_set` is this person's, of a contact name's letters, on every
 * device of theirs and for everybody in a group with them; an empty one takes it away. `*count`
 * how many there are, the first `cap` written. THEIR OWN WORD: anybody may call themselves
 * anything, so show one apart from a contact's name, and never decide by it. A change is told
 * as `event picture KEY`. A node from before answers FZN_RPC_ERR_UNKNOWN_MSG_TYPE. */
typedef struct fzn_rpc_name_row {
	uint8_t key[32]; /* the person's root key */
	char name[FZN_RPC_PEER_NAME_MAX + 1];
} fzn_rpc_name_row_t;
int fzn_rpc_name_list(fzn_rpc_t *c, fzn_rpc_name_row_t *rows, size_t cap, size_t *count);
int fzn_rpc_name_set(fzn_rpc_t *c, const char *name, size_t name_len);
/* A GROUP JOINED BY A CODE, sec 2270. `_group_code` is the text that lets whoever holds it into
 * GROUP until its end: read with `days` 0, made with 1 to 90 in place of any before, which then
 * lets nobody in. Only somebody in charge of the group has one, and the device it is made on
 * has to be on for people to come in by it. `text` empty: none is open. `_end` takes it back.
 *
 * `_group_join` is a code somebody was given: looked at with `ask` 0, or asked by, `self` what
 * this user calls themselves, which everybody in the group reads, or empty for what they said
 * before (`fzn_rpc_name_set`). The node goes on asking until it is answered or the code has run
 * out; `event group-joined GROUP` says it is in, `event group-join GROUP` that how it goes has changed:
 * let in, refused or given up, as `_group_join_list` has it.
 * `_group_join_list` is each one not over, `*count` how many, the first `cap` written;
 * `_group_join_end` stops the asking, or lets go of a refusal. A node from before answers
 * FZN_RPC_ERR_UNKNOWN_MSG_TYPE. */
#define FZN_RPC_GROUP_CODE_TEXT_MAX 2048
typedef struct fzn_rpc_group_code {
	uint64_t expires_at;
	uint32_t used; /* how many came by it */
	char text[FZN_RPC_GROUP_CODE_TEXT_MAX + 1];
} fzn_rpc_group_code_t;
#define FZN_RPC_GROUP_JOIN_LOOKED 0
#define FZN_RPC_GROUP_JOIN_ASKING 1
#define FZN_RPC_GROUP_JOIN_LET_IN 2 /* and the group is on its way */
#define FZN_RPC_GROUP_JOIN_REFUSED 3
#define FZN_RPC_GROUP_JOIN_IN 4   /* a member already */
#define FZN_RPC_GROUP_JOIN_OVER 5 /* the code has run out */
typedef struct fzn_rpc_group_join {
	uint8_t group[32];
	uint8_t owner[32]; /* whoever made the code */
	uint8_t state;
	uint64_t until;
	char name[FZN_RPC_PEER_NAME_MAX + 1]; /* the group's */
	char by[FZN_RPC_PEER_NAME_MAX + 1];   /* what whoever made it calls themselves; may be empty */
	char why[201];                        /* of a refusal */
} fzn_rpc_group_join_t;
int fzn_rpc_group_code(fzn_rpc_t *c, const uint8_t group[32], unsigned days, fzn_rpc_group_code_t *out);
int fzn_rpc_group_code_end(fzn_rpc_t *c, const uint8_t group[32]);
int fzn_rpc_group_join(fzn_rpc_t *c, const char *text, size_t text_len, int ask, const char *self, size_t self_len,
                       fzn_rpc_group_join_t *out);
int fzn_rpc_group_join_list(fzn_rpc_t *c, fzn_rpc_group_join_t *rows, size_t cap, size_t *count);
int fzn_rpc_group_join_end(fzn_rpc_t *c, const uint8_t group[32]);
/* A GROUP'S PICTURE, sec 2265, for everyone in it: an admin's to set, as this person's
 * own is, and to take away. GROUP its id, by which `_list` and `_get` have it too and
 * `event picture` names it. A node from before answers FZN_RPC_ERR_UNKNOWN_MSG_TYPE. */
int fzn_rpc_group_picture_set(fzn_rpc_t *c, const uint8_t group[32], const uint8_t *bytes, size_t len);
int fzn_rpc_group_picture_clear(fzn_rpc_t *c, const uint8_t group[32]);
/* An empty acknowledgement: FZN_RPC_OK means the daemon took it. `via` NULL or
 * empty sends directly. PEER a contact's name or its root key in 64 hex; a
 * key's line goes in binary, the text whole (fuzznet sec 1161), and a name's
 * by `add message`, as does any where the node reads no binary. The group
 * and attachment calls do the same with a group's id. */
int fzn_rpc_message_send(fzn_rpc_t *c, const char *peer, size_t peer_len, const char *text,
                          size_t text_len);
/* An empty acknowledgement, as message_send. */
int fzn_rpc_group_send(fzn_rpc_t *c, const char *group, size_t group_len, const char *text,
                        size_t text_len);
/*
 * THE SAME UNDER THE CALLER'S ID, sec 2027: `id` the line's 16 bytes, drawn
 * by fzn_rpc_asked_id and kept while the line is unanswered -- NULL draws
 * one, as the calls above do. A send answered FZN_RPC_ERR_TIMEOUT may have
 * been done; asked again with the same id it is the same line, and the node
 * answers it as it did the first and files nothing twice.
 */
int fzn_rpc_message_send_as(fzn_rpc_t *c, const char *peer, size_t peer_len, const char *text,
                            size_t text_len, const uint8_t *id);
int fzn_rpc_group_send_as(fzn_rpc_t *c, const char *group, size_t group_len, const char *text,
                          size_t text_len, const uint8_t *id);
/* AN ID FOR A WRITE ASKED AGAIN, sec 2027: 16 bytes of randomness into `id`.
 * FZN_RPC_OK, or FZN_RPC_ERR_ENTROPY where there is none. */
int fzn_rpc_asked_id(fzn_rpc_t *c, uint8_t id[16]);

/* ---- step 3 (sec 281): library, transfers, deliveries, config, probes ---- */

/* One slice of a library file from `offset`, at most `want` bytes; a one-byte
 * read is the status probe, since size, playable and complete come back
 * whatever the slice holds. */
int fzn_rpc_library_play(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], uint64_t offset,
                          uint16_t want, fzn_rpc_library_play_resp_t *out);
int fzn_rpc_library_show(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN],
                          fzn_rpc_library_show_resp_t *out);
/* WHO HOLDS A FILE, sec 1497: the hosts claiming it in the catalogue, each
 * named as fuzznetd names one, by the first eight bytes of its key -- this
 * host left out and said in `*claimed_here`. At most `cap` prefixes in
 * `prefix`, `*count` written; `*total` how many claim it, this host
 * included. A view matches the prefixes to its siblings' keys. */
int fzn_rpc_library_holders(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], uint8_t (*prefix)[8],
                             size_t cap, size_t *count, size_t *total, int *claimed_here);
/* WHO ELSE HAS A FILE, to say before this device's copy is removed (sec 2216): how many other devices of
 * this user's, and the one of them heard of last, its name and how many seconds ago -- -1 where none was
 * ever heard, or the node does not say. A copy on a laptop not heard for a year is no copy to count on. */
typedef struct {
	size_t others;
	long long heard_s;
	char name[33];
	int here;
} fzn_rpc_library_else_t;
/* HOW LONG a device may be silent and its copy still be counted on: past it a person is asked
 * twice, and what is removed by the hundred stays. */
#define FZN_RPC_ELSE_COUNTED_S (30ll * 86400)
int fzn_rpc_library_else(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], fzn_rpc_library_else_t *out);
/*
 * The whole listing, page by page (sec 167), into `out`. Bounded by the most
 * a library holds, in case a daemon keeps saying "more" without moving. On a
 * failure part way, `out` holds the pages that did arrive.
 */
int fzn_rpc_library_list(fzn_rpc_t *c, fzn_rpc_library_list_all_t *out);
/* Rows `from` on, `count` of them, given what the listing left out. */
int fzn_rpc_library_detail(fzn_rpc_t *c, fzn_rpc_library_list_all_t *list, size_t from, size_t count);
/* An empty acknowledgement: FZN_RPC_OK means it is catalogued. The node is
 * then asked to read what the file says of itself (sec 1447) -- its title,
 * artist, when and where a photo was taken -- and to hear a tune for its
 * tempo, key and loudness (sec 1457), which a node from before, or one not
 * holding the bytes, declines without the entry failing. */
int fzn_rpc_library_add(fzn_rpc_t *c, const fzn_rpc_library_add_req_t *entry);
/* A LIBRARY FROM BEFORE, read for its tags a page at a time (sec 1447): the
 * held files from `from`, as many as one request reads. Ask again from
 * *next until it is *total. *asserted counts what the page asserted anew. */
int fzn_rpc_library_read_tags(fzn_rpc_t *c, uint32_t from, uint32_t *next, uint32_t *total, uint32_t *asserted);
/* A LIBRARY HEARD, sec 1457: the held tunes from `from` queued for the
 * host to hear -- tempo, first beat, key, loudness -- a page a request, as
 * read_tags pages. *queued counts what this page put in line, *waiting
 * every tune still to be heard there; what is found lands in the
 * catalogue as it is. A host built with no decoder answers
 * FZN_RPC_ERR_STORAGE_IO, saying so. */
int fzn_rpc_library_hear(fzn_rpc_t *c, uint32_t from, uint32_t *next, uint32_t *total, uint32_t *queued,
                         uint32_t *waiting);
/* THE LIBRARY'S DUPLICATES, sec 1704: a page of the groups from the
 * `from`th, each handed to `each` -- how it was found ("recording",
 * "sound" or "looks") and its copies' roots, `n` of them, the one that
 * trumps first and the rest in the trump order -- until `each` answers 0.
 * *total is every group there is, *next the first not handed over; ask
 * again from *next until it is *total. A node from before answers
 * FZN_RPC_ERR_MALFORMED. */
typedef int (*fzn_rpc_duplicates_fn)(void *ctx, const char *how, const uint8_t (*roots)[FZN_RPC_BLOB_HASH_LEN],
                                     size_t n);
int fzn_rpc_library_duplicates(fzn_rpc_t *c, size_t from, size_t *total, size_t *next, fzn_rpc_duplicates_fn each,
                               void *ctx);
/* HOW FAR THE DUPLICATES HAVE GOT, sec 1704: the library's media files
 * and how many are printed, how many wait to be printed on the node asked,
 * and the groups, the copies another trumps and their bytes -- what
 * `library/duplicates remove` would take. */
typedef struct fzn_rpc_duplicates_said {
	size_t media, printed, waiting, groups, copies;
	uint64_t bytes;
} fzn_rpc_duplicates_said_t;
int fzn_rpc_library_duplicates_said(fzn_rpc_t *c, fzn_rpc_duplicates_said_t *out);

/* ONE COPY IN A GROUP, as a person compares two: `lossless` 1, 0, or -1
 * where its kind does not say; a 0 where the catalogue says nothing. */
typedef struct fzn_rpc_duplicate_copy {
	uint8_t root[FZN_RPC_BLOB_HASH_LEN], trump[FZN_RPC_BLOB_HASH_LEN];
	char how[16];
	uint64_t bytes, duration_ms;
	uint32_t width, height;
	int lossless, here;
	size_t holders;
	int kept; /* a person's word: 0 none, 1 this copy, 2 this copy only */
} fzn_rpc_duplicate_copy_t;
/* A page of the copies from the `from`th, every group's in turn, its trump
 * first, each handed to `each` until it answers 0; *total and *next as
 * fzn_rpc_library_duplicates says them. */
typedef int (*fzn_rpc_duplicate_copy_fn)(void *ctx, const fzn_rpc_duplicate_copy_t *copy);
int fzn_rpc_library_duplicate_copies(fzn_rpc_t *c, size_t from, size_t *total, size_t *next,
                                     fzn_rpc_duplicate_copy_fn each, void *ctx);

/* A PERSON'S WORD ON ONE GROUP, sec 1705: `kept` 1 keeps the copy at
 * `root` whatever the order says; 2 keeps it and has its group's other
 * copies removed on every device; 0 takes the word back. */
int fzn_rpc_library_duplicate_keep(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], int kept);
/* A PERSON'S WORD ON A FILE'S LABEL, sec 1715: `name` one of title, artist,
 * album, album_artist, genre, composer, year, track, disc, or a photograph's
 * taken as YYYY-MM-DDTHH:MM:SS (sec 1718); `value` its
 * value_len bytes, which the music listing shows over what the file says of
 * itself -- or `value` NULL to take the words back, the file's own again.
 * Given on any host, holding the file or not. */
int fzn_rpc_library_tag(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], const char *name, const char *value,
                        size_t value_len);

/* ONE HOST'S LONG WORK, sec 1705: the `jobs` procedure asked of the node
 * itself (`host` NULL) or of a host of its estate by its key, each job
 * handed to `each` until it answers 0 -- what kind of work, how far, in
 * what unit, since when (0 not known) and a person's words for it. A host
 * with nothing running hands none. A host that does not answer, or one
 * from before, is the caller's error to show. */
typedef struct fzn_rpc_job {
	char kind[16];  /* adding, checking, looking, keeping, fetching, removing, backing-up, restoring, or one this client does not know */
	uint64_t done, total;
	char unit[16];  /* files, bytes, leaves */
	uint64_t since; /* wall-clock seconds */
	char what[256];
	/* A FETCH'S FILE, sec 1810: `has_root` where the node named it, so a
	 * view can stop it with fzn_rpc_file_remove. */
	int has_root;
	uint8_t root[FZN_RPC_BLOB_HASH_LEN];
} fzn_rpc_job_t;
typedef int (*fzn_rpc_job_fn)(void *ctx, const fzn_rpc_job_t *job);
int fzn_rpc_jobs(fzn_rpc_t *c, const uint8_t host[32], fzn_rpc_job_fn each, void *ctx);

/* THE LOAD EACH RULE MAKES on one host, fuzznet sec 2068: the procedure
 * `ruleload` asked of the node itself (`host` NULL) or of a host of its
 * estate by its key, each rule handed to `each`, heaviest first, until it
 * answers 0; `*total` (may be NULL) how many rules that host counts, of which
 * as many as fit one answer come. A rule's id is the same on every host that
 * holds it, so an estate's load is the sum by id. The counts in order: asks,
 * bytes up and down, requests served for it, their bytes in and out, bytes
 * stored and pruned, and loop microseconds. */
#define FZN_RPC_RULE_COUNTS 9
typedef struct fzn_rpc_rule_load {
	char id[17];        /* 16 hex */
	char cls[16];       /* retain, default, named, catalog, watch, call, alarm, unknown */
	uint64_t day[FZN_RPC_RULE_COUNTS], hour[FZN_RPC_RULE_COUNTS], total[FZN_RPC_RULE_COUNTS];
	char label[97];     /* the rule's words, cut; empty where it has none */
} fzn_rpc_rule_load_t;
typedef int (*fzn_rpc_rule_load_fn)(void *ctx, const fzn_rpc_rule_load_t *rule);
int fzn_rpc_rule_load(fzn_rpc_t *c, const uint8_t host[32], fzn_rpc_rule_load_fn each, void *ctx, size_t *total);

/* THE COPIES ANOTHER TRUMPS, sec 1704: every root of every duplicate group
 * but the group's trump, into *roots -- *n of them, the caller's to free,
 * NULL for none -- for a view that shows each group once, as its trump.
 * Every page read. A node with none, or with `library/duplicates off`,
 * gives none; a node from before answers FZN_RPC_ERR_MALFORMED. */
int fzn_rpc_library_trumped(fzn_rpc_t *c, uint8_t (**roots)[FZN_RPC_BLOB_HASH_LEN], size_t *n);
/* THE MUSIC AND PHOTO CATALOGUES, sec 1449: every file this user's hosts
 * hold that is music, or a photograph, into `out` (released by the
 * matching _release). A node from before answers FZN_RPC_ERR_MALFORMED. */
int fzn_rpc_music_list(fzn_rpc_t *c, fzn_rpc_music_list_t *out);
/* ONE TUNE'S ROW, sec 1725: what fzn_rpc_music_list would list for
 * `root` -- its beat grid, key, loudness, title -- into `out`, count 1, or
 * count 0 where no live claim names the file or it is not music; released
 * by fzn_rpc_music_list_release. For a player that wants one tune's facts
 * without the whole catalogue. A node from before answers
 * FZN_RPC_ERR_MALFORMED. */
int fzn_rpc_music_one(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], fzn_rpc_music_list_t *out);
int fzn_rpc_photo_list(fzn_rpc_t *c, fzn_rpc_photo_list_t *out);
/* A LIST READ BEFORE, asked for what has changed, sec 2206: a view that
 * shows 20,000 files asks this at each refresh and changes the rows named,
 * where the whole list cost the node, the socket and the window a second
 * or two to say that nothing had. `at` is the asker's, zeroed before the
 * first asking and kept between: how far it has read, which each answer
 * moves on. `out` is a row a file that changed, `gone` the files the list
 * has no more -- not all of them ever shown -- each released by its
 * _release.
 *
 * `at->whole` 1 where `out` is the whole list instead, every row had
 * before to be let go: at the first asking, where the node has started
 * again or has more to say than it keeps, and always from a node from
 * before this, which `at->every` also says.
 *
 * `at->groups` moves as the library's duplicates do, 0 where they are not
 * looked for or the node is from before: fzn_rpc_library_trumped and
 * fzn_rpc_library_duplicates need asking again only when it has, or where
 * `at->every`. `at` is as it was where the answer is not FZN_RPC_OK. */
int fzn_rpc_library_since(fzn_rpc_t *c, fzn_rpc_since_t *at, fzn_rpc_library_list_all_t *out, fzn_rpc_gone_t *gone);
int fzn_rpc_photo_since(fzn_rpc_t *c, fzn_rpc_since_t *at, fzn_rpc_photo_list_t *out, fzn_rpc_gone_t *gone);
/* WHAT WOULD BE LOST WITH A DEVICE, sec 2215: every file of the library that one device alone has, and
 * which, into `out`, released by its _release. One on no device is not in it. A node from before
 * answers FZN_RPC_ERR_MALFORMED. */
int fzn_rpc_library_sole(fzn_rpc_t *c, fzn_rpc_library_sole_t *out);
/* HOW MANY FILES THE DEVICE `host` ALONE HAS, to say before it goes: 0 where that could not be read. */
size_t fzn_rpc_library_sole_of(fzn_rpc_t *c, const uint8_t host[32]);
/* WHAT TAKES SPACE, sec 2301: what this host keeps by kind, and each conversation with files here, the
 * one with most first. Counted in steps, so the first asking may find it under way: `counted` 0 then,
 * `done` of `total` things looked at (0 unknown), and it is asked again in a moment. `anew` counts
 * again though a count made within the minute is kept. `room` and `disk` are what is free of the disk
 * the files are on, and its size; 0 unknown. A file sent in two conversations is in the sum of each
 * and once in FZN_RPC_SPACE_TALKS. A node from before answers FZN_RPC_ERR_UNKNOWN_MSG_TYPE to all of
 * these. */
typedef enum {
	FZN_RPC_SPACE_TALKS = 1, /* files sent in conversations */
	FZN_RPC_SPACE_LIBRARY = 2,
	FZN_RPC_SPACE_BACKUPS = 3, /* versions kept of files */
	FZN_RPC_SPACE_STICKERS = 4,
	FZN_RPC_SPACE_MESSAGES = 5,
	FZN_RPC_SPACE_NOTES = 6,
	FZN_RPC_SPACE_LOGS = 7,
	FZN_RPC_SPACE_REST = 8,
	FZN_RPC_SPACE_KINDS = 9
} fzn_rpc_space_kind_t;
typedef struct {
	uint8_t key[32]; /* a contact's key, or a group's id where `group` */
	int group;
	uint64_t files, bytes;
	char name[FZN_RPC_PEER_NAME_MAX + 1]; /* empty for one who is no contact */
} fzn_rpc_space_talk_t;
typedef struct {
	int counted;
	uint64_t when, done, total, room, disk;
	uint64_t number[FZN_RPC_SPACE_KINDS], bytes[FZN_RPC_SPACE_KINDS];
	fzn_rpc_space_talk_t *talks;
	size_t count, talks_room;
} fzn_rpc_space_t;
int fzn_rpc_space(fzn_rpc_t *c, int anew, fzn_rpc_space_t *out);
void fzn_rpc_space_release(fzn_rpc_space_t *v);

/* ONE CONVERSATION'S FILES HERE, the largest first: a page more into `out`, zeroed before the first,
 * and `more` 1 while another follows. `counted` 0 as above, with nothing read. One counted again
 * between two pages is read from its start. `others` of this user's own devices have the file too,
 * `heard` of those heard from within a month; `talks` conversations it was sent in; `library` where it
 * was put in the library besides. `pinned`, `used` and `kept` are what fzn_rpc_space_free would say. */
typedef struct {
	uint8_t root[FZN_RPC_BLOB_HASH_LEN];
	uint64_t bytes, sent_ms;
	int outgoing, library, pinned, used, kept;
	uint32_t others, heard, talks;
	char sender[FZN_RPC_PEER_NAME_MAX + 1];
	char name[FZN_ATTACHMENT_NAME_MAX + 1];
} fzn_rpc_space_file_t;
typedef struct {
	int counted, more;
	uint64_t when, done, total;
	fzn_rpc_space_file_t *files;
	size_t count, files_room;
} fzn_rpc_space_files_t;
int fzn_rpc_space_files(fzn_rpc_t *c, const uint8_t key[32], fzn_rpc_space_files_t *out);
void fzn_rpc_space_files_release(fzn_rpc_space_files_t *v);

/* ONE OF THEM LET GO OF ON THIS DEVICE ALONE: the line stays, no other device hears of it, and it can
 * be fetched again. `anyway` after the person was told what FZN_RPC_SPACE_ONLY_HERE, _NOT_HEARD or
 * _KEPT says. `counted` 0 as above: nothing done yet, ask again. */
typedef enum {
	FZN_RPC_SPACE_GONE = 0,
	FZN_RPC_SPACE_ONLY_HERE = 1, /* no other device of this user's has it */
	FZN_RPC_SPACE_NOT_HEARD = 2, /* others have it, none heard from within a month */
	FZN_RPC_SPACE_KEPT = 3,      /* a line they keep has it */
	FZN_RPC_SPACE_PINNED = 4,    /* a retention rule keeps it here, `words` the rule */
	FZN_RPC_SPACE_USED = 5,      /* a note or a saved sticker pack has it */
	FZN_RPC_SPACE_BUSY = 6,      /* not now, `words` why */
	FZN_RPC_SPACE_NOT_HERE = 7,
	FZN_RPC_SPACE_NOT_SENT = 8 /* not in that conversation */
} fzn_rpc_space_came_t;
typedef struct {
	int counted;
	fzn_rpc_space_came_t came;
	uint64_t bytes;
	char words[513];
} fzn_rpc_space_went_t;
int fzn_rpc_space_free(fzn_rpc_t *c, const uint8_t key[32], const uint8_t root[FZN_RPC_BLOB_HASH_LEN], int anyway,
                       fzn_rpc_space_went_t *out);
int fzn_rpc_transfer_list(fzn_rpc_t *c, fzn_rpc_transfer_list_resp_t *out);
int fzn_rpc_delivery_list(fzn_rpc_t *c, fzn_rpc_delivery_list_resp_t *out);
/* `instance` and `expected` NULL or empty where there is none.
 * *restart_required (NULL ok) is always 0: no reply says it (sec 1565).
 * Whether a value waits for a restart is its schema entry's
 * FZN_SCHEMA_RESTART, which a screen already reads to show it. */
int fzn_rpc_config_set(fzn_rpc_t *c, const char *key, size_t key_len, const char *value,
                        size_t value_len, const char *expected, size_t expected_len,
                        int *restart_required);
/* BACK TO THE DEFAULT, sec 1103: the setting cleared where `set` writes it,
 * so it follows the default, or a value set above this host, again. A
 * choice as deliberate as a value, and the only way a screen offers it. */
int fzn_rpc_config_clear(fzn_rpc_t *c, const char *key, size_t key_len);
/* `probe` 0 only reports who has already answered; 1 also asks again. */
int fzn_rpc_lan_discover(fzn_rpc_t *c, int probe, fzn_rpc_lan_discover_resp_t *out);
int fzn_rpc_addr_observe(fzn_rpc_t *c, int probe, fzn_rpc_addr_observe_resp_t *out);
int fzn_rpc_relay_status(fzn_rpc_t *c, fzn_rpc_relay_status_resp_t *out);
/* One bounded slice of a scrub from piece `from`; `out` says where to go on. */
int fzn_rpc_blob_scrub(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], uint64_t from,
                        fzn_rpc_blob_scrub_resp_t *out);

/* ---- step 4 (sec 281): notes ---- */

/* `parent` and `from` are 32 bytes each, zero for the root and for this
 * host's own notes. */
int fzn_rpc_notes_list(fzn_rpc_t *c, const uint8_t parent[32], const uint8_t from[32],
                        int from_group, fzn_rpc_notes_list_resp_t *out);
int fzn_rpc_notes_show(fzn_rpc_t *c, const uint8_t id[32], const uint8_t from[32],
                        int from_group, fzn_rpc_notes_show_resp_t *out);
/* `fzn_rpc_notes_show` of one version, `row` from 0, -1 the node's choice
 * (fuzznet sec 2023). Only this user's own notes have a row to name. */
int fzn_rpc_notes_show_at(fzn_rpc_t *c, const uint8_t id[32], const uint8_t from[32], int from_group, int row,
                          fzn_rpc_notes_show_resp_t *out);
/* ONE NOTE WHOLE IN BINARY, sec 1201: `id` in this user's notes for a NULL
 * or zero `sharer`, else in the tree that key shared. A node that reads no
 * binary answers FZN_RPC_ERR_UNKNOWN_MSG_TYPE, and the caller asks the
 * verbs -- `get note ID` and its fields -- as before. `out->text` is kept
 * across calls; release it with fzn_rpc_note_open_release. */
int fzn_rpc_note_open(fzn_rpc_t *c, const uint8_t *sharer, const uint8_t id[32], fzn_rpc_note_open_t *out);
/* ONE VERSION OF A NOTE, fuzznet sec 2023: `row` from 0 as a listing's row
 * names it, -1 for the one the node chooses, as fzn_rpc_note_open. A node
 * that names no versions in binary answers FZN_RPC_ERR_UNKNOWN_MSG_TYPE
 * for a row. */
int fzn_rpc_note_open_at(fzn_rpc_t *c, const uint8_t *sharer, const uint8_t id[32], int row,
                         fzn_rpc_note_open_t *out);

/* THE NOTEBOOK'S WRITES, sec 1218: in binary on a host's socket, the verb
 * where the node reads none -- `add note|list|folder`, `set note ID FIELD`,
 * `add item`, `set note ID item`, `remove item`. A refusal is said in the
 * node's words in `c->error`.
 *
 * `add`: a note of `type` (FZN_NOTE_TYPE_NOTE, _LIST or _FOLDER) under
 * `parent`, NULL for the top; its id into `id`.
 * `set`: one FZN_RPC_NOTE_SET_* field -- a title raw, labels NUL-separated,
 * a colour's four bytes RRGGBBAA, a folder's 32-byte id (zeros the top);
 * the flags take no value.
 * `item`: FZN_RPC_NOTE_ITEM_ADD `text` at the end, _TICK and _UNTICK and
 * _REMOVE item `index`, _WORDS gives item `index` `text`, its tick kept
 * (sec 2195). */
enum {
	FZN_RPC_NOTE_SET_TITLE = 1,
	FZN_RPC_NOTE_SET_LABELS = 2,
	FZN_RPC_NOTE_SET_COLOUR = 3,
	FZN_RPC_NOTE_SET_PARENT = 4,
	FZN_RPC_NOTE_SET_PIN = 5,
	FZN_RPC_NOTE_SET_UNPIN = 6,
	FZN_RPC_NOTE_SET_TRASH = 7,
	FZN_RPC_NOTE_SET_UNTRASH = 8,
	FZN_RPC_NOTE_SET_ARCHIVE = 9,
	FZN_RPC_NOTE_SET_UNARCHIVE = 10,
	/* ONE VERSION KEPT, fuzznet sec 2023: the one the row names made the
	 * note, the others going to its history; takes no value, and a row. */
	FZN_RPC_NOTE_SET_KEEP = 11
};
enum { FZN_RPC_NOTE_ITEM_ADD = 1, FZN_RPC_NOTE_ITEM_TICK = 2, FZN_RPC_NOTE_ITEM_UNTICK = 3, FZN_RPC_NOTE_ITEM_REMOVE = 4,
       FZN_RPC_NOTE_ITEM_WORDS = 5 };
int fzn_rpc_note_add(fzn_rpc_t *c, const uint8_t *parent, uint16_t type, const char *title, size_t title_len,
                     uint8_t id[32]);
/* THE SAME UNDER THE CALLER'S ASKED ID, sec 2027 (fzn_rpc_asked_id), kept
 * while the note is unanswered: asked again with it, the node answers the
 * note it made then and makes none. A node from before, or one reading no
 * binary, makes it as fzn_rpc_note_add does, and a repeat is a second note. */
int fzn_rpc_note_add_asked(fzn_rpc_t *c, const uint8_t *parent, uint16_t type, const char *title,
                           size_t title_len, const uint8_t asked[16], uint8_t id[32]);
int fzn_rpc_note_set(fzn_rpc_t *c, const uint8_t id[32], int field, const uint8_t *value, size_t value_len);
/* WHICH VERSION A WRITE IS OF, AND WHAT WAS SEEN, fuzznet sec 2011: `row`
 * the version of a note with more than one, from 0 as a listing's row says
 * it, -1 for none named -- a trash or untrash of such a note names one or
 * is refused; `seen` the 16 bytes fzn_rpc_note_open gave as `version`, NULL
 * unsaid, so a version that came since is kept beside the write rather
 * than written over. NULL for both unsaid. */
typedef struct fzn_rpc_note_at {
	int row;
	const uint8_t *seen;
} fzn_rpc_note_at_t;
int fzn_rpc_note_set_at(fzn_rpc_t *c, const uint8_t id[32], const fzn_rpc_note_at_t *at, int field,
                        const uint8_t *value, size_t value_len);
int fzn_rpc_note_item(fzn_rpc_t *c, const uint8_t id[32], int what, unsigned index, const char *text,
                      size_t text_len);
/* THE SAME IN THE LIST `sharer` SHARES with this user, by its key, sec 2440:
 * _ADD, _TICK and _UNTICK, for that one of the lists two people give under one
 * id. NULL is fzn_rpc_note_item, and so is what a node from before reads. */
int fzn_rpc_note_item_of(fzn_rpc_t *c, const uint8_t *sharer, const uint8_t id[32], int what, unsigned index,
                         const char *text, size_t text_len);
/* A NOTE'S TEXT, sec 1219: in pieces in binary, saved once the last is in;
 * through a staged file and `set note ID file` where the node reads none. */
int fzn_rpc_note_set_text(fzn_rpc_t *c, const uint8_t id[32], const char *text, size_t text_len);
int fzn_rpc_note_set_text_at(fzn_rpc_t *c, const uint8_t id[32], const fzn_rpc_note_at_t *at, const char *text,
                             size_t text_len);
/* A NOTE SHARED, sec 1220: with `name`, a contact's or `@` and a group's,
 * or with `add` 0 no longer; `catch_up` 0 or 1 for a group, -1 unsaid.
 * An attachment made under `parent` (NULL the top) from `ref`, the 72
 * bytes `put file` answered, its id into `id`. Binary first, as above. */
int fzn_rpc_note_share(fzn_rpc_t *c, const uint8_t subtree[32], const char *name, size_t name_len, int add,
                       int catch_up);
int fzn_rpc_note_attach(fzn_rpc_t *c, const uint8_t *parent, const uint8_t ref[72], const char *title,
                        size_t title_len, uint8_t id[32]);
void fzn_rpc_note_open_release(fzn_rpc_note_open_t *out);
/* WHETHER ANYTHING MOVED, sec 1199: a number that moves with every write the
 * notes could be in, 0 where the node keeps none -- so a view refreshed on a
 * timer reads a folder only when it changed. In binary where the node reads
 * it, by `get notes` where it does not. */
int fzn_rpc_notes_stamp(fzn_rpc_t *c, uint64_t *stamp);
/* Whether the group called `group` has a notebook with anything at its top,
 * asked by name: by chat id each ask reads the group listing, so a walk of
 * every group was groups squared. A group nobody shares in is not held. */
int fzn_rpc_group_notebook_held(fzn_rpc_t *c, const char *group, size_t group_len, int *held);
int fzn_rpc_notes_add(fzn_rpc_t *c, const uint8_t parent[32], const char *title,
                       size_t title_len, const char *text, size_t text_len,
                       uint64_t created_at_ms, int skip_if_exists, uint16_t content_type,
                       fzn_rpc_notes_add_resp_t *out);
/*
 * An export imported whole by a node (fuzznet sec 440's `add import PARENT
 * PATH`): a KNotes `.ics`, a Keep note's `.json` or a Takeout directory of
 * them, read by fuzznetd itself -- the same user, so the path is a file
 * both can open, made absolute here. Into `parent`, zero for the top.
 * The node takes an import a page of notes at a time (fuzznet sec 991), so
 * the host answers between pages; this asks page after page until it says
 * it is done, and the counts are the sum. `refused_titles` holds each refused
 * note as `REASON: TITLE`, one a line -- unparsed, too-long, failed or
 * pending (fuzznet sec 982) -- as far as there is room; the counts are all
 * of them. `unread: YYYY-MM-DD` is none refused: one held since that day cannot
 * be read there, and may be one of those imported (sec 2440). `pending` counts refused notes that import again once their
 * content is held, `attached` notes imported whose files stayed in the
 * export (sec 985), `updated` held entries, events and tasks a later
 * revision of their UID was written over (sec 1659).
 */
typedef struct fzn_rpc_notes_import_resp {
	size_t imported, already, undated, refused, pending, attached, updated;
	char refused_titles[4096];
	size_t refused_titles_len;
} fzn_rpc_notes_import_resp_t;
int fzn_rpc_notes_import(fzn_rpc_t *c, const uint8_t parent[32], const char *path,
                          size_t path_len, fzn_rpc_notes_import_resp_t *out);
/* ONE PAGE of it (fuzznet sec 991), from `from` (0 first): that page's
 * counts and refused names in `out`, and `*next` to ask with after, 0 when
 * done -- for a caller that says how far between pages. */
int fzn_rpc_notes_import_page(fzn_rpc_t *c, const uint8_t parent[32], const char *path, size_t path_len,
                               size_t from, fzn_rpc_notes_import_resp_t *out, size_t *next);

/* THE AGENDA (fuzznet sec 1637): every occurrence of an event or a task
 * overlapping [`from`, `to`) -- seconds since 1970 UTC -- in order of
 * start, read page after page into the caller's `rows` (`cap`). `*count`
 * rows were read and `*total` are in the window; past `cap` the rest are
 * left, counted. A repeating item is a row an occurrence. */
typedef struct fzn_rpc_agenda_row {
	int64_t start, end; /* end == start for an instant */
	uint8_t all_day;
	uint8_t cancelled; /* its STATUS CANCELLED: called off (fuzznet sec 1661) */
	uint16_t type; /* 6 an event, 7 a task */
	uint16_t depth; /* a task's: how far below its parent task (fuzznet sec 1669) */
	uint8_t id[32];
	char title[FZN_RPC_NOTES_TITLE_MAX + 1];
	size_t title_len;
} fzn_rpc_agenda_row_t;
int fzn_rpc_agenda(fzn_rpc_t *c, int64_t from, int64_t to, fzn_rpc_agenda_row_t *rows, size_t cap,
                   size_t *count, size_t *total);

/* THE TASKS (fuzznet sec 1642): every task not done -- with `all`, the done
 * after them -- the dated by their due day, then the undated newest first,
 * read page after page into `rows` as the agenda is. A row's `start` is
 * its due instant and `all_day` 1 where it has one, `end` 1 where it is
 * done; `type` is 7. */
int fzn_rpc_tasks(fzn_rpc_t *c, int all, fzn_rpc_agenda_row_t *rows, size_t cap, size_t *count, size_t *total);
/* A TASK MARKED DONE, or with `done` 0 not done again (fuzznet sec 1641),
 * by its note's id: `set note ID done|undone`. */
int fzn_rpc_task_done(fzn_rpc_t *c, const uint8_t id[32], int done);

/* AN ALARM PUT OFF `seconds`, or with 0 dismissed (fuzznet sec 1665), by
 * its event's or task's note id: `set note ID snooze SECONDS|dismiss`.
 * Each of the item's alarms is acknowledged now; a snooze rings
 * `seconds` on, at most 99999999 (the node reads eight digits). */
int fzn_rpc_alarm_put_off(fzn_rpc_t *c, const uint8_t id[32], uint32_t seconds);
/* ONE OCCURRENCE OF A REPEATING EVENT SKIPPED (fuzznet sec 1670), by its
 * note's id and the occurrence's `start` as an agenda row gives it: `set
 * note ID skip START`. Refused for an event that does not repeat, and for
 * a start no occurrence has. */
int fzn_rpc_occurrence_skip(fzn_rpc_t *c, const uint8_t id[32], int64_t start);
/* ONE OCCURRENCE MADE ITS OWN (fuzznet sec 1684), by its note's id and
 * its `start` as for a skip: `set note ID detach START`. `made` is the
 * new event's id -- in the series' folder, standing in for that one
 * occurrence, opened to be edited -- or the note's own where it stands in
 * for an occurrence already. Refused as a skip is. */
int fzn_rpc_occurrence_detach(fzn_rpc_t *c, const uint8_t id[32], int64_t start, uint8_t made[32]);
/* THIS AND EVERY LATER ONE (fuzznet sec 1685): the series ended before
 * the occurrence at `start` and a new one made from it, `made` its id:
 * `set note ID split START`. Refused as a skip is, and at the first
 * occurrence, which is every one. */
int fzn_rpc_occurrence_split(fzn_rpc_t *c, const uint8_t id[32], int64_t start, uint8_t made[32]);
/* TWO ADDRESS-BOOK ENTRIES MADE ONE (fuzznet sec 1687): `other`'s fields
 * taken into `keep`'s, `other` trashed: `set note KEEP merge OTHER`. */
int fzn_rpc_person_merge(fzn_rpc_t *c, const uint8_t keep[32], const uint8_t other[32]);

/* THE ADDRESS BOOK (fuzznet sec 1646): every entry, by name, read page
 * after page into `rows` as the tasks are. `email` and `phone` are the
 * preferred one or else the first, empty for none. */
typedef struct fzn_rpc_person_row {
	uint8_t id[32];
	char name[FZN_RPC_NOTES_TITLE_MAX + 1];
	size_t name_len;
	char email[256];
	size_t email_len;
	char phone[128];
	size_t phone_len;
} fzn_rpc_person_row_t;
int fzn_rpc_people(fzn_rpc_t *c, fzn_rpc_person_row_t *rows, size_t cap, size_t *count, size_t *total);

/* THE MAIL (fuzznet sec 1653): every message in every folder, newest
 * first, read page after page into `rows` as the address book is. `date`
 * is UTC seconds, its Date header's or else when it was taken in; `from`
 * the sender's name, else the address, empty where it names none. */
typedef struct fzn_rpc_mail_row {
	uint8_t id[32];
	int64_t date;
	char from[256];
	size_t from_len;
	char subject[FZN_RPC_NOTES_TITLE_MAX + 1];
	size_t subject_len;
	uint8_t depth; /* in conversations: 0 a conversation's first mail, 1 a reply to it, ... */
	int read;      /* 1 once this user has read it, on any of their hosts (fuzznet sec 1693) */
	int flagged;   /* 1 where it is flagged -- its note pinned (fuzznet sec 1698) */
} fzn_rpc_mail_row_t;
int fzn_rpc_mail(fzn_rpc_t *c, fzn_rpc_mail_row_t *rows, size_t cap, size_t *count, size_t *total);
/* THE SAME IN CONVERSATIONS (fuzznet sec 1662): conversations newest first
 * by their newest mail, each mail before its replies, the replies oldest
 * first, `depth` how far down it answers. */
int fzn_rpc_mail_threads(fzn_rpc_t *c, fzn_rpc_mail_row_t *rows, size_t cap, size_t *count, size_t *total);
/* A PAGE OF EITHER (fuzznet sec 2016): at most `cap` rows from the
 * `from`th, in one request, `total` how many there are in all -- so a
 * view asks for what it shows rather than for every mail there is. A
 * `from` past the last is refused. */
int fzn_rpc_mail_page(fzn_rpc_t *c, int threads, size_t from, fzn_rpc_mail_row_t *rows, size_t cap, size_t *count,
                      size_t *total);

/* A MAIL MARKED READ (`read` 1) OR UNREAD (fuzznet sec 1693), for every
 * host of this user's: `*changed` 0 where it was so already, when nothing
 * is written or told. May be NULL. */
int fzn_rpc_mail_read_set(fzn_rpc_t *c, const uint8_t id[32], int read, int *changed);
/* How many mail are not read. */
int fzn_rpc_mail_unread(fzn_rpc_t *c, size_t *count);

/* A MAIL's ATTACHMENTS (fuzznet sec 1643): each, in the order the message
 * holds them, read page after page into `rows` as the agenda is -- the
 * index of a row is its place, what fzn_rpc_note_part_write takes. `size`
 * is decoded, FZN_RPC_PART_SIZE_UNKNOWN where the node cannot say (a part
 * set aside whose file is not on it); `name` is the sender's, never a
 * path, and may be empty. */
#define FZN_RPC_PART_SIZE_UNKNOWN ((uint64_t)-1)
typedef struct fzn_rpc_mail_part {
	uint64_t size;
	char type[128];
	char name[1024];
	size_t name_len;
} fzn_rpc_mail_part_t;
int fzn_rpc_note_parts(fzn_rpc_t *c, const uint8_t id[32], fzn_rpc_mail_part_t *rows, size_t cap, size_t *count,
                       size_t *total);

/* ONE OF THEM WRITTEN OUT ALONE, its transfer encoding undone, to `path`
 * -- absolute, the node's own file system, as `get note ID message`
 * writes: `*size` the bytes written. */
int fzn_rpc_note_part_write(fzn_rpc_t *c, const uint8_t id[32], size_t index, const char *path, uint64_t *size);

/* A NOTE'S EARLIER VERSIONS, oldest first, sec 1866: those from `from` on into `rows`, at
 * most `cap`, `*count` of them, `*total` in all. A row's place in the whole is its number.
 * `here` is 0 for one whose text has not come, which has no title either. */
typedef struct fzn_rpc_note_version {
	uint64_t ms;
	char writer[17]; /* the first half of the key that wrote it, in hex */
	int here;
	char title[FZN_RPC_NOTES_TITLE_MAX + 1];
} fzn_rpc_note_version_t;
int fzn_rpc_note_versions(fzn_rpc_t *c, const uint8_t id[32], size_t from, fzn_rpc_note_version_t *rows, size_t cap,
                          size_t *count, size_t *total);
/* VERSION `n`'s text whole into the file `path`, absolute and on the node's own disk. */
int fzn_rpc_note_version_write(fzn_rpc_t *c, const uint8_t id[32], size_t n, const char *path, uint64_t *size);

/* A FOLDER AS ONE FILE, secs 1655-1656, written by the node to `path`
 * (absolute, its own file system, as above), oldest first, what an import
 * reads back: its mail as an mbox (mboxrd), its address-book entries as a
 * .vcf, its events and tasks as one .ics. `folder` all zeros is the top.
 * `*written` how many went in; `*left_out` those that could not -- a
 * mail whose parts are not on the node, an entry whose content is not
 * here yet; `*bytes` the file's size. Asked a page at a time (sec 1657),
 * so the node answers its other callers between pages; the counts are
 * the pages' sums. */
enum fzn_rpc_folder_format {
	FZN_RPC_FOLDER_MBOX = 0,
	FZN_RPC_FOLDER_VCF = 1,
	FZN_RPC_FOLDER_ICS = 2
};
/* ONE PAGE of it, sec 1657, from `from` (0 first): what that page wrote,
 * left out and took, and `*next` to ask with after, 0 when done -- for a
 * caller that says how far between pages. */
int fzn_rpc_notes_folder_write_page(fzn_rpc_t *c, const uint8_t folder[32], enum fzn_rpc_folder_format format,
                                    const char *path, size_t from, size_t *written, size_t *left_out, uint64_t *bytes,
                                    size_t *next);
int fzn_rpc_notes_folder_write(fzn_rpc_t *c, const uint8_t folder[32], enum fzn_rpc_folder_format format,
                               const char *path, size_t *written, size_t *left_out, uint64_t *bytes);
/* An empty acknowledgement. `fields` is FZN_RPC_NOTES_EDIT_*; the strings are
 * read only for the fields named. */
/* A FILE IN A FOLDER (fuzznet sec 1000): a note of type ATTACHMENT whose
 * text is the file's reference -- root, key and length -- so a folder of
 * them, shared, is a folder of files a contact browses and fetches. The key
 * travels in the note: sharing such a folder shares a lasting capability to
 * fetch its files. fzn_rpc_notes_attach writes one under `parent` for a file
 * already put (fzn_rpc_blob_add); fzn_rpc_note_ref reads one back, from
 * this user's tree or, `from` not NULL, from the tree a sharer with that key
 * shares -- or, `from_group`, the group with that chat id, whichever of its
 * sharers holds the note -- for fzn_rpc_blob_fetch_ref and
 * fzn_rpc_blob_export. */
int fzn_rpc_notes_attach(fzn_rpc_t *c, const uint8_t parent[32], const uint8_t root[32],
                          const uint8_t key[32], uint64_t length, const char *title,
                          size_t title_len, uint8_t id[32]);
int fzn_rpc_note_ref(fzn_rpc_t *c, const uint8_t id[32], const uint8_t *from, int from_group,
                      uint8_t root[32], uint8_t key[32], uint64_t *length);
/* A note's labels on a node (fuzznet sec 869): NUL between two labels, and
 * its colour, 0xRRGGBBAA with 0 unset. */
int fzn_rpc_note_meta(fzn_rpc_t *c, const uint8_t id[32], char *labels, size_t cap, size_t *len,
                       uint32_t *colour);
int fzn_rpc_note_labels_set(fzn_rpc_t *c, const uint8_t id[32], const char *labels, size_t len);
int fzn_rpc_notes_edit(fzn_rpc_t *c, const uint8_t id[32], uint8_t fields, const char *title,
                        size_t title_len, const char *text, size_t text_len);
int fzn_rpc_notes_share(fzn_rpc_t *c, const uint8_t subtree[32], const char *peer,
                         size_t peer_len, int to_group, int backfill,
                         fzn_rpc_notes_share_resp_t *out);
/* A call of its own because its answer is a different shape: an empty
 * acknowledgement, where a share answers with what it withheld. One
 * function for both decoded an unshare's answer as a share's and failed
 * every unshare the daemon had already done. */
int fzn_rpc_notes_unshare(fzn_rpc_t *c, const uint8_t subtree[32], const char *peer,
                           size_t peer_len, int to_group);
int fzn_rpc_notes_shares(fzn_rpc_t *c, fzn_rpc_notes_shares_resp_t *out);
/* THIS USER'S OWN SHARES ALONE, sec 1200 -- where each of its notes goes,
 * without the trees shared with it, which `fzn_rpc_notes_shares` reads as
 * well at a request a sharer. What a view refreshed on a timer asks. */
int fzn_rpc_notes_shares_outgoing(fzn_rpc_t *c, fzn_rpc_notes_shares_resp_t *out);
int fzn_rpc_notes_empty_trash(fzn_rpc_t *c, fzn_rpc_notes_empty_trash_resp_t *out);

/* ---- step 5 (sec 281): groups, pairing, siblings ---- */

int fzn_rpc_group_create(fzn_rpc_t *c, const char *group, size_t group_len,
                          fzn_rpc_group_create_resp_t *out);
/* THE SAME UNDER THE CALLER'S ASKED ID, sec 2027, as fzn_rpc_note_add_asked:
 * asked again with it, the group made then is answered, its id the same.
 * A node from before refuses the repeat's name as held. */
int fzn_rpc_group_create_asked(fzn_rpc_t *c, const char *group, size_t group_len, const uint8_t asked[16],
                               fzn_rpc_group_create_resp_t *out);
/* Empty acknowledgements, these three. */
int fzn_rpc_group_add_member(fzn_rpc_t *c, const char *group, size_t group_len,
                              const char *peer, size_t peer_len);
int fzn_rpc_group_remove_member(fzn_rpc_t *c, const char *group, size_t group_len,
                                 const char *peer, size_t peer_len);
int fzn_rpc_group_delete(fzn_rpc_t *c, const char *group, size_t group_len);
/* Make a member an admin (`make` 1) or no longer one (0): `add|remove admin
 * GROUP CONTACT`, an admin's to ask. A PROPOSAL until a majority of the
 * group's admins asks the same (fuzznet secs 627, 1012): `*needed` is then
 * how many must, `*approvals` how many have, and both 0 when it took. */
int fzn_rpc_group_admin(fzn_rpc_t *c, const char *group, size_t group_len, const char *peer,
                         size_t peer_len, int make, size_t *approvals, size_t *needed);
/* A GROUP'S HOSTS, fuzznet sec 2052: every host the group names, listed and
 * taken out. MEMBER this user's contact name for its member, else their key
 * in hex; KEYED the newest epoch sealed to it; STATE listed, listed though
 * its own person took it out (sealed nothing at this node, to be taken out
 * of the group), taken out by the group's log, or listed and unable to read
 * what is said, as nothing can be sealed to the key it named (sec 2221). */
enum {
	FZN_RPC_GROUP_HOST_IN = 0,
	FZN_RPC_GROUP_HOST_TAKEN_OUT = 1,
	FZN_RPC_GROUP_HOST_OUT = 2,
	FZN_RPC_GROUP_HOST_UNSEALABLE = 3
};
typedef struct fzn_rpc_group_host {
	char member[65];
	uint8_t host[32];
	uint32_t keyed;
	uint8_t state;
} fzn_rpc_group_host_t;
/* Into `*out`, grown with realloc and the caller's to free; `*count` how many. */
int fzn_rpc_group_hosts(fzn_rpc_t *c, const char *group, size_t group_len, fzn_rpc_group_host_t **out,
                        size_t *count);
/* TAKE HOST `host` OUT of the group (`out` 1), in one act of its log -- unlisted,
 * a new epoch begun without it, never listed again by its own act -- or let
 * it back (0). An admin's, or the host's own person's: `set group GROUP host
 * HOST out|in`. */
int fzn_rpc_group_host_out(fzn_rpc_t *c, const char *group, size_t group_len, const uint8_t host[32], int out);
/* CALLS (fuzznet secs 1017-1028): live audio and video between contacts'
 * hosts, the media opaque to the node -- codec and jitter buffer are the
 * client's. A call is rung (`add call CONTACT[,CONTACT...] KINDS`), answered,
 * declined or hung up (`set call ID ...`) and listed while it lives (`list
 * call`); of several, the caller's host is the hub. An id is 16 hex. */
#define FZN_RPC_ID_HEX 16
#define FZN_RPC_AUDIO 1u
#define FZN_RPC_VIDEO 2u
enum { FZN_RPC_RINGING_IN = 1, FZN_RPC_RINGING_OUT = 2, FZN_RPC_UP = 3 };
/* THE MOST OTHERS A CALL'S ROW NAMES: as many as one of the node's call
 * words holds (fuzznet sec 2054); a call ringing more says how many. */
#define FZN_RPC_OTHERS_MAX 31
typedef struct fzn_rpc_entry {
	char id[FZN_RPC_ID_HEX + 1];
	uint8_t state; /* FZN_RPC_RINGING_IN, _RINGING_OUT or _UP */
	uint8_t kinds; /* FZN_RPC_AUDIO | FZN_RPC_VIDEO */
	/* The other end's user (fuzznet sec 1040): at the callee the caller,
	 * at the caller the first user it rang. has_user 0 where the host
	 * cannot say, or a node from before it said. */
	uint8_t has_user;
	uint8_t user[32];
	/* The group whose call it is (fuzznet sec 1984), rung as `@GROUP`: at a
	 * member rung the caller is `user` and the call is still the group's.
	 * has_group 0 for a call of its own, or a node from before it said. */
	uint8_t has_group;
	uint8_t group[32];
	/* 0 for a ring out no end has yet said rings there (fuzznet sec 1997):
	 * the ring has not got there, whom it rang away or not yet found. 1
	 * otherwise, and from a node from before it said. */
	uint8_t reached;
	/* WHO ELSE A CALL OF SEVERAL RINGS (fuzznet sec 2054): `others_total`
	 * users besides this user and `user`, `n_others` of them named in
	 * `others` -- at the callee those the caller's host said, at the caller
	 * those it rang besides `user`. 0 for a call of two, a group's, or a
	 * node from before it said. */
	uint16_t others_total;
	uint8_t n_others;
	uint8_t others[FZN_RPC_OTHERS_MAX][32];
} fzn_rpc_entry_t;
/* The contact whose user is USER, by name, into NAME; 0 when none is. */
int fzn_rpc_user_name(fzn_rpc_t *c, const uint8_t user[32], char *name, size_t cap);
/* This user's name for the group whose id is GROUP, into NAME; 0 when no
 * group of this user's has it. */
int fzn_rpc_group_name_of(fzn_rpc_t *c, const uint8_t group[32], char *name, size_t cap);
/* WHO ELSE A CALL RINGS, IN A PERSON'S WORDS (fuzznet sec 2054): "bo", "bo
 * and cy", "bo, cy and 2 others" -- each a contact's name, and those who
 * are no contact counted, "someone else" where only one is -- after
 * `first` where it is not NULL: "you and bo", "you, bo and someone else".
 * Into `out` of `cap`, NUL ended and cut to fit; 0 where the call rings
 * nobody else, the length otherwise. One wording for every client: the
 * call bar's "ada is calling you and bo", the calls view's and the command
 * line's. */
int fzn_rpc_call_others_words(fzn_rpc_t *c, const fzn_rpc_entry_t *e, const char *first, char *out, size_t cap);
#define FZN_RPC_CALLS_MAX 64
/* THE MOST RUNG AT ONCE: `who` holds at most this many names. */
#define FZN_RPC_RING_WHO_MAX 16
/* `who`: a contact's name, or several joined by commas, or `@` and a group's
 * name -- every member of it who is a contact rung, the call the group's
 * (fuzznet sec 1984). A name as a person writes it, spaces and all (sec
 * 2037); one holding a comma given escaped, as fzn_contact_name_escape
 * writes it, or by its key, since every comma divides the list. */
int fzn_rpc_ring(fzn_rpc_t *c, const char *who, size_t who_len, uint8_t kinds,
                  char id[FZN_RPC_ID_HEX + 1]);
/* `what`: "answer", "decline" or "hangup". */
int fzn_rpc_respond(fzn_rpc_t *c, const char *id, const char *what);
int fzn_rpc_calls(fzn_rpc_t *c, fzn_rpc_entry_t *out, size_t cap, size_t *count);
/* WHO IS IN A CALL (fuzznet sec 2350), and how each is: this user, the one who rang
 * it, and everybody rung, once each. HOW one of the words below; FROM the number
 * their sound and picture carry, 0 the one who rang; LOST of what goes between
 * them and the caller's device lately, percent, FZN_RPC_LOST_UNKNOWN not known.
 * `*count` of them, at most `cap`. Of a call this user is not in, too, while it
 * is among those under way. An error from a node from before. */
enum {
	FZN_RPC_HOW_RINGING = 1,
	FZN_RPC_HOW_IN = 2,
	FZN_RPC_HOW_LEFT = 3,
	FZN_RPC_HOW_OUT = 4,
	/* WHY, which only who rang is told */
	FZN_RPC_HOW_DECLINED = 5,
	FZN_RPC_HOW_NO_ANSWER = 6,
	FZN_RPC_HOW_UNREACHED = 7,
	FZN_RPC_HOW_LOST = 8,
	FZN_RPC_HOW_BUSY = 9
};
#define FZN_RPC_LOST_UNKNOWN 255u
typedef struct fzn_rpc_call_person {
	uint16_t from;
	uint8_t how, lost, mine;
	uint8_t user[32];
} fzn_rpc_call_person_t;
int fzn_rpc_call_people(fzn_rpc_t *c, const char *id, fzn_rpc_call_person_t *out, size_t cap, size_t *count);
/* CALLS UNDER WAY WITHOUT THIS USER (fuzznet sec 2350): one they missed, turned
 * down or left, or a group's they were not reached for, while others are in it.
 * `fzn_rpc_respond` with "answer" joins it. SECONDS how long it has been up; IN
 * how many are in it; HERE where this node carries it for them. */
typedef struct fzn_rpc_call_standing {
	char id[FZN_RPC_ID_HEX + 1];
	uint8_t kinds, has_user, has_group, here;
	uint8_t user[32], group[32];
	uint32_t seconds;
	uint16_t in;
} fzn_rpc_call_standing_t;
int fzn_rpc_call_standing(fzn_rpc_t *c, fzn_rpc_call_standing_t *out, size_t cap, size_t *count);
/* THIS USER OUT OF THE CALL (fuzznet sec 2350), which goes on for the others where
 * this node carries it and two of them are in it or rung; "hangup" ends such a one
 * for everybody. Any other call is hung up. */
int fzn_rpc_call_leave(fzn_rpc_t *c, const char *id);
/* USER rung into the call, once more or anew: any contact's where this node carries
 * it; else one rung into it before, or of the group whose call it is, by the device
 * that does carry it (fuzznet sec 2390, `rings` below). */
int fzn_rpc_call_ring_one(fzn_rpc_t *c, const char *id, const uint8_t user[32]);
/* WHOSE DEVICE CARRIES THE CALL (fuzznet sec 2390): the caller's, or another's once
 * theirs went off. MINE where it is this node; FROM the number of whose it is, as
 * the people's. MOVED why it changed last, 0 where it never did, 1 the one before
 * fell silent, 2 it was handed over, SECONDS ago, from BEFORE's. RINGS whom this
 * user can have rung into it: 2 any contact, 1 those rung before and its group's, 0
 * nobody. An error from a node from before. */
typedef struct fzn_rpc_call_carrier {
	uint8_t mine, moved, has_before, rings;
	uint16_t from;
	uint32_t turn, seconds;
	uint8_t before[32];
} fzn_rpc_call_carrier_t;
int fzn_rpc_call_carrier(fzn_rpc_t *c, const char *id, fzn_rpc_call_carrier_t *out);
/* WHY A CALL ENDED, `get call ID` (fuzznet sec 1082): the node keeps a call
 * it ended for 30 s with its reason, so a client that saw one leave `list
 * call` can say why. REASON receives the node's word -- declined, hung-up,
 * no-answer, busy, gone, unreachable, unattended (sec 2151), left (sec 2350) or ended -- or "" while the call is
 * still live. An error, the node's words, when it knows no such call. */
#define FZN_RPC_REASON_MAX 24
int fzn_rpc_ended(fzn_rpc_t *c, const char *id, char *reason, size_t cap);

/* A CONTACT'S PAST CALLS, by the name this user gave them (fuzznet sec
 * 1255): newest first by when each was rung, kept on every device of the
 * user, never a line. OUT 1 where this user rang; OUTCOME an
 * FZN_RPC_CALL_ word; STARTED seconds since 1970; SECONDS how long it was
 * up. `*count` of them, at most `cap`. */
#define FZN_RPC_CALL_HISTORY_MAX 20
#define FZN_RPC_CALL_ANSWERED 1
#define FZN_RPC_CALL_MISSED 2
#define FZN_RPC_CALL_DECLINED 3
#define FZN_RPC_CALL_BUSY 4
#define FZN_RPC_CALL_NO_ANSWER 5
#define FZN_RPC_CALL_ELSEWHERE 6
#define FZN_RPC_CALL_FAILED 7
typedef struct fzn_rpc_call_past {
	char id[FZN_RPC_ID_HEX + 1];
	uint8_t out;
	uint8_t kinds;
	uint8_t outcome;
	uint64_t started;
	uint32_t seconds;
	/* WHO RANG (fuzznet sec 2054): `caller` the user, where `has_caller`;
	 * 0 for a group's call kept before it was said, or a node from before. */
	uint8_t has_caller;
	uint8_t caller[32];
} fzn_rpc_call_past_t;
int fzn_rpc_call_history(fzn_rpc_t *c, const char *who, size_t who_len, fzn_rpc_call_past_t *out, size_t cap,
                         size_t *count);
/* EVERY CONVERSATION'S PAST CALLS TOGETHER, sec 2155: up to CAP of them past the
 * FROM newest, newest first, each with WHOSE conversation it is in -- a
 * contact's root key, or a group's id where IS_GROUP. Fewer than CAP are the
 * last there are. */
typedef struct fzn_rpc_call_past_of {
	fzn_rpc_call_past_t call;
	uint8_t is_group;
	uint8_t whose[32];
} fzn_rpc_call_past_of_t;
int fzn_rpc_call_history_all(fzn_rpc_t *c, uint32_t from, fzn_rpc_call_past_of_t *out, size_t cap, size_t *count);
/* REASON as a person reads it; the word itself for one this client does not
 * know, so a reason fuzznet adds later is still said. */
const char *fzn_rpc_ended_words(const char *reason);
/* A PAST CALL IN A PERSON'S WORDS, from this user's side (sec 1575): "You
 * called bob, 2:05", "Missed call from bob (video)" -- `who` the contact
 * as the caller names it. One wording for every client, the conversation
 * view's, so the terminal, the command line and the view say one call
 * alike. Written into `out` of `cap`, NUL ended and cut to fit; the length
 * the whole words take, as snprintf counts, or -1 for a null. */
int fzn_rpc_call_past_words(const fzn_rpc_call_past_t *p, const char *who, char *out, size_t cap);
/* A GROUP'S PAST CALL IN A PERSON'S WORDS (fuzznet sec 1984), its history
 * read by `@GROUP`: "You called everyone in Cabin, 2:05", "A call in
 * Cabin, 2:05", "Missed call in Cabin" -- `group` the group as this user
 * names it. As fzn_rpc_call_past_words otherwise. */
int fzn_rpc_call_past_group_words(const fzn_rpc_call_past_t *p, const char *group, char *out, size_t cap);
/* AND NAMING WHO RANG (fuzznet sec 2054): "cy called everyone in Cabin,
 * 2:05", "Missed call from cy in Cabin", "You declined cy's call in Cabin"
 * -- `caller` as this user names them. A call this user rang, or `caller`
 * NULL or empty, said as fzn_rpc_call_past_group_words says it. */
int fzn_rpc_call_past_group_caller_words(const fzn_rpc_call_past_t *p, const char *group, const char *caller,
                                         char *out, size_t cap);
/* A MISSED CALL: one that rang in here and ended with REASON while still
 * ringing -- the caller gave up (hung-up), nobody answered in time
 * (no-answer) or the caller went (gone). Answered or turned away on another
 * of this user's hosts is not missed (answered-elsewhere,
 * declined-elsewhere, sec 1090), nor turned away here (declined). */
int fzn_rpc_missed(const char *reason);
/* A CALL'S MEDIA, opaque to the node (fuzznet sec 1020): a frame on STREAM,
 * numbered SEQ, captured at AT (the sender's own ms), said once and never
 * resent. A request is at most 512 bytes and the media goes as hex, so a
 * frame here is one piece of at most FZN_RPC_FRAME_MAX bytes. `*sent` 0 is
 * the node's `ok lost`: not said, and not to be said again. */
#define FZN_RPC_FRAME_MAX 200
int fzn_rpc_frame_add(fzn_rpc_t *c, const char *id, uint8_t stream, uint32_t seq, uint32_t at,
                       const uint8_t *media, size_t len, int *sent);
/* The frames kept of a call from `from` on (the node keeps its last 64), as
 * many as one reply holds; `*next` is where to ask next. A frame that came
 * in pieces is listed a piece a row, as kept. */
typedef struct fzn_rpc_frame {
	uint8_t stream;
	uint32_t seq, at;
	uint16_t piece, pieces;
	uint16_t sender; /* 0 the caller; a participant its number */
	uint8_t media[1024]; /* a piece is at most a session frame's payload */
	size_t len;
} fzn_rpc_frame_t;
int fzn_rpc_frames(fzn_rpc_t *c, const char *id, uint64_t from, fzn_rpc_frame_t *out,
                    size_t cap, size_t *count, uint64_t *next);
/* A call's quality on `stream` (`get call ID quality`, fuzznet secs 1021,
 * 1026): what the other end reported of this one's frames -- received, lost,
 * jitter in ms, and the AT of the newest it had and how long ago, from which
 * the round trip is now - last_at - held_ms on this sender's own clock --
 * and what this end measured of theirs. A `have_` 0 is not yet known. */
typedef struct fzn_rpc_quality {
	int have_sent, have_received;
	uint64_t sent_received, sent_lost, sent_jitter, last_at, held_ms;
	uint64_t received, lost, jitter;
} fzn_rpc_quality_t;
int fzn_rpc_quality(fzn_rpc_t *c, const char *id, uint8_t stream, fzn_rpc_quality_t *out);
/* Whether a member added later gets what retention still holds of the group,
 * earlier lines and files alike (fuzznet sec 625): an admin's, on by default. */
int fzn_rpc_group_earlier(fzn_rpc_t *c, const char *group, size_t group_len, int on);
int fzn_rpc_group_earlier_get(fzn_rpc_t *c, const char *group, size_t group_len, int *on);
/* THE GROUP GIVEN ANOTHER NAME (fuzznet sec 2142), for every member: an
 * admin's, `set group GROUP name NAME`. A name another of this user's groups
 * has is refused. What named the group before is asked for by its new name,
 * or its id. */
int fzn_rpc_group_rename(fzn_rpc_t *c, const char *group, size_t group_len, const char *name, size_t name_len);
/* This node's retention rules, as fuzznet writes them: `prune|keep PROGRAM|*
 * ... age|size|count N[unit]` (its log/retain.h). What is kept decides what
 * remains for anyone to read later, by age or size or both. The list is the
 * node's answer, one rule a line, in `text`. */
int fzn_rpc_retention_add(fzn_rpc_t *c, const char *rule, size_t rule_len);
int fzn_rpc_retention_remove(fzn_rpc_t *c, const char *rule, size_t rule_len);
int fzn_rpc_retention_list(fzn_rpc_t *c, char *text, size_t cap, size_t *text_len);
/* THE RULES BY SCOPE (fuzznet sec 1258): this host's, or with `estate` the
 * estate's, each in its words, and one added or removed. In binary, the
 * text verbs behind. `overflow` says there were more than RULES_MAX. */
#define FZN_RPC_RULES_MAX 64
#define FZN_RPC_RULE_MAX 256
typedef struct fzn_rpc_rules {
	char rule[FZN_RPC_RULES_MAX][FZN_RPC_RULE_MAX + 1];
	size_t count;
	int overflow;
} fzn_rpc_rules_t;
int fzn_rpc_rules(fzn_rpc_t *c, int estate, fzn_rpc_rules_t *out);
int fzn_rpc_rule_change(fzn_rpc_t *c, int estate, int add, const char *rule, size_t rule_len);
/* A RULE ADDED THOUGH IT WEIGHS PAST THE ESTATE'S BOUNDS (fuzznet sec
 * 2069): `add retention|estate-retention force RULE`, the person's word
 * that it is meant. Without it, a rule past the bounds is refused,
 * FZN_RPC_ERR_STORAGE_IO, in words beginning "too heavy:". */
int fzn_rpc_rule_add_forced(fzn_rpc_t *c, int estate, const char *rule, size_t rule_len);
/* WHAT A RETENTION RULE WOULD WEIGH, added to this host's rules or the
 * estate's (fuzznet sec 2069), nothing changed. `data` the rule's kind of
 * data (log/retain.h's fzn_retain_data_t); `weighed` 0 where nothing of it
 * is counted yet; `bound` where an entry rule was weighed as whole
 * segments, so the figures are the most it could change; `heavy` past the
 * estate's bounds, which `add` refuses unless forced. `hosts` and
 * `machines` the estate's (1 for this host's own rules), `reached_` those
 * it applies on. Bytes, the rules now and with it: `here_` one host
 * reached holds in the long run; `stored_` the estate; `moved_` a day
 * between hosts; `grows_` a day without end; `gone` what this host's next
 * pass removes at once for it. `stored_max` and `moved_max` the bounds. */
typedef struct fzn_rpc_weigh {
	unsigned data;
	int weighed, bound, heavy;
	uint64_t hosts, machines, reached_hosts, reached_machines;
	uint64_t here_now, here_then, stored_now, stored_then, moved_now, moved_then, grows_now, grows_then, gone;
	uint64_t stored_max, moved_max;
} fzn_rpc_weigh_t;
/* `rule` may be `library/keep CLASS...` too (sec 2138), this host's alone:
 * `data` is FZN_RPC_WEIGH_COPIES, `here_now` the library's copies held here
 * and `here_then` those with every file the setting would fetch, once. A node
 * from before calls it no retention rule. */
#define FZN_RPC_WEIGH_COPIES 6u
int fzn_rpc_rule_weigh(fzn_rpc_t *c, int estate, const char *rule, size_t rule_len, fzn_rpc_weigh_t *out);

/* WHAT ONE RULE MAY COST, fuzznet sec 2081. Each rule counted here judged
 * against the estate's budget for one rule (`rule/budget/moved`, `/stored`,
 * `/held`), heaviest first: `state` ok, heavy past its budget (said in an
 * alarm, `fzn.rule.heavy.ID`), or suspended -- by hand, or by itself when
 * its last hour's pace stayed `rule/suspend/over` times its budget for
 * `rule/suspend/after`. A suspended rule asks and serves nothing new on any
 * host and keeps what it holds. `kept` 1 for a rule its load never
 * suspends: kept running by the person, or one that lets go. `worst` the
 * measure furthest past its budget. The day's bytes moved and stored here,
 * the microseconds it held the rounds, and each budget, 0 for none. */
#define FZN_RPC_RULE_OK 0
#define FZN_RPC_RULE_HEAVY 1
#define FZN_RPC_RULE_SUSPENDED 2
typedef struct fzn_rpc_rule_budget {
	char id[17];   /* 16 hex */
	char cls[16];  /* as fzn_rpc_rule_load_t's */
	int state, kept;
	int worst;     /* 0 moved, 1 stored, 2 held, 3 none budgeted */
	uint64_t moved, stored, held_us;
	uint64_t budget_moved, budget_stored, budget_held_us;
	char label[97];
} fzn_rpc_rule_budget_t;
typedef int (*fzn_rpc_rule_budget_fn)(void *ctx, const fzn_rpc_rule_budget_t *rule);
/* Each to `each` until it answers 0: in binary, and by the verbs (`list
 * rule-budget`) where the node reads none. A node from before refuses the
 * verb as one it does not know. */
int fzn_rpc_rule_budgets(fzn_rpc_t *c, fzn_rpc_rule_budget_fn each, void *ctx);
/* EVERY RETENTION RULE IN FORCE WEIGHED (sec 2069) as the rules without it
 * against the rules as they are, beside the load it made here in the last
 * day, heaviest first; and each kind's default that made load. `scope` 0
 * this host's rule, 1 the estate's, 2 a default; `est_` what it is weighed
 * to add across the estate: bytes held, moved a day, grown a day without
 * end; `data` and `weighed` as fzn_rpc_weigh_t's. Weighing every rule
 * reads every segment list: a second or more on a busy host. */
typedef struct fzn_rpc_rule_evaluated {
	char id[17];
	int scope;
	unsigned data;
	int weighed, state;
	uint64_t est_stored, est_moved, est_grows;
	uint64_t moved, stored, held_us;
	char rule[FZN_RPC_RULE_MAX + 1];
	/* WHO SUSPENDED IT, sec 2097: `held` 0 not suspended (or a node from
	 * before, which does not say), 1 by the estate's word, 2 on that host
	 * alone; `by` the hold's words -- "hand", "auto MEASURE PACE BUDGET"
	 * for one suspended by its load, "auto by HOST" for one a device
	 * suspended alone and a root or an admin took up, HOST its first four
	 * bytes in hex; `setter` in hex the host whose word it is, "" where
	 * none is said. */
	int held;
	char by[65];
	char setter[65];
} fzn_rpc_rule_evaluated_t;
typedef int (*fzn_rpc_rule_evaluated_fn)(void *ctx, const fzn_rpc_rule_evaluated_t *rule);
int fzn_rpc_rule_evaluate(fzn_rpc_t *c, fzn_rpc_rule_evaluated_fn each, void *ctx);
/* A RULE, by its 16 hex `id`, suspended (`what` FZN_RPC_RULE_SUSPEND) on
 * every host of the estate, resumed, kept running whatever its load, or
 * no longer. A rule that lets go -- a prune, a drop policy -- is refused
 * suspension, FZN_RPC_ERR_STORAGE_IO: stopping it makes the load grow. */
#define FZN_RPC_RULE_RESUME 0
#define FZN_RPC_RULE_SUSPEND 1
#define FZN_RPC_RULE_KEEP 2
#define FZN_RPC_RULE_UNKEEP 3
int fzn_rpc_rule_hold(fzn_rpc_t *c, const char *id, int what);

/* HOW LONG THIS HOST KEEPS LOCATION FIXES (fuzznet sec 1610), a choice
 * over sec 1609's rule rather than a rule typed: `age_s` is this host's
 * `prune streams text=location age N`, 0 where it has none -- the
 * default, as many as the ring holds. Own fixes and contacts' together.
 * WHAT IS IN FORCE besides, each the first rule of its scope reaching
 * location's records (a streams rule whose text= is absent or within
 * "location"), "" for none: `here` this host's, which is the choice's own
 * rule where there is one, and `estate` the estate's, which applies here
 * too. */
typedef struct fzn_rpc_location_keep {
	uint32_t age_s;
	char here[FZN_RPC_RULE_MAX + 1];
	char estate[FZN_RPC_RULE_MAX + 1];
} fzn_rpc_location_keep_t;
int fzn_rpc_location_keep(fzn_rpc_t *c, fzn_rpc_location_keep_t *out);
/* THE CHOICE MADE: `age_s` seconds, or 0 for the default, which removes
 * the rule -- its absence is the default, so a choice survives a change
 * of default. The new rule is added before an old one goes, so a refusal
 * leaves the choice there was. */
int fzn_rpc_location_keep_set(fzn_rpc_t *c, uint32_t age_s);

/* WHOSE WORD A SETTING IN FORCE HERE IS (fuzznet sec 2197): `at` 0 where nobody set it and its
 * default stands, 1 set for this host, 2 for its group or the estate; `own` 1 where this host set
 * it; `setter` in 64 hex the host that did, "" for none; `when` seconds since 1970, the second it
 * was set in or a little later. A node from before this refuses it. */
typedef struct fzn_rpc_setting_by {
	int at, own;
	char setter[65];
	uint64_t when;
} fzn_rpc_setting_by_t;
int fzn_rpc_setting_by(fzn_rpc_t *c, const char *key, fzn_rpc_setting_by_t *out);

/* ONE SETTING AS EACH OF THIS USER'S HOSTS HAS IT SET (fuzznet sec 2355), this host's too, KEY with
 * its slash, as host/name: `each`
 * once a host that has it, VALUE raw and not terminated; one that has it not is not told of. For a
 * list of hundreds, which asked each host each setting by itself before. A node from before it, or
 * one asked in words, answers FZN_RPC_ERR_UNKNOWN_MSG_TYPE and `each` is not called: ask each
 * host's then. */
int fzn_rpc_host_values(fzn_rpc_t *c, const char *key,
                        void (*each)(void *ctx, const uint8_t host[32], const uint8_t *value, size_t value_len),
                        void *ctx);

/* THE ESTATE'S GOVERNANCE (fuzznet secs 1023, 1261): its roots and k, the
 * votes this host holds against a key and for a host's setting, the
 * re-keys, the changes staged to revert, and the profile in force -- each
 * as the node lists it, and each act on them. Keys as their 64 hex; a
 * listing past FZN_RPC_GOVERNANCE_MAX rows says so in `more`. */
#define FZN_RPC_GOVERNANCE_MAX 64
#define FZN_RPC_GOVERNANCE_WORD 256
typedef struct fzn_rpc_roots {
	unsigned k;
	size_t count;
	int more;
	struct {
		char key[65];
		int acting; /* this host acts as it */
		int fallback; /* a machine's own key, whose changes alone wait a week (fuzznet sec 1939) */
	} root[FZN_RPC_GOVERNANCE_MAX];
} fzn_rpc_roots_t;
typedef struct fzn_rpc_votes {
	unsigned k;
	size_t count;
	int more;
	struct {
		char against[65], voter[65];
		int withdrawn;
	} vote[FZN_RPC_GOVERNANCE_MAX];
} fzn_rpc_votes_t;
/* A VOTE ON A HOST'S SETTING, sec 909: the record `vote/HOST/KEY` = VALUE,
 * by VOTER, at VERSION. */
typedef struct fzn_rpc_setting_votes {
	size_t count;
	int more;
	struct {
		char voter[65], cell[FZN_RPC_GOVERNANCE_WORD + 1], value[FZN_RPC_GOVERNANCE_WORD + 1];
		uint64_t version;
	} vote[FZN_RPC_GOVERNANCE_MAX];
} fzn_rpc_setting_votes_t;
typedef struct fzn_rpc_successions {
	size_t count;
	int more;
	struct {
		char old_key[65], new_key[65], state[24];
	} rekey[FZN_RPC_GOVERNANCE_MAX];
} fzn_rpc_successions_t;
typedef struct fzn_rpc_staged {
	size_t count;
	int more;
	struct {
		char token[FZN_RPC_GOVERNANCE_WORD + 1], deadline[32], key[FZN_RPC_GOVERNANCE_WORD + 1];
	} change[FZN_RPC_GOVERNANCE_MAX];
} fzn_rpc_staged_t;
#define FZN_RPC_PRESETS_MAX 16
typedef struct fzn_rpc_presets {
	char current[64];
	size_t count;
	char choice[FZN_RPC_PRESETS_MAX][64];
} fzn_rpc_presets_t;
int fzn_rpc_roots(fzn_rpc_t *c, fzn_rpc_roots_t *out);
int fzn_rpc_votes(fzn_rpc_t *c, fzn_rpc_votes_t *out);
int fzn_rpc_setting_votes(fzn_rpc_t *c, fzn_rpc_setting_votes_t *out);
int fzn_rpc_successions(fzn_rpc_t *c, fzn_rpc_successions_t *out);
int fzn_rpc_staged(fzn_rpc_t *c, fzn_rpc_staged_t *out);
int fzn_rpc_presets(fzn_rpc_t *c, fzn_rpc_presets_t *out);
/* The acts: a root added or removed, k set, a vote against a key, a vote
 * for a host's setting as `HOST SETTING VALUE`, a re-key confirmed, a
 * staged change confirmed, a profile chosen. */
int fzn_rpc_root_change(fzn_rpc_t *c, int add, const char *key, size_t key_len);
/* `remove root KEY`, and `*wants` how many more of those in charge must sign before KEY is out
 * of charge -- 0 where it is out, or a node from before did not say (sec 2026). It answered ok
 * either way, and a person was told the device was out. */
int fzn_rpc_root_remove_wants(fzn_rpc_t *c, const char *key, size_t key_len, size_t *wants);
/* `add root KEY` (`add` 1) or `remove root KEY`, and `*wants` as above: for an add, how many more
 * must sign before KEY is in charge (sec 2034). */
int fzn_rpc_root_change_wants(fzn_rpc_t *c, int add, const char *key, size_t key_len, size_t *wants);
int fzn_rpc_quorum_set(fzn_rpc_t *c, unsigned k);
int fzn_rpc_vote_against(fzn_rpc_t *c, const char *key, size_t key_len);
int fzn_rpc_vote_setting(fzn_rpc_t *c, const char *line, size_t line_len);
int fzn_rpc_succession_confirm(fzn_rpc_t *c, const char *key, size_t key_len);
/* A DEVICE REPLACED, sec 1716: `old_key` and `new_key` each 64 hex, the
 * successor a host already joined to this estate. This host votes OLD
 * revoked and says NEW is the same device from now on, so what names OLD
 * -- contacts, shares, members -- carries to NEW. */
int fzn_rpc_succession_name(fzn_rpc_t *c, const char *old_key, const char *new_key);
int fzn_rpc_staged_confirm(fzn_rpc_t *c, const char *token, size_t token_len);
int fzn_rpc_preset_choose(fzn_rpc_t *c, const char *name, size_t name_len);
/*
 * A fuzznet contact card, `FZC1:` and base32 (fuzznet sec 617), read for
 * what it says rather than added: its shape checked, and the name it offers
 * and where it says its host is written out (`address` as `HOST:PORT`, or
 * the first seed's where the host gives none). Not VERIFIED: that needs the
 * node's member capability, so the node checks the signature when the card
 * is added, and refuses a forged one in its own words. FZN_RPC_OK, or
 * FZN_RPC_ERR_MALFORMED for text that is not such a card.
 */
int fzn_rpc_node_card_read(const char *text, size_t text_len, char *name, size_t name_cap,
                       char *address, size_t address_cap);
/* SOMEBODY BY THEIR CARD, sec 1878, `FZC1:...`: a contact here from now on, by the name the
 * card offers or one like it that is free, and asked to have this host as theirs; one who is
 * a contact already stays as they are. `who` is then how they log in, as themselves: a rule
 * or a login for it lets them in at once, from every device of theirs and with no password.
 * The way to say at a new machine whose it is. */
#define FZN_RPC_CARD_WHO_MAX 72
int fzn_rpc_contact_by_card(fzn_rpc_t *c, const char *card, size_t len, char who[FZN_RPC_CARD_WHO_MAX + 1],
                            char name[FZN_RPC_PEER_NAME_MAX + 1]);
int fzn_rpc_peer_request_send(fzn_rpc_t *c, const uint8_t *card_blob, size_t card_blob_len,
                               const char *local_name, size_t local_name_len,
                               const char *proposed_display_name,
                               size_t proposed_display_name_len,
                               fzn_rpc_peer_request_send_resp_t *out);
int fzn_rpc_peer_request_approve(fzn_rpc_t *c, const uint8_t requester_host_pubkey[32],
                                  const char *name, size_t name_len,
                                  fzn_rpc_peer_request_approve_resp_t *out);
/* Empty acknowledgements, these four. */
int fzn_rpc_peer_request_reject(fzn_rpc_t *c, const uint8_t requester_host_pubkey[32]);
/* A contact given another name by its key, which is how two sharing a name
 * come apart: a name two contacts hold is refused where it is used (fuzznet
 * sec 893). The name reaches every device of this user. */
int fzn_rpc_peer_rename(fzn_rpc_t *c, const uint8_t key[32], const char *name, size_t name_len);
int fzn_rpc_peer_remove(fzn_rpc_t *c, const char *name, size_t name_len);
/* A CONTACT REMOVED BY ITS ROOT KEY, fuzznet sec 1167: in binary, and where
 * the node reads none, by `remove contact` under the name the node lists
 * for that key. FZN_RPC_ERR_NO_PEER when no contact holds it. Renaming
 * (`fzn_rpc_peer_rename`) goes in binary the same way. */
int fzn_rpc_contact_remove(fzn_rpc_t *c, const uint8_t key[32]);
/* THE NUMBER TO COMPARE WITH A CONTACT, sec 1873: the same at both ends unless somebody put
 * their own card in place of one sent, and stands between. Read aloud, or shown as `code`
 * and read by the other's camera. `name` a contact's, or its key in 64 hex.
 *
 * CHECKED is this user's word that the two were the same, with when, on every device of
 * theirs. It goes with the contact, and where either's number becomes another. Not checked
 * is no warning: most never are. */
#define FZN_RPC_CONTACT_CHECK_DIGITS 60
#define FZN_RPC_CONTACT_CHECK_CODE_MAX 65
typedef struct fzn_rpc_contact_check {
	char digits[FZN_RPC_CONTACT_CHECK_DIGITS + 1];
	char spoken[FZN_RPC_CONTACT_CHECK_DIGITS + 12];		/* the same in fives */
	char code[FZN_RPC_CONTACT_CHECK_CODE_MAX + 1];		/* FZK1: and the digits, for a QR code */
	uint64_t checked_s;					/* since 1970, 0 for not checked */
} fzn_rpc_contact_check_t;
int fzn_rpc_contact_check(fzn_rpc_t *c, const char *name, size_t name_len, fzn_rpc_contact_check_t *out);
/* `out` may be NULL. */
int fzn_rpc_contact_checked_set(fzn_rpc_t *c, const char *name, size_t name_len, int on, fzn_rpc_contact_check_t *out);
/* Those checked, each with when. */
int fzn_rpc_contacts_checked(fzn_rpc_t *c, void (*each)(void *ctx, const uint8_t key[32], uint64_t checked_s), void *ctx);
/* WHETHER WHAT WAS READ OR TYPED from the other's is the same: 1, 0 for another number, and
 * -1 for what is no such number at all -- another code, or digits missing. Asks no node. */
int fzn_rpc_contact_check_same(const fzn_rpc_contact_check_t *mine, const char *theirs, size_t len);
int fzn_rpc_sibling_set_address(fzn_rpc_t *c, const char *name, size_t name_len,
                                 const char *address, size_t address_len);
/* THE SAME OF THE ONE WITH THIS KEY: two may bear one name (sec 2190). */
int fzn_rpc_host_set_address(fzn_rpc_t *c, const uint8_t host[32], const char *address, size_t address_len);
/* THE SIBLING A NAME NAMES (or its key's first 16 hex and on), UNLINKED
 * (sec 1595) as `fzn_rpc_host_unlink` unlinks it, and linked again. */
int fzn_rpc_sibling_remove(fzn_rpc_t *c, const char *name, size_t name_len);
int fzn_rpc_sibling_relink(fzn_rpc_t *c, const char *name, size_t name_len);
/* By name, on every host of the user's (sec 1606), as
 * `fzn_rpc_host_unlink_estate` and `fzn_rpc_host_relink_estate`. */
int fzn_rpc_sibling_remove_estate(fzn_rpc_t *c, const char *name, size_t name_len);
int fzn_rpc_sibling_relink_estate(fzn_rpc_t *c, const char *name, size_t name_len);

/* ---- step 6 (sec 281): capabilities ---- */

int fzn_rpc_cap_list(fzn_rpc_t *c, fzn_rpc_cap_list_resp_t *out);
int fzn_rpc_cap_granted(fzn_rpc_t *c, fzn_rpc_cap_granted_resp_t *out);
/* `out` carries the chain to hand the grantee. */
int fzn_rpc_cap_grant(fzn_rpc_t *c, fzn_rpc_capability_type_t type,
                       const uint8_t grantee_pubkey[32], uint64_t expires_in_seconds,
                       fzn_rpc_cap_grant_resp_t *out);
/* An empty acknowledgement. */
int fzn_rpc_cap_install(fzn_rpc_t *c, fzn_rpc_capability_type_t type, const uint8_t *chain_blob,
                         size_t chain_blob_len);
/* An empty acknowledgement. */
/* A whole host revoked, on a fuzznetd node: fuzznet's `revoke peer KEY`
 * (its secs 376 and 497). fuzznet has one capability per service rather
 * than the clients' typed set, so a node revokes the host, not one capability of
 * it, and the vote travels by itself -- there is no code to carry. The
 * vote draws a line in the host's log: what it did up to `cut` is kept,
 * or nothing when `keeps_nothing`. `already` when a vote was held, its
 * line left where it was. */
typedef struct fzn_rpc_host_revoke_resp {
	int already;
	int keeps_nothing;
	uint8_t cut[32];
} fzn_rpc_host_revoke_resp_t;
int fzn_rpc_host_revoke(fzn_rpc_t *c, const uint8_t host_pubkey[32], fzn_rpc_host_revoke_resp_t *out);
/* The vote withdrawn, `remove revocation KEY`: the host's grant is
 * honoured again, and one whose pairing was removed is paired again. */
int fzn_rpc_host_unrevoke(fzn_rpc_t *c, const uint8_t host_pubkey[32]);
/* UNLINKED, sec 1595, `remove sibling KEY`: the node sends the host nothing
 * more -- no round, push or copy -- and names it to nobody, until
 * `fzn_rpc_host_relink`. It is not a revocation: the host may still ask for
 * whatever its grants allow, and the user's other hosts send to it until
 * each is told. Refused for this host itself and for a host the node does
 * not know. */
int fzn_rpc_host_unlink(fzn_rpc_t *c, const uint8_t host_pubkey[32]);
int fzn_rpc_host_relink(fzn_rpc_t *c, const uint8_t host_pubkey[32]);
/* UNLINKED ON EVERY HOST OF THE USER'S, fuzznet sec 1606: as
 * `fzn_rpc_host_unlink` here, and `host/unlinked` set on the host's cell,
 * which the estate carries as it carries the host's name, so each of the
 * user's hosts sends it nothing more. The unlink a person is offered; the
 * one here only is the underlying command and a way to test. Linked again
 * the same way, everywhere. Not a revocation either. */
int fzn_rpc_host_unlink_estate(fzn_rpc_t *c, const uint8_t host_pubkey[32]);
int fzn_rpc_host_relink_estate(fzn_rpc_t *c, const uint8_t host_pubkey[32]);
/* A HOST THAT IS ITS MACHINE'S OWN (fuzznet sec 1900): a server's, say, a member of the
 * estate and no device of its person's, so nothing is let to it for being theirs. Said for
 * the whole estate; `*own` 0 where nobody has said. */
int fzn_rpc_host_machine_own(fzn_rpc_t *c, const uint8_t host_pubkey[32], int *own);
int fzn_rpc_host_machine_own_set(fzn_rpc_t *c, const uint8_t host_pubkey[32], int own);

/* ---- step 7 (sec 281): identity, hosts, prekeys ---- */

/* A device joined by one code read off a host's screen (fuzznet sec 896).
 * `invite` writes this node's code, FZI1: text a QR holds, good for ten
 * minutes. `join` hands one to this node and waits about ten seconds for it to
 * serve under the host's identity, a client's thread being held meanwhile:
 * *joined 1 then, and 0 while the node is still asking, which it goes on doing
 * for five minutes. */
int fzn_rpc_device_invite(fzn_rpc_t *c, char *code, size_t cap);
/* ANOTHER PROGRAM OF THE SAME PERSON'S ON THE SAME MACHINE, with a store of
 * its own -- on Android each app is one (fuzznet sec 1758). `here_invite`
 * writes a code that joins from this machine alone, at once and with this
 * host's own standing, so the caller asks the person first; the other program
 * takes it as any code (`fzn_rpc_device_join`). `program` names it, as an
 * Android application id, so that one installed again takes the place of the
 * one removed; NULL for one that will never be.
 *
 * The two are one machine: `machines` names which host is on which, sixteen
 * hex digits, a host naming none left out; and `machine_revoke` votes out a
 * host with every other on its machine, and its standing as a root, which is
 * what a phone lost with several programs on it needs. *voted is how many
 * were, *refused how many the node would not. */
int fzn_rpc_here_invite(fzn_rpc_t *c, const char *program, char *code, size_t cap);
typedef struct fzn_rpc_machine {
	char machine[17];
	uint8_t host[32];
} fzn_rpc_machine_t;
/* `*count` every host the node named: FZN_RPC_ERR_BUFFER_TOO_SMALL, the first
 * `cap` written, when that is more than `cap` (sec 1825; it stopped silently). */
int fzn_rpc_machines(fzn_rpc_t *c, fzn_rpc_machine_t *rows, size_t cap, size_t *count);
int fzn_rpc_machine_revoke(fzn_rpc_t *c, const uint8_t host[32], size_t *voted, size_t *refused);
/* AND THOSE VOTED OUT AND IN CHARGE STILL, sec 2026: `*waiting` hosts the estate's k wants
 * more of those in charge to take out too, `*wants` how many more the nearest of them wants;
 * `*voted` those out. `fzn_rpc_machine_revoke` fails where any wait, in words saying so: it
 * answered such a device as taken out. A node from before says none wait. */
int fzn_rpc_machine_revoke_waiting(fzn_rpc_t *c, const uint8_t host[32], size_t *voted, size_t *refused, size_t *waiting,
                                   size_t *wants);
/* JOIN BY REQUEST (fuzznet sec 1288). On a host, `offer` opens a window of
 * `seconds` (1 to 900) in which a device on the same network that looks
 * finds this host, and `offer_end` closes it; a device that joins so waits
 * for this user, as with invite/confirm. On a device, `look` asks the
 * network, and `found` lists what answered, a second or so later: each
 * host's name, its key's first 8 bytes in 16 hex digits -- to compare
 * with what the host shows -- and the code to hand to `join`. */
#define FZN_RPC_OFFER_NAME_MAX 64
#define FZN_RPC_OFFER_CODE_MAX 300
typedef struct fzn_rpc_offer {
	char name[FZN_RPC_OFFER_NAME_MAX + 1];
	char fingerprint[17];
	char code[FZN_RPC_OFFER_CODE_MAX + 1];
} fzn_rpc_offer_t;
int fzn_rpc_device_offer(fzn_rpc_t *c, unsigned seconds);
int fzn_rpc_device_offer_end(fzn_rpc_t *c);
int fzn_rpc_device_look(fzn_rpc_t *c);
/* FOUND, WAITING, AND A LOGIN'S AUTHORITIES BELOW: `*count` every one the node
 * named, FZN_RPC_ERR_BUFFER_TOO_SMALL with the first `cap` written when that is
 * more (sec 1825; each stopped at the room and said nothing). */
int fzn_rpc_device_found(fzn_rpc_t *c, fzn_rpc_offer_t *out, size_t cap, size_t *count);
/* Whether this host's user is asked before a device joins by a code, the host
 * setting invite/confirm (fuzznet sec 896): off lets in whoever holds the code.
 * With it on a device waits, named by the event `invite`: `waiting` lists them,
 * and `answer` lets one in or turns it away. */
int fzn_rpc_device_confirm_get(fzn_rpc_t *c, int *on);
int fzn_rpc_device_confirm_set(fzn_rpc_t *c, int on);
int fzn_rpc_device_waiting(fzn_rpc_t *c, uint8_t (*keys)[32], size_t cap, size_t *count);
int fzn_rpc_device_answer(fzn_rpc_t *c, const uint8_t key[32], int let_in);
/* THE INVITES NOBODY HAS USED (fuzznet sec 1897), each by a name that says nothing of its
 * code: `invites` calls `each` for every one, and `invite_end` ends one by that name or by
 * the code itself. `invite_for` makes one kept on disk, good for a month and for the
 * machine calling itself `machine`: asked from another, it waits as above. */
typedef enum fzn_rpc_invite_state {
	FZN_RPC_INVITE_OPEN = 1, /* nobody has asked with it */
	FZN_RPC_INVITE_WAITS,    /* `device` has, and waits for `fzn_rpc_device_answer` */
	FZN_RPC_INVITE_GRANTED   /* `device` is let in, and has not come yet */
} fzn_rpc_invite_state_t;
typedef struct fzn_rpc_invite {
	char id[17];
	uint64_t expires_at_s;
	fzn_rpc_invite_state_t state;
	int kept;
	char machine[65];       /* "" for any */
	uint8_t device[32];     /* zeros while nobody has asked */
} fzn_rpc_invite_t;
int fzn_rpc_invites(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_invite_t *one), void *ctx);
int fzn_rpc_invite_end(fzn_rpc_t *c, const char *id_or_code);
int fzn_rpc_invite_for(fzn_rpc_t *c, const char *machine, char *code, size_t cap);
int fzn_rpc_device_join(fzn_rpc_t *c, const char *code, size_t code_len, int *joined);
/* THE SAME IN TWO STEPS, neither waiting (sec 1122), for a caller with a
 * window to keep answering: `begin` hands the code to the node and keeps who
 * this host serves as now in `*before`; `joined` asks again and sets *joined
 * 1 once that has changed -- the node starts again in place under the
 * host's identity, so the change is the answer. Asked every second or so,
 * for the five minutes the node goes on asking; the event `join failed`
 * says it gave up. */
int fzn_rpc_device_join_begin(fzn_rpc_t *c, const char *code, size_t code_len,
                              uint8_t before[32]);
/* THE SAME, and *over 1 where another code was being asked by and this one takes its place
 * (fuzznet sec 2189): one is asked by at a time. 0 of a node from before, which did it in
 * silence. */
int fzn_rpc_device_join_begin_over(fzn_rpc_t *c, const char *code, size_t code_len,
                                   uint8_t before[32], int *over);
int fzn_rpc_device_joined(fzn_rpc_t *c, const uint8_t before[32], int *joined);
/* HOW THE JOIN STANDS (fuzznet sec 2035): the node still asking, its host's refusal with
 * the host's words in `why` -- this device paired there already, which a reset answers --
 * or the asking lapsed with no answer. A window asks it beside `joined`, so a refusal is
 * said at once rather than after the node's five minutes. A node from before that speaks
 * only text says asking or idle; one that speaks binary refuses the ask, and the caller
 * goes on waiting as before. */
enum { FZN_RPC_JOIN_IDLE = 0, FZN_RPC_JOIN_ASKING = 1, FZN_RPC_JOIN_REFUSED = 2, FZN_RPC_JOIN_UNANSWERED = 3,
       FZN_RPC_JOIN_REPLACED = 4 };
#define FZN_RPC_JOIN_WHY_MAX 200
int fzn_rpc_device_join_state(fzn_rpc_t *c, int *state, char why[FZN_RPC_JOIN_WHY_MAX + 1]);
/* AND OF THE JOIN BY `code`, which is what whoever gave it asks (fuzznet sec 2189): REPLACED
 * once another was given to this node since, whose asking, and whose end, were read here as
 * this one's. A node from before says how the last one stands. */
int fzn_rpc_device_join_how(fzn_rpc_t *c, const char *code, size_t code_len, int *state,
                            char why[FZN_RPC_JOIN_WHY_MAX + 1]);
/* WHETHER THE NODE IS STILL ASKING the code's host (`get join`, sec 2042): *asking 1 while it
 * is, 0 once it has stopped -- the host joined, refused, or FZN_INVITE_ASK_FOR_S passed. A node
 * that cannot say (one from before, or starting again) is an error, and *asking stays 1. Read
 * by fzn_rpc_device_join_state. */
int fzn_rpc_device_join_asking(fzn_rpc_t *c, int *asking);
/* WHO THIS HOST SERVES AS (fuzznet sec 2004): its own key in `host` and
 * its user's in `user`, the one the estate serves under -- the same where the
 * host is its own root, another once it has joined. What a program shows or
 * keeps once a join is seen, so it need not read `get identity` itself.
 * Asked in binary first, this host's row (sec 1266); by `get identity` for a
 * node of before or one that keeps no estate. */
int fzn_rpc_identity(fzn_rpc_t *c, uint8_t host[32], uint8_t user[32]);

/* What was decided apart (fuzznet sec 895): each side of a subject whose hosts
 * disagree, one row a side, a subject's rows together. What stands is the
 * setting's; a fork only says. `settle` makes the change again, which is what
 * closes one: a contact's name by that contact, anything else by its setting. */
#define FZN_RPC_FORK_SUBJECT_MAX 64
#define FZN_RPC_FORK_VALUE_MAX 256
typedef struct fzn_rpc_fork_side {
	char subject[FZN_RPC_FORK_SUBJECT_MAX + 1];
	char value[FZN_RPC_FORK_VALUE_MAX + 1];
	uint8_t host[32];
	uint64_t at;
} fzn_rpc_fork_side_t;
int fzn_rpc_fork_list(fzn_rpc_t *c, fzn_rpc_fork_side_t *sides, size_t cap, size_t *count);
int fzn_rpc_fork_settle(fzn_rpc_t *c, const char *subject, const char *value);

/* WHO MAY LOG IN (fuzznet sec 1737): the logins this estate keeps for an
 * audience -- a consumer's word, `network` -- each a principal `SOURCE:NAME`
 * and the attributes its consumer gives meaning to. A login makes nobody a
 * host or a member. `set` adds or changes one, `remove` withdraws it;
 * `password` sets a principal's password (only a verifier is kept), NULL
 * removing it. `grant` gives KEY the capability to log in to the audience
 * (`may_answer` 0) or to answer for it (1), a root's. `ask` tries a
 * password as a login would be tried: *admit and, when refused, *why; or
 * -1, *why saying when to ask again, where whoever decides is too busy to. */
#define FZN_RPC_LOGIN_PRINCIPAL_MAX 113
#define FZN_RPC_LOGIN_ATTRIBUTES_MAX 160
#define FZN_RPC_LOGIN_WHY_MAX 96
typedef struct fzn_rpc_login {
	char principal[FZN_RPC_LOGIN_PRINCIPAL_MAX + 1];
	char attributes[FZN_RPC_LOGIN_ATTRIBUTES_MAX + 1];
} fzn_rpc_login_t;
int fzn_rpc_login_list(fzn_rpc_t *c, const char *audience, fzn_rpc_login_t *rows, size_t cap,
                       size_t *count);
int fzn_rpc_login_set(fzn_rpc_t *c, const char *audience, const char *principal,
                      const char *attributes);
int fzn_rpc_login_remove(fzn_rpc_t *c, const char *audience, const char *principal);
int fzn_rpc_login_password(fzn_rpc_t *c, const char *principal, const char *password);
/* WHOSE EACH CERTIFICATE IS (sec 1737 stage 4), by principal: its SHA-256
 * and the device it is on, as whoever made it said. `remove` takes one
 * away, and that device alone is refused from then on. */
#define FZN_RPC_LOGIN_LABEL_MAX 48
typedef struct fzn_rpc_login_certificate {
	char principal[FZN_RPC_LOGIN_PRINCIPAL_MAX + 1];
	uint8_t sha256[32];
	char label[FZN_RPC_LOGIN_LABEL_MAX + 1];
} fzn_rpc_login_certificate_t;
int fzn_rpc_login_certificates(fzn_rpc_t *c, fzn_rpc_login_certificate_t *rows, size_t cap,
                               size_t *count);
int fzn_rpc_login_certificate_set(fzn_rpc_t *c, const char *principal, const uint8_t sha256[32],
                                  const char *label);
int fzn_rpc_login_certificate_remove(fzn_rpc_t *c, const uint8_t sha256[32]);
/* WHETHER AN AUDIENCE ALSO TAKES `form`, another way of proving a password
 * (fuzznet sec 1753): `mschap`, for older phones and VPNs. Taken, the
 * password of each who may log in is kept so that a thief could log in by
 * it, sealed to the hosts that decide, from the next time it is set. */
int fzn_rpc_login_form(fzn_rpc_t *c, const char *audience, const char *form, int *taken);
int fzn_rpc_login_form_set(fzn_rpc_t *c, const char *audience, const char *form, int take);
/* WHO CHECKS AN AUDIENCE'S PASSWORDS (fuzznet sec 1754): its authorities, and
 * whether each is there to. With one alone, nobody gets in by a password
 * while it is off; `fzn_rpc_login_grant`'s `may_answer` makes another. */
#define FZN_RPC_LOGIN_HERE 1	/* this host */
#define FZN_RPC_LOGIN_ANSWERS 2
#define FZN_RPC_LOGIN_AWAY 3	/* it answered none of the last asks */
#define FZN_RPC_LOGIN_UNMET 4	/* never reached from this host */
#define FZN_RPC_LOGIN_WAITING 5	/* not given every password yet */
typedef struct fzn_rpc_login_authority {
	uint8_t host[32];
	int how;
} fzn_rpc_login_authority_t;
int fzn_rpc_login_authorities(fzn_rpc_t *c, const char *audience, fzn_rpc_login_authority_t *rows, size_t cap,
                              size_t *count);
int fzn_rpc_login_grant(fzn_rpc_t *c, const char *audience, const uint8_t key[32], int may_answer);
int fzn_rpc_login_ask(fzn_rpc_t *c, const char *audience, const char *principal,
                      const char *password, int *admit, char *why, size_t why_cap);
/* What a person is shown for a subject: a contact's name as "the name of X",
 * a contact being known here by key and the subject holding half of one. */
void fzn_rpc_fork_subject_label(fzn_rpc_t *c, const char *subject, char *out, size_t cap);

int fzn_rpc_identity_generate(fzn_rpc_t *c, fzn_rpc_identity_generate_resp_t *out);
int fzn_rpc_identity_reset(fzn_rpc_t *c, const uint8_t user_pubkey[32],
                        fzn_rpc_identity_reset_resp_t *out);
int fzn_rpc_identity_backup(fzn_rpc_t *c, const char *dir, size_t dir_len,
                         fzn_rpc_identity_backup_resp_t *out);
/*
 * THIS HOST IN ONE FILE (sec 1761's `put backup-file`, `put restore` and `get
 * backup`), sealed by `pass`. `path` is absolute and the node's to open; made
 * anew, so nothing of that name may be there. A restore is for a device nobody
 * has used: the node starts again as the host the file is of, so the next call
 * finds it gone for a moment. `*when` is 0 for a host never backed up.
 */
int fzn_rpc_backup_make(fzn_rpc_t *c, const char *path, size_t path_len, const char *pass, size_t pass_len,
                        size_t *files, uint64_t *bytes);
int fzn_rpc_backup_restore(fzn_rpc_t *c, const char *path, size_t path_len, const char *pass, size_t pass_len);
/* THE SAME, with `*made` the second the backup was made, 0 where the node does not say (sec
 * 2192): this device is as it was then, and what came after is only on others. */
int fzn_rpc_backup_restore_made(fzn_rpc_t *c, const char *path, size_t path_len, const char *pass, size_t pass_len,
                                uint64_t *made);
/* THE LAST BACKUP MADE WAS NOT KEPT (fuzznet sec 1979's `remove backup`): a
 * client that makes one and moves it where the person said, and cannot, takes
 * its file away and says so here -- or stops the one under way, or the restore, whose own
 * call then answers that it was stopped (sec 2192) -- so `fzn_rpc_backup_when` says what it said
 * before -- or never, where the node no longer knows. */
int fzn_rpc_backup_not_kept(fzn_rpc_t *c);
int fzn_rpc_backup_when(fzn_rpc_t *c, uint64_t *when);
/* A SPARE PUT AWAY, sec 1870: a key in charge of the estate that no device keeps. `make`
 * answers it once as the text somebody writes down, `text` at least FZN_RPC_SPARE_TEXT + 1
 * bytes; wipe it when it has been shown. `use` takes one typed in, however it was spaced,
 * and what is taken out here in the next `*seconds` is signed by it too, which settles two
 * devices that each put the other out; `away` ends that sooner. `list` those in charge now,
 * the first `cap` written and `*count` how many there are. */
#define FZN_RPC_SPARE_TEXT 63
typedef struct fzn_rpc_spare {
	char key[65];
	uint64_t made_s; /* since 1970 */
} fzn_rpc_spare_t;
int fzn_rpc_spare_make(fzn_rpc_t *c, char *text, size_t cap, char key[65]);
int fzn_rpc_spare_list(fzn_rpc_t *c, fzn_rpc_spare_t *rows, size_t cap, size_t *count);
int fzn_rpc_spare_use(fzn_rpc_t *c, const char *text, size_t text_len, uint64_t *seconds);
int fzn_rpc_spare_away(fzn_rpc_t *c);
/* WHETHER A SPARE IS IN HAND HERE: 1 with `*seconds` it still counts, 0 none (both FZN_RPC_OK in
 * `*rc`), -1 not answered (`*rc` why). */
int fzn_rpc_spare_held(fzn_rpc_t *c, uint64_t *seconds, int *rc);

/* A PERSON'S BUTTON (fuzznet sec 1931): `halt` silences who is in charge everywhere it reaches,
 * until two devices -- or one and the spare -- take the lost one out; `unhalt` takes back a halt
 * this device pressed. `halted` says whether one stands, `*halted` 1 with the key that pressed it
 * in `by` (65 bytes), 0 for none. */
int fzn_rpc_halt(fzn_rpc_t *c);
int fzn_rpc_unhalt(fzn_rpc_t *c);
/* WHERE THE ESTATE'S k WANTS MORE (sec 2034): a halt is so once k of those in charge pressed it,
 * and its lift once those who pressed it took it back. `fzn_rpc_halt` and `fzn_rpc_unhalt` fail
 * then, in words saying so; this answers ok with `*wants` how many more, 0 where it is so.
 * `on` 1 presses it, 0 takes it back. */
int fzn_rpc_halt_wants(fzn_rpc_t *c, int on, size_t *wants);
int fzn_rpc_halted(fzn_rpc_t *c, int *halted, char by[65]);

/* THE SECRET (fuzznet sec 1938): three words a person keeps in their head, and an hour's work to
 * open. `secret_make` makes them, shown once into `words` (18 bytes), and begins the hour, at its
 * end a key in charge that no device keeps. `secret_open` works the words typed through, and at
 * its end they are in hand as a spare is. `secret_state` says how far, or what came of the last;
 * `secret_stop` stops it. `*steps` how many steps it takes. */
#define FZN_RPC_SECRET_WORDS 18
enum { FZN_RPC_SECRET_NONE, FZN_RPC_SECRET_MAKING, FZN_RPC_SECRET_OPENING, FZN_RPC_SECRET_MADE, FZN_RPC_SECRET_OPENED,
       FZN_RPC_SECRET_WRONG, FZN_RPC_SECRET_FAILED };
typedef struct fzn_rpc_secret {
	int state;
	unsigned long done, steps;
	char key[65]; /* made or opened; while it is worked on, the work's own (sec 2189), or "" from a node of before */
} fzn_rpc_secret_t;
int fzn_rpc_secret_make(fzn_rpc_t *c, char words[FZN_RPC_SECRET_WORDS], unsigned long *steps);
int fzn_rpc_secret_open(fzn_rpc_t *c, const char *words, size_t len, unsigned long *steps);
int fzn_rpc_secret_state(fzn_rpc_t *c, fzn_rpc_secret_t *out);
int fzn_rpc_secret_stop(fzn_rpc_t *c);

/* HOW MANY OF THOSE IN CHARGE A CHANGE TAKES (fuzznet sec 1937): `k` of `members`, and `offered`,
 * the lower k offered with a change that would leave one loss from being locked out; `fewer`
 * (NULL: not wanted) the one to offer beside taking one of them out, `offered` from a node of
 * before that does not say.
 * `trusted_k_set` asks for `k`, signed by this device: it holds once as many have signed as k
 * was, `*now` k as it stands after. */
int fzn_rpc_trusted_k(fzn_rpc_t *c, unsigned *k, size_t *members, unsigned *offered, unsigned *fewer);
/* A MACHINE'S OWN KEY PUT IN CHARGE AS A FALLBACK (fuzznet sec 1939), `host` its 64 hex: what it
 * alone signs counts a week later, and never where somebody else in charge answered it. */
int fzn_rpc_fallback_add(fzn_rpc_t *c, const char *host);
int fzn_rpc_trusted_k_set(fzn_rpc_t *c, unsigned k, unsigned *now);

/* AN APP THAT USES THIS HOST AND HOLDS NOTHING, a client (fuzznet sec 1928): `client_add`
 * lets the app whose prekey record `prekey` is, in hex, call what `list` names -- the text
 * of the file beside the program, `node/client.h`, put on one line here -- and answers its
 * card, `FZ...`, which the app takes with `--accept`. `client_list` says each let in, `key`
 * and its list as one line; `client_remove` lets one go. The host's own user's. */
#define FZN_RPC_CLIENT_LIST_MAX 256
typedef struct fzn_rpc_client {
	char key[65];
	char list[FZN_RPC_CLIENT_LIST_MAX + 1];
} fzn_rpc_client_t;
int fzn_rpc_client_add(fzn_rpc_t *c, const char *prekey, const char *list, size_t list_len, char *card, size_t cap);
int fzn_rpc_client_list(fzn_rpc_t *c, fzn_rpc_client_t *rows, size_t cap, size_t *count);
int fzn_rpc_client_remove(fzn_rpc_t *c, const char *key);
int fzn_rpc_host_create(fzn_rpc_t *c, const char *host_name, size_t host_name_len,
                     fzn_rpc_host_create_resp_t *out);
int fzn_rpc_host_join_request(fzn_rpc_t *c, const char *host_name, size_t host_name_len,
                           const char *address, size_t address_len,
                           fzn_rpc_host_join_request_resp_t *out);
int fzn_rpc_host_join_approve(fzn_rpc_t *c, const uint8_t *request_blob, size_t request_blob_len,
                           const char *own_address, size_t own_address_len,
                           fzn_rpc_host_join_approve_resp_t *out);
int fzn_rpc_host_join_install(fzn_rpc_t *c, const uint8_t *approval_blob, size_t approval_blob_len,
                           fzn_rpc_host_join_install_resp_t *out);
/* A NEW MACHINE LET IN, for a window (fuzznet sec 1992): `fzn_rpc_host_join_approve` with the
 * card answered as its text, `FZN4:...`, NUL-ended in `card`, and `*says_where` whether this host
 * has an address of its own for the card to say -- without opening the card, which would bring
 * its whole layout into every program linking the client. `own_address` HOST:PORT is set as
 * this host's first where given. */
int fzn_rpc_host_join_admit(fzn_rpc_t *c, const uint8_t *request, size_t request_len, const char *own_address,
                            size_t own_address_len, char *card, size_t cap, int *says_where);
/* THE INSTALL BEGUN AND NOT WAITED FOR (fuzznet sec 1992), for a window that goes on answering:
 * the approval -- a card's text, `FZN4:...` -- handed to the node, with where its approver is
 * reached (`host`, `port`) where the card's own place is not the one to use, `host_len` 0 for
 * the card's. `*before` keeps whom this host serves as now; `fzn_rpc_device_joined` asked every
 * second or so says when that has changed, the node having started again in place. */
int fzn_rpc_host_join_install_begin(fzn_rpc_t *c, const uint8_t *approval, size_t approval_len,
                                    const char *host, size_t host_len, unsigned port, uint8_t before[32]);
int fzn_rpc_prekey_show(fzn_rpc_t *c, fzn_rpc_prekey_show_resp_t *out);

/* ---- step 8 (sec 281): the rest ---- */

int fzn_rpc_log_show(fzn_rpc_t *c, fzn_rpc_log_show_resp_t *out);
int fzn_rpc_leg_list(fzn_rpc_t *c, fzn_rpc_leg_list_resp_t *out);
int fzn_rpc_location_status(fzn_rpc_t *c, fzn_rpc_location_status_resp_t *out);
/* Every contact whose position this host holds, with the newest fix, from one
 * walk of the listing, sorted by name. Asked a contact at a time, each ask
 * walked the whole listing, stopping at 64 pages -- so a page of many sharers
 * cost sharers times the listing, and a sharer past those pages showed no
 * position at all (2026-11-10). `*out` is grown by the call and kept for the
 * next. */
typedef struct fzn_rpc_location_latest {
	char name[FZN_RPC_PEER_NAME_MAX + 1];
	fzn_rpc_location_show_entry_t fix;
} fzn_rpc_location_latest_t;
int fzn_rpc_location_latest(fzn_rpc_t *c, fzn_rpc_location_latest_t **out, size_t *room,
                             size_t *count);
/* AND THIS USER'S OWN HOSTS', sec 2190, in the same walk: the newest fix of each, by its key in
 * hex, this one's among them, grown and kept as `*out` is. A node asked in words gives the key's
 * first sixteen digits alone, so a host is found by whether its key begins with `host`. A host
 * that is no contact's any more is in it too: whose a key is, the estate's list says. */
typedef struct fzn_rpc_location_own {
	char host[65];
	fzn_rpc_location_show_entry_t fix;
} fzn_rpc_location_own_t;
int fzn_rpc_location_held(fzn_rpc_t *c, fzn_rpc_location_latest_t **out, size_t *room, size_t *count,
                          fzn_rpc_location_own_t **own, size_t *own_room, size_t *own_count);
/* The fix of `name` in what fzn_rpc_location_latest read, or NULL. */
const fzn_rpc_location_show_entry_t *fzn_rpc_location_latest_find(const fzn_rpc_location_latest_t *v,
                                                          size_t count, const char *name);
int fzn_rpc_location_show(fzn_rpc_t *c, const char *origin, size_t origin_len,
                           fzn_rpc_location_show_resp_t *out);
int fzn_rpc_location_fetch(fzn_rpc_t *c, const char *target, size_t target_len);
/* THIS USER'S OWN HOSTS asked for the positions they keep (sec 2190), now; what they answer is
 * read later, as a contact's is. */
int fzn_rpc_location_fetch_own(fzn_rpc_t *c);
/*
 * Hands this host a fix it measured itself -- the platform's location
 * service, or a pin dropped by hand. *recorded says whether it was kept (0:
 * less accurate than the host accepts). FZN_RPC_ERR_LOCATION_OFF while location
 * is switched off. On a fuzznetd node it is `add location`, which keeps
 * what it is given, so *recorded is 1 there.
 */
struct fzn_location_fix; /* location/location.h's fix */
int fzn_rpc_location_record(fzn_rpc_t *c, const struct fzn_location_fix *fix, int *recorded);
int fzn_rpc_config_schema(fzn_rpc_t *c, const char *prefix, size_t prefix_len,
                           fzn_rpc_config_schema_resp_t *out);
int fzn_rpc_config_status(fzn_rpc_t *c, const char *key, size_t key_len, const char *instance,
                           size_t instance_len, fzn_rpc_config_status_resp_t *out);
/*
 * Peers whose clocks disagree with this node's by more than a request lives
 * (fuzznet sec 717's `list clock`), for a notice a person will see where a
 * log line would go unread. One row a peer:
 * - `ahead` 0 when its frames arrive already expired (its clock behind
 *   this node's, or this one ahead), 1 when past this node's horizon;
 * - `seconds` by how much, as last measured;
 * - `at` when last seen, epoch seconds by the node's clock.
 * A row not seen for ten minutes is gone, which is when a notice goes.
 *
 * Rows are allocated to fit; release with fzn_rpc_clock_list_release, after a failure
 * too.
 */
typedef struct fzn_rpc_clock_row {
	uint8_t key[32];
	int ahead;
	uint64_t seconds;
	uint64_t at;
} fzn_rpc_clock_row_t;
typedef struct fzn_rpc_clock_list {
	fzn_rpc_clock_row_t *rows;
	size_t count;
} fzn_rpc_clock_list_t;
int fzn_rpc_clock_list(fzn_rpc_t *c, fzn_rpc_clock_list_t *out);
/*
 * WHAT A PERSON TYPED AND HAS NOT SENT (sec 1760's `set draft` and its kin),
 * by the client's own name for where, as `chat/ada`. Set to nothing it is
 * removed. `get` fills `text`, at most `cap` bytes, with `*text_len` 0 where
 * none is kept; longer than `cap` is refused, as half of what was typed is
 * worse than none.
 */
#define FZN_RPC_DRAFT_PLACE_MAX 128u
int fzn_rpc_draft_set(fzn_rpc_t *c, const char *place, size_t place_len, const char *text, size_t text_len);
int fzn_rpc_draft_get(fzn_rpc_t *c, const char *place, size_t place_len, char *text, size_t cap,
                      size_t *text_len);
/* WHERE SOMETHING WAITS TO BE SENT: each place and when it was last changed,
 * into `rows`, `cap` of them; `*count` how many there are. */
typedef struct fzn_rpc_draft_row {
	char place[FZN_RPC_DRAFT_PLACE_MAX + 1u];
	size_t place_len;
	uint64_t at;
} fzn_rpc_draft_row_t;
int fzn_rpc_draft_list(fzn_rpc_t *c, fzn_rpc_draft_row_t *rows, size_t cap, size_t *count);
/*
 * A CONVERSATION MUTED on this host alone (sec 1766's `message/mute/`): its lines come
 * as ever, and a program that notifies asks this first. `key` is the contact's
 * root key or the group's id, of which the first 24 bytes name it, as
 * `fzn_rpc_muted_list` has them: every one muted, by this host's own mute or by
 * `fzn_rpc_mute_all`'s, `*count` how many there are. `on` 0 of one muted on every
 * host has it heard on this one.
 */
int fzn_rpc_mute(fzn_rpc_t *c, const uint8_t key[32], int on);
int fzn_rpc_muted_list(fzn_rpc_t *c, uint8_t (*keys)[24], size_t cap, size_t *count);
/*
 * MUTED FOR A TIME, sec 2153: `for_s` seconds from now, 1 to
 * FZN_RPC_MUTE_FOR_MAX, after which it is muted no longer, with nobody asked;
 * 0 is for good, as `fzn_rpc_mute`. The node reckons the end by its own clock,
 * and says what is left rather than when, so a client whose clock is another
 * shows the end by its own: now and `left_s`. `fzn_rpc_mutes_list` has each one
 * muted, `left_s` 0 for good; one that has ended is in neither list. A node of
 * before it refuses the time.
 */
#define FZN_RPC_MUTE_FOR_MAX 31622400u
typedef struct fzn_rpc_mute_row {
	uint8_t key[24];
	uint32_t left_s;
} fzn_rpc_mute_row_t;
int fzn_rpc_mute_for(fzn_rpc_t *c, const uint8_t key[32], uint32_t for_s);
int fzn_rpc_mutes_list(fzn_rpc_t *c, fzn_rpc_mute_row_t *rows, size_t cap, size_t *count);
/*
 * MUTED ON EVERY HOST OF THIS USER'S, sec 2180, `for_s` as above, 0 for good; `on` 0
 * lifts it on all of them, and this host's own mute with it. A node of before it
 * has only its own to mute, which is then done, and `*here` 1 says so; `here` may be
 * NULL. `fzn_rpc_muted_here_list` has those of the muted that are muted on this
 * host alone; an error of a node of before it, where every one is.
 */
int fzn_rpc_mute_all(fzn_rpc_t *c, const uint8_t key[32], int on, uint32_t for_s, int *here);
int fzn_rpc_muted_here_list(fzn_rpc_t *c, uint8_t (*keys)[24], size_t cap, size_t *count);
/*
 * DO NOT DISTURB, sec 2288: every conversation kept quiet, and the calls of each, on every
 * device of this user's (`here` 1, this one alone), `for_s` as above; and the hours each day it is
 * so by itself. `key` NULL is everything; a conversation's own key has hours of its own. What a
 * mark FZN_RPC_MARK_THROUGH stands on is heard all the same. `fzn_rpc_muted_list` names what is
 * quiet now beside what is muted, so a program that asks it before it notifies needs
 * nothing of this; one that rings asks `fzn_rpc_quiet` of the caller, or the group called in.
 *
 * `on` 0 lifts it, and during its hours has them not hold until they next begin.
 */
enum { FZN_RPC_QUIET_HEARD = 0, FZN_RPC_QUIET_HAND = 1, FZN_RPC_QUIET_HOURS = 2, FZN_RPC_QUIET_OWN = 3 /* hours of its own */ };
typedef struct fzn_rpc_quiet {
	int why;             /* FZN_RPC_QUIET_*, HEARD where it is not quiet now */
	uint32_t left_s;     /* till it ends, 0 for no end */
	uint32_t next_s;     /* HEARD: till hours that hold for it begin, 0 for none */
	unsigned from, to;   /* KEY's own hours, minutes after midnight on the device's clock */
	unsigned days;       /* the days they begin on, Monday the lowest bit; 0 for none */
	int here;            /* by hand on this device alone */
	int through;         /* KEY is let through */
} fzn_rpc_quiet_t;
int fzn_rpc_quiet(fzn_rpc_t *c, const uint8_t key[32], fzn_rpc_quiet_t *out);
int fzn_rpc_quiet_set(fzn_rpc_t *c, int on, uint32_t for_s, int here);
/* `days` 0 takes them away; of two times the same they are a whole day. */
int fzn_rpc_quiet_hours(fzn_rpc_t *c, const uint8_t key[32], unsigned from, unsigned to, unsigned days);
/*
 * A CONVERSATION KEPT AT THE TOP OF THE LIST, OR MARKED UNREAD BY HAND, sec
 * 2145, on every host of this user's (sec 2180; a node of before it, on that one
 * alone): `key` and `keys` as for a mute. It changes nothing of what was read: a program shows the mark, and lets it go as the conversation
 * is opened. A mark that is not there is let go without an error.
 */
enum { FZN_RPC_MARK_PINNED = 0, FZN_RPC_MARK_UNREAD = 1, FZN_RPC_MARK_THROUGH = 2 /* below */ };
int fzn_rpc_mark(fzn_rpc_t *c, int what, const uint8_t key[32], int on);
int fzn_rpc_marked_list(fzn_rpc_t *c, int what, uint8_t (*keys)[24], size_t cap, size_t *count);
/*
 * A CONVERSATION PUT AWAY, sec 2168, out of the list with its lines kept, on
 * EVERY device of this user's: `key` a contact's root key or a group's id. It is
 * back by itself once somebody else says something in it, unless it is muted on
 * the device asked, and by `on` 0; put away it is not kept at the top either, and
 * keeping it at the top brings it back. `fzn_rpc_away_list` has those away now,
 * each key's first 24 bytes, as the mutes: a program shows them under a row of
 * their own and leaves them out of what it counts as unread. An error of a node
 * of before it, which has none.
 */
int fzn_rpc_away(fzn_rpc_t *c, const uint8_t key[32], int on);
int fzn_rpc_away_list(fzn_rpc_t *c, uint8_t (*keys)[24], size_t cap, size_t *count);
/*
 * TYPING, sec 1785: `fzn_rpc_typing` tells the contact whose root key is `key`
 * that this user is typing to them, `typing` 1, or stopped short of sending, 0.
 * Said again every FZN_RPC_TYPING_AGAIN_S while the typing goes on; nothing is
 * sent when this user's `message/typing` choice says not to (`*sent` 0), and a
 * word that finds no session yet is lost, the next finding one. `sent` may be
 * NULL. `fzn_rpc_typing_list` names each contact typing to this user now, their
 * root keys into `keys`, `cap` of them; `*count` how many there are. A client
 * reads it again on `event typing`.
 */
#define FZN_RPC_TYPING_AGAIN_S 10u
int fzn_rpc_typing(fzn_rpc_t *c, const uint8_t key[32], int typing, int *sent);
int fzn_rpc_typing_list(fzn_rpc_t *c, uint8_t (*keys)[32], size_t cap, size_t *count);
/*
 * A GROUP'S TYPING, sec 1796: `fzn_rpc_typing_group` tells the members of the
 * group whose id is `group`, as `fzn_rpc_typing` tells a contact; `*sent` 0
 * when this user's choice says not to, or the group has more members than
 * FZN_RPC_TYPING_GROUP_MAX, which are neither told nor shown. The word rides
 * the group's line rounds, a few seconds a hop. `fzn_rpc_typing_group_list`
 * names each member typing in it now, this user's own devices left out.
 */
#define FZN_RPC_TYPING_GROUP_MAX 50u
int fzn_rpc_typing_group(fzn_rpc_t *c, const uint8_t group[32], int typing, int *sent);
int fzn_rpc_typing_group_list(fzn_rpc_t *c, const uint8_t group[32], uint8_t (*keys)[32], size_t cap,
                              size_t *count);
/* Each group somebody is typing in now, its id into `ids`: one ask for a
 * list of conversations, however many groups there are. */
int fzn_rpc_typing_groups_list(fzn_rpc_t *c, uint8_t (*ids)[32], size_t cap, size_t *count);
/*
 * Hosts whose fuzznet is too old or too new to talk to this node's (sec
 * 1759's `list version`): `*speaks` the generation of frames this node
 * speaks, and a row a host with its own, 0 for one from before they were
 * told. Nothing gets through either way until the older is updated. A row
 * goes when the host answers, or ten minutes after it was last heard.
 * Into `rows`, `cap` of them; `*count` is how many there are, which may be
 * more. A node from before sec 1759 refuses it, as it would any list it does
 * not know.
 */
typedef struct fzn_rpc_version_row {
	uint8_t key[32];
	unsigned speaks;
	uint64_t at;
} fzn_rpc_version_row_t;
int fzn_rpc_version_list(fzn_rpc_t *c, unsigned *speaks, fzn_rpc_version_row_t *rows, size_t cap,
                         size_t *count);
/*
 * Hosts that this node talks with, and that some things do not get through to
 * (sec 2167's `list version part`): `*level` this node's own FZN_WIRE_LEVEL
 * (`wire/level.h`), and a row a host at another, 0 for one from before hosts said
 * it. `fzn_wire_level_between` says what is broken between two levels. `whose` is
 * the root of the contact whose host it is, all zero for a device of this user's
 * own. Rows and `*count` as above; a node from before sec 2167 refuses it.
 */
typedef struct fzn_rpc_level_row {
	uint8_t key[32];
	uint8_t whose[32];
	unsigned level;
	uint64_t at;
} fzn_rpc_level_row_t;
int fzn_rpc_level_list(fzn_rpc_t *c, unsigned *level, fzn_rpc_level_row_t *rows, size_t cap, size_t *count);
void fzn_rpc_clock_list_release(fzn_rpc_clock_list_t *l);

/*
 * Whether this node's own clock is right, against the median of the user's
 * other devices' clocks (fuzznet sec 719's `get clock`). It is what says
 * WHICH device is off: a peer listed above disagrees with this one, but only
 * the estate's vote says whose clock to set.
 * - `offset_ms`: the estate's time less this node's; positive when this
 *   node's clock is behind.
 * - `devices`: how many other devices of the user's were measured within
 *   the last ten minutes. Contacts never vote.
 * - `state`: WRONG past a minute from the median, measured against at
 *   least two other devices; UNSURE with fewer, since one other device
 *   cannot say which of the two is off.
 */
typedef enum { FZN_RPC_CLOCK_RIGHT = 0, FZN_RPC_CLOCK_WRONG = 1, FZN_RPC_CLOCK_UNSURE = 2 } fzn_rpc_clock_state_t;
typedef struct fzn_rpc_clock_estate {
	int64_t offset_ms;
	uint32_t devices;
	fzn_rpc_clock_state_t state;
} fzn_rpc_clock_estate_t;
int fzn_rpc_clock_get(fzn_rpc_t *c, fzn_rpc_clock_estate_t *out);
/* Every collection this user keeps, oldest first, which has no limit since
 * 2026-10-23: read a page at a time, into entries
 * allocated to fit. Release with fzn_rpc_sticker_packs_release, after a
 * failure too. */
typedef struct fzn_rpc_sticker_packs {
	fzn_rpc_sticker_list_entry_t *entries;
	size_t count;
} fzn_rpc_sticker_packs_t;
int fzn_rpc_sticker_list(fzn_rpc_t *c, fzn_rpc_sticker_packs_t *out);
void fzn_rpc_sticker_packs_release(fzn_rpc_sticker_packs_t *p);
int fzn_rpc_sticker_forget(fzn_rpc_t *c, const uint8_t root[32]);

/*
 * THE ONE SEARCH, fuzznet secs 1287-1293: every store a node holds --
 * lines, notes, stickers, contacts -- by words, in one order. FETCH asks
 * the node's stores at once and the user's other hosts, or with WITH (a
 * contact's name, or NULL) what this user and that contact share, asking
 * that contact's hosts alone; `*asked` how many hosts. GET is the page so
 * far: hits in order, MORE where there are more, and ASKED, ANSWERED and
 * LATE -- whole only once ANSWERED is ASKED, so a client asks GET again
 * until it is, or the late count says it will not be. LIST is this host's
 * stores alone, at once. A hit's KEY is the item's id in its store (a line:
 * its conversation's key and the line's id; a note: its id; a sticker: its
 * pack's root and id; a contact: its key); SNIPPET its words, at most 120
 * bytes. The next page passes the page's last hit as AFTER.
 */
#define FZN_RPC_SEARCH_HITS_MAX 50
typedef struct fzn_rpc_search_hit {
	char store[16 + 1];
	uint8_t key[48];
	size_t key_len;
	uint32_t score;
	uint64_t time_ms;
	char snippet[120 + 1];
	size_t snippet_len;
} fzn_rpc_search_hit_t;
typedef struct fzn_rpc_search_page {
	fzn_rpc_search_hit_t hits[FZN_RPC_SEARCH_HITS_MAX];
	size_t count;
	int more;
	size_t asked, answered, late;
	/* NOT EVERYTHING WAS SEARCHED (fuzznet sec 1328): a store stopped short
	 * on its own budget -- the newest lines walked, older ones not -- so no
	 * page, however far paged, holds every hit. A view says so. */
	int partial;
} fzn_rpc_search_page_t;
int fzn_rpc_search_fetch(fzn_rpc_t *c, const char *with, const char *words, const fzn_rpc_search_hit_t *after,
                         size_t *asked);
int fzn_rpc_search_get(fzn_rpc_t *c, fzn_rpc_search_page_t *out);
int fzn_rpc_search_list(fzn_rpc_t *c, const char *with, const char *words, const fzn_rpc_search_hit_t *after,
                        fzn_rpc_search_page_t *out);
/* THE SAME, FILTERED (fuzznet sec 1324): `where` the filter as the verb
 * takes it -- `where DIM=VALUE` a hit must be at, `not DIM=VALUE` one it
 * must not, `DIM=A|B` for any of several; NULL or empty for none. Each
 * host asked runs it on what it holds. A line's facets are `conversation`,
 * `from` (a writer's root key in hex), `with` (`contact`, `group`) and
 * `holds` (`picture`, `video`, `voice`, `file`, `sticker`, `link`; sec 2144); of the
 * lines this user keeps `mark=kept` (sec 2185, their own asks alone); a
 * sticker's `pack` (sec 1319); a library file's its claims -- `kind`,
 * `genre`, `artist`, `year` -- as the library holds them (sec 1331). WORDS
 * empty or NULL with a filter is a LISTING (sec 1582): every library file
 * the filter keeps, each once, so music is browsed by genre or a kind
 * listed alone. `DIM=LO..HI` is a span, either end left open, over the
 * library's numbers -- `bpm`, `year`, `duration`, `size`, `width`, `height`,
 * `track`, `disc` -- in natural order (sec 1585): `bpm=120..130`. */
int fzn_rpc_search_fetch_where(fzn_rpc_t *c, const char *with, const char *words, const char *where,
                               const fzn_rpc_search_hit_t *after, size_t *asked);
int fzn_rpc_search_list_where(fzn_rpc_t *c, const char *with, const char *words, const char *where,
                              const fzn_rpc_search_hit_t *after, fzn_rpc_search_page_t *out);

/*
 * Stickers on a fuzznetd node (sec 284), fuzznet secs 679-682: a pack is a
 * file of the node's, read through its verbs rather than opened here, since
 * a node's packs are fuzznet's layout and not the zip core reads. PACK is a
 * saved pack's root as 64 hex, or the 144 hex of any held pack's file
 * reference (root, key, length).
 */
/* fuzznet's pack has no count cap since its sec 836, nor core's reader; a
 * LINE emoji set runs to a few hundred. A longer pack is said, not read
 * as unreadable. */
#define FZN_RPC_NODE_STICKER_ITEMS_MAX 1024
typedef struct fzn_rpc_node_sticker_item {
	uint64_t id;
	uint8_t type;  /* an fzn_sticker_type_t: fuzznet's numbers are the same */
	uint16_t flags;
	uint16_t text_limit; /* characters the sender's words may run to; 0 for no box */
	/* The box and its paint (fuzznet sec 864), in the main rendition's
	 * pixels, whose size is main_w by main_h: all 0 from a node before it. */
	uint16_t text_x, text_y, text_w, text_h;
	uint32_t text_fill, text_ink; /* 0xRRGGBBAA, 0 for none */
	uint16_t text_turn;           /* 0..359, clockwise */
	uint16_t main_w, main_h;
	char description[FZN_STICKER_DESC_MAX + 1u];
	size_t description_len;
} fzn_rpc_node_sticker_item_t;
typedef struct fzn_rpc_node_sticker_items_resp {
	fzn_rpc_node_sticker_item_t entries[FZN_RPC_NODE_STICKER_ITEMS_MAX];
	size_t count;
	int overflow; /* more rows than entries: said, not read as unreadable */
} fzn_rpc_node_sticker_items_resp_t;
/* The stickers a pack holds, `list sticker PACK`. */
int fzn_rpc_sticker_items(fzn_rpc_t *c, const char *pack, size_t pack_len,
                           fzn_rpc_node_sticker_items_resp_t *out);
/* THE STICKERS THAT FIT THE LINE BEING TYPED, `list sticker match TEXT`
 * (fuzznet sec 1272): of every pack kept and held on the node, the best
 * first, at most FZN_RPC_STICKER_MATCH_MAX -- each its pack's root, its
 * id, its score (higher fits better) and its description. `typed` is the
 * line as it stands; a line break or other control in it is sent as a
 * space. None fitting is OK with a count of 0. */
#define FZN_RPC_STICKER_MATCH_MAX 20
typedef struct {
	uint8_t root[32];
	uint64_t id;
	unsigned score;
	char description[FZN_STICKER_DESC_MAX + 1u];
	size_t description_len;
} fzn_rpc_sticker_match_entry_t;
typedef struct {
	fzn_rpc_sticker_match_entry_t entries[FZN_RPC_STICKER_MATCH_MAX];
	size_t count;
} fzn_rpc_sticker_match_resp_t;
int fzn_rpc_sticker_match(fzn_rpc_t *c, const char *typed, size_t typed_len, fzn_rpc_sticker_match_resp_t *out);
/* THE STICKERS THAT ANSWER A LINE, `list sticker answer` (fuzznet sec
 * 1321): as `fzn_rpc_sticker_match`, with `context` the words of the line
 * being replied to, which count half what is typed -- so a reply offers
 * stickers before a word is typed. Its first 256 bytes are sent. */
int fzn_rpc_sticker_answer(fzn_rpc_t *c, const char *context, size_t context_len, const char *typed,
                           size_t typed_len, fzn_rpc_sticker_match_resp_t *out);
/* THE STICKERS THIS USER SENT LATELY, `list sticker recent` (fuzznet sec
 * 1317): newest first, each once, at most FZN_RPC_STICKER_MATCH_MAX --
 * each its pack's root, its id and the description its line carried;
 * score 0. As sent, whether or not its pack is kept here: a picker shows
 * those it holds. The same on every host of the user, the lines being
 * carried to each. */
int fzn_rpc_sticker_recent(fzn_rpc_t *c, fzn_rpc_sticker_match_resp_t *out);

/* The text a message carries for one, `get sticker PACK ID`: an `fzn:`
 * reference, into `text` (NUL-ended) of `cap` bytes. */
int fzn_rpc_sticker_reference(fzn_rpc_t *c, const char *pack, size_t pack_len, uint64_t id,
                               char *text, size_t cap, size_t *text_len);
/* The same for a sticker that carries the sender's words (a message or name
 * sticker), `get sticker PACK ID text WORDS` (fuzznet sec 830): the words go
 * in the reference, and the node refuses them for a sticker with no text
 * box. */
int fzn_rpc_sticker_reference_words(fzn_rpc_t *c, const char *pack, size_t pack_len, uint64_t id,
                                     const char *words, size_t words_len, char *text, size_t cap,
                                     size_t *text_len);
/* A STICKER'S SOUND written to a NEW file at `path` (made absolute here),
 * `get sticker PACK ID sound PATH` (fuzznet sec 1301): `*bytes` its
 * length. Refused for a sticker that has none. */
int fzn_rpc_sticker_sound(fzn_rpc_t *c, const char *pack, size_t pack_len, uint64_t id, const char *path,
                          size_t path_len, uint64_t *bytes);
/* One rendition drawn to a NEW file at `path` (made absolute here), `get
 * sticker PACK ID ROLE PATH`: the role asked for or the nearest the
 * sticker has. The answer is its format (an fzn_sticker_format_t), width
 * and height. */
typedef struct fzn_rpc_node_sticker_drawn {
	uint8_t format;
	uint16_t width, height;
} fzn_rpc_node_sticker_drawn_t;
int fzn_rpc_sticker_draw(fzn_rpc_t *c, const char *pack, size_t pack_len, uint64_t id,
                          uint8_t role, const char *path, size_t path_len,
                          fzn_rpc_node_sticker_drawn_t *out);
/* A pack built from the spec at `spec_path` and the files beside it, and
 * saved, `put sticker SPEC`: its root, and `*host_only` 1 when this host
 * may not set the estate's settings and saved it for itself alone. */
int fzn_rpc_sticker_put(fzn_rpc_t *c, const char *spec_path, size_t spec_path_len,
                         uint8_t root[32], int *host_only);

/* A pack as a file: written to `path`, with its id, the hash of its art, in
 * *pack_id (NULL for none wanted); and a file written so, on this or any node,
 * held and kept in the user's collection. The node checks what it keeps. */
int fzn_rpc_sticker_file_write(fzn_rpc_t *c, const uint8_t root[32], const char *path,
                                size_t path_len, uint64_t *pack_id);
int fzn_rpc_sticker_file_keep(fzn_rpc_t *c, const char *path, size_t path_len, uint8_t root[32],
                               int *host_only);

/* A pack this host holds -- one a message named and the node fetched --
 * kept in the user's collection, `add sticker REF` (fuzznet sec 683): REF
 * its whole file reference as 144 hex, its name read from the pack. The
 * answer is put's. */
int fzn_rpc_sticker_keep(fzn_rpc_t *c, const char *ref, size_t ref_len, uint8_t root[32],
                          int *host_only);


/* A sticker reference in a message's text, `fzn:` or `fzp:` (fuzznet sec
 * 680: `fzn:` is written, both are read), into core's struct and the pack's
 * length -- 0 for `fzp:`, which names none. FZN_RPC_OK, or FZN_RPC_ERR_MALFORMED
 * for text that is no reference. */
int fzn_rpc_sticker_ref_read(const char *text, size_t text_len, fzn_sticker_ref_t *out,
                         uint64_t *length);
/* A file reference in a message's text is fuzznet's: fzn_attachment_parse
 * (messages/attachment.h), `fzn:file/` or `fzp:file/`. */
/*
 * A file this node holds sent as an attachment, to a contact or, with
 * `is_group`, a group: `add message WHO out ID attach ROOT NAME`. fuzznet
 * writes the reference from the key it keeps and the file's length, and
 * grants the file to the conversation as the line goes out, so the client
 * neither formats nor grants.
 */
int fzn_rpc_message_attach(fzn_rpc_t *c, const char *to, size_t to_len, int is_group,
                            const uint8_t root[32], const char *name, size_t name_len);
/* The same, IN REPLY TO the line `answers` (its 16-byte id, as a sticker
 * sent in reply names it): the node writes `fzn:reply/ID ` before the
 * reference, `add message WHO out ID attach ROOT NAME reply LINE`. sec
 * 1395, fuzzypickles' ask. */
int fzn_rpc_message_attach_reply(fzn_rpc_t *c, const char *to, size_t to_len, int is_group,
                                  const uint8_t root[32], const char *name, size_t name_len,
                                  const uint8_t answers[16]);
/* The same, WITH WORDS, sec 2290: what is said with the file, in the one line with it, at most
 * FZN_ATTACHMENT_WORDS_MAX bytes -- refused past that, nothing asked. Whom a group's words name
 * is marked in them first (`fzn_rpc_names_mark`), as in a line of words alone. `words_len` 0 for
 * none; `answers` NULL, or the line it replies to. A host of before refuses the words, sending
 * nothing. */
int fzn_rpc_message_attach_words(fzn_rpc_t *c, const char *to, size_t to_len, int is_group, const uint8_t root[32],
                                 const char *name, size_t name_len, const char *words, size_t words_len,
                                 const uint8_t *answers);
/* The PACK a node reads a referenced pack by: its whole file reference as
 * 144 hex, root then key then length big-endian. */
void fzn_rpc_sticker_pack_word(const fzn_sticker_ref_t *ref, uint64_t length, char out[145]);
/* A node's pack as core's manifest, from `list sticker PACK`: ids, types,
 * flags and descriptions, and no renditions, which the node draws. Its
 * entries are allocated to fit: release with fzn_rpc_sticker_manifest_release
 * (client/sticker_read.h), after a failure too. */
int fzn_rpc_sticker_manifest(fzn_rpc_t *c, const char *pack, size_t pack_len,
                              fzn_sticker_manifest_t *out);
/* One rendition's bytes, at most `max` of them, drawn by the node to a
 * temporary file that is read and removed: *art the caller frees, and
 * *format an fzn_sticker_format_t. */
int fzn_rpc_sticker_art(fzn_rpc_t *c, const char *pack, size_t pack_len, uint64_t id,
                         uint8_t role, size_t max, uint8_t **art, size_t *art_len,
                         uint8_t *format);
/* `*reaches_siblings` (NULL ok): whether the change reaches this user's other
 * hosts, which is what location-share answers. */
int fzn_rpc_location_share(fzn_rpc_t *c, const char *peer, size_t peer_len, int enable,
                            uint8_t precision, int *reaches_siblings);
/*
 * Every stored inbox line, newest first -- one contact's when `peer_len` is
 * not 0 -- gathered page by page (sec 171) into `out`, at most `cap`.
 * Bounded by the most the inbox stores, in case a daemon keeps saying "more"
 * without moving. On a failure part way, *count is what did arrive.
 */
/* A conversation's read position, held by the node and synced between this
 * user's devices, the newest written winning (fuzznet sec 528; the holder,
 * 2026-10-08: read state moves into fuzznet, and clients keep none).
 * fzn_rpc_message_read sets it at the line whose id is `id`, the inbox's
 * `commitment`; fzn_rpc_message_unread counts the lines in above it, every
 * line in when there is none, `*more` 1 when the count is a floor. A group
 * is `@` and its 64-hex id, which no rename moves (fuzznet secs 647, 1084). */
int fzn_rpc_message_read(fzn_rpc_t *c, const char *peer, size_t peer_len, const uint8_t id[16]);
/* A LINE LET GO FOR THIS USER ALONE (fuzznet sec 2158), on every host of theirs:
 * `id` as a listing gives it, `outgoing` which way it went. The other side keeps
 * theirs and is told nothing. */
int fzn_rpc_message_let_go(fzn_rpc_t *c, const char *peer, size_t peer_len, int outgoing, const uint8_t id[16]);
/* A LINE KEPT past every rule and every clear (fuzznet sec 2185), `on` 0 for no longer: for
 * this user alone, on every host of theirs, told to nobody else. `outgoing` and `id` as
 * let_go's. NOT_AUTHORIZED for a line that goes after a time, as was agreed. */
int fzn_rpc_message_keep(fzn_rpc_t *c, const char *peer, size_t peer_len, int outgoing, const uint8_t id[16], int on);
/* A VOICE MESSAGE THAT CAME IN HEARD (fuzznet sec 2360): for this user alone, on every host of
 * theirs, never told to who sent it, and never taken back. `id` as a listing gives it. */
int fzn_rpc_message_heard(fzn_rpc_t *c, const char *peer, size_t peer_len, const uint8_t id[16]);
/* WHICH OF `n` LINES of the conversation `key` were, `heard[i]` 1 for ids[i]: as many as a view
 * shows. Refused by a node that keeps no such thing, of which nothing is then to be said. */
int fzn_rpc_heard_in(fzn_rpc_t *c, const uint8_t key[32], const uint8_t (*ids)[16], size_t n, uint8_t *heard);
/* THE LINES KEPT, newest kept first, whatever conversation they are of. `name` what this
 * user calls it, empty where neither contact nor group is held any more; `id` as the
 * conversation lists it, `here` 0 once it no longer does, the words kept standing;
 * `readable` 0 while the key to them has not come. `sender` a group's member. `*out` the
 * caller's to free. */
typedef struct {
	uint8_t key[32];
	uint8_t id[16];
	int group, outgoing, here, readable;
	uint64_t kept_ms, stime_ms;
	char name[65];
	size_t name_len;
	char sender[65];
	size_t sender_len;
	char text[513];
	size_t text_len;
} fzn_rpc_kept_line_t;
/* WHICH LINES OF ONE CONVERSATION are kept, by the ids it lists them by, newest kept
 * first: for a view that marks them. `*out` the caller's to free. */
typedef struct {
	uint8_t id[16];
	int outgoing;
	uint64_t kept_ms;
} fzn_rpc_kept_id_t;
int fzn_rpc_kept_in(fzn_rpc_t *c, const uint8_t key[32], fzn_rpc_kept_id_t **out, size_t *count);
int fzn_rpc_kept_lines(fzn_rpc_t *c, fzn_rpc_kept_line_t **out, size_t *count);
/* WHAT IS SENT THROUGH `c` FROM HERE ON WAITS until `at_ms`, estate time (fuzznet sec 2186),
 * by any of the calls that send a line, a file or a sticker; 0 for at once, as it starts.
 * Whichever of this user's hosts is on by then sends it. Under an id that waits already, the
 * same call changes that one's words and time. A host of before refuses it. */
void fzn_rpc_send_later(fzn_rpc_t *c, uint64_t at_ms);
/* THOSE THAT WAIT AND THOSE NOT SENT, the first to go first, of `key`'s conversation or, for
 * NULL, all; of one conversation, those of it that went late as well, their words left out,
 * `went_ms` when. `*out` the caller's to free. */
typedef enum {
	FZN_RPC_LATER_WAITING = 1,
	FZN_RPC_LATER_CLOCK = 2,     /* its time is here by a clock that may be wrong, and is not gone by yet */
	FZN_RPC_LATER_GONE = 3,      /* not sent: no contact or group here by then */
	FZN_RPC_LATER_BARRED = 4,    /* not sent: this user may not write there any more */
	FZN_RPC_LATER_TAKEN_OUT = 5, /* not sent: the host it was written on was taken out */
	FZN_RPC_LATER_LATE = 6
} fzn_rpc_later_state_t;
typedef struct {
	uint8_t key[32];
	uint8_t id[16];
	int group, readable;
	fzn_rpc_later_state_t state;
	uint64_t due_ms, went_ms;
	char name[65];
	size_t name_len;
	char text[513];
	size_t text_len;
} fzn_rpc_later_line_t;
int fzn_rpc_later_lines(fzn_rpc_t *c, const uint8_t *key, fzn_rpc_later_line_t **out, size_t *count);
/* ONE OF THEM moved to `at_ms`, sent now, or not to be sent. */
typedef enum { FZN_RPC_LATER_MOVE = 1, FZN_RPC_LATER_NOW = 2, FZN_RPC_LATER_WITHDRAW = 3 } fzn_rpc_later_act_t;
int fzn_rpc_later_do(fzn_rpc_t *c, const uint8_t key[32], const uint8_t id[16], fzn_rpc_later_act_t what, uint64_t at_ms);
/* A CONVERSATION CLEARED UP TO NOW, likewise (fuzznet sec 2159): every line and call
 * there, for this user alone, on every host of theirs. */
/* HOW LONG A CONVERSATION'S LINES STAY (fuzznet sec 2160), seconds, 0 for good: on this
 * user's devices, and what the other side last said of theirs -- in a group, what an
 * admin of it did -- `*theirs_at` when, ms, 0 for never. */
int fzn_rpc_fade_get(fzn_rpc_t *c, const char *peer, size_t peer_len, uint32_t *mine, uint32_t *theirs,
                     uint64_t *theirs_at);
/* `seconds` FROM NOW ON on this user's devices, 0 to keep lines again, and the other side
 * told. FZN_MESSAGE_FADE_MIN_S at least. */
int fzn_rpc_fade_set(fzn_rpc_t *c, const char *peer, size_t peer_len, uint32_t seconds);
int fzn_rpc_conversation_clear(fzn_rpc_t *c, const char *peer, size_t peer_len);
/* THIS USER'S LINE `id` TAKEN BACK (fuzznet sec 1284): within an hour of
 * when it was sent, where this user has unsend on (`message/unsend`), its
 * text let go on this user's devices and on the contact's or the group's
 * where they have it on. NOT_AUTHORIZED when unsend is off or the hour has
 * passed. */
int fzn_rpc_message_unsend(fzn_rpc_t *c, const char *peer, size_t peer_len, const uint8_t id[16]);
/* A LINE SENT IN THIS USER'S NAME FROM A DEVICE THEY TOOK OUT, which they say was not theirs
 * (`set message WHO disown ID`, fuzznet sec 2062): the contact `peer`, or each member of the
 * group who is a contact, asked to mark it so at their next talk with the node. Only a line
 * the listing says is `taken-out` (FZN_RPC_LINE_TAKEN_OUT): NOT_AUTHORIZED for any other, and
 * where nobody can be asked. */
int fzn_rpc_message_disown(fzn_rpc_t *c, const char *peer, size_t peer_len, const uint8_t id[16]);
int fzn_rpc_message_unread(fzn_rpc_t *c, const char *peer, size_t peer_len, size_t *count,
                            int *more);
/* A CONVERSATION WRITTEN OUT AS TEXT (fuzznet sec 1991): PEER a contact, `@NAME`
 * or a key, written oldest line first -- who and when for each, a file by its
 * name and size, a sticker by its words, a reply or a reaction by the line it
 * names -- to PATH, absolute on the node's host, a new file it writes 0600
 * (STORAGE_IO when one is there already). How many lines and bytes. */
int fzn_rpc_message_export(fzn_rpc_t *c, const char *peer, size_t peer_len, const char *path, size_t path_len,
                           size_t *lines, uint64_t *bytes);
/* A CONVERSATION'S LINES, newest first, into `out` up to `cap`; a group's
 * lines are left out, read by their own call. PEER a contact's name, its
 * root key in 64 hex, or empty for everyone's. Asked in binary however
 * PEER is given (fuzznet secs 1159, 2007): a name the node makes its key,
 * as the verb does; by `list message` where the node cannot place the name
 * -- so its refusal is the verb's -- or reads no binary. */
int fzn_rpc_inbox_lines(fzn_rpc_t *c, const char *peer, size_t peer_len, fzn_rpc_inbox_entry_t *out,
                         size_t cap, size_t *count);
/* A PAGE OF THEM, sec 2007: from `from` lines past the newest, at most
 * `cap`, `*more` 1 when there are older still. */
int fzn_rpc_inbox_page(fzn_rpc_t *c, const char *peer, size_t peer_len, size_t from, fzn_rpc_inbox_entry_t *out,
                       size_t cap, size_t *count, int *more);
/* EVERY CONVERSATION'S COUNT IN ONE REPLY, `list message unread [FROM]`
 * (fuzznet sec 1084): `key` is a contact's root key, or a group's id; a
 * conversation with nothing unread is listed too, with count 0. Gathered
 * page by page into `out`, at most `cap`; `*total` is how many the node
 * has, so a caller sees when `cap` cut it short. */
typedef struct {
	uint8_t key[32];
	size_t count;
	int more; /* the count is a floor */
} fzn_rpc_unread_entry_t;
/*
 * WHOM A GROUP'S LINE NAMES, sec 2156 (messages/names.h). THE LINES UNREAD
 * THAT NAME THIS USER, in every group: `key` the group's id and `id` the
 * line's as `fzn_rpc_group_lines` lists it, newest first within a group;
 * `tell` 1 where this user is to be told of it though the group is muted, so a
 * program that notifies tells a line where its conversation is not muted OR
 * it is here with `tell`. `*count` how many there are, at most `cap` read.
 */
typedef struct {
	uint8_t key[32];
	uint8_t id[16];
	uint64_t stime_ms;
	int tell;
} fzn_rpc_naming_line_t;
int fzn_rpc_naming_lines(fzn_rpc_t *c, fzn_rpc_naming_line_t *out, size_t cap, size_t *count);
/*
 * WHO HAS READ A LINE AND WHO REACTED TO IT (fuzznet sec 2157), by this user's
 * names for them. `who` a contact's name or key, or `@GROUP` by name or id; `id`
 * the line's, as a listing has it. READERS only of a line this user sent, and
 * only those who tell of their reading: `silent` counts the others it went to,
 * of whom nothing is known -- never that they have not read it -- or is 0 with
 * `silent_known` 0 where the group's members could not be read. BY is by when
 * they had read it, unix seconds, 0 where that is not known: this user's host
 * was told then, so they may have a little before. FZN_RPC_ERR_NO_SUCH_MESSAGE where
 * no line of the conversation has the id. The caller frees with
 * fzn_rpc_line_people_release.
 */
typedef struct fzn_rpc_line_reader {
	char name[FZN_RPC_PEER_NAME_MAX + 1];
	size_t name_len;
	uint64_t by;
} fzn_rpc_line_reader_t;
typedef struct fzn_rpc_line_reaction {
	char name[FZN_RPC_PEER_NAME_MAX + 1];
	size_t name_len;
	uint8_t self;
	char reaction[65];
	size_t reaction_len;
	uint64_t at; /* when they reacted, unix seconds, as they said it */
	uint8_t key[32]; /* whose, in a group; zeros where the node does not say */
} fzn_rpc_line_reaction_t;
typedef struct fzn_rpc_line_people {
	int outgoing;
	fzn_rpc_line_reader_t *readers;
	size_t reader_count;
	size_t silent;
	int silent_known;
	fzn_rpc_line_reaction_t *reactions; /* each person's last, oldest first */
	size_t reaction_count;
} fzn_rpc_line_people_t;
int fzn_rpc_line_people(fzn_rpc_t *c, const char *who, size_t who_len, const uint8_t id[16], fzn_rpc_line_people_t *out);
void fzn_rpc_line_people_release(fzn_rpc_line_people_t *p);
/* THE LINE PINNED for everybody in a conversation, sec 2277, `is` 0 where none is: its id as
 * the conversation lists it, when it was pinned, and its words as they read now, none where
 * they have not come to the node yet. It is pinned by sending a line `fzn_message_pin_write`
 * makes. A node from before answers FZN_RPC_ERR_UNKNOWN_MSG_TYPE. */
typedef struct fzn_rpc_pinned {
	int is, outgoing;
	uint8_t id[16];
	uint64_t at_ms;
	char text[FZN_RPC_PEER_TEXT_MAX + 1];
	size_t text_len;
} fzn_rpc_pinned_t;
int fzn_rpc_pinned_line(fzn_rpc_t *c, const char *who, size_t who_len, fzn_rpc_pinned_t *out);
/* A POLL AND ITS VOTES, sec 2272: the poll `line`, which fzn_message_poll_parse reads, how many
 * chose each option, and each person whose vote stands, oldest first, with what they chose, a
 * bit for each option. Out of the conversation's own lines, as every client counts them. An
 * id that is no poll of that conversation's is NO_SUCH_MESSAGE. `*out` is released with
 * fzn_rpc_poll_release. */
typedef struct fzn_rpc_poll_voter {
	char name[FZN_RPC_PEER_NAME_MAX + 1];
	size_t name_len;
	uint8_t self;
	uint32_t choices;
	uint64_t at; /* unix seconds, as they said it */
	uint8_t key[32]; /* whose, in a group; zeros where the node does not say */
} fzn_rpc_poll_voter_t;
typedef struct fzn_rpc_poll {
	fzn_rpc_inbox_entry_t line;
	int ended;
	size_t votes[12];
	fzn_rpc_poll_voter_t *voters;
	size_t voter_count;
} fzn_rpc_poll_t;
int fzn_rpc_poll(fzn_rpc_t *c, const char *who, size_t who_len, const uint8_t id[16], fzn_rpc_poll_t *out);
void fzn_rpc_poll_release(fzn_rpc_poll_t *p);
/* SOMEBODY A LINE MAY NAME, by this user's name for them: a member of the
 * group, `member` 1, this user among them with `self` 1; and this user's
 * contacts besides, `member` 0, for a line that names one no longer in it. A
 * member who is no contact is called by the first 16 digits of their key, as
 * the lines they write are. */
typedef struct fzn_rpc_person {
	uint8_t key[32];
	char name[FZN_RPC_PEER_NAME_MAX + 1];
	size_t name_len;
	uint8_t self, member;
	uint8_t nameless; /* so called: no name here for them */
} fzn_rpc_person_t;
/* THE PEOPLE OF `group`, by its name or its id in hex, into `*out`, which the caller frees. */
int fzn_rpc_group_people(fzn_rpc_t *c, const char *group, size_t group_len, fzn_rpc_person_t **out, size_t *count);
/* `words` AS THEY ARE SENT TO A GROUP of `people`: with whom they name marked,
 * as `fzn_message_names_mark`, `chosen` the root keys picked for a name two of
 * them have. Nobody names themself. Its length, or 0. */
size_t fzn_rpc_names_mark(const fzn_rpc_person_t *people, size_t n_people, const uint8_t *const *chosen, size_t n_chosen,
                          const char *words, size_t len, char *out, size_t cap);
/* A LINE'S OR A REPLY'S TEXT AS THIS USER READS IT, in place: each it names by
 * this user's name for them, `you` for this user, and the marks gone. 1 where
 * it names this user. */
int fzn_rpc_names_said(const fzn_rpc_person_t *people, size_t n_people, const char *you, fzn_rpc_inbox_entry_t *line);
/* Whether `line` names anybody, so that a reader asks for the people only then. */
int fzn_rpc_names_somebody(const fzn_rpc_inbox_entry_t *line);
int fzn_rpc_unread_all(fzn_rpc_t *c, fzn_rpc_unread_entry_t *out, size_t cap, size_t *count,
                        size_t *total);
/* EVERY CONVERSATION'S NEWEST LINE IN ONE REPLY, `list message newest [FROM]`
 * (fuzznet sec 1136), what a conversation list shows under each name: newest
 * first, a conversation with no line yet last with kind NONE. `sender` is a
 * group member who wrote an incoming line, as `list message` names one,
 * else empty; `text` the most a list shows -- a line's first characters, a
 * file's name, a sticker's description. Gathered page by page into `out`, at
 * most `cap`; `*total` how many the node has. */
#define FZN_RPC_NEWEST_TEXT_MAX 256
typedef enum {
	FZN_RPC_NEWEST_NONE = 0,  /* no line yet */
	FZN_RPC_NEWEST_TEXT = 1,
	FZN_RPC_NEWEST_FILE = 2,
	FZN_RPC_NEWEST_STICKER = 3,
	FZN_RPC_NEWEST_SHELL = 4, /* its month's key is gone: nothing to show */
	FZN_RPC_NEWEST_CALL = 5,  /* a call newer than any line (fuzznet sec 1270) */
	FZN_RPC_NEWEST_UNSENT = 6, /* taken back by its sender (fuzznet sec 1284) */
	FZN_RPC_NEWEST_TAKEN_OUT = 7 /* sent from a device this user took out, told back (fuzznet sec 2043) */
} fzn_rpc_newest_kind_t;
typedef struct {
	uint8_t key[32];
	uint64_t stime_ms; /* 0 with kind NONE */
	uint8_t outgoing;
	uint8_t kind; /* a fzn_rpc_newest_kind_t */
	char sender[FZN_RPC_PEER_NAME_MAX + 1];
	size_t sender_len;
	char text[FZN_RPC_NEWEST_TEXT_MAX + 1];
	size_t text_len;
	/* WITH KIND CALL, fuzznet sec 1270: `stime_ms` when it was rung and
	 * `outgoing` where this user rang; the outcome a FZN_RPC_CALL_ word (ANSWERED, MISSED, ...)
	 * as fzn_rpc_call_history's, the kinds audio 1 and video 2, the seconds
	 * it was up. `text` empty. 0 for any other kind. */
	uint8_t call_outcome, call_kinds;
	uint32_t call_seconds;
} fzn_rpc_newest_entry_t;
int fzn_rpc_newest_all(fzn_rpc_t *c, fzn_rpc_newest_entry_t *out, size_t cap, size_t *count,
                       size_t *total);

/* ---- the node (sec 284) ---- */

/*
 * These reach fuzznetd's local verbs through fuzznet's own client (fuzznet
 * sec 364), so the request grammar is stated once, in fuzznet, and not again
 * here.
 */

/* Where fuzznetd answers, or NULL / "" for none, or "default" for fuzznet's
 * own default socket (`fzn_socket_default_path`, its sec 663). A path too
 * long for a unix socket is refused here by leaving none set, and returns
 * -1. */
int fzn_rpc_set_node_socket(fzn_rpc_t *c, const char *path);

/*
 * One request to fuzznetd: `verb SP arg LF`, or `verb LF` when `arg` is
 * NULL. FZN_RPC_OK with *rest and *rest_len the reply after its `ok` -- pointing
 * into c->resp, valid until the next call -- or the failure with c->error
 * saying why, as every call here does:
 *   - a refusal (`denied`, `unsupported`, `error`, `malformed`) is answered,
 *     and its words are the daemon's;
 *   - no daemon, a timeout or a broken socket is not answered, and says so.
 */
int fzn_rpc_node(fzn_rpc_t *c, const char *verb, const char *arg, size_t arg_len,
                  const char **rest, size_t *rest_len);

/* The reply half alone: maps one reply line, without its terminator, onto
 * the call's result. Exposed so the mapping is tested without a daemon. */
int fzn_rpc_node_reply(fzn_rpc_t *c, const char *reply, size_t len, const char **rest,
                        size_t *rest_len);

#ifdef __cplusplus
}
#endif

/*
 * fuzznetd's events (sec 284 step 4, fuzznet sec 609): a connection that
 * asked `get events` and was answered `ok events`, which fuzznetd then
 * writes one line a change, `event SUBJECT NAME` -- SUBJECT `message`,
 * `note`, `request`, `catalog`, `estate` or `routing`, NAME the item in hex
 * or `-` for the whole subject. Thin, as the clients' events are: an event says
 * what to read again, and the read is the authority.
 */
typedef struct fzn_rpc_node_events {
	int fd;
	char buf[256];
	size_t len;
	/* Why the last open did not subscribe: fuzznetd's own words when it
	 * answered with a refusal (as sec 667's follower did, before sec 669
	 * passed its events through), or ours when it could not be asked. Empty after a subscription. */
	char why[160];
} fzn_rpc_node_events_t;

/* Subscribe at `path`. 0 with `ev->fd` open, -1 when fuzznetd is not there
 * or did not take it (it holds at most FZN_NODE_EVENTS_MAX subscribers). */
int fzn_rpc_node_events_open(fzn_rpc_node_events_t *ev, const char *path);
/* After the fd polls readable, call until it returns 0: 1 with the next
 * event in `subject` and `name` (more may be buffered behind it, which a
 * poll would not report), 0 when no whole line is here yet, -1 when the
 * subscription ended -- read everything again and subscribe anew. */
int fzn_rpc_node_events_next(fzn_rpc_node_events_t *ev, char *subject, size_t subject_cap, char *name,
                         size_t name_cap);
void fzn_rpc_node_events_close(fzn_rpc_node_events_t *ev);

/* ---- A FILE CATALOG GRANTED AND PULLED, secs 2056 and 2059 -------------
 *
 * A host's file catalog (sec 2049) pulled by another host of the same estate
 * that backs it up -- diskcfgd-backup's case -- through the node, without
 * the `fuzznet catalog-*` commands. Each call is the node's own user's alone
 * (another local user is refused NOT_AUTHORIZED), and a node keeping no
 * files refuses UNKNOWN_MSG_TYPE, as one too old to know the category.
 *
 * ON THE HOST BACKED UP: `fzn_rpc_catalog_grant` lets HOST, another host of
 * this estate by its key, pull the catalog of ROOT (or of any directory in
 * it) kept in the catalog store STORE, an absolute path; `_revoke` takes it
 * back, holding at the source's next ask; `_grants_each` lists them.
 *
 * ON THE HOST BACKING IT UP: `fzn_rpc_catalog_pull` asks the node to pull
 * version AT (0, the newest) of ROOT from HOST into the store INTO, made
 * where it is not there; it returns once the pull is begun, the node
 * stepping it from its loop. The node runs one pull at a time: the same
 * pull asked again while it runs (the same host, root and store) is that
 * pull, answered OK; any other is refused BUSY, and is never answered with
 * the running one's end. `fzn_rpc_catalog_pull_state` reads where the pull
 * stands -- the one running, or the last -- as often as a caller likes: its
 * root and store, so a caller knows whether it is its own, its stage, the
 * pieces and bytes named, held already and fetched, how many are in flight,
 * and on an end the words. A pull cut off is resumed by asking again: what
 * INTO holds is not fetched again. `fzn_rpc_catalog_pull_stop` stops the
 * pull running, named by its ROOT and INTO as asked, so that nobody's stop
 * ends another's: refused where that pull is not the one running. It then
 * stands as STOPPED, no failure, what came kept for the next (sec 2135). */
#define FZN_RPC_CATALOG_ROOT_MAX 4096u
#define FZN_RPC_CATALOG_STORE_MAX 2999u
#define FZN_RPC_CATALOG_WHY_MAX 300u

typedef enum fzn_rpc_catalog_stage {
	FZN_RPC_CATALOG_IDLE = 0,    /* none asked since the node started */
	FZN_RPC_CATALOG_ASKING = 1,  /* the version asked of the source */
	FZN_RPC_CATALOG_VERSION = 2, /* the version's own file being fetched */
	FZN_RPC_CATALOG_PIECES = 3,  /* the bytes it names being fetched */
	FZN_RPC_CATALOG_DONE = 4,    /* the version is in the store */
	FZN_RPC_CATALOG_FAILED = 5,  /* stopped: `why` says why */
	FZN_RPC_CATALOG_LISTING = 6, /* the version's list being read */
	FZN_RPC_CATALOG_STOPPED = 7  /* stopped as asked, what came kept (sec 2135) */
} fzn_rpc_catalog_stage_t;

typedef struct fzn_rpc_catalog_grant {
	uint8_t host[32];
	char root[FZN_RPC_CATALOG_ROOT_MAX + 1];
	char store[FZN_RPC_CATALOG_STORE_MAX + 1];
} fzn_rpc_catalog_grant_t;

typedef struct fzn_rpc_catalog_pull_state {
	fzn_rpc_catalog_stage_t stage;
	/* NUMBER the version, 0 until the source names it; PIECES those it
	 * names, HELD here before the pull, FETCHED since; the same in BYTES;
	 * WAITED_MS how long the source took to make it ready; IN_FLIGHT the
	 * pieces being fetched at once now. */
	uint64_t number, pieces, held, fetched, bytes, bytes_fetched, waited_ms;
	unsigned in_flight;
	/* A FAILURE'S WORDS, or why a DONE pulled nothing (held already). */
	char why[FZN_RPC_CATALOG_WHY_MAX + 1];
	/* WHOSE PULL IT IS: its root and store as asked -- a caller compares
	 * them with its own, the node keeping one pull at a time. */
	char root[FZN_RPC_CATALOG_ROOT_MAX + 1];
	char into[FZN_RPC_CATALOG_STORE_MAX + 1];
} fzn_rpc_catalog_pull_state_t;

int fzn_rpc_catalog_grant(fzn_rpc_t *c, const uint8_t host[32], const char *root, const char *store);
int fzn_rpc_catalog_revoke(fzn_rpc_t *c, const uint8_t host[32], const char *root);
int fzn_rpc_catalog_grants_each(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_catalog_grant_t *g), void *ctx);
int fzn_rpc_catalog_pull(fzn_rpc_t *c, const uint8_t host[32], const char *root, const char *into, uint64_t at);
int fzn_rpc_catalog_pull_state(fzn_rpc_t *c, fzn_rpc_catalog_pull_state_t *out);
int fzn_rpc_catalog_pull_stop(fzn_rpc_t *c, const char *root, const char *into);

/* THE CHANGE JOURNALS' WATCHERS THE NODE KEEPS, sec 2083: one for each
 * `catalog/watch/NAME` setting this host set itself (`STORE ROOT`), begun
 * again whenever it stops. `_watches_each` gives each as it stands: its
 * name, root and store; starting (its watches being put on the tree,
 * WATCHED so far), watching, waiting to be begun again (WHY its last stop),
 * or stopping as its setting went; how it hears; its process, 0 while none
 * runs; how often it was begun; how long it has stood so. The node's own
 * user's alone. */
typedef enum fzn_rpc_catalog_watch_state {
	FZN_RPC_CATALOG_WATCH_STARTING = 1,
	FZN_RPC_CATALOG_WATCH_WATCHING = 2,
	FZN_RPC_CATALOG_WATCH_WAITING = 3,
	FZN_RPC_CATALOG_WATCH_STOPPING = 4
} fzn_rpc_catalog_watch_state_t;

typedef struct fzn_rpc_catalog_watch {
	fzn_rpc_catalog_watch_state_t state;
	int fanotify;  /* 1 fanotify, 0 inotify, -1 not said yet */
	uint32_t pid, starts;
	uint64_t since_ms, watched, unwatched;
	char name[65];
	char root[FZN_RPC_CATALOG_ROOT_MAX + 1];
	char store[FZN_RPC_CATALOG_STORE_MAX + 1];
	char why[FZN_RPC_CATALOG_WHY_MAX + 1];
} fzn_rpc_catalog_watch_t;

int fzn_rpc_catalog_watches_each(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_catalog_watch_t *w), void *ctx);

#endif /* FZN_RPC_CLIENT_CALLS_H */
