/* cli task_cli_test -- `fuzznet task-*` against a node played here, sec 2212: what other hosts
 * wrote reaches a terminal harmless; and `task-run` runs its command for as long as the turn is this
 * host's, and says how it ended. */
#define _DEFAULT_SOURCE
#define _XOPEN_SOURCE 700

#include "../../local/rpc_err.h"
#include "../task_cli.h"

#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures, checks;

#define CHECK(cond, what)                                                                                              \
	do {                                                                                                           \
		checks++;                                                                                              \
		if (!(cond)) {                                                                                         \
			failures++;                                                                                    \
			fprintf(stderr, "  FAIL task_cli_test.c:%d: %s\n", __LINE__, what);                            \
		}                                                                                                      \
	} while (0)

/* ---- the node -------------------------------------------------------------- */

/* THE ONE TURN IT GIVES, and what it was told of it. */
static struct {
	int given, over_at; /* `over_at`: the how-many'th alive is told that it is over; 0 none */
	int stop_at; /* at the how-many'th alive `task-run` is told to stop; 0 never */
	int mute; /* how many of its answers are lost: how a turn ended, and asking for one */
	int deaf; /* it answers no alive */
	int alives, ends;
	uint64_t left_ms, alive_ms, begins;
	const char *text;
	fzn_rpc_task_how_t how;
	fzn_rpc_task_state_t state; /* of its one task; 0 open */
	const char *facts; /* of its one host; NULL some that act on a terminal */
	int agains; /* how often it was asked for once more, whatever is under way */
	char said[257];
} node;

int fzn_rpc_task_add(fzn_rpc_t *c, const char *name, const char *text, char *why, size_t why_cap)
{
	(void)c;
	(void)name;
	(void)text;
	(void)why;
	(void)why_cap;
	return 0;
}

int fzn_rpc_task_plan(fzn_rpc_t *c, const char *name, const char *text, char *why, size_t why_cap,
                      void (*each)(void *ctx, const fzn_rpc_task_place_t *p), void *ctx)
{
	static fzn_rpc_task_place_t p;

	(void)c;
	(void)name;
	(void)text;
	(void)why;
	(void)why_cap;
	memset(&p, 0, sizeof(p));
	(void)snprintf(p.host, sizeof(p.host), "ab");
	(void)snprintf(p.why, sizeof(p.why), "its os is \033[2Jx");
	(void)snprintf(p.facts, sizeof(p.facts), "%s", node.facts ? node.facts : "os=\033[2Jx");
	p.since_ms = node.begins;
	each(ctx, &p);
	return 0;
}

int fzn_rpc_task_list(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_task_t *t), void *ctx)
{
	static fzn_rpc_task_t t;

	(void)c;
	memset(&t, 0, sizeof(t));
	(void)snprintf(t.name, sizeof(t.name), "nightly");
	t.state = node.state ? node.state : FZN_RPC_TASK_OPEN;
	t.since_ms = 1900000040999u;
	(void)snprintf(t.undone, sizeof(t.undone), "\033]0;x");
	(void)snprintf(t.said, sizeof(t.said), "\033[31m");
	(void)snprintf(t.text, sizeof(t.text), "do=backup best=is:os=\033[2J");
	each(ctx, &t);
	return 0;
}

int fzn_rpc_task_again(fzn_rpc_t *c, const char *name)
{
	(void)c;
	(void)name;
	node.agains++;
	return 0;
}

int fzn_rpc_task_again_unless(fzn_rpc_t *c, const char *name, int *under_way)
{
	(void)c;
	(void)name;
	*under_way = node.state == FZN_RPC_TASK_WORKING;
	return 0;
}

int fzn_rpc_task_drop(fzn_rpc_t *c, const char *name)
{
	(void)c;
	(void)name;
	return 0;
}

int fzn_rpc_fact_set(fzn_rpc_t *c, const char *source, const char *text, char *why, size_t why_cap)
{
	(void)c;
	(void)source;
	(void)text;
	(void)why;
	(void)why_cap;
	return 0;
}

int fzn_rpc_task_take(fzn_rpc_t *c, const char *operation, uint32_t places, fzn_rpc_task_turn_t *turn, int *found)
{
	(void)c;
	(void)operation;
	*found = 0;
	if (!places)
		return 0;
	if (!node.given && node.mute > 1) {
		node.mute--;
		return FZN_RPC_ERR_TIMEOUT;
	}
	if (node.given++) {
		/* THE ONE TURN IS OVER: `task-run` is stopped as a person stops it. */
		(void)raise(SIGTERM);
		return 0;
	}
	memset(turn, 0, sizeof(*turn));
	(void)snprintf(turn->name, sizeof(turn->name), "nightly");
	turn->stated_ms = 5u;
	turn->run = turn->turn = 1u;
	turn->alive_ms = node.alive_ms;
	turn->left_ms = node.left_ms;
	(void)snprintf(turn->text, sizeof(turn->text), "%s", node.text);
	*found = 1;
	return 0;
}

int fzn_rpc_task_alive(fzn_rpc_t *c, const fzn_rpc_task_turn_t *turn, int *over)
{
	(void)c;
	node.alives++;
	CHECK(turn->stated_ms == 5u && turn->run == 1u, "a program said it is alive at a turn it was not given");
	*over = node.over_at && node.alives >= node.over_at;
	if (node.stop_at && node.alives == node.stop_at)
		(void)raise(SIGTERM);
	return node.deaf ? FZN_RPC_ERR_TIMEOUT : 0;
}

int fzn_rpc_task_ended(fzn_rpc_t *c, const fzn_rpc_task_turn_t *turn, fzn_rpc_task_how_t how, uint64_t after_ms,
                       const char *said, int *over)
{
	(void)c;
	(void)turn;
	(void)after_ms;
	if (node.mute) {
		node.mute--;
		*over = 0;
		return FZN_RPC_ERR_TIMEOUT;
	}
	node.ends++;
	node.how = how;
	(void)snprintf(node.said, sizeof(node.said), "%s", said);
	*over = node.over_at && node.alives >= node.over_at;
	return 0;
}

/* ---- the command ------------------------------------------------------------- */

static const char *called(const char *key, char *out, size_t cap)
{
	(void)snprintf(out, cap, "host-%s", key);
	return out;
}

/* WHAT `cmd` PRINTS, and its exit status. */
static const char *printed(const char *cmd, const char *name, char **words, int *rc)
{
	static char text[16384];
	FILE *const f = tmpfile();
	const int out = dup(1);
	fzn_rpc_t c;
	size_t n;

	memset(&c, 0, sizeof(c));
	text[0] = '\0';
	if (!f || out < 0)
		return text;
	(void)fflush(stdout);
	(void)dup2(fileno(f), 1);
	*rc = fzn_cli_task(&c, cmd, name, words, called);
	(void)fflush(stdout);
	(void)dup2(out, 1);
	(void)close(out);
	rewind(f);
	n = fread(text, 1u, sizeof(text) - 1u, f);
	text[n] = '\0';
	(void)fclose(f);
	return text;
}

/* A HOST'S FACT IS WHAT A PROGRAM THERE SAID, and may hold anything: also where it is given back
 * as the reason why that host may not. */
static void test_nothing_acts_on_the_terminal(void)
{
	char *none[] = { NULL };
	const char *is;
	int rc = -9;

	is = printed("task-plan", "nightly", none, &rc);
	CHECK(rc == 0 && strstr(is, "no  host-ab: its os is ^["), "why a host may not is not told");
	CHECK(!strchr(is, '\033'), "what a host says of itself reached the terminal as it is, by a plan");
	/* WHEN, as a date. */
	CHECK(!strstr(is, "to be done from"), "what is to be done now is told to wait");
	node.begins = 1900000040000u;
	is = printed("task-plan", "nightly", none, &rc);
	CHECK(rc == 0 && !strncmp(is, "to be done from 2030-03-17 ", 27u), "from when it is to be done is not told as a date");
	is = printed("task-list", NULL, none, &rc);
	CHECK(rc == 0 && strstr(is, "nightly: ") && !strchr(is, '\033'), "what a host says reached the terminal as it is, by a list");
}

/* WHAT A SCRIPT ASKS, sec 2242: by the exit status, and a line it can take apart. */
static void test_what_a_script_reads(void)
{
	char *none[] = { NULL };
	char *unless[] = { (char *)(uintptr_t)"unless=under-way", NULL }, *other[] = { (char *)(uintptr_t)"unless=", NULL };
	const char *is;
	int rc = -9;

	memset(&node, 0, sizeof(node));
	node.state = FZN_RPC_TASK_WORKING;
	is = printed("task-state", "nightly", none, &rc);
	CHECK(rc == 3 && !strcmp(is, "working host=- since=1900000040 next=0 run=0 turn=0 able=0 tried=0\n"), "one at work is not told for a script");
	is = printed("task-again", "nightly", unless, &rc);
	CHECK(rc == 0 && !node.agains && !strcmp(is, "under way already\n"), "asked for unless it is under way, it was begun anew");
	(void)printed("task-again", "nightly", other, &rc);
	CHECK(rc == 2 && !node.agains, "words task-again does not know were passed over");
	(void)printed("task-again", "nightly", none, &rc);
	CHECK(rc == 0 && node.agains == 1, "asked for once more, it was not");
	node.state = FZN_RPC_TASK_DONE;
	is = printed("task-state", "nightly", none, &rc);
	CHECK(rc == 0 && !strncmp(is, "done ", 5u), "one done does not exit 0");
	node.state = FZN_RPC_TASK_LATE;
	is = printed("task-state", "nightly", none, &rc);
	CHECK(rc == 4 && !strncmp(is, "late ", 5u), "one nobody will do reads as one to wait for");
	(void)printed("task-state", "night", none, &rc);
	CHECK(rc == 1, "a task there is not has a state");
	is = printed("task-list", "nightly", none, &rc);
	CHECK(rc == 0 && !strncmp(is, "nightly: ", 9u), "one task is not listed alone");
	is = printed("task-list", "night", none, &rc);
	CHECK(rc == 1 && !*is, "another task was listed for the one asked");

	node.facts = "os=linux free=12 freed=9 a=\033[2J";
	is = printed("fact-list", "free", none, &rc);
	CHECK(rc == 0 && !strcmp(is, "ab 12\n"), "one fact is not told as host and value");
	is = printed("fact-list", "a", none, &rc);
	CHECK(rc == 0 && !strncmp(is, "ab ", 3u) && !strchr(is, '\033'), "a fact's value reached the terminal as it is");
	is = printed("fact-list", "fre", none, &rc);
	CHECK(rc == 1 && !*is, "a fact nobody says was told by another's name");
}

/* `task-run` with `script` for one turn, `node` told what it does: how long it took, s. */
static double run_once(const char *script)
{
	char *command[] = { (char *)(uintptr_t)"/bin/sh", (char *)(uintptr_t)"-c", (char *)(uintptr_t)script, NULL };
	struct timespec a, b;
	int rc = -9;

	(void)clock_gettime(CLOCK_MONOTONIC, &a);
	(void)printed("task-run", "backup", command, &rc);
	(void)clock_gettime(CLOCK_MONOTONIC, &b);
	CHECK(rc == 0 && node.ends == 1, "how a turn ended was not told once");
	return (double)(b.tv_sec - a.tv_sec) + (double)(b.tv_nsec - a.tv_nsec) / 1e9;
}

static double ran(const char *text, uint64_t alive_ms, uint64_t left_ms, int over_at, const char *script)
{
	memset(&node, 0, sizeof(node));
	node.text = text;
	node.alive_ms = alive_ms;
	node.left_ms = left_ms;
	node.over_at = over_at;
	return run_once(script);
}

static double ran_with(int mute, int stop_at, uint64_t alive_ms, const char *script)
{
	memset(&node, 0, sizeof(node));
	node.text = "do=backup twice=harmless";
	node.alive_ms = alive_ms;
	node.left_ms = 3600000u;
	node.mute = mute;
	node.stop_at = stop_at;
	return run_once(script);
}

static double ran_deaf(uint64_t alive_ms, const char *script)
{
	memset(&node, 0, sizeof(node));
	node.text = "do=backup twice=harmful";
	node.alive_ms = alive_ms;
	node.left_ms = 3600000u;
	node.deaf = 1;
	return run_once(script);
}

static void test_when_a_command_is_stopped(void)
{
	/* TWO AT ONCE WOULD HARM: gone 15 s before its time is over, by itself. */
	CHECK(ran("do=backup twice=harmful", 180000u, 16000u, 0, "exec sleep 14") < 12.0 && node.how == FZN_RPC_TASK_ENDED_FAILED
	              && strstr(node.said, "longer than it may"),
	      "a harmful command goes on until its time is over, and is stopped beside the next");
	CHECK(ran("do=backup twice=harmless", 180000u, 16000u, 0, "sleep 2; echo well") < 12.0 && node.how == FZN_RPC_TASK_ENDED_DONE
	              && !strcmp(node.said, "well"),
	      "a harmless command is not left its whole time, or what it said last is not told");
	/* ITS TURN OVER, it is stopped, and that it has stopped is told. */
	CHECK(ran("do=backup twice=harmful", 1500u, 3600000u, 1, "exec sleep 14") < 12.0, "a command goes on after its turn");
}

/* WHAT IS NO FAULT OF THE COMMAND'S is not told as one, and a lost answer ends nothing. */
static void test_what_a_turn_is_told_to_be(void)
{
	int typed[2];
	const int in = dup(0);

	/* `task-run` STANDS WHERE A PERSON TYPES: none of that is the command's. */
	CHECK(in >= 0 && pipe(typed) == 0 && write(typed[1], "typed\n", 6u) == 6 && dup2(typed[0], 0) == 0, "the fixture");
	CHECK(ran("do=backup twice=harmless", 180000u, 60000u, 0, "read x && echo fed || echo unfed") < 12.0 && !strcmp(node.said, "unfed"),
	      "a command read what was typed at task-run");
	(void)dup2(in, 0);
	(void)close(in);
	(void)close(typed[0]);
	(void)close(typed[1]);

	CHECK(ran_with(1, 0, 180000u, "echo well") < 12.0 && node.how == FZN_RPC_TASK_ENDED_DONE, "that it is done was told once, unheard, and no more");
	CHECK(ran_with(2, 0, 180000u, "echo well") < 20.0 && node.how == FZN_RPC_TASK_ENDED_DONE,
	      "task-run ended as its node was slow once");
	CHECK(ran_with(0, 1, 1500u, "exec sleep 14") < 12.0 && node.how == FZN_RPC_TASK_ENDED_LATER,
	      "a command stopped with task-run is told as one that failed");
}

/* A COMMAND AND WHAT IT STARTED, at it in a process of its own: when they are gone the pipe ends. */
static pid_t apart(const char *script, uint64_t alive_ms, int *gone)
{
	int held[2], up[2];
	char byte;
	pid_t pid;

	if (pipe(held) != 0 || pipe(up) != 0)
		return -1;
	if ((pid = fork()) == 0) {
		(void)dup2(up[1], 9);
		(void)close(held[0]);
		(void)alarm(60u);
		(void)ran_deaf(alive_ms, script);
		_exit(0);
	}
	(void)close(held[1]);
	(void)close(up[1]);
	CHECK(pid > 0 && read(up[0], &byte, 1u) == 1, "the fixture: its command never began");
	(void)close(up[0]);
	*gone = held[0];
	return pid;
}

static int gone_within(int fd, int ms)
{
	struct pollfd p = { fd, POLLIN, 0 };
	const int is = poll(&p, 1u, ms) == 1;

	(void)close(fd);
	return is;
}

/* TASK-RUN GONE, OR HELD UP: nobody would stop what it started, while the next host is at it. */
static void test_nothing_is_left_at_it(void)
{
	pid_t pid;
	int gone;

	pid = apart("trap '' TERM; (trap '' TERM; echo >&9; exec 9>&-; exec sleep 25) & wait", 180000u, &gone);
	(void)kill(pid, SIGKILL);
	(void)waitpid(pid, NULL, 0);
	CHECK(gone_within(gone, 8000), "what a command started goes on where task-run is killed");

	/* SILENT FOR ALL THE TIME IT MAY BE, as after a machine slept: another is at it by now. */
	pid = apart("trap '' TERM; echo >&9; exec 9>&-; while :; do sleep 1; done", 4000u, &gone);
	(void)kill(pid, SIGSTOP);
	(void)poll(NULL, 0, 6000);
	(void)kill(pid, SIGCONT);
	CHECK(gone_within(gone, 5000), "a command is given time to stop while another host is at it");
	(void)kill(pid, SIGKILL);
	(void)waitpid(pid, NULL, 0);
}

int main(void)
{
	(void)setenv("TZ", "UTC", 1);
	test_nothing_acts_on_the_terminal();
	test_what_a_script_reads();
	test_when_a_command_is_stopped();
	test_what_a_turn_is_told_to_be();
	test_nothing_is_left_at_it();
	if (failures) {
		fprintf(stderr, "cli task_cli_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("cli task_cli_test: all %d checks passed\n", checks);
	return 0;
}
