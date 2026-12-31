/* cli task_cli_test -- `fuzznet task-*` against a node played here, sec 2212: what other hosts
 * wrote reaches a terminal harmless; and `task-run` runs its command for as long as the turn is this
 * host's, and says how it ended. */
#define _DEFAULT_SOURCE
#define _XOPEN_SOURCE 700

#include "../task_cli.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
	int alives, ends;
	uint64_t left_ms, alive_ms, begins;
	const char *text;
	fzn_rpc_task_how_t how;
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
	(void)snprintf(p.facts, sizeof(p.facts), "os=\033[2Jx");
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
	t.state = FZN_RPC_TASK_OPEN;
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
	return 0;
}

int fzn_rpc_task_ended(fzn_rpc_t *c, const fzn_rpc_task_turn_t *turn, fzn_rpc_task_how_t how, uint64_t after_ms,
                       const char *said, int *over)
{
	(void)c;
	(void)turn;
	(void)after_ms;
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

/* `task-run` with `script` for one turn: how long it took, s. */
static double ran(const char *text, uint64_t alive_ms, uint64_t left_ms, int over_at, const char *script)
{
	char *command[] = { (char *)(uintptr_t)"/bin/sh", (char *)(uintptr_t)"-c", (char *)(uintptr_t)script, NULL };
	struct timespec a, b;
	int rc = -9;

	memset(&node, 0, sizeof(node));
	node.text = text;
	node.alive_ms = alive_ms;
	node.left_ms = left_ms;
	node.over_at = over_at;
	(void)clock_gettime(CLOCK_MONOTONIC, &a);
	(void)printed("task-run", "backup", command, &rc);
	(void)clock_gettime(CLOCK_MONOTONIC, &b);
	CHECK(rc == 0 && node.ends == 1, "how a turn ended was not told once");
	return (double)(b.tv_sec - a.tv_sec) + (double)(b.tv_nsec - a.tv_nsec) / 1e9;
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

int main(void)
{
	test_nothing_acts_on_the_terminal();
	test_when_a_command_is_stopped();
	if (failures) {
		fprintf(stderr, "cli task_cli_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("cli task_cli_test: all %d checks passed\n", checks);
	return 0;
}
