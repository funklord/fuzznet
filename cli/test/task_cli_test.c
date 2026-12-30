/* cli task_cli_test -- `fuzznet task-*` against a node played here, sec 2212: what other hosts
 * wrote reaches a terminal harmless. */
#define _DEFAULT_SOURCE
#define _XOPEN_SOURCE 700

#include "../task_cli.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
	(void)places;
	(void)turn;
	*found = 0;
	return 0;
}

int fzn_rpc_task_alive(fzn_rpc_t *c, const char *name, uint64_t run, uint64_t turn, int *over)
{
	(void)c;
	(void)name;
	(void)run;
	(void)turn;
	*over = 0;
	return 0;
}

int fzn_rpc_task_ended(fzn_rpc_t *c, const char *name, uint64_t run, uint64_t turn, fzn_rpc_task_how_t how,
                       uint64_t after_ms, const char *said, int *over)
{
	(void)c;
	(void)name;
	(void)run;
	(void)turn;
	(void)how;
	(void)after_ms;
	(void)said;
	*over = 0;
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
	is = printed("task-list", NULL, none, &rc);
	CHECK(rc == 0 && strstr(is, "nightly: ") && !strchr(is, '\033'), "what a host says reached the terminal as it is, by a list");
}

int main(void)
{
	test_nothing_acts_on_the_terminal();
	if (failures) {
		fprintf(stderr, "cli task_cli_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("cli task_cli_test: all %d checks passed\n", checks);
	return 0;
}
