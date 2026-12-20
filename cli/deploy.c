/* See deploy.h. */
#define _DEFAULT_SOURCE
#define _XOPEN_SOURCE 700

#include "deploy.h"

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../local/deploy.h"

/* RUN `argv`, its stdout into `out`: the exit status, or -1 where it did not run. */
static int run(const char *const argv[], char *out, size_t cap, const char *input)
{
	int fds[2], in[2] = { -1, -1 }, status = 0;
	size_t n = 0;
	ssize_t got;
	pid_t pid;

	out[0] = '\0';
	if (pipe(fds) != 0)
		return -1;
	if (input && pipe(in) != 0) {
		(void)close(fds[0]);
		(void)close(fds[1]);
		return -1;
	}
	if ((pid = fork()) < 0) {
		(void)close(fds[0]);
		(void)close(fds[1]);
		if (input) {
			(void)close(in[0]);
			(void)close(in[1]);
		}
		return -1;
	}
	if (pid == 0) {
		if (input) {
			(void)dup2(in[0], 0);
			(void)close(in[0]);
			(void)close(in[1]);
		}
		(void)close(fds[0]);
		(void)dup2(fds[1], 1);
		(void)close(fds[1]);
		execvp(argv[0], (char *const *)(uintptr_t)argv);
		_exit(127);
	}
	(void)close(fds[1]);
	if (input) {
		/* SMALL, one invite's text: written whole before the answer is read. */
		(void)close(in[0]);
		(void)signal(SIGPIPE, SIG_IGN);
		if (write(in[1], input, strlen(input)) < 0)
			(void)0;
		(void)close(in[1]);
	}
	while ((got = read(fds[0], out + n, cap - 1u - n)) > 0 || (got < 0 && errno == EINTR))
		if (got > 0 && (n += (size_t)got) == cap - 1u)
			break;
	out[n] = '\0';
	(void)close(fds[0]);
	while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* WHAT BECAME OF ONE, in words: 0 placed, 2 left alone, 1 failed. */
static int say_one(const fzn_deploy_one_t *one, const char *at, FILE *out, FILE *err)
{
	const char *who = one->user[0] ? one->user : "the user ssh logs in as";

	switch (one->what) {
	case FZN_DEPLOY_PLACED:
		fprintf(out, "%s\tplaced: %s\n", who, one->detail);
		return 0;
	case FZN_DEPLOY_HAS_STORE:
		fprintf(out, "%s\tleft alone: a store is there already, %s\n", who, one->detail);
		return 2;
	case FZN_DEPLOY_NO_SUDO:
		fprintf(out, "%s\tleft alone: %s cannot become them without a password\n", who, at);
		return 2;
	case FZN_DEPLOY_UNREACHED:
		fprintf(err, "%s: ssh did not reach %s or was not let in\n", who, at);
		return 1;
	case FZN_DEPLOY_NO_INVITE:
		fprintf(err, "%s: this node made no invite: %s\n", who, one->detail);
		return 1;
	case FZN_DEPLOY_NOT_PLACED:
		fprintf(err, "%s: the invite was not put in place, and is ended: %s\n", who, one->detail);
		return 1;
	case FZN_DEPLOY_STRANGE:
		break;
	}
	fprintf(err, "%s: %s said %s\n", who, at, one->detail);
	return 1;
}

int fzn_cli_deploy(fzn_rpc_t *c, const char *at, const char *users, FILE *out, FILE *err)
{
	static char said[FZN_DEPLOY_OUT_MAX];
	const char *const *argv;
	const char *input;
	fzn_deploy_one_t one;
	fzn_deploy_t d;
	int worst = 0, rc;

	if ((rc = fzn_deploy_begin(&d, at, users)) != 1) {
		if (!rc)
			fprintf(err, "deploy: --host USER@MACHINE, of letters, digits and ._@:-\n");
		else
			fprintf(err, "deploy: --value USER,..., at most %u, each of letters, digits and ._:-\n", FZN_DEPLOY_USERS_MAX);
		return 1;
	}
	while (fzn_deploy_next(&d, &argv, &input)) {
		rc = run(argv, said, sizeof(said), input);
		if (!fzn_deploy_took(&d, c, rc, said, &one))
			continue;
		rc = say_one(&one, at, out, err);
		if (rc == 1 || (rc == 2 && worst == 0))
			worst = rc;
	}
	return worst;
}
