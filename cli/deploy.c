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

#include "../local/rpc_err.h"
#include "../local/rpc_types.h"

#define DEPLOY_USERS_MAX 16
#define DEPLOY_OUT_MAX 8192

/* WHERE A USER'S STORE IS, as fuzznetd finds it with no --fuzznet-dir: the scripts hold
 * nothing typed here, and no single quote, as they go inside one. */
#define STORE_DIR "d=\"${XDG_DATA_HOME:-$HOME/.local/share}/fuzznet\"; "
#define STORE_THERE "[ -d \"$d\" ] && [ -n \"$(ls -A \"$d\" 2>/dev/null)\" ]"
static const char PROBE[] = STORE_DIR "if " STORE_THERE "; then echo \"there $d\"; else echo \"free $(uname -n) $d\"; fi";
static const char PLACE[] = "umask 077; " STORE_DIR "if " STORE_THERE "; then echo \"there $d\"; exit 3; fi; "
                            "mkdir -p \"$d\" && cat > \"$d/join\" && echo \"placed $d\"";

/* LETTERS, DIGITS AND `._@:-`, none first a `-`: nothing ssh or sudo takes for an option,
 * and nothing a shell there reads but as a word. */
static int word_ok(const char *w, size_t n)
{
	size_t i;

	if (!w || !n || n > 120u || w[0] == '-')
		return 0;
	for (i = 0; i < n; i++)
		if (!((w[i] >= 'a' && w[i] <= 'z') || (w[i] >= 'A' && w[i] <= 'Z') || (w[i] >= '0' && w[i] <= '9') || w[i] == '.'
		      || w[i] == '_' || w[i] == '@' || w[i] == ':' || w[i] == '-'))
			return 0;
	return 1;
}

/* RUN `argv`, its stdout (and stderr where `both`) into `out`: the exit status, or -1 where
 * it did not run. */
static int run(char *const argv[], char *out, size_t cap, int both, const char *input)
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
		if (both)
			(void)dup2(fds[1], 2);
		(void)close(fds[1]);
		execvp(argv[0], argv);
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

/* WHAT IS RUN THERE: the script, as that user or as the one ssh logs in as. */
static void remote(const char *user, const char *script, char *out, size_t cap)
{
	if (user)
		(void)snprintf(out, cap, "sudo -n -H -u %s sh -c '%s'", user, script);
	else
		(void)snprintf(out, cap, "sh -c '%s'", script);
}

/* ONE USER THERE: 0 placed, 2 left alone, 1 failed. `user` NULL for the one ssh logs in as. */
static int deploy_one(fzn_rpc_t *c, const char *at, const char *user, FILE *out, FILE *err)
{
	static char said[DEPLOY_OUT_MAX], cmd[1400], code[256];
	const char *who = user ? user : "the user ssh logs in as";
	int rc;

	/* ASKED FIRST, so no device is let in for a store that would be left alone. */
	remote(user, PROBE, cmd, sizeof(cmd));
	{
		char *const argv[] = { (char *)"ssh", (char *)"-o", (char *)"BatchMode=yes", (char *)"-o",
			               (char *)"ConnectTimeout=15", (char *)"--", (char *)at, cmd, NULL };

		rc = run(argv, said, sizeof(said), 0, NULL);
	}
	if (rc == 255 || rc < 0) {
		fprintf(err, "%s: ssh did not reach %s or was not let in\n", who, at);
		return 1;
	}
	if (rc != 0 || strncmp(said, "free ", 5) != 0) {
		if (user && rc != 0)
			fprintf(out, "%s\tleft alone: %s cannot become them without a password\n", user, at);
		else if (!strncmp(said, "there ", 6))
			fprintf(out, "%s\tleft alone: a store is there already, %s", who, said + 6);
		else
			fprintf(err, "%s: %s said %.200s\n", who, at, said);
		return rc != 0 && !user ? 1 : 2;
	}

	/* AN INVITE, KEPT by the running node until it is used: the machine there makes its
	 * own keys at its program's first start and asks with it, so nobody here ever holds
	 * them. Open, as the person handing it over is the one who says yes. */
	{
		const char *rest = NULL;
		size_t rest_len = 0;

		/* FOR THAT MACHINE, as it calls itself, sec 1895: asked from another, the invite
		 * waits on `grant invite` here. */
		char ask[40 + 128], *sp = strchr(said + 5, ' ');
		const size_t name_len = sp ? (size_t)(sp - (said + 5)) : 0u;

		if (!name_len || name_len > 64u || !word_ok(said + 5, name_len) || memchr(said + 5, '@', name_len)) {
			fprintf(err, "%s: %s gave no name of itself to make the invite for: %.80s\n", who, at, said);
			return 1;
		}
		(void)snprintf(ask, sizeof(ask), "invite delegable kept for %.*s", (int)name_len, said + 5);
		rc = fzn_rpc_node(c, "add", ask, strlen(ask), &rest, &rest_len);
		if (rc != FZN_RPC_OK || rest_len < 5u || rest_len >= sizeof(code) - 2u || memcmp(rest, "FZI1:", 5u) != 0) {
			fprintf(err, "%s: this node made no invite (%d): it needs a net/address to be asked at\n", who, rc);
			return 1;
		}
		memcpy(code, rest, rest_len);
		code[rest_len] = '\n';
		code[rest_len + 1u] = '\0';
	}
	remote(user, PLACE, cmd, sizeof(cmd));
	{
		char *const argv[] = { (char *)"ssh", (char *)"-o", (char *)"BatchMode=yes", (char *)"-o",
			               (char *)"ConnectTimeout=15", (char *)"--", (char *)at, cmd, NULL };

		rc = run(argv, said, sizeof(said), 0, code);
	}
	memset(code, 0, sizeof(code));
	if (rc == 0 && !strncmp(said, "placed ", 7)) {
		fprintf(out, "%s\tplaced: %s", who, said + 7);
		return 0;
	}
	if (!strncmp(said, "there ", 6)) {
		fprintf(out, "%s\tleft alone: a store came to be there meanwhile, %s", who, said + 6);
		return 2;
	}
	fprintf(err, "%s: the invite was not put in place (%d): %.200s; it lapses unused\n", who, rc, said);
	return 1;
}

int fzn_cli_deploy(fzn_rpc_t *c, const char *at, const char *users, FILE *out, FILE *err)
{
	char list[DEPLOY_USERS_MAX * 122u], *names[DEPLOY_USERS_MAX], *w, *save = NULL;
	size_t n = 0, i;
	int worst = 0, rc;

	if (!at || !word_ok(at, strlen(at))) {
		fprintf(err, "deploy: --host USER@MACHINE, of letters, digits and ._@:-\n");
		return 1;
	}
	(void)snprintf(list, sizeof(list), "%s", users ? users : "");
	for (w = strtok_r(list, ",", &save); w; w = strtok_r(NULL, ",", &save)) {
		if (n == DEPLOY_USERS_MAX || !word_ok(w, strlen(w)) || strchr(w, '@')) {
			fprintf(err, "deploy: --value USER,..., at most %d, each of letters, digits and ._:-\n", DEPLOY_USERS_MAX);
			return 1;
		}
		names[n++] = w;
	}
	rc = deploy_one(c, at, NULL, out, err);
	worst = rc;
	for (i = 0; i < n && rc != 1; i++) {
		rc = deploy_one(c, at, names[i], out, err);
		if (rc == 1 || (rc == 2 && worst == 0))
			worst = rc;
	}
	return worst;
}
