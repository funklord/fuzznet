/*
 * THE NODE'S COMMAND LINE, every node command a consumer's program offers
 * from a shell: project.md sec 1583, the register's CLI row (sec 1070).
 * fuzzypickles wrote it as `fzp` over fuzznet's typed client; by the
 * register's rule it is fuzznet's, and a program is now a FACE over it, as
 * a daemon is over `fzn_daemon_main` (sec 667).
 *
 * WHAT A FACE GIVES: the name every message and `--version` opens with, so
 * a consumer's scripts and manual page read as they did; the version and
 * copyright `--version` prints; the environment variable that names the
 * node's socket, beside `--node-socket` and fuzznet's default socket; and
 * the program's own commands, tried before fuzznet's, with lines for its
 * help. A command's name, its flags, its words and its exit status are the
 * interface scripts read, and are kept as they were.
 */
#ifndef FZN_CLI_NODE_CLI_H
#define FZN_CLI_NODE_CLI_H

#include "../local/rpc.h"

typedef struct fzn_node_cli_face {
	/* THE PROGRAM'S NAME, as messages and --version say it: "fzp". */
	const char *name;
	/* --version's first line after the name, and its second; NULL for none. */
	const char *version;
	const char *copyright;
	/* THE VARIABLE NAMING THE NODE'S SOCKET, or NULL: FUZZNET_NODE_SOCKET is
	 * then what the help says, and nothing is read. */
	const char *socket_env;
	/* A COMMAND OF THE PROGRAM'S OWN, asked first with the node chosen: its
	 * exit status, or -1 for none of its own. NULL for none. */
	int (*command)(void *ctx, fzn_rpc_t *c, int argc, char **argv);
	void *ctx;
	/* ITS LINES IN --help, after fuzznet's commands, or NULL. */
	const char *usage;
	/* NO DEFAULT SOCKET, where a platform has none (an Android app names its
	 * node): with no flag and no variable, the node is unnamed. */
	int no_default;
} fzn_node_cli_face_t;

/* RUN ONE COMMAND as `face` (NULL: as "fuzznet"): its exit status -- 0
 * done, 1 refused or "not clear" where a command says so, 2 for its
 * options. */
int fzn_node_cli_main(int argc, char **argv, const fzn_node_cli_face_t *face);

#endif /* FZN_CLI_NODE_CLI_H */
