/* `fuzznet task-*` and `fact-*`: work done once by the best host of an estate, project.md
 * sec 2212. */
#ifndef FZN_CLI_TASK_CLI_H
#define FZN_CLI_TASK_CLI_H

#include "../local/rpc.h"

/* `cmd` ASKED of the node `c`: `name` what --name said or NULL, `words` those after `--`, ended
 * by NULL, or NULL. `called` writes a host's key as a person calls it. The exit status: 0 done,
 * 1 refused, 2 for its options, -1 for no command of these. */
int fzn_cli_task(fzn_rpc_t *c, const char *cmd, const char *name, char **words,
                 const char *(*called)(const char *key, char *out, size_t cap));

#endif /* FZN_CLI_TASK_CLI_H */
