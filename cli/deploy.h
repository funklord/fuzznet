/* `fuzznet deploy`: an estate's invite put in place over ssh, project.md sec 1894, the steps
 * being `local/deploy.h`'s, run here one after another. */
#ifndef FZN_CLI_DEPLOY_H
#define FZN_CLI_DEPLOY_H

#include <stdio.h>

#include "../local/rpc.h"

/* `at` USER@HOST (or HOST); `users` those to become by sudo there, apart by commas, or
 * NULL. 0 where each was given a store, 2 where one was left alone, 1 on a failure. Says
 * what became of each on `out`, and why not on `err`. */
int fzn_cli_deploy(fzn_rpc_t *c, const char *at, const char *users, FILE *out, FILE *err);

#endif /* FZN_CLI_DEPLOY_H */
