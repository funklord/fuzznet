/*
 * AN ESTATE'S CREDENTIALS PUT IN PLACE OVER SSH, project.md sec 1894: for a user on a
 * machine this user has ssh keys to, and for each user that one may become by sudo with
 * no password, what lets a fuzznet program installed there later join this estate by
 * itself at its first start, with nobody to join it by hand.
 *
 * For each user: asked first whether a store is there already, and one that is is left
 * alone, whatever estate it is of. Otherwise the running node makes an invite it keeps
 * until it is used (`add invite kept for MACHINE`, a month, for the machine as it calls
 * itself: asked from another, it waits on `grant invite` here), and its text goes over ssh into that
 * user's `$XDG_DATA_HOME/fuzznet/join` (`~/.local/share/fuzznet`), nothing but that user
 * able to read it. The program's first start there makes its own keys and joins by it: the
 * keys are never anywhere but on that machine, so whoever ran this holds no way into it
 * (the holder, 2026-12-18). A user sudo would ask a password of is left alone and said so.
 *
 * NO MORE THAN THAT (the holder, 2026-12-18): nothing is installed or started there, and
 * no user is reached but by ssh's own login and `sudo -n`.
 *
 * ssh runs in BatchMode, so it asks nothing; a user and a machine are letters, digits and
 * `._@:-`, never starting with `-`, and the scripts run there hold nothing typed here.
 */
#ifndef FZN_CLI_DEPLOY_H
#define FZN_CLI_DEPLOY_H

#include <stdio.h>

#include "../local/rpc.h"

/* `at` USER@HOST (or HOST); `users` those to become by sudo there, apart by commas, or
 * NULL. 0 where each was given a store, 2 where one was left alone, 1 on a failure. Says
 * what became of each on `out`, and why not on `err`. */
int fzn_cli_deploy(fzn_rpc_t *c, const char *at, const char *users, FILE *out, FILE *err);

#endif /* FZN_CLI_DEPLOY_H */
