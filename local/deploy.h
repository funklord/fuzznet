/*
 * AN ESTATE'S INVITE PUT IN PLACE OVER SSH, project.md secs 1894 and 1897, as steps: what to
 * run next, and what became of it. Whoever calls runs the commands -- the command line one
 * after another (`cli/deploy.h`), a window beside its event loop (`gui/devices_view.h`) --
 * so neither waits where it must not.
 *
 * For each user on a machine this user has ssh keys to: the one ssh logs in as, then each
 * named one it becomes there by sudo with no password. Asked first whether a store is there
 * already, and one that is is left alone, whatever estate it is of. Otherwise the running
 * node makes an invite it keeps until it is used (`add invite kept for MACHINE`, a month,
 * for the machine as it calls itself: asked from another, it waits on a person here), and
 * its text goes over ssh into that user's `$XDG_DATA_HOME/fuzznet/join`
 * (`~/.local/share/fuzznet`), nothing but that user able to read it. The program's first
 * start there makes its own keys and joins by it: the keys are never anywhere but on that
 * machine, so whoever ran this holds no way into it (the holder, 2026-12-18). An invite
 * that did not get there is ended again.
 *
 * NO MORE THAN THAT (the holder, 2026-12-18): nothing is installed or started there, and no
 * user is reached but by ssh's own login and `sudo -n`.
 *
 * ssh runs in BatchMode, so it asks nothing; a user and a machine are letters, digits and
 * `._@:-`, never starting with `-`, and the scripts run there hold nothing typed here.
 */
#ifndef FZN_LOCAL_DEPLOY_H
#define FZN_LOCAL_DEPLOY_H

#include <stddef.h>

#include "rpc.h"

#define FZN_DEPLOY_WORD_MAX 120u
#define FZN_DEPLOY_USERS_MAX 16u
#define FZN_DEPLOY_ARGS_MAX 9u
#define FZN_DEPLOY_OUT_MAX 8192u

typedef enum fzn_deploy_what {
	FZN_DEPLOY_PLACED = 1,   /* the invite is there; `detail` the directory */
	FZN_DEPLOY_HAS_STORE,    /* left alone; `detail` the store's directory */
	FZN_DEPLOY_NO_SUDO,      /* left alone: sudo there would ask a password */
	FZN_DEPLOY_UNREACHED,    /* ssh did not reach it, or was not let in */
	FZN_DEPLOY_NO_INVITE,    /* this node made none; `detail` its words */
	FZN_DEPLOY_NOT_PLACED,   /* made, not put in place, and ended again */
	FZN_DEPLOY_STRANGE       /* that machine said something else; `detail` it */
} fzn_deploy_what_t;

typedef struct fzn_deploy {
	char at[FZN_DEPLOY_WORD_MAX + 1u];
	char users[FZN_DEPLOY_USERS_MAX][FZN_DEPLOY_WORD_MAX + 1u];
	size_t count;     /* of `users` */
	size_t next;      /* 0 the one ssh logs in as, then `users` */
	int placing;      /* the invite is made, and goes there now */
	int over;         /* nothing more is worth trying */
	char cmd[1400];
	char code[256];
	const char *argv[FZN_DEPLOY_ARGS_MAX];
} fzn_deploy_t;

/* WHAT BECAME OF ONE USER. `user` "" for the one ssh logs in as. */
typedef struct fzn_deploy_one {
	fzn_deploy_what_t what;
	char user[FZN_DEPLOY_WORD_MAX + 1u];
	char detail[256];
} fzn_deploy_one_t;

/* BEGUN: `at` USER@MACHINE or MACHINE, `users` those to become by sudo there, apart by
 * commas or spaces, or NULL. 1, or 0 for a machine out of shape and -1 for a user. */
int fzn_deploy_begin(fzn_deploy_t *d, const char *at, const char *users);

/* WHAT TO RUN NOW: `argv` ending in NULL, `argv[0]` to be looked for in PATH, and what its
 * input is, or NULL for none. 0 when there is nothing more. Good until the next call. */
int fzn_deploy_next(fzn_deploy_t *d, const char *const **argv, const char **input);

/* AND WHAT CAME OF IT: `status` its exit status, -1 where it did not run or was stopped;
 * `out` what it wrote. 1 with `*one` when that settles a user, 0 to go on with the next
 * step. Asks the node on `c` for the invite, and to end one that did not get there. */
int fzn_deploy_took(fzn_deploy_t *d, fzn_rpc_t *c, int status, const char *out, fzn_deploy_one_t *one);

/* GIVEN UP: an invite made and not known to be in place is ended. */
void fzn_deploy_stop(fzn_deploy_t *d, fzn_rpc_t *c);

#endif /* FZN_LOCAL_DEPLOY_H */
