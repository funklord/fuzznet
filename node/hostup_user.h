/*
 * HOSTUP FOR A MACHINE'S OWN USERS, project.md sec 1944: the procedure a program that serves a
 * machine's node (netcfgd, diskcfgd, any to come) offers the people logged in to that machine,
 * who are no members of its estate and so have none of the node's verbs. Each program carried
 * a copy and the copies drifted (netcfgd's note of 2026-12-23); this is the one.
 *
 *     hold MACHINE SECONDS [WHY]   held 1 to 604800 s, as `NAME-UID_WHY`
 *     release MACHINE [WHY]        that hold let go
 *     on MACHINE, off MACHINE      the plain switch (sec 1827)
 *     get MACHINE                  as `get hostup`
 *     list [FROM]                  as `list hostup`, each row with the two hosts' names after it
 *
 * MACHINE is `self`, a host's name, or the start of its key, four hex digits or more: a start
 * shorter than fuzznet's sixteen is made whole among the estate's hosts, and one two hosts
 * share is refused rather than chosen between, as a hold may wake a machine.
 *
 * WHO MAY is the serving program's: `may` is asked with the kind and whether the machine is
 * another, and answers NULL for yes or the sentence of its refusal. The tag is made from the
 * caller's uid, name and number both, so `a.b` and `a_b`, `Root` and `root`, are not one owner
 * who could let another's hold go (diskcfgd's review, 2026-12-14).
 *
 * The answer ends at its last word: a reader comparing "ok" read "ok\n" as a refusal.
 */
#ifndef FZN_NODE_HOSTUP_USER_H
#define FZN_NODE_HOSTUP_USER_H

#include <stddef.h>
#include <sys/types.h>

typedef enum fzn_hostup_user_kind {
	FZN_HOSTUP_USER_READ = 0, /* get, list */
	FZN_HOSTUP_USER_HOLD = 1, /* hold, release, on */
	FZN_HOSTUP_USER_OFF = 2   /* off: a machine nothing holds may be somebody's at its keyboard */
} fzn_hostup_user_kind_t;

/* NULL to let it be, or why not, in a sentence the caller is shown. */
typedef const char *(*fzn_hostup_user_may_t)(void *ctx, fzn_hostup_user_kind_t kind, int other_machine);

/* One of the node's lines asked, `said` its answer: the length, 0 for none. */
typedef size_t (*fzn_hostup_user_ask_t)(void *ctx, const char *line, char *said, size_t cap);

/* THE ANSWER to `line`, `len` bytes, from the user `uid`, into `reply`: its length, the line end
 * stripped. Over `ask`, the node's own verbs. */
size_t fzn_hostup_user(const char *line, size_t len, uid_t uid, fzn_hostup_user_may_t may, void *may_ctx,
                       fzn_hostup_user_ask_t ask, void *ask_ctx, char *reply, size_t cap);

#endif
