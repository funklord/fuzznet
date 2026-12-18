/* What somebody may do, said once for the estate: one line a rule, `visit/rule/ID` an estate
 * setting. project.md sec 1871, the first of sec 1858's language in what runs.
 *
 *     LEVEL WHAT WHERE [until=SECONDS] WHO
 *
 *     manage everything all fuzznet:HEX
 *     look   hostup     0123456789abcdef,fedcba9876543210 until=1796774400 login:alice
 *
 * LEVEL  look: what is. use: what anybody in the house does. manage: how it is set up.
 * WHAT   `everything`, or one subject of a visitor's grant (`node/permit.h`): a verb's, or
 *        the name of a program's procedure.
 * WHERE  `all`, or machines by their `host/machine`, apart by commas.
 * WHO    a principal, as they log in: a space, `%` and control bytes as %XX.
 *
 * FROM EITHER END, sec 1888: the estate's `visit/default` is `deny`, where rules add, or
 * `allow`, where everything is let and rules of the level `nothing` take away; neither set,
 * an estate is as it was before, and rules only add. A `nothing` rule wins over any that
 * gives, in both, so one rule still answers why: the widest that gives, or the one that took
 * it away. Somebody must still manage everything when the estate says either: see
 * `fzn_rule_kept`, which is what lets an estate start with everything let and close it,
 * keeping the one exception first.
 *
 * WHO is a principal as they log in, or a machine as `machine:` and its `host/machine`, or
 * `machine:all` for every one of the estate's machines, or `group:NAME`, those the estate's
 * settings `visit/member/ID` say are in it, one a setting: `GROUP WHO` (sec 1892). A group
 * holds no group.
 *
 * What rules give adds to what a machine's own settings give (`visit/admin`,
 * `visit/permit/`). A rule is the estate's: who wrote it may go and it stays.
 *
 * ONE THAT DOES NOT READ gives nobody anything. Reads, and keeps nothing.
 */
#ifndef FZN_NODE_RULE_H
#define FZN_NODE_RULE_H

#include <stddef.h>
#include <stdint.h>

#include "auth.h"
#include "permit.h"

#define FZN_RULE_KEY_PREFIX "visit/rule/"
#define FZN_RULE_ID_LEN 8u /* hex digits after it */
#define FZN_RULE_MACHINE_LEN 16u
#define FZN_RULE_MACHINES_MAX 8u
#define FZN_RULE_DEFAULT_KEY "visit/default"
#define FZN_RULE_MACHINE_WHO "machine:"
#define FZN_RULE_MACHINES_WHO "machine:all"
#define FZN_RULE_GROUP_WHO "group:"
#define FZN_RULE_GROUP_MAX 32u
#define FZN_RULE_MEMBER_KEY_PREFIX "visit/member/"

typedef enum fzn_rule_level { FZN_RULE_NOTHING = 0, FZN_RULE_LOOK = 1, FZN_RULE_USE = 2, FZN_RULE_MANAGE = 3 } fzn_rule_level_t;

typedef struct fzn_rule {
	fzn_rule_level_t level;
	int denies; /* a `nothing` rule: takes away */
	char what[FZN_PERMIT_SUBJECT_MAX + 1u]; /* "" for everything */
	char machines[FZN_RULE_MACHINES_MAX][FZN_RULE_MACHINE_LEN + 1u];
	size_t machine_count; /* 0 for all */
	uint64_t until_s;     /* since 1970; 0 for no end */
	char who[FZN_AUTH_PRINCIPAL_MAX + 1u];
} fzn_rule_t;

/* NULL with `value` read into `out`, or why it is no rule: the schema's check too. */
const char *fzn_rule_read(const uint8_t *value, size_t len, fzn_rule_t *out);
/* AND BACK into `out`: its length, 0 for one that is no rule or does not fit. */
size_t fzn_rule_write(const fzn_rule_t *rule, char *out, size_t cap);

/* WHETHER IT REACHES this machine now: `machine` its 16 digits, NULL where it has none,
 * which only a rule for all reaches. */
int fzn_rule_here(const fzn_rule_t *rule, const char *machine, uint64_t now_s);
/* WHAT IT GIVES `who` of `what` where it reaches; `what` "" asks of everything. */
fzn_rule_level_t fzn_rule_gives(const fzn_rule_t *rule, const char *who, const char *what);

/* WHETHER A `nothing` RULE TAKES `what` AWAY FROM `who`; taking one subject takes away
 * everything, asked of everything. */
int fzn_rule_denies(const fzn_rule_t *rule, const char *who, const char *what);

const char *fzn_rule_level_word(fzn_rule_level_t level);

/* THE ESTATE'S `visit/default`: 1 allow, 0 deny, -1 neither. */
int fzn_rule_default_read(const uint8_t *value, size_t len);

/* WHAT `who` MAY DO OF `what` at `machine` by `n` rules `stride` bytes apart and the default
 * (`allow` 1, 0 deny, -1 not said, which is deny): a `nothing` rule that reaches gives nothing;
 * else the default allowing gives everything; else the most a rule gives. `which` is set to
 * the index of the rule that said so, or SIZE_MAX for the default. */
fzn_rule_level_t fzn_rule_decide(const fzn_rule_t *rules, size_t n, size_t stride, int allow, const char *machine,
                                 uint64_t now_s, const char *who, const char *what, size_t *which);

/* THE SAME, with groups: `in_group` says whether `who` is in `group`, as the estate's members
 * say. */
fzn_rule_level_t fzn_rule_decide_in(const fzn_rule_t *rules, size_t n, size_t stride, int allow, const char *machine,
                                    uint64_t now_s, const char *who, const char *what, size_t *which,
                                    int (*in_group)(void *ctx, const char *group, const char *who), void *ctx);

/* A GROUP'S NAME: 1 to 32 of a-z, 0-9 and `-`. */
int fzn_rule_group_name_ok(const char *name, size_t len);
/* ONE MEMBER, `GROUP WHO`, WHO escaped as in a rule: NULL with both read, or why not. */
const char *fzn_rule_member_read(const uint8_t *value, size_t len, char group[FZN_RULE_GROUP_MAX + 1u],
                                 char who[FZN_AUTH_PRINCIPAL_MAX + 1u]);

/* WHETHER SOMEBODY still manages everything at a machine no rule names, by these rules and
 * this default: what an estate may not be left without, sec 1888. */
int fzn_rule_kept(const fzn_rule_t *rules, size_t n, size_t stride, int allow, uint64_t now_s);
/* AND WITH GROUPS, `members` every principal some group holds, asked each as themselves. */
int fzn_rule_kept_in(const fzn_rule_t *rules, size_t n, size_t stride, int allow, uint64_t now_s,
                     int (*in_group)(void *ctx, const char *group, const char *who), void *ctx, const char *const *members,
                     size_t n_members);

#endif /* FZN_NODE_RULE_H */
