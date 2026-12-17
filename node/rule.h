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
 * RULES ONLY ADD: none takes away what another gives, or what a machine's own settings
 * give (`visit/admin`, `visit/permit/`), and the most that any gives is what holds. So one
 * rule answers why somebody may, and no rule why they may not. A rule is the estate's: who
 * wrote it may go and it stays.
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

typedef enum fzn_rule_level { FZN_RULE_NOTHING = 0, FZN_RULE_LOOK = 1, FZN_RULE_USE = 2, FZN_RULE_MANAGE = 3 } fzn_rule_level_t;

typedef struct fzn_rule {
	fzn_rule_level_t level;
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

const char *fzn_rule_level_word(fzn_rule_level_t level);

#endif /* FZN_NODE_RULE_H */
