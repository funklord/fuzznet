/* See rule.h. */

#include "rule.h"

#include <stdio.h>
#include <string.h>

#include "../local/escape.h"

static const char *const LEVELS[] = { "nothing", "look", "use", "manage" };
static const char EVERYTHING[] = "everything", ALL[] = "all", UNTIL[] = "until=", STILL[] = "still";

const char *fzn_rule_level_word(fzn_rule_level_t level)
{
	return (unsigned)level < sizeof(LEVELS) / sizeof(LEVELS[0]) ? LEVELS[level] : LEVELS[0];
}

/* THE NEXT WORD, after exactly one space but for the first. 0 at the end, or with none. */
static int word(const uint8_t *value, size_t len, size_t *at, const uint8_t **w, size_t *n)
{
	size_t i = *at;

	if (i) {
		if (i >= len || value[i] != ' ')
			return 0;
		i++;
	}
	*w = value + i;
	for (*n = 0; i < len && value[i] != ' '; i++)
		(*n)++;
	*at = i;
	return *n > 0u;
}

static int is(const uint8_t *w, size_t n, const char *text)
{
	return strlen(text) == n && memcmp(w, text, n) == 0;
}

static int machines_read(const uint8_t *w, size_t n, fzn_rule_t *out)
{
	size_t i;

	if (is(w, n, ALL))
		return 1;
	for (;;) {
		char *const m = out->machines[out->machine_count];

		if (n < FZN_RULE_MACHINE_LEN || out->machine_count == FZN_RULE_MACHINES_MAX)
			return 0;
		for (i = 0; i < FZN_RULE_MACHINE_LEN; i++) {
			if (!((w[i] >= '0' && w[i] <= '9') || (w[i] >= 'a' && w[i] <= 'f')))
				return 0;
			m[i] = (char)w[i];
		}
		m[i] = '\0';
		out->machine_count++;
		if (n == FZN_RULE_MACHINE_LEN)
			return 1;
		if (w[FZN_RULE_MACHINE_LEN] != ',')
			return 0;
		w += FZN_RULE_MACHINE_LEN + 1u;
		n -= FZN_RULE_MACHINE_LEN + 1u;
	}
}

static int until_read(const uint8_t *w, size_t n, uint64_t *out)
{
	size_t i;

	if (!n || n > 12u)
		return 0;
	for (i = 0, *out = 0; i < n; i++) {
		if (w[i] < '0' || w[i] > '9')
			return 0;
		*out = *out * 10u + (uint64_t)(w[i] - '0');
	}
	return *out != 0u;
}

const char *fzn_rule_read(const uint8_t *value, size_t len, fzn_rule_t *out)
{
	const uint8_t *w = NULL;
	const char *colon;
	uint8_t who[FZN_AUTH_PRINCIPAL_MAX];
	size_t at = 0, n = 0, got = 0, i;

	if (!value || !out)
		return "no rule";
	memset(out, 0, sizeof(*out));
	if (!word(value, len, &at, &w, &n))
		return "a rule is [still] LEVEL WHAT WHERE [until=SECONDS] WHO";
	/* AN EXCEPTION to what a `nothing` rule takes away, sec 1935. */
	if (is(w, n, STILL)) {
		out->still = 1;
		if (!word(value, len, &at, &w, &n))
			return "a rule is [still] LEVEL WHAT WHERE [until=SECONDS] WHO";
	}
	for (i = FZN_RULE_NOTHING; i <= FZN_RULE_MANAGE && !is(w, n, LEVELS[i]); i++)
		;
	if (i > FZN_RULE_MANAGE)
		return "a rule's level is nothing, look, use or manage";
	out->level = (fzn_rule_level_t)i;
	out->denies = i == FZN_RULE_NOTHING;
	if (out->still && out->denies)
		return "a still rule gives: look, use or manage";
	if (!word(value, len, &at, &w, &n)
	    || (!is(w, n, EVERYTHING) && (n > FZN_PERMIT_SUBJECT_MAX || !fzn_node_permit_subject_ok((const char *)w, n))))
		return "a rule is of everything, or of one subject that may be granted";
	if (!is(w, n, EVERYTHING))
		memcpy(out->what, w, n);
	if (!word(value, len, &at, &w, &n) || !machines_read(w, n, out))
		return "a rule holds on all, or on up to eight machines by their sixteen digits, apart by commas";
	if (!word(value, len, &at, &w, &n))
		return "a rule ends with who it is for";
	if (n > sizeof(UNTIL) - 1u && memcmp(w, UNTIL, sizeof(UNTIL) - 1u) == 0) {
		if (!until_read(w + sizeof(UNTIL) - 1u, n - (sizeof(UNTIL) - 1u), &out->until_s))
			return "a rule's end is until= and seconds since 1970";
		if (!word(value, len, &at, &w, &n))
			return "a rule ends with who it is for";
	}
	if (at != len || !fzn_unescape(w, n, who, sizeof(who), &got) || !got || memchr(who, '\0', got))
		return "a rule is for one principal, as login:alice or fuzznet:KEY";
	memcpy(out->who, who, got);
	colon = strchr(out->who, ':');
	if (!colon || colon == out->who || !colon[1])
		return "a rule is for one principal, as login:alice or fuzznet:KEY";
	if (strncmp(out->who, FZN_RULE_GROUP_WHO, sizeof(FZN_RULE_GROUP_WHO) - 1u) == 0
	    && !fzn_rule_group_name_ok(out->who + sizeof(FZN_RULE_GROUP_WHO) - 1u, strlen(out->who) - (sizeof(FZN_RULE_GROUP_WHO) - 1u)))
		return "a group is named by 1 to 32 of a-z, 0-9 and -";
	if (strncmp(out->who, FZN_RULE_MACHINE_WHO, sizeof(FZN_RULE_MACHINE_WHO) - 1u) == 0 && strcmp(out->who, FZN_RULE_MACHINES_WHO) != 0) {
		const char *const m = out->who + sizeof(FZN_RULE_MACHINE_WHO) - 1u;

		for (i = 0; i < FZN_RULE_MACHINE_LEN && ((m[i] >= '0' && m[i] <= '9') || (m[i] >= 'a' && m[i] <= 'f')); i++)
			;
		if (i != FZN_RULE_MACHINE_LEN || m[i])
			return "a rule for a machine names it by its sixteen digits, or is for machine:all";
	}
	return NULL;
}

size_t fzn_rule_write(const fzn_rule_t *rule, char *out, size_t cap)
{
	char until[32] = "", where[FZN_RULE_MACHINES_MAX * (FZN_RULE_MACHINE_LEN + 1u)] = "all";
	fzn_rule_t back;
	size_t i, n = 0, wrote = 0;
	int head;

	if (!rule || !out || rule->machine_count > FZN_RULE_MACHINES_MAX)
		return 0;
	for (i = 0; i < rule->machine_count; i++)
		n += (size_t)snprintf(where + n, sizeof(where) - n, "%s%s", i ? "," : "", rule->machines[i]);
	if (rule->until_s)
		(void)snprintf(until, sizeof(until), "%s%llu ", UNTIL, (unsigned long long)rule->until_s);
	head = snprintf(out, cap, "%s%s %s %s %s", rule->still ? "still " : "", fzn_rule_level_word(rule->level),
	                rule->what[0] ? rule->what : EVERYTHING, where, until);
	if (head < 0 || (size_t)head >= cap
	    || fzn_escape((const uint8_t *)rule->who, strlen(rule->who), out + head, cap - (size_t)head, &wrote) != strlen(rule->who))
		return 0;
	/* ONLY WHAT READS AGAIN. */
	return fzn_rule_read((const uint8_t *)out, (size_t)head + wrote, &back) ? 0u : (size_t)head + wrote;
}

int fzn_rule_here(const fzn_rule_t *rule, const char *machine, uint64_t now_s)
{
	size_t i;

	if (!rule || (!rule->level && !rule->denies) || (rule->until_s && now_s >= rule->until_s))
		return 0;
	for (i = 0; machine && i < rule->machine_count; i++)
		if (memcmp(rule->machines[i], machine, FZN_RULE_MACHINE_LEN) == 0)
			return 1;
	return rule->machine_count == 0u;
}

int fzn_rule_group_name_ok(const char *name, size_t len)
{
	size_t i;

	for (i = 0; name && i < len && ((name[i] >= 'a' && name[i] <= 'z') || (name[i] >= '0' && name[i] <= '9') || name[i] == '-'); i++)
		;
	return name && len && len <= FZN_RULE_GROUP_MAX && i == len;
}

const char *fzn_rule_member_read(const uint8_t *value, size_t len, char group[FZN_RULE_GROUP_MAX + 1u],
                                 char who[FZN_AUTH_PRINCIPAL_MAX + 1u])
{
	const uint8_t *space = value ? memchr(value, ' ', len) : NULL;
	const char *colon;
	size_t n, got = 0;

	if (!space || !fzn_rule_group_name_ok((const char *)value, (size_t)(space - value)))
		return "a member is GROUP WHO, the group by 1 to 32 of a-z, 0-9 and -";
	n = (size_t)(space - value);
	memcpy(group, value, n);
	group[n] = '\0';
	if (!fzn_unescape(space + 1, len - n - 1u, (uint8_t *)who, FZN_AUTH_PRINCIPAL_MAX, &got) || !got || memchr(who, '\0', got)
	    || memchr(space + 1, ' ', len - n - 1u))
		return "a member is one principal, as login:alice, fuzznet:KEY or machine:DIGITS";
	who[got] = '\0';
	colon = strchr(who, ':');
	if (!colon || colon == who || !colon[1] || !strncmp(who, FZN_RULE_GROUP_WHO, sizeof(FZN_RULE_GROUP_WHO) - 1u))
		return "a member is one principal, and not a group";
	return NULL;
}

/* THE GROUPS' MEMBERS, while a decision is made: set by `fzn_rule_decide_in`. */
static int (*in_group_now)(void *ctx, const char *group, const char *who);
static void *in_group_ctx;

/* WHETHER A RULE IS FOR `who`: by name, `machine:all` for any machine, or a group they are in. */
static int rule_for(const fzn_rule_t *rule, const char *who)
{
	return strcmp(rule->who, who) == 0
	       || (strcmp(rule->who, FZN_RULE_MACHINES_WHO) == 0 && strncmp(who, FZN_RULE_MACHINE_WHO, sizeof(FZN_RULE_MACHINE_WHO) - 1u) == 0)
	       || (in_group_now && strncmp(rule->who, FZN_RULE_GROUP_WHO, sizeof(FZN_RULE_GROUP_WHO) - 1u) == 0
	           && in_group_now(in_group_ctx, rule->who + sizeof(FZN_RULE_GROUP_WHO) - 1u, who));
}

fzn_rule_level_t fzn_rule_gives(const fzn_rule_t *rule, const char *who, const char *what)
{
	return rule && !rule->denies && who && what && rule_for(rule, who) && (!rule->what[0] || strcmp(rule->what, what) == 0)
	               ? rule->level
	               : FZN_RULE_NOTHING;
}

int fzn_rule_denies(const fzn_rule_t *rule, const char *who, const char *what)
{
	/* A SUBJECT TAKEN AWAY is one less of everything, so asked of everything it holds. */
	return rule && rule->denies && who && what && rule_for(rule, who) && (!rule->what[0] || !what[0] || strcmp(rule->what, what) == 0);
}

int fzn_rule_default_read(const uint8_t *value, size_t len)
{
	return !value                                           ? -2
	       : is(value, len, "allow")                        ? 1
	       : is(value, len, "deny")                         ? 0
	       : is(value, len, FZN_RULE_DEFAULT_MACHINE)       ? -1
	                                                        : -2;
}

fzn_rule_level_t fzn_rule_decide_in(const fzn_rule_t *rules, size_t n, size_t stride, int allow, const char *machine,
                                    uint64_t now_s, const char *who, const char *what, size_t *which,
                                    int (*in_group)(void *ctx, const char *group, const char *who), void *ctx)
{
	fzn_rule_level_t level;

	in_group_now = in_group;
	in_group_ctx = ctx;
	level = fzn_rule_decide(rules, n, stride, allow, machine, now_s, who, what, which);
	in_group_now = NULL;
	in_group_ctx = NULL;
	return level;
}

fzn_rule_level_t fzn_rule_decide(const fzn_rule_t *rules, size_t n, size_t stride, int allow, const char *machine,
                                 uint64_t now_s, const char *who, const char *what, size_t *which)
{
	fzn_rule_level_t most = allow > 0 ? FZN_RULE_MANAGE : FZN_RULE_NOTHING, over = FZN_RULE_NOTHING, gives;
	size_t i, denied = SIZE_MAX, still = SIZE_MAX;
	const fzn_rule_t *r;

	if (which)
		*which = SIZE_MAX;
	for (i = 0; i < n; i++) {
		r = (const fzn_rule_t *)(const void *)((const char *)rules + i * stride);
		if (!fzn_rule_here(r, machine, now_s))
			continue;
		if (denied == SIZE_MAX && fzn_rule_denies(r, who, what))
			denied = i;
		if (r->still && (gives = fzn_rule_gives(r, who, what)) > over) {
			over = gives;
			still = i;
		}
	}
	/* TAKEN AWAY, but for what an exception to it gives back, sec 1935. */
	if (denied != SIZE_MAX) {
		if (which)
			*which = still != SIZE_MAX ? still : denied;
		return over;
	}
	for (i = 0; allow <= 0 && i < n; i++) {
		r = (const fzn_rule_t *)(const void *)((const char *)rules + i * stride);
		if (fzn_rule_here(r, machine, now_s) && (gives = fzn_rule_gives(r, who, what)) > most) {
			most = gives;
			if (which)
				*which = i;
		}
	}
	return most;
}

/* SOMEBODY WHO STILL MANAGES EVERYTHING at a machine no rule names: one of those a rule for
 * all gives it, or, where everything is allowed, somebody no rule names. A person: a machine
 * kept is no way back in for anybody. */
int fzn_rule_kept_in(const fzn_rule_t *rules, size_t n, size_t stride, int allow, uint64_t now_s,
                     int (*in_group)(void *ctx, const char *group, const char *who), void *ctx, const char *const *members,
                     size_t n_members)
{
	size_t i;
	int kept = 0;

	in_group_now = in_group;
	in_group_ctx = ctx;
	kept = fzn_rule_kept(rules, n, stride, allow, now_s);
	/* AND ONE KEPT BY A GROUP: each member asked as themselves. */
	for (i = 0; !kept && i < n_members; i++)
		kept = members[i] && strncmp(members[i], FZN_RULE_MACHINE_WHO, sizeof(FZN_RULE_MACHINE_WHO) - 1u) != 0
		       && fzn_rule_decide(rules, n, stride, allow, NULL, now_s, members[i], "", NULL) == FZN_RULE_MANAGE;
	in_group_now = NULL;
	in_group_ctx = NULL;
	return kept;
}

int fzn_rule_kept(const fzn_rule_t *rules, size_t n, size_t stride, int allow, uint64_t now_s)
{
	const fzn_rule_t *r;
	size_t i;

	if (allow > 0 && fzn_rule_decide(rules, n, stride, allow, NULL, now_s, "nobody:named", "", NULL) == FZN_RULE_MANAGE)
		return 1;
	for (i = 0; i < n; i++) {
		r = (const fzn_rule_t *)(const void *)((const char *)rules + i * stride);
		if (!r->denies && r->level == FZN_RULE_MANAGE && !r->what[0]
		    && strncmp(r->who, FZN_RULE_MACHINE_WHO, sizeof(FZN_RULE_MACHINE_WHO) - 1u) != 0
		    && strncmp(r->who, FZN_RULE_GROUP_WHO, sizeof(FZN_RULE_GROUP_WHO) - 1u) != 0
		    && fzn_rule_decide(rules, n, stride, allow, NULL, now_s, r->who, "", NULL) == FZN_RULE_MANAGE)
			return 1;
	}
	return 0;
}
