/* rule_test -- an estate's rule as a line: what reads, what it gives and where. */
#include "../rule.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, ...)                                                               \
	do {                                                                           \
		checks++;                                                              \
		if (!(cond)) {                                                         \
			failures++;                                                    \
			fprintf(stderr, "  FAIL rule_test.c:%d: ", __LINE__);          \
			fprintf(stderr, __VA_ARGS__);                                  \
			fprintf(stderr, "\n");                                         \
		}                                                                      \
	} while (0)

#define ONE "0123456789abcdef"
#define TWO "fedcba9876543210"

static int in_admins(void *ctx, const char *group, const char *who)
{
	const char *const *in = ctx;

	return !strcmp(group, "admins") && (!strcmp(who, in[0]) || !strcmp(who, in[1]));
}

static const char *read_one(const char *line, fzn_rule_t *r)
{
	return fzn_rule_read((const uint8_t *)line, strlen(line), r);
}

int main(void)
{
	static const char *const WRONG[] = {
		"", "manage", "manage everything", "manage everything all", "rule everything all login:a", "look root all login:a",
		"look everything all alice", "look everything all :a", "look everything all login:", "look  everything all login:a",
		"look everything all login:a ", " look everything all login:a", "look everything here login:a", "look everything " ONE "x login:a",
		"look everything " ONE ", login:a", "look everything 0123456789ABCDEF login:a", "look everything all until= login:a",
		"look everything all until=0 login:a", "look everything all until=12x login:a", "look everything all until=5",
		"look everything all login:a login:b", "look everything all login:a%2", "look everything all login:a%00b",
		"look everything " ONE "," ONE "," ONE "," ONE "," ONE "," ONE "," ONE "," ONE "," ONE " login:a",
		"look everything all machine:" ONE "0", "look everything all machine:0123", "look everything all machine:ALL",
		"none everything all login:a"
	};
	static const char *const ESTATE[] = {
		"manage everything all login:alice", "nothing hostup all login:alice", "look everything all machine:all",
		"nothing everything " ONE " machine:" TWO, "manage everything " TWO " login:bob"
	};
	fzn_rule_t rules[5];
	char line[FZN_SETTING_VALUE_MAX + 1u];
	fzn_rule_t r;
	size_t i, n;

	for (i = 0; i < sizeof(WRONG) / sizeof(WRONG[0]); i++)
		CHECK(read_one(WRONG[i], &r) != NULL, "'%s' is taken for a rule", WRONG[i]);

	CHECK(!read_one("manage everything all login:alice", &r) && r.level == FZN_RULE_MANAGE && !r.what[0] && !r.machine_count && !r.until_s
	              && !strcmp(r.who, "login:alice"),
	      "the plainest rule does not read");
	CHECK(fzn_rule_gives(&r, "login:alice", "hostup") == FZN_RULE_MANAGE && fzn_rule_gives(&r, "login:alice", "") == FZN_RULE_MANAGE
	              && !fzn_rule_gives(&r, "login:alic", "hostup") && !fzn_rule_gives(&r, "login:bob", "") && fzn_rule_here(&r, NULL, 1u)
	              && fzn_rule_here(&r, ONE, 1u),
	      "managing everything is not that, or is somebody else's");

	/* ONE SUBJECT, two machines and an end: and nothing beside them. */
	CHECK(!read_one("use object " ONE "," TWO " until=1000 login:al%20ice", &r) && r.level == FZN_RULE_USE && r.machine_count == 2u
	              && !strcmp(r.who, "login:al ice") && !strcmp(r.machines[1], TWO),
	      "a rule with everything said does not read");
	CHECK(fzn_rule_gives(&r, "login:al ice", "object") == FZN_RULE_USE && !fzn_rule_gives(&r, "login:al ice", "login")
	              && !fzn_rule_gives(&r, "login:al ice", ""),
	      "a rule of one subject gives another, or everything");
	CHECK(fzn_rule_here(&r, TWO, 999u) && !fzn_rule_here(&r, TWO, 1000u) && !fzn_rule_here(&r, "0123456789abcdee", 5u) && !fzn_rule_here(&r, NULL, 5u),
	      "a rule holds past its end, or at a machine it does not name");
	n = fzn_rule_write(&r, line, sizeof(line));
	CHECK(n == strlen("use object " ONE "," TWO " until=1000 login:al%20ice") && !memcmp(line, "use object " ONE "," TWO " until=1000 login:al%20ice", n),
	      "a rule is not written as it was read: %.*s", (int)n, line);
	CHECK(!fzn_rule_write(&r, line, 20u), "a rule is written past its room");
	r.who[0] = '\0';
	CHECK(!fzn_rule_write(&r, line, sizeof(line)), "a rule for nobody is written");
	memset(&r, 0, sizeof(r));
	CHECK(!fzn_rule_here(&r, NULL, 1u), "no rule at all reaches a machine");

	/* FROM EITHER END, sec 1888. */
	for (i = 0; i < 5u; i++)
		CHECK(!read_one(ESTATE[i], &rules[i]), "'%s' does not read", ESTATE[i]);
	CHECK(rules[1].denies && !rules[0].denies && fzn_rule_here(&rules[1], NULL, 1u), "a nothing rule is not one that takes away");
	n = fzn_rule_write(&rules[3], line, sizeof(line));
	CHECK(n == strlen(ESTATE[3]) && !memcmp(line, ESTATE[3], n), "a nothing rule is not written as read");
	CHECK(fzn_rule_default_read((const uint8_t *)"allow", 5u) == 1 && fzn_rule_default_read((const uint8_t *)"deny", 4u) == 0
	              && fzn_rule_default_read((const uint8_t *)"machine", 7u) == -1 && fzn_rule_default_read((const uint8_t *)"al", 2u) == -2
	              && fzn_rule_default_read(NULL, 0u) == -2,
	      "the default reads wrong");
#define DECIDE(allow, at, who, what) fzn_rule_decide(rules, 5u, sizeof(rules[0]), allow, at, 1u, who, what, &i)
	CHECK(DECIDE(0, NULL, "login:alice", "root") == FZN_RULE_MANAGE && i == 0u, "denying, a rule that gives does not");
	CHECK(DECIDE(0, NULL, "login:alice", "hostup") == FZN_RULE_NOTHING && i == 1u, "one subject taken away is given");
	CHECK(DECIDE(0, NULL, "login:alice", "") == FZN_RULE_NOTHING, "taken one subject, everything is still managed");
	CHECK(DECIDE(0, NULL, "login:carol", "") == FZN_RULE_NOTHING && i == SIZE_MAX, "denying, one no rule names is let");
	CHECK(DECIDE(1, NULL, "login:carol", "") == FZN_RULE_MANAGE && i == SIZE_MAX, "allowing, one no rule names is not let");
	CHECK(DECIDE(-1, NULL, "login:carol", "") == FZN_RULE_NOTHING, "unsaid is not deny");
	CHECK(DECIDE(0, NULL, "machine:" ONE, "object") == FZN_RULE_LOOK && DECIDE(1, NULL, "machine:" ONE, "") == FZN_RULE_MANAGE,
	      "machine:all is not every machine");
	CHECK(DECIDE(1, ONE, "machine:" TWO, "") == FZN_RULE_NOTHING && DECIDE(1, TWO, "machine:" TWO, "") == FZN_RULE_MANAGE,
	      "a machine taken away somewhere is not, or everywhere");
	CHECK(DECIDE(0, TWO, "login:bob", "") == FZN_RULE_MANAGE && DECIDE(0, ONE, "login:bob", "") == FZN_RULE_NOTHING,
	      "a rule for one machine gives at another");
	CHECK(fzn_rule_kept(rules, 5u, sizeof(rules[0]), 1, 1u), "allowing, nobody is kept");
	CHECK(!fzn_rule_kept(rules, 5u, sizeof(rules[0]), 0, 1u), "denying, alice is kept though she is denied hostup, or bob by one machine");
	CHECK(fzn_rule_kept(rules, 1u, sizeof(rules[0]), 0, 1u), "denying, alice alone is not kept");
	CHECK(!fzn_rule_kept(rules + 2, 2u, sizeof(rules[0]), 0, 1u), "a machine is kept as somebody");
	(void)read_one("nothing everything all machine:all", &rules[2]);
	(void)read_one("nothing everything all login:alice", &rules[3]);
	CHECK(fzn_rule_kept(rules + 2, 1u, sizeof(rules[0]), 1, 1u), "allowing, taking every machine away leaves nobody");
	CHECK(!fzn_rule_kept(rules, 4u, sizeof(rules[0]), 0, 1u), "alice taken away is kept");

	/* AN EXCEPTION TO WHAT IS TAKEN AWAY, sec 1935: guests banned from everything, but hostup. */
	{
		static const char *const BANNED[] = { "nothing everything all login:guest", "still use hostup all login:guest",
			                              "use media all login:guest", "still look everything " ONE " login:guest" };
		fzn_rule_t b[4];

		for (i = 0; i < 4u; i++)
			CHECK(!read_one(BANNED[i], &b[i]), "'%s' does not read", BANNED[i]);
		CHECK(b[1].still && !b[1].denies && !b[2].still, "still is not read as an exception");
		n = fzn_rule_write(&b[1], line, sizeof(line));
		CHECK(n == strlen(BANNED[1]) && !memcmp(line, BANNED[1], n), "a still rule is not written as read");
		CHECK(read_one("still nothing everything all login:guest", &r) != NULL && read_one("still", &r) != NULL,
		      "a still rule that gives nothing reads");
#define BAN(n_, allow, at, what) fzn_rule_decide(b, n_, sizeof(b[0]), allow, at, 1u, "login:guest", what, &i)
		CHECK(BAN(3u, 1, NULL, "hostup") == FZN_RULE_USE && i == 1u, "allowing, the exception to a ban does not give");
		CHECK(BAN(3u, 1, NULL, "media") == FZN_RULE_NOTHING && i == 0u, "a rule that gives is over the ban, as only still is");
		CHECK(BAN(3u, 1, NULL, "") == FZN_RULE_NOTHING && i == 0u, "an exception of one subject gives everything");
		CHECK(BAN(3u, 0, NULL, "hostup") == FZN_RULE_USE && BAN(3u, 0, NULL, "media") == FZN_RULE_NOTHING,
		      "denying, the ban and its exception are not as allowing");
		CHECK(BAN(4u, 1, ONE, "media") == FZN_RULE_LOOK && i == 3u && BAN(4u, 1, TWO, "media") == FZN_RULE_NOTHING,
		      "an exception for one machine holds at another, or not at its own");
		CHECK(BAN(2u, 1, NULL, "hostup") == FZN_RULE_USE && fzn_rule_decide(b + 1, 1u, sizeof(b[0]), 1, NULL, 1u, "login:guest", "", &i)
		                                                    == FZN_RULE_MANAGE,
		      "allowing with no ban, a still rule takes away what it does not name");
#undef BAN
	}

	/* GROUPS, sec 1892. */
	{
		static const char *const ADMINS[] = { "login:carol", "machine:" ONE };
		char group[FZN_RULE_GROUP_MAX + 1u], who[FZN_AUTH_PRINCIPAL_MAX + 1u];
		fzn_rule_t g[2];
		const char *const members[] = { "login:carol" };

		CHECK(read_one("manage everything all group:Admins", &g[0]) != NULL && read_one("manage everything all group:", &g[0]) != NULL,
		      "a group of no name, or of capitals, reads");
		CHECK(!read_one("manage everything all group:admins", &g[0]) && !read_one("nothing hostup all group:admins", &g[1]),
		      "a rule for a group does not read");
		CHECK(!fzn_rule_member_read((const uint8_t *)"admins login:al%20ice", 21u, group, who) && !strcmp(group, "admins")
		              && !strcmp(who, "login:al ice"),
		      "a member does not read");
		CHECK(fzn_rule_member_read((const uint8_t *)"admins group:x", 14u, group, who) && fzn_rule_member_read((const uint8_t *)"admins", 6u, group, who)
		              && fzn_rule_member_read((const uint8_t *)"Admins login:a", 14u, group, who)
		              && fzn_rule_member_read((const uint8_t *)"admins login:a login:b", 22u, group, who),
		      "a member of a group in a group, of nobody, or of two reads");
#define IN(who_) fzn_rule_decide_in(g, 2u, sizeof(g[0]), 0, NULL, 1u, who_, "hostup", NULL, in_admins, (void *)ADMINS)
		CHECK(IN("login:carol") == FZN_RULE_NOTHING && fzn_rule_decide_in(g, 2u, sizeof(g[0]), 0, NULL, 1u, "login:carol", "root", NULL, in_admins, (void *)ADMINS) == FZN_RULE_MANAGE
		              && IN("login:dave") == FZN_RULE_NOTHING
		              && fzn_rule_decide(g, 2u, sizeof(g[0]), 0, NULL, 1u, "login:carol", "root", NULL) == FZN_RULE_NOTHING,
		      "a group's rules do not hold for its members alone");
		CHECK(fzn_rule_decide_in(g, 1u, sizeof(g[0]), 0, NULL, 1u, "machine:" ONE, "", NULL, in_admins, (void *)ADMINS) == FZN_RULE_MANAGE,
		      "a machine in a group is not");
		CHECK(!fzn_rule_kept(g, 1u, sizeof(g[0]), 0, 1u) && fzn_rule_kept_in(g, 1u, sizeof(g[0]), 0, 1u, in_admins, (void *)ADMINS, members, 1u)
		              && !fzn_rule_kept_in(g, 1u, sizeof(g[0]), 0, 1u, in_admins, (void *)ADMINS, ADMINS + 1, 1u),
		      "a person kept by a group is not, or a machine is");
	}
	printf("rule_test: %d checks, %d failure(s)\n", checks, failures);
	return failures != 0;
}
