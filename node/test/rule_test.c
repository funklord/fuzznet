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
		"look everything " ONE "," ONE "," ONE "," ONE "," ONE "," ONE "," ONE "," ONE "," ONE " login:a"
	};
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
	printf("rule_test: %d checks, %d failure(s)\n", checks, failures);
	return failures != 0;
}
