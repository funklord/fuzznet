/* client_test -- a client's list, as an app ships it and as a host keeps it. sec 1928. */
#include "../client.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                  \
	do {                                                                               \
		checks++;                                                                  \
		if (!(cond)) {                                                             \
			failures++;                                                        \
			fprintf(stderr, "  FAIL client_test.c:%d: %s\n", __LINE__, what);  \
		}                                                                          \
	} while (0)

static fzn_rule_level_t allows(const fzn_client_list_t *l, const char *name)
{
	return fzn_client_list_allows(l, (const uint8_t *)name, strlen(name));
}

static int refused(const char *text)
{
	fzn_client_list_t l;

	return fzn_client_list_read(text, strlen(text), &l) != NULL;
}

int main(void)
{
	static const char FILE_TEXT[] = "# what hydra asks of a host\n"
	                                "hydra\n"
	                                "  events:look   # the news\n"
	                                "  object\n"
	                                "\tline:manage\n";
	fzn_client_list_t l, back;
	char line[256];
	size_t n;
	int i;

	CHECK(!fzn_client_list_read(FILE_TEXT, strlen(FILE_TEXT), &l) && !strcmp(l.name, "hydra") && l.count == 3u,
	      "a list as a file beside the program does not read");
	CHECK(allows(&l, "events") == FZN_RULE_LOOK && allows(&l, "object") == FZN_RULE_USE && allows(&l, "line") == FZN_RULE_MANAGE,
	      "a level said, or none said, is not what is given");
	CHECK(allows(&l, "jobs") == FZN_RULE_NOTHING && allows(&l, "event") == FZN_RULE_NOTHING && allows(&l, "eventsx") == FZN_RULE_NOTHING,
	      "a procedure the list does not name is let");
	n = fzn_client_list_write(&l, line, sizeof(line));
	CHECK(n == strlen("hydra events:look object:use line:manage") && !strcmp(line, "hydra events:look object:use line:manage"),
	      "a list is not kept as one line");
	CHECK(!fzn_client_list_read(line, n, &back) && !memcmp(&l, &back, sizeof(l)), "a list kept does not read back the same");
	CHECK(!fzn_client_list_write(&l, line, n), "a list is written past its room");
	CHECK(!refused("beerssh"), "an app that calls nothing is refused");
	CHECK(refused("") && refused("  # nothing\n"), "a list with no name is taken");
	CHECK(refused("Hydra events") && refused("-x events") && refused("hydra- events"), "a name of other letters is taken");
	CHECK(refused("hydra Events") && refused("hydra ev-ents") && refused("hydra events:all") && refused("hydra events:"),
	      "a procedure or a level of other words is taken");
	CHECK(refused("hydra events events:look"), "a procedure named twice is taken");
	CHECK(refused("hydra aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") && !refused("hydra aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
	      "a procedure's name past 32 is taken, or one of 32 refused");
	{
		char many[400];
		size_t at = (size_t)snprintf(many, sizeof(many), "app");

		for (i = 0; i < 16; i++)
			at += (size_t)snprintf(many + at, sizeof(many) - at, " p%d", i);
		CHECK(!refused(many), "sixteen procedures are refused");
		(void)snprintf(many + at, sizeof(many) - at, " p16");
		CHECK(refused(many), "a seventeenth procedure is taken");
	}
	printf("node client_test: %d checks, %d failure(s)\n", checks, failures);
	return failures != 0;
}
