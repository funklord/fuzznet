/* node schema_files_test -- every program's declared settings, known to whichever answers,
 * project.md sec 1903. Writes in a directory of its own, removed by name at the end. */
#define _POSIX_C_SOURCE 200809L

#include "../schema_files.h"
#include "../schema.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;
static int checks;

#define CHECK(cond, what)                                                                      \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL schema_files_test.c:%d: %s\n", __LINE__, what); \
		}                                                                              \
	} while (0)

static const fzn_schema_entry_t CHAT[] = {
	{ "chat/sound", FZN_SCHEMA_FLAG, FZN_SCHEMA_HOST, 0u, 0u, "on", "", FZN_SCHEMA_SAFE_LOWER, "a sound, for a line that comes", NULL, 250u },
	{ "chat/lines", FZN_SCHEMA_COUNT, FZN_SCHEMA_ESTATE | FZN_SCHEMA_HOST, 10u, 5000u, "200", "lines, at most", FZN_SCHEMA_ADVANCED, "100% of them", NULL, 0u },
};
static const fzn_schema_entry_t WIFI[] = {
	{ "wifi/ssid", FZN_SCHEMA_TEXT, FZN_SCHEMA_ESTATE, 1u, 32u, "", "", FZN_SCHEMA_SENSITIVE | FZN_SCHEMA_RESTART, "its name", NULL, 0u },
	{ "wifi/at/", FZN_SCHEMA_ADDRESS, FZN_SCHEMA_HOST, 0u, 253u, "", "", FZN_SCHEMA_VERB | FZN_SCHEMA_ADVERTISED | FZN_SCHEMA_SAFE_HIGHER, "a family", NULL, 0u },
};

static int same(const fzn_schema_entry_t *a, const fzn_schema_entry_t *b)
{
	return !strcmp(a->key, b->key) && a->type == b->type && a->scopes == b->scopes && a->min == b->min && a->max == b->max
	       && !strcmp(a->def, b->def) && !strcmp(a->unit, b->unit) && a->flags == b->flags && !strcmp(a->summary, b->summary)
	       && a->every_ms == b->every_ms;
}

static void put(const char *path, const char *text, size_t len)
{
	FILE *f = fopen(path, "w");

	if (!f || fwrite(text, 1u, len, f) != len || fclose(f) != 0)
		CHECK(0, "a file could not be written to test with");
}

int main(void)
{
	char dir[] = "/tmp/fzn-schema.XXXXXX", path[200], name[FZN_SCHEMA_PROGRAM_MAX + 1u];
	const fzn_schema_entry_t *got = NULL;
	fzn_schema_files_room_t room = { NULL, NULL };
	fzn_schema_entry_t e;
	uint64_t before;
	struct stat st;
	size_t n;

	if (!mkdtemp(dir)) {
		fprintf(stderr, "schema_files_test: no directory to test in\n");
		return 1;
	}
	fzn_schema_files_program("/usr/bin/netcfgd", name);
	CHECK(!strcmp(name, "netcfgd"), "a program's name is the last of its path");
	fzn_schema_files_program("./.a b/../x/..hid den", name);
	CHECK(!strcmp(name, "-.hid-den"), "one that would be another file, or hidden, is not");
	fzn_schema_files_program("", name);
	CHECK(!strcmp(name, "-"), "and one with no name has some");

	/* NOTHING THERE: what this program declares alone. */
	n = fzn_schema_files_read(dir, "chat", CHAT, 2u, &got, &room);
	CHECK(n == 2u && got == CHAT && !fzn_schema_files_stamp(dir), "with no files its own table was not given back");
	CHECK(fzn_schema_files_write(dir, "chat", NULL, 0u) && !fzn_schema_files_stamp(dir), "nothing declared made a file");

	CHECK(fzn_schema_files_write(dir, "chat", CHAT, 2u) && fzn_schema_files_write(dir, "wifi", WIFI, 2u), "what two declare was not written");
	(void)snprintf(path, sizeof(path), "%s/schema/wifi", dir);
	CHECK(stat(path, &st) == 0 && (st.st_mode & 07777) == 0600, "a file is others' to read");
	n = fzn_schema_files_read(dir, "chat", CHAT, 2u, &got, &room);
	CHECK(n == 4u && same(&got[0], &CHAT[0]) && same(&got[2], &WIFI[0]) && same(&got[3], &WIFI[1]),
	      "the other's settings are not beside its own, each as it was declared");
	n = fzn_schema_files_read(dir, "nobody", NULL, 0u, &got, &room);
	CHECK(n == 4u, "a program that declares nothing does not see both");
	CHECK(n == 4u && (same(&got[0], &CHAT[0]) || same(&got[2], &CHAT[0])) && (same(&got[1], &CHAT[1]) || same(&got[3], &CHAT[1])),
	      "a comma, a per cent sign and a window did not come back as written");

	/* FOUND THROUGH THE NODE'S OWN LOOKUP, and its value held to it. */
	{
		fzn_node_schema_t schema = { NULL, 0u };
		const fzn_schema_entry_t *found;

		schema.extra = got;
		schema.n_extra = n;
		found = fzn_node_schema_find(&schema, (const uint8_t *)"chat/lines", 10u);
		CHECK(found && fzn_schema_check(found, (const uint8_t *)"9", 1u) && !fzn_schema_check(found, (const uint8_t *)"200", 3u),
		      "another program's bounds are not held to");
	}

	/* WHAT CLAIMS A CELL SOMEBODY HAS, and what is no declaration, is passed over. */
	{
		unsigned i;
		static const char BAD[] = "chat/sound,flag,host,0,0,off,-,-,mine 0\n"
		                          "net/address,address,host,0,0,-,-,-,fuzznet's 0\n"
		                          "Bad/Key,flag,host,0,0,-,-,-,x 0\n"
		                          "bad/type,number,host,0,0,-,-,-,x 0\n"
		                          "bad/scope,flag,world,0,0,-,-,-,x 0\n"
		                          "bad/min,count,host,-1,9,-,-,-,x 0\n"
		                          "bad/fields,count,host,1,9,-,-,x 0\n"
		                          "bad/more,count,host,1,9,-,-,-,x,y 0\n"
		                          "bad/window,count,host,1,9,-,-,-,x 99999999999\n"
		                          "bad/escape,count,host,1,9,%zz,-,-,x 0\n"
		                          "\n \n,,,,,,,, 0\n"
		                          "good/one,count,host,1,9,-,-,new-flag+advanced,x 0";

		(void)snprintf(path, sizeof(path), "%s/schema/zbad", dir);
		put(path, BAD, sizeof(BAD) - 1u);
		n = fzn_schema_files_read(dir, "chat", CHAT, 2u, &got, &room);
		CHECK(n == 5u, "a line that is no declaration, or claims a cell that is another's, was taken");
		CHECK(n == 5u && (!strcmp(got[4].key, "good/one") || !strcmp(got[2].key, "good/one")), "the one good line was lost with the rest");
		(void)unlink(path);
		/* A FILE WITH A NUL IN IT, a dozen of them: what is kept of one shows only where it
		 * is read last, and the order a directory is read in is its own. */
		for (i = 0; i < 12u; i++) {
			(void)snprintf(path, sizeof(path), "%s/schema/bad%u", dir, i);
			put(path, "good/two,count,host,1,9,-,-,-,x 0\n\0good/three,count,host,1,9,-,-,-,x 0\n", 70u);
		}
		CHECK(fzn_schema_files_read(dir, "chat", CHAT, 2u, &got, &room) == 4u, "a file with a NUL in it was read");
		for (i = 0; i < 12u; i++) {
			(void)snprintf(path, sizeof(path), "%s/schema/bad%u", dir, i);
			(void)unlink(path);
		}
	}
	{
		/* EVERY LINE CUT SHORT at every length is one or none, and never read past. */
		static const char LINE[] = "chat/lines,count,estate+host,10,5000,200,lines,advanced,some%20of%20them 250";
		size_t cut;

		for (cut = 0; cut < sizeof(LINE); cut++) {
			char *one = malloc(cut + 1u);

			if (!one)
				break;
			memcpy(one, LINE, cut);
			one[cut] = '\0';
			(void)fzn_schema_files_line(one, &e);
			free(one);
		}
		CHECK(cut == sizeof(LINE), "a line cut short");
	}

	/* DECLARED NO LONGER, and seen to have changed. */
	before = fzn_schema_files_stamp(dir);
	CHECK(before && fzn_schema_files_write(dir, "wifi", NULL, 0u), "the file would not go");
	CHECK(fzn_schema_files_read(dir, "chat", CHAT, 2u, &got, &room) == 2u, "what is declared no longer is still known");
	CHECK(fzn_schema_files_write(dir, "chat", NULL, 0u), "the last would not go");

	fzn_schema_files_free(&room);
	(void)snprintf(path, sizeof(path), "%s/schema", dir);
	CHECK(rmdir(path) == 0 && rmdir(dir) == 0, "something was left behind");
	printf("schema_files_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
