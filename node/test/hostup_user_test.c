/* HOSTUP FOR A MACHINE'S OWN USERS, sec 1944: the line a user types, what fuzznet's verbs are
 * asked for it, and what the user is answered -- against a node of this test's own. */
#include "../hostup_user.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int checks, failures;
#define CHECK(cond, what)                                                                  \
	do {                                                                               \
		checks++;                                                                  \
		if (!(cond)) {                                                             \
			failures++;                                                        \
			fprintf(stderr, "  FAIL hostup_user_test.c:%d: %s\n", __LINE__, what); \
		}                                                                          \
	} while (0)

#define SELF "1111111111111111000000000000000000000000000000000000000000000001"
#define NAS "aaaa000000000000000000000000000000000000000000000000000000000002"
#define NAS2 "aaaa100000000000000000000000000000000000000000000000000000000003"

static char asked[8][256];
static int n_asked;

static size_t node(void *ctx, const char *line, char *said, size_t cap)
{
	(void)ctx;
	if (n_asked < 8)
		(void)snprintf(asked[n_asked++], sizeof(asked[0]), "%s", line);
	if (!strcmp(line, "list sibling 0"))
		return (size_t)snprintf(said, cap, "ok 2 0 " NAS ",192.0.2.2:4000,paired,9,- " NAS2 ",-,paired,9,-\n");
	if (!strcmp(line, "get identity"))
		return (size_t)snprintf(said, cap, "ok " SELF " " SELF "\n");
	if (!strcmp(line, "get setting host host/name"))
		return (size_t)snprintf(said, cap, "ok host desk\n");
	if (!strcmp(line, "get setting host=" NAS " host/name"))
		return (size_t)snprintf(said, cap, "ok host nas\n");
	if (!strncmp(line, "get setting host=", 17))
		return (size_t)snprintf(said, cap, "ok absent\n");
	if (!strncmp(line, "list hostup", 11))
		return (size_t)snprintf(said, cap, "ok 0 1 0 aaaa000000000000,1111111111111111,funk-1000_local,1,2,0,3\n");
	return (size_t)snprintf(said, cap, "ok\n");
}

static int refuse_off, refuse_other;
static const char *may(void *ctx, fzn_hostup_user_kind_t kind, int other)
{
	(void)ctx;
	if (refuse_off && kind == FZN_HOSTUP_USER_OFF)
		return "turning off is an administrator's";
	if (refuse_other && other)
		return "another machine is not yours to hold";
	return NULL;
}

static size_t ask(const char *line, char *reply, size_t cap)
{
	n_asked = 0;
	return fzn_hostup_user(line, strlen(line), getuid(), may, NULL, node, NULL, reply, cap);
}

int main(void)
{
	char reply[4096], tag[64];
	size_t n;

	n = ask("hold self 60", reply, sizeof(reply));
	CHECK(n == 2 && !strcmp(reply, "ok"), "a hold is not answered `ok` with no line end");
	CHECK(!strncmp(asked[0], "add hostup self ", 16) && strstr(asked[0], "_local 60"), "a hold asked otherwise of the node");
	(void)snprintf(tag, sizeof(tag), "-%lu_local ", (unsigned long)getuid());
	CHECK(strstr(asked[0], tag) != NULL, "the holder's tag does not carry the uid");
	(void)ask("hold self 60 backup", reply, sizeof(reply));
	CHECK(strstr(asked[0], "_backup 60") != NULL, "why is not in the tag");
	CHECK(!strncmp(ask("hold self 0", reply, sizeof(reply)) ? reply : "", "malformed", 9), "a hold of 0 s taken");
	CHECK(!strncmp(ask("hold self 604801", reply, sizeof(reply)) ? reply : "", "malformed", 9), "a hold past a week taken");
	CHECK(!strncmp(ask("hold self 60 Bad.Why", reply, sizeof(reply)) ? reply : "", "malformed", 9), "a why of other letters taken");
	CHECK(!strncmp(ask("hold se;lf 60", reply, sizeof(reply)) ? reply : "", "malformed", 9), "a machine of other letters taken");
	CHECK(!strncmp(ask("shout self", reply, sizeof(reply)) ? reply : "", "malformed", 9), "an unknown verb taken");
	CHECK(!strncmp(ask("on self now", reply, sizeof(reply)) ? reply : "", "malformed", 9), "`on` with more taken");
	/* A START OF A KEY made whole, and one two hosts share refused. */
	(void)ask("hold aaaa0 60", reply, sizeof(reply));
	CHECK(!strncmp(asked[1], "add hostup " NAS " ", 11 + 64 + 1), "a start of a key was not made whole");
	n = ask("hold aaa 60", reply, sizeof(reply));
	CHECK(!strncmp(asked[0], "add hostup aaa ", 15), "three digits were taken for a key's start");
	n = ask("hold aaaa 60", reply, sizeof(reply));
	CHECK(!strncmp(reply, "error ", 6) && strstr(reply, "give more of the key") && n_asked == 1,
	      "a start two hosts share was chosen between");
	CHECK(!strncmp(ask("hold beef 60", reply, sizeof(reply)) ? reply : "", "error", 5), "a start no host has was taken");
	/* THE SWITCH, release, get. */
	(void)ask("off nas", reply, sizeof(reply));
	CHECK(!strcmp(asked[0], "set hostup nas off"), "off asked otherwise");
	(void)ask("release self", reply, sizeof(reply));
	CHECK(!strncmp(asked[0], "remove hostup self ", 19) && strstr(asked[0], "_local"), "a release asked otherwise");
	(void)ask("get nas", reply, sizeof(reply));
	CHECK(!strcmp(asked[0], "get hostup nas"), "get asked otherwise");
	/* WHO MAY is the program's. */
	refuse_off = 1;
	n = ask("off self", reply, sizeof(reply));
	CHECK(!strcmp(reply, "denied turning off is an administrator's") && n_asked == 0, "a refused off reached the node");
	refuse_off = 0;
	refuse_other = 1;
	CHECK(!strncmp(ask("hold nas 60", reply, sizeof(reply)) ? reply : "", "denied", 6) && n_asked == 0,
	      "another machine was held against the program's word");
	CHECK(!strcmp(ask("hold self 60", reply, sizeof(reply)) ? reply : "", "ok"), "this machine refused with another refused");
	refuse_other = 0;
	CHECK(!strncmp(fzn_hostup_user("get self", 8, getuid(), NULL, NULL, node, NULL, reply, sizeof(reply)) ? reply : "",
	               "denied", 6),
	      "a program with no word on who may let anybody");
	/* A LIST with the hosts' names. */
	(void)ask("list", reply, sizeof(reply));
	CHECK(!strcmp(reply, "ok 0 1 0 aaaa000000000000,1111111111111111,funk-1000_local,1,2,0,3,nas,desk"),
	      "the list's rows are not named, this host too");
	CHECK(!strncmp(ask("list x", reply, sizeof(reply)) ? reply : "", "malformed", 9), "a list from a word taken");
	if (failures)
		fprintf(stderr, "hostup_user_test: %d of %d checks failed\n", failures, checks);
	else
		printf("hostup_user_test: all %d checks passed\n", checks);
	return failures != 0;
}
