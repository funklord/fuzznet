/* HOSTUP FOR A MACHINE'S OWN USERS, sec 1944: the line a user types, what fuzznet's verbs are
 * asked for it, and what the user is answered -- against a node of this test's own. */
#define _POSIX_C_SOURCE 200809L
#include "../hostup_user.h"
#include "../../local/escape.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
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

/* NAS2's name, sec 2094: past ASCII, with a space and a comma, as `get setting` escapes it. */
static const char *nas2_name = "\xc3\x85sas%20telefon%2c%20hall";

static char asked[8][256];
static int n_asked;

/* Set, so many holds stand, seven to the node's page. */
static int many;

/* Set, the estate is past one page and the node will not say the second. */
static int refuse_page;

static size_t node(void *ctx, const char *line, char *said, size_t cap)
{
	(void)ctx;
	if (n_asked < 8)
		(void)snprintf(asked[n_asked++], sizeof(asked[0]), "%s", line);
	if (refuse_page && !strcmp(line, "list sibling 0"))
		return (size_t)snprintf(said, cap, "ok 3 0 " NAS ",192.0.2.2:4000,paired,9,- " NAS2 ",-,paired,9,-\n");
	if (refuse_page && !strcmp(line, "list sibling 2"))
		return (size_t)snprintf(said, cap, "error busy\n");
	if (!strcmp(line, "list sibling 0"))
		return (size_t)snprintf(said, cap, "ok 2 0 " NAS ",192.0.2.2:4000,paired,9,- " NAS2 ",-,paired,9,-\n");
	if (!strcmp(line, "get identity"))
		return (size_t)snprintf(said, cap, "ok " SELF " " SELF "\n");
	if (!strcmp(line, "get setting host host/name"))
		return (size_t)snprintf(said, cap, "ok host desk\n");
	if (!strcmp(line, "get setting host=" NAS " host/name"))
		return (size_t)snprintf(said, cap, "ok host nas\n");
	if (!strcmp(line, "get setting host=" NAS2 " host/name"))
		return (size_t)snprintf(said, cap, "ok host %s\n", nas2_name);
	if (!strncmp(line, "get setting host=", 17))
		return (size_t)snprintf(said, cap, "ok absent\n");
	if (!strcmp(line, FZN_HOSTUP_USER_SWITCH_OFF_ASK))
		return (size_t)snprintf(said, cap, "ok yes start.conf 1800 0.60 42\n");
	if (many && !strncmp(line, "list hostup ", 12)) {
		const int from = atoi(line + 12);
		const int to = from + 7 < many ? from + 7 : many;
		size_t at = (size_t)snprintf(said, cap, "ok %d %d %d", from, to - from, to < many);
		int i;

		for (i = from; i < to; i++)
			at += (size_t)snprintf(said + at, cap - at, " aaaa100000000000,1111111111111111,%02d_a-reason-of-thirty-eight-letters-yes,"
			                       "1798761600,3600,0,1798765200", i);
		return at;
	}
	if (!strncmp(line, "list hostup", 11))
		return (size_t)snprintf(said, cap, "ok 0 2 0 aaaa000000000000,1111111111111111,funk-1000_local,1,2,0,3 "
		                                   "aaaa100000000000,1111111111111111,funk-1000_local,1,2,0,3\n");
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

/* WHO SWITCHES THIS MACHINE OFF, sec 2070: asked of the serving program, as it is. */
static void test_switch_off_word(void)
{
	char reply[256];

	CHECK(ask("switch-off", reply, sizeof(reply)) && !strcmp(reply, "ok yes start.conf 1800 0.60 42"),
	      "switch-off not answered as the program answered it");
	CHECK(n_asked == 1 && !strcmp(asked[0], FZN_HOSTUP_USER_SWITCH_OFF_ASK), "switch-off asked the node otherwise");
	CHECK(!strncmp(ask("switch-off self", reply, sizeof(reply)) ? reply : "", "malformed", 9) && n_asked == 0,
	      "switch-off with a machine taken");
	CHECK(!strncmp(fzn_hostup_user("switch-off", 10, getuid(), NULL, NULL, node, NULL, reply, sizeof(reply)) ? reply : "",
	               "denied", 6),
	      "switch-off answered for a program with no word on who may");
}

/* THE WAY OFF IS A PART, sec 2070: of two programs with the same parts, the one that can switch
 * the machine off carries more, so an older face hands it the store (sec 1886). */
static void test_carries_counts_the_way_off(void)
{
	CHECK(fzn_face_carries(8u, 1, 1, 0u) == fzn_face_carries(8u, 1, 0, 0u) + 1u, "the way off not counted");
	CHECK(fzn_face_carries(8u, 1, 0, 0u) == 10u, "the parts and the program's own not counted as sec 1886 did");
	CHECK(fzn_face_carries(8u, 0, 0, 0u) == 9u, "a program with no verbs of its own counted otherwise");
	CHECK(fzn_face_carries(8u, 1, 1, 3u) == 8u, "fewer not taken away");
	CHECK(fzn_face_carries(0u, 0, 0, 16u) == 0u, "fewer than nothing wrapped round");
}

/* THE FILE BESIDE THE CLAIM, sec 2070: written whole, read back, its face's process running. */
static void test_face_off_file(void)
{
	char dir[256], path[300], reply[128];
	const char *tmp = getenv("TMPDIR");
	fzn_face_off_t off, back;
	pid_t gone;
	FILE *f;

	(void)snprintf(dir, sizeof(dir), "%s/hostup_user_test.XXXXXX", tmp && *tmp ? tmp : "/tmp");
	if (!mkdtemp(dir)) {
		CHECK(0, "no directory for the face's file");
		return;
	}
	(void)snprintf(path, sizeof(path), "%s/" FZN_FACE_OFF_FILE, dir);
	CHECK(fzn_face_off_read(dir, &back) == 0, "a file read where there is none");
	CHECK(fzn_face_off_said(0, &back, reply, sizeof(reply)) && !strcmp(reply, "ok unknown"),
	      "a face saying nothing not answered unknown");
	memset(&off, 0, sizeof(off));
	off.switches_off = 1;
	(void)snprintf(off.by, sizeof(off.by), "start.conf");
	off.idle_off_s = 1800u;
	off.carries = 11u;
	(void)snprintf(off.version, sizeof(off.version), "0.60");
	off.pid = (long)getpid();
	CHECK(fzn_face_off_write(dir, &off) == 1, "the face's way off not written");
	CHECK(fzn_face_off_read(dir, &back) == 1 && back.switches_off && !strcmp(back.by, "start.conf")
	              && back.idle_off_s == 1800u && back.carries == 11u && !strcmp(back.version, "0.60")
	              && back.pid == (long)getpid(),
	      "the face's way off read back otherwise");
	{
		char want[96];

		(void)snprintf(want, sizeof(want), "ok yes start.conf 1800 0.60 %ld", (long)getpid());
		CHECK(fzn_face_off_said(1, &back, reply, sizeof(reply)) && !strcmp(reply, want), "a face that can answered otherwise");
		off.switches_off = 0;
		(void)snprintf(off.by, sizeof(off.by), "-");
		off.idle_off_s = 0u;
		CHECK(fzn_face_off_write(dir, &off) == 1 && fzn_face_off_read(dir, &back) == 1 && !back.switches_off,
		      "a face that cannot read back as one that can");
		(void)snprintf(want, sizeof(want), "ok no - 0 0.60 %ld", (long)getpid());
		CHECK(fzn_face_off_said(1, &back, reply, sizeof(reply)) && !strcmp(reply, want),
		      "a face that cannot answered otherwise");
	}
	/* A WORD WITH A SPACE would end the line early: refused, the file as it was. */
	(void)snprintf(off.by, sizeof(off.by), "found here");
	CHECK(fzn_face_off_write(dir, &off) == 0 && fzn_face_off_read(dir, &back) == 1 && !strcmp(back.by, "-"),
	      "a way off of two words written");
	/* ITS FACE ENDED UNCLEAN: as none. */
	gone = fork();
	if (gone == 0)
		_exit(0);
	if (gone > 0) {
		(void)waitpid(gone, NULL, 0);
		(void)snprintf(off.by, sizeof(off.by), "-");
		off.pid = (long)gone;
		CHECK(fzn_face_off_write(dir, &off) == 1 && fzn_face_off_read(dir, &back) == 0,
		      "the word of a face whose process is gone taken");
	}
	/* A KEY UNKNOWN passed over; one missing, not read. */
	if ((f = fopen(path, "w")) != NULL) {
		(void)fprintf(f, "switches-off yes\nby found\nidle-off 60\ncarries 3\nwhat-next 1\nversion 9.99\npid %ld\n",
		              (long)getpid());
		(void)fclose(f);
	}
	CHECK(fzn_face_off_read(dir, &back) == 1 && !strcmp(back.by, "found") && !strcmp(back.version, "9.99"),
	      "a key from a later build stopped the reading");
	if ((f = fopen(path, "w")) != NULL) {
		(void)fprintf(f, "switches-off yes\nby found\npid %ld\n", (long)getpid());
		(void)fclose(f);
	}
	CHECK(fzn_face_off_read(dir, &back) == -1, "a file with keys missing read");
	CHECK(unlink(path) == 0 && rmdir(dir) == 0, "the test's directory left behind");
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
	CHECK(!strncmp(ask("hold se\x01lf 60", reply, sizeof(reply)) ? reply : "", "malformed", 9) && n_asked == 0,
	      "a machine with a control in it taken");
	/* A HOST NAMED PAST ASCII, sec 2094: one word, its space %20, passed as it came, as `get
	 * hostup` reads it; what hides, a control escaped, or an escape that is none, refused. */
	CHECK(!strcmp(ask("hold \xc3\x85sas%20telefon 60", reply, sizeof(reply)) ? reply : "", "ok")
	              && !strncmp(asked[0], "add hostup \xc3\x85sas%20telefon ", 27),
	      "a host named past ASCII was not held by its name");
	(void)ask("on \xc3\x85sas%20telefon", reply, sizeof(reply));
	CHECK(!strcmp(asked[0], "set hostup \xc3\x85sas%20telefon on"), "a host named past ASCII not switched by its name");
	CHECK(!strncmp(ask("hold report\xe2\x80\xae" "fdp 60", reply, sizeof(reply)) ? reply : "", "malformed", 9)
	              && n_asked == 0,
	      "a machine whose name turns the writing taken");
	CHECK(!strncmp(ask("hold a%0ab 60", reply, sizeof(reply)) ? reply : "", "malformed", 9) && n_asked == 0,
	      "a machine with an escaped line end taken");
	CHECK(!strncmp(ask("hold a%zzb 60", reply, sizeof(reply)) ? reply : "", "malformed", 9) && n_asked == 0,
	      "a machine with an escape that is none taken");
	CHECK(!strncmp(ask("hold " SELF "0 60", reply, sizeof(reply)) ? reply : "", "malformed", 9) && n_asked == 0,
	      "a machine of 65 bytes taken");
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
	/* A LATER PAGE REFUSED: said, nothing asked for of a key that may be two hosts', and the
	 * page before it let go (the suite under AddressSanitizer sees that it is). */
	refuse_page = 1;
	n = ask("hold aaaa0 60", reply, sizeof(reply));
	CHECK(strstr(reply, "could not be listed: error busy") && n_asked == 2,
	      "a start of a key made whole from half the estate, or the refusal unsaid");
	refuse_page = 0;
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
	CHECK(!strcmp(reply, "ok 0 2 0 aaaa000000000000,1111111111111111,funk-1000_local,1,2,0,3,nas,desk "
	                     "aaaa100000000000,1111111111111111,funk-1000_local,1,2,0,3,\xc3\x85sas%20telefon%2c%20hall,desk"),
	      "the list's rows are not named, this host too, a name past ASCII escaped");
	/* WRITTEN AS THE ESCAPE WRITES IT, whatever case of hex the node used; one that would hide
	 * or is not UTF-8 never listed. */
	nas2_name = "a%2C%20b";
	CHECK(ask("list", reply, sizeof(reply)) && strstr(reply, ",a%2c%20b,desk") != NULL,
	      "a name with a comma not written escaped in lower case");
	nas2_name = "report\xe2\x80\xae" "fdp";
	CHECK(ask("list", reply, sizeof(reply)) && strstr(reply, ",3,-,desk") != NULL, "a name that turns the writing listed");
	nas2_name = "a%ffb";
	CHECK(ask("list", reply, sizeof(reply)) && strstr(reply, ",3,-,desk") != NULL, "a name not UTF-8 listed");
	nas2_name = "\xc3\x85sas%20telefon%2c%20hall";
	/* A PAGE NO LONGER, NAMED, than a caller in text takes, sec 2262, and every hold on one. */
	many = 19;
	{
		int from = 0, shown = 0, more = 1, pages = 0, at = 0, in_order = 1, fits = 1;

		while (more && pages++ < 20) {
			char line[32], escaped[FZN_HOSTUP_USER_PAGE_MAX], *row;
			size_t w = 0;
			int had = 0;

			(void)snprintf(line, sizeof(line), "list %d", from);
			n = ask(line, reply, sizeof(reply));
			if (!n || sscanf(reply, "ok %*d %d %d", &shown, &more) != 2 || shown < 1)
				break;
			fits &= fzn_escape((const uint8_t *)reply, n, escaped, sizeof(escaped), &w) == n && reply[n - 1u] != ' ';
			for (row = strstr(reply, "aaaa1"); row; row = strstr(row + 1, "aaaa1"), had++)
				in_order &= atoi(row + 34) == at++ && strstr(row, ",\xc3\x85sas%20telefon%2c%20hall,desk") != NULL;
			in_order &= had == shown;
			from += shown;
		}
		CHECK(fits && in_order && at == many && !more && pages == 4,
		      "a page is longer than a caller in text takes, ends in a space, or a hold is on none");
	}
	many = 0;
	CHECK(!strncmp(ask("list x", reply, sizeof(reply)) ? reply : "", "malformed", 9), "a list from a word taken");
	test_switch_off_word();
	test_carries_counts_the_way_off();
	test_face_off_file();
	if (failures)
		fprintf(stderr, "hostup_user_test: %d of %d checks failed\n", failures, checks);
	else
		printf("hostup_user_test: all %d checks passed\n", checks);
	return failures != 0;
}
