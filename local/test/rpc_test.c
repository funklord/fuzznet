/*
 * THE TYPED CLIENT OVER A SCRIPTED NODE, sec 1098: fuzzypickles' fzn_rpc_
 * calls, driven through `fzn_rpc_t.answer` so no socket is opened. Each case
 * checks what the call asked and what it made of the answer -- the node's
 * grammar as the client reads it, paging, a refusal's code and words, `ok
 * held`, an answer that does not parse, and nothing answering at all; and the
 * named objects' calls in binary (sec 1152) through `binary_answer`, falling
 * back to text where a node answers that it does not read them.
 */
#define _POSIX_C_SOURCE 200809L /* sigaction, setitimer, clock_gettime */
#include "../estate.h"
#include "../rpc.h"
#include "../rpc_encoding.h"
#include "../rpc_err.h"
#include "../rpc_limits.h"
#include "../rpc_media.h"
#include "../rpc_binary.h"
#include "../../wire/cmd.h"
#include "../../wire/status.h"
#include "../../wire/generated/objects_build.h"
#include "../../wire/generated/messages_local_build.h"
#include "../../wire/generated/contacts_local_build.h"
#include "../../wire/generated/groups_local_build.h"
#include "../../wire/generated/streams_local_build.h"
#include "../../wire/generated/stickers_local_build.h"
#include "../../wire/generated/files_local_build.h"
#include "../../wire/generated/members_local_build.h"
#include "../../wire/generated/call_build.h"
#include "../../wire/generated/rrpc_local.h"
#include "../../wire/generated/rrpc_local_build.h"
#include "../../wire/generated/meter_local_build.h"
#include "../../wire/generated/load_wire_build.h"
#include "../../wire/generated/metered_wire.h"
#include "../../wire/generated/metered_wire_build.h"
#include "../../wire/generated/reach_local_build.h"
#include "../../wire/generated/identity_local.h"
#include "../../wire/generated/identity_local_build.h"
#include "../../wire/generated/notes_local_build.h"
#include "../../wire/generated/time_local_build.h"
#include "../../wire/generated/settings_local_build.h"
#include "../../wire/generated/logins_local_build.h"
#include "../../wire/generated/machines_local_build.h"
#include "../../wire/generated/catalog_sync_build.h"
#include "../../node/rrpc_binary.h"
#include "../../node/ring.h"
#include "../../local/vocabulary.h"
#include "../../location/location.h"
#include "../../node/contact_card.h"

#include <signal.h>
#include <sys/time.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <stdlib.h>

#include <stdio.h>
#include <string.h>

/* A NOTE READ WITH NO VERSION SAID, sec 2011. */
static const uint8_t NO_VERSION[16];

static int failures = 0;

#define CHECK(cond, what)                                                \
	do {                                                             \
		if (!(cond)) {                                           \
			fprintf(stderr, "  FAIL rpc_test.c:%d: %s\n", __LINE__, what); \
			failures++;                                      \
		}                                                        \
	} while (0)

/* A SCRIPTED NODE: answers in order, and keeps what it was asked. */
#define SCRIPT_MAX 8
struct script {
	const char *replies[SCRIPT_MAX];
	int refuse; /* answer nothing at all: the hook's own failure */
	size_t n, at;
	char asked[SCRIPT_MAX][256];
};

static int scripted(void *ctx, const char *verb, const char *arg, size_t arg_len, uint8_t *reply,
                    size_t reply_cap, size_t *reply_len)
{
	struct script *s = ctx;
	size_t len;

	if (s->at < SCRIPT_MAX)
		snprintf(s->asked[s->at], sizeof(s->asked[0]), "%s %.*s", verb, (int)arg_len,
		         arg ? arg : "");
	if (s->refuse || s->at >= s->n)
		return FZN_RPC_ERR_SEND_FAILED;
	len = strlen(s->replies[s->at]);
	if (len > reply_cap)
		return FZN_RPC_ERR_SEND_FAILED;
	memcpy(reply, s->replies[s->at++], len);
	*reply_len = len;
	return FZN_RPC_OK;
}

static void on(fzn_rpc_t *c, struct script *s)
{
	fzn_rpc_init(c);
	c->answer = scripted;
	c->answer_ctx = s;
}

#define ID_A "aa00000000000000000000000000000000000000000000000000000000000001"
#define ID_B "bb00000000000000000000000000000000000000000000000000000000000002"

static fzn_rpc_t c;

/* THE ESTATE'S RULES, sec 1871, over two pages; one made as it is asked; and a spare's
 * text given with no space in it. */
struct rules_read {
	fzn_rpc_visit_rule_t rows[4];
	size_t n;
};

static void rule_read(void *ctx, const fzn_rpc_visit_rule_t *r)
{
	struct rules_read *all = ctx;

	if (all->n < 4u)
		all->rows[all->n++] = *r;
}

static int members_seen;

static void member_seen(void *ctx, const fzn_rpc_visit_member_t *m)
{
	(void)ctx;
	members_seen += (!strcmp(m->id, "0123abcd") && !strcmp(m->group, "admins") && !strcmp(m->who, "login:al ice"))
	                || (!strcmp(m->id, "89abcdef") && !strcmp(m->group, "servers") && !strcmp(m->who, "machine:0123456789abcdef"));
}

static void power_kept(void *ctx, const fzn_rpc_power_t *p)
{
	fzn_rpc_power_t *const all = ctx;

	all[p->kind] = *p;
}

static void checked_sum(void *ctx, const uint8_t key[32], uint64_t checked_s)
{
	if (key[0] == 0x11)
		*(uint64_t *)ctx += checked_s;
}

/* A MACHINE OUT OF ITS PERSON'S ESTATE, sec 1883. */
static void test_apart(void)
{
	static struct script told = { { "ok none", "ok asking 40", "ok all " ID_A " 90",
		                        "ok lacking " ID_A " 5 0:1:files,22:2:notes%27+keys,30:2:notes%27+keys", "ok failed it is off",
		                        "ok apart " ID_A " " ID_A " 3", "ok ending 12 " ID_A, "ok lacking short 1 0:1:files" },
		                      0, 8, 0, { { 0 } } };
	static struct script leave = { { "ok " ID_A " FZL1:CODE", "ok " ID_A " -" }, 0, 2, 0, { { 0 } } };
	/* THE MACHINE'S WORDS, some of which nobody should do on its word. */
	static struct script there_says = { { "ok lacking " ID_A " 3 0:3:files",
		                              "ok 6 0 fetch+file+ab12 remove+contact+" ID_A " add+share+12+@34+backfill+1 "
		                              "set+setting+estate+x+1 grant+file+12+34+56 -" },
		                            0, 2, 0, { { 0 } } };
	static struct script here_does = { { "ok", "ok" }, 0, 2, 0, { { 0 } } };
	static fzn_rpc_t here;
	fzn_rpc_apart_t a;
	fzn_rpc_apart_move_t m;
	char key[65], code[FZN_RPC_APART_CODE_MAX + 1];

	on(&c, &told);
	CHECK(fzn_rpc_apart(&c, &a) == FZN_RPC_OK && a.state == FZN_RPC_APART_NONE, "nobody asked anything");
	CHECK(fzn_rpc_apart(&c, &a) == FZN_RPC_OK && a.state == FZN_RPC_APART_ASKING && a.asked == 40u, "being asked");
	CHECK(fzn_rpc_apart(&c, &a) == FZN_RPC_OK && a.state == FZN_RPC_APART_ALL && a.asked == 90u && !strcmp(a.host, ID_A),
	      "a device that has everything");
	CHECK(fzn_rpc_apart(&c, &a) == FZN_RPC_OK && a.state == FZN_RPC_APART_LACKING && a.lacking == 5u && a.kind_count == 2u
	              && !strcmp(a.kinds[1].what, "notes' keys") && a.kinds[1].count == 4u,
	      "what is lacking, one kind once");
	CHECK(fzn_rpc_apart(&c, &a) == FZN_RPC_OK && a.state == FZN_RPC_APART_FAILED && !strcmp(a.why, "it is off"), "why not");
	CHECK(fzn_rpc_apart(&c, &a) == FZN_RPC_OK && a.state == FZN_RPC_APART_IS && a.left == 3u && !strcmp(a.was, ID_A), "gone");
	CHECK(fzn_rpc_apart(&c, &a) == FZN_RPC_OK && a.state == FZN_RPC_APART_ENDING && a.asked == 12u && !strcmp(a.was, ID_A),
	      "what it held, going");
	CHECK(fzn_rpc_apart(&c, &a) != FZN_RPC_OK, "a key cut short was read");

	on(&c, &leave);
	CHECK(fzn_rpc_apart_leave(&c, "FZI1:BESIDE", key, code) == FZN_RPC_OK && !strcmp(leave.asked[0], "add apart FZI1:BESIDE")
	              && !strcmp(key, ID_A) && !strcmp(code, "FZL1:CODE"),
	      "to leave, beside another");
	CHECK(fzn_rpc_apart_leave(&c, NULL, key, code) == FZN_RPC_OK && !strcmp(leave.asked[1], "add apart") && !code[0],
	      "and by itself, with nowhere to be found");

	on(&c, &there_says);
	on(&here, &here_does);
	memset(&m, 0, sizeof m);
	m.at = FZN_RPC_APART_CHECKING;
	m.told.state = FZN_RPC_APART_ASKING;
	CHECK(fzn_rpc_apart_tend(&here, &c, &m) == FZN_RPC_OK && m.at == FZN_RPC_APART_CHECKING && m.brought == 2u
	              && !strcmp(here_does.asked[0], "fetch file ab12") && !strcmp(here_does.asked[1], "add share 12 @34 backfill 1")
	              && here_does.at == 2u,
	      "this device does on a machine's word more than fetch a file or share, or less");
	CHECK(fzn_rpc_apart_go(&c, &m, NULL) != FZN_RPC_OK, "it went with something lacking");

	/* THE MACHINE ASKED ABOUT ANOTHER DEVICE since, from elsewhere (sec 2189): that one
	 * holding everything says nothing of this. */
	{
		static struct script other = { { "ok all " ID_B " 90", "ok all " ID_A " 90" }, 0, 2, 0, { { 0 } } };

		on(&c, &other);
		memset(&m, 0, sizeof m);
		m.at = FZN_RPC_APART_CHECKING;
		memcpy(m.of, ID_A, sizeof m.of);
		m.told.state = FZN_RPC_APART_ASKING;
		CHECK(fzn_rpc_apart_tend(&here, &c, &m) == FZN_RPC_OK && m.at == FZN_RPC_APART_STOPPED && strstr(m.error, "another device was asked"),
		      "a machine that says another device has everything was believed of this one");
		m.at = FZN_RPC_APART_CHECKING;
		CHECK(fzn_rpc_apart_tend(&here, &c, &m) == FZN_RPC_OK && m.at == FZN_RPC_APART_READY, "and of this one, it is not");
	}
	/* ANOTHER'S FAILURE is not this one's, and one with no name is a node's from before. */
	{
		static struct script failed = { { "ok failed that device is off [" ID_B "]", "ok failed that device is off [" ID_A "]",
			                          "ok failed that device is off" },
			                        0, 3, 0, { { 0 } } };

		on(&c, &failed);
		CHECK(fzn_rpc_apart_of(&c, ID_A, &a) == FZN_RPC_OK && a.state == FZN_RPC_APART_FAILED && strstr(a.why, "another device was asked"),
		      "why another device could not be asked was said of this one");
		CHECK(fzn_rpc_apart_of(&c, ID_A, &a) == FZN_RPC_OK && !strcmp(a.why, "that device is off") && !strcmp(a.host, ID_A)
		              && fzn_rpc_apart_of(&c, ID_A, &a) == FZN_RPC_OK && !strcmp(a.why, "that device is off") && !a.host[0],
		      "why this one could not be asked is not said, or not as words");
	}
	/* REFUSED WHILE ANOTHER IS ASKED ABOUT, it waits; refused otherwise, it stops. */
	{
		static struct script busy = { { "error another device is being asked already: in a moment", "ok", "error no" }, 0, 3, 0, { { 0 } } };
		static struct script who = { { "ok " ID_A " " ID_A, "ok " ID_A " " ID_A, "ok " ID_A " " ID_A }, 0, 3, 0, { { 0 } } };

		on(&c, &busy);
		on(&here, &who);
		memset(&m, 0, sizeof m);
		m.at = FZN_RPC_APART_CHECKING;
		m.told.state = FZN_RPC_APART_LACKING;
		CHECK(fzn_rpc_apart_tend(&here, &c, &m) == FZN_RPC_OK && m.at == FZN_RPC_APART_CHECKING && m.next_ms && !m.error[0],
		      "a machine being taken out stopped for good as another device was asked about");
		m.next_ms = 0;
		CHECK(fzn_rpc_apart_tend(&here, &c, &m) == FZN_RPC_OK && m.told.state == FZN_RPC_APART_ASKING, "nor was asked again");
		m.next_ms = 0;
		m.told.state = FZN_RPC_APART_LACKING;
		CHECK(fzn_rpc_apart_tend(&here, &c, &m) != FZN_RPC_OK && m.at == FZN_RPC_APART_STOPPED, "one refused otherwise went on");
	}
}

/* AN APP LET IN AS A CLIENT, sec 1928: its list put on one line as a request is, what is let
 * in read back with its list's spaces, and one let go. */
static void test_the_clients(void)
{
	static struct script told = { { "ok FZP1:CARD", "ok 2 " ID_A ",hydra,events:look,object:use " ID_A ",beerssh", "ok 1 " ID_A,
		                        "ok" },
		                      0, 4, 0, { { 0 } } };
	static const char LIST[] = "# hydra's\nhydra\n  events:look\n  object   # the lamp\n";
	fzn_rpc_client_t rows[4];
	char card[64];
	size_t n = 0;

	on(&c, &told);
	CHECK(fzn_rpc_client_add(&c, "ab12", LIST, sizeof LIST - 1u, card, sizeof card) == FZN_RPC_OK && !strcmp(card, "FZP1:CARD")
	              && !strcmp(told.asked[0], "add client ab12 hydra events:look object:use"),
	      "a list as a file is not one line as asked");
	CHECK(fzn_rpc_client_list(&c, rows, 4u, &n) == FZN_RPC_OK && n == 2u && !strcmp(rows[0].key, ID_A)
	              && !strcmp(rows[0].list, "hydra events:look object:use") && !strcmp(rows[1].list, "beerssh"),
	      "what is let in is not read back");
	CHECK(fzn_rpc_client_list(&c, rows, 4u, &n) != FZN_RPC_OK, "an app said with no list was read");
	CHECK(fzn_rpc_client_remove(&c, ID_A) == FZN_RPC_OK && !strncmp(told.asked[3], "remove client " ID_A, 79u), "one let go");
	CHECK(fzn_rpc_client_add(&c, "ab12", "Hydra x", 7u, card, sizeof card) != FZN_RPC_OK && told.at == 4u,
	      "a list that does not read was sent");
}

/* A PERSON'S BUTTON, sec 1931: pressed, read, taken back. */
static void test_a_halt(void)
{
	static struct script told = { { "ok", "ok halted " ID_A, "ok none", "ok", "ok halted short" }, 0, 5, 0, { { 0 } } };
	char by[65];
	int halted = 0;

	on(&c, &told);
	CHECK(fzn_rpc_halt(&c) == FZN_RPC_OK && !strcmp(told.asked[0], "add halt"), "not halted");
	CHECK(fzn_rpc_halted(&c, &halted, by) == FZN_RPC_OK && halted && !strcmp(by, ID_A), "who pressed it is not read");
	CHECK(fzn_rpc_halted(&c, &halted, by) == FZN_RPC_OK && !halted && !by[0], "none read as a halt");
	CHECK(fzn_rpc_unhalt(&c) == FZN_RPC_OK && !strcmp(told.asked[3], "remove halt"), "not taken back");
	CHECK(fzn_rpc_halted(&c, &halted, by) != FZN_RPC_OK && !halted, "a key cut short was read");
}

static void test_the_estates_rules(void)
{
	struct script s = { { "ok 0 1 1 01234567,manage,everything,all,0,login:al%20ice",
		              "ok 1 1 0 89abcdef,use,object,0123456789abcdef+fedcba9876543210,1796774400,fuzznet:" ID_A },
		            0, 2, 0, { { 0 } } };
	struct script bad = { { "ok 0 1 0 01234567,rule,everything,all,0,login:a" }, 0, 1, 0, { { 0 } } };
	struct script cut = { { "ok 0 1 0 01234567,look,object,0123456789abcde,0,login:a" }, 0, 1, 0, { { 0 } } };
	struct script make = { { "ok 89abcdef" }, 0, 1, 0, { { 0 } } };
	struct script spare = { { "ok " ID_A " 600" }, 0, 1, 0, { { 0 } } };
	static struct rules_read all;
	char id[9];
	uint64_t seconds = 0;

	on(&c, &s);
	CHECK(fzn_rpc_visit_rules(&c, rule_read, &all) == FZN_RPC_OK && all.n == 2u && strcmp(s.asked[1], "list rule 1") == 0,
	      "the rules were not read to the last page");
	CHECK(all.rows[0].level == FZN_RPC_RULE_MANAGE && !all.rows[0].what[0] && !all.rows[0].machine_count
	              && strcmp(all.rows[0].who, "login:al ice") == 0 && all.rows[1].level == FZN_RPC_RULE_USE
	              && strcmp(all.rows[1].what, "object") == 0 && all.rows[1].machine_count == 2u
	              && strcmp(all.rows[1].machines[1], "fedcba9876543210") == 0 && all.rows[1].until_s == 1796774400u,
	      "a rule was read for something else");
	on(&c, &bad);
	CHECK(fzn_rpc_visit_rules(&c, rule_read, &all) != FZN_RPC_OK, "a level nobody knows was read");
	on(&c, &cut);
	CHECK(fzn_rpc_visit_rules(&c, rule_read, &all) != FZN_RPC_OK, "a machine cut short was read");
	{
		/* FROM EITHER END, sec 1888: a rule of nothing, and where the rules start. */
		struct script no = { { "ok 0 1 0 01234567,nothing,hostup,all,0,machine:all" }, 0, 1, 0, { { 0 } } };
		struct script from = { { "ok allow", "ok deny", "ok none", "ok maybe", "ok deny" }, 0, 5, 0, { { 0 } } };
		int f = 7;

		on(&c, &no);
		all.n = 2u;
		CHECK(fzn_rpc_visit_rules(&c, rule_read, &all) == FZN_RPC_OK && all.n == 3u && all.rows[2].level == FZN_RPC_RULE_NOTHING
		              && strcmp(all.rows[2].who, "machine:all") == 0 && strcmp(all.rows[2].what, "hostup") == 0,
		      "a rule of nothing was not read");
		on(&c, &from);
		CHECK(fzn_rpc_visit_rule_default(&c, &f) == FZN_RPC_OK && f == FZN_RPC_RULE_FROM_ALLOW && strcmp(from.asked[0], "get rule default") == 0
		              && fzn_rpc_visit_rule_default(&c, &f) == FZN_RPC_OK && f == FZN_RPC_RULE_FROM_DENY
		              && fzn_rpc_visit_rule_default(&c, &f) == FZN_RPC_OK && f == FZN_RPC_RULE_FROM_NONE
		              && fzn_rpc_visit_rule_default(&c, &f) != FZN_RPC_OK,
		      "where the rules start was not read");
		CHECK(fzn_rpc_visit_rule_default_set(&c, FZN_RPC_RULE_FROM_DENY) == FZN_RPC_OK && strcmp(from.asked[4], "set rule default deny") == 0
		              && fzn_rpc_visit_rule_default_set(&c, 5) != FZN_RPC_OK,
		      "where the rules start was not set as asked");
		{
			/* GROUPS, sec 1892. */
			struct script mem = { { "ok 0123abcd", "ok 0 2 0 0123abcd,admins,login:al%20ice 89abcdef,servers,machine:0123456789abcdef" },
				               0, 2, 0, { { 0 } } };
			char mid[9];

			on(&c, &mem);
			members_seen = 0;
			CHECK(fzn_rpc_visit_member_add(&c, "admins", "login:al ice", mid) == FZN_RPC_OK && !strcmp(mid, "0123abcd")
			              && !strcmp(mem.asked[0], "add rule member admins login:al%20ice")
			              && fzn_rpc_visit_members(&c, member_seen, NULL) == FZN_RPC_OK && members_seen == 2,
			      "a group's member was not made or read as it is");
			CHECK(fzn_rpc_visit_member_add(&c, "two words", "login:a", mid) != FZN_RPC_OK, "a group of two words was asked for");
		}
	}
	on(&c, &make);
	CHECK(fzn_rpc_visit_rule_add(&c, &all.rows[1], id) == FZN_RPC_OK && strcmp(id, "89abcdef") == 0
	              && strcmp(make.asked[0], "add rule use object 0123456789abcdef,fedcba9876543210 until=1796774400 fuzznet:" ID_A) == 0,
	      "a rule was not asked for as it is");
	{
#define THEY "2222222222222222222222222222222222222222222222222222222222222222"
		struct script pw = { { "ok 2 0 2 1 device," THEY ",there,1797000000,-,new,- later," THEY ",there,1,-,new,-",
			               "ok 2 2 1 0 rule,01234567,gone,1797000001," THEY ",seen,look%20everything%20all%20login:al", "ok 3 0 0 0", "ok 1",
			               "ok 1 0 1 0 device," THEY ",there,x,-,new,-" }, 0, 5, 0, { { 0 } } };
		fzn_rpc_power_t got[4];
		size_t news = 0;

		memset(got, 0, sizeof got);
		on(&c, &pw);
		CHECK(fzn_rpc_power(&c, power_kept, got, &news) == FZN_RPC_OK && news == 2 && strcmp(pw.asked[1], "list power 2") == 0 && got[1].present
		              && got[1].at_s == 1797000000u && !got[1].by[0] && !got[1].seen && strcmp(got[1].key, THEY) == 0 && !got[0].kind,
		      "a device let in was not told");
		CHECK(strcmp(got[3].key, "01234567") == 0 && !got[3].present && got[3].seen && strcmp(got[3].by, THEY) == 0
		              && strcmp(got[3].line, "look everything all login:al") == 0,
		      "a rule ended was not told");
		CHECK(fzn_rpc_power(&c, NULL, NULL, &news) == FZN_RPC_OK && news == 3 && fzn_rpc_power_seen(&c, 1797000001u) == FZN_RPC_OK
		              && strcmp(pw.asked[3], "set power seen 1797000001") == 0,
		      "the count alone, or that it was seen, was not asked");
		CHECK(fzn_rpc_power(&c, power_kept, got, NULL) != FZN_RPC_OK, "a row that does not read was taken");
	}
	{
#define CHECKED "012345678901234567890123456789012345678901234567890123456789"
#define THEM "1111111111111111111111111111111111111111111111111111111111111111"
		struct script chk = { { "ok " CHECKED " 0", "ok " CHECKED " 1797000000", "ok 12345 0", "ok 0 1 1 " THEM ",1797000000",
			                "ok 1 1 0 " THEM ",1797000001" }, 0, 5, 0, { { 0 } } };
		fzn_rpc_contact_check_t k, set;
		uint64_t sum = 0;

		on(&c, &chk);
		CHECK(fzn_rpc_contact_check(&c, "bob", 3, &k) == FZN_RPC_OK && strcmp(chk.asked[0], "get contact-check bob") == 0 && !k.checked_s
		              && strcmp(k.digits, CHECKED) == 0 && strncmp(k.spoken, "01234 56789 01234 ", 18) == 0 && strlen(k.spoken) == 71
		              && strcmp(k.code, "FZK1:" CHECKED) == 0,
		      "the number to compare was not read");
		CHECK(fzn_rpc_contact_checked_set(&c, "bob", 3, 1, &set) == FZN_RPC_OK && strcmp(chk.asked[1], "set contact-check bob yes") == 0
		              && set.checked_s == 1797000000u,
		      "a contact was not said to be checked");
		CHECK(fzn_rpc_contact_check(&c, "bob", 3, &set) != FZN_RPC_OK && fzn_rpc_contact_check(&c, "b\tob", 4, &set) == FZN_RPC_ERR_INVALID_PEER_NAME
		              && fzn_rpc_contact_check(&c, " bob", 4, &set) == FZN_RPC_ERR_INVALID_PEER_NAME,
		      "a number cut short was taken, or a name that is none");
		CHECK(fzn_rpc_contacts_checked(&c, checked_sum, &sum) == FZN_RPC_OK && strcmp(chk.asked[4], "list contact-check 1") == 0
		              && sum == 2u * 1797000000u + 1u,
		      "those checked were not all read");
		CHECK(fzn_rpc_contact_check_same(&k, k.code, strlen(k.code)) == 1 && fzn_rpc_contact_check_same(&k, k.spoken, strlen(k.spoken)) == 1
		              && fzn_rpc_contact_check_same(&k, "1" CHECKED, 60) == 0,
		      "the same number is another, or another the same");
		CHECK(fzn_rpc_contact_check_same(&k, CHECKED, 59) == -1 && fzn_rpc_contact_check_same(&k, CHECKED "0", 61) == -1
		              && fzn_rpc_contact_check_same(&k, "FZC1:AAAA", 9) == -1,
		      "what is no number is another number");
	}
	{
		struct script why = { { "ok use visit/rule/89abcdef shut login", "ok nothing - open -", "ok all x open login" }, 0, 3, 0, { { 0 } } };
		fzn_rpc_visit_why_t w;

		on(&c, &why);
		CHECK(fzn_rpc_visit_why(&c, "login:al ice", "object", &w) == FZN_RPC_OK && strcmp(why.asked[0], "get rule login:al%20ice object") == 0
		              && w.level == FZN_RPC_RULE_USE && strcmp(w.rule, "89abcdef") == 0 && !w.by[0] && !w.open && w.login,
		      "why somebody may was not read");
		CHECK(fzn_rpc_visit_why(&c, "login:a", "", &w) == FZN_RPC_OK && strcmp(why.asked[1], "get rule login:a") == 0 && !w.level && !w.rule[0]
		              && w.open && !w.login && fzn_rpc_visit_why(&c, "login:a", "", &w) != FZN_RPC_OK,
		      "why somebody may not was not read, or a level nobody knows was");
	}
	on(&c, &spare);
	CHECK(fzn_rpc_spare_use(&c, "FZS1:AB CD\nEF", 13, &seconds) == FZN_RPC_OK && seconds == 600u
	              && strcmp(spare.asked[0], "put spare FZS1:ABCDEF") == 0,
	      "a spare typed with spaces was not asked for whole");
}

/* `list tasks [all] INDEX`, fuzznet secs 1642, 1669: DUE,DONE,ID,DEPTH,TITLE,
 * `-` for no due day. */
static void test_the_tasks_are_read(void)
{
	struct script s = { { "ok 2 0 1893801600,0," ID_A ",0,Rent -,1," ID_B ",2,Some%20day" }, 0, 1, 0, { { 0 } } };
	struct script bad = { { "ok 1 0 x,0," ID_A ",0,Rent" }, 0, 1, 0, { { 0 } } };
	struct script deep = { { "ok 1 0 -,0," ID_A ",x,Rent" }, 0, 1, 0, { { 0 } } };
	static fzn_rpc_agenda_row_t rows[4];
	size_t count = 0, total = 0;

	on(&c, &s);
	CHECK(fzn_rpc_tasks(&c, 1, rows, 4, &count, &total) == FZN_RPC_OK && count == 2 && total == 2
	              && !strcmp(s.asked[0], "list tasks all 0"),
	      "the tasks were not read, all asked");
	CHECK(rows[0].all_day && rows[0].start == 1893801600 && !rows[0].end && !strcmp(rows[0].title, "Rent")
	              && !rows[1].all_day && rows[1].end == 1 && rows[1].id[0] == 0xbb && !strcmp(rows[1].title, "Some day"),
	      "a task's due day, whether done, its id and title were not read");
	CHECK(rows[0].depth == 0 && rows[1].depth == 2, "a subtask's depth was not read (sec 1669)");
	on(&c, &bad);
	CHECK(fzn_rpc_tasks(&c, 0, rows, 4, &count, &total) != FZN_RPC_OK, "a due day that is no number was taken");
	on(&c, &deep);
	CHECK(fzn_rpc_tasks(&c, 0, rows, 4, &count, &total) != FZN_RPC_OK, "a depth that is no number was taken");
	{
		struct script d = { { "ok", "ok", "error not a task" }, 0, 3, 0, { { 0 } } };
		static const uint8_t id[32] = { 0xaa };

		on(&c, &d);
		CHECK(fzn_rpc_task_done(&c, id, 1) == FZN_RPC_OK
		              && !strcmp(d.asked[0], "set note aa00000000000000000000000000000000000000000000000000000000000000 done"),
		      "a task was not marked done by its id");
		CHECK(fzn_rpc_task_done(&c, id, 0) == FZN_RPC_OK && !strcmp(d.asked[1] + 73, " undone"),
		      "a task was not marked not done");
		CHECK(fzn_rpc_task_done(&c, id, 1) != FZN_RPC_OK, "a refusal was taken");
	}
	/* PUT OFF AND DISMISSED, sec 1665. */
	{
		struct script d = { { "ok", "ok", "error no alarm" }, 0, 3, 0, { { 0 } } };
		static const uint8_t id[32] = { 0xaa };

		on(&c, &d);
		CHECK(fzn_rpc_alarm_put_off(&c, id, 600) == FZN_RPC_OK
		              && !strcmp(d.asked[0], "set note aa00000000000000000000000000000000000000000000000000000000000000 snooze 600"),
		      "an alarm was not put off by its item's id");
		CHECK(fzn_rpc_alarm_put_off(&c, id, 0) == FZN_RPC_OK && !strcmp(d.asked[1] + 73, " dismiss"),
		      "an alarm was not dismissed");
		CHECK(fzn_rpc_alarm_put_off(&c, id, 60) != FZN_RPC_OK, "a refusal was taken");
	}
	/* ONE OCCURRENCE SKIPPED, sec 1670. */
	{
		struct script d = { { "ok", "error the event does not repeat" }, 0, 2, 0, { { 0 } } };
		static const uint8_t id[32] = { 0xaa };

		on(&c, &d);
		CHECK(fzn_rpc_occurrence_skip(&c, id, 1930381200) == FZN_RPC_OK
		              && !strcmp(d.asked[0], "set note aa00000000000000000000000000000000000000000000000000000000000000 skip 1930381200"),
		      "an occurrence was not skipped by its event's id and start");
		CHECK(fzn_rpc_occurrence_skip(&c, id, 1930381200) != FZN_RPC_OK, "a refusal was taken");
		/* A LINE PAST THE SCRIPT's REPLIES is still written in `asked`, so
		 * the slot after the last answered must stay empty. */
		CHECK(fzn_rpc_occurrence_skip(&c, id, -1) != FZN_RPC_OK && d.asked[2][0] == '\0',
		      "a start before 1970 asked nothing");
	}
	/* ONE OCCURRENCE MADE ITS OWN, sec 1684: the new event's id read. */
	{
		struct script d = { { "ok " ID_B, "ok notanid", "error no occurrence starts then" }, 0, 3, 0, { { 0 } } };
		static const uint8_t id[32] = { 0xaa };
		uint8_t made[32] = { 0 };

		on(&c, &d);
		CHECK(fzn_rpc_occurrence_detach(&c, id, 1930467600, made) == FZN_RPC_OK
		              && !strcmp(d.asked[0], "set note aa00000000000000000000000000000000000000000000000000000000000000 detach 1930467600")
		              && made[0] == 0xbb && made[31] == 0x02,
		      "an occurrence was not made its own, or its new id not read");
		CHECK(fzn_rpc_occurrence_detach(&c, id, 1930467600, made) != FZN_RPC_OK, "an id that is none was taken");
		CHECK(fzn_rpc_occurrence_detach(&c, id, 1930467600, made) != FZN_RPC_OK, "a refusal was taken");
		CHECK(fzn_rpc_occurrence_detach(&c, id, -1, made) != FZN_RPC_OK && d.asked[3][0] == '\0',
		      "a start before 1970 asked nothing");
	}
	/* TWO ENTRIES MADE ONE, sec 1687. */
	{
		struct script d = { { "ok", "error not an address-book entry" }, 0, 2, 0, { { 0 } } };
		static const uint8_t keep[32] = { 0xaa }, other[32] = { 0xbb };

		on(&c, &d);
		CHECK(fzn_rpc_person_merge(&c, keep, other) == FZN_RPC_OK
		              && !strcmp(d.asked[0], "set note aa00000000000000000000000000000000000000000000000000000000000000 merge bb00000000000000000000000000000000000000000000000000000000000000"),
		      "two entries were not merged by their ids, the kept one first");
		CHECK(fzn_rpc_person_merge(&c, keep, other) != FZN_RPC_OK, "a refusal was taken");
	}
	/* THIS AND EVERY LATER ONE, sec 1685: the new series' id read. */
	{
		struct script d = { { "ok " ID_B, "ok notanid", "error the first occurrence: that is every one" },
			            0, 3, 0, { { 0 } } };
		static const uint8_t id[32] = { 0xaa };
		uint8_t made[32] = { 0 };

		on(&c, &d);
		CHECK(fzn_rpc_occurrence_split(&c, id, 1931522400, made) == FZN_RPC_OK
		              && !strcmp(d.asked[0], "set note aa00000000000000000000000000000000000000000000000000000000000000 split 1931522400")
		              && made[0] == 0xbb && made[31] == 0x02,
		      "a series was not split, or the new one's id not read");
		CHECK(fzn_rpc_occurrence_split(&c, id, 1931522400, made) != FZN_RPC_OK, "an id that is none was taken");
		CHECK(fzn_rpc_occurrence_split(&c, id, 1931522400, made) != FZN_RPC_OK, "a refusal was taken");
		CHECK(fzn_rpc_occurrence_split(&c, id, -1, made) != FZN_RPC_OK && d.asked[3][0] == '\0',
		      "a start before 1970 asked nothing");
	}
}

/* `list people INDEX`, fuzznet sec 1646: ID,EMAIL,PHONE,NAME, paged, an
 * empty email or phone read as none. */
static void test_the_people_are_read(void)
{
	struct script s = { { "ok 3 0 " ID_A ",anna@example.org,,Anna%20Svensson " ID_B ",,+46%208%20555,Erik",
		              "ok 3 2 " ID_A ",,,Old" },
		            0, 2, 0, { { 0 } } };
	struct script bad = { { "ok 1 0 notanid,,,x" }, 0, 1, 0, { { 0 } } };
	static fzn_rpc_person_row_t rows[4];
	size_t count = 0, total = 0;

	on(&c, &s);
	CHECK(fzn_rpc_people(&c, rows, 4, &count, &total) == FZN_RPC_OK && count == 3 && total == 3
	              && !strcmp(s.asked[0], "list people 0") && !strcmp(s.asked[1], "list people 2"),
	      "the people on two pages were not all read");
	CHECK(rows[0].id[0] == 0xaa && !strcmp(rows[0].name, "Anna Svensson") && !strcmp(rows[0].email, "anna@example.org")
	              && rows[0].phone_len == 0 && !strcmp(rows[1].phone, "+46 8 555") && rows[1].email_len == 0
	              && !strcmp(rows[2].name, "Old"),
	      "an entry's id, name, email and phone were not read");
	on(&c, &bad);
	CHECK(fzn_rpc_people(&c, rows, 4, &count, &total) != FZN_RPC_OK, "an id that is none was taken");
}

/* `list mail INDEX`, fuzznet sec 1653: ID,DATE,FROM,SUBJECT, paged, an
 * empty sender read as none. */
static void test_the_mail_is_read(void)
{
	struct script s = { { "ok 3 0 " ID_A ",1733313600,1,0,Anna,Lunch " ID_B ",1733213700,0,1,,R%c3%a4kning",
		              "ok 3 2 " ID_A ",0,0,0,Grace%20Hopper,Old" },
		            0, 2, 0, { { 0 } } };
	struct script bad = { { "ok 1 0 " ID_A ",-1,0,0,x,y" }, 0, 1, 0, { { 0 } } };
	struct script unread_bad = { { "ok 1 0 " ID_A ",5,2,0,x,y" }, 0, 1, 0, { { 0 } } };
	struct script flag_bad = { { "ok 1 0 " ID_A ",5,0,7,x,y" }, 0, 1, 0, { { 0 } } };
	struct script marks = { { "ok", "ok unchanged", "ok 7", "ok x" }, 0, 4, 0, { { 0 } } };
	uint8_t id[32];
	int changed = -1;
	static fzn_rpc_mail_row_t rows[4];
	size_t count = 0, total = 0;

	on(&c, &s);
	CHECK(fzn_rpc_mail(&c, rows, 4, &count, &total) == FZN_RPC_OK && count == 3 && total == 3
	              && !strcmp(s.asked[0], "list mail 0") && !strcmp(s.asked[1], "list mail 2"),
	      "the mail on two pages was not all read");
	CHECK(rows[0].id[0] == 0xaa && rows[0].date == 1733313600 && !strcmp(rows[0].from, "Anna")
	              && !strcmp(rows[0].subject, "Lunch") && rows[1].from_len == 0
	              && !strcmp(rows[1].subject, "R\xc3\xa4kning") && !strcmp(rows[2].from, "Grace Hopper"),
	      "a mail's id, date, sender and subject were not read");
	CHECK(rows[0].read == 1 && rows[1].read == 0 && rows[2].read == 0, "whether a mail was read was not read");
	CHECK(!rows[0].flagged && rows[1].flagged && !rows[2].flagged, "whether a mail was flagged was not read");
	/* A PAGE FROM THE THIRD, sec 2016: asked from there, and no further
	 * than the room given. */
	{
		struct script page = { { "ok 9 2 " ID_A ",0,0,0,Grace%20Hopper,Old " ID_B ",5,1,0,Bo,Hi" }, 0, 1, 0, { { 0 } } };

		on(&c, &page);
		CHECK(fzn_rpc_mail_page(&c, 0, 2, rows, 2, &count, &total) == FZN_RPC_OK && count == 2 && total == 9
		              && !strcmp(page.asked[0], "list mail 2") && page.at == 1 && !strcmp(rows[1].from, "Bo"),
		      "a page of the mail from the third was not asked from there, or read past its room");
	}
	on(&c, &bad);
	CHECK(fzn_rpc_mail(&c, rows, 4, &count, &total) != FZN_RPC_OK, "a date that is none was taken");
	on(&c, &unread_bad);
	CHECK(fzn_rpc_mail(&c, rows, 4, &count, &total) != FZN_RPC_OK, "a read that is neither 0 nor 1 was taken");
	on(&c, &flag_bad);
	CHECK(fzn_rpc_mail(&c, rows, 4, &count, &total) != FZN_RPC_OK, "a flag that is neither 0 nor 1 was taken");
	/* MARKED READ AND UNREAD, fuzznet sec 1693, and the count not read. */
	memset(id, 0, sizeof(id));
	id[0] = 0xaa;
	id[31] = 0x01;
	on(&c, &marks);
	CHECK(fzn_rpc_mail_read_set(&c, id, 1, &changed) == FZN_RPC_OK && changed == 1
	              && !strcmp(marks.asked[0], "set mail " ID_A " read"),
	      "a mail was not marked read");
	CHECK(fzn_rpc_mail_read_set(&c, id, 0, &changed) == FZN_RPC_OK && changed == 0
	              && !strcmp(marks.asked[1], "set mail " ID_A " unread"),
	      "a mark that changed nothing was not said so");
	CHECK(fzn_rpc_mail_unread(&c, &count) == FZN_RPC_OK && count == 7 && !strcmp(marks.asked[2], "get mail unread"),
	      "the unread count was not read");
	CHECK(fzn_rpc_mail_unread(&c, &count) != FZN_RPC_OK, "an unread count that is no number was taken");
	/* IN CONVERSATIONS, fuzznet sec 1662: DEPTH after DATE. */
	{
		struct script t = { { "ok 2 0 " ID_A ",1733313600,0,0,0,Anna,Lunch " ID_B ",1733400000,1,1,0,Bo,Re%3a%20Lunch" },
			            0, 1, 0, { { 0 } } };
		struct script deep = { { "ok 1 0 " ID_A ",1733313600,256,0,0,Anna,Lunch" }, 0, 1, 0, { { 0 } } };

		on(&c, &t);
		CHECK(fzn_rpc_mail_threads(&c, rows, 4, &count, &total) == FZN_RPC_OK && count == 2
		              && !strcmp(t.asked[0], "list mail threads 0") && rows[0].depth == 0 && rows[1].depth == 1
		              && !strcmp(rows[1].from, "Bo") && !strcmp(rows[1].subject, "Re: Lunch")
		              && rows[1].date == 1733400000 && !rows[0].read && rows[1].read,
		      "the mail in conversations was not asked so, or a row's depth not read beside its fields");
		on(&c, &deep);
		CHECK(fzn_rpc_mail_threads(&c, rows, 4, &count, &total) != FZN_RPC_OK, "a depth past 255 was taken");
	}
}

/* `list history ID FROM` and `get history ID N file PATH`, sec 1866. */
static void test_a_notes_versions_are_read(void)
{
	struct script s = { { "ok 3 0 1700000000123,00112233aabbccdd,here,A%20first%2c", "ok 3 1 1700000001000,00112233aabbccdd,pending,",
		              "ok 3 2 1700000002000,ffeeddccbbaa9988,here,Third" },
		            0, 3, 0, { { 0 } } };
	struct script w = { { "ok 12" }, 0, 1, 0, { { 0 } } };
	struct script bad = { { "ok 1 0 1700000000123,0011,here,x" }, 0, 1, 0, { { 0 } } };
	struct script none = { { "ok 5 0" }, 0, 1, 0, { { 0 } } };
	static fzn_rpc_note_version_t rows[4];
	static const uint8_t id[32] = { 0xaa };
	size_t count = 0, total = 0;
	uint64_t size = 0;

	on(&c, &s);
	CHECK(fzn_rpc_note_versions(&c, id, 0, rows, 4, &count, &total) == FZN_RPC_OK && count == 3 && total == 3
	              && !strcmp(s.asked[2] + 78, "2"),
	      "a note's versions on three pages were not all read");
	CHECK(rows[0].ms == 1700000000123u && !strcmp(rows[0].title, "A first,") && rows[0].here && !rows[1].here && !rows[1].title[0]
	              && !strcmp(rows[2].writer, "ffeeddccbbaa9988"),
	      "a version's time, writer, title or whether it is here was not read");
	on(&c, &w);
	CHECK(fzn_rpc_note_version_write(&c, id, 2, "/tmp/a b", &size) == FZN_RPC_OK && size == 12
	              && !strcmp(w.asked[0] + 76, " 2 file /tmp/a b"),
	      "a version was not written where asked");
	CHECK(fzn_rpc_note_version_write(&c, id, 2, "a b", &size) != FZN_RPC_OK, "a relative path was sent");
	on(&c, &bad);
	CHECK(fzn_rpc_note_versions(&c, id, 0, rows, 4, &count, &total) != FZN_RPC_OK, "a writer that is no key's half was taken");
	on(&c, &none);
	CHECK(fzn_rpc_note_versions(&c, id, 0, rows, 4, &count, &total) == FZN_RPC_OK && !count, "a page of nothing was asked for again");
}

/* `get note ID parts INDEX`, fuzznet sec 1643: SIZE,TYPE,NAME a row, `-`
 * for a size the node cannot say; `get note ID part N PATH` answers the
 * bytes written. */
static void test_a_mails_parts_are_read(void)
{
	struct script s = { { "ok 3 0 237600,image/jpeg,h%c3%a4r%2c1.jpg -,application/pdf,",
		              "ok 3 2 4,text/plain,a.txt" },
		            0, 2, 0, { { 0 } } };
	struct script w = { { "ok 237600" }, 0, 1, 0, { { 0 } } };
	struct script bad = { { "ok 1 0 big,image/jpeg,x" }, 0, 1, 0, { { 0 } } };
	static fzn_rpc_mail_part_t rows[4];
	static const uint8_t id[32] = { 0xaa };
	size_t count = 0, total = 0;
	uint64_t size = 0;

	on(&c, &s);
	CHECK(fzn_rpc_note_parts(&c, id, rows, 4, &count, &total) == FZN_RPC_OK && count == 3 && total == 3
	              && !strcmp(s.asked[0], "get note aa00000000000000000000000000000000000000000000000000000000000000 parts 0")
	              && !strncmp(s.asked[1] + 74, "parts 2", 7),
	      "a mail's parts on two pages were not all read");
	CHECK(rows[0].size == 237600 && !strcmp(rows[0].type, "image/jpeg") && !strcmp(rows[0].name, "h\xc3\xa4r,1.jpg")
	              && rows[1].size == FZN_RPC_PART_SIZE_UNKNOWN && rows[1].name_len == 0 && rows[2].size == 4,
	      "a part's size, type and name were not read");
	on(&c, &w);
	CHECK(fzn_rpc_note_part_write(&c, id, 2, "/home/x/a b.jpg", &size) == FZN_RPC_OK && size == 237600
	              && !strcmp(w.asked[0] + 73, " part 2 /home/x/a b.jpg"),
	      "a part was not written where asked");
	CHECK(fzn_rpc_note_part_write(&c, id, 0, "relative", &size) != FZN_RPC_OK, "a relative path was sent");
	on(&c, &bad);
	CHECK(fzn_rpc_note_parts(&c, id, rows, 4, &count, &total) != FZN_RPC_OK, "a size that is no number was taken");
}

/* `get note FOLDER mbox|vcf|ics [FROM] PATH`, fuzznet secs 1655-1657:
 * `WRITTEN LEFT BYTES NEXT`, a page at a time. */
static void test_a_folder_is_written_as_an_mbox(void)
{
	struct script w = { { "ok 12 1 40960000000 0" }, 0, 1, 0, { { 0 } } };
	struct script ics = { { "ok 2 0 300 0" }, 0, 1, 0, { { 0 } } };
	struct script pages = { { "ok 256 0 1000 256", "ok 3 2 30 0" }, 0, 2, 0, { { 0 } } };
	struct script stuck = { { "ok 1 0 10 5", "ok 1 0 10 3" }, 0, 2, 0, { { 0 } } };
	struct script bad = { { "ok 12 x 4 0" }, 0, 1, 0, { { 0 } } };
	static const uint8_t folder[32] = { 0xbb };
	size_t written = 0, left_out = 0;
	uint64_t bytes = 0;

	on(&c, &w);
	CHECK(fzn_rpc_notes_folder_write(&c, folder, FZN_RPC_FOLDER_MBOX, "/home/x/mail box", &written, &left_out, &bytes) == FZN_RPC_OK
	              && written == 12 && left_out == 1 && bytes == 40960000000ull
	              && !strcmp(w.asked[0], "get note bb00000000000000000000000000000000000000000000000000000000000000 "
	                                     "mbox /home/x/mail box"),
	      "a folder's mbox was not asked for, or its counts not read");
	CHECK(fzn_rpc_notes_folder_write(&c, folder, FZN_RPC_FOLDER_MBOX, "relative", &written, &left_out, &bytes) != FZN_RPC_OK,
	      "a relative path was sent");
	on(&c, &ics);
	CHECK(fzn_rpc_notes_folder_write(&c, folder, FZN_RPC_FOLDER_ICS, "/c.ics", &written, &left_out, &bytes)
	                      == FZN_RPC_OK
	              && !strcmp(ics.asked[0] + 74, "ics /c.ics") && written == 2 && left_out == 0 && bytes == 300,
	      "a folder's calendar was not asked for as ics");
	CHECK(fzn_rpc_notes_folder_write(&c, folder, (enum fzn_rpc_folder_format)3, "/x", &written, &left_out, &bytes)
	              != FZN_RPC_OK,
	      "a format past the three was sent");
	on(&c, &pages);
	CHECK(fzn_rpc_notes_folder_write(&c, folder, FZN_RPC_FOLDER_VCF, "/b.vcf", &written, &left_out, &bytes)
	                      == FZN_RPC_OK
	              && !strcmp(pages.asked[0] + 74, "vcf /b.vcf") && !strcmp(pages.asked[1] + 74, "vcf 256 /b.vcf")
	              && written == 259 && left_out == 2 && bytes == 1030,
	      "a folder's second page was not asked for from where the first ended, or the pages not summed (sec 1657)");
	on(&c, &stuck);
	CHECK(fzn_rpc_notes_folder_write(&c, folder, FZN_RPC_FOLDER_MBOX, "/x", &written, &left_out, &bytes) != FZN_RPC_OK,
	      "a page going back was taken");
	on(&c, &bad);
	CHECK(fzn_rpc_notes_folder_write(&c, folder, FZN_RPC_FOLDER_MBOX, "/x", &written, &left_out, &bytes) != FZN_RPC_OK,
	      "a count that is no number was taken");
}

/* `add import PARENT [FROM] PATH`, fuzznet secs 991 and 1659: `IMPORTED
 * ALREADY UNDATED REFUSED PENDING ATTACHED UPDATED NEXT`, then the refused
 * as REASON,TITLE, a page at a time and summed. */
static void test_an_import_says_what_a_later_revision_replaced(void)
{
	struct script s = { { "ok 2 1 0 1 0 0 3 256 unparsed,bad", "ok 1 0 0 0 0 0 4 0" }, 0, 2, 0, { { 0 } } };
	struct script old = { { "ok 2 1 0 0 0 0 0" }, 0, 1, 0, { { 0 } } };
	static const uint8_t folder[32] = { 0xbb };
	fzn_rpc_notes_import_resp_t r;

	on(&c, &s);
	CHECK(fzn_rpc_notes_import(&c, folder, "/a.ics", 6, &r) == FZN_RPC_OK && r.imported == 3 && r.already == 1
	              && r.refused == 1 && r.updated == 7 && !strcmp(r.refused_titles, "unparsed: bad\n")
	              && !strcmp(s.asked[1] + 76, "256 /a.ics"),
	      "the items a later revision replaced were not read and summed across the pages (sec 1659)");
	on(&c, &old);
	CHECK(fzn_rpc_notes_import(&c, folder, "/a.ics", 6, &r) != FZN_RPC_OK,
	      "a reply one count short was taken");
	/* A PAGE AT A TIME for a caller saying how far (sec 1710; fuzzypickles,
	 * inbox 20261206T2340Z): each page's own counts, and where to go on. */
	{
		struct script p = { { "ok 2 1 0 1 0 0 3 256 unparsed,bad", "ok 1 0 0 0 0 0 4 0" }, 0, 2, 0, { { 0 } } };
		struct script back = { { "ok 1 0 0 0 0 0 0 5" }, 0, 1, 0, { { 0 } } };
		size_t next = 9;

		on(&c, &p);
		CHECK(fzn_rpc_notes_import_page(&c, folder, "/a.ics", 6, 0, &r, &next) == FZN_RPC_OK && next == 256
		              && r.imported == 2 && r.refused == 1 && !strcmp(r.refused_titles, "unparsed: bad\n")
		              && fzn_rpc_notes_import_page(&c, folder, "/a.ics", 6, next, &r, &next) == FZN_RPC_OK
		              && next == 0 && r.imported == 1 && r.updated == 4 && !r.refused_titles[0]
		              && !strcmp(p.asked[1] + 76, "256 /a.ics"),
		      "an import a page at a time did not give each page's counts and where to go on");
		on(&c, &back);
		CHECK(fzn_rpc_notes_import_page(&c, folder, "/a.ics", 6, 9, &r, &next) != FZN_RPC_OK,
		      "a page that went back was taken");
	}
}

/* `list agenda FROM TO INDEX`, fuzznet sec 1637: paged, each row
 * START,END,DAY,TYPE,ID,TITLE, the title escaped; a full array stops the
 * reading, the total still said. */
static void test_the_agenda_is_read_across_pages(void)
{
	struct script s = { { "ok 3 0 100,200,0,6," ID_A ",Planning%2c%20weekly 300,300,0,6," ID_B ",Early",
		              "ok 3 2 400,486800,1,7," ID_A ",Rent" },
		            0, 2, 0, { { 0 } } };
	struct script t = { { "ok 3 0 100,200,0,6," ID_A ",Planning 300,300,0,6," ID_B ",Early" }, 0, 1, 0, { { 0 } } };
	struct script bad = { { "ok 1 0 100,200,0,6,notanid,x" }, 0, 1, 0, { { 0 } } };
	struct script off = { { "ok 2 0 100,200,2,6," ID_A ",Standup 300,400,3,6," ID_B ",Offsite" }, 0, 1, 0, { { 0 } } };
	struct script past = { { "ok 1 0 100,200,4,6," ID_A ",x" }, 0, 1, 0, { { 0 } } };
	static fzn_rpc_agenda_row_t rows[4];
	size_t count = 0, total = 0;

	on(&c, &s);
	CHECK(fzn_rpc_agenda(&c, 0, 1000, rows, 4, &count, &total) == FZN_RPC_OK && count == 3 && total == 3,
	      "three occurrences on two pages were not all read");
	CHECK(strcmp(s.asked[0], "list agenda 0 1000 0") == 0 && strcmp(s.asked[1], "list agenda 0 1000 2") == 0,
	      "the second page was not asked from where the first ended");
	CHECK(rows[0].start == 100 && rows[0].end == 200 && !rows[0].all_day && rows[0].type == 6
	              && rows[0].id[0] == 0xaa && !strcmp(rows[0].title, "Planning, weekly"),
	      "a row was not read field by field, its title unescaped");
	CHECK(rows[2].all_day && rows[2].type == 7 && rows[2].end == 486800 && !strcmp(rows[2].title, "Rent"),
	      "a task's whole day was not read");
	on(&c, &t);
	CHECK(fzn_rpc_agenda(&c, 0, 1000, rows, 1, &count, &total) == FZN_RPC_OK && count == 1 && total == 3,
	      "a full array did not stop the reading with the total said");
	on(&c, &bad);
	CHECK(fzn_rpc_agenda(&c, 0, 1000, rows, 4, &count, &total) != FZN_RPC_OK, "a row with no id was taken");
	on(&c, &off);
	CHECK(fzn_rpc_agenda(&c, 0, 1000, rows, 4, &count, &total) == FZN_RPC_OK && count == 2 && rows[0].cancelled
	              && !rows[0].all_day && rows[1].cancelled && rows[1].all_day,
	      "DAY's flags were not read: 2 cancelled, 3 a cancelled whole day (sec 1661)");
	on(&c, &past);
	CHECK(fzn_rpc_agenda(&c, 0, 1000, rows, 4, &count, &total) != FZN_RPC_OK, "a DAY past its two flags was taken");
	CHECK(fzn_rpc_agenda(&c, 10, 10, rows, 4, &count, &total) == FZN_RPC_ERR_MALFORMED,
	      "an empty window was asked");
}

/* `list group FROM`: paged, each row NAME,COUNT,ID,ADMIN[,LINES]. */
static void test_groups_are_read_across_pages(void)
{
	struct script s = { { "ok 2 0 crew,3," ID_A ",1,7", "ok 2 1 band,2," ID_B ",0" }, 0, 2, 0,
		            { { 0 } } };
	fzn_rpc_group_list_resp_t out;

	memset(&out, 0, sizeof(out));
	on(&c, &s);
	CHECK(fzn_rpc_group_list(&c, &out) == FZN_RPC_OK && out.count == 2,
	      "two groups on two pages were not both read");
	CHECK(strcmp(s.asked[0], "list group 0") == 0 && strcmp(s.asked[1], "list group 1") == 0,
	      "the second page was not asked from where the first ended");
	CHECK(out.count == 2 && out.entries[0].name_len == 4 && memcmp(out.entries[0].name, "crew", 4) == 0
	              && out.entries[0].member_count == 3 && out.entries[0].is_admin
	              && out.entries[0].lines == 7 && out.entries[0].chat_id[0] == 0xaa
	              && out.entries[0].chat_id[31] == 0x01,
	      "a group's row was not read field by field");
	CHECK(out.count == 2 && !out.entries[1].is_admin && out.entries[1].lines == 0
	              && out.entries[1].chat_id[0] == 0xbb,
	      "a row without LINES was not read as holding none");
	fzn_rpc_group_list_release(&out);
}

/* A ROW THAT IS NOT ONE, and a page that answers from the wrong place. */
static void test_a_group_row_that_does_not_parse_is_unreadable(void)
{
	struct script s = { { "ok 1 0 crew,3," ID_A ",2" }, 0, 1, 0, { { 0 } } };
	struct script moved = { { "ok 1 5 crew,3," ID_A ",1" }, 0, 1, 0, { { 0 } } };
	fzn_rpc_group_list_resp_t out;

	memset(&out, 0, sizeof(out));
	on(&c, &s);
	CHECK(fzn_rpc_group_list(&c, &out) == FZN_RPC_ERR_MALFORMED && c.unreadable && c.answered,
	      "an ADMIN neither 0 nor 1 was read, or not called unreadable");
	fzn_rpc_group_list_release(&out);
	memset(&out, 0, sizeof(out));
	on(&c, &moved);
	CHECK(fzn_rpc_group_list(&c, &out) == FZN_RPC_ERR_MALFORMED && c.unreadable,
	      "a page from another FROM than asked was taken");
	fzn_rpc_group_list_release(&out);
}

/* `list message unread`: TOTAL FROM SHOWN, then KEY,COUNT,MORE (sec 1084). */
static void test_every_unread_count_is_read(void)
{
	struct script s = { { "ok 2 0 2 " ID_A ",4,0 " ID_B ",1,1" }, 0, 1, 0, { { 0 } } };
	fzn_rpc_unread_entry_t got[4];
	size_t count = 0, total = 0;

	on(&c, &s);
	CHECK(fzn_rpc_unread_all(&c, got, 4, &count, &total) == FZN_RPC_OK && count == 2 && total == 2,
	      "two conversations' unread counts were not read");
	CHECK(strcmp(s.asked[0], "list message unread") == 0, "the unread counts were not asked so");
	CHECK(count == 2 && got[0].key[0] == 0xaa && got[0].count == 4 && !got[0].more
	              && got[1].key[0] == 0xbb && got[1].count == 1 && got[1].more,
	      "an unread row was not read as KEY,COUNT,MORE");
}

/* WHY A CALL ENDED, in a person's words, and which endings are a missed call
 * (secs 1082, 1090): answered or turned away on another of the user's hosts
 * is said so and never missed; a ring the caller gave up on, or nobody took,
 * is. */
/* A PAST CALL IN WORDS, sec 1575: the conversation view's wording, the
 * length past an hour said with hours, a video said, cut to fit. */
static void test_a_past_call_in_words(void)
{
	fzn_rpc_call_past_t p;
	char out[64];

	memset(&p, 0, sizeof(p));
	p.out = 1;
	p.outcome = FZN_RPC_CALL_ANSWERED;
	p.seconds = 125u;
	CHECK(fzn_rpc_call_past_words(&p, "bob", out, sizeof(out)) == 20 && !strcmp(out, "You called bob, 2:05"),
	      "an answered call out was not said with its length");
	p.out = 0;
	p.seconds = 3725u;
	CHECK(fzn_rpc_call_past_words(&p, "bob", out, sizeof(out)) > 0 && !strcmp(out, "bob called you, 1:02:05"),
	      "a call past an hour was not said with its hours");
	p.outcome = FZN_RPC_CALL_MISSED;
	p.kinds = 2u;
	CHECK(fzn_rpc_call_past_words(&p, "bob", out, sizeof(out)) > 0 && !strcmp(out, "Missed call from bob (video)"),
	      "a missed video call was not said so");
	p.outcome = FZN_RPC_CALL_DECLINED;
	p.kinds = 0;
	CHECK(fzn_rpc_call_past_words(&p, "bob", out, sizeof(out)) > 0 && !strcmp(out, "You declined bob's call"),
	      "a call declined here was not said from this side");
	CHECK(fzn_rpc_call_past_words(&p, "bob", out, 4u) == 23 && !strcmp(out, "You"),
	      "words past the room were not cut, or their whole length not said");
	CHECK(fzn_rpc_call_past_words(NULL, "bob", out, sizeof(out)) == -1, "a null call was said");
	/* A GROUP'S CALL, sec 1984: said as the group's, never as from it. */
	p.out = 1;
	p.outcome = FZN_RPC_CALL_ANSWERED;
	p.seconds = 125u;
	CHECK(fzn_rpc_call_past_group_words(&p, "Cabin", out, sizeof(out)) > 0
	              && !strcmp(out, "You called everyone in Cabin, 2:05"),
	      "a group's call placed here was not said as the group's");
	p.out = 0;
	CHECK(fzn_rpc_call_past_group_words(&p, "Cabin", out, sizeof(out)) > 0 && !strcmp(out, "A call in Cabin, 2:05"),
	      "a group's call rung here was not said as the group's");
	p.outcome = FZN_RPC_CALL_DECLINED;
	CHECK(fzn_rpc_call_past_group_words(&p, "Cabin", out, sizeof(out)) > 0
	              && !strcmp(out, "You declined a call in Cabin"),
	      "a group's call declined here was not said so");
	CHECK(fzn_rpc_call_past_group_words(NULL, "Cabin", out, sizeof(out)) == -1, "a null group call was said");
	/* AND WHO RANG IT, sec 2054. */
	p.outcome = FZN_RPC_CALL_ANSWERED;
	CHECK(fzn_rpc_call_past_group_caller_words(&p, "Cabin", "cy", out, sizeof(out)) > 0
	              && !strcmp(out, "cy called everyone in Cabin, 2:05"),
	      "who rang a group's call was not said");
	p.outcome = FZN_RPC_CALL_MISSED;
	CHECK(fzn_rpc_call_past_group_caller_words(&p, "Cabin", "cy", out, sizeof(out)) > 0
	              && !strcmp(out, "Missed call from cy in Cabin"),
	      "a group's call missed was not said as from who rang");
	p.outcome = FZN_RPC_CALL_DECLINED;
	CHECK(fzn_rpc_call_past_group_caller_words(&p, "Cabin", "cy", out, sizeof(out)) > 0
	              && !strcmp(out, "You declined cy's call in Cabin"),
	      "a group's call declined here was not said as whose");
	CHECK(fzn_rpc_call_past_group_caller_words(&p, "Cabin", "", out, sizeof(out)) > 0
	              && !strcmp(out, "You declined a call in Cabin"),
	      "a group's call of nobody known was not said as before");
	p.out = 1;
	p.outcome = FZN_RPC_CALL_ANSWERED;
	CHECK(fzn_rpc_call_past_group_caller_words(&p, "Cabin", "cy", out, sizeof(out)) > 0
	              && !strcmp(out, "You called everyone in Cabin, 2:05"),
	      "a group's call rung here was said as another's");
}

static void test_a_missed_call_is_told_from_one_taken_elsewhere(void)
{
	CHECK(strcmp(fzn_rpc_ended_words("answered-elsewhere"), "answered on another of your devices") == 0,
	      "answered-elsewhere was not said in words");
	CHECK(strcmp(fzn_rpc_ended_words("declined-elsewhere"), "turned away on another of your devices") == 0,
	      "declined-elsewhere was not said in words");
	CHECK(strcmp(fzn_rpc_ended_words("eclipsed"), "eclipsed") == 0, "an unknown reason was not said as it came");
	CHECK(fzn_rpc_missed("hung-up") && fzn_rpc_missed("no-answer") && fzn_rpc_missed("gone"),
	      "a ring nobody took was not missed");
	CHECK(!fzn_rpc_missed("answered-elsewhere") && !fzn_rpc_missed("declined-elsewhere")
	              && !fzn_rpc_missed("declined") && !fzn_rpc_missed("ended") && !fzn_rpc_missed(NULL),
	      "a call taken or turned away was called missed");
}

/* A REFUSAL: the node's code mapped, its words kept, and it was answered. */
static void test_a_refusal_keeps_the_node_s_words(void)
{
	struct script s = { { "denied only the user may set that" }, 0, 1, 0, { { 0 } } };
	struct script bare = { { "unsupported" }, 0, 1, 0, { { 0 } } };

	on(&c, &s);
	CHECK(fzn_rpc_object_set(&c, "lamp", "on") == FZN_RPC_ERR_NOT_AUTHORIZED && c.answered
	              && !c.unreadable && strcmp(c.error, "only the user may set that") == 0,
	      "a denial was not mapped, or its words were lost");
	CHECK(strcmp(s.asked[0], "set object lamp on") == 0, "the set was not asked so");
	on(&c, &bare);
	CHECK(fzn_rpc_object_set(&c, "lamp", "on") == FZN_RPC_ERR_UNKNOWN_MSG_TYPE && c.error[0],
	      "a bare refusal was not told apart from a denial, or left no words");
}

/* A NULL NAME OR VALUE is refused, and nothing asked: the text verb's
 * `%s` was handed it, and a set went out as "set object lamp (null)". */
static void test_a_null_object_word_is_refused(void)
{
	struct script s = { { "ok" }, 0, 1, 0, { { 0 } } };
	fzn_rpc_object_t one;
	int found = 0;

	on(&c, &s);
	CHECK(fzn_rpc_object_set(&c, "lamp", NULL) == FZN_RPC_ERR_MALFORMED
	              && fzn_rpc_object_set(&c, NULL, "on") == FZN_RPC_ERR_MALFORMED
	              && fzn_rpc_object_add(&c, NULL, "on off") == FZN_RPC_ERR_MALFORMED
	              && fzn_rpc_object_remove(&c, NULL) == FZN_RPC_ERR_MALFORMED
	              && fzn_rpc_object_get(&c, NULL, &one, &found) == FZN_RPC_ERR_MALFORMED,
	      "an object call with a null name or value was not refused");
	CHECK(s.asked[0][0] == '\0', "an object call with a null name or value asked the node");
}

/* `ok held`, sec 1037: taken, and to be written a moment later. */
static void test_a_held_set_says_so(void)
{
	struct script held = { { "ok held" }, 0, 1, 0, { { 0 } } };
	struct script plain = { { "ok" }, 0, 1, 0, { { 0 } } };

	on(&c, &held);
	CHECK(fzn_rpc_object_set(&c, "lamp", "on") == FZN_RPC_OK && c.held,
	      "an `ok held` was not said to be held");
	on(&c, &plain);
	CHECK(fzn_rpc_object_set(&c, "lamp", "on") == FZN_RPC_OK && !c.held,
	      "a plain `ok` was said to be held");
}

/* `get object NAME`: VALUE AT BY ALLOWED, `-` for none; `absent`. */
static void test_an_object_is_read_or_absent(void)
{
	struct script s = { { "ok on 1700000000000 " ID_A " on|off", "ok absent" }, 0, 2, 0,
		            { { 0 } } };
	fzn_rpc_object_t o;
	int found = 0;

	on(&c, &s);
	CHECK(fzn_rpc_object_get(&c, "lamp", &o, &found) == FZN_RPC_OK && found
	              && strcmp(o.value, "on") == 0 && o.at_ms == 1700000000000ull
	              && strcmp(o.by, ID_A) == 0 && strcmp(o.allowed, "on|off") == 0,
	      "an object's value, time, setter and allowed words were not read");
	CHECK(fzn_rpc_object_get(&c, "door", &o, &found) == FZN_RPC_OK && !found,
	      "an absent object was found");
}

/* NOTHING ANSWERED: not `answered`, which is what tells a person to start
 * the node rather than read a refusal. */
static void test_nothing_answering_is_not_a_refusal(void)
{
	struct script s = { { 0 }, 1, 0, 0, { { 0 } } };

	on(&c, &s);
	CHECK(fzn_rpc_object_set(&c, "lamp", "on") == FZN_RPC_ERR_SEND_FAILED && !c.answered,
	      "a node that answered nothing was said to have answered");
	fzn_rpc_init(&c);
	CHECK(fzn_rpc_object_set(&c, "lamp", "on") == FZN_RPC_ERR_NO_PEER_TRANSPORT && !c.answered,
	      "a client with no node set asked one anyway");
}

/* WHAT A PAIRING REQUEST MAY SHOW, rpc_limits.h: an unauthenticated name is
 * printed in the list a person reads to decide whom to trust, so a control
 * character could forge or hide the key line beside it. UTF-8 stays. */
static void test_a_name_or_address_with_a_control_is_refused(void)
{
	CHECK(fzn_rpc_display_name_printable("alice", 5) && fzn_rpc_display_name_printable("", 0)
	              && fzn_rpc_display_name_printable("\xc3\xa5sa", 4),
	      "a plain, an empty or a UTF-8 display name was refused");
	CHECK(!fzn_rpc_display_name_printable("ali\nce", 6) && !fzn_rpc_display_name_printable("a\x1b[2J", 5)
	              && !fzn_rpc_display_name_printable("a\x7f", 2),
	      "a display name with a newline, an escape or DEL was let through");
	CHECK(fzn_rpc_address_printable("127.0.0.1:48080", 15) && !fzn_rpc_address_printable("", 0)
	              && !fzn_rpc_address_printable("host\r", 5),
	      "an address was judged wrongly: empty, or carrying a control");
}

/* A GROUP'S UNREAD, rpc_describe.c: lines past the read position, not at it. */
static void test_unread_counts_past_the_read_line(void)
{
	fzn_rpc_group_history_entry_t h[3];

	memset(h, 0, sizeof(h));
	h[0].seq = 4;
	h[1].seq = 5;
	h[2].seq = 6;
	CHECK(fzn_rpc_group_unread_since(h, 3, 4) == 2 && fzn_rpc_group_unread_since(h, 3, 6) == 0,
	      "a group's unread counted the line read, or one before it");
}

/* UNTRUSTED TEXT TO A TERMINAL: C0, DEL and UTF-8's C1 in caret form. */
static void test_untrusted_text_is_shown_in_caret_form(void)
{
	char out[32];

	CHECK(strcmp(fzn_rpc_tty_escape("a\x1b[0m\x7f", 6, out, sizeof(out)), "a^[[0m^?") == 0,
	      "an escape or DEL reached the terminal raw");
	CHECK(strcmp(fzn_rpc_tty_escape("x\xc2\x9b", 3, out, sizeof(out)), "xM-^[") == 0,
	      "a C1 control encoded as UTF-8 reached the terminal raw");
	CHECK(strlen(fzn_rpc_tty_escape("abcdef", 6, out, 4)) == 3, "the escape wrote past its room");
}

/* A SPEC PAST THE FIRST GUESS, rpc_sticker_read.c: 70 stickers, where room
 * for 64 is made first and grown to what the parse says it needs. */
static void test_a_long_sticker_spec_is_read_whole(void)
{
	static char spec[16384];
	fzn_sticker_manifest_t m;
	char err[128] = "";
	size_t at = 0, i;

	at += (size_t)snprintf(spec + at, sizeof(spec) - at, "name many\n");
	for (i = 1; i <= 70; i++)
		at += (size_t)snprintf(spec + at, sizeof(spec) - at,
		                       "sticker %zu static\ninline png 128 128 art/s%zu.png\n", i, i);
	CHECK(fzn_rpc_sticker_spec_read(spec, at, &m, err, sizeof(err)) == FZN_RPC_OK && m.count == 70,
	      "a spec of 70 stickers was not read whole");
	fzn_rpc_sticker_manifest_release(&m);
}

/* THE SCHEMA IN state/schema.h's WORDS, sec 1098: `list schema FROM` rows
 * KEY,TYPE,SCOPES,MIN,MAX,DEFAULT,UNIT,FLAGS,SUMMARY -- every type and flag
 * the node declares, kept, and a row written by its own verb left out. */
static void test_the_schema_is_read_in_the_node_s_words(void)
{
	static fzn_rpc_config_schema_resp_t out;
	struct script s = { { "ok 4 0 net/address,address,estate+host,0,64,-,-,advertised,where "
		              "peers/retention,duration,estate,60,99999,14d,s,safe-lower+restart,how "
		              "ui/odd,shiny,host,0,0,x,-,-,a-new-type "
		              "net/verbal,flag,host,0,1,off,-,verb,its-own-verb" },
		            0, 1, 0, { { 0 } } };

	on(&c, &s);
	CHECK(fzn_rpc_config_schema(&c, "", 0, &out) == FZN_RPC_OK && out.count == 3,
	      "the schema was not read, or a verb's own row was kept");
	CHECK(strcmp(s.asked[0], "list schema 0") == 0, "the schema was not asked so");
	CHECK(out.count == 3 && out.entries[0].type == FZN_SCHEMA_ADDRESS
	              && out.entries[0].scopes == (FZN_SCHEMA_ESTATE | FZN_SCHEMA_HOST)
	              && out.entries[0].flags == FZN_SCHEMA_ADVERTISED
	              && strcmp(out.entries[0].key, "net.address") == 0,
	      "an address setting lost its type, a scope or its advertised flag");
	CHECK(out.count == 3 && out.entries[1].type == FZN_SCHEMA_DURATION
	              && out.entries[1].scopes == FZN_SCHEMA_ESTATE
	              && out.entries[1].flags == (FZN_SCHEMA_SAFE_LOWER | FZN_SCHEMA_RESTART)
	              && out.entries[1].min == 60 && out.entries[1].max == 99999
	              && strcmp(out.entries[1].default_value, "14d") == 0,
	      "a duration lost its type, bounds, default or safe direction");
	CHECK(out.count == 3 && out.entries[2].type == FZN_SCHEMA_TEXT,
	      "a type this client does not know was not read as text");
}

/* A VALUE AND WHERE IT STANDS: `get schema KEY`, then `get setting here
 * KEY` -- `ok SCOPE RANK VALUE` or `ok absent`. A flag reads `on`, the
 * node's word. */
static void test_a_setting_says_where_it_stands(void)
{
	fzn_rpc_config_get_resp_t got;
	struct script host = { { "ok net/gps,flag,host,0,1,off,-,-,gps", "ok host 2 on" }, 0, 2, 0,
		               { { 0 } } };
	struct script above = { { "ok net/gps,flag,host,0,1,off,-,-,gps", "ok estate 2 off" }, 0, 2,
		                0, { { 0 } } };
	struct script none = { { "ok net/gps,flag,host,0,1,off,-,-,gps", "ok absent" }, 0, 2, 0,
		               { { 0 } } };

	on(&c, &host);
	CHECK(fzn_rpc_config_get(&c, "net.gps", 7, &got) == FZN_RPC_OK && got.set_at == FZN_SCHEMA_HOST
	              && strcmp(got.value, "on") == 0,
	      "a host's own value was not read as the host's, or not as `on`");
	CHECK(strcmp(host.asked[1], "get setting here net/gps") == 0, "the value was not asked here");
	on(&c, &above);
	CHECK(fzn_rpc_config_get(&c, "net.gps", 7, &got) == FZN_RPC_OK
	              && got.set_at == FZN_SCHEMA_ESTATE && strcmp(got.value, "off") == 0,
	      "a value set above the host was read as its own");
	on(&c, &none);
	CHECK(fzn_rpc_config_get(&c, "net.gps", 7, &got) == FZN_RPC_OK && got.set_at == 0
	              && strcmp(got.value, "off") == 0,
	      "an unset value did not read as the default");
}

/* BACK TO THE DEFAULT: `remove setting SCOPE KEY` where `set` writes it. */
static void test_a_setting_is_cleared_where_it_was_set(void)
{
	struct script host = { { "ok net/gps,flag,host,0,1,off,-,-,gps", "ok" }, 0, 2, 0, { { 0 } } };
	struct script estate = { { "ok call/ring,duration,estate,5,600,45s,s,-,ring", "ok" }, 0, 2, 0,
		                 { { 0 } } };

	on(&c, &host);
	CHECK(fzn_rpc_config_clear(&c, "net.gps", 7) == FZN_RPC_OK
	              && strcmp(host.asked[1], "remove setting host net/gps") == 0,
	      "a host's setting was not cleared on the host");
	on(&c, &estate);
	CHECK(fzn_rpc_config_clear(&c, "call.ring", 9) == FZN_RPC_OK
	              && strcmp(estate.asked[1], "remove setting estate call/ring") == 0,
	      "an estate's setting was not cleared for the estate");
}

/* A CALL'S MEDIA CHANNEL, sec 1113, over a socketpair standing in for the
 * node: the asking and the node's answer, a whole frame sent as two bytes of
 * length and a MEDIA, one received in two writes and handed out whole, the
 * next receive dropping it, nothing yet, and the node closing the channel. */
static void peer_write(int fd, const uint8_t *b, size_t n)
{
	if (write(fd, b, n) != (ssize_t)n)
		failures++;
}

static void test_a_media_channel_carries_whole_frames(void)
{
	static const uint8_t call[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	static const uint8_t ok_status[] = { 0, 3, 19, 0, 0 };
	static const uint8_t denied[] = { 0, 9, 19, 1, 6, 'n', 'o', ' ', 'w', 'a', 'y' };
	uint8_t got[64], frame[300], wire[2 + 10 + 11 + 300];
	fzn_rpc_media_t m;
	fzn_rpc_media_frame_t f;
	int sv[2];
	size_t i;

	for (i = 0; i < sizeof(frame); i++)
		frame[i] = (uint8_t)(i * 11u);
	/* REFUSED, in the node's words. */
	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "fixture: a socketpair");
	peer_write(sv[1], denied, sizeof(denied));
	fzn_rpc_init(&c);
	CHECK(fzn_rpc_media_attach(&c, &m, sv[0], call) == FZN_RPC_ERR_NOT_AUTHORIZED
	              && strcmp(c.error, "no way") == 0,
	      "a refused channel was not said in the node's words");
	close(sv[0]);
	close(sv[1]);

	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "fixture: a socketpair");
	peer_write(sv[1], ok_status, sizeof(ok_status));
	CHECK(fzn_rpc_media_attach(&c, &m, sv[0], call) == FZN_RPC_OK, "an accepted channel did not open");
	/* THE ASKING, as the node reads it: length 10, CALL, 128, the call. */
	CHECK(read(sv[1], got, 12) == 12 && got[0] == 0 && got[1] == 10 && got[2] == 18 && got[3] == 128
	              && memcmp(got + 4, call, 8) == 0,
	      "the channel's asking was not two bytes of length and a MEDIA_OPEN");

	/* A WHOLE FRAME SENT: length, CALL, 129, the call, stream, from, seq, at, media. */
	CHECK(fzn_rpc_media_send(&m, 2, 77, 1234, frame, sizeof(frame)) == FZN_RPC_OK,
	      "a whole frame was not sent");
	CHECK(read(sv[1], wire, sizeof(wire)) == (ssize_t)sizeof(wire)
	              && ((size_t)wire[0] << 8 | wire[1]) == 21u + sizeof(frame) && wire[3] == 129
	              && wire[12] == 2 && wire[18] == 77 && memcmp(wire + 23, frame, sizeof(frame)) == 0,
	      "a whole frame did not go as one MEDIA");
	CHECK(fzn_rpc_media_send(&m, 2, 78, 0, frame, FZN_RPC_MEDIA_MAX + 1u) == FZN_RPC_ERR_MALFORMED,
	      "a frame past the most was sent");

	/* ONE RECEIVED IN TWO WRITES: nothing until it is whole, then it whole. */
	wire[13] = 0;
	wire[14] = 3; /* from 3 */
	peer_write(sv[1], wire, 40);
	CHECK(fzn_rpc_media_recv(&m, &f) == 0, "half a frame was handed out");
	peer_write(sv[1], wire + 40, sizeof(wire) - 40);
	CHECK(fzn_rpc_media_recv(&m, &f) == 1 && f.stream == 2 && f.from == 3 && f.seq == 77
	              && f.at_ms == 1234 && f.media_len == sizeof(frame)
	              && memcmp(f.media, frame, sizeof(frame)) == 0,
	      "a frame in two writes was not handed out whole");
	CHECK(fzn_rpc_media_recv(&m, &f) == 0, "a frame was handed out twice");

	/* THE NODE LETS IT GO. */
	close(sv[1]);
	CHECK(fzn_rpc_media_recv(&m, &f) == FZN_RPC_ERR_SEND_FAILED, "a closed channel read as quiet");
	fzn_rpc_media_close(&m);
}


static void test_the_suite_can_tell_pass_from_fail(void)
{
	int before = failures;

	CHECK(0, "deliberate");
	CHECK(failures == before + 1, "a failing check was not counted");
	failures = before;
}

/* JOIN BY REQUEST, sec 1288: an offer opened for its seconds and closed,
 * a look asked, and what answered read -- the name unescaped, the
 * fingerprint and the code kept; a row of the wrong shape refused. */
/* A LOGIN'S AUTHORITIES with room for one of two: the first kept, and told
 * there are two (sec 1825); with room for both, both. */
static void test_login_authorities_say_how_many(void)
{
	struct script s = { { 0 }, 0, 2, 0, { { 0 } } };
	fzn_rpc_login_authority_t rows[2];
	size_t n = 0;

	s.replies[0] = "ok 2 " ID_A ",here " ID_B ",away";
	s.replies[1] = s.replies[0];
	on(&c, &s);
	memset(rows, 0, sizeof rows);
	CHECK(fzn_rpc_login_authorities(&c, "mail", rows, 1, &n) == FZN_RPC_ERR_BUFFER_TOO_SMALL && n == 2
	              && rows[0].how == FZN_RPC_LOGIN_HERE && !rows[1].how,
	      "room for one of two authorities said nothing, or wrote past it");
	CHECK(fzn_rpc_login_authorities(&c, "mail", rows, 2, &n) == FZN_RPC_OK && n == 2 && rows[1].how == FZN_RPC_LOGIN_AWAY,
	      "two authorities were not both read");
}

/* A CONTACT OF TWENTY HOSTS, a page each: `list device bob FROM`. */
static int twenty_pages(void *ctx, const char *verb, const char *arg, size_t arg_len, uint8_t *reply,
                        size_t reply_cap, size_t *reply_len)
{
	unsigned from = 0;
	int len;

	(void)ctx;
	if (strcmp(verb, "list") || arg_len < 11 || memcmp(arg, "device bob ", 11) || sscanf(arg + 11, "%u", &from) != 1
	    || from >= 20)
		return FZN_RPC_ERR_SEND_FAILED;
	len = snprintf((char *)reply, reply_cap, "ok 20 %u %016x000000000000000000000000000000000000000000000000,-,0", from,
	               from + 1);
	*reply_len = (size_t)len;
	return FZN_RPC_OK;
}

/* A CONTACT'S HOSTS past sixteen pages and past the room: every page read,
 * every host counted, the first `cap` written (sec 1825). */
static void test_contact_hosts_every_page(void)
{
	char hosts[20][17];
	size_t n = 0;

	fzn_rpc_init(&c);
	c.answer = twenty_pages;
	CHECK(fzn_rpc_contact_hosts(&c, "bob", 3, hosts, 4, &n) == FZN_RPC_ERR_BUFFER_TOO_SMALL && n == 20
	              && !strcmp(hosts[0], "0000000000000001"),
	      "room for four of twenty hosts said nothing");
	CHECK(fzn_rpc_contact_hosts(&c, "bob", 3, hosts, 20, &n) == FZN_RPC_OK && n == 20
	              && !strcmp(hosts[19], "0000000000000014"),
	      "a contact's hosts past sixteen pages were not all read");
}

/* DEVICES WAITING read by the verb, room for one of two: the first kept,
 * and told there are two (sec 1825). */
static void test_waiting_by_verb_says_how_many(void)
{
	struct script s = { { "ok 2 " ID_A " " ID_B }, 0, 1, 0, { { 0 } } };
	uint8_t keys[1][32];
	size_t n = 0;

	on(&c, &s);
	CHECK(fzn_rpc_device_waiting(&c, keys, 1, &n) == FZN_RPC_ERR_BUFFER_TOO_SMALL && n == 2 && keys[0][0] == 0xaa
	              && !strcmp(s.asked[0], "list invite"),
	      "room for one of two devices waiting, read by the verb, said nothing");
}

/* THE INVITES NOBODY HAS USED, sec 1897: read to the last page, and one ended by its name or
 * its code -- never by a key, which turns a device away, nor by nothing, which ends all. */
struct invites_read {
	fzn_rpc_invite_t rows[4];
	size_t n;
};

static void invite_read(void *ctx, const fzn_rpc_invite_t *one)
{
	struct invites_read *r = ctx;

	if (r->n < 4u)
		r->rows[r->n] = *one;
	r->n++;
}

static void test_invites_listed_and_ended(void)
{
	struct script s = { { "ok 3 00000000000000aa,1800000000,open,kept,box,- 00000000000000bb,1800000001,waits,-,-," ID_A,
		              "ok 3 00000000000000cc,1800000002,granted,kept,nas," ID_B, "ok", "ok", "ok FZI1:ABC", "ok 1 x,1,open,-,-,-",
		              "ok FZI1:ABCDEFGHIJ" }, 0, 7, 0, { { 0 } } };
	struct invites_read got;
	char code[12];
	size_t i;

	memset(&got, 0, sizeof got);
	on(&c, &s);
	CHECK(fzn_rpc_invites(&c, invite_read, &got) == FZN_RPC_OK && got.n == 3u && !strcmp(s.asked[1], "list invite open 2"),
	      "the invites were not read to the last page");
	CHECK(!strcmp(got.rows[0].id, "00000000000000aa") && got.rows[0].state == FZN_RPC_INVITE_OPEN && got.rows[0].kept
	              && !strcmp(got.rows[0].machine, "box") && got.rows[0].expires_at_s == 1800000000u && !got.rows[0].device[0],
	      "an open one was not read as it is");
	CHECK(got.rows[1].state == FZN_RPC_INVITE_WAITS && !got.rows[1].kept && !got.rows[1].machine[0] && got.rows[1].device[0] == 0xaa
	              && got.rows[2].state == FZN_RPC_INVITE_GRANTED && got.rows[2].device[0] == 0xbb,
	      "who waits, or who is let in, was not read");
	CHECK(fzn_rpc_invite_end(&c, "00000000000000aa") == FZN_RPC_OK && !strcmp(s.asked[2], "remove invite 00000000000000aa")
	              && fzn_rpc_invite_end(&c, "FZI1:ABC") == FZN_RPC_OK && !strcmp(s.asked[3], "remove invite FZI1:ABC"),
	      "one was not ended by its name, or by its code");
	i = s.at;
	CHECK(fzn_rpc_invite_end(&c, "") != FZN_RPC_OK && fzn_rpc_invite_end(&c, ID_A) != FZN_RPC_OK
	              && fzn_rpc_invite_end(&c, "aa bb") != FZN_RPC_OK && s.at == i,
	      "nothing, a key or two words ended invites");
	CHECK(fzn_rpc_invite_for(&c, "box", code, sizeof code) == FZN_RPC_OK && !strcmp(code, "FZI1:ABC")
	              && !strcmp(s.asked[4], "add invite delegable kept for box"),
	      "one for a machine was not asked for");
	CHECK(fzn_rpc_invites(&c, invite_read, &got) != FZN_RPC_OK, "a row that does not read was taken");
	CHECK(fzn_rpc_invite_for(&c, "box", code, sizeof code) != FZN_RPC_OK, "a code past its room was taken");
}

static void test_an_offer_is_made_and_found(void)
{
	struct script s = { { 0 }, 0, 6, 0, { { 0 } } };
	fzn_rpc_offer_t found[4];
	size_t n = 0;

	s.replies[0] = "ok 6290 300";
	s.replies[1] = "ok";
	s.replies[2] = "ok 255.255.255.255 6290";
	s.replies[3] = "ok 2 the%20root,aa00000000000001,FZI1:AB k%2cx,bb00000000000002,FZI1:CD";
	s.replies[4] = s.replies[3];
	s.replies[5] = "ok 1 x,short,FZI1:AB";
	on(&c, &s);
	CHECK(fzn_rpc_device_offer(&c, 300) == FZN_RPC_OK && !strcmp(s.asked[0], "add offer 300")
	              && fzn_rpc_device_offer_end(&c) == FZN_RPC_OK && !strcmp(s.asked[1], "remove offer"),
	      "an offer was not opened for its seconds and closed");
	CHECK(fzn_rpc_device_offer(&c, 901) == FZN_RPC_ERR_MALFORMED && s.at == 2,
	      "an offer past fifteen minutes was asked");
	CHECK(fzn_rpc_device_look(&c) == FZN_RPC_OK && !strcmp(s.asked[2], "fetch offer"), "a look was not asked");
	CHECK(fzn_rpc_device_found(&c, found, 4, &n) == FZN_RPC_OK && n == 2 && !strcmp(found[0].name, "the root")
	              && !strcmp(found[0].fingerprint, "aa00000000000001") && !strcmp(found[0].code, "FZI1:AB")
	              && !strcmp(found[1].name, "k,x") && !strcmp(found[1].code, "FZI1:CD"),
	      "the hosts found were not read by name, fingerprint and code");
	/* ROOM FOR ONE OF TWO: the first kept, and told there are two (sec 1825). */
	memset(found, 0, sizeof found);
	CHECK(fzn_rpc_device_found(&c, found, 1, &n) == FZN_RPC_ERR_BUFFER_TOO_SMALL && n == 2
	              && !strcmp(found[0].name, "the root") && !found[1].name[0],
	      "room for one of two hosts found said nothing, or wrote past it");
	CHECK(fzn_rpc_device_found(&c, found, 4, &n) != FZN_RPC_OK, "a row with a short fingerprint was read");
}

/* A DEVICE JOINING IN TWO STEPS, sec 1122: `begin` reads who the host is and
 * hands the code over; `joined` is 0 while the node serves as before, 0 again
 * while it is starting again and does not answer, and 1 once it serves under
 * another identity. A code of the wrong shape is refused unasked. */
static void test_a_join_is_asked_and_then_seen(void)
{
	struct script s = { { "ok " ID_A " " ID_A, "ok", "ok " ID_A " " ID_A, "ok " ID_A " " ID_B },
	                    0, 4, 0, { { 0 } } };
	uint8_t before[32];
	int joined = -1;

	on(&c, &s);
	CHECK(fzn_rpc_device_join_begin(&c, "FZI1:ABCD", 9, before) == FZN_RPC_OK
	              && !strcmp(s.asked[0], "get identity") && !strcmp(s.asked[1], "add join FZI1:ABCD")
	              && before[0] == 0xaa,
	      "begin did not read the identity and hand the code over");
	CHECK(fzn_rpc_device_joined(&c, before, &joined) == FZN_RPC_OK && joined == 0,
	      "a host serving as before was read as joined");
	CHECK(fzn_rpc_device_joined(&c, before, &joined) == FZN_RPC_OK && joined == 1,
	      "a host serving under another identity was not read as joined");
	s.refuse = 1;
	CHECK(fzn_rpc_device_joined(&c, before, &joined) == FZN_RPC_OK && joined == 0,
	      "a node starting again was read as joined or as a failure");
	s.refuse = 0;
	s.at = s.n;
	CHECK(fzn_rpc_device_join_begin(&c, "ABCD", 4, before) == FZN_RPC_ERR_MALFORMED,
	      "a code of the wrong shape was asked");
}

/* WHETHER THE NODE STILL ASKS THE CODE'S HOST, sec 2042: `get join` read as
 * asking or idle; a word it does not know, or no answer, leaves it asking. */
static void test_join_asking_read(void)
{
	struct script s = { { "ok asking", "ok idle", "ok perhaps" }, 0, 3, 0, { { 0 } } };
	int asking = -1;

	on(&c, &s);
	CHECK(fzn_rpc_device_join_asking(&c, &asking) == FZN_RPC_OK && asking == 1
	              && !strcmp(s.asked[0], "get join"),
	      "a node still asking was not read so");
	CHECK(fzn_rpc_device_join_asking(&c, &asking) == FZN_RPC_OK && asking == 0,
	      "a node that stopped asking was not read so");
	CHECK(fzn_rpc_device_join_asking(&c, &asking) != FZN_RPC_OK && asking == 1,
	      "an answer of neither word was read as stopped");
	s.refuse = 1;
	asking = -1;
	CHECK(fzn_rpc_device_join_asking(&c, &asking) != FZN_RPC_OK && asking == 1,
	      "a node that did not answer was read as stopped");
	s.refuse = 0;
}

/* A CODE OVER A CODE, sec 2189, in text: that it takes the first's place is said to who
 * gives it, and to who gave the first; a node from before takes no code with `get join`,
 * and how the last join stands is read. */
static void test_a_code_over_a_code(void)
{
	static const char *const SAID[] = {
		"ok " ID_A " " ID_A, "ok asking",
		"ok " ID_A " " ID_A, "ok asking in place of another code",
		"ok replaced", "malformed get join", "ok asking",
	};
	struct script s = { { NULL }, 0, 7, 0, { { 0 } } };
	uint8_t before[32];
	char why[FZN_RPC_JOIN_WHY_MAX + 1];
	int over = -1, state = -1;

	memcpy(s.replies, SAID, sizeof(SAID));
	on(&c, &s);
	CHECK(fzn_rpc_device_join_begin_over(&c, "FZI1:ABCD", 9, before, &over) == FZN_RPC_OK && over == 0
	              && fzn_rpc_device_join_begin_over(&c, "FZI1:EFGH", 9, before, &over) == FZN_RPC_OK && over == 1,
	      "that a code takes the place of another was not read");
	CHECK(fzn_rpc_device_join_how(&c, "FZI1:ABCD", 9, &state, why) == FZN_RPC_OK && state == FZN_RPC_JOIN_REPLACED
	              && !strcmp(s.asked[4], "get join FZI1:ABCD"),
	      "that a code's place was taken was not read");
	CHECK(fzn_rpc_device_join_how(&c, "FZI1:ABCD", 9, &state, why) == FZN_RPC_OK && state == FZN_RPC_JOIN_ASKING
	              && !strcmp(s.asked[6], "get join"),
	      "a node from before was not asked how its last join stands");
}

/* THE NODE'S FIGURES CARRIED, sec 1125: the legs it counts unmeasured,
 * and how many reporters agree on this host's address. */
static void test_dropped_figures_are_carried(void)
{
	static const char *const legs_reply = "ok 1 1 0 192.0.2.7:4000,-,-,0,-,4,0,4,0";
	static const char *const address_reply =
	        "ok 2 2 0123456789abcdef,192.0.2.9,4000,7 fedcba9876543210,192.0.2.9,4000,8";
	struct script s = { { legs_reply, address_reply }, 0, 2, 0, { { 0 } } };
	static fzn_rpc_leg_list_resp_t legs;
	fzn_rpc_addr_observe_resp_t seen;

	on(&c, &s);
	CHECK(fzn_rpc_leg_list(&c, &legs) == FZN_RPC_OK && legs.count == 1 && legs.unmeasured == 1
	              && legs.entries[0].observations == 0,
	      "the node's unmeasured count, or a leg's want of observations, was lost");
	CHECK(fzn_rpc_addr_observe(&c, 0, &seen) == FZN_RPC_OK && seen.count == 2 && seen.agree == 2,
	      "how many reporters agree was lost");
}

/* THE STICKERS FOR A LINE BEING TYPED, sec 1272: asked with its line
 * break as a space, rows read with their descriptions unescaped, and a
 * line of nothing but space asks nothing. */
static void test_stickers_for_a_line_typed(void)
{
	static const char *const reply = "ok 2 0 " ID_A ",1,250,a%20cat%20waving " ID_B ",7,60,";
	struct script s = { { reply }, 0, 1, 0, { { 0 } } };
	struct script none = { { "ok 0 0" }, 0, 1, 0, { { 0 } } };
	static fzn_rpc_sticker_match_resp_t out;

	on(&c, &s);
	CHECK(fzn_rpc_sticker_match(&c, "ok see\ny", 8, &out) == FZN_RPC_OK && out.count == 2
	              && !strcmp(s.asked[0], "list sticker match ok see y"),
	      "the stickers for a line were not asked with its break as a space");
	CHECK(out.entries[0].root[0] == 0xaa && out.entries[0].id == 1u && out.entries[0].score == 250u
	              && !strcmp(out.entries[0].description, "a cat waving") && out.entries[1].id == 7u
	              && out.entries[1].score == 60u && !out.entries[1].description_len,
	      "a found sticker's root, id, score or description was misread");
	on(&c, &none);
	CHECK(fzn_rpc_sticker_match(&c, "  \t", 3, &out) == FZN_RPC_OK && out.count == 0 && !none.at,
	      "a line of only space asked the node");
}

/* EVERY CONVERSATION'S NEWEST LINE, sec 1136: a file sent, a group member's
 * text with an escape, and a contact with nothing yet, read whole. */
static void test_every_newest_line_is_read(void)
{
	static const char *const reply =
	        "ok 4 0 4 " ID_B ",40000,in,-,call,2:1:0 " ID_A ",30000,out,-,file,photo.jpg " ID_B
	        ",20000,in,carol,text,see%20you%20at%208 " ID_A ",0,-,-,none,";
	struct script s = { { reply }, 0, 1, 0, { { 0 } } };
	static fzn_rpc_newest_entry_t all[5], *out = all + 1;
	size_t count = 0, total = 0;

	on(&c, &s);
	CHECK(fzn_rpc_newest_all(&c, all, 5, &count, &total) == FZN_RPC_OK && count == 4 && total == 4
	              && !strcmp(s.asked[0], "list message newest"),
	      "the newest lines were not read in one listing");
	/* A MISSED VOICE CALL newer than any line, sec 1270. */
	CHECK(all[0].kind == FZN_RPC_NEWEST_CALL && !all[0].outgoing && all[0].stime_ms == 40000
	              && all[0].call_outcome == FZN_RPC_CALL_MISSED && all[0].call_kinds == 1
	              && all[0].call_seconds == 0 && !all[0].text_len,
	      "a call as a conversation's newest was not read with its outcome and kinds");
	CHECK(out[0].kind == FZN_RPC_NEWEST_FILE && out[0].outgoing && out[0].stime_ms == 30000
	              && !strcmp(out[0].text, "photo.jpg") && !out[0].sender_len,
	      "a file sent was not read as one, by its name");
	CHECK(out[1].kind == FZN_RPC_NEWEST_TEXT && !out[1].outgoing && !strcmp(out[1].sender, "carol")
	              && !strcmp(out[1].text, "see you at 8"),
	      "a member's line was not read with its writer and its text unescaped");
	CHECK(out[2].kind == FZN_RPC_NEWEST_NONE && out[2].stime_ms == 0 && !out[2].text_len,
	      "a conversation with no line yet was not read as none");
}

/* A SCRIPTED BINARY NODE: one answer of framed messages a request, in order,
 * and the bytes it was asked. */
struct bscript {
	uint8_t replies[6][1024];
	size_t lens[6], n, at;
	uint8_t asked[6][256];
	size_t asked_len[6];
};

static int bscripted(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap,
                     size_t *reply_len)
{
	struct bscript *s = ctx;

	if (s->at >= s->n || s->lens[s->at] > reply_cap)
		return FZN_RPC_ERR_SEND_FAILED;
	memcpy(s->asked[s->at], msg, len < sizeof(s->asked[0]) ? len : sizeof(s->asked[0]));
	s->asked_len[s->at] = len;
	memcpy(reply, s->replies[s->at], s->lens[s->at]);
	*reply_len = s->lens[s->at++];
	return FZN_RPC_OK;
}

/* One message framed onto answer `i`, as the node frames it. */
static void framed(struct bscript *s, size_t i, const uint8_t *msg, size_t len)
{
	s->replies[i][s->lens[i]] = (uint8_t)(len >> 8);
	s->replies[i][s->lens[i] + 1u] = (uint8_t)len;
	memcpy(s->replies[i] + s->lens[i] + 2u, msg, len);
	s->lens[i] += 2u + len;
	if (s->n < i + 1u)
		s->n = i + 1u;
}

static void status_onto(struct bscript *s, size_t i, fzn_status_t code, const char *why)
{
	uint8_t m[FZN_STATUS_LEN_MAX];

	framed(s, i, m, fzn_status_write(m, sizeof(m), code, why));
}

static void row_onto(struct bscript *s, size_t i, const char *name, const char *value)
{
	uint8_t row[256], m[300], by[32];
	uint32_t row_len = 0, n = 0;

	memset(by, 0x11, sizeof(by));
	if (fzn_objects_row_build(row, sizeof(row), (const uint8_t *)name, (uint32_t)strlen(name),
	                          (const uint8_t *)value, (uint32_t)strlen(value), 1700000000000ull, by,
	                          (const uint8_t *)"on|off", 6u, &row_len) != SITU_OK
	    || fzn_objects_message_build_row(m, sizeof(m), (uint8_t)FZN_CMD_OBJECTS, row, row_len, &n) != SITU_OK)
		return;
	framed(s, i, m, n);
}

static void bon(fzn_rpc_t *client, struct bscript *s)
{
	fzn_rpc_init(client);
	client->binary_answer = bscripted;
	client->binary_ctx = s;
}

/* WHICH SEARCH A CLIENT LOOKS AT, sec 2189: the one it fetched, by its id, whatever was
 * searched for since; and a node from before, which gives none, is read. */
static void test_search_by_its_id(void)
{
	static struct bscript own, before;
	static struct script text = { { "ok 2 9", "ok 0 0 2 2 0", "ok 2", "ok 0 0 2 2 0" }, 0, 4, 0, { { 0 } } };
	static const uint8_t with_id[] = { FZN_CMD_SEARCH, 133, 2, 0x01, 0x02, 0x03, 0x04 };
	static const uint8_t without[] = { FZN_CMD_SEARCH, 133, 2 };
	static const uint8_t page[] = { FZN_CMD_SEARCH, 131, 0, 0, 0, 2, 2, 0 };
	static const uint8_t asks[] = { FZN_CMD_SEARCH, 130, 0x01, 0x02, 0x03, 0x04 };
	static const uint8_t asks_last[] = { FZN_CMD_SEARCH, 130, 0, 0, 0, 0 };
	static fzn_rpc_search_page_t out;
	size_t asked = 0;

	framed(&own, 0, with_id, sizeof(with_id));
	status_onto(&own, 0, FZN_STATUS_OK, NULL);
	framed(&own, 1, page, sizeof(page));
	status_onto(&own, 1, FZN_STATUS_OK, NULL);
	bon(&c, &own);
	CHECK(fzn_rpc_search_fetch(&c, NULL, "dinner", NULL, &asked) == FZN_RPC_OK && asked == 2u
	              && fzn_rpc_search_get(&c, &out) == FZN_RPC_OK && own.asked_len[1] == sizeof(asks)
	              && !memcmp(own.asked[1], asks, sizeof(asks)),
	      "a client looks at the last search anybody made, not at its own");
	framed(&before, 0, without, sizeof(without));
	status_onto(&before, 0, FZN_STATUS_OK, NULL);
	framed(&before, 1, page, sizeof(page));
	status_onto(&before, 1, FZN_STATUS_OK, NULL);
	bon(&c, &before);
	c.search_id = 77u;
	CHECK(fzn_rpc_search_fetch(&c, NULL, "dinner", NULL, &asked) == FZN_RPC_OK && asked == 2u
	              && fzn_rpc_search_get(&c, &out) == FZN_RPC_OK && !memcmp(before.asked[1], asks_last, sizeof(asks_last)),
	      "a search at a node from before did not parse, or was asked for by another's id");
	on(&c, &text);
	CHECK(fzn_rpc_search_fetch(&c, NULL, "dinner", NULL, &asked) == FZN_RPC_OK && fzn_rpc_search_get(&c, &out) == FZN_RPC_OK
	              && !strcmp(text.asked[1], "get search 9")
	              && fzn_rpc_search_fetch(&c, NULL, "dinner", NULL, &asked) == FZN_RPC_OK
	              && fzn_rpc_search_get(&c, &out) == FZN_RPC_OK && !strcmp(text.asked[3], "get search"),
	      "in text, the same");
}

/* NAMED OBJECTS IN BINARY, sec 1152: asked in the schema's bytes, rows and a
 * STATUS read back, a list known whole by its closing STATUS, and a node
 * answering a binary request malformed asked again in text. */
static void test_objects_in_binary(void)
{
	static struct bscript get, list, cut, set, denied, add;
	static const uint8_t get_lamp[] = { 0x15, 0x82, 4, 'l', 'a', 'm', 'p' };
	static const uint8_t set_lamp_on[] = { 0x15, 0x81, 4, 'l', 'a', 'm', 'p', 2, 'o', 'n' };
	static const uint8_t add_lamp[] = { 0x15, 0x80, 4, 'l', 'a', 'm', 'p', 6, 'o', 'n', '|', 'o', 'f', 'f' };
	static const uint8_t add_dial[] = { 0x15, 0x80, 4, 'd', 'i', 'a', 'l', 1, '*' };
	static fzn_rpc_object_list_resp_t l;
	fzn_rpc_object_t o;
	int found = 0;

	row_onto(&get, 0, "lamp", "on");
	status_onto(&get, 1, FZN_STATUS_OK, NULL);
	bon(&c, &get);
	CHECK(fzn_rpc_object_get(&c, "lamp", &o, &found) == FZN_RPC_OK && found && strcmp(o.value, "on") == 0
	              && o.at_ms == 1700000000000ull && strncmp(o.by, "1111", 4) == 0 && strlen(o.by) == 64
	              && strcmp(o.allowed, "on|off") == 0,
	      "an object's row was not read in binary");
	CHECK(get.asked_len[0] == sizeof(get_lamp) && memcmp(get.asked[0], get_lamp, sizeof(get_lamp)) == 0,
	      "a get was not asked in the schema's bytes");
	CHECK(fzn_rpc_object_get(&c, "door", &o, &found) == FZN_RPC_OK && !found,
	      "no row and an ok was not read as no such object");

	row_onto(&list, 0, "lamp", "on");
	row_onto(&list, 0, "fan", "off");
	status_onto(&list, 0, FZN_STATUS_OK, NULL);
	bon(&c, &list);
	CHECK(fzn_rpc_object_list(&c, &l) == FZN_RPC_OK && l.count == 2 && strcmp(l.entries[1].name, "fan") == 0,
	      "a list of two rows and its ok was not read");
	row_onto(&cut, 0, "lamp", "on");
	bon(&c, &cut);
	CHECK(fzn_rpc_object_list(&c, &l) != FZN_RPC_OK, "a list with no closing STATUS was read as whole");

	status_onto(&set, 0, FZN_STATUS_OK, "held");
	bon(&c, &set);
	CHECK(fzn_rpc_object_set(&c, "lamp", "on") == FZN_RPC_OK && c.held, "a held set in binary was not said held");
	CHECK(set.asked_len[0] == sizeof(set_lamp_on)
	              && memcmp(set.asked[0], set_lamp_on, sizeof(set_lamp_on)) == 0,
	      "a set was not asked in the schema's bytes");

	status_onto(&denied, 0, FZN_STATUS_DENIED, "only read is granted on objects");
	bon(&c, &denied);
	CHECK(fzn_rpc_object_remove(&c, "lamp") == FZN_RPC_ERR_NOT_AUTHORIZED
	              && strcmp(c.error, "only read is granted on objects") == 0,
	      "a binary denial was not mapped, or its words were lost");

	status_onto(&add, 0, FZN_STATUS_OK, NULL);
	status_onto(&add, 1, FZN_STATUS_OK, NULL);
	bon(&c, &add);
	CHECK(fzn_rpc_object_add(&c, "lamp", "on off") == FZN_RPC_OK && fzn_rpc_object_add(&c, "dial", "") == FZN_RPC_OK
	              && memcmp(add.asked[0], add_lamp, sizeof(add_lamp)) == 0
	              && memcmp(add.asked[1], add_dial, sizeof(add_dial)) == 0,
	      "an add's words were not joined as the node keeps them, or none as *");
	l.count = 0;
}

/* MORE VERBS MOVED IN BINARY, 2026-12-23 (fuzznet sec 1979): each asked in
 * the schema's bytes, its rows read back, and a node that reads none of them
 * asked again by its verb. A script of eight answers, of room for a piece of
 * what is typed. */
struct bscript8 {
	uint8_t replies[8][8192];
	size_t lens[8], n, at;
	uint8_t asked[8][700];
	size_t asked_len[8];
};

static int bscripted8(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap,
                      size_t *reply_len)
{
	struct bscript8 *s = ctx;

	if (s->at >= s->n || s->lens[s->at] > reply_cap)
		return FZN_RPC_ERR_SEND_FAILED;
	if (len <= sizeof(s->asked[0])) {
		memcpy(s->asked[s->at], msg, len);
		s->asked_len[s->at] = len;
	}
	memcpy(reply, s->replies[s->at], s->lens[s->at]);
	*reply_len = s->lens[s->at++];
	return FZN_RPC_OK;
}

static void framed8(struct bscript8 *s, size_t i, const uint8_t *msg, size_t len)
{
	s->replies[i][s->lens[i]] = (uint8_t)(len >> 8);
	s->replies[i][s->lens[i] + 1u] = (uint8_t)len;
	memcpy(s->replies[i] + s->lens[i] + 2u, msg, len);
	s->lens[i] += 2u + len;
	if (s->n < i + 1u)
		s->n = i + 1u;
}

static void status8(struct bscript8 *s, size_t i, fzn_status_t code, const char *why)
{
	uint8_t m[FZN_STATUS_LEN_MAX];

	framed8(s, i, m, fzn_status_write(m, sizeof(m), code, why));
}

static void bon8(fzn_rpc_t *client, struct bscript8 *s)
{
	fzn_rpc_init(client);
	client->binary_answer = bscripted8;
	client->binary_ctx = s;
}

struct checked_seen {
	uint8_t first;
	uint64_t since[4];
	size_t n;
};

static void checked_one(void *ctx, const uint8_t key[32], uint64_t checked_s)
{
	struct checked_seen *s = ctx;

	if (s->n < 4u) {
		if (!s->n)
			s->first = key[0];
		s->since[s->n] = checked_s;
	}
	s->n++;
}

/* A BACKUP WAITED ON PAST TEN SECONDS (sec 1979): a node of its own that
 * answers eleven seconds in, as one writing a large store does, is waited
 * for and read, where every other verb gives up at ten. The node is a child
 * that answers once and ends, by alarm if nobody asks. */
static void test_backup_waited_on(void)
{
	char dir[64], path[80];
	struct sockaddr_un a;
	fzn_rpc_t w;
	size_t files = 0;
	uint64_t bytes = 0;
	pid_t child;
	int fd, status = 0, rc;

	(void)snprintf(dir, sizeof(dir), "/tmp/fzn-rpc-wait-%ld", (long)getpid());
	if (mkdir(dir, 0700) != 0) {
		CHECK(0, "fixture: a scratch directory");
		return;
	}
	(void)snprintf(path, sizeof(path), "%s/s", dir);
	memset(&a, 0, sizeof(a));
	a.sun_family = AF_UNIX;
	memcpy(a.sun_path, path, strlen(path) + 1u);
	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0 || bind(fd, (const struct sockaddr *)&a, sizeof(a)) != 0 || listen(fd, 1) != 0) {
		CHECK(0, "fixture: a socket to answer on");
		if (fd >= 0)
			(void)close(fd);
		(void)unlink(path);
		(void)rmdir(dir);
		return;
	}
	child = fork();
	if (child == 0) {
		char line[512];
		size_t got = 0;
		int one;

		alarm(30);
		one = accept(fd, NULL, NULL);
		while (one >= 0 && got < sizeof(line) && read(one, line + got, 1) == 1 && line[got] != '\n')
			got++;
		sleep(11);
		if (one >= 0)
			(void)!write(one, "ok 3 100\n", 9);
		_exit(0);
	}
	(void)close(fd);
	fzn_rpc_init(&w);
	(void)snprintf(w.node_socket, sizeof(w.node_socket), "%s", path);
	rc = fzn_rpc_backup_make(&w, "/nowhere/b.fzb", 14, "pass", 4, &files, &bytes);
	CHECK(child > 0 && rc == FZN_RPC_OK && files == 3u && bytes == 100u,
	      "a backup answered past ten seconds was given up on");
	if (child > 0)
		(void)waitpid(child, &status, 0);
	(void)unlink(path);
	CHECK(rmdir(dir) == 0, "the waiting test left its scratch behind");
}

/* SILENCE IS NO REFUSAL, sec 2027: a node that reads the request and does
 * not answer is FZN_RPC_ERR_TIMEOUT, in binary and by the verb, with nothing
 * answered -- not FZN_RPC_ERR_SEND_FAILED, which a client said as "not sent"
 * while the node went on to do it. The node is a child that takes each
 * request and holds the connection, ended by alarm if nobody asks. */
static void test_silence_is_a_timeout(void)
{
	static const char key[] = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
	char dir[64], path[80];
	struct sockaddr_un a;
	fzn_rpc_t w;
	pid_t child;
	int fd, rc;

	(void)snprintf(dir, sizeof(dir), "/tmp/fzn-rpc-silent-%ld", (long)getpid());
	if (mkdir(dir, 0700) != 0) {
		CHECK(0, "fixture: a scratch directory");
		return;
	}
	(void)snprintf(path, sizeof(path), "%s/s", dir);
	memset(&a, 0, sizeof(a));
	a.sun_family = AF_UNIX;
	memcpy(a.sun_path, path, strlen(path) + 1u);
	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0 || bind(fd, (const struct sockaddr *)&a, sizeof(a)) != 0 || listen(fd, 4) != 0) {
		CHECK(0, "fixture: a socket to be silent on");
		if (fd >= 0)
			(void)close(fd);
		(void)unlink(path);
		(void)rmdir(dir);
		return;
	}
	child = fork();
	if (child == 0) {
		int held[2], i;
		char b[256];

		alarm(10);
		for (i = 0; i < 2; i++) {
			held[i] = accept(fd, NULL, NULL);
			if (held[i] >= 0)
				(void)!read(held[i], b, sizeof(b));
		}
		pause();
		_exit(0);
	}
	(void)close(fd);
	fzn_rpc_init(&w);
	(void)snprintf(w.node_socket, sizeof(w.node_socket), "%s", path);
	w.wait_ms = 300;
	rc = fzn_rpc_message_send(&w, key, 64, "hello", 5);
	CHECK(child > 0 && rc == FZN_RPC_ERR_TIMEOUT && !w.answered && strstr(w.error, "did not answer in time"),
	      "a binary request read and not answered was not the timeout");
	rc = fzn_rpc_message_send(&w, "carol", 5, "hello", 5);
	CHECK(rc == FZN_RPC_ERR_TIMEOUT && !w.answered && strstr(w.error, "did not answer in time"),
	      "a request by the verb read and not answered was not the timeout");
	if (child > 0) {
		(void)kill(child, SIGKILL);
		(void)waitpid(child, NULL, 0);
	}
	/* NOTHING LISTENING is still a request not sent. */
	rc = fzn_rpc_message_send(&w, "carol", 5, "hello", 5);
	CHECK(rc == FZN_RPC_ERR_SEND_FAILED && !w.answered, "a node not there was taken for a silent one");
	(void)unlink(path);
	CHECK(rmdir(dir) == 0, "the silent test left its scratch behind");
}

/* THE CALLER'S ID, sec 2027: a line goes under the id given, in binary and
 * by the verb; a note and a group are asked under the asked id given. */
static void test_writes_go_under_the_callers_id(void)
{
	static const char key[] = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
	static struct bscript8 b;
	static const uint8_t id[16] = { 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8,
		                        0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf, 0xd0 };
	struct script s = { { "ok" }, 0, 1, 0, { { 0 } } };
	fzn_rpc_group_create_resp_t made;
	uint8_t row[64], m[80], note[32], key_id[32];
	uint32_t row_len = 0, m_len = 0;
	fzn_rpc_t one;
	int rc;

	memset(&b, 0, sizeof b);
	status8(&b, 0, FZN_STATUS_OK, NULL);
	memset(key_id, 0x77, 32);
	(void)fzn_notes_local_added_build(row, sizeof row, key_id, &row_len);
	(void)fzn_notes_local_message_build_added(m, sizeof m, (uint8_t)FZN_CMD_NOTES, row, row_len, &m_len);
	framed8(&b, 1, m, m_len);
	status8(&b, 1, FZN_STATUS_OK, NULL);
	memset(key_id, 0x66, 32);
	(void)fzn_groups_local_created_build(row, sizeof row, key_id, &row_len);
	(void)fzn_groups_local_message_build_created(m, sizeof m, (uint8_t)FZN_CMD_GROUPS, row, row_len, &m_len);
	framed8(&b, 2, m, m_len);
	status8(&b, 2, FZN_STATUS_OK, NULL);
	status8(&b, 3, FZN_STATUS_OK, NULL);
	bon8(&one, &b);
	rc = fzn_rpc_message_send_as(&one, key, 64, "hi", 2, id);
	CHECK(rc == FZN_RPC_OK && b.asked_len[0] > 2u + 32u + 16u && b.asked[0][1] == FZN_MESSAGES_LOCAL_OP_SEND
	              && memcmp(b.asked[0] + 2 + 32, id, 16) == 0,
	      "a line in binary did not go under the caller's id");
	rc = fzn_rpc_note_add_asked(&one, NULL, 1, "t", 1, id, note);
	CHECK(rc == FZN_RPC_OK && b.asked[1][0] == FZN_CMD_NOTES && b.asked[1][1] == FZN_NOTES_LOCAL_OP_ADD_ASKED
	              && memcmp(b.asked[1] + 2, id, 16) == 0 && note[0] == 0x77,
	      "a note was not asked under the caller's asked id, or its id not read");
	rc = fzn_rpc_group_create_asked(&one, "crew", 4, id, &made);
	CHECK(rc == FZN_RPC_OK && b.asked[2][0] == FZN_CMD_GROUPS && b.asked[2][1] == FZN_GROUPS_LOCAL_OP_MAKE
	              && memcmp(b.asked[2] + 2, id, 16) == 0 && made.chat_id[0] == 0x66,
	      "a group was not asked under the caller's asked id, or its id not read");
	/* A GROUP GIVEN ANOTHER NAME, sec 2142: in binary, both names carried; a name
	 * that is none is asked of nobody. */
	rc = fzn_rpc_group_rename(&one, "crew", 4, "Sunday walk", 11);
	CHECK(rc == FZN_RPC_OK && b.asked_len[3] == 2u + 1u + 1u + 4u + 1u + 11u && b.asked[3][0] == FZN_CMD_GROUPS
	              && b.asked[3][1] == FZN_GROUPS_LOCAL_OP_CHANGE && b.asked[3][2] == FZN_GROUPS_LOCAL_WHAT_NAME
	              && memcmp(b.asked[3] + 4, "crew", 4) == 0 && memcmp(b.asked[3] + 9, "Sunday walk", 11) == 0,
	      "a group's new name was not asked in binary with both names");
	CHECK(fzn_rpc_group_rename(&one, "crew", 4, "two\nlines", 9) != FZN_RPC_OK && b.asked_len[4] == 0u,
	      "a name of two lines was asked for");
	/* BY THE VERB, the id the same. */
	fzn_rpc_init(&one);
	one.answer = scripted;
	one.answer_ctx = &s;
	rc = fzn_rpc_message_send_as(&one, "carol", 5, "hi", 2, id);
	CHECK(rc == FZN_RPC_OK && strstr(s.asked[0], "message carol out c1c2c3c4c5c6c7c8c9cacbcccdcecfd0 hi"),
	      "a line by the verb did not go under the caller's id");
}

/* A NOTE NOT HELD HERE IS NO SUCH NOTE, sec 2027 (fuzzypickles
 * 20261224T2229Z): the node's "not held here", in binary and by the verb,
 * is FZN_RPC_ERR_NO_SUCH_NOTE, and a store that did not read stays
 * FZN_RPC_ERR_STORAGE_IO -- a client then knows there is no second version
 * to look for, where before both read alike. */
static void test_a_note_not_held_is_no_such_note(void)
{
	static struct bscript8 b;
	static fzn_rpc_note_open_t out;
	struct script s = { { "error not held here", "error the store did not read" }, 0, 2, 0, { { 0 } } };
	uint8_t id[32];
	fzn_rpc_t one;

	memset(id, 0x42, sizeof id);
	memset(&b, 0, sizeof b);
	status8(&b, 0, FZN_STATUS_ERROR, "not held here");
	status8(&b, 1, FZN_STATUS_ERROR, "the store did not read");
	bon8(&one, &b);
	CHECK(fzn_rpc_note_open(&one, NULL, id, &out) == FZN_RPC_ERR_NO_SUCH_NOTE && one.answered,
	      "a note not held here, in binary, was not no such note");
	CHECK(fzn_rpc_note_open(&one, NULL, id, &out) == FZN_RPC_ERR_STORAGE_IO,
	      "a store that did not read, in binary, was taken for no such note");
	fzn_rpc_init(&one);
	one.answer = scripted;
	one.answer_ctx = &s;
	CHECK(fzn_rpc_note_set(&one, id, FZN_RPC_NOTE_SET_PIN, NULL, 0) == FZN_RPC_ERR_NO_SUCH_NOTE,
	      "a note not held here, by the verb, was not no such note");
	CHECK(fzn_rpc_note_set(&one, id, FZN_RPC_NOTE_SET_PIN, NULL, 0) != FZN_RPC_ERR_NO_SUCH_NOTE,
	      "a store that did not read, by the verb, was taken for no such note");
	fzn_rpc_note_open_release(&out);
}

/* THE REST IN BINARY, sec 2000: what is muted, who types, where something
 * is typed -- each list's request bytes, every row read with those past the
 * room counted, a refusal's words, a list cut before its STATUS refused, and
 * each asked again by its verb on a node of before. */
static void rest_row8(struct bscript8 *b, size_t i, uint8_t op, const uint8_t *body, uint32_t body_len)
{
	uint8_t m[300];

	if (body_len + 2u > sizeof(m))
		return;
	m[0] = FZN_CMD_MESSAGES;
	m[1] = op;
	memcpy(m + 2, body, body_len);
	framed8(b, i, m, body_len + 2u);
}

/* KEPT AT THE TOP AND MARKED UNREAD, sec 2145: asked in binary by which mark,
 * and by its verb of a node of before. */
static void test_marks(void)
{
	static struct bscript8 b, old;
	struct script s = { { "ok 1 0 " "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd", "ok", "ok" }, 0, 3, 0, { { 0 } } };
	uint8_t keys[2][24], key[32], row[24];
	size_t count = 0, i;

	memset(key, 0x77, sizeof(key));
	memset(row, 0xa0, sizeof(row));
	memset(&b, 0, sizeof(b));
	rest_row8(&b, 0, FZN_MESSAGES_LOCAL_OP_MUTED_ROW, row, 24u);
	status8(&b, 0, FZN_STATUS_OK, NULL);
	status8(&b, 1, FZN_STATUS_OK, NULL);
	bon8(&c, &b);
	CHECK(fzn_rpc_marked_list(&c, FZN_RPC_MARK_UNREAD, keys, 2u, &count) == FZN_RPC_OK && count == 1u && keys[0][23] == 0xa0
	              && b.asked_len[0] == 3u && b.asked[0][1] == 0xa9 && b.asked[0][2] == 1u,
	      "what is marked unread was not asked and read in binary");
	CHECK(fzn_rpc_mark(&c, FZN_RPC_MARK_PINNED, key, 1) == FZN_RPC_OK && b.asked_len[1] == 28u && b.asked[1][1] == 0xa8
	              && b.asked[1][2] == 0u && b.asked[1][3] == 0x77 && b.asked[1][27] == 1u,
	      "a conversation was not kept at the top in binary");
	memset(&old, 0, sizeof(old));
	for (i = 0; i < 3u; i++)
		status8(&old, i, FZN_STATUS_MALFORMED, "not a messages request");
	on(&c, &s);
	c.binary_answer = bscripted8;
	c.binary_ctx = &old;
	CHECK(fzn_rpc_marked_list(&c, FZN_RPC_MARK_PINNED, keys, 2u, &count) == FZN_RPC_OK && count == 1u && keys[0][0] == 0xcd
	              && !strcmp(s.asked[0], "list pinned 0"),
	      "what is kept at the top was not asked by its verb of a node of before");
	CHECK(fzn_rpc_mark(&c, FZN_RPC_MARK_UNREAD, key, 1) == FZN_RPC_OK
	              && !strncmp(s.asked[1], "set setting host message/unread/7777", 36)
	              && fzn_rpc_mark(&c, FZN_RPC_MARK_PINNED, key, 0) == FZN_RPC_OK
	              && !strncmp(s.asked[2], "remove setting host message/pin/7777", 36),
	      "a mark was not set and let go by its verb of a node of before");
}

/* WHAT TAKES SPACE (fuzznet sec 2301): asked while it is counted, read once it is, a conversation's
 * files by pages and from the start where they were counted again between two, one let go of, and a
 * node of before. */
static void space_state8(struct bscript8 *b, size_t i, int counted, uint64_t when)
{
	uint8_t row[64], m[80];
	uint32_t row_len = 0, n = 0;

	(void)fzn_files_local_space_state_build(row, sizeof(row), (uint8_t)counted, when, 7u, 9u, 1000u, 5000u, &row_len);
	(void)fzn_files_local_message_build_space_state(m, sizeof(m), (uint8_t)FZN_CMD_FILES, row, row_len, &n);
	framed8(b, i, m, n);
}

static void space_row8(struct bscript8 *b, size_t i, uint8_t what, uint8_t key_byte, uint64_t number, uint64_t bytes, const char *name)
{
	uint8_t row[400], m[420], key[32];
	uint32_t row_len = 0, n = 0;

	memset(key, key_byte, sizeof(key));
	(void)fzn_files_local_space_row_build(row, sizeof(row), what, key, (uint8_t)(name[0] == 'g'), number, bytes, (const uint8_t *)name,
	                                      (uint32_t)strlen(name), &row_len);
	(void)fzn_files_local_message_build_space_row(m, sizeof(m), (uint8_t)FZN_CMD_FILES, row, row_len, &n);
	framed8(b, i, m, n);
}

static void space_file8(struct bscript8 *b, size_t i, uint8_t root_byte, uint64_t bytes)
{
	uint8_t row[700], m[720], root[32];
	uint32_t row_len = 0, n = 0;

	memset(root, root_byte, sizeof(root));
	(void)fzn_files_local_space_file_build(row, sizeof(row), root, bytes, 1234u, 0u, 2u, 1u, 3u, 1u, 0u, 1u, 0u, (const uint8_t *)"bob", 3u,
	                                       (const uint8_t *)"a.bin", 5u, &row_len);
	(void)fzn_files_local_message_build_space_file(m, sizeof(m), (uint8_t)FZN_CMD_FILES, row, row_len, &n);
	framed8(b, i, m, n);
}

static void test_space(void)
{
	static struct bscript8 b;
	fzn_rpc_space_t v;
	fzn_rpc_space_files_t f;
	fzn_rpc_space_went_t w;
	uint8_t key[32], root[32], row[200], m[220];
	uint32_t row_len = 0, n = 0;
	size_t i;

	memset(&v, 0, sizeof(v));
	memset(&f, 0, sizeof(f));
	memset(key, 0x77, sizeof(key));
	memset(root, 0x42, sizeof(root));
	memset(&b, 0, sizeof(b));
	space_state8(&b, 0, 0, 0u);
	status8(&b, 0, FZN_STATUS_OK, NULL);
	space_state8(&b, 1, 1, 50u);
	space_row8(&b, 1, 1u, 0u, 4u, 900u, "");
	space_row8(&b, 1, 7u, 0u, 0u, 30u, "");
	space_row8(&b, 1, 0u, 0xa1, 3u, 800u, "bob");
	space_row8(&b, 1, 0u, 0xb2, 1u, 100u, "gang");
	status8(&b, 1, FZN_STATUS_OK, NULL);
	bon8(&c, &b);
	CHECK(fzn_rpc_space(&c, 1, &v) == FZN_RPC_OK && !v.counted && v.done == 7u && v.total == 9u && !v.count && b.asked_len[0] == 3u
	              && b.asked[0][1] == FZN_FILES_LOCAL_OP_SPACE && b.asked[0][2] == 1u,
	      "what takes space, while it is counted, was not said to be");
	CHECK(fzn_rpc_space(&c, 0, &v) == FZN_RPC_OK && v.counted && v.when == 50u && v.room == 1000u && v.disk == 5000u
	              && v.bytes[FZN_RPC_SPACE_TALKS] == 900u && v.number[FZN_RPC_SPACE_TALKS] == 4u && v.bytes[FZN_RPC_SPACE_LOGS] == 30u
	              && v.count == 2u && v.talks[0].key[31] == 0xa1 && !v.talks[0].group && v.talks[0].files == 3u && v.talks[1].group
	              && !strcmp(v.talks[1].name, "gang") && v.talks[1].bytes == 100u && !b.asked[1][2],
	      "what takes space was not read by kind and by conversation");
	fzn_rpc_space_release(&v);

	/* ONE OF ANOTHER COUNT is not added to the page before it. */
	memset(&b, 0, sizeof(b));
	space_state8(&b, 0, 1, 50u);
	for (i = 0; i < 64u; i++)
		space_file8(&b, 0, (uint8_t)i, 1000u - i);
	status8(&b, 0, FZN_STATUS_OK, NULL);
	space_state8(&b, 1, 1, 51u);
	space_file8(&b, 1, 0x42, 500u);
	status8(&b, 1, FZN_STATUS_OK, NULL);
	space_state8(&b, 2, 1, 51u);
	space_file8(&b, 2, 0x42, 500u);
	space_file8(&b, 2, 0x43, 400u);
	status8(&b, 2, FZN_STATUS_OK, NULL);
	bon8(&c, &b);
	CHECK(fzn_rpc_space_files(&c, key, &f) == FZN_RPC_OK && f.counted && !f.more && f.count == 64u && f.files[63].bytes == 937u
	              && b.asked_len[0] == 38u && b.asked[0][1] == FZN_FILES_LOCAL_OP_SPACE_FILES && b.asked[0][2] == 0x77 && !b.asked[0][37],
	      "a conversation's files were not read");
	CHECK(fzn_rpc_space_files(&c, key, &f) == FZN_RPC_OK && b.at == 3u && b.asked[1][37] == 64u && !b.asked[2][37] && f.count == 2u && !f.more
	              && f.files[0].root[0] == 0x42 && f.files[1].root[0] == 0x43,
	      "files counted again between two pages were not read from the start");
	CHECK(f.files[0].sent_ms == 1234u && !f.files[0].outgoing && f.files[0].others == 2u && f.files[0].heard == 1u && f.files[0].talks == 3u
	              && f.files[0].library && !f.files[0].pinned && f.files[0].used && !f.files[0].kept && !strcmp(f.files[0].sender, "bob")
	              && !strcmp(f.files[0].name, "a.bin"),
	      "what is said of a file was not read");
	fzn_rpc_space_files_release(&f);

	memset(&b, 0, sizeof(b));
	space_state8(&b, 0, 0, 51u);
	status8(&b, 0, FZN_STATUS_OK, NULL);
	(void)fzn_files_local_space_went_build(row, sizeof(row), root, 4u, 500u, (const uint8_t *)"keep attachments", 16u, &row_len);
	(void)fzn_files_local_message_build_space_went(m, sizeof(m), (uint8_t)FZN_CMD_FILES, row, row_len, &n);
	framed8(&b, 1, m, n);
	status8(&b, 1, FZN_STATUS_OK, NULL);
	for (i = 2u; i < 5u; i++)
		status8(&b, i, FZN_STATUS_MALFORMED, "not a files request");
	bon8(&c, &b);
	CHECK(fzn_rpc_space_free(&c, key, root, 1, &w) == FZN_RPC_OK && !w.counted && b.asked_len[0] == 67u && b.asked[0][2] == 0x77
	              && b.asked[0][34] == 0x42 && b.asked[0][66] == 1u,
	      "a file let go of while they are counted was not left for a moment");
	CHECK(fzn_rpc_space_free(&c, key, root, 0, &w) == FZN_RPC_OK && w.counted && w.came == FZN_RPC_SPACE_PINNED && w.bytes == 500u
	              && !strcmp(w.words, "keep attachments") && !b.asked[1][66],
	      "why a file was not let go of was not read");
	CHECK(fzn_rpc_space(&c, 0, &v) == FZN_RPC_ERR_UNKNOWN_MSG_TYPE && fzn_rpc_space_files(&c, key, &f) == FZN_RPC_ERR_UNKNOWN_MSG_TYPE
	              && fzn_rpc_space_free(&c, key, root, 0, &w) == FZN_RPC_ERR_UNKNOWN_MSG_TYPE,
	      "a node of before was not said to be too old");

	/* LET GO OF, AND SAID SO of a file not here: a view does not fetch it back by itself. */
	{
		fzn_rpc_blob_status_resp_t st;

		memset(&b, 0, sizeof(b));
		status8(&b, 0, FZN_STATUS_OK, "let go of here");
		status8(&b, 1, FZN_STATUS_OK, NULL);
		bon8(&c, &b);
		CHECK(fzn_rpc_blob_status(&c, root, &st) == FZN_RPC_OK && !st.known && !strcmp(st.why, "let go of here")
		              && fzn_rpc_blob_status(&c, root, &st) == FZN_RPC_OK && !st.known && !st.why[0],
		      "a file let go of here was not told from one not here");
	}
}

/* LINES THAT WAIT FOR THEIR TIME (fuzznet sec 2186): what is sent goes later while the client
 * says so, in binary and by the verb; those that wait read either way; one of them moved. */
static void test_lines_for_later(void)
{
	static struct bscript8 b, old;
	static struct script s;
	uint8_t key[32], id[16], root[32], row[1100];
	char hex[65], want[256];
	fzn_rpc_later_line_t *rows = NULL;
	size_t count = 0, i;
	char row_text[256], row_text2[256];
	uint32_t row_len = 0;

	memset(key, 0x5b, sizeof(key));
	memset(id, 0x11, sizeof(id));
	memset(root, 0x77, sizeof(root));
	fzn_hex_encode(key, 32, hex);
	memset(&b, 0, sizeof(b));
	for (i = 0; i < 4u; i++)
		status8(&b, i, FZN_STATUS_OK, NULL);
	bon8(&c, &b);
	fzn_rpc_send_later(&c, 1799999000123u);
	CHECK(fzn_rpc_message_send_as(&c, hex, 64u, "at eight", 8u, id) == FZN_RPC_OK && b.asked_len[0] == 101u && b.asked[0][1] == 172u
	              && !memcmp(b.asked[0] + 2, key, 32) && !memcmp(b.asked[0] + 34, id, 16) && fzn_get_be64(b.asked[0] + 50) == 1799999000123u
	              && b.asked[0][58] == 0 && !memcmp(b.asked[0] + 93, "at eight", 8),
	      "a line for later was not sent in the schema's bytes");
	CHECK(fzn_rpc_message_attach(&c, hex, 64u, 0, root, "a.txt", 5u) == FZN_RPC_OK && b.asked[1][1] == 172u && b.asked[1][58] == 1
	              && !memcmp(b.asked[1] + 59, root, 32),
	      "a file for later was not sent in the schema's bytes");
	fzn_rpc_send_later(&c, 0);
	CHECK(fzn_rpc_message_send_as(&c, hex, 64u, "now", 3u, id) == FZN_RPC_OK && b.asked[2][1] != 172u, "a line goes later once it is to go now");
	CHECK(fzn_rpc_later_do(&c, key, id, FZN_RPC_LATER_MOVE, 77u) == FZN_RPC_OK && b.asked_len[3] == 59u && b.asked[3][1] == 173u
	              && b.asked[3][50] == 1u && fzn_get_be64(b.asked[3] + 51) == 77u,
	      "a line that waits was not moved in the schema's bytes");

	memset(&b, 0, sizeof(b));
	for (i = 0; i < 20u; i++) {
		id[0] = (uint8_t)i;
		if (fzn_messages_local_later_row_build(row, sizeof(row), key, id, 1u, 1u, (uint8_t)(1u + i % 6u), 500u + i, 9u, (const uint8_t *)"crew", 4u,
		                                       (const uint8_t *)"words", 5u, &row_len) == SITU_OK)
			rest_row8(&b, 0, FZN_MESSAGES_LOCAL_OP_LATER_ROW, row, row_len);
	}
	status8(&b, 0, FZN_STATUS_OK, NULL);
	bon8(&c, &b);
	CHECK(fzn_rpc_later_lines(&c, key, &rows, &count) == FZN_RPC_OK && count == 20u && rows && b.asked_len[0] == 35u && b.asked[0][1] == 174u
	              && b.asked[0][2] == 1u && rows[19].id[0] == 19u && rows[19].group && rows[19].state == FZN_RPC_LATER_CLOCK && rows[19].due_ms == 519u
	              && rows[19].went_ms == 9u && !strcmp(rows[19].name, "crew") && !strcmp(rows[19].text, "words"),
	      "the lines that wait were not read in binary");
	free(rows);

	/* A NODE OF BEFORE THESE, by the verb; and what it answers a line it does not know. */
	memset(&s, 0, sizeof(s));
	s.replies[0] = "ok";
	s.replies[1] = "ok";
	(void)snprintf(row_text, sizeof(row_text), "ok 2 0 %s,@our%%20crew,11111111111111111111111111111111,1765000000123,barred,0,1,at%%20eight", hex);
	s.replies[2] = row_text;
	(void)snprintf(row_text2, sizeof(row_text2), "ok 2 1 %s,-,22222222222222222222222222222222,5,late,9,0,", hex);
	s.replies[3] = row_text2;
	s.replies[4] = "ok";
	s.replies[5] = "ok";
	s.n = 6;
	memset(&old, 0, sizeof(old));
	for (i = 0; i < 8u; i++)
		status8(&old, i, FZN_STATUS_MALFORMED, "not a messages request");
	on(&c, &s);
	c.binary_answer = bscripted8;
	c.binary_ctx = &old;
	fzn_rpc_send_later(&c, 1799999000123u);
	CHECK(fzn_rpc_message_attach_reply(&c, "bob", 3u, 0, root, "a.txt", 5u, id) == FZN_RPC_OK && strstr(s.asked[0], " later 1799999000123 attach 7777")
	              && fzn_rpc_group_send_as(&c, "crew", 4u, "at eight", 8u, id) == FZN_RPC_OK && strstr(s.asked[1], "add message @crew out ")
	              && strstr(s.asked[1], " later 1799999000123 at%20eight"),
	      "what is to go later was not said so by the verb");
	fzn_rpc_send_later(&c, 0);
	CHECK(fzn_rpc_later_lines(&c, NULL, &rows, &count) == FZN_RPC_OK && count == 2u && !strcmp(s.asked[2], "list message later 0")
	              && rows[0].group && !strcmp(rows[0].name, "our crew") && rows[0].state == FZN_RPC_LATER_BARRED && rows[0].due_ms == 1765000000123u
	              && rows[0].readable && !strcmp(rows[0].text, "at eight") && rows[1].state == FZN_RPC_LATER_LATE && rows[1].went_ms == 9u
	              && !rows[1].readable && !rows[1].name_len,
	      "the lines that wait were not read from the verb's pages");
	free(rows);
	(void)snprintf(want, sizeof(want), "set message %s later 22222222222222222222222222222222 now", hex);
	memset(id, 0x22, sizeof(id));
	CHECK(fzn_rpc_later_do(&c, key, id, FZN_RPC_LATER_NOW, 0) == FZN_RPC_OK && !strcmp(s.asked[4], want), "a line was not sent at once by its verb");
	(void)snprintf(want, sizeof(want), "remove message %s later 22222222222222222222222222222222", hex);
	CHECK(fzn_rpc_later_do(&c, key, id, FZN_RPC_LATER_WITHDRAW, 0) == FZN_RPC_OK && !strcmp(s.asked[5], want), "a line was not withdrawn by its verb");
}

/* A LINE KEPT, AND THE LINES KEPT, sec 2185: asked and read in binary, more of them than the
 * first room holds; of a node with no binary by the verbs, a page that is none refused; and
 * nothing handed over where the asking failed. */
static void test_lines_kept(void)
{
	static struct bscript8 b, old;
	struct script s = { { "ok", "ok",
		              "ok 3 0 " ID_A ",@our%20crew,0102030405060708090a0b0c0d0e0f10,out,1765000000123,1765000000001,1,1,-,meet,%20at%20six "
		              ID_B ",-,11111111111111111111111111111111,in,9,8,0,0,carol,-",
		              "ok 3 2 " ID_B ",ada,21111111111111111111111111111111,in,7,6,1,1,-,hello", "ok 1 0 " ID_A ",ada,01" },
		            0, 5, 0, { { 0 } } };
	fzn_rpc_kept_line_t *rows = NULL;
	uint8_t row[700], id[16], key[32];
	uint32_t row_len = 0;
	size_t count = 7, i;

	memset(id, 0x0c, sizeof(id));
	memset(&b, 0, sizeof(b));
	status8(&b, 0, FZN_STATUS_OK, NULL);
	for (i = 0; i < 70u; i++) {
		memset(key, (int)i, sizeof(key));
		if (fzn_messages_local_kept_row_build(row, sizeof(row), key, id, (uint8_t)(i & 1u), 1u, 0u, 1u, 900u - i, 77u,
		                                      (const uint8_t *)"crew", 4u, (const uint8_t *)"bo", 2u, (const uint8_t *)"hi", 2u,
		                                      &row_len) == SITU_OK)
			rest_row8(&b, 1, FZN_MESSAGES_LOCAL_OP_KEPT_ROW, row, row_len);
	}
	status8(&b, 1, FZN_STATUS_OK, NULL);
	rest_row8(&b, 2, FZN_MESSAGES_LOCAL_OP_KEPT_ROW, row, row_len);
	rest_row8(&b, 2, FZN_MESSAGES_LOCAL_OP_MUTED_ROW, row, 24u);
	status8(&b, 2, FZN_STATUS_OK, NULL);
	bon8(&c, &b);
	CHECK(fzn_rpc_message_keep(&c, "ada", 3u, 0, id, 1) == FZN_RPC_OK && b.asked_len[0] == 2u + 4u + 18u && b.asked[0][1] == 154u
	              && b.asked[0][2] == 3u && b.asked[0][6] == 2u && b.asked[0][7] == 0x0c && b.asked[0][23] == 1u,
	      "a line was not kept in the schema's bytes");
	CHECK(fzn_rpc_kept_lines(&c, &rows, &count) == FZN_RPC_OK && count == 70u && rows && b.asked[1][1] == 155u
	              && rows[69].key[31] == 69u && rows[69].group && !rows[68].group && rows[69].outgoing && !rows[69].here
	              && rows[69].readable && rows[69].kept_ms == 831u && rows[69].stime_ms == 77u && !strcmp(rows[69].name, "crew")
	              && !strcmp(rows[69].sender, "bo") && !strcmp(rows[69].text, "hi"),
	      "the lines kept were not read in binary, all of them");
	free(rows);
	CHECK(fzn_rpc_kept_lines(&c, &rows, &count) != FZN_RPC_OK && !rows && !count, "another list's row was read as a line kept");
	memset(&old, 0, sizeof(old));
	for (i = 0; i < 4u; i++)
		status8(&old, i, FZN_STATUS_MALFORMED, "not a messages request");
	on(&c, &s);
	c.binary_answer = bscripted8;
	c.binary_ctx = &old;
	CHECK(fzn_rpc_message_keep(&c, "ada", 3u, 0, id, 1) == FZN_RPC_OK
	              && !strcmp(s.asked[0], "set message ada keep in 0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c")
	              && fzn_rpc_message_keep(&c, "@crew", 5u, 1, id, 0) == FZN_RPC_OK
	              && !strcmp(s.asked[1], "set message @crew keep-no-more out 0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c"),
	      "a line was not kept, or no longer, by its verb");
	CHECK(fzn_rpc_kept_lines(&c, &rows, &count) == FZN_RPC_OK && count == 3u && !strcmp(s.asked[2], "list message kept 0")
	              && !strcmp(s.asked[3], "list message kept 2") && rows[0].group && !strcmp(rows[0].name, "our crew")
	              && rows[0].outgoing && rows[0].kept_ms == 1765000000123u && rows[0].here && !rows[0].sender_len
	              && !strcmp(rows[0].text, "meet, at six") && !rows[1].name_len && !rows[1].readable && !rows[1].here
	              && !strcmp(rows[1].sender, "carol") && !strcmp(rows[2].text, "hello"),
	      "the lines kept were not read from the verb's pages");
	free(rows);
	CHECK(fzn_rpc_kept_lines(&c, &rows, &count) != FZN_RPC_OK && !rows && !count, "a row cut short was read");
	/* WHICH OF ONE CONVERSATION'S. */
	{
		static struct bscript8 in;
		struct script t = { { "ok 2 0 0102030405060708090a0b0c0d0e0f10,out,5", "ok 2 1 1102030405060708090a0b0c0d0e0f10,in,4",
			              "ok 1 0 01,out,5" },
			            0, 3, 0, { { 0 } } };
		fzn_rpc_kept_id_t *ids = NULL;

		memset(&in, 0, sizeof(in));
		for (i = 0; i < 66u; i++) {
			memset(id, (int)i, sizeof(id));
			if (fzn_messages_local_kept_id_build(row, sizeof(row), id, (uint8_t)(i & 1u), 500u - i, &row_len) == SITU_OK)
				rest_row8(&in, 0, FZN_MESSAGES_LOCAL_OP_KEPT_ID, row, row_len);
		}
		status8(&in, 0, FZN_STATUS_OK, NULL);
		for (i = 1; i < 4u; i++)
			status8(&in, i, FZN_STATUS_MALFORMED, "not a messages request");
		on(&c, &t);
		c.binary_answer = bscripted8;
		c.binary_ctx = &in;
		CHECK(fzn_rpc_kept_in(&c, key, &ids, &count) == FZN_RPC_OK && count == 66u && in.asked_len[0] == 34u && in.asked[0][1] == 157u
		              && in.asked[0][33] == key[31] && ids[65].id[0] == 65u && ids[65].outgoing && !ids[64].outgoing
		              && ids[65].kept_ms == 435u,
		      "which of a conversation's lines are kept was not read in binary");
		free(ids);
		CHECK(fzn_rpc_kept_in(&c, key, &ids, &count) == FZN_RPC_OK && count == 2u && !strncmp(t.asked[0], "list message kept in ", 21u)
		              && ids[0].outgoing && ids[1].id[0] == 0x11 && !ids[1].outgoing && ids[1].kept_ms == 4u,
		      "which of a conversation's lines are kept was not read by the verb");
		free(ids);
		CHECK(fzn_rpc_kept_in(&c, key, &ids, &count) != FZN_RPC_OK && !ids && !count, "an id cut short was read");
	}
}

/* A VOICE MESSAGE HEARD, sec 2360: said in binary and by its verb, and asked a page of ids at a
 * time; a row not asked for is refused, and a node that keeps no such thing said to be one. */
static void test_lines_heard(void)
{
	static struct bscript8 b, old;
	struct script s = { { "ok", "ok 0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c", "ok 0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d",
		              "ok 0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e", "malformed no such list" },
		            0, 5, 0, { { 0 } } };
	uint8_t ids[40][16], heard[40], row[32], id[16], key[32];
	uint32_t row_len = 0;
	size_t i, n = 0;

	memset(id, 0x0c, sizeof(id));
	memset(key, 0x0d, sizeof(key));
	for (i = 0; i < 40u; i++)
		memset(ids[i], (int)i + 1, 16u);
	memset(&b, 0, sizeof(b));
	status8(&b, 0, FZN_STATUS_OK, NULL);
	for (i = 1; i < 4u; i++) {
		/* THE LAST ONE of each page; then one of another page. */
		if (fzn_messages_local_heard_row_build(row, sizeof(row), ids[i == 1u ? 31u : i == 2u ? 39u : 35u], &row_len) == SITU_OK)
			rest_row8(&b, i, FZN_MESSAGES_LOCAL_OP_HEARD_ROW, row, row_len);
		status8(&b, i, FZN_STATUS_OK, NULL);
	}
	bon8(&c, &b);
	CHECK(fzn_rpc_message_heard(&c, "ada", 3u, id) == FZN_RPC_OK && b.asked_len[0] == 2u + 4u + 16u && b.asked[0][1] == 195u
	              && b.asked[0][2] == 3u && b.asked[0][6] == 0x0c,
	      "a voice message heard was not said in the schema's bytes");
	CHECK(fzn_rpc_heard_in(&c, key, (const uint8_t(*)[16])ids, 40u, heard) == FZN_RPC_OK && b.asked_len[1] == 35u + 32u * 16u
	              && b.asked[1][1] == 196u && b.asked[1][2] == 0x0d && b.asked[1][34] == 32u && b.asked_len[2] == 35u + 8u * 16u
	              && b.asked[2][34] == 8u && b.asked[2][35] == 33u,
	      "which were heard is not asked a page at a time");
	for (i = 0; i < 40u; i++)
		n += heard[i];
	CHECK(n == 2u && heard[31] && heard[39], "which were heard was not read");
	CHECK(fzn_rpc_heard_in(&c, key, (const uint8_t(*)[16])ids, 32u, heard) != FZN_RPC_OK, "a line not asked about was taken");
	memset(&old, 0, sizeof(old));
	for (i = 0; i < 4u; i++)
		status8(&old, i, FZN_STATUS_MALFORMED, "not a messages request");
	on(&c, &s);
	c.binary_answer = bscripted8;
	c.binary_ctx = &old;
	CHECK(fzn_rpc_message_heard(&c, "@crew", 5u, id) == FZN_RPC_OK
	              && !strcmp(s.asked[0], "set message @crew heard 0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c"),
	      "a voice message was not heard by its verb");
	CHECK(fzn_rpc_heard_in(&c, key, (const uint8_t(*)[16])ids, 14u, heard) == FZN_RPC_OK && heard[11] && heard[12] && !heard[13]
	              && !heard[0] && !strncmp(s.asked[1], "list message heard 0d0d", 23u) && strlen(s.asked[1]) == 255u
	              && strlen(s.asked[2]) == 83u + 2u * 33u,
	      "which were heard was not asked by the verb, as many as a line has room for");
	CHECK(fzn_rpc_heard_in(&c, key, (const uint8_t(*)[16])ids, 2u, heard) != FZN_RPC_OK && !heard[0], "a line not asked about was taken");
	CHECK(fzn_rpc_heard_in(&c, key, (const uint8_t(*)[16])ids, 2u, heard) != FZN_RPC_OK, "a node of before is not said to refuse");
}

/* WHOM A GROUP'S LINE NAMES, sec 2156: the lines that name this user read in
 * binary and by the verb, a row that is none refused; words marked for the
 * members alone, and a line said by this user's own names. */
static void test_names(void)
{
	static struct bscript8 b, old;
	struct script s = { { "ok 2 0 " ID_A ",0102030405060708090a0b0c0d0e0f10,1765000000123,1 " ID_B
		              ",11111111111111111111111111111111,5,0",
		              "ok 1 0 " ID_A ",0102030405060708090a0b0c0d0e0f10,17650x0,1" },
		            0, 2, 0, { { 0 } } };
	static const fzn_rpc_person_t PEOPLE[] = {
		{ { 0x11 }, "Anna", 4, 0, 1, 0 }, { { 0x22 }, "Me Myself", 9, 1, 1, 0 }, { { 0x33 }, "Bo", 2, 0, 1, 0 }, { { 0x44 }, "Cy", 2, 0, 0, 0 }
	};
	fzn_rpc_naming_line_t rows[2];
	static fzn_rpc_inbox_entry_t line;
	uint8_t row[80];
	uint32_t row_len = 0;
	size_t count = 0, i, n;
	char out[513];

	memset(row, 0, sizeof(row));
	memset(&b, 0, sizeof(b));
	for (i = 0; i < 3u; i++) {
		uint8_t key[32], id[16];

		memset(key, (int)(0x90u + i), sizeof(key));
		memset(id, (int)(0xa0u + i), sizeof(id));
		if (fzn_messages_local_named_row_build(row, sizeof(row), key, id, 77u + i, (uint8_t)(i & 1u), &row_len) == SITU_OK)
			rest_row8(&b, 0, FZN_MESSAGES_LOCAL_OP_NAMED_ROW, row, row_len);
	}
	status8(&b, 0, FZN_STATUS_OK, NULL);
	rest_row8(&b, 1, FZN_MESSAGES_LOCAL_OP_MUTED_ROW, row, 24u);
	status8(&b, 1, FZN_STATUS_OK, NULL);
	bon8(&c, &b);
	CHECK(fzn_rpc_naming_lines(&c, rows, 2u, &count) == FZN_RPC_OK && count == 3u && rows[1].key[31] == 0x91
	              && rows[1].id[15] == 0xa1 && rows[1].stime_ms == 78u && rows[1].tell == 1 && rows[0].tell == 0
	              && b.asked_len[0] == 2u && b.asked[0][0] == 0x0a && b.asked[0][1] == 0xb9,
	      "the lines naming this user were not read in binary, those past the room counted");
	CHECK(fzn_rpc_naming_lines(&c, rows, 2u, &count) != FZN_RPC_OK && count == 0u, "another list's row was read as a line");
	memset(&old, 0, sizeof(old));
	status8(&old, 0, FZN_STATUS_MALFORMED, "not a messages request");
	status8(&old, 1, FZN_STATUS_MALFORMED, "not a messages request");
	on(&c, &s);
	c.binary_answer = bscripted8;
	c.binary_ctx = &old;
	CHECK(fzn_rpc_naming_lines(&c, rows, 2u, &count) == FZN_RPC_OK && count == 2u && rows[0].key[0] == 0xaa && rows[0].id[1] == 2u
	              && rows[0].stime_ms == 1765000000123u && rows[0].tell == 1 && rows[1].stime_ms == 5u && rows[1].tell == 0
	              && !strcmp(s.asked[0], "list message named 0"),
	      "the lines naming this user were not asked by the verb where binary is none");
	CHECK(fzn_rpc_naming_lines(&c, rows, 2u, &count) != FZN_RPC_OK, "a time that is no number was read");

	/* MARKED FOR A MEMBER, never this user or one not in the group. */
	n = fzn_rpc_names_mark(PEOPLE, 4u, NULL, 0, "@anna @me myself @cy", 20u, out, sizeof(out));
	CHECK(n == 20u + 53u && !strncmp(out, "@anna @me myself @cy fzn:names/0101000005" "11", 43u),
	      "words were not marked with the members they name, and no others");
	memset(&line, 0, sizeof(line));
	memcpy(line.text, out, n + 1u);
	line.text_len = n;
	CHECK(fzn_rpc_names_somebody(&line) && !fzn_rpc_names_said(PEOPLE, 4u, "you", &line) && line.text_len == 20u
	              && !strcmp(line.text, "@Anna @me myself @cy") && !fzn_rpc_names_somebody(&line),
	      "a line was not said by this user's name for the member, or was said to name this user");
	/* A MEMBER WITH NO NAME HERE: the writer's word, and their key. */
	{
		static const fzn_rpc_person_t NAMELESS[] = { { { 0x11 }, "1100000000000000", 16, 0, 1, 1 } };

		memcpy(line.text, out, n + 1u);
		line.text_len = n;
		CHECK(!fzn_rpc_names_said(NAMELESS, 1u, "you", &line) && !strcmp(line.text, "@anna (11000000) @me myself @cy"),
		      "a member with no name here was said by their key alone");
	}
	/* A REPLY THAT NAMES THIS USER, its head kept. */
	n = (size_t)snprintf(line.text, sizeof(line.text),
	                     "fzn:reply/00112233445566778899aabbccddeeff @nabs? fzn:names/0101000005" "22%030d", 0);
	line.text_len = n;
	CHECK(fzn_rpc_names_said(PEOPLE, 4u, "you", &line)
	              && !strcmp(line.text, "fzn:reply/00112233445566778899aabbccddeeff @you?") && line.text_len == strlen(line.text),
	      "a reply naming this user was not said so, or lost the line it answers");
}

/* PUT AWAY, sec 2168: the key whole in binary and in words, and by the 24 bytes
 * a list has of it to bring it back. */
static void test_away(void)
{
	static struct bscript8 b, old;
	struct script s = { { "ok 1 0 " "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd", "ok", "ok unchanged" }, 0, 3, 0, { { 0 } } };
	uint8_t keys[2][24], key[32], row[24];
	size_t count = 0, i;

	memset(key, 0x77, sizeof(key));
	memset(row, 0xa0, sizeof(row));
	memset(&b, 0, sizeof(b));
	rest_row8(&b, 0, FZN_MESSAGES_LOCAL_OP_MUTED_ROW, row, 24u);
	for (i = 0; i < 3u; i++)
		status8(&b, i, FZN_STATUS_OK, NULL);
	bon8(&c, &b);
	CHECK(fzn_rpc_away_list(&c, keys, 2u, &count) == FZN_RPC_OK && count == 1u && keys[0][23] == 0xa0 && b.asked_len[0] == 2u
	              && b.asked[0][1] == 0xbd,
	      "what is put away was not asked and read in binary");
	CHECK(fzn_rpc_away(&c, key, 1) == FZN_RPC_OK && b.asked_len[1] == 35u && b.asked[1][1] == 0xb3 && b.asked[1][33] == 0x77
	              && b.asked[1][34] == 1u && fzn_rpc_away(&c, key, 0) == FZN_RPC_OK && b.asked[2][34] == 0u,
	      "a conversation was not put away, or brought back, in binary");
	memset(&old, 0, sizeof(old));
	for (i = 0; i < 3u; i++)
		status8(&old, i, FZN_STATUS_MALFORMED, "not a messages request");
	on(&c, &s);
	c.binary_answer = bscripted8;
	c.binary_ctx = &old;
	CHECK(fzn_rpc_away_list(&c, keys, 2u, &count) == FZN_RPC_OK && count == 1u && keys[0][0] == 0xcd && !strcmp(s.asked[0], "list away 0"),
	      "what is put away was not asked by its verb");
	CHECK(fzn_rpc_away(&c, key, 1) == FZN_RPC_OK && strlen(s.asked[1]) == 9u + 64u && !strncmp(s.asked[1], "set away 7777", 13)
	              && fzn_rpc_away(&c, key, 0) == FZN_RPC_OK && strlen(s.asked[2]) == 12u + 48u
	              && !strncmp(s.asked[2], "remove away 7777", 16),
	      "a conversation was not put away and brought back by the verbs");
}

/* MUTED FOR A TIME, sec 2153: asked for a length in binary, for good as ever at
 * 0, too long refused here; each listed with what is left. Of a node of before,
 * the mutes are those muted, for good, and by its verb a time is said in words. */
static void test_mutes(void)
{
	static struct bscript8 b, old;
	struct script s = { { "ok 2 0 " "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd,90 "
		              "dededededededededededededededededededededededede,0",
		              "malformed list WHAT", "ok 1 0 " "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd", "ok" },
		            0, 4, 0, { { 0 } } };
	fzn_rpc_mute_row_t rows[2];
	uint8_t key[32], row[28];
	size_t count = 0, i;
	unsigned long long until = 0;
	unsigned span = 0;
	const time_t before = time(NULL);

	memset(key, 0x77, sizeof(key));
	memset(row, 0xa0, 24u);
	memset(row + 24, 0, 4u);
	row[26] = 1u;
	memset(&b, 0, sizeof(b));
	rest_row8(&b, 0, FZN_MESSAGES_LOCAL_OP_MUTE_ROW, row, 28u);
	status8(&b, 0, FZN_STATUS_OK, NULL);
	for (i = 1; i < 3u; i++)
		status8(&b, i, FZN_STATUS_OK, NULL);
	bon8(&c, &b);
	CHECK(fzn_rpc_mutes_list(&c, rows, 2u, &count) == FZN_RPC_OK && count == 1u && rows[0].key[23] == 0xa0
	              && rows[0].left_s == 256u && b.asked_len[0] == 2u && b.asked[0][1] == 0xb1,
	      "what is muted was not read in binary with what is left of it");
	CHECK(fzn_rpc_mute_for(&c, key, 3600u) == FZN_RPC_OK && b.asked_len[1] == 30u && b.asked[1][1] == 0xb0
	              && b.asked[1][25] == 0x77 && b.asked[1][28] == 0x0e && b.asked[1][29] == 0x10
	              && fzn_rpc_mute_for(&c, key, 0u) == FZN_RPC_OK && b.asked[2][1] == 0x90,
	      "a mute for an hour, or one for good, was not asked in binary");
	CHECK(fzn_rpc_mute_for(&c, key, FZN_RPC_MUTE_FOR_MAX + 1u) == FZN_RPC_ERR_MALFORMED,
	      "a mute longer than a year was asked for");
	memset(&old, 0, sizeof(old));
	for (i = 0; i < 3u; i++)
		status8(&old, i, FZN_STATUS_MALFORMED, "not a messages request");
	on(&c, &s);
	c.binary_answer = bscripted8;
	c.binary_ctx = &old;
	CHECK(fzn_rpc_mutes_list(&c, rows, 2u, &count) == FZN_RPC_OK && count == 2u && rows[0].left_s == 90u
	              && rows[1].key[0] == 0xde && rows[1].left_s == 0u && !strcmp(s.asked[0], "list mutes 0"),
	      "what is muted was not read in words with what is left of it");
	CHECK(fzn_rpc_mutes_list(&c, rows, 2u, &count) == FZN_RPC_OK && count == 1u && rows[0].key[0] == 0xcd
	              && rows[0].left_s == 0u && !strcmp(s.asked[2], "list muted 0"),
	      "a node of before a mute's time was not asked what is muted");
	CHECK(fzn_rpc_mute_for(&c, key, 60u) == FZN_RPC_OK
	              && sscanf(s.asked[3], "set setting host message/mute/%*48[7] until %llu for %u", &until, &span) == 2
	              && span == 60u && until >= (unsigned long long)before + 60u && until <= (unsigned long long)time(NULL) + 60u,
	      "a mute for a minute was not said in words");
}

/* MUTED ON EVERY HOST OF THIS USER'S, sec 2180: in binary with how long, by its verb
 * where binary is none, and of a node of before it on its own host alone, which is
 * said, as is a host's own mutes being all it has. */
static void test_mute_all(void)
{
	static struct bscript8 b, old;
	struct script s = { { "ok", "ok unchanged", "ok 1 0 " "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd", "malformed set WHAT", "ok",
		              "malformed remove WHAT", "ok" },
		            0, 7, 0, { { 0 } } };
	uint8_t key[32], keys[2][24], row[24];
	unsigned long long until = 0;
	unsigned span = 0;
	size_t count = 0, i;
	int here = 7;

	memset(key, 0x77, sizeof(key));
	memset(row, 0xa0, sizeof(row));
	memset(&b, 0, sizeof(b));
	for (i = 0; i < 2u; i++)
		status8(&b, i, FZN_STATUS_OK, NULL);
	rest_row8(&b, 2, FZN_MESSAGES_LOCAL_OP_MUTED_ROW, row, 24u);
	status8(&b, 2, FZN_STATUS_OK, NULL);
	bon8(&c, &b);
	CHECK(fzn_rpc_mute_all(&c, key, 1, 3600u, &here) == FZN_RPC_OK && here == 0 && b.asked_len[0] == 31u && b.asked[0][1] == 0xaa
	              && b.asked[0][25] == 0x77 && b.asked[0][26] == 1u && b.asked[0][29] == 0x0e && b.asked[0][30] == 0x10,
	      "a mute of every host was not asked in binary");
	CHECK(fzn_rpc_mute_all(&c, key, 0, 60u, NULL) == FZN_RPC_OK && b.asked[1][26] == 0u && b.asked[1][30] == 0u,
	      "a mute of every host was not lifted in binary");
	CHECK(fzn_rpc_muted_here_list(&c, keys, 2u, &count) == FZN_RPC_OK && count == 1u && keys[0][23] == 0xa0 && b.asked[2][1] == 0xab,
	      "what is muted on one host alone was not asked in binary");
	CHECK(fzn_rpc_mute_all(&c, key, 1, FZN_RPC_MUTE_FOR_MAX + 1u, &here) == FZN_RPC_ERR_MALFORMED, "a mute longer than a year was asked for");
	memset(&old, 0, sizeof(old));
	for (i = 0; i < 8u; i++)
		status8(&old, i, FZN_STATUS_MALFORMED, "not a messages request");
	on(&c, &s);
	c.binary_answer = bscripted8;
	c.binary_ctx = &old;
	CHECK(fzn_rpc_mute_all(&c, key, 1, 60u, &here) == FZN_RPC_OK && here == 0 && !strncmp(s.asked[0], "set mute 7777", 13)
	              && strlen(s.asked[0]) == 9u + 48u + 7u && !strcmp(s.asked[0] + 57, " for 60")
	              && fzn_rpc_mute_all(&c, key, 0, 0u, &here) == FZN_RPC_OK && here == 0 && strlen(s.asked[1]) == 12u + 48u
	              && fzn_rpc_muted_here_list(&c, keys, 2u, &count) == FZN_RPC_OK && count == 1u && keys[0][0] == 0xcd
	              && !strcmp(s.asked[2], "list muted-here 0"),
	      "a mute of every host was not said by its verbs");
	CHECK(fzn_rpc_mute_all(&c, key, 1, 60u, &here) == FZN_RPC_OK && here == 1
	              && sscanf(s.asked[4], "set setting host message/mute/%*48[7] until %llu for %u", &until, &span) == 2 && span == 60u,
	      "of a node of before, a mute was not made on its own host, or not said to be");
	CHECK(fzn_rpc_mute_all(&c, key, 0, 0u, &here) == FZN_RPC_OK && here == 1 && !strncmp(s.asked[6], "remove setting host message/mute/7777", 37),
	      "of a node of before, a mute was not lifted on its own host");
}

/* DO NOT DISTURB, sec 2288: what stands, begun for a time on every device and on this one, and
 * the hours, in binary and by the verbs of a node that takes no binary. */
static void test_quiet(void)
{
	static struct bscript8 b, old;
	static const uint8_t ROW[17] = { 0, 2, 0, 0, 0x0e, 0x10, 0, 0, 0, 0, 0x05, 0x28, 0x01, 0xa4, 0x1f, 0, 1 };
	struct script s = { { "ok own 60 0 1320 420 31 0 1", "ok", "ok", "ok", "ok hand 1", "ok sleeping 0 0 0 0 0 0 0", "malformed get WHAT" },
		            0, 7, 0, { { 0 } } };
	fzn_rpc_quiet_t q;
	uint8_t key[32];
	size_t i;

	memset(key, 0x77, sizeof(key));
	memset(&b, 0, sizeof(b));
	rest_row8(&b, 0, FZN_MESSAGES_LOCAL_OP_QUIET_ROW, ROW, sizeof(ROW));
	for (i = 0; i < 4u; i++)
		status8(&b, i, FZN_STATUS_OK, NULL);
	bon8(&c, &b);
	CHECK(fzn_rpc_quiet(&c, key, &q) == FZN_RPC_OK && q.why == FZN_RPC_QUIET_HOURS && q.left_s == 3600u && !q.next_s && q.from == 1320u
	              && q.to == 420u && q.days == 0x1fu && !q.here && q.through && b.asked_len[0] == 26u
	              && b.asked[0][1] == FZN_MESSAGES_LOCAL_OP_QUIET && b.asked[0][25] == 0x77,
	      "what keeps one quiet was not asked and read in binary");
	CHECK(fzn_rpc_quiet_set(&c, 1, 3600u, 1) == FZN_RPC_OK && b.asked[1][2] == 0u && b.asked[1][25] == 0u
	              && b.asked[1][1] != FZN_MESSAGES_LOCAL_OP_QUIET,
	      "everything was not kept quiet on this device alone, in binary");
	CHECK(fzn_rpc_quiet_hours(&c, NULL, 1320u, 420u, 0x1fu) == FZN_RPC_OK && b.asked_len[2] == 31u
	              && b.asked[2][1] == FZN_MESSAGES_LOCAL_OP_HOURS && !b.asked[2][2] && b.asked[2][26] == 0x05 && b.asked[2][27] == 0x28
	              && b.asked[2][28] == 0x01 && b.asked[2][29] == 0xa4 && b.asked[2][30] == 0x1f,
	      "the hours were not said in binary");
	CHECK(fzn_rpc_quiet_hours(&c, NULL, 1440u, 0u, 1u) == FZN_RPC_ERR_MALFORMED
	              && fzn_rpc_quiet_hours(&c, NULL, 0u, 0u, 0x80u) == FZN_RPC_ERR_MALFORMED,
	      "hours past a day's end, or an eighth day, were asked for");
	memset(&old, 0, sizeof(old));
	for (i = 0; i < 8u; i++)
		status8(&old, i, FZN_STATUS_MALFORMED, "not a messages request");
	on(&c, &s);
	c.binary_answer = bscripted8;
	c.binary_ctx = &old;
	CHECK(fzn_rpc_quiet(&c, key, &q) == FZN_RPC_OK && q.why == FZN_RPC_QUIET_OWN && q.left_s == 60u && q.from == 1320u && q.days == 31u
	              && q.through && !strncmp(s.asked[0], "get quiet 7777", 14) && strlen(s.asked[0]) == 10u + 48u,
	      "what keeps one quiet was not read in words");
	CHECK(fzn_rpc_quiet_hours(&c, key, 1320u, 425u, 0x1fu) == FZN_RPC_OK && !strncmp(s.asked[1], "set setting host message/hours/7777", 35)
	              && !strcmp(s.asked[1] + 31 + 48, " 22:00-07:05 mtwtf--")
	              && fzn_rpc_quiet_hours(&c, key, 0u, 0u, 0x7fu) == FZN_RPC_OK && !strcmp(s.asked[2] + 31 + 48, " 00:00-00:00")
	              && fzn_rpc_quiet_hours(&c, key, 1320u, 420u, 0u) == FZN_RPC_OK
	              && !strncmp(s.asked[3], "remove setting host message/hours/7777", 38) && strlen(s.asked[3]) == 34u + 48u,
	      "the hours were not said, or taken away, in words");
	CHECK(fzn_rpc_quiet(&c, NULL, &q) != FZN_RPC_OK && fzn_rpc_quiet(&c, NULL, &q) != FZN_RPC_OK,
	      "an answer cut short, or of a word nobody knows, was read");
	CHECK(fzn_rpc_quiet_set(&c, 1, 0u, 0) != FZN_RPC_OK && !strncmp(s.asked[6], "get quiet 0000", 14),
	      "a node that knows nothing of it was asked to keep everything quiet");
}

static void test_rest_messages_in_binary(void)
{
	static struct bscript8 b, old;
	struct script s = { { "ok 1 0 " "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd", "ok 1 0 " ID_A, "ok 1 0 " ID_B,
		              "ok 1 0 " ID_A, "ok 1 0 chat%2Fada,1765000000" },
		            0, 5, 0, { { 0 } } };
	uint8_t muted[2][24], keys[2][32], group[32], row[200];
	uint32_t row_len = 0;
	fzn_rpc_draft_row_t drafts[2];
	size_t count = 0, i;

	memset(&b, 0, sizeof(b));
	memset(group, 0x77, sizeof(group));
	for (i = 0; i < 2u; i++) {
		memset(row, (int)(0xa0u + i), 24u);
		rest_row8(&b, 0, FZN_MESSAGES_LOCAL_OP_MUTED_ROW, row, 24u);
	}
	status8(&b, 0, FZN_STATUS_OK, NULL);
	memset(row, 0xb1, 32u);
	rest_row8(&b, 1, FZN_MESSAGES_LOCAL_OP_TYPING_ROW, row, 32u);
	status8(&b, 1, FZN_STATUS_OK, NULL);
	memset(row, 0xb2, 32u);
	rest_row8(&b, 2, FZN_MESSAGES_LOCAL_OP_TYPING_ROW, row, 32u);
	status8(&b, 2, FZN_STATUS_OK, NULL);
	for (i = 0; i < 2u; i++) {
		memset(row, (int)(0xc0u + i), 32u);
		rest_row8(&b, 3, FZN_MESSAGES_LOCAL_OP_TYPING_ROW, row, 32u);
	}
	status8(&b, 3, FZN_STATUS_OK, NULL);
	if (fzn_messages_local_draft_place_build(row, sizeof(row), (const uint8_t *)"chat/ada", 8u, 1765000000u, &row_len)
	    == SITU_OK)
		rest_row8(&b, 4, FZN_MESSAGES_LOCAL_OP_DRAFT_PLACE, row, row_len);
	status8(&b, 4, FZN_STATUS_OK, NULL);
	status8(&b, 5, FZN_STATUS_DENIED, "denied what is muted is this node's own user's");
	memset(row, 0xa0, 24u);
	rest_row8(&b, 6, FZN_MESSAGES_LOCAL_OP_MUTED_ROW, row, 24u);
	bon8(&c, &b);
	CHECK(fzn_rpc_muted_list(&c, muted, 1u, &count) == FZN_RPC_OK && count == 2u && muted[0][0] == 0xa0
	              && muted[0][23] == 0xa0 && b.asked_len[0] == 2u && b.asked[0][0] == 0x0a && b.asked[0][1] == 0xa0,
	      "what is muted was not read in binary, those past the room counted");
	CHECK(fzn_rpc_typing_list(&c, keys, 2u, &count) == FZN_RPC_OK && count == 1u && keys[0][31] == 0xb1
	              && b.asked_len[1] == 35u && b.asked[1][1] == 0xa2 && b.asked[1][2] == 0u && b.asked[1][34] == 0u,
	      "who types here was not asked and read in binary");
	CHECK(fzn_rpc_typing_group_list(&c, group, keys, 2u, &count) == FZN_RPC_OK && count == 1u && keys[0][0] == 0xb2
	              && b.asked_len[2] == 35u && b.asked[2][2] == 1u && !memcmp(b.asked[2] + 3, group, 32),
	      "who types in a group was not asked by its id in binary");
	CHECK(fzn_rpc_typing_groups_list(&c, keys, 2u, &count) == FZN_RPC_OK && count == 2u && keys[1][0] == 0xc1
	              && b.asked_len[3] == 2u && b.asked[3][1] == 0xa4,
	      "the groups somebody types in were not read in binary");
	CHECK(fzn_rpc_draft_list(&c, drafts, 2u, &count) == FZN_RPC_OK && count == 1u && drafts[0].place_len == 8u
	              && !strcmp(drafts[0].place, "chat/ada") && drafts[0].at == 1765000000u && b.asked[4][1] == 0xa5,
	      "where something is typed was not read in binary");
	CHECK(fzn_rpc_muted_list(&c, muted, 2u, &count) == FZN_RPC_ERR_NOT_AUTHORIZED
	              && strstr(c.error, "own user's") != NULL && count == 0u,
	      "a refusal in binary lost its words");
	CHECK(fzn_rpc_muted_list(&c, muted, 2u, &count) != FZN_RPC_OK && count == 0u,
	      "a list cut before its STATUS was read as whole");
	/* A NODE OF BEFORE: each asked again by its verb. */
	memset(&old, 0, sizeof(old));
	for (i = 0; i < 5u; i++)
		status8(&old, i, FZN_STATUS_MALFORMED, "not a messages request");
	on(&c, &s);
	c.binary_answer = bscripted8;
	c.binary_ctx = &old;
	CHECK(fzn_rpc_muted_list(&c, muted, 2u, &count) == FZN_RPC_OK && count == 1u && muted[0][0] == 0xcd
	              && !strcmp(s.asked[0], "list muted 0"),
	      "what is muted was not asked by its verb of a node of before");
	CHECK(fzn_rpc_typing_list(&c, keys, 2u, &count) == FZN_RPC_OK && count == 1u && keys[0][0] == 0xaa
	              && !strcmp(s.asked[1], "list typing 0"),
	      "who types was not asked by its verb of a node of before");
	CHECK(fzn_rpc_typing_group_list(&c, group, keys, 2u, &count) == FZN_RPC_OK && count == 1u && keys[0][0] == 0xbb
	              && !strncmp(s.asked[2], "list typing @7777", 17),
	      "who types in a group was not asked by its verb of a node of before");
	CHECK(fzn_rpc_typing_groups_list(&c, keys, 2u, &count) == FZN_RPC_OK && count == 1u
	              && !strcmp(s.asked[3], "list typing groups 0"),
	      "the groups typed in were not asked by their verb of a node of before");
	CHECK(fzn_rpc_draft_list(&c, drafts, 2u, &count) == FZN_RPC_OK && count == 1u && !strcmp(drafts[0].place, "chat/ada")
	              && !strcmp(s.asked[4], "list draft 0"),
	      "the drafts were not asked by their verb of a node of before");
}

/* A CONTACTS ROW framed onto answer `i` of `b`. */
static void rest_contact8(struct bscript8 *b, size_t i, uint8_t op, const uint8_t *body, uint32_t body_len)
{
	uint8_t m[300];

	if (body_len + 2u > sizeof(m))
		return;
	m[0] = FZN_CMD_CONTACTS;
	m[1] = op;
	memcpy(m + 2, body, body_len);
	framed8(b, i, m, body_len + 2u);
}

/* A GROUP JOINED BY A CODE, sec 2270. */
static void test_group_codes_in_binary(void)
{
	static struct bscript8 b;
	static const uint8_t group[32] = { 0xa1 }, owner[32] = { 0xd0 };
	static fzn_rpc_group_code_t code;
	static fzn_rpc_group_join_t joins[1], one;
	static uint8_t row[400];
	uint32_t row_len = 0;
	size_t n = 7;

	memset(&b, 0, sizeof(b));
	if (fzn_contacts_local_group_code_row_build(row, sizeof(row), group, 9000u, 3u, (const uint8_t *)"FZG1:AB", 7u, &row_len) == SITU_OK)
		rest_contact8(&b, 0, FZN_CONTACTS_LOCAL_OP_GROUP_CODE_ROW, row, row_len);
	status8(&b, 0, FZN_STATUS_OK, NULL);
	status8(&b, 1, FZN_STATUS_OK, NULL);
	if (fzn_contacts_local_group_join_row_build(row, sizeof(row), group, 1u, 9000u, (const uint8_t *)"kin", 3u, (const uint8_t *)"A\033a", 3u,
	                                            owner, (const uint8_t *)"", 0u, &row_len) == SITU_OK) {
		rest_contact8(&b, 2, FZN_CONTACTS_LOCAL_OP_GROUP_JOIN_ROW, row, row_len);
		rest_contact8(&b, 3, FZN_CONTACTS_LOCAL_OP_GROUP_JOIN_ROW, row, row_len);
		rest_contact8(&b, 3, FZN_CONTACTS_LOCAL_OP_GROUP_JOIN_ROW, row, row_len);
	}
	status8(&b, 2, FZN_STATUS_OK, NULL);
	status8(&b, 3, FZN_STATUS_OK, NULL);
	status8(&b, 4, FZN_STATUS_ERROR, "no such group is asked to join");
	status8(&b, 5, FZN_STATUS_MALFORMED, "not a channel's asking");
	bon8(&c, &b);
	CHECK(fzn_rpc_group_code(&c, group, 7u, &code) == FZN_RPC_OK && code.expires_at == 9000u && code.used == 3u && !strcmp(code.text, "FZG1:AB")
	              && b.asked_len[0] == 35u && b.asked[0][1] == 0xa2 && !memcmp(b.asked[0] + 2, group, 32) && b.asked[0][34] == 7u,
	      "a group's code was not asked for, or not read");
	CHECK(fzn_rpc_group_code_end(&c, group) == FZN_RPC_OK && b.asked_len[1] == 34u && b.asked[1][1] == 0xa4, "or not taken back");
	CHECK(fzn_rpc_group_join(&c, "FZG1:AB", 7, 1, "Bob", 3, &one) == FZN_RPC_OK && !memcmp(one.group, group, 32)
	              && !memcmp(one.owner, owner, 32) && one.state == FZN_RPC_GROUP_JOIN_ASKING && !strcmp(one.name, "kin") && !one.by[0]
	              && b.asked_len[2] == 16u && !memcmp(b.asked[2], "\x0b\xa5\1\3Bob\0\7FZG1:AB", 16),
	      "a code given was not asked by, or a name no screen should show was shown");
	CHECK(fzn_rpc_group_join_list(&c, joins, 1, &n) == FZN_RPC_OK && n == 2u, "the groups asked to join were not all counted");
	CHECK(fzn_rpc_group_join_end(&c, group) != FZN_RPC_OK, "a refusal passed for a yes");
	CHECK(fzn_rpc_group_code(&c, group, 0u, &code) == FZN_RPC_ERR_UNKNOWN_MSG_TYPE, "a node of before was taken to have answered");
	CHECK(fzn_rpc_group_join(&c, "FZG1:AB", 7, 1, "@b", 2, &one) == FZN_RPC_ERR_INVALID_PEER_NAME && b.at == 6u, "what is no name was sent");
}

/* WHAT PEOPLE CALL THEMSELVES, sec 2267. */
static void test_names_in_binary(void)
{
	static struct bscript8 b;
	static const uint8_t key[32] = { 0xd0 }, own[32];
	fzn_rpc_name_row_t rows[2];
	uint8_t row[80];
	uint32_t row_len = 0;
	size_t n = 7;

	memset(&b, 0, sizeof(b));
	if (fzn_contacts_local_name_row_build(row, sizeof(row), own, (const uint8_t *)"Me", 2u, &row_len) == SITU_OK)
		rest_contact8(&b, 0, FZN_CONTACTS_LOCAL_OP_NAME_ROW, row, row_len);
	if (fzn_contacts_local_name_row_build(row, sizeof(row), key, (const uint8_t *)"a\nb", 3u, &row_len) == SITU_OK)
		rest_contact8(&b, 0, FZN_CONTACTS_LOCAL_OP_NAME_ROW, row, row_len);
	if (fzn_contacts_local_name_row_build(row, sizeof(row), key, (const uint8_t *)"Dan", 3u, &row_len) == SITU_OK)
		rest_contact8(&b, 0, FZN_CONTACTS_LOCAL_OP_NAME_ROW, row, row_len);
	status8(&b, 0, FZN_STATUS_OK, NULL);
	status8(&b, 1, FZN_STATUS_OK, NULL);
	status8(&b, 2, FZN_STATUS_OK, NULL);
	status8(&b, 3, FZN_STATUS_MALFORMED, "not a channel's asking");
	status8(&b, 4, FZN_STATUS_MALFORMED, "not a channel's asking");
	bon8(&c, &b);
	CHECK(fzn_rpc_name_list(&c, rows, 2, &n) == FZN_RPC_OK && n == 2u && !memcmp(rows[0].key, own, 32) && !strcmp(rows[0].name, "Me")
	              && !memcmp(rows[1].key, key, 32) && !strcmp(rows[1].name, "Dan") && b.asked[0][1] == 0x9f && b.asked_len[0] == 2u,
	      "what people call themselves was not read, or what is no name was");
	CHECK(fzn_rpc_name_set(&c, "Ada", 3) == FZN_RPC_OK && b.asked_len[1] == 6u && !memcmp(b.asked[1], "\x0b\xa1\3Ada", 6), "a name was not set in the schema's bytes");
	CHECK(fzn_rpc_name_set(&c, "", 0) == FZN_RPC_OK && b.asked_len[2] == 3u && b.asked[2][2] == 0, "or not taken away");
	CHECK(fzn_rpc_name_set(&c, "@ab", 3) == FZN_RPC_ERR_INVALID_PEER_NAME && b.at == 3u, "what is no name was asked for");
	CHECK(fzn_rpc_name_list(&c, rows, 2, &n) == FZN_RPC_ERR_UNKNOWN_MSG_TYPE && !n && fzn_rpc_name_set(&c, "Ada", 3) == FZN_RPC_ERR_UNKNOWN_MSG_TYPE,
	      "a node of before was taken to have answered");
}

/* A GROUP'S MEMBER ASKED TO BE A CONTACT, sec 2266, and the groups shared with who asks. */
static void test_a_member_asked_in_binary(void)
{
	static struct bscript8 b;
	static const uint8_t group[32] = { 0x6b }, key[32] = { 0xd0 };
	fzn_rpc_group_with_t *with = NULL;
	uint8_t row[64];
	uint32_t row_len = 0;
	size_t n = 7;

	memset(&b, 0, sizeof(b));
	/* EACH ASK AFTER THE CONTACTS, whose names it must not take. */
	status8(&b, 0, FZN_STATUS_OK, NULL);
	status8(&b, 1, FZN_STATUS_OK, NULL);
	status8(&b, 2, FZN_STATUS_OK, NULL);
	status8(&b, 3, FZN_STATUS_ERROR, "they are a contact already");
	if (fzn_contacts_local_group_with_build(row, sizeof(row), group, (const uint8_t *)"kin", 3u, &row_len) == SITU_OK)
		rest_contact8(&b, 4, FZN_CONTACTS_LOCAL_OP_GROUP_WITH, row, row_len);
	status8(&b, 4, FZN_STATUS_OK, NULL);
	status8(&b, 5, FZN_STATUS_MALFORMED, "not a channel's asking");
	status8(&b, 6, FZN_STATUS_OK, NULL);
	status8(&b, 7, FZN_STATUS_MALFORMED, "not a channel's asking");
	bon8(&c, &b);
	CHECK(fzn_rpc_member_ask(&c, group, key, "dan", 3, "Bob", 3) == FZN_RPC_OK && b.asked_len[1] == 74u && b.asked[1][0] == 0x0b
	              && b.asked[1][1] == 0x91 && !memcmp(b.asked[1] + 2, group, 32) && !memcmp(b.asked[1] + 34, key, 32)
	              && !memcmp(b.asked[1] + 66, "\3dan\3Bob", 8),
	      "a member was not asked in the schema's bytes");
	CHECK(fzn_rpc_member_ask(&c, group, key, "dan", 3, "", 0) != FZN_RPC_OK && !strcmp(c.error, "they are a contact already"),
	      "a refusal lost its words");
	CHECK(fzn_rpc_member_ask(&c, group, key, "@ab", 3, "", 0) == FZN_RPC_ERR_INVALID_PEER_NAME && b.at == 4u,
	      "a name that is none was asked with");
	CHECK(fzn_rpc_groups_with(&c, key, &with, &n) == FZN_RPC_OK && n == 1u && with && !strcmp(with[0].name, "kin")
	              && !memcmp(with[0].id, group, 32) && b.asked[4][1] == 0x92 && b.asked_len[4] == 34u,
	      "the groups shared were not read");
	free(with);
	CHECK(fzn_rpc_groups_with(&c, key, &with, &n) == FZN_RPC_ERR_UNKNOWN_MSG_TYPE && !with && !n,
	      "a node of before was taken to have answered");
	CHECK(fzn_rpc_member_ask(&c, group, key, "dan", 3, "", 0) == FZN_RPC_ERR_UNKNOWN_MSG_TYPE && strstr(c.error, "too old"),
	      "that a node of before cannot ask is not said");
}

/* SOMEBODY BLOCKED, sec 2293, and who is. */
static void test_blocking_in_binary(void)
{
	static struct bscript8 b;
	static const uint8_t key[32] = { 0xd0 };
	fzn_rpc_blocked_t *rows = NULL;
	uint8_t row[64];
	uint32_t row_len = 0;
	size_t n = 7;

	memset(&b, 0, sizeof(b));
	status8(&b, 0, FZN_STATUS_OK, NULL);
	status8(&b, 1, FZN_STATUS_DENIED, "another device must take them off");
	status8(&b, 2, FZN_STATUS_MALFORMED, "not a contacts request");
	if (fzn_contacts_local_blocked_row_build(row, sizeof(row), key, 86400u, (const uint8_t *)"Dan", 3u, &row_len) == SITU_OK)
		rest_contact8(&b, 3, FZN_CONTACTS_LOCAL_OP_BLOCKED_ROW, row, row_len);
	status8(&b, 3, FZN_STATUS_OK, NULL);
	status8(&b, 4, FZN_STATUS_OK, NULL);
	bon8(&c, &b);
	CHECK(fzn_rpc_block(&c, key, 1) == FZN_RPC_OK && b.asked_len[0] == 35u && b.asked[0][0] == 0x0b && b.asked[0][1] == 0xb8
	              && !memcmp(b.asked[0] + 2, key, 32) && b.asked[0][34] == 1,
	      "somebody was not blocked in the schema's bytes");
	CHECK(fzn_rpc_block(&c, key, 0) == FZN_RPC_ERR_NOT_AUTHORIZED && b.asked[1][34] == 0 && !strcmp(c.error, "another device must take them off"),
	      "a device that may not block a contact does not say so");
	CHECK(fzn_rpc_block(&c, key, 1) != FZN_RPC_OK, "a refused block was taken for one done");
	CHECK(fzn_rpc_blocked_list(&c, &rows, &n) == FZN_RPC_OK && n == 1u && rows && rows[0].at == 86400u && !strcmp(rows[0].name, "Dan")
	              && !memcmp(rows[0].key, key, 32) && b.asked[3][1] == 0xb9 && b.asked_len[3] == 2u,
	      "who is blocked was not read");
	free(rows);
	rows = NULL;
	CHECK(fzn_rpc_blocked_list(&c, &rows, &n) == FZN_RPC_OK && !n && !rows, "nobody blocked was not read as nobody");
}

/* SOMEBODY INTRODUCED, sec 2284, asked by the line that says so, and who introduced one who asks. */
static void test_a_meeting_in_binary(void)
{
	static struct bscript8 b;
	static const uint8_t by[32] = { 0xa1 }, line[16] = { 0x77 }, who[32] = { 0xc3 };
	uint8_t row[40], got[32];
	uint32_t row_len = 0;
	int is = 7;

	memset(&b, 0, sizeof(b));
	status8(&b, 0, FZN_STATUS_OK, NULL);
	status8(&b, 1, FZN_STATUS_OK, NULL);
	status8(&b, 2, FZN_STATUS_OK, NULL);
	status8(&b, 3, FZN_STATUS_ERROR, "they are a contact already");
	if (fzn_contacts_local_keyed_build(row, sizeof(row), by, &row_len) == SITU_OK)
		rest_contact8(&b, 4, FZN_CONTACTS_LOCAL_OP_MEET_BY_ROW, row, row_len);
	status8(&b, 4, FZN_STATUS_OK, NULL);
	status8(&b, 5, FZN_STATUS_OK, NULL);
	status8(&b, 6, FZN_STATUS_MALFORMED, "not a channel's asking");
	bon8(&c, &b);
	CHECK(fzn_rpc_meet_ask(&c, by, line, who, "carol", 5, "Bob", 3) == FZN_RPC_OK && b.asked_len[1] == 60u && b.asked[1][0] == 0x0b
	              && b.asked[1][1] == 0x94 && !memcmp(b.asked[1] + 2, by, 32) && !memcmp(b.asked[1] + 34, line, 16)
	              && !memcmp(b.asked[1] + 50, "\5carol\3Bob", 10),
	      "somebody introduced was not asked in the schema's bytes");
	CHECK(fzn_rpc_meet_ask(&c, by, line, who, "carol", 5, "", 0) != FZN_RPC_OK && !strcmp(c.error, "they are a contact already"),
	      "a refusal lost its words");
	CHECK(fzn_rpc_meet_ask(&c, by, line, who, "@ab", 3, "", 0) == FZN_RPC_ERR_INVALID_PEER_NAME && b.at == 4u, "a name that is none was asked with");
	CHECK(fzn_rpc_meet_by(&c, who, got, &is) == FZN_RPC_OK && is == 1 && !memcmp(got, by, 32) && b.asked[4][1] == 0x95
	              && b.asked_len[4] == 34u && !memcmp(b.asked[4] + 2, who, 32),
	      "who introduced one who asks was not read");
	CHECK(fzn_rpc_meet_by(&c, who, got, &is) == FZN_RPC_OK && !is, "one nobody introduced was given somebody");
	CHECK(fzn_rpc_meet_by(&c, who, got, &is) == FZN_RPC_ERR_UNKNOWN_MSG_TYPE && !is, "a node of before was taken to have answered");
	/* AND SOMEBODY WHO NEVER ANSWERED, asked anew, sec 2337. */
	memset(&b, 0, sizeof(b));
	status8(&b, 0, FZN_STATUS_OK, NULL);
	status8(&b, 1, FZN_STATUS_ERROR, "they are asked already, and may still answer");
	status8(&b, 2, FZN_STATUS_MALFORMED, "not a channel's asking");
	bon8(&c, &b);
	CHECK(fzn_rpc_ask_again(&c, who, "carol", 5) == FZN_RPC_OK && b.asked_len[0] == 40u && b.asked[0][0] == 0x0b && b.asked[0][1] == 0xbb
	              && !memcmp(b.asked[0] + 2, who, 32) && !memcmp(b.asked[0] + 34, "\5carol", 6),
	      "somebody asked anew was not asked in the schema's bytes");
	CHECK(fzn_rpc_ask_again(&c, who, "carol", 5) != FZN_RPC_OK && !strcmp(c.error, "they are asked already, and may still answer"),
	      "that they may still answer lost its words");
	CHECK(fzn_rpc_ask_again(&c, who, "@ab", 3) == FZN_RPC_ERR_INVALID_PEER_NAME && b.at == 2u, "a name that is none was asked with again");
	CHECK(fzn_rpc_ask_again(&c, who, "carol", 5) == FZN_RPC_ERR_UNKNOWN_MSG_TYPE && strstr(c.error, "from their card"),
	      "a node of before was taken to have asked again");
}

/* A CONTACT'S SHARING, CARD AND HOSTS IN BINARY, sec 2000: each request's
 * bytes, what is read back, a refusal's words, and each asked again by its
 * verb on a node of before. */
static void test_rest_contacts_in_binary(void)
{
	static struct bscript8 b, more, old;
	static fzn_rpc_peer_list_resp_t peers;
	static fzn_rpc_peer_list_entry_t two[2];
	static fzn_rpc_card_show_resp_t card;
	static const uint8_t bytes[] = { 1, 2, 3, 4, 5 };
	struct script s = { { "ok", "ok 1 0 bob,2", "ok host", "ok", "ok", "ok FZC1:AEBAGBAF", "ok 1 0 " ID_A ",10.0.0.1,4000" },
		            0, 7, 0, { { 0 } } };
	fzn_location_fix_t fix;
	uint8_t row[64], back[16];
	uint32_t row_len = 0;
	char hosts[2][17];
	size_t n = 0, len = 0;
	int reaches = 7, recorded = 7;

	memset(&b, 0, sizeof(b));
	status8(&b, 0, FZN_STATUS_OK, NULL);
	status8(&b, 1, FZN_STATUS_ERROR, "no such contact");
	if (fzn_contacts_local_share_row_build(row, sizeof(row), 1u, (const uint8_t *)"bob", 3u, &row_len) == SITU_OK)
		rest_contact8(&b, 2, FZN_CONTACTS_LOCAL_OP_SHARE_ROW, row, row_len);
	status8(&b, 2, FZN_STATUS_OK, NULL);
	status8(&b, 3, FZN_STATUS_OK, "host");
	status8(&b, 4, FZN_STATUS_OK, NULL);
	status8(&b, 5, FZN_STATUS_OK, NULL);
	bon8(&c, &b);
	CHECK(fzn_rpc_peer_remove(&c, "ada", 3) == FZN_RPC_OK && b.asked_len[0] == 6u && b.asked[0][0] == 0x0b
	              && b.asked[0][1] == 0xac && b.asked[0][2] == 3u && !memcmp(b.asked[0] + 3, "ada", 3),
	      "a contact removed by name was not asked in the schema's bytes");
	CHECK(fzn_rpc_peer_remove(&c, "ada", 3) == FZN_RPC_ERR_STORAGE_IO && !strcmp(c.error, "no such contact"),
	      "a removal refused in binary lost its words");
	memset(two, 0, sizeof(two));
	memcpy(two[0].name, "ada", 3);
	two[0].name_len = 3;
	memcpy(two[1].name, "bob", 3);
	two[1].name_len = 3;
	two[0].share_location = 1;
	peers.entries = two;
	peers.count = 2;
	CHECK(fzn_rpc_peer_shares(&c, &peers) == FZN_RPC_OK && !two[0].share_location && two[1].share_location && two[1].share_precision == 1u && b.asked[2][1] == 0xad,
	      "whom this host's position is granted was not read in binary");
	CHECK(fzn_rpc_location_share(&c, "ada", 3, 1, 2, &reaches) == FZN_RPC_OK && !reaches && b.asked_len[3] == 8u
	              && b.asked[3][1] == 0xaf && b.asked[3][2] == 1u && b.asked[3][3] == 2u && b.asked[3][4] == 3u,
	      "a grant for this host alone was not read so in binary");
	CHECK(fzn_rpc_location_share(&c, "ada", 3, 0, 2, &reaches) == FZN_RPC_OK && reaches && b.asked[4][2] == 0u
	              && b.asked[4][3] == 0u,
	      "a withdrawal that is the user's was not read so in binary");
	CHECK(fzn_rpc_location_fetch(&c, "ada", 3) == FZN_RPC_OK && b.asked[5][1] == 0xb0 && b.asked_len[5] == 6u,
	      "a contact's position was not asked for in binary");
	/* A FIX: off, dropped, recorded; a card; a contact's hosts. */
	memset(&more, 0, sizeof(more));
	status8(&more, 0, FZN_STATUS_ERROR, "location is off on this host");
	status8(&more, 1, FZN_STATUS_ERROR, "dropped: rougher than location/accuracy");
	status8(&more, 2, FZN_STATUS_OK, NULL);
	if (fzn_contacts_local_card_row_build(row, sizeof(row), bytes, sizeof(bytes), &row_len) == SITU_OK)
		rest_contact8(&more, 3, FZN_CONTACTS_LOCAL_OP_CARD_ROW, row, row_len);
	status8(&more, 3, FZN_STATUS_OK, NULL);
	memset(row, 0xa1, 32u);
	rest_contact8(&more, 4, FZN_CONTACTS_LOCAL_OP_HOST_ROW, row, 32u);
	memset(row, 0xa2, 32u);
	rest_contact8(&more, 4, FZN_CONTACTS_LOCAL_OP_HOST_ROW, row, 32u);
	status8(&more, 4, FZN_STATUS_OK, NULL);
	status8(&more, 5, FZN_STATUS_DENIED, "contacts are this node's own user's");
	bon8(&c, &more);
	memset(&fix, 0, sizeof(fix));
	fix.lat_e7 = 591329280;
	fix.lon_e7 = -180000000;
	fix.utc_s = 1765000000u;
	fix.acc_e = fix.acc_n = fix.acc_v = FZN_LOCATION_ACC_UNKNOWN;
	CHECK(fzn_rpc_location_record(&c, &fix, &recorded) == FZN_RPC_ERR_LOCATION_OFF && !recorded
	              && more.asked[0][1] == 0xb1 && more.asked[0][2] == 0x23 && more.asked[0][6] == 0xf5,
	      "a fix refused as off was not read so in binary");
	CHECK(fzn_rpc_location_record(&c, &fix, &recorded) == FZN_RPC_OK && !recorded,
	      "a fix dropped as rough was not read as an answer in binary");
	CHECK(fzn_rpc_location_record(&c, &fix, &recorded) == FZN_RPC_OK && recorded, "a fix recorded was not read");
	CHECK(fzn_rpc_card_show(&c, "me", 2, &card) == FZN_RPC_OK && card.card_blob_len > 5u
	              && !memcmp(card.card_blob, "FZC1:", 5)
	              && fzn_contact_card_from_text((const char *)card.card_blob, card.card_blob_len, back, sizeof(back), &len)
	                         == FZN_CONTACT_CARD_OK
	              && len == sizeof(bytes) && !memcmp(back, bytes, len) && more.asked[3][1] == 0xb2
	              && more.asked[3][2] == 2u,
	      "the card read in binary is not the card's bytes written as text");
	CHECK(fzn_rpc_contact_hosts(&c, "bob", 3, hosts, 1, &n) == FZN_RPC_ERR_BUFFER_TOO_SMALL && n == 2u
	              && !strcmp(hosts[0], "a1a1a1a1a1a1a1a1") && more.asked[4][1] == 0xb4,
	      "a contact's hosts were not read in binary, every one counted");
	CHECK(fzn_rpc_contact_hosts(&c, "bob", 3, hosts, 2, &n) == FZN_RPC_ERR_NOT_AUTHORIZED
	              && !strcmp(c.error, "contacts are this node's own user's"),
	      "a contact's hosts refused in binary lost the words");
	/* A NODE OF BEFORE: each asked again by its verb. */
	memset(&old, 0, sizeof(old));
	for (n = 0; n < 8u; n++)
		status8(&old, n, FZN_STATUS_MALFORMED, "not a contacts request");
	on(&c, &s);
	c.binary_answer = bscripted8;
	c.binary_ctx = &old;
	CHECK(fzn_rpc_peer_remove(&c, "ada", 3) == FZN_RPC_OK && !strcmp(s.asked[0], "remove contact ada"),
	      "a contact removed was not asked by the verb of a node of before");
	CHECK(fzn_rpc_peer_shares(&c, &peers) == FZN_RPC_OK && two[1].share_location && two[1].share_precision == 2u && !strncmp(s.asked[1], "list stream location granted", 28),
	      "the grants were not asked by their verb of a node of before");
	CHECK(fzn_rpc_location_share(&c, "ada", 3, 1, 0, &reaches) == FZN_RPC_OK && !reaches
	              && !strcmp(s.asked[2], "grant stream location ada 0"),
	      "a grant was not asked by its verb of a node of before");
	CHECK(fzn_rpc_location_fetch(&c, "ada", 3) == FZN_RPC_OK && !strcmp(s.asked[3], "fetch stream location ada"),
	      "a fetch was not asked by its verb of a node of before");
	CHECK(fzn_rpc_location_record(&c, &fix, &recorded) == FZN_RPC_OK && recorded
	              && !strcmp(s.asked[4], "add location 59.1329280 -18.0000000 at 1765000000"),
	      "a fix was not asked by its verb of a node of before");
	CHECK(fzn_rpc_card_show(&c, NULL, 0, &card) == FZN_RPC_OK && !strcmp(s.asked[5], "get card")
	              && card.card_blob_len == 13u,
	      "the card was not asked by its verb of a node of before");
	CHECK(fzn_rpc_contact_hosts(&c, "bob", 3, hosts, 2, &n) == FZN_RPC_OK && n == 1u
	              && !strncmp(s.asked[6], "list device bob", 15),
	      "a contact's hosts were not asked by their verb of a node of before");
	/* THE GRANTS UNREAD, sec 2024: said, not read as none -- a contact who
	 * sees this user's location was shown as one who does not, in binary
	 * and by the verb alike. */
	memset(&more, 0, sizeof(more));
	status8(&more, 0, FZN_STATUS_ERROR, "the grants are not to be read now");
	bon8(&c, &more);
	two[1].share_location = 1;
	CHECK(fzn_rpc_peer_shares(&c, &peers) != FZN_RPC_OK && !strcmp(c.error, "the grants are not to be read now")
	              && !two[0].share_location && !two[1].share_location,
	      "grants unread in binary were read as none, or the failure's words lost");
	{
		struct script t = { { "error the grants are not to be read now" }, 0, 1, 0, { { 0 } } };

		on(&c, &t);
		c.binary_answer = bscripted8;
		c.binary_ctx = &old;
		old.at = 0;
		two[1].share_location = 1;
		CHECK(fzn_rpc_peer_shares(&c, &peers) != FZN_RPC_OK && !strcmp(c.error, "the grants are not to be read now")
		              && !two[1].share_location,
		      "grants unread by the verb were read as none, or the failure's words lost");
	}
}

/* A FILES ROW framed onto answer `i` of `b`. */
static void rest_file8(struct bscript8 *b, size_t i, uint8_t op, const uint8_t *body, uint32_t body_len)
{
	uint8_t m[400];

	if (body_len + 2u > sizeof(m))
		return;
	m[0] = FZN_CMD_FILES;
	m[1] = op;
	memcpy(m + 2, body, body_len);
	framed8(b, i, m, body_len + 2u);
}

/* A REFERENCE AS THE VERBS WRITE IT: root, key and length. */
#define REST_REF                                                                                                 \
	"ab00000000000000000000000000000000000000000000000000000000000000"                                         \
	"cd00000000000000000000000000000000000000000000000000000000000000"                                         \
	"0000000000001388"

/* A NODE WRITING A FILE OUT in parts, sec 2233: what bscripted8 says, the
 * file made as its first part is answered, and, where `other`, another file
 * put in its place before the third. */
struct out_node {
	struct bscript8 b;
	const char *path;
	int other;
};

static void out_file(const char *path, const char *words)
{
	FILE *f = fopen(path, "wb");

	CHECK(f && fputs(words, f) >= 0 && fclose(f) == 0, "fixture: a file written");
}

static int out_node_answer(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap,
                           size_t *reply_len)
{
	struct out_node *n = ctx;

	if (n->b.at == 1u)
		out_file(n->path, "part");
	if (n->b.at == 2u && n->other) {
		char kept[64];

		snprintf(kept, sizeof(kept), "%s.was", n->path);
		CHECK(rename(n->path, kept) == 0, "fixture: the file moved away");
		out_file(n->path, "another's");
	}
	return bscripted8(&n->b, msg, len, reply, reply_cap, reply_len);
}

/* A WHOLE FILE WRITTEN OUT, sec 2233: in parts where it is large, each on
 * where the last ended; one that fails leaves nothing of its own. */
static void test_export_whole_in_parts(void)
{
	static struct out_node n;
	const uint64_t mib = 1024u * 1024u;
	fzn_rpc_blob_export_resp_t out;
	uint8_t root[32], key[32], row[300];
	uint32_t row_len = 0;
	char path[48], kept[64];
	struct stat st;
	int round;

	memset(root, 0xab, sizeof(root));
	memset(key, 0xcd, sizeof(key));
	snprintf(path, sizeof(path), "/tmp/fzn-rpc-out-%ld", (long)getpid());
	snprintf(kept, sizeof(kept), "%s.was", path);
	CHECK(fzn_files_local_reference_row_build(row, sizeof(row), root, key, 5u * mib, &row_len) == SITU_OK,
	      "fixture: a reference");
	for (round = 0; round < 3; round++) {
		memset(&n, 0, sizeof(n));
		n.path = path;
		n.other = round == 2;
		rest_file8(&n.b, 0, FZN_FILES_LOCAL_OP_REFERENCE_ROW, row, row_len);
		status8(&n.b, 0, FZN_STATUS_OK, NULL);
		status8(&n.b, 1, FZN_STATUS_OK, NULL);
		status8(&n.b, 2, round ? FZN_STATUS_DENIED : FZN_STATUS_OK, round ? "no room" : NULL);
		status8(&n.b, 3, FZN_STATUS_OK, NULL);
		fzn_rpc_init(&c);
		c.binary_answer = out_node_answer;
		c.binary_ctx = &n;
		if (!round) {
			CHECK(fzn_rpc_blob_export(&c, root, NULL, path, strlen(path), &out) == FZN_RPC_OK
			              && out.byte_len == 5u * mib && n.b.at == 4u && stat(path, &st) == 0,
			      "a large file was not written out whole");
			/* THE OFFSET AND THE LENGTH, after the reference's root, key and length. */
			CHECK(n.b.asked[2][2 + 64 + 8 + 5] == 0x20 && n.b.asked[3][2 + 64 + 8 + 5] == 0x40
			              && n.b.asked[3][2 + 64 + 16 + 5] == 0x10,
			      "a large file was not written out a part a request, each on where the last ended");
			CHECK(remove(path) == 0, "fixture: the file removed");
			continue;
		}
		CHECK(fzn_rpc_blob_export(&c, root, NULL, path, strlen(path), &out) != FZN_RPC_OK
		              && !strcmp(c.error, "no room"),
		      "a file that could not be written out whole was said to be");
		if (round == 1) {
			CHECK(stat(path, &st) != 0, "half a file was left where a whole one was asked for");
		} else {
			CHECK(stat(path, &st) == 0, "another's file was removed with the half that failed");
			(void)remove(path);
			(void)remove(kept);
		}
	}
}

/* A FILE FETCHED, PUT, WRITTEN OUT AND REFERENCED IN BINARY, sec 2000:
 * each request's bytes, the rows read, and each asked again by its verb on
 * a node of before. */
static void test_rest_files_in_binary(void)
{
	static struct bscript8 b, more, old;
	static fzn_rpc_blob_add_progress_t p;
	struct script s = { { "ok", "ok 7", "ok queued 2", "ok " REST_REF, "ok" }, 0, 5, 0, { { 0 } } };
	fzn_rpc_blob_fetch_resp_t fetched;
	fzn_rpc_blob_add_resp_t added;
	fzn_rpc_blob_export_resp_t out;
	uint8_t root[32], key[32], row[300];
	uint32_t row_len = 0;
	uint64_t id = 0, next = 1;

	memset(root, 0xab, sizeof(root));
	memset(key, 0xcd, sizeof(key));
	memset(&b, 0, sizeof(b));
	status8(&b, 0, FZN_STATUS_OK, NULL);
	status8(&b, 1, FZN_STATUS_OK, NULL);
	if (fzn_files_local_put_id_build(row, sizeof(row), 7u, &row_len) == SITU_OK)
		rest_file8(&b, 2, FZN_FILES_LOCAL_OP_PUT_ID, row, row_len);
	status8(&b, 2, FZN_STATUS_OK, NULL);
	if (fzn_files_local_put_state_build(row, sizeof(row), 2u, 0u, 3u, 9u, (const uint8_t[32]){ 0 },
	                                    (const uint8_t[32]){ 0 }, 0u, 0u, (const uint8_t *)"a.flac", 6u, &row_len)
	    == SITU_OK)
		rest_file8(&b, 3, FZN_FILES_LOCAL_OP_PUT_STATE, row, row_len);
	status8(&b, 3, FZN_STATUS_OK, NULL);
	if (fzn_files_local_put_state_build(row, sizeof(row), 4u, 0u, 0u, 0u, root, key, 5000u, 1u, NULL, 0u, &row_len)
	    == SITU_OK)
		rest_file8(&b, 4, FZN_FILES_LOCAL_OP_PUT_STATE, row, row_len);
	status8(&b, 4, FZN_STATUS_OK, NULL);
	if (fzn_files_local_put_done_build(row, sizeof(row), root, key, 5000u, 0u, &row_len) == SITU_OK)
		rest_file8(&b, 5, FZN_FILES_LOCAL_OP_PUT_DONE, row, row_len);
	status8(&b, 5, FZN_STATUS_OK, NULL);
	if (fzn_files_local_put_done_build(row, sizeof(row), root, key, 5000u, 1u, &row_len) == SITU_OK)
		rest_file8(&b, 6, FZN_FILES_LOCAL_OP_PUT_DONE, row, row_len);
	status8(&b, 6, FZN_STATUS_OK, NULL);
	bon8(&c, &b);
	CHECK(fzn_rpc_blob_fetch(&c, root, &fetched) == FZN_RPC_OK && b.asked_len[0] == 2u + 32u + 1u + 32u + 8u
	              && b.asked[0][0] == 0x01 && b.asked[0][1] == 0xaa && b.asked[0][2] == 0xab && b.asked[0][34] == 0u,
	      "a file fetched by its root was not asked in the schema's bytes");
	CHECK(fzn_rpc_blob_fetch_ref(&c, root, key, 4096u, &fetched) == FZN_RPC_OK && b.asked[1][34] == 1u
	              && b.asked[1][35] == 0xcd && b.asked[1][73] == 0x10,
	      "a file fetched by its whole reference was not asked so in binary");
	CHECK(fzn_rpc_blob_add_begin(&c, "/tmp/a", 6, FZN_RPC_BLOB_TIER_PUBLIC, &id) == FZN_RPC_OK && id == 7u
	              && b.asked[2][1] == 0xab && b.asked[2][2] == 1u && b.asked[2][4] == 6u && !memcmp(b.asked[2] + 5, "/tmp/a", 6),
	      "a put begun in binary was not asked as it is, or its id not read");
	CHECK(fzn_rpc_blob_add_poll(&c, 7u, &p) == FZN_RPC_OK && p.state == FZN_RPC_BLOB_ADD_RUNNING && p.done == 3u
	              && p.total == 9u && !strcmp(p.name, "a.flac") && b.asked[3][1] == 0xad && b.asked[3][9] == 7u,
	      "a put under way was not read in binary");
	CHECK(fzn_rpc_blob_add_poll(&c, 7u, &p) == FZN_RPC_OK && p.state == FZN_RPC_BLOB_ADD_DONE && p.added.byte_len == 5000u
	              && p.added.leaf_count == 5u && p.added.key[0] == 0xcd,
	      "a put done was not read in binary");
	CHECK(fzn_rpc_blob_add(&c, "/tmp/a", 6, FZN_RPC_BLOB_TIER_PRIVATE, &added) == FZN_RPC_OK && added.byte_len == 5000u
	              && added.root[0] == 0xab && b.asked[5][1] == 0xaf && b.asked[5][2] == 0u,
	      "a file put whole was not read in binary");
	CHECK(fzn_rpc_blob_add(&c, "/tmp/a", 6, FZN_RPC_BLOB_TIER_PRIVATE, &added) == FZN_RPC_ERR_STORAGE_IO,
	      "a file put under the other tier was read as asked");
	/* WRITTEN OUT A PART: the reference asked, then the part. */
	memset(&more, 0, sizeof(more));
	if (fzn_files_local_reference_row_build(row, sizeof(row), root, key, 5000u, &row_len) == SITU_OK)
		rest_file8(&more, 0, FZN_FILES_LOCAL_OP_REFERENCE_ROW, row, row_len);
	status8(&more, 0, FZN_STATUS_OK, NULL);
	status8(&more, 1, FZN_STATUS_OK, NULL);
	status8(&more, 2, FZN_STATUS_DENIED, "files are this node's own user's");
	bon8(&c, &more);
	CHECK(fzn_rpc_blob_export_part(&c, root, NULL, "/tmp/b", 6, 0u, &next, &out) == FZN_RPC_OK && next == 0u
	              && out.byte_len == 5000u && more.asked[0][1] == 0xb2 && more.asked[1][1] == 0xb1
	              && more.asked[1][2 + 64 + 7] == 0x88 && more.asked[1][2 + 64 + 8 + 8 + 7] == 0x88
	              && !memcmp(more.asked[1] + 2 + 64 + 24 + 2, "/tmp/b", 6),
	      "a part written out was not asked in binary with its reference and length");
	CHECK(fzn_rpc_blob_fetch(&c, root, &fetched) == FZN_RPC_ERR_NOT_AUTHORIZED
	              && !strcmp(c.error, "files are this node's own user's"),
	      "a fetch refused in binary lost its words");
	/* A NODE OF BEFORE: each asked again by its verb. */
	memset(&old, 0, sizeof(old));
	for (id = 0; id < 8u; id++)
		status8(&old, id, FZN_STATUS_MALFORMED, "not a channel's asking");
	on(&c, &s);
	c.binary_answer = bscripted8;
	c.binary_ctx = &old;
	CHECK(fzn_rpc_blob_fetch(&c, root, &fetched) == FZN_RPC_OK && !strncmp(s.asked[0], "fetch file abab", 15),
	      "a fetch was not asked by its verb of a node of before");
	CHECK(fzn_rpc_blob_add_begin(&c, "/tmp/a", 6, FZN_RPC_BLOB_TIER_PUBLIC, &id) == FZN_RPC_OK && id == 7u
	              && !strcmp(s.asked[1], "add put /tmp/a public"),
	      "a put was not begun by its verb of a node of before");
	CHECK(fzn_rpc_blob_add_poll(&c, 7u, &p) == FZN_RPC_OK && p.state == FZN_RPC_BLOB_ADD_QUEUED && p.place == 2u
	              && !strcmp(s.asked[2], "get put 7"),
	      "a put was not polled by its verb of a node of before");
	CHECK(fzn_rpc_blob_export_part(&c, root, NULL, "/tmp/b", 6, 0u, &next, &out) == FZN_RPC_OK
	              && !strncmp(s.asked[3], "get reference abab", 18) && !strcmp(s.asked[4] + 153, " 0 5000 /tmp/b"),
	      "a part was not written out by its verbs of a node of before");
}

/* A CONTACT REQUEST SENT IN BINARY, sec 2000: the card's bytes, the name
 * and the asker's own, the root read back; and by the verb of a node of
 * before. */
static void test_rest_request_send_in_binary(void)
{
	static struct bscript8 b, old;
	static const char card[] = "FZC1:AEBAGBAF";
	struct script s = { { "ok " ID_A }, 0, 1, 0, { { 0 } } };
	fzn_rpc_peer_request_send_resp_t sent;
	uint8_t key[32], row[40];
	uint32_t row_len = 0;

	memset(&b, 0, sizeof(b));
	memset(key, 0x5e, sizeof(key));
	/* THE NAME IS FREE: no contact yet. */
	status8(&b, 0, FZN_STATUS_OK, NULL);
	if (fzn_contacts_local_keyed_build(row, sizeof(row), key, &row_len) == SITU_OK)
		rest_contact8(&b, 1, FZN_CONTACTS_LOCAL_OP_REQUEST_SENT, row, row_len);
	status8(&b, 1, FZN_STATUS_OK, NULL);
	bon8(&c, &b);
	CHECK(fzn_rpc_peer_request_send(&c, (const uint8_t *)card, sizeof(card) - 1u, "ada", 3, "me", 2, &sent) == FZN_RPC_OK
	              && sent.target_host_pubkey[0] == 0x5e && b.asked[1][0] == 0x0b && b.asked[1][1] == 0xb6
	              && b.asked[1][2] == 3u && !memcmp(b.asked[1] + 3, "ada", 3) && b.asked[1][6] == 2u
	              && !memcmp(b.asked[1] + 7, "me", 2) && b.asked[1][9] == 0u && b.asked[1][10] == 5u
	              && b.asked[1][11] == 1u && b.asked[1][15] == 5u,
	      "a contact request was not sent in binary as the card's bytes, or its root not read");
	memset(&old, 0, sizeof(old));
	status8(&old, 0, FZN_STATUS_OK, NULL);
	status8(&old, 1, FZN_STATUS_MALFORMED, "not a contacts request");
	on(&c, &s);
	c.binary_answer = bscripted8;
	c.binary_ctx = &old;
	CHECK(fzn_rpc_peer_request_send(&c, (const uint8_t *)card, sizeof(card) - 1u, "ada", 3, NULL, 0, &sent) == FZN_RPC_OK
	              && !strcmp(s.asked[0], "add contact ada FZC1:AEBAGBAF") && sent.target_host_pubkey[0] == 0xaa,
	      "a contact request was not sent by its verb of a node of before");
}

static void test_moved_more_in_binary(void)
{
	static struct bscript8 b, old;
	static fzn_rpc_sync_load_t load;
	static fzn_rpc_version_row_t rows[4];
	static char typed[1200], back[1200];
	static const char ref[] = "fzn:sticker/5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
	                          "/6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b/4096/7";
	uint8_t row[200], m[240], key[32], root[32];
	uint32_t row_len = 0, n = 0;
	uint64_t when = 1, pack = 0;
	unsigned speaks = 0;
	size_t count = 0, got = 0, i;
	struct checked_seen seen;

	memset(key, 0xab, sizeof(key));
	memset(root, 0x5a, sizeof(root));
	/* A FORK SETTLED; WHEN BACKED UP, and never. */
	memset(&b, 0, sizeof(b));
	status8(&b, 0, FZN_STATUS_OK, NULL);
	if (fzn_settings_local_backup_row_build(row, sizeof(row), 1765000000u, &row_len) == SITU_OK
	    && fzn_settings_local_message_build_backup_row(m, sizeof(m), (uint8_t)FZN_CMD_SETTINGS, row, row_len, &n)
	               == SITU_OK)
		framed8(&b, 1, m, n);
	status8(&b, 1, FZN_STATUS_OK, NULL);
	if (fzn_settings_local_backup_row_build(row, sizeof(row), 0u, &row_len) == SITU_OK
	    && fzn_settings_local_message_build_backup_row(m, sizeof(m), (uint8_t)FZN_CMD_SETTINGS, row, row_len, &n)
	               == SITU_OK)
		framed8(&b, 2, m, n);
	status8(&b, 2, FZN_STATUS_OK, NULL);
	status8(&b, 3, FZN_STATUS_OK, NULL);
	status8(&b, 4, FZN_STATUS_DENIED, "decisions are this node's own user's");
	bon8(&c, &b);
	CHECK(fzn_rpc_fork_settle(&c, "message/unsend", "off") == FZN_RPC_OK && b.asked[0][0] == 0x18
	              && b.asked[0][1] == 0x89 && b.asked[0][2] == 14u && !memcmp(b.asked[0] + 3, "message/unsend", 14)
	              && b.asked[0][17] == 0u && b.asked[0][18] == 3u && !memcmp(b.asked[0] + 19, "off", 3),
	      "a fork settled was not asked in the schema's bytes");
	CHECK(fzn_rpc_backup_when(&c, &when) == FZN_RPC_OK && when == 1765000000u && b.asked_len[1] == 2u
	              && b.asked[1][1] == 0x8d,
	      "when this host was backed up was not read in binary");
	CHECK(fzn_rpc_backup_when(&c, &when) == FZN_RPC_OK && when == 0u, "a host never backed up was not read so");
	CHECK(fzn_rpc_backup_not_kept(&c) == FZN_RPC_OK && b.asked_len[3] == 2u && b.asked[3][0] == 0x18
	              && b.asked[3][1] == 0x8f,
	      "a backup not kept was not said in the schema's bytes");
	CHECK(fzn_rpc_fork_settle(&c, "message/unsend", "on") == FZN_RPC_ERR_NOT_AUTHORIZED
	              && !strcmp(c.error, "decisions are this node's own user's"),
	      "a fork's settling refused in binary lost its words");
	/* THE SYNC LOAD: its row, a row a queue. */
	memset(&b, 0, sizeof(b));
	if (fzn_settings_local_sync_row_build(row, sizeof(row), 42u, (const uint8_t *)"busy", 4u, &row_len) == SITU_OK
	    && fzn_settings_local_message_build_sync_row(m, sizeof(m), (uint8_t)FZN_CMD_SETTINGS, row, row_len, &n)
	               == SITU_OK)
		framed8(&b, 0, m, n);
	if (fzn_settings_local_queue_row_build(row, sizeof(row), (const uint8_t *)"files", 5u, 3u, 9u, 4u,
	                                       (const uint8_t *)"growing", 7u, &row_len)
	            == SITU_OK
	    && fzn_settings_local_message_build_queue_row(m, sizeof(m), (uint8_t)FZN_CMD_SETTINGS, row, row_len, &n)
	               == SITU_OK)
		framed8(&b, 0, m, n);
	status8(&b, 0, FZN_STATUS_OK, NULL);
	bon8(&c, &b);
	CHECK(fzn_rpc_sync_load(&c, &load) == FZN_RPC_OK && load.load_pct == 42u && !strcmp(load.verdict, "busy")
	              && load.count == 1u && !strcmp(load.queues[0].name, "files") && load.queues[0].now == 3u
	              && load.queues[0].peak == 9u && load.queues[0].mean == 4u
	              && !strcmp(load.queues[0].trend, "growing") && b.asked_len[0] == 2u && b.asked[0][1] == 0x8a,
	      "the sync load was not read in binary, each queue as sent");
	/* HOSTS TOO OLD OR TOO NEW: a page, then a host a row, over two pages. */
	memset(&b, 0, sizeof(b));
	for (i = 0; i < 2u; i++) {
		if (fzn_reach_local_version_page_build(row, sizeof(row), 7u, 2u, (uint32_t)i, &row_len) == SITU_OK
		    && fzn_reach_local_message_build_version_page(m, sizeof(m), (uint8_t)FZN_CMD_REACH, row, row_len, &n)
		               == SITU_OK)
			framed8(&b, i, m, n);
		key[0] = (uint8_t)(0xa0u + i);
		if (fzn_reach_local_version_row_build(row, sizeof(row), key, (uint8_t)(5u + i), 1700000000u + i, &row_len)
		            == SITU_OK
		    && fzn_reach_local_message_build_version_row(m, sizeof(m), (uint8_t)FZN_CMD_REACH, row, row_len, &n)
		               == SITU_OK)
			framed8(&b, i, m, n);
		status8(&b, i, FZN_STATUS_OK, NULL);
	}
	bon8(&c, &b);
	CHECK(fzn_rpc_version_list(&c, &speaks, rows, 4, &count) == FZN_RPC_OK && speaks == 7u && count == 2u
	              && rows[0].key[0] == 0xa0 && rows[1].key[0] == 0xa1 && rows[1].speaks == 6u
	              && rows[1].at == 1700000001u && b.asked[0][0] == 0x0c && b.asked[0][1] == 0x83
	              && b.asked[1][5] == 1u,
	      "the hosts too old or too new were not read in binary, page after page");
	/* AND THOSE THAT MISS SOMETHING, sec 2167: likewise; and by its verb of a node of before. */
	{
		static fzn_rpc_level_row_t levels[4];
		struct script s = { { NULL }, 0, 2, 0, { { 0 } } };
		uint8_t whose[32];
		unsigned mine = 0;

		memset(whose, 0, sizeof(whose));
		memset(&b, 0, sizeof(b));
		for (i = 0; i < 2u; i++) {
			if (fzn_reach_local_partial_page_build(row, sizeof(row), 2u, 2u, (uint32_t)i, &row_len) == SITU_OK
			    && fzn_reach_local_message_build_partial_page(m, sizeof(m), (uint8_t)FZN_CMD_REACH, row, row_len, &n)
			               == SITU_OK)
				framed8(&b, i, m, n);
			key[0] = (uint8_t)(0xa0u + i);
			whose[0] = (uint8_t)(0x70u * i);
			if (fzn_reach_local_partial_row_build(row, sizeof(row), key, (uint8_t)i, 1700000000u + i, whose, &row_len)
			            == SITU_OK
			    && fzn_reach_local_message_build_partial_row(m, sizeof(m), (uint8_t)FZN_CMD_REACH, row, row_len, &n)
			               == SITU_OK)
				framed8(&b, i, m, n);
			status8(&b, i, FZN_STATUS_OK, NULL);
		}
		bon8(&c, &b);
		CHECK(fzn_rpc_level_list(&c, &mine, levels, 4, &count) == FZN_RPC_OK && mine == 2u && count == 2u
		              && levels[0].key[0] == 0xa0 && !levels[0].whose[0] && !levels[0].level && levels[1].key[0] == 0xa1
		              && levels[1].whose[0] == 0x70 && levels[1].level == 1u && levels[1].at == 1700000001u
		              && b.asked[0][0] == 0x0c && b.asked[0][1] == 0x86 && b.asked[1][5] == 1u,
		      "the hosts that miss something were not read in binary, page after page");
		s.replies[0] = "ok 2 1 0 a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0,1,88,"
		               "7070707070707070707070707070707070707070707070707070707070707070";
		s.replies[1] = "malformed list version [FROM]";
		memset(&old, 0, sizeof(old));
		status8(&old, 0, FZN_STATUS_MALFORMED, "not a request this node reads");
		status8(&old, 1, FZN_STATUS_MALFORMED, "not a request this node reads");
		on(&c, &s);
		c.binary_answer = bscripted8;
		c.binary_ctx = &old;
		CHECK(fzn_rpc_level_list(&c, &mine, levels, 4, &count) == FZN_RPC_OK && mine == 2u && count == 1u
		              && levels[0].level == 1u && levels[0].at == 88u && levels[0].whose[31] == 0x70
		              && !strcmp(s.asked[0], "list version part 0"),
		      "the hosts that miss something were not read of a node reading no binary");
		CHECK(fzn_rpc_level_list(&c, &mine, levels, 4, &count) != FZN_RPC_OK && !count,
		      "a node of before the list was taken to have answered it");
		bon8(&c, &b);
	}
	/* THE CONTACTS CHECKED IN PERSON: a page, then a contact a row. */
	memset(&b, 0, sizeof(b));
	if (fzn_contacts_local_checked_page_build(row, sizeof(row), 0u, 2u, 0u, &row_len) == SITU_OK
	    && fzn_contacts_local_message_build_checked_page(m, sizeof(m), (uint8_t)FZN_CMD_CONTACTS, row, row_len, &n)
	               == SITU_OK)
		framed8(&b, 0, m, n);
	for (i = 0; i < 2u; i++) {
		key[0] = (uint8_t)(0xc0u + i);
		if (fzn_contacts_local_checked_row_build(row, sizeof(row), key, 1765000000u + i, &row_len) == SITU_OK
		    && fzn_contacts_local_message_build_checked_row(m, sizeof(m), (uint8_t)FZN_CMD_CONTACTS, row, row_len, &n)
		               == SITU_OK)
			framed8(&b, 0, m, n);
	}
	status8(&b, 0, FZN_STATUS_OK, NULL);
	bon8(&c, &b);
	memset(&seen, 0, sizeof(seen));
	CHECK(fzn_rpc_contacts_checked(&c, checked_one, &seen) == FZN_RPC_OK && seen.n == 2u && seen.first == 0xc0
	              && seen.since[1] == 1765000001u && b.asked[0][0] == 0x0b && b.asked[0][1] == 0x9a,
	      "the contacts checked in person were not read in binary");
	/* WHAT IS TYPED: a short piece, one past a piece's room in two, let go,
	 * and read back a piece at a time. */
	memset(&b, 0, sizeof(b));
	for (i = 0; i < 4u; i++)
		status8(&b, i, FZN_STATUS_OK, NULL);
	bon8(&c, &b);
	memset(typed, 'x', 600);
	CHECK(fzn_rpc_draft_set(&c, "chat/ada", 8, "hi", 2) == FZN_RPC_OK && b.asked_len[0] == 2u + 1u + 8u + 4u + 2u + 2u
	              && b.asked[0][0] == 0x0a && b.asked[0][1] == 0x91 && !memcmp(b.asked[0] + 3, "chat/ada", 8)
	              && !memcmp(b.asked[0] + 17, "hi", 2),
	      "a piece of what is typed was not asked in the schema's bytes");
	CHECK(fzn_rpc_draft_set(&c, "chat/ada", 8, typed, 600) == FZN_RPC_OK && b.at == 3u
	              && b.asked_len[1] == 2u + 1u + 8u + 4u + 2u + 512u && b.asked[2][13] == 2u && b.asked[2][14] == 0u
	              && b.asked[2][16] == 88u,
	      "what is typed past a piece's room was not asked a piece at a time, each from where the last ended");
	CHECK(fzn_rpc_draft_set(&c, "chat/ada", 8, "", 0) == FZN_RPC_OK && b.asked_len[3] == 2u + 1u + 8u + 4u + 2u,
	      "what is typed let go was not asked with no text");
	memset(&b, 0, sizeof(b));
	if (fzn_messages_local_draft_row_build(row, sizeof(row), 1u, 1765000000u, 7u, 0u, (const uint8_t *)"hell", 4u,
	                                       &row_len)
	            == SITU_OK
	    && fzn_messages_local_message_build_draft_row(m, sizeof(m), (uint8_t)FZN_CMD_MESSAGES, row, row_len, &n)
	               == SITU_OK)
		framed8(&b, 0, m, n);
	status8(&b, 0, FZN_STATUS_OK, NULL);
	if (fzn_messages_local_draft_row_build(row, sizeof(row), 1u, 1765000000u, 7u, 4u, (const uint8_t *)"o, x", 3u,
	                                       &row_len)
	            == SITU_OK
	    && fzn_messages_local_message_build_draft_row(m, sizeof(m), (uint8_t)FZN_CMD_MESSAGES, row, row_len, &n)
	               == SITU_OK)
		framed8(&b, 1, m, n);
	status8(&b, 1, FZN_STATUS_OK, NULL);
	if (fzn_messages_local_draft_row_build(row, sizeof(row), 0u, 0u, 0u, 0u, NULL, 0u, &row_len) == SITU_OK
	    && fzn_messages_local_message_build_draft_row(m, sizeof(m), (uint8_t)FZN_CMD_MESSAGES, row, row_len, &n)
	               == SITU_OK)
		framed8(&b, 2, m, n);
	status8(&b, 2, FZN_STATUS_OK, NULL);
	bon8(&c, &b);
	CHECK(fzn_rpc_draft_get(&c, "chat/ada", 8, back, sizeof(back), &got) == FZN_RPC_OK && got == 7u
	              && !memcmp(back, "hello, ", 7) && b.asked[0][1] == 0x92 && b.asked[1][14] == 4u,
	      "what is typed was not read back in binary, piece after piece");
	CHECK(fzn_rpc_draft_get(&c, "chat/ada", 8, back, sizeof(back), &got) == FZN_RPC_OK && got == 0u,
	      "nothing typed there was not read as nothing");
	/* A PACK AS A FILE: its stickers and a reference in binary, the file
	 * written by its verb, and its own id from a row. */
	{
		struct script s = { { "ok 1 1 4096 whole private 0", "ok" }, 0, 2, 0, { { 0 } } };

		memset(&b, 0, sizeof(b));
		if (fzn_stickers_local_item_row_build(row, sizeof(row), 7u, 1u, 0u, 16u, 8u, 8u, 112u, 48u, 0u, 0u, 0u, 128u,
		                                      128u, (const uint8_t *)"waving", 6, &row_len)
		            == SITU_OK
		    && fzn_stickers_local_message_build_item_row(m, sizeof(m), (uint8_t)FZN_CMD_STICKERS, row, row_len, &n)
		               == SITU_OK)
			framed8(&b, 0, m, n);
		status8(&b, 0, FZN_STATUS_OK, NULL);
		if (fzn_stickers_local_referenced_row_build(row, sizeof(row), (const uint8_t *)ref, (uint32_t)strlen(ref),
		                                            &row_len)
		            == SITU_OK
		    && fzn_stickers_local_message_build_referenced(m, sizeof(m), (uint8_t)FZN_CMD_STICKERS, row, row_len, &n)
		               == SITU_OK)
			framed8(&b, 1, m, n);
		status8(&b, 1, FZN_STATUS_OK, NULL);
		status8(&b, 2, FZN_STATUS_MALFORMED, "not a files request");
		if (fzn_stickers_local_pack_id_row_build(row, sizeof(row), 12345678901234567890ull, &row_len) == SITU_OK
		    && fzn_stickers_local_message_build_pack_id_row(m, sizeof(m), (uint8_t)FZN_CMD_STICKERS, row, row_len, &n)
		               == SITU_OK)
			framed8(&b, 3, m, n);
		status8(&b, 3, FZN_STATUS_OK, NULL);
		on(&c, &s);
		c.binary_answer = bscripted8;
		c.binary_ctx = &b;
		CHECK(fzn_rpc_sticker_file_write(&c, root, "/tmp/pack.fzs", 13, &pack) == FZN_RPC_OK
		              && pack == 12345678901234567890ull && b.asked[3][0] == 0x16 && b.asked[3][1] == 0x90
		              && b.asked[3][2] == 0x5a && b.asked_len[3] == 34u && !strncmp(s.asked[1], "get file ", 9),
		      "a pack written as a file did not read its own id in binary");
	}
	/* A NODE OF BEFORE: each asked by its verb. */
	{
		static const char *const said_old[] = { "ok", "ok 1765000000", "ok 0 0 0", "ok 0 0 0",
			                                "ok 12 busy files,1,2,3,steady", "ok 1765000000 2 0 hi", "ok", "ok" };
		struct script s = { { NULL }, 0, 8, 0, { { 0 } } };

		for (i = 0; i < 8u; i++)
			s.replies[i] = said_old[i];
		memset(&old, 0, sizeof(old));
		for (i = 0; i < 8u; i++)
			status8(&old, i, FZN_STATUS_MALFORMED, "not a request this node reads");
		on(&c, &s);
		c.binary_answer = bscripted8;
		c.binary_ctx = &old;
		memset(&seen, 0, sizeof(seen));
		CHECK(fzn_rpc_fork_settle(&c, "message/unsend", "off") == FZN_RPC_OK
		              && !strcmp(s.asked[0], "set setting estate message/unsend off"),
		      "a fork settled with a node reading no binary was not asked by the verb");
		CHECK(fzn_rpc_backup_when(&c, &when) == FZN_RPC_OK && when == 1765000000u && !strcmp(s.asked[1], "get backup"),
		      "when backed up, of a node reading no binary, was not asked by the verb");
		CHECK(fzn_rpc_version_list(&c, &speaks, rows, 4, &count) == FZN_RPC_OK && count == 0u
		              && !strcmp(s.asked[2], "list version 0"),
		      "the versions of a node reading no binary were not asked by the verb");
		CHECK(fzn_rpc_contacts_checked(&c, checked_one, &seen) == FZN_RPC_OK && !seen.n
		              && !strcmp(s.asked[3], "list contact-check 0"),
		      "the contacts checked of a node reading no binary were not asked by the verb");
		CHECK(fzn_rpc_sync_load(&c, &load) == FZN_RPC_OK && load.load_pct == 12u && load.count == 1u
		              && !strcmp(s.asked[4], "get sync-load"),
		      "the sync load of a node reading no binary was not asked by the verb");
		CHECK(fzn_rpc_draft_get(&c, "chat/ada", 8, back, sizeof(back), &got) == FZN_RPC_OK && got == 2u
		              && !strcmp(s.asked[5], "get draft chat/ada 0"),
		      "what is typed, of a node reading no binary, was not asked by the verb");
		CHECK(fzn_rpc_draft_set(&c, "chat/ada", 8, "hi", 2) == FZN_RPC_OK && !strcmp(s.asked[6], "set draft chat/ada hi"),
		      "what is typed, to a node reading no binary, was not kept by the verb");
		CHECK(fzn_rpc_backup_not_kept(&c) == FZN_RPC_OK && !strcmp(s.asked[7], "remove backup"),
		      "a backup not kept, to a node reading no binary, was not said by the verb");
	}
}

/* THE VERBS MOVED IN BINARY, 2026-12-23 (fuzznet sec 1958): each asked in
 * the schema's bytes, its rows and the STATUS's words read back, and a node
 * that reads none of them -- or calls one malformed -- asked again by its
 * verb. */
/* A CONVERSATION WRITTEN OUT, sec 1991: asked in binary (0a 95, WHO and
 * PATH), the two numbers read from the `written` row; a refusal in the
 * node's words; a node reading none asked by the verb; and a path the node
 * would not take -- relative, or holding a line break -- refused before
 * anything is asked. */
static void test_a_conversation_written_out(void)
{
	static struct bscript done, old;
	uint8_t row[32], m[48];
	uint32_t row_len = 0, n = 0;
	size_t lines = 0;
	uint64_t bytes = 0;

	if (fzn_messages_local_written_build(row, sizeof(row), 12u, 4096u, &row_len) == SITU_OK
	    && fzn_messages_local_message_build_written(m, sizeof(m), (uint8_t)FZN_CMD_MESSAGES, row, row_len, &n)
	               == SITU_OK)
		framed(&done, 0, m, n);
	status_onto(&done, 0, FZN_STATUS_OK, NULL);
	status_onto(&done, 1, FZN_STATUS_ERROR, "a file is there already");
	bon(&c, &done);
	CHECK(fzn_rpc_message_export(&c, "@team", 5, "/tmp/t.txt", 10, &lines, &bytes) == FZN_RPC_OK && lines == 12u
	              && bytes == 4096u && done.asked_len[0] == 2u + 1u + 5u + 2u + 10u && done.asked[0][0] == 0x0a
	              && done.asked[0][1] == 0x95 && done.asked[0][2] == 5u && !memcmp(done.asked[0] + 3, "@team", 5)
	              && done.asked[0][8] == 0 && done.asked[0][9] == 10u && !memcmp(done.asked[0] + 10, "/tmp/t.txt", 10),
	      "a conversation written out was not asked in the schema's bytes, or its numbers not read");
	CHECK(fzn_rpc_message_export(&c, "@team", 5, "/tmp/t.txt", 10, &lines, &bytes) != FZN_RPC_OK
	              && strcmp(c.error, "a file is there already") == 0 && !lines && !bytes,
	      "a writing out refused in binary lost the node's words");
	{
		struct script s = { { "ok 3 120" }, 0, 1, 0, { { 0 } } };

		status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a messages request");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &old;
		CHECK(fzn_rpc_message_export(&c, "alice", 5, "/home/a/b c.txt", 15, &lines, &bytes) == FZN_RPC_OK
		              && lines == 3u && bytes == 120u
		              && strcmp(s.asked[0], "get message alice export /home/a/b c.txt") == 0,
		      "a node reading no binary was not asked to write the conversation out by the verb");
		CHECK(fzn_rpc_message_export(&c, "alice", 5, "out.txt", 7, &lines, &bytes) != FZN_RPC_OK
		              && fzn_rpc_message_export(&c, "alice", 5, "/a\nb", 4, &lines, &bytes) != FZN_RPC_OK
		              && s.at == 1,
		      "a relative path, or one with a line break, was asked of the node");
	}
}

/* A PERSON'S PICTURE, sec 2225: given in parts, read back from its parts, and
 * parts that do not follow each other refused. */
static void test_a_persons_picture(void)
{
	static struct bscript set, got, lost, none, list, old, no, grouped;
	static uint8_t bytes[9000], back[FZN_RPC_PICTURE_MAX], m[8100];
	static const uint8_t own[32];
	fzn_rpc_picture_row_t rows[2];
	uint8_t key[32], hash[32];
	uint32_t n = 0;
	size_t len = 1, count = 0, i;

	memset(key, 0xab, sizeof(key));
	memset(hash, 0x42, sizeof(hash));
	for (i = 0; i < sizeof(bytes); i++)
		bytes[i] = (uint8_t)(i * 31u >> 3);
	status_onto(&set, 0, FZN_STATUS_OK, "more");
	status_onto(&set, 1, FZN_STATUS_OK, NULL);
	bon(&c, &set);
	CHECK(fzn_rpc_picture_set(&c, bytes, sizeof(bytes)) == FZN_RPC_OK && set.at == 2u && set.asked[0][0] == 11u
	              && set.asked[0][1] == 141u && set.asked_len[0] == 2u + 20u + 8000u && set.asked_len[1] == 2u + 20u + 1000u,
	      "a picture was not given in its two parts");
	CHECK(fzn_rpc_picture_set(&c, bytes, 0u) != FZN_RPC_OK && fzn_rpc_picture_set(&c, bytes, FZN_RPC_PICTURE_MAX + 1u) != FZN_RPC_OK
	              && set.at == 2u,
	      "no picture, or one too large, was sent");
	status_onto(&no, 0, FZN_STATUS_ERROR, "the picture carries more");
	bon(&c, &no);
	CHECK(fzn_rpc_picture_set(&c, bytes, sizeof(bytes)) != FZN_RPC_OK && no.at == 1u && strcmp(c.error, "the picture carries more") == 0,
	      "a refused part was followed by another, or the node's words lost");

	/* A GROUP'S, sec 2265: its id before each part, and alone to take it away. */
	status_onto(&grouped, 0, FZN_STATUS_OK, "more");
	status_onto(&grouped, 1, FZN_STATUS_OK, NULL);
	status_onto(&grouped, 2, FZN_STATUS_OK, NULL);
	bon(&c, &grouped);
	CHECK(fzn_rpc_group_picture_set(&c, key, bytes, sizeof(bytes)) == FZN_RPC_OK && grouped.at == 2u && grouped.asked[0][0] == 11u
	              && grouped.asked[0][1] == 143u && memcmp(grouped.asked[0] + 2, key, 32u) == 0
	              && memcmp(grouped.asked[1] + 2, key, 32u) == 0 && grouped.asked_len[0] == 2u + 52u + 8000u
	              && grouped.asked_len[1] == 2u + 52u + 1000u,
	      "a group's picture was not given in its two parts");
	CHECK(fzn_rpc_group_picture_clear(&c, key) == FZN_RPC_OK && grouped.at == 3u && grouped.asked_len[2] == 34u
	              && grouped.asked[2][1] == 144u && memcmp(grouped.asked[2] + 2, key, 32u) == 0,
	      "a group's picture was not taken away by its id");

	m[0] = 11u;
	m[1] = 140u;
	(void)fzn_contacts_local_picture_part_build(m + 2, sizeof(m) - 2u, hash, 300u, 0u, bytes, 200u, &n);
	framed(&got, 0, m, 2u + n);
	framed(&lost, 0, m, 2u + n);
	(void)fzn_contacts_local_picture_part_build(m + 2, sizeof(m) - 2u, hash, 300u, 200u, bytes + 200, 100u, &n);
	framed(&got, 0, m, 2u + n);
	status_onto(&got, 0, FZN_STATUS_OK, "");
	status_onto(&lost, 0, FZN_STATUS_OK, "");
	bon(&c, &got);
	CHECK(fzn_rpc_picture_get(&c, key, back, sizeof(back), &len) == FZN_RPC_OK && len == 300u && memcmp(back, bytes, 300u) == 0
	              && got.asked_len[0] == 66u && got.asked[0][1] == 139u && memcmp(got.asked[0] + 2, key, 32u) == 0,
	      "a picture in two parts did not read back");
	bon(&c, &lost);
	CHECK(fzn_rpc_picture_get(&c, key, back, sizeof(back), &len) != FZN_RPC_OK && len == 0u, "a picture without its end was given");
	memset(&lost, 0, sizeof(lost));
	(void)fzn_contacts_local_picture_part_build(m + 2, sizeof(m) - 2u, hash, 300u, 100u, bytes, 200u, &n);
	framed(&lost, 0, m, 2u + n);
	status_onto(&lost, 0, FZN_STATUS_OK, "");
	bon(&c, &lost);
	CHECK(fzn_rpc_picture_get(&c, key, back, sizeof(back), &len) != FZN_RPC_OK, "a picture without its beginning was given");
	memset(&lost, 0, sizeof(lost));
	(void)fzn_contacts_local_picture_part_build(m + 2, sizeof(m) - 2u, hash, 300u, 0u, bytes, 200u, &n);
	framed(&lost, 0, m, 2u + n);
	status_onto(&lost, 0, FZN_STATUS_OK, "");
	bon(&c, &lost);
	CHECK(fzn_rpc_picture_get(&c, key, back, 250u, &len) != FZN_RPC_OK, "a picture larger than the room for it was written");
	status_onto(&none, 0, FZN_STATUS_OK, "none");
	bon(&c, &none);
	len = 7u;
	CHECK(fzn_rpc_picture_get(&c, key, back, sizeof(back), &len) == FZN_RPC_OK && len == 0u, "none read as a picture");

	m[1] = 138u;
	(void)fzn_contacts_local_picture_row_build(m + 2, sizeof(m) - 2u, own, 5u, hash, 300u, &n);
	framed(&list, 0, m, 2u + n);
	(void)fzn_contacts_local_picture_row_build(m + 2, sizeof(m) - 2u, key, 6u, own, 0u, &n);
	framed(&list, 0, m, 2u + n);
	framed(&list, 0, m, 2u + n);
	status_onto(&list, 0, FZN_STATUS_OK, "");
	bon(&c, &list);
	CHECK(fzn_rpc_picture_list(&c, rows, 2u, &count) == FZN_RPC_OK && count == 3u && memcmp(rows[0].key, own, 32u) == 0
	              && rows[0].len == 300u && memcmp(rows[0].hash, hash, 32u) == 0 && memcmp(rows[1].key, key, 32u) == 0 && rows[1].len == 0u,
	      "whose pictures are held did not read back");
	/* A NODE FROM BEFORE is said to be one, and no verb is made up for it. */
	status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a contacts request");
	status_onto(&old, 1, FZN_STATUS_MALFORMED, "not a contacts request");
	bon(&c, &old);
	CHECK(fzn_rpc_picture_list(&c, rows, 2u, &count) == FZN_RPC_ERR_UNKNOWN_MSG_TYPE && fzn_rpc_picture_clear(&c) == FZN_RPC_ERR_UNKNOWN_MSG_TYPE,
	      "a node without pictures was not said to be one");
}

static void test_moved_verbs_in_binary(void)
{
	static struct bscript ack, counts, ring, typing, people, water, old;
	static fzn_rpc_person_row_t rows[4];
	static fzn_rpc_group_member_entry_t members[2];
	static fzn_rpc_group_show_resp_t show;
	uint8_t id16[16], id32[32], key24[32], other[32], row[300], m[340];
	uint32_t row_len = 0, n = 0;
	char call[FZN_RPC_ID_HEX + 1];
	size_t count = 0, total = 0;
	int more = 0, changed = 1, sent = 1;

	memset(id16, 0x0c, sizeof(id16));
	memset(id32, 0xab, sizeof(id32));
	memset(key24, 0x24, sizeof(key24));
	memset(other, 0xcd, sizeof(other));
	/* A LINE TAKEN BACK, A MAIL MARKED, A MUTE, A MERGE: a STATUS each. */
	status_onto(&ack, 0, FZN_STATUS_OK, NULL);
	status_onto(&ack, 1, FZN_STATUS_OK, "unchanged");
	status_onto(&ack, 2, FZN_STATUS_OK, NULL);
	status_onto(&ack, 3, FZN_STATUS_OK, NULL);
	bon(&c, &ack);
	CHECK(fzn_rpc_message_unsend(&c, "alice", 5, id16) == FZN_RPC_OK && ack.asked_len[0] == 2u + 1u + 5u + 16u
	              && ack.asked[0][0] == 0x0a && ack.asked[0][1] == 0x88 && ack.asked[0][2] == 5u
	              && memcmp(ack.asked[0] + 3, "alice", 5) == 0 && ack.asked[0][8] == 0x0c,
	      "a line taken back was not asked in the schema's bytes");
	/* A LINE LET GO AND A CONVERSATION CLEARED, secs 2158 and 2159. */
	{
		static struct bscript gone;

		status_onto(&gone, 0, FZN_STATUS_OK, NULL);
		status_onto(&gone, 1, FZN_STATUS_OK, NULL);
		bon(&c, &gone);
		CHECK(fzn_rpc_message_let_go(&c, "alice", 5, 0, id16) == FZN_RPC_OK && gone.asked_len[0] == 2u + 1u + 5u + 1u + 16u
		              && gone.asked[0][1] == 0xb4 && gone.asked[0][8] == 2u && gone.asked[0][9] == 0x0c
		              && fzn_rpc_conversation_clear(&c, "@team", 5) == FZN_RPC_OK && gone.asked_len[1] == 8u
		              && gone.asked[1][1] == 0xb5 && gone.asked[1][3] == '@',
		      "a line let go or a conversation cleared was not asked in the schema's bytes");
	}
	/* HOW LONG LINES STAY, sec 2160. */
	{
		static const uint8_t DAY[18] = { FZN_CMD_MESSAGES, 0xb7, 0, 1, 0x51, 0x80, 0, 0, 0x0e, 0x10, 0, 0, 0, 0, 0, 0, 0, 5 };
		static struct bscript stay;
		uint32_t mine = 0, theirs = 0;
		uint64_t at = 0;

		memset(&stay, 0, sizeof stay);
		framed(&stay, 0, DAY, sizeof DAY);
		status_onto(&stay, 0, FZN_STATUS_OK, NULL);
		status_onto(&stay, 1, FZN_STATUS_OK, NULL);
		bon(&c, &stay);
		CHECK(fzn_rpc_fade_get(&c, "alice", 5, &mine, &theirs, &at) == FZN_RPC_OK && mine == 86400u && theirs == 3600u
		              && at == 5u && stay.asked[0][1] == 0xb6
		              && fzn_rpc_fade_set(&c, "alice", 5, 3600u) == FZN_RPC_OK && stay.asked_len[1] == 12u
		              && stay.asked[1][1] == 0xb8 && stay.asked[1][10] == 0x0e && stay.asked[1][11] == 0x10,
		      "how long lines stay was not asked, read or said in the schema's bytes");
		bon(&c, &ack);
	}
	CHECK(fzn_rpc_mail_read_set(&c, id32, 1, &changed) == FZN_RPC_OK && !changed && ack.asked[1][1] == 0x8b
	              && ack.asked[1][2] == 0xab && ack.asked[1][34] == 1u,
	      "a mail marked read at its mark was not read as unchanged");
	CHECK(fzn_rpc_mute(&c, key24, 1) == FZN_RPC_OK && ack.asked[2][1] == 0x90 && ack.asked[2][2] == 0x24
	              && ack.asked[2][26] == 1u,
	      "a mute was not asked in the schema's bytes");
	CHECK(fzn_rpc_person_merge(&c, id32, other) == FZN_RPC_OK && ack.asked[3][0] == 0x0b && ack.asked[3][1] == 0x99
	              && ack.asked[3][2] == 0xab && ack.asked[3][34] == 0xcd,
	      "a merge was not asked in the schema's bytes");
	/* A CONVERSATION'S COUNT AND THE MAILS': a count row, then ok. */
	if (fzn_messages_local_count_row_build(row, sizeof(row), 3u, 1u, &row_len) == SITU_OK
	    && fzn_messages_local_message_build_count_row(m, sizeof(m), (uint8_t)FZN_CMD_MESSAGES, row, row_len, &n)
	               == SITU_OK)
		framed(&counts, 0, m, n);
	status_onto(&counts, 0, FZN_STATUS_OK, NULL);
	if (fzn_messages_local_count_row_build(row, sizeof(row), 7u, 0u, &row_len) == SITU_OK
	    && fzn_messages_local_message_build_count_row(m, sizeof(m), (uint8_t)FZN_CMD_MESSAGES, row, row_len, &n)
	               == SITU_OK)
		framed(&counts, 1, m, n);
	status_onto(&counts, 1, FZN_STATUS_OK, NULL);
	bon(&c, &counts);
	CHECK(fzn_rpc_message_unread(&c, "@team", 5, &count, &more) == FZN_RPC_OK && count == 3u && more
	              && counts.asked[0][1] == 0x89 && counts.asked[0][3] == '@',
	      "a conversation's count was not read in binary");
	CHECK(fzn_rpc_mail_unread(&c, &count) == FZN_RPC_OK && count == 7u && counts.asked_len[1] == 2u
	              && counts.asked[1][1] == 0x8c,
	      "the mails' count was not read in binary");
	/* A CALL RUNG: its id from the row. */
	memset(row, 0xcd, 8);
	if (fzn_messages_local_ring_row_build(m + 100, 64, row, &row_len) == SITU_OK
	    && fzn_messages_local_message_build_ring_row(m, 100, (uint8_t)FZN_CMD_MESSAGES, m + 100, row_len, &n)
	               == SITU_OK)
		framed(&ring, 0, m, n);
	status_onto(&ring, 0, FZN_STATUS_OK, NULL);
	status_onto(&ring, 1, FZN_STATUS_DENIED, "calls are this user's");
	bon(&c, &ring);
	CHECK(fzn_rpc_ring(&c, "alice,bob", 9, FZN_RPC_AUDIO | FZN_RPC_VIDEO, call) == FZN_RPC_OK
	              && strcmp(call, "cdcdcdcdcdcdcdcd") == 0 && ring.asked[0][1] == 0x8d && ring.asked[0][3] == 9u
	              && ring.asked[0][13] == 3u,
	      "a call rung was not read in binary, its id whole");
	CHECK(fzn_rpc_ring(&c, "alice", 5, FZN_RPC_AUDIO, call) == FZN_RPC_ERR_NOT_AUTHORIZED
	              && strcmp(c.error, "calls are this user's") == 0,
	      "a ring refused in binary was not mapped, or its words were lost");
	/* A NAME WITH A SPACE BESIDE ANOTHER, to a node of before: each made
	 * one word, joined by the comma the verb splits on (sec 2017). */
	{
		struct script s = { { "ok cdcdcdcdcdcdcdcd" }, 0, 1, 0, { { 0 } } };
		static struct bscript before;

		memset(&before, 0, sizeof(before));
		status_onto(&before, 0, FZN_STATUS_MALFORMED, "not a messages request");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &before;
		CHECK(fzn_rpc_ring(&c, "Our family,bob", 14, FZN_RPC_AUDIO, call) == FZN_RPC_OK
		              && !strcmp(s.asked[0], "add call Our%20family,bob audio"),
		      "a ring to a name with a space and another was not asked in text, each a word");
	}
	/* TYPING: whether it was told, from the STATUS's words. */
	status_onto(&typing, 0, FZN_STATUS_OK, "off");
	status_onto(&typing, 1, FZN_STATUS_OK, "said 2");
	bon(&c, &typing);
	CHECK(fzn_rpc_typing(&c, id32, 1, &sent) == FZN_RPC_OK && !sent && typing.asked[0][1] == 0x8f
	              && typing.asked[0][2] == 0u && typing.asked[0][35] == 1u,
	      "typing with the setting off was read as told");
	CHECK(fzn_rpc_typing_group(&c, other, 0, &sent) == FZN_RPC_OK && sent && typing.asked[1][2] == 1u
	              && typing.asked[1][3] == 0xcd && typing.asked[1][35] == 0u,
	      "a group's typing said was not read as told");
	/* THE ADDRESS BOOK: a page row, an entry a row -- of a node before the
	 * book whole (sec 2007), which calls that request malformed. */
	status_onto(&people, 0, FZN_STATUS_MALFORMED, "no such notes request");
	if (fzn_contacts_local_people_page_build(row, sizeof(row), 2u, 0u, &row_len) == SITU_OK
	    && fzn_contacts_local_message_build_people_page(m, sizeof(m), (uint8_t)FZN_CMD_CONTACTS, row, row_len, &n)
	               == SITU_OK)
		framed(&people, 1, m, n);
	if (fzn_contacts_local_person_row_build(row, sizeof(row), id32, (const uint8_t *)"Ann", 3u,
	                                        (const uint8_t *)"a@b.org", 7u, NULL, 0u, &row_len)
	            == SITU_OK
	    && fzn_contacts_local_message_build_person_row(m, sizeof(m), (uint8_t)FZN_CMD_CONTACTS, row, row_len, &n)
	               == SITU_OK)
		framed(&people, 1, m, n);
	if (fzn_contacts_local_person_row_build(row, sizeof(row), other, (const uint8_t *)"Bob, Jr", 7u, NULL, 0u,
	                                        (const uint8_t *)"+46 1", 5u, &row_len)
	            == SITU_OK
	    && fzn_contacts_local_message_build_person_row(m, sizeof(m), (uint8_t)FZN_CMD_CONTACTS, row, row_len, &n)
	               == SITU_OK)
		framed(&people, 1, m, n);
	status_onto(&people, 1, FZN_STATUS_OK, NULL);
	bon(&c, &people);
	CHECK(fzn_rpc_people(&c, rows, 4, &count, &total) == FZN_RPC_OK && count == 2u && total == 2u
	              && !strcmp(rows[0].name, "Ann") && !strcmp(rows[0].email, "a@b.org") && !rows[0].phone_len
	              && !strcmp(rows[1].name, "Bob, Jr") && !strcmp(rows[1].phone, "+46 1") && rows[1].id[0] == 0xcd
	              && people.asked[0][0] == 0x08 && people.asked[0][1] == 0xb1
	              && people.asked[1][0] == 0x0b && people.asked[1][1] == 0x96,
	      "the address book was not read in binary, a comma in a name whole");
	/* A GROUP'S WATER: the member a host names credited. */
	memset(members, 0, sizeof(members));
	memcpy(members[0].name, "alice", 5);
	members[0].name_len = 5;
	memset(members[0].root_pubkey, 0x11, 32);
	memcpy(members[1].name, "bob", 3);
	members[1].name_len = 3;
	memset(members[1].root_pubkey, 0x22, 32);
	memset(&show, 0, sizeof(show));
	show.members = members;
	show.member_count = 2;
	if (fzn_groups_local_water_page_build(row, sizeof(row), 2u, 0u, 9u, &row_len) == SITU_OK
	    && fzn_groups_local_message_build_water_page(m, sizeof(m), (uint8_t)FZN_CMD_GROUPS, row, row_len, &n)
	               == SITU_OK)
		framed(&water, 0, m, n);
	if (fzn_groups_local_water_row_build(row, sizeof(row), (const uint8_t *)"alice", 5u, other, 1u, 5u,
	                                     1700000000ull, &row_len)
	            == SITU_OK
	    && fzn_groups_local_message_build_water_row(m, sizeof(m), (uint8_t)FZN_CMD_GROUPS, row, row_len, &n)
	               == SITU_OK)
		framed(&water, 0, m, n);
	if (fzn_groups_local_water_row_build(row, sizeof(row), (const uint8_t *)"bob", 3u, id32, 0u, 0u, 0u,
	                                     &row_len)
	            == SITU_OK
	    && fzn_groups_local_message_build_water_row(m, sizeof(m), (uint8_t)FZN_CMD_GROUPS, row, row_len, &n)
	               == SITU_OK)
		framed(&water, 0, m, n);
	status_onto(&water, 0, FZN_STATUS_OK, NULL);
	bon(&c, &water);
	CHECK(fzn_rpc_group_water(&c, "team", 4, &show) == FZN_RPC_OK && show.own_high_seq == 9u && members[0].heard
	              && members[0].acked_seq == 5u && !members[1].heard && water.asked[0][0] == 0x0d
	              && water.asked[0][1] == 0x89 && water.asked[0][2] == 4u,
	      "a group's water was not read in binary, a host that said nothing left unheard");
	/* A NODE OF BEFORE, OR A NAME IT CALLS MALFORMED: asked by the verb. */
	{
		static struct bscript old_book;
		struct script s = { { "ok", "ok 4 0", "ok 1 0 " ID_A ",,,Cy", "ok 0" }, 0, 4, 0, { { 0 } } };

		status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a messages request");
		status_onto(&old, 1, FZN_STATUS_MALFORMED, "not a messages request");
		status_onto(&old, 2, FZN_STATUS_MALFORMED, "not a messages request");
		status_onto(&old_book, 0, FZN_STATUS_MALFORMED, "no such notes request");
		status_onto(&old_book, 1, FZN_STATUS_MALFORMED, "not a contacts request");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &old;
		CHECK(fzn_rpc_message_unsend(&c, "alice", 5, id16) == FZN_RPC_OK
		              && strcmp(s.asked[0], "remove message alice 0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c") == 0,
		      "a line taken back of a node reading no binary was not asked by the verb");
		CHECK(fzn_rpc_message_unread(&c, "alice", 5, &count, &more) == FZN_RPC_OK && count == 4u && !more
		              && strcmp(s.asked[1], "get message alice unread") == 0,
		      "a count of a node reading no binary was not asked by the verb");
		c.binary_ctx = &old_book;
		CHECK(fzn_rpc_people(&c, rows, 4, &count, &total) == FZN_RPC_OK && count == 1u
		              && !strcmp(rows[0].name, "Cy") && strcmp(s.asked[2], "list people 0") == 0,
		      "the address book of a node reading no binary was not asked by the verb");
		c.binary_ctx = &old;
		CHECK(fzn_rpc_typing(&c, id32, 1, &sent) == FZN_RPC_OK && sent
		              && strncmp(s.asked[3], "add typing abab", 15) == 0,
		      "typing to a node reading no binary was not asked by the verb");
	}
}

/* A NODE FROM BEFORE THE CATEGORY answers any binary request but a channel's
 * with a STATUS malformed: the call is asked again in text. */
static void test_a_node_that_reads_no_binary_is_asked_in_text(void)
{
	static struct bscript old;
	struct script s = { { "ok on 1700000000000 " ID_A " on|off" }, 0, 1, 0, { { 0 } } };
	fzn_rpc_object_t o;
	int found = 0;

	status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a channel's asking");
	on(&c, &s);
	c.binary_answer = bscripted;
	c.binary_ctx = &old;
	CHECK(fzn_rpc_object_get(&c, "lamp", &o, &found) == FZN_RPC_OK && found && strcmp(o.value, "on") == 0
	              && strcmp(s.asked[0], "get object lamp") == 0,
	      "a node reading no binary was not asked in text");
}

/* AN EMPTY LIBRARY LISTED, a node just made (snurra's inbox 20261114T0146Z):
 * no row, and no NULL array handed to qsort or bsearch, which a sanitized
 * build of this test (`make sancheck`) reports. */
static void test_an_empty_library_lists_nothing(void)
{
	struct script s = { { "ok 0 0", "ok " ID_A " " ID_B, "ok 0 0", "ok 0 0" }, 0, 4, 0, { { 0 } } };
	static fzn_rpc_library_list_all_t l;

	on(&c, &s);
	CHECK(fzn_rpc_library_list(&c, &l) == FZN_RPC_OK && l.count == 0, "an empty library did not list as empty");
	fzn_rpc_library_list_release(&l);
}

/* A FILE NONE OF WHICH IS HERE, read to play (sec 1153): its own code and
 * words saying to fetch it, where "not in the library" was said of a file
 * the library lists. */
static void test_a_file_not_fetched_says_so(void)
{
	static const char listed[] = "ok 1 0 5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
	                             ",name,song,aa00000000000000";
	struct script s = { { "error not all here", listed, "ok " ID_A " " ID_B, "ok 1 aa00000000000000", "error not all here" },
	                    0, 5, 0, { { 0 } } };
	struct script nobody = { { "error not all here", "ok 0 0" }, 0, 2, 0, { { 0 } } };
	static fzn_rpc_library_play_resp_t out;
	uint8_t root[32];

	memset(root, 0x5a, sizeof(root));
	on(&c, &s);
	CHECK(fzn_rpc_library_play(&c, root, 0, 1, &out) == FZN_RPC_ERR_NOT_FETCHED && c.answered
	              && strstr(c.error, "fetch it") != NULL,
	      "a file the library lists, none of which is here, was not told apart, with what to do");
	/* A ROOT NOBODY CATALOGUED, sec 1195: not in the library, not to fetch. */
	on(&c, &nobody);
	CHECK(fzn_rpc_library_play(&c, root, 0, 1, &out) == FZN_RPC_ERR_STORAGE_IO
	              && strcmp(c.error, "not in the library") == 0 && strncmp(nobody.asked[1], "list catalog", 12) == 0,
	      "a root no library lists was told to be fetched");
}

/* A CONVERSATION'S NEWEST ROW framed onto answer `i`, sec 1155. */
static void newest_onto(struct bscript *s, size_t i, uint8_t first, uint8_t kind, const char *sender,
                        const char *text)
{
	uint8_t key[32], row[300], m[320];
	uint32_t row_len = 0, n = 0;

	memset(key, first, sizeof(key));
	if (fzn_messages_local_newest_row_build(row, sizeof(row), key, 1700000000000ull, 0u,
	                                        (fzn_messages_local_kind_t)kind, (const uint8_t *)sender,
	                                        (uint32_t)strlen(sender), (const uint8_t *)text,
	                                        (uint32_t)strlen(text), kind == 5u ? 1u : 0u, kind == 5u ? 2u : 0u,
	                                        kind == 5u ? 42u : 0u, &row_len) != SITU_OK
	    || fzn_messages_local_message_build_newest_row(m, sizeof(m), (uint8_t)FZN_CMD_MESSAGES, row, row_len, &n)
	               != SITU_OK)
		return;
	framed(s, i, m, n);
}

static void unread_onto(struct bscript *s, size_t i, uint8_t first, uint32_t count)
{
	uint8_t key[32], row[64], m[80];
	uint32_t row_len = 0, n = 0;

	memset(key, first, sizeof(key));
	if (fzn_messages_local_unread_row_build(row, sizeof(row), key, count, 0u, &row_len) != SITU_OK
	    || fzn_messages_local_message_build_unread_row(m, sizeof(m), (uint8_t)FZN_CMD_MESSAGES, row, row_len, &n)
	               != SITU_OK)
		return;
	framed(s, i, m, n);
}

/* EVERY CONVERSATION'S NEWEST LINE AND COUNT IN BINARY, sec 1155: asked as
 * FZN_CMD_MESSAGES newest or unread, a row each read in, the cap honoured
 * while the total counts every row, a listing cut before its STATUS
 * refused, and a denial's words kept. */
static void test_conversations_in_binary(void)
{
	static struct bscript newest, unread, cut, denied;
	static const uint8_t ask_newest[] = { 0x0a, 0x80 }, ask_unread[] = { 0x0a, 0x81 };
	static fzn_rpc_newest_entry_t n[2];
	static fzn_rpc_unread_entry_t u[4];
	size_t count = 0, total = 0;

	newest_onto(&newest, 0, 0xaa, 1, "carol", "see you at 8");
	newest_onto(&newest, 0, 0xbb, 2, "", "photo.jpg");
	newest_onto(&newest, 0, 0xcc, 0, "", "");
	status_onto(&newest, 0, FZN_STATUS_OK, NULL);
	bon(&c, &newest);
	/* AN ANSWERED VIDEO CALL OF 42 SECONDS, sec 1270, read with its words. */
	{
		static struct bscript called;
		static fzn_rpc_newest_entry_t one[1];

		newest_onto(&called, 0, 0xdd, 5, "", "");
		status_onto(&called, 0, FZN_STATUS_OK, NULL);
		bon(&c, &called);
		CHECK(fzn_rpc_newest_all(&c, one, 1, &count, &total) == FZN_RPC_OK && count == 1
		              && one[0].kind == FZN_RPC_NEWEST_CALL && one[0].call_outcome == FZN_RPC_CALL_ANSWERED
		              && one[0].call_kinds == 2 && one[0].call_seconds == 42,
		      "a call as the newest row was not read in binary with its outcome, kinds and seconds");
		bon(&c, &newest);
	}
	CHECK(fzn_rpc_newest_all(&c, n, 2, &count, &total) == FZN_RPC_OK && count == 2 && total == 3
	              && n[0].key[0] == 0xaa && n[0].kind == FZN_RPC_NEWEST_TEXT && n[0].stime_ms == 1700000000000ull
	              && strcmp(n[0].sender, "carol") == 0 && strcmp(n[0].text, "see you at 8") == 0
	              && n[1].kind == FZN_RPC_NEWEST_FILE && strcmp(n[1].text, "photo.jpg") == 0,
	      "the newest lines were not read in binary, or the cap not honoured with every row counted");
	CHECK(newest.asked_len[0] == 2 && memcmp(newest.asked[0], ask_newest, 2) == 0,
	      "the newest lines were not asked in the schema's bytes");

	unread_onto(&unread, 0, 0xaa, 2);
	unread_onto(&unread, 0, 0xbb, 0);
	status_onto(&unread, 0, FZN_STATUS_OK, NULL);
	bon(&c, &unread);
	CHECK(fzn_rpc_unread_all(&c, u, 4, &count, &total) == FZN_RPC_OK && count == 2 && total == 2
	              && u[0].key[0] == 0xaa && u[0].count == 2 && u[1].count == 0
	              && memcmp(unread.asked[0], ask_unread, 2) == 0,
	      "the unread counts were not read in binary");

	/* NO ROOM, THE TOTAL STILL (fuzzypickles, inbox 20261117T0037Z): room 0
	 * asked first, then room for the total, as over the verb. */
	unread.at = 0;
	bon(&c, &unread);
	CHECK(fzn_rpc_unread_all(&c, NULL, 0, &count, &total) == FZN_RPC_OK && count == 0 && total == 2,
	      "the unread counts asked with no room were not the total");
	newest.at = 0;
	bon(&c, &newest);
	CHECK(fzn_rpc_newest_all(&c, NULL, 0, &count, &total) == FZN_RPC_OK && count == 0 && total == 3,
	      "the newest lines asked with no room were not the total");
	unread.at = 0;
	bon(&c, &unread);
	CHECK(fzn_rpc_newest_all(&c, NULL, 0, &count, &total) != FZN_RPC_OK,
	      "an unread row answering the newest lines, with no room, was taken");

	unread_onto(&cut, 0, 0xaa, 2);
	bon(&c, &cut);
	CHECK(fzn_rpc_unread_all(&c, u, 4, &count, &total) != FZN_RPC_OK, "a listing cut before its STATUS was read as whole");

	status_onto(&denied, 0, FZN_STATUS_DENIED, "conversations need this node's own user");
	bon(&c, &denied);
	CHECK(fzn_rpc_newest_all(&c, n, 2, &count, &total) == FZN_RPC_ERR_NOT_AUTHORIZED
	              && strcmp(c.error, "conversations need this node's own user") == 0,
	      "a binary denial of the listing was not mapped, or its words were lost");
}

/* ONE LINE ROW framed onto answer `i`, sec 1159. */
static void line_onto(struct bscript *s, size_t i, uint8_t first, uint8_t group, uint8_t outgoing, uint8_t state,
                      const char *name, const char *sender, const char *text)
{
	uint8_t key[32], id[16], row[700], m[720];
	uint32_t row_len = 0, n = 0;

	memset(key, first, sizeof(key));
	memset(id, first ^ 0xff, sizeof(id));
	if (fzn_messages_local_line_row_build(row, sizeof(row), key, id, group, outgoing, state, 1u, 1700000000000ull,
	                                      1700000005000ull, (const uint8_t *)name, (uint32_t)strlen(name),
	                                      (const uint8_t *)sender, (uint32_t)strlen(sender), (const uint8_t *)text,
	                                      (uint32_t)strlen(text), (uint16_t)(group && outgoing && state == 5u ? 3u : 0u),
	                                      &row_len) != SITU_OK
	    || fzn_messages_local_message_build_line_row(m, sizeof(m), (uint8_t)FZN_CMD_MESSAGES, row, row_len, &n)
	               != SITU_OK)
		return;
	framed(s, i, m, n);
}

/* WHERE A PAGE ENDED framed onto answer `i`, sec 2006. */
static void place_onto(struct bscript *s, size_t i, uint8_t begun, uint64_t at, uint8_t device, uint64_t seq,
                       uint8_t more)
{
	uint8_t dev[32], pb[64], row[64], m[80];
	uint32_t pb_len = 0, row_len = 0, n = 0;

	memset(dev, device, sizeof(dev));
	if (fzn_messages_local_place_build(pb, sizeof(pb), begun, at, dev, seq, &pb_len) != SITU_OK
	    || fzn_messages_local_place_row_build(row, sizeof(row), pb, pb_len, more, &row_len) != SITU_OK
	    || fzn_messages_local_message_build_place_row(m, sizeof(m), (uint8_t)FZN_CMD_MESSAGES, row, row_len, &n)
	               != SITU_OK)
		return;
	framed(s, i, m, n);
}

/* WHAT A DEVICE TAKEN OUT SAID OF A POLL OR A LINE, sec 2295, is not its person's word: this
 * user's stolen phone votes and carol's, disowned, ends the poll; dave's own vote counts, and
 * of the reactions dave's alone. */
static void test_a_device_taken_out_answers_no_poll(void)
{
#define THE_POLL "54545454545454545454545454545454"
	static struct bscript votes, marks;
	fzn_rpc_line_people_t people;
	fzn_rpc_poll_t poll;
	const uint8_t id[16] = { 0x54, 0x54, 0x54, 0x54, 0x54, 0x54, 0x54, 0x54, 0x54, 0x54, 0x54, 0x54, 0x54, 0x54, 0x54, 0x54 };

	line_onto(&votes, 0, 0x01, 1, 1, FZN_RPC_LINE_TAKEN_OUT, "team", "", "fzn:vote/" THE_POLL " 1");
	line_onto(&votes, 0, 0x02, 1, 0, FZN_RPC_LINE_DISOWNED, "team", "carol", "fzn:poll-end/" THE_POLL);
	line_onto(&votes, 0, 0x03, 1, 0, 0, "team", "dave", "fzn:vote/" THE_POLL " 2");
	line_onto(&votes, 0, 0xab, 1, 0, 0, "team", "carol", "fzn:poll/one Lunch?\nPizza\nSushi");
	place_onto(&votes, 0, 2, 0, 0, 0, 0);
	status_onto(&votes, 0, FZN_STATUS_OK, NULL);
	bon(&c, &votes);
	CHECK(fzn_rpc_poll(&c, "@team", 5, id, &poll) == FZN_RPC_OK && !poll.ended && poll.votes[0] == 0 && poll.votes[1] == 1
	              && poll.voter_count == 1 && strcmp(poll.voters[0].name, "dave") == 0,
	      "a device taken out voted in a poll, or ended it");
	fzn_rpc_poll_release(&poll);
	line_onto(&marks, 0, 0x01, 1, 1, FZN_RPC_LINE_TAKEN_OUT, "team", "", "fzn:react/" THE_POLL " no");
	line_onto(&marks, 0, 0x03, 1, 0, 0, "team", "dave", "fzn:react/" THE_POLL " yes");
	line_onto(&marks, 0, 0xab, 1, 0, 0, "team", "carol", "lunch at one");
	place_onto(&marks, 0, 2, 0, 0, 0, 0);
	status_onto(&marks, 0, FZN_STATUS_OK, NULL);
	bon(&c, &marks);
	CHECK(fzn_rpc_line_people(&c, "@team", 5, id, &people) == FZN_RPC_OK && people.reaction_count == 1
	              && strcmp(people.reactions[0].name, "dave") == 0,
	      "a device taken out reacted to a line");
	fzn_rpc_line_people_release(&people);
#undef THE_POLL
}

/* A CONVERSATION'S LINES IN BINARY, sec 1159: asked by key as
 * FZN_CMD_MESSAGES lines, a row each read into an inbox entry with its
 * name, id, mark and times in seconds; a group's line left out as the text
 * listing leaves it; a contact asked for by NAME asked by the verb, which
 * names it, since the request carries a key. */
static void test_lines_in_binary(void)
{
	static struct bscript lines;
	static fzn_rpc_inbox_entry_t out[4];
	static const char key_hex[] = "abababababababababababababababababababababababababababababababab";
	size_t count = 0;

	line_onto(&lines, 0, 0xab, 0, 1, 2, "alice", "", "see you at 8");
	line_onto(&lines, 0, 0xcd, 1, 0, 0, "team", "carol", "in the group");
	line_onto(&lines, 0, 0xab, 0, 0, 0, "alice", "", "on my way");
	status_onto(&lines, 0, FZN_STATUS_OK, NULL);
	bon(&c, &lines);
	CHECK(fzn_rpc_inbox_lines(&c, key_hex, 64, out, 4, &count) == FZN_RPC_OK && count == 2
	              && out[0].sender_host_pubkey[0] == 0xab && out[0].commitment[0] == 0x54 && out[0].outgoing
	              && out[0].state == FZN_RPC_LINE_SETTLED && out[0].stime == 1700000000u
	              && out[0].rtime == 1700000005u && strcmp(out[0].sender_name, "alice") == 0
	              && strcmp(out[0].text, "see you at 8") == 0 && !out[1].outgoing
	              && strcmp(out[1].text, "on my way") == 0,
	      "a conversation's lines were not read in binary, or a group's line was taken for one");
	CHECK(lines.asked_len[0] == 41 && lines.asked[0][0] == 0x0a && lines.asked[0][1] == 0x84
	              && lines.asked[0][2] == 1 && lines.asked[0][3] == 0xab && lines.asked[0][39] == 0
	              && lines.asked[0][40] == 5,
	      "the lines were not asked in the schema's bytes, by key, one past the cap");

	{
		struct script s = { { "ok 0 0 0" }, 0, 1, 0, { { 0 } } };

		on(&c, &s);
		CHECK(fzn_rpc_inbox_lines(&c, "alice", 5, out, 4, &count) == FZN_RPC_OK && count == 0
		              && strcmp(s.asked[0], "list message alice 0") == 0,
		      "a conversation named by a contact's name of a node reading no binary was not asked by the verb");
	}
	/* BY NAME IN BINARY, sec 2007: the name in the request, a page from
	 * FROM, one more asked than kept to say there are older; a name the
	 * node calls malformed asked by the verb, whose refusal says why. */
	{
		static struct bscript named;
		static struct script s = { { "ok 7 0 0" }, 0, 1, 0, { { 0 } } };
		int more = 0;

		line_onto(&named, 0, 0xab, 0, 1, 2, "alice", "", "one");
		line_onto(&named, 0, 0xab, 0, 0, 0, "alice", "", "two");
		line_onto(&named, 0, 0xab, 0, 0, 0, "alice", "", "three");
		status_onto(&named, 0, FZN_STATUS_OK, NULL);
		line_onto(&named, 1, 0xab, 0, 0, 0, "alice", "", "last");
		status_onto(&named, 1, FZN_STATUS_OK, NULL);
		status_onto(&named, 2, FZN_STATUS_MALFORMED, "no contact or group by that name");
		bon(&c, &named);
		CHECK(fzn_rpc_inbox_page(&c, "alice", 5, 7, out, 2, &count, &more) == FZN_RPC_OK && count == 2 && more
		              && !strcmp(out[1].text, "two") && named.asked_len[0] == 2 + 1 + 5 + 4 + 2
		              && named.asked[0][0] == 0x0a && named.asked[0][1] == 0x99 && named.asked[0][2] == 5
		              && !memcmp(named.asked[0] + 3, "alice", 5) && named.asked[0][11] == 7
		              && named.asked[0][13] == 3,
		      "a conversation by name was not asked in binary from FROM, one past the page, older said");
		CHECK(fzn_rpc_inbox_page(&c, "alice", 5, 9, out, 2, &count, &more) == FZN_RPC_OK && count == 1 && !more,
		      "the last page said there were older");
		c.answer = scripted;
		c.answer_ctx = &s;
		CHECK(fzn_rpc_inbox_page(&c, "nobody", 6, 7, out, 2, &count, &more) == FZN_RPC_OK
		              && !strcmp(s.asked[0], "list message nobody 7"),
		      "a name the node calls malformed was not asked by the verb, from FROM");
	}
}

/* A GROUP'S LINES IN BINARY, sec 1175: asked by the group's id as the
 * lines request with ONE 1, each row a group line with the member who wrote
 * it as its sender and its time in ms kept as SEQ; a contact's line under a
 * group's key refuses the listing; a group by its name goes by the verb. */
static void test_group_lines_in_binary(void)
{
	static struct bscript lines, wrong;
	static fzn_rpc_group_line_t out[4];
	static const char id_hex[] = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
	size_t count = 0;
	int more = 0;

	line_onto(&lines, 0, 0xcd, 1, 0, 0, "team", "carol", "in the group");
	line_onto(&lines, 0, 0xcd, 1, 1, 1, "team", "", "mine");
	line_onto(&lines, 0, 0xcd, 1, 1, 5, "team", "", "read by three");
	status_onto(&lines, 0, FZN_STATUS_OK, NULL);
	bon(&c, &lines);
	CHECK(fzn_rpc_group_lines(&c, id_hex, 64, out, 4, &count) == FZN_RPC_OK && count == 3
	              && out[2].line.state == FZN_RPC_LINE_READ && out[2].read_by == 3u && out[1].read_by == 0u,
	      "a group line's readers were not read in binary (sec 1273)");
	CHECK(count == 3
	              && out[0].line.sender_host_pubkey[0] == 0xcd && strcmp(out[0].line.sender_name, "carol") == 0
	              && !out[0].line.outgoing && strcmp(out[0].line.text, "in the group") == 0
	              && out[0].seq == 1700000000000ull && out[0].line.stime == 1700000000u
	              && out[1].line.outgoing && out[1].line.sender_name_len == 0
	              && out[1].line.state == FZN_RPC_LINE_DELIVERED,
	      "a group's lines were not read in binary, the member as sender and the time as seq");
	CHECK(lines.asked_len[0] == 41 && lines.asked[0][0] == 0x0a && lines.asked[0][1] == 0x84
	              && lines.asked[0][2] == 1 && lines.asked[0][3] == 0xcd && lines.asked[0][40] == 5,
	      "a group's lines were not asked by its id, one past the cap");
	line_onto(&wrong, 0, 0xab, 0, 1, 2, "alice", "", "not a group's");
	status_onto(&wrong, 0, FZN_STATUS_OK, NULL);
	bon(&c, &wrong);
	CHECK(fzn_rpc_group_lines(&c, id_hex, 64, out, 4, &count) != FZN_RPC_OK,
	      "a contact's line under a group's key was read as the group's");
	{
		struct script s = { { "ok 0 0 0" }, 0, 1, 0, { { 0 } } };

		on(&c, &s);
		CHECK(fzn_rpc_group_lines(&c, "team", 4, out, 4, &count) == FZN_RPC_OK && count == 0
		              && strcmp(s.asked[0], "list message @team 0") == 0,
		      "a group named by its name was not asked by the verb");
	}
	/* BY ITS ID AT A NODE OF BEFORE, sec 2073: the 64 hex, or `@` and them,
	 * asked by the verb as `@ID`, not refused as too long a name. */
	{
		struct script s = { { "ok 0 0 0", "ok 0 0 0", "ok 0 0 0" }, 0, 3, 0, { { 0 } } };
		char at_id[66], want[96];
		fzn_rpc_lines_place_t place;

		snprintf(at_id, sizeof at_id, "@%s", id_hex);
		snprintf(want, sizeof want, "list message @%s 0", id_hex);
		memset(&place, 0, sizeof place);
		on(&c, &s);
		CHECK(fzn_rpc_group_lines(&c, id_hex, 64, out, 4, &count) == FZN_RPC_OK && count == 0
		              && strcmp(s.asked[0], want) == 0,
		      "a group's id was not asked by the verb at a node that reads no binary");
		CHECK(fzn_rpc_group_lines(&c, at_id, 65, out, 4, &count) == FZN_RPC_OK && count == 0
		              && strcmp(s.asked[1], want) == 0,
		      "a group's @id was not asked by the verb at a node that reads no binary");
		CHECK(fzn_rpc_group_lines_after(&c, at_id, 65, &place, out, 4, &count, &more) == FZN_RPC_OK
		              && count == 0 && strcmp(s.asked[2], want) == 0,
		      "a group's @id was not asked after a place by the verb at a node that reads no binary");
	}
}

/* THE ADDRESS BOOK WHOLE IN BINARY, sec 2007: one request, every entry
 * read however many there are -- past the 48 a page of the verb's could
 * hold -- entries past the cap counted in the total and passed over. */
static void test_book_whole_in_binary(void)
{
	static struct bscript8 people;
	static fzn_rpc_person_row_t p_rows[4];
	uint8_t id[32], row[700], msg[720];
	uint32_t row_len = 0, n = 0;
	size_t count = 0, total = 0, i;

	memset(id, 0x5a, sizeof id);
	for (i = 0; i < 3; i++)
		if (fzn_notes_local_person_row_build(row, sizeof row, id, (const uint8_t *)"Bo", 2u, (const uint8_t *)"b@c",
		                                     3u, NULL, 0u, &row_len)
		            == SITU_OK
		    && fzn_notes_local_message_build_person_row(msg, sizeof msg, (uint8_t)FZN_CMD_NOTES, row, row_len, &n)
		               == SITU_OK)
			framed8(&people, 0, msg, n);
	status8(&people, 0, FZN_STATUS_OK, NULL);
	bon8(&c, &people);
	CHECK(fzn_rpc_people(&c, p_rows, 2, &count, &total) == FZN_RPC_OK && count == 2 && total == 3
	              && !strcmp(p_rows[1].name, "Bo") && !strcmp(p_rows[1].email, "b@c") && people.n == 1,
	      "the address book was not read whole, rows past the cap counted");
}

/* A FILE SENT IN REPLY, sec 1395: by the verb, ` reply LINE` after the
 * escaped name; and no line answered is refused before anything is asked. */
static void test_a_file_is_sent_in_reply(void)
{
	static const uint8_t root[32] = { 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab,
	                                  0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab,
	                                  0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab,
	                                  0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab };
	static const uint8_t answers[16] = { 0x0a, 0x0a, 0x0a, 0x0a, 0x0a, 0x0a, 0x0a, 0x0a,
	                                     0x0a, 0x0a, 0x0a, 0x0a, 0x0a, 0x0a, 0x0a, 0x0a };
	static const char tail[] = " attach abababababababababababababababababababababababababababababababab"
	                           " a%20b reply 0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a";
	struct script s = { { "ok" }, 0, 1, 0, { { 0 } } };
	size_t n;

	on(&c, &s);
	CHECK(fzn_rpc_message_attach_reply(&c, "alice", 5, 0, root, "a b", 3, answers) == FZN_RPC_OK
	              && strncmp(s.asked[0], "add message alice out ", 22) == 0
	              && (n = strlen(s.asked[0])) > sizeof(tail) - 1u
	              && strcmp(s.asked[0] + n - (sizeof(tail) - 1u), tail) == 0,
	      "a file sent in reply was not asked with the line it answers after its name");
	CHECK(fzn_rpc_message_attach_reply(&c, "alice", 5, 0, root, "a b", 3, NULL) != FZN_RPC_OK,
	      "a file sent in reply to no line was asked");
}

/* A FILE WITH WORDS, sec 2290: in binary the name, a newline and the words, where who is a
 * key; by the verb ` words WORDS` escaped, after the line answered, or ` words-file PATH`
 * where they do not fit so, the file gone once the node has answered; and words longer than
 * a file goes with refused before anything is asked. */
static void test_a_file_is_sent_with_words(void)
{
	static struct bscript8 b;
	static struct script s;
	uint8_t root[32], key[32], answers[16];
	char hex[65], words[FZN_ATTACHMENT_WORDS_MAX + 2u];
	const char *at;
	size_t i;

	memset(root, 0x77, sizeof(root));
	memset(key, 0x5b, sizeof(key));
	memset(answers, 0x0a, sizeof(answers));
	fzn_hex_encode(key, 32, hex);
	memset(&b, 0, sizeof(b));
	status8(&b, 0, FZN_STATUS_OK, NULL);
	bon8(&c, &b);
	CHECK(fzn_rpc_message_attach_words(&c, hex, 64u, 0, root, "a.txt", 5u, "us,\nhere", 8u, NULL) == FZN_RPC_OK && b.n == 1u
	              && b.asked_len[0] > 14u && !memcmp(b.asked[0] + b.asked_len[0] - 14u, "a.txt\nus,\nhere", 14u),
	      "a file's words were not sent after its name in the schema's bytes");

	memset(&s, 0, sizeof(s));
	s.replies[0] = s.replies[1] = s.replies[2] = "ok";
	s.n = 3;
	on(&c, &s);
	CHECK(fzn_rpc_message_attach_words(&c, "bob", 3u, 0, root, "a b", 3u, "us, here", 8u, NULL) == FZN_RPC_OK
	              && strstr(s.asked[0], " a%20b words us%2c%20here"),
	      "a file's words were not sent by the verb");
	CHECK(fzn_rpc_message_attach_words(&c, "bob", 3u, 0, root, "a", 1u, "us", 2u, answers) == FZN_RPC_OK
	              && strstr(s.asked[1], " a reply 0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a words us"),
	      "a file with words did not answer its line by the verb");
	memset(words, ' ', sizeof(words)); /* three bytes each, escaped */
	CHECK(fzn_rpc_message_attach_words(&c, "bob", 3u, 0, root, "a", 1u, words, FZN_ATTACHMENT_WORDS_MAX, NULL) == FZN_RPC_OK,
	      "the longest words a file goes with were refused");
	at = strstr(s.asked[2], " words-file ");
	CHECK(at || strstr(s.asked[2], " words %20"), "the longest words were sent neither escaped nor by a file");
	if (at)
		CHECK(access(at + 12, F_OK) != 0, "the file that held the words was left behind");
	i = s.at;
	CHECK(fzn_rpc_message_attach_words(&c, "bob", 3u, 0, root, "a", 1u, words, sizeof(words) - 1u, NULL) != FZN_RPC_OK && s.at == i,
	      "words longer than a file goes with were sent");
}

/* A LINE SENT IN BINARY, sec 1161: to a key, asked as FZN_CMD_MESSAGES
 * send with the key, a fresh id and the text whole; a key nobody holds is
 * no peer; a contact named by NAME sent by the verb. */
static void test_a_line_is_sent_in_binary(void)
{
	static struct bscript sent, nobody;
	static const char key_hex[] = "abababababababababababababababababababababababababababababababab";

	status_onto(&sent, 0, FZN_STATUS_OK, NULL);
	bon(&c, &sent);
	CHECK(fzn_rpc_message_send(&c, key_hex, 64, "hello", 5) == FZN_RPC_OK && sent.asked_len[0] == 2u + 32u + 16u + 1u + 32u + 2u + 5u
	              && sent.asked[0][0] == 0x0a && sent.asked[0][1] == 0x86 && sent.asked[0][2] == 0xab
	              && sent.asked[0][50] == 0 && sent.asked[0][84] == 5 && memcmp(sent.asked[0] + 85, "hello", 5) == 0,
	      "a line to a key was not sent in the schema's bytes");

	status_onto(&nobody, 0, FZN_STATUS_ERROR, "no contact or group by that key");
	bon(&c, &nobody);
	CHECK(fzn_rpc_message_send(&c, key_hex, 64, "hello", 5) == FZN_RPC_ERR_NO_PEER
	              && strcmp(c.error, "no contact or group by that key") == 0,
	      "a line to a key nobody holds was not said to have no peer");

	{
		struct script s = { { "ok" }, 0, 1, 0, { { 0 } } };

		on(&c, &s);
		CHECK(fzn_rpc_message_send(&c, "alice", 5, "hi", 2) == FZN_RPC_OK
		              && strncmp(s.asked[0], "add message alice out ", 22) == 0,
		      "a line to a contact named by NAME was not sent by the verb");
	}
}

/* ONE CONTACT ROW framed onto answer `i`, sec 1162. */
static void contact_onto(struct bscript *s, size_t i, uint8_t first, uint8_t standing, const char *name)
{
	uint8_t key[32], row[80], m[96];
	uint32_t row_len = 0, n = 0;

	memset(key, first, sizeof(key));
	if (fzn_contacts_local_row_build(row, sizeof(row), key, (fzn_contacts_local_standing_t)standing,
	                                 (const uint8_t *)name, (uint32_t)strlen(name), &row_len) != SITU_OK
	    || fzn_contacts_local_message_build_row(m, sizeof(m), (uint8_t)FZN_CMD_CONTACTS, row, row_len, &n) != SITU_OK)
		return;
	framed(s, i, m, n);
}

/* THIS USER'S CONTACTS IN BINARY, sec 1162: asked as FZN_CMD_CONTACTS list,
 * a row each into the list with its standing, ended by a STATUS; a listing
 * cut before it refused. */
static void test_contacts_in_binary(void)
{
	static struct bscript two, cut;
	static fzn_rpc_peer_list_resp_t out;

	contact_onto(&two, 0, 0xaa, 0, "alice");
	contact_onto(&two, 0, 0xbb, 2, "bob");
	status_onto(&two, 0, FZN_STATUS_OK, NULL);
	bon(&c, &two);
	CHECK(fzn_rpc_peer_list(&c, &out) == FZN_RPC_OK && out.count == 2 && out.entries[0].root_pubkey[0] == 0xaa
	              && strcmp(out.entries[0].name, "alice") == 0 && out.entries[0].state == FZN_RPC_CONTACT_ACTIVE
	              && strcmp(out.entries[1].name, "bob") == 0 && out.entries[1].state == FZN_RPC_CONTACT_RETIRED
	              && two.asked_len[0] == 2 && two.asked[0][0] == 0x0b && two.asked[0][1] == 0x80,
	      "the contacts were not read in binary, with their standings");
	contact_onto(&cut, 0, 0xaa, 0, "alice");
	bon(&c, &cut);
	CHECK(fzn_rpc_peer_list(&c, &out) != FZN_RPC_OK, "a contacts listing cut before its STATUS was read as whole");
	fzn_rpc_peer_list_release(&out);
}

/* A NAME AS A PERSON WRITES IT, sec 2017: "Our family" asked in binary as
 * its bytes, and of a node that reads no binary as one escaped word; what
 * would break a line refused before anything is asked. */
static void test_a_name_as_a_person_writes_it(void)
{
	static struct bscript renamed;
#define NAMED_HEX "abababababababababababababababababababababababababababababababab"
	char want[160];
	uint8_t key[32];

	memset(key, 0xab, sizeof(key));
	status_onto(&renamed, 0, FZN_STATUS_OK, NULL);
	bon(&c, &renamed);
	CHECK(fzn_rpc_peer_rename(&c, key, "Our family", 10) == FZN_RPC_OK && renamed.asked_len[0] == 2u + 32u + 1u + 10u
	              && renamed.asked[0][34] == 10 && memcmp(renamed.asked[0] + 35, "Our family", 10) == 0,
	      "a name with a space was not asked in binary as its bytes");
	CHECK(fzn_rpc_peer_rename(&c, key, "a\tb", 3) == FZN_RPC_ERR_INVALID_PEER_NAME
	              && fzn_rpc_peer_rename(&c, key, "50% off", 7) == FZN_RPC_ERR_INVALID_PEER_NAME
	              && fzn_rpc_peer_rename(&c, key, "trail ", 6) == FZN_RPC_ERR_INVALID_PEER_NAME,
	      "a tab, a % or a trailing space was taken for a contact's name");
	{
		fzn_rpc_group_create_resp_t made;

		CHECK(fzn_rpc_group_create(&c, "@crew", 5, &made) == FZN_RPC_ERR_INVALID_GROUP_NAME
		              && fzn_rpc_group_create(&c, "a\nb", 3, &made) == FZN_RPC_ERR_INVALID_GROUP_NAME,
		      "a leading @ or a newline was taken for a group's name");
	}
	{
		struct script s = { { "ok", "ok " NAMED_HEX, "ok 012345678901234567890123456789012345678901234567890123456789 0",
			              "ok" }, 0, 4, 0, { { 0 } } };
		fzn_rpc_group_create_resp_t made;
		fzn_rpc_contact_check_t k;

		on(&c, &s);
		snprintf(want, sizeof want, "add contact Our%%20family %s", NAMED_HEX);
		CHECK(fzn_rpc_peer_rename(&c, key, "Our family", 10) == FZN_RPC_OK && strcmp(s.asked[0], want) == 0,
		      "a rename by the verb did not carry the name as one escaped word");
		CHECK(fzn_rpc_group_create(&c, "Our family", 10, &made) == FZN_RPC_OK
		              && strcmp(s.asked[1], "add group Our%20family") == 0,
		      "a group made by the verb did not carry its name as one escaped word");
		CHECK(fzn_rpc_contact_check(&c, "Our family", 10, &k) == FZN_RPC_OK
		              && strcmp(s.asked[2], "get contact-check Our%20family") == 0,
		      "a contact asked of by name did not carry it as one escaped word");
		CHECK(fzn_rpc_group_add_member(&c, "Our family", 10, "\xc3\x85sa Berg", 9) == FZN_RPC_OK
		              && strcmp(s.asked[3], "add member Our%20family \xc3\x85sa%20Berg") == 0,
		      "a member added by the verb did not carry both names as escaped words");
	}
}

/* A NAME CARRIED BY EVERY WAY THAT NAMES ONE, sec 2037: "Our Bob" asked in
 * binary as its bytes and of a node that reads no binary as one escaped
 * word -- a position fetched, a contact's hosts, the files shared with
 * them, their past calls, a file shared, a ring -- where each was refused
 * here for its space; a space no name holds still refused unasked. */
static void test_a_name_carried_by_every_way(void)
{
	static struct bscript fetched, ring;
	uint8_t root[32], m[64], row[16];
	uint32_t n = 0, row_len = 0;
	char hosts[2][17], call[FZN_RPC_ID_HEX + 1], want[200];
	fzn_rpc_call_past_t past[1];
	fzn_rpc_root_t *roots = NULL;
	size_t count = 0, room = 0;

	memset(root, 0x3c, sizeof(root));
	status_onto(&fetched, 0, FZN_STATUS_OK, NULL);
	bon(&c, &fetched);
	CHECK(fzn_rpc_location_fetch(&c, "Our Bob", 7) == FZN_RPC_OK && fetched.asked[0][1] == 0xb0
	              && fetched.asked[0][2] == 7u && memcmp(fetched.asked[0] + 3, "Our Bob", 7) == 0,
	      "a position was not fetched in binary by a name with a space, as its bytes");
	memset(row, 0xcd, 8);
	if (fzn_messages_local_ring_row_build(m + 32, 32, row, &row_len) == SITU_OK
	    && fzn_messages_local_message_build_ring_row(m, 32, (uint8_t)FZN_CMD_MESSAGES, m + 32, row_len, &n) == SITU_OK)
		framed(&ring, 0, m, n);
	status_onto(&ring, 0, FZN_STATUS_OK, NULL);
	bon(&c, &ring);
	CHECK(fzn_rpc_ring(&c, "Our Bob,al", 10, FZN_RPC_AUDIO, call) == FZN_RPC_OK && ring.asked[0][3] == 10u
	              && memcmp(ring.asked[0] + 4, "Our Bob,al", 10) == 0,
	      "a ring's list with a spaced name was not asked in binary as its bytes");
	{
		struct script s = { { "ok", "ok 1 0 " NAMED_HEX ",10.0.0.1,4000", "ok 0 0", "ok 0", "ok", "ok",
			              "ok 0123456789abcdef", "ok" },
			            0, 8, 0, { { 0 } } };

		on(&c, &s);
		CHECK(fzn_rpc_location_fetch(&c, "Our Bob", 7) == FZN_RPC_OK
		              && strcmp(s.asked[0], "fetch stream location Our%20Bob") == 0,
		      "a position fetched by the verb did not carry the name as one escaped word");
		CHECK(fzn_rpc_contact_hosts(&c, "Our Bob", 7, hosts, 2, &count) == FZN_RPC_OK && count == 1u
		              && strcmp(s.asked[1], "list device Our%20Bob 0") == 0,
		      "a contact's hosts asked by the verb did not carry the name as one escaped word");
		CHECK(fzn_rpc_file_shared_with(&c, "Our Bob", &roots, &room, &count) == FZN_RPC_OK && count == 0u
		              && strcmp(s.asked[2], "get file shared Our%20Bob 0") == 0,
		      "the files shared with a contact asked by the verb did not carry the name as one escaped word");
		CHECK(fzn_rpc_call_history(&c, "Our Bob", 7, past, 1u, &count) == FZN_RPC_OK && count == 0u
		              && strcmp(s.asked[3], "list call history Our%20Bob") == 0,
		      "past calls asked by the verb did not carry the name as one escaped word");
		snprintf(want, sizeof want, "grant file %s Our%%20Bob",
		         "3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c");
		CHECK(fzn_rpc_file_share(&c, root, "Our Bob", 1) == FZN_RPC_OK && strcmp(s.asked[4], want) == 0,
		      "a file shared by the verb did not carry the contact as one escaped word");
		snprintf(want, sizeof want, "revoke file %s @Our%%20family",
		         "3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c");
		CHECK(fzn_rpc_file_share(&c, root, "@Our family", 0) == FZN_RPC_OK && strcmp(s.asked[5], want) == 0,
		      "a file taken back by the verb did not carry the group as `@` and one escaped word");
		CHECK(fzn_rpc_ring(&c, "Our Bob,al", 10, FZN_RPC_AUDIO, call) == FZN_RPC_OK
		              && strcmp(s.asked[6], "add call Our%20Bob,al audio") == 0,
		      "a ring by the verb did not carry each part as one escaped word");
		CHECK(fzn_rpc_location_fetch(&c, "a b%", 4) != FZN_RPC_OK && fzn_rpc_ring(&c, "al, bo", 6, FZN_RPC_AUDIO, call) != FZN_RPC_OK
		              && fzn_rpc_call_history(&c, " bo", 3, past, 1u, &count) != FZN_RPC_OK && s.at == 7u,
		      "a space no name holds was asked rather than refused");
	}
	{
		/* WHOM THE POSITION IS GRANTED, each name one escaped word read back. */
		struct script s = { { "ok 1 0 Our%20Bob,1" }, 0, 1, 0, { { 0 } } };
		static fzn_rpc_peer_list_entry_t one[1];
		fzn_rpc_peer_list_resp_t peers;

		memset(&peers, 0, sizeof(peers));
		memcpy(one[0].name, "Our Bob", 7);
		one[0].name_len = 7;
		peers.entries = one;
		peers.count = 1;
		on(&c, &s);
		CHECK(fzn_rpc_peer_shares(&c, &peers) == FZN_RPC_OK && one[0].share_location && one[0].share_precision == 1u,
		      "a grant to a name holding a space was not read back from its escaped word");
	}
	{
		/* CALL-WATCH'S GROUP LINE: a name holding a space quoted, so "Bo in
		 * Town" in Cabin is not Bo in "Town in Cabin". */
		char q[2 * FZN_RPC_PEER_NAME_MAX + 3];

		CHECK(!strcmp(fzn_rpc_quoted_name("ada", q, sizeof q), "ada")
		              && !strcmp(fzn_rpc_quoted_name("Bo in Town", q, sizeof q), "\"Bo in Town\"")
		              && !strcmp(fzn_rpc_quoted_name("say \"hi\"\\", q, sizeof q), "\"say \\\"hi\\\"\\\\\""),
		      "a name among a line's words was not quoted where it holds a space, a quote or a backslash");
	}
	free(roots);
}

/* A CONTACT RENAMED AND REMOVED IN BINARY, sec 1167: the requests' bytes,
 * a clash row passed over before the ok, a denial mapped; and a node that
 * reads no binary asked by name, the name found by the key. */
static void test_contact_changes_in_binary(void)
{
	static struct bscript renamed, removed, denied;
	uint8_t key[32], other[32];
	uint8_t clash[2 + 32] = { 0x0b, 0x84 };

	memset(key, 0xab, sizeof(key));
	memset(other, 0xcd, sizeof(other));
	memcpy(clash + 2, other, 32);
	framed(&renamed, 0, clash, sizeof(clash));
	status_onto(&renamed, 0, FZN_STATUS_OK, NULL);
	bon(&c, &renamed);
	CHECK(fzn_rpc_peer_rename(&c, key, "alice", 5) == FZN_RPC_OK && renamed.asked_len[0] == 2u + 32u + 1u + 5u
	              && renamed.asked[0][1] == 0x82 && renamed.asked[0][2] == 0xab && renamed.asked[0][34] == 5
	              && memcmp(renamed.asked[0] + 35, "alice", 5) == 0,
	      "a rename was not asked in binary, or its clash row taken for a failure");
	status_onto(&removed, 0, FZN_STATUS_OK, NULL);
	bon(&c, &removed);
	CHECK(fzn_rpc_contact_remove(&c, key) == FZN_RPC_OK && removed.asked_len[0] == 34u
	              && removed.asked[0][1] == 0x83 && removed.asked[0][33] == 0xab,
	      "a removal was not asked in binary by key");
	status_onto(&denied, 0, FZN_STATUS_DENIED, "no standing to write the roster");
	bon(&c, &denied);
	CHECK(fzn_rpc_contact_remove(&c, key) == FZN_RPC_ERR_NOT_AUTHORIZED
	              && strcmp(c.error, "no standing to write the roster") == 0,
	      "a removal refused for want of standing was not mapped, or its words were lost");
	{
		static const char LISTED[] =
		        "ok 1 0 alice,abababababababababababababababababababababababababababababababab";
		struct script s = { { LISTED, "ok" }, 0, 2, 0, { { 0 } } };

		on(&c, &s);
		CHECK(fzn_rpc_contact_remove(&c, key) == FZN_RPC_OK && strcmp(s.asked[1], "remove contact alice") == 0,
		      "a node reading no binary was not asked to remove the contact by its name");
	}
}

/* THE CONTACT REQUESTS IN BINARY, sec 1169: listed with name, time and
 * where, then let in and turned away by key, the requests' bytes checked. */
static void test_requests_in_binary(void)
{
	static struct bscript listed, granted, refused;
	static fzn_rpc_peer_request_list_resp_t out;
	static fzn_rpc_peer_request_approve_resp_t let_in;
	uint8_t key[32], row[120], m[136];
	uint32_t row_len = 0, n = 0;

	memset(key, 0xab, sizeof(key));
	if (fzn_contacts_local_request_row_build(row, sizeof(row), key, 1700000000000ull, (const uint8_t *)"bob", 3,
	                                         (const uint8_t *)"10.0.0.2:40001", 14, 0, 0, &row_len)
	            == SITU_OK
	    && fzn_contacts_local_message_build_request_row(m, sizeof(m), (uint8_t)FZN_CMD_CONTACTS, row, row_len, &n)
	               == SITU_OK)
		framed(&listed, 0, m, n);
	/* AND ONE ON ITS CARD'S WORD, sec 2009. */
	key[0] = 0xcd;
	if (fzn_contacts_local_request_row_build(row, sizeof(row), key, 1700000001000ull, (const uint8_t *)"eve", 3,
	                                         (const uint8_t *)"10.0.0.3:40001", 14, 1, 1, &row_len)
	            == SITU_OK
	    && fzn_contacts_local_message_build_request_row(m, sizeof(m), (uint8_t)FZN_CMD_CONTACTS, row, row_len, &n)
	               == SITU_OK)
		framed(&listed, 0, m, n);
	key[0] = 0xab;
	status_onto(&listed, 0, FZN_STATUS_OK, NULL);
	bon(&c, &listed);
	CHECK(fzn_rpc_peer_request_list(&c, &out) == FZN_RPC_OK && out.count == 2
	              && out.entries[0].requester_host_pubkey[0] == 0xab
	              && strcmp(out.entries[0].proposed_display_name, "bob") == 0
	              && strcmp(out.entries[0].address, "10.0.0.2:40001") == 0
	              && out.entries[0].received_at == 1700000000000ull && listed.asked_len[0] == 2
	              && listed.asked[0][1] == 0x85,
	      "the requests were not read in binary, with name, time and where");
	CHECK(out.count == 2 && out.entries[0].on_word == 0 && out.entries[1].on_word == 1
	              && out.entries[1].requester_host_pubkey[0] == 0xcd,
	      "whether a request's device is on its card's word was not read in binary (sec 2009)");
	CHECK(out.count == 2 && !out.entries[0].knows && out.entries[1].knows == 1,
	      "whether the asker says they are a contact already was not read in binary (sec 2192)");

	/* AND IN TEXT, sec 2009: WHOSE after the address, `theirs` or `word`; a node from
	 * before says nothing, read as shown; a word that is neither refused. */
	{
		static const char WHOSE[] = "ok 3 abababababababababababababababababababababababababababababababab,bob,"
		                            "1700000000,10.0.0.2:40001,theirs "
		                            "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd,-,1700000001,-,word,knows "
		                            "efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef,old,1700000002,"
		                            "10.0.0.4:40001";
		static const char ODD[] = "ok 1 abababababababababababababababababababababababababababababababab,bob,"
		                          "1700000000,10.0.0.2:40001,maybe";
		struct script s = { { WHOSE }, 0, 1, 0, { { 0 } } };
		struct script odd = { { ODD }, 0, 1, 0, { { 0 } } };

		on(&c, &s);
		CHECK(fzn_rpc_peer_request_list(&c, &out) == FZN_RPC_OK && out.count == 3
		              && strcmp(out.entries[0].address, "10.0.0.2:40001") == 0 && out.entries[0].on_word == 0
		              && out.entries[1].address_len == 0 && out.entries[1].on_word == 1
		              && strcmp(out.entries[2].address, "10.0.0.4:40001") == 0 && out.entries[2].on_word == 0
		              && !out.entries[0].knows && out.entries[1].knows == 1 && !out.entries[2].knows,
		      "a request's WHOSE was not read in text, or the address took it in");
		on(&c, &odd);
		CHECK(fzn_rpc_peer_request_list(&c, &out) != FZN_RPC_OK,
		      "a request's WHOSE that is neither word was read as one");
	}

	/* LET IN: the name checked free first, by the contact listing -- itself
	 * in binary now, answered empty -- and then granted. */
	status_onto(&granted, 0, FZN_STATUS_OK, NULL);
	status_onto(&granted, 1, FZN_STATUS_OK, NULL);
	bon(&c, &granted);
	CHECK(fzn_rpc_peer_request_approve(&c, key, "bob", 3, &let_in) == FZN_RPC_OK && granted.asked[0][1] == 0x80
	              && granted.asked[1][1] == 0x87 && granted.asked[1][34] == 3
	              && memcmp(granted.asked[1] + 35, "bob", 3) == 0 && let_in.host_pubkey[0] == 0xab,
	      "a request was not let in in binary under its name");
	status_onto(&refused, 0, FZN_STATUS_ERROR, "no request from that root");
	bon(&c, &refused);
	CHECK(fzn_rpc_peer_request_reject(&c, key) == FZN_RPC_ERR_NO_PEER_REQUEST && refused.asked[0][1] == 0x88
	              && strcmp(c.error, "no request from that root") == 0,
	      "a request turned away in binary was not asked by key, or the refusal's code or words lost");
}

/* THE USERS THIS ONE ASKED, sec 1986: two rows read in binary with their
 * roots and expiries, the request's bytes; a node calling the op malformed
 * is one from before; the verb's pages read where the node reads no
 * binary, and its refusal of `list asked` taken as a node from before. */
static void test_asked_in_binary(void)
{
	static struct bscript listed, unknown, cut;
	static fzn_rpc_contact_asked_list_resp_t out;
	uint8_t key[32], row[40], m[48];
	uint32_t row_len = 0, n = 0;

	memset(key, 0xab, sizeof(key));
	if (fzn_contacts_local_asked_row_build(row, sizeof(row), key, 1700000000ull, &row_len) == SITU_OK
	    && fzn_contacts_local_message_build_asked_row(m, sizeof(m), (uint8_t)FZN_CMD_CONTACTS, row, row_len, &n)
	               == SITU_OK) {
		framed(&listed, 0, m, n);
		framed(&cut, 0, m, n);
	}
	key[0] = 0xcd;
	if (fzn_contacts_local_asked_row_build(row, sizeof(row), key, 1600000000ull, &row_len) == SITU_OK
	    && fzn_contacts_local_message_build_asked_row(m, sizeof(m), (uint8_t)FZN_CMD_CONTACTS, row, row_len, &n)
	               == SITU_OK)
		framed(&listed, 0, m, n);
	status_onto(&listed, 0, FZN_STATUS_OK, NULL);
	bon(&c, &listed);
	CHECK(fzn_rpc_contact_asked_list(&c, &out) == FZN_RPC_OK && out.count == 2
	              && out.entries[0].root_pubkey[0] == 0xab && out.entries[0].root_pubkey[31] == 0xab
	              && out.entries[0].expires_at == 1700000000ull && out.entries[1].root_pubkey[0] == 0xcd
	              && out.entries[1].expires_at == 1600000000ull && listed.asked_len[0] == 2
	              && listed.asked[0][0] == 0x0b && listed.asked[0][1] == 0xaa,
	      "the users asked were not read in binary, each with its root and expiry");

	/* CUT before its STATUS: not a whole list. */
	bon(&c, &cut);
	CHECK(fzn_rpc_contact_asked_list(&c, &out) == FZN_RPC_ERR_MALFORMED && out.count == 0,
	      "a listing of the users asked that ended before its STATUS was taken as whole");

	/* A NODE OF BEFORE THAT READS BINARY: the op malformed, then the verb. */
	{
		struct script s = { { "malformed list SUBJECT [FROM]" }, 0, 1, 0, { { 0 } } };

		status_onto(&unknown, 0, FZN_STATUS_MALFORMED, "not a contacts request");
		bon(&c, &unknown);
		c.answer = scripted;
		c.answer_ctx = &s;
		CHECK(fzn_rpc_contact_asked_list(&c, &out) == FZN_RPC_ERR_UNKNOWN_MSG_TYPE && out.count == 0
		              && strstr(c.error, "too old") != NULL && strcmp(s.asked[0], "list asked 0") == 0,
		      "a node not knowing the asked op was not asked the verb and said to be one from before");
	}
	{
		static const char PAGE1[] = "ok 3 " ID_A ",1700000000 " ID_B ",1700000100";
		static const char PAGE2[] = "ok 3 " ID_A ",42";
		struct script s = { { PAGE1, PAGE2 }, 0, 2, 0, { { 0 } } };

		on(&c, &s);
		CHECK(fzn_rpc_contact_asked_list(&c, &out) == FZN_RPC_OK && out.count == 3
		              && strcmp(s.asked[0], "list asked 0") == 0 && strcmp(s.asked[1], "list asked 2") == 0
		              && out.entries[0].root_pubkey[0] == 0xaa && out.entries[0].expires_at == 1700000000ull
		              && out.entries[1].root_pubkey[31] == 0x02 && out.entries[1].expires_at == 1700000100ull
		              && out.entries[2].expires_at == 42u,
		      "a node reading no binary was not asked `list asked` page by page");
	}
	{
		struct script s = { { "malformed list SUBJECT [FROM]" }, 0, 1, 0, { { 0 } } };

		on(&c, &s);
		CHECK(fzn_rpc_contact_asked_list(&c, &out) == FZN_RPC_ERR_UNKNOWN_MSG_TYPE && out.count == 0,
		      "a node from before refusing `list asked` was not said to be one");
	}
	fzn_rpc_contact_asked_list_release(&out);
	CHECK(out.entries == NULL && out.count == 0 && out.room == 0, "the users asked were not let go");
}

/* THIS USER'S GROUPS IN BINARY, sec 1170: a row read into the list with its
 * id, members, admin and lines, the request's bytes, a cut listing refused. */
static void test_groups_in_binary(void)
{
	static struct bscript two, cut;
	static fzn_rpc_group_list_resp_t out;
	uint8_t id[32], row[96], m[112];
	uint32_t row_len = 0, n = 0;

	memset(id, 0xcd, sizeof(id));
	if (fzn_groups_local_row_build(row, sizeof(row), id, 3u, 1u, 7u, (const uint8_t *)"team", 4, &row_len)
	            == SITU_OK
	    && fzn_groups_local_message_build_row(m, sizeof(m), (uint8_t)FZN_CMD_GROUPS, row, row_len, &n) == SITU_OK) {
		framed(&two, 0, m, n);
		framed(&cut, 0, m, n);
	}
	status_onto(&two, 0, FZN_STATUS_OK, NULL);
	bon(&c, &two);
	CHECK(fzn_rpc_group_list(&c, &out) == FZN_RPC_OK && out.count == 1 && strcmp(out.entries[0].name, "team") == 0
	              && out.entries[0].chat_id[0] == 0xcd && out.entries[0].member_count == 3 && out.entries[0].is_admin
	              && out.entries[0].lines == 7 && two.asked_len[0] == 2 && two.asked[0][0] == 0x0d
	              && two.asked[0][1] == 0x80,
	      "the groups were not read in binary, with id, members, admin and lines");
	bon(&c, &cut);
	CHECK(fzn_rpc_group_list(&c, &out) != FZN_RPC_OK, "a groups listing cut before its STATUS was read as whole");
	fzn_rpc_group_list_release(&out);
}

/* ONE FIX framed onto answer `i`, sec 1171. */
static void fix_onto(struct bscript *s, size_t i, uint64_t seq, uint32_t utc, const char *whose)
{
	uint8_t host[32], row[160], m[176];
	uint32_t row_len = 0, n = 0;

	memset(host, 0x5a, sizeof(host));
	if (fzn_streams_local_location_row_build(row, sizeof(row), host, seq, 1700000000000ull, 593293234, 180685815, utc,
	                                         31, 90u, 5u, 9u, 19u, 1u, 1u, 0u, (const uint8_t *)whose,
	                                         (uint32_t)strlen(whose), &row_len)
	            != SITU_OK
	    || fzn_streams_local_message_build_location_row(m, sizeof(m), (uint8_t)FZN_CMD_STREAMS, row, row_len, &n)
	               != SITU_OK)
		return;
	framed(s, i, m, n);
}

/* THE POSITIONS HELD IN BINARY, sec 1171: a contact's newest fix kept of
 * two, its fields as sent, this user's own host passed over. */
static void test_positions_in_binary(void)
{
	static struct bscript held;
	fzn_rpc_location_latest_t *out = NULL;
	size_t room = 0, count = 0;

	fix_onto(&held, 0, 7u, 1700000100u, "alice");
	fix_onto(&held, 0, 8u, 1700000200u, "alice");
	fix_onto(&held, 0, 9u, 1700000300u, "");
	status_onto(&held, 0, FZN_STATUS_OK, NULL);
	bon(&c, &held);
	CHECK(fzn_rpc_location_latest(&c, &out, &room, &count) == FZN_RPC_OK && count == 1
	              && strcmp(out[0].name, "alice") == 0 && out[0].fix.seq == 8u && out[0].fix.utc_s == 1700000200u
	              && out[0].fix.lat_e7 == 593293234 && out[0].fix.alt_m == 31 && out[0].fix.bearing_deg == 90
	              && out[0].fix.acc_e_m == 5u && out[0].fix.acc_n_m == 9u && out[0].fix.acc_v_m == 19u
	              && held.asked[0][0] == 0x0e && held.asked[0][1] == 0x80,
	      "the positions were not read in binary, newest of a contact's kept, own hosts passed over");
	{
		/* AND THE OWN HOSTS' BESIDE THEM where asked for, sec 2190: the newest of each. */
		static struct bscript both, fetched;
		fzn_rpc_location_own_t *own = NULL;
		size_t own_room = 0, own_count = 0;

		fix_onto(&both, 0, 7u, 1700000100u, "alice");
		fix_onto(&both, 0, 9u, 1700000300u, "");
		fix_onto(&both, 0, 8u, 1700000200u, "");
		status_onto(&both, 0, FZN_STATUS_OK, NULL);
		bon(&c, &both);
		CHECK(fzn_rpc_location_held(&c, &out, &room, &count, &own, &own_room, &own_count) == FZN_RPC_OK && count == 1
		              && own_count == 1 && strlen(own[0].host) == 64u && !strncmp(own[0].host, "5a5a5a", 6u)
		              && own[0].fix.seq == 9u && own[0].fix.utc_s == 1700000300u && own[0].fix.acc_n_m == 9u,
		      "an own host's newest fix was not read beside the contacts', by its whole key");
		status_onto(&fetched, 0, FZN_STATUS_OK, NULL);
		bon(&c, &fetched);
		CHECK(fzn_rpc_location_fetch_own(&c) == FZN_RPC_OK && fetched.asked_len[0] == 2u && fetched.asked[0][0] == 0x0e
		              && fetched.asked[0][1] == 0x84,
		      "the own hosts were not asked for their positions in binary");
		/* A NODE OF BEFORE calls the message malformed, and is asked in the words it has. */
		{
			static struct bscript older;
			static struct script words;

			status_onto(&older, 0, FZN_STATUS_MALFORMED, "not a streams request");
			words.replies[0] = "ok";
			words.n = 1;
			bon(&c, &older);
			c.answer = scripted;
			c.answer_ctx = &words;
			CHECK(fzn_rpc_location_fetch_own(&c) == FZN_RPC_OK && !strcmp(words.asked[0], "fetch stream location"),
			      "a node of before the message was not asked for the own hosts' positions by its verb");
		}
		free(own);
	}
	free(out);
}

static void mident(struct bscript *s, size_t i, const uint8_t host[32], const uint8_t root[32]);

/* THIS HOST'S FIXES IN BINARY, sec 1252: its host named by the identity
 * category (sec 2002), its fixes read from the binary rows, newest first;
 * another host's left out. */
static void test_show_in_binary(void)
{
	static struct bscript held;
	static fzn_rpc_location_show_resp_t out;
	static const struct {
		uint8_t host;
		uint64_t seq;
		uint32_t utc;
	} FIXES[] = { { 0xab, 4u, 100u }, { 0xcd, 9u, 300u }, { 0xab, 5u, 200u } };
	uint8_t host[32], row[160], m[176];
	uint32_t row_len = 0, n = 0;
	size_t i;

	memset(host, 0xab, sizeof(host));
	memset(row, 0x5a, 32u);
	mident(&held, 0, host, row);
	status_onto(&held, 0, FZN_STATUS_OK, NULL);
	for (i = 0; i < 3u; i++) {
		memset(host, FIXES[i].host, sizeof(host));
		if (fzn_streams_local_location_row_build(row, sizeof(row), host, FIXES[i].seq, 0u, 590000000, 180000000,
		                                         FIXES[i].utc, 0, 0u, 12u, 12u, 0u, 0u, 0u, 0u, NULL, 0u, &row_len)
		            == SITU_OK
		    && fzn_streams_local_message_build_location_row(m, sizeof(m), (uint8_t)FZN_CMD_STREAMS, row, row_len, &n)
		               == SITU_OK)
			framed(&held, 1, m, n);
	}
	status_onto(&held, 1, FZN_STATUS_OK, NULL);
	bon(&c, &held);
	CHECK(fzn_rpc_location_show(&c, "", 0, &out) == FZN_RPC_OK && out.count == 2u && out.entries[0].utc_s == 200u
	              && out.entries[1].utc_s == 100u && out.entries[0].acc_e_m == 12u && out.high_water_seq == 5u
	              && held.asked[0][0] == FZN_CMD_IDENTITY && held.asked[1][0] == 0x0e && held.asked[1][1] == 0x80,
	      "this host's fixes were not read in binary, newest first, another host's left out");
}

/* THIS HOST IN ONE ROW, sec 1266: read as the five verbs were -- named,
 * not root where its user's key is another, the member capability, its
 * owed lines held and delivered, its port; and unnamed, its key's first
 * sixteen hex. */
static void test_self_in_binary(void)
{
	static struct bscript named, unnamed, bare, still;
	static fzn_rpc_location_status_resp_t where;
	static fzn_rpc_status_resp_t out;
	uint8_t host[32], user[32], row[200], m[220];
	uint32_t row_len = 0, n = 0;

	memset(host, 0xab, sizeof(host));
	memset(user, 0xcd, sizeof(user));
	if (fzn_members_local_self_row_build(row, sizeof(row), host, user, (const uint8_t *)"kitchen", 7u, 1u, 3u, 2u, 45524u,
	                                     &row_len)
	            == SITU_OK
	    && fzn_members_local_message_build_self_row(m, sizeof(m), (uint8_t)FZN_CMD_MEMBERS, row, row_len, &n) == SITU_OK)
		framed(&named, 0, m, n);
	status_onto(&named, 0, FZN_STATUS_OK, NULL);
	bon(&c, &named);
	CHECK(fzn_rpc_status(&c, &out) == FZN_RPC_OK && out.has_host && !out.is_root && !strcmp(out.host_name, "kitchen")
	              && out.cross_signed && out.outbox_held == 5u && out.outbox_delivered == 2u && out.peer_port == 45524u
	              && out.user_pubkey[0] == 0xcd && named.asked[0][0] == 0x09 && named.asked[0][1] == 0x96,
	      "this host was not read from one row as the five verbs were");
	if (fzn_members_local_self_row_build(row, sizeof(row), host, host, NULL, 0u, 0u, 0u, 0u, 0u, &row_len) == SITU_OK
	    && fzn_members_local_message_build_self_row(m, sizeof(m), (uint8_t)FZN_CMD_MEMBERS, row, row_len, &n) == SITU_OK)
		framed(&unnamed, 0, m, n);
	status_onto(&unnamed, 0, FZN_STATUS_OK, NULL);
	bon(&c, &unnamed);
	CHECK(fzn_rpc_status(&c, &out) == FZN_RPC_OK && out.is_root && !strcmp(out.host_name, "abababababababab"),
	      "an unnamed root was not named by its key's first sixteen hex");
	/* REFUSED, with no row: the node's words, and not an answer that does not parse. */
	status_onto(&bare, 0, FZN_STATUS_UNSUPPORTED, "this node keeps no estate");
	bon(&c, &bare);
	CHECK(fzn_rpc_status(&c, &out) != FZN_RPC_OK && !strcmp(c.error, "this node keeps no estate"),
	      "a node's refusal to say who it is was hidden");
	status_onto(&still, 0, FZN_STATUS_UNSUPPORTED, "this node samples nothing");
	bon(&c, &still);
	CHECK(fzn_rpc_location_status(&c, &where) != FZN_RPC_OK && !strcmp(c.error, "this node samples nothing"),
	      "a node's refusal to say where it is was hidden");
}

/* WHO THIS HOST SERVES AS, sec 2004: its key and its user's asked by the
 * identity category, the one way every call asks it (sec 2002); by `get
 * identity` from a node of before; a refusal said, not read as keys; and an
 * answer of the wrong shape refused, no key left standing. */
static void test_identity_read(void)
{
	static struct bscript row_script, old, refused, cut;
	uint8_t host[32], user[32], row[96], m[200];
	uint32_t row_len = 0, n = 0;

	memset(host, 0xab, sizeof(host));
	memset(user, 0xcd, sizeof(user));
	if (fzn_identity_local_identity_row_build(row, sizeof(row), host, user, &row_len) == SITU_OK
	    && fzn_identity_local_message_build_identity_row(m, sizeof(m), (uint8_t)FZN_CMD_IDENTITY, row, row_len, &n)
	               == SITU_OK)
		framed(&row_script, 0, m, n);
	status_onto(&row_script, 0, FZN_STATUS_OK, NULL);
	bon(&c, &row_script);
	memset(host, 0, sizeof(host));
	memset(user, 0, sizeof(user));
	CHECK(fzn_rpc_identity(&c, host, user) == FZN_RPC_OK && host[0] == 0xab && host[31] == 0xab && user[0] == 0xcd
	              && user[31] == 0xcd && row_script.asked[0][0] == FZN_CMD_IDENTITY
	              && row_script.asked[0][1] == FZN_IDENTITY_LOCAL_OP_IDENTITY,
	      "this host's key and its user's were not asked by the identity category");
	{
		struct script s = { { "ok " ID_A " " ID_B }, 0, 1, 0, { { 0 } } };

		status_onto(&old, 0, FZN_STATUS_MALFORMED, "not an identity request");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &old;
		CHECK(fzn_rpc_identity(&c, host, user) == FZN_RPC_OK && host[0] == 0xaa && host[31] == 0x01
		              && user[0] == 0xbb && user[31] == 0x02 && !strcmp(s.asked[0], "get identity"),
		      "a node of before was not asked `get identity` in text");
	}
	{
		struct script s = { { "ok " ID_B " " ID_A }, 0, 1, 0, { { 0 } } };

		status_onto(&refused, 0, FZN_STATUS_DENIED, "not this user's");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &refused;
		CHECK(fzn_rpc_identity(&c, host, user) == FZN_RPC_ERR_NOT_AUTHORIZED && host[0] == 0 && user[0] == 0
		              && !s.asked[0][0],
		      "an identity refused in binary was read as keys, or asked again in text");
	}
	{
		struct script s = { { "ok " ID_A, "ok " ID_A " " ID_A }, 0, 2, 0, { { 0 } } };
		char half[3 + 64 + 1 + 64 + 1];

		on(&c, &s);
		CHECK(fzn_rpc_identity(&c, host, user) != FZN_RPC_OK && host[0] == 0 && user[0] == 0,
		      "an identity of one key was read, or a key left from before");
		/* THE HOST'S KEY READ AND THE USER'S NOT: neither handed on. */
		snprintf(half, sizeof(half), "ok %s %064d", ID_A, 0);
		half[3 + 64 + 1] = 'z';
		s.replies[1] = half;
		CHECK(fzn_rpc_identity(&c, host, user) != FZN_RPC_OK && host[0] == 0 && user[0] == 0,
		      "an identity whose user's key would not read left the host's standing");
	}
	status_onto(&cut, 0, FZN_STATUS_OK, NULL);
	bon(&c, &cut);
	CHECK(fzn_rpc_identity(&c, host, user) != FZN_RPC_OK, "an ok with no row was read as an identity");
}

/* THE GOVERNANCE IN BINARY, sec 1265: k from its row, roots with the one
 * acted as, a vote withdrawn, a staged change's three words, a re-key's
 * state, and the profile in force among the choices. */
static void test_governance_in_binary(void)
{
	static struct bscript roots, votes, staged, rekeys, presets;
	static fzn_rpc_roots_t r;
	static fzn_rpc_votes_t v;
	static fzn_rpc_staged_t g;
	static fzn_rpc_successions_t s;
	static fzn_rpc_presets_t p;
	uint8_t a[32], b[32], row[600], m[640];
	uint32_t row_len = 0, n = 0;

	memset(a, 0x5a, sizeof(a));
	memset(b, 0x6b, sizeof(b));
#define ONTO(script, build, msg_build, ...)                                                              \
	do {                                                                                             \
		if (build(row, sizeof(row), __VA_ARGS__, &row_len) == SITU_OK                            \
		    && msg_build(m, sizeof(m), (uint8_t)FZN_CMD_MEMBERS, row, row_len, &n) == SITU_OK)  \
			framed(&script, 0, m, n);                                                        \
	} while (0)
	ONTO(roots, fzn_members_local_quorum_row_build, fzn_members_local_message_build_quorum_row, 2u);
	ONTO(roots, fzn_members_local_root_row_build, fzn_members_local_message_build_root_row, a, 1u, 0u);
	ONTO(roots, fzn_members_local_root_row_build, fzn_members_local_message_build_root_row, b, 0u, 1u);
	status_onto(&roots, 0, FZN_STATUS_OK, NULL);
	bon(&c, &roots);
	CHECK(fzn_rpc_roots(&c, &r) == FZN_RPC_OK && r.k == 2u && r.count == 2u && r.root[0].acting && !r.root[1].acting
	              && r.root[1].key[0] == '6' && roots.asked[0][0] == 0x09 && roots.asked[0][1] == 0x8b
	              && !r.root[0].fallback && r.root[1].fallback,
	      "the roots were not read in binary, k, the one acted as and the fallback");
	ONTO(votes, fzn_members_local_quorum_row_build, fzn_members_local_message_build_quorum_row, 2u);
	ONTO(votes, fzn_members_local_vote_row_build, fzn_members_local_message_build_vote_row, a, b, 1u);
	status_onto(&votes, 0, FZN_STATUS_OK, NULL);
	bon(&c, &votes);
	CHECK(fzn_rpc_votes(&c, &v) == FZN_RPC_OK && v.k == 2u && v.count == 1u && v.vote[0].withdrawn
	              && v.vote[0].voter[0] == '6',
	      "a vote was not read in binary, withdrawn, with its voter");
	ONTO(staged, fzn_members_local_staged_row_build, fzn_members_local_message_build_staged_row,
	     (const uint8_t *)"tok1", 4u, (const uint8_t *)"1700000000", 10u, (const uint8_t *)"a,b,c", 5u);
	status_onto(&staged, 0, FZN_STATUS_OK, NULL);
	bon(&c, &staged);
	CHECK(fzn_rpc_staged(&c, &g) == FZN_RPC_OK && g.count == 1u && !strcmp(g.change[0].token, "tok1")
	              && !strcmp(g.change[0].key, "a,b,c"),
	      "a staged change was not read in binary, its key whole");
	ONTO(rekeys, fzn_members_local_rekey_row_build, fzn_members_local_message_build_rekey_row, a, b,
	     (const uint8_t *)"confirmed", 9u);
	status_onto(&rekeys, 0, FZN_STATUS_OK, NULL);
	bon(&c, &rekeys);
	CHECK(fzn_rpc_successions(&c, &s) == FZN_RPC_OK && s.count == 1u && !strcmp(s.rekey[0].state, "confirmed")
	              && s.rekey[0].new_key[0] == '6',
	      "a re-key was not read in binary");
	ONTO(presets, fzn_members_local_preset_row_build, fzn_members_local_message_build_preset_row, 0u,
	     (const uint8_t *)"standard", 8u);
	ONTO(presets, fzn_members_local_preset_row_build, fzn_members_local_message_build_preset_row, 1u,
	     (const uint8_t *)"lean", 4u);
	status_onto(&presets, 0, FZN_STATUS_OK, NULL);
	bon(&c, &presets);
	CHECK(fzn_rpc_presets(&c, &p) == FZN_RPC_OK && !strcmp(p.current, "lean") && p.count == 2u,
	      "the profiles were not read in binary, the one in force said");
#undef ONTO
}

static size_t power_rows;
static fzn_rpc_power_t power_last;

static void power_each(void *ctx, const fzn_rpc_power_t *p)
{
	(void)ctx;
	power_last = *p;
	power_rows++;
}

/* THE PAGED LISTS IN BINARY, sec 1973: a mail's parts, a note's versions, an
 * import's page, what a contact may fetch, who holds a file and the
 * duplicates -- each asked in its schema's bytes, its rows read back whole
 * to a closing STATUS, and a node of before asked by its verb. */
static int groups_seen, copies_seen;
static char group_how[16];
static size_t group_n;

static int t1_group(void *ctx, const char *how, const uint8_t (*roots)[FZN_RPC_BLOB_HASH_LEN], size_t n)
{
	(void)ctx;
	(void)roots;
	snprintf(group_how, sizeof(group_how), "%s", how);
	group_n = n;
	return ++groups_seen < 2;
}

static fzn_rpc_duplicate_copy_t copy_last;

static int t1_copy(void *ctx, const fzn_rpc_duplicate_copy_t *copy)
{
	(void)ctx;
	copy_last = *copy;
	copies_seen++;
	return 1;
}

static void test_paged_lists_in_binary(void)
{
	static struct bscript parts, versions, import, shared, holders, groups, copies, cut, old;
	static fzn_rpc_mail_part_t prow[2];
	static fzn_rpc_note_version_t vrow[2];
	static fzn_rpc_notes_import_resp_t page;
	fzn_rpc_root_t *roots = NULL;
	uint8_t a[32], b[32], id[32], row[600], m[640], prefix[2][8];
	uint32_t row_len = 0, n = 0;
	size_t count = 0, total = 0, next = 0, room = 0;
	int here = 0;

	memset(a, 0x5a, sizeof(a));
	memset(b, 0x6b, sizeof(b));
	memset(id, 0x77, sizeof(id));
#define ONTO(script, cmd, build, msg_build, ...)                                                         \
	do {                                                                                             \
		if (build(row, sizeof(row), __VA_ARGS__, &row_len) == SITU_OK                            \
		    && msg_build(m, sizeof(m), (uint8_t)(cmd), row, row_len, &n) == SITU_OK)             \
			framed(&script, 0, m, n);                                                        \
	} while (0)
	/* A MAIL'S PARTS: one measured, one whose size cannot be said. */
	ONTO(parts, FZN_CMD_NOTES, fzn_notes_local_part_row_build, fzn_notes_local_message_build_part_row, 1u, 300u,
	     (const uint8_t *)"text/plain", 10u, (const uint8_t *)"a.txt", 5u);
	ONTO(parts, FZN_CMD_NOTES, fzn_notes_local_part_row_build, fzn_notes_local_message_build_part_row, 0u, 0u,
	     (const uint8_t *)"image/png", 9u, (const uint8_t *)"", 0u);
	status_onto(&parts, 0, FZN_STATUS_OK, NULL);
	bon(&c, &parts);
	CHECK(fzn_rpc_note_parts(&c, id, prow, 2, &count, &total) == FZN_RPC_OK && count == 2 && total == 2
	              && prow[0].size == 300u && !strcmp(prow[0].type, "text/plain") && prow[0].name_len == 5u
	              && !strcmp(prow[0].name, "a.txt") && prow[1].size == FZN_RPC_PART_SIZE_UNKNOWN
	              && !prow[1].name_len && parts.asked[0][0] == 0x08 && parts.asked[0][1] == 0x9b
	              && parts.asked[0][2] == 0x77 && parts.asked_len[0] == 34u,
	      "a mail's parts were not read in binary, one of unknown size");
	/* A NOTE'S VERSIONS from the second: the total counts the first. */
	ONTO(versions, FZN_CMD_NOTES, fzn_notes_local_version_row_build, fzn_notes_local_message_build_version_row,
	     1000u, a, 1u, (const uint8_t *)"Hi", 2u);
	status_onto(&versions, 0, FZN_STATUS_OK, NULL);
	bon(&c, &versions);
	CHECK(fzn_rpc_note_versions(&c, id, 1, vrow, 2, &count, &total) == FZN_RPC_OK && count == 1 && total == 2
	              && vrow[0].ms == 1000u && !strcmp(vrow[0].writer, "5a5a5a5a5a5a5a5a") && vrow[0].here
	              && !strcmp(vrow[0].title, "Hi") && versions.asked[0][1] == 0x9d && versions.asked[0][37] == 1u,
	      "a note's versions were not read in binary from the one asked");
	/* AN IMPORT'S PAGE: its counts, a refusal, and where to go on from. */
	ONTO(import, FZN_CMD_NOTES, fzn_notes_local_import_done_build, fzn_notes_local_message_build_import_done, 3u,
	     1u, 0u, 1u, 0u, 0u, 0u, 256u);
	ONTO(import, FZN_CMD_NOTES, fzn_notes_local_import_refused_build, fzn_notes_local_message_build_import_refused,
	     (const uint8_t *)"unparsed", 8u, (const uint8_t *)"a.ics", 5u);
	status_onto(&import, 0, FZN_STATUS_OK, NULL);
	bon(&c, &import);
	CHECK(fzn_rpc_notes_import_page(&c, NULL, "/tmp/x", 6, 0, &page, &next) == FZN_RPC_OK && page.imported == 3u
	              && page.already == 1u && page.refused == 1u && next == 256u
	              && !strcmp(page.refused_titles, "unparsed: a.ics\n") && import.asked[0][1] == 0x9f
	              && import.asked[0][39] == 6u && !memcmp(import.asked[0] + 40, "/tmp/x", 6),
	      "an import's page was not read in binary, its refusal named");
	/* WHAT A CONTACT MAY FETCH. */
	ONTO(shared, FZN_CMD_FILES, fzn_files_local_shared_file_build, fzn_files_local_message_build_shared_file, a);
	ONTO(shared, FZN_CMD_FILES, fzn_files_local_shared_file_build, fzn_files_local_message_build_shared_file, b);
	status_onto(&shared, 0, FZN_STATUS_OK, NULL);
	bon(&c, &shared);
	CHECK(fzn_rpc_file_shared_with(&c, "bob", &roots, &room, &count) == FZN_RPC_OK && count == 2
	              && roots[1][0] == 0x6b && shared.asked[0][0] == 0x01 && shared.asked[0][1] == 0x9b
	              && shared.asked[0][2] == 3u && !memcmp(shared.asked[0] + 3, "bob", 3),
	      "what a contact may fetch was not read in binary");
	/* WHO HOLDS A FILE: this host said apart. */
	ONTO(holders, FZN_CMD_FILES, fzn_files_local_holder_row_build, fzn_files_local_message_build_holder_row, a, 1u);
	ONTO(holders, FZN_CMD_FILES, fzn_files_local_holder_row_build, fzn_files_local_message_build_holder_row, b, 0u);
	status_onto(&holders, 0, FZN_STATUS_OK, NULL);
	bon(&c, &holders);
	CHECK(fzn_rpc_library_holders(&c, id, prefix, 2, &count, &total, &here) == FZN_RPC_OK && count == 1
	              && total == 2 && here && prefix[0][7] == 0x6b && holders.asked[0][1] == 0x9d,
	      "who holds a file was not read in binary, this host apart");
	/* THE GROUPS, a run of members each; the caller stops after one. */
	ONTO(groups, FZN_CMD_FILES, fzn_files_local_dup_member_build, fzn_files_local_message_build_dup_member, 1u,
	     (const uint8_t *)"sound", 5u, a);
	ONTO(groups, FZN_CMD_FILES, fzn_files_local_dup_member_build, fzn_files_local_message_build_dup_member, 0u,
	     (const uint8_t *)"sound", 5u, b);
	ONTO(groups, FZN_CMD_FILES, fzn_files_local_dup_member_build, fzn_files_local_message_build_dup_member, 0u,
	     (const uint8_t *)"sound", 5u, id);
	ONTO(groups, FZN_CMD_FILES, fzn_files_local_dup_member_build, fzn_files_local_message_build_dup_member, 1u,
	     (const uint8_t *)"looks", 5u, b);
	ONTO(groups, FZN_CMD_FILES, fzn_files_local_dup_member_build, fzn_files_local_message_build_dup_member, 0u,
	     (const uint8_t *)"looks", 5u, a);
	status_onto(&groups, 0, FZN_STATUS_OK, NULL);
	bon(&c, &groups);
	groups_seen = 0;
	CHECK(fzn_rpc_library_duplicates(&c, 4, &total, &next, t1_group, NULL) == FZN_RPC_OK && total == 6
	              && next == 6 && groups_seen == 2 && !strcmp(group_how, "looks") && group_n == 2
	              && groups.asked[0][1] == 0x9f && groups.asked[0][5] == 4u,
	      "the groups of duplicates were not read in binary, each whole");
	/* A LONE MEMBER is no group. */
	ONTO(cut, FZN_CMD_FILES, fzn_files_local_dup_member_build, fzn_files_local_message_build_dup_member, 1u,
	     (const uint8_t *)"sound", 5u, a);
	status_onto(&cut, 0, FZN_STATUS_OK, NULL);
	bon(&c, &cut);
	CHECK(fzn_rpc_library_duplicates(&c, 0, &total, &next, t1_group, NULL) != FZN_RPC_OK,
	      "a group of one copy was read as a group");
	/* EVERY COPY AS A PERSON COMPARES TWO. */
	ONTO(copies, FZN_CMD_FILES, fzn_files_local_dup_copy_row_build, fzn_files_local_message_build_dup_copy_row, a, b,
	     (const uint8_t *)"looks", 5u, 9000u, 0u, 640u, 480u, 2u, 1u, 3u, 2u);
	status_onto(&copies, 0, FZN_STATUS_OK, NULL);
	bon(&c, &copies);
	copies_seen = 0;
	CHECK(fzn_rpc_library_duplicate_copies(&c, 0, &total, &next, t1_copy, NULL) == FZN_RPC_OK && total == 1
	              && next == 1 && copies_seen == 1 && copy_last.lossless == -1 && copy_last.here
	              && copy_last.holders == 3u && copy_last.kept == 2 && copy_last.width == 640u
	              && !strcmp(copy_last.how, "looks") && copy_last.trump[0] == 0x6b && copies.asked[0][1] == 0xa1,
	      "a copy was not read in binary, its losslessness unsaid");
	/* A NODE OF BEFORE: a STATUS malformed first, and the verb asked. */
	{
		struct script s = { { "ok 1 0 12,text/plain,a.txt" }, 0, 1, 0, { { 0 } } };

		status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a notes request");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &old;
		CHECK(fzn_rpc_note_parts(&c, id, prow, 2, &count, &total) == FZN_RPC_OK && count == 1 && prow[0].size == 12u
		              && !strncmp(s.asked[0], "get note 7777", 13),
		      "a node of before was not asked a mail's parts in text");
	}
	{
		static struct bscript old2;
		struct script s = { { "ok 1 0 " ID_A }, 0, 1, 0, { { 0 } } };

		status_onto(&old2, 0, FZN_STATUS_MALFORMED, "not a files request");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &old2;
		CHECK(fzn_rpc_file_shared_with(&c, "bob", &roots, &room, &count) == FZN_RPC_OK && count == 1
		              && roots[0][0] == 0xaa && !strcmp(s.asked[0], "get file shared bob 0"),
		      "a node of before was not asked what a contact may fetch in text");
	}
	{
		static struct bscript refused;

		status_onto(&refused, 0, FZN_STATUS_ERROR, "no such contact");
		bon(&c, &refused);
		CHECK(fzn_rpc_file_shared_with(&c, "eve", &roots, &room, &count) == FZN_RPC_ERR_NO_PEER
		              && strstr(c.error, "no such contact"),
		      "a contact the node does not know was not said so");
	}
	free(roots);
#undef ONTO
}

/* THIS MACHINE'S OWN IN BINARY, sec 1956: each call asked in the members
 * category's bytes, 210 on, its rows read back and a STATUS closing them;
 * a refusal in the node's words; and a node of before asked in text. */
static void test_machine_in_binary(void)
{
	static struct bscript add, sw, get, raise, putoff, named, spare, spares, use, held, halted, secret, opened,
	        state, tk, tkset, fallback, power, seen, svotes, old, cut;
	static const uint8_t add_asked[] = { 0x09, 0xd2, 3, 'n', 'a', 's', 0, 6, 'b', 'a', 'c', 'k', 'u', 'p',
		                             0, 0, 0, 0, 0, 0, 0x0e, 0x10, 0, 0, 0, 0, 0, 0, 0, 0,
		                             0, 0, 0, 0, 0, 0x01, 0x51, 0x80 };
	static const uint8_t putoff_asked[] = { 0x09, 0xdb, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab,
		                                0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab,
		                                0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0, 0, 0x02, 0x58 };
	static fzn_rpc_setting_votes_t sv;
	uint8_t a[32], row[700], m[740];
	uint32_t row_len = 0, n = 0;
	fzn_rpc_hostup_state_t st;
	fzn_rpc_spare_t rows[4];
	fzn_rpc_secret_t sec;
	char sha[65], text[FZN_RPC_SPARE_TEXT + 1], key[65], by[65], words[FZN_RPC_SECRET_WORDS];
	uint64_t length = 0, seconds = 0;
	unsigned long steps = 0;
	unsigned k = 0, offered = 0, fewer = 0, now = 0;
	size_t count = 0, members = 0, many = 0, unseen = 0;
	int rc = 0, is = 0;

	memset(a, 0xab, sizeof(a));
#define ONTO(script, build, msg_build, ...)                                                              \
	do {                                                                                             \
		if (build(row, sizeof(row), __VA_ARGS__, &row_len) == SITU_OK                            \
		    && msg_build(m, sizeof(m), (uint8_t)FZN_CMD_MEMBERS, row, row_len, &n) == SITU_OK)  \
			framed(&script, 0, m, n);                                                        \
	} while (0)
	status_onto(&add, 0, FZN_STATUS_OK, NULL);
	bon(&c, &add);
	CHECK(fzn_rpc_hostup_add(&c, "nas", "backup", 3600u, 0u, 86400u) == FZN_RPC_OK
	              && add.asked_len[0] == sizeof(add_asked) && !memcmp(add.asked[0], add_asked, sizeof(add_asked)),
	      "a hostup hold was not asked in the schema's bytes");
	ONTO(sw, fzn_members_local_hostup_held_row_build, fzn_members_local_message_build_hostup_held_row, 2u);
	status_onto(&sw, 0, FZN_STATUS_OK, NULL);
	bon(&c, &sw);
	CHECK(fzn_rpc_hostup_switch(&c, "nas", 0, &many) == FZN_RPC_OK && many == 2u && sw.asked[0][1] == 0xd4
	              && sw.asked[0][6] == 0u,
	      "the holds keeping a host up were not read from the switch's row");
	ONTO(get, fzn_members_local_hostup_state_row_build, fzn_members_local_message_build_hostup_state_row, 1u,
	     1700000000ull, 3ull, 0ull, 1u, 5ull);
	status_onto(&get, 0, FZN_STATUS_OK, NULL);
	bon(&c, &get);
	CHECK(fzn_rpc_hostup_get(&c, "nas", &st) == FZN_RPC_OK && st.held && st.until_s == 1700000000ull && st.count == 3u
	              && st.heard_known && st.heard_s == 5u && get.asked[0][1] == 0xd6,
	      "a host's held state was not read in binary");
	status_onto(&raise, 0, FZN_STATUS_DENIED, "fzn. alarms are fuzznet's own checks'");
	bon(&c, &raise);
	CHECK(fzn_rpc_alarm_raise(&c, "fzn.disk", "warning", "full") == FZN_RPC_ERR_NOT_AUTHORIZED
	              && !strcmp(c.error, "fzn. alarms are fuzznet's own checks'") && raise.asked[0][1] == 0xd9,
	      "an alarm's refusal was not said in the node's words");
	status_onto(&putoff, 0, FZN_STATUS_OK, NULL);
	bon(&c, &putoff);
	CHECK(fzn_rpc_alarm_put_off(&c, a, 600u) == FZN_RPC_OK && putoff.asked_len[0] == sizeof(putoff_asked)
	              && !memcmp(putoff.asked[0], putoff_asked, sizeof(putoff_asked)),
	      "a note's alarm put off was not asked in the schema's bytes");
	ONTO(named, fzn_members_local_named_row_build, fzn_members_local_message_build_named_row, a, 42ull);
	status_onto(&named, 0, FZN_STATUS_OK, NULL);
	bon(&c, &named);
	CHECK(fzn_rpc_named_add(&c, "motd", "/etc/motd", sha, &length) == FZN_RPC_OK && length == 42u
	              && !strncmp(sha, "abab", 4) && strlen(sha) == 64 && named.asked[0][1] == 0xdc,
	      "a named file's hash and length were not read in binary");
	ONTO(spare, fzn_members_local_spare_made_row_build, fzn_members_local_message_build_spare_made_row,
	     (const uint8_t *)"FZS1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 63u, a);
	status_onto(&spare, 0, FZN_STATUS_OK, NULL);
	bon(&c, &spare);
	CHECK(fzn_rpc_spare_make(&c, text, sizeof text, key) == FZN_RPC_OK && !strncmp(text, "FZS1:", 5)
	              && strlen(text) == FZN_RPC_SPARE_TEXT && !strncmp(key, "abab", 4) && spare.asked[0][1] == 0xdf
	              && spare.asked[0][2] == 0u,
	      "a spare made was not read in binary");
	ONTO(spares, fzn_members_local_spare_row_build, fzn_members_local_message_build_spare_row, a, 1700000000ull);
	ONTO(spares, fzn_members_local_spare_row_build, fzn_members_local_message_build_spare_row, a, 1700000001ull);
	status_onto(&spares, 0, FZN_STATUS_OK, NULL);
	bon(&c, &spares);
	CHECK(fzn_rpc_spare_list(&c, rows, 1, &count) == FZN_RPC_OK && count == 2u && rows[0].made_s == 1700000000ull,
	      "the spares were not counted whole past the room given");
	ONTO(use, fzn_members_local_spare_used_row_build, fzn_members_local_message_build_spare_used_row, a, 600ull);
	status_onto(&use, 0, FZN_STATUS_OK, NULL);
	bon(&c, &use);
	CHECK(fzn_rpc_spare_use(&c, "FZS1: AB\nCD", 11u, &seconds) == FZN_RPC_OK && seconds == 600u
	              && use.asked[0][1] == 0xe2 && use.asked[0][3] == 9u && !memcmp(use.asked[0] + 4, "FZS1:ABCD", 9),
	      "a spare was not put in hand in binary, its spaces left out");
	ONTO(held, fzn_members_local_spare_held_row_build, fzn_members_local_message_build_spare_held_row, 1u, 30ull);
	status_onto(&held, 0, FZN_STATUS_OK, NULL);
	bon(&c, &held);
	CHECK(fzn_rpc_spare_held(&c, &seconds, &rc) == 1 && rc == FZN_RPC_OK && seconds == 30u,
	      "a spare in hand was not read in binary");
	ONTO(halted, fzn_members_local_halted_row_build, fzn_members_local_message_build_halted_row, 1u, a);
	status_onto(&halted, 0, FZN_STATUS_OK, NULL);
	bon(&c, &halted);
	CHECK(fzn_rpc_halted(&c, &is, by) == FZN_RPC_OK && is && !strncmp(by, "abab", 4) && halted.asked[0][2] == 6u,
	      "a halt was not read in binary with who pressed it");
	ONTO(secret, fzn_members_local_secret_steps_row_build, fzn_members_local_message_build_secret_steps_row,
	     (const uint8_t *)"aaa bbb ccc ddd e", 17u, 1000ull);
	status_onto(&secret, 0, FZN_STATUS_OK, NULL);
	bon(&c, &secret);
	CHECK(fzn_rpc_secret_make(&c, words, &steps) == FZN_RPC_OK && !strcmp(words, "aaa bbb ccc ddd e") && steps == 1000u,
	      "a secret's words and steps were not read in binary");
	ONTO(opened, fzn_members_local_secret_steps_row_build, fzn_members_local_message_build_secret_steps_row,
	     (const uint8_t *)"", 0u, 900ull);
	status_onto(&opened, 0, FZN_STATUS_OK, NULL);
	bon(&c, &opened);
	CHECK(fzn_rpc_secret_open(&c, " one\ttwo  three ", 16u, &steps) == FZN_RPC_OK && steps == 900u
	              && opened.asked[0][2] == 13u && !memcmp(opened.asked[0] + 3, "one two three", 13),
	      "a secret was not opened in binary, its words one line");
	ONTO(state, fzn_members_local_secret_row_build, fzn_members_local_message_build_secret_row, 1u, 10ull, 1000ull, a);
	status_onto(&state, 0, FZN_STATUS_OK, NULL);
	bon(&c, &state);
	CHECK(fzn_rpc_secret_state(&c, &sec) == FZN_RPC_OK && sec.state == FZN_RPC_SECRET_MAKING && sec.done == 10u
	              && sec.steps == 1000u && !strncmp(sec.key, "abab", 4),
	      "how far a secret is was not read in binary, with which work it is");
	ONTO(tk, fzn_members_local_trusted_k_row_build, fzn_members_local_message_build_trusted_k_row, 2u, 3ull, 2u, 1u);
	status_onto(&tk, 0, FZN_STATUS_OK, NULL);
	bon(&c, &tk);
	CHECK(fzn_rpc_trusted_k(&c, &k, &members, &offered, &fewer) == FZN_RPC_OK && k == 2u && members == 3u
	              && offered == 2u && fewer == 1u && tk.asked[0][2] == 10u,
	      "k of those in charge was not read in binary");
	ONTO(tkset, fzn_members_local_quorum_row_build, fzn_members_local_message_build_quorum_row, 2u);
	status_onto(&tkset, 0, FZN_STATUS_OK, NULL);
	bon(&c, &tkset);
	CHECK(fzn_rpc_trusted_k_set(&c, 3u, &now) == FZN_RPC_OK && now == 2u && tkset.asked[0][1] == 0xea
	              && tkset.asked[0][2] == 3u,
	      "k as it stands after a change was not read in binary");
	status_onto(&fallback, 0, FZN_STATUS_ERROR, "that key is in charge already, as a device");
	bon(&c, &fallback);
	CHECK(fzn_rpc_fallback_add(&c, "abababababababababababababababababababababababababababababababab")
	                      == FZN_RPC_ERR_STORAGE_IO
	              && fallback.asked_len[0] == 34u && fallback.asked[0][1] == 0xeb && fallback.asked[0][33] == 0xab,
	      "a fallback was not asked by its key's bytes, or its refusal lost");
	ONTO(power, fzn_members_local_power_unseen_row_build, fzn_members_local_message_build_power_unseen_row, 1ull);
	ONTO(power, fzn_members_local_power_row_build, fzn_members_local_message_build_power_row, 3u,
	     (const uint8_t *)"0a1b2c3d", 8u, 1u, 1700000000ull, (const uint8_t *)"", 0u, 0u,
	     (const uint8_t *)"warn * * alice", 14u);
	status_onto(&power, 0, FZN_STATUS_OK, NULL);
	bon(&c, &power);
	power_rows = 0;
	CHECK(fzn_rpc_power(&c, power_each, NULL, &unseen) == FZN_RPC_OK && unseen == 1u && power_rows == 1u
	              && power_last.kind == FZN_RPC_POWER_RULE && !strcmp(power_last.line, "warn * * alice")
	              && !power_last.by[0] && power_last.present,
	      "a change in who has a say was not read in binary");
	status_onto(&seen, 0, FZN_STATUS_OK, NULL);
	bon(&c, &seen);
	CHECK(fzn_rpc_power_seen(&c, 1700000000ull) == FZN_RPC_OK && seen.asked_len[0] == 10u && seen.asked[0][1] == 0xec,
	      "the changes seen were not said in binary");
	ONTO(svotes, fzn_members_local_setting_vote_row_build, fzn_members_local_message_build_setting_vote_row,
	     (const uint8_t *)ID_A, 64u, (const uint8_t *)"vote/abcd/net/x", 15u, 5ull, (const uint8_t *)"on%20air", 8u);
	status_onto(&svotes, 0, FZN_STATUS_OK, NULL);
	bon(&c, &svotes);
	CHECK(fzn_rpc_setting_votes(&c, &sv) == FZN_RPC_OK && sv.count == 1u && sv.vote[0].version == 5u
	              && !strcmp(sv.vote[0].cell, "vote/abcd/net/x") && !strcmp(sv.vote[0].voter, ID_A)
	              && svotes.asked[0][2] == 12u,
	      "a vote on a host's setting was not read in binary");
	ONTO(cut, fzn_members_local_halted_row_build, fzn_members_local_message_build_halted_row, 0u, a);
	bon(&c, &cut);
	CHECK(fzn_rpc_halted(&c, &is, by) != FZN_RPC_OK, "a halt with no closing STATUS was read as whole");
	{
		struct script s = { { "ok idle 1700000100 -" }, 0, 1, 0, { { 0 } } };

		status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a members request");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &old;
		CHECK(fzn_rpc_hostup_get(&c, "nas", &st) == FZN_RPC_OK && !st.held && st.next_s == 1700000100ull
		              && !st.heard_known && !strcmp(s.asked[0], "get hostup nas"),
		      "a node of before was not asked a host's state in text");
	}
#undef ONTO
}

/* WHO MAY LOG IN, AND THE VISITS MADE, IN BINARY, sec 1959: each call asked
 * in node/logins_local.situ's bytes, its rows read back, a refusal kept in
 * the node's words, and a node of before -- a STATUS malformed first --
 * asked again by its verb. */
static void lrow(struct bscript *s, uint8_t *row, uint32_t row_len,
                 situ_err_t (*build)(uint8_t *, uint32_t, uint8_t, const uint8_t *, uint32_t, uint32_t *))
{
	uint8_t m[600];
	uint32_t n = 0;

	if (build(m, sizeof(m), (uint8_t)FZN_CMD_LOGINS, row, row_len, &n) == SITU_OK)
		framed(s, 0, m, n);
}

/* THE DOOR AND THE VISITS IN BINARY, sec 2001: a door setting read raw and
 * changed, a form of proof read from the estate's, this machine's code, who
 * visits and where this user was let in -- each in node/logins_local.situ's
 * bytes, a refusal in the node's words, and a node of before asked by the
 * verb. */
static void test_door_in_binary(void)
{
	static struct bscript door, unset, set, clear, denied, admin, form, code, fresh, who, where, before, gone, subjects;
	fzn_rpc_door_subject_t subject[4];
	static struct script before_text = { { "ok host ssh" }, 0, 1, 0, { { 0 } } };
	static struct script gone_text = { { "ok 0 1 0 local:ann,kept,5,2" }, 0, 1, 0, { { 0 } } };
	static const uint8_t ask_door[] = { 0x1e, 0xb4, 0, 14, 'v', 'i', 's', 'i', 't', '/', 'a', 'u', 'd', 'i', 'e', 'n', 'c', 'e' };
	static const uint8_t ask_set[] = { 0x1e, 0xb6, 0, 14, 'v', 'i', 's', 'i', 't', '/', 'a', 'u', 'd', 'i', 'e', 'n', 'c', 'e',
		                           0, 3, 's', 's', 'h' };
	static const uint8_t ask_form[] = { 0x1e, 0xb4, 1, 16, 'a', 'u', 't', 'h', '/', 'm', 'e', 't', 'h', 'o', 'd', '/', 'm', 'a', 'i', 'l' };
	static const uint8_t ask_code[] = { 0x1e, 0xb7, 0 };
	static const uint8_t ask_visitors[] = { 0x1e, 0xb9 };
	static const uint8_t ask_visited[] = { 0x1e, 0xbb };
	fzn_rpc_door_admin_t admins[4];
	fzn_rpc_visitor_t visitors[4];
	fzn_rpc_visited_t visited[4];
	uint8_t row[300], key[32];
	uint32_t row_len = 0;
	size_t count = 9;
	char audience[17], where_[FZN_RPC_VISIT_WHERE_MAX + 1], code_[FZN_RPC_VISIT_CODE_MAX + 1];
	int taken = 9;

	memset(key, 0xab, sizeof(key));
	if (fzn_logins_local_door_value_row_build(row, sizeof(row), 1u, (const uint8_t *)"ssh", 3u, &row_len) == SITU_OK)
		lrow(&door, row, row_len, fzn_logins_local_message_build_door_value_row);
	status_onto(&door, 0, FZN_STATUS_OK, NULL);
	bon(&c, &door);
	CHECK(fzn_rpc_door(&c, audience) == FZN_RPC_OK && !strcmp(audience, "ssh") && door.asked_len[0] == sizeof(ask_door)
	              && !memcmp(door.asked[0], ask_door, sizeof(ask_door)),
	      "the door's audience was not read in binary");
	if (fzn_logins_local_door_value_row_build(row, sizeof(row), 0u, NULL, 0u, &row_len) == SITU_OK)
		lrow(&unset, row, row_len, fzn_logins_local_message_build_door_value_row);
	status_onto(&unset, 0, FZN_STATUS_OK, NULL);
	bon(&c, &unset);
	where_[0] = 'x';
	CHECK(fzn_rpc_visit_outside(&c, where_) == FZN_RPC_OK && !where_[0] && unset.asked[0][1] == 0xb4
	              && unset.asked[0][3] == 13 && !memcmp(unset.asked[0] + 4, "visit/address", 13),
	      "an address set nowhere was not read in binary as nothing");

	status_onto(&set, 0, FZN_STATUS_OK, NULL);
	bon(&c, &set);
	CHECK(fzn_rpc_door_set(&c, "ssh") == FZN_RPC_OK && set.asked_len[0] == sizeof(ask_set)
	              && !memcmp(set.asked[0], ask_set, sizeof(ask_set)),
	      "the door's audience was not set in binary, its value raw");
	status_onto(&clear, 0, FZN_STATUS_OK, NULL);
	bon(&c, &clear);
	CHECK(fzn_rpc_visit_outside_set(&c, "") == FZN_RPC_OK && clear.asked[0][1] == 0xb6 && clear.asked[0][2] == 1
	              && clear.asked_len[0] == 2u + 1u + 1u + 13u + 2u,
	      "an address taken away was not asked in binary as cleared");
	status_onto(&denied, 0, FZN_STATUS_DENIED, "the door is this host's user's");
	bon(&c, &denied);
	CHECK(fzn_rpc_door_set(&c, "ssh") == FZN_RPC_ERR_NOT_AUTHORIZED && strstr(c.error, "this host's user's"),
	      "a door set refused in binary did not keep the node's words");

	/* WHO MAY DO EVERYTHING: read, then written back with one more. */
	if (fzn_logins_local_door_value_row_build(row, sizeof(row), 1u, (const uint8_t *)"login:ann", 9u, &row_len) == SITU_OK)
		lrow(&admin, row, row_len, fzn_logins_local_message_build_door_value_row);
	status_onto(&admin, 0, FZN_STATUS_OK, NULL);
	status_onto(&admin, 1, FZN_STATUS_OK, NULL);
	bon(&c, &admin);
	CHECK(fzn_rpc_door_admins(&c, admins, 4, &count) == FZN_RPC_OK && count == 1u && !strcmp(admins[0], "login:ann"),
	      "who may do everything was not read in binary");
	bon(&c, &admin);
	admin.at = 0;
	CHECK(fzn_rpc_door_admin_set(&c, "login:bob", 1) == FZN_RPC_OK && admin.asked[1][1] == 0xb6
	              && admin.asked[1][3] == 11 && admin.asked[1][16] == 19
	              && !memcmp(admin.asked[1] + 17, "login:ann login:bob", 19),
	      "one more who may do everything was not written in binary beside the others");

	if (fzn_logins_local_door_value_row_build(row, sizeof(row), 1u, (const uint8_t *)"pap mschap", 10u, &row_len) == SITU_OK)
		lrow(&form, row, row_len, fzn_logins_local_message_build_door_value_row);
	status_onto(&form, 0, FZN_STATUS_OK, NULL);
	bon(&c, &form);
	CHECK(fzn_rpc_login_form(&c, "mail", "mschap", &taken) == FZN_RPC_OK && taken == 1 && form.asked_len[0] == sizeof(ask_form)
	              && !memcmp(form.asked[0], ask_form, sizeof(ask_form)),
	      "a form of proof was not read in binary from the estate's");

	if (fzn_logins_local_visit_code_row_build(row, sizeof(row), (const uint8_t *)"FZL1:xyz", 8u, &row_len) == SITU_OK) {
		lrow(&code, row, row_len, fzn_logins_local_message_build_my_code_row);
		lrow(&fresh, row, row_len, fzn_logins_local_message_build_my_code_row);
	}
	status_onto(&code, 0, FZN_STATUS_OK, NULL);
	status_onto(&fresh, 0, FZN_STATUS_OK, NULL);
	bon(&c, &code);
	CHECK(fzn_rpc_visit_code(&c, code_, sizeof(code_)) == FZN_RPC_OK && !strcmp(code_, "FZL1:xyz")
	              && code.asked_len[0] == sizeof(ask_code) && !memcmp(code.asked[0], ask_code, sizeof(ask_code)),
	      "this machine's code was not read in binary");
	bon(&c, &fresh);
	CHECK(fzn_rpc_visit_code_new(&c, code_, sizeof(code_)) == FZN_RPC_OK && fresh.asked[0][2] == 1,
	      "a new code was not asked for in binary");

	if (fzn_logins_local_visitor_row_build(row, sizeof(row), (const uint8_t *)"local:a,b c", 11u, (const uint8_t *)"kept", 4u,
	                                       60u, 5u, &row_len)
	    == SITU_OK)
		lrow(&who, row, row_len, fzn_logins_local_message_build_visitor_row);
	if (fzn_logins_local_visitor_row_build(row, sizeof(row), (const uint8_t *)"login:bob", 9u, (const uint8_t *)"outside", 7u,
	                                       7u, 0u, &row_len)
	    == SITU_OK)
		lrow(&who, row, row_len, fzn_logins_local_message_build_visitor_row);
	status_onto(&who, 0, FZN_STATUS_OK, NULL);
	bon(&c, &who);
	CHECK(fzn_rpc_visitors(&c, visitors, 4, &count) == FZN_RPC_OK && count == 2u
	              && !strcmp(visitors[0].principal, "local:a,b c") && !strcmp(visitors[0].source, "kept")
	              && visitors[0].in_s == 60u && visitors[0].quiet_s == 5u && !strcmp(visitors[1].source, "outside")
	              && who.asked_len[0] == sizeof(ask_visitors) && !memcmp(who.asked[0], ask_visitors, 2),
	      "who visits here was not read in binary, a comma and a space in a name");
	if (fzn_logins_local_visited_row_build(row, sizeof(row), key, (const uint8_t *)"login:ann", 9u, (const uint8_t *)"h:80", 4u,
	                                       1700000000u, (const uint8_t *)"lab", 3u, &row_len)
	    == SITU_OK)
		lrow(&where, row, row_len, fzn_logins_local_message_build_visited_row);
	status_onto(&where, 0, FZN_STATUS_OK, NULL);
	bon(&c, &where);
	CHECK(fzn_rpc_visited(&c, visited, 4, &count) == FZN_RPC_OK && count == 1u && !strncmp(visited[0].host, "abab", 4)
	              && strlen(visited[0].host) == 64u && !strcmp(visited[0].principal, "login:ann")
	              && !strcmp(visited[0].where, "h:80") && visited[0].at_s == 1700000000u && !strcmp(visited[0].name, "lab")
	              && !memcmp(where.asked[0], ask_visited, 2),
	      "where this user was let in was not read in binary");

	if (fzn_logins_local_subject_row_build(row, sizeof(row), (const uint8_t *)"note", 4u, &row_len) == SITU_OK)
		lrow(&subjects, row, row_len, fzn_logins_local_message_build_subject_row);
	if (fzn_logins_local_subject_row_build(row, sizeof(row), (const uint8_t *)"object", 6u, &row_len) == SITU_OK)
		lrow(&subjects, row, row_len, fzn_logins_local_message_build_subject_row);
	status_onto(&subjects, 0, FZN_STATUS_OK, NULL);
	bon(&c, &subjects);
	CHECK(fzn_rpc_door_subjects(&c, subject, 4, &count) == FZN_RPC_OK && count == 2u && !strcmp(subject[0].name, "note")
	              && !strcmp(subject[1].name, "object") && subjects.asked_len[0] == 2u && subjects.asked[0][1] == 0xbd,
	      "what a grant may name was not read in binary");

	/* A NODE OF BEFORE: malformed first, and the verb asked. */
	status_onto(&before, 0, FZN_STATUS_MALFORMED, "not a media channel's asking");
	fzn_rpc_init(&c);
	c.binary_answer = bscripted;
	c.binary_ctx = &before;
	c.answer = scripted;
	c.answer_ctx = &before_text;
	CHECK(fzn_rpc_door(&c, audience) == FZN_RPC_OK && !strcmp(audience, "ssh")
	              && !strcmp(before_text.asked[0], "get setting host visit/audience"),
	      "a node of before was not asked the door's audience by its verb");
	status_onto(&gone, 0, FZN_STATUS_MALFORMED, "not a media channel's asking");
	fzn_rpc_init(&c);
	c.binary_answer = bscripted;
	c.binary_ctx = &gone;
	c.answer = scripted;
	c.answer_ctx = &gone_text;
	CHECK(fzn_rpc_visitors(&c, visitors, 4, &count) == FZN_RPC_OK && count == 1u && !strcmp(visitors[0].principal, "local:ann")
	              && visitors[0].in_s == 5u && !strcmp(gone_text.asked[0], "list visitor 0"),
	      "a node of before was not asked who visits by its verb");
}

static void test_logins_in_binary(void)
{
	static struct bscript list, set, refused, before, state, visit, leave, forget, named, out, where, dflt, dset;
	static struct bscript rremove, madd, mremove, pw;
	static struct script before_text = { { "ok" }, 0, 1, 0, { { 0 } } };
	static const uint8_t ask_list[] = { 0x1e, 0x80, 3, 's', 's', 'h' };
	static const uint8_t ask_set[] = { 0x1e, 0x82, 3, 's', 's', 'h', 9, 'l', 'o', 'c', 'a', 'l', ':', 'a', 'n', 'n',
		                           6, 'u', 'i', 'd', '=', '1', '0' };
	static const uint8_t ask_where[] = { 0x1e, 0x8d };
	static const uint8_t ask_default[] = { 0x1e, 0x8f };
	static const uint8_t ask_dset[] = { 0x1e, 0x91, 3 };
	static const uint8_t ask_rremove[] = { 0x1e, 0x92, 8, '0', 'a', '1', 'b', '2', 'c', '3', 'd' };
	static const uint8_t ask_mremove[] = { 0x1e, 0x95, 8, '0', 'a', '1', 'b', '2', 'c', '3', 'd' };
	fzn_rpc_login_t rows[4];
	uint8_t row[300], key[32];
	uint32_t row_len = 0;
	size_t count = 0;
	char host[65], where_[FZN_RPC_VISIT_WHERE_MAX + 1], id[9];
	int st = -1, inside = 0, from = 9, chosen = 9;

	memset(key, 0xab, sizeof(key));
	if (fzn_logins_local_login_row_build(row, sizeof(row), (const uint8_t *)"local:ann", 9u, (const uint8_t *)"uid=1000", 8u,
	                                     &row_len)
	    == SITU_OK)
		lrow(&list, row, row_len, fzn_logins_local_message_build_login_row);
	if (fzn_logins_local_login_row_build(row, sizeof(row), (const uint8_t *)"local:a,b c", 11u, NULL, 0u, &row_len) == SITU_OK)
		lrow(&list, row, row_len, fzn_logins_local_message_build_login_row);
	status_onto(&list, 0, FZN_STATUS_OK, NULL);
	bon(&c, &list);
	CHECK(fzn_rpc_login_list(&c, "ssh", rows, 4, &count) == FZN_RPC_OK && count == 2u
	              && !strcmp(rows[0].principal, "local:ann") && !strcmp(rows[0].attributes, "uid=1000")
	              && !strcmp(rows[1].principal, "local:a,b c") && !rows[1].attributes[0]
	              && list.asked_len[0] == sizeof(ask_list) && !memcmp(list.asked[0], ask_list, sizeof(ask_list)),
	      "the logins were not read in binary, a comma and a space in a name and no attributes");

	status_onto(&set, 0, FZN_STATUS_OK, NULL);
	bon(&c, &set);
	CHECK(fzn_rpc_login_set(&c, "ssh", "local:ann", "uid=10") == FZN_RPC_OK && set.asked_len[0] == sizeof(ask_set)
	              && !memcmp(set.asked[0], ask_set, sizeof(ask_set)),
	      "a login was not set in binary, its attributes raw");
	status_onto(&refused, 0, FZN_STATUS_DENIED, "the logins are this host's user's");
	bon(&c, &refused);
	CHECK(fzn_rpc_login_remove(&c, "ssh", "local:ann") == FZN_RPC_ERR_NOT_AUTHORIZED
	              && strstr(c.error, "this host's user's") && refused.asked[0][1] == 0x83,
	      "a login's removal refused in binary did not keep the node's words");
	status_onto(&pw, 0, FZN_STATUS_OK, NULL);
	bon(&c, &pw);
	CHECK(fzn_rpc_login_password(&c, "local:ann", NULL) == FZN_RPC_OK && pw.asked[0][1] == 0x84 && pw.asked[0][2] == 1,
	      "a password was not forgotten in binary");

	/* A NODE OF BEFORE: malformed first, and the verb asked. */
	status_onto(&before, 0, FZN_STATUS_MALFORMED, "not a media channel's asking");
	fzn_rpc_init(&c);
	c.binary_answer = bscripted;
	c.binary_ctx = &before;
	c.answer = scripted;
	c.answer_ctx = &before_text;
	CHECK(fzn_rpc_login_set(&c, "ssh", "local:ann", "uid=10") == FZN_RPC_OK
	              && !strcmp(before_text.asked[0], "set login ssh local:ann uid=10"),
	      "a node of before was not asked to set a login by its verb");

	if (fzn_logins_local_password_row_build(row, sizeof(row), 3u, &row_len) == SITU_OK)
		lrow(&state, row, row_len, fzn_logins_local_message_build_password_row);
	status_onto(&state, 0, FZN_STATUS_OK, NULL);
	bon(&c, &state);
	CHECK(fzn_rpc_login_password_state(&c, "local:ann", &st) == FZN_RPC_OK && st == FZN_RPC_PASSWORD_MANAGED
	              && state.asked[0][1] == 0x85,
	      "a password's state was not read in binary");

	if (fzn_logins_local_visit_row_build(row, sizeof(row), key, &row_len) == SITU_OK)
		lrow(&visit, row, row_len, fzn_logins_local_message_build_visit_row);
	status_onto(&visit, 0, FZN_STATUS_OK, NULL);
	bon(&c, &visit);
	CHECK(fzn_rpc_visit(&c, "FZL1:abc", NULL, NULL, host) == FZN_RPC_OK && !strncmp(host, "abab", 4) && strlen(host) == 64u
	              && visit.asked[0][1] == 0x87 && visit.asked[0][2] == 8 && visit.asked[0][11] == 0
	              && visit.asked[0][12] == 0,
	      "a visit by this user's key was not asked in binary, the machine read back");

	status_onto(&leave, 0, FZN_STATUS_OK, NULL);
	bon(&c, &leave);
	CHECK(fzn_rpc_visit_leave(&c, NULL) == FZN_RPC_OK && leave.asked[0][1] == 0x89 && leave.asked[0][2] == 1
	              && leave.asked_len[0] == 35u,
	      "every visit was not left in binary");
	status_onto(&forget, 0, FZN_STATUS_ERROR, "no such visited");
	bon(&c, &forget);
	memset(host, 'c', 64);
	host[64] = '\0';
	CHECK(fzn_rpc_visited_forget(&c, host) == FZN_RPC_ERR_STORAGE_IO && forget.asked[0][1] == 0x8c
	              && forget.asked[0][2] == 0 && forget.asked[0][3] == 0xcc && strstr(c.error, "no such"),
	      "a machine visited was not forgotten in binary by its key");
	status_onto(&named, 0, FZN_STATUS_OK, NULL);
	bon(&c, &named);
	CHECK(fzn_rpc_visited_name(&c, host, "lab") == FZN_RPC_OK && named.asked[0][1] == 0x8b && named.asked[0][34] == 3
	              && !memcmp(named.asked[0] + 35, "lab", 3),
	      "a machine visited was not named in binary");
	status_onto(&out, 0, FZN_STATUS_OK, NULL);
	bon(&c, &out);
	CHECK(fzn_rpc_visitor_out(&c, "local:ann") == FZN_RPC_OK && out.asked[0][1] == 0x8a && out.asked[0][2] == 9,
	      "a visitor was not put out in binary");

	if (fzn_logins_local_where_row_build(row, sizeof(row), 1u, 8080u, (const uint8_t *)"10.0.0.2", 8u, &row_len) == SITU_OK)
		lrow(&where, row, row_len, fzn_logins_local_message_build_where_row);
	status_onto(&where, 0, FZN_STATUS_OK, NULL);
	bon(&c, &where);
	CHECK(fzn_rpc_visit_where(&c, where_, &inside) == FZN_RPC_OK && !strcmp(where_, "10.0.0.2 8080") && inside
	              && where.asked_len[0] == 2u && !memcmp(where.asked[0], ask_where, 2),
	      "where this machine is was not read in binary as the verb words it");

	if (fzn_logins_local_rule_default_row_build(row, sizeof(row), 2u, 0u, &row_len) == SITU_OK)
		lrow(&dflt, row, row_len, fzn_logins_local_message_build_rule_default_row);
	status_onto(&dflt, 0, FZN_STATUS_OK, NULL);
	bon(&c, &dflt);
	CHECK(fzn_rpc_visit_rule_default_chosen(&c, &from, &chosen) == FZN_RPC_OK && from == FZN_RPC_RULE_FROM_DENY && !chosen
	              && !memcmp(dflt.asked[0], ask_default, 2),
	      "the rules' default was not read in binary, followed and not chosen");
	status_onto(&dset, 0, FZN_STATUS_OK, NULL);
	bon(&c, &dset);
	CHECK(fzn_rpc_visit_rule_default_set(&c, FZN_RPC_RULE_FROM_ALLOW) == FZN_RPC_OK && dset.asked_len[0] == 3u
	              && !memcmp(dset.asked[0], ask_dset, 3),
	      "the rules' default was not chosen in binary");
	status_onto(&rremove, 0, FZN_STATUS_OK, NULL);
	bon(&c, &rremove);
	CHECK(fzn_rpc_visit_rule_remove(&c, "0a1b2c3d") == FZN_RPC_OK && !memcmp(rremove.asked[0], ask_rremove, sizeof(ask_rremove)),
	      "a rule was not removed in binary");
	status_onto(&mremove, 0, FZN_STATUS_OK, NULL);
	bon(&c, &mremove);
	CHECK(fzn_rpc_visit_member_remove(&c, "0a1b2c3d") == FZN_RPC_OK
	              && !memcmp(mremove.asked[0], ask_mremove, sizeof(ask_mremove)),
	      "a group's member was not removed in binary");
	if (fzn_logins_local_id_row_build(row, sizeof(row), (const uint8_t *)"0a1b2c3d", &row_len) == SITU_OK)
		lrow(&madd, row, row_len, fzn_logins_local_message_build_id_row);
	status_onto(&madd, 0, FZN_STATUS_OK, NULL);
	bon(&c, &madd);
	CHECK(fzn_rpc_visit_member_add(&c, "kids", "local:ann", id) == FZN_RPC_OK && !strcmp(id, "0a1b2c3d")
	              && madd.asked[0][1] == 0x93 && madd.asked[0][2] == 4,
	      "a member was not put in a group in binary, its id read back");
}

/* THIS USER'S MACHINES IN BINARY, sec 2001: each call asked in
 * node/machines_local.situ's bytes, its rows read back, a refusal kept in
 * the node's words, and a node of before -- a STATUS malformed first --
 * asked again by its verb. */
static void mrow(struct bscript *s, size_t i, uint8_t *row, uint32_t row_len,
                 situ_err_t (*build)(uint8_t *, uint32_t, uint8_t, const uint8_t *, uint32_t, uint32_t *))
{
	uint8_t m[600];
	uint32_t n = 0;

	if (build(m, sizeof(m), (uint8_t)FZN_CMD_MACHINES, row, row_len, &n) == SITU_OK)
		framed(s, i, m, n);
}

/* WHO THIS IS, as the identity category answers it (sec 2002): the one
 * identity op every call here asks, the machines' own taken out. */
static void mident(struct bscript *s, size_t i, const uint8_t host[32], const uint8_t root[32])
{
	uint8_t row[96], m[200];
	uint32_t row_len = 0, n = 0;

	if (fzn_identity_local_identity_row_build(row, sizeof(row), host, root, &row_len) == SITU_OK
	    && fzn_identity_local_message_build_identity_row(m, sizeof(m), (uint8_t)FZN_CMD_IDENTITY, row, row_len, &n)
	               == SITU_OK)
		framed(s, i, m, n);
}

/* THIS HOST'S OWN HOSTS, as a contact's are asked with no contact named: its
 * own key's first eight bytes, by the identity category (secs 2000, 2002). */
static void test_own_hosts_by_identity(void)
{
	static struct bscript b;
	uint8_t host[32], root[32];
	char hosts[2][17];
	size_t n = 0;

	memset(host, 0x3c, sizeof(host));
	memset(root, 0x5a, sizeof(root));
	mident(&b, 0, host, root);
	status_onto(&b, 0, FZN_STATUS_OK, NULL);
	bon(&c, &b);
	CHECK(fzn_rpc_contact_hosts(&c, "", 0, hosts, 2, &n) == FZN_RPC_OK && n == 1u
	              && !strcmp(hosts[0], "3c3c3c3c3c3c3c3c") && b.asked[0][0] == FZN_CMD_IDENTITY
	              && b.asked[0][1] == FZN_IDENTITY_LOCAL_OP_IDENTITY,
	      "this host's own hosts were not asked by the identity category");
}

struct machines_seen {
	fzn_rpc_alarm_t alarms[2];
	fzn_rpc_lost_t lost[2];
	fzn_rpc_hostup_hold_t holds[2];
	size_t alarm_n, lost_n, hold_n;
};

static void machines_alarm(void *ctx, const fzn_rpc_alarm_t *a)
{
	struct machines_seen *s = ctx;

	if (s->alarm_n < 2u)
		s->alarms[s->alarm_n++] = *a;
}

static void machines_lost(void *ctx, const fzn_rpc_lost_t *l)
{
	struct machines_seen *s = ctx;

	if (s->lost_n < 2u)
		s->lost[s->lost_n++] = *l;
}

static size_t rings_seen;
static fzn_rpc_ring_t ring_last;
static void machines_ring(void *ctx, const fzn_rpc_ring_t *r)
{
	(void)ctx;
	rings_seen += r->state == FZN_RPC_RING_RINGS;
	ring_last = *r;
}

static void machines_hold(void *ctx, const fzn_rpc_hostup_hold_t *h)
{
	struct machines_seen *s = ctx;

	if (s->hold_n < 2u)
		s->holds[s->hold_n++] = *h;
}

static void test_machines_in_binary(void)
{
	static struct bscript alarms, before, mark, refused, losts, holds, who, relay, address, lan, sibling, members;
	static struct script before_text = { { "ok 0 0 0" }, 0, 1, 0, { { 0 } } };
	static const uint8_t ask_alarms[] = { 0x1f, 0x89 };
	static const uint8_t ask_address[] = { 0x1f, 0x8e, 1 };
	static const uint8_t ask_lan[] = { 0x1f, 0x91, 0 };
	static struct machines_seen seen;
	static fzn_rpc_relay_status_resp_t rs;
	static fzn_rpc_addr_observe_resp_t ao;
	static fzn_rpc_lan_discover_resp_t ld;
	static fzn_rpc_group_show_resp_t gm;
	static const char h16[] = "0123456789abcdef";
	uint8_t row[400], key[32], user[32], other[32], ask_mark[2 + 32 + 8 + 1];
	uint32_t row_len = 0;
	fzn_rpc_lost_told_t told;
	char key_hex[65];
	int joined = 0;

	memset(key, 0xab, sizeof(key));
	memset(user, 0x22, sizeof(user));
	memset(other, 0x33, sizeof(other));
	fzn_hex_encode(key, 32, key_hex);

	/* THE ALARMS: two rows, the text raw, then ok. */
	if (fzn_machines_local_alarm_row_build(row, sizeof(row), (const uint8_t *)h16, (const uint8_t *)"disk", 4u,
	                                       (const uint8_t *)"error", 5u, 5u, 9u, (const uint8_t *)"sda, full", 9u, &row_len)
	    == SITU_OK)
		mrow(&alarms, 0, row, row_len, fzn_machines_local_message_build_alarm_row);
	if (fzn_machines_local_alarm_row_build(row, sizeof(row), (const uint8_t *)h16, (const uint8_t *)"mem", 3u,
	                                       (const uint8_t *)"note", 4u, 6u, 0u, NULL, 0u, &row_len)
	    == SITU_OK)
		mrow(&alarms, 0, row, row_len, fzn_machines_local_message_build_alarm_row);
	status_onto(&alarms, 0, FZN_STATUS_OK, NULL);
	bon(&c, &alarms);
	CHECK(fzn_rpc_alarm_list(&c, machines_alarm, &seen) == FZN_RPC_OK && seen.alarm_n == 2u
	              && !strcmp(seen.alarms[0].host, h16) && !strcmp(seen.alarms[0].subject, "disk")
	              && !strcmp(seen.alarms[0].level, "error") && seen.alarms[0].since_s == 5u && seen.alarms[0].seen
	              && !strcmp(seen.alarms[0].text, "sda, full") && !seen.alarms[1].seen && !seen.alarms[1].text[0]
	              && alarms.asked_len[0] == sizeof(ask_alarms) && !memcmp(alarms.asked[0], ask_alarms, sizeof(ask_alarms)),
	      "the alarms were not read in binary, a comma and a space in the text");

	/* WHOM IT IS ABOUT, sec 2198: the one its subject ends with, and else the one that says it. */
	{
		static const struct {
			const char *subject, *about;
			int other;
		} AT[] = {
			{ "fzn.silent.fedcba9876543210", "fedcba9876543210", 1 },
			{ "fzn.version.fedcba9876543210", "fedcba9876543210", 1 },
			{ "fzn.version.part.fedcba9876543210", "fedcba9876543210", 1 },
			{ "fzn.hostup.wake.fedcba9876543210", "fedcba9876543210", 1 },
			{ "fzn.trust.out.fedcba9876543210", "fedcba9876543210", 1 },
			{ "fzn.twin.0123456789abcdef", "0123456789abcdef", 0 },
			{ "fzn.version.old", "0123456789abcdef", 0 },
			{ "fzn.silent.fedcba987654321", "0123456789abcdef", 0 },
			{ "fzn.silent.fedcba98765432100", "0123456789abcdef", 0 },
			{ "fzn.silent.fedcba987654321g", "0123456789abcdef", 0 },
			{ "fzn.contact.twin.fedcba9876543210", "0123456789abcdef", 0 },
			{ "disk.fedcba9876543210", "0123456789abcdef", 0 },
		};
		size_t i;

		for (i = 0; i < sizeof(AT) / sizeof(AT[0]); i++) {
			fzn_rpc_alarm_t a;
			char about[17];

			memset(&a, 0, sizeof(a));
			(void)snprintf(a.host, sizeof(a.host), "%s", h16);
			(void)snprintf(a.subject, sizeof(a.subject), "%s", AT[i].subject);
			CHECK(fzn_rpc_alarm_about(&a, about) == AT[i].other && !strcmp(about, AT[i].about), AT[i].subject);
		}
	}

	/* A NODE OF BEFORE: malformed first, and the verb asked. */
	status_onto(&before, 0, FZN_STATUS_MALFORMED, "not a media channel's asking");
	fzn_rpc_init(&c);
	c.binary_answer = bscripted;
	c.binary_ctx = &before;
	c.answer = scripted;
	c.answer_ctx = &before_text;
	seen.alarm_n = 0;
	CHECK(fzn_rpc_alarm_list(&c, machines_alarm, &seen) == FZN_RPC_OK && seen.alarm_n == 0u
	              && !strcmp(before_text.asked[0], "list alarm 0"),
	      "a node of before was not asked its alarms by the verb");

	/* A MACHINE MARKED LOST: its key, no time, everything kept; what it did read. */
	ask_mark[0] = 0x1f;
	ask_mark[1] = 0x86;
	memcpy(ask_mark + 2, key, 32);
	memset(ask_mark + 34, 0, 9);
	ask_mark[42] = 1;
	if (fzn_machines_local_lost_told_row_build(row, sizeof(row), 2u, 1u, 3u, 4u, 1u, &row_len) == SITU_OK)
		mrow(&mark, 0, row, row_len, fzn_machines_local_message_build_lost_told_row);
	status_onto(&mark, 0, FZN_STATUS_OK, NULL);
	bon(&c, &mark);
	memset(&told, 0, sizeof(told));
	CHECK(fzn_rpc_lost_mark(&c, key_hex, 0, 1, &told) == FZN_RPC_OK && told.marked == 2u && told.left == 1u
	              && told.removals == 3u && told.roots == 4u && told.acting
	              && mark.asked_len[0] == sizeof(ask_mark) && !memcmp(mark.asked[0], ask_mark, sizeof(ask_mark)),
	      "a machine was not marked lost in binary, nothing of it kept");
	status_onto(&refused, 0, FZN_STATUS_ERROR, "that is this device: mark it on your other ones");
	bon(&c, &refused);
	CHECK(fzn_rpc_lost_found(&c, key_hex, &told) == FZN_RPC_ERR_STORAGE_IO && strstr(c.error, "your other ones")
	              && refused.asked[0][1] == 0x87 && refused.asked_len[0] == 34u,
	      "a machine found refused in binary did not keep the node's words");

	if (fzn_machines_local_lost_row_build(row, sizeof(row), key, 77u, 1u, &row_len) == SITU_OK)
		mrow(&losts, 0, row, row_len, fzn_machines_local_message_build_lost_row);
	status_onto(&losts, 0, FZN_STATUS_OK, NULL);
	bon(&c, &losts);
	CHECK(fzn_rpc_lost_list(&c, machines_lost, &seen) == FZN_RPC_OK && seen.lost_n == 1u
	              && !strcmp(seen.lost[0].key, key_hex) && seen.lost[0].at_s == 77u && seen.lost[0].keeps_nothing
	              && losts.asked[0][1] == 0x84,
	      "the machines marked lost were not read in binary");

	/* A DEVICE MADE TO RING, sec 2183: asked by its key, its row read whole. */
	{
		struct bscript start, list, end, bar, old, insist;
		fzn_rpc_ring_t ring;
		struct script old_text = { { "malformed no such thing here" }, 0, 1, 0, { { 0 } } };
		struct script words = { { "ok 0 1 0 there,1f1f000000000000000000000000000000000000000000000000000000000003,"
			                  "unreached,0,lost,59.3293000,-18.0686000,77,ann%27s%20phone",
			                  "ok here,1f1f000000000000000000000000000000000000000000000000000000000003,told,120,-,-,-,0,-",
			                  "ok 0 2 0 here,1f1f000000000000000000000000000000000000000000000000000000000003,barred,0,-,-,-,0,- "
			                  "here,1f1f000000000000000000000000000000000000000000000000000000000004,refused,86400,-,-,-,0,-" },
			                0, 3, 0, { { 0 } } };

		memset(&insist, 0, sizeof(insist));
		memset(&start, 0, sizeof(start));
		memset(&list, 0, sizeof(list));
		memset(&end, 0, sizeof(end));
		memset(&old, 0, sizeof(old));
		if (fzn_machines_local_ring_row_build(row, sizeof(row), 0u, key, 4u, 113u, 1u, 1u, 593293000, -180686000, 77u,
		                                      (const uint8_t *)"phone", 5u, &row_len)
		    == SITU_OK) {
			mrow(&start, 0, row, row_len, fzn_machines_local_message_build_ring_row);
			mrow(&insist, 0, row, row_len, fzn_machines_local_message_build_ring_row);
			mrow(&list, 0, row, row_len, fzn_machines_local_message_build_ring_row);
		}
		status_onto(&start, 0, FZN_STATUS_OK, NULL);
		status_onto(&insist, 0, FZN_STATUS_OK, NULL);
		status_onto(&list, 0, FZN_STATUS_OK, NULL);
		status_onto(&end, 0, FZN_STATUS_OK, NULL);
		status_onto(&end, 1, FZN_STATUS_OK, NULL);
		status_onto(&end, 2, FZN_STATUS_OK, NULL);
		memset(&bar, 0, sizeof(bar));
		status_onto(&bar, 0, FZN_STATUS_OK, NULL);
		status_onto(&bar, 1, FZN_STATUS_OK, NULL);
		status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a machines request");
		bon(&c, &start);
		memset(&ring, 0, sizeof(ring));
		CHECK(fzn_rpc_ring_start(&c, key_hex, &ring) == FZN_RPC_OK && !strcmp(ring.key, key_hex) && !ring.here
		              && ring.state == FZN_RPC_RING_RINGS && ring.left_s == 113u && ring.lost && ring.placed
		              && ring.lat_e7 == 593293000 && ring.lon_e7 == -180686000 && ring.at_s == 77u
		              && !strcmp(ring.name, "phone") && start.asked_len[0] == 34u && start.asked[0][1] == 0x9e
		              && !memcmp(start.asked[0] + 2, key, 32),
		      "a device was not asked to ring by its key, or its row did not read");
		bon(&c, &list);
		rings_seen = 0;
		CHECK(fzn_rpc_ring_list(&c, machines_ring, NULL) == FZN_RPC_OK && rings_seen == 1u && list.asked[0][1] == 0x9c,
		      "what rings was not listed");
		bon(&c, &end);
		CHECK(fzn_rpc_ring_stop(&c, key_hex) == FZN_RPC_OK && end.asked[0][1] == 0x9f && end.asked_len[0] == 34u
		              && fzn_rpc_ring_end(&c) == FZN_RPC_OK && end.asked[1][1] == 0xa0
		              && fzn_rpc_ring_take(&c, 1) == FZN_RPC_OK && end.asked[2][1] == 0xa1 && end.asked[2][2] == 1u,
		      "a ring was not ended, or not taken up");
		/* NO MORE FROM ONE, and again, sec 2194. */
		bon(&c, &bar);
		CHECK(fzn_rpc_ring_bar(&c, key_hex, 1) == FZN_RPC_OK && bar.asked[0][1] == 0xa2 && bar.asked_len[0] == 34u
		              && !memcmp(bar.asked[0] + 2, key, 32) && fzn_rpc_ring_bar(&c, key_hex, 0) == FZN_RPC_OK
		              && bar.asked[1][1] == 0xa3 && fzn_rpc_ring_bar(&c, "ab12", 1) != FZN_RPC_OK,
		      "a device was not refused to make this one ring, or not let again");
		/* AND ONE THAT REFUSES THIS ONE told to let it. */
		bon(&c, &insist);
		CHECK(fzn_rpc_ring_insist(&c, key_hex, &ring) == FZN_RPC_OK && ring.state == FZN_RPC_RING_RINGS && insist.asked_len[0] == 34u
		              && insist.asked[0][1] == 0xa4 && !memcmp(insist.asked[0] + 2, key, 32)
		              && fzn_rpc_ring_insist(&c, "ab12", NULL) != FZN_RPC_OK,
		      "one in charge did not have it let this one");
		bon(&c, &old);
		c.answer = scripted;
		c.answer_ctx = &old_text;
		CHECK(fzn_rpc_ring_start(&c, key_hex, NULL) == FZN_RPC_ERR_UNKNOWN_MSG_TYPE && strstr(c.error, "from before"),
		      "a node from before was not said to be one");
		on(&c, &words);
		memset(&ring_last, 0, sizeof(ring_last));
		CHECK(fzn_rpc_ring_list(&c, machines_ring, NULL) == FZN_RPC_OK && !strcmp(words.asked[0], "list ring 0")
		              && ring_last.state == FZN_RPC_RING_UNREACHED && !ring_last.here && ring_last.lost && ring_last.placed
		              && ring_last.lat_e7 == 593293000 && ring_last.lon_e7 == -180686000 && ring_last.at_s == 77u
		              && !strcmp(ring_last.name, "ann's phone"),
		      "what rings was not read of a node asked in words");
		CHECK(fzn_rpc_ring_start(&c, key_hex, &ring) == FZN_RPC_OK && !strncmp(words.asked[1], "add ring ", 9)
		              && ring.here && ring.state == FZN_RPC_RING_TOLD && ring.left_s == 120u && !ring.lost && !ring.placed
		              && !ring.name[0],
		      "a row with nothing held did not read");
		CHECK(fzn_rpc_ring_list(&c, machines_ring, NULL) == FZN_RPC_OK && ring_last.here && ring_last.state == FZN_RPC_RING_REFUSED
		              && ring_last.left_s == 86400u,
		      "one refused a day did not read whole");
		CHECK(fzn_rpc_ring_start(&c, "ab12", NULL) != FZN_RPC_OK, "a key cut short was asked");
		/* THE NUMBERS ARE THE NODE'S. */
		CHECK(FZN_RPC_RING_ASKING == (int)FZN_RING_ASKING && FZN_RPC_RING_RINGS == (int)FZN_RING_RINGS
		              && FZN_RPC_RING_SILENT == (int)FZN_RING_SILENT && FZN_RPC_RING_ENDED == (int)FZN_RING_ENDED
		              && FZN_RPC_RING_UNREACHED == (int)FZN_RING_UNREACHED && FZN_RPC_RING_REFUSED == (int)FZN_RING_REFUSED
		              && FZN_RPC_RING_BARRED == (int)FZN_RING_BARRED && FZN_RING_STATES == FZN_RING_BARRED + 1,
		      "the states of a ring are numbered otherwise here than in the node");
	}

	if (fzn_machines_local_hostup_row_build(row, sizeof(row), (const uint8_t *)h16, (const uint8_t *)"fedcba9876543210",
	                                        (const uint8_t *)"backup", 6u, 100u, 60u, 0u, 160u, &row_len)
	    == SITU_OK)
		mrow(&holds, 0, row, row_len, fzn_machines_local_message_build_hostup_row);
	status_onto(&holds, 0, FZN_STATUS_OK, NULL);
	bon(&c, &holds);
	CHECK(fzn_rpc_hostup_list(&c, machines_hold, &seen) == FZN_RPC_OK && seen.hold_n == 1u
	              && !strcmp(seen.holds[0].target, h16) && !strcmp(seen.holds[0].holder, "fedcba9876543210")
	              && !strcmp(seen.holds[0].tag, "backup") && seen.holds[0].from_s == 100u && seen.holds[0].for_s == 60u
	              && !seen.holds[0].every_s && seen.holds[0].until_s == 160u && holds.asked[0][1] == 0x82,
	      "the holds were not read in binary");

	/* WHO THIS IS: the user's key, another than before, is joined. */
	mident(&who, 0, key, user);
	status_onto(&who, 0, FZN_STATUS_OK, NULL);
	bon(&c, &who);
	CHECK(fzn_rpc_device_joined(&c, other, &joined) == FZN_RPC_OK && joined == 1 && who.asked_len[0] == 2u
	              && who.asked[0][0] == FZN_CMD_IDENTITY && who.asked[0][1] == 0x80,
	      "who this is was not read in binary for a device joining");

	if (fzn_machines_local_relay_row_build(row, sizeof(row), 1u, 4096u, 3600u, &row_len) == SITU_OK)
		mrow(&relay, 0, row, row_len, fzn_machines_local_message_build_relay_row);
	if (fzn_machines_local_relay_peer_row_build(row, sizeof(row), (const uint8_t *)"ab12", 4u, 10u, 2u, &row_len) == SITU_OK)
		mrow(&relay, 0, row, row_len, fzn_machines_local_message_build_relay_peer_row);
	status_onto(&relay, 0, FZN_STATUS_OK, NULL);
	bon(&c, &relay);
	CHECK(fzn_rpc_relay_status(&c, &rs) == FZN_RPC_OK && rs.enabled && rs.quota_bytes == 4096u && rs.window_s == 3600u
	              && rs.count == 1u && rs.entries[0].peer_len == 4u && !memcmp(rs.entries[0].peer, "ab12", 4)
	              && rs.entries[0].bytes_used == 10u && rs.entries[0].refused == 2u && relay.asked[0][1] == 0x8b,
	      "what this host relays was not read in binary");

	if (fzn_machines_local_address_head_row_build(row, sizeof(row), 3u, 2u, &row_len) == SITU_OK)
		mrow(&address, 0, row, row_len, fzn_machines_local_message_build_address_head_row);
	if (fzn_machines_local_address_row_build(row, sizeof(row), (const uint8_t *)h16, 16u, (const uint8_t *)"10.0.0.2", 8u,
	                                         8080u, 7u, &row_len)
	    == SITU_OK)
		mrow(&address, 0, row, row_len, fzn_machines_local_message_build_address_row);
	status_onto(&address, 0, FZN_STATUS_OK, NULL);
	bon(&c, &address);
	CHECK(fzn_rpc_addr_observe(&c, 1, &ao) == FZN_RPC_OK && ao.probes_sent == 3u && ao.agree == 2u && ao.count == 1u
	              && !strcmp(ao.entries[0].address, "10.0.0.2:8080") && ao.entries[0].reporter_len == 16u
	              && ao.entries[0].observed_at == 7u && address.asked_len[0] == sizeof(ask_address)
	              && !memcmp(address.asked[0], ask_address, sizeof(ask_address)),
	      "the addresses others see were not asked anew and read in binary");

	if (fzn_machines_local_lan_head_row_build(row, sizeof(row), 1u, &row_len) == SITU_OK)
		mrow(&lan, 0, row, row_len, fzn_machines_local_message_build_lan_head_row);
	if (fzn_machines_local_lan_row_build(row, sizeof(row), key, (const uint8_t *)"10.0.0.3", 8u, 4000u, 9u, &row_len)
	    == SITU_OK)
		mrow(&lan, 0, row, row_len, fzn_machines_local_message_build_lan_row);
	status_onto(&lan, 0, FZN_STATUS_OK, NULL);
	bon(&c, &lan);
	CHECK(fzn_rpc_lan_discover(&c, 0, &ld) == FZN_RPC_OK && !ld.probed && ld.count == 1u
	              && !strcmp(ld.entries[0].address, "10.0.0.3:4000") && !memcmp(ld.entries[0].host_pubkey, key, 32)
	              && ld.entries[0].seen_at == 9u && lan.asked_len[0] == sizeof(ask_lan)
	              && !memcmp(lan.asked[0], ask_lan, sizeof(ask_lan)),
	      "the hosts heard on this network were not read in binary, a probe not asked said as none");

	/* A SIBLING'S ADDRESS: found among the siblings, then set by its key. */
	{
		uint8_t m[300];
		uint32_t n = 0;

		if (fzn_members_local_sibling_row_build(row, sizeof(row), key, 1u, 0u, 0u, NULL, 0u, (const uint8_t *)"nas", 3u,
		                                        &row_len)
		            == SITU_OK
		    && fzn_members_local_message_build_sibling_row(m, sizeof(m), (uint8_t)FZN_CMD_MEMBERS, row, row_len, &n)
		               == SITU_OK)
			framed(&sibling, 0, m, n);
		status_onto(&sibling, 0, FZN_STATUS_OK, NULL);
		status_onto(&sibling, 1, FZN_STATUS_OK, NULL);
		bon(&c, &sibling);
		CHECK(fzn_rpc_sibling_set_address(&c, "nas", 3, "10.0.0.4:4000", 13) == FZN_RPC_OK
		              && sibling.asked[1][0] == 0x1f && sibling.asked[1][1] == 0x94
		              && !memcmp(sibling.asked[1] + 2, key, 32) && sibling.asked[1][34] == 8
		              && !memcmp(sibling.asked[1] + 35, "10.0.0.4", 8) && sibling.asked[1][43] == 0x0f
		              && sibling.asked[1][44] == 0xa0 && sibling.asked_len[1] == 45u,
		      "a sibling's address was not set in binary by its key");
		/* AND OF THE ONE WITH THIS KEY, whatever others are named: nobody is looked for by a name. */
		memset(&sibling, 0, sizeof(sibling));
		status_onto(&sibling, 0, FZN_STATUS_OK, NULL);
		bon(&c, &sibling);
		CHECK(fzn_rpc_host_set_address(&c, key, "10.0.0.4:4000", 13) == FZN_RPC_OK && sibling.asked[0][0] == 0x1f
		              && sibling.asked[0][1] == 0x94 && !memcmp(sibling.asked[0] + 2, key, 32) && sibling.asked_len[0] == 45u
		              && fzn_rpc_host_set_address(&c, key, "10.0.0.4", 8) != FZN_RPC_OK,
		      "an address was not set of the host with this key");

		/* A GROUP'S MEMBERS BY ITS NAME: who this is, the group's id by the
		 * listing, then its roster. */
		mident(&members, 0, key, user);
		status_onto(&members, 0, FZN_STATUS_OK, NULL);
		if (fzn_groups_local_row_build(row, sizeof(row), other, 2u, 1u, 0u, (const uint8_t *)"kids", 4u, &row_len) == SITU_OK
		    && fzn_groups_local_message_build_row(m, sizeof(m), (uint8_t)FZN_CMD_GROUPS, row, row_len, &n) == SITU_OK)
			framed(&members, 1, m, n);
		status_onto(&members, 1, FZN_STATUS_OK, NULL);
		if (fzn_groups_local_member_row_build(row, sizeof(row), user, 1u, NULL, 0u, &row_len) == SITU_OK
		    && fzn_groups_local_message_build_member_row(m, sizeof(m), (uint8_t)FZN_CMD_GROUPS, row, row_len, &n)
		               == SITU_OK)
			framed(&members, 2, m, n);
		status_onto(&members, 2, FZN_STATUS_OK, NULL);
		bon(&c, &members);
		CHECK(fzn_rpc_group_members(&c, "kids", 4, &gm) == FZN_RPC_OK && gm.member_count == 1u && gm.is_admin
		              && !memcmp(gm.members[0].root_pubkey, user, 32) && gm.group_name_len == 4u
		              && members.asked[0][0] == FZN_CMD_IDENTITY && members.asked[2][0] == FZN_CMD_GROUPS
		              && !memcmp(members.asked[2] + 2, other, 32),
		      "a group's members by its name were not read in binary");
	}
}

/* MORE OF THE LOGINS, AND THE ESTATE'S RULES, IN BINARY, sec 1974: each
 * call asked in node/logins_local.situ's bytes and its rows read back, and
 * a node of before -- a STATUS malformed first -- asked by its verb. */
static struct rules_read more_rules;
static int more_members;

static void more_rule_seen(void *ctx, const fzn_rpc_visit_rule_t *r)
{
	(void)ctx;
	if (more_rules.n < sizeof(more_rules.rows) / sizeof(more_rules.rows[0]))
		more_rules.rows[more_rules.n++] = *r;
}

static void more_member_seen(void *ctx, const fzn_rpc_visit_member_t *m)
{
	(void)ctx;
	more_members += !strcmp(m->group, "kids") && !strcmp(m->who, "local:a,b c") && !strcmp(m->id, "0a1b2c3d");
}

/* A NODE OF BEFORE: malformed to the binary request, `reply` to its verb. */
static void more_before(struct bscript *b, struct script *s)
{
	status_onto(b, 0, FZN_STATUS_MALFORMED, "not a logins request");
	fzn_rpc_init(&c);
	c.binary_answer = bscripted;
	c.binary_ctx = b;
	c.answer = scripted;
	c.answer_ctx = s;
}

static void test_logins_more_in_binary(void)
{
	static struct bscript certs, cset, cout, auths, grant, ask, busy, form, who, why, rules, radd, members;
	static struct bscript b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12;
	static const uint8_t ask_certs[] = { 0x1e, 0x96 };
	static const uint8_t ask_auths[] = { 0x1e, 0x9a, 4, 'm', 'a', 'i', 'l' };
	static const uint8_t ask_form[] = { 0x1e, 0x9f, 4, 'm', 'a', 'i', 'l', 6, 'm', 's', 'c', 'h', 'a', 'p', 1 };
	static const uint8_t ask_why[] = { 0x1e, 0xa2, 12, 'l', 'o', 'g', 'i', 'n', ':', 'a', 'l', ' ', 'i', 'c', 'e',
		                           6, 'o', 'b', 'j', 'e', 'c', 't' };
	fzn_rpc_login_certificate_t crow[2];
	fzn_rpc_login_authority_t arow[2];
	fzn_rpc_visit_why_t w;
	fzn_rpc_visit_rule_t r;
	uint8_t row[400], sha[32], key[32];
	uint32_t row_len = 0;
	size_t count = 0;
	char principal[114], id[9], words[128];
	int all = 0, admit = 9;

	memset(sha, 0xab, sizeof(sha));
	memset(key, 0xcd, sizeof(key));

	/* THE CERTIFICATES, a label and none, and room for one of two kept to it. */
	if (fzn_logins_local_certificate_row_build(row, sizeof(row), (const uint8_t *)"local:ann", 9u, sha,
	                                           (const uint8_t *)"phone", 5u, &row_len)
	    == SITU_OK)
		lrow(&certs, row, row_len, fzn_logins_local_message_build_certificate_row);
	if (fzn_logins_local_certificate_row_build(row, sizeof(row), (const uint8_t *)"local:a b", 9u, key, NULL, 0u, &row_len)
	    == SITU_OK)
		lrow(&certs, row, row_len, fzn_logins_local_message_build_certificate_row);
	status_onto(&certs, 0, FZN_STATUS_OK, NULL);
	bon(&c, &certs);
	CHECK(fzn_rpc_login_certificates(&c, crow, 1, &count) == FZN_RPC_OK && count == 1u
	              && !strcmp(crow[0].principal, "local:ann") && crow[0].sha256[31] == 0xab && !strcmp(crow[0].label, "phone")
	              && certs.asked_len[0] == 2u && !memcmp(certs.asked[0], ask_certs, 2),
	      "the certificates were not read in binary, to the room there was");

	status_onto(&cset, 0, FZN_STATUS_OK, NULL);
	bon(&c, &cset);
	CHECK(fzn_rpc_login_certificate_set(&c, "local:ann", sha, "phone") == FZN_RPC_OK && cset.asked[0][1] == 0x98
	              && cset.asked[0][2] == 9 && cset.asked[0][12] == 0xab && cset.asked[0][44] == 5
	              && cset.asked_len[0] == 50u,
	      "whose a certificate is was not set in binary");
	status_onto(&cout, 0, FZN_STATUS_DENIED, "the logins are this host's user's");
	bon(&c, &cout);
	CHECK(fzn_rpc_login_certificate_remove(&c, sha) == FZN_RPC_ERR_NOT_AUTHORIZED && cout.asked[0][1] == 0x99
	              && cout.asked_len[0] == 34u && strstr(c.error, "this host's user's"),
	      "a certificate's removal refused in binary did not keep the node's words");

	/* THE AUTHORITIES, every one counted and the first `cap` written. */
	if (fzn_logins_local_authority_row_build(row, sizeof(row), key, 1u, &row_len) == SITU_OK)
		lrow(&auths, row, row_len, fzn_logins_local_message_build_authority_row);
	if (fzn_logins_local_authority_row_build(row, sizeof(row), sha, 3u, &row_len) == SITU_OK)
		lrow(&auths, row, row_len, fzn_logins_local_message_build_authority_row);
	status_onto(&auths, 0, FZN_STATUS_OK, NULL);
	bon(&c, &auths);
	memset(arow, 0, sizeof(arow));
	CHECK(fzn_rpc_login_authorities(&c, "mail", arow, 1, &count) == FZN_RPC_ERR_BUFFER_TOO_SMALL && count == 2u
	              && arow[0].how == FZN_RPC_LOGIN_HERE && arow[0].host[0] == 0xcd && !arow[1].how
	              && auths.asked_len[0] == sizeof(ask_auths) && !memcmp(auths.asked[0], ask_auths, sizeof(ask_auths)),
	      "room for one of two authorities in binary said nothing, or wrote past it");

	status_onto(&grant, 0, FZN_STATUS_OK, NULL);
	bon(&c, &grant);
	CHECK(fzn_rpc_login_grant(&c, "mail", key, 1) == FZN_RPC_OK && grant.asked[0][1] == 0x9c && grant.asked[0][7] == 0xcd
	              && grant.asked[0][39] == 1 && grant.asked_len[0] == 40u,
	      "a host was not made an authority in binary");

	/* A PASSWORD TRIED: refused with the node's reason, and busy. */
	if (fzn_logins_local_login_answer_build(row, sizeof(row), 0u, 0u, (const uint8_t *)"no such login", 13u, &row_len)
	    == SITU_OK)
		lrow(&ask, row, row_len, fzn_logins_local_message_build_login_answer);
	status_onto(&ask, 0, FZN_STATUS_OK, NULL);
	bon(&c, &ask);
	CHECK(fzn_rpc_login_ask(&c, "mail", "local:ann", "pw", &admit, words, sizeof(words)) == FZN_RPC_OK && admit == 0
	              && !strcmp(words, "no such login") && ask.asked[0][1] == 0x9d && ask.asked[0][17] == 2,
	      "a password refused in binary was not read with its reason");
	if (fzn_logins_local_login_answer_build(row, sizeof(row), 2u, 30u, NULL, 0u, &row_len) == SITU_OK)
		lrow(&busy, row, row_len, fzn_logins_local_message_build_login_answer);
	status_onto(&busy, 0, FZN_STATUS_OK, NULL);
	bon(&c, &busy);
	CHECK(fzn_rpc_login_ask(&c, "mail", "local:ann", "pw", &admit, words, sizeof(words)) == FZN_RPC_OK && admit == -1
	              && strstr(words, "in 30 s"),
	      "a busy door in binary was not said with when to ask again");

	status_onto(&form, 0, FZN_STATUS_OK, NULL);
	bon(&c, &form);
	CHECK(fzn_rpc_login_form_set(&c, "mail", "mschap", 1) == FZN_RPC_OK && form.asked_len[0] == sizeof(ask_form)
	              && !memcmp(form.asked[0], ask_form, sizeof(ask_form)),
	      "a form of proof was not taken in binary, the node left to read and write the setting");

	if (fzn_logins_local_visit_who_row_build(row, sizeof(row), (const uint8_t *)"local:a b", 9u, 1u, &row_len) == SITU_OK)
		lrow(&who, row, row_len, fzn_logins_local_message_build_visit_who_row);
	status_onto(&who, 0, FZN_STATUS_OK, NULL);
	bon(&c, &who);
	CHECK(fzn_rpc_visit_who(&c, principal, &all) == FZN_RPC_OK && !strcmp(principal, "local:a b") && all == 1
	              && who.asked_len[0] == 2u && who.asked[0][1] == 0xa0,
	      "who this client visits as was not read in binary");

	if (fzn_logins_local_why_row_build(row, sizeof(row), 2u, (const uint8_t *)"89abcdef", 8u, NULL, 0u, 0u, 1u, &row_len)
	    == SITU_OK)
		lrow(&why, row, row_len, fzn_logins_local_message_build_why_row);
	status_onto(&why, 0, FZN_STATUS_OK, NULL);
	bon(&c, &why);
	CHECK(fzn_rpc_visit_why(&c, "login:al ice", "object", &w) == FZN_RPC_OK && w.level == FZN_RPC_RULE_USE
	              && !strcmp(w.rule, "89abcdef") && !w.by[0] && !w.open && w.login && why.asked_len[0] == sizeof(ask_why)
	              && !memcmp(why.asked[0], ask_why, sizeof(ask_why)),
	      "why somebody may was not read in binary, the name raw");

	/* THE RULES: an exception for two machines until a time, and one for all. */
	if (fzn_logins_local_rule_row_build(row, sizeof(row), (const uint8_t *)"0a1b2c3d", 2u, 1u, (const uint8_t *)"object", 6u,
	                                    (const uint8_t *)"0123456789abcdeffedcba9876543210", 32u, 1796774400ull,
	                                    (const uint8_t *)"login:a,b c", 11u, &row_len)
	    == SITU_OK)
		lrow(&rules, row, row_len, fzn_logins_local_message_build_rule_row);
	if (fzn_logins_local_rule_row_build(row, sizeof(row), (const uint8_t *)"01234567", 3u, 0u, NULL, 0u, NULL, 0u, 0u,
	                                    (const uint8_t *)"machine:all", 11u, &row_len)
	    == SITU_OK)
		lrow(&rules, row, row_len, fzn_logins_local_message_build_rule_row);
	status_onto(&rules, 0, FZN_STATUS_OK, NULL);
	bon(&c, &rules);
	more_rules.n = 0;
	CHECK(fzn_rpc_visit_rules(&c, more_rule_seen, NULL) == FZN_RPC_OK && more_rules.n == 2u
	              && rules.asked_len[0] == 2u && rules.asked[0][1] == 0xa4,
	      "the rules were not read in binary");
	CHECK(!strcmp(more_rules.rows[0].id, "0a1b2c3d") && more_rules.rows[0].level == FZN_RPC_RULE_USE
	              && more_rules.rows[0].still && !strcmp(more_rules.rows[0].what, "object")
	              && more_rules.rows[0].machine_count == 2u && !strcmp(more_rules.rows[0].machines[1], "fedcba9876543210")
	              && more_rules.rows[0].until_s == 1796774400ull && !strcmp(more_rules.rows[0].who, "login:a,b c")
	              && more_rules.rows[1].level == FZN_RPC_RULE_MANAGE && !more_rules.rows[1].machine_count
	              && !more_rules.rows[1].what[0] && !strcmp(more_rules.rows[1].who, "machine:all"),
	      "a rule read in binary was read as something else");

	if (fzn_logins_local_id_row_build(row, sizeof(row), (const uint8_t *)"0a1b2c3d", &row_len) == SITU_OK)
		lrow(&radd, row, row_len, fzn_logins_local_message_build_id_row);
	status_onto(&radd, 0, FZN_STATUS_OK, NULL);
	bon(&c, &radd);
	r = more_rules.rows[0];
	CHECK(fzn_rpc_visit_rule_add(&c, &r, id) == FZN_RPC_OK && !strcmp(id, "0a1b2c3d") && radd.asked[0][1] == 0xa6
	              && radd.asked[0][2] == 2 && radd.asked[0][3] == 1 && radd.asked[0][4] == 6 && radd.asked[0][11] == 32
	              && !memcmp(radd.asked[0] + 12, "0123456789abcdef", 16),
	      "a rule was not made in binary, its id read back");

	if (fzn_logins_local_member_row_build(row, sizeof(row), (const uint8_t *)"0a1b2c3d", (const uint8_t *)"kids", 4u,
	                                      (const uint8_t *)"local:a,b c", 11u, &row_len)
	    == SITU_OK)
		lrow(&members, row, row_len, fzn_logins_local_message_build_member_row);
	status_onto(&members, 0, FZN_STATUS_OK, NULL);
	bon(&c, &members);
	more_members = 0;
	CHECK(fzn_rpc_visit_members(&c, more_member_seen, NULL) == FZN_RPC_OK && more_members == 1
	              && members.asked[0][1] == 0xa7,
	      "the groups' members were not read in binary");

	/* EACH OF A NODE OF BEFORE, asked by its verb and read as before. */
	{
		struct script t1 = { { "ok 0 1 0 local:ann," ID_A ",-" }, 0, 1, 0, { { 0 } } };
		struct script t2 = { { "ok" }, 0, 1, 0, { { 0 } } };
		struct script t3 = { { "ok" }, 0, 1, 0, { { 0 } } };
		struct script t4 = { { "ok 1 " ID_A ",answers" }, 0, 1, 0, { { 0 } } };
		struct script t5 = { { "ok h1" }, 0, 1, 0, { { 0 } } };
		struct script t6 = { { "ok refuse no%20way" }, 0, 1, 0, { { 0 } } };
		struct script t7 = { { "ok absent", "ok" }, 0, 2, 0, { { 0 } } };
		struct script t8 = { { "ok local:a%20b x admin" }, 0, 1, 0, { { 0 } } };
		struct script t9 = { { "ok look visit/admin open -" }, 0, 1, 0, { { 0 } } };
		struct script t10 = { { "ok 0 1 0 01234567,still-use,everything,all,0,login:a" }, 0, 1, 0, { { 0 } } };
		struct script t11 = { { "ok 89abcdef" }, 0, 1, 0, { { 0 } } };
		struct script t12 = { { "ok 0 1 0 0a1b2c3d,kids,local:a%2Cb%20c" }, 0, 1, 0, { { 0 } } };

		more_before(&b1, &t1);
		CHECK(fzn_rpc_login_certificates(&c, crow, 2, &count) == FZN_RPC_OK && count == 1u && !crow[0].label[0]
		              && !strcmp(t1.asked[0], "list login-certificate"),
		      "a node of before was not asked its certificates by the verb");
		more_before(&b2, &t2);
		CHECK(fzn_rpc_login_certificate_set(&c, "local:ann", sha, NULL) == FZN_RPC_OK
		              && !strncmp(t2.asked[0], "set login-certificate local:ann abab", 36),
		      "a node of before was not asked to set a certificate by the verb");
		more_before(&b3, &t3);
		CHECK(fzn_rpc_login_certificate_remove(&c, sha) == FZN_RPC_OK
		              && !strncmp(t3.asked[0], "remove login-certificate abab", 29),
		      "a node of before was not asked to remove a certificate by the verb");
		more_before(&b4, &t4);
		CHECK(fzn_rpc_login_authorities(&c, "mail", arow, 2, &count) == FZN_RPC_OK && count == 1u
		              && arow[0].how == FZN_RPC_LOGIN_ANSWERS && !strcmp(t4.asked[0], "list login-authority mail"),
		      "a node of before was not asked its authorities by the verb");
		more_before(&b5, &t5);
		CHECK(fzn_rpc_login_grant(&c, "mail", key, 0) == FZN_RPC_OK && !strncmp(t5.asked[0], "grant login mail cdcd", 21),
		      "a node of before was not asked a grant by the verb");
		more_before(&b6, &t6);
		CHECK(fzn_rpc_login_ask(&c, "mail", "local:ann", "pw", &admit, words, sizeof(words)) == FZN_RPC_OK && !admit
		              && !strcmp(words, "no way") && !strcmp(t6.asked[0], "ask login mail password local:ann pw"),
		      "a node of before was not asked a password by the verb");
		more_before(&b7, &t7);
		status_onto(&b7, 1, FZN_STATUS_MALFORMED, "not a logins request"); /* the forms read, sec 2001 */
		CHECK(fzn_rpc_login_form_set(&c, "mail", "mschap", 1) == FZN_RPC_OK
		              && !strcmp(t7.asked[1], "set setting estate auth/method/mail mschap"),
		      "a node of before was not asked to take a form by the setting");
		more_before(&b8, &t8);
		CHECK(fzn_rpc_visit_who(&c, principal, &all) == FZN_RPC_OK && !strcmp(principal, "local:a b") && all
		              && !strcmp(t8.asked[0], "get visit"),
		      "a node of before was not asked who visits by the verb");
		more_before(&b9, &t9);
		CHECK(fzn_rpc_visit_why(&c, "login:a", NULL, &w) == FZN_RPC_OK && w.level == FZN_RPC_RULE_LOOK
		              && !strcmp(w.by, "visit/admin") && w.open && !w.login && !strcmp(t9.asked[0], "get rule login:a"),
		      "a node of before was not asked why by the verb");
		more_before(&b10, &t10);
		more_rules.n = 0;
		CHECK(fzn_rpc_visit_rules(&c, more_rule_seen, NULL) == FZN_RPC_OK && more_rules.n == 1u && more_rules.rows[0].still
		              && !strcmp(t10.asked[0], "list rule 0"),
		      "a node of before was not asked its rules by the verb");
		more_before(&b11, &t11);
		r = more_rules.rows[0];
		CHECK(fzn_rpc_visit_rule_add(&c, &r, id) == FZN_RPC_OK && !strcmp(id, "89abcdef")
		              && !strcmp(t11.asked[0], "add rule still use everything all login:a"),
		      "a node of before was not asked to make a rule by the verb");
		more_before(&b12, &t12);
		more_members = 0;
		CHECK(fzn_rpc_visit_members(&c, more_member_seen, NULL) == FZN_RPC_OK && more_members == 1
		              && !strcmp(t12.asked[0], "list rule member 0"),
		      "a node of before was not asked the groups' members by the verb");
	}
}

/* THE RULES AS TEXT, sec 1959: read in binary as fzn_rpc_rules reads them,
 * a line each. */
static void test_retention_list_in_binary(void)
{
	static struct bscript rules;
	uint8_t row[300], m[320];
	uint32_t row_len = 0, n = 0;
	char text[128];
	size_t len = 0;

	if (fzn_settings_local_rule_row_build(row, sizeof(row), (const uint8_t *)"prune * age 30d", 15u, &row_len) == SITU_OK
	    && fzn_settings_local_message_build_rule_row(m, sizeof(m), (uint8_t)FZN_CMD_SETTINGS, row, row_len, &n) == SITU_OK) {
		framed(&rules, 0, m, n);
		framed(&rules, 0, m, n);
	}
	status_onto(&rules, 0, FZN_STATUS_OK, NULL);
	bon(&c, &rules);
	CHECK(fzn_rpc_retention_list(&c, text, sizeof(text), &len) == FZN_RPC_OK
	              && !strcmp(text, "prune * age 30d\nprune * age 30d\n") && len == 32u && rules.asked[0][0] == 0x18
	              && rules.asked[0][1] == 0x82 && rules.asked[0][2] == 0,
	      "this host's retention rules were not read in binary, a line each");
}

/* THE ESTATE'S GOVERNANCE, TYPED, sec 1261: each listing read as the node
 * words it -- roots with the one acted as, votes with who cast them and
 * whether withdrawn, a re-key's two keys, a staged change, a vote on a
 * host's setting, the profiles -- and an act's line as the node reads it. */
static void test_governance_typed(void)
{
	static struct script roots = { { "ok 2 2 " ID_A ",acting " ID_B ",fallback" }, 0, 1, 0, { { 0 } } };
	static struct script votes = { { "ok 2 2 " ID_B "," ID_A ",standing " ID_B "," ID_A ",withdrawn" }, 0, 1, 0,
		                       { { 0 } } };
	static struct script rekeys = { { "ok 1 0 " ID_A ">" ID_B ",confirmed" }, 0, 1, 0, { { 0 } } };
	static struct script staged = { { "ok 1 tok1,1700000000,setting,with,commas" }, 0, 1, 0, { { 0 } } };
	static struct script svotes = { { "ok 0 1 0 " ID_A ",vote/abcd/net/x,5,on%20air" }, 0, 1, 0, { { 0 } } };
	static struct script presets = { { "ok standard", "ok 2 standard lean" }, 0, 2, 0, { { 0 } } };
	static struct script quorum = { { "ok 3" }, 0, 1, 0, { { 0 } } };
	static fzn_rpc_roots_t r;
	static fzn_rpc_votes_t v;
	static fzn_rpc_successions_t s;
	static fzn_rpc_staged_t g;
	static fzn_rpc_setting_votes_t sv;
	static fzn_rpc_presets_t p;

	on(&c, &roots);
	CHECK(fzn_rpc_roots(&c, &r) == FZN_RPC_OK && r.k == 2u && r.count == 2u && r.root[0].acting && !r.root[1].acting
	              && strcmp(r.root[1].key, ID_B) == 0 && !strcmp(roots.asked[0], "list root")
	              && !r.root[0].fallback && r.root[1].fallback,
	      "the roots were not read with k, the one this host acts as and the fallback");
	CHECK(!r.more, "all those in charge read, and said to be more");
	{
		static struct script cut = { { "ok 2 3 " ID_A ",acting " ID_B }, 0, 1, 0, { { 0 } } };

		on(&c, &cut);
		CHECK(fzn_rpc_roots(&c, &r) == FZN_RPC_OK && r.count == 2u && r.more,
		      "a reply that stopped before the last of those in charge was read as all of them");
	}
	{
		/* k AND WHAT TO OFFER, sec 1937: with one fewer in charge too, and from a node of
		 * before that does not say it, what it offers now. */
		static struct script tk = { { "ok 2 3 2 1", "ok 2 3 2" }, 0, 2, 0, { { 0 } } };
		unsigned k = 0, offered = 0, fewer = 9;
		size_t members = 0;

		on(&c, &tk);
		CHECK(fzn_rpc_trusted_k(&c, &k, &members, &offered, &fewer) == FZN_RPC_OK && k == 2u && members == 3u && offered == 2u
		              && fewer == 1u && !strcmp(tk.asked[0], "get trusted-k"),
		      "k and the lower one to offer beside a removal were not read");
		CHECK(fzn_rpc_trusted_k(&c, &k, &members, &offered, &fewer) == FZN_RPC_OK && fewer == 2u,
		      "a node of before was not read as offering what it offers now");
	}
	on(&c, &votes);
	CHECK(fzn_rpc_votes(&c, &v) == FZN_RPC_OK && v.count == 2u && !v.vote[0].withdrawn && v.vote[1].withdrawn
	              && strcmp(v.vote[0].voter, ID_A) == 0,
	      "the votes were not read with their voters, a withdrawn one said so");
	on(&c, &rekeys);
	CHECK(fzn_rpc_successions(&c, &s) == FZN_RPC_OK && s.count == 1u && strcmp(s.rekey[0].new_key, ID_B) == 0
	              && strcmp(s.rekey[0].state, "confirmed") == 0,
	      "a re-key was not read as its two keys and its state");
	on(&c, &staged);
	CHECK(fzn_rpc_staged(&c, &g) == FZN_RPC_OK && g.count == 1u && strcmp(g.change[0].token, "tok1") == 0
	              && strcmp(g.change[0].key, "setting,with,commas") == 0,
	      "a staged change was not read, its key taking the rest");
	on(&c, &svotes);
	CHECK(fzn_rpc_setting_votes(&c, &sv) == FZN_RPC_OK && sv.count == 1u && sv.vote[0].version == 5u
	              && strcmp(sv.vote[0].cell, "vote/abcd/net/x") == 0 && !strcmp(svotes.asked[0], "list record under vote/ 0"),
	      "a vote on a host's setting was not read, paged from 0");
	on(&c, &presets);
	CHECK(fzn_rpc_presets(&c, &p) == FZN_RPC_OK && strcmp(p.current, "standard") == 0 && p.count == 2u
	              && strcmp(p.choice[1], "lean") == 0,
	      "the profile in force and the choices were not read");
	on(&c, &quorum);
	CHECK(fzn_rpc_quorum_set(&c, 3u) == FZN_RPC_OK && !strcmp(quorum.asked[0], "set quorum 3"),
	      "k was not set by the node's own line");
}

/* THE RETENTION RULES IN BINARY, sec 1258: the estate's asked by its scope,
 * each row read in its words; one added for the estate, the request's
 * bytes as sent; a refusal in the node's words; and the old call for this
 * host's rules the same request with scope 0. */
static void test_rules_in_binary(void)
{
	static struct bscript held, added, refused, old;
	static fzn_rpc_rules_t out;
	static const char *const RULES[] = { "prune * age 30d", "keep messages count 500" };
	uint8_t row[300], m[320];
	uint32_t row_len = 0, n = 0;
	size_t i;

	for (i = 0; i < 2u; i++)
		if (fzn_settings_local_rule_row_build(row, sizeof(row), (const uint8_t *)RULES[i], (uint32_t)strlen(RULES[i]),
		                                      &row_len)
		            == SITU_OK
		    && fzn_settings_local_message_build_rule_row(m, sizeof(m), (uint8_t)FZN_CMD_SETTINGS, row, row_len, &n)
		               == SITU_OK)
			framed(&held, 0, m, n);
	status_onto(&held, 0, FZN_STATUS_OK, NULL);
	bon(&c, &held);
	CHECK(fzn_rpc_rules(&c, 1, &out) == FZN_RPC_OK && out.count == 2u && strcmp(out.rule[1], RULES[1]) == 0
	              && !out.overflow && held.asked[0][0] == 0x18 && held.asked[0][1] == 0x82 && held.asked[0][2] == 1,
	      "the estate's rules were not read in binary, each in its words, asked by its scope");
	status_onto(&added, 0, FZN_STATUS_OK, NULL);
	bon(&c, &added);
	CHECK(fzn_rpc_rule_change(&c, 1, 1, RULES[0], strlen(RULES[0])) == FZN_RPC_OK && added.asked[0][1] == 0x84
	              && added.asked[0][2] == 1 && added.asked[0][4] == 15u && memcmp(added.asked[0] + 5, "prune", 5) == 0,
	      "an estate rule was not added in binary, its words as sent");
	status_onto(&refused, 0, FZN_STATUS_ERROR, "this node stands as neither a root nor an admin");
	bon(&c, &refused);
	CHECK(fzn_rpc_rule_change(&c, 1, 0, RULES[0], strlen(RULES[0])) != FZN_RPC_OK
	              && strstr(c.error, "neither a root nor an admin") && refused.asked[0][1] == 0x85,
	      "a rule the node would not remove was not refused in its words");
	status_onto(&old, 0, FZN_STATUS_OK, NULL);
	bon(&c, &old);
	CHECK(fzn_rpc_retention_add(&c, RULES[0], strlen(RULES[0])) == FZN_RPC_OK && old.asked[0][1] == 0x84
	              && old.asked[0][2] == 0,
	      "the old call for this host's rules did not ask in binary with its scope");
}

/* HOW LONG LOCATION FIXES ARE KEPT, sec 1610: the choice read from this
 * host's rule, and what else is in force here and for the estate; a
 * week chosen added before the day goes; the default chosen removes the
 * rule and adds none; a host rule within "location" shown though no
 * choice, and one for another stream not. */
/* AN ENTRY AND AN EVENT MADE ON A NODE, sec 1628 (fuzzypickles' inbox
 * 20261203T0031Z): `fzn_rpc_notes_add` with type 5 and 6 asks `add person`
 * and `add event`, where it refused both as no kind of note. */
static void test_notes_add_person_and_event(void)
{
	static struct script person = { { "ok 1111111111111111111111111111111111111111111111111111111111111111" },
		                        0, 1, 0, { { 0 } } };
	static struct script event = { { "ok 2222222222222222222222222222222222222222222222222222222222222222" },
		                       0, 1, 0, { { 0 } } };
	static const uint8_t top[32];
	static fzn_rpc_notes_add_resp_t r;

	on(&c, &person);
	CHECK(fzn_rpc_notes_add(&c, top, "Anna", 4u, "", 0u, 0u, 0, 0x0005, &r) == FZN_RPC_OK && person.at == 1u
	              && !strncmp(person.asked[0], "add person ", 11u) && strstr(person.asked[0], " Anna") && r.id[0] == 0x11u,
	      "an address-book entry was not added on a node as `add person`");
	on(&c, &event);
	CHECK(fzn_rpc_notes_add(&c, top, "Standup", 7u, "", 0u, 0u, 0, 0x0006, &r) == FZN_RPC_OK && event.at == 1u
	              && !strncmp(event.asked[0], "add event ", 10u) && r.id[0] == 0x22u,
	      "an event was not added on a node as `add event`");
}

static void test_location_keep(void)
{
	static struct script read = { { "ok 2 keep%20*%20age%2030d prune%20streams%20text=location%20age%201d",
		                        "ok 2 prune%20streams%20text=sensor%20age%201h prune%20streams%20age%2030d" },
		                      0, 2, 0, { { 0 } } };
	static struct script week = { { "ok 2 keep%20*%20age%2030d prune%20streams%20text=location%20age%201d", "ok", "ok" },
		                      0, 3, 0, { { 0 } } };
	static struct script none = { { "ok 1 prune%20streams%20text=location%20age%207d", "ok" }, 0, 2, 0, { { 0 } } };
	static struct script same = { { "ok 1 prune%20streams%20text=location%20age%207d" }, 0, 1, 0, { { 0 } } };
	static struct script other = { { "ok 2 prune%20streams%20text=sensor%20age%201h prune%20streams%20text=loc%20age%202h",
		                         "ok 0" },
		                       0, 2, 0, { { 0 } } };
	static fzn_rpc_location_keep_t k;

	on(&c, &read);
	CHECK(fzn_rpc_location_keep(&c, &k) == FZN_RPC_OK && k.age_s == 86400u
	              && !strcmp(k.here, "prune streams text=location age 1d") && !strcmp(k.estate, "prune streams age 30d")
	              && !strcmp(read.asked[0], "list retention") && !strcmp(read.asked[1], "list estate-retention"),
	      "a day was not read as this host's choice, with the estate's rule beside it");
	on(&c, &week);
	CHECK(fzn_rpc_location_keep_set(&c, 7u * 86400u) == FZN_RPC_OK && week.at == 3u
	              && !strcmp(week.asked[1], "add retention prune streams text=location age 7d")
	              && !strcmp(week.asked[2], "remove retention prune streams text=location age 1d"),
	      "a week was not added before the day it replaces was removed");
	on(&c, &none);
	CHECK(fzn_rpc_location_keep_set(&c, 0u) == FZN_RPC_OK && none.at == 2u
	              && !strcmp(none.asked[1], "remove retention prune streams text=location age 7d"),
	      "the default did not remove the choice and add nothing");
	on(&c, &same);
	CHECK(fzn_rpc_location_keep_set(&c, 7u * 86400u) == FZN_RPC_OK && same.at == 1u,
	      "the choice in force was written again");
	on(&c, &other);
	CHECK(fzn_rpc_location_keep(&c, &k) == FZN_RPC_OK && k.age_s == 0u
	              && !strcmp(k.here, "prune streams text=loc age 2h") && !k.estate[0],
	      "a host's own rule within location was not shown, or another stream's was");
}

/* A CONTACT'S PAST CALLS IN BINARY, sec 1255: asked by the name, each row
 * read with its id, direction, kinds, outcome, start and length, one past
 * the room left out; a refusal in the node's words. */
static void test_call_history_in_binary(void)
{
	static struct bscript held, refused;
	static const uint8_t ids[2][8] = { { 0xb1, 0, 0, 0, 0, 0, 0, 0xb8 }, { 0xa1, 0, 0, 0, 0, 0, 0, 0xa8 } };
	fzn_rpc_call_past_t out[1];
	uint8_t row[64], m[96], caller[32];
	uint32_t row_len = 0, n = 0;
	size_t count = 0, i;

	memset(caller, 0x7c, sizeof(caller));
	for (i = 0; i < 2u; i++)
		if (fzn_call_past_row_build(row, sizeof(row), i ? 2u : 1u, i ? 1u : 3u, i ? 2u : 1u, i ? 1700005850u : 1700005990u,
		                            i ? 0u : 252u, (uint8_t)(i ? 0u : 1u), caller, &row_len)
		            == SITU_OK
		    && fzn_call_message_build_past_row(m, sizeof(m), (uint8_t)FZN_CMD_CALL, ids[i], row, row_len, &n) == SITU_OK)
			framed(&held, 0, m, n);
	status_onto(&held, 0, FZN_STATUS_OK, NULL);
	bon(&c, &held);
	CHECK(fzn_rpc_call_history(&c, "bob", 3, out, 1u, &count) == FZN_RPC_OK && count == 1u
	              && strcmp(out[0].id, "b1000000000000b8") == 0 && out[0].out && out[0].kinds == 3u
	              && out[0].outcome == FZN_RPC_CALL_ANSWERED && out[0].started == 1700005990u && out[0].seconds == 252u
	              && out[0].has_caller && out[0].caller[31] == 0x7c
	              && held.asked[0][0] == 0x12 && held.asked[0][1] == 0x87 && held.asked[0][10] == 3u
	              && memcmp(held.asked[0] + 11, "bob", 3) == 0,
	      "a contact's past calls were not read in binary, asked by the name, one past the room left out");
	/* A ROW FROM BEFORE IT NAMED WHO RANG, sec 2054: read, naming nobody. */
	{
		static struct bscript older;

		if (fzn_call_past_row_build(row, sizeof(row), 2u, 1u, 2u, 1700005850u, 0u, 1u, caller, &row_len) == SITU_OK
		    && fzn_call_message_build_past_row(m, sizeof(m), (uint8_t)FZN_CMD_CALL, ids[1], row, row_len, &n)
		               == SITU_OK)
			framed(&older, 0, m, n - 33u);
		status_onto(&older, 0, FZN_STATUS_OK, NULL);
		bon(&c, &older);
		count = 0;
		CHECK(fzn_rpc_call_history(&c, "bob", 3, out, 1u, &count) == FZN_RPC_OK && count == 1u && !out[0].out
		              && out[0].outcome == FZN_RPC_CALL_MISSED && !out[0].has_caller,
		      "a past call row from before the caller was not read, naming nobody");
	}
	status_onto(&refused, 0, FZN_STATUS_ERROR, "no such contact");
	bon(&c, &refused);
	CHECK(fzn_rpc_call_history(&c, "nobody", 6, out, 1u, &count) != FZN_RPC_OK && strstr(c.error, "no such contact"),
	      "a contact nobody has was not refused in the node's words");
}

/* EVERY CONVERSATION'S PAST CALLS, sec 2155: in binary, with whose each is; in
 * words, as many asks as it takes; and of a node that has no such list. */
static void test_call_history_of_all(void)
{
#define ADA "adadadadadadadadadadadadadadadadadadadadadadadadadadadadadadadad"
#define CREW "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3"
	static struct bscript held;
	static struct script paged = {
		{ "ok 3 1 1 b1000000000000b8,in,1,missed,1700005850,0,-,@" CREW,
		  "ok 3 2 1 a1000000000000a8,out,3,answered,1700005800,61,-," ADA },
		0, 2, 0, { { 0 } }
	};
	static struct script older = { { "malformed list call [history NAME|@GROUP]" }, 0, 1, 0, { { 0 } } };
	static struct script short_one = { { "ok 1 0 1 a1000000000000a8,out,3,answered,1700005800,61,-" }, 0, 1, 0, { { 0 } } };
	static const uint8_t id[8] = { 0xb1, 0, 0, 0, 0, 0, 0, 0xb8 };
	fzn_rpc_call_past_of_t out[4];
	uint8_t row[96], m[128], caller[32], crew[32];
	uint32_t row_len = 0, n = 0;
	size_t count = 0;

	memset(caller, 0x7c, sizeof(caller));
	memset(crew, 0xc3, sizeof(crew));
	if (fzn_call_past_all_row_build(row, sizeof(row), 1u, crew, 2u, 1u, 2u, 1700005850u, 0u, 1u, caller, &row_len) == SITU_OK
	    && fzn_call_message_build_past_all_row(m, sizeof(m), (uint8_t)FZN_CMD_CALL, id, row, row_len, &n) == SITU_OK)
		framed(&held, 0, m, n);
	status_onto(&held, 0, FZN_STATUS_OK, NULL);
	bon(&c, &held);
	CHECK(fzn_rpc_call_history_all(&c, 5u, out, 4u, &count) == FZN_RPC_OK && count == 1u
	              && !strcmp(out[0].call.id, "b1000000000000b8") && out[0].is_group && !memcmp(out[0].whose, crew, 32)
	              && !out[0].call.out && out[0].call.kinds == 1u && out[0].call.outcome == FZN_RPC_CALL_MISSED
	              && out[0].call.started == 1700005850u && out[0].call.has_caller && out[0].call.caller[31] == 0x7c
	              && held.asked[0][0] == 0x12 && held.asked[0][1] == 144u && held.asked[0][13] == 5u && held.asked[0][15] == 4u,
	      "everybody's past calls were not read in binary, with whose each is");
	on(&c, &paged);
	CHECK(fzn_rpc_call_history_all(&c, 1u, out, 4u, &count) == FZN_RPC_OK && count == 2u && out[0].is_group
	              && !memcmp(out[0].whose, crew, 32) && !out[1].is_group && out[1].whose[0] == 0xad && out[1].call.seconds == 61u
	              && !strcmp(paged.asked[0], "list call history from 1") && !strcmp(paged.asked[1], "list call history from 2"),
	      "everybody's past calls were not read in words, over two answers");
	on(&c, &older);
	CHECK(fzn_rpc_call_history_all(&c, 0u, out, 4u, &count) != FZN_RPC_OK && !count, "a node of before was read as having no call");
	on(&c, &short_one);
	CHECK(fzn_rpc_call_history_all(&c, 0u, out, 4u, &count) != FZN_RPC_OK, "a call that does not say whose was read");
#undef ADA
#undef CREW
}

/* WHO ELSE A CALL RINGS AND WHO RANG ONE, IN WORDS, sec 2054: `list call`'s
 * seventh field read -- users joined by `+`, then how many more -- and `list
 * call history`'s, the caller; a node from before, saying neither, read as
 * naming nobody. Who else is rung said by contact name, those who are no
 * contact counted. */
static void test_call_others_and_caller(void)
{
#define OTHERS_LISTED                                                                         \
	"ok 2 a1a2a3a4a5a6a7a8,ringing-in,1,5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a" \
	",-,reached,7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d+"                    \
	"7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e+3 b1b2b3b4b5b6b7b8,up,1,-,-,reached"
#define CALLER_LISTED                                                                          \
	"ok 2 b1000000000000b8,in,1,answered,1700005990,125,"                                     \
	"7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c a1000000000000a8,in,1,missed,1700005850,0"
	static struct script listed = { { OTHERS_LISTED }, 0, 1, 0, { { 0 } } };
	static struct script past = { { CALLER_LISTED }, 0, 1, 0, { { 0 } } };
	static struct bscript two, one;
	static fzn_rpc_entry_t out[2];
	fzn_rpc_call_past_t p[2];
	size_t count = 0;
	char said[128];

	on(&c, &listed);
	CHECK(fzn_rpc_calls(&c, out, 2u, &count) == FZN_RPC_OK && count == 2u && out[0].others_total == 5u
	              && out[0].n_others == 2u && out[0].others[0][0] == 0x7d && out[0].others[1][31] == 0x7e
	              && !out[1].others_total && !out[1].n_others,
	      "who else a call rings was not read from the words, or read where they say nobody");
	on(&c, &past);
	count = 0;
	CHECK(fzn_rpc_call_history(&c, "@cabin", 6, p, 2u, &count) == FZN_RPC_OK && count == 2u && p[0].has_caller
	              && p[0].caller[0] == 0x7c && !p[1].has_caller,
	      "who rang was not read from the words, or read where they say nobody");
	contact_onto(&two, 0, 0x7d, 0, "bo");
	status_onto(&two, 0, FZN_STATUS_OK, NULL);
	bon(&c, &two);
	CHECK(fzn_rpc_call_others_words(&c, &out[0], NULL, said, sizeof(said)) > 0 && !strcmp(said, "bo and 4 others"),
	      "who else is rung was not said by name, the rest counted");
	contact_onto(&one, 0, 0x7d, 0, "bo");
	status_onto(&one, 0, FZN_STATUS_OK, NULL);
	bon(&c, &one);
	out[0].others_total = 2u;
	CHECK(fzn_rpc_call_others_words(&c, &out[0], "you", said, sizeof(said)) > 0
	              && !strcmp(said, "you, bo and someone else"),
	      "one other who is no contact was not said as someone else, after the first");
	CHECK(fzn_rpc_call_others_words(&c, &out[1], "you", said, sizeof(said)) == 0 && !said[0],
	      "a call of two was said to ring others");
}

/* THIS USER'S CALLS IN BINARY, sec 1251: rows read with their id, state,
 * kinds and user, one past the room given left out; a reason read; a live
 * call no reason; answered by its id; a refusal in the node's words. */
static void test_calls_in_binary(void)
{
	static struct bscript list, ended, live, answered, refused;
	static const uint8_t id[8] = { 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8 };
	uint8_t row[160], m[192], user[32], group[32], others[64];
	uint32_t row_len = 0, n = 0;
	fzn_rpc_entry_t out[1];
	size_t count = 0, i;
	char why[24];

	memset(user, 0x5a, sizeof(user));
	memset(group, 0x6b, sizeof(group));
	memset(others, 0x7d, 32);
	memset(others + 32, 0x7e, 32);
	for (i = 0; i < 2u; i++)
		if (fzn_call_call_row_build(row, sizeof(row), i ? 3u : 2u, 3u, 1u, user, 1u, group, i ? 1u : 0u, 5u, others,
		                            sizeof(others), &row_len)
		            == SITU_OK
		    && fzn_call_message_build_call_row(m, sizeof(m), (uint8_t)FZN_CMD_CALL, id, row, row_len, &n) == SITU_OK)
			framed(&list, 0, m, n);
	status_onto(&list, 0, FZN_STATUS_OK, NULL);
	bon(&c, &list);
	CHECK(fzn_rpc_calls(&c, out, 1u, &count) == FZN_RPC_OK && count == 1u && strcmp(out[0].id, "a1a2a3a4a5a6a7a8") == 0
	              && out[0].state == FZN_RPC_RINGING_OUT && out[0].kinds == 3u && out[0].has_user
	              && out[0].user[0] == 0x5a && out[0].has_group && out[0].group[0] == 0x6b && !out[0].reached
	              && out[0].others_total == 5u && out[0].n_others == 2u && out[0].others[0][0] == 0x7d
	              && out[0].others[1][31] == 0x7e
	              && list.asked[0][0] == 0x12 && list.asked[0][1] == 0x82,
	      "the calls were not read in binary, by id, state, kinds, user, group, whether reached and who else is "
	      "rung, one past the room left out");
	/* A ROW FROM AN OLDER NODE, sec 2021: before the group (35 bytes),
	 * before `reached` (68) and before the others (69, sec 2054), each read
	 * with what it lacks filled in -- no group, reached, nobody else -- and
	 * what it has kept, not refused with every row beside it. */
	{
		static struct bscript older[3];
		static const uint32_t cut[3] = { 1u + 1u + 32u + 2u, 1u + 2u, 2u };
		size_t k;

		for (k = 0; k < 3u; k++) {
			if (fzn_call_call_row_build(row, sizeof(row), 1u, 1u, 1u, user, (uint8_t)(k ? 1u : 0u), group, (uint8_t)(k == 2u ? 0u : 1u),
			                            0u, others, 0u, &row_len)
			            == SITU_OK
			    && fzn_call_message_build_call_row(m, sizeof(m), (uint8_t)FZN_CMD_CALL, id, row, row_len, &n)
			               == SITU_OK)
				framed(&older[k], 0, m, n - cut[k]);
			status_onto(&older[k], 0, FZN_STATUS_OK, NULL);
			bon(&c, &older[k]);
			count = 0;
			CHECK(fzn_rpc_calls(&c, out, 1u, &count) == FZN_RPC_OK && count == 1u
			              && out[0].state == FZN_RPC_RINGING_IN && out[0].kinds == 1u && out[0].has_user
			              && out[0].user[0] == 0x5a && out[0].has_group == (k ? 1u : 0u)
			              && out[0].reached == (k == 2u ? 0u : 1u) && !out[0].others_total && !out[0].n_others,
			      k == 2u ? "a call row from before the others was not read as it said, nobody else rung"
			      : k     ? "a call row from before `reached` was not read, reached"
			              : "a call row from before the group was not read, of no group and reached");
		}
	}

	if (fzn_call_ended_row_build(row, sizeof(row), (const uint8_t *)"busy", 4u, &row_len) == SITU_OK
	    && fzn_call_message_build_ended_row(m, sizeof(m), (uint8_t)FZN_CMD_CALL, id, row, row_len, &n) == SITU_OK)
		framed(&ended, 0, m, n);
	status_onto(&ended, 0, FZN_STATUS_OK, NULL);
	bon(&c, &ended);
	CHECK(fzn_rpc_ended(&c, "a1a2a3a4a5a6a7a8", why, sizeof(why)) == FZN_RPC_OK && strcmp(why, "busy") == 0
	              && ended.asked[0][1] == 0x84 && ended.asked[0][2] == 0xa1,
	      "why a call ended was not read in binary, asked by its id");
	status_onto(&live, 0, FZN_STATUS_OK, NULL);
	bon(&c, &live);
	CHECK(fzn_rpc_ended(&c, "a1a2a3a4a5a6a7a8", why, sizeof(why)) == FZN_RPC_OK && why[0] == '\0',
	      "a live call was read in binary as ended");

	status_onto(&answered, 0, FZN_STATUS_OK, NULL);
	bon(&c, &answered);
	CHECK(fzn_rpc_respond(&c, "a1a2a3a4a5a6a7a8", "decline") == FZN_RPC_OK && answered.asked[0][1] == 0x86
	              && answered.asked[0][9] == 0xa8 && answered.asked[0][10] == 3,
	      "a call was not declined in binary by its id");
	status_onto(&refused, 0, FZN_STATUS_ERROR, "no such call");
	bon(&c, &refused);
	CHECK(fzn_rpc_respond(&c, "a1a2a3a4a5a6a7a8", "hangup") != FZN_RPC_OK && strstr(c.error, "no such call")
	              && refused.asked[0][10] == 4,
	      "hanging up a call nobody holds was not refused in the node's words");
}

/* WHO IS IN A CALL, AND THOSE UNDER WAY WITHOUT THIS USER, sec 2350: in binary, and by
 * the verbs of a node that takes none of it so. */
static void test_call_people(void)
{
	static struct bscript people, standing, left, rung, old, carried;
	static const uint8_t id[8] = { 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8 };
	static const char ID[] = "a1a2a3a4a5a6a7a8";
	uint8_t row[128], m[160], user[32], group[32];
	uint32_t row_len = 0, n = 0;
	fzn_rpc_call_person_t who[2];
	fzn_rpc_call_standing_t under[1];
	fzn_rpc_call_carrier_t by;
	char hex[65], line[256];
	size_t count = 0, i;
	struct script s = { { NULL }, 0, 1, 0, { { 0 } } };

	memset(user, 0x5a, sizeof(user));
	memset(group, 0x6b, sizeof(group));
	for (i = 0; i < 3u; i++)
		if (fzn_call_person_row_build(row, sizeof(row), i == 1u, (uint16_t)i, (uint8_t)(i ? 5u : 2u), (uint8_t)(10u + i), user, &row_len)
		            == SITU_OK
		    && fzn_call_message_build_person_row(m, sizeof(m), (uint8_t)FZN_CMD_CALL, id, row, row_len, &n) == SITU_OK)
			framed(&people, 0, m, n);
	status_onto(&people, 0, FZN_STATUS_OK, NULL);
	bon(&c, &people);
	CHECK(fzn_rpc_call_people(&c, ID, who, 2u, &count) == FZN_RPC_OK && count == 2u && who[0].how == FZN_RPC_HOW_IN && !who[0].mine
	              && who[1].from == 1u && who[1].how == FZN_RPC_HOW_DECLINED && who[1].mine && who[1].lost == 11u
	              && who[1].user[31] == 0x5a && people.asked[0][1] == 0x92 && people.asked[0][9] == 0xa8,
	      "who is in a call was not read in binary, by number, how they are, their line and whose they are");
	if (fzn_call_standing_row_build(row, sizeof(row), 3u, 1u, user, 1u, group, 42u, 3u, 1u, &row_len) == SITU_OK
	    && fzn_call_message_build_standing_row(m, sizeof(m), (uint8_t)FZN_CMD_CALL, id, row, row_len, &n) == SITU_OK)
		framed(&standing, 0, m, n);
	status_onto(&standing, 0, FZN_STATUS_OK, NULL);
	bon(&c, &standing);
	CHECK(fzn_rpc_call_standing(&c, under, 1u, &count) == FZN_RPC_OK && count == 1u && !strcmp(under[0].id, ID) && under[0].kinds == 3u
	              && under[0].has_user && under[0].has_group && under[0].group[0] == 0x6b && under[0].seconds == 42u
	              && under[0].in == 3u && under[0].here && standing.asked[0][1] == 0x94,
	      "a call under way without this user was not read in binary");
	status_onto(&left, 0, FZN_STATUS_OK, NULL);
	bon(&c, &left);
	CHECK(fzn_rpc_call_leave(&c, ID) == FZN_RPC_OK && left.asked[0][1] == 0x96 && left.asked[0][2] == 0xa1,
	      "a call was not left in binary by its id");
	status_onto(&rung, 0, FZN_STATUS_ERROR, "they are in the call");
	bon(&c, &rung);
	CHECK(fzn_rpc_call_ring_one(&c, ID, user) != FZN_RPC_OK && strstr(c.error, "they are in the call") && rung.asked[0][1] == 0x97
	              && rung.asked[0][10] == 0x5a && rung.asked[0][41] == 0x5a,
	      "somebody was not rung into a call in binary, by the call and their key, or a refusal's words were lost");
	CHECK(fzn_rpc_call_people(&c, "a1", who, 2u, &count) != FZN_RPC_OK && fzn_rpc_call_leave(&c, "zz") != FZN_RPC_OK,
	      "a call's id of the wrong shape was asked about");

	/* WHOSE DEVICE CARRIES IT, sec 2390. */
	if (fzn_call_carrier_row_build(row, sizeof(row), 0u, 3u, 7u, 1u, 12u, 1u, user, 1u, &row_len) == SITU_OK
	    && fzn_call_message_build_carrier_row(m, sizeof(m), (uint8_t)FZN_CMD_CALL, id, row, row_len, &n) == SITU_OK)
		framed(&carried, 0, m, n);
	status_onto(&carried, 0, FZN_STATUS_OK, NULL);
	bon(&c, &carried);
	CHECK(fzn_rpc_call_carrier(&c, ID, &by) == FZN_RPC_OK && !by.mine && by.from == 3u && by.turn == 7u && by.moved == 1u && by.seconds == 12u
	              && by.has_before && by.before[31] == 0x5a && by.rings == 1u && carried.asked[0][1] == 0x98 && carried.asked[0][9] == 0xa8,
	      "whose device carries a call was not read in binary");

	/* BY THE VERBS. */
	memset(hex, 'c', 64);
	hex[64] = '\0';
	memset(&old, 0, sizeof(old));
	status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a calls request");
	(void)snprintf(line, sizeof(line), "ok 1,2,3,2,65,%s,2", hex);
	s.replies[0] = line;
	on(&c, &s);
	c.binary_answer = bscripted;
	c.binary_ctx = &old;
	CHECK(fzn_rpc_call_carrier(&c, ID, &by) == FZN_RPC_OK && by.mine && by.from == 2u && by.turn == 3u && by.moved == 2u && by.seconds == 65u
	              && by.has_before && by.before[0] == 0xcc && by.rings == 2u,
	      "whose device carries a call was not read by the verb");
	memset(&old, 0, sizeof(old));
	s.at = 0;
	status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a calls request");
	(void)snprintf(line, sizeof(line), "ok 1 7,6,255,1,%s", hex);
	s.replies[0] = line;
	on(&c, &s);
	c.binary_answer = bscripted;
	c.binary_ctx = &old;
	CHECK(fzn_rpc_call_people(&c, ID, who, 2u, &count) == FZN_RPC_OK && count == 1u && who[0].from == 7u
	              && who[0].how == FZN_RPC_HOW_NO_ANSWER && who[0].lost == FZN_RPC_LOST_UNKNOWN && who[0].user[0] == 0xcc && who[0].mine,
	      "who is in a call was not read by the verb");
	memset(&old, 0, sizeof(old));
	status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a calls request");
	(void)snprintf(line, sizeof(line), "ok 1 %s,1,-,%s,65,2,0", ID, hex);
	s.at = 0;
	on(&c, &s);
	c.binary_answer = bscripted;
	c.binary_ctx = &old;
	CHECK(fzn_rpc_call_standing(&c, under, 1u, &count) == FZN_RPC_OK && count == 1u && !under[0].has_user && under[0].has_group
	              && under[0].seconds == 65u && under[0].in == 2u && !under[0].here,
	      "a call under way without this user was not read by the verb");
}

/* A CALL'S MEDIA BY ASKING, IN BINARY, sec 1990: a piece sent by its id,
 * stream, number, time and bytes, and whether it went; the frames kept read
 * from where the node starts, one past the room counted in `next`; a
 * stream's measures both ways, another stream's left out; a refusal in the
 * node's words; and a node of before asked each by its verb. */
static void test_call_media_in_binary(void)
{
	static struct bscript sent, lost, kept, measured, refused, old;
	static const uint8_t id[8] = { 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8 };
	static const uint8_t mu[3] = { 0xc0, 0xff, 0xee };
	uint8_t row[64], m[96];
	uint32_t row_len = 0, n = 0;
	fzn_rpc_frame_t frames[1];
	fzn_rpc_quality_t q;
	size_t count = 0, i;
	uint64_t next = 0;
	int went = 0;

	if (fzn_call_frame_said_build(row, sizeof(row), 1u, &row_len) == SITU_OK
	    && fzn_call_message_build_frame_said(m, sizeof(m), (uint8_t)FZN_CMD_CALL, id, row, row_len, &n) == SITU_OK)
		framed(&sent, 0, m, n);
	status_onto(&sent, 0, FZN_STATUS_OK, NULL);
	bon(&c, &sent);
	CHECK(fzn_rpc_frame_add(&c, "a1a2a3a4a5a6a7a8", 1u, 7u, 500u, mu, sizeof(mu), &went) == FZN_RPC_OK && went
	              && sent.asked_len[0] == 26u && sent.asked[0][0] == 0x12 && sent.asked[0][1] == 0x89
	              && sent.asked[0][2] == 0xa1 && sent.asked[0][10] == 1u && sent.asked[0][14] == 7u
	              && sent.asked[0][17] == 0x01 && sent.asked[0][18] == 0xf4 && sent.asked[0][20] == 0
	              && sent.asked[0][22] == 1u && !memcmp(sent.asked[0] + 23, mu, 3),
	      "a frame was not sent in binary, by its call, stream, number, time and bytes, as one piece");
	if (fzn_call_frame_said_build(row, sizeof(row), 0u, &row_len) == SITU_OK
	    && fzn_call_message_build_frame_said(m, sizeof(m), (uint8_t)FZN_CMD_CALL, id, row, row_len, &n) == SITU_OK)
		framed(&lost, 0, m, n);
	status_onto(&lost, 0, FZN_STATUS_OK, NULL);
	bon(&c, &lost);
	went = 1;
	CHECK(fzn_rpc_frame_add(&c, "a1a2a3a4a5a6a7a8", 1u, 8u, 520u, mu, sizeof(mu), &went) == FZN_RPC_OK && !went,
	      "a frame lost on the way was read in binary as sent");
	status_onto(&refused, 0, FZN_STATUS_ERROR, "the call is not up");
	bon(&c, &refused);
	CHECK(fzn_rpc_frame_add(&c, "a1a2a3a4a5a6a7a8", 1u, 9u, 540u, mu, sizeof(mu), &went) != FZN_RPC_OK
	              && strstr(c.error, "the call is not up"),
	      "a frame to a call not up was not refused in the node's words");

	if (fzn_call_frames_row_build(row, sizeof(row), 80u, 16u, &row_len) == SITU_OK
	    && fzn_call_message_build_frames_row(m, sizeof(m), (uint8_t)FZN_CMD_CALL, id, row, row_len, &n) == SITU_OK)
		framed(&kept, 0, m, n);
	for (i = 0; i < 2u; i++)
		if (fzn_call_frame_build(row, sizeof(row), 1u, (uint16_t)(i + 2u), (uint32_t)(16u + i), (uint32_t)(320u + 20u * i),
		                         0u, 1u, mu, sizeof(mu), &row_len)
		            == SITU_OK
		    && fzn_call_message_build_frame_row(m, sizeof(m), (uint8_t)FZN_CMD_CALL, id, row, row_len, &n) == SITU_OK)
			framed(&kept, 0, m, n);
	status_onto(&kept, 0, FZN_STATUS_OK, NULL);
	bon(&c, &kept);
	CHECK(fzn_rpc_frames(&c, "a1a2a3a4a5a6a7a8", 5u, frames, 1u, &count, &next) == FZN_RPC_OK && count == 1u
	              && next == 18u && frames[0].stream == 1u && frames[0].seq == 16u && frames[0].at == 320u
	              && frames[0].pieces == 1u && frames[0].sender == 2u && frames[0].len == 3u
	              && !memcmp(frames[0].media, mu, 3) && kept.asked[0][1] == 0x8b && kept.asked_len[0] == 18u
	              && kept.asked[0][17] == 5u,
	      "the frames kept were not read in binary from where the node starts, one past the room counted");

	/* A VIDEO PIECE beside a sound one, as a picture's frame is kept: both
	 * read, where a piece past 512 bytes lost the whole answer and a video
	 * call its sound (fuzzypickles 20261224T2156Z). */
	{
		static struct bscript8 video;
		static uint8_t vrow[1300], vm[1400], piece[900], huge[1100];
		fzn_rpc_frame_t two[2];
		uint32_t vrow_len = 0, vn = 0;

		memset(&video, 0, sizeof(video));
		for (i = 0; i < sizeof(piece); i++)
			piece[i] = (uint8_t)i;
		if (fzn_call_frames_row_build(vrow, sizeof(vrow), 80u, 30u, &vrow_len) == SITU_OK
		    && fzn_call_message_build_frames_row(vm, sizeof(vm), (uint8_t)FZN_CMD_CALL, id, vrow, vrow_len, &vn) == SITU_OK)
			framed8(&video, 0, vm, vn);
		if (fzn_call_frame_build(vrow, sizeof(vrow), 2u, 0u, 30u, 600u, 0u, 1u, piece, sizeof(piece), &vrow_len) == SITU_OK
		    && fzn_call_message_build_frame_row(vm, sizeof(vm), (uint8_t)FZN_CMD_CALL, id, vrow, vrow_len, &vn) == SITU_OK)
			framed8(&video, 0, vm, vn);
		if (fzn_call_frame_build(vrow, sizeof(vrow), 2u, 0u, 31u, 610u, 0u, 1u, huge, sizeof(huge), &vrow_len) == SITU_OK
		    && fzn_call_message_build_frame_row(vm, sizeof(vm), (uint8_t)FZN_CMD_CALL, id, vrow, vrow_len, &vn) == SITU_OK)
			framed8(&video, 0, vm, vn);
		if (fzn_call_frame_build(vrow, sizeof(vrow), 1u, 0u, 32u, 620u, 0u, 1u, mu, sizeof(mu), &vrow_len) == SITU_OK
		    && fzn_call_message_build_frame_row(vm, sizeof(vm), (uint8_t)FZN_CMD_CALL, id, vrow, vrow_len, &vn) == SITU_OK)
			framed8(&video, 0, vm, vn);
		status8(&video, 0, FZN_STATUS_OK, NULL);
		bon8(&c, &video);
		count = 0;
		CHECK(fzn_rpc_frames(&c, "a1a2a3a4a5a6a7a8", 30u, two, 2u, &count, &next) == FZN_RPC_OK && count == 2u
		              && two[0].stream == 2u && two[0].len == sizeof(piece) && !memcmp(two[0].media, piece, sizeof(piece))
		              && two[1].stream == 1u && two[1].seq == 32u && two[1].len == 3u && !memcmp(two[1].media, mu, 3)
		              && next == 33u,
		      "a video piece of 900 bytes, or one past any row's room passed over, lost the answer it was in"
		      " and the sound beside it");
	}

	if (fzn_call_quality_row_build(row, sizeof(row), 1u, 1u, 100u, 2u, 5u, 1000u, 42u, &row_len) == SITU_OK
	    && fzn_call_message_build_quality_row(m, sizeof(m), (uint8_t)FZN_CMD_CALL, id, row, row_len, &n) == SITU_OK)
		framed(&measured, 0, m, n);
	if (fzn_call_quality_row_build(row, sizeof(row), 1u, 2u, 90u, 3u, 4u, 0u, 0u, &row_len) == SITU_OK
	    && fzn_call_message_build_quality_row(m, sizeof(m), (uint8_t)FZN_CMD_CALL, id, row, row_len, &n) == SITU_OK)
		framed(&measured, 0, m, n);
	if (fzn_call_quality_row_build(row, sizeof(row), 2u, 2u, 7u, 7u, 7u, 0u, 0u, &row_len) == SITU_OK
	    && fzn_call_message_build_quality_row(m, sizeof(m), (uint8_t)FZN_CMD_CALL, id, row, row_len, &n) == SITU_OK)
		framed(&measured, 0, m, n);
	status_onto(&measured, 0, FZN_STATUS_OK, NULL);
	bon(&c, &measured);
	CHECK(fzn_rpc_quality(&c, "a1a2a3a4a5a6a7a8", 1u, &q) == FZN_RPC_OK && q.have_sent && q.sent_received == 100u
	              && q.sent_lost == 2u && q.sent_jitter == 5u && q.last_at == 1000u && q.held_ms == 42u
	              && q.have_received && q.received == 90u && q.lost == 3u && q.jitter == 4u
	              && measured.asked[0][1] == 0x8e && measured.asked_len[0] == 12u,
	      "a stream's measures were not read in binary both ways, another stream's left out");

	/* A NODE OF BEFORE: a STATUS malformed first, and the verb asked. */
	{
		struct script s = { { "ok lost" }, 0, 1, 0, { { 0 } } };

		memset(&old, 0, sizeof(old));
		status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a calls request");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &old;
		went = 1;
		CHECK(fzn_rpc_frame_add(&c, "a1a2a3a4a5a6a7a8", 1u, 7u, 500u, mu, sizeof(mu), &went) == FZN_RPC_OK && !went
		              && !strcmp(s.asked[0], "add frame a1a2a3a4a5a6a7a8 1 7 500 0 1 c0ffee"),
		      "a node of before was not sent a frame in text");
	}
	{
		struct script s = { { "ok 80 16 1,16,320,0,1,c0ffee,2" }, 0, 1, 0, { { 0 } } };

		memset(&old, 0, sizeof(old));
		status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a calls request");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &old;
		CHECK(fzn_rpc_frames(&c, "a1a2a3a4a5a6a7a8", 5u, frames, 1u, &count, &next) == FZN_RPC_OK && count == 1u
		              && next == 17u && frames[0].sender == 2u && frames[0].len == 3u
		              && !strcmp(s.asked[0], "list frame a1a2a3a4a5a6a7a8 5"),
		      "a node of before was not asked the frames in text");
	}
	{
		struct script s = { { "ok 1,sent,100,2,5,1000,42 1,received,90,3,4" }, 0, 1, 0, { { 0 } } };

		memset(&old, 0, sizeof(old));
		status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a calls request");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &old;
		CHECK(fzn_rpc_quality(&c, "a1a2a3a4a5a6a7a8", 1u, &q) == FZN_RPC_OK && q.have_sent && q.held_ms == 42u
		              && q.have_received && q.jitter == 4u && !strcmp(s.asked[0], "get call a1a2a3a4a5a6a7a8 quality"),
		      "a node of before was not asked a stream's measures in text");
	}
}

static int job_seen(void *ctx, const fzn_rpc_job_t *job)
{
	fzn_rpc_job_t *last = ctx;

	*last = *job;
	return 1;
}

/* THE JOBS IN BINARY, sec 1990: the `jobs` procedure called by its name, at
 * another host by its key, its lines read as the text verb's are; and a node
 * of before asked `rrpc jobs` in text. */
static void test_jobs_in_binary(void)
{
	static struct bscript here, there, old;
	static const char lines[] = "fetch 10 40 bytes 1700000000 a.ogg\n";
	uint8_t body[128], m[160], host[32];
	uint32_t body_len = 0, n = 0;
	fzn_rpc_job_t job;

	if (fzn_rrpc_local_part_build(body, sizeof(body), (const uint8_t *)lines, sizeof(lines) - 1u, &body_len) == SITU_OK
	    && fzn_rrpc_local_message_build_part(m, sizeof(m), (uint8_t)FZN_CMD_RRPC, body, body_len, &n) == SITU_OK) {
		framed(&here, 0, m, n);
		framed(&there, 0, m, n);
	}
	status_onto(&here, 0, FZN_STATUS_OK, NULL);
	status_onto(&there, 0, FZN_STATUS_OK, NULL);
	bon(&c, &here);
	memset(&job, 0, sizeof(job));
	CHECK(fzn_rpc_jobs(&c, NULL, job_seen, &job) == FZN_RPC_OK && !strcmp(job.kind, "fetch") && job.done == 10u
	              && job.total == 40u && !strcmp(job.unit, "bytes") && job.since == 1700000000u
	              && !strcmp(job.what, "a.ogg") && here.asked[0][0] == 0x10 && here.asked[0][1] == 0x80
	              && here.asked[0][2] == 4u && !memcmp(here.asked[0] + 3, "jobs", 4),
	      "this host's jobs were not read in binary, the procedure called by its name");
	memset(host, 0x3c, sizeof(host));
	bon(&c, &there);
	memset(&job, 0, sizeof(job));
	CHECK(fzn_rpc_jobs(&c, host, job_seen, &job) == FZN_RPC_OK && job.done == 10u && there.asked[0][1] == 0x82
	              && there.asked[0][2] == 0x3c && there.asked[0][34] == 4u,
	      "another host's jobs were not asked in binary by its key");
	{
		struct script s = { { "ok fetch%201%202%20bytes%203%20b.ogg%0a" }, 0, 1, 0, { { 0 } } };

		status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a call");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &old;
		memset(&job, 0, sizeof(job));
		CHECK(fzn_rpc_jobs(&c, NULL, job_seen, &job) == FZN_RPC_OK && job.done == 1u && !strcmp(job.what, "b.ogg")
		              && !strcmp(s.asked[0], "rrpc jobs"),
		      "a node of before was not asked the jobs in text");
	}
}

struct invites_seen {
	fzn_rpc_invite_t one[2];
	size_t n;
};

static void invite_seen(void *ctx, const fzn_rpc_invite_t *one)
{
	struct invites_seen *s = ctx;

	if (s->n < 2u)
		s->one[s->n] = *one;
	s->n++;
}

/* THE ESTATE'S DEVICES AND MACHINES IN BINARY, sec 1955: each call asked in
 * members_local's bytes, its rows read back -- the offering hosts with room
 * for one of two, the invites nobody used, a machine's hosts and its votes,
 * how a leaving stands with one kind said under two slots, the clients, a
 * host's own and its ssh way -- the clock in time_local's, and a node of
 * before asked again in the verb's words. */
static void test_estate_in_binary(void)
{
	static struct bscript offer, end, look, found, opens, ended, kept, here, join, machines, voted, apart,
	        ask, leave, back, clients, added, removed, own, own_set, ssh, ssh_set, clock, old;
	static const uint8_t offer_30[] = { 0x09, 0xb4, 0x00, 0x1e };
	static const uint8_t ended_id[] = { 0x09, 0xba, 0x00, 0x10, '0', '1', '2', '3', '4', '5', '6', '7',
		                            '8', '9', 'a', 'b', 'c', 'd', 'e', 'f' };
	static fzn_rpc_apart_t a;
	struct script s = { { "ok 1 desk,0123456789abcdef,FZI1:A" }, 0, 1, 0, { { 0 } } };
	struct invites_seen seen;
	fzn_rpc_offer_t offers[1];
	fzn_rpc_machine_t m[2];
	fzn_rpc_client_t rows[2];
	fzn_rpc_clock_estate_t clk;
	uint8_t row[400], msg[440], key[32], other[32], before[32];
	uint32_t row_len = 0, n = 0;
	char code[64], hex[65], visit[FZN_RPC_APART_CODE_MAX + 1], jump[128], far[128];
	size_t count = 0, refused = 0;
	int is_own = 0;

	memset(key, 0x33, sizeof(key));
	memset(other, 0, sizeof(other));
#define EROW(script, build, msg_build, ...)                                                              \
	do {                                                                                             \
		if (build(row, sizeof(row), __VA_ARGS__, &row_len) == SITU_OK                            \
		    && msg_build(msg, sizeof(msg), (uint8_t)FZN_CMD_MEMBERS, row, row_len, &n) == SITU_OK) \
			framed(&script, 0, msg, n);                                                      \
	} while (0)
	status_onto(&offer, 0, FZN_STATUS_OK, NULL);
	bon(&c, &offer);
	CHECK(fzn_rpc_device_offer(&c, 30u) == FZN_RPC_OK && offer.asked_len[0] == sizeof(offer_30)
	              && !memcmp(offer.asked[0], offer_30, sizeof(offer_30)),
	      "an offer was not asked in binary for its seconds");
	status_onto(&end, 0, FZN_STATUS_OK, NULL);
	bon(&c, &end);
	CHECK(fzn_rpc_device_offer_end(&c) == FZN_RPC_OK && end.asked[0][1] == 0xb4 && end.asked[0][3] == 0,
	      "an offer was not ended in binary as zero seconds");
	status_onto(&look, 0, FZN_STATUS_ERROR, "LAN discovery is off (net/discovery)");
	bon(&c, &look);
	CHECK(fzn_rpc_device_look(&c) != FZN_RPC_OK && strstr(c.error, "LAN discovery is off") && look.asked[0][1] == 0xb5,
	      "looking was not refused in the node's words");

	EROW(found, fzn_members_local_offer_row_build, fzn_members_local_message_build_offer_row,
	     (const uint8_t *)"desk", 4u, (const uint8_t *)"0123456789abcdef", (const uint8_t *)"FZI1:A", 6u);
	EROW(found, fzn_members_local_offer_row_build, fzn_members_local_message_build_offer_row,
	     (const uint8_t *)"lap top", 7u, (const uint8_t *)"fedcba9876543210", (const uint8_t *)"FZI1:B", 6u);
	status_onto(&found, 0, FZN_STATUS_OK, NULL);
	bon(&c, &found);
	CHECK(fzn_rpc_device_found(&c, offers, 1u, &count) == FZN_RPC_ERR_BUFFER_TOO_SMALL && count == 2u
	              && !strcmp(offers[0].name, "desk") && !strcmp(offers[0].fingerprint, "0123456789abcdef")
	              && !strcmp(offers[0].code, "FZI1:A") && found.asked[0][1] == 0xb6,
	      "the hosts offering were not read in binary, or room for one of two said nothing");

	EROW(opens, fzn_members_local_open_row_build, fzn_members_local_message_build_open_row,
	     (const uint8_t *)"0123456789abcdef", 1700000000u, 1u, 1u, (const uint8_t *)"phone", 5u, 1u, key);
	EROW(opens, fzn_members_local_open_row_build, fzn_members_local_message_build_open_row,
	     (const uint8_t *)"fedcba9876543210", 1700000100u, 0u, 0u, (const uint8_t *)"", 0u, 0u, other);
	status_onto(&opens, 0, FZN_STATUS_OK, NULL);
	bon(&c, &opens);
	memset(&seen, 0, sizeof(seen));
	CHECK(fzn_rpc_invites(&c, invite_seen, &seen) == FZN_RPC_OK && seen.n == 2u
	              && seen.one[0].state == FZN_RPC_INVITE_WAITS && seen.one[0].kept && !strcmp(seen.one[0].machine, "phone")
	              && seen.one[0].device[0] == 0x33 && seen.one[1].state == FZN_RPC_INVITE_OPEN && !seen.one[1].machine[0]
	              && seen.one[0].expires_at_s == 1700000000u && !strcmp(seen.one[1].id, "fedcba9876543210")
	              && opens.asked[0][1] == 0xb8,
	      "the invites nobody used were not read in binary");
	status_onto(&ended, 0, FZN_STATUS_OK, NULL);
	bon(&c, &ended);
	CHECK(fzn_rpc_invite_end(&c, "0123456789abcdef") == FZN_RPC_OK && ended.asked_len[0] == sizeof(ended_id)
	              && !memcmp(ended.asked[0], ended_id, sizeof(ended_id)),
	      "an invite was not ended in binary by its name");

	EROW(kept, fzn_members_local_code_row_build, fzn_members_local_message_build_code_row, (const uint8_t *)"FZI1:KEPT",
	     9u);
	status_onto(&kept, 0, FZN_STATUS_OK, NULL);
	bon(&c, &kept);
	CHECK(fzn_rpc_invite_for(&c, "phone", code, sizeof(code)) == FZN_RPC_OK && !strcmp(code, "FZI1:KEPT")
	              && kept.asked[0][1] == 0xbb && kept.asked[0][3] == 5u && !memcmp(kept.asked[0] + 4, "phone", 5),
	      "a kept invite for a machine was not made in binary");
	status_onto(&here, 0, FZN_STATUS_OK, NULL);
	bon(&c, &here);
	CHECK(fzn_rpc_here_invite(&c, NULL, code, sizeof(code)) != FZN_RPC_OK && here.asked[0][1] == 0xbc
	              && here.asked_len[0] == 4u,
	      "an ok with no code was read as an invite here");

	/* WHO IT SERVES AS BEFORE, in binary too (sec 2048). */
	memset(before, 0xaa, sizeof(before));
	if (fzn_identity_local_identity_row_build(row, sizeof(row), before, before, &row_len) == SITU_OK
	    && fzn_identity_local_message_build_identity_row(msg, sizeof(msg), (uint8_t)FZN_CMD_IDENTITY, row, row_len, &n)
	               == SITU_OK)
		framed(&join, 0, msg, n);
	status_onto(&join, 0, FZN_STATUS_OK, NULL);
	status_onto(&join, 1, FZN_STATUS_OK, NULL);
	memset(before, 0, sizeof(before));
	bon(&c, &join);
	CHECK(fzn_rpc_device_join_begin(&c, "FZI1:ABCD", 9, before) == FZN_RPC_OK && join.asked[0][0] == FZN_CMD_IDENTITY
	              && join.asked[1][1] == 0xbd && !memcmp(join.asked[1] + 4, "FZI1:ABCD", 9) && before[0] == 0xaa,
	      "a join code was not handed over in binary");
	{
		static struct bscript over_it, how;
		char said[FZN_RPC_JOIN_WHY_MAX + 1];
		int over = -1, state = -1;

		/* A CODE OVER A CODE, sec 2189. */
		memset(before, 0xaa, sizeof(before));
		if (fzn_identity_local_identity_row_build(row, sizeof(row), before, before, &row_len) == SITU_OK
		    && fzn_identity_local_message_build_identity_row(msg, sizeof(msg), (uint8_t)FZN_CMD_IDENTITY, row, row_len, &n)
		               == SITU_OK)
			framed(&over_it, 0, msg, n);
		status_onto(&over_it, 0, FZN_STATUS_OK, NULL);
		status_onto(&over_it, 1, FZN_STATUS_OK, "in place of another code");
		bon(&c, &over_it);
		CHECK(fzn_rpc_device_join_begin_over(&c, "FZI1:EFGH", 9, before, &over) == FZN_RPC_OK && over == 1,
		      "that a code takes the place of another was not read in binary");
		EROW(how, fzn_members_local_join_row_build, fzn_members_local_message_build_join_row, 4u, (const uint8_t *)"", 0u);
		status_onto(&how, 0, FZN_STATUS_OK, NULL);
		bon(&c, &how);
		CHECK(fzn_rpc_device_join_how(&c, "FZI1:ABCD", 9, &state, said) == FZN_RPC_OK && state == FZN_RPC_JOIN_REPLACED
		              && how.asked[0][1] == 0xf5 && !memcmp(how.asked[0] + 4, "FZI1:ABCD", 9),
		      "that a code's place was taken was not read in binary");
	}

	EROW(machines, fzn_members_local_machine_row_build, fzn_members_local_message_build_machine_row,
	     (const uint8_t *)"00112233aabbccdd", key);
	status_onto(&machines, 0, FZN_STATUS_OK, NULL);
	bon(&c, &machines);
	CHECK(fzn_rpc_machines(&c, m, 2u, &count) == FZN_RPC_OK && count == 1u && !strcmp(m[0].machine, "00112233aabbccdd")
	              && m[0].host[0] == 0x33 && machines.asked[0][1] == 0xbe,
	      "a machine's hosts were not read in binary");
	EROW(voted, fzn_members_local_machine_voted_build, fzn_members_local_message_build_machine_voted, 2u, 1u);
	status_onto(&voted, 0, FZN_STATUS_OK, NULL);
	bon(&c, &voted);
	CHECK(fzn_rpc_machine_revoke(&c, key, &count, &refused) == FZN_RPC_OK && count == 2u && refused == 1u
	              && voted.asked[0][1] == 0xc0 && voted.asked[0][2] == 0x33,
	      "a machine's votes were not read in binary");

	EROW(apart, fzn_members_local_apart_row_build, fzn_members_local_message_build_apart_row, 3u, 4u, other, key,
	     (const uint8_t *)"", 0u);
	EROW(apart, fzn_members_local_apart_kind_row_build, fzn_members_local_message_build_apart_kind_row, 3u,
	     (const uint8_t *)"files", 5u);
	EROW(apart, fzn_members_local_apart_kind_row_build, fzn_members_local_message_build_apart_kind_row, 1u,
	     (const uint8_t *)"files", 5u);
	status_onto(&apart, 0, FZN_STATUS_OK, NULL);
	bon(&c, &apart);
	CHECK(fzn_rpc_apart(&c, &a) == FZN_RPC_OK && a.state == FZN_RPC_APART_LACKING && a.lacking == 4u && !a.was[0]
	              && a.host[0] == '3' && a.kind_count == 1u && a.kinds[0].count == 4u && !strcmp(a.kinds[0].what, "files"),
	      "how a leaving stands was not read in binary, one kind under two slots as one");
	status_onto(&ask, 0, FZN_STATUS_OK, NULL);
	bon(&c, &ask);
	CHECK(fzn_rpc_apart_ask(&c, NULL) == FZN_RPC_OK && ask.asked[0][1] == 0xc5 && ask.asked[0][2] == 1u,
	      "whether any device has everything was not asked in binary");
	EROW(leave, fzn_members_local_apart_left_build, fzn_members_local_message_build_apart_left, key, (const uint8_t *)"",
	     0u);
	status_onto(&leave, 0, FZN_STATUS_OK, NULL);
	bon(&c, &leave);
	CHECK(fzn_rpc_apart_leave(&c, NULL, hex, visit) == FZN_RPC_OK && hex[0] == '3' && strlen(hex) == 64u && !visit[0]
	              && leave.asked[0][1] == 0xc6,
	      "the new host was not read in binary");
	status_onto(&back, 0, FZN_STATUS_OK, NULL);
	bon(&c, &back);
	CHECK(fzn_rpc_apart_end(&c) == FZN_RPC_OK && back.asked[0][1] == 0xc8 && back.asked[0][2] == 1u,
	      "letting go for good was not asked in binary");

	EROW(clients, fzn_members_local_client_row_build, fzn_members_local_message_build_client_row, key,
	     (const uint8_t *)"hydra events:look", 17u);
	status_onto(&clients, 0, FZN_STATUS_OK, NULL);
	bon(&c, &clients);
	CHECK(fzn_rpc_client_list(&c, rows, 2u, &count) == FZN_RPC_OK && count == 1u && rows[0].key[0] == '3'
	              && !strcmp(rows[0].list, "hydra events:look"),
	      "the clients were not read in binary");
	EROW(added, fzn_members_local_code_row_build, fzn_members_local_message_build_code_row, (const uint8_t *)"FZP1:CARD",
	     9u);
	status_onto(&added, 0, FZN_STATUS_OK, NULL);
	bon(&c, &added);
	CHECK(fzn_rpc_client_add(&c, "ab12", "hydra\n  events:look\n", 20u, code, sizeof(code)) == FZN_RPC_OK
	              && !strcmp(code, "FZP1:CARD") && added.asked[0][1] == 0xcb && added.asked[0][3] == 4u
	              && !memcmp(added.asked[0] + 4, "ab12", 4) && !memcmp(added.asked[0] + 10, "hydra events:look", 17),
	      "a client was not let in in binary, its list one line");
	status_onto(&removed, 0, FZN_STATUS_DENIED, "clients are this node's own user's");
	bon(&c, &removed);
	CHECK(fzn_rpc_client_remove(&c, ID_A) == FZN_RPC_ERR_NOT_AUTHORIZED && removed.asked[0][1] == 0xcd
	              && removed.asked[0][2] == 0xaa,
	      "a client let go was not refused as denied");

	EROW(own, fzn_members_local_machine_own_row_build, fzn_members_local_message_build_machine_own_row, 1u);
	status_onto(&own, 0, FZN_STATUS_OK, NULL);
	bon(&c, &own);
	CHECK(fzn_rpc_host_machine_own(&c, key, &is_own) == FZN_RPC_OK && is_own == 1 && own.asked[0][1] == 0xce
	              && own.asked[0][34] == 0u,
	      "a host's own was not read in binary");
	status_onto(&own_set, 0, FZN_STATUS_OK, NULL);
	bon(&c, &own_set);
	CHECK(fzn_rpc_host_machine_own_set(&c, key, 0) == FZN_RPC_OK && own_set.asked[0][34] == 2u,
	      "a host's own was not removed in binary");
	EROW(ssh, fzn_members_local_ssh_way_row_build, fzn_members_local_message_build_ssh_way_row, (const uint8_t *)"", 0u,
	     (const uint8_t *)"me@far", 6u);
	status_onto(&ssh, 0, FZN_STATUS_OK, NULL);
	bon(&c, &ssh);
	CHECK(fzn_rpc_ssh_way(&c, key, jump, far) == FZN_RPC_OK && !jump[0] && !strcmp(far, "me@far")
	              && ssh.asked[0][1] == 0xd0,
	      "an ssh way was not read in binary");
	status_onto(&ssh_set, 0, FZN_STATUS_OK, NULL);
	bon(&c, &ssh_set);
	CHECK(fzn_rpc_ssh_way_set(&c, key, "j", "me@far") == FZN_RPC_OK && ssh_set.asked[0][34] == 1u
	              && ssh_set.asked[0][35] == 1u && ssh_set.asked[0][36] == 'j' && ssh_set.asked[0][37] == 6u,
	      "an ssh way was not set in binary");
#undef EROW

	if (fzn_time_local_estate_row_build(row, sizeof(row), 1u, 1500u, 3u, 1u, &row_len) == SITU_OK
	    && fzn_time_local_message_build_estate_row(msg, sizeof(msg), (uint8_t)FZN_CMD_TIME, row, row_len, &n)
	               == SITU_OK)
		framed(&clock, 0, msg, n);
	status_onto(&clock, 0, FZN_STATUS_OK, NULL);
	bon(&c, &clock);
	CHECK(fzn_rpc_clock_get(&c, &clk) == FZN_RPC_OK && clk.offset_ms == -1500 && clk.devices == 3u
	              && clk.state == FZN_RPC_CLOCK_WRONG && clock.asked[0][0] == 0x0f && clock.asked[0][1] == 0x82,
	      "the clock against the estate's was not read in binary, behind");

	status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a members request");
	on(&c, &s);
	c.binary_answer = bscripted;
	c.binary_ctx = &old;
	CHECK(fzn_rpc_device_found(&c, offers, 1u, &count) == FZN_RPC_OK && count == 1u && !strcmp(offers[0].code, "FZI1:A")
	              && !strcmp(s.asked[0], "list offer"),
	      "a node reading no such message was not asked in text");
}

/* A DEVICE INVITED, WAITING AND ANSWERED IN BINARY, sec 1250: the code read
 * as sent, asked delegable; two devices waiting where room was for one,
 * the first kept; let in by key; a refusal in the node's words. */
static void test_invites_in_binary(void)
{
	static struct bscript code, wait, in, refused;
	static const char said[] = "FZI1:ABCDEFG";
	uint8_t row[64], m[80], keys[1][32], key[32];
	uint32_t row_len = 0, n = 0;
	char got[64];
	size_t count = 0, i;

	if (fzn_members_local_invite_row_build(row, sizeof(row), (const uint8_t *)said, sizeof(said) - 1u, &row_len)
	            == SITU_OK
	    && fzn_members_local_message_build_invite_row(m, sizeof(m), (uint8_t)FZN_CMD_MEMBERS, row, row_len, &n)
	               == SITU_OK)
		framed(&code, 0, m, n);
	status_onto(&code, 0, FZN_STATUS_OK, NULL);
	bon(&c, &code);
	CHECK(fzn_rpc_device_invite(&c, got, sizeof(got)) == FZN_RPC_OK && strcmp(got, said) == 0
	              && code.asked[0][0] == 0x09 && code.asked[0][1] == 0x86 && code.asked[0][2] == 1,
	      "an invite was not read in binary as sent, asked delegable");

	for (i = 0; i < 2u; i++) {
		memset(key, i ? 0x22 : 0x11, sizeof(key));
		if (fzn_members_local_message_build_waiting_row(m, sizeof(m), (uint8_t)FZN_CMD_MEMBERS, key, 32u, &n)
		    == SITU_OK)
			framed(&wait, 0, m, n);
	}
	status_onto(&wait, 0, FZN_STATUS_OK, NULL);
	bon(&c, &wait);
	/* ROOM FOR ONE OF TWO: the first kept, and told there are two (sec 1825). */
	CHECK(fzn_rpc_device_waiting(&c, keys, 1u, &count) == FZN_RPC_ERR_BUFFER_TOO_SMALL && count == 2u
	              && keys[0][0] == 0x11 && wait.asked[0][1] == 0x88,
	      "the devices waiting were not read in binary, or room for one of two said nothing");

	status_onto(&in, 0, FZN_STATUS_OK, NULL);
	bon(&c, &in);
	memset(key, 0x33, sizeof(key));
	CHECK(fzn_rpc_device_answer(&c, key, 1) == FZN_RPC_OK && in.asked[0][1] == 0x8a && in.asked[0][2] == 0x33
	              && in.asked[0][34] == 1,
	      "a waiting device was not let in by its key in binary");

	status_onto(&refused, 0, FZN_STATUS_ERROR, "no device waits by that key");
	bon(&c, &refused);
	CHECK(fzn_rpc_device_answer(&c, key, 0) != FZN_RPC_OK && strstr(c.error, "no device waits by that key")
	              && refused.asked[0][34] == 0,
	      "turning away a key nobody waits by was not refused in the node's words");
}

/* THIS HOST'S SAMPLING IN BINARY, sec 1249: read as the text is -- gpsd
 * watching, sampling from where it is; connecting, not sampling and why;
 * a fix supplied, sampling from `platform`. */
static void test_location_status_in_binary(void)
{
	static struct bscript watching, connecting, supplied;
	static const struct {
		struct bscript *s;
		uint8_t link, source;
		const char *gpsd;
	} CASES[] = { { &watching, 3u, 1u, "127.0.0.1:2947" },
		      { &connecting, 2u, 0u, "127.0.0.1:2947" },
		      { &supplied, 0u, 2u, "" } };
	fzn_rpc_location_status_resp_t out;
	uint8_t row[320], m[336];
	uint32_t row_len = 0, n = 0;
	size_t i;

	for (i = 0; i < 3u; i++) {
		if (fzn_streams_local_status_row_build(row, sizeof(row), 1u, CASES[i].link, 30u, 100u, 5u, 1u, 1700000000u,
		                                       CASES[i].source, 1700000000u, (const uint8_t *)CASES[i].gpsd,
		                                       (uint32_t)strlen(CASES[i].gpsd), &row_len)
		            == SITU_OK
		    && fzn_streams_local_message_build_status_row(m, sizeof(m), (uint8_t)FZN_CMD_STREAMS, row, row_len, &n)
		               == SITU_OK)
			framed(CASES[i].s, 0, m, n);
		status_onto(CASES[i].s, 0, FZN_STATUS_OK, NULL);
	}
	bon(&c, &watching);
	CHECK(fzn_rpc_location_status(&c, &out) == FZN_RPC_OK && out.configured && out.sampling && out.interval_s == 30u
	              && strcmp(out.source, "127.0.0.1:2947") == 0 && watching.asked[0][0] == 0x0e
	              && watching.asked[0][1] == 0x82,
	      "gpsd watching was not read in binary as sampling from where it is");
	bon(&c, &connecting);
	CHECK(fzn_rpc_location_status(&c, &out) == FZN_RPC_OK && !out.sampling
	              && out.stopped_reason == FZN_RPC_LOCATION_STOPPED_UNREACHABLE,
	      "gpsd connecting was not read in binary as not sampling, unreachable");
	bon(&c, &supplied);
	CHECK(fzn_rpc_location_status(&c, &out) == FZN_RPC_OK && out.sampling && strcmp(out.source, "platform") == 0,
	      "a fix supplied was not read in binary as sampling from platform");
}

static void test_stickers_for_a_line_in_binary(void)
{
	static fzn_rpc_sticker_match_resp_t out;

	/* IN BINARY, sec 1402: asked as a match with the line's break as a
	 * space and the answered line's words, a row read whole. */
	{
		static struct bscript held;
		uint8_t root[32], row[80], m[96];
		uint32_t row_len = 0, n = 0;

		memset(root, 0x5a, sizeof(root));
		if (fzn_stickers_local_match_row_build(row, sizeof(row), root, 9u, 300u, (const uint8_t *)"a wave", 6, &row_len)
		            == SITU_OK
		    && fzn_stickers_local_message_build_match_row(m, sizeof(m), (uint8_t)FZN_CMD_STICKERS, row, row_len, &n)
		               == SITU_OK)
			framed(&held, 0, m, n);
		status_onto(&held, 0, FZN_STATUS_OK, NULL);
		bon(&c, &held);
		CHECK(fzn_rpc_sticker_answer(&c, "hi", 2, "ok\ny", 4, &out) == FZN_RPC_OK && out.count == 1
		              && out.entries[0].root[0] == 0x5a && out.entries[0].id == 9u && out.entries[0].score == 300u
		              && !strcmp(out.entries[0].description, "a wave") && held.asked[0][0] == 0x16
		              && held.asked[0][1] == 0x8e && held.asked[0][3] == 2u && !memcmp(held.asked[0] + 4, "hi", 2)
		              && !memcmp(held.asked[0] + 8, "ok y", 4),
		      "the stickers for a line were not asked and read in binary");
	}
}

/* THE STICKER PACKS IN BINARY, sec 1172: a row read with its root and raw
 * name, the request's bytes, a listing cut before its STATUS refused. */
static void test_packs_in_binary(void)
{
	static struct bscript held, cut;
	static fzn_rpc_sticker_packs_t out;
	uint8_t root[32], row[112], m[128];
	uint32_t row_len = 0, n = 0;

	memset(root, 0x6c, sizeof(root));
	if (fzn_stickers_local_pack_row_build(row, sizeof(row), root, 65536u, 1u, 1u, (const uint8_t *)"cats and moods", 14,
	                                      &row_len)
	            == SITU_OK
	    && fzn_stickers_local_message_build_pack_row(m, sizeof(m), (uint8_t)FZN_CMD_STICKERS, row, row_len, &n)
	               == SITU_OK) {
		framed(&held, 0, m, n);
		framed(&cut, 0, m, n);
	}
	status_onto(&held, 0, FZN_STATUS_OK, NULL);
	bon(&c, &held);
	CHECK(fzn_rpc_sticker_list(&c, &out) == FZN_RPC_OK && out.count == 1 && out.entries[0].root[0] == 0x6c
	              && strcmp(out.entries[0].name, "cats and moods") == 0 && held.asked[0][0] == 0x16
	              && held.asked[0][1] == 0x80,
	      "the packs were not read in binary, by root and raw name");
	fzn_rpc_sticker_packs_release(&out);
	bon(&c, &cut);
	CHECK(fzn_rpc_sticker_list(&c, &out) != FZN_RPC_OK, "a packs listing cut before its STATUS was read as whole");
	fzn_rpc_sticker_packs_release(&out);
}

/* A PACK'S STICKERS, A PACK KEPT AND LET GO, IN BINARY, sec 1248: a row's
 * every field read as sent, asked by the root; kept answered with its root
 * and for whom; let go by its root; a refusal said in the node's words. */
static void test_stickers_in_binary(void)
{
	static struct bscript items, kept, gone, refused;
	static fzn_rpc_node_sticker_items_resp_t out;
	uint8_t root[32], row[160], m[176];
	uint32_t row_len = 0, n = 0;
	char ref[145];
	uint8_t got_root[32];
	int host_only = 1;

	memset(root, 0x6c, sizeof(root));
	if (fzn_stickers_local_item_row_build(row, sizeof(row), 7u, 1u, 2u, 16u, 8u, 8u, 112u, 48u, 0xffffffffu, 0xffu, 90u,
	                                      128u, 128u, (const uint8_t *)"waving", 6, &row_len)
	            == SITU_OK
	    && fzn_stickers_local_message_build_item_row(m, sizeof(m), (uint8_t)FZN_CMD_STICKERS, row, row_len, &n)
	               == SITU_OK)
		framed(&items, 0, m, n);
	status_onto(&items, 0, FZN_STATUS_OK, NULL);
	bon(&c, &items);
	CHECK(fzn_rpc_sticker_items(&c, "6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c", 64, &out)
	              == FZN_RPC_OK
	              && out.count == 1 && out.entries[0].id == 7u && out.entries[0].flags == 2u
	              && out.entries[0].text_limit == 16u && out.entries[0].text_w == 112u
	              && out.entries[0].text_fill == 0xffffffffu && out.entries[0].text_turn == 90u
	              && out.entries[0].main_h == 128u && strcmp(out.entries[0].description, "waving") == 0
	              && items.asked[0][0] == 0x16 && items.asked[0][1] == 0x82 && items.asked[0][2] == 0x6c,
	      "a pack's stickers were not read in binary, every field as sent, asked by its root");

	/* HELD AND NOT KEPT, sec 1798: by its whole reference, the binary ask by
	 * its root refused, the verb asked with the reference -- which opens it
	 * by its key -- and its flags read. */
	{
		static char held_ref[145];
		static char row_text[400];
		static const char *replies[1];
		struct script s = { { NULL }, 0, 1, 0, { { 0 } } };

		memset(held_ref, 'a', 144);
		memcpy(held_ref, "6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c", 64);
		held_ref[144] = '\0';
		snprintf(row_text, sizeof row_text, "ok 1 0 5,0,4,ring,0,0,0,0,0,00000000,00000000,0,64,64");
		replies[0] = row_text;
		s.replies[0] = replies[0];
		memset(&refused, 0, sizeof(refused));
		status_onto(&refused, 0, FZN_STATUS_ERROR, "no such pack is saved");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &refused;
		CHECK(fzn_rpc_sticker_items(&c, held_ref, 144, &out) == FZN_RPC_OK && out.count == 1
		              && out.entries[0].id == 5u && out.entries[0].flags == 4u
		              && !strncmp(s.asked[0], "list sticker ", 13) && strstr(s.asked[0], held_ref),
		      "a pack held and not kept was not listed by its whole reference, or its flags were lost");
		memset(&refused, 0, sizeof(refused));
	}

	if (fzn_stickers_local_kept_row_build(row, sizeof(row), root, 0u, &row_len) == SITU_OK
	    && fzn_stickers_local_message_build_kept(m, sizeof(m), (uint8_t)FZN_CMD_STICKERS, row, row_len, &n) == SITU_OK)
		framed(&kept, 0, m, n);
	status_onto(&kept, 0, FZN_STATUS_OK, NULL);
	bon(&c, &kept);
	memset(ref, '6', 144);
	memcpy(ref, "6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c", 64);
	ref[144] = '\0';
	CHECK(fzn_rpc_sticker_keep(&c, ref, 144, got_root, &host_only) == FZN_RPC_OK && got_root[0] == 0x6c
	              && host_only == 1 && kept.asked[0][1] == 0x84 && kept.asked[0][2] == 0x6c,
	      "a pack kept in binary was not answered with its root, kept for this host alone");

	status_onto(&gone, 0, FZN_STATUS_OK, NULL);
	bon(&c, &gone);
	CHECK(fzn_rpc_sticker_forget(&c, root) == FZN_RPC_OK && gone.asked[0][1] == 0x86 && gone.asked[0][2] == 0x6c,
	      "a pack was not let go in binary, by its root");

	status_onto(&refused, 0, FZN_STATUS_ERROR, "no such pack is saved");
	bon(&c, &refused);
	CHECK(fzn_rpc_sticker_forget(&c, root) != FZN_RPC_OK && strstr(c.error, "no such pack is saved"),
	      "a pack nobody keeps was not refused in the node's words");
}

/* THE LIBRARY IN BINARY, sec 1174: every field of a row read as sent, the
 * request's bytes, a listing cut before its STATUS refused, and a node
 * reading no binary asked the text join instead. */
static void test_library_in_binary(void)
{
	static struct bscript held, cut, old;
	static fzn_rpc_library_list_all_t out;
	uint8_t root[32], row[400], m[416];
	uint32_t row_len = 0, n = 0;

	memset(root, 0x7e, sizeof(root));
	if (fzn_files_local_library_row_build(row, sizeof(row), root, 20000u, 120000u, 2u, 1u, 0u,
	                                      (const uint8_t *)"video", 5, (const uint8_t *)"a holiday", 9, &row_len)
	            == SITU_OK
	    && fzn_files_local_message_build_library_row(m, sizeof(m), (uint8_t)FZN_CMD_FILES, row, row_len, &n)
	               == SITU_OK) {
		framed(&held, 0, m, n);
		framed(&cut, 0, m, n);
	}
	if (fzn_files_local_library_row_build(row, sizeof(row), root, 1u << 20, 0u, 1u, 0u, 500u, NULL, 0, NULL, 0,
	                                      &row_len)
	            == SITU_OK
	    && fzn_files_local_message_build_library_row(m, sizeof(m), (uint8_t)FZN_CMD_FILES, row, row_len, &n)
	               == SITU_OK)
		framed(&held, 0, m, n);
	status_onto(&held, 0, FZN_STATUS_OK, NULL);
	bon(&c, &held);
	CHECK(fzn_rpc_library_list(&c, &out) == FZN_RPC_OK && out.count == 2 && out.entries[0].root[0] == 0x7e
	              && strcmp(out.entries[0].name, "a holiday") == 0 && out.entries[0].name_len == 9
	              && strcmp(out.entries[0].kind, "video") == 0 && out.entries[0].size == 20000u
	              && out.entries[0].duration_ms == 120000u && out.entries[0].holders == 2
	              && out.entries[0].held_here && !out.entries[0].arriving_permille && out.entries[0].detail
	              && !out.entries[1].held_here && out.entries[1].arriving_permille == 500
	              && out.entries[1].name_len == 0 && held.asked[0][0] == 0x01 && held.asked[0][1] == 0x80,
	      "the library was not read in binary, every field of a row as sent");
	bon(&c, &cut);
	CHECK(fzn_rpc_library_list(&c, &out) != FZN_RPC_OK, "a library cut before its STATUS was read as whole");
	{
		struct script s = { { "ok 0 0", "ok " ID_A " " ID_B, "ok 0 0", "ok 0 0" }, 0, 4, 0, { { 0 } } };

		status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a channel's asking");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &old;
		CHECK(fzn_rpc_library_list(&c, &out) == FZN_RPC_OK && out.count == 0
		              && strncmp(s.asked[0], "list catalog", 12) == 0,
		      "a node reading no library in binary was not asked the text join");
	}
	fzn_rpc_library_list_release(&out);
}

/* ONE FILE'S ROW IN BINARY, sec 1190: the request names the root, the row
 * read as sent, a row for another file refused, a refusal said, and a node
 * reading no binary asked the text path. */
static void test_library_show_in_binary(void)
{
	static struct bscript held, wrong, absent, old;
	static fzn_rpc_library_show_resp_t out;
	uint8_t root[32], other[32], row[400], m[416];
	uint32_t row_len = 0, n = 0;

	memset(root, 0x7e, sizeof(root));
	memset(other, 0x7f, sizeof(other));
	if (fzn_files_local_library_row_build(row, sizeof(row), root, 20000u, 120000u, 2u, 1u, 0u,
	                                      (const uint8_t *)"video", 5, (const uint8_t *)"a holiday", 9, &row_len)
	            == SITU_OK
	    && fzn_files_local_message_build_library_row(m, sizeof(m), (uint8_t)FZN_CMD_FILES, row, row_len, &n)
	               == SITU_OK)
		framed(&held, 0, m, n);
	if (fzn_files_local_library_row_build(row, sizeof(row), other, 1u, 0u, 1u, 1u, 0u, NULL, 0, NULL, 0,
	                                      &row_len)
	            == SITU_OK
	    && fzn_files_local_message_build_library_row(m, sizeof(m), (uint8_t)FZN_CMD_FILES, row, row_len, &n)
	               == SITU_OK)
		framed(&wrong, 0, m, n);
	status_onto(&held, 0, FZN_STATUS_OK, NULL);
	status_onto(&wrong, 0, FZN_STATUS_OK, NULL);
	bon(&c, &held);
	CHECK(fzn_rpc_library_show(&c, root, &out) == FZN_RPC_OK && out.root[0] == 0x7e
	              && strcmp(out.name, "a holiday") == 0 && out.name_len == 9 && strcmp(out.kind, "video") == 0
	              && out.size == 20000u && out.duration_ms == 120000u && out.holders == 2 && out.held_here
	              && held.asked_len[0] == 34u && held.asked[0][0] == 0x01 && held.asked[0][1] == 0x82
	              && held.asked[0][2] == 0x7e && held.asked[0][33] == 0x7e,
	      "one file was not read in binary, by its root, every field as sent");
	bon(&c, &wrong);
	CHECK(fzn_rpc_library_show(&c, root, &out) != FZN_RPC_OK, "another file's row was read as the one asked");
	status_onto(&absent, 0, FZN_STATUS_ERROR, "that file is not in the library");
	bon(&c, &absent);
	CHECK(fzn_rpc_library_show(&c, root, &out) == FZN_RPC_ERR_STORAGE_IO
	              && strstr(c.error, "not in the library"),
	      "a file the node does not list was not said so");
	{
		struct script s = { { "ok 0 0" }, 0, 1, 0, { { 0 } } };

		status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a channel's asking");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &old;
		CHECK(fzn_rpc_library_show(&c, root, &out) != FZN_RPC_OK
		              && strncmp(s.asked[0], "list catalog", 12) == 0,
		      "a node reading no library in binary was not asked the text path");
	}
}

/* ONE FILE'S STATE IN BINARY, sec 1203: the request names the root, a
 * part-held row read as sent, ok alone read as not here, a second row and
 * a reply cut before its STATUS refused, a refusal said, and a node reading
 * no binary asked the verb. */
static void test_file_status_in_binary(void)
{
	static struct bscript part, whole, absent, two, cut, refused, old;
	static fzn_rpc_blob_status_resp_t out;
	static const char WHY[] = "the disk refused: File too large";
	uint8_t root[32], row[192], m[208];
	uint32_t row_len = 0, n = 0;

	memset(root, 0x6d, sizeof(root));
	if (fzn_files_local_file_row_build(row, sizeof(row), 2u, 3u, 40000u, 1u, 0u, 1u, 1u, (const uint8_t *)WHY,
	                                   (uint32_t)strlen(WHY), &row_len) == SITU_OK
	    && fzn_files_local_message_build_file_row(m, sizeof(m), (uint8_t)FZN_CMD_FILES, row, row_len, &n)
	               == SITU_OK) {
		framed(&part, 0, m, n);
		framed(&two, 0, m, n);
		framed(&two, 0, m, n);
		framed(&cut, 0, m, n);
	}
	if (fzn_files_local_file_row_build(row, sizeof(row), 3u, 3u, 40000u, 2u, 1u, 0u, 0u, NULL, 0u, &row_len) == SITU_OK
	    && fzn_files_local_message_build_file_row(m, sizeof(m), (uint8_t)FZN_CMD_FILES, row, row_len, &n)
	               == SITU_OK)
		framed(&whole, 0, m, n);
	status_onto(&part, 0, FZN_STATUS_OK, NULL);
	status_onto(&whole, 0, FZN_STATUS_OK, NULL);
	status_onto(&two, 0, FZN_STATUS_OK, NULL);
	status_onto(&absent, 0, FZN_STATUS_OK, NULL);
	bon(&c, &part);
	CHECK(fzn_rpc_blob_status(&c, root, &out) == FZN_RPC_OK && out.known && !out.complete
	              && out.leaves_held == 2u && out.leaf_count == 3u && out.byte_len == 40000u
	              && out.tier == FZN_RPC_BLOB_TIER_PRIVATE && part.asked_len[0] == 34u
	              && part.asked[0][0] == 0x01 && part.asked[0][1] == 0x83 && part.asked[0][2] == 0x6d
	              && part.asked[0][33] == 0x6d && !strcmp(out.why, WHY),
	      "a file part here was not read in binary, by its root, every field as sent");
	bon(&c, &whole);
	CHECK(fzn_rpc_blob_status(&c, root, &out) == FZN_RPC_OK && out.known && out.complete
	              && out.leaves_held == 3u && out.tier == FZN_RPC_BLOB_TIER_PUBLIC && !out.why[0],
	      "a file whole here, served to every contact, was not read so");
	bon(&c, &absent);
	CHECK(fzn_rpc_blob_status(&c, root, &out) == FZN_RPC_OK && !out.known,
	      "a file the node neither holds nor fetches was not read as unknown");
	bon(&c, &two);
	CHECK(fzn_rpc_blob_status(&c, root, &out) != FZN_RPC_OK && !out.known,
	      "two rows for one file were read as an answer");
	bon(&c, &cut);
	CHECK(fzn_rpc_blob_status(&c, root, &out) != FZN_RPC_OK && !out.known,
	      "a state cut before its STATUS was read as whole");
	status_onto(&refused, 0, FZN_STATUS_ERROR, "the file's state would not read");
	bon(&c, &refused);
	CHECK(fzn_rpc_blob_status(&c, root, &out) == FZN_RPC_ERR_STORAGE_IO && strstr(c.error, "would not read"),
	      "a refusal was not said");
	{
		struct script s = { { "ok 1 3 40000 partial private 0 stopped the disk refused: File too large" }, 0, 1, 0, { { 0 } } };

		status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a channel's asking");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &old;
		CHECK(fzn_rpc_blob_status(&c, root, &out) == FZN_RPC_OK && out.known && out.leaves_held == 1u
		              && strncmp(s.asked[0], "get file 6d6d", 13) == 0
		              && !strcmp(out.why, "the disk refused: File too large"),
		      "a node reading no file state in binary was not asked the verb, or why it stands not read");
	}
}

/* THE LIBRARY'S SMALL WRITES IN BINARY, sec 1957: a put stopped, a word, a
 * copy kept and a fetch from an offset asked in their bytes, the
 * duplicates' figures read from their row, and a node reading no binary
 * asked the verbs. */
static void test_files_verbs_in_binary(void)
{
	static struct bscript ok, said, refused, old;
	fzn_rpc_duplicates_said_t d;
	uint8_t root[32], row[64], m[80];
	uint32_t row_len = 0, n = 0;

	memset(root, 0x6d, sizeof(root));
	status_onto(&ok, 0, FZN_STATUS_OK, NULL);
	status_onto(&ok, 1, FZN_STATUS_OK, NULL);
	status_onto(&ok, 2, FZN_STATUS_OK, NULL);
	status_onto(&ok, 3, FZN_STATUS_OK, NULL);
	bon(&c, &ok);
	CHECK(fzn_rpc_blob_add_cancel_now(&c) == FZN_RPC_OK && ok.asked_len[0] == 11u && ok.asked[0][0] == 0x01
	              && ok.asked[0][1] == 0x95 && ok.asked[0][10] == 1u,
	      "a put stopped now was not asked in binary");
	CHECK(fzn_rpc_library_tag(&c, root, "title", "Hi", 2u) == FZN_RPC_OK && ok.asked[1][1] == 0x96
	              && ok.asked[1][34] == 1u && ok.asked[1][35] == 5u && ok.asked[1][41] == 0u && ok.asked[1][42] == 2u
	              && ok.asked[1][43] == 'H',
	      "a word was not asked in binary, its name and value as given");
	CHECK(fzn_rpc_library_duplicate_keep(&c, root, 2) == FZN_RPC_OK && ok.asked[2][1] == 0x97
	              && ok.asked[2][34] == 2u,
	      "a copy kept only was not asked in binary");
	CHECK(fzn_rpc_blob_fetch_at(&c, root, 65536u) == FZN_RPC_OK && ok.asked[3][1] == 0x9a
	              && ok.asked[3][39] == 1u && ok.asked[3][41] == 0u,
	      "a fetch from an offset was not asked in binary");
	if (fzn_files_local_duplicates_row_build(row, sizeof(row), 5u, 4u, 0u, 2u, 3u, 9000u, &row_len) == SITU_OK
	    && fzn_files_local_message_build_duplicates_row(m, sizeof(m), (uint8_t)FZN_CMD_FILES, row, row_len, &n)
	               == SITU_OK)
		framed(&said, 0, m, n);
	status_onto(&said, 0, FZN_STATUS_OK, NULL);
	bon(&c, &said);
	CHECK(fzn_rpc_library_duplicates_said(&c, &d) == FZN_RPC_OK && d.media == 5u && d.printed == 4u
	              && d.groups == 2u && d.copies == 3u && d.bytes == 9000u && said.asked_len[0] == 2u,
	      "the duplicates' figures were not read from their row");
	status_onto(&refused, 0, FZN_STATUS_ERROR, "no such group");
	bon(&c, &refused);
	CHECK(fzn_rpc_library_duplicate_keep(&c, root, 1) == FZN_RPC_ERR_STORAGE_IO && strstr(c.error, "no such group"),
	      "a copy kept refused was not said in the node's words");
	{
		struct script s = { { "ok 1 2 3 4 5 6", "ok" }, 0, 2, 0, { { 0 } } };

		status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a files request");
		status_onto(&old, 1, FZN_STATUS_MALFORMED, "not a files request");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &old;
		CHECK(fzn_rpc_library_duplicates_said(&c, &d) == FZN_RPC_OK && d.media == 1u && d.bytes == 6u
		              && strcmp(s.asked[0], "get duplicates") == 0 && fzn_rpc_blob_add_cancel(&c, 7u) == FZN_RPC_OK
		              && strcmp(s.asked[1], "remove put 7") == 0,
		      "a node reading no library writes in binary was not asked the verbs");
	}
}

/* THE CALENDAR AND ITS KIN IN BINARY, sec 1957: each request's bytes, its
 * rows read, a cut answer refused, and a node reading no binary asked the
 * verb. */
static void test_calendar_in_binary(void)
{
	static struct bscript agenda, tasks, made, ok, meta, written, folder, cut, old;
	static fzn_rpc_agenda_row_t rows[4];
	uint8_t id[32], got[32], row[400], m[420];
	uint32_t row_len = 0, n = 0;
	size_t count = 0, total = 0, w = 0, l = 0, next = 0;
	uint64_t bytes = 0;
	char labels[16];
	size_t labels_len = 0;
	uint32_t colour = 0;

	memset(id, 0x4d, sizeof(id));
	/* TWO OCCURRENCES, the first before 1970's start of the window. */
	if (fzn_notes_local_agenda_row_build(row, sizeof(row), -60, 3600, 3u, 6u, id, (const uint8_t *)"Hi", 2u,
	                                     &row_len) == SITU_OK
	    && fzn_notes_local_message_build_agenda_row(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n)
	               == SITU_OK) {
		framed(&agenda, 0, m, n);
		framed(&agenda, 0, m, n);
		framed(&cut, 0, m, n);
	}
	status_onto(&agenda, 0, FZN_STATUS_OK, NULL);
	bon(&c, &agenda);
	CHECK(fzn_rpc_agenda(&c, 1000, 2000, rows, 1, &count, &total) == FZN_RPC_OK && count == 1u && total == 2u
	              && rows[0].start == -60 && rows[0].end == 3600 && rows[0].all_day == 1u && rows[0].cancelled == 1u
	              && rows[0].type == 6u && rows[0].id[31] == 0x4d && rows[0].title_len == 2u
	              && strcmp(rows[0].title, "Hi") == 0 && agenda.asked_len[0] == 18u && agenda.asked[0][0] == 0x08
	              && agenda.asked[0][1] == 0x93 && agenda.asked[0][8] == 0x03 && agenda.asked[0][9] == 0xe8
	              && agenda.asked[0][16] == 0x07 && agenda.asked[0][17] == 0xd0,
	      "the agenda was not asked in binary, its window as sent, its rows read to the room given");
	bon(&c, &cut);
	CHECK(fzn_rpc_agenda(&c, 1000, 2000, rows, 4, &count, &total) != FZN_RPC_OK,
	      "an agenda cut before its STATUS was read as whole");
	if (fzn_notes_local_task_row_build(row, sizeof(row), 1u, 86400, 1u, id, 2u, (const uint8_t *)"Do", 2u,
	                                   &row_len) == SITU_OK
	    && fzn_notes_local_message_build_task_row(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n)
	               == SITU_OK)
		framed(&tasks, 0, m, n);
	status_onto(&tasks, 0, FZN_STATUS_OK, NULL);
	bon(&c, &tasks);
	CHECK(fzn_rpc_tasks(&c, 1, rows, 4, &count, &total) == FZN_RPC_OK && count == 1u && total == 1u
	              && rows[0].type == 7u && rows[0].all_day == 1u && rows[0].start == 86400 && rows[0].end == 1
	              && rows[0].depth == 2u && strcmp(rows[0].title, "Do") == 0 && tasks.asked_len[0] == 3u
	              && tasks.asked[0][1] == 0x95 && tasks.asked[0][2] == 1u,
	      "the tasks were not asked in binary, every field of a row read");
	if (fzn_notes_local_added_build(row, sizeof(row), id, &row_len) == SITU_OK
	    && fzn_notes_local_message_build_added(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n) == SITU_OK)
		framed(&made, 0, m, n);
	status_onto(&made, 0, FZN_STATUS_OK, NULL);
	bon(&c, &made);
	memset(got, 0, sizeof(got));
	CHECK(fzn_rpc_occurrence_split(&c, id, 0x65000000, got) == FZN_RPC_OK && got[0] == 0x4d
	              && made.asked[0][1] == 0x92 && made.asked[0][34] == 5u && made.asked[0][39] == 0x65,
	      "a split was not asked in binary as what 5, its new note read from its row");
	status_onto(&ok, 0, FZN_STATUS_OK, NULL);
	status_onto(&ok, 1, FZN_STATUS_ERROR, "not a task");
	bon(&c, &ok);
	CHECK(fzn_rpc_task_done(&c, id, 1) == FZN_RPC_OK && ok.asked[0][1] == 0x92 && ok.asked[0][34] == 1u
	              && fzn_rpc_occurrence_skip(&c, id, 7) == FZN_RPC_ERR_STORAGE_IO && strstr(c.error, "not a task")
	              && ok.asked[1][34] == 3u && ok.asked[1][42] == 7u,
	      "a task done or a skip was not asked in binary, or a refusal not said in the node's words");
	if (fzn_notes_local_meta_row_build(row, sizeof(row), 0xff0000ffu, (const uint8_t *)"a\0b", 3u, &row_len)
	            == SITU_OK
	    && fzn_notes_local_message_build_meta_row(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n)
	               == SITU_OK)
		framed(&meta, 0, m, n);
	status_onto(&meta, 0, FZN_STATUS_OK, NULL);
	bon(&c, &meta);
	CHECK(fzn_rpc_note_meta(&c, id, labels, sizeof(labels), &labels_len, &colour) == FZN_RPC_OK
	              && colour == 0xff0000ffu && labels_len == 3u && memcmp(labels, "a\0b", 3) == 0
	              && meta.asked_len[0] == 66u && meta.asked[0][1] == 0x97 && meta.asked[0][2] == 0
	              && meta.asked[0][65] == 0x4d,
	      "a note's meta was not asked in binary, its colour and labels read");
	if (fzn_notes_local_written_build(row, sizeof(row), 300u, 0u, 0u, 0u, &row_len) == SITU_OK
	    && fzn_notes_local_message_build_written(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n) == SITU_OK)
		framed(&written, 0, m, n);
	status_onto(&written, 0, FZN_STATUS_OK, NULL);
	bon(&c, &written);
	CHECK(fzn_rpc_note_part_write(&c, id, 2u, "/tmp/x", &bytes) == FZN_RPC_OK && bytes == 300u
	              && written.asked[0][1] == 0x99 && written.asked[0][34] == 1u && written.asked[0][42] == 2u
	              && written.asked[0][44] == 6u && written.asked[0][45] == '/',
	      "a part written out was not asked in binary, its size read");
	if (fzn_notes_local_written_build(row, sizeof(row), 900u, 4u, 1u, 9u, &row_len) == SITU_OK
	    && fzn_notes_local_message_build_written(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n) == SITU_OK)
		framed(&folder, 0, m, n);
	status_onto(&folder, 0, FZN_STATUS_OK, NULL);
	bon(&c, &folder);
	CHECK(fzn_rpc_notes_folder_write_page(&c, id, FZN_RPC_FOLDER_ICS, "/tmp/x.ics", 3u, &w, &l, &bytes, &next)
	                      == FZN_RPC_OK
	              && w == 4u && l == 1u && bytes == 900u && next == 9u && folder.asked[0][34] == 5u
	              && folder.asked[0][42] == 3u,
	      "a folder's page was not asked in binary as ics from 3, every number read");
	{
		static const char two[] = "ok 2 0 60,3660,0,6,4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d,a "
		                          "70,80,0,6,4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d,b";
		struct script s = { { two, "ok" }, 0, 2, 0, { { 0 } } };

		status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a notes request");
		status_onto(&old, 1, FZN_STATUS_MALFORMED, "not a notes request");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &old;
		CHECK(fzn_rpc_agenda(&c, 0, 100, rows, 4, &count, &total) == FZN_RPC_OK && count == 2u && total == 2u
		              && rows[1].start == 70 && strncmp(s.asked[0], "list agenda 0 100 0", 19) == 0
		              && fzn_rpc_task_done(&c, id, 0) == FZN_RPC_OK
		              && strncmp(s.asked[1], "set note 4d4d", 13) == 0 && strstr(s.asked[1], " undone"),
		      "a node reading no calendar in binary was not asked the verbs");
	}
}

/* THE NOTEBOOK'S WRITES IN BINARY, sec 1218: an add's id read from its
 * row, a change's request bytes, a refusal in the node's words, a second
 * row refused, and a node reading no binary asked the verb. */
static void test_note_writes_in_binary(void)
{
	static struct bscript added, ok, refused, two, old;
	uint8_t id[32], got[32], row[64], m[80];
	uint32_t row_len = 0, n = 0;

	memset(id, 0x4d, sizeof(id));
	if (fzn_notes_local_added_build(row, sizeof(row), id, &row_len) == SITU_OK
	    && fzn_notes_local_message_build_added(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n) == SITU_OK) {
		framed(&added, 0, m, n);
		framed(&two, 0, m, n);
		framed(&two, 0, m, n);
	}
	status_onto(&added, 0, FZN_STATUS_OK, NULL);
	status_onto(&two, 0, FZN_STATUS_OK, NULL);
	status_onto(&ok, 0, FZN_STATUS_OK, NULL);
	status_onto(&refused, 0, FZN_STATUS_ERROR, "no such note");
	bon(&c, &added);
	CHECK(fzn_rpc_note_add(&c, NULL, 2u, "shop", 4u, got) == FZN_RPC_OK && got[0] == 0x4d && got[31] == 0x4d
	              && added.asked[0][0] == 0x08 && added.asked[0][1] == 0x89 && added.asked[0][2] == 0
	              && added.asked[0][35] == 2 && added.asked[0][36] == 4,
	      "an add was not asked in binary, its id read from its row");
	bon(&c, &two);
	CHECK(fzn_rpc_note_add(&c, NULL, 1u, "x", 1u, got) != FZN_RPC_OK, "two ids for one add were read as an answer");
	bon(&c, &ok);
	CHECK(fzn_rpc_note_set(&c, id, FZN_RPC_NOTE_SET_TRASH, NULL, 0) == FZN_RPC_OK && ok.asked[0][1] == 0x8b
	              && ok.asked[0][34] == 7,
	      "a trash was not asked in binary as field 7");
	bon(&c, &refused);
	CHECK(fzn_rpc_note_item(&c, id, FZN_RPC_NOTE_ITEM_TICK, 3u, NULL, 0) == FZN_RPC_ERR_STORAGE_IO
	              && strstr(c.error, "no such note"),
	      "a refused item was not said in the node's words");
	/* WHOSE LIST, sec 2440, goes with the item; a node from before is asked as it reads. */
	ok.at = 0;
	bon(&c, &ok);
	CHECK(fzn_rpc_note_item_of(&c, got, id, FZN_RPC_NOTE_ITEM_TICK, 3u, NULL, 0) == FZN_RPC_OK && ok.asked[0][1] == 0xb5
	              && !memcmp(ok.asked[0] + 2, got, 32) && !memcmp(ok.asked[0] + 34, id, 32) && ok.asked[0][66] == 2,
	      "a tick in another's list did not say whose it is");
	CHECK(fzn_rpc_note_item_of(&c, got, id, FZN_RPC_NOTE_ITEM_REMOVE, 3u, NULL, 0) != FZN_RPC_OK && strstr(c.error, "not changed"),
	      "an item was taken out of another's list");
	{
		struct script s = { { "ok" }, 0, 1, 0, { { 0 } } };

		status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a notes request");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &old;
		CHECK(fzn_rpc_note_set(&c, id, FZN_RPC_NOTE_SET_PIN, NULL, 0) == FZN_RPC_OK
		              && strncmp(s.asked[0], "set note 4d4d", 13) == 0 && strstr(s.asked[0], " pin"),
		      "a node reading no binary was not asked the verb");
	}
	/* WHICH VERSION, AND WHAT WAS SEEN, sec 2011: in binary after the value,
	 * ROW from 1 and SEEN raw; by the verb after the id. */
	{
		static const uint8_t seen[16] = { 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab,
			                          0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab };
		const fzn_rpc_note_at_t at = { 1, seen };
		struct script s = { { "ok" }, 0, 1, 0, { { 0 } } };

		ok.at = 0;
		old.at = 0;
		bon(&c, &ok);
		CHECK(fzn_rpc_note_set_at(&c, id, &at, FZN_RPC_NOTE_SET_TRASH, NULL, 0) == FZN_RPC_OK
		              && ok.asked[0][34] == 7 && ok.asked[0][37] == 0 && ok.asked[0][38] == 2
		              && ok.asked[0][39] == 0xab && ok.asked[0][54] == 0xab,
		      "a trash of a version was not asked in binary with its row and what was seen");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &old;
		CHECK(fzn_rpc_note_set_at(&c, id, &at, FZN_RPC_NOTE_SET_TRASH, NULL, 0) == FZN_RPC_OK
		              && strstr(s.asked[0], "4d row 1 seen abababababababababababababababab trash"),
		      "a node reading no binary was not asked the verb with the row and what was seen");
	}
}

/* THE NOTES UNDER A PARENT IN BINARY, sec 1191: the request's sharer and
 * parent, every field read, a title past the write bound listed whole
 * (sec 1194), the pending bit said as `pending`, a listing
 * cut before its STATUS refused, and an old node asked the verbs. */
static void test_notes_in_binary(void)
{
	static struct bscript held, cut, old;
	static fzn_rpc_notes_list_resp_t out;
	uint8_t id[32], parent[32], sharer[32], row[1400], m[1416];
	char title[200];
	uint32_t row_len = 0, n = 0;

	memset(id, 0x5a, sizeof(id));
	memset(parent, 0x3c, sizeof(parent));
	memset(sharer, 0xc4, sizeof(sharer));
	memset(title, 'x', sizeof(title));
	memcpy(title + 98, "\xc3\xa9", 2); /* an e-acute past the write bound of 100, listed */
	if (fzn_notes_local_note_row_build(row, sizeof(row), id, 2u, 0x81u, 1u, 0u, (const uint8_t *)"milk", 4,
	                                   (const uint8_t *)"a\0b", 3, 0, 1, &row_len)
	            == SITU_OK
	    && fzn_notes_local_message_build_note_row(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n)
	               == SITU_OK) {
		framed(&held, 0, m, n);
		framed(&cut, 0, m, n);
	}
	if (fzn_notes_local_note_row_build(row, sizeof(row), parent, 1u, 0u, 0u, 1u, (const uint8_t *)title, 200,
	                                   NULL, 0, 1, 2, &row_len)
	            == SITU_OK
	    && fzn_notes_local_message_build_note_row(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n)
	               == SITU_OK)
		framed(&held, 0, m, n);
	status_onto(&held, 0, FZN_STATUS_OK, NULL);
	bon(&c, &held);
	CHECK(fzn_rpc_notes_list(&c, parent, sharer, 0, &out) == FZN_RPC_OK && out.count == 2
	              && out.entries[0].id[0] == 0x5a && out.entries[0].parent[0] == 0x3c
	              && strcmp(out.entries[0].title, "milk") == 0 && out.entries[0].content_type == 2
	              && out.entries[0].flags == 0x01 && out.entries[0].pending && !out.entries[1].pending
	              && out.entries[0].reachable && !out.entries[0].contested
	              && out.entries[0].labels_len == 3 && memcmp(out.entries[0].labels, "a\0b", 3) == 0
	              && out.entries[1].order == 1 && out.entries[1].contested && !out.entries[1].reachable
	              && out.entries[1].title_len == 200 && out.entries[0].versions == 1 && out.entries[1].version == 1
	              && out.entries[1].versions == 2 && held.asked_len[0] == 66u && held.asked[0][0] == 0x08
	              && held.asked[0][1] == 0x80 && held.asked[0][2] == 0xc4 && held.asked[0][34] == 0x3c,
	      "the notes were not read in binary, every field, a long title whole, pending said");
	bon(&c, &cut);
	CHECK(fzn_rpc_notes_list(&c, parent, NULL, 0, &out) != FZN_RPC_OK
	              && cut.asked[0][2] == 0 && cut.asked[0][33] == 0,
	      "a notes listing cut before its STATUS was read as whole, or this user's own not asked as zero");
	{
		/* A VERSION OF TWO, sec 2011, said after the labels; a row of one
		 * says neither. */
		struct script s = { { "ok 2 0 5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a,1,0,1,1,t,,1,2 "
			              "3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c,1,0,1,0,u," },
			            0, 1, 0, { { 0 } } };

		status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a channel's asking");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &old;
		CHECK(fzn_rpc_notes_list(&c, parent, NULL, 0, &out) == FZN_RPC_OK && out.count == 2
		              && out.entries[0].version == 1 && out.entries[0].versions == 2 && out.entries[1].versions == 0
		              && strncmp(s.asked[0], "list note", 9) == 0,
		      "a node reading no notes in binary was not asked the verbs, or a version not read from them");
	}
	fzn_rpc_notes_list_release(&out);
}

/* A GROUP'S NOTEBOOK IN BINARY, sec 1192: the group found by its id, its
 * sharers listed -- in binary too since sec 2002 -- each sharer's tree asked
 * by key in binary, the rows of every tree that answered together and one
 * that holds nothing passed over. */
static void test_group_notebook_in_binary(void)
{
	static struct bscript b;
	static fzn_rpc_notes_list_resp_t out;
	uint8_t chat[32], top[32], id[32], row[160], m[176];
	uint32_t row_len = 0, n = 0;
	struct script s = { { "ok 2 0 " ID_A ",contact,ann " ID_B ",group,bob" }, 0, 1, 0, { { 0 } } };

	memset(chat, 0xcd, sizeof(chat));
	memset(top, 0, sizeof(top));
	if (fzn_groups_local_row_build(row, sizeof(row), chat, 3u, 1u, 7u, (const uint8_t *)"team", 4, &row_len)
	            == SITU_OK
	    && fzn_groups_local_message_build_row(m, sizeof(m), (uint8_t)FZN_CMD_GROUPS, row, row_len, &n) == SITU_OK)
		framed(&b, 0, m, n);
	status_onto(&b, 0, FZN_STATUS_OK, NULL);
	for (size_t k = 0; k < 2; k++) {
		uint8_t key[32];

		memset(key, 0, sizeof(key));
		key[0] = k ? 0xbb : 0xaa;
		key[31] = k ? 0x02 : 0x01;
		if (fzn_notes_local_sharer_row_build(row, sizeof(row), key, (uint8_t)k, (const uint8_t *)(k ? "team" : "ann"),
		                                     k ? 4u : 3u, &row_len) == SITU_OK
		    && fzn_notes_local_message_build_sharer_row(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n)
		               == SITU_OK)
			framed(&b, 1, m, n);
	}
	status_onto(&b, 1, FZN_STATUS_OK, NULL);
	memset(id, 0x5a, sizeof(id));
	if (fzn_notes_local_note_row_build(row, sizeof(row), id, 1u, 0u, 0u, 0u, (const uint8_t *)"ann's", 5, NULL, 0, 0, 1,
	                                   &row_len)
	            == SITU_OK
	    && fzn_notes_local_message_build_note_row(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n)
	               == SITU_OK)
		framed(&b, 2, m, n);
	status_onto(&b, 2, FZN_STATUS_OK, NULL);
	status_onto(&b, 3, FZN_STATUS_ERROR, "no such note");
	on(&c, &s);
	c.binary_answer = bscripted;
	c.binary_ctx = &b;
	CHECK(fzn_rpc_notes_list(&c, top, chat, 1, &out) == FZN_RPC_OK && out.count == 1
	              && strcmp(out.entries[0].title, "ann's") == 0 && s.at == 0 && b.asked[1][1] == 0xab
	              && b.asked[1][2] == 4u && !memcmp(b.asked[1] + 3, "team", 4)
	              && b.asked_len[2] == 66u && b.asked[2][0] == 0x08 && b.asked[2][1] == 0x80
	              && b.asked[2][2] == 0xaa && b.asked[2][33] == 0x01 && b.asked_len[3] == 66u
	              && b.asked[3][2] == 0xbb,
	      "a group's notebook was not each sharer's tree asked in binary, by key");
	fzn_rpc_notes_list_release(&out);
}

/* THE NOTES' STAMP IN BINARY, sec 1199: the request's two bytes, the
 * number read, a stamp cut before its STATUS or sent twice refused, and an
 * old node asked `get notes`. */
static void test_notes_stamp_in_binary(void)
{
	static struct bscript held, cut, twice, old;
	uint8_t row[16], m[32];
	uint32_t row_len = 0, n = 0;
	uint64_t stamp = 0;

	if (fzn_notes_local_stamp_row_build(row, sizeof(row), 300u, &row_len) == SITU_OK
	    && fzn_notes_local_message_build_stamp_row(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n)
	               == SITU_OK) {
		framed(&held, 0, m, n);
		framed(&cut, 0, m, n);
		framed(&twice, 0, m, n);
		framed(&twice, 0, m, n);
	}
	status_onto(&held, 0, FZN_STATUS_OK, NULL);
	status_onto(&twice, 0, FZN_STATUS_OK, NULL);
	bon(&c, &held);
	CHECK(fzn_rpc_notes_stamp(&c, &stamp) == FZN_RPC_OK && stamp == 300u && held.asked_len[0] == 2u
	              && held.asked[0][0] == 0x08 && held.asked[0][1] == 0x82,
	      "the notes' stamp was not read in binary");
	bon(&c, &cut);
	CHECK(fzn_rpc_notes_stamp(&c, &stamp) != FZN_RPC_OK, "a stamp cut before its STATUS was read as whole");
	bon(&c, &twice);
	CHECK(fzn_rpc_notes_stamp(&c, &stamp) != FZN_RPC_OK, "two stamps in one answer were taken");
	{
		struct script s = { { "ok 42" }, 0, 1, 0, { { 0 } } };

		status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a channel's asking");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &old;
		CHECK(fzn_rpc_notes_stamp(&c, &stamp) == FZN_RPC_OK && stamp == 42u && !strcmp(s.asked[0], "get notes"),
		      "an old node was not asked the stamp in text");
	}
}

/* THIS USER'S SHARES IN BINARY, sec 1200: a contact's row by name, a
 * group's with its catching up, the request's two bytes, a listing cut
 * before its STATUS refused, and an old node asked `list share`. */
static void test_shares_in_binary(void)
{
	static struct bscript held, cut, old;
	static fzn_rpc_notes_shares_resp_t out;
	uint8_t sub[32], row[128], m[144];
	uint32_t row_len = 0, n = 0;

	memset(sub, 0x3c, sizeof(sub));
	if (fzn_notes_local_share_row_build(row, sizeof(row), sub, 0u, 0u, (const uint8_t *)"carol", 5, &row_len)
	            == SITU_OK
	    && fzn_notes_local_message_build_share_row(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n) == SITU_OK) {
		framed(&held, 0, m, n);
		framed(&cut, 0, m, n);
	}
	if (fzn_notes_local_share_row_build(row, sizeof(row), sub, 1u, 1u, (const uint8_t *)"family", 6, &row_len)
	            == SITU_OK
	    && fzn_notes_local_message_build_share_row(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n) == SITU_OK)
		framed(&held, 0, m, n);
	status_onto(&held, 0, FZN_STATUS_OK, NULL);
	bon(&c, &held);
	CHECK(fzn_rpc_notes_shares_outgoing(&c, &out) == FZN_RPC_OK && out.count == 2 && out.entries[0].subtree[0] == 0x3c
	              && strcmp(out.entries[0].peer, "carol") == 0 && !out.entries[0].to_group
	              && strcmp(out.entries[1].peer, "family") == 0 && out.entries[1].to_group
	              && out.entries[1].backfill && held.asked_len[0] == 2u && held.asked[0][1] == 0x84,
	      "this user's shares were not read in binary, a group's with its catching up");
	bon(&c, &cut);
	CHECK(fzn_rpc_notes_shares_outgoing(&c, &out) != FZN_RPC_OK, "a shares listing cut before its STATUS was read as whole");
	{
		struct script s = { { "ok 1 0 3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c,@family,0" },
			            0, 1, 0, { { 0 } } };

		status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a channel's asking");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &old;
		CHECK(fzn_rpc_notes_shares_outgoing(&c, &out) == FZN_RPC_OK && out.count == 1 && out.entries[0].to_group
		              && !out.entries[0].backfill && !strcmp(s.asked[0], "list share 0"),
		      "an old node was not asked `list share`");
	}
}

/* A NOTE'S FIELDS ROW framed onto answer `i`, sec 1201, its text `length`. */
static void fields_onto(struct bscript *s, size_t i, uint32_t length, const uint8_t *ref, uint32_t ref_len)
{
	uint8_t parent[32], row[400], m[416];
	uint32_t row_len = 0, n = 0;

	memset(parent, 0xcd, sizeof(parent));
	if (fzn_notes_local_note_fields_build(row, sizeof(row), 1u, 0x01u, 1000u, 2000u, parent, 0u, length, 1u, 0u,
	                                      0xFF8000C0u, (const uint8_t *)"milk", 4, (const uint8_t *)"a\0b", 3, ref,
	                                      ref_len, NO_VERSION, 1u, 2u, &row_len)
	            == SITU_OK
	    && fzn_notes_local_message_build_note_fields(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n)
	               == SITU_OK)
		framed(s, i, m, n);
}

static void piece_onto(struct bscript *s, size_t i, uint32_t at, const char *text)
{
	uint8_t row[64], m[80];
	uint32_t row_len = 0, n = 0;

	if (fzn_notes_local_note_text_build(row, sizeof(row), at, (const uint8_t *)text, (uint32_t)strlen(text),
	                                    &row_len)
	            == SITU_OK
	    && fzn_notes_local_message_build_note_text(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n)
	               == SITU_OK)
		framed(s, i, m, n);
}

/* ONE NOTE WHOLE IN BINARY, sec 1201: fields, meta and text in pieces read,
 * the request's sharer and id, a piece out of order and a text short of its
 * length each refused, and an old node said to read none. */
static void test_note_open_in_binary(void)
{
	static struct bscript held, gap, shorter, old;
	static fzn_rpc_note_open_t out;
	uint8_t id[32], sharer[32];

	memset(id, 0x5a, sizeof(id));
	memset(sharer, 0xc4, sizeof(sharer));
	fields_onto(&held, 0, 11u, NULL, 0);
	piece_onto(&held, 0, 0, "two pi");
	piece_onto(&held, 0, 6, "nts");
	piece_onto(&held, 0, 9, ", ");
	status_onto(&held, 0, FZN_STATUS_OK, NULL);
	bon(&c, &held);
	CHECK(fzn_rpc_note_open(&c, sharer, id, &out) == FZN_RPC_OK && out.content_type == 1 && out.flags == 0x01
	              && out.created_ms == 1000u && out.edited_ms == 2000u && out.parent[0] == 0xcd && !out.pending
	              && out.length == 11u && out.reachable && !out.contested && out.colour == 0xFF8000C0u
	              && !strcmp(out.title, "milk") && out.labels_len == 3 && !memcmp(out.labels, "a\0b", 3)
	              && out.ref_len == 0 && out.text_len == 11u && !strcmp(out.text, "two pints, ")
	              && held.asked_len[0] == 66u && held.asked[0][1] == 0x86 && held.asked[0][2] == 0xc4
	              && held.asked[0][34] == 0x5a && out.row == 1 && out.versions == 2,
	      "a note was not read whole in binary, its text from its pieces");
	/* ONE VERSION ASKED, sec 2023: note_at, the row from 1 after the id. */
	{
		static struct bscript at;

		fields_onto(&at, 0, 0u, NULL, 0);
		status_onto(&at, 0, FZN_STATUS_OK, NULL);
		bon(&c, &at);
		CHECK(fzn_rpc_note_open_at(&c, NULL, id, 1, &out) == FZN_RPC_OK && out.row == 1 && out.versions == 2
		              && at.asked_len[0] == 68u && at.asked[0][1] == FZN_NOTES_LOCAL_OP_NOTE_AT
		              && at.asked[0][66] == 0 && at.asked[0][67] == 2,
		      "a version asked by its row was not asked as note_at, its row from 1");
	}
	fields_onto(&gap, 0, 11u, NULL, 0);
	/* OVERLAPPING THE LAST, its bytes still adding up to the length: only
	 * the order says it is no text. */
	piece_onto(&gap, 0, 0, "two pi");
	piece_onto(&gap, 0, 5, "nts, ");
	status_onto(&gap, 0, FZN_STATUS_OK, NULL);
	bon(&c, &gap);
	CHECK(fzn_rpc_note_open(&c, NULL, id, &out) != FZN_RPC_OK, "a piece not starting where the last ended was taken");
	fields_onto(&shorter, 0, 11u, NULL, 0);
	piece_onto(&shorter, 0, 0, "two pi");
	status_onto(&shorter, 0, FZN_STATUS_OK, NULL);
	bon(&c, &shorter);
	CHECK(fzn_rpc_note_open(&c, NULL, id, &out) != FZN_RPC_OK, "a text short of its length was taken");
	status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a channel's asking");
	bon(&c, &old);
	CHECK(fzn_rpc_note_open(&c, NULL, id, &out) == FZN_RPC_ERR_UNKNOWN_MSG_TYPE,
	      "a node reading no note in binary was not said so");
	fzn_rpc_note_open_release(&out);
}

/* A NOTE'S FIELDS ROW of kind `type`, sec 2002, onto answer `i`. */
/* THE VERSION the fields below name, none where a test does not say. */
static const uint8_t *fields_version = NO_VERSION;
static void typed_fields_onto(struct bscript *s, size_t i, uint16_t type, uint32_t length, const uint8_t *ref,
                              uint32_t ref_len)
{
	uint8_t parent[32], row[400], m[416];
	uint32_t row_len = 0, n = 0;

	memset(parent, 0xcd, sizeof(parent));
	if (fzn_notes_local_note_fields_build(row, sizeof(row), type, 0x01u, 1000u, 2000u, parent, 0u, length, 1u, 0u,
	                                      0u, (const uint8_t *)"milk", 4, NULL, 0, ref, ref_len, fields_version, 0u, 1u,
	                                      &row_len)
	            == SITU_OK
	    && fzn_notes_local_message_build_note_fields(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n)
	               == SITU_OK)
		framed(s, i, m, n);
}

static void raw_piece_onto(struct bscript *s, size_t i, const uint8_t *piece, uint32_t len)
{
	uint8_t row[64], m[80];
	uint32_t row_len = 0, n = 0;

	if (fzn_notes_local_note_text_build(row, sizeof(row), 0, piece, len, &row_len) == SITU_OK
	    && fzn_notes_local_message_build_note_text(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n)
	               == SITU_OK)
		framed(s, i, m, n);
}

static void sharer_onto(struct bscript *s, size_t i, uint8_t first, uint8_t kind, const char *name)
{
	uint8_t key[32], row[128], m[140];
	uint32_t row_len = 0, n = 0;

	memset(key, first, sizeof(key));
	if (fzn_notes_local_sharer_row_build(row, sizeof(row), key, kind, (const uint8_t *)name, (uint32_t)strlen(name),
	                                     &row_len) == SITU_OK
	    && fzn_notes_local_message_build_sharer_row(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n)
	               == SITU_OK)
		framed(s, i, m, n);
}

/* THE OLDER NOTE CALLS IN BINARY, sec 2002: a note shown, a checklist's
 * items as the clients' text, an attachment's reference, a note made with
 * its text, title and text changed as one, a checklist's item rewritten
 * and ticked, a group share, and the shares both ways -- each asked in the
 * schema's bytes; and a node that reads none asked by the verbs. */
static void test_older_note_calls_in_binary(void)
{
	static struct bscript show, list, ref, add, whole, items, share, shares;
	static fzn_rpc_notes_show_resp_t out;
	static fzn_rpc_notes_add_resp_t made;
	static fzn_rpc_notes_shares_resp_t both;
	static const uint8_t raw_items[] = { 0x81, 0x00, 0x03, 'e', 'g', 'g' };
	static const uint8_t had_items[] = { 0x00, 0x00, 0x03, 'e', 'g', 'g' };
	static const char want_items[] = { 0x01, 0x00, 0x04, 'e', 'g', 'g', 's' };
	uint8_t id[32], sharer[32], reference[72], root[32], key[32];
	uint64_t length = 0;

	memset(id, 0x5a, sizeof(id));
	memset(sharer, 0xc4, sizeof(sharer));
	typed_fields_onto(&show, 0, 1u, 5u, NULL, 0);
	piece_onto(&show, 0, 0, "hello");
	status_onto(&show, 0, FZN_STATUS_OK, NULL);
	bon(&c, &show);
	CHECK(fzn_rpc_notes_show(&c, id, sharer, 0, &out) == FZN_RPC_OK && !strcmp(out.title, "milk")
	              && out.text_len == 5u && !memcmp(out.text, "hello", 5) && out.parent[0] == 0xcd
	              && out.created_at_ms == 1000u && out.reachable && show.asked[0][0] == FZN_CMD_NOTES
	              && show.asked[0][1] == 0x86 && show.asked[0][2] == 0xc4 && show.asked[0][34] == 0x5a,
	      "a note was not shown in binary, from the sharer's tree");

	typed_fields_onto(&list, 0, 2u, sizeof(raw_items), NULL, 0);
	raw_piece_onto(&list, 0, raw_items, sizeof(raw_items));
	status_onto(&list, 0, FZN_STATUS_OK, NULL);
	bon(&c, &list);
	CHECK(fzn_rpc_notes_show(&c, id, NULL, 0, &out) == FZN_RPC_OK && out.content_type == 2u && out.text_len == 6u
	              && out.text[0] == 0x01 && !memcmp(out.text + 1, "\0\3egg", 5) && list.asked[0][2] == 0,
	      "a checklist's items were not shown as the clients' text, the tick alone kept");

	for (size_t i = 0; i < sizeof(reference); i++)
		reference[i] = (uint8_t)(i < 32 ? 0x11 : i < 64 ? 0x22 : i == 71 ? 0x2a : 0);
	typed_fields_onto(&ref, 0, 4u, 72u, reference, sizeof(reference));
	status_onto(&ref, 0, FZN_STATUS_OK, NULL);
	typed_fields_onto(&ref, 1, 1u, 0u, NULL, 0);
	status_onto(&ref, 1, FZN_STATUS_OK, NULL);
	bon(&c, &ref);
	CHECK(fzn_rpc_note_ref(&c, id, NULL, 0, root, key, &length) == FZN_RPC_OK && root[0] == 0x11 && root[31] == 0x11
	              && key[0] == 0x22 && length == 42u && ref.asked[0][1] == 0x86,
	      "an attachment's reference was not read from its note in binary");
	CHECK(fzn_rpc_note_ref(&c, id, NULL, 0, root, key, &length) != FZN_RPC_OK && strstr(c.error, "not an attachment"),
	      "a note that is no attachment gave a reference");

	{
		uint8_t row[64], m[80];
		uint32_t row_len = 0, n = 0;

		if (fzn_notes_local_added_build(row, sizeof(row), id, &row_len) == SITU_OK
		    && fzn_notes_local_message_build_added(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n)
		               == SITU_OK)
			framed(&add, 0, m, n);
	}
	status_onto(&add, 0, FZN_STATUS_OK, NULL);
	status_onto(&add, 1, FZN_STATUS_OK, NULL);
	bon(&c, &add);
	CHECK(fzn_rpc_notes_add(&c, id, "Shop", 4u, "milk", 4u, 0u, 0, 0x0001, &made) == FZN_RPC_OK && made.id[0] == 0x5a
	              && add.asked[0][1] == 0x89 && add.asked[0][2] == 0x5a && add.asked[1][1] == 0x8d
	              && add.asked_len[1] == 2u + 32u + 4u + 4u + 2u + 4u + 2u + 16u && !memcmp(add.asked[1] + 44, "milk", 4),
	      "a note made with its text was not asked in binary, the text a piece after");

	typed_fields_onto(&whole, 0, 1u, 0u, NULL, 0);
	status_onto(&whole, 0, FZN_STATUS_OK, NULL);
	status_onto(&whole, 1, FZN_STATUS_OK, NULL);
	bon(&c, &whole);
	CHECK(fzn_rpc_notes_edit(&c, id, FZN_RPC_NOTES_EDIT_TITLE | FZN_RPC_NOTES_EDIT_TEXT, "New", 3u, "words", 5u)
	                      == FZN_RPC_OK
	              && whole.at == 2u && whole.asked[1][1] == 0xaa && whole.asked[1][34] == 3u
	              && !memcmp(whole.asked[1] + 35, "New", 3) && !memcmp(whole.asked[1] + 35 + 3 + 10, "words", 5),
	      "a title and text were not changed as one, `whole`, in binary");

	for (size_t i = 0; i < 2; i++) {
		typed_fields_onto(&items, i, 2u, sizeof(had_items), NULL, 0);
		raw_piece_onto(&items, i, had_items, sizeof(had_items));
		status_onto(&items, i, FZN_STATUS_OK, NULL);
	}
	status_onto(&items, 2, FZN_STATUS_OK, NULL);
	status_onto(&items, 3, FZN_STATUS_OK, NULL);
	bon(&c, &items);
	CHECK(fzn_rpc_notes_edit(&c, id, FZN_RPC_NOTES_EDIT_TEXT, NULL, 0u, want_items, sizeof(want_items)) == FZN_RPC_OK
	              && items.at == 4u && items.asked[2][1] == 0xad && items.asked[2][35] == 0
	              && !memcmp(items.asked[2] + 38, "eggs", 4) && items.asked[3][1] == 0x8c && items.asked[3][34] == 2u,
	      "a checklist's item was not rewritten and ticked in binary");

	/* A LIST WRITTEN WHOLE, sec 2440, over the version it was read at; an item added on
	 * another device between is read, joined, and the whole asked again. */
	{
		static struct bscript moved;
		static const uint8_t first[16] = { 0x11 }, second[16] = { 0x22 };
		static const uint8_t with_milk[] = { 0, 0, 3, 'e', 'g', 'g', 0, 0, 4, 'm', 'i', 'l', 'k' };
		static const uint8_t joined[] = { 1, 0, 4, 'e', 'g', 'g', 's', 0, 0, 4, 'm', 'i', 'l', 'k' };

		for (size_t i = 0; i < 4; i++) {
			if (i == 2)
				continue;
			fields_version = i < 3 ? first : second;
			typed_fields_onto(&moved, i, 2u, i < 3 ? sizeof(had_items) : sizeof(with_milk), NULL, 0);
			raw_piece_onto(&moved, i, i < 3 ? had_items : with_milk, i < 3 ? sizeof(had_items) : sizeof(with_milk));
			status_onto(&moved, i, FZN_STATUS_OK, NULL);
		}
		fields_version = NO_VERSION;
		status_onto(&moved, 2, FZN_STATUS_BUSY, "the checklist was changed since it was read");
		status_onto(&moved, 4, FZN_STATUS_OK, NULL);
		bon(&c, &moved);
		CHECK(fzn_rpc_notes_edit(&c, id, FZN_RPC_NOTES_EDIT_TEXT, NULL, 0u, want_items, sizeof(want_items)) == FZN_RPC_OK
		              && moved.at == 5u && moved.asked[2][1] == 0x8d && moved.asked[2][44 + sizeof(want_items) + 2] == 0x11,
		      "a checklist written whole did not say what version it was made of");
		CHECK(moved.asked[4][1] == 0x8d && moved.asked[4][43] == sizeof(joined)
		              && !memcmp(moved.asked[4] + 44, joined, sizeof(joined))
		              && moved.asked[4][44 + sizeof(joined) + 2] == 0x22,
		      "an item added on another device between went when a checklist was written whole");
	}

	status_onto(&share, 0, FZN_STATUS_OK, NULL);
	bon(&c, &share);
	CHECK(fzn_rpc_notes_share(&c, id, "team", 4u, 1, 1, &(fzn_rpc_notes_share_resp_t){ 0 }) == FZN_RPC_OK
	              && share.asked[0][1] == 0x8e && share.asked[0][34] == 1u && share.asked[0][35] == 1u
	              && share.asked[0][36] == 5u && !memcmp(share.asked[0] + 37, "@team", 5),
	      "a group share was not asked in binary with its catch-up");

	status_onto(&shares, 0, FZN_STATUS_OK, NULL);
	sharer_onto(&shares, 1, 0xb0, 0u, "bob");
	sharer_onto(&shares, 1, 0xb1, 1u, "team");
	status_onto(&shares, 1, FZN_STATUS_OK, NULL);
	{
		uint8_t row[96], m[112];
		uint32_t row_len = 0, n = 0;

		if (fzn_notes_local_note_row_build(row, sizeof(row), id, 3u, 0u, 1u, 0u, (const uint8_t *)"Trip", 4, NULL, 0, 0, 1,
		                                   &row_len) == SITU_OK
		    && fzn_notes_local_message_build_note_row(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n)
		               == SITU_OK)
			framed(&shares, 2, m, n);
	}
	status_onto(&shares, 2, FZN_STATUS_OK, NULL);
	bon(&c, &shares);
	CHECK(fzn_rpc_notes_shares(&c, &both) == FZN_RPC_OK && shares.at == 3u && both.count == 1u
	              && both.entries[0].incoming && both.entries[0].issuer[0] == 0xb0 && both.entries[0].peer_len == 3u
	              && !memcmp(both.entries[0].peer, "bob", 3) && both.entries[0].subtree[0] == 0x5a
	              && shares.asked[1][1] == 0xab && shares.asked[1][2] == 0 && shares.asked[2][1] == 0x80
	              && shares.asked[2][2] == 0xb0,
	      "the sharers were not asked in binary, a contact's tree read and a group member's left out");

	{
		static struct bscript mail;
		fzn_rpc_mail_row_t rows[2];
		size_t count = 0, total = 0;
		uint8_t row[96], m[112];
		uint32_t row_len = 0, n = 0;

		if (fzn_notes_local_mail_head_build(row, sizeof(row), 5u, &row_len) == SITU_OK
		    && fzn_notes_local_message_build_mail_head(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n)
		               == SITU_OK)
			framed(&mail, 0, m, n);
		if (fzn_notes_local_mail_row_build(row, sizeof(row), id, 1733313600u, 1u, 1u, 0u, (const uint8_t *)"Anna", 4,
		                                   (const uint8_t *)"Lunch", 5, &row_len) == SITU_OK
		    && fzn_notes_local_message_build_mail_row(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n)
		               == SITU_OK)
			framed(&mail, 0, m, n);
		status_onto(&mail, 0, FZN_STATUS_OK, NULL);
		bon(&c, &mail);
		CHECK(fzn_rpc_mail_threads(&c, rows, 2, &count, &total) == FZN_RPC_OK && count == 1u && total == 5u
		              && rows[0].date == 1733313600 && rows[0].depth == 1u && rows[0].read && !rows[0].flagged
		              && !strcmp(rows[0].from, "Anna") && !strcmp(rows[0].subject, "Lunch") && mail.asked[0][1] == 0xae
		              && mail.asked[0][2] == 1u && mail.asked_len[0] == 11u && mail.asked[0][10] == 2u,
		      "the mail in conversations was not asked in binary with the room given, its row read");
		/* A PAGE, sec 2016: its FROM in the one request. */
		mail.at = 0;
		bon(&c, &mail);
		CHECK(fzn_rpc_mail_page(&c, 0, 3, rows, 2, &count, &total) == FZN_RPC_OK && count == 1u && total == 5u
		              && mail.asked[0][1] == 0xae && mail.asked[0][2] == 0u && mail.asked[0][6] == 3u
		              && mail.asked[0][10] == 2u,
		      "a page of the mail was not asked in binary from where it starts");
	}

	/* A NODE OF BEFORE, which reads none: the verbs, as they were. */
	{
		static struct script old_show = { { "ok 1 1 1000 2000 cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd blob 0 1 0 milk" },
			                          0, 1, 0, { { 0 } } };
		static struct script old_share = { { "ok" }, 0, 1, 0, { { 0 } } };

		on(&c, &old_show);
		CHECK(fzn_rpc_notes_show(&c, id, NULL, 0, &out) == FZN_RPC_OK && !strcmp(out.title, "milk")
		              && !strncmp(old_show.asked[0], "get note 5a5a", 13),
		      "a node reading no binary was not asked `get note`");
		on(&c, &old_share);
		CHECK(fzn_rpc_notes_share(&c, id, "team", 4u, 1, 0, &(fzn_rpc_notes_share_resp_t){ 0 }) == FZN_RPC_OK
		              && strstr(old_share.asked[0], "add share 5a5a") && strstr(old_share.asked[0], " @team backfill 0"),
		      "a node reading no binary was not asked `add share`");
	}
}

/* ONE IDENTITY ANSWER framed onto answer `i`, sec 2002: `build` its
 * message from `row`. */
static void identity_onto(struct bscript *s, size_t i, const uint8_t *row, uint32_t row_len,
                          situ_err_t (*build)(uint8_t *, uint32_t, uint8_t, const uint8_t *, uint32_t, uint32_t *))
{
	uint8_t m[400];
	uint32_t n = 0;

	if (build(m, sizeof(m), (uint8_t)FZN_CMD_IDENTITY, row, row_len, &n) == SITU_OK)
		framed(s, i, m, n);
	status_onto(s, i, FZN_STATUS_OK, NULL);
}

/* THIS HOST'S IDENTITY IN BINARY, sec 2002: the prekey record read raw, a
 * reset guarded by the user's key and asked with this host's, a backup's
 * count, a join's card, `get identity` for an identity that exists; a
 * reset meant for another user refused before anything is wiped; and a
 * node that reads none asked by the verbs. */
static void test_identity_calls_in_binary(void)
{
	static struct bscript pre, reset, wrong, backup, approve, exists;
	static fzn_rpc_prekey_show_resp_t record;
	static fzn_rpc_host_join_approve_resp_t card;
	fzn_rpc_identity_reset_resp_t wiped;
	fzn_rpc_identity_backup_resp_t copied;
	fzn_rpc_identity_generate_resp_t made;
	uint8_t raw[138], host[32], root[32], row[400];
	uint32_t row_len = 0;

	memset(raw, 0x01, sizeof(raw));
	memset(host, 0x11, sizeof(host));
	memset(root, 0x22, sizeof(root));
	if (fzn_identity_local_prekey_row_build(row, sizeof(row), raw, &row_len) == SITU_OK)
		identity_onto(&pre, 0, row, row_len, fzn_identity_local_message_build_prekey_row);
	bon(&c, &pre);
	CHECK(fzn_rpc_prekey_show(&c, &record) == FZN_RPC_OK && record.blob[0] == 0x01 && record.blob[137] == 0x01
	              && pre.asked_len[0] == 2u && pre.asked[0][0] == FZN_CMD_IDENTITY && pre.asked[0][1] == 0x82,
	      "the prekey record was not asked and read in binary");

	if (fzn_identity_local_identity_row_build(row, sizeof(row), host, root, &row_len) == SITU_OK) {
		identity_onto(&reset, 0, row, row_len, fzn_identity_local_message_build_identity_row);
		identity_onto(&wrong, 0, row, row_len, fzn_identity_local_message_build_identity_row);
		identity_onto(&exists, 0, row, row_len, fzn_identity_local_message_build_identity_row);
	}
	if (fzn_identity_local_files_row_build(row, sizeof(row), 7u, &row_len) == SITU_OK)
		identity_onto(&reset, 1, row, row_len, fzn_identity_local_message_build_reset_row);
	bon(&c, &reset);
	CHECK(fzn_rpc_identity_reset(&c, root, &wiped) == FZN_RPC_OK && wiped.files == 7u && reset.at == 2u
	              && reset.asked[0][1] == 0x80 && reset.asked[1][1] == 0x84 && reset.asked_len[1] == 34u
	              && reset.asked[1][2] == 0x11 && reset.asked[1][33] == 0x11,
	      "a reset was not guarded by the user's key and asked with this host's, in binary");
	bon(&c, &wrong);
	CHECK(fzn_rpc_identity_reset(&c, host, &wiped) == FZN_RPC_ERR_NOT_AUTHORIZED && wrong.at == 1u,
	      "a reset meant for another user was asked of the node");

	if (fzn_identity_local_files_row_build(row, sizeof(row), 3u, &row_len) == SITU_OK)
		identity_onto(&backup, 0, row, row_len, fzn_identity_local_message_build_backup_row);
	bon(&c, &backup);
	CHECK(fzn_rpc_identity_backup(&c, "/nonexistent-b3", 15u, &copied) == FZN_RPC_OK && copied.files == 3u
	              && backup.asked[0][1] == 0x86 && backup.asked[0][2] == 0 && backup.asked[0][3] == 15u
	              && !memcmp(backup.asked[0] + 4, "/nonexistent-b3", 15),
	      "a backup was not asked in binary with its directory");

	if (fzn_identity_local_approve_row_build(row, sizeof(row), (const uint8_t *)"FZP1:X", 6u, &row_len) == SITU_OK)
		identity_onto(&approve, 0, row, row_len, fzn_identity_local_message_build_approve_row);
	bon(&c, &approve);
	CHECK(fzn_rpc_host_join_approve(&c, raw, sizeof(raw), NULL, 0, &card) != FZN_RPC_OK && approve.at == 1u
	              && !strncmp(c.asked, "binary 20 88", 12),
	      "a join's approval was not asked in binary, or a card that is none taken");

	bon(&c, &exists);
	CHECK(fzn_rpc_identity_generate(&c, &made) == FZN_RPC_ERR_IDENTITY_EXISTS && exists.asked[0][1] == 0x80,
	      "an identity there was not said so from `get identity` in binary");

	{
		static struct bscript unlink, relink;
		static const char key[] = "host/unlinked";

		status_onto(&unlink, 0, FZN_STATUS_OK, NULL);
		status_onto(&unlink, 1, FZN_STATUS_OK, NULL);
		bon(&c, &unlink);
		CHECK(fzn_rpc_host_unlink_estate(&c, host) == FZN_RPC_OK && unlink.at == 2u && unlink.asked[1][0] == FZN_CMD_SETTINGS
		              && unlink.asked[1][1] == 0x96 && unlink.asked[1][2] == 0x11 && unlink.asked[1][34] == 0u
		              && unlink.asked[1][35] == 13u && !memcmp(unlink.asked[1] + 36, key, 13) && unlink.asked[1][50] == 2u
		              && !memcmp(unlink.asked[1] + 51, "on", 2),
		      "a host unlinked everywhere was not its host/unlinked set on in binary");
		status_onto(&relink, 0, FZN_STATUS_OK, NULL);
		status_onto(&relink, 1, FZN_STATUS_OK, NULL);
		bon(&c, &relink);
		CHECK(fzn_rpc_host_relink_estate(&c, host) == FZN_RPC_OK && relink.at == 2u && relink.asked[0][1] == 0x96
		              && relink.asked[0][34] == 1u && relink.asked_len[0] == 2u + 32u + 1u + 1u + 13u + 2u,
		      "a host linked again everywhere was not its host/unlinked cleared first, in binary");
	}
	{
		static struct script old = { { "ok 0101010101010101010101010101010101010101010101010101010101010101"
			                       "0101010101010101010101010101010101010101010101010101010101010101"
			                       "0101010101010101010101010101010101010101010101010101010101010101"
			                       "0101010101010101010101010101010101010101010101010101010101010101"
			                       "01010101010101010101" },
			                     0, 1, 0, { { 0 } } };

		on(&c, &old);
		CHECK(fzn_rpc_prekey_show(&c, &record) == FZN_RPC_OK && !strcmp(old.asked[0], "get prekey"),
		      "a node reading no binary was not asked `get prekey`");
	}
}

/* AN EVALUATED RULE framed onto answer `i`, sec 2097: `cut` bytes taken off
 * its end -- 34, HELD, BY's length and SETTER, for a node from before -- or
 * `more` bytes of 0xEE added, for a node from after. */
static void evaluated_onto(struct bscript *s, size_t i, const char *rule, uint8_t held, const char *by, uint8_t setter_byte,
                           size_t cut, size_t more)
{
	uint8_t id[8], setter[32], row[420], m[440];
	uint32_t row_len = 0, n = 0;

	memset(id, 0x5a, sizeof(id));
	id[7] = (uint8_t)strlen(rule);
	memset(setter, setter_byte, sizeof(setter));
	if (fzn_settings_local_evaluate_row_build(row, sizeof(row), id, 1u, 0u, 1u, held ? 2u : 1u, 10u, 20u, 0u, 30u, 40u, 50u,
	                                          (const uint8_t *)rule, (uint32_t)strlen(rule), held, (const uint8_t *)by,
	                                          (uint32_t)strlen(by), setter, &row_len)
	            != SITU_OK
	    || fzn_settings_local_message_build_evaluate_row(m, (uint32_t)(sizeof(m) - more), (uint8_t)FZN_CMD_SETTINGS, row, row_len, &n)
	               != SITU_OK)
		return;
	memset(m + n, 0xee, more);
	framed(s, i, m, n - cut + more);
}

static fzn_rpc_rule_evaluated_t evaluated_got[4];
static size_t evaluated_n;

static int evaluated_take(void *ctx, const fzn_rpc_rule_evaluated_t *r)
{
	(void)ctx;
	if (evaluated_n < sizeof(evaluated_got) / sizeof(evaluated_got[0]))
		evaluated_got[evaluated_n++] = *r;
	return 1;
}

/* WHO SUSPENDED A RULE, sec 2097: read from the evaluated row's appended
 * HELD, BY and SETTER; a row from a node before them read whole, as held by
 * nobody; a longer row from a node after read by its front. */
static void test_rule_evaluated_by(void)
{
	static struct bscript rows;

	evaluated_onto(&rows, 0, "keep * copy count 40", 1u, "auto by 1a2b3c4d", 0x22, 0u, 0u);
	evaluated_onto(&rows, 0, "keep * age 9d", 0u, "", 0x00, 34u, 0u);
	evaluated_onto(&rows, 0, "keep * age 30d", 2u, "hand", 0x33, 0u, 5u);
	status_onto(&rows, 0, FZN_STATUS_OK, NULL);
	bon(&c, &rows);
	evaluated_n = 0;
	CHECK(fzn_rpc_rule_evaluate(&c, evaluated_take, NULL) == FZN_RPC_OK && evaluated_n == 3u,
	      "the evaluated rows were not all read, a node from before's or after's among them");
	CHECK(evaluated_n > 0u && evaluated_got[0].held == 1 && !strcmp(evaluated_got[0].by, "auto by 1a2b3c4d")
	              && strlen(evaluated_got[0].setter) == 64u && !strncmp(evaluated_got[0].setter, "2222", 4)
	              && !strcmp(evaluated_got[0].rule, "keep * copy count 40") && evaluated_got[0].state == 2,
	      "who suspended a rule for the estate was not read from its row");
	CHECK(evaluated_n > 1u && evaluated_got[1].held == 0 && !evaluated_got[1].by[0] && !evaluated_got[1].setter[0]
	              && !strcmp(evaluated_got[1].rule, "keep * age 9d") && evaluated_got[1].held_us == 50u,
	      "a row from a node before sec 2097 was not read whole, as held by nobody");
	CHECK(evaluated_n > 2u && evaluated_got[2].held == 2 && !strcmp(evaluated_got[2].by, "hand")
	              && !strncmp(evaluated_got[2].setter, "3333", 4) && !strcmp(evaluated_got[2].rule, "keep * age 30d"),
	      "a longer row from a newer node was not read by its front");
}

/* A DECLARATION framed onto answer `i`, sec 2019. */
static void schema_onto(struct bscript *s, size_t i, const char *key, uint8_t type, uint8_t scopes, uint16_t flags,
                        const char *def, const char *summary)
{
	uint8_t row[400], m[420];
	uint32_t row_len = 0, n = 0;

	if (fzn_settings_local_schema_row_build(row, sizeof(row), (const uint8_t *)key, (uint32_t)strlen(key), type,
	                                        scopes, flags, 1u, 9u, (const uint8_t *)def, (uint32_t)strlen(def),
	                                        (const uint8_t *)"s", 1u, (const uint8_t *)summary,
	                                        (uint32_t)strlen(summary), &row_len)
	            == SITU_OK
	    && fzn_settings_local_message_build_schema_row(m, sizeof(m), (uint8_t)FZN_CMD_SETTINGS, row, row_len, &n)
	               == SITU_OK)
		framed(s, i, m, n);
}

static void holder_onto(struct bscript *s, size_t i, uint8_t first, uint64_t held)
{
	uint8_t host[32], row[64], m[80];
	uint32_t row_len = 0, n = 0;

	memset(host, first, sizeof(host));
	if (fzn_settings_local_holder_row_build(row, sizeof(row), host, held, 1700000000000ull, &row_len) == SITU_OK
	    && fzn_settings_local_message_build_holder_row(m, sizeof(m), (uint8_t)FZN_CMD_SETTINGS, row, row_len, &n)
	               == SITU_OK)
		framed(s, i, m, n);
}

/* THE DECLARATIONS AND A SETTING'S HOLDERS IN BINARY, sec 2019: each
 * request's bytes, the rows read in the schema's shape -- a family and a
 * verb's key left out as the verb's are -- one key read alone, a type this
 * client does not know read as text, the holders with the version in force,
 * a host setting refused before its holders are asked, a list cut before
 * its STATUS refused, and the verbs asked of a node of before. */
static void test_settings_schema_in_binary(void)
{
	static struct bscript all, net, status, host, cut;
	static fzn_rpc_config_schema_resp_t out;
	static fzn_rpc_config_status_resp_t held;
	uint8_t head[16], m[32];
	uint32_t head_len = 0, n = 0;

	schema_onto(&all, 0, "relay/enabled", 1, FZN_SCHEMA_ESTATE | FZN_SCHEMA_HOST,
	            FZN_SCHEMA_RESTART | FZN_SCHEMA_ADVERTISED, "off", "relay for others");
	schema_onto(&all, 0, "retention/", 5, FZN_SCHEMA_ESTATE, 0, "", "a family");
	schema_onto(&all, 0, "sticker/pack", 5, FZN_SCHEMA_ESTATE, FZN_SCHEMA_VERB, "", "a verb's");
	schema_onto(&all, 0, "net/address", 9, FZN_SCHEMA_HOST, FZN_SCHEMA_SENSITIVE, "", "where, a type unknown");
	status_onto(&all, 0, FZN_STATUS_OK, NULL);
	bon(&c, &all);
	CHECK(fzn_rpc_config_schema(&c, "", 0, &out) == FZN_RPC_OK && out.count == 2u && all.at == 1u
	              && all.asked_len[0] == 4u && all.asked[0][0] == FZN_CMD_SETTINGS && all.asked[0][1] == 0x97
	              && all.asked[0][2] == 0u && all.asked[0][3] == 0u,
	      "the declarations were not asked in binary in one request, or a family or verb's key was kept");
	CHECK(!strcmp(out.entries[0].key, "relay.enabled") && out.entries[0].type == FZN_SCHEMA_FLAG
	              && out.entries[0].scopes == (FZN_SCHEMA_ESTATE | FZN_SCHEMA_HOST)
	              && out.entries[0].flags == (FZN_SCHEMA_RESTART | FZN_SCHEMA_ADVERTISED)
	              && !strcmp(out.entries[0].default_value, "off") && !strcmp(out.entries[0].summary, "relay for others")
	              && !strcmp(out.entries[0].unit, "s") && out.entries[0].min == 1 && out.entries[0].max == 9,
	      "a declaration read in binary lost its type, scopes, flags, bounds, default, unit or summary");
	CHECK(!strcmp(out.entries[1].key, "net.address") && out.entries[1].type == FZN_SCHEMA_TEXT
	              && out.entries[1].scopes == FZN_SCHEMA_HOST && out.entries[1].flags == FZN_SCHEMA_SENSITIVE,
	      "a type this client does not know was not read as text");

	schema_onto(&net, 0, "net/address", 4, FZN_SCHEMA_HOST, 0, "", "where");
	status_onto(&net, 0, FZN_STATUS_OK, NULL);
	bon(&c, &net);
	CHECK(fzn_rpc_config_schema(&c, "net", 3, &out) == FZN_RPC_OK && out.count == 1u && net.asked_len[0] == 7u
	              && net.asked[0][2] == 0u && net.asked[0][3] == 3u && !memcmp(net.asked[0] + 4, "net", 3),
	      "a subtree's declarations were not asked by its prefix in binary");

	schema_onto(&cut, 0, "relay/enabled", 1, FZN_SCHEMA_ESTATE, 0, "off", "relay");
	bon(&c, &cut);
	CHECK(fzn_rpc_config_schema(&c, "", 0, &out) != FZN_RPC_OK && c.unreadable,
	      "declarations cut before their STATUS were taken as all of them");

	/* WHO HOLDS AN ESTATE SETTING: its declaration alone, then its holders. */
	schema_onto(&status, 0, "message/unsend", 1, FZN_SCHEMA_ESTATE, 0, "off", "unsend");
	status_onto(&status, 0, FZN_STATUS_OK, NULL);
	if (fzn_settings_local_holders_head_build(head, sizeof(head), 7u, &head_len) == SITU_OK
	    && fzn_settings_local_message_build_holders_head(m, sizeof(m), (uint8_t)FZN_CMD_SETTINGS, head, head_len, &n)
	               == SITU_OK)
		framed(&status, 1, m, n);
	holder_onto(&status, 1, 0xab, 7u);
	holder_onto(&status, 1, 0xcd, 0u);
	status_onto(&status, 1, FZN_STATUS_OK, NULL);
	bon(&c, &status);
	CHECK(fzn_rpc_config_status(&c, "message.unsend", 14, NULL, 0, &held) == FZN_RPC_OK && held.local_seq == 7u
	              && held.count == 2u && !strcmp(held.rows[0].name, "abababababababab") && held.rows[0].acked == 7u
	              && held.rows[1].acked == 0u && status.asked[0][1] == 0x97 && status.asked[0][2] == 1u
	              && status.asked[0][3] == 14u && !memcmp(status.asked[0] + 4, "message/unsend", 14)
	              && status.asked[1][1] == 0x99 && status.asked[1][2] == 14u
	              && !memcmp(status.asked[1] + 3, "message/unsend", 14),
	      "a setting's holders were not asked and read in binary after its declaration");

	schema_onto(&host, 0, "net/address", 4, FZN_SCHEMA_HOST, 0, "", "where");
	status_onto(&host, 0, FZN_STATUS_OK, NULL);
	bon(&c, &host);
	CHECK(fzn_rpc_config_status(&c, "net.address", 11, NULL, 0, &held) == FZN_RPC_ERR_MALFORMED && host.at == 1u,
	      "a host setting's holders were asked of the node");
	{
		static struct script old = { { "ok 1 0 relay/enabled,flag,estate,0,1,off,-,-,relay" }, 0, 1, 0, { { 0 } } };

		on(&c, &old);
		CHECK(fzn_rpc_config_schema(&c, "", 0, &out) == FZN_RPC_OK && out.count == 1u
		              && !strcmp(old.asked[0], "list schema 0"),
		      "a node reading no binary was not asked `list schema`");
	}
}

/* WHOSE WORD A SETTING IS, sec 2197: its request's bytes, the row, a value nobody set, an answer
 * cut before its STATUS, and a node of before asked in words, or knowing none. */
static void test_setting_by(void)
{
	static struct bscript set, unset, cut, denied;
	static struct script words = { { "ok above abababababababababababababababababababababababababababababababab 1 77", "ok default",
		                         "ok above abab 1 77", "malformed unknown subject" },
		                       0, 4, 0, { { 0 } } };
	fzn_rpc_setting_by_t by;
	uint8_t who[32], row[64], m[80];
	uint32_t row_len = 0, n = 0;
	char hex[65];

	memset(who, 0xab, sizeof(who));
	memset(hex, 0, sizeof(hex));
	for (size_t i = 0; i < 64u; i += 2u)
		hex[i] = 'a', hex[i + 1u] = 'b';
	if (fzn_settings_local_by_row_build(row, sizeof(row), 1u, 0u, who, 1700000000u, &row_len) == SITU_OK
	    && fzn_settings_local_message_build_by_row(m, sizeof(m), (uint8_t)FZN_CMD_SETTINGS, row, row_len, &n) == SITU_OK) {
		framed(&set, 0, m, n);
		framed(&cut, 0, m, n);
	}
	status_onto(&set, 0, FZN_STATUS_OK, NULL);
	bon(&c, &set);
	CHECK(fzn_rpc_setting_by(&c, "location.enabled", &by) == FZN_RPC_OK && by.at == 1 && !by.own && !strcmp(by.setter, hex)
	              && by.when == 1700000000u && set.asked_len[0] == 19u && set.asked[0][0] == FZN_CMD_SETTINGS
	              && set.asked[0][1] == 0xa3 && set.asked[0][2] == 16u && !memcmp(set.asked[0] + 3, "location/enabled", 16),
	      "who set a value was not asked by its key in binary, or its row did not read");
	memset(who, 0, sizeof(who));
	if (fzn_settings_local_by_row_build(row, sizeof(row), 0u, 0u, who, 0u, &row_len) == SITU_OK
	    && fzn_settings_local_message_build_by_row(m, sizeof(m), (uint8_t)FZN_CMD_SETTINGS, row, row_len, &n) == SITU_OK)
		framed(&unset, 0, m, n);
	status_onto(&unset, 0, FZN_STATUS_OK, NULL);
	bon(&c, &unset);
	CHECK(fzn_rpc_setting_by(&c, "location.enabled", &by) == FZN_RPC_OK && !by.at && !by.setter[0] && !by.when,
	      "a value nobody set was given a setter");
	bon(&c, &cut);
	CHECK(fzn_rpc_setting_by(&c, "location.enabled", &by) != FZN_RPC_OK && c.unreadable, "an answer cut short was taken");
	status_onto(&denied, 0, FZN_STATUS_DENIED, "settings need this node's own user");
	bon(&c, &denied);
	CHECK(fzn_rpc_setting_by(&c, "location.enabled", &by) == FZN_RPC_ERR_NOT_AUTHORIZED, "a refusal was not one");
	on(&c, &words);
	CHECK(fzn_rpc_setting_by(&c, "location.enabled", &by) == FZN_RPC_OK && by.at == 2 && by.own && !strcmp(by.setter, hex)
	              && by.when == 77u && !strcmp(words.asked[0], "get setting-by location/enabled"),
	      "who set a value was not read in words");
	CHECK(fzn_rpc_setting_by(&c, "location.enabled", &by) == FZN_RPC_OK && !by.at, "nobody, in words, was somebody");
	CHECK(fzn_rpc_setting_by(&c, "location.enabled", &by) != FZN_RPC_OK, "half a key was taken for a host");
	CHECK(fzn_rpc_setting_by(&c, "location.enabled", &by) != FZN_RPC_OK, "a node that knows no such word answered it");
}

/* ONE SETTING OF EVERY HOST, sec 2355, and the estate's rows read by it: the request's bytes, each
 * host's own value, an answer cut before its STATUS refused, a node of before asked a host at a time. */
struct values_read {
	size_t n;
	uint8_t host[4][32];
	char value[4][64];
};

static void value_read(void *ctx, const uint8_t host[32], const uint8_t *value, size_t value_len)
{
	struct values_read *v = ctx;

	if (v->n < 4u) {
		memcpy(v->host[v->n], host, 32);
		snprintf(v->value[v->n], sizeof(v->value[0]), "%.*s", (int)value_len, (const char *)value);
	}
	v->n++;
}

static size_t host_value(uint8_t *m, size_t cap, uint8_t host, const char *value)
{
	uint8_t key[32], row[320];
	uint32_t row_len = 0, n = 0;

	memset(key, host, sizeof(key));
	if (fzn_settings_local_host_value_row_build(row, sizeof(row), key, (const uint8_t *)value, (uint32_t)strlen(value), &row_len)
	            != SITU_OK
	    || fzn_settings_local_message_build_host_value_row(m, (uint32_t)cap, (uint8_t)FZN_CMD_SETTINGS, row, row_len, &n) != SITU_OK)
		return 0;
	return n;
}

static void test_host_values(void)
{
	static struct bscript got, cut, before;
	struct values_read v = { 0 };
	uint8_t m[400];

	framed(&got, 0, m, host_value(m, sizeof(m), 0xab, "ada's laptop"));
	framed(&got, 0, m, host_value(m, sizeof(m), 0xcd, "nas"));
	framed(&cut, 0, m, host_value(m, sizeof(m), 0xcd, "nas"));
	status_onto(&got, 0, FZN_STATUS_OK, NULL);
	bon(&c, &got);
	CHECK(fzn_rpc_host_values(&c, "host/name", value_read, &v) == FZN_RPC_OK && v.n == 2u && v.host[0][31] == 0xab
	              && !strcmp(v.value[0], "ada's laptop") && v.host[1][0] == 0xcd && !strcmp(v.value[1], "nas")
	              && got.asked_len[0] == 12u && got.asked[0][0] == FZN_CMD_SETTINGS && got.asked[0][1] == 0xa5 && got.asked[0][2] == 9u
	              && !memcmp(got.asked[0] + 3, "host/name", 9),
	      "every host's value was not asked by its key at once, or not read");
	bon(&c, &cut);
	CHECK(fzn_rpc_host_values(&c, "host/name", value_read, &v) != FZN_RPC_OK && c.unreadable, "hosts cut short were taken for all of them");
	status_onto(&before, 0, FZN_STATUS_MALFORMED, "not a settings request");
	bon(&c, &before);
	CHECK(fzn_rpc_host_values(&c, "host/name", value_read, &v) == FZN_RPC_ERR_UNKNOWN_MSG_TYPE, "a node from before it was not told apart");
}

/* A NODE OF THREE HOSTS, the second and third on one machine, each naming the other. */
#define ESTATE_A "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
static size_t estate_asks;
static int estate_binary(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap, size_t *reply_len)
{
	static struct bscript s;
	static const struct {
		const char *key;
		uint8_t host;
		const char *value;
	} said[] = {
		{ "host/machine", 0xaa, "1111111111111111" }, { "host/machine", 0xbb, "2222222222222222" },
		{ "host/machine", 0xcc, "2222222222222222" }, { "host/name", 0xaa, "desk" }, { "host/name", 0xcc, "nas" },
		{ "host/program", 0xcc, "netcfgd" }, { "host/idle-off", 0xbb, "600" }, { "host/idle-off-deployed", 0xbb, "1800" },
		{ "host/idle-off-deployed", 0xcc, "3600" }, { "host/wake", 0xbb, "lan 52:54:00:12:34:56" }, { "location/enabled", 0xaa, "off" },
		{ "group/member", 0xbb, "shop till" }, { "host/version", 0xcc, "0.58" }, { "host/acts-as", 0xbb, ID_A },
		{ "host/beside", 0xbb, "cccccccccccccccc" }, { "host/beside", 0xcc, "bbbbbbbbbbbbbbbb" },
	};
	uint8_t m[400], row[400], key[32];
	uint32_t row_len = 0, n = 0;
	size_t i;

	(void)ctx;
	estate_asks++;
	memset(&s, 0, sizeof(s));
	if (len == 2u && msg[0] == FZN_CMD_MEMBERS) {
		for (i = 0; i < 2u; i++) {
			memset(key, i ? 0xcc : 0xbb, sizeof(key));
			if (fzn_members_local_sibling_row_build(row, sizeof(row), key, 1u, 1u, i ? 7u : 400u, (const uint8_t *)"10.0.0.2:4000", 13u,
			                                        (const uint8_t *)"", 0u, &row_len) == SITU_OK
			    && fzn_members_local_message_build_sibling_row(m, sizeof(m), (uint8_t)FZN_CMD_MEMBERS, row, row_len, &n) == SITU_OK)
				framed(&s, 0, m, n);
		}
		status_onto(&s, 0, FZN_STATUS_OK, NULL);
	} else if (len > 3u && msg[0] == FZN_CMD_SETTINGS && msg[1] == 0xa5) {
		for (i = 0; i < sizeof(said) / sizeof(said[0]); i++)
			if (strlen(said[i].key) == msg[2] && !memcmp(said[i].key, msg + 3, msg[2]))
				framed(&s, 0, m, host_value(m, sizeof(m), said[i].host, said[i].value));
		status_onto(&s, 0, FZN_STATUS_OK, NULL);
	} else if (len == 2u && msg[0] == FZN_CMD_MACHINES && msg[1] == FZN_MACHINES_LOCAL_OP_HOSTUPS) {
		static const uint64_t until[] = { 1700000900u, 1700000500u, 0u };

		for (i = 0; i < 3u; i++)
			if (fzn_machines_local_hostup_row_build(row, sizeof(row), (const uint8_t *)"bbbbbbbbbbbbbbbb", (const uint8_t *)"aaaaaaaaaaaaaaaa",
			                                        (const uint8_t *)"kept-up", 7u, 1700000000u, 900u, 0u, until[i], &row_len) == SITU_OK
			    && fzn_machines_local_message_build_hostup_row(m, sizeof(m), (uint8_t)FZN_CMD_MACHINES, row, row_len, &n) == SITU_OK)
				framed(&s, 0, m, n);
		status_onto(&s, 0, FZN_STATUS_OK, NULL);
	} else {
		status_onto(&s, 0, FZN_STATUS_UNSUPPORTED, "not here");
	}
	if (s.lens[0] > reply_cap)
		return FZN_RPC_ERR_SEND_FAILED;
	memcpy(reply, s.replies[0], s.lens[0]);
	*reply_len = s.lens[0];
	return FZN_RPC_OK;
}

static void test_estate_rows_at_once(void)
{
	static struct script words = { { "ok " ESTATE_A " " ESTATE_A }, 0, 1, 0, { { 0 } } };
	static fzn_rpc_estate_row_t r[3];
	size_t n = 0;

	on(&c, &words);
	c.binary_answer = estate_binary;
	CHECK(fzn_rpc_estate_rows(&c, r, 3, &n) == FZN_RPC_OK && n == 3u && r[0].self && !strcmp(r[0].name, "desk") && !strcmp(r[2].name, "nas")
	              && !strcmp(r[2].program, "netcfgd"),
	      "the estate's rows were not read at once");
	/* TWENTY ASKS WHATEVER THE HOSTS, where it was eight a host. */
	CHECK(estate_asks < 20u && words.at == 1u, "a host was asked by itself of a node that says them all");
	CHECK(r[1].idle_off_s == 600u && r[2].idle_off_s == 3600u && r[1].wakeable && !r[2].wakeable && r[0].keeps_place == 0 && r[1].keeps_place == -1,
	      "a host's own idle time lost to the deployed one, or its wake or place was not read");
	CHECK(r[1].heard_s == 7 && r[2].heard_s == 7 && r[0].heard_s == 0, "a machine was not as lately heard as any peer of it");
	CHECK(r[1].holds == 2u && r[1].held_until == 1700000900u && !r[2].holds, "the holds standing were not counted, or one that stands not was");
	CHECK(!strcmp(r[1].machine, r[2].machine) && r[1].beside && r[2].beside && !r[0].beside, "two on one machine by the word of both were not beside");
	CHECK(!strcmp(r[1].groups, "shop till") && !strcmp(r[2].version, "0.58") && !r[1].version[0] && !strcmp(r[1].acts_as, ID_A),
	      "its groups, its fuzznet or the key it acts as were not read");
}

/* A CONTACT'S NUMBER IN BINARY, sec 2019: the request's bytes and act, the
 * row read as the verb's is, a number of another length and one with no
 * STATUS after it refused, and `get contact-check` asked of a node of
 * before. */
static void test_check_in_binary(void)
{
	static struct bscript check, said, wrong, cut;
	static const char digits[] = "012345678901234567890123456789012345678901234567890123456789";
	fzn_rpc_contact_check_t k;
	uint8_t row[400], m[420];
	uint32_t row_len = 0, n = 0;

	if (fzn_contacts_local_check_row_build(row, sizeof(row), (const uint8_t *)digits, 60u, 0u, &row_len) == SITU_OK
	    && fzn_contacts_local_message_build_check_row(m, sizeof(m), (uint8_t)FZN_CMD_CONTACTS, row, row_len, &n)
	               == SITU_OK) {
		framed(&check, 0, m, n);
		framed(&cut, 0, m, n);
	}
	status_onto(&check, 0, FZN_STATUS_OK, NULL);
	bon(&c, &check);
	CHECK(fzn_rpc_contact_check(&c, "bob", 3, &k) == FZN_RPC_OK && !strcmp(k.digits, digits) && !k.checked_s
	              && !strcmp(k.code, "FZK1:012345678901234567890123456789012345678901234567890123456789")
	              && !strncmp(k.spoken, "01234 56789 ", 12) && check.asked_len[0] == 7u
	              && check.asked[0][0] == FZN_CMD_CONTACTS && check.asked[0][1] == 0x9d && check.asked[0][2] == 0u
	              && check.asked[0][3] == 3u && !memcmp(check.asked[0] + 4, "bob", 3),
	      "a contact's number was not asked and read in binary");
	if (fzn_contacts_local_check_row_build(row, sizeof(row), (const uint8_t *)digits, 60u, 1797000000u, &row_len)
	            == SITU_OK
	    && fzn_contacts_local_message_build_check_row(m, sizeof(m), (uint8_t)FZN_CMD_CONTACTS, row, row_len, &n)
	               == SITU_OK)
		framed(&said, 0, m, n);
	status_onto(&said, 0, FZN_STATUS_OK, NULL);
	bon(&c, &said);
	CHECK(fzn_rpc_contact_checked_set(&c, "bob", 3, 0, &k) == FZN_RPC_OK && k.checked_s == 1797000000u
	              && said.asked[0][2] == 2u,
	      "a contact said no more checked was not asked so in binary");
	if (fzn_contacts_local_check_row_build(row, sizeof(row), (const uint8_t *)"12345", 5u, 0u, &row_len) == SITU_OK
	    && fzn_contacts_local_message_build_check_row(m, sizeof(m), (uint8_t)FZN_CMD_CONTACTS, row, row_len, &n)
	               == SITU_OK)
		framed(&wrong, 0, m, n);
	status_onto(&wrong, 0, FZN_STATUS_OK, NULL);
	bon(&c, &wrong);
	CHECK(fzn_rpc_contact_check(&c, "bob", 3, &k) != FZN_RPC_OK && c.unreadable,
	      "a number of another length read in binary was taken");
	bon(&c, &cut);
	CHECK(fzn_rpc_contact_check(&c, "bob", 3, &k) != FZN_RPC_OK && c.unreadable,
	      "a number with no STATUS after it was taken");

	{
		static struct script old = { { "ok 012345678901234567890123456789012345678901234567890123456789 0" },
			                     0, 1, 0, { { 0 } } };

		on(&c, &old);
		CHECK(fzn_rpc_contact_check(&c, "bob", 3, &k) == FZN_RPC_OK && !strcmp(old.asked[0], "get contact-check bob"),
		      "a node reading no binary was not asked `get contact-check`");
	}
}

/* THE VISITS THIS USER MAKES IN BINARY, sec 2019: the request, two rows
 * with every field, busy and in, and `list visit` asked of a node of
 * before. */
static void test_visits_in_binary(void)
{
	static struct bscript visits;
	static fzn_rpc_visit_t rows[4];
	uint8_t row[400], host[32];
	uint32_t row_len = 0;
	size_t count = 0;

	memset(host, 0xab, sizeof(host));
	if (fzn_logins_local_visit_state_row_build(row, sizeof(row), host, (const uint8_t *)"local:ann", 9u,
	                                           (const uint8_t *)"h:80", 4u, 4u, 30u, (const uint8_t *)"network", 7u, 60u,
	                                           5u, &row_len)
	    == SITU_OK)
		lrow(&visits, row, row_len, fzn_logins_local_message_build_visit_state_row);
	if (fzn_logins_local_visit_state_row_build(row, sizeof(row), host, (const uint8_t *)"local:bo", 8u,
	                                           (const uint8_t *)"[::1]:9", 7u, 2u, 0u, (const uint8_t *)"", 0u, 3u, 1u,
	                                           &row_len)
	    == SITU_OK)
		lrow(&visits, row, row_len, fzn_logins_local_message_build_visit_state_row);
	status_onto(&visits, 0, FZN_STATUS_OK, NULL);
	bon(&c, &visits);
	CHECK(fzn_rpc_visits(&c, rows, 4, &count) == FZN_RPC_OK && count == 2u && visits.asked_len[0] == 2u
	              && visits.asked[0][0] == FZN_CMD_LOGINS && visits.asked[0][1] == 0xbf
	              && !strncmp(rows[0].host, "abab", 4) && strlen(rows[0].host) == 64u
	              && !strcmp(rows[0].principal, "local:ann") && !strcmp(rows[0].where, "h:80")
	              && rows[0].state == FZN_RPC_VISIT_BUSY && rows[0].again_s == 30u && !strcmp(rows[0].audience, "network")
	              && rows[0].in_s == 60u && rows[0].quiet_s == 5u && rows[1].state == FZN_RPC_VISIT_IN
	              && !rows[1].audience[0] && !strcmp(rows[1].where, "[::1]:9"),
	      "the visits made were not asked and read in binary");

	{
		static struct script old = { { "ok 0 0 0" }, 0, 1, 0, { { 0 } } };

		on(&c, &old);
		CHECK(fzn_rpc_visits(&c, rows, 4, &count) == FZN_RPC_OK && !count && !strcmp(old.asked[0], "list visit 0"),
		      "a node reading no binary was not asked `list visit`");
	}
}

/* A MACHINE LET IN, IN BINARY, sec 2019: whether this host says where it is
 * read by SETTINGS' value, and the machine approved by IDENTITY's. */
static void test_admit_in_binary(void)
{
	static struct bscript admit;
	uint8_t row[400], m[420], record[FZN_RPC_PREKEY_RECORD_LEN];
	uint32_t row_len = 0, n = 0;
	char card[256];
	int says_where = 0;

	{
		uint8_t value[64];
		const char where[] = "10.0.0.5 4000";
		const char given[] = "FZN4:abc";

		if (fzn_settings_local_value_row_build(value, sizeof(value), 1u, 0u, (const uint8_t *)where,
		                                       (uint32_t)strlen(where), &row_len)
		            == SITU_OK
		    && fzn_settings_local_message_build_value_row(m, sizeof(m), (uint8_t)FZN_CMD_SETTINGS, value, row_len, &n)
		               == SITU_OK)
			framed(&admit, 0, m, n);
		status_onto(&admit, 0, FZN_STATUS_OK, NULL);
		if (fzn_identity_local_approve_row_build(row, sizeof(row), (const uint8_t *)given, (uint32_t)strlen(given),
		                                         &row_len)
		    == SITU_OK)
			identity_onto(&admit, 1, row, row_len, fzn_identity_local_message_build_approve_row);
		memset(record, 0x01, sizeof(record));
		bon(&c, &admit);
		CHECK(fzn_rpc_host_join_admit(&c, record, sizeof(record), NULL, 0, card, sizeof card, &says_where)
		                      == FZN_RPC_OK
		              && says_where && !strcmp(card, given) && admit.at == 2u && admit.asked[0][0] == FZN_CMD_SETTINGS
		              && admit.asked[0][1] == 0x86 && !strncmp(c.asked, "binary 20 88", 12),
		      "a machine was not let in in binary, or whether this host says where it is not read");
	}
}

/* ONE ANSWER OF THIS HOST'S IDENTITY onto `s`'s answer `i`: HOST and ROOT. */
static void identity_row_onto(struct bscript *s, size_t i, uint8_t host, uint8_t root)
{
	uint8_t row[80], h[32], r[32];
	uint32_t row_len = 0;

	memset(h, host, sizeof(h));
	memset(r, root, sizeof(r));
	if (fzn_identity_local_identity_row_build(row, sizeof(row), h, r, &row_len) == SITU_OK)
		identity_onto(s, i, row, row_len, fzn_identity_local_message_build_identity_row);
}

/* A STAGED PATH read back from a request's bytes at AT, two bytes of length
 * first, into PATH: its length, 0 where none was asked. */
static size_t staged_path(const struct bscript *s, size_t i, size_t at, char *path, size_t cap)
{
	size_t n;

	if (s->asked_len[i] < at + 2u)
		return 0;
	n = (size_t)s->asked[i][at] << 8 | s->asked[i][at + 1u];
	if (!n || n >= cap || s->asked_len[i] < at + 2u + n)
		return 0;
	memcpy(path, s->asked[i] + at + 2u, n);
	path[n] = '\0';
	return n;
}

/* THE LAST OF THE LOCAL LEG IN BINARY, sec 2048: a join's approval staged
 * and its path carried by MEMBERS' install, the root joined read back, the
 * whole join and its beginning with where the approver is; an admin chain
 * carried as the verb would, on its line or by the file staged past it; a
 * device's name set by SETTINGS' setting in the words the verb reads; what a
 * visitor is granted asked by LOGINS' subjects_of; the library's detail from
 * its binary rows -- each in the schemas' bytes, the staged file gone after,
 * and a node of before asked by the verb. */
static void test_staged_in_binary(void)
{
	static struct bscript join, begun, rootless, admin, long_admin, refused, named, narrow, detail;
	static fzn_rpc_host_join_install_resp_t out;
	static fzn_rpc_host_join_request_resp_t request;
	static fzn_rpc_library_list_entry_t rows[2];
	static char chain[700];
	static const char card[] = "FZN4:abc";
	uint8_t row[400], m[420], root[32], before[32], record[FZN_RPC_PREKEY_RECORD_LEN];
	uint32_t row_len = 0, n = 0;
	char path[256];
	size_t at;

	memset(root, 0x77, sizeof(root));
	/* THE WHOLE JOIN: who this is, the install, then serving again. */
	identity_row_onto(&join, 0, 0x11, 0x22);
	if (fzn_members_local_joined_row_build(row, sizeof(row), root, &row_len) == SITU_OK
	    && fzn_members_local_message_build_joined_row(m, sizeof(m), (uint8_t)FZN_CMD_MEMBERS, row, row_len, &n)
	               == SITU_OK)
		framed(&join, 1, m, n);
	status_onto(&join, 1, FZN_STATUS_OK, NULL);
	identity_row_onto(&join, 2, 0x11, 0x77);
	bon(&c, &join);
	CHECK(fzn_rpc_host_join_install(&c, (const uint8_t *)card, sizeof card - 1, &out) == FZN_RPC_OK && out.registered
	              && out.host.host_pubkey[0] == 0x11 && out.host.host_pubkey[31] == 0x11 && join.at == 3u
	              && join.asked[0][0] == FZN_CMD_IDENTITY && join.asked[1][0] == FZN_CMD_MEMBERS
	              && join.asked[1][1] == FZN_MEMBERS_LOCAL_OP_INSTALL,
	      "a join's install was not asked in binary, its host key and root read");
	at = staged_path(&join, 1, 2, path, sizeof path);
	CHECK(at && path[0] == '/' && join.asked_len[1] == 2u + 2u + at + 1u + 2u && join.asked[1][4 + at] == 0
	              && join.asked[1][5 + at] == 0 && join.asked[1][6 + at] == 0 && access(path, F_OK) != 0,
	      "a join's staged path was not carried with no host, or its file was left behind");

	/* AN OK WITH NO ROOT is no join. */
	identity_row_onto(&rootless, 0, 0x11, 0x22);
	status_onto(&rootless, 1, FZN_STATUS_OK, NULL);
	bon(&c, &rootless);
	CHECK(fzn_rpc_host_join_install(&c, (const uint8_t *)card, sizeof card - 1, &out) != FZN_RPC_OK && c.unreadable,
	      "a join answered ok with no root read as joined");

	/* BEGUN, where its approver is reached: HOST and PORT carried. */
	identity_row_onto(&begun, 0, 0x11, 0x22);
	framed(&begun, 1, m, n);
	status_onto(&begun, 1, FZN_STATUS_OK, NULL);
	bon(&c, &begun);
	CHECK(fzn_rpc_host_join_install_begin(&c, (const uint8_t *)card, sizeof card - 1, "h.example", 9, 4000u, before)
	                      == FZN_RPC_OK
	              && before[0] == 0x22 && begun.at == 2u && begun.asked[1][1] == FZN_MEMBERS_LOCAL_OP_INSTALL,
	      "a join begun was not asked in binary");
	at = staged_path(&begun, 1, 2, path, sizeof path);
	CHECK(at && begun.asked[1][4 + at] == 9u && !memcmp(begun.asked[1] + 5 + at, "h.example", 9)
	              && begun.asked[1][14 + at] == 4000u >> 8 && begun.asked[1][15 + at] == (4000u & 0xff)
	              && access(path, F_OK) != 0,
	      "where a join's approver is reached was not carried");

	/* AN ADMIN CHAIN ON ITS LINE, then past it by a file, then refused. */
	status_onto(&admin, 0, FZN_STATUS_OK, NULL);
	identity_row_onto(&admin, 1, 0x11, 0x22);
	bon(&c, &admin);
	CHECK(fzn_rpc_cap_install(&c, FZN_RPC_CAP_ADMIN, (const uint8_t *)"h0a0b", 5) == FZN_RPC_OK && admin.at == 2u
	              && admin.asked_len[0] == 9u && admin.asked[0][0] == FZN_CMD_MEMBERS
	              && admin.asked[0][1] == FZN_MEMBERS_LOCAL_OP_ADMIN_INSTALL && admin.asked[0][3] == 5u
	              && !memcmp(admin.asked[0] + 4, "h0a0b", 5),
	      "an admin chain on its line was not carried in binary");
	memset(chain, 'a', sizeof chain);
	chain[0] = 'h';
	status_onto(&long_admin, 0, FZN_STATUS_OK, NULL);
	identity_row_onto(&long_admin, 1, 0x11, 0x22);
	bon(&c, &long_admin);
	CHECK(fzn_rpc_cap_install(&c, FZN_RPC_CAP_ADMIN, (const uint8_t *)chain, sizeof chain) == FZN_RPC_OK
	              && (at = staged_path(&long_admin, 0, 2, path, sizeof path)) != 0 && path[0] == '/'
	              && access(path, F_OK) != 0,
	      "an admin chain past a line was not carried by its staged path, or the file was left");
	status_onto(&refused, 0, FZN_STATUS_ERROR, "not a chain of hops");
	bon(&c, &refused);
	CHECK(fzn_rpc_cap_install(&c, FZN_RPC_CAP_ADMIN, (const uint8_t *)"h00", 3) != FZN_RPC_OK
	              && !strcmp(c.error, "not a chain of hops") && !c.unreadable,
	      "an admin chain refused was not said in the node's words");

	/* A DEVICE'S NAME, escaped as the verb reads it, then the request. */
	status_onto(&named, 0, FZN_STATUS_OK, NULL);
	memset(record, 0x01, sizeof(record));
	if (fzn_identity_local_prekey_row_build(row, sizeof(row), record, &row_len) == SITU_OK)
		identity_onto(&named, 1, row, row_len, fzn_identity_local_message_build_prekey_row);
	bon(&c, &named);
	CHECK(fzn_rpc_host_join_request(&c, "my phone", 8, NULL, 0, &request) == FZN_RPC_OK && named.at == 2u
	              && named.asked[0][0] == FZN_CMD_SETTINGS && named.asked[0][1] == FZN_SETTINGS_LOCAL_OP_SETTING
	              && named.asked[0][2] == 0 && named.asked[0][3] == 9u && !memcmp(named.asked[0] + 4, "host/name", 9)
	              && named.asked[0][14] == 10u && !memcmp(named.asked[0] + 15, "my%20phone", 10),
	      "a device's name was not set in binary in the verb's words");

	/* WHAT A VISITOR IS GRANTED, then narrowed to looking. */
	if (fzn_logins_local_subject_row_build(row, sizeof(row), (const uint8_t *)"files", 5u, &row_len) == SITU_OK)
		lrow(&narrow, row, row_len, fzn_logins_local_message_build_subject_row);
	status_onto(&narrow, 0, FZN_STATUS_OK, NULL);
	{
		static const char held[] = "login:ann=rwx";
		uint8_t lm[200];

		for (size_t i = 1; i <= 2; i++) {
			if (fzn_logins_local_door_value_row_build(row, sizeof(row), 1u, (const uint8_t *)held, sizeof held - 1,
			                                          &row_len)
			            == SITU_OK
			    && fzn_logins_local_message_build_door_value_row(lm, sizeof(lm), (uint8_t)FZN_CMD_LOGINS, row, row_len,
			                                                     &n)
			               == SITU_OK)
				framed(&narrow, i, lm, n);
			status_onto(&narrow, i, FZN_STATUS_OK, NULL);
		}
	}
	status_onto(&narrow, 3, FZN_STATUS_OK, NULL);
	bon(&c, &narrow);
	CHECK(fzn_rpc_visitor_narrow(&c, "login:ann", FZN_RPC_LET_LOOK) == FZN_RPC_OK && narrow.at == 4u
	              && narrow.asked_len[0] == 12u && narrow.asked[0][0] == FZN_CMD_LOGINS
	              && narrow.asked[0][1] == FZN_LOGINS_LOCAL_OP_SUBJECTS_OF && narrow.asked[0][2] == 9u
	              && !memcmp(narrow.asked[0] + 3, "login:ann", 9) && narrow.asked[3][1] == FZN_LOGINS_LOCAL_OP_DOOR_VALUE_SET,
	      "what a visitor is granted was not asked in binary, or not narrowed after");

	/* THE LIBRARY'S DETAIL from its rows: one held, one gone since. */
	{
		uint8_t a[32], fm[300];

		memset(a, 0xa1, sizeof(a));
		if (fzn_files_local_library_row_build(row, sizeof(row), a, 4096u, 0u, 3u, 1u, 0u, (const uint8_t *)"audio/ogg",
		                                      9u, (const uint8_t *)"song", 4u, &row_len)
		            == SITU_OK
		    && fzn_files_local_message_build_library_row(fm, sizeof(fm), (uint8_t)FZN_CMD_FILES, row, row_len, &n)
		               == SITU_OK)
			framed(&detail, 0, fm, n);
		status_onto(&detail, 0, FZN_STATUS_OK, NULL);
		memset(rows[0].root, 0xb2, 32);
		rows[0].holders = 9;
		memcpy(rows[1].root, a, 32);
		{
			fzn_rpc_library_list_all_t list = { rows, 2, 2 };

			bon(&c, &detail);
			CHECK(fzn_rpc_library_detail(&c, &list, 0, 2) == FZN_RPC_OK && detail.at == 1u
			              && detail.asked[0][0] == FZN_CMD_FILES && detail.asked[0][1] == FZN_FILES_LOCAL_OP_LIBRARY
			              && rows[1].holders == 3u && rows[1].held_here && rows[1].size == 4096u && rows[1].detail
			              && rows[0].detail && !rows[0].holders && !rows[0].held_here,
			      "the library's detail was not read from its rows in binary");
		}
	}

	/* A NODE OF BEFORE, asked each by its verb. */
	{
		static struct script old_join = { { "ok " ID_A " " ID_B,
			                            "ok 7777777777777777777777777777777777777777777777777777777777777777" },
			                          0, 2, 0, { { 0 } } };
		static struct script old_admin = { { "ok" }, 0, 1, 0, { { 0 } } };
		static struct script old_name = { { "ok" }, 0, 1, 0, { { 0 } } };
		static struct script old_narrow = { { "ok " }, 0, 1, 0, { { 0 } } };

		on(&c, &old_join);
		CHECK(fzn_rpc_host_join_install(&c, (const uint8_t *)card, sizeof card - 1, &out) == FZN_RPC_OK
		              && !strncmp(old_join.asked[1], "add join /", 10),
		      "a node reading no binary was not asked `add join PATH`");
		on(&c, &old_admin);
		CHECK(fzn_rpc_cap_install(&c, FZN_RPC_CAP_ADMIN, (const uint8_t *)"h0a0b", 5) == FZN_RPC_OK
		              && !strcmp(old_admin.asked[0], "set admin h0a0b"),
		      "a node reading no binary was not asked `set admin CHAIN`");
		on(&c, &old_name);
		(void)fzn_rpc_host_join_request(&c, "my phone", 8, NULL, 0, &request);
		CHECK(!strcmp(old_name.asked[0], "set setting host host/name my%20phone"),
		      "a node reading no binary was not asked `set setting host host/name`");
		on(&c, &old_narrow);
		CHECK(fzn_rpc_visitor_narrow(&c, "login:ann", FZN_RPC_LET_NOTHING) == FZN_RPC_OK
		              && !strcmp(old_narrow.asked[0], "get visit-subjects login:ann"),
		      "a node reading no binary was not asked `get visit-subjects PRINCIPAL`");
	}
}

/* LISTS PAST WHAT THE CLIENT ONCE KEPT OF THEM, sec 2163: a node with a checklist
 * of three hundred items, a group with forty sharers of whom the last alone shared
 * something, and a visitor granted seventy subjects. */
#define MANY_ITEMS 300u
#define MANY_SHARERS 40u
#define MANY_SUBJECTS 70u
struct many {
	uint8_t text[MANY_ITEMS * 12u];
	size_t text_len, ticks, others, sharers_asked, sets;
	unsigned ticked;
};

static size_t many_put(uint8_t *reply, size_t at, const uint8_t *msg, size_t len)
{
	reply[at] = (uint8_t)(len >> 8);
	reply[at + 1u] = (uint8_t)len;
	memcpy(reply + at + 2u, msg, len);
	return at + 2u + len;
}

static int many_answer(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap, size_t *reply_len)
{
	struct many *t = ctx;
	uint8_t row[1300], m[1400], key[32], parent[32];
	uint32_t row_len = 0, n = 0;
	fzn_status_t code = FZN_STATUS_OK;
	size_t at = 0, i;

	(void)reply_cap;
	memset(parent, 0, sizeof(parent));
	memset(key, 0, sizeof(key));
	if (msg[0] == FZN_CMD_NOTES && msg[1] == 0x86) { /* the note whole */
		if (fzn_notes_local_note_fields_build(row, sizeof(row), 2u, 1u, 1000u, 2000u, parent, 0u, (uint32_t)t->text_len, 1u,
		                                      0u, 0u, (const uint8_t *)"packing", 7, NULL, 0, NULL, 0, NO_VERSION, 0u, 1u,
		                                      &row_len)
		            == SITU_OK
		    && fzn_notes_local_message_build_note_fields(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n) == SITU_OK)
			at = many_put(reply, at, m, n);
		for (i = 0; i < t->text_len; i += 1000u) {
			const uint32_t take = (uint32_t)(t->text_len - i < 1000u ? t->text_len - i : 1000u);

			if (fzn_notes_local_note_text_build(row, sizeof(row), (uint32_t)i, t->text + i, take, &row_len) == SITU_OK
			    && fzn_notes_local_message_build_note_text(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n)
			               == SITU_OK)
				at = many_put(reply, at, m, n);
		}
	} else if (msg[0] == FZN_CMD_NOTES && msg[1] == 0x8c && msg[34] == 2u) { /* an item ticked */
		t->ticks++;
		t->ticked = (unsigned)msg[35] << 8 | msg[36];
	} else if (msg[0] == FZN_CMD_NOTES && msg[1] == 0xab) { /* the group's sharers */
		for (i = 0; i < MANY_SHARERS; i++) {
			key[0] = (uint8_t)(i + 1u);
			if (fzn_notes_local_sharer_row_build(row, sizeof(row), key, 1u, (const uint8_t *)"team", 4u, &row_len) == SITU_OK
			    && fzn_notes_local_message_build_sharer_row(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n)
			               == SITU_OK)
				at = many_put(reply, at, m, n);
		}
	} else if (msg[0] == FZN_CMD_NOTES && msg[1] == 0x80) { /* one sharer's tree */
		t->sharers_asked++;
		if (msg[2] != MANY_SHARERS)
			code = FZN_STATUS_ERROR;
		else if (fzn_notes_local_note_row_build(row, sizeof(row), key, 1u, 0u, 0u, 0u, (const uint8_t *)"last", 4, NULL, 0, 0,
		                                        1, &row_len)
		                 == SITU_OK
		         && fzn_notes_local_message_build_note_row(m, sizeof(m), (uint8_t)FZN_CMD_NOTES, row, row_len, &n) == SITU_OK)
			at = many_put(reply, at, m, n);
	} else if (msg[0] == FZN_CMD_LOGINS && msg[1] == FZN_LOGINS_LOCAL_OP_SUBJECTS_OF) {
		for (i = 0; i < MANY_SUBJECTS; i++) {
			char name[16];
			const int name_len = snprintf(name, sizeof(name), "program%zu", i);

			if (fzn_logins_local_subject_row_build(row, sizeof(row), (const uint8_t *)name, (uint32_t)name_len, &row_len)
			            == SITU_OK
			    && fzn_logins_local_message_build_subject_row(m, sizeof(m), (uint8_t)FZN_CMD_LOGINS, row, row_len, &n)
			               == SITU_OK)
				at = many_put(reply, at, m, n);
		}
	} else if (msg[0] == FZN_CMD_LOGINS && msg[1] == FZN_LOGINS_LOCAL_OP_DOOR_VALUE_SET) {
		t->sets++;
	} else if (msg[0] == FZN_CMD_LOGINS) { /* what a subject's setting holds */
		if (fzn_logins_local_door_value_row_build(row, sizeof(row), 1u, (const uint8_t *)"login:ann=rwx", 13u, &row_len)
		            == SITU_OK
		    && fzn_logins_local_message_build_door_value_row(m, sizeof(m), (uint8_t)FZN_CMD_LOGINS, row, row_len, &n)
		               == SITU_OK)
			at = many_put(reply, at, m, n);
	} else {
		t->others++;
	}
	at = many_put(reply, at, m, fzn_status_write(m, sizeof(m), code, code == FZN_STATUS_OK ? NULL : "no such note"));
	(void)len;
	*reply_len = at;
	return FZN_RPC_OK;
}

/* A NODE READING NO NOTES IN BINARY, with a checklist of 300 items of 900 bytes, an item
 * a page: past the 256 KiB a note's text holds. */
static int wide_answer(void *ctx, const char *verb, const char *arg, size_t arg_len, uint8_t *reply, size_t cap,
                       size_t *reply_len)
{
	size_t *changes = ctx, from = 0;
	char word[128];
	const char *items;

	(void)snprintf(word, sizeof(word), "%.*s", (int)arg_len, arg);
	items = strstr(word, " items ");
	if (items)
		from = (size_t)strtoul(items + 7, NULL, 10);
	if (strcmp(verb, "get") != 0) {
		(*changes)++;
		*reply_len = (size_t)snprintf((char *)reply, cap, "ok");
	} else if (items) {
		*reply_len = (size_t)snprintf((char *)reply, cap, "ok 300 %zu 0,%0900u", from, 7u);
	} else {
		*reply_len = (size_t)snprintf((char *)reply, cap, "ok 2 0 0");
	}
	return FZN_RPC_OK;
}

static void test_lists_past_the_old_bounds(void)
{
	static struct many t;
	static fzn_rpc_notes_show_resp_t out;
	static char want[sizeof(t.text) + 16u];
	uint8_t id[32];
	int held = 0;

	memset(id, 0x5a, sizeof(id));
	for (size_t i = 0; i < MANY_ITEMS; i++) {
		char words[12];
		const int n = snprintf(words, sizeof(words), "item %zu", i);

		t.text[t.text_len++] = 0;
		t.text[t.text_len++] = 0;
		t.text[t.text_len++] = (uint8_t)n;
		memcpy(t.text + t.text_len, words, (size_t)n);
		t.text_len += (size_t)n;
	}
	fzn_rpc_init(&c);
	c.binary_answer = many_answer;
	c.binary_ctx = &t;
	CHECK(fzn_rpc_notes_show(&c, id, NULL, 0, &out) == FZN_RPC_OK && out.text_len == t.text_len
	              && !memcmp(out.text, t.text, t.text_len),
	      "a checklist of 300 items was not shown whole");

	/* THE 251st TICKED, in the whole text as a view gives it back: one change, and
	 * neither end of the list touched. */
	memcpy(want, t.text, t.text_len);
	{
		size_t at = 0;

		for (size_t i = 0; i < 250u; i++)
			at += 3u + (uint8_t)want[at + 2u];
		want[at] = 1;
	}
	CHECK(fzn_rpc_notes_edit(&c, id, FZN_RPC_NOTES_EDIT_TEXT, NULL, 0u, want, t.text_len) == FZN_RPC_OK && t.ticks == 1u
	              && t.ticked == 250u && t.others == 0u,
	      "ticking item 250 of 300 was not that one change alone");

	CHECK(fzn_rpc_group_notebook_held(&c, "team", 4u, &held) == FZN_RPC_OK && held && t.sharers_asked == MANY_SHARERS,
	      "what the last of 40 sharers shared is in no notebook");

	CHECK(fzn_rpc_visitor_narrow(&c, "login:ann", FZN_RPC_LET_NOTHING) == FZN_RPC_OK && t.sets == MANY_SUBJECTS,
	      "a visitor granted 70 subjects had only some of them taken back");

	/* ONE PAST WHAT A NOTE'S TEXT HOLDS is not written back from its shown part,
	 * which would take out what was never shown. */
	{
		size_t changes = 0;

		fzn_rpc_init(&c);
		c.answer = wide_answer;
		c.answer_ctx = &changes;
		CHECK(fzn_rpc_notes_edit(&c, id, FZN_RPC_NOTES_EDIT_TEXT, NULL, 0u, want, t.text_len) != FZN_RPC_OK
		              && strstr(c.error, "one at a time") && !changes,
		      "a checklist shown cut was written back as if whole");
	}
}

/* A NAMED FILE KEPT, for the machines' test of sec 2019. */
struct named_kept {
	fzn_rpc_named_t one[2];
	size_t n;
};

static void named_kept(void *ctx, const fzn_rpc_named_t *x)
{
	struct named_kept *k = ctx;

	if (k->n < 2u)
		k->one[k->n] = *x;
	k->n++;
}

/* THIS HOST'S STORE, ITS NAMED FILES AND ITS LOG IN BINARY, sec 2019: each
 * request's bytes, every field read as the verbs' are -- a file not wanted
 * here `-`, a log entry's text raw with a comma and a space, cut -- the log
 * known whole by its head row, and the verbs asked of a node of before. */
static void test_store_named_log_in_binary(void)
{
	static struct bscript store, named, log, headless;
	static fzn_rpc_log_show_resp_t shown;
	static const uint8_t ask_log[] = { 0x1f, 0x99, 0, 0, 0, 0, 'I', 0, FZN_RPC_LOG_SHOW_PAGE_MAX };
	static const char by[] = "0123456789abcdef";
	struct named_kept kept;
	uint8_t row[400], sha[32];
	uint32_t row_len = 0;
	size_t held = 0;
	int in_memory = 0;

	if (fzn_machines_local_store_row_build(row, sizeof(row), 1u, 7u, &row_len) == SITU_OK)
		mrow(&store, 0, row, row_len, fzn_machines_local_message_build_store_row);
	status_onto(&store, 0, FZN_STATUS_OK, NULL);
	bon(&c, &store);
	CHECK(fzn_rpc_store_held(&c, &in_memory, &held) == FZN_RPC_OK && in_memory && held == 7u
	              && store.asked_len[0] == 2u && store.asked[0][0] == FZN_CMD_MACHINES && store.asked[0][1] == 0x95,
	      "where the store is kept was not asked and read in binary");

	memset(sha, 0xab, sizeof(sha));
	if (fzn_machines_local_named_row_build(row, sizeof(row), (const uint8_t *)"lamp", 4u, sha, 10u, (const uint8_t *)by,
	                                       1700000000u, (const uint8_t *)"landed", 6u, &row_len)
	    == SITU_OK)
		mrow(&named, 0, row, row_len, fzn_machines_local_message_build_named_row);
	if (fzn_machines_local_named_row_build(row, sizeof(row), (const uint8_t *)"desk", 4u, sha, 3u, (const uint8_t *)by,
	                                       1700000001u, NULL, 0u, &row_len)
	    == SITU_OK)
		mrow(&named, 0, row, row_len, fzn_machines_local_message_build_named_row);
	status_onto(&named, 0, FZN_STATUS_OK, NULL);
	memset(&kept, 0, sizeof(kept));
	bon(&c, &named);
	CHECK(fzn_rpc_named_list(&c, named_kept, &kept) == FZN_RPC_OK && kept.n == 2u && !strcmp(kept.one[0].name, "lamp")
	              && !strncmp(kept.one[0].sha256, "abab", 4) && strlen(kept.one[0].sha256) == 64u
	              && kept.one[0].length == 10u && !strcmp(kept.one[0].by, by) && kept.one[0].at_s == 1700000000u
	              && !strcmp(kept.one[0].here, "landed") && !strcmp(kept.one[1].here, "-")
	              && named.asked[0][1] == 0x97,
	      "the named files were not read in binary, or one not wanted here not said `-`");

	if (fzn_machines_local_log_head_row_build(row, sizeof(row), 9u, 0u, &row_len) == SITU_OK)
		mrow(&log, 0, row, row_len, fzn_machines_local_message_build_log_head_row);
	if (fzn_machines_local_log_row_build(row, sizeof(row), 1700000000123456ull, 'W', (const uint8_t *)"node", 4u, 1u,
	                                     (const uint8_t *)"a, b", 4u, &row_len)
	    == SITU_OK)
		mrow(&log, 0, row, row_len, fzn_machines_local_message_build_log_row);
	status_onto(&log, 0, FZN_STATUS_OK, NULL);
	bon(&c, &log);
	CHECK(fzn_rpc_log_show(&c, &shown) == FZN_RPC_OK && shown.count == 1u && shown.entries[0].seq == 9u
	              && !strcmp(shown.entries[0].text, "[2023-11-14 22:13:20.123456 W node] a, b (cut)")
	              && log.asked_len[0] == sizeof(ask_log) && !memcmp(log.asked[0], ask_log, sizeof(ask_log)),
	      "the log was not asked in one request and read in the clients' shape");
	status_onto(&headless, 0, FZN_STATUS_OK, NULL);
	bon(&c, &headless);
	CHECK(fzn_rpc_log_show(&c, &shown) != FZN_RPC_OK && c.unreadable, "a log with no head row was taken as empty");
	{
		static struct script old = { { "ok store ram held 3", "ok 0 0 0" }, 0, 2, 0, { { 0 } } };

		on(&c, &old);
		memset(&kept, 0, sizeof(kept));
		CHECK(fzn_rpc_store_held(&c, &in_memory, &held) == FZN_RPC_OK && in_memory && held == 3u
		              && !strcmp(old.asked[0], "get node") && fzn_rpc_named_list(&c, named_kept, &kept) == FZN_RPC_OK
		              && !kept.n && !strcmp(old.asked[1], "list named 0"),
		      "a node reading no binary was not asked `get node` and `list named`");
	}
}

/* ONE SIBLING framed onto answer `i`, sec 1176. */
static void sibling_onto(struct bscript *s, size_t i, uint8_t first, uint8_t paired, const char *where,
                         const char *name)
{
	uint8_t key[32], row[400], m[420];
	uint32_t row_len = 0, n = 0;

	memset(key, first, sizeof(key));
	if (fzn_members_local_sibling_row_build(row, sizeof(row), key, paired, 1u, 42u, (const uint8_t *)where,
	                                        (uint32_t)strlen(where), (const uint8_t *)name, (uint32_t)strlen(name),
	                                        &row_len)
	            != SITU_OK
	    || fzn_members_local_message_build_sibling_row(m, sizeof(m), (uint8_t)FZN_CMD_MEMBERS, row, row_len, &n)
	               != SITU_OK)
		return;
	framed(s, i, m, n);
}

/* THIS ESTATE'S OTHER HOSTS IN BINARY, sec 1176: a named host by its name,
 * address and pairing; an unnamed one by its key's first sixteen, as the
 * text row is read; the request's bytes; a listing cut before its STATUS
 * refused; a node reading no binary asked by the verb. */
static void test_siblings_in_binary(void)
{
	static struct bscript held, cut, old;
	static fzn_rpc_sibling_list_resp_t out;

	sibling_onto(&held, 0, 0x5a, 1u, "10.0.0.2:7000", "my laptop");
	sibling_onto(&held, 0, 0x6b, 0u, "", "");
	status_onto(&held, 0, FZN_STATUS_OK, NULL);
	bon(&c, &held);
	CHECK(fzn_rpc_sibling_list(&c, &out) == FZN_RPC_OK && out.count == 2 && out.entries[0].host_pubkey[0] == 0x5a
	              && strcmp(out.entries[0].name, "my laptop") == 0 && strcmp(out.entries[0].address, "10.0.0.2:7000") == 0
	              && out.entries[0].valid && strcmp(out.entries[1].name, "6b6b6b6b6b6b6b6b") == 0
	              && out.entries[1].address_len == 0 && !out.entries[1].valid && held.asked[0][0] == 0x09
	              && held.asked[0][1] == 0x80,
	      "the siblings were not read in binary, by name, address and pairing");
	CHECK(out.entries[0].heard_s == 42, "how long ago a sibling answered was not read in binary");
	sibling_onto(&cut, 0, 0x5a, 1u, "", "");
	bon(&c, &cut);
	CHECK(fzn_rpc_sibling_list(&c, &out) != FZN_RPC_OK, "a siblings listing cut before its STATUS was read as whole");
	{
		struct script s = { { "ok 0 0" }, 0, 1, 0, { { 0 } } };

		status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a channel's asking");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &old;
		CHECK(fzn_rpc_sibling_list(&c, &out) == FZN_RPC_OK && out.count == 0
		              && strcmp(s.asked[0], "list sibling 0") == 0,
		      "a node reading no siblings in binary was not asked by the verb");
	}
	/* UNLINKED, sec 1595: PAIRED 2 in binary and `unlinked` in text read as
	 * unlinked and not valid; the unlink and the link again sent as their
	 * ops with the key. */
	{
		static struct bscript unl, ack, none;
		struct script s = { { "ok 1 0 " "7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c,-,unlinked,-,-" },
			            0, 1, 0, { { 0 } } };
		uint8_t key[32];

		sibling_onto(&unl, 0, 0x7c, 2u, "", "");
		status_onto(&unl, 0, FZN_STATUS_OK, NULL);
		bon(&c, &unl);
		CHECK(fzn_rpc_sibling_list(&c, &out) == FZN_RPC_OK && out.count == 1 && out.entries[0].unlinked
		              && !out.entries[0].valid,
		      "a sibling unlinked, in binary, was not read as unlinked");
		status_onto(&none, 0, FZN_STATUS_MALFORMED, "not a channel's asking");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &none;
		CHECK(fzn_rpc_sibling_list(&c, &out) == FZN_RPC_OK && out.count == 1 && out.entries[0].unlinked
		              && !out.entries[0].valid && out.entries[0].heard_s == -1,
		      "a sibling unlinked, in text, was not read as unlinked, or never heard as heard");
		memset(key, 0x7c, sizeof(key));
		status_onto(&ack, 0, FZN_STATUS_OK, NULL);
		bon(&c, &ack);
		CHECK(fzn_rpc_host_unlink(&c, key) == FZN_RPC_OK && ack.asked[0][0] == 0x09 && ack.asked[0][1] == 158u
		              && ack.asked[0][2] == 0x7c,
		      "an unlink was not sent as its op with the key");
	}
}

/* ONE TRANSFER ROW framed onto answer `i`, sec 1177. */
static void transfer_onto(struct bscript *s, size_t i, const char *family, const char *peer, int keyed,
                          uint64_t up, uint64_t down)
{
	uint8_t key[32], row[192], m[200];
	uint32_t row_len = 0, n = 0;

	memset(key, keyed ? 0x3c : 0, sizeof(key));
	if (fzn_meter_local_transfer_row_build(row, sizeof(row), (const uint8_t *)family, (uint32_t)strlen(family),
	                                       (const uint8_t *)peer, (uint32_t)strlen(peer), (uint8_t)(keyed ? 1 : 0),
	                                       key, up, down, 3u, 4u, 1700000000u, 1700000060u, &row_len)
	            != SITU_OK
	    || fzn_meter_local_message_build_transfer_row(m, sizeof(m), (uint8_t)FZN_CMD_TRANSFER, row, row_len, &n)
	               != SITU_OK)
		return;
	framed(s, i, m, n);
}

/* WHAT THE NODE HAS MOVED, IN BINARY, sec 1177: a family's totals, then two
 * rows with one host and one file between them -- folded into the hosts
 * and the family's rates as the text rows are -- the request's bytes; a
 * listing cut before its STATUS refused; a family after a row refused. */
static void test_transfers_in_binary(void)
{
	static struct bscript held, cut, late;
	static fzn_rpc_transfer_list_resp_t out;
	uint8_t row[64], m[80];
	uint32_t row_len = 0, n = 0;

	if (fzn_meter_local_family_row_build(row, sizeof(row), (const uint8_t *)"files", 5u, 4096u, 1048576u, &row_len)
	            == SITU_OK
	    && fzn_meter_local_message_build_family_row(m, sizeof(m), (uint8_t)FZN_CMD_TRANSFER, row, row_len, &n)
	               == SITU_OK) {
		framed(&held, 0, m, n);
		framed(&cut, 0, m, n);
	}
	transfer_onto(&held, 0, "files", "10.0.0.2:7000", 1, 100u, 200u);
	transfer_onto(&held, 0, "files", "10.0.0.2:7000", 0, 5u, 6u);
	status_onto(&held, 0, FZN_STATUS_OK, NULL);
	bon(&c, &held);
	CHECK(fzn_rpc_transfer_list(&c, &out) == FZN_RPC_OK && out.subsystem_count == 1
	              && strcmp(out.subsystems[0].family, "files") == 0 && out.subsystems[0].bytes_up == 4096u
	              && out.subsystems[0].bytes_down == 1048576u && out.subsystems[0].rows == 2
	              && out.subsystems[0].rate_up == 6u && out.count == 2 && out.entries[0].key_len == 32
	              && out.entries[0].key[0] == 0x3c && out.entries[1].key_len == 0 && out.host_count == 1
	              && out.hosts[0].bytes_up == 105u && out.hosts[0].rows == 2 && out.rows_total == 2
	              && out.entries[0].last_seen == 1700000060u && held.asked[0][0] == 0x17 && held.asked[0][1] == 0x80,
	      "the transfers were not read in binary, folded into hosts and families as the text rows are");
	bon(&c, &cut);
	CHECK(fzn_rpc_transfer_list(&c, &out) != FZN_RPC_OK, "a transfers listing cut before its STATUS was read as whole");
	transfer_onto(&late, 0, "files", "10.0.0.2:7000", 0, 1u, 1u);
	if (n) framed(&late, 0, m, n);
	status_onto(&late, 0, FZN_STATUS_OK, NULL);
	bon(&c, &late);
	CHECK(fzn_rpc_transfer_list(&c, &out) != FZN_RPC_OK, "a family's totals after its rows were taken");
}

/* ONE MEMBER framed onto answer `i`, sec 1179. */
static void member_onto(struct bscript *s, size_t i, const uint8_t key[32], uint8_t admin, const char *name)
{
	uint8_t row[96], m[112];
	uint32_t row_len = 0, n = 0;

	if (fzn_groups_local_member_row_build(row, sizeof(row), key, admin, (const uint8_t *)name,
	                                      (uint32_t)strlen(name), &row_len) != SITU_OK
	    || fzn_groups_local_message_build_member_row(m, sizeof(m), (uint8_t)FZN_CMD_GROUPS, row, row_len, &n)
	               != SITU_OK)
		return;
	framed(s, i, m, n);
}

/* A GROUP'S ROSTER IN BINARY, sec 1179: a group asked by its name is found
 * among this user's groups and its roster asked by id; each member read
 * with its root key, its name where it has one, and this user an admin; a
 * roster cut before its STATUS refused. */
static void test_roster_in_binary(void)
{
	static struct bscript held, cut;
	static fzn_rpc_group_show_resp_t out;
	uint8_t id[32], self[32], carol[32], row[96], m[112];
	uint32_t row_len = 0, n = 0;
	struct script s = { { "ok " ID_A " " ID_B, "ok " ID_A " " ID_B }, 0, 2, 0, { { 0 } } };

	memset(id, 0xcd, sizeof(id));
	memset(self, 0, sizeof(self));
	self[0] = 0xbb;
	self[31] = 0x02;
	memset(carol, 0x5a, sizeof(carol));
	if (fzn_groups_local_row_build(row, sizeof(row), id, 2u, 1u, 7u, (const uint8_t *)"team", 4, &row_len)
	            == SITU_OK
	    && fzn_groups_local_message_build_row(m, sizeof(m), (uint8_t)FZN_CMD_GROUPS, row, row_len, &n) == SITU_OK) {
		framed(&held, 0, m, n);
		framed(&cut, 0, m, n);
	}
	status_onto(&held, 0, FZN_STATUS_OK, NULL);
	status_onto(&cut, 0, FZN_STATUS_OK, NULL);
	member_onto(&held, 1, self, 1u, "");
	member_onto(&held, 1, carol, 0u, "carol");
	status_onto(&held, 1, FZN_STATUS_OK, NULL);
	member_onto(&cut, 1, carol, 0u, "carol");
	on(&c, &s);
	c.binary_answer = bscripted;
	c.binary_ctx = &held;
	CHECK(fzn_rpc_group_show(&c, "team", 4, &out) == FZN_RPC_OK && out.member_count == 2 && out.is_admin
	              && memcmp(out.members[0].root_pubkey, self, 32) == 0 && out.members[0].admin
	              && out.members[1].root_pubkey[0] == 0x5a && strcmp(out.members[1].name, "carol") == 0
	              && !out.members[1].admin && out.chat_id[0] == 0xcd && memcmp(out.self_root, self, 32) == 0
	              && held.asked_len[1] == 34 && held.asked[1][0] == 0x0d && held.asked[1][1] == 0x82
	              && held.asked[1][2] == 0xcd,
	      "a group's roster was not read in binary by its id, each member by root key");
	c.binary_ctx = &cut;
	CHECK(fzn_rpc_group_show(&c, "team", 4, &out) != FZN_RPC_OK, "a roster cut before its STATUS was read as whole");
	free(out.members);
}

/* THE DELIVERIES IN BINARY, sec 1989: asked once, as the lines still to
 * settle, this user's own to a contact kept while not settled -- one
 * delivered, one not yet, one read and so delivered -- and a settled one,
 * an incoming one and a group's left out. A node from before that request
 * calls it malformed, and is asked everyone's lines as before (sec 1180). */
static void test_deliveries_in_binary(void)
{
	static struct bscript lines, older;
	static fzn_rpc_delivery_list_resp_t out;

	line_onto(&lines, 0, 0xab, 0, 1, 1, "alice", "", "delivered");
	line_onto(&lines, 0, 0xab, 0, 1, 2, "alice", "", "settled");
	line_onto(&lines, 0, 0xab, 0, 0, 0, "alice", "", "incoming");
	line_onto(&lines, 0, 0xcd, 1, 1, 1, "team", "", "a group's");
	line_onto(&lines, 0, 0xef, 0, 1, 0, "bob", "", "on its way");
	line_onto(&lines, 0, 0xef, 0, 1, 5, "bob", "", "read");
	status_onto(&lines, 0, FZN_STATUS_OK, NULL);
	bon(&c, &lines);
	CHECK(fzn_rpc_delivery_list(&c, &out) == FZN_RPC_OK && out.count == 3 && out.entries[0].delivered
	              && strcmp(out.entries[0].peer_name, "alice") == 0 && out.entries[0].commitment[0] == 0x54
	              && out.entries[0].first_sent == 1700000000u && !out.entries[1].delivered
	              && strcmp(out.entries[1].peer_name, "bob") == 0 && out.entries[2].delivered,
	      "the deliveries were not this user's unsettled lines to a contact, read in binary");
	CHECK(lines.at == 1 && lines.asked_len[0] == 2 && lines.asked[0][0] == 0x0a && lines.asked[0][1] == 0x94,
	      "the deliveries were not asked once, as the lines still to settle");
	status_onto(&older, 0, FZN_STATUS_MALFORMED, "not a messages request");
	line_onto(&older, 1, 0xab, 0, 1, 1, "alice", "", "delivered");
	line_onto(&older, 1, 0xab, 0, 1, 2, "alice", "", "settled");
	status_onto(&older, 1, FZN_STATUS_OK, NULL);
	bon(&c, &older);
	CHECK(fzn_rpc_delivery_list(&c, &out) == FZN_RPC_OK && out.count == 1 && out.entries[0].delivered
	              && older.asked_len[1] == 41 && older.asked[1][0] == 0x0a && older.asked[1][1] == 0x84
	              && older.asked[1][2] == 0 && older.asked[1][39] == 0xff && older.asked[1][40] == 0xff,
	      "a node from before the lines still to settle was not asked everyone's lines, a full page at a time");
}

/* A CONVERSATION'S PAGE AFTER A PLACE, sec 2006: asked by the contact's
 * name and the place the last page ended, a row each and then where this
 * one ended, which the next page is asked from as it was given; a page with
 * no place after its rows refused; a group's by `@NAME`; and a node from
 * before the request, calling it malformed, asked by the verb from the
 * lines given so far -- the page alone. */
/* WHO WROTE A GROUP'S LINES, sec 2411: two called carol are told apart by key, as are their
 * reactions and votes; the row is no line; and a node of before is asked as it was. */
static void writer_onto(struct bscript *s, size_t i, uint8_t key)
{
	uint8_t who[32], row[40], m[48];
	uint32_t row_len = 0, n = 0;

	memset(who, key, sizeof(who));
	if (fzn_messages_local_writer_row_build(row, sizeof(row), who, &row_len) != SITU_OK
	    || fzn_messages_local_message_build_writer_row(m, sizeof(m), (uint8_t)FZN_CMD_MESSAGES, row, row_len, &n) != SITU_OK)
		return;
	framed(s, i, m, n);
}

static void test_who_wrote_a_groups_lines(void)
{
#define THE_LINE "32323232323232323232323232323232"
	static struct bscript by, old, people;
	static fzn_rpc_group_line_t out[4];
	fzn_rpc_line_people_t p;
	fzn_rpc_lines_place_t place;
	uint8_t id[16];
	size_t count = 0;
	int more = 1;

	memset(&place, 0, sizeof(place));
	writer_onto(&by, 0, 0xa1);
	line_onto(&by, 0, 0xcd, 1, 0, 0, "team", "carol", "one's");
	line_onto(&by, 0, 0xcd, 1, 1, 1, "team", "", "mine");
	line_onto(&by, 0, 0xcd, 1, 0, 0, "team", "carol", "hers again");
	writer_onto(&by, 0, 0xa2);
	line_onto(&by, 0, 0xcd, 1, 0, 0, "team", "carol", "the other's");
	place_onto(&by, 0, 2, 0, 0, 0, 0);
	status_onto(&by, 0, FZN_STATUS_OK, NULL);
	bon(&c, &by);
	CHECK(fzn_rpc_group_lines_after(&c, "team", 4, &place, out, 4, &count, &more) == FZN_RPC_OK && count == 4 && !more
	              && by.asked[0][1] == 198u && out[0].line.writer[0] == 0xa1 && out[0].line.writer[31] == 0xa1
	              && out[2].line.writer[0] == 0xa1 && out[3].line.writer[0] == 0xa2 && !strcmp(out[3].line.sender_name, "carol"),
	      "whose key wrote a group's line was not read, or was counted as a line");
	CHECK(count == 4 && !out[1].line.writer[0], "one's own line was said to be another's");

	status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a messages request");
	line_onto(&old, 1, 0xcd, 1, 0, 0, "team", "carol", "as before");
	place_onto(&old, 1, 2, 0, 0, 0, 0);
	status_onto(&old, 1, FZN_STATUS_OK, NULL);
	bon(&c, &old);
	memset(&place, 0, sizeof(place));
	CHECK(fzn_rpc_group_lines_after(&c, "team", 4, &place, out, 4, &count, &more) == FZN_RPC_OK && count == 1 && old.asked[0][1] == 198u
	              && old.asked[1][1] == 151u && old.asked_len[1] == old.asked_len[0] && !out[0].line.writer[0]
	              && !strcmp(out[0].line.text, "as before"),
	      "a node that does not say who wrote a line was not asked as before");

	/* THE TWO REACT ALIKE, and one of them changes hers. */
	memset(id, 0x32, sizeof(id));
	writer_onto(&people, 0, 0xa1);
	line_onto(&people, 0, 0x01, 1, 0, 0, "team", "carol", "fzn:react/" THE_LINE " wow");
	writer_onto(&people, 0, 0xa2);
	line_onto(&people, 0, 0x02, 1, 0, 0, "team", "carol", "fzn:react/" THE_LINE " ha");
	writer_onto(&people, 0, 0xa1);
	line_onto(&people, 0, 0x03, 1, 0, 0, "team", "carol", "fzn:react/" THE_LINE " +1");
	line_onto(&people, 0, 0xcd, 1, 0, 0, "team", "carol", "the line");
	place_onto(&people, 0, 2, 0, 0, 0, 0);
	status_onto(&people, 0, FZN_STATUS_OK, NULL);
	bon(&c, &people);
	CHECK(fzn_rpc_line_people(&c, "@team", 5, id, &p) == FZN_RPC_OK && p.reaction_count == 2u
	              && ((p.reactions[0].key[0] == 0xa1 && !strcmp(p.reactions[0].reaction, "wow") && p.reactions[1].key[0] == 0xa2
	                   && !strcmp(p.reactions[1].reaction, "ha"))
	                  || (p.reactions[1].key[0] == 0xa1 && !strcmp(p.reactions[1].reaction, "wow") && p.reactions[0].key[0] == 0xa2
	                      && !strcmp(p.reactions[0].reaction, "ha"))),
	      "two of one name who reacted were taken for one person");
	fzn_rpc_line_people_release(&p);
#undef THE_LINE
}

static void test_lines_after_a_place(void)
{
	static struct bscript pages, cut, group, older;
	static fzn_rpc_inbox_entry_t out[4];
	static fzn_rpc_group_line_t gout[4];
	fzn_rpc_lines_place_t place;
	size_t count = 0;
	int more = 0;

	line_onto(&pages, 0, 0xab, 0, 1, 2, "alice", "", "the newest");
	line_onto(&pages, 0, 0xab, 0, 0, 0, "alice", "", "before it");
	place_onto(&pages, 0, 1, 7, 0x77, 9, 1);
	status_onto(&pages, 0, FZN_STATUS_OK, NULL);
	line_onto(&pages, 1, 0xab, 0, 0, 0, "alice", "", "the oldest");
	place_onto(&pages, 1, 1, 6, 0x66, 3, 0);
	status_onto(&pages, 1, FZN_STATUS_OK, NULL);
	bon(&c, &pages);
	memset(&place, 0, sizeof(place));
	CHECK(fzn_rpc_inbox_lines_after(&c, "alice", 5, &place, out, 2, &count, &more) == FZN_RPC_OK && count == 2
	              && more && strcmp(out[0].text, "the newest") == 0 && strcmp(out[1].text, "before it") == 0
	              && place.begun == 1 && place.at == 7 && place.device[0] == 0x77 && place.device[31] == 0x77
	              && place.seq == 9 && place.given == 2,
	      "a page after a place was not read with where it ended");
	CHECK(pages.asked_len[0] == 59 && pages.asked[0][0] == 0x0a && pages.asked[0][1] == 0x97
	              && pages.asked[0][2] == 5 && memcmp(pages.asked[0] + 3, "alice", 5) == 0
	              && pages.asked[0][8] == 0 && pages.asked[0][9] == 2 && pages.asked[0][10] == 0,
	      "the first page was not asked by name, from the newest, at most the cap");
	CHECK(fzn_rpc_inbox_lines_after(&c, "alice", 5, &place, out, 2, &count, &more) == FZN_RPC_OK && count == 1
	              && !more && strcmp(out[0].text, "the oldest") == 0 && place.at == 6 && place.given == 3,
	      "the next page was not read, or where it ended not kept");
	CHECK(pages.asked[1][10] == 1 && pages.asked[1][18] == 7 && pages.asked[1][19] == 0x77
	              && pages.asked[1][58] == 9,
	      "the next page was not asked from where the last ended");
	line_onto(&cut, 0, 0xab, 0, 1, 2, "alice", "", "the newest");
	status_onto(&cut, 0, FZN_STATUS_OK, NULL);
	bon(&c, &cut);
	memset(&place, 0, sizeof(place));
	CHECK(fzn_rpc_inbox_lines_after(&c, "alice", 5, &place, out, 2, &count, &more) != FZN_RPC_OK,
	      "a page that said not where it ended was read as whole");
	line_onto(&group, 0, 0xcd, 1, 0, 0, "team", "carol", "in the group");
	place_onto(&group, 0, 2, 0, 0, 0, 0);
	status_onto(&group, 0, FZN_STATUS_OK, NULL);
	bon(&c, &group);
	memset(&place, 0, sizeof(place));
	CHECK(fzn_rpc_group_lines_after(&c, "team", 4, &place, gout, 4, &count, &more) == FZN_RPC_OK && count == 1
	              && !more && strcmp(gout[0].line.sender_name, "carol") == 0 && place.begun == 2
	              && group.asked[0][2] == 5 && memcmp(group.asked[0] + 3, "@team", 5) == 0,
	      "a group's page after a place was not asked by `@NAME`, or not read as a group's");
	{
		struct script s = { { "ok 2 1 0 " ID_A ",alice,11111111111111111111111111111111,in,-,1700000000000,1700000000000,1,third" }, 0, 1,
		                    0, { { 0 } } };

		status_onto(&older, 0, FZN_STATUS_MALFORMED, "not a messages request");
		on(&c, &s);
		c.binary_answer = bscripted;
		c.binary_ctx = &older;
		memset(&place, 0, sizeof(place));
		place.begun = 1;
		place.given = 2;
		CHECK(fzn_rpc_inbox_lines_after(&c, "alice", 5, &place, out, 2, &count, &more) == FZN_RPC_OK && count == 1
		              && !more && strcmp(out[0].text, "third") == 0 && place.given == 3 && place.begun == 2
		              && strcmp(s.asked[0], "list message alice 2") == 0,
		      "a node from before the request was not asked by the verb from the lines given, the page alone");
	}
}

/* ONE LEG framed onto answer `i`, sec 1183; with sec 1210's figures, a
 * measured one's: asked 1.5 s ago, answered 2.5 s ago, one ask out, in
 * use, costing 43 ms, unlimited -- and an unmeasured one's: asked 2 s ago,
 * four lost in a row, no peer at it, its budget spent. */
static void leg_onto(struct bscript *s, size_t i, const char *address, uint8_t measured, uint64_t latency,
                     uint64_t loss, uint64_t seen, uint64_t age)
{
	uint8_t row[256], m[272];
	uint32_t row_len = 0, n = 0;

	if (fzn_reach_local_leg_row_build(row, sizeof(row), (const uint8_t *)address, (uint32_t)strlen(address),
	                                  measured, latency, loss, seen, age, 10u, 9u, 900u, 800u,
	                                  measured ? 1500u : 2000u, measured ? 2500u : 0u, measured ? 0u : 4u,
	                                  measured ? 1u : 0u, measured ? 1u : 0u, measured ? 43u : 0u,
	                                  measured ? 0u : 1000000u, measured ? 1700u : 1000000u, 86400000u,
	                                  (const uint8_t *)(measured ? "tcp:192.0.2.9:443" : ""), measured ? 17u : 0u, &row_len)
	            != SITU_OK
	    || fzn_reach_local_message_build_leg_row(m, sizeof(m), (uint8_t)FZN_CMD_REACH, row, row_len, &n) != SITU_OK)
		return;
	framed(s, i, m, n);
}

static void legs_summary_onto(struct bscript *s, size_t i, uint64_t unmeasured)
{
	uint8_t row[16], m[24];
	uint32_t row_len = 0, n = 0;

	if (fzn_reach_local_legs_summary_build(row, sizeof(row), unmeasured, &row_len) != SITU_OK
	    || fzn_reach_local_message_build_legs_summary(m, sizeof(m), (uint8_t)FZN_CMD_REACH, row, row_len, &n)
	               != SITU_OK)
		return;
	framed(s, i, m, n);
}

/* EVERY MACHINE'S LOAD, sec 1867: one row onto answer `i`, its sample as it came. */
static void load_onto(struct bscript *s, size_t i, const char *name, uint8_t own, uint8_t state, const uint8_t *sample,
                      size_t sample_len)
{
	uint8_t row[256], m[272], host[32];
	uint32_t row_len = 0, n = 0;

	memset(host, name[0], sizeof(host));
	/* `w...` WAITS ITS TURN, `v...` IS VISITED (sec 2053). */
	if (fzn_load_wire_load_row_build(row, sizeof(row), host, own, state, 4u, (uint8_t)(name[0] == 'w'),
	                                 (uint8_t)(name[0] == 'v'), (const uint8_t *)name, (uint32_t)strlen(name),
	                                 sample, (uint32_t)sample_len, &row_len)
	            != SITU_OK
	    || fzn_load_wire_message_build_load_row(m, sizeof(m), (uint8_t)FZN_CMD_TELEMETRY, row, row_len, &n) != SITU_OK)
		return;
	framed(s, i, m, n);
}

struct loads_read {
	fzn_rpc_load_t rows[6];
	uint8_t cpus[4];
	size_t n;
};

static void load_read(void *ctx, const fzn_rpc_load_t *l)
{
	struct loads_read *r = ctx;

	if (l->cpu_count && l->cpu_count <= sizeof(r->cpus))
		memcpy(r->cpus, l->cpus, l->cpu_count);
	if (r->n < sizeof(r->rows) / sizeof(r->rows[0]))
		r->rows[r->n++] = *l;
}

/* A FILE CATALOG GRANTED AND PULLED THROUGH THE LIBRARY, sec 2059: each
 * call asked in catalog_sync.situ's bytes, its rows read back, the node's
 * refusals mapped with their words, a path not absolute refused before the
 * node is asked, and an answer without its row or its STATUS not taken. */
struct catalog_grants_seen {
	size_t n;
	uint8_t first_host;
	char root[64], store[64];
};

static void catalog_grant_seen(void *ctx, const fzn_rpc_catalog_grant_t *g)
{
	struct catalog_grants_seen *s = ctx;

	if (!s->n++) {
		s->first_host = g->host[0];
		snprintf(s->root, sizeof(s->root), "%.63s", g->root);
		snprintf(s->store, sizeof(s->store), "%.63s", g->store);
	}
}

static void catalog_row8(struct bscript8 *s, size_t i, int op, const uint8_t *body, uint32_t body_len)
{
	uint8_t m[1024];
	uint32_t n = 0;

	if ((op == FZN_CATALOG_SYNC_OP_GRANT_ROW
	             ? fzn_catalog_sync_message_build_grant_row(m, sizeof(m), (uint8_t)FZN_CMD_CATALOG, body, body_len, &n)
	     : op == FZN_CATALOG_SYNC_OP_WATCH_ROW
	             ? fzn_catalog_sync_message_build_watch_row(m, sizeof(m), (uint8_t)FZN_CMD_CATALOG, body, body_len, &n)
	             : fzn_catalog_sync_message_build_pull_row(m, sizeof(m), (uint8_t)FZN_CMD_CATALOG, body, body_len, &n))
	    == SITU_OK)
		framed8(s, i, m, n);
}

struct catalog_watches_seen {
	size_t n;
	fzn_rpc_catalog_watch_t first;
};

static void catalog_watch_seen(void *ctx, const fzn_rpc_catalog_watch_t *w)
{
	struct catalog_watches_seen *s = ctx;

	if (!s->n++)
		s->first = *w;
}

static void test_catalog_calls(void)
{
	static struct bscript8 grant, denied, grants, busy, state, cut, bare, old, watches, stop;
	uint8_t host[32], body[512];
	uint32_t body_len = 0;
	struct catalog_grants_seen seen;
	fzn_rpc_catalog_pull_state_t st;

	memset(host, 0xc5, sizeof(host));
	/* A GRANT, in the schema's bytes. */
	status8(&grant, 0, FZN_STATUS_OK, NULL);
	status8(&grant, 1, FZN_STATUS_OK, NULL);
	bon8(&c, &grant);
	CHECK(fzn_rpc_catalog_grant(&c, host, "/srv", "/var/cat") == FZN_RPC_OK && grant.asked_len[0] == 2u + 32u + 2u + 4u + 2u + 8u
	              && grant.asked[0][0] == FZN_CMD_CATALOG && grant.asked[0][1] == FZN_CATALOG_SYNC_OP_GRANT
	              && grant.asked[0][2] == 0xc5 && memcmp(grant.asked[0] + 36, "/srv", 4) == 0
	              && memcmp(grant.asked[0] + 42, "/var/cat", 8) == 0,
	      "a catalog grant was not asked in the schema's bytes");
	CHECK(fzn_rpc_catalog_pull(&c, host, "/srv/sub", "/backup", 7u) == FZN_RPC_OK
	              && grant.asked[1][1] == FZN_CATALOG_SYNC_OP_PULL && grant.asked[1][2 + 32 + 7] == 7u,
	      "a catalog pull was not asked in the schema's bytes, its version with it");
	/* REFUSED, the node's words kept. */
	status8(&denied, 0, FZN_STATUS_DENIED, "a file catalog is this node's own user's");
	bon8(&c, &denied);
	CHECK(fzn_rpc_catalog_revoke(&c, host, "/srv") == FZN_RPC_ERR_NOT_AUTHORIZED
	              && strcmp(c.error, "a file catalog is this node's own user's") == 0
	              && denied.asked[0][1] == FZN_CATALOG_SYNC_OP_REVOKE,
	      "a catalog refusal to another user was not mapped, or its words were lost");
	status8(&busy, 0, FZN_STATUS_BUSY, "another pull is running here: ask again once it is done");
	bon8(&c, &busy);
	CHECK(fzn_rpc_catalog_pull(&c, host, "/srv", "/backup", 0) == FZN_RPC_ERR_BUSY
	              && strstr(c.error, "another pull is running"),
	      "a pull refused while another runs was not said BUSY in the node's words");
	/* NOT ABSOLUTE: refused here, the node not asked. */
	bon8(&c, &bare);
	CHECK(fzn_rpc_catalog_pull(&c, host, "srv", "/backup", 0) == FZN_RPC_ERR_MALFORMED && bare.at == 0
	              && fzn_rpc_catalog_grant(&c, host, "/srv", "store") == FZN_RPC_ERR_MALFORMED && bare.at == 0,
	      "a relative path was sent to the node");
	/* THE GRANTS, two rows and their STATUS. */
	CHECK(fzn_catalog_sync_grant_build(body, sizeof(body), host, (const uint8_t *)"/srv", 4u, (const uint8_t *)"/var/cat", 8u,
	                                   &body_len) == SITU_OK,
	      "fixture: a grant's row");
	catalog_row8(&grants, 0, FZN_CATALOG_SYNC_OP_GRANT_ROW, body, body_len);
	catalog_row8(&grants, 0, FZN_CATALOG_SYNC_OP_GRANT_ROW, body, body_len);
	status8(&grants, 0, FZN_STATUS_OK, NULL);
	bon8(&c, &grants);
	memset(&seen, 0, sizeof(seen));
	CHECK(fzn_rpc_catalog_grants_each(&c, catalog_grant_seen, &seen) == FZN_RPC_OK && seen.n == 2u
	              && seen.first_host == 0xc5 && strcmp(seen.root, "/srv") == 0 && strcmp(seen.store, "/var/cat") == 0,
	      "the catalog grants were not read back");
	/* WHERE THE PULL STANDS. */
	CHECK(fzn_catalog_sync_pull_row_build(body, sizeof(body), FZN_CATALOG_SYNC_PULL_STAGE_PIECES, 3u, 40u, 10u, 12u,
	                                      4000u, 1200u, 150u, 5u, (const uint8_t *)"", 0u, (const uint8_t *)"/srv/b", 6u,
	                                      (const uint8_t *)"/backup/b", 9u, &body_len) == SITU_OK,
	      "fixture: a pull's row");
	catalog_row8(&state, 0, FZN_CATALOG_SYNC_OP_PULL_ROW, body, body_len);
	status8(&state, 0, FZN_STATUS_OK, NULL);
	catalog_row8(&cut, 0, FZN_CATALOG_SYNC_OP_PULL_ROW, body, body_len);
	status8(&cut, 1, FZN_STATUS_OK, NULL);
	bon8(&c, &state);
	CHECK(fzn_rpc_catalog_pull_state(&c, &st) == FZN_RPC_OK && st.stage == FZN_RPC_CATALOG_PIECES && st.number == 3u
	              && st.pieces == 40u && st.held == 10u && st.fetched == 12u && st.bytes == 4000u
	              && st.bytes_fetched == 1200u && st.waited_ms == 150u && st.in_flight == 5u && !st.why[0]
	              && strcmp(st.root, "/srv/b") == 0 && strcmp(st.into, "/backup/b") == 0,
	      "where a pull stands was not read back whole, whose it is included");
	bon8(&c, &cut);
	CHECK(fzn_rpc_catalog_pull_state(&c, &st) != FZN_RPC_OK, "a pull's row with no closing STATUS was taken");
	CHECK(fzn_rpc_catalog_pull_state(&c, &st) != FZN_RPC_OK, "an ok with no pull's row was taken as one");
	/* A PULL STOPPED, sec 2135: named by its root and store, its row read
	 * back as stopped, and a relative path not sent. */
	status8(&stop, 0, FZN_STATUS_OK, NULL);
	CHECK(fzn_catalog_sync_pull_row_build(body, sizeof(body), FZN_CATALOG_SYNC_PULL_STAGE_STOPPED, 3u, 40u, 10u, 12u,
	                                      4000u, 1200u, 150u, 0u, (const uint8_t *)"stopped as asked", 16u,
	                                      (const uint8_t *)"/srv/b", 6u, (const uint8_t *)"/backup/b", 9u, &body_len)
	              == SITU_OK,
	      "fixture: a stopped pull's row");
	catalog_row8(&stop, 1, FZN_CATALOG_SYNC_OP_PULL_ROW, body, body_len);
	status8(&stop, 1, FZN_STATUS_OK, NULL);
	status8(&stop, 2, FZN_STATUS_ERROR, "no pull is running here");
	bon8(&c, &stop);
	CHECK(fzn_rpc_catalog_pull_stop(&c, "/srv/b", "/backup/b") == FZN_RPC_OK && stop.asked_len[0] == 2u + 2u + 6u + 2u + 9u
	              && stop.asked[0][1] == FZN_CATALOG_SYNC_OP_PULL_STOP && memcmp(stop.asked[0] + 4, "/srv/b", 6) == 0
	              && memcmp(stop.asked[0] + 12, "/backup/b", 9) == 0,
	      "a pull's stop was not asked in the schema's bytes");
	CHECK(fzn_rpc_catalog_pull_state(&c, &st) == FZN_RPC_OK && st.stage == FZN_RPC_CATALOG_STOPPED,
	      "a pull stopped was not read back as stopped");
	CHECK(fzn_rpc_catalog_pull_stop(&c, "/srv/b", "/backup/b") != FZN_RPC_OK && strstr(c.error, "no pull is running"),
	      "a stop of no pull was not refused in the node's words");
	CHECK(fzn_rpc_catalog_pull_stop(&c, "srv/b", "/backup/b") == FZN_RPC_ERR_MALFORMED && stop.at == 3,
	      "a relative path was sent to the node");
	/* THE WATCHERS THE NODE KEEPS, sec 2083: asked in the schema's bytes,
	 * each row read back whole. */
	CHECK(fzn_catalog_sync_watch_row_build(body, sizeof(body), FZN_CATALOG_SYNC_WATCH_STATE_STARTING,
	                                       FZN_CATALOG_SYNC_WATCH_HEARING_INOTIFY, 4321u, 2u, 1500u, 2048u, 3u,
	                                       (const uint8_t *)"home", 4u, (const uint8_t *)"/home", 5u,
	                                       (const uint8_t *)"/var/cat", 8u, (const uint8_t *)"it stopped", 10u,
	                                       &body_len) == SITU_OK,
	      "fixture: a watcher's row");
	catalog_row8(&watches, 0, FZN_CATALOG_SYNC_OP_WATCH_ROW, body, body_len);
	catalog_row8(&watches, 0, FZN_CATALOG_SYNC_OP_WATCH_ROW, body, body_len);
	status8(&watches, 0, FZN_STATUS_OK, NULL);
	bon8(&c, &watches);
	{
		struct catalog_watches_seen ws;

		memset(&ws, 0, sizeof(ws));
		CHECK(fzn_rpc_catalog_watches_each(&c, catalog_watch_seen, &ws) == FZN_RPC_OK && ws.n == 2u
		              && watches.asked_len[0] == 2u && watches.asked[0][1] == FZN_CATALOG_SYNC_OP_WATCHES
		              && ws.first.state == FZN_RPC_CATALOG_WATCH_STARTING && ws.first.fanotify == 0
		              && ws.first.pid == 4321u && ws.first.starts == 2u && ws.first.since_ms == 1500u
		              && ws.first.watched == 2048u && ws.first.unwatched == 3u && strcmp(ws.first.name, "home") == 0
		              && strcmp(ws.first.root, "/home") == 0 && strcmp(ws.first.store, "/var/cat") == 0
		              && strcmp(ws.first.why, "it stopped") == 0,
		      "the node's watchers were not asked in the schema's bytes, or not read back whole");
	}
	/* A NODE TOO OLD for the category answers it malformed. */
	status8(&old, 0, FZN_STATUS_MALFORMED, NULL);
	bon8(&c, &old);
	CHECK(fzn_rpc_catalog_grants_each(&c, catalog_grant_seen, &seen) == FZN_RPC_ERR_UNKNOWN_MSG_TYPE,
	      "a node too old for file catalogs was not said so");
}

static void test_loads(void)
{
	/* 12.07, 55 per cent, 250 of 1000 bytes; processors at 10, off and 90; card 1 at 40
	 * per cent, 2 of 8 bytes. */
	static const uint8_t SAMPLE[] = { 27, 2, 0, 0, 4, 0xb7, 55, 0, 0, 0, 0, 0, 0, 3, 0xe8, 0, 0, 0, 0, 0, 0, 0, 250,
	                                  0, 3, 10, 255, 90, 1, 1, 40, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 2 };
	static struct bscript held, broken, cut, old;
	static struct loads_read r;

	load_onto(&held, 0, "here", 1u, 1u, SAMPLE, sizeof(SAMPLE));
	load_onto(&held, 0, "nas", 0u, 0u, NULL, 0u);
	load_onto(&held, 0, "old", 0u, 2u, NULL, 0u);
	load_onto(&held, 0, "wait", 0u, 1u, SAMPLE, sizeof(SAMPLE));
	load_onto(&held, 0, "visit", 0u, 1u, SAMPLE, sizeof(SAMPLE));
	status_onto(&held, 0, FZN_STATUS_OK, NULL);
	bon(&c, &held);
	CHECK(fzn_rpc_loads(&c, 2u, load_read, &r) == FZN_RPC_OK && r.n == 5u && held.asked_len[0] == 3u
	              && held.asked[0][0] == 27u && held.asked[0][1] == 128u && held.asked[0][2] == 2u,
	      "the loads were not asked for, or not every machine was read");
	CHECK(r.rows[0].own && r.rows[0].state == FZN_RPC_LOAD_SAID && strcmp(r.rows[0].name, "here") == 0
	              && r.rows[0].load_100 == 1207u && r.rows[0].busy == 55u && r.rows[0].memory == 1000u
	              && r.rows[0].memory_used == 250u && r.rows[0].age_s == 4u && r.rows[0].host[31] == 'h',
	      "a machine's load was not read as it said it");
	CHECK(r.rows[0].cpu_count == 3u && r.cpus[0] == 10u && r.cpus[1] == FZN_RPC_LOAD_UNKNOWN && r.cpus[2] == 90u
	              && r.rows[0].card_count == 1u && r.rows[0].cards[0].number == 1u && r.rows[0].cards[0].busy == 40u
	              && r.rows[0].cards[0].memory == 8u && r.rows[0].cards[0].memory_used == 2u,
	      "its processors or its card were not read as it said them");
	CHECK(!r.rows[1].own && r.rows[1].state == FZN_RPC_LOAD_SILENT && r.rows[1].busy == FZN_RPC_LOAD_UNKNOWN
	              && r.rows[1].load_100 == FZN_RPC_LOAD_NO_LOAD
	              && r.rows[2].state == FZN_RPC_LOAD_CANNOT,
	      "one that has said nothing is said to be idle");
	CHECK(!r.rows[0].waits && !r.rows[0].visited && r.rows[3].waits && !r.rows[3].visited
	              && r.rows[3].state == FZN_RPC_LOAD_SAID && r.rows[3].busy == 55u && !r.rows[4].waits
	              && r.rows[4].visited && r.rows[4].busy == 55u,
	      "one waiting its turn, or a machine visited, was not read as such (sec 2053)");
	load_onto(&broken, 0, "here", 1u, 1u, SAMPLE, sizeof(SAMPLE) - 1u);
	status_onto(&broken, 0, FZN_STATUS_OK, NULL);
	bon(&c, &broken);
	CHECK(fzn_rpc_loads(&c, 2u, load_read, &r) != FZN_RPC_OK, "a sample cut short was read");
	load_onto(&cut, 0, "here", 1u, 1u, SAMPLE, sizeof(SAMPLE));
	bon(&c, &cut);
	CHECK(fzn_rpc_loads(&c, 2u, load_read, &r) != FZN_RPC_OK, "a listing cut before its end was taken as whole");
	/* A NODE BEFORE IT takes the question for a media channel's. */
	status_onto(&old, 0, FZN_STATUS_MALFORMED, "not a channel's asking");
	bon(&c, &old);
	CHECK(fzn_rpc_loads(&c, 2u, load_read, &r) == FZN_RPC_ERR_UNKNOWN_MSG_TYPE && strstr(c.error, "too old"),
	      "an older node's refusal is passed on in its own words");
	CHECK(fzn_rpc_loads(&c, 0u, load_read, &r) != FZN_RPC_OK && fzn_rpc_loads(&c, 61u, load_read, &r) != FZN_RPC_OK,
	      "a pace no node takes was asked for");
}

/* A CONNECTION PAID BY AMOUNT, sec 2400: the bytes of node/metered_wire.vectors' row. */
static void test_metered(void)
{
	static struct bscript held, short_one, none, refused, old, before;
	static struct script verbs = { { "malformed what was asked\n" }, 0, 1, 0, { { 0 } } };
	static struct script verb = { { "malformed fetch file REF\n" }, 0, 1, 0, { { 0 } } };
	static struct script lines = { { "ok metered by=system system=yes program=unknown chosen=unknown wait limit=9 "
		                         "waiting=2,30 there=1,11 asked=1700000000", "ok", "ok" }, 0, 3, 0, { { 0 } } };
	static uint8_t row[FZN_METERED_WIRE_STATE_ROW_SIZE_FIXED], msg[sizeof(row) + 2u];
	const uint8_t root[32] = { 7 }, key[32] = { 9 };
	fzn_rpc_blob_fetch_resp_t got;
	fzn_rpc_metered_t m;
	uint32_t n = 0, len = 0;

	CHECK(fzn_metered_wire_state_row_build(row, sizeof(row), 1u, FZN_METERED_WIRE_WHY_PROGRAM, FZN_METERED_WIRE_WORD_FREE,
	                                       FZN_METERED_WIRE_WORD_METERED, FZN_METERED_WIRE_WORD_UNKNOWN, 1u, 60u, 2097152u,
	                                       3u, 9000000u, 1u, 5000000u, 1u, 86400u, &n) == SITU_OK
	              && fzn_metered_wire_message_build_state_row(msg, sizeof(msg), (uint8_t)FZN_CMD_METERED, row, n, &len) == SITU_OK,
	      "fixture: a connection's row");
	framed(&held, 0, msg, len);
	status_onto(&held, 0, FZN_STATUS_OK, NULL);
	bon(&c, &held);
	CHECK(fzn_rpc_metered(&c, &m) == FZN_RPC_OK && held.asked_len[0] == 2u && held.asked[0][0] == FZN_CMD_METERED
	              && held.asked[0][1] == FZN_METERED_WIRE_OP_STATE && m.metered && m.by == FZN_RPC_METERED_BY_PROGRAM
	              && m.system == FZN_RPC_METERED_FREE && m.program == FZN_RPC_METERED_PAID
	              && m.chosen == FZN_RPC_METERED_UNKNOWN && m.now && m.limit == 2097152u && m.waiting == 3u
	              && m.waiting_bytes == 9000000u && m.there == 1u && m.there_bytes == 5000000u && m.asked_s == 86400u,
	      "what a connection costs was not read as the node said it");
	framed(&short_one, 0, msg, len - 1u);
	status_onto(&short_one, 0, FZN_STATUS_OK, NULL);
	bon(&c, &short_one);
	CHECK(fzn_rpc_metered(&c, &m) != FZN_RPC_OK, "a row cut short was read");
	status_onto(&none, 0, FZN_STATUS_OK, NULL);
	bon(&c, &none);
	CHECK(fzn_rpc_metered(&c, &m) != FZN_RPC_OK, "an ok with no row was taken for a connection that costs nothing");
	/* SAID, AND NOT TO WAIT. */
	status_onto(&refused, 0, FZN_STATUS_OK, NULL);
	status_onto(&refused, 1, FZN_STATUS_ERROR, "nothing waits for it");
	bon(&c, &refused);
	CHECK(fzn_rpc_metered_say(&c, FZN_RPC_METERED_PAID) == FZN_RPC_OK && refused.asked_len[0] == 3u
	              && refused.asked[0][1] == FZN_METERED_WIRE_OP_SAY && refused.asked[0][2] == FZN_METERED_WIRE_WORD_METERED,
	      "what the system says was not told in the schema's bytes");
	CHECK(fzn_rpc_metered_now(&c, 1) != FZN_RPC_OK && strstr(c.error, "nothing waits") && refused.asked_len[1] == 3u
	              && refused.asked[1][1] == FZN_METERED_WIRE_OP_NOW && refused.asked[1][2] == 1u,
	      "a person's Now was not asked in the schema's bytes, or its refusal not passed on");
	/* A NODE FROM BEFORE, asked by the verb after, which it does not know either. */
	status_onto(&old, 0, FZN_STATUS_MALFORMED, "no such thing");
	bon(&c, &old);
	c.answer = scripted;
	c.answer_ctx = &verbs;
	CHECK(fzn_rpc_metered(&c, &m) == FZN_RPC_ERR_UNKNOWN_MSG_TYPE && strstr(c.error, "too old")
	              && !strcmp(verbs.asked[0], "get metered"),
	      "an older node's refusal is passed on in its own words");
	/* BY THE VERBS, as a program's own ask carries them. */
	on(&c, &lines);
	CHECK(fzn_rpc_metered(&c, &m) == FZN_RPC_OK && m.metered && !m.now && m.by == FZN_RPC_METERED_BY_SYSTEM
	              && m.system == FZN_RPC_METERED_PAID && m.chosen == FZN_RPC_METERED_UNKNOWN && m.limit == 9u
	              && m.waiting == 2u && m.waiting_bytes == 30u && m.there == 1u && m.there_bytes == 11u && m.asked_s > 86400u,
	      "what a connection costs was not read off the verb's line");
	CHECK(fzn_rpc_metered_say(&c, FZN_RPC_METERED_FREE) == FZN_RPC_OK && fzn_rpc_metered_now(&c, 0) == FZN_RPC_OK
	              && !strcmp(lines.asked[1], "set metered system no") && !strcmp(lines.asked[2], "set metered wait"),
	      "what the system says, or to wait after all, was not said by the verbs");
	/* A FILE FOR WHAT SHOWS IT, and by a node from before as any. */
	status_onto(&before, 0, FZN_STATUS_MALFORMED, NULL);
	status_onto(&before, 1, FZN_STATUS_OK, NULL);
	bon(&c, &before);
	c.answer = scripted;
	c.answer_ctx = &verb;
	CHECK(fzn_rpc_blob_fetch_itself(&c, root, key, 5u, &got) == FZN_RPC_OK
	              && before.asked[0][1] == FZN_FILES_LOCAL_OP_FETCH_ITSELF && before.asked[1][1] == FZN_FILES_LOCAL_OP_FETCH
	              && before.asked_len[0] == before.asked_len[1]
	              && !memcmp(before.asked[0] + 2, before.asked[1] + 2, before.asked_len[0] - 2u)
	              && strstr(verb.asked[0], "0000000000000005 itself"),
	      "a file nobody asked for in person was not asked for so, or not at all by a node from before");
}

/* THE LEGS IN BINARY, sec 1183: the unmeasured count, a measured leg and
 * one nothing has been observed on, read as the text rows are, with sec
 * 1210's figures -- the last ANSWER's age, not the last observation's; a
 * row before the summary, and a listing cut before its STATUS, refused. */
static void test_legs_in_binary(void)
{
	static struct bscript held, early, late, cut;
	static fzn_rpc_leg_list_resp_t out;

	legs_summary_onto(&held, 0, 3u);
	leg_onto(&held, 0, "192.0.2.7:4000", 1u, 42u, 25u, 1u, 3u);
	leg_onto(&held, 0, "198.51.100.2:4000", 0u, 0u, 0u, 0u, 0u);
	status_onto(&held, 0, FZN_STATUS_OK, NULL);
	bon(&c, &held);
	CHECK(fzn_rpc_leg_list(&c, &out) == FZN_RPC_OK && out.count == 2 && out.unmeasured == 3
	              && strcmp(out.entries[0].address, "192.0.2.7:4000") == 0 && out.entries[0].rtt_ms == 42
	              && out.entries[0].loss_permille == 25 && out.entries[0].since_success_ms == 2500
	              && out.entries[0].sent == 10 && out.entries[0].replied == 9 && out.entries[1].observations == 0
	              && out.entries[1].since_success_ms == 0 && held.asked[0][0] == 0x0c && held.asked[0][1] == 0x80,
	      "the legs were not read in binary as the text rows are");
	CHECK(out.entries[0].since_attempt_ms == 1500 && out.entries[0].consecutive_failures == 0
	              && out.entries[0].outstanding && out.entries[0].in_use && out.entries[0].cost == 43
	              && out.entries[0].budget_limit == 0 && out.entries[0].budget_spent == 1700
	              && out.entries[0].budget_window_ms == 86400000u && out.entries[1].consecutive_failures == 4
	              && !out.entries[1].outstanding && !out.entries[1].in_use && out.entries[1].cost == 0
	              && out.entries[1].budget_limit == 1000000u && out.entries[1].budget_spent == 1000000u,
	      "a leg's sec 1210 figures were not read as sent");
	CHECK(out.entries[0].carried_by_len == 17 && !memcmp(out.entries[0].carried_by, "tcp:192.0.2.9:443", 17)
	              && out.entries[1].carried_by_len == 0,
	      "what carries a leg was not read, or read where nothing does");
	leg_onto(&early, 0, "192.0.2.7:4000", 1u, 42u, 25u, 1u, 3u);
	status_onto(&early, 0, FZN_STATUS_OK, NULL);
	bon(&c, &early);
	CHECK(fzn_rpc_leg_list(&c, &out) != FZN_RPC_OK, "a leg before the summary was taken");
	/* AND ONE BEFORE A SUMMARY THAT COMES AFTER IT: a listing out of order. */
	leg_onto(&late, 0, "192.0.2.7:4000", 1u, 42u, 25u, 1u, 3u);
	legs_summary_onto(&late, 0, 0u);
	status_onto(&late, 0, FZN_STATUS_OK, NULL);
	bon(&c, &late);
	CHECK(fzn_rpc_leg_list(&c, &out) != FZN_RPC_OK, "a leg before a later summary was taken");
	legs_summary_onto(&cut, 0, 0u);
	leg_onto(&cut, 0, "192.0.2.7:4000", 1u, 42u, 25u, 1u, 3u);
	bon(&c, &cut);
	CHECK(fzn_rpc_leg_list(&c, &out) != FZN_RPC_OK, "a legs listing cut before its STATUS was read as whole");
}

/* ONE CLOCK framed onto answer `i`, sec 1184. */
static void clock_onto(struct bscript *s, size_t i, uint8_t first, uint8_t ahead, uint64_t seconds, uint64_t at)
{
	uint8_t key[32], row[64], m[80];
	uint32_t row_len = 0, n = 0;

	memset(key, first, sizeof(key));
	if (fzn_time_local_clock_row_build(row, sizeof(row), key, ahead, seconds, at, &row_len) != SITU_OK
	    || fzn_time_local_message_build_clock_row(m, sizeof(m), (uint8_t)FZN_CMD_TIME, row, row_len, &n) != SITU_OK)
		return;
	framed(s, i, m, n);
}

/* THE CLOCKS IN BINARY, sec 1184: a peer ahead and one behind, each with
 * its seconds and when, the request's bytes; a cut listing refused. */
static void test_clocks_in_binary(void)
{
	static struct bscript held, cut;
	fzn_rpc_clock_list_t out = { NULL, 0 };

	clock_onto(&held, 0, 0x11, 1u, 42u, 1700000000u);
	clock_onto(&held, 0, 0x22, 0u, 7u, 1700000060u);
	status_onto(&held, 0, FZN_STATUS_OK, NULL);
	bon(&c, &held);
	CHECK(fzn_rpc_clock_list(&c, &out) == FZN_RPC_OK && out.count == 2 && out.rows[0].key[0] == 0x11
	              && out.rows[0].ahead && out.rows[0].seconds == 42u && out.rows[0].at == 1700000000u
	              && !out.rows[1].ahead && out.rows[1].seconds == 7u && held.asked[0][0] == 0x0f
	              && held.asked[0][1] == 0x80,
	      "the clocks were not read in binary, each peer's direction, seconds and when");
	fzn_rpc_clock_list_release(&out);
	clock_onto(&cut, 0, 0x11, 1u, 42u, 1700000000u);
	bon(&c, &cut);
	CHECK(fzn_rpc_clock_list(&c, &out) != FZN_RPC_OK, "a clocks listing cut before its STATUS was read as whole");
	fzn_rpc_clock_list_release(&out);
}

/* ONE HEAD OF A FORK framed onto answer `i`, sec 1187. */
static void fork_onto(struct bscript *s, size_t i, uint8_t host_byte, const char *subject, const char *value)
{
	uint8_t host[32], row[440], m[456];
	uint32_t row_len = 0, n = 0;

	memset(host, host_byte, sizeof(host));
	if (fzn_settings_local_fork_row_build(row, sizeof(row), (const uint8_t *)subject, (uint32_t)strlen(subject), host,
	                                      1700000000000ull, (const uint8_t *)"user", 4u, (const uint8_t *)value,
	                                      (uint32_t)strlen(value), &row_len) != SITU_OK
	    || fzn_settings_local_message_build_fork_row(m, sizeof(m), (uint8_t)FZN_CMD_SETTINGS, row, row_len, &n)
	               != SITU_OK)
		return;
	framed(s, i, m, n);
}

/* THE FORKS IN BINARY, sec 1187: both sides of a fork read with subject,
 * host, when and the value raw -- a space in it kept, which the text
 * escapes -- the request's bytes; a cut listing refused. */
static void test_forks_in_binary(void)
{
	static struct bscript held, cut;
	static fzn_rpc_fork_side_t sides[4];
	size_t count = 0;

	fork_onto(&held, 0, 0xaa, "host/name", "my laptop");
	fork_onto(&held, 0, 0xbb, "host/name", "laptop");
	status_onto(&held, 0, FZN_STATUS_OK, NULL);
	bon(&c, &held);
	CHECK(fzn_rpc_fork_list(&c, sides, 4, &count) == FZN_RPC_OK && count == 2
	              && strcmp(sides[0].subject, "host/name") == 0 && strcmp(sides[0].value, "my laptop") == 0
	              && sides[0].host[0] == 0xaa && sides[0].at == 1700000000000ull
	              && strcmp(sides[1].value, "laptop") == 0 && held.asked[0][0] == 0x18 && held.asked[0][1] == 0x80,
	      "the forks were not read in binary, each side with its subject, host and raw value");
	fork_onto(&cut, 0, 0xaa, "host/name", "my laptop");
	bon(&c, &cut);
	CHECK(fzn_rpc_fork_list(&c, sides, 4, &count) != FZN_RPC_OK, "a forks listing cut before its STATUS was read as whole");
}

/* A CONTACT'S NAME FORKED PAST ASCII, sec 2078: the cell holds it %XX, and
 * each side is read back to the name -- shown so, and renamed to so when
 * chosen; a value of before, and one that is no name, as they stand. */
static void test_forks_named_past_ascii(void)
{
	static struct bscript held;
	static fzn_rpc_fork_side_t sides[4];
	size_t count = 0;

	fork_onto(&held, 0, 0xaa, "contact/name/7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a", "%c3%85sa Berg");
	fork_onto(&held, 0, 0xbb, "contact/name/7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a", "Mum & Dad");
	fork_onto(&held, 0, 0xcc, "host/name", "50%25 off");
	status_onto(&held, 0, FZN_STATUS_OK, NULL);
	bon(&c, &held);
	CHECK(fzn_rpc_fork_list(&c, sides, 4, &count) == FZN_RPC_OK && count == 3
	              && strcmp(sides[0].value, "\xc3\x85sa Berg") == 0 && strcmp(sides[1].value, "Mum & Dad") == 0
	              && strcmp(sides[2].value, "50%25 off") == 0,
	      "a contact's name past ASCII was not read back from its cell's escape");
}

/* WHAT THIS NODE HOLDS AND HAS GRANTED, IN BINARY, sec 1188: member held
 * by two hops, a name this client does not know passed over, a grant of
 * admin revoked; the requests' bytes; a cut listing refused. */
static void test_capabilities_in_binary(void)
{
	static struct bscript held, granted, cut;
	static fzn_rpc_cap_list_resp_t caps;
	static fzn_rpc_cap_granted_resp_t grants;
	uint8_t row[80], m[96], grantee[32];
	uint32_t row_len = 0, n = 0;

	if (fzn_members_local_capability_row_build(row, sizeof(row), (const uint8_t *)"member", 6u, 1u, 2u, 1700000000u,
	                                           &row_len) == SITU_OK
	    && fzn_members_local_message_build_capability_row(m, sizeof(m), (uint8_t)FZN_CMD_MEMBERS, row, row_len, &n)
	               == SITU_OK) {
		framed(&held, 0, m, n);
		framed(&cut, 0, m, n);
	}
	if (fzn_members_local_capability_row_build(row, sizeof(row), (const uint8_t *)"teleport", 8u, 1u, 1u, 0u,
	                                           &row_len) == SITU_OK
	    && fzn_members_local_message_build_capability_row(m, sizeof(m), (uint8_t)FZN_CMD_MEMBERS, row, row_len, &n)
	               == SITU_OK)
		framed(&held, 0, m, n);
	status_onto(&held, 0, FZN_STATUS_OK, NULL);
	bon(&c, &held);
	CHECK(fzn_rpc_cap_list(&c, &caps) == FZN_RPC_OK && caps.count == 1 && caps.entries[0].valid
	              && caps.entries[0].hop_count == 2 && caps.entries[0].expires_at == 1700000000u
	              && held.asked[0][0] == 0x09 && held.asked[0][1] == 0x82,
	      "the capabilities were not read in binary, an unknown name passed over");
	memset(grantee, 0x5a, sizeof(grantee));
	if (fzn_members_local_grant_row_build(row, sizeof(row), grantee, (const uint8_t *)"admin", 5u, 0u, 0u, &row_len)
	            == SITU_OK
	    && fzn_members_local_message_build_grant_row(m, sizeof(m), (uint8_t)FZN_CMD_MEMBERS, row, row_len, &n)
	               == SITU_OK)
		framed(&granted, 0, m, n);
	status_onto(&granted, 0, FZN_STATUS_OK, NULL);
	bon(&c, &granted);
	CHECK(fzn_rpc_cap_granted(&c, &grants) == FZN_RPC_OK && grants.count == 1
	              && grants.entries[0].grantee_pubkey[0] == 0x5a && grants.entries[0].revoked
	              && grants.entries[0].expires_at == 0 && granted.asked[0][1] == 0x84,
	      "the grants were not read in binary, a grant that no longer stands as revoked");
	bon(&c, &cut);
	CHECK(fzn_rpc_cap_list(&c, &caps) != FZN_RPC_OK, "a capabilities listing cut before its STATUS was read as whole");
}

/* A PROCEDURE CALLED IN BINARY, sec 1411, against the node's own answerer
 * (node/rrpc_binary.c) as the scripted node: the name and arguments
 * reach the procedure as bytes, its answer comes back whole across parts,
 * an unknown one is said so, a name that is no name is never sent, and an
 * answer longer than the room is said with its length. */
struct procedure_node {
	uint8_t reply[2u * FZN_LOCAL_BINARY_MAX + 4u];
	size_t len;
	uint8_t asked_args[64];
	size_t asked_args_len;
	char asked_name[40];
	size_t answer_len;
	int calls;
	int elsewhere;          /* and asked of another host, this one */
	uint8_t asked_host[32];
};

static size_t procedure_run(void *ctx, const uint8_t *host, const uint8_t *name, size_t name_len, const uint8_t *args,
                            size_t args_len, uint8_t *answer, size_t cap, fzn_status_t *status, const char **why)
{
	struct procedure_node *p = ctx;
	size_t i;

	p->calls++;
	p->elsewhere = host != NULL;
	if (host)
		memcpy(p->asked_host, host, sizeof p->asked_host);
	snprintf(p->asked_name, sizeof p->asked_name, "%.*s", (int)name_len, (const char *)name);
	p->asked_args_len = args_len < sizeof p->asked_args ? args_len : sizeof p->asked_args;
	memcpy(p->asked_args, args, p->asked_args_len);
	if (name_len != 6u || memcmp(name, "status", 6u) != 0) {
		*status = FZN_STATUS_UNSUPPORTED;
		*why = "no such procedure here";
		return 0;
	}
	if (p->answer_len > cap) {
		*status = FZN_STATUS_ERROR;
		return 0;
	}
	/* EVERY BYTE VALUE, NUL and 0xff included: binary, not text. */
	for (i = 0; i < p->answer_len; i++)
		answer[i] = (uint8_t)(i * 7u);
	*status = FZN_STATUS_OK;
	return p->answer_len;
}

static int procedure_put(void *ctx, const uint8_t *msg, size_t len)
{
	struct procedure_node *p = ctx;

	if (p->len + 2u + len > sizeof p->reply)
		return 0;
	p->reply[p->len] = (uint8_t)(len >> 8);
	p->reply[p->len + 1u] = (uint8_t)len;
	memcpy(p->reply + p->len + 2u, msg, len);
	p->len += 2u + len;
	return 1;
}

static int procedure_answer(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap,
                            size_t *reply_len)
{
	static uint8_t room[64 * 1024];
	struct procedure_node *p = ctx;

	p->len = 0;
	(void)fzn_node_rrpc_binary(msg, len, procedure_run, p, room, sizeof room, procedure_put, p);
	if (p->len > reply_cap)
		return FZN_RPC_ERR_SEND_FAILED;
	memcpy(reply, p->reply, p->len);
	*reply_len = p->len;
	return FZN_RPC_OK;
}

/* What the node's answerer said, collected: parts, their bytes, the last
 * STATUS's code. */
struct procedure_said {
	size_t parts, bytes;
	int status;
};

static int procedure_collect(void *ctx, const uint8_t *msg, size_t len)
{
	struct procedure_said *s = ctx;

	if (len >= 2u && msg[0] == FZN_CMD_STATUS) {
		s->status = msg[1];
		return 1;
	}
	if (len < 2u || msg[0] != FZN_CMD_RRPC || msg[1] != 129u || len - 2u > FZN_LOCAL_BINARY_MAX - 2u)
		return 0;
	s->parts++;
	s->bytes += len - 2u;
	return 1;
}

/* A CALL BETWEEN HOSTS ASKED WIDE, sec 2082: written as node/rrpc_local.vectors
 * says, read back field for field, and nothing the writer would refuse read. */
static void test_procedure_asked_wide(void)
{
	static const uint8_t vector[] = { 0x10, 0x4a, 0x04, 'f', 'i', 'l', 'l', 0x00, 0x01, 0x00, 0x00,
		                          0x04, 'f', 'u', 'n', 'k', '7', '0', '0', '0' };
	uint8_t out[128];
	fzn_node_rrpc_wide_t w;
	size_t n;

	memset(&w, 0, sizeof w);
	n = fzn_node_rrpc_wide_write((const uint8_t *)"fill", 4u, 65536u, "funk", (const uint8_t *)"7000", 4u, out, sizeof out);
	CHECK(n == sizeof vector && !memcmp(out, vector, sizeof vector), "a wide ask was not written as its vector");
	CHECK(fzn_node_rrpc_wide_read(vector, sizeof vector, &w) && w.name_len == 4u && !memcmp(w.name, "fill", 4u)
	              && w.room == 65536u && w.claim_len == 4u && !memcmp(w.claim, "funk", 4u) && w.args_len == 4u
	              && !memcmp(w.args, "7000", 4u),
	      "a wide ask was not read back field for field");
	/* NOBODY NAMED, AND NO ARGUMENTS: as an ask with neither. */
	n = fzn_node_rrpc_wide_write((const uint8_t *)"ask", 3u, 4096u, "", NULL, 0u, out, sizeof out);
	CHECK(n == 2u + 1u + 3u + 4u + 1u && fzn_node_rrpc_wide_read(out, n, &w) && w.claim_len == 0u && w.args_len == 0u
	              && w.room == 4096u,
	      "a wide ask with no claim and no arguments did not read back");
	/* NOT WRITTEN: no room, a name past a-z and 0-9, a claim with a space or past
	 * 32 bytes, or too little room to write it in. */
	CHECK(!fzn_node_rrpc_wide_write((const uint8_t *)"fill", 4u, 0u, "", NULL, 0u, out, sizeof out)
	              && !fzn_node_rrpc_wide_write((const uint8_t *)"Fill", 4u, 1u, "", NULL, 0u, out, sizeof out)
	              && !fzn_node_rrpc_wide_write((const uint8_t *)"fill", 4u, 1u, "a b", NULL, 0u, out, sizeof out)
	              && !fzn_node_rrpc_wide_write((const uint8_t *)"fill", 4u, 1u, "0123456789abcdef0123456789abcdefX", NULL, 0u,
	                                           out, sizeof out)
	              && !fzn_node_rrpc_wide_write((const uint8_t *)"fill", 4u, 1u, "", NULL, 0u, out, 8u),
	      "a wide ask the writer must refuse was written");
	/* NOT READ: cut short, of no room, another op, or with a name or claim the
	 * writer refuses. */
	{
		uint8_t bad[sizeof vector];

		memcpy(bad, vector, sizeof bad);
		bad[7] = bad[8] = 0u;
		CHECK(!fzn_node_rrpc_wide_read(bad, sizeof bad, &w), "a wide ask of no room was read");
		memcpy(bad, vector, sizeof bad);
		bad[1] = 0x31u;
		CHECK(!fzn_node_rrpc_wide_read(bad, sizeof bad, &w), "a plain ask was read as a wide one");
		memcpy(bad, vector, sizeof bad);
		bad[3] = 'F';
		CHECK(!fzn_node_rrpc_wide_read(bad, sizeof bad, &w), "a wide ask of a name past a-z and 0-9 was read");
		memcpy(bad, vector, sizeof bad);
		bad[13] = ' ';
		CHECK(!fzn_node_rrpc_wide_read(bad, sizeof bad, &w), "a wide ask whose claim holds a space was read");
		CHECK(!fzn_node_rrpc_wide_read(vector, 10u, &w), "a wide ask cut short was read");
	}
}

static void test_procedure_in_binary(void)
{
	static uint8_t got[16 * 1024];
	static uint8_t room[64 * 1024];
	static const uint8_t args[] = { 0x00, 0x01, 0xff, ' ', '\n' };
	struct procedure_node p;
	fzn_rpc_t pc;
	size_t n = 0, i;
	int ok = 1;

	memset(&p, 0, sizeof p);
	memset(&pc, 0, sizeof pc);
	pc.binary_answer = procedure_answer;
	pc.binary_ctx = &p;

	/* AN ANSWER IN TWO PARTS, every byte as written, the arguments as sent. */
	p.answer_len = 12000u;
	CHECK(fzn_rpc_procedure(&pc, "status", args, sizeof args, got, sizeof got, &n) == FZN_RPC_OK && n == 12000u
	              && !strcmp(p.asked_name, "status") && p.asked_args_len == sizeof args
	              && !memcmp(p.asked_args, args, sizeof args),
	      "a procedure's answer or its arguments did not cross in binary");
	for (i = 0; i < n; i++)
		ok &= got[i] == (uint8_t)(i * 7u);
	CHECK(ok, "a procedure's answer came back with a byte changed");

	/* AN UNKNOWN ONE IS SAID SO, as no such thing here. */
	CHECK(fzn_rpc_procedure(&pc, "absent", NULL, 0, got, sizeof got, &n) == FZN_RPC_ERR_UNKNOWN_MSG_TYPE
	              && strstr(pc.error, "no such procedure"),
	      "an unknown procedure was not said to be one");

	/* NO NAME, OR ONE PAST a-z AND 0-9, IS NEVER SENT. */
	p.calls = 0;
	CHECK(fzn_rpc_procedure(&pc, "", NULL, 0, got, sizeof got, &n) == FZN_RPC_ERR_MALFORMED && p.calls == 0,
	      "a call with no name was sent");
	CHECK(fzn_rpc_procedure(&pc, "Status", NULL, 0, got, sizeof got, &n) == FZN_RPC_ERR_MALFORMED && p.calls == 0,
	      "a name past a-z and 0-9 was sent");

	/* LONGER THAN THE ROOM: said, with the whole length. */
	CHECK(fzn_rpc_procedure(&pc, "status", NULL, 0, got, 100u, &n) == FZN_RPC_ERR_BUFFER_TOO_SMALL && n == 12000u,
	      "an answer longer than the room was not said, with its length");

	/* AND ON THE NODE, raidcfgd's largest reading, 21,772 bytes: three
	 * parts no longer than a local message, then ok. */
	{
		static const uint8_t call[] = { FZN_CMD_RRPC, 128u, 6u, 's', 't', 'a', 't', 'u', 's' };
		struct procedure_said s = { 0, 0, -1 };

		p.answer_len = 21772u;
		CHECK(fzn_node_rrpc_binary(call, sizeof call, procedure_run, &p, room, sizeof room, procedure_collect, &s)
		              && s.parts == 3u && s.bytes == 21772u && s.status == FZN_STATUS_OK,
		      "a 21,772-byte answer did not go as three parts and ok");
	}
	/* THE NAME A CALL NAMES, what the daemon judges another local user's
	 * call by (`local/permit/NAME`, sec 1416): the name alone, borrowed;
	 * none for a name past a-z and 0-9, a part, or a cut call. */
	{
		static const uint8_t call[] = { FZN_CMD_RRPC, 128u, 4u, 'r', 'a', 'i', 'd', 0x00, 0xff };
		static const uint8_t bad[] = { FZN_CMD_RRPC, 128u, 4u, 'R', 'a', 'i', 'd' };
		static const uint8_t part[] = { FZN_CMD_RRPC, 129u, 1u };
		const uint8_t *name = NULL;
		size_t name_len = 0;

		CHECK(fzn_node_rrpc_binary_name(call, sizeof call, &name, &name_len) && name_len == 4u
		              && !memcmp(name, "raid", 4u),
		      "a call's procedure name was not read for its permit");
		CHECK(!fzn_node_rrpc_binary_name(bad, sizeof bad, &name, &name_len)
		              && !fzn_node_rrpc_binary_name(part, sizeof part, &name, &name_len)
		              && !fzn_node_rrpc_binary_name(call, 5u, &name, &name_len),
		      "a bad name, a part or a cut call gave a name to judge a permit by");
	}

	/* ANOTHER HOST'S, sec 1901: by its key, as many bytes as cross between two, and no more
	 * sent; here it stays this node's. */
	{
		static uint8_t long_args[FZN_RPC_PROCEDURE_AT_MAX + 1u];
		uint8_t host[32];

		for (i = 0; i < sizeof long_args; i++)
			long_args[i] = (uint8_t)(i * 5u);
		for (i = 0; i < sizeof host; i++)
			host[i] = (uint8_t)(0xa0u + i);
		p.answer_len = 4096u;
		CHECK(fzn_rpc_procedure_at(&pc, host, "status", long_args, FZN_RPC_PROCEDURE_AT_MAX, got, sizeof got, &n) == FZN_RPC_OK
		              && n == 4096u && p.elsewhere && !memcmp(p.asked_host, host, sizeof host)
		              && p.asked_args_len == sizeof p.asked_args && !memcmp(p.asked_args, long_args, sizeof p.asked_args),
		      "another host's procedure was not asked by its key, or its arguments did not cross");
		p.calls = 0;
		CHECK(fzn_rpc_procedure_at(&pc, host, "status", long_args, sizeof long_args, got, sizeof got, &n) == FZN_RPC_ERR_MALFORMED
		              && fzn_rpc_procedure_at(&pc, host, "Status", NULL, 0, got, sizeof got, &n) == FZN_RPC_ERR_MALFORMED
		              && fzn_rpc_procedure_at(&pc, NULL, "status", NULL, 0, got, sizeof got, &n) == FZN_RPC_ERR_MALFORMED
		              && p.calls == 0,
		      "more than crosses, a bad name or no host was sent");
		CHECK(fzn_rpc_procedure(&pc, "status", NULL, 0, got, sizeof got, &n) == FZN_RPC_OK && !p.elsewhere,
		      "a call of this node's own was made of another");
	}

	/* NO NODE THERE, said with the socket asked, as the line path says it
	 * (sec 1426): the half a person needs when the client asked the wrong
	 * place. */
	{
		fzn_rpc_t none;

		memset(&none, 0, sizeof none);
		snprintf(none.node_socket, sizeof none.node_socket, "/nonexistent/fzn-test/fuzznetd.sock");
		CHECK(fzn_rpc_procedure(&none, "status", NULL, 0, got, sizeof got, &n) == FZN_RPC_ERR_SEND_FAILED
		              && strstr(none.error, "the node at /nonexistent/fzn-test/fuzznetd.sock is not running"),
		      "a binary call to no node did not name the socket it asked");
	}

	/* AND A NAME PAST a-z AND 0-9 REFUSED THERE TOO, nothing run. */
	{
		static const uint8_t call[] = { FZN_CMD_RRPC, 128u, 6u, 'S', 't', 'a', 't', 'u', 's' };
		struct procedure_said s = { 0, 0, -1 };

		p.calls = 0;
		CHECK(fzn_node_rrpc_binary(call, sizeof call, procedure_run, &p, room, sizeof room, procedure_collect, &s)
		              && s.parts == 0u && s.status == FZN_STATUS_MALFORMED && p.calls == 0,
		      "the node ran a procedure named past a-z and 0-9");
	}
}

#ifndef FZN_RPC_LOG_OFF
/* EVERY FAILED CALL IS AN ENTRY, for whoever gave the client a log: what was
 * asked and of whom, at a level that says which kind of no it was. */
struct told {
	fzn_entry_level_t level;
	char subsystem[32], text[600];
	unsigned n, failures;
};

static void tell(void *ctx, fzn_entry_level_t level, const char *subsystem, const char *text)
{
	struct told *t = ctx;

	t->n++;
	if (level > FZN_ENTRY_NOTE)
		return;
	t->failures++;
	t->level = level;
	snprintf(t->subsystem, sizeof t->subsystem, "%s", subsystem);
	snprintf(t->text, sizeof t->text, "%s", text);
}

static int said_to_line(void *ctx, const char *verb, const char *arg, size_t arg_len, uint8_t *reply, size_t reply_cap,
                        size_t *reply_len)
{
	(void)verb;
	(void)arg;
	(void)arg_len;
	*reply_len = (size_t)snprintf((char *)reply, reply_cap, "%s", (const char *)ctx);
	return FZN_RPC_OK;
}

static int heard_line(void *ctx, const char *verb, const char *arg, size_t arg_len, uint8_t *reply, size_t reply_cap,
                      size_t *reply_len)
{
	(void)snprintf((char *)ctx, 200, "%s %.*s", verb, (int)arg_len, arg);
	*reply_len = (size_t)snprintf((char *)reply, reply_cap, "ok two%%20ok");
	return FZN_RPC_OK;
}

static void test_failures_are_logged(void)
{
	static fzn_rpc_t told_c, there;
	static char denied[] = "denied that is not yours", ok[] = "ok", junk[] = "perhaps";
	struct told t;
	fzn_rpc_at_t at;
	const char *rest;
	size_t rest_len;

	memset(&t, 0, sizeof t);
	fzn_rpc_log_to(tell, &t);
	fzn_rpc_init(&told_c);
	fzn_rpc_log_to(NULL, NULL);
	told_c.answer = said_to_line;
	told_c.answer_ctx = denied;
	(void)fzn_rpc_login_password(&told_c, "login:al", "horse");
	CHECK(t.failures == 1 && t.level == FZN_ENTRY_NOTE && !strcmp(t.subsystem, "local/rpc")
	              && strstr(t.text, "`set login-password`") && strstr(t.text, "that is not yours"),
	      "a refusal is not told, or not what of");
	CHECK(!strstr(t.text, "horse") && !strstr(t.text, "login:al"), "what followed the subject is in the log");
	told_c.answer_ctx = ok;
	t.failures = 0;
	CHECK(fzn_rpc_login_password(&told_c, "login:al", "horse") == FZN_RPC_OK && t.failures == 0 && t.n == 3,
	      "a call that worked is told as a failure, or not at debug");
	told_c.answer_ctx = junk;
	(void)fzn_rpc_node(&told_c, "get", "identity", 8, &rest, &rest_len);
	CHECK(t.failures == 1 && t.level == FZN_ENTRY_WARNING, "an answer that does not parse is told as a refusal");
	told_c.answer = NULL;
	(void)fzn_rpc_node(&told_c, "get", "identity", 8, &rest, &rest_len);
	CHECK(t.failures == 2 && t.level == FZN_ENTRY_ERROR && strstr(t.text, "got no answer"),
	      "nothing answering is not told as an error");
	(void)fzn_rpc_login_list(&told_c, "two words", NULL, 0, &rest_len);
	CHECK(t.failures == 3 && t.level == FZN_ENTRY_WARNING && strstr(t.text, "was not sent"),
	      "a request never made is told as one that failed there");
	CHECK(fzn_rpc_init_at(&there, &at, &told_c, "1111111111111111111111111111111111111111111111111111111111111111")
	              == FZN_RPC_OK && there.log == tell && there.log_ctx == &t,
	      "a client of another machine tells nobody");
	{
		/* ANOTHER MACHINE'S PROCEDURE, sec 1840: called there by name, its answer
		 * as a local call's. */
		char line[200] = "";

		there.answer_ctx = &at;
		told_c.answer = heard_line;
		told_c.answer_ctx = line;
		CHECK(fzn_rpc_node(&there, "rrpc", "raid 0 status", 13, &rest, &rest_len) == FZN_RPC_OK
		              && !strncmp(line, "rrpc raid at 1111", 17) && strstr(line, "1111 0 status") && rest_len == 8u
		              && !memcmp(rest, "two%20ok", 8),
		      "a procedure of another machine was run as a line, or its answer undone");
		(void)fzn_rpc_node(&there, "get", "identity", 8, &rest, &rest_len);
		CHECK(!strncmp(line, "rrpc line at 1111", 17),
		      "a line of another machine was called as a procedure");
	}
	fzn_rpc_init(&told_c);
	CHECK(!told_c.log, "a client tells a log nobody gave it");
}
#endif

/* A STORE IN MEMORY READ from `get node`, sec 1981: its words by name, a disk
 * that writes and a node that will not answer each read as nothing held. */
static void test_store_held(void)
{
	static struct script ram = { { "ok udp 4 started 9 pressure tight store ram held 23 dropped 0 identity held" },
		                     0, 1, 0, { { 0 } } };
	static struct script disk = { { "ok udp - started 9 pressure calm store disk held 0 dropped 0 identity held" },
		                      0, 1, 0, { { 0 } } };
	static struct script none = { { "" }, 1, 0, 0, { { 0 } } };
	int in_memory = 7;
	size_t held = 7;

	on(&c, &ram);
	CHECK(fzn_rpc_store_held(&c, &in_memory, &held) == FZN_RPC_OK && in_memory == 1 && held == 23u
	              && !strcmp(ram.asked[0], "get node"),
	      "a store in memory was not read from get node");
	on(&c, &disk);
	CHECK(fzn_rpc_store_held(&c, &in_memory, &held) == FZN_RPC_OK && !in_memory && !held,
	      "a store on disk was read as held");
	on(&c, &none);
	CHECK(fzn_rpc_store_held(&c, &in_memory, &held) != FZN_RPC_OK && !in_memory && !held,
	      "a node that did not answer was read as holding");
}

/* A SIGNAL WHILE A BINARY ANSWER IS AWAITED is no silence of the node's (fuzzypickles,
 * 2026-12-24): SIGALRM at 100 ms, with no SA_RESTART, and the answer at 300 ms, is waited
 * for; with no answer the wait still runs its whole time. */
static void alarm_rang(int sig)
{
	(void)sig;
}

static void test_poll_in_through_a_signal(void)
{
	int sv[2];
	struct sigaction sa, old;
	struct itimerval it;
	struct timespec t0, t1;
	pid_t pid;
	long took;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
		CHECK(0, "fixture: a socket pair");
		return;
	}
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = alarm_rang;
	(void)sigaction(SIGALRM, &sa, &old);
	memset(&it, 0, sizeof(it));
	it.it_value.tv_usec = 100000;
	pid = fork();
	if (pid == 0) {
		struct timespec w = { 0, 300000000L };

		(void)nanosleep(&w, NULL);
		(void)write(sv[1], "x", 1);
		_exit(0);
	}
	(void)setitimer(ITIMER_REAL, &it, NULL);
	CHECK(fzn_rpc_poll_in(sv[0], 2000) == 1, "a signal while waiting ended the wait for an answer that came");
	(void)waitpid(pid, NULL, 0);
	{
		char got;

		(void)read(sv[0], &got, 1);
	}
	(void)setitimer(ITIMER_REAL, &it, NULL);
	(void)clock_gettime(CLOCK_MONOTONIC, &t0);
	CHECK(fzn_rpc_poll_in(sv[0], 400) == 0, "a wait with no answer said there was one");
	(void)clock_gettime(CLOCK_MONOTONIC, &t1);
	took = (long)(t1.tv_sec - t0.tv_sec) * 1000L + (long)(t1.tv_nsec - t0.tv_nsec) / 1000000L;
	CHECK(took >= 350, "a signal cut a wait with no answer short");
	(void)sigaction(SIGALRM, &old, NULL);
	(void)close(sv[0]);
	(void)close(sv[1]);
}

int main(void)
{
	test_poll_in_through_a_signal();
	test_moved_more_in_binary();
	test_rest_messages_in_binary();
	test_marks();
	test_space();
	test_lines_kept();
	test_lines_heard();
	test_lines_for_later();
	test_names();
	test_away();
	test_mutes();
	test_mute_all();
	test_quiet();
	test_rest_contacts_in_binary();
	test_a_member_asked_in_binary();
	test_blocking_in_binary();
	test_a_meeting_in_binary();
	test_names_in_binary();
	test_group_codes_in_binary();
	test_rule_evaluated_by();
	test_rest_files_in_binary();
	test_export_whole_in_parts();
	test_rest_request_send_in_binary();
	test_backup_waited_on();
	test_silence_is_a_timeout();
	test_writes_go_under_the_callers_id();
	test_a_note_not_held_is_no_such_note();
	test_a_persons_picture();
	test_moved_verbs_in_binary();
	test_a_conversation_written_out();
	test_store_held();
#ifndef FZN_RPC_LOG_OFF
	test_failures_are_logged();
#endif
	test_capabilities_in_binary();
	test_forks_in_binary();
	test_forks_named_past_ascii();
	test_clocks_in_binary();
	test_legs_in_binary();
	test_loads();
	test_metered();
	test_catalog_calls();
	test_deliveries_in_binary();
	test_lines_after_a_place();
	test_who_wrote_a_groups_lines();
	test_a_device_taken_out_answers_no_poll();
	test_roster_in_binary();
	test_transfers_in_binary();
	test_siblings_in_binary();
	test_group_lines_in_binary();
	test_library_in_binary();
	test_library_show_in_binary();
	test_file_status_in_binary();
	test_note_writes_in_binary();
	test_calendar_in_binary();
	test_files_verbs_in_binary();
	test_notes_in_binary();
	test_group_notebook_in_binary();
	test_notes_stamp_in_binary();
	test_shares_in_binary();
	test_note_open_in_binary();
	test_lists_past_the_old_bounds();
	test_older_note_calls_in_binary();
	test_identity_calls_in_binary();
	test_settings_schema_in_binary();
	test_setting_by();
	test_host_values();
	test_estate_rows_at_once();
	test_check_in_binary();
	test_visits_in_binary();
	test_admit_in_binary();
	test_staged_in_binary();
	test_store_named_log_in_binary();
	test_packs_in_binary();
	test_stickers_for_a_line_in_binary();
	test_location_status_in_binary();
	test_invites_in_binary();
	test_estate_in_binary();
	test_show_in_binary();
	test_call_people();
	test_calls_in_binary();
	test_call_others_and_caller();
	test_call_media_in_binary();
	test_jobs_in_binary();
	test_call_history_in_binary();
	test_call_history_of_all();
	test_rules_in_binary();
	test_location_keep();
	test_notes_add_person_and_event();
	test_governance_typed();
	test_governance_in_binary();
	test_machine_in_binary();
	test_paged_lists_in_binary();
	test_logins_in_binary();
	test_machines_in_binary();
	test_logins_more_in_binary();
	test_door_in_binary();
	test_retention_list_in_binary();
	test_self_in_binary();
	test_identity_read();
	test_own_hosts_by_identity();
	test_stickers_in_binary();
	test_positions_in_binary();
	test_groups_in_binary();
	test_requests_in_binary();
	test_asked_in_binary();
	test_contact_changes_in_binary();
	test_a_name_as_a_person_writes_it();
	test_a_name_carried_by_every_way();
	test_contacts_in_binary();
	test_a_line_is_sent_in_binary();
	test_a_file_is_sent_in_reply();
	test_a_file_is_sent_with_words();
	test_lines_in_binary();
	test_book_whole_in_binary();
	test_conversations_in_binary();
	test_a_file_not_fetched_says_so();
	test_an_empty_library_lists_nothing();
	test_objects_in_binary();
	test_procedure_in_binary();
	test_procedure_asked_wide();
	test_a_node_that_reads_no_binary_is_asked_in_text();
	test_the_agenda_is_read_across_pages();
	test_apart();
	test_search_by_its_id();
	test_the_clients();
	test_a_halt();
	test_the_estates_rules();
	test_the_tasks_are_read();
	test_a_mails_parts_are_read();
	test_a_notes_versions_are_read();
	test_the_people_are_read();
	test_the_mail_is_read();
	test_a_folder_is_written_as_an_mbox();
	test_an_import_says_what_a_later_revision_replaced();
	test_groups_are_read_across_pages();
	test_a_group_row_that_does_not_parse_is_unreadable();
	test_every_unread_count_is_read();
	test_a_past_call_in_words();
	test_a_missed_call_is_told_from_one_taken_elsewhere();
	test_a_refusal_keeps_the_node_s_words();
	test_a_null_object_word_is_refused();
	test_a_held_set_says_so();
	test_an_object_is_read_or_absent();
	test_nothing_answering_is_not_a_refusal();
	test_a_name_or_address_with_a_control_is_refused();
	test_unread_counts_past_the_read_line();
	test_untrusted_text_is_shown_in_caret_form();
	test_a_long_sticker_spec_is_read_whole();
	test_the_schema_is_read_in_the_node_s_words();
	test_a_setting_says_where_it_stands();
	test_a_setting_is_cleared_where_it_was_set();
	test_a_media_channel_carries_whole_frames();
	test_a_join_is_asked_and_then_seen();
	test_join_asking_read();
	test_a_code_over_a_code();
	test_an_offer_is_made_and_found();
	test_login_authorities_say_how_many();
	test_waiting_by_verb_says_how_many();
	test_invites_listed_and_ended();
	test_contact_hosts_every_page();
	test_dropped_figures_are_carried();
	test_every_newest_line_is_read();
	test_stickers_for_a_line_typed();
	test_the_suite_can_tell_pass_from_fail();
	if (failures) {
		fprintf(stderr, "local rpc_test: %d check(s) failed\n", failures);
		return 1;
	}
	printf("local rpc_test: all passed\n");
	return 0;
}
