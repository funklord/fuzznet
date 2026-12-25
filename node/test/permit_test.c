/* node/permit.h, sec 852: which local users and groups the node's own user
 * lets read or change a verb's subject -- the grammar a setting holds, the
 * subjects never grantable, and a caller matched by user, primary group or
 * supplementary group, by number and by name. */
#include "../permit.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

static void ok(int cond, const char *what)
{
	checks++;
	if (!cond) {
		failures++;
		printf("  FAIL permit_test.c: %s\n", what);
	}
}

static int allows(const char *value, const fzn_peer_t *p, unsigned right)
{
	return fzn_node_permit_allows((const uint8_t *)value, strlen(value), p, right);
}

static const char *check(const char *value)
{
	return fzn_node_permit_check((const uint8_t *)value, strlen(value));
}

static void peer_of(fzn_peer_t *p, uint32_t uid, uint32_t gid, int known, uint32_t extra)
{
	memset(p, 0, sizeof(*p));
	p->uid = uid;
	p->primary_gid = gid;
	p->groups_known = known;
	if (known && extra) {
		p->groups[0] = extra;
		p->group_count = 1;
	}
}

static const char *remote_check(const char *value)
{
	return fzn_node_remote_permit_check((const uint8_t *)value, strlen(value));
}

static int remote_rule(const char *value, const uint8_t *host, fzn_setting_rank_t rank)
{
	return fzn_node_remote_permit_allows((const uint8_t *)value, strlen(value), host, rank);
}

int main(void)
{
	fzn_peer_t p;

	/* THE GRAMMAR. */
	ok(check("local:alice=rw local:@netcfgd=r local:#1001=x") == NULL,
	   "a local user or group, as a principal, was refused");
	ok(check("local:=r") && check("local:@=r") && check("local:alice"),
	   "a local principal with no name or no rights was taken");
	ok(check("group:netcfgd=r") == NULL && check("user:alice=rw  group:#44=r") == NULL,
	   "well-formed grants were refused");
	ok(check("user:a=x") == NULL && check("user:a=rx") == NULL && check("user:a=rwx") == NULL,
	   "a call grant was refused");
	ok(check("user:a=xr") && check("user:a=rr") && check("user:a=wx") && check("user:a=rq"),
	   "rights out of order, twice, a change without a read or an unknown right were taken");
	ok(check("") && check("group:netcfgd") && check("group:netcfgd=w") && check("host:x=r")
	           && check("user:=r") && check("user:#=r") && check("user:#12a=r")
	           && check("user:a b=r") && check("user:al;ice=r"),
	   "a malformed grant was taken");
	/* THE TRUST, never grantable. */
	ok(fzn_node_permit_subject_ok("record", 6u) && fzn_node_permit_subject_ok("status", 6u),
	   "an ordinary subject was not grantable");
	ok(!fzn_node_permit_subject_ok("identity", 8u) && !fzn_node_permit_subject_ok("setting", 7u)
	           && !fzn_node_permit_subject_ok("permit", 6u) && !fzn_node_permit_subject_ok("join", 4u)
	           && !fzn_node_permit_subject_ok("events", 6u) && !fzn_node_permit_subject_ok("Record", 6u)
	           && !fzn_node_permit_subject_ok("a-b", 3u) && !fzn_node_permit_subject_ok("", 0u),
	   "a trust subject, or one no setting key can name, was grantable");
	/* BY NUMBER: user, primary group, supplementary group. */
	peer_of(&p, 2001, 2001, 1, 77);
	ok(allows("local:#2001=r", &p, FZN_PERMIT_READ) && allows("local:@#77=r", &p, FZN_PERMIT_READ)
	           && !allows("local:#2002=r", &p, FZN_PERMIT_READ),
	   "local: did not name the user and group it says");
	ok(allows("user:#2001=r", &p, FZN_PERMIT_READ) && !allows("user:#2001=r", &p, FZN_PERMIT_CHANGE),
	   "a read grant was not a read, or was a change");
	ok(allows("user:#2001=rw", &p, FZN_PERMIT_CHANGE) && allows("user:#2001=rw", &p, FZN_PERMIT_READ),
	   "a change grant did not give both");
	ok(allows("group:#77=r", &p, FZN_PERMIT_READ) && allows("group:#2001=r", &p, FZN_PERMIT_READ),
	   "a supplementary or primary group did not match");
	ok(!allows("user:#2002=rw group:#78=rw", &p, FZN_PERMIT_READ),
	   "a grant to somebody else was taken as this caller's");
	ok(allows("user:#9=r group:#77=rw", &p, FZN_PERMIT_CHANGE), "a later grant was not read");
	/* AN ID PAST 32 BITS, sec 1444: 4294969297 is 2^32 + 2001, and wrapped
	 * into a uid_t it let in uid 2001; the all-ones id is no user. */
	ok(!allows("user:#4294969297=r", &p, FZN_PERMIT_READ)
	           && !allows("local:@#4294967373=r", &p, FZN_PERMIT_READ)
	           && check("user:#4294967295=r") && check("group:#9999999999=r")
	           && check("user:#4294967294=r") == NULL,
	   "an id past what a uid or gid holds was taken, wrapped");
	ok(allows("user:#2001=x", &p, FZN_PERMIT_RRPC) && !allows("user:#2001=x", &p, FZN_PERMIT_READ)
	           && !allows("user:#2001=rw", &p, FZN_PERMIT_RRPC),
	   "a call grant was not a call alone");
	/* ANY LOCAL USER, sec 883: a call, and nothing else. */
	ok(check("any=x") == NULL && check("user:a=r any=x") == NULL, "any=x was refused");
	ok(check("any=r") && check("any=rx") && check("any=rw") && check("any=rwx") && check("any=")
	           && check("any") && check("any:x=x"),
	   "any with more than a call was taken");
	ok(allows("any=x", &p, FZN_PERMIT_RRPC), "any=x did not let a local user call");
	ok(!allows("any=x", &p, FZN_PERMIT_READ) && !allows("any=x", &p, FZN_PERMIT_CHANGE),
	   "any=x gave more than a call");
	/* `local/events`, sec 933: `any=r` there, and nowhere else. */
	ok(fzn_node_permit_events_check((const uint8_t *)"any=r", 5u) == NULL
	           && fzn_node_permit_events_check((const uint8_t *)"user:#9=r any=r", 15u) == NULL,
	   "any=r was refused on local/events");
	ok(fzn_node_permit_events_check((const uint8_t *)"any=rw", 6u) != NULL
	           && fzn_node_permit_events_check((const uint8_t *)"nobody", 6u) != NULL
	           && fzn_node_permit_events_check((const uint8_t *)"", 0u) != NULL
	           && fzn_node_permit_events_check((const uint8_t *)"  ", 2u) != NULL,
	   "local/events took what is no grant");
	ok(fzn_node_permit_hears((const uint8_t *)"any=r", 5u, &p), "any=r kept a caller out");
	ok(fzn_node_permit_hears((const uint8_t *)"user:#2002=r user:#2001=r", 25u, &p),
	   "a named caller was kept out");
	ok(!fzn_node_permit_hears((const uint8_t *)"user:#2002=r", 12u, &p),
	   "somebody else's grant let a caller in");
	ok(!fzn_node_permit_hears((const uint8_t *)"any=x", 5u, &p), "a call let a caller hear");
	ok(!fzn_node_permit_hears((const uint8_t *)"any=r nobody", 12u, &p),
	   "a value that does not parse let a caller in");
	/* A GROUP LIST NOT READ is no membership. */
	peer_of(&p, 2001, 2001, 0, 0);
	p.groups[0] = 77;
	p.group_count = 1;
	ok(!allows("group:#77=r", &p, FZN_PERMIT_READ),
	   "a group list the socket could not read was trusted");
	/* A VALUE THAT DOES NOT PARSE grants nothing, not its first half. */
	peer_of(&p, 2001, 2001, 1, 0);
	ok(!allows("user:#2001=r user:bad=q", &p, FZN_PERMIT_READ),
	   "half a malformed value was taken");
	/* BY NAME, from this machine's databases: root is uid 0, group root 0. */
	peer_of(&p, 0, 0, 1, 0);
	ok(allows("user:root=r", &p, FZN_PERMIT_READ) && allows("group:root=r", &p, FZN_PERMIT_READ),
	   "a name was not looked up");
	ok(!allows("user:no-such-user-here=rw", &p, FZN_PERMIT_READ),
	   "a name that does not resolve granted something");

	/* WHO MAY CALL FROM ANOTHER HOST, sec 921. */
	{
		static const char HEX_A[] =
		        "host:0101010101010101010101010101010101010101010101010101010101010101";
		uint8_t a[FZN_PUBKEY_LEN], b[FZN_PUBKEY_LEN];
		char two[160];

		memset(a, 1, sizeof(a));
		memset(b, 2, sizeof(b));
		ok(remote_rule("member", a, FZN_SETTING_RANK_HOST), "member let no member in");
		ok(!remote_rule("admin", a, FZN_SETTING_RANK_HOST)
		           && remote_rule("admin", a, FZN_SETTING_RANK_ADMIN)
		           && remote_rule("admin", a, FZN_SETTING_RANK_ROOT),
		   "admin was not admin and above");
		ok(!remote_rule("root", a, FZN_SETTING_RANK_ADMIN)
		           && remote_rule("root", a, FZN_SETTING_RANK_ROOT),
		   "root was not the root's");
		ok(!remote_rule("none", a, FZN_SETTING_RANK_ROOT), "none let the root in");
		ok(remote_rule(HEX_A, a, FZN_SETTING_RANK_HOST)
		           && !remote_rule(HEX_A, b, FZN_SETTING_RANK_ROOT),
		   "host:HEX did not name one host alone");
		(void)snprintf(two, sizeof(two), "root %s", HEX_A);
		ok(remote_rule(two, a, FZN_SETTING_RANK_HOST) && remote_rule(two, b, FZN_SETTING_RANK_ROOT)
		           && !remote_rule(two, b, FZN_SETTING_RANK_ADMIN),
		   "a list did not let in each it named, and only them");
		ok(remote_check("member") == NULL && remote_check(two) == NULL, "a rule was refused");
		ok(remote_check("") && remote_check(" member") && remote_check("member ")
		           && remote_check("member  root") && remote_check("host:01")
		           && remote_check("Member") && remote_check("none root"),
		   "a rule out of shape was taken");
		/* THE ONE WALK THAT ANSWERS BOTH REFUSALS, sec 2060: situc 1.20
		 * counts the rules, the `none`s and the rules again in one pass,
		 * where 1.03 walked three times. `none` alone stands; beside any
		 * rule, before or after it or twice, it is refused for standing
		 * with another and not for its shape. */
		ok(remote_check("none") == NULL && remote_rule("none", a, FZN_SETTING_RANK_ROOT) == 0,
		   "none alone was refused, or let somebody in");
		ok(remote_check("none root") && !strcmp(remote_check("none root"), "none stands alone")
		           && remote_check("member none") && !strcmp(remote_check("member none"), "none stands alone")
		           && remote_check("none none") && !strcmp(remote_check("none none"), "none stands alone"),
		   "none beside another rule was taken, or refused for its shape");
		ok(remote_check("member admin root") == NULL && remote_rule("member admin root", a, FZN_SETTING_RANK_HOST),
		   "three rules with no none among them were refused");
		/* A VALUE THAT DOES NOT PARSE lets nobody in, not by its first half. */
		ok(!remote_rule("member nonsense", a, FZN_SETTING_RANK_ROOT),
		   "half a malformed rule was taken");
	}

	/* THE LOGINS, sec 1737: a password is judged as its login is, and no
	 * permit mints a capability. */
	{
		const char *s = "login-password", *g = "login", *a = "auth", *r = "record",
		           *t = "retention";
		size_t sn = 14u, gn = 5u, an = 4u, rn = 6u, tn = 9u;

		ok(fzn_node_permit_judged_under(FZN_VERB_SET, &s, &sn) && sn == 5u && !memcmp(s, "login", 5u),
		   "a login's password was not judged under login");
		ok(!fzn_node_permit_judged_under(FZN_VERB_GRANT, &g, &gn)
		           && !fzn_node_permit_judged_under(FZN_VERB_GRANT, &a, &an)
		           && !fzn_node_permit_judged_under(FZN_VERB_GRANT, &t, &tn)
		           && fzn_node_permit_judged_under(FZN_VERB_ADD, &t, &tn),
		   "a permit reached a grant that mints a capability, or no longer reached the rules");
		ok(fzn_node_permit_judged_under(FZN_VERB_LIST, &g, &gn)
		           && fzn_node_permit_judged_under(FZN_VERB_NONE, &g, &gn)
		           && fzn_node_permit_judged_under(FZN_VERB_GRANT, &r, &rn) && rn == 6u,
		   "another request was not judged under its own word");
	}
	{
		const char *s = "login-certificate";
		size_t n = 17u;

		ok(fzn_node_permit_judged_under(FZN_VERB_REMOVE, &s, &n) && n == 5u && !memcmp(s, "login", 5u),
		   "a login's certificate was not judged under login");
		s = "login-authority";
		n = strlen(s);
		ok(fzn_node_permit_judged_under(FZN_VERB_LIST, &s, &n) && n == 5u && !memcmp(s, "login", 5u),
		   "who checks a login's password was not judged under login");
	}
	/* A CALL HERE AND A CALL AT ANOTHER HOST, sec 1824: two keys, so a grant
	 * to call `ask` here does not let a caller send it to the estate. */
	{
		char key[64];
		unsigned right = 0;
		static const char HERE[] = "ask status", AT[] = "ask at 0123 status", ESTATE[] = "ask at estate",
		                  ATONE[] = "ask   at", NOTAT[] = "ask atlas", GET[] = "object lamp";

		ok(fzn_node_permit_key(FZN_VERB_RRPC, (const uint8_t *)HERE, strlen(HERE), key, sizeof(key), &right)
		           && !strcmp(key, "local/permit/ask") && right == FZN_PERMIT_RRPC,
		   "a call here was not judged by local/permit/NAME");
		ok(fzn_node_permit_key(FZN_VERB_RRPC, (const uint8_t *)AT, strlen(AT), key, sizeof(key), &right)
		           && !strcmp(key, "local/permit-at/ask"),
		   "a call at another host was judged by the key for here");
		ok(fzn_node_permit_key(FZN_VERB_RRPC, (const uint8_t *)ESTATE, strlen(ESTATE), key, sizeof(key), &right)
		           && !strcmp(key, "local/permit-at/ask")
		           && fzn_node_permit_key(FZN_VERB_RRPC, (const uint8_t *)ATONE, strlen(ATONE), key, sizeof(key), &right)
		           && !strcmp(key, "local/permit-at/ask"),
		   "a call at the estate, or `at` alone, was judged by the key for here");
		ok(fzn_node_permit_key(FZN_VERB_RRPC, (const uint8_t *)NOTAT, strlen(NOTAT), key, sizeof(key), &right)
		           && !strcmp(key, "local/permit/ask"),
		   "an argument beginning with at was read as a call elsewhere");
		ok(fzn_node_permit_key(FZN_VERB_GET, (const uint8_t *)GET, strlen(GET), key, sizeof(key), &right)
		           && !strcmp(key, "local/permit/object") && right == FZN_PERMIT_READ,
		   "a verb that is no call took the key for calls elsewhere, or the wrong right");
		ok(!fzn_node_permit_key(FZN_VERB_GRANT, (const uint8_t *)"login x", 7u, key, sizeof(key), &right),
		   "a grant of logins found a permit");
	}
	/* A VISITOR'S GRANTS, sec 1835. */
	{
		static const char CALLS[] = "login:al=rx login:bo=rwx any=r login:cy=x";
		static const char G[] = "login:alice=rw radius:b%20b=r any=r", ADMINS[] = "login:alice radius:x=y";
		static const char *const BAD[] = { "", "login:alice", "login:alice=w", "login:alice=xr", "login:alice=wx", "alice=r",
		                                   "login:=r",  ":alice=r", "login:a  any=r", " any=r", "any=r ",
		                                   "login:a%2=r", "login:a%0a=r", "=r" };
		size_t i;

		ok(!fzn_node_visit_permit_check((const uint8_t *)G, strlen(G)), "a visitor's grants were refused");
		for (i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++)
			ok(fzn_node_visit_permit_check((const uint8_t *)BAD[i], strlen(BAD[i])) != NULL,
			   "a visitor's grant out of shape was taken");
		ok(fzn_node_visit_permit_allows((const uint8_t *)G, strlen(G), "login:alice", FZN_PERMIT_CHANGE)
		           && fzn_node_visit_permit_allows((const uint8_t *)G, strlen(G), "radius:b b", FZN_PERMIT_READ)
		           && fzn_node_visit_permit_allows((const uint8_t *)G, strlen(G), "login:who", FZN_PERMIT_READ),
		   "a visitor was not given what their grant says");
		ok(!fzn_node_visit_permit_allows((const uint8_t *)G, strlen(G), "radius:b b", FZN_PERMIT_CHANGE)
		           && !fzn_node_visit_permit_allows((const uint8_t *)G, strlen(G), "login:alic", FZN_PERMIT_CHANGE)
		           && !fzn_node_visit_permit_allows((const uint8_t *)G, strlen(G), "login:alicee", FZN_PERMIT_CHANGE)
		           && !fzn_node_visit_permit_allows((const uint8_t *)G, strlen(G), "login:alice", FZN_PERMIT_RRPC),
		   "a visitor was given another's right, or one nobody has");
		ok(!fzn_node_visit_permit_allows((const uint8_t *)"login:a=rw b", 12u, "login:a", FZN_PERMIT_READ),
		   "a value whose end is out of shape gave its first half");
		ok(!fzn_node_visit_permit_check((const uint8_t *)CALLS, strlen(CALLS))
		           && fzn_node_visit_permit_rights((const uint8_t *)CALLS, strlen(CALLS), "login:al")
		                      == (FZN_PERMIT_READ | FZN_PERMIT_RRPC)
		           && fzn_node_visit_permit_rights((const uint8_t *)CALLS, strlen(CALLS), "login:bo")
		                      == (FZN_PERMIT_READ | FZN_PERMIT_CHANGE | FZN_PERMIT_RRPC)
		           && fzn_node_visit_permit_rights((const uint8_t *)CALLS, strlen(CALLS), "login:cy")
		                      == (FZN_PERMIT_READ | FZN_PERMIT_RRPC)
		           && fzn_node_visit_permit_rights((const uint8_t *)CALLS, strlen(CALLS), "login:who") == FZN_PERMIT_READ,
		   "a visitor's rights to a procedure are not what their grant and everybody's say");
		ok(!fzn_node_permit_subject_ok("staged", 6u) && !fzn_node_permit_subject_ok("confirm", 7u)
		           && !fzn_node_permit_subject_ok("sealed", 6u) && !fzn_node_permit_subject_ok("vote", 4u)
		           && !fzn_node_permit_subject_ok("preset", 6u),
		   "a grant on another way to write a setting was taken");
		ok(fzn_node_visit_subject_ok("hostup", 6u, 0) && !fzn_node_visit_subject_ok("hostup", 6u, 1)
		           && fzn_node_visit_subject_ok("object", 6u, 1) && !fzn_node_visit_subject_ok("note", 4u, 0)
		           && !fzn_node_visit_subject_ok("file", 4u, 0) && !fzn_node_visit_subject_ok("visit", 5u, 1)
		           && !fzn_node_visit_subject_ok("hostu", 5u, 0),
		   "a visitor reaches a verb of fuzznet's that was never meant for one");
		/* HOW HARD THE MACHINE WORKS, sec 2053: seen by a visitor let, and changed by nobody. */
		ok(fzn_node_visit_subject_ok("load", 4u, 0) && !fzn_node_visit_subject_ok("load", 4u, 1),
		   "a visitor let see the load may not, or may change it");
		ok(!fzn_node_visit_admin_check((const uint8_t *)ADMINS, strlen(ADMINS))
		           && fzn_node_visit_admin_is((const uint8_t *)ADMINS, strlen(ADMINS), "login:alice")
		           && fzn_node_visit_admin_is((const uint8_t *)ADMINS, strlen(ADMINS), "radius:x=y")
		           && !fzn_node_visit_admin_is((const uint8_t *)ADMINS, strlen(ADMINS), "login:bob"),
		   "visit/admin named somebody else");
		ok(fzn_node_visit_admin_check((const uint8_t *)"any", 3u) != NULL, "everybody who gets in was made an admin");
		/* ONE NAME TAKEN OUT, sec 1865, and nobody else, nor `any`. */
		{
			static const struct {
				const char *value, *who, *left;
				int admins;
			} OUT[] = { { "login:al login:alice radius:x", "login:al", "login:alice radius:x", 1 },
				    { "login:alice login:al", "login:al", "login:alice", 1 },
				    { "login:al", "login:al", "", 1 },
				    { "login:alice", "login:al", "login:alice", 1 },
				    { "login:al=rwx any=r login:bo=r", "login:al", "any=r login:bo=r", 0 },
				    { "any=r login:al=r", "any", "any=r login:al=r", 0 },
				    { "login:al=r", "login:al", "", 0 } };
			uint8_t out[64];
			size_t j;

			for (j = 0; j < sizeof(OUT) / sizeof(OUT[0]); j++) {
				const size_t n = fzn_node_visit_without((const uint8_t *)OUT[j].value, strlen(OUT[j].value), OUT[j].admins,
				                                        OUT[j].who, out);

				ok(n == strlen(OUT[j].left) && !memcmp(out, OUT[j].left, n), "one name taken out left another's rights wrong");
			}
			ok(fzn_node_visit_without((const uint8_t *)"login:al=", 9u, 0, "login:al", out) == 0u, "a value that does not read was kept");
		}
	}
	printf("permit_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
