#define _POSIX_C_SOURCE 200809L

#include "permit.h"

#include "../hex/hex.h"
#include "../wire/generated/permit.h"

#include <grp.h>
#include <stdio.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

/* THE ESTATE'S TRUST, never a person's outside fuzznet (sec 852). */
static const char *const RESERVED[] = {
	"identity", "backup", "backup-file", "restore", "join", "invite", "machine", "root", "admin", "peer",
	"grant",    "capability", "revocation", "events", "permit",
	/* AND EVERY SETTING, these grants among them: a grant on `setting`
	 * would let its holder write its own. */
	"setting",  "schema",
	/* AND EVERY OTHER WAY TO WRITE ONE (sec 1842): a staged change, its
	 * confirming, a sealed value, a vote and a profile. */
	"staged",   "confirm", "sealed", "vote", "preset",
};

int fzn_node_permit_subject_ok(const char *subject, size_t n)
{
	size_t i;

	if (!subject || n == 0u || n > FZN_PERMIT_SUBJECT_MAX)
		return 0;
	for (i = 0; i < n; i++) {
		char c = subject[i];

		if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')))
			return 0;
	}
	for (i = 0; i < sizeof(RESERVED) / sizeof(RESERVED[0]); i++)
		if (strlen(RESERVED[i]) == n && memcmp(RESERVED[i], subject, n) == 0)
			return 0;
	return 1;
}

int fzn_node_permit_judged_under(fzn_verb_t verb, const char **subject, size_t *n)
{
	static const char LOGIN[] = "login", PASSWORD[] = "login-password",
	                  CERTIFICATE[] = "login-certificate", AUTH[] = "auth",
	                  RETENTION[] = "retention", AUTHORITY[] = "login-authority";

	if (!subject || !*subject || !n)
		return 0;
	if ((*n == sizeof(PASSWORD) - 1u && !memcmp(*subject, PASSWORD, *n))
	    || (*n == sizeof(CERTIFICATE) - 1u && !memcmp(*subject, CERTIFICATE, *n))
	    || (*n == sizeof(AUTHORITY) - 1u && !memcmp(*subject, AUTHORITY, *n))) {
		*subject = LOGIN;
		*n = sizeof(LOGIN) - 1u;
	}
	if (verb == FZN_VERB_GRANT
	    && ((*n == sizeof(LOGIN) - 1u && !memcmp(*subject, LOGIN, *n))
	        || (*n == sizeof(AUTH) - 1u && !memcmp(*subject, AUTH, *n))
	        || (*n == sizeof(RETENTION) - 1u && !memcmp(*subject, RETENTION, *n))))
		return 0;
	return fzn_node_permit_subject_ok(*subject, *n);
}

int fzn_node_permit_key(fzn_verb_t verb, const uint8_t *arg, size_t arg_len, char *key, size_t cap,
                        unsigned *right)
{
	const char *subject;
	size_t i = 0, n, j;
	int at = 0;
	int c;

	if (!arg || !key || !right)
		return 0;
	while (i < arg_len && arg[i] == ' ')
		i++;
	for (n = 0; i + n < arg_len && arg[i + n] != ' '; n++)
		;
	if (!n)
		return 0;
	subject = (const char *)arg + i;
	/* `at` NEXT, for a call: the call reaches past this host. */
	if (verb == FZN_VERB_RRPC) {
		j = i + n;
		while (j < arg_len && arg[j] == ' ')
			j++;
		at = arg_len - j >= 2u && arg[j] == 'a' && arg[j + 1u] == 't' && (arg_len - j == 2u || arg[j + 2u] == ' ');
	}
	if (!fzn_node_permit_judged_under(verb, &subject, &n))
		return 0;
	*right = verb == FZN_VERB_RRPC ? FZN_PERMIT_RRPC
	         : verb == FZN_VERB_GET || verb == FZN_VERB_LIST || verb == FZN_VERB_STATUS ? FZN_PERMIT_READ
	                                                                                    : FZN_PERMIT_CHANGE;
	c = snprintf(key, cap, "%s%.*s", at ? FZN_PERMIT_AT_KEY_PREFIX : FZN_PERMIT_KEY_PREFIX, (int)n, subject);
	return c > 0 && (size_t)c < cap;
}

/* EVERY LOCAL USER MAY HEAR THE APPLICATION, sec 933: a word of `local/events`
 * and of nothing else, so no fuzznet verb is ever anyone's. */
#define EVERYONE_HEARS "any=r"

/* ONE GRANT, `KIND:NAME=RIGHTS`, parsed: 1 with its fields, or 0. */
struct grant {
	int group;		/* 1 a group, 0 a user */
	int anyone;		/* `any`: every local user */
	char name[64];		/* the name, or the digits after `#` */
	int numeric;
	unsigned rights;
};

/* `target` -- a name, or `#` and digits -- into `g`: 1, or 0 for no target. */
static int target_of(situ_view_t t, struct grant *g)
{
	situ_view_t b;

	if (fzn_permit_target_first_get(t) == '#') {
		uint64_t id = 0;

		if (fzn_permit_target_body_id_view(t, &b) != SITU_OK || fzn_permit_numeric_id_get(b, &id) != SITU_OK)
			return 0;
		/* AN ID A USER OR GROUP CAN HAVE, sec 1444: the schema refuses
		 * past it, and this guards the narrowing below where the schema's
		 * reading is not in view -- ten digits once wrapped into a uid_t,
		 * `#4294968296` letting in uid 1000. */
		if (id > FZN_PERMIT_NUMERIC_ID_VALUE_MAX)
			return 0;
		g->numeric = 1;
		/* ITS DIGITS AS WRITTEN UP TO TEN, read back by `strtoul` where a
		 * caller is matched, as the hand parser kept them. */
		(void)snprintf(g->name, sizeof(g->name), "%llu", (unsigned long long)id);
		return 1;
	}
	if (fzn_permit_target_body_text_view(t, &b) != SITU_OK || fzn_permit_text_name_text_len(b) == 0u
	    || fzn_permit_text_name_text_len(b) >= sizeof(g->name))
		return 0;
	memcpy(g->name, fzn_permit_text_name_text_ptr(b), fzn_permit_text_name_text_len(b));
	g->name[fzn_permit_text_name_text_len(b)] = '\0';
	return 1;
}

/* RIGHTS by their spelling, one of five (`node/permit.situ`'s `rights_word`):
 * r, w and x in order, w never without r. 0 for none of them. */
static unsigned rights_of(const uint8_t *word, uint32_t len)
{
	switch (fzn_permit_rights_word_which(word, len)) {
	case FZN_PERMIT_RIGHTS_WORD_R:
		return FZN_PERMIT_READ;
	case FZN_PERMIT_RIGHTS_WORD_RW:
		return FZN_PERMIT_READ | FZN_PERMIT_CHANGE;
	case FZN_PERMIT_RIGHTS_WORD_RX:
		return FZN_PERMIT_READ | FZN_PERMIT_RRPC;
	case FZN_PERMIT_RIGHTS_WORD_RWX:
		return FZN_PERMIT_READ | FZN_PERMIT_CHANGE | FZN_PERMIT_RRPC;
	case FZN_PERMIT_RIGHTS_WORD_X:
		return FZN_PERMIT_RRPC;
	default:
		return 0u;
	}
}

/* ONE GRANT of a view that validated, into `g`: 1, or 0 for one this
 * grammar does not take -- `any=r`, which is the events' alone. */
static int grant_of(situ_view_t v, struct grant *g)
{
	situ_view_t b, w, t;
	const uint8_t *rights;
	uint32_t rights_len;

	memset(g, 0, sizeof(*g));
	switch (fzn_permit_grant_kind_get(v)) {
	case 'a':
		/* ANY LOCAL USER, sec 883: a call alone, whose procedure is handed
		 * the caller and judges it. `r` and `w` reach fuzznet's own verbs,
		 * with no judge behind them, so those always name somebody. */
		{
			const uint8_t *word = NULL;
			uint32_t word_len = 0;

			if (fzn_permit_grant_body_anyone_ptr(v, &word, &word_len) != SITU_OK || word_len != 5u
			    || memcmp(word, "any=x", 5u) != 0)
				return 0;
		}
		g->anyone = 1;
		g->rights = FZN_PERMIT_RRPC;
		return 1;
	case 'l':
		/* `local:NAME` AND `local:@GROUP`, sec 904: a local user as a
		 * principal, the spelling every rule that names one takes. */
		if (fzn_permit_grant_body_local_view(v, &b) != SITU_OK || fzn_permit_local_grant_who_view(b, &w) != SITU_OK)
			return 0;
		if (fzn_permit_local_target_first_get(w) == '@') {
			g->group = 1;
			if (fzn_permit_local_target_body_group_view(w, &t) != SITU_OK
			    || fzn_permit_group_target_who_view(t, &t) != SITU_OK)
				return 0;
		} else if (fzn_permit_local_target_body_user_view(w, &t) != SITU_OK) {
			return 0;
		}
		rights = fzn_permit_local_grant_rights_ptr(b);
		rights_len = fzn_permit_local_grant_rights_len(b);
		break;
	case 'g':
		/* `user:` AND `group:` are the same two, as they were first written. */
		g->group = 1;
		if (fzn_permit_grant_body_group_view(v, &b) != SITU_OK || fzn_permit_group_grant_who_view(b, &t) != SITU_OK)
			return 0;
		rights = fzn_permit_group_grant_rights_ptr(b);
		rights_len = fzn_permit_group_grant_rights_len(b);
		break;
	case 'u':
		if (fzn_permit_grant_body_user_view(v, &b) != SITU_OK || fzn_permit_user_grant_who_view(b, &t) != SITU_OK)
			return 0;
		rights = fzn_permit_user_grant_rights_ptr(b);
		rights_len = fzn_permit_user_grant_rights_len(b);
		break;
	default:
		return 0;
	}
	g->rights = rights_of(rights, rights_len);
	return g->rights && target_of(t, g);
}

/* EACH GRANT IN `value`, to `each`, read through node/permit.situ's code
 * (sec 1415); 0 when the value is no permit. Spaces after the last grant
 * are trimmed here, as situ's design leaves them (the run would ask for one
 * more grant there); that the grants reach the value's end is situ's since
 * b1b05486 (sec 1420), its run refusing what is left after the last one. */
static int walk(const uint8_t *value, size_t len, int (*each)(void *, const struct grant *),
                void *ctx, int *any)
{
	situ_msg_t m;
	situ_view_t p, v;
	uint32_t i, count;
	struct grant g;

	*any = 0;
	while (len && value[len - 1u] == ' ')
		len--;
	if (len == 0u)
		return 1;
	if (len > UINT32_MAX)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)value, (uint32_t)len);
	if (fzn_permit_permit_view(&m, 0u, (uint32_t)len, &p) != SITU_OK || fzn_permit_permit_validate(p) != SITU_OK)
		return 0;
	count = fzn_permit_permit_grants_count(p);
	for (i = 0; i < count; i++)
		if (fzn_permit_permit_grants_at(p, i, &v) != SITU_OK || !grant_of(v, &g))
			return 0;
	for (i = 0; i < count; i++) {
		(void)fzn_permit_permit_grants_at(p, i, &v);
		(void)grant_of(v, &g);
		*any = 1;
		if (each && each(ctx, &g))
			return 1;
	}
	return 1;
}

const char *fzn_node_permit_check(const uint8_t *value, size_t len)
{
	int any = 0;

	if (!value || !walk(value, len, NULL, NULL, &any))
		return "grants are group:NAME=r, user:NAME=rwx -- r, w, x in order, w never without r "
		       "-- or #ID for a NAME, or any=x, apart by spaces";
	return any ? NULL : "no grant";
}

struct asking {
	const fzn_peer_t *peer;
	unsigned right;
	int allowed;
};

/* 1 when `g` names `peer` and gives the right asked. */
static int matches(void *ctx, const struct grant *g)
{
	struct asking *a = ctx;
	size_t i;

	if ((g->rights & a->right) != a->right)
		return 0;
	if (g->anyone) {
		a->allowed = 1;
		return 1;
	}
	if (!g->group) {
		uid_t uid;

		if (g->numeric) {
			uid = (uid_t)strtoul(g->name, NULL, 10);
		} else {
			struct passwd pw, *found = NULL;
			char buf[1024];

			if (getpwnam_r(g->name, &pw, buf, sizeof(buf), &found) != 0 || !found)
				return 0;
			uid = found->pw_uid;
		}
		if ((uint32_t)uid == a->peer->uid)
			a->allowed = 1;
	} else {
		gid_t gid;

		if (g->numeric) {
			gid = (gid_t)strtoul(g->name, NULL, 10);
		} else {
			struct group gr, *found = NULL;
			char buf[4096];

			if (getgrnam_r(g->name, &gr, buf, sizeof(buf), &found) != 0 || !found)
				return 0;
			gid = found->gr_gid;
		}
		if ((uint32_t)gid == a->peer->primary_gid)
			a->allowed = 1;
		for (i = 0; !a->allowed && a->peer->groups_known && i < a->peer->group_count; i++)
			if (a->peer->groups[i] == (uint32_t)gid)
				a->allowed = 1;
	}
	return a->allowed;
}

int fzn_node_permit_allows(const uint8_t *value, size_t len, const fzn_peer_t *peer,
                           unsigned right)
{
	struct asking a;
	int any = 0;

	if (!value || !peer
	    || (right != FZN_PERMIT_READ && right != FZN_PERMIT_CHANGE && right != FZN_PERMIT_RRPC))
		return 0;
	a.peer = peer;
	a.right = right;
	a.allowed = 0;
	/* A VALUE THAT DOES NOT PARSE GRANTS NOTHING, not its first half. */
	if (fzn_node_permit_check(value, len))
		return 0;
	(void)walk(value, len, matches, &a, &any);
	return a.allowed;
}

/* EACH WORD OF `value`, to `each`, until it says stop: what it said. */
static int each_word(const uint8_t *value, size_t len,
                     int (*each)(void *ctx, const uint8_t *word, size_t n), void *ctx)
{
	size_t at = 0;

	while (at < len) {
		size_t start;
		int said;

		while (at < len && value[at] == ' ')
			at++;
		if (at == len)
			break;
		start = at;
		while (at < len && value[at] != ' ')
			at++;
		if ((said = each(ctx, value + start, at - start)) != 0)
			return said;
	}
	return 0;
}

static int is_everyone(const uint8_t *word, size_t n)
{
	return n == sizeof(EVERYONE_HEARS) - 1u && memcmp(word, EVERYONE_HEARS, n) == 0;
}

struct hearing {
	const fzn_peer_t *peer;
	size_t words;
};

/* -1 AT THE FIRST WORD THAT IS NO GRANT. */
static int word_checks(void *ctx, const uint8_t *word, size_t n)
{
	((struct hearing *)ctx)->words++;
	return is_everyone(word, n) || !fzn_node_permit_check(word, n) ? 0 : -1;
}

/* 1 AT THE FIRST WORD THAT LETS THE CALLER HEAR. */
static int word_lets_in(void *ctx, const uint8_t *word, size_t n)
{
	return is_everyone(word, n)
	       || fzn_node_permit_allows(word, n, ((struct hearing *)ctx)->peer, FZN_PERMIT_READ);
}

const char *fzn_node_permit_events_check(const uint8_t *value, size_t len)
{
	struct hearing h;

	h.peer = NULL;
	h.words = 0;
	if (!value || each_word(value, len, word_checks, &h) != 0)
		return "grants are local:NAME=r or local:@GROUP=r, or #ID for a NAME, or any=r for every "
		       "local user, apart by spaces";
	return h.words ? NULL : "no grant";
}

int fzn_node_permit_hears(const uint8_t *value, size_t len, const fzn_peer_t *peer)
{
	struct hearing h;

	h.peer = peer;
	h.words = 0;
	if (!peer || fzn_node_permit_events_check(value, len))
		return 0;
	return each_word(value, len, word_lets_in, &h) == 1;
}

/* ---- who may call from another host, sec 921 -------------------------------- */

#define REMOTE_HOST_WORD "host:"
#define REMOTE_HOST_WORD_LEN 5u

static int hex_value(uint8_t c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	return -1;
}

static int word_is(const uint8_t *word, size_t n, const char *name)
{
	return n == strlen(name) && memcmp(word, name, n) == 0;
}

/* `word` as a key, when it is `host:HEX`. */
static int host_word(const uint8_t *word, size_t n, uint8_t key[FZN_PUBKEY_LEN])
{
	size_t i;

	if (n != REMOTE_HOST_WORD_LEN + 2u * FZN_PUBKEY_LEN
	    || memcmp(word, REMOTE_HOST_WORD, REMOTE_HOST_WORD_LEN) != 0)
		return 0;
	for (i = 0; i < FZN_PUBKEY_LEN; i++) {
		int hi = hex_value(word[REMOTE_HOST_WORD_LEN + 2u * i]);
		int lo = hex_value(word[REMOTE_HOST_WORD_LEN + 2u * i + 1u]);

		if (hi < 0 || lo < 0)
			return 0;
		key[i] = (uint8_t)((hi << 4) | lo);
	}
	return 1;
}

const char *fzn_node_remote_permit_check(const uint8_t *value, size_t len)
{
	static const char *const SHAPE =
	        "a rule is member, admin, root, host:HEX or none, apart by spaces";
	static const char *const ALONE = "none stands alone";
	uint32_t ids[4], i, rules, words;
	size_t said = 0, k;
	situ_msg_t m;
	situ_view_t p, r;

	/* THROUGH SITU'S CODE, sec 1440: the grammar is node/permit.situ's;
	 * a value ending in a space, which it does not state, is refused here,
	 * as the hand check it replaced did (node/test/remote_permit_ref.h). */
	if (!value || !len || len > UINT32_MAX || value[len - 1u] == ' ')
		return SHAPE;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)value, (uint32_t)len);
	if (fzn_permit_remote_permit_view(&m, 0u, (uint32_t)len, &p) != SITU_OK)
		return SHAPE;
	if (fzn_permit_remote_permit_validate(p) == SITU_OK)
		return NULL;
	/* "NONE STANDS ALONE" only when every word is one: the words it
	 * answered before, named for what is wrong. Every word, so the rules
	 * read are as many as the words -- a word that does not even frame as
	 * a rule ends the run short of it. */
	rules = fzn_permit_remote_permit_rules_count(p);
	for (k = 0, words = 1u; k < len; k++)
		words += value[k] == ' ';
	if (rules != words)
		return SHAPE;
	for (i = 0; i < rules; i++)
		if (fzn_permit_remote_permit_rules_at(p, i, &r) != SITU_OK || fzn_permit_rule_validate(r) != SITU_OK)
			return SHAPE;
	fzn_permit_remote_permit_messages(p, ids, sizeof(ids) / sizeof(ids[0]), &said);
	for (k = 0; k < said && k < sizeof(ids) / sizeof(ids[0]); k++)
		if (ids[k] == FZN_PERMIT_REMOTE_PERMIT_NONE_ALONE_MSG)
			return ALONE;
	return SHAPE;
}

/* See permit.h. THROUGH SITU'S CODE, sec 1441: node/permit.situ's
 * group_list; a value ending in a space, which it does not state, is
 * refused here, as `member_check` refused it (node/test/group_list_ref.h). */
const char *fzn_node_group_list_check(const uint8_t *value, size_t len)
{
	static const char WHY[] = "group names of a-z, 0-9 and ._-, 1 to 32 bytes, apart by "
	                          "single spaces, none twice";
	situ_msg_t m;
	situ_view_t p;

	if (!value || !len || len > UINT32_MAX || value[len - 1u] == ' ')
		return WHY;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)value, (uint32_t)len);
	if (fzn_permit_group_list_view(&m, 0u, (uint32_t)len, &p) != SITU_OK
	    || fzn_permit_group_list_validate(p) != SITU_OK)
		return WHY;
	return NULL;
}

int fzn_node_remote_permit_allows(const uint8_t *value, size_t len,
                                  const uint8_t host[FZN_PUBKEY_LEN], fzn_setting_rank_t rank)
{
	uint8_t key[FZN_PUBKEY_LEN];
	size_t at = 0;

	if (!host || fzn_node_remote_permit_check(value, len))
		return 0;
	while (at < len) {
		size_t n = 0;

		while (at + n < len && value[at + n] != ' ')
			n++;
		if (word_is(value + at, n, "member")
		    || (word_is(value + at, n, "admin") && rank >= FZN_SETTING_RANK_ADMIN)
		    || (word_is(value + at, n, "root") && rank >= FZN_SETTING_RANK_ROOT)
		    || (host_word(value + at, n, key) && memcmp(key, host, FZN_PUBKEY_LEN) == 0))
			return 1;
		at += n + 1u;
	}
	return 0;
}

/* ---- a visitor's grants, sec 1835 ---- */

/* A PRINCIPAL AS A WORD, `n` bytes with %XX for what a word cannot hold: 1
 * where it is one -- a source, a colon, a name -- and, `is` given, `*same` set
 * where it is that one. */
static int principal_word(const uint8_t *w, size_t n, const char *is, int *same)
{
	size_t i, at = 0, colon = 0;
	const size_t len = is ? strlen(is) : 0u;
	int alike = is != NULL;

	for (i = 0; i < n; i++, at++) {
		int c = w[i];

		if (c == '%') {
			const int hi = i + 2u < n ? fzn_hex_digit(w[i + 1u]) : -1;
			const int lo = hi >= 0 ? fzn_hex_digit(w[i + 2u]) : -1;

			if (lo < 0)
				return 0;
			c = hi * 16 + lo;
			i += 2u;
			if (c < 0x20 || c == 0x7f)
				return 0;
		} else if (c <= 0x20 || c == 0x7f) {
			return 0;
		}
		if (c == ':' && !colon)
			colon = at;
		if (at >= len || (uint8_t)(is ? is[at] : 0) != (uint8_t)c)
			alike = 0;
	}
	if (same && alike && at == len)
		*same = 1;
	return colon != 0u && colon + 1u < at;
}

/* r, w AND x IN ORDER, w never without r, as a local permit's are: the bits, or
 * 0 for any other word. */
static unsigned visit_rights(const uint8_t *w, size_t n)
{
	static const struct {
		const char *word;
		unsigned rights;
	} WORDS[] = { { "r", FZN_PERMIT_READ },
		      { "rw", FZN_PERMIT_READ | FZN_PERMIT_CHANGE },
		      { "x", FZN_PERMIT_RRPC },
		      { "rx", FZN_PERMIT_READ | FZN_PERMIT_RRPC },
		      { "rwx", FZN_PERMIT_READ | FZN_PERMIT_CHANGE | FZN_PERMIT_RRPC } };
	size_t i;

	for (i = 0; i < sizeof(WORDS) / sizeof(WORDS[0]); i++)
		if (strlen(WORDS[i].word) == n && !memcmp(WORDS[i].word, w, n))
			return WORDS[i].rights;
	return 0;
}

/* EVERY WORD OF `value` read as a grant, or for `admins` as a principal alone:
 * 1 where each is one, with what they give `principal` in `*given` -- its rights,
 * or 1 for an admin. */
static int visit_walk(const uint8_t *value, size_t len, int admins, const char *principal, unsigned *given)
{
	size_t at, end;

	if (!value || !len)
		return 0;
	for (at = 0; at < len; at = end + 1u) {
		size_t name;
		unsigned rights = 0;
		int same = 0;

		for (end = at; end < len && value[end] != ' '; end++)
			;
		if (end == at || end + 1u == len)
			return 0;
		name = end;
		if (!admins) {
			while (name > at && value[name - 1u] != '=')
				name--;
			if (name == at)
				return 0;
			rights = visit_rights(value + name, end - name);
			if (!rights)
				return 0;
			name--;
		}
		if (!admins && name - at == 3u && !memcmp(value + at, "any", 3u))
			same = 1;
		else if (!principal_word(value + at, name - at, principal, &same))
			return 0;
		if (same)
			*given |= admins ? 1u : rights;
	}
	return 1;
}

int fzn_node_visit_subject_ok(const char *subject, size_t n, int change)
{
	static const struct {
		const char *word;
		int change;
	} THESE[] = { { "object", 1 }, { "login", 1 },	  { "visitor", 1 }, { "hostup", 0 },  { "alarm", 0 },
		      { "sibling", 0 }, { "leg", 0 }, { "transfer", 0 }, { "version", 0 },
		      /* HOW HARD THIS MACHINE WORKS, sec 2053: read, and nothing to change. */
		      { "load", 0 } };
	size_t i;

	for (i = 0; i < sizeof(THESE) / sizeof(THESE[0]); i++)
		if (strlen(THESE[i].word) == n && !memcmp(THESE[i].word, subject, n))
			return !change || THESE[i].change;
	return 0;
}

const char *fzn_node_visit_permit_check(const uint8_t *value, size_t len)
{
	unsigned given = 0;

	return visit_walk(value, len, 0, NULL, &given)
	               ? NULL
	               : "grants are PRINCIPAL=r, rw, x, rx or rwx, as login:alice=rw, or any=r, apart by single spaces";
}

const char *fzn_node_visit_admin_check(const uint8_t *value, size_t len)
{
	unsigned given = 0;

	return visit_walk(value, len, 1, NULL, &given) ? NULL : "principals, as login:alice, apart by single spaces";
}

unsigned fzn_node_visit_permit_rights(const uint8_t *value, size_t len, const char *principal)
{
	unsigned given = 0;

	return principal && visit_walk(value, len, 0, principal, &given) ? given : 0u;
}

int fzn_node_visit_permit_allows(const uint8_t *value, size_t len, const char *principal, unsigned right)
{
	return (right == FZN_PERMIT_READ || right == FZN_PERMIT_CHANGE || right == FZN_PERMIT_RRPC)
	       && (fzn_node_visit_permit_rights(value, len, principal) & right) != 0u;
}

int fzn_node_visit_admin_is(const uint8_t *value, size_t len, const char *principal)
{
	unsigned given = 0;

	return principal && visit_walk(value, len, 1, principal, &given) && given != 0u;
}

size_t fzn_node_visit_without(const uint8_t *value, size_t len, int admins, const char *principal, uint8_t *out)
{
	unsigned given = 0;
	size_t at, end, n = 0;

	if (!out || !principal || !visit_walk(value, len, admins, principal, &given))
		return 0;
	for (at = 0; at < len; at = end + 1u) {
		size_t name;
		int same = 0;

		for (end = at; end < len && value[end] != ' '; end++)
			;
		for (name = end; !admins && value[name - 1u] != '='; name--)
			;
		name -= admins ? 0u : 1u;
		if ((admins || name - at != 3u || memcmp(value + at, "any", 3u) != 0)
		    && principal_word(value + at, name - at, principal, &same) && same)
			continue;
		if (n)
			out[n++] = ' ';
		memmove(out + n, value + at, end - at);
		n += end - at;
	}
	return n;
}
