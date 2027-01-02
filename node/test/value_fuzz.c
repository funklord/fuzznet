/*
 * A fuzz harness for what this host reads of another of the user's own devices, or
 * of one of theirs that is lost, beside `estate_fuzz`, sec 2430: the values
 * of settings that have a shape of their own, and how loaded a machine is.
 *
 * THE PROPERTIES: what reads, where this host can write it too, is written to what
 * reads as the same; a name handed on lies in the value; and a rule for who may
 * visit is never written back as one that gives something else.
 */
#include "../load_watch.h"
#include "../named.h"
#include "../ring_held.h"
#include "../rule.h"
#include "../schema.h"
#include "../secret.h"
#include "../wake_words.h"
#include "../../wire/status.h"
#include "../../wire/test/fuzz_drive.h"

enum { RULE, MEMBER, HELD, HOURS, AWAY, PERSON, NAMED, SECRET, WAKE, LOAD, STATUS, FUZZ_KINDS_N };
#define FUZZ_KINDS 11u
_Static_assert(FUZZ_KINDS == (unsigned)FUZZ_KINDS_N, "every reader has its name");
static const char *const fuzz_kind[FUZZ_KINDS] = { "rule", "member", "held", "hours", "away", "person", "named", "secret",
	"wake", "load", "status" };

static void within(const uint8_t *in, size_t len, const uint8_t *p, size_t n)
{
	if (n && (p < in || (size_t)(p - in) > len || n > len - (size_t)(p - in)))
		fuzz_fail("what is handed on lies outside the value");
}

static void rule(const uint8_t *in, size_t len)
{
	static char out[4096];
	fzn_rule_t a, b;
	size_t n;

	memset(&a, 0, sizeof(a));
	memset(&b, 0, sizeof(b));
	(void)fzn_rule_default_read(in, len);
	if (fzn_rule_read(in, len, &a))
		return;
	fuzz_took();
	n = fzn_rule_write(&a, out, sizeof(out));
	if (!n || fzn_rule_read((const uint8_t *)out, n, &b) || a.level != b.level || a.denies != b.denies || a.still != b.still
	    || a.until_s != b.until_s || a.machine_count != b.machine_count || strcmp(a.what, b.what) != 0 || strcmp(a.who, b.who) != 0
	    || memcmp(a.machines, b.machines, a.machine_count * sizeof(a.machines[0])) != 0)
		fuzz_fail("a rule is written back as another");
}

static void member(const uint8_t *in, size_t len)
{
	char group[FZN_RULE_GROUP_MAX + 1u], who[FZN_AUTH_PRINCIPAL_MAX + 1u];

	if (fzn_rule_member_read(in, len, group, who))
		return;
	fuzz_took();
	if (strlen(group) > FZN_RULE_GROUP_MAX || !fzn_rule_group_name_ok(group, strlen(group)) || !who[0])
		fuzz_fail("a member of no group, or nobody, is read");
}

static void held(const uint8_t *in, size_t len)
{
	char out[96];
	fzn_ring_held_t a, b;
	size_t n;

	if (!fzn_ring_held_read(in, len, &a))
		return;
	fuzz_took();
	n = fzn_ring_held_write(&a, out, sizeof(out));
	if (!n || !fzn_ring_held_read((const uint8_t *)out, n, &b) || a.barred != b.barred || a.step != b.step
	    || a.until_s != b.until_s || a.said_ms != b.said_ms)
		fuzz_fail("who may ring is written back as another");
}

static void hours(const uint8_t *in, size_t len)
{
	char out[FZN_NODE_HOURS_LEN];
	fzn_node_hours_t a, b;
	uint32_t left = 0, since = 0, next = 0;
	uint64_t until, span;
	size_t n;
	unsigned k;

	if (fzn_node_mute_read(in, len, &until, &span) >= 0)
		fuzz_took();
	(void)fzn_node_mute_stands(in, len, 1000u, &until);
	if (fzn_node_hours_read(in, len, &a) != 1)
		return;
	fuzz_took();
	n = fzn_node_hours_write(out, &a);
	if (!n || fzn_node_hours_read((const uint8_t *)out, n, &b) != 1 || a.from != b.from || a.to != b.to || a.days != b.days)
		fuzz_fail("quiet hours are written back as others");
	for (k = 0; k < 7u; k++)
		if (fzn_node_hours_stand(&a, k, 43200u, &left, &since, &next) && (!left || left > 7u * 86400u))
			fuzz_fail("quiet hours end now, or never");
}

static void away(const uint8_t *in, size_t len)
{
	char out[FZN_NODE_AWAY_LEN];
	uint8_t key[FZN_PUBKEY_LEN], again[FZN_PUBKEY_LEN];
	uint64_t at = 0, after = 0, at2 = 0, after2 = 0;
	const int is = fzn_node_away_read(in, len, &at, &after, key);
	size_t n;

	if (is < 0)
		return;
	fuzz_took();
	n = fzn_node_away_write(out, at, after, is ? key : NULL);
	if (!n || fzn_node_away_read((const uint8_t *)out, n, &at2, &after2, again) != is || at != at2
	    || (is && (after != after2 || memcmp(key, again, sizeof(key)) != 0)))
		fuzz_fail("a conversation put away is written back as another");
}

static void person(const uint8_t *in, size_t len)
{
	uint8_t key[FZN_PUBKEY_LEN];
	const uint8_t *name = NULL;
	size_t n = 0;
	uint64_t until;

	if (fzn_node_picture_word_read(in, len, key) || fzn_node_refused_read(in, len, &until))
		fuzz_took();
	(void)fzn_node_refused_covers(in, len, 1000u, 1);
	if (fzn_node_blocked_read(in, len, key, &name, &n) == 1) {
		fuzz_took();
		within(in, len, name, n);
	}
	if (fzn_node_name_word_read(in, len, &name, &n)) {
		fuzz_took();
		within(in, len, name, n);
	}
}

static void named(const uint8_t *in, size_t len)
{
	static char out[512];
	fzn_named_t a, b;
	size_t n;

	if (!fzn_named_parse(in, len, &a))
		return;
	fuzz_took();
	n = fzn_named_format(&a, out, sizeof(out));
	if (!n || !fzn_named_parse((const uint8_t *)out, n, &b) || memcmp(a.sha256, b.sha256, sizeof(a.sha256)) != 0
	    || a.length != b.length || strlen(a.ref) != strlen(b.ref))
		fuzz_fail("a named file is written back as another");
}

static void secret(const uint8_t *in, size_t len)
{
	char out[FZN_SECRET_PARAMS_LEN];
	uint8_t salt[FZN_SECRET_SALT_LEN];
	uint32_t steps = 0;
	size_t n;

	if (!fzn_secret_params_read(in, len, salt, &steps))
		return;
	fuzz_took();
	n = fzn_secret_params_write(salt, steps, out);
	if (n != len || memcmp(out, in, n) != 0)
		fuzz_fail("a secret's steps have two spellings");
}

static void wake(const uint8_t *in, size_t len)
{
	fzn_wake_t w;

	if (fzn_wake_parse(in, len, &w))
		fuzz_took();
}

static void load(const uint8_t *in, size_t len)
{
	static uint8_t out[FZN_LOAD_WATCH_LEN];
	fzn_load_host_t h;
	unsigned every = 0, for_s = 0;

	memset(&h, 0, sizeof(h));
	if (fzn_load_host_said(&h, in, len, 1000u) != fzn_load_sample_ok(in, len))
		fuzz_fail("how loaded a machine is, is kept and is none, or is not kept");
	if (h.sample_len) {
		fuzz_took();
		if (h.sample_len != len || memcmp(h.sample, in, len) != 0)
			fuzz_fail("how loaded a machine is, is kept as another");
	}
	free(h.sample);
	if (fzn_load_watch_read(in, len, &every, &for_s)) {
		fuzz_took();
		if (fzn_load_watch_write(every, for_s, out, sizeof(out)) != len || memcmp(out, in, len) != 0)
			fuzz_fail("an asking for a machine's load has two spellings");
	}
}

static void status(const uint8_t *in, size_t len)
{
	fzn_status_t code;
	const uint8_t *why = NULL;
	size_t n = 0;

	if (!fzn_status_read(in, len, &code, &why, &n))
		return;
	fuzz_took();
	within(in, len, why, n);
}

static void fuzz_one(const uint8_t *in, size_t len)
{
	static void (*const READ[FUZZ_KINDS])(const uint8_t *in, size_t len) = { rule, member, held, hours, away, person, named,
		secret, wake, load, status };

	READ[in[0] % FUZZ_KINDS](in + 1, len - 1u);
}

/* ---- the whole values ------------------------------------------------------------ */

#define KEY_HEX "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

static size_t fuzz_seed(unsigned which, uint8_t *out, size_t cap)
{
	static const struct {
		uint8_t kind;
		const char *value;
	} VALUES[] = {
		{ RULE, "use who login:al" },
		{ RULE, "allow" },
		{ MEMBER, "family login:al" },
		{ HELD, "refused 2 1700000000 1700000000000" },
		{ HELD, "barred 1700000000000" },
		{ HOURS, "22:00-07:00 mtwtf--" },
		{ HOURS, "until 1700000000 for 3600" },
		{ PERSON, "called carol" },
		{ PERSON, "until 1700000000 known" },
		{ PERSON, KEY_HEX },
		{ PERSON, KEY_HEX " carol" },
		{ WAKE, "lan aa:bb:cc:dd:ee:ff 192.0.2.7:9" },
	};
	static fzn_machine_load_t now;
	static const uint8_t KEY[FZN_PUBKEY_LEN] = { 1 }, SALT[FZN_SECRET_SALT_LEN] = { 2 };
	fzn_named_t n;
	fzn_rule_t r;
	char *const text = (char *)out + 1;
	size_t len = 0;

	cap--;
	if (which < sizeof(VALUES) / sizeof(VALUES[0])) {
		out[0] = VALUES[which].kind;
		len = strlen(VALUES[which].value);
		memcpy(text, VALUES[which].value, len);
		if (which > 1u)
			return 1u + len;
	}
	switch (which) {
	case 0:
	case 1:
		memset(&r, 0, sizeof(r));
		r.level = which ? FZN_RULE_NOTHING : FZN_RULE_USE;
		r.denies = which == 1u;
		strcpy(r.what, which ? "" : "printer");
		strcpy(r.machines[0], "0123456789abcdef");
		r.machine_count = which ? 0u : 1u;
		r.until_s = which ? 0u : 1900000000u;
		strcpy(r.who, "login:al");
		len = fzn_rule_write(&r, text, cap);
		break;
	case 12: out[0] = AWAY; len = fzn_node_away_write(text, 1700000000000u, 5u, KEY); break;
	case 13: out[0] = AWAY; len = fzn_node_away_write(text, 1700000000000u, 0u, NULL); break;
	case 14:
		out[0] = NAMED;
		memset(&n, 0, sizeof(n));
		memset(n.ref, 'a', sizeof(n.ref) - 1u);
		n.length = 900u;
		len = fzn_named_format(&n, text, cap);
		break;
	case 15: out[0] = SECRET; len = fzn_secret_params_write(SALT, 3u, text); break;
	case 16: out[0] = LOAD; len = fzn_load_sample_write(&now, out + 1, cap); break;
	case 17: out[0] = LOAD; len = fzn_load_watch_write(5u, 60u, out + 1, cap); break;
	case 18: out[0] = STATUS; len = fzn_status_write(out + 1, cap, FZN_STATUS_DENIED, "not now"); break;
	default: return 0;
	}
	if (!len) {
		fprintf(stderr, "the whole value %u cannot be written\n", which);
		exit(1);
	}
	return 1u + len;
}

#include "../../wire/test/fuzz_drive.h"
