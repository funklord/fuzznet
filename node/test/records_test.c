/* node records_test -- a host's records, sec 814: a record is a setting its
 * host signs about itself, kept a month at a time in the records kind of
 * the buckets; filed only as its setter signed it and where it belongs;
 * written and listed by the local verbs. A stub signature keyed by a key's
 * first byte, as contact_devices_test's, since which key signed is what is
 * tested. */

#define _POSIX_C_SOURCE 200809L /* mkdtemp */

#include "../records.h"
#include "../objects.h"
#include "../objects_binary.h"
#include "../hostup.h"
#include "../wake.h"
#include "../alarms.h"
#include "../named.h"
#include "../../state/setting.h"
#include "../../messages/line.h"
#include "../../log/retain.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int failures;
static int checks;

#define CHECK(cond, what)                                                                      \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL records_test.c:%d: %s\n", __LINE__, what);      \
		}                                                                              \
	} while (0)

static void mac(uint8_t out[FZN_SIG_LEN], uint8_t key, const uint8_t *msg, size_t len)
{
	uint64_t h = 0xcbf29ce484222325ull ^ key;
	size_t i;

	for (i = 0; i < len; i++)
		h = (h ^ msg[i]) * 0x100000001b3ull;
	for (i = 0; i < FZN_SIG_LEN; i++) {
		h = (h ^ (uint64_t)i) * 0x100000001b3ull;
		out[i] = (uint8_t)(h >> 56);
	}
}

static uint8_t signing_as;

static int stub_sign(void *ctx, uint8_t sig[FZN_SIG_LEN], const uint8_t *msg, size_t len)
{
	(void)ctx;
	mac(sig, signing_as, msg, len);
	return 1;
}

static int stub_verify(void *ctx, const uint8_t pk[FZN_PUBKEY_LEN], const uint8_t *msg, size_t len,
                       const uint8_t sig[FZN_SIG_LEN])
{
	uint8_t want[FZN_SIG_LEN];

	(void)ctx;
	mac(want, pk[0], msg, len);
	return memcmp(want, sig, FZN_SIG_LEN) == 0;
}

static const fzn_sign_ops_t SIGN = { stub_verify, stub_sign, NULL };

static int mix_hash(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
	uint64_t h = 0x84222325cbf29ce4ull;
	size_t i;

	(void)ctx;
	for (i = 0; i < in_len; i++)
		h = (h ^ in[i]) * 0x100000001b3ull;
	for (i = 0; i < out_len; i++) {
		h = (h ^ (uint64_t)i) * 0x100000001b3ull;
		out[i] = (uint8_t)(h >> 40);
	}
	return 1;
}

static const fzn_hash_ops_t HASH = { mix_hash, NULL };

/* ---- a store per node ---------------------------------------------------- */

#define ROWS 400

struct row {
	int used;
	fzn_persist_slot_t slot;
	uint8_t subject[FZN_PUBKEY_LEN];
	uint8_t bytes[FZN_BUCKETS_ITEM_MAX + 64u];
	size_t len;
};

struct mem {
	struct row rows[ROWS];
	/* The save that fails, counting from 1; 0 for none. */
	int fail_at, saves;
};

static struct row *row_of(struct mem *m, fzn_persist_slot_t slot, const uint8_t *subject, int make)
{
	int i, free_one = -1;

	for (i = 0; i < ROWS; i++) {
		if (!m->rows[i].used) {
			if (free_one < 0)
				free_one = i;
			continue;
		}
		if (m->rows[i].slot == slot && memcmp(m->rows[i].subject, subject, FZN_PUBKEY_LEN) == 0)
			return &m->rows[i];
	}
	if (!make || free_one < 0)
		return NULL;
	m->rows[free_one].used = 1;
	m->rows[free_one].slot = slot;
	memcpy(m->rows[free_one].subject, subject, FZN_PUBKEY_LEN);
	return &m->rows[free_one];
}

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                    size_t cap, size_t *len)
{
	struct row *r = row_of((struct mem *)ctx, slot, subject, 0);

	if (!r || r->len > cap)
		return 0;
	memcpy(out, r->bytes, r->len);
	*len = r->len;
	return 1;
}

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                    const uint8_t *bytes, size_t len)
{
	struct mem *m = (struct mem *)ctx;
	struct row *r;

	if (m->fail_at && ++m->saves == m->fail_at)
		return 0;
	r = row_of(m, slot, subject, 1);
	if (!r || len > sizeof(r->bytes))
		return 0;
	memcpy(r->bytes, bytes, len);
	r->len = len;
	return 1;
}

static int mem_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max, size_t *count)
{
	struct mem *m = (struct mem *)ctx;
	size_t n = 0;
	int i;

	for (i = 0; i < ROWS; i++)
		if (m->rows[i].used && m->rows[i].slot == slot) {
			if (n >= max)
				return 0;
			memcpy(out + n * FZN_PUBKEY_LEN, m->rows[i].subject, FZN_PUBKEY_LEN);
			n++;
		}
	*count = n;
	return 1;
}

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	struct row *r = row_of((struct mem *)ctx, slot, subject, 0);

	if (r)
		memset(r, 0, sizeof(*r));
	return 1;
}


/* ---- the cases ------------------------------------------------------------ */

static struct mem node;
static const fzn_persist_ops_t STORE = { mem_load, mem_save, mem_list, mem_remove, &node, NULL, NULL };
static const fzn_buckets_t B = { &STORE, &HASH };
static fzn_node_identity_t me;
static uint64_t clock_ms = 1793500000000ull; /* 2026-11 */

static uint64_t now_ms(void)
{
	return clock_ms;
}

static char reply[2048];

static size_t said(const fzn_node_records_t *nr, fzn_origin_t origin, const char *line)
{
	fzn_request_t req;

	memset(reply, 0, sizeof(reply));
	if (!fzn_vocabulary_split((const uint8_t *)line, strlen(line), &req))
		return 0;
	return fzn_node_records_local((void *)nr, origin, &req, reply, sizeof(reply));
}

static int replied(const char *start)
{
	return strncmp(reply, start, strlen(start)) == 0;
}

/* A record `by` signs about `about`, at `at` ms, into `out`. */
static size_t a_record(uint8_t *out, uint8_t by, uint8_t about, fzn_scope_t scope, uint64_t at,
                       const char *key, const char *value)
{
	uint8_t setter[FZN_PUBKEY_LEN], subject[FZN_PUBKEY_LEN];
	size_t len = 0;

	memset(setter, by, sizeof(setter));
	memset(subject, about, sizeof(subject));
	signing_as = by;
	if (fzn_setting_issue_ranked(setter, &SIGN, scope, subject, at, (const uint8_t *)key,
	                             strlen(key), 1, (const uint8_t *)value, strlen(value),
	                             FZN_SETTING_RANK_HOST, out, &len)
	    != FZN_SETTING_OK)
		return 0;
	return len;
}

static void test_a_record_filed(void)
{
	fzn_node_records_t nr = { &B, &SIGN, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
	uint8_t item[FZN_SETTING_MAX], subject[FZN_PUBKEY_LEN], other[FZN_PUBKEY_LEN];
	uint32_t month = 0, at = fzn_message_epoch_of(clock_ms);
	size_t len;
	fzn_bucket_t bucket;

	memset(&node, 0, sizeof(node));
	memset(other, 0x33, sizeof(other));
	len = a_record(item, 0x22, 0x22, FZN_SCOPE_HOST, clock_ms, "seen/wlan0/aa-bb", "1");
	CHECK(len && fzn_node_records_place(&nr, item, len, subject, &month, NULL)
	              && subject[0] == 0x22 && month == at,
	      "a host's record of itself was not placed under it, in its month");
	CHECK(fzn_node_records_file(&nr, subject, month, item, len) == FZN_NODE_APPLY_APPLIED
	              && fzn_buckets_bucket(&B, FZN_BUCKETS_RECORDS, subject, month, &bucket)
	                         == FZN_BUCKETS_OK
	              && bucket.count == 1u,
	      "a record was not filed into its bucket");
	CHECK(fzn_node_records_file(&nr, subject, month, item, len) == FZN_NODE_APPLY_APPLIED
	              && fzn_buckets_bucket(&B, FZN_BUCKETS_RECORDS, subject, month, &bucket)
	                         == FZN_BUCKETS_OK
	              && bucket.count == 1u,
	      "a record filed twice was counted twice");

	/* WHERE IT DOES NOT BELONG: another host's bucket, another month. */
	CHECK(fzn_node_records_file(&nr, other, month, item, len) == FZN_NODE_APPLY_REFUSED
	              && fzn_node_records_file(&nr, subject, month + 1u, item, len)
	                         == FZN_NODE_APPLY_REFUSED,
	      "a record was filed under another host, or another month");
	/* NOT A RECORD: about another host, estate-scoped, or changed. */
	len = a_record(item, 0x22, 0x33, FZN_SCOPE_HOST, clock_ms, "seen/x", "1");
	CHECK(len && !fzn_node_records_place(&nr, item, len, subject, &month, NULL)
	              && fzn_node_records_file(&nr, subject, at, item, len) == FZN_NODE_APPLY_REFUSED,
	      "a host's word about another host was taken as a record");
	len = a_record(item, 0x22, 0x22, FZN_SCOPE_ESTATE, clock_ms, "seen/x", "1");
	CHECK(len && !fzn_node_records_place(&nr, item, len, subject, &month, NULL),
	      "an estate setting was taken as a record");
	len = a_record(item, 0x22, 0x22, FZN_SCOPE_HOST, clock_ms, "seen/x", "1");
	item[len - 1u] ^= 1u;
	memset(subject, 0x22, sizeof(subject));
	CHECK(fzn_node_records_file(&nr, subject, at, item, len) == FZN_NODE_APPLY_REFUSED,
	      "a record changed after signing was filed");
	/* A MONTH LET GO is not taken back. */
	item[len - 1u] ^= 1u;
	CHECK(fzn_buckets_drop(&B, FZN_BUCKETS_RECORDS, subject, at) == FZN_BUCKETS_OK
	              && fzn_node_records_file(&nr, subject, at, item, len) == FZN_NODE_APPLY_APPLIED
	              && fzn_buckets_bucket(&B, FZN_BUCKETS_RECORDS, subject, at, &bucket)
	                         == FZN_BUCKETS_OK
	              && bucket.count == 0u,
	      "a record of a month let go was taken back");
}

static void test_the_verbs(void)
{
	fzn_node_records_t nr = { &B, &SIGN, &me, now_ms, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
	char want[256];
	size_t i, shown = 0, rest = 0;
	int more = 0, more2 = 1;
	unsigned long long from = 0;

	memset(&node, 0, sizeof(node));
	memset(&me, 0, sizeof(me));
	memset(me.pubkey, 0x44, sizeof(me.pubkey));
	me.sign = &SIGN;
	signing_as = 0x44;

	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "add record seen/wlan0/aa-bb station%20one")
	              && replied("ok"),
	      "a record was not added");
	clock_ms += 1000u;
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "add record seen/wlan0/aa-bb station one")
	              && replied("ok"),
	      "the same key observed again was not added");
	(void)snprintf(want, sizeof(want), "ok 0 2 0 %s", "4444");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "list record self") && replied(want)
	              && strstr(reply, ",seen/wlan0/aa-bb,1793500000000,station%20one")
	              && strstr(reply, ",seen/wlan0/aa-bb,1793500001000,station%20one"),
	      "both records of one key were not listed, each with its time");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "list record") && replied("ok 0 2 0 "),
	      "every host's records were not listed");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER,
	           "list record 3333333333333333333333333333333333333333333333333333333333333333")
	              && replied("ok 0 0 0"),
	      "another host's records were listed for a host with none");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "list record self 1") && replied("ok 1 1 0 "),
	      "the listing from 1 was not the second record alone");
	CHECK(said(&nr, FZN_ORIGIN_LOCAL, "list record") && replied("denied")
	              && said(&nr, FZN_ORIGIN_LOCAL, "add record a/b 1") && replied("denied"),
	      "another user listed or added records");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "add record Bad:Key 1") && replied("malformed")
	              && said(&nr, FZN_ORIGIN_SAME_USER, "add record a/b") && replied("malformed")
	              && said(&nr, FZN_ORIGIN_SAME_USER, "list record self x") && replied("malformed"),
	      "a key out of shape, no value, or a FROM not a number was answered");
	/* TWENTY RECORDS, more than a reply holds: whole pages, MORE said. */
	for (i = 0; i < 20u; i++) {
		char line[64];

		clock_ms += 1000u;
		(void)snprintf(line, sizeof(line), "add record seen/eth0/host-%zu leased", i);
		(void)said(&nr, FZN_ORIGIN_SAME_USER, line);
	}
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "list record")
	              && sscanf(reply, "ok %llu %zu %d", &from, &shown, &more) == 3 && more == 1
	              && shown > 0u && shown < 22u && strlen(reply) <= FZN_REPLY_MAX,
	      "twenty-two records did not page, or a page outgrew a reply");
	{
		char line[64];

		(void)snprintf(line, sizeof(line), "list record %zu", shown);
		CHECK(said(&nr, FZN_ORIGIN_SAME_USER, line)
		              && sscanf(reply, "ok %llu %zu %d", &from, &rest, &more2) == 3,
		      "the second page was not answered");
	}
	CHECK(shown + rest <= 22u, "pages listed more records than were written");
	/* THE NEWEST OF A KEY, sec 816: of any host, of one, and none. */
	(void)snprintf(want, sizeof(want), "ok %s,seen/wlan0/aa-bb,1793500001000,station%%20one",
	               "4444444444444444444444444444444444444444444444444444444444444444");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "get record seen/wlan0/aa-bb") && replied(want)
	              && said(&nr, FZN_ORIGIN_SAME_USER, "get record seen/wlan0/aa-bb self")
	              && replied(want),
	      "the newest record of a key was not the later of its two");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "get record seen/none") && replied("ok absent")
	              && said(&nr, FZN_ORIGIN_SAME_USER,
	                      "get record seen/wlan0/aa-bb "
	                      "3333333333333333333333333333333333333333333333333333333333333333")
	              && replied("ok absent"),
	      "a key with no record, or a host with none of it, was not absent");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "get record") && replied("malformed")
	              && said(&nr, FZN_ORIGIN_SAME_USER, "get record a/b zz") && replied("malformed")
	              && said(&nr, FZN_ORIGIN_LOCAL, "get record a/b") && replied("denied"),
	      "get record with no key, a bad host, or another user's was answered");
	/* A NODE THAT ONLY KEEPS OTHERS' writes none. */
	nr.id = NULL;
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "add record a/b 1") && replied("unsupported"),
	      "a node with no writer added a record");
}

static fzn_retain_rule_t rule(const char *text)
{
	fzn_retain_rule_t r;

	memset(&r, 0, sizeof(r));
	(void)fzn_retain_parse(text, strlen(text), &r);
	return r;
}

/* Every record of `key` held, of any host. */
static size_t held_of(const fzn_node_records_t *nr, const char *key)
{
	char want[96];
	size_t n = 0;
	const char *at = reply;

	(void)said(nr, FZN_ORIGIN_SAME_USER, "list record");
	(void)snprintf(want, sizeof(want), ",%s,", key);
	while ((at = strstr(at, want)) != NULL) {
		n++;
		at++;
	}
	return n;
}

/* Every record under `prefix` held, of any host: one page's count, or
 * (size_t)-1 when it took more than one. */
static size_t held_under(const fzn_node_records_t *nr, const char *prefix)
{
	char line[128];
	unsigned long from = 0;
	size_t shown = 0;
	int more = 1;

	(void)snprintf(line, sizeof(line), "list record under %s", prefix);
	if (!said(nr, FZN_ORIGIN_SAME_USER, line)
	    || sscanf(reply, "ok %lu %zu %d", &from, &shown, &more) != 3 || more)
		return (size_t)-1;
	return shown;
}

/* HELD TO A WINDOW, sec 1049: with a rate gate, a key's few observations are
 * written at once, two more in the same instant are held -- `ok held`, said
 * once, the newest standing -- and a window on the newest is written. */
static unsigned record_helds;

static void on_record_held(const uint8_t *key, size_t key_len)
{
	(void)key;
	(void)key_len;
	record_helds++;
}

static void test_a_record_held_to_its_window(void)
{
	static fzn_rate_slot_t slots[8];
	static fzn_rate_t gate;
	fzn_node_records_t nr = { &B, &SIGN, &me, now_ms, NULL, NULL, NULL, &gate, on_record_held, NULL, NULL };
	char line[64];
	int i, now = 0;

	memset(me.pubkey, 0x44, sizeof(me.pubkey));
	me.sign = &SIGN;
	signing_as = 0x44;
	fzn_rate_init(&gate, slots, 8u);
	clock_ms += 3600000u;
	for (i = 0; i < 4; i++) {
		(void)snprintf(line, sizeof(line), "add record gate/temp %d", 20 + i);
		/* A MILLISECOND APART: a record is one version per key and time. */
		clock_ms += 1u;
		now += said(&nr, FZN_ORIGIN_SAME_USER, line) && strcmp(reply, "ok\n") == 0;
	}
	CHECK(now == 4 && held_under(&nr, "gate/temp") == 4u,
	      "a gated key's few quick observations were not each written");
	clock_ms += 1u;
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "add record gate/temp 30") && replied("ok held")
	              && (clock_ms += 1u)
	              && said(&nr, FZN_ORIGIN_SAME_USER, "add record gate/temp 31")
	              && replied("ok held") && held_under(&nr, "gate/temp") == 4u && record_helds == 1u,
	      "observations past a key's passes were written, or their holding said other than once");
	CHECK(fzn_node_records_due(&nr, clock_ms) == 0u && held_under(&nr, "gate/temp") == 4u,
	      "a held observation was written inside its window");
	clock_ms += FZN_NODE_RECORDS_EVERY_MS;
	(void)fzn_node_records_due(&nr, clock_ms);
	CHECK(held_under(&nr, "gate/temp") == 5u && strstr(reply, ",30 ") == NULL
	              && strstr(reply, ",31"),
	      "a window on, the newest held observation was not written, alone");
	CHECK(fzn_node_records_due(&nr, clock_ms + FZN_NODE_RECORDS_EVERY_MS) == 0u
	              && held_under(&nr, "gate/temp") == 5u,
	      "a held observation was written twice");
}

/* A WALK FOR A WEIGHING, sec 2138: how many, their bytes, and how often the series changed. */
static struct {
	size_t n, series, name_len;
	uint64_t bytes;
	uint8_t id[32], name[64];
} walked;

static int note_walked(void *ctx, const uint8_t id[32], const uint8_t *name, size_t name_len, uint64_t at_us, uint64_t bytes)
{
	(void)ctx;
	(void)at_us;
	if (!walked.n || memcmp(walked.id, id, 32u) != 0 || walked.name_len != name_len || memcmp(walked.name, name, name_len) != 0)
		walked.series++;
	memcpy(walked.id, id, 32u);
	memcpy(walked.name, name, name_len);
	walked.name_len = name_len;
	walked.n++;
	walked.bytes += bytes;
	return 1;
}

/* WHAT A TRIM LET GO, sec 2136: how often told, the bytes, and the last rule. */
static uint64_t gone_bytes;
static size_t gone_told;
static fzn_retain_rule_t gone_by;

static void note_gone(void *ctx, const fzn_retain_rule_t *by, uint64_t bytes)
{
	(void)ctx;
	gone_told++;
	gone_bytes += bytes;
	memset(&gone_by, 0, sizeof(gone_by));
	if (by)
		gone_by = *by;
}

/* TRIMMED BY THE RULES, sec 815. */
static void test_the_trim(void)
{
	fzn_node_records_t nr = { &B, &SIGN, &me, now_ms, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
	fzn_retain_rule_t rules[4];
	size_t gone = 0, i;
	uint8_t item[FZN_SETTING_MAX], other[FZN_PUBKEY_LEN];
	size_t len;

	memset(&node, 0, sizeof(node));
	memset(&me, 0, sizeof(me));
	memset(me.pubkey, 0x44, sizeof(me.pubkey));
	me.sign = &SIGN;
	memset(other, 0x55, sizeof(other));
	clock_ms = 1793500000000ull;
	signing_as = 0x44;
	/* FIVE OF ONE STATION, a second apart; two of another; and one lease. */
	for (i = 0; i < 5u; i++, clock_ms += 1000u)
		(void)said(&nr, FZN_ORIGIN_SAME_USER, "add record seen/wlan0/aa 1");
	for (i = 0; i < 2u; i++, clock_ms += 1000u)
		(void)said(&nr, FZN_ORIGIN_SAME_USER, "add record seen/wlan0/bb 1");
	(void)said(&nr, FZN_ORIGIN_SAME_USER, "add record lease/eth0/cc 1");
	/* AND ANOTHER HOST'S, the same station. */
	len = a_record(item, 0x55, 0x55, FZN_SCOPE_HOST, clock_ms, "seen/wlan0/aa", "1");
	CHECK(fzn_node_records_file(&nr, other, fzn_message_epoch_of(clock_ms), item, len)
	              == FZN_NODE_APPLY_APPLIED,
	      "fixture: another host's record of the same station");
	signing_as = 0x44;

	/* NO RULE, nothing goes. */
	CHECK(fzn_node_records_trim(&nr, NULL, 0, clock_ms, &gone) == FZN_NODE_RECORDS_OK
	              && gone == 0u && held_of(&nr, "seen/wlan0/aa") == 6u,
	      "with no rule, a record went");
	/* TOLD FOR A WEIGHING, sec 2138: nine records of four series -- aa of two hosts, bb, and the
	 * lease -- and the rule asked of each as the trim asks. */
	memset(&walked, 0, sizeof(walked));
	CHECK(fzn_node_records_held(&nr, note_walked, NULL) && walked.n == 9u && walked.series == 4u && walked.bytes >= 9u * 64u,
	      "every record held was not told once, each series together");
	{
		const fzn_retain_rule_t seen = rule("prune records text=seen/ count 2");
		const fzn_retain_rule_t theirs = rule("prune records source=5555555555555555555555555555555555555555555555555555555555555555 "
		                                      "count 2");

		CHECK(fzn_node_records_rule_reaches(&nr, &seen, other, (const uint8_t *)"seen/wlan0/aa", 13u)
		              && !fzn_node_records_rule_reaches(&nr, &seen, other, (const uint8_t *)"lease/eth0/cc", 13u)
		              && fzn_node_records_rule_reaches(&nr, &theirs, other, (const uint8_t *)"lease/eth0/cc", 13u)
		              && !fzn_node_records_rule_reaches(&nr, &theirs, (const uint8_t *)"................................",
		                                                (const uint8_t *)"lease/eth0/cc", 13u),
		      "a rule was said to reach a record the trim says it does not, or not one it does");
	}
	/* A COUNT, each key's newest per host: two of aa here stay, the other
	 * host's one stays, bb's two and the lease stay. */
	rules[0] = rule("prune records text=seen/ count 2");
	nr.on_gone = note_gone;
	gone_told = 0;
	gone_bytes = 0;
	CHECK(rules[0].data == FZN_RETAIN_RECORDS
	              && fzn_node_records_trim(&nr, rules, 1, clock_ms, &gone) == FZN_NODE_RECORDS_OK
	              && gone == 3u && held_of(&nr, "seen/wlan0/aa") == 3u
	              && held_of(&nr, "seen/wlan0/bb") == 2u && held_of(&nr, "lease/eth0/cc") == 1u,
	      "a count of 2 did not keep each key's newest two, per host");
	/* TOLD, sec 2136: each with its record's bytes, and the rule. All the records here are of
	 * one shape, as long as the other host's. */
	CHECK(gone_told == 3u && gone_bytes == 3u * len && gone_by.limit == FZN_RETAIN_COUNT,
	      "the three let go were not told with their bytes and the count that had them go");
	/* AN AGE, of one host's alone: this host's older than 2 s go -- aa's
	 * two at 4 s and 3 s -- and bb's at 2 s and 1 s, the lease and the
	 * other host's stay. */
	{
		char text[160];

		(void)snprintf(text, sizeof(text), "prune records source=%s age 2s",
		               "4444444444444444444444444444444444444444444444444444444444444444");
		rules[0] = rule(text);
	}
	CHECK(rules[0].has_source
	              && fzn_node_records_trim(&nr, rules, 1, clock_ms, &gone) == FZN_NODE_RECORDS_OK
	              && held_of(&nr, "seen/wlan0/aa") == 1u && held_of(&nr, "seen/wlan0/bb") == 2u
	              && held_of(&nr, "lease/eth0/cc") == 1u,
	      "an age of this host's did not take its old records alone, and leave the other "
	      "host's");
	/* A KEEP PROTECTS against a policy that drops. */
	rules[0] = rule("policy records drop");
	rules[1] = rule("keep records text=lease/ count 1");
	gone_told = 0;
	CHECK(rules[0].kind == FZN_RETAIN_POLICY && rules[1].kind == FZN_RETAIN_KEEP
	              && fzn_node_records_trim(&nr, rules, 2, clock_ms, &gone) == FZN_NODE_RECORDS_OK
	              && held_of(&nr, "lease/eth0/cc") == 1u && held_of(&nr, "seen/wlan0/bb") == 0u
	              && held_of(&nr, "seen/wlan0/aa") == 0u,
	      "a drop policy did not take what no keep held, or took what one did");
	CHECK(gone_told == gone && gone && gone_by.kind == FZN_RETAIN_POLICY,
	      "what the policy let go was not told as the policy's");
	nr.on_gone = NULL;
	/* A RECORD LET GO stays counted in its bucket, and reads as held to the
	 * reconcile, so no peer's copy is fetched or pushed back (sec 572). */
	{
		uint8_t id[FZN_BUCKETS_ID_LEN];

		CHECK(fzn_buckets_id(&HASH, item, len, id)
		              && fzn_buckets_has(&B, FZN_BUCKETS_RECORDS, id)
		              && held_of(&nr, "seen/wlan0/aa") == 0u,
		      "a record let go did not read as held to the reconcile, or was still listed");
	}
}

static int some_more(void *ctx)
{
	size_t *const left = ctx;

	return (*left)-- > 0u;
}

static size_t list_rows_loaded;

static int row_load_counted(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out, size_t cap, size_t *len)
{
	list_rows_loaded += slot == FZN_PERSIST_BUCKET_ITEM;
	return mem_load(ctx, slot, subject, out, cap, len);
}

/* A PART AT A TIME, sec 2258: weighed once, as many let go of as there is time for and the rest
 * later, what was written meanwhile left; and a list resolved before is still held after. */
static void test_the_trim_in_parts(void)
{
	static const fzn_persist_ops_t counted = { row_load_counted, mem_save, mem_list, mem_remove, &node, NULL, NULL };
	static const fzn_buckets_t b = { &counted, &HASH };
	static fzn_node_records_cache_t cache;
	fzn_node_records_t nr = { &b, &SIGN, &me, now_ms, NULL, NULL, &cache, NULL, NULL, NULL, NULL };
	fzn_node_records_trimming_t t = { 0 };
	fzn_retain_rule_t rules[1];
	size_t gone = 0, i, some;

	memset(&node, 0, sizeof(node));
	memset(me.pubkey, 0x44, sizeof(me.pubkey));
	me.sign = &SIGN;
	signing_as = 0x44;
	clock_ms = 1793500000000ull;
	for (i = 0; i < 131u; i++, clock_ms += 1000u)
		(void)said(&nr, FZN_ORIGIN_SAME_USER, "add listed held pump on");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "get listed held pump") && replied("ok"), "fixture: the list");
	rules[0] = rule("prune records text=list/ count 1");
	CHECK(fzn_node_records_trim_weigh(&nr, rules, 1u, clock_ms, &t) == FZN_NODE_RECORDS_OK && t.n == 130u && t.at == 0u,
	      "130 of 131 were not marked to go");
	for (i = 1; i < t.n && memcmp(t.rows[i - 1u].id, t.rows[i].id, FZN_BUCKETS_ID_LEN) < 0; i++)
		;
	CHECK(i == t.n, "what goes is in no order of its ids: each is a row written apart");
	CHECK(strcmp(t.what, "list/held 130") == 0, "what goes is not said to be 130 of the list's");
	memset(&rules[0], 0, sizeof(rules[0]));
	nr.on_gone = note_gone;
	gone_told = 0;
	some = 1u;
	CHECK(fzn_node_records_trim_on(&nr, &t, some_more, &some, &gone) == FZN_NODE_RECORDS_OK && gone == 16u && t.n == 130u && t.at == 16u,
	      "16 of 130 did not go, and the rest wait");
	(void)said(&nr, FZN_ORIGIN_SAME_USER, "add listed held pump off");
	CHECK(fzn_node_records_trim_on(&nr, &t, NULL, NULL, &gone) == FZN_NODE_RECORDS_OK && gone == 114u && !t.n && !t.rows && !t.rules
	              && gone_told == 130u && gone_by.limit == FZN_RETAIN_COUNT,
	      "the rest did not go, each told with its rule");
	list_rows_loaded = 0;
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "get listed held pump") && replied("ok in off") && list_rows_loaded == 0u,
	      "a list was read again for a trim that changes none, or is wrong after");
	/* AND ONE THAT FAILS PART WAY leaves nothing thought known. */
	CHECK(fzn_node_records_trim_weigh(&nr, (rules[0] = rule("prune records text=list/ count 1"), rules), 1u, clock_ms, &t) == FZN_NODE_RECORDS_OK
	              && t.n == 1u,
	      "the one written meanwhile is not weighed the next time");
	node.saves = 0;
	node.fail_at = 1;
	CHECK(fzn_node_records_trim_on(&nr, &t, NULL, NULL, &gone) == FZN_NODE_RECORDS_BACKEND && !gone && !t.n,
	      "a store that would not write was not said");
	node.fail_at = 0;
	list_rows_loaded = 0;
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "get listed held pump") && replied("ok in off") && list_rows_loaded > 0u,
	      "after a failed write a list resolved before was believed");
	fzn_node_records_cache_free(&cache);
}

/* UNDER A KEY'S PREFIX, sec 861: one interface's stations, not every
 * record held; FROM counts what the prefix selects. */
static void test_a_listing_under_a_prefix(void)
{
	fzn_node_records_t nr = { &B, &SIGN, &me, now_ms, NULL, NULL, NULL, NULL, NULL, NULL, NULL };

	memset(&node, 0, sizeof(node));
	memset(&me, 0, sizeof(me));
	memset(me.pubkey, 0x44, sizeof(me.pubkey));
	me.sign = &SIGN;
	clock_ms = 1793500000000ull;
	signing_as = 0x44;
	(void)said(&nr, FZN_ORIGIN_SAME_USER, "add record seen/wlan0/aa 1");
	clock_ms += 1000u;
	(void)said(&nr, FZN_ORIGIN_SAME_USER, "add record seen/wlan0/bb 1");
	clock_ms += 1000u;
	(void)said(&nr, FZN_ORIGIN_SAME_USER, "add record seen/wlan1/cc 1");
	(void)said(&nr, FZN_ORIGIN_SAME_USER, "add record lease/eth0/dd 1");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "list record self under seen/wlan0/")
	              && replied("ok 0 2 0 ") && strstr(reply, ",seen/wlan0/aa,")
	              && strstr(reply, ",seen/wlan0/bb,") && !strstr(reply, "wlan1")
	              && !strstr(reply, "lease"),
	      "one interface's records were not listed alone");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "list record under seen/") && replied("ok 0 3 0 ")
	              && !strstr(reply, "lease"),
	      "every host's records under a prefix were not listed alone");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "list record under seen/ 2") && replied("ok 2 1 0 ")
	              && strstr(reply, ",seen/wlan1/cc,"),
	      "FROM did not count what the prefix selects");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "list record under nothing/") && replied("ok 0 0 0"),
	      "a prefix nothing has listed something");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "list record under") && replied("malformed")
	              && said(&nr, FZN_ORIGIN_SAME_USER, "list record under SEEN/")
	              && replied("malformed"),
	      "a missing or out-of-shape prefix was taken");
}

/* A CLEAR `by` signs about itself at `at` ms: a list member out. */
static size_t a_clear(uint8_t *out, uint8_t by, uint64_t at, const char *key)
{
	uint8_t setter[FZN_PUBKEY_LEN];
	size_t len = 0;

	memset(setter, by, sizeof(setter));
	signing_as = by;
	if (fzn_setting_issue_ranked(setter, &SIGN, FZN_SCOPE_HOST, setter, at,
	                             (const uint8_t *)key, strlen(key), 0, NULL, 0u,
	                             FZN_SETTING_RANK_HOST, out, &len)
	    != FZN_SETTING_OK)
		return 0;
	return len;
}

/* LISTS, sec 854: records under `list/NAME/`, a member in while the newest
 * record of its key -- any host's, ties by the greater host -- is set.
 *
 * RUN TWICE, sec 950: reading from the records each time, and through a
 * cache that each write and filing must change as resolving would -- each
 * read here follows a change that alters what it answers. */
static void lists_with(fzn_node_records_cache_t *cache)
{
	fzn_node_records_t nr = { &B, &SIGN, &me, now_ms, NULL, NULL, cache, NULL, NULL, NULL, NULL };
	fzn_retain_rule_t rules[2];
	uint8_t item[FZN_SETTING_MAX], other[FZN_PUBKEY_LEN];
	size_t len, gone = 0;

	memset(&node, 0, sizeof(node));
	memset(&me, 0, sizeof(me));
	memset(me.pubkey, 0x44, sizeof(me.pubkey));
	me.sign = &SIGN;
	memset(other, 0x55, sizeof(other));
	clock_ms = 1793500000000ull;
	signing_as = 0x44;

	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "get listed allow aa-bb") && replied("ok absent"),
	      "a member never listed was not absent");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "add listed allow aa-bb the%20kitchen")
	              && replied("ok"),
	      "a member with a value was not added");
	clock_ms += 1000u;
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "add listed allow cc") && replied("ok"),
	      "a member with no value was not added");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "get listed allow aa-bb")
	              && strcmp(reply, "ok in the%20kitchen\n") == 0,
	      "a member in did not read as in, with its value");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "list listed allow")
	              && strcmp(reply, "ok 0 2 0 aa-bb,the%20kitchen cc,\n") == 0,
	      "the list's members were not listed, by member");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "list listed allow 1")
	              && strcmp(reply, "ok 1 1 0 cc,\n") == 0,
	      "FROM did not page the members");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "list listed deny")
	              && strcmp(reply, "ok 0 0 0\n") == 0,
	      "another list held this one's members");
	clock_ms += 1000u;
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "remove listed allow cc") && replied("ok")
	              && said(&nr, FZN_ORIGIN_SAME_USER, "get listed allow cc") && replied("ok out")
	              && said(&nr, FZN_ORIGIN_SAME_USER, "list listed allow")
	              && strcmp(reply, "ok 0 1 0 aa-bb,the%20kitchen\n") == 0,
	      "a member removed was still in");

	/* ANOTHER HOST'S NEWER CLEAR takes a member out here: a list is the
	 * estate's, resolved newest first. */
	clock_ms += 1000u;
	len = a_clear(item, 0x55, clock_ms, "list/allow/aa-bb");
	CHECK(fzn_node_records_file(&nr, other, fzn_message_epoch_of(clock_ms), item, len)
	              == FZN_NODE_APPLY_APPLIED
	              && said(&nr, FZN_ORIGIN_SAME_USER, "get listed allow aa-bb")
	              && replied("ok out"),
	      "another host's newer removal did not take the member out");
	/* AND A TIE, ONE MS: the greater host decides, here 0x55's clear over
	 * 0x44's add of the same moment, neither having read the other's. */
	signing_as = 0x44;
	clock_ms += 1000u;
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "add listed allow aa-bb") && replied("ok"),
	      "a member taken out by another host was not added again");
	len = a_clear(item, 0x55, clock_ms, "list/allow/aa-bb");
	signing_as = 0x44;
	CHECK(fzn_node_records_file(&nr, other, fzn_message_epoch_of(clock_ms), item, len)
	              == FZN_NODE_APPLY_APPLIED
	              && said(&nr, FZN_ORIGIN_SAME_USER, "get listed allow aa-bb")
	              && replied("ok out"),
	      "of two changes in one ms, the lesser host's won");
	/* ASKED AFTER READING, sec 2223, it takes: in the same ms, and by a
	 * clock behind the one that wrote what stands. */
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "add listed allow aa-bb") && replied("ok")
	              && said(&nr, FZN_ORIGIN_SAME_USER, "get listed allow aa-bb")
	              && replied("ok in"),
	      "a member added in the ms of another's removal was answered ok and not in");
	clock_ms -= 900000u;
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "remove listed allow aa-bb") && replied("ok")
	              && said(&nr, FZN_ORIGIN_SAME_USER, "get listed allow aa-bb")
	              && replied("ok out"),
	      "a member removed by a clock set back was answered ok and still in");
	clock_ms += 900000u;
	clock_ms += 1000u;
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "add listed allow aa-bb") && replied("ok")
	              && said(&nr, FZN_ORIGIN_SAME_USER, "get listed allow aa-bb")
	              && strcmp(reply, "ok in\n") == 0,
	      "a member added again after its removal was not in");

	/* A LIST IS NEVER TRIMMED AWAY: a drop policy takes the superseded
	 * records and leaves each member's deciding one. aa-bb's several (this
	 * host's and 0x55's) leave one; cc's two leave one. */
	rules[0] = rule("policy records drop");
	CHECK(fzn_node_records_trim(&nr, rules, 1, clock_ms, &gone) == FZN_NODE_RECORDS_OK
	              && held_of(&nr, "list/allow/aa-bb") == 1u && held_of(&nr, "list/allow/cc") == 1u
	              && said(&nr, FZN_ORIGIN_SAME_USER, "get listed allow aa-bb")
	              && strcmp(reply, "ok in\n") == 0
	              && said(&nr, FZN_ORIGIN_SAME_USER, "get listed allow cc") && replied("ok out"),
	      "a trim took a member's deciding record, or kept what it superseded");

	/* REFUSED: another user, a `/` in a name or member, a key too long, and
	 * a value on a removal. */
	CHECK(said(&nr, FZN_ORIGIN_LOCAL, "list listed allow") && replied("denied"),
	      "another user listed a list");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "add listed al/low aa") && replied("malformed")
	              && said(&nr, FZN_ORIGIN_SAME_USER, "add listed allow a/b")
	              && replied("malformed"),
	      "a `/` in a name or member was taken");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER,
	           "add listed allow "
	           "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	              && replied("malformed"),
	      "a member past a key's length was taken");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "remove listed allow aa-bb why")
	              && replied("malformed"),
	      "a removal with a value was taken");
	/* A LIST'S RECORD IS THE LIST VERBS', sec 2223: `add record` would pass
	 * the grant that names lists, and the object verbs' own. */
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "add record list/object-value/lamp on") && replied("denied")
	              && said(&nr, FZN_ORIGIN_SAME_USER, "add record list/allow/cc on") && replied("denied")
	              && said(&nr, FZN_ORIGIN_SAME_USER, "get listed allow cc") && replied("ok out"),
	      "a list was changed by `add record`");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "add record vote/7777777777777777/relay/enabled 1")
	              && replied("denied") && said(&nr, FZN_ORIGIN_SAME_USER, "add record decided/tune/x a - - 5") && replied("denied")
	              && said(&nr, FZN_ORIGIN_SAME_USER, "add record votes/x 1") && replied("ok"),
	      "a vote was cast, or a decision written, by `add record`");
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "add record lists/allow 1") && replied("ok"),
	      "a record of no list was refused as one");
}

/* A KEEP NAMING A LIST, sec 855: the records whose key holds a member in
 * the list are kept, and the rest go by the policy. Taken out of the list,
 * a station's records are no longer kept. */
static void test_a_keep_by_list(void)
{
	fzn_node_records_t nr = { &B, &SIGN, &me, now_ms, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
	fzn_retain_rule_t rules[2];
	size_t gone = 0, i;

	memset(&node, 0, sizeof(node));
	memset(&me, 0, sizeof(me));
	memset(me.pubkey, 0x44, sizeof(me.pubkey));
	me.sign = &SIGN;
	clock_ms = 1793500000000ull;
	signing_as = 0x44;
	(void)said(&nr, FZN_ORIGIN_SAME_USER, "add listed allow aa-bb");
	for (i = 0; i < 3u; i++, clock_ms += 1000u) {
		(void)said(&nr, FZN_ORIGIN_SAME_USER, "add record seen/wlan0/aa-bb 1");
		(void)said(&nr, FZN_ORIGIN_SAME_USER, "add record seen/wlan0/cc-dd 1");
	}
	(void)said(&nr, FZN_ORIGIN_SAME_USER, "add record seen/wlan0/aa-bbx 1");
	rules[0] = rule("policy records drop");
	rules[1] = rule("keep records text=seen/ list=allow count 2");
	CHECK(rules[1].list[0] == 'a'
	              && fzn_node_records_trim(&nr, rules, 2, clock_ms, &gone) == FZN_NODE_RECORDS_OK
	              && held_of(&nr, "seen/wlan0/aa-bb") == 2u
	              && held_of(&nr, "seen/wlan0/cc-dd") == 0u
	              && held_of(&nr, "seen/wlan0/aa-bbx") == 0u
	              && held_of(&nr, "list/allow/aa-bb") == 1u,
	      "a keep naming a list did not keep its members' newest two alone, by whole word");
	clock_ms += 1000u;
	(void)said(&nr, FZN_ORIGIN_SAME_USER, "remove listed allow aa-bb");
	CHECK(fzn_node_records_trim(&nr, rules, 2, clock_ms, &gone) == FZN_NODE_RECORDS_OK
	              && held_of(&nr, "seen/wlan0/aa-bb") == 0u
	              && said(&nr, FZN_ORIGIN_SAME_USER, "get listed allow aa-bb")
	              && replied("ok out"),
	      "a station taken out of the list was still kept by it");
}

/* THE RULES' WORDS, sec 815: what parses, what does not, and the text it
 * writes back. */
static void test_the_rules(void)
{
	static const char *const GOOD[] = {
		"prune records age 30d",
		"prune records text=seen/ count 10",
		"keep records source=4444444444444444444444444444444444444444444444444444444444444444"
		" age 7d",
		"policy records drop",
		"keep records text=seen/ list=allow count 5",
	};
	static const char *const BAD[] = {
		"prune records size 1M",
		"prune records copy age 1d",
		"prune records contact=all age 1d",
		"prune records level=E age 1d",
		"prune records default age 1d",
		"prune * list=allow age 1d",
		"prune messages list=allow age 1d",
		"keep records list=al/low age 1d",
		"keep records list= age 1d",
	};
	size_t i;

	for (i = 0; i < sizeof(GOOD) / sizeof(GOOD[0]); i++) {
		fzn_retain_rule_t r;
		char back[512];
		size_t n = 0;

		memset(&r, 0, sizeof(r));
		CHECK(fzn_retain_parse(GOOD[i], strlen(GOOD[i]), &r) == FZN_RETAIN_OK
		              && r.data == FZN_RETAIN_RECORDS
		              && fzn_retain_text(&r, back, sizeof(back), &n) == FZN_RETAIN_OK
		              && n == strlen(GOOD[i]) && memcmp(back, GOOD[i], n) == 0,
		      GOOD[i]);
	}
	for (i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++) {
		fzn_retain_rule_t r;

		CHECK(fzn_retain_parse(BAD[i], strlen(BAD[i]), &r) == FZN_RETAIN_ERR_MALFORMED, BAD[i]);
	}
}

static size_t object_said(const fzn_node_objects_t *o, fzn_origin_t origin, const char *line)
{
	fzn_request_t req;

	memset(reply, 0, sizeof(reply));
	if (!fzn_vocabulary_split((const uint8_t *)line, strlen(line), &req))
		return 0;
	return fzn_node_objects_local((void *)o, origin, &req, reply, sizeof(reply));
}

static size_t heard;

static void on_changed(const uint8_t *name, size_t name_len)
{
	(void)name;
	(void)name_len;
	heard++;
}

static unsigned helds;

static void on_held(const uint8_t *name, size_t name_len)
{
	(void)name;
	(void)name_len;
	helds++;
}

/* A VALUE ANOTHER HOST SET, filed as a peer hands it on. */
static int filed_from(const fzn_node_records_t *nr, uint8_t by, uint64_t at, const char *key,
                      const char *value)
{
	uint8_t item[FZN_SETTING_MAX], who[FZN_PUBKEY_LEN];
	size_t len = a_record(item, by, by, FZN_SCOPE_HOST, at, key, value);

	memset(who, by, sizeof(who));
	signing_as = 0x44;
	return len && fzn_node_records_file(nr, who, fzn_message_epoch_of(at), item, len)
	                      == FZN_NODE_APPLY_APPLIED;
}

static void objects_with(fzn_node_records_cache_t *cache)
{
	fzn_node_records_t nr = { &B, &SIGN, &me, now_ms, NULL, NULL, cache, NULL, NULL, NULL, NULL };
	fzn_node_objects_t o = { &nr, on_changed, NULL, NULL };
	char name[FZN_NODE_OBJECT_NAME_MAX + 1u], hex[2u * FZN_PUBKEY_LEN + 1u], want[256];
	uint8_t caller[FZN_PUBKEY_LEN], answered[32];
	static const char KEY[] = "list/object-value/lamp";
	size_t i;

	memset(&node, 0, sizeof(node));
	memset(&me, 0, sizeof(me));
	memset(me.pubkey, 0x44, sizeof(me.pubkey));
	me.sign = &SIGN;
	clock_ms = 1793500000000ull;
	signing_as = 0x44;
	heard = 0;
	memset(hex, '4', 2u * FZN_PUBKEY_LEN);
	hex[2u * FZN_PUBKEY_LEN] = '\0';

	CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, "get object lamp") && replied("ok absent"),
	      "an object never made was not absent");
	CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, "set object lamp on") && replied("error no such"),
	      "an object never made took a value");
	CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, "add object lamp on off") && replied("ok")
	              && heard == 1u,
	      "an object was not made, or not told of");
	CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, "get object lamp")
	              && strcmp(reply, "ok - 0 - on|off\n") == 0,
	      "an object not yet set did not say so");
	CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, "add object lamp on off") && replied("ok")
	              && heard == 1u,
	      "making the same object again wrote something");
	CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, "add object lamp dim") && replied("error"),
	      "another object over a name took");
	CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, "set object lamp dim") && replied("denied"),
	      "a value it may not have took");
	clock_ms += 1000u;
	CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, "set object lamp on") && replied("ok")
	              && heard == 2u,
	      "a value was not set");
	snprintf(want, sizeof(want), "ok on %llu %s on|off\n", (unsigned long long)clock_ms, hex);
	CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, "get object lamp") && strcmp(reply, want) == 0,
	      "a value did not read with when and who");
	CHECK(object_said(&o, FZN_ORIGIN_NONE, "get object lamp") && replied("denied"),
	      "another user read an object");
	CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, "set object lamp on off") && replied("malformed")
	              && object_said(&o, FZN_ORIGIN_SAME_USER, "add object LAMP on")
	              && replied("malformed")
	              && object_said(&o, FZN_ORIGIN_SAME_USER, "add object odd - on")
	              && replied("malformed"),
	      "a set of two words, a capital name or the value `-` took");

	/* A HOST WHOSE CLOCK IS BEHIND still changes it, having read it. */
	clock_ms -= 900000u;
	CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, "set object lamp off") && replied("ok")
	              && object_said(&o, FZN_ORIGIN_SAME_USER, "get object lamp") && replied("ok off "),
	      "a set by a clock behind lost to the value it read");
	clock_ms += 900000u;

	/* ANOTHER HOST'S NEWER VALUE is the value here, and says who. */
	CHECK(filed_from(&nr, 0x55u, clock_ms + 5000u, KEY, "on"),
	      "fixture: another host's value filed");
	memset(hex, '5', 2u * FZN_PUBKEY_LEN);
	snprintf(want, sizeof(want), "ok on %llu %s on|off\n",
	         (unsigned long long)(clock_ms + 5000u), hex);
	CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, "get object lamp") && strcmp(reply, want) == 0,
	      "another host's newer value was not the value");
	CHECK(fzn_node_object_of_key((const uint8_t *)KEY, strlen(KEY), name) == 4u
	              && strcmp(name, "lamp") == 0
	              && fzn_node_object_of_key((const uint8_t *)"list/object/lamp", 16u, name) == 4u
	              && !fzn_node_object_of_key((const uint8_t *)"list/allow/lamp", 15u, name),
	      "a record's key did not name its object, or named one it was not");

	/* A DEVICE, by the procedure: its gateway signs, and names it. */
	memset(caller, 0x66, sizeof(caller));
	memset(hex, '6', 2u * FZN_PUBKEY_LEN);
	CHECK(fzn_node_object_call(&o, caller, (const uint8_t *)"set lamp off", 12u, answered,
	                           sizeof(answered))
	              == 3u
	              && memcmp(answered, "off", 3u) == 0,
	      "a call's set did not answer the value");
	CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, "get object lamp") && replied("ok off ")
	              && strstr(reply, hex),
	      "a value set for a device did not name it");
	CHECK(fzn_node_object_call(&o, caller, (const uint8_t *)"get lamp", 8u, answered,
	                           sizeof(answered))
	              == 3u
	              && memcmp(answered, "off", 3u) == 0,
	      "a call's get did not answer the value");
	CHECK(!fzn_node_object_call(&o, caller, (const uint8_t *)"set lamp dim", 12u, answered,
	                            sizeof(answered))
	              && !fzn_node_object_call(&o, caller, (const uint8_t *)"get door", 8u, answered,
	                                       sizeof(answered))
	              && !fzn_node_object_call(&o, caller, (const uint8_t *)"burn lamp", 9u, answered,
	                                       sizeof(answered)),
	      "a call out of shape was answered");

	/* LISTED AND PAGED, every value at its row. */
	for (i = 0; i < 20u; i++) {
		char line[64];

		snprintf(line, sizeof(line), "add object door_%02zu", i);
		CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, line) && replied("ok"), "fixture: an object");
	}
	CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, "set object door_07 ajar") && replied("ok"),
	      "any word went to an object with no values");
	{
		size_t from = 0, seen = 0, shown = 0, pages = 0;
		int more = 1, door = 0, lamp = 0;

		while (more && pages++ < 30u) {
			char line[64];
			unsigned long f = 0;

			snprintf(line, sizeof(line), "list object %zu", from);
			CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, line)
			              && sscanf(reply, "ok %lu %zu %d", &f, &shown, &more) == 3,
			      "a listing was not read");
			door += strstr(reply, " door_07,ajar,") != NULL;
			lamp += strstr(reply, " lamp,off,") != NULL;
			seen += shown;
			from += shown;
			CHECK(shown || !more, "a page showed nothing and said more");
		}
		CHECK(seen == 21u && door == 1 && lamp == 1,
		      "the pages did not hold every object once, with its value");
	}

	/* THE LISTS ARE THE VERBS', as `set object` checks what `add listed` would not. */
	CHECK(said(&nr, FZN_ORIGIN_SAME_USER, "add listed object-value lamp dim") && replied("denied")
	              && said(&nr, FZN_ORIGIN_SAME_USER, "remove listed object lamp")
	              && replied("denied"),
	      "a list verb wrote an object's list");

	/* REMOVED, and made again: it begins with no value, by a clock behind too. */
	CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, "remove object lamp") && replied("ok")
	              && object_said(&o, FZN_ORIGIN_SAME_USER, "get object lamp")
	              && replied("ok absent"),
	      "a removed object stood");
	clock_ms -= 900000u;
	CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, "add object lamp on off") && replied("ok")
	              && object_said(&o, FZN_ORIGIN_SAME_USER, "get object lamp")
	              && strcmp(reply, "ok - 0 - on|off\n") == 0,
	      "an object made again by a clock behind was lost, or kept its old value");
	CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, "set object lamp on") && replied("ok")
	              && object_said(&o, FZN_ORIGIN_SAME_USER, "get object lamp") && replied("ok on "),
	      "a value after a clear, by a clock behind, lost to the clear");
	clock_ms += 900000u;

	/* AN OBJECT'S OLDER VALUES GO BY DEFAULT, sec 963: each host's newest
	 * stays, so the value reads as it did; a keep keeps more. */
	{
		fzn_retain_rule_t d[2];
		char before[sizeof(reply)];
		size_t gone = 0, n_d = fzn_node_records_defaults(d, 1u);

		CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, "get object lamp") && replied("ok on ")
		              && n_d == 1u && d[0].kind == FZN_RETAIN_PRUNE
		              && d[0].data == FZN_RETAIN_RECORDS && held_under(&nr, KEY) > 3u,
		      "fixture: an object set many times, and the default rule");
		(void)object_said(&o, FZN_ORIGIN_SAME_USER, "get object lamp");
		memcpy(before, reply, sizeof(before));
		CHECK(fzn_node_records_trim(&nr, d, n_d, clock_ms, &gone) == FZN_NODE_RECORDS_OK
		              && gone && held_under(&nr, KEY) == 2u
		              && object_said(&o, FZN_ORIGIN_SAME_USER, "get object lamp")
		              && strcmp(reply, before) == 0
		              && held_under(&nr, "list/object-value/door_07") == 1u,
		      "the default did not keep each host's newest value alone, or changed the value");
		for (i = 0; i < 4u; i++) {
			clock_ms += 1000u;
			CHECK(object_said(&o, FZN_ORIGIN_SAME_USER,
			                  i % 2u ? "set object lamp on" : "set object lamp off")
			              && replied("ok"),
			      "fixture: the lamp set again");
		}
		d[1] = rule("keep records text=list/object-value/ count 3");
		CHECK(fzn_node_records_trim(&nr, d, 2u, clock_ms, &gone) == FZN_NODE_RECORDS_OK
		              && held_under(&nr, KEY) == 4u
		              && object_said(&o, FZN_ORIGIN_SAME_USER, "get object lamp")
		              && replied("ok on "),
		      "a keep did not keep this host's newest three over the default");
	}
	/* HELD TO ITS WINDOW, sec 1034: with a rate gate, an object's few passes are
	 * written at once, two more in the same instant are held -- `ok held`, said
	 * once, the last written standing -- and a window on the newest is written. */
	{
		static fzn_rate_slot_t slots[8];
		static fzn_rate_t gate;
		size_t heard_before;

		fzn_rate_init(&gate, slots, 8u);
		o.rate = &gate;
		o.held = on_held;
		helds = 0;
		clock_ms += 60000u;
		heard_before = heard;
		CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, "set object lamp on")
		              && strcmp(reply, "ok\n") == 0
		              && object_said(&o, FZN_ORIGIN_SAME_USER, "set object lamp off")
		              && strcmp(reply, "ok\n") == 0
		              && object_said(&o, FZN_ORIGIN_SAME_USER, "set object lamp on")
		              && strcmp(reply, "ok\n") == 0
		              && object_said(&o, FZN_ORIGIN_SAME_USER, "set object lamp off")
		              && strcmp(reply, "ok\n") == 0 && heard == heard_before + 4u,
		      "a gated object's few quick sets were not each written");
		CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, "set object lamp off") && replied("ok held")
		              && object_said(&o, FZN_ORIGIN_SAME_USER, "set object lamp on")
		              && replied("ok held") && heard == heard_before + 4u && helds == 1u,
		      "sets past an object's passes were written, or their holding said other than once");
		CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, "get object lamp") && replied("ok off "),
		      "a held set was read before it was written");
		CHECK(fzn_node_objects_due(&o, clock_ms + FZN_NODE_OBJECT_EVERY_MS - 1u) == 0u,
		      "a held set was written inside its window");
		clock_ms += FZN_NODE_OBJECT_EVERY_MS;
		CHECK(fzn_node_objects_due(&o, clock_ms) == 1u && heard == heard_before + 5u
		              && object_said(&o, FZN_ORIGIN_SAME_USER, "get object lamp")
		              && replied("ok on "),
		      "the window's end did not write the newest held set, once");
		o.rate = NULL;
		o.held = NULL;
	}
}

struct listed {
	fzn_node_list_member_t rows[16];
	size_t n;
	int over;
};

static void listed_row(void *ctx, const fzn_node_list_member_t *m)
{
	struct listed *l = ctx;

	if (l->n == sizeof(l->rows) / sizeof(l->rows[0])) {
		l->over = 1;
		return;
	}
	l->rows[l->n++] = *m;
}

static int same_listed(const struct listed *a, const struct listed *b)
{
	size_t i;

	if (a->over || b->over || a->n != b->n)
		return 0;
	for (i = 0; i < a->n; i++)
		if (a->rows[i].member_len != b->rows[i].member_len
		    || memcmp(a->rows[i].member, b->rows[i].member, a->rows[i].member_len) != 0
		    || memcmp(a->rows[i].host, b->rows[i].host, FZN_PUBKEY_LEN) != 0
		    || a->rows[i].at != b->rows[i].at || a->rows[i].in != b->rows[i].in
		    || a->rows[i].value_len != b->rows[i].value_len
		    || memcmp(a->rows[i].value, b->rows[i].value, a->rows[i].value_len) != 0)
			return 0;
	return 1;
}

/* THE CACHE RESOLVES AS THE RECORDS DO, sec 950: 400 changes to two lists,
 * this host's and two others' filed as a peer hands them on, ties of one ms,
 * older ones arriving late, clears, records of no list, and a trim. After
 * each, both lists read through the cache are what reading every record
 * says. */
static void test_the_cache_resolves_as_the_records(void)
{
	static fzn_node_records_cache_t cache;
	fzn_node_records_t nr = { &B, &SIGN, &me, now_ms, NULL, NULL, &cache, NULL, NULL, NULL, NULL };
	fzn_node_records_t plain = { &B, &SIGN, &me, now_ms, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
	static const char *const LISTS[] = { "a", "b" };
	static struct listed cached, read;
	fzn_retain_rule_t drop = rule("policy records drop");
	uint32_t seed = 12345u;
	size_t step, l, gone = 0, differ = 0, filed = 0, written = 0;

	memset(&node, 0, sizeof(node));
	memset(&me, 0, sizeof(me));
	memset(me.pubkey, 0x44, sizeof(me.pubkey));
	me.sign = &SIGN;
	clock_ms = 1793500000000ull;
	fzn_node_records_cache_free(&cache);
	for (step = 0; step < 400u; step++) {
		uint32_t r;
		char key[32], value[8];
		uint8_t item[FZN_SETTING_MAX], who[FZN_PUBKEY_LEN];
		size_t len;

		seed = seed * 1103515245u + 12345u;
		r = seed >> 8;
		if (r % 4u)
			clock_ms += r % 3u; /* a tie one time in three */
		snprintf(key, sizeof(key), "list/%s/m%u", LISTS[(r >> 4) % 2u], (unsigned)((r >> 6) % 5u));
		snprintf(value, sizeof(value), "v%u", (unsigned)(step % 7u));
		switch ((r >> 10) % 8u) {
		case 0: case 1: case 2:
			signing_as = 0x44;
			written += fzn_node_records_list_change(&nr, (const uint8_t *)LISTS[(r >> 4) % 2u], 1u,
			                                        (const uint8_t *)key + 7, strlen(key) - 7u,
			                                        (r >> 13) % 3u != 0u,
			                                        (r >> 13) % 3u ? (const uint8_t *)value : NULL,
			                                        (r >> 13) % 3u ? strlen(value) : 0u)
			           == FZN_NODE_RECORDS_OK;
			break;
		case 3: case 4: case 5: {
			uint8_t by = (r >> 14) % 2u ? 0x55 : 0x33;
			/* LATE, one time in four: older than what is held. */
			uint64_t at = (r >> 15) % 4u ? clock_ms : clock_ms - 5u;

			len = (r >> 17) % 3u ? a_record(item, by, by, FZN_SCOPE_HOST, at, key, value)
			                     : a_clear(item, by, at, key);
			memset(who, by, sizeof(who));
			signing_as = 0x44;
			filed += len && fzn_node_records_file(&nr, who, fzn_message_epoch_of(at), item, len)
			                        == FZN_NODE_APPLY_APPLIED;
			break;
		}
		case 6:
			signing_as = 0x44;
			(void)fzn_node_records_write(&nr, (const uint8_t *)"seen/x", 6u,
			                             (const uint8_t *)value, strlen(value));
			break;
		default:
			if (step % 40u == 7u)
				(void)fzn_node_records_trim(&nr, &drop, 1, clock_ms, &gone);
			break;
		}
		for (l = 0; l < 2u; l++) {
			memset(&cached, 0, sizeof(cached));
			memset(&read, 0, sizeof(read));
			if (!fzn_node_records_list_each(&nr, (const uint8_t *)LISTS[l], 1u, listed_row,
			                                &cached)
			    || !fzn_node_records_list_each(&plain, (const uint8_t *)LISTS[l], 1u, listed_row,
			                                   &read)
			    || !same_listed(&cached, &read))
				differ++;
		}
	}
	CHECK(differ == 0u && written > 50u && filed > 50u,
	      "a list read through the cache was not what its records resolve to");
	fzn_node_records_cache_free(&cache);
}

/* A PAGE ANSWERED WHERE THE LAST ENDED, sec 952, is the page read from the
 * start: page by page through 300 records, with a reader of another prefix
 * between pages, and a record written halfway that the next page must count. */
static void test_pages_resumed_are_pages_read(void)
{
	static fzn_node_records_cache_t cache;
	fzn_node_records_t nr = { &B, &SIGN, &me, now_ms, NULL, NULL, &cache, NULL, NULL, NULL, NULL };
	fzn_node_records_t plain = { &B, &SIGN, &me, now_ms, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
	static char resumed[2048], read[2048];
	size_t from = 0, pages = 0, differ = 0, i;
	char line[96];

	memset(&node, 0, sizeof(node));
	memset(&me, 0, sizeof(me));
	memset(me.pubkey, 0x44, sizeof(me.pubkey));
	me.sign = &SIGN;
	signing_as = 0x44;
	clock_ms = 1793500000000ull;
	fzn_node_records_cache_free(&cache);
	for (i = 0; i < 300u; i++) {
		char key[32];

		clock_ms++;
		snprintf(key, sizeof(key), "%s/k%03u", i % 3u ? "seen" : "other", (unsigned)i);
		(void)fzn_node_records_write(&nr, (const uint8_t *)key, strlen(key),
		                             (const uint8_t *)"a-value-of-some-length", 22u);
	}
	for (;;) {
		unsigned long f = 0, shown = 0;
		int more = 0;

		snprintf(line, sizeof(line), "list record self under seen/ %zu", from);
		if (!said(&nr, FZN_ORIGIN_SAME_USER, line))
			break;
		memcpy(resumed, reply, sizeof(resumed));
		if (!said(&plain, FZN_ORIGIN_SAME_USER, line))
			break;
		memcpy(read, reply, sizeof(read));
		differ += strcmp(resumed, read) != 0;
		if (sscanf(resumed, "ok %lu %lu %d", &f, &shown, &more) != 3 || !shown)
			break;
		from += shown;
		pages++;
		/* ANOTHER READER between two pages, and later a record written:
		 * the pages between resume where the last ended. */
		if (pages == 2u)
			(void)said(&nr, FZN_ORIGIN_SAME_USER, "list record self under other/ 1");
		if (pages == 4u) {
			clock_ms++;
			(void)fzn_node_records_write(&nr, (const uint8_t *)"seen/a000", 9u,
			                             (const uint8_t *)"new", 3u);
		}
		if (!more)
			break;
	}
	CHECK(differ == 0u && pages > 6u && from == 201u,
	      "a page resumed was not the page read from the start");
	/* WHAT MAKES A PAGE KEPT STALE: a record written, one filed, and a trim
	 * that let some go, each counted -- a record before where a page ended
	 * changes what FROM counts. */
	{
		uint64_t was = cache.written;
		uint8_t item[FZN_SETTING_MAX], other[FZN_PUBKEY_LEN];
		fzn_retain_rule_t drop = rule("policy records drop");
		size_t len, gone = 0;

		clock_ms++;
		(void)fzn_node_records_write(&nr, (const uint8_t *)"seen/b", 6u, (const uint8_t *)"x", 1u);
		CHECK(cache.written == was + 1u, "a record written did not make a page kept stale");
		memset(other, 0x55, sizeof(other));
		len = a_record(item, 0x55, 0x55, FZN_SCOPE_HOST, clock_ms, "seen/c", "y");
		signing_as = 0x44;
		CHECK(len && fzn_node_records_file(&nr, other, fzn_message_epoch_of(clock_ms), item, len)
		                     == FZN_NODE_APPLY_APPLIED
		              && cache.written == was + 2u,
		      "a record filed did not make a page kept stale");
		CHECK(fzn_node_records_trim(&nr, &drop, 1, clock_ms, &gone) == FZN_NODE_RECORDS_OK
		              && gone > 0u && cache.written > was + 2u,
		      "a trim that let records go did not make a page kept stale");
	}
	fzn_node_records_cache_free(&cache);
}

static void test_the_lists(void)
{
	static fzn_node_records_cache_t cache;

	lists_with(NULL);
	fzn_node_records_cache_free(&cache);
	lists_with(&cache);
	fzn_node_records_cache_free(&cache);
}

/* THE ANSWERS A BINARY REQUEST WROTE, in order. */
struct answers {
	uint8_t m[8][FZN_NODE_OBJECTS_BINARY_MAX];
	size_t len[8], n;
};

static int collect(void *ctx, const uint8_t *msg, size_t len)
{
	struct answers *a = ctx;

	if (a->n == 8u || len > sizeof(a->m[0]))
		return 0;
	memcpy(a->m[a->n], msg, len);
	a->len[a->n++] = len;
	return 1;
}

static struct answers got;

static int asked(const fzn_node_objects_t *o, int may_change, const uint8_t *msg, size_t len)
{
	memset(&got, 0, sizeof(got));
	return fzn_node_objects_binary(o, msg, len, may_change, collect, &got);
}

/* Answer `i` a STATUS of `code`. */
static int status_is(size_t i, uint8_t code)
{
	return i < got.n && got.len[i] >= 3u && got.m[i][0] == 0x13 && got.m[i][1] == code;
}

/* Answer `i` a row whose value is `value`. */
static int row_says(size_t i, const char *value)
{
	const uint8_t *m = got.m[i];
	size_t at;

	if (i >= got.n || got.len[i] < 4u || m[0] != 0x15 || m[1] != 0x85)
		return 0;
	at = 3u + m[2];
	return at < got.len[i] && m[at] == strlen(value) && memcmp(m + at + 1u, value, m[at]) == 0;
}

/* NAMED OBJECTS ASKED IN BINARY, sec 1152, on the store the text verbs use:
 * made, set, read back as a row, listed whole, refused, read-only where only
 * reading is granted, removed -- and the text verb reading what binary set. */
static void test_named_objects_in_binary(void)
{
	fzn_node_records_t nr = { &B, &SIGN, &me, now_ms, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
	fzn_node_objects_t o = { &nr, on_changed, NULL, NULL };
	static const uint8_t add[] = { 0x15, 0x80, 3, 'f', 'a', 'n', 6, 'o', 'n', '|', 'o', 'f', 'f' };
	static const uint8_t set_on[] = { 0x15, 0x81, 3, 'f', 'a', 'n', 2, 'o', 'n' };
	static const uint8_t set_dim[] = { 0x15, 0x81, 3, 'f', 'a', 'n', 3, 'd', 'i', 'm' };
	static const uint8_t get[] = { 0x15, 0x82, 3, 'f', 'a', 'n' };
	static const uint8_t get_none[] = { 0x15, 0x82, 4, 'n', 'o', 'n', 'e' };
	static const uint8_t list[] = { 0x15, 0x83 };
	static const uint8_t remove[] = { 0x15, 0x84, 3, 'f', 'a', 'n' };
	static const uint8_t no_op[] = { 0x15, 0x99 };

	memset(&node, 0, sizeof(node));
	memset(&me, 0, sizeof(me));
	memset(me.pubkey, 0x44, sizeof(me.pubkey));
	me.sign = &SIGN;
	clock_ms = 1793500000000ull;
	signing_as = 0x44;

	CHECK(asked(&o, 1, get_none, sizeof(get_none)) && got.n == 1u && status_is(0, 0),
	      "an object never made was not a bare ok in binary");
	CHECK(asked(&o, 1, add, sizeof(add)) && got.n == 1u && status_is(0, 0)
	              && asked(&o, 1, get, sizeof(get)) && got.n == 1u && row_says(0, ""),
	      "an object made in binary was not read back as a row with no value");
	CHECK(asked(&o, 1, set_on, sizeof(set_on)) && status_is(0, 0) && asked(&o, 1, get, sizeof(get))
	              && row_says(0, "on"),
	      "a value set in binary was not read back");
	CHECK(object_said(&o, FZN_ORIGIN_SAME_USER, "get object fan") && replied("ok on "),
	      "the text verb did not read what binary set");
	CHECK(asked(&o, 1, set_dim, sizeof(set_dim)) && status_is(0, 1),
	      "a value the object may not have was not denied");
	CHECK(asked(&o, 1, list, sizeof(list)) && got.n == 2u && row_says(0, "on") && status_is(1, 0),
	      "a list was not a row each and then an ok");
	CHECK(asked(&o, 0, set_on, sizeof(set_on)) && status_is(0, 1) && asked(&o, 0, get, sizeof(get))
	              && row_says(0, "on"),
	      "a reader who may not change it set it, or could not read it");
	CHECK(asked(&o, 1, no_op, sizeof(no_op)) && status_is(0, 2)
	              && asked(&o, 1, list, 1u) && status_is(0, 2),
	      "no such operation, or a message cut short, was not malformed");
	CHECK(asked(&o, 1, remove, sizeof(remove)) && status_is(0, 0) && asked(&o, 1, get, sizeof(get))
	              && got.n == 1u && status_is(0, 0),
	      "an object removed in binary was still there");
}

static void test_named_objects(void)
{
	static fzn_node_records_cache_t cache;

	objects_with(NULL);
	fzn_node_records_cache_free(&cache);
	objects_with(&cache);
	fzn_node_records_cache_free(&cache);
}

/* ---- holds, sec 1815 --------------------------------------------------- */

static size_t hostup_said(const fzn_node_hostup_t *n, fzn_origin_t origin, const char *line)
{
	fzn_request_t req;

	memset(reply, 0, sizeof(reply));
	if (!fzn_vocabulary_split((const uint8_t *)line, strlen(line), &req))
		return 0;
	return fzn_node_hostup_local((void *)n, origin, &req, reply, sizeof(reply));
}

static size_t hostup_told;

static void on_hostup(void)
{
	hostup_told++;
}

static int named_backup(void *ctx, const uint8_t *w, size_t n, uint8_t key[FZN_PUBKEY_LEN])
{
	(void)ctx;
	if (n != 8u || memcmp(w, "backup03", 8u) != 0)
		return 0;
	memset(key, 0x33, FZN_PUBKEY_LEN);
	return 1;
}

static int64_t hostup_ahead;

static int64_t hostup_ahead_ms(void)
{
	return hostup_ahead;
}

/* THE HOST WHOSE KEY IS ALL 0x66 IS OUT OF THE ESTATE, sec 2289. */
static int sixes_out(const uint8_t host[FZN_PUBKEY_LEN])
{
	return host[0] == 0x66u;
}

static size_t out_told;

static void on_out(void *ctx, const fzn_node_hostup_hold_t *h)
{
	(void)ctx;
	out_told += !strcmp(h->tag, "lost");
}

static void test_the_hostup_holds(void)
{
	fzn_node_records_cache_t cache;
	fzn_node_records_t nr = { &B, &SIGN, &me, now_ms, NULL, NULL, &cache, NULL, NULL, NULL, NULL };
	fzn_node_hostup_t n;
	fzn_node_hostup_state_t st;
	const uint8_t target[FZN_NODE_HOSTUP_ID_LEN] = { 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33 };
	char want[256], value[64], maint_key[80];
	uint64_t start;

	memset(&cache, 0, sizeof(cache));
	memset(&node, 0, sizeof(node));
	memset(&me, 0, sizeof(me));
	memset(me.pubkey, 0x44, sizeof(me.pubkey));
	me.sign = &SIGN;
	clock_ms = 1793500000000ull;
	start = clock_ms;
	signing_as = 0x44;
	memset(&n, 0, sizeof(n));
	n.records = &nr;
	n.self = me.pubkey;
	n.named = named_backup;
	n.changed = on_hostup;
	hostup_told = 0;

	CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, "get hostup backup03") && strcmp(reply, "ok idle - -\n") == 0,
	      "a host nothing holds was not idle");
	CHECK(hostup_said(&n, FZN_ORIGIN_LOCAL, "add hostup backup03 backup 3600") && replied("denied"),
	      "another user held a host");
	CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, "add hostup nobody backup 3600") && replied("error no such host"),
	      "a host by no name was held");
	CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, "add hostup backup03 back/up 3600") && replied("malformed"),
	      "a tag with a slash was taken");
	CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, "add hostup backup03 backup 0") && replied("malformed"),
	      "a hold of no time was taken");
	CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, "add hostup backup03 backup 7200 every=3600")
	              && replied("malformed"),
	      "a hold longer than its period was taken");
	CHECK(hostup_told == 0u, "a refused hold was told of");

	CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, "add hostup backup03 backup 3600") && replied("ok")
	              && hostup_told == 1u,
	      "a hold was not taken, or not told of");
	snprintf(want, sizeof(want), "ok held %llu 1 -\n", (unsigned long long)(start / 1000u + 3600u));
	CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, "get hostup 3333333333333333") && strcmp(reply, want) == 0,
	      "a hold by hex digits did not stand an hour");
	snprintf(want, sizeof(want), "ok 0 1 0 3333333333333333,4444444444444444,backup,%llu,3600,0,%llu\n",
	         (unsigned long long)(start / 1000u), (unsigned long long)(start / 1000u + 3600u));
	CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, "list hostup") && strcmp(reply, want) == 0,
	      "a hold was not listed as written");

	/* ANOTHER HOST'S, nightly for ten minutes, written by a clock ahead of this one. */
	snprintf(value, sizeof(value), "%llu 600000 86400000 maint", (unsigned long long)start);
	{
		uint8_t d[FZN_SHA256_LEN];
		size_t k;

		/* ITS KEY, `TARGET.HOLDER.DIGEST`, the tag's digest as the store writes it. */
		fzn_sha256("maint", 5u, d);
		snprintf(maint_key, sizeof(maint_key), "list/hostup/3333333333333333.5555555555555555.");
		for (k = 0; k < 8u; k++)
			snprintf(maint_key + strlen(maint_key), 3u, "%02x", d[k]);
	}
	CHECK(filed_from(&nr, 0x55, start + 600000u, maint_key,
	                 value),
	      "another host's hold was not filed");
	CHECK(fzn_node_hostup_of(&n, target, clock_ms, &st) && st.holding == 2u
	              && st.until == start + 3600000u,
	      "two holds did not both stand");
	clock_ms = start + 601000u;
	CHECK(fzn_node_hostup_of(&n, target, clock_ms, &st) && st.holding == 1u,
	      "a ten-minute window still held after it");
	clock_ms = start + 3600000u;
	CHECK(fzn_node_hostup_of(&n, target, clock_ms, &st) && st.holding == 0u
	              && st.next == start + 86400000u,
	      "a nightly hold's next night was not said");
	clock_ms = start + 86400000u + 5000u;
	CHECK(fzn_node_hostup_of(&n, target, clock_ms, &st) && st.holding == 1u
	              && st.until == start + 86400000u + 600000u,
	      "a nightly hold did not stand the next night");

	/* BY A CLOCK THAT IS WRONG, sec 2251, and known to be: read by the estate's time, and written by it.
	 * This host an hour behind, what was made at `start` stands now, and what it makes is of now. */
	clock_ms = start - 3600000u;
	hostup_ahead = 3600000;
	n.ahead_ms = hostup_ahead_ms;
	CHECK(fzn_node_hostup_of(&n, target, clock_ms, &st) && st.holding == 2u && st.until == clock_ms + 3600000u,
	      "a host whose clock is behind does not see the holds that stand");
	CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, "add hostup backup03 short 600") && replied("ok"), "a hold was not taken");
	clock_ms = start + 1000u;
	n.ahead_ms = NULL;
	CHECK(fzn_node_hostup_of(&n, target, clock_ms, &st) && st.holding == 3u, "a hold made by a clock an hour behind is over before it is read");
	CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, "remove hostup backup03 short") && replied("ok"), "a hold was not let go");
	/* AND AHEAD. */
	clock_ms = start + 7200000u;
	hostup_ahead = -7200000;
	n.ahead_ms = hostup_ahead_ms;
	CHECK(fzn_node_hostup_of(&n, target, clock_ms, &st) && st.holding == 2u && st.until == clock_ms + 3600000u,
	      "a host whose clock is ahead does not see the holds that stand");
	n.ahead_ms = NULL;

	/* LET GO: this host's, then the other's, though its clock was ahead. */
	clock_ms = start + 1000u;
	CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, "remove hostup backup03 backup") && replied("ok"),
	      "a hold was not let go");
	CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, "remove hostup backup03 backup") && replied("error no such hold"),
	      "a hold let go twice");
	CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, "remove hostup backup03 maint 5555555555555555") && replied("ok"),
	      "another host's hold was not let go");
	CHECK(fzn_node_hostup_of(&n, target, start + 86400000u + 5000u, &st) && st.holding == 0u
	              && st.next == UINT64_MAX,
	      "a hold let go by a clock behind its writer's still stood");
	CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, "list hostup") && strcmp(reply, "ok 0 0 0\n") == 0,
	      "holds let go were listed");

	/* A HOLDER OUT OF THE ESTATE, sec 2289: what it held, each night for good, holds nothing and
	 * is not listed; and is let go for good, told of once, by a host that may. */
	{
		uint8_t d[FZN_SHA256_LEN];
		size_t k;

		fzn_sha256("lost", 4u, d);
		snprintf(maint_key, sizeof(maint_key), "list/hostup/3333333333333333.6666666666666666.");
		for (k = 0; k < 8u; k++)
			snprintf(maint_key + strlen(maint_key), 3u, "%02x", d[k]);
		snprintf(value, sizeof(value), "%llu 600000 86400000 lost", (unsigned long long)start);
		CHECK(filed_from(&nr, 0x66, start + 600000u, maint_key, value) && fzn_node_hostup_of(&n, target, clock_ms, &st)
		              && st.holding == 1u,
		      "the hold of a host about to be lost did not stand");
		n.out = sixes_out;
		CHECK(fzn_node_hostup_of(&n, target, clock_ms, &st) && st.holding == 0u && st.next == UINT64_MAX,
		      "a hold of a host out of the estate still stood, or would");
		CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, "list hostup") && strcmp(reply, "ok 0 0 0\n") == 0,
		      "a hold of a host out of the estate was listed");
		out_told = 0;
		CHECK(fzn_node_hostup_let_go_out(&n, on_out, NULL) == 1u && out_told == 1u && fzn_node_hostup_let_go_out(&n, on_out, NULL) == 0u,
		      "what a host out of the estate held was not let go, once");
		/* AND SAID AT THE END OF TIME, sec 2297, where no word can be later: it is none, and letting
		 * it go ends. */
		CHECK(filed_from(&nr, 0x66, UINT64_MAX, maint_key, value) && fzn_node_hostup_let_go_out(&n, on_out, NULL) == 0u,
		      "a hold said at the end of time was let go again and again");
		n.out = NULL;
		CHECK(fzn_node_hostup_of(&n, target, clock_ms, &st) && st.holding == 0u, "a hold said at the end of time stands");
		n.out = sixes_out;
		n.out = NULL;
		CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, "list hostup") && strcmp(reply, "ok 0 0 0\n") == 0,
		      "what a host out of the estate held stood again with nobody out");
	}

	/* NO CAP ON A TAG BUT THE RECORD'S VALUE: one of 120 bytes held, listed
	 * whole and let go; one past what the value holds with its times refused. */
	{
		char tag[300], line[400];

		memset(tag, 'b', 120u);
		tag[120] = '\0';
		snprintf(line, sizeof(line), "add hostup backup03 %s 60", tag);
		CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, line) && replied("ok")
		              && hostup_said(&n, FZN_ORIGIN_SAME_USER, "list hostup") && strstr(reply, tag),
		      "a 120-byte tag was refused, or listed cut");
		snprintf(line, sizeof(line), "remove hostup backup03 %s", tag);
		CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, line) && replied("ok"), "a 120-byte tag would not be let go");
		memset(tag, 'b', 250u);
		tag[250] = '\0';
		snprintf(line, sizeof(line), "add hostup backup03 %s 60", tag);
		CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, line) && replied("malformed"),
		      "a tag past what the record's value holds was taken");
	}

	/* THE PLAIN SWITCH (sec 1827): on and off are requests, no holds -- each
	 * the newest of its kind for the target, by when it was made; off
	 * answers ok either way, saying the holds that keep it up. */
	{
		fzn_node_hostup_state_t sw;

		CHECK(fzn_node_hostup_switched(&n, target, 1) == 0 && fzn_node_hostup_switched(&n, target, 0) == 0,
		      "a switch request was found where none was made");
		CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, "set hostup backup03 on") && replied("ok")
		              && fzn_node_hostup_switched(&n, target, 1) == clock_ms
		              && fzn_node_hostup_of(&n, target, clock_ms, &sw) && sw.holding == 0u,
		      "turned on was not a request made now, or was a hold");
		CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, "set hostup backup03 sideways") && replied("malformed"),
		      "a switch to neither on nor off was taken");
		clock_ms += 1000u;
		CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, "add hostup backup03 chore 60") && replied("ok")
		              && hostup_said(&n, FZN_ORIGIN_SAME_USER, "set hostup backup03 off")
		              && strcmp(reply, "ok held 1\n") == 0 && fzn_node_hostup_switched(&n, target, 0) == clock_ms
		              && hostup_said(&n, FZN_ORIGIN_SAME_USER, "remove hostup backup03 chore") && replied("ok"),
		      "turned off under a hold did not answer ok saying it, or was not a request made now");
		clock_ms += 1000u;
		CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, "set hostup backup03 off") && strcmp(reply, "ok\n") == 0
		              && fzn_node_hostup_switched(&n, target, 0) == clock_ms
		              && fzn_node_hostup_switched(&n, target, 1) == clock_ms - 2000u,
		      "a second off did not replace the first, or touched the on");

		/* AN ON IS WAITED ON until the target says it was served, an off came or its hour is
		 * past, sec 2213; the target says it once, and by the request's stamp. */
		clock_ms += 1000u;
		CHECK(!fzn_node_hostup_on_wanted(&n, target, clock_ms, 3600000u), "an on with an off after it still wakes");
		CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, "set hostup backup03 on") && replied("ok")
		              && fzn_node_hostup_on_wanted(&n, target, clock_ms, 3600000u)
		              && fzn_node_hostup_on_wanted(&n, target, clock_ms + 3599999u, 3600000u),
		      "an on nobody served does not wake");
		CHECK(!fzn_node_hostup_on_wanted(&n, target, clock_ms + 3600000u, 3600000u),
		      "an on wakes its target for ever");
		{
			fzn_node_hostup_t at_target = n;

			at_target.self = target;
			clock_ms -= 500u;
			CHECK(fzn_node_hostup_serve(&at_target) && !fzn_node_hostup_serve(&at_target),
			      "the target did not say once that it was turned on");
			clock_ms += 500u;
			CHECK(!fzn_node_hostup_on_wanted(&n, target, clock_ms, 3600000u), "an on that was served wakes again");
		}
	}

	/* SELF, a start ahead, and a period. */
	snprintf(want, sizeof(want), "add hostup self console 60 at=%llu every=3600",
	         (unsigned long long)(start / 1000u + 120u));
	CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, want) && replied("ok"), "a hold of self ahead was refused");
	snprintf(want, sizeof(want), "ok idle %llu -\n", (unsigned long long)(start / 1000u + 120u));
	CHECK(hostup_said(&n, FZN_ORIGIN_SAME_USER, "get hostup self") && strcmp(reply, want) == 0,
	      "a hold ahead did not say when it starts");
	fzn_node_records_cache_free(&cache);
}

static void test_waking_and_idling(void)
{
	fzn_node_idle_t s;
	fzn_node_hostup_state_t held = { 1u, 0u, UINT64_MAX }, none = { 0u, 0u, UINT64_MAX };
	fzn_node_hostup_state_t soon = { 0u, 0u, 0u };
	const uint64_t t = 1793500000000ull, idle = 600000u;

	CHECK(fzn_node_wake_due(t, 0u, 0u, FZN_NODE_WAKE_SILENT_MS), "a host never heard was not woken");
	CHECK(!fzn_node_wake_due(t, t - 1000u, 0u, FZN_NODE_WAKE_SILENT_MS), "a host heard a second ago was woken");
	CHECK(fzn_node_wake_due(t, t - FZN_NODE_WAKE_SILENT_MS, 0u, FZN_NODE_WAKE_SILENT_MS), "a silent host was not woken");
	CHECK(!fzn_node_wake_due(t, 0u, t - 1000u, FZN_NODE_WAKE_SILENT_MS), "a wake was sent again within its minute");
	CHECK(fzn_node_wake_due(t, 0u, t - FZN_NODE_WAKE_EVERY_MS, FZN_NODE_WAKE_SILENT_MS), "a wake was not sent again");

	memset(&s, 0, sizeof(s));
	s.started = t;
	CHECK(!fzn_node_idle_due(&s, &none, t + 10u * idle, idle), "switched off before hearing anybody");
	s.caught_up = t + 1000u;
	CHECK(!fzn_node_idle_due(&s, &none, t + idle, idle), "switched off within its idle time");
	CHECK(!fzn_node_idle_due(&s, &none, t + idle + 1000u, 0u), "switched off with no idle time set");
	CHECK(!fzn_node_idle_due(&s, &held, t + idle + 1000u, idle), "switched off while held");
	CHECK(!fzn_node_idle_due(&s, &none, t + 2u * idle, idle), "the idle time ran from before the hold");
	soon.next = t + 2u * idle + 1000u + 60000u;
	CHECK(!fzn_node_idle_due(&s, &soon, t + 2u * idle + 1000u, idle), "switched off with a hold about to start");
	CHECK(fzn_node_idle_due(&s, &none, t + 2u * idle + 1000u, idle), "not switched off when idle");
	CHECK(!fzn_node_idle_due(&s, &none, t + 2u * idle + 2000u, idle), "asked to switch off twice at once");
	CHECK(fzn_node_idle_due(&s, &none, t + 3u * idle + 2000u, idle), "not asked again an idle time later");
	/* WHETHER IT MAY WAS NOT LEARNED, sec 2269: soon again, and where the idle time is shorter, then. */
	fzn_node_idle_unsaid(&s, t + 3u * idle + 2000u, idle, 60000u);
	CHECK(!fzn_node_idle_due(&s, &none, t + 3u * idle + 61999u, idle) && fzn_node_idle_due(&s, &none, t + 3u * idle + 62000u, idle),
	      "a bus that did not answer once keeps the machine on a whole idle time");
	CHECK(!fzn_node_idle_due(&s, &none, t + 3u * idle + 130000u, idle), "and after that it is due every minute");
	s.asked = t;
	fzn_node_idle_unsaid(&s, t, 50000u, 60000u);
	CHECK(s.asked == t, "an idle time shorter than the wait is made longer");
	/* AWAKE AFTER A SLEEP longer than its idle time, sec 2214: as after a start. */
	fzn_node_idle_woke(&s, t + 9u * idle);
	CHECK(!fzn_node_idle_due(&s, &none, t + 9u * idle, idle), "switched off as it woke, before hearing anybody");
	CHECK(!fzn_node_idle_due(&s, &none, t + 11u * idle, idle), "awake, switched off before hearing anybody");
	s.caught_up = t + 11u * idle;
	CHECK(!fzn_node_idle_due(&s, &none, t + 12u * idle - 1u, idle) && fzn_node_idle_due(&s, &none, t + 12u * idle, idle),
	      "awake, the idle time is not counted from when it heard another");
	memset(&s, 0, sizeof(s));
	fzn_node_idle_woke(&s, t);
	CHECK(!s.woke, "a host with no start yet woke");
}

static void test_the_wake(void)
{
	static const char *const BAD[] = { "", "frob", "lan", "lan aa:bb:cc", "lan aa:bb:cc:dd:ee:gg",
		                           "lan aa:bb:cc:dd:ee:ff 1.2.3", "lan aa:bb:cc:dd:ee:ff 1.2.3.4:0",
		                           "lan aa:bb:cc:dd:ee:ff 1.2.3.400", "lan aa:bb:cc:dd:ee:ff x y",
		                           "object", "object Plug", "object plug extra" };
	const uint8_t mac[6] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
	uint8_t packet[FZN_WAKE_PACKET_LEN], back[256];
	fzn_wake_t w;
	struct sockaddr_in at;
	socklen_t at_len = sizeof(at);
	char text[64];
	size_t i;
	int fd;

	for (i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++)
		CHECK(!fzn_wake_parse((const uint8_t *)BAD[i], strlen(BAD[i]), &w), BAD[i]);
	CHECK(fzn_wake_parse((const uint8_t *)"lan AA-BB-CC-DD-EE-FF", 21u, &w) && w.kind == FZN_WAKE_LAN
	              && memcmp(w.mac, mac, 6u) == 0 && w.port == FZN_WAKE_PORT && w.address[0] == 255u
	              && w.address[3] == 255u,
	      "a MAC alone did not broadcast to port 9");
	CHECK(fzn_wake_parse((const uint8_t *)"object backup_plug", 18u, &w) && w.kind == FZN_WAKE_OBJECT
	              && strcmp(w.object, "backup_plug") == 0,
	      "an object wake was not read");
	fzn_wake_packet(mac, packet);
	CHECK(packet[0] == 0xffu && packet[5] == 0xffu && memcmp(packet + 6, mac, 6u) == 0
	              && memcmp(packet + 96, mac, 6u) == 0,
	      "the magic packet is not six 0xff and the MAC sixteen times");

	/* SENT, to a port on this host, and read back whole. */
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	memset(&at, 0, sizeof(at));
	at.sin_family = AF_INET;
	at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	CHECK(fd >= 0 && bind(fd, (struct sockaddr *)&at, sizeof(at)) == 0
	              && getsockname(fd, (struct sockaddr *)&at, &at_len) == 0,
	      "no port to send a wake to");
	snprintf(text, sizeof(text), "lan aa:bb:cc:dd:ee:ff 127.0.0.1:%u", (unsigned)ntohs(at.sin_port));
	CHECK(fzn_wake_parse((const uint8_t *)text, strlen(text), &w) && fzn_wake_send_lan(&w) == 0,
	      "a wake was not sent");
	CHECK(fd >= 0 && recv(fd, back, sizeof(back), 0) == (ssize_t)FZN_WAKE_PACKET_LEN
	              && memcmp(back, packet, FZN_WAKE_PACKET_LEN) == 0,
	      "the wake sent was not the magic packet");
	if (fd >= 0)
		close(fd);
}

/* ---- alarms, sec 1818 ------------------------------------------------- */

static size_t alarm_said(const fzn_node_alarms_t *a, fzn_origin_t origin, const char *line)
{
	fzn_request_t req;

	memset(reply, 0, sizeof(reply));
	if (!fzn_vocabulary_split((const uint8_t *)line, strlen(line), &req))
		return 0;
	return fzn_node_alarms_local((void *)a, origin, &req, reply, sizeof(reply));
}

static size_t alarms_told;

static void on_alarm(void)
{
	alarms_told++;
}

/* WHAT SEVERAL HOSTS SAY ALIKE, sec 2166: another device gone silent, said by two. */
static void test_alarms_said_alike(void)
{
	static const char SILENT[] = "fzn.silent.7777777777777777";
	fzn_node_records_cache_t cache;
	fzn_node_records_t nr = { &B, &SIGN, &me, now_ms, NULL, NULL, &cache, NULL, NULL, NULL, NULL };
	fzn_node_alarms_t a = { &nr, NULL, on_alarm, 3600000u };
	uint8_t other[FZN_PUBKEY_LEN];
	char want[512];
	uint64_t start, first;

	memset(&cache, 0, sizeof(cache));
	memset(&node, 0, sizeof(node));
	memset(&me, 0, sizeof(me));
	memset(me.pubkey, 0x44, sizeof(me.pubkey));
	memset(other, 0x33, sizeof(other));
	me.sign = &SIGN;
	clock_ms = 1793500000000ull;
	first = clock_ms;
	signing_as = 0x44;

	/* THE OTHER SAYS IT FIRST, this one later, neither having heard it since before. */
	a.self = other;
	fzn_node_alarms_pass_begin();
	fzn_node_alarms_pass_say(SILENT, FZN_NODE_ALARM_WARNING, "not heard for %d day(s)", 1);
	fzn_node_alarms_pass_since(first - 90000u);
	fzn_node_alarms_pass_say("fzn.disk.store", FZN_NODE_ALARM_WARNING, "its disk is filling");
	CHECK(fzn_node_alarms_pass_end(&a, 1) == 2u, "the other host's alarms were not raised");
	clock_ms += 600000u;
	start = clock_ms;
	a.self = me.pubkey;
	fzn_node_alarms_pass_begin();
	fzn_node_alarms_pass_say(SILENT, FZN_NODE_ALARM_WARNING, "not heard for %d day(s)", 1);
	fzn_node_alarms_pass_since(first - 90000u);
	fzn_node_alarms_pass_say("fzn.disk.store", FZN_NODE_ALARM_WARNING, "its disk is filling");
	CHECK(fzn_node_alarms_pass_end(&a, 1) == 2u, "this host's alarms were not raised");
	snprintf(want, sizeof(want),
	         "ok 0 3 0 3333333333333333,fzn.disk.store,warning,%llu,0,its%%20disk%%20is%%20filling "
	         "3333333333333333,%s,warning,%llu,0,not%%20heard%%20for%%201%%20day(s) "
	         "4444444444444444,fzn.disk.store,warning,%llu,0,its%%20disk%%20is%%20filling\n",
	         (unsigned long long)(first / 1000u), SILENT, (unsigned long long)(first / 1000u),
	         (unsigned long long)(start / 1000u));
	(void)alarm_said(&a, FZN_ORIGIN_SAME_USER, "list alarm");
	CHECK(strlen(reply) == strlen(want) && strstr(reply, "ok 0 3 0 ") == reply && strstr(reply, "3333333333333333,fzn.silent.")
	              && !strstr(reply, "4444444444444444,fzn.silent.") && strstr(reply, "3333333333333333,fzn.disk")
	              && strstr(reply, "4444444444444444,fzn.disk"),
	      "one silent device said by two hosts was not listed once, or two disks were listed as one");
	CHECK(alarm_said(&a, FZN_ORIGIN_SAME_USER, "list alarm 2") && strstr(reply, "ok 2 1 0 ") == reply,
	      "the second page did not go on from the first");

	/* SEEN ONCE, it stays seen as the one that said it stops. */
	CHECK(alarm_said(&a, FZN_ORIGIN_SAME_USER, "set alarm 3333333333333333 fzn.silent.7777777777777777 seen")
	              && replied("ok"),
	      "the alarm said alike could not be seen");
	a.self = other;
	CHECK(fzn_node_alarm_clear(&a, SILENT) == 1, "the other host's alarm would not clear");
	a.self = me.pubkey;
	snprintf(want, sizeof(want), "4444444444444444,%s,warning,%llu,1,", SILENT, (unsigned long long)(first / 1000u));
	CHECK(alarm_said(&a, FZN_ORIGIN_SAME_USER, "list alarm") && strstr(reply, want),
	      "the alarm, said by the next host, was not seen, or not since when it was first said");

	/* WORSE BY ONE OF THEM is what is listed, and has not been seen. */
	a.self = other;
	CHECK(fzn_node_alarm_raise(&a, SILENT, FZN_NODE_ALARM_ERROR, "worse") == 1, "the worse was not raised");
	a.self = me.pubkey;
	CHECK(alarm_said(&a, FZN_ORIGIN_SAME_USER, "list alarm") && strstr(reply, "3333333333333333,fzn.silent.")
	              && strstr(reply, ",error,") && strstr(reply, ",0,worse") && !strstr(reply, want),
	      "the worse of two said alike was not the one listed, or listed seen");
	a.self = other;
	CHECK(fzn_node_alarm_clear(&a, SILENT) == 1, "the worse would not clear");
	a.self = me.pubkey;

	/* HEARD MEANWHILE, it is a new silence: raised after a clearing, not of the old's since. */
	CHECK(fzn_node_alarm_clear(&a, SILENT) == 1, "this host's alarm would not clear");
	a.self = other;
	CHECK(fzn_node_alarm_raise(&a, SILENT, FZN_NODE_ALARM_WARNING, "left standing") == 1, "not raised");
	a.self = me.pubkey;
	clock_ms += 7200000u;
	fzn_node_alarms_pass_begin();
	fzn_node_alarms_pass_say(SILENT, FZN_NODE_ALARM_WARNING, "not heard for %d day(s)", 1);
	fzn_node_alarms_pass_since(clock_ms - 1000u);
	(void)fzn_node_alarms_pass_end(&a, 0);
	a.self = other;
	(void)fzn_node_alarm_clear(&a, SILENT);
	a.self = me.pubkey;
	snprintf(want, sizeof(want), "4444444444444444,%s,warning,%llu,0,", SILENT, (unsigned long long)(clock_ms / 1000u));
	CHECK(alarm_said(&a, FZN_ORIGIN_SAME_USER, "list alarm") && strstr(reply, want),
	      "a silence begun after the device was heard took an older one's since");

	/* ITS FIGURES MOVED wait an hour; a word, or a level, does not. */
	clock_ms += 60000u;
	fzn_node_alarms_pass_begin();
	fzn_node_alarms_pass_say(SILENT, FZN_NODE_ALARM_WARNING, "not heard for %d day(s)", 12);
	CHECK(fzn_node_alarms_pass_end(&a, 0) == 0u, "a figure moved a minute later was written to every host");
	fzn_node_alarms_pass_begin();
	fzn_node_alarms_pass_say(SILENT, FZN_NODE_ALARM_WARNING, "not heard for %d week(s)", 12);
	CHECK(fzn_node_alarms_pass_end(&a, 0) == 1u, "a word moved was not written");
	clock_ms += 3600001u;
	fzn_node_alarms_pass_begin();
	fzn_node_alarms_pass_say(SILENT, FZN_NODE_ALARM_WARNING, "not heard for %d week(s)", 13);
	CHECK(fzn_node_alarms_pass_end(&a, 0) == 1u, "a figure moved was not written an hour later");
	fzn_node_alarms_pass_begin();
	fzn_node_alarms_pass_say(SILENT, FZN_NODE_ALARM_ERROR, "not heard for %d week(s)", 14);
	CHECK(fzn_node_alarms_pass_end(&a, 0) == 1u, "a level moved was not written at once");
	fzn_node_records_cache_free(&cache);
}

static void test_the_alarms(void)
{
	fzn_node_records_cache_t cache;
	fzn_node_records_t nr = { &B, &SIGN, &me, now_ms, NULL, NULL, &cache, NULL, NULL, NULL, NULL };
	fzn_node_alarms_t a = { &nr, NULL, on_alarm, 0u };
	char want[512];
	uint64_t start;

	memset(&cache, 0, sizeof(cache));
	memset(&node, 0, sizeof(node));
	memset(&me, 0, sizeof(me));
	memset(me.pubkey, 0x44, sizeof(me.pubkey));
	me.sign = &SIGN;
	a.self = me.pubkey;
	clock_ms = 1793500000000ull;
	start = clock_ms;
	signing_as = 0x44;
	alarms_told = 0;

	CHECK(fzn_node_alarm_raise(&a, "fzn.disk", FZN_NODE_ALARM_ERROR, "the disk is full") == 1
	              && alarms_told == 1u,
	      "an alarm was not raised");
	clock_ms += 10000u;
	CHECK(fzn_node_alarm_raise(&a, "fzn.disk", FZN_NODE_ALARM_ERROR, "the disk is full") == 0
	              && alarms_told == 1u,
	      "an alarm raised again as it stood was written again");
	CHECK(fzn_node_alarm_raise(&a, "fzn.disk", FZN_NODE_ALARM_CRITICAL, "the disk is full") == 1,
	      "an alarm's level moving was not written");
	snprintf(want, sizeof(want), "ok 0 1 0 4444444444444444,fzn.disk,critical,%llu,0,the%%20disk%%20is%%20full\n",
	         (unsigned long long)(start / 1000u));
	CHECK(alarm_said(&a, FZN_ORIGIN_SAME_USER, "list alarm") && strcmp(reply, want) == 0,
	      "an alarm was not listed with its first since");
	CHECK(fzn_node_alarm_raise(&a, "Bad", FZN_NODE_ALARM_ERROR, "x") < 0
	              && fzn_node_alarm_raise(&a, "fzn.x", FZN_NODE_ALARM_ERROR, "") < 0,
	      "a malformed alarm was raised");

	/* NO CAP ON A SUBJECT BUT THE RECORD'S VALUE (the holder: no arbitrary
	 * limits): raidcfgd's 39 bytes, and one of 150, raised, seen and cleared;
	 * a subject and sentence past the value's 256 bytes refused before any
	 * write. */
	{
		char lng[160], line[400];

		memset(lng, 'a', 150u);
		memcpy(lng, "raidcfgd.", 9u);
		lng[150] = '\0';
		CHECK(fzn_node_alarm_raise(&a, "raidcfgd.slot-0-array-b-logica.82c56c21", FZN_NODE_ALARM_WARNING, "39")
		              == 1
		              && fzn_node_alarm_raise(&a, lng, FZN_NODE_ALARM_WARNING, "long") == 1,
		      "a subject of 39 or 150 bytes was not raised");
		snprintf(line, sizeof(line), "set alarm 4444444444444444 %s seen", lng);
		CHECK(alarm_said(&a, FZN_ORIGIN_SAME_USER, line) && replied("ok")
		              && alarm_said(&a, FZN_ORIGIN_SAME_USER, "list alarm") && strstr(reply, lng),
		      "a 150-byte subject could not be seen, or was listed cut");
		snprintf(line, sizeof(line), "add alarm %s warning %s", lng, lng);
		CHECK(alarm_said(&a, FZN_ORIGIN_SAME_USER, line) && replied("malformed"),
		      "a subject and sentence past the record's value were taken");
		CHECK(fzn_node_alarm_clear(&a, lng) == 1
		              && fzn_node_alarm_clear(&a, "raidcfgd.slot-0-array-b-logica.82c56c21") == 1,
		      "the long subjects would not clear");
	}

	/* SEEN quiets it; cleared and raised again, it is unseen. */
	CHECK(alarm_said(&a, FZN_ORIGIN_SAME_USER, "set alarm 4444444444444444 fzn.disk seen") && replied("ok"),
	      "an alarm could not be seen");
	CHECK(alarm_said(&a, FZN_ORIGIN_SAME_USER, "list alarm") && strstr(reply, ",critical,") && strstr(reply, ",1,the"),
	      "an alarm seen was not listed seen");
	CHECK(fzn_node_alarm_clear(&a, "fzn.disk") == 1 && fzn_node_alarm_clear(&a, "fzn.disk") == 0,
	      "an alarm was not cleared once");
	CHECK(alarm_said(&a, FZN_ORIGIN_SAME_USER, "list alarm") && strcmp(reply, "ok 0 0 0\n") == 0,
	      "a cleared alarm was listed");
	clock_ms += 10000u;
	CHECK(fzn_node_alarm_raise(&a, "fzn.disk", FZN_NODE_ALARM_ERROR, "the disk is full") == 1
	              && alarm_said(&a, FZN_ORIGIN_SAME_USER, "list alarm") && strstr(reply, ",0,the"),
	      "an alarm raised again kept the seen of the last time");

	/* A PASS: said is raised, fzn. not said is cleared, a program's kept. */
	CHECK(alarm_said(&a, FZN_ORIGIN_SAME_USER, "add alarm raidcfgd.array warning RAID 6 degraded")
	              && replied("ok"),
	      "a program's alarm was refused");
	CHECK(alarm_said(&a, FZN_ORIGIN_SAME_USER, "add alarm fzn.disk warning fake") && replied("denied"),
	      "a program raised fuzznet's own alarm");
	CHECK(alarm_said(&a, FZN_ORIGIN_LOCAL, "list alarm") && replied("denied"),
	      "another user listed the alarms");
	fzn_node_alarms_pass_begin();
	fzn_node_alarms_pass_say("fzn.clock", FZN_NODE_ALARM_WARNING, "the clock is %d s ahead", 90);
	CHECK(fzn_node_alarms_pass_end(&a, 1) == 2u, "a pass did not raise one and clear one");
	CHECK(alarm_said(&a, FZN_ORIGIN_SAME_USER, "list alarm") && strstr(reply, "fzn.clock,warning")
	              && strstr(reply, "raidcfgd.array,warning") && !strstr(reply, "fzn.disk"),
	      "a pass left the wrong alarms standing");
	fzn_node_alarms_pass_begin();
	fzn_node_alarms_pass_say("fzn.clock", FZN_NODE_ALARM_WARNING, "the clock is %d s ahead", 90);
	CHECK(fzn_node_alarms_pass_end(&a, 1) == 0u, "a pass finding the same wrote again");
	/* RIGHT AFTER A START, raising only: a check not yet run clears nothing. */
	fzn_node_alarms_pass_begin();
	CHECK(fzn_node_alarms_pass_end(&a, 0) == 0u && alarm_said(&a, FZN_ORIGIN_SAME_USER, "list alarm")
	              && strstr(reply, "fzn.clock"),
	      "a pass that may not clear cleared an alarm");
	fzn_node_alarms_pass_begin();
	fzn_node_alarms_pass_say("fzn.clock", FZN_NODE_ALARM_WARNING, "the clock is %d s ahead", 90);
	(void)fzn_node_alarms_pass_end(&a, 1);
	fzn_node_alarms_pass_begin();
	CHECK(fzn_node_alarms_pass_end(&a, 1) == 1u
	              && alarm_said(&a, FZN_ORIGIN_SAME_USER, "list alarm") && !strstr(reply, "fzn.clock")
	              && strstr(reply, "raidcfgd.array"),
	      "a check finding nothing did not clear its alarm alone");
	CHECK(alarm_said(&a, FZN_ORIGIN_SAME_USER, "remove alarm raidcfgd.array") && replied("ok")
	              && alarm_said(&a, FZN_ORIGIN_SAME_USER, "list alarm") && strcmp(reply, "ok 0 0 0\n") == 0,
	      "a program could not clear its own alarm");
	/* A CHECK'S LONG SENTENCE is said cut to the record, not refused unsaid:
	 * a named file's subject and its reason past the 256 bytes together. */
	{
		char subject[80], why[220];

		memset(why, 'w', sizeof(why) - 1u);
		why[sizeof(why) - 1u] = '\0';
		snprintf(subject, sizeof(subject), "fzn.named.%s", "a-name-of-fifty-three-bytes-for-a-block-list-to-land-x");
		fzn_node_alarms_pass_begin();
		fzn_node_alarms_pass_say(subject, FZN_NODE_ALARM_ERROR, "not landed: %s", why);
		CHECK(fzn_node_alarms_pass_end(&a, 1) == 1u && alarm_said(&a, FZN_ORIGIN_SAME_USER, "list alarm")
		              && strstr(reply, subject),
		      "a check's sentence past the record was not said at all");
		fzn_node_alarms_pass_begin();
		fzn_node_alarms_pass_say(subject, FZN_NODE_ALARM_ERROR, "not landed: %s", why);
		CHECK(fzn_node_alarms_pass_end(&a, 1) == 0u, "a cut sentence was written again each pass");
		fzn_node_alarms_pass_begin();
		(void)fzn_node_alarms_pass_end(&a, 1);
	}
	/* A NAME PAST ASCII in a sentence: said as it stands since sec 2087,
	 * where sec 2078 wrote it %XX and the record before refused it. Cut
	 * whole at the record's end, never inside a character; what would
	 * not draw, or hides, %XX. */
	{
		char wide[400];
		size_t i;

		fzn_node_alarms_pass_begin();
		fzn_node_alarms_pass_say("fzn.contact.fight.c385", FZN_NODE_ALARM_CRITICAL,
		                         "%s has heard from a device you took out", "\xc3\x85sa Berg");
		CHECK(fzn_node_alarms_pass_end(&a, 1) == 1u && alarm_said(&a, FZN_ORIGIN_SAME_USER, "list alarm")
		              && strstr(reply, "fzn.contact.fight.c385")
		              && strstr(reply, ",\xc3\x85sa%20Berg%20has%20heard%20from"),
		      "a sentence naming a contact past ASCII was not said as it stands");
		for (i = 0; i + 2u < sizeof(wide); i += 2u) {
			wide[i] = '\xc3';
			wide[i + 1u] = '\x85';
		}
		wide[i] = '\0';
		fzn_node_alarms_pass_begin();
		fzn_node_alarms_pass_say("fzn.contact.fight.c385", FZN_NODE_ALARM_CRITICAL, "%s", wide);
		CHECK(fzn_node_alarms_pass_end(&a, 1) == 1u && alarm_said(&a, FZN_ORIGIN_SAME_USER, "list alarm")
		              && strstr(reply, "fzn.contact.fight.c385") && strstr(reply, ",\xc3\x85\xc3\x85")
		              && !strstr(reply, "%c3") && strstr(reply, "\xc3\x85\n"),
		      "a sentence all past ASCII was not said cut whole to the record");
		fzn_node_alarms_pass_begin();
		fzn_node_alarms_pass_say("fzn.contact.fight.c385", FZN_NODE_ALARM_CRITICAL,
		                         "%s has heard from a device you took out", "\xe2\x80\xae" "Bob\xc2\x85");
		CHECK(fzn_node_alarms_pass_end(&a, 1) == 1u && alarm_said(&a, FZN_ORIGIN_SAME_USER, "list alarm")
		              && strstr(reply, ",%25e2%2580%25aeBob%25c2%2585%20has%20heard"),
		      "a sentence with an override or a control in a name was not said %XX");
		fzn_node_alarms_pass_begin();
		(void)fzn_node_alarms_pass_end(&a, 1);
	}
	{
		fzn_retain_rule_t d[16];

		CHECK(fzn_node_records_defaults(d, 16u) == 12u && d[1].data == FZN_RETAIN_RECORDS
		              && d[2].data == FZN_RETAIN_RECORDS && d[3].data == FZN_RETAIN_RECORDS,
		      "holds and alarms are not each host's newest alone by default");
	}
	fzn_node_records_cache_free(&cache);
}

/* ---- named files, sec 1821 ---------------------------------------------- */

static int sha_is(const void *in, size_t n, const char *hex)
{
	uint8_t d[FZN_SHA256_LEN];
	char hex_got[2u * FZN_SHA256_LEN + 1u];
	size_t i;

	fzn_sha256(in, n, d);
	for (i = 0; i < FZN_SHA256_LEN; i++)
		snprintf(hex_got + 2u * i, 3u, "%02x", d[i]);
	return strcmp(hex_got, hex) == 0;
}

static void test_named_files(void)
{
	static char million[1000000];
	char dir[] = "/tmp/fzn-named-XXXXXX", path[256], fresh[256], value[400];
	uint8_t sha[FZN_SHA256_LEN], landed[FZN_SHA256_LEN];
	fzn_named_t n, back;
	fzn_sha256_t s;
	FILE *f;
	size_t i;

	/* FIPS 180-4's examples, and one fed in pieces. */
	CHECK(sha_is("", 0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), "sha256 of nothing");
	CHECK(sha_is("abc", 3, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "sha256 of abc");
	CHECK(sha_is("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56,
	             "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
	      "sha256 across two blocks");
	memset(million, 'a', sizeof(million));
	CHECK(sha_is(million, sizeof(million), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"),
	      "sha256 of a million a");
	fzn_sha256_init(&s);
	for (i = 0; i < sizeof(million); i += 333)
		fzn_sha256_update(&s, million + i, sizeof(million) - i < 333 ? sizeof(million) - i : 333);
	fzn_sha256_final(&s, sha);
	CHECK(sha[0] == 0xcd && sha[31] == 0xd0, "sha256 fed in pieces differs");

	CHECK(fzn_named_name_ok("block-ads", 9) && fzn_named_name_ok("geo.se_v4", 9) && !fzn_named_name_ok("Ads", 3)
	              && !fzn_named_name_ok("a/b", 3) && !fzn_named_name_ok("", 0),
	      "a name's words");
	memset(&n, 0, sizeof(n));
	memset(n.ref, 'a', 2u * FZN_NODE_FILE_REF_LEN);
	fzn_sha256("abc", 3, n.sha256);
	n.length = 3;
	CHECK(fzn_named_format(&n, value, sizeof(value)) && fzn_named_parse((const uint8_t *)value, strlen(value), &back)
	              && !strcmp(back.ref, n.ref) && !memcmp(back.sha256, n.sha256, FZN_SHA256_LEN) && back.length == 3u
	              && strlen(value) <= FZN_SETTING_VALUE_MAX,
	      "a pointer did not come back as written, or past a record's value");
	CHECK(!fzn_named_parse((const uint8_t *)"aa bb 3", 7, &back), "a short pointer was read");

	/* LANDING: checked, renamed, its digest beside it; a mismatch never landed. */
	CHECK(mkdtemp(dir) != NULL, "no directory to land in");
	snprintf(path, sizeof(path), "%s/list", dir);
	snprintf(fresh, sizeof(fresh), "%s/list.fzn-new", dir);
	f = fopen(fresh, "w");
	fputs("abc", f);
	fclose(f);
	CHECK(!fzn_named_landed(path, landed), "something landed before anything did");
	CHECK(fzn_named_land(fresh, path, n.sha256) == FZN_NAMED_LANDED && fzn_named_landed(path, landed)
	              && !memcmp(landed, n.sha256, FZN_SHA256_LEN) && access(fresh, F_OK) != 0,
	      "a file was not landed by rename with its digest");
	f = fopen(fresh, "w");
	fputs("abd", f);
	fclose(f);
	CHECK(fzn_named_land(fresh, path, n.sha256) == FZN_NAMED_MISMATCH && access(fresh, F_OK) != 0
	              && fzn_sha256_file(path, sha, NULL) == 0 && !memcmp(sha, n.sha256, FZN_SHA256_LEN),
	      "bytes not matching their pointer replaced the landed file");
	snprintf(fresh, sizeof(fresh), "%s/list.sha256", dir);
	(void)unlink(fresh);
	(void)unlink(path);
	(void)rmdir(dir);
	CHECK(access(dir, F_OK) != 0, "the landing directory was left behind");
}

int main(void)
{
	test_a_record_filed();
	test_the_verbs();
	test_named_objects_in_binary();
	test_a_record_held_to_its_window();
	test_the_trim();
	test_the_trim_in_parts();
	test_the_rules();
	test_the_lists();
	test_a_keep_by_list();
	test_a_listing_under_a_prefix();
	test_named_objects();
	test_the_cache_resolves_as_the_records();
	test_pages_resumed_are_pages_read();
	test_the_hostup_holds();
	test_waking_and_idling();
	test_the_wake();
	test_the_alarms();
	test_alarms_said_alike();
	test_named_files();
	if (failures) {
		fprintf(stderr, "node records_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("node records_test: all %d checks passed\n", checks);
	return 0;
}
