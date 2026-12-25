/* node/meter.h, sec 685: every family by its owner's constants, a cause
 * envelope looked through, a file's root kept as the key, rows by peer and
 * key, a window's rate, and eviction that keeps a family's sums whole. */
#include "../meter.h"
#include "../meter_binary.h"
#include "../../wire/cmd.h"
#include "../../wire/status.h"
#include "../../wire/generated/meter_local.h"
#include "../types.h"
#include "../members.h"
#include "../messages.h"
#include "../contact_devices.h"
#include "../../log/cause.h"
#include "../../notes/sync.h"
#include "../../spool/message.h"
#include "../../log/gather.h"
#include "../../record/exchange.h"
#include "../reconcile.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
static int checks;

static void check_at(int ok, int line, const char *what)
{
	checks++;
	if (!ok) {
		failures++;
		printf("  FAIL meter_test.c:%d: %s\n", line, what);
	}
}

#define CHECK(cond, what) check_at((cond) ? 1 : 0, __LINE__, (what))

static fzn_meter_family_t of(unsigned version, unsigned type)
{
	uint8_t p[2] = { (uint8_t)version, (uint8_t)type };
	uint8_t key[FZN_METER_KEY_MAX];
	size_t key_len = 9;

	return fzn_meter_family_of(p, sizeof(p), key, &key_len);
}

static void test_the_families(void)
{
	/* ONE FAMILY A CMD, sec 1085. */
	CHECK(of(FZN_CMD_NOTES, FZN_NOTES_SYNC_INDEX_QUERY) == FZN_METER_NOTES
	              && of(FZN_CMD_NOTES, FZN_NOTES_SYNC_GIVEN) == FZN_METER_NOTES,
	      "notes sync is not notes");
	CHECK(of(FZN_CMD_MEMBERS, FZN_NODE_MEMBERS_QUERY) == FZN_METER_MEMBERS,
	      "members is not members");
	CHECK(of(FZN_CMD_MESSAGES, FZN_NODE_MESSAGES_GIVE) == FZN_METER_MESSAGES
	              && of(FZN_CMD_MESSAGES, FZN_NODE_MESSAGES_HOLDING) == FZN_METER_MESSAGES,
	      "messages is not messages");
	CHECK(of(FZN_CMD_CONTACTS, FZN_CONTACT_DEVICES_OFFER) == FZN_METER_CONTACT_DEVICES,
	      "contact devices is not contact devices");
	CHECK(of(FZN_CMD_REACH, FZN_SUBCMD_REACH_RELAY) == FZN_METER_RELAY
	              && of(FZN_CMD_REACH, FZN_SUBCMD_REACH_NOTIFY) == FZN_METER_INTRODUCE
	              && of(FZN_CMD_REACH, FZN_SUBCMD_REACH_ROUTING_ASK) == FZN_METER_INTRODUCE
	              && of(FZN_CMD_GROUPS, FZN_SUBCMD_GROUPS_LINES) == FZN_METER_GROUPS
	              && of(FZN_CMD_STREAMS, FZN_SUBCMD_STREAMS_RECORDS) == FZN_METER_STREAMS
	              && of(FZN_CMD_FILES, FZN_SUBCMD_FILES_REFS) == FZN_METER_FILE_REFS,
	      "one of fuzznetd's own types is in the wrong family");
	CHECK(of(FZN_CMD_EXTENSION, 0) == FZN_METER_EXTENSION
	              && of(FZN_CMD_EXTENSION, 255) == FZN_METER_EXTENSION
	              && of(FZN_CMD_CALL, 1) == FZN_METER_OTHER && of(FZN_CMD_STATUS, 0) == FZN_METER_OTHER
	              && of(FZN_CMD_TIME, FZN_SUBCMD_TIME_ASK) == FZN_METER_OTHER,
	      "the extensions' range, or what nobody allocated, is wrong");
	CHECK(of(FZN_CMD_GATHER, 1) == FZN_METER_LOGS
	              && of(FZN_CMD_EXCHANGE, 1) == FZN_METER_JOURNAL
	              && of(FZN_CMD_RECONCILE, 1) == FZN_METER_RECONCILE
	              && of(FZN_CMD_FILES, FZN_MSG_DATA) == FZN_METER_FILES && of(5, 1) == FZN_METER_OTHER,
	      "a version byte's family is wrong");
	{
		uint8_t key[FZN_METER_KEY_MAX];
		size_t key_len = 0;

		CHECK(fzn_meter_family_of((const uint8_t *)"get status", 10u, key, &key_len)
		              == FZN_METER_VERBS && key_len == 0u,
		      "a verb line is not verbs");
	}
	CHECK(strcmp(fzn_meter_family_name(FZN_METER_CONTACT_DEVICES), "contact-devices") == 0
	              && strcmp(fzn_meter_family_name(FZN_METER_FAMILIES), "other") == 0,
	      "a family's name is wrong");
}

/* A NAME THE ENVELOPE WILL CARRY, as cause_test makes one. */
static fzn_entry_name_t name(uint8_t seed)
{
	fzn_entry_name_t n;

	memset(&n, 0, sizeof(n));
	memset(n.machine, 0x3c, sizeof(n.machine));
	strcpy(n.user, "root");
	strcpy(n.program, "fuzznetd");
	n.pid = 4121u;
	n.start_ms = 1727778896123u;
	n.position = seed;
	return n;
}

static void test_a_file_root_through_a_cause(void)
{
	uint8_t want[FZN_MSG_WANT_LEN], wrapped[256], key[FZN_METER_KEY_MAX];
	fzn_entry_name_t cause, origin;
	size_t key_len = 0, n = 0;

	memset(want, 0, sizeof(want));
	want[0] = FZN_CMD_FILES;
	want[1] = FZN_MSG_WANT;
	memset(want + FZN_MSG_WANT_OFF_ROOT, 0xab, 32u);
	CHECK(fzn_meter_family_of(want, sizeof(want), key, &key_len) == FZN_METER_FILES
	              && key_len == 32u && key[0] == 0xab && key[31] == 0xab,
	      "a WANT's root is not its key");
	cause = name(7u);
	origin = name(2u);
	CHECK(fzn_cause_wrap(&cause, &origin, want, sizeof(want), wrapped, sizeof(wrapped), &n)
	              == FZN_CAUSE_OK,
	      "fixture: a WANT in a cause envelope");
	key_len = 0;
	CHECK(fzn_meter_family_of(wrapped, n, key, &key_len) == FZN_METER_FILES && key_len == 32u
	              && key[0] == 0xab,
	      "a cause envelope was not looked through");
}

static size_t ask(const fzn_meter_t *m, fzn_origin_t origin, fzn_verb_t verb, const char *arg,
                  char *reply, size_t cap);

static size_t rows_of(const fzn_meter_t *m, fzn_meter_family_t family)
{
	uint64_t up, down, rup, rdown;
	size_t rows;

	fzn_meter_family_totals(m, family, &up, &down, &rup, &rdown, &rows);
	return rows;
}

/* THE ROW OF `family` and `peer` as `list transfer` gives it, into `out`: 1. */
static int row_said(const fzn_meter_t *m, const char *family, const char *peer, char *out,
                    size_t cap)
{
	static char reply[65536];
	char want[256];
	const char *at, *end;

	(void)snprintf(want, sizeof(want), " %s,%s,", family, peer);
	if (!ask(m, FZN_ORIGIN_SAME_USER, FZN_VERB_LIST, "transfer", reply, sizeof(reply))
	    || !(at = strstr(reply, want)))
		return 0;
	at++;
	end = strpbrk(at, " \n");
	(void)snprintf(out, cap, "%.*s", (int)(end ? end - at : (long)strlen(at)), at);
	return 1;
}

static void test_the_table(void)
{
	static fzn_meter_t m;
	uint8_t root[32];
	char row[512], want[512];
	size_t i;

	memset(&m, 0, sizeof(m));
	memset(root, 7, sizeof(root));
	fzn_meter_count(&m, FZN_METER_FILES, "10.0.0.1:1", root, 32u, 100u, 0u, 1000u);
	fzn_meter_count(&m, FZN_METER_FILES, "10.0.0.1:1", root, 32u, 0u, 50000u, 1002u);
	fzn_meter_count(&m, FZN_METER_FILES, "10.0.0.1:1", NULL, 0u, 7u, 0u, 1002u);
	fzn_meter_count(&m, FZN_METER_NOTES, "10.0.0.1:1", NULL, 0u, 3u, 4u, 1002u);
	CHECK(rows_of(&m, FZN_METER_FILES) == 2u && rows_of(&m, FZN_METER_NOTES) == 1u,
	      "rows are not one a peer and key, a table a family");
	(void)snprintf(want, sizeof(want), "files,10.0.0.1:1,%s,100,50000,0,0,1000,1002",
	               "0707070707070707070707070707070707070707070707070707070707070707");
	CHECK(row_said(&m, "files", "10.0.0.1:1", row, sizeof(row)) && strcmp(row, want) == 0,
	      "a row's sums or times are wrong");
	/* THE WINDOW CLOSES at the first count past it: 50100 bytes over
	 * the six seconds it ran. */
	fzn_meter_count(&m, FZN_METER_FILES, "10.0.0.1:1", root, 32u, 0u, 0u, 1006u);
	(void)snprintf(want, sizeof(want), "files,10.0.0.1:1,%s,100,50000,%u,%u,1000,1006",
	               "0707070707070707070707070707070707070707070707070707070707070707",
	               100u / 6u, 50000u / 6u);
	CHECK(row_said(&m, "files", "10.0.0.1:1", row, sizeof(row)) && strcmp(row, want) == 0,
	      "the window's rate is wrong");
	/* A FULL TABLE evicts its least recently active row, its bytes kept. */
	for (i = 0; i < FZN_METER_ROWS_MAX; i++) {
		char peer[24];

		(void)snprintf(peer, sizeof(peer), "10.0.1.%zu:1", i);
		fzn_meter_count(&m, FZN_METER_MESSAGES, peer, NULL, 0u, 10u, 1u, 2000u + i);
	}
	fzn_meter_count(&m, FZN_METER_MESSAGES, "10.0.2.0:1", NULL, 0u, 5u, 5u, 3000u);
	CHECK(rows_of(&m, FZN_METER_MESSAGES) == FZN_METER_ROWS_MAX
	              && m.evicted_up[FZN_METER_MESSAGES] == 10u
	              && m.evicted_down[FZN_METER_MESSAGES] == 1u && rows_of(&m, FZN_METER_FILES) == 2u,
	      "the full table did not evict its oldest, or another family's rows moved");
	CHECK(row_said(&m, "messages", "10.0.2.0:1", row, sizeof(row))
	              && !row_said(&m, "messages", "10.0.1.0:1", row, sizeof(row)),
	      "the row evicted was not the least recently active");
	/* A PEER PAST THE BOUND is cut, not refused. */
	{
		char long_peer[200], cut[FZN_METER_PEER_MAX + 1u];

		memset(long_peer, 'p', sizeof(long_peer) - 1u);
		long_peer[sizeof(long_peer) - 1u] = '\0';
		memset(cut, 'p', FZN_METER_PEER_MAX);
		cut[FZN_METER_PEER_MAX] = '\0';
		fzn_meter_count(&m, FZN_METER_LOGS, long_peer, NULL, 0u, 1u, 0u, 4000u);
		CHECK(rows_of(&m, FZN_METER_LOGS) == 1u && row_said(&m, "logs", cut, row, sizeof(row)),
		      "a long peer was not cut to the bound");
	}
}

static size_t ask(const fzn_meter_t *m, fzn_origin_t origin, fzn_verb_t verb, const char *arg,
                  char *reply, size_t cap)
{
	fzn_request_t r;

	memset(&r, 0, sizeof(r));
	r.parsed = verb;
	r.arg = (const uint8_t *)arg;
	r.arg_len = strlen(arg);
	return fzn_meter_local(m, origin, &r, reply, cap);
}

/* THE VERBS: totals whole, pages within one reply giving each row once,
 * and the refusals. */
static void test_the_verbs(void)
{
	static fzn_meter_t m;
	/* TWICE THE CAP ASKED WITH, so a page past it is a failed check rather
	 * than a smashed stack. */
	char reply[2048];
	const size_t cap = 1024u;
	size_t i, from = 0, seen = 0, pages = 0;

	memset(&m, 0, sizeof(m));
	for (i = 0; i < 40u; i++) {
		char peer[24];
		uint8_t root[32];

		(void)snprintf(peer, sizeof(peer), "10.0.3.%zu:1", i);
		memset(root, (int)i, sizeof(root));
		fzn_meter_count(&m, FZN_METER_FILES, peer, root, 32u, 1u, 2u, 100u);
	}
	fzn_meter_count(&m, FZN_METER_NOTES, "10.0.0.9:1", NULL, 0u, 5u, 6u, 100u);
	m.evicted_up[FZN_METER_NOTES] = 10u;
	CHECK(ask(&m, FZN_ORIGIN_SAME_USER, FZN_VERB_GET, "transfer", reply, sizeof(reply)) > 0
	              && strcmp(reply, "ok notes,15,6 files,40,80\n") == 0,
	      "get transfer's totals are not each family's, evicted bytes in");
	for (;;) {
		char arg[32], *w;
		size_t n, rows = 0;

		(void)snprintf(arg, sizeof(arg), "transfer %zu", from);
		n = ask(&m, FZN_ORIGIN_SAME_USER, FZN_VERB_LIST, arg, reply, cap);
		CHECK(n > 0 && n < cap && strncmp(reply, "ok 41 ", 6) == 0,
		      "a page is not within one reply, or does not say the total");
		if (!n || strncmp(reply, "ok 41 ", 6) != 0)
			return;
		w = strchr(reply + 6, ' ');
		while (w && w[1] && w[1] != '\n') {
			rows++;
			w = strchr(w + 1, ' ');
		}
		if (!rows)
			break;
		seen += rows;
		from += rows;
		pages++;
		if (pages > 50u)
			break;
	}
	CHECK(seen == 41u && pages >= 2u, "the pages did not give every row once over pages");
	CHECK(ask(&m, FZN_ORIGIN_LOCAL, FZN_VERB_LIST, "transfer", reply, sizeof(reply)) > 0
	              && strncmp(reply, "denied", 6) == 0,
	      "another user read the traffic");
	CHECK(ask(&m, FZN_ORIGIN_SAME_USER, FZN_VERB_LIST, "transfer x", reply, sizeof(reply)) > 0
	              && strncmp(reply, "malformed", 9) == 0,
	      "a FROM that is no number was taken");
	CHECK(ask(&m, FZN_ORIGIN_SAME_USER, FZN_VERB_LIST, "sticker", reply, sizeof(reply)) == 0,
	      "another subject was answered");
}

/* THE ANSWER IN BINARY, sec 1177, as the client reads it. */
static uint8_t said[64][FZN_NODE_METER_BINARY_MAX];
static size_t said_len[64], n_said;

static int put(void *ctx, const uint8_t *msg, size_t len)
{
	(void)ctx;
	if (n_said >= 64u || len > sizeof(said[0]))
		return 0;
	memcpy(said[n_said], msg, len);
	said_len[n_said++] = len;
	return 1;
}

static int op_of(size_t i, situ_view_t *b)
{
	situ_msg_t m;
	situ_view_t v;

	situ_msg_init(&m, said[i], (uint32_t)said_len[i]);
	if (fzn_meter_local_message_view(&m, 0u, (uint32_t)said_len[i], &v) != SITU_OK
	    || fzn_meter_local_message_validate(v) != SITU_OK)
		return -1;
	switch (fzn_meter_local_message_op_get(v)) {
	case FZN_METER_LOCAL_OP_FAMILY_ROW:
		return fzn_meter_local_message_body_family_row_view(v, b) == SITU_OK ? 1 : -1;
	case FZN_METER_LOCAL_OP_TRANSFER_ROW:
		return fzn_meter_local_message_body_transfer_row_view(v, b) == SITU_OK ? 2 : -1;
	default:
		return -1;
	}
}

/* `get transfer`'s families then `list transfer`'s rows, in one answer: the
 * same meter as the verbs' test, each family's totals evicted bytes in, a
 * file's root decoded from its row's name, a chat row keyless, and a STATUS
 * ok to end it; a row sent as a request refused as malformed. */
static void test_in_binary(void)
{
	static fzn_meter_t m;
	static const uint8_t ask_all[] = { FZN_CMD_TRANSFER, FZN_METER_LOCAL_OP_TRANSFERS };
	uint8_t wrong[FZN_NODE_METER_BINARY_MAX];
	size_t wrong_len = 0;
	situ_view_t b;
	fzn_status_t code;
	const uint8_t *why;
	size_t why_len, i, rows = 0, keyed = 0;
	uint8_t root[32];

	memset(&m, 0, sizeof(m));
	for (i = 0; i < 40u; i++) {
		char peer[24];

		(void)snprintf(peer, sizeof(peer), "10.0.3.%zu:1", i);
		memset(root, (int)i, sizeof(root));
		fzn_meter_count(&m, FZN_METER_FILES, peer, root, 32u, 1u, 2u, 100u);
	}
	fzn_meter_count(&m, FZN_METER_NOTES, "10.0.0.9:1", NULL, 0u, 5u, 6u, 100u);
	m.evicted_up[FZN_METER_NOTES] = 10u;
	n_said = 0;
	CHECK(fzn_node_meter_binary(&m, ask_all, sizeof(ask_all), put, NULL) && n_said == 2u + 41u + 1u,
	      "the binary answer was not two families, 41 rows and a STATUS");
	CHECK(n_said >= 2u && op_of(0, &b) == 1 && fzn_meter_local_family_row_family_len(b) == 5u
	              && memcmp(fzn_meter_local_family_row_family_ptr(b), "notes", 5u) == 0
	              && fzn_meter_local_family_row_up_get(b) == 15u && fzn_meter_local_family_row_down_get(b) == 6u
	              && op_of(1, &b) == 1 && fzn_meter_local_family_row_up_get(b) == 40u
	              && fzn_meter_local_family_row_down_get(b) == 80u,
	      "the families in binary were not get transfer's, evicted bytes in");
	for (i = 2u; i + 1u < n_said; i++) {
		if (op_of(i, &b) != 2)
			continue;
		rows++;
		if (fzn_meter_local_transfer_row_has_key_get(b)) {
			const uint8_t *k = fzn_meter_local_transfer_row_key_ptr(b);
			const uint8_t *peer = fzn_meter_local_transfer_row_peer_ptr(b);
			size_t peer_len = fzn_meter_local_transfer_row_peer_len(b);
			unsigned n = 0;

			/* `10.0.3.N:1` holds root N repeated. */
			if (peer_len > 7u && sscanf((const char *)peer + 7, "%u", &n) == 1 && k[0] == (uint8_t)n
			    && k[31] == (uint8_t)n && fzn_meter_local_transfer_row_up_get(b) == 1u
			    && fzn_meter_local_transfer_row_down_get(b) == 2u)
				keyed++;
		}
	}
	CHECK(rows == 41u && keyed == 40u, "the rows in binary were not the listing's, each file's root its own");
	CHECK(n_said && fzn_status_read(said[n_said - 1u], said_len[n_said - 1u], &code, &why, &why_len)
	              && code == FZN_STATUS_OK,
	      "the binary answer did not end with a STATUS ok");
	/* A WHOLE ROW SENT AS A REQUEST, which parses: only its op says it is
	 * no request -- a bare op byte is refused before the op is looked at. */
	wrong_len = said_len[2];
	memcpy(wrong, said[2], wrong_len);
	n_said = 0;
	CHECK(fzn_node_meter_binary(&m, wrong, wrong_len, put, NULL) && n_said == 1u
	              && fzn_status_read(said[0], said_len[0], &code, &why, &why_len) && code == FZN_STATUS_MALFORMED,
	      "a row sent as a request was answered as the listing");
}

static void test_the_suite_can_tell_pass_from_fail(void)
{
	int before = failures;

	CHECK(0, "deliberate");
	CHECK(failures == before + 1, "a failing check did not count");
	failures = before;
	checks -= 1;
}

/* BY RULE, sec 2068: a rule's bytes under its own rows, its rate read back,
 * another rule's untouched, the families' sums and `list transfer` as they
 * were; and a rule's request looked through as a cause envelope is. */
static void test_by_rule(void)
{
	static fzn_meter_t m;
	static char before[65536], after[65536];
	static const uint8_t want[] = { FZN_CMD_NOTES, 1u, 0u, 0u };
	static const uint8_t rule[FZN_CAUSE_RULE_LEN] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	uint8_t env[64], key[FZN_METER_KEY_MAX];
	uint64_t ru = 0, rd = 0, ou = 0, od = 0, up, down, rup, rdown;
	size_t len = 0, key_len = 0, rows;

	fzn_meter_count(&m, FZN_METER_LOGS, "10.0.0.2:7000", NULL, 0u, 100u, 200u, 1000u);
	(void)ask(&m, FZN_ORIGIN_SAME_USER, FZN_VERB_LIST, "transfer", before, sizeof(before));
	fzn_meter_rule_count(&m, "0102030405060708", 10000u, 0u, 1000u);
	fzn_meter_rule_count(&m, "0102030405060708", 0u, 50000u, 1006u);
	fzn_meter_rule_count(&m, "0102030405060708", 1u, 1u, 1012u);
	fzn_meter_rule_rates(&m, "0102030405060708", &ru, &rd);
	fzn_meter_rule_rates(&m, "aaaaaaaaaaaaaaaa", &ou, &od);
	CHECK(rd > 0u && ou == 0u && od == 0u, "a rule's rate is its own, and another rule counted nothing has none");
	(void)ask(&m, FZN_ORIGIN_SAME_USER, FZN_VERB_LIST, "transfer", after, sizeof(after));
	fzn_meter_family_totals(&m, FZN_METER_LOGS, &up, &down, &rup, &rdown, &rows);
	CHECK(strcmp(before, after) == 0 && up == 100u && down == 200u && rows == 1u,
	      "rows by rule change neither `list transfer` nor a family's sums");
	fzn_meter_rule_count(&m, "not-a-rule", 5u, 5u, 1013u);
	CHECK(fzn_metrics_get(&m.metrics, "meter/rule/up/not-a-rule") == NULL
	              && fzn_metrics_get(&m.metrics, "meter/rule/down/not-a-rule") == NULL
	              && fzn_metrics_get(&m.metrics, "meter/rule/down/0102030405060708") != NULL,
	      "a rule named by no id is counted nowhere, where an id has its rows");
	CHECK(fzn_cause_wrap_rule(rule, want, sizeof(want), env, sizeof(env), &len) == FZN_CAUSE_OK
	              && fzn_meter_family_of(env, len, key, &key_len) == FZN_METER_NOTES,
	      "a rule's request is counted as the family inside it");
	free(m.room);
}

int main(void)
{
	test_by_rule();
	test_the_families();
	test_a_file_root_through_a_cause();
	test_the_table();
	test_the_verbs();
	test_in_binary();
	test_the_suite_can_tell_pass_from_fail();

	printf("meter_test: %d checks, %d failure(s)\n", checks, failures);
	return failures == 0 ? 0 : 1;
}
