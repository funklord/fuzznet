/*
 * THE TYPED CLIENT AGAINST A RUNNING NODE, sec 1098: `rpc_probe SOCKET`.
 *
 * rpc_test checks fzn_rpc_ against the grammar the client believes; this
 * checks the belief. Each call is made to a fresh host's fuzznetd and must
 * come back FZN_RPC_OK with an answer that parsed -- a verb renamed, a field
 * added in the middle or a reply word changed on the daemon's side fails here
 * by the call's name. Run by `tool/live_rpc.py`, which starts the daemon.
 *
 * `rpc_probe SOCKET asked line|note|group WHO|TITLE|NAME TEXT ID WAIT_MS`
 * (sec 2027) instead makes one write under the caller's id -- a line to WHO,
 * a note under the top, a group -- waiting WAIT_MS, and prints `rc=N
 * made=HEX`: what tool/live_asked.py asks of a node it has stopped, and again.
 *
 * `rpc_probe SOCKET join DEVICE_SOCKET ROOT_ADDRESS DEVICE_ADDRESS` (sec 2048)
 * instead joins a fresh device to the host at SOCKET, every step held to the
 * binary leg, and prints `joined`: what tool/live_rpc.py's phase p asks.
 *
 * Exit 0 when every call read, 1 when one did not, 2 on usage.
 */
#define _DEFAULT_SOURCE 1
#include "../local/rpc.h"
#include "../local/rpc_err.h"
#include "../hex/hex.h"
#include "../location/location.h"
#include "../wire/status.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static fzn_rpc_t c;
static int failed, made;

/* THE ASKED MODE, sec 2027: one write, its code and what it made. */
static int asked(int argc, char **argv)
{
	static fzn_rpc_group_create_resp_t group;
	uint8_t id[16], written[32];
	size_t i;
	int rc;

	memset(written, 0, sizeof written);
	if (argc != 8 || strlen(argv[6]) != 32)
		return 2;
	for (i = 0; i < 16; i++) {
		unsigned x = 0;

		if (sscanf(argv[6] + 2 * i, "%2x", &x) != 1)
			return 2;
		id[i] = (uint8_t)x;
	}
	c.wait_ms = (unsigned)strtoul(argv[7], NULL, 10);
	if (!strcmp(argv[3], "line"))
		rc = fzn_rpc_group_send_as(&c, argv[4], strlen(argv[4]), argv[5], strlen(argv[5]), id);
	else if (!strcmp(argv[3], "note"))
		rc = fzn_rpc_note_add_asked(&c, NULL, 1, argv[4], strlen(argv[4]), id, written);
	else if (!strcmp(argv[3], "group")) {
		rc = fzn_rpc_group_create_asked(&c, argv[4], strlen(argv[4]), id, &group);
		memcpy(written, group.chat_id, 32);
	} else
		return 2;
	printf("rc=%d made=", rc);
	for (i = 0; i < 32; i++)
		printf("%02x", written[i]);
	printf(" answered=%d said=%s\n", c.answered, c.error);
	return 0;
}

static void said(const char *call, int rc)
{
	made++;
	if (rc == FZN_RPC_OK && !c.unreadable)
		return;
	failed++;
	fprintf(stderr, "rpc_probe: %s: %s (%d)\n", call, c.error, rc);
}

static void said_binary(const char *call, int rc)
{
	made++;
	if (strncmp(c.asked, "binary", 6) == 0 && rc == FZN_RPC_OK && !c.unreadable)
		return;
	failed++;
	fprintf(stderr, "rpc_probe: %s: %s (%d, asked %s)\n", call, c.error, rc, c.asked);
}

/* A NODE THAT READS NO BINARY, stood in for: every request comes back as its STATUS malformed,
 * and the client asks again by the verb, of the node itself. */
static int no_binary(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap, size_t *reply_len)
{
	size_t n;

	(void)ctx;
	(void)msg;
	(void)len;
	n = fzn_status_write(reply + 2, reply_cap - 2u, FZN_STATUS_MALFORMED, NULL);
	reply[0] = (uint8_t)(n >> 8);
	reply[1] = (uint8_t)n;
	*reply_len = n + 2u;
	return FZN_RPC_OK;
}

#define ASK(call, ...) said(#call, call(&c, __VA_ARGS__))
/* ASKED AND ANSWERED IN BINARY, and read -- never asked again as a verb. */
#define BINARY(call, ...) said_binary(#call, call(&c, __VA_ARGS__))

/* A GROUP'S CALLS, each naming it by its id alone, sec 2177. The calls that need another user in
 * it are refused for that, in words, and not as a request that could not be made. */
static void by_id(const char *group, const uint8_t chat_id[32], const char *named, const char *renamed)
{
	static fzn_rpc_group_show_resp_t show;
	static fzn_rpc_group_history_show_resp_t history;
	static fzn_rpc_group_line_t lines[4];
	static const uint8_t nobody[32] = { 0x5a };
	fzn_rpc_group_host_t *hosts = NULL;
	size_t count = 0, approvals, needed;
	int on = -1, held = -1, rc;

	ASK(fzn_rpc_group_show, group, 64, &show);
	made++;
	if (strcmp(show.group_name, named) != 0 || show.group_name_len != strlen(named) || memcmp(show.chat_id, chat_id, 32) != 0) {
		failed++;
		fprintf(stderr, "rpc_probe: a group shown by its id is called %s, not %s, or has another id\n", show.group_name, named);
	}
	ASK(fzn_rpc_group_members, group, 64, &show);
	made++;
	if (strcmp(show.group_name, named) != 0 || show.member_count != 1u) {
		failed++;
		fprintf(stderr, "rpc_probe: a group's members by its id: called %s, %zu of them\n", show.group_name, show.member_count);
	}
	ASK(fzn_rpc_group_water, group, 64, &show);
	ASK(fzn_rpc_group_lines, group, 64, lines, 4, &count);
	ASK(fzn_rpc_group_history_show, group, 64, NULL, 0, &history);
	ASK(fzn_rpc_group_hosts, group, 64, &hosts, &count);
	free(hosts);
	ASK(fzn_rpc_group_notebook_held, group, 64, &held);
	ASK(fzn_rpc_group_earlier, group, 64, 0);
	ASK(fzn_rpc_group_earlier_get, group, 64, &on);
	ASK(fzn_rpc_group_earlier, group, 64, 1);
	made++;
	if (on != 0) {
		failed++;
		fprintf(stderr, "rpc_probe: a group set by its id to give no earlier lines reads %d\n", on);
	}
	ASK(fzn_rpc_group_send, group, 64, "by its id", 9);
#define REFUSED(call, ...) \
	do { \
		rc = call(&c, __VA_ARGS__); \
		made++; \
		if (rc == FZN_RPC_OK || !c.answered) { \
			failed++; \
			fprintf(stderr, "rpc_probe: %s by a group's id was not put to the node: %d %s\n", #call, rc, c.error); \
		} \
	} while (0)
	REFUSED(fzn_rpc_group_add_member, group, 64, "probe_nobody", 12);
	REFUSED(fzn_rpc_group_remove_member, group, 64, "probe_nobody", 12);
	REFUSED(fzn_rpc_group_admin, group, 64, "probe_nobody", 12, 1, &approvals, &needed);
	REFUSED(fzn_rpc_group_host_out, group, 64, nobody, 1);
#undef REFUSED
	ASK(fzn_rpc_group_rename, group, 64, renamed, strlen(renamed));
	ASK(fzn_rpc_group_members, group, 64, &show);
	made++;
	if (strcmp(show.group_name, renamed) != 0) {
		failed++;
		fprintf(stderr, "rpc_probe: a group renamed by its id is called %s\n", show.group_name);
	}
}

/* EVERY REQUEST A CALL MADE, by leg, sec 2048: counted from the client's own
 * entries -- `answered by` a socket is a verb's, `asked of` one binary -- so
 * a step asked in text inside a call that ends in binary is seen. */
static int text_asked, binary_asked, legs_seen;

static void leg_seen(void *ctx, fzn_entry_level_t level, const char *subsystem, const char *text)
{
	(void)ctx;
	(void)level;
	(void)subsystem;
	if (strstr(text, "` answered by "))
		text_asked++, legs_seen = 1;
	else if (strstr(text, "` asked of "))
		binary_asked++, legs_seen = 1;
}

/* NO STEP OF IT ASKED AS A VERB, and read -- or, where REFUSED, refused in
 * the node's words and not done. */
static void only_binary(const char *call, int rc, int refused)
{
	made++;
	if (!text_asked && (binary_asked || !legs_seen) && !c.unreadable
	    && (refused ? rc != FZN_RPC_OK && c.answered && c.error[0] : rc == FZN_RPC_OK))
		return;
	failed++;
	fprintf(stderr, "rpc_probe: %s: %d asked as a verb, %d in binary: %s (%d)\n", call, text_asked, binary_asked,
	        c.error, rc);
}

#define ONLY_BINARY(refused, call, ...)                                                                    \
	do {                                                                                                \
		text_asked = binary_asked = 0;                                                              \
		only_binary(#call, call(&c, __VA_ARGS__), refused);                                         \
	} while (0)

/* THE JOIN MODE, sec 2048: `rpc_probe ROOT_SOCKET join DEVICE_SOCKET ROOT_ADDRESS
 * DEVICE_ADDRESS` -- a fresh device asks to join with a name and its address,
 * the root lets it in, and the device installs the approval: the device then
 * serves under the root's user, and no step asked anything as a verb. Prints
 * `joined` and exits 0, or says which step did not. */
static int join_mode(int argc, char **argv)
{
	static fzn_rpc_host_join_request_resp_t request;
	static fzn_rpc_host_join_approve_resp_t approval;
	static fzn_rpc_host_join_install_resp_t installed;
	static fzn_rpc_t device;
	uint8_t root_host[32], root_user[32], host[32], user[32];
	int rc;

	if (argc != 6)
		return 2;
	fzn_rpc_init(&device);
	if (fzn_rpc_set_node_socket(&device, argv[3]) != 0)
		return 2;
	c.log = leg_seen;
	device.log = leg_seen;
	text_asked = binary_asked = 0;
	if ((rc = fzn_rpc_identity(&c, root_host, root_user)) != FZN_RPC_OK
	    || (rc = fzn_rpc_host_join_request(&device, "probe-device", 12, argv[5], strlen(argv[5]), &request))
	               != FZN_RPC_OK) {
		fprintf(stderr, "rpc_probe: join: the request: %s %s (%d)\n", c.error, device.error, rc);
		return 1;
	}
	if ((rc = fzn_rpc_host_join_approve(&c, request.blob, request.blob_len, argv[4], strlen(argv[4]), &approval))
	    != FZN_RPC_OK) {
		fprintf(stderr, "rpc_probe: join: the approval: %s (%d)\n", c.error, rc);
		return 1;
	}
	if ((rc = fzn_rpc_host_join_install(&device, approval.blob, approval.blob_len, &installed)) != FZN_RPC_OK
	    || !installed.registered) {
		fprintf(stderr, "rpc_probe: join: the install: %s (%d)\n", device.error, rc);
		return 1;
	}
	if ((rc = fzn_rpc_identity(&device, host, user)) != FZN_RPC_OK || memcmp(user, root_user, 32) != 0
	    || memcmp(host, installed.host.host_pubkey, 32) != 0) {
		fprintf(stderr, "rpc_probe: join: the device does not serve under the root's user: %s (%d)\n", device.error,
		        rc);
		return 1;
	}
	if (text_asked || (legs_seen && !binary_asked)) {
		fprintf(stderr, "rpc_probe: join: %d step(s) asked as a verb, %d in binary\n", text_asked, binary_asked);
		return 1;
	}
	printf("joined%s\n", legs_seen ? "" : " (this client logs nothing, so which leg answered was not seen)");
	return 0;
}

/* A RULE LISTED: nothing to do with it but have read it. */
static void probe_rule(void *ctx, const fzn_rpc_visit_rule_t *r)
{
	(void)ctx;
	(void)r;
}

/* AN ALARM, A LOST MACHINE OR A HOLD LISTED: nothing to do with it but have
 * read it. */
static void probe_alarm(void *ctx, const fzn_rpc_alarm_t *a)
{
	(void)ctx;
	(void)a;
}

static void probe_lost(void *ctx, const fzn_rpc_lost_t *l)
{
	(void)ctx;
	(void)l;
}

static void probe_host_value(void *ctx, const uint8_t host[32], const uint8_t *value, size_t value_len)
{
	(void)ctx;
	(void)host;
	(void)value;
	(void)value_len;
}

static void probe_hold(void *ctx, const fzn_rpc_hostup_hold_t *h)
{
	(void)ctx;
	(void)h;
}

/* A NAMED FILE LISTED: nothing to do with it but have read it. */
static void probe_named(void *ctx, const fzn_rpc_named_t *n)
{
	(void)ctx;
	(void)n;
}

/* AN INVITE LISTED: the one the probe made counted. */
static void probe_invite(void *ctx, const fzn_rpc_invite_t *one)
{
	if (!strcmp(one->machine, "probe-phone"))
		++*(size_t *)ctx;
}

/* A GROUP OR A COPY OF THE DUPLICATES: a fresh host has none to hand over. */
static int probe_group(void *ctx, const char *how, const uint8_t (*roots)[FZN_RPC_BLOB_HASH_LEN], size_t n)
{
	(void)ctx;
	(void)how;
	(void)roots;
	(void)n;
	return 1;
}

static int probe_copy(void *ctx, const fzn_rpc_duplicate_copy_t *copy)
{
	(void)ctx;
	(void)copy;
	return 1;
}

/* THE ESTATE'S DEVICES AND MACHINES IN BINARY, sec 1955: what a fresh host
 * has offering, its invites, machines, leaving and clients, each read; and
 * an invite made for a machine, listed, and ended by its code. */
static void probe_estate(void)
{
	static fzn_rpc_offer_t offers[4];
	static fzn_rpc_machine_t machines[8];
	static fzn_rpc_client_t clients[4];
	static fzn_rpc_apart_t apart;
	static char code[512];
	size_t count = 0, listed = 0;

	ASK(fzn_rpc_device_found, offers, 4u, &count);
	ASK(fzn_rpc_machines, machines, 8u, &count);
	ASK(fzn_rpc_client_list, clients, 4u, &count);
	ASK(fzn_rpc_apart, &apart);
	/* AN ADDRESS TO INVITE TO, which a fresh host has not. */
	ASK(fzn_rpc_config_set, "net.address", 11, "127.0.0.1 9", 11, NULL, 0, NULL);
	ASK(fzn_rpc_invite_for, "probe-phone", code, sizeof code);
	ASK(fzn_rpc_invites, probe_invite, &listed);
	if (listed != 1u) {
		failed++;
		fprintf(stderr, "rpc_probe: the invite made for a machine was listed %zu times\n", listed);
	}
	if (code[0])
		ASK(fzn_rpc_invite_end, code);
	listed = 0;
	ASK(fzn_rpc_invites, probe_invite, &listed);
	if (listed) {
		failed++;
		fprintf(stderr, "rpc_probe: the invite ended by its code was still listed\n");
	}
}

/* NO CONTACT IS CHECKED on a fresh host; any said is counted wrong. */
static void checked_none(void *ctx, const uint8_t key[32], uint64_t checked_s)
{
	(void)ctx;
	(void)key;
	(void)checked_s;
	failed++;
	fprintf(stderr, "rpc_probe: a fresh host said a contact was checked\n");
}

/* A ROW OF EACH, taken and let be (sec 2081). */
static int probe_rule_budget(void *ctx, const fzn_rpc_rule_budget_t *r)
{
	(void)ctx;
	(void)r;
	return 1;
}

static int probe_rule_evaluated(void *ctx, const fzn_rpc_rule_evaluated_t *r)
{
	(void)ctx;
	(void)r;
	return 1;
}

/* A TASK LISTED, AND A PLACE PLANNED (sec 2212), counted. */
static unsigned probe_tasks, probe_places;
static void probe_task(void *ctx, const fzn_rpc_task_t *t)
{
	(void)ctx;
	probe_tasks += !strcmp(t->name, "probe_task") && t->state == FZN_RPC_TASK_OPEN && !strncmp(t->text, "do=probe ", 9);
}
static void probe_place(void *ctx, const fzn_rpc_task_place_t *p)
{
	(void)ctx;
	probe_places += strstr(p->facts, "probe.disk=9") != NULL;
}

int main(int argc, char **argv)
{
	static fzn_rpc_status_resp_t status;
	static fzn_rpc_object_list_resp_t objects;
	static fzn_rpc_sync_load_t load;
	static fzn_rpc_peer_list_resp_t peers;
	static fzn_rpc_group_list_resp_t groups;
	static fzn_rpc_sibling_list_resp_t siblings;
	static fzn_rpc_peer_request_list_resp_t requests;
	static fzn_rpc_library_list_all_t library;
	static fzn_rpc_transfer_list_resp_t transfers;
	static fzn_rpc_delivery_list_resp_t deliveries;
	static fzn_rpc_relay_status_resp_t relay;
	static fzn_rpc_notes_shares_resp_t shares;
	static fzn_rpc_cap_list_resp_t caps;
	static fzn_rpc_cap_granted_resp_t granted;
	static fzn_rpc_prekey_show_resp_t prekey;
	static fzn_rpc_log_show_resp_t log;
	static fzn_rpc_leg_list_resp_t legs;
	static fzn_rpc_location_status_resp_t location;
	static fzn_rpc_clock_list_t clocks;
	static fzn_rpc_clock_estate_t clock;
	static fzn_rpc_sticker_packs_t stickers;
	static fzn_rpc_config_schema_resp_t schema;
	static fzn_rpc_config_get_resp_t setting;
	static fzn_rpc_group_create_resp_t made_group;
	static fzn_rpc_object_t object;
	static fzn_rpc_unread_entry_t unread[8];
	static fzn_rpc_search_page_t page;
	static fzn_rpc_sticker_match_resp_t recent;
	size_t count = 0, total = 0, i;
	int found = 0;

	if (argc != 2 && (argc < 3 || (strcmp(argv[2], "asked") != 0 && strcmp(argv[2], "join") != 0))) {
		fprintf(stderr, "usage: rpc_probe SOCKET [asked line|note|group WHO TEXT ID WAIT_MS | join DEVICE_SOCKET "
		                "ROOT_ADDRESS DEVICE_ADDRESS]\n");
		return 2;
	}
	fzn_rpc_init(&c);
	if (fzn_rpc_set_node_socket(&c, argv[1]) != 0) {
		fprintf(stderr, "rpc_probe: %s is no usable socket path\n", argv[1]);
		return 2;
	}
	if (argc > 2 && !strcmp(argv[2], "join")) {
		const int r = join_mode(argc, argv);

		if (r == 2)
			fprintf(stderr, "usage: rpc_probe SOCKET join DEVICE_SOCKET ROOT_ADDRESS DEVICE_ADDRESS\n");
		return r;
	}
	if (argc > 2) {
		const int r = asked(argc, argv);

		if (r == 2)
			fprintf(stderr, "usage: rpc_probe SOCKET asked line|note|group WHO TEXT ID WAIT_MS\n");
		return r;
	}

	/* WHAT A FRESH HOST HAS TO SAY, each read whole. */
	ASK(fzn_rpc_status, &status);
	ASK(fzn_rpc_object_list, &objects);
	ASK(fzn_rpc_sync_load, &load);
	ASK(fzn_rpc_peer_list, &peers);
	ASK(fzn_rpc_sibling_list, &siblings);
	ASK(fzn_rpc_peer_request_list, &requests);
	ASK(fzn_rpc_library_list, &library);
	ASK(fzn_rpc_transfer_list, &transfers);
	ASK(fzn_rpc_delivery_list, &deliveries);
	ASK(fzn_rpc_relay_status, &relay);
	ASK(fzn_rpc_notes_shares, &shares);
	ASK(fzn_rpc_cap_list, &caps);
	ASK(fzn_rpc_cap_granted, &granted);
	ASK(fzn_rpc_prekey_show, &prekey);
	ASK(fzn_rpc_log_show, &log);
	ASK(fzn_rpc_leg_list, &legs);
	ASK(fzn_rpc_location_status, &location);
	ASK(fzn_rpc_clock_list, &clocks);
	ASK(fzn_rpc_clock_get, &clock);
	probe_estate();
	/* EVERYONE'S LINES FROM A PLACE, IN BINARY (sec 2006): a fresh host's
	 * none, read with where the page ended, never asked as a verb. */
	{
		static fzn_rpc_inbox_entry_t lines[4];
		fzn_rpc_lines_place_t place;
		size_t line_count = 0;
		int more = 0;
		memset(&place, 0, sizeof(place));
		BINARY(fzn_rpc_inbox_lines_after, "", 0, &place, lines, 4, &line_count, &more);
	}
	/* WHO MAY LOG IN, IN BINARY (sec 1959): a fresh host's logins for the
	 * network read by the binary leg, never asked again as a verb, so a
	 * host that routes none of the category is seen here. */
	{
		static fzn_rpc_login_t logins[4];
		size_t login_count = 0;
		BINARY(fzn_rpc_login_list, "network", logins, 4, &login_count);
	}
	/* MORE OF THE LOGINS, AND THE ESTATE'S RULES, IN BINARY (sec 1974): each
	 * reading a fresh host answers held to the binary leg. */
	{
		static fzn_rpc_login_certificate_t certificates[4];
		static fzn_rpc_login_authority_t authorities[4];
		fzn_rpc_visit_why_t why;
		size_t n = 0;
		BINARY(fzn_rpc_login_certificates, certificates, 4, &n);
		BINARY(fzn_rpc_login_authorities, "network", authorities, 4, &n);
		BINARY(fzn_rpc_visit_rules, probe_rule, NULL);
		BINARY(fzn_rpc_visit_members, NULL, NULL);
		BINARY(fzn_rpc_visit_why, "login:nobody", "", &why);
	}
	/* THE DOOR AND THE VISITS, IN BINARY (sec 2001): a fresh host's door
	 * settings, a form of proof, who visits and where this user was let in,
	 * each read by the binary leg. */
	{
		static fzn_rpc_door_admin_t admins[4];
		static fzn_rpc_visitor_t visitors[4];
		static fzn_rpc_visited_t visited[4];
		char audience[17], where[FZN_RPC_VISIT_WHERE_MAX + 1];
		size_t n = 0;
		int taken = 0;
		BINARY(fzn_rpc_door, audience);
		BINARY(fzn_rpc_visit_outside, where);
		BINARY(fzn_rpc_door_admins, admins, 4, &n);
		BINARY(fzn_rpc_login_form, "network", "mschap", &taken);
		BINARY(fzn_rpc_visitors, visitors, 4, &n);
		BINARY(fzn_rpc_visited, visited, 4, &n);
		{
			static fzn_rpc_door_subject_t subjects[8];
			BINARY(fzn_rpc_door_subjects, subjects, 8, &n);
		}
		/* A DOOR OPENED, read back, its code asked, and shut again. */
		BINARY(fzn_rpc_door_set, "network");
		BINARY(fzn_rpc_door, audience);
		if (strcmp(audience, "network") != 0) {
			failed++;
			fprintf(stderr, "rpc_probe: the door opened read back as \"%s\"\n", audience);
		}
		{
			char code[FZN_RPC_VISIT_CODE_MAX + 1];
			BINARY(fzn_rpc_visit_code, code, sizeof code);
		}
		BINARY(fzn_rpc_door_set, "");
	}
	/* THIS USER'S MACHINES, IN BINARY (sec 2001): each reading a fresh host
	 * answers held to the binary leg -- its alarms, lost machines, holds, who
	 * it is, what it relays, the addresses others see and the hosts heard. */
	{
		static fzn_rpc_relay_status_resp_t relayed;
		static fzn_rpc_addr_observe_resp_t addresses;
		static fzn_rpc_lan_discover_resp_t lan;
		static const uint8_t nobody[32];
		int joined = 0;
		BINARY(fzn_rpc_alarm_list, probe_alarm, NULL);
		BINARY(fzn_rpc_lost_list, probe_lost, NULL);
		BINARY(fzn_rpc_hostup_list, probe_hold, NULL);
		BINARY(fzn_rpc_host_values, "host/version", probe_host_value, NULL);
		BINARY(fzn_rpc_relay_status, &relayed);
		BINARY(fzn_rpc_addr_observe, 0, &addresses);
		BINARY(fzn_rpc_lan_discover, 0, &lan);
		BINARY(fzn_rpc_device_joined, nobody, &joined);
		/* A FRESH HOST IS ASKING NOBODY (sec 2042): `get join` read as idle,
		 * which a window joining with a code ends its looking on. */
		{
			int asking = -1;

			said("fzn_rpc_device_join_asking", fzn_rpc_device_join_asking(&c, &asking));
			if (asking != 0) {
				failed++;
				fprintf(stderr, "rpc_probe: fzn_rpc_device_join_asking: a fresh host said %d, not idle\n", asking);
			}
			char why[FZN_RPC_JOIN_WHY_MAX + 1];

			BINARY(fzn_rpc_device_join_how, "FZI1:ABCD", 9u, &asking, why);
		}
		/* ITS STORE, ITS NAMED FILES AND ITS LOG (sec 2019), each held to the
		 * binary leg; a fresh host has logged its start. */
		{
			static fzn_rpc_log_show_resp_t logged;
			size_t held = 0;
			int in_memory = 0;

			BINARY(fzn_rpc_store_held, &in_memory, &held);
			BINARY(fzn_rpc_named_list, probe_named, NULL);
			BINARY(fzn_rpc_log_show, &logged);
			if (!logged.count) {
				failed++;
				fprintf(stderr, "rpc_probe: the log read in binary held nothing\n");
			}
		}
		if (!joined) {
			failed++;
			fprintf(stderr, "rpc_probe: who this host's user is was not read in binary\n");
		}
	}
	ASK(fzn_rpc_sticker_list, &stickers);
	/* EVERY SETTING THE NODE DECLARES, each row in the schema's words, and
	 * one read back with where it stands. */
	BINARY(fzn_rpc_config_schema, "", 0, &schema);
	if (!schema.count) {
		failed++;
		fprintf(stderr, "rpc_probe: the node declared no settings\n");
	}
	/* THE DECLARATIONS AND WHO HOLDS A SETTING, IN BINARY (sec 2019): one
	 * subtree read by the binary leg, its rows the whole schema's, and the
	 * holders of an estate setting a fresh host has none of. */
	{
		static fzn_rpc_config_schema_resp_t net;
		static fzn_rpc_config_status_resp_t holders;
		size_t k, whole = 0;

		BINARY(fzn_rpc_config_schema, "net", 3, &net);
		for (k = 0; k < schema.count; k++)
			whole += !strncmp(schema.entries[k].key, "net", 3);
		if (!net.count || net.count != whole) {
			failed++;
			fprintf(stderr, "rpc_probe: the net subtree read %zu declarations of %zu\n", net.count, whole);
		}
		BINARY(fzn_rpc_config_status, "message.unsend", 14, NULL, 0, &holders);
	}
	ASK(fzn_rpc_config_get, "net.address", 11, &setting);
	/* WHAT A RETENTION RULE WOULD WEIGH, IN BINARY (sec 2069): this host's
	 * and the estate's, nothing added. */
	{
		static fzn_rpc_weigh_t weighed;

		BINARY(fzn_rpc_rule_weigh, 0, "prune * age 7d", 14, &weighed);
		if (!weighed.weighed || weighed.hosts != 1u || weighed.reached_hosts != 1u || !weighed.stored_max) {
			failed++;
			fprintf(stderr, "rpc_probe: this host's rule weighed %d on %llu of %llu hosts\n", weighed.weighed,
			        (unsigned long long)weighed.reached_hosts, (unsigned long long)weighed.hosts);
		}
		BINARY(fzn_rpc_rule_weigh, 1, "keep messages age 30d", 21, &weighed);
		if (weighed.weighed || weighed.data != 1u) {
			failed++;
			fprintf(stderr, "rpc_probe: a message rule was weighed as counted (%d) or not as messages (%u)\n",
			        weighed.weighed, weighed.data);
		}
	}

	/* WHAT EACH RULE COSTS, IN BINARY (sec 2081): the rules judged, the
	 * rules in force evaluated, and a rule kept running and let be -- by an
	 * id no rule has, which the node takes all the same. */
	{
		BINARY(fzn_rpc_rule_budgets, probe_rule_budget, NULL);
		BINARY(fzn_rpc_rule_evaluate, probe_rule_evaluated, NULL);
		BINARY(fzn_rpc_rule_hold, "0123456789abcdef", FZN_RPC_RULE_KEEP);
		BINARY(fzn_rpc_rule_hold, "0123456789abcdef", FZN_RPC_RULE_UNKEEP);
	}

	/* A TASK, sec 2212: stated, planned, listed, none of it this program's to do, and dropped. */
	{
		static const char SAYS[] = "do=probe needs=nothing best=any wake=no until=never next=1m alive=3m longest=1h twice=harmless";
		static fzn_rpc_task_turn_t turn;
		char why[1024];
		int over = 0, got = 0;

		ASK(fzn_rpc_fact_set, "probe", "probe.disk=9", why, sizeof(why));
		ASK(fzn_rpc_task_add, "probe_task", SAYS, why, sizeof(why));
		ASK(fzn_rpc_task_plan, "probe_task", SAYS, why, sizeof(why), probe_place, NULL);
		ASK(fzn_rpc_task_list, probe_task, NULL);
		ASK(fzn_rpc_task_take, "other", 1u, &turn, &got);
		ASK(fzn_rpc_task_take, "other", 0u, &turn, &got);
		memset(&turn, 0, sizeof(turn));
		memcpy(turn.name, "probe_task", 11u);
		turn.stated_ms = turn.run = turn.turn = 1u;
		ASK(fzn_rpc_task_alive, &turn, &over);
		if (probe_tasks != 1u || probe_places != 1u || got || !over) {
			failed++;
			fprintf(stderr, "rpc_probe: a task was listed %u time(s), %u place(s) planned, a turn of another's given %d, over %d\n",
			        probe_tasks, probe_places, got, over);
		}
		if (fzn_rpc_task_add(&c, "probe_task2", "do=probe", why, sizeof(why)) != FZN_RPC_ERR_MALFORMED || !strstr(why, "needs= (")) {
			failed++;
			fprintf(stderr, "rpc_probe: a task that lacks its words was not told which: %s\n", why);
		}
		ASK(fzn_rpc_task_again, "probe_task");
		ASK(fzn_rpc_task_again_unless, "probe_task", &got);
		if (!got && !c.held) {
			failed++;
			fprintf(stderr, "rpc_probe: a task that is to be done now was not told as under way\n");
		}
		ASK(fzn_rpc_task_drop, "probe_task");
		ASK(fzn_rpc_fact_set, "probe", "", why, sizeof(why));
	}

	/* AND WHAT IT IS GIVEN, read back: an object, a group, the unread. */
	ASK(fzn_rpc_object_add, "probe_lamp", "on off");
	ASK(fzn_rpc_object_set, "probe_lamp", "on");
	ASK(fzn_rpc_object_get, "probe_lamp", &object, &found);
	if (!found || (strcmp(object.value, "on") != 0 && !c.held)) {
		failed++;
		fprintf(stderr, "rpc_probe: the object set was not read back: found %d, value %s\n",
		        found, object.value);
	}
	ASK(fzn_rpc_group_create, "probe_crew", 10, &made_group);
	ASK(fzn_rpc_group_list, &groups);
	for (i = 0, found = 0; i < groups.count; i++)
		found |= groups.entries[i].name_len == 10
		         && memcmp(groups.entries[i].name, "probe_crew", 10) == 0;
	if (!found) {
		failed++;
		fprintf(stderr, "rpc_probe: the group made was not listed\n");
	}
	/* A GROUP BY ITS ID, sec 2177: in binary, then as a node of before is asked, by the verb;
	 * and left by it. */
	{
		static fzn_rpc_group_create_resp_t ids;
		char id[65];

		ASK(fzn_rpc_group_create, "probe_ids", 9, &ids);
		fzn_hex_encode(ids.chat_id, 32, id);
		by_id(id, ids.chat_id, "probe_ids", "probe two");
		c.binary_answer = no_binary;
		by_id(id, ids.chat_id, "probe two", "probe_three");
		c.binary_answer = NULL;
		ASK(fzn_rpc_group_delete, id, 64);
	}
	ASK(fzn_rpc_unread_all, unread, 8, &count, &total);

	/* A PROCEDURE CALLED IN BINARY (sec 1411): the node's own `object`,
	 * which answers the probe's lamp; and one no node serves, refused as
	 * none rather than read. */
	{
		static uint8_t answer[4096];
		size_t answer_len = 0;
		int none;

		const char *want = object.value[0] ? object.value : "-";

		ASK(fzn_rpc_procedure, "object", (const uint8_t *)"get probe_lamp", 14, answer, sizeof answer, &answer_len);
		if (answer_len != strlen(want) || memcmp(answer, want, answer_len) != 0) {
			failed++;
			fprintf(stderr, "rpc_probe: the object procedure in binary said %.*s of the lamp, the object "
			        "call %s\n", (int)answer_len, (const char *)answer, want);
		}
		none = fzn_rpc_procedure(&c, "probenosuch", NULL, 0, answer, sizeof answer, &answer_len);
		made++;
		if (none != FZN_RPC_ERR_UNKNOWN_MSG_TYPE || !strstr(c.error, "no such procedure")) {
			failed++;
			fprintf(stderr, "rpc_probe: a procedure no node serves was not refused as none: %d %s\n", none,
			        c.error);
		}
	}

	/* THE ONE SEARCH, in binary (sec 1318): the group made found by its
	 * name among the contacts and groups; fetched and its page got; a
	 * contact that is not there refused, said rather than read. */
	ASK(fzn_rpc_search_list, NULL, "probe", NULL, &page);
	ASK(fzn_rpc_search_fetch, NULL, "probe", NULL, &total);
	ASK(fzn_rpc_search_get, &page);
	made++;
	if (fzn_rpc_search_list(&c, "nobody_here", "probe", NULL, &page) != FZN_RPC_ERR_NO_PEER) {
		failed++;
		fprintf(stderr, "rpc_probe: a search with no such contact was not refused as one: %s\n", c.error);
	}
	/* FILTERED (sec 1324): the group made is no line, so a filter for lines
	 * of a contact finds nothing and reads; a filter that is none is refused
	 * before anything is sent. */
	ASK(fzn_rpc_search_list_where, NULL, "probe", "where with=contact", NULL, &page);
	if (page.count) {
		failed++;
		fprintf(stderr, "rpc_probe: a filter for a contact's lines found %zu hit(s) on a fresh host\n", page.count);
	}
	made++;
	if (fzn_rpc_search_list_where(&c, NULL, "probe", "where nothing", NULL, &page) != FZN_RPC_ERR_MALFORMED) {
		failed++;
		fprintf(stderr, "rpc_probe: a filter that is none was not refused: %s\n", c.error);
	}
	/* A LISTING (sec 1582): no words and a filter reads, a fresh host's
	 * library listing nothing; no words and no filter is refused before
	 * anything is sent. */
	ASK(fzn_rpc_search_list_where, NULL, "", "where kind=audio/ogg", NULL, &page);
	if (page.count) {
		failed++;
		fprintf(stderr, "rpc_probe: a fresh host listed %zu file(s) of a kind\n", page.count);
	}
	/* AN EXCLUSION BESIDE WORDS (sec 1591) reads; with no words it is
	 * refused before anything is sent. */
	ASK(fzn_rpc_search_list_where, NULL, "probe", "not kind=list", NULL, &page);
	made++;
	if (fzn_rpc_search_list_where(&c, NULL, "", "not kind=list", NULL, &page) != FZN_RPC_ERR_MALFORMED) {
		failed++;
		fprintf(stderr, "rpc_probe: an exclusion with no words was not refused: %s\n", c.error);
	}
	made++;
	if (fzn_rpc_search_list_where(&c, NULL, "", NULL, NULL, &page) != FZN_RPC_ERR_MALFORMED) {
		failed++;
		fprintf(stderr, "rpc_probe: a search of no words and no filter was not refused: %s\n", c.error);
	}
	/* THE STICKERS SENT LATELY (sec 1317): none on a fresh host. */
	ASK(fzn_rpc_sticker_recent, &recent);
	if (recent.count) {
		failed++;
		fprintf(stderr, "rpc_probe: a fresh host had sent %zu stickers\n", recent.count);
	}

	/* THIS MACHINE'S OWN, in binary (sec 1956): each answered by the binary
	 * leg -- `c.asked` names the bytes, not a verb -- and read; a host that
	 * is none refused in the node's words. */
	{
		static fzn_rpc_setting_votes_t votes;
		static fzn_rpc_hostup_state_t state;
		static fzn_rpc_secret_t secret;
		static fzn_rpc_spare_t spares[4];
		size_t unseen = 9, n_spares = 0, members = 0;
		unsigned k = 0, offered = 0, fewer = 0;
		uint64_t seconds = 0;
		char by[65];
		int halted = 0, rc = 0;

		BINARY(fzn_rpc_power, NULL, NULL, &unseen);
		BINARY(fzn_rpc_power_seen, 1u);
		BINARY(fzn_rpc_setting_votes, &votes);
		BINARY(fzn_rpc_alarm_raise, "probe.x", "warning", "a probe's alarm");
		BINARY(fzn_rpc_alarm_clear, "probe.x");
		BINARY(fzn_rpc_halted, &halted, by);
		BINARY(fzn_rpc_secret_state, &secret);
		BINARY(fzn_rpc_spare_list, spares, 4, &n_spares);
		BINARY(fzn_rpc_trusted_k, &k, &members, &offered, &fewer);
		made++;
		rc = fzn_rpc_hostup_get(&c, "probe-nosuch", &state);
		if (rc != FZN_RPC_ERR_STORAGE_IO || !strstr(c.error, "no such host") || strncmp(c.asked, "binary", 6) != 0) {
			failed++;
			fprintf(stderr, "rpc_probe: a host that is none was not refused in binary in the node's words: %s (%d)\n",
			        c.error, rc);
		}
		made++;
		if (fzn_rpc_spare_held(&c, &seconds, &rc) < 0 || strncmp(c.asked, "binary", 6) != 0) {
			failed++;
			fprintf(stderr, "rpc_probe: fzn_rpc_spare_held: %s (%d, asked %s)\n", c.error, rc, c.asked);
		}
	}

	/* THE VERBS MOVED IN BINARY, 2026-12-23 (sec 1958): each answered in
	 * binary -- the request under way said `binary` -- and read; those a
	 * fresh host refuses, refused in words. */
	{
		static fzn_rpc_person_row_t people[4];
		static fzn_rpc_group_show_resp_t water;
		static const char *const bins[] = { "fzn_rpc_people", "fzn_rpc_mail_unread", "fzn_rpc_message_unread",
			                            "fzn_rpc_mute", "fzn_rpc_mute off", "fzn_rpc_group_water" };
		uint8_t key[32], none[32];
		char id[FZN_RPC_ID_HEX + 1];
		int more = 0, sent = 0, rc, k = 0;

		memset(key, 0x5a, sizeof key);
		memset(none, 0x3c, sizeof none);
#define BIN(call, ...)                                                                                   \
	do {                                                                                             \
		said(#call, call(&c, __VA_ARGS__));                                                      \
		if (strncmp(c.asked, "binary ", 7) != 0) {                                               \
			failed++;                                                                        \
			fprintf(stderr, "rpc_probe: %s was not answered in binary: %s\n", bins[k], c.asked); \
		}                                                                                        \
		k++;                                                                                     \
	} while (0)
		BIN(fzn_rpc_people, people, 4, &count, &total);
		BIN(fzn_rpc_mail_unread, &count);
		BIN(fzn_rpc_message_unread, "@probe_crew", 11, &count, &more);
		BIN(fzn_rpc_mute, key, 1);
		BIN(fzn_rpc_mute, key, 0);
		BIN(fzn_rpc_group_water, "probe_crew", 10, &water);
#undef BIN
		/* A CONVERSATION WRITTEN OUT, sec 1991: the fresh group's, no line,
		 * in binary, to a new file; and again over it, refused in words. */
		{
			const char *dir = getenv("TMPDIR");
			char path[512];
			size_t lines = 9;
			uint64_t bytes = 0;
			FILE *f;

			snprintf(path, sizeof path, "%s/rpc-probe-export-%ld.txt", dir && dir[0] == '/' ? dir : "/tmp",
			         (long)getpid());
			unlink(path);
			made += 2;
			rc = fzn_rpc_message_export(&c, "@probe_crew", 11, path, strlen(path), &lines, &bytes);
			f = fopen(path, "r");
			if (rc != FZN_RPC_OK || lines || !bytes || !f || strncmp(c.asked, "binary 0a 95", 12) != 0) {
				failed++;
				fprintf(stderr, "rpc_probe: a conversation was not written out in binary: %d %s %s %zu\n", rc,
				        c.error, c.asked, lines);
			}
			if (f)
				fclose(f);
			rc = fzn_rpc_message_export(&c, "@probe_crew", 11, path, strlen(path), &lines, &bytes);
			if (rc == FZN_RPC_OK || !strstr(c.error, "there already") || strncmp(c.asked, "binary 0a 95", 12) != 0) {
				failed++;
				fprintf(stderr, "rpc_probe: a conversation was written over a file: %d %s %s\n", rc, c.error,
				        c.asked);
			}
			unlink(path);
		}
		/* A FRESH GROUP'S TYPING: refused in words while its secret is not
		 * yet held, and in binary either way. */
		made++;
		rc = fzn_rpc_typing_group(&c, made_group.chat_id, 1, &sent);
		if ((rc != FZN_RPC_OK && (c.unreadable || !c.error[0])) || strncmp(c.asked, "binary ", 7) != 0) {
			failed++;
			fprintf(stderr, "rpc_probe: a group's typing was not answered in binary: %d %s %s\n", rc, c.error,
			        c.asked);
		}
		/* REFUSED, said in words and not read as an answer. */
		made += 4;
		if ((rc = fzn_rpc_person_merge(&c, key, none)) == FZN_RPC_OK || c.unreadable || !c.error[0]) {
			failed++;
			fprintf(stderr, "rpc_probe: a merge of entries that are none was not refused: %d %s\n", rc, c.error);
		}
		if ((rc = fzn_rpc_mail_read_set(&c, none, 1, &sent)) == FZN_RPC_OK || c.unreadable || !c.error[0]) {
			failed++;
			fprintf(stderr, "rpc_probe: a mail that is none was marked: %d %s\n", rc, c.error);
		}
		if ((rc = fzn_rpc_message_unsend(&c, "@probe_crew", 11, none)) == FZN_RPC_OK || c.unreadable
		    || !c.error[0]) {
			failed++;
			fprintf(stderr, "rpc_probe: a line that is none was taken back: %d %s\n", rc, c.error);
		}
		if ((rc = fzn_rpc_ring(&c, "nobody_here", 11, FZN_RPC_AUDIO, id)) == FZN_RPC_OK || c.unreadable
		    || !c.error[0]) {
			failed++;
			fprintf(stderr, "rpc_probe: a call to nobody was rung: %d %s\n", rc, c.error);
		}
	}

	/* THE PAGED LISTS IN BINARY, sec 1973: each answered in binary and read
	 * -- a fresh host's, so each comes back empty, and whole. */
	{
		static fzn_rpc_note_version_t versions[4];
		static fzn_rpc_root_t *roots;
		uint8_t root[32], prefix[4][8];
		size_t room = 0, next = 0;
		int here = 0;

		memset(root, 0x3c, sizeof root);
		BINARY(fzn_rpc_note_versions, root, 0, versions, 4, &count, &total);
		BINARY(fzn_rpc_file_shared_with, "0000000000000000000000000000000000000000000000000000000000000000",
		       &roots, &room, &count);
		BINARY(fzn_rpc_library_holders, root, prefix, 4, &count, &total, &here);
		BINARY(fzn_rpc_library_duplicates, 0, &total, &next, probe_group, NULL);
		BINARY(fzn_rpc_library_duplicate_copies, 0, &total, &next, probe_copy, NULL);
		free(roots);
	}

	/* THE OLDER NOTE CALLS, THE MAIL AND THIS HOST'S PREKEY IN BINARY, sec
	 * 2002: each answered in binary and read, never asked again as a verb. */
	{
		static fzn_rpc_mail_row_t mail[4];

		BINARY(fzn_rpc_notes_shares, &shares);
		BINARY(fzn_rpc_mail, mail, 4, &count, &total);
		BINARY(fzn_rpc_mail_threads, mail, 4, &count, &total);
		BINARY(fzn_rpc_prekey_show, &prekey);
	}

	/* MORE VERBS MOVED IN BINARY, 2026-12-23 (sec 1979): each answered in
	 * binary and read; what is typed kept past a piece's room, read back
	 * whole and let go. */
	{
		static fzn_rpc_version_row_t versions[4];
		static fzn_rpc_level_row_t levels[4];
		static fzn_rpc_sync_load_t binary_load;
		static char typed[700], back[700];
		static const char *const bins[] = { "fzn_rpc_sync_load", "fzn_rpc_backup_when", "fzn_rpc_version_list",
			                            "fzn_rpc_level_list", "fzn_rpc_contacts_checked", "fzn_rpc_draft_set", "fzn_rpc_draft_get",
			                            "fzn_rpc_draft_set none", "fzn_rpc_backup_not_kept" };
		uint64_t when = 1;
		unsigned speaks = 0;
		size_t got = 0;
		int k = 0;

		memset(typed, 'q', sizeof typed);
#define BIN(call, ...)                                                                                   \
	do {                                                                                             \
		said(#call, call(&c, __VA_ARGS__));                                                      \
		if (strncmp(c.asked, "binary ", 7) != 0) {                                               \
			failed++;                                                                        \
			fprintf(stderr, "rpc_probe: %s was not answered in binary: %s\n", bins[k], c.asked); \
		}                                                                                        \
		k++;                                                                                     \
	} while (0)
		BIN(fzn_rpc_sync_load, &binary_load);
		BIN(fzn_rpc_backup_when, &when);
		BIN(fzn_rpc_version_list, &speaks, versions, 4, &count);
		BIN(fzn_rpc_level_list, &speaks, levels, 4, &count);
		BIN(fzn_rpc_contacts_checked, checked_none, NULL);
		BIN(fzn_rpc_draft_set, "probe/draft", 11, typed, sizeof typed);
		BIN(fzn_rpc_draft_get, "probe/draft", 11, back, sizeof back, &got);
		made++;
		if (got != sizeof typed || memcmp(back, typed, sizeof typed) != 0 || !binary_load.verdict[0] || !speaks
		    || when) {
			failed++;
			fprintf(stderr, "rpc_probe: what was asked in binary read wrong: typed %zu back, verdict %s, speaks %u, "
			                "backed up %llu\n", got, binary_load.verdict, speaks, (unsigned long long)when);
		}
		BIN(fzn_rpc_draft_set, "probe/draft", 11, "", 0);
		said("fzn_rpc_backup_not_kept", fzn_rpc_backup_not_kept(&c));
		if (strncmp(c.asked, "binary ", 7) != 0) {
			failed++;
			fprintf(stderr, "rpc_probe: %s was not answered in binary: %s\n", bins[k], c.asked);
		}
#undef BIN
		made++;
		if (fzn_rpc_draft_get(&c, "probe/draft", 11, back, sizeof back, &got) != FZN_RPC_OK || got) {
			failed++;
			fprintf(stderr, "rpc_probe: what was typed was let go and is still there: %zu bytes\n", got);
		}
	}

	/* THE REST MOVED IN BINARY, sec 2000: each answered in binary and read;
	 * a conversation muted is listed in binary as muted, and let go. */
	{
		static uint8_t muted[8][24], typing[8][32];
		static fzn_rpc_draft_row_t drafts[4];
		uint8_t key[32];
		size_t n = 0, j;
		int listed = 0;

		memset(key, 0x6b, sizeof key);
		ASK(fzn_rpc_mute, key, 1);
		BINARY(fzn_rpc_muted_list, muted, 8, &n);
		for (j = 0; j < n && j < 8; j++)
			listed |= !memcmp(muted[j], key, 24);
		made++;
		if (!listed) {
			failed++;
			fprintf(stderr, "rpc_probe: a conversation muted was not listed in binary: %zu listed\n", n);
		}
		/* AND FOR A TIME, sec 2153, with what is left of it. */
		{
			static fzn_rpc_mute_row_t mutes[8];

			ASK(fzn_rpc_mute_for, key, 3600u);
			BINARY(fzn_rpc_mutes_list, mutes, 8, &n);
			for (j = 0, listed = 0; j < n && j < 8; j++)
				listed |= !memcmp(mutes[j].key, key, 24) && mutes[j].left_s > 3000u && mutes[j].left_s <= 3600u;
			made++;
			if (!listed) {
				failed++;
				fprintf(stderr, "rpc_probe: a conversation muted for an hour was not listed so: %zu listed\n", n);
			}
		}
		ASK(fzn_rpc_mute, key, 0);
		/* PUT AWAY, sec 2168: the group made above, a conversation that is here. */
		ASK(fzn_rpc_away, made_group.chat_id, 1);
		BINARY(fzn_rpc_away_list, muted, 8, &n);
		made++;
		if (n != 1 || memcmp(muted[0], made_group.chat_id, 24) != 0) {
			failed++;
			fprintf(stderr, "rpc_probe: a group put away was not listed in binary: %zu listed\n", n);
		}
		ASK(fzn_rpc_away, made_group.chat_id, 0);
		BINARY(fzn_rpc_typing_list, typing, 8, &n);
		BINARY(fzn_rpc_typing_groups_list, typing, 8, &n);
		BINARY(fzn_rpc_typing_group_list, made_group.chat_id, typing, 8, &n);
		/* With a draft held: `list draft` writes PLACE,AT,LEN, which the
		 * binary row once failed to read, refusing the list whole. */
		ASK(fzn_rpc_draft_set, "chat/probe", 10, "half a thought", 14);
		BINARY(fzn_rpc_draft_list, drafts, 4, &n);
		made++;
		if (n < 1 || n > 4 || strcmp(drafts[0].place, "chat/probe") || !drafts[0].at) {
			failed++;
			fprintf(stderr, "rpc_probe: a draft held was not listed in binary: %zu listed\n", n);
		}
		ASK(fzn_rpc_draft_set, "chat/probe", 10, "", 0);
	}

	/* A CONTACT'S SHARING, CARD AND HOSTS IN BINARY, sec 2000: a contact
	 * made by key, this host's position granted it and listed so,
	 * withdrawn, asked for, its hosts listed, and the contact removed by
	 * name -- each in binary; a fix refused while location is off, in
	 * binary and in words. */
	{
		static fzn_rpc_peer_list_resp_t held;
		static fzn_rpc_card_show_resp_t own;
		static char hosts[4][17];
		fzn_location_fix_t fix;
		uint8_t key[32];
		size_t n = 0, j;
		int reaches = 0, recorded = 0, shared = 0, rc;

		memset(key, 0x4d, sizeof key);
		ASK(fzn_rpc_peer_rename, key, "probe_pal", 9);
		BINARY(fzn_rpc_location_share, "probe_pal", 9, 1, 1, &reaches);
		ASK(fzn_rpc_peer_list, &held);
		rc = fzn_rpc_peer_shares(&c, &held);
		for (j = 0; rc == FZN_RPC_OK && j < held.count; j++)
			shared |= held.entries[j].name_len == 9 && !memcmp(held.entries[j].name, "probe_pal", 9)
			          && held.entries[j].share_location && held.entries[j].share_precision == 1;
		made++;
		if (!shared || strncmp(c.asked, "binary", 6) != 0) {
			failed++;
			fprintf(stderr, "rpc_probe: a grant was not listed in binary at its level (asked %s)\n", c.asked);
		}
		BINARY(fzn_rpc_location_share, "probe_pal", 9, 0, 0, &reaches);
		BINARY(fzn_rpc_contact_hosts, "probe_pal", 9, hosts, 4, &n);
		/* ITS NUMBER TO COMPARE, said the same and no more, in binary (sec
		 * 2019). */
		{
			fzn_rpc_contact_check_t number;

			BINARY(fzn_rpc_contact_check, "probe_pal", 9, &number);
			BINARY(fzn_rpc_contact_checked_set, "probe_pal", 9, 1, &number);
			if (!number.checked_s) {
				failed++;
				fprintf(stderr, "rpc_probe: a contact said checked in binary reads unchecked\n");
			}
			BINARY(fzn_rpc_contact_checked_set, "probe_pal", 9, 0, &number);
		}
		/* THE VISITS THIS USER MAKES, in binary (sec 2019): none on a fresh
		 * host. */
		{
			static fzn_rpc_visit_t visits[4];
			size_t visit_count = 0;

			BINARY(fzn_rpc_visits, visits, 4, &visit_count);
		}
		BINARY(fzn_rpc_card_show, NULL, 0, &own);
		{
			/* THIS HOST'S OWN CARD SENT AS A REQUEST: refused in words --
			 * the verb calls its own card malformed, so it is asked again by
			 * the verb, which says so -- or taken in binary, and let go. */
			fzn_rpc_peer_request_send_resp_t sent;

			made++;
			rc = fzn_rpc_peer_request_send(&c, own.card_blob, own.card_blob_len, "probe_self", 10, NULL, 0, &sent);
			if ((rc != FZN_RPC_OK && (c.unreadable || !c.error[0]))
			    || (rc == FZN_RPC_OK && strncmp(c.asked, "binary", 6) != 0)) {
				failed++;
				fprintf(stderr, "rpc_probe: a request was not sent in binary: %d %s %s\n", rc, c.error, c.asked);
			}
			if (rc == FZN_RPC_OK)
				(void)fzn_rpc_peer_remove(&c, "probe_self", 10);
		}
		made++;
		rc = fzn_rpc_location_fetch(&c, "probe_pal", 9);
		if ((rc != FZN_RPC_OK && (c.unreadable || !c.error[0])) || strncmp(c.asked, "binary", 6) != 0) {
			failed++;
			fprintf(stderr, "rpc_probe: a contact's position was not asked in binary: %d %s %s\n", rc, c.error,
			        c.asked);
		}
		memset(&fix, 0, sizeof fix);
		fix.lat_e7 = 591329280;
		fix.lon_e7 = 180000000;
		fix.utc_s = 1765000000u;
		fix.acc_e = fix.acc_n = fix.acc_v = FZN_LOCATION_ACC_UNKNOWN;
		made++;
		rc = fzn_rpc_location_record(&c, &fix, &recorded);
		if ((rc != FZN_RPC_OK && (c.unreadable || !c.error[0])) || strncmp(c.asked, "binary", 6) != 0) {
			failed++;
			fprintf(stderr, "rpc_probe: a fix was not said in binary: %d %s %s\n", rc, c.error, c.asked);
		}
		BINARY(fzn_rpc_peer_remove, "probe_pal", 9);
		fzn_rpc_peer_list_release(&held);
	}

	/* A FILE PUT, PUT A STEP AT A TIME, WRITTEN OUT AND FETCHED IN BINARY,
	 * sec 2000: a file of the probe's own, put whole and begun as a put
	 * polled until done, a part written out by the node's own reference,
	 * and fetched by its root -- the reference read back the same each way. */
	{
		static fzn_rpc_blob_add_progress_t step;
		static fzn_rpc_blob_add_resp_t whole;
		static fzn_rpc_blob_export_resp_t wrote;
		static fzn_rpc_blob_fetch_resp_t fetched;
		char dir[] = "/tmp/fzn-probe-XXXXXX", in[64], out[64];
		uint64_t id = 0, next = 1;
		FILE *f = NULL;
		int rc, polls = 0;

		if (!mkdtemp(dir)) {
			failed++;
			fprintf(stderr, "rpc_probe: no scratch directory for a file\n");
		} else {
			snprintf(in, sizeof in, "%s/in", dir);
			snprintf(out, sizeof out, "%s/out", dir);
			if ((f = fopen(in, "w")) != NULL) {
				fputs("the probe's own file, put in binary\n", f);
				fclose(f);
			}
			BINARY(fzn_rpc_blob_add, in, strlen(in), FZN_RPC_BLOB_TIER_PRIVATE, &whole);
			BINARY(fzn_rpc_blob_add_begin, in, strlen(in), FZN_RPC_BLOB_TIER_PRIVATE, &id);
			do
				rc = fzn_rpc_blob_add_poll(&c, id, &step);
			while (rc == FZN_RPC_OK && step.state != FZN_RPC_BLOB_ADD_DONE && step.state != FZN_RPC_BLOB_ADD_FAILED
			       && step.state != FZN_RPC_BLOB_ADD_NONE && ++polls < 200 && usleep(20000) == 0);
			made++;
			/* TWO PUTS OF ONE FILE AGREE on its length; a private one's root is not
			 * compared, the two puts' roots having come back apart. */
			if (rc != FZN_RPC_OK || strncmp(c.asked, "binary", 6) != 0 || step.state != FZN_RPC_BLOB_ADD_DONE
			    || !step.added.byte_len || step.added.byte_len != whole.byte_len) {
				failed++;
				fprintf(stderr, "rpc_probe: a put polled in binary did not end as the whole put: %d state %d %s\n",
				        rc, step.state, c.error);
			}
			BINARY(fzn_rpc_blob_export_part, whole.root, NULL, out, strlen(out), 0, &next, &wrote);
			made++;
			if (next || wrote.byte_len != whole.byte_len) {
				failed++;
				fprintf(stderr, "rpc_probe: a part written out in binary was not the file: next %llu, %llu bytes\n",
				        (unsigned long long)next, (unsigned long long)wrote.byte_len);
			}
			made++;
			rc = fzn_rpc_blob_fetch(&c, whole.root, &fetched);
			if ((rc != FZN_RPC_OK && (c.unreadable || !c.error[0])) || strncmp(c.asked, "binary", 6) != 0) {
				failed++;
				fprintf(stderr, "rpc_probe: a file was not fetched in binary: %d %s %s\n", rc, c.error, c.asked);
			}
			(void)unlink(in);
			(void)unlink(out);
			(void)rmdir(dir);
		}
	}

	/* THE LAST OF THE LOCAL LEG IN BINARY, sec 2048: no step of each asked as
	 * a verb -- a visitor's grants narrowed, the library's detail, a device's
	 * name, and what the client stages in a file: a join's approval, begun
	 * or whole, and an admin chain, each refused here in the node's words. */
	{
		static fzn_rpc_library_list_entry_t one;
		static fzn_rpc_host_join_request_resp_t request;
		static fzn_rpc_host_join_install_resp_t installed;
		static const char card[] = "FZN4:probe-no-card";
		static const char chain[] = "h00";
		fzn_rpc_library_list_all_t list = { &one, 1, 1 };
		uint8_t before[32];

		c.log = leg_seen;
		memset(one.root, 0x3c, sizeof one.root);
		ONLY_BINARY(0, fzn_rpc_visitor_narrow, "login:probe", FZN_RPC_LET_NOTHING);
		ONLY_BINARY(0, fzn_rpc_library_detail, &list, 0, 1);
		if (!one.detail || one.held_here) {
			failed++;
			fprintf(stderr, "rpc_probe: a file the library has not read %s\n", one.detail ? "as held" : "unread");
		}
		ONLY_BINARY(0, fzn_rpc_host_join_request, "probe-device", 12, NULL, 0, &request);
		ONLY_BINARY(1, fzn_rpc_host_join_install, (const uint8_t *)card, sizeof card - 1, &installed);
		ONLY_BINARY(1, fzn_rpc_host_join_install_begin, (const uint8_t *)card, sizeof card - 1, "127.0.0.1", 9, 9u,
		            before);
		ONLY_BINARY(1, fzn_rpc_cap_install, FZN_RPC_CAP_ADMIN, (const uint8_t *)chain, sizeof chain - 1);
		c.log = NULL;
		if (!legs_seen)
			printf("rpc_probe: this client logs nothing, so which leg answered sec 2048's calls was not seen\n");
	}

	if (failed) {
		fprintf(stderr, "rpc_probe: %d of %d calls did not read\n", failed, made);
		return 1;
	}
	printf("rpc_probe: %d calls, each answered and read\n", made);
	return 0;
}
