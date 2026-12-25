/* usleep, getentropy, mkdtemp and lstat are past POSIX's 2008 base. */
#define _DEFAULT_SOURCE

#include "rpc.h"

#include <inttypes.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include "rpc_compat.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "rpc_encoding.h"
#include "rpc_err.h"
#include "../location/location.h"

#include "client.h"
#include "escape.h"
#include "socket.h"
#include "vocabulary.h"
#include "../prekey/prekey.h"
#include "../provision/provision.h"
#include "../messages/attachment.h"
#include "../contact/contact.h"
#include "../node/contact_card.h"
#include "../node/client.h"
#include "../sticker/pack.h"
#include "rpc_binary.h"
#include "../hex/hex.h"
#include "../wire/cmd.h"
#include "../wire/status.h"
#include "../wire/generated/objects.h"
#include "../wire/generated/rrpc_local.h"
#include "../wire/generated/rrpc_local_build.h"
#include "../wire/generated/objects_build.h"
#include "../wire/session_frame.h"
#include "../wire/generated/messages_local.h"
#include "../wire/generated/messages_local_build.h"
#include "../wire/generated/contacts_local.h"
#include "../wire/generated/contacts_local_build.h"
#include "../wire/generated/groups_local.h"
#include "../wire/generated/groups_local_build.h"
#include "../wire/generated/streams_local.h"
#include "../wire/generated/stickers_local.h"
#include "../wire/generated/stickers_local_build.h"
#include "../wire/generated/files_local.h"
#include "../wire/generated/files_local_build.h"
#include "../wire/generated/notes_local.h"
#include "../wire/generated/search_local.h"
#include "../wire/generated/search_local_build.h"
#include "../search/filter.h"
#include "../search/search.h"
#include "../wire/generated/notes_local_build.h"
#include "../wire/generated/meter_local.h"
#include "../wire/generated/load_wire.h"
#include "../wire/generated/load_wire_build.h"
#include "../wire/generated/reach_local.h"
#include "../wire/generated/reach_local_build.h"
#include "../wire/generated/time_local.h"
#include "../wire/generated/settings_local.h"
#include "../wire/generated/settings_local_build.h"
#include "../wire/generated/members_local.h"
#include "../wire/generated/members_local_build.h"
#include "../wire/generated/logins_local.h"
#include "../wire/generated/logins_local_build.h"
#include "../wire/generated/machines_local.h"
#include "../wire/generated/machines_local_build.h"
#include "../wire/generated/identity_local.h"
#include "../wire/generated/identity_local_build.h"
#include "../wire/generated/call.h"
#include "../wire/generated/call_build.h"

/* A reply from fuzznetd is read into the response buffer, so it must hold
 * the longest one fuzznet allows. */
_Static_assert(sizeof(((fzn_rpc_t *)0)->resp) >= FZN_REPLY_MAX + 1u,
               "a call's buffer must hold fuzznetd's longest reply");

static void (*program_log)(void *ctx, fzn_entry_level_t level, const char *subsystem, const char *text);
static void *program_log_ctx;

void fzn_rpc_log_to(void (*log)(void *ctx, fzn_entry_level_t level, const char *subsystem, const char *text),
                    void *ctx) {
	program_log = log;
	program_log_ctx = ctx;
}

void fzn_rpc_init(fzn_rpc_t *c) {
	memset(c, 0, sizeof(*c));
	c->log = program_log;
	c->log_ctx = program_log_ctx;
}

static int fail(fzn_rpc_t *c, int code, const char *text) {
	c->error_code = code ? code : FZN_RPC_ERR_MALFORMED;
	/* A NOTE THE NODE DOES NOT HOLD, sec 2027, said apart from a store that
	 * did not read: "not held here" is the notes' refusal of an id it has no
	 * claim for (fzn_notes_err_str, FZN_NOTES_ERR_ABSENT), in binary and by
	 * the verb alike, and a client then knows there is no such note here. */
	if (c->error_code == FZN_RPC_ERR_STORAGE_IO && text && strcmp(text, "not held here") == 0)
		c->error_code = FZN_RPC_ERR_NO_SUCH_NOTE;
	snprintf(c->error, sizeof(c->error), "%s", text);
	FZN_RPC_LOG_FAILURE(c);
	return c->error_code;
}

/* The daemon took the request and its answer did not parse. */
/* Room for `need` items of `size`, grown by doubling and zeroed: FZN_RPC_OK, or the
 * refusal when memory has run out, which is what bounds a list. */
static int room_for(fzn_rpc_t *c, void *items, size_t *room, size_t need, size_t size) {
	void **at = items;
	if (need <= *room) return FZN_RPC_OK;
	size_t grown = *room ? *room * 2 : 64;
	if (grown < need) grown = need;
	void *more = realloc(*at, grown * size);
	if (!more) return fail(c, FZN_RPC_ERR_STORAGE_IO, "out of memory for that list");
	memset((char *)more + *room * size, 0, (grown - *room) * size);
	*at = more;
	*room = grown;
	return FZN_RPC_OK;
}

void fzn_rpc_peer_list_release(fzn_rpc_peer_list_resp_t *v) {
	free(v->entries);
	memset(v, 0, sizeof *v);
}
void fzn_rpc_contact_asked_list_release(fzn_rpc_contact_asked_list_resp_t *out) {
	free(out->entries);
	memset(out, 0, sizeof *out);
}
void fzn_rpc_group_list_release(fzn_rpc_group_list_resp_t *v) {
	free(v->entries);
	memset(v, 0, sizeof *v);
}
void fzn_rpc_group_show_release(fzn_rpc_group_show_resp_t *v) {
	free(v->members);
	memset(v, 0, sizeof *v);
}
void fzn_rpc_notes_list_release(fzn_rpc_notes_list_resp_t *v) {
	free(v->entries);
	memset(v, 0, sizeof *v);
}
void fzn_rpc_library_list_release(fzn_rpc_library_list_all_t *v) {
	free(v->entries);
	memset(v, 0, sizeof *v);
}
void fzn_rpc_music_list_release(fzn_rpc_music_list_t *v) {
	free(v->entries);
	memset(v, 0, sizeof *v);
}
void fzn_rpc_photo_list_release(fzn_rpc_photo_list_t *v) {
	free(v->entries);
	memset(v, 0, sizeof *v);
}

static int unreadable(fzn_rpc_t *c) {
	c->unreadable = 1;
	return fail(c, FZN_RPC_ERR_MALFORMED, "the daemon's answer did not parse");
}

/* A refusal made before fuzznetd was asked anything in this call: nothing
 * answered, whatever an earlier call on `c` left there. */
static int node_unasked(fzn_rpc_t *c, int code, const char *text) {
	c->answered = 0;
	c->unreadable = 0;
	c->asked[0] = '\0';
	return fail(c, code, text);
}

static int encode_failed(fzn_rpc_t *c) {
	c->answered = 0;
	c->asked[0] = '\0';
	return fail(c, FZN_RPC_ERR_MALFORMED, "the request could not be built -- a name too long?");
}

static int node_status(fzn_rpc_t *c, fzn_rpc_status_resp_t *out); /* with the node calls */
static int node_word(const char **p, const char *end, const char **w, size_t *w_len);
static int node_u64(const char *p, size_t len, uint64_t *out);
static int node_transfer_list(fzn_rpc_t *c, fzn_rpc_transfer_list_resp_t *out); /* likewise */
static int transfer_take(fzn_rpc_transfer_list_resp_t *out, const char *family, size_t family_len,
                         const char *peer, size_t peer_len, const uint8_t *key, uint64_t up, uint64_t down,
                         uint64_t rate_up, uint64_t rate_down, uint64_t first, uint64_t last);
static int node_config_schema(fzn_rpc_t *c, const char *prefix, size_t prefix_len,
                              fzn_rpc_config_schema_resp_t *out);
static int node_key_slashed(const char *in, size_t len, char *out, size_t cap);
static int node_config_get(fzn_rpc_t *c, const char *key, size_t key_len, fzn_rpc_config_get_resp_t *out);
static int node_config_set(fzn_rpc_t *c, const char *key, size_t key_len, const char *value,
                           size_t value_len, const char *expected, size_t expected_len);
static int node_config_status(fzn_rpc_t *c, const char *key, size_t key_len, const char *instance,
                              size_t instance_len, fzn_rpc_config_status_resp_t *out);

/* THIS HOST IN ONE ROW, sec 1266: read as node_status reads the five verbs. */
struct self_answer {
	fzn_rpc_status_resp_t *out;
	int rows, bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void self_each(void *ctx, const uint8_t *msg, size_t len) {
	struct self_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->rows || a->status_seen || len > UINT32_MAX
	    || fzn_members_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_members_local_message_validate(v) != SITU_OK
	    || fzn_members_local_message_op_get(v) != FZN_MEMBERS_LOCAL_OP_SELF_ROW
	    || fzn_members_local_message_body_self_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	fzn_rpc_status_resp_t *out = a->out;
	const size_t n = fzn_members_local_self_row_name_len(b);
	a->rows++;
	memcpy(out->host_pubkey, fzn_members_local_self_row_host_ptr(b), 32);
	memcpy(out->user_pubkey, fzn_members_local_self_row_user_ptr(b), 32);
	out->has_host = 1;
	out->is_root = memcmp(out->host_pubkey, out->user_pubkey, 32) == 0;
	/* ITS NAME, or its key's first sixteen hex, as node_status says it. */
	if (n && n < sizeof out->host_name) {
		memcpy(out->host_name, fzn_members_local_self_row_name_ptr(b), n);
		out->host_name[n] = '\0';
		out->host_name_len = n;
	} else {
		char hex[65];
		fzn_hex_encode(out->host_pubkey, 32, hex);
		memcpy(out->host_name, hex, 16);
		out->host_name[16] = '\0';
		out->host_name_len = 16;
	}
	out->cross_signed = fzn_members_local_self_row_member_get(b);
	out->outbox_held = fzn_members_local_self_row_held_get(b) + fzn_members_local_self_row_delivered_get(b);
	out->outbox_delivered = fzn_members_local_self_row_delivered_get(b);
	out->peer_port = fzn_members_local_self_row_port_get(b);
}

int fzn_rpc_status(fzn_rpc_t *c, fzn_rpc_status_resp_t *out) {
	static const uint8_t req[] = { FZN_CMD_MEMBERS, FZN_MEMBERS_LOCAL_OP_SELF };
	struct self_answer a;
	int text = 0;
	memset(out, 0, sizeof(*out));
	memset(&a, 0, sizeof a);
	a.out = out;
	const int rc = fzn_rpc_binary(c, req, sizeof req, self_each, &a, &text);
	if (text) return node_status(c, out);
	if (rc != FZN_RPC_OK) return rc;
	if (a.bad || !a.status_seen || !a.rows) return unreadable(c); /* the host cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	return FZN_RPC_OK;
}

/* THIS USER'S MACHINES IN BINARY, sec 2001 (node/machines_local.situ): each
 * call asked so first, and by its verb where the node is one of before,
 * which answers a STATUS malformed. Every row of the answer is handed to
 * `row` with its message, by its op; then a STATUS. */
struct machines_answer {
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
	int (*row)(void *ctx, unsigned op, situ_view_t message); /* 0 where the row will not read */
	void *ctx;
};

static void machines_each(void *ctx, const uint8_t *msg, size_t len) {
	struct machines_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (!a->row || a->status_seen || len > UINT32_MAX
	    || fzn_machines_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_machines_local_message_validate(v) != SITU_OK
	    || !a->row(a->ctx, fzn_machines_local_message_op_get(v), v))
		a->bad = 1;
}

/* ASKED IN BINARY: FZN_RPC_OK with *text 0 once answered, the rows handed on;
 * *text 1 for a node of before, whose verb is to be asked instead. */
static int machines_binary(fzn_rpc_t *c, const uint8_t *req, size_t req_len,
                           int (*row)(void *ctx, unsigned op, situ_view_t message), void *ctx, int *text) {
	struct machines_answer a;
	*text = 0;
	memset(&a, 0, sizeof a);
	a.row = row;
	a.ctx = ctx;
	const int rc = fzn_rpc_binary(c, req, req_len, machines_each, &a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a.bad || !a.status_seen) return unreadable(c); /* an answer cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c,
		            a.code == FZN_STATUS_DENIED        ? FZN_RPC_ERR_NOT_AUTHORIZED
		            : a.code == FZN_STATUS_MALFORMED   ? FZN_RPC_ERR_MALFORMED
		            : a.code == FZN_STATUS_UNSUPPORTED ? FZN_RPC_ERR_UNKNOWN_MSG_TYPE
		                                               : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	return FZN_RPC_OK;
}

/* A FIELD OF FIXED WIDTH, ended. */
static void machines_copy(char *out, size_t cap, const uint8_t *f, size_t n) {
	if (n >= cap) n = cap - 1;
	memcpy(out, f, n);
	out[n] = '\0';
}

struct hostup_read {
	void (*each)(void *ctx, const fzn_rpc_hostup_hold_t *h);
	void *ctx;
};

static int hostup_row_read(void *ctx, unsigned op, situ_view_t v) {
	struct hostup_read *e = ctx;
	fzn_rpc_hostup_hold_t h;
	situ_view_t b;
	if (op != FZN_MACHINES_LOCAL_OP_HOSTUP_ROW || fzn_machines_local_message_body_hostup_row_view(v, &b) != SITU_OK)
		return 0;
	memset(&h, 0, sizeof h);
	machines_copy(h.target, sizeof h.target, fzn_machines_local_hostup_row_target_ptr(b), 16);
	machines_copy(h.holder, sizeof h.holder, fzn_machines_local_hostup_row_holder_ptr(b), 16);
	machines_copy(h.tag, sizeof h.tag, fzn_machines_local_hostup_row_tag_ptr(b), fzn_machines_local_hostup_row_tag_len(b));
	h.from_s = fzn_machines_local_hostup_row_start_get(b);
	h.for_s = fzn_machines_local_hostup_row_lasts_get(b);
	h.every_s = fzn_machines_local_hostup_row_every_get(b);
	h.until_s = fzn_machines_local_hostup_row_until_get(b);
	e->each(e->ctx, &h);
	return 1;
}

struct lost_read {
	void (*each)(void *ctx, const fzn_rpc_lost_t *l);
	void *ctx;
};

static int lost_row_read(void *ctx, unsigned op, situ_view_t v) {
	struct lost_read *e = ctx;
	fzn_rpc_lost_t l;
	situ_view_t b;
	if (op != FZN_MACHINES_LOCAL_OP_LOST_ROW || fzn_machines_local_message_body_lost_row_view(v, &b) != SITU_OK)
		return 0;
	memset(&l, 0, sizeof l);
	fzn_hex_encode(fzn_machines_local_lost_row_key_ptr(b), 32, l.key);
	l.at_s = fzn_machines_local_lost_row_at_get(b);
	l.keeps_nothing = fzn_machines_local_lost_row_nothing_get(b);
	e->each(e->ctx, &l);
	return 1;
}

struct alarm_read {
	void (*each)(void *ctx, const fzn_rpc_alarm_t *a);
	void *ctx;
};

static int alarm_row_read(void *ctx, unsigned op, situ_view_t v) {
	struct alarm_read *e = ctx;
	fzn_rpc_alarm_t a;
	situ_view_t b;
	if (op != FZN_MACHINES_LOCAL_OP_ALARM_ROW || fzn_machines_local_message_body_alarm_row_view(v, &b) != SITU_OK)
		return 0;
	memset(&a, 0, sizeof a);
	machines_copy(a.host, sizeof a.host, fzn_machines_local_alarm_row_host_ptr(b), 16);
	machines_copy(a.subject, sizeof a.subject, fzn_machines_local_alarm_row_subject_ptr(b),
	              fzn_machines_local_alarm_row_subject_len(b));
	machines_copy(a.level, sizeof a.level, fzn_machines_local_alarm_row_level_ptr(b),
	              fzn_machines_local_alarm_row_level_len(b));
	machines_copy(a.text, sizeof a.text, fzn_machines_local_alarm_row_text_ptr(b), fzn_machines_local_alarm_row_text_len(b));
	a.since_s = fzn_machines_local_alarm_row_since_get(b);
	a.seen = fzn_machines_local_alarm_row_seen_get(b) != 0;
	e->each(e->ctx, &a);
	return 1;
}

struct told_read {
	fzn_rpc_lost_told_t *told;
	int got;
};

static int told_row_read(void *ctx, unsigned op, situ_view_t v) {
	struct told_read *t = ctx;
	situ_view_t b;
	if (op != FZN_MACHINES_LOCAL_OP_LOST_TOLD_ROW || t->got
	    || fzn_machines_local_message_body_lost_told_row_view(v, &b) != SITU_OK)
		return 0;
	t->got = 1;
	if (!t->told) return 1;
	memset(t->told, 0, sizeof *t->told);
	t->told->marked = fzn_machines_local_lost_told_row_marked_get(b);
	t->told->left = fzn_machines_local_lost_told_row_left_get(b);
	t->told->removals = fzn_machines_local_lost_told_row_removals_get(b);
	t->told->roots = fzn_machines_local_lost_told_row_roots_get(b);
	t->told->acting = fzn_machines_local_lost_told_row_acting_get(b);
	return 1;
}

/* A DEVICE MARKED LOST OR FOUND: `found` 1 for found. */
static int lost_binary(fzn_rpc_t *c, int found, const char *key, uint64_t since_s, int keep_nothing,
                       fzn_rpc_lost_told_t *told, int *text) {
	uint8_t k[32], body[48], req[64];
	uint32_t body_len = 0, n = 0;
	struct told_read t = { told, 0 };
	if (fzn_hex_decode(key, k, sizeof k) != 0
	    || (found ? fzn_machines_local_lost_found_build(body, sizeof body, k, &body_len)
	              : fzn_machines_local_lost_mark_build(body, sizeof body, k, since_s, (uint8_t)(keep_nothing ? 1 : 0),
	                                                   &body_len))
	           != SITU_OK
	    || (found ? fzn_machines_local_message_build_lost_found(req, sizeof req, (uint8_t)FZN_CMD_MACHINES, body,
	                                                            body_len, &n)
	              : fzn_machines_local_message_build_lost_mark(req, sizeof req, (uint8_t)FZN_CMD_MACHINES, body, body_len,
	                                                           &n))
	           != SITU_OK) {
		*text = 1;
		return FZN_RPC_OK;
	}
	const int rc = machines_binary(c, req, n, told_row_read, &t, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	return t.got ? FZN_RPC_OK : unreadable(c);
}

struct relay_read {
	fzn_rpc_relay_status_resp_t *out;
	int head;
};

static int relay_row_read(void *ctx, unsigned op, situ_view_t v) {
	struct relay_read *r = ctx;
	situ_view_t b;
	if (op == FZN_MACHINES_LOCAL_OP_RELAY_ROW) {
		if (r->head || fzn_machines_local_message_body_relay_row_view(v, &b) != SITU_OK) return 0;
		r->head = 1;
		r->out->enabled = fzn_machines_local_relay_row_enabled_get(b);
		r->out->quota_bytes = fzn_machines_local_relay_row_quota_get(b);
		r->out->window_s = fzn_machines_local_relay_row_window_get(b);
		return 1;
	}
	if (op != FZN_MACHINES_LOCAL_OP_RELAY_PEER_ROW || !r->head
	    || fzn_machines_local_message_body_relay_peer_row_view(v, &b) != SITU_OK)
		return 0;
	if (r->out->count >= FZN_RPC_RELAY_STATUS_LIST_MAX) return 1; /* as the verb's: what has room */
	fzn_rpc_relay_peer_entry_t *e = &r->out->entries[r->out->count++];
	e->peer_len = fzn_machines_local_relay_peer_row_peer_len(b);
	memcpy(e->peer, fzn_machines_local_relay_peer_row_peer_ptr(b), e->peer_len);
	e->bytes_used = fzn_machines_local_relay_peer_row_used_get(b);
	e->refused = fzn_machines_local_relay_peer_row_refused_get(b);
	return 1;
}

struct seen_read {
	fzn_rpc_addr_observe_resp_t *address;
	fzn_rpc_lan_discover_resp_t *lan;
	int probe, head;
};

static int seen_row_read(void *ctx, unsigned op, situ_view_t v) {
	struct seen_read *s = ctx;
	situ_view_t b;
	int n;
	if (op == FZN_MACHINES_LOCAL_OP_ADDRESS_HEAD_ROW && s->address && !s->head
	    && fzn_machines_local_message_body_address_head_row_view(v, &b) == SITU_OK) {
		s->head = 1;
		if (s->probe) s->address->probes_sent = fzn_machines_local_address_head_row_asked_get(b);
		s->address->agree = fzn_machines_local_address_head_row_agree_get(b);
		return 1;
	}
	if (op == FZN_MACHINES_LOCAL_OP_LAN_HEAD_ROW && s->lan && !s->head
	    && fzn_machines_local_message_body_lan_head_row_view(v, &b) == SITU_OK) {
		s->head = 1;
		s->lan->probed = s->probe && fzn_machines_local_lan_head_row_probed_get(b);
		return 1;
	}
	if (op == FZN_MACHINES_LOCAL_OP_ADDRESS_ROW && s->address && s->head
	    && fzn_machines_local_message_body_address_row_view(v, &b) == SITU_OK) {
		if (s->address->count >= FZN_RPC_ADDR_OBSERVE_LIST_MAX) return 1;
		fzn_rpc_addr_observed_entry_t *e = &s->address->entries[s->address->count];
		n = snprintf(e->address, sizeof e->address, "%.*s:%u", (int)fzn_machines_local_address_row_host_len(b),
		             (const char *)fzn_machines_local_address_row_host_ptr(b),
		             (unsigned)fzn_machines_local_address_row_port_get(b));
		if (n < 0 || (size_t)n >= sizeof e->address || fzn_machines_local_address_row_reporter_len(b) > FZN_RPC_PEER_ADDRESS_MAX)
			return 0;
		e->address_len = (size_t)n;
		e->reporter_len = fzn_machines_local_address_row_reporter_len(b);
		memcpy(e->reporter, fzn_machines_local_address_row_reporter_ptr(b), e->reporter_len);
		e->observed_at = fzn_machines_local_address_row_at_get(b);
		s->address->count++;
		return 1;
	}
	if (op == FZN_MACHINES_LOCAL_OP_LAN_ROW && s->lan && s->head
	    && fzn_machines_local_message_body_lan_row_view(v, &b) == SITU_OK) {
		if (s->lan->count >= FZN_RPC_LAN_DISCOVER_LIST_MAX) return 1;
		fzn_rpc_lan_seen_entry_t *e = &s->lan->entries[s->lan->count];
		n = snprintf(e->address, sizeof e->address, "%.*s:%u", (int)fzn_machines_local_lan_row_host_len(b),
		             (const char *)fzn_machines_local_lan_row_host_ptr(b), (unsigned)fzn_machines_local_lan_row_port_get(b));
		if (n < 0 || (size_t)n >= sizeof e->address) return 0;
		e->address_len = (size_t)n;
		memcpy(e->host_pubkey, fzn_machines_local_lan_row_key_ptr(b), 32);
		e->seen_at = fzn_machines_local_lan_row_at_get(b);
		s->lan->count++;
		return 1;
	}
	return 0;
}

/* THE ADDRESSES OTHERS SEE, or the hosts heard on this network: `probe` to
 * ask anew first. */
static int seen_binary(fzn_rpc_t *c, int probe, fzn_rpc_addr_observe_resp_t *address, fzn_rpc_lan_discover_resp_t *lan,
                       int *text) {
	const uint8_t req[] = { FZN_CMD_MACHINES, lan ? FZN_MACHINES_LOCAL_OP_LAN : FZN_MACHINES_LOCAL_OP_ADDRESSES,
		                (uint8_t)(probe ? 1 : 0) };
	struct seen_read s = { address, lan, probe, 0 };
	const int rc = machines_binary(c, req, sizeof req, seen_row_read, &s, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	return s.head ? FZN_RPC_OK : unreadable(c);
}

/* ---- fuzznetd's replies, read (sec 284) ---- */

/* A decimal token at *at, which moves past it and one space. */
static int node_number(const char *p, size_t len, size_t *at, size_t *out) {
	size_t v = 0, i = *at, digits = 0;
	while (i < len && p[i] >= '0' && p[i] <= '9' && digits < 18) {
		v = v * 10u + (size_t)(p[i] - '0');
		i++;
		digits++;
	}
	if (!digits || (i < len && p[i] != ' ')) return 0;
	*out = v;
	*at = i < len ? i + 1 : i;
	return 1;
}

static int hex_nibble(char ch) {
	if (ch >= '0' && ch <= '9') return ch - '0';
	if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
	return -1;
}

/* Exactly 64 lowercase hex digits, as fuzznetd writes a key. */
static int node_key(const char *p, size_t len, uint8_t out[32]) {
	if (len != 64) return 0;
	for (size_t i = 0; i < 32; i++) {
		const int hi = hex_nibble(p[2 * i]), lo = hex_nibble(p[2 * i + 1]);
		if (hi < 0 || lo < 0) return 0;
		out[i] = (uint8_t)(hi << 4 | lo);
	}
	return 1;
}

/*
 * The contacts, from `list contact [FROM]`: `ok TOTAL FROM NAME,KEY[,state]
 * ...` a page at a time (fuzznet's node/admin.c), asked again from where the
 * page stopped until TOTAL is reached -- every page moving FROM on,
 * in case a daemon keeps answering without moving.
 *
 * WHAT IT CARRIES IS LESS THAN the clients' LISTING, and the gaps are fuzznet's to
 * fill rather than this side's to invent (sec 284):
 *   - the key is the USER's, fuzznet keying a contact by user, so it is
 *     root_pubkey; host_pubkey stays zero rather than repeating it under a
 *     name that says something else;
 *   - no address comes back; the location-share state is asked of each
 *     contact afterwards (node_peer_shares);
 *   - a contact carrying a state (`suspended`, `retired`, `absent` -- removed
 *     on another member, served nothing) is listed with it in `state`
 *     (sec 1118); one in a state this client does not know is left out, a
 *     contact listed as ordinary being the wrong answer.
 */
/*
 * Whether each contact may ask where this host is, and at what level: one
 * paged `list stream location granted` (fuzznet's answer to inbox
 * 20261106T1530Z), the level each grant was made at -- the clients'
 * precision, which node_location_share sends. Read back rather than assumed,
 * since both clients report a grant from this field: without it a node showed
 * every contact unshared, and a grant just made read as withdrawn. It was one
 * `get stream location NAME` a contact until a0a9542 (2026-11-06).
 */
static void no_shares(fzn_rpc_peer_list_resp_t *out) {
	for (size_t i = 0; i < out->count; i++) out->entries[i].share_location = 0;
}

static int node_peer_shares(fzn_rpc_t *c, fzn_rpc_peer_list_resp_t *out) {
	no_shares(out);
	size_t from = 0;
	for (;;) {
		char arg[48];
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, total = 0, start = 0, rows = 0;
		const int arg_len = snprintf(arg, sizeof arg, "stream location granted %zu", from);
		/* A PAGE UNREAD IS NO ANSWER, sec 2024: every contact shown as
		 * unshared was the grants unread said as none. */
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) {
			no_shares(out);
			return rc;
		}
		if (!node_number(rest, rest_len, &at, &total) || !node_number(rest, rest_len, &at, &start) ||
		    start != from) {
			no_shares(out);
			return unreadable(c);
		}
		while (at < rest_len) {
			size_t end = at, level_at = 0, level = 0;
			while (end < rest_len && rest[end] != ' ') end++;
			const char *e = rest + at, *comma = memchr(e, ',', end - at);
			const size_t e_len = end - at;
			at = end < rest_len ? end + 1 : end;
			rows++;
			if (!comma) continue;
			size_t name_len = (size_t)(comma - e);
			if (!node_number(comma + 1, e_len - name_len - 1, &level_at, &level) ||
			    level > FZN_RPC_LOCATION_PRECISION_MAX)
				continue;
			/* THE NAME ONE ESCAPED WORD, sec 2037, read back. */
			char plain[FZN_CONTACT_NAME_MAX];
			const char *named = e;
			if (fzn_contact_name_word((const uint8_t *)e, name_len, plain, &name_len)) named = plain;
			for (size_t i = 0; i < out->count; i++) {
				fzn_rpc_peer_list_entry_t *p = &out->entries[i];
				if (p->name_len != name_len || memcmp(p->name, named, name_len) != 0) continue;
				p->share_location = 1;
				p->share_precision = (uint8_t)level;
				break;
			}
		}
		from += rows;
		if (!rows || from >= total) break;
	}
	c->error[0] = '\0';
	c->error_code = 0;
	return FZN_RPC_OK;
}

static int node_peer_list(fzn_rpc_t *c, fzn_rpc_peer_list_resp_t *out) {
	out->count = 0;
	size_t from = 0;
	for (;;) {
		char arg[32];
		const int arg_len = snprintf(arg, sizeof arg, "contact %zu", from);
		const char *rest = NULL;
		size_t rest_len = 0;
		int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		size_t at = 0, total = 0, start = 0, listed = 0;
		if (!node_number(rest, rest_len, &at, &total) || !node_number(rest, rest_len, &at, &start) ||
		    start != from)
			return unreadable(c);
		while (at < rest_len) {
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			const char *e = rest + at;
			const size_t e_len = end - at;
			at = end < rest_len ? end + 1 : end;
			listed++;
			const char *comma = memchr(e, ',', e_len);
			if (!comma) return unreadable(c);
			const size_t name_len = (size_t)(comma - e);
			const char *key = comma + 1;
			const char *key_end = memchr(key, ',', e_len - name_len - 1);
			const size_t key_len = key_end ? (size_t)(key_end - key) : e_len - name_len - 1;
			/* A CONTACT IN A STATE, sec 1118: listed with it. A word this
			 * client does not know is passed over, since listing it as an
			 * ordinary contact would be the wrong answer. */
			uint8_t state = FZN_RPC_CONTACT_ACTIVE;
			if (key_end) {
				const char *w = key_end + 1;
				const size_t w_len = e_len - (size_t)(w - e);
				if (w_len == 9 && !memcmp(w, "suspended", 9)) state = FZN_RPC_CONTACT_SUSPENDED;
				else if (w_len == 7 && !memcmp(w, "retired", 7)) state = FZN_RPC_CONTACT_RETIRED;
				else if (w_len == 6 && !memcmp(w, "absent", 6)) state = FZN_RPC_CONTACT_ABSENT;
				else continue;
			}
			if (!name_len) return unreadable(c);
			rc = room_for(c, &out->entries, &out->room, out->count + 1, sizeof *out->entries);
			if (rc != FZN_RPC_OK) return rc;
			fzn_rpc_peer_list_entry_t *p = &out->entries[out->count];
			memset(p, 0, sizeof *p);
			/* THE NAME ONE ESCAPED WORD, sec 2017: read back as written. */
			if (!node_key(key, key_len, p->root_pubkey)
			    || !fzn_unescape((const uint8_t *)e, name_len, (uint8_t *)p->name, FZN_RPC_PEER_NAME_MAX, &p->name_len))
				return unreadable(c);
			p->name[p->name_len] = '\0';
			p->state = state;
			out->count++;
		}
		from += listed;
		if (!listed || from >= total) break;
	}
	return FZN_RPC_OK;
}

/*
 * Where a call stages what will not fit a request line, or what the node
 * writes for it: THE DIRECTORY OF THE NODE'S SOCKET. That is the one place
 * both sides are known to reach, since the node made its socket there and
 * this client has just connected to it. /tmp is not: a phone has none, and
 * no TMPDIR in an app's environment, so a note's text could not be saved at
 * all there (found on two emulators, 2026-11-04); and the desktop's unit
 * runs the node with PrivateTmp, so a file staged in /tmp is one it cannot
 * see and one it writes there is one this client cannot.
 *
 * $TMPDIR, then /tmp, stay behind it for a client that may not write there:
 * another local user the node's user has granted a subject (fuzznet sec
 * 852). The path goes to fuzznetd, which takes a file only by an absolute
 * path (fuzznet sec 651): a relative one would be read in its own directory.
 */
#define NODE_STAGE_MAX 160

static int node_stage_path(const fzn_rpc_t *c, int attempt, const char *name, char *out) {
	const char *tmp = getenv("TMPDIR");
	const char *slash = strrchr(c->node_socket, '/');
	const char *dir = attempt == 0 ? c->node_socket : attempt == 1 ? tmp : "/tmp";
	int dir_len = attempt == 0 ? (slash ? (int)(slash - c->node_socket) : 0)
	                           : dir ? (int)strlen(dir) : 0;
	if (!dir_len || !dir || dir[0] != '/') return 0;
	const int n = snprintf(out, NODE_STAGE_MAX, "%.*s/fzp-%s-XXXXXX", dir_len, dir, name);
	return n > 0 && n < NODE_STAGE_MAX;
}

/* A new file of this process's own, named into `path`: -1 when nowhere
 * would take one. */
static int node_stage_file(const fzn_rpc_t *c, const char *name, char path[NODE_STAGE_MAX]) {
	for (int attempt = 0; attempt < 3; attempt++) {
		if (!node_stage_path(c, attempt, name, path)) continue;
		const int fd = mkstemp(path);
		if (fd >= 0) return fd;
	}
	path[0] = '\0';
	return -1;
}

/* A contact named to a verb: its name, or its 64-hex key, which every verb
 * taking a name also takes and which is how one of two sharing a name is
 * reached (fuzznet sec 893). */
#define NODE_WHO_MAX 64
static int node_who_fits(size_t len) { return len <= FZN_RPC_PEER_NAME_MAX || len == NODE_WHO_MAX; }
/* A CONVERSATION as one word: a contact's name or key, or `@` and a group's
 * name or 64-hex id (fuzznet secs 629, 647). The `@` is not the name's, so
 * a 32-character group name and a group's id both fit. */
static int node_conversation_fits(const char *who, size_t len) {
	if (len && who[0] == '@') return len > 1 && node_who_fits(len - 1);
	return len && node_who_fits(len);
}

/*
 * A name a node will hold, a contact's or a group's: contact.h's rule, 1 to
 * 32 bytes of UTF-8 text with nothing that breaks a line (sec 2017). Asked
 * here for a name that MAKES something, so a refusal says the rule before
 * anything is sent.
 */
static int node_name_ok(const char *name, size_t len) { return fzn_contact_name_ok(name, len); }

/* A NAME AS ONE WORD of a text verb, escaped as the node reads it back (sec
 * 2017): "book club" was taken as the group "book", with "club" a stray word
 * and nothing said (2026-11-04). Into `out`, FZN_CONTACT_NAME_WORD_MAX + 1;
 * its length. */
static int node_name_word(const char *name, size_t len, char *out) {
	return (int)fzn_contact_name_escape(name, len, out, FZN_CONTACT_NAME_WORD_MAX + 1u);
}

/* A CONTACT OR A GROUP AS ONE WORD of a verb's line, NUL-ended: a name --
 * a group's after its `@` -- escaped, and a key, an id or any other word as
 * it stands (sec 2017). Four buffers in turn, for a line naming several. */
#define NODE_WORD_MAX (1u + FZN_CONTACT_NAME_WORD_MAX)
static const char *node_who_word(const char *w, size_t n) {
	static char room[4][NODE_WORD_MAX + 64u];
	static unsigned turn;
	char *out = room[turn++ & 3u];
	const size_t at = n && w[0] == '@' ? 1u : 0u;
	out[0] = '@';
	if (n > at && fzn_contact_name_ok(w + at, n - at)
	    && fzn_contact_name_escape(w + at, n - at, out + at, sizeof room[0] - at))
		return out;
	snprintf(out, sizeof room[0], "%.*s", (int)n, w);
	return out;
}

/* A SPACE THAT IS NO NAME'S: one in a word that is not a name, or `@` and
 * one, would end the word on the line. */
static int node_stray_space(const char *w, size_t n) {
	const size_t at = n && w[0] == '@' ? 1u : 0u;
	return memchr(w, ' ', n) && !(n > at && fzn_contact_name_ok(w + at, n - at));
}

/* The six pairing calls on fuzznetd (sec 284): its sec 619 verbs, a card
 * carried as its `FZC1:` text. */

/* `get card [NAME]`: the text, as the card's bytes. The clients show a
 * card's bytes as hex, base58 or QR and decode them back to bytes, so the
 * text round-trips through every surface unchanged, and the receiving side
 * hands those bytes to `add contact` as they are. */
static int node_card_show(fzn_rpc_t *c, const char *display_name, size_t display_name_len,
                          fzn_rpc_card_show_resp_t *out) {
	memset(out, 0, sizeof(*out));
	char arg[8 + NODE_WORD_MAX + 1];
	if (display_name_len > FZN_RPC_PEER_NAME_MAX) return encode_failed(c);
	const int arg_len = display_name_len
	                        ? snprintf(arg, sizeof arg, "card %s", node_who_word(display_name, display_name_len))
	                        : snprintf(arg, sizeof arg, "card");
	const char *rest = NULL;
	size_t rest_len = 0;
	int rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len < 5 || memcmp(rest, "FZC1:", 5) != 0) return unreadable(c);
	if (rest_len > sizeof(out->card_blob))
		return fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "the node's card is longer than a card here holds");
	memcpy(out->card_blob, rest, rest_len);
	out->card_blob_len = rest_len;
	return FZN_RPC_OK;
}

int fzn_rpc_node_card_read(const char *text, size_t text_len, char *name, size_t name_cap,
                       char *address, size_t address_cap) {
	if (name_cap) name[0] = '\0';
	if (address_cap) address[0] = '\0';
	static uint8_t bytes[FZN_CONTACT_CARD_MAX];
	static fzn_contact_card_t card;
	size_t len = 0;
	if (!text || fzn_contact_card_from_text(text, text_len, bytes, sizeof bytes, &len) !=
	                 FZN_CONTACT_CARD_OK ||
	    fzn_contact_card_decode(bytes, len, &card) != FZN_CONTACT_CARD_OK)
		return FZN_RPC_ERR_MALFORMED;
	if (name_cap) snprintf(name, name_cap, "%.*s", (int)card.name_len, card.name);
	if (address_cap) {
		if (card.host.address_len)
			snprintf(address, address_cap, "%.*s:%u", (int)card.host.address_len,
			         card.host.address, (unsigned)card.host.port);
		else if (card.n_seeds)
			snprintf(address, address_cap, "%.*s:%u", (int)card.seeds[0].address_len,
			         card.seeds[0].address, (unsigned)card.seeds[0].port);
	}
	return FZN_RPC_OK;
}

/*
 * A name a person is about to give a contact, held by somebody else already.
 * A node takes it (fuzznet sec 893) and then refuses the name wherever it is
 * used, and the clients know a contact by its name, so two sharing one could
 * reach neither. Said here, where the person is choosing it. `key` is who is
 * being named, which may keep its own name; NULL when not known.
 */
static int node_name_is_free(fzn_rpc_t *c, const char *name, size_t name_len, const uint8_t *key) {
	static fzn_rpc_peer_list_resp_t held;
	const int rc = fzn_rpc_peer_list(c, &held);
	if (rc != FZN_RPC_OK) return rc;
	for (size_t i = 0; i < held.count; i++) {
		const fzn_rpc_peer_list_entry_t *e = &held.entries[i];
		if (e->name_len != name_len || memcmp(e->name, name, name_len) != 0) continue;
		/* ONE TAKEN BACK FOR GOOD holds no name, sec 1879. */
		if (e->state == FZN_RPC_CONTACT_RETIRED) continue;
		if (key && memcmp(e->root_pubkey, key, 32) == 0) continue;
		return node_unasked(c, FZN_RPC_ERR_PEER_EXISTS,
		                    "you already have a contact of that name -- give this one another");
	}
	return FZN_RPC_OK;
}

static int request_send_binary(fzn_rpc_t *c, const uint8_t *card, size_t card_len, const char *name, size_t name_len,
                               const char *self, size_t self_len, uint8_t root[32], int *text);

/*
 * `add contact NAME CARD|PATH`: the card, inline when it fits the request
 * line and by a file otherwise -- a card is usually longer than the line's
 * FZN_REQUEST_MAX, and fuzznet takes a path for that (its sec 619). The
 * file is this process's own, mode 0600, and gone when the call returns.
 * The requester address and proposed name are the clients': a fuzznet card
 * carries its own, so they are not sent.
 */
static int node_peer_request_send(fzn_rpc_t *c, const uint8_t *card, size_t card_len,
                                  const char *local_name, size_t local_name_len,
                                  const char *self, size_t self_len,
                                  fzn_rpc_peer_request_send_resp_t *out) {
	memset(out, 0, sizeof(*out));
	if (!node_name_ok(local_name, local_name_len))
		return node_unasked(c, FZN_RPC_ERR_INVALID_PEER_NAME, fzn_rpc_err_str(FZN_RPC_ERR_INVALID_PEER_NAME));
	if (card_len < 5 || memcmp(card, "FZC1:", 5) != 0)
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "that is not a fuzznet card (FZC1:...)");
	/* WHO IS ASKING, `as SELF` (fuzznet sec 825): the name the asker gives
	 * itself in its card, so the other side reads more than a key. A node
	 * takes a name there (sec 2017), so another is refused here in the
	 * rule's words rather than sent to be refused. */
	char as[8 + FZN_CONTACT_NAME_WORD_MAX + 1] = "", word[FZN_CONTACT_NAME_WORD_MAX + 1];
	if (self_len) {
		if (self_len > FZN_RPC_PEER_NAME_MAX) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "that name is too long to give");
		if (!node_name_ok(self, self_len))
			return node_unasked(c, FZN_RPC_ERR_MALFORMED, fzn_contact_err_str(FZN_CONTACT_ERR_NAME));
		snprintf(as, sizeof as, " as %.*s", node_name_word(self, self_len, word), word);
	}
	{
		static uint8_t bytes[FZN_CONTACT_CARD_MAX];
		static fzn_contact_card_t parsed;
		size_t len = 0;
		const int read = fzn_contact_card_from_text((const char *)card, card_len, bytes, sizeof bytes,
		                                            &len) == FZN_CONTACT_CARD_OK &&
		                 fzn_contact_card_decode(bytes, len, &parsed) == FZN_CONTACT_CARD_OK;
		const int free_rc =
		    node_name_is_free(c, local_name, local_name_len, read ? parsed.host.owner : NULL);
		if (free_rc != FZN_RPC_OK) return free_rc;
		/* IN BINARY, sec 2000: the card's bytes, whatever their length. */
		if (fzn_contact_card_from_text((const char *)card, card_len, bytes, sizeof bytes, &len) == FZN_CONTACT_CARD_OK) {
			int text = 0;
			const int rc = request_send_binary(c, bytes, len, local_name, local_name_len, self, self_len,
			                                   out->target_host_pubkey, &text);
			if (!text) return rc;
		}
	}
	char arg[FZN_REQUEST_MAX];
	char path[NODE_STAGE_MAX] = "";
	int arg_len = snprintf(arg, sizeof arg, "contact %.*s %.*s%s", node_name_word(local_name, local_name_len, word),
	                       word, (int)card_len, (const char *)card, as);
	/* The line is `add SP ARG LF`, at most FZN_REQUEST_MAX. */
	if (arg_len < 0 || (size_t)arg_len > FZN_REQUEST_MAX - 5u) {
		const int fd = node_stage_file(c, "card", path);
		if (fd < 0) return node_unasked(c, FZN_RPC_ERR_STORAGE_IO, "could not stage the card for the node");
		const int wrote = write(fd, card, card_len) == (ssize_t)card_len;
		close(fd);
		if (!wrote) {
			unlink(path);
			return node_unasked(c, FZN_RPC_ERR_STORAGE_IO, "could not stage the card for the node");
		}
		arg_len = snprintf(arg, sizeof arg, "contact %s %s%s", node_who_word(local_name, local_name_len), path, as);
	}
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "add", arg, (size_t)arg_len, &rest, &rest_len);
	if (path[0]) unlink(path);
	if (rc != FZN_RPC_OK) return rc;
	/* `ok ROOT`: the card's user, which is what fuzznet keys the contact by. */
	return node_key(rest, rest_len, out->target_host_pubkey) ? FZN_RPC_OK : unreadable(c);
}

/* `list request FROM`: `ok COUNT ROOT,NAME,RECEIVED[,ADDRESS[,WHOSE]] ...` from the
 * FROMth, oldest first. The requester's key is its USER's, as fuzznet keys
 * contacts, and goes where this side keeps the requester's key, so approve
 * and reject hand it back as fuzznetd gave it. A request with no name is
 * listed as `-`, read as no name: `-` alone is never a name (fuzznet secs
 * 825, 2017), and the clients say "(none)". */
static int node_peer_request_list(fzn_rpc_t *c, fzn_rpc_peer_request_list_resp_t *out) {
	memset(out, 0, sizeof(*out));
	/*
	 * PAGED, `list request FROM`. The node stops adding rows at its 1024-byte
	 * reply -- about eleven requests, a row being a key, a name and a time --
	 * while COUNT still says how many it holds, and it holds up to sixteen.
	 * Read in one piece, the twelfth pending request made this listing
	 * refuse itself as short (the shape fuzznet sec 770 found in `list
	 * location`). Bounded by COUNT and by a page count.
	 */
	size_t from = 0, count = 0;
	for (unsigned page = 0; page < 16; page++) {
		char arg[32];
		const int arg_len = snprintf(arg, sizeof arg, "request %zu", from);
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, rows = 0;
		int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &count)) return unreadable(c);
		while (at < rest_len) {
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			const char *e = rest + at;
			const size_t e_len = end - at;
			at = end < rest_len ? end + 1 : end;
			const char *c1 = memchr(e, ',', e_len);
			const char *c2 = c1 ? memchr(c1 + 1, ',', e_len - (size_t)(c1 + 1 - e)) : NULL;
			if (!c1 || !c2) return unreadable(c);
			rows++;
			if (out->count >= FZN_RPC_PEER_REQUEST_MAX) continue;
			fzn_rpc_pending_request_entry_t *r = &out->entries[out->count];
			const size_t name_len = (size_t)(c2 - c1 - 1);
			/* ROOT,NAME,RECEIVED and, since fuzznet sec 825, ,ADDRESS: where
			 * the asker's signed card says its host is, `-` for none. */
			const char *c3 = memchr(c2 + 1, ',', e_len - (size_t)(c2 + 1 - e));
			const size_t when_len = (size_t)((c3 ? c3 : e + e_len) - (c2 + 1));
			size_t when_at = 0, when = 0;
			if (!node_key(e, (size_t)(c1 - e), r->requester_host_pubkey) ||
			    name_len > FZN_RPC_PEER_NAME_MAX || !node_number(c2 + 1, when_len, &when_at, &when) ||
			    when_at != when_len)
				return unreadable(c);
			if (!(name_len == 1 && c1[1] == '-')) {
				memcpy(r->proposed_display_name, c1 + 1, name_len);
				r->proposed_display_name_len = name_len;
			}
			r->received_at = when;
			if (c3) {
				/* AND SINCE fuzznet sec 2009 ,WHOSE: `word` where the card's host is
				 * not yet shown to be the asker's, `theirs` where it is. */
				const char *c4 = memchr(c3 + 1, ',', e_len - (size_t)(c3 + 1 - e));
				const size_t addr_len = (size_t)((c4 ? c4 : e + e_len) - (c3 + 1));
				if (addr_len > FZN_RPC_PEER_ADDRESS_MAX) return unreadable(c);
				if (!(addr_len == 1 && c3[1] == '-')) {
					memcpy(r->address, c3 + 1, addr_len);
					r->address_len = addr_len;
				}
				if (c4) {
					const size_t whose_len = (size_t)(e + e_len - (c4 + 1));
					if (whose_len == 4 && memcmp(c4 + 1, "word", 4) == 0)
						r->on_word = 1;
					else if (!(whose_len == 6 && memcmp(c4 + 1, "theirs", 6) == 0))
						return unreadable(c);
				}
			}
			out->count++;
		}
		from += rows;
		if (!rows || from >= count) break;
	}
	return out->count == count || out->count == FZN_RPC_PEER_REQUEST_MAX ? FZN_RPC_OK : unreadable(c);
}

/* `grant request ROOT NAME` and `remove request ROOT`. */
static int node_request_answer(fzn_rpc_t *c, const uint8_t key[32], const char *name,
                               size_t name_len) {
	char hex[65], arg[16 + 64 + 1 + FZN_CONTACT_NAME_WORD_MAX + 1], word[FZN_CONTACT_NAME_WORD_MAX + 1];
	fzn_hex_encode(key, 32, hex);
	if (name && !node_name_ok(name, name_len))
		return node_unasked(c, FZN_RPC_ERR_INVALID_PEER_NAME, fzn_rpc_err_str(FZN_RPC_ERR_INVALID_PEER_NAME));
	const int arg_len = name ? snprintf(arg, sizeof arg, "request %s %.*s", hex, node_name_word(name, name_len, word), word)
	                         : snprintf(arg, sizeof arg, "request %s", hex);
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, name ? "grant" : "remove", arg, (size_t)arg_len, &rest,
	                             &rest_len);
	/* A request not there is `error no request ...`, fuzznet's form for
	 * every "no such" (its sec 646), and is narrowed to its own kind. */
	if (rc == FZN_RPC_ERR_STORAGE_IO && strncmp(c->error, "no request", 10) == 0)
		return c->error_code = FZN_RPC_ERR_NO_PEER_REQUEST;
	return rc;
}

/* `remove contact NAME`. */
static int node_peer_remove(fzn_rpc_t *c, const char *name, size_t name_len) {
	char arg[8 + NODE_WORD_MAX + 1];
	if (!name_len || !node_who_fits(name_len)) return encode_failed(c);
	const int arg_len = snprintf(arg, sizeof arg, "contact %s", node_who_word(name, name_len));
	const char *rest = NULL;
	size_t rest_len = 0;
	return fzn_rpc_node(c, "remove", arg, (size_t)arg_len, &rest, &rest_len);
}

/* The group calls on fuzznetd (sec 284): its sec 626 verbs, a group named
 * by this host's name for it. Its id is `list group`'s third field and
 * `add group`'s answer (fuzznet sec 647); whether this host's user is an
 * admin is read by finding its root, from `get identity`, among `get
 * group`'s members (sec 648). */

/* `get identity`: `ok HOST ROOT`, the root a group lists this user under. */
static int node_identity_root(fzn_rpc_t *c, uint8_t root[32]) {
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "get", "identity", 8, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	return rest_len == 129 && rest[64] == ' ' && node_key(rest + 65, 64, root) ? FZN_RPC_OK
	                                                                            : unreadable(c);
}

/* A verb whose `ok` carries nothing this side reads. */
static int node_ack(fzn_rpc_t *c, const char *verb, const char *arg, int arg_len) {
	if (arg_len < 0) return encode_failed(c);
	const char *rest = NULL;
	size_t rest_len = 0;
	return fzn_rpc_node(c, verb, arg, (size_t)arg_len, &rest, &rest_len);
}

/* `list group [FROM]`: `ok TOTAL FROM NAME,COUNT,ID,ADMIN,LINES ...`, paged as
 * `list contact` is. */
static int node_group_rows(fzn_rpc_t *c, fzn_rpc_group_list_resp_t *out) {
	out->count = 0;
	size_t from = 0;
	for (;;) {
		char arg[32];
		const int arg_len = snprintf(arg, sizeof arg, "group %zu", from);
		const char *rest = NULL;
		size_t rest_len = 0;
		int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		size_t at = 0, total = 0, start = 0, listed = 0;
		if (!node_number(rest, rest_len, &at, &total) || !node_number(rest, rest_len, &at, &start) ||
		    start != from)
			return unreadable(c);
		while (at < rest_len) {
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			const char *e = rest + at;
			const size_t e_len = end - at;
			at = end < rest_len ? end + 1 : end;
			listed++;
			const char *comma = memchr(e, ',', e_len);
			const char *id = comma ? memchr(comma + 1, ',', (size_t)(e + e_len - comma - 1)) : NULL;
			const char *admin = id ? memchr(id + 1, ',', (size_t)(e + e_len - id - 1)) : NULL;
			/* A row may go on past ADMIN: fuzznet appends. */
			if (!admin || e + e_len - admin < 2 || (admin[1] != '0' && admin[1] != '1') ||
			    (e + e_len - admin > 2 && admin[2] != ','))
				return unreadable(c);
			const size_t name_len = (size_t)(comma - e);
			size_t count_at = 0, count = 0;
			const char *count_text = comma + 1;
			const size_t count_len = (size_t)(id - comma - 1);
			uint8_t chat_id[32];
			if (!name_len ||
			    !node_number(count_text, count_len, &count_at, &count) || count_at < count_len ||
			    !node_key(id + 1, (size_t)(admin - id - 1), chat_id))
				return unreadable(c);
			rc = room_for(c, &out->entries, &out->room, out->count + 1, sizeof *out->entries);
			if (rc != FZN_RPC_OK) return rc;
			fzn_rpc_group_list_entry_t *g = &out->entries[out->count++];
			memset(g, 0, sizeof *g);
			if (!fzn_unescape((const uint8_t *)e, name_len, (uint8_t *)g->name, FZN_RPC_PEER_NAME_MAX, &g->name_len))
				return unreadable(c);
			g->member_count = count;
			g->is_admin = admin[1] == '1';
			if (e + e_len - admin > 3 && !node_u64(admin + 3, (size_t)(e + e_len - admin - 3), &g->lines))
				return unreadable(c);
			memcpy(g->chat_id, chat_id, 32);
		}
		from += listed;
		if (!listed || from >= total) return FZN_RPC_OK;
	}
}

/* A contact's root by name, for the members a group names by name: the
 * contacts read once and sorted, and read again only for a name not there. */
static fzn_rpc_peer_list_resp_t member_peers;
static const fzn_rpc_peer_list_entry_t **member_sorted;
static size_t member_sorted_room, member_sorted_count;

static int peer_by_name_cmp(const void *a, const void *b) {
	return strcmp((*(const fzn_rpc_peer_list_entry_t *const *)a)->name,
	              (*(const fzn_rpc_peer_list_entry_t *const *)b)->name);
}

static int member_peers_read(fzn_rpc_t *c) {
	/* Nothing to search until this is whole: a listing cut short leaves its
	 * rows, which the sorted pointers do not describe, and may have moved them. */
	member_sorted_count = 0;
	/* IN BINARY where the node reads it, sec 1192. */
	const int rc = fzn_rpc_peer_list(c, &member_peers);
	if (rc != FZN_RPC_OK) return rc;
	const int grown = room_for(c, &member_sorted, &member_sorted_room, member_peers.count + 1,
	                           sizeof *member_sorted);
	if (grown != FZN_RPC_OK) return grown;
	for (size_t i = 0; i < member_peers.count; i++) member_sorted[i] = &member_peers.entries[i];
	qsort(member_sorted, member_peers.count, sizeof *member_sorted, peer_by_name_cmp);
	member_sorted_count = member_peers.count;
	return FZN_RPC_OK;
}

static const fzn_rpc_peer_list_entry_t *member_peer(const char *name) {
	fzn_rpc_peer_list_entry_t want;
	const fzn_rpc_peer_list_entry_t *key = &want;
	snprintf(want.name, sizeof want.name, "%s", name);
	if (!member_sorted_count) return NULL;
	const fzn_rpc_peer_list_entry_t **found = bsearch(&key, member_sorted, member_sorted_count,
	                                              sizeof *member_sorted, peer_by_name_cmp);
	return found ? *found : NULL;
}

/* `get group NAME member [FROM]`: `ok TOTAL FROM MEMBER ...`, a member by this
 * host's contact name or, with none, by its root's hex, and an admin marked `*`.
 * Paged, since a group outgrows a reply. A named member's root is read from the
 * contacts, so every member has one; this user is the row with no name. */
static int node_group_members(fzn_rpc_t *c, const char *group, size_t group_len,
                              const uint8_t self[32], fzn_rpc_group_show_resp_t *out) {
	{
		fzn_rpc_group_member_entry_t *members = out->members;
		const size_t room = out->member_room;
		memset(out, 0, sizeof(*out));
		out->members = members;
		out->member_room = room;
	}
	if (!group_len || group_len > FZN_RPC_PEER_NAME_MAX) return encode_failed(c);
	size_t from = 0;
	static char *reply;
	static size_t reply_room;
	/* The contacts are read again at most once a call: a name missing from a
	 * listing just read is not a contact's -- one whose contact carries a
	 * state the listing leaves out, say -- and reading again would not find
	 * it. Read per miss, as until 2026-11-09, a group of such members cost a
	 * whole contact listing each. */
	int reread = 0;
	for (;;) {
		char arg[24 + NODE_WORD_MAX + 24];
		const int arg_len =
		    snprintf(arg, sizeof arg, "group %s member %zu", node_who_word(group, group_len), from);
		const char *rest = NULL;
		size_t rest_len = 0;
		int rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		/* The reply is in c->resp, which reading the contacts reuses: keep it. */
		rc = room_for(c, &reply, &reply_room, rest_len + 1, 1);
		if (rc != FZN_RPC_OK) return rc;
		memcpy(reply, rest, rest_len);
		size_t at = 0, total = 0, start = 0, listed = 0;
		if (!node_number(reply, rest_len, &at, &total) || !node_number(reply, rest_len, &at, &start) ||
		    start != from)
			return unreadable(c);
		while (at < rest_len) {
			size_t end = at;
			while (end < rest_len && reply[end] != ' ') end++;
			const char *e = reply + at;
			size_t e_len = end - at;
			at = end < rest_len ? end + 1 : end;
			listed++;
			const int admin = e_len && e[0] == '*';
			if (admin) e++, e_len--;
			rc = room_for(c, &out->members, &out->member_room, out->member_count + 1,
			              sizeof *out->members);
			if (rc != FZN_RPC_OK) return rc;
			fzn_rpc_group_member_entry_t *m = &out->members[out->member_count];
			memset(m, 0, sizeof *m);
			m->admin = admin;
			if (node_key(e, e_len, m->root_pubkey)) {
				if (admin && memcmp(m->root_pubkey, self, 32) == 0) out->is_admin = 1;
				out->member_count++;
				continue;
			}
			if (!e_len || !fzn_unescape((const uint8_t *)e, e_len, (uint8_t *)m->name, FZN_RPC_PEER_NAME_MAX, &m->name_len))
				return unreadable(c);
			const fzn_rpc_peer_list_entry_t *p = member_peer(m->name);
			if (!p && !reread) {
				reread = 1;
				rc = member_peers_read(c);
				if (rc != FZN_RPC_OK) return rc;
				p = member_peer(m->name);
			}
			if (p) memcpy(m->root_pubkey, p->root_pubkey, 32);
			out->member_count++;
		}
		from += listed;
		if (!listed || from >= total) break;
	}
	memcpy(out->group_name, group, group_len);
	out->group_name_len = group_len;
	return FZN_RPC_OK;
}

/* The listing, its rows saying `is_admin` themselves. */
/* THIS USER'S GROUPS IN BINARY, sec 1170: a row each, then a STATUS. */
struct groups_answer {
	fzn_rpc_t *c;
	fzn_rpc_group_list_resp_t *out;
	int bad, status_seen, no_room;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void groups_each(void *ctx, const uint8_t *msg, size_t len) {
	struct groups_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad || a->no_room) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_groups_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_groups_local_message_validate(v) != SITU_OK
	    || fzn_groups_local_message_op_get(v) != FZN_GROUPS_LOCAL_OP_ROW
	    || fzn_groups_local_message_body_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	const size_t name_len = fzn_groups_local_row_name_len(b);
	if (!name_len || name_len > FZN_RPC_PEER_NAME_MAX) {
		a->bad = 1;
		return;
	}
	if (room_for(a->c, &a->out->entries, &a->out->room, a->out->count + 1, sizeof *a->out->entries) != FZN_RPC_OK) {
		a->no_room = 1;
		return;
	}
	fzn_rpc_group_list_entry_t *g = &a->out->entries[a->out->count++];
	memset(g, 0, sizeof *g);
	memcpy(g->name, fzn_groups_local_row_name_ptr(b), name_len);
	g->name_len = name_len;
	memcpy(g->chat_id, fzn_groups_local_row_id_ptr(b), 32);
	g->is_admin = fzn_groups_local_row_admin_get(b);
	g->member_count = fzn_groups_local_row_members_get(b);
	g->lines = fzn_groups_local_row_lines_get(b);
}

static int node_group_list(fzn_rpc_t *c, fzn_rpc_group_list_resp_t *out) {
	static const uint8_t ask[] = { FZN_CMD_GROUPS, FZN_GROUPS_LOCAL_OP_LIST };
	struct groups_answer a;
	int text = 0;
	memset(&a, 0, sizeof a);
	a.c = c;
	a.out = out;
	out->count = 0;
	const int rc = fzn_rpc_binary(c, ask, sizeof ask, groups_each, &a, &text);
	if (text) {
		out->count = 0;
		return node_group_rows(c, out);
	}
	if (rc != FZN_RPC_OK) return rc;
	if (a.no_room) return c->error_code ? c->error_code : FZN_RPC_ERR_STORAGE_IO;
	if (a.bad || !a.status_seen) return unreadable(c); /* a groups listing cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED
		               : a.code == FZN_STATUS_UNSUPPORTED ? FZN_RPC_ERR_UNKNOWN_MSG_TYPE
		                                                   : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	return FZN_RPC_OK;
}

/* A group shown: its members, then its id from the listing, by name. */
static int node_group_show(fzn_rpc_t *c, const char *group, size_t group_len,
                           fzn_rpc_group_show_resp_t *out) {
	uint8_t self[32];
	int rc = node_identity_root(c, self);
	if (rc == FZN_RPC_OK) rc = node_group_members(c, group, group_len, self, out);
	if (rc != FZN_RPC_OK) return rc;
	memcpy(out->self_root, self, 32);
	static fzn_rpc_group_list_resp_t rows;
	/* IN BINARY where the node reads it, sec 1192: the text listing is the
	 * fallback, not a path of its own. */
	rc = node_group_list(c, &rows);
	int found = 0;
	for (size_t i = 0; rc == FZN_RPC_OK && i < rows.count; i++)
		if (rows.entries[i].name_len == group_len &&
		    memcmp(rows.entries[i].name, group, group_len) == 0) {
			memcpy(out->chat_id, rows.entries[i].chat_id, 32);
			found = 1;
		}
	/* A GROUP THIS USER WAS TAKEN OUT OF, sec 2046, keeps its name on the node
	 * and is in no listing: its id asked by `get group NAME id`. A node of
	 * before answers that with the roster, which is no id, and the id stays
	 * unread -- zeros, which a caller must not print as one. */
	if (rc == FZN_RPC_OK && !found && group_len <= FZN_RPC_PEER_NAME_MAX) {
		char arg[16 + NODE_WORD_MAX + 1];
		const char *rest = NULL;
		size_t rest_len = 0;
		const int n = snprintf(arg, sizeof arg, "group %s id", node_who_word(group, group_len));
		if (fzn_rpc_node(c, "get", arg, (size_t)n, &rest, &rest_len) == FZN_RPC_OK)
			(void)node_key(rest, rest_len, out->chat_id);
	}
	return rc;
}

/* `add member GROUP CONTACT` and `remove member GROUP CONTACT`. */
static int node_group_member(fzn_rpc_t *c, const char *verb, const char *group, size_t group_len,
                             const char *peer, size_t peer_len) {
	if (!group_len || group_len > FZN_RPC_PEER_NAME_MAX || !peer_len || !node_who_fits(peer_len))
		return encode_failed(c);
	char arg[8 + 2 * NODE_WORD_MAX + 2];
	return node_ack(c, verb, arg,
	                snprintf(arg, sizeof arg, "member %s %s", node_who_word(group, group_len), node_who_word(peer, peer_len)));
}

/* `remove group NAME`: left, its name and shares forgotten here. */
static int node_group_name(fzn_rpc_t *c, const char *verb, const char *group, size_t group_len) {
	if (!group_len || group_len > FZN_RPC_PEER_NAME_MAX) return encode_failed(c);
	char arg[8 + NODE_WORD_MAX + 1];
	return node_ack(c, verb, arg, snprintf(arg, sizeof arg, "group %s", node_who_word(group, group_len)));
}

/* The message calls on fuzznetd (sec 284): its sec 527 verbs, a line named
 * by a 16-byte id this side draws, as fuzznet's lines are. */

/* `add message WHO out ID TEXT | file PATH`: WHO a contact, or `@GROUP`.
 * The text goes %XX-escaped on the line when that fits, and otherwise as
 * its raw bytes in a staged file, as a card does. */
/* A new line's id, 32 hex: FZN_RPC_OK, or the refusal when there is no
 * randomness to draw it from. */
static int node_line_id(fzn_rpc_t *c, char hex[33]) {
	uint8_t id[16];
	if (fzn_rpc_entropy(id, sizeof id) != 0)
		return node_unasked(c, FZN_RPC_ERR_ENTROPY, "no randomness for the line's id");
	fzn_hex_encode(id, sizeof id, hex);
	return FZN_RPC_OK;
}

/*
 * A node's "malformed", said as what is missing where that is the reason:
 * `add message nobody ...` and `list message @nogroup` are answered with
 * the verb's usage line, so a send to a name nobody holds read as a protocol
 * fault ("add message WHO out|in ID ..."). Asked only once the node has
 * refused, so a send that works costs nothing more. `prefix` is "@" for a
 * group, "" for a contact.
 */
static int node_explain_who(fzn_rpc_t *c, int rc, const char *prefix, const char *who,
                            size_t who_len) {
	if (rc != FZN_RPC_ERR_MALFORMED || !who_len) return rc;
	const int group = prefix[0] == '@';
	int found = 0, asked = FZN_RPC_OK;
	if (group) {
		static fzn_rpc_group_list_resp_t all;
		asked = fzn_rpc_group_list(c, &all);
		for (size_t i = 0; asked == FZN_RPC_OK && i < all.count && !found; i++)
			found = all.entries[i].name_len == who_len && memcmp(all.entries[i].name, who, who_len) == 0;
	} else {
		static fzn_rpc_peer_list_resp_t all;
		asked = fzn_rpc_peer_list(c, &all);
		for (size_t i = 0; asked == FZN_RPC_OK && i < all.count && !found; i++)
			found = all.entries[i].name_len == who_len && memcmp(all.entries[i].name, who, who_len) == 0;
	}
	if (asked != FZN_RPC_OK || found) {
		/* The list failed or the name is there: the node's own answer stands,
		 * which the list call has overwritten -- so it is said generically. */
		return found ? fail(c, FZN_RPC_ERR_MALFORMED, "the node refused that request as malformed") : asked;
	}
	return fail(c, FZN_RPC_ERR_NO_PEER, group ? "no such group" : "no such contact");
}

static int node_message_add(fzn_rpc_t *c, const char *who_prefix, const char *who,
                            size_t who_len, const char *text, size_t text_len, const uint8_t *id) {
	if (!who_len || !node_who_fits(who_len) || text_len > FZN_RPC_PEER_TEXT_MAX)
		return encode_failed(c);
	char hex[33];
	/* THE CALLER'S ID where it gave one, sec 2027: the same line asked again. */
	if (id)
		fzn_hex_encode(id, 16, hex);
	else {
		const int id_rc = node_line_id(c, hex);
		if (id_rc != FZN_RPC_OK) return id_rc;
	}
	char arg[FZN_REQUEST_MAX];
	int at = snprintf(arg, sizeof arg, "message %s%s out %s ", who_prefix, node_who_word(who, who_len), hex);
	size_t used = (size_t)at;
	/* The line is `add SP ARG LF`, at most FZN_REQUEST_MAX. One escaped
	 * word, by fuzznet's own escape (its sec 668): whole when it took every
	 * byte, and otherwise the text goes by a staged file. */
	const size_t room = FZN_REQUEST_MAX - 5u;
	size_t wrote = 0;
	const int inline_fits =
	    fzn_escape((const uint8_t *)text, text_len, arg + used, room - used, &wrote) == text_len;
	if (inline_fits) used += wrote;
	char path[NODE_STAGE_MAX] = "";
	if (!inline_fits) {
		const int fd = node_stage_file(c, "line", path);
		if (fd < 0) return node_unasked(c, FZN_RPC_ERR_STORAGE_IO, "could not stage the text for the node");
		const int staged = write(fd, text, text_len) == (ssize_t)text_len;
		close(fd);
		if (!staged) {
			unlink(path);
			return node_unasked(c, FZN_RPC_ERR_STORAGE_IO, "could not stage the text for the node");
		}
		used = (size_t)at + (size_t)snprintf(arg + at, sizeof arg - (size_t)at, "file %s", path);
	}
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "add", arg, used, &rest, &rest_len);
	if (path[0]) unlink(path);
	return node_explain_who(c, rc, who_prefix, who, who_len);
}

/* `add message WHO out ID attach ROOT NAME`: the name one escaped word. */
static int node_message_attach(fzn_rpc_t *c, const char *who_prefix, const char *who,
                               size_t who_len, const uint8_t root[32], const char *name,
                               size_t name_len, const uint8_t *answers) {
	if (!who_len || !node_who_fits(who_len) || !name_len || name_len > FZN_ATTACHMENT_NAME_MAX)
		return encode_failed(c);
	char hex[33], root_hex[65];
	const int id_rc = node_line_id(c, hex);
	if (id_rc != FZN_RPC_OK) return id_rc;
	fzn_hex_encode(root, 32, root_hex);
	char arg[FZN_REQUEST_MAX];
	const int at = snprintf(arg, sizeof arg, "message %s%s out %s attach %s ", who_prefix,
	                        node_who_word(who, who_len), hex, root_hex);
	if (at < 0 || (size_t)at >= sizeof arg) return encode_failed(c);
	size_t wrote = 0;
	if (fzn_escape((const uint8_t *)name, name_len, arg + at, FZN_REQUEST_MAX - 5u - (size_t)at,
	               &wrote) != name_len)
		return encode_failed(c);
	/* IN REPLY TO A LINE, sec 1395: ` reply LINE` after the name. */
	if (answers) {
		char line_hex[33];
		fzn_hex_encode(answers, 16, line_hex);
		if (FZN_REQUEST_MAX - 5u - (size_t)at - wrote < 7u + 32u) return encode_failed(c);
		memcpy(arg + at + wrote, " reply ", 7u);
		memcpy(arg + at + wrote + 7u, line_hex, 32u);
		wrote += 7u + 32u;
	}
	const char *rest = NULL;
	size_t rest_len = 0;
	return node_explain_who(c, fzn_rpc_node(c, "add", arg, (size_t)at + wrote, &rest, &rest_len),
	                        who_prefix, who, who_len);
}

/* A field of a `list message` item, up to the next comma; 0 at the end. */
static int node_field(const char **p, const char *end, const char **f, size_t *f_len) {
	if (*p > end) return 0;
	const char *comma = memchr(*p, ',', (size_t)(end - *p));
	*f = *p;
	*f_len = (size_t)((comma ? comma : end) - *p);
	*p = comma ? comma + 1 : end + 1;
	return 1;
}

/* Up to twenty digits, all of a u64: a sticker's id derived from its art
 * is 64 bits (fuzznet sec 836), and nineteen refused about half of them,
 * so the pack holding one could not be listed. Past UINT64_MAX is refused. */
static int node_u64(const char *p, size_t len, uint64_t *out) {
	uint64_t v = 0;
	if (!len || len > 20) return 0;
	for (size_t i = 0; i < len; i++) {
		if (p[i] < '0' || p[i] > '9') return 0;
		const uint64_t d = (uint64_t)(p[i] - '0');
		if (v > (UINT64_MAX - d) / 10u) return 0;
		v = v * 10u + d;
	}
	*out = v;
	return 1;
}

/* One `list message` item, `KEY,NAME,ID,out|in,STATE,STIME,WRITTEN,READABLE,
 * TEXT`, into an inbox entry: the id is the line's name everywhere, as a
 * commitment is the clients'. 0 when it is not one; 2 for a group's line, named
 * `@GROUP` for this host's own and `@GROUP:SENDER` for a member's, whose
 * SENDER -- a contact name, or a root's first bytes in hex -- is put in
 * `sender_name` (empty for this host's own). */
static int node_line(const char *e, size_t e_len, fzn_rpc_inbox_entry_t *out, uint64_t *stime_ms,
                     const char **state, size_t *state_len) {
	const char *p = e, *end = e + e_len, *f;
	size_t f_len;
	uint64_t readable = 0;
	memset(out, 0, sizeof(*out));
	if (!node_field(&p, end, &f, &f_len) || !node_key(f, f_len, out->sender_host_pubkey)) return 0;
	if (!node_field(&p, end, &f, &f_len)) return 0;
	int kind = 1;
	if (f_len && f[0] == '@') {
		const char *colon = memchr(f, ':', f_len);
		kind = 2;
		f_len = colon ? (size_t)(f + f_len - colon - 1) : 0;
		f = colon ? colon + 1 : f;
	}
	/* THE NAME ONE ESCAPED WORD, sec 2017: read back as written. */
	if (!(f_len == 1 && f[0] == '-')
	    && !fzn_unescape((const uint8_t *)f, f_len, (uint8_t *)out->sender_name, FZN_RPC_PEER_NAME_MAX,
	                     &out->sender_name_len))
		return 0;
	if (!node_field(&p, end, &f, &f_len) || f_len != 32) return 0;
	for (size_t i = 0; i < 16; i++) {
		const int hi = hex_nibble(f[2 * i]), lo = hex_nibble(f[2 * i + 1]);
		if (hi < 0 || lo < 0) return 0;
		out->commitment[i] = (uint8_t)(hi << 4 | lo);
	}
	if (!node_field(&p, end, &f, &f_len)) return 0;
	if (f_len == 3 && memcmp(f, "out", 3) == 0)
		out->outgoing = 1;
	else if (!(f_len == 2 && memcmp(f, "in", 2) == 0))
		return 0;
	if (!node_field(&p, end, &f, &f_len)) return 0;
	/* The state, given back apart as well for a caller comparing words. */
	if (state) *state = f, *state_len = f_len;
	out->state = f_len == 9 && !memcmp(f, "delivered", 9)       ? FZN_RPC_LINE_DELIVERED
	             : f_len == 7 && !memcmp(f, "settled", 7)       ? FZN_RPC_LINE_SETTLED
	             : f_len == 11 && !memcmp(f, "handed-over", 11) ? FZN_RPC_LINE_HANDED_OVER
	             : f_len == 13 && !memcmp(f, "not-delivered", 13) ? FZN_RPC_LINE_NOT_DELIVERED
	             : f_len == 4 && !memcmp(f, "read", 4)             ? FZN_RPC_LINE_READ
	             : f_len == 6 && !memcmp(f, "unsent", 6)           ? FZN_RPC_LINE_UNSENT
	             : f_len == 9 && !memcmp(f, "taken-out", 9)        ? FZN_RPC_LINE_TAKEN_OUT
	                                                            : FZN_RPC_LINE_NONE;
	if (!node_field(&p, end, &f, &f_len) || !node_u64(f, f_len, &out->stime) ||
	    !node_field(&p, end, &f, &f_len) || !node_u64(f, f_len, &out->rtime) ||
	    !node_field(&p, end, &f, &f_len) || !node_u64(f, f_len, &readable))
		return 0;
	/* fuzznet's times are milliseconds and the clients' unix seconds. */
	if (stime_ms) *stime_ms = out->stime;
	out->stime /= 1000u;
	out->rtime /= 1000u;
	/* THE TEXT is the rest, commas escaped; one this node cannot open is
	 * left empty rather than shown as its escape. */
	f = p <= end ? p : end;
	f_len = (size_t)(end - f);
	if (readable && !fzn_unescape((const uint8_t *)f, f_len, (uint8_t *)out->text, FZN_RPC_PEER_TEXT_MAX,
	                              &out->text_len))
		return 0;
	return kind;
}

/* THE VERBS MOVED IN BINARY, 2026-12-23 (fuzznet sec 1958): each answer's
 * rows kept whole, then its STATUS. A page of the address book or of a
 * group's water is a reply line's worth, so fits in the rows held. */
#define MOVED_ROWS 48
struct moved_answer {
	uint8_t rows[MOVED_ROWS][600];
	size_t row_len[MOVED_ROWS], n;
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void moved_each(void *ctx, const uint8_t *msg, size_t len) {
	struct moved_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	if (a->status_seen || a->n == MOVED_ROWS || len > sizeof a->rows[0]) {
		a->bad = 1;
		return;
	}
	memcpy(a->rows[a->n], msg, len);
	a->row_len[a->n++] = len;
}

/* FZN_RPC_OK with the rows, the STATUS ok's words in `a->why`; or *text 1
 * for the verb to be asked -- a node of before, or a refusal the node calls
 * malformed, which the verb's path explains as it always has. */
static int moved_binary(fzn_rpc_t *c, const uint8_t *req, uint32_t n, struct moved_answer *a, int *text) {
	memset(a, 0, sizeof *a);
	*text = 0;
	const int rc = fzn_rpc_binary(c, req, n, moved_each, a, text);
	if (rc != FZN_RPC_OK || *text) return rc;
	if (a->bad || !a->status_seen) return unreadable(c);
	if (a->code == FZN_STATUS_MALFORMED) {
		*text = 1;
		return FZN_RPC_OK;
	}
	if (a->code != FZN_STATUS_OK)
		return fail(c, a->code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED
		               : a->code == FZN_STATUS_UNSUPPORTED ? FZN_RPC_ERR_UNKNOWN_MSG_TYPE
		                                                   : FZN_RPC_ERR_STORAGE_IO,
		            a->why[0] ? a->why : "the node refused it");
	return FZN_RPC_OK;
}

static struct moved_answer moved;

/* A messages request of one body asked; *text 1 where the verb is to be. */
/* `body_len` BY ITS ADDRESS, read once the body is built: an argument
 * building it beside one reading it is read in no set order. */
static int moved_messages_ask(fzn_rpc_t *c, situ_err_t built, const uint8_t *body, const uint32_t *body_len,
                              situ_err_t (*wrap)(uint8_t *, uint32_t, uint8_t, const uint8_t *, uint32_t, uint32_t *),
                              int *text) {
	static uint8_t req[1100];
	uint32_t n = 0;
	if (built != SITU_OK || wrap(req, sizeof req, (uint8_t)FZN_CMD_MESSAGES, body, *body_len, &n) != SITU_OK) {
		*text = 1;
		return FZN_RPC_OK;
	}
	return moved_binary(c, req, n, &moved, text);
}

/* The one count row a count is answered with; 0 when it is not there. */
static int moved_count(uint32_t *count, uint8_t *more) {
	situ_msg_t m;
	situ_view_t v, b;
	if (moved.n != 1) return 0;
	situ_msg_init(&m, moved.rows[0], (uint32_t)moved.row_len[0]);
	if (fzn_messages_local_message_view(&m, 0u, (uint32_t)moved.row_len[0], &v) != SITU_OK
	    || fzn_messages_local_message_validate(v) != SITU_OK
	    || fzn_messages_local_message_op_get(v) != FZN_MESSAGES_LOCAL_OP_COUNT_ROW
	    || fzn_messages_local_message_body_count_row_view(v, &b) != SITU_OK)
		return 0;
	*count = fzn_messages_local_count_row_count_get(b);
	*more = fzn_messages_local_count_row_more_get(b);
	return 1;
}

/* MORE VERBS MOVED IN BINARY, 2026-12-23 (fuzznet sec 1979): a request
 * of one body asked, its rows in `moved`; *text 1 where the verb is to be. */
static int moved_more_ask(fzn_rpc_t *c, uint8_t cmd, situ_err_t built, const uint8_t *body, const uint32_t *body_len,
                          situ_err_t (*wrap)(uint8_t *, uint32_t, uint8_t, const uint8_t *, uint32_t, uint32_t *),
                          int *text) {
	static uint8_t req[1100];
	uint32_t n = 0;
	if (built != SITU_OK || wrap(req, sizeof req, cmd, body, *body_len, &n) != SITU_OK) {
		*text = 1;
		return FZN_RPC_OK;
	}
	return moved_binary(c, req, n, &moved, text);
}

/* Row `i` of `moved` viewed as a message of `cmd`'s schema, by its view
 * and validate; 0 when it is not one. */
typedef situ_err_t (*moved_view_t)(const situ_msg_t *, uint32_t, uint32_t, situ_view_t *);
typedef situ_err_t (*moved_check_t)(situ_view_t);
static int moved_row(size_t i, moved_view_t view, moved_check_t check, situ_msg_t *m, situ_view_t *v) {
	if (i >= moved.n) return 0;
	situ_msg_init(m, moved.rows[i], (uint32_t)moved.row_len[i]);
	return view(m, 0u, (uint32_t)moved.row_len[i], v) == SITU_OK && check(*v) == SITU_OK;
}

static int read_in_binary(fzn_rpc_t *c, const char *peer, size_t peer_len, const uint8_t id[16], int *by_verb);

int fzn_rpc_message_read(fzn_rpc_t *c, const char *peer, size_t peer_len, const uint8_t id[16]) {
	/* IN BINARY WHERE THE CONVERSATION IS ITS KEY, sec 1223, as a line sent
	 * is (sec 1161); a name is the verb's to resolve. */
	{
		int by_verb = 1;
		const int brc = read_in_binary(c, peer, peer_len, id, &by_verb);
		if (!by_verb) return brc;
	}
	if (!node_conversation_fits(peer, peer_len) || node_stray_space(peer, peer_len)) return encode_failed(c);
	char hex[33];
	fzn_hex_encode(id, 16, hex);
	char arg[16 + NODE_WORD_MAX + 40];
	const int arg_len = snprintf(arg, sizeof arg, "message %s read %s", node_who_word(peer, peer_len), hex);
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "set", arg, (size_t)arg_len, &rest, &rest_len);
	return rc == FZN_RPC_OK ? FZN_RPC_OK : node_explain_who(c, rc, "", peer, peer_len);
}

int fzn_rpc_message_unsend(fzn_rpc_t *c, const char *peer, size_t peer_len, const uint8_t id[16]) {
	/* `remove message WHO ID` (fuzznet sec 1284): the node holds the hour and
	 * the setting, and says which refused it. In binary first, 2026-12-23. */
	if (!node_conversation_fits(peer, peer_len) || node_stray_space(peer, peer_len)) return encode_failed(c);
	{
		uint8_t body[96];
		uint32_t body_len = 0;
		int text = 0;
		const int rc = moved_messages_ask(
		        c, fzn_messages_local_unsend_build(body, sizeof body, (const uint8_t *)peer, (uint32_t)peer_len, id, &body_len),
		        body, &body_len, fzn_messages_local_message_build_unsend, &text);
		if (!text) return rc;
	}
	char hex[33];
	fzn_hex_encode(id, 16, hex);
	char arg[16 + NODE_WORD_MAX + 40];
	const int arg_len = snprintf(arg, sizeof arg, "message %s %s", node_who_word(peer, peer_len), hex);
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "remove", arg, (size_t)arg_len, &rest, &rest_len);
	return rc == FZN_RPC_OK ? FZN_RPC_OK : node_explain_who(c, rc, "", peer, peer_len);
}

int fzn_rpc_message_unread(fzn_rpc_t *c, const char *peer, size_t peer_len, size_t *count,
                            int *more) {
	*count = 0;
	*more = 0;
	if (!node_conversation_fits(peer, peer_len) || node_stray_space(peer, peer_len)) return encode_failed(c);
	{
		uint8_t body[80], m = 0;
		uint32_t body_len = 0, n = 0;
		int text = 0;
		const int rc = moved_messages_ask(
		        c, fzn_messages_local_unread_one_build(body, sizeof body, (const uint8_t *)peer, (uint32_t)peer_len, &body_len),
		        body, &body_len, fzn_messages_local_message_build_unread_one, &text);
		if (!text) {
			if (rc != FZN_RPC_OK) return rc;
			if (!moved_count(&n, &m)) return unreadable(c);
			*count = n;
			*more = m;
			return FZN_RPC_OK;
		}
	}
	char arg[16 + NODE_WORD_MAX + 16];
	const int arg_len = snprintf(arg, sizeof arg, "message %s unread", node_who_word(peer, peer_len));
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, n = 0, m = 0;
	const int rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return node_explain_who(c, rc, "", peer, peer_len);
	if (!node_number(rest, rest_len, &at, &n) || !node_number(rest, rest_len, &at, &m) || m > 1)
		return unreadable(c);
	*count = n;
	*more = (int)m;
	return FZN_RPC_OK;
}

/* THE CONVERSATION WRITTEN OUT (fuzznet sec 1991): `get message WHO export
 * PATH`, in binary first, its two numbers a `written` row. */
int fzn_rpc_message_export(fzn_rpc_t *c, const char *peer, size_t peer_len, const char *path, size_t path_len,
                           size_t *lines, uint64_t *bytes) {
	*lines = 0;
	*bytes = 0;
	if (!node_conversation_fits(peer, peer_len) || node_stray_space(peer, peer_len) || !path_len || path_len > 1024u
	    || path[0] != '/' || memchr(path, '\n', path_len) || memchr(path, '\r', path_len) || memchr(path, '\0', path_len))
		return encode_failed(c);
	{
		static uint8_t body[1100];
		uint32_t body_len = 0;
		int text = 0;
		const int rc = moved_messages_ask(
		        c,
		        fzn_messages_local_write_out_build(body, sizeof body, (const uint8_t *)peer, (uint32_t)peer_len,
		                                           (const uint8_t *)path, (uint32_t)path_len, &body_len),
		        body, &body_len, fzn_messages_local_message_build_write_out, &text);
		if (!text) {
			situ_msg_t m;
			situ_view_t v, b;
			if (rc != FZN_RPC_OK) return rc;
			if (!moved_row(0, fzn_messages_local_message_view, fzn_messages_local_message_validate, &m, &v) ||
			    moved.n != 1 || fzn_messages_local_message_op_get(v) != FZN_MESSAGES_LOCAL_OP_WRITTEN ||
			    fzn_messages_local_message_body_written_view(v, &b) != SITU_OK)
				return unreadable(c);
			*lines = fzn_messages_local_written_lines_get(b);
			*bytes = fzn_messages_local_written_bytes_get(b);
			return FZN_RPC_OK;
		}
	}
	static char arg[16 + NODE_WORD_MAX + 16 + 1024];
	const int arg_len = snprintf(arg, sizeof arg, "message %s export %.*s", node_who_word(peer, peer_len), (int)path_len, path);
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, n = 0, b = 0;
	const int rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return node_explain_who(c, rc, "", peer, peer_len);
	if (!node_number(rest, rest_len, &at, &n) || !node_number(rest, rest_len, &at, &b)) return unreadable(c);
	*lines = n;
	*bytes = b;
	return FZN_RPC_OK;
}

static int node_unescape(const char *in, size_t n, char *out, size_t cap, size_t *len, int *cut);
static int newest_all_text(fzn_rpc_t *c, fzn_rpc_newest_entry_t *out, size_t cap, size_t *count,
                           size_t *total) {
	*count = 0;
	*total = 0;
	size_t from = 0;
	/* A page that moves shows at least one conversation; this bounds the
	 * pages in case one does not. */
	for (unsigned page = 0; page <= 4096u; page++) {
		char arg[32];
		const int arg_len = from ? snprintf(arg, sizeof arg, "message newest %zu", from)
		                         : snprintf(arg, sizeof arg, "message newest");
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, all = 0, start = 0, shown = 0;
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &all) || !node_number(rest, rest_len, &at, &start) ||
		    !node_number(rest, rest_len, &at, &shown) || start != from)
			return unreadable(c);
		*total = all;
		const char *p = rest + at, *end = rest + rest_len, *w;
		size_t w_len, listed = 0;
		while (node_word(&p, end, &w, &w_len)) {
			const char *q = w, *stop = w + w_len, *f;
			size_t f_len;
			fzn_rpc_newest_entry_t e;
			memset(&e, 0, sizeof e);
			uint64_t stime = 0;
			/* KEY,STIME,DIRECTION,SENDER,KIND,TEXT */
			if (!node_field(&q, stop, &f, &f_len) || !node_key(f, f_len, e.key) ||
			    !node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &stime) ||
			    !node_field(&q, stop, &f, &f_len))
				return unreadable(c);
			e.stime_ms = stime;
			e.outgoing = f_len == 3 && memcmp(f, "out", 3) == 0;
			if (!node_field(&q, stop, &f, &f_len) || f_len > FZN_RPC_PEER_NAME_MAX)
				return unreadable(c);
			if (!(f_len == 1 && f[0] == '-')) {
				memcpy(e.sender, f, f_len);
				e.sender_len = f_len;
			}
			if (!node_field(&q, stop, &f, &f_len)) return unreadable(c);
			e.kind = f_len == 4 && !memcmp(f, "text", 4)      ? FZN_RPC_NEWEST_TEXT
			         : f_len == 4 && !memcmp(f, "file", 4)    ? FZN_RPC_NEWEST_FILE
			         : f_len == 7 && !memcmp(f, "sticker", 7) ? FZN_RPC_NEWEST_STICKER
			         : f_len == 5 && !memcmp(f, "shell", 5)   ? FZN_RPC_NEWEST_SHELL
			         : f_len == 4 && !memcmp(f, "call", 4)    ? FZN_RPC_NEWEST_CALL
			         : f_len == 6 && !memcmp(f, "unsent", 6)  ? FZN_RPC_NEWEST_UNSENT
			         : f_len == 9 && !memcmp(f, "taken-out", 9) ? FZN_RPC_NEWEST_TAKEN_OUT
			                                                  : FZN_RPC_NEWEST_NONE;
			/* THE TEXT is the rest, escaped; empty for none. */
			const char *t = q <= stop ? q : stop;
			int cut = 0;
			if (e.kind == FZN_RPC_NEWEST_CALL) {
				/* A CALL'S WORDS, OUTCOME:KINDS:SECONDS (sec 1270). */
				unsigned outcome = 0, kinds = 0;
				unsigned long seconds = 0;
				char words[40];
				size_t said = (size_t)(stop - t);

				if (said >= sizeof(words)) return unreadable(c);
				memcpy(words, t, said);
				words[said] = '\0';
				if (sscanf(words, "%u:%u:%lu", &outcome, &kinds, &seconds) != 3 || outcome > 255u
				    || kinds > 255u || seconds > 0xffffffffUL)
					return unreadable(c);
				e.call_outcome = (uint8_t)outcome;
				e.call_kinds = (uint8_t)kinds;
				e.call_seconds = (uint32_t)seconds;
			} else if (!node_unescape(t, (size_t)(stop - t), e.text, FZN_RPC_NEWEST_TEXT_MAX, &e.text_len,
			                          &cut))
				return unreadable(c);
			e.text[e.text_len] = '\0';
			listed++;
			if (*count < cap) out[(*count)++] = e;
		}
		if (listed != shown) return unreadable(c);
		from += shown;
		if (!shown || from >= all || *count >= cap) return FZN_RPC_OK;
	}
	return unreadable(c);
}

static int unread_all_text(fzn_rpc_t *c, fzn_rpc_unread_entry_t *out, size_t cap, size_t *count,
                           size_t *total) {
	*count = 0;
	*total = 0;
	size_t from = 0;
	/* A page that moves shows at least one conversation; this bounds the
	 * pages in case one does not. */
	for (unsigned page = 0; page <= 4096u; page++) {
		char arg[32];
		const int arg_len = from ? snprintf(arg, sizeof arg, "message unread %zu", from)
		                         : snprintf(arg, sizeof arg, "message unread");
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, all = 0, start = 0, shown = 0;
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &all) || !node_number(rest, rest_len, &at, &start) ||
		    !node_number(rest, rest_len, &at, &shown) || start != from)
			return unreadable(c);
		*total = all;
		const char *p = rest + at, *end = rest + rest_len, *w;
		size_t w_len, listed = 0;
		while (node_word(&p, end, &w, &w_len)) {
			const char *q = w, *stop = w + w_len, *f;
			size_t f_len;
			fzn_rpc_unread_entry_t e;
			memset(&e, 0, sizeof e);
			uint64_t n = 0, more = 0;
			char hex[65];
			if (!node_field(&q, stop, &f, &f_len) || f_len != 64) return unreadable(c);
			memcpy(hex, f, 64);
			hex[64] = '\0';
			if (fzn_hex_decode(hex, e.key, sizeof e.key) != 0 || !node_field(&q, stop, &f, &f_len) ||
			    !node_u64(f, f_len, &n) || !node_field(&q, stop, &f, &f_len) ||
			    !node_u64(f, f_len, &more) || more > 1)
				return unreadable(c);
			e.count = (size_t)n;
			e.more = (int)more;
			listed++;
			if (*count < cap) out[(*count)++] = e;
		}
		if (listed != shown) return unreadable(c);
		from += shown;
		if (!shown || from >= all || *count >= cap) return FZN_RPC_OK;
	}
	return unreadable(c);
}

/* `list message [WHO] [FROM]`: `ok FROM SHOWN MORE ITEM ...`, newest first
 * as the clients' inbox is, paged from FROM + SHOWN while MORE and until `cap`
 * are held. */
static int node_inbox_lines_from(fzn_rpc_t *c, const char *peer, size_t peer_len, size_t *from_at,
                                 fzn_rpc_inbox_entry_t *out, size_t cap, size_t *count, int *more_after);

/* FROM `from` LINES PAST THE NEWEST; `*older` 1 where older lines follow
 * the page (sec 2007). */
static int node_inbox_lines(fzn_rpc_t *c, const char *peer, size_t peer_len, size_t from,
                            fzn_rpc_inbox_entry_t *out, size_t cap, size_t *count, int *older) {
	return node_inbox_lines_from(c, peer, peer_len, &from, out, cap, count, older);
}

/* THE SAME FROM `*from_at` LINES PAST THE NEWEST, as the verb counts them,
 * left past the last kept; `*more_after` (NULL ok) 1 where lines follow it. */
static int node_inbox_lines_from(fzn_rpc_t *c, const char *peer, size_t peer_len, size_t *from_at,
                                 fzn_rpc_inbox_entry_t *out, size_t cap, size_t *count, int *more_after) {
	*count = 0;
	if (more_after) *more_after = 0;
	if (peer_len && !node_who_fits(peer_len)) return encode_failed(c);
	size_t from = *from_at;
	int rc = FZN_RPC_OK;
	/* A page that moves shows at least one line, and `cap` bounds the lines
	 * kept: this bounds the pages, in case one does not move. (One
	 * conversation pages at any depth -- fuzznet sec 790 -- and everyone's
	 * listing too since sec 2006.) */
	for (unsigned page = 0; page <= 4096u; page++) {
		char arg[16 + NODE_WORD_MAX + 1 + 8];
		const int arg_len = peer_len ? snprintf(arg, sizeof arg, "message %s %zu", node_who_word(peer, peer_len), from)
		                             : snprintf(arg, sizeof arg, "message %zu", from);
		const char *rest = NULL;
		size_t rest_len = 0;
		rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) break;
		size_t at = 0, start = 0, shown = 0, more = 0, listed = 0;
		if (!node_number(rest, rest_len, &at, &start) || !node_number(rest, rest_len, &at, &shown) ||
		    !node_number(rest, rest_len, &at, &more) || start != from || more > 1) {
			rc = unreadable(c);
			break;
		}
		while (at < rest_len) {
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			fzn_rpc_inbox_entry_t line;
			const int kind = node_line(rest + at, end - at, &line, NULL, NULL, NULL);
			at = end < rest_len ? end + 1 : end;
			listed++;
			if (!kind) {
				rc = unreadable(c);
				break;
			}
			if (kind == 2) {
				if (*count < cap) *from_at = from + listed;
				continue;
			}
			/* PAST WHAT IS KEPT: more follow. */
			if (*count >= cap) {
				if (more_after) *more_after = 1;
				continue;
			}
			out[(*count)++] = line;
			*from_at = from + listed;
		}
		if (rc != FZN_RPC_OK || listed != shown) {
			if (rc == FZN_RPC_OK) rc = unreadable(c);
			break;
		}
		from += shown;
		if (more_after && more && shown) *more_after = 1;
		if (!more || !shown || *count >= cap) break;
		/* NOT YET THE LAST PAGE: whether more follow is the last one's. */
		if (more_after) *more_after = 0;
	}
	return rc;
}

/* `list message @GROUP [FROM]`, every page, for one sender's stream: this
 * host's own lines (`peer` empty) or the member's this host names `peer`.
 * fuzznet numbers a group's lines per sealing HOST, not per sender, so a
 * line's `seq` is its send time in milliseconds -- rising within a sender
 * and kept by a retention trim, where a place in the stream would be
 * renumbered -- and `high_water_seq` the latest. The clients only compare
 * them, against a read mark and to order (sec 284). The newest
 * FZN_RPC_GROUP_HISTORY_SHOW_PAGE_MAX are kept, newest first. */
static int node_group_history(fzn_rpc_t *c, const char *group, size_t group_len,
                              const char *peer, size_t peer_len,
                              fzn_rpc_group_history_show_resp_t *out) {
	memset(out, 0, sizeof(*out));
	if (!group_len || group_len > FZN_RPC_PEER_NAME_MAX || (peer_len && !node_who_fits(peer_len)))
		return encode_failed(c);
	size_t from = 0;
	int rc = FZN_RPC_OK;
	for (unsigned page = 0; page <= 4096u; page++) {
		char arg[16 + NODE_WORD_MAX + 1 + 8];
		const int arg_len =
		    snprintf(arg, sizeof arg, "message @%s %zu", node_who_word(group, group_len), from);
		const char *rest = NULL;
		size_t rest_len = 0;
		rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return node_explain_who(c, rc, "@", group, group_len);
		size_t at = 0, start = 0, shown = 0, more = 0, listed = 0;
		if (!node_number(rest, rest_len, &at, &start) || !node_number(rest, rest_len, &at, &shown) ||
		    !node_number(rest, rest_len, &at, &more) || start != from || more > 1)
			return unreadable(c);
		while (at < rest_len) {
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			fzn_rpc_inbox_entry_t line;
			uint64_t stime_ms = 0;
			const int kind = node_line(rest + at, end - at, &line, &stime_ms, NULL, NULL);
			at = end < rest_len ? end + 1 : end;
			listed++;
			if (kind != 2) return unreadable(c);
			const int mine = line.outgoing;
			if (peer_len ? mine || line.sender_name_len != peer_len ||
			                   memcmp(line.sender_name, peer, peer_len) != 0
			             : !mine)
				continue;
			if (stime_ms > out->high_water_seq) out->high_water_seq = stime_ms;
			if (out->count >= FZN_RPC_GROUP_HISTORY_SHOW_PAGE_MAX) continue;
			fzn_rpc_group_history_entry_t *h = &out->entries[out->count++];
			h->seq = stime_ms;
			h->stime = line.stime;
			memcpy(h->text, line.text, line.text_len);
			h->text_len = line.text_len;
		}
		if (listed != shown) return unreadable(c);
		from += shown;
		if (!more || !shown) break;
	}
	return FZN_RPC_OK;
}

/* A group's lines by the verb, `list message @GROUP FROM`, page by page:
 * a group named by its name, or a node that reads no binary. */
static int group_lines_text_from(fzn_rpc_t *c, const char *group, size_t group_len, size_t *from_at,
                                 fzn_rpc_group_line_t *out, size_t cap, size_t *count, int *more_after);

/* FROM `from` LINES PAST THE NEWEST; `*older` 1 where older lines follow
 * the page (sec 2007). */
static int group_lines_text(fzn_rpc_t *c, const char *group, size_t group_len, size_t from,
                            fzn_rpc_group_line_t *out, size_t cap, size_t *count, int *older) {
	return group_lines_text_from(c, group, group_len, &from, out, cap, count, older);
}

/* THE SAME FROM `*from_at` LINES PAST THE NEWEST, left past the last kept;
 * `*more_after` (NULL ok) 1 where lines follow it. */
static int group_lines_text_from(fzn_rpc_t *c, const char *group, size_t group_len, size_t *from_at,
                                 fzn_rpc_group_line_t *out, size_t cap, size_t *count, int *more_after) {
	*count = 0;
	if (more_after) *more_after = 0;
	if (!group_len || group_len > FZN_RPC_PEER_NAME_MAX) return encode_failed(c);
	size_t from = *from_at;
	while (*count < cap) {
		char arg[16 + NODE_WORD_MAX + 1 + 24];
		const int arg_len =
		    snprintf(arg, sizeof arg, "message @%s %zu", node_who_word(group, group_len), from);
		const char *rest = NULL;
		size_t rest_len = 0;
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return node_explain_who(c, rc, "@", group, group_len);
		size_t at = 0, start = 0, shown = 0, more = 0, listed = 0;
		if (!node_number(rest, rest_len, &at, &start) || !node_number(rest, rest_len, &at, &shown) ||
		    !node_number(rest, rest_len, &at, &more) || start != from || more > 1)
			return unreadable(c);
		while (at < rest_len) {
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			uint64_t stime_ms = 0;
			fzn_rpc_inbox_entry_t line;
			const int kind = node_line(rest + at, end - at, &line, &stime_ms, NULL, NULL);
			at = end < rest_len ? end + 1 : end;
			listed++;
			if (kind != 2) return unreadable(c);
			/* PAST WHAT IS KEPT: more follow. */
			if (*count >= cap) {
				if (more_after) *more_after = 1;
				continue;
			}
			out[*count].line = line;
			out[(*count)++].seq = stime_ms;
			*from_at = from + listed;
		}
		if (listed != shown) return unreadable(c);
		from += shown;
		if (more_after && more && shown) *more_after = 1;
		if (!more || !shown || *count >= cap) break;
		/* NOT YET THE LAST PAGE: whether more follow is the last one's. */
		if (more_after) *more_after = 0;
	}
	return FZN_RPC_OK;
}

/* The file calls on fuzznetd (sec 284): its sec 493-495 verbs. A file is
 * named by fuzznet's reference, the 72 bytes root, key and length (its
 * `fzn_node_file_ref_t`), as 144 hex; the clients' calls carry root and key, and
 * the length is read from the file's status where a call lacks it. */

/* A reference's 144 hex into root, key and length. */
static int node_ref(const char *p, size_t len, uint8_t root[32], uint8_t key[32],
                    uint64_t *length) {
	if (len != 144 || !node_key(p, 64, root) || !node_key(p + 64, 64, key)) return 0;
	uint64_t v = 0;
	for (size_t i = 128; i < 144; i++) {
		const int d = hex_nibble(p[i]);
		if (d < 0) return 0;
		v = v << 4 | (uint64_t)d;
	}
	*length = v;
	return 1;
}

/* `get file ROOT`: `HELD TOTAL LENGTH whole|partial|fetching
 * public|private SHARES [busy]`, HELD and TOTAL in leaves. A root this node
 * has never heard of is fuzznet's `error not all here`, which is the clients'
 * `known` 0 rather than a failure. */
static int file_status_binary(fzn_rpc_t *c, const uint8_t root[32], fzn_rpc_blob_status_resp_t *out,
                              int *text);
static int node_file_status(fzn_rpc_t *c, const uint8_t root[32], fzn_rpc_blob_status_resp_t *out) {
	/* IN BINARY FIRST, sec 1203, the verb where the node reads none. */
	int text = 0;
	const int brc = file_status_binary(c, root, out, &text);
	if (!text) return brc;
	memset(out, 0, sizeof(*out));
	char hex[65], arg[8 + 64 + 1];
	fzn_hex_encode(root, 32, hex);
	const int arg_len = snprintf(arg, sizeof arg, "file %s", hex);
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc == FZN_RPC_ERR_STORAGE_IO && strcmp(c->error, "not all here") == 0) {
		c->error[0] = '\0';
		c->error_code = 0;
		return FZN_RPC_OK;
	}
	if (rc != FZN_RPC_OK) return rc;
	size_t at = 0, held = 0, total = 0, length = 0;
	if (!node_number(rest, rest_len, &at, &held) || !node_number(rest, rest_len, &at, &total) ||
	    !node_number(rest, rest_len, &at, &length))
		return unreadable(c);
	const char *w = rest + at;
	const size_t w_len = rest_len - at;
	if (w_len >= 6 && memcmp(w, "whole ", 6) == 0) {
		out->complete = 1;
		w += 6;
	} else if (w_len >= 8 && memcmp(w, "partial ", 8) == 0) {
		w += 8;
	} else if (w_len >= 9 && memcmp(w, "fetching ", 9) == 0) {
		w += 9;
	} else {
		return unreadable(c);
	}
	if (strncmp(w, "public ", 7) == 0)
		out->tier = FZN_RPC_BLOB_TIER_PUBLIC;
	else if (strncmp(w, "private ", 8) == 0)
		out->tier = FZN_RPC_BLOB_TIER_PRIVATE;
	else
		return unreadable(c);
	/* WHY IT STANDS STILL, the line's end after ` stopped ` (sec 1998). */
	{
		const char *end = rest + rest_len, *said = NULL;
		for (const char *p = w; p + 9 <= end; p++)
			if (memcmp(p, " stopped ", 9) == 0) {
				said = p + 9;
				break;
			}
		if (said) {
			size_t n = (size_t)(end - said);
			while (n && (said[n - 1] == '\n' || said[n - 1] == '\r'))
				n--;
			snprintf(out->why, sizeof out->why, "%.*s", (int)n, said);
		}
	}
	out->known = 1;
	out->leaf_count = total;
	out->leaves_held = held;
	out->byte_len = length;
	return FZN_RPC_OK;
}

/* A path as the caller means it: a relative one is the caller's working
 * directory's, which fuzznetd cannot see -- it would read its own, and it
 * refuses a relative export outright (fuzznet sec 650). Into `out`, at most
 * `cap`; 0 when it does not fit. */
static int node_abs_path(const char *path, size_t path_len, char *out, size_t cap) {
	size_t at = 0;
	if (!path_len || memchr(path, '\n', path_len) || memchr(path, '\0', path_len)) return 0;
	if (path[0] != '/') {
		if (!getcwd(out, cap)) return 0;
		at = strlen(out);
		if (at + 1 >= cap) return 0;
		if (at == 0 || out[at - 1] != '/') out[at++] = '/';
	}
	if (at + path_len >= cap) return 0;
	memcpy(out + at, path, path_len);
	out[at + path_len] = '\0';
	return 1;
}

/* THE STATUS ok's WORDS of the last rest_ask, for a change that says more
 * than ok (sec 2000). */
static char rest_said[FZN_STATUS_WHY_MAX + 1];

/* THE REST MOVED IN BINARY, fuzznet sec 2000: each row of the answer given
 * to `row`, which answers 0 for one it cannot read, then the STATUS. */
struct rest_answer {
	int (*row)(void *ctx, const uint8_t *msg, size_t len);
	void *ctx;
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void rest_each(void *ctx, const uint8_t *msg, size_t len) {
	struct rest_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	if (a->status_seen || len > UINT32_MAX || !a->row || !a->row(a->ctx, msg, len)) a->bad = 1;
}

/* FZN_RPC_OK with every row read; or *text 1 for the verb to be asked -- a
 * node of before, or a refusal the node calls malformed, which the verb's
 * path says as it always has. */
static int rest_ask(fzn_rpc_t *c, const uint8_t *req, size_t n, int (*row)(void *, const uint8_t *, size_t),
                    void *ctx, int *text) {
	struct rest_answer a;
	memset(&a, 0, sizeof a);
	a.row = row;
	a.ctx = ctx;
	*text = 0;
	rest_said[0] = '\0';
	const int rc = fzn_rpc_binary(c, req, n, rest_each, &a, text);
	if (rc != FZN_RPC_OK || *text) return rc;
	/* A LISTING ENDS WITH ITS STATUS: one that stopped before it is not whole. */
	if (!a.status_seen || a.bad) return unreadable(c);
	if (a.code == FZN_STATUS_MALFORMED) {
		*text = 1;
		return FZN_RPC_OK;
	}
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED
		               : a.code == FZN_STATUS_UNSUPPORTED ? FZN_RPC_ERR_UNKNOWN_MSG_TYPE
		                                                   : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	snprintf(rest_said, sizeof rest_said, "%s", a.why);
	return FZN_RPC_OK;
}

/* A MESSAGES ROW of op `op`, its body's view in `b`; 0 for any other. */
static int rest_messages_row(const uint8_t *msg, size_t len, uint8_t op, situ_view_t *b) {
	situ_msg_t m;
	situ_view_t v;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (fzn_messages_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_messages_local_message_validate(v) != SITU_OK || fzn_messages_local_message_op_get(v) != op)
		return 0;
	switch (op) {
	case FZN_MESSAGES_LOCAL_OP_MUTED_ROW: return fzn_messages_local_message_body_muted_row_view(v, b) == SITU_OK;
	case FZN_MESSAGES_LOCAL_OP_TYPING_ROW: return fzn_messages_local_message_body_typing_row_view(v, b) == SITU_OK;
	case FZN_MESSAGES_LOCAL_OP_DRAFT_PLACE: return fzn_messages_local_message_body_draft_place_view(v, b) == SITU_OK;
	default: return 0;
	}
}

/* Every row counted, those past `cap` read and not kept, as the verb's pages are. */
struct rest_keys {
	uint8_t *keys;
	size_t width, cap, n;
};

static int rest_muted_row(void *ctx, const uint8_t *msg, size_t len) {
	struct rest_keys *k = ctx;
	situ_view_t b;
	if (!rest_messages_row(msg, len, FZN_MESSAGES_LOCAL_OP_MUTED_ROW, &b)) return 0;
	if (k->n < k->cap) memcpy(k->keys + k->n * k->width, fzn_messages_local_muted_row_key_ptr(b), k->width);
	k->n++;
	return 1;
}

static int rest_typing_row(void *ctx, const uint8_t *msg, size_t len) {
	struct rest_keys *k = ctx;
	situ_view_t b;
	if (!rest_messages_row(msg, len, FZN_MESSAGES_LOCAL_OP_TYPING_ROW, &b)) return 0;
	if (k->n < k->cap) memcpy(k->keys + k->n * k->width, fzn_messages_local_typing_row_key_ptr(b), k->width);
	k->n++;
	return 1;
}

struct rest_drafts {
	fzn_rpc_draft_row_t *rows;
	size_t cap, n;
};

static int rest_draft_row(void *ctx, const uint8_t *msg, size_t len) {
	struct rest_drafts *d = ctx;
	situ_view_t b;
	if (!rest_messages_row(msg, len, FZN_MESSAGES_LOCAL_OP_DRAFT_PLACE, &b)) return 0;
	const size_t place_len = fzn_messages_local_draft_place_place_len(b);
	if (!place_len || place_len > FZN_RPC_DRAFT_PLACE_MAX) return 0;
	if (d->n < d->cap) {
		fzn_rpc_draft_row_t *r = &d->rows[d->n];
		memset(r, 0, sizeof *r);
		memcpy(r->place, fzn_messages_local_draft_place_place_ptr(b), place_len);
		r->place_len = place_len;
		r->at = fzn_messages_local_draft_place_at_get(b);
	}
	d->n++;
	return 1;
}

/* A MESSAGES LIST asked in binary, its rows into `keys`: FZN_RPC_OK, or
 * *text 1 where the verb is to be asked. */
static int rest_keys_ask(fzn_rpc_t *c, const uint8_t *req, size_t n, int (*row)(void *, const uint8_t *, size_t),
                         uint8_t *keys, size_t width, size_t cap, size_t *count, int *text) {
	struct rest_keys k = {keys, width, cap, 0};
	*count = 0;
	const int rc = rest_ask(c, req, n, row, &k, text);
	if (rc == FZN_RPC_OK && !*text) *count = k.n;
	return rc;
}

/* A CONTACTS ROW of op `op`, its body's view in `b`; 0 for any other. */
static int rest_contacts_row(const uint8_t *msg, size_t len, uint8_t op, situ_view_t *b) {
	situ_msg_t m;
	situ_view_t v;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (fzn_contacts_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_contacts_local_message_validate(v) != SITU_OK || fzn_contacts_local_message_op_get(v) != op)
		return 0;
	switch (op) {
	case FZN_CONTACTS_LOCAL_OP_SHARE_ROW: return fzn_contacts_local_message_body_share_row_view(v, b) == SITU_OK;
	case FZN_CONTACTS_LOCAL_OP_CARD_ROW: return fzn_contacts_local_message_body_card_row_view(v, b) == SITU_OK;
	case FZN_CONTACTS_LOCAL_OP_HOST_ROW: return fzn_contacts_local_message_body_host_row_view(v, b) == SITU_OK;
	default: return 0;
	}
}

/* A REQUEST OF ONE CONTACT, op `op` with WHO: 0 where WHO is no word the
 * schema carries, and the verb is asked. */
static size_t rest_who(uint8_t *req, uint8_t op, const char *who, size_t who_len) {
	/* A NAME'S SPACE CARRIED, sec 2037: the node escapes it into its verb. */
	if (!who_len || who_len > 64 || node_stray_space(who, who_len)) return 0;
	req[0] = FZN_CMD_CONTACTS;
	req[1] = op;
	req[2] = (uint8_t)who_len;
	memcpy(req + 3, who, who_len);
	return 3 + who_len;
}

/* A CHANGE answered by a STATUS alone, its ok's words in rest_said. */
static int rest_change(fzn_rpc_t *c, const uint8_t *req, size_t n, int *text) {
	return rest_ask(c, req, n, NULL, NULL, text);
}

static int rest_share_row(void *ctx, const uint8_t *msg, size_t len) {
	fzn_rpc_peer_list_resp_t *out = ctx;
	situ_view_t b;
	if (!rest_contacts_row(msg, len, FZN_CONTACTS_LOCAL_OP_SHARE_ROW, &b)) return 0;
	const size_t name_len = fzn_contacts_local_share_row_name_len(b);
	const uint8_t *name = fzn_contacts_local_share_row_name_ptr(b);
	for (size_t i = 0; i < out->count; i++) {
		fzn_rpc_peer_list_entry_t *p = &out->entries[i];
		if (p->name_len != name_len || memcmp(p->name, name, name_len) != 0) continue;
		p->share_location = 1;
		p->share_precision = fzn_contacts_local_share_row_level_get(b);
		break;
	}
	return 1;
}

struct rest_hosts {
	char (*hosts)[17];
	size_t cap, n;
};

static int rest_host_row(void *ctx, const uint8_t *msg, size_t len) {
	struct rest_hosts *h = ctx;
	situ_view_t b;
	if (!rest_contacts_row(msg, len, FZN_CONTACTS_LOCAL_OP_HOST_ROW, &b)) return 0;
	/* EVERY ONE COUNTED, the first `cap` written (sec 1825). */
	if (h->n < h->cap) fzn_hex_encode(fzn_contacts_local_host_row_key_ptr(b), 8, h->hosts[h->n]);
	h->n++;
	return 1;
}

struct rest_card {
	uint8_t bytes[4096];
	size_t len, rows;
};

static int rest_card_row(void *ctx, const uint8_t *msg, size_t len) {
	struct rest_card *k = ctx;
	situ_view_t b;
	if (k->rows++ || !rest_contacts_row(msg, len, FZN_CONTACTS_LOCAL_OP_CARD_ROW, &b)) return 0;
	k->len = fzn_contacts_local_card_row_card_len(b);
	if (!k->len || k->len > sizeof k->bytes) return 0;
	memcpy(k->bytes, fzn_contacts_local_card_row_card_ptr(b), k->len);
	return 1;
}

/* THE FILES' REST IN BINARY, fuzznet sec 2000: a FILES row of op `op`, its
 * body's view in `b`; 0 for any other. */
static int rest_files_row(const uint8_t *msg, size_t len, uint8_t op, situ_view_t *b) {
	situ_msg_t m;
	situ_view_t v;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (fzn_files_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_files_local_message_validate(v) != SITU_OK || fzn_files_local_message_op_get(v) != op)
		return 0;
	switch (op) {
	case FZN_FILES_LOCAL_OP_PUT_ID: return fzn_files_local_message_body_put_id_view(v, b) == SITU_OK;
	case FZN_FILES_LOCAL_OP_PUT_STATE: return fzn_files_local_message_body_put_state_view(v, b) == SITU_OK;
	case FZN_FILES_LOCAL_OP_PUT_DONE: return fzn_files_local_message_body_put_done_view(v, b) == SITU_OK;
	case FZN_FILES_LOCAL_OP_REFERENCE_ROW: return fzn_files_local_message_body_reference_row_view(v, b) == SITU_OK;
	default: return 0;
	}
}

/* THE ONE ROW an answer of one row carries, whole, its op checked once read. */
struct rest_one {
	uint8_t row[1200];
	size_t len, n;
};

static int rest_one_row(void *ctx, const uint8_t *msg, size_t len) {
	struct rest_one *o = ctx;
	if (o->n++ || len > sizeof o->row) return 0;
	memcpy(o->row, msg, len);
	o->len = len;
	return 1;
}

/* A FILES REQUEST OF ONE BODY asked, its one row (if `want`) checked as op
 * `want`'s and its view in `b`: FZN_RPC_OK, or *text 1 for the verb. */
static int rest_files_ask(fzn_rpc_t *c, situ_err_t built, const uint8_t *body, const uint32_t *body_len,
                          situ_err_t (*wrap)(uint8_t *, uint32_t, uint8_t, const uint8_t *, uint32_t, uint32_t *),
                          uint8_t want, situ_view_t *b, int *text) {
	static uint8_t req[1200];
	static struct rest_one one;
	uint32_t n = 0;
	if (built != SITU_OK || wrap(req, sizeof req, (uint8_t)FZN_CMD_FILES, body, *body_len, &n) != SITU_OK) {
		*text = 1;
		return FZN_RPC_OK;
	}
	memset(&one, 0, sizeof one);
	const int rc = rest_ask(c, req, n, want ? rest_one_row : NULL, &one, text);
	if (rc != FZN_RPC_OK || *text || !want) return rc;
	return one.n == 1 && rest_files_row(one.row, one.len, want, b) ? FZN_RPC_OK : unreadable(c);
}

/* A CONTACT REQUEST IN BINARY, fuzznet sec 2000: the card's bytes, so one
 * past the request line needs no file staged; `ok`'s root into `root`. */
static int request_send_binary(fzn_rpc_t *c, const uint8_t *card, size_t card_len, const char *name, size_t name_len,
                               const char *self, size_t self_len, uint8_t root[32], int *text) {
	static uint8_t body[2 + 2 * FZN_RPC_PEER_NAME_MAX + 2 + 4096], req[sizeof body + 8];
	static struct rest_one one;
	uint32_t body_len = 0, n = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (fzn_contacts_local_request_send_build(body, sizeof body, (const uint8_t *)name, (uint32_t)name_len,
	                                          (const uint8_t *)self, (uint32_t)self_len, card, (uint32_t)card_len,
	                                          &body_len)
	            != SITU_OK
	    || fzn_contacts_local_message_build_request_send(req, sizeof req, (uint8_t)FZN_CMD_CONTACTS, body, body_len, &n)
	               != SITU_OK) {
		*text = 1;
		return FZN_RPC_OK;
	}
	memset(&one, 0, sizeof one);
	const int rc = rest_ask(c, req, n, rest_one_row, &one, text);
	if (rc != FZN_RPC_OK || *text) return rc;
	situ_msg_init(&m, one.row, (uint32_t)one.len);
	if (one.n != 1 || fzn_contacts_local_message_view(&m, 0u, (uint32_t)one.len, &v) != SITU_OK
	    || fzn_contacts_local_message_validate(v) != SITU_OK
	    || fzn_contacts_local_message_op_get(v) != FZN_CONTACTS_LOCAL_OP_REQUEST_SENT
	    || fzn_contacts_local_message_body_request_sent_view(v, &b) != SITU_OK)
		return unreadable(c);
	memcpy(root, fzn_contacts_local_keyed_key_ptr(b), 32);
	return FZN_RPC_OK;
}

static int file_fetch_binary(fzn_rpc_t *c, const uint8_t root[32], const uint8_t *key, uint64_t size, int *text) {
	static const uint8_t zero[32];
	uint8_t body[80];
	uint32_t body_len = 0;
	return rest_files_ask(c, fzn_files_local_fetch_build(body, sizeof body, root, key ? 1u : 0u, key ? key : zero,
	                                                     key ? size : 0u, &body_len),
	                      body, &body_len, fzn_files_local_message_build_fetch, 0, NULL, text);
}

/* `get reference ROOT` in binary: the 144 hex the verbs write. */
static int file_ref_binary(fzn_rpc_t *c, const uint8_t root[32], char ref[145], uint64_t *length, int *text) {
	uint8_t body[32];
	uint32_t body_len = 0;
	situ_view_t b;
	memcpy(body, root, 32);
	body_len = 32;
	const int rc = rest_files_ask(c, SITU_OK, body, &body_len, fzn_files_local_message_build_reference,
	                              FZN_FILES_LOCAL_OP_REFERENCE_ROW, &b, text);
	if (rc != FZN_RPC_OK || *text) return rc;
	*length = fzn_files_local_reference_row_length_get(b);
	fzn_hex_encode(fzn_files_local_reference_row_root_ptr(b), 32, ref);
	fzn_hex_encode(fzn_files_local_reference_row_key_ptr(b), 32, ref + 64);
	snprintf(ref + 128, 17, "%016llx", (unsigned long long)*length);
	return FZN_RPC_OK;
}

/* A REFERENCE'S 144 hex back to its parts. */
static int ref_parts(const char ref[145], uint8_t root[32], uint8_t key[32], uint64_t *length) {
	return node_ref(ref, 144, root, key, length);
}

static int file_part_binary(fzn_rpc_t *c, const char ref[145], uint64_t offset, uint64_t part, const char *full,
                            int *text) {
	static uint8_t body[1200];
	uint8_t root[32], key[32];
	uint64_t length = 0;
	uint32_t body_len = 0;
	if (!ref_parts(ref, root, key, &length)) {
		*text = 1;
		return FZN_RPC_OK;
	}
	return rest_files_ask(c, fzn_files_local_export_part_build(body, sizeof body, root, key, length, offset, part,
	                                                           (const uint8_t *)full, (uint32_t)strlen(full), &body_len),
	                      body, &body_len, fzn_files_local_message_build_export_part, 0, NULL, text);
}

static int file_put_binary(fzn_rpc_t *c, uint8_t op, const char *full, uint8_t tier, situ_view_t *b, int *text) {
	static uint8_t body[1200];
	uint32_t body_len = 0;
	const situ_err_t built = fzn_files_local_put_ask_build(body, sizeof body, tier == FZN_RPC_BLOB_TIER_PUBLIC ? 1u : 0u,
	                                                       (const uint8_t *)full, (uint32_t)strlen(full), &body_len);
	if (op == FZN_FILES_LOCAL_OP_PUT)
		return rest_files_ask(c, built, body, &body_len, fzn_files_local_message_build_put, FZN_FILES_LOCAL_OP_PUT_DONE,
		                      b, text);
	return rest_files_ask(c, built, body, &body_len, fzn_files_local_message_build_put_begin, FZN_FILES_LOCAL_OP_PUT_ID,
	                      b, text);
}

/* What a put came to, read from its row as `put file` says it. */
static int file_put_read(fzn_rpc_t *c, situ_view_t b, uint8_t tier, fzn_rpc_blob_add_resp_t *out) {
	memcpy(out->root, fzn_files_local_put_done_root_ptr(b), 32);
	memcpy(out->key, fzn_files_local_put_done_key_ptr(b), 32);
	out->byte_len = fzn_files_local_put_done_length_get(b);
	if (fzn_files_local_put_done_public_tier_get(b) != (tier == FZN_RPC_BLOB_TIER_PUBLIC))
		return fail(c, FZN_RPC_ERR_STORAGE_IO, "the node stored it under the other tier");
	out->leaf_count = (out->byte_len + 1023u) / 1024u; /* FZN_BLOB_LEAF_SIZE */
	return FZN_RPC_OK;
}

static int file_poll_binary(fzn_rpc_t *c, uint64_t id, fzn_rpc_blob_add_progress_t *out, int *text) {
	uint8_t body[8];
	uint32_t body_len = 0;
	situ_view_t b;
	const int rc = rest_files_ask(c, fzn_files_local_put_poll_build(body, sizeof body, id, &body_len), body, &body_len,
	                              fzn_files_local_message_build_put_poll, FZN_FILES_LOCAL_OP_PUT_STATE, &b, text);
	if (rc != FZN_RPC_OK || *text) return rc;
	const size_t words_len = fzn_files_local_put_state_words_len(b);
	const char *words = (const char *)fzn_files_local_put_state_words_ptr(b);
	/* THE SCHEMA'S ORDER, none to done, as the client's states. */
	static const int states[] = {FZN_RPC_BLOB_ADD_NONE, FZN_RPC_BLOB_ADD_QUEUED, FZN_RPC_BLOB_ADD_RUNNING,
	                             FZN_RPC_BLOB_ADD_FAILED, FZN_RPC_BLOB_ADD_DONE};
	const uint8_t state = fzn_files_local_put_state_state_get(b);
	out->state = states[state < 5 ? state : 0];
	switch (state) {
	case 0: break;
	case 1:
		out->place = fzn_files_local_put_state_place_get(b);
		break;
	case 2:
		out->done = fzn_files_local_put_state_done_get(b);
		out->total = fzn_files_local_put_state_total_get(b);
		snprintf(out->name, sizeof out->name, "%.*s", (int)words_len, words);
		break;
	case 3:
		snprintf(out->why, sizeof out->why, "%.*s", (int)words_len, words);
		break;
	default:
		memcpy(out->added.root, fzn_files_local_put_state_root_ptr(b), 32);
		memcpy(out->added.key, fzn_files_local_put_state_key_ptr(b), 32);
		out->added.byte_len = fzn_files_local_put_state_length_get(b);
		out->added.leaf_count = (out->added.byte_len + 1023u) / 1024u; /* FZN_BLOB_LEAF_SIZE */
		break;
	}
	return FZN_RPC_OK;
}

/* `put file PATH [public]`: `ok REF public|private`, the tier read back
 * from the store, which is held to the tier asked for. */
static int node_file_put(fzn_rpc_t *c, const char *path, size_t path_len, uint8_t tier,
                         fzn_rpc_blob_add_resp_t *out) {
	memset(out, 0, sizeof(*out));
	if (tier != FZN_RPC_BLOB_TIER_PUBLIC && tier != FZN_RPC_BLOB_TIER_PRIVATE) return encode_failed(c);
	/* fuzznet reads a path ending ` public` as the tier, so such a path
	 * cannot be put private unsaid. */
	char full[FZN_REQUEST_MAX];
	if (!node_abs_path(path, path_len, full, sizeof full) ||
	    (path_len >= 7 && memcmp(path + path_len - 7, " public", 7) == 0))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "the node cannot take that path");
	{
		/* IN BINARY, sec 2000. */
		situ_view_t b;
		int text = 0;
		const int rc = file_put_binary(c, FZN_FILES_LOCAL_OP_PUT, full, tier, &b, &text);
		if (!text) return rc == FZN_RPC_OK ? file_put_read(c, b, tier, out) : rc;
	}
	char arg[FZN_REQUEST_MAX];
	const int arg_len = snprintf(arg, sizeof arg, "file %s%s", full,
	                             tier == FZN_RPC_BLOB_TIER_PUBLIC ? " public" : "");
	if (arg_len < 0 || (size_t)arg_len > FZN_REQUEST_MAX - 5u) return encode_failed(c);
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "put", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len < 145 || rest[144] != ' ' ||
	    !node_ref(rest, 144, out->root, out->key, &out->byte_len))
		return unreadable(c);
	const int public_ = rest_len == 151 && memcmp(rest + 145, "public", 6) == 0;
	if (!public_ && !(rest_len == 152 && memcmp(rest + 145, "private", 7) == 0))
		return unreadable(c);
	if (public_ != (tier == FZN_RPC_BLOB_TIER_PUBLIC))
		return fail(c, FZN_RPC_ERR_STORAGE_IO, "the node stored it under the other tier");
	out->leaf_count = (out->byte_len + 1023u) / 1024u; /* FZN_BLOB_LEAF_SIZE */
	return FZN_RPC_OK;
}

/* A PUT A STEP AT A TIME, sec 1707: `add put PATH [public]` begins it,
 * `get put` says how far or what it came to, `remove put` cancels it. */
static int node_file_put_begin(fzn_rpc_t *c, const char *path, size_t path_len, uint8_t tier, uint64_t *id) {
	*id = 0;
	if (tier != FZN_RPC_BLOB_TIER_PUBLIC && tier != FZN_RPC_BLOB_TIER_PRIVATE) return encode_failed(c);
	char full[FZN_REQUEST_MAX];
	if (!node_abs_path(path, path_len, full, sizeof full) ||
	    (path_len >= 7 && memcmp(path + path_len - 7, " public", 7) == 0))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "the node cannot take that path");
	{
		/* IN BINARY, sec 2000. */
		situ_view_t b;
		int text = 0;
		const int rc = file_put_binary(c, FZN_FILES_LOCAL_OP_PUT_BEGIN, full, tier, &b, &text);
		if (!text) {
			if (rc == FZN_RPC_OK) *id = fzn_files_local_put_id_id_get(b);
			return rc;
		}
	}
	char arg[FZN_REQUEST_MAX];
	const int arg_len = snprintf(arg, sizeof arg, "put %s%s", full,
	                             tier == FZN_RPC_BLOB_TIER_PUBLIC ? " public" : "");
	if (arg_len < 0 || (size_t)arg_len > FZN_REQUEST_MAX - 5u) return encode_failed(c);
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "add", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	/* `ok ID`, or `ok` alone from a node before ids (sec 1709). */
	size_t at = 0, n = 0;
	if (rest_len && (!node_number(rest, rest_len, &at, &n) || at != rest_len || !n)) return unreadable(c);
	*id = n;
	return FZN_RPC_OK;
}

static int node_file_put_poll(fzn_rpc_t *c, uint64_t id, fzn_rpc_blob_add_progress_t *out) {
	memset(out, 0, sizeof(*out));
	{
		/* IN BINARY, sec 2000. */
		int text = 0;
		const int rc = file_poll_binary(c, id, out, &text);
		if (!text) return rc;
		memset(out, 0, sizeof(*out));
	}
	const char *rest = NULL;
	size_t rest_len = 0;
	char arg[32];
	const int arg_len = id ? snprintf(arg, sizeof arg, "put %llu", (unsigned long long)id)
	                       : snprintf(arg, sizeof arg, "put");
	const int rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len > 7 && !memcmp(rest, "queued ", 7)) {
		size_t at = 7, place = 0;
		if (!node_number(rest, rest_len, &at, &place) || at != rest_len || !place) return unreadable(c);
		out->state = FZN_RPC_BLOB_ADD_QUEUED;
		out->place = place;
		return FZN_RPC_OK;
	}
	if (rest_len == 4 && !memcmp(rest, "none", 4)) {
		out->state = FZN_RPC_BLOB_ADD_NONE;
		return FZN_RPC_OK;
	}
	if (rest_len > 7 && !memcmp(rest, "failed ", 7)) {
		out->state = FZN_RPC_BLOB_ADD_FAILED;
		snprintf(out->why, sizeof out->why, "%.*s", (int)(rest_len - 7), rest + 7);
		return FZN_RPC_OK;
	}
	if (rest_len > 8 && !memcmp(rest, "running ", 8)) {
		char line[FZN_REQUEST_MAX];
		unsigned long long done = 0, total = 0;
		int name_at = 0;
		snprintf(line, sizeof line, "%.*s", (int)(rest_len - 8), rest + 8);
		if (sscanf(line, "%llu %llu %n", &done, &total, &name_at) < 2 || done > total) return unreadable(c);
		out->state = FZN_RPC_BLOB_ADD_RUNNING;
		out->done = done;
		out->total = total;
		snprintf(out->name, sizeof out->name, "%s", line + name_at);
		return FZN_RPC_OK;
	}
	/* `done REF TIER`, as `put file` answers it. */
	if (rest_len < 5 + 145 || memcmp(rest, "done ", 5) || rest[5 + 144] != ' ' ||
	    !node_ref(rest + 5, 144, out->added.root, out->added.key, &out->added.byte_len))
		return unreadable(c);
	const int public_ = rest_len == 5 + 151 && !memcmp(rest + 5 + 145, "public", 6);
	if (!public_ && !(rest_len == 5 + 152 && !memcmp(rest + 5 + 145, "private", 7))) return unreadable(c);
	out->state = FZN_RPC_BLOB_ADD_DONE;
	out->added.leaf_count = (out->added.byte_len + 1023u) / 1024u; /* FZN_BLOB_LEAF_SIZE */
	return FZN_RPC_OK;
}

/* `get file REF PATH`: written out. The reference is this node's own
 * (`get reference ROOT`) when no key is given, and otherwise the root and
 * key given with the length from the file's status. */
static int node_file_ref(fzn_rpc_t *c, const uint8_t root[32], const uint8_t *key, char ref[145],
                         uint64_t *length_out) {
	uint64_t length = 0;
	const char *rest = NULL;
	size_t rest_len = 0;
	char hex[65];
	fzn_hex_encode(root, 32, hex);
	if (!key) {
		/* IN BINARY, sec 2000, the verb where the node reads none. */
		int text = 0;
		const int brc = file_ref_binary(c, root, ref, length_out, &text);
		if (!text) return brc;
		char arg[16 + 64 + 1];
		const int arg_len = snprintf(arg, sizeof arg, "reference %s", hex);
		int rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		uint8_t r[32], k[32];
		if (!node_ref(rest, rest_len, r, k, &length)) return unreadable(c);
		memcpy(ref, rest, 144);
	} else {
		static fzn_rpc_blob_status_resp_t st;
		int rc = node_file_status(c, root, &st);
		if (rc != FZN_RPC_OK) return rc;
		if (!st.known) return fail(c, FZN_RPC_ERR_STORAGE_IO, "not all here");
		length = st.byte_len;
		char key_hex[65];
		fzn_hex_encode(key, 32, key_hex);
		snprintf(ref, 145, "%s%s%016llx", hex, key_hex, (unsigned long long)length);
	}
	*length_out = length;
	return FZN_RPC_OK;
}

static int node_file_export(fzn_rpc_t *c, const uint8_t root[32], const uint8_t *key,
                            const char *path, size_t path_len, fzn_rpc_blob_export_resp_t *out) {
	memset(out, 0, sizeof(*out));
	char ref[145];
	uint64_t length = 0;
	const char *rest = NULL;
	size_t rest_len = 0;
	int rc0 = node_file_ref(c, root, key, ref, &length);
	if (rc0 != FZN_RPC_OK) return rc0;
	char arg[FZN_REQUEST_MAX], full[FZN_REQUEST_MAX];
	if (!node_abs_path(path, path_len, full, sizeof full)) return encode_failed(c);
	const int arg_len = snprintf(arg, sizeof arg, "file %.144s %s", ref, full);
	if (arg_len < 0 || (size_t)arg_len > FZN_REQUEST_MAX - 5u) return encode_failed(c);
	const int rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	out->byte_len = length;
	return FZN_RPC_OK;
}

/* `get file REF OFFSET LENGTH PATH`, one part of an export (sec 1706): the
 * first part a new file, each after it continuing the file the parts before
 * made, so a large file goes out a part a request and the node answers its
 * other callers between. `*next` is where to go on, 0 when it is all out. */
static int node_file_export_part(fzn_rpc_t *c, const uint8_t root[32], const uint8_t *key,
                                 const char *path, size_t path_len, uint64_t offset, uint64_t *next,
                                 fzn_rpc_blob_export_resp_t *out) {
	memset(out, 0, sizeof(*out));
	*next = 0;
	char ref[145];
	uint64_t length = 0;
	const char *rest = NULL;
	size_t rest_len = 0;
	int rc = node_file_ref(c, root, key, ref, &length);
	if (rc != FZN_RPC_OK) return rc;
	/* NOTHING TO PAGE: an empty file goes out whole. */
	if (!length) {
		if (offset) return encode_failed(c);
		return node_file_export(c, root, key, path, path_len, out);
	}
	if (offset >= length) return encode_failed(c);
	const uint64_t len = length - offset < FZN_RPC_BLOB_EXPORT_PART ? length - offset : FZN_RPC_BLOB_EXPORT_PART;
	char arg[FZN_REQUEST_MAX], full[FZN_REQUEST_MAX];
	if (!node_abs_path(path, path_len, full, sizeof full)) return encode_failed(c);
	{
		/* IN BINARY, sec 2000. */
		int text = 0;
		rc = file_part_binary(c, ref, offset, len, full, &text);
		if (!text) {
			if (rc != FZN_RPC_OK) return rc;
			const uint64_t after = offset + len;
			out->byte_len = length;
			*next = after < length ? after : 0;
			return FZN_RPC_OK;
		}
	}
	const int arg_len = snprintf(arg, sizeof arg, "file %.144s %llu %llu %s", ref, (unsigned long long)offset,
	                             (unsigned long long)len, full);
	if (arg_len < 0 || (size_t)arg_len > FZN_REQUEST_MAX - 5u) return encode_failed(c);
	rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	out->byte_len = length;
	*next = offset + len < length ? offset + len : 0;
	return FZN_RPC_OK;
}

/* `get file ROOT check`: `intact` or `dropped N`, the whole file checked
 * at rest in one answer -- so `done`, from any `from`. */
static int node_file_check(fzn_rpc_t *c, const uint8_t root[32], uint64_t from, fzn_rpc_blob_scrub_resp_t *out) {
	memset(out, 0, sizeof(*out));
	static fzn_rpc_blob_status_resp_t st;
	int rc = node_file_status(c, root, &st);
	if (rc != FZN_RPC_OK) return rc;
	if (!st.known) return fail(c, FZN_RPC_ERR_STORAGE_IO, "not all here");
	char hex[65], arg[8 + 64 + 7];
	fzn_hex_encode(root, 32, hex);
	const int arg_len = snprintf(arg, sizeof arg, "file %s check", hex);
	const char *rest = NULL;
	size_t rest_len = 0;
	rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	size_t at = 8, dropped = 0;
	/* `checking DONE TOTAL`, sec 1708: a slice of it checked, ask again. */
	if (rest_len > 9 && memcmp(rest, "checking ", 9) == 0) {
		size_t done = 0, total = 0;
		at = 9;
		if (!node_number(rest, rest_len, &at, &done) || at >= rest_len) return unreadable(c);
		if (!node_number(rest, rest_len, &at, &total) || at != rest_len || done > total || done <= from)
			return unreadable(c);
		out->leaf_count = total;
		out->checked = done - from;
		out->next_index = done;
		out->done = 0;
		return FZN_RPC_OK;
	}
	if (rest_len == 6 && memcmp(rest, "intact", 6) == 0)
		dropped = 0;
	else if (!(rest_len > 8 && memcmp(rest, "dropped ", 8) == 0 &&
	           node_number(rest, rest_len, &at, &dropped) && at == rest_len))
		return unreadable(c);
	out->leaf_count = st.leaf_count;
	out->checked = st.leaves_held > from ? st.leaves_held - from : 0u;
	out->dropped = dropped;
	out->next_index = st.leaf_count;
	out->done = 1;
	return FZN_RPC_OK;
}

/* The note calls on fuzznetd (sec 284): its sec 431-442 verbs over this
 * node's own tree. A note is named by its 32-byte id in hex, and the top
 * level -- the clients' all-zero parent -- is `top`. Shared trees go with the
 * share calls. */

static int node_is_zero(const uint8_t *b, size_t n) {
	for (size_t i = 0; i < n; i++)
		if (b[i]) return 0;
	return 1;
}


/* `%XX` undone into `out`, at most `cap` bytes kept, by fuzznet's own
 * unescape (its sec 668). 0 for a bad escape. What this adds is the cut a
 * display needs: a text longer than `cap` is kept to `cap`, at a UTF-8
 * boundary, `*cut` set -- fuzznet's refuses an output past its bound. */
static int node_unescape(const char *in, size_t n, char *out, size_t cap, size_t *len, int *cut) {
	*cut = 0;
	*len = 0;
	/* An unescaped text is never longer than its escape. */
	uint8_t stack[1100];
	uint8_t *whole = n <= sizeof stack ? stack : malloc(n ? n : 1);
	if (!whole) return 0;
	size_t w = 0;
	const int ok = fzn_unescape((const uint8_t *)in, n, whole, n ? n : 1, &w);
	if (ok) {
		if (w > cap) {
			*cut = 1;
			w = cap;
			/* Not inside a character: back off continuation bytes, then
			 * the lead. */
			while (w && (whole[w - 1] & 0xc0u) == 0x80u) w--;
			if (w && (whole[w - 1] & 0x80u)) w--;
		}
		memcpy(out, whole, w);
		*len = w;
	}
	if (whole != stack) free(whole);
	return ok;
}

/* PARENT as fuzznet names it. */
static void node_parent(const uint8_t parent[32], char out[65]) {
	if (node_is_zero(parent, 32))
		snprintf(out, 65, "top");
	else
		fzn_hex_encode(parent, 32, out);
}

static int notes_list_binary(fzn_rpc_t *c, const uint8_t sharer[32], const uint8_t parent[32],
                             fzn_rpc_notes_list_resp_t *out, int *text);
static void node_shared_tree(const uint8_t key[32], char out[80]);

static int node_notes_list(fzn_rpc_t *c, const char *tree, const uint8_t parent[32],
                           fzn_rpc_notes_list_resp_t *out);

/* ONE SHARER'S TREE under `parent`, in binary where the node reads it (sec
 * 1192), else by `list shared KEY`: what every reader of a shared tree in
 * this file asks, so none of them keeps a text path of its own. */
static int node_shared_notes(fzn_rpc_t *c, const uint8_t key[32], const uint8_t parent[32],
                             fzn_rpc_notes_list_resp_t *out) {
	int text = 0;
	out->count = 0;
	out->truncated = 0;
	const int rc = notes_list_binary(c, key, parent, out, &text);
	if (!text) return rc;
	char tree[80];
	node_shared_tree(key, tree);
	out->count = 0;
	return node_notes_list(c, tree, parent, out);
}

/* `list note PARENT [FROM]`, or `list shared KEY PARENT [FROM]` in a tree
 * shared with this node (`tree` the words before PARENT): `ok TOTAL FROM
 * ID,TYPE,FLAGS,REACHABLE,CONTESTED,TITLE,LABELS ...`, paged. FLAGS' 0x80
 * is fuzznet's "content not here yet", which the clients' flags have no bit
 * for: it is `pending` instead (sec 1194). */
static int node_notes_list(fzn_rpc_t *c, const char *tree, const uint8_t parent[32],
                           fzn_rpc_notes_list_resp_t *out) {
	out->count = 0;
	out->truncated = 0;
	char p[65];
	node_parent(parent, p);
	size_t from = 0;
	for (;;) {
		char arg[160];
		const int arg_len = snprintf(arg, sizeof arg, "%s %s %zu", tree, p, from);
		const char *rest = NULL;
		size_t rest_len = 0;
		int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		size_t at = 0, total = 0, start = 0, listed = 0;
		if (!node_number(rest, rest_len, &at, &total) || !node_number(rest, rest_len, &at, &start) ||
		    start != from)
			return unreadable(c);
		while (at < rest_len) {
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			const char *e = rest + at, *q = e, *stop = rest + end, *f;
			size_t f_len;
			at = end < rest_len ? end + 1 : end;
			listed++;
			uint64_t type = 0, flags = 0, reachable = 0, contested = 0;
			uint8_t id[32];
			if (!node_field(&q, stop, &f, &f_len) || !node_key(f, f_len, id) ||
			    !node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &type) ||
			    !node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &flags) ||
			    !node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &reachable) ||
			    !node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &contested) ||
			    !node_field(&q, stop, &f, &f_len))
				return unreadable(c);
			rc = room_for(c, &out->entries, &out->room, out->count + 1, sizeof *out->entries);
			if (rc != FZN_RPC_OK) return rc;
			fzn_rpc_notes_list_entry_t *n = &out->entries[out->count];
			memset(n, 0, sizeof *n);
			int cut = 0;
			if (!node_unescape(f, f_len, n->title, FZN_RPC_NOTES_LIST_TITLE_MAX, &n->title_len, &cut))
				return unreadable(c);
			/* LABELS, NUL-separated and escaped (fuzznet sec 869); kept
			 * for a listing, the cut said rather than a label halved. */
			if (node_field(&q, stop, &f, &f_len) &&
			    !node_unescape(f, f_len, n->labels, sizeof n->labels, &n->labels_len, &n->labels_cut))
				return unreadable(c);
			/* WHICH VERSION, OF HOW MANY, fuzznet sec 2011: two fields more
			 * for a note of more than one; a node from before says neither,
			 * and VERSIONS stays 0, unsaid. */
			{
				uint64_t version = 0, versions = 0;
				if (node_field(&q, stop, &f, &f_len)) {
					if (!node_u64(f, f_len, &version) || !node_field(&q, stop, &f, &f_len) ||
					    !node_u64(f, f_len, &versions) || versions > 0xffff || version >= versions)
						return unreadable(c);
				}
				n->version = (int)version;
				n->versions = (int)versions;
			}
			memcpy(n->id, id, 32);
			memcpy(n->parent, parent, 32);
			n->order = out->count;
			n->content_type = (uint16_t)type;
			n->flags = (uint8_t)(flags & 0x7fu);
			n->pending = (flags & 0x80u) != 0;
			n->reachable = reachable != 0;
			n->contested = contested != 0;
			out->count++;
		}
		from += listed;
		if (!listed || from >= total) return FZN_RPC_OK;
	}
}

/* A CHECKLIST on fuzznetd (sec 284): the clients read its items in the
 * note's text, each `FLAGS(1) LEN(2, big-endian) UTF-8`, FLAGS 0x01 checked;
 * fuzznet keeps them as items and changes them through its item verbs
 * (sec 442) -- `get note ID items`, `add item`, `set note ID item N
 * check|uncheck|text`, `remove item` -- and refuses a list's text. So a
 * list is shown by encoding its items, and written as the item changes
 * that make the text asked for. An item's text goes to the end of the
 * request line, so one holding a newline is refused. */
#define NODE_ITEMS_MAX 128

#define NODE_ITEM_TEXT_MAX 1024

typedef struct node_item {
	char text[NODE_ITEM_TEXT_MAX + 1];
	size_t len;
	uint8_t checked;
} node_item_t;

/* the clients' item text into items; 0 when it is not one. */
static int node_items_decode(const char *text, size_t text_len, node_item_t *items, size_t *n) {
	*n = 0;
	for (size_t at = 0; at < text_len;) {
		if (text_len - at < 3 || *n >= NODE_ITEMS_MAX) return 0;
		const size_t len = (size_t)((uint8_t)text[at + 1] << 8 | (uint8_t)text[at + 2]);
		if (len > text_len - at - 3 || len > NODE_ITEM_TEXT_MAX ||
		    memchr(text + at + 3, '\n', len) || memchr(text + at + 3, '\r', len))
			return 0;
		items[*n].checked = (uint8_t)(text[at] & 0x01);
		memcpy(items[*n].text, text + at + 3, len);
		items[*n].len = len;
		(*n)++;
		at += 3 + len;
	}
	return 1;
}

/* `get note ID items [FROM]` (or in a sharer's tree, `tree` the words
 * before ID): `ok TOTAL FROM FLAGS,TEXT ...`, paged, into `items`. */
static int node_items_read(fzn_rpc_t *c, const char *tree, const char *hex, node_item_t *items,
                           size_t *n) {
	*n = 0;
	size_t from = 0;
	for (unsigned page = 0; page <= NODE_ITEMS_MAX; page++) {
		char arg[192];
		const int arg_len = snprintf(arg, sizeof arg, "%s %s items %zu", tree, hex, from);
		const char *rest = NULL;
		size_t rest_len = 0;
		const int rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		size_t at = 0, total = 0, start = 0, listed = 0;
		if (!node_number(rest, rest_len, &at, &total) || !node_number(rest, rest_len, &at, &start) ||
		    start != from)
			return unreadable(c);
		while (at < rest_len) {
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			const char *q = rest + at, *stop = rest + end, *f;
			size_t f_len;
			at = end < rest_len ? end + 1 : end;
			listed++;
			uint64_t flags = 0;
			if (!node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &flags)) return unreadable(c);
			if (*n >= NODE_ITEMS_MAX) continue;
			int cut = 0;
			const char *t = q <= stop ? q : stop;
			if (!node_unescape(t, (size_t)(stop - t), items[*n].text, NODE_ITEM_TEXT_MAX,
			                   &items[*n].len, &cut))
				return unreadable(c);
			items[*n].checked = (uint8_t)(flags & 0x01);
			(*n)++;
		}
		from += listed;
		if (!listed || from >= total) break;
	}
	return FZN_RPC_OK;
}

/* Items as the clients' text, as many whole items as FZN_RPC_NOTES_TEXT_MAX holds. */
static void node_items_encode(const node_item_t *items, size_t n, char *text, size_t *text_len) {
	*text_len = 0;
	for (size_t i = 0; i < n && *text_len + 3 + items[i].len <= FZN_RPC_NOTES_TEXT_MAX; i++) {
		text[(*text_len)++] = (char)items[i].checked;
		text[(*text_len)++] = (char)(items[i].len >> 8);
		text[(*text_len)++] = (char)(items[i].len & 0xff);
		memcpy(text + *text_len, items[i].text, items[i].len);
		*text_len += items[i].len;
	}
}

/* The list `hex` made into `want`, by the fewest item verbs: each item
 * reworded or (un)checked where it differs, then the rest added at the end,
 * or the surplus removed from the end. */
/* fuzznet's items, each FLAGS LEN(2, big-endian) TEXT, into `items`: only
 * the tick kept, each text cut to what the clients hold, as many as the
 * text path reads. */
static void node_items_of(const char *raw, size_t raw_len, node_item_t *items, size_t *n) {
	*n = 0;
	for (size_t at = 0; at + 3 <= raw_len && *n < NODE_ITEMS_MAX;) {
		const size_t len = (size_t)((uint8_t)raw[at + 1] << 8 | (uint8_t)raw[at + 2]);
		if (len > raw_len - at - 3) break;
		items[*n].checked = (uint8_t)(raw[at] & 0x01);
		items[*n].len = len > NODE_ITEM_TEXT_MAX ? NODE_ITEM_TEXT_MAX : len;
		memcpy(items[*n].text, raw + at + 3, items[*n].len);
		(*n)++;
		at += 3 + len;
	}
}

static int note_open_binary(fzn_rpc_t *c, const uint8_t *sharer, const uint8_t id[32], int row,
                            fzn_rpc_note_open_t *open, int *text);
static int note_item_words(fzn_rpc_t *c, const uint8_t id[32], size_t index, const char *text, size_t len);

/* A CHECKLIST'S ITEMS AS THEY STAND, in binary first (sec 2002): the
 * note's own bytes, or `get note ID items` page by page. */
static int node_items_have(fzn_rpc_t *c, const uint8_t id[32], const char *hex, node_item_t *have, size_t *n_have) {
	fzn_rpc_note_open_t open;
	int text = 0;
	*n_have = 0;
	int rc = note_open_binary(c, NULL, id, -1, &open, &text);
	if (!text && rc == FZN_RPC_OK) {
		if (open.content_type != 0x0002) rc = fail(c, FZN_RPC_ERR_STORAGE_IO, "not a checklist");
		else if (open.pending) rc = fail(c, FZN_RPC_ERR_STORAGE_IO, "the items are not here yet");
		else node_items_of(open.text, open.text_len, have, n_have);
	}
	fzn_rpc_note_open_release(&open);
	return text ? node_items_read(c, "note", hex, have, n_have) : rc;
}

/* The item changes that make checklist ID's items `want`, each asked in
 * binary first (sec 2002) and by its verb where the node reads none:
 * `add item`, `set note ID item N text|check|uncheck`, `remove item`. A
 * note just made has no items, `fresh`, so none are read. */
static int node_items_write(fzn_rpc_t *c, const char *hex, int fresh, const node_item_t *want, size_t n_want) {
	static node_item_t have[NODE_ITEMS_MAX];
	uint8_t id[32];
	size_t n_have = 0;
	if (!node_key(hex, 64, id)) return encode_failed(c);
	int rc = fresh ? FZN_RPC_OK : node_items_have(c, id, hex, have, &n_have);
	for (size_t i = 0; rc == FZN_RPC_OK && i < n_want; i++) {
		if (!want[i].len) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "a checklist item cannot be empty");
		if (i >= n_have)
			rc = fzn_rpc_note_item(c, id, FZN_RPC_NOTE_ITEM_ADD, 0, want[i].text, want[i].len);
		else if (have[i].len != want[i].len || memcmp(have[i].text, want[i].text, want[i].len))
			rc = note_item_words(c, id, i, want[i].text, want[i].len);
		const uint8_t was = i < n_have ? have[i].checked : 0;
		if (rc == FZN_RPC_OK && was != want[i].checked)
			rc = fzn_rpc_note_item(c, id, want[i].checked ? FZN_RPC_NOTE_ITEM_TICK : FZN_RPC_NOTE_ITEM_UNTICK,
			                       (unsigned)i, NULL, 0);
	}
	for (size_t i = n_have; rc == FZN_RPC_OK && i > n_want; i--)
		rc = fzn_rpc_note_item(c, id, FZN_RPC_NOTE_ITEM_REMOVE, (unsigned)(i - 1), NULL, 0);
	return rc;
}

/* `get note ID`, or `get shared KEY ID` (`tree` the words before ID):
 * `TYPE FLAGS CREATED EDITED PARENT blob|pending LEN REACHABLE CONTESTED
 * TITLE`,
 * then `get note ID text FROM`, `TOTAL FROM TEXT`, a page at a time. */
static int node_notes_show(fzn_rpc_t *c, const char *tree, const uint8_t id[32],
                           fzn_rpc_notes_show_resp_t *out) {
	memset(out, 0, sizeof(*out));
	char hex[65], arg[160];
	fzn_hex_encode(id, 32, hex);
	int arg_len = snprintf(arg, sizeof arg, "%s %s", tree, hex);
	const char *rest = NULL;
	size_t rest_len = 0;
	int rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	size_t at = 0, type = 0, flags = 0, len = 0, created = 0, edited = 0;
	if (!node_number(rest, rest_len, &at, &type) || !node_number(rest, rest_len, &at, &flags) ||
	    !node_number(rest, rest_len, &at, &created) || !node_number(rest, rest_len, &at, &edited) ||
	    at + 65 > rest_len || !node_key(rest + at, 64, out->parent) || rest[at + 64] != ' ')
		return unreadable(c);
	at += 65;
	int pending = 0;
	if (at + 5 <= rest_len && memcmp(rest + at, "blob ", 5) == 0)
		at += 5;
	else if (at + 8 <= rest_len && memcmp(rest + at, "pending ", 8) == 0)
		at += 8, pending = 1;
	else
		return unreadable(c);
	/* LEN REACHABLE CONTESTED TITLE since fuzznet 4d7f4c3 (its sec 828): the
	 * two flags before the title, which may be empty. */
	size_t reachable = 0, contested = 0;
	if (!node_number(rest, rest_len, &at, &len) || !node_number(rest, rest_len, &at, &reachable) ||
	    !node_number(rest, rest_len, &at, &contested) || reachable > 1 || contested > 1)
		return unreadable(c);
	int cut = 0;
	if (!node_unescape(rest + at, rest_len - at, out->title, FZN_RPC_NOTES_TITLE_MAX, &out->title_len,
	                   &cut))
		return unreadable(c);
	memcpy(out->id, id, 32);
	out->content_type = (uint16_t)type;
	out->flags = (uint8_t)(flags & 0x7fu);
	out->created_at_ms = created;
	out->edited_at_ms = edited;
	/* WHETHER THE ROOT REACHES IT, from the reply (fuzznet sec 828). Before
	 * the reply carried it this said "reachable" of every note, then read
	 * it from the parent's listing, a request more. */
	out->reachable = reachable != 0;
	out->contested = contested != 0;
	if (pending) return FZN_RPC_OK; /* the text is not here yet: a title alone */
	if (type == 0x0002) { /* a checklist: its items, as the clients' text */
		static node_item_t items[NODE_ITEMS_MAX];
		size_t n = 0;
		rc = node_items_read(c, tree, hex, items, &n);
		if (rc == FZN_RPC_OK) node_items_encode(items, n, out->text, &out->text_len);
		return rc;
	}
	if (!len) return FZN_RPC_OK;
	for (;;) {
		arg_len = snprintf(arg, sizeof arg, "%s %s text %zu", tree, hex, out->text_len);
		rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		size_t a2 = 0, total = 0, start = 0, got = 0;
		if (!node_number(rest, rest_len, &a2, &total) || !node_number(rest, rest_len, &a2, &start) ||
		    start != out->text_len || total != len)
			return unreadable(c);
		if (!node_unescape(rest + a2, rest_len - a2, out->text + out->text_len,
		                   FZN_RPC_NOTES_TEXT_MAX - out->text_len, &got, &cut))
			return unreadable(c);
		out->text_len += got;
		if (!got || out->text_len >= total || out->text_len >= FZN_RPC_NOTES_TEXT_MAX) return FZN_RPC_OK;
	}
}

static size_t node_escape(const char *in, size_t n, char *out, size_t cap);

/* A text into a file of this process's own, for `set note ID file PATH`:
 * a note's text holds newlines, which the request line cannot. With a title, both as
 * one change, sec 1866. */
static int node_note_text(fzn_rpc_t *c, const char *hex, const char *title, size_t title_len, const char *text,
                          size_t text_len) {
	char path[NODE_STAGE_MAX];
	const int fd = node_stage_file(c, "note", path);
	if (fd < 0) return fail(c, FZN_RPC_ERR_STORAGE_IO, "could not stage the text for the node");
	const int wrote = write(fd, text, text_len) == (ssize_t)text_len;
	close(fd);
	if (!wrote) {
		unlink(path);
		return fail(c, FZN_RPC_ERR_STORAGE_IO, "could not stage the text for the node");
	}
	char arg[NODE_STAGE_MAX + 96 + 3 * FZN_RPC_NOTES_TITLE_MAX + 1], said[3 * FZN_RPC_NOTES_TITLE_MAX + 1] = "";
	const size_t said_len = title ? node_escape(title, title_len, said, sizeof said) : 0u;
	const int rc = title && !said_len
	                       ? encode_failed(c)
	                       : node_ack(c, "set", arg,
	                                  title ? snprintf(arg, sizeof arg, "note %s whole %.*s %s", hex, (int)said_len, said, path)
	                                        : snprintf(arg, sizeof arg, "note %s file %s", hex, path));
	unlink(path);
	return rc;
}

/* A title on the request line: to its end, so no newline. */
static int node_title_ok(const char *title, size_t len) {
	return len && len <= FZN_RPC_NOTES_TITLE_MAX && !memchr(title, '\n', len) &&
	       !memchr(title, '\r', len) && !memchr(title, '\0', len);
}

/* What a refused title, text or checklist lacks, said rather than left to
 * encode_failed's guess at a name too long. */
static int node_title_refused(fzn_rpc_t *c) {
	return node_unasked(c, FZN_RPC_ERR_MALFORMED, "a note's title is one line, not empty and not too long");
}
static int node_items_refused(fzn_rpc_t *c) {
	return node_unasked(c, FZN_RPC_ERR_MALFORMED, "that is not a checklist's items");
}

/* `add note PARENT TITLE` or `add folder PARENT TITLE`, answered with its
 * id, then a note's text. The types are the clients' and fuzznet's alike:
 * 0x0001 a note, 0x0003 a folder. */
static int node_notes_add(fzn_rpc_t *c, const uint8_t parent[32], const char *title,
                          size_t title_len, const char *text, size_t text_len, int skip_if_exists,
                          uint16_t content_type, fzn_rpc_notes_add_resp_t *out) {
	memset(out, 0, sizeof(*out));
	/* An import's "unless it is there already" is fuzznet's `add import`,
	 * which takes the whole export (fzn_rpc_notes_import), not a note at a
	 * time. */
	const int folder = content_type == 0x0003, list = content_type == 0x0002;
	/* AN ADDRESS-BOOK ENTRY (5) AND AN EVENT (6), sec 1628: made by
	 * `add person|event`, the node beginning each as one (no fields; today,
	 * all day), its text -- an item's fields, given -- set after. */
	const int person = content_type == 0x0005, event = content_type == 0x0006, task = content_type == 0x0007;
	if (skip_if_exists)
		return node_unasked(c, FZN_RPC_ERR_UNKNOWN_MSG_TYPE,
		                    "a node imports an export whole (notes_import), not a note at a time");
	if (content_type != 0x0001 && !folder && !list && !person && !event && !task)
		return node_unasked(c, FZN_RPC_ERR_UNKNOWN_MSG_TYPE, "a node has no such kind of note");
	if (!node_title_ok(title, title_len)) return node_title_refused(c);
	if (text_len > FZN_RPC_NOTES_TEXT_MAX)
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "that note's text is too long");
	if (folder && text_len) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "a folder has no text");
	static node_item_t items[NODE_ITEMS_MAX];
	size_t n_items = 0;
	if (list && !node_items_decode(text, text_len, items, &n_items)) return node_items_refused(c);
	/* IN BINARY FIRST, sec 2002: the note made, then its text or items,
	 * each call asking in binary and by its verb where the node reads none. */
	const int rc = fzn_rpc_note_add(c, parent, content_type, title, title_len, out->id);
	if (rc != FZN_RPC_OK || !text_len) return rc;
	char made[65];
	fzn_hex_encode(out->id, 32, made);
	return list ? node_items_write(c, made, 1, items, n_items) : fzn_rpc_note_set_text(c, out->id, text, text_len);
}

/* `set note ID title TEXT`, `set note ID file PATH`, `set note ID trash`
 * and `untrash`, in that order, each its own request. */
static int note_whole_binary(fzn_rpc_t *c, const uint8_t id[32], const char *title, size_t title_len,
                             const char *text, size_t text_len, int *tx);

/* WHICH KIND NOTE ID IS, in binary first (sec 2002), else `get note ID`'s
 * first number. */
static int node_note_type(fzn_rpc_t *c, const uint8_t id[32], const char *hex, size_t *type) {
	fzn_rpc_note_open_t open;
	int text = 0;
	*type = 0;
	int rc = note_open_binary(c, NULL, id, -1, &open, &text);
	if (!text && rc == FZN_RPC_OK) *type = open.content_type;
	fzn_rpc_note_open_release(&open);
	if (!text) return rc;
	char arg[16 + 64 + 1];
	const char *rest = NULL;
	size_t rest_len = 0, at = 0;
	rc = fzn_rpc_node(c, "get", arg, (size_t)snprintf(arg, sizeof arg, "note %s", hex), &rest, &rest_len);
	if (rc == FZN_RPC_OK && !node_number(rest, rest_len, &at, type)) rc = unreadable(c);
	return rc;
}

/* A note's title, its text and whether it is in the trash, in that order,
 * each change asked in binary first (sec 2002) and by its verb where the
 * node reads none: `set note ID title`, `whole` or `file`, `trash` and
 * `untrash`. */
static int node_notes_edit(fzn_rpc_t *c, const uint8_t id[32], uint8_t fields, const char *title,
                           size_t title_len, const char *text, size_t text_len) {
	if (!fields || (fields & ~FZN_RPC_NOTES_EDIT_FIELDS_KNOWN) ||
	    ((fields & FZN_RPC_NOTES_EDIT_TRASH) && (fields & FZN_RPC_NOTES_EDIT_UNTRASH)))
		return encode_failed(c);
	char hex[65];
	fzn_hex_encode(id, 32, hex);
	int rc = FZN_RPC_OK;
	const int both = (fields & FZN_RPC_NOTES_EDIT_TITLE) && (fields & FZN_RPC_NOTES_EDIT_TEXT);
	if ((fields & FZN_RPC_NOTES_EDIT_TITLE) && !node_title_ok(title, title_len)) return node_title_refused(c);
	if ((fields & FZN_RPC_NOTES_EDIT_TITLE) && !both)
		rc = fzn_rpc_note_set(c, id, FZN_RPC_NOTE_SET_TITLE, (const uint8_t *)title, title_len);
	if (rc == FZN_RPC_OK && (fields & FZN_RPC_NOTES_EDIT_TEXT)) {
		if (text_len > FZN_RPC_NOTES_TEXT_MAX)
			return node_unasked(c, FZN_RPC_ERR_MALFORMED, "that note's text is too long");
		/* A checklist's text is its items: which this is, asked first. */
		size_t type = 0;
		rc = node_note_type(c, id, hex, &type);
		if (rc == FZN_RPC_OK && type == 0x0002) {
			static node_item_t items[NODE_ITEMS_MAX];
			size_t n = 0;
			rc = node_items_decode(text, text_len, items, &n) ? FZN_RPC_OK : node_items_refused(c);
			/* ITS ITEMS ARE A CHANGE EACH, so its title is one as well. */
			if (rc == FZN_RPC_OK && both)
				rc = fzn_rpc_note_set(c, id, FZN_RPC_NOTE_SET_TITLE, (const uint8_t *)title, title_len);
			if (rc == FZN_RPC_OK) rc = node_items_write(c, hex, 0, items, n);
		} else if (rc == FZN_RPC_OK && both) {
			int tx = 0;
			rc = note_whole_binary(c, id, title, title_len, text, text_len, &tx);
			if (tx) rc = node_note_text(c, hex, title, title_len, text, text_len);
		} else if (rc == FZN_RPC_OK) {
			rc = fzn_rpc_note_set_text(c, id, text, text_len);
		}
	}
	if (rc == FZN_RPC_OK && (fields & (FZN_RPC_NOTES_EDIT_TRASH | FZN_RPC_NOTES_EDIT_UNTRASH)))
		rc = fzn_rpc_note_set(c, id,
		                      (fields & FZN_RPC_NOTES_EDIT_TRASH) ? FZN_RPC_NOTE_SET_TRASH : FZN_RPC_NOTE_SET_UNTRASH,
		                      NULL, 0);
	return rc;
}

/* `remove note trash`: `ok QUEUED PENDING`. */
static int node_notes_empty_trash(fzn_rpc_t *c, fzn_rpc_notes_empty_trash_resp_t *out) {
	memset(out, 0, sizeof(*out));
	const char *rest = NULL;
	size_t rest_len = 0, at = 0;
	const int rc = fzn_rpc_node(c, "remove", "note trash", 10, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	return node_number(rest, rest_len, &at, &out->queued) &&
	               node_number(rest, rest_len, &at, &out->pending) && at == rest_len
	           ? FZN_RPC_OK
	           : unreadable(c);
}

/* A tree shared with this node, `shared KEY`: the sharer by its key, which
 * is what the clients' `from` is and what `list sharer` prints. */
static void node_shared_tree(const uint8_t key[32], char out[80]) {
	char hex[65];
	fzn_hex_encode(key, 32, hex);
	snprintf(out, 80, "shared %s", hex);
}

/* `add share SUBTREE NAME`, `add share SUBTREE @GROUP backfill 0|1`, and
 * `remove share ...`.
 *
 * A GROUP SHARE'S CATCH-UP IS ALWAYS SAID. Whether it catches up a later
 * member is the sharer's per share, default no (sec 22); fuzznet takes the
 * flag per share and, given none, follows the group's own setting (its sec
 * 655), which is somebody else's choice. So the flag is sent every time and
 * the group's default never decides for this sharer. */
static int node_notes_share(fzn_rpc_t *c, int add, const uint8_t subtree[32], const char *peer,
                            size_t peer_len, int to_group, int backfill) {
	if (!peer_len || peer_len > 64 || node_stray_space(peer, peer_len) || memchr(peer, '\n', peer_len))
		return encode_failed(c);
	/* IN BINARY FIRST, sec 2002: fzn_rpc_note_share asks `share`, and by
	 * the verb where the node reads none; a group by `@NAME`. */
	if (peer_len + (to_group ? 1u : 0u) <= 64) {
		char name[1 + 64];
		const size_t name_len = (size_t)snprintf(name, sizeof name, "%s%.*s", to_group ? "@" : "", (int)peer_len, peer);
		return fzn_rpc_note_share(c, subtree, name, name_len, add, add && to_group ? (backfill ? 1 : 0) : -1);
	}
	char hex[65], arg[16 + 64 + 2 + 64 + 16];
	fzn_hex_encode(subtree, 32, hex);
	return node_ack(c, add ? "add" : "remove", arg,
	                snprintf(arg, sizeof arg, "share %s %s%s%s", hex, to_group ? "@" : "",
	                         node_who_word(peer, peer_len),
	                         add && to_group ? (backfill ? " backfill 1" : " backfill 0") : ""));
}

/* What is shared both ways. Outgoing: `list share [FROM]`, `ok TOTAL FROM
 * SUBTREE,NAME ...`, a group's row `SUBTREE,@NAME,1|0` with whether it
 * catches up a later member as it stands (fuzznet sec 655), and a row
 * whose contact is gone its key in hex.
 * Incoming: `list sharer [FROM]`, `KEY,KIND,NAME`, and for each sharer the
 * roots of its tree, `list shared KEY top`, one row a root, its key the
 * issuer. A group's member is listed by `list sharer` and read through the
 * group's notebook, which is not on fuzznetd yet (sec 284), so its rows are
 * left out. */
/* WHERE THIS USER'S NOTES GO IN BINARY, sec 1200: a row a share, then a
 * STATUS -- `list share` in one request. */
struct shares_answer {
	fzn_rpc_notes_shares_resp_t *out;
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void shares_each(void *ctx, const uint8_t *msg, size_t len) {
	struct shares_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_notes_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_notes_local_message_validate(v) != SITU_OK
	    || fzn_notes_local_message_op_get(v) != FZN_NOTES_LOCAL_OP_SHARE_ROW
	    || fzn_notes_local_message_body_share_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	fzn_rpc_notes_shares_resp_t *out = a->out;
	if (out->count >= FZN_RPC_NOTES_SHARES_LIST_MAX) {
		out->truncated = 1;
		return;
	}
	fzn_rpc_notes_shares_entry_t *r = &out->entries[out->count++];
	memset(r, 0, sizeof *r);
	memcpy(r->subtree, fzn_notes_local_share_row_subtree_ptr(b), 32);
	size_t name_len = fzn_notes_local_share_row_name_len(b);
	if (name_len > FZN_RPC_PEER_NAME_MAX) name_len = FZN_RPC_PEER_NAME_MAX;
	memcpy(r->peer, fzn_notes_local_share_row_name_ptr(b), name_len);
	r->peer_len = name_len;
	r->to_group = fzn_notes_local_share_row_to_get(b) == 1;
	r->backfill = (uint8_t)(r->to_group && fzn_notes_local_share_row_catch_up_get(b));
}

static int node_shares_out_text(fzn_rpc_t *c, fzn_rpc_notes_shares_resp_t *out);

/* THIS USER'S OUTGOING SHARES, in binary where the node reads it, else by
 * `list share` page by page. */
static int node_shares_out(fzn_rpc_t *c, fzn_rpc_notes_shares_resp_t *out) {
	static const uint8_t ask[] = { FZN_CMD_NOTES, FZN_NOTES_LOCAL_OP_SHARES };
	struct shares_answer a;
	int text = 0;
	memset(out, 0, sizeof(*out));
	memset(&a, 0, sizeof a);
	a.out = out;
	const int rc = fzn_rpc_binary(c, ask, sizeof ask, shares_each, &a, &text);
	if (text) {
		memset(out, 0, sizeof(*out));
		return node_shares_out_text(c, out);
	}
	if (rc != FZN_RPC_OK) return rc;
	if (a.bad || !a.status_seen) return unreadable(c); /* the shares cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	return FZN_RPC_OK;
}

static int node_shares_out_text(fzn_rpc_t *c, fzn_rpc_notes_shares_resp_t *out) {
	size_t from = 0;
	for (unsigned page = 0; page <= FZN_RPC_NOTES_SHARES_LIST_MAX; page++) {
		char arg[32];
		const int arg_len = snprintf(arg, sizeof arg, "share %zu", from);
		const char *rest = NULL;
		size_t rest_len = 0;
		int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		size_t at = 0, total = 0, start = 0, listed = 0;
		if (!node_number(rest, rest_len, &at, &total) || !node_number(rest, rest_len, &at, &start) ||
		    start != from)
			return unreadable(c);
		while (at < rest_len) {
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			const char *e = rest + at, *comma = memchr(e, ',', end - at);
			at = end < rest_len ? end + 1 : end;
			listed++;
			uint8_t subtree[32];
			if (!comma || !node_key(e, (size_t)(comma - e), subtree)) return unreadable(c);
			const char *who = comma + 1;
			size_t who_len = (size_t)(rest + end - who);
			const int group = who_len > 1 && who[0] == '@';
			int catch_up = 0;
			if (group) {
				const char *flag = memchr(who, ',', who_len);
				if (!flag || (size_t)(rest + end - flag) != 2 || (flag[1] != '0' && flag[1] != '1'))
					return unreadable(c);
				catch_up = flag[1] == '1';
				who_len = (size_t)(flag - who);
			}
			who += group, who_len -= (size_t)group;
			if (!who_len || who_len > FZN_RPC_PEER_NAME_MAX * 2) return unreadable(c);
			if (out->count >= FZN_RPC_NOTES_SHARES_LIST_MAX) {
				out->truncated = 1;
				continue;
			}
			fzn_rpc_notes_shares_entry_t *r = &out->entries[out->count++];
			memcpy(r->subtree, subtree, 32);
			/* A NAME ONE ESCAPED WORD, sec 2037, read back; a key as it stands. */
			char plain[FZN_CONTACT_NAME_MAX];
			size_t plain_len = 0;
			if (who_len != NODE_WHO_MAX && fzn_contact_name_word((const uint8_t *)who, who_len, plain, &plain_len))
				who = plain, who_len = plain_len;
			const size_t keep = who_len > FZN_RPC_PEER_NAME_MAX ? FZN_RPC_PEER_NAME_MAX : who_len;
			memcpy(r->peer, who, keep);
			r->peer_len = keep;
			r->to_group = (uint8_t)group;
			r->backfill = (uint8_t)catch_up;
		}
		from += listed;
		if (!listed || from >= total) break;
	}
	return FZN_RPC_OK;
}

/* WHO SHARED NOTES WITH THIS NODE IN BINARY, sec 2002: a sharer_row each,
 * then a STATUS -- `list sharer [@GROUP]` in one request. Up to `cap` are
 * kept, KEYS and, where wanted, KINDS (0 a contact, 1 a group's member, 2
 * neither) and NAMES; the rest counted in `*seen`. */
struct sharers_answer {
	uint8_t (*keys)[32];
	uint8_t *kinds;
	char (*names)[FZN_RPC_PEER_NAME_MAX + 1];
	size_t cap, n;
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void sharers_each(void *ctx, const uint8_t *msg, size_t len) {
	struct sharers_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_notes_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_notes_local_message_validate(v) != SITU_OK
	    || fzn_notes_local_message_op_get(v) != FZN_NOTES_LOCAL_OP_SHARER_ROW
	    || fzn_notes_local_message_body_sharer_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (a->n >= a->cap) return;
	memcpy(a->keys[a->n], fzn_notes_local_sharer_row_key_ptr(b), 32);
	if (a->kinds) a->kinds[a->n] = fzn_notes_local_sharer_row_kind_get(b);
	if (a->names) {
		size_t name_len = fzn_notes_local_sharer_row_name_len(b);
		if (name_len > FZN_RPC_PEER_NAME_MAX) name_len = FZN_RPC_PEER_NAME_MAX;
		memcpy(a->names[a->n], fzn_notes_local_sharer_row_name_ptr(b), name_len);
		a->names[a->n][name_len] = '\0';
	}
	a->n++;
}

/* The sharers, GROUP (this host's name, without its `@`) narrowing them
 * where given: FZN_RPC_OK and `*text` 0 when answered, `*text` 1 when the
 * node reads none. */
static int sharers_binary(fzn_rpc_t *c, const char *group, size_t group_len, uint8_t (*keys)[32], uint8_t *kinds,
                          char (*names)[FZN_RPC_PEER_NAME_MAX + 1], size_t cap, size_t *n, int *text) {
	uint8_t row[1 + 64], msg[sizeof row + 8];
	uint32_t row_len = 0, msg_len = 0;
	struct sharers_answer a;
	*n = 0;
	*text = 0;
	if (group_len > 64) return encode_failed(c);
	if (fzn_notes_local_sharers_build(row, sizeof row, (const uint8_t *)group, (uint32_t)group_len, &row_len)
	            != SITU_OK
	    || fzn_notes_local_message_build_sharers(msg, sizeof msg, (uint8_t)FZN_CMD_NOTES, row, row_len, &msg_len)
	               != SITU_OK)
		return encode_failed(c);
	memset(&a, 0, sizeof a);
	a.keys = keys;
	a.kinds = kinds;
	a.names = names;
	a.cap = cap;
	const int rc = fzn_rpc_binary(c, msg, msg_len, sharers_each, &a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a.bad || !a.status_seen) return unreadable(c); /* the sharers cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	*n = a.n;
	return FZN_RPC_OK;
}

static int node_notes_shares(fzn_rpc_t *c, fzn_rpc_notes_shares_resp_t *out) {
	const int outgoing = node_shares_out(c, out);
	if (outgoing != FZN_RPC_OK) return outgoing;
	size_t from = 0;
	/* THE SHARERS first, kept apart: each `list shared` reuses the reply. */
	uint8_t sharers[FZN_RPC_NOTES_SHARES_LIST_MAX][32];
	char names[FZN_RPC_NOTES_SHARES_LIST_MAX][FZN_RPC_PEER_NAME_MAX + 1];
	size_t n_sharers = 0;
	from = 0;
	{
		/* IN BINARY FIRST, sec 2002: a contact's tree, or one whose sharer
		 * is gone; a group member's is read through the group's notebook. */
		static uint8_t keys[FZN_RPC_NOTES_SHARES_LIST_MAX][32], kinds[FZN_RPC_NOTES_SHARES_LIST_MAX];
		static char said[FZN_RPC_NOTES_SHARES_LIST_MAX][FZN_RPC_PEER_NAME_MAX + 1];
		size_t n = 0;
		int text = 0;
		const int brc = sharers_binary(c, NULL, 0, keys, kinds, said, FZN_RPC_NOTES_SHARES_LIST_MAX, &n, &text);
		if (!text && brc != FZN_RPC_OK) return brc;
		for (size_t i = 0; !text && i < n; i++) {
			if (kinds[i] == 1) continue;
			memcpy(sharers[n_sharers], keys[i], 32);
			snprintf(names[n_sharers], sizeof names[n_sharers], "%s", kinds[i] == 0 ? said[i] : "");
			n_sharers++;
		}
		if (!text) from = SIZE_MAX; /* answered: no page asked */
	}
	for (unsigned page = 0; from != SIZE_MAX && page <= FZN_RPC_NOTES_SHARES_LIST_MAX; page++) {
		char arg[32];
		const int arg_len = snprintf(arg, sizeof arg, "sharer %zu", from);
		const char *rest = NULL;
		size_t rest_len = 0;
		int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		size_t at = 0, total = 0, start = 0, listed = 0;
		if (!node_number(rest, rest_len, &at, &total) || !node_number(rest, rest_len, &at, &start) ||
		    start != from)
			return unreadable(c);
		while (at < rest_len) {
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			const char *q = rest + at, *stop = rest + end, *f;
			size_t f_len;
			at = end < rest_len ? end + 1 : end;
			listed++;
			uint8_t key[32];
			if (!node_field(&q, stop, &f, &f_len) || !node_key(f, f_len, key) ||
			    !node_field(&q, stop, &f, &f_len))
				return unreadable(c);
			const int contact = f_len == 7 && memcmp(f, "contact", 7) == 0;
			const int gone = f_len == 4 && memcmp(f, "gone", 4) == 0;
			if (!node_field(&q, stop, &f, &f_len) || f_len > FZN_CONTACT_NAME_WORD_MAX) return unreadable(c);
			/* A NAME ONE ESCAPED WORD, sec 2037, read back. */
			char plain[FZN_CONTACT_NAME_MAX];
			size_t plain_len = 0;
			if (contact && fzn_contact_name_word((const uint8_t *)f, f_len, plain, &plain_len))
				f = plain, f_len = plain_len;
			if (f_len > FZN_RPC_PEER_NAME_MAX) return unreadable(c);
			if ((!contact && !gone) || n_sharers >= FZN_RPC_NOTES_SHARES_LIST_MAX) continue;
			memcpy(sharers[n_sharers], key, 32);
			const size_t name_len = contact ? f_len : 0;
			memcpy(names[n_sharers], f, name_len);
			names[n_sharers][name_len] = '\0';
			n_sharers++;
		}
		from += listed;
		if (!listed || from >= total) break;
	}
	static fzn_rpc_notes_list_resp_t roots_held;
	fzn_rpc_notes_list_resp_t *roots = &roots_held;
	static const uint8_t top[32];
	int rc = FZN_RPC_OK;
	for (size_t i = 0; rc == FZN_RPC_OK && i < n_sharers; i++) {
		rc = node_shared_notes(c, sharers[i], top, roots);
		for (size_t k = 0; rc == FZN_RPC_OK && k < roots->count; k++) {
			if (out->count >= FZN_RPC_NOTES_SHARES_LIST_MAX) {
				out->truncated = 1;
				break;
			}
			fzn_rpc_notes_shares_entry_t *r = &out->entries[out->count++];
			memcpy(r->subtree, roots->entries[k].id, 32);
			memcpy(r->issuer, sharers[i], 32);
			r->peer_len = strlen(names[i]);
			memcpy(r->peer, names[i], r->peer_len);
			r->incoming = 1;
		}
	}
	return rc;
}

/* The identity calls on fuzznetd (sec 284): its sec 620 and 648 verbs. */

_Static_assert(FZN_PREKEY_LEN_TOTAL == FZN_RPC_PREKEY_RECORD_LEN,
               "a prekey record fits a show's blob whole");

static int identity_binary(fzn_rpc_t *c, uint8_t host[32], uint8_t root[32], int *text);
static int prekey_binary(fzn_rpc_t *c, uint8_t record[FZN_RPC_PREKEY_RECORD_LEN], int *text);
static int identity_files_binary(fzn_rpc_t *c, const uint8_t *req, size_t req_len, unsigned want, uint64_t *files,
                                 int *text);
static int approve_binary(fzn_rpc_t *c, const uint8_t record[FZN_RPC_PREKEY_RECORD_LEN], char *card, size_t cap,
                          size_t *card_len, int *text);

/* `get prekey`: the signed record, as hex -- in binary first, sec 2002. */
static int node_prekey_show(fzn_rpc_t *c, fzn_rpc_prekey_show_resp_t *out) {
	memset(out, 0, sizeof(*out));
	{
		int text = 0;
		const int rc = prekey_binary(c, out->blob, &text);
		if (!text) return rc;
	}
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "get", "prekey", 6, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len != 2 * FZN_RPC_PREKEY_RECORD_LEN) return unreadable(c);
	for (size_t i = 0; i < FZN_RPC_PREKEY_RECORD_LEN; i++) {
		const int hi = hex_nibble(rest[2 * i]), lo = hex_nibble(rest[2 * i + 1]);
		if (hi < 0 || lo < 0) return unreadable(c);
		out->blob[i] = (uint8_t)(hi << 4 | lo);
	}
	return FZN_RPC_OK;
}

/* HOST:PORT, the port after the LAST colon, so a host may hold one: 0 for
 * anything else, a space included, since fuzznetd takes HOST as a word. */
static int node_split_address(const char *address, size_t address_len, size_t *host_len,
                              size_t *port) {
	const char *colon = NULL;
	for (size_t i = 0; i < address_len; i++)
		if (address[i] == ':') colon = address + i;
	size_t at = colon ? (size_t)(colon - address) + 1 : 0;
	if (!colon || colon == address || !node_number(address, address_len, &at, port) ||
	    at != address_len || !*port || *port > 65535 || memchr(address, ' ', address_len))
		return 0;
	*host_len = (size_t)(colon - address);
	return 1;
}

/* This host's own `net/address`, which fuzznet's join card carries for the
 * approver (its sec 671) and an estate reads a member's from. */
static int setting_binary(fzn_rpc_t *c, uint8_t op, const char *key, size_t key_len, int clear, const char *value,
                          size_t value_len, fzn_rpc_config_get_resp_t *out, int *text);

static int node_set_own_address(fzn_rpc_t *c, const char *address, size_t address_len) {
	size_t host_len = 0, port = 0;
	if (!node_split_address(address, address_len, &host_len, &port))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "an address is HOST:PORT");
	/* IN BINARY FIRST, sec 2019: `net/address` set where its declaration
	 * says, this host's, as the verb below sets it. */
	{
		char value[FZN_RPC_CONFIG_VALUE_MAX + 1];
		const int n = snprintf(value, sizeof value, "%.*s %zu", (int)host_len, address, port);
		int text = 0;
		if (n > 0 && (size_t)n < sizeof value) {
			const int rc = setting_binary(c, FZN_SETTINGS_LOCAL_OP_SETTING, "net.address", 11, 0, value, (size_t)n,
			                              NULL, &text);
			if (!text) return rc;
		}
	}
	char arg[FZN_REQUEST_MAX];
	return node_ack(c, "set", arg,
	                snprintf(arg, sizeof arg, "setting host net/address %.*s %zu", (int)host_len,
	                         address, port));
}

/* After a verb fuzznetd answers and then starts again in place -- `add
 * join` and `set admin` (fuzznet secs 638, 658) -- wait until it serves
 * again: the restart closes the socket and binds it anew within about a
 * second, and a caller's next request would otherwise meet the gap and
 * read "not running" for a node that is starting. Bounded at five
 * seconds; the act is already done either way, so it is reported done. */
static void node_wait_serving(fzn_rpc_t *c) {
	const char *rest = NULL;
	size_t rest_len = 0;
	usleep(100 * 1000);
	for (int i = 0; i < 50 && fzn_rpc_node(c, "get", "identity", 8, &rest, &rest_len) != FZN_RPC_OK;
	     i++)
		usleep(100 * 1000);
}

/*
 * The join on fuzznetd (sec 284), fuzznet's sec 638 verbs, three steps as
 * the clients' are:
 *
 * - the REQUEST is the new device's prekey record, `get prekey`. A device
 *   address given is set as its own `net/address` first. fuzznet names
 *   hosts by key, so the name the clients' request carries has nowhere to go.
 * - the APPROVAL is `add peer PREKEY delegable`'s card, `FZN4:` text. An
 *   own address given is set first, so the card says where this host is
 *   (fuzznet sec 671); `registered` is whether it does. fuzznet grants one
 *   capability per service (its sec 376), so the grant list has nothing
 *   to choose between and `conferred` is empty.
 * - the INSTALL is `add join PATH`, the card staged in a file since it is
 *   longer than a request line, joining the host the card names. fuzznetd
 *   then starts again in place; this returns once it serves again, so the
 *   caller's next request does not meet the gap.
 */
static size_t node_escape(const char *in, size_t n, char *out, size_t cap);

static int node_join_request(fzn_rpc_t *c, const char *name, size_t name_len, const char *address,
                             size_t address_len, fzn_rpc_host_join_request_resp_t *out) {
	memset(out, 0, sizeof(*out));
	_Static_assert(FZN_RPC_PREKEY_RECORD_LEN <= sizeof out->blob, "a prekey record is a request");
	if (address_len) {
		const int rc = node_set_own_address(c, address, address_len);
		if (rc != FZN_RPC_OK) return rc;
	}
	/* THE DEVICE'S NAME IS ITS OWN SETTING, `host/name` (fuzznet sec 847),
	 * set here on the asking device: it travels with its records, so the
	 * root and every sibling list it, where before a node's devices were
	 * named by key alone. Not in the request, which is fuzznet's choice --
	 * a setting can be renamed later. */
	if (name_len) {
		char esc[2 * 32 * 3 + 1], arg[64 + sizeof esc];
		const size_t esc_len = name_len <= 32 ? node_escape(name, name_len, esc, sizeof esc) : 0;
		if (!esc_len) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "a device's name is 1 to 32 bytes");
		const int rc = node_ack(c, "set", arg,
		                        snprintf(arg, sizeof arg, "setting host host/name %.*s", (int)esc_len,
		                                 esc));
		if (rc != FZN_RPC_OK) return rc;
	}
	fzn_rpc_prekey_show_resp_t record;
	const int rc = node_prekey_show(c, &record);
	if (rc != FZN_RPC_OK) return rc;
	memcpy(out->blob, record.blob, FZN_RPC_PREKEY_RECORD_LEN);
	out->blob_len = FZN_RPC_PREKEY_RECORD_LEN;
	return FZN_RPC_OK;
}

static int node_join_approve(fzn_rpc_t *c, const uint8_t *request, size_t request_len,
                             const char *own_address, size_t own_address_len,
                             fzn_rpc_host_join_approve_resp_t *out) {
	memset(out, 0, sizeof(*out));
	_Static_assert(FZN_PROVISION_TEXT_MAX_LEN <= sizeof out->blob, "a card fits an approval");
	if (request_len != FZN_RPC_PREKEY_RECORD_LEN)
		return node_unasked(c, FZN_RPC_ERR_MALFORMED,
		                    "that is not a request from a node (a prekey record)");
	if (own_address_len) {
		const int rc = node_set_own_address(c, own_address, own_address_len);
		if (rc != FZN_RPC_OK) return rc;
	}
	char hex[2 * FZN_RPC_PREKEY_RECORD_LEN + 1], arg[FZN_REQUEST_MAX];
	const char *rest = NULL;
	size_t rest_len = 0;
	static char said[8001];
	int in_text = 0;
	/* IN BINARY FIRST, sec 2002, the card as the verb says it. */
	int rc = approve_binary(c, request, said, sizeof said, &rest_len, &in_text);
	if (!in_text && rc != FZN_RPC_OK) return rc;
	if (!in_text) {
		rest = said;
	} else {
		fzn_hex_encode(request, request_len, hex);
		rc = fzn_rpc_node(c, "add", arg, (size_t)snprintf(arg, sizeof arg, "peer %s delegable", hex), &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
	}
	/* The card, opened here only to say whether it says where this host
	 * is: the text is what travels, unchanged. */
	static char text[FZN_PROVISION_TEXT_MAX_LEN];
	static uint8_t card[FZN_PROVISION_MAX_LEN];
	size_t card_len = 0;
	fzn_provision_card_t opened;
	if (rest_len >= sizeof text) return unreadable(c);
	memcpy(text, rest, rest_len);
	text[rest_len] = '\0';
	if (fzn_provision_from_text(text, card, sizeof card, &card_len) != FZN_PROVISION_OK ||
	    fzn_provision_open(card, card_len, &opened) != FZN_PROVISION_OK)
		return unreadable(c);
	memcpy(out->blob, rest, rest_len);
	out->blob_len = rest_len;
	out->registered = opened.host_len > 0;
	/* What a node's join confers is member, delegable (`add peer ...
	 * delegable` above). Said, so a client reports it rather than nothing. */
	out->conferred[0] = FZN_RPC_CAP_NODE_MEMBER;
	out->conferred_count = 1;
	return FZN_RPC_OK;
}

static int node_join_install(fzn_rpc_t *c, const uint8_t *approval, size_t approval_len,
                             fzn_rpc_host_join_install_resp_t *out) {
	memset(out, 0, sizeof(*out));
	if (approval_len < FZN_PROVISION_TEXT_PREFIX_LEN ||
	    memcmp(approval, FZN_PROVISION_TEXT_PREFIX, FZN_PROVISION_TEXT_PREFIX_LEN) != 0)
		return node_unasked(c, FZN_RPC_ERR_MALFORMED,
		                    "that is not an approval from a node (" FZN_PROVISION_TEXT_PREFIX
		                    "...)");
	/* This host's own key, which a join keeps: asked before the restart. */
	fzn_rpc_status_resp_t self;
	int rc = node_status(c, &self);
	if (rc != FZN_RPC_OK) return rc;
	memcpy(out->host.host_pubkey, self.host_pubkey, 32);
	char path[NODE_STAGE_MAX], arg[FZN_REQUEST_MAX];
	const int fd = node_stage_file(c, "join", path);
	if (fd < 0) return node_unasked(c, FZN_RPC_ERR_STORAGE_IO, "could not stage the approval for the node");
	const int wrote = write(fd, approval, approval_len) == (ssize_t)approval_len;
	close(fd);
	if (!wrote) {
		unlink(path);
		return node_unasked(c, FZN_RPC_ERR_STORAGE_IO, "could not stage the approval for the node");
	}
	const char *rest = NULL;
	size_t rest_len = 0;
	uint8_t root[32];
	rc = fzn_rpc_node(c, "add", arg, (size_t)snprintf(arg, sizeof arg, "join %s", path), &rest,
	                   &rest_len);
	unlink(path);
	if (rc != FZN_RPC_OK) return rc;
	/* `ok ROOT`, the estate joined. The card said where its approver is, or
	 * fuzznetd would have refused it, so the approver is held. */
	if (!node_key(rest, rest_len, root)) return unreadable(c);
	out->registered = 1;
	node_wait_serving(c);
	return FZN_RPC_OK;
}

/* `add invite delegable`: `ok FZI1:...`, a code a device joins by, shown for
 * ten minutes (fuzznet sec 896). It says where this node is, so a node with
 * no net/address is refused, in fuzznet's words. */
/* A DEVICE INVITED, WAITING AND ANSWERED IN BINARY, sec 1250: the code, or a
 * row per device waiting, then a STATUS. */
struct invite_answer {
	char *code;
	size_t cap, code_len;
	uint8_t (*keys)[32];
	size_t keys_cap, *count;
	int bad, status_seen;
	fzn_status_t code_status;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void invite_each(void *ctx, const uint8_t *msg, size_t len) {
	struct invite_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code_status, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_members_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_members_local_message_validate(v) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (a->code && !a->code_len && fzn_members_local_message_op_get(v) == FZN_MEMBERS_LOCAL_OP_INVITE_ROW
	    && fzn_members_local_message_body_invite_row_view(v, &b) == SITU_OK) {
		const size_t n = fzn_members_local_invite_row_code_len(b);
		if (n + 1 > a->cap || n < 5 || memcmp(fzn_members_local_invite_row_code_ptr(b), "FZI1:", 5) != 0) {
			a->bad = 1;
			return;
		}
		memcpy(a->code, fzn_members_local_invite_row_code_ptr(b), n);
		a->code[n] = '\0';
		a->code_len = n;
		return;
	}
	if (a->keys && fzn_members_local_message_op_get(v) == FZN_MEMBERS_LOCAL_OP_WAITING_ROW
	    && fzn_members_local_message_body_waiting_row_view(v, &b) == SITU_OK) {
		/* EVERY ONE COUNTED, the first `keys_cap` written (sec 1825). */
		if (*a->count < a->keys_cap) memcpy(a->keys[*a->count], fzn_members_local_waiting_row_key_ptr(b), 32);
		(*a->count)++;
		return;
	}
	a->bad = 1;
}

static int invite_binary(fzn_rpc_t *c, const uint8_t *req, size_t req_len, struct invite_answer *a, int *text) {
	const int rc = fzn_rpc_binary(c, req, req_len, invite_each, a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a->bad || !a->status_seen) return unreadable(c); /* the answer cut short */
	if (a->code_status != FZN_STATUS_OK)
		return fail(c, a->code_status == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a->why[0] ? a->why : "the node refused it");
	return FZN_RPC_OK;
}

int fzn_rpc_device_invite(fzn_rpc_t *c, char *code, size_t cap) {
	/* IN BINARY FIRST: delegable, as invite/confirm says, ten minutes. */
	{
		static const uint8_t req[] = { FZN_CMD_MEMBERS, FZN_MEMBERS_LOCAL_OP_INVITE, 1, 0, 0, 0, 0, 0 };
		struct invite_answer a;
		int text = 0;
		memset(&a, 0, sizeof a);
		a.code = code;
		a.cap = cap;
		const int brc = invite_binary(c, req, sizeof req, &a, &text);
		if (!text) return brc != FZN_RPC_OK ? brc : a.code_len ? FZN_RPC_OK : unreadable(c);
	}
	const char *rest = NULL;
	size_t rest_len = 0;
	static const char ask[] = "invite delegable";
	const int rc = fzn_rpc_node(c, "add", ask, sizeof ask - 1, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len + 1 > cap || rest_len < 5 || memcmp(rest, "FZI1:", 5) != 0) return unreadable(c);
	memcpy(code, rest, rest_len);
	code[rest_len] = '\0';
	return FZN_RPC_OK;
}

/* ---- the estate's devices and machines in binary, sec 1955 ----
 *
 * Each call asks its members_local message first and reads its rows, a node
 * of before answering it malformed and asked again in the verb's words. */
typedef int (*estate_row_t)(void *ctx, unsigned op, situ_view_t v);

struct estate_answer {
	estate_row_t row;
	void *ctx;
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void estate_each(void *ctx, const uint8_t *msg, size_t len) {
	struct estate_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_members_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_members_local_message_validate(v) != SITU_OK || !a->row
	    || !a->row(a->ctx, fzn_members_local_message_op_get(v), v))
		a->bad = 1;
}

/* REQ asked, each row handed to ROW: FZN_RPC_OK once the node said ok, its
 * refusal in its words, or *text where it reads no such message. */
static int estate_ask(fzn_rpc_t *c, const uint8_t *req, size_t len, estate_row_t row, void *ctx, int *text) {
	struct estate_answer a;
	memset(&a, 0, sizeof a);
	a.row = row;
	a.ctx = ctx;
	const int rc = fzn_rpc_binary(c, req, len, estate_each, &a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a.bad || !a.status_seen) return unreadable(c); /* the answer cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	return FZN_RPC_OK;
}

/* OP with no body, or a word_ask: CMD, OP, a two-byte length, the word. */
static int estate_word(fzn_rpc_t *c, uint8_t op, const char *word, size_t len, estate_row_t row, void *ctx,
                       int *text) {
	uint8_t req[4 + 1024];
	if (len > 1024) {
		*text = 1;
		return FZN_RPC_OK;
	}
	req[0] = FZN_CMD_MEMBERS;
	req[1] = op;
	req[2] = (uint8_t)(len >> 8);
	req[3] = (uint8_t)len;
	if (len) memcpy(req + 4, word, len);
	return estate_ask(c, req, 4 + len, row, ctx, text);
}

/* A CODE OR CARD the node made, into CODE of CAP, beginning PREFIX. */
struct estate_code {
	char *code;
	size_t cap;
	const char *prefix;
	int got;
};

static int estate_code_row(void *ctx, unsigned op, situ_view_t v) {
	struct estate_code *e = ctx;
	situ_view_t b;
	if (op != FZN_MEMBERS_LOCAL_OP_CODE_ROW || e->got || fzn_members_local_message_body_code_row_view(v, &b) != SITU_OK)
		return 0;
	const size_t n = fzn_members_local_code_row_code_len(b), p = strlen(e->prefix);
	if (!e->code || n + 1 > e->cap || n < p || memcmp(fzn_members_local_code_row_code_ptr(b), e->prefix, p) != 0) return 0;
	memcpy(e->code, fzn_members_local_code_row_code_ptr(b), n);
	e->code[n] = '\0';
	e->got = 1;
	return 1;
}

/* THE CODE ASKED FOR: what estate_ask said, and unreadable where no code came. */
static int estate_code_said(fzn_rpc_t *c, int rc, const struct estate_code *e) {
	return rc == FZN_RPC_OK && !e->got ? unreadable(c) : rc;
}

static void estate_hex_or_none(const uint8_t key[32], char out[65]) {
	static const uint8_t zero[32];
	if (memcmp(key, zero, 32) == 0) out[0] = '\0';
	else fzn_hex_encode(key, 32, out);
}

/* A WINDOW OPENED FOR SECONDS, or the one open closed at 0. */
static int estate_offer(fzn_rpc_t *c, unsigned seconds, int *text) {
	const uint8_t req[] = { FZN_CMD_MEMBERS, FZN_MEMBERS_LOCAL_OP_OFFERING, (uint8_t)(seconds >> 8), (uint8_t)seconds };
	return estate_ask(c, req, sizeof req, NULL, NULL, text);
}

int fzn_rpc_device_offer(fzn_rpc_t *c, unsigned seconds) {
	char ask[32];
	const char *rest = NULL;
	size_t rest_len = 0;
	if (!seconds || seconds > 900u) return FZN_RPC_ERR_MALFORMED;
	int text = 0;
	const int brc = estate_offer(c, seconds, &text);
	if (!text) return brc;
	const int n = snprintf(ask, sizeof ask, "offer %u", seconds);
	return fzn_rpc_node(c, "add", ask, (size_t)n, &rest, &rest_len);
}

int fzn_rpc_device_offer_end(fzn_rpc_t *c) {
	static const char ask[] = "offer";
	const char *rest = NULL;
	size_t rest_len = 0;
	int text = 0;
	const int brc = estate_offer(c, 0, &text);
	if (!text) return brc;
	return fzn_rpc_node(c, "remove", ask, sizeof ask - 1, &rest, &rest_len);
}

int fzn_rpc_device_look(fzn_rpc_t *c) {
	static const char ask[] = "offer";
	const char *rest = NULL;
	size_t rest_len = 0;
	static const uint8_t req[] = { FZN_CMD_MEMBERS, FZN_MEMBERS_LOCAL_OP_LOOK };
	int text = 0;
	const int brc = estate_ask(c, req, sizeof req, NULL, NULL, &text);
	if (!text) return brc;
	return fzn_rpc_node(c, "fetch", ask, sizeof ask - 1, &rest, &rest_len);
}

struct estate_offers {
	fzn_rpc_offer_t *out;
	size_t cap, *count;
};

static int estate_offer_row(void *ctx, unsigned op, situ_view_t v) {
	struct estate_offers *e = ctx;
	situ_view_t b;
	fzn_rpc_offer_t one;
	if (op != FZN_MEMBERS_LOCAL_OP_OFFER_ROW || fzn_members_local_message_body_offer_row_view(v, &b) != SITU_OK) return 0;
	fzn_rpc_offer_t *const o = *e->count < e->cap ? &e->out[*e->count] : &one;
	const size_t name_len = fzn_members_local_offer_row_name_len(b), code_len = fzn_members_local_offer_row_code_len(b);
	if (name_len > FZN_RPC_OFFER_NAME_MAX || code_len > FZN_RPC_OFFER_CODE_MAX) return 0;
	memcpy(o->name, fzn_members_local_offer_row_name_ptr(b), name_len);
	o->name[name_len] = '\0';
	memcpy(o->fingerprint, fzn_members_local_offer_row_fingerprint_ptr(b), 16);
	o->fingerprint[16] = '\0';
	memcpy(o->code, fzn_members_local_offer_row_code_ptr(b), code_len);
	o->code[code_len] = '\0';
	(*e->count)++;
	return 1;
}

/* `COUNT NAME,FINGERPRINT,CODE ...`, the name escaped (sec 668). */
int fzn_rpc_device_found(fzn_rpc_t *c, fzn_rpc_offer_t *out, size_t cap, size_t *count) {
	static const char ask[] = "offer";
	const char *rest = NULL;
	size_t rest_len = 0;
	*count = 0;
	{
		static const uint8_t req[] = { FZN_CMD_MEMBERS, FZN_MEMBERS_LOCAL_OP_OFFERS };
		struct estate_offers e = { out, cap, count };
		int text = 0;
		const int brc = estate_ask(c, req, sizeof req, estate_offer_row, &e, &text);
		if (!text)
			return brc == FZN_RPC_OK && *count > cap
			               ? fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "more devices offering than room for them")
			               : brc;
		*count = 0;
	}
	const int rc = fzn_rpc_node(c, "list", ask, sizeof ask - 1, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	const char *at = rest, *end = rest + rest_len;
	while (at < end && *at != ' ') at++; /* the count */
	/* EVERY ONE COUNTED, the first `cap` written (sec 1825). */
	while (at < end) {
		while (at < end && *at == ' ') at++;
		if (at == end) break;
		const char *row = at;
		while (at < end && *at != ' ') at++;
		const char *c1 = memchr(row, ',', (size_t)(at - row));
		const char *c2 = c1 ? memchr(c1 + 1, ',', (size_t)(at - c1 - 1)) : NULL;
		if (!c2 || c2 - c1 - 1 != 16 || (size_t)(at - c2 - 1) > FZN_RPC_OFFER_CODE_MAX) return unreadable(c);
		fzn_rpc_offer_t one, *const o = *count < cap ? &out[*count] : &one;
		size_t len = 0;
		if (!fzn_unescape((const uint8_t *)row, (size_t)(c1 - row), (uint8_t *)o->name, FZN_RPC_OFFER_NAME_MAX, &len))
			return unreadable(c);
		o->name[len] = '\0';
		memcpy(o->fingerprint, c1 + 1, 16);
		o->fingerprint[16] = '\0';
		memcpy(o->code, c2 + 1, (size_t)(at - c2 - 1));
		o->code[at - c2 - 1] = '\0';
		(*count)++;
	}
	return *count > cap ? fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "more devices offering than room for them") : FZN_RPC_OK;
}

/* WHETHER A DEVICE ASKING TO JOIN WAITS FOR A YES, `invite/confirm` as it
 * stands on this host: the setting calls', so in binary first (sec 1306). */
int fzn_rpc_device_confirm_get(fzn_rpc_t *c, int *on) {
	fzn_rpc_config_get_resp_t got;
	*on = 0;
	const int rc = fzn_rpc_config_get(c, "invite.confirm", 14, &got);
	if (rc != FZN_RPC_OK) return rc;
	*on = got.value_len == 2 && memcmp(got.value, "on", 2) == 0;
	return FZN_RPC_OK;
}

int fzn_rpc_device_confirm_set(fzn_rpc_t *c, int on) {
	return fzn_rpc_config_set(c, "invite.confirm", 14, on ? "on" : "off", on ? 2u : 3u, NULL, 0, NULL);
}

/* `list invite`: a count, then a waiting device's key each. */
int fzn_rpc_device_waiting(fzn_rpc_t *c, uint8_t (*keys)[32], size_t cap, size_t *count) {
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, n = 0;
	*count = 0;
	/* IN BINARY FIRST, a row per device waiting. */
	{
		static const uint8_t req[] = { FZN_CMD_MEMBERS, FZN_MEMBERS_LOCAL_OP_WAITING };
		struct invite_answer a;
		int text = 0;
		memset(&a, 0, sizeof a);
		a.keys = keys;
		a.keys_cap = cap;
		a.count = count;
		const int brc = invite_binary(c, req, sizeof req, &a, &text);
		if (!text) return brc == FZN_RPC_OK && *count > cap ? fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "more devices waiting than room for them") : brc;
		*count = 0;
	}
	const int rc = fzn_rpc_node(c, "list", "invite", 6, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_number(rest, rest_len, &at, &n)) return unreadable(c);
	/* EVERY ONE COUNTED, the first `cap` written (sec 1825). */
	for (size_t i = 0; i < n && at + 64 <= rest_len; i++, at += 65) {
		uint8_t key[32];
		if (!node_key(rest + at, 64, key)) return unreadable(c);
		if (*count < cap) memcpy(keys[*count], key, 32);
		(*count)++;
	}
	return *count > cap ? fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "more devices waiting than room for them") : FZN_RPC_OK;
}

int fzn_rpc_device_answer(fzn_rpc_t *c, const uint8_t key[32], int let_in) {
	/* IN BINARY FIRST. */
	{
		uint8_t req[2 + 32 + 1];
		struct invite_answer a;
		int text = 0;
		req[0] = FZN_CMD_MEMBERS;
		req[1] = FZN_MEMBERS_LOCAL_OP_ANSWER;
		memcpy(req + 2, key, 32);
		req[34] = let_in ? 1 : 0;
		memset(&a, 0, sizeof a);
		const int brc = invite_binary(c, req, sizeof req, &a, &text);
		if (!text) return brc;
	}
	char hex[65], arg[8 + 64 + 1];
	fzn_hex_encode(key, 32, hex);
	return node_ack(c, let_in ? "grant" : "remove", arg,
	                snprintf(arg, sizeof arg, "invite %s", hex));
}

/* `ID,EXPIRES,open|waits|granted,kept|-,MACHINE|-,DEVICE|-`. */
static int invite_row(const char *p, size_t len, fzn_rpc_invite_t *one) {
	char row[320], state[8], kept[8], device[65];
	unsigned long long expires;
	if (!len || len >= sizeof row) return 0;
	memcpy(row, p, len);
	row[len] = '\0';
	memset(one, 0, sizeof *one);
	if (sscanf(row, "%16[0-9a-f],%llu,%7[a-z],%7[a-z-],%64[^,],%64[0-9a-f-]", one->id, &expires, state, kept,
	           one->machine, device) != 6)
		return 0;
	one->expires_at_s = expires;
	one->state = !strcmp(state, "granted") ? FZN_RPC_INVITE_GRANTED
	             : !strcmp(state, "waits") ? FZN_RPC_INVITE_WAITS : FZN_RPC_INVITE_OPEN;
	one->kept = !strcmp(kept, "kept");
	if (!strcmp(one->machine, "-")) one->machine[0] = '\0';
	return !strcmp(device, "-") || node_key(device, strlen(device), one->device);
}

struct estate_opens {
	void (*each)(void *ctx, const fzn_rpc_invite_t *one);
	void *ctx;
};

static int estate_open_row(void *ctx, unsigned op, situ_view_t v) {
	struct estate_opens *e = ctx;
	situ_view_t b;
	fzn_rpc_invite_t one;
	if (op != FZN_MEMBERS_LOCAL_OP_OPEN_ROW || fzn_members_local_message_body_open_row_view(v, &b) != SITU_OK) return 0;
	const size_t machine_len = fzn_members_local_open_row_machine_len(b);
	const unsigned state = fzn_members_local_open_row_state_get(b);
	memset(&one, 0, sizeof one);
	memcpy(one.id, fzn_members_local_open_row_id_ptr(b), 16);
	one.id[16] = '\0';
	if (strspn(one.id, "0123456789abcdef") != 16 || machine_len >= sizeof one.machine) return 0;
	one.expires_at_s = fzn_members_local_open_row_expires_get(b);
	one.state = state == 2 ? FZN_RPC_INVITE_GRANTED : state == 1 ? FZN_RPC_INVITE_WAITS : FZN_RPC_INVITE_OPEN;
	one.kept = fzn_members_local_open_row_kept_get(b);
	memcpy(one.machine, fzn_members_local_open_row_machine_ptr(b), machine_len);
	one.machine[machine_len] = '\0';
	if (fzn_members_local_open_row_asked_get(b)) memcpy(one.device, fzn_members_local_open_row_device_ptr(b), 32);
	e->each(e->ctx, &one);
	return 1;
}

int fzn_rpc_invites(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_invite_t *one), void *ctx) {
	{
		static const uint8_t req[] = { FZN_CMD_MEMBERS, FZN_MEMBERS_LOCAL_OP_OPENS };
		struct estate_opens e = { each, ctx };
		int text = 0;
		const int brc = estate_ask(c, req, sizeof req, estate_open_row, &e, &text);
		if (!text) return brc;
	}
	for (size_t from = 0;;) {
		char arg[40];
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, total = 0, shown = 0;
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)snprintf(arg, sizeof arg, "invite open %zu", from), &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &total)) return unreadable(c);
		while (at < rest_len) {
			fzn_rpc_invite_t one;
			const char *sp = memchr(rest + at, ' ', rest_len - at);
			const size_t n = sp ? (size_t)(sp - (rest + at)) : rest_len - at;
			if (!invite_row(rest + at, n, &one)) return unreadable(c);
			each(ctx, &one);
			shown++;
			at += n + (sp != NULL);
		}
		from += shown;
		if (!shown || from >= total) return FZN_RPC_OK;
	}
}

int fzn_rpc_invite_end(fzn_rpc_t *c, const char *id_or_code) {
	char arg[300];
	const size_t n = strlen(id_or_code);
	/* A KEY IS NOT ONE: `remove invite KEY` turns a waiting device away, and with
	 * nothing after it every invite ends. */
	if (!n || n == 64 || n > sizeof arg - 8 || strpbrk(id_or_code, " \r\n"))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "that is neither an invite's name nor its code");
	int text = 0;
	const int brc = estate_word(c, FZN_MEMBERS_LOCAL_OP_INVITE_END, id_or_code, n, NULL, NULL, &text);
	if (!text) return brc;
	return node_ack(c, "remove", arg, snprintf(arg, sizeof arg, "invite %s", id_or_code));
}

int fzn_rpc_invite_for(fzn_rpc_t *c, const char *machine, char *code, size_t cap) {
	char ask[40 + 65];
	const char *rest = NULL;
	size_t rest_len = 0;
	const int n = snprintf(ask, sizeof ask, "invite delegable kept for %s", machine);
	if (!machine[0] || strchr(machine, ' ') || n < 0 || (size_t)n >= sizeof ask)
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "a machine's name is 1 to 64 letters, digits, dots and dashes");
	{
		struct estate_code e = { code, cap, "FZI1:", 0 };
		int text = 0;
		const int brc = estate_word(c, FZN_MEMBERS_LOCAL_OP_INVITE_FOR, machine, strlen(machine), estate_code_row, &e,
		                            &text);
		if (!text) return estate_code_said(c, brc, &e);
	}
	const int rc = fzn_rpc_node(c, "add", ask, (size_t)n, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len + 1 > cap || rest_len < 5 || memcmp(rest, "FZI1:", 5) != 0) return unreadable(c);
	memcpy(code, rest, rest_len);
	code[rest_len] = '\0';
	return FZN_RPC_OK;
}

/* THE APPROVAL WITHOUT OPENING THE CARD, sec 1992: what `node_join_approve` does, the card's
 * text answered as the node gave it, and whether it says where this host is judged by this host's
 * own `net/address`, which the card takes it from (fuzznet sec 671) -- so a window linking the
 * client needs nothing of the card's layout. */
int fzn_rpc_host_join_admit(fzn_rpc_t *c, const uint8_t *request, size_t request_len, const char *own_address,
                            size_t own_address_len, char *card, size_t cap, int *says_where) {
	if (!card || !cap || !says_where) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "no room for the card");
	card[0] = '\0';
	*says_where = 0;
	if (!request || request_len != FZN_RPC_PREKEY_RECORD_LEN)
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "that is not a machine's key (a prekey record)");
	if (own_address_len) {
		const int rc = node_set_own_address(c, own_address, own_address_len);
		if (rc != FZN_RPC_OK) return rc;
	}
	const char *rest = NULL;
	size_t rest_len = 0;
	int rc, text = 0;
	/* IN BINARY FIRST, sec 2019: whether this host's own `net/address` is
	 * set, then the machine let in as `add peer RECORD delegable` lets it
	 * (IDENTITY 32's approve); each by its verb from a node of before. */
	{
		static fzn_rpc_config_get_resp_t own;
		rc = setting_binary(c, FZN_SETTINGS_LOCAL_OP_VALUE, "net.address", 11, 0, NULL, 0, &own, &text);
		if (!text) *says_where = rc == FZN_RPC_OK && own.set_at == FZN_SCHEMA_HOST && own.value_len;
	}
	if (text) {
		rc = fzn_rpc_node(c, "get", "setting host net/address", 24, &rest, &rest_len);
		*says_where = rc == FZN_RPC_OK && rest_len && !(rest_len >= 6 && !memcmp(rest, "absent", 6));
	}
	char hex[2 * FZN_RPC_PREKEY_RECORD_LEN + 1], arg[FZN_REQUEST_MAX];
	static char said[8001];
	rc = approve_binary(c, request, said, sizeof said, &rest_len, &text);
	if (!text && rc != FZN_RPC_OK) return rc;
	if (!text) {
		rest = said;
	} else {
		fzn_hex_encode(request, request_len, hex);
		rc = fzn_rpc_node(c, "add", arg, (size_t)snprintf(arg, sizeof arg, "peer %s delegable", hex), &rest,
		                  &rest_len);
		if (rc != FZN_RPC_OK) return rc;
	}
	if (rest_len < FZN_PROVISION_TEXT_PREFIX_LEN || memcmp(rest, FZN_PROVISION_TEXT_PREFIX, FZN_PROVISION_TEXT_PREFIX_LEN)
	    || rest_len >= cap || memchr(rest, ' ', rest_len))
		return unreadable(c);
	memcpy(card, rest, rest_len);
	card[rest_len] = '\0';
	return FZN_RPC_OK;
}

/* THE INSTALL BEGUN, sec 1992: the approval staged and handed to the node, which answers and
 * starts again in place; `fzn_rpc_device_joined` then says when it serves under the estate's
 * user. Where the approver is reached, HOST PORT, beside it where given. */
static int node_user_key(fzn_rpc_t *c, uint8_t user[32]);
int fzn_rpc_host_join_install_begin(fzn_rpc_t *c, const uint8_t *approval, size_t approval_len,
                                    const char *host, size_t host_len, unsigned port, uint8_t before[32]) {
	if (approval_len < FZN_PROVISION_TEXT_PREFIX_LEN ||
	    memcmp(approval, FZN_PROVISION_TEXT_PREFIX, FZN_PROVISION_TEXT_PREFIX_LEN) != 0)
		return node_unasked(c, FZN_RPC_ERR_MALFORMED,
		                    "that is not an approval from a node (" FZN_PROVISION_TEXT_PREFIX "...)");
	if (host_len && (host_len >= 256 || !port || port > 65535 || memchr(host, ' ', host_len)))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "where it is reached is HOST PORT, the port 1 to 65535");
	int rc = node_user_key(c, before);
	if (rc != FZN_RPC_OK) return rc;
	char path[NODE_STAGE_MAX], arg[FZN_REQUEST_MAX];
	const int fd = node_stage_file(c, "join", path);
	if (fd < 0) return node_unasked(c, FZN_RPC_ERR_STORAGE_IO, "could not stage the approval for the node");
	const int wrote = write(fd, approval, approval_len) == (ssize_t)approval_len;
	close(fd);
	if (!wrote) {
		unlink(path);
		return node_unasked(c, FZN_RPC_ERR_STORAGE_IO, "could not stage the approval for the node");
	}
	const char *rest = NULL;
	size_t rest_len = 0;
	const int arg_len = host_len ? snprintf(arg, sizeof arg, "join %s %.*s %u", path, (int)host_len, host, port)
	                             : snprintf(arg, sizeof arg, "join %s", path);
	rc = fzn_rpc_node(c, "add", arg, (size_t)arg_len, &rest, &rest_len);
	unlink(path);
	return rc;
}

/* `add join FZI1:...`: the node asks the host until it answers, then starts
 * again as a device of that estate, so this waits for it to serve under the
 * host's root, or says it is still asking. */
/* WHO THIS HOST SERVES AS, from `get identity` alone: HOST USER, each 64 hex. */
static int node_user_key(fzn_rpc_t *c, uint8_t user[32]) {
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "get", "identity", 8, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len != 129 || rest[64] != ' ' || !node_key(rest + 65, 64, user)) return unreadable(c);
	return FZN_RPC_OK;
}

int fzn_rpc_identity(fzn_rpc_t *c, uint8_t host[32], uint8_t user[32]) {
	const char *rest = NULL;
	size_t rest_len = 0;
	int text = 0, rc;
	memset(host, 0, 32);
	memset(user, 0, 32);
	/* BY THE IDENTITY CATEGORY, the one way every call here asks who this
	 * is (secs 2002, 2004); `get identity` in text from a node of before. */
	rc = identity_binary(c, host, user, &text);
	if (!text) return rc;
	rc = fzn_rpc_node(c, "get", "identity", 8, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len != 129 || rest[64] != ' ' || !node_key(rest, 64, host) || !node_key(rest + 65, 64, user)) {
		memset(host, 0, 32);
		memset(user, 0, 32);
		return unreadable(c);
	}
	return FZN_RPC_OK;
}

int fzn_rpc_device_join_begin(fzn_rpc_t *c, const char *code, size_t code_len,
                              uint8_t before[32]) {
	if (code_len < 5 || memcmp(code, "FZI1:", 5) != 0 || code_len > FZN_REQUEST_MAX - 16u ||
	    memchr(code, ' ', code_len))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "that is not a join code (FZI1:...)");
	int rc = node_user_key(c, before);
	if (rc != FZN_RPC_OK) return rc;
	char arg[FZN_REQUEST_MAX];
	const char *rest = NULL;
	size_t rest_len = 0;
	int text = 0;
	rc = estate_word(c, FZN_MEMBERS_LOCAL_OP_JOIN, code, code_len, NULL, NULL, &text);
	if (!text) return rc;
	const int arg_len = snprintf(arg, sizeof arg, "join %.*s", (int)code_len, code);
	return fzn_rpc_node(c, "add", arg, (size_t)arg_len, &rest, &rest_len);
}

int fzn_rpc_device_joined(fzn_rpc_t *c, const uint8_t before[32], int *joined) {
	uint8_t now[32];
	*joined = 0;
	/* A NODE STARTING AGAIN does not answer for a moment: not joined yet,
	 * rather than a failure. In binary first, sec 2001. */
	int text = 0;
	const int rc = identity_binary(c, NULL, now, &text);
	if (text ? node_user_key(c, now) == FZN_RPC_OK : rc == FZN_RPC_OK) *joined = memcmp(now, before, 32) != 0;
	c->error[0] = '\0';
	c->error_code = 0;
	return FZN_RPC_OK;
}

int fzn_rpc_device_join_asking(fzn_rpc_t *c, int *asking) {
	int state = FZN_RPC_JOIN_ASKING;
	char why[FZN_RPC_JOIN_WHY_MAX + 1];
	*asking = 1;
	const int rc = fzn_rpc_device_join_state(c, &state, why);
	if (rc != FZN_RPC_OK) return rc;
	*asking = state == FZN_RPC_JOIN_ASKING;
	return FZN_RPC_OK;
}

int fzn_rpc_device_join(fzn_rpc_t *c, const char *code, size_t code_len, int *joined) {
	uint8_t before[32];
	*joined = 0;
	const int rc = fzn_rpc_device_join_begin(c, code, code_len, before);
	if (rc != FZN_RPC_OK) return rc;
	for (int i = 0; i < 100 && !*joined; i++) {
		(void)fzn_rpc_device_joined(c, before, joined);
		if (*joined) break;
		/* REFUSED BY THE CODE'S HOST, sec 2035: its words, at once. */
		int state = FZN_RPC_JOIN_ASKING;
		char why[FZN_RPC_JOIN_WHY_MAX + 1];
		if (fzn_rpc_device_join_state(c, &state, why) == FZN_RPC_OK && state == FZN_RPC_JOIN_REFUSED)
			return fail(c, FZN_RPC_ERR_NOT_AUTHORIZED, why);
		struct timespec tick = {0, 100000000};
		nanosleep(&tick, NULL);
	}
	c->error[0] = '\0';
	c->error_code = 0;
	return FZN_RPC_OK;
}

/* The bytes of the regular files under `dir`, counted here: fuzznetd says
 * how many files a backup wrote, and the clients' answer says how much as well.
 * Bounded by depth, and links are not followed. */
static uint64_t dir_bytes(const char *dir, int depth) {
	uint64_t total = 0;
	DIR *d = depth > 0 ? opendir(dir) : NULL;
	if (!d) return 0;
	struct dirent *e;
	while ((e = readdir(d)) != NULL) {
		if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
		char path[1024];
		struct stat st;
		if (snprintf(path, sizeof path, "%s/%s", dir, e->d_name) >= (int)sizeof path ||
		    lstat(path, &st) != 0)
			continue;
		if (S_ISREG(st.st_mode)) total += (uint64_t)st.st_size;
		if (S_ISDIR(st.st_mode)) total += dir_bytes(path, depth - 1);
	}
	closedir(d);
	return total;
}

/* `put backup DIR`: `ok FILES`, into an empty directory of this user's;
 * DIR made absolute, as an export's path is. */
static int node_identity_backup(fzn_rpc_t *c, const char *dir, size_t dir_len,
                                fzn_rpc_identity_backup_resp_t *out) {
	memset(out, 0, sizeof(*out));
	char full[FZN_REQUEST_MAX], arg[FZN_REQUEST_MAX];
	if (!node_abs_path(dir, dir_len, full, sizeof full)) return encode_failed(c);
	{
		/* IN BINARY FIRST, sec 2002. */
		uint8_t row[2 + 1023], req[sizeof row + 2];
		uint32_t row_len = 0, req_len = 0;
		int text = 0;
		const size_t full_len = strlen(full);
		if (full_len > 1023
		    || fzn_identity_local_backup_build(row, sizeof row, (const uint8_t *)full, (uint32_t)full_len, &row_len) != SITU_OK
		    || fzn_identity_local_message_build_backup(req, sizeof req, (uint8_t)FZN_CMD_IDENTITY, row, row_len, &req_len)
		               != SITU_OK)
			return encode_failed(c);
		const int rc = identity_files_binary(c, req, req_len, FZN_IDENTITY_LOCAL_OP_BACKUP_ROW, &out->files, &text);
		if (!text) {
			if (rc == FZN_RPC_OK) out->bytes = dir_bytes(full, 8);
			return rc;
		}
		out->files = 0;
	}
	const int arg_len = snprintf(arg, sizeof arg, "backup %s", full);
	if (arg_len < 0 || (size_t)arg_len > FZN_REQUEST_MAX - 5u) return encode_failed(c);
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, files = 0;
	const int rc = fzn_rpc_node(c, "put", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_number(rest, rest_len, &at, &files) || at != rest_len) return unreadable(c);
	out->files = files;
	out->bytes = dir_bytes(full, 8);
	return FZN_RPC_OK;
}

/* `remove identity KEY`, KEY this host's own key -- fuzznet's guard. the clients'
 * call names the USER's key, so that is checked first against `get
 * identity`'s ROOT: a reset meant for one identity discards no other. The
 * node wipes its state and stops. */
static int node_identity_reset(fzn_rpc_t *c, const uint8_t user[32], fzn_rpc_identity_reset_resp_t *out) {
	memset(out, 0, sizeof(*out));
	{
		/* IN BINARY FIRST, sec 2002: the keys, the guard, then the reset. */
		uint8_t host[32], root[32], req[2 + 32] = { FZN_CMD_IDENTITY, FZN_IDENTITY_LOCAL_OP_RESET };
		int text = 0;
		int rc = identity_binary(c, host, root, &text);
		if (!text) {
			if (rc != FZN_RPC_OK) return rc;
			if (memcmp(root, user, 32) != 0) return fail(c, FZN_RPC_ERR_NOT_AUTHORIZED, "that is not this node's identity");
			memcpy(req + 2, host, 32);
			rc = identity_files_binary(c, req, sizeof req, FZN_IDENTITY_LOCAL_OP_RESET_ROW, &out->files, &text);
			if (!text) return rc;
		}
	}
	const char *rest = NULL;
	size_t rest_len = 0;
	int rc = fzn_rpc_node(c, "get", "identity", 8, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	uint8_t root[32];
	char host[65];
	if (rest_len != 129 || rest[64] != ' ' || !node_key(rest + 65, 64, root)) return unreadable(c);
	memcpy(host, rest, 64);
	host[64] = '\0';
	if (memcmp(root, user, 32) != 0)
		return fail(c, FZN_RPC_ERR_NOT_AUTHORIZED, "that is not this node's identity");
	char arg[16 + 64 + 1];
	const int arg_len = snprintf(arg, sizeof arg, "identity %s", host);
	rc = fzn_rpc_node(c, "remove", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	size_t at = 0, files = 0;
	if (!node_number(rest, rest_len, &at, &files) || at != rest_len) return unreadable(c);
	out->files = files;
	return FZN_RPC_OK;
}

/* The reachability reads on fuzznetd (sec 284): its sec 621 and 631 verbs. */

/* A number, or `-` for none, as `list leg` writes one. */
static int node_u64_or_dash(const char *p, size_t len, uint64_t *out) {
	if (len == 1 && p[0] == '-') {
		*out = 0;
		return 1;
	}
	return node_u64(p, len, out);
}

/* `list leg FROM` (`list link` until fuzznet f326bd0, its sec 1075, the
 * holder's rename): `ok TOTAL UNMEASURED FROM HOST:PORT,LATENCY,LOSS,
 * OBSERVATIONS,AGE,ASKED,ANSWERED,SENT,RECEIVED ...`, latency in ms and age
 * in seconds, `-` for a leg nothing has been observed on. Mapped where
 * the clients' leg has the same thing -- address, round trip, asked and
 * answered, time since the last observation -- and the clients' cost, metric and
 * budget, which fuzznetd does not keep, left 0, which for the budget is
 * the clients' "unlimited".
 *
 * PAGED since fuzznet sec 777 (this tree's 20261030T0231Z): the bare verb
 * stopped adding rows at the 1024-byte reply, about fifteen legs of a
 * table of 64, and this refused the short listing, so a busy node's legs
 * read as unreadable. Bounded by TOTAL and by a page count. */
static int node_leg_list(fzn_rpc_t *c, fzn_rpc_leg_list_resp_t *out) {
	memset(out, 0, sizeof(*out));
	size_t from = 0, count = 0;
	for (unsigned page = 0; page < 64; page++) {
		char arg[32];
		const int arg_len = snprintf(arg, sizeof arg, "leg %zu", from);
		const char *rest = NULL;
		size_t rest_len = 0;
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		size_t at = 0, unmeasured = 0, start = 0, rows = 0;
		if (!node_number(rest, rest_len, &at, &count) ||
		    !node_number(rest, rest_len, &at, &unmeasured) ||
		    !node_number(rest, rest_len, &at, &start) || start != from)
			return unreadable(c);
		while (at < rest_len) {
			rows++;
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			const char *q = rest + at, *stop = rest + end, *f;
			size_t f_len;
			at = end < rest_len ? end + 1 : end;
			uint64_t latency = 0, loss = 0, seen = 0, age = 0, asked = 0, answered = 0, sent = 0,
			         received = 0;
			const char *addr;
			size_t addr_len;
			if (!node_field(&q, stop, &addr, &addr_len) || !addr_len ||
			    addr_len > FZN_RPC_PEER_ADDRESS_MAX || !node_field(&q, stop, &f, &f_len) ||
			    !node_u64_or_dash(f, f_len, &latency) || !node_field(&q, stop, &f, &f_len) ||
			    !node_u64_or_dash(f, f_len, &loss) || !node_field(&q, stop, &f, &f_len) ||
			    !node_u64(f, f_len, &seen) || !node_field(&q, stop, &f, &f_len) ||
			    !node_u64_or_dash(f, f_len, &age) || !node_field(&q, stop, &f, &f_len) ||
			    !node_u64(f, f_len, &asked) || !node_field(&q, stop, &f, &f_len) ||
			    !node_u64(f, f_len, &answered) || !node_field(&q, stop, &f, &f_len) ||
			    !node_u64(f, f_len, &sent) || !node_field(&q, stop, &f, &f_len) ||
			    !node_u64(f, f_len, &received))
				return unreadable(c);
			/* AND SEC 1210'S NINE, where the node says them: a node before it
			 * stops at RECEIVED, and its legs read as before. */
			uint64_t more[9] = { 0 };
			int has_more = q < stop;
			for (unsigned k = 0; has_more && k < 9; k++)
				if (!node_field(&q, stop, &f, &f_len) || !node_u64_or_dash(f, f_len, &more[k]))
					return unreadable(c);
			/* AND WHAT CARRIES IT, fuzznet sec 1910, where the node says. */
			const char *by = NULL;
			size_t by_len = 0;
			if (has_more && q < stop && (!node_field(&q, stop, &by, &by_len) || by_len > FZN_RPC_PEER_ADDRESS_MAX + 7))
				return unreadable(c);
			if (by_len == 1 && by[0] == '-')
				by_len = 0;
			if (out->count >= FZN_RPC_LEG_LIST_MAX) continue;
			fzn_rpc_leg_entry_t *l = &out->entries[out->count++];
			memcpy(l->address, addr, addr_len);
			l->address_len = addr_len;
			l->transport = FZN_RPC_TRANSPORT_UDP;
			l->rtt_ms = (uint32_t)latency;
			l->sent = (uint32_t)asked;
			l->replied = (uint32_t)answered;
			/* THE LAST ANSWER'S AGE, not the last observation's: a silence
			 * is an observation, and read so a leg that had just gone quiet
			 * said it was heard a moment ago. A node before sec 1210 says
			 * only the observation's, which is the best there is then. */
			l->since_success_ms = has_more ? more[1] : seen ? age * 1000u : 0;
			l->observations = seen;
			if (by_len)
				memcpy(l->carried_by, by, by_len);
			l->carried_by_len = by_len;
			l->loss_permille = seen && loss <= 1000u ? (uint16_t)loss : 0;
			if (has_more) {
				l->since_attempt_ms = more[0];
				l->consecutive_failures = more[2] > UINT32_MAX ? UINT32_MAX : (uint32_t)more[2];
				l->outstanding = more[3] ? 1u : 0u;
				l->in_use = more[4] ? 1u : 0u;
				l->cost = more[5] > UINT32_MAX ? UINT32_MAX : (uint32_t)more[5];
				l->budget_limit = more[6];
				l->budget_spent = more[7];
				l->budget_window_ms = more[8];
			}
		}
		out->unmeasured = unmeasured;
		from += rows;
		if (!rows || from >= count) break;
	}
	return out->count == count || out->count == FZN_RPC_LEG_LIST_MAX ? FZN_RPC_OK : unreadable(c);
}

/* `get address`: `ok COUNT AGREE REPORTER,HOST,PORT,AT ...`, the reporter
 * the first eight bytes of its key in hex and AT seconds. Asking anew
 * (`probe`) is `fetch address` first, `ok COUNT` -- the hosts it will ask,
 * at its next round -- or `ok 0 WHY` with nobody to ask (fuzznet sec 653):
 * the clients' `probes_sent`, whose 0 must read apart from "asked, no answer
 * yet". What was asked answers later; this reads what has been said. */
static int node_addr_observe(fzn_rpc_t *c, int probe, fzn_rpc_addr_observe_resp_t *out) {
	memset(out, 0, sizeof(*out));
	const char *rest = NULL;
	size_t rest_len = 0;
	if (probe) {
		const int rc = fzn_rpc_node(c, "fetch", "address", 7, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		size_t at = 0, asked = 0;
		if (!node_number(rest, rest_len, &at, &asked) || (asked && at != rest_len))
			return unreadable(c);
		out->probes_sent = (uint16_t)(asked > 0xffff ? 0xffff : asked);
	}
	const int rc = fzn_rpc_node(c, "get", "address", 7, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	size_t at = 0, count = 0, agree = 0;
	if (!node_number(rest, rest_len, &at, &count) || !node_number(rest, rest_len, &at, &agree))
		return unreadable(c);
	out->agree = agree;
	while (at < rest_len) {
		size_t end = at;
		while (end < rest_len && rest[end] != ' ') end++;
		const char *q = rest + at, *stop = rest + end, *who, *host, *f;
		size_t who_len, host_len, f_len;
		at = end < rest_len ? end + 1 : end;
		uint64_t port = 0, when = 0;
		if (!node_field(&q, stop, &who, &who_len) || !who_len || who_len > FZN_RPC_PEER_ADDRESS_MAX ||
		    !node_field(&q, stop, &host, &host_len) || !host_len ||
		    !node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &port) || port > 65535 ||
		    !node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &when))
			return unreadable(c);
		if (out->count >= FZN_RPC_ADDR_OBSERVE_LIST_MAX) continue;
		fzn_rpc_addr_observed_entry_t *e = &out->entries[out->count];
		const int n = snprintf(e->address, sizeof e->address, "%.*s:%llu", (int)host_len, host,
		                       (unsigned long long)port);
		if (n < 0 || (size_t)n >= sizeof e->address) return unreadable(c);
		e->address_len = (size_t)n;
		memcpy(e->reporter, who, who_len);
		e->reporter_len = who_len;
		e->observed_at = when;
		out->count++;
	}
	return out->count == count || out->count == FZN_RPC_ADDR_OBSERVE_LIST_MAX ? FZN_RPC_OK : unreadable(c);
}

/* The library on fuzznetd (sec 284): fuzznet's catalogue, sec 633 and 652.
 * A file is catalogued by its root with the labels `name` and `kind` and the
 * fact `duration`, each one escaped word; it is held where it is put, and
 * its key and size travel in its reference (sec 634), not in the
 * catalogue. Holders are the hosts asserting it, `get catalog ROOT`. */

/* One escaped word on the line, by fuzznet's own escape (its sec 668): its
 * length, or 0 when it does not fit whole. */
static size_t node_escape(const char *in, size_t n, char *out, size_t cap) {
	size_t wrote = 0;
	return fzn_escape((const uint8_t *)in, n, out, cap, &wrote) == n ? wrote : 0;
}

/* `add catalog ROOT NAME VALUE`. */
/* A STATUS ALONE, as an act's answer in binary (sec 1305). */
struct act_answer {
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void act_each(void *ctx, const uint8_t *msg, size_t len) {
	struct act_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	if (a->bad) return;
	if (!len || msg[0] != FZN_CMD_STATUS || a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
		a->bad = 1;
		return;
	}
	a->status_seen = 1;
	snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
}

static int node_catalog_add(fzn_rpc_t *c, const char *root_hex, const char *name,
                            const char *value, size_t value_len) {
	/* IN BINARY FIRST, sec 1309: the value raw, the node escaping it. */
	{
		uint8_t req[2 + 32 + 1 + 64 + 2 + 504];
		struct act_answer a;
		size_t at = 2;
		const size_t name_len = strlen(name);
		int text = 0;
		if (name_len <= 64 && value_len <= 504) {
			for (size_t i = 0; i < 32; i++) {
				const int hi = hex_nibble(root_hex[2 * i]), lo = hex_nibble(root_hex[2 * i + 1]);
				if (hi < 0 || lo < 0) return encode_failed(c);
				req[at++] = (uint8_t)(hi << 4 | lo);
			}
			req[0] = FZN_CMD_FILES;
			req[1] = FZN_FILES_LOCAL_OP_CATALOG_ADD;
			req[at++] = (uint8_t)name_len;
			memcpy(req + at, name, name_len);
			at += name_len;
			req[at++] = (uint8_t)(value_len >> 8);
			req[at++] = (uint8_t)value_len;
			memcpy(req + at, value, value_len);
			at += value_len;
			memset(&a, 0, sizeof a);
			const int rc = fzn_rpc_binary(c, req, at, act_each, &a, &text);
			if (!text) {
				if (rc != FZN_RPC_OK) return rc;
				if (!a.status_seen || a.bad) return unreadable(c); /* a description's answer cut short */
				if (a.code != FZN_STATUS_OK)
					return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
					            a.why[0] ? a.why : "the node refused it");
				return FZN_RPC_OK;
			}
		}
	}
	char esc[FZN_REQUEST_MAX], arg[FZN_REQUEST_MAX];
	const size_t esc_len = node_escape(value, value_len, esc, sizeof esc);
	if (!esc_len) return encode_failed(c);
	const int arg_len =
	    snprintf(arg, sizeof arg, "catalog %s %s %.*s", root_hex, name, (int)esc_len, esc);
	if (arg_len < 0 || (size_t)arg_len > FZN_REQUEST_MAX - 5u) return encode_failed(c);
	return node_ack(c, "add", arg, arg_len);
}

/* An entry's labels as `add catalog` rows, each one given. The name is
 * optional, as the clients expect it; an entry with no label at all records
 * nothing, and is refused saying so rather than as a request too long. */
static int node_library_add(fzn_rpc_t *c, const fzn_rpc_library_add_req_t *e) {
	if (e->name_len >= sizeof e->name || e->kind_len >= sizeof e->kind) return encode_failed(c);
	if (!e->name_len && !e->kind_len && !e->duration_ms)
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "a library entry needs a name, a kind or a duration");
	char hex[65];
	fzn_hex_encode(e->root, 32, hex);
	int rc = FZN_RPC_OK;
	if (e->name_len) rc = node_catalog_add(c, hex, "name", e->name, e->name_len);
	if (rc == FZN_RPC_OK && e->kind_len) rc = node_catalog_add(c, hex, "kind", e->kind, e->kind_len);
	if (rc == FZN_RPC_OK && e->duration_ms) {
		char ms[24];
		const int n = snprintf(ms, sizeof ms, "%llu", (unsigned long long)e->duration_ms);
		rc = node_catalog_add(c, hex, "duration", ms, (size_t)n);
	}
	return rc;
}

/* One root's labels into an entry, from `list catalog`'s rows
 * `ROOT,NAME,VALUE,ISSUER`: the first value seen of each, since each host's
 * is kept apart (DISTINCT) and an entry has one. */
static int node_catalog_take(const char *name, size_t name_len, const char *value, size_t value_len,
                             fzn_rpc_library_list_entry_t *e) {
	size_t len = 0;
	int cut = 0;
	if (name_len == 4 && memcmp(name, "name", 4) == 0 && !e->name_len) {
		if (!node_unescape(value, value_len, e->name, sizeof e->name - 1, &len, &cut)) return 0;
		e->name_len = len;
	} else if (name_len == 4 && memcmp(name, "kind", 4) == 0 && !e->kind_len) {
		if (!node_unescape(value, value_len, e->kind, sizeof e->kind - 1, &len, &cut)) return 0;
		e->kind_len = len;
	} else if (name_len == 8 && memcmp(name, "duration", 8) == 0 && !e->duration_ms) {
		if (!node_u64(value, value_len, &e->duration_ms)) return 0;
	}
	return 1;
}

/* `list catalog [ROOT] [FROM]`: `ok TOTAL FROM ROOT,NAME,VALUE,ISSUER ...`,
 * paged, gathered by root into `out` (at most `cap`). */
/* The row of `root` in a listing being gathered, an open table of row numbers
 * plus one over the root's own bytes, which are a hash already: a file is read
 * as several rows, and comparing each with all before it took n squared. */
typedef struct catalog_index {
	uint32_t *slots;
	size_t size;
} catalog_index_t;

static size_t catalog_slot(const catalog_index_t *x, const fzn_rpc_library_list_entry_t *rows,
                           const uint8_t root[32]) {
	uint64_t h;
	memcpy(&h, root, sizeof h);
	size_t at = (size_t)h & (x->size - 1);
	while (x->slots[at] && memcmp(rows[x->slots[at] - 1].root, root, 32) != 0)
		at = (at + 1) & (x->size - 1);
	return at;
}

static int catalog_index_room(fzn_rpc_t *c, catalog_index_t *x,
                              const fzn_rpc_library_list_entry_t *rows, size_t count) {
	if (x->size > count * 2) return FZN_RPC_OK;
	const size_t size = x->size ? x->size * 2 : 256;
	uint32_t *slots = calloc(size, sizeof *slots);
	if (!slots) return fail(c, FZN_RPC_ERR_STORAGE_IO, "out of memory for that list");
	free(x->slots);
	x->slots = slots;
	x->size = size;
	for (size_t i = 0; i < count; i++) x->slots[catalog_slot(x, rows, rows[i].root)] = (uint32_t)i + 1;
	return FZN_RPC_OK;
}

static int catalog_gather(fzn_rpc_t *c, const char *root_hex, fzn_rpc_library_list_all_t *all,
                          catalog_index_t *index) {
	all->count = 0;
	size_t from = 0;
	for (;;) {
		char arg[96];
		const int arg_len = root_hex ? snprintf(arg, sizeof arg, "catalog %s %zu", root_hex, from)
		                             : snprintf(arg, sizeof arg, "catalog %zu", from);
		const char *rest = NULL;
		size_t rest_len = 0;
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		size_t at = 0, total = 0, start = 0, listed = 0;
		if (!node_number(rest, rest_len, &at, &total) || !node_number(rest, rest_len, &at, &start) ||
		    start != from)
			return unreadable(c);
		while (at < rest_len) {
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			const char *q = rest + at, *stop = rest + end, *f, *name, *value;
			size_t f_len, name_len, value_len;
			at = end < rest_len ? end + 1 : end;
			listed++;
			uint8_t root[32];
			if (!node_field(&q, stop, &f, &f_len) || !node_key(f, f_len, root) ||
			    !node_field(&q, stop, &name, &name_len) || !node_field(&q, stop, &value, &value_len) ||
			    !node_field(&q, stop, &f, &f_len))
				return unreadable(c);
			int grown = catalog_index_room(c, index, all->entries, all->count);
			if (grown == FZN_RPC_OK)
				grown = room_for(c, &all->entries, &all->room, all->count + 1, sizeof *all->entries);
			if (grown != FZN_RPC_OK) return grown;
			const size_t slot = catalog_slot(index, all->entries, root);
			size_t k = index->slots[slot] ? index->slots[slot] - 1 : all->count;
			if (k == all->count) {
				memset(&all->entries[k], 0, sizeof all->entries[k]);
				memcpy(all->entries[k].root, root, 32);
				index->slots[slot] = (uint32_t)k + 1;
				all->count++;
			}
			if (!node_catalog_take(name, name_len, value, value_len, &all->entries[k]))
				return unreadable(c);
		}
		from += listed;
		if (!listed || from >= total) return FZN_RPC_OK;
	}
}

static int node_catalog_entries(fzn_rpc_t *c, const char *root_hex, fzn_rpc_library_list_all_t *all) {
	catalog_index_t index = {NULL, 0};
	const int rc = catalog_gather(c, root_hex, all, &index);
	free(index.slots);
	return rc;
}

/* Each entry's holders, `get catalog ROOT` -- `ok COUNT ISSUER ...`, an
 * issuer the first eight bytes of its key in hex -- whether this host is
 * one, by `get identity`'s HOST, and its size from the file's status where
 * it is held here: the catalogue carries no size. */
typedef int (*node_row_fn)(void *ctx, const char *row, size_t row_len);
static int node_pages_bounded(fzn_rpc_t *c, const char *what, size_t what_len, node_row_fn row,
                              void *ctx, size_t *total_out, unsigned max_pages);

/*
 * The same answers for many rows from two listings, not two requests a row:
 * `list catalog` already names each claim's issuer (the 16 hex `get catalog`
 * gives), and `list file` each file held or arriving here with its length,
 * one still arriving marked `,fetching=` (fuzznet sec 495/955). Measured
 * before: `fzp library-list` at 20000 files asked 40000 requests. One file
 * (a detail pane) keeps the direct path, which asks two.
 */
typedef struct root_issuer {
	uint8_t root[32];
	char issuer[16];
} root_issuer_t;
typedef struct root_file {
	uint8_t root[32];
	uint64_t length;
	int whole;
	uint16_t arriving; /* per mille while fetching, sec 1132 */
} root_file_t;

static int cmp_root_issuer(const void *a, const void *b) {
	const root_issuer_t *x = a, *y = b;
	const int r = memcmp(x->root, y->root, 32);
	return r ? r : memcmp(x->issuer, y->issuer, 16);
}
static int cmp_root_file(const void *a, const void *b) {
	return memcmp(((const root_file_t *)a)->root, ((const root_file_t *)b)->root, 32);
}

struct issuers_ctx {
	fzn_rpc_t *c;
	root_issuer_t *rows;
	size_t count, room;
};
struct files_ctx {
	fzn_rpc_t *c;
	root_file_t *rows;
	size_t count, room;
};

/* `ROOT,NAME,VALUE,ISSUER` */
static int take_issuer(void *ctx, const char *w, size_t w_len) {
	struct issuers_ctx *x = ctx;
	const char *q = w, *stop = w + w_len, *f;
	size_t f_len;
	uint8_t root[32];
	if (!node_field(&q, stop, &f, &f_len) || !node_key(f, f_len, root)) return 0;
	for (int i = 0; i < 2; i++)
		if (!node_field(&q, stop, &f, &f_len)) return 0;
	if (!node_field(&q, stop, &f, &f_len) || f_len != 16) return 0;
	if (room_for(x->c, &x->rows, &x->room, x->count + 1, sizeof *x->rows) != FZN_RPC_OK) return 0;
	memcpy(x->rows[x->count].root, root, 32);
	memcpy(x->rows[x->count].issuer, f, 16);
	x->count++;
	return 1;
}

/* `ROOT,LENGTH[,public][,shared][,fetching=HELD/TOTAL]` */
static int take_file(void *ctx, const char *w, size_t w_len) {
	struct files_ctx *x = ctx;
	const char *q = w, *stop = w + w_len, *f;
	size_t f_len;
	uint8_t root[32];
	uint64_t length = 0;
	if (!node_field(&q, stop, &f, &f_len) || !node_key(f, f_len, root)) return 0;
	if (!node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &length)) return 0;
	int whole = 1;
	uint16_t arriving = 0;
	while (q <= stop && node_field(&q, stop, &f, &f_len))
		if (f_len >= 9 && memcmp(f, "fetching=", 9) == 0) {
			whole = 0;
			/* HELD/TOTAL, in leaves: how far, per mille, at least 1. */
			const char *slash = memchr(f + 9, '/', f_len - 9);
			uint64_t held = 0, total = 0;
			if (slash && node_u64(f + 9, (size_t)(slash - f - 9), &held) &&
			    node_u64(slash + 1, (size_t)(f + f_len - slash - 1), &total) && total &&
			    held <= total) {
				const uint64_t pm = held * 1000u / total;
				arriving = (uint16_t)(pm ? pm : 1);
			} else {
				arriving = 1;
			}
		}
	if (room_for(x->c, &x->rows, &x->room, x->count + 1, sizeof *x->rows) != FZN_RPC_OK) return 0;
	memcpy(x->rows[x->count].root, root, 32);
	x->rows[x->count].length = length;
	x->rows[x->count].whole = whole;
	x->rows[x->count].arriving = arriving;
	x->count++;
	return 1;
}

/* EVERY ISSUER, where the binary listing counts HOLDER claims alone (sec
 * 1189): `list catalog` gives no capability, and this path serves only a
 * daemon from before sec 1174. */
static int node_library_fill_many(fzn_rpc_t *c, fzn_rpc_library_list_entry_t *e, size_t n,
                                  const char me[16]) {
	struct issuers_ctx is = {c, NULL, 0, 0};
	struct files_ctx fs = {c, NULL, 0, 0};
	size_t total = 0;
	/* Paged to the end: a library has no cap (the holder, 2026-11-06), and
	 * each page moves on or the listing stops. */
	int rc = node_pages_bounded(c, "catalog", 7, take_issuer, &is, &total, 1u << 24);
	if (rc == FZN_RPC_OK) rc = node_pages_bounded(c, "file", 4, take_file, &fs, &total, 1u << 24);
	if (rc == FZN_RPC_OK) {
		/* AN EMPTY LIST IS A NULL ARRAY, which qsort and bsearch may not be
		 * handed even with a count of 0 (snurra, inbox 20261114T0146Z). */
		if (is.count) qsort(is.rows, is.count, sizeof *is.rows, cmp_root_issuer);
		if (fs.count) qsort(fs.rows, fs.count, sizeof *fs.rows, cmp_root_file);
		for (size_t i = 0; i < n; i++) {
			root_issuer_t key;
			memcpy(key.root, e[i].root, 32);
			memset(key.issuer, 0, sizeof key.issuer);
			/* The first claim of this root: the rows are sorted by root, then
			 * issuer, so its claims follow, one per distinct issuer counted. */
			size_t lo = 0, hi = is.count;
			while (lo < hi) {
				const size_t mid = lo + (hi - lo) / 2;
				if (memcmp(is.rows[mid].root, key.root, 32) < 0) lo = mid + 1;
				else hi = mid;
			}
			size_t holders = 0;
			int claimed = 0;
			for (size_t k = lo; k < is.count && memcmp(is.rows[k].root, key.root, 32) == 0; k++) {
				if (k == lo || memcmp(is.rows[k].issuer, is.rows[k - 1].issuer, 16) != 0) holders++;
				if (memcmp(is.rows[k].issuer, me, 16) == 0) claimed = 1;
			}
			e[i].holders = (uint16_t)(holders > 0xffff ? 0xffff : holders);
			root_file_t fkey;
			memcpy(fkey.root, e[i].root, 32);
			const root_file_t *f =
			        fs.count ? bsearch(&fkey, fs.rows, fs.count, sizeof *fs.rows, cmp_root_file) : NULL;
			if (f) e[i].size = f->length;
			if (f && !f->whole) e[i].arriving_permille = f->arriving;
			/* As the one-file path: held here is the bytes whole here, not
			 * this host's own claim. */
			if (f && f->whole) {
				e[i].held_here = 1;
				if (!claimed && e[i].holders < 0xffff) e[i].holders++;
			}
			e[i].detail = 1;
		}
	}
	free(is.rows);
	free(fs.rows);
	return rc;
}

/* `many`: the rows of a listing, read from two listings whatever their
 * number; otherwise each asked on its own, which `library-show`'s one file
 * wants. */
static int node_library_fill(fzn_rpc_t *c, fzn_rpc_library_list_entry_t *e, size_t n, int many) {
	const char *rest = NULL;
	size_t rest_len = 0;
	int rc = fzn_rpc_node(c, "get", "identity", 8, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len != 129) return unreadable(c);
	char me[17];
	memcpy(me, rest, 16);
	me[16] = '\0';
	if (many) return node_library_fill_many(c, e, n, me);
	for (size_t i = 0; i < n; i++) {
		char hex[65], arg[96];
		fzn_hex_encode(e[i].root, 32, hex);
		int arg_len = snprintf(arg, sizeof arg, "catalog %s", hex);
		rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		size_t at = 0, holders = 0;
		int claimed = 0;
		if (!node_number(rest, rest_len, &at, &holders)) return unreadable(c);
		e[i].holders = (uint16_t)(holders > 0xffff ? 0xffff : holders);
		while (at < rest_len) {
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			if (end - at == 16 && memcmp(rest + at, me, 16) == 0) claimed = 1;
			at = end < rest_len ? end + 1 : end;
		}
		static fzn_rpc_blob_status_resp_t st;
		rc = node_file_status(c, e[i].root, &st);
		if (rc != FZN_RPC_OK) return rc;
		if (st.known) e[i].size = st.byte_len;
		/* HELD HERE IS THE BYTES, NOT THE CLAIM, both ways. A file fetched
		 * from another device is whole here and claimed nowhere by this
		 * node, so by the catalogue alone it read "remote" with every leaf
		 * on disk, and fzptui offered to fetch it again. And a file whose
		 * copy here was removed is still claimed by this node, so it read
		 * "already here" with nothing on disk (2026-11-10): a host's own
		 * have-set is the measurement, its published claim only a hint
		 * for others (sec 22's "a claim is a claim"). */
		if (st.known && st.complete) {
			e[i].held_here = 1;
			if (!claimed && e[i].holders < 0xffff) e[i].holders++; /* this host, beside the claimants */
		}
		e[i].detail = 1;
	}
	return FZN_RPC_OK;
}

static int node_library_list(fzn_rpc_t *c, fzn_rpc_library_list_all_t *out) {
	int rc = node_catalog_entries(c, NULL, out);
	/* Every row: two listings answer them all at one cost (2026-11-09), where
	 * two requests a file once held a listing to its first
	 * FZN_RPC_LIBRARY_DETAIL_ROWS. */
	if (rc == FZN_RPC_OK) rc = node_library_fill(c, out->entries, out->count, 1);
	return rc;
}

static int node_library_show(fzn_rpc_t *c, const uint8_t root[32], fzn_rpc_library_show_resp_t *out) {
	memset(out, 0, sizeof(*out));
	char hex[65];
	fzn_hex_encode(root, 32, hex);
	static fzn_rpc_library_list_all_t one;
	int rc = node_catalog_entries(c, hex, &one);
	if (rc != FZN_RPC_OK) return rc;
	if (!one.count) return fail(c, FZN_RPC_ERR_STORAGE_IO, "that file is not in the library");
	fzn_rpc_library_list_entry_t e = one.entries[0];
	/* `holder_keys` stay empty: fuzznetd names a holder by the first eight
	 * bytes of its key, and a key padded out to 32 would name nobody. */
	rc = node_library_fill(c, &e, 1, 0);
	if (rc != FZN_RPC_OK) return rc;
	memcpy(out->root, e.root, 32);
	memcpy(out->name, e.name, e.name_len);
	out->name_len = e.name_len;
	memcpy(out->kind, e.kind, e.kind_len);
	out->kind_len = e.kind_len;
	out->size = e.size;
	out->duration_ms = e.duration_ms;
	out->holders = e.holders;
	out->held_here = e.held_here;
	return FZN_RPC_OK;
}

/* `get file ROOT OFFSET LENGTH PATH`, a range written to a staged file and
 * read back. `playable` is the clients' contiguous prefix; fuzznetd says how many
 * leaves are held and not whether they run from the start, so it is the size
 * when the file is whole and 0 otherwise. A range the fetch has not reached
 * is an underrun -- wait and ask again -- and past the end is the end. */
/* `get file ROOT OFFSET LENGTH PATH` into `data`. A range the fetch has not
 * reached is no failure: *reached is 0, with nothing read. */
static int node_read_range(fzn_rpc_t *c, const char *hex, uint64_t offset, uint64_t len,
                           uint8_t *data, size_t *got, int *reached) {
	*got = 0;
	*reached = 1;
	char path[NODE_STAGE_MAX], arg[NODE_STAGE_MAX + 128];
	const int fd = node_stage_file(c, "play", path);
	if (fd < 0) return fail(c, FZN_RPC_ERR_STORAGE_IO, "could not stage the slice");
	close(fd);
	unlink(path); /* the name kept: fuzznetd refuses to write over a file */
	const int arg_len = snprintf(arg, sizeof arg, "file %s %llu %llu %s", hex,
	                             (unsigned long long)offset, (unsigned long long)len, path);
	const char *rest = NULL;
	size_t rest_len = 0;
	int rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc == FZN_RPC_ERR_STORAGE_IO && strstr(c->error, "not reached")) {
		unlink(path);
		c->error[0] = '\0';
		c->error_code = 0;
		*reached = 0;
		return FZN_RPC_OK;
	}
	if (rc == FZN_RPC_OK) {
		FILE *f = fopen(path, "rb");
		*got = f ? fread(data, 1, (size_t)len, f) : 0;
		if (f) fclose(f);
		if (*got != len) rc = fail(c, FZN_RPC_ERR_STORAGE_IO, "the slice did not read back");
	}
	unlink(path);
	return rc;
}

/*
 * A node does not say how far a file is contiguous, only how many leaves are
 * here, and a read of a range that has not arrived is refused. So `playable`
 * for a file still arriving is the share of it held, when a byte at that
 * point can be read: a fetch runs lowest leaves first, so that is the
 * prefix. Otherwise what this call's read proved. Under-reporting costs a
 * progress figure; the reads themselves are what a player trusts, and an
 * underrun still answers one that outruns it.
 */
static int node_library_play(fzn_rpc_t *c, const uint8_t root[32], uint64_t offset, uint16_t want,
                             fzn_rpc_library_play_resp_t *out) {
	memset(out, 0, sizeof(*out));
	if (want > FZN_RPC_LIBRARY_PLAY_MAX_SLICE) return encode_failed(c);
	/* On the stack, not static: a player reads this from its decoding
	 * thread while the window reads the same call on its own. */
	fzn_rpc_blob_status_resp_t st;
	int rc = node_file_status(c, root, &st);
	if (rc != FZN_RPC_OK) return rc;
	/* NONE OF IT HERE, sec 1153: said as what to do, not as "not in the
	 * library" of a file the library lists -- and only of one it lists
	 * (sec 1195, fuzzypickles' inbox 20261117T0133Z): a root nobody has
	 * catalogued is still not in the library, and nobody can fetch it. */
	if (!st.known) {
		fzn_rpc_library_show_resp_t *shown = malloc(sizeof(*shown));
		if (!shown) return fail(c, FZN_RPC_ERR_STORAGE_IO, "out of memory reading the library");
		rc = fzn_rpc_library_show(c, root, shown);
		free(shown);
		if (rc == FZN_RPC_OK) return fail(c, FZN_RPC_ERR_NOT_FETCHED, fzn_rpc_err_str(FZN_RPC_ERR_NOT_FETCHED));
		/* No answer is said as no answer; any refusal of the file is that
		 * it is not in the library. */
		return c->answered ? fail(c, FZN_RPC_ERR_STORAGE_IO, "not in the library") : rc;
	}
	out->size = st.byte_len;
	out->complete = st.complete;
	out->playable = st.complete ? st.byte_len : 0;
	char hex[65];
	fzn_hex_encode(root, 32, hex);
	int reached = 1;
	if (offset < st.byte_len && want) {
		const uint64_t len = st.byte_len - offset < want ? st.byte_len - offset : want;
		rc = node_read_range(c, hex, offset, len, out->data, &out->data_len, &reached);
		if (rc != FZN_RPC_OK) return rc;
		out->underrun = !reached;
		if (!st.complete && reached) out->playable = offset + len;
	}
	if (!st.complete && st.leaf_count && st.leaves_held) {
		const uint64_t share = st.byte_len / st.leaf_count * st.leaves_held;
		if (share > out->playable) {
			uint8_t byte;
			size_t got = 0;
			rc = node_read_range(c, hex, share - 1, 1, &byte, &got, &reached);
			if (rc != FZN_RPC_OK) return rc;
			if (reached) out->playable = share;
		}
	}
	return FZN_RPC_OK;
}

/* A GROUP'S NOTEBOOK on fuzznetd (sec 283): fuzznet keeps no group tree. A
 * note shared to a group lands in the sharing member's tree, so the
 * notebook is the trees `list sharer` names under that group -- KIND
 * `group`, NAME `@GROUP` by this host's name for it, found from the clients'
 * chat_id through `list group`'s id. A sharer in several groups is named by
 * the first group held (fuzznet sec 640), so it is under that one alone. */
#define NODE_GROUP_SHARERS_MAX 32
static int node_group_sharers_at(fzn_rpc_t *c, const char *want,
                                 uint8_t keys[NODE_GROUP_SHARERS_MAX][32], size_t *n);

static int node_group_sharers(fzn_rpc_t *c, const uint8_t chat_id[32],
                              uint8_t keys[NODE_GROUP_SHARERS_MAX][32], size_t *n) {
	*n = 0;
	static fzn_rpc_group_list_resp_t rows;
	int rc = node_group_list(c, &rows);
	char want[2 + FZN_RPC_PEER_NAME_MAX + 1] = "";
	for (size_t i = 0; rc == FZN_RPC_OK && i < rows.count; i++)
		if (memcmp(rows.entries[i].chat_id, chat_id, 32) == 0)
			snprintf(want, sizeof want, "@%.*s", (int)rows.entries[i].name_len,
			         rows.entries[i].name);
	if (rc != FZN_RPC_OK) return rc;
	if (!want[0]) return fail(c, FZN_RPC_ERR_STORAGE_IO, "no such group here");
	return node_group_sharers_at(c, want, keys, n);
}

/* The same for a group named `want`, `@NAME`: a caller that has the listing
 * already, as one walking every group does, would otherwise read it again
 * for each -- groups squared, 600000 requests a keypress at 3000. */
static int node_group_sharers_at(fzn_rpc_t *c, const char *want,
                                 uint8_t keys[NODE_GROUP_SHARERS_MAX][32], size_t *n) {
	*n = 0;
	int rc;
	size_t from = 0;
	{
		/* IN BINARY FIRST, sec 2002: the group's members in one request. */
		int text = 0;
		rc = sharers_binary(c, want + 1, strlen(want + 1), keys, NULL, NULL, NODE_GROUP_SHARERS_MAX, n, &text);
		if (!text) return rc;
		*n = 0;
	}
	for (unsigned page = 0; page <= 4096u; page++) {
		/* `list sharer @GROUP [FROM]` (fuzznet sec 837): every held sharer
		 * who is a member of the group, contacts included. The plain list
		 * gives a contact's tree as KIND `contact`, so a member who was also
		 * a contact -- the ordinary case -- was looked for as `group` and
		 * never found, and the group's notebook read as empty. */
		char arg[16 + sizeof want + 24];
		const int arg_len = snprintf(arg, sizeof arg, "sharer %s %zu", want, from);
		const char *rest = NULL;
		size_t rest_len = 0;
		rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		size_t at = 0, total = 0, start = 0, listed = 0;
		if (!node_number(rest, rest_len, &at, &total) || !node_number(rest, rest_len, &at, &start) ||
		    start != from)
			return unreadable(c);
		while (at < rest_len) {
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			const char *q = rest + at, *stop = rest + end, *f, *kind, *name;
			size_t f_len, kind_len, name_len;
			at = end < rest_len ? end + 1 : end;
			listed++;
			uint8_t key[32];
			if (!node_field(&q, stop, &f, &f_len) || !node_key(f, f_len, key) ||
			    !node_field(&q, stop, &kind, &kind_len) || !node_field(&q, stop, &name, &name_len))
				return unreadable(c);
			(void)kind, (void)kind_len, (void)name, (void)name_len;
			if (*n < NODE_GROUP_SHARERS_MAX) memcpy(keys[(*n)++], key, 32);
		}
		from += listed;
		if (!listed || from >= total) break;
	}
	return FZN_RPC_OK;
}

/* The notebook's listing: the top is every sharer's roots together; below
 * it, a note is in one sharer's tree, and the others answer that they hold
 * no such note -- so a listing any sharer gave is the answer, and the last
 * refusal only when none did. */
static int node_group_notes_list(fzn_rpc_t *c, const uint8_t chat_id[32], const uint8_t parent[32],
                                 fzn_rpc_notes_list_resp_t *out) {
	uint8_t keys[NODE_GROUP_SHARERS_MAX][32];
	size_t n = 0;
	int rc = node_group_sharers(c, chat_id, keys, &n);
	out->count = 0;
	out->truncated = 0;
	if (rc != FZN_RPC_OK) return rc;
	static fzn_rpc_notes_list_resp_t one_held;
	fzn_rpc_notes_list_resp_t *one = &one_held;
	int any = 0, last = FZN_RPC_OK;
	char why[sizeof(c->error)] = "";
	for (size_t i = 0; i < n; i++) {
		last = node_shared_notes(c, keys[i], parent, one);
		if (last != FZN_RPC_OK) {
			snprintf(why, sizeof why, "%s", c->error);
			continue;
		}
		any = 1;
		for (size_t k = 0; k < one->count; k++) {
			rc = room_for(c, &out->entries, &out->room, out->count + 1, sizeof *out->entries);
			if (rc != FZN_RPC_OK) return rc;
			out->entries[out->count] = one->entries[k];
			out->entries[out->count].order = out->count;
			out->count++;
		}
		out->truncated |= one->truncated;
	}
	if (any || !n) {
		c->error[0] = '\0';
		c->error_code = 0;
		return FZN_RPC_OK;
	}
	return fail(c, last, why);
}

int fzn_rpc_group_notebook_held(fzn_rpc_t *c, const char *group, size_t group_len, int *held) {
	*held = 0;
	if (!group_len || group_len > FZN_RPC_PEER_NAME_MAX) return encode_failed(c);
	char want[2 + FZN_RPC_PEER_NAME_MAX + 1];
	snprintf(want, sizeof want, "@%.*s", (int)group_len, group);
	uint8_t keys[NODE_GROUP_SHARERS_MAX][32];
	size_t n = 0;
	const int rc = node_group_sharers_at(c, want, keys, &n);
	if (rc != FZN_RPC_OK) return rc;
	static fzn_rpc_notes_list_resp_t one;
	const uint8_t top[32] = {0};
	for (size_t i = 0; i < n && !*held; i++) {
		if (node_shared_notes(c, keys[i], top, &one) == FZN_RPC_OK && one.count) *held = 1;
	}
	c->error[0] = '\0';
	c->error_code = 0;
	return FZN_RPC_OK;
}

static int notes_show_binary(fzn_rpc_t *c, const uint8_t *sharer, const uint8_t id[32], int row,
                             fzn_rpc_notes_show_resp_t *out, int *text);

/* A note in the notebook: in whichever sharer's tree holds it. */
static int node_group_notes_show(fzn_rpc_t *c, const uint8_t chat_id[32], const uint8_t id[32],
                                 fzn_rpc_notes_show_resp_t *out) {
	uint8_t keys[NODE_GROUP_SHARERS_MAX][32];
	size_t n = 0;
	int rc = node_group_sharers(c, chat_id, keys, &n);
	if (rc != FZN_RPC_OK) return rc;
	rc = fail(c, FZN_RPC_ERR_STORAGE_IO, "no such note in the group's notebook");
	for (size_t i = 0; i < n; i++) {
		char tree[80];
		int text = 0;
		rc = notes_show_binary(c, keys[i], id, -1, out, &text);
		if (text) {
			node_shared_tree(keys[i], tree);
			rc = node_notes_show(c, tree, id, out);
		}
		if (rc == FZN_RPC_OK) return FZN_RPC_OK;
	}
	return rc;
}

/* `identity_generate` and `host_create` on fuzznetd: fuzznetd makes this
 * device's identity the first time it starts on a store, a device that has
 * never joined being its own estate's root (fuzznet sec 409), so a running
 * one always has both. Each answers as the clients expect a second generate --
 * refused as existing -- once `get identity` has shown it there, and says
 * why. (`fuzznetd --new-root` is a separate recovery root, sec 403, and no
 * part of this.) */
/* THIS HOST'S IDENTITY IN BINARY, sec 2002: one row of the op `want`,
 * kept whole in `msg`, then a STATUS. */
struct identity_answer {
	unsigned want;
	uint8_t msg[FZN_LOCAL_BINARY_MAX];
	size_t len;
	int rows, bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void identity_each(void *ctx, const uint8_t *msg, size_t len) {
	struct identity_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->rows || a->status_seen || len > sizeof a->msg
	    || fzn_identity_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_identity_local_message_validate(v) != SITU_OK || (unsigned)fzn_identity_local_message_op_get(v) != a->want) {
		a->bad = 1;
		return;
	}
	memcpy(a->msg, msg, len);
	a->len = len;
	a->rows = 1;
}

/* ASK `req` and read its one row into `*v` (its bytes `a`'s): FZN_RPC_OK
 * and `*text` 0 when answered, `*text` 1 when the node reads none. */
static int identity_ask(fzn_rpc_t *c, const uint8_t *req, size_t req_len, unsigned want, struct identity_answer *a,
                        situ_view_t *v, int *text) {
	situ_msg_t m;
	memset(a, 0, sizeof *a);
	a->want = want;
	const int rc = fzn_rpc_binary(c, req, req_len, identity_each, a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a->bad || !a->status_seen) return unreadable(c); /* the answer cut short */
	if (a->code != FZN_STATUS_OK)
		return fail(c, a->code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a->why[0] ? a->why : "the node refused it");
	situ_msg_init(&m, a->msg, (uint32_t)a->len);
	if (!a->rows || fzn_identity_local_message_view(&m, 0u, (uint32_t)a->len, v) != SITU_OK) return unreadable(c);
	return FZN_RPC_OK;
}

/* `get identity` in binary: this host's key and its user's, either NULL
 * where not wanted -- the one way any call here asks it (secs 2001, 2002). */
static int identity_binary(fzn_rpc_t *c, uint8_t host[32], uint8_t root[32], int *text) {
	static const uint8_t ask[] = { FZN_CMD_IDENTITY, FZN_IDENTITY_LOCAL_OP_IDENTITY };
	static struct identity_answer a;
	situ_view_t v, b;
	const int rc = identity_ask(c, ask, sizeof ask, FZN_IDENTITY_LOCAL_OP_IDENTITY_ROW, &a, &v, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (fzn_identity_local_message_body_identity_row_view(v, &b) != SITU_OK) return unreadable(c);
	if (host) memcpy(host, fzn_identity_local_identity_row_host_ptr(b), 32);
	if (root) memcpy(root, fzn_identity_local_identity_row_root_ptr(b), 32);
	return FZN_RPC_OK;
}

/* `get prekey` in binary: the signed record, raw. */
static int prekey_binary(fzn_rpc_t *c, uint8_t record[FZN_RPC_PREKEY_RECORD_LEN], int *text) {
	static const uint8_t ask[] = { FZN_CMD_IDENTITY, FZN_IDENTITY_LOCAL_OP_PREKEY };
	static struct identity_answer a;
	situ_view_t v, b;
	const int rc = identity_ask(c, ask, sizeof ask, FZN_IDENTITY_LOCAL_OP_PREKEY_ROW, &a, &v, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (fzn_identity_local_message_body_prekey_row_view(v, &b) != SITU_OK) return unreadable(c);
	memcpy(record, fzn_identity_local_prekey_row_record_ptr(b), FZN_RPC_PREKEY_RECORD_LEN);
	return FZN_RPC_OK;
}

_Static_assert(FZN_RPC_PREKEY_RECORD_LEN == 138, "a prekey record is the identity schema's 138 bytes");

/* A JOIN APPROVED in binary, `add peer RECORD delegable`: the card's text. */
static int approve_binary(fzn_rpc_t *c, const uint8_t record[FZN_RPC_PREKEY_RECORD_LEN], char *card, size_t cap,
                          size_t *card_len, int *text) {
	static struct identity_answer a;
	uint8_t req[2 + FZN_RPC_PREKEY_RECORD_LEN] = { FZN_CMD_IDENTITY, FZN_IDENTITY_LOCAL_OP_APPROVE };
	situ_view_t v, b;
	*card_len = 0;
	memcpy(req + 2, record, FZN_RPC_PREKEY_RECORD_LEN);
	const int rc = identity_ask(c, req, sizeof req, FZN_IDENTITY_LOCAL_OP_APPROVE_ROW, &a, &v, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (fzn_identity_local_message_body_approve_row_view(v, &b) != SITU_OK
	    || fzn_identity_local_approve_row_card_len(b) >= cap)
		return unreadable(c);
	*card_len = fzn_identity_local_approve_row_card_len(b);
	memcpy(card, fzn_identity_local_approve_row_card_ptr(b), *card_len);
	card[*card_len] = '\0';
	return FZN_RPC_OK;
}

/* A COUNT OF FILES answered `want`, for a reset or a backup. */
static int identity_files_binary(fzn_rpc_t *c, const uint8_t *req, size_t req_len, unsigned want, uint64_t *files,
                                 int *text) {
	static struct identity_answer a;
	situ_view_t v, b;
	const int rc = identity_ask(c, req, req_len, want, &a, &v, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if ((want == FZN_IDENTITY_LOCAL_OP_RESET_ROW ? fzn_identity_local_message_body_reset_row_view(v, &b)
	                                             : fzn_identity_local_message_body_backup_row_view(v, &b))
	    != SITU_OK)
		return unreadable(c);
	*files = fzn_identity_local_files_row_count_get(b);
	return FZN_RPC_OK;
}

static int node_identity_exists(fzn_rpc_t *c, int code, const char *what) {
	uint8_t host[32], root[32];
	int text = 0;
	const int brc = identity_binary(c, host, root, &text);
	if (!text && brc != FZN_RPC_OK) return brc;
	if (text) {
		const char *rest = NULL;
		size_t rest_len = 0;
		const int rc = fzn_rpc_node(c, "get", "identity", 8, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (rest_len != 129) return unreadable(c);
	}
	char why[160];
	snprintf(why, sizeof why, "this node's %s was made when the node first started", what);
	return fail(c, code, why);
}

/* This node's siblings on fuzznetd (sec 284): `list sibling [FROM]`, fuzznet
 * sec 638's answer to the clients' sibling list, `ok TOTAL FROM KEY,WHERE,PAIRED,
 * HEARD ...` -- every other host of this estate this node knows, WHERE `-`
 * for nowhere. fuzznet names no sibling, so one is named here by the first
 * eight bytes of its key in hex; the clients' name fits it, and `sibling_remove`
 * resolves it back to the one key it begins. */
static int node_siblings_each(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_sibling_entry_t *e),
                              void *ctx) {
	size_t from = 0;
	for (unsigned page = 0; page <= 4096u; page++) {
		char arg[32];
		const int arg_len = snprintf(arg, sizeof arg, "sibling %zu", from);
		const char *rest = NULL;
		size_t rest_len = 0;
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		size_t at = 0, total = 0, start = 0, listed = 0;
		if (!node_number(rest, rest_len, &at, &total) || !node_number(rest, rest_len, &at, &start) ||
		    start != from)
			return unreadable(c);
		while (at < rest_len) {
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			const char *q = rest + at, *stop = rest + end, *f, *where, *paired;
			size_t f_len, where_len, paired_len;
			at = end < rest_len ? end + 1 : end;
			listed++;
			uint8_t key[32];
			if (!node_field(&q, stop, &f, &f_len) || !node_key(f, f_len, key) ||
			    !node_field(&q, stop, &where, &where_len) ||
			    !node_field(&q, stop, &paired, &paired_len) || !node_field(&q, stop, &f, &f_len))
				return unreadable(c);
			/* KEY,WHERE,PAIRED,HEARD[,NAME]: the device's own `host/name`
			 * since fuzznet's sec 847, escaped, or `-`. */
			const char *named = NULL;
			size_t named_len = 0;
			if (q <= stop && !node_field(&q, stop, &named, &named_len)) return unreadable(c);
			fzn_rpc_sibling_entry_t one, *const e = &one;
			memset(e, 0, sizeof *e);
			memcpy(e->host_pubkey, key, 32);
			size_t got = 0;
			int cut = 0;
			if (named && !(named_len == 1 && named[0] == '-') &&
			    node_unescape(named, named_len, e->name, sizeof e->name - 1, &got, &cut) && got) {
				e->name_len = got;
			} else {
				/* No name given: the key's first sixteen, as before. */
				char hex[65];
				fzn_hex_encode(key, 32, hex);
				memcpy(e->name, hex, 16);
				e->name_len = 16;
			}
			if (!(where_len == 1 && where[0] == '-') && where_len < sizeof e->address) {
				memcpy(e->address, where, where_len);
				e->address_len = where_len;
			}
			/* PAIRED, as the node judged it at this listing (sec 1124): a
			 * pairing either way, `paired`, else `unpaired`. It was read and
			 * dropped, and every host listed as valid. */
			e->valid = paired_len == 6 && memcmp(paired, "paired", 6) == 0;
			/* OR `unlinked`, sec 1595: sent nothing from this node; or `out`
			 * of the estate, sec 1980. */
			e->unlinked = paired_len == 8 && memcmp(paired, "unlinked", 8) == 0;
			e->out = paired_len == 3 && memcmp(paired, "out", 3) == 0;
			each(ctx, e);
		}
		from += listed;
		if (!listed || from >= total) break;
	}
	return FZN_RPC_OK;
}

/* The one sibling `name` names, as 64 hex in `hex`: by the device's NAME,
 * as the Hosts tab and fzp host-list show it since fuzznet sec 847, or by
 * sixteen or more of its key's hex digits. Two callers took the key prefix
 * alone, so once a node's devices were shown by name, Unlink and Set
 * address on a shown row answered "no such sibling". */
static int sibling_link(fzn_rpc_t *c, int unlink, const uint8_t host_pubkey[32]);

struct sibling_named {
	const char *name;
	size_t name_len, found;
	uint8_t key[32];
};

static void sibling_named_each(void *ctx, const fzn_rpc_sibling_entry_t *e) {
	struct sibling_named *s = ctx;
	char key_hex[65];
	fzn_hex_encode(e->host_pubkey, 32, key_hex);
	const int by_name = e->name_len == s->name_len && memcmp(e->name, s->name, s->name_len) == 0;
	const int by_key = s->name_len >= 16 && memcmp(key_hex, s->name, s->name_len) == 0;
	if (by_name || by_key) {
		s->found++;
		memcpy(s->key, e->host_pubkey, 32);
	}
}

static int node_sibling_named(fzn_rpc_t *c, const char *name, size_t name_len, char hex[65]) {
	if (!name_len || name_len > 64) return node_unasked(c, FZN_RPC_ERR_NO_PEER, "no such sibling");
	/* EVERY SIBLING, however many (sec 1825); in binary where read, sec 1192. */
	struct sibling_named s = { name, name_len, 0, { 0 } };
	const int rc = fzn_rpc_siblings_each(c, sibling_named_each, &s);
	const size_t found = s.found;
	if (rc == FZN_RPC_OK && found == 1) fzn_hex_encode(s.key, 32, hex);
	if (rc != FZN_RPC_OK) return rc;
	if (found != 1)
		return fail(c, FZN_RPC_ERR_NO_PEER, found ? "that names more than one sibling" : "no such sibling");
	return FZN_RPC_OK;
}

/* THE SIBLING `name` NAMES, UNLINKED, sec 1595: `remove sibling KEY`. It was
 * `remove peer KEY`, which dropped the host's grant to this node -- what it
 * may do here, not what it is sent -- and the next round's pairing pass
 * paired it again, so fzp's `host-remove` said "nothing more is replicated
 * to it" of a host that was sent everything. */
static int node_sibling_remove(fzn_rpc_t *c, const char *name, size_t name_len) {
	char hex[65];
	uint8_t key[32];
	const int rc = node_sibling_named(c, name, name_len, hex);
	if (rc != FZN_RPC_OK) return rc;
	if (fzn_hex_decode(hex, key, sizeof key) != 0) return unreadable(c);
	return sibling_link(c, 1, key);
}

/* AND LINKED AGAIN, by name. */
static int node_sibling_relink(fzn_rpc_t *c, const char *name, size_t name_len) {
	char hex[65];
	uint8_t key[32];
	const int rc = node_sibling_named(c, name, name_len, hex);
	if (rc != FZN_RPC_OK) return rc;
	if (fzn_hex_decode(hex, key, sizeof key) != 0) return unreadable(c);
	return sibling_link(c, 0, key);
}

/* `lan_discover` on fuzznetd (sec 284): `fetch lan`, fuzznet sec 624, sends
 * the probes and says so -- `ok SENT ADDRESS`, or `ok 0 - WHY` when none
 * could go -- which is the clients' `probed`. Who answered is `get lan` (sec 659):
 * `ok N KEY,HOST,PORT,AT ...`, the hellos heard from local-scope addresses
 * since the last probe, AT in seconds -- only peers this host knows, since
 * nobody else answers a probe. */
static int node_lan_discover(fzn_rpc_t *c, int probe, fzn_rpc_lan_discover_resp_t *out) {
	memset(out, 0, sizeof(*out));
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, sent = 0, n = 0;
	int rc;
	if (probe) {
		rc = fzn_rpc_node(c, "fetch", "lan", 3, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &sent) || at >= rest_len) return unreadable(c);
		out->probed = sent > 0;
	}
	rc = fzn_rpc_node(c, "get", "lan", 3, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	at = 0;
	if (!node_number(rest, rest_len, &at, &n)) return unreadable(c);
	size_t seen = 0;
	while (at < rest_len) {
		size_t end = at;
		while (end < rest_len && rest[end] != ' ') end++;
		const char *q = rest + at, *stop = rest + end, *f, *host;
		size_t f_len, host_len;
		at = end < rest_len ? end + 1 : end;
		seen++;
		uint8_t key[32];
		uint64_t port = 0, when = 0;
		if (!node_field(&q, stop, &f, &f_len) || !node_key(f, f_len, key) ||
		    !node_field(&q, stop, &host, &host_len) || !host_len ||
		    !node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &port) || port > 65535 ||
		    !node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &when))
			return unreadable(c);
		if (out->count >= FZN_RPC_LAN_DISCOVER_LIST_MAX) continue;
		fzn_rpc_lan_seen_entry_t *e = &out->entries[out->count];
		memcpy(e->host_pubkey, key, 32);
		const int w = snprintf(e->address, sizeof e->address, "%.*s:%llu", (int)host_len, host,
		                       (unsigned long long)port);
		if (w < 0 || (size_t)w >= sizeof e->address) return unreadable(c);
		e->address_len = (size_t)w;
		e->seen_at = when;
		out->count++;
	}
	return seen == n ? FZN_RPC_OK : unreadable(c);
}

/* `delivery_list` on fuzznetd (sec 284): the clients' list is what is still owed
 * -- this host's lines to a contact not yet settled -- so it is `list
 * message`, every page, its `out` lines to a contact whose state is not
 * `settled`: `delivered` is the clients' delivered, and `-`, `handed-over` and
 * `not-delivered` are not yet. The commitment is the line's id and the
 * first send its send time; fuzznetd counts no attempts. A group's lines
 * are not the clients' outbox and are left out. fuzznet's walk reaches its newest
 * FZN_MESSAGES_WALK_MAX (4096) lines, so a line owed from before those is
 * not seen. */
static int node_delivery_list(fzn_rpc_t *c, fzn_rpc_delivery_list_resp_t *out) {
	memset(out, 0, sizeof(*out));
	size_t from = 0;
	for (unsigned page = 0; page <= 4096u; page++) {
		char arg[32];
		const int arg_len = snprintf(arg, sizeof arg, "message %zu", from);
		const char *rest = NULL;
		size_t rest_len = 0;
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		size_t at = 0, start = 0, shown = 0, more = 0, listed = 0;
		if (!node_number(rest, rest_len, &at, &start) || !node_number(rest, rest_len, &at, &shown) ||
		    !node_number(rest, rest_len, &at, &more) || start != from || more > 1)
			return unreadable(c);
		while (at < rest_len) {
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			fzn_rpc_inbox_entry_t line;
			const char *state = NULL;
			size_t state_len = 0;
			const int kind = node_line(rest + at, end - at, &line, NULL, &state, &state_len);
			at = end < rest_len ? end + 1 : end;
			listed++;
			if (!kind) return unreadable(c);
			if (kind != 1 || !line.outgoing || (state_len == 7 && memcmp(state, "settled", 7) == 0))
				continue;
			if (out->count >= FZN_RPC_DELIVERY_LIST_MAX) continue;
			fzn_rpc_delivery_entry_t *d = &out->entries[out->count++];
			memcpy(d->commitment, line.commitment, 16);
			memcpy(d->peer_name, line.sender_name, line.sender_name_len);
			d->peer_name_len = line.sender_name_len;
			d->delivered = state_len == 9 && memcmp(state, "delivered", 9) == 0;
			d->first_sent = line.stime;
		}
		if (listed != shown) return unreadable(c);
		from += shown;
		if (!more || !shown) break;
	}
	return FZN_RPC_OK;
}

/* Capabilities on fuzznetd (sec 284). fuzznet grants per capability, not by
 * a type: of the clients' six, ADMIN is `grant admin KEY`, answered with the
 * chain as `h<HOP> ...`, and kept on the grantee by `set admin CHAIN|PATH`
 * (fuzznet sec 658), which then starts that daemon again in place. The
 * chain travels as its text in `chain_blob`, as a card does. The other five
 * -- host-manage, store, relay, send, peer-manage -- have no fuzznet grant
 * and are refused, never made as some other; and fuzznet's grants take no
 * expiry, so a grant asked to end is refused rather than made for ever. */
/* AN ADMIN CHAIN IN BINARY, sec 1310: the granted row, then a STATUS; the
 * hops written into `chain_blob` as `hHEX hHEX ...`. */
struct grant_answer {
	fzn_rpc_cap_grant_resp_t *out;
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void grant_each(void *ctx, const uint8_t *msg, size_t len) {
	struct grant_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || a->out->chain_blob_len || len > UINT32_MAX ||
	    fzn_members_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK ||
	    fzn_members_local_message_validate(v) != SITU_OK ||
	    fzn_members_local_message_op_get(v) != FZN_MEMBERS_LOCAL_OP_GRANTED ||
	    fzn_members_local_message_body_granted_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	const uint8_t *chain = fzn_members_local_granted_row_chain_ptr(b);
	const size_t n = fzn_members_local_granted_row_chain_len_get(b), hop = 179;
	size_t at = 0;
	if (n % hop) {
		a->bad = 1;
		return;
	}
	for (size_t i = 0; i < n / hop; i++) {
		if (at + 2 + 2 * hop > sizeof a->out->chain_blob) {
			a->bad = 1;
			return;
		}
		if (i) a->out->chain_blob[at++] = ' ';
		a->out->chain_blob[at++] = 'h';
		fzn_hex_encode(chain + i * hop, hop, (char *)a->out->chain_blob + at);
		at += 2 * hop;
	}
	a->out->chain_blob_len = at;
}

static int node_cap_grant(fzn_rpc_t *c, fzn_rpc_capability_type_t type, const uint8_t grantee[32],
                          uint64_t expires, fzn_rpc_cap_grant_resp_t *out) {
	memset(out, 0, sizeof(*out));
	if (type != FZN_RPC_CAP_ADMIN)
		return node_unasked(c, FZN_RPC_ERR_UNKNOWN_MSG_TYPE, "the node grants no such capability");
	if (expires)
		return node_unasked(c, FZN_RPC_ERR_UNKNOWN_MSG_TYPE,
		                    "the node's grants do not expire, so one asked to end is not made");
	/* IN BINARY FIRST, sec 1310: the chain as its hops' bytes, written back
	 * here in the `h` form `set admin CHAIN` takes, as the verb answered it. */
	{
		uint8_t req[2 + 32];
		struct grant_answer a;
		int text = 0;
		req[0] = FZN_CMD_MEMBERS;
		req[1] = FZN_MEMBERS_LOCAL_OP_GRANT;
		memcpy(req + 2, grantee, 32);
		memset(&a, 0, sizeof a);
		a.out = out;
		const int brc = fzn_rpc_binary(c, req, sizeof req, grant_each, &a, &text);
		if (!text) {
			if (brc != FZN_RPC_OK) return brc;
			if (!a.status_seen || a.bad) return unreadable(c); /* a grant's answer cut short */
			if (a.code != FZN_STATUS_OK)
				return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
				            a.why[0] ? a.why : "the node refused it");
			return out->chain_blob_len ? FZN_RPC_OK : unreadable(c);
		}
	}
	char hex[65], arg[16 + 64 + 1];
	fzn_hex_encode(grantee, 32, hex);
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc =
	    fzn_rpc_node(c, "grant", arg, (size_t)snprintf(arg, sizeof arg, "admin %s", hex), &rest,
	                  &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!rest_len || rest[0] != 'h' || rest_len > sizeof(out->chain_blob)) return unreadable(c);
	memcpy(out->chain_blob, rest, rest_len);
	out->chain_blob_len = rest_len;
	return FZN_RPC_OK;
}

/* `set admin CHAIN`, or by a staged file when the chain passes the line. */
static int node_cap_install(fzn_rpc_t *c, fzn_rpc_capability_type_t type, const uint8_t *chain,
                            size_t chain_len) {
	if (type != FZN_RPC_CAP_ADMIN)
		return node_unasked(c, FZN_RPC_ERR_UNKNOWN_MSG_TYPE,
		                    "the node keeps no such chain: its other grants arrive by the journal");
	if (!chain_len || chain[0] != 'h' || memchr(chain, '\n', chain_len) ||
	    memchr(chain, '\0', chain_len))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "that is not a fuzznet admin chain (h<HOP> ...)");
	char arg[FZN_REQUEST_MAX], path[NODE_STAGE_MAX] = "";
	int arg_len = snprintf(arg, sizeof arg, "admin %.*s", (int)chain_len, (const char *)chain);
	if (arg_len < 0 || (size_t)arg_len > FZN_REQUEST_MAX - 5u) {
		const int fd = node_stage_file(c, "chain", path);
		if (fd < 0) return node_unasked(c, FZN_RPC_ERR_STORAGE_IO, "could not stage the chain for the node");
		const int wrote = write(fd, chain, chain_len) == (ssize_t)chain_len;
		close(fd);
		if (!wrote) {
			unlink(path);
			return node_unasked(c, FZN_RPC_ERR_STORAGE_IO, "could not stage the chain for the node");
		}
		arg_len = snprintf(arg, sizeof arg, "admin %s", path);
	}
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "set", arg, (size_t)arg_len, &rest, &rest_len);
	if (path[0]) unlink(path);
	/* Kept, and fuzznetd starts again in place to act with it. */
	if (rc == FZN_RPC_OK) node_wait_serving(c);
	return rc;
}

/* Location on fuzznetd (sec 284): the stream `location`, fuzznet sec 632.
 * Sharing is a grant of a level, and fuzznet's levels are the clients' precisions
 * in the clients' order -- 0 exact, 1 about a kilometre, 2 about ten -- each a
 * rendition the writer puts in the record. A grant is the user's, an estate
 * setting carried to every host (fuzznet sec 660, sec 103's rule): `ok`
 * when it became the user's, `ok host` when this host may not set the
 * estate's settings and it holds for this host's own stream alone --
 * `reaches_siblings`, which must not say a withdrawal travelled that did
 * not (control.h). */
static int node_location_share(fzn_rpc_t *c, const char *peer, size_t peer_len, int enable,
                               uint8_t precision, int *reaches_siblings) {
	if (reaches_siblings) *reaches_siblings = 0;
	if (!peer_len || !node_who_fits(peer_len) || node_stray_space(peer, peer_len) ||
	    precision > FZN_RPC_LOCATION_PRECISION_MAX)
		return encode_failed(c);
	char arg[64 + NODE_WORD_MAX];
	const int arg_len = enable ? snprintf(arg, sizeof arg, "stream location %s %u", node_who_word(peer, peer_len),
	                                      (unsigned)precision)
	                           : snprintf(arg, sizeof arg, "stream location %s", node_who_word(peer, peer_len));
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, enable ? "grant" : "revoke", arg, (size_t)arg_len, &rest,
	                             &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len == 4 && memcmp(rest, "host", 4) == 0) return FZN_RPC_OK; /* this host's alone */
	if (rest_len) return unreadable(c);
	if (reaches_siblings) *reaches_siblings = 1;
	return FZN_RPC_OK;
}

/* `fetch stream location WHO`: asked at once of WHO's hosts; what they
 * answer is read later, as the clients' fetch is. */
static int node_location_fetch(fzn_rpc_t *c, const char *target, size_t target_len) {
	if (!target_len || !node_who_fits(target_len) || node_stray_space(target, target_len))
		return encode_failed(c);
	char arg[64 + NODE_WORD_MAX];
	return node_ack(c, "fetch", arg,
	                snprintf(arg, sizeof arg, "stream location %s", node_who_word(target, target_len)));
}

/* A file fetched through fuzznetd (sec 284): `fetch file REF`, the whole
 * reference -- root, key and length -- since a file is fetched as what it
 * is, from whoever holds it, and the clients' address is not taken. By a root
 * alone, fuzznetd uses the reference it holds for it (fuzznet sec 634: one
 * a sibling handed on), and holding none answers its usage, said here as
 * what is missing. fuzznetd keeps no transfer id; the fetch's progress is
 * `blob_status`'s. */
static int file_fetch_binary(fzn_rpc_t *c, const uint8_t root[32], const uint8_t *key, uint64_t size, int *text);

static int node_file_fetch(fzn_rpc_t *c, const uint8_t root[32], const uint8_t *key,
                           uint64_t size, fzn_rpc_blob_fetch_resp_t *out) {
	memset(out, 0, sizeof(*out));
	{
		/* IN BINARY, sec 2000; a root with no reference held is malformed,
		 * and the verb asked says so in its words. */
		int text = 0;
		const int rc = file_fetch_binary(c, root, key, size, &text);
		if (!text) return rc;
	}
	char hex[65], arg[16 + 144 + 1];
	fzn_hex_encode(root, 32, hex);
	int arg_len;
	if (key) {
		char key_hex[65];
		fzn_hex_encode(key, 32, key_hex);
		arg_len = snprintf(arg, sizeof arg, "file %s%s%016llx", hex, key_hex,
		                   (unsigned long long)size);
	} else {
		arg_len = snprintf(arg, sizeof arg, "file %s", hex);
	}
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "fetch", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc == FZN_RPC_ERR_MALFORMED && !key)
		return fail(c, FZN_RPC_ERR_MALFORMED,
		            "the node holds no reference for that file: fetch it by its whole reference");
	return rc;
}

/* fuzznet sec 638's reports. A capability's name maps onto the clients' admin, and
 * fuzznet's member, share and retention onto the node types capability.h
 * keeps for them. The listings used to carry admin's rows alone (step 3r),
 * which left out member, the capability a joined device lives on, so a
 * device that had joined listed only `admin INVALID`. A name this build does
 * not know is still left out, since nothing could say what it is. */
static int node_cap_type(const char *name, size_t len, fzn_rpc_capability_type_t *out) {
	static const struct {
		const char *name;
		fzn_rpc_capability_type_t type;
	} names[] = {{"admin", FZN_RPC_CAP_ADMIN},
	             {"member", FZN_RPC_CAP_NODE_MEMBER},
	             {"share", FZN_RPC_CAP_NODE_SHARE},
	             {"retention", FZN_RPC_CAP_NODE_RETENTION}};
	for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
		if (strlen(names[i].name) == len && memcmp(names[i].name, name, len) == 0) {
			*out = names[i].type;
			return 1;
		}
	}
	return 0;
}

/* `list capability`: `ok N NAME,HOLDS,HOPS,EXPIRES ...`, HOLDS verified as
 * answered -- neither expired nor revoked, which it does not tell apart, so
 * `revoked` is not set from it. */
static int node_cap_list(fzn_rpc_t *c, fzn_rpc_cap_list_resp_t *out) {
	memset(out, 0, sizeof(*out));
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, n = 0;
	const int rc = fzn_rpc_node(c, "list", "capability", 10, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_number(rest, rest_len, &at, &n)) return unreadable(c);
	size_t seen = 0;
	while (at < rest_len) {
		size_t end = at;
		while (end < rest_len && rest[end] != ' ') end++;
		const char *q = rest + at, *stop = rest + end, *name, *f;
		size_t name_len, f_len;
		at = end < rest_len ? end + 1 : end;
		seen++;
		uint64_t holds = 0, hops = 0, expires = 0;
		if (!node_field(&q, stop, &name, &name_len) || !node_field(&q, stop, &f, &f_len) ||
		    !node_u64(f, f_len, &holds) || !node_field(&q, stop, &f, &f_len) ||
		    !node_u64(f, f_len, &hops) || !node_field(&q, stop, &f, &f_len) ||
		    !node_u64(f, f_len, &expires))
			return unreadable(c);
		fzn_rpc_capability_type_t type;
		if (!node_cap_type(name, name_len, &type) || out->count >= FZN_RPC_CAP_TYPE_COUNT) continue;
		fzn_rpc_cap_list_entry_t *e = &out->entries[out->count++];
		e->type = type;
		e->valid = holds != 0;
		e->hop_count = (int)hops;
		e->expires_at = expires;
	}
	return seen == n ? FZN_RPC_OK : unreadable(c);
}

/* `list grant [FROM]`: `ok TOTAL FROM GRANTEE,NAME,EXPIRES,STANDS ...`,
 * every grant this node signed, STANDS read from the revocations. fuzznetd
 * says no grant time, so `granted_at` is 0. */
static int node_cap_granted(fzn_rpc_t *c, fzn_rpc_cap_granted_resp_t *out) {
	memset(out, 0, sizeof(*out));
	size_t from = 0;
	for (unsigned page = 0; page <= 4096u; page++) {
		char arg[32];
		const int arg_len = snprintf(arg, sizeof arg, "grant %zu", from);
		const char *rest = NULL;
		size_t rest_len = 0;
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		size_t at = 0, total = 0, start = 0, listed = 0;
		if (!node_number(rest, rest_len, &at, &total) || !node_number(rest, rest_len, &at, &start) ||
		    start != from)
			return unreadable(c);
		while (at < rest_len) {
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			const char *q = rest + at, *stop = rest + end, *f, *name;
			size_t f_len, name_len;
			at = end < rest_len ? end + 1 : end;
			listed++;
			uint8_t grantee[32];
			uint64_t expires = 0, stands = 0;
			if (!node_field(&q, stop, &f, &f_len) || !node_key(f, f_len, grantee) ||
			    !node_field(&q, stop, &name, &name_len) || !node_field(&q, stop, &f, &f_len) ||
			    !node_u64(f, f_len, &expires) || !node_field(&q, stop, &f, &f_len) ||
			    !node_u64(f, f_len, &stands))
				return unreadable(c);
			fzn_rpc_capability_type_t type;
			if (!node_cap_type(name, name_len, &type) || out->count >= FZN_RPC_GRANT_LIST_MAX) continue;
			fzn_rpc_cap_granted_entry_t *e = &out->entries[out->count++];
			e->type = type;
			memcpy(e->grantee_pubkey, grantee, 32);
			e->expires_at = expires;
			e->revoked = stands == 0;
		}
		from += listed;
		if (!listed || from >= total) break;
	}
	return FZN_RPC_OK;
}

/* `get relay`: `ok ENABLED QUOTA WINDOW N KEY,USED,REFUSED ...`, each peer
 * whose window runs, named by its key in hex (fuzznet sec 596). */
static int node_relay_status(fzn_rpc_t *c, fzn_rpc_relay_status_resp_t *out) {
	memset(out, 0, sizeof(*out));
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, enabled = 0, quota = 0, window = 0, n = 0;
	const int rc = fzn_rpc_node(c, "get", "relay", 5, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_number(rest, rest_len, &at, &enabled) || !node_number(rest, rest_len, &at, &quota) ||
	    !node_number(rest, rest_len, &at, &window) || !node_number(rest, rest_len, &at, &n))
		return unreadable(c);
	out->enabled = enabled != 0;
	out->quota_bytes = quota;
	out->window_s = window;
	while (at < rest_len) {
		size_t end = at;
		while (end < rest_len && rest[end] != ' ') end++;
		const char *q = rest + at, *stop = rest + end, *key, *f;
		size_t key_len, f_len;
		at = end < rest_len ? end + 1 : end;
		uint64_t used = 0, refused = 0;
		if (!node_field(&q, stop, &key, &key_len) || !key_len || key_len > FZN_RPC_PEER_ADDRESS_MAX ||
		    !node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &used) ||
		    !node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &refused))
			return unreadable(c);
		if (out->count >= FZN_RPC_RELAY_STATUS_LIST_MAX) continue;
		fzn_rpc_relay_peer_entry_t *e = &out->entries[out->count++];
		memcpy(e->peer, key, key_len);
		e->peer_len = key_len;
		e->bytes_used = used;
		e->refused = refused;
	}
	return out->count == n || out->count == FZN_RPC_RELAY_STATUS_LIST_MAX ? FZN_RPC_OK : unreadable(c);
}

/* `status` on fuzznetd (sec 284), from the verbs that say each part:
 * - `get identity`: this host's key and the user's root; a host that is its
 *   estate's own root (HOST is ROOT) holds the root's secret, the clients'
 *   `is_root`. Its name is the first sixteen hex of its key, as a
 *   sibling's is, fuzznet keeping no host names.
 * - `list capability`: `cross_signed` is the member capability holding.
 * - `get message owed` (fuzznet sec 661): `HELD DELIVERED MORE`, held
 *   undelivered and delivered unsettled; the clients' `outbox_held` is both, as
 *   it counts every message not yet settled, and `outbox_delivered` the
 *   second. MORE says the counts are lower bounds, which the clients' answer has
 *   no field for.
 * - `get node` (fuzznet sec 687): `peer_port`, the port this node serves
 *   peers on, read back from its socket. Before, it was `net/address`'s,
 *   which is where others reach a member and is unset on a node nobody
 *   configured, though the node serves on a port all the same.
 * the clients' settle and delegate counters are of mechanisms fuzznetd does not
 * have, so 0 there is true; it says no creation times, which are 0. */
static int node_status(fzn_rpc_t *c, fzn_rpc_status_resp_t *out) {
	memset(out, 0, sizeof(*out));
	const char *rest = NULL;
	size_t rest_len = 0, at = 0;
	int rc = fzn_rpc_node(c, "get", "identity", 8, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len != 129 || rest[64] != ' ' || !node_key(rest, 64, out->host_pubkey) ||
	    !node_key(rest + 65, 64, out->user_pubkey))
		return unreadable(c);
	out->has_host = 1;
	out->is_root = memcmp(out->host_pubkey, out->user_pubkey, 32) == 0;
	memcpy(out->host_name, rest, 16);
	out->host_name_len = 16;
	/* This device's own name where it has one, `host/name` (fuzznet sec
	 * 847): `ok SCOPE VALUE`, VALUE escaped, or `ok absent`. The key's first
	 * sixteen otherwise, as before. */
	{
		const char *nm = NULL;
		size_t nm_len = 0;
		static const char ask[] = "setting host host/name";
		if (fzn_rpc_node(c, "get", ask, sizeof ask - 1, &nm, &nm_len) == FZN_RPC_OK) {
			const char *sp = memchr(nm, ' ', nm_len);
			size_t got = 0;
			int cut = 0;
			char named[sizeof out->host_name];
			if (sp && node_unescape(sp + 1, nm_len - (size_t)(sp + 1 - nm), named, sizeof named - 1,
			                        &got, &cut) &&
			    got && !cut) {
				memcpy(out->host_name, named, got);
				out->host_name[got] = '\0';
				out->host_name_len = got;
			}
		}
	}

	rc = fzn_rpc_node(c, "list", "capability", 10, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	const char *member = NULL;
	for (size_t i = 0; i + 9 <= rest_len; i++)
		if ((i == 0 || rest[i - 1] == ' ') && memcmp(rest + i, "member,", 7) == 0) member = rest + i + 7;
	out->cross_signed = member && member < rest + rest_len && member[0] == '1';

	rc = fzn_rpc_node(c, "get", "message owed", 12, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	size_t held = 0, delivered = 0, more = 0;
	at = 0;
	if (!node_number(rest, rest_len, &at, &held) || !node_number(rest, rest_len, &at, &delivered) ||
	    !node_number(rest, rest_len, &at, &more) || at != rest_len)
		return unreadable(c);
	out->outbox_held = held + delivered;
	out->outbox_delivered = delivered;

	rc = fzn_rpc_node(c, "get", "node", 4, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	/* `ok udp PORT started UNIX`, word pairs read by name since more may
	 * come; PORT `-` when it serves on none. */
	const char *p = rest, *end = rest + rest_len, *name, *value;
	size_t name_len, value_len;
	while (node_word(&p, end, &name, &name_len) && node_word(&p, end, &value, &value_len)) {
		uint64_t port = 0;
		if (name_len == 3 && memcmp(name, "udp", 3) == 0 && !(value_len == 1 && value[0] == '-')) {
			if (!node_u64(value, value_len, &port) || !port || port > 65535) return unreadable(c);
			out->peer_port = (uint16_t)port;
		}
	}
	return FZN_RPC_OK;
}

/* WHERE THIS HOST KEEPS ITS STORE IN BINARY, sec 2019: a store_row. */
struct store_read {
	int *in_memory, rows;
	size_t *held;
};

static int store_row_read(void *ctx, unsigned op, situ_view_t v) {
	struct store_read *s = ctx;
	situ_view_t b;
	if (s->rows || op != FZN_MACHINES_LOCAL_OP_STORE_ROW || fzn_machines_local_message_body_store_row_view(v, &b) != SITU_OK)
		return 0;
	*s->in_memory = fzn_machines_local_store_row_in_memory_get(b);
	*s->held = (size_t)fzn_machines_local_store_row_held_get(b);
	s->rows = 1;
	return 1;
}

int fzn_rpc_store_held(fzn_rpc_t *c, int *in_memory, size_t *held) {
	const char *rest = NULL;
	size_t rest_len = 0;
	*in_memory = 0;
	*held = 0;
	{
		static const uint8_t req[] = { FZN_CMD_MACHINES, FZN_MACHINES_LOCAL_OP_STORE };
		struct store_read s = { in_memory, 0, held };
		int text = 0;
		const int brc = machines_binary(c, req, sizeof req, store_row_read, &s, &text);
		if (!text) return brc != FZN_RPC_OK ? brc : s.rows ? FZN_RPC_OK : unreadable(c);
	}
	const int rc = fzn_rpc_node(c, "get", "node", 4, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	/* Word pairs, read by name: `store disk|ram held N`. */
	const char *p = rest, *end = rest + rest_len, *name, *value;
	size_t name_len, value_len;
	while (node_word(&p, end, &name, &name_len) && node_word(&p, end, &value, &value_len)) {
		uint64_t n = 0;
		if (name_len == 5 && memcmp(name, "store", 5) == 0)
			*in_memory = value_len == 3 && memcmp(value, "ram", 3) == 0;
		else if (name_len == 4 && memcmp(name, "held", 4) == 0 && node_u64(value, value_len, &n))
			*held = (size_t)n;
	}
	return FZN_RPC_OK;
}

int fzn_rpc_peer_shares(fzn_rpc_t *c, fzn_rpc_peer_list_resp_t *out) {
	/* IN BINARY, sec 2000. The listing unread is said, not read as no grants
	 * (sec 2024): a caller showed every contact unshared, and offered to share
	 * with one who already sees this host. */
	static const uint8_t ask[] = {FZN_CMD_CONTACTS, FZN_CONTACTS_LOCAL_OP_SHARES};
	int text = 0;
	no_shares(out);
	const int rc = rest_ask(c, ask, sizeof ask, rest_share_row, out, &text);
	if (text) return node_peer_shares(c, out);
	if (rc != FZN_RPC_OK) {
		no_shares(out);
		return rc;
	}
	c->error[0] = '\0';
	c->error_code = 0;
	return FZN_RPC_OK;
}

/* THIS USER'S CONTACTS IN BINARY, sec 1162: a row each -- key, standing,
 * name -- then a STATUS. */
struct contacts_answer {
	fzn_rpc_t *c;
	fzn_rpc_peer_list_resp_t *out;
	int bad, status_seen, no_room;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void contacts_each(void *ctx, const uint8_t *msg, size_t len) {
	struct contacts_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad || a->no_room) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (!fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_contacts_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_contacts_local_message_validate(v) != SITU_OK
	    || fzn_contacts_local_message_op_get(v) != FZN_CONTACTS_LOCAL_OP_ROW
	    || fzn_contacts_local_message_body_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	const size_t name_len = fzn_contacts_local_row_name_len(b);
	if (!name_len || name_len > FZN_RPC_PEER_NAME_MAX) {
		a->bad = 1;
		return;
	}
	if (room_for(a->c, &a->out->entries, &a->out->room, a->out->count + 1, sizeof *a->out->entries) != FZN_RPC_OK) {
		a->no_room = 1;
		return;
	}
	fzn_rpc_peer_list_entry_t *p = &a->out->entries[a->out->count];
	memset(p, 0, sizeof *p);
	memcpy(p->root_pubkey, fzn_contacts_local_row_key_ptr(b), 32);
	memcpy(p->name, fzn_contacts_local_row_name_ptr(b), name_len);
	p->name[name_len] = '\0';
	p->name_len = name_len;
	/* The standings are the client's states, number for number. */
	p->state = (uint8_t)fzn_contacts_local_row_standing_get(b);
	a->out->count++;
}

/* A CONTACT ADDED OR RENAMED (REMOVE 0) OR REMOVED, sec 1167: its clash
 * rows passed over -- the text verb's answer names them, this call's
 * callers never asked -- and its STATUS read. *text 1 for the verb. */
struct contact_changed {
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void contact_changed_each(void *ctx, const uint8_t *msg, size_t len) {
	struct contact_changed *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	if (len < 2 || msg[0] != FZN_CMD_CONTACTS || msg[1] != FZN_CONTACTS_LOCAL_OP_CLASH || a->status_seen)
		a->bad = 1;
}

/* OP one of add, remove, grant, refuse (secs 1167, 1169): a key, and for
 * add and grant a name. */
static int contact_change(fzn_rpc_t *c, uint8_t op, const uint8_t key[32], const char *name, size_t name_len,
                          int *text) {
	uint8_t inner[80], req[96];
	uint32_t inner_len = 0, req_len = 0;
	struct contact_changed a;
	const int named = op == FZN_CONTACTS_LOCAL_OP_ADD || op == FZN_CONTACTS_LOCAL_OP_GRANT;
	*text = 0;
	const situ_err_t built =
	    named ? fzn_contacts_local_add_build(inner, sizeof inner, key, (const uint8_t *)name, (uint32_t)name_len,
	                                         &inner_len)
	          : fzn_contacts_local_keyed_build(inner, sizeof inner, key, &inner_len);
	situ_err_t framed = SITU_ERR_VERSION;
	if (built == SITU_OK) {
		if (op == FZN_CONTACTS_LOCAL_OP_ADD)
			framed = fzn_contacts_local_message_build_add(req, sizeof req, (uint8_t)FZN_CMD_CONTACTS, inner,
			                                              inner_len, &req_len);
		else if (op == FZN_CONTACTS_LOCAL_OP_GRANT)
			framed = fzn_contacts_local_message_build_grant(req, sizeof req, (uint8_t)FZN_CMD_CONTACTS, inner,
			                                                inner_len, &req_len);
		else if (op == FZN_CONTACTS_LOCAL_OP_REMOVE)
			framed = fzn_contacts_local_message_build_remove(req, sizeof req, (uint8_t)FZN_CMD_CONTACTS, inner,
			                                                 inner_len, &req_len);
		else
			framed = fzn_contacts_local_message_build_refuse(req, sizeof req, (uint8_t)FZN_CMD_CONTACTS, inner,
			                                                 inner_len, &req_len);
	}
	if (framed != SITU_OK) {
		*text = 1;
		return FZN_RPC_OK;
	}
	memset(&a, 0, sizeof a);
	const int rc = fzn_rpc_binary(c, req, req_len, contact_changed_each, &a, text);
	if (rc != FZN_RPC_OK || *text) return rc;
	if (!a.status_seen || a.bad) return unreadable(c);
	if (a.code == FZN_STATUS_OK) return FZN_RPC_OK;
	/* A REQUEST NOT THERE IS ITS OWN KIND, as node_request_answer narrows
	 * the verb's (fuzzypickles, inbox 20261117T0133Z): a caller tells "no
	 * such request" -- answered elsewhere already -- from "no such contact". */
	const int no_request = (op == FZN_CONTACTS_LOCAL_OP_GRANT || op == FZN_CONTACTS_LOCAL_OP_REFUSE)
	                       && strncmp(a.why, "no request", 10) == 0;
	return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED
	               : a.code == FZN_STATUS_MALFORMED ? FZN_RPC_ERR_INVALID_PEER_NAME
	               : no_request                     ? FZN_RPC_ERR_NO_PEER_REQUEST
	                                                : FZN_RPC_ERR_NO_PEER,
	            a.why[0] ? a.why : "the node refused it");
}

int fzn_rpc_contact_remove(fzn_rpc_t *c, const uint8_t key[32]) {
	int text = 0;
	const int changed = contact_change(c, FZN_CONTACTS_LOCAL_OP_REMOVE, key, NULL, 0, &text);
	if (!text) return changed;
	/* BY THE NAME THE NODE LISTS FOR IT, where the node reads no binary. */
	static fzn_rpc_peer_list_resp_t all;
	int rc = node_peer_list(c, &all);
	for (size_t i = 0; rc == FZN_RPC_OK && i < all.count; i++)
		if (memcmp(all.entries[i].root_pubkey, key, 32) == 0) {
			char name[FZN_RPC_PEER_NAME_MAX + 1];
			const size_t name_len = all.entries[i].name_len;
			memcpy(name, all.entries[i].name, name_len);
			fzn_rpc_peer_list_release(&all);
			return node_peer_remove(c, name, name_len);
		}
	fzn_rpc_peer_list_release(&all);
	return rc != FZN_RPC_OK ? rc : fail(c, FZN_RPC_ERR_NO_PEER, "no such contact");
}

/* `ok DIGITS CHECKED`, into what a caller shows. */
static int contact_check_read(const char *rest, size_t len, fzn_rpc_contact_check_t *out) {
	const size_t digits = FZN_RPC_CONTACT_CHECK_DIGITS;
	size_t w = 0;
	memset(out, 0, sizeof *out);
	if (len < digits + 2 || rest[digits] != ' ' || !node_u64(rest + digits + 1, len - digits - 1, &out->checked_s)) return 0;
	for (size_t i = 0; i < digits; i++) {
		if (rest[i] < '0' || rest[i] > '9') return 0;
		if (i && i % 5 == 0) out->spoken[w++] = ' ';
		out->spoken[w++] = rest[i];
	}
	memcpy(out->digits, rest, digits);
	snprintf(out->code, sizeof out->code, "FZK1:%s", out->digits);
	return 1;
}

/* ONE CONTACT'S NUMBER IN BINARY, sec 2019 (node/contacts_local.situ): a
 * check_row, read as the verb's `DIGITS CHECKED` is, then a STATUS. */
struct check_answer {
	int bad, status_seen, rows;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
	fzn_rpc_contact_check_t got;
};

static void check_each(void *ctx, const uint8_t *msg, size_t len) {
	struct check_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	char said[96];
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->rows || a->status_seen || len > UINT32_MAX
	    || fzn_contacts_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_contacts_local_message_validate(v) != SITU_OK
	    || fzn_contacts_local_message_op_get(v) != FZN_CONTACTS_LOCAL_OP_CHECK_ROW
	    || fzn_contacts_local_message_body_check_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	/* THE SAME READING as the verb's answer, so a number of another length or
	 * a digit that is none is refused alike. */
	const int n = snprintf(said, sizeof said, "%.*s %llu", (int)fzn_contacts_local_check_row_digits_len_get(b),
	                       (const char *)fzn_contacts_local_check_row_digits_ptr(b),
	                       (unsigned long long)fzn_contacts_local_check_row_checked_get(b));
	if (n <= 0 || (size_t)n >= sizeof said || !contact_check_read(said, (size_t)n, &a->got)) {
		a->bad = 1;
		return;
	}
	a->rows = 1;
}

static int check_binary(fzn_rpc_t *c, uint8_t act, const char *name, size_t name_len, fzn_rpc_contact_check_t *got,
                        int *text) {
	uint8_t req[2 + 1 + 1 + 64];
	struct check_answer a;
	*text = 0;
	req[0] = FZN_CMD_CONTACTS;
	req[1] = FZN_CONTACTS_LOCAL_OP_CHECK;
	req[2] = act;
	req[3] = (uint8_t)name_len;
	memcpy(req + 4, name, name_len);
	memset(&a, 0, sizeof a);
	const int rc = fzn_rpc_binary(c, req, 4 + name_len, check_each, &a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a.bad || !a.status_seen) return unreadable(c); /* the number cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c,
		            a.code == FZN_STATUS_DENIED        ? FZN_RPC_ERR_NOT_AUTHORIZED
		            : a.code == FZN_STATUS_UNSUPPORTED ? FZN_RPC_ERR_UNKNOWN_MSG_TYPE
		                                               : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	if (!a.rows) return unreadable(c);
	*got = a.got;
	return FZN_RPC_OK;
}

static int contact_check_ask(fzn_rpc_t *c, const char *verb, const char *name, size_t name_len, const char *word,
                             fzn_rpc_contact_check_t *out) {
	char arg[128];
	const char *rest = NULL;
	size_t rest_len = 0;
	fzn_rpc_contact_check_t got;
	int text = 0;
	/* A NAME OR A KEY (64 hex), which no name can be. */
	if (!name || !(fzn_contact_name_ok(name, name_len) || name_len == 64))
		return fail(c, FZN_RPC_ERR_INVALID_PEER_NAME, "no contact is named that");
	/* IN BINARY FIRST, sec 2019; by the verb from a node of before. */
	{
		const uint8_t act = !word ? 0 : !strcmp(word, "yes") ? 1 : 2;
		const int brc = check_binary(c, act, name, name_len, &got, &text);
		if (!text) {
			if (brc == FZN_RPC_OK && out) *out = got;
			return brc;
		}
	}
	const int n = snprintf(arg, sizeof arg, "contact-check %s%s%s", node_who_word(name, name_len), word ? " " : "", word ? word : "");
	const int rc = fzn_rpc_node(c, verb, arg, (size_t)n, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!contact_check_read(rest, rest_len, &got)) return unreadable(c);
	if (out) *out = got;
	return FZN_RPC_OK;
}

int fzn_rpc_contact_check(fzn_rpc_t *c, const char *name, size_t name_len, fzn_rpc_contact_check_t *out) {
	return contact_check_ask(c, "get", name, name_len, NULL, out);
}

int fzn_rpc_contact_checked_set(fzn_rpc_t *c, const char *name, size_t name_len, int on, fzn_rpc_contact_check_t *out) {
	return contact_check_ask(c, "set", name, name_len, on ? "yes" : "no", out);
}

/* IN BINARY, 2026-12-23 (fuzznet sec 1979): a page row, then a row a
 * contact, page after page as the verb's are asked. Each is handed on only
 * once its page has read whole, so a page that does not read hands on none
 * the text path would hand on again. */
static int contacts_checked_binary(fzn_rpc_t *c, void (*each)(void *ctx, const uint8_t key[32], uint64_t checked_s),
                                   void *ctx, int *text) {
	for (size_t from = 0, page = 0; page < (1u << 20); page++) {
		uint8_t body[8];
		uint32_t body_len = 0, shown = 0;
		uint8_t more = 0;
		situ_msg_t m;
		situ_view_t v, b;
		const int rc = moved_more_ask(c, (uint8_t)FZN_CMD_CONTACTS,
		                              fzn_contacts_local_checked_ask_build(body, sizeof body, (uint32_t)from, &body_len),
		                              body, &body_len, fzn_contacts_local_message_build_checked, text);
		if (rc != FZN_RPC_OK || *text) return rc;
		if (!moved_row(0, fzn_contacts_local_message_view, fzn_contacts_local_message_validate, &m, &v)
		    || fzn_contacts_local_message_op_get(v) != FZN_CONTACTS_LOCAL_OP_CHECKED_PAGE
		    || fzn_contacts_local_message_body_checked_page_view(v, &b) != SITU_OK)
			return unreadable(c);
		shown = fzn_contacts_local_checked_page_shown_get(b);
		more = fzn_contacts_local_checked_page_more_get(b);
		if (moved.n != (size_t)shown + 1u) return unreadable(c);
		for (size_t i = 1; i < moved.n; i++)
			if (!moved_row(i, fzn_contacts_local_message_view, fzn_contacts_local_message_validate, &m, &v)
			    || fzn_contacts_local_message_op_get(v) != FZN_CONTACTS_LOCAL_OP_CHECKED_ROW)
				return unreadable(c);
		for (size_t i = 1; i < moved.n; i++) {
			(void)moved_row(i, fzn_contacts_local_message_view, fzn_contacts_local_message_validate, &m, &v);
			if (fzn_contacts_local_message_body_checked_row_view(v, &b) != SITU_OK) return unreadable(c);
			each(ctx, fzn_contacts_local_checked_row_key_ptr(b), fzn_contacts_local_checked_row_since_get(b));
		}
		if (!more || !shown) return FZN_RPC_OK;
		from += shown;
	}
	return unreadable(c);
}

int fzn_rpc_contacts_checked(fzn_rpc_t *c, void (*each)(void *ctx, const uint8_t key[32], uint64_t checked_s), void *ctx) {
	{
		int text = 0;
		const int rc = contacts_checked_binary(c, each, ctx, &text);
		if (!text) return rc;
	}
	for (size_t from = 0;;) {
		char arg[40];
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, first = 0, shown = 0, more = 0;
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)snprintf(arg, sizeof arg, "contact-check %zu", from), &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &first) || !node_number(rest, rest_len, &at, &shown)
		    || !node_number(rest, rest_len, &at, &more))
			return unreadable(c);
		for (size_t i = 0; i < shown; i++) {
			uint8_t key[32];
			uint64_t since = 0;
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			if (end - at < 66 || rest[at + 64] != ',' || !node_key(rest + at, 64, key)
			    || !node_u64(rest + at + 65, end - at - 65, &since))
				return unreadable(c);
			each(ctx, key, since);
			at = end < rest_len ? end + 1 : end;
		}
		if (!more || !shown) return FZN_RPC_OK;
		from += shown;
	}
}

int fzn_rpc_contact_check_same(const fzn_rpc_contact_check_t *mine, const char *theirs, size_t len) {
	size_t n = 0, differ = 0;
	if (!mine || !theirs) return -1;
	if (len >= 5 && memcmp(theirs, "FZK1:", 5) == 0) {
		theirs += 5;
		len -= 5;
	}
	/* AS READ ALOUD AND TYPED, in fives or lines or neither. */
	for (size_t i = 0; i < len; i++) {
		if (theirs[i] == ' ' || theirs[i] == '\n' || theirs[i] == '\r' || theirs[i] == '\t' || theirs[i] == '-') continue;
		if (theirs[i] < '0' || theirs[i] > '9' || n == FZN_RPC_CONTACT_CHECK_DIGITS) return -1;
		differ += theirs[i] != mine->digits[n++];
	}
	return n != FZN_RPC_CONTACT_CHECK_DIGITS ? -1 : differ == 0;
}

int fzn_rpc_peer_list(fzn_rpc_t *c, fzn_rpc_peer_list_resp_t *out) {
	static const uint8_t ask_list[] = { FZN_CMD_CONTACTS, FZN_CONTACTS_LOCAL_OP_LIST };
	struct contacts_answer a;
	int text = 0;
	memset(&a, 0, sizeof a);
	a.c = c;
	a.out = out;
	out->count = 0;
	const int rc = fzn_rpc_binary(c, ask_list, sizeof ask_list, contacts_each, &a, &text);
	if (text) {
		out->count = 0;
		return node_peer_list(c, out);
	}
	if (rc != FZN_RPC_OK) return rc;
	if (a.no_room) return c->error_code ? c->error_code : FZN_RPC_ERR_STORAGE_IO;
	/* A LISTING ENDS WITH ITS STATUS: one that stopped before it is not whole. */
	if (a.bad || !a.status_seen) return unreadable(c);
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED
		               : a.code == FZN_STATUS_UNSUPPORTED ? FZN_RPC_ERR_UNKNOWN_MSG_TYPE
		                                                   : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	return FZN_RPC_OK;
}

int fzn_rpc_group_list(fzn_rpc_t *c, fzn_rpc_group_list_resp_t *out) {
	return node_group_list(c, out);
}

static int roster_in_binary(fzn_rpc_t *c, const uint8_t id[32], const uint8_t self[32],
                            fzn_rpc_group_show_resp_t *out, int *text);

int fzn_rpc_group_members(fzn_rpc_t *c, const char *group, size_t group_len,
                           fzn_rpc_group_show_resp_t *out) {
	uint8_t self[32];
	int text = 0;
	int rc = identity_binary(c, NULL, self, &text);
	if (text) rc = node_identity_root(c, self);
	if (rc != FZN_RPC_OK) return rc;
	/* IN BINARY, sec 2001: the roster by the group's id, found by its name
	 * among this user's groups, as fzn_rpc_group_show finds it (sec 1179). A
	 * group by no such name, or a node reading no binary, goes by the verb. */
	if (!text && group_len && group_len <= FZN_RPC_PEER_NAME_MAX) {
		static fzn_rpc_group_list_resp_t all;
		uint8_t id[32];
		int found = 0;
		if (fzn_rpc_group_list(c, &all) == FZN_RPC_OK)
			for (size_t i = 0; i < all.count && !found; i++)
				if (all.entries[i].name_len == group_len && memcmp(all.entries[i].name, group, group_len) == 0) {
					memcpy(id, all.entries[i].chat_id, 32);
					found = 1;
				}
		if (found) {
			fzn_rpc_group_member_entry_t *members = out->members;
			const size_t room = out->member_room;
			int roster_text = 1;
			memset(out, 0, sizeof(*out));
			out->members = members;
			out->member_room = room;
			rc = roster_in_binary(c, id, self, out, &roster_text);
			if (!roster_text) {
				if (rc == FZN_RPC_OK) {
					memcpy(out->group_name, group, group_len);
					out->group_name_len = group_len;
				}
				return rc;
			}
		}
	}
	return node_group_members(c, group, group_len, self, out);
}

/* A GROUP'S ROSTER IN BINARY, sec 1179: a row a member, by its root key,
 * then a STATUS. */
struct roster_answer {
	fzn_rpc_t *c;
	fzn_rpc_group_show_resp_t *out;
	const uint8_t *self;
	int bad, status_seen, no_room;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void roster_each(void *ctx, const uint8_t *msg, size_t len) {
	struct roster_answer *a = ctx;
	fzn_rpc_group_show_resp_t *out = a->out;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad || a->no_room) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_groups_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_groups_local_message_validate(v) != SITU_OK
	    || fzn_groups_local_message_op_get(v) != FZN_GROUPS_LOCAL_OP_MEMBER_ROW
	    || fzn_groups_local_message_body_member_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (room_for(a->c, &out->members, &out->member_room, out->member_count + 1, sizeof *out->members)
	    != FZN_RPC_OK) {
		a->no_room = 1;
		return;
	}
	fzn_rpc_group_member_entry_t *e = &out->members[out->member_count++];
	memset(e, 0, sizeof *e);
	memcpy(e->root_pubkey, fzn_groups_local_member_row_key_ptr(b), 32);
	e->admin = fzn_groups_local_member_row_admin_get(b);
	e->name_len = fzn_groups_local_member_row_name_len(b);
	if (e->name_len > FZN_RPC_PEER_NAME_MAX) e->name_len = FZN_RPC_PEER_NAME_MAX;
	memcpy(e->name, fzn_groups_local_member_row_name_ptr(b), e->name_len);
	if (e->admin && memcmp(e->root_pubkey, a->self, 32) == 0) out->is_admin = 1;
}

/* The group's roster asked in binary by its id: FZN_RPC_OK with *text 1
 * for the verbs to be used. */
static int roster_in_binary(fzn_rpc_t *c, const uint8_t id[32], const uint8_t self[32],
                            fzn_rpc_group_show_resp_t *out, int *text) {
	uint8_t inner[40], req[48];
	uint32_t inner_len = 0, req_len = 0;
	struct roster_answer a;
	*text = 1;
	if (fzn_groups_local_members_ask_build(inner, sizeof inner, id, &inner_len) != SITU_OK
	    || fzn_groups_local_message_build_members(req, sizeof req, (uint8_t)FZN_CMD_GROUPS, inner, inner_len,
	                                              &req_len) != SITU_OK)
		return FZN_RPC_OK;
	memset(&a, 0, sizeof a);
	a.c = c;
	a.out = out;
	a.self = self;
	const int rc = fzn_rpc_binary(c, req, req_len, roster_each, &a, text);
	if (rc != FZN_RPC_OK || *text) return rc;
	if (a.no_room) return fail(c, FZN_RPC_ERR_STORAGE_IO, "no room for the roster");
	if (a.bad || !a.status_seen) return unreadable(c); /* the roster cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED
		               : a.code == FZN_STATUS_ERROR ? FZN_RPC_ERR_NO_PEER
		                                            : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	memcpy(out->chat_id, id, 32);
	memcpy(out->self_root, self, 32);
	return FZN_RPC_OK;
}

int fzn_rpc_group_show(fzn_rpc_t *c, const char *group, size_t group_len,
                        fzn_rpc_group_show_resp_t *out) {
	/* IN BINARY, sec 1179, by the group's id: given as 64 hex, or found by
	 * its name among this user's groups. Each member then arrives with its
	 * root key, where the text join read a name and looked its key up in the
	 * contacts. A group by no name or id here, or a node reading no binary,
	 * goes by the verbs. */
	uint8_t id[32], self[32];
	int found = 0, text = 1;
	if (!group_len || group_len > 64) return node_group_show(c, group, group_len, out);
	if (group_len == 64) {
		char hex[65];
		memcpy(hex, group, 64);
		hex[64] = '\0';
		found = fzn_hex_decode(hex, id, sizeof id) == 0;
	}
	if (!found) {
		static fzn_rpc_group_list_resp_t all;
		if (fzn_rpc_group_list(c, &all) != FZN_RPC_OK) return node_group_show(c, group, group_len, out);
		for (size_t i = 0; i < all.count && !found; i++)
			if (all.entries[i].name_len == group_len && memcmp(all.entries[i].name, group, group_len) == 0) {
				memcpy(id, all.entries[i].chat_id, 32);
				found = 1;
			}
	}
	if (!found) return node_group_show(c, group, group_len, out);
	int rc = node_identity_root(c, self);
	if (rc != FZN_RPC_OK) return rc;
	{
		fzn_rpc_group_member_entry_t *members = out->members;
		const size_t room = out->member_room;
		memset(out, 0, sizeof(*out));
		out->members = members;
		out->member_room = room;
	}
	rc = roster_in_binary(c, id, self, out, &text);
	if (!text) {
		/* ITS NAME, as the verbs' answer carries it (sec 1983): the binary
		 * roster has none, and a group asked by its id is named by the
		 * listing's row of that id. */
		static fzn_rpc_group_list_resp_t named;
		const char *name = group;
		size_t name_len = group_len;
		if (rc == FZN_RPC_OK && group_len == 64 && fzn_rpc_group_list(c, &named) == FZN_RPC_OK)
			for (size_t i = 0; i < named.count; i++)
				if (memcmp(named.entries[i].chat_id, id, 32) == 0) {
					name = named.entries[i].name;
					name_len = named.entries[i].name_len;
					break;
				}
		if (rc == FZN_RPC_OK && name_len <= FZN_RPC_PEER_NAME_MAX) {
			memcpy(out->group_name, name, name_len);
			out->group_name[name_len] = '\0';
			out->group_name_len = name_len;
		}
		return rc;
	}
	return node_group_show(c, group, group_len, out);
}

int fzn_rpc_group_history_show(fzn_rpc_t *c, const char *group, size_t group_len,
                                const char *peer, size_t peer_len,
                                fzn_rpc_group_history_show_resp_t *out) {
	return node_group_history(c, group, group_len, peer, peer_len, out);
}

/* ---- step 2 (sec 281) ---- */

static int node_file_remove(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN]) {
	char arg[8 + 2 * FZN_RPC_BLOB_HASH_LEN + 1];
	memcpy(arg, "file ", 5);
	fzn_hex_encode(root, FZN_RPC_BLOB_HASH_LEN, arg + 5);
	const char *rest = NULL;
	size_t rest_len = 0;
	return fzn_rpc_node(c, "remove", arg, 5 + 2 * FZN_RPC_BLOB_HASH_LEN, &rest, &rest_len);
}

static int node_file_share(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], const char *to,
                        int share) {
	char hex[65], arg[8 + 64 + 2 + NODE_WHO_MAX + 2];
	fzn_hex_encode(root, 32, hex);
	const char *rest = NULL;
	size_t rest_len = 0;
	if (!to) {
		const int n = snprintf(arg, sizeof arg, "file %s %s", hex, share ? "public" : "private");
		return fzn_rpc_node(c, "set", arg, (size_t)n, &rest, &rest_len);
	}
	const size_t to_len = strlen(to);
	const size_t name_len = to[0] == '@' ? to_len - 1 : to_len;
	if (!name_len || !node_who_fits(name_len) || node_stray_space(to, to_len)) return encode_failed(c);
	const int n = snprintf(arg, sizeof arg, "file %s %s", hex, node_who_word(to, to_len));
	return fzn_rpc_node(c, share ? "grant" : "revoke", arg, (size_t)n, &rest, &rest_len);
}

static int node_file_shares(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN],
                         fzn_rpc_file_share_t **out, size_t *room, size_t *count) {
	*count = 0;
	char hex[65];
	fzn_hex_encode(root, 32, hex);
	size_t from = 0;
	for (unsigned page = 0; page < (1u << 16); page++) {
		char arg[8 + 64 + 32];
		const int arg_len = snprintf(arg, sizeof arg, "file %s shares %zu", hex, from);
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, total = 0, start = 0, listed = 0;
		int rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &total) || !node_number(rest, rest_len, &at, &start) ||
		    start != from)
			return unreadable(c);
		const char *p = rest + at, *end = rest + rest_len, *w;
		size_t w_len;
		while (node_word(&p, end, &w, &w_len)) {
			listed++;
			rc = room_for(c, (void **)out, room, *count + 1, sizeof **out);
			if (rc != FZN_RPC_OK) return rc;
			fzn_rpc_file_share_t *s = &(*out)[*count];
			memset(s, 0, sizeof *s);
			if (w_len == 8 && memcmp(w, "everyone", 8) == 0) {
				s->kind = FZN_RPC_FILE_SHARE_EVERYONE;
				(*count)++;
				continue;
			}
			/* KIND,KEY,NAME, the name possibly empty. */
			const char *q = w, *stop = w + w_len, *f;
			size_t f_len;
			if (!node_field(&q, stop, &f, &f_len)) return unreadable(c);
			if (f_len == 7 && memcmp(f, "contact", 7) == 0)
				s->kind = FZN_RPC_FILE_SHARE_CONTACT;
			else if (f_len == 5 && memcmp(f, "group", 5) == 0)
				s->kind = FZN_RPC_FILE_SHARE_GROUP;
			else
				return unreadable(c);
			if (!node_field(&q, stop, &f, &f_len) || !node_key(f, f_len, s->key)) return unreadable(c);
			const size_t name_len = (size_t)(stop - q);
			if (name_len > FZN_RPC_PEER_NAME_MAX) return unreadable(c);
			memcpy(s->name, q, name_len);
			s->name[name_len] = '\0';
			(*count)++;
		}
		from += listed;
		if (!listed || from >= total) return FZN_RPC_OK;
	}
	return FZN_RPC_OK;
}

/* A FILE'S ACTS IN BINARY, sec 1303: a STATUS for `remove` and `share`; a
 * SHARE_ROW each, then a STATUS, for `shares`. */
struct file_answer {
	fzn_rpc_file_share_t **out;
	size_t *room, *count;
	int rows_ok, bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
	fzn_rpc_t *c;
};

static void file_each(void *ctx, const uint8_t *msg, size_t len) {
	struct file_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (!a->rows_ok || a->status_seen || len > UINT32_MAX ||
	    fzn_files_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK ||
	    fzn_files_local_message_validate(v) != SITU_OK ||
	    fzn_files_local_message_op_get(v) != FZN_FILES_LOCAL_OP_SHARE_ROW ||
	    fzn_files_local_message_body_share_row_view(v, &b) != SITU_OK ||
	    room_for(a->c, (void **)a->out, a->room, *a->count + 1, sizeof **a->out) != FZN_RPC_OK) {
		a->bad = 1;
		return;
	}
	fzn_rpc_file_share_t *s = &(*a->out)[*a->count];
	memset(s, 0, sizeof *s);
	const uint8_t kind = fzn_files_local_share_row_kind_get(b);
	s->kind = kind == 0 ? FZN_RPC_FILE_SHARE_EVERYONE : kind == 2 ? FZN_RPC_FILE_SHARE_GROUP
	                                                              : FZN_RPC_FILE_SHARE_CONTACT;
	if (kind) memcpy(s->key, fzn_files_local_share_row_key_ptr(b), 32);
	const size_t n = fzn_files_local_share_row_name_len_get(b);
	if (n > FZN_RPC_PEER_NAME_MAX) {
		a->bad = 1;
		return;
	}
	memcpy(s->name, fzn_files_local_share_row_name_ptr(b), n);
	s->name[n] = '\0';
	(*a->count)++;
}

static int file_binary(fzn_rpc_t *c, const uint8_t *req, size_t req_len, struct file_answer *a, int *text) {
	a->c = c;
	const int rc = fzn_rpc_binary(c, req, req_len, file_each, a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a->bad || !a->status_seen) return unreadable(c);
	if (a->code != FZN_STATUS_OK)
		return fail(c, a->code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a->why[0] ? a->why : "the node refused it");
	return FZN_RPC_OK;
}

int fzn_rpc_file_remove(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN]) {
	uint8_t req[2 + 32];
	struct file_answer a;
	int text = 0;
	req[0] = FZN_CMD_FILES;
	req[1] = FZN_FILES_LOCAL_OP_REMOVE;
	memcpy(req + 2, root, 32);
	memset(&a, 0, sizeof a);
	const int rc = file_binary(c, req, sizeof req, &a, &text);
	return text ? node_file_remove(c, root) : rc;
}

int fzn_rpc_file_share(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], const char *to,
                        int share) {
	uint8_t req[2 + 32 + 2 + 33];
	struct file_answer a;
	int text = 0;
	const size_t to_len = to ? strlen(to) : 0;
	const size_t name_len = to && to[0] == '@' ? to_len - 1 : to_len;
	/* REFUSED HERE AS IN TEXT: a name the verb could not carry; a name's
	 * space is carried, sec 2037, the node escaping it into its verb. */
	if (to && (!name_len || !node_who_fits(name_len) || node_stray_space(to, to_len))) return encode_failed(c);
	if (to_len > 33) return node_file_share(c, root, to, share);
	req[0] = FZN_CMD_FILES;
	req[1] = FZN_FILES_LOCAL_OP_SHARE;
	memcpy(req + 2, root, 32);
	req[34] = (uint8_t)(share ? 1 : 0);
	req[35] = (uint8_t)to_len;
	if (to_len) memcpy(req + 36, to, to_len);
	memset(&a, 0, sizeof a);
	const int rc = file_binary(c, req, 36 + to_len, &a, &text);
	return text ? node_file_share(c, root, to, share) : rc;
}

int fzn_rpc_file_shares(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN],
                         fzn_rpc_file_share_t **out, size_t *room, size_t *count) {
	uint8_t req[2 + 32];
	struct file_answer a;
	int text = 0;
	*count = 0;
	req[0] = FZN_CMD_FILES;
	req[1] = FZN_FILES_LOCAL_OP_SHARES;
	memcpy(req + 2, root, 32);
	memset(&a, 0, sizeof a);
	a.out = out;
	a.room = room;
	a.count = count;
	a.rows_ok = 1;
	const int rc = file_binary(c, req, sizeof req, &a, &text);
	if (text) {
		*count = 0;
		return node_file_shares(c, root, out, room, count);
	}
	return rc;
}

static int file_shared_with_text(fzn_rpc_t *c, const char *contact, fzn_rpc_root_t **roots, size_t *room,
                                 size_t *count) {
	*count = 0;
	const size_t contact_len = contact ? strlen(contact) : 0;
	if (!contact_len || !node_who_fits(contact_len) || node_stray_space(contact, contact_len))
		return encode_failed(c);
	size_t from = 0;
	for (unsigned page = 0; page < (1u << 16); page++) {
		char arg[24 + NODE_WORD_MAX + 64 + 24];
		const int arg_len = snprintf(arg, sizeof arg, "file shared %s %zu", node_who_word(contact, contact_len), from);
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, total = 0, start = 0, listed = 0;
		int rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return node_explain_who(c, rc, "", contact, contact_len);
		if (!node_number(rest, rest_len, &at, &total) || !node_number(rest, rest_len, &at, &start) ||
		    start != from)
			return unreadable(c);
		const char *p = rest + at, *end = rest + rest_len, *w;
		size_t w_len;
		while (node_word(&p, end, &w, &w_len)) {
			listed++;
			rc = room_for(c, (void **)roots, room, *count + 1, sizeof **roots);
			if (rc != FZN_RPC_OK) return rc;
			if (!node_key(w, w_len, (*roots)[*count])) return unreadable(c);
			(*count)++;
		}
		from += listed;
		if (!listed || from >= total) return FZN_RPC_OK;
	}
	return FZN_RPC_OK;
}

int fzn_rpc_blob_status(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN],
                         fzn_rpc_blob_status_resp_t *out) {
	return node_file_status(c, root, out);
}

int fzn_rpc_blob_fetch(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN],
                        fzn_rpc_blob_fetch_resp_t *out) {
	return node_file_fetch(c, root, NULL, 0, out);
}

static int blob_fetch_at_text(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], uint64_t offset) {
	char hex[65], arg[16 + 64 + 1];
	fzn_hex_encode(root, 32, hex);
	const char *rest = NULL;
	size_t rest_len = 0;
	int rc = fzn_rpc_node(c, "get", arg, (size_t)snprintf(arg, sizeof arg, "reference %s", hex),
	                       &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	uint8_t r[32], k[32];
	uint64_t length = 0;
	if (!node_ref(rest, rest_len, r, k, &length)) return unreadable(c);
	char fetch[16 + 144 + 32];
	const int fetch_len = snprintf(fetch, sizeof fetch, "file %.144s at %llu", rest,
	                               (unsigned long long)offset);
	return fzn_rpc_node(c, "fetch", fetch, (size_t)fetch_len, &rest, &rest_len);
}

int fzn_rpc_blob_fetch_ref(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN],
                            const uint8_t key[32], uint64_t size, fzn_rpc_blob_fetch_resp_t *out) {
	return node_file_fetch(c, root, key, size, out);
}

int fzn_rpc_blob_export(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], const uint8_t *key,
                         const char *path, size_t path_len, fzn_rpc_blob_export_resp_t *out) {
	return node_file_export(c, root, key, path, path_len, out);
}

int fzn_rpc_blob_export_part(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], const uint8_t *key,
                             const char *path, size_t path_len, uint64_t offset, uint64_t *next,
                             fzn_rpc_blob_export_resp_t *out) {
	return node_file_export_part(c, root, key, path, path_len, offset, next, out);
}

int fzn_rpc_blob_add_begin(fzn_rpc_t *c, const char *path, size_t path_len, uint8_t tier, uint64_t *id) {
	return node_file_put_begin(c, path, path_len, tier, id);
}

int fzn_rpc_blob_add_poll(fzn_rpc_t *c, uint64_t id, fzn_rpc_blob_add_progress_t *out) {
	return node_file_put_poll(c, id, out);
}

static int blob_add_cancel_text(fzn_rpc_t *c, uint64_t id) {
	const char *rest = NULL;
	size_t rest_len = 0;
	char arg[32];
	const int arg_len = id ? snprintf(arg, sizeof arg, "put %llu", (unsigned long long)id)
	                       : snprintf(arg, sizeof arg, "put");
	return fzn_rpc_node(c, "remove", arg, (size_t)arg_len, &rest, &rest_len);
}

static int blob_add_cancel_now_text(fzn_rpc_t *c) {
	const char *rest = NULL;
	size_t rest_len = 0;
	return fzn_rpc_node(c, "remove", "put now", 7, &rest, &rest_len);
}

int fzn_rpc_blob_add(fzn_rpc_t *c, const char *path, size_t path_len, uint8_t tier,
                      fzn_rpc_blob_add_resp_t *out) {
	return node_file_put(c, path, path_len, tier, out);
}

/*
 * The location settings are the node's own declared ones (fuzznet secs 678 and
 * 686: location/enabled, location/every, location/accuracy and location/gpsd
 * HOST PORT), read and set by the general path below like every other key; the
 * node judges and refuses a value itself. Until 2026-11-09 the clients kept
 * five keys of their own spelling here (location.sample_interval_s,
 * location.max_accuracy_m, location.gpsd.host and .port), mapped onto those
 * cells and judged by common/settings.c first. That layer read only `1` as
 * on, where the node takes `on` as well since sec 686, so a host set to `on`
 * by anything but these clients sampled while every screen said it did not.
 */

/* ONE SETTING IN BINARY, sec 1306: the value row, or a STATUS alone. */
struct setting_answer {
	fzn_rpc_config_get_resp_t *out;
	int rows, bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void setting_each(void *ctx, const uint8_t *msg, size_t len) {
	struct setting_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (!a->out || a->rows || a->status_seen || len > UINT32_MAX ||
	    fzn_settings_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK ||
	    fzn_settings_local_message_validate(v) != SITU_OK ||
	    fzn_settings_local_message_op_get(v) != FZN_SETTINGS_LOCAL_OP_VALUE_ROW ||
	    fzn_settings_local_message_body_value_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	const uint8_t at = fzn_settings_local_value_row_at_get(b);
	const size_t n = fzn_settings_local_value_row_value_len_get(b);
	if (n > FZN_RPC_CONFIG_VALUE_MAX) {
		a->bad = 1;
		return;
	}
	a->out->set_at = at == 1 ? FZN_SCHEMA_HOST : at == 2 ? FZN_SCHEMA_ESTATE : 0;
	a->out->redacted = fzn_settings_local_value_row_sensitive_get(b);
	a->out->configured = a->out->redacted && at != 0;
	memcpy(a->out->value, fzn_settings_local_value_row_value_ptr(b), n);
	a->out->value[n] = '\0';
	a->out->value_len = n;
	a->rows = 1;
}

/* A SETTING ASKED OR CHANGED IN BINARY: 1 in `*text` where the node reads
 * none. `op` the op, `value` NULL for a read. */
static int setting_binary(fzn_rpc_t *c, uint8_t op, const char *key, size_t key_len, int clear, const char *value,
                          size_t value_len, fzn_rpc_config_get_resp_t *out, int *text) {
	char slashed[FZN_RPC_CONFIG_KEY_MAX + 1];
	uint8_t req[2 + 1 + 1 + 64 + 2 + 256];
	struct setting_answer a;
	size_t at = 2;
	*text = 0;
	if (!node_key_slashed(key, key_len, slashed, sizeof slashed) || strlen(slashed) > 64 || value_len > 256 ||
	    (value && memchr(value, '\n', value_len))) {
		*text = 1;
		return FZN_RPC_OK;
	}
	const size_t k = strlen(slashed);
	req[0] = FZN_CMD_SETTINGS;
	req[1] = op;
	if (op == FZN_SETTINGS_LOCAL_OP_SETTING) req[at++] = (uint8_t)(clear ? 1 : 0);
	req[at++] = (uint8_t)k;
	memcpy(req + at, slashed, k);
	at += k;
	if (op == FZN_SETTINGS_LOCAL_OP_SETTING) {
		req[at++] = (uint8_t)(value_len >> 8);
		req[at++] = (uint8_t)value_len;
		if (value_len) memcpy(req + at, value, value_len);
		at += value_len;
	}
	memset(&a, 0, sizeof a);
	a.out = out;
	const int rc = fzn_rpc_binary(c, req, at, setting_each, &a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (!a.status_seen || a.bad) return unreadable(c); /* the setting's answer cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	return out && !a.rows ? unreadable(c) : FZN_RPC_OK;
}

int fzn_rpc_config_get(fzn_rpc_t *c, const char *key, size_t key_len, fzn_rpc_config_get_resp_t *out) {
	/* Every key is the node's declared setting (fuzznet sec 686). In
	 * binary first: one answer where the verbs take two (sec 1306). */
	int text = 0;
	memset(out, 0, sizeof(*out));
	const int rc = setting_binary(c, FZN_SETTINGS_LOCAL_OP_VALUE, key, key_len, 0, NULL, 0, out, &text);
	if (!text) return rc;
	return node_config_get(c, key, key_len, out);
}

/* THIS ESTATE'S OTHER HOSTS IN BINARY, sec 1176: a row a host, read as
 * node_siblings reads the text row, then a STATUS. */
struct siblings_answer {
	void (*each)(void *ctx, const fzn_rpc_sibling_entry_t *e);
	void *ctx;
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void siblings_each(void *ctx, const uint8_t *msg, size_t len) {
	struct siblings_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_members_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_members_local_message_validate(v) != SITU_OK
	    || fzn_members_local_message_op_get(v) != FZN_MEMBERS_LOCAL_OP_SIBLING_ROW
	    || fzn_members_local_message_body_sibling_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	fzn_rpc_sibling_entry_t one, *const e = &one;
	memset(e, 0, sizeof *e);
	memcpy(e->host_pubkey, fzn_members_local_sibling_row_key_ptr(b), 32);
	const size_t name_len = fzn_members_local_sibling_row_name_len(b);
	if (name_len && name_len < sizeof e->name) {
		memcpy(e->name, fzn_members_local_sibling_row_name_ptr(b), name_len);
		e->name_len = name_len;
	} else {
		/* No name given: the key's first sixteen, as the text row is read. */
		char hex[65];
		fzn_hex_encode(e->host_pubkey, 32, hex);
		memcpy(e->name, hex, 16);
		e->name_len = 16;
	}
	const size_t where_len = fzn_members_local_sibling_row_where_len(b);
	if (where_len && where_len < sizeof e->address) {
		memcpy(e->address, fzn_members_local_sibling_row_where_ptr(b), where_len);
		e->address_len = where_len;
	}
	/* PAIRED 1, or 2 for unlinked here (sec 1595), or 3 for out of the estate (sec 1980). */
	e->valid = fzn_members_local_sibling_row_paired_get(b) == 1;
	e->unlinked = fzn_members_local_sibling_row_paired_get(b) == 2;
	e->out = fzn_members_local_sibling_row_paired_get(b) == 3;
	a->each(a->ctx, e);
}

int fzn_rpc_siblings_each(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_sibling_entry_t *e), void *ctx) {
	static const uint8_t ask[] = { FZN_CMD_MEMBERS, FZN_MEMBERS_LOCAL_OP_SIBLINGS };
	struct siblings_answer a;
	int text = 0;
	memset(&a, 0, sizeof a);
	a.each = each;
	a.ctx = ctx;
	const int rc = fzn_rpc_binary(c, ask, sizeof ask, siblings_each, &a, &text);
	if (text) return node_siblings_each(c, each, ctx);
	if (rc != FZN_RPC_OK) return rc;
	if (a.bad || !a.status_seen) return unreadable(c); /* the siblings cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	return FZN_RPC_OK;
}

/* AS MANY AS THE STRUCT HOLDS, and `total` every one the node named: a
 * listing past FZN_RPC_SIBLING_LIST_MAX says so rather than stopping
 * silently; fzn_rpc_siblings_each reads them all. */
static void sibling_kept(void *ctx, const fzn_rpc_sibling_entry_t *e) {
	fzn_rpc_sibling_list_resp_t *out = ctx;
	out->total++;
	if (out->count < FZN_RPC_SIBLING_LIST_MAX) out->entries[out->count++] = *e;
}

int fzn_rpc_sibling_list(fzn_rpc_t *c, fzn_rpc_sibling_list_resp_t *out) {
	memset(out, 0, sizeof(*out));
	return fzn_rpc_siblings_each(c, sibling_kept, out);
}

/* THE CONTACT REQUESTS IN BINARY, sec 1169: a row each, then a STATUS. */
struct requests_answer {
	fzn_rpc_peer_request_list_resp_t *out;
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void requests_each(void *ctx, const uint8_t *msg, size_t len) {
	struct requests_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_contacts_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_contacts_local_message_validate(v) != SITU_OK
	    || fzn_contacts_local_message_op_get(v) != FZN_CONTACTS_LOCAL_OP_REQUEST_ROW
	    || fzn_contacts_local_message_body_request_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	/* HELD TO THE LIST'S ROOM, as the verb's listing is. */
	if (a->out->count >= FZN_RPC_PEER_REQUEST_MAX) return;
	fzn_rpc_pending_request_entry_t *r = &a->out->entries[a->out->count];
	memset(r, 0, sizeof *r);
	memcpy(r->requester_host_pubkey, fzn_contacts_local_request_row_key_ptr(b), 32);
	r->received_at = fzn_contacts_local_request_row_received_ms_get(b);
	r->proposed_display_name_len = fzn_contacts_local_request_row_name_len(b);
	if (r->proposed_display_name_len > FZN_RPC_PEER_NAME_MAX) r->proposed_display_name_len = FZN_RPC_PEER_NAME_MAX;
	memcpy(r->proposed_display_name, fzn_contacts_local_request_row_name_ptr(b), r->proposed_display_name_len);
	r->address_len = fzn_contacts_local_request_row_where_len(b);
	if (r->address_len > FZN_RPC_PEER_ADDRESS_MAX) r->address_len = FZN_RPC_PEER_ADDRESS_MAX;
	memcpy(r->address, fzn_contacts_local_request_row_where_ptr(b), r->address_len);
	r->on_word = fzn_contacts_local_request_row_on_word_get(b) ? 1 : 0;
	a->out->count++;
}

int fzn_rpc_peer_request_list(fzn_rpc_t *c, fzn_rpc_peer_request_list_resp_t *out) {
	static const uint8_t ask[] = { FZN_CMD_CONTACTS, FZN_CONTACTS_LOCAL_OP_REQUESTS };
	struct requests_answer a;
	int text = 0;
	memset(out, 0, sizeof(*out));
	memset(&a, 0, sizeof a);
	a.out = out;
	const int rc = fzn_rpc_binary(c, ask, sizeof ask, requests_each, &a, &text);
	if (text) {
		memset(out, 0, sizeof(*out));
		return node_peer_request_list(c, out);
	}
	if (rc != FZN_RPC_OK) return rc;
	if (a.bad || a.status_seen == 0) return unreadable(c);
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	return FZN_RPC_OK;
}

/* THE USERS THIS ONE ASKED, sec 1986. A node from before knows neither
 * the op nor `list asked`, and cannot say who waits. */
static int asked_too_old(fzn_rpc_t *c, fzn_rpc_contact_asked_list_resp_t *out) {
	out->count = 0;
	return fail(c, FZN_RPC_ERR_UNKNOWN_MSG_TYPE, "this fuzznet is too old to say whom this user asked");
}

/* `list asked FROM`: `ok COUNT ROOT,EXPIRES_AT ...`, a page from the FROMth,
 * asked again from where it stopped until COUNT is read. */
static int node_contact_asked_list(fzn_rpc_t *c, fzn_rpc_contact_asked_list_resp_t *out) {
	size_t from = 0, count = 0;
	out->count = 0;
	for (unsigned page = 0; page < 4096; page++) {
		char arg[32];
		const int arg_len = snprintf(arg, sizeof arg, "asked %zu", from);
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, rows = 0;
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc == FZN_RPC_ERR_MALFORMED || rc == FZN_RPC_ERR_UNKNOWN_MSG_TYPE) return asked_too_old(c, out);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &count)) return unreadable(c);
		while (at < rest_len) {
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			const char *e = rest + at;
			const size_t e_len = end - at;
			at = end < rest_len ? end + 1 : end;
			const char *comma = memchr(e, ',', e_len);
			uint64_t when = 0;
			size_t digits = 0;
			if (!comma) return unreadable(c);
			for (const char *d = comma + 1; d < e + e_len; d++, digits++) {
				if (*d < '0' || *d > '9' || digits == 19) return unreadable(c);
				when = when * 10u + (uint64_t)(*d - '0');
			}
			const int room = room_for(c, &out->entries, &out->room, out->count + 1, sizeof *out->entries);
			if (room != FZN_RPC_OK) return room;
			fzn_rpc_contact_asked_entry_t *r = &out->entries[out->count];
			if (!digits || !node_key(e, (size_t)(comma - e), r->root_pubkey)) return unreadable(c);
			r->expires_at = when;
			out->count++;
			rows++;
		}
		from += rows;
		/* A PAGE THAT MOVED NOTHING ends it: COUNT may have fallen between pages. */
		if (!rows || from >= count) return FZN_RPC_OK;
	}
	return unreadable(c);
}

/* A ROW IN BINARY, sec 1986, then a STATUS. */
struct asked_answer {
	fzn_rpc_t *c;
	fzn_rpc_contact_asked_list_resp_t *out;
	int bad, no_room, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void asked_each(void *ctx, const uint8_t *msg, size_t len) {
	struct asked_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad || a->no_room) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_contacts_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_contacts_local_message_validate(v) != SITU_OK
	    || fzn_contacts_local_message_op_get(v) != FZN_CONTACTS_LOCAL_OP_ASKED_ROW
	    || fzn_contacts_local_message_body_asked_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (room_for(a->c, &a->out->entries, &a->out->room, a->out->count + 1, sizeof *a->out->entries) != FZN_RPC_OK) {
		a->no_room = 1;
		return;
	}
	fzn_rpc_contact_asked_entry_t *r = &a->out->entries[a->out->count++];
	memcpy(r->root_pubkey, fzn_contacts_local_asked_row_key_ptr(b), 32);
	r->expires_at = fzn_contacts_local_asked_row_expires_at_get(b);
}

int fzn_rpc_contact_asked_list(fzn_rpc_t *c, fzn_rpc_contact_asked_list_resp_t *out) {
	static const uint8_t ask[] = { FZN_CMD_CONTACTS, FZN_CONTACTS_LOCAL_OP_ASKED };
	struct asked_answer a;
	int text = 0;
	memset(&a, 0, sizeof a);
	a.c = c;
	a.out = out;
	out->count = 0;
	const int rc = fzn_rpc_binary(c, ask, sizeof ask, asked_each, &a, &text);
	/* A NODE THAT DOES NOT KNOW THE OP calls it malformed first, and is
	 * asked the verb, which one from before refuses too. */
	if (text) return node_contact_asked_list(c, out);
	if (rc != FZN_RPC_OK) return rc;
	if (a.no_room) return c->error_code ? c->error_code : FZN_RPC_ERR_STORAGE_IO;
	/* A LISTING ENDS WITH ITS STATUS: one that stopped before it is not whole. */
	if (a.bad || !a.status_seen) {
		out->count = 0;
		return unreadable(c);
	}
	if (a.code != FZN_STATUS_OK) {
		out->count = 0;
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED
		               : a.code == FZN_STATUS_UNSUPPORTED ? FZN_RPC_ERR_UNKNOWN_MSG_TYPE
		                                                   : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	}
	return FZN_RPC_OK;
}

int fzn_rpc_card_show(fzn_rpc_t *c, const char *display_name, size_t display_name_len,
                       fzn_rpc_card_show_resp_t *out) {
	/* IN BINARY, sec 2000: the card's bytes, written as `FZC1:` text here. */
	static struct rest_card got;
	static char words[FZN_CONTACT_CARD_TEXT_MAX];
	uint8_t req[3 + 32];
	int text = 0;
	memset(out, 0, sizeof(*out));
	if (display_name_len <= 32 && (display_name || !display_name_len)) {
		req[0] = FZN_CMD_CONTACTS;
		req[1] = FZN_CONTACTS_LOCAL_OP_CARD;
		req[2] = (uint8_t)display_name_len;
		if (display_name_len) memcpy(req + 3, display_name, display_name_len);
		memset(&got, 0, sizeof got);
		const int rc = rest_ask(c, req, 3 + display_name_len, rest_card_row, &got, &text);
		if (!text) {
			if (rc != FZN_RPC_OK) return rc;
			if (got.rows != 1 || fzn_contact_card_text(got.bytes, got.len, words, sizeof words) != FZN_CONTACT_CARD_OK)
				return unreadable(c);
			const size_t n = strlen(words);
			if (n > sizeof(out->card_blob))
				return fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "the node's card is longer than a card here holds");
			memcpy(out->card_blob, words, n);
			out->card_blob_len = n;
			return FZN_RPC_OK;
		}
	}
	return node_card_show(c, display_name, display_name_len, out);
}

static int send_in_binary(fzn_rpc_t *c, const char *who, size_t who_len, int attach, const uint8_t *root,
                          const char *text, size_t text_len, const uint8_t *given, int *by_verb);

int fzn_rpc_asked_id(fzn_rpc_t *c, uint8_t id[16]) {
	if (!id) return encode_failed(c);
	if (fzn_rpc_entropy(id, 16) != 0) return node_unasked(c, FZN_RPC_ERR_ENTROPY, "no randomness for the write's id");
	return FZN_RPC_OK;
}

int fzn_rpc_message_send_as(fzn_rpc_t *c, const char *peer, size_t peer_len, const char *text,
                            size_t text_len, const uint8_t *id) {
	int by_verb = 1;
	const int rc = send_in_binary(c, peer, peer_len, 0, NULL, text, text_len, id, &by_verb);
	return by_verb ? node_message_add(c, "", peer, peer_len, text, text_len, id) : rc;
}

int fzn_rpc_group_send_as(fzn_rpc_t *c, const char *group, size_t group_len, const char *text,
                          size_t text_len, const uint8_t *id) {
	int by_verb = 1;
	const int rc = send_in_binary(c, group, group_len, 0, NULL, text, text_len, id, &by_verb);
	return by_verb ? node_message_add(c, "@", group, group_len, text, text_len, id) : rc;
}

int fzn_rpc_message_send(fzn_rpc_t *c, const char *peer, size_t peer_len, const char *text,
                          size_t text_len) {
	return fzn_rpc_message_send_as(c, peer, peer_len, text, text_len, NULL);
}

int fzn_rpc_message_attach(fzn_rpc_t *c, const char *to, size_t to_len, int is_group,
                            const uint8_t root[32], const char *name, size_t name_len) {
	int by_verb = 1;
	const int rc = send_in_binary(c, to, to_len, 1, root, name, name_len, NULL, &by_verb);
	return by_verb ? node_message_attach(c, is_group ? "@" : "", to, to_len, root, name, name_len, NULL) : rc;
}

int fzn_rpc_message_attach_reply(fzn_rpc_t *c, const char *to, size_t to_len, int is_group,
                                  const uint8_t root[32], const char *name, size_t name_len,
                                  const uint8_t answers[16]) {
	/* BY THE VERB ALONE: the binary send carries no line answered. */
	if (!answers) return encode_failed(c);
	return node_message_attach(c, is_group ? "@" : "", to, to_len, root, name, name_len, answers);
}

int fzn_rpc_group_send(fzn_rpc_t *c, const char *group, size_t group_len, const char *text,
                        size_t text_len) {
	return fzn_rpc_group_send_as(c, group, group_len, text, text_len, NULL);
}

/* ---- step 3 (sec 281) ---- */

int fzn_rpc_library_play(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], uint64_t offset,
                          uint16_t want, fzn_rpc_library_play_resp_t *out) {
	return node_library_play(c, root, offset, want, out);
}

static int library_show_binary(fzn_rpc_t *c, const uint8_t root[32], fzn_rpc_library_show_resp_t *out,
                               int *text);

int fzn_rpc_library_show(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN],
                          fzn_rpc_library_show_resp_t *out) {
	int text = 0;
	memset(out, 0, sizeof(*out));
	const int rc = library_show_binary(c, root, out, &text);
	return text ? node_library_show(c, root, out) : rc;
}

static int library_holders_text(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], uint8_t (*prefix)[8],
                                size_t cap, size_t *count, size_t *total, int *claimed_here) {
	*count = 0;
	*total = 0;
	*claimed_here = 0;
	const char *rest = NULL;
	size_t rest_len = 0;
	int rc = fzn_rpc_node(c, "get", "identity", 8, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len != 129) return unreadable(c);
	char me[16], hex[65], arg[96];
	memcpy(me, rest, 16);
	fzn_hex_encode(root, 32, hex);
	const int arg_len = snprintf(arg, sizeof arg, "catalog %s", hex);
	rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	size_t at = 0, holders = 0;
	if (!node_number(rest, rest_len, &at, &holders)) return unreadable(c);
	*total = holders;
	/* EACH CLAIMANT, sixteen hex: this host's said apart, the rest kept. */
	while (at < rest_len) {
		size_t end = at;
		while (end < rest_len && rest[end] != ' ') end++;
		if (end - at != 16) return unreadable(c);
		if (memcmp(rest + at, me, 16) == 0)
			*claimed_here = 1;
		else if (*count < cap) {
			for (size_t k = 0; k < 8; k++) {
				const int hi = hex_nibble(rest[at + 2 * k]), lo = hex_nibble(rest[at + 2 * k + 1]);
				if (hi < 0 || lo < 0) return unreadable(c);
				prefix[*count][k] = (uint8_t)(hi << 4 | lo);
			}
			(*count)++;
		}
		at = end < rest_len ? end + 1 : end;
	}
	return FZN_RPC_OK;
}

int fzn_rpc_library_detail(fzn_rpc_t *c, fzn_rpc_library_list_all_t *list, size_t from, size_t count) {
	if (from >= list->count) return FZN_RPC_OK;
	if (count > list->count - from) count = list->count - from;
	return node_library_fill(c, list->entries + from, count, 1);
}

/* THE LIBRARY IN BINARY, sec 1174: a row a file, the join done on the
 * node, then a STATUS. */
struct library_answer {
	fzn_rpc_t *c;
	fzn_rpc_library_list_all_t *out;
	int bad, status_seen, no_room;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void library_each(void *ctx, const uint8_t *msg, size_t len) {
	struct library_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad || a->no_room) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_files_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_files_local_message_validate(v) != SITU_OK
	    || fzn_files_local_message_op_get(v) != FZN_FILES_LOCAL_OP_LIBRARY_ROW
	    || fzn_files_local_message_body_library_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	fzn_rpc_library_list_all_t *all = a->out;
	if (room_for(a->c, &all->entries, &all->room, all->count + 1, sizeof *all->entries) != FZN_RPC_OK) {
		a->no_room = 1;
		return;
	}
	fzn_rpc_library_list_entry_t *e = &all->entries[all->count];
	memset(e, 0, sizeof *e);
	memcpy(e->root, fzn_files_local_library_row_root_ptr(b), 32);
	size_t name_len = fzn_files_local_library_row_name_len(b);
	size_t kind_len = fzn_files_local_library_row_kind_len(b);
	if (name_len > sizeof e->name - 1) name_len = sizeof e->name - 1;
	if (kind_len > sizeof e->kind - 1) kind_len = sizeof e->kind - 1;
	memcpy(e->name, fzn_files_local_library_row_name_ptr(b), name_len);
	e->name_len = name_len;
	memcpy(e->kind, fzn_files_local_library_row_kind_ptr(b), kind_len);
	e->kind_len = kind_len;
	e->size = fzn_files_local_library_row_size_get(b);
	e->duration_ms = fzn_files_local_library_row_duration_ms_get(b);
	e->holders = fzn_files_local_library_row_holders_get(b);
	e->held_here = fzn_files_local_library_row_held_here_get(b);
	e->arriving_permille = fzn_files_local_library_row_arriving_get(b);
	e->detail = 1;
	all->count++;
}

int fzn_rpc_library_list(fzn_rpc_t *c, fzn_rpc_library_list_all_t *out) {
	static const uint8_t ask[] = { FZN_CMD_FILES, FZN_FILES_LOCAL_OP_LIBRARY };
	struct library_answer a;
	int text = 0;
	memset(&a, 0, sizeof a);
	a.c = c;
	a.out = out;
	out->count = 0;
	const int rc = fzn_rpc_binary(c, ask, sizeof ask, library_each, &a, &text);
	if (text) {
		out->count = 0;
		return node_library_list(c, out);
	}
	if (rc != FZN_RPC_OK) return rc;
	if (a.no_room) return fail(c, FZN_RPC_ERR_STORAGE_IO, "out of memory for that list");
	if (a.bad || !a.status_seen) return unreadable(c); /* the library cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	return FZN_RPC_OK;
}

/* ONE FILE'S ROW IN BINARY, sec 1190: the listing's row for `root`, then
 * a STATUS, where the text path asked four times -- `list catalog ROOT`,
 * `get identity`, `get catalog ROOT` and the file's status. */
static int library_show_binary(fzn_rpc_t *c, const uint8_t root[32], fzn_rpc_library_show_resp_t *out,
                               int *text) {
	uint8_t ask[2 + 32] = { FZN_CMD_FILES, FZN_FILES_LOCAL_OP_LIBRARY_FILE };
	fzn_rpc_library_list_all_t one = { NULL, 0, 0 };
	struct library_answer a;
	memcpy(ask + 2, root, 32);
	memset(&a, 0, sizeof a);
	a.c = c;
	a.out = &one;
	int rc = fzn_rpc_binary(c, ask, sizeof ask, library_each, &a, text);
	if (*text || rc != FZN_RPC_OK) {
		fzn_rpc_library_list_release(&one);
		return rc;
	}
	if (a.no_room) rc = fail(c, FZN_RPC_ERR_STORAGE_IO, "out of memory for that file");
	else if (a.bad || !a.status_seen) rc = unreadable(c);
	else if (a.code != FZN_STATUS_OK)
		rc = fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		          a.why[0] ? a.why : "the node refused it");
	/* ONE ROW, and the file asked after: another is no answer to it. */
	else if (one.count != 1 || memcmp(one.entries[0].root, root, 32) != 0) rc = unreadable(c);
	else {
		const fzn_rpc_library_list_entry_t *e = &one.entries[0];
		memcpy(out->root, e->root, 32);
		memcpy(out->name, e->name, e->name_len);
		out->name_len = e->name_len;
		memcpy(out->kind, e->kind, e->kind_len);
		out->kind_len = e->kind_len;
		out->size = e->size;
		out->duration_ms = e->duration_ms;
		out->holders = e->holders;
		out->held_here = e->held_here;
	}
	fzn_rpc_library_list_release(&one);
	return rc;
}

/* ONE FILE'S STATE IN BINARY, sec 1203: a file_row and a STATUS ok, or a
 * STATUS ok alone for a file this node neither holds nor fetches --
 * `known` 0, as the verb's `not all here` is. */
struct file_state_answer {
	fzn_rpc_blob_status_resp_t *out;
	int rows, bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void file_state_each(void *ctx, const uint8_t *msg, size_t len) {
	struct file_state_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || a->rows || len > UINT32_MAX
	    || fzn_files_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_files_local_message_validate(v) != SITU_OK
	    || fzn_files_local_message_op_get(v) != FZN_FILES_LOCAL_OP_FILE_ROW
	    || fzn_files_local_message_body_file_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	a->rows++;
	a->out->known = 1;
	a->out->leaves_held = fzn_files_local_file_row_held_get(b);
	a->out->leaf_count = fzn_files_local_file_row_total_get(b);
	a->out->byte_len = fzn_files_local_file_row_length_get(b);
	a->out->complete = fzn_files_local_file_row_state_get(b) == 2u;
	a->out->tier = fzn_files_local_file_row_to_everyone_get(b) ? FZN_RPC_BLOB_TIER_PUBLIC
	                                                           : FZN_RPC_BLOB_TIER_PRIVATE;
	snprintf(a->out->why, sizeof a->out->why, "%.*s", (int)fzn_files_local_file_row_why_len_get(b),
	         (const char *)fzn_files_local_file_row_why_ptr(b));
}

static int file_status_binary(fzn_rpc_t *c, const uint8_t root[32], fzn_rpc_blob_status_resp_t *out,
                              int *text) {
	uint8_t ask[2 + 32] = { FZN_CMD_FILES, FZN_FILES_LOCAL_OP_FILE };
	struct file_state_answer a;
	memset(out, 0, sizeof *out);
	memset(&a, 0, sizeof a);
	memcpy(ask + 2, root, 32);
	a.out = out;
	const int rc = fzn_rpc_binary(c, ask, sizeof ask, file_state_each, &a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a.bad || !a.status_seen) {
		memset(out, 0, sizeof *out);
		return unreadable(c);
	}
	if (a.code != FZN_STATUS_OK) {
		memset(out, 0, sizeof *out);
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	}
	return FZN_RPC_OK;
}

/* A FILE READ FOR WHAT IT SAYS OF ITSELF, sec 1447: a tags_done and a
 * STATUS ok, or the node's refusal. `ask` is a `tags` or a `tags_page`. */
struct tags_answer {
	uint32_t next, total, asserted;
	uint32_t queued, waiting; /* a sound_done's, sec 1457 */
	int rows, bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void tags_each(void *ctx, const uint8_t *msg, size_t len) {
	struct tags_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->rows || a->status_seen || len > UINT32_MAX
	    || fzn_files_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_files_local_message_validate(v) != SITU_OK) {
		a->bad = 1;
		return;
	}
	/* A TUNE QUEUED TO BE HEARD answers how far, and how many wait. */
	if (fzn_files_local_message_op_get(v) == FZN_FILES_LOCAL_OP_SOUND_DONE
	    && fzn_files_local_message_body_sound_done_view(v, &b) == SITU_OK) {
		a->rows++;
		a->next = fzn_files_local_sound_done_next_get(b);
		a->total = fzn_files_local_sound_done_total_get(b);
		a->queued = fzn_files_local_sound_done_queued_get(b);
		a->waiting = fzn_files_local_sound_done_waiting_get(b);
		return;
	}
	if (fzn_files_local_message_op_get(v) != FZN_FILES_LOCAL_OP_TAGS_DONE
	    || fzn_files_local_message_body_tags_done_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	a->rows++;
	a->next = fzn_files_local_tags_done_next_get(b);
	a->total = fzn_files_local_tags_done_total_get(b);
	a->asserted = fzn_files_local_tags_done_asserted_get(b);
}

static int library_tags(fzn_rpc_t *c, const uint8_t *ask, size_t ask_len, struct tags_answer *a) {
	int text = 0;
	memset(a, 0, sizeof *a);
	const int rc = fzn_rpc_binary(c, ask, ask_len, tags_each, a, &text);
	if (text)
		return fail(c, FZN_RPC_ERR_MALFORMED,
		            ask[1] == FZN_FILES_LOCAL_OP_SOUND || ask[1] == FZN_FILES_LOCAL_OP_SOUND_PAGE
		                    ? "this node hears no tunes"
		                    : "this node reads no tags");
	if (rc != FZN_RPC_OK) return rc;
	if (a->bad || !a->status_seen || (a->code == FZN_STATUS_OK && a->rows != 1)) return unreadable(c);
	if (a->code != FZN_STATUS_OK)
		return fail(c, a->code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a->why[0] ? a->why : "the node refused it");
	return FZN_RPC_OK;
}

int fzn_rpc_library_add(fzn_rpc_t *c, const fzn_rpc_library_add_req_t *entry) {
	const int rc = node_library_add(c, entry);
	if (rc != FZN_RPC_OK) return rc;
	/* AND WHAT THE FILE SAYS OF ITSELF, sec 1447, read where its bytes are.
	 * The entry stands whatever this answers: a node from before, or a file
	 * held elsewhere, has nothing to read, and the catalogue has it as before. */
	uint8_t ask[2 + 32] = { FZN_CMD_FILES, FZN_FILES_LOCAL_OP_TAGS };
	struct tags_answer a;
	memcpy(ask + 2, entry->root, 32);
	(void)library_tags(c, ask, sizeof ask, &a);
	/* AND WHAT IT SOUNDS LIKE, sec 1457: queued to be heard, where it is a
	 * tune held here and the host decodes; declined otherwise, as above. */
	ask[1] = FZN_FILES_LOCAL_OP_SOUND;
	(void)library_tags(c, ask, sizeof ask, &a);
	c->error[0] = '\0';
	c->error_code = 0;
	return FZN_RPC_OK;
}

/* THE MUSIC OR THE PHOTO CATALOGUE, sec 1449: a row each, then a STATUS ok. */
struct media_answer {
	fzn_rpc_t *c;
	fzn_rpc_music_list_t *music;
	fzn_rpc_photo_list_t *photos;
	int bad, no_room, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

/* `n` bytes at `p` into `out` of `cap`, NUL-terminated, cut to fit. */
static void words_into(char *out, size_t cap, const uint8_t *p, size_t n) {
	if (n > cap - 1) n = cap - 1;
	memcpy(out, p, n);
	out[n] = '\0';
}

static void media_each(void *ctx, const uint8_t *msg, size_t len) {
	struct media_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad || a->no_room) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_files_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_files_local_message_validate(v) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (a->music) {
		fzn_rpc_music_list_t *all = a->music;
		if (fzn_files_local_message_op_get(v) != FZN_FILES_LOCAL_OP_MUSIC_ROW
		    || fzn_files_local_message_body_music_row_view(v, &b) != SITU_OK) {
			a->bad = 1;
			return;
		}
		if (room_for(a->c, &all->entries, &all->room, all->count + 1, sizeof *all->entries) != FZN_RPC_OK) {
			a->no_room = 1;
			return;
		}
		fzn_rpc_music_entry_t *e = &all->entries[all->count++];
		memset(e, 0, sizeof *e);
		memcpy(e->root, fzn_files_local_music_row_root_ptr(b), 32);
		e->duration_ms = fzn_files_local_music_row_duration_ms_get(b);
		e->holders = fzn_files_local_music_row_holders_get(b);
		e->held_here = fzn_files_local_music_row_held_here_get(b);
		e->track = fzn_files_local_music_row_track_get(b);
		e->track_total = fzn_files_local_music_row_track_total_get(b);
		e->disc = fzn_files_local_music_row_disc_get(b);
		e->disc_total = fzn_files_local_music_row_disc_total_get(b);
		e->year = fzn_files_local_music_row_year_get(b);
#define WORDS(f) words_into(e->f, sizeof e->f, fzn_files_local_music_row_##f##_ptr(b), fzn_files_local_music_row_##f##_len(b))
		WORDS(title);
		WORDS(artist);
		WORDS(album);
		WORDS(album_artist);
		WORDS(genre);
		WORDS(composer);
		WORDS(bpm);
		WORDS(key);
		WORDS(beat);
		WORDS(loudness);
		WORDS(peak);
		WORDS(acoustid);
		WORDS(recording);
		WORDS(name);
#undef WORDS
#define COMPANION(f)                                                                                  \
	if (fzn_files_local_music_row_##f##_len_get(b) == 32u) {                                         \
		memcpy(e->f, fzn_files_local_music_row_##f##_ptr(b), 32);                                 \
		e->has_##f = 1;                                                                           \
	}
		COMPANION(video)
		COMPANION(tracklist)
		COMPANION(lyrics)
		COMPANION(beatmap)
#undef COMPANION
		return;
	}
	fzn_rpc_photo_list_t *all = a->photos;
	if (fzn_files_local_message_op_get(v) != FZN_FILES_LOCAL_OP_PHOTO_ROW
	    || fzn_files_local_message_body_photo_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (room_for(a->c, &all->entries, &all->room, all->count + 1, sizeof *all->entries) != FZN_RPC_OK) {
		a->no_room = 1;
		return;
	}
	fzn_rpc_photo_entry_t *e = &all->entries[all->count++];
	memset(e, 0, sizeof *e);
	memcpy(e->root, fzn_files_local_photo_row_root_ptr(b), 32);
	e->size = fzn_files_local_photo_row_size_get(b);
	e->holders = fzn_files_local_photo_row_holders_get(b);
	e->held_here = fzn_files_local_photo_row_held_here_get(b);
	e->width = fzn_files_local_photo_row_width_get(b);
	e->height = fzn_files_local_photo_row_height_get(b);
	e->orientation = fzn_files_local_photo_row_orientation_get(b);
	e->video = fzn_files_local_photo_row_video_get(b);
	e->duration_ms = fzn_files_local_photo_row_duration_ms_get(b);
	e->place = fzn_files_local_photo_row_place_get(b);
	e->latitude_e7 = fzn_files_local_photo_row_latitude_get(b);
	e->longitude_e7 = fzn_files_local_photo_row_longitude_get(b);
#define WORDS(f) words_into(e->f, sizeof e->f, fzn_files_local_photo_row_##f##_ptr(b), fzn_files_local_photo_row_##f##_len(b))
	WORDS(taken);
	WORDS(camera);
	WORDS(name);
#undef WORDS
}

static int media_ask(fzn_rpc_t *c, const uint8_t *ask, size_t ask_len, fzn_rpc_music_list_t *music,
                     fzn_rpc_photo_list_t *photos) {
	struct media_answer a;
	int text = 0;
	memset(&a, 0, sizeof a);
	a.c = c;
	a.music = music;
	a.photos = photos;
	const int rc = fzn_rpc_binary(c, ask, ask_len, media_each, &a, &text);
	if (text) return fail(c, FZN_RPC_ERR_MALFORMED, "this node keeps no music or photo catalogue");
	if (rc != FZN_RPC_OK) return rc;
	if (a.no_room) return fail(c, FZN_RPC_ERR_STORAGE_IO, "out of memory for that list");
	if (!a.status_seen || a.bad) return unreadable(c);
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED
		               : a.code == FZN_STATUS_MALFORMED ? FZN_RPC_ERR_MALFORMED
		                                                : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	return FZN_RPC_OK;
}

static int media_list(fzn_rpc_t *c, uint8_t op, fzn_rpc_music_list_t *music, fzn_rpc_photo_list_t *photos) {
	const uint8_t ask[2] = { FZN_CMD_FILES, op };
	return media_ask(c, ask, sizeof ask, music, photos);
}

int fzn_rpc_music_list(fzn_rpc_t *c, fzn_rpc_music_list_t *out) {
	out->count = 0;
	return media_list(c, FZN_FILES_LOCAL_OP_MUSIC, out, NULL);
}

int fzn_rpc_music_one(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], fzn_rpc_music_list_t *out) {
	uint8_t ask[2 + FZN_RPC_BLOB_HASH_LEN] = { FZN_CMD_FILES, FZN_FILES_LOCAL_OP_MUSIC_FILE };
	out->count = 0;
	if (!root) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "no file named");
	memcpy(ask + 2, root, FZN_RPC_BLOB_HASH_LEN);
	return media_ask(c, ask, sizeof ask, out, NULL);
}

int fzn_rpc_photo_list(fzn_rpc_t *c, fzn_rpc_photo_list_t *out) {
	out->count = 0;
	return media_list(c, FZN_FILES_LOCAL_OP_PHOTOS, NULL, out);
}

int fzn_rpc_library_read_tags(fzn_rpc_t *c, uint32_t from, uint32_t *next, uint32_t *total, uint32_t *asserted) {
	uint8_t ask[2 + 4] = { FZN_CMD_FILES, FZN_FILES_LOCAL_OP_TAGS_PAGE, (uint8_t)(from >> 24), (uint8_t)(from >> 16),
	                       (uint8_t)(from >> 8), (uint8_t)from };
	struct tags_answer a;
	const int rc = library_tags(c, ask, sizeof ask, &a);
	if (rc != FZN_RPC_OK) return rc;
	if (next) *next = a.next;
	if (total) *total = a.total;
	if (asserted) *asserted = a.asserted;
	return FZN_RPC_OK;
}

static int library_duplicates_text(fzn_rpc_t *c, size_t from, size_t *total, size_t *next,
                                   fzn_rpc_duplicates_fn each, void *ctx) {
	char arg[48];
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, said_from = 0;
	uint8_t (*roots)[FZN_RPC_BLOB_HASH_LEN] = NULL;
	size_t cap = 0;
	if (!total || !next || !each) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "nothing to hand the groups to");
	*total = 0;
	*next = from;
	const int an = snprintf(arg, sizeof arg, "duplicates %zu", from);
	const int rc = fzn_rpc_node(c, "list", arg, (size_t)an, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_number(rest, rest_len, &at, total) || !node_number(rest, rest_len, &at, &said_from) || said_from != from)
		return unreadable(c);
	const char *p = rest + at, *end = rest + rest_len, *w;
	size_t w_len;
	int going = 1;
	while (going && node_word(&p, end, &w, &w_len)) {
		const char *q = w, *stop = w + w_len, *f;
		size_t f_len, n = 0;
		char how[16];
		if (!node_field(&q, stop, &f, &f_len) || !f_len || f_len >= sizeof how) {
			free(roots);
			return unreadable(c);
		}
		memcpy(how, f, f_len);
		how[f_len] = '\0';
		while (node_field(&q, stop, &f, &f_len)) {
			char hex[2 * FZN_RPC_BLOB_HASH_LEN + 1];
			if (f_len != 2 * FZN_RPC_BLOB_HASH_LEN) {
				free(roots);
				return unreadable(c);
			}
			if (n == cap) {
				uint8_t (*more)[FZN_RPC_BLOB_HASH_LEN] = realloc(roots, (cap ? cap * 2 : 8) * sizeof *more);
				if (!more) {
					free(roots);
					return fail(c, FZN_RPC_ERR_STORAGE_IO, "out of memory for that list");
				}
				roots = more;
				cap = cap ? cap * 2 : 8;
			}
			memcpy(hex, f, f_len);
			hex[f_len] = '\0';
			if (fzn_hex_decode(hex, roots[n], FZN_RPC_BLOB_HASH_LEN) != 0) {
				free(roots);
				return unreadable(c);
			}
			n++;
		}
		/* A GROUP IS TWO COPIES AT LEAST. */
		if (n < 2) {
			free(roots);
			return unreadable(c);
		}
		(*next)++;
		going = each(ctx, how, (const uint8_t (*)[FZN_RPC_BLOB_HASH_LEN])roots, n);
	}
	free(roots);
	return FZN_RPC_OK;
}

static int library_duplicates_said_text(fzn_rpc_t *c, fzn_rpc_duplicates_said_t *out) {
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, bytes = 0;
	if (!out) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "nowhere to put the answer");
	memset(out, 0, sizeof *out);
	const int rc = fzn_rpc_node(c, "get", "duplicates", 10, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_number(rest, rest_len, &at, &out->media) || !node_number(rest, rest_len, &at, &out->printed) ||
	    !node_number(rest, rest_len, &at, &out->waiting) || !node_number(rest, rest_len, &at, &out->groups) ||
	    !node_number(rest, rest_len, &at, &out->copies) || !node_number(rest, rest_len, &at, &bytes))
		return unreadable(c);
	out->bytes = bytes;
	return FZN_RPC_OK;
}

static int library_duplicate_copies_text(fzn_rpc_t *c, size_t from, size_t *total, size_t *next,
                                         fzn_rpc_duplicate_copy_fn each, void *ctx) {
	char arg[48];
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, said_from = 0;
	if (!total || !next || !each) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "nothing to hand the copies to");
	*total = 0;
	*next = from;
	const int an = snprintf(arg, sizeof arg, "duplicates copies %zu", from);
	const int rc = fzn_rpc_node(c, "list", arg, (size_t)an, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_number(rest, rest_len, &at, total) || !node_number(rest, rest_len, &at, &said_from) || said_from != from)
		return unreadable(c);
	const char *p = rest + at, *end = rest + rest_len, *w;
	size_t w_len;
	while (node_word(&p, end, &w, &w_len)) {
		const char *q = w, *stop = w + w_len, *f;
		size_t f_len;
		uint64_t v[6];
		fzn_rpc_duplicate_copy_t copy;
		char hex[2 * FZN_RPC_BLOB_HASH_LEN + 1];
		memset(&copy, 0, sizeof copy);
		for (int k = 0; k < 2; k++) {
			if (!node_field(&q, stop, &f, &f_len) || f_len != 2 * FZN_RPC_BLOB_HASH_LEN) return unreadable(c);
			memcpy(hex, f, f_len);
			hex[f_len] = '\0';
			if (fzn_hex_decode(hex, k ? copy.trump : copy.root, FZN_RPC_BLOB_HASH_LEN) != 0) return unreadable(c);
		}
		if (!node_field(&q, stop, &f, &f_len) || !f_len || f_len >= sizeof copy.how) return unreadable(c);
		memcpy(copy.how, f, f_len);
		/* BYTES, DURATION, WIDTH, HEIGHT; then LOSSLESS; then HERE, HOLDERS. */
		for (int k = 0; k < 4; k++)
			if (!node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &v[k])) return unreadable(c);
		if (!node_field(&q, stop, &f, &f_len) || f_len != 1 || (f[0] != '1' && f[0] != '0' && f[0] != '-'))
			return unreadable(c);
		copy.lossless = f[0] == '1' ? 1 : f[0] == '0' ? 0 : -1;
		for (int k = 4; k < 6; k++)
			if (!node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &v[k])) return unreadable(c);
		if (v[2] > UINT32_MAX || v[3] > UINT32_MAX || v[4] > 1) return unreadable(c);
		copy.bytes = v[0];
		copy.duration_ms = v[1];
		copy.width = (uint32_t)v[2];
		copy.height = (uint32_t)v[3];
		copy.here = (int)v[4];
		copy.holders = (size_t)v[5];
		/* A PERSON'S WORD, where the node says one (sec 1705). */
		if (node_field(&q, stop, &f, &f_len))
			copy.kept = f_len == 4 && !memcmp(f, "only", 4) ? 2 : f_len == 4 && !memcmp(f, "this", 4) ? 1 : 0;
		(*next)++;
		if (!each(ctx, &copy)) break;
	}
	return FZN_RPC_OK;
}

static int library_duplicate_keep_text(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], int kept) {
	char arg[128], hex[2 * FZN_RPC_BLOB_HASH_LEN + 1];
	const char *rest = NULL;
	size_t rest_len = 0;
	if (!root || kept < 0 || kept > 2) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "no copy, or no such word");
	for (size_t i = 0; i < FZN_RPC_BLOB_HASH_LEN; i++) snprintf(hex + 2 * i, 3, "%02x", root[i]);
	const int n = kept ? snprintf(arg, sizeof arg, "duplicates kept %s %s", hex, kept == 2 ? "only" : "this")
	                   : snprintf(arg, sizeof arg, "duplicates kept %s", hex);
	return fzn_rpc_node(c, kept ? "set" : "remove", arg, (size_t)n, &rest, &rest_len);
}

static int library_tag_text(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], const char *name,
                            const char *value, size_t value_len) {
	char arg[FZN_REQUEST_MAX], esc[FZN_REQUEST_MAX], hex[2 * FZN_RPC_BLOB_HASH_LEN + 1];
	const char *rest = NULL;
	size_t rest_len = 0, esc_len = 0;
	int n;
	if (!root || !name || !name[0] || strlen(name) > 16 || (value && !value_len))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "no file, no name, or an empty word");
	for (size_t i = 0; i < FZN_RPC_BLOB_HASH_LEN; i++) snprintf(hex + 2 * i, 3, "%02x", root[i]);
	if (value && !(esc_len = node_escape(value, value_len, esc, sizeof esc))) return encode_failed(c);
	n = value ? snprintf(arg, sizeof arg, "tag %s %s %.*s", hex, name, (int)esc_len, esc)
	          : snprintf(arg, sizeof arg, "tag %s %s", hex, name);
	if (n < 0 || (size_t)n > FZN_REQUEST_MAX - 8u) return encode_failed(c);
	return fzn_rpc_node(c, value ? "set" : "remove", arg, (size_t)n, &rest, &rest_len);
}

static int procedure_asked(fzn_rpc_t *c, const uint8_t *host, const char *name, const uint8_t *args, size_t args_len,
                           uint8_t *out, size_t cap, size_t *out_len, int *asks_text);
static int jobs_read(fzn_rpc_t *c, char *text, fzn_rpc_job_fn each, void *ctx);

int fzn_rpc_jobs(fzn_rpc_t *c, const uint8_t host[32], fzn_rpc_job_fn each, void *ctx) {
	char arg[96];
	const char *rest = NULL;
	size_t rest_len = 0, len = 0;
	static uint8_t text[8192];
	int n = snprintf(arg, sizeof arg, "jobs");
	if (!each) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "nothing to hand the jobs to");
	/* THE PROCEDURE CALLED IN BINARY FIRST, sec 1990: its answer the same
	 * lines, unescaped; by `rrpc jobs` where the node is one of before. */
	{
		int asks_text = 0;
		const int brc = procedure_asked(c, host, "jobs", NULL, 0, text, sizeof text - 1, &len, &asks_text);
		if (!asks_text) {
			if (brc != FZN_RPC_OK) return brc;
			text[len] = '\0';
			return jobs_read(c, (char *)text, each, ctx);
		}
		len = 0;
	}
	if (host) {
		n += snprintf(arg + n, sizeof arg - (size_t)n, " at ");
		for (size_t i = 0; i < 32; i++) n += snprintf(arg + n, sizeof arg - (size_t)n, "%02x", host[i]);
	}
	const int rc = fzn_rpc_node(c, "rrpc", arg, (size_t)n, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	/* THE ANSWER, ESCAPED AS A WORD: a line a job. */
	while (rest_len && (rest[rest_len - 1] == '\n' || rest[rest_len - 1] == ' ')) rest_len--;
	if (!fzn_unescape((const uint8_t *)rest, rest_len, text, sizeof text - 1, &len)) return unreadable(c);
	text[len] = '\0';
	return jobs_read(c, (char *)text, each, ctx);
}

/* THE JOBS' LINES, `KIND DONE TOTAL UNIT SINCE WHAT`, each handed on. */
static int jobs_read(fzn_rpc_t *c, char *text, fzn_rpc_job_fn each, void *ctx) {
	for (char *line = text, *next; line && *line; line = next) {
		fzn_rpc_job_t job;
		unsigned long long done = 0, total = 0, since = 0;
		int used = 0;
		next = strchr(line, '\n');
		if (next) *next++ = '\0';
		if (!strcmp(line, "none")) continue;
		memset(&job, 0, sizeof job);
		if (sscanf(line, "%15s %llu %llu %15s %llu %n", job.kind, &done, &total, job.unit, &since, &used) < 5 || !used)
			return unreadable(c);
		job.done = done;
		job.total = total;
		job.since = since;
		/* A FETCH'S ROOT AHEAD OF ITS NAME, sec 1810, read off it. */
		const char *what = line + used;
		if (!strncmp(what, "root=", 5) && strspn(what + 5, "0123456789abcdef") == 2 * FZN_RPC_BLOB_HASH_LEN
		    && what[5 + 2 * FZN_RPC_BLOB_HASH_LEN] == ' ') {
			for (size_t i = 0; i < FZN_RPC_BLOB_HASH_LEN; i++) {
				unsigned v = 0;
				(void)sscanf(what + 5 + 2 * i, "%2x", &v);
				job.root[i] = (uint8_t)v;
			}
			job.has_root = 1;
			what += 6 + 2 * FZN_RPC_BLOB_HASH_LEN;
		}
		snprintf(job.what, sizeof job.what, "%s", what);
		if (!each(ctx, &job)) break;
	}
	return FZN_RPC_OK;
}

struct trumped_read {
	uint8_t (*roots)[FZN_RPC_BLOB_HASH_LEN];
	size_t n, cap;
	int no_room;
};

static int trumped_group(void *ctx, const char *how, const uint8_t (*roots)[FZN_RPC_BLOB_HASH_LEN], size_t n) {
	struct trumped_read *t = ctx;
	(void)how;
	for (size_t i = 1; i < n; i++) {
		if (t->n == t->cap) {
			const size_t cap = t->cap ? 2 * t->cap : 64;
			uint8_t (*more)[FZN_RPC_BLOB_HASH_LEN] = realloc(t->roots, cap * sizeof *more);
			if (!more) {
				t->no_room = 1;
				return 0;
			}
			t->roots = more;
			t->cap = cap;
		}
		memcpy(t->roots[t->n++], roots[i], FZN_RPC_BLOB_HASH_LEN);
	}
	return 1;
}

int fzn_rpc_library_trumped(fzn_rpc_t *c, uint8_t (**roots)[FZN_RPC_BLOB_HASH_LEN], size_t *n) {
	struct trumped_read t = { NULL, 0, 0, 0 };
	size_t from = 0, total = 0;
	if (!roots || !n) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "nowhere to put the copies");
	*roots = NULL;
	*n = 0;
	do {
		size_t next = 0;
		const int rc = fzn_rpc_library_duplicates(c, from, &total, &next, trumped_group, &t);
		if (rc != FZN_RPC_OK || t.no_room) {
			free(t.roots);
			return rc != FZN_RPC_OK ? rc : fail(c, FZN_RPC_ERR_STORAGE_IO, "out of memory for that list");
		}
		if (next <= from) break;
		from = next;
	} while (from < total);
	*roots = t.roots;
	*n = t.n;
	return FZN_RPC_OK;
}

int fzn_rpc_library_hear(fzn_rpc_t *c, uint32_t from, uint32_t *next, uint32_t *total, uint32_t *queued,
                         uint32_t *waiting) {
	uint8_t ask[2 + 4] = { FZN_CMD_FILES, FZN_FILES_LOCAL_OP_SOUND_PAGE, (uint8_t)(from >> 24), (uint8_t)(from >> 16),
	                       (uint8_t)(from >> 8), (uint8_t)from };
	struct tags_answer a;
	const int rc = library_tags(c, ask, sizeof ask, &a);
	if (rc != FZN_RPC_OK) return rc;
	if (next) *next = a.next;
	if (total) *total = a.total;
	if (queued) *queued = a.queued;
	if (waiting) *waiting = a.waiting;
	return FZN_RPC_OK;
}

/* WHAT THIS NODE HAS MOVED, IN BINARY, sec 1177: every family's totals and
 * every row in one answer, where the verbs took a page a reply -- some 128
 * for a full meter -- then a STATUS. */
struct transfers_answer {
	fzn_rpc_transfer_list_resp_t *out;
	size_t rows;
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void transfers_each(void *ctx, const uint8_t *msg, size_t len) {
	struct transfers_answer *a = ctx;
	fzn_rpc_transfer_list_resp_t *out = a->out;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_meter_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_meter_local_message_validate(v) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (fzn_meter_local_message_op_get(v) == FZN_METER_LOCAL_OP_FAMILY_ROW
	    && fzn_meter_local_message_body_family_row_view(v, &b) == SITU_OK) {
		/* A FAMILY'S TOTALS, before its rows, as `get transfer` comes first. */
		const size_t n = fzn_meter_local_family_row_family_len(b);
		if (a->rows || !n || n >= sizeof out->subsystems[0].family
		    || out->subsystem_count >= FZN_RPC_TRANSFER_SUBSYSTEM_MAX) {
			a->bad = 1;
			return;
		}
		fzn_rpc_transfer_subsystem_t *sub = &out->subsystems[out->subsystem_count++];
		memcpy(sub->family, fzn_meter_local_family_row_family_ptr(b), n);
		sub->bytes_up = fzn_meter_local_family_row_up_get(b);
		sub->bytes_down = fzn_meter_local_family_row_down_get(b);
	} else if (fzn_meter_local_message_op_get(v) == FZN_METER_LOCAL_OP_TRANSFER_ROW
	           && fzn_meter_local_message_body_transfer_row_view(v, &b) == SITU_OK) {
		if (!transfer_take(out, (const char *)fzn_meter_local_transfer_row_family_ptr(b),
		                   fzn_meter_local_transfer_row_family_len(b),
		                   (const char *)fzn_meter_local_transfer_row_peer_ptr(b),
		                   fzn_meter_local_transfer_row_peer_len(b),
		                   fzn_meter_local_transfer_row_has_key_get(b) ? fzn_meter_local_transfer_row_key_ptr(b) : NULL,
		                   fzn_meter_local_transfer_row_up_get(b), fzn_meter_local_transfer_row_down_get(b),
		                   fzn_meter_local_transfer_row_rate_up_get(b), fzn_meter_local_transfer_row_rate_down_get(b),
		                   fzn_meter_local_transfer_row_first_s_get(b), fzn_meter_local_transfer_row_last_s_get(b))) {
			a->bad = 1;
			return;
		}
		a->rows++;
	} else {
		a->bad = 1;
	}
}

int fzn_rpc_transfer_list(fzn_rpc_t *c, fzn_rpc_transfer_list_resp_t *out) {
	static const uint8_t ask[] = { FZN_CMD_TRANSFER, FZN_METER_LOCAL_OP_TRANSFERS };
	struct transfers_answer a;
	int text = 0;
	memset(out, 0, sizeof(*out));
	memset(&a, 0, sizeof a);
	a.out = out;
	const int rc = fzn_rpc_binary(c, ask, sizeof ask, transfers_each, &a, &text);
	if (text) return node_transfer_list(c, out);
	if (rc != FZN_RPC_OK) return rc;
	if (a.bad || !a.status_seen) return unreadable(c); /* the transfers cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	out->rows_total = a.rows > UINT16_MAX ? UINT16_MAX : (uint16_t)a.rows;
	return FZN_RPC_OK;
}

int fzn_rpc_config_set(fzn_rpc_t *c, const char *key, size_t key_len, const char *value,
                        size_t value_len, const char *expected, size_t expected_len,
                        int *restart_required) {
	if (restart_required) *restart_required = 0;
	/* AS EXPECTED FIRST, where the caller said what it read: asked, then
	 * compared, as the verb path does. */
	if (expected) {
		fzn_rpc_config_get_resp_t now;
		const int rc = fzn_rpc_config_get(c, key, key_len, &now);
		if (rc != FZN_RPC_OK) return rc;
		if (now.value_len != expected_len || memcmp(now.value, expected, expected_len) != 0)
			return fail(c, FZN_RPC_ERR_CONFLICT, "the setting changed since it was read");
	}
	{
		int text = 0;
		const int rc = setting_binary(c, FZN_SETTINGS_LOCAL_OP_SETTING, key, key_len, 0, value, value_len, NULL,
		                              &text);
		if (!text) return rc;
	}
	return node_config_set(c, key, key_len, value, value_len, NULL, 0);
}

int fzn_rpc_lan_discover(fzn_rpc_t *c, int probe, fzn_rpc_lan_discover_resp_t *out) {
	int text = 0;
	memset(out, 0, sizeof(*out));
	const int rc = seen_binary(c, probe, NULL, out, &text);
	if (!text) return rc;
	return node_lan_discover(c, probe, out);
}

int fzn_rpc_addr_observe(fzn_rpc_t *c, int probe, fzn_rpc_addr_observe_resp_t *out) {
	int text = 0;
	memset(out, 0, sizeof(*out));
	const int rc = seen_binary(c, probe, out, NULL, &text);
	if (!text) return rc;
	return node_addr_observe(c, probe, out);
}

int fzn_rpc_relay_status(fzn_rpc_t *c, fzn_rpc_relay_status_resp_t *out) {
	{
		static const uint8_t req[] = { FZN_CMD_MACHINES, FZN_MACHINES_LOCAL_OP_RELAY };
		struct relay_read r = { out, 0 };
		int text = 0;
		memset(out, 0, sizeof(*out));
		const int rc = machines_binary(c, req, sizeof req, relay_row_read, &r, &text);
		if (!text) return rc == FZN_RPC_OK && !r.head ? unreadable(c) : rc;
	}
	return node_relay_status(c, out);
}

int fzn_rpc_blob_scrub(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], uint64_t from,
                        fzn_rpc_blob_scrub_resp_t *out) {
	/* fuzznetd checks a slice a request and keeps its place; `from` is what
	 * the slices before counted, sec 1708. */
	return node_file_check(c, root, from, out);
}

/* ---- step 4 (sec 281) ---- */

/* RAW BYTES KEPT TO `cap`, at a UTF-8 boundary, `*cut` set when shortened:
 * what node_unescape does to an escaped field, for a binary one. */
static size_t node_keep(const uint8_t *in, size_t n, char *out, size_t cap, int *cut) {
	size_t w = n;
	*cut = 0;
	if (w > cap) {
		*cut = 1;
		w = cap;
		while (w && (in[w - 1] & 0xc0u) == 0x80u) w--;
		if (w && (in[w - 1] & 0x80u)) w--;
	}
	memcpy(out, in, w);
	return w;
}

/* THE NOTES UNDER A PARENT IN BINARY, sec 1191: a row a note, then a
 * STATUS, where the verbs took a page a reply. */
struct notes_answer {
	fzn_rpc_t *c;
	fzn_rpc_notes_list_resp_t *out;
	const uint8_t *parent;
	int bad, status_seen, no_room;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void notes_each(void *ctx, const uint8_t *msg, size_t len) {
	struct notes_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	int cut = 0;
	if (a->bad || a->no_room) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_notes_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_notes_local_message_validate(v) != SITU_OK
	    || fzn_notes_local_message_op_get(v) != FZN_NOTES_LOCAL_OP_NOTE_ROW
	    || fzn_notes_local_message_body_note_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	fzn_rpc_notes_list_resp_t *out = a->out;
	if (room_for(a->c, &out->entries, &out->room, out->count + 1, sizeof *out->entries) != FZN_RPC_OK) {
		a->no_room = 1;
		return;
	}
	fzn_rpc_notes_list_entry_t *n = &out->entries[out->count];
	memset(n, 0, sizeof *n);
	memcpy(n->id, fzn_notes_local_note_row_id_ptr(b), 32);
	memcpy(n->parent, a->parent, 32);
	n->title_len = node_keep(fzn_notes_local_note_row_title_ptr(b), fzn_notes_local_note_row_title_len(b),
	                         n->title, FZN_RPC_NOTES_LIST_TITLE_MAX, &cut);
	n->labels_len = node_keep(fzn_notes_local_note_row_labels_ptr(b), fzn_notes_local_note_row_labels_len(b),
	                          n->labels, sizeof n->labels, &n->labels_cut);
	n->order = out->count;
	n->content_type = fzn_notes_local_note_row_content_type_get(b);
	/* 0x80 is fuzznet's "content not here yet", which the clients' flags
	 * have no bit for: `pending`, as on the text path. */
	n->flags = (uint8_t)(fzn_notes_local_note_row_flags_get(b) & 0x7fu);
	n->pending = (fzn_notes_local_note_row_flags_get(b) & 0x80u) != 0;
	n->reachable = fzn_notes_local_note_row_reachable_get(b) != 0;
	n->contested = fzn_notes_local_note_row_contested_get(b) != 0;
	n->version = fzn_notes_local_note_row_version_get(b);
	n->versions = fzn_notes_local_note_row_versions_get(b);
	out->count++;
}

static int notes_list_binary(fzn_rpc_t *c, const uint8_t sharer[32], const uint8_t parent[32],
                             fzn_rpc_notes_list_resp_t *out, int *text) {
	uint8_t ask[2 + 64] = { FZN_CMD_NOTES, FZN_NOTES_LOCAL_OP_NOTES };
	struct notes_answer a;
	if (sharer) memcpy(ask + 2, sharer, 32);
	else memset(ask + 2, 0, 32);
	memcpy(ask + 34, parent, 32);
	memset(&a, 0, sizeof a);
	a.c = c;
	a.out = out;
	a.parent = parent;
	const int rc = fzn_rpc_binary(c, ask, sizeof ask, notes_each, &a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a.no_room) return fail(c, FZN_RPC_ERR_STORAGE_IO, "out of memory for that list");
	if (a.bad || !a.status_seen) return unreadable(c); /* the notes cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	return FZN_RPC_OK;
}

int fzn_rpc_notes_list(fzn_rpc_t *c, const uint8_t parent[32], const uint8_t from[32],
                        int from_group, fzn_rpc_notes_list_resp_t *out) {
	if (from_group && !from) return encode_failed(c);
	if (from_group) return node_group_notes_list(c, from, parent, out);
	int text = 0;
	out->count = 0;
	out->truncated = 0;
	const int rc = notes_list_binary(c, from, parent, out, &text);
	if (!text) return rc;
	out->count = 0;
	char tree[80] = "note";
	if (from && !node_is_zero(from, 32)) node_shared_tree(from, tree);
	return node_notes_list(c, tree, parent, out);
}

/* ONE NOTE IN BINARY, sec 1201: its fields row, its text in pieces each
 * starting where the last ended, then a STATUS. */
struct note_answer {
	fzn_rpc_t *c;
	fzn_rpc_note_open_t *out;
	int bad, fields_seen, status_seen, no_room;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void note_each(void *ctx, const uint8_t *msg, size_t len) {
	struct note_answer *a = ctx;
	fzn_rpc_note_open_t *o = a->out;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad || a->no_room) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_notes_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_notes_local_message_validate(v) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_NOTE_FIELDS && !a->fields_seen
	    && fzn_notes_local_message_body_note_fields_view(v, &b) == SITU_OK) {
		a->fields_seen = 1;
		o->content_type = fzn_notes_local_note_fields_content_type_get(b);
		o->flags = fzn_notes_local_note_fields_flags_get(b);
		o->created_ms = fzn_notes_local_note_fields_created_ms_get(b);
		o->edited_ms = fzn_notes_local_note_fields_edited_ms_get(b);
		memcpy(o->parent, fzn_notes_local_note_fields_parent_ptr(b), 32);
		o->pending = fzn_notes_local_note_fields_pending_get(b) != 0;
		o->length = fzn_notes_local_note_fields_length_get(b);
		o->reachable = fzn_notes_local_note_fields_reachable_get(b) != 0;
		o->contested = fzn_notes_local_note_fields_contested_get(b) != 0;
		o->colour = fzn_notes_local_note_fields_colour_get(b);
		o->title_len = fzn_notes_local_note_fields_title_len(b);
		memcpy(o->title, fzn_notes_local_note_fields_title_ptr(b), o->title_len);
		o->title[o->title_len] = '\0';
		o->labels_len = fzn_notes_local_note_fields_labels_len(b);
		memcpy(o->labels, fzn_notes_local_note_fields_labels_ptr(b), o->labels_len);
		o->labels[o->labels_len] = '\0';
		o->ref_len = fzn_notes_local_note_fields_ref_len(b);
		memcpy(o->ref, fzn_notes_local_note_fields_ref_ptr(b), o->ref_len);
		{
			static const uint8_t none[16];
			memcpy(o->version, fzn_notes_local_note_fields_version_ptr(b), 16);
			o->has_version = memcmp(o->version, none, 16) != 0;
		}
		o->row = fzn_notes_local_note_fields_row_get(b);
		o->versions = fzn_notes_local_note_fields_versions_get(b);
		return;
	}
	if (fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_NOTE_TEXT && a->fields_seen && !o->pending
	    && fzn_notes_local_message_body_note_text_view(v, &b) == SITU_OK) {
		const size_t at = fzn_notes_local_note_text_offset_get(b);
		const size_t piece = fzn_notes_local_note_text_piece_len(b);
		/* IN ORDER AND WITHOUT A GAP, and never past the length said. */
		if (at != o->text_len || at + piece > o->length) {
			a->bad = 1;
			return;
		}
		if (room_for(a->c, (void *)&o->text, &o->text_room, o->text_len + piece + 1, 1) != FZN_RPC_OK) {
			a->no_room = 1;
			return;
		}
		memcpy(o->text + o->text_len, fzn_notes_local_note_text_piece_ptr(b), piece);
		o->text_len += piece;
		o->text[o->text_len] = '\0';
		return;
	}
	a->bad = 1;
}

int fzn_rpc_note_open(fzn_rpc_t *c, const uint8_t *sharer, const uint8_t id[32], fzn_rpc_note_open_t *out) {
	return fzn_rpc_note_open_at(c, sharer, id, -1, out);
}

/* THE ASK FOR A NOTE, or one version of it by note_at (sec 2023): its
 * length, 66 or 68. */
static size_t note_ask_put(uint8_t ask[2 + 64 + 2], const uint8_t *sharer, const uint8_t id[32], int row) {
	ask[0] = FZN_CMD_NOTES;
	ask[1] = row >= 0 ? FZN_NOTES_LOCAL_OP_NOTE_AT : FZN_NOTES_LOCAL_OP_NOTE;
	if (sharer) memcpy(ask + 2, sharer, 32);
	else memset(ask + 2, 0, 32);
	memcpy(ask + 34, id, 32);
	if (row < 0) return 2 + 64;
	ask[66] = (uint8_t)((unsigned)(row + 1) >> 8);
	ask[67] = (uint8_t)(row + 1);
	return 2 + 64 + 2;
}

int fzn_rpc_note_open_at(fzn_rpc_t *c, const uint8_t *sharer, const uint8_t id[32], int row,
                         fzn_rpc_note_open_t *out) {
	uint8_t ask[2 + 64 + 2];
	size_t ask_len;
	struct note_answer a;
	int text = 0;
	if (row >= 0xffff) return encode_failed(c);
	ask_len = note_ask_put(ask, sharer, id, row);
	char *keep = out->text;
	const size_t keep_room = out->text_room;
	memset(out, 0, sizeof(*out));
	out->text = keep;
	out->text_room = keep_room;
	if (out->text && out->text_room) out->text[0] = '\0';
	memset(&a, 0, sizeof a);
	a.c = c;
	a.out = out;
	const int rc = fzn_rpc_binary(c, ask, ask_len, note_each, &a, &text);
	if (text) return node_unasked(c, FZN_RPC_ERR_UNKNOWN_MSG_TYPE, "this node reads no note in binary");
	if (rc != FZN_RPC_OK) return rc;
	if (a.no_room) return fail(c, FZN_RPC_ERR_STORAGE_IO, "out of memory for that note");
	if (a.bad || !a.status_seen) return unreadable(c); /* a note cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	/* THE FIELDS, AND ALL THE TEXT THEY PROMISED, or no note. */
	if (!a.fields_seen || (!out->pending && !out->ref_len && out->text_len != out->length)) return unreadable(c);
	return FZN_RPC_OK;
}

void fzn_rpc_note_open_release(fzn_rpc_note_open_t *out) {
	if (!out) return;
	free(out->text);
	out->text = NULL;
	out->text_len = out->text_room = 0;
}

/* ONE NOTE IN BINARY for the older calls, sec 2002: `note` asked, in
 * SHARER's tree or, NULL, this user's own, into `open` with its text
 * allocated -- released by the caller. FZN_RPC_OK and `*text` 0 when
 * answered, `*text` 1 when the node reads none. */
static int note_open_binary(fzn_rpc_t *c, const uint8_t *sharer, const uint8_t id[32], int row,
                            fzn_rpc_note_open_t *open, int *text) {
	uint8_t ask[2 + 64 + 2];
	struct note_answer a;
	memset(open, 0, sizeof *open);
	const size_t ask_len = note_ask_put(ask, sharer, id, row);
	memset(&a, 0, sizeof a);
	a.c = c;
	a.out = open;
	*text = 0;
	const int rc = fzn_rpc_binary(c, ask, ask_len, note_each, &a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a.no_room) return fail(c, FZN_RPC_ERR_STORAGE_IO, "out of memory for that note");
	if (a.bad || !a.status_seen) return unreadable(c); /* a note cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	if (!a.fields_seen || (!open->pending && !open->ref_len && open->text_len != open->length)) return unreadable(c);
	return FZN_RPC_OK;
}

/* A NOTE SHOWN IN BINARY, sec 2002, as node_notes_show shows it in text:
 * a checklist's items as the clients' text, an attachment's reference as
 * its text, a pending note its title alone. */
static int notes_show_binary(fzn_rpc_t *c, const uint8_t *sharer, const uint8_t id[32], int row,
                             fzn_rpc_notes_show_resp_t *out, int *text) {
	fzn_rpc_note_open_t open;
	memset(out, 0, sizeof(*out));
	const int rc = note_open_binary(c, sharer, id, row, &open, text);
	if (*text || rc != FZN_RPC_OK) {
		fzn_rpc_note_open_release(&open);
		return rc;
	}
	memcpy(out->id, id, 32);
	memcpy(out->parent, open.parent, 32);
	out->title_len = open.title_len > FZN_RPC_NOTES_TITLE_MAX ? FZN_RPC_NOTES_TITLE_MAX : open.title_len;
	memcpy(out->title, open.title, out->title_len);
	out->title[out->title_len] = '\0';
	out->content_type = open.content_type;
	out->flags = (uint8_t)(open.flags & 0x7fu);
	out->created_at_ms = open.created_ms;
	out->edited_at_ms = open.edited_ms;
	out->reachable = open.reachable;
	out->contested = open.contested;
	out->row = open.row;
	out->versions = open.versions;
	if (!open.pending && open.ref_len) {
		memcpy(out->text, open.ref, open.ref_len);
		out->text_len = open.ref_len;
	} else if (!open.pending && open.content_type == 0x0002) {
		/* ITS ITEMS, each FLAGS LEN TEXT as fuzznet keeps them: only the
		 * tick kept, as many as the text path reads. */
		static node_item_t items[NODE_ITEMS_MAX];
		size_t n = 0;
		for (size_t at = 0; at + 3 <= open.text_len && n < NODE_ITEMS_MAX;) {
			const size_t len = (size_t)((uint8_t)open.text[at + 1] << 8 | (uint8_t)open.text[at + 2]);
			if (len > open.text_len - at - 3) break;
			items[n].checked = (uint8_t)(open.text[at] & 0x01);
			items[n].len = len > NODE_ITEM_TEXT_MAX ? NODE_ITEM_TEXT_MAX : len;
			memcpy(items[n].text, open.text + at + 3, items[n].len);
			n++;
			at += 3 + len;
		}
		node_items_encode(items, n, out->text, &out->text_len);
	} else if (!open.pending) {
		out->text_len = open.text_len > FZN_RPC_NOTES_TEXT_MAX ? FZN_RPC_NOTES_TEXT_MAX : open.text_len;
		if (out->text_len) memcpy(out->text, open.text, out->text_len);
	}
	out->text[out->text_len] = '\0';
	fzn_rpc_note_open_release(&open);
	return FZN_RPC_OK;
}

/* AN ATTACHMENT'S REFERENCE IN BINARY, sec 2002: the note's row carries it,
 * root, key and the length big-endian, as `get note ID ref` says it. */
static int note_ref_binary(fzn_rpc_t *c, const uint8_t *sharer, const uint8_t id[32], uint8_t root[32],
                           uint8_t key[32], uint64_t *length, int *text) {
	fzn_rpc_note_open_t open;
	int rc = note_open_binary(c, sharer, id, -1, &open, text);
	if (!*text && rc == FZN_RPC_OK) {
		if (open.content_type != 0x0004 || open.ref_len != 72) {
			rc = fail(c, FZN_RPC_ERR_STORAGE_IO, "not an attachment");
		} else {
			uint64_t v = 0;
			memcpy(root, open.ref, 32);
			memcpy(key, open.ref + 32, 32);
			for (size_t i = 64; i < 72; i++) v = v << 8 | open.ref[i];
			*length = v;
		}
	}
	fzn_rpc_note_open_release(&open);
	return rc;
}

/* THE STAMP IN BINARY, sec 1199: one row, then a STATUS. */
struct stamp_answer {
	uint64_t stamp;
	int bad, rows, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void stamp_each(void *ctx, const uint8_t *msg, size_t len) {
	struct stamp_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX
	    || fzn_notes_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_notes_local_message_validate(v) != SITU_OK
	    || fzn_notes_local_message_op_get(v) != FZN_NOTES_LOCAL_OP_STAMP_ROW
	    || fzn_notes_local_message_body_stamp_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	a->stamp = fzn_notes_local_stamp_row_stamp_get(b);
	a->rows++;
}

int fzn_rpc_notes_stamp(fzn_rpc_t *c, uint64_t *stamp) {
	static const uint8_t ask[] = { FZN_CMD_NOTES, FZN_NOTES_LOCAL_OP_STAMP };
	struct stamp_answer a;
	int text = 0;
	*stamp = 0;
	memset(&a, 0, sizeof a);
	int rc = fzn_rpc_binary(c, ask, sizeof ask, stamp_each, &a, &text);
	if (text) {
		/* `get notes`: the number alone. */
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, n = 0;
		rc = fzn_rpc_node(c, "get", "notes", 5, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &n) || at < rest_len) return unreadable(c);
		*stamp = n;
		return FZN_RPC_OK;
	}
	if (rc != FZN_RPC_OK) return rc;
	if (a.bad || !a.status_seen) return unreadable(c); /* a stamp cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	/* ONE STAMP: none, or two, is no answer to which number it is. */
	if (a.rows != 1) return unreadable(c);
	*stamp = a.stamp;
	return FZN_RPC_OK;
}

/* THE NOTEBOOK'S WRITES IN BINARY, sec 1218: at most an `added` row, then a
 * STATUS. */
struct write_answer {
	uint8_t id[32];
	int rows, bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void write_each(void *ctx, const uint8_t *msg, size_t len) {
	struct write_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->rows || a->status_seen || len > UINT32_MAX
	    || fzn_notes_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_notes_local_message_validate(v) != SITU_OK
	    || fzn_notes_local_message_op_get(v) != FZN_NOTES_LOCAL_OP_ADDED
	    || fzn_notes_local_message_body_added_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	memcpy(a->id, fzn_notes_local_added_id_ptr(b), 32);
	a->rows++;
}

/* A write asked in binary: FZN_RPC_OK and `*text` 0 when answered, `*text`
 * 1 when the node reads none. `rows` the added rows wanted, 0 or 1. */
static int write_binary(fzn_rpc_t *c, const uint8_t *ask, size_t ask_len, int rows, uint8_t *id, int *text) {
	struct write_answer a;
	memset(&a, 0, sizeof a);
	const int rc = fzn_rpc_binary(c, ask, ask_len, write_each, &a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a.bad || !a.status_seen) return unreadable(c); /* a write's answer cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	if (a.rows != rows) return unreadable(c);
	if (id && rows) memcpy(id, a.id, 32);
	return FZN_RPC_OK;
}

int fzn_rpc_note_add(fzn_rpc_t *c, const uint8_t *parent, uint16_t type, const char *title, size_t title_len,
                     uint8_t id[32]) {
	static const uint8_t top[32];
	uint8_t row[2 + 32 + 2 + 1 + 255], msg[sizeof row + 8];
	uint32_t row_len = 0, msg_len = 0;
	int text = 0;
	/* A NOTE, A LIST, A FOLDER, AN ADDRESS-BOOK ENTRY (5, sec 1624), AN
	 * EVENT (6, sec 1628), OR A TASK (7, sec 1629). */
	if (!id || (!title && title_len) || title_len > 255 || type < 1 || type > 7 || type == 4) return encode_failed(c);
	if (fzn_notes_local_add_build(row, sizeof row, parent ? parent : top, type, (const uint8_t *)title,
	                              (uint32_t)title_len, &row_len) != SITU_OK
	    || fzn_notes_local_message_build_add(msg, sizeof msg, (uint8_t)FZN_CMD_NOTES, row, row_len, &msg_len)
	               != SITU_OK)
		return encode_failed(c);
	const int rc = write_binary(c, msg, msg_len, 1, id, &text);
	if (!text) return rc;
	/* THE VERB: `add note|list|folder PARENT TITLE`, `ok ID`. */
	char hex[65], arg[16 + 65 + 256];
	const char *rest = NULL;
	size_t rest_len = 0;
	fzn_hex_encode(parent ? parent : top, 32, hex);
	const int n = snprintf(arg, sizeof arg, "%s %s %.*s",
	                       type == 7   ? "task"
	                       : type == 6 ? "event"
	                       : type == 5 ? "person"
	                       : type == 3 ? "folder"
	                       : type == 2 ? "list"
	                                   : "note",
	                       hex,
	                       (int)title_len, title ? title : "");
	if (n < 0 || (size_t)n >= sizeof arg) return encode_failed(c);
	const int trc = fzn_rpc_node(c, "add", arg, (size_t)n, &rest, &rest_len);
	if (trc != FZN_RPC_OK) return trc;
	return rest_len == 64 && node_key(rest, 64, id) ? FZN_RPC_OK : unreadable(c);
}

int fzn_rpc_note_add_asked(fzn_rpc_t *c, const uint8_t *parent, uint16_t type, const char *title,
                           size_t title_len, const uint8_t asked[16], uint8_t id[32]) {
	static const uint8_t top[32];
	uint8_t row[16 + 32 + 2 + 1 + 255], msg[sizeof row + 8];
	uint32_t row_len = 0, msg_len = 0;
	int text = 0;
	if (!asked) return fzn_rpc_note_add(c, parent, type, title, title_len, id);
	if (!id || (!title && title_len) || title_len > 255 || type < 1 || type > 7 || type == 4) return encode_failed(c);
	/* UNDER THE CALLER'S ASKED ID, sec 2027: a repeat answers the note made. */
	if (fzn_notes_local_add_asked_build(row, sizeof row, asked, parent ? parent : top, type, (const uint8_t *)title,
	                                    (uint32_t)title_len, &row_len) != SITU_OK
	    || fzn_notes_local_message_build_add_asked(msg, sizeof msg, (uint8_t)FZN_CMD_NOTES, row, row_len, &msg_len)
	               != SITU_OK)
		return encode_failed(c);
	const int rc = write_binary(c, msg, msg_len, 1, id, &text);
	if (!text) return rc;
	/* A NODE FROM BEFORE reads no asked id: made as before, a repeat a second. */
	FZN_RPC_LOG(c, FZN_ENTRY_INFO, "the node reads no asked id for a note: made without one, so a repeat makes another");
	return fzn_rpc_note_add(c, parent, type, title, title_len, id);
}

/* ` row N seen HASH` for the verbs, from `at` (sec 2011): what follows a
 * note's id, empty when `at` names nothing. */
static size_t note_at_words(const fzn_rpc_note_at_t *at, char *out, size_t cap) {
	size_t used = 0;
	out[0] = '\0';
	if (at && at->row >= 0) {
		const int k = snprintf(out, cap, " row %d", at->row);
		if (k < 0 || (size_t)k >= cap) return 0;
		used = (size_t)k;
	}
	if (at && at->seen && cap - used > 6 + 32) {
		memcpy(out + used, " seen ", 6);
		fzn_hex_encode(at->seen, 16, out + used + 6);
		used += 6 + 32;
		out[used] = '\0';
	}
	return used;
}

/* The binary ROW and SEEN of a change or a piece of text: ROW from 1, 0
 * none named; SEEN zeros unsaid. */
static uint16_t note_at_row(const fzn_rpc_note_at_t *at) {
	return at && at->row >= 0 && at->row < 0xffff ? (uint16_t)(at->row + 1) : 0u;
}
static const uint8_t *note_at_seen(const fzn_rpc_note_at_t *at) {
	static const uint8_t unsaid[16];
	return at && at->seen ? at->seen : unsaid;
}

int fzn_rpc_note_set(fzn_rpc_t *c, const uint8_t id[32], int field, const uint8_t *value, size_t value_len) {
	return fzn_rpc_note_set_at(c, id, NULL, field, value, value_len);
}

int fzn_rpc_note_set_at(fzn_rpc_t *c, const uint8_t id[32], const fzn_rpc_note_at_t *where, int field,
                        const uint8_t *value, size_t value_len) {
	static const char *const word[] = { "", "title", "labels", "colour", "parent", "pin", "unpin",
		                            "trash", "untrash", "archive", "unarchive", "keep" };
	uint8_t row[32 + 1 + 2 + 1024 + 2 + 16], msg[sizeof row + 8];
	uint32_t row_len = 0, msg_len = 0;
	int text = 0;
	if (!id || field < 1 || field > FZN_RPC_NOTE_SET_KEEP || value_len > 1024 || (!value && value_len))
		return encode_failed(c);
	if (fzn_notes_local_change_build(row, sizeof row, id, (uint8_t)field, value, (uint32_t)value_len, note_at_row(where),
	                                 note_at_seen(where), &row_len)
	            != SITU_OK
	    || fzn_notes_local_message_build_change(msg, sizeof msg, (uint8_t)FZN_CMD_NOTES, row, row_len, &msg_len)
	               != SITU_OK)
		return encode_failed(c);
	const int rc = write_binary(c, msg, msg_len, 0, NULL, &text);
	if (!text) return rc;
	/* THE VERB, `set note ID FIELD [VALUE]`, the value as the verb takes it. */
	static char arg[64 + 16 + 64 + 3 * 1024 + 8];
	char hex[65], after[64];
	size_t used;
	fzn_hex_encode(id, 32, hex);
	(void)note_at_words(where, after, sizeof after);
	used = (size_t)snprintf(arg, sizeof arg, "note %s%s %s", hex, after, word[field]);
	if (field == FZN_RPC_NOTE_SET_TITLE) {
		if (!node_title_ok((const char *)value, value_len)) return node_title_refused(c);
		used += (size_t)snprintf(arg + used, sizeof arg - used, " %.*s", (int)value_len, (const char *)value);
	} else if (field == FZN_RPC_NOTE_SET_LABELS) {
		size_t at = 0;
		while (at < value_len) {
			const uint8_t *end = memchr(value + at, 0, value_len - at);
			const size_t one = end ? (size_t)(end - (value + at)) : value_len - at;
			if (used + 1 >= sizeof arg) return encode_failed(c);
			arg[used++] = ' ';
			const size_t w = node_escape((const char *)value + at, one, arg + used, sizeof arg - used);
			if (!w && one) return encode_failed(c);
			used += w;
			at += one + 1;
		}
	} else if (field == FZN_RPC_NOTE_SET_COLOUR || field == FZN_RPC_NOTE_SET_PARENT) {
		char vhex[65];
		if (value_len != (field == FZN_RPC_NOTE_SET_COLOUR ? 4u : 32u)) return encode_failed(c);
		fzn_hex_encode(value, value_len, vhex);
		used += (size_t)snprintf(arg + used, sizeof arg - used, " %s", vhex);
	} else if (value_len) {
		return encode_failed(c);
	}
	return node_ack(c, "set", arg, (int)used);
}

int fzn_rpc_note_item(fzn_rpc_t *c, const uint8_t id[32], int what, unsigned index, const char *text,
                      size_t text_len) {
	uint8_t row[32 + 1 + 2 + 2 + 7900], msg[sizeof row + 8];
	uint32_t row_len = 0, msg_len = 0;
	int tx = 0;
	if (!id || what < 1 || what > 4 || index > 0xffffu || text_len > 7900 || (!text && text_len)
	    || (what == FZN_RPC_NOTE_ITEM_ADD) != (text_len > 0))
		return encode_failed(c);
	if (fzn_notes_local_item_build(row, sizeof row, id, (uint8_t)what, (uint16_t)index, (const uint8_t *)text,
	                               (uint32_t)text_len, &row_len) != SITU_OK
	    || fzn_notes_local_message_build_item(msg, sizeof msg, (uint8_t)FZN_CMD_NOTES, row, row_len, &msg_len)
	               != SITU_OK)
		return encode_failed(c);
	const int rc = write_binary(c, msg, msg_len, 0, NULL, &tx);
	if (!tx) return rc;
	static char arg[64 + 32 + 7900];
	char hex[65];
	int n;
	fzn_hex_encode(id, 32, hex);
	if (what == FZN_RPC_NOTE_ITEM_ADD) {
		n = snprintf(arg, sizeof arg, "item %s %.*s", hex, (int)text_len, text);
		return node_ack(c, "add", arg, n);
	}
	if (what == FZN_RPC_NOTE_ITEM_REMOVE) {
		n = snprintf(arg, sizeof arg, "item %s %u", hex, index);
		return node_ack(c, "remove", arg, n);
	}
	n = snprintf(arg, sizeof arg, "note %s item %u %s", hex, index, what == FZN_RPC_NOTE_ITEM_TICK ? "check" : "uncheck");
	return node_ack(c, "set", arg, n);
}

int fzn_rpc_note_set_text(fzn_rpc_t *c, const uint8_t id[32], const char *text, size_t text_len) {
	return fzn_rpc_note_set_text_at(c, id, NULL, text, text_len);
}

int fzn_rpc_note_set_text_at(fzn_rpc_t *c, const uint8_t id[32], const fzn_rpc_note_at_t *where, const char *text,
                             size_t text_len) {
	static uint8_t row[32 + 4 + 4 + 2 + 8000 + 2 + 16], msg[sizeof row + 8];
	uint32_t row_len = 0, msg_len = 0;
	size_t at = 0;
	int tx = 0;
	if (!id || (!text && text_len)) return encode_failed(c);
	if (text_len > FZN_RPC_NOTES_TEXT_MAX) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "that note's text is too long");
	/* EVERY PIECE, at least one: an empty text is one empty piece. */
	do {
		const size_t piece = text_len - at < 8000u ? text_len - at : 8000u;
		if (fzn_notes_local_text_build(row, sizeof row, id, (uint32_t)text_len, (uint32_t)at,
		                               (const uint8_t *)text + at, (uint32_t)piece, note_at_row(where),
		                               note_at_seen(where), &row_len) != SITU_OK
		    || fzn_notes_local_message_build_text(msg, sizeof msg, (uint8_t)FZN_CMD_NOTES, row, row_len, &msg_len)
		               != SITU_OK)
			return encode_failed(c);
		const int rc = write_binary(c, msg, msg_len, 0, NULL, &tx);
		if (tx && at == 0) break;
		if (tx || rc != FZN_RPC_OK) return tx ? unreadable(c) : rc;
		at += piece;
	} while (at < text_len);
	if (!tx) return FZN_RPC_OK;
	/* THE VERB, the row and seen after the id as `set note ID [row N] [seen
	 * HASH] file PATH` takes them. */
	char hex[65 + 64];
	fzn_hex_encode(id, 32, hex);
	(void)note_at_words(where, hex + 64, sizeof hex - 64);
	return node_note_text(c, hex, NULL, 0, text, text_len);
}

/* ITEM INDEX's TEXT IN BINARY, sec 2002, `set note ID item N text TEXT`
 * where the node reads none. */
static int note_item_words(fzn_rpc_t *c, const uint8_t id[32], size_t index, const char *text, size_t len) {
	uint8_t row[32 + 2 + 2 + 7900], msg[sizeof row + 8];
	uint32_t row_len = 0, msg_len = 0;
	int tx = 0;
	if (!len || len > 7900 || index > 0xffffu || memchr(text, '\n', len) || memchr(text, '\r', len))
		return encode_failed(c);
	if (fzn_notes_local_item_words_build(row, sizeof row, id, (uint16_t)index, (const uint8_t *)text, (uint32_t)len,
	                                     &row_len) != SITU_OK
	    || fzn_notes_local_message_build_item_words(msg, sizeof msg, (uint8_t)FZN_CMD_NOTES, row, row_len, &msg_len)
	               != SITU_OK)
		return encode_failed(c);
	const int rc = write_binary(c, msg, msg_len, 0, NULL, &tx);
	if (!tx) return rc;
	static char arg[64 + 32 + 7900 + 16];
	char hex[65];
	fzn_hex_encode(id, 32, hex);
	return node_ack(c, "set", arg, snprintf(arg, sizeof arg, "note %s item %zu text %.*s", hex, index, (int)len, text));
}

/* A NOTE's TITLE AND TEXT AS ONE CHANGE IN BINARY, sec 2002: `whole`'s
 * pieces, the last saving both. `*tx` 1 when the node reads none, which
 * only its first piece can say. */
static int note_whole_binary(fzn_rpc_t *c, const uint8_t id[32], const char *title, size_t title_len,
                             const char *text, size_t text_len, int *tx) {
	static uint8_t row[32 + 1 + 255 + 4 + 4 + 2 + 7800], msg[sizeof row + 8];
	uint32_t row_len = 0, msg_len = 0;
	size_t at = 0;
	*tx = 0;
	if (!title_len || title_len > 255 || (!text && text_len)) return encode_failed(c);
	if (text_len > FZN_RPC_NOTES_TEXT_MAX) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "that note's text is too long");
	/* EVERY PIECE, at least one: an empty text is one empty piece. */
	do {
		const size_t piece = text_len - at < 7800u ? text_len - at : 7800u;
		if (fzn_notes_local_whole_build(row, sizeof row, id, (const uint8_t *)title, (uint32_t)title_len,
		                                (uint32_t)text_len, (uint32_t)at, (const uint8_t *)text + at, (uint32_t)piece,
		                                &row_len) != SITU_OK
		    || fzn_notes_local_message_build_whole(msg, sizeof msg, (uint8_t)FZN_CMD_NOTES, row, row_len, &msg_len)
		               != SITU_OK)
			return encode_failed(c);
		const int rc = write_binary(c, msg, msg_len, 0, NULL, tx);
		if (*tx && at == 0) return FZN_RPC_OK;
		if (*tx) {
			*tx = 0;
			return unreadable(c); /* binary for one piece and not the next */
		}
		if (rc != FZN_RPC_OK) return rc;
		at += piece;
	} while (at < text_len);
	return FZN_RPC_OK;
}

int fzn_rpc_notes_show(fzn_rpc_t *c, const uint8_t id[32], const uint8_t from[32],
                        int from_group, fzn_rpc_notes_show_resp_t *out) {
	return fzn_rpc_notes_show_at(c, id, from, from_group, -1, out);
}

int fzn_rpc_notes_show_at(fzn_rpc_t *c, const uint8_t id[32], const uint8_t from[32], int from_group, int row,
                          fzn_rpc_notes_show_resp_t *out) {
	if (from_group && !from) return encode_failed(c);
	if (row >= 0xffff) return encode_failed(c);
	if (from_group) {
		if (row >= 0) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "a group's notes have no versions to name");
		return node_group_notes_show(c, from, id, out);
	}
	const uint8_t *sharer = from && !node_is_zero(from, 32) ? from : NULL;
	int text = 0;
	const int rc = notes_show_binary(c, sharer, id, row, out, &text);
	if (!text) return rc;
	/* A NODE THAT READS NO NOTE IN BINARY names no version by row either. */
	if (row >= 0) return node_unasked(c, FZN_RPC_ERR_UNKNOWN_MSG_TYPE, "this node names no versions of a note");
	char tree[80] = "note";
	if (sharer) node_shared_tree(sharer, tree);
	return node_notes_show(c, tree, id, out);
}

/* ONE PAGE of an import (fuzznet sec 991), from `from` (0 first): its
 * counts and refused names in `out`, and `*next` to ask with after, 0
 * when done -- for a caller saying how far between pages. */
static int notes_import_page_text(fzn_rpc_t *c, const uint8_t parent[32], const char *path, size_t path_len,
                                  size_t from, fzn_rpc_notes_import_resp_t *out, size_t *next) {
	memset(out, 0, sizeof(*out));
	*next = 0;
	char full[512], p[65], arg[16 + 64 + 24 + 512];
	if (!node_abs_path(path, path_len, full, sizeof full))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "that path cannot be named to the node");
	node_parent(parent, p);
	const int arg_len = from ? snprintf(arg, sizeof arg, "import %s %zu %s", p, from, full)
	                         : snprintf(arg, sizeof arg, "import %s %s", p, full);
	if (arg_len < 0 || (size_t)arg_len > FZN_REQUEST_MAX - 5u)
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "that path is too long to name to the node");
	const char *rest = NULL;
	size_t rest_len = 0, at = 0;
	const int rc = fzn_rpc_node(c, "add", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	/* `IMPORTED ALREADY UNDATED REFUSED PENDING ATTACHED UPDATED NEXT`,
	 * then each refused note as REASON,TITLE (UPDATED since sec 1659). */
	size_t v[8];
	for (size_t k = 0; k < 8; k++)
		if (!node_number(rest, rest_len, &at, &v[k])) return unreadable(c);
	if (v[7] && v[7] <= from) return unreadable(c); /* a page that did not move on */
	out->imported = v[0];
	out->already = v[1];
	out->undated = v[2];
	out->refused = v[3];
	out->pending = v[4];
	out->attached = v[5];
	out->updated = v[6];
	const char *q = rest + at, *end = rest + rest_len, *w;
	size_t w_len;
	while (node_word(&q, end, &w, &w_len)) {
		const char *comma = memchr(w, ',', w_len);
		if (!comma) return unreadable(c);
		const size_t why_len = (size_t)(comma - w);
		char title[FZN_RPC_NOTES_TITLE_MAX + 1];
		size_t len = 0;
		int cut = 0;
		if (!node_unescape(comma + 1, w_len - why_len - 1, title, sizeof title - 1, &len, &cut))
			return unreadable(c);
		if (out->refused_titles_len + why_len + 2 + len + 1 >= sizeof out->refused_titles) continue;
		memcpy(out->refused_titles + out->refused_titles_len, w, why_len);
		out->refused_titles_len += why_len;
		memcpy(out->refused_titles + out->refused_titles_len, ": ", 2);
		out->refused_titles_len += 2;
		memcpy(out->refused_titles + out->refused_titles_len, title, len);
		out->refused_titles_len += len;
		out->refused_titles[out->refused_titles_len++] = '\n';
	}
	out->refused_titles[out->refused_titles_len] = '\0';
	*next = v[7];
	return FZN_RPC_OK;
}

int fzn_rpc_notes_import(fzn_rpc_t *c, const uint8_t parent[32], const char *path,
                          size_t path_len, fzn_rpc_notes_import_resp_t *out) {
	static fzn_rpc_notes_import_resp_t page;
	memset(out, 0, sizeof(*out));
	/* A page at a time, from NEXT until it is 0 (fuzznet sec 991); bounded
	 * as every paging here is, should a node answer without moving on. */
	size_t from = 0;
	for (unsigned n = 0; n < (1u << 20); n++) {
		size_t next = 0;
		const int rc = fzn_rpc_notes_import_page(c, parent, path, path_len, from, &page, &next);
		if (rc != FZN_RPC_OK) return rc;
		out->imported += page.imported;
		out->already += page.already;
		out->undated += page.undated;
		out->refused += page.refused;
		out->pending += page.pending;
		out->attached += page.attached;
		out->updated += page.updated;
		if (out->refused_titles_len + page.refused_titles_len < sizeof out->refused_titles) {
			memcpy(out->refused_titles + out->refused_titles_len, page.refused_titles, page.refused_titles_len);
			out->refused_titles_len += page.refused_titles_len;
		}
		out->refused_titles[out->refused_titles_len] = '\0';
		if (!next) return FZN_RPC_OK;
		from = next;
	}
	return unreadable(c);
}

/* One `START,END,DAY,TYPE,ID,TITLE` row of `list agenda`. */
static int agenda_row(const char *w, size_t n, fzn_rpc_agenda_row_t *r) {
	const char *end = w + n, *f[5];
	size_t k = 0;
	f[0] = w;
	for (const char *p = w; p < end && k < 5; p++)
		if (*p == ',') f[k++] = p + 1;
	if (k != 5) return 0;
	/* f[0] START, then END, DAY, TYPE, ID; the title after the fifth comma. */
	const char *start = w;
	const char *fields[6] = { start, f[0], f[1], f[2], f[3], f[4] };
	int64_t v[4];
	for (size_t i = 0; i < 4; i++) {
		const char *p = fields[i], *stop = fields[i + 1] - 1;
		int negative = 0;
		size_t digits = 0;
		v[i] = 0;
		if (p < stop && *p == '-') {
			negative = 1;
			p++;
		}
		for (; p < stop; p++, digits++) {
			if (*p < '0' || *p > '9' || digits >= 18) return 0;
			v[i] = v[i] * 10 + (*p - '0');
		}
		if (!digits) return 0;
		if (negative) v[i] = -v[i];
	}
	/* DAY is flags: 1 a whole day, 2 cancelled (fuzznet sec 1661). */
	if (v[2] < 0 || v[2] > 3 || v[3] < 0 || v[3] > 0xffff) return 0;
	r->start = v[0];
	r->end = v[1];
	r->all_day = (uint8_t)(v[2] & 1);
	r->cancelled = (uint8_t)(v[2] >> 1);
	r->type = (uint16_t)v[3];
	if (!node_key(fields[4], (size_t)(fields[5] - 1 - fields[4]), r->id)) return 0;
	int cut = 0;
	r->title_len = 0;
	if (!node_unescape(fields[5], (size_t)(end - fields[5]), r->title, sizeof r->title - 1, &r->title_len, &cut))
		return 0;
	r->title[r->title_len] = '\0';
	return 1;
}

static int agenda_text(fzn_rpc_t *c, int64_t from, int64_t to, fzn_rpc_agenda_row_t *rows, size_t cap,
                       size_t *count, size_t *total) {
	char arg[96];
	size_t index = 0;
	*count = 0;
	*total = 0;
	if (from < 0 || to <= from) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "the window ends before it starts");
	/* A page at a time until every row is read or `rows` is full; bounded
	 * as every paging here is, should a node answer without moving on. */
	for (unsigned page = 0; page < (1u << 20); page++) {
		const int arg_len = snprintf(arg, sizeof arg, "agenda %lld %lld %zu", (long long)from, (long long)to, index);
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, got_total = 0, got_index = 0;
		if (arg_len < 0 || (size_t)arg_len >= sizeof arg) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "too long");
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &got_total) || !node_number(rest, rest_len, &at, &got_index)
		    || got_index != index)
			return unreadable(c);
		*total = got_total;
		const char *q = rest + at, *end = rest + rest_len, *w;
		size_t w_len, read = 0;
		while (node_word(&q, end, &w, &w_len)) {
			if (*count < cap && !agenda_row(w, w_len, &rows[*count])) return unreadable(c);
			if (*count < cap) (*count)++;
			read++;
		}
		index += read;
		if (index >= got_total || *count >= cap) return FZN_RPC_OK;
		if (!read) return unreadable(c); /* a page that did not move on */
	}
	return unreadable(c);
}

/* One `DUE,DONE,ID,DEPTH,TITLE` row of `list tasks`, into an agenda row. */
static int task_row(const char *w, size_t n, fzn_rpc_agenda_row_t *r) {
	const char *end = w + n, *c1 = memchr(w, ',', n), *c2, *c3, *c4;
	if (!c1 || !(c2 = memchr(c1 + 1, ',', (size_t)(end - c1 - 1))) || !(c3 = memchr(c2 + 1, ',', (size_t)(end - c2 - 1)))
	    || !(c4 = memchr(c3 + 1, ',', (size_t)(end - c3 - 1))))
		return 0;
	memset(r, 0, sizeof(*r));
	r->type = 7;
	if (c1 - w == 1 && w[0] == '-') {
		r->all_day = 0;
	} else {
		size_t at = 0, v = 0;
		if (!node_number(w, (size_t)(c1 - w), &at, &v) || at != (size_t)(c1 - w)) return 0;
		r->start = (int64_t)v;
		r->all_day = 1;
	}
	if (c2 - c1 != 2 || (c1[1] != '0' && c1[1] != '1')) return 0;
	r->end = c1[1] - '0';
	if (!node_key(c2 + 1, (size_t)(c3 - c2 - 1), r->id)) return 0;
	{
		size_t at = 0, v = 0;
		if (!node_number(c3 + 1, (size_t)(c4 - c3 - 1), &at, &v) || at != (size_t)(c4 - c3 - 1) || v > 65535u)
			return 0;
		r->depth = (uint16_t)v;
	}
	int cut = 0;
	if (!node_unescape(c4 + 1, (size_t)(end - c4 - 1), r->title, sizeof r->title - 1, &r->title_len, &cut)) return 0;
	r->title[r->title_len] = '\0';
	return 1;
}

static int tasks_text(fzn_rpc_t *c, int all, fzn_rpc_agenda_row_t *rows, size_t cap, size_t *count, size_t *total) {
	char arg[48];
	size_t index = 0;
	*count = 0;
	*total = 0;
	for (unsigned page = 0; page < (1u << 20); page++) {
		const int arg_len = snprintf(arg, sizeof arg, "tasks %s%zu", all ? "all " : "", index);
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, got_total = 0, got_index = 0;
		if (arg_len < 0 || (size_t)arg_len >= sizeof arg) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "too long");
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &got_total) || !node_number(rest, rest_len, &at, &got_index)
		    || got_index != index)
			return unreadable(c);
		*total = got_total;
		const char *q = rest + at, *e = rest + rest_len, *w;
		size_t w_len, read = 0;
		while (node_word(&q, e, &w, &w_len)) {
			if (*count < cap && !task_row(w, w_len, &rows[*count])) return unreadable(c);
			if (*count < cap) (*count)++;
			read++;
		}
		index += read;
		if (index >= got_total || *count >= cap) return FZN_RPC_OK;
		if (!read) return unreadable(c);
	}
	return unreadable(c);
}

static int task_done_text(fzn_rpc_t *c, const uint8_t id[32], int done) {
	char arg[96], hex[65];
	fzn_hex_encode(id, 32, hex);
	const int arg_len = snprintf(arg, sizeof arg, "note %s %s", hex, done ? "done" : "undone");
	if (arg_len < 0 || (size_t)arg_len >= sizeof arg) return encode_failed(c);
	const char *rest = NULL;
	size_t rest_len = 0;
	return fzn_rpc_node(c, "set", arg, (size_t)arg_len, &rest, &rest_len);
}

static int alarm_put_off_text(fzn_rpc_t *c, const uint8_t id[32], uint32_t seconds) {
	char arg[112], hex[65];
	fzn_hex_encode(id, 32, hex);
	const int arg_len = seconds ? snprintf(arg, sizeof arg, "note %s snooze %u", hex, (unsigned)seconds)
	                            : snprintf(arg, sizeof arg, "note %s dismiss", hex);
	if (arg_len < 0 || (size_t)arg_len >= sizeof arg) return encode_failed(c);
	const char *rest = NULL;
	size_t rest_len = 0;
	return fzn_rpc_node(c, "set", arg, (size_t)arg_len, &rest, &rest_len);
}

static int occurrence_skip_text(fzn_rpc_t *c, const uint8_t id[32], int64_t start) {
	char arg[112], hex[65];
	if (start < 0) return encode_failed(c);
	fzn_hex_encode(id, 32, hex);
	const int arg_len = snprintf(arg, sizeof arg, "note %s skip %lld", hex, (long long)start);
	if (arg_len < 0 || (size_t)arg_len >= sizeof arg) return encode_failed(c);
	const char *rest = NULL;
	size_t rest_len = 0;
	return fzn_rpc_node(c, "set", arg, (size_t)arg_len, &rest, &rest_len);
}

static int occurrence_detach_text(fzn_rpc_t *c, const uint8_t id[32], int64_t start, uint8_t made[32]) {
	char arg[112], hex[65];
	if (start < 0 || !made) return encode_failed(c);
	fzn_hex_encode(id, 32, hex);
	const int arg_len = snprintf(arg, sizeof arg, "note %s detach %lld", hex, (long long)start);
	if (arg_len < 0 || (size_t)arg_len >= sizeof arg) return encode_failed(c);
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "set", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	return rest_len == 64 && node_key(rest, 64, made) ? FZN_RPC_OK : unreadable(c);
}

static int occurrence_split_text(fzn_rpc_t *c, const uint8_t id[32], int64_t start, uint8_t made[32]) {
	char arg[112], hex[65];
	if (start < 0 || !made) return encode_failed(c);
	fzn_hex_encode(id, 32, hex);
	const int arg_len = snprintf(arg, sizeof arg, "note %s split %lld", hex, (long long)start);
	if (arg_len < 0 || (size_t)arg_len >= sizeof arg) return encode_failed(c);
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "set", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	return rest_len == 64 && node_key(rest, 64, made) ? FZN_RPC_OK : unreadable(c);
}

int fzn_rpc_person_merge(fzn_rpc_t *c, const uint8_t keep[32], const uint8_t other[32]) {
	char arg[160], a[65], b[65];
	if (!keep || !other) return encode_failed(c);
	{
		uint8_t body[64], req[72];
		uint32_t body_len = 0, n = 0;
		int text = 0;
		if (fzn_contacts_local_person_merge_build(body, sizeof body, keep, other, &body_len) == SITU_OK
		    && fzn_contacts_local_message_build_person_merge(req, sizeof req, (uint8_t)FZN_CMD_CONTACTS, body, body_len, &n)
		               == SITU_OK) {
			const int rc = moved_binary(c, req, n, &moved, &text);
			if (!text) return rc;
		}
	}
	fzn_hex_encode(keep, 32, a);
	fzn_hex_encode(other, 32, b);
	const int arg_len = snprintf(arg, sizeof arg, "note %s merge %s", a, b);
	if (arg_len < 0 || (size_t)arg_len >= sizeof arg) return encode_failed(c);
	const char *rest = NULL;
	size_t rest_len = 0;
	return fzn_rpc_node(c, "set", arg, (size_t)arg_len, &rest, &rest_len);
}

/* `ID,EMAIL,PHONE,NAME`, sec 1646: a value past its room is cut, as a
 * title is. */
static int person_row(const char *w, size_t n, fzn_rpc_person_row_t *r) {
	const char *end = w + n, *c1 = memchr(w, ',', n), *c2, *c3;
	int cut = 0;
	if (!c1 || !(c2 = memchr(c1 + 1, ',', (size_t)(end - c1 - 1))) || !(c3 = memchr(c2 + 1, ',', (size_t)(end - c2 - 1))))
		return 0;
	memset(r, 0, sizeof(*r));
	if (!node_key(w, (size_t)(c1 - w), r->id)) return 0;
	if (!node_unescape(c1 + 1, (size_t)(c2 - c1 - 1), r->email, sizeof r->email - 1, &r->email_len, &cut)) return 0;
	r->email[r->email_len] = '\0';
	if (!node_unescape(c2 + 1, (size_t)(c3 - c2 - 1), r->phone, sizeof r->phone - 1, &r->phone_len, &cut)) return 0;
	r->phone[r->phone_len] = '\0';
	if (!node_unescape(c3 + 1, (size_t)(end - c3 - 1), r->name, sizeof r->name - 1, &r->name_len, &cut)) return 0;
	r->name[r->name_len] = '\0';
	return 1;
}

/* THE ADDRESS BOOK IN BINARY, 2026-12-23: a page row, an entry a row,
 * page after page as the verb's are asked. */
static int people_binary(fzn_rpc_t *c, fzn_rpc_person_row_t *rows, size_t cap, size_t *count, size_t *total,
                         int *text) {
	size_t index = 0;
	for (unsigned page = 0; page < (1u << 20); page++) {
		uint8_t body[8], req[16];
		uint32_t body_len = 0, n = 0;
		size_t read = 0;
		if (fzn_contacts_local_people_ask_build(body, sizeof body, (uint32_t)index, &body_len) != SITU_OK
		    || fzn_contacts_local_message_build_people(req, sizeof req, (uint8_t)FZN_CMD_CONTACTS, body, body_len, &n)
		               != SITU_OK) {
			*text = 1;
			return FZN_RPC_OK;
		}
		const int rc = moved_binary(c, req, n, &moved, text);
		if (rc != FZN_RPC_OK || *text) return rc;
		if (!moved.n) return unreadable(c);
		for (size_t i = 0; i < moved.n; i++) {
			situ_msg_t m;
			situ_view_t v, b;
			situ_msg_init(&m, moved.rows[i], (uint32_t)moved.row_len[i]);
			if (fzn_contacts_local_message_view(&m, 0u, (uint32_t)moved.row_len[i], &v) != SITU_OK
			    || fzn_contacts_local_message_validate(v) != SITU_OK)
				return unreadable(c);
			const unsigned op = fzn_contacts_local_message_op_get(v);
			if (i == 0) {
				if (op != FZN_CONTACTS_LOCAL_OP_PEOPLE_PAGE
				    || fzn_contacts_local_message_body_people_page_view(v, &b) != SITU_OK
				    || fzn_contacts_local_people_page_from_get(b) != index)
					return unreadable(c);
				*total = fzn_contacts_local_people_page_total_get(b);
				continue;
			}
			if (op != FZN_CONTACTS_LOCAL_OP_PERSON_ROW
			    || fzn_contacts_local_message_body_person_row_view(v, &b) != SITU_OK)
				return unreadable(c);
			read++;
			if (*count >= cap) continue;
			fzn_rpc_person_row_t *r = &rows[(*count)++];
			memset(r, 0, sizeof *r);
			memcpy(r->id, fzn_contacts_local_person_row_id_ptr(b), 32);
			r->name_len = fzn_contacts_local_person_row_name_len(b);
			if (r->name_len > sizeof r->name - 1) r->name_len = sizeof r->name - 1;
			memcpy(r->name, fzn_contacts_local_person_row_name_ptr(b), r->name_len);
			r->email_len = fzn_contacts_local_person_row_email_len(b);
			if (r->email_len > sizeof r->email - 1) r->email_len = sizeof r->email - 1;
			memcpy(r->email, fzn_contacts_local_person_row_email_ptr(b), r->email_len);
			r->phone_len = fzn_contacts_local_person_row_phone_len(b);
			if (r->phone_len > sizeof r->phone - 1) r->phone_len = sizeof r->phone - 1;
			memcpy(r->phone, fzn_contacts_local_person_row_phone_ptr(b), r->phone_len);
		}
		index += read;
		if (index >= *total || *count >= cap) return FZN_RPC_OK;
		if (!read) return unreadable(c);
	}
	return unreadable(c);
}

/* THE ADDRESS BOOK WHOLE, fuzznet sec 2007: one request the node answers
 * from one reading of its notes, a row each and then its STATUS, where a
 * page a reply line long took 29 requests and 1.3 s for 300 entries. Rows
 * past `cap` are counted and passed over, so `*total` is every row. *text
 * 1 for the pages to be asked: a node of before. */
struct book_answer {
	fzn_rpc_person_row_t *people;
	size_t cap, *count, *total;
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void book_each(void *ctx, const uint8_t *msg, size_t len) {
	struct book_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0, n;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_notes_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_notes_local_message_validate(v) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (a->people && fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_PERSON_ROW
	           && fzn_notes_local_message_body_person_row_view(v, &b) == SITU_OK) {
		(*a->total)++;
		if (*a->count >= a->cap) return;
		fzn_rpc_person_row_t *r = &a->people[(*a->count)++];
		memset(r, 0, sizeof *r);
		memcpy(r->id, fzn_notes_local_person_row_id_ptr(b), 32);
		n = fzn_notes_local_person_row_name_len(b);
		r->name_len = n < sizeof r->name - 1 ? n : sizeof r->name - 1;
		memcpy(r->name, fzn_notes_local_person_row_name_ptr(b), r->name_len);
		n = fzn_notes_local_person_row_email_len(b);
		r->email_len = n < sizeof r->email - 1 ? n : sizeof r->email - 1;
		memcpy(r->email, fzn_notes_local_person_row_email_ptr(b), r->email_len);
		n = fzn_notes_local_person_row_phone_len(b);
		r->phone_len = n < sizeof r->phone - 1 ? n : sizeof r->phone - 1;
		memcpy(r->phone, fzn_notes_local_person_row_phone_ptr(b), r->phone_len);
	} else
		a->bad = 1;
}

static int book_binary(fzn_rpc_t *c, struct book_answer *a, int *text) {
	uint8_t body[8], req[16];
	uint32_t body_len = 0, n = 0;
	*text = 0;
	if (fzn_notes_local_people_ask_build(body, sizeof body, 0u, &body_len) != SITU_OK
	    || fzn_notes_local_message_build_people(req, sizeof req, (uint8_t)FZN_CMD_NOTES, body, body_len, &n)
	           != SITU_OK) {
		*text = 1;
		return FZN_RPC_OK;
	}
	const int rc = fzn_rpc_binary(c, req, n, book_each, a, text);
	if (rc != FZN_RPC_OK || *text) return rc;
	/* A NODE OF BEFORE calls the request malformed, which fzn_rpc_binary
	 * reads as `*text`. */
	if (a->bad || !a->status_seen) return unreadable(c);
	if (a->code != FZN_STATUS_OK)
		return fail(c, a->code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a->why[0] ? a->why : "the node refused it");
	return FZN_RPC_OK;
}

int fzn_rpc_people(fzn_rpc_t *c, fzn_rpc_person_row_t *rows, size_t cap, size_t *count, size_t *total) {
	char arg[48];
	size_t index = 0;
	*count = 0;
	*total = 0;
	{
		struct book_answer a;
		int text = 0;
		memset(&a, 0, sizeof a);
		a.people = rows;
		a.cap = cap;
		a.count = count;
		a.total = total;
		const int rc = book_binary(c, &a, &text);
		if (!text) return rc;
		*count = 0;
		*total = 0;
	}
	{
		int text = 0;
		const int rc = people_binary(c, rows, cap, count, total, &text);
		if (!text) return rc;
		*count = 0;
		*total = 0;
	}
	for (unsigned page = 0; page < (1u << 20); page++) {
		const int arg_len = snprintf(arg, sizeof arg, "people %zu", index);
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, got_total = 0, got_index = 0;
		if (arg_len < 0 || (size_t)arg_len >= sizeof arg) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "too long");
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &got_total) || !node_number(rest, rest_len, &at, &got_index)
		    || got_index != index)
			return unreadable(c);
		*total = got_total;
		const char *q = rest + at, *e = rest + rest_len, *w;
		size_t w_len, read = 0;
		while (node_word(&q, e, &w, &w_len)) {
			if (*count < cap && !person_row(w, w_len, &rows[*count])) return unreadable(c);
			if (*count < cap) (*count)++;
			read++;
		}
		index += read;
		if (index >= got_total || *count >= cap) return FZN_RPC_OK;
		if (!read) return unreadable(c);
	}
	return unreadable(c);
}

/* `ID,DATE,FROM,SUBJECT`, sec 1653: a value past its room is cut, as a
 * title is. */
/* ` ID,DATE,FROM,SUBJECT`, or with `threads` ` ID,DATE,DEPTH,FROM,SUBJECT`
 * (fuzznet sec 1662). */
/* ID,DATE[,DEPTH],READ,FLAGGED,FROM,SUBJECT */
static int mail_row(const char *w, size_t n, int threads, fzn_rpc_mail_row_t *r) {
	const char *end = w + n, *c1 = memchr(w, ',', n), *c2, *c3, *cd = NULL, *cr, *cf;
	uint64_t date = 0, depth = 0;
	int cut = 0;
	if (!c1 || !(c2 = memchr(c1 + 1, ',', (size_t)(end - c1 - 1))))
		return 0;
	if (threads) {
		cd = c2;
		if (!(c2 = memchr(cd + 1, ',', (size_t)(end - cd - 1)))) return 0;
	}
	/* READ, sec 1693: the field before the sender. */
	cr = c2;
	if (!(cf = memchr(cr + 1, ',', (size_t)(end - cr - 1))) || cf - cr != 2 || (cr[1] != '0' && cr[1] != '1'))
		return 0;
	/* FLAGGED, sec 1698: after READ. */
	if (!(c2 = memchr(cf + 1, ',', (size_t)(end - cf - 1))) || c2 - cf != 2 || (cf[1] != '0' && cf[1] != '1'))
		return 0;
	if (!(c3 = memchr(c2 + 1, ',', (size_t)(end - c2 - 1))))
		return 0;
	memset(r, 0, sizeof(*r));
	if (!node_key(w, (size_t)(c1 - w), r->id)) return 0;
	if (!node_u64(c1 + 1, (size_t)((cd ? cd : cr) - c1 - 1), &date) || date > (uint64_t)INT64_MAX) return 0;
	r->date = (int64_t)date;
	if (cd) {
		if (!node_u64(cd + 1, (size_t)(cr - cd - 1), &depth) || depth > 255u) return 0;
		r->depth = (uint8_t)depth;
	}
	r->read = cr[1] == '1';
	r->flagged = cf[1] == '1';
	if (!node_unescape(c2 + 1, (size_t)(c3 - c2 - 1), r->from, sizeof r->from - 1, &r->from_len, &cut)) return 0;
	r->from[r->from_len] = '\0';
	if (!node_unescape(c3 + 1, (size_t)(end - c3 - 1), r->subject, sizeof r->subject - 1, &r->subject_len, &cut))
		return 0;
	r->subject[r->subject_len] = '\0';
	return 1;
}

/* THE MAIL IN BINARY, sec 2002: a head with how many there are, a row a
 * mail, then a STATUS -- `list mail [threads]` in one request, as many
 * rows as the caller has room for. */
struct mail_answer {
	fzn_rpc_mail_row_t *rows;
	size_t cap, count, total;
	int bad, head_seen, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void mail_each(void *ctx, const uint8_t *msg, size_t len) {
	struct mail_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_notes_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_notes_local_message_validate(v) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (!a->head_seen && fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_MAIL_HEAD
	    && fzn_notes_local_message_body_mail_head_view(v, &b) == SITU_OK) {
		a->head_seen = 1;
		a->total = fzn_notes_local_mail_head_total_get(b);
		return;
	}
	/* A ROW BEFORE THE HEAD, or past the room asked for, is no answer. */
	if (!a->head_seen || a->count >= a->cap || fzn_notes_local_message_op_get(v) != FZN_NOTES_LOCAL_OP_MAIL_ROW
	    || fzn_notes_local_message_body_mail_row_view(v, &b) != SITU_OK
	    || fzn_notes_local_mail_row_date_get(b) > (uint64_t)INT64_MAX) {
		a->bad = 1;
		return;
	}
	fzn_rpc_mail_row_t *r = &a->rows[a->count++];
	memset(r, 0, sizeof(*r));
	memcpy(r->id, fzn_notes_local_mail_row_id_ptr(b), 32);
	r->date = (int64_t)fzn_notes_local_mail_row_date_get(b);
	r->depth = fzn_notes_local_mail_row_depth_get(b);
	r->read = fzn_notes_local_mail_row_read_get(b) != 0;
	r->flagged = fzn_notes_local_mail_row_flagged_get(b) != 0;
	r->from_len = fzn_notes_local_mail_row_sender_len(b);
	if (r->from_len > sizeof r->from - 1) r->from_len = sizeof r->from - 1;
	memcpy(r->from, fzn_notes_local_mail_row_sender_ptr(b), r->from_len);
	r->subject_len = fzn_notes_local_mail_row_subject_len(b);
	if (r->subject_len > sizeof r->subject - 1) r->subject_len = sizeof r->subject - 1;
	memcpy(r->subject, fzn_notes_local_mail_row_subject_ptr(b), r->subject_len);
}

static int mail_binary(fzn_rpc_t *c, int threads, size_t from, fzn_rpc_mail_row_t *rows, size_t cap, size_t *count,
                       size_t *total, int *text) {
	uint8_t row[16], msg[24];
	uint32_t row_len = 0, msg_len = 0;
	struct mail_answer a;
	const uint32_t want = cap > UINT32_MAX ? UINT32_MAX : (uint32_t)cap;
	if (from > UINT32_MAX) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "past the last mail");
	if (fzn_notes_local_mail_build(row, sizeof row, (uint8_t)(threads ? 1 : 0), (uint32_t)from, want, &row_len) != SITU_OK
	    || fzn_notes_local_message_build_mail(msg, sizeof msg, (uint8_t)FZN_CMD_NOTES, row, row_len, &msg_len) != SITU_OK)
		return encode_failed(c);
	memset(&a, 0, sizeof a);
	a.rows = rows;
	a.cap = cap;
	const int rc = fzn_rpc_binary(c, msg, msg_len, mail_each, &a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a.bad || !a.status_seen) return unreadable(c); /* the mail cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	if (!a.head_seen || a.count > a.total) return unreadable(c);
	*count = a.count;
	*total = a.total;
	return FZN_RPC_OK;
}

static int mail_list(fzn_rpc_t *c, int threads, size_t from, fzn_rpc_mail_row_t *rows, size_t cap, size_t *count,
                     size_t *total) {
	char arg[48];
	size_t index = from;
	*count = 0;
	*total = 0;
	{
		/* IN BINARY FIRST, sec 2002; by the verb, page by page, where the
		 * node reads none. */
		int text = 0;
		const int rc = mail_binary(c, threads, from, rows, cap, count, total, &text);
		if (!text) return rc;
		*count = 0;
		*total = 0;
	}
	for (unsigned page = 0; page < (1u << 20); page++) {
		const int arg_len = snprintf(arg, sizeof arg, threads ? "mail threads %zu" : "mail %zu", index);
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, got_total = 0, got_index = 0;
		if (arg_len < 0 || (size_t)arg_len >= sizeof arg) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "too long");
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &got_total) || !node_number(rest, rest_len, &at, &got_index)
		    || got_index != index)
			return unreadable(c);
		*total = got_total;
		const char *q = rest + at, *e = rest + rest_len, *w;
		size_t w_len, read = 0;
		while (node_word(&q, e, &w, &w_len)) {
			if (*count < cap && !mail_row(w, w_len, threads, &rows[*count])) return unreadable(c);
			if (*count < cap) (*count)++;
			read++;
		}
		index += read;
		if (index >= got_total || *count >= cap) return FZN_RPC_OK;
		if (!read) return unreadable(c);
	}
	return unreadable(c);
}

int fzn_rpc_mail(fzn_rpc_t *c, fzn_rpc_mail_row_t *rows, size_t cap, size_t *count, size_t *total) {
	return mail_list(c, 0, 0, rows, cap, count, total);
}

int fzn_rpc_mail_threads(fzn_rpc_t *c, fzn_rpc_mail_row_t *rows, size_t cap, size_t *count, size_t *total) {
	return mail_list(c, 1, 0, rows, cap, count, total);
}

int fzn_rpc_mail_page(fzn_rpc_t *c, int threads, size_t from, fzn_rpc_mail_row_t *rows, size_t cap, size_t *count,
                      size_t *total) {
	return mail_list(c, threads ? 1 : 0, from, rows, cap, count, total);
}

int fzn_rpc_mail_read_set(fzn_rpc_t *c, const uint8_t id[32], int read, int *changed) {
	{
		uint8_t body[40];
		uint32_t body_len = 0;
		int text = 0;
		const int rc = moved_messages_ask(c, fzn_messages_local_mail_read_build(body, sizeof body, id, (uint8_t)(read ? 1 : 0), &body_len),
		                                  body, &body_len, fzn_messages_local_message_build_mail_read, &text);
		if (!text) {
			if (rc == FZN_RPC_OK && changed) *changed = strcmp(moved.why, "unchanged") != 0;
			return rc;
		}
	}
	char arg[96], hex[65];
	fzn_hex_encode(id, 32, hex);
	const int arg_len = snprintf(arg, sizeof arg, "mail %s %s", hex, read ? "read" : "unread");
	if (arg_len < 0 || (size_t)arg_len >= sizeof arg) return encode_failed(c);
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "set", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (changed) *changed = !(rest_len == 9 && !memcmp(rest, "unchanged", 9));
	return FZN_RPC_OK;
}

int fzn_rpc_mail_unread(fzn_rpc_t *c, size_t *count) {
	const char *rest = NULL;
	size_t rest_len = 0;
	uint64_t n = 0;
	if (!count) return encode_failed(c);
	{
		uint32_t got = 0, none = 0;
		uint8_t more = 0;
		int text = 0;
		const int brc = moved_messages_ask(c, SITU_OK, NULL, &none, fzn_messages_local_message_build_mail_unread, &text);
		if (!text) {
			if (brc != FZN_RPC_OK) return brc;
			if (!moved_count(&got, &more)) return unreadable(c);
			*count = got;
			return FZN_RPC_OK;
		}
	}
	const int rc = fzn_rpc_node(c, "get", "mail unread", 11u, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_u64(rest, rest_len, &n) || n > SIZE_MAX) return unreadable(c);
	*count = (size_t)n;
	return FZN_RPC_OK;
}

/* ` SIZE,TYPE,NAME`, sec 1643: SIZE `-` where the node cannot say. */
static int part_row(const char *w, size_t n, fzn_rpc_mail_part_t *r) {
	const char *end = w + n, *c1 = memchr(w, ',', n), *c2;
	size_t type_len = 0;
	int cut = 0;
	if (!c1 || !(c2 = memchr(c1 + 1, ',', (size_t)(end - c1 - 1)))) return 0;
	memset(r, 0, sizeof(*r));
	if (c1 - w == 1 && w[0] == '-') {
		r->size = FZN_RPC_PART_SIZE_UNKNOWN;
	} else if (!node_u64(w, (size_t)(c1 - w), &r->size)) {
		return 0;
	}
	if (!node_unescape(c1 + 1, (size_t)(c2 - c1 - 1), r->type, sizeof r->type - 1, &type_len, &cut) || cut) return 0;
	r->type[type_len] = '\0';
	if (!node_unescape(c2 + 1, (size_t)(end - c2 - 1), r->name, sizeof r->name - 1, &r->name_len, &cut)) return 0;
	r->name[r->name_len] = '\0';
	return 1;
}

static int note_parts_text(fzn_rpc_t *c, const uint8_t id[32], fzn_rpc_mail_part_t *rows, size_t cap, size_t *count,
                           size_t *total) {
	char arg[96], hex[65];
	size_t index = 0;
	*count = 0;
	*total = 0;
	fzn_hex_encode(id, 32, hex);
	for (unsigned page = 0; page < (1u << 20); page++) {
		const int arg_len = snprintf(arg, sizeof arg, "note %s parts %zu", hex, index);
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, got_total = 0, got_index = 0;
		if (arg_len < 0 || (size_t)arg_len >= sizeof arg) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "too long");
		const int rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &got_total) || !node_number(rest, rest_len, &at, &got_index)
		    || got_index != index)
			return unreadable(c);
		*total = got_total;
		const char *q = rest + at, *e = rest + rest_len, *w;
		size_t w_len, read = 0;
		while (node_word(&q, e, &w, &w_len)) {
			if (*count < cap && !part_row(w, w_len, &rows[*count])) return unreadable(c);
			if (*count < cap) (*count)++;
			read++;
		}
		index += read;
		if (index >= got_total || *count >= cap) return FZN_RPC_OK;
		if (!read) return unreadable(c);
	}
	return unreadable(c);
}

static int note_part_write_text(fzn_rpc_t *c, const uint8_t id[32], size_t index, const char *path, uint64_t *size) {
	char arg[96 + 512], hex[65];
	const size_t path_len = path ? strlen(path) : 0u;
	/* THE NODE's FILE SYSTEM, sec 662: an absolute path, on one line. */
	if (!path_len || path[0] != '/' || path_len >= 512u || memchr(path, '\n', path_len) || memchr(path, '\r', path_len))
		return encode_failed(c);
	fzn_hex_encode(id, 32, hex);
	const int arg_len = snprintf(arg, sizeof arg, "note %s part %zu %s", hex, index, path);
	if (arg_len < 0 || (size_t)arg_len >= sizeof arg) return encode_failed(c);
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_u64(rest, rest_len, size)) return unreadable(c);
	return FZN_RPC_OK;
}

static int note_versions_text(fzn_rpc_t *c, const uint8_t id[32], size_t from, fzn_rpc_note_version_t *rows,
                              size_t cap, size_t *count, size_t *total) {
	char arg[128], hex[65];
	fzn_hex_encode(id, 32, hex);
	*count = *total = 0;
	while (*count < cap) {
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, first = 0, took = 0;
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)snprintf(arg, sizeof arg, "history %s %zu", hex, from + *count),
		                            &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, total) || !node_number(rest, rest_len, &at, &first)) return unreadable(c);
		while (*count < cap) {
			while (at < rest_len && rest[at] == ' ') at++;
			if (at >= rest_len) break;
			const char *w = rest + at, *end = memchr(w, ' ', rest_len - at);
			const size_t n = end ? (size_t)(end - w) : rest_len - at;
			const char *one = memchr(w, ',', n), *two = one ? memchr(one + 1, ',', n - (size_t)(one + 1 - w)) : NULL,
			           *three = two ? memchr(two + 1, ',', n - (size_t)(two + 1 - w)) : NULL;
			fzn_rpc_note_version_t *r = &rows[*count];
			size_t title_len = 0;
			at += n;
			if (!three || two - one - 1 != 16 || !node_u64(w, (size_t)(one - w), &r->ms)) return unreadable(c);
			const size_t raw = n - (size_t)(three + 1 - w);
			memcpy(r->writer, one + 1, 16);
			r->writer[16] = '\0';
			r->here = three - two - 1 == 4 && !memcmp(two + 1, "here", 4);
			if (raw && !fzn_unescape((const uint8_t *)three + 1, raw, (uint8_t *)r->title, FZN_RPC_NOTES_TITLE_MAX, &title_len))
				return unreadable(c);
			r->title[title_len] = '\0';
			(*count)++;
			took++;
		}
		/* ALL OF THEM, or a page that says nothing, which would be asked for ever. */
		if (from + *count >= *total || !took) break;
	}
	return FZN_RPC_OK;
}

static int note_version_write_text(fzn_rpc_t *c, const uint8_t id[32], size_t n, const char *path, uint64_t *size) {
	char arg[128 + 512], hex[65];
	const size_t path_len = path ? strlen(path) : 0u;
	if (!path_len || path[0] != '/' || path_len >= 512u || memchr(path, '\n', path_len) || memchr(path, '\r', path_len))
		return encode_failed(c);
	fzn_hex_encode(id, 32, hex);
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "get", arg, (size_t)snprintf(arg, sizeof arg, "history %s %zu file %s", hex, n, path), &rest,
	                            &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	return node_u64(rest, rest_len, size) ? FZN_RPC_OK : unreadable(c);
}

/* ONE PAGE of a folder written out, sec 1657: `WRITTEN LEFT BYTES NEXT`,
 * NEXT 0 when done -- for a caller saying how far between pages. */
static int folder_write_page_text(fzn_rpc_t *c, const uint8_t folder[32], enum fzn_rpc_folder_format format,
                                  const char *path, size_t from, size_t *written, size_t *left_out, uint64_t *bytes,
                                  size_t *next) {
	static const char *const words[] = { "mbox", "vcf", "ics" };
	char arg[128 + 512], hex[65];
	const size_t path_len = path ? strlen(path) : 0u;
	/* THE NODE's FILE SYSTEM, sec 662: an absolute path, on one line. */
	if (!path_len || path[0] != '/' || path_len >= 512u || memchr(path, '\n', path_len) || memchr(path, '\r', path_len)
	    || (unsigned)format > (unsigned)FZN_RPC_FOLDER_ICS)
		return encode_failed(c);
	fzn_hex_encode(folder, 32, hex);
	*written = 0;
	*left_out = 0;
	*bytes = 0;
	*next = 0;
	const int arg_len = from ? snprintf(arg, sizeof arg, "note %s %s %zu %s", hex, words[format], from, path)
	                         : snprintf(arg, sizeof arg, "note %s %s %s", hex, words[format], path);
	if (arg_len < 0 || (size_t)arg_len >= sizeof arg) return encode_failed(c);
	const char *rest = NULL, *space;
	size_t rest_len = 0, at = 0, w = 0, l = 0, n = 0;
	uint64_t b = 0;
	const int rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_number(rest, rest_len, &at, &w) || !node_number(rest, rest_len, &at, &l) || at >= rest_len
	    || !(space = memchr(rest + at, ' ', rest_len - at)) || !node_u64(rest + at, (size_t)(space - (rest + at)), &b))
		return unreadable(c);
	at = (size_t)(space - rest) + 1u;
	if (!node_number(rest, rest_len, &at, &n) || at != rest_len || (n && n <= from))
		return unreadable(c);
	*written = w;
	*left_out = l;
	*bytes = b;
	*next = n;
	return FZN_RPC_OK;
}

int fzn_rpc_notes_folder_write(fzn_rpc_t *c, const uint8_t folder[32], enum fzn_rpc_folder_format format,
                               const char *path, size_t *written, size_t *left_out, uint64_t *bytes) {
	size_t from = 0;

	*written = 0;
	*left_out = 0;
	*bytes = 0;
	/* A PAGE AT A TIME, fuzznet sec 1657, as an import is read. The bound is
	 * a node that never says it is done. */
	for (unsigned page = 0; page < 65536u; page++) {
		size_t w = 0, l = 0, next = 0;
		uint64_t b = 0;
		const int rc = fzn_rpc_notes_folder_write_page(c, folder, format, path, from, &w, &l, &b, &next);
		if (rc != FZN_RPC_OK) return rc;
		*written += w;
		*left_out += l;
		*bytes += b;
		if (!next) return FZN_RPC_OK;
		from = next;
	}
	return unreadable(c);
}

int fzn_rpc_notes_add(fzn_rpc_t *c, const uint8_t parent[32], const char *title,
                       size_t title_len, const char *text, size_t text_len,
                       uint64_t created_at_ms, int skip_if_exists, uint16_t content_type,
                       fzn_rpc_notes_add_resp_t *out) {
	(void)created_at_ms; /* fuzznetd stamps a note when it writes it */
	return node_notes_add(c, parent, title, title_len, text, text_len, skip_if_exists,
	                      content_type, out);
}

static int node_note_ref(fzn_rpc_t *c, const char *tree, const uint8_t id[32], uint8_t root[32],
                         uint8_t key[32], uint64_t *length) {
	{
		/* IN BINARY FIRST, sec 2002: the tree's sharer from its words. */
		uint8_t sharer[32];
		int text = 0;
		const int shared = !strncmp(tree, "shared ", 7) && node_key(tree + 7, strlen(tree + 7), sharer);
		const int rc = note_ref_binary(c, shared ? sharer : NULL, id, root, key, length, &text);
		if (!text) return rc;
	}
	char hex[65], arg[80 + 64 + 8];
	fzn_hex_encode(id, 32, hex);
	const int arg_len = snprintf(arg, sizeof arg, "%s %s ref", tree, hex);
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	return node_ref(rest, rest_len, root, key, length) ? FZN_RPC_OK : unreadable(c);
}

int fzn_rpc_note_ref(fzn_rpc_t *c, const uint8_t id[32], const uint8_t *from, int from_group,
                      uint8_t root[32], uint8_t key[32], uint64_t *length) {
	char tree[80];
	if (!from) return node_note_ref(c, "note", id, root, key, length);
	if (!from_group) {
		node_shared_tree(from, tree);
		return node_note_ref(c, tree, id, root, key, length);
	}
	/* A group's notebook: in whichever sharer's tree holds the note, as a
	 * note shown there is found (node_group_notes_show). */
	uint8_t keys[NODE_GROUP_SHARERS_MAX][32];
	size_t n = 0;
	int rc = node_group_sharers(c, from, keys, &n);
	if (rc != FZN_RPC_OK) return rc;
	rc = fail(c, FZN_RPC_ERR_STORAGE_IO, "no such note in the group's notebook");
	for (size_t i = 0; i < n; i++) {
		node_shared_tree(keys[i], tree);
		rc = node_note_ref(c, tree, id, root, key, length);
		if (rc == FZN_RPC_OK) return FZN_RPC_OK;
	}
	return rc;
}

/* `get note ID meta`: `ok COLOUR LABELS` (fuzznet sec 869), LABELS escaped
 * with the NUL between two as `%00`. */
static int note_meta_text(fzn_rpc_t *c, const uint8_t id[32], char *labels, size_t cap, size_t *len,
                          uint32_t *colour) {
	*len = 0;
	*colour = 0;
	char arg[8 + 64 + 8], hex[65];
	fzn_hex_encode(id, 32, hex);
	const int arg_len = snprintf(arg, sizeof arg, "note %s meta", hex);
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	uint32_t v = 0;
	if (rest_len < 8 || (rest_len > 8 && rest[8] != ' ')) return unreadable(c);
	for (size_t i = 0; i < 8; i++) {
		const char ch = rest[i];
		const int d = ch >= '0' && ch <= '9'   ? ch - '0'
		              : ch >= 'a' && ch <= 'f' ? ch - 'a' + 10
		              : ch >= 'A' && ch <= 'F' ? ch - 'A' + 10
		                                       : -1;
		if (d < 0) return unreadable(c);
		v = v << 4 | (uint32_t)d;
	}
	int cut = 0;
	if (rest_len > 9 && !node_unescape(rest + 9, rest_len - 9, labels, cap, len, &cut))
		return unreadable(c);
	if (cut) return fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "that note's labels are longer than kept here");
	*colour = v;
	return FZN_RPC_OK;
}

/* `set note ID labels [LABEL]...`: `labels` NUL between two, each escaped
 * as one word; none clears them. An empty label, or the lot past what one
 * request carries, is refused here in words. */
static int note_labels_set_text(fzn_rpc_t *c, const uint8_t id[32], const char *labels, size_t len) {
	char arg[FZN_REQUEST_MAX], hex[65];
	fzn_hex_encode(id, 32, hex);
	int at = snprintf(arg, sizeof arg, "note %s labels", hex);
	size_t from = 0;
	while (len && from <= len) {
		const char *end = memchr(labels + from, 0, len - from);
		const size_t one = end ? (size_t)(end - (labels + from)) : len - from;
		if (!one) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "a label cannot be empty");
		size_t wrote = 0;
		if ((size_t)at + 1 >= sizeof arg ||
		    fzn_escape((const uint8_t *)labels + from, one, arg + at + 1,
		               sizeof arg - 5u - (size_t)at - 1, &wrote) != one)
			return node_unasked(c, FZN_RPC_ERR_MALFORMED, "those labels are too long to send");
		arg[at] = ' ';
		at += 1 + (int)wrote;
		from += one + 1;
	}
	return node_ack(c, "set", arg, at);
}

int fzn_rpc_notes_edit(fzn_rpc_t *c, const uint8_t id[32], uint8_t fields, const char *title,
                        size_t title_len, const char *text, size_t text_len) {
	return node_notes_edit(c, id, fields, title, title_len, text, text_len);
}

int fzn_rpc_notes_share(fzn_rpc_t *c, const uint8_t subtree[32], const char *peer,
                         size_t peer_len, int to_group, int backfill,
                         fzn_rpc_notes_share_resp_t *out) {
	memset(out, 0, sizeof(*out));
	out->sub_cmd = FZN_RPC_NOTES_SUBCMD_SHARE; /* fuzznetd counts nothing withheld */
	return node_notes_share(c, 1, subtree, peer, peer_len, to_group, backfill);
}

int fzn_rpc_notes_unshare(fzn_rpc_t *c, const uint8_t subtree[32], const char *peer,
                           size_t peer_len, int to_group) {
	return node_notes_share(c, 0, subtree, peer, peer_len, to_group, 0);
}

int fzn_rpc_notes_shares(fzn_rpc_t *c, fzn_rpc_notes_shares_resp_t *out) {
	return node_notes_shares(c, out);
}

int fzn_rpc_notes_shares_outgoing(fzn_rpc_t *c, fzn_rpc_notes_shares_resp_t *out) {
	return node_shares_out(c, out);
}

/* THE TRASH EMPTIED IN BINARY, sec 1220: a row, QUEUED and PENDING, then
 * a STATUS. */
struct trash_answer {
	uint64_t queued, pending;
	int rows, bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void trash_each(void *ctx, const uint8_t *msg, size_t len) {
	struct trash_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->rows || a->status_seen || len > UINT32_MAX
	    || fzn_notes_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_notes_local_message_validate(v) != SITU_OK
	    || fzn_notes_local_message_op_get(v) != FZN_NOTES_LOCAL_OP_TRASH_EMPTIED
	    || fzn_notes_local_message_body_trash_emptied_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	a->queued = fzn_notes_local_trash_emptied_queued_get(b);
	a->pending = fzn_notes_local_trash_emptied_pending_get(b);
	a->rows++;
}

int fzn_rpc_notes_empty_trash(fzn_rpc_t *c, fzn_rpc_notes_empty_trash_resp_t *out) {
	static const uint8_t ask[] = { FZN_CMD_NOTES, FZN_NOTES_LOCAL_OP_TRASH_EMPTY };
	struct trash_answer a;
	int text = 0;
	memset(out, 0, sizeof *out);
	memset(&a, 0, sizeof a);
	const int rc = fzn_rpc_binary(c, ask, sizeof ask, trash_each, &a, &text);
	if (text) return node_notes_empty_trash(c, out);
	if (rc != FZN_RPC_OK) return rc;
	if (a.bad || !a.status_seen) return unreadable(c); /* the trash's answer cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	if (a.rows != 1) return unreadable(c); /* one row of figures, not none or two */
	out->queued = (size_t)a.queued;
	out->pending = (size_t)a.pending;
	return FZN_RPC_OK;
}

int fzn_rpc_note_share(fzn_rpc_t *c, const uint8_t subtree[32], const char *name, size_t name_len, int add,
                       int catch_up) {
	uint8_t row[32 + 3 + 64], msg[sizeof row + 8];
	uint32_t row_len = 0, msg_len = 0;
	int text = 0;
	if (!subtree || !name || !name_len || name_len > 64 || catch_up < -1 || catch_up > 1) return encode_failed(c);
	if (fzn_notes_local_share_build(row, sizeof row, subtree, (uint8_t)(add ? 1 : 0),
	                                (uint8_t)(catch_up < 0 ? 2 : catch_up), (const uint8_t *)name,
	                                (uint32_t)name_len, &row_len) != SITU_OK
	    || fzn_notes_local_message_build_share(msg, sizeof msg, (uint8_t)FZN_CMD_NOTES, row, row_len, &msg_len)
	               != SITU_OK)
		return encode_failed(c);
	const int rc = write_binary(c, msg, msg_len, 0, NULL, &text);
	if (!text) return rc;
	char hex[65], arg[16 + 65 + 64 + 16];
	fzn_hex_encode(subtree, 32, hex);
	int n = snprintf(arg, sizeof arg, "share %s %s", hex, node_who_word(name, name_len));
	if (add && catch_up >= 0 && n > 0)
		n += snprintf(arg + n, sizeof arg - (size_t)n, " backfill %d", catch_up);
	return node_ack(c, add ? "add" : "remove", arg, n);
}

int fzn_rpc_note_attach(fzn_rpc_t *c, const uint8_t *parent, const uint8_t ref[72], const char *title,
                        size_t title_len, uint8_t id[32]) {
	static const uint8_t top[32];
	uint8_t row[32 + 72 + 1 + 255], msg[sizeof row + 8];
	uint32_t row_len = 0, msg_len = 0;
	int text = 0;
	if (!ref || !id || !title || !title_len || title_len > 255) return encode_failed(c);
	if (fzn_notes_local_attach_build(row, sizeof row, parent ? parent : top, ref, (const uint8_t *)title,
	                                 (uint32_t)title_len, &row_len) != SITU_OK
	    || fzn_notes_local_message_build_attach(msg, sizeof msg, (uint8_t)FZN_CMD_NOTES, row, row_len, &msg_len)
	               != SITU_OK)
		return encode_failed(c);
	const int rc = write_binary(c, msg, msg_len, 1, id, &text);
	if (!text) return rc;
	char phex[65], rhex[145], arg[16 + 65 + 145 + 256];
	const char *rest = NULL;
	size_t rest_len = 0;
	fzn_hex_encode(parent ? parent : top, 32, phex);
	fzn_hex_encode(ref, 72, rhex);
	const int n = snprintf(arg, sizeof arg, "attachment %s %s %.*s", phex, rhex, (int)title_len, title);
	const int trc = fzn_rpc_node(c, "add", arg, (size_t)n, &rest, &rest_len);
	if (trc != FZN_RPC_OK) return trc;
	return rest_len == 64 && node_key(rest, 64, id) ? FZN_RPC_OK : unreadable(c);
}

/* ---- step 5 (sec 281) ---- */

/* THE GROUP WRITES IN BINARY, sec 1222: at most one row -- a group made's
 * id, an admin change's approvals, a backfill's answer -- then a STATUS. */
struct group_answer {
	uint8_t id[32];
	unsigned approvals, needed, on;
	int rows, kind, bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void group_answer_each(void *ctx, const uint8_t *msg, size_t len) {
	struct group_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->rows || a->status_seen || len > UINT32_MAX
	    || fzn_groups_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_groups_local_message_validate(v) != SITU_OK) {
		a->bad = 1;
		return;
	}
	a->kind = (int)fzn_groups_local_message_op_get(v);
	if (a->kind == FZN_GROUPS_LOCAL_OP_CREATED && fzn_groups_local_message_body_created_view(v, &b) == SITU_OK)
		memcpy(a->id, fzn_groups_local_created_id_ptr(b), 32);
	else if (a->kind == FZN_GROUPS_LOCAL_OP_PROPOSED && fzn_groups_local_message_body_proposed_view(v, &b) == SITU_OK) {
		a->approvals = fzn_groups_local_proposed_approvals_get(b);
		a->needed = fzn_groups_local_proposed_needed_get(b);
	} else if (a->kind == FZN_GROUPS_LOCAL_OP_BACKFILL_ROW
	           && fzn_groups_local_message_body_backfill_row_view(v, &b) == SITU_OK)
		a->on = fzn_groups_local_backfill_row_on_get(b);
	else {
		a->bad = 1;
		return;
	}
	a->rows++;
}

/* A group write `what` (node/groups_local.situ) asked in binary: `*text` 1
 * when the node reads none. */
static int group_change_binary(fzn_rpc_t *c, unsigned what, const char *group, size_t group_len, const char *who,
                               size_t who_len, struct group_answer *a, int *text) {
	uint8_t row[1 + 1 + 64 + 1 + 64], msg[sizeof row + 8];
	uint32_t row_len = 0, msg_len = 0;
	memset(a, 0, sizeof *a);
	if (group_len > 64 || who_len > 64) return encode_failed(c);
	if (what) {
		if (fzn_groups_local_change_build(row, sizeof row, (uint8_t)what, (const uint8_t *)group, (uint32_t)group_len,
		                                  (const uint8_t *)who, (uint32_t)who_len, &row_len) != SITU_OK
		    || fzn_groups_local_message_build_change(msg, sizeof msg, (uint8_t)FZN_CMD_GROUPS, row, row_len,
		                                             &msg_len) != SITU_OK)
			return encode_failed(c);
	} else if (fzn_groups_local_backfill_ask_build(row, sizeof row, (const uint8_t *)group, (uint32_t)group_len,
	                                               &row_len) != SITU_OK
	           || fzn_groups_local_message_build_backfill(msg, sizeof msg, (uint8_t)FZN_CMD_GROUPS, row, row_len,
	                                                      &msg_len) != SITU_OK) {
		return encode_failed(c);
	}
	const int rc = fzn_rpc_binary(c, msg, msg_len, group_answer_each, a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a->bad || !a->status_seen) return unreadable(c); /* a group write's answer cut short */
	if (a->code != FZN_STATUS_OK)
		return fail(c, a->code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a->why[0] ? a->why : "the node refused it");
	return FZN_RPC_OK;
}

int fzn_rpc_group_create(fzn_rpc_t *c, const char *group, size_t group_len,
                          fzn_rpc_group_create_resp_t *out) {
	memset(out, 0, sizeof(*out));
	if (!node_name_ok(group, group_len))
		return node_unasked(c, FZN_RPC_ERR_INVALID_GROUP_NAME, fzn_rpc_err_str(FZN_RPC_ERR_INVALID_GROUP_NAME));
	{
		struct group_answer a;
		int text = 0;
		const int brc = group_change_binary(c, 1, group, group_len, NULL, 0, &a, &text);
		if (!text) {
			if (brc != FZN_RPC_OK) return brc;
			if (a.kind != FZN_GROUPS_LOCAL_OP_CREATED) return unreadable(c);
			memcpy(out->chat_id, a.id, 32);
			return FZN_RPC_OK;
		}
	}
	char arg[8 + FZN_CONTACT_NAME_WORD_MAX + 1], word[FZN_CONTACT_NAME_WORD_MAX + 1];
	const int arg_len = snprintf(arg, sizeof arg, "group %.*s", node_name_word(group, group_len, word), word);
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "add", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	/* `ok ID`, fuzznet sec 648. */
	return node_key(rest, rest_len, out->chat_id) ? FZN_RPC_OK : unreadable(c);
}

int fzn_rpc_group_create_asked(fzn_rpc_t *c, const char *group, size_t group_len, const uint8_t asked[16],
                               fzn_rpc_group_create_resp_t *out) {
	uint8_t row[16 + 1 + 64], msg[sizeof row + 8];
	uint32_t row_len = 0, msg_len = 0;
	struct group_answer a;
	int text = 0;
	if (!asked) return fzn_rpc_group_create(c, group, group_len, out);
	memset(out, 0, sizeof(*out));
	if (!node_name_ok(group, group_len))
		return node_unasked(c, FZN_RPC_ERR_INVALID_GROUP_NAME, fzn_rpc_err_str(FZN_RPC_ERR_INVALID_GROUP_NAME));
	/* UNDER THE CALLER'S ASKED ID, sec 2027: a repeat answers the group made. */
	if (group_len > 64
	    || fzn_groups_local_make_build(row, sizeof row, asked, (const uint8_t *)group, (uint32_t)group_len, &row_len)
	               != SITU_OK
	    || fzn_groups_local_message_build_make(msg, sizeof msg, (uint8_t)FZN_CMD_GROUPS, row, row_len, &msg_len)
	               != SITU_OK)
		return encode_failed(c);
	memset(&a, 0, sizeof a);
	const int rc = fzn_rpc_binary(c, msg, msg_len, group_answer_each, &a, &text);
	if (!text) {
		if (rc != FZN_RPC_OK) return rc;
		if (!a.status_seen || a.bad) return unreadable(c); /* cut short */
		if (a.code != FZN_STATUS_OK)
			return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
			            a.why[0] ? a.why : "the node refused it");
		if (a.kind != FZN_GROUPS_LOCAL_OP_CREATED) return unreadable(c);
		memcpy(out->chat_id, a.id, 32);
		return FZN_RPC_OK;
	}
	/* A NODE FROM BEFORE reads no asked id: made as before, a repeat refused as held. */
	FZN_RPC_LOG(c, FZN_ENTRY_INFO, "the node reads no asked id for a group: made without one");
	return fzn_rpc_group_create(c, group, group_len, out);
}

const char *fzn_rpc_group_nameless_label(const fzn_rpc_group_show_resp_t *v, size_t i) {
	if (i >= v->member_count) return "(not a contact)";
	return memcmp(v->members[i].root_pubkey, v->self_root, 32) == 0 ? "(you)" : "(not a contact)";
}

int fzn_rpc_group_add_member(fzn_rpc_t *c, const char *group, size_t group_len,
                              const char *peer, size_t peer_len) {
	struct group_answer a;
	int text = 0;
	const int rc = peer_len && peer_len <= 64 ? group_change_binary(c, 3, group, group_len, peer, peer_len, &a, &text)
	                                          : (text = 1, 0);
	return text ? node_group_member(c, "add", group, group_len, peer, peer_len) : rc;
}

int fzn_rpc_group_remove_member(fzn_rpc_t *c, const char *group, size_t group_len,
                                 const char *peer, size_t peer_len) {
	struct group_answer a;
	int text = 0;
	const int rc = peer_len && peer_len <= 64 ? group_change_binary(c, 4, group, group_len, peer, peer_len, &a, &text)
	                                          : (text = 1, 0);
	return text ? node_group_member(c, "remove", group, group_len, peer, peer_len) : rc;
}

int fzn_rpc_ring(fzn_rpc_t *c, const char *who, size_t who_len, uint8_t kinds,
                  char id[FZN_RPC_ID_HEX + 1]) {
	id[0] = '\0';
	/* Names may hold spaces (sec 2017): refused only where a part is a
	 * stray word with one, as no name would read it. */
	if (!who_len || who_len > FZN_RPC_RING_WHO_MAX * (FZN_RPC_PEER_NAME_MAX + 1) || !kinds
	    || kinds > (FZN_RPC_AUDIO | FZN_RPC_VIDEO))
		return encode_failed(c);
	for (size_t i = 0, j; i <= who_len; i = j + 1) {
		for (j = i; j < who_len && who[j] != ','; j++)
			;
		if (j == i || node_stray_space(who + i, j - i))
			return encode_failed(c);
	}
	{
		static uint8_t body[1060];
		uint32_t body_len = 0;
		int text = 0;
		const int brc = moved_messages_ask(
		        c, fzn_messages_local_ring_build(body, sizeof body, (const uint8_t *)who, (uint32_t)who_len, kinds, &body_len),
		        body, &body_len, fzn_messages_local_message_build_ring, &text);
		if (!text) {
			situ_msg_t m;
			situ_view_t v, b;
			if (brc != FZN_RPC_OK) return brc;
			situ_msg_init(&m, moved.rows[0], (uint32_t)moved.row_len[0]);
			if (moved.n != 1 || fzn_messages_local_message_view(&m, 0u, (uint32_t)moved.row_len[0], &v) != SITU_OK
			    || fzn_messages_local_message_validate(v) != SITU_OK
			    || fzn_messages_local_message_op_get(v) != FZN_MESSAGES_LOCAL_OP_RING_ROW
			    || fzn_messages_local_message_body_ring_row_view(v, &b) != SITU_OK)
				return unreadable(c);
			fzn_hex_encode(fzn_messages_local_ring_row_id_ptr(b), 8, id);
			id[FZN_RPC_ID_HEX] = '\0';
			return FZN_RPC_OK;
		}
	}
	/* Each part made one word by itself, joined by commas, as the verb
	 * splits them. */
	char arg[16 + FZN_RPC_RING_WHO_MAX * (NODE_WORD_MAX + 2) + 8];
	const char *k = kinds == FZN_RPC_AUDIO ? "audio" : kinds == FZN_RPC_VIDEO ? "video" : "both";
	int arg_len = snprintf(arg, sizeof arg, "call ");
	for (size_t i = 0, j; i <= who_len; i = j + 1) {
		for (j = i; j < who_len && who[j] != ','; j++)
			;
		arg_len += snprintf(arg + arg_len, sizeof arg - (size_t)arg_len, "%s%s", i ? "," : "",
		                    node_who_word(who + i, j - i));
		if ((size_t)arg_len >= sizeof arg) return encode_failed(c);
	}
	arg_len += snprintf(arg + arg_len, sizeof arg - (size_t)arg_len, " %s", k);
	if ((size_t)arg_len >= sizeof arg) return encode_failed(c);
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "add", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len != FZN_RPC_ID_HEX) return unreadable(c);
	for (size_t i = 0; i < rest_len; i++)
		if (hex_nibble(rest[i]) < 0) return unreadable(c);
	memcpy(id, rest, FZN_RPC_ID_HEX);
	id[FZN_RPC_ID_HEX] = '\0';
	return FZN_RPC_OK;
}

/* THIS USER'S CALLS IN BINARY, sec 1251: a row per call, or the reason one
 * ended, then a STATUS. */
struct calls_answer {
	fzn_rpc_entry_t *out;
	fzn_rpc_call_past_t *past;
	size_t cap, *count;
	char *reason;
	size_t reason_cap;
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void calls_each(void *ctx, const uint8_t *msg, size_t len) {
	struct calls_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	/* A ROW FROM AN OLDER NODE, fuzznet sec 2021: call_row has grown twice
	 * by appending -- HAS_GROUP and GROUP (sec 1984), then REACHED (sec 1997)
	 * -- and a node from before either writes the row it knew. Read as the
	 * whole row with what it lacks filled in: no group, and reached, as the
	 * words' absent sixth field reads. By its length, the row carrying no
	 * version to tell it by. A longer row from a newer node is read by its
	 * front, as the schema's view already reads one. */
	uint8_t whole[FZN_CALL_MESSAGE_SIZE_MIN + FZN_CALL_CALL_ROW_SIZE_FIXED];
	const size_t no_reached = sizeof whole - 1u, no_group = no_reached - 1u - 32u;
	if (len >= 2 && msg[0] == FZN_CMD_CALL && msg[1] == FZN_CALL_KIND_CALL_ROW
	    && (len == no_group || len == no_reached)) {
		memset(whole, 0, sizeof whole);
		memcpy(whole, msg, len);
		whole[sizeof whole - 1u] = 1u;
		msg = whole;
		len = sizeof whole;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_call_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_call_message_validate(v) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (a->out && fzn_call_message_kind_get(v) == FZN_CALL_KIND_CALL_ROW
	    && fzn_call_message_body_call_row_view(v, &b) == SITU_OK) {
		fzn_rpc_entry_t e;
		const unsigned state = fzn_call_call_row_state_get(b);
		memset(&e, 0, sizeof e);
		fzn_hex_encode(fzn_call_message_call_ptr(v), 8, e.id);
		e.state = state == 1 ? FZN_RPC_RINGING_IN : state == 2 ? FZN_RPC_RINGING_OUT : FZN_RPC_UP;
		e.kinds = fzn_call_call_row_kinds_get(b);
		e.has_user = fzn_call_call_row_has_user_get(b);
		if (e.has_user) memcpy(e.user, fzn_call_call_row_user_ptr(b), 32);
		e.has_group = fzn_call_call_row_has_group_get(b);
		if (e.has_group) memcpy(e.group, fzn_call_call_row_group_ptr(b), 32);
		e.reached = fzn_call_call_row_reached_get(b);
		if (*a->count < a->cap) a->out[(*a->count)++] = e;
		return;
	}
	if (a->past && fzn_call_message_kind_get(v) == FZN_CALL_KIND_PAST_ROW
	    && fzn_call_message_body_past_row_view(v, &b) == SITU_OK) {
		fzn_rpc_call_past_t p;
		memset(&p, 0, sizeof p);
		fzn_hex_encode(fzn_call_message_call_ptr(v), 8, p.id);
		p.out = fzn_call_past_row_direction_get(b) == 1;
		p.kinds = fzn_call_past_row_kinds_get(b);
		p.outcome = fzn_call_past_row_outcome_get(b);
		p.started = fzn_call_past_row_started_get(b);
		p.seconds = fzn_call_past_row_seconds_get(b);
		if (*a->count < a->cap) a->past[(*a->count)++] = p;
		return;
	}
	if (a->reason && !a->reason[0] && fzn_call_message_kind_get(v) == FZN_CALL_KIND_ENDED_ROW
	    && fzn_call_message_body_ended_row_view(v, &b) == SITU_OK) {
		const size_t n = fzn_call_ended_row_why_len(b);
		const uint8_t *w = fzn_call_ended_row_why_ptr(b);
		if (n >= a->reason_cap) {
			a->bad = 1;
			return;
		}
		for (size_t i = 0; i < n; i++)
			if (!((w[i] >= 'a' && w[i] <= 'z') || w[i] == '-')) {
				a->bad = 1;
				return;
			}
		memcpy(a->reason, w, n);
		a->reason[n] = '\0';
		return;
	}
	a->bad = 1;
}

static int calls_binary(fzn_rpc_t *c, const uint8_t *req, size_t req_len, struct calls_answer *a, int *text) {
	const int rc = fzn_rpc_binary(c, req, req_len, calls_each, a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a->bad || !a->status_seen) return unreadable(c); /* the answer cut short */
	if (a->code != FZN_STATUS_OK)
		return fail(c,
		            a->code == FZN_STATUS_DENIED        ? FZN_RPC_ERR_NOT_AUTHORIZED
		            : a->code == FZN_STATUS_UNSUPPORTED ? FZN_RPC_ERR_UNKNOWN_MSG_TYPE
		                                                : FZN_RPC_ERR_STORAGE_IO,
		            a->why[0] ? a->why : "the node refused it");
	return FZN_RPC_OK;
}

/* A CALL'S ID as the request's header: 16 hex, else nothing asked. */
static int call_id_bytes(const char *id, uint8_t out[8]) {
	char hex[FZN_RPC_ID_HEX + 1];
	if (!id || strlen(id) != FZN_RPC_ID_HEX) return 0;
	memcpy(hex, id, sizeof hex);
	return fzn_hex_decode(hex, out, 8) == 0;
}

int fzn_rpc_respond(fzn_rpc_t *c, const char *id, const char *what) {
	if (!id || strlen(id) != FZN_RPC_ID_HEX ||
	    (strcmp(what, "answer") != 0 && strcmp(what, "decline") != 0 && strcmp(what, "hangup") != 0))
		return encode_failed(c);
	{
		uint8_t req[2 + 8 + 1];
		struct calls_answer a;
		int text = 0;
		req[0] = FZN_CMD_CALL;
		req[1] = FZN_CALL_KIND_RESPOND;
		req[10] = strcmp(what, "answer") == 0 ? 2 : strcmp(what, "decline") == 0 ? 3 : 4;
		if (call_id_bytes(id, req + 2)) {
			memset(&a, 0, sizeof a);
			const int brc = calls_binary(c, req, sizeof req, &a, &text);
			if (!text) return brc;
		}
	}
	char arg[8 + FZN_RPC_ID_HEX + 16];
	return node_ack(c, "set", arg, snprintf(arg, sizeof arg, "call %s %s", id, what));
}

int fzn_rpc_ended(fzn_rpc_t *c, const char *id, char *reason, size_t cap) {
	if (cap) reason[0] = '\0';
	if (!id || strlen(id) != FZN_RPC_ID_HEX || cap < 2) return encode_failed(c);
	{
		uint8_t req[2 + 8];
		struct calls_answer a;
		int text = 0;
		req[0] = FZN_CMD_CALL;
		req[1] = FZN_CALL_KIND_ENDED;
		if (call_id_bytes(id, req + 2)) {
			memset(&a, 0, sizeof a);
			a.reason = reason;
			a.reason_cap = cap;
			const int brc = calls_binary(c, req, sizeof req, &a, &text);
			if (!text) {
				if (brc != FZN_RPC_OK) reason[0] = '\0';
				return brc;
			}
		}
	}
	char arg[8 + FZN_RPC_ID_HEX];
	const int arg_len = snprintf(arg, sizeof arg, "call %s", id);
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	/* `ok ended REASON`; any other `ok` is a call still live. */
	if (rest_len < 6 || memcmp(rest, "ended ", 6) != 0) return FZN_RPC_OK;
	const char *w = rest + 6;
	size_t n = rest_len - 6;
	while (n && (w[n - 1] == '\n' || w[n - 1] == '\r' || w[n - 1] == ' ')) n--;
	if (!n || n >= cap) return unreadable(c);
	for (size_t i = 0; i < n; i++)
		if (!((w[i] >= 'a' && w[i] <= 'z') || w[i] == '-')) return unreadable(c);
	memcpy(reason, w, n);
	reason[n] = '\0';
	return FZN_RPC_OK;
}

int fzn_rpc_missed(const char *reason) {
	return reason && (strcmp(reason, "hung-up") == 0 || strcmp(reason, "no-answer") == 0 ||
	                  strcmp(reason, "gone") == 0);
}

const char *fzn_rpc_ended_words(const char *reason) {
	static const struct {
		const char *word, *said;
	} words[] = {
		{"declined", "declined"},
		{"hung-up", "hung up"},
		{"no-answer", "not answered"},
		{"busy", "busy"},
		{"gone", "the other end went away"},
		{"unreachable", "could not be reached"},
		{"crossed", "joined with the call rung the other way at the same moment"},
		{"ended", "ended"},
		{"answered-elsewhere", "answered on another of your devices"},
		{"declined-elsewhere", "turned away on another of your devices"},
	};
	for (size_t i = 0; i < sizeof words / sizeof words[0]; i++)
		if (strcmp(reason, words[i].word) == 0) return words[i].said;
	return reason;
}

/* HOW LONG A PAST CALL WAS UP, as a person reads it: 2:05, 1:02:05. */
static void call_lasted(uint32_t seconds, char *out, size_t cap) {
	if (seconds >= 3600u)
		snprintf(out, cap, "%u:%02u:%02u", (unsigned)(seconds / 3600u), (unsigned)(seconds / 60u % 60u),
		         (unsigned)(seconds % 60u));
	else
		snprintf(out, cap, "%u:%02u", (unsigned)(seconds / 60u), (unsigned)(seconds % 60u));
}

int fzn_rpc_call_past_words(const fzn_rpc_call_past_t *p, const char *who, char *out, size_t cap) {
	if (!p || !who || (!out && cap)) return -1;
	const char *video = (p->kinds & 2u) ? " (video)" : "";
	char lasted[32];
	call_lasted(p->seconds, lasted, sizeof lasted);
	switch (p->outcome) {
	case FZN_RPC_CALL_ANSWERED:
		return p->out ? snprintf(out, cap, "You called %s, %s%s", who, lasted, video)
		              : snprintf(out, cap, "%s called you, %s%s", who, lasted, video);
	case FZN_RPC_CALL_MISSED:
		return snprintf(out, cap, "Missed call from %s%s", who, video);
	case FZN_RPC_CALL_DECLINED:
		return p->out ? snprintf(out, cap, "%s declined your call%s", who, video)
		              : snprintf(out, cap, "You declined %s's call%s", who, video);
	case FZN_RPC_CALL_BUSY:
		return snprintf(out, cap, "You called %s, busy%s", who, video);
	case FZN_RPC_CALL_NO_ANSWER:
		return snprintf(out, cap, "You called %s, no answer%s", who, video);
	case FZN_RPC_CALL_ELSEWHERE:
		return snprintf(out, cap, "%s called you, taken on another device%s", who, video);
	default:
		return p->out ? snprintf(out, cap, "You called %s, it did not connect%s", who, video)
		              : snprintf(out, cap, "%s's call did not connect%s", who, video);
	}
}

int fzn_rpc_call_past_group_words(const fzn_rpc_call_past_t *p, const char *group, char *out, size_t cap) {
	if (!p || !group || (!out && cap)) return -1;
	const char *video = (p->kinds & 2u) ? " (video)" : "";
	char lasted[32];
	call_lasted(p->seconds, lasted, sizeof lasted);
	switch (p->outcome) {
	case FZN_RPC_CALL_ANSWERED:
		return p->out ? snprintf(out, cap, "You called everyone in %s, %s%s", group, lasted, video)
		              : snprintf(out, cap, "A call in %s, %s%s", group, lasted, video);
	case FZN_RPC_CALL_MISSED:
		return snprintf(out, cap, "Missed call in %s%s", group, video);
	case FZN_RPC_CALL_DECLINED:
		return p->out ? snprintf(out, cap, "You called everyone in %s, declined%s", group, video)
		              : snprintf(out, cap, "You declined a call in %s%s", group, video);
	case FZN_RPC_CALL_BUSY:
	case FZN_RPC_CALL_NO_ANSWER:
		return snprintf(out, cap, "You called everyone in %s, no answer%s", group, video);
	case FZN_RPC_CALL_ELSEWHERE:
		return snprintf(out, cap, "A call in %s, taken on another device%s", group, video);
	default:
		return p->out ? snprintf(out, cap, "You called everyone in %s, it did not connect%s", group, video)
		              : snprintf(out, cap, "A call in %s did not connect%s", group, video);
	}
}

/* `list call`: `ok N ID,STATE,KINDS ...`, every live call. */
/* `list call history NAME`'s words: the outcome word to its number. */
static uint8_t call_outcome_of(const char *w, size_t n) {
	static const char *const WORDS[] = { "answered", "missed", "declined", "busy", "no-answer", "elsewhere", "failed" };
	for (size_t i = 0; i < sizeof WORDS / sizeof WORDS[0]; i++)
		if (strlen(WORDS[i]) == n && memcmp(WORDS[i], w, n) == 0) return (uint8_t)(i + 1);
	return 0;
}

int fzn_rpc_call_history(fzn_rpc_t *c, const char *who, size_t who_len, fzn_rpc_call_past_t *out, size_t cap,
                         size_t *count) {
	*count = 0;
	/* A NAME'S SPACE CARRIED, sec 2037: in binary its bytes, in text escaped.
	 * Refused, the calls with "Our Bob" were missing from the conversation
	 * with nothing said. */
	if (!who || !who_len || who_len > FZN_RPC_PEER_NAME_MAX || node_stray_space(who, who_len) || (cap && !out))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "a contact is asked by its name");
	/* IN BINARY FIRST, sec 1255: by the name, a row a call. */
	{
		uint8_t req[2 + 8 + 1 + FZN_RPC_PEER_NAME_MAX];
		struct calls_answer a;
		int text = 0;
		memset(req, 0, sizeof req);
		req[0] = FZN_CMD_CALL;
		req[1] = FZN_CALL_KIND_HISTORY;
		req[10] = (uint8_t)who_len;
		memcpy(req + 11, who, who_len);
		memset(&a, 0, sizeof a);
		a.past = out;
		a.cap = cap;
		a.count = count;
		const int brc = calls_binary(c, req, 11 + who_len, &a, &text);
		if (!text) return brc;
		*count = 0;
	}
	/* `ok N ID,DIRECTION,KINDS,OUTCOME,STARTED,SECONDS ...`. */
	char arg[16 + NODE_WORD_MAX];
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, n = 0;
	const int rc = fzn_rpc_node(c, "list", arg, (size_t)snprintf(arg, sizeof arg, "call history %s", node_who_word(who, who_len)),
	                            &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_number(rest, rest_len, &at, &n)) return unreadable(c);
	const char *p = rest + at, *end = rest + rest_len, *w;
	size_t w_len;
	while (node_word(&p, end, &w, &w_len)) {
		const char *q = w, *stop = w + w_len, *f;
		size_t f_len;
		uint64_t kinds = 0, started = 0, seconds = 0;
		fzn_rpc_call_past_t e;
		memset(&e, 0, sizeof e);
		if (!node_field(&q, stop, &f, &f_len) || f_len != FZN_RPC_ID_HEX) return unreadable(c);
		memcpy(e.id, f, FZN_RPC_ID_HEX);
		if (!node_field(&q, stop, &f, &f_len) || !((f_len == 3 && !memcmp(f, "out", 3)) || (f_len == 2 && !memcmp(f, "in", 2))))
			return unreadable(c);
		e.out = f_len == 3;
		if (!node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &kinds) || !kinds || kinds > 3) return unreadable(c);
		e.kinds = (uint8_t)kinds;
		if (!node_field(&q, stop, &f, &f_len) || !(e.outcome = call_outcome_of(f, f_len))) return unreadable(c);
		if (!node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &started) || !node_field(&q, stop, &f, &f_len)
		    || !node_u64(f, f_len, &seconds) || seconds > UINT32_MAX)
			return unreadable(c);
		e.started = started;
		e.seconds = (uint32_t)seconds;
		if (*count < cap) out[(*count)++] = e;
	}
	return FZN_RPC_OK;
}

int fzn_rpc_calls(fzn_rpc_t *c, fzn_rpc_entry_t *out, size_t cap, size_t *count) {
	*count = 0;
	{
		static const uint8_t req[] = { FZN_CMD_CALL, FZN_CALL_KIND_CALLS, 0, 0, 0, 0, 0, 0, 0, 0 };
		struct calls_answer a;
		int text = 0;
		memset(&a, 0, sizeof a);
		a.out = out;
		a.cap = cap;
		a.count = count;
		const int brc = calls_binary(c, req, sizeof req, &a, &text);
		if (!text) return brc;
		*count = 0;
	}
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, n = 0;
	const int rc = fzn_rpc_node(c, "list", "call", 4, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_number(rest, rest_len, &at, &n)) return unreadable(c);
	const char *p = rest + at, *end = rest + rest_len, *w;
	size_t w_len;
	while (node_word(&p, end, &w, &w_len)) {
		const char *q = w, *stop = w + w_len, *f;
		size_t f_len;
		fzn_rpc_entry_t e;
		memset(&e, 0, sizeof e);
		if (!node_field(&q, stop, &f, &f_len) || f_len != FZN_RPC_ID_HEX) return unreadable(c);
		memcpy(e.id, f, FZN_RPC_ID_HEX);
		if (!node_field(&q, stop, &f, &f_len)) return unreadable(c);
		e.state = f_len == 10 && memcmp(f, "ringing-in", 10) == 0    ? FZN_RPC_RINGING_IN
		          : f_len == 11 && memcmp(f, "ringing-out", 11) == 0 ? FZN_RPC_RINGING_OUT
		          : f_len == 2 && memcmp(f, "up", 2) == 0            ? FZN_RPC_UP
		                                                            : 0;
		uint64_t kinds = 0;
		if (!e.state || !node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &kinds) || kinds > 3)
			return unreadable(c);
		e.kinds = (uint8_t)kinds;
		/* USER, a fourth field since fuzznet f54d1dd: 64 hex, or `-`. */
		if (node_field(&q, stop, &f, &f_len) && f_len == 64) {
			char hex[65];
			memcpy(hex, f, 64);
			hex[64] = '\0';
			e.has_user = fzn_hex_decode(hex, e.user, sizeof e.user) == 0;
		}
		/* GROUP, a fifth field since fuzznet sec 1984: 64 hex, or `-`. */
		e.reached = 1;
		if (node_field(&q, stop, &f, &f_len)) {
			if (f_len == 64) {
				char hex[65];
				memcpy(hex, f, 64);
				hex[64] = '\0';
				e.has_group = fzn_hex_decode(hex, e.group, sizeof e.group) == 0;
			}
			/* REACHED, a sixth since fuzznet sec 1997: `unreached` for a
			 * ring out not yet said to ring there; absent, reached. */
			if (node_field(&q, stop, &f, &f_len) && f_len == 9 && memcmp(f, "unreached", 9) == 0) e.reached = 0;
		}
		if (*count < cap) out[(*count)++] = e;
	}
	return FZN_RPC_OK;
}

int fzn_rpc_user_name(fzn_rpc_t *c, const uint8_t user[32], char *name, size_t cap) {
	static fzn_rpc_peer_list_resp_t peers;
	if (!cap) return 0;
	name[0] = '\0';
	if (fzn_rpc_peer_list(c, &peers) != FZN_RPC_OK) return 0;
	for (size_t i = 0; i < peers.count; i++)
		if (memcmp(peers.entries[i].root_pubkey, user, 32) == 0) {
			snprintf(name, cap, "%s", peers.entries[i].name);
			return 1;
		}
	return 0;
}

int fzn_rpc_group_name_of(fzn_rpc_t *c, const uint8_t group[32], char *name, size_t cap) {
	static fzn_rpc_group_list_resp_t groups;
	if (!cap) return 0;
	name[0] = '\0';
	if (fzn_rpc_group_list(c, &groups) != FZN_RPC_OK) return 0;
	for (size_t i = 0; i < groups.count; i++)
		if (memcmp(groups.entries[i].chat_id, group, 32) == 0) {
			snprintf(name, cap, "%s", groups.entries[i].name);
			return 1;
		}
	return 0;
}

/* A CALL'S MEDIA BY ASKING, IN BINARY, sec 1990 (node/call.situ): a piece
 * sent, the frames kept from a point, a stream's measures, each asked so
 * first and by its verb where the node is one of before. The rows come
 * before a STATUS, each handed to `row` with its kind. */
struct call_media_answer {
	int (*row)(void *ctx, unsigned kind, situ_view_t v);
	void *ctx;
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void call_media_each(void *ctx, const uint8_t *msg, size_t len) {
	struct call_media_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_call_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_call_message_validate(v) != SITU_OK || !a->row(a->ctx, fzn_call_message_kind_get(v), v))
		a->bad = 1;
}

/* ASKED IN BINARY: FZN_RPC_OK with *text 0 once answered; *text 1 where the
 * node is one of before, or the request its verb calls malformed, which the
 * verb is to say. */
static int call_media_binary(fzn_rpc_t *c, const uint8_t *req, size_t req_len, struct call_media_answer *a, int *text) {
	*text = 0;
	if (!req_len) return encode_failed(c);
	const int rc = fzn_rpc_binary(c, req, req_len, call_media_each, a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a->bad || !a->status_seen) return unreadable(c); /* an answer cut short */
	if (a->code != FZN_STATUS_OK)
		return fail(c,
		            a->code == FZN_STATUS_DENIED        ? FZN_RPC_ERR_NOT_AUTHORIZED
		            : a->code == FZN_STATUS_UNSUPPORTED ? FZN_RPC_ERR_UNKNOWN_MSG_TYPE
		                                                : FZN_RPC_ERR_STORAGE_IO,
		            a->why[0] ? a->why : "the node refused it");
	return FZN_RPC_OK;
}

static int frame_said_row(void *ctx, unsigned kind, situ_view_t v) {
	int *sent = ctx;
	situ_view_t b;
	if (kind != FZN_CALL_KIND_FRAME_SAID || *sent >= 0 || fzn_call_message_body_frame_said_view(v, &b) != SITU_OK)
		return 0;
	*sent = fzn_call_frame_said_sent_get(b);
	return 1;
}

struct frames_read {
	fzn_rpc_t *c;
	fzn_rpc_frame_t *out;
	size_t cap, *count;
	uint64_t pos;
	int started;
};

/* Any piece a node keeps fits a row: a piece is a session frame's payload
 * less the frame's head. */
_Static_assert(sizeof(((fzn_rpc_frame_t *)0)->media) >= FZN_SESSION_FRAME_PAYLOAD_MAX,
               "a call's piece fits fzn_rpc_frame_t");

static int frames_row(void *ctx, unsigned kind, situ_view_t v) {
	struct frames_read *r = ctx;
	situ_view_t b;
	if (kind == FZN_CALL_KIND_FRAMES_ROW) {
		if (r->started || fzn_call_message_body_frames_row_view(v, &b) != SITU_OK) return 0;
		r->started = 1;
		r->pos = fzn_call_frames_row_start_get(b);
		return 1;
	}
	if (kind != FZN_CALL_KIND_FRAME_ROW || !r->started || fzn_call_message_body_frame_row_view(v, &b) != SITU_OK)
		return 0;
	r->pos++;
	if (fzn_call_frame_media_len(b) > sizeof r->out->media) {
		/* Passed over, and the rest of the answer read, rather than the
		 * whole read lost with one row: a video piece once took a call's
		 * sound with it (fuzzypickles). */
		FZN_RPC_LOG(r->c, FZN_ENTRY_WARNING, "a call's frame %u piece %u of %zu bytes is larger than %zu: passed over",
		            (unsigned)fzn_call_frame_seq_get(b), (unsigned)fzn_call_frame_piece_get(b),
		            (size_t)fzn_call_frame_media_len(b), sizeof r->out->media);
		return 1;
	}
	if (*r->count >= r->cap) return 1;
	fzn_rpc_frame_t *fr = &r->out[(*r->count)++];
	fr->stream = fzn_call_frame_stream_get(b);
	fr->seq = fzn_call_frame_seq_get(b);
	fr->at = fzn_call_frame_at_ms_get(b);
	fr->piece = fzn_call_frame_piece_get(b);
	fr->pieces = fzn_call_frame_pieces_get(b);
	fr->sender = fzn_call_frame_from_get(b);
	fr->len = fzn_call_frame_media_len(b);
	memcpy(fr->media, fzn_call_frame_media_ptr(b), fr->len);
	return 1;
}

struct quality_read {
	fzn_rpc_quality_t *out;
	uint8_t stream;
};

static int quality_row(void *ctx, unsigned kind, situ_view_t v) {
	struct quality_read *r = ctx;
	situ_view_t b;
	if (kind != FZN_CALL_KIND_QUALITY_ROW || fzn_call_message_body_quality_row_view(v, &b) != SITU_OK) return 0;
	if (fzn_call_quality_row_stream_get(b) != r->stream) return 1;
	if (fzn_call_quality_row_direction_get(b) == 1) {
		r->out->have_sent = 1;
		r->out->sent_received = fzn_call_quality_row_received_get(b);
		r->out->sent_lost = fzn_call_quality_row_lost_get(b);
		r->out->sent_jitter = fzn_call_quality_row_jitter_ms_get(b);
		r->out->last_at = fzn_call_quality_row_last_at_ms_get(b);
		r->out->held_ms = fzn_call_quality_row_held_ms_get(b);
	} else {
		r->out->have_received = 1;
		r->out->received = fzn_call_quality_row_received_get(b);
		r->out->lost = fzn_call_quality_row_lost_get(b);
		r->out->jitter = fzn_call_quality_row_jitter_ms_get(b);
	}
	return 1;
}

int fzn_rpc_frame_add(fzn_rpc_t *c, const char *id, uint8_t stream, uint32_t seq, uint32_t at,
                       const uint8_t *media, size_t len, int *sent) {
	*sent = 0;
	if (!id || strlen(id) != FZN_RPC_ID_HEX || !len || len > FZN_RPC_FRAME_MAX) return encode_failed(c);
	{
		uint8_t call[8], body[16 + FZN_RPC_FRAME_MAX], req[32 + FZN_RPC_FRAME_MAX];
		uint32_t body_len = 0, n = 0;
		struct call_media_answer a;
		int said = -1, text = 0;
		if (call_id_bytes(id, call)
		    && fzn_call_frame_add_build(body, sizeof body, stream, seq, at, 0, 1, media, (uint32_t)len, &body_len)
		               == SITU_OK
		    && fzn_call_message_build_frame_add(req, sizeof req, (uint8_t)FZN_CMD_CALL, call, body, body_len, &n)
		               == SITU_OK) {
			memset(&a, 0, sizeof a);
			a.row = frame_said_row;
			a.ctx = &said;
			const int brc = call_media_binary(c, req, n, &a, &text);
			if (!text) {
				if (brc != FZN_RPC_OK) return brc;
				if (said < 0) return unreadable(c);
				*sent = said;
				return FZN_RPC_OK;
			}
		}
	}
	char arg[96 + 2 * FZN_RPC_FRAME_MAX];
	int n = snprintf(arg, sizeof arg, "frame %s %u %lu %lu 0 1 ", id, (unsigned)stream,
	                 (unsigned long)seq, (unsigned long)at);
	if (n < 0 || (size_t)n + 2 * len >= sizeof arg) return encode_failed(c);
	fzn_hex_encode(media, len, arg + n);
	n += (int)(2 * len);
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "add", arg, (size_t)n, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len == 4 && memcmp(rest, "sent", 4) == 0) *sent = 1;
	else if (!(rest_len == 4 && memcmp(rest, "lost", 4) == 0)) return unreadable(c);
	return FZN_RPC_OK;
}

/* `list frame ID FROM`: `ok TOTAL FROM STREAM,SEQ,AT,PIECE,PIECES,HEX,SENDER ...`. */
int fzn_rpc_frames(fzn_rpc_t *c, const char *id, uint64_t from, fzn_rpc_frame_t *out,
                    size_t cap, size_t *count, uint64_t *next) {
	*count = 0;
	*next = from;
	if (!id || strlen(id) != FZN_RPC_ID_HEX) return encode_failed(c);
	{
		uint8_t req[2 + 8 + 8];
		struct frames_read r;
		struct call_media_answer a;
		int text = 0;
		if (call_id_bytes(id, req + 2)) {
			req[0] = FZN_CMD_CALL;
			req[1] = FZN_CALL_KIND_FRAMES;
			for (int i = 0; i < 8; i++) req[10 + i] = (uint8_t)(from >> (56 - 8 * i));
			memset(&r, 0, sizeof r);
			r.c = c;
			r.out = out;
			r.cap = cap;
			r.count = count;
			memset(&a, 0, sizeof a);
			a.row = frames_row;
			a.ctx = &r;
			const int brc = call_media_binary(c, req, sizeof req, &a, &text);
			if (!text) {
				if (brc != FZN_RPC_OK || !r.started) {
					*count = 0;
					return brc != FZN_RPC_OK ? brc : unreadable(c);
				}
				*next = r.pos;
				return FZN_RPC_OK;
			}
			*count = 0;
		}
	}
	char arg[32 + FZN_RPC_ID_HEX];
	const int arg_len = snprintf(arg, sizeof arg, "frame %s %llu", id, (unsigned long long)from);
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, total = 0, start = 0;
	const int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_number(rest, rest_len, &at, &total) || !node_number(rest, rest_len, &at, &start))
		return unreadable(c);
	/* The node keeps the last 64: past them, it answers from where it has. */
	uint64_t pos = start;
	const char *p = rest + at, *end = rest + rest_len, *w;
	size_t w_len;
	while (node_word(&p, end, &w, &w_len)) {
		const char *q = w, *stop = w + w_len, *f;
		size_t f_len;
		uint64_t v[5], sender = 0;
		for (int i = 0; i < 5; i++)
			if (!node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &v[i])) return unreadable(c);
		const char *hex;
		size_t hex_len;
		if (!node_field(&q, stop, &hex, &hex_len) || hex_len % 2 || hex_len / 2 > sizeof out->media)
			return unreadable(c);
		if (q <= stop && (!node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &sender)))
			return unreadable(c);
		pos++;
		if (*count >= cap) continue;
		fzn_rpc_frame_t *fr = &out[*count];
		fr->stream = (uint8_t)v[0];
		fr->seq = (uint32_t)v[1];
		fr->at = (uint32_t)v[2];
		fr->piece = (uint16_t)v[3];
		fr->pieces = (uint16_t)v[4];
		fr->sender = (uint16_t)sender;
		fr->len = hex_len / 2;
		for (size_t i = 0; i < fr->len; i++) {
			const int hi = hex_nibble(hex[2 * i]), lo = hex_nibble(hex[2 * i + 1]);
			if (hi < 0 || lo < 0) return unreadable(c);
			fr->media[i] = (uint8_t)(hi << 4 | lo);
		}
		(*count)++;
	}
	*next = pos;
	(void)total;
	return FZN_RPC_OK;
}

int fzn_rpc_quality(fzn_rpc_t *c, const char *id, uint8_t stream, fzn_rpc_quality_t *out) {
	memset(out, 0, sizeof *out);
	if (!id || strlen(id) != FZN_RPC_ID_HEX) return encode_failed(c);
	{
		uint8_t req[2 + 8 + 2];
		struct quality_read r;
		struct call_media_answer a;
		int text = 0;
		if (call_id_bytes(id, req + 2)) {
			req[0] = FZN_CMD_CALL;
			req[1] = FZN_CALL_KIND_QUALITY;
			req[10] = req[11] = 0; /* the one joined */
			r.out = out;
			r.stream = stream;
			memset(&a, 0, sizeof a);
			a.row = quality_row;
			a.ctx = &r;
			const int brc = call_media_binary(c, req, sizeof req, &a, &text);
			if (!text) {
				if (brc != FZN_RPC_OK) memset(out, 0, sizeof *out);
				return brc;
			}
			memset(out, 0, sizeof *out);
		}
	}
	char arg[32 + FZN_RPC_ID_HEX];
	const int arg_len = snprintf(arg, sizeof arg, "call %s quality", id);
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	const char *p = rest, *end = rest + rest_len, *w;
	size_t w_len;
	while (node_word(&p, end, &w, &w_len)) {
		const char *q = w, *stop = w + w_len, *f, *dir;
		size_t f_len, dir_len;
		uint64_t st = 0, v[5] = {0};
		if (!node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &st) ||
		    !node_field(&q, stop, &dir, &dir_len))
			return unreadable(c);
		const int sent = dir_len == 4 && memcmp(dir, "sent", 4) == 0;
		const int n = sent ? 5 : 3;
		for (int i = 0; i < n; i++)
			if (!node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &v[i])) return unreadable(c);
		if (st != stream) continue;
		if (sent) {
			out->have_sent = 1;
			out->sent_received = v[0];
			out->sent_lost = v[1];
			out->sent_jitter = v[2];
			out->last_at = v[3];
			out->held_ms = v[4];
		} else {
			out->have_received = 1;
			out->received = v[0];
			out->lost = v[1];
			out->jitter = v[2];
		}
	}
	return FZN_RPC_OK;
}

int fzn_rpc_group_admin(fzn_rpc_t *c, const char *group, size_t group_len, const char *peer,
                         size_t peer_len, int make, size_t *approvals, size_t *needed) {
	*approvals = 0;
	*needed = 0;
	if (!group_len || group_len > FZN_RPC_PEER_NAME_MAX || !peer_len || !node_who_fits(peer_len))
		return encode_failed(c);
	if (group_len <= 64 && peer_len <= 64) {
		struct group_answer a;
		int text = 0;
		const int brc = group_change_binary(c, make ? 5 : 6, group, group_len, peer, peer_len, &a, &text);
		if (!text) {
			if (brc == FZN_RPC_OK && a.kind == FZN_GROUPS_LOCAL_OP_PROPOSED) {
				if (!a.needed) return unreadable(c);
				*approvals = a.approvals;
				*needed = a.needed;
			}
			return brc;
		}
	}
	char arg[8 + 2 * NODE_WORD_MAX + 2];
	const int arg_len = snprintf(arg, sizeof arg, "admin %s %s", node_who_word(group, group_len), node_who_word(peer, peer_len));
	const char *rest = NULL;
	size_t rest_len = 0, at = 0;
	const int rc = fzn_rpc_node(c, make ? "add" : "remove", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK || !rest_len) return rc;
	/* `proposed APPROVALS NEEDED`: waiting for more admins. */
	if (rest_len < 9 || memcmp(rest, "proposed ", 9) != 0) return unreadable(c);
	at = 9;
	if (!node_number(rest, rest_len, &at, approvals) || !node_number(rest, rest_len, &at, needed) ||
	    !*needed)
		return unreadable(c);
	return FZN_RPC_OK;
}

int fzn_rpc_group_delete(fzn_rpc_t *c, const char *group, size_t group_len) {
	struct group_answer a;
	int text = 0;
	const int rc = group_len && group_len <= 64 ? group_change_binary(c, 2, group, group_len, NULL, 0, &a, &text)
	                                            : (text = 1, 0);
	return text ? node_group_name(c, "remove", group, group_len) : rc;
}

/* THE FORKS IN BINARY, sec 1187: a row a head, then a STATUS. A subject or
 * a value too long for the clients' side is passed over, as the text
 * reading passes it: a side cut short could be chosen and written back as
 * what somebody decided. */
struct forks_answer {
	fzn_rpc_fork_side_t *sides;
	size_t cap, *count;
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void forks_each(void *ctx, const uint8_t *msg, size_t len) {
	struct forks_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_settings_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_settings_local_message_validate(v) != SITU_OK
	    || fzn_settings_local_message_op_get(v) != FZN_SETTINGS_LOCAL_OP_FORK_ROW
	    || fzn_settings_local_message_body_fork_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	const size_t subject_len = fzn_settings_local_fork_row_subject_len(b);
	const size_t value_len = fzn_settings_local_fork_row_value_len(b);
	if (*a->count >= a->cap || subject_len > FZN_RPC_FORK_SUBJECT_MAX || value_len > FZN_RPC_FORK_VALUE_MAX) return;
	fzn_rpc_fork_side_t *side = &a->sides[*a->count];
	memcpy(side->subject, fzn_settings_local_fork_row_subject_ptr(b), subject_len);
	side->subject[subject_len] = '\0';
	memcpy(side->host, fzn_settings_local_fork_row_host_ptr(b), 32);
	side->at = fzn_settings_local_fork_row_at_get(b);
	memcpy(side->value, fzn_settings_local_fork_row_value_ptr(b), value_len);
	side->value[value_len] = '\0';
	(*a->count)++;
}

static int fork_list_text(fzn_rpc_t *c, fzn_rpc_fork_side_t *sides, size_t cap, size_t *count);

int fzn_rpc_fork_list(fzn_rpc_t *c, fzn_rpc_fork_side_t *sides, size_t cap, size_t *count) {
	static const uint8_t ask[] = { FZN_CMD_SETTINGS, FZN_SETTINGS_LOCAL_OP_FORKS };
	struct forks_answer a;
	int text = 0;
	*count = 0;
	memset(&a, 0, sizeof a);
	a.sides = sides;
	a.cap = cap;
	a.count = count;
	const int rc = fzn_rpc_binary(c, ask, sizeof ask, forks_each, &a, &text);
	if (text) {
		*count = 0;
		return fork_list_text(c, sides, cap, count);
	}
	if (rc != FZN_RPC_OK) return rc;
	if (a.bad || !a.status_seen) return unreadable(c); /* the forks cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	return FZN_RPC_OK;
}

/* `list fork`: FROM SHOWN MORE, then `SUBJECT,HOST,AT,GROUNDS,VALUE` a row. A
 * subject and a value here are whole or the row is passed over: a side cut
 * short could be chosen and written back as what somebody decided. */
static int fork_list_text(fzn_rpc_t *c, fzn_rpc_fork_side_t *sides, size_t cap, size_t *count) {
	size_t from = 0;
	*count = 0;
	for (;;) {
		char arg[32];
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, first = 0, shown = 0, more = 0;
		const int rc = fzn_rpc_node(c, "list", arg,
		                             (size_t)snprintf(arg, sizeof arg, "fork %zu", from), &rest,
		                             &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &first) || !node_number(rest, rest_len, &at, &shown) ||
		    !node_number(rest, rest_len, &at, &more))
			return unreadable(c);
		for (size_t i = 0; i < shown; i++) {
			const char *end = memchr(rest + at, ' ', rest_len - at);
			const size_t row_len = end ? (size_t)(end - (rest + at)) : rest_len - at;
			const char *f[5], *row_end = rest + at + row_len;
			size_t f_len[5], n = 0;
			for (const char *p = rest + at; n < 5; n++) {
				const char *comma = n < 4 ? memchr(p, ',', (size_t)(row_end - p)) : NULL;
				if (n < 4 && !comma) return unreadable(c);
				f[n] = p;
				f_len[n] = (size_t)((comma ? comma : row_end) - p);
				p = comma ? comma + 1 : row_end;
			}
			at += row_len + (end ? 1 : 0);
			if (*count >= cap) return FZN_RPC_OK;
			fzn_rpc_fork_side_t *side = &sides[*count];
			uint64_t when = 0;
			size_t value_len = 0;
			if (f_len[0] > FZN_RPC_FORK_SUBJECT_MAX ||
			    !fzn_unescape((const uint8_t *)f[4], f_len[4], (uint8_t *)side->value,
			                  FZN_RPC_FORK_VALUE_MAX, &value_len))
				continue;
			if (!node_key(f[1], f_len[1], side->host) || !node_u64(f[2], f_len[2], &when))
				return unreadable(c);
			memcpy(side->subject, f[0], f_len[0]);
			side->subject[f_len[0]] = '\0';
			side->value[value_len] = '\0';
			side->at = when;
			(*count)++;
		}
		if (!more || !shown) return FZN_RPC_OK;
		from = first + shown;
	}
}

static const char fork_contact_name[] = "contact/name/";

int fzn_rpc_fork_settle(fzn_rpc_t *c, const char *subject, const char *value) {
	const size_t prefix = sizeof fork_contact_name - 1;
	if (strncmp(subject, fork_contact_name, prefix) != 0) {
		char esc[FZN_REQUEST_MAX], arg[FZN_REQUEST_MAX];
		const size_t esc_len = node_escape(value, strlen(value), esc, sizeof esc);
		if (!esc_len) return encode_failed(c);
		/* IN BINARY FIRST, 2026-12-23 (fuzznet sec 1979). */
		if (strlen(subject) <= FZN_RPC_FORK_SUBJECT_MAX && strlen(value) <= FZN_RPC_FORK_VALUE_MAX) {
			uint8_t body[2 + FZN_RPC_FORK_SUBJECT_MAX + 2 + FZN_RPC_FORK_VALUE_MAX];
			uint32_t body_len = 0;
			int text = 0;
			const int rc = moved_more_ask(
			        c, (uint8_t)FZN_CMD_SETTINGS,
			        fzn_settings_local_fork_settle_build(body, sizeof body, (const uint8_t *)subject, (uint32_t)strlen(subject),
			                                             (const uint8_t *)value, (uint32_t)strlen(value), &body_len),
			        body, &body_len, fzn_settings_local_message_build_fork_settle, &text);
			if (!text) return rc;
		}
		return node_ack(c, "set", arg,
		                snprintf(arg, sizeof arg, "setting estate %s %.*s", subject, (int)esc_len, esc));
	}
	/* The cell holds half the key, so the contact is found by that half. */
	static fzn_rpc_peer_list_resp_t peers;
	const int rc = fzn_rpc_peer_list(c, &peers);
	if (rc != FZN_RPC_OK) return rc;
	for (size_t i = 0; i < peers.count; i++) {
		char hex[65];
		fzn_hex_encode(peers.entries[i].root_pubkey, 32, hex);
		if (strncmp(hex, subject + prefix, 32) == 0)
			return fzn_rpc_peer_rename(c, peers.entries[i].root_pubkey, value, strlen(value));
	}
	return node_unasked(c, FZN_RPC_ERR_MALFORMED, "no contact here has that name's key");
}

void fzn_rpc_fork_subject_label(fzn_rpc_t *c, const char *subject, char *out, size_t cap) {
	const size_t prefix = sizeof fork_contact_name - 1;
	snprintf(out, cap, "%s", subject);
	if (strncmp(subject, fork_contact_name, prefix) != 0) return;
	static fzn_rpc_peer_list_resp_t peers;
	if (fzn_rpc_peer_list(c, &peers) != FZN_RPC_OK) return;
	for (size_t i = 0; i < peers.count; i++) {
		char hex[65];
		fzn_hex_encode(peers.entries[i].root_pubkey, 32, hex);
		if (strncmp(hex, subject + prefix, 32) == 0) {
			snprintf(out, cap, "a contact's name, %.*s", (int)peers.entries[i].name_len,
			         peers.entries[i].name);
			return;
		}
	}
	snprintf(out, cap, "a contact's name");
}

/* `get group GROUP water [FROM]`: TOTAL FROM MINE, then a row a host,
 * `MEMBER,HOST,HAVE,AT`, `-,-` for one that has said nothing. By host, so a
 * member is as far as the furthest of its hosts. */
/* A roster's members ordered by key and by name, for the water's rows to
 * find theirs by halving: each row walked every member, members squared --
 * 400 million compares a refresh at a group of 20000 (2026-11-10). Static,
 * as qsort carries no context; a call is never re-entered. */
static const fzn_rpc_group_member_entry_t *water_members;
static size_t *water_by_key, *water_by_name, water_room;

static int water_key_cmp(const void *a, const void *b) {
	return memcmp(water_members[*(const size_t *)a].root_pubkey,
	              water_members[*(const size_t *)b].root_pubkey, 32);
}

static int water_name_cmp3(const char *a, size_t a_len, const char *b, size_t b_len) {
	const int d = memcmp(a, b, a_len < b_len ? a_len : b_len);
	return d ? d : (a_len > b_len) - (a_len < b_len);
}

static int water_name_cmp(const void *a, const void *b) {
	const fzn_rpc_group_member_entry_t *x = &water_members[*(const size_t *)a];
	const fzn_rpc_group_member_entry_t *y = &water_members[*(const size_t *)b];
	return water_name_cmp3(x->name, x->name_len, y->name, y->name_len);
}

/* The first position in `order` whose member is not before the row, by key
 * when `key`, else by name. */
static size_t water_lower(const size_t *order, size_t n, const uint8_t *key, const char *name,
                          size_t name_len) {
	size_t lo = 0, hi = n;
	while (lo < hi) {
		const size_t mid = lo + (hi - lo) / 2;
		const fzn_rpc_group_member_entry_t *m = &water_members[order[mid]];
		const int d = key ? memcmp(m->root_pubkey, key, 32)
		                  : water_name_cmp3(m->name, m->name_len, name, name_len);
		if (d < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo;
}

/* EVERY MEMBER A HOST'S ROW NAMES, by key or by name, credited with what it
 * holds, as the walk credited them all. */
static void water_credit(fzn_rpc_group_show_resp_t *out, size_t n, const char *name, size_t name_len, uint64_t have) {
	uint8_t key[32];
	const int by_key = node_key(name, name_len, key);
	const size_t *order = by_key ? water_by_key : water_by_name;
	for (size_t j = water_lower(order, n, by_key ? key : NULL, name, name_len); j < n; j++) {
		fzn_rpc_group_member_entry_t *m = &out->members[order[j]];
		if (by_key ? memcmp(m->root_pubkey, key, 32) != 0 : water_name_cmp3(m->name, m->name_len, name, name_len) != 0)
			break;
		m->heard = 1;
		if (have > m->acked_seq) m->acked_seq = have;
	}
}

/* A GROUP'S WATER IN BINARY, 2026-12-23: a page row, a host a row, page
 * after page as the verb's are asked. */
static int water_binary(fzn_rpc_t *c, const char *group, size_t group_len, fzn_rpc_group_show_resp_t *out, size_t n,
                        int *text) {
	size_t from = 0;
	for (unsigned page = 0; page < (1u << 20); page++) {
		uint8_t body[80], req[96];
		uint32_t body_len = 0, req_len = 0;
		size_t total = 0, first = 0, rows = 0;
		if (fzn_groups_local_water_ask_build(body, sizeof body, (const uint8_t *)group, (uint32_t)group_len,
		                                     (uint32_t)from, &body_len) != SITU_OK
		    || fzn_groups_local_message_build_water(req, sizeof req, (uint8_t)FZN_CMD_GROUPS, body, body_len, &req_len)
		               != SITU_OK) {
			*text = 1;
			return FZN_RPC_OK;
		}
		const int rc = moved_binary(c, req, req_len, &moved, text);
		if (rc != FZN_RPC_OK || *text) return rc;
		if (!moved.n) return unreadable(c);
		for (size_t i = 0; i < moved.n; i++) {
			situ_msg_t m;
			situ_view_t v, b;
			situ_msg_init(&m, moved.rows[i], (uint32_t)moved.row_len[i]);
			if (fzn_groups_local_message_view(&m, 0u, (uint32_t)moved.row_len[i], &v) != SITU_OK
			    || fzn_groups_local_message_validate(v) != SITU_OK)
				return unreadable(c);
			const unsigned op = fzn_groups_local_message_op_get(v);
			if (i == 0) {
				if (op != FZN_GROUPS_LOCAL_OP_WATER_PAGE || fzn_groups_local_message_body_water_page_view(v, &b) != SITU_OK)
					return unreadable(c);
				total = fzn_groups_local_water_page_total_get(b);
				first = fzn_groups_local_water_page_first_get(b);
				out->own_high_seq = fzn_groups_local_water_page_mine_get(b);
				continue;
			}
			if (op != FZN_GROUPS_LOCAL_OP_WATER_ROW || fzn_groups_local_message_body_water_row_view(v, &b) != SITU_OK)
				return unreadable(c);
			rows++;
			if (!fzn_groups_local_water_row_said_get(b)) continue; /* nothing said yet */
			water_credit(out, n, (const char *)fzn_groups_local_water_row_name_ptr(b),
			             fzn_groups_local_water_row_name_len(b), fzn_groups_local_water_row_have_get(b));
		}
		from = first + rows;
		if (!rows || from >= total) return FZN_RPC_OK;
	}
	return unreadable(c);
}

int fzn_rpc_group_water(fzn_rpc_t *c, const char *group, size_t group_len,
                         fzn_rpc_group_show_resp_t *out) {
	if (!group_len || group_len > FZN_RPC_PEER_NAME_MAX) return encode_failed(c);
	const size_t n = out->member_count;
	if (n > water_room) {
		size_t *k = realloc(water_by_key, n * sizeof *k);
		if (k) water_by_key = k;
		size_t *m = k ? realloc(water_by_name, n * sizeof *m) : NULL;
		if (!k || !m) return fail(c, FZN_RPC_ERR_STORAGE_IO, "out of memory for that list");
		water_by_name = m;
		water_room = n;
	}
	water_members = out->members;
	for (size_t i = 0; i < n; i++) water_by_key[i] = water_by_name[i] = i;
	if (n) {
		qsort(water_by_key, n, sizeof *water_by_key, water_key_cmp);
		qsort(water_by_name, n, sizeof *water_by_name, water_name_cmp);
	}
	{
		int text = 0;
		const int rc = water_binary(c, group, group_len, out, n, &text);
		if (!text) return rc;
	}
	size_t from = 0;
	for (;;) {
		char arg[16 + NODE_WORD_MAX + 32];
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, total = 0, first = 0, mine = 0, rows = 0;
		const int rc = fzn_rpc_node(c, "get", arg,
		                             (size_t)snprintf(arg, sizeof arg, "group %s water %zu", node_who_word(group, group_len), from),
		                             &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &total) || !node_number(rest, rest_len, &at, &first) ||
		    !node_number(rest, rest_len, &at, &mine))
			return unreadable(c);
		out->own_high_seq = mine;
		while (at < rest_len) {
			const char *row = rest + at, *space = memchr(row, ' ', rest_len - at);
			const size_t row_len = space ? (size_t)(space - row) : rest_len - at;
			const char *c1 = memchr(row, ',', row_len);
			const char *c2 = c1 ? memchr(c1 + 1, ',', (size_t)(row + row_len - c1 - 1)) : NULL;
			const char *c3 = c2 ? memchr(c2 + 1, ',', (size_t)(row + row_len - c2 - 1)) : NULL;
			if (!c3) return unreadable(c);
			at += row_len + (space ? 1 : 0);
			rows++;
			if (c2[1] == '-') continue; /* nothing said yet */
			uint64_t have = 0;
			if (!node_u64(c2 + 1, (size_t)(c3 - c2 - 1), &have)) return unreadable(c);
			water_credit(out, n, row, (size_t)(c1 - row), have);
		}
		from = first + rows;
		if (!rows || from >= total) return FZN_RPC_OK;
	}
}

/* One field of a row, to its comma or its end, `-` read as empty. */
static const char *object_field(const char *p, const char *end, char *out, size_t cap) {
	const char *stop = memchr(p, ',', (size_t)(end - p));
	if (!stop) stop = end;
	size_t n = (size_t)(stop - p);
	if (n == 1 && *p == '-') n = 0;
	if (n >= cap) n = cap - 1;
	memcpy(out, p, n);
	out[n] = '\0';
	return stop < end ? stop + 1 : NULL;
}

static int object_add_text(fzn_rpc_t *c, const char *name, const char *values) {
	char arg[FZN_REQUEST_MAX];
	const int n = snprintf(arg, sizeof arg, "object %s%s%s", name, values && *values ? " " : "",
	                       values ? values : "");
	if (n < 0 || (size_t)n >= sizeof arg) return encode_failed(c);
	return node_ack(c, "add", arg, n);
}

static int object_set_text(fzn_rpc_t *c, const char *name, const char *value) {
	char arg[FZN_REQUEST_MAX];
	const int n = snprintf(arg, sizeof arg, "object %s %s", name, value);
	if (n < 0 || (size_t)n >= sizeof arg) return encode_failed(c);
	return node_ack(c, "set", arg, n);
}

static int object_remove_text(fzn_rpc_t *c, const char *name) {
	char arg[FZN_REQUEST_MAX];
	const int n = snprintf(arg, sizeof arg, "object %s", name);
	if (n < 0 || (size_t)n >= sizeof arg) return encode_failed(c);
	return node_ack(c, "remove", arg, n);
}

/* `get object NAME`: `VALUE AT BY ALLOWED`, or `absent`. */
static int object_get_text(fzn_rpc_t *c, const char *name, fzn_rpc_object_t *out, int *found) {
	char arg[FZN_REQUEST_MAX];
	const char *rest = NULL;
	size_t rest_len = 0;
	const int n = snprintf(arg, sizeof arg, "object %s", name);
	*found = 0;
	if (n < 0 || (size_t)n >= sizeof arg) return encode_failed(c);
	const int rc = fzn_rpc_node(c, "get", arg, (size_t)n, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len == 6 && memcmp(rest, "absent", 6) == 0) return FZN_RPC_OK;
	memset(out, 0, sizeof *out);
	snprintf(out->name, sizeof out->name, "%s", name);
	const char *p = rest, *end = rest + rest_len, *w;
	size_t w_len;
	if (!node_word(&p, end, &w, &w_len)) return unreadable(c);
	if (!(w_len == 1 && *w == '-')) snprintf(out->value, sizeof out->value, "%.*s", (int)w_len, w);
	if (!node_word(&p, end, &w, &w_len)) return unreadable(c);
	if (!(w_len == 1 && *w == '-') && !node_u64(w, w_len, &out->at_ms)) return unreadable(c);
	if (!node_word(&p, end, &w, &w_len)) return unreadable(c);
	if (!(w_len == 1 && *w == '-')) snprintf(out->by, sizeof out->by, "%.*s", (int)w_len, w);
	if (!node_word(&p, end, &w, &w_len)) return unreadable(c);
	snprintf(out->allowed, sizeof out->allowed, "%.*s", (int)w_len, w);
	*found = 1;
	return FZN_RPC_OK;
}

/* `list object [FROM]`: FROM SHOWN MORE, then `NAME,VALUE,AT,BY,ALLOWED`. */
/* `get sync-load` -> `ok LOAD VERDICT NAME,NOW,PEAK,MEAN,TREND ...`. */
/* IN BINARY, 2026-12-23 (fuzznet sec 1979): the load's row, then a row a
 * queue. */
static int sync_load_binary(fzn_rpc_t *c, fzn_rpc_sync_load_t *out, int *text) {
	uint32_t none = 0;
	situ_msg_t m;
	situ_view_t v, b;
	const int rc = moved_more_ask(c, (uint8_t)FZN_CMD_SETTINGS, SITU_OK, NULL, &none,
	                              fzn_settings_local_message_build_sync_load, text);
	if (rc != FZN_RPC_OK || *text) return rc;
	if (!moved_row(0, fzn_settings_local_message_view, fzn_settings_local_message_validate, &m, &v)
	    || fzn_settings_local_message_op_get(v) != FZN_SETTINGS_LOCAL_OP_SYNC_ROW
	    || fzn_settings_local_message_body_sync_row_view(v, &b) != SITU_OK)
		return unreadable(c);
	out->load_pct = fzn_settings_local_sync_row_load_pct_get(b);
	memcpy(out->verdict, fzn_settings_local_sync_row_verdict_ptr(b), fzn_settings_local_sync_row_verdict_len(b));
	for (size_t i = 1; i < moved.n; i++) {
		if (!moved_row(i, fzn_settings_local_message_view, fzn_settings_local_message_validate, &m, &v)
		    || fzn_settings_local_message_op_get(v) != FZN_SETTINGS_LOCAL_OP_QUEUE_ROW
		    || fzn_settings_local_message_body_queue_row_view(v, &b) != SITU_OK)
			return unreadable(c);
		if (out->count >= FZN_RPC_SYNC_QUEUES_MAX) break;
		fzn_rpc_sync_queue_t *e = &out->queues[out->count++];
		memcpy(e->name, fzn_settings_local_queue_row_name_ptr(b), fzn_settings_local_queue_row_name_len(b));
		e->now = fzn_settings_local_queue_row_now_get(b);
		e->peak = fzn_settings_local_queue_row_peak_get(b);
		e->mean = fzn_settings_local_queue_row_mean_get(b);
		memcpy(e->trend, fzn_settings_local_queue_row_trend_ptr(b), fzn_settings_local_queue_row_trend_len(b));
	}
	return FZN_RPC_OK;
}

int fzn_rpc_sync_load(fzn_rpc_t *c, fzn_rpc_sync_load_t *out) {
	memset(out, 0, sizeof(*out));
	{
		int text = 0;
		const int rc = sync_load_binary(c, out, &text);
		if (!text) return rc;
		memset(out, 0, sizeof(*out));
	}
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, load = 0;
	const int rc = fzn_rpc_node(c, "get", "sync-load", 9, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_number(rest, rest_len, &at, &load)) return unreadable(c);
	out->load_pct = load;
	const char *q = rest + at, *end = rest + rest_len, *w;
	size_t w_len;
	if (!node_word(&q, end, &w, &w_len) || !w_len || w_len >= sizeof out->verdict) return unreadable(c);
	memcpy(out->verdict, w, w_len);
	while (node_word(&q, end, &w, &w_len)) {
		if (out->count >= FZN_RPC_SYNC_QUEUES_MAX) break;
		fzn_rpc_sync_queue_t *e = &out->queues[out->count];
		const char *f, *stop = w + w_len, *p = w;
		size_t f_len;
		if (!node_field(&p, stop, &f, &f_len) || !f_len || f_len >= sizeof e->name) return unreadable(c);
		memcpy(e->name, f, f_len);
		uint64_t *nums[] = {&e->now, &e->peak, &e->mean};
		for (size_t i = 0; i < 3; i++)
			if (!node_field(&p, stop, &f, &f_len) || !node_u64(f, f_len, nums[i])) return unreadable(c);
		/* Fields past the trend are a newer node's, and left. */
		if (!node_field(&p, stop, &f, &f_len) || !f_len || f_len >= sizeof e->trend)
			return unreadable(c);
		memcpy(e->trend, f, f_len);
		out->count++;
	}
	return FZN_RPC_OK;
}

const char *fzn_rpc_sync_load_advice(const fzn_rpc_sync_load_t *v) {
	if (!v->verdict[0] || strcmp(v->verdict, "ok") == 0) return NULL;
	/* fuzznet's own advice (its sec 966), in the clients' words: a queue
	 * the rounds do not drain is a host told to keep or be shared more than
	 * it can carry, which rules answer, not waiting. */
	return strcmp(v->verdict, "growing") == 0
	           ? "more is waiting to sync each round than the rounds clear: narrow what this "
	             "host keeps with retention rules, or what is shared with it"
	           : "every sync round is taking its whole period: this host is syncing more "
	             "than it keeps up with; narrow what it keeps with retention rules, or what "
	             "is shared with it";
}

static int object_list_text(fzn_rpc_t *c, fzn_rpc_object_list_resp_t *out) {
	out->count = 0;
	size_t from = 0;
	for (;;) {
		char arg[32];
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, first = 0, shown = 0, more = 0;
		int rc = fzn_rpc_node(c, "list", arg, (size_t)snprintf(arg, sizeof arg, "object %zu", from),
		                       &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &first) || !node_number(rest, rest_len, &at, &shown) ||
		    !node_number(rest, rest_len, &at, &more) || first != from)
			return unreadable(c);
		const char *p = rest + at, *end = rest + rest_len, *w;
		size_t w_len, rows = 0;
		while (node_word(&p, end, &w, &w_len)) {
			rows++;
			rc = room_for(c, &out->entries, &out->room, out->count + 1, sizeof *out->entries);
			if (rc != FZN_RPC_OK) return rc;
			fzn_rpc_object_t *o = &out->entries[out->count];
			memset(o, 0, sizeof *o);
			char when[24];
			const char *q = object_field(w, w + w_len, o->name, sizeof o->name);
			q = q ? object_field(q, w + w_len, o->value, sizeof o->value) : NULL;
			q = q ? object_field(q, w + w_len, when, sizeof when) : NULL;
			q = q ? object_field(q, w + w_len, o->by, sizeof o->by) : NULL;
			if (!q) return unreadable(c);
			object_field(q, w + w_len, o->allowed, sizeof o->allowed);
			if (when[0] && !node_u64(when, strlen(when), &o->at_ms)) return unreadable(c);
			out->count++;
		}
		from = first + rows;
		if (!more || !rows) return FZN_RPC_OK;
	}
}

int fzn_rpc_group_earlier(fzn_rpc_t *c, const char *group, size_t group_len, int on) {
	if (!group_len || group_len > FZN_RPC_PEER_NAME_MAX) return encode_failed(c);
	if (group_len <= 64) {
		struct group_answer a;
		int text = 0;
		const int brc = group_change_binary(c, on ? 7 : 8, group, group_len, NULL, 0, &a, &text);
		if (!text) return brc;
	}
	char arg[8 + NODE_WORD_MAX + 16];
	return node_ack(c, "set", arg,
	                snprintf(arg, sizeof arg, "group %s backfill %d", node_who_word(group, group_len), !!on));
}

int fzn_rpc_group_earlier_get(fzn_rpc_t *c, const char *group, size_t group_len, int *on) {
	if (!group_len || group_len > FZN_RPC_PEER_NAME_MAX) return encode_failed(c);
	if (group_len <= 64) {
		struct group_answer a;
		int text = 0;
		const int brc = group_change_binary(c, 0, group, group_len, NULL, 0, &a, &text);
		if (!text) {
			if (brc != FZN_RPC_OK) return brc;
			if (a.kind != FZN_GROUPS_LOCAL_OP_BACKFILL_ROW) return unreadable(c);
			*on = a.on != 0;
			return FZN_RPC_OK;
		}
	}
	char arg[8 + NODE_WORD_MAX + 16];
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "get", arg,
	                             (size_t)snprintf(arg, sizeof arg, "group %s backfill", node_who_word(group, group_len)),
	                             &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len != 1 || (rest[0] != '0' && rest[0] != '1')) return unreadable(c);
	*on = rest[0] == '1';
	return FZN_RPC_OK;
}

/* THE RULES IN BINARY, sec 1258: a row each in its words, then a STATUS. */
struct rules_answer {
	fzn_rpc_rules_t *out;
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void rules_each(void *ctx, const uint8_t *msg, size_t len) {
	struct rules_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (!a->out || a->status_seen || len > UINT32_MAX
	    || fzn_settings_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_settings_local_message_validate(v) != SITU_OK
	    || fzn_settings_local_message_op_get(v) != FZN_SETTINGS_LOCAL_OP_RULE_ROW
	    || fzn_settings_local_message_body_rule_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (a->out->count >= FZN_RPC_RULES_MAX) {
		a->out->overflow = 1;
		return;
	}
	const size_t n = fzn_settings_local_rule_row_rule_len(b);
	memcpy(a->out->rule[a->out->count], fzn_settings_local_rule_row_rule_ptr(b), n);
	a->out->rule[a->out->count++][n] = '\0';
}

static int rules_binary(fzn_rpc_t *c, const uint8_t *req, size_t req_len, struct rules_answer *a, int *text) {
	const int rc = fzn_rpc_binary(c, req, req_len, rules_each, a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a->bad || !a->status_seen) return unreadable(c); /* the rules cut short */
	if (a->code != FZN_STATUS_OK)
		return fail(c,
		            a->code == FZN_STATUS_DENIED        ? FZN_RPC_ERR_NOT_AUTHORIZED
		            : a->code == FZN_STATUS_MALFORMED   ? FZN_RPC_ERR_MALFORMED
		                                                : FZN_RPC_ERR_STORAGE_IO,
		            a->why[0] ? a->why : "the node refused it");
	return FZN_RPC_OK;
}

int fzn_rpc_rules(fzn_rpc_t *c, int estate, fzn_rpc_rules_t *out) {
	memset(out, 0, sizeof(*out));
	{
		const uint8_t req[] = { FZN_CMD_SETTINGS, FZN_SETTINGS_LOCAL_OP_RULES, (uint8_t)(estate ? 1 : 0) };
		struct rules_answer a;
		int text = 0;
		memset(&a, 0, sizeof a);
		a.out = out;
		const int brc = rules_binary(c, req, sizeof req, &a, &text);
		if (!text) return brc;
		memset(out, 0, sizeof(*out));
	}
	/* `ok N RULE ...`, each rule one %XX-escaped word. */
	const char *rest = NULL, *subject = estate ? "estate-retention" : "retention";
	size_t rest_len = 0, at = 0, count = 0;
	const int rc = fzn_rpc_node(c, "list", subject, strlen(subject), &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_number(rest, rest_len, &at, &count)) return unreadable(c);
	const char *p = rest + at, *end = rest + rest_len, *w;
	size_t w_len;
	for (size_t i = 0; i < count && node_word(&p, end, &w, &w_len); i++) {
		size_t got = 0;
		int cut = 0;
		if (out->count >= FZN_RPC_RULES_MAX) {
			out->overflow = 1;
			break;
		}
		if (!node_unescape(w, w_len, out->rule[out->count], FZN_RPC_RULE_MAX, &got, &cut) || cut) return unreadable(c);
		out->rule[out->count++][got] = '\0';
	}
	return FZN_RPC_OK;
}

int fzn_rpc_rule_change(fzn_rpc_t *c, int estate, int add, const char *rule, size_t rule_len) {
	if (!rule || !rule_len || rule_len > FZN_RPC_RULE_MAX || memchr(rule, '\n', rule_len))
		return encode_failed(c); /* as before sec 1258: a rule is one line */
	{
		uint8_t req[2 + 1 + 2 + FZN_RPC_RULE_MAX];
		struct rules_answer a;
		int text = 0;
		req[0] = FZN_CMD_SETTINGS;
		req[1] = add ? FZN_SETTINGS_LOCAL_OP_RULE_ADD : FZN_SETTINGS_LOCAL_OP_RULE_REMOVE;
		req[2] = (uint8_t)(estate ? 1 : 0);
		req[3] = (uint8_t)(rule_len >> 8);
		req[4] = (uint8_t)rule_len;
		memcpy(req + 5, rule, rule_len);
		memset(&a, 0, sizeof a);
		const int brc = rules_binary(c, req, 5 + rule_len, &a, &text);
		if (!text) return brc;
	}
	char arg[24 + FZN_RPC_RULE_MAX];
	return node_ack(c, add ? "add" : "remove", arg,
	                snprintf(arg, sizeof arg, "%s %.*s", estate ? "estate-retention" : "retention", (int)rule_len, rule));
}

/* ---- how long location fixes are kept (sec 1610) -------------------- */

#define LOCATION_CHOICE "prune streams text=location age "

/* A CHOICE'S RULE: exactly `prune streams text=location age N` with its
 * unit, as the node lists it back (log/retain.c's spelling), N's seconds
 * in `*age_s`. Any other rule is somebody's own, and left alone. */
static int location_choice(const char *r, uint32_t *age_s) {
	const size_t head = sizeof LOCATION_CHOICE - 1u, n = strlen(r);
	uint64_t v = 0;
	size_t i;
	if (n < head + 2u || memcmp(r, LOCATION_CHOICE, head) != 0) return 0;
	for (i = head; i < n - 1u && r[i] >= '0' && r[i] <= '9'; i++) {
		v = v * 10u + (uint64_t)(r[i] - '0');
		if (v > UINT32_MAX) return 0;
	}
	if (i == head || i != n - 1u) return 0;
	switch (r[i]) {
	case 'd': v *= 86400u; break;
	case 'h': v *= 3600u; break;
	case 'm': v *= 60u; break;
	case 's': break;
	default: return 0;
	}
	if (!v || v > UINT32_MAX) return 0;
	*age_s = (uint32_t)v;
	return 1;
}

/* A RULE REACHING LOCATION'S RECORDS: a streams prune or keep whose text=,
 * if it has one, lies within "location" -- the trim's own test, sec 1609.
 * An escaped match holds a byte "location" has not. */
static int location_reached(const char *r) {
	static const char name[] = "location";
	const char *m;
	size_t len, i;
	if (strncmp(r, "prune streams", 13) != 0 && strncmp(r, "keep streams", 12) != 0) return 0;
	if (!(m = strstr(r, " text="))) return 1;
	m += 6;
	len = strcspn(m, " ");
	if (!len || len > sizeof name - 1u || memchr(m, '%', len)) return 0;
	for (i = 0; i + len <= sizeof name - 1u; i++)
		if (memcmp(name + i, m, len) == 0) return 1;
	return 0;
}

int fzn_rpc_location_keep(fzn_rpc_t *c, fzn_rpc_location_keep_t *out) {
	fzn_rpc_rules_t *rules;
	int rc = FZN_RPC_OK;
	memset(out, 0, sizeof(*out));
	if (!(rules = malloc(sizeof(*rules)))) return node_unasked(c, FZN_RPC_ERR_STORAGE_IO, "out of memory reading the rules");
	for (int estate = 0; estate < 2 && rc == FZN_RPC_OK; estate++) {
		char *at = estate ? out->estate : out->here;
		if ((rc = fzn_rpc_rules(c, estate, rules)) != FZN_RPC_OK) break;
		for (size_t i = 0; i < rules->count; i++) {
			uint32_t age = 0;
			/* THIS HOST'S CHOICE wins its scope's line: it is what the
			 * choice shows, whatever rule came before it. */
			if (!estate && location_choice(rules->rule[i], &age)) {
				out->age_s = age;
				snprintf(at, FZN_RPC_RULE_MAX + 1, "%s", rules->rule[i]);
				break;
			}
			if (!at[0] && location_reached(rules->rule[i]))
				snprintf(at, FZN_RPC_RULE_MAX + 1, "%s", rules->rule[i]);
		}
	}
	free(rules);
	return rc;
}

int fzn_rpc_location_keep_set(fzn_rpc_t *c, uint32_t age_s) {
	fzn_rpc_rules_t *rules;
	char rule[sizeof LOCATION_CHOICE + 16];
	int rc, have = 0;
	if (!(rules = malloc(sizeof(*rules)))) return node_unasked(c, FZN_RPC_ERR_STORAGE_IO, "out of memory reading the rules");
	if ((rc = fzn_rpc_rules(c, 0, rules)) != FZN_RPC_OK) {
		free(rules);
		return rc;
	}
	for (size_t i = 0; i < rules->count; i++) {
		uint32_t age = 0;
		if (age_s && location_choice(rules->rule[i], &age) && age == age_s) have = 1;
	}
	/* THE NEW ONE FIRST, in the largest unit that divides it, as the node
	 * would list it. */
	if (age_s && !have) {
		const uint32_t unit = age_s % 86400u == 0 ? 86400u : age_s % 3600u == 0 ? 3600u : age_s % 60u == 0 ? 60u : 1u;
		const int n = snprintf(rule, sizeof rule, LOCATION_CHOICE "%lu%c", (unsigned long)(age_s / unit),
		                       unit == 86400u ? 'd' : unit == 3600u ? 'h' : unit == 60u ? 'm' : 's');
		if ((rc = fzn_rpc_rule_change(c, 0, 1, rule, (size_t)n)) != FZN_RPC_OK) {
			free(rules);
			return rc;
		}
	}
	/* THEN EVERY OTHER CHOICE GOES: one rule in force, not one per click. */
	for (size_t i = 0; i < rules->count && rc == FZN_RPC_OK; i++) {
		uint32_t age = 0;
		if (location_choice(rules->rule[i], &age) && age != age_s)
			rc = fzn_rpc_rule_change(c, 0, 0, rules->rule[i], strlen(rules->rule[i]));
	}
	free(rules);
	return rc;
}

/* ---- the estate's governance, typed (sec 1261) ---------------------- */

/* A FIELD of `len` bytes into `dst`, terminated: 0 where it does not fit. */
static int gov_copy(char *dst, size_t cap, const char *f, size_t len) {
	if (len >= cap) return 0;
	memcpy(dst, f, len);
	dst[len] = '\0';
	return 1;
}

/* THE N-TH COMMA-SEPARATED FIELD of a word, the last one taking the rest. */
static int gov_field(const char *w, size_t w_len, unsigned nth, int rest, const char **f, size_t *f_len) {
	const char *p = w, *end = w + w_len;
	for (unsigned i = 0; i < nth; i++) {
		const char *comma = memchr(p, ',', (size_t)(end - p));
		if (!comma) return 0;
		p = comma + 1;
	}
	const char *stop = rest ? end : memchr(p, ',', (size_t)(end - p));
	*f = p;
	*f_len = (size_t)((stop ? stop : end) - p);
	return 1;
}

/* `ok K N ...`: K and N, the rest of the words after them. */
static int gov_k_n(fzn_rpc_t *c, const char *rest, size_t rest_len, unsigned *k, size_t *n, const char **p) {
	size_t at = 0, kk = 0;
	if (!node_number(rest, rest_len, &at, &kk) || !node_number(rest, rest_len, &at, n) || kk > 255)
		return unreadable(c);
	*k = (unsigned)kk;
	*p = rest + at;
	return FZN_RPC_OK;
}

static int gov_roots_text(fzn_rpc_t *c, fzn_rpc_roots_t *out) {
	const char *rest = NULL, *p, *w, *f;
	size_t rest_len = 0, n = 0, w_len, f_len;
	memset(out, 0, sizeof(*out));
	int rc = fzn_rpc_node(c, "list", "root", 4, &rest, &rest_len);
	if (rc != FZN_RPC_OK || (rc = gov_k_n(c, rest, rest_len, &out->k, &n, &p)) != FZN_RPC_OK) return rc;
	/* `KEY[,acting]`, as many as N says. */
	for (size_t i = 0; i < n && node_word(&p, rest + rest_len, &w, &w_len); i++) {
		if (out->count >= FZN_RPC_GOVERNANCE_MAX) {
			out->more = 1;
			break;
		}
		if (!gov_field(w, w_len, 0, 0, &f, &f_len) || f_len != 64 || !gov_copy(out->root[out->count].key, 65, f, f_len))
			return unreadable(c);
		out->root[out->count].acting = 0;
		/* `,acting` and `,fallback` after the key, each where it holds (fuzznet sec 1939). */
		for (unsigned m = 1; gov_field(w, w_len, m, 0, &f, &f_len); m++) {
			if (f_len == 6 && memcmp(f, "acting", 6) == 0)
				out->root[out->count].acting = 1;
			else if (f_len == 8 && memcmp(f, "fallback", 8) == 0)
				out->root[out->count].fallback = 1;
		}
		out->count++;
	}
	return FZN_RPC_OK;
}

static int gov_votes_text(fzn_rpc_t *c, fzn_rpc_votes_t *out) {
	const char *rest = NULL, *p, *w, *f;
	size_t rest_len = 0, n = 0, w_len, f_len;
	memset(out, 0, sizeof(*out));
	int rc = fzn_rpc_node(c, "list", "vote", 4, &rest, &rest_len);
	if (rc != FZN_RPC_OK || (rc = gov_k_n(c, rest, rest_len, &out->k, &n, &p)) != FZN_RPC_OK) return rc;
	/* `KEY,ISSUER,standing|withdrawn`. */
	for (size_t i = 0; i < n && node_word(&p, rest + rest_len, &w, &w_len); i++) {
		if (out->count >= FZN_RPC_GOVERNANCE_MAX) {
			out->more = 1;
			break;
		}
		if (!gov_field(w, w_len, 0, 0, &f, &f_len) || !gov_copy(out->vote[out->count].against, 65, f, f_len)
		    || !gov_field(w, w_len, 1, 0, &f, &f_len) || !gov_copy(out->vote[out->count].voter, 65, f, f_len)
		    || !gov_field(w, w_len, 2, 1, &f, &f_len))
			return unreadable(c);
		out->vote[out->count++].withdrawn = f_len == 9 && memcmp(f, "withdrawn", 9) == 0;
	}
	return FZN_RPC_OK;
}

/* PAGED, `list record under vote/ FROM`: `ok FROM SHOWN MORE HOST,KEY,VERSION,VALUE ...`,
 * at most 16 pages, so a node answering pages that never end cannot hold
 * the caller. */
static int setting_votes_text(fzn_rpc_t *c, fzn_rpc_setting_votes_t *out) {
	size_t from = 0;
	memset(out, 0, sizeof(*out));
	for (unsigned page = 0; page < 16; page++) {
		const char *rest = NULL, *p, *w, *f;
		size_t rest_len = 0, at = 0, start = 0, shown = 0, more = 0, w_len, f_len, i;
		char arg[48];
		int rc = fzn_rpc_node(c, "list", arg, (size_t)snprintf(arg, sizeof arg, "record under vote/ %zu", from), &rest,
		                      &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &start) || !node_number(rest, rest_len, &at, &shown)
		    || !node_number(rest, rest_len, &at, &more) || start != from)
			return unreadable(c);
		p = rest + at;
		for (i = 0; i < shown && node_word(&p, rest + rest_len, &w, &w_len); i++) {
			uint64_t version = 0;
			if (out->count >= FZN_RPC_GOVERNANCE_MAX) {
				out->more = 1;
				return FZN_RPC_OK;
			}
			if (!gov_field(w, w_len, 0, 0, &f, &f_len) || !gov_copy(out->vote[out->count].voter, 65, f, f_len)
			    || !gov_field(w, w_len, 1, 0, &f, &f_len)
			    || !gov_copy(out->vote[out->count].cell, sizeof out->vote[0].cell, f, f_len)
			    || !gov_field(w, w_len, 2, 0, &f, &f_len) || !node_u64(f, f_len, &version)
			    || !gov_field(w, w_len, 3, 1, &f, &f_len)
			    || !gov_copy(out->vote[out->count].value, sizeof out->vote[0].value, f, f_len))
				return unreadable(c);
			out->vote[out->count++].version = version;
		}
		from += shown;
		if (more != 1 || !shown) return FZN_RPC_OK;
	}
	out->more = 1;
	return FZN_RPC_OK;
}

/* PAGED, `list succession FROM`: `ok TOTAL FROM OLD>NEW,STATE ...`. */
static int gov_successions_text(fzn_rpc_t *c, fzn_rpc_successions_t *out) {
	size_t from = 0;
	memset(out, 0, sizeof(*out));
	for (unsigned page = 0; page < 16; page++) {
		const char *rest = NULL, *p, *w, *f;
		size_t rest_len = 0, at = 0, total = 0, start = 0, w_len, f_len, added = 0;
		char arg[32];
		int rc = fzn_rpc_node(c, "list", arg, (size_t)snprintf(arg, sizeof arg, "succession %zu", from), &rest,
		                      &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &total) || !node_number(rest, rest_len, &at, &start)) return unreadable(c);
		p = rest + at;
		while (node_word(&p, rest + rest_len, &w, &w_len)) {
			const char *gt;
			if (out->count >= FZN_RPC_GOVERNANCE_MAX) {
				out->more = 1;
				return FZN_RPC_OK;
			}
			if (!gov_field(w, w_len, 0, 0, &f, &f_len) || !(gt = memchr(f, '>', f_len))
			    || !gov_copy(out->rekey[out->count].old_key, 65, f, (size_t)(gt - f))
			    || !gov_copy(out->rekey[out->count].new_key, 65, gt + 1, f_len - (size_t)(gt - f) - 1)
			    || !gov_field(w, w_len, 1, 1, &f, &f_len)
			    || !gov_copy(out->rekey[out->count].state, sizeof out->rekey[0].state, f, f_len))
				return unreadable(c);
			out->count++;
			added++;
		}
		from += added;
		if (!added || from >= total) return FZN_RPC_OK;
	}
	out->more = 1;
	return FZN_RPC_OK;
}

/* `list staged`: `ok N TOKEN,DEADLINE,KEY ...`. */
static int gov_staged_text(fzn_rpc_t *c, fzn_rpc_staged_t *out) {
	const char *rest = NULL, *p, *w, *f;
	size_t rest_len = 0, at = 0, n = 0, w_len, f_len;
	memset(out, 0, sizeof(*out));
	int rc = fzn_rpc_node(c, "list", "staged", 6, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_number(rest, rest_len, &at, &n)) return unreadable(c);
	p = rest + at;
	for (size_t i = 0; i < n && node_word(&p, rest + rest_len, &w, &w_len); i++) {
		if (out->count >= FZN_RPC_GOVERNANCE_MAX) {
			out->more = 1;
			break;
		}
		if (!gov_field(w, w_len, 0, 0, &f, &f_len)
		    || !gov_copy(out->change[out->count].token, sizeof out->change[0].token, f, f_len)
		    || !gov_field(w, w_len, 1, 0, &f, &f_len)
		    || !gov_copy(out->change[out->count].deadline, sizeof out->change[0].deadline, f, f_len)
		    || !gov_field(w, w_len, 2, 1, &f, &f_len)
		    || !gov_copy(out->change[out->count].key, sizeof out->change[0].key, f, f_len))
			return unreadable(c);
		out->count++;
	}
	return FZN_RPC_OK;
}

/* `get preset`, then `list preset choices` (`ok N NAME ...`); a node
 * offering none answers the first alone. */
static int gov_presets_text(fzn_rpc_t *c, fzn_rpc_presets_t *out) {
	const char *rest = NULL, *p, *w;
	size_t rest_len = 0, at = 0, n = 0, w_len;
	memset(out, 0, sizeof(*out));
	int rc = fzn_rpc_node(c, "get", "preset", 6, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	while (rest_len && (rest[rest_len - 1] == ' ')) rest_len--;
	if (!gov_copy(out->current, sizeof out->current, rest, rest_len)) return unreadable(c);
	if (fzn_rpc_node(c, "list", "preset choices", 14, &rest, &rest_len) != FZN_RPC_OK
	    || !node_number(rest, rest_len, &at, &n)) {
		c->error[0] = '\0';
		c->error_code = 0;
		return FZN_RPC_OK;
	}
	p = rest + at;
	for (size_t i = 0; i < n && out->count < FZN_RPC_PRESETS_MAX && node_word(&p, rest + rest_len, &w, &w_len); i++)
		if (gov_copy(out->choice[out->count], sizeof out->choice[0], w, w_len)) out->count++;
	return FZN_RPC_OK;
}

/* THE GOVERNANCE IN BINARY, sec 1265: rows of the members category, then a
 * STATUS; each call asks it first and its verbs where the node reads none. */
struct gov_answer {
	fzn_rpc_roots_t *roots;
	fzn_rpc_votes_t *votes;
	fzn_rpc_successions_t *rekeys;
	fzn_rpc_staged_t *staged;
	fzn_rpc_presets_t *presets;
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void gov_bytes(char *dst, size_t cap, const uint8_t *src, size_t n) {
	if (n >= cap) n = cap - 1;
	memcpy(dst, src, n);
	dst[n] = '\0';
}

static void gov_each(void *ctx, const uint8_t *msg, size_t len) {
	struct gov_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_members_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_members_local_message_validate(v) != SITU_OK) {
		a->bad = 1;
		return;
	}
	const unsigned op = fzn_members_local_message_op_get(v);
	if (op == FZN_MEMBERS_LOCAL_OP_QUORUM_ROW && fzn_members_local_message_body_quorum_row_view(v, &b) == SITU_OK
	    && (a->roots || a->votes)) {
		if (a->roots) a->roots->k = fzn_members_local_quorum_row_k_get(b);
		if (a->votes) a->votes->k = fzn_members_local_quorum_row_k_get(b);
	} else if (op == FZN_MEMBERS_LOCAL_OP_ROOT_ROW && a->roots
	           && fzn_members_local_message_body_root_row_view(v, &b) == SITU_OK) {
		if (a->roots->count >= FZN_RPC_GOVERNANCE_MAX) {
			a->roots->more = 1;
			return;
		}
		fzn_hex_encode(fzn_members_local_root_row_key_ptr(b), 32, a->roots->root[a->roots->count].key);
		a->roots->root[a->roots->count].fallback = fzn_members_local_root_row_fallback_get(b);
		a->roots->root[a->roots->count++].acting = fzn_members_local_root_row_acting_get(b);
	} else if (op == FZN_MEMBERS_LOCAL_OP_VOTE_ROW && a->votes
	           && fzn_members_local_message_body_vote_row_view(v, &b) == SITU_OK) {
		if (a->votes->count >= FZN_RPC_GOVERNANCE_MAX) {
			a->votes->more = 1;
			return;
		}
		fzn_hex_encode(fzn_members_local_vote_row_against_ptr(b), 32, a->votes->vote[a->votes->count].against);
		fzn_hex_encode(fzn_members_local_vote_row_voter_ptr(b), 32, a->votes->vote[a->votes->count].voter);
		a->votes->vote[a->votes->count++].withdrawn = fzn_members_local_vote_row_withdrawn_get(b);
	} else if (op == FZN_MEMBERS_LOCAL_OP_REKEY_ROW && a->rekeys
	           && fzn_members_local_message_body_rekey_row_view(v, &b) == SITU_OK) {
		if (a->rekeys->count >= FZN_RPC_GOVERNANCE_MAX) {
			a->rekeys->more = 1;
			return;
		}
		fzn_hex_encode(fzn_members_local_rekey_row_old_key_ptr(b), 32, a->rekeys->rekey[a->rekeys->count].old_key);
		fzn_hex_encode(fzn_members_local_rekey_row_new_key_ptr(b), 32, a->rekeys->rekey[a->rekeys->count].new_key);
		gov_bytes(a->rekeys->rekey[a->rekeys->count++].state, sizeof a->rekeys->rekey[0].state,
		          fzn_members_local_rekey_row_state_ptr(b), fzn_members_local_rekey_row_state_len(b));
	} else if (op == FZN_MEMBERS_LOCAL_OP_STAGED_ROW && a->staged
	           && fzn_members_local_message_body_staged_row_view(v, &b) == SITU_OK) {
		if (a->staged->count >= FZN_RPC_GOVERNANCE_MAX) {
			a->staged->more = 1;
			return;
		}
		gov_bytes(a->staged->change[a->staged->count].token, sizeof a->staged->change[0].token,
		          fzn_members_local_staged_row_token_ptr(b), fzn_members_local_staged_row_token_len(b));
		gov_bytes(a->staged->change[a->staged->count].deadline, sizeof a->staged->change[0].deadline,
		          fzn_members_local_staged_row_deadline_ptr(b), fzn_members_local_staged_row_deadline_len(b));
		gov_bytes(a->staged->change[a->staged->count++].key, sizeof a->staged->change[0].key,
		          fzn_members_local_staged_row_key_ptr(b), fzn_members_local_staged_row_key_len(b));
	} else if (op == FZN_MEMBERS_LOCAL_OP_PRESET_ROW && a->presets
	           && fzn_members_local_message_body_preset_row_view(v, &b) == SITU_OK) {
		char name[64];
		gov_bytes(name, sizeof name, fzn_members_local_preset_row_name_ptr(b), fzn_members_local_preset_row_name_len(b));
		if (fzn_members_local_preset_row_in_force_get(b)) snprintf(a->presets->current, sizeof a->presets->current, "%s", name);
		if (a->presets->count < FZN_RPC_PRESETS_MAX)
			snprintf(a->presets->choice[a->presets->count++], sizeof a->presets->choice[0], "%s", name);
	} else {
		a->bad = 1;
	}
}

static int gov_binary(fzn_rpc_t *c, uint8_t op, struct gov_answer *a, int *text) {
	const uint8_t req[] = { FZN_CMD_MEMBERS, op };
	const int rc = fzn_rpc_binary(c, req, sizeof req, gov_each, a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a->bad || !a->status_seen) return unreadable(c); /* the listing cut short */
	if (a->code != FZN_STATUS_OK)
		return fail(c, a->code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a->why[0] ? a->why : "the node refused it");
	return FZN_RPC_OK;
}

#define GOV_FIRST(field, opname, out, textfn)                                         \
	do {                                                                          \
		struct gov_answer a;                                                  \
		int text = 0;                                                         \
		memset(out, 0, sizeof(*out));                                         \
		memset(&a, 0, sizeof a);                                              \
		a.field = out;                                                        \
		const int brc = gov_binary(c, FZN_MEMBERS_LOCAL_OP_##opname, &a, &text); \
		if (!text) return brc;                                                \
		return textfn(c, out);                                                \
	} while (0)

int fzn_rpc_roots(fzn_rpc_t *c, fzn_rpc_roots_t *out) { GOV_FIRST(roots, ROOTS, out, gov_roots_text); }

int fzn_rpc_votes(fzn_rpc_t *c, fzn_rpc_votes_t *out) { GOV_FIRST(votes, VOTES, out, gov_votes_text); }

int fzn_rpc_successions(fzn_rpc_t *c, fzn_rpc_successions_t *out) {
	GOV_FIRST(rekeys, SUCCESSIONS, out, gov_successions_text);
}

int fzn_rpc_staged(fzn_rpc_t *c, fzn_rpc_staged_t *out) { GOV_FIRST(staged, STAGED, out, gov_staged_text); }

int fzn_rpc_presets(fzn_rpc_t *c, fzn_rpc_presets_t *out) { GOV_FIRST(presets, PRESETS, out, gov_presets_text); }

/* AN ACT: KIND in binary first (node/members_local.situ's act_kind), else
 * `VERB SUBJECT WORDS`, one line, the node's answer its own. */
static int gov_act_said(fzn_rpc_t *c, uint8_t kind, const char *verb, const char *subject, const char *words, size_t len,
                        char *said, size_t said_cap);

static int gov_act(fzn_rpc_t *c, uint8_t kind, const char *verb, const char *subject, const char *words,
                   size_t len) {
	return gov_act_said(c, kind, verb, subject, words, len, NULL, 0);
}

/* AND WHAT AN OK SAID BESIDE IT into `said` (NULL: not wanted): the text answer's words after
 * `ok`, or the binary status's. */
static int gov_act_said(fzn_rpc_t *c, uint8_t kind, const char *verb, const char *subject, const char *words, size_t len,
                        char *said, size_t said_cap) {
	char arg[FZN_REQUEST_MAX];
	if (said && said_cap) said[0] = '\0';
	if (!words || !len || len > FZN_REQUEST_MAX - 32u || memchr(words, '\n', len)) return encode_failed(c);
	if (len <= 1024) {
		uint8_t req[2 + 1 + 2 + 1024];
		struct act_answer a;
		int text = 0;
		req[0] = FZN_CMD_MEMBERS;
		req[1] = FZN_MEMBERS_LOCAL_OP_ACT;
		req[2] = kind;
		req[3] = (uint8_t)(len >> 8);
		req[4] = (uint8_t)len;
		memcpy(req + 5, words, len);
		memset(&a, 0, sizeof a);
		const int rc = fzn_rpc_binary(c, req, 5 + len, act_each, &a, &text);
		if (!text) {
			if (rc != FZN_RPC_OK) return rc;
			if (!a.status_seen || a.bad) return unreadable(c); /* the act's answer cut short */
			if (a.code != FZN_STATUS_OK)
				return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
				            a.why[0] ? a.why : "the node refused it");
			if (said && said_cap) snprintf(said, said_cap, "%s", a.why);
			return FZN_RPC_OK;
		}
	}
	if (!said) return node_ack(c, verb, arg, snprintf(arg, sizeof arg, "%s %.*s", subject, (int)len, words));
	{
		const char *rest = NULL;
		size_t rest_len = 0;
		const int n = snprintf(arg, sizeof arg, "%s %.*s", subject, (int)len, words);
		if (n < 0) return encode_failed(c);
		const int rc = fzn_rpc_node(c, verb, arg, (size_t)n, &rest, &rest_len);
		if (rc == FZN_RPC_OK && said_cap) snprintf(said, said_cap, "%.*s", (int)rest_len, rest ? rest : "");
		return rc;
	}
}

int fzn_rpc_root_change(fzn_rpc_t *c, int add, const char *key, size_t key_len) {
	return gov_act(c, add ? FZN_MEMBERS_LOCAL_ACT_KIND_ROOT_ADD : FZN_MEMBERS_LOCAL_ACT_KIND_ROOT_REMOVE,
	               add ? "add" : "remove", "root", key, key_len);
}

int fzn_rpc_root_remove_wants(fzn_rpc_t *c, const char *key, size_t key_len, size_t *wants) {
	return fzn_rpc_root_change_wants(c, 0, key, key_len, wants);
}

int fzn_rpc_root_change_wants(fzn_rpc_t *c, int add, const char *key, size_t key_len, size_t *wants) {
	char said[FZN_STATUS_WHY_MAX + 80];
	*wants = 0;
	const int rc = gov_act_said(c, add ? FZN_MEMBERS_LOCAL_ACT_KIND_ROOT_ADD : FZN_MEMBERS_LOCAL_ACT_KIND_ROOT_REMOVE,
	                            add ? "add" : "remove", "root", key, key_len, said, sizeof said);
	if (rc != FZN_RPC_OK) return rc;
	/* `waiting N` among the words, sec 2026; a node from before says nothing of it. */
	const char *w = strstr(said, "waiting ");
	unsigned long n = 0;
	if (w && sscanf(w + 8, "%lu", &n) == 1) *wants = n ? (size_t)n : 1u;
	return FZN_RPC_OK;
}

int fzn_rpc_quorum_set(fzn_rpc_t *c, unsigned k) {
	char word[16];
	return gov_act(c, FZN_MEMBERS_LOCAL_ACT_KIND_QUORUM, "set", "quorum", word,
	               (size_t)snprintf(word, sizeof word, "%u", k));
}

int fzn_rpc_vote_against(fzn_rpc_t *c, const char *key, size_t key_len) {
	return gov_act(c, FZN_MEMBERS_LOCAL_ACT_KIND_VOTE_AGAINST, "revoke", "peer", key, key_len);
}

int fzn_rpc_vote_setting(fzn_rpc_t *c, const char *line, size_t line_len) {
	return gov_act(c, FZN_MEMBERS_LOCAL_ACT_KIND_VOTE_SETTING, "add", "vote setting", line, line_len);
}

int fzn_rpc_succession_confirm(fzn_rpc_t *c, const char *key, size_t key_len) {
	return gov_act(c, FZN_MEMBERS_LOCAL_ACT_KIND_SUCCESSION, "add", "succession", key, key_len);
}

int fzn_rpc_succession_name(fzn_rpc_t *c, const char *old_key, const char *new_key) {
	char words[2 * 64 + 2];
	if (!old_key || !new_key || strlen(old_key) != 64 || strlen(new_key) != 64) return encode_failed(c);
	return gov_act(c, FZN_MEMBERS_LOCAL_ACT_KIND_SUCCESSION, "add", "succession", words,
	               (size_t)snprintf(words, sizeof words, "%s %s", old_key, new_key));
}

int fzn_rpc_staged_confirm(fzn_rpc_t *c, const char *token, size_t token_len) {
	return gov_act(c, FZN_MEMBERS_LOCAL_ACT_KIND_STAGED_CONFIRM, "add", "confirm", token, token_len);
}

int fzn_rpc_preset_choose(fzn_rpc_t *c, const char *name, size_t name_len) {
	return gov_act(c, FZN_MEMBERS_LOCAL_ACT_KIND_PRESET, "set", "preset", name, name_len);
}

int fzn_rpc_retention_add(fzn_rpc_t *c, const char *rule, size_t rule_len) {
	return fzn_rpc_rule_change(c, 0, 1, rule, rule_len);
}

int fzn_rpc_retention_remove(fzn_rpc_t *c, const char *rule, size_t rule_len) {
	return fzn_rpc_rule_change(c, 0, 0, rule, rule_len);
}

/* `list retention`: a count, then each rule as one %XX-escaped word. */
int fzn_rpc_retention_list(fzn_rpc_t *c, char *text, size_t cap, size_t *text_len) {
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, count = 0, used = 0;
	*text_len = 0;
	/* THE RULES AS fzn_rpc_rules READS THEM, in binary where the node can (sec
	 * 1258), a line each; the verb's own words where there are more than it
	 * holds. */
	{
		fzn_rpc_rules_t *rules = malloc(sizeof *rules);
		if (!rules) return encode_failed(c);
		const int rc = fzn_rpc_rules(c, 0, rules);
		if (rc != FZN_RPC_OK || !rules->overflow) {
			if (rc == FZN_RPC_OK && !cap) {
				free(rules);
				return unreadable(c);
			}
			for (size_t i = 0; rc == FZN_RPC_OK && i < rules->count; i++)
				for (const char *q = rules->rule[i]; used + 2u < cap; q++) {
					if (!*q) {
						text[used++] = '\n';
						break;
					}
					text[used++] = *q;
				}
			if (cap) text[used] = '\0';
			*text_len = used;
			free(rules);
			return rc;
		}
		free(rules);
	}
	const int rc = fzn_rpc_node(c, "list", "retention", 9, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!cap || !node_number(rest, rest_len, &at, &count)) return unreadable(c);
	for (; at < rest_len && used + 2u < cap; at++) {
		const char ch = rest[at];
		if (ch == ' ') {
			text[used++] = '\n';
		} else if (ch == '%' && at + 2u < rest_len && hex_nibble(rest[at + 1]) >= 0 &&
		           hex_nibble(rest[at + 2]) >= 0) {
			text[used++] = (char)(hex_nibble(rest[at + 1]) << 4 | hex_nibble(rest[at + 2]));
			at += 2;
		} else {
			text[used++] = ch;
		}
	}
	if (used && count) text[used++] = '\n';
	text[used] = '\0';
	*text_len = used;
	return FZN_RPC_OK;
}

int fzn_rpc_peer_request_send(fzn_rpc_t *c, const uint8_t *card_blob, size_t card_blob_len,
                               const char *local_name, size_t local_name_len,
                               const char *proposed_display_name,
                               size_t proposed_display_name_len,
                               fzn_rpc_peer_request_send_resp_t *out) {
	return node_peer_request_send(c, card_blob, card_blob_len, local_name, local_name_len,
	                              proposed_display_name, proposed_display_name_len, out);
}

int fzn_rpc_contact_by_card(fzn_rpc_t *c, const char *card, size_t len, char who[FZN_RPC_CARD_WHO_MAX + 1],
                            char name[FZN_RPC_PEER_NAME_MAX + 1]) {
	static uint8_t bytes[FZN_CONTACT_CARD_MAX];
	static fzn_contact_card_t read;
	static fzn_rpc_peer_list_resp_t held;
	fzn_rpc_peer_request_send_resp_t sent;
	char offered[FZN_RPC_PEER_NAME_MAX + 1];
	size_t n = 0;
	int rc;
	who[0] = name[0] = '\0';
	if (!card || fzn_contact_card_from_text(card, len, bytes, sizeof bytes, &n) != FZN_CONTACT_CARD_OK
	    || fzn_contact_card_decode(bytes, n, &read) != FZN_CONTACT_CARD_OK)
		return fail(c, FZN_RPC_ERR_MALFORMED, "that is not a card: it begins FZC1:");
	snprintf(offered, sizeof offered, "%.*s", (int)read.name_len, read.name);
	if (!node_name_ok(offered, strlen(offered))) snprintf(offered, sizeof offered, "owner");
	if ((rc = fzn_rpc_peer_list(c, &held)) != FZN_RPC_OK) return rc;
	for (size_t i = 0; i < held.count; i++)
		if (memcmp(held.entries[i].root_pubkey, read.host.owner, 32) == 0 && held.entries[i].state == FZN_RPC_CONTACT_ACTIVE)
			snprintf(name, FZN_RPC_PEER_NAME_MAX + 1, "%.*s", (int)held.entries[i].name_len, held.entries[i].name);
	/* A NAME NOBODY HERE HAS, theirs with a number after it where somebody does. */
	for (unsigned t = 1; !name[0] && t < 100; t++) {
		char with[8] = "";
		int taken = 0;
		if (t > 1) snprintf(with, sizeof with, "-%u", t);
		char one[FZN_RPC_PEER_NAME_MAX + 1];
		snprintf(one, sizeof one, "%.*s%s", (int)(FZN_RPC_PEER_NAME_MAX - strlen(with)), offered, with);
		for (size_t i = 0; i < held.count && !taken; i++)
			taken = held.entries[i].state != FZN_RPC_CONTACT_RETIRED && held.entries[i].name_len == strlen(one) && memcmp(held.entries[i].name, one, strlen(one)) == 0
			        && memcmp(held.entries[i].root_pubkey, read.host.owner, 32) != 0;
		if (taken) continue;
		if ((rc = fzn_rpc_peer_request_send(c, (const uint8_t *)card, len, one, strlen(one), NULL, 0, &sent)) != FZN_RPC_OK) break;
		snprintf(name, FZN_RPC_PEER_NAME_MAX + 1, "%s", one);
	}
	fzn_rpc_peer_list_release(&held);
	if (!name[0]) return rc != FZN_RPC_OK ? rc : fail(c, FZN_RPC_ERR_PEER_EXISTS, "a hundred here have that name");
	memcpy(who, "fuzznet:", 8);
	fzn_hex_encode(read.host.owner, 32, who + 8);
	return FZN_RPC_OK;
}

int fzn_rpc_peer_request_approve(fzn_rpc_t *c, const uint8_t requester_host_pubkey[32],
                                  const char *name, size_t name_len,
                                  fzn_rpc_peer_request_approve_resp_t *out) {
	memset(out, 0, sizeof(*out));
	const int free_rc = node_name_is_free(c, name, name_len, requester_host_pubkey);
	if (free_rc != FZN_RPC_OK) return free_rc;
	/* IN BINARY, sec 1169, and by the verb where the node reads none. */
	int text = 0;
	int rc = contact_change(c, FZN_CONTACTS_LOCAL_OP_GRANT, requester_host_pubkey, name, name_len, &text);
	if (text) rc = node_request_answer(c, requester_host_pubkey, name, name_len);
	if (rc == FZN_RPC_OK) {
		memcpy(out->host_pubkey, requester_host_pubkey, 32);
	}
	return rc;
}

int fzn_rpc_peer_request_reject(fzn_rpc_t *c, const uint8_t requester_host_pubkey[32]) {
	int text = 0;
	const int rc = contact_change(c, FZN_CONTACTS_LOCAL_OP_REFUSE, requester_host_pubkey, NULL, 0, &text);
	return text ? node_request_answer(c, requester_host_pubkey, NULL, 0) : rc;
}

static int contact_change(fzn_rpc_t *c, uint8_t op, const uint8_t key[32], const char *name, size_t name_len,
                          int *text);

int fzn_rpc_peer_rename(fzn_rpc_t *c, const uint8_t key[32], const char *name, size_t name_len) {
	if (!node_name_ok(name, name_len))
		return node_unasked(c, FZN_RPC_ERR_INVALID_PEER_NAME, fzn_rpc_err_str(FZN_RPC_ERR_INVALID_PEER_NAME));
	int text = 0;
	const int changed = contact_change(c, FZN_CONTACTS_LOCAL_OP_ADD, key, name, name_len, &text);
	if (!text) return changed;
	char hex[65], arg[16 + 64 + FZN_CONTACT_NAME_WORD_MAX], word[FZN_CONTACT_NAME_WORD_MAX + 1];
	fzn_hex_encode(key, 32, hex);
	const int arg_len = snprintf(arg, sizeof arg, "contact %.*s %s", node_name_word(name, name_len, word), word, hex);
	const char *rest = NULL;
	size_t rest_len = 0;
	return fzn_rpc_node(c, "add", arg, (size_t)arg_len, &rest, &rest_len);
}

int fzn_rpc_peer_remove(fzn_rpc_t *c, const char *name, size_t name_len) {
	uint8_t req[3 + 64];
	const size_t n = name && node_who_fits(name_len) ? rest_who(req, FZN_CONTACTS_LOCAL_OP_REMOVE_NAMED, name, name_len) : 0;
	if (n) {
		int text = 0;
		const int rc = rest_change(c, req, n, &text);
		if (!text) return rc;
	}
	return node_peer_remove(c, name, name_len);
}

/* `sibling_set_address`: the sibling's own `net/address`, set as this
 * estate's setting for that host, `set setting host=KEY net/address HOST
 * PORT` (fuzznet sec 638), the sibling named as `sibling_list` names it. Who
 * may set another host's setting is fuzznetd's to say. */
int fzn_rpc_sibling_set_address(fzn_rpc_t *c, const char *name, size_t name_len,
                                 const char *address, size_t address_len) {
	/* IN BINARY, sec 2001, once the address reads and the sibling is found:
	 * a bad address or name is refused here, as the verbs' path refuses it. */
	size_t host_len = 0, port = 0;
	char hex[65];
	uint8_t key[32], body[300], req[310];
	uint32_t body_len = 0, n = 0;
	int text = 0;
	if (!node_split_address(address, address_len, &host_len, &port))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "an address is HOST:PORT");
	const int rc = node_sibling_named(c, name, name_len, hex);
	if (rc != FZN_RPC_OK) return rc;
	if (host_len <= 253 && fzn_hex_decode(hex, key, sizeof key) == 0
	    && fzn_machines_local_sibling_address_build(body, sizeof body, key, (const uint8_t *)address, (uint32_t)host_len,
	                                                (uint16_t)port, &body_len)
	           == SITU_OK
	    && fzn_machines_local_message_build_sibling_address(req, sizeof req, (uint8_t)FZN_CMD_MACHINES, body, body_len,
	                                                        &n)
	           == SITU_OK) {
		const int brc = machines_binary(c, req, n, NULL, NULL, &text);
		if (!text) return brc;
	}
	/* A NODE OF BEFORE: the verb, the sibling already found. */
	char arg[FZN_REQUEST_MAX];
	return node_ack(c, "set", arg,
	                snprintf(arg, sizeof arg, "setting host=%s net/address %.*s %zu", hex, (int)host_len, address, port));
}

int fzn_rpc_sibling_remove(fzn_rpc_t *c, const char *name, size_t name_len) {
	return node_sibling_remove(c, name, name_len);
}

int fzn_rpc_sibling_relink(fzn_rpc_t *c, const char *name, size_t name_len) {
	return node_sibling_relink(c, name, name_len);
}

/* ---- step 6 (sec 281) ---- */

/* WHAT THIS NODE HOLDS AND HAS GRANTED, IN BINARY, sec 1188: a row each,
 * then a STATUS, read as the text rows are -- a capability by a name this
 * client does not know passed over, as there. */
struct caps_answer {
	fzn_rpc_cap_list_resp_t *list;
	fzn_rpc_cap_granted_resp_t *granted;
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void caps_each(void *ctx, const uint8_t *msg, size_t len) {
	struct caps_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	fzn_rpc_capability_type_t type;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_members_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_members_local_message_validate(v) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (a->list && fzn_members_local_message_op_get(v) == FZN_MEMBERS_LOCAL_OP_CAPABILITY_ROW
	    && fzn_members_local_message_body_capability_row_view(v, &b) == SITU_OK) {
		if (!node_cap_type((const char *)fzn_members_local_capability_row_name_ptr(b),
		                   fzn_members_local_capability_row_name_len(b), &type)
		    || a->list->count >= FZN_RPC_CAP_TYPE_COUNT)
			return;
		fzn_rpc_cap_list_entry_t *e = &a->list->entries[a->list->count++];
		e->type = type;
		e->valid = fzn_members_local_capability_row_holds_get(b) != 0;
		e->hop_count = fzn_members_local_capability_row_hops_get(b);
		e->expires_at = fzn_members_local_capability_row_expires_get(b);
	} else if (a->granted && fzn_members_local_message_op_get(v) == FZN_MEMBERS_LOCAL_OP_GRANT_ROW
	           && fzn_members_local_message_body_grant_row_view(v, &b) == SITU_OK) {
		if (!node_cap_type((const char *)fzn_members_local_grant_row_name_ptr(b),
		                   fzn_members_local_grant_row_name_len(b), &type)
		    || a->granted->count >= FZN_RPC_GRANT_LIST_MAX)
			return;
		fzn_rpc_cap_granted_entry_t *e = &a->granted->entries[a->granted->count++];
		e->type = type;
		memcpy(e->grantee_pubkey, fzn_members_local_grant_row_grantee_ptr(b), 32);
		e->expires_at = fzn_members_local_grant_row_expires_get(b);
		e->revoked = fzn_members_local_grant_row_stands_get(b) == 0;
	} else {
		a->bad = 1;
	}
}

static int caps_ask(fzn_rpc_t *c, uint8_t op, struct caps_answer *a, int *text) {
	const uint8_t ask[] = { FZN_CMD_MEMBERS, op };
	const int rc = fzn_rpc_binary(c, ask, sizeof ask, caps_each, a, text);
	if (rc != FZN_RPC_OK || *text) return rc;
	if (a->bad || !a->status_seen) return unreadable(c); /* the capabilities cut short */
	if (a->code != FZN_STATUS_OK)
		return fail(c, a->code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a->why[0] ? a->why : "the node refused it");
	return FZN_RPC_OK;
}

int fzn_rpc_cap_list(fzn_rpc_t *c, fzn_rpc_cap_list_resp_t *out) {
	struct caps_answer a;
	int text = 0;
	memset(out, 0, sizeof(*out));
	memset(&a, 0, sizeof a);
	a.list = out;
	const int rc = caps_ask(c, FZN_MEMBERS_LOCAL_OP_CAPABILITIES, &a, &text);
	return text ? node_cap_list(c, out) : rc;
}

int fzn_rpc_cap_granted(fzn_rpc_t *c, fzn_rpc_cap_granted_resp_t *out) {
	struct caps_answer a;
	int text = 0;
	memset(out, 0, sizeof(*out));
	memset(&a, 0, sizeof a);
	a.granted = out;
	const int rc = caps_ask(c, FZN_MEMBERS_LOCAL_OP_GRANTS, &a, &text);
	return text ? node_cap_granted(c, out) : rc;
}

int fzn_rpc_cap_grant(fzn_rpc_t *c, fzn_rpc_capability_type_t type,
                       const uint8_t grantee_pubkey[32], uint64_t expires_in_seconds,
                       fzn_rpc_cap_grant_resp_t *out) {
	return node_cap_grant(c, type, grantee_pubkey, expires_in_seconds, out);
}

int fzn_rpc_cap_install(fzn_rpc_t *c, fzn_rpc_capability_type_t type, const uint8_t *chain_blob,
                         size_t chain_blob_len) {
	return node_cap_install(c, type, chain_blob, chain_blob_len);
}

/* The next space-separated word of a reply, 0 at its end. */
static int node_word(const char **p, const char *end, const char **w, size_t *w_len) {
	while (*p < end && **p == ' ') (*p)++;
	if (*p >= end) return 0;
	*w = *p;
	while (*p < end && **p != ' ') (*p)++;
	*w_len = (size_t)(*p - *w);
	return 1;
}

/* Degrees with exactly seven places, as fuzznet prints them
 * (`fzn_location_degrees_text`), into 1e-7 degrees. */
static int node_degrees(const char *p, size_t len, int32_t *out) {
	size_t i = 0;
	int neg = 0;
	if (i < len && p[i] == '-') neg = 1, i++;
	int64_t v = 0;
	size_t whole = 0, frac = 0;
	for (; i < len && p[i] >= '0' && p[i] <= '9' && whole < 3; i++, whole++) v = v * 10 + (p[i] - '0');
	if (!whole || i >= len || p[i] != '.') return 0;
	for (i++; i < len && p[i] >= '0' && p[i] <= '9' && frac < 7; i++, frac++) v = v * 10 + (p[i] - '0');
	if (frac != 7 || i != len || v > 1800000000) return 0;
	*out = (int32_t)(neg ? -v : v);
	return 1;
}

/* A field that is a number, or `-` for what a fix lacks. */
static int node_u64_or_none(const char *p, size_t len, uint64_t *out, int *has) {
	*has = !(len == 1 && p[0] == '-');
	*out = 0;
	return !*has || node_u64(p, len, out);
}

/* The hosts whose track `origin` names, as `list location` labels them:
 * the first eight bytes of the key, as hex. This host's own for an empty
 * origin; for a contact, each device `list device` names. */
static int node_location_hosts(fzn_rpc_t *c, const char *origin, size_t origin_len,
                               char hosts[][17], size_t cap, size_t *n) {
	const char *rest = NULL;
	size_t rest_len = 0;
	*n = 0;
	if (!origin_len) {
		/* THIS HOST'S OWN, by the identity category (sec 2002), `get
		 * identity` from a node of before. */
		uint8_t host[32];
		int text = 0;
		const int brc = identity_binary(c, host, NULL, &text);
		if (!text) {
			if (brc != FZN_RPC_OK) return brc;
			fzn_hex_encode(host, 8, hosts[0]);
			hosts[0][16] = '\0';
			*n = 1;
			return FZN_RPC_OK;
		}
		const int rc = fzn_rpc_node(c, "get", "identity", 8, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (rest_len != 129) return unreadable(c);
		memcpy(hosts[0], rest, 16);
		hosts[0][16] = '\0';
		*n = 1;
		return FZN_RPC_OK;
	}
	if (!node_who_fits(origin_len) || node_stray_space(origin, origin_len))
		return node_unasked(c, FZN_RPC_ERR_NO_PEER, "no such contact");
	size_t from = 0;
	/* EVERY PAGE, however many: each must move `from` on, or the reading
	 * ends (sec 1825; it stopped after sixteen). */
	for (;;) {
		char arg[16 + NODE_WORD_MAX + 64 + 24];
		const int arg_len = snprintf(arg, sizeof arg, "device %s %zu", node_who_word(origin, origin_len), from);
		int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		/* `ok TOTAL FROM KEY,ADDRESS,PORT ...` */
		size_t at = 0, total = 0, start = 0;
		if (!node_number(rest, rest_len, &at, &total) || !node_number(rest, rest_len, &at, &start))
			return unreadable(c);
		size_t rows = 0;
		while (at < rest_len) {
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			if (end - at < 64) return unreadable(c);
			/* EVERY ONE COUNTED, the first `cap` written (sec 1825). */
			if (*n < cap) {
				memcpy(hosts[*n], rest + at, 16);
				hosts[*n][16] = '\0';
			}
			(*n)++;
			rows++;
			at = end < rest_len ? end + 1 : end;
		}
		if (!rows || start != from) break;
		from = start + rows;
		if (from >= total) break;
	}
	return *n > cap ? fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "more hosts than room for them") : FZN_RPC_OK;
}

int fzn_rpc_contact_hosts(fzn_rpc_t *c, const char *who, size_t who_len, char hosts[][17], size_t cap,
                          size_t *n) {
	if (!cap) return node_unasked(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "no room for a host");
	/* A CONTACT'S IN BINARY, sec 2000; this host's own is its identity,
	 * asked by the identity category. */
	if (who_len && node_who_fits(who_len) && !node_stray_space(who, who_len)) {
		uint8_t req[3 + 64];
		struct rest_hosts h = {hosts, cap, 0};
		int text = 0;
		*n = 0;
		const int rc = rest_ask(c, req, rest_who(req, FZN_CONTACTS_LOCAL_OP_HOSTS, who, who_len), rest_host_row, &h, &text);
		if (!text) {
			if (rc != FZN_RPC_OK) return rc;
			*n = h.n;
			return h.n > cap ? fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "more hosts than room for them") : FZN_RPC_OK;
		}
	}
	return node_location_hosts(c, who, who_len, hosts, cap, n);
}

/* One row of `list location`: twelve fields, then the contact, which a row
 * may go on past. The host's first 16 hex digits into `host`; -1 when the
 * row does not read. */
static int node_location_row(const char *w, size_t w_len, const char **host,
                             fzn_rpc_location_show_entry_t *out) {
	const char *q = w, *row_end = w + w_len, *f[12];
	size_t f_len[12];
	for (int i = 0; i < 12; i++)
		if (!node_field(&q, row_end, &f[i], &f_len[i])) return -1;
	if (f_len[0] != 16) return -1;
	*host = f[0];
	fzn_rpc_location_show_entry_t e;
	memset(&e, 0, sizeof e);
	uint64_t at = 0, utc = 0, alt = 0, bearing = 0, ae = 0, an = 0, av = 0, coarse = 0;
	int has_alt = 0, has_bearing = 0, has_ae = 0, has_an = 0, has_av = 0;
	const int alt_neg = f_len[6] > 1 && f[6][0] == '-';
	if (!node_u64(f[1], f_len[1], &e.seq) || !node_u64(f[2], f_len[2], &at) ||
	    !node_degrees(f[3], f_len[3], &e.lat_e7) || !node_degrees(f[4], f_len[4], &e.lon_e7) ||
	    !node_u64(f[5], f_len[5], &utc) ||
	    !node_u64_or_none(f[6] + alt_neg, f_len[6] - (size_t)alt_neg, &alt, &has_alt) ||
	    !node_u64_or_none(f[7], f_len[7], &bearing, &has_bearing) ||
	    !node_u64_or_none(f[8], f_len[8], &ae, &has_ae) ||
	    !node_u64_or_none(f[9], f_len[9], &an, &has_an) ||
	    !node_u64_or_none(f[10], f_len[10], &av, &has_av) ||
	    !node_u64(f[11], f_len[11], &coarse) || coarse > 1 || alt > 32768 || bearing > 359 ||
	    utc > UINT32_MAX)
		return -1;
	e.utc_s = (uint32_t)utc;
	e.has_alt = (uint8_t)has_alt;
	e.alt_m = (int16_t)(alt_neg ? -(int64_t)alt : (int64_t)alt);
	e.has_bearing = (uint8_t)has_bearing;
	e.bearing_deg = (uint16_t)bearing;
	/* Unknown accuracy is 0 metres, as the clients' decoder gives it: no real
	 * accuracy is 0 (location.c's fzn_location_acc_decode). */
	e.acc_e_m = has_ae ? (uint32_t)ae : 0;
	e.acc_n_m = has_an ? (uint32_t)an : 0;
	e.acc_v_m = has_av ? (uint32_t)av : 0;
	e.is_coarse = (uint8_t)coarse;
	*out = e;
	return 0;
}

/*
 * `location_show` on fuzznetd (sec 284), fuzznet sec 677's `list location`,
 * paged since its sec 770: `list location FROM` answers `ok TOTAL FROM` and
 * a row a fix, `HOST,SEQ,AT,LAT,LON,UTC,ALT,BEARING,ACC_E,ACC_N,ACC_V,
 * COARSE`, of the newest sixteen of each host held -- this host's at
 * their finest, a contact's at the level it granted. The rows of the hosts
 * `origin` names, newest first by the fix's own time.
 *
 * `answered` stays 0: the clients' says when a peer last answered a fetch, and
 * fuzznetd keeps no such thing.
 */
/* ONE FIX KEPT, newest first by the fix's own time, to the newest when full;
 * the newest seq said either way. */
static void show_keep(fzn_rpc_location_show_resp_t *out, const fzn_rpc_location_show_entry_t *e) {
	if (e->seq > out->high_water_seq) out->high_water_seq = e->seq;
	size_t at_i = out->count;
	while (at_i > 0 && out->entries[at_i - 1].utc_s < e->utc_s) at_i--;
	if (at_i >= FZN_RPC_LOCATION_SHOW_RESP_MAX) return;
	const size_t keep = out->count < FZN_RPC_LOCATION_SHOW_RESP_MAX ? out->count : out->count - 1;
	memmove(&out->entries[at_i + 1], &out->entries[at_i], (keep - at_i) * sizeof *e);
	out->entries[at_i] = *e;
	if (out->count < FZN_RPC_LOCATION_SHOW_RESP_MAX) out->count++;
}

/* THE FIXES IN BINARY, sec 1252: sec 1171's rows, every host's, kept where
 * the host is one `origin` names -- one request for the pages of text. */
struct show_answer {
	fzn_rpc_location_show_resp_t *out;
	char (*hosts)[17];
	size_t n_hosts;
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void show_each(void *ctx, const uint8_t *msg, size_t len) {
	struct show_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	char host[17];
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_streams_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_streams_local_message_validate(v) != SITU_OK
	    || fzn_streams_local_message_op_get(v) != FZN_STREAMS_LOCAL_OP_LOCATION_ROW
	    || fzn_streams_local_message_body_location_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	/* LABELLED AS THE TEXT LABELS A HOST, the first eight bytes in hex. */
	fzn_hex_encode(fzn_streams_local_location_row_host_ptr(b), 8, host);
	int wanted = 0;
	for (size_t h = 0; h < a->n_hosts && !wanted; h++) wanted = memcmp(host, a->hosts[h], 16) == 0;
	if (!wanted) return;
	fzn_rpc_location_show_entry_t e;
	memset(&e, 0, sizeof e);
	e.seq = fzn_streams_local_location_row_seq_get(b);
	e.lat_e7 = fzn_streams_local_location_row_lat_e7_get(b);
	e.lon_e7 = fzn_streams_local_location_row_lon_e7_get(b);
	e.utc_s = fzn_streams_local_location_row_utc_s_get(b);
	e.has_alt = fzn_streams_local_location_row_has_alt_get(b);
	e.alt_m = e.has_alt ? fzn_streams_local_location_row_alt_m_get(b) : 0;
	e.has_bearing = fzn_streams_local_location_row_has_bearing_get(b);
	e.bearing_deg = fzn_streams_local_location_row_bearing_get(b);
	e.acc_e_m = fzn_streams_local_location_row_acc_e_m_get(b);
	e.acc_n_m = fzn_streams_local_location_row_acc_n_m_get(b);
	e.acc_v_m = fzn_streams_local_location_row_acc_v_m_get(b);
	e.is_coarse = fzn_streams_local_location_row_coarse_get(b);
	show_keep(a->out, &e);
}

static int node_location_show(fzn_rpc_t *c, const char *origin, size_t origin_len,
                              fzn_rpc_location_show_resp_t *out) {
	memset(out, 0, sizeof(*out));
	char hosts[16][17];
	size_t n_hosts = 0;
	int rc = node_location_hosts(c, origin, origin_len, hosts, 16, &n_hosts);
	if (rc != FZN_RPC_OK) return rc;
	{
		static const uint8_t ask[] = { FZN_CMD_STREAMS, FZN_STREAMS_LOCAL_OP_LOCATION };
		struct show_answer a;
		int text = 0;
		memset(&a, 0, sizeof a);
		a.out = out;
		a.hosts = hosts;
		a.n_hosts = n_hosts;
		rc = fzn_rpc_binary(c, ask, sizeof ask, show_each, &a, &text);
		if (!text) {
			if (rc != FZN_RPC_OK) return rc;
			if (a.bad || !a.status_seen) return unreadable(c); /* the fixes cut short */
			if (a.code != FZN_STATUS_OK)
				return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
				            a.why[0] ? a.why : "the node refused it");
			return FZN_RPC_OK;
		}
		memset(out, 0, sizeof(*out));
	}
	/*
	 * PAGED, `list location FROM` -> `ok TOTAL FROM ROW ...`, as the device
	 * listing above is. The bare verb lists the newest sixteen fixes of
	 * every host in one reply, and a reply is 1024 bytes: from one host's
	 * thirteenth fix -- six minutes of gpsd at 30 s -- it refused, and this
	 * returned nothing at all (fuzznet sec 770, which added FROM).
	 * Bounded by a page count as well as by TOTAL, so a node answering
	 * pages that never reach it cannot hold the caller.
	 */
	size_t from = 0;
	for (unsigned page = 0; page < 64; page++) {
		const char *rest = NULL;
		size_t rest_len = 0;
		char arg[32];
		const int arg_len = snprintf(arg, sizeof arg, "location %zu", from);
		rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		size_t head = 0, total = 0, start = 0;
		if (!node_number(rest, rest_len, &head, &total) || !node_number(rest, rest_len, &head, &start) ||
		    start != from)
			return unreadable(c);
		size_t rows = 0;
		const char *p = rest + head, *end = rest + rest_len, *w;
		size_t w_len;
		while (node_word(&p, end, &w, &w_len)) {
			rows++;
			const char *host;
			fzn_rpc_location_show_entry_t e;
			if (node_location_row(w, w_len, &host, &e) != 0) return unreadable(c);
			int wanted = 0;
			for (size_t h = 0; h < n_hosts && !wanted; h++) wanted = memcmp(host, hosts[h], 16) == 0;
			if (wanted) show_keep(out, &e);
		}
		from = start + rows;
		if (!rows || from >= total) return FZN_RPC_OK;
	}
	return FZN_RPC_OK;
}

/*
 * `location_status` on fuzznetd (sec 284), fuzznet sec 678's `get
 * location`: `ok ENABLED LINK EVERY ACCURACY SAMPLED DROPPED LAST`, LINK
 * off, down, connecting or watching. the clients' three stopped reasons map
 * onto the link: down is a source that could not be reached, connecting
 * one that has not acknowledged the watch. The live source is the
 * `location/gpsd` cell, `HOST PORT`, while the link is up or coming up.
 */
static int node_location_status(fzn_rpc_t *c, fzn_rpc_location_status_resp_t *out) {
	memset(out, 0, sizeof(*out));
	const char *rest = NULL;
	size_t rest_len = 0;
	int rc = fzn_rpc_node(c, "get", "location", 8, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	const char *p = rest, *end = rest + rest_len, *w;
	size_t w_len;
	uint64_t on = 0, every = 0;
	if (!node_word(&p, end, &w, &w_len) || !node_u64(w, w_len, &on) || on > 1) return unreadable(c);
	const char *link;
	size_t link_len;
	if (!node_word(&p, end, &link, &link_len) || !node_word(&p, end, &w, &w_len) ||
	    !node_u64(w, w_len, &every) || every > UINT32_MAX)
		return unreadable(c);
	out->configured = (uint8_t)on;
	out->interval_s = (uint32_t)every;
	/*
	 * SOURCE, the ninth word since fuzznet sec 774: `platform` while a fix
	 * a supplier handed over (`add location`) was kept within three
	 * intervals or two minutes. A phone has no gpsd, so without this its
	 * status named a link that is never up while its track grew -- what
	 * the clients' status says as source "platform", said the same way here. An
	 * older node sends eight words and reads as it did.
	 */
	{
		const char *sp = p;
		int words = 0, platform = 0;
		while (node_word(&sp, end, &w, &w_len)) {
			if (++words == 5) platform = w_len == 8 && memcmp(w, "platform", 8) == 0;
		}
		if (on && platform) {
			out->sampling = 1;
			memcpy(out->source, "platform", 9);
			out->source_len = 8;
			return FZN_RPC_OK;
		}
	}
	const int watching = link_len == 8 && memcmp(link, "watching", 8) == 0;
	const int connecting = link_len == 10 && memcmp(link, "connecting", 10) == 0;
	const int down = link_len == 4 && memcmp(link, "down", 4) == 0;
	const int off = link_len == 3 && memcmp(link, "off", 3) == 0;
	if (!watching && !connecting && !down && !off) return unreadable(c);
	out->sampling = (uint8_t)watching;
	if (on && down) out->stopped_reason = FZN_RPC_LOCATION_STOPPED_SOURCE;
	if (on && connecting) out->stopped_reason = FZN_RPC_LOCATION_STOPPED_UNREACHABLE;
	if (!watching && !connecting) return FZN_RPC_OK;
	rc = fzn_rpc_node(c, "get", "setting host location/gpsd", 26, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return FZN_RPC_OK; /* the status stands; the source is unsaid */
	/* `ok SOURCE HOST%20PORT`, or `ok absent` for the default. */
	const char *esc = memchr(rest, ' ', rest_len);
	char value[sizeof out->source] = "localhost 2947";
	size_t value_len = 14;
	int cut = 0;
	if (esc && !node_unescape(esc + 1, (size_t)(rest + rest_len - esc - 1), value, sizeof value - 1,
	                          &value_len, &cut))
		return unreadable(c);
	if (cut) return FZN_RPC_OK; /* longer than the clients' field: unsaid rather than cut */
	value[value_len] = '\0';
	char *sp = strrchr(value, ' ');
	if (!sp) return FZN_RPC_OK;
	*sp = ':';
	memcpy(out->source, value, value_len + 1);
	out->source_len = value_len;
	return FZN_RPC_OK;
}

/* `revoke peer KEY`: `ok KEY [already] keeping CUT|nothing`, the line
 * read back from the vote fuzznetd holds (its node/admin.c). */
/* A REVOCATION IN BINARY, sec 1307: the revoked row, then a STATUS. */
struct revoke_answer {
	fzn_rpc_host_revoke_resp_t *out;
	int rows, bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void revoke_each(void *ctx, const uint8_t *msg, size_t len) {
	struct revoke_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (!a->out || a->rows || a->status_seen || len > UINT32_MAX ||
	    fzn_members_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK ||
	    fzn_members_local_message_validate(v) != SITU_OK ||
	    fzn_members_local_message_op_get(v) != FZN_MEMBERS_LOCAL_OP_REVOKED ||
	    fzn_members_local_message_body_revoked_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	a->out->already = fzn_members_local_revoked_row_already_get(b);
	a->out->keeps_nothing = fzn_members_local_revoked_row_keeps_nothing_get(b);
	memcpy(a->out->cut, fzn_members_local_revoked_row_cut_ptr(b), 32);
	a->rows = 1;
}

static int revoke_binary(fzn_rpc_t *c, uint8_t op, const uint8_t key[32], fzn_rpc_host_revoke_resp_t *out,
                         int *text) {
	uint8_t req[2 + 32];
	struct revoke_answer a;
	req[0] = FZN_CMD_MEMBERS;
	req[1] = op;
	memcpy(req + 2, key, 32);
	memset(&a, 0, sizeof a);
	a.out = out;
	const int rc = fzn_rpc_binary(c, req, sizeof req, revoke_each, &a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (!a.status_seen || a.bad) return unreadable(c); /* the revocation's answer cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	return out && !a.rows ? unreadable(c) : FZN_RPC_OK;
}

int fzn_rpc_host_revoke(fzn_rpc_t *c, const uint8_t host_pubkey[32], fzn_rpc_host_revoke_resp_t *out) {
	memset(out, 0, sizeof(*out));
	{
		int text = 0;
		const int rc = revoke_binary(c, FZN_MEMBERS_LOCAL_OP_REVOKE, host_pubkey, out, &text);
		if (!text) return rc;
		memset(out, 0, sizeof(*out));
	}
	char arg[5 + 64 + 1], hex[65];
	fzn_hex_encode(host_pubkey, 32, hex);
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "revoke", arg, (size_t)snprintf(arg, sizeof arg, "peer %s", hex),
	                             &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	const char *p = rest, *end = rest + rest_len, *w;
	size_t w_len;
	uint8_t key[32];
	if (!node_word(&p, end, &w, &w_len) || !node_key(w, w_len, key) ||
	    memcmp(key, host_pubkey, 32) != 0 || !node_word(&p, end, &w, &w_len))
		return unreadable(c);
	if (w_len == 7 && memcmp(w, "already", 7) == 0) {
		out->already = 1;
		if (!node_word(&p, end, &w, &w_len)) return unreadable(c);
	}
	if (!(w_len == 7 && memcmp(w, "keeping", 7) == 0) || !node_word(&p, end, &w, &w_len))
		return unreadable(c);
	if (w_len == 7 && memcmp(w, "nothing", 7) == 0)
		out->keeps_nothing = 1;
	else if (!node_key(w, w_len, out->cut))
		return unreadable(c);
	return node_word(&p, end, &w, &w_len) ? unreadable(c) : FZN_RPC_OK;
}

int fzn_rpc_host_unrevoke(fzn_rpc_t *c, const uint8_t host_pubkey[32]) {
	{
		int text = 0;
		const int rc = revoke_binary(c, FZN_MEMBERS_LOCAL_OP_UNREVOKE, host_pubkey, NULL, &text);
		if (!text) return rc;
	}
	char arg[11 + 64 + 1], hex[65];
	fzn_hex_encode(host_pubkey, 32, hex);
	return node_ack(c, "remove", arg, snprintf(arg, sizeof arg, "revocation %s", hex));
}

/* A SIBLING UNLINKED, OR LINKED AGAIN, sec 1595: `remove sibling KEY` and
 * `add sibling KEY`, in binary where the node speaks it. */
static int sibling_link(fzn_rpc_t *c, int unlink, const uint8_t host_pubkey[32]) {
	{
		int text = 0;
		const int rc = revoke_binary(c, unlink ? FZN_MEMBERS_LOCAL_OP_UNLINK : FZN_MEMBERS_LOCAL_OP_RELINK,
		                             host_pubkey, NULL, &text);
		if (!text) return rc;
	}
	char arg[8 + 64 + 1], hex[65];
	fzn_hex_encode(host_pubkey, 32, hex);
	return node_ack(c, unlink ? "remove" : "add", arg, snprintf(arg, sizeof arg, "sibling %s", hex));
}

int fzn_rpc_host_unlink(fzn_rpc_t *c, const uint8_t host_pubkey[32]) {
	return sibling_link(c, 1, host_pubkey);
}

int fzn_rpc_host_relink(fzn_rpc_t *c, const uint8_t host_pubkey[32]) {
	return sibling_link(c, 0, host_pubkey);
}

/* ON EVERY HOST, sec 1606: unlinked here first, which refuses this host and
 * one the node does not know, then the host's `host/unlinked` set for the
 * estate to carry; linked again in the other order. */
/* `host/unlinked` OF HOST set on or cleared, in binary first (sec 2002),
 * else `set|remove setting host=HOST host/unlinked [on]`. */
static int host_unlinked_set(fzn_rpc_t *c, const uint8_t host_pubkey[32], int on) {
	static const char key[] = "host/unlinked";
	uint8_t row[32 + 1 + 1 + 64 + 2 + 8], req[sizeof row + 2];
	uint32_t row_len = 0, req_len = 0;
	int text = 0;
	if (fzn_settings_local_host_setting_build(row, sizeof row, host_pubkey, (uint8_t)(on ? 0 : 1), (const uint8_t *)key,
	                                          (uint32_t)strlen(key), (const uint8_t *)(on ? "on" : ""), on ? 2u : 0u,
	                                          &row_len) != SITU_OK
	    || fzn_settings_local_message_build_host_setting(req, sizeof req, (uint8_t)FZN_CMD_SETTINGS, row, row_len,
	                                                     &req_len) != SITU_OK)
		return encode_failed(c);
	const int rc = write_binary(c, req, req_len, 0, NULL, &text);
	if (!text) return rc;
	char arg[64 + 64 + 1], hex[65];
	fzn_hex_encode(host_pubkey, 32, hex);
	return on ? node_ack(c, "set", arg, snprintf(arg, sizeof arg, "setting host=%s host/unlinked on", hex))
	          : node_ack(c, "remove", arg, snprintf(arg, sizeof arg, "setting host=%s host/unlinked", hex));
}

static int sibling_link_estate(fzn_rpc_t *c, int unlink, const uint8_t host_pubkey[32]) {
	int rc;
	if (unlink) {
		rc = sibling_link(c, 1, host_pubkey);
		if (rc != FZN_RPC_OK) return rc;
		return host_unlinked_set(c, host_pubkey, 1);
	}
	rc = host_unlinked_set(c, host_pubkey, 0);
	if (rc != FZN_RPC_OK) return rc;
	return sibling_link(c, 0, host_pubkey);
}

int fzn_rpc_host_unlink_estate(fzn_rpc_t *c, const uint8_t host_pubkey[32]) {
	return sibling_link_estate(c, 1, host_pubkey);
}

int fzn_rpc_host_relink_estate(fzn_rpc_t *c, const uint8_t host_pubkey[32]) {
	return sibling_link_estate(c, 0, host_pubkey);
}

static int estate_own_row(void *ctx, unsigned op, situ_view_t v) {
	situ_view_t b;
	if (op != FZN_MEMBERS_LOCAL_OP_MACHINE_OWN_ROW || fzn_members_local_message_body_machine_own_row_view(v, &b) != SITU_OK)
		return 0;
	*(int *)ctx = fzn_members_local_machine_own_row_own_get(b) ? 1 : 0;
	return 1;
}

/* WHAT 0 asks into *OWN, 1 sets it on, 2 removes it. */
static int estate_machine_own(fzn_rpc_t *c, const uint8_t host[32], uint8_t what, int *own, int *text) {
	uint8_t req[2 + 32 + 1];
	req[0] = FZN_CMD_MEMBERS;
	req[1] = FZN_MEMBERS_LOCAL_OP_MACHINE_OWN;
	memcpy(req + 2, host, 32);
	req[34] = what;
	return estate_ask(c, req, sizeof req, what ? NULL : estate_own_row, own, text);
}

int fzn_rpc_host_machine_own(fzn_rpc_t *c, const uint8_t host_pubkey[32], int *own) {
	char arg[40 + 64 + 1], hex[65];
	const char *rest = NULL;
	size_t rest_len = 0;
	*own = 0;
	int text = 0;
	const int brc = estate_machine_own(c, host_pubkey, 0, own, &text);
	if (!text) return brc;
	*own = 0;
	fzn_hex_encode(host_pubkey, 32, hex);
	const int rc = fzn_rpc_node(c, "get", arg, (size_t)snprintf(arg, sizeof arg, "setting host=%s host/machine-own", hex), &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	/* `absent`, or `RANK VALUE`. */
	const char *sp = memchr(rest, ' ', rest_len);
	const size_t len = sp ? rest_len - (size_t)(sp + 1 - rest) : 0;
	*own = (len == 2 && memcmp(sp + 1, "on", 2) == 0) || (len == 1 && sp[1] == '1');
	return FZN_RPC_OK;
}

int fzn_rpc_host_machine_own_set(fzn_rpc_t *c, const uint8_t host_pubkey[32], int own) {
	char arg[48 + 64 + 1], hex[65];
	int text = 0;
	const int brc = estate_machine_own(c, host_pubkey, own ? 1 : 2, NULL, &text);
	if (!text) return brc;
	fzn_hex_encode(host_pubkey, 32, hex);
	return node_ack(c, own ? "set" : "remove", arg,
	                snprintf(arg, sizeof arg, "setting host=%s host/machine-own%s", hex, own ? " on" : ""));
}

int fzn_rpc_sibling_remove_estate(fzn_rpc_t *c, const char *name, size_t name_len) {
	char hex[65];
	uint8_t key[32];
	const int rc = node_sibling_named(c, name, name_len, hex);
	if (rc != FZN_RPC_OK) return rc;
	if (fzn_hex_decode(hex, key, sizeof key) != 0) return unreadable(c);
	return sibling_link_estate(c, 1, key);
}

int fzn_rpc_sibling_relink_estate(fzn_rpc_t *c, const char *name, size_t name_len) {
	char hex[65];
	uint8_t key[32];
	const int rc = node_sibling_named(c, name, name_len, hex);
	if (rc != FZN_RPC_OK) return rc;
	if (fzn_hex_decode(hex, key, sizeof key) != 0) return unreadable(c);
	return sibling_link_estate(c, 0, key);
}

/* ---- step 7 (sec 281) ---- */

int fzn_rpc_identity_generate(fzn_rpc_t *c, fzn_rpc_identity_generate_resp_t *out) {
	memset(out, 0, sizeof(*out));
	return node_identity_exists(c, FZN_RPC_ERR_IDENTITY_EXISTS, "identity");
}

int fzn_rpc_identity_reset(fzn_rpc_t *c, const uint8_t user_pubkey[32],
                        fzn_rpc_identity_reset_resp_t *out) {
	return node_identity_reset(c, user_pubkey, out);
}

int fzn_rpc_identity_backup(fzn_rpc_t *c, const char *dir, size_t dir_len,
                         fzn_rpc_identity_backup_resp_t *out) {
	return node_identity_backup(c, dir, dir_len, out);
}

int fzn_rpc_host_create(fzn_rpc_t *c, const char *host_name, size_t host_name_len,
                     fzn_rpc_host_create_resp_t *out) {
	memset(out, 0, sizeof(*out));
	(void)host_name, (void)host_name_len;
	return node_identity_exists(c, FZN_RPC_ERR_HOST_EXISTS, "host key");
}

int fzn_rpc_host_join_request(fzn_rpc_t *c, const char *host_name, size_t host_name_len,
                           const char *address, size_t address_len,
                           fzn_rpc_host_join_request_resp_t *out) {
	return node_join_request(c, host_name, host_name_len, address, address_len, out);
}

int fzn_rpc_host_join_approve(fzn_rpc_t *c, const uint8_t *request_blob, size_t request_blob_len,
                           const char *own_address, size_t own_address_len,
                           fzn_rpc_host_join_approve_resp_t *out) {
	return node_join_approve(c, request_blob, request_blob_len, own_address, own_address_len, out);
}

int fzn_rpc_host_join_install(fzn_rpc_t *c, const uint8_t *approval_blob, size_t approval_blob_len,
                           fzn_rpc_host_join_install_resp_t *out) {
	return node_join_install(c, approval_blob, approval_blob_len, out);
}

int fzn_rpc_prekey_show(fzn_rpc_t *c, fzn_rpc_prekey_show_resp_t *out) {
	return node_prekey_show(c, out);
}

/* ---- step 8 (sec 281) ---- */

/*
 * `list log [FROM] [LEVEL]` (fuzznet sec 711): the node daemon's own flight
 * recorder, newest first, `ok TOTAL FROM TIME,L,SUBSYSTEM,CUT,TEXT ...`.
 * Read in pages from FROM plus what came back, as the clients' page is filled,
 * at the clients' own floor of info and up.
 *
 * Each entry becomes the clients' shape, `[DATE TIME L SUBSYSTEM] TEXT`, so the
 * clients that show the message after the bracketed head show this one the
 * same way, and a cut text says so. SEQ is the entry's place counted from
 * the oldest the recorder holds, TOTAL down to 1: the clients' seq is local and
 * never from the clock, which rules out TIME, and this keeps newest-first
 * descending. It is a place in the ring, not a number for ever, since an
 * entry the ring lets go moves every later one down.
 *
 * A daemon without a log file has no recorder and says so; that refusal
 * is passed on as fuzznetd's words.
 */
/* ONE ENTRY IN THE CLIENTS' SHAPE, `[DATE TIME L SUBSYSTEM] TEXT`, however
 * it was read; SEQ its place counted from the oldest. */
static void log_entry_put(fzn_rpc_log_show_resp_t *out, uint64_t time_us, char level, const char *sub, size_t sub_len,
                          const uint8_t *said, size_t said_len, int cut, uint64_t seq) {
	const time_t secs = (time_t)(time_us / 1000000u);
	struct tm tm;
	char when[32] = "?";
	if (fzn_rpc_gmtime(&secs, &tm)) {
		char day[24];
		strftime(day, sizeof day, "%Y-%m-%d %H:%M:%S", &tm);
		snprintf(when, sizeof when, "%s.%06u", day, (unsigned)(time_us % 1000000u));
	}
	fzn_rpc_log_entry_t *e = &out->entries[out->count];
	const int n = snprintf(e->text, sizeof e->text, "[%s %c %.*s] %.*s%s", when, level, (int)sub_len, sub,
	                       (int)said_len, (const char *)said, cut ? " (cut)" : "");
	e->text_len = n < 0 ? 0 : ((size_t)n < sizeof e->text ? (size_t)n : sizeof e->text - 1);
	e->seq = seq;
	out->count++;
}

/* THE LOG IN BINARY, sec 2019: a head row, then each entry, newest first. */
struct log_read {
	fzn_rpc_log_show_resp_t *out;
	uint64_t total, from;
	int headed;
};

static int log_row_read(void *ctx, unsigned op, situ_view_t v) {
	struct log_read *l = ctx;
	situ_view_t b;
	if (!l->headed) {
		if (op != FZN_MACHINES_LOCAL_OP_LOG_HEAD_ROW || fzn_machines_local_message_body_log_head_row_view(v, &b) != SITU_OK)
			return 0;
		l->total = fzn_machines_local_log_head_row_total_get(b);
		l->from = fzn_machines_local_log_head_row_from_get(b);
		l->headed = 1;
		return 1;
	}
	if (op != FZN_MACHINES_LOCAL_OP_LOG_ROW || fzn_machines_local_message_body_log_row_view(v, &b) != SITU_OK)
		return 0;
	/* PAST THE CLIENTS' PAGE, read and left out. */
	if (l->out->count >= FZN_RPC_LOG_SHOW_PAGE_MAX) return 1;
	const uint64_t listed = l->out->count;
	log_entry_put(l->out, fzn_machines_local_log_row_time_us_get(b), (char)fzn_machines_local_log_row_level_get(b),
	              (const char *)fzn_machines_local_log_row_subsystem_ptr(b), fzn_machines_local_log_row_subsystem_len(b),
	              fzn_machines_local_log_row_text_ptr(b), fzn_machines_local_log_row_text_len(b),
	              fzn_machines_local_log_row_cut_get(b), l->total > l->from + listed ? l->total - l->from - listed : 0);
	return 1;
}

static int node_log_show(fzn_rpc_t *c, fzn_rpc_log_show_resp_t *out) {
	memset(out, 0, sizeof(*out));
	size_t from = 0;
	for (unsigned page = 0; out->count < FZN_RPC_LOG_SHOW_PAGE_MAX && page < 64u; page++) {
		char arg[32];
		const int arg_len = snprintf(arg, sizeof arg, "log %zu I", from);
		const char *rest = NULL;
		size_t rest_len = 0;
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		size_t at = 0, total = 0, start = 0, listed = 0;
		if (!node_number(rest, rest_len, &at, &total) || !node_number(rest, rest_len, &at, &start) ||
		    start != from)
			return unreadable(c);
		while (at < rest_len && out->count < FZN_RPC_LOG_SHOW_PAGE_MAX) {
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			const char *q = rest + at, *stop = rest + end, *f, *lv, *sub, *text;
			size_t f_len, lv_len, sub_len, text_len;
			at = end < rest_len ? end + 1 : end;
			uint64_t time_us = 0, cut = 0;
			if (!node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &time_us) ||
			    !node_field(&q, stop, &lv, &lv_len) || lv_len != 1 ||
			    !node_field(&q, stop, &sub, &sub_len) || !node_field(&q, stop, &f, &f_len) ||
			    !node_u64(f, f_len, &cut) || !node_field(&q, stop, &text, &text_len))
				return unreadable(c);
			/* Decoded whole -- an escaped text is never longer than its
			 * reply -- and cut to the clients' line below, as the clients expect its own. */
			static uint8_t said[FZN_REPLY_MAX];
			size_t said_len = 0;
			if (!fzn_unescape((const uint8_t *)text, text_len, said, sizeof said, &said_len))
				return unreadable(c);
			log_entry_put(out, time_us, lv[0], sub, sub_len, said, said_len, cut != 0,
			              total > from + listed ? total - from - listed : 0);
			listed++;
		}
		from += listed;
		if (!listed || from >= total) break;
	}
	return FZN_RPC_OK;
}

int fzn_rpc_log_show(fzn_rpc_t *c, fzn_rpc_log_show_resp_t *out) {
	/* IN BINARY FIRST, sec 2019: a page of the clients' size in one answer,
	 * info and up; by the verb a page at a time from a node of before. */
	static const uint8_t req[] = { FZN_CMD_MACHINES, FZN_MACHINES_LOCAL_OP_LOG, 0, 0, 0, 0, 'I', 0,
		                       FZN_RPC_LOG_SHOW_PAGE_MAX };
	struct log_read l = { out, 0, 0, 0 };
	int text = 0;
	memset(out, 0, sizeof(*out));
	const int rc = machines_binary(c, req, sizeof req, log_row_read, &l, &text);
	if (!text) return rc != FZN_RPC_OK ? rc : l.headed ? FZN_RPC_OK : unreadable(c);
	return node_log_show(c, out);
}

/* THE LEGS IN BINARY, sec 1183: a summary, a row a leg, then a STATUS,
 * every page in one answer -- read as node_leg_list reads the text rows. */
struct legs_answer {
	fzn_rpc_leg_list_resp_t *out;
	int bad, status_seen, summary_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void legs_each(void *ctx, const uint8_t *msg, size_t len) {
	struct legs_answer *a = ctx;
	fzn_rpc_leg_list_resp_t *out = a->out;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_reach_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_reach_local_message_validate(v) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (fzn_reach_local_message_op_get(v) == FZN_REACH_LOCAL_OP_LEGS_SUMMARY
	    && fzn_reach_local_message_body_legs_summary_view(v, &b) == SITU_OK && !a->summary_seen) {
		a->summary_seen = 1;
		out->unmeasured = (size_t)fzn_reach_local_legs_summary_unmeasured_get(b);
		return;
	}
	/* A ROW BEFORE THE SUMMARY, or a second summary, is no listing. */
	if (!a->summary_seen || fzn_reach_local_message_op_get(v) != FZN_REACH_LOCAL_OP_LEG_ROW
	    || fzn_reach_local_message_body_leg_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	const size_t addr_len = fzn_reach_local_leg_row_address_len(b);
	if (!addr_len || addr_len > FZN_RPC_PEER_ADDRESS_MAX) {
		a->bad = 1;
		return;
	}
	if (out->count >= FZN_RPC_LEG_LIST_MAX) return;
	const uint64_t seen = fzn_reach_local_leg_row_observations_get(b);
	const uint64_t loss = fzn_reach_local_leg_row_loss_permille_get(b);
	fzn_rpc_leg_entry_t *l = &out->entries[out->count++];
	memset(l, 0, sizeof *l);
	memcpy(l->address, fzn_reach_local_leg_row_address_ptr(b), addr_len);
	l->address_len = addr_len;
	l->transport = FZN_RPC_TRANSPORT_UDP;
	l->rtt_ms = (uint32_t)fzn_reach_local_leg_row_latency_ms_get(b);
	l->sent = (uint32_t)fzn_reach_local_leg_row_asked_get(b);
	l->replied = (uint32_t)fzn_reach_local_leg_row_answered_get(b);
	l->observations = seen;
	l->loss_permille = seen && loss <= 1000u ? (uint16_t)loss : 0;
	/* WHAT A CONNECTION PAGE SHOWS, sec 1210; the last ANSWER's age, where
	 * the observation's -- a silence among them -- stood before. */
	l->since_attempt_ms = fzn_reach_local_leg_row_since_asked_ms_get(b);
	l->since_success_ms = fzn_reach_local_leg_row_since_answer_ms_get(b);
	l->consecutive_failures = fzn_reach_local_leg_row_lost_in_row_get(b);
	l->outstanding = fzn_reach_local_leg_row_outstanding_get(b) ? 1u : 0u;
	l->in_use = fzn_reach_local_leg_row_in_use_get(b);
	const uint64_t cost = fzn_reach_local_leg_row_cost_ms_get(b);
	l->cost = cost > UINT32_MAX ? UINT32_MAX : (uint32_t)cost;
	l->budget_limit = fzn_reach_local_leg_row_budget_limit_get(b);
	l->budget_spent = fzn_reach_local_leg_row_budget_spent_get(b);
	l->budget_window_ms = fzn_reach_local_leg_row_budget_window_ms_get(b);
	/* WHAT CARRIES IT, fuzznet sec 1910. */
	l->carried_by_len = fzn_reach_local_leg_row_way_len(b);
	if (l->carried_by_len > sizeof(l->carried_by) - 1u)
		l->carried_by_len = 0;
	memcpy(l->carried_by, fzn_reach_local_leg_row_way_ptr(b), l->carried_by_len);
}

int fzn_rpc_leg_list(fzn_rpc_t *c, fzn_rpc_leg_list_resp_t *out) {
	static const uint8_t ask[] = { FZN_CMD_REACH, FZN_REACH_LOCAL_OP_LEGS };
	struct legs_answer a;
	int text = 0;
	memset(out, 0, sizeof(*out));
	memset(&a, 0, sizeof a);
	a.out = out;
	const int rc = fzn_rpc_binary(c, ask, sizeof ask, legs_each, &a, &text);
	if (text) return node_leg_list(c, out);
	if (rc != FZN_RPC_OK) return rc;
	if (a.bad || !a.status_seen) return unreadable(c); /* the legs cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	if (!a.summary_seen) return unreadable(c);
	return FZN_RPC_OK;
}

/* EVERY MACHINE'S LOAD, sec 1867: a row each, then a STATUS. */
struct loads_answer {
	void (*each)(void *ctx, const fzn_rpc_load_t *l);
	void *ctx;
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static int load_sample_read(const uint8_t *msg, size_t len, fzn_rpc_load_t *l) {
	situ_msg_t m;
	situ_view_t v, b, card;
	uint32_t i;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (fzn_load_wire_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK || fzn_load_wire_message_validate(v) != SITU_OK
	    || fzn_load_wire_message_op_get(v) != FZN_LOAD_WIRE_OP_SAMPLE
	    || fzn_load_wire_message_body_sample_view(v, &b) != SITU_OK)
		return 0;
	l->load_100 = fzn_load_wire_sample_load_100_get(b);
	l->busy = fzn_load_wire_sample_busy_get(b);
	l->memory = fzn_load_wire_sample_memory_get(b);
	l->memory_used = fzn_load_wire_sample_memory_used_get(b);
	l->cpu_count = fzn_load_wire_sample_cpus_len(b);
	l->cpus = fzn_load_wire_sample_cpus_ptr(b);
	for (i = 0; i < fzn_load_wire_sample_cards_count(b) && i < FZN_RPC_LOAD_CARDS_MAX; i++) {
		if (fzn_load_wire_sample_cards_at(b, i, &card) != SITU_OK) return 0;
		l->cards[i].number = fzn_load_wire_card_number_get(card);
		l->cards[i].busy = fzn_load_wire_card_busy_get(card);
		l->cards[i].memory = fzn_load_wire_card_memory_get(card);
		l->cards[i].memory_used = fzn_load_wire_card_memory_used_get(card);
		l->card_count++;
	}
	return 1;
}

static void loads_each(void *ctx, const uint8_t *msg, size_t len) {
	struct loads_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	fzn_rpc_load_t l;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	memset(&l, 0, sizeof l);
	if (a->status_seen || len > UINT32_MAX || fzn_load_wire_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_load_wire_message_validate(v) != SITU_OK || fzn_load_wire_message_op_get(v) != FZN_LOAD_WIRE_OP_LOAD_ROW
	    || fzn_load_wire_message_body_load_row_view(v, &b) != SITU_OK
	    || fzn_load_wire_load_row_name_len(b) >= sizeof l.name) {
		a->bad = 1;
		return;
	}
	memcpy(l.host, fzn_load_wire_load_row_host_ptr(b), sizeof l.host);
	memcpy(l.name, fzn_load_wire_load_row_name_ptr(b), fzn_load_wire_load_row_name_len(b));
	l.own = fzn_load_wire_load_row_own_get(b);
	l.state = fzn_load_wire_load_row_state_get(b);
	l.age_s = fzn_load_wire_load_row_age_s_get(b);
	l.busy = FZN_RPC_LOAD_UNKNOWN;
	l.load_100 = FZN_RPC_LOAD_NO_LOAD;
	if (l.state == FZN_RPC_LOAD_SAID
	    && !load_sample_read(fzn_load_wire_load_row_sample_ptr(b), fzn_load_wire_load_row_sample_len(b), &l)) {
		a->bad = 1;
		return;
	}
	a->each(a->ctx, &l);
}

int fzn_rpc_loads(fzn_rpc_t *c, unsigned every_s, void (*each)(void *ctx, const fzn_rpc_load_t *l), void *ctx) {
	uint8_t body[1], ask[3];
	uint32_t n = 0, ask_len = 0;
	struct loads_answer a;
	int text = 0;
	memset(&a, 0, sizeof a);
	a.each = each;
	a.ctx = ctx;
	if (every_s > UINT8_MAX || fzn_load_wire_loads_build(body, sizeof body, (uint8_t)every_s, &n) != SITU_OK
	    || fzn_load_wire_message_build_loads(ask, sizeof ask, (uint8_t)FZN_CMD_TELEMETRY, body, n, &ask_len) != SITU_OK)
		return encode_failed(c);
	const int rc = fzn_rpc_binary(c, ask, ask_len, loads_each, &a, &text);
	if (text) return fail(c, FZN_RPC_ERR_UNKNOWN_MSG_TYPE, "this fuzznet is too old to say how hard the hosts work");
	if (rc != FZN_RPC_OK) return rc;
	if (a.bad || !a.status_seen) return unreadable(c); /* the loads cut short */
	/* ONE THAT DOES NOT KNOW THE QUESTION takes it for a media channel's. */
	if (a.code == FZN_STATUS_MALFORMED)
		return fail(c, FZN_RPC_ERR_UNKNOWN_MSG_TYPE, "this fuzznet is too old to say how hard the hosts work");
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	return FZN_RPC_OK;
}

/* THIS HOST'S SAMPLING IN BINARY, sec 1249: one row, then a STATUS. */
struct location_status_answer {
	fzn_rpc_location_status_resp_t *out;
	int rows, bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void location_status_each(void *ctx, const uint8_t *msg, size_t len) {
	struct location_status_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->rows || a->status_seen || len > UINT32_MAX
	    || fzn_streams_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_streams_local_message_validate(v) != SITU_OK
	    || fzn_streams_local_message_op_get(v) != FZN_STREAMS_LOCAL_OP_STATUS_ROW
	    || fzn_streams_local_message_body_status_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	fzn_rpc_location_status_resp_t *out = a->out;
	const unsigned on = fzn_streams_local_status_row_on_get(b), link = fzn_streams_local_status_row_link_get(b);
	const unsigned source = fzn_streams_local_status_row_source_get(b);
	const size_t gl = fzn_streams_local_status_row_gpsd_len(b);
	a->rows++;
	/* READ AS THE TEXT IS (node_location_status): a fix supplied is
	 * sampling from `platform`; else sampling is gpsd watching, and a link
	 * down or still connecting is why it stopped. */
	out->configured = (uint8_t)on;
	out->interval_s = fzn_streams_local_status_row_every_get(b);
	if (on && source == 2) {
		out->sampling = 1;
		memcpy(out->source, "platform", 9);
		out->source_len = 8;
		return;
	}
	out->sampling = (uint8_t)(link == 3);
	if (on && link == 1) out->stopped_reason = FZN_RPC_LOCATION_STOPPED_SOURCE;
	if (on && link == 2) out->stopped_reason = FZN_RPC_LOCATION_STOPPED_UNREACHABLE;
	if ((link == 2 || link == 3) && gl && gl < sizeof out->source) {
		memcpy(out->source, fzn_streams_local_status_row_gpsd_ptr(b), gl);
		out->source[gl] = '\0';
		out->source_len = gl;
	}
}

int fzn_rpc_location_status(fzn_rpc_t *c, fzn_rpc_location_status_resp_t *out) {
	static const uint8_t ask[] = { FZN_CMD_STREAMS, FZN_STREAMS_LOCAL_OP_STATUS };
	struct location_status_answer a;
	int text = 0;
	memset(out, 0, sizeof(*out));
	memset(&a, 0, sizeof a);
	a.out = out;
	const int rc = fzn_rpc_binary(c, ask, sizeof ask, location_status_each, &a, &text);
	if (text) return node_location_status(c, out);
	if (rc != FZN_RPC_OK) return rc;
	if (a.bad || !a.status_seen || !a.rows) return unreadable(c); /* the sampling cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	return FZN_RPC_OK;
}

static int location_latest_cmp(const void *a, const void *b) {
	const fzn_rpc_location_latest_t *x = a, *y = b;
	const int d = strcmp(x->name, y->name);
	if (d) return d;
	/* Newest first within a name, so the first of each is the one kept. */
	return (x->fix.utc_s < y->fix.utc_s) - (x->fix.utc_s > y->fix.utc_s);
}

/* THE POSITIONS HELD IN BINARY, sec 1171: a row per fix, a contact's taken
 * and this user's own hosts' passed over, as the verb's are. */
struct latest_answer {
	fzn_rpc_t *c;
	fzn_rpc_location_latest_t **out;
	size_t *room, *count;
	int bad, status_seen, no_room;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void latest_each(void *ctx, const uint8_t *msg, size_t len) {
	struct latest_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad || a->no_room) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_streams_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_streams_local_message_validate(v) != SITU_OK
	    || fzn_streams_local_message_op_get(v) != FZN_STREAMS_LOCAL_OP_LOCATION_ROW
	    || fzn_streams_local_message_body_location_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	const size_t name_len = fzn_streams_local_location_row_whose_len(b);
	if (!name_len || name_len > FZN_RPC_PEER_NAME_MAX) return;
	if (room_for(a->c, (void **)a->out, a->room, *a->count + 1, sizeof **a->out) != FZN_RPC_OK) {
		a->no_room = 1;
		return;
	}
	fzn_rpc_location_latest_t *l = &(*a->out)[(*a->count)++];
	memset(l, 0, sizeof *l);
	memcpy(l->name, fzn_streams_local_location_row_whose_ptr(b), name_len);
	l->name[name_len] = '\0';
	l->fix.seq = fzn_streams_local_location_row_seq_get(b);
	l->fix.lat_e7 = fzn_streams_local_location_row_lat_e7_get(b);
	l->fix.lon_e7 = fzn_streams_local_location_row_lon_e7_get(b);
	l->fix.utc_s = fzn_streams_local_location_row_utc_s_get(b);
	l->fix.has_alt = fzn_streams_local_location_row_has_alt_get(b);
	l->fix.alt_m = l->fix.has_alt ? fzn_streams_local_location_row_alt_m_get(b) : 0;
	l->fix.has_bearing = fzn_streams_local_location_row_has_bearing_get(b);
	l->fix.bearing_deg = fzn_streams_local_location_row_bearing_get(b);
	l->fix.acc_e_m = fzn_streams_local_location_row_acc_e_m_get(b);
	l->fix.acc_n_m = fzn_streams_local_location_row_acc_n_m_get(b);
	l->fix.acc_v_m = fzn_streams_local_location_row_acc_v_m_get(b);
	l->fix.is_coarse = fzn_streams_local_location_row_coarse_get(b);
}

/* ONE ENTRY A CONTACT, newest first by name, as both forms leave them. */
static void location_latest_keep_newest(fzn_rpc_location_latest_t *v, size_t *count) {
	if (*count) qsort(v, *count, sizeof *v, location_latest_cmp);
	size_t kept = 0;
	for (size_t i = 0; i < *count; i++)
		if (!kept || strcmp(v[kept - 1].name, v[i].name) != 0) v[kept++] = v[i];
	*count = kept;
}

static int location_latest_text(fzn_rpc_t *c, fzn_rpc_location_latest_t **out, size_t *room,
                                size_t *count);

int fzn_rpc_location_latest(fzn_rpc_t *c, fzn_rpc_location_latest_t **out, size_t *room,
                             size_t *count) {
	static const uint8_t ask[] = { FZN_CMD_STREAMS, FZN_STREAMS_LOCAL_OP_LOCATION };
	struct latest_answer a;
	int text = 0;
	*count = 0;
	memset(&a, 0, sizeof a);
	a.c = c;
	a.out = out;
	a.room = room;
	a.count = count;
	const int rc = fzn_rpc_binary(c, ask, sizeof ask, latest_each, &a, &text);
	if (text) {
		*count = 0;
		return location_latest_text(c, out, room, count);
	}
	if (rc != FZN_RPC_OK) return rc;
	if (a.no_room) return c->error_code ? c->error_code : FZN_RPC_ERR_STORAGE_IO;
	if (a.bad || !a.status_seen) return unreadable(c); /* the positions cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	if (*out) location_latest_keep_newest(*out, count);
	return FZN_RPC_OK;
}

static int location_latest_text(fzn_rpc_t *c, fzn_rpc_location_latest_t **out, size_t *room,
                                size_t *count) {
	*count = 0;
	size_t from = 0;
	/* Bounded by TOTAL, and by a page count no listing of sixteen fixes a
	 * host reaches, so a node answering pages that never end cannot hold
	 * the caller. */
	for (unsigned page = 0; page < (1u << 20); page++) {
		const char *rest = NULL;
		size_t rest_len = 0, head = 0, total = 0, start = 0, rows = 0;
		char arg[32];
		int rc = fzn_rpc_node(c, "list", arg,
		                       (size_t)snprintf(arg, sizeof arg, "location %zu", from), &rest,
		                       &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &head, &total) || !node_number(rest, rest_len, &head, &start) ||
		    start != from)
			return unreadable(c);
		const char *p = rest + head, *end = rest + rest_len, *w;
		size_t w_len;
		while (node_word(&p, end, &w, &w_len)) {
			rows++;
			/* The row's last field: its contact, `-` for this host's own. */
			size_t at = w_len;
			while (at && w[at - 1] != ',') at--;
			const size_t name_len = w_len - at;
			if (!at || !name_len || name_len > FZN_RPC_PEER_NAME_MAX || (name_len == 1 && w[at] == '-'))
				continue;
			const char *host;
			fzn_rpc_location_show_entry_t e;
			if (node_location_row(w, w_len, &host, &e) != 0) return unreadable(c);
			rc = room_for(c, (void **)out, room, *count + 1, sizeof **out);
			if (rc != FZN_RPC_OK) return rc;
			fzn_rpc_location_latest_t *l = &(*out)[(*count)++];
			memcpy(l->name, w + at, name_len);
			l->name[name_len] = '\0';
			l->fix = e;
		}
		from = start + rows;
		if (!rows || from >= total) break;
	}
	if (*out) location_latest_keep_newest(*out, count);
	return FZN_RPC_OK;
}

const fzn_rpc_location_show_entry_t *fzn_rpc_location_latest_find(const fzn_rpc_location_latest_t *v,
                                                          size_t count, const char *name) {
	size_t lo = 0, hi = count;
	while (lo < hi) {
		const size_t mid = lo + (hi - lo) / 2;
		const int d = strcmp(v[mid].name, name);
		if (!d) return &v[mid].fix;
		if (d < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	return NULL;
}

int fzn_rpc_location_show(fzn_rpc_t *c, const char *origin, size_t origin_len,
                           fzn_rpc_location_show_resp_t *out) {
	return node_location_show(c, origin, origin_len, out);
}

int fzn_rpc_location_fetch(fzn_rpc_t *c, const char *target, size_t target_len) {
	uint8_t req[3 + 64];
	if (!target_len || !node_who_fits(target_len) || node_stray_space(target, target_len))
		return encode_failed(c);
	const size_t n = rest_who(req, FZN_CONTACTS_LOCAL_OP_FETCH, target, target_len);
	int text = 0;
	const int rc = rest_change(c, req, n, &text);
	return text ? node_location_fetch(c, target, target_len) : rc;
}

/* node_degrees' inverse: 1e-7 degrees out as the seven places fuzznetd's
 * `add location` reads exactly. */
static int node_degrees_text(char *out, size_t cap, int32_t e7) {
	const int64_t v = e7;
	const uint64_t mag = (uint64_t)(v < 0 ? -v : v);
	return snprintf(out, cap, "%s%" PRIu64 ".%07" PRIu64, v < 0 ? "-" : "", mag / 10000000u,
	                mag % 10000000u);
}

/* `add location LAT LON [alt M] [bearing D] [acc E N] [vacc V] [at UTC]`:
 * an accuracy the fix does not know is left unsaid, which is how the node
 * spells unknown. */
static int node_location_record(fzn_rpc_t *c, const fzn_location_fix_t *fix) {
	char lat[24], lon[24], arg[192];
	node_degrees_text(lat, sizeof lat, fix->lat_e7);
	node_degrees_text(lon, sizeof lon, fix->lon_e7);
	int n = snprintf(arg, sizeof arg, "location %s %s at %" PRIu32, lat, lon, fix->utc_s);
	if (n > 0 && fix->has_alt)
		n += snprintf(arg + n, sizeof arg - (size_t)n, " alt %d", (int)fix->alt_m);
	if (n > 0 && fix->has_bearing)
		n += snprintf(arg + n, sizeof arg - (size_t)n, " bearing %u",
		              (unsigned)fzn_location_bearing_decode(fix->bearing));
	if (n > 0 && fix->acc_e != FZN_LOCATION_ACC_UNKNOWN && fix->acc_n != FZN_LOCATION_ACC_UNKNOWN)
		n += snprintf(arg + n, sizeof arg - (size_t)n, " acc %" PRIu32 " %" PRIu32,
		              fzn_location_acc_decode(fix->acc_e), fzn_location_acc_decode(fix->acc_n));
	if (n > 0 && fix->has_alt && fix->acc_v != FZN_LOCATION_ACC_UNKNOWN)
		n += snprintf(arg + n, sizeof arg - (size_t)n, " vacc %" PRIu32,
		              fzn_location_acc_decode(fix->acc_v));
	if (n < 0 || (size_t)n >= sizeof arg) return encode_failed(c);
	return node_ack(c, "add", arg, n);
}

/* THE FIX IN BINARY, sec 2000: degrees and metres as the verb reads them,
 * an accuracy unknown 0. */
static int location_record_binary(fzn_rpc_t *c, const fzn_location_fix_t *fix, int *text) {
	uint8_t body[48], req[56];
	uint32_t body_len = 0, n = 0;
	const int alt_v = fix->has_alt && fix->acc_v != FZN_LOCATION_ACC_UNKNOWN;
	const int horiz = fix->acc_e != FZN_LOCATION_ACC_UNKNOWN && fix->acc_n != FZN_LOCATION_ACC_UNKNOWN;
	if (fzn_contacts_local_fix_build(body, sizeof body, fix->lat_e7, fix->lon_e7, fix->utc_s, fix->has_alt ? 1u : 0u,
	                                 fix->has_alt ? fix->alt_m : 0, fix->has_bearing ? 1u : 0u,
	                                 fix->has_bearing ? (uint16_t)fzn_location_bearing_decode(fix->bearing) : 0u,
	                                 horiz ? fzn_location_acc_decode(fix->acc_e) : 0u,
	                                 horiz ? fzn_location_acc_decode(fix->acc_n) : 0u,
	                                 alt_v ? fzn_location_acc_decode(fix->acc_v) : 0u, &body_len)
	            != SITU_OK
	    || fzn_contacts_local_message_build_fix(req, sizeof req, (uint8_t)FZN_CMD_CONTACTS, body, body_len, &n)
	               != SITU_OK) {
		*text = 1;
		return FZN_RPC_OK;
	}
	return rest_change(c, req, n, text);
}

int fzn_rpc_location_record(fzn_rpc_t *c, const fzn_location_fix_t *fix, int *recorded) {
	*recorded = 0;
	int text = 0;
	int rc = location_record_binary(c, fix, &text);
	if (text) rc = node_location_record(c, fix);
	if (rc == FZN_RPC_OK) *recorded = 1;
	/*
	 * The node's refusals are `error` lines told apart only by their
	 * words (fuzznet sec 774): "location is off ..." is the clients'
	 * FZN_RPC_ERR_LOCATION_OFF, so a supplier stops as it does there, and
	 * "dropped: ..." is the accuracy gate -- an answer, not a failure,
	 * as the clients expect it.
	 */
	if (rc != FZN_RPC_OK && c->answered) {
		/* The node's own words stay in c->error; only the code is the clients'. */
		if (strncmp(c->error, "location is off", 15) == 0)
			return c->error_code = FZN_RPC_ERR_LOCATION_OFF;
		if (strncmp(c->error, "dropped:", 8) == 0) {
			c->error[0] = '\0';
			c->error_code = 0;
			return FZN_RPC_OK;
		}
	}
	return rc;
}


/* Stickers on fuzznetd (sec 284): its secs 679-682. */

/* A PACK word as the node takes one: 64 hex, a saved pack's root, or 144,
 * a held pack's whole file reference. Anything else is refused unasked. */
static int node_pack_ok(const char *pack, size_t len) {
	if (len != 64 && len != 144) return 0;
	for (size_t i = 0; i < len; i++)
		if (hex_nibble(pack[i]) < 0) return 0;
	return 1;
}

/* One page of a sticker listing, fuzznet sec 684: `ok TOTAL FROM ROW ...`,
 * as many rows as fit a 1024-byte reply from the FROMth. `row` takes each
 * row's text; the next page is asked from FROM plus the rows read, until a
 * page brings none or TOTAL is reached -- bounded by `max_pages` (64 for
 * the sticker listings), in case a daemon keeps answering without moving. */
typedef int (*node_row_fn)(void *ctx, const char *row, size_t row_len);
static int node_pages_bounded(fzn_rpc_t *c, const char *what, size_t what_len, node_row_fn row,
                              void *ctx, size_t *total_out, unsigned max_pages) {
	size_t from = 0, total = 0;
	for (unsigned page = 0; page < max_pages; page++) {
		char arg[16 + 144 + 24];
		const int arg_len = snprintf(arg, sizeof arg, "%.*s %zu", (int)what_len, what, from);
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, start = 0, rows = 0;
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &total) || !node_number(rest, rest_len, &at, &start) ||
		    start != from)
			return unreadable(c);
		const char *p = rest + at, *end = rest + rest_len, *w;
		size_t w_len;
		while (node_word(&p, end, &w, &w_len)) {
			if (!row(ctx, w, w_len)) return unreadable(c);
			rows++;
		}
		from += rows;
		if (!rows || from >= total) break;
	}
	*total_out = total;
	return FZN_RPC_OK;
}

static int node_pages(fzn_rpc_t *c, const char *what, size_t what_len, node_row_fn row, void *ctx,
                      size_t *total_out) {
	return node_pages_bounded(c, what, what_len, row, ctx, total_out, 64);
}

/*
 * The settings on fuzznetd (sec 284), its sec 686: declared settings, read
 * as `list schema` and `get schema KEY`, written by `set setting SCOPE KEY
 * VALUE` and checked there. The clients' settings screens read the clients'
 * schema and split a key on '.', so a node's `relay/enabled` is shown as
 * `relay.enabled` and mapped back on the way in. A family (a key ending in
 * '/') or a key the node marks `verb` is set by its own verb -- `add
 * retention`, `put sticker` -- and is not offered as a setting.
 */
typedef struct node_schema_row {
	char key[FZN_RPC_CONFIG_KEY_MAX + 1];
	char type[12];
	int estate, host;
	int64_t min, max;
	char unit[FZN_RPC_CONFIG_UNIT_MAX + 1];
	char default_value[FZN_RPC_CONFIG_VALUE_MAX + 1];
	char summary[FZN_RPC_CONFIG_SUMMARY_MAX + 1];
	unsigned flags; /* FZN_SCHEMA_*, the node's FLAGS field read whole */
} node_schema_row_t;

static int node_unescape_field(const char *f, size_t n, char *out, size_t cap) {
	size_t len = 0;
	int cut = 0;
	if (n == 1 && f[0] == '-') {
		out[0] = '\0';
		return 1;
	}
	if (!node_unescape(f, n, out, cap - 1, &len, &cut)) return 0;
	out[len] = '\0';
	return 1;
}

/* `KEY,TYPE,SCOPES,MIN,MAX,DEFAULT,UNIT,FLAGS,SUMMARY`. */
static int node_schema_row(const char *w, size_t w_len, node_schema_row_t *r) {
	memset(r, 0, sizeof(*r));
	const char *q = w, *row_end = w + w_len, *f[9];
	size_t f_len[9];
	uint64_t min = 0, max = 0;
	for (int i = 0; i < 9; i++)
		if (!node_field(&q, row_end, &f[i], &f_len[i])) return 0;
	if (q <= row_end || !f_len[0] || f_len[0] > FZN_RPC_CONFIG_KEY_MAX || f_len[1] >= sizeof r->type ||
	    !node_u64(f[3], f_len[3], &min) || !node_u64(f[4], f_len[4], &max) || max > INT64_MAX)
		return 0;
	memcpy(r->key, f[0], f_len[0]);
	memcpy(r->type, f[1], f_len[1]);
	r->estate = f_len[2] >= 6 && memcmp(f[2], "estate", 6) == 0;
	r->host = (f_len[2] == 4 && memcmp(f[2], "host", 4) == 0) ||
	          (f_len[2] == 11 && memcmp(f[2], "estate+host", 11) == 0);
	r->min = (int64_t)min;
	r->max = (int64_t)max;
	if (!node_unescape_field(f[5], f_len[5], r->default_value, sizeof r->default_value) ||
	    !node_unescape_field(f[6], f_len[6], r->unit, sizeof r->unit) ||
	    !node_unescape_field(f[8], f_len[8], r->summary, sizeof r->summary))
		return 0;
	for (const char *p = f[7], *e = f[7] + f_len[7]; p < e;) {
		const char *plus = memchr(p, '+', (size_t)(e - p));
		const size_t n = (size_t)((plus ? plus : e) - p);
		static const struct {
			const char *word;
			unsigned bit;
		} FLAGS[] = { { "restart", FZN_SCHEMA_RESTART },         { "sensitive", FZN_SCHEMA_SENSITIVE },
		              { "advanced", FZN_SCHEMA_ADVANCED },       { "verb", FZN_SCHEMA_VERB },
		              { "safe-lower", FZN_SCHEMA_SAFE_LOWER },   { "safe-higher", FZN_SCHEMA_SAFE_HIGHER },
		              { "advertised", FZN_SCHEMA_ADVERTISED } };
		for (size_t k = 0; k < sizeof FLAGS / sizeof FLAGS[0]; k++)
			if (n == strlen(FLAGS[k].word) && memcmp(p, FLAGS[k].word, n) == 0) r->flags |= FLAGS[k].bit;
		p = plus ? plus + 1 : e;
	}
	return 1;
}

/* A node's key as the screens show it, '/' as '.', and back. */
static void node_key_dotted(const char *in, char *out, size_t cap) {
	snprintf(out, cap, "%s", in);
	for (char *p = out; *p; p++)
		if (*p == '/') *p = '.';
}
static int node_key_slashed(const char *in, size_t len, char *out, size_t cap) {
	if (!len || len >= cap || memchr(in, ' ', len) || memchr(in, '/', len)) return 0;
	for (size_t i = 0; i < len; i++) out[i] = in[i] == '.' ? '/' : in[i];
	out[len] = '\0';
	return 1;
}

/* A schema row's TYPE word as state/schema.h's type. A word this client
 * does not know is TEXT: shown and edited as words, which the node judges,
 * rather than the whole schema refused when the node grows a type. */
static fzn_schema_type_t node_schema_type(const char *word) {
	static const struct {
		const char *word;
		fzn_schema_type_t type;
	} TYPES[] = { { "flag", FZN_SCHEMA_FLAG },         { "count", FZN_SCHEMA_COUNT },
	              { "duration", FZN_SCHEMA_DURATION }, { "address", FZN_SCHEMA_ADDRESS },
	              { "text", FZN_SCHEMA_TEXT } };
	for (size_t k = 0; k < sizeof TYPES / sizeof TYPES[0]; k++)
		if (strcmp(word, TYPES[k].word) == 0) return TYPES[k].type;
	return FZN_SCHEMA_TEXT;
}

struct node_schema_ctx {
	fzn_rpc_config_schema_resp_t *out;
};

static int node_schema_entry(fzn_rpc_config_schema_resp_t *out, const node_schema_row_t *row);

static int node_schema_take(void *ctx, const char *w, size_t w_len) {
	fzn_rpc_config_schema_resp_t *out = ((struct node_schema_ctx *)ctx)->out;
	node_schema_row_t r;
	if (!node_schema_row(w, w_len, &r)) return 0;
	return node_schema_entry(out, &r);
}

/* ONE DECLARATION INTO THE CLIENTS' SCHEMA, however it was read. */
static int node_schema_entry(fzn_rpc_config_schema_resp_t *out, const node_schema_row_t *row) {
	const node_schema_row_t r = *row;
	const size_t key_len = strlen(r.key);
	if ((r.flags & FZN_SCHEMA_VERB) || r.key[key_len - 1] == '/') return 1;
	if (out->count >= FZN_RPC_CONFIG_SCHEMA_PAGE_MAX) {
		out->truncated = 1;
		return 1;
	}
	fzn_rpc_config_schema_entry_t *e = &out->entries[out->count++];
	node_key_dotted(r.key, e->key, sizeof e->key);
	e->key_len = strlen(e->key);
	/* THE NODE'S DECLARATION AS IT IS, sec 1098: its type, scopes and every
	 * flag, a duration still a duration -- `14d`, judged by the node. */
	e->type = node_schema_type(r.type);
	e->scopes = (r.estate ? FZN_SCHEMA_ESTATE : 0u) | (r.host ? FZN_SCHEMA_HOST : 0u);
	e->flags = r.flags;
	e->min = r.min;
	e->max = r.max;
	snprintf(e->unit, sizeof e->unit, "%s", r.unit);
	e->unit_len = strlen(e->unit);
	snprintf(e->default_value, sizeof e->default_value, "%s", r.default_value);
	e->default_value_len = strlen(e->default_value);
	snprintf(e->summary, sizeof e->summary, "%s", r.summary);
	e->summary_len = strlen(e->summary);
	return 1;
}

/* THE DECLARATIONS IN BINARY, sec 2019 (node/settings_local.situ): a
 * schema_row each, as `list schema PREFIX` or, EXACT, `get schema KEY` has
 * them, then a STATUS. Each row read into the same shape the verbs' rows
 * are, so both ways go through node_schema_entry. */
struct schema_answer {
	int bad, status_seen;
	size_t rows;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
	int (*row)(void *ctx, const node_schema_row_t *r); /* 0 to call the answer unreadable */
	void *ctx;
};

/* A FIELD INTO `out` of `cap`, cut where longer, as the verbs' rows are. */
static void schema_copy(char *out, size_t cap, const uint8_t *f, size_t n) {
	if (n >= cap) n = cap - 1;
	if (n) memcpy(out, f, n);
	out[n] = '\0';
}

static void schema_each(void *ctx, const uint8_t *msg, size_t len) {
	static const char *const TYPES[] = { "", "flag", "count", "duration", "address", "text" };
	struct schema_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	node_schema_row_t r;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_settings_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_settings_local_message_validate(v) != SITU_OK
	    || fzn_settings_local_message_op_get(v) != FZN_SETTINGS_LOCAL_OP_SCHEMA_ROW
	    || fzn_settings_local_message_body_schema_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	memset(&r, 0, sizeof r);
	schema_copy(r.key, sizeof r.key, fzn_settings_local_schema_row_key_ptr(b),
	            fzn_settings_local_schema_row_key_len_get(b));
	/* A TYPE THIS CLIENT DOES NOT KNOW is text, as the verbs' word is. */
	{
		const uint8_t type = fzn_settings_local_schema_row_type_get(b);
		snprintf(r.type, sizeof r.type, "%s", type >= 1 && type <= 5 ? TYPES[type] : "text");
	}
	{
		const uint8_t scopes = fzn_settings_local_schema_row_scopes_get(b);
		r.estate = (scopes & FZN_SCHEMA_ESTATE) != 0;
		r.host = (scopes & FZN_SCHEMA_HOST) != 0;
	}
	const uint64_t min = fzn_settings_local_schema_row_min_get(b), max = fzn_settings_local_schema_row_max_get(b);
	if (max > INT64_MAX || min > INT64_MAX) {
		a->bad = 1;
		return;
	}
	r.min = (int64_t)min;
	r.max = (int64_t)max;
	r.flags = fzn_settings_local_schema_row_flags_get(b);
	schema_copy(r.default_value, sizeof r.default_value, fzn_settings_local_schema_row_default_value_ptr(b),
	            fzn_settings_local_schema_row_default_len_get(b));
	schema_copy(r.unit, sizeof r.unit, fzn_settings_local_schema_row_unit_ptr(b),
	            fzn_settings_local_schema_row_unit_len_get(b));
	schema_copy(r.summary, sizeof r.summary, fzn_settings_local_schema_row_summary_ptr(b),
	            fzn_settings_local_schema_row_summary_len_get(b));
	a->rows++;
	if (!a->row(a->ctx, &r)) a->bad = 1;
}

/* ASKED IN BINARY: FZN_RPC_OK with *text 0 once answered, each row handed
 * to `row`; *text 1 for a node of before, or a key or prefix the request
 * cannot carry, which the verb is asked instead. `key` slashed. */
static int schema_binary(fzn_rpc_t *c, const char *key, int exact, int (*row)(void *ctx, const node_schema_row_t *r),
                         void *ctx, size_t *rows, int *text) {
	uint8_t req[2 + 1 + 1 + 64];
	struct schema_answer a;
	const size_t k = strlen(key);
	*text = 0;
	if (k > 64 || (exact && !k)) {
		*text = 1;
		return FZN_RPC_OK;
	}
	req[0] = FZN_CMD_SETTINGS;
	req[1] = FZN_SETTINGS_LOCAL_OP_SCHEMA;
	req[2] = (uint8_t)(exact ? 1 : 0);
	req[3] = (uint8_t)k;
	if (k) memcpy(req + 4, key, k);
	memset(&a, 0, sizeof a);
	a.row = row;
	a.ctx = ctx;
	const int rc = fzn_rpc_binary(c, req, 4 + k, schema_each, &a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a.bad || !a.status_seen) return unreadable(c); /* the declarations cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c,
		            a.code == FZN_STATUS_DENIED        ? FZN_RPC_ERR_NOT_AUTHORIZED
		            : a.code == FZN_STATUS_MALFORMED   ? FZN_RPC_ERR_MALFORMED
		            : a.code == FZN_STATUS_UNSUPPORTED ? FZN_RPC_ERR_UNKNOWN_MSG_TYPE
		                                               : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	if (rows) *rows = a.rows;
	return FZN_RPC_OK;
}

static int schema_listed(void *ctx, const node_schema_row_t *r) {
	return node_schema_entry(ctx, r);
}

static int schema_one(void *ctx, const node_schema_row_t *r) {
	node_schema_row_t *out = ctx;
	if (out->key[0]) return 0; /* a second row for one key */
	*out = *r;
	return 1;
}

static int node_config_schema(fzn_rpc_t *c, const char *prefix, size_t prefix_len,
                              fzn_rpc_config_schema_resp_t *out) {
	memset(out, 0, sizeof(*out));
	char what[8 + FZN_RPC_CONFIG_KEY_MAX + 1], slashed[FZN_RPC_CONFIG_KEY_MAX + 1];
	int what_len = snprintf(what, sizeof what, "schema");
	if (prefix_len) {
		if (!node_key_slashed(prefix, prefix_len, slashed, sizeof slashed))
			return node_unasked(c, FZN_RPC_ERR_MALFORMED, "not a settings prefix");
		what_len = snprintf(what, sizeof what, "schema %s", slashed);
	}
	struct node_schema_ctx ctx = {out};
	size_t total = 0;
	return node_pages(c, what, (size_t)what_len, node_schema_take, &ctx, &total);
}

/* One key's declaration, `get schema KEY`. */
static int node_schema_of(fzn_rpc_t *c, const char *key, node_schema_row_t *r) {
	char arg[8 + FZN_RPC_CONFIG_KEY_MAX + 1];
	const char *rest = NULL;
	size_t rest_len = 0, rows = 0;
	int text = 0;
	memset(r, 0, sizeof *r);
	int rc = schema_binary(c, key, 1, schema_one, r, &rows, &text);
	if (!text) return rc != FZN_RPC_OK ? rc : rows == 1 ? FZN_RPC_OK : unreadable(c);
	rc = fzn_rpc_node(c, "get", arg, (size_t)snprintf(arg, sizeof arg, "schema %s", key),
	                             &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	return node_schema_row(rest, rest_len, r) ? FZN_RPC_OK : unreadable(c);
}

static int node_config_get(fzn_rpc_t *c, const char *key, size_t key_len, fzn_rpc_config_get_resp_t *out) {
	memset(out, 0, sizeof(*out));
	char slashed[FZN_RPC_CONFIG_KEY_MAX + 1];
	if (!node_key_slashed(key, key_len, slashed, sizeof slashed))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "not a setting's key");
	node_schema_row_t r;
	int rc = node_schema_of(c, slashed, &r);
	if (rc != FZN_RPC_OK) return rc;
	char arg[24 + FZN_RPC_CONFIG_KEY_MAX + 1];
	const char *rest = NULL;
	size_t rest_len = 0;
	/* A host's setting as it stands HERE (fuzznet sec 868): the host's own
	 * value, else its group's, else the estate's -- `SCOPE RANK VALUE`. Asked
	 * for the host's cell alone, as this did until 2026-11-09, a value set for
	 * a group or the whole estate read as the default. */
	rc = fzn_rpc_node(c, "get", arg,
	                   (size_t)snprintf(arg, sizeof arg, "setting %s %s", r.host ? "here" : "estate",
	                                    slashed),
	                   &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	/* `ok RANK VALUE` (here: `ok SCOPE RANK VALUE`), the value escaped, or
	 * `ok absent`: the default. */
	const char *esc = NULL;
	int from_host = 0;
	if (!(rest_len == 6 && memcmp(rest, "absent", 6) == 0)) {
		const char *rank = memchr(rest, ' ', rest_len);
		if (!rank) return unreadable(c);
		if (r.host) {
			from_host = (size_t)(rank - rest) == 4 && memcmp(rest, "host", 4) == 0;
			esc = memchr(rank + 1, ' ', (size_t)(rest + rest_len - rank - 1));
			if (!esc) return unreadable(c);
		} else {
			esc = rank;
		}
	}
	char value[FZN_RPC_CONFIG_VALUE_MAX + 1];
	if (esc) {
		size_t len = 0;
		int cut = 0;
		if (!node_unescape(esc + 1, (size_t)(rest + rest_len - esc - 1), value, sizeof value - 1, &len,
		                   &cut))
			return unreadable(c);
		value[len] = '\0';
		/* SET ABOVE THIS HOST -- its group's value or the estate's -- reads as
		 * ESTATE: either way it is not this host's own. */
		out->set_at = from_host ? FZN_SCHEMA_HOST : FZN_SCHEMA_ESTATE;
	} else {
		snprintf(value, sizeof value, "%s", r.default_value);
		out->set_at = 0;
	}
	snprintf(out->value, sizeof out->value, "%s", value);
	out->value_len = strlen(out->value);
	/* Write-only, as the clients expect a sensitive one: said set or not, never
	 * shown. */
	if (r.flags & FZN_SCHEMA_SENSITIVE) {
		out->redacted = 1;
		out->configured = esc != NULL;
		out->value[0] = '\0';
		out->value_len = 0;
	}
	return FZN_RPC_OK;
}

static int node_config_set(fzn_rpc_t *c, const char *key, size_t key_len, const char *value,
                           size_t value_len, const char *expected, size_t expected_len) {
	char slashed[FZN_RPC_CONFIG_KEY_MAX + 1];
	if (!node_key_slashed(key, key_len, slashed, sizeof slashed))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "not a setting's key");
	if (value_len > FZN_RPC_CONFIG_VALUE_MAX || memchr(value, '\n', value_len))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "that value is not one a setting takes");
	node_schema_row_t r;
	int rc = node_schema_of(c, slashed, &r);
	if (rc != FZN_RPC_OK) return rc;
	if (expected) {
		fzn_rpc_config_get_resp_t now;
		rc = node_config_get(c, key, key_len, &now);
		if (rc != FZN_RPC_OK) return rc;
		if (now.value_len != expected_len || memcmp(now.value, expected, expected_len) != 0)
			return fail(c, FZN_RPC_ERR_CONFLICT, "the setting changed since it was read");
	}
	char given[FZN_RPC_CONFIG_VALUE_MAX + 1];
	memcpy(given, value, value_len);
	given[value_len] = '\0';
	/* the clients' true/false, as the node's on/off; anything else as typed, and
	 * the node judges it (its sec 686), answering what is wrong. */
	const char *v = given;
	if (strcmp(r.type, "flag") == 0) {
		if (!strcmp(given, "true") || !strcmp(given, "on") || !strcmp(given, "1")) v = "on";
		else if (!strcmp(given, "false") || !strcmp(given, "off") || !strcmp(given, "0")) v = "off";
	}
	char arg[FZN_REQUEST_MAX];
	return node_ack(c, "set", arg,
	                snprintf(arg, sizeof arg, "setting %s %s %s", r.host ? "host" : "estate", slashed, v));
}

int fzn_rpc_config_clear(fzn_rpc_t *c, const char *key, size_t key_len) {
	{
		int text = 0;
		const int rc = setting_binary(c, FZN_SETTINGS_LOCAL_OP_SETTING, key, key_len, 1, NULL, 0, NULL, &text);
		if (!text) return rc;
	}
	char slashed[FZN_RPC_CONFIG_KEY_MAX + 1];
	if (!node_key_slashed(key, key_len, slashed, sizeof slashed))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "not a setting's key");
	node_schema_row_t r;
	int rc = node_schema_of(c, slashed, &r);
	if (rc != FZN_RPC_OK) return rc;
	/* WHERE `set` WRITES IT, so a clear undoes what a set did. */
	char arg[FZN_REQUEST_MAX];
	return node_ack(c, "remove", arg,
	                snprintf(arg, sizeof arg, "setting %s %s", r.host ? "host" : "estate", slashed));
}

/*
 * Which of the user's devices hold an estate setting, on fuzznetd: `list
 * setting-holders KEY [FROM]` (fuzznet sec 811), answering `ok VERSION FROM
 * SHOWN MORE HOST,HELD,AT ...`. VERSION is the version in force here, as
 * the clients' local_seq; each other device is a row, named as `list location`
 * names a host -- the first eight bytes of its key in hex, since a sibling
 * has no name on a node -- with HELD as its acked. HELD is exact for the
 * version in force and 0 for anything older, so behind is still acked <
 * local_seq, and a device never heard reads 0, as the clients' silent sibling
 * does. Paged, about nine devices a reply, asked again from FROM + SHOWN
 * while MORE is 1. A host setting stays on its host, and a node has no
 * families, so neither is asked.
 */
/* EACH HOLDER BY ITS DEVICE'S NAME where the sibling has one: a row named
 * by its key's first sixteen takes the sibling's own name. */
static void holder_named(void *ctx, const fzn_rpc_sibling_entry_t *e) {
	fzn_rpc_config_status_resp_t *out = ctx;
	char hex[65];
	fzn_hex_encode(e->host_pubkey, 32, hex);
	/* The sibling's own fallback is this same prefix. */
	if (e->name_len == 16 && memcmp(e->name, hex, 16) == 0) return;
	for (size_t row = 0; row < out->count; row++) {
		if (memcmp(hex, out->rows[row].name, 16) != 0) continue;
		memcpy(out->rows[row].name, e->name, e->name_len);
		out->rows[row].name[e->name_len] = '\0';
		out->rows[row].name_len = e->name_len;
	}
}

/* WHO HOLDS A SETTING'S VERSION IN BINARY, sec 2019: a holders_head, a
 * holder_row each host, then a STATUS -- each row named by its key's first
 * sixteen until holder_named gives the device's own name. */
struct holders_answer {
	fzn_rpc_config_status_resp_t *out;
	int bad, status_seen, headed;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void holders_each(void *ctx, const uint8_t *msg, size_t len) {
	struct holders_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_settings_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_settings_local_message_validate(v) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (!a->headed) {
		if (fzn_settings_local_message_op_get(v) != FZN_SETTINGS_LOCAL_OP_HOLDERS_HEAD
		    || fzn_settings_local_message_body_holders_head_view(v, &b) != SITU_OK) {
			a->bad = 1;
			return;
		}
		a->out->local_seq = fzn_settings_local_holders_head_version_get(b);
		a->headed = 1;
		return;
	}
	if (fzn_settings_local_message_op_get(v) != FZN_SETTINGS_LOCAL_OP_HOLDER_ROW
	    || fzn_settings_local_message_body_holder_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	/* PAST THE CLIENT'S ROOM, read and left out, as the verb's pages are. */
	if (a->out->count >= FZN_RPC_MANIFEST_FANOUT_MAX) return;
	fzn_rpc_config_status_row_t *row = &a->out->rows[a->out->count++];
	char hex[65];
	fzn_hex_encode(fzn_settings_local_holder_row_host_ptr(b), 32, hex);
	memcpy(row->name, hex, 16);
	row->name[16] = '\0';
	row->name_len = 16;
	row->acked = fzn_settings_local_holder_row_held_get(b);
}

static int holders_binary(fzn_rpc_t *c, const char *key, fzn_rpc_config_status_resp_t *out, int *text) {
	uint8_t req[2 + 1 + 64];
	struct holders_answer a;
	const size_t k = strlen(key);
	*text = 0;
	if (!k || k > 64) {
		*text = 1;
		return FZN_RPC_OK;
	}
	req[0] = FZN_CMD_SETTINGS;
	req[1] = FZN_SETTINGS_LOCAL_OP_HOLDERS;
	req[2] = (uint8_t)k;
	memcpy(req + 3, key, k);
	memset(&a, 0, sizeof a);
	a.out = out;
	const int rc = fzn_rpc_binary(c, req, 3 + k, holders_each, &a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a.bad || !a.status_seen) return unreadable(c); /* the holders cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c,
		            a.code == FZN_STATUS_DENIED        ? FZN_RPC_ERR_NOT_AUTHORIZED
		            : a.code == FZN_STATUS_MALFORMED   ? FZN_RPC_ERR_MALFORMED
		            : a.code == FZN_STATUS_UNSUPPORTED ? FZN_RPC_ERR_UNKNOWN_MSG_TYPE
		                                               : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	return a.headed ? FZN_RPC_OK : unreadable(c);
}

static int node_config_status(fzn_rpc_t *c, const char *key, size_t key_len, const char *instance,
                              size_t instance_len, fzn_rpc_config_status_resp_t *out) {
	memset(out, 0, sizeof(*out));
	char slashed[FZN_RPC_CONFIG_KEY_MAX + 1];
	if (!node_key_slashed(key, key_len, slashed, sizeof slashed))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "not a setting's key");
	if (instance && instance_len)
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "a node's settings have no instances");
	node_schema_row_t r;
	int rc = node_schema_of(c, slashed, &r);
	if (rc != FZN_RPC_OK) return rc;
	if (!r.estate)
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "a host setting is not shared with other devices");
	size_t from = 0;
	for (unsigned page = 0; page < 16; page++) {
		char arg[24 + FZN_RPC_CONFIG_KEY_MAX + 24];
		const int arg_len = snprintf(arg, sizeof arg, "setting-holders %s %zu", slashed, from);
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, version = 0, start = 0, shown = 0, more = 0;
		rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &version) || !node_number(rest, rest_len, &at, &start) ||
		    !node_number(rest, rest_len, &at, &shown) || !node_number(rest, rest_len, &at, &more) ||
		    start != from || more > 1)
			return unreadable(c);
		out->local_seq = version;
		const char *p = rest + at, *end = rest + rest_len, *w;
		size_t w_len, rows = 0;
		while (node_word(&p, end, &w, &w_len)) {
			/* HOST,HELD,AT: 64 hex, then two numbers. */
			const char *comma = memchr(w, ',', w_len);
			const char *comma2 = comma ? memchr(comma + 1, ',', (size_t)(w + w_len - comma - 1)) : NULL;
			uint64_t held = 0;
			if (!comma || !comma2 || comma - w != 64 ||
			    !node_u64(comma + 1, (size_t)(comma2 - comma - 1), &held))
				return unreadable(c);
			rows++;
			if (out->count >= FZN_RPC_MANIFEST_FANOUT_MAX) continue;
			fzn_rpc_config_status_row_t *row = &out->rows[out->count++];
			memcpy(row->name, w, 16);
			row->name[16] = '\0';
			row->name_len = 16;
			row->acked = held;
		}
		if (rows != shown) return unreadable(c);
		from += shown;
		if (!more || !shown) break;
	}
	/* Each holder by the device's name where it has one (fuzznet sec 847),
	 * as the Hosts tab shows it; the rows give the key, whose first sixteen
	 * stay the name otherwise. */
	if (out->count) {
		/* EVERY SIBLING, however many (sec 1825). */
		(void)fzn_rpc_siblings_each(c, holder_named, out);
		c->error[0] = '\0';
	}
	return FZN_RPC_OK;
}

int fzn_rpc_config_schema(fzn_rpc_t *c, const char *prefix, size_t prefix_len,
                           fzn_rpc_config_schema_resp_t *out) {
	/* IN BINARY FIRST, sec 2019: every declaration in one answer, where the
	 * verb pages them a reply at a time; by the verb from a node of before. */
	char slashed[FZN_RPC_CONFIG_KEY_MAX + 1] = "";
	int text = 0;
	memset(out, 0, sizeof(*out));
	if (prefix_len && !node_key_slashed(prefix, prefix_len, slashed, sizeof slashed))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "not a settings prefix");
	const int rc = schema_binary(c, slashed, 0, schema_listed, out, NULL, &text);
	if (!text) return rc;
	return node_config_schema(c, prefix, prefix_len, out);
}

int fzn_rpc_config_status(fzn_rpc_t *c, const char *key, size_t key_len, const char *instance,
                           size_t instance_len, fzn_rpc_config_status_resp_t *out) {
	/* IN BINARY FIRST, sec 2019: the key's declaration, then its holders,
	 * each by its verb from a node of before. */
	char slashed[FZN_RPC_CONFIG_KEY_MAX + 1];
	node_schema_row_t r;
	int text = 0;
	memset(out, 0, sizeof(*out));
	if (!node_key_slashed(key, key_len, slashed, sizeof slashed))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "not a setting's key");
	if (instance && instance_len)
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "a node's settings have no instances");
	int rc = node_schema_of(c, slashed, &r);
	if (rc != FZN_RPC_OK) return rc;
	if (!r.estate)
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "a host setting is not shared with other devices");
	rc = holders_binary(c, slashed, out, &text);
	if (text) return node_config_status(c, key, key_len, instance, instance_len, out);
	if (rc == FZN_RPC_OK && out->count) {
		(void)fzn_rpc_siblings_each(c, holder_named, out);
		c->error[0] = '\0';
	}
	return rc;
}

/* The traffic meter on fuzznetd (sec 284), its sec 685. Rows are by family
 * rather than the clients' command byte, named in `family`: `get transfer` gives
 * each family's totals, `list transfer [FROM]` the rows, paged. The rows
 * are all read -- a host's totals are summed from them, and a total from
 * part of them would be a wrong number -- and the first
 * FZN_RPC_TRANSFER_LIST_MAX kept, `rows_total` saying how many there are. */
struct node_transfer_rows {
	fzn_rpc_transfer_list_resp_t *out;
	size_t seen;
};

static void node_add_bytes(uint64_t *to, uint64_t n) {
	*to = *to > UINT64_MAX - n ? UINT64_MAX : *to + n;
}

/* ONE ROW INTO THE LISTING, both forms' (sec 1177): its host's totals, its
 * family's rates and row count, and the row while there is room. `key`
 * NULL for a row with none. 0 when it cannot be one. */
static int transfer_take(fzn_rpc_transfer_list_resp_t *out, const char *family, size_t family_len,
                         const char *peer, size_t peer_len, const uint8_t *key, uint64_t up, uint64_t down,
                         uint64_t rate_up, uint64_t rate_down, uint64_t first, uint64_t last) {
	if (!family_len || family_len >= sizeof out->entries[0].family || peer_len > FZN_RPC_PEER_ADDRESS_MAX)
		return 0;
	/* Its host's totals, from every row. */
	size_t h = 0;
	while (h < out->host_count && !(out->hosts[h].peer_address_len == peer_len &&
	                                memcmp(out->hosts[h].peer_address, peer, peer_len) == 0))
		h++;
	if (h == out->host_count) {
		out->hosts_total++;
		if (out->host_count < FZN_RPC_TRANSFER_HOST_MAX) {
			memcpy(out->hosts[h].peer_address, peer, peer_len);
			out->hosts[h].peer_address_len = peer_len;
			out->host_count++;
		}
	}
	if (h < out->host_count) {
		fzn_rpc_transfer_host_t *host = &out->hosts[h];
		node_add_bytes(&host->bytes_up, up);
		node_add_bytes(&host->bytes_down, down);
		node_add_bytes(&host->rate_up, rate_up);
		node_add_bytes(&host->rate_down, rate_down);
		host->rows++;
	}
	/* Its family's rates and row count, which `get transfer` does not say. */
	for (size_t s = 0; s < out->subsystem_count; s++) {
		fzn_rpc_transfer_subsystem_t *sub = &out->subsystems[s];
		if (strlen(sub->family) == family_len && memcmp(sub->family, family, family_len) == 0) {
			node_add_bytes(&sub->rate_up, rate_up);
			node_add_bytes(&sub->rate_down, rate_down);
			sub->rows++;
		}
	}
	if (out->count >= FZN_RPC_TRANSFER_LIST_MAX) return 1;
	fzn_rpc_transfer_entry_t *e = &out->entries[out->count++];
	memcpy(e->family, family, family_len);
	memcpy(e->peer_address, peer, peer_len);
	e->peer_address_len = peer_len;
	if (key) {
		memcpy(e->key, key, 32);
		e->key_kind = FZN_RPC_METER_KEY_BLOB;
		e->key_len = 32;
	}
	e->bytes_up = up;
	e->bytes_down = down;
	e->rate_up = rate_up;
	e->rate_down = rate_down;
	e->first_seen = first;
	e->last_seen = last;
	return 1;
}

static int node_transfer_row(void *ctx, const char *w, size_t w_len) {
	struct node_transfer_rows *r = ctx;
	const char *q = w, *row_end = w + w_len, *f[9];
	size_t f_len[9];
	uint64_t up = 0, down = 0, rate_up = 0, rate_down = 0, first = 0, last = 0;
	uint8_t key[32];
	for (int i = 0; i < 9; i++)
		if (!node_field(&q, row_end, &f[i], &f_len[i])) return 0;
	if (q <= row_end || !node_u64(f[3], f_len[3], &up) || !node_u64(f[4], f_len[4], &down) ||
	    !node_u64(f[5], f_len[5], &rate_up) || !node_u64(f[6], f_len[6], &rate_down) ||
	    !node_u64(f[7], f_len[7], &first) || !node_u64(f[8], f_len[8], &last))
		return 0;
	const int keyed = f_len[2] == 64 && node_key(f[2], 64, key);
	if (!transfer_take(r->out, f[0], f_len[0], f[1], f_len[1], keyed ? key : NULL, up, down, rate_up,
	                   rate_down, first, last))
		return 0;
	r->seen++;
	return 1;
}
static int node_transfer_list(fzn_rpc_t *c, fzn_rpc_transfer_list_resp_t *out) {
	memset(out, 0, sizeof(*out));
	const char *rest = NULL;
	size_t rest_len = 0;
	int rc = fzn_rpc_node(c, "get", "transfer", 8, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	/* `ok FAMILY,UP,DOWN ...`, a family that has moved anything. */
	const char *p = rest, *end = rest + rest_len, *w;
	size_t w_len;
	while (node_word(&p, end, &w, &w_len)) {
		const char *q = w, *row_end = w + w_len, *f[3];
		size_t f_len[3];
		uint64_t up = 0, down = 0;
		for (int i = 0; i < 3; i++)
			if (!node_field(&q, row_end, &f[i], &f_len[i])) return unreadable(c);
		if (q <= row_end || !f_len[0] || f_len[0] >= sizeof out->subsystems[0].family ||
		    out->subsystem_count >= FZN_RPC_TRANSFER_SUBSYSTEM_MAX || !node_u64(f[1], f_len[1], &up) ||
		    !node_u64(f[2], f_len[2], &down))
			return unreadable(c);
		fzn_rpc_transfer_subsystem_t *sub = &out->subsystems[out->subsystem_count++];
		memcpy(sub->family, f[0], f_len[0]);
		sub->bytes_up = up;
		sub->bytes_down = down;
	}
	struct node_transfer_rows rows = {out, 0};
	size_t total = 0;
	/* A full meter is 64 rows of each of sixteen families, some 128 pages. */
	rc = node_pages_bounded(c, "transfer", 8, node_transfer_row, &rows, &total, 160);
	if (rc != FZN_RPC_OK) return rc;
	if (rows.seen != total) return unreadable(c);
	out->rows_total = total > UINT16_MAX ? UINT16_MAX : (uint16_t)total;
	return FZN_RPC_OK;
}

/* One more room in a growing list, doubling; 0 when there is none. */
static fzn_rpc_sticker_list_entry_t *packs_append(fzn_rpc_sticker_packs_t *p, size_t *cap) {
	if (p->count == *cap) {
		const size_t grown = *cap ? *cap * 2 : 16;
		fzn_rpc_sticker_list_entry_t *more = realloc(p->entries, grown * sizeof(*more));
		if (!more) return NULL;
		p->entries = more;
		*cap = grown;
	}
	fzn_rpc_sticker_list_entry_t *e = &p->entries[p->count];
	memset(e, 0, sizeof(*e));
	return e;
}

struct packs_rows {
	fzn_rpc_sticker_packs_t *out;
	size_t cap;
};

static int sticker_list_row(void *ctx, const char *w, size_t w_len) {
	struct packs_rows *rows = ctx;
	fzn_rpc_sticker_packs_t *out = rows->out;
	const char *q = w, *row_end = w + w_len, *f[5];
	size_t f_len[5];
	for (int i = 0; i < 5; i++)
		if (!node_field(&q, row_end, &f[i], &f_len[i])) return 0;
	if (q <= row_end) return 0;
	fzn_rpc_sticker_list_entry_t *e = packs_append(out, &rows->cap);
	if (!e) return 0;
	int cut = 0;
	if (!node_key(f[0], f_len[0], e->root) ||
	    !node_unescape(f[2], f_len[2], e->name, sizeof e->name - 1, &e->name_len, &cut))
		return 0;
	e->name[e->name_len] = '\0';
	out->count++;
	return 1;
}

/* `list sticker [FROM]`: rows `ROOT,LENGTH,NAME,HELD,SCOPE`, NAME escaped,
 * paged. The key is not listed, and nothing on a node needs it: its packs
 * are read by root through the verbs. */
static int node_sticker_list(fzn_rpc_t *c, fzn_rpc_sticker_packs_t *out) {
	struct packs_rows rows = {out, 0};
	size_t total = 0;
	const int rc = node_pages(c, "sticker", 7, sticker_list_row, &rows, &total);
	if (rc != FZN_RPC_OK) return rc;
	return out->count == total ? FZN_RPC_OK : unreadable(c);
}

static int node_sticker_forget(fzn_rpc_t *c, const uint8_t root[32]) {
	char hex[65], arg[8 + 64 + 1];
	fzn_hex_encode(root, 32, hex);
	return node_ack(c, "remove", arg, snprintf(arg, sizeof arg, "sticker %s", hex));
}

/* Eight hex digits, as the spec writes a colour: 1, or 0. */
static int node_rgba(const char *w, size_t n, uint32_t *out) {
	if (n != 8) return 0;
	uint32_t v = 0;
	for (size_t i = 0; i < n; i++) {
		const char ch = w[i];
		const int d = ch >= '0' && ch <= '9'   ? ch - '0'
		              : ch >= 'a' && ch <= 'f' ? ch - 'a' + 10
		              : ch >= 'A' && ch <= 'F' ? ch - 'A' + 10
		                                       : -1;
		if (d < 0) return 0;
		v = v << 4 | (uint32_t)d;
	}
	*out = v;
	return 1;
}

static int sticker_item_row(void *ctx, const char *w, size_t w_len) {
	fzn_rpc_node_sticker_items_resp_t *out = ctx;
	const char *q = w, *row_end = w + w_len, *f[14];
	size_t f_len[14];
	uint64_t id = 0, type = 0, flags = 0, limit = 0;
	for (int i = 0; i < 4; i++)
		if (!node_field(&q, row_end, &f[i], &f_len[i])) return 0;
	/* ID,TYPE,FLAGS,DESC[,TEXT_LIMIT]: the box's limit, 0 for none, since
	 * fuzznet's sec 841; a row of four, from a node before it, has none to
	 * say. */
	const int has_limit = q <= row_end;
	if (has_limit && (!node_field(&q, row_end, &f[4], &f_len[4]) || !node_u64(f[4], f_len[4], &limit) ||
	                  limit > 0xffff))
		return 0;
	/* ...,X,Y,W,H,FILL,INK,TURN,MAIN_W,MAIN_H: the box itself, its paint and
	 * the main rendition's size it is measured against, since fuzznet's sec
	 * 864 -- nine more, or none. */
	uint64_t box[9] = {0};
	uint32_t fill = 0, ink = 0;
	if (has_limit && q <= row_end) {
		for (int i = 5; i < 14; i++)
			if (!node_field(&q, row_end, &f[i], &f_len[i])) return 0;
		for (int i = 0; i < 9; i++) {
			if (i == 4 || i == 5) continue;
			if (!node_u64(f[5 + i], f_len[5 + i], &box[i]) || box[i] > 0xffff) return 0;
		}
		if (!node_rgba(f[9], f_len[9], &fill) || !node_rgba(f[10], f_len[10], &ink) || box[6] > 359)
			return 0;
	}
	if (out->count >= FZN_RPC_NODE_STICKER_ITEMS_MAX) {
		out->overflow = 1;
		return 1;
	}
	if (q <= row_end || !node_u64(f[0], f_len[0], &id) ||
	    id == 0 || !node_u64(f[1], f_len[1], &type) || type > 255 ||
	    !node_u64(f[2], f_len[2], &flags) || flags > 0xffff)
		return 0;
	fzn_rpc_node_sticker_item_t *e = &out->entries[out->count];
	int cut = 0;
	if (!node_unescape(f[3], f_len[3], e->description, sizeof e->description - 1,
	                   &e->description_len, &cut))
		return 0;
	e->description[e->description_len] = '\0';
	e->id = id;
	e->type = (uint8_t)type;
	e->flags = (uint16_t)flags;
	e->text_limit = (uint16_t)limit;
	e->text_x = (uint16_t)box[0];
	e->text_y = (uint16_t)box[1];
	e->text_w = (uint16_t)box[2];
	e->text_h = (uint16_t)box[3];
	e->text_fill = fill;
	e->text_ink = ink;
	e->text_turn = (uint16_t)box[6];
	e->main_w = (uint16_t)box[7];
	e->main_h = (uint16_t)box[8];
	out->count++;
	return 1;
}

static int node_sticker_items(fzn_rpc_t *c, const char *pack, size_t pack_len,
                              fzn_rpc_node_sticker_items_resp_t *out) {
	memset(out, 0, sizeof(*out));
	if (!node_pack_ok(pack, pack_len))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "a pack is its root or its whole reference, as hex");
	/* `list sticker PACK [FROM]`: rows `ID,TYPE,FLAGS,DESC`, DESC escaped,
	 * paged -- a 64-sticker pack is some four pages. */
	char what[8 + 144 + 1];
	const int what_len = snprintf(what, sizeof what, "sticker %.*s", (int)pack_len, pack);
	size_t total = 0;
	const int rc = node_pages(c, what, (size_t)what_len, sticker_item_row, out, &total);
	if (rc != FZN_RPC_OK) return rc;
	if (out->overflow)
		return fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "that pack holds more stickers than this client lists");
	return out->count == total ? FZN_RPC_OK : unreadable(c);
}

static int node_sticker_reference(fzn_rpc_t *c, const char *pack, size_t pack_len, uint64_t id,
                                  const char *words, size_t words_len, char *text, size_t cap,
                                  size_t *text_len) {
	*text_len = 0;
	if (cap) text[0] = '\0';
	if (!node_pack_ok(pack, pack_len))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "a pack is its root or its whole reference, as hex");
	/* "sticker ", the pack, a space and a 64-bit id's 20 digits; then, for a
	 * sticker that carries the sender's words, " text WORDS", escaped as a
	 * message's text is (fuzznet sec 830). */
	char esc[FZN_REQUEST_MAX], arg[FZN_REQUEST_MAX];
	int arg_len = snprintf(arg, sizeof arg, "sticker %.*s %" PRIu64, (int)pack_len, pack, id);
	if (words_len) {
		const size_t esc_len = node_escape(words, words_len, esc, sizeof esc);
		if (!esc_len) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "those words are too long to send");
		arg_len += snprintf(arg + arg_len, sizeof arg - (size_t)arg_len, " text %.*s", (int)esc_len, esc);
		if ((size_t)arg_len > FZN_REQUEST_MAX - 5u)
			return node_unasked(c, FZN_RPC_ERR_MALFORMED, "those words are too long to send");
	}
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	/* The reference a line carries, read back as one before it is handed
	 * on: a client sends exactly this. */
	fzn_sticker_ref_t ref;
	if (rest_len >= cap || !fzn_sticker_ref_parse(rest, rest_len, &ref)) return unreadable(c);
	memcpy(text, rest, rest_len);
	text[rest_len] = '\0';
	*text_len = rest_len;
	return FZN_RPC_OK;
}

static int node_sticker_draw(fzn_rpc_t *c, const char *pack, size_t pack_len, uint64_t id,
                             uint8_t role, const char *path, size_t path_len,
                             fzn_rpc_node_sticker_drawn_t *out) {
	static const char *const ROLES[] = {"thumb", "inline", "main", "popup"};
	memset(out, 0, sizeof(*out));
	if (!node_pack_ok(pack, pack_len))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "a pack is its root or its whole reference, as hex");
	if (role < 1 || role > 4) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "no such rendition role");
	char full[FZN_REQUEST_MAX], arg[FZN_REQUEST_MAX];
	if (!node_abs_path(path, path_len, full, sizeof full)) return encode_failed(c);
	const int arg_len = snprintf(arg, sizeof arg, "sticker %.*s %" PRIu64 " %s %s", (int)pack_len, pack, id,
	                             ROLES[role - 1], full);
	if (arg_len < 0 || (size_t)arg_len > FZN_REQUEST_MAX - 5u) return encode_failed(c);
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, format = 0, width = 0, height = 0;
	const int rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_number(rest, rest_len, &at, &format) || !node_number(rest, rest_len, &at, &width) ||
	    !node_number(rest, rest_len, &at, &height) || at != rest_len || format < 1 || format > 4 ||
	    width > 0xffff || height > 0xffff)
		return unreadable(c);
	out->format = (uint8_t)format;
	out->width = (uint16_t)width;
	out->height = (uint16_t)height;
	return FZN_RPC_OK;
}

static int node_sticker_put(fzn_rpc_t *c, const char *spec_path, size_t spec_path_len,
                            uint8_t root[32], int *host_only) {
	memset(root, 0, 32);
	if (host_only) *host_only = 0;
	char full[FZN_REQUEST_MAX], arg[FZN_REQUEST_MAX];
	if (!node_abs_path(spec_path, spec_path_len, full, sizeof full)) return encode_failed(c);
	const int arg_len = snprintf(arg, sizeof arg, "sticker %s", full);
	if (arg_len < 0 || (size_t)arg_len > FZN_REQUEST_MAX - 5u) return encode_failed(c);
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "put", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	/* `ok ROOT`, or `ok ROOT host`: saved for this host alone. */
	const int host = rest_len == 69 && memcmp(rest + 64, " host", 5) == 0;
	if ((rest_len != 64 && !host) || !node_key(rest, 64, root)) return unreadable(c);
	if (host_only) *host_only = host;
	return FZN_RPC_OK;
}

/* A PACK'S STICKERS, A PACK KEPT OR LET GO, IN BINARY, sec 1248: item rows,
 * or the kept row, then a STATUS. */
struct sticker_answer {
	fzn_rpc_node_sticker_items_resp_t *items;
	fzn_rpc_sticker_match_resp_t *recent; /* sec 1317's rows */
	fzn_rpc_sticker_match_resp_t *matched; /* sec 1402's rows */
	uint8_t root[32];
	int estate, kept, bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void sticker_each(void *ctx, const uint8_t *msg, size_t len) {
	struct sticker_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_stickers_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_stickers_local_message_validate(v) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (fzn_stickers_local_message_op_get(v) == FZN_STICKERS_LOCAL_OP_KEPT
	    && fzn_stickers_local_message_body_kept_view(v, &b) == SITU_OK) {
		memcpy(a->root, fzn_stickers_local_kept_row_root_ptr(b), 32);
		a->estate = fzn_stickers_local_kept_row_estate_get(b);
		a->kept = 1;
		return;
	}
	if (a->recent && fzn_stickers_local_message_op_get(v) == FZN_STICKERS_LOCAL_OP_RECENT_ROW
	    && fzn_stickers_local_message_body_recent_row_view(v, &b) == SITU_OK) {
		if (a->recent->count >= FZN_RPC_STICKER_MATCH_MAX) {
			a->bad = 1;
			return;
		}
		fzn_rpc_sticker_match_entry_t *r = &a->recent->entries[a->recent->count++];
		const size_t d = fzn_stickers_local_recent_row_description_len_get(b);
		memcpy(r->root, fzn_stickers_local_recent_row_root_ptr(b), 32);
		r->id = fzn_stickers_local_recent_row_id_get(b);
		memcpy(r->description, fzn_stickers_local_recent_row_description_ptr(b), d);
		r->description[d] = '\0';
		r->description_len = d;
		return;
	}
	if (a->matched && fzn_stickers_local_message_op_get(v) == FZN_STICKERS_LOCAL_OP_MATCH_ROW
	    && fzn_stickers_local_message_body_match_row_view(v, &b) == SITU_OK) {
		if (a->matched->count >= FZN_RPC_STICKER_MATCH_MAX) {
			a->bad = 1;
			return;
		}
		fzn_rpc_sticker_match_entry_t *r = &a->matched->entries[a->matched->count++];
		const size_t d = fzn_stickers_local_match_row_description_len_get(b);
		memcpy(r->root, fzn_stickers_local_match_row_root_ptr(b), 32);
		r->id = fzn_stickers_local_match_row_id_get(b);
		r->score = fzn_stickers_local_match_row_score_get(b);
		memcpy(r->description, fzn_stickers_local_match_row_description_ptr(b), d);
		r->description[d] = '\0';
		r->description_len = d;
		return;
	}
	if (!a->items || fzn_stickers_local_message_op_get(v) != FZN_STICKERS_LOCAL_OP_ITEM_ROW
	    || fzn_stickers_local_message_body_item_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (a->items->count >= FZN_RPC_NODE_STICKER_ITEMS_MAX) {
		a->items->overflow = 1;
		return;
	}
	fzn_rpc_node_sticker_item_t *e = &a->items->entries[a->items->count++];
	const size_t d = fzn_stickers_local_item_row_desc_len(b);
	e->id = fzn_stickers_local_item_row_id_get(b);
	e->type = fzn_stickers_local_item_row_type_get(b);
	e->flags = fzn_stickers_local_item_row_flags_get(b);
	e->text_limit = fzn_stickers_local_item_row_text_limit_get(b);
	e->text_x = fzn_stickers_local_item_row_text_x_get(b);
	e->text_y = fzn_stickers_local_item_row_text_y_get(b);
	e->text_w = fzn_stickers_local_item_row_text_w_get(b);
	e->text_h = fzn_stickers_local_item_row_text_h_get(b);
	e->text_fill = fzn_stickers_local_item_row_text_fill_get(b);
	e->text_ink = fzn_stickers_local_item_row_text_ink_get(b);
	e->text_turn = fzn_stickers_local_item_row_text_turn_get(b);
	e->main_w = fzn_stickers_local_item_row_main_w_get(b);
	e->main_h = fzn_stickers_local_item_row_main_h_get(b);
	memcpy(e->description, fzn_stickers_local_item_row_desc_ptr(b), d < sizeof e->description ? d : sizeof e->description - 1);
	e->description[d < sizeof e->description ? d : sizeof e->description - 1] = '\0';
	e->description_len = d < sizeof e->description ? d : sizeof e->description - 1;
}

/* One sticker request in binary: `*text` 1 for a node that reads none. */
static int sticker_binary(fzn_rpc_t *c, const uint8_t *req, size_t req_len, struct sticker_answer *a, int *text) {
	const int rc = fzn_rpc_binary(c, req, req_len, sticker_each, a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a->bad || !a->status_seen) return unreadable(c); /* the answer cut short */
	if (a->code != FZN_STATUS_OK)
		return fail(c, a->code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a->why[0] ? a->why : "the node refused it");
	return FZN_RPC_OK;
}

/* `list sticker match TYPED`, or with CONTEXT `list sticker answer
 * CONTEXT TYPED` (sec 1321): the rows, read as one. */
static int sticker_match_ask(fzn_rpc_t *c, const char *context, size_t context_len, const char *typed,
                             size_t typed_len, fzn_rpc_sticker_match_resp_t *out) {
	char arg[15 + 3 * 256 + 1 + 1024];
	const char *rest = NULL, *p, *end, *w;
	size_t rest_len = 0, at = 0, count = 0, from = 0, w_len, n, i, blank_typed, blank_context;
	if (!c || !out || (typed_len && !typed) || (context_len && !context))
		return c ? encode_failed(c) : FZN_RPC_ERR_MALFORMED;
	memset(out, 0, sizeof(*out));
	/* THE LINE'S LAST 1024 BYTES, what a sticker answers, and the answered
	 * line's first 256; nothing typed and nothing answered is nothing
	 * found, without asking. */
	if (typed_len > 1024) typed += typed_len - 1024, typed_len = 1024;
	if (context_len > 256) context_len = 256;
	for (i = 0; i < typed_len; i++) {
		const unsigned char ch = (unsigned char)typed[i];
		if (ch > ' ' && ch != 0x7f) break;
	}
	blank_typed = i == typed_len;
	for (i = 0; i < context_len; i++) {
		const unsigned char ch = (unsigned char)context[i];
		if (ch > ' ' && ch != 0x7f) break;
	}
	blank_context = i == context_len;
	if (blank_typed && blank_context) return FZN_RPC_OK;
	/* IN BINARY FIRST, sec 1402: the same trimmed words, a control byte
	 * sent as a space as the verb sends it; a match row each, then a
	 * STATUS. */
	{
		uint8_t typed_raw[1024], ask[1300], req[1310];
		uint32_t ask_len = 0, req_len = 0;
		struct sticker_answer a;
		int text = 0;
		for (i = 0; i < typed_len; i++) {
			const unsigned char ch = (unsigned char)typed[i];
			typed_raw[i] = (ch < ' ' || ch == 0x7f) ? (uint8_t)' ' : (uint8_t)ch;
		}
		if (fzn_stickers_local_match_ask_build(ask, sizeof ask, blank_context ? NULL : (const uint8_t *)context,
		                                       blank_context ? 0u : (uint32_t)context_len, typed_raw,
		                                       (uint32_t)typed_len, &ask_len)
		            != SITU_OK
		    || fzn_stickers_local_message_build_match(req, sizeof req, (uint8_t)FZN_CMD_STICKERS, ask, ask_len,
		                                              &req_len)
		               != SITU_OK)
			return encode_failed(c);
		memset(&a, 0, sizeof a);
		a.matched = out;
		const int rc = sticker_binary(c, req, req_len, &a, &text);
		if (!text) return rc;
		memset(out, 0, sizeof(*out));
	}
	if (blank_context) {
		memcpy(arg, "sticker match ", 14);
		n = 14;
	} else {
		size_t wrote = 0;
		memcpy(arg, "sticker answer ", 15);
		n = 15;
		if (fzn_escape((const uint8_t *)context, context_len, arg + n, 3 * 256, &wrote) != context_len)
			return encode_failed(c);
		n += wrote;
		arg[n++] = ' ';
	}
	for (i = 0; i < typed_len; i++) {
		const unsigned char ch = (unsigned char)typed[i];
		arg[n++] = (ch < ' ' || ch == 0x7f) ? ' ' : (char)ch;
	}
	const int rc = fzn_rpc_node(c, "list", arg, n, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_number(rest, rest_len, &at, &count) || !node_number(rest, rest_len, &at, &from) || from
	    || count > FZN_RPC_STICKER_MATCH_MAX)
		return unreadable(c);
	p = rest + at;
	end = rest + rest_len;
	while (node_word(&p, end, &w, &w_len)) {
		const char *q = w, *row_end = w + w_len, *f[4];
		size_t f_len[4];
		uint64_t score = 0;
		int cut = 0;
		fzn_rpc_sticker_match_entry_t *e;
		if (out->count == count) return unreadable(c);
		e = &out->entries[out->count];
		for (int k = 0; k < 3; k++)
			if (!node_field(&q, row_end, &f[k], &f_len[k])) return unreadable(c);
		/* THE DESCRIPTION is the rest, escaped. */
		f[3] = q <= row_end ? q : row_end;
		f_len[3] = (size_t)(row_end - f[3]);
		if (f_len[0] != 64 || !node_key(f[0], 64, e->root) || !node_u64(f[1], f_len[1], &e->id)
		    || !node_u64(f[2], f_len[2], &score) || score > 0xffffffffu
		    || !node_unescape(f[3], f_len[3], e->description, sizeof e->description - 1, &e->description_len, &cut))
			return unreadable(c);
		e->description[e->description_len] = '\0';
		e->score = (unsigned)score;
		out->count++;
	}
	return out->count == count ? FZN_RPC_OK : unreadable(c);
}

int fzn_rpc_sticker_match(fzn_rpc_t *c, const char *typed, size_t typed_len, fzn_rpc_sticker_match_resp_t *out) {
	return sticker_match_ask(c, NULL, 0, typed, typed_len, out);
}

int fzn_rpc_sticker_answer(fzn_rpc_t *c, const char *context, size_t context_len, const char *typed,
                           size_t typed_len, fzn_rpc_sticker_match_resp_t *out) {
	return sticker_match_ask(c, context, context_len, typed, typed_len, out);
}

int fzn_rpc_sticker_recent(fzn_rpc_t *c, fzn_rpc_sticker_match_resp_t *out) {
	const char *rest = NULL, *p, *end, *w;
	size_t rest_len = 0, at = 0, count = 0, from = 0, w_len;
	if (!c || !out) return c ? encode_failed(c) : FZN_RPC_ERR_MALFORMED;
	memset(out, 0, sizeof(*out));
	/* IN BINARY FIRST: a recent row each, then a STATUS. */
	{
		const uint8_t req[2] = { FZN_CMD_STICKERS, FZN_STICKERS_LOCAL_OP_RECENT };
		struct sticker_answer a;
		int text = 0;
		memset(&a, 0, sizeof a);
		a.recent = out;
		const int rc = sticker_binary(c, req, sizeof req, &a, &text);
		if (!text) return rc;
		memset(out, 0, sizeof(*out));
	}
	const int rc = fzn_rpc_node(c, "list", "sticker recent", 14, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_number(rest, rest_len, &at, &count) || !node_number(rest, rest_len, &at, &from) || from
	    || count > FZN_RPC_STICKER_MATCH_MAX)
		return unreadable(c);
	p = rest + at;
	end = rest + rest_len;
	while (node_word(&p, end, &w, &w_len)) {
		const char *q = w, *row_end = w + w_len, *f[3];
		size_t f_len[3];
		int cut = 0;
		fzn_rpc_sticker_match_entry_t *e;
		if (out->count == count) return unreadable(c);
		e = &out->entries[out->count];
		for (int k = 0; k < 2; k++)
			if (!node_field(&q, row_end, &f[k], &f_len[k])) return unreadable(c);
		/* THE DESCRIPTION is the rest, escaped. */
		f[2] = q <= row_end ? q : row_end;
		f_len[2] = (size_t)(row_end - f[2]);
		if (f_len[0] != 64 || !node_key(f[0], 64, e->root) || !node_u64(f[1], f_len[1], &e->id) || !e->id
		    || !node_unescape(f[2], f_len[2], e->description, sizeof e->description - 1, &e->description_len, &cut))
			return unreadable(c);
		e->description[e->description_len] = '\0';
		out->count++;
	}
	return out->count == count ? FZN_RPC_OK : unreadable(c);
}

int fzn_rpc_sticker_items(fzn_rpc_t *c, const char *pack, size_t pack_len,
                           fzn_rpc_node_sticker_items_resp_t *out) {
	/* BY ITS ROOT, the first 64 of a root or a whole reference. */
	if ((pack_len == 64 || pack_len == 144) && node_pack_ok(pack, pack_len)) {
		uint8_t req[2 + 32];
		struct sticker_answer a;
		int text = 0;
		req[0] = FZN_CMD_STICKERS;
		req[1] = FZN_STICKERS_LOCAL_OP_ITEMS;
		if (node_key(pack, 64, req + 2)) {
			memset(out, 0, sizeof(*out));
			memset(&a, 0, sizeof a);
			a.items = out;
			const int rc = sticker_binary(c, req, sizeof req, &a, &text);
			/* A PACK HELD AND NOT KEPT, by its whole reference (sec 1798):
			 * the binary ask names the root alone, which opens only a pack
			 * kept here, so a received pack's stickers -- a sound's flag, a
			 * box -- were refused as "no such pack is saved". The verb
			 * opens it by its key. */
			if (!text && rc != FZN_RPC_OK && pack_len == 144)
				return node_sticker_items(c, pack, pack_len, out);
			if (!text) {
				if (rc == FZN_RPC_OK && out->overflow)
					return fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "that pack holds more stickers than this client lists");
				return rc;
			}
		}
	}
	return node_sticker_items(c, pack, pack_len, out);
}

/*
 * A pack as a file, `ID.fzs`: the node's own file of it, in fuzznet's pack
 * layout, which a pack is wherever it is held (fuzznet sec 681). Its whole
 * reference comes from any of its stickers' references, and its id, the hash
 * of its art, is what names the file (fuzznet sec 859).
 */
int fzn_rpc_sticker_file_write(fzn_rpc_t *c, const uint8_t root[32], const char *path,
                                size_t path_len, uint64_t *pack_id) {
	char hex[65];
	fzn_hex_encode(root, 32, hex);
	static fzn_rpc_node_sticker_items_resp_t items;
	/* THE PACK'S STICKERS AND A REFERENCE in binary first, as the typed calls
	 * ask them (2026-12-23, fuzznet sec 1979). */
	int rc = fzn_rpc_sticker_items(c, hex, 64, &items);
	if (rc != FZN_RPC_OK) return rc;
	if (!items.count) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "that pack holds no sticker");
	char text[FZN_STICKER_REF_MAX + 1];
	size_t text_len = 0;
	rc = fzn_rpc_sticker_reference(c, hex, 64, items.entries[0].id, text, sizeof text, &text_len);
	if (rc != FZN_RPC_OK) return rc;
	static const char scheme[] = "fzn:sticker/";
	const size_t at = sizeof scheme - 1;
	uint8_t key[32];
	if (text_len < at + 129 || memcmp(text, scheme, at) != 0 || text[at + 64] != '/' ||
	    !node_key(text + at + 65, 64, key))
		return unreadable(c);
	static fzn_rpc_blob_export_resp_t written;
	rc = node_file_export(c, root, key, path, path_len, &written);
	if (rc != FZN_RPC_OK || !pack_id) return rc;
	/* ITS OWN ID in binary first, a row. */
	{
		uint8_t body[32];
		uint32_t body_len = 0;
		int bin_text = 0;
		situ_msg_t m;
		situ_view_t v, b;
		const int brc = moved_more_ask(c, (uint8_t)FZN_CMD_STICKERS,
		                               fzn_stickers_local_pack_ask_build(body, sizeof body, root, &body_len), body,
		                               &body_len, fzn_stickers_local_message_build_pack_id, &bin_text);
		if (!bin_text) {
			if (brc != FZN_RPC_OK) return brc;
			if (moved.n != 1 || !moved_row(0, fzn_stickers_local_message_view, fzn_stickers_local_message_validate, &m, &v)
			    || fzn_stickers_local_message_op_get(v) != FZN_STICKERS_LOCAL_OP_PACK_ID_ROW
			    || fzn_stickers_local_message_body_pack_id_row_view(v, &b) != SITU_OK)
				return unreadable(c);
			*pack_id = fzn_stickers_local_pack_id_row_id_get(b);
			return FZN_RPC_OK;
		}
	}
	char arg[8 + 64 + 1];
	const char *rest = NULL;
	size_t rest_len = 0;
	rc = fzn_rpc_node(c, "get", arg, (size_t)snprintf(arg, sizeof arg, "sticker %s", hex), &rest,
	                   &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	/* An id is the art's hash, twenty digits about half the time. */
	return node_u64(rest, rest_len, pack_id) ? FZN_RPC_OK : unreadable(c);
}

/* A PACK FROM A FILE IN BINARY FIRST, sec 1308: `put`, answered by the
 * kept row; the verb on a node reading none. */
static int sticker_put(fzn_rpc_t *c, const char *path, size_t path_len, uint8_t root[32], int *host_only) {
	char full[FZN_REQUEST_MAX];
	uint8_t req[2 + 2 + 1023];
	struct sticker_answer a;
	int text = 0;
	memset(root, 0, 32);
	if (host_only) *host_only = 0;
	if (node_abs_path(path, path_len, full, sizeof full) && strlen(full) <= 1023) {
		const size_t n = strlen(full);
		req[0] = FZN_CMD_STICKERS;
		req[1] = FZN_STICKERS_LOCAL_OP_PUT;
		req[2] = (uint8_t)(n >> 8);
		req[3] = (uint8_t)n;
		memcpy(req + 4, full, n);
		memset(&a, 0, sizeof a);
		const int rc = sticker_binary(c, req, 4 + n, &a, &text);
		if (!text) {
			if (rc != FZN_RPC_OK) return rc;
			if (!a.kept) return unreadable(c);
			memcpy(root, a.root, 32);
			if (host_only) *host_only = !a.estate;
			return FZN_RPC_OK;
		}
	}
	return node_sticker_put(c, path, path_len, root, host_only);
}

int fzn_rpc_sticker_file_keep(fzn_rpc_t *c, const char *path, size_t path_len, uint8_t root[32],
                               int *host_only) {
	/* `put sticker PATH`, which takes a built pack as well as a spec (fuzznet
	 * sec 1278): put under a key from its own bytes, so the same pack kept on
	 * two nodes is one blob, and a pack of an older version built again as
	 * the current one. It was put as any file is, under a fresh key. */
	return sticker_put(c, path, path_len, root, host_only);
}

/* A STICKER ASKED IN BINARY, sec 1304: the pack (64 or 144 hex) and id as
 * node/stickers_local.situ's sticker_ask, 81 bytes, into `out`; 1, or 0 for
 * a pack that is not one. */
static int sticker_ask_bytes(const char *pack, size_t pack_len, uint64_t id, uint8_t out[81]) {
	uint8_t raw[72];
	memset(out, 0, 81);
	if (!node_pack_ok(pack, pack_len)) return 0;
	for (size_t i = 0; i < pack_len / 2; i++) {
		const int hi = hex_nibble(pack[2 * i]), lo = hex_nibble(pack[2 * i + 1]);
		if (hi < 0 || lo < 0) return 0;
		raw[i] = (uint8_t)(hi << 4 | lo);
	}
	out[0] = (uint8_t)(pack_len == 144 ? 1 : 0);
	memcpy(out + 1, raw, 32);
	if (pack_len == 144) memcpy(out + 33, raw + 32, 40);
	for (int k = 0; k < 8; k++) out[73 + k] = (uint8_t)(id >> (56 - 8 * k));
	return 1;
}

/* A STICKER READ IN BINARY: the referenced or drawn row, then a STATUS. */
struct sticker_read_answer {
	char *text;
	size_t cap, *text_len;
	uint8_t format;
	uint16_t width, height;
	uint64_t bytes;
	int rows, bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void sticker_read_each(void *ctx, const uint8_t *msg, size_t len) {
	struct sticker_read_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->rows || a->status_seen || len > UINT32_MAX ||
	    fzn_stickers_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK ||
	    fzn_stickers_local_message_validate(v) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (fzn_stickers_local_message_op_get(v) == FZN_STICKERS_LOCAL_OP_REFERENCED && a->text &&
	    fzn_stickers_local_message_body_referenced_view(v, &b) == SITU_OK) {
		const size_t n = fzn_stickers_local_referenced_row_ref_len_get(b);
		if (n >= a->cap) {
			a->bad = 1;
			return;
		}
		memcpy(a->text, fzn_stickers_local_referenced_row_ref_ptr(b), n);
		a->text[n] = '\0';
		*a->text_len = n;
		a->rows = 1;
		return;
	}
	if (fzn_stickers_local_message_op_get(v) == FZN_STICKERS_LOCAL_OP_DRAWN && !a->text &&
	    fzn_stickers_local_message_body_drawn_view(v, &b) == SITU_OK) {
		a->format = fzn_stickers_local_drawn_row_format_get(b);
		a->width = fzn_stickers_local_drawn_row_width_get(b);
		a->height = fzn_stickers_local_drawn_row_height_get(b);
		a->bytes = fzn_stickers_local_drawn_row_bytes_get(b);
		a->rows = 1;
		return;
	}
	a->bad = 1;
}

static int sticker_read_binary(fzn_rpc_t *c, const uint8_t *req, size_t req_len, struct sticker_read_answer *a,
                               int *text) {
	const int rc = fzn_rpc_binary(c, req, req_len, sticker_read_each, a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a->bad || !a->status_seen) return unreadable(c);
	if (a->code != FZN_STATUS_OK)
		return fail(c, a->code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a->why[0] ? a->why : "the node refused it");
	return a->rows ? FZN_RPC_OK : unreadable(c);
}

/* THE REFERENCE IN BINARY FIRST, the verb on a node reading none. */
static int sticker_reference(fzn_rpc_t *c, const char *pack, size_t pack_len, uint64_t id, const char *words,
                             size_t words_len, char *text, size_t cap, size_t *text_len) {
	uint8_t req[2 + 81 + 1 + FZN_STICKER_TEXT_MAX];
	struct sticker_read_answer a;
	int bin = 0;
	*text_len = 0;
	if (cap) text[0] = '\0';
	if (words_len > FZN_STICKER_TEXT_MAX || !cap || !sticker_ask_bytes(pack, pack_len, id, req + 2))
		return node_sticker_reference(c, pack, pack_len, id, words, words_len, text, cap, text_len);
	req[0] = FZN_CMD_STICKERS;
	req[1] = FZN_STICKERS_LOCAL_OP_REFERENCE;
	req[83] = (uint8_t)words_len;
	if (words_len) memcpy(req + 84, words, words_len);
	memset(&a, 0, sizeof a);
	a.text = text;
	a.cap = cap;
	a.text_len = text_len;
	const int rc = sticker_read_binary(c, req, 84 + words_len, &a, &bin);
	if (bin) return node_sticker_reference(c, pack, pack_len, id, words, words_len, text, cap, text_len);
	return rc;
}

/* A RENDITION OR SOUND WRITTEN, IN BINARY FIRST: `role` 1 to 4, or 5 the
 * sound. 1 with `*text` set when the node reads no binary, so the caller
 * asks the verb. */
static int sticker_art_binary(fzn_rpc_t *c, const char *pack, size_t pack_len, uint64_t id, uint8_t role,
                              const char *path, size_t path_len, struct sticker_read_answer *a, int *text) {
	uint8_t req[2 + 81 + 1 + 2 + FZN_REQUEST_MAX];
	char full[FZN_REQUEST_MAX];
	*text = 0;
	memset(a, 0, sizeof *a);
	if (!sticker_ask_bytes(pack, pack_len, id, req + 2) || !node_abs_path(path, path_len, full, sizeof full) ||
	    strlen(full) > 1023) {
		*text = 1;
		return FZN_RPC_OK;
	}
	const size_t n = strlen(full);
	req[0] = FZN_CMD_STICKERS;
	req[1] = FZN_STICKERS_LOCAL_OP_ART;
	req[83] = role;
	req[84] = (uint8_t)(n >> 8);
	req[85] = (uint8_t)n;
	memcpy(req + 86, full, n);
	return sticker_read_binary(c, req, 86 + n, a, text);
}

int fzn_rpc_sticker_reference(fzn_rpc_t *c, const char *pack, size_t pack_len, uint64_t id,
                               char *text, size_t cap, size_t *text_len) {
	return sticker_reference(c, pack, pack_len, id, NULL, 0, text, cap, text_len);
}

int fzn_rpc_sticker_reference_words(fzn_rpc_t *c, const char *pack, size_t pack_len, uint64_t id,
                                     const char *words, size_t words_len, char *text, size_t cap,
                                     size_t *text_len) {
	return sticker_reference(c, pack, pack_len, id, words, words_len, text, cap, text_len);
}

int fzn_rpc_sticker_sound(fzn_rpc_t *c, const char *pack, size_t pack_len, uint64_t id, const char *path,
                          size_t path_len, uint64_t *bytes) {
	{
		struct sticker_read_answer a;
		int bin = 0;
		*bytes = 0;
		const int rc = sticker_art_binary(c, pack, pack_len, id, 5, path, path_len, &a, &bin);
		if (!bin) {
			if (rc == FZN_RPC_OK) *bytes = a.bytes;
			return rc;
		}
	}
	char full[FZN_REQUEST_MAX], arg[FZN_REQUEST_MAX];
	const char *rest = NULL;
	size_t rest_len = 0;
	uint64_t n = 0;
	*bytes = 0;
	if (!node_pack_ok(pack, pack_len))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "a pack is its root or its whole reference, as hex");
	if (!node_abs_path(path, path_len, full, sizeof full)) return encode_failed(c);
	const int arg_len =
	        snprintf(arg, sizeof arg, "sticker %.*s %" PRIu64 " sound %s", (int)pack_len, pack, id, full);
	if (arg_len < 0 || (size_t)arg_len > FZN_REQUEST_MAX - 5u) return encode_failed(c);
	const int rc = fzn_rpc_node(c, "get", arg, (size_t)arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_u64(rest, rest_len, &n)) return unreadable(c);
	*bytes = n;
	return FZN_RPC_OK;
}

int fzn_rpc_sticker_draw(fzn_rpc_t *c, const char *pack, size_t pack_len, uint64_t id,
                          uint8_t role, const char *path, size_t path_len,
                          fzn_rpc_node_sticker_drawn_t *out) {
	struct sticker_read_answer a;
	int bin = 0;
	memset(out, 0, sizeof(*out));
	if (role >= 1 && role <= 4) {
		const int rc = sticker_art_binary(c, pack, pack_len, id, role, path, path_len, &a, &bin);
		if (!bin) {
			if (rc == FZN_RPC_OK) {
				out->format = a.format;
				out->width = a.width;
				out->height = a.height;
			}
			return rc;
		}
	}
	return node_sticker_draw(c, pack, pack_len, id, role, path, path_len, out);
}

int fzn_rpc_sticker_keep(fzn_rpc_t *c, const char *ref, size_t ref_len, uint8_t root[32],
                          int *host_only) {
	memset(root, 0, 32);
	if (host_only) *host_only = 0;
	if (ref_len != 144 || !node_pack_ok(ref, ref_len))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "a pack is kept by its whole reference, as hex");
	/* IN BINARY FIRST, sec 1248: root, key and length. */
	{
		uint8_t req[2 + 72];
		struct sticker_answer a;
		int text = 0;
		req[0] = FZN_CMD_STICKERS;
		req[1] = FZN_STICKERS_LOCAL_OP_KEEP;
		char hex[145];
		memcpy(hex, ref, 144);
		hex[144] = '\0';
		if (fzn_hex_decode(hex, req + 2, 72) == 0) {
			memset(&a, 0, sizeof a);
			const int brc = sticker_binary(c, req, sizeof req, &a, &text);
			if (!text) {
				if (brc != FZN_RPC_OK) return brc;
				if (!a.kept) return unreadable(c);
				memcpy(root, a.root, 32);
				if (host_only) *host_only = !a.estate;
				return FZN_RPC_OK;
			}
		}
	}
	char arg[8 + 144 + 1];
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "add", arg,
	                             (size_t)snprintf(arg, sizeof arg, "sticker %.*s", (int)ref_len, ref),
	                             &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	/* `ok ROOT`, or `ok ROOT host`, as put answers. */
	const int host = rest_len == 69 && memcmp(rest + 64, " host", 5) == 0;
	if ((rest_len != 64 && !host) || !node_key(rest, 64, root)) return unreadable(c);
	if (host_only) *host_only = host;
	return FZN_RPC_OK;
}

int fzn_rpc_sticker_put(fzn_rpc_t *c, const char *spec_path, size_t spec_path_len,
                         uint8_t root[32], int *host_only) {
	return sticker_put(c, spec_path, spec_path_len, root, host_only);
}

int fzn_rpc_sticker_ref_read(const char *text, size_t text_len, fzn_sticker_ref_t *out,
                         uint64_t *length) {
	*length = 0;
	/* Fuzznet's parser alone (its sticker/pack.c, sec 680): it reads the
	 * `fzn:` form a node writes and the older `fzp:` one, as length 0. This
	 * tried the tree's own `fzp:` parser first until 2026-11-09. */
	fzn_sticker_ref_t ref;
	if (!fzn_sticker_ref_parse(text, text_len, &ref) || ref.description_len >= sizeof out->description)
		return FZN_RPC_ERR_MALFORMED;
	memset(out, 0, sizeof(*out));
	memcpy(out->root, ref.root, sizeof out->root);
	memcpy(out->key, ref.key, sizeof out->key);
	out->id = ref.id;
	memcpy(out->description, ref.description, ref.description_len);
	out->description_len = ref.description_len;
	/* The sender's words (fuzznet sec 830). Dropped here before, so on a
	 * node a message sticker's words reached the receiver's inbox and
	 * neither client showed them. */
	if (ref.text_len >= sizeof out->text) return FZN_RPC_ERR_MALFORMED;
	memcpy(out->text, ref.text, ref.text_len);
	out->text_len = ref.text_len;
	*length = ref.length;
	return FZN_RPC_OK;
}

void fzn_rpc_sticker_pack_word(const fzn_sticker_ref_t *ref, uint64_t length, char out[145]) {
	fzn_hex_encode(ref->root, 32, out);
	fzn_hex_encode(ref->key, 32, out + 64);
	uint8_t be[8];
	for (int i = 0; i < 8; i++) be[i] = (uint8_t)(length >> (56 - 8 * i));
	fzn_hex_encode(be, 8, out + 128);
}

int fzn_rpc_sticker_manifest(fzn_rpc_t *c, const char *pack, size_t pack_len,
                              fzn_sticker_manifest_t *out) {
	fzn_rpc_sticker_manifest_init(out, NULL, 0);
	static fzn_rpc_node_sticker_items_resp_t items;
	const int rc = fzn_rpc_sticker_items(c, pack, pack_len, &items);
	if (rc != FZN_RPC_OK) return rc;
	/* Allocated to fit, as client/sticker_read.h's readers are: released
	 * with fzn_rpc_sticker_manifest_release. */
	fzn_sticker_entry_t *entries = calloc(items.count ? items.count : 1, sizeof(*entries));
	if (!entries) return fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "no room for that pack's stickers");
	fzn_rpc_sticker_manifest_init(out, entries, items.count);
	for (size_t i = 0; i < items.count; i++) {
		fzn_sticker_entry_t *e = &out->entries[out->count++];
		e->id = items.entries[i].id;
		e->type = items.entries[i].type;
		e->flags = items.entries[i].flags;
		e->text_limit = items.entries[i].text_limit;
		/* The box and its paint (fuzznet sec 864), so the words are drawn
		 * on the art on a node too; the main rendition's size stands as a
		 * rendition with no path, which is what the box is scaled by. */
		e->text_x = items.entries[i].text_x;
		e->text_y = items.entries[i].text_y;
		e->text_w = items.entries[i].text_w;
		e->text_h = items.entries[i].text_h;
		e->text_fill = items.entries[i].text_fill;
		e->text_ink = items.entries[i].text_ink;
		e->text_turn = items.entries[i].text_turn;
		if (items.entries[i].main_w && items.entries[i].main_h) {
			e->renditions[0].role = FZN_STICKER_MAIN;
			e->renditions[0].width = items.entries[i].main_w;
			e->renditions[0].height = items.entries[i].main_h;
			e->rendition_count = 1;
		}
		const size_t n = items.entries[i].description_len < FZN_STICKER_DESC_MAX
		                     ? items.entries[i].description_len
		                     : FZN_STICKER_DESC_MAX;
		memcpy(e->description, items.entries[i].description, n);
		e->description_len = n;
	}
	return FZN_RPC_OK;
}

int fzn_rpc_sticker_art(fzn_rpc_t *c, const char *pack, size_t pack_len, uint64_t id,
                         uint8_t role, size_t max, uint8_t **art, size_t *art_len,
                         uint8_t *format) {
	*art = NULL;
	*art_len = 0;
	*format = 0;
	/* The node writes only a NEW file, so a fresh name inside a directory
	 * made for it rather than a mkstemp file, which already exists. */
	char dir[NODE_STAGE_MAX], path[NODE_STAGE_MAX + 8];
	int made = 0;
	for (int attempt = 0; attempt < 3 && !made; attempt++)
		made = node_stage_path(c, attempt, "art", dir) && fzn_rpc_mkdtemp(dir);
	if (!made) return node_unasked(c, FZN_RPC_ERR_STORAGE_IO, "could not make a place for the art");
	snprintf(path, sizeof path, "%s/art", dir);
	fzn_rpc_node_sticker_drawn_t drawn;
	int rc = fzn_rpc_sticker_draw(c, pack, pack_len, id, role, path, strlen(path), &drawn);
	if (rc == FZN_RPC_OK) {
		FILE *f = fopen(path, "rb");
		struct stat st;
		if (!f || fstat(fileno(f), &st) != 0 || st.st_size <= 0 || (uint64_t)st.st_size > max) {
			rc = fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "the art is empty, or larger than this client holds");
		} else if (!(*art = malloc((size_t)st.st_size))) {
			rc = fail(c, FZN_RPC_ERR_STORAGE_IO, "out of memory reading the art");
		} else if (fread(*art, 1, (size_t)st.st_size, f) != (size_t)st.st_size) {
			free(*art);
			*art = NULL;
			rc = fail(c, FZN_RPC_ERR_STORAGE_IO, "the art written was short");
		} else {
			*art_len = (size_t)st.st_size;
			*format = drawn.format;
		}
		if (f) fclose(f);
	}
	/* Read once and gone: art left in a temporary directory is chat content
	 * outside the store that is meant to hold it. */
	unlink(path);
	rmdir(dir);
	return rc;
}

void fzn_rpc_sticker_packs_release(fzn_rpc_sticker_packs_t *p) {
	free(p->entries);
	p->entries = NULL;
	p->count = 0;
}

/* THE CLOCKS IN BINARY, sec 1184: a row a peer, then a STATUS. */
struct clocks_answer {
	fzn_rpc_clock_list_t *out;
	size_t cap;
	int bad, status_seen, no_room;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void clocks_each(void *ctx, const uint8_t *msg, size_t len) {
	struct clocks_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad || a->no_room) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_time_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_time_local_message_validate(v) != SITU_OK
	    || fzn_time_local_message_op_get(v) != FZN_TIME_LOCAL_OP_CLOCK_ROW
	    || fzn_time_local_message_body_clock_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (a->out->count == a->cap) {
		const size_t grown = a->cap ? a->cap * 2 : 8;
		fzn_rpc_clock_row_t *more = realloc(a->out->rows, grown * sizeof(*more));
		if (!more) {
			a->no_room = 1;
			return;
		}
		a->out->rows = more;
		a->cap = grown;
	}
	fzn_rpc_clock_row_t *row = &a->out->rows[a->out->count++];
	memset(row, 0, sizeof *row);
	memcpy(row->key, fzn_time_local_clock_row_key_ptr(b), 32);
	row->ahead = fzn_time_local_clock_row_ahead_get(b);
	row->seconds = fzn_time_local_clock_row_seconds_get(b);
	row->at = fzn_time_local_clock_row_at_get(b);
}

static int clock_list_text(fzn_rpc_t *c, fzn_rpc_clock_list_t *out);

int fzn_rpc_clock_list(fzn_rpc_t *c, fzn_rpc_clock_list_t *out) {
	static const uint8_t ask[] = { FZN_CMD_TIME, FZN_TIME_LOCAL_OP_CLOCKS };
	struct clocks_answer a;
	int text = 0;
	out->rows = NULL;
	out->count = 0;
	memset(&a, 0, sizeof a);
	a.out = out;
	const int rc = fzn_rpc_binary(c, ask, sizeof ask, clocks_each, &a, &text);
	if (text) {
		fzn_rpc_clock_list_release(out);
		return clock_list_text(c, out);
	}
	if (rc != FZN_RPC_OK) return rc;
	if (a.no_room) return fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "no room for the clock list");
	if (a.bad || !a.status_seen) return unreadable(c); /* the clocks cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	return FZN_RPC_OK;
}

/* `list clock [FROM]`: `ok TOTAL FROM KEY,DIR,SECONDS,AT ...`, read in pages
 * from FROM plus what came back until TOTAL, as `list contact` is. */
static int clock_list_text(fzn_rpc_t *c, fzn_rpc_clock_list_t *out) {
	out->rows = NULL;
	out->count = 0;
	size_t cap = 0;
	for (unsigned page = 0; page < 1u << 16; page++) {
		char arg[32];
		const int arg_len = snprintf(arg, sizeof arg, "clock %zu", out->count);
		const char *rest = NULL;
		size_t rest_len = 0;
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		size_t at = 0, total = 0, start = 0, listed = 0;
		if (!node_number(rest, rest_len, &at, &total) || !node_number(rest, rest_len, &at, &start) ||
		    start != out->count)
			return unreadable(c);
		while (at < rest_len) {
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			const char *q = rest + at, *stop = rest + end, *f, *dir;
			size_t f_len, dir_len;
			at = end < rest_len ? end + 1 : end;
			fzn_rpc_clock_row_t row;
			memset(&row, 0, sizeof row);
			if (!node_field(&q, stop, &f, &f_len) || !node_key(f, f_len, row.key) ||
			    !node_field(&q, stop, &dir, &dir_len) || !node_field(&q, stop, &f, &f_len) ||
			    !node_u64(f, f_len, &row.seconds) || !node_field(&q, stop, &f, &f_len) ||
			    !node_u64(f, f_len, &row.at))
				return unreadable(c);
			if (dir_len == 6 && memcmp(dir, "behind", 6) == 0)
				row.ahead = 0;
			else if (dir_len == 5 && memcmp(dir, "ahead", 5) == 0)
				row.ahead = 1;
			else
				return unreadable(c);
			if (out->count == cap) {
				const size_t grown = cap ? cap * 2 : 8;
				fzn_rpc_clock_row_t *more = realloc(out->rows, grown * sizeof(*more));
				if (!more) return fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "no room for the clock list");
				out->rows = more;
				cap = grown;
			}
			out->rows[out->count++] = row;
			listed++;
		}
		if (!listed || out->count >= total) return FZN_RPC_OK;
	}
	return unreadable(c);
}

static int clock_estate_row(void *ctx, unsigned op, situ_view_t v) {
	fzn_rpc_clock_estate_t *out = ctx;
	situ_view_t b;
	if (op != FZN_TIME_LOCAL_OP_ESTATE_ROW || fzn_time_local_message_body_estate_row_view(v, &b) != SITU_OK) return 0;
	const uint64_t off = fzn_time_local_estate_row_offset_ms_get(b);
	const unsigned st = fzn_time_local_estate_row_state_get(b);
	if (off > (uint64_t)INT64_MAX) return 0;
	out->offset_ms = fzn_time_local_estate_row_behind_get(b) ? -(int64_t)off : (int64_t)off;
	out->devices = fzn_time_local_estate_row_devices_get(b);
	out->state = st == 0 ? FZN_RPC_CLOCK_RIGHT : st == 1 ? FZN_RPC_CLOCK_WRONG : FZN_RPC_CLOCK_UNSURE;
	return 1;
}

struct clock_answer {
	fzn_rpc_clock_estate_t *out;
	int got, bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void clock_estate_each(void *ctx, const uint8_t *msg, size_t len) {
	struct clock_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || a->got || len > UINT32_MAX || fzn_time_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_time_local_message_validate(v) != SITU_OK
	    || !clock_estate_row(a->out, fzn_time_local_message_op_get(v), v)) {
		a->bad = 1;
		return;
	}
	a->got = 1;
}

int fzn_rpc_clock_get(fzn_rpc_t *c, fzn_rpc_clock_estate_t *out) {
	memset(out, 0, sizeof(*out));
	out->state = FZN_RPC_CLOCK_UNSURE;
	/* IN BINARY FIRST, sec 1955. */
	{
		static const uint8_t req[] = { FZN_CMD_TIME, FZN_TIME_LOCAL_OP_CLOCK };
		struct clock_answer a;
		int text = 0;
		memset(&a, 0, sizeof a);
		a.out = out;
		const int rc = fzn_rpc_binary(c, req, sizeof req, clock_estate_each, &a, &text);
		if (!text) {
			if (rc != FZN_RPC_OK) return rc;
			if (a.bad || !a.status_seen) return unreadable(c); /* the clock cut short */
			if (a.code != FZN_STATUS_OK)
				return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
				            a.why[0] ? a.why : "the node refused it");
			return a.got ? FZN_RPC_OK : unreadable(c);
		}
		memset(out, 0, sizeof(*out));
		out->state = FZN_RPC_CLOCK_UNSURE;
	}
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "get", "clock", 5, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	/* OFFSET_MS DEVICES STATE, the offset signed. */
	size_t at = 0, devices = 0, magnitude = 0;
	const int negative = rest_len > 0 && rest[0] == '-';
	if (negative) at = 1;
	if (!node_number(rest, rest_len, &at, &magnitude) || !node_number(rest, rest_len, &at, &devices) ||
	    devices > UINT32_MAX)
		return unreadable(c);
	const char *word = rest + at;
	const size_t word_len = rest_len - at;
	if (word_len == 5 && memcmp(word, "right", 5) == 0)
		out->state = FZN_RPC_CLOCK_RIGHT;
	else if (word_len == 5 && memcmp(word, "wrong", 5) == 0)
		out->state = FZN_RPC_CLOCK_WRONG;
	else if (word_len == 6 && memcmp(word, "unsure", 6) == 0)
		out->state = FZN_RPC_CLOCK_UNSURE;
	else
		return unreadable(c);
	out->offset_ms = negative ? -(int64_t)magnitude : (int64_t)magnitude;
	out->devices = (uint32_t)devices;
	return FZN_RPC_OK;
}

/* `wait_ms` the longest the node may take to answer, 0 for as long as it
 * takes. */
static int node_ask_waiting(fzn_rpc_t *c, const char *verb, const char *arg, size_t arg_len, const char **rest,
                            size_t *rest_len, unsigned wait_ms);

#define FZN_RPC_BACKUP_WAIT_S 3600u
static int backup_ask(fzn_rpc_t *c, const char *what, const char *path, size_t path_len, const char *pass,
                      size_t pass_len, const char **rest, size_t *rest_len) {
	char arg[FZN_REQUEST_MAX - 8];
	size_t at = (size_t)snprintf(arg, sizeof arg, "%s ", what), wrote = 0;
	if (!path_len || fzn_escape((const uint8_t *)path, path_len, arg + at, sizeof arg - at - 1, &wrote) != path_len)
		return encode_failed(c);
	at += wrote;
	arg[at++] = ' ';
	if (!pass_len || fzn_escape((const uint8_t *)pass, pass_len, arg + at, sizeof arg - at, &wrote) != pass_len)
		return encode_failed(c);
	/* AS LONG AS IT TAKES, to an hour: a host with gigabytes takes minutes,
	 * and a call that gave up at ten seconds told a person it had failed
	 * while the node went on and made it (fuzzypickles' T2027Z). The node
	 * answers once the file is whole, or why not. */
	FZN_RPC_LOG(c, FZN_ENTRY_INFO, "a backup's `%s` asked, waiting up to %u s for it", what, FZN_RPC_BACKUP_WAIT_S);
	return node_ask_waiting(c, "put", arg, at + wrote, rest, rest_len, FZN_RPC_BACKUP_WAIT_S * 1000u);
}

int fzn_rpc_backup_make(fzn_rpc_t *c, const char *path, size_t path_len, const char *pass, size_t pass_len,
                        size_t *files, uint64_t *bytes) {
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, held = 0;
	*files = 0;
	*bytes = 0;
	const int rc = backup_ask(c, "backup-file", path, path_len, pass, pass_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_number(rest, rest_len, &at, files) || !node_number(rest, rest_len, &at, &held)) return unreadable(c);
	*bytes = held;
	return FZN_RPC_OK;
}

int fzn_rpc_backup_restore(fzn_rpc_t *c, const char *path, size_t path_len, const char *pass, size_t pass_len) {
	const char *rest = NULL;
	size_t rest_len = 0;
	return backup_ask(c, "restore", path, path_len, pass, pass_len, &rest, &rest_len);
}

int fzn_rpc_backup_not_kept(fzn_rpc_t *c) {
	const char *rest = NULL;
	size_t rest_len = 0;
	{
		uint32_t none = 0;
		int text = 0;
		const int brc = moved_more_ask(c, (uint8_t)FZN_CMD_SETTINGS, SITU_OK, NULL, &none,
		                               fzn_settings_local_message_build_backup_not_kept, &text);
		if (!text) return brc;
	}
	return fzn_rpc_node(c, "remove", "backup", 6, &rest, &rest_len);
}

int fzn_rpc_backup_when(fzn_rpc_t *c, uint64_t *when) {
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, s = 0;
	*when = 0;
	/* IN BINARY FIRST, 2026-12-23 (fuzznet sec 1979): a row, 0 for never. */
	{
		uint32_t none = 0;
		int text = 0;
		situ_msg_t m;
		situ_view_t v, b;
		const int brc = moved_more_ask(c, (uint8_t)FZN_CMD_SETTINGS, SITU_OK, NULL, &none,
		                               fzn_settings_local_message_build_backup_when, &text);
		if (!text) {
			if (brc != FZN_RPC_OK) return brc;
			if (moved.n != 1 || !moved_row(0, fzn_settings_local_message_view, fzn_settings_local_message_validate, &m, &v)
			    || fzn_settings_local_message_op_get(v) != FZN_SETTINGS_LOCAL_OP_BACKUP_ROW
			    || fzn_settings_local_message_body_backup_row_view(v, &b) != SITU_OK)
				return unreadable(c);
			*when = fzn_settings_local_backup_row_when_get(b);
			return FZN_RPC_OK;
		}
	}
	const int rc = fzn_rpc_node(c, "get", "backup", 6, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len == 5 && !memcmp(rest, "never", 5)) return FZN_RPC_OK;
	if (!node_number(rest, rest_len, &at, &s)) return unreadable(c);
	*when = s;
	return FZN_RPC_OK;
}

static int spare_make_text(fzn_rpc_t *c, char *text, size_t cap, char key[65]) {
	const char *rest = NULL;
	size_t rest_len = 0;
	if (cap) text[0] = '\0';
	key[0] = '\0';
	if (cap <= FZN_RPC_SPARE_TEXT) return encode_failed(c);
	const int rc = fzn_rpc_node(c, "add", "spare", 5, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len != FZN_RPC_SPARE_TEXT + 1 + 64 || memcmp(rest, "FZS1:", 5) != 0 || rest[FZN_RPC_SPARE_TEXT] != ' ')
		return unreadable(c);
	memcpy(text, rest, FZN_RPC_SPARE_TEXT);
	text[FZN_RPC_SPARE_TEXT] = '\0';
	memcpy(key, rest + FZN_RPC_SPARE_TEXT + 1, 64);
	key[64] = '\0';
	return FZN_RPC_OK;
}

static int spare_list_text(fzn_rpc_t *c, fzn_rpc_spare_t *rows, size_t cap, size_t *count) {
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, total = 0;
	*count = 0;
	const int rc = fzn_rpc_node(c, "list", "spare", 5, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_number(rest, rest_len, &at, &total)) return unreadable(c);
	for (size_t i = 0; i < total; i++) {
		size_t made = 0;
		while (at < rest_len && rest[at] == ' ') at++;
		if (rest_len - at < 66 || rest[at + 64] != ',') return unreadable(c);
		if (i < cap) {
			memcpy(rows[i].key, rest + at, 64);
			rows[i].key[64] = '\0';
		}
		at += 65;
		while (at < rest_len && rest[at] >= '0' && rest[at] <= '9') made = made * 10 + (size_t)(rest[at++] - '0');
		if (i < cap) rows[i].made_s = made;
	}
	*count = total;
	return FZN_RPC_OK;
}

static int spare_use_text(fzn_rpc_t *c, const char *text, size_t text_len, uint64_t *seconds) {
	char arg[FZN_REQUEST_MAX / 2];
	const char *rest = NULL;
	size_t rest_len = 0, at = 65, s = 0, n = 6;
	*seconds = 0;
	memcpy(arg, "spare ", 6);
	/* ITS SPACES LEFT OUT here, a line's end among them, which no request may hold. */
	for (size_t i = 0; i < text_len; i++) {
		if (text[i] == ' ' || text[i] == '\n' || text[i] == '\r' || text[i] == '\t') continue;
		if (n == sizeof arg) return encode_failed(c);
		arg[n++] = text[i];
	}
	const int rc = fzn_rpc_node(c, "put", arg, n, &rest, &rest_len);
	fzn_wipe(arg, sizeof arg);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len < 66 || rest[64] != ' ' || !node_number(rest, rest_len, &at, &s)) return unreadable(c);
	*seconds = s;
	return FZN_RPC_OK;
}

static int spare_away_text(fzn_rpc_t *c) { return node_ack(c, "remove", "spare", 5); }

static int spare_held_text(fzn_rpc_t *c, uint64_t *seconds, int *rc) {
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, s = 0;
	*seconds = 0;
	*rc = fzn_rpc_node(c, "get", "spare", 5, &rest, &rest_len);
	if (*rc != FZN_RPC_OK) return -1;
	if (rest_len >= 4 && !memcmp(rest, "none", 4)) return 0;
	if (rest_len < 5 || memcmp(rest, "held ", 5) != 0) {
		*rc = unreadable(c);
		return -1;
	}
	at = 5;
	if (!node_number(rest, rest_len, &at, &s)) {
		*rc = unreadable(c);
		return -1;
	}
	*seconds = (uint64_t)s;
	return 1;
}

static int halted_text(fzn_rpc_t *c, int *halted, char by[65]) {
	const char *rest = NULL;
	size_t rest_len = 0;
	*halted = 0;
	by[0] = '\0';
	const int rc = fzn_rpc_node(c, "get", "halt", 4, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len == 4 && !memcmp(rest, "none", 4)) return FZN_RPC_OK;
	if (rest_len != 7 + 64 || memcmp(rest, "halted ", 7) != 0) return unreadable(c);
	memcpy(by, rest + 7, 64);
	by[64] = '\0';
	*halted = 1;
	return FZN_RPC_OK;
}

static int secret_make_text(fzn_rpc_t *c, char words[FZN_RPC_SECRET_WORDS], unsigned long *steps) {
	const char *rest = NULL;
	size_t rest_len = 0, at = 18, n = 0;
	words[0] = '\0';
	const int rc = fzn_rpc_node(c, "add", "secret", 6, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len < 19 || rest[17] != ' ' || !node_number(rest, rest_len, &at, &n)) return unreadable(c);
	memcpy(words, rest, 17);
	words[17] = '\0';
	*steps = (unsigned long)n;
	return FZN_RPC_OK;
}

static int secret_open_text(fzn_rpc_t *c, const char *words, size_t len, unsigned long *steps) {
	char arg[128];
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, n = 7, got = 0;
	memcpy(arg, "secret ", 7);
	/* ONE LINE: what parts the words is one space, a line's end among it. */
	for (size_t i = 0; i < len; i++) {
		const char ch = words[i] == '\n' || words[i] == '\r' || words[i] == '\t' ? ' ' : words[i];
		if (n == sizeof arg) return encode_failed(c);
		if (ch == ' ' && arg[n - 1] == ' ') continue;
		arg[n++] = ch;
	}
	while (n > 7 && arg[n - 1] == ' ') n--;
	const int rc = fzn_rpc_node(c, "put", arg, n, &rest, &rest_len);
	fzn_wipe(arg, sizeof arg);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_number(rest, rest_len, &at, &got)) return unreadable(c);
	*steps = (unsigned long)got;
	return FZN_RPC_OK;
}

static int secret_state_text(fzn_rpc_t *c, fzn_rpc_secret_t *out) {
	static const char *const WORDS[] = {"none", "making", "opening", "made", "opened", "wrong", "failed"};
	const char *rest = NULL;
	size_t rest_len = 0, at, a = 0, b = 0, w;
	memset(out, 0, sizeof *out);
	const int rc = fzn_rpc_node(c, "get", "secret", 6, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	for (w = 0; w < 7; w++)
		if (rest_len >= strlen(WORDS[w]) && !memcmp(rest, WORDS[w], strlen(WORDS[w]))
		    && (rest_len == strlen(WORDS[w]) || rest[strlen(WORDS[w])] == ' '))
			break;
	if (w == 7) return unreadable(c);
	out->state = (int)w;
	at = strlen(WORDS[w]) + 1;
	if (w == FZN_RPC_SECRET_MAKING || w == FZN_RPC_SECRET_OPENING) {
		if (!node_number(rest, rest_len, &at, &a) || !node_number(rest, rest_len, &at, &b)) return unreadable(c);
		out->done = (unsigned long)a;
		out->steps = (unsigned long)b;
	} else if (w == FZN_RPC_SECRET_MADE || w == FZN_RPC_SECRET_OPENED) {
		if (rest_len != at + 64) return unreadable(c);
		memcpy(out->key, rest + at, 64);
	}
	return FZN_RPC_OK;
}

static int secret_stop_text(fzn_rpc_t *c) { return node_ack(c, "remove", "secret", 6); }

static int trusted_k_text(fzn_rpc_t *c, unsigned *k, size_t *members, unsigned *offered, unsigned *fewer) {
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, a = 0, b = 0, d = 0, e = 0;
	const int rc = fzn_rpc_node(c, "get", "trusted-k", 9, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_number(rest, rest_len, &at, &a) || !node_number(rest, rest_len, &at, &b) || !node_number(rest, rest_len, &at, &d)
	    || a > 255 || d > 255)
		return unreadable(c);
	if (!node_number(rest, rest_len, &at, &e) || e > 255)
		e = d;
	*k = (unsigned)a;
	*members = b;
	*offered = (unsigned)d;
	if (fewer)
		*fewer = (unsigned)e;
	return FZN_RPC_OK;
}

static int fallback_add_text(fzn_rpc_t *c, const char *host) {
	char arg[96];
	if (!host || strlen(host) != 64) return encode_failed(c);
	return node_ack(c, "add", arg, snprintf(arg, sizeof arg, "fallback %s", host));
}

static int trusted_k_set_text(fzn_rpc_t *c, unsigned k, unsigned *now) {
	char arg[32];
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, got = 0;
	if (!k || k > 255) return encode_failed(c);
	const int rc = fzn_rpc_node(c, "set", arg, (size_t)snprintf(arg, sizeof arg, "trusted-k %u", k), &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_number(rest, rest_len, &at, &got) || got > 255) return unreadable(c);
	*now = (unsigned)got;
	return FZN_RPC_OK;
}

int fzn_rpc_client_add(fzn_rpc_t *c, const char *prekey, const char *list, size_t list_len, char *card, size_t cap) {
	char arg[FZN_REQUEST_MAX - 8], line[FZN_RPC_CLIENT_LIST_MAX + 1];
	fzn_client_list_t read;
	const char *rest = NULL;
	size_t rest_len = 0;
	if (cap) card[0] = '\0';
	/* ONE LINE, as a request is: the file's lines and comments read here, and written back. */
	if (!prekey || !list || fzn_client_list_read(list, list_len, &read) || !fzn_client_list_write(&read, line, sizeof line))
		return encode_failed(c);
	const int n = snprintf(arg, sizeof arg, "client %s %s", prekey, line);
	if (n < 0 || (size_t)n >= sizeof arg || strpbrk(prekey, " \t\r\n")) return encode_failed(c);
	{
		const size_t pk_len = strlen(prekey), l_len = strlen(line);
		uint8_t req[2 + 2 + 1024 + 2 + 1024];
		struct estate_code e = { card, cap, "FZ", 0 };
		int text = 0;
		if (pk_len && l_len && pk_len <= 1024 && l_len <= 1024) {
			req[0] = FZN_CMD_MEMBERS;
			req[1] = FZN_MEMBERS_LOCAL_OP_CLIENT_ADD;
			req[2] = (uint8_t)(pk_len >> 8);
			req[3] = (uint8_t)pk_len;
			memcpy(req + 4, prekey, pk_len);
			req[4 + pk_len] = (uint8_t)(l_len >> 8);
			req[5 + pk_len] = (uint8_t)l_len;
			memcpy(req + 6 + pk_len, line, l_len);
			const int brc = estate_ask(c, req, 6 + pk_len + l_len, estate_code_row, &e, &text);
			if (!text) return estate_code_said(c, brc, &e);
		}
	}
	const int rc = fzn_rpc_node(c, "add", arg, (size_t)n, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len < 3 || rest_len >= cap || memcmp(rest, "FZ", 2) != 0) return unreadable(c);
	memcpy(card, rest, rest_len);
	card[rest_len] = '\0';
	return FZN_RPC_OK;
}

struct estate_clients {
	fzn_rpc_client_t *rows;
	size_t cap, *count;
};

static int estate_client_row(void *ctx, unsigned op, situ_view_t v) {
	struct estate_clients *e = ctx;
	situ_view_t b;
	if (op != FZN_MEMBERS_LOCAL_OP_CLIENT_ROW || fzn_members_local_message_body_client_row_view(v, &b) != SITU_OK) return 0;
	const size_t n = fzn_members_local_client_row_list_len(b);
	if (n > FZN_RPC_CLIENT_LIST_MAX) return 0;
	if (*e->count < e->cap) {
		fzn_hex_encode(fzn_members_local_client_row_key_ptr(b), 32, e->rows[*e->count].key);
		memcpy(e->rows[*e->count].list, fzn_members_local_client_row_list_ptr(b), n);
		e->rows[*e->count].list[n] = '\0';
	}
	(*e->count)++;
	return 1;
}

int fzn_rpc_client_list(fzn_rpc_t *c, fzn_rpc_client_t *rows, size_t cap, size_t *count) {
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, total = 0;
	*count = 0;
	{
		static const uint8_t req[] = { FZN_CMD_MEMBERS, FZN_MEMBERS_LOCAL_OP_CLIENTS };
		struct estate_clients e = { rows, cap, count };
		int text = 0;
		const int brc = estate_ask(c, req, sizeof req, estate_client_row, &e, &text);
		if (!text) return brc;
		*count = 0;
	}
	const int rc = fzn_rpc_node(c, "list", "client", 6, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_number(rest, rest_len, &at, &total)) return unreadable(c);
	for (size_t i = 0; i < total; i++) {
		size_t end;
		while (at < rest_len && rest[at] == ' ') at++;
		for (end = at; end < rest_len && rest[end] != ' '; end++)
			;
		if (end - at < 66 || rest[at + 64] != ',' || end - at - 65 > FZN_RPC_CLIENT_LIST_MAX) return unreadable(c);
		if (i < cap) {
			memcpy(rows[i].key, rest + at, 64);
			rows[i].key[64] = '\0';
			memcpy(rows[i].list, rest + at + 65, end - at - 65);
			rows[i].list[end - at - 65] = '\0';
			for (char *p = rows[i].list; *p; p++)
				if (*p == ',') *p = ' ';
		}
		at = end;
	}
	*count = total;
	return FZN_RPC_OK;
}

int fzn_rpc_client_remove(fzn_rpc_t *c, const char *key) {
	char arg[80];
	if (!key || strlen(key) != 64 || strpbrk(key, " \t\r\n")) return encode_failed(c);
	{
		uint8_t req[2 + 32];
		int text = 0;
		req[0] = FZN_CMD_MEMBERS;
		req[1] = FZN_MEMBERS_LOCAL_OP_CLIENT_REMOVE;
		if (fzn_hex_decode(key, req + 2, 32) == 0) {
			const int brc = estate_ask(c, req, sizeof req, NULL, NULL, &text);
			if (!text) return brc;
		}
	}
	const int n = snprintf(arg, sizeof arg, "client %s", key);
	return node_ack(c, "remove", arg, (size_t)n);
}

/* `draft PLACE ` at the front of `arg`: its length, 0 for no such place. */
static size_t draft_head(const char *place, size_t place_len, char *arg, size_t cap) {
	size_t wrote = 0;
	if (!place_len || place_len > FZN_RPC_DRAFT_PLACE_MAX) return 0;
	memcpy(arg, "draft ", 6);
	if (fzn_escape((const uint8_t *)place, place_len, arg + 6, cap - 7, &wrote) != place_len) return 0;
	return 6 + wrote;
}

/* WHAT IS TYPED, IN BINARY, 2026-12-23 (fuzznet sec 1979): a piece kept a
 * request, the first replacing what was there; a piece read a request, one
 * row each, held here whole as it may be past a moved row's room. */
#define DRAFT_SET_PIECE 512u
#define DRAFT_ROW_MAX (40u + 4096u)
struct draft_answer {
	uint8_t row[DRAFT_ROW_MAX];
	size_t row_len, rows;
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void draft_each(void *ctx, const uint8_t *msg, size_t len) {
	struct draft_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	if (a->status_seen || a->rows || len > sizeof a->row) {
		a->bad = 1;
		return;
	}
	memcpy(a->row, msg, len);
	a->row_len = len;
	a->rows = 1;
}

static int draft_binary(fzn_rpc_t *c, const uint8_t *req, uint32_t n, struct draft_answer *a, int *text) {
	memset(a, 0, sizeof *a);
	*text = 0;
	const int rc = fzn_rpc_binary(c, req, n, draft_each, a, text);
	if (rc != FZN_RPC_OK || *text) return rc;
	if (a->bad || !a->status_seen) return unreadable(c);
	if (a->code == FZN_STATUS_MALFORMED) {
		*text = 1;
		return FZN_RPC_OK;
	}
	if (a->code != FZN_STATUS_OK)
		return fail(c, a->code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED
		               : a->code == FZN_STATUS_UNSUPPORTED ? FZN_RPC_ERR_UNKNOWN_MSG_TYPE
		                                                   : FZN_RPC_ERR_STORAGE_IO,
		            a->why[0] ? a->why : "the node refused it");
	return FZN_RPC_OK;
}

static struct draft_answer drafted;

static int draft_set_binary(fzn_rpc_t *c, const char *place, size_t place_len, const char *text, size_t text_len,
                            int *by_verb) {
	size_t at = 0;
	*by_verb = 0;
	do {
		uint8_t body[2 + FZN_RPC_DRAFT_PLACE_MAX + 4 + 2 + DRAFT_SET_PIECE], req[sizeof body + 2];
		uint32_t body_len = 0, n = 0;
		const size_t piece = text_len - at < DRAFT_SET_PIECE ? text_len - at : DRAFT_SET_PIECE;
		if (fzn_messages_local_draft_set_build(body, sizeof body, (const uint8_t *)place, (uint32_t)place_len,
		                                       (uint32_t)at, (const uint8_t *)text + at, (uint32_t)piece, &body_len)
		            != SITU_OK
		    || fzn_messages_local_message_build_draft_set(req, sizeof req, (uint8_t)FZN_CMD_MESSAGES, body, body_len, &n)
		               != SITU_OK) {
			*by_verb = !at;
			return at ? encode_failed(c) : FZN_RPC_OK;
		}
		const int rc = draft_binary(c, req, n, &drafted, by_verb);
		/* A NODE THAT TOOK THE FIRST PIECE took the rest the same way. */
		if (*by_verb && at) {
			*by_verb = 0;
			return unreadable(c);
		}
		if (rc != FZN_RPC_OK || *by_verb) return rc;
		if (drafted.rows) return unreadable(c);
		at += piece;
	} while (at < text_len);
	return FZN_RPC_OK;
}

static int draft_get_binary(fzn_rpc_t *c, const char *place, size_t place_len, char *text, size_t cap,
                            size_t *text_len, int *by_verb) {
	size_t got = 0;
	*by_verb = 0;
	for (;;) {
		uint8_t body[2 + FZN_RPC_DRAFT_PLACE_MAX + 4], req[sizeof body + 2];
		uint32_t body_len = 0, n = 0;
		situ_msg_t m;
		situ_view_t v, b;
		if (fzn_messages_local_draft_get_build(body, sizeof body, (const uint8_t *)place, (uint32_t)place_len,
		                                       (uint32_t)got, &body_len)
		            != SITU_OK
		    || fzn_messages_local_message_build_draft_get(req, sizeof req, (uint8_t)FZN_CMD_MESSAGES, body, body_len, &n)
		               != SITU_OK) {
			*by_verb = !got;
			return got ? encode_failed(c) : FZN_RPC_OK;
		}
		const int rc = draft_binary(c, req, n, &drafted, by_verb);
		if (*by_verb && got) {
			*by_verb = 0;
			return unreadable(c);
		}
		if (rc != FZN_RPC_OK || *by_verb) return rc;
		situ_msg_init(&m, drafted.row, (uint32_t)drafted.row_len);
		if (!drafted.rows || fzn_messages_local_message_view(&m, 0u, (uint32_t)drafted.row_len, &v) != SITU_OK
		    || fzn_messages_local_message_validate(v) != SITU_OK
		    || fzn_messages_local_message_op_get(v) != FZN_MESSAGES_LOCAL_OP_DRAFT_ROW
		    || fzn_messages_local_message_body_draft_row_view(v, &b) != SITU_OK)
			return unreadable(c);
		if (!fzn_messages_local_draft_row_held_get(b)) return got ? unreadable(c) : FZN_RPC_OK;
		const size_t total = fzn_messages_local_draft_row_total_get(b),
		             piece = fzn_messages_local_draft_row_text_len(b);
		if (fzn_messages_local_draft_row_from_get(b) != got || total < got || piece > total - got) return unreadable(c);
		if (total > cap) return fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "what was typed is longer than there is room for");
		memcpy(text + got, fzn_messages_local_draft_row_text_ptr(b), piece);
		got += piece;
		*text_len = got;
		if (got == total) return FZN_RPC_OK;
		if (!piece) return unreadable(c);
	}
}

int fzn_rpc_draft_set(fzn_rpc_t *c, const char *place, size_t place_len, const char *text, size_t text_len) {
	char arg[FZN_REQUEST_MAX - 8];
	if (place_len && place_len <= FZN_RPC_DRAFT_PLACE_MAX) {
		int by_verb = 0;
		const int rc = draft_set_binary(c, place, place_len, text, text_len, &by_verb);
		if (!by_verb) return rc;
	}
	const size_t head = draft_head(place, place_len, arg, sizeof arg);
	const char *rest = NULL;
	size_t rest_len = 0, at = 0;
	if (!head || head + 64 > sizeof arg) return encode_failed(c);
	if (!text_len) return fzn_rpc_node(c, "remove", arg, head, &rest, &rest_len);
	do {
		size_t wrote = 0, n = head;
		n += (size_t)(at ? snprintf(arg + n, sizeof arg - n, " %zu ", at) : snprintf(arg + n, sizeof arg - n, " "));
		const size_t took = fzn_escape((const uint8_t *)text + at, text_len - at, arg + n, sizeof arg - n, &wrote);
		if (!took) return encode_failed(c);
		const int rc = fzn_rpc_node(c, at ? "add" : "set", arg, n + wrote, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		at += took;
	} while (at < text_len);
	return FZN_RPC_OK;
}

int fzn_rpc_draft_get(fzn_rpc_t *c, const char *place, size_t place_len, char *text, size_t cap,
                      size_t *text_len) {
	char arg[FZN_REQUEST_MAX - 8];
	const size_t head = draft_head(place, place_len, arg, sizeof arg);
	size_t got = 0;
	*text_len = 0;
	if (!head || head + 24 > sizeof arg) return encode_failed(c);
	{
		int by_verb = 0;
		const int rc = draft_get_binary(c, place, place_len, text, cap, text_len, &by_verb);
		if (!by_verb) {
			if (rc != FZN_RPC_OK) *text_len = 0;
			return rc;
		}
		*text_len = 0;
	}
	for (;;) {
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, when = 0, total = 0, from = 0, n = 0;
		const int arg_len = snprintf(arg + head, sizeof arg - head, " %zu", got);
		const int rc = fzn_rpc_node(c, "get", arg, head + (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (rest_len == 4 && !memcmp(rest, "none", 4)) return got ? unreadable(c) : FZN_RPC_OK;
		if (!node_number(rest, rest_len, &at, &when) || !node_number(rest, rest_len, &at, &total) ||
		    !node_number(rest, rest_len, &at, &from) || from != got || total < got)
			return unreadable(c);
		if (total > cap) return fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "what was typed is longer than there is room for");
		if (got == total) break;
		if (!fzn_unescape((const uint8_t *)rest + at, rest_len - at, (uint8_t *)text + got, total - got, &n) || !n)
			return unreadable(c);
		got += n;
		if (got == total) break;
	}
	*text_len = got;
	return FZN_RPC_OK;
}

/* `list WHAT FROM` a page at a time, `ok TOTAL FROM` and then words, each given to
 * `word`, which answers 0 for one it cannot read. */
static int paged_words(fzn_rpc_t *c, const char *what, int (*word)(void *ctx, size_t i, const char *w, size_t n),
                       void *ctx, size_t *count) {
	size_t n = 0;
	*count = 0;
	for (unsigned page = 0; page < 1u << 16; page++) {
		char arg[128];
		const int arg_len = snprintf(arg, sizeof arg, "%s %zu", what, n);
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, total = 0, start = 0, listed = 0;
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &total) || !node_number(rest, rest_len, &at, &start) || start != n)
			return unreadable(c);
		while (at < rest_len) {
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			if (!word(ctx, n, rest + at, end - at)) return unreadable(c);
			at = end < rest_len ? end + 1 : end;
			n++;
			listed++;
		}
		*count = n;
		if (!listed || n >= total) return FZN_RPC_OK;
	}
	return unreadable(c);
}

struct draft_rows {
	fzn_rpc_draft_row_t *rows;
	size_t cap;
};

static int draft_word(void *ctx, size_t i, const char *w, size_t n) {
	struct draft_rows *d = ctx;
	const char *q = w, *f;
	size_t f_len, len = 0;
	fzn_rpc_draft_row_t row;
	memset(&row, 0, sizeof row);
	if (!node_field(&q, w + n, &f, &f_len) ||
	    !fzn_unescape((const uint8_t *)f, f_len, (uint8_t *)row.place, FZN_RPC_DRAFT_PLACE_MAX, &len) ||
	    !node_field(&q, w + n, &f, &f_len) || !node_u64(f, f_len, &row.at))
		return 0;
	row.place_len = len;
	if (i < d->cap) d->rows[i] = row;
	return 1;
}

int fzn_rpc_draft_list(fzn_rpc_t *c, fzn_rpc_draft_row_t *rows, size_t cap, size_t *count) {
	{
		static const uint8_t ask[] = {FZN_CMD_MESSAGES, FZN_MESSAGES_LOCAL_OP_DRAFTS};
		struct rest_drafts r = {rows, cap, 0};
		int text = 0;
		*count = 0;
		const int rc = rest_ask(c, ask, sizeof ask, rest_draft_row, &r, &text);
		if (!text) {
			if (rc == FZN_RPC_OK) *count = r.n;
			return rc;
		}
	}
	struct draft_rows d = {rows, cap};
	return paged_words(c, "draft", draft_word, &d, count);
}

struct muted_rows {
	uint8_t (*keys)[24];
	size_t cap;
};

static int muted_word(void *ctx, size_t i, const char *w, size_t n) {
	struct muted_rows *m = ctx;
	uint8_t key[24];
	char hex[49];
	if (n != 48) return 0;
	memcpy(hex, w, 48);
	hex[48] = '\0';
	if (fzn_hex_decode(hex, key, sizeof key) != 0) return 0;
	if (i < m->cap) memcpy(m->keys[i], key, sizeof key);
	return 1;
}

int fzn_rpc_muted_list(fzn_rpc_t *c, uint8_t (*keys)[24], size_t cap, size_t *count) {
	{
		static const uint8_t ask[] = {FZN_CMD_MESSAGES, FZN_MESSAGES_LOCAL_OP_MUTED};
		int text = 0;
		const int rc = rest_keys_ask(c, ask, sizeof ask, rest_muted_row, (uint8_t *)keys, 24, cap, count, &text);
		if (!text) return rc;
	}
	struct muted_rows m = {keys, cap};
	return paged_words(c, "muted", muted_word, &m, count);
}

struct typing_rows {
	uint8_t (*keys)[32];
	size_t cap;
};

static int typing_word(void *ctx, size_t i, const char *w, size_t n) {
	struct typing_rows *t = ctx;
	uint8_t key[32];
	if (!node_key(w, n, key)) return 0;
	if (i < t->cap) memcpy(t->keys[i], key, sizeof key);
	return 1;
}

int fzn_rpc_typing_list(fzn_rpc_t *c, uint8_t (*keys)[32], size_t cap, size_t *count) {
	{
		uint8_t ask[2 + 1 + 32];
		int text = 0;
		ask[0] = FZN_CMD_MESSAGES;
		ask[1] = FZN_MESSAGES_LOCAL_OP_TYPING_LIST;
		memset(ask + 2, 0, sizeof ask - 2);
		const int rc = rest_keys_ask(c, ask, sizeof ask, rest_typing_row, (uint8_t *)keys, 32, cap, count, &text);
		if (!text) return rc;
	}
	struct typing_rows t = {keys, cap};
	return paged_words(c, "typing", typing_word, &t, count);
}

/* THIS USER'S TYPING IN BINARY, 2026-12-23: the verb's `off` or `said`
 * read from the STATUS's words. */
static int typing_binary(fzn_rpc_t *c, int group, const uint8_t key[32], int typing, int *text) {
	uint8_t body[40];
	uint32_t body_len = 0;
	return moved_messages_ask(c, fzn_messages_local_typing_build(body, sizeof body, (uint8_t)group, key,
	                                                             (uint8_t)(typing ? 1 : 0), &body_len),
	                          body, &body_len, fzn_messages_local_message_build_typing, text);
}

int fzn_rpc_typing(fzn_rpc_t *c, const uint8_t key[32], int typing, int *sent) {
	{
		int text = 0;
		const int rc = typing_binary(c, 0, key, typing, &text);
		if (!text) {
			if (sent) *sent = rc == FZN_RPC_OK && strncmp(moved.why, "off", 3) != 0;
			return rc;
		}
	}
	char arg[96], hex[65];
	for (size_t i = 0; i < 32; i++) fzn_hex_byte(key[i], hex + 2 * i);
	hex[64] = '\0';
	const int n = snprintf(arg, sizeof arg, "typing %s%s", hex, typing ? "" : " stopped");
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "add", arg, (size_t)n, &rest, &rest_len);
	while (rc == FZN_RPC_OK && rest_len && *rest == ' ') rest++, rest_len--;
	if (sent) *sent = rc == FZN_RPC_OK && !(rest_len >= 3 && memcmp(rest, "off", 3) == 0);
	return rc;
}

int fzn_rpc_typing_group(fzn_rpc_t *c, const uint8_t group[32], int typing, int *sent) {
	{
		int text = 0;
		const int rc = typing_binary(c, 1, group, typing, &text);
		if (!text) {
			if (sent) *sent = rc == FZN_RPC_OK && strncmp(moved.why, "said", 4) == 0;
			return rc;
		}
	}
	char arg[96], hex[65];
	for (size_t i = 0; i < 32; i++) fzn_hex_byte(group[i], hex + 2 * i);
	hex[64] = '\0';
	const int n = snprintf(arg, sizeof arg, "typing @%s%s", hex, typing ? "" : " stopped");
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "add", arg, (size_t)n, &rest, &rest_len);
	while (rc == FZN_RPC_OK && rest_len && *rest == ' ') rest++, rest_len--;
	if (sent) *sent = rc == FZN_RPC_OK && rest_len >= 4 && memcmp(rest, "said", 4) == 0;
	return rc;
}

int fzn_rpc_typing_group_list(fzn_rpc_t *c, const uint8_t group[32], uint8_t (*keys)[32], size_t cap,
                              size_t *count) {
	{
		uint8_t ask[2 + 1 + 32];
		int text = 0;
		ask[0] = FZN_CMD_MESSAGES;
		ask[1] = FZN_MESSAGES_LOCAL_OP_TYPING_LIST;
		ask[2] = 1;
		memcpy(ask + 3, group, 32);
		const int rc = rest_keys_ask(c, ask, sizeof ask, rest_typing_row, (uint8_t *)keys, 32, cap, count, &text);
		if (!text) return rc;
	}
	struct typing_rows t = {keys, cap};
	char what[80];
	for (size_t i = 0; i < 32; i++) fzn_hex_byte(group[i], what + 8 + 2 * i);
	memcpy(what, "typing @", 8);
	what[72] = '\0';
	return paged_words(c, what, typing_word, &t, count);
}

int fzn_rpc_typing_groups_list(fzn_rpc_t *c, uint8_t (*ids)[32], size_t cap, size_t *count) {
	{
		static const uint8_t ask[] = {FZN_CMD_MESSAGES, FZN_MESSAGES_LOCAL_OP_TYPING_GROUPS};
		int text = 0;
		const int rc = rest_keys_ask(c, ask, sizeof ask, rest_typing_row, (uint8_t *)ids, 32, cap, count, &text);
		if (!text) return rc;
	}
	struct typing_rows t = {ids, cap};
	return paged_words(c, "typing groups", typing_word, &t, count);
}

int fzn_rpc_mute(fzn_rpc_t *c, const uint8_t key[32], int on) {
	{
		uint8_t body[32];
		uint32_t body_len = 0;
		int text = 0;
		const int rc = moved_messages_ask(c, fzn_messages_local_mute_build(body, sizeof body, key, (uint8_t)(on ? 1 : 0), &body_len),
		                                  body, &body_len, fzn_messages_local_message_build_mute, &text);
		if (!text) return rc;
	}
	char arg[112], hex[49];
	for (size_t i = 0; i < 24; i++) fzn_hex_byte(key[i], hex + 2 * i);
	hex[48] = '\0';
	const int n = snprintf(arg, sizeof arg, "setting host message/mute/%s%s", hex, on ? " on" : "");
	const char *rest = NULL;
	size_t rest_len = 0;
	return fzn_rpc_node(c, on ? "set" : "remove", arg, (size_t)n, &rest, &rest_len);
}

/* IN BINARY, 2026-12-23 (fuzznet sec 1979): a page row, then a row a host,
 * page after page as the verb's are asked. */
static int version_list_binary(fzn_rpc_t *c, unsigned *speaks, fzn_rpc_version_row_t *rows, size_t cap,
                               size_t *count, int *text) {
	size_t n = 0;
	for (unsigned page = 0; page < 1u << 16; page++) {
		uint8_t body[8];
		uint32_t body_len = 0, total = 0;
		size_t listed = 0;
		situ_msg_t m;
		situ_view_t v, b;
		const int rc = moved_more_ask(c, (uint8_t)FZN_CMD_REACH,
		                              fzn_reach_local_versions_ask_build(body, sizeof body, (uint32_t)n, &body_len), body,
		                              &body_len, fzn_reach_local_message_build_versions, text);
		if (rc != FZN_RPC_OK || *text) return rc;
		if (!moved_row(0, fzn_reach_local_message_view, fzn_reach_local_message_validate, &m, &v)
		    || fzn_reach_local_message_op_get(v) != FZN_REACH_LOCAL_OP_VERSION_PAGE
		    || fzn_reach_local_message_body_version_page_view(v, &b) != SITU_OK
		    || fzn_reach_local_version_page_from_get(b) != n)
			return unreadable(c);
		*speaks = fzn_reach_local_version_page_speaks_get(b);
		total = fzn_reach_local_version_page_total_get(b);
		for (size_t i = 1; i < moved.n; i++) {
			fzn_rpc_version_row_t row;
			if (!moved_row(i, fzn_reach_local_message_view, fzn_reach_local_message_validate, &m, &v)
			    || fzn_reach_local_message_op_get(v) != FZN_REACH_LOCAL_OP_VERSION_ROW
			    || fzn_reach_local_message_body_version_row_view(v, &b) != SITU_OK)
				return unreadable(c);
			memset(&row, 0, sizeof row);
			memcpy(row.key, fzn_reach_local_version_row_key_ptr(b), 32);
			row.speaks = fzn_reach_local_version_row_speaks_get(b);
			row.at = fzn_reach_local_version_row_at_get(b);
			if (n < cap) rows[n] = row;
			n++;
			listed++;
		}
		*count = n;
		if (!listed || n >= total) return FZN_RPC_OK;
	}
	return unreadable(c);
}

int fzn_rpc_version_list(fzn_rpc_t *c, unsigned *speaks, fzn_rpc_version_row_t *rows, size_t cap,
                         size_t *count) {
	size_t n = 0;
	*speaks = 0;
	*count = 0;
	{
		int text = 0;
		const int rc = version_list_binary(c, speaks, rows, cap, count, &text);
		if (!text) return rc;
		*speaks = 0;
		*count = 0;
	}
	for (unsigned page = 0; page < 1u << 16; page++) {
		char arg[32];
		const int arg_len = snprintf(arg, sizeof arg, "version %zu", n);
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, mine = 0, total = 0, start = 0, listed = 0;
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &mine) || !node_number(rest, rest_len, &at, &total) ||
		    !node_number(rest, rest_len, &at, &start) || start != n)
			return unreadable(c);
		*speaks = (unsigned)mine;
		while (at < rest_len) {
			size_t end = at, f_len;
			while (end < rest_len && rest[end] != ' ') end++;
			const char *q = rest + at, *stop = rest + end, *f;
			uint64_t its = 0;
			fzn_rpc_version_row_t row;
			at = end < rest_len ? end + 1 : end;
			memset(&row, 0, sizeof row);
			if (!node_field(&q, stop, &f, &f_len) || !node_key(f, f_len, row.key) ||
			    !node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &its) || its > 255u ||
			    !node_field(&q, stop, &f, &f_len) || !node_u64(f, f_len, &row.at))
				return unreadable(c);
			row.speaks = (unsigned)its;
			if (n < cap) rows[n] = row;
			n++;
			listed++;
		}
		*count = n;
		if (!listed || n >= total) return FZN_RPC_OK;
	}
	return unreadable(c);
}

void fzn_rpc_clock_list_release(fzn_rpc_clock_list_t *l) {
	free(l->rows);
	l->rows = NULL;
	l->count = 0;
}

/* THE PACKS KEPT IN BINARY, sec 1172: a row each, then a STATUS. */
struct packs_answer {
	struct packs_rows rows;
	int bad, status_seen, no_room;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void packs_each(void *ctx, const uint8_t *msg, size_t len) {
	struct packs_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad || a->no_room) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_stickers_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_stickers_local_message_validate(v) != SITU_OK
	    || fzn_stickers_local_message_op_get(v) != FZN_STICKERS_LOCAL_OP_PACK_ROW
	    || fzn_stickers_local_message_body_pack_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	fzn_rpc_sticker_list_entry_t *e = packs_append(a->rows.out, &a->rows.cap);
	if (!e) {
		a->no_room = 1;
		return;
	}
	size_t name_len = fzn_stickers_local_pack_row_name_len(b);
	if (name_len > sizeof e->name - 1) name_len = sizeof e->name - 1;
	memcpy(e->root, fzn_stickers_local_pack_row_root_ptr(b), 32);
	memcpy(e->name, fzn_stickers_local_pack_row_name_ptr(b), name_len);
	e->name[name_len] = '\0';
	e->name_len = name_len;
	a->rows.out->count++;
}

int fzn_rpc_sticker_list(fzn_rpc_t *c, fzn_rpc_sticker_packs_t *out) {
	static const uint8_t ask[] = { FZN_CMD_STICKERS, FZN_STICKERS_LOCAL_OP_PACKS };
	struct packs_answer a;
	int text = 0;
	out->entries = NULL;
	out->count = 0;
	memset(&a, 0, sizeof a);
	a.rows.out = out;
	const int rc = fzn_rpc_binary(c, ask, sizeof ask, packs_each, &a, &text);
	if (text) {
		fzn_rpc_sticker_packs_release(out);
		out->entries = NULL;
		out->count = 0;
		return node_sticker_list(c, out);
	}
	if (rc != FZN_RPC_OK) return rc;
	if (a.no_room) return fail(c, FZN_RPC_ERR_STORAGE_IO, "no room for the packs");
	if (a.bad || !a.status_seen) return unreadable(c); /* the packs cut short */
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	return FZN_RPC_OK;
}

int fzn_rpc_sticker_forget(fzn_rpc_t *c, const uint8_t root[32]) {
	/* IN BINARY FIRST, sec 1248. */
	uint8_t req[2 + 32];
	struct sticker_answer a;
	int text = 0;
	req[0] = FZN_CMD_STICKERS;
	req[1] = FZN_STICKERS_LOCAL_OP_FORGET;
	memcpy(req + 2, root, 32);
	memset(&a, 0, sizeof a);
	const int rc = sticker_binary(c, req, sizeof req, &a, &text);
	return text ? node_sticker_forget(c, root) : rc;
}

int fzn_rpc_location_share(fzn_rpc_t *c, const char *peer, size_t peer_len, int enable,
                            uint8_t precision, int *reaches_siblings) {
	uint8_t req[5 + 64];
	if (reaches_siblings) *reaches_siblings = 0;
	if (!peer_len || !node_who_fits(peer_len) || node_stray_space(peer, peer_len) ||
	    precision > FZN_RPC_LOCATION_PRECISION_MAX)
		return encode_failed(c);
	/* IN BINARY, sec 2000: `host` in the STATUS where it holds for this host alone. */
	req[0] = FZN_CMD_CONTACTS;
	req[1] = FZN_CONTACTS_LOCAL_OP_SHARE;
	req[2] = enable ? 1 : 0;
	req[3] = enable ? precision : 0;
	req[4] = (uint8_t)peer_len;
	memcpy(req + 5, peer, peer_len);
	int text = 0;
	const int rc = rest_change(c, req, 5 + peer_len, &text);
	if (text) return node_location_share(c, peer, peer_len, enable, precision, reaches_siblings);
	if (rc != FZN_RPC_OK) return rc;
	if (!strcmp(rest_said, "host")) return FZN_RPC_OK;
	if (rest_said[0]) return unreadable(c);
	if (reaches_siblings) *reaches_siblings = 1;
	return FZN_RPC_OK;
}

/* ---- the node's other programs (sec 284) ---- */

int fzn_rpc_set_node_socket(fzn_rpc_t *c, const char *path) {
	c->node_socket[0] = '\0';
	if (!path || !*path) return 0;
	/* `default`: fuzznet's own default socket (its sec 663), asked for by
	 * name. */
	if (strcmp(path, "default") == 0)
		return fzn_socket_default_path(c->node_socket, sizeof(c->node_socket)) == FZN_SOCKET_OK
		           ? 0
		           : (c->node_socket[0] = '\0', -1);
	if (strlen(path) >= sizeof(c->node_socket)) return -1;
	snprintf(c->node_socket, sizeof(c->node_socket), "%s", path);
	return 0;
}

/*
 * fuzznet's reply words (its sec 365), read by fuzznet's own `fzn_reply_of`
 * rather than spelled again here, and mapped onto this layer's codes. The
 * pair worth keeping apart is DENIED and UNSUPPORTED -- an access decision
 * and a daemon that has no such verb send a person to different places,
 * and fuzznet split them for exactly that.
 */
static int node_reply_code(fzn_reply_t word) {
	switch (word) {
	case FZN_REPLY_DENIED: return FZN_RPC_ERR_NOT_AUTHORIZED;
	case FZN_REPLY_UNSUPPORTED: return FZN_RPC_ERR_UNKNOWN_MSG_TYPE;
	case FZN_REPLY_MALFORMED: return FZN_RPC_ERR_MALFORMED;
	case FZN_REPLY_ERROR: return FZN_RPC_ERR_STORAGE_IO;
	default: return 0;
	}
}

int fzn_rpc_node_reply(fzn_rpc_t *c, const char *reply, size_t len, const char **rest,
                        size_t *rest_len) {
	*rest = NULL;
	*rest_len = 0;
	c->answered = 1; /* a reply line came back, whatever it says */
	c->held = 0;
	const uint8_t *detail = NULL;
	size_t detail_len = 0;
	const fzn_reply_t word = fzn_reply_of((const uint8_t *)reply, len, &detail, &detail_len);
	if (fzn_reply_ok(word)) {
		/* An `ok` with nothing after it is a bare acknowledgement. */
		*rest = detail ? (const char *)detail : reply + len;
		*rest_len = detail ? detail_len : 0;
		c->held = detail_len == 4 && memcmp(detail, "held", 4) == 0;
		return FZN_RPC_OK;
	}
	const int code = node_reply_code(word);
	/* Not one fuzznet offers: the grammar is fuzznet's, and this side does
	 * not guess at another word. */
	if (!code) return fail(c, FZN_RPC_ERR_MALFORMED, "the node's answer is not one this client reads");
	char text[sizeof(c->error)];
	/* The daemon's words where it gave some; the word itself otherwise, so a
	 * bare refusal is never an empty line. */
	if (detail && detail_len)
		snprintf(text, sizeof(text), "%.*s", (int)detail_len, (const char *)detail);
	else
		snprintf(text, sizeof(text), "the node answered %s", fzn_reply_name(word));
	return fail(c, code, text);
}

/* WHAT IS UNDER WAY, for an entry: the verb and its subject, the words after
 * them left out, since one of them may be a password. */
static void asked_of(fzn_rpc_t *c, const char *verb, const char *arg, size_t arg_len) {
	size_t n = 0;
	while (n < arg_len && arg[n] != ' ') n++;
	snprintf(c->asked, sizeof c->asked, "%s%s%.*s", verb, n ? " " : "", (int)(n < 40 ? n : 40), n ? arg : "");
}

int fzn_rpc_node(fzn_rpc_t *c, const char *verb, const char *arg, size_t arg_len,
                  const char **rest, size_t *rest_len) {
	return node_ask_waiting(c, verb, arg, arg_len, rest, rest_len, c->wait_ms ? c->wait_ms : 10000u);
}

static int node_ask_waiting(fzn_rpc_t *c, const char *verb, const char *arg, size_t arg_len, const char **rest,
                            size_t *rest_len, unsigned wait_ms) {
	c->error[0] = '\0';
	c->error_code = 0;
	c->answered = 0;
	c->unreadable = 0;
	c->held = 0;
	asked_of(c, verb, arg, arg ? arg_len : 0);
	*rest = NULL;
	*rest_len = 0;
	if (c->answer) {
		size_t len = 0;
		const int rc = c->answer(c->answer_ctx, verb, arg, arg ? arg_len : 0, c->resp,
		                         sizeof(c->resp) - 1u, &len);
		if (rc != FZN_RPC_OK) return fail(c, rc, "that was not answered");
		c->resp[len] = '\0';
		FZN_RPC_LOG(c, FZN_ENTRY_DEBUG, "`%s` answered in %zu bytes", c->asked, len);
		return fzn_rpc_node_reply(c, (const char *)c->resp, len, rest, rest_len);
	}
	if (!c->node_socket[0]) return fail(c, FZN_RPC_ERR_NO_PEER_TRANSPORT, "no node is set for this node");

	int fd = -1;
	fzn_client_err_t err = fzn_client_connect(c->node_socket, &fd);
	if (err == FZN_CLIENT_OK)
		err = fzn_client_send(fd, (const uint8_t *)verb, strlen(verb), (const uint8_t *)arg,
		                      arg ? arg_len : 0);
	size_t got = 0;
	if (err == FZN_CLIENT_OK)
		err = fzn_client_recv(fd, c->resp, sizeof(c->resp) - 1u, &got, wait_ms);
	if (fd >= 0) fzn_client_close(fd);
	if (err != FZN_CLIENT_OK) {
		/*
		 * Worded per case, because fuzznet keeps them apart for the reason a
		 * person needs them apart (its sec 364): nothing listening sends
		 * somebody to start the daemon, a timeout to a daemon that is there
		 * and wedged, a broken socket to neither.
		 */
		const char *what = err == FZN_CLIENT_ERR_CONNECT   ? "is not running -- nothing answers there"
		                   : err == FZN_CLIENT_ERR_TIMEOUT ? "is there and did not answer in time"
		                   : err == FZN_CLIENT_ERR_IO      ? "broke off before answering"
		                   : err == FZN_CLIENT_ERR_PATH    ? "is not at a usable socket path"
		                   : err == FZN_CLIENT_ERR_REQUEST_TOO_LONG
		                       ? "was not asked: the request is longer than a line may be"
		                   : err == FZN_CLIENT_ERR_REPLY_TOO_LONG
		                       ? "answered more than one reply can hold"
		                       : fzn_client_err_str(err);
		char text[sizeof(c->error)];
		snprintf(text, sizeof(text), "the node at %s %s", c->node_socket, what);
		/* SILENCE AFTER THE REQUEST WENT is no refusal, sec 2027: the node
		 * may be doing it, so it is told apart from a request never sent. */
		return fail(c, err == FZN_CLIENT_ERR_REQUEST_TOO_LONG ? FZN_RPC_ERR_MALFORMED
		               : err == FZN_CLIENT_ERR_TIMEOUT        ? FZN_RPC_ERR_TIMEOUT
		                                                      : FZN_RPC_ERR_SEND_FAILED,
		            text);
	}
	c->resp[got] = '\0';
	FZN_RPC_LOG(c, FZN_ENTRY_DEBUG, "`%s` answered by %s in %zu bytes", c->asked, c->node_socket, got);
	return fzn_rpc_node_reply(c, (const char *)c->resp, got, rest, rest_len);
}

/* ---- fuzznetd's events (sec 284 step 4) ---- */

/* The first whole line in the buffer, taken out: its length, or -1. */
static long node_events_line(fzn_rpc_node_events_t *ev, char *line, size_t cap) {
	const char *nl = memchr(ev->buf, '\n', ev->len);
	if (!nl) return -1;
	const size_t n = (size_t)(nl - ev->buf);
	const size_t keep = n < cap - 1 ? n : cap - 1;
	memcpy(line, ev->buf, keep);
	line[keep] = '\0';
	memmove(ev->buf, nl + 1, ev->len - n - 1);
	ev->len -= n + 1;
	return (long)keep;
}

/* Read what is there into the buffer; -1 when the connection ended or a
 * line overran the buffer, which no event of fuzznet's does. */
static int node_events_fill(fzn_rpc_node_events_t *ev) {
	if (ev->len >= sizeof(ev->buf)) return -1;
	const ssize_t n = read(ev->fd, ev->buf + ev->len, sizeof(ev->buf) - ev->len);
	if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
	if (n <= 0) return -1;
	ev->len += (size_t)n;
	return 0;
}

int fzn_rpc_node_events_open(fzn_rpc_node_events_t *ev, const char *path) {
	memset(ev, 0, sizeof(*ev));
	ev->fd = -1;
	int fd = -1;
	if (!path || !*path || fzn_client_connect(path, &fd) != FZN_CLIENT_OK) {
		snprintf(ev->why, sizeof ev->why, "the node is not running there");
		return -1;
	}
	if (fzn_client_send(fd, (const uint8_t *)"get", 3, (const uint8_t *)"events", 6) !=
	    FZN_CLIENT_OK) {
		fzn_client_close(fd);
		return -1;
	}
	ev->fd = fd;
	/* NON-BLOCKING, so a read with nothing there returns rather than waits:
	 * the caller drains every buffered line after one poll, and the read
	 * after the last of them finds none. Blocking, that read held the
	 * client until fuzznetd's next event, which on an idle node is never. */
	if (fzn_rpc_nonblocking(fd) != 0) {
		fzn_rpc_node_events_close(ev);
		return -1;
	}
	/* `ok events`, read through this buffer: an event may follow it in the
	 * same read, and fuzznet's own reader would drop what came after. As
	 * long as the buffer, so a refusal's reason reaches `why` whole -- 64
	 * bytes cut a follower's off at 63. */
	char line[sizeof(ev->buf)];
	for (int tries = 0; tries < 50; tries++) {
		if (node_events_line(ev, line, sizeof line) >= 0) {
			if (strcmp(line, "ok events") == 0) return 0;
			/* Refused: keep what it said, past the reply word. */
			const char *sp = strchr(line, ' ');
			/* Bounded on purpose: a reason past `why` is cut, not refused. */
			snprintf(ev->why, sizeof ev->why, "%.*s", (int)(sizeof ev->why - 1), sp ? sp + 1 : line);
			fzn_client_close(ev->fd);
			ev->fd = -1;
			ev->len = 0;
			return -1;
		}
		struct pollfd p = {.fd = fd, .events = POLLIN};
		if (poll(&p, 1, 100) < 0 || ((p.revents & POLLIN) && node_events_fill(ev) != 0)) break;
	}
	fzn_rpc_node_events_close(ev);
	snprintf(ev->why, sizeof ev->why, "the node did not answer the subscription");
	return -1;
}

int fzn_rpc_node_events_next(fzn_rpc_node_events_t *ev, char *subject, size_t subject_cap, char *name,
                         size_t name_cap) {
	if (ev->fd < 0 || !subject_cap || !name_cap) return -1;
	char line[sizeof(ev->buf)];
	int read_once = 0;
	for (;;) {
		if (node_events_line(ev, line, sizeof line) >= 0) {
			/* `event SUBJECT NAME`; anything else is not one, and is skipped. */
			char s[32] = "", m[80] = "";
			if (sscanf(line, "event %31s %79s", s, m) != 2) continue;
			snprintf(subject, subject_cap, "%s", s);
			snprintf(name, name_cap, "%s", m);
			return 1;
		}
		/* No whole line buffered: read once, since the fd polled readable,
		 * and no more, since it may not be again. */
		if (read_once) return 0;
		read_once = 1;
		if (node_events_fill(ev) != 0) return -1;
	}
}

void fzn_rpc_node_events_close(fzn_rpc_node_events_t *ev) {
	if (ev->fd >= 0) fzn_client_close(ev->fd);
	ev->fd = -1;
	ev->len = 0;
}

/*
 * NAMED OBJECTS IN BINARY ON THE LOCAL LEG, fuzznet sec 1152 (sec 1101's A,
 * its pilot): each call asks FZN_CMD_OBJECTS with its operation and reads
 * the STATUS or rows back, the text verb above kept where the node or this
 * client speaks text alone for it (local/rpc_binary.h).
 */
struct objects_answer {
	fzn_rpc_t *c;
	fzn_rpc_object_t *one;              /* get's, or NULL */
	fzn_rpc_object_list_resp_t *list;   /* list's, or NULL */
	int rows, bad, status_seen, room_failed;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static int object_row_into(fzn_rpc_object_t *o, situ_view_t b) {
	static const uint8_t none[32];
	memset(o, 0, sizeof *o);
	if (fzn_objects_row_name_len(b) > FZN_RPC_OBJECT_NAME_MAX
	    || fzn_objects_row_value_len(b) > FZN_RPC_OBJECT_VALUE_MAX
	    || fzn_objects_row_allowed_len(b) >= sizeof o->allowed)
		return 0;
	memcpy(o->name, fzn_objects_row_name_ptr(b), fzn_objects_row_name_len(b));
	memcpy(o->value, fzn_objects_row_value_ptr(b), fzn_objects_row_value_len(b));
	memcpy(o->allowed, fzn_objects_row_allowed_ptr(b), fzn_objects_row_allowed_len(b));
	o->at_ms = fzn_objects_row_at_ms_get(b);
	/* BY EMPTY while none was set, as the text verbs say `-`. */
	if (memcmp(fzn_objects_row_by_ptr(b), none, 32) != 0) fzn_hex_encode(fzn_objects_row_by_ptr(b), 32, o->by);
	return 1;
}

static void objects_each(void *ctx, const uint8_t *msg, size_t len) {
	struct objects_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (!fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (len > UINT32_MAX || fzn_objects_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_objects_message_validate(v) != SITU_OK || fzn_objects_message_op_get(v) != FZN_OBJECTS_OP_ROW
	    || fzn_objects_message_body_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (a->list) {
		if (room_for(a->c, &a->list->entries, &a->list->room, a->list->count + 1,
		             sizeof *a->list->entries) != FZN_RPC_OK) {
			a->room_failed = 1;
			a->bad = 1;
			return;
		}
		if (!object_row_into(&a->list->entries[a->list->count], b)) {
			a->bad = 1;
			return;
		}
		a->list->count++;
	} else if (!a->one || a->rows || !object_row_into(a->one, b)) {
		a->bad = 1;
		return;
	}
	a->rows++;
}

/* The request asked; FZN_RPC_OK with *text 1 for the verb to be used. */
static int objects_ask(fzn_rpc_t *c, const uint8_t *req, size_t len, struct objects_answer *a, int *text) {
	a->c = c;
	const int rc = fzn_rpc_binary(c, req, len, objects_each, a, text);
	if (rc != FZN_RPC_OK || *text) return rc;
	if (a->room_failed) return c->error_code;
	if (a->bad) return unreadable(c);
	if (!a->status_seen && !a->rows) return unreadable(c);
	if (a->status_seen && a->code != FZN_STATUS_OK) {
		const int code = a->code == FZN_STATUS_DENIED          ? FZN_RPC_ERR_NOT_AUTHORIZED
		                 : a->code == FZN_STATUS_MALFORMED     ? FZN_RPC_ERR_MALFORMED
		                 : a->code == FZN_STATUS_UNSUPPORTED   ? FZN_RPC_ERR_UNKNOWN_MSG_TYPE
		                                                       : FZN_RPC_ERR_STORAGE_IO;
		return fail(c, code, a->why[0] ? a->why : "the node refused it");
	}
	/* TAKEN AND HELD TO ITS WINDOW, sec 1034, as the text leg says it. */
	c->held = a->status_seen && strcmp(a->why, "held") == 0;
	return FZN_RPC_OK;
}

/* A NAME AS THE SCHEMA TAKES IT: 1 to 32 bytes; the node judges the rest. */
static int object_name_ok(const char *name) {
	return name && *name && strlen(name) <= FZN_RPC_OBJECT_NAME_MAX;
}

int fzn_rpc_object_add(fzn_rpc_t *c, const char *name, const char *values) {
	uint8_t body[FZN_REQUEST_MAX], req[FZN_REQUEST_MAX], allowed[256];
	uint32_t body_len = 0, n = 0;
	size_t allowed_len = 0;
	struct objects_answer a;
	int text = 0, rc;
	/* NO NAME IS REFUSED HERE: past this a name the binary form will not
	 * take goes to the text verb, where a null was formatted by `%s`
	 * (cppcheck). */
	if (!name) return encode_failed(c);
	/* THE WORDS JOINED as the node keeps them, `on|off`; none is `*`. */
	for (const char *p = values ? values : ""; *p;) {
		while (*p == ' ') p++;
		size_t w = strcspn(p, " ");
		if (!w) break;
		if (allowed_len + w + 1u > sizeof allowed) return encode_failed(c);
		if (allowed_len) allowed[allowed_len++] = '|';
		memcpy(allowed + allowed_len, p, w);
		allowed_len += w;
		p += w;
	}
	if (!allowed_len) allowed[allowed_len++] = '*';
	if (!object_name_ok(name)
	    || fzn_objects_add_build(body, sizeof body, (const uint8_t *)name, (uint32_t)strlen(name), allowed,
	                             (uint32_t)allowed_len, &body_len) != SITU_OK
	    || fzn_objects_message_build_add(req, sizeof req, (uint8_t)FZN_CMD_OBJECTS, body, body_len, &n)
	               != SITU_OK)
		return object_add_text(c, name, values);
	memset(&a, 0, sizeof a);
	rc = objects_ask(c, req, n, &a, &text);
	return text ? object_add_text(c, name, values) : rc;
}

int fzn_rpc_object_set(fzn_rpc_t *c, const char *name, const char *value) {
	uint8_t body[FZN_REQUEST_MAX], req[FZN_REQUEST_MAX];
	uint32_t body_len = 0, n = 0;
	struct objects_answer a;
	int text = 0, rc;
	if (!name || !value) return encode_failed(c);	/* as in fzn_rpc_object_add */
	if (!object_name_ok(name) || !*value || strlen(value) > FZN_RPC_OBJECT_VALUE_MAX
	    || fzn_objects_set_build(body, sizeof body, (const uint8_t *)name, (uint32_t)strlen(name),
	                             (const uint8_t *)value, (uint32_t)strlen(value), &body_len) != SITU_OK
	    || fzn_objects_message_build_set(req, sizeof req, (uint8_t)FZN_CMD_OBJECTS, body, body_len, &n)
	               != SITU_OK)
		return object_set_text(c, name, value);
	memset(&a, 0, sizeof a);
	rc = objects_ask(c, req, n, &a, &text);
	return text ? object_set_text(c, name, value) : rc;
}

/* `remove` and `get` ask by a name alone. */
static int object_named(uint8_t *req, size_t cap, int get, const char *name, uint32_t *n) {
	uint8_t body[64];
	uint32_t body_len = 0;
	if (!object_name_ok(name)
	    || fzn_objects_named_build(body, sizeof body, (const uint8_t *)name, (uint32_t)strlen(name), &body_len)
	               != SITU_OK)
		return 0;
	return (get ? fzn_objects_message_build_get(req, (uint32_t)cap, (uint8_t)FZN_CMD_OBJECTS, body, body_len, n)
	            : fzn_objects_message_build_remove(req, (uint32_t)cap, (uint8_t)FZN_CMD_OBJECTS, body,
	                                               body_len, n)) == SITU_OK;
}

int fzn_rpc_object_remove(fzn_rpc_t *c, const char *name) {
	uint8_t req[128];
	uint32_t n = 0;
	struct objects_answer a;
	int text = 0, rc;
	if (!name) return encode_failed(c);	/* as in fzn_rpc_object_add */
	if (!object_named(req, sizeof req, 0, name, &n)) return object_remove_text(c, name);
	memset(&a, 0, sizeof a);
	rc = objects_ask(c, req, n, &a, &text);
	return text ? object_remove_text(c, name) : rc;
}

int fzn_rpc_object_get(fzn_rpc_t *c, const char *name, fzn_rpc_object_t *out, int *found) {
	uint8_t req[128];
	uint32_t n = 0;
	struct objects_answer a;
	int text = 0, rc;
	*found = 0;
	if (!name) return encode_failed(c);	/* as in fzn_rpc_object_add */
	if (!object_named(req, sizeof req, 1, name, &n)) return object_get_text(c, name, out, found);
	memset(&a, 0, sizeof a);
	a.one = out;
	rc = objects_ask(c, req, n, &a, &text);
	if (text) return object_get_text(c, name, out, found);
	/* NO ROW, a STATUS ok: no such object, as the text verb's `absent`. */
	if (rc == FZN_RPC_OK) *found = a.rows == 1;
	return rc;
}

int fzn_rpc_object_list(fzn_rpc_t *c, fzn_rpc_object_list_resp_t *out) {
	uint8_t req[8];
	uint32_t n = 0;
	struct objects_answer a;
	int text = 0, rc;
	out->count = 0;
	if (fzn_objects_message_build_list(req, sizeof req, (uint8_t)FZN_CMD_OBJECTS, NULL, 0, &n) != SITU_OK)
		return object_list_text(c, out);
	memset(&a, 0, sizeof a);
	a.list = out;
	rc = objects_ask(c, req, n, &a, &text);
	if (text) return object_list_text(c, out);
	/* A LIST ENDS WITH ITS STATUS: one that stopped before it is not whole. */
	if (rc == FZN_RPC_OK && !a.status_seen) return unreadable(c);
	return rc;
}

/*
 * EVERY CONVERSATION'S NEWEST LINE AND COUNT IN BINARY, fuzznet sec 1155:
 * FZN_CMD_MESSAGES with `newest` or `unread`, a row each and a STATUS ok back
 * -- what a conversation list asks on every refresh. The text verbs above are
 * kept where the node or this client speaks text alone for it.
 */
struct conversations_answer {
	/* WHERE A PAGE ENDED, sec 2006, and whether one follows: the row after a
	 * page's lines. */
	fzn_rpc_lines_place_t place;
	int place_wanted, place_seen, place_more;
	fzn_rpc_newest_entry_t *newest;
	fzn_rpc_unread_entry_t *unread;
	fzn_rpc_inbox_entry_t *lines; /* a conversation's lines, sec 1159 */
	fzn_rpc_group_line_t *group_lines; /* a group's, sec 1175 */
	fzn_rpc_delivery_list_resp_t *deliveries; /* this user's unsettled lines, sec 1180 */
	size_t rows;                              /* every row read, kept or not */
	size_t cap, *count, *total;
	unsigned row_op; /* the row the request is answered with, set by conversations_ask */
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void conversations_each(void *ctx, const uint8_t *msg, size_t len) {
	struct conversations_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (!fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_messages_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_messages_local_message_validate(v) != SITU_OK) {
		a->bad = 1;
		return;
	}
	/* WHERE THE PAGE ENDED, after its lines and once. */
	if (a->place_wanted && fzn_messages_local_message_op_get(v) == FZN_MESSAGES_LOCAL_OP_PLACE_ROW) {
		situ_view_t pv;
		if (a->place_seen || fzn_messages_local_message_body_place_row_view(v, &b) != SITU_OK
		    || fzn_messages_local_place_row_place_view(b, &pv) != SITU_OK) {
			a->bad = 1;
			return;
		}
		a->place_seen = 1;
		a->place_more = fzn_messages_local_place_row_more_get(b);
		a->place.begun = fzn_messages_local_place_begun_get(pv);
		a->place.at = fzn_messages_local_place_at_get(pv);
		memcpy(a->place.device, fzn_messages_local_place_device_ptr(pv), 32);
		a->place.seq = fzn_messages_local_place_seq_get(pv);
		return;
	}
	if (a->place_seen) {
		a->bad = 1;
		return;
	}
	(*a->total)++;
	/* NO ROOM IS NOT A BAD ANSWER (fuzzypickles, inbox 20261117T0037Z): a
	 * caller asking with room 0 learns the total, as over the verb, and a
	 * row of the kind asked is counted and passed over. Which kind is the
	 * request's, not whether the caller gave an array to put it in. */
	if (!a->cap && !a->deliveries) {
		if ((unsigned)fzn_messages_local_message_op_get(v) != a->row_op) a->bad = 1;
		return;
	}
	if (a->newest && fzn_messages_local_message_op_get(v) == FZN_MESSAGES_LOCAL_OP_NEWEST_ROW
	    && fzn_messages_local_message_body_newest_row_view(v, &b) == SITU_OK) {
		if (*a->count == a->cap) return;
		fzn_rpc_newest_entry_t *e = &a->newest[*a->count];
		memset(e, 0, sizeof *e);
		memcpy(e->key, fzn_messages_local_newest_row_key_ptr(b), 32);
		e->stime_ms = fzn_messages_local_newest_row_stime_ms_get(b);
		e->outgoing = fzn_messages_local_newest_row_outgoing_get(b);
		e->kind = (uint8_t)fzn_messages_local_newest_row_kind_get(b);
		e->sender_len = fzn_messages_local_newest_row_sender_len(b);
		e->text_len = fzn_messages_local_newest_row_text_len(b);
		if (e->sender_len > FZN_RPC_PEER_NAME_MAX) e->sender_len = FZN_RPC_PEER_NAME_MAX;
		if (e->text_len > FZN_RPC_NEWEST_TEXT_MAX) e->text_len = FZN_RPC_NEWEST_TEXT_MAX;
		memcpy(e->sender, fzn_messages_local_newest_row_sender_ptr(b), e->sender_len);
		memcpy(e->text, fzn_messages_local_newest_row_text_ptr(b), e->text_len);
		e->call_outcome = fzn_messages_local_newest_row_call_outcome_get(b);
		e->call_kinds = fzn_messages_local_newest_row_call_kinds_get(b);
		e->call_seconds = fzn_messages_local_newest_row_call_seconds_get(b);
		(*a->count)++;
	} else if (a->lines && fzn_messages_local_message_op_get(v) == FZN_MESSAGES_LOCAL_OP_LINE_ROW
	           && fzn_messages_local_message_body_line_row_view(v, &b) == SITU_OK) {
		/* A GROUP'S LINE IS NOT AN INBOX LINE, as the text listing skips
		 * it: a group's lines are read by their own call. */
		if (fzn_messages_local_line_row_group_get(b) || *a->count == a->cap) return;
		fzn_rpc_inbox_entry_t *e = &a->lines[*a->count];
		memset(e, 0, sizeof *e);
		memcpy(e->sender_host_pubkey, fzn_messages_local_line_row_key_ptr(b), 32);
		memcpy(e->commitment, fzn_messages_local_line_row_id_ptr(b), 16);
		e->sender_name_len = fzn_messages_local_line_row_name_len(b);
		if (e->sender_name_len > FZN_RPC_PEER_NAME_MAX) e->sender_name_len = FZN_RPC_PEER_NAME_MAX;
		memcpy(e->sender_name, fzn_messages_local_line_row_name_ptr(b), e->sender_name_len);
		e->outgoing = fzn_messages_local_line_row_outgoing_get(b);
		e->state = fzn_messages_local_line_row_state_get(b);
		/* fuzznet's times are milliseconds and the clients' unix seconds. */
		e->stime = fzn_messages_local_line_row_stime_ms_get(b) / 1000u;
		e->rtime = fzn_messages_local_line_row_written_ms_get(b) / 1000u;
		e->text_len = fzn_messages_local_line_row_text_len(b);
		if (e->text_len > FZN_RPC_PEER_TEXT_MAX) e->text_len = FZN_RPC_PEER_TEXT_MAX;
		memcpy(e->text, fzn_messages_local_line_row_text_ptr(b), e->text_len);
		(*a->count)++;
	} else if (a->deliveries && fzn_messages_local_message_op_get(v) == FZN_MESSAGES_LOCAL_OP_LINE_ROW
	           && fzn_messages_local_message_body_line_row_view(v, &b) == SITU_OK) {
		/* AS THE TEXT LISTING IS READ: this user's own lines to a contact,
		 * not yet settled -- a group's left out, and every row counted, so
		 * a full page is told from the last. */
		a->rows++;
		fzn_rpc_delivery_list_resp_t *out = a->deliveries;
		const uint8_t state = fzn_messages_local_line_row_state_get(b);
		if (fzn_messages_local_line_row_group_get(b) || !fzn_messages_local_line_row_outgoing_get(b)
		    || state == FZN_RPC_LINE_SETTLED || state == FZN_RPC_LINE_UNSENT || state == FZN_RPC_LINE_TAKEN_OUT
		    || out->count >= FZN_RPC_DELIVERY_LIST_MAX)
			return;
		fzn_rpc_delivery_entry_t *d = &out->entries[out->count++];
		memcpy(d->commitment, fzn_messages_local_line_row_id_ptr(b), 16);
		d->peer_name_len = fzn_messages_local_line_row_name_len(b);
		if (d->peer_name_len > FZN_RPC_PEER_NAME_MAX) d->peer_name_len = FZN_RPC_PEER_NAME_MAX;
		memcpy(d->peer_name, fzn_messages_local_line_row_name_ptr(b), d->peer_name_len);
		/* READ IS DELIVERED, sec 1989: the contact has it, and told so. */
		d->delivered = state == FZN_RPC_LINE_DELIVERED || state == FZN_RPC_LINE_READ;
		d->first_sent = fzn_messages_local_line_row_stime_ms_get(b) / 1000u;
	} else if (a->group_lines && fzn_messages_local_message_op_get(v) == FZN_MESSAGES_LOCAL_OP_LINE_ROW
	           && fzn_messages_local_message_body_line_row_view(v, &b) == SITU_OK) {
		/* ONLY A GROUP'S LINE, as the verb's `@GROUP` listing has no other:
		 * a contact's key asked as a group's is not read as one. */
		if (!fzn_messages_local_line_row_group_get(b)) {
			a->bad = 1;
			return;
		}
		if (*a->count == a->cap) return;
		fzn_rpc_group_line_t *g = &a->group_lines[*a->count];
		fzn_rpc_inbox_entry_t *e = &g->line;
		memset(g, 0, sizeof *g);
		/* AS THE TEXT ITEM READS: the group's key first, and the member who
		 * wrote it as the sender, none for this user's own. */
		memcpy(e->sender_host_pubkey, fzn_messages_local_line_row_key_ptr(b), 32);
		memcpy(e->commitment, fzn_messages_local_line_row_id_ptr(b), 16);
		e->sender_name_len = fzn_messages_local_line_row_sender_len(b);
		if (e->sender_name_len > FZN_RPC_PEER_NAME_MAX) e->sender_name_len = FZN_RPC_PEER_NAME_MAX;
		memcpy(e->sender_name, fzn_messages_local_line_row_sender_ptr(b), e->sender_name_len);
		e->outgoing = fzn_messages_local_line_row_outgoing_get(b);
		e->state = fzn_messages_local_line_row_state_get(b);
		g->seq = fzn_messages_local_line_row_stime_ms_get(b);
		g->read_by = fzn_messages_local_line_row_read_by_get(b);
		e->stime = g->seq / 1000u;
		e->rtime = fzn_messages_local_line_row_written_ms_get(b) / 1000u;
		e->text_len = fzn_messages_local_line_row_text_len(b);
		if (e->text_len > FZN_RPC_PEER_TEXT_MAX) e->text_len = FZN_RPC_PEER_TEXT_MAX;
		memcpy(e->text, fzn_messages_local_line_row_text_ptr(b), e->text_len);
		(*a->count)++;
	} else if (a->unread && fzn_messages_local_message_op_get(v) == FZN_MESSAGES_LOCAL_OP_UNREAD_ROW
	           && fzn_messages_local_message_body_unread_row_view(v, &b) == SITU_OK) {
		if (*a->count == a->cap) return;
		fzn_rpc_unread_entry_t *e = &a->unread[*a->count];
		memset(e, 0, sizeof *e);
		memcpy(e->key, fzn_messages_local_unread_row_key_ptr(b), 32);
		e->count = fzn_messages_local_unread_row_count_get(b);
		e->more = fzn_messages_local_unread_row_more_get(b);
		(*a->count)++;
	} else {
		a->bad = 1;
	}
}

/* The listing asked in binary; FZN_RPC_OK with *text 1 for the verb to be
 * used. `lines` is a lines request already built, for op LINES. */
static int conversations_ask(fzn_rpc_t *c, uint8_t op, struct conversations_answer *a, int *text,
                             const uint8_t *lines, uint32_t lines_len) {
	uint8_t req[8];
	uint32_t n = 0;
	const int given = op == FZN_MESSAGES_LOCAL_OP_LINES || op == FZN_MESSAGES_LOCAL_OP_SEND
	                  || op == FZN_MESSAGES_LOCAL_OP_READ || op == FZN_MESSAGES_LOCAL_OP_LINES_AFTER;
	a->row_op = op == FZN_MESSAGES_LOCAL_OP_NEWEST   ? FZN_MESSAGES_LOCAL_OP_NEWEST_ROW
	            : op == FZN_MESSAGES_LOCAL_OP_UNREAD ? FZN_MESSAGES_LOCAL_OP_UNREAD_ROW
	                                                 : FZN_MESSAGES_LOCAL_OP_LINE_ROW;
	const situ_err_t built = given ? SITU_OK
	                         : op == FZN_MESSAGES_LOCAL_OP_NEWEST
	                                 ? fzn_messages_local_message_build_newest(req, sizeof req, (uint8_t)FZN_CMD_MESSAGES,
	                                                                           NULL, 0, &n)
	                                 : fzn_messages_local_message_build_unread(req, sizeof req, (uint8_t)FZN_CMD_MESSAGES,
	                                                                           NULL, 0, &n);
	if (built != SITU_OK) {
		*text = 1;
		return FZN_RPC_OK;
	}
	const int rc = given ? fzn_rpc_binary(c, lines, lines_len, conversations_each, a, text)
	                     : fzn_rpc_binary(c, req, n, conversations_each, a, text);
	if (rc != FZN_RPC_OK || *text) return rc;
	if (a->bad) return unreadable(c);
	/* A LISTING ENDS WITH ITS STATUS: one that stopped before it is not whole. */
	if (!a->status_seen) return unreadable(c);
	if (a->code != FZN_STATUS_OK)
		return fail(c, a->code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED
		               : a->code == FZN_STATUS_UNSUPPORTED ? FZN_RPC_ERR_UNKNOWN_MSG_TYPE
		                                                   : FZN_RPC_ERR_STORAGE_IO,
		            a->why[0] ? a->why : "the node refused it");
	return FZN_RPC_OK;
}

/* A CONVERSATION READ IN BINARY, sec 1223: `*by_verb` 1 where it is not
 * given by its key, or the node reads no binary. */
static int read_in_binary(fzn_rpc_t *c, const char *peer, size_t peer_len, const uint8_t id[16], int *by_verb) {
	uint8_t key[32], row[48], msg[56];
	uint32_t row_len = 0, msg_len = 0;
	char hex[65];
	struct conversations_answer a;
	size_t count = 0, total = 0;
	*by_verb = 1;
	if (peer_len != 64 || !id) return FZN_RPC_OK;
	memcpy(hex, peer, 64);
	hex[64] = '\0';
	if (fzn_hex_decode(hex, key, sizeof key) != 0
	    || fzn_messages_local_read_build(row, sizeof row, key, id, &row_len) != SITU_OK
	    || fzn_messages_local_message_build_read(msg, sizeof msg, (uint8_t)FZN_CMD_MESSAGES, row, row_len,
	                                             &msg_len) != SITU_OK)
		return FZN_RPC_OK;
	memset(&a, 0, sizeof a);
	a.count = &count;
	a.total = &total;
	return conversations_ask(c, FZN_MESSAGES_LOCAL_OP_READ, &a, by_verb, msg, msg_len);
}

int fzn_rpc_newest_all(fzn_rpc_t *c, fzn_rpc_newest_entry_t *out, size_t cap, size_t *count,
                       size_t *total) {
	struct conversations_answer a;
	int text = 0, rc;
	*count = 0;
	*total = 0;
	memset(&a, 0, sizeof a);
	a.newest = out;
	a.cap = cap;
	a.count = count;
	a.total = total;
	rc = conversations_ask(c, FZN_MESSAGES_LOCAL_OP_NEWEST, &a, &text, NULL, 0);
	if (!text) return rc;
	*count = 0;
	*total = 0;
	return newest_all_text(c, out, cap, count, total);
}

int fzn_rpc_unread_all(fzn_rpc_t *c, fzn_rpc_unread_entry_t *out, size_t cap, size_t *count,
                       size_t *total) {
	struct conversations_answer a;
	int text = 0, rc;
	*count = 0;
	*total = 0;
	memset(&a, 0, sizeof a);
	a.unread = out;
	a.cap = cap;
	a.count = count;
	a.total = total;
	rc = conversations_ask(c, FZN_MESSAGES_LOCAL_OP_UNREAD, &a, &text, NULL, 0);
	if (!text) return rc;
	*count = 0;
	*total = 0;
	return unread_all_text(c, out, cap, count, total);
}

/* A LINE SENT IN BINARY WHERE WHO IS A KEY, sec 1161: a contact's root key
 * or a group's id in 64 hex, the text whole however long -- no file staged
 * for the node to read, which a node that shares no directory with its
 * client (an Android app's) cannot. *by_verb 1 when it is to go by the verb:
 * a name, or a node that reads no binary. */
static int send_in_binary(fzn_rpc_t *c, const char *who, size_t who_len, int attach, const uint8_t *root,
                          const char *text, size_t text_len, const uint8_t *given, int *by_verb) {
	static const uint8_t no_root[32];
	static uint8_t inner[640], req[660];
	uint8_t key[32], id[16];
	uint32_t inner_len = 0, req_len = 0;
	char hex[65];
	struct conversations_answer a;
	size_t count = 0, total = 0;
	int rc;
	*by_verb = 1;
	if (who_len != 64 || text_len > 512u || (attach && !root)) return FZN_RPC_OK;
	memcpy(hex, who, 64);
	hex[64] = '\0';
	if (fzn_hex_decode(hex, key, sizeof key) != 0) return FZN_RPC_OK;
	if (given)
		memcpy(id, given, sizeof id);
	else if (fzn_rpc_entropy(id, sizeof id) != 0) {
		*by_verb = 0;
		return node_unasked(c, FZN_RPC_ERR_ENTROPY, "no randomness for the line's id");
	}
	if (fzn_messages_local_send_build(inner, sizeof inner, key, id, (uint8_t)(attach ? 1 : 0),
	                                  attach ? root : no_root, (const uint8_t *)text, (uint32_t)text_len,
	                                  &inner_len) != SITU_OK
	    || fzn_messages_local_message_build_send(req, sizeof req, (uint8_t)FZN_CMD_MESSAGES, inner, inner_len,
	                                             &req_len) != SITU_OK)
		return FZN_RPC_OK;
	memset(&a, 0, sizeof a);
	a.count = &count;
	a.total = &total;
	rc = conversations_ask(c, FZN_MESSAGES_LOCAL_OP_SEND, &a, by_verb, req, req_len);
	if (*by_verb) return FZN_RPC_OK;
	/* NOBODY BY THAT KEY is no peer, as the verb's refusal of a WHO is. */
	if (rc != FZN_RPC_OK && a.status_seen && a.code == FZN_STATUS_ERROR
	    && strncmp(a.why, "no contact or group", 19) == 0)
		return fail(c, FZN_RPC_ERR_NO_PEER, a.why);
	return rc;
}

/* A CONVERSATION'S LINES ASKED IN BINARY, secs 1159, 1175 and 2007: by its
 * key where WHO is 64 hex -- everyone's where it is empty -- and by its
 * name otherwise, which the node makes its key as the verb does. FROM and
 * at most `cap` rows kept; one more is asked, so `*older` says whether
 * there are older. `*text` 1 for the verb to be asked: a node of before,
 * or a name it could not place, which the verb explains. */
static int lines_binary(fzn_rpc_t *c, const char *who, size_t who_len, size_t from, struct conversations_answer *a,
                        int *older, int *text) {
	static uint8_t inner[96], req[112];
	uint32_t inner_len = 0, req_len = 0;
	const uint16_t max = (uint16_t)(a->cap >= 0xffffu ? 0xffffu : a->cap + 1u);
	uint8_t key[32];
	char hex[65];
	situ_err_t built;
	*text = 0;
	*older = 0;
	if (from > UINT32_MAX) {
		*text = 1;
		return FZN_RPC_OK;
	}
	if (who_len == 64) {
		memcpy(hex, who, 64);
		hex[64] = '\0';
	}
	if (!who_len || (who_len == 64 && fzn_hex_decode(hex, key, sizeof key) == 0)) {
		if (!who_len) memset(key, 0, sizeof key);
		built = fzn_messages_local_lines_ask_build(inner, sizeof inner, (uint8_t)(who_len ? 1 : 0), key,
		                                           (uint32_t)from, max, &inner_len);
		if (built == SITU_OK)
			built = fzn_messages_local_message_build_lines(req, sizeof req, (uint8_t)FZN_CMD_MESSAGES, inner,
			                                               inner_len, &req_len);
	} else if (who_len <= 65) {
		built = fzn_messages_local_lines_who_build(inner, sizeof inner, (const uint8_t *)who, (uint32_t)who_len,
		                                           (uint32_t)from, max, &inner_len);
		if (built == SITU_OK)
			built = fzn_messages_local_message_build_lines_who(req, sizeof req, (uint8_t)FZN_CMD_MESSAGES, inner,
			                                                   inner_len, &req_len);
	} else
		built = SITU_ERR_BOUNDS;
	if (built != SITU_OK) {
		*text = 1;
		return FZN_RPC_OK;
	}
	a->row_op = FZN_MESSAGES_LOCAL_OP_LINE_ROW;
	const int rc = fzn_rpc_binary(c, req, req_len, conversations_each, a, text);
	if (rc != FZN_RPC_OK || *text) return rc;
	/* CUT BEFORE ITS STATUS, it is not whole. A STATUS malformed first is
	 * `*text` already, from fzn_rpc_binary. */
	if (a->bad || !a->status_seen) return unreadable(c);
	if (a->code != FZN_STATUS_OK)
		return fail(c, a->code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED
		               : a->code == FZN_STATUS_UNSUPPORTED ? FZN_RPC_ERR_UNKNOWN_MSG_TYPE
		                                                   : FZN_RPC_ERR_STORAGE_IO,
		            a->why[0] ? a->why : "the node refused it");
	*older = *a->total > a->cap;
	return FZN_RPC_OK;
}

int fzn_rpc_group_lines_page(fzn_rpc_t *c, const char *group, size_t group_len, size_t from,
                             fzn_rpc_group_line_t *out, size_t cap, size_t *count, int *more) {
	/* BY ITS ID OR ITS NAME, `@NAME` as the verb names a group. */
	char who[66];
	struct conversations_answer a;
	size_t total = 0;
	int text = 0, older = 0, rc;
	*count = 0;
	if (more) *more = 0;
	if (!group_len || (group_len != 64 && group_len > FZN_RPC_PEER_NAME_MAX)) return encode_failed(c);
	if (group_len == 64) memcpy(who, group, 64);
	else {
		who[0] = '@';
		memcpy(who + 1, group, group_len);
	}
	memset(&a, 0, sizeof a);
	a.group_lines = out;
	a.cap = cap;
	a.count = count;
	a.total = &total;
	rc = lines_binary(c, who, group_len == 64 ? 64 : group_len + 1, from, &a, &older, &text);
	if (!text) {
		if (more) *more = older;
		return rc;
	}
	*count = 0;
	rc = group_lines_text(c, group, group_len, from, out, cap, count, &older);
	if (more) *more = older;
	return rc;
}

int fzn_rpc_group_lines(fzn_rpc_t *c, const char *group, size_t group_len, fzn_rpc_group_line_t *out,
                         size_t cap, size_t *count) {
	return fzn_rpc_group_lines_page(c, group, group_len, 0, out, cap, count, NULL);
}

int fzn_rpc_delivery_list(fzn_rpc_t *c, fzn_rpc_delivery_list_resp_t *out) {
	/* FROM THE LINES STILL TO SETTLE, sec 1989: one request the node answers
	 * from those lines alone, kept apart as states change, where reading
	 * every line kept took seconds at 4000 and was refused past the newest
	 * 4096, and no other request was answered meanwhile (fuzzypickles,
	 * 2026-12-24). Its rows are read as everyone's are below. A node from
	 * before it calls the request malformed -- which reads as `*text` --
	 * and is asked as before, in binary where it can be. */
	memset(out, 0, sizeof(*out));
	{
		uint8_t req[8];
		uint32_t req_len = 0;
		struct conversations_answer a;
		size_t count = 0, total = 0;
		int text = 0;
		memset(&a, 0, sizeof a);
		a.deliveries = out;
		a.count = &count;
		a.total = &total;
		a.row_op = FZN_MESSAGES_LOCAL_OP_LINE_ROW;
		if (fzn_messages_local_message_build_unsettled(req, sizeof req, (uint8_t)FZN_CMD_MESSAGES, NULL, 0, &req_len)
		    == SITU_OK) {
			const int rc = fzn_rpc_binary(c, req, req_len, conversations_each, &a, &text);
			if (rc != FZN_RPC_OK) return rc;
			if (!text) {
				/* CUT BEFORE ITS STATUS, it is not whole. */
				if (!a.status_seen || a.bad) return unreadable(c);
				if (a.code == FZN_STATUS_OK) return FZN_RPC_OK;
				if (a.code != FZN_STATUS_MALFORMED)
					return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED
					                                           : FZN_RPC_ERR_STORAGE_IO,
					            a.why[0] ? a.why : "the node refused it");
			}
			memset(out, 0, sizeof(*out));
		}
	}
	/* IN BINARY, sec 1180: everyone's lines through sec 1159's request, a
	 * page of 65535 rows at a time where the verb took a reply's worth --
	 * this user's own lines to a contact, not yet settled, kept. */
	for (uint32_t from = 0;; from += 0xffffu) {
		static uint8_t inner[64], req[80];
		static const uint8_t everyone[32];
		uint32_t inner_len = 0, req_len = 0;
		struct conversations_answer a;
		size_t count = 0, total = 0;
		int text = 0;
		memset(&a, 0, sizeof a);
		a.deliveries = out;
		a.count = &count;
		a.total = &total;
		if (fzn_messages_local_lines_ask_build(inner, sizeof inner, 0u, everyone, from, 0xffffu, &inner_len)
		            != SITU_OK
		    || fzn_messages_local_message_build_lines(req, sizeof req, (uint8_t)FZN_CMD_MESSAGES, inner, inner_len,
		                                              &req_len) != SITU_OK)
			text = 1;
		else {
			const int rc = conversations_ask(c, FZN_MESSAGES_LOCAL_OP_LINES, &a, &text, req, req_len);
			if (!text && rc != FZN_RPC_OK) return rc;
		}
		if (text) {
			if (from) return unreadable(c); /* binary, then not: the node changed under us */
			return node_delivery_list(c, out);
		}
		if (a.rows < 0xffffu || from > UINT32_MAX - 2u * 0xffffu) return FZN_RPC_OK;
	}
}

int fzn_rpc_inbox_page(fzn_rpc_t *c, const char *peer, size_t peer_len, size_t from, fzn_rpc_inbox_entry_t *out,
                       size_t cap, size_t *count, int *more) {
	struct conversations_answer a;
	size_t total = 0;
	int text = 0, older = 0, rc;
	*count = 0;
	if (more) *more = 0;
	memset(&a, 0, sizeof a);
	a.lines = out;
	a.cap = cap;
	a.count = count;
	a.total = &total;
	rc = lines_binary(c, peer, peer_len, from, &a, &older, &text);
	if (!text) {
		if (more) *more = older;
		return rc;
	}
	*count = 0;
	rc = node_inbox_lines(c, peer, peer_len, from, out, cap, count, &older);
	if (more) *more = older;
	return rc;
}

int fzn_rpc_inbox_lines(fzn_rpc_t *c, const char *peer, size_t peer_len, fzn_rpc_inbox_entry_t *out,
                         size_t cap, size_t *count) {
	return fzn_rpc_inbox_page(c, peer, peer_len, 0, out, cap, count, NULL);
}


/* A PAGE AFTER A PLACE, asked in binary, sec 2006: into `a`, which names the
 * kind of rows wanted. FZN_RPC_OK with `*text` 1 where the node reads no
 * such request, a node from before it calling it malformed. */
static int lines_after_ask(fzn_rpc_t *c, const char *who, size_t who_len, fzn_rpc_lines_place_t *place, size_t cap,
                           struct conversations_answer *a, int *more, int *text) {
	uint8_t pb[64], inner[160], req[176];
	uint32_t pb_len = 0, inner_len = 0, req_len = 0;
	*text = 0;
	a->place = *place;
	a->place_wanted = 1;
	if (who_len > 65 || fzn_messages_local_place_build(pb, sizeof pb, place->begun, place->at, place->device,
	                                                   place->seq, &pb_len) != SITU_OK
	    || fzn_messages_local_lines_after_build(inner, sizeof inner, (const uint8_t *)who, (uint32_t)who_len,
	                                            (uint16_t)(cap > 0xffffu ? 0xffffu : cap), pb, pb_len, &inner_len)
	               != SITU_OK
	    || fzn_messages_local_message_build_lines_after(req, sizeof req, (uint8_t)FZN_CMD_MESSAGES, inner, inner_len,
	                                                    &req_len)
	               != SITU_OK) {
		*text = 1;
		return FZN_RPC_OK;
	}
	const int rc = conversations_ask(c, FZN_MESSAGES_LOCAL_OP_LINES_AFTER, a, text, req, req_len);
	if (*text) return FZN_RPC_OK;
	if (rc != FZN_RPC_OK) {
		/* A NODE FROM BEFORE THE REQUEST calls it malformed: asked by offset. */
		if (a->status_seen && a->code == FZN_STATUS_MALFORMED) {
			*text = 1;
			return FZN_RPC_OK;
		}
		return rc;
	}
	/* NO PLACE SAID, the page is not whole. */
	if (!a->place_seen) return unreadable(c);
	a->place.given = place->given + *a->count;
	*place = a->place;
	*more = a->place_more;
	return FZN_RPC_OK;
}

int fzn_rpc_inbox_lines_after(fzn_rpc_t *c, const char *peer, size_t peer_len, fzn_rpc_lines_place_t *place,
                               fzn_rpc_inbox_entry_t *out, size_t cap, size_t *count, int *more) {
	struct conversations_answer a;
	size_t total = 0;
	int text = 0;
	*count = 0;
	*more = 0;
	if (!place || place->begun == 2) return FZN_RPC_OK;
	memset(&a, 0, sizeof a);
	a.lines = out;
	a.cap = cap;
	a.count = count;
	a.total = &total;
	const int rc = lines_after_ask(c, peer, peer_len, place, cap, &a, more, &text);
	if (!text) return rc;
	/* BY OFFSET, from a node from before: `list message WHO FROM`, the page
	 * alone asked, as the verb pages. */
	*count = 0;
	const int trc = node_inbox_lines_from(c, peer, peer_len, &place->given, out, cap, count, more);
	if (trc == FZN_RPC_OK) place->begun = *more ? 1 : 2;
	return trc;
}

int fzn_rpc_group_lines_after(fzn_rpc_t *c, const char *group, size_t group_len, fzn_rpc_lines_place_t *place,
                               fzn_rpc_group_line_t *out, size_t cap, size_t *count, int *more) {
	struct conversations_answer a;
	char who[66];
	size_t total = 0;
	int text = 0;
	*count = 0;
	*more = 0;
	if (!place || place->begun == 2) return FZN_RPC_OK;
	if (!group_len || group_len > 64) return encode_failed(c);
	/* `@NAME` OR `@ID`... but a group's id is asked as the key it is. */
	const size_t who_len = group_len == 64 ? 64 : group_len + 1;
	if (group_len == 64)
		memcpy(who, group, 64);
	else {
		who[0] = '@';
		memcpy(who + 1, group, group_len);
	}
	memset(&a, 0, sizeof a);
	a.group_lines = out;
	a.cap = cap;
	a.count = count;
	a.total = &total;
	const int rc = lines_after_ask(c, who, who_len, place, cap, &a, more, &text);
	if (!text) return rc;
	*count = 0;
	const int trc = group_lines_text_from(c, group, group_len, &place->given, out, cap, count, more);
	if (trc == FZN_RPC_OK) place->begun = *more ? 1 : 2;
	return trc;
}

/* ---- the one search, fuzznet secs 1287-1293 ------------------------------ */

/* THE WORDS AFTER `verb search`: `with NAME`, `after STORE,KEY,SCORE,TIME`,
 * the words. Its length, or -1 when it would not fit. */
static int search_arg(char *out, size_t cap, const char *with, const char *words, const char *where,
                      const fzn_rpc_search_hit_t *after) {
	size_t n = (size_t)snprintf(out, cap, "search");
	if (n >= cap) return -1;
	if (where && *where) {
		n += (size_t)snprintf(out + n, cap - n, " %s", where);
		if (n >= cap) return -1;
	}
	if (with && *with) {
		n += (size_t)snprintf(out + n, cap - n, " with %s", with);
		if (n >= cap) return -1;
	}
	if (after) {
		char hex[2 * 48 + 1];
		if (after->key_len > 48) return -1;
		fzn_hex_encode(after->key, after->key_len, hex);
		n += (size_t)snprintf(out + n, cap - n, " after %s,%s,%" PRIu32 ",%" PRIu64, after->store, hex,
		                      after->score, after->time_ms);
		if (n >= cap) return -1;
	}
	/* NONE IN A LISTING (sec 1582), the line ending on its filter. */
	if (words && *words) n += (size_t)snprintf(out + n, cap - n, " %s", words);
	return n < cap ? (int)n : -1;
}

/* A ROW, `STORE,KEY,SCORE,TIME,SNIPPET`, the snippet escaped: 1, or 0. */
static int search_row(const char *w, size_t w_len, fzn_rpc_search_hit_t *h) {
	const char *q = w, *end = w + w_len, *f[5];
	size_t f_len[5], i;
	uint64_t score = 0;
	int cut = 0;
	memset(h, 0, sizeof *h);
	for (i = 0; i < 4; i++)
		if (!node_field(&q, end, &f[i], &f_len[i])) return 0;
	/* THE SNIPPET IS THE REST: its commas are escaped. */
	if (q > end) return 0;
	f[4] = q;
	f_len[4] = (size_t)(end - q);
	if (!f_len[0] || f_len[0] > 16 || f_len[1] % 2u || f_len[1] > 96 || !node_u64(f[2], f_len[2], &score) ||
	    score > UINT32_MAX || !node_u64(f[3], f_len[3], &h->time_ms))
		return 0;
	memcpy(h->store, f[0], f_len[0]);
	for (i = 0; i < f_len[1] / 2u; i++) {
		const int hi = hex_nibble(f[1][2 * i]), lo = hex_nibble(f[1][2 * i + 1]);
		if (hi < 0 || lo < 0) return 0;
		h->key[i] = (uint8_t)(hi << 4 | lo);
	}
	h->key_len = f_len[1] / 2u;
	h->score = (uint32_t)score;
	if (!node_unescape(f[4], f_len[4], h->snippet, sizeof h->snippet - 1, &h->snippet_len, &cut)) return 0;
	h->snippet[h->snippet_len] = '\0';
	return 1;
}

/* `ok COUNT MORE [ASKED ANSWERED LATE] ROW ...`, read into `out`. */
static int search_page_text(fzn_rpc_t *c, const char *rest, size_t rest_len, int hosts, fzn_rpc_search_page_t *out) {
	size_t at = 0, count = 0, more = 0, v[3] = {0, 0, 0}, i;
	memset(out, 0, sizeof *out);
	if (!node_number(rest, rest_len, &at, &count) || !node_number(rest, rest_len, &at, &more) ||
	    count > FZN_RPC_SEARCH_HITS_MAX)
		return unreadable(c);
	for (i = 0; hosts && i < 3; i++)
		if (!node_number(rest, rest_len, &at, &v[i])) return unreadable(c);
	for (i = 0; i < count; i++) {
		const char *w = NULL;
		size_t w_len = 0;
		const char *p = rest + at;
		if (!node_word(&p, rest + rest_len, &w, &w_len) || !search_row(w, w_len, &out->hits[i]))
			return unreadable(c);
		at = (size_t)(p - rest);
	}
	out->count = count;
	out->more = more != 0;
	out->partial = more == 2; /* the text verb's MORE 2, sec 1328 */
	out->asked = v[0];
	out->answered = v[1];
	out->late = v[2];
	return FZN_RPC_OK;
}

/* THE PAGE IN BINARY, sec 1293: a PAGE, a HIT each, then a STATUS. */
struct search_answer {
	fzn_rpc_search_page_t *out;
	size_t want;
	int bad, head_seen, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void search_each(void *ctx, const uint8_t *msg, size_t len) {
	struct search_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b, s;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_search_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK ||
	    fzn_search_local_message_validate(v) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (fzn_search_local_message_op_get(v) == FZN_SEARCH_LOCAL_OP_PAGE && !a->head_seen &&
	    fzn_search_local_message_body_page_view(v, &b) == SITU_OK) {
		a->head_seen = 1;
		a->want = fzn_search_local_page_count_get(b);
		a->out->more = fzn_search_local_page_more_get(b);
		a->out->partial = fzn_search_local_page_partial_get(b);
		a->out->asked = fzn_search_local_page_asked_get(b);
		a->out->answered = fzn_search_local_page_answered_get(b);
		a->out->late = fzn_search_local_page_late_get(b);
		return;
	}
	if (fzn_search_local_message_op_get(v) != FZN_SEARCH_LOCAL_OP_HIT || !a->head_seen ||
	    a->out->count >= a->want || a->out->count >= FZN_RPC_SEARCH_HITS_MAX ||
	    fzn_search_local_message_body_hit_view(v, &b) != SITU_OK || fzn_search_local_hit_store_view(b, &s) != SITU_OK) {
		a->bad = 1;
		return;
	}
	fzn_rpc_search_hit_t *h = &a->out->hits[a->out->count++];
	memset(h, 0, sizeof *h);
	memcpy(h->store, fzn_search_local_store_name_ptr(s), fzn_search_local_store_len_get(s));
	h->key_len = fzn_search_local_hit_key_len_get(b);
	memcpy(h->key, fzn_search_local_hit_key_ptr(b), h->key_len);
	h->score = fzn_search_local_hit_score_get(b);
	h->time_ms = fzn_search_local_hit_time_ms_get(b);
	h->snippet_len = fzn_search_local_hit_snippet_len_get(b);
	memcpy(h->snippet, fzn_search_local_hit_snippet_ptr(b), h->snippet_len);
}

/* WHOM WITH, in binary, sec 1318: the contact WITH names, as the text verb
 * resolves it -- by its name among this user's contacts on the node, or a
 * root key in 64 hex -- into `key`. FZN_RPC_OK, or the failure said: no
 * such contact, or a name two share (sec 893: refused at use). */
static int search_with_key(fzn_rpc_t *c, const char *with, uint8_t key[32]) {
	int rc;
	fzn_rpc_peer_list_resp_t peers;
	size_t found = 0, i;
	if (strlen(with) == 64 && node_key(with, 64, key)) return FZN_RPC_OK;
	memset(&peers, 0, sizeof peers);
	if ((rc = fzn_rpc_peer_list(c, &peers)) != FZN_RPC_OK) {
		fzn_rpc_peer_list_release(&peers);
		return rc;
	}
	for (i = 0; i < peers.count; i++)
		if (peers.entries[i].state == FZN_RPC_CONTACT_ACTIVE && !strcmp(peers.entries[i].name, with)) {
			memcpy(key, peers.entries[i].root_pubkey, 32);
			found++;
		}
	fzn_rpc_peer_list_release(&peers);
	if (found != 1) return fail(c, FZN_RPC_ERR_NO_PEER, found ? "two contacts share that name" : "no such contact here");
	return FZN_RPC_OK;
}

/* THE LOCAL ASK, sec 1318: OP (list or fetch), WITH, then the ask as one
 * host asks another -- the node's own K of 20, every store, no window --
 * through the generated builders. Its length into `*len`; FZN_RPC_OK, or
 * the failure said. */
static int search_ask_write(fzn_rpc_t *c, uint8_t op, const char *with, const char *words, const char *where,
                            const fzn_rpc_search_hit_t *after, uint8_t *out, size_t cap, size_t *len) {
	uint8_t ask[1600], local[1700], key[32], filter[FZN_SEARCH_FILTER_MAX], exclude[FZN_SEARCH_FILTER_MAX];
	size_t filter_len = 0, exclude_len = 0;
	uint32_t ask_len = 0, local_len = 0, n = 0;
	const char *w = words ? words : "";
	size_t w_len;
	situ_err_t err;
	int rc;
	while (*w == ' ') w++;
	w_len = strlen(w);
	memset(key, 0, sizeof key);
	if (with && *with && (rc = search_with_key(c, with, key)) != FZN_RPC_OK) return rc;
	/* NO WORDS LISTS BY THE FILTER (fuzznet sec 1582): one of the two. */
	if ((!w_len && !(where && *where)) || w_len > 255
	    || (after && (after->key_len > 48 || strlen(after->store) > 16)))
		return encode_failed(c);
	/* A FILTER, sec 1324: typed as the verb takes it, encoded here. */
	/* `not` TERMS ALONE ARE AN EXCLUSION, sec 1591: taken from the words'
	 * hits, so only beside words -- a listing names what it wants. */
	if (where && *where
	    && !fzn_search_filter_line_parts(where, strlen(where), filter, sizeof filter, &filter_len, exclude,
	                                     sizeof exclude, &exclude_len))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "not a filter: where DIM=VALUE, not DIM=VALUE");
	if (exclude_len && !w_len)
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "a filter of `not` terms alone needs words to take from");
	if (fzn_search_local_ask_build(ask, sizeof ask, (const uint8_t *)w, (uint32_t)w_len, NULL, 0, 0, 0, 20,
	                               after ? 1 : 0, after ? after->score : 0, after ? after->time_ms : 0,
	                               after ? (const uint8_t *)after->store : NULL,
	                               after ? (uint32_t)strlen(after->store) : 0, after ? after->key : NULL,
	                               after ? (uint32_t)after->key_len : 0, filter_len ? filter : NULL,
	                               (uint32_t)filter_len, NULL, 0, exclude_len ? exclude : NULL,
	                               (uint32_t)exclude_len, &ask_len)
	        != SITU_OK
	    || fzn_search_local_local_ask_build(local, sizeof local, (uint8_t)(with && *with ? 1 : 0), key, ask, ask_len,
	                                        &local_len)
	               != SITU_OK)
		return encode_failed(c);
	err = op == FZN_SEARCH_LOCAL_OP_LIST
	              ? fzn_search_local_message_build_list(out, (uint32_t)cap, (uint8_t)FZN_CMD_SEARCH, local, local_len, &n)
	              : fzn_search_local_message_build_fetch(out, (uint32_t)cap, (uint8_t)FZN_CMD_SEARCH, local, local_len,
	                                                     &n);
	if (err != SITU_OK) return encode_failed(c);
	*len = n;
	return FZN_RPC_OK;
}

/* FETCHED, then a STATUS. */
struct fetched_answer {
	size_t asked;
	int bad, seen, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void fetched_each(void *ctx, const uint8_t *msg, size_t len) {
	struct fetched_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || a->seen || len > UINT32_MAX || fzn_search_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK ||
	    fzn_search_local_message_validate(v) != SITU_OK || fzn_search_local_message_op_get(v) != FZN_SEARCH_LOCAL_OP_FETCHED ||
	    fzn_search_local_message_body_fetched_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	a->seen = 1;
	a->asked = fzn_search_local_fetched_asked_get(b);
}

/* A REFUSAL IN A STATUS, as the client says them. */
static int search_status(fzn_rpc_t *c, fzn_status_t code, const char *why) {
	if (code == FZN_STATUS_OK) return FZN_RPC_OK;
	return fail(c, code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
	            why && why[0] ? why : "the node refused it");
}

int fzn_rpc_search_fetch(fzn_rpc_t *c, const char *with, const char *words, const fzn_rpc_search_hit_t *after,
                         size_t *asked) {
	return fzn_rpc_search_fetch_where(c, with, words, NULL, after, asked);
}

int fzn_rpc_search_fetch_where(fzn_rpc_t *c, const char *with, const char *words, const char *where,
                               const fzn_rpc_search_hit_t *after, size_t *asked) {
	/* IN BINARY FIRST, sec 1318. */
	{
		uint8_t req[1200];
		size_t req_len = 0;
		struct fetched_answer a;
		int text = 0;
		if (!c || !asked) return c ? encode_failed(c) : FZN_RPC_ERR_MALFORMED;
		*asked = 0;
		const int wrc = search_ask_write(c, FZN_SEARCH_LOCAL_OP_FETCH, with, words, where, after, req, sizeof req, &req_len);
		if (wrc != FZN_RPC_OK) return wrc;
		memset(&a, 0, sizeof a);
		const int rc = fzn_rpc_binary(c, req, req_len, fetched_each, &a, &text);
		if (!text) {
			if (rc != FZN_RPC_OK) return rc;
			if (!a.status_seen || a.bad || (a.code == FZN_STATUS_OK && !a.seen)) return unreadable(c);
			*asked = a.asked;
			return search_status(c, a.code, a.why);
		}
	}
	char arg[1024];
	const char *rest = NULL;
	size_t rest_len = 0, at = 0;
	const int n = search_arg(arg, sizeof arg, with, words, where, after);
	if (n < 0) return encode_failed(c);
	const int rc = fzn_rpc_node(c, "fetch", arg, (size_t)n, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	return node_number(rest, rest_len, &at, asked) ? FZN_RPC_OK : unreadable(c);
}

int fzn_rpc_search_list(fzn_rpc_t *c, const char *with, const char *words, const fzn_rpc_search_hit_t *after,
                        fzn_rpc_search_page_t *out) {
	return fzn_rpc_search_list_where(c, with, words, NULL, after, out);
}

int fzn_rpc_search_list_where(fzn_rpc_t *c, const char *with, const char *words, const char *where,
                              const fzn_rpc_search_hit_t *after, fzn_rpc_search_page_t *out) {
	/* IN BINARY FIRST, sec 1318: a PAGE, a HIT each, then a STATUS. */
	{
		uint8_t req[1200];
		size_t req_len = 0;
		struct search_answer a;
		int text = 0;
		if (!c || !out) return c ? encode_failed(c) : FZN_RPC_ERR_MALFORMED;
		memset(out, 0, sizeof *out);
		const int wrc = search_ask_write(c, FZN_SEARCH_LOCAL_OP_LIST, with, words, where, after, req, sizeof req, &req_len);
		if (wrc != FZN_RPC_OK) return wrc;
		memset(&a, 0, sizeof a);
		a.out = out;
		const int rc = fzn_rpc_binary(c, req, req_len, search_each, &a, &text);
		if (!text) {
			if (rc != FZN_RPC_OK) return rc;
			if (!a.status_seen || a.bad) return unreadable(c);
			if (a.code != FZN_STATUS_OK) return search_status(c, a.code, a.why);
			return out->count == a.want ? FZN_RPC_OK : unreadable(c);
		}
		memset(out, 0, sizeof *out);
	}
	char arg[1024];
	const char *rest = NULL;
	size_t rest_len = 0;
	const int n = search_arg(arg, sizeof arg, with, words, where, after);
	memset(out, 0, sizeof *out);
	if (n < 0) return encode_failed(c);
	const int rc = fzn_rpc_node(c, "list", arg, (size_t)n, &rest, &rest_len);
	return rc != FZN_RPC_OK ? rc : search_page_text(c, rest, rest_len, 0, out);
}

int fzn_rpc_search_get(fzn_rpc_t *c, fzn_rpc_search_page_t *out) {
	static const uint8_t ask[] = { FZN_CMD_SEARCH, FZN_SEARCH_LOCAL_OP_GET };
	struct search_answer a;
	int text = 0;
	memset(out, 0, sizeof *out);
	memset(&a, 0, sizeof a);
	a.out = out;
	const int rc = fzn_rpc_binary(c, ask, sizeof ask, search_each, &a, &text);
	if (text) {
		const char *rest = NULL;
		size_t rest_len = 0;
		const int trc = fzn_rpc_node(c, "get", "search", 6, &rest, &rest_len);
		return trc != FZN_RPC_OK ? trc : search_page_text(c, rest, rest_len, 1, out);
	}
	if (rc != FZN_RPC_OK) return rc;
	/* A PAGE CUT BEFORE ITS STATUS, or short of the hits its head promised,
	 * is not a page. */
	if (!a.status_seen || a.bad) return unreadable(c);
	if (a.code != FZN_STATUS_OK)
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	return out->count == a.want ? FZN_RPC_OK : unreadable(c);
}

/* ---- a procedure called in binary, sec 1411 ----------------------------- */

struct procedure_answer {
	uint8_t *out;
	size_t cap, len;
	int bad, over, status_seen, after_status;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void procedure_each(void *ctx, const uint8_t *msg, size_t len) {
	struct procedure_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	/* NOTHING AFTER THE STATUS: it ends the answer. */
	if (a->status_seen) {
		a->bad = 1;
		return;
	}
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (!fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (len > UINT32_MAX || fzn_rrpc_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_rrpc_local_message_validate(v) != SITU_OK || fzn_rrpc_local_message_op_get(v) != FZN_RRPC_LOCAL_OP_PART
	    || fzn_rrpc_local_message_body_part_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	/* WHAT DOES NOT FIT IS COUNTED, not kept: the caller is told how much
	 * room the whole answer wants. */
	if (a->len + fzn_rrpc_local_part_bytes_len(b) > a->cap)
		a->over = 1;
	else
		memcpy(a->out + a->len, fzn_rrpc_local_part_bytes_ptr(b), fzn_rrpc_local_part_bytes_len(b));
	a->len += fzn_rrpc_local_part_bytes_len(b);
}

/* A NAME AS `call NAME` TAKES IT, checked here as well as on the node: the
 * node says a bad one with a first STATUS malformed, which is also how a
 * node from before the binary call answers any, so the two could not be
 * told apart. */
static int procedure_name_ok(const char *name) {
	size_t i, n = name ? strlen(name) : 0u;
	for (i = 0; i < n; i++)
		if (!((name[i] >= 'a' && name[i] <= 'z') || (name[i] >= '0' && name[i] <= '9'))) return 0;
	return n && n <= FZN_RPC_PROCEDURE_NAME_MAX;
}

/* ASKED IN BINARY; `asks_text`, where given, set 1 for a node of before,
 * whose text verb the caller asks instead, and nothing else said. */
static int procedure_asked(fzn_rpc_t *c, const uint8_t *host, const char *name, const uint8_t *args, size_t args_len,
                           uint8_t *out, size_t cap, size_t *out_len, int *asks_text) {
	static uint8_t body[FZN_LOCAL_BINARY_MAX], req[FZN_LOCAL_BINARY_MAX];
	uint32_t body_len = 0, n = 0;
	struct procedure_answer a;
	int text = 0, rc;
	if (!c || !out_len || (cap && !out)) return FZN_RPC_ERR_MALFORMED;
	*out_len = 0;
	if (!procedure_name_ok(name) || (args_len && !args) || (host && args_len > FZN_RPC_PROCEDURE_AT_MAX)
	    || (host ? fzn_rrpc_local_call_at_build(body, sizeof body, host, (const uint8_t *)name, (uint32_t)strlen(name),
	                                            args, (uint32_t)args_len, &body_len)
	             : fzn_rrpc_local_call_build(body, sizeof body, (const uint8_t *)name, (uint32_t)strlen(name), args,
	                                         (uint32_t)args_len, &body_len)) != SITU_OK
	    || (host ? fzn_rrpc_local_message_build_call_at(req, sizeof req, (uint8_t)FZN_CMD_RRPC, body, body_len, &n)
	             : fzn_rrpc_local_message_build_call(req, sizeof req, (uint8_t)FZN_CMD_RRPC, body, body_len, &n)) != SITU_OK)
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "a procedure's name is 1 to 32 of a-z and 0-9, its arguments "
		                                      "what one local message holds, or 4096 bytes between hosts");
	memset(&a, 0, sizeof a);
	a.out = out;
	a.cap = cap;
	rc = fzn_rpc_binary(c, req, n, procedure_each, &a, &text);
	if (rc != FZN_RPC_OK) return rc;
	/* A NODE FROM BEFORE THE BINARY CALL: its text `call` escapes the answer
	 * onto one line, which is the caller's to page if it must. */
	if (text && asks_text) {
		*asks_text = 1;
		return FZN_RPC_OK;
	}
	if (text) return fail(c, FZN_RPC_ERR_UNKNOWN_MSG_TYPE, "this node takes no binary call; ask `call` in text");
	if (a.bad || !a.status_seen) return unreadable(c); /* an answer cut short */
	if (a.code != FZN_STATUS_OK) {
		const int code = a.code == FZN_STATUS_DENIED        ? FZN_RPC_ERR_NOT_AUTHORIZED
		                 : a.code == FZN_STATUS_MALFORMED   ? FZN_RPC_ERR_MALFORMED
		                 : a.code == FZN_STATUS_UNSUPPORTED ? FZN_RPC_ERR_UNKNOWN_MSG_TYPE
		                                                    : FZN_RPC_ERR_STORAGE_IO;
		return fail(c, code, a.why[0] ? a.why : "the procedure was refused");
	}
	*out_len = a.len;
	if (a.over) return fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "the answer is longer than the room given; *out_len says how long");
	return FZN_RPC_OK;
}

static int procedure_called(fzn_rpc_t *c, const uint8_t *host, const char *name, const uint8_t *args, size_t args_len,
                            uint8_t *out, size_t cap, size_t *out_len) {
	return procedure_asked(c, host, name, args, args_len, out, cap, out_len, NULL);
}

int fzn_rpc_procedure(fzn_rpc_t *c, const char *name, const uint8_t *args, size_t args_len, uint8_t *out,
                      size_t cap, size_t *out_len) {
	return procedure_called(c, NULL, name, args, args_len, out, cap, out_len);
}

int fzn_rpc_procedure_at(fzn_rpc_t *c, const uint8_t host[32], const char *name, const uint8_t *args, size_t args_len,
                         uint8_t *out, size_t cap, size_t *out_len) {
	if (!host) return FZN_RPC_ERR_MALFORMED;
	return procedure_called(c, host, name, args, args_len, out, cap, out_len);
}

/* WHO MAY LOG IN, AND THE VISITS MADE, IN BINARY, sec 1959
 * (node/logins_local.situ): each call asked so first, and by its verb where
 * the node is one of before, which answers a STATUS malformed. A reading's
 * rows come as one op, each handed to `row` with its body; then a STATUS. */
struct logins_answer {
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
	situ_err_t (*body)(situ_view_t message, situ_view_t *out); /* the rows' op, NULL for none */
	int (*row)(void *ctx, situ_view_t body);                    /* 0 where the row will not read */
	void *ctx;
};

static void logins_each(void *ctx, const uint8_t *msg, size_t len) {
	struct logins_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (!a->body || a->status_seen || len > UINT32_MAX || fzn_logins_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_logins_local_message_validate(v) != SITU_OK || a->body(v, &b) != SITU_OK || !a->row(a->ctx, b))
		a->bad = 1;
}

/* THE REQUEST, BUILD's body under MSG_BUILD's message, into `req`: its length in
 * `n`, 0 where it will not build. */
#define LOGINS_REQUEST(req, n, msg_build, build, ...)                                                          \
	do {                                                                                                   \
		uint8_t body_[FZN_LOCAL_BINARY_MAX - 2u];                                                      \
		uint32_t body_len_ = 0, n_ = 0;                                                                \
		(n) = build(body_, sizeof body_, __VA_ARGS__, &body_len_) == SITU_OK                           \
		              && msg_build(req, sizeof req, (uint8_t)FZN_CMD_LOGINS, body_, body_len_, &n_) == SITU_OK \
		          ? (size_t)n_                                                                         \
		          : (size_t)0;                                                                         \
	} while (0)

/* ASKED IN BINARY: FZN_RPC_OK with *text 0 once answered, the rows handed on;
 * *text 1 for a node of before, whose verb is to be asked instead. */
static int logins_binary(fzn_rpc_t *c, const uint8_t *req, size_t req_len, struct logins_answer *a, int *text) {
	*text = 0;
	if (!req_len) return encode_failed(c);
	const int rc = fzn_rpc_binary(c, req, req_len, logins_each, a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a->bad || !a->status_seen) return unreadable(c); /* an answer cut short */
	if (a->code != FZN_STATUS_OK)
		return fail(c,
		            a->code == FZN_STATUS_DENIED        ? FZN_RPC_ERR_NOT_AUTHORIZED
		            : a->code == FZN_STATUS_MALFORMED   ? FZN_RPC_ERR_MALFORMED
		            : a->code == FZN_STATUS_UNSUPPORTED ? FZN_RPC_ERR_UNKNOWN_MSG_TYPE
		                                                : FZN_RPC_ERR_STORAGE_IO,
		            a->why[0] ? a->why : "the node refused it");
	return FZN_RPC_OK;
}

/* A NAME OR WORD THAT FITS ITS FIELD: 1 to `max` bytes. */
static int str_len_ok(const char *s, size_t max) { return s && *s && strlen(s) <= max; }

/* A MESSAGE WITH NO BODY: its two bytes. */
#define LOGINS_BARE(req, n, op) ((req)[0] = (uint8_t)FZN_CMD_LOGINS, (req)[1] = (uint8_t)(op), (n) = 2u)

/* ASKED IN BINARY FIRST: returned where the node read it, else on to the verb. */
#define LOGINS_FIRST(req, n, a)                                                    \
	do {                                                                       \
		int text_ = 0;                                                     \
		if (n) {                                                           \
			const int brc_ = logins_binary(c, req, n, &(a), &text_);    \
			if (!text_) return brc_;                                   \
		}                                                                  \
	} while (0)

struct login_rows {
	fzn_rpc_login_t *rows;
	size_t cap, *count;
};

static int login_row_read(void *ctx, situ_view_t b) {
	struct login_rows *l = ctx;
	const uint32_t p = fzn_logins_local_login_row_principal_len(b), a = fzn_logins_local_login_row_attributes_len(b);
	if (*l->count >= l->cap) return 1; /* as the verb's pages: what has room */
	if (p > FZN_RPC_LOGIN_PRINCIPAL_MAX || a > FZN_RPC_LOGIN_ATTRIBUTES_MAX) return 0;
	fzn_rpc_login_t *r = &l->rows[(*l->count)++];
	memcpy(r->principal, fzn_logins_local_login_row_principal_ptr(b), p);
	r->principal[p] = '\0';
	memcpy(r->attributes, fzn_logins_local_login_row_attributes_ptr(b), a);
	r->attributes[a] = '\0';
	return 1;
}

static int password_row_read(void *ctx, situ_view_t b) {
	*(int *)ctx = fzn_logins_local_password_row_state_get(b);
	return 1;
}

static int visit_row_read(void *ctx, situ_view_t b) {
	fzn_hex_encode(fzn_logins_local_visit_row_host_ptr(b), 32, (char *)ctx);
	return 1;
}

static int id_row_read(void *ctx, situ_view_t b) {
	memcpy(ctx, fzn_logins_local_id_row_id_ptr(b), 8);
	((char *)ctx)[8] = '\0';
	return 1;
}

struct where_read {
	char *where;
	int *inside;
};

static int where_row_read(void *ctx, situ_view_t b) {
	struct where_read *w = ctx;
	const int n = snprintf(w->where, FZN_RPC_VISIT_WHERE_MAX + 1, "%.*s %u", (int)fzn_logins_local_where_row_where_len(b),
	                       (const char *)fzn_logins_local_where_row_where_ptr(b), (unsigned)fzn_logins_local_where_row_port_get(b));
	*w->inside = fzn_logins_local_where_row_inside_get(b);
	return n > 0 && n <= FZN_RPC_VISIT_WHERE_MAX;
}

struct default_read {
	int *from, *chosen;
};

static int default_row_read(void *ctx, situ_view_t b) {
	struct default_read *d = ctx;
	*d->from = (int)fzn_logins_local_rule_default_row_from_get(b) - 2;
	*d->chosen = fzn_logins_local_rule_default_row_chosen_get(b);
	return *d->from != FZN_RPC_RULE_FROM_BUILT; /* the row says what is followed, never "the build's" */
}

/* A MACHINE'S KEY from its hex, or NULL for every one: 0 where it is neither. */
static int logins_host(const char *host, uint8_t key[32], uint8_t *all) {
	*all = !host;
	memset(key, 0, 32);
	return !host || (strlen(host) == 64 && node_key(host, 64, key));
}

/* MORE OF THE LOGINS, AND THE ESTATE'S RULES, IN BINARY, sec 1974: each
 * asked so first and *text 1 where the node is one of before, or the
 * request will not go in its fields, so that its verb is asked instead. */

/* ASKED IN BINARY, or *text 1 where nothing was built. */
static int more_binary(fzn_rpc_t *c, const uint8_t *req, size_t n, struct logins_answer *a, int *text) {
	if (!n) {
		*text = 1;
		return FZN_RPC_OK;
	}
	return logins_binary(c, req, n, a, text);
}

struct certificate_rows {
	fzn_rpc_login_certificate_t *rows;
	size_t cap, *count;
};

static int certificate_row_read(void *ctx, situ_view_t b) {
	struct certificate_rows *l = ctx;
	const uint32_t p = fzn_logins_local_certificate_row_principal_len(b), n = fzn_logins_local_certificate_row_label_len(b);
	if (*l->count >= l->cap) return 1; /* as the verb's pages: what has room */
	if (p > FZN_RPC_LOGIN_PRINCIPAL_MAX || n > FZN_RPC_LOGIN_LABEL_MAX) return 0;
	fzn_rpc_login_certificate_t *r = &l->rows[(*l->count)++];
	memcpy(r->principal, fzn_logins_local_certificate_row_principal_ptr(b), p);
	r->principal[p] = '\0';
	memcpy(r->sha256, fzn_logins_local_certificate_row_sha256_ptr(b), 32);
	memcpy(r->label, fzn_logins_local_certificate_row_label_ptr(b), n);
	r->label[n] = '\0';
	return 1;
}

static int certificates_binary(fzn_rpc_t *c, fzn_rpc_login_certificate_t *rows, size_t cap, size_t *count, int *text) {
	uint8_t req[2];
	size_t n;
	struct certificate_rows l = { rows, cap, count };
	struct logins_answer a = { 0 };
	a.body = fzn_logins_local_message_body_certificate_row_view;
	a.row = certificate_row_read;
	a.ctx = &l;
	LOGINS_BARE(req, n, FZN_LOGINS_LOCAL_OP_CERTIFICATES);
	return more_binary(c, req, n, &a, text);
}

static int certificate_set_binary(fzn_rpc_t *c, const char *principal, const uint8_t sha256[32], const char *label,
                                  int *text) {
	uint8_t req[2 + 2 + FZN_RPC_LOGIN_PRINCIPAL_MAX + 32 + FZN_RPC_LOGIN_LABEL_MAX];
	size_t n = 0;
	struct logins_answer a = { 0 };
	if (str_len_ok(principal, FZN_RPC_LOGIN_PRINCIPAL_MAX) && sha256 && strlen(label ? label : "") <= FZN_RPC_LOGIN_LABEL_MAX)
		LOGINS_REQUEST(req, n, fzn_logins_local_message_build_certificate_set, fzn_logins_local_certificate_row_build,
		               (const uint8_t *)principal, (uint32_t)strlen(principal), sha256,
		               (const uint8_t *)(label ? label : ""), (uint32_t)strlen(label ? label : ""));
	return more_binary(c, req, n, &a, text);
}

static int certificate_remove_binary(fzn_rpc_t *c, const uint8_t sha256[32], int *text) {
	uint8_t req[2 + 32];
	size_t n = 0;
	struct logins_answer a = { 0 };
	if (sha256)
		LOGINS_REQUEST(req, n, fzn_logins_local_message_build_certificate_out, fzn_logins_local_certificate_out_build,
		               sha256);
	return more_binary(c, req, n, &a, text);
}

struct authority_rows {
	fzn_rpc_login_authority_t *rows;
	size_t cap, *count;
};

/* EVERY ONE COUNTED, the first `cap` written (sec 1825). */
static int authority_row_read(void *ctx, situ_view_t b) {
	struct authority_rows *l = ctx;
	fzn_rpc_login_authority_t one, *const r = *l->count < l->cap ? &l->rows[*l->count] : &one;
	memcpy(r->host, fzn_logins_local_authority_row_host_ptr(b), 32);
	r->how = fzn_logins_local_authority_row_how_get(b);
	(*l->count)++;
	return 1;
}

static int authorities_binary(fzn_rpc_t *c, const char *audience, fzn_rpc_login_authority_t *rows, size_t cap,
                              size_t *count, int *text) {
	uint8_t req[2 + 1 + 16];
	size_t n;
	struct authority_rows l = { rows, cap, count };
	struct logins_answer a = { 0 };
	a.body = fzn_logins_local_message_body_authority_row_view;
	a.row = authority_row_read;
	a.ctx = &l;
	LOGINS_REQUEST(req, n, fzn_logins_local_message_build_authorities, fzn_logins_local_logins_ask_build,
	               (const uint8_t *)audience, (uint32_t)strlen(audience));
	const int rc = more_binary(c, req, n, &a, text);
	if (*text) *count = 0;
	return rc;
}

static int grant_binary(fzn_rpc_t *c, const char *audience, const uint8_t key[32], int may_answer, int *text) {
	uint8_t req[2 + 1 + 16 + 32 + 1];
	size_t n;
	struct logins_answer a = { 0 };
	LOGINS_REQUEST(req, n, fzn_logins_local_message_build_grant, fzn_logins_local_grant_build, (const uint8_t *)audience,
	               (uint32_t)strlen(audience), key, (uint8_t)(may_answer != 0));
	return more_binary(c, req, n, &a, text);
}

struct ask_read {
	int *admit;
	char *why;
	size_t why_cap;
};

static int login_answer_read(void *ctx, situ_view_t b) {
	struct ask_read *k = ctx;
	const unsigned answer = fzn_logins_local_login_answer_answer_get(b);
	const unsigned long seconds = (unsigned long)fzn_logins_local_login_answer_seconds_get(b);
	*k->admit = answer == 1u ? 1 : answer == 2u ? -1 : 0;
	if (answer == 2u && !seconds) return 0;
	if (!k->why || !k->why_cap) return 1;
	if (answer == 2u)
		snprintf(k->why, k->why_cap, "too many logins at once, ask again in %lu s", seconds);
	else if (!answer)
		snprintf(k->why, k->why_cap, "%.*s", (int)fzn_logins_local_login_answer_why_len(b),
		         (const char *)fzn_logins_local_login_answer_why_ptr(b));
	return 1;
}

static int login_ask_binary(fzn_rpc_t *c, const char *audience, const char *principal, const char *password,
                            int *admit, char *why, size_t why_cap, int *text) {
	uint8_t req[2 + 3 + 16 + FZN_RPC_LOGIN_PRINCIPAL_MAX + 128];
	size_t n = 0;
	struct ask_read k = { admit, why, why_cap };
	struct logins_answer a = { 0 };
	a.body = fzn_logins_local_message_body_login_answer_view;
	a.row = login_answer_read;
	a.ctx = &k;
	if (str_len_ok(principal, FZN_RPC_LOGIN_PRINCIPAL_MAX) && str_len_ok(password, 128))
		LOGINS_REQUEST(req, n, fzn_logins_local_message_build_login_ask, fzn_logins_local_login_ask_build,
		               (const uint8_t *)audience, (uint32_t)strlen(audience), (const uint8_t *)principal,
		               (uint32_t)strlen(principal), (const uint8_t *)password, (uint32_t)strlen(password));
	const int rc = more_binary(c, req, n, &a, text);
	memset(req, 0, sizeof req);
	if (*text) {
		*admit = 0;
		if (why && why_cap) why[0] = '\0';
	}
	return rc;
}

static int form_set_binary(fzn_rpc_t *c, const char *audience, const char *form, int take, int *text) {
	uint8_t req[2 + 2 + 16 + 32 + 1];
	size_t n = 0;
	struct logins_answer a = { 0 };
	if (str_len_ok(form, 32) && !strchr(form, ' '))
		LOGINS_REQUEST(req, n, fzn_logins_local_message_build_form_set, fzn_logins_local_form_set_build,
		               (const uint8_t *)audience, (uint32_t)strlen(audience), (const uint8_t *)form,
		               (uint32_t)strlen(form), (uint8_t)(take != 0));
	return more_binary(c, req, n, &a, text);
}

struct who_read {
	char *principal;
	int *all;
};

static int visit_who_row_read(void *ctx, situ_view_t b) {
	struct who_read *w = ctx;
	const uint32_t p = fzn_logins_local_visit_who_row_principal_len(b);
	memcpy(w->principal, fzn_logins_local_visit_who_row_principal_ptr(b), p);
	w->principal[p] = '\0';
	*w->all = fzn_logins_local_visit_who_row_all_get(b);
	return 1;
}

static int visit_who_binary(fzn_rpc_t *c, char principal[114], int *all, int *text) {
	uint8_t req[2];
	size_t n;
	struct who_read w = { principal, all };
	struct logins_answer a = { 0 };
	a.body = fzn_logins_local_message_body_visit_who_row_view;
	a.row = visit_who_row_read;
	a.ctx = &w;
	LOGINS_BARE(req, n, FZN_LOGINS_LOCAL_OP_VISIT_WHO);
	return more_binary(c, req, n, &a, text);
}

static int why_row_read(void *ctx, situ_view_t b) {
	fzn_rpc_visit_why_t *out = ctx;
	out->level = fzn_logins_local_why_row_level_get(b);
	snprintf(out->rule, sizeof out->rule, "%.*s", (int)fzn_logins_local_why_row_rule_len(b),
	         (const char *)fzn_logins_local_why_row_rule_ptr(b));
	snprintf(out->by, sizeof out->by, "%.*s", (int)fzn_logins_local_why_row_by_len(b),
	         (const char *)fzn_logins_local_why_row_by_ptr(b));
	out->open = fzn_logins_local_why_row_open_get(b);
	out->login = fzn_logins_local_why_row_login_get(b);
	return 1;
}

static int visit_why_binary(fzn_rpc_t *c, const char *principal, const char *what, fzn_rpc_visit_why_t *out, int *text) {
	uint8_t req[2 + 2 + 127 + 32];
	size_t n = 0;
	struct logins_answer a = { 0 };
	a.body = fzn_logins_local_message_body_why_row_view;
	a.row = why_row_read;
	a.ctx = out;
	if (str_len_ok(principal, 127) && strlen(what ? what : "") <= 32)
		LOGINS_REQUEST(req, n, fzn_logins_local_message_build_visit_why, fzn_logins_local_visit_why_build,
		               (const uint8_t *)principal, (uint32_t)strlen(principal), (const uint8_t *)(what ? what : ""),
		               (uint32_t)strlen(what ? what : ""));
	const int rc = more_binary(c, req, n, &a, text);
	if (*text) memset(out, 0, sizeof *out);
	return rc;
}

struct rule_each {
	void (*each)(void *ctx, const fzn_rpc_visit_rule_t *r);
	void *ctx;
};

static int rule_row_read(void *ctx, situ_view_t b) {
	struct rule_each *e = ctx;
	fzn_rpc_visit_rule_t r;
	const uint32_t w = fzn_logins_local_rule_row_what_len(b), m = fzn_logins_local_rule_row_machines_len(b),
	               who = fzn_logins_local_rule_row_who_len(b);
	if (m % 16u || m / 16u > FZN_RPC_RULE_MACHINES || who >= sizeof r.who) return 0;
	memset(&r, 0, sizeof r);
	memcpy(r.id, fzn_logins_local_rule_row_id_ptr(b), 8);
	r.level = fzn_logins_local_rule_row_level_get(b);
	r.still = fzn_logins_local_rule_row_still_get(b);
	memcpy(r.what, fzn_logins_local_rule_row_what_ptr(b), w);
	for (uint32_t i = 0; i < m / 16u; i++) memcpy(r.machines[i], fzn_logins_local_rule_row_machines_ptr(b) + 16u * i, 16);
	r.machine_count = m / 16u;
	r.until_s = fzn_logins_local_rule_row_until_get(b);
	memcpy(r.who, fzn_logins_local_rule_row_who_ptr(b), who);
	e->each(e->ctx, &r);
	return 1;
}

static int visit_rules_binary(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_visit_rule_t *r), void *ctx, int *text) {
	uint8_t req[2];
	size_t n;
	struct rule_each e = { each, ctx };
	struct logins_answer a = { 0 };
	a.body = fzn_logins_local_message_body_rule_row_view;
	a.row = rule_row_read;
	a.ctx = &e;
	LOGINS_BARE(req, n, FZN_LOGINS_LOCAL_OP_RULES);
	return more_binary(c, req, n, &a, text);
}

static int visit_rule_add_binary(fzn_rpc_t *c, const fzn_rpc_visit_rule_t *r, char id[9], int *text) {
	uint8_t req[2 + 5 + 32 + 16 * FZN_RPC_RULE_MACHINES + 8 + 127], machines[16 * FZN_RPC_RULE_MACHINES];
	size_t n = 0, i;
	struct logins_answer a = { 0 };
	a.body = fzn_logins_local_message_body_id_row_view;
	a.row = id_row_read;
	a.ctx = id;
	/* A MACHINE BY ITS SIXTEEN DIGITS, as the rule names it; any other the verb's. */
	for (i = 0; i < r->machine_count && strlen(r->machines[i]) == 16; i++) memcpy(machines + 16 * i, r->machines[i], 16);
	if (i == r->machine_count && str_len_ok(r->who, 127) && strlen(r->what) <= 32)
		LOGINS_REQUEST(req, n, fzn_logins_local_message_build_rule_add, fzn_logins_local_rule_add_build,
		               (uint8_t)r->level, (uint8_t)(r->still != 0), (const uint8_t *)r->what, (uint32_t)strlen(r->what),
		               machines, (uint32_t)(16 * r->machine_count), r->until_s, (const uint8_t *)r->who,
		               (uint32_t)strlen(r->who));
	const int rc = more_binary(c, req, n, &a, text);
	if (*text) id[0] = '\0';
	return rc;
}

struct member_each {
	void (*each)(void *ctx, const fzn_rpc_visit_member_t *m);
	void *ctx;
};

static int member_row_read(void *ctx, situ_view_t b) {
	struct member_each *e = ctx;
	fzn_rpc_visit_member_t m;
	const uint32_t g = fzn_logins_local_member_row_group_len(b), who = fzn_logins_local_member_row_who_len(b);
	if (g >= sizeof m.group || who >= sizeof m.who) return 0;
	memset(&m, 0, sizeof m);
	memcpy(m.id, fzn_logins_local_member_row_id_ptr(b), 8);
	memcpy(m.group, fzn_logins_local_member_row_group_ptr(b), g);
	memcpy(m.who, fzn_logins_local_member_row_who_ptr(b), who);
	if (e->each) e->each(e->ctx, &m);
	return 1;
}

static int visit_members_binary(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_visit_member_t *m), void *ctx,
                                int *text) {
	uint8_t req[2];
	size_t n;
	struct member_each e = { each, ctx };
	struct logins_answer a = { 0 };
	a.body = fzn_logins_local_message_body_member_row_view;
	a.row = member_row_read;
	a.ctx = &e;
	LOGINS_BARE(req, n, FZN_LOGINS_LOCAL_OP_MEMBERS);
	return more_binary(c, req, n, &a, text);
}

/* WHO MAY LOG IN, fuzznet sec 1737: `list login`, `set login`, `remove
 * login`, `set login-password`, `grant login|auth` and `ask login`. */

/* AN AUDIENCE IS ONE WORD, 1 to 16 of a-z, 0-9 and `-`, as the node reads
 * it: refused here rather than sent, since a space would split it and make
 * the next word the principal -- a login for somebody nobody named
 * (fuzzypickles, inbox 20261208T1923Z). */
static int login_audience_ok(fzn_rpc_t *c, const char *audience) {
	size_t n = audience ? strlen(audience) : 0;
	for (size_t i = 0; i < n; i++)
		if (!((audience[i] >= 'a' && audience[i] <= 'z') || (audience[i] >= '0' && audience[i] <= '9') ||
		      audience[i] == '-'))
			n = 0;
	if (n && n <= 16) return 1;
	node_unasked(c, FZN_RPC_ERR_MALFORMED, "what a login is for is one word of a-z, 0-9 and -, at most 16");
	return 0;
}
int fzn_rpc_login_list(fzn_rpc_t *c, const char *audience, fzn_rpc_login_t *rows, size_t cap,
                       size_t *count) {
	char after[3 * FZN_RPC_LOGIN_PRINCIPAL_MAX + 1] = "";
	*count = 0;
	if (!login_audience_ok(c, audience)) return FZN_RPC_ERR_MALFORMED;
	{
		uint8_t req[32];
		size_t n;
		struct login_rows l = { rows, cap, count };
		struct logins_answer a = { 0 };
		a.body = fzn_logins_local_message_body_login_row_view;
		a.row = login_row_read;
		a.ctx = &l;
		LOGINS_REQUEST(req, n, fzn_logins_local_message_build_logins, fzn_logins_local_logins_ask_build,
		               (const uint8_t *)audience, (uint32_t)strlen(audience));
		LOGINS_FIRST(req, n, a);
	}
	for (;;) {
		char arg[sizeof after + 64];
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, first = 0, shown = 0, more = 0;
		const int arg_len = snprintf(arg, sizeof arg, "login %s%s%s", audience, after[0] ? " after " : "", after);
		if (arg_len < 0 || (size_t)arg_len >= sizeof arg) return encode_failed(c);
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)arg_len, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &first) || !node_number(rest, rest_len, &at, &shown) ||
		    !node_number(rest, rest_len, &at, &more))
			return unreadable(c);
		for (size_t i = 0; i < shown; i++) {
			while (at < rest_len && rest[at] == ' ') at++;
			const char *row = rest + at, *end = memchr(row, ' ', rest_len - at);
			const size_t row_len = end ? (size_t)(end - row) : rest_len - at;
			const char *comma = memchr(row, ',', row_len);
			at += row_len;
			if (!comma) return unreadable(c);
			if (*count >= cap) return FZN_RPC_OK;
			fzn_rpc_login_t *r = &rows[*count];
			size_t p_len = 0, a_len = 0;
			const size_t a_raw = row_len - (size_t)(comma - row) - 1u;
			if (!fzn_unescape((const uint8_t *)row, (size_t)(comma - row), (uint8_t *)r->principal,
			                  FZN_RPC_LOGIN_PRINCIPAL_MAX, &p_len))
				return unreadable(c);
			r->principal[p_len] = '\0';
			if (a_raw == 1 && comma[1] == '-') {
				a_len = 0;
			} else if (!fzn_unescape((const uint8_t *)comma + 1, a_raw, (uint8_t *)r->attributes,
			                         FZN_RPC_LOGIN_ATTRIBUTES_MAX, &a_len)) {
				return unreadable(c);
			}
			r->attributes[a_len] = '\0';
			(*count)++;
			/* THE NEXT PAGE AFTER THIS ROW'S NAME, not at a number, which
			 * a login added or removed meanwhile would move. */
			if ((size_t)(comma - row) >= sizeof after) return unreadable(c);
			snprintf(after, sizeof after, "%.*s", (int)(comma - row), row);
		}
		if (!more || !shown) return FZN_RPC_OK;
	}
}

int fzn_rpc_login_set(fzn_rpc_t *c, const char *audience, const char *principal,
                      const char *attributes) {
	char p[3 * FZN_RPC_LOGIN_PRINCIPAL_MAX + 1], arg[FZN_REQUEST_MAX];
	if (!login_audience_ok(c, audience)) return FZN_RPC_ERR_MALFORMED;
	if (str_len_ok(principal, FZN_RPC_LOGIN_PRINCIPAL_MAX) && strlen(attributes ? attributes : "") <= FZN_RPC_LOGIN_ATTRIBUTES_MAX) {
		uint8_t req[2 + 3 + 16 + FZN_RPC_LOGIN_PRINCIPAL_MAX + FZN_RPC_LOGIN_ATTRIBUTES_MAX];
		size_t n;
		struct logins_answer a = { 0 };
		LOGINS_REQUEST(req, n, fzn_logins_local_message_build_login_set, fzn_logins_local_login_set_build,
		               (const uint8_t *)audience, (uint32_t)strlen(audience), (const uint8_t *)principal,
		               (uint32_t)strlen(principal), (const uint8_t *)(attributes ? attributes : ""),
		               (uint32_t)strlen(attributes ? attributes : ""));
		LOGINS_FIRST(req, n, a);
	}
	const size_t p_len = node_escape(principal, strlen(principal), p, sizeof p);
	if (!p_len) return encode_failed(c);
	/* THE ATTRIBUTES ARE THE REST OF THE LINE, %XX undone: escaped only
	 * where a byte would break the grammar, so a space stays a space. */
	char a[3 * FZN_RPC_LOGIN_ATTRIBUTES_MAX + 1];
	size_t a_len = 0;
	for (const char *q = attributes ? attributes : ""; *q && a_len + 4 < sizeof a; q++) {
		const unsigned char ch = (unsigned char)*q;
		if (ch == '%' || ch < 0x20 || ch == 0x7f)
			a_len += (size_t)snprintf(a + a_len, sizeof a - a_len, "%%%02x", ch);
		else
			a[a_len++] = (char)ch;
	}
	a[a_len] = '\0';
	return node_ack(c, "set", arg,
	                snprintf(arg, sizeof arg, "login %s %.*s%s%s", audience, (int)p_len, p,
	                         a_len ? " " : "", a));
}

int fzn_rpc_login_remove(fzn_rpc_t *c, const char *audience, const char *principal) {
	char p[3 * FZN_RPC_LOGIN_PRINCIPAL_MAX + 1], arg[FZN_REQUEST_MAX];
	if (!login_audience_ok(c, audience)) return FZN_RPC_ERR_MALFORMED;
	if (str_len_ok(principal, FZN_RPC_LOGIN_PRINCIPAL_MAX)) {
		uint8_t req[2 + 2 + 16 + FZN_RPC_LOGIN_PRINCIPAL_MAX];
		size_t n;
		struct logins_answer a = { 0 };
		LOGINS_REQUEST(req, n, fzn_logins_local_message_build_login_remove, fzn_logins_local_login_remove_build,
		               (const uint8_t *)audience, (uint32_t)strlen(audience), (const uint8_t *)principal,
		               (uint32_t)strlen(principal));
		LOGINS_FIRST(req, n, a);
	}
	const size_t p_len = node_escape(principal, strlen(principal), p, sizeof p);
	if (!p_len) return encode_failed(c);
	return node_ack(c, "remove", arg,
	                snprintf(arg, sizeof arg, "login %s %.*s", audience, (int)p_len, p));
}

/* THE DOOR AND THE VISITS IN BINARY, sec 2001 (node/logins_local.situ, ops
 * 180 on): each asked so first, and by its verb where the node is one of
 * before or the request will not go in its fields. */

struct door_read {
	char *out;
	size_t cap;
	int got, over;
};

static int door_row_read(void *ctx, situ_view_t b) {
	struct door_read *d = ctx;
	const uint32_t n = fzn_logins_local_door_value_row_value_len(b);
	d->got = 1;
	d->out[0] = '\0';
	if (!fzn_logins_local_door_value_row_set_get(b)) return 1; /* nobody set it: "" */
	if (n >= d->cap) {
		d->over = 1;
		return 1;
	}
	memcpy(d->out, fzn_logins_local_door_value_row_value_ptr(b), n);
	d->out[n] = '\0';
	return 1;
}

/* `key` AS IT STANDS, raw, "" where none is set: the host's, or the estate's
 * where `estate`; *text 1 for the verb. */
static int door_binary(fzn_rpc_t *c, int estate, const char *key, char *out, size_t cap, int *text) {
	uint8_t req[2 + 2 + 64];
	size_t n = 0;
	struct door_read d = { out, cap, 0, 0 };
	struct logins_answer a = { 0 };
	a.body = fzn_logins_local_message_body_door_value_row_view;
	a.row = door_row_read;
	a.ctx = &d;
	out[0] = '\0';
	if (str_len_ok(key, 64))
		LOGINS_REQUEST(req, n, fzn_logins_local_message_build_door_value, fzn_logins_local_door_ask_build,
		               (uint8_t)(estate ? 1 : 0), (const uint8_t *)key, (uint32_t)strlen(key));
	const int rc = more_binary(c, req, n, &a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	return !d.got || d.over ? unreadable(c) : FZN_RPC_OK;
}

/* THE HOST'S `key` SET TO `value`, or taken away where it is NULL or "". */
static int door_set_binary(fzn_rpc_t *c, const char *key, const char *value, int *text) {
	uint8_t req[2 + 2 + 64 + 2 + 256];
	const size_t len = value ? strlen(value) : 0;
	size_t n = 0;
	struct logins_answer a = { 0 };
	if (str_len_ok(key, 64) && len <= 256)
		LOGINS_REQUEST(req, n, fzn_logins_local_message_build_door_value_set, fzn_logins_local_door_value_set_build,
		               (uint8_t)(len ? 0 : 1), (const uint8_t *)key, (uint32_t)strlen(key),
		               (const uint8_t *)(len ? value : ""), (uint32_t)len);
	return more_binary(c, req, n, &a, text);
}

static int code_row_read(void *ctx, situ_view_t b) {
	struct door_read *d = ctx;
	const uint32_t n = fzn_logins_local_visit_code_row_code_len(b);
	d->got = 1;
	if (n >= d->cap || memcmp(fzn_logins_local_visit_code_row_code_ptr(b), "FZL1:", 5) != 0) return 0;
	memcpy(d->out, fzn_logins_local_visit_code_row_code_ptr(b), n);
	d->out[n] = '\0';
	return 1;
}

static int code_binary(fzn_rpc_t *c, int fresh, char *out, size_t cap, int *text) {
	uint8_t req[3];
	size_t n = 0;
	struct door_read d = { out, cap, 0, 0 };
	struct logins_answer a = { 0 };
	a.body = fzn_logins_local_message_body_my_code_row_view;
	a.row = code_row_read;
	a.ctx = &d;
	LOGINS_REQUEST(req, n, fzn_logins_local_message_build_my_code, fzn_logins_local_visit_code_ask_build,
	               (uint8_t)(fresh ? 1 : 0));
	const int rc = more_binary(c, req, n, &a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	return d.got ? FZN_RPC_OK : unreadable(c);
}

struct visitor_rows {
	fzn_rpc_visitor_t *visitors;
	fzn_rpc_visited_t *visited;
	size_t cap, *count;
};

static int visitor_row_read(void *ctx, situ_view_t b) {
	struct visitor_rows *l = ctx;
	const uint32_t p = fzn_logins_local_visitor_row_principal_len(b), s = fzn_logins_local_visitor_row_source_len(b);
	if (*l->count >= l->cap) return 1; /* as the verb's pages: what has room */
	if (p >= sizeof l->visitors->principal || s >= sizeof l->visitors->source) return 0;
	fzn_rpc_visitor_t *r = &l->visitors[(*l->count)++];
	memset(r, 0, sizeof *r);
	memcpy(r->principal, fzn_logins_local_visitor_row_principal_ptr(b), p);
	memcpy(r->source, fzn_logins_local_visitor_row_source_ptr(b), s);
	r->in_s = fzn_logins_local_visitor_row_in_get(b);
	r->quiet_s = fzn_logins_local_visitor_row_quiet_get(b);
	return 1;
}

static int visited_row_read(void *ctx, situ_view_t b) {
	struct visitor_rows *l = ctx;
	const uint32_t p = fzn_logins_local_visited_row_principal_len(b), w = fzn_logins_local_visited_row_where_len(b),
	               m = fzn_logins_local_visited_row_name_len(b);
	if (*l->count >= l->cap) return 1;
	if (p >= sizeof l->visited->principal || w >= sizeof l->visited->where || m >= sizeof l->visited->name) return 0;
	fzn_rpc_visited_t *r = &l->visited[(*l->count)++];
	memset(r, 0, sizeof *r);
	fzn_hex_encode(fzn_logins_local_visited_row_host_ptr(b), 32, r->host);
	memcpy(r->principal, fzn_logins_local_visited_row_principal_ptr(b), p);
	memcpy(r->where, fzn_logins_local_visited_row_where_ptr(b), w);
	memcpy(r->name, fzn_logins_local_visited_row_name_ptr(b), m);
	r->at_s = fzn_logins_local_visited_row_at_get(b);
	return 1;
}

static int visitors_binary(fzn_rpc_t *c, fzn_rpc_visitor_t *visitors, fzn_rpc_visited_t *visited, size_t cap,
                           size_t *count, int *text) {
	uint8_t req[2];
	size_t n;
	struct visitor_rows l = { visitors, visited, cap, count };
	struct logins_answer a = { 0 };
	*count = 0;
	a.body = visited ? fzn_logins_local_message_body_visited_row_view : fzn_logins_local_message_body_visitor_row_view;
	a.row = visited ? visited_row_read : visitor_row_read;
	a.ctx = &l;
	LOGINS_BARE(req, n, visited ? FZN_LOGINS_LOCAL_OP_VISITED : FZN_LOGINS_LOCAL_OP_VISITORS);
	const int rc = more_binary(c, req, n, &a, text);
	if (*text) *count = 0;
	return rc;
}

/* The forms AUDIENCE takes but for `form`, apart by spaces, and whether that
 * is among them. */
static int login_forms(fzn_rpc_t *c, const char *audience, const char *form, char *others, size_t cap,
                       int *taken) {
	char arg[96];
	const char *rest = NULL;
	size_t rest_len = 0, used = 0;
	*taken = 0;
	others[0] = '\0';
	if (!login_audience_ok(c, audience)) return FZN_RPC_ERR_MALFORMED;
	const int n = snprintf(arg, sizeof arg, "setting estate auth/method/%s", audience);
	if (n < 0 || (size_t)n >= sizeof arg) return encode_failed(c);
	char forms[65];
	int text = 0;
	const int brc = door_binary(c, 1, arg + 15, forms, sizeof forms, &text);
	if (!text && brc != FZN_RPC_OK) return brc;
	if (text) {
		const int rc = fzn_rpc_node(c, "get", arg, (size_t)n, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (rest_len == 6 && !memcmp(rest, "absent", 6)) return FZN_RPC_OK;
		/* `RANK VALUE`, the value's spaces escaped. */
		const char *value = memchr(rest, ' ', rest_len);
		size_t got = 0;
		if (!value || !fzn_unescape((const uint8_t *)value + 1, rest_len - (size_t)(value + 1 - rest),
		                            (uint8_t *)forms, sizeof forms - 1, &got))
			return unreadable(c);
		forms[got] = '\0';
	}
	for (char *at = forms, *end; *at; at = end) {
		while (*at == ' ') at++;
		for (end = at; *end && *end != ' '; end++);
		const size_t len = (size_t)(end - at);
		if (!len) break;
		if (len == strlen(form) && !memcmp(at, form, len)) {
			*taken = 1;
			continue;
		}
		if (used + len + 2 > cap) return unreadable(c);
		used += (size_t)snprintf(others + used, cap - used, "%s%.*s", used ? " " : "", (int)len, at);
	}
	return FZN_RPC_OK;
}

int fzn_rpc_login_form(fzn_rpc_t *c, const char *audience, const char *form, int *taken) {
	char others[65];
	return login_forms(c, audience, form, others, sizeof others, taken);
}

int fzn_rpc_login_form_set(fzn_rpc_t *c, const char *audience, const char *form, int take) {
	char others[65], arg[200];
	int taken = 0;
	if (!login_audience_ok(c, audience)) return FZN_RPC_ERR_MALFORMED;
	{
		int text = 0;
		const int brc = form_set_binary(c, audience, form, take, &text);
		if (!text) return brc;
	}
	const int rc = login_forms(c, audience, form, others, sizeof others, &taken);
	if (rc != FZN_RPC_OK || !taken == !take) return rc;
	if (!take && !others[0])
		return node_ack(c, "remove", arg, snprintf(arg, sizeof arg, "setting estate auth/method/%s", audience));
	return node_ack(c, "set", arg,
	                snprintf(arg, sizeof arg, "setting estate auth/method/%s %s%s%s", audience, others,
	                         take && others[0] ? " " : "", take ? form : ""));
}

int fzn_rpc_login_password(fzn_rpc_t *c, const char *principal, const char *password) {
	char p[3 * FZN_RPC_LOGIN_PRINCIPAL_MAX + 1], w[3 * 128 + 1], arg[FZN_REQUEST_MAX];
	if (str_len_ok(principal, FZN_RPC_LOGIN_PRINCIPAL_MAX) && (!password || strlen(password) <= 128)) {
		uint8_t req[2 + 3 + FZN_RPC_LOGIN_PRINCIPAL_MAX + 128];
		size_t n;
		int text = 0;
		struct logins_answer a = { 0 };
		LOGINS_REQUEST(req, n, fzn_logins_local_message_build_password, fzn_logins_local_password_ask_build,
		               (uint8_t)(password ? 0 : 1), (const uint8_t *)principal, (uint32_t)strlen(principal),
		               (const uint8_t *)(password ? password : ""), (uint32_t)strlen(password ? password : ""));
		const int brc = n ? logins_binary(c, req, n, &a, &text) : (text = 1, 0);
		memset(req, 0, sizeof req);
		if (!text) return brc;
	}
	const size_t p_len = node_escape(principal, strlen(principal), p, sizeof p);
	if (!p_len) return encode_failed(c);
	if (!password)
		return node_ack(c, "remove", arg,
		                snprintf(arg, sizeof arg, "login-password %.*s", (int)p_len, p));
	const size_t w_len = node_escape(password, strlen(password), w, sizeof w);
	if (!w_len) return encode_failed(c);
	const int rc = node_ack(c, "set", arg,
	                        snprintf(arg, sizeof arg, "login-password %.*s %.*s", (int)p_len, p,
	                                 (int)w_len, w));
	memset(w, 0, sizeof w);
	memset(arg, 0, sizeof arg);
	return rc;
}

/* ---- visits (sec 1835) ---- */

static int visit_code(fzn_rpc_t *c, int fresh, char *out, size_t cap) {
	const char *rest = NULL;
	size_t rest_len = 0;
	{
		int text = 0;
		const int brc = code_binary(c, fresh, out, cap, &text);
		if (!text) return brc;
	}
	const int rc = fresh ? fzn_rpc_node(c, "set", "visit-code new", 14, &rest, &rest_len)
	                     : fzn_rpc_node(c, "get", "visit-code", 10, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len >= cap || rest_len < 5 || memcmp(rest, "FZL1:", 5) != 0) return unreadable(c);
	memcpy(out, rest, rest_len);
	out[rest_len] = '\0';
	return FZN_RPC_OK;
}

int fzn_rpc_visit_code(fzn_rpc_t *c, char *out, size_t cap) { return visit_code(c, 0, out, cap); }
int fzn_rpc_visit_code_new(fzn_rpc_t *c, char *out, size_t cap) { return visit_code(c, 1, out, cap); }

int fzn_rpc_visit(fzn_rpc_t *c, const char *code, const char *principal, const char *password, char host[65]) {
	char p[3 * FZN_RPC_LOGIN_PRINCIPAL_MAX + 1], w[3 * 128 + 1], arg[FZN_REQUEST_MAX];
	const char *rest = NULL;
	size_t rest_len = 0;
	uint8_t key[32];
	if (code && *code && strlen(code) <= FZN_RPC_VISIT_CODE_MAX
	    && (!principal || (str_len_ok(principal, FZN_RPC_LOGIN_PRINCIPAL_MAX) && password && strlen(password) <= 128))) {
		uint8_t req[2 + 3 + FZN_RPC_VISIT_CODE_MAX + FZN_RPC_LOGIN_PRINCIPAL_MAX + 128];
		size_t n;
		int text = 0;
		struct logins_answer a = { 0 };
		a.body = fzn_logins_local_message_body_visit_row_view;
		a.row = visit_row_read;
		a.ctx = host;
		host[0] = '\0';
		LOGINS_REQUEST(req, n, fzn_logins_local_message_build_visit, fzn_logins_local_visit_ask_build,
		               (const uint8_t *)code, (uint32_t)strlen(code), (const uint8_t *)(principal ? principal : ""),
		               (uint32_t)(principal ? strlen(principal) : 0), (const uint8_t *)(principal ? password : ""),
		               (uint32_t)(principal ? strlen(password) : 0));
		const int brc = n ? logins_binary(c, req, n, &a, &text) : (text = 1, 0);
		memset(req, 0, sizeof req);
		if (!text) return brc == FZN_RPC_OK && !host[0] ? unreadable(c) : brc;
	}
	const size_t p_len = principal ? node_escape(principal, strlen(principal), p, sizeof p) : 0;
	const size_t w_len = principal && password ? node_escape(password, strlen(password), w, sizeof w) : 0;
	if (!code || !*code || strpbrk(code, " \t\r\n") || (principal && (!p_len || !w_len))) return encode_failed(c);
	const int n = principal ? snprintf(arg, sizeof arg, "visit %s %.*s %.*s", code, (int)p_len, p, (int)w_len, w)
	                        : snprintf(arg, sizeof arg, "visit %s key", code);
	memset(w, 0, sizeof w);
	const int rc = n < 0 || (size_t)n >= sizeof arg ? encode_failed(c)
	                                                : fzn_rpc_node(c, "add", arg, (size_t)n, &rest, &rest_len);
	memset(arg, 0, sizeof arg);
	if (rc != FZN_RPC_OK) return rc;
	if (!node_key(rest, rest_len, key)) return unreadable(c);
	memcpy(host, rest, 64);
	host[64] = '\0';
	return FZN_RPC_OK;
}

/* ONE FIELD of a row, to its comma or its end. */
static const char *visit_field(const char **at, const char *end, size_t *len) {
	const char *f = *at, *comma = f < end ? memchr(f, ',', (size_t)(end - f)) : NULL;
	*len = (size_t)((comma ? comma : end) - f);
	*at = comma ? comma + 1 : end;
	return f;
}

static int visit_number(const char *f, size_t len, uint64_t *out) {
	size_t at = 0, v = 0;
	if (!node_number(f, len, &at, &v) || at != len) return 0;
	*out = v;
	return 1;
}

static int visit_word(const char *f, size_t len, char *out, size_t cap) {
	size_t n = 0;
	if (!fzn_unescape((const uint8_t *)f, len, (uint8_t *)out, cap - 1, &n)) return 0;
	out[n] = '\0';
	return n != 0;
}

static int visit_row(const char *row, const char *end, fzn_rpc_visit_t *v) {
	uint8_t key[32];
	uint64_t again = 0;
	size_t n;
	const char *f = visit_field(&row, end, &n);
	if (!node_key(f, n, key)) return 0;
	memcpy(v->host, f, 64);
	f = visit_field(&row, end, &n);
	if (!visit_word(f, n, v->principal, sizeof v->principal)) return 0;
	f = visit_field(&row, end, &n);
	if (!visit_word(f, n, v->where, sizeof v->where)) return 0;
	f = visit_field(&row, end, &n);
	if (n == 6 && !memcmp(f, "asking", 6)) v->state = FZN_RPC_VISIT_ASKING;
	else if (n == 2 && !memcmp(f, "in", 2)) v->state = FZN_RPC_VISIT_IN;
	else if (n == 7 && !memcmp(f, "refused", 7)) v->state = FZN_RPC_VISIT_REFUSED;
	else if (n == 6 && !memcmp(f, "silent", 6)) v->state = FZN_RPC_VISIT_SILENT;
	else if (n > 5 && !memcmp(f, "busy:", 5) && visit_number(f + 5, n - 5, &again)) v->state = FZN_RPC_VISIT_BUSY;
	else return 0;
	v->again_s = (uint32_t)again;
	f = visit_field(&row, end, &n);
	if (!(n == 1 && *f == '-') && !visit_word(f, n, v->audience, sizeof v->audience)) return 0;
	f = visit_field(&row, end, &n);
	if (!visit_number(f, n, &v->in_s)) return 0;
	f = visit_field(&row, end, &n);
	return visit_number(f, n, &v->quiet_s);
}

static int visitor_row(const char *row, const char *end, fzn_rpc_visitor_t *v) {
	size_t n;
	const char *f = visit_field(&row, end, &n);
	if (!visit_word(f, n, v->principal, sizeof v->principal)) return 0;
	f = visit_field(&row, end, &n);
	if (!visit_word(f, n, v->source, sizeof v->source)) return 0;
	f = visit_field(&row, end, &n);
	if (!visit_number(f, n, &v->in_s)) return 0;
	f = visit_field(&row, end, &n);
	return visit_number(f, n, &v->quiet_s);
}

static int visited_row(const char *row, const char *end, fzn_rpc_visited_t *v) {
	uint8_t key[32];
	size_t n;
	const char *f = visit_field(&row, end, &n);
	if (!node_key(f, n, key)) return 0;
	memcpy(v->host, f, 64);
	f = visit_field(&row, end, &n);
	if (!visit_word(f, n, v->principal, sizeof v->principal)) return 0;
	f = visit_field(&row, end, &n);
	if (!visit_word(f, n, v->where, sizeof v->where)) return 0;
	f = visit_field(&row, end, &n);
	if (!visit_number(f, n, &v->at_s)) return 0;
	f = visit_field(&row, end, &n);
	return (n == 1 && *f == '-') || visit_word(f, n, v->name, sizeof v->name);
}

/* ANY OF THE THREE LISTS, paged: `ok FROM SHOWN MORE` and the rows. */
static int visit_list(fzn_rpc_t *c, const char *what, fzn_rpc_visit_t *visits, fzn_rpc_visitor_t *visitors,
                      fzn_rpc_visited_t *visited, size_t cap, size_t *count) {
	*count = 0;
	for (;;) {
		char arg[64];
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, from = 0, shown = 0, more = 0;
		const int n = snprintf(arg, sizeof arg, "%s %zu", what, *count);
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)n, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &from) || !node_number(rest, rest_len, &at, &shown)
		    || !node_number(rest, rest_len, &at, &more))
			return unreadable(c);
		for (size_t i = 0; i < shown; i++) {
			while (at < rest_len && rest[at] == ' ') at++;
			const char *row = rest + at, *space = memchr(row, ' ', rest_len - at);
			const char *end = space ? space : rest + rest_len;
			at = (size_t)(end - rest);
			if (*count >= cap) return FZN_RPC_OK;
			if (visits) memset(&visits[*count], 0, sizeof *visits);
			else if (visited) memset(&visited[*count], 0, sizeof *visited);
			else memset(&visitors[*count], 0, sizeof *visitors);
			if (!(visits    ? visit_row(row, end, &visits[*count])
			      : visited ? visited_row(row, end, &visited[*count])
			                : visitor_row(row, end, &visitors[*count])))
				return unreadable(c);
			(*count)++;
		}
		if (!more || !shown) return FZN_RPC_OK;
	}
}

/* ONE VISIT READ IN BINARY, sec 2019, as visit_row reads the verb's. */
struct visit_rows {
	fzn_rpc_visit_t *rows;
	size_t cap, *count;
};

static int visit_state_read(void *ctx, situ_view_t b) {
	struct visit_rows *l = ctx;
	const uint32_t p = fzn_logins_local_visit_state_row_principal_len(b),
	               w = fzn_logins_local_visit_state_row_where_len(b),
	               a = fzn_logins_local_visit_state_row_audience_len(b);
	if (*l->count >= l->cap) return 1;
	if (p >= sizeof l->rows->principal || w >= sizeof l->rows->where || a >= sizeof l->rows->audience) return 0;
	fzn_rpc_visit_t *r = &l->rows[(*l->count)++];
	memset(r, 0, sizeof *r);
	fzn_hex_encode(fzn_logins_local_visit_state_row_host_ptr(b), 32, r->host);
	memcpy(r->principal, fzn_logins_local_visit_state_row_principal_ptr(b), p);
	memcpy(r->where, fzn_logins_local_visit_state_row_where_ptr(b), w);
	memcpy(r->audience, fzn_logins_local_visit_state_row_audience_ptr(b), a);
	r->state = fzn_logins_local_visit_state_row_state_get(b);
	r->again_s = fzn_logins_local_visit_state_row_again_get(b);
	r->in_s = fzn_logins_local_visit_state_row_in_get(b);
	r->quiet_s = fzn_logins_local_visit_state_row_quiet_get(b);
	return 1;
}

int fzn_rpc_visits(fzn_rpc_t *c, fzn_rpc_visit_t *rows, size_t cap, size_t *count) {
	/* IN BINARY FIRST, sec 2019: every page in one answer; by the verb from
	 * a node of before. */
	uint8_t req[2];
	size_t n;
	int text = 0;
	struct visit_rows l = { rows, cap, count };
	struct logins_answer a = { 0 };
	*count = 0;
	a.body = fzn_logins_local_message_body_visit_state_row_view;
	a.row = visit_state_read;
	a.ctx = &l;
	LOGINS_BARE(req, n, FZN_LOGINS_LOCAL_OP_VISITS);
	const int rc = more_binary(c, req, n, &a, &text);
	if (!text) return rc;
	*count = 0;
	return visit_list(c, "visit", rows, NULL, NULL, cap, count);
}

int fzn_rpc_visitors(fzn_rpc_t *c, fzn_rpc_visitor_t *rows, size_t cap, size_t *count) {
	int text = 0;
	const int brc = visitors_binary(c, rows, NULL, cap, count, &text);
	if (!text) return brc;
	return visit_list(c, "visitor", NULL, rows, NULL, cap, count);
}

int fzn_rpc_visited(fzn_rpc_t *c, fzn_rpc_visited_t *rows, size_t cap, size_t *count) {
	int text = 0;
	const int brc = visitors_binary(c, NULL, rows, cap, count, &text);
	if (!text) return brc;
	return visit_list(c, "visited", NULL, NULL, rows, cap, count);
}

int fzn_rpc_visited_name(fzn_rpc_t *c, const char *host, const char *name) {
	{
		uint8_t req[2 + 33 + 1 + 64], key[32], all;
		size_t n = 0;
		struct logins_answer a = { 0 };
		if (host && logins_host(host, key, &all) && strlen(name ? name : "") <= 64)
			LOGINS_REQUEST(req, n, fzn_logins_local_message_build_visited_name, fzn_logins_local_visited_name_build, key,
			               (const uint8_t *)(name ? name : ""), (uint32_t)strlen(name ? name : ""));
		LOGINS_FIRST(req, n, a);
	}
	char w[3 * 64 + 1], arg[sizeof w + 80];
	const size_t w_len = name && *name ? node_escape(name, strlen(name), w, sizeof w) : 0;
	if (name && *name && !w_len) return encode_failed(c);
	return node_ack(c, "set", arg, snprintf(arg, sizeof arg, "visited %s%s%.*s", host, w_len ? " " : "", (int)w_len, w));
}

int fzn_rpc_visited_forget(fzn_rpc_t *c, const char *host) {
	char arg[80];
	{
		uint8_t req[2 + 33], key[32], all;
		size_t n = 0;
		struct logins_answer a = { 0 };
		if (logins_host(host, key, &all))
			LOGINS_REQUEST(req, n, fzn_logins_local_message_build_visited_forget, fzn_logins_local_host_ask_build, all, key);
		LOGINS_FIRST(req, n, a);
	}
	return node_ack(c, "remove", arg, snprintf(arg, sizeof arg, "visited %s", host ? host : "all"));
}

int fzn_rpc_visit_leave(fzn_rpc_t *c, const char *host) {
	char arg[80];
	{
		uint8_t req[2 + 33], key[32], all;
		size_t n = 0;
		struct logins_answer a = { 0 };
		if (logins_host(host, key, &all))
			LOGINS_REQUEST(req, n, fzn_logins_local_message_build_visit_leave, fzn_logins_local_host_ask_build, all, key);
		LOGINS_FIRST(req, n, a);
	}
	return node_ack(c, "remove", arg, snprintf(arg, sizeof arg, "visit %s", host ? host : "all"));
}

int fzn_rpc_visitor_out(fzn_rpc_t *c, const char *principal) {
	char p[3 * FZN_RPC_LOGIN_PRINCIPAL_MAX + 1], arg[sizeof p + 16];
	if (str_len_ok(principal, FZN_RPC_LOGIN_PRINCIPAL_MAX)) {
		uint8_t req[2 + 1 + FZN_RPC_LOGIN_PRINCIPAL_MAX];
		size_t n;
		struct logins_answer a = { 0 };
		LOGINS_REQUEST(req, n, fzn_logins_local_message_build_visitor_out, fzn_logins_local_principal_ask_build,
		               (const uint8_t *)principal, (uint32_t)strlen(principal));
		LOGINS_FIRST(req, n, a);
	}
	const size_t p_len = node_escape(principal, strlen(principal), p, sizeof p);
	if (!p_len) return encode_failed(c);
	return node_ack(c, "remove", arg, snprintf(arg, sizeof arg, "visitor %.*s", (int)p_len, p));
}

int fzn_rpc_visit_who(fzn_rpc_t *c, char principal[114], int *all) {
	{
		int text = 0;
		const int brc = visit_who_binary(c, principal, all, &text);
		if (!text) return brc;
	}
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "get", "visit", 5, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	const char *space = memchr(rest, ' ', rest_len), *last = space;
	if (!space || !visit_word(rest, (size_t)(space - rest), principal, 114)) return unreadable(c);
	for (const char *p = space; p < rest + rest_len; p++)
		if (*p == ' ') last = p;
	*all = rest + rest_len - last == 6 && !memcmp(last, " admin", 6);
	return FZN_RPC_OK;
}

/* THIS HOST'S `key` as it stands, undone: "" where nobody set it. */
static int door_value(fzn_rpc_t *c, const char *key, char *out, size_t cap) {
	const char *rest = NULL;
	size_t rest_len = 0, got = 0;
	int cut = 0;
	char arg[64];
	{
		int text = 0;
		const int brc = door_binary(c, 0, key, out, cap, &text);
		if (!text) return brc;
	}
	const int rc = fzn_rpc_node(c, "get", arg, (size_t)snprintf(arg, sizeof arg, "setting host %s", key), &rest,
	                            &rest_len);
	out[0] = '\0';
	if (rc != FZN_RPC_OK) return rc;
	const char *sp = memchr(rest, ' ', rest_len);
	if (!sp) return FZN_RPC_OK;
	if (!node_unescape(sp + 1, (size_t)(rest + rest_len - sp - 1), out, cap - 1, &got, &cut) || cut)
		return unreadable(c);
	out[got] = '\0';
	return FZN_RPC_OK;
}

static int door_value_set(fzn_rpc_t *c, const char *key, const char *value) {
	char w[3 * 256 + 1], arg[FZN_REQUEST_MAX];
	{
		int text = 0;
		const int brc = door_set_binary(c, key, value, &text);
		if (!text) return brc;
	}
	if (!value || !*value) return node_ack(c, "remove", arg, snprintf(arg, sizeof arg, "setting host %s", key));
	const size_t len = node_escape(value, strlen(value), w, sizeof w);
	const int n = len ? snprintf(arg, sizeof arg, "setting host %s %.*s", key, (int)len, w) : -1;
	if (n < 0 || (size_t)n >= sizeof arg) return encode_failed(c);
	return node_ack(c, "set", arg, n);
}

int fzn_rpc_visit_where(fzn_rpc_t *c, char where[FZN_RPC_VISIT_WHERE_MAX + 1], int *inside) {
	{
		uint8_t req[2];
		size_t n;
		struct where_read w = { where, inside };
		struct logins_answer a = { 0 };
		a.body = fzn_logins_local_message_body_where_row_view;
		a.row = where_row_read;
		a.ctx = &w;
		where[0] = '\0';
		LOGINS_BARE(req, n, FZN_LOGINS_LOCAL_OP_WHERE);
		{
			int text = 0;
			const int brc = logins_binary(c, req, n, &a, &text);
			if (!text) return brc == FZN_RPC_OK && !where[0] ? unreadable(c) : brc;
		}
	}
	const char *rest = NULL, *last = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "get", "visit-where", 11, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	for (size_t i = 0; i < rest_len; i++)
		if (rest[i] == ' ') last = rest + i;
	if (!last || (size_t)(last - rest) > FZN_RPC_VISIT_WHERE_MAX) return unreadable(c);
	memcpy(where, rest, (size_t)(last - rest));
	where[last - rest] = '\0';
	*inside = rest + rest_len - last == 7 && !memcmp(last, " inside", 7);
	return FZN_RPC_OK;
}

int fzn_rpc_visit_outside(fzn_rpc_t *c, char where[FZN_RPC_VISIT_WHERE_MAX + 1]) {
	return door_value(c, "visit/address", where, FZN_RPC_VISIT_WHERE_MAX + 1);
}

int fzn_rpc_visit_outside_set(fzn_rpc_t *c, const char *where) { return door_value_set(c, "visit/address", where); }

int fzn_rpc_door(fzn_rpc_t *c, char audience[17]) {
	return door_value(c, "visit/audience", audience, 17);
}

int fzn_rpc_door_set(fzn_rpc_t *c, const char *audience) {
	return door_value_set(c, "visit/audience", audience);
}

int fzn_rpc_door_admins(fzn_rpc_t *c, fzn_rpc_door_admin_t *rows, size_t cap, size_t *count) {
	char value[257];
	*count = 0;
	const int rc = door_value(c, "visit/admin", value, sizeof value);
	if (rc != FZN_RPC_OK) return rc;
	for (const char *p = value; *p && *count < cap;) {
		const size_t len = strcspn(p, " ");
		if (!visit_word(p, len, rows[*count], sizeof rows[0])) return unreadable(c);
		(*count)++;
		p += len;
		while (*p == ' ') p++;
	}
	return FZN_RPC_OK;
}

int fzn_rpc_door_admin_set(fzn_rpc_t *c, const char *principal, int on) {
	char value[257], next[sizeof value + 3 * FZN_RPC_LOGIN_PRINCIPAL_MAX + 2], p[3 * FZN_RPC_LOGIN_PRINCIPAL_MAX + 1];
	const size_t p_len = node_escape(principal, strlen(principal), p, sizeof p);
	size_t n = 0;
	if (!p_len) return encode_failed(c);
	const int rc = door_value(c, "visit/admin", value, sizeof value);
	if (rc != FZN_RPC_OK) return rc;
	/* THE OTHERS AS THEY STAND, and this one last where they are to be there. */
	for (const char *at = value; *at;) {
		const size_t len = strcspn(at, " ");
		char name[FZN_RPC_LOGIN_PRINCIPAL_MAX + 1];
		if (!visit_word(at, len, name, sizeof name) || strcmp(name, principal) != 0)
			n += (size_t)snprintf(next + n, sizeof next - n, "%s%.*s", n ? " " : "", (int)len, at);
		at += len;
		while (*at == ' ') at++;
	}
	if (on) n += (size_t)snprintf(next + n, sizeof next - n, "%s%.*s", n ? " " : "", (int)p_len, p);
	next[n] = '\0';
	if (n > 256) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "too many may do everything here already");
	return door_value_set(c, "visit/admin", next);
}

static int door_subject(fzn_rpc_t *c, const char *subject, char key[48]) {
	size_t n = subject ? strlen(subject) : 0;
	for (size_t i = 0; i < n; i++)
		if (!((subject[i] >= 'a' && subject[i] <= 'z') || (subject[i] >= '0' && subject[i] <= '9'))) n = 0;
	if (!n || n > 32) {
		(void)node_unasked(c, FZN_RPC_ERR_MALFORMED, "what is granted is one word of a-z and 0-9, at most 32");
		return 0;
	}
	snprintf(key, 48, "visit/permit/%s", subject);
	return 1;
}

int fzn_rpc_door_grants(fzn_rpc_t *c, const char *subject, fzn_rpc_door_grant_t *rows, size_t cap, size_t *count) {
	char value[257], key[48];
	*count = 0;
	if (!door_subject(c, subject, key)) return FZN_RPC_ERR_MALFORMED;
	const int rc = door_value(c, key, value, sizeof value);
	if (rc != FZN_RPC_OK) return rc;
	for (const char *p = value; *p && *count < cap;) {
		const size_t len = strcspn(p, " ");
		size_t name = len;
		while (name > 0 && p[name - 1] != '=') name--;
		if (name < 2 || len - name == 0 || len - name > 3
		    || !visit_word(p, name - 1, rows[*count].principal, sizeof rows[0].principal))
			return unreadable(c);
		memcpy(rows[*count].rights, p + name, len - name);
		rows[*count].rights[len - name] = '\0';
		(*count)++;
		p += len;
		while (*p == ' ') p++;
	}
	return FZN_RPC_OK;
}

int fzn_rpc_door_grant_set(fzn_rpc_t *c, const char *subject, const char *principal, const char *rights) {
	fzn_rpc_door_grant_t rows[FZN_RPC_DOOR_ADMINS_MAX];
	char key[48], next[1024];
	size_t count = 0, n = 0;
	if (!principal || !*principal || !rights || strlen(rights) > 3) return encode_failed(c);
	const int rc = fzn_rpc_door_grants(c, subject, rows, sizeof rows / sizeof rows[0], &count);
	if (rc != FZN_RPC_OK) return rc;
	(void)door_subject(c, subject, key);
	/* THE OTHERS AS THEY STAND, and this one last where it is given any. */
	for (size_t i = 0; i <= count; i++) {
		const int mine = i == count;
		const char *who = mine ? principal : rows[i].principal, *what = mine ? rights : rows[i].rights;
		char p[3 * FZN_RPC_LOGIN_PRINCIPAL_MAX + 1];
		if ((!mine && strcmp(who, principal) == 0) || !*what) continue;
		const size_t p_len = node_escape(who, strlen(who), p, sizeof p);
		if (!p_len) return encode_failed(c);
		if (n + p_len + 6 > 256) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "too many are granted that already");
		n += (size_t)snprintf(next + n, sizeof next - n, "%s%.*s=%s", n ? " " : "", (int)p_len, p, what);
	}
	next[n] = '\0';
	return door_value_set(c, key, next);
}

struct subject_rows {
	fzn_rpc_door_subject_t *rows;
	size_t cap, *count;
};

static int subject_row_read(void *ctx, situ_view_t b) {
	struct subject_rows *l = ctx;
	const uint32_t n = fzn_logins_local_subject_row_name_len(b);
	if (*l->count >= l->cap) return 1;
	if (n >= sizeof l->rows->name) return 0;
	memcpy(l->rows[*l->count].name, fzn_logins_local_subject_row_name_ptr(b), n);
	l->rows[(*l->count)++].name[n] = '\0';
	return 1;
}

static int door_subjects(fzn_rpc_t *c, const char *arg, size_t arg_len, fzn_rpc_door_subject_t *rows, size_t cap,
                         size_t *count) {
	const char *rest = NULL;
	size_t rest_len = 0, at = 0;
	*count = 0;
	const int rc = fzn_rpc_node(c, "get", arg, arg_len, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	while (at < rest_len && *count < cap) {
		size_t n = 0;
		while (at < rest_len && rest[at] == ' ') at++;
		while (at + n < rest_len && rest[at + n] != ' ') n++;
		if (!n) break;
		if (n >= sizeof rows[0].name) return unreadable(c);
		memcpy(rows[*count].name, rest + at, n);
		rows[(*count)++].name[n] = '\0';
		at += n;
	}
	return FZN_RPC_OK;
}

int fzn_rpc_door_subjects(fzn_rpc_t *c, fzn_rpc_door_subject_t *rows, size_t cap, size_t *count) {
	*count = 0;
	{
		uint8_t req[2];
		size_t n;
		int text = 0;
		struct subject_rows l = { rows, cap, count };
		struct logins_answer a = { 0 };
		a.body = fzn_logins_local_message_body_subject_row_view;
		a.row = subject_row_read;
		a.ctx = &l;
		LOGINS_BARE(req, n, FZN_LOGINS_LOCAL_OP_SUBJECTS);
		const int brc = more_binary(c, req, n, &a, &text);
		if (!text) return brc;
		*count = 0;
	}
	return door_subjects(c, "visit-subjects", 14, rows, cap, count);
}

int fzn_rpc_visitor_allow(fzn_rpc_t *c, const char *principal, int level, const fzn_rpc_door_subject_t *subjects,
                          size_t n) {
	static const char *const RIGHTS[] = {"", "rx", "rwx", "rwx"};
	if (level < FZN_RPC_LET_NOTHING || level > FZN_RPC_LET_ALL) return encode_failed(c);
	if ((level == FZN_RPC_LET_LOOK || level == FZN_RPC_LET_CHANGE) && !n)
		return node_unasked(c, FZN_RPC_ERR_MALFORMED,
		                    "no program here takes visitors in anything of its own: let them do everything, or nothing");
	/* EVERYTHING TAKEN AWAY FIRST, so nobody keeps more than was chosen where a
	 * later one is refused. */
	int rc = fzn_rpc_door_admin_set(c, principal, level == FZN_RPC_LET_ALL);
	for (size_t i = 0; rc == FZN_RPC_OK && i < n; i++) rc = fzn_rpc_door_grant_set(c, subjects[i].name, principal, RIGHTS[level]);
	return rc;
}

int fzn_rpc_login_password_state(fzn_rpc_t *c, const char *principal, int *state) {
	static const char *const WORDS[] = {"none", "kept", "short", "managed"};
	char p[3 * FZN_RPC_LOGIN_PRINCIPAL_MAX + 1], arg[sizeof p + 20];
	const char *rest = NULL;
	size_t rest_len = 0;
	if (str_len_ok(principal, FZN_RPC_LOGIN_PRINCIPAL_MAX)) {
		uint8_t req[2 + 1 + FZN_RPC_LOGIN_PRINCIPAL_MAX];
		size_t n;
		int got = -1, text = 0;
		struct logins_answer a = { 0 };
		a.body = fzn_logins_local_message_body_password_row_view;
		a.row = password_row_read;
		a.ctx = &got;
		LOGINS_REQUEST(req, n, fzn_logins_local_message_build_password_state, fzn_logins_local_principal_ask_build,
		               (const uint8_t *)principal, (uint32_t)strlen(principal));
		const int brc = n ? logins_binary(c, req, n, &a, &text) : (text = 1, 0);
		if (!text) {
			if (brc != FZN_RPC_OK) return brc;
			if (got < 0) return unreadable(c);
			*state = got;
			return FZN_RPC_OK;
		}
	}
	const size_t p_len = node_escape(principal, strlen(principal), p, sizeof p);
	if (!p_len) return encode_failed(c);
	const int rc = fzn_rpc_node(c, "get", arg, (size_t)snprintf(arg, sizeof arg, "login-password %.*s", (int)p_len, p),
	                            &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	for (int i = 0; i < 4; i++)
		if (strlen(WORDS[i]) == rest_len && !memcmp(WORDS[i], rest, rest_len)) {
			*state = i;
			return FZN_RPC_OK;
		}
	return unreadable(c);
}

int fzn_rpc_password_make(char out[24]) {
	static const char LETTERS[] = "abcdefghijkmnpqrstuvwxyz23456789";
	unsigned char drawn[20];
	size_t n = 0;
	FILE *f = fopen("/dev/urandom", "rb");
	const int ok = f && fread(drawn, 1, sizeof drawn, f) == sizeof drawn;
	if (f) fclose(f);
	out[0] = '\0';
	if (!ok) return 0;
	for (size_t i = 0; i < sizeof drawn; i++) {
		if (i && i % 5 == 0) out[n++] = '-';
		out[n++] = LETTERS[drawn[i] & 31];
	}
	out[n] = '\0';
	memset(drawn, 0, sizeof drawn);
	return 1;
}

/* WHETHER `principal` HAS A LOGIN for `audience`: its attributes are a person's
 * and not to be written over. */
static int login_there(fzn_rpc_t *c, const char *audience, const char *principal, int *there) {
	const size_t cap = 1024;
	size_t count = 0;
	fzn_rpc_login_t *rows = malloc(cap * sizeof *rows);
	if (!rows) return encode_failed(c);
	const int rc = fzn_rpc_login_list(c, audience, rows, cap, &count);
	*there = 0;
	for (size_t i = 0; rc == FZN_RPC_OK && i < count; i++) *there |= !strcmp(rows[i].principal, principal);
	free(rows);
	return rc;
}

/* A PASSWORD MADE where they have none, for one who comes by a password. */
static int login_password_had(fzn_rpc_t *c, const char *principal, fzn_rpc_let_t *told) {
	if (strncmp(principal, "fuzznet:", 8) == 0) return FZN_RPC_OK;
	int rc = fzn_rpc_login_password_state(c, principal, &told->password_state);
	if (rc != FZN_RPC_OK || told->password_state != FZN_RPC_PASSWORD_NONE) return rc;
	if (!fzn_rpc_password_make(told->password))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "no randomness to make a password of");
	/* NOT ANSWERED FOR, KEPT (sec 2028): a node that set it and then said nothing
	 * left it theirs with nobody to tell, so it stays in `told` with the state
	 * still NONE, which is how the caller knows it may or may not be set. Only
	 * the node's own refusal wipes it. */
	if ((rc = fzn_rpc_login_password(c, principal, told->password)) != FZN_RPC_OK) {
		if (c->answered
		    || (c->error_code != FZN_RPC_ERR_SEND_FAILED && c->error_code != FZN_RPC_ERR_NO_PEER_TRANSPORT
		        && c->error_code != FZN_RPC_ERR_TIMEOUT))
			memset(told->password, 0, sizeof told->password);
		return rc;
	}
	told->password_state = FZN_RPC_PASSWORD_KEPT;
	return FZN_RPC_OK;
}

static const char *const RULE_LEVELS[] = { "nothing", "look", "use", "manage" };

int fzn_rpc_visit_rule_add(fzn_rpc_t *c, const fzn_rpc_visit_rule_t *r, char id[9]) {
	char arg[FZN_REQUEST_MAX], where[FZN_RPC_RULE_MACHINES * 17] = "all", until[32] = "";
	const char *rest = NULL;
	size_t rest_len = 0, w = 0;
	id[0] = '\0';
	if (!r || r->level < FZN_RPC_RULE_NOTHING || r->level > FZN_RPC_RULE_MANAGE || r->machine_count > FZN_RPC_RULE_MACHINES)
		return encode_failed(c);
	for (size_t i = 0; i < r->machine_count; i++)
		w += (size_t)snprintf(where + w, sizeof where - w, "%s%.16s", i ? "," : "", r->machines[i]);
	if (r->until_s) snprintf(until, sizeof until, "until=%llu ", (unsigned long long)r->until_s);
	if (r->still && r->level == FZN_RPC_RULE_NOTHING) return encode_failed(c);
	{
		int text = 0;
		const int brc = visit_rule_add_binary(c, r, id, &text);
		if (!text) return brc;
	}
	const int n = snprintf(arg, sizeof arg, "rule %s%s %s %s %s", r->still ? "still " : "", RULE_LEVELS[r->level],
	                       r->what[0] ? r->what : "everything", where, until);
	if (n < 0 || (size_t)n >= sizeof arg) return encode_failed(c);
	const size_t e = node_escape(r->who, strlen(r->who), arg + n, sizeof arg - (size_t)n);
	if (!e) return encode_failed(c);
	const int rc = fzn_rpc_node(c, "add", arg, (size_t)n + e, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len != 8) return unreadable(c);
	memcpy(id, rest, 8);
	id[8] = '\0';
	return FZN_RPC_OK;
}

int fzn_rpc_visit_rule_default_chosen(fzn_rpc_t *c, int *from, int *chosen) {
	{
		uint8_t req[2];
		size_t n;
		int text = 0, got = FZN_RPC_RULE_FROM_BUILT;
		struct default_read d = { &got, chosen };
		struct logins_answer a = { 0 };
		a.body = fzn_logins_local_message_body_rule_default_row_view;
		a.row = default_row_read;
		a.ctx = &d;
		LOGINS_BARE(req, n, FZN_LOGINS_LOCAL_OP_RULE_DEFAULT);
		const int brc = logins_binary(c, req, n, &a, &text);
		if (!text) {
			if (brc != FZN_RPC_OK) return brc;
			if (got == FZN_RPC_RULE_FROM_BUILT) return unreadable(c);
			*from = got;
			return FZN_RPC_OK;
		}
	}
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "get", "rule default", 12, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	/* ` default` after it: never chosen, the build's. A node of before says neither. */
	*chosen = !(rest_len > 8 && !memcmp(rest + rest_len - 8, " default", 8));
	if (!*chosen) rest_len -= 8;
	if (rest_len == 5 && !memcmp(rest, "allow", 5)) *from = FZN_RPC_RULE_FROM_ALLOW;
	else if (rest_len == 4 && !memcmp(rest, "deny", 4)) *from = FZN_RPC_RULE_FROM_DENY;
	else if (rest_len == 4 && !memcmp(rest, "none", 4)) *from = FZN_RPC_RULE_FROM_NONE;
	else return unreadable(c);
	return FZN_RPC_OK;
}

int fzn_rpc_visit_rule_default(fzn_rpc_t *c, int *from) {
	int chosen;
	return fzn_rpc_visit_rule_default_chosen(c, from, &chosen);
}

int fzn_rpc_visit_rule_default_set(fzn_rpc_t *c, int from) {
	static const char *const WORDS[] = {"default", "none", "deny", "allow"};
	char arg[32];
	if (from < FZN_RPC_RULE_FROM_BUILT || from > FZN_RPC_RULE_FROM_ALLOW) return encode_failed(c);
	{
		uint8_t req[3];
		size_t n;
		struct logins_answer a = { 0 };
		LOGINS_REQUEST(req, n, fzn_logins_local_message_build_rule_default_set, fzn_logins_local_rule_default_set_build,
		               (uint8_t)(from + 2));
		LOGINS_FIRST(req, n, a);
	}
	return node_ack(c, "set", arg, snprintf(arg, sizeof arg, "rule default %s", WORDS[from + 2]));
}

struct person_kept {
	const char *who;
	int found;
};

static void person_rule(void *ctx, const fzn_rpc_visit_rule_t *r) {
	struct person_kept *k = ctx;
	k->found |= r->level == FZN_RPC_RULE_MANAGE && !r->what[0] && !r->machine_count && !r->until_s && !strcmp(r->who, k->who);
}

int fzn_rpc_visit_rule_start(fzn_rpc_t *c, int from, char made[9]) {
	uint8_t user[32];
	char hex[65];
	struct person_kept k = { NULL, 0 };
	fzn_rpc_visit_rule_t r;
	int rc;
	made[0] = '\0';
	if (from == FZN_RPC_RULE_FROM_DENY) {
		/* THE EXCEPTION FIRST: this person manages everything, then nothing else is let. */
		int text = 0;
		rc = identity_binary(c, NULL, user, &text);
		if (text) rc = node_user_key(c, user);
		if (rc != FZN_RPC_OK) return rc;
		memset(&r, 0, sizeof r);
		fzn_hex_encode(user, 32, hex);
		snprintf(r.who, sizeof r.who, "fuzznet:%s", hex);
		r.level = FZN_RPC_RULE_MANAGE;
		k.who = r.who;
		if ((rc = fzn_rpc_visit_rules(c, person_rule, &k)) != FZN_RPC_OK) return rc;
		if (!k.found && (rc = fzn_rpc_visit_rule_add(c, &r, made)) != FZN_RPC_OK) return rc;
	}
	return fzn_rpc_visit_rule_default_set(c, from);
}

int fzn_rpc_visit_member_add(fzn_rpc_t *c, const char *group, const char *who, char id[9]) {
	char arg[FZN_REQUEST_MAX];
	const char *rest = NULL;
	size_t rest_len = 0;
	id[0] = '\0';
	if (!group || !who || !group[0] || strlen(group) > 32 || strchr(group, ' ')) return encode_failed(c);
	if (str_len_ok(who, FZN_RPC_LOGIN_PRINCIPAL_MAX)) {
		uint8_t req[2 + 2 + 32 + FZN_RPC_LOGIN_PRINCIPAL_MAX];
		size_t m;
		struct logins_answer a = { 0 };
		a.body = fzn_logins_local_message_body_id_row_view;
		a.row = id_row_read;
		a.ctx = id;
		LOGINS_REQUEST(req, m, fzn_logins_local_message_build_member_add, fzn_logins_local_member_add_build,
		               (const uint8_t *)group, (uint32_t)strlen(group), (const uint8_t *)who, (uint32_t)strlen(who));
		{
			int text = 0;
			const int brc = m ? logins_binary(c, req, m, &a, &text) : (text = 1, 0);
			if (!text) return brc == FZN_RPC_OK && !id[0] ? unreadable(c) : brc;
		}
	}
	const int n = snprintf(arg, sizeof arg, "rule member %s ", group);
	if (n < 0 || (size_t)n >= sizeof arg) return encode_failed(c);
	const size_t e = node_escape(who, strlen(who), arg + n, sizeof arg - (size_t)n);
	if (!e) return encode_failed(c);
	const int rc = fzn_rpc_node(c, "add", arg, (size_t)n + e, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len != 8) return unreadable(c);
	memcpy(id, rest, 8);
	id[8] = '\0';
	return FZN_RPC_OK;
}

int fzn_rpc_visit_member_remove(fzn_rpc_t *c, const char *id) {
	char arg[40];
	if (str_len_ok(id, 16)) {
		uint8_t req[2 + 1 + 16];
		size_t n;
		struct logins_answer a = { 0 };
		LOGINS_REQUEST(req, n, fzn_logins_local_message_build_member_remove, fzn_logins_local_id_ask_build, (const uint8_t *)id,
		               (uint32_t)strlen(id));
		LOGINS_FIRST(req, n, a);
	}
	return node_ack(c, "remove", arg, snprintf(arg, sizeof arg, "rule member %.16s", id ? id : ""));
}

int fzn_rpc_visit_members(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_visit_member_t *m), void *ctx) {
	{
		int text = 0;
		const int brc = visit_members_binary(c, each, ctx, &text);
		if (!text) return brc;
	}
	for (size_t from = 0;;) {
		char arg[40];
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, first = 0, shown = 0, more = 0;
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)snprintf(arg, sizeof arg, "rule member %zu", from), &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &first) || !node_number(rest, rest_len, &at, &shown)
		    || !node_number(rest, rest_len, &at, &more))
			return unreadable(c);
		for (size_t i = 0; i < shown; i++) {
			fzn_rpc_visit_member_t m;
			size_t end = at, got = 0;
			const char *c1, *c2;
			while (end < rest_len && rest[end] != ' ') end++;
			memset(&m, 0, sizeof m);
			c1 = memchr(rest + at, ',', end - at);
			c2 = c1 ? memchr(c1 + 1, ',', (size_t)(rest + end - c1 - 1)) : NULL;
			if (!c2 || c1 - (rest + at) != 8 || (size_t)(c2 - c1 - 1) >= sizeof m.group
			    || !fzn_unescape((const uint8_t *)c2 + 1, (size_t)(rest + end - c2 - 1), (uint8_t *)m.who, sizeof m.who - 1, &got) || !got)
				return unreadable(c);
			memcpy(m.id, rest + at, 8);
			memcpy(m.group, c1 + 1, (size_t)(c2 - c1 - 1));
			if (each) each(ctx, &m);
			at = end < rest_len ? end + 1 : end;
		}
		if (!more) return FZN_RPC_OK;
		from += shown;
	}
}

static int ssh_word_ok(const char *w) {
	if (!w || !w[0] || w[0] == '-' || strlen(w) > 120) return 0;
	for (; *w; w++)
		if (!((*w >= 'a' && *w <= 'z') || (*w >= 'A' && *w <= 'Z') || (*w >= '0' && *w <= '9') || *w == '.' || *w == '@'
		      || *w == '_' || *w == ':' || *w == '-'))
			return 0;
	return 1;
}

struct estate_ssh {
	char *jump, *far;
};

static int estate_ssh_row(void *ctx, unsigned op, situ_view_t v) {
	struct estate_ssh *e = ctx;
	situ_view_t b;
	if (op != FZN_MEMBERS_LOCAL_OP_SSH_WAY_ROW || fzn_members_local_message_body_ssh_way_row_view(v, &b) != SITU_OK) return 0;
	snprintf(e->jump, 128, "%.*s", (int)fzn_members_local_ssh_way_row_jump_len(b),
	         (const char *)fzn_members_local_ssh_way_row_jump_ptr(b));
	snprintf(e->far, 128, "%.*s", (int)fzn_members_local_ssh_way_row_far_len(b),
	         (const char *)fzn_members_local_ssh_way_row_far_ptr(b));
	return 1;
}

/* WHAT 0 asks into E, 1 sets JUMP and FAR, 2 removes it. */
static int estate_ssh_way(fzn_rpc_t *c, const uint8_t host[32], uint8_t what, const char *jump, const char *far,
                          struct estate_ssh *e, int *text) {
	uint8_t req[2 + 32 + 1 + 1 + 127 + 1 + 127];
	const size_t jl = jump ? strlen(jump) : 0, fl = far ? strlen(far) : 0;
	size_t at = 0;
	if (jl > 127 || fl > 127) {
		*text = 1;
		return FZN_RPC_OK;
	}
	req[at++] = FZN_CMD_MEMBERS;
	req[at++] = FZN_MEMBERS_LOCAL_OP_SSH_WAY;
	memcpy(req + at, host, 32);
	at += 32;
	req[at++] = what;
	req[at++] = (uint8_t)jl;
	if (jl) memcpy(req + at, jump, jl);
	at += jl;
	req[at++] = (uint8_t)fl;
	if (fl) memcpy(req + at, far, fl);
	at += fl;
	return estate_ask(c, req, at, what ? NULL : estate_ssh_row, e, text);
}

int fzn_rpc_ssh_way_set(fzn_rpc_t *c, const uint8_t host[32], const char *jump, const char *far) {
	char arg[400], hex[65];
	int text = 0, brc;
	if (!host) return encode_failed(c);
	fzn_hex_encode(host, 32, hex);
	if (!far || !far[0]) {
		brc = estate_ssh_way(c, host, 2, NULL, NULL, NULL, &text);
		if (!text) return brc;
		return node_ack(c, "remove", arg, snprintf(arg, sizeof arg, "setting host net/ssh/%.32s", hex));
	}
	if (!ssh_word_ok(far) || (jump && jump[0] && !ssh_word_ok(jump))) return encode_failed(c);
	brc = estate_ssh_way(c, host, 1, jump && jump[0] ? jump : NULL, far, NULL, &text);
	if (!text) return brc;
	return node_ack(c, "set", arg, snprintf(arg, sizeof arg, "setting host net/ssh/%.32s %s %s", hex, jump && jump[0] ? jump : "-", far));
}

int fzn_rpc_ssh_way(fzn_rpc_t *c, const uint8_t host[32], char jump[128], char far[128]) {
	char arg[80], hex[65], text[300], *space;
	const char *rest = NULL;
	size_t rest_len = 0, got = 0;
	jump[0] = far[0] = '\0';
	{
		struct estate_ssh e = { jump, far };
		int in_text = 0;
		const int brc = estate_ssh_way(c, host, 0, NULL, NULL, &e, &in_text);
		/* NONE SET, as the verb's refusal of a host it cannot say is read: but a denial stands. */
		if (!in_text) return brc == FZN_RPC_ERR_STORAGE_IO ? (jump[0] = far[0] = '\0', FZN_RPC_OK) : brc;
	}
	fzn_hex_encode(host, 32, hex);
	const int rc = fzn_rpc_node(c, "get", arg, (size_t)snprintf(arg, sizeof arg, "setting host net/ssh/%.32s", hex), &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc == FZN_RPC_ERR_MALFORMED || rc == FZN_RPC_ERR_NO_PEER ? FZN_RPC_OK : rc;
	/* `ok RANK VALUE`, the value escaped, or `ok absent`. */
	const char *v = memchr(rest, ' ', rest_len);
	if (!v || !fzn_unescape((const uint8_t *)v + 1, (size_t)(rest + rest_len - v - 1), (uint8_t *)text, sizeof text - 1, &got)) return FZN_RPC_OK;
	text[got] = '\0';
	if (!(space = strchr(text, ' '))) return FZN_RPC_OK;
	*space = '\0';
	snprintf(jump, 128, "%.127s", strcmp(text, "-") ? text : "");
	snprintf(far, 128, "%.127s", space + 1);
	return FZN_RPC_OK;
}

int fzn_rpc_visit_rule_remove(fzn_rpc_t *c, const char *id) {
	char arg[32];
	if (str_len_ok(id, 16)) {
		uint8_t req[2 + 1 + 16];
		size_t n;
		struct logins_answer a = { 0 };
		LOGINS_REQUEST(req, n, fzn_logins_local_message_build_rule_remove, fzn_logins_local_id_ask_build, (const uint8_t *)id,
		               (uint32_t)strlen(id));
		LOGINS_FIRST(req, n, a);
	}
	return node_ack(c, "remove", arg, snprintf(arg, sizeof arg, "rule %.16s", id ? id : ""));
}

static int power_row(const char *at, size_t len, fzn_rpc_power_t *p) {
	static const char *const KINDS[] = { "", "device", "charge", "rule" };
	const char *q = at, *const end = at + len, *f;
	size_t n, got = 0;
	memset(p, 0, sizeof *p);
	if (!node_field(&q, end, &f, &n)) return 0;
	for (int k = FZN_RPC_POWER_DEVICE; k <= FZN_RPC_POWER_RULE; k++)
		if (strlen(KINDS[k]) == n && memcmp(f, KINDS[k], n) == 0) p->kind = k;
	if (!node_field(&q, end, &f, &n) || !n || n >= sizeof p->key) return 0;
	memcpy(p->key, f, n);
	if (!node_field(&q, end, &f, &n)) return 0;
	p->present = n == 5 && memcmp(f, "there", 5) == 0;
	if (!node_field(&q, end, &f, &n) || !node_u64(f, n, &p->at_s) || !node_field(&q, end, &f, &n) || n >= sizeof p->by) return 0;
	if (n != 1 || f[0] != '-') memcpy(p->by, f, n);
	if (!node_field(&q, end, &f, &n)) return 0;
	p->seen = n == 4 && memcmp(f, "seen", 4) == 0;
	if (!node_field(&q, end, &f, &n)) return 0;
	if (n != 1 || f[0] != '-') {
		if (!fzn_unescape((const uint8_t *)f, n, (uint8_t *)p->line, sizeof p->line - 1, &got)) return 0;
		p->line[got] = '\0';
	}
	return 1;
}

static int power_text(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_power_t *p), void *ctx, size_t *unseen) {
	for (size_t from = 0;;) {
		char arg[40];
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, news = 0, first = 0, shown = 0, more = 0;
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)snprintf(arg, sizeof arg, "power %zu", from), &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &news) || !node_number(rest, rest_len, &at, &first)
		    || !node_number(rest, rest_len, &at, &shown) || !node_number(rest, rest_len, &at, &more))
			return unreadable(c);
		if (unseen) *unseen = news;
		if (!each) return FZN_RPC_OK;
		for (size_t i = 0; i < shown; i++) {
			fzn_rpc_power_t p;
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			if (!power_row(rest + at, end - at, &p)) return unreadable(c);
			/* A KIND THIS CLIENT DOES NOT KNOW is passed over, and counted unseen. */
			if (p.kind) each(ctx, &p);
			at = end < rest_len ? end + 1 : end;
		}
		if (!more || !shown) return FZN_RPC_OK;
		from += shown;
	}
}

static int power_seen_text(fzn_rpc_t *c, uint64_t at_s) {
	char arg[48];
	const char *rest = NULL;
	size_t rest_len = 0;
	return fzn_rpc_node(c, "set", arg, (size_t)snprintf(arg, sizeof arg, "power seen %llu", (unsigned long long)at_s), &rest, &rest_len);
}

int fzn_rpc_visit_why(fzn_rpc_t *c, const char *principal, const char *what, fzn_rpc_visit_why_t *out) {
	char arg[FZN_REQUEST_MAX], text[96], level[8], by[40], door[8], login[8];
	const char *rest = NULL;
	size_t rest_len = 0;
	memset(out, 0, sizeof *out);
	{
		int as_text = 0;
		const int brc = principal ? visit_why_binary(c, principal, what, out, &as_text) : (as_text = 1, 0);
		if (!as_text) return brc;
	}
	memcpy(arg, "rule ", 5);
	const size_t e = node_escape(principal, strlen(principal), arg + 5, sizeof arg - 5);
	if (!e) return encode_failed(c);
	const int n = snprintf(arg + 5 + e, sizeof arg - 5 - e, "%s%s", what && what[0] ? " " : "", what ? what : "");
	if (n < 0 || (size_t)n >= sizeof arg - 5 - e) return encode_failed(c);
	const int rc = fzn_rpc_node(c, "get", arg, 5 + e + (size_t)n, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len >= sizeof text) return unreadable(c);
	memcpy(text, rest, rest_len);
	text[rest_len] = '\0';
	if (sscanf(text, "%7s %39s %7s %7s", level, by, door, login) != 4) return unreadable(c);
	for (int l = FZN_RPC_RULE_LOOK; l <= FZN_RPC_RULE_MANAGE; l++)
		if (!strcmp(level, RULE_LEVELS[l])) out->level = l;
	if (!out->level && strcmp(level, "nothing") != 0) return unreadable(c);
	if (!strncmp(by, "visit/rule/", 11)) snprintf(out->rule, sizeof out->rule, "%.8s", by + 11);
	else if (strcmp(by, "-") != 0) snprintf(out->by, sizeof out->by, "%.32s", by);
	out->open = !strcmp(door, "open");
	out->login = !strcmp(login, "login");
	return FZN_RPC_OK;
}

/* ONE OF `list rule`'s: ID,LEVEL,WHAT,WHERE,UNTIL,WHO, LEVEL `still-LEVEL` for an exception. */
static int rule_row(const char *w, size_t len, fzn_rpc_visit_rule_t *r) {
	const char *f[6];
	size_t n[6], k = 0, start = 0, got = 0;
	memset(r, 0, sizeof *r);
	for (size_t i = 0; i <= len && k < 6; i++)
		if (i == len || (w[i] == ',' && k < 5)) {
			f[k] = w + start;
			n[k++] = i - start;
			start = i + 1;
		}
	if (k != 6 || n[0] != 8 || n[2] >= sizeof r->what || !node_u64(f[4], n[4], &r->until_s)
	    || !fzn_unescape((const uint8_t *)f[5], n[5], (uint8_t *)r->who, sizeof r->who - 1, &got) || !got)
		return 0;
	memcpy(r->id, f[0], 8);
	r->level = -1;
	/* AN EXCEPTION, sec 1935: `still-` and the level. */
	if (n[1] > 6 && !memcmp(f[1], "still-", 6)) {
		r->still = 1;
		f[1] += 6;
		n[1] -= 6;
	}
	for (int l = FZN_RPC_RULE_NOTHING; l <= FZN_RPC_RULE_MANAGE; l++)
		if (strlen(RULE_LEVELS[l]) == n[1] && !memcmp(RULE_LEVELS[l], f[1], n[1])) r->level = l;
	if (!(n[2] == 10 && !memcmp(f[2], "everything", 10))) memcpy(r->what, f[2], n[2]);
	if (n[3] == 3 && !memcmp(f[3], "all", 3)) return r->level >= 0;
	for (size_t at = 0; at < n[3]; at += 17) {
		if (r->machine_count == FZN_RPC_RULE_MACHINES || n[3] - at < 16 || (n[3] - at > 16 && f[3][at + 16] != '+')) return 0;
		memcpy(r->machines[r->machine_count++], f[3] + at, 16);
	}
	return r->level >= 0 && r->machine_count != 0;
}

int fzn_rpc_visit_rules(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_visit_rule_t *r), void *ctx) {
	{
		int text = 0;
		const int brc = visit_rules_binary(c, each, ctx, &text);
		if (!text) return brc;
	}
	for (size_t from = 0;;) {
		char arg[40];
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, first = 0, shown = 0, more = 0;
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)snprintf(arg, sizeof arg, "rule %zu", from), &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &first) || !node_number(rest, rest_len, &at, &shown)
		    || !node_number(rest, rest_len, &at, &more))
			return unreadable(c);
		for (size_t i = 0; i < shown; i++) {
			fzn_rpc_visit_rule_t r;
			size_t end = at;
			while (end < rest_len && rest[end] != ' ') end++;
			if (!rule_row(rest + at, end - at, &r)) return unreadable(c);
			each(ctx, &r);
			at = end < rest_len ? end + 1 : end;
		}
		if (!more || !shown) return FZN_RPC_OK;
		from += shown;
	}
}

int fzn_rpc_visit_rule_everywhere(fzn_rpc_t *c, const fzn_rpc_visit_rule_t *r, char id[9], fzn_rpc_let_t *told) {
	int there = 0, rc;
	if (!r || !told) return encode_failed(c);
	memset(told, 0, sizeof *told);
	told->password_state = FZN_RPC_PASSWORD_KEPT;
	snprintf(told->audience, sizeof told->audience, "config");
	/* A RULE THAT TAKES AWAY, or one for a machine or a group, wants no login (secs 1888, 1892). */
	if (r->level == FZN_RPC_RULE_NOTHING || !strncmp(r->who, "machine:", 8) || !strncmp(r->who, "group:", 6))
		return fzn_rpc_visit_rule_add(c, r, id);
	if ((rc = login_there(c, told->audience, r->who, &there)) != FZN_RPC_OK
	    || (!there && (rc = fzn_rpc_login_set(c, told->audience, r->who, "")) != FZN_RPC_OK)
	    || (rc = login_password_had(c, r->who, told)) != FZN_RPC_OK)
		return rc;
	/* THE RULE LAST, which is what opens a door to them. */
	return fzn_rpc_visit_rule_add(c, r, id);
}

int fzn_rpc_visitor_let(fzn_rpc_t *c, const char *principal, int level, const fzn_rpc_door_subject_t *subjects, size_t n,
                        fzn_rpc_let_t *told) {
	int there = 0, rc;
	if (!principal || !told) return encode_failed(c);
	memset(told, 0, sizeof *told);
	told->password_state = FZN_RPC_PASSWORD_KEPT;
	if ((rc = fzn_rpc_door(c, told->audience)) != FZN_RPC_OK) return rc;
	told->opened = !told->audience[0];
	if (told->opened) snprintf(told->audience, sizeof told->audience, "config");
	if ((rc = login_there(c, told->audience, principal, &there)) != FZN_RPC_OK
	    || (rc = fzn_rpc_visitor_allow(c, principal, level, subjects, n)) != FZN_RPC_OK
	    || (!there && (rc = fzn_rpc_login_set(c, told->audience, principal, "")) != FZN_RPC_OK))
		return rc;
	if ((rc = login_password_had(c, principal, told)) != FZN_RPC_OK) return rc;
	/* THE DOOR LAST, so nothing half done is behind an open one. */
	return told->opened ? fzn_rpc_door_set(c, told->audience) : FZN_RPC_OK;
}

int fzn_rpc_visitor_narrow(fzn_rpc_t *c, const char *principal, int level) {
	char p[3 * FZN_RPC_LOGIN_PRINCIPAL_MAX + 1], arg[sizeof p + 20];
	fzn_rpc_door_subject_t of[64];
	size_t n = 0;
	if (level != FZN_RPC_LET_NOTHING && level != FZN_RPC_LET_LOOK) return encode_failed(c);
	const size_t p_len = node_escape(principal, strlen(principal), p, sizeof p);
	if (!p_len) return encode_failed(c);
	int rc = door_subjects(c, arg, (size_t)snprintf(arg, sizeof arg, "visit-subjects %.*s", (int)p_len, p), of, 64, &n);
	for (size_t i = 0; rc == FZN_RPC_OK && i < n; i++) {
		fzn_rpc_door_grant_t rows[FZN_RPC_DOOR_ADMINS_MAX];
		size_t count = 0, k = 0;
		char less[4];
		rc = fzn_rpc_door_grants(c, of[i].name, rows, FZN_RPC_DOOR_ADMINS_MAX, &count);
		while (rc == FZN_RPC_OK && k < count && strcmp(rows[k].principal, principal) != 0) k++;
		if (rc != FZN_RPC_OK || k == count) continue; /* by `any` alone, which is everybody's */
		size_t w = 0;
		for (const char *r = rows[k].rights; level == FZN_RPC_LET_LOOK && *r; r++)
			if (*r != 'w') less[w++] = *r;
		less[w] = '\0';
		if (strcmp(less, rows[k].rights) != 0) rc = fzn_rpc_door_grant_set(c, of[i].name, principal, less);
	}
	return rc;
}

int fzn_rpc_visitor_forbid(fzn_rpc_t *c, const char *principal, const fzn_rpc_door_subject_t *subjects, size_t n) {
	char audience[17];
	int there = 0, rc = fzn_rpc_door(c, audience);
	/* SHUT, the door's logins are still there for when it opens again. */
	if (rc == FZN_RPC_OK && !audience[0]) snprintf(audience, sizeof audience, "config");
	if (rc != FZN_RPC_OK || (rc = fzn_rpc_visitor_allow(c, principal, FZN_RPC_LET_NOTHING, subjects, n)) != FZN_RPC_OK
	    || (rc = fzn_rpc_visitor_narrow(c, principal, FZN_RPC_LET_NOTHING)) != FZN_RPC_OK || (rc = login_there(c, audience, principal, &there)) != FZN_RPC_OK || !there)
		return rc;
	return fzn_rpc_login_remove(c, audience, principal);
}

/* `list login-certificate`: PRINCIPAL,SHA256,LABEL a row, `-` for none. */
int fzn_rpc_login_certificates(fzn_rpc_t *c, fzn_rpc_login_certificate_t *rows, size_t cap,
                               size_t *count) {
	char after[3 * FZN_RPC_LOGIN_PRINCIPAL_MAX + 66] = "";
	*count = 0;
	{
		int text = 0;
		const int brc = certificates_binary(c, rows, cap, count, &text);
		if (!text) return brc;
		*count = 0;
	}
	for (;;) {
		char arg[sizeof after + 32];
		const char *rest = NULL;
		size_t rest_len = 0, at = 0, first = 0, shown = 0, more = 0;
		const int rc = fzn_rpc_node(c, "list", arg,
		                            (size_t)snprintf(arg, sizeof arg, "login-certificate%s%s",
		                                             after[0] ? " after " : "", after),
		                            &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		if (!node_number(rest, rest_len, &at, &first) || !node_number(rest, rest_len, &at, &shown) ||
		    !node_number(rest, rest_len, &at, &more))
			return unreadable(c);
		for (size_t i = 0; i < shown; i++) {
			while (at < rest_len && rest[at] == ' ') at++;
			const char *row = rest + at, *end = memchr(row, ' ', rest_len - at);
			const size_t row_len = end ? (size_t)(end - row) : rest_len - at;
			const char *one = memchr(row, ',', row_len);
			const char *two = one ? memchr(one + 1, ',', row_len - (size_t)(one + 1 - row)) : NULL;
			at += row_len;
			if (!two) return unreadable(c);
			if (*count >= cap) return FZN_RPC_OK;
			fzn_rpc_login_certificate_t *r = &rows[*count];
			const size_t l_raw = row_len - (size_t)(two + 1 - row);
			size_t p_len = 0, l_len = 0;
			if (!fzn_unescape((const uint8_t *)row, (size_t)(one - row), (uint8_t *)r->principal,
			                  FZN_RPC_LOGIN_PRINCIPAL_MAX, &p_len) ||
			    !node_key(one + 1, (size_t)(two - one - 1), r->sha256))
				return unreadable(c);
			if (!(l_raw == 1 && two[1] == '-') &&
			    !fzn_unescape((const uint8_t *)two + 1, l_raw, (uint8_t *)r->label,
			                  FZN_RPC_LOGIN_LABEL_MAX, &l_len))
				return unreadable(c);
			r->principal[p_len] = '\0';
			r->label[l_len] = '\0';
			(*count)++;
			if ((size_t)(two - row) >= sizeof after) return unreadable(c);
			snprintf(after, sizeof after, "%.*s", (int)(two - row), row);
		}
		if (!more || !shown) return FZN_RPC_OK;
	}
}

int fzn_rpc_login_certificate_set(fzn_rpc_t *c, const char *principal, const uint8_t sha256[32],
                                  const char *label) {
	{
		int text = 0;
		const int brc = certificate_set_binary(c, principal, sha256, label, &text);
		if (!text) return brc;
	}
	char p[3 * FZN_RPC_LOGIN_PRINCIPAL_MAX + 1], l[3 * FZN_RPC_LOGIN_LABEL_MAX + 1] = "", hex[65],
	     arg[FZN_REQUEST_MAX];
	const size_t p_len = node_escape(principal, strlen(principal), p, sizeof p);
	const size_t l_raw = label ? strlen(label) : 0;
	const size_t l_len = l_raw ? node_escape(label, l_raw, l, sizeof l) : 0;
	if (!p_len || (l_raw && !l_len)) return encode_failed(c);
	fzn_hex_encode(sha256, 32, hex);
	return node_ack(c, "set", arg,
	                snprintf(arg, sizeof arg, "login-certificate %.*s %s%s%.*s", (int)p_len, p, hex,
	                         l_len ? " " : "", (int)l_len, l));
}

int fzn_rpc_login_certificate_remove(fzn_rpc_t *c, const uint8_t sha256[32]) {
	{
		int text = 0;
		const int brc = certificate_remove_binary(c, sha256, &text);
		if (!text) return brc;
	}
	char hex[65], arg[96];
	fzn_hex_encode(sha256, 32, hex);
	return node_ack(c, "remove", arg, snprintf(arg, sizeof arg, "login-certificate %s", hex));
}

int fzn_rpc_here_invite(fzn_rpc_t *c, const char *program, char *code, size_t cap) {
	char arg[96];
	const char *rest = NULL;
	size_t rest_len = 0;
	if (code && cap) code[0] = '\0';
	if (program && strchr(program, ' ')) return encode_failed(c);
	const int n = snprintf(arg, sizeof arg, "invite here%s%s", program ? " as " : "", program ? program : "");
	if (n < 0 || (size_t)n >= sizeof arg) return encode_failed(c);
	{
		struct estate_code e = { code, cap, "FZI1:", 0 };
		int text = 0;
		const int brc = estate_word(c, FZN_MEMBERS_LOCAL_OP_INVITE_HERE, program ? program : "",
		                            program ? strlen(program) : 0, estate_code_row, &e, &text);
		if (!text) return estate_code_said(c, brc, &e);
	}
	const int rc = fzn_rpc_node(c, "add", arg, (size_t)n, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!code || rest_len < 6 || rest_len >= cap || memcmp(rest, "FZI1:", 5) != 0) return unreadable(c);
	memcpy(code, rest, rest_len);
	code[rest_len] = '\0';
	return FZN_RPC_OK;
}

struct estate_machines {
	fzn_rpc_machine_t *rows;
	size_t cap, *count;
};

static int estate_machine_row(void *ctx, unsigned op, situ_view_t v) {
	struct estate_machines *e = ctx;
	situ_view_t b;
	if (op != FZN_MEMBERS_LOCAL_OP_MACHINE_ROW || fzn_members_local_message_body_machine_row_view(v, &b) != SITU_OK)
		return 0;
	/* EVERY ONE COUNTED, the first `cap` written. */
	if (*e->count < e->cap) {
		memcpy(e->rows[*e->count].machine, fzn_members_local_machine_row_machine_ptr(b), 16);
		e->rows[*e->count].machine[16] = '\0';
		memcpy(e->rows[*e->count].host, fzn_members_local_machine_row_host_ptr(b), 32);
	}
	(*e->count)++;
	return 1;
}

int fzn_rpc_machines(fzn_rpc_t *c, fzn_rpc_machine_t *rows, size_t cap, size_t *count) {
	const char *rest = NULL;
	size_t rest_len = 0;
	*count = 0;
	{
		static const uint8_t req[] = { FZN_CMD_MEMBERS, FZN_MEMBERS_LOCAL_OP_MACHINES };
		struct estate_machines e = { rows, cap, count };
		int text = 0;
		const int brc = estate_ask(c, req, sizeof req, estate_machine_row, &e, &text);
		if (!text)
			return brc == FZN_RPC_OK && *count > cap ? fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "more machines than room for them")
			                                         : brc;
		*count = 0;
	}
	const int rc = fzn_rpc_node(c, "list", "machine", 7, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	const char *at = memchr(rest, ' ', rest_len), *const end = rest + rest_len;
	for (; at && at < end; at += 1 + 16 + 1 + 64) {
		char hex[65];
		uint8_t host[32];
		if ((size_t)(end - at) < 1 + 16 + 1 + 64 || at[0] != ' ' || at[17] != ',') return unreadable(c);
		memcpy(hex, at + 18, 64);
		hex[64] = '\0';
		if (fzn_hex_decode(hex, host, 32) != 0) return unreadable(c);
		/* EVERY ONE COUNTED, the first `cap` written. */
		if (*count < cap) {
			memcpy(rows[*count].machine, at + 1, 16);
			rows[*count].machine[16] = '\0';
			memcpy(rows[*count].host, host, 32);
		}
		(*count)++;
	}
	return *count > cap ? fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "more machines than room for them") : FZN_RPC_OK;
}

struct estate_voted {
	size_t *voted, *refused, *waiting, *wants;
	int got;
};

static int estate_voted_row(void *ctx, unsigned op, situ_view_t v) {
	struct estate_voted *e = ctx;
	situ_view_t b;
	/* THOSE IN CHARGE STILL, before the count, sec 2026. */
	if (op == FZN_MEMBERS_LOCAL_OP_MACHINE_WAITING && !e->got
	    && fzn_members_local_message_body_machine_waiting_view(v, &b) == SITU_OK) {
		*e->waiting = fzn_members_local_machine_waiting_waiting_get(b);
		*e->wants = fzn_members_local_machine_waiting_wants_get(b);
		return 1;
	}
	if (op != FZN_MEMBERS_LOCAL_OP_MACHINE_VOTED || e->got
	    || fzn_members_local_message_body_machine_voted_view(v, &b) != SITU_OK)
		return 0;
	*e->voted = fzn_members_local_machine_voted_voted_get(b);
	*e->refused = fzn_members_local_machine_voted_refused_get(b);
	e->got = 1;
	return 1;
}

int fzn_rpc_machine_revoke(fzn_rpc_t *c, const uint8_t host[32], size_t *voted, size_t *refused) {
	size_t waiting = 0, wants = 0;
	const int rc = fzn_rpc_machine_revoke_waiting(c, host, voted, refused, &waiting, &wants);
	if (rc != FZN_RPC_OK || !waiting) return rc;
	/* VOTED OUT AND IN CHARGE STILL is not taken out: said as such, sec 2026. */
	char why[200];
	snprintf(why, sizeof why,
	         "it is voted out, and still in charge: it waits for %zu more of your devices in charge to take it out too",
	         wants ? wants : (size_t)1);
	return fail(c, FZN_RPC_ERR_STORAGE_IO, why);
}

int fzn_rpc_machine_revoke_waiting(fzn_rpc_t *c, const uint8_t host[32], size_t *voted, size_t *refused, size_t *waiting,
                                   size_t *wants) {
	char arg[8 + 64 + 1], hex[65], counts[64];
	const char *rest = NULL;
	size_t rest_len = 0;
	unsigned long v = 0, r = 0, w = 0, m = 0;
	*voted = *refused = *waiting = *wants = 0;
	{
		uint8_t req[2 + 32];
		struct estate_voted e = { voted, refused, waiting, wants, 0 };
		int text = 0;
		req[0] = FZN_CMD_MEMBERS;
		req[1] = FZN_MEMBERS_LOCAL_OP_MACHINE_REVOKE;
		memcpy(req + 2, host, 32);
		const int brc = estate_ask(c, req, sizeof req, estate_voted_row, &e, &text);
		if (!text) return brc == FZN_RPC_OK && !e.got ? unreadable(c) : brc;
	}
	fzn_hex_encode(host, 32, hex);
	const int rc = fzn_rpc_node(c, "revoke", arg, (size_t)snprintf(arg, sizeof arg, "machine %s", hex), &rest,
	                            &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len >= sizeof counts) return unreadable(c);
	memcpy(counts, rest, rest_len);
	counts[rest_len] = '\0';
	/* A NODE FROM BEFORE says two. */
	const int got = sscanf(counts, "%lu %lu %lu %lu", &v, &r, &w, &m);
	if (got != 2 && got != 4) return unreadable(c);
	*voted = (size_t)v;
	*refused = (size_t)r;
	*waiting = got == 4 ? (size_t)w : 0;
	*wants = got == 4 ? (size_t)m : 0;
	return FZN_RPC_OK;
}

/* ---- a machine out of its person's estate, sec 1883 ---- */

static uint64_t apart_ms(void) {
	struct timespec t;
	return clock_gettime(CLOCK_MONOTONIC, &t) == 0 ? (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u : 0;
}

/* THE NEXT WORD of `[*p, end)`: 0 for none. */
static int apart_word(const char **p, const char *end, const char **w, size_t *n) {
	while (*p < end && **p == ' ') (*p)++;
	*w = *p;
	while (*p < end && **p != ' ') (*p)++;
	*n = (size_t)(*p - *w);
	return *n > 0;
}

static int apart_hex(const char *w, size_t n, char out[65]) {
	if (n != 64) return 0;
	memcpy(out, w, 64);
	out[64] = '\0';
	return strspn(out, "0123456789abcdef") == 64;
}

struct estate_apart {
	fzn_rpc_apart_t *out;
	int got;
};

static int estate_apart_row(void *ctx, unsigned op, situ_view_t v) {
	struct estate_apart *e = ctx;
	fzn_rpc_apart_t *out = e->out;
	situ_view_t b;
	if (op == FZN_MEMBERS_LOCAL_OP_APART_ROW && !e->got && fzn_members_local_message_body_apart_row_view(v, &b) == SITU_OK) {
		const unsigned st = fzn_members_local_apart_row_state_get(b);
		const size_t count = (size_t)fzn_members_local_apart_row_count_get(b);
		static const int STATE[] = { FZN_RPC_APART_NONE,    FZN_RPC_APART_ASKING, FZN_RPC_APART_ALL,
		                             FZN_RPC_APART_LACKING, FZN_RPC_APART_FAILED, FZN_RPC_APART_IS,
		                             FZN_RPC_APART_ENDING };
		out->state = STATE[st];
		estate_hex_or_none(fzn_members_local_apart_row_was_ptr(b), out->was);
		estate_hex_or_none(fzn_members_local_apart_row_host_ptr(b), out->host);
		snprintf(out->why, sizeof out->why, "%.*s", (int)fzn_members_local_apart_row_why_len(b),
		         (const char *)fzn_members_local_apart_row_why_ptr(b));
		if (out->state == FZN_RPC_APART_LACKING) out->lacking = count;
		else if (out->state == FZN_RPC_APART_IS) out->left = count;
		else if (out->state != FZN_RPC_APART_NONE && out->state != FZN_RPC_APART_FAILED) out->asked = count;
		e->got = 1;
		return 1;
	}
	if (op == FZN_MEMBERS_LOCAL_OP_APART_KIND_ROW && e->got
	    && fzn_members_local_message_body_apart_kind_row_view(v, &b) == SITU_OK) {
		char what[sizeof out->kinds[0].what];
		size_t k = 0;
		snprintf(what, sizeof what, "%.*s", (int)fzn_members_local_apart_kind_row_what_len(b),
		         (const char *)fzn_members_local_apart_kind_row_what_ptr(b));
		/* ONE KIND said under two slots counted as one. */
		while (k < out->kind_count && strcmp(out->kinds[k].what, what) != 0) k++;
		if (k == FZN_RPC_APART_KINDS) return 1;
		if (k == out->kind_count) snprintf(out->kinds[out->kind_count++].what, sizeof what, "%s", what);
		out->kinds[k].count += (size_t)fzn_members_local_apart_kind_row_count_get(b);
		return 1;
	}
	return 0;
}

int fzn_rpc_apart(fzn_rpc_t *there, fzn_rpc_apart_t *out) {
	const char *p = NULL, *w;
	size_t len = 0, n;
	uint64_t v = 0;
	memset(out, 0, sizeof *out);
	{
		static const uint8_t req[] = { FZN_CMD_MEMBERS, FZN_MEMBERS_LOCAL_OP_APART };
		struct estate_apart e = { out, 0 };
		int text = 0;
		const int brc = estate_ask(there, req, sizeof req, estate_apart_row, &e, &text);
		if (!text) return brc == FZN_RPC_OK && !e.got ? unreadable(there) : brc;
		memset(out, 0, sizeof *out);
	}
	const int rc = fzn_rpc_node(there, "get", "apart", 5, &p, &len);
	if (rc != FZN_RPC_OK) return rc;
	const char *const end = p + len;
	if (!apart_word(&p, end, &w, &n)) return unreadable(there);
	if (n == 4 && memcmp(w, "none", 4) == 0) return FZN_RPC_OK;
	if (n == 6 && memcmp(w, "failed", 6) == 0) {
		out->state = FZN_RPC_APART_FAILED;
		while (p < end && *p == ' ') p++;
		snprintf(out->why, sizeof out->why, "%.*s", (int)(end - p), p);
		return FZN_RPC_OK;
	}
	const int ending = n == 6 && memcmp(w, "ending", 6) == 0;
	if (ending || (n == 6 && memcmp(w, "asking", 6) == 0)) {
		if (!apart_word(&p, end, &w, &n) || !node_u64(w, n, &v)) return unreadable(there);
		out->state = ending ? FZN_RPC_APART_ENDING : FZN_RPC_APART_ASKING;
		if (ending && (!apart_word(&p, end, &w, &n) || !apart_hex(w, n, out->was))) return unreadable(there);
		out->asked = (size_t)v;
		return FZN_RPC_OK;
	}
	if (n == 5 && memcmp(w, "apart", 5) == 0) {
		if (!apart_word(&p, end, &w, &n) || !apart_hex(w, n, out->was) || !apart_word(&p, end, &w, &n)
		    || !apart_hex(w, n, out->host) || !apart_word(&p, end, &w, &n) || !node_u64(w, n, &v))
			return unreadable(there);
		out->state = FZN_RPC_APART_IS;
		out->left = (size_t)v;
		return FZN_RPC_OK;
	}
	const int all = n == 3 && memcmp(w, "all", 3) == 0;
	if ((!all && (n != 7 || memcmp(w, "lacking", 7) != 0)) || !apart_word(&p, end, &w, &n)
	    || !apart_hex(w, n, out->host) || !apart_word(&p, end, &w, &n) || !node_u64(w, n, &v))
		return unreadable(there);
	out->state = all ? FZN_RPC_APART_ALL : FZN_RPC_APART_LACKING;
	*(all ? &out->asked : &out->lacking) = (size_t)v;
	/* SLOT:COUNT:WORDS, one kind said under two slots counted as one. */
	if (!apart_word(&p, end, &w, &n)) return FZN_RPC_OK;
	const char *q = w, *f;
	size_t f_len;
	while (node_field(&q, w + n, &f, &f_len)) {
		const char *first = memchr(f, ':', f_len);
		const char *second = first ? memchr(first + 1, ':', (size_t)(f + f_len - first - 1)) : NULL;
		char raw[64], what[sizeof out->kinds[0].what];
		size_t got = 0, k = 0;
		if (!second || !node_u64(first + 1, (size_t)(second - first - 1), &v)) return unreadable(there);
		snprintf(raw, sizeof raw, "%.*s", (int)(f + f_len - second - 1), second + 1);
		for (char *r = raw; *r; r++)
			if (*r == '+') *r = ' ';
		if (!fzn_unescape((const uint8_t *)raw, strlen(raw), (uint8_t *)what, sizeof what - 1, &got)) return unreadable(there);
		what[got] = '\0';
		while (k < out->kind_count && strcmp(out->kinds[k].what, what) != 0) k++;
		if (k == FZN_RPC_APART_KINDS) continue;
		if (k == out->kind_count) snprintf(out->kinds[out->kind_count++].what, sizeof what, "%s", what);
		out->kinds[k].count += (size_t)v;
	}
	return FZN_RPC_OK;
}

int fzn_rpc_apart_ask(fzn_rpc_t *there, const char *host) {
	char arg[80], key[65];
	if (host && !apart_hex(host, strlen(host), key)) return encode_failed(there);
	{
		uint8_t req[3 + 32];
		int text = 0;
		memset(req, 0, sizeof req);
		req[0] = FZN_CMD_MEMBERS;
		req[1] = FZN_MEMBERS_LOCAL_OP_APART_ASK;
		req[2] = host ? 0 : 1;
		if (host && fzn_hex_decode(key, req + 3, 32) != 0) return encode_failed(there);
		const int brc = estate_ask(there, req, sizeof req, NULL, NULL, &text);
		if (!text) return brc;
	}
	return node_ack(there, "fetch", arg, snprintf(arg, sizeof arg, "apart%s%s", host ? " " : "", host ? host : ""));
}

struct estate_left {
	char *key, *visit;
	int got;
};

static int estate_left_row(void *ctx, unsigned op, situ_view_t v) {
	struct estate_left *e = ctx;
	situ_view_t b;
	if (op != FZN_MEMBERS_LOCAL_OP_APART_LEFT || e->got || fzn_members_local_message_body_apart_left_view(v, &b) != SITU_OK)
		return 0;
	fzn_hex_encode(fzn_members_local_apart_left_key_ptr(b), 32, e->key);
	snprintf(e->visit, FZN_RPC_APART_CODE_MAX + 1, "%.*s", (int)fzn_members_local_apart_left_visit_len(b),
	         (const char *)fzn_members_local_apart_left_visit_ptr(b));
	e->got = 1;
	return 1;
}

int fzn_rpc_apart_leave(fzn_rpc_t *there, const char *code, char key[65], char visit[FZN_RPC_APART_CODE_MAX + 1]) {
	char arg[FZN_REQUEST_MAX];
	const char *p = NULL, *w;
	size_t len = 0, n;
	key[0] = visit[0] = '\0';
	const int a = snprintf(arg, sizeof arg, "apart%s%s", code ? " " : "", code ? code : "");
	if (a < 0 || (size_t)a >= sizeof arg || (code && strchr(code, ' '))) return encode_failed(there);
	{
		struct estate_left e = { key, visit, 0 };
		int text = 0;
		const int brc = estate_word(there, FZN_MEMBERS_LOCAL_OP_APART_LEAVE, code ? code : "", code ? strlen(code) : 0,
		                            estate_left_row, &e, &text);
		if (!text) return brc == FZN_RPC_OK && !e.got ? unreadable(there) : brc;
	}
	const int rc = fzn_rpc_node(there, "add", arg, (size_t)a, &p, &len);
	if (rc != FZN_RPC_OK) return rc;
	const char *const end = p + len;
	if (!apart_word(&p, end, &w, &n) || !apart_hex(w, n, key) || !apart_word(&p, end, &w, &n)
	    || n > FZN_RPC_APART_CODE_MAX)
		return unreadable(there);
	if (n != 1 || w[0] != '-') snprintf(visit, FZN_RPC_APART_CODE_MAX + 1, "%.*s", (int)n, w);
	return FZN_RPC_OK;
}

/* UNDONE, or let go for good where OLD. */
static int estate_apart_back(fzn_rpc_t *there, int old, int *text) {
	const uint8_t req[] = { FZN_CMD_MEMBERS, FZN_MEMBERS_LOCAL_OP_APART_BACK, (uint8_t)(old ? 1 : 0) };
	return estate_ask(there, req, sizeof req, NULL, NULL, text);
}

int fzn_rpc_apart_back(fzn_rpc_t *there) {
	int text = 0;
	const int brc = estate_apart_back(there, 0, &text);
	return text ? node_ack(there, "remove", "apart", 5) : brc;
}

int fzn_rpc_apart_end(fzn_rpc_t *there) {
	int text = 0;
	const int brc = estate_apart_back(there, 1, &text);
	return text ? node_ack(there, "remove", "apart old", 9) : brc;
}

/* WHETHER `line`, which the machine says would mend something, is one of the few this
 * device does on its word: a file fetched, and a note or a file shared with somebody. What
 * it asks for is done as this person, so nothing else is, however it is put. */
static int apart_may(const char *line) {
	static const struct {
		const char *verb;
		int words; /* after it, at most */
	} MAY[] = { { "fetch file ", 1 }, { "add share ", 4 }, { "grant file ", 2 }, { "set file ", 2 } };
	for (size_t i = 0; i < sizeof MAY / sizeof MAY[0]; i++) {
		const size_t n = strlen(MAY[i].verb);
		int words = 1;
		if (strncmp(line, MAY[i].verb, n) != 0 || !line[n]) continue;
		for (const char *q = line + n; *q; q++) {
			if (*q == ' ') words++;
			else if (!((*q >= '0' && *q <= '9') || (*q >= 'a' && *q <= 'z') || *q == '@')) return 0;
		}
		return words <= MAY[i].words;
	}
	return 0;
}

/* WHAT ONLY THE MACHINE HAS, seen to here for a second, the rest when it is asked again: how
 * many were, or -1 with `there`'s error. */
static int apart_mend(fzn_rpc_t *here, fzn_rpc_t *there) {
	const uint64_t until = apart_ms() + 1000;
	int done = 0;
	for (size_t from = 0, page = 0; page < 4096 && apart_ms() < until; page++) {
		char arg[32], rows[FZN_REPLY_MAX + 1];
		const char *p = NULL, *w;
		size_t len = 0, n, shown = 0;
		uint64_t total = 0, v = 0;
		if (fzn_rpc_node(there, "list", arg, (size_t)snprintf(arg, sizeof arg, "apart %zu", from), &p, &len) != FZN_RPC_OK) return -1;
		/* COPIED, as what is asked here may stand where the answer does. */
		if (len >= sizeof rows) return done;
		memcpy(rows, p, len);
		rows[len] = '\0';
		p = rows;
		const char *const end = rows + len;
		if (!apart_word(&p, end, &w, &n) || !node_u64(w, n, &total) || !apart_word(&p, end, &w, &n) || !node_u64(w, n, &v)) return done;
		while (apart_word(&p, end, &w, &n)) {
			char line[400];
			shown++;
			if (n >= sizeof line || apart_ms() >= until) continue;
			memcpy(line, w, n);
			line[n] = '\0';
			for (char *q = line; *q; q++)
				if (*q == '+') *q = ' ';
			char *arg_at = strchr(line, ' ');
			if (!apart_may(line) || !arg_at) continue;
			*arg_at++ = '\0';
			const char *rest = NULL;
			size_t rest_len = 0;
			if (fzn_rpc_node(here, line, arg_at, strlen(arg_at), &rest, &rest_len) == FZN_RPC_OK) done++;
		}
		from += shown;
		if (!shown || from >= total) break;
	}
	return done;
}

static void apart_stop(fzn_rpc_apart_move_t *m, const char *why) {
	m->at = FZN_RPC_APART_STOPPED;
	snprintf(m->error, sizeof m->error, "%s", why);
}

/* THE NEW HOST ASKS to be a contact, by the card it was given: said yes to, as `name`, or
 * that with a number where another has it. */
static int apart_known(fzn_rpc_t *here, fzn_rpc_apart_move_t *m) {
	const char *rest = NULL;
	size_t rest_len = 0;
	char arg[160], with[8] = "";
	for (unsigned t = 1; t < 100; t++) {
		if (t > 1) snprintf(with, sizeof with, "-%u", t);
		const int n = snprintf(arg, sizeof arg, "request %s %.*s%s", m->key, (int)(32 - strlen(with)), m->name, with);
		if (fzn_rpc_node(here, "grant", arg, (size_t)n, &rest, &rest_len) == FZN_RPC_OK) return 1;
		if (here->error_code != FZN_RPC_ERR_PEER_EXISTS) return 0;
	}
	return 0;
}

int fzn_rpc_apart_tend(fzn_rpc_t *here, fzn_rpc_t *there, fzn_rpc_apart_move_t *m) {
	char key[65];
	int rc;
	const uint64_t now = apart_ms();
	if (!here || !m) return FZN_RPC_ERR_MALFORMED;
	if (now < m->next_ms || m->at == FZN_RPC_APART_READY || m->at == FZN_RPC_APART_IN || m->at == FZN_RPC_APART_STOPPED)
		return FZN_RPC_OK;
	if (m->at == FZN_RPC_APART_BEGIN || (m->at == FZN_RPC_APART_CHECKING && m->told.state == FZN_RPC_APART_LACKING)) {
		if (!there) return FZN_RPC_ERR_MALFORMED;
		/* THIS DEVICE'S KEY, the first of `get identity`'s two. */
		const char *p = NULL, *w;
		size_t len = 0, n;
		if ((rc = fzn_rpc_node(here, "get", "identity", 8, &p, &len)) != FZN_RPC_OK) return rc;
		if (!apart_word(&p, p + len, &w, &n) || !apart_hex(w, n, key)) return unreadable(here);
		if ((rc = fzn_rpc_apart_ask(there, key)) != FZN_RPC_OK) {
			apart_stop(m, there->error);
			return rc;
		}
		m->at = FZN_RPC_APART_CHECKING;
		m->told.state = FZN_RPC_APART_ASKING;
		m->next_ms = now + 1000;
		return FZN_RPC_OK;
	}
	if (m->at == FZN_RPC_APART_CHECKING) {
		if (!there) return FZN_RPC_ERR_MALFORMED;
		if ((rc = fzn_rpc_apart(there, &m->told)) != FZN_RPC_OK) return rc;
		if (m->told.state == FZN_RPC_APART_ALL) m->at = FZN_RPC_APART_READY;
		else if (m->told.state == FZN_RPC_APART_LACKING) {
			const int done = apart_mend(here, there);
			if (done > 0) m->brought += (size_t)done;
			m->next_ms = now + 5000;
		} else if (m->told.state == FZN_RPC_APART_ASKING) m->next_ms = now + 1000;
		else apart_stop(m, m->told.state == FZN_RPC_APART_FAILED ? m->told.why
		                   : m->told.state == FZN_RPC_APART_IS   ? "that machine has left already"
		                                                         : "that machine started again meanwhile: begin once more");
		return FZN_RPC_OK;
	}
	/* GOING: the new host is heard of when it asks, and let in when it serves. */
	m->next_ms = now + 2000;
	if (!m->beside && !m->known) {
		m->known = apart_known(here, m);
		if (!m->known) return FZN_RPC_OK;
	}
	if (!m->code[0]) {
		apart_stop(m, "it is gone into an estate of its own, and has no address to be found at: its code, by visit-code "
		              "there, lets you in");
		return FZN_RPC_OK;
	}
	fzn_rpc_visit_t visits[64];
	size_t n = 0;
	if ((rc = fzn_rpc_visits(here, visits, 64, &n)) != FZN_RPC_OK) return rc;
	for (size_t i = 0; i < n && i < 64; i++) {
		if (strcmp(visits[i].host, m->key) != 0) continue;
		if (visits[i].state == FZN_RPC_VISIT_IN) {
			(void)fzn_rpc_visited_name(here, m->key, m->name);
			m->at = FZN_RPC_APART_IN;
			return FZN_RPC_OK;
		}
		if (visits[i].state == FZN_RPC_VISIT_ASKING) return FZN_RPC_OK;
	}
	/* NOT YET UP, or not yet told of this person: asked again until it is. */
	(void)fzn_rpc_visit(here, m->code, NULL, NULL, key);
	here->error[0] = '\0';
	here->error_code = 0;
	return FZN_RPC_OK;
}

int fzn_rpc_apart_go(fzn_rpc_t *there, fzn_rpc_apart_move_t *m, const char *code) {
	if (!there || !m || m->at != FZN_RPC_APART_READY) return FZN_RPC_ERR_MALFORMED;
	const int rc = fzn_rpc_apart_leave(there, code, m->key, m->code);
	if (rc != FZN_RPC_OK) {
		apart_stop(m, there->error);
		return rc;
	}
	m->beside = code != NULL;
	m->known = 0;
	m->at = FZN_RPC_APART_GOING;
	m->next_ms = apart_ms() + 2000;
	return FZN_RPC_OK;
}

int fzn_rpc_apart_forget(fzn_rpc_t *here, const char *was) {
	static fzn_rpc_roots_t roots;
	fzn_rpc_host_revoke_resp_t voted;
	uint8_t key[32];
	char hex[65];
	int rc;
	if (!was || !apart_hex(was, strlen(was), hex) || fzn_hex_decode(hex, key, sizeof key) != 0) return encode_failed(here);
	if ((rc = fzn_rpc_roots(here, &roots)) != FZN_RPC_OK) return rc;
	for (size_t i = 0; i < roots.count; i++)
		if (strcmp(roots.root[i].key, hex) == 0 && (rc = fzn_rpc_root_change(here, 0, hex, 64)) != FZN_RPC_OK) return rc;
	return fzn_rpc_host_revoke(here, key, &voted);
}

int fzn_rpc_login_authorities(fzn_rpc_t *c, const char *audience, fzn_rpc_login_authority_t *rows, size_t cap,
                              size_t *count) {
	static const char *const HOW[] = { "here", "answers", "away", "unmet", "waiting" };
	char arg[64];
	const char *rest = NULL;
	size_t rest_len = 0;
	*count = 0;
	if (!login_audience_ok(c, audience)) return FZN_RPC_ERR_MALFORMED;
	{
		int text = 0;
		const int brc = authorities_binary(c, audience, rows, cap, count, &text);
		if (!text)
			return brc != FZN_RPC_OK || *count <= cap ? brc
			                                          : fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "more authorities than room for them");
	}
	const int n = snprintf(arg, sizeof arg, "login-authority %s", audience);
	if (n < 0 || (size_t)n >= sizeof arg) return encode_failed(c);
	const int rc = fzn_rpc_node(c, "list", arg, (size_t)n, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	const char *at = memchr(rest, ' ', rest_len), *const end = rest + rest_len;
	/* EVERY ONE COUNTED, the first `cap` written (sec 1825). */
	while (at && at < end) {
		const char *word = at + 1, *stop = memchr(word, ' ', (size_t)(end - word));
		if (!stop) stop = end;
		const size_t len = (size_t)(stop - word);
		fzn_rpc_login_authority_t one, *const row = *count < cap ? &rows[*count] : &one;
		char hex[65];
		if (len < 66 || word[64] != ',') return unreadable(c);
		memcpy(hex, word, 64);
		hex[64] = '\0';
		row->how = 0;
		for (int i = 0; i < 5; i++)
			if (strlen(HOW[i]) == len - 65 && !memcmp(HOW[i], word + 65, len - 65)) row->how = i + 1;
		if (!row->how || fzn_hex_decode(hex, row->host, sizeof row->host) != 0) return unreadable(c);
		(*count)++;
		at = stop < end ? stop : NULL;
	}
	return *count > cap ? fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "more authorities than room for them") : FZN_RPC_OK;
}

int fzn_rpc_login_grant(fzn_rpc_t *c, const char *audience, const uint8_t key[32], int may_answer) {
	char hex[65], arg[160];
	if (!login_audience_ok(c, audience)) return FZN_RPC_ERR_MALFORMED;
	{
		int text = 0;
		const int brc = grant_binary(c, audience, key, may_answer, &text);
		if (!text) return brc;
	}
	fzn_hex_encode(key, 32, hex);
	return node_ack(c, "grant", arg,
	                snprintf(arg, sizeof arg, "%s %s %s", may_answer ? "auth" : "login", audience, hex));
}

int fzn_rpc_login_ask(fzn_rpc_t *c, const char *audience, const char *principal,
                      const char *password, int *admit, char *why, size_t why_cap) {
	char p[3 * FZN_RPC_LOGIN_PRINCIPAL_MAX + 1], w[3 * 128 + 1], arg[FZN_REQUEST_MAX];
	const char *rest = NULL;
	size_t rest_len = 0;
	*admit = 0;
	if (why && why_cap) why[0] = '\0';
	if (!login_audience_ok(c, audience)) return FZN_RPC_ERR_MALFORMED;
	{
		int text = 0;
		const int brc = login_ask_binary(c, audience, principal, password, admit, why, why_cap, &text);
		if (!text) return brc;
	}
	const size_t p_len = node_escape(principal, strlen(principal), p, sizeof p);
	const size_t w_len = node_escape(password, strlen(password), w, sizeof w);
	if (!p_len || !w_len) return encode_failed(c);
	const int arg_len = snprintf(arg, sizeof arg, "login %s password %.*s %.*s", audience, (int)p_len,
	                             p, (int)w_len, w);
	memset(w, 0, sizeof w);
	if (arg_len < 0 || (size_t)arg_len >= sizeof arg) return encode_failed(c);
	const int rc = fzn_rpc_node(c, "ask", arg, (size_t)arg_len, &rest, &rest_len);
	memset(arg, 0, sizeof arg);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len >= 6 && !memcmp(rest, "admit ", 6)) {
		*admit = 1;
		return FZN_RPC_OK;
	}
	if (rest_len > 5 && !memcmp(rest, "busy ", 5)) {
		unsigned long seconds = 0;
		for (size_t i = 5; i < rest_len && i < 11 && rest[i] >= '0' && rest[i] <= '9'; i++)
			seconds = seconds * 10 + (unsigned long)(rest[i] - '0');
		if (!seconds) return unreadable(c);
		*admit = -1;
		if (why && why_cap) snprintf(why, why_cap, "too many logins at once, ask again in %lu s", seconds);
		return FZN_RPC_OK;
	}
	if (rest_len < 7 || memcmp(rest, "refuse ", 7) != 0) return unreadable(c);
	const char *end = memchr(rest + 7, ' ', rest_len - 7);
	const size_t raw = end ? (size_t)(end - rest - 7) : rest_len - 7;
	size_t got = 0;
	if (why && why_cap > 1 && !(raw == 1 && rest[7] == '-') &&
	    fzn_unescape((const uint8_t *)rest + 7, raw, (uint8_t *)why, why_cap - 1, &got))
		why[got] = '\0';
	return FZN_RPC_OK;
}

/* ---- hostup and alarms, fuzznet secs 1815 and 1817 ---------------------- */

static int hostup_add_text(fzn_rpc_t *c, const char *target, const char *tag, uint64_t seconds,
                       uint64_t at_s, uint64_t every_s) {
	char arg[FZN_REQUEST_MAX];
	int n;
	if (!target || !tag || !seconds) return encode_failed(c);
	n = snprintf(arg, sizeof arg, "hostup %s %s %llu", target, tag, (unsigned long long)seconds);
	if (n > 0 && at_s && (size_t)n < sizeof arg)
		n += snprintf(arg + n, sizeof arg - (size_t)n, " at=%llu", (unsigned long long)at_s);
	if (n > 0 && every_s && (size_t)n < sizeof arg)
		n += snprintf(arg + n, sizeof arg - (size_t)n, " every=%llu", (unsigned long long)every_s);
	if (n < 0 || (size_t)n >= sizeof arg) return encode_failed(c);
	return node_ack(c, "add", arg, n);
}

static int hostup_remove_text(fzn_rpc_t *c, const char *target, const char *tag, const char *holder) {
	char arg[FZN_REQUEST_MAX];
	const int n = snprintf(arg, sizeof arg, "hostup %s %s%s%s", target ? target : "", tag ? tag : "",
	                       holder ? " " : "", holder ? holder : "");
	if (!target || !tag || n < 0 || (size_t)n >= sizeof arg) return encode_failed(c);
	return node_ack(c, "remove", arg, n);
}

static int hostup_switch_text(fzn_rpc_t *c, const char *target, int on, size_t *held) {
	char arg[FZN_REQUEST_MAX];
	const char *rest = NULL;
	size_t rest_len = 0, at = 0, n_held = 0;
	const int n = snprintf(arg, sizeof arg, "hostup %s %s", target ? target : "", on ? "on" : "off");
	if (held) *held = 0;
	if (!target || n < 0 || (size_t)n >= sizeof arg) return encode_failed(c);
	const int rc = fzn_rpc_node(c, "set", arg, (size_t)n, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	/* `held N` where holds keep it up; nothing else said. */
	if (rest && rest_len > 5 && memcmp(rest, "held ", 5) == 0) {
		at = 5;
		if (!node_number(rest, rest_len, &at, &n_held)) return unreadable(c);
		if (held) *held = n_held;
	}
	return FZN_RPC_OK;
}

/* `get hostup TARGET`: `held UNTIL COUNT HEARD` or `idle NEXT HEARD`. */
static int hostup_get_text(fzn_rpc_t *c, const char *target, fzn_rpc_hostup_state_t *out) {
	char arg[FZN_REQUEST_MAX];
	const char *rest = NULL, *p, *end, *w;
	size_t rest_len = 0, w_len;
	uint64_t v = 0;
	const int n = snprintf(arg, sizeof arg, "hostup %s", target ? target : "");
	memset(out, 0, sizeof *out);
	if (!target || n < 0 || (size_t)n >= sizeof arg) return encode_failed(c);
	const int rc = fzn_rpc_node(c, "get", arg, (size_t)n, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	p = rest;
	end = rest + rest_len;
	if (!node_word(&p, end, &w, &w_len)) return unreadable(c);
	out->held = w_len == 4 && memcmp(w, "held", 4) == 0;
	if (!out->held && !(w_len == 4 && memcmp(w, "idle", 4) == 0)) return unreadable(c);
	if (!node_word(&p, end, &w, &w_len) || !node_u64_or_dash(w, w_len, &v)) return unreadable(c);
	if (out->held) {
		out->until_s = v;
		if (!node_word(&p, end, &w, &w_len) || !node_u64(w, w_len, &v)) return unreadable(c);
		out->count = (size_t)v;
	} else {
		out->next_s = v;
	}
	if (!node_word(&p, end, &w, &w_len)) return unreadable(c);
	out->heard_known = !(w_len == 1 && *w == '-');
	if (out->heard_known && !node_u64(w, w_len, &out->heard_s)) return unreadable(c);
	return FZN_RPC_OK;
}

/* A ROW'S COMMA FIELDS: up to `max`, the last taking the rest. */
static size_t comma_fields(const char *w, size_t n, const char **f, size_t *f_len, size_t max) {
	size_t k = 0, from = 0, i;
	for (i = 0; i <= n && k < max; i++)
		if (i == n || (w[i] == ',' && k + 1 < max)) {
			f[k] = w + from;
			f_len[k++] = i - from;
			from = i + 1;
		}
	return k;
}

static void copy_field(char *out, size_t cap, const char *f, size_t n) {
	if (n >= cap) n = cap - 1;
	memcpy(out, f, n);
	out[n] = '\0';
}

/* `list hostup FROM` and `list alarm FROM`, a page at a time, each row to `row`. */
static int list_paged(fzn_rpc_t *c, const char *subject, int (*row)(fzn_rpc_t *c, void *ctx, const char *w,
                                                                     size_t n),
                      void *ctx) {
	uint64_t from = 0;
	for (;;) {
		char arg[64];
		const char *rest = NULL, *p, *end, *w;
		size_t rest_len = 0, w_len;
		uint64_t at = 0, shown = 0, more = 0;
		const int n = snprintf(arg, sizeof arg, "%s %llu", subject, (unsigned long long)from);
		const int rc = fzn_rpc_node(c, "list", arg, (size_t)n, &rest, &rest_len);
		if (rc != FZN_RPC_OK) return rc;
		p = rest;
		end = rest + rest_len;
		if (!node_word(&p, end, &w, &w_len) || !node_u64(w, w_len, &at) || !node_word(&p, end, &w, &w_len)
		    || !node_u64(w, w_len, &shown) || !node_word(&p, end, &w, &w_len) || !node_u64(w, w_len, &more))
			return unreadable(c);
		for (uint64_t i = 0; i < shown; i++) {
			if (!node_word(&p, end, &w, &w_len)) return unreadable(c);
			const int r = row(c, ctx, w, w_len);
			if (r != FZN_RPC_OK) return r;
		}
		if (!more || !shown) return FZN_RPC_OK;
		from = at + shown;
	}
}

struct hostup_each {
	void (*each)(void *ctx, const fzn_rpc_hostup_hold_t *h);
	void *ctx;
};

static int hostup_row(fzn_rpc_t *c, void *ctx, const char *w, size_t n) {
	struct hostup_each *e = ctx;
	const char *f[7];
	size_t fl[7];
	fzn_rpc_hostup_hold_t h;
	memset(&h, 0, sizeof h);
	if (comma_fields(w, n, f, fl, 7) != 7 || fl[0] != 16 || fl[1] != 16 || !node_u64(f[3], fl[3], &h.from_s)
	    || !node_u64(f[4], fl[4], &h.for_s) || !node_u64(f[5], fl[5], &h.every_s)
	    || !node_u64(f[6], fl[6], &h.until_s))
		return unreadable(c);
	copy_field(h.target, sizeof h.target, f[0], fl[0]);
	copy_field(h.holder, sizeof h.holder, f[1], fl[1]);
	copy_field(h.tag, sizeof h.tag, f[2], fl[2]);
	e->each(e->ctx, &h);
	return FZN_RPC_OK;
}

int fzn_rpc_hostup_list(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_hostup_hold_t *h), void *ctx) {
	struct hostup_each e = { each, ctx };
	if (!each) return encode_failed(c);
	{
		static const uint8_t req[] = { FZN_CMD_MACHINES, FZN_MACHINES_LOCAL_OP_HOSTUPS };
		struct hostup_read r = { each, ctx };
		int text = 0;
		const int brc = machines_binary(c, req, sizeof req, hostup_row_read, &r, &text);
		if (!text) return brc;
	}
	return list_paged(c, "hostup", hostup_row, &e);
}

/* ---- another of this user's machines, fuzznet sec 1834 -------------------- */

static int at_answer(void *ctx, const char *verb, const char *arg, size_t arg_len, uint8_t *reply,
                     size_t reply_cap, size_t *reply_len) {
	fzn_rpc_at_t *at = ctx;
	char line[FZN_REQUEST_MAX];
	const char *rest = NULL;
	size_t rest_len = 0, len = 0;
	/* ONE OF ITS PROCEDURES is called there by name, as that machine judges
	 * calls, and not run as a line, which takes none (sec 1840). */
	const char *space = !strcmp(verb, "rrpc") && arg ? memchr(arg, ' ', arg_len) : NULL;
	const size_t name_len = !strcmp(verb, "rrpc") && arg ? (space ? (size_t)(space - arg) : arg_len) : 0;
	const int n = name_len ? snprintf(line, sizeof line, "%.*s at %s%.*s", (int)name_len, arg, at->host,
	                                  (int)(arg_len - name_len), arg + name_len)
	                       : snprintf(line, sizeof line, "line at %s %s%s%.*s", at->host, verb, arg_len ? " " : "",
	                                  (int)arg_len, arg ? arg : "");
	if (n < 0 || (size_t)n >= sizeof line) return FZN_RPC_ERR_MALFORMED;
	const int rc = fzn_rpc_node(at->through, "rrpc", line, (size_t)n, &rest, &rest_len);
	if (rc != FZN_RPC_OK) {
		/* THIS MACHINE'S NODE ANSWERED and could not reach the other, or was
		 * refused: its words, as a reply, so the caller reads why. */
		if (!at->through->answered) return rc;
		const int w = snprintf((char *)reply, reply_cap, "%s %s",
		                       rc == FZN_RPC_ERR_NOT_AUTHORIZED ? "denied" : "error", at->through->error);
		*reply_len = w < 0 ? 0 : (size_t)w < reply_cap ? (size_t)w : reply_cap - 1u;
		return FZN_RPC_OK;
	}
	/* A PROCEDURE'S ANSWER as a local call's is: `ok` and the answer escaped. */
	if (name_len) {
		const int w = snprintf((char *)reply, reply_cap, "ok %.*s", (int)rest_len, rest ? rest : "");
		if (w < 0 || (size_t)w >= reply_cap) return FZN_RPC_ERR_MALFORMED;
		*reply_len = (size_t)w;
		return FZN_RPC_OK;
	}
	if (!rest || !fzn_unescape((const uint8_t *)rest, rest_len, reply, reply_cap, &len)) return FZN_RPC_ERR_MALFORMED;
	while (len && (reply[len - 1u] == '\n' || reply[len - 1u] == '\r')) len--;
	*reply_len = len;
	return FZN_RPC_OK;
}

int fzn_rpc_init_at(fzn_rpc_t *c, fzn_rpc_at_t *at, fzn_rpc_t *through, const char *host) {
	if (!c || !at || !through || c == through || !host || strlen(host) != 64
	    || strspn(host, "0123456789abcdef") != 64)
		return FZN_RPC_ERR_MALFORMED;
	fzn_rpc_init(c);
	at->through = through;
	memcpy(at->host, host, sizeof at->host);
	c->answer = at_answer;
	c->answer_ctx = at;
	c->log = through->log;
	c->log_ctx = through->log_ctx;
	return FZN_RPC_OK;
}

/* ---- a device lost or stolen, fuzznet sec 1831 --------------------------- */

/* `MARKED LEFT REMOVALS ROOTS acting|-`. */
static int lost_told(fzn_rpc_t *c, const char *verb, const char *arg, int n, fzn_rpc_lost_told_t *told) {
	const char *rest = NULL;
	size_t rest_len = 0, at = 0;
	fzn_rpc_lost_told_t t;
	memset(&t, 0, sizeof t);
	const int rc = fzn_rpc_node(c, verb, arg, (size_t)n, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (!rest || !node_number(rest, rest_len, &at, &t.marked) || !node_number(rest, rest_len, &at, &t.left)
	    || !node_number(rest, rest_len, &at, &t.removals) || !node_number(rest, rest_len, &at, &t.roots))
		return unreadable(c);
	while (at < rest_len && rest[at] == ' ') at++;
	t.acting = rest_len - at == 6 && memcmp(rest + at, "acting", 6) == 0;
	if (told) *told = t;
	return FZN_RPC_OK;
}

static int lost_key(const char *key) {
	return key && strlen(key) == 64 && strspn(key, "0123456789abcdef") == 64;
}

int fzn_rpc_lost_mark(fzn_rpc_t *c, const char *key, uint64_t since_s, int keep_nothing,
                      fzn_rpc_lost_told_t *told) {
	char arg[160];
	int n;
	if (!lost_key(key)) return encode_failed(c);
	{
		int text = 0;
		const int brc = lost_binary(c, 0, key, since_s, keep_nothing, told, &text);
		if (!text) return brc;
	}
	if (keep_nothing) n = snprintf(arg, sizeof arg, "lost machine %s none", key);
	else if (since_s) n = snprintf(arg, sizeof arg, "lost machine %s since=%llu", key, (unsigned long long)since_s);
	else n = snprintf(arg, sizeof arg, "lost machine %s", key);
	return lost_told(c, "add", arg, n, told);
}

int fzn_rpc_lost_found(fzn_rpc_t *c, const char *key, fzn_rpc_lost_told_t *told) {
	char arg[160];
	if (!lost_key(key)) return encode_failed(c);
	{
		int text = 0;
		const int brc = lost_binary(c, 1, key, 0, 0, told, &text);
		if (!text) return brc;
	}
	return lost_told(c, "remove", arg, snprintf(arg, sizeof arg, "lost machine %s", key), told);
}

struct lost_each {
	void (*each)(void *ctx, const fzn_rpc_lost_t *l);
	void *ctx;
};

static int lost_row(fzn_rpc_t *c, void *ctx, const char *w, size_t n) {
	struct lost_each *e = ctx;
	const char *f[3];
	size_t fl[3];
	fzn_rpc_lost_t l;
	memset(&l, 0, sizeof l);
	if (comma_fields(w, n, f, fl, 3) != 3 || fl[0] != 64 || !node_u64(f[1], fl[1], &l.at_s)
	    || (fl[2] != 4 && fl[2] != 64))
		return unreadable(c);
	copy_field(l.key, sizeof l.key, f[0], fl[0]);
	l.keeps_nothing = fl[2] == 4;
	e->each(e->ctx, &l);
	return FZN_RPC_OK;
}

int fzn_rpc_lost_list(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_lost_t *l), void *ctx) {
	struct lost_each e = { each, ctx };
	if (!each) return encode_failed(c);
	{
		static const uint8_t req[] = { FZN_CMD_MACHINES, FZN_MACHINES_LOCAL_OP_LOSTS };
		struct lost_read r = { each, ctx };
		int text = 0;
		const int brc = machines_binary(c, req, sizeof req, lost_row_read, &r, &text);
		if (!text) return brc;
	}
	return list_paged(c, "lost", lost_row, &e);
}

struct alarm_each {
	void (*each)(void *ctx, const fzn_rpc_alarm_t *a);
	void *ctx;
};

static int alarm_row(fzn_rpc_t *c, void *ctx, const char *w, size_t n) {
	struct alarm_each *e = ctx;
	const char *f[6];
	size_t fl[6], len = 0;
	uint64_t seen = 0;
	fzn_rpc_alarm_t a;
	memset(&a, 0, sizeof a);
	if (comma_fields(w, n, f, fl, 6) != 6 || fl[0] != 16 || !fl[1] || !node_u64(f[3], fl[3], &a.since_s)
	    || !node_u64(f[4], fl[4], &seen)
	    || !fzn_unescape((const uint8_t *)f[5], fl[5], (uint8_t *)a.text, sizeof a.text - 1, &len))
		return unreadable(c);
	a.text[len] = '\0';
	a.seen = seen != 0;
	copy_field(a.host, sizeof a.host, f[0], fl[0]);
	copy_field(a.subject, sizeof a.subject, f[1], fl[1]);
	copy_field(a.level, sizeof a.level, f[2], fl[2]);
	e->each(e->ctx, &a);
	return FZN_RPC_OK;
}

int fzn_rpc_alarm_list(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_alarm_t *a), void *ctx) {
	struct alarm_each e = { each, ctx };
	if (!each) return encode_failed(c);
	{
		static const uint8_t req[] = { FZN_CMD_MACHINES, FZN_MACHINES_LOCAL_OP_ALARMS };
		struct alarm_read r = { each, ctx };
		int text = 0;
		const int brc = machines_binary(c, req, sizeof req, alarm_row_read, &r, &text);
		if (!text) return brc;
	}
	return list_paged(c, "alarm", alarm_row, &e);
}

static int alarm_seen_text(fzn_rpc_t *c, const char *host, const char *subject) {
	char arg[FZN_REQUEST_MAX];
	const int n = snprintf(arg, sizeof arg, "alarm %s %s seen", host ? host : "", subject ? subject : "");
	if (!host || !subject || n < 0 || (size_t)n >= sizeof arg) return encode_failed(c);
	return node_ack(c, "set", arg, n);
}

static int alarm_raise_text(fzn_rpc_t *c, const char *subject, const char *level, const char *text) {
	char arg[FZN_REQUEST_MAX];
	const int n = snprintf(arg, sizeof arg, "alarm %s %s %s", subject ? subject : "", level ? level : "",
	                       text ? text : "");
	if (!subject || !level || !text || strchr(text, '\n') || n < 0 || (size_t)n >= sizeof arg)
		return encode_failed(c);
	return node_ack(c, "add", arg, n);
}

static int alarm_clear_text(fzn_rpc_t *c, const char *subject) {
	char arg[FZN_REQUEST_MAX];
	const int n = snprintf(arg, sizeof arg, "alarm %s", subject ? subject : "");
	if (!subject || n < 0 || (size_t)n >= sizeof arg) return encode_failed(c);
	return node_ack(c, "remove", arg, n);
}

/* ---- named files, fuzznet sec 1821 -------------------------------------- */

static int named_add_text(fzn_rpc_t *c, const char *name, const char *path, char sha256[65], uint64_t *length) {
	char arg[FZN_REQUEST_MAX];
	const char *rest = NULL, *p, *end, *w;
	size_t rest_len = 0, w_len;
	const int n = snprintf(arg, sizeof arg, "named %s %s", name ? name : "", path ? path : "");
	if (!name || !path || path[0] != '/' || n < 0 || (size_t)n >= sizeof arg) return encode_failed(c);
	const int rc = fzn_rpc_node(c, "add", arg, (size_t)n, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	p = rest;
	end = rest + rest_len;
	if (!node_word(&p, end, &w, &w_len) || w_len != 64) return unreadable(c);
	if (sha256) {
		memcpy(sha256, w, 64);
		sha256[64] = '\0';
	}
	if (!node_word(&p, end, &w, &w_len) || !node_u64(w, w_len, length ? length : &(uint64_t){ 0 }))
		return unreadable(c);
	return FZN_RPC_OK;
}

static int named_remove_text(fzn_rpc_t *c, const char *name) {
	char arg[FZN_REQUEST_MAX];
	const int n = snprintf(arg, sizeof arg, "named %s", name ? name : "");
	if (!name || n < 0 || (size_t)n >= sizeof arg) return encode_failed(c);
	return node_ack(c, "remove", arg, n);
}

struct named_each {
	void (*each)(void *ctx, const fzn_rpc_named_t *n);
	void *ctx;
};

static int named_row(fzn_rpc_t *c, void *ctx, const char *w, size_t n) {
	struct named_each *e = ctx;
	const char *f[6];
	size_t fl[6];
	fzn_rpc_named_t x;
	memset(&x, 0, sizeof x);
	if (comma_fields(w, n, f, fl, 6) != 6 || !fl[0] || fl[1] != 64 || fl[3] != 16 || !node_u64(f[2], fl[2], &x.length)
	    || !node_u64(f[4], fl[4], &x.at_s))
		return unreadable(c);
	copy_field(x.name, sizeof x.name, f[0], fl[0]);
	copy_field(x.sha256, sizeof x.sha256, f[1], fl[1]);
	copy_field(x.by, sizeof x.by, f[3], fl[3]);
	copy_field(x.here, sizeof x.here, f[5], fl[5]);
	e->each(e->ctx, &x);
	return FZN_RPC_OK;
}

/* ONE NAMED FILE IN BINARY, sec 2019, as named_row reads the verb's. */
static int named_row_read(void *ctx, unsigned op, situ_view_t v) {
	struct named_each *e = ctx;
	fzn_rpc_named_t x;
	situ_view_t b;
	if (op != FZN_MACHINES_LOCAL_OP_NAMED_ROW || fzn_machines_local_message_body_named_row_view(v, &b) != SITU_OK)
		return 0;
	memset(&x, 0, sizeof x);
	machines_copy(x.name, sizeof x.name, fzn_machines_local_named_row_name_ptr(b), fzn_machines_local_named_row_name_len(b));
	fzn_hex_encode(fzn_machines_local_named_row_sha256_ptr(b), 32, x.sha256);
	x.length = fzn_machines_local_named_row_length_get(b);
	machines_copy(x.by, sizeof x.by, fzn_machines_local_named_row_by_ptr(b), 16);
	x.at_s = fzn_machines_local_named_row_at_get(b);
	/* NOT WANTED HERE reads `-`, as the verb's row says it. */
	if (fzn_machines_local_named_row_here_len(b))
		machines_copy(x.here, sizeof x.here, fzn_machines_local_named_row_here_ptr(b), fzn_machines_local_named_row_here_len(b));
	else
		snprintf(x.here, sizeof x.here, "-");
	e->each(e->ctx, &x);
	return 1;
}

int fzn_rpc_named_list(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_named_t *n), void *ctx) {
	struct named_each e = { each, ctx };
	if (!each) return encode_failed(c);
	{
		static const uint8_t req[] = { FZN_CMD_MACHINES, FZN_MACHINES_LOCAL_OP_NAMEDS };
		int text = 0;
		const int brc = machines_binary(c, req, sizeof req, named_row_read, &e, &text);
		if (!text) return brc;
	}
	return list_paged(c, "named", named_row, &e);
}

/* ---- this machine's own in binary, fuzznet sec 1956 ----------------------- */

/* HOSTUP, ALARMS, NAMED FILES, THE SPARE, THE HALT, THE SECRET, WHO IS IN
 * CHARGE AND WHAT CHANGED IN IT: each call asks in binary first -- the
 * members category's 210 to 239, node/members_local.situ -- and in its
 * verb's words where the node reads none (one from before), or where it
 * asks this user's client to, as it does another user's. Rows, then a
 * STATUS; the rows each call reads are its own. */
struct machine_answer {
	void (*row)(struct machine_answer *a, unsigned op, situ_view_t msg);
	void *out;
	size_t got;
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void machine_each(void *ctx, const uint8_t *msg, size_t len) {
	struct machine_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || !a->row || len > UINT32_MAX || fzn_members_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_members_local_message_validate(v) != SITU_OK) {
		a->bad = 1;
		return;
	}
	a->row(a, fzn_members_local_message_op_get(v), v);
}

/* ASKED IN BINARY: FZN_RPC_OK, or the refusal in the node's words, as the
 * text reply maps them; `*text` set where the verb is to be asked instead. */
static int machine_binary(fzn_rpc_t *c, const uint8_t *req, size_t req_len, struct machine_answer *a, int *text) {
	*text = 0;
	if (!req_len) return encode_failed(c);
	const int rc = fzn_rpc_binary(c, req, req_len, machine_each, a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a->bad || !a->status_seen) return unreadable(c); /* the answer cut short */
	if (a->code != FZN_STATUS_OK)
		return fail(c, a->code == FZN_STATUS_DENIED        ? FZN_RPC_ERR_NOT_AUTHORIZED
		               : a->code == FZN_STATUS_UNSUPPORTED ? FZN_RPC_ERR_UNKNOWN_MSG_TYPE
		                                                   : FZN_RPC_ERR_STORAGE_IO,
		            a->why[0] ? a->why : "the node refused it");
	return FZN_RPC_OK;
}

/* A REQUEST: its body built as TYPE, then framed as the op NAME; its length,
 * 0 where a field would not fit the schema. */
static uint8_t machine_req_body[FZN_LOCAL_BINARY_MAX];
#define MACHINE_REQ(req, name, type, ...)                                                                    \
	machine_frame(req, sizeof(req),                                                                      \
	              fzn_members_local_##type##_build(machine_req_body, (uint32_t)sizeof(machine_req_body), \
	                                               __VA_ARGS__, &machine_req_len),                       \
	              FZN_MEMBERS_LOCAL_OP_##name)
static uint32_t machine_req_len;

static size_t machine_frame(uint8_t *req, size_t cap, situ_err_t built, unsigned op) {
	if (built != SITU_OK || cap < 2u + (size_t)machine_req_len) return 0;
	req[0] = FZN_CMD_MEMBERS;
	req[1] = (uint8_t)op;
	memcpy(req + 2, machine_req_body, machine_req_len);
	fzn_wipe(machine_req_body, machine_req_len);
	return 2u + (size_t)machine_req_len;
}

/* AN ACT ANSWERED BY A STATUS ALONE: `FIRST` the binary's rc, the text's otherwise. */
#define MACHINE_ACT(req_len, req, textcall)                                    \
	do {                                                                   \
		struct machine_answer a;                                       \
		int as_text = 0;                                                  \
		memset(&a, 0, sizeof a);                                       \
		const int brc = machine_binary(c, req, req_len, &a, &as_text);    \
		fzn_wipe(req, sizeof(req));                                    \
		if (!as_text) return brc;                                         \
		return textcall;                                               \
	} while (0)

static size_t machine_str(const char *s) { return s ? strlen(s) : 0; }

int fzn_rpc_hostup_add(fzn_rpc_t *c, const char *target, const char *tag, uint64_t seconds,
                       uint64_t at_s, uint64_t every_s) {
	uint8_t req[2 + 1 + 64 + 2 + 256 + 24];
	if (!target || !tag || !seconds) return encode_failed(c);
	const size_t n = MACHINE_REQ(req, HOSTUP_ADD, hostup_add_ask, (const uint8_t *)target, (uint32_t)strlen(target),
	                             (const uint8_t *)tag, (uint32_t)strlen(tag), seconds, at_s, every_s);
	if (!n) return hostup_add_text(c, target, tag, seconds, at_s, every_s);
	MACHINE_ACT(n, req, hostup_add_text(c, target, tag, seconds, at_s, every_s));
}

int fzn_rpc_hostup_remove(fzn_rpc_t *c, const char *target, const char *tag, const char *holder) {
	uint8_t req[2 + 1 + 64 + 2 + 256 + 1 + 16];
	if (!target || !tag) return encode_failed(c);
	const size_t n = MACHINE_REQ(req, HOSTUP_REMOVE, hostup_remove_ask, (const uint8_t *)target, (uint32_t)strlen(target),
	                             (const uint8_t *)tag, (uint32_t)strlen(tag), (const uint8_t *)(holder ? holder : ""),
	                             (uint32_t)machine_str(holder));
	if (!n) return hostup_remove_text(c, target, tag, holder);
	MACHINE_ACT(n, req, hostup_remove_text(c, target, tag, holder));
}

static void hostup_held_of(struct machine_answer *a, unsigned op, situ_view_t v) {
	situ_view_t b;
	if (op != FZN_MEMBERS_LOCAL_OP_HOSTUP_HELD_ROW || a->got || fzn_members_local_message_body_hostup_held_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	*(size_t *)a->out = fzn_members_local_hostup_held_row_held_get(b);
	a->got = 1;
}

int fzn_rpc_hostup_switch(fzn_rpc_t *c, const char *target, int on, size_t *held) {
	uint8_t req[2 + 1 + 64 + 1];
	struct machine_answer a;
	size_t got = 0;
	int text = 0;
	if (held) *held = 0;
	if (!target) return encode_failed(c);
	const size_t n = MACHINE_REQ(req, HOSTUP_SWITCH, hostup_switch_ask, (const uint8_t *)target, (uint32_t)strlen(target),
	                             (uint8_t)(on ? 1 : 0));
	if (!n) return hostup_switch_text(c, target, on, held);
	memset(&a, 0, sizeof a);
	a.row = hostup_held_of;
	a.out = &got;
	const int rc = machine_binary(c, req, n, &a, &text);
	if (text) return hostup_switch_text(c, target, on, held);
	if (rc == FZN_RPC_OK && held) *held = got;
	return rc;
}

static void hostup_state_of(struct machine_answer *a, unsigned op, situ_view_t v) {
	fzn_rpc_hostup_state_t *out = a->out;
	situ_view_t b;
	if (op != FZN_MEMBERS_LOCAL_OP_HOSTUP_STATE_ROW || a->got || fzn_members_local_message_body_hostup_state_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	out->held = fzn_members_local_hostup_state_row_held_get(b);
	out->until_s = fzn_members_local_hostup_state_row_until_s_get(b);
	out->count = (size_t)fzn_members_local_hostup_state_row_count_get(b);
	out->next_s = fzn_members_local_hostup_state_row_next_s_get(b);
	out->heard_known = fzn_members_local_hostup_state_row_heard_known_get(b);
	out->heard_s = fzn_members_local_hostup_state_row_heard_s_get(b);
	a->got = 1;
}

int fzn_rpc_hostup_get(fzn_rpc_t *c, const char *target, fzn_rpc_hostup_state_t *out) {
	uint8_t req[2 + 1 + 64];
	struct machine_answer a;
	int text = 0;
	memset(out, 0, sizeof *out);
	if (!target) return encode_failed(c);
	const size_t n = MACHINE_REQ(req, HOSTUP_GET, hostup_target_ask, (const uint8_t *)target, (uint32_t)strlen(target));
	if (!n) return hostup_get_text(c, target, out);
	memset(&a, 0, sizeof a);
	a.row = hostup_state_of;
	a.out = out;
	const int rc = machine_binary(c, req, n, &a, &text);
	if (text) {
		memset(out, 0, sizeof *out);
		return hostup_get_text(c, target, out);
	}
	if (rc == FZN_RPC_OK && !a.got) return unreadable(c);
	return rc;
}

int fzn_rpc_alarm_seen(fzn_rpc_t *c, const char *host, const char *subject) {
	uint8_t req[2 + 1 + 64 + 2 + 256];
	if (!host || !subject) return encode_failed(c);
	const size_t n = MACHINE_REQ(req, ALARM_SEEN, alarm_seen_ask, (const uint8_t *)host, (uint32_t)strlen(host),
	                             (const uint8_t *)subject, (uint32_t)strlen(subject));
	if (!n) return alarm_seen_text(c, host, subject);
	MACHINE_ACT(n, req, alarm_seen_text(c, host, subject));
}

int fzn_rpc_alarm_raise(fzn_rpc_t *c, const char *subject, const char *level, const char *text) {
	uint8_t req[2 + 2 + 256 + 1 + 16 + 2 + 256];
	if (!subject || !level || !text || strchr(text, '\n')) return encode_failed(c);
	const size_t n = MACHINE_REQ(req, ALARM_RAISE, alarm_raise_ask, (const uint8_t *)subject, (uint32_t)strlen(subject),
	                             (const uint8_t *)level, (uint32_t)strlen(level), (const uint8_t *)text,
	                             (uint32_t)strlen(text));
	if (!n) return alarm_raise_text(c, subject, level, text);
	MACHINE_ACT(n, req, alarm_raise_text(c, subject, level, text));
}

int fzn_rpc_alarm_clear(fzn_rpc_t *c, const char *subject) {
	uint8_t req[2 + 2 + 256];
	if (!subject) return encode_failed(c);
	const size_t n = MACHINE_REQ(req, ALARM_CLEAR, alarm_clear_ask, (const uint8_t *)subject, (uint32_t)strlen(subject));
	if (!n) return alarm_clear_text(c, subject);
	MACHINE_ACT(n, req, alarm_clear_text(c, subject));
}

int fzn_rpc_alarm_put_off(fzn_rpc_t *c, const uint8_t id[32], uint32_t seconds) {
	uint8_t req[2 + 32 + 4];
	const size_t n = MACHINE_REQ(req, ALARM_PUT_OFF, alarm_put_off_ask, id, seconds);
	if (!n) return alarm_put_off_text(c, id, seconds);
	MACHINE_ACT(n, req, alarm_put_off_text(c, id, seconds));
}

struct named_made {
	char *sha256;
	uint64_t *length;
};

static void named_made_of(struct machine_answer *a, unsigned op, situ_view_t v) {
	struct named_made *out = a->out;
	situ_view_t b;
	if (op != FZN_MEMBERS_LOCAL_OP_NAMED_ROW || a->got || fzn_members_local_message_body_named_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (out->sha256) fzn_hex_encode(fzn_members_local_named_row_sha256_ptr(b), 32, out->sha256);
	if (out->length) *out->length = fzn_members_local_named_row_length_get(b);
	a->got = 1;
}

int fzn_rpc_named_add(fzn_rpc_t *c, const char *name, const char *path, char sha256[65], uint64_t *length) {
	uint8_t req[2 + 2 + 256 + 2 + 4095];
	struct named_made made = { sha256, length };
	struct machine_answer a;
	int text = 0;
	if (!name || !path || path[0] != '/') return encode_failed(c);
	const size_t n = MACHINE_REQ(req, NAMED_ADD, named_add_ask, (const uint8_t *)name, (uint32_t)strlen(name),
	                             (const uint8_t *)path, (uint32_t)strlen(path));
	if (!n) return named_add_text(c, name, path, sha256, length);
	memset(&a, 0, sizeof a);
	a.row = named_made_of;
	a.out = &made;
	const int rc = machine_binary(c, req, n, &a, &text);
	if (text) return named_add_text(c, name, path, sha256, length);
	if (rc == FZN_RPC_OK && !a.got) return unreadable(c);
	return rc;
}

int fzn_rpc_named_remove(fzn_rpc_t *c, const char *name) {
	uint8_t req[2 + 2 + 256];
	if (!name) return encode_failed(c);
	const size_t n = MACHINE_REQ(req, NAMED_REMOVE, named_remove_ask, (const uint8_t *)name, (uint32_t)strlen(name));
	if (!n) return named_remove_text(c, name);
	MACHINE_ACT(n, req, named_remove_text(c, name));
}

/* A `machine` ASK: WHAT, its rows to `row`. */
static int machine_what(fzn_rpc_t *c, unsigned what, void (*row)(struct machine_answer *, unsigned, situ_view_t),
                        void *out, struct machine_answer *a, int *text) {
	uint8_t req[3] = { FZN_CMD_MEMBERS, FZN_MEMBERS_LOCAL_OP_MACHINE, (uint8_t)what };
	memset(a, 0, sizeof *a);
	a->row = row;
	a->out = out;
	return machine_binary(c, req, sizeof req, a, text);
}

#define MACHINE_WHAT_ACT(WHAT, textcall)                                                           \
	do {                                                                                       \
		struct machine_answer a;                                                           \
		int as_text = 0;                                                                      \
		const int brc = machine_what(c, FZN_MEMBERS_LOCAL_MACHINE_WHAT_##WHAT, NULL, NULL, &a, &as_text); \
		if (!as_text) return brc;                                                             \
		return textcall;                                                                   \
	} while (0)

struct spare_made {
	char *text, *key;
};

static void spare_made_of(struct machine_answer *a, unsigned op, situ_view_t v) {
	struct spare_made *out = a->out;
	situ_view_t b;
	if (op != FZN_MEMBERS_LOCAL_OP_SPARE_MADE_ROW || a->got || fzn_members_local_message_body_spare_made_row_view(v, &b) != SITU_OK
	    || fzn_members_local_spare_made_row_text_len(b) != FZN_RPC_SPARE_TEXT
	    || memcmp(fzn_members_local_spare_made_row_text_ptr(b), "FZS1:", 5) != 0) {
		a->bad = 1;
		return;
	}
	memcpy(out->text, fzn_members_local_spare_made_row_text_ptr(b), FZN_RPC_SPARE_TEXT);
	out->text[FZN_RPC_SPARE_TEXT] = '\0';
	fzn_hex_encode(fzn_members_local_spare_made_row_key_ptr(b), 32, out->key);
	a->got = 1;
}

int fzn_rpc_spare_make(fzn_rpc_t *c, char *text, size_t cap, char key[65]) {
	struct spare_made made = { text, key };
	struct machine_answer a;
	int tx = 0;
	if (cap) text[0] = '\0';
	key[0] = '\0';
	if (cap <= FZN_RPC_SPARE_TEXT) return encode_failed(c);
	const int rc = machine_what(c, FZN_MEMBERS_LOCAL_MACHINE_WHAT_SPARE_MAKE, spare_made_of, &made, &a, &tx);
	if (tx) return spare_make_text(c, text, cap, key);
	if (rc == FZN_RPC_OK && !a.got) return unreadable(c);
	if (rc != FZN_RPC_OK) {
		text[0] = '\0';
		key[0] = '\0';
	}
	return rc;
}

struct spare_rows {
	fzn_rpc_spare_t *rows;
	size_t cap, count;
};

static void spare_row_of(struct machine_answer *a, unsigned op, situ_view_t v) {
	struct spare_rows *out = a->out;
	situ_view_t b;
	if (op != FZN_MEMBERS_LOCAL_OP_SPARE_ROW || fzn_members_local_message_body_spare_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (out->count < out->cap) {
		fzn_hex_encode(fzn_members_local_spare_row_key_ptr(b), 32, out->rows[out->count].key);
		out->rows[out->count].made_s = fzn_members_local_spare_row_made_s_get(b);
	}
	out->count++;
}

int fzn_rpc_spare_list(fzn_rpc_t *c, fzn_rpc_spare_t *rows, size_t cap, size_t *count) {
	struct spare_rows out = { rows, cap, 0 };
	struct machine_answer a;
	int text = 0;
	*count = 0;
	const int rc = machine_what(c, FZN_MEMBERS_LOCAL_MACHINE_WHAT_SPARE_LIST, spare_row_of, &out, &a, &text);
	if (text) return spare_list_text(c, rows, cap, count);
	if (rc == FZN_RPC_OK) *count = out.count;
	return rc;
}

static void spare_used_of(struct machine_answer *a, unsigned op, situ_view_t v) {
	situ_view_t b;
	if (op != FZN_MEMBERS_LOCAL_OP_SPARE_USED_ROW || a->got || fzn_members_local_message_body_spare_used_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	*(uint64_t *)a->out = fzn_members_local_spare_used_row_seconds_get(b);
	a->got = 1;
}

int fzn_rpc_spare_use(fzn_rpc_t *c, const char *text, size_t text_len, uint64_t *seconds) {
	uint8_t req[2 + 2 + 1024], word[1024];
	struct machine_answer a;
	size_t n = 0;
	int tx = 0;
	*seconds = 0;
	/* ITS SPACES LEFT OUT, as the text verb leaves them. */
	for (size_t i = 0; i < text_len && n < sizeof word; i++)
		if (text[i] != ' ' && text[i] != '\n' && text[i] != '\r' && text[i] != '\t') word[n++] = (uint8_t)text[i];
	const size_t r = n ? MACHINE_REQ(req, SPARE_USE, spare_use_ask, word, (uint32_t)n) : 0;
	fzn_wipe(word, sizeof word);
	if (!r) return spare_use_text(c, text, text_len, seconds);
	memset(&a, 0, sizeof a);
	a.row = spare_used_of;
	a.out = seconds;
	const int rc = machine_binary(c, req, r, &a, &tx);
	fzn_wipe(req, sizeof req);
	if (tx) return spare_use_text(c, text, text_len, seconds);
	if (rc == FZN_RPC_OK && !a.got) return unreadable(c);
	return rc;
}

int fzn_rpc_spare_away(fzn_rpc_t *c) { MACHINE_WHAT_ACT(SPARE_AWAY, spare_away_text(c)); }

static void spare_held_of(struct machine_answer *a, unsigned op, situ_view_t v) {
	uint64_t *out = a->out;
	situ_view_t b;
	if (op != FZN_MEMBERS_LOCAL_OP_SPARE_HELD_ROW || a->got || fzn_members_local_message_body_spare_held_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	out[0] = fzn_members_local_spare_held_row_held_get(b);
	out[1] = fzn_members_local_spare_held_row_seconds_get(b);
	a->got = 1;
}

int fzn_rpc_spare_held(fzn_rpc_t *c, uint64_t *seconds, int *rc) {
	struct machine_answer a;
	uint64_t got[2] = { 0, 0 };
	int text = 0;
	*seconds = 0;
	*rc = machine_what(c, FZN_MEMBERS_LOCAL_MACHINE_WHAT_SPARE_HELD, spare_held_of, got, &a, &text);
	if (text) return spare_held_text(c, seconds, rc);
	if (*rc == FZN_RPC_OK && !a.got) *rc = unreadable(c);
	if (*rc != FZN_RPC_OK) return -1;
	*seconds = got[1];
	return got[0] ? 1 : 0;
}

/* PRESSED, OR TAKEN BACK, and how many more it wants, sec 2034: `waiting N` in the binary status
 * or after the text's ok; a node from before says nothing of it. */
int fzn_rpc_halt_wants(fzn_rpc_t *c, int on, size_t *wants) {
	struct machine_answer a;
	char said[FZN_STATUS_WHY_MAX + 80];
	int as_text = 0, rc;
	unsigned long n = 0;
	*wants = 0;
	said[0] = '\0';
	rc = machine_what(c, on ? FZN_MEMBERS_LOCAL_MACHINE_WHAT_HALT : FZN_MEMBERS_LOCAL_MACHINE_WHAT_UNHALT, NULL, NULL, &a,
	                  &as_text);
	if (!as_text) {
		if (rc == FZN_RPC_OK) snprintf(said, sizeof said, "%s", a.why);
	} else {
		const char *rest = NULL;
		size_t rest_len = 0;
		rc = fzn_rpc_node(c, on ? "add" : "remove", "halt", 4, &rest, &rest_len);
		if (rc == FZN_RPC_OK) snprintf(said, sizeof said, "%.*s", (int)rest_len, rest ? rest : "");
	}
	if (rc != FZN_RPC_OK) return rc;
	if (!strncmp(said, "waiting ", 8) && sscanf(said + 8, "%lu", &n) == 1) *wants = n ? (size_t)n : 1u;
	return FZN_RPC_OK;
}

/* SIGNED AND NOT YET SO is not halted, nor lifted: said as such, sec 2034, to a caller that reads
 * no count. */
static int halt_or_fail(fzn_rpc_t *c, int on) {
	size_t wants = 0;
	char why[200];
	const int rc = fzn_rpc_halt_wants(c, on, &wants);
	if (rc != FZN_RPC_OK || !wants) return rc;
	snprintf(why, sizeof why,
	         on ? "signed, and nothing is halted until %zu more of your devices in charge press it too"
	            : "signed, and the halt stands until %zu more of your devices that pressed it take it back too",
	         wants);
	return fail(c, FZN_RPC_ERR_STORAGE_IO, why);
}

int fzn_rpc_halt(fzn_rpc_t *c) { return halt_or_fail(c, 1); }
int fzn_rpc_unhalt(fzn_rpc_t *c) { return halt_or_fail(c, 0); }

struct halted_out {
	int *halted;
	char *by;
};

static void halted_of(struct machine_answer *a, unsigned op, situ_view_t v) {
	struct halted_out *out = a->out;
	situ_view_t b;
	if (op != FZN_MEMBERS_LOCAL_OP_HALTED_ROW || a->got || fzn_members_local_message_body_halted_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	*out->halted = fzn_members_local_halted_row_halted_get(b);
	if (*out->halted) fzn_hex_encode(fzn_members_local_halted_row_by_ptr(b), 32, out->by);
	a->got = 1;
}

int fzn_rpc_halted(fzn_rpc_t *c, int *halted, char by[65]) {
	struct halted_out out = { halted, by };
	struct machine_answer a;
	int text = 0;
	*halted = 0;
	by[0] = '\0';
	const int rc = machine_what(c, FZN_MEMBERS_LOCAL_MACHINE_WHAT_HALTED, halted_of, &out, &a, &text);
	if (text) {
		*halted = 0;
		by[0] = '\0';
		return halted_text(c, halted, by);
	}
	if (rc == FZN_RPC_OK && !a.got) return unreadable(c);
	if (rc != FZN_RPC_OK) {
		*halted = 0;
		by[0] = '\0';
	}
	return rc;
}

struct secret_steps {
	char *words;
	unsigned long *steps;
};

static void secret_steps_of(struct machine_answer *a, unsigned op, situ_view_t v) {
	struct secret_steps *out = a->out;
	situ_view_t b;
	size_t n;
	if (op != FZN_MEMBERS_LOCAL_OP_SECRET_STEPS_ROW || a->got
	    || fzn_members_local_message_body_secret_steps_row_view(v, &b) != SITU_OK
	    || (n = fzn_members_local_secret_steps_row_words_len(b), out->words ? n != FZN_RPC_SECRET_WORDS - 1 : n != 0)) {
		a->bad = 1;
		return;
	}
	if (out->words) {
		memcpy(out->words, fzn_members_local_secret_steps_row_words_ptr(b), n);
		out->words[n] = '\0';
	}
	*out->steps = (unsigned long)fzn_members_local_secret_steps_row_steps_get(b);
	a->got = 1;
}

int fzn_rpc_secret_make(fzn_rpc_t *c, char words[FZN_RPC_SECRET_WORDS], unsigned long *steps) {
	struct secret_steps out = { words, steps };
	struct machine_answer a;
	int text = 0;
	words[0] = '\0';
	const int rc = machine_what(c, FZN_MEMBERS_LOCAL_MACHINE_WHAT_SECRET_MAKE, secret_steps_of, &out, &a, &text);
	if (text) return secret_make_text(c, words, steps);
	if (rc == FZN_RPC_OK && !a.got) return unreadable(c);
	if (rc != FZN_RPC_OK) words[0] = '\0';
	return rc;
}

int fzn_rpc_secret_open(fzn_rpc_t *c, const char *words, size_t len, unsigned long *steps) {
	uint8_t req[2 + 1 + 127], line[127];
	struct secret_steps out = { NULL, steps };
	struct machine_answer a;
	size_t n = 0;
	int text = 0, over = 0;
	/* ONE LINE: what parts the words is one space, as the text verb has it. */
	for (size_t i = 0; i < len; i++) {
		const char ch = words[i] == '\n' || words[i] == '\r' || words[i] == '\t' ? ' ' : words[i];
		if (ch == ' ' && (!n || line[n - 1] == ' ')) continue;
		if (n == sizeof line) {
			over = 1;
			break;
		}
		line[n++] = (uint8_t)ch;
	}
	while (n && line[n - 1] == ' ') n--;
	const size_t r = !over && n ? MACHINE_REQ(req, SECRET_OPEN, secret_open_ask, line, (uint32_t)n) : 0;
	fzn_wipe(line, sizeof line);
	if (!r) return secret_open_text(c, words, len, steps);
	memset(&a, 0, sizeof a);
	a.row = secret_steps_of;
	a.out = &out;
	const int rc = machine_binary(c, req, r, &a, &text);
	fzn_wipe(req, sizeof req);
	if (text) return secret_open_text(c, words, len, steps);
	if (rc == FZN_RPC_OK && !a.got) return unreadable(c);
	return rc;
}

static void secret_state_of(struct machine_answer *a, unsigned op, situ_view_t v) {
	fzn_rpc_secret_t *out = a->out;
	situ_view_t b;
	if (op != FZN_MEMBERS_LOCAL_OP_SECRET_ROW || a->got || fzn_members_local_message_body_secret_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	out->state = fzn_members_local_secret_row_state_get(b);
	if (out->state == FZN_RPC_SECRET_MAKING || out->state == FZN_RPC_SECRET_OPENING) {
		out->done = (unsigned long)fzn_members_local_secret_row_done_get(b);
		out->steps = (unsigned long)fzn_members_local_secret_row_steps_get(b);
	} else if (out->state == FZN_RPC_SECRET_MADE || out->state == FZN_RPC_SECRET_OPENED) {
		char hex[65];
		fzn_hex_encode(fzn_members_local_secret_row_key_ptr(b), 32, hex);
		memcpy(out->key, hex, 64);
	}
	a->got = 1;
}

int fzn_rpc_secret_state(fzn_rpc_t *c, fzn_rpc_secret_t *out) {
	struct machine_answer a;
	int text = 0;
	memset(out, 0, sizeof *out);
	const int rc = machine_what(c, FZN_MEMBERS_LOCAL_MACHINE_WHAT_SECRET_STATE, secret_state_of, out, &a, &text);
	if (text) {
		memset(out, 0, sizeof *out);
		return secret_state_text(c, out);
	}
	if (rc == FZN_RPC_OK && !a.got) return unreadable(c);
	return rc;
}

int fzn_rpc_secret_stop(fzn_rpc_t *c) { MACHINE_WHAT_ACT(SECRET_STOP, secret_stop_text(c)); }

struct trusted_k_out {
	unsigned *k, *offered, *fewer;
	size_t *members;
};

static void trusted_k_of(struct machine_answer *a, unsigned op, situ_view_t v) {
	struct trusted_k_out *out = a->out;
	situ_view_t b;
	if (op != FZN_MEMBERS_LOCAL_OP_TRUSTED_K_ROW || a->got || fzn_members_local_message_body_trusted_k_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	*out->k = fzn_members_local_trusted_k_row_k_get(b);
	*out->members = (size_t)fzn_members_local_trusted_k_row_members_get(b);
	*out->offered = fzn_members_local_trusted_k_row_k_offered_get(b);
	if (out->fewer) *out->fewer = fzn_members_local_trusted_k_row_k_fewer_get(b);
	a->got = 1;
}

int fzn_rpc_trusted_k(fzn_rpc_t *c, unsigned *k, size_t *members, unsigned *offered, unsigned *fewer) {
	struct trusted_k_out out = { k, offered, fewer, members };
	struct machine_answer a;
	int text = 0;
	const int rc = machine_what(c, FZN_MEMBERS_LOCAL_MACHINE_WHAT_TRUSTED_K, trusted_k_of, &out, &a, &text);
	if (text) return trusted_k_text(c, k, members, offered, fewer);
	if (rc == FZN_RPC_OK && !a.got) return unreadable(c);
	return rc;
}

struct join_state_out {
	int *state;
	char *why;
};

static void join_state_of(struct machine_answer *a, unsigned op, situ_view_t v) {
	struct join_state_out *out = a->out;
	situ_view_t b;
	if (op != FZN_MEMBERS_LOCAL_OP_JOIN_ROW || a->got || fzn_members_local_message_body_join_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	const uint32_t n = fzn_members_local_join_row_why_len(b);
	*out->state = fzn_members_local_join_row_state_get(b);
	memcpy(out->why, fzn_members_local_join_row_why_ptr(b), n);
	out->why[n] = '\0';
	a->got = 1;
}

/* `get join`: `ok asking|idle|unanswered`, or `ok refused WHY`. */
static int join_state_text(fzn_rpc_t *c, int *state, char *why) {
	const char *rest = NULL;
	size_t rest_len = 0;
	const int rc = fzn_rpc_node(c, "get", "join", 4, &rest, &rest_len);
	if (rc != FZN_RPC_OK) return rc;
	if (rest_len == 6 && !memcmp(rest, "asking", 6)) *state = FZN_RPC_JOIN_ASKING;
	else if (rest_len == 4 && !memcmp(rest, "idle", 4)) *state = FZN_RPC_JOIN_IDLE;
	else if (rest_len == 10 && !memcmp(rest, "unanswered", 10)) *state = FZN_RPC_JOIN_UNANSWERED;
	else if (rest_len > 8 && rest_len - 8 <= FZN_RPC_JOIN_WHY_MAX && !memcmp(rest, "refused ", 8)) {
		*state = FZN_RPC_JOIN_REFUSED;
		memcpy(why, rest + 8, rest_len - 8);
		why[rest_len - 8] = '\0';
	} else
		return unreadable(c);
	return FZN_RPC_OK;
}

int fzn_rpc_device_join_state(fzn_rpc_t *c, int *state, char why[FZN_RPC_JOIN_WHY_MAX + 1]) {
	struct join_state_out out = { state, why };
	struct machine_answer a;
	int text = 0;
	*state = FZN_RPC_JOIN_IDLE;
	why[0] = '\0';
	const int rc = machine_what(c, FZN_MEMBERS_LOCAL_MACHINE_WHAT_JOIN_STATE, join_state_of, &out, &a, &text);
	if (text) return join_state_text(c, state, why);
	if (rc == FZN_RPC_OK && !a.got) return unreadable(c);
	return rc;
}

int fzn_rpc_fallback_add(fzn_rpc_t *c, const char *host) {
	uint8_t req[2 + 32], key[32];
	if (!host || strlen(host) != 64 || fzn_hex_decode(host, key, sizeof key) != 0) return fallback_add_text(c, host);
	const size_t n = MACHINE_REQ(req, FALLBACK_ADD, host_ask, key);
	if (!n) return fallback_add_text(c, host);
	MACHINE_ACT(n, req, fallback_add_text(c, host));
}

static void trusted_k_now_of(struct machine_answer *a, unsigned op, situ_view_t v) {
	situ_view_t b;
	if (op != FZN_MEMBERS_LOCAL_OP_QUORUM_ROW || a->got || fzn_members_local_message_body_quorum_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	*(unsigned *)a->out = fzn_members_local_quorum_row_k_get(b);
	a->got = 1;
}

int fzn_rpc_trusted_k_set(fzn_rpc_t *c, unsigned k, unsigned *now) {
	uint8_t req[2 + 1];
	struct machine_answer a;
	int text = 0;
	if (!k || k > 255) return encode_failed(c);
	const size_t n = MACHINE_REQ(req, TRUSTED_K_SET, trusted_k_ask, (uint8_t)k);
	if (!n) return trusted_k_set_text(c, k, now);
	memset(&a, 0, sizeof a);
	a.row = trusted_k_now_of;
	a.out = now;
	const int rc = machine_binary(c, req, n, &a, &text);
	if (text) return trusted_k_set_text(c, k, now);
	if (rc == FZN_RPC_OK && !a.got) return unreadable(c);
	return rc;
}

struct power_out {
	void (*each)(void *ctx, const fzn_rpc_power_t *p);
	void *ctx;
	size_t *unseen;
};

static void power_of(struct machine_answer *a, unsigned op, situ_view_t v) {
	struct power_out *out = a->out;
	situ_view_t b;
	if (op == FZN_MEMBERS_LOCAL_OP_POWER_UNSEEN_ROW && !a->got
	    && fzn_members_local_message_body_power_unseen_row_view(v, &b) == SITU_OK) {
		if (out->unseen) *out->unseen = (size_t)fzn_members_local_power_unseen_row_unseen_get(b);
		a->got = 1;
		return;
	}
	if (op != FZN_MEMBERS_LOCAL_OP_POWER_ROW || !a->got || fzn_members_local_message_body_power_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	fzn_rpc_power_t p;
	memset(&p, 0, sizeof p);
	const unsigned kind = fzn_members_local_power_row_kind_get(b);
	const size_t key_len = fzn_members_local_power_row_key_len(b), by_len = fzn_members_local_power_row_by_len(b);
	size_t line_len = fzn_members_local_power_row_line_len(b);
	if (key_len >= sizeof p.key || by_len >= sizeof p.by) {
		a->bad = 1;
		return;
	}
	if (line_len >= sizeof p.line) line_len = sizeof p.line - 1;
	p.kind = kind >= FZN_RPC_POWER_DEVICE && kind <= FZN_RPC_POWER_RULE ? (int)kind : 0;
	memcpy(p.key, fzn_members_local_power_row_key_ptr(b), key_len);
	p.present = fzn_members_local_power_row_present_get(b);
	p.at_s = fzn_members_local_power_row_at_s_get(b);
	memcpy(p.by, fzn_members_local_power_row_by_ptr(b), by_len);
	p.seen = fzn_members_local_power_row_seen_get(b);
	memcpy(p.line, fzn_members_local_power_row_line_ptr(b), line_len);
	/* A KIND THIS CLIENT DOES NOT KNOW is passed over, as the text read does. */
	if (p.kind && out->each) out->each(out->ctx, &p);
}

int fzn_rpc_power(fzn_rpc_t *c, void (*each)(void *ctx, const fzn_rpc_power_t *p), void *ctx, size_t *unseen) {
	struct power_out out = { each, ctx, unseen };
	struct machine_answer a;
	int text = 0;
	const int rc = machine_what(c, FZN_MEMBERS_LOCAL_MACHINE_WHAT_POWER, power_of, &out, &a, &text);
	if (text) return power_text(c, each, ctx, unseen);
	if (rc == FZN_RPC_OK && !a.got) return unreadable(c);
	return rc;
}

int fzn_rpc_power_seen(fzn_rpc_t *c, uint64_t at_s) {
	uint8_t req[2 + 8];
	const size_t n = MACHINE_REQ(req, POWER_SEEN, power_seen_ask, at_s);
	if (!n) return power_seen_text(c, at_s);
	MACHINE_ACT(n, req, power_seen_text(c, at_s));
}

static void setting_vote_of(struct machine_answer *a, unsigned op, situ_view_t v) {
	fzn_rpc_setting_votes_t *out = a->out;
	situ_view_t b;
	if (op != FZN_MEMBERS_LOCAL_OP_SETTING_VOTE_ROW || fzn_members_local_message_body_setting_vote_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	if (out->count >= FZN_RPC_GOVERNANCE_MAX) {
		out->more = 1;
		return;
	}
	if (!gov_copy(out->vote[out->count].voter, 65, (const char *)fzn_members_local_setting_vote_row_voter_ptr(b),
	              fzn_members_local_setting_vote_row_voter_len(b))
	    || !gov_copy(out->vote[out->count].cell, sizeof out->vote[0].cell,
	                 (const char *)fzn_members_local_setting_vote_row_cell_ptr(b), fzn_members_local_setting_vote_row_cell_len(b))
	    || !gov_copy(out->vote[out->count].value, sizeof out->vote[0].value,
	                 (const char *)fzn_members_local_setting_vote_row_value_ptr(b),
	                 fzn_members_local_setting_vote_row_value_len(b))) {
		a->bad = 1;
		return;
	}
	out->vote[out->count++].version = fzn_members_local_setting_vote_row_version_get(b);
}

int fzn_rpc_setting_votes(fzn_rpc_t *c, fzn_rpc_setting_votes_t *out) {
	struct machine_answer a;
	int text = 0;
	memset(out, 0, sizeof(*out));
	const int rc = machine_what(c, FZN_MEMBERS_LOCAL_MACHINE_WHAT_SETTING_VOTES, setting_vote_of, out, &a, &text);
	if (text) {
		memset(out, 0, sizeof(*out));
		return setting_votes_text(c, out);
	}
	return rc;
}

/* ---- the calendar and its kin in binary, sec 1957 ---- */

/* ROWS OF ONE OP, then a STATUS: `take` reads each row's body; a row of
 * another op, a second STATUS or a row after it, the answer's fault. */
struct cal_answer {
	fzn_rpc_t *c;
	unsigned op;
	int (*take)(struct cal_answer *a, situ_view_t v);
	void *out;
	size_t cap, count, rows;
	int bad, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void cal_each(void *ctx, const uint8_t *msg, size_t len) {
	struct cal_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX || fzn_notes_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_notes_local_message_validate(v) != SITU_OK || fzn_notes_local_message_op_get(v) != a->op
	    || !a->take(a, v)) {
		a->bad = 1;
		return;
	}
	a->rows++;
}

/* Asked in binary: FZN_RPC_OK and `*text` 0 when answered, `*text` 1 when
 * the node reads none. */
static int cal_binary(fzn_rpc_t *c, const uint8_t *ask, size_t ask_len, struct cal_answer *a, int *text) {
	a->c = c;
	const int rc = fzn_rpc_binary(c, ask, ask_len, cal_each, a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a->bad || !a->status_seen) return unreadable(c); /* the answer cut short */
	if (a->code != FZN_STATUS_OK)
		return fail(c, a->code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a->why[0] ? a->why : "the node refused it");
	return FZN_RPC_OK;
}

static void cal_title(fzn_rpc_agenda_row_t *r, const uint8_t *title, size_t len) {
	int cut = 0;
	r->title_len = node_keep(title, len, r->title, FZN_RPC_NOTES_TITLE_MAX, &cut);
	r->title[r->title_len] = '\0';
}

static int agenda_take(struct cal_answer *a, situ_view_t v) {
	situ_view_t b;
	if (fzn_notes_local_message_body_agenda_row_view(v, &b) != SITU_OK) return 0;
	if (a->count >= a->cap) return 1; /* past `cap`: counted, not kept */
	fzn_rpc_agenda_row_t *r = (fzn_rpc_agenda_row_t *)a->out + a->count++;
	const unsigned day = fzn_notes_local_agenda_row_day_get(b);
	memset(r, 0, sizeof *r);
	r->start = fzn_notes_local_agenda_row_start_get(b);
	r->end = fzn_notes_local_agenda_row_end_get(b);
	r->all_day = (uint8_t)(day & 1u);
	r->cancelled = (uint8_t)(day >> 1);
	r->type = fzn_notes_local_agenda_row_content_type_get(b);
	memcpy(r->id, fzn_notes_local_agenda_row_id_ptr(b), 32);
	cal_title(r, fzn_notes_local_agenda_row_title_ptr(b), fzn_notes_local_agenda_row_title_len(b));
	return 1;
}

int fzn_rpc_agenda(fzn_rpc_t *c, int64_t from, int64_t to, fzn_rpc_agenda_row_t *rows, size_t cap,
                   size_t *count, size_t *total) {
	uint8_t row[16], msg[24];
	uint32_t row_len = 0, msg_len = 0;
	struct cal_answer a;
	int text = 0;
	*count = 0;
	*total = 0;
	if (from < 0 || to <= from) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "the window ends before it starts");
	if (fzn_notes_local_agenda_build(row, sizeof row, (uint64_t)from, (uint64_t)to, &row_len) != SITU_OK
	    || fzn_notes_local_message_build_agenda(msg, sizeof msg, (uint8_t)FZN_CMD_NOTES, row, row_len, &msg_len)
	               != SITU_OK)
		return encode_failed(c);
	memset(&a, 0, sizeof a);
	a.op = FZN_NOTES_LOCAL_OP_AGENDA_ROW;
	a.take = agenda_take;
	a.out = rows;
	a.cap = cap;
	const int rc = cal_binary(c, msg, msg_len, &a, &text);
	if (text) return agenda_text(c, from, to, rows, cap, count, total);
	if (rc != FZN_RPC_OK) return rc;
	*count = a.count;
	*total = a.rows;
	return FZN_RPC_OK;
}

static int task_take(struct cal_answer *a, situ_view_t v) {
	situ_view_t b;
	if (fzn_notes_local_message_body_task_row_view(v, &b) != SITU_OK) return 0;
	if (a->count >= a->cap) return 1;
	fzn_rpc_agenda_row_t *r = (fzn_rpc_agenda_row_t *)a->out + a->count++;
	memset(r, 0, sizeof *r);
	r->type = 7;
	/* AS THE TEXT ROW READS: `start` the due instant, `all_day` 1 where
	 * there is one, `end` 1 for a task done. */
	r->all_day = fzn_notes_local_task_row_has_due_get(b);
	r->start = r->all_day ? fzn_notes_local_task_row_due_get(b) : 0;
	r->end = fzn_notes_local_task_row_done_get(b);
	r->depth = fzn_notes_local_task_row_depth_get(b);
	memcpy(r->id, fzn_notes_local_task_row_id_ptr(b), 32);
	cal_title(r, fzn_notes_local_task_row_title_ptr(b), fzn_notes_local_task_row_title_len(b));
	return 1;
}

int fzn_rpc_tasks(fzn_rpc_t *c, int all, fzn_rpc_agenda_row_t *rows, size_t cap, size_t *count, size_t *total) {
	const uint8_t msg[3] = { FZN_CMD_NOTES, FZN_NOTES_LOCAL_OP_TASKS, (uint8_t)(all ? 1 : 0) };
	struct cal_answer a;
	int text = 0;
	*count = 0;
	*total = 0;
	memset(&a, 0, sizeof a);
	a.op = FZN_NOTES_LOCAL_OP_TASK_ROW;
	a.take = task_take;
	a.out = rows;
	a.cap = cap;
	const int rc = cal_binary(c, msg, sizeof msg, &a, &text);
	if (text) return tasks_text(c, all, rows, cap, count, total);
	if (rc != FZN_RPC_OK) return rc;
	*count = a.count;
	*total = a.rows;
	return FZN_RPC_OK;
}

/* `set note ID done|undone|skip|detach|split [START]` in binary: WHAT 1 to
 * 5, a detach's or a split's new note read from its `added` row. */
static int occurrence_binary(fzn_rpc_t *c, const uint8_t id[32], unsigned what, int64_t start, uint8_t *made,
                             int *text) {
	uint8_t row[48], msg[56];
	uint32_t row_len = 0, msg_len = 0;
	if (fzn_notes_local_occurrence_build(row, sizeof row, id, (uint8_t)what, (uint64_t)start, &row_len) != SITU_OK
	    || fzn_notes_local_message_build_occurrence(msg, sizeof msg, (uint8_t)FZN_CMD_NOTES, row, row_len,
	                                                &msg_len)
	               != SITU_OK)
		return encode_failed(c);
	return write_binary(c, msg, msg_len, made ? 1 : 0, made, text);
}

int fzn_rpc_task_done(fzn_rpc_t *c, const uint8_t id[32], int done) {
	int text = 0;
	if (!id) return encode_failed(c);
	const int rc = occurrence_binary(c, id, done ? 1u : 2u, 0, NULL, &text);
	return text ? task_done_text(c, id, done) : rc;
}

int fzn_rpc_occurrence_skip(fzn_rpc_t *c, const uint8_t id[32], int64_t start) {
	int text = 0;
	if (!id || start < 0) return encode_failed(c);
	const int rc = occurrence_binary(c, id, 3u, start, NULL, &text);
	return text ? occurrence_skip_text(c, id, start) : rc;
}

int fzn_rpc_occurrence_detach(fzn_rpc_t *c, const uint8_t id[32], int64_t start, uint8_t made[32]) {
	int text = 0;
	if (!id || start < 0 || !made) return encode_failed(c);
	const int rc = occurrence_binary(c, id, 4u, start, made, &text);
	return text ? occurrence_detach_text(c, id, start, made) : rc;
}

int fzn_rpc_occurrence_split(fzn_rpc_t *c, const uint8_t id[32], int64_t start, uint8_t made[32]) {
	int text = 0;
	if (!id || start < 0 || !made) return encode_failed(c);
	const int rc = occurrence_binary(c, id, 5u, start, made, &text);
	return text ? occurrence_split_text(c, id, start, made) : rc;
}

/* ONE META ROW: the labels into the caller's room, a cut said. */
struct meta_out {
	char *labels;
	size_t cap, len;
	uint32_t colour;
	int cut;
};

static int meta_take(struct cal_answer *a, situ_view_t v) {
	struct meta_out *o = a->out;
	situ_view_t b;
	if (a->rows || fzn_notes_local_message_body_meta_row_view(v, &b) != SITU_OK) return 0;
	const size_t n = fzn_notes_local_meta_row_labels_len(b);
	o->colour = fzn_notes_local_meta_row_colour_get(b);
	o->cut = n > o->cap;
	o->len = o->cut ? 0 : n;
	if (o->len) memcpy(o->labels, fzn_notes_local_meta_row_labels_ptr(b), o->len);
	return 1;
}

int fzn_rpc_note_meta(fzn_rpc_t *c, const uint8_t id[32], char *labels, size_t cap, size_t *len,
                      uint32_t *colour) {
	uint8_t msg[2 + 64] = { FZN_CMD_NOTES, FZN_NOTES_LOCAL_OP_META };
	struct meta_out o = { labels, cap, 0, 0, 0 };
	struct cal_answer a;
	int text = 0;
	*len = 0;
	*colour = 0;
	if (!id) return encode_failed(c);
	memcpy(msg + 34, id, 32); /* this user's own notes: a zero sharer */
	memset(&a, 0, sizeof a);
	a.op = FZN_NOTES_LOCAL_OP_META_ROW;
	a.take = meta_take;
	a.out = &o;
	const int rc = cal_binary(c, msg, sizeof msg, &a, &text);
	if (text) return note_meta_text(c, id, labels, cap, len, colour);
	if (rc != FZN_RPC_OK) return rc;
	if (a.rows != 1u) return unreadable(c);
	if (o.cut) return fail(c, FZN_RPC_ERR_BUFFER_TOO_SMALL, "that note's labels are longer than kept here");
	*len = o.len;
	*colour = o.colour;
	return FZN_RPC_OK;
}

int fzn_rpc_note_labels_set(fzn_rpc_t *c, const uint8_t id[32], const char *labels, size_t len) {
	/* AS THE VERB REFUSES IT: an empty label. Past what one binary change
	 * carries, the verb, whose own bound is the request's. */
	for (size_t from = 0; len && from <= len;) {
		const char *end = memchr(labels + from, 0, len - from);
		const size_t one = end ? (size_t)(end - (labels + from)) : len - from;
		if (!one) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "a label cannot be empty");
		from += one + 1;
	}
	if (!id || len > 1024) return id ? note_labels_set_text(c, id, labels, len) : encode_failed(c);
	static const uint8_t unsaid[16];
	uint8_t row[32 + 1 + 2 + 1024 + 2 + 16], msg[sizeof row + 8];
	uint32_t row_len = 0, msg_len = 0;
	int text = 0;
	if (fzn_notes_local_change_build(row, sizeof row, id, (uint8_t)FZN_RPC_NOTE_SET_LABELS, (const uint8_t *)labels,
	                                 (uint32_t)len, 0u, unsaid, &row_len) != SITU_OK
	    || fzn_notes_local_message_build_change(msg, sizeof msg, (uint8_t)FZN_CMD_NOTES, row, row_len, &msg_len)
	               != SITU_OK)
		return encode_failed(c);
	const int rc = write_binary(c, msg, msg_len, 0, NULL, &text);
	return text ? note_labels_set_text(c, id, labels, len) : rc;
}

int fzn_rpc_notes_attach(fzn_rpc_t *c, const uint8_t parent[32], const uint8_t root[32],
                         const uint8_t key[32], uint64_t length, const char *title,
                         size_t title_len, uint8_t id[32]) {
	uint8_t ref[72];
	/* As before: empty, or a line ending in it, refused here. */
	if (!title_len || title_len > FZN_RPC_NOTES_TITLE_MAX || memchr(title, '\n', title_len) ||
	    memchr(title, '\r', title_len))
		return encode_failed(c);
	memcpy(ref, root, 32);
	memcpy(ref + 32, key, 32);
	for (int i = 0; i < 8; i++) ref[64 + i] = (uint8_t)(length >> (56 - 8 * i));
	/* THE ATTACH, sec 1220, which asks the verb of a node reading no binary. */
	return fzn_rpc_note_attach(c, parent, ref, title, title_len, id);
}

/* ONE `written` ROW. */
struct written_out {
	uint64_t bytes, written, left, next;
};

static int written_take(struct cal_answer *a, situ_view_t v) {
	struct written_out *o = a->out;
	situ_view_t b;
	if (a->rows || fzn_notes_local_message_body_written_view(v, &b) != SITU_OK) return 0;
	o->bytes = fzn_notes_local_written_bytes_get(b);
	o->written = fzn_notes_local_written_written_get(b);
	o->left = fzn_notes_local_written_left_get(b);
	o->next = fzn_notes_local_written_next_get(b);
	return 1;
}

/* A NOTE WRITTEN OUT to PATH on the node, sec 1957: WHAT 1 a part, 2 a
 * version, 3 to 5 a folder's page. */
static int write_out_binary(fzn_rpc_t *c, const uint8_t id[32], unsigned what, uint64_t from, const char *path,
                            struct written_out *o, int *text) {
	uint8_t row[32 + 1 + 8 + 2 + 512], msg[sizeof row + 8];
	uint32_t row_len = 0, msg_len = 0;
	struct cal_answer a;
	const size_t path_len = strlen(path);
	if (fzn_notes_local_write_out_build(row, sizeof row, id, (uint8_t)what, from, (const uint8_t *)path,
	                                    (uint32_t)path_len, &row_len) != SITU_OK
	    || fzn_notes_local_message_build_write_out(msg, sizeof msg, (uint8_t)FZN_CMD_NOTES, row, row_len, &msg_len)
	               != SITU_OK)
		return encode_failed(c);
	memset(&a, 0, sizeof a);
	memset(o, 0, sizeof *o);
	a.op = FZN_NOTES_LOCAL_OP_WRITTEN;
	a.take = written_take;
	a.out = o;
	const int rc = cal_binary(c, msg, msg_len, &a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	return a.rows == 1 ? FZN_RPC_OK : unreadable(c);
}

/* THE NODE's FILE SYSTEM, sec 662: an absolute path, on one line. */
static int node_path_ok(const char *path) {
	const size_t n = path ? strlen(path) : 0u;
	return n && path[0] == '/' && n < 512u && !memchr(path, '\n', n) && !memchr(path, '\r', n);
}

int fzn_rpc_note_part_write(fzn_rpc_t *c, const uint8_t id[32], size_t index, const char *path, uint64_t *size) {
	struct written_out o;
	int text = 0;
	if (!id || !node_path_ok(path)) return encode_failed(c);
	const int rc = write_out_binary(c, id, 1u, index, path, &o, &text);
	if (text) return note_part_write_text(c, id, index, path, size);
	if (rc == FZN_RPC_OK) *size = o.bytes;
	return rc;
}

int fzn_rpc_note_version_write(fzn_rpc_t *c, const uint8_t id[32], size_t n, const char *path, uint64_t *size) {
	struct written_out o;
	int text = 0;
	if (!id || !node_path_ok(path)) return encode_failed(c);
	const int rc = write_out_binary(c, id, 2u, n, path, &o, &text);
	if (text) return note_version_write_text(c, id, n, path, size);
	if (rc == FZN_RPC_OK) *size = o.bytes;
	return rc;
}

int fzn_rpc_notes_folder_write_page(fzn_rpc_t *c, const uint8_t folder[32], enum fzn_rpc_folder_format format,
                                    const char *path, size_t from, size_t *written, size_t *left_out, uint64_t *bytes,
                                    size_t *next) {
	struct written_out o;
	int text = 0;
	*written = 0;
	*left_out = 0;
	*bytes = 0;
	*next = 0;
	if (!folder || !node_path_ok(path) || (unsigned)format > (unsigned)FZN_RPC_FOLDER_ICS) return encode_failed(c);
	const int rc = write_out_binary(c, folder, 3u + (unsigned)format, from, path, &o, &text);
	if (text) return folder_write_page_text(c, folder, format, path, from, written, left_out, bytes, next);
	if (rc != FZN_RPC_OK) return rc;
	/* A PAGE THAT DID NOT MOVE ON would be asked for ever. */
	if ((o.next && o.next <= from) || o.next > SIZE_MAX || o.written > SIZE_MAX || o.left > SIZE_MAX)
		return unreadable(c);
	*written = (size_t)o.written;
	*left_out = (size_t)o.left;
	*bytes = o.bytes;
	*next = (size_t)o.next;
	return FZN_RPC_OK;
}

/* ---- a put stopped, a word, a copy kept, the duplicates, a fetch, in binary, sec 1957 ---- */

/* A FILES REQUEST ANSWERED BY A STATUS ALONE: FZN_RPC_OK and `*text` 0
 * when answered, `*text` 1 when the node reads none. */
static int files_write(fzn_rpc_t *c, const uint8_t *msg, uint32_t msg_len, int *text) {
	return write_binary(c, msg, msg_len, 0, NULL, text);
}

int fzn_rpc_blob_add_cancel(fzn_rpc_t *c, uint64_t id) {
	uint8_t row[16], msg[24];
	uint32_t row_len = 0, msg_len = 0;
	int text = 0;
	if (fzn_files_local_put_cancel_build(row, sizeof row, id, 0u, &row_len) != SITU_OK
	    || fzn_files_local_message_build_put_cancel(msg, sizeof msg, (uint8_t)FZN_CMD_FILES, row, row_len, &msg_len)
	               != SITU_OK)
		return encode_failed(c);
	const int rc = files_write(c, msg, msg_len, &text);
	return text ? blob_add_cancel_text(c, id) : rc;
}

int fzn_rpc_blob_add_cancel_now(fzn_rpc_t *c) {
	uint8_t row[16], msg[24];
	uint32_t row_len = 0, msg_len = 0;
	int text = 0;
	if (fzn_files_local_put_cancel_build(row, sizeof row, 0u, 1u, &row_len) != SITU_OK
	    || fzn_files_local_message_build_put_cancel(msg, sizeof msg, (uint8_t)FZN_CMD_FILES, row, row_len, &msg_len)
	               != SITU_OK)
		return encode_failed(c);
	const int rc = files_write(c, msg, msg_len, &text);
	return text ? blob_add_cancel_now_text(c) : rc;
}

int fzn_rpc_library_tag(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], const char *name, const char *value,
                        size_t value_len) {
	static uint8_t row[32 + 1 + 1 + 16 + 2 + 2048], msg[sizeof row + 8];
	uint32_t row_len = 0, msg_len = 0;
	int text = 0;
	if (!root || !name || !name[0] || strlen(name) > 16 || (value && !value_len))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "no file, no name, or an empty word");
	/* PAST WHAT ONE MESSAGE CARRIES, the verb, whose bound is the request's. */
	if (value_len > 2048) return library_tag_text(c, root, name, value, value_len);
	if (fzn_files_local_word_build(row, sizeof row, root, value ? 1u : 0u, (const uint8_t *)name,
	                               (uint32_t)strlen(name), (const uint8_t *)value, value ? (uint32_t)value_len : 0u,
	                               &row_len) != SITU_OK
	    || fzn_files_local_message_build_word(msg, sizeof msg, (uint8_t)FZN_CMD_FILES, row, row_len, &msg_len)
	               != SITU_OK)
		return encode_failed(c);
	const int rc = files_write(c, msg, msg_len, &text);
	return text ? library_tag_text(c, root, name, value, value_len) : rc;
}

int fzn_rpc_library_duplicate_keep(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], int kept) {
	uint8_t row[40], msg[48];
	uint32_t row_len = 0, msg_len = 0;
	int text = 0;
	if (!root || kept < 0 || kept > 2) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "no copy, or no such word");
	if (fzn_files_local_keep_build(row, sizeof row, root, (uint8_t)kept, &row_len) != SITU_OK
	    || fzn_files_local_message_build_keep(msg, sizeof msg, (uint8_t)FZN_CMD_FILES, row, row_len, &msg_len)
	               != SITU_OK)
		return encode_failed(c);
	const int rc = files_write(c, msg, msg_len, &text);
	return text ? library_duplicate_keep_text(c, root, kept) : rc;
}

int fzn_rpc_blob_fetch_at(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], uint64_t offset) {
	uint8_t row[40], msg[48];
	uint32_t row_len = 0, msg_len = 0;
	int text = 0;
	if (!root) return encode_failed(c);
	if (fzn_files_local_fetch_at_build(row, sizeof row, root, offset, &row_len) != SITU_OK
	    || fzn_files_local_message_build_fetch_at(msg, sizeof msg, (uint8_t)FZN_CMD_FILES, row, row_len, &msg_len)
	               != SITU_OK)
		return encode_failed(c);
	const int rc = files_write(c, msg, msg_len, &text);
	return text ? blob_fetch_at_text(c, root, offset) : rc;
}

/* THE DUPLICATES' FIGURES: one row, then a STATUS. */
struct said_answer {
	fzn_rpc_duplicates_said_t *out;
	int bad, rows, status_seen;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void said_each(void *ctx, const uint8_t *msg, size_t len) {
	struct said_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v, b;
	if (a->bad) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->rows || a->status_seen || len > UINT32_MAX
	    || fzn_files_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_files_local_message_validate(v) != SITU_OK
	    || fzn_files_local_message_op_get(v) != FZN_FILES_LOCAL_OP_DUPLICATES_ROW
	    || fzn_files_local_message_body_duplicates_row_view(v, &b) != SITU_OK) {
		a->bad = 1;
		return;
	}
	const uint64_t f[5] = { fzn_files_local_duplicates_row_media_get(b), fzn_files_local_duplicates_row_printed_get(b),
		                fzn_files_local_duplicates_row_waiting_get(b), fzn_files_local_duplicates_row_groups_get(b),
		                fzn_files_local_duplicates_row_copies_get(b) };
	for (size_t i = 0; i < 5; i++)
		if (f[i] > SIZE_MAX) a->bad = 1;
	a->out->media = (size_t)f[0];
	a->out->printed = (size_t)f[1];
	a->out->waiting = (size_t)f[2];
	a->out->groups = (size_t)f[3];
	a->out->copies = (size_t)f[4];
	a->out->bytes = fzn_files_local_duplicates_row_bytes_get(b);
	a->rows++;
}

int fzn_rpc_library_duplicates_said(fzn_rpc_t *c, fzn_rpc_duplicates_said_t *out) {
	static const uint8_t msg[2] = { FZN_CMD_FILES, FZN_FILES_LOCAL_OP_DUPLICATES };
	struct said_answer a;
	int text = 0;
	if (!out) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "nowhere to put the answer");
	memset(out, 0, sizeof *out);
	memset(&a, 0, sizeof a);
	a.out = out;
	const int rc = fzn_rpc_binary(c, msg, sizeof msg, said_each, &a, &text);
	if (text) {
		memset(out, 0, sizeof *out);
		return library_duplicates_said_text(c, out);
	}
	if (rc != FZN_RPC_OK) return rc;
	if (a.bad || !a.status_seen) {
		memset(out, 0, sizeof *out);
		return unreadable(c);
	}
	if (a.code != FZN_STATUS_OK) {
		memset(out, 0, sizeof *out);
		return fail(c, a.code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED : FZN_RPC_ERR_STORAGE_IO,
		            a.why[0] ? a.why : "the node refused it");
	}
	if (a.rows != 1) {
		memset(out, 0, sizeof *out);
		return unreadable(c);
	}
	return FZN_RPC_OK;
}

/* ---- paged lists in binary: a mail's parts, a note's versions, an import's
 * page, what a contact may fetch, who holds a file, the duplicates, sec 1973 ---- */

/* ROWS OF ONE OP, then a STATUS, in either category: `take` reads each
 * row's body (0 for a row it cannot read); a row of another op, a second
 * STATUS or a row after it, the answer's fault. */
struct rows_answer {
	fzn_rpc_t *c;
	int files; /* FZN_CMD_FILES's schema, else FZN_CMD_NOTES's */
	unsigned op, op2;
	int (*take)(struct rows_answer *a, situ_view_t v, unsigned op);
	void *out;
	size_t cap, count, rows;
	int bad, status_seen, stop, no_room;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
};

static void rows_each(void *ctx, const uint8_t *msg, size_t len) {
	struct rows_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v;
	unsigned op;
	if (a->bad || a->no_room) return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		snprintf(a->why, sizeof a->why, "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || len > UINT32_MAX) {
		a->bad = 1;
		return;
	}
	if (a->files) {
		if (fzn_files_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
		    || fzn_files_local_message_validate(v) != SITU_OK) {
			a->bad = 1;
			return;
		}
		op = fzn_files_local_message_op_get(v);
	} else {
		if (fzn_notes_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
		    || fzn_notes_local_message_validate(v) != SITU_OK) {
			a->bad = 1;
			return;
		}
		op = fzn_notes_local_message_op_get(v);
	}
	if ((op != a->op && (!a->op2 || op != a->op2)) || !a->take(a, v, op)) {
		a->bad = 1;
		return;
	}
	a->rows++;
}

/* Asked in binary: FZN_RPC_OK and `*text` 0 when answered, `*text` 1 when
 * the node reads none and the verb is to be asked. */
static int rows_binary(fzn_rpc_t *c, const uint8_t *ask, size_t ask_len, struct rows_answer *a, int *text) {
	a->c = c;
	const int rc = fzn_rpc_binary(c, ask, ask_len, rows_each, a, text);
	if (*text || rc != FZN_RPC_OK) return rc;
	if (a->no_room) return fail(c, FZN_RPC_ERR_STORAGE_IO, "out of memory for that list");
	if (a->bad || !a->status_seen) return unreadable(c); /* the answer cut short */
	if (a->code != FZN_STATUS_OK)
		return fail(c, a->code == FZN_STATUS_DENIED ? FZN_RPC_ERR_NOT_AUTHORIZED
		               : !strcmp(a->why, "no such contact") ? FZN_RPC_ERR_NO_PEER
		                                                    : FZN_RPC_ERR_STORAGE_IO,
		            a->why[0] ? a->why : "the node refused it");
	return FZN_RPC_OK;
}

static int part_take(struct rows_answer *a, situ_view_t v, unsigned op) {
	situ_view_t b;
	int cut = 0;
	(void)op;
	if (fzn_notes_local_message_body_part_row_view(v, &b) != SITU_OK) return 0;
	if (a->count >= a->cap) return 1; /* past `cap`: counted, not kept */
	fzn_rpc_mail_part_t *r = (fzn_rpc_mail_part_t *)a->out + a->count++;
	memset(r, 0, sizeof *r);
	r->size = fzn_notes_local_part_row_known_get(b) ? fzn_notes_local_part_row_size_get(b) : FZN_RPC_PART_SIZE_UNKNOWN;
	(void)node_keep(fzn_notes_local_part_row_type_ptr(b), fzn_notes_local_part_row_type_len(b), r->type,
	                sizeof r->type - 1, &cut);
	r->name_len = node_keep(fzn_notes_local_part_row_name_ptr(b), fzn_notes_local_part_row_name_len(b), r->name,
	                        sizeof r->name - 1, &cut);
	return 1;
}

int fzn_rpc_note_parts(fzn_rpc_t *c, const uint8_t id[32], fzn_rpc_mail_part_t *rows, size_t cap, size_t *count,
                       size_t *total) {
	uint8_t ask[2 + 32] = { FZN_CMD_NOTES, FZN_NOTES_LOCAL_OP_PARTS };
	struct rows_answer a;
	int text = 0;
	*count = 0;
	*total = 0;
	if (!id) return encode_failed(c);
	memcpy(ask + 2, id, 32);
	memset(&a, 0, sizeof a);
	a.op = FZN_NOTES_LOCAL_OP_PART_ROW;
	a.take = part_take;
	a.out = rows;
	a.cap = cap;
	const int rc = rows_binary(c, ask, sizeof ask, &a, &text);
	if (text) return note_parts_text(c, id, rows, cap, count, total);
	if (rc != FZN_RPC_OK) return rc;
	*count = a.count;
	*total = a.rows;
	return FZN_RPC_OK;
}

static int version_take(struct rows_answer *a, situ_view_t v, unsigned op) {
	static const char digits[] = "0123456789abcdef";
	situ_view_t b;
	int cut = 0;
	(void)op;
	if (fzn_notes_local_message_body_version_row_view(v, &b) != SITU_OK) return 0;
	if (a->count >= a->cap) return 1;
	fzn_rpc_note_version_t *r = (fzn_rpc_note_version_t *)a->out + a->count++;
	const uint8_t *w = fzn_notes_local_version_row_writer_ptr(b);
	memset(r, 0, sizeof *r);
	r->ms = fzn_notes_local_version_row_ms_get(b);
	for (size_t k = 0; k < 8; k++) {
		r->writer[2 * k] = digits[w[k] >> 4];
		r->writer[2 * k + 1] = digits[w[k] & 15u];
	}
	r->here = fzn_notes_local_version_row_here_get(b) != 0;
	const size_t n = node_keep(fzn_notes_local_version_row_title_ptr(b), fzn_notes_local_version_row_title_len(b),
	                           r->title, FZN_RPC_NOTES_TITLE_MAX, &cut);
	r->title[n] = '\0';
	return 1;
}

int fzn_rpc_note_versions(fzn_rpc_t *c, const uint8_t id[32], size_t from, fzn_rpc_note_version_t *rows, size_t cap,
                          size_t *count, size_t *total) {
	uint8_t ask[2 + 32 + 4] = { FZN_CMD_NOTES, FZN_NOTES_LOCAL_OP_VERSIONS };
	struct rows_answer a;
	int text = 0;
	*count = *total = 0;
	if (!id || from > UINT32_MAX) return encode_failed(c);
	memcpy(ask + 2, id, 32);
	ask[34] = (uint8_t)(from >> 24);
	ask[35] = (uint8_t)(from >> 16);
	ask[36] = (uint8_t)(from >> 8);
	ask[37] = (uint8_t)from;
	memset(&a, 0, sizeof a);
	a.op = FZN_NOTES_LOCAL_OP_VERSION_ROW;
	a.take = version_take;
	a.out = rows;
	a.cap = cap;
	const int rc = rows_binary(c, ask, sizeof ask, &a, &text);
	if (text) return note_versions_text(c, id, from, rows, cap, count, total);
	if (rc != FZN_RPC_OK) return rc;
	*count = a.count;
	*total = from + a.rows;
	return FZN_RPC_OK;
}

/* AN IMPORT'S PAGE: its counts first, then each refused note as `REASON:
 * TITLE` a line, as the text answer is read. */
static int import_take(struct rows_answer *a, situ_view_t v, unsigned op) {
	fzn_rpc_notes_import_resp_t *out = a->out;
	situ_view_t b;
	if (op == FZN_NOTES_LOCAL_OP_IMPORT_DONE) {
		if (a->count || fzn_notes_local_message_body_import_done_view(v, &b) != SITU_OK) return 0;
		out->imported = fzn_notes_local_import_done_imported_get(b);
		out->already = fzn_notes_local_import_done_already_get(b);
		out->undated = fzn_notes_local_import_done_undated_get(b);
		out->refused = fzn_notes_local_import_done_refused_get(b);
		out->pending = fzn_notes_local_import_done_pending_get(b);
		out->attached = fzn_notes_local_import_done_attached_get(b);
		out->updated = fzn_notes_local_import_done_updated_get(b);
		a->cap = fzn_notes_local_import_done_next_get(b); /* NEXT, kept here */
		a->count = 1;
		return 1;
	}
	if (!a->count || fzn_notes_local_message_body_import_refused_view(v, &b) != SITU_OK) return 0;
	const size_t why_len = fzn_notes_local_import_refused_why_len(b), len = fzn_notes_local_import_refused_title_len(b);
	if (out->refused_titles_len + why_len + 2 + len + 1 >= sizeof out->refused_titles) return 1;
	memcpy(out->refused_titles + out->refused_titles_len, fzn_notes_local_import_refused_why_ptr(b), why_len);
	out->refused_titles_len += why_len;
	memcpy(out->refused_titles + out->refused_titles_len, ": ", 2);
	out->refused_titles_len += 2;
	memcpy(out->refused_titles + out->refused_titles_len, fzn_notes_local_import_refused_title_ptr(b), len);
	out->refused_titles_len += len;
	out->refused_titles[out->refused_titles_len++] = '\n';
	out->refused_titles[out->refused_titles_len] = '\0';
	return 1;
}

int fzn_rpc_notes_import_page(fzn_rpc_t *c, const uint8_t parent[32], const char *path, size_t path_len,
                               size_t from, fzn_rpc_notes_import_resp_t *out, size_t *next) {
	static const uint8_t top[32];
	uint8_t ask[2 + 32 + 4 + 2 + 512];
	char full[512];
	struct rows_answer a;
	int text = 0;
	memset(out, 0, sizeof(*out));
	*next = 0;
	if (!node_abs_path(path, path_len, full, sizeof full))
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "that path cannot be named to the node");
	const size_t full_len = strlen(full);
	if (full_len > 511 || from > UINT32_MAX)
		return node_unasked(c, FZN_RPC_ERR_MALFORMED, "that path is too long to name to the node");
	ask[0] = FZN_CMD_NOTES;
	ask[1] = FZN_NOTES_LOCAL_OP_IMPORT;
	memcpy(ask + 2, parent ? parent : top, 32);
	ask[34] = (uint8_t)(from >> 24);
	ask[35] = (uint8_t)(from >> 16);
	ask[36] = (uint8_t)(from >> 8);
	ask[37] = (uint8_t)from;
	ask[38] = (uint8_t)(full_len >> 8);
	ask[39] = (uint8_t)full_len;
	memcpy(ask + 40, full, full_len);
	memset(&a, 0, sizeof a);
	a.op = FZN_NOTES_LOCAL_OP_IMPORT_DONE;
	a.op2 = FZN_NOTES_LOCAL_OP_IMPORT_REFUSED;
	a.take = import_take;
	a.out = out;
	const int rc = rows_binary(c, ask, 40 + full_len, &a, &text);
	if (text) {
		memset(out, 0, sizeof(*out));
		return notes_import_page_text(c, parent, path, path_len, from, out, next);
	}
	if (rc != FZN_RPC_OK) return rc;
	/* COUNTS SAID, and a page that moved on. */
	if (!a.count || (a.cap && a.cap <= from)) return unreadable(c);
	*next = a.cap;
	return FZN_RPC_OK;
}

struct shared_out {
	fzn_rpc_root_t **roots;
	size_t *room, *count;
};

static int shared_take(struct rows_answer *a, situ_view_t v, unsigned op) {
	struct shared_out *o = a->out;
	situ_view_t b;
	(void)op;
	if (fzn_files_local_message_body_shared_file_view(v, &b) != SITU_OK) return 0;
	if (room_for(a->c, (void **)o->roots, o->room, *o->count + 1, sizeof **o->roots) != FZN_RPC_OK) {
		a->no_room = 1;
		return 1;
	}
	memcpy((*o->roots)[*o->count], fzn_files_local_shared_file_root_ptr(b), FZN_RPC_BLOB_HASH_LEN);
	(*o->count)++;
	return 1;
}

int fzn_rpc_file_shared_with(fzn_rpc_t *c, const char *contact, fzn_rpc_root_t **roots, size_t *room,
                              size_t *count) {
	uint8_t ask[2 + 1 + 64];
	struct shared_out o = { roots, room, count };
	struct rows_answer a;
	int text = 0;
	*count = 0;
	const size_t contact_len = contact ? strlen(contact) : 0;
	if (!contact_len || !node_who_fits(contact_len) || node_stray_space(contact, contact_len))
		return encode_failed(c);
	ask[0] = FZN_CMD_FILES;
	ask[1] = FZN_FILES_LOCAL_OP_SHARED_WITH;
	ask[2] = (uint8_t)contact_len;
	memcpy(ask + 3, contact, contact_len);
	memset(&a, 0, sizeof a);
	a.files = 1;
	a.op = FZN_FILES_LOCAL_OP_SHARED_FILE;
	a.take = shared_take;
	a.out = &o;
	const int rc = rows_binary(c, ask, 3 + contact_len, &a, &text);
	if (text) {
		*count = 0;
		return file_shared_with_text(c, contact, roots, room, count);
	}
	return rc;
}

struct holders_out {
	uint8_t (*prefix)[8];
	int *claimed_here;
};

static int holder_take(struct rows_answer *a, situ_view_t v, unsigned op) {
	struct holders_out *o = a->out;
	situ_view_t b;
	(void)op;
	if (fzn_files_local_message_body_holder_row_view(v, &b) != SITU_OK) return 0;
	/* THIS HOST said apart, the rest kept by their first eight bytes. */
	if (fzn_files_local_holder_row_here_get(b))
		*o->claimed_here = 1;
	else if (a->count < a->cap)
		memcpy(o->prefix[a->count++], fzn_files_local_holder_row_key_ptr(b), 8);
	return 1;
}

int fzn_rpc_library_holders(fzn_rpc_t *c, const uint8_t root[FZN_RPC_BLOB_HASH_LEN], uint8_t (*prefix)[8],
                             size_t cap, size_t *count, size_t *total, int *claimed_here) {
	uint8_t ask[2 + FZN_RPC_BLOB_HASH_LEN] = { FZN_CMD_FILES, FZN_FILES_LOCAL_OP_HOLDERS };
	struct holders_out o = { prefix, claimed_here };
	struct rows_answer a;
	int text = 0;
	*count = 0;
	*total = 0;
	*claimed_here = 0;
	if (!root) return encode_failed(c);
	memcpy(ask + 2, root, FZN_RPC_BLOB_HASH_LEN);
	memset(&a, 0, sizeof a);
	a.files = 1;
	a.op = FZN_FILES_LOCAL_OP_HOLDER_ROW;
	a.take = holder_take;
	a.out = &o;
	a.cap = cap;
	const int rc = rows_binary(c, ask, sizeof ask, &a, &text);
	if (text) {
		*claimed_here = 0;
		return library_holders_text(c, root, prefix, cap, count, total, claimed_here);
	}
	if (rc != FZN_RPC_OK) {
		*claimed_here = 0;
		return rc;
	}
	*count = a.count;
	*total = a.rows;
	return FZN_RPC_OK;
}

/* THE GROUPS, each a run of members its first opens: kept whole, then
 * handed over one group at a time once the answer is read. */
struct members_out {
	uint8_t (*roots)[FZN_RPC_BLOB_HASH_LEN];
	char (*how)[16];
	size_t n, room, groups;
	size_t *start; /* each group's first member */
	size_t start_room, how_room;
};

static int member_take(struct rows_answer *a, situ_view_t v, unsigned op) {
	struct members_out *o = a->out;
	situ_view_t b;
	(void)op;
	if (fzn_files_local_message_body_dup_member_view(v, &b) != SITU_OK) return 0;
	const int first = fzn_files_local_dup_member_first_get(b) != 0;
	if (!first && !o->groups) return 0; /* a member before any group */
	if (room_for(a->c, (void **)&o->roots, &o->room, o->n + 1, sizeof *o->roots) != FZN_RPC_OK) {
		a->no_room = 1;
		return 1;
	}
	if (first) {
		if (room_for(a->c, (void **)&o->start, &o->start_room, o->groups + 1, sizeof *o->start) != FZN_RPC_OK
		    || room_for(a->c, (void **)&o->how, &o->how_room, o->groups + 1, sizeof *o->how) != FZN_RPC_OK) {
			a->no_room = 1;
			return 1;
		}
		const size_t how_len = fzn_files_local_dup_member_how_len(b);
		o->start[o->groups] = o->n;
		memcpy(o->how[o->groups], fzn_files_local_dup_member_how_ptr(b), how_len);
		o->how[o->groups][how_len] = '\0';
		o->groups++;
	}
	memcpy(o->roots[o->n++], fzn_files_local_dup_member_root_ptr(b), FZN_RPC_BLOB_HASH_LEN);
	return 1;
}

int fzn_rpc_library_duplicates(fzn_rpc_t *c, size_t from, size_t *total, size_t *next, fzn_rpc_duplicates_fn each,
                               void *ctx) {
	uint8_t ask[2 + 4] = { FZN_CMD_FILES, FZN_FILES_LOCAL_OP_DUP_GROUPS };
	struct members_out o;
	struct rows_answer a;
	int text = 0, rc;
	if (!total || !next || !each) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "nothing to hand the groups to");
	*total = 0;
	*next = from;
	if (from > UINT32_MAX) return encode_failed(c);
	ask[2] = (uint8_t)(from >> 24);
	ask[3] = (uint8_t)(from >> 16);
	ask[4] = (uint8_t)(from >> 8);
	ask[5] = (uint8_t)from;
	memset(&o, 0, sizeof o);
	memset(&a, 0, sizeof a);
	a.files = 1;
	a.op = FZN_FILES_LOCAL_OP_DUP_MEMBER;
	a.take = member_take;
	a.out = &o;
	rc = rows_binary(c, ask, sizeof ask, &a, &text);
	if (text) rc = library_duplicates_text(c, from, total, next, each, ctx);
	else if (rc == FZN_RPC_OK) {
		*total = from + o.groups;
		for (size_t g = 0; g < o.groups; g++) {
			const size_t end = g + 1 < o.groups ? o.start[g + 1] : o.n;
			/* A GROUP IS TWO COPIES AT LEAST. */
			if (end - o.start[g] < 2) {
				rc = unreadable(c);
				break;
			}
			(*next)++;
			if (!each(ctx, o.how[g], (const uint8_t (*)[FZN_RPC_BLOB_HASH_LEN])o.roots + o.start[g], end - o.start[g]))
				break;
		}
	}
	free(o.roots);
	free(o.how);
	free(o.start);
	return rc;
}

struct copies_out {
	fzn_rpc_duplicate_copy_fn each;
	void *ctx;
	size_t *next;
};

static int copy_take(struct rows_answer *a, situ_view_t v, unsigned op) {
	struct copies_out *o = a->out;
	fzn_rpc_duplicate_copy_t copy;
	situ_view_t b;
	(void)op;
	if (fzn_files_local_message_body_dup_copy_row_view(v, &b) != SITU_OK) return 0;
	if (a->stop) return 1; /* the caller had enough: counted, not handed over */
	memset(&copy, 0, sizeof copy);
	memcpy(copy.root, fzn_files_local_dup_copy_row_root_ptr(b), FZN_RPC_BLOB_HASH_LEN);
	memcpy(copy.trump, fzn_files_local_dup_copy_row_trump_ptr(b), FZN_RPC_BLOB_HASH_LEN);
	memcpy(copy.how, fzn_files_local_dup_copy_row_how_ptr(b), fzn_files_local_dup_copy_row_how_len(b));
	copy.bytes = fzn_files_local_dup_copy_row_bytes_get(b);
	copy.duration_ms = fzn_files_local_dup_copy_row_duration_ms_get(b);
	copy.width = fzn_files_local_dup_copy_row_width_get(b);
	copy.height = fzn_files_local_dup_copy_row_height_get(b);
	const unsigned lossless = fzn_files_local_dup_copy_row_lossless_get(b);
	copy.lossless = lossless == 2 ? -1 : (int)lossless;
	copy.here = fzn_files_local_dup_copy_row_here_get(b);
	copy.holders = fzn_files_local_dup_copy_row_holders_get(b);
	copy.kept = fzn_files_local_dup_copy_row_kept_get(b);
	(*o->next)++;
	if (!o->each(o->ctx, &copy)) a->stop = 1;
	return 1;
}

int fzn_rpc_library_duplicate_copies(fzn_rpc_t *c, size_t from, size_t *total, size_t *next,
                                     fzn_rpc_duplicate_copy_fn each, void *ctx) {
	uint8_t ask[2 + 4] = { FZN_CMD_FILES, FZN_FILES_LOCAL_OP_DUP_COPIES };
	struct copies_out o = { each, ctx, next };
	struct rows_answer a;
	int text = 0;
	if (!total || !next || !each) return node_unasked(c, FZN_RPC_ERR_MALFORMED, "nothing to hand the copies to");
	*total = 0;
	*next = from;
	if (from > UINT32_MAX) return encode_failed(c);
	ask[2] = (uint8_t)(from >> 24);
	ask[3] = (uint8_t)(from >> 16);
	ask[4] = (uint8_t)(from >> 8);
	ask[5] = (uint8_t)from;
	memset(&a, 0, sizeof a);
	a.files = 1;
	a.op = FZN_FILES_LOCAL_OP_DUP_COPY_ROW;
	a.take = copy_take;
	a.out = &o;
	const int rc = rows_binary(c, ask, sizeof ask, &a, &text);
	if (text) {
		*next = from;
		return library_duplicate_copies_text(c, from, total, next, each, ctx);
	}
	if (rc != FZN_RPC_OK) return rc;
	*total = from + a.rows;
	return FZN_RPC_OK;
}
