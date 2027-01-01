/* See handover.h. */

#include "handover.h"
#include "settings.h"
#include "../wire/generated/reconcile_wire.h"
#include "../wire/generated/reconcile_wire_build.h"

#include <stdlib.h>
#include <string.h>

#define QUERY_MAX (4u + FZN_HANDOVER_ROWS_MAX * FZN_HANDOVER_ROW_LEN)
#define HELD_MAX (4u + FZN_HANDOVER_ROWS_MAX)
#define PUT_HEAD 5u

/* WHAT IS ASKED ABOUT, and what it is called. A slot's reason is beside it. */
static const struct {
	uint8_t slot;
	uint8_t rule;
	const char *word;
} SORTED[] = {
	/* Files and texts, by root. */
	{ FZN_HANDOVER_BLOBS, FZN_HANDOVER_THERE, "files" },

	/* WHAT A PERSON WROTE OR WAS SENT. A note's row is its writer's latest, so
	 * another one there means one of the two has news to hear. */
	{ FZN_PERSIST_NOTE, FZN_HANDOVER_SAME, "notes" },
	{ FZN_PERSIST_NOTE_WRAP, FZN_HANDOVER_SAME, "notes' keys" },
	{ FZN_PERSIST_NOTE_SHARE, FZN_HANDOVER_THERE, "notes shared" },
	{ FZN_PERSIST_SHARED_NOTE, FZN_HANDOVER_THERE, "notes shared with you" },
	{ FZN_PERSIST_NOTE_HISTORY, FZN_HANDOVER_THERE, "notes' earlier versions" },
	{ FZN_PERSIST_CONVERSATION_KEY, FZN_HANDOVER_THERE, "messages' keys" },
	{ FZN_PERSIST_MESSAGE_LINE, FZN_HANDOVER_THERE, "messages" },
	{ FZN_PERSIST_FILE_REF, FZN_HANDOVER_SAME, "files' keys" },
	{ FZN_PERSIST_CONTACT, FZN_HANDOVER_THERE, "contacts" },
	{ FZN_PERSIST_GROUP_ACT, FZN_HANDOVER_THERE, "groups" },
	{ FZN_PERSIST_SETTING, FZN_HANDOVER_SAME, "settings" },

	/* WHO IS WHO, so that nothing said here is unsaid by leaving. */
	{ FZN_PERSIST_VOTE, FZN_HANDOVER_THERE, "revocations" },
	{ FZN_PERSIST_VOTE_KEPT, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_ROOT_CHANGE, FZN_HANDOVER_THERE, "devices in charge" },
	{ FZN_PERSIST_TRUSTED, FZN_HANDOVER_THERE, "devices in charge" },
	{ FZN_PERSIST_GRANT, FZN_HANDOVER_THERE, "devices" },
	{ FZN_PERSIST_ROSTER, FZN_HANDOVER_THERE, "contacts" },
	{ FZN_PERSIST_SUCCESSION, FZN_HANDOVER_THERE, "devices replaced" },
	{ FZN_PERSIST_ADMIN_CONFIRM, FZN_HANDOVER_THERE, "confirmations" },
	{ FZN_PERSIST_ADMIN_RETENTION, FZN_HANDOVER_THERE, "retention rules" },

	/* THIS HOST'S OWN: its keys, its peers, and what it keeps of them. */
	{ FZN_PERSIST_TRUST, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_OWN_PREKEY, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_PEER, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_SEND_CHAIN, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_RECV_CHAIN, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_NODE_PEER, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_OWN_IDENTITY, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_PAIRED_NODE, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_ISSUED_REVOCATION, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_OWN_ROOT, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_OWN_ADMIN, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_SIBLING_PREKEY, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_HOST_HEARD, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_LAST_WAY, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_HOST_UNLINKED, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_ROOT_AT, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_LOG_RULE, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_STAGE, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_LOST, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_RING_REFUSED, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_DOOR, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_VISITED, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_POWER, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_DRAFT, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_NOTE_PARTNER, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_NOTE_PURGE, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_NOTE_PURGE_HOSTS, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_NOTE_ASKED, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_NOTE_PURGED, FZN_HANDOVER_OWN, "" },

	/* WHERE EACH STREAM STANDS HERE, which another host keeps of its own. */
	{ FZN_PERSIST_OP_BYTES, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_JOURNAL_SPINE, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_JOURNAL_BASE, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_GROUP_LOST, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_GROUP_LINE_HEAD, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_GROUP_LINE_WATER, FZN_HANDOVER_OWN, "" },

	/* MADE AGAIN from what is asked: a line's index and marks, a bucket's
	 * counts, a group as its acts say it, who sent a line and as it came. */
	{ FZN_PERSIST_MESSAGE_STATE, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_MESSAGE_INDEX, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_MESSAGE_LETGO, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_MESSAGE_SLIP, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_BUCKET, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_BUCKET_IDS, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_BUCKET_ITEM, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_ATTACHMENT, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_FILE_HOLD, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_GROUP, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_GROUP_LABEL, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_GROUP_EPOCH, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_GROUP_LINE, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_GROUP_LINE_SENDER, FZN_HANDOVER_OWN, "" },

	/* ASKED FOR AGAIN of whoever it came from: a contact's devices and what
	 * its estate says, their picture, and this person's own, which the setting
	 * names; requests, which are sent again, and telemetry. */
	{ FZN_PERSIST_PERSON_PICTURE, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_GROUP_PICTURE, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_PERSON_NAME, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_GROUP_CODE, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_GROUP_JOIN, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_CONTACT_MEET, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_ROUTING, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_CONTACT_DEVICE, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_CONTACT_HEARD, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_LINE_FROM, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_RULE_LOAD, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_CONTACT_REVOCATION, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_CONTACT_ESTATE, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_CONTACT_REQUEST, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_CONTACT_ASKED, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_CONTACT_REFUSED, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_STREAM_RECORD, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_STREAM_HEAD, FZN_HANDOVER_OWN, "" },
	{ FZN_PERSIST_STREAM_GRANT, FZN_HANDOVER_OWN, "" },

	/* WHAT A HOST SHARES OF THE FILES IT HOLDS: the file itself is asked. */
	{ FZN_PERSIST_FILE_SHARE, FZN_HANDOVER_THERE, "files shared" },

	/* WHERE THIS HOST PULLS a share from that it was handed a card for: what came
	 * of it is asked, and a contact's is pulled by every device without one. */
	{ FZN_PERSIST_RECEIVED_SHARE, FZN_HANDOVER_OWN, "" },
};

static int sorted_at(unsigned slot)
{
	size_t i;

	for (i = 0; i < sizeof(SORTED) / sizeof(SORTED[0]); i++)
		if (SORTED[i].slot == slot)
			return (int)i;
	return -1;
}

fzn_handover_rule_t fzn_handover_rule(unsigned slot)
{
	const int i = sorted_at(slot);

	return i < 0 ? FZN_HANDOVER_UNSORTED : (fzn_handover_rule_t)SORTED[i].rule;
}

const char *fzn_handover_word(unsigned slot)
{
	const int i = sorted_at(slot);

	return i < 0 ? "" : SORTED[i].word;
}

const char *fzn_handover_err_str(fzn_handover_err_t err)
{
	switch (err) {
	case FZN_HANDOVER_DONE:
		return "done";
	case FZN_HANDOVER_MORE:
		return "more to ask";
	case FZN_HANDOVER_ERR_MALFORMED:
		return "malformed";
	case FZN_HANDOVER_ERR_NO_ANSWER:
		return "it did not answer";
	case FZN_HANDOVER_ERR_SHAPE:
		return "it does not know the question: its fuzznet is older than this one";
	case FZN_HANDOVER_ERR_STORE:
		return "this host's own store would not be read";
	}
	return "unknown";
}

static int asked_about(unsigned slot)
{
	const fzn_handover_rule_t rule = fzn_handover_rule(slot);

	return rule == FZN_HANDOVER_THERE || rule == FZN_HANDOVER_SAME;
}

/* ---- answering ------------------------------------------------------------- */

static uint8_t value[FZN_HANDOVER_VALUE_MAX];

/* THE HASH of the row of (slot, subject) into `out`: 1, or 0 for none here or
 * one that would not be read. */
static int row_hash(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, unsigned slot,
                    const uint8_t *subject, uint8_t out[32])
{
	size_t len = 0, head = 0;
	int ok;

	ok = store->load(store->ctx, (fzn_persist_slot_t)slot, subject, value, sizeof(value), &len)
	     && len <= sizeof(value);
	/* A SETTING AS IT WAS SIGNED, without when this host learned it. */
	if (ok && slot == FZN_PERSIST_SETTING)
		head = fzn_node_settings_row_setting(value, len);
	ok = ok && hash->hash(hash->ctx, out, 32u, value + head, len - head);
	/* A KEY may have been among them. */
	fzn_wipe(value, len <= sizeof(value) ? len : sizeof(value));
	return ok;
}

static size_t answer_card(const fzn_handover_server_t *srv, size_t request_len, uint8_t *reply, size_t reply_cap)
{
	static uint8_t card[2048];
	uint32_t wrote = 0;
	const size_t n = request_len == 2u && srv->card ? srv->card(srv->ctx, card, sizeof(card)) : 0u;

	if (!n || n > sizeof(card)
	    || fzn_reconcile_wire_fzn_reconcile_card_build(reply, (uint32_t)reply_cap, (uint8_t)FZN_CMD_RECONCILE,
	                                                   FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_CARD, card, (uint32_t)n,
	                                                   &wrote)
	               != SITU_OK)
		return 0;
	return wrote;
}

static size_t answer_leave(const fzn_handover_server_t *srv, size_t request_len, uint8_t *reply, size_t reply_cap)
{
	uint32_t wrote = 0;
	unsigned more = 0;
	fzn_handover_leaves_t said;

	if (request_len != 2u || !srv->leave)
		return 0;
	said = srv->leave(srv->ctx, &more);
	if (said != FZN_HANDOVER_LEAVES_WAITS)
		more = 0;
	if (fzn_reconcile_wire_fzn_reconcile_leave_build(reply, (uint32_t)reply_cap, (uint8_t)FZN_CMD_RECONCILE,
	                                                 FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_LEAVE, (uint8_t)said,
	                                                 (uint8_t)(more > 255u ? 255u : more), &wrote)
	    != SITU_OK)
		return 0;
	return wrote;
}

static size_t answer_put(const fzn_handover_server_t *srv, const uint8_t *request, size_t request_len,
                         uint8_t *reply, size_t reply_cap)
{
	situ_msg_t m;
	situ_view_t v;
	uint32_t wrote = 0, n;
	uint8_t has = FZN_RECONCILE_HAS_NO;
	unsigned slot;

	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_reconcile_wire_fzn_reconcile_row_put_view(&m, 0u, (uint32_t)request_len, &v) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_row_put_validate(v) != SITU_OK)
		return 0;
	slot = fzn_reconcile_wire_fzn_reconcile_row_put_slot_get(v);
	n = fzn_reconcile_wire_fzn_reconcile_row_put_len_get(v);
	if (!asked_about(slot) || request_len != PUT_HEAD + n)
		return 0;
	if (srv->take && srv->take(srv->ctx, slot, fzn_reconcile_wire_fzn_reconcile_row_put_bytes_ptr(v), n))
		has = FZN_RECONCILE_HAS_SAME;
	if (fzn_reconcile_wire_fzn_reconcile_held_build(reply, (uint32_t)reply_cap, (uint8_t)FZN_CMD_RECONCILE,
	                                                FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_HELD, (uint8_t)slot, &has, 1u,
	                                                &wrote)
	    != SITU_OK)
		return 0;
	return wrote;
}

size_t fzn_handover_answer(const fzn_handover_server_t *srv, const uint8_t *request, size_t request_len,
                           uint8_t *reply, size_t reply_cap)
{
	uint8_t has[FZN_HANDOVER_ROWS_MAX], mine[32];
	situ_msg_t m;
	situ_view_t v, row;
	uint32_t wrote = 0;
	unsigned slot, i, n;

	if (!srv || !srv->store || !srv->store->load || !srv->hash || !srv->hash->hash || !request || !reply
	    || request_len < 2u || request_len > PUT_HEAD + FZN_HANDOVER_OFFER_MAX || request[0] != (uint8_t)FZN_CMD_RECONCILE)
		return 0;
	if (request[1] == (uint8_t)FZN_RECONCILE_CARD_QUERY)
		return answer_card(srv, request_len, reply, reply_cap);
	if (request[1] == (uint8_t)FZN_RECONCILE_LEAVE_QUERY)
		return answer_leave(srv, request_len, reply, reply_cap);
	if (request[1] == (uint8_t)FZN_RECONCILE_ROW_PUT)
		return answer_put(srv, request, request_len, reply, reply_cap);
	if (request[1] != (uint8_t)FZN_RECONCILE_HELD_QUERY || request_len > QUERY_MAX)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_reconcile_wire_fzn_reconcile_held_query_view(&m, 0u, (uint32_t)request_len, &v) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_held_query_validate(v) != SITU_OK)
		return 0;
	slot = fzn_reconcile_wire_fzn_reconcile_held_query_slot_get(v);
	n = fzn_reconcile_wire_fzn_reconcile_held_query_count_get(v);
	/* A SLOT THAT IS THIS HOST'S OWN is not asked about: that it holds a key,
	 * or who it marked lost, is nobody else's. */
	if (!asked_about(slot) || n > FZN_HANDOVER_ROWS_MAX || request_len != 4u + n * FZN_HANDOVER_ROW_LEN)
		return 0;
	for (i = 0; i < n; i++) {
		const uint8_t *subject;

		if (fzn_reconcile_wire_fzn_reconcile_held_query_rows_at(v, i, &row) != SITU_OK)
			return 0;
		subject = fzn_reconcile_wire_fzn_reconcile_row_subject_ptr(row);
		if (slot == FZN_HANDOVER_BLOBS)
			has[i] = srv->blob && srv->blob(srv->ctx, subject) ? FZN_RECONCILE_HAS_SAME : FZN_RECONCILE_HAS_NO;
		else if (!row_hash(srv->store, srv->hash, slot, subject, mine))
			has[i] = FZN_RECONCILE_HAS_NO;
		else
			has[i] = memcmp(mine, fzn_reconcile_wire_fzn_reconcile_row_hash_ptr(row), 32u) == 0
			                 ? FZN_RECONCILE_HAS_SAME
			                 : FZN_RECONCILE_HAS_ANOTHER;
	}
	if (fzn_reconcile_wire_fzn_reconcile_held_build(reply, (uint32_t)reply_cap, (uint8_t)FZN_CMD_RECONCILE,
	                                                FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_HELD, (uint8_t)slot, has, n,
	                                                &wrote)
	    != SITU_OK)
		return 0;
	return wrote;
}

/* ---- asking ---------------------------------------------------------------- */

void fzn_handover_begin(fzn_handover_t *h)
{
	if (!h)
		return;
	h->slot = FZN_HANDOVER_BLOBS;
	h->n = h->at = h->asked = h->lacking_all = 0;
	h->under_way = 0;
	memset(h->lacking, 0, sizeof(h->lacking));
}

void fzn_handover_free(fzn_handover_t *h)
{
	if (!h)
		return;
	free(h->subjects);
	h->subjects = NULL;
	h->cap = 0;
	fzn_handover_begin(h);
}

/* ONE ROW'S SUBJECT KEPT, for the walk to be over before the store is read. */
struct gather {
	fzn_handover_t *h;
	int short_of_room;
};

static int gathered(void *arg, const uint8_t subject[32])
{
	struct gather *g = (struct gather *)arg;
	fzn_handover_t *h = g->h;

	if (h->n == h->cap) {
		const size_t cap = h->cap ? h->cap * 2u : 256u;
		uint8_t *more = cap > h->cap && cap <= SIZE_MAX / 32u ? realloc(h->subjects, cap * 32u) : NULL;

		if (!more) {
			g->short_of_room = 1;
			return 0;
		}
		h->subjects = more;
		h->cap = cap;
	}
	memcpy(h->subjects + h->n++ * 32u, subject, 32u);
	return 1;
}

/* THE ROWS OF `h->slot`, listed. */
static int listed(fzn_handover_t *h)
{
	struct gather g = { h, 0 };

	h->n = h->at = 0;
	if (h->slot == FZN_HANDOVER_BLOBS)
		return !h->blobs || (h->blobs(h->ctx, gathered, &g) && !g.short_of_room);
	return fzn_persist_each(h->store, (fzn_persist_slot_t)h->slot, gathered, &g) && !g.short_of_room;
}

/* THE ANSWER of `n` in `reply`, to a question about `slot`: where its `has` are, or
 * NULL for what is no such answer. */
static const uint8_t *held_read(uint8_t *reply, size_t reply_len, unsigned slot, size_t n)
{
	situ_msg_t m;
	situ_view_t v;

	if (reply_len != 4u + n)
		return NULL;
	situ_msg_init(&m, reply, (uint32_t)reply_len);
	if (fzn_reconcile_wire_fzn_reconcile_held_view(&m, 0u, (uint32_t)reply_len, &v) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_held_validate(v) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_held_slot_get(v) != slot
	    || fzn_reconcile_wire_fzn_reconcile_held_count_get(v) != n)
		return NULL;
	return fzn_reconcile_wire_fzn_reconcile_held_has_ptr(v);
}

/* WHETHER IT HAS IT NOW, offered: 1, or 0 for one not offered or not taken. */
static int offered(fzn_handover_t *h, const uint8_t *subject, fzn_reconcile_ask_t ask, void *ask_ctx,
                   uint8_t *reply, size_t reply_cap)
{
	static uint8_t bytes[FZN_HANDOVER_OFFER_MAX];
	uint8_t request[PUT_HEAD + FZN_HANDOVER_OFFER_MAX];
	const uint8_t *has;
	size_t n, reply_len = 0;
	uint32_t wrote = 0;

	if (!h->offer || !(n = h->offer(h->ctx, h->slot, subject, bytes, sizeof(bytes))) || n > sizeof(bytes)
	    || fzn_reconcile_wire_fzn_reconcile_row_put_build(request, sizeof(request), (uint8_t)FZN_CMD_RECONCILE,
	                                                      FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_ROW_PUT,
	                                                      (uint8_t)h->slot, bytes, (uint32_t)n, &wrote)
	               != SITU_OK
	    || !ask(ask_ctx, request, wrote, reply, reply_cap, &reply_len))
		return 0;
	has = held_read(reply, reply_len, h->slot, 1u);
	return has && has[0] == FZN_RECONCILE_HAS_SAME;
}

fzn_handover_err_t fzn_handover_step(fzn_handover_t *h, fzn_reconcile_ask_t ask, void *ask_ctx,
                                     uint8_t *reply, size_t reply_cap)
{
	uint8_t rows[FZN_HANDOVER_ROWS_MAX * FZN_HANDOVER_ROW_LEN], request[QUERY_MAX], told[FZN_HANDOVER_ROWS_MAX];
	uint32_t wrote = 0;
	size_t reply_len = 0, i, n = 0, next, gone = 0, unread = 0;
	const uint8_t *has;

	if (!h || !h->store || !h->store->load || !h->hash || !h->hash->hash || !ask || !reply || reply_cap < HELD_MAX)
		return FZN_HANDOVER_ERR_MALFORMED;
	/* THE NEXT SLOT WITH A ROW. One nobody sorted is read as any a person
	 * would miss, and answered by none: so it holds the leaving up. */
	for (;;) {
		if (!h->under_way) {
			if (h->slot >= FZN_PERSIST_SLOT_END)
				return FZN_HANDOVER_DONE;
			if (fzn_handover_rule(h->slot) == FZN_HANDOVER_OWN) {
				h->slot++;
				continue;
			}
			if (!listed(h))
				return FZN_HANDOVER_ERR_STORE;
			h->under_way = 1;
		}
		if (h->at < h->n)
			break;
		h->under_way = 0;
		h->slot++;
	}
	if (fzn_handover_rule(h->slot) == FZN_HANDOVER_UNSORTED) {
		h->lacking[h->slot] += h->n - h->at;
		h->lacking_all += h->n - h->at;
		h->asked += h->n - h->at;
		h->at = h->n;
		return FZN_HANDOVER_MORE;
	}
	for (next = h->at; next < h->n && n < FZN_HANDOVER_ROWS_MAX; next++) {
		const uint8_t *subject = h->subjects + next * 32u;
		uint8_t *row = rows + n * FZN_HANDOVER_ROW_LEN;
		size_t len = 0;

		if (h->own && h->own(h->ctx, h->slot, subject)) {
			gone++;
			continue;
		}
		memcpy(row, subject, 32u);
		memset(row + 32u, 0, 32u);
		if (h->slot != FZN_HANDOVER_BLOBS && !row_hash(h->store, h->hash, h->slot, subject, row + 32u)) {
			/* GONE SINCE IT WAS LISTED, as a trim takes it: nobody's to
			 * have. One there and not read is not had. */
			if (h->store->load(h->store->ctx, (fzn_persist_slot_t)h->slot, subject, value, sizeof(value), &len))
				unread++;
			else
				gone++;
			continue;
		}
		n++;
	}
	if (n) {
		if (fzn_reconcile_wire_fzn_reconcile_held_query_build(request, sizeof(request), (uint8_t)FZN_CMD_RECONCILE,
		                                                      FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_HELD_QUERY,
		                                                      (uint8_t)h->slot, rows,
		                                                      (uint32_t)(n * FZN_HANDOVER_ROW_LEN), &wrote)
		    != SITU_OK)
			return FZN_HANDOVER_ERR_MALFORMED;
		if (!ask(ask_ctx, request, wrote, reply, reply_cap, &reply_len))
			return FZN_HANDOVER_ERR_NO_ANSWER;
		if (!(has = held_read(reply, reply_len, h->slot, n)))
			return FZN_HANDOVER_ERR_SHAPE;
		/* COPIED, as what is offered is answered where this stands. */
		memcpy(told, has, n);
		for (i = 0; i < n; i++) {
			const uint8_t *subject = rows + i * FZN_HANDOVER_ROW_LEN;

			if (told[i] == FZN_RECONCILE_HAS_SAME
			    || (told[i] == FZN_RECONCILE_HAS_ANOTHER && fzn_handover_rule(h->slot) == FZN_HANDOVER_THERE)
			    || offered(h, subject, ask, ask_ctx, reply, reply_cap))
				continue;
			unread++;
			if (h->lacked)
				h->lacked(h->ctx, h->slot, subject);
		}
	}
	h->lacking[h->slot] += unread;
	h->lacking_all += unread;
	h->asked += next - h->at - gone;
	h->at = next;
	return FZN_HANDOVER_MORE;
}

fzn_handover_err_t fzn_handover_card(fzn_reconcile_ask_t ask, void *ask_ctx, uint8_t *out, size_t cap,
                                     size_t *len, uint8_t *reply, size_t reply_cap)
{
	const uint8_t request[2] = { (uint8_t)FZN_CMD_RECONCILE, (uint8_t)FZN_RECONCILE_CARD_QUERY };
	size_t reply_len = 0;
	situ_msg_t m;
	situ_view_t v;
	uint32_t n;

	if (!ask || !out || !len || !reply)
		return FZN_HANDOVER_ERR_MALFORMED;
	*len = 0;
	if (!ask(ask_ctx, request, sizeof(request), reply, reply_cap, &reply_len))
		return FZN_HANDOVER_ERR_NO_ANSWER;
	situ_msg_init(&m, reply, (uint32_t)reply_len);
	if (fzn_reconcile_wire_fzn_reconcile_card_view(&m, 0u, (uint32_t)reply_len, &v) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_card_validate(v) != SITU_OK)
		return FZN_HANDOVER_ERR_SHAPE;
	n = fzn_reconcile_wire_fzn_reconcile_card_len_get(v);
	if (reply_len != 4u + n || n > cap)
		return FZN_HANDOVER_ERR_SHAPE;
	memcpy(out, fzn_reconcile_wire_fzn_reconcile_card_bytes_ptr(v), n);
	*len = n;
	return FZN_HANDOVER_DONE;
}

fzn_handover_err_t fzn_handover_leave(fzn_reconcile_ask_t ask, void *ask_ctx, fzn_handover_leaves_t *said,
                                      unsigned *more, uint8_t *reply, size_t reply_cap)
{
	const uint8_t request[2] = { (uint8_t)FZN_CMD_RECONCILE, (uint8_t)FZN_RECONCILE_LEAVE_QUERY };
	size_t reply_len = 0;
	situ_msg_t m;
	situ_view_t v;

	if (!ask || !said || !more || !reply)
		return FZN_HANDOVER_ERR_MALFORMED;
	*said = FZN_HANDOVER_LEAVES_NOT_MINE;
	*more = 0;
	if (!ask(ask_ctx, request, sizeof(request), reply, reply_cap, &reply_len))
		return FZN_HANDOVER_ERR_NO_ANSWER;
	situ_msg_init(&m, reply, (uint32_t)reply_len);
	if (reply_len != 4u || fzn_reconcile_wire_fzn_reconcile_leave_view(&m, 0u, &v) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_leave_validate(v) != SITU_OK)
		return FZN_HANDOVER_ERR_SHAPE;
	*said = (fzn_handover_leaves_t)fzn_reconcile_wire_fzn_reconcile_leave_said_get(v);
	*more = fzn_reconcile_wire_fzn_reconcile_leave_more_get(v);
	return FZN_HANDOVER_DONE;
}
