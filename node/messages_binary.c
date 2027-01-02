/* Every conversation's newest line and count in binary: messages_binary.h, sec 1155. */
#include "messages_binary.h"

#include <stdint.h>
#include <string.h>

#include "../wire/cmd.h"
#include "../wire/generated/messages_local.h"
#include "../wire/generated/messages_local_build.h"
#include "../wire/status.h"
#include "messages.h"

#include <stdio.h>

static int status(fzn_node_messages_put_t put, void *ctx, fzn_status_t code, const char *why)
{
	uint8_t out[FZN_STATUS_LEN_MAX];
	size_t n = fzn_status_write(out, sizeof(out), code, why);

	return n && put(ctx, out, n);
}

struct rows {
	fzn_node_messages_put_t put;
	void *ctx;
	int ok;
	/* WHOSE KEY WROTE EACH LINE said, sec 2411, and the last one said. */
	int writers, writer_said;
	uint8_t writer[FZN_PUBKEY_LEN];
};

static void newest_one(void *ctx, const fzn_node_newest_t *l)
{
	struct rows *w = ctx;
	uint8_t row[FZN_NODE_MESSAGES_BINARY_MAX], out[FZN_NODE_MESSAGES_BINARY_MAX + 8u];
	uint32_t row_len = 0, n = 0;

	if (!w->ok)
		return;
	w->ok = l->sender_len <= 64u && l->text_len <= 1024u
	        && fzn_messages_local_newest_row_build(row, sizeof(row), l->key, l->stime_ms,
	                                               (uint8_t)(l->outgoing ? 1 : 0),
	                                               (fzn_messages_local_kind_t)l->kind,
	                                               (const uint8_t *)l->sender, (uint32_t)l->sender_len,
	                                               (const uint8_t *)l->text, (uint32_t)l->text_len,
	                                               (uint8_t)l->call_outcome, (uint8_t)l->call_kinds,
	                                               l->call_seconds, &row_len)
	                   == SITU_OK
	        && fzn_messages_local_message_build_newest_row(out, sizeof(out), (uint8_t)FZN_CMD_MESSAGES, row,
	                                                       row_len, &n)
	                   == SITU_OK
	        && w->put(w->ctx, out, n);
}

static void unread_one(void *ctx, const uint8_t key[FZN_PUBKEY_LEN], size_t count, int more)
{
	struct rows *w = ctx;
	uint8_t row[64], out[80];
	uint32_t row_len = 0, n = 0;

	if (!w->ok)
		return;
	w->ok = fzn_messages_local_unread_row_build(row, sizeof(row), key,
	                                            (uint32_t)(count > UINT32_MAX ? UINT32_MAX : count),
	                                            (uint8_t)(more ? 1 : 0), &row_len)
	                == SITU_OK
	        && fzn_messages_local_message_build_unread_row(out, sizeof(out), (uint8_t)FZN_CMD_MESSAGES, row,
	                                                       row_len, &n)
	                   == SITU_OK
	        && w->put(w->ctx, out, n);
}

static void named_one(void *ctx, const uint8_t key[FZN_PUBKEY_LEN], const uint8_t id[FZN_MESSAGE_ID_LEN],
                      uint64_t stime_ms, int tell)
{
	struct rows *w = ctx;
	uint8_t row[64], out[80];
	uint32_t row_len = 0, n = 0;

	if (!w->ok)
		return;
	w->ok = fzn_messages_local_named_row_build(row, sizeof(row), key, id, stime_ms, (uint8_t)(tell ? 1 : 0), &row_len)
	                == SITU_OK
	        && fzn_messages_local_message_build_named_row(out, sizeof(out), (uint8_t)FZN_CMD_MESSAGES, row, row_len, &n)
	                   == SITU_OK
	        && w->put(w->ctx, out, n);
}

static void kept_id_one(void *ctx, const uint8_t id[FZN_MESSAGE_ID_LEN], int outgoing, uint64_t kept_ms)
{
	struct rows *w = ctx;
	uint8_t row[64], out[72];
	uint32_t row_len = 0, n = 0;

	if (!w->ok)
		return;
	w->ok = fzn_messages_local_kept_id_build(row, sizeof(row), id, (uint8_t)(outgoing ? 1 : 0), kept_ms, &row_len) == SITU_OK
	        && fzn_messages_local_message_build_kept_id(out, sizeof(out), (uint8_t)FZN_CMD_MESSAGES, row, row_len, &n)
	                   == SITU_OK
	        && w->put(w->ctx, out, n);
}

static void heard_one(void *ctx, const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	struct rows *w = ctx;
	uint8_t row[32], out[40];
	uint32_t row_len = 0, n = 0;

	if (!w->ok)
		return;
	w->ok = fzn_messages_local_heard_row_build(row, sizeof(row), id, &row_len) == SITU_OK
	        && fzn_messages_local_message_build_heard_row(out, sizeof(out), (uint8_t)FZN_CMD_MESSAGES, row, row_len, &n)
	                   == SITU_OK
	        && w->put(w->ctx, out, n);
}

static int later_one(void *ctx, const fzn_node_later_t *l)
{
	struct rows *w = ctx;
	uint8_t row[FZN_NODE_MESSAGES_BINARY_MAX], out[FZN_NODE_MESSAGES_BINARY_MAX + 8u];
	uint32_t row_len = 0, n = 0;

	w->ok = l->name_len <= 64u && l->text_len <= 512u
	        && fzn_messages_local_later_row_build(row, sizeof(row), l->key, l->id, (uint8_t)(l->group ? 1 : 0),
	                                              (uint8_t)(l->readable ? 1 : 0), (uint8_t)l->state, l->due_ms, l->went_ms,
	                                              (const uint8_t *)l->name, (uint32_t)l->name_len, (const uint8_t *)l->text,
	                                              (uint32_t)l->text_len, &row_len)
	                   == SITU_OK
	        && fzn_messages_local_message_build_later_row(out, sizeof(out), (uint8_t)FZN_CMD_MESSAGES, row, row_len, &n)
	                   == SITU_OK
	        && w->put(w->ctx, out, n);
	return w->ok;
}

static int kept_one(void *ctx, const fzn_node_kept_t *k)
{
	struct rows *w = ctx;
	uint8_t row[FZN_NODE_MESSAGES_BINARY_MAX], out[FZN_NODE_MESSAGES_BINARY_MAX + 8u];
	uint32_t row_len = 0, n = 0;

	w->ok = k->name_len <= 64u && k->sender_len <= 64u && k->text_len <= 512u
	        && fzn_messages_local_kept_row_build(row, sizeof(row), k->key, k->id, (uint8_t)(k->group ? 1 : 0),
	                                             (uint8_t)(k->outgoing ? 1 : 0), (uint8_t)(k->here ? 1 : 0),
	                                             (uint8_t)(k->readable ? 1 : 0), k->kept_ms, k->stime_ms,
	                                             (const uint8_t *)k->name, (uint32_t)k->name_len,
	                                             (const uint8_t *)k->sender, (uint32_t)k->sender_len,
	                                             (const uint8_t *)k->text, (uint32_t)k->text_len, &row_len)
	                   == SITU_OK
	        && fzn_messages_local_message_build_kept_row(out, sizeof(out), (uint8_t)FZN_CMD_MESSAGES, row, row_len, &n)
	                   == SITU_OK
	        && w->put(w->ctx, out, n);
	return w->ok;
}

static void reader_one(void *ctx, const fzn_messages_reader_t *r, const char *name, size_t name_len)
{
	struct rows *w = ctx;
	uint8_t row[96], out[112];
	uint32_t row_len = 0, n = 0;

	if (!w->ok)
		return;
	w->ok = name_len <= 64u
	        && fzn_messages_local_reader_row_build(row, sizeof(row), r->reader, r->stime, r->told, (const uint8_t *)name,
	                                               (uint32_t)name_len, &row_len)
	                   == SITU_OK
	        && fzn_messages_local_message_build_reader_row(out, sizeof(out), (uint8_t)FZN_CMD_MESSAGES, row, row_len, &n)
	                   == SITU_OK
	        && w->put(w->ctx, out, n);
}

static void line_one(void *ctx, const fzn_node_line_t *l)
{
	struct rows *w = ctx;
	uint8_t row[FZN_NODE_MESSAGES_BINARY_MAX], out[FZN_NODE_MESSAGES_BINARY_MAX + 8u];
	uint32_t row_len = 0, n = 0;

	if (!w->ok)
		return;
	/* WHO WROTE IT, sec 2411, where the line before was another's: several in a row are one
	 * person's as a rule, and thirty-two bytes beside each would be most of a short line. */
	if (w->writers && l->writer_known && !(w->writer_said && memcmp(w->writer, l->writer, sizeof(w->writer)) == 0)) {
		w->ok = fzn_messages_local_writer_row_build(row, sizeof(row), l->writer, &row_len) == SITU_OK
		        && fzn_messages_local_message_build_writer_row(out, sizeof(out), (uint8_t)FZN_CMD_MESSAGES, row, row_len, &n)
		                   == SITU_OK
		        && w->put(w->ctx, out, n);
		if (!w->ok)
			return;
		memcpy(w->writer, l->writer, sizeof(w->writer));
		w->writer_said = 1;
	}
	w->ok = l->name_len <= 64u && l->sender_len <= 64u && l->text_len <= 512u
	        && fzn_messages_local_line_row_build(row, sizeof(row), l->key, l->id, (uint8_t)(l->group ? 1 : 0),
	                                             (uint8_t)(l->outgoing ? 1 : 0), (uint8_t)l->state,
	                                             (uint8_t)(l->readable ? 1 : 0), l->stime_ms, l->written_ms,
	                                             (const uint8_t *)l->name, (uint32_t)l->name_len,
	                                             (const uint8_t *)l->sender, (uint32_t)l->sender_len,
	                                             (const uint8_t *)l->text, (uint32_t)l->text_len,
	                                             (uint16_t)(l->read_by > 0xffffu ? 0xffffu : l->read_by), &row_len)
	                   == SITU_OK
	        && fzn_messages_local_message_build_line_row(out, sizeof(out), (uint8_t)FZN_CMD_MESSAGES, row,
	                                                     row_len, &n)
	                   == SITU_OK
	        && w->put(w->ctx, out, n);
}

int fzn_node_messages_binary_sends(const uint8_t *msg, size_t len)
{
	return msg && len >= 2u && msg[0] == FZN_CMD_MESSAGES
	       && (msg[1] == FZN_MESSAGES_LOCAL_OP_SEND || msg[1] == FZN_MESSAGES_LOCAL_OP_LATER_DO);
}

int fzn_node_messages_binary(fzn_node_messages_t *nm, const uint8_t *msg, size_t len,
                             fzn_node_messages_put_t put, void *put_ctx)
{
	situ_msg_t m;
	situ_view_t v;
	struct rows w = { put, put_ctx, 1, 0, 0, { 0 } };
	int listed;

	if (!put)
		return 0;
	if (!nm || !msg || len > UINT32_MAX)
		return status(put, put_ctx, FZN_STATUS_ERROR, "no messages here");
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (fzn_messages_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_messages_local_message_validate(v) != SITU_OK)
		return status(put, put_ctx, FZN_STATUS_MALFORMED, "not a messages request");
	switch (fzn_messages_local_message_op_get(v)) {
	case FZN_MESSAGES_LOCAL_OP_NEWEST:
		listed = fzn_node_messages_newest_each(nm, newest_one, &w);
		break;
	case FZN_MESSAGES_LOCAL_OP_UNREAD:
		listed = fzn_node_messages_unread_each(nm, unread_one, &w);
		break;
	/* THE LINES THAT NAME THIS USER, sec 2156, as `list message named`. */
	case FZN_MESSAGES_LOCAL_OP_NAMED:
		listed = fzn_node_messages_named_each(nm, named_one, &w);
		break;
	case FZN_MESSAGES_LOCAL_OP_KEPT_IN: {
		situ_view_t b;

		if (fzn_messages_local_message_body_kept_in_view(v, &b) != SITU_OK)
			return status(put, put_ctx, FZN_STATUS_MALFORMED, "not a messages request");
		fzn_node_messages_kept_in(nm, fzn_messages_local_kept_in_key_ptr(b), kept_id_one, &w);
		listed = 1;
		break;
	}
	/* WHICH OF THESE WERE HEARD, sec 2360. */
	case FZN_MESSAGES_LOCAL_OP_HEARD_IN: {
		situ_view_t b, one;
		uint32_t i, n;

		if (fzn_messages_local_message_body_heard_in_view(v, &b) != SITU_OK)
			return status(put, put_ctx, FZN_STATUS_MALFORMED, "not a messages request");
		n = fzn_messages_local_heard_in_count_get(b);
		for (i = 0; i < n; i++) {
			const uint8_t *id;

			if (fzn_messages_local_heard_in_ids_at(b, i, &one) != SITU_OK)
				return status(put, put_ctx, FZN_STATUS_MALFORMED, "not a messages request");
			id = fzn_messages_local_heard_row_id_ptr(one);
			if (fzn_messages_heard(&nm->m, fzn_messages_local_heard_in_key_ptr(b), id))
				heard_one(&w, id);
		}
		listed = 1;
		break;
	}
	/* A LINE SENT AT A TIME, sec 2186, and what is done with one that waits. */
	case FZN_MESSAGES_LOCAL_OP_LATER: {
		situ_view_t b;
		const char *why = NULL;
		int did;

		if (fzn_messages_local_message_body_later_view(v, &b) != SITU_OK)
			return status(put, put_ctx, FZN_STATUS_MALFORMED, "not a messages request");
		did = fzn_node_messages_later(nm, fzn_messages_local_later_key_ptr(b), fzn_messages_local_later_id_ptr(b),
		                              fzn_messages_local_later_due_ms_get(b), fzn_messages_local_later_attach_get(b),
		                              fzn_messages_local_later_root_ptr(b), (const char *)fzn_messages_local_later_text_ptr(b),
		                              fzn_messages_local_later_text_len(b), &why);
		return status(put, put_ctx, did > 0 ? FZN_STATUS_OK : did < 0 ? FZN_STATUS_MALFORMED : FZN_STATUS_ERROR,
		              did > 0 ? NULL : why);
	}
	case FZN_MESSAGES_LOCAL_OP_LATER_DO: {
		situ_view_t b;
		const char *why = NULL;
		int did;

		if (fzn_messages_local_message_body_later_do_view(v, &b) != SITU_OK)
			return status(put, put_ctx, FZN_STATUS_MALFORMED, "not a messages request");
		did = fzn_node_messages_later_do(nm, fzn_messages_local_later_do_key_ptr(b), fzn_messages_local_later_do_id_ptr(b),
		                                 (fzn_node_later_act_t)fzn_messages_local_later_do_what_get(b),
		                                 fzn_messages_local_later_do_due_ms_get(b), &why);
		return status(put, put_ctx, did > 0 ? FZN_STATUS_OK : did < 0 ? FZN_STATUS_MALFORMED : FZN_STATUS_ERROR,
		              did > 0 ? NULL : why);
	}
	case FZN_MESSAGES_LOCAL_OP_LATER_LIST: {
		situ_view_t b;

		if (fzn_messages_local_message_body_later_list_view(v, &b) != SITU_OK)
			return status(put, put_ctx, FZN_STATUS_MALFORMED, "not a messages request");
		(void)fzn_node_messages_later_each(nm, fzn_messages_local_later_list_one_get(b) ? fzn_messages_local_later_list_key_ptr(b) : NULL,
		                                   0, later_one, &w);
		listed = 1;
		break;
	}
	/* THE LINES THIS USER KEEPS, sec 2185, as `list message kept`, every page of it. */
	case FZN_MESSAGES_LOCAL_OP_KEPT:
		(void)fzn_node_messages_kept_each(nm, 0, 0, kept_one, &w);
		listed = 1;
		break;
	/* WHO HAS READ A CONVERSATION, sec 2157, as `list message readers`. */
	case FZN_MESSAGES_LOCAL_OP_READERS: {
		uint8_t key[FZN_PUBKEY_LEN];
		situ_view_t b;

		if (fzn_messages_local_message_body_readers_view(v, &b) != SITU_OK)
			return status(put, put_ctx, FZN_STATUS_MALFORMED, "not a messages request");
		if (!fzn_node_messages_who(nm, (const char *)fzn_messages_local_readers_ask_who_ptr(b),
		                           fzn_messages_local_readers_ask_who_len_get(b), key))
			return status(put, put_ctx, FZN_STATUS_ERROR, "no such conversation");
		fzn_node_messages_readers_each(nm, key, reader_one, &w);
		listed = 1;
		break;
	}
	/* THE LINE PINNED for everybody in a conversation, sec 2277: one row, or none. */
	case FZN_MESSAGES_LOCAL_OP_PIN: {
		static fzn_node_pinned_t pin;
		uint8_t key[FZN_PUBKEY_LEN], row[FZN_NODE_MESSAGES_BINARY_MAX], out[FZN_NODE_MESSAGES_BINARY_MAX + 8u];
		uint32_t row_len = 0, n = 0;
		situ_view_t b;

		if (fzn_messages_local_message_body_pin_view(v, &b) != SITU_OK)
			return status(put, put_ctx, FZN_STATUS_MALFORMED, "not a messages request");
		if (!fzn_node_messages_who(nm, (const char *)fzn_messages_local_readers_ask_who_ptr(b),
		                           fzn_messages_local_readers_ask_who_len_get(b), key))
			return status(put, put_ctx, FZN_STATUS_ERROR, "no such conversation");
		if (fzn_node_messages_pinned(nm, key, &pin))
			w.ok = fzn_messages_local_pin_row_build(row, sizeof(row), pin.id, (uint8_t)(pin.direction == FZN_MESSAGE_OUT),
			                                        pin.at, (const uint8_t *)pin.text, (uint32_t)pin.len, &row_len)
			               == SITU_OK
			       && fzn_messages_local_message_build_pin_row(out, sizeof(out), (uint8_t)FZN_CMD_MESSAGES, row, row_len, &n)
			                  == SITU_OK
			       && put(put_ctx, out, n);
		memset(&pin, 0, sizeof(pin));
		listed = 1;
		break;
	}
	/* A CONVERSATION READ, sec 1223: as `set message KEY read ID`, through
	 * the verbs' own handler, so the conversation is checked and a read at
	 * the line already read is `unchanged`, as the verb says it. */
	case FZN_MESSAGES_LOCAL_OP_READ: {
		static char reply[256];
		char arg[16 + 64 + 6 + 32 + 1];
		situ_view_t b;
		const uint8_t *k, *id;
		fzn_request_t req;
		size_t r, i;
		int n;

		if (fzn_messages_local_message_body_read_view(v, &b) != SITU_OK)
			return status(put, put_ctx, FZN_STATUS_MALFORMED, "not a messages request");
		k = fzn_messages_local_read_key_ptr(b);
		id = fzn_messages_local_read_id_ptr(b);
		n = snprintf(arg, sizeof(arg), "message ");
		for (i = 0; i < 32u; i++)
			n += snprintf(arg + n, sizeof(arg) - (size_t)n, "%02x", k[i]);
		n += snprintf(arg + n, sizeof(arg) - (size_t)n, " read ");
		for (i = 0; i < 16u; i++)
			n += snprintf(arg + n, sizeof(arg) - (size_t)n, "%02x", id[i]);
		memset(&req, 0, sizeof(req));
		req.parsed = FZN_VERB_SET;
		req.arg = (const uint8_t *)arg;
		req.arg_len = (size_t)n;
		r = fzn_node_messages_local(nm, FZN_ORIGIN_SAME_USER, &req, reply, sizeof(reply));
		while (r && (reply[r - 1u] == '\n' || reply[r - 1u] == '\r'))
			reply[--r] = '\0';
		if (r >= 2u && memcmp(reply, "ok", 2u) == 0)
			return status(put, put_ctx, FZN_STATUS_OK, r > 3u ? reply + 3 : NULL);
		return status(put, put_ctx, r > 7u && memcmp(reply, "denied ", 7u) == 0 ? FZN_STATUS_DENIED : FZN_STATUS_ERROR,
		              memchr(reply, ' ', r) ? (const char *)memchr(reply, ' ', r) + 1 : "the conversation was not read");
	}
	case FZN_MESSAGES_LOCAL_OP_SEND: {
		situ_view_t b;
		const char *why = NULL;
		int sent;

		if (fzn_messages_local_message_body_send_view(v, &b) != SITU_OK)
			return status(put, put_ctx, FZN_STATUS_MALFORMED, "not a messages request");
		sent = fzn_node_messages_send(nm, fzn_messages_local_send_key_ptr(b), fzn_messages_local_send_id_ptr(b),
		                              fzn_messages_local_send_attach_get(b), fzn_messages_local_send_root_ptr(b),
		                              (const char *)fzn_messages_local_send_text_ptr(b),
		                              fzn_messages_local_send_text_len(b), &why);
		return status(put, put_ctx,
		              sent > 0 ? FZN_STATUS_OK : sent < 0 ? FZN_STATUS_MALFORMED : FZN_STATUS_ERROR,
		              sent > 0 ? NULL : why);
	}
	case FZN_MESSAGES_LOCAL_OP_LINES: {
		situ_view_t b;

		if (fzn_messages_local_message_body_lines_view(v, &b) != SITU_OK)
			return status(put, put_ctx, FZN_STATUS_MALFORMED, "not a messages request");
		listed = fzn_node_messages_lines_each(nm,
		                                      fzn_messages_local_lines_ask_one_get(b)
		                                              ? fzn_messages_local_lines_ask_key_ptr(b)
		                                              : NULL,
		                                      fzn_messages_local_lines_ask_from_get(b),
		                                      fzn_messages_local_lines_ask_max_get(b), line_one, &w);
		/* NO SUCH CONVERSATION, said as the text verb says a WHO it cannot
		 * name. */
		if (listed < 0)
			return status(put, put_ctx, FZN_STATUS_ERROR, "no contact or group by that key");
		break;
	}
	/* FROM WHERE THE LAST PAGE ENDED, sec 2006: the rows, then where this
	 * page ended, then the STATUS. With whose key wrote each, sec 2411, where
	 * that is asked: a client of before would refuse the row. */
	case FZN_MESSAGES_LOCAL_OP_LINES_BY:
	case FZN_MESSAGES_LOCAL_OP_LINES_AFTER: {
		situ_view_t b, pv;
		fzn_messages_place_t place;
		uint8_t pb[64], row[64], out[80];
		uint32_t pb_len = 0, row_len = 0, n = 0;
		const char *why = NULL;
		int more = 0;

		w.writers = fzn_messages_local_message_op_get(v) == FZN_MESSAGES_LOCAL_OP_LINES_BY;
		if ((w.writers ? fzn_messages_local_message_body_lines_by_view(v, &b) : fzn_messages_local_message_body_lines_after_view(v, &b))
		            != SITU_OK
		    || fzn_messages_local_lines_after_place_view(b, &pv) != SITU_OK)
			return status(put, put_ctx, FZN_STATUS_MALFORMED, "not a messages request");
		memset(&place, 0, sizeof(place));
		place.begun = fzn_messages_local_place_begun_get(pv);
		place.at = fzn_messages_local_place_at_get(pv);
		memcpy(place.device, fzn_messages_local_place_device_ptr(pv), sizeof(place.device));
		place.seq = fzn_messages_local_place_seq_get(pv);
		listed = fzn_node_messages_lines_after_who(nm, fzn_messages_local_lines_after_who_ptr(b),
		                                           fzn_messages_local_lines_after_who_len(b), &place,
		                                           fzn_messages_local_lines_after_max_get(b), line_one, &w, &more,
		                                           &why);
		if (listed < 0)
			return status(put, put_ctx, FZN_STATUS_ERROR, why);
		if (listed && w.ok
		    && (fzn_messages_local_place_build(pb, sizeof(pb), (uint8_t)place.begun, place.at, place.device, place.seq,
		                                       &pb_len)
		                != SITU_OK
		        || fzn_messages_local_place_row_build(row, sizeof(row), pb, pb_len, (uint8_t)(more ? 1 : 0), &row_len)
		                   != SITU_OK
		        || fzn_messages_local_message_build_place_row(out, sizeof(out), (uint8_t)FZN_CMD_MESSAGES, row, row_len,
		                                                      &n)
		                   != SITU_OK
		        || !put(put_ctx, out, n)))
			w.ok = 0;
		break;
	}
	/* A CONVERSATION'S LINES BY ITS NAME, sec 2007: the name made its key
	 * here, as the verb makes it, and answered as `lines` is. One the node
	 * cannot place is malformed, and the client asks the verb, whose
	 * refusal says why. */
	case FZN_MESSAGES_LOCAL_OP_LINES_WHO: {
		uint8_t key[FZN_PUBKEY_LEN];
		situ_view_t b;

		if (fzn_messages_local_message_body_lines_who_view(v, &b) != SITU_OK)
			return status(put, put_ctx, FZN_STATUS_MALFORMED, "not a messages request");
		if (!fzn_node_messages_who(nm, (const char *)fzn_messages_local_lines_who_who_ptr(b),
		                           fzn_messages_local_lines_who_who_len(b), key))
			return status(put, put_ctx, FZN_STATUS_MALFORMED, "no contact or group by that name");
		listed = fzn_node_messages_lines_each(nm, key, fzn_messages_local_lines_who_from_get(b),
		                                      fzn_messages_local_lines_who_max_get(b), line_one, &w);
		if (listed < 0)
			return status(put, put_ctx, FZN_STATUS_ERROR, "no contact or group by that key");
		break;
	}
	/* THIS USER'S LINES NOT YET SETTLED, sec 1989: a row each, as `lines`
	 * answers them, from the lines still to settle alone. */
	case FZN_MESSAGES_LOCAL_OP_UNSETTLED:
		listed = fzn_node_messages_unsettled_each(nm, line_one, &w);
		break;
	default:
		return status(put, put_ctx, FZN_STATUS_MALFORMED, "no such messages request");
	}
	/* A ROW EACH, then a STATUS ok: an ended list told from a cut one. */
	if (!listed)
		return w.ok && status(put, put_ctx, FZN_STATUS_ERROR, "the conversations did not list");
	return w.ok && status(put, put_ctx, FZN_STATUS_OK, NULL);
}
