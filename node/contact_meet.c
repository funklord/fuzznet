/* One contact introduced to another, project.md sec 2284: see contact_meet.h. */
#include "contact_meet.h"

#include <string.h>

#include "contact_devices.h"
#include "types.h"
#include "../wire/generated/contact_devices_wire.h"
#include "../wire/generated/contact_devices_wire_build.h"
#include "../wire/generated/contact_request_record.h"
#include "../wire/generated/contact_request_record_build.h"

#define ROW_MAX (2u + 2u * FZN_PUBKEY_LEN + FZN_CONTACT_MEET_LINE_LEN + FZN_CONTACT_REQUEST_NONCE_LEN + 8u + 1u + FZN_CONTACT_CARD_NAME_MAX)

/* WHERE A ROW IS: under the person's key, and one brought here under its complement, as the
 * same person may be asked for and ask at once. */
static void row_key(uint8_t out[FZN_PUBKEY_LEN], const uint8_t who[FZN_PUBKEY_LEN], int brought)
{
	size_t i;

	for (i = 0; i < FZN_PUBKEY_LEN; i++)
		out[i] = brought ? (uint8_t)~who[i] : who[i];
}

int fzn_contact_meet_keep(const fzn_persist_ops_t *store, const fzn_contact_meet_t *m)
{
	uint8_t bytes[ROW_MAX], key[FZN_PUBKEY_LEN];
	uint32_t len = 0;
	const char *end;

	if (!store || !store->save || !m || !(end = memchr(m->name, '\0', sizeof(m->name)))
	    || fzn_contact_request_record_fzn_contact_meet_build(bytes, sizeof(bytes), 1u, m->brought ? 1u : 0u, m->who, m->by, m->line,
	                                                         m->nonce, m->expires_at, (const uint8_t *)m->name, (uint32_t)(end - m->name),
	                                                         &len)
	               != SITU_OK)
		return 0;
	row_key(key, m->who, m->brought);
	return store->save(store->ctx, FZN_PERSIST_CONTACT_MEET, key, bytes, len) != 0;
}

static int row_read(const fzn_persist_ops_t *store, const uint8_t key[FZN_PUBKEY_LEN], fzn_contact_meet_t *out)
{
	uint8_t bytes[ROW_MAX], own[FZN_PUBKEY_LEN];
	size_t len = 0, name_len;
	situ_msg_t msg;
	situ_view_t v;

	if (!store->load(store->ctx, FZN_PERSIST_CONTACT_MEET, key, bytes, sizeof(bytes), &len))
		return 0;
	situ_msg_init(&msg, bytes, (uint32_t)len);
	if (fzn_contact_request_record_fzn_contact_meet_view(&msg, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_contact_request_record_fzn_contact_meet_validate(v) != SITU_OK)
		return 0;
	memset(out, 0, sizeof(*out));
	out->brought = fzn_contact_request_record_fzn_contact_meet_brought_get(v) != 0;
	memcpy(out->who, fzn_contact_request_record_fzn_contact_meet_who_ptr(v), sizeof(out->who));
	memcpy(out->by, fzn_contact_request_record_fzn_contact_meet_by_ptr(v), sizeof(out->by));
	memcpy(out->line, fzn_contact_request_record_fzn_contact_meet_line_ptr(v), sizeof(out->line));
	memcpy(out->nonce, fzn_contact_request_record_fzn_contact_meet_nonce_ptr(v), sizeof(out->nonce));
	out->expires_at = fzn_contact_request_record_fzn_contact_meet_expires_at_get(v);
	name_len = fzn_contact_request_record_fzn_contact_meet_name_len(v);
	memcpy(out->name, fzn_contact_request_record_fzn_contact_meet_name_ptr(v), name_len);
	/* KEPT WHERE IT SAYS, or it is another's. */
	row_key(own, out->who, out->brought);
	return memcmp(own, key, sizeof(own)) == 0;
}

int fzn_contact_meet_get(const fzn_persist_ops_t *store, const uint8_t who[FZN_PUBKEY_LEN], int brought, fzn_contact_meet_t *out)
{
	uint8_t key[FZN_PUBKEY_LEN];

	if (!store || !store->load || !who || !out)
		return 0;
	row_key(key, who, brought);
	return row_read(store, key, out) && out->brought == (brought != 0);
}

int fzn_contact_meet_drop(const fzn_persist_ops_t *store, const uint8_t who[FZN_PUBKEY_LEN], int brought)
{
	fzn_contact_meet_t held;
	uint8_t key[FZN_PUBKEY_LEN];

	if (!fzn_contact_meet_get(store, who, brought, &held) || !store->remove)
		return 0;
	row_key(key, who, brought);
	return store->remove(store->ctx, FZN_PERSIST_CONTACT_MEET, key) != 0;
}

struct walk {
	const fzn_persist_ops_t *store;
	int (*fn)(void *ctx, const fzn_contact_meet_t *m);
	void *ctx;
};

static int walked(void *arg, const uint8_t key[FZN_PUBKEY_LEN])
{
	const struct walk *w = arg;
	fzn_contact_meet_t m;

	return row_read(w->store, key, &m) ? w->fn(w->ctx, &m) : 1;
}

int fzn_contact_meet_each(const fzn_persist_ops_t *store, int (*fn)(void *ctx, const fzn_contact_meet_t *m), void *ctx)
{
	struct walk w = { store, fn, ctx };

	return store && store->load && fn && fzn_persist_each(store, FZN_PERSIST_CONTACT_MEET, walked, &w);
}

/* ---- between hosts ------------------------------------------------------- */

size_t fzn_contact_meet_ask(const uint8_t line[FZN_CONTACT_MEET_LINE_LEN], const uint8_t who[FZN_PUBKEY_LEN], const uint8_t *request,
                            size_t request_len, uint8_t *out, size_t cap)
{
	uint32_t len = 0;

	return line && who && request && request_len <= FZN_CONTACT_REQUEST_MAX && out && cap <= UINT32_MAX
	                       && fzn_contact_devices_wire_fzn_contact_devices_meet_ask_build(
	                                  out, (uint32_t)cap, FZN_CMD_CONTACTS, FZN_CONTACT_DEVICES_MEET_ASK, line, who, request,
	                                  (uint32_t)request_len, &len) == SITU_OK
	               ? len
	               : 0u;
}

int fzn_contact_meet_ask_read(const uint8_t *msg, size_t len, uint8_t line[FZN_CONTACT_MEET_LINE_LEN], uint8_t who[FZN_PUBKEY_LEN],
                              const uint8_t **request, size_t *request_len)
{
	situ_msg_t m;
	situ_view_t v;

	if (!msg || len < 2u || msg[1] != FZN_CONTACT_DEVICES_MEET_ASK || len > FZN_CONTACT_MEET_ASK_MAX)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (fzn_contact_devices_wire_fzn_contact_devices_meet_ask_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_meet_ask_validate(v) != SITU_OK)
		return 0;
	memcpy(line, fzn_contact_devices_wire_fzn_contact_devices_meet_ask_line_ptr(v), FZN_CONTACT_MEET_LINE_LEN);
	memcpy(who, fzn_contact_devices_wire_fzn_contact_devices_meet_ask_who_ptr(v), FZN_PUBKEY_LEN);
	*request = fzn_contact_devices_wire_fzn_contact_devices_meet_ask_request_ptr(v);
	*request_len = fzn_contact_devices_wire_fzn_contact_devices_meet_ask_request_len(v);
	return 1;
}

size_t fzn_contact_meet_bring(const uint8_t *request, size_t request_len, uint8_t *out, size_t cap)
{
	uint32_t len = 0;

	return request && request_len <= FZN_CONTACT_REQUEST_MAX && out && cap <= UINT32_MAX
	                       && fzn_contact_devices_wire_fzn_contact_devices_meet_bring_build(
	                                  out, (uint32_t)cap, FZN_CMD_CONTACTS, FZN_CONTACT_DEVICES_MEET_BRING, request,
	                                  (uint32_t)request_len, &len) == SITU_OK
	               ? len
	               : 0u;
}

int fzn_contact_meet_bring_read(const uint8_t *msg, size_t len, const uint8_t **request, size_t *request_len)
{
	situ_msg_t m;
	situ_view_t v;

	if (!msg || len < 2u || msg[1] != FZN_CONTACT_DEVICES_MEET_BRING || len > FZN_CONTACT_MEET_ASK_MAX)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (fzn_contact_devices_wire_fzn_contact_devices_meet_bring_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_meet_bring_validate(v) != SITU_OK)
		return 0;
	*request = fzn_contact_devices_wire_fzn_contact_devices_meet_bring_request_ptr(v);
	*request_len = fzn_contact_devices_wire_fzn_contact_devices_meet_bring_request_len(v);
	return 1;
}

size_t fzn_contact_met_write(fzn_contact_met_t met, uint8_t *out, size_t cap)
{
	uint32_t len = 0;

	return out && cap >= FZN_CONTACT_DEVICES_WIRE_FZN_CONTACT_DEVICES_MET_SIZE_FIXED
	                       && fzn_contact_devices_wire_fzn_contact_devices_met_build(
	                                  out, FZN_CONTACT_DEVICES_WIRE_FZN_CONTACT_DEVICES_MET_SIZE_FIXED, FZN_CMD_CONTACTS,
	                                  FZN_CONTACT_DEVICES_MET, (uint8_t)met, &len) == SITU_OK
	               ? len
	               : 0u;
}

int fzn_contact_met_read(const uint8_t *msg, size_t len)
{
	situ_msg_t m;
	situ_view_t v;

	if (!msg || len != FZN_CONTACT_DEVICES_WIRE_FZN_CONTACT_DEVICES_MET_SIZE_FIXED)
		return -1;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	return fzn_contact_devices_wire_fzn_contact_devices_met_view(&m, 0u, &v) == SITU_OK
	                       && fzn_contact_devices_wire_fzn_contact_devices_met_validate(v) == SITU_OK
	               ? (int)fzn_contact_devices_wire_fzn_contact_devices_met_state_get(v)
	               : -1;
}
