/* A contact's devices: project.md sec 614, and the header. */
#include "contact_devices.h"
#include "../wire/generated/contact_devices_wire.h"
#include "../wire/generated/contact_devices_wire_build.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "settings.h"
#include "../local/per_thread.h"
#include "trusted.h"
#include "../record/bucket_sum.h"
#include "../record/record.h"
#include "../state/setting.h"
#include "../wire/bytes.h"
#include "../wire/status.h"

_Static_assert(FZN_RECORD_MAX_LEN <= FZN_CONTACT_ACT_MAX, "a record fits an act-log entry");
_Static_assert(FZN_RECORD_ID_LEN == 32u && FZN_SUBJECT_LEN == 32u,
               "a spine entry is three 32-byte hashes");

const char *fzn_contact_device_err_str(fzn_contact_device_err_t err)
{
	switch (err) {
	case FZN_CONTACT_DEVICE_OK:
		return "ok";
	case FZN_CONTACT_DEVICE_ERR_MALFORMED:
		return "malformed";
	case FZN_CONTACT_DEVICE_ERR_SHAPE:
		return "not a contact's device";
	case FZN_CONTACT_DEVICE_ERR_REFUSED:
		return "its record or chain does not hold";
	case FZN_CONTACT_DEVICE_ERR_STALE:
		return "the record kept is newer";
	case FZN_CONTACT_DEVICE_ERR_ABSENT:
		return "none kept";
	case FZN_CONTACT_DEVICE_ERR_BACKEND:
		return "the store refused";
	case FZN_CONTACT_DEVICE_ERR_ROOM:
		return "more devices kept than the caller had room for";
	case FZN_CONTACT_DEVICE_ERR_ANOTHERS:
		return "it is another contact's, and has not said otherwise itself";
	}
	return "unknown";
}

const uint8_t *fzn_contact_device_key(const fzn_contact_device_t *d)
{
	return d ? d->record + FZN_PREKEY_OFF_HOST : NULL;
}

/* An address as `net/address` takes one: letters, digits and `.-:`. */
static int address_ok(const char *a, size_t len)
{
	size_t i;

	if (len == 0u || len > FZN_CONTACT_DEVICE_ADDRESS_MAX)
		return 0;
	for (i = 0; i < len; i++) {
		char c = a[i];

		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		      || c == '.' || c == '-' || c == ':'))
			return 0;
	}
	return 1;
}

fzn_contact_device_err_t fzn_contact_device_encode(const fzn_contact_device_t *d, uint8_t *out,
                                                   size_t cap, size_t *len)
{
	size_t n;
	uint32_t wrote = 0;

	if (!d || !out || !len || d->hop_count > FZN_CHAIN_MAX_HOPS
	    || (d->port == 0u) != (d->address_len == 0u)
	    || (d->address_len && !address_ok(d->address, d->address_len)))
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	n = FZN_CONTACT_DEVICE_HEAD_LEN + 1u + d->address_len + 2u + 1u + d->hop_count * FZN_HOP_LEN;
	/* BUILT BY THE CODE situ GENERATES from `node/contact_devices_wire.situ`
	 * (sec 1386), the hop count from the hops' length. */
	if (n > cap
	    || fzn_contact_devices_wire_fzn_contact_device_build(out, (uint32_t)n, FZN_CONTACT_DEVICE_VERSION, d->owner,
	                                                         d->record, (const uint8_t *)d->address,
	                                                         (uint32_t)d->address_len, d->port, (const uint8_t *)d->hops,
	                                                         (uint32_t)(d->hop_count * FZN_HOP_LEN), &wrote)
	               != SITU_OK
	    || wrote != n)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	*len = n;
	return FZN_CONTACT_DEVICE_OK;
}

fzn_contact_device_err_t fzn_contact_device_decode(const uint8_t *bytes, size_t len,
                                                   fzn_contact_device_t *out)
{
	fzn_prekey_record_t record;
	size_t address_len, hop_count;
	situ_msg_t m;
	situ_view_t v;
	uint32_t need = 0;

	if (!bytes || !out)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	memset(out, 0, sizeof(*out));
	/* READ AS THE SCHEMA SAYS, sec 1386: version, an address of at most
	 * 253 bytes, at most 8 hops and EXACTLY ITS LENGTH the generated
	 * code's; the prekey record that it opens, an address with a port or
	 * neither, and the address's characters the codec's. */
	if (len < FZN_CONTACT_DEVICE_HEAD_LEN + 1u || len > UINT32_MAX
	    || fzn_contact_devices_wire_fzn_contact_device_required(bytes, (uint32_t)len, &need) != SITU_OK
	    || need != len)
		return FZN_CONTACT_DEVICE_ERR_SHAPE;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);
	if (fzn_contact_devices_wire_fzn_contact_device_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_device_validate(v) != SITU_OK)
		return FZN_CONTACT_DEVICE_ERR_SHAPE;
	memcpy(out->owner, fzn_contact_devices_wire_fzn_contact_device_owner_ptr(v), FZN_PUBKEY_LEN);
	memcpy(out->record, fzn_contact_devices_wire_fzn_contact_device_record_ptr(v), FZN_PREKEY_LEN_TOTAL);
	if (fzn_prekey_open(out->record, FZN_PREKEY_LEN_TOTAL, &record) != FZN_PREKEY_OK)
		return FZN_CONTACT_DEVICE_ERR_SHAPE;
	address_len = fzn_contact_devices_wire_fzn_contact_device_address_len_get(v);
	hop_count = fzn_contact_devices_wire_fzn_contact_device_hop_count_get(v);
	if (address_len > FZN_CONTACT_DEVICE_ADDRESS_MAX || hop_count > FZN_CHAIN_MAX_HOPS)
		return FZN_CONTACT_DEVICE_ERR_SHAPE;
	memcpy(out->address, fzn_contact_devices_wire_fzn_contact_device_address_ptr(v), address_len);
	out->address[address_len] = '\0';
	out->address_len = address_len;
	out->port = fzn_contact_devices_wire_fzn_contact_device_port_get(v);
	/* An address with a port or neither. */
	if ((out->port == 0u) != (address_len == 0u)
	    || (address_len && !address_ok(out->address, address_len)))
		return FZN_CONTACT_DEVICE_ERR_SHAPE;
	memcpy(out->hops, fzn_contact_devices_wire_fzn_contact_device_hops_ptr(v), hop_count * FZN_HOP_LEN);
	out->hop_count = hop_count;
	return FZN_CONTACT_DEVICE_OK;
}

fzn_contact_device_err_t fzn_contact_device_verify(const fzn_contact_device_t *d,
                                                   const fzn_sign_ops_t *sign,
                                                   const fzn_cap_id_t *member, uint64_t now)
{
	fzn_chain_hop_t hops[FZN_CHAIN_MAX_HOPS];
	fzn_prekey_record_t record;
	fzn_chain_t chain;
	size_t i;

	if (!d || !sign || !sign->verify || !member || d->hop_count > FZN_CHAIN_MAX_HOPS)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	/* THE RECORD IS ITS HOST'S. */
	if (fzn_prekey_open(d->record, FZN_PREKEY_LEN_TOTAL, &record) != FZN_PREKEY_OK
	    || fzn_prekey_verify(record, sign) != FZN_PREKEY_OK)
		return FZN_CONTACT_DEVICE_ERR_REFUSED;
	/* AND ITS HOST IS THE OWNER, or the owner's member by a chain. */
	if (d->hop_count == 0u)
		return memcmp(record.host, d->owner, FZN_PUBKEY_LEN) == 0
		               ? FZN_CONTACT_DEVICE_OK
		               : FZN_CONTACT_DEVICE_ERR_REFUSED;
	for (i = 0; i < d->hop_count; i++)
		if (fzn_hop_open(d->hops[i], FZN_HOP_LEN, &hops[i]) != FZN_CHAIN_OK)
			return FZN_CONTACT_DEVICE_ERR_REFUSED;
	if (fzn_chain_verify(hops, d->hop_count, d->owner, member, now, sign, NULL, NULL, &chain)
	            != FZN_CHAIN_OK
	    || memcmp(chain.grantee, record.host, FZN_PUBKEY_LEN) != 0)
		return FZN_CONTACT_DEVICE_ERR_REFUSED;
	return FZN_CONTACT_DEVICE_OK;
}

fzn_contact_device_err_t fzn_contact_device_verify_worded(const fzn_contact_device_t *d,
                                                          const fzn_sign_ops_t *sign,
                                                          const fzn_cap_id_t *member, uint64_t now)
{
	fzn_chain_hop_t first;
	fzn_contact_device_t from_its_grantor;
	const fzn_contact_device_err_t err = fzn_contact_device_verify(d, sign, member, now);

	/* NO CHAIN IS THE OWNER'S OWN KEY, and nothing to take on its word. */
	if (err != FZN_CONTACT_DEVICE_ERR_REFUSED || d->hop_count == 0u
	    || fzn_hop_open(d->hops[0], FZN_HOP_LEN, &first) != FZN_CHAIN_OK)
		return err;
	/* THE SAME ENTRY WITH ITS FIRST GRANTOR AS OWNER: whole exactly when its chain runs
	 * from there to its host. */
	from_its_grantor = *d;
	memcpy(from_its_grantor.owner, fzn_hop_grantor(first), FZN_PUBKEY_LEN);
	return fzn_contact_device_verify(&from_its_grantor, sign, member, now);
}

static uint64_t created_at(const uint8_t record[FZN_PREKEY_LEN_TOTAL])
{
	return fzn_get_be64(record + FZN_PREKEY_OFF_CREATED_AT);
}

static fzn_contact_device_err_t device_save(const fzn_persist_ops_t *store, const fzn_contact_device_t *d)
{
	static FZN_PER_THREAD uint8_t bytes[FZN_CONTACT_DEVICE_MAX];
	size_t len = 0;

	if (fzn_contact_device_encode(d, bytes, sizeof(bytes), &len) != FZN_CONTACT_DEVICE_OK)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	return store->save(store->ctx, FZN_PERSIST_CONTACT_DEVICE, fzn_contact_device_key(d), bytes,
	                   len)
	               ? FZN_CONTACT_DEVICE_OK
	               : FZN_CONTACT_DEVICE_ERR_BACKEND;
}

fzn_contact_device_err_t fzn_contact_device_keep(const fzn_persist_ops_t *store,
                                                 const fzn_contact_device_t *d)
{
	fzn_contact_device_t held;

	if (!store || !store->save || !d)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	if (fzn_contact_device_get(store, fzn_contact_device_key(d), &held) == FZN_CONTACT_DEVICE_OK
	    && created_at(held.record) > created_at(d->record))
		return FZN_CONTACT_DEVICE_ERR_STALE;
	return device_save(store, d);
}

fzn_contact_device_err_t fzn_contact_device_keep_shown(const fzn_persist_ops_t *store, const fzn_contact_device_t *d,
                                                       int by_itself,
                                                       int (*theirs)(void *ctx, const uint8_t root[FZN_PUBKEY_LEN],
                                                                     const fzn_contact_device_t *held),
                                                       void *ctx)
{
	fzn_contact_device_t held;
	const uint8_t *key;

	if (!store || !store->save || !d || !theirs)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	key = fzn_contact_device_key(d);
	if (!by_itself && memcmp(key, d->owner, FZN_PUBKEY_LEN) != 0 && theirs(ctx, key, NULL))
		return FZN_CONTACT_DEVICE_ERR_ANOTHERS;
	if (fzn_contact_device_get(store, key, &held) != FZN_CONTACT_DEVICE_OK
	    || memcmp(held.owner, d->owner, FZN_PUBKEY_LEN) == 0)
		return fzn_contact_device_keep(store, d);
	if (!by_itself && theirs(ctx, held.owner, &held))
		return FZN_CONTACT_DEVICE_ERR_ANOTHERS;
	return device_save(store, d);
}

/* ONE ROW OF `slot`, the device's or the heard's (sec 2032): the same entry in both. */
static fzn_contact_device_err_t device_get_in(const fzn_persist_ops_t *store, fzn_persist_slot_t slot,
                                              const uint8_t key[FZN_PUBKEY_LEN], fzn_contact_device_t *out)
{
	static FZN_PER_THREAD uint8_t bytes[FZN_CONTACT_DEVICE_MAX];
	size_t len = 0;

	if (!store || !store->load || !key || !out)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	if (!store->load(store->ctx, slot, key, bytes, sizeof(bytes), &len))
		return FZN_CONTACT_DEVICE_ERR_ABSENT;
	/* KEPT UNDER ITS OWN KEY, or it is a row nobody kept. */
	if (fzn_contact_device_decode(bytes, len, out) != FZN_CONTACT_DEVICE_OK
	    || memcmp(fzn_contact_device_key(out), key, FZN_PUBKEY_LEN) != 0)
		return FZN_CONTACT_DEVICE_ERR_ABSENT;
	return FZN_CONTACT_DEVICE_OK;
}

fzn_contact_device_err_t fzn_contact_device_get(const fzn_persist_ops_t *store,
                                                const uint8_t key[FZN_PUBKEY_LEN],
                                                fzn_contact_device_t *out)
{
	return device_get_in(store, FZN_PERSIST_CONTACT_DEVICE, key, out);
}

/* ONE DEVICE, walked: into the caller's room while there is any, and
 * counted past it. A row that will not read is passed over, as the list
 * always passed it over. */
struct devices_walk {
	const fzn_persist_ops_t *store;
	fzn_persist_slot_t slot;
	fzn_contact_device_t *out;
	size_t cap, n;
};

static int device_walked(void *arg, const uint8_t key[FZN_PUBKEY_LEN])
{
	static FZN_PER_THREAD fzn_contact_device_t past;
	struct devices_walk *w = arg;

	if (device_get_in(w->store, w->slot, key, w->n < w->cap ? &w->out[w->n] : &past)
	    == FZN_CONTACT_DEVICE_OK)
		w->n++;
	return 1;
}

static fzn_contact_device_err_t device_list_in(const fzn_persist_ops_t *store, fzn_persist_slot_t slot,
                                               fzn_contact_device_t *out, size_t cap, size_t *count)
{
	struct devices_walk w;

	if (!count)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	*count = 0;
	if (!store || (!out && cap))
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	w.store = store;
	w.slot = slot;
	w.out = out;
	w.cap = cap;
	w.n = 0;
	if (!fzn_persist_each(store, slot, device_walked, &w))
		return FZN_CONTACT_DEVICE_ERR_BACKEND;
	*count = w.n;
	return w.n > cap ? FZN_CONTACT_DEVICE_ERR_ROOM : FZN_CONTACT_DEVICE_OK;
}

fzn_contact_device_err_t fzn_contact_device_list(const fzn_persist_ops_t *store,
                                                 fzn_contact_device_t *out, size_t cap,
                                                 size_t *count)
{
	return device_list_in(store, FZN_PERSIST_CONTACT_DEVICE, out, cap, count);
}

fzn_contact_device_err_t fzn_contact_heard_keep(const fzn_persist_ops_t *store, const fzn_contact_device_t *d)
{
	static FZN_PER_THREAD uint8_t bytes[FZN_CONTACT_DEVICE_MAX];
	size_t len = 0;

	if (!store || !store->save || !d)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	if (fzn_contact_device_encode(d, bytes, sizeof(bytes), &len) != FZN_CONTACT_DEVICE_OK)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	return store->save(store->ctx, FZN_PERSIST_CONTACT_HEARD, fzn_contact_device_key(d), bytes, len)
	               ? FZN_CONTACT_DEVICE_OK
	               : FZN_CONTACT_DEVICE_ERR_BACKEND;
}

fzn_contact_device_err_t fzn_contact_heard_take(const fzn_persist_ops_t *store, const fzn_contact_device_t *d)
{
	static FZN_PER_THREAD uint8_t mine[FZN_CONTACT_DEVICE_MAX], its[FZN_CONTACT_DEVICE_MAX];
	static FZN_PER_THREAD fzn_contact_device_t held;
	size_t m = 0, n = 0;
	int order;

	if (!d)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	if (fzn_contact_heard_get(store, fzn_contact_device_key(d), &held) == FZN_CONTACT_DEVICE_OK) {
		if (fzn_contact_device_encode(d, its, sizeof(its), &n) != FZN_CONTACT_DEVICE_OK)
			return FZN_CONTACT_DEVICE_ERR_MALFORMED;
		if (fzn_contact_device_encode(&held, mine, sizeof(mine), &m) == FZN_CONTACT_DEVICE_OK) {
			order = memcmp(its, mine, n < m ? n : m);
			if (created_at(held.record) > created_at(d->record)
			    || (created_at(held.record) == created_at(d->record) && (order < 0 || (!order && n <= m))))
				return FZN_CONTACT_DEVICE_ERR_STALE;
		}
	}
	return fzn_contact_heard_keep(store, d);
}

fzn_contact_device_err_t fzn_contact_heard_get(const fzn_persist_ops_t *store, const uint8_t key[FZN_PUBKEY_LEN],
                                               fzn_contact_device_t *out)
{
	return device_get_in(store, FZN_PERSIST_CONTACT_HEARD, key, out);
}

fzn_contact_device_err_t fzn_contact_heard_list(const fzn_persist_ops_t *store, fzn_contact_device_t *out, size_t cap,
                                                size_t *count)
{
	return device_list_in(store, FZN_PERSIST_CONTACT_HEARD, out, cap, count);
}

fzn_contact_device_err_t fzn_contact_heard_remove(const fzn_persist_ops_t *store, const uint8_t key[FZN_PUBKEY_LEN])
{
	fzn_contact_device_t held;

	if (!store || !store->remove || !key)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	if (device_get_in(store, FZN_PERSIST_CONTACT_HEARD, key, &held) != FZN_CONTACT_DEVICE_OK)
		return FZN_CONTACT_DEVICE_ERR_ABSENT;
	return store->remove(store->ctx, FZN_PERSIST_CONTACT_HEARD, key) ? FZN_CONTACT_DEVICE_OK
	                                                                  : FZN_CONTACT_DEVICE_ERR_BACKEND;
}

fzn_contact_device_err_t fzn_contact_device_remove(const fzn_persist_ops_t *store,
                                                   const uint8_t key[FZN_PUBKEY_LEN])
{
	fzn_contact_device_t held;

	if (!store || !store->remove || !key)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	if (fzn_contact_device_get(store, key, &held) != FZN_CONTACT_DEVICE_OK)
		return FZN_CONTACT_DEVICE_ERR_ABSENT;
	return store->remove(store->ctx, FZN_PERSIST_CONTACT_DEVICE, key)
	               ? FZN_CONTACT_DEVICE_OK
	               : FZN_CONTACT_DEVICE_ERR_BACKEND;
}

/* ---- the messages -------------------------------------------------------- */

_Static_assert(FZN_CONTACT_DEVICES_LIST_HEAD_LEN + 2u + FZN_CONTACT_DEVICE_MAX
                       <= FZN_CONTACT_DEVICES_REPLY_MAX,
               "the largest entry does not fit an empty page");

int fzn_contact_devices_offer_request(const fzn_contact_device_t *d, uint8_t *request,
                                      size_t cap, size_t *request_len)
{
	size_t len = 0;
	situ_msg_t m;
	situ_view_t v;

	/* THE ENTRY ENCODED IN ITS PLACE, then the head set through the
	 * offer's view (sec 1386). */
	if (!d || !request || cap < 2u || !request_len
	    || fzn_contact_device_encode(d, request + 2, cap - 2u, &len) != FZN_CONTACT_DEVICE_OK)
		return 0;
	situ_msg_init(&m, request, (uint32_t)(2u + len));
	if (fzn_contact_devices_wire_fzn_contact_devices_offer_view(&m, 0u, (uint32_t)(2u + len), &v) != SITU_OK)
		return 0;
	fzn_contact_devices_wire_fzn_contact_devices_offer_version_set(v, FZN_CMD_CONTACTS);
	fzn_contact_devices_wire_fzn_contact_devices_offer_type_set(v, FZN_CONTACT_DEVICES_OFFER);
	*request_len = 2u + len;
	return 1;
}

int fzn_contact_devices_offer_reply(const uint8_t *reply, size_t reply_len)
{
	situ_msg_t m;
	situ_view_t v;

	if (!reply || reply_len != FZN_CONTACT_DEVICES_TAKEN_LEN)
		return -1;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
	if (fzn_contact_devices_wire_fzn_contact_devices_taken_view(&m, 0u, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_taken_validate(v) != SITU_OK)
		return -1;
	return fzn_contact_devices_wire_fzn_contact_devices_taken_taken_get(v);
}

int fzn_contact_devices_offer(const fzn_contact_device_t *d, fzn_contact_devices_ask_t ask,
                              void *ctx)
{
	static FZN_PER_THREAD uint8_t request[FZN_CONTACT_DEVICES_OFFER_MAX];
	uint8_t reply[FZN_CONTACT_DEVICES_TAKEN_LEN + 8u];
	size_t len = 0, reply_len = 0;

	if (!ask || !fzn_contact_devices_offer_request(d, request, sizeof(request), &len)
	    || !ask(ctx, request, len, reply, sizeof(reply), &reply_len))
		return -1;
	return fzn_contact_devices_offer_reply(reply, reply_len);
}

size_t fzn_contact_devices_offer_answer(const uint8_t *request, size_t request_len,
                                        int (*take)(void *ctx, const fzn_contact_device_t *d),
                                        void *ctx, uint8_t *reply, size_t reply_cap)
{
	static FZN_PER_THREAD fzn_contact_device_t d;
	uint32_t wrote = 0;
	uint8_t taken;

	if (!request || !take || !reply || request_len < 2u
	    || request[0] != FZN_CMD_CONTACTS || request[1] != FZN_CONTACT_DEVICES_OFFER
	    || reply_cap < FZN_CONTACT_DEVICES_TAKEN_LEN)
		return 0;
	taken = fzn_contact_device_decode(request + 2, request_len - 2u, &d) == FZN_CONTACT_DEVICE_OK
	                && take(ctx, &d)
	                ? 1u
	                : 0u;
	if (fzn_contact_devices_wire_fzn_contact_devices_taken_build(reply, FZN_CONTACT_DEVICES_TAKEN_LEN, FZN_CMD_CONTACTS,
	                                                             FZN_CONTACT_DEVICES_TAKEN, taken, &wrote)
	    != SITU_OK)
		return 0;
	return FZN_CONTACT_DEVICES_TAKEN_LEN;
}

/* ---- the query as steps, sec 636 ----------------------------------------- */

static void devices_query(const fzn_contact_devices_querying_t *q, uint8_t *request,
                          size_t *request_len)
{
	uint32_t wrote = 0;

	(void)fzn_contact_devices_wire_fzn_contact_devices_query_build(request, FZN_CONTACT_DEVICES_QUERY_LEN, FZN_CMD_CONTACTS,
	                                                               FZN_CONTACT_DEVICES_QUERY, (uint8_t)q->from,
	                                                               (uint8_t)q->whose, &wrote);
	*request_len = FZN_CONTACT_DEVICES_QUERY_LEN;
}

int fzn_contact_devices_query_begin(fzn_contact_devices_querying_t *q, int whose,
                                    void (*take)(void *ctx, const fzn_contact_device_t *d),
                                    void *take_ctx, uint8_t *request, size_t cap,
                                    size_t *request_len)
{
	if (!q || !take || !request || cap < FZN_CONTACT_DEVICES_QUERY_LEN || !request_len
	    || (whose != FZN_CONTACT_DEVICES_HOSTS && whose != FZN_CONTACT_DEVICES_KEPT
	        && whose != FZN_CONTACT_DEVICES_TAKEN_OUT))
		return 0;
	q->whose = whose;
	q->take = take;
	q->take_ctx = take_ctx;
	q->from = 0;
	q->count = 0;
	q->live = 1;
	q->buckets = 0;
	devices_query(q, request, request_len);
	return 1;
}

/* ---- the listing by sums, sec 2140 ----------------------------------------- */

int fzn_contact_devices_summed(const fzn_contact_device_t *at, size_t n, const fzn_hash_ops_t *hash, uint8_t (*sums)[16])
{
	static FZN_PER_THREAD uint8_t bytes[FZN_CONTACT_DEVICE_MAX];
	size_t i, len = 0;

	if ((n && (!at || !sums)) || !hash || !hash->hash)
		return 0;
	for (i = 0; i < n; i++)
		if (fzn_contact_device_encode(&at[i], bytes, sizeof(bytes), &len) != FZN_CONTACT_DEVICE_OK
		    || !hash->hash(hash->ctx, sums[i], sizeof(sums[i]), bytes, len))
			return 0;
	return 1;
}

static uint32_t device_bucket(const fzn_contact_device_t *d, uint32_t buckets)
{
	return fzn_bucket_of(fzn_contact_device_key(d), 0u, buckets);
}

static void devices_query_in(const fzn_contact_devices_querying_t *q, uint8_t *request, size_t *request_len)
{
	uint32_t wrote = 0;

	(void)fzn_contact_devices_wire_fzn_contact_devices_query_in_build(request, FZN_CONTACT_DEVICES_QUERY_IN_MAX,
	                                                                  FZN_CMD_CONTACTS, FZN_CONTACT_DEVICES_QUERY_IN,
	                                                                  (uint8_t)q->whose, (uint32_t)q->from, q->sums[0],
	                                                                  q->buckets * (uint32_t)sizeof(q->sums[0]), &wrote);
	*request_len = wrote;
}

int fzn_contact_devices_query_in_begin(fzn_contact_devices_querying_t *q, int whose, const fzn_contact_devices_set_t *held,
                                       const uint8_t *owner, void (*take)(void *ctx, const fzn_contact_device_t *d),
                                       void *take_ctx, uint8_t *request, size_t cap, size_t *request_len)
{
	size_t i, n = 0;

	if (!held || cap < FZN_CONTACT_DEVICES_QUERY_IN_MAX
	    || !fzn_contact_devices_query_begin(q, whose, take, take_ctx, request, cap, request_len))
		return 0;
	for (i = 0; i < held->n; i++)
		n += !owner || memcmp(held->at[i].owner, owner, FZN_PUBKEY_LEN) == 0;
	q->buckets = fzn_buckets_for(n, FZN_CONTACT_DEVICES_BUCKET_DEVICES, FZN_CONTACT_DEVICES_BUCKETS_MAX);
	memset(q->sums, 0, sizeof(q->sums));
	for (i = 0; i < held->n; i++)
		if (!owner || memcmp(held->at[i].owner, owner, FZN_PUBKEY_LEN) == 0)
			fzn_bucket_sum_add(q->sums[device_bucket(&held->at[i], q->buckets)], held->sums[i]);
	devices_query_in(q, request, request_len);
	return *request_len != 0u;
}

/* `n` ENTRIES OF A PAGE HANDED ON, `entry` of `v` each: 0 where one is no
 * device, which ends it there. */
static int entries_take(fzn_contact_devices_querying_t *q, situ_view_t v, size_t n,
                        situ_err_t (*entry)(situ_view_t v, uint32_t at, situ_view_t *out))
{
	static FZN_PER_THREAD fzn_contact_device_t d;
	situ_view_t e;
	size_t k;

	for (k = 0; k < n; k++) {
		if (entry(v, (uint32_t)k, &e) != SITU_OK
		    || fzn_contact_device_decode(fzn_contact_devices_wire_fzn_contact_devices_listed_entry_ptr(e),
		                                 fzn_contact_devices_wire_fzn_contact_devices_listed_len_get(e), &d)
		               != FZN_CONTACT_DEVICE_OK)
			return 0;
		q->take(q->take_ctx, &d);
		q->count++;
	}
	return 1;
}

/* A PAGE OF WHAT DIFFERS, as the plain step reads one. -1 for an answer that is
 * no LIST IN. */
static int query_in_step(fzn_contact_devices_querying_t *q, const uint8_t *reply, size_t reply_len, uint8_t *request,
                         size_t *request_len, int *done)
{
	situ_msg_t m;
	situ_view_t v;
	uint32_t need = 0;
	size_t n;
	int more;

	if (reply_len < 2u || reply_len > UINT32_MAX || reply[0] != FZN_CMD_CONTACTS
	    || reply[1] != FZN_CONTACT_DEVICES_LIST_IN)
		return -1;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
	if (fzn_contact_devices_wire_fzn_contact_devices_list_in_required(reply, (uint32_t)reply_len, &need) != SITU_OK
	    || need != reply_len
	    || fzn_contact_devices_wire_fzn_contact_devices_list_in_view(&m, 0u, (uint32_t)reply_len, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_list_in_validate(v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_list_in_from_get(v) != q->from)
		return 0;
	n = fzn_contact_devices_wire_fzn_contact_devices_list_in_count_get(v);
	more = fzn_contact_devices_wire_fzn_contact_devices_list_in_more_get(v) != 0u;
	if ((more && n == 0u) || !entries_take(q, v, n, fzn_contact_devices_wire_fzn_contact_devices_list_in_entries_at))
		return 0;
	if (!more)
		return 1;
	q->from += n;
	*done = 0;
	q->live = 1;
	devices_query_in(q, request, request_len);
	return 1;
}

size_t fzn_contact_devices_query_in_answer(const uint8_t *request, size_t request_len,
                                           int (*set_of)(void *ctx, int whose, int first, fzn_contact_devices_set_t *out),
                                           void *ctx, uint8_t *reply, size_t reply_cap)
{
	static FZN_PER_THREAD uint8_t mine[FZN_CONTACT_DEVICES_BUCKETS_MAX][16];
	uint8_t wanted[FZN_CONTACT_DEVICES_BUCKETS_MAX / 8u] = { 0 };
	fzn_contact_devices_set_t set = { NULL, NULL, 0u };
	size_t at = FZN_CONTACT_DEVICES_LIST_IN_HEAD_LEN, i, seen = 0, n = 0, len = 0;
	const uint8_t *theirs;
	uint32_t need = 0, buckets, b, from;
	situ_msg_t m;
	situ_view_t v;

	if (!request || !reply || !set_of || request_len < FZN_CONTACT_DEVICES_QUERY_IN_HEAD_LEN || request_len > UINT32_MAX
	    || request[0] != FZN_CMD_CONTACTS || request[1] != FZN_CONTACT_DEVICES_QUERY_IN
	    || reply_cap < FZN_CONTACT_DEVICES_LIST_IN_HEAD_LEN + 2u + FZN_CONTACT_DEVICE_MAX)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_contact_devices_wire_fzn_contact_devices_query_in_required(request, (uint32_t)request_len, &need) != SITU_OK
	    || need != request_len
	    || fzn_contact_devices_wire_fzn_contact_devices_query_in_view(&m, 0u, (uint32_t)request_len, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_query_in_validate(v) != SITU_OK)
		return 0;
	buckets = fzn_contact_devices_wire_fzn_contact_devices_query_in_buckets_get(v);
	from = fzn_contact_devices_wire_fzn_contact_devices_query_in_from_get(v);
	if (!fzn_buckets_valid(buckets, FZN_CONTACT_DEVICES_BUCKETS_MAX)
	    || !set_of(ctx, fzn_contact_devices_wire_fzn_contact_devices_query_in_whose_get(v), from == 0u, &set))
		return 0;
	theirs = request + FZN_CONTACT_DEVICES_QUERY_IN_HEAD_LEN;
	memset(mine, 0, sizeof(mine));
	for (i = 0; i < set.n; i++)
		fzn_bucket_sum_add(mine[device_bucket(&set.at[i], buckets)], set.sums[i]);
	for (b = 0; b < buckets; b++)
		if (memcmp(mine[b], theirs + (size_t)b * sizeof(mine[b]), sizeof(mine[b])) != 0)
			fzn_bucket_want(wanted, b);
	if (reply_cap > FZN_CONTACT_DEVICES_LIST_IN_MAX)
		reply_cap = FZN_CONTACT_DEVICES_LIST_IN_MAX;
	reply[11] = 0u;
	for (i = 0; i < set.n; i++) {
		if (!fzn_bucket_wanted(wanted, device_bucket(&set.at[i], buckets)) || seen++ < from)
			continue;
		/* ONE THAT WILL NOT FIT IS THE NEXT PAGE'S, as in the plain listing. */
		if (n == 255u || reply_cap <= at + 2u
		    || fzn_contact_device_encode(&set.at[i], reply + at + 2u, reply_cap - at - 2u, &len) != FZN_CONTACT_DEVICE_OK) {
			reply[11] = n ? 1u : 0u;
			break;
		}
		fzn_put_be16(reply + at, (uint16_t)len);
		at += 2u + len;
		n++;
	}
	reply[0] = FZN_CMD_CONTACTS;
	reply[1] = FZN_CONTACT_DEVICES_LIST_IN;
	fzn_put_be32(reply + 2, from);
	fzn_put_be32(reply + 6, set.n > UINT32_MAX ? UINT32_MAX : (uint32_t)set.n);
	reply[10] = (uint8_t)n;
	return at;
}

int fzn_contact_devices_query_step(fzn_contact_devices_querying_t *q, const uint8_t *reply,
                                   size_t reply_len, uint8_t *request, size_t cap,
                                   size_t *request_len, int *done)
{
	size_t n;
	situ_msg_t m;
	situ_view_t v;
	uint32_t need = 0;
	uint8_t more;

	if (!q || !q->live || !request || cap < (q->buckets ? FZN_CONTACT_DEVICES_QUERY_IN_MAX : FZN_CONTACT_DEVICES_QUERY_LEN)
	    || !request_len || !done)
		return 0;
	*done = 1;
	q->live = 0;
	if (q->buckets && reply) {
		const int r = query_in_step(q, reply, reply_len, request, request_len, done);

		if (r >= 0)
			return r;
		/* A HOST FROM BEFORE THE SUMS, which answers in words: asked for all of it. */
		q->buckets = 0;
		q->from = 0;
		q->live = 1;
		*done = 0;
		devices_query(q, request, request_len);
		return 1;
	}
	/* THE PAGE READ WHOLE AS THE SCHEMA SAYS, sec 1387: version, type, a
	 * `more` of 0 or 1 and EXACTLY ITS ENTRIES, before any is handed on --
	 * a page broken in its frame gives nothing. Each entry is then decoded
	 * as a device in turn, and one that is not ends the page there. */
	if (!reply || reply_len < FZN_CONTACT_DEVICES_LIST_HEAD_LEN || reply_len > UINT32_MAX
	    || fzn_contact_devices_wire_fzn_contact_devices_list_required(reply, (uint32_t)reply_len, &need) != SITU_OK
	    || need != reply_len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
	if (fzn_contact_devices_wire_fzn_contact_devices_list_view(&m, 0u, (uint32_t)reply_len, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_list_validate(v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_list_version_get(v) != FZN_CMD_CONTACTS
	    || fzn_contact_devices_wire_fzn_contact_devices_list_type_get(v) != FZN_CONTACT_DEVICES_LIST
	    || fzn_contact_devices_wire_fzn_contact_devices_list_from_get(v) != q->from)
		return 0;
	n = fzn_contact_devices_wire_fzn_contact_devices_list_count_get(v);
	more = fzn_contact_devices_wire_fzn_contact_devices_list_more_get(v);
	/* A page that says more names some. */
	if (more && n == 0u)
		return 0;
	if (!entries_take(q, v, n, fzn_contact_devices_wire_fzn_contact_devices_list_entries_at))
		return 0;
	if (!more)
		return 1;
	q->from += n;
	/* WHERE THE PLAIN QUERY'S `from` ENDS, a byte: by sums there is no such end. */
	if (q->from > 255u)
		return 1;
	*done = 0;
	q->live = 1;
	devices_query(q, request, request_len);
	return 1;
}

int fzn_contact_devices_query(int whose, fzn_contact_devices_ask_t ask, void *ctx,
                              void (*take)(void *ctx, const fzn_contact_device_t *d),
                              void *take_ctx, size_t *count)
{
	static FZN_PER_THREAD uint8_t reply[FZN_CONTACT_DEVICES_REPLY_MAX];
	fzn_contact_devices_querying_t q;
	uint8_t request[FZN_CONTACT_DEVICES_QUERY_LEN];
	size_t request_len = 0, reply_len;
	int ok, done = 0, answered;

	if (count)
		*count = 0;
	if (!ask || !count)
		return 0;
	ok = fzn_contact_devices_query_begin(&q, whose, take, take_ctx, request, sizeof(request),
	                                     &request_len);
	while (ok && !done) {
		/* Asked first, apart from the step: see `record/exchange.c`. */
		reply_len = 0;
		answered = ask(ctx, request, request_len, reply, sizeof(reply), &reply_len);
		ok = fzn_contact_devices_query_step(&q, answered ? reply : NULL, reply_len, request,
		                                    sizeof(request), &request_len, &done);
	}
	*count = q.count;
	return ok;
}

int fzn_contact_devices_query_whose(const uint8_t *request, size_t request_len)
{
	situ_msg_t m;
	situ_view_t v;

	if (!request)
		return -1;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (request_len == FZN_CONTACT_DEVICES_QUERY_LEN
	    && fzn_contact_devices_wire_fzn_contact_devices_query_view(&m, 0u, &v) == SITU_OK
	    && fzn_contact_devices_wire_fzn_contact_devices_query_validate(v) == SITU_OK)
		return fzn_contact_devices_wire_fzn_contact_devices_query_whose_get(v);
	if (fzn_contact_devices_wire_fzn_contact_devices_query_in_view(&m, 0u, (uint32_t)request_len, &v) == SITU_OK
	    && fzn_contact_devices_wire_fzn_contact_devices_query_in_validate(v) == SITU_OK)
		return fzn_contact_devices_wire_fzn_contact_devices_query_in_whose_get(v);
	return -1;
}

size_t fzn_contact_devices_query_answer(const uint8_t *request, size_t request_len,
                                        int (*hosts_at)(void *ctx, size_t i,
                                                        fzn_contact_device_t *out),
                                        int (*kept_at)(void *ctx, size_t i,
                                                       fzn_contact_device_t *out),
                                        int (*out_at)(void *ctx, size_t i,
                                                      fzn_contact_device_t *out),
                                        void *ctx, uint8_t *reply, size_t reply_cap)
{
	static FZN_PER_THREAD fzn_contact_device_t d;
	int (*entry_at)(void *, size_t, fzn_contact_device_t *);
	size_t at = FZN_CONTACT_DEVICES_LIST_HEAD_LEN, i, n = 0, len;
	situ_msg_t m;
	situ_view_t v;

	/* THE QUERY READ AS THE SCHEMA SAYS, sec 1386: version, type and
	 * `whose` 0 to 2 the generated validate's. */
	if (!request || !reply || request_len != FZN_CONTACT_DEVICES_QUERY_LEN)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_contact_devices_wire_fzn_contact_devices_query_view(&m, 0u, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_query_validate(v) != SITU_OK)
		return 0;
	switch (fzn_contact_devices_wire_fzn_contact_devices_query_whose_get(v)) {
	case FZN_CONTACT_DEVICES_HOSTS:
		entry_at = hosts_at;
		break;
	case FZN_CONTACT_DEVICES_KEPT:
		entry_at = kept_at;
		break;
	default:
		entry_at = out_at;
		break;
	}
	if (!entry_at || reply_cap < FZN_CONTACT_DEVICES_LIST_HEAD_LEN)
		return 0;
	if (reply_cap > FZN_CONTACT_DEVICES_REPLY_MAX)
		reply_cap = FZN_CONTACT_DEVICES_REPLY_MAX;
	reply[0] = FZN_CMD_CONTACTS;
	reply[1] = FZN_CONTACT_DEVICES_LIST;
	reply[2] = fzn_contact_devices_wire_fzn_contact_devices_query_from_get(v);
	reply[4] = 0u;
	for (i = fzn_contact_devices_wire_fzn_contact_devices_query_from_get(v); entry_at(ctx, i, &d); i++) {
		if (n == 255u
		    || fzn_contact_device_encode(&d, reply + at + 2u,
		                                 reply_cap > at + 2u ? reply_cap - at - 2u : 0u, &len)
		               != FZN_CONTACT_DEVICE_OK) {
			/* ONE THAT WILL NOT FIT IS THE NEXT PAGE'S. Every entry fits
			 * an empty page, so one that does not there will never
			 * encode, and the list ends rather than skip it -- a
			 * skipped index would put the asker's `from` out of step. */
			reply[4] = n ? 1u : 0u;
			break;
		}
		fzn_put_be16(reply + at, (uint16_t)len);
		at += 2u + len;
		n++;
	}
	reply[3] = (uint8_t)n;
	return at;
}

/* ---- a contact's revocations, sec 776 ------------------------------------ */

static void revoked_query(const fzn_contact_revoked_querying_t *q, uint8_t *request,
                          size_t *request_len)
{
	uint32_t wrote = 0;

	(void)fzn_contact_devices_wire_fzn_contact_devices_revoked_build(request, FZN_CONTACT_DEVICES_REVOKED_LEN,
	                                                                 FZN_CMD_CONTACTS, FZN_CONTACT_DEVICES_REVOKED,
	                                                                 q->from, &wrote);
	*request_len = FZN_CONTACT_DEVICES_REVOKED_LEN;
}

int fzn_contact_revoked_query_begin(fzn_contact_revoked_querying_t *q,
                                    void (*take)(void *ctx,
                                                 const uint8_t record[FZN_REVOCATION_LEN]),
                                    void *take_ctx, uint8_t *request, size_t cap,
                                    size_t *request_len)
{
	if (!q || !take || !request || cap < FZN_CONTACT_DEVICES_REVOKED_LEN || !request_len)
		return 0;
	q->take = take;
	q->take_ctx = take_ctx;
	q->from = 0;
	q->count = 0;
	q->live = 1;
	revoked_query(q, request, request_len);
	return 1;
}

int fzn_contact_revoked_query_step(fzn_contact_revoked_querying_t *q, const uint8_t *reply,
                                   size_t reply_len, uint8_t *request, size_t cap,
                                   size_t *request_len, int *done)
{
	size_t k, n;
	situ_msg_t m;
	situ_view_t v;
	uint32_t need = 0;
	const uint8_t *records;
	uint8_t more;

	if (!q || !q->live || !request || cap < FZN_CONTACT_DEVICES_REVOKED_LEN || !request_len
	    || !done)
		return 0;
	*done = 1;
	q->live = 0;
	/* READ AS THE SCHEMA SAYS, sec 1387: version, type, a `more` of 0 or 1
	 * and EXACTLY ITS RECORDS; the page the one asked, and a page that
	 * says more naming some, the codec's. */
	if (!reply || reply_len < FZN_CONTACT_DEVICES_RECORDS_HEAD_LEN || reply_len > UINT32_MAX
	    || fzn_contact_devices_wire_fzn_contact_devices_records_required(reply, (uint32_t)reply_len, &need) != SITU_OK
	    || need != reply_len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
	if (fzn_contact_devices_wire_fzn_contact_devices_records_view(&m, 0u, (uint32_t)reply_len, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_records_validate(v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_records_version_get(v) != FZN_CMD_CONTACTS
	    || fzn_contact_devices_wire_fzn_contact_devices_records_type_get(v) != FZN_CONTACT_DEVICES_RECORDS
	    || fzn_contact_devices_wire_fzn_contact_devices_records_from_get(v) != q->from)
		return 0;
	n = fzn_contact_devices_wire_fzn_contact_devices_records_count_get(v);
	more = fzn_contact_devices_wire_fzn_contact_devices_records_more_get(v);
	if (more && n == 0u)
		return 0;
	records = fzn_contact_devices_wire_fzn_contact_devices_records_records_ptr(v);
	for (k = 0; k < n; k++) {
		q->take(q->take_ctx, records + k * FZN_REVOCATION_LEN);
		q->count++;
	}
	if (!more)
		return 1;
	if (q->from > UINT32_MAX - n)
		return 1;
	q->from += (uint32_t)n;
	*done = 0;
	q->live = 1;
	revoked_query(q, request, request_len);
	return 1;
}

int fzn_contact_devices_news(uint8_t *request, size_t cap)
{
	uint32_t wrote = 0;

	return request && cap >= FZN_CONTACT_DEVICES_NEWS_LEN
	       && fzn_contact_devices_wire_fzn_contact_devices_news_build(request, FZN_CONTACT_DEVICES_NEWS_LEN, FZN_CMD_CONTACTS,
	                                                                  FZN_CONTACT_DEVICES_NEWS, &wrote)
	                  == SITU_OK
	       && wrote == FZN_CONTACT_DEVICES_NEWS_LEN;
}

size_t fzn_contact_devices_news_answer(const uint8_t *request, size_t request_len, uint8_t *reply, size_t reply_cap)
{
	uint32_t wrote = 0;
	situ_msg_t m;
	situ_view_t v;

	if (!request || !reply || request_len != FZN_CONTACT_DEVICES_NEWS_LEN)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_contact_devices_wire_fzn_contact_devices_news_view(&m, 0u, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_news_validate(v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_taken_build(reply, (uint32_t)reply_cap, FZN_CMD_CONTACTS,
	                                                                FZN_CONTACT_DEVICES_TAKEN, 1u, &wrote)
	               != SITU_OK)
		return 0;
	return wrote;
}

int fzn_contact_devices_level_ask(uint8_t level, uint8_t *request, size_t cap, size_t *request_len)
{
	uint32_t wrote = 0;

	if (!request || !request_len || cap < FZN_CONTACT_DEVICES_LEVEL_LEN
	    || fzn_contact_devices_wire_fzn_contact_devices_level_ask_build(request, FZN_CONTACT_DEVICES_LEVEL_LEN,
	                                                                    FZN_CMD_CONTACTS, FZN_CONTACT_DEVICES_LEVEL_ASK,
	                                                                    level, &wrote)
	               != SITU_OK)
		return 0;
	*request_len = wrote;
	return 1;
}

size_t fzn_contact_devices_level_answer(const uint8_t *request, size_t request_len, uint8_t level, uint8_t *its,
                                        uint8_t *reply, size_t reply_cap)
{
	uint32_t wrote = 0;
	situ_msg_t m;
	situ_view_t v;

	if (!request || !reply || !its || request_len != FZN_CONTACT_DEVICES_LEVEL_LEN || reply_cap < FZN_CONTACT_DEVICES_LEVEL_LEN)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_contact_devices_wire_fzn_contact_devices_level_ask_view(&m, 0u, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_level_ask_validate(v) != SITU_OK)
		return 0;
	*its = fzn_contact_devices_wire_fzn_contact_devices_level_ask_level_get(v);
	if (fzn_contact_devices_wire_fzn_contact_devices_level_build(reply, FZN_CONTACT_DEVICES_LEVEL_LEN, FZN_CMD_CONTACTS,
	                                                             FZN_CONTACT_DEVICES_LEVEL, level, &wrote)
	    != SITU_OK)
		return 0;
	return wrote;
}

int fzn_contact_devices_level_reply(const uint8_t *reply, size_t reply_len)
{
	fzn_status_t code;
	situ_msg_t m;
	situ_view_t v;

	if (!reply || !reply_len)
		return -1;
	if (reply_len == FZN_CONTACT_DEVICES_LEVEL_LEN && reply[0] == FZN_CMD_CONTACTS && reply[1] == FZN_CONTACT_DEVICES_LEVEL) {
		situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
		if (fzn_contact_devices_wire_fzn_contact_devices_level_view(&m, 0u, &v) != SITU_OK
		    || fzn_contact_devices_wire_fzn_contact_devices_level_validate(v) != SITU_OK)
			return -1;
		return fzn_contact_devices_wire_fzn_contact_devices_level_level_get(v);
	}
	if (fzn_status_read(reply, reply_len, &code, NULL, NULL))
		return code == FZN_STATUS_DENIED || code == FZN_STATUS_UNSUPPORTED || code == FZN_STATUS_MALFORMED ? 0 : -1;
	return 0;
}

int fzn_contact_devices_told(const uint8_t *record, size_t record_len, uint8_t *request, size_t cap, size_t *request_len)
{
	uint32_t wrote = 0;

	if (!record || !record_len || record_len > FZN_CONTACT_ESTATE_RECORD_MAX || !request || !request_len
	    || cap < 2u + record_len
	    || fzn_contact_devices_wire_fzn_contact_devices_told_build(request, (uint32_t)cap, FZN_CMD_CONTACTS,
	                                                               FZN_CONTACT_DEVICES_TOLD, record, (uint32_t)record_len,
	                                                               &wrote)
	               != SITU_OK)
		return 0;
	*request_len = wrote;
	return 1;
}

size_t fzn_contact_devices_told_answer(const uint8_t *request, size_t request_len,
                                       int (*take)(void *ctx, const uint8_t *record, size_t len), void *ctx, uint8_t *reply,
                                       size_t reply_cap)
{
	uint32_t wrote = 0;
	situ_msg_t m;
	situ_view_t v;
	int taken;

	if (!request || !reply || !take || request_len < 3u || request_len > 2u + FZN_CONTACT_ESTATE_RECORD_MAX
	    || request[0] != FZN_CMD_CONTACTS || request[1] != FZN_CONTACT_DEVICES_TOLD)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_contact_devices_wire_fzn_contact_devices_told_view(&m, 0u, (uint32_t)request_len, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_told_validate(v) != SITU_OK)
		return 0;
	taken = take(ctx, fzn_contact_devices_wire_fzn_contact_devices_told_record_ptr(v),
	             fzn_contact_devices_wire_fzn_contact_devices_told_record_len(v));
	if (fzn_contact_devices_wire_fzn_contact_devices_taken_build(reply, (uint32_t)reply_cap, FZN_CMD_CONTACTS,
	                                                             FZN_CONTACT_DEVICES_TAKEN, taken ? 1u : 0u, &wrote)
	    != SITU_OK)
		return 0;
	return wrote;
}

size_t fzn_contact_revoked_answer(const uint8_t *request, size_t request_len,
                                  int (*record_at)(void *ctx, size_t i,
                                                   uint8_t out[FZN_REVOCATION_LEN]),
                                  void *ctx, uint8_t *reply, size_t reply_cap)
{
	uint8_t record[FZN_REVOCATION_LEN];
	size_t at = FZN_CONTACT_DEVICES_RECORDS_HEAD_LEN, i, n = 0;
	uint32_t from;
	situ_msg_t m;
	situ_view_t v;

	if (!request || !record_at || !reply || request_len != FZN_CONTACT_DEVICES_REVOKED_LEN
	    || reply_cap < FZN_CONTACT_DEVICES_RECORDS_HEAD_LEN)
		return 0;
	/* THE QUERY READ AS THE SCHEMA SAYS, sec 1387. */
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_contact_devices_wire_fzn_contact_devices_revoked_view(&m, 0u, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_revoked_validate(v) != SITU_OK)
		return 0;
	if (reply_cap > FZN_CONTACT_DEVICES_REPLY_MAX)
		reply_cap = FZN_CONTACT_DEVICES_REPLY_MAX;
	from = fzn_contact_devices_wire_fzn_contact_devices_revoked_from_get(v);
	reply[0] = FZN_CMD_CONTACTS;
	reply[1] = FZN_CONTACT_DEVICES_RECORDS;
	fzn_put_be32(reply + 2, from);
	reply[7] = 0u;
	for (i = from; record_at(ctx, i, record); i++) {
		/* ONE PAST THE ROOM IS THE NEXT PAGE'S. */
		if (n == 255u || at + FZN_REVOCATION_LEN > reply_cap) {
			reply[7] = 1u;
			break;
		}
		memcpy(reply + at, record, FZN_REVOCATION_LEN);
		at += FZN_REVOCATION_LEN;
		n++;
	}
	reply[6] = (uint8_t)n;
	return at;
}

#define REVOCATION_ROW_LEN ((size_t)FZN_PERSIST_HEAD_LEN + FZN_REVOCATION_LEN)

/* A ROW'S KEY: its triple, hashed, so one triple has one row. */
static int revocation_key(const fzn_hash_ops_t *hash, fzn_revocation_record_t rec,
                          uint8_t key[FZN_PUBKEY_LEN])
{
	uint8_t triple[FZN_PUBKEY_LEN * 2u + sizeof(fzn_cap_id_t)];

	memcpy(triple, fzn_revocation_issuer(rec), FZN_PUBKEY_LEN);
	memcpy(triple + FZN_PUBKEY_LEN, fzn_revocation_capability(rec), sizeof(fzn_cap_id_t));
	memcpy(triple + FZN_PUBKEY_LEN + sizeof(fzn_cap_id_t), fzn_revocation_grantee(rec),
	       FZN_PUBKEY_LEN);
	return hash->hash(hash->ctx, key, FZN_PUBKEY_LEN, triple, sizeof(triple));
}

/* IS WHAT `revocations` HOLDS FOR `rec`'s TRIPLE EXACTLY `rec`? A revocation
 * holds its own hash, live; a withdrawal the hash it names, withdrawn. As
 * `node/revoke.c` asks before saving a vote, so a stale copy admission took
 * without storing is not saved over the newer record. */
static int holds_exactly(const fzn_revocation_store_t *revocations, const fzn_hash_ops_t *hash,
                         const uint8_t record[FZN_REVOCATION_LEN], fzn_revocation_record_t rec)
{
	uint8_t id[FZN_REVOCATION_ID_LEN], mine[FZN_REVOCATION_ID_LEN];
	int withdrawn = 0;

	if (!fzn_revocation_lookup(revocations, fzn_revocation_issuer(rec),
	                           fzn_revocation_capability(rec), fzn_revocation_grantee(rec), id,
	                           &withdrawn))
		return 0;
	if (fzn_revocation_is_withdrawal(rec))
		return withdrawn && memcmp(id, fzn_revocation_supersedes(rec), sizeof(id)) == 0;
	if (!hash->hash(hash->ctx, mine, sizeof(mine), record, FZN_REVOCATION_LEN))
		return 0;
	return !withdrawn && memcmp(id, mine, sizeof(id)) == 0;
}

fzn_contact_device_err_t fzn_contact_revocation_take(fzn_revocation_store_t *revocations,
                                                     const fzn_persist_ops_t *store,
                                                     const uint8_t owner[FZN_PUBKEY_LEN],
                                                     const fzn_cap_id_t *member,
                                                     const uint8_t record[FZN_REVOCATION_LEN],
                                                     const fzn_sign_ops_t *sign,
                                                     const fzn_hash_ops_t *hash)
{
	uint8_t row[REVOCATION_ROW_LEN], key[FZN_PUBKEY_LEN];
	fzn_revocation_record_t rec;
	fzn_chain_err_t cerr;

	if (!revocations || !store || !store->save || !owner || !member || !record || !sign
	    || !hash || !hash->hash)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	/* FOR THE MEMBER CAPABILITY, or nothing of this. */
	if (fzn_revocation_open(record, FZN_REVOCATION_LEN, &rec) != FZN_CHAIN_OK
	    || memcmp(fzn_revocation_capability(rec), member, sizeof(*member)) != 0)
		return FZN_CONTACT_DEVICE_ERR_REFUSED;
	/* AND THE OWNER'S: a root's offer is refused unless its issuer is the
	 * root named, and this store names no root set to widen that. */
	cerr = fzn_revocation_admit(revocations, fzn_revocation_offer_root(rec), owner, sign, hash,
	                            NULL);
	if (cerr == FZN_CHAIN_ERR_STORE_FULL)
		return FZN_CONTACT_DEVICE_ERR_ROOM;
	if (cerr != FZN_CHAIN_OK)
		return FZN_CONTACT_DEVICE_ERR_REFUSED;
	if (!holds_exactly(revocations, hash, record, rec))
		return FZN_CONTACT_DEVICE_OK;
	if (!revocation_key(hash, rec, key)
	    || fzn_persist_head_write(row, sizeof(row), FZN_REVOCATION_LEN,
	                              FZN_PERSIST_BLOB_REVOCATION)
	               != FZN_PERSIST_OK)
		return FZN_CONTACT_DEVICE_ERR_BACKEND;
	memcpy(row + FZN_PERSIST_HEAD_LEN, record, FZN_REVOCATION_LEN);
	return store->save(store->ctx, FZN_PERSIST_CONTACT_REVOCATION, key, row, sizeof(row))
	               ? FZN_CONTACT_DEVICE_OK
	               : FZN_CONTACT_DEVICE_ERR_BACKEND;
}

struct revocations_walk {
	fzn_revocation_store_t *revocations;
	const fzn_persist_ops_t *store;
	const fzn_sign_ops_t *sign;
	const fzn_hash_ops_t *hash;
	size_t count, skipped;
	int full;
};

static int revocation_walked(void *arg, const uint8_t key[FZN_PUBKEY_LEN])
{
	struct revocations_walk *w = arg;
	uint8_t row[REVOCATION_ROW_LEN], filed[FZN_PUBKEY_LEN];
	fzn_revocation_record_t rec;
	fzn_chain_err_t cerr;
	size_t len = 0;

	/* FILED UNDER ITS OWN TRIPLE, or a row nobody here wrote. */
	if (!w->store->load(w->store->ctx, FZN_PERSIST_CONTACT_REVOCATION, key, row, sizeof(row),
	                    &len)
	    || fzn_persist_head_check(row, len, FZN_REVOCATION_LEN, FZN_PERSIST_BLOB_REVOCATION)
	               != FZN_PERSIST_OK
	    || fzn_revocation_open(row + FZN_PERSIST_HEAD_LEN, FZN_REVOCATION_LEN, &rec)
	               != FZN_CHAIN_OK
	    || !revocation_key(w->hash, rec, filed) || memcmp(filed, key, FZN_PUBKEY_LEN) != 0) {
		w->skipped++;
		return 1;
	}
	cerr = fzn_revocation_admit(w->revocations, fzn_revocation_offer_root(rec),
	                            fzn_revocation_issuer(rec), w->sign, w->hash, NULL);
	if (cerr == FZN_CHAIN_ERR_STORE_FULL) {
		w->full = 1;
		return 0;
	}
	if (cerr != FZN_CHAIN_OK)
		w->skipped++;
	else
		w->count++;
	return 1;
}

fzn_contact_device_err_t fzn_contact_revocations_load(fzn_revocation_store_t *revocations,
                                                      const fzn_persist_ops_t *store,
                                                      const fzn_sign_ops_t *sign,
                                                      const fzn_hash_ops_t *hash, size_t *count,
                                                      size_t *skipped)
{
	struct revocations_walk w;

	if (count)
		*count = 0;
	if (skipped)
		*skipped = 0;
	if (!revocations || !store || !store->load || !sign || !hash || !hash->hash || !count
	    || !skipped)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	memset(&w, 0, sizeof(w));
	w.revocations = revocations;
	w.store = store;
	w.sign = sign;
	w.hash = hash;
	if (!fzn_persist_each(store, FZN_PERSIST_CONTACT_REVOCATION, revocation_walked, &w)
	    && !w.full)
		return FZN_CONTACT_DEVICE_ERR_BACKEND;
	*count = w.count;
	*skipped = w.skipped;
	return w.full ? FZN_CONTACT_DEVICE_ERR_ROOM : FZN_CONTACT_DEVICE_OK;
}

/* ONE ROW, walked into the caller's room while there is any. */
struct revocations_listing {
	const fzn_persist_ops_t *store;
	const fzn_hash_ops_t *hash;
	uint8_t (*out)[FZN_REVOCATION_LEN];
	size_t cap, n;
};

static int revocation_listed(void *arg, const uint8_t key[FZN_PUBKEY_LEN])
{
	struct revocations_listing *l = arg;
	uint8_t row[REVOCATION_ROW_LEN], filed[FZN_PUBKEY_LEN];
	fzn_revocation_record_t rec;
	size_t len = 0;

	if (!l->store->load(l->store->ctx, FZN_PERSIST_CONTACT_REVOCATION, key, row, sizeof(row),
	                    &len)
	    || fzn_persist_head_check(row, len, FZN_REVOCATION_LEN, FZN_PERSIST_BLOB_REVOCATION)
	               != FZN_PERSIST_OK
	    || fzn_revocation_open(row + FZN_PERSIST_HEAD_LEN, FZN_REVOCATION_LEN, &rec)
	               != FZN_CHAIN_OK
	    || !revocation_key(l->hash, rec, filed) || memcmp(filed, key, FZN_PUBKEY_LEN) != 0)
		return 1;
	if (l->n < l->cap)
		memcpy(l->out[l->n], row + FZN_PERSIST_HEAD_LEN, FZN_REVOCATION_LEN);
	l->n++;
	return 1;
}

fzn_contact_device_err_t fzn_contact_revocations_list(const fzn_persist_ops_t *store,
                                                      const fzn_hash_ops_t *hash,
                                                      uint8_t (*out)[FZN_REVOCATION_LEN],
                                                      size_t cap, size_t *count)
{
	struct revocations_listing l;

	if (!count)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	*count = 0;
	if (!store || !store->load || !hash || !hash->hash || (!out && cap))
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	memset(&l, 0, sizeof(l));
	l.store = store;
	l.hash = hash;
	l.out = out;
	l.cap = cap;
	if (!fzn_persist_each(store, FZN_PERSIST_CONTACT_REVOCATION, revocation_listed, &l))
		return FZN_CONTACT_DEVICE_ERR_BACKEND;
	*count = l.n;
	return l.n > cap ? FZN_CONTACT_DEVICE_ERR_ROOM : FZN_CONTACT_DEVICE_OK;
}

/* THE OWNER'S LIVE REVOCATION OF `key`, if the store holds one: 1, with
 * whether it draws a line. */
static int owner_revoked(const fzn_revocation_store_t *revocations,
                         const uint8_t owner[FZN_PUBKEY_LEN], const fzn_cap_id_t *member,
                         const uint8_t key[FZN_PUBKEY_LEN], int *lined)
{
	static const uint8_t NOTHING[FZN_REVOCATION_ID_LEN] = { 0 };
	size_t i;

	for (i = 0; i < revocations->used; i++) {
		const fzn_revocation_t *e = &revocations->entries[i];

		if (!e->withdrawn && memcmp(e->issuer, owner, FZN_PUBKEY_LEN) == 0
		    && memcmp(e->grantee, key, FZN_PUBKEY_LEN) == 0
		    && memcmp(&e->capability, member, sizeof(*member)) == 0) {
			*lined = memcmp(e->cut, NOTHING, sizeof(NOTHING)) != 0;
			return 1;
		}
	}
	return 0;
}

int fzn_contact_device_revoked(const fzn_contact_device_t *d,
                               const fzn_revocation_store_t *revocations,
                               const fzn_cap_id_t *member)
{
	fzn_chain_hop_t hop;
	size_t i;
	int lined = 0;

	if (!d || !revocations || !member || !fzn_revocation_store_sound(revocations)
	    || d->hop_count > FZN_CHAIN_MAX_HOPS)
		return 0;
	/* EACH KEY THE CHAIN GRANTS, the device last: the device's own
	 * revocation drops it whatever its line; a key above it only when that
	 * vote trusts none of its acts, its grant of the device among them. */
	for (i = 0; i < d->hop_count; i++) {
		if (fzn_hop_open(d->hops[i], FZN_HOP_LEN, &hop) != FZN_CHAIN_OK)
			return 0;
		if (owner_revoked(revocations, d->owner, member, fzn_hop_grantee(hop), &lined)
		    && (i + 1u == d->hop_count || !lined))
			return 1;
	}
	return 0;
}

/* ---- a contact's estate, sec 781 ----------------------------------------- */

fzn_contact_device_err_t fzn_contact_estate_item_encode(const fzn_contact_estate_item_t *item,
                                                        uint8_t *out, size_t cap, size_t *len)
{
	size_t n;

	if (!item || !out || !len || item->record_len == 0u
	    || item->record_len > FZN_CONTACT_ESTATE_RECORD_MAX
	    || item->hop_count > FZN_CHAIN_MAX_HOPS)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	n = 1u + 2u + item->record_len + 1u + item->hop_count * FZN_HOP_LEN;
	/* BUILT BY THE GENERATED CODE, sec 1388, which refuses a kind outside
	 * 1 to 4. */
	{
		uint32_t wrote = 0;

		if (n > cap
		    || fzn_contact_devices_wire_fzn_contact_estate_item_build(out, (uint32_t)n, item->kind, item->record,
		                                                              (uint32_t)item->record_len,
		                                                              (const uint8_t *)item->hops,
		                                                              (uint32_t)(item->hop_count * FZN_HOP_LEN), &wrote)
		               != SITU_OK
		    || wrote != n)
			return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	}
	*len = n;
	return FZN_CONTACT_DEVICE_OK;
}

fzn_contact_device_err_t fzn_contact_estate_item_decode(const uint8_t *bytes, size_t len,
                                                        fzn_contact_estate_item_t *out)
{
	size_t record_len, hop_count;
	situ_msg_t m;
	situ_view_t v;
	uint32_t need = 0;

	if (!bytes || !out)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	memset(out, 0, sizeof(*out));
	/* READ AS THE SCHEMA SAYS, sec 1388: EXACTLY ITS LENGTH, a kind this
	 * reads, a record of 1 to 1536 bytes and at most 8 hops. */
	if (len < 4u || len > UINT32_MAX
	    || fzn_contact_devices_wire_fzn_contact_estate_item_required(bytes, (uint32_t)len, &need) != SITU_OK
	    || need != len)
		return FZN_CONTACT_DEVICE_ERR_SHAPE;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);
	if (fzn_contact_devices_wire_fzn_contact_estate_item_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_estate_item_validate(v) != SITU_OK)
		return FZN_CONTACT_DEVICE_ERR_SHAPE;
	record_len = fzn_contact_devices_wire_fzn_contact_estate_item_record_len_get(v);
	hop_count = fzn_contact_devices_wire_fzn_contact_estate_item_hop_count_get(v);
	if (record_len > FZN_CONTACT_ESTATE_RECORD_MAX || hop_count > FZN_CHAIN_MAX_HOPS)
		return FZN_CONTACT_DEVICE_ERR_SHAPE;
	out->kind = fzn_contact_devices_wire_fzn_contact_estate_item_kind_get(v);
	out->record_len = record_len;
	memcpy(out->record, fzn_contact_devices_wire_fzn_contact_estate_item_record_ptr(v), record_len);
	out->hop_count = hop_count;
	memcpy(out->hops, fzn_contact_devices_wire_fzn_contact_estate_item_hops_ptr(v), hop_count * FZN_HOP_LEN);
	return FZN_CONTACT_DEVICE_OK;
}

/* A PAGE OF THE ESTATE'S, read whole as the schema says (sec 1388):
 * `required` (EXACTLY ITS ENTRIES), the view and `validate` -- version,
 * type, a `more` of 0 or 1, every entry's length in its bounds -- into
 * `v`, which points into `m`, the caller's. */
enum { PAGE_ITEMS = 1, PAGE_ROWS = 2, PAGE_ACTS = 3 };

static int page_view(situ_msg_t *m, const uint8_t *reply, size_t reply_len, size_t head, int which,
                     situ_view_t *v)
{
	uint32_t need = 0, len;
	situ_err_t r = SITU_ERR_BOUNDS, ok = SITU_ERR_BOUNDS;

	if (!reply || reply_len < head || reply_len > UINT32_MAX)
		return 0;
	len = (uint32_t)reply_len;
	situ_msg_init(m, (uint8_t *)(uintptr_t)reply, len);
	if (which == PAGE_ITEMS) {
		r = fzn_contact_devices_wire_fzn_contact_devices_items_required(reply, len, &need);
		ok = r == SITU_OK && need == len ? fzn_contact_devices_wire_fzn_contact_devices_items_view(m, 0u, len, v)
		                                 : SITU_ERR_BOUNDS;
		ok = ok == SITU_OK ? fzn_contact_devices_wire_fzn_contact_devices_items_validate(*v) : ok;
	} else if (which == PAGE_ROWS) {
		r = fzn_contact_devices_wire_fzn_contact_devices_kept_rows_required(reply, len, &need);
		ok = r == SITU_OK && need == len ? fzn_contact_devices_wire_fzn_contact_devices_kept_rows_view(m, 0u, len, v)
		                                 : SITU_ERR_BOUNDS;
		ok = ok == SITU_OK ? fzn_contact_devices_wire_fzn_contact_devices_kept_rows_validate(*v) : ok;
	} else if (which == PAGE_ACTS) {
		r = fzn_contact_devices_wire_fzn_contact_devices_act_entries_required(reply, len, &need);
		ok = r == SITU_OK && need == len
		             ? fzn_contact_devices_wire_fzn_contact_devices_act_entries_view(m, 0u, len, v)
		             : SITU_ERR_BOUNDS;
		ok = ok == SITU_OK ? fzn_contact_devices_wire_fzn_contact_devices_act_entries_validate(*v) : ok;
	}
	return ok == SITU_OK;
}

static void estate_query(const fzn_contact_estate_querying_t *q, uint8_t *request,
                         size_t *request_len)
{
	uint32_t wrote = 0;

	(void)fzn_contact_devices_wire_fzn_contact_devices_estate_build(request, FZN_CONTACT_DEVICES_ESTATE_LEN, FZN_CMD_CONTACTS,
	                                                                 FZN_CONTACT_DEVICES_ESTATE, q->from, &wrote);
	*request_len = FZN_CONTACT_DEVICES_ESTATE_LEN;
}

int fzn_contact_estate_query_begin(fzn_contact_estate_querying_t *q,
                                   void (*take)(void *ctx, const fzn_contact_estate_item_t *item),
                                   void *take_ctx, uint8_t *request, size_t cap,
                                   size_t *request_len)
{
	if (!q || !take || !request || cap < FZN_CONTACT_DEVICES_ESTATE_LEN || !request_len)
		return 0;
	q->take = take;
	q->take_ctx = take_ctx;
	q->from = 0;
	q->count = 0;
	q->k = 0;
	q->live = 1;
	estate_query(q, request, request_len);
	return 1;
}

int fzn_contact_estate_query_step(fzn_contact_estate_querying_t *q, const uint8_t *reply,
                                  size_t reply_len, uint8_t *request, size_t cap,
                                  size_t *request_len, int *done)
{
	static FZN_PER_THREAD fzn_contact_estate_item_t item;
	size_t k, n;
	situ_msg_t m;
	situ_view_t v, e;
	uint8_t more, kk;
	int pass;

	if (!q || !q->live || !request || cap < FZN_CONTACT_DEVICES_ESTATE_LEN || !request_len
	    || !done)
		return 0;
	*done = 1;
	q->live = 0;
	/* EVERY ITEM READ BEFORE ANY IS TAKEN, sec 1388: the page whole as the
	 * schema says -- frame, every entry's length and each item's shape --
	 * then each item decoded once to check and again to take, so a page
	 * that will not read gives nothing, rather than its first half. */
	if (!page_view(&m, reply, reply_len, FZN_CONTACT_DEVICES_ITEMS_HEAD_LEN, PAGE_ITEMS, &v)
	    || fzn_contact_devices_wire_fzn_contact_devices_items_from_get(v) != q->from)
		return 0;
	n = fzn_contact_devices_wire_fzn_contact_devices_items_count_get(v);
	more = fzn_contact_devices_wire_fzn_contact_devices_items_more_get(v);
	kk = fzn_contact_devices_wire_fzn_contact_devices_items_k_get(v);
	if (more && n == 0u)
		return 0;
	for (pass = 0; pass < 2; pass++) {
		/* THE ESTATE'S k TAKEN once the page has read whole. */
		if (pass == 1 && kk > q->k)
			q->k = kk;
		for (k = 0; k < n; k++) {
			situ_view_t it;

			if (fzn_contact_devices_wire_fzn_contact_devices_items_items_at(v, (uint32_t)k, &e) != SITU_OK
			    || fzn_contact_devices_wire_fzn_contact_estate_listed_item_view(e, &it) != SITU_OK
			    || fzn_contact_estate_item_decode(situ_base(it), fzn_contact_devices_wire_fzn_contact_estate_listed_len_get(e),
			                                      &item)
			               != FZN_CONTACT_DEVICE_OK)
				return 0;
			if (pass == 1) {
				q->take(q->take_ctx, &item);
				q->count++;
			}
		}
	}
	if (!more || q->from > UINT32_MAX - n)
		return 1;
	q->from += (uint32_t)n;
	*done = 0;
	q->live = 1;
	estate_query(q, request, request_len);
	return 1;
}

size_t fzn_contact_estate_answer(const uint8_t *request, size_t request_len,
                                 int (*item_at)(void *ctx, size_t i,
                                                fzn_contact_estate_item_t *out),
                                 uint8_t k, void *ctx, uint8_t *reply, size_t reply_cap)
{
	static FZN_PER_THREAD fzn_contact_estate_item_t item;
	static FZN_PER_THREAD uint8_t bytes[FZN_CONTACT_ESTATE_ITEM_MAX];
	size_t at = FZN_CONTACT_DEVICES_ITEMS_HEAD_LEN, i, n = 0, len = 0;
	uint32_t from;
	situ_msg_t m;
	situ_view_t v;

	if (!request || !item_at || !reply || request_len != FZN_CONTACT_DEVICES_ESTATE_LEN
	    || reply_cap < FZN_CONTACT_DEVICES_ITEMS_HEAD_LEN)
		return 0;
	/* THE QUERY READ AS THE SCHEMA SAYS, sec 1388. */
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_contact_devices_wire_fzn_contact_devices_estate_view(&m, 0u, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_estate_validate(v) != SITU_OK)
		return 0;
	if (reply_cap > FZN_CONTACT_DEVICES_REPLY_MAX)
		reply_cap = FZN_CONTACT_DEVICES_REPLY_MAX;
	from = fzn_contact_devices_wire_fzn_contact_devices_estate_from_get(v);
	reply[0] = FZN_CMD_CONTACTS;
	reply[1] = FZN_CONTACT_DEVICES_ITEMS;
	fzn_put_be32(reply + 2, from);
	reply[7] = 0u;
	reply[8] = k ? k : 1u;
	for (i = from; item_at(ctx, i, &item); i++) {
		/* ONE THAT WILL NOT ENCODE IS PASSED OVER as nothing; one past the
		 * room is the next page's. */
		if (fzn_contact_estate_item_encode(&item, bytes, sizeof(bytes), &len)
		    != FZN_CONTACT_DEVICE_OK)
			len = 0;
		if (n == 255u || at + 2u + len > reply_cap) {
			reply[7] = 1u;
			break;
		}
		if (!len)
			break;
		fzn_put_be16(reply + at, (uint16_t)len);
		memcpy(reply + at + 2u, bytes, len);
		at += 2u + len;
		n++;
	}
	reply[6] = (uint8_t)n;
	return at;
}

/* ITS RECORD IS THE SHAPE ITS KIND SAYS, SIGNED BY ITS SIGNER. */
static int item_signed(const fzn_contact_estate_item_t *item, const fzn_sign_ops_t *sign,
                       const fzn_hash_ops_t *hash)
{
	fzn_revocation_record_t rec;
	fzn_root_change_t one[1];
	fzn_root_set_t scratch;
	static const uint8_t NOBODY[FZN_PUBKEY_LEN] = { 0 };

	switch (item->kind) {
	case FZN_CONTACT_ESTATE_CHANGE:
		if (item->hop_count)
			return 0;
		if (item->record_len == FZN_QUORUM_SET_LEN)
			return fzn_quorum_set_check(item->record, item->record_len, sign)
			       == FZN_ROOT_LOG_OK;
		return fzn_root_set_init(&scratch, NOBODY, one, 1u) == FZN_ROOT_LOG_OK
		       && fzn_root_set_admit(&scratch, item->record, item->record_len, sign, hash)
		                  == FZN_ROOT_LOG_OK;
	case FZN_CONTACT_ESTATE_VOTE:
		return item->record_len == FZN_REVOCATION_LEN
		       && fzn_revocation_open(item->record, item->record_len, &rec) == FZN_CHAIN_OK
		       && sign->verify(sign->ctx, fzn_revocation_issuer(rec), item->record,
		                       FZN_REVOCATION_BODY_LEN, fzn_revocation_signature(rec));
	case FZN_CONTACT_ESTATE_TRUSTED: {
		fzn_trusted_set_record_t r;

		return !item->hop_count && fzn_trusted_set_open(item->record, item->record_len, sign, hash, &r) == FZN_TRUSTED_SET_OK;
	}
	case FZN_CONTACT_ESTATE_CONFIRM:
		return item->record_len == FZN_ADMIN_CONFIRM_LEN
		       && item->record[0] == FZN_SIGNED_VERSION
		       && item->record[1] == (uint8_t)FZN_OBJECT_ADMIN_CONFIRM
		       && sign->verify(sign->ctx, item->record + FZN_ADMIN_CONFIRM_OFF_CONFIRMER,
		                       item->record, FZN_ADMIN_CONFIRM_BODY_LEN,
		                       item->record + FZN_ADMIN_CONFIRM_BODY_LEN);
	}
	return 0;
}

#define ESTATE_ROW_MAX (FZN_PUBKEY_LEN + FZN_CONTACT_ESTATE_ITEM_MAX)
/* THE k ROW'S KIND: no item's, so it never reads as one. */
#define ESTATE_K_KIND 0xffu
/* AN ACT ROW, sec 783: owner, this kind, the key, whether a spine entry,
 * the bytes. */
#define ESTATE_ACT_KIND 0xfeu
#define ACT_ROW_HEAD (FZN_PUBKEY_LEN + 1u + FZN_PUBKEY_LEN + 1u)
/* THE k ROW: owner, kind, k, and when this node or the member it came
 * through heard it from the contact's host, ms (sec 782). */
#define ESTATE_K_ROW_LEN (FZN_PUBKEY_LEN + 2u + 8u)
/* A ROOT'S SETTING OF k, sec 799: owner, this kind, the setting's bytes. */
#define ESTATE_KSET_KIND 0xfdu
#define KSET_ROW_HEAD (FZN_PUBKEY_LEN + 1u)
#define KSET_SETTER_AT (KSET_ROW_HEAD + FZN_SETTING_OFF_SETTER)
typedef char kset_row_fits[KSET_ROW_HEAD + FZN_SETTING_MAX <= ESTATE_ROW_MAX ? 1 : -1];

static int estate_key(const fzn_hash_ops_t *hash, const uint8_t *row, size_t len,
                      uint8_t key[FZN_PUBKEY_LEN])
{
	/* A ROOT'S SETTING OF k IS ONE PER OWNER AND SETTER. */
	if (len > KSET_SETTER_AT + FZN_PUBKEY_LEN && row[FZN_PUBKEY_LEN] == ESTATE_KSET_KIND) {
		uint8_t in[KSET_ROW_HEAD + FZN_PUBKEY_LEN];

		memcpy(in, row, KSET_ROW_HEAD);
		memcpy(in + KSET_ROW_HEAD, row + KSET_SETTER_AT, FZN_PUBKEY_LEN);
		return hash->hash(hash->ctx, key, FZN_PUBKEY_LEN, in, sizeof(in));
	}
	/* THE k ROW IS ONE PER OWNER, keyed by the owner and its kind alone. */
	if (len == ESTATE_K_ROW_LEN && row[FZN_PUBKEY_LEN] == ESTATE_K_KIND)
		len = FZN_PUBKEY_LEN + 1u;
	return hash->hash(hash->ctx, key, FZN_PUBKEY_LEN, row, len);
}

fzn_contact_device_err_t fzn_contact_estate_keep(const fzn_persist_ops_t *store,
                                                 const fzn_hash_ops_t *hash,
                                                 const fzn_sign_ops_t *sign,
                                                 const uint8_t owner[FZN_PUBKEY_LEN],
                                                 const fzn_contact_estate_item_t *item)
{
	static FZN_PER_THREAD uint8_t row[ESTATE_ROW_MAX];
	uint8_t key[FZN_PUBKEY_LEN];
	size_t len = 0;

	if (!store || !store->save || !hash || !hash->hash || !sign || !sign->verify || !owner
	    || !item)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	if (!item_signed(item, sign, hash))
		return FZN_CONTACT_DEVICE_ERR_REFUSED;
	memcpy(row, owner, FZN_PUBKEY_LEN);
	if (fzn_contact_estate_item_encode(item, row + FZN_PUBKEY_LEN, sizeof(row) - FZN_PUBKEY_LEN,
	                                   &len)
	            != FZN_CONTACT_DEVICE_OK
	    || !estate_key(hash, row, FZN_PUBKEY_LEN + len, key))
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	return store->save(store->ctx, FZN_PERSIST_CONTACT_ESTATE, key, row, FZN_PUBKEY_LEN + len)
	               ? FZN_CONTACT_DEVICE_OK
	               : FZN_CONTACT_DEVICE_ERR_BACKEND;
}

fzn_contact_device_err_t fzn_contact_estate_keep_k(const fzn_persist_ops_t *store,
                                                   const fzn_hash_ops_t *hash,
                                                   const uint8_t owner[FZN_PUBKEY_LEN],
                                                   uint8_t k, uint64_t heard_ms)
{
	uint8_t row[ESTATE_K_ROW_LEN], key[FZN_PUBKEY_LEN];

	if (!store || !store->save || !hash || !hash->hash || !owner || k == 0u)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	memcpy(row, owner, FZN_PUBKEY_LEN);
	row[FZN_PUBKEY_LEN] = ESTATE_K_KIND;
	row[FZN_PUBKEY_LEN + 1u] = k;
	fzn_put_be64(row + FZN_PUBKEY_LEN + 2u, heard_ms);
	if (!estate_key(hash, row, sizeof(row), key))
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	return store->save(store->ctx, FZN_PERSIST_CONTACT_ESTATE, key, row, sizeof(row))
	               ? FZN_CONTACT_DEVICE_OK
	               : FZN_CONTACT_DEVICE_ERR_BACKEND;
}

/* ---- the estate's k as a root set it, sec 799 ---------------------------- */

int fzn_contact_estate_k_query(uint8_t *request, size_t cap, size_t *request_len)
{
	if (!request || !request_len || cap < FZN_CONTACT_DEVICES_K_SETTING_LEN)
		return 0;
	request[0] = FZN_CMD_CONTACTS;
	request[1] = FZN_CONTACT_DEVICES_K_SETTING;
	*request_len = FZN_CONTACT_DEVICES_K_SETTING_LEN;
	return 1;
}

size_t fzn_contact_estate_k_answer(const uint8_t *request, size_t request_len,
                                   const uint8_t *setting, size_t setting_len, uint8_t *reply,
                                   size_t reply_cap)
{
	if (!request || request_len != FZN_CONTACT_DEVICES_K_SETTING_LEN
	    || request[0] != FZN_CMD_CONTACTS
	    || request[1] != FZN_CONTACT_DEVICES_K_SETTING || !reply || (setting_len && !setting)
	    || setting_len > FZN_SETTING_MAX
	    || reply_cap < FZN_CONTACT_DEVICES_K_SET_HEAD_LEN + setting_len)
		return 0;
	reply[0] = FZN_CMD_CONTACTS;
	reply[1] = FZN_CONTACT_DEVICES_K_SET;
	fzn_put_be16(reply + 2, (uint16_t)setting_len);
	if (setting_len)
		memcpy(reply + FZN_CONTACT_DEVICES_K_SET_HEAD_LEN, setting, setting_len);
	return FZN_CONTACT_DEVICES_K_SET_HEAD_LEN + setting_len;
}

int fzn_contact_estate_k_reply(const uint8_t *reply, size_t reply_len, const uint8_t **setting,
                               size_t *setting_len)
{
	size_t n;

	if (!reply || !setting || !setting_len || reply_len < FZN_CONTACT_DEVICES_K_SET_HEAD_LEN
	    || reply[0] != FZN_CMD_CONTACTS || reply[1] != FZN_CONTACT_DEVICES_K_SET)
		return 0;
	n = fzn_get_be16(reply + 2);
	if (n > FZN_SETTING_MAX || reply_len != FZN_CONTACT_DEVICES_K_SET_HEAD_LEN + n)
		return 0;
	*setting = n ? reply + FZN_CONTACT_DEVICES_K_SET_HEAD_LEN : NULL;
	*setting_len = n;
	return 1;
}

/* A ROOT'S SETTING OF `owner`'s k, opened: 1 with `*k` its count, or 0 for a
 * clear or a value that is no count from 1 to 255 -- which decides
 * nothing, as it decides nothing on the host. */
static int k_setting_open(const uint8_t owner[FZN_PUBKEY_LEN], const uint8_t *bytes, size_t len,
                          const fzn_sign_ops_t *sign, fzn_setting_t *s, uint8_t *k)
{
	static const char KEY[] = FZN_NODE_SETTINGS_K_KEY;
	unsigned v = 0;
	size_t i;

	*k = 0;
	if (fzn_setting_open(bytes, len, sign, s) != FZN_SETTING_OK || s->scope != FZN_SCOPE_ESTATE
	    || memcmp(s->about, owner, FZN_PUBKEY_LEN) != 0 || s->key_len != sizeof(KEY) - 1u
	    || memcmp(s->key, KEY, sizeof(KEY) - 1u) != 0
	    || (s->rank != -1 && s->rank != (int)FZN_SETTING_RANK_ROOT))
		return 0;
	if (!s->set || s->value_len == 0u || s->value_len > 3u)
		return 1;
	for (i = 0; i < s->value_len; i++) {
		if (s->value[i] < '0' || s->value[i] > '9')
			return 1;
		v = v * 10u + (unsigned)(s->value[i] - '0');
	}
	if (v >= 1u && v <= 255u)
		*k = (uint8_t)v;
	return 1;
}

fzn_contact_device_err_t fzn_contact_estate_keep_k_setting(const fzn_persist_ops_t *store,
                                                           const fzn_hash_ops_t *hash,
                                                           const fzn_sign_ops_t *sign,
                                                           const uint8_t owner[FZN_PUBKEY_LEN],
                                                           const uint8_t *setting, size_t len)
{
	static FZN_PER_THREAD uint8_t row[ESTATE_ROW_MAX], held[ESTATE_ROW_MAX];
	uint8_t key[FZN_PUBKEY_LEN], k;
	fzn_setting_t s, t;
	size_t held_len = 0;

	if (!store || !store->load || !store->save || !hash || !hash->hash || !sign || !sign->verify
	    || !owner || !setting)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	if (len > FZN_SETTING_MAX || !k_setting_open(owner, setting, len, sign, &s, &k))
		return FZN_CONTACT_DEVICE_ERR_REFUSED;
	memcpy(row, owner, FZN_PUBKEY_LEN);
	row[FZN_PUBKEY_LEN] = ESTATE_KSET_KIND;
	memcpy(row + KSET_ROW_HEAD, setting, len);
	if (!estate_key(hash, row, KSET_ROW_HEAD + len, key))
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	/* THE SAME SETTER'S, replaced only by a higher version: a host behind
	 * its journal answers the older one. */
	if (store->load(store->ctx, FZN_PERSIST_CONTACT_ESTATE, key, held, sizeof(held), &held_len)
	    && held_len > KSET_ROW_HEAD && memcmp(held, owner, FZN_PUBKEY_LEN) == 0
	    && held[FZN_PUBKEY_LEN] == ESTATE_KSET_KIND
	    && k_setting_open(owner, held + KSET_ROW_HEAD, held_len - KSET_ROW_HEAD, sign, &t, &k)
	    && t.version >= s.version)
		return FZN_CONTACT_DEVICE_OK;
	return store->save(store->ctx, FZN_PERSIST_CONTACT_ESTATE, key, row, KSET_ROW_HEAD + len)
	               ? FZN_CONTACT_DEVICE_OK
	               : FZN_CONTACT_DEVICE_ERR_BACKEND;
}

/* ---- passed on between members, sec 782 ---------------------------------- */

struct estate_each_walk {
	const fzn_persist_ops_t *store;
	const fzn_hash_ops_t *hash;
	int (*fn)(void *ctx, const uint8_t *row, size_t len);
	void *ctx;
	int stopped;
};

static int estate_each_walked(void *arg, const uint8_t key[FZN_PUBKEY_LEN])
{
	static FZN_PER_THREAD uint8_t row[ESTATE_ROW_MAX];
	struct estate_each_walk *w = arg;
	uint8_t filed[FZN_PUBKEY_LEN];
	size_t len = 0;

	if (!w->store->load(w->store->ctx, FZN_PERSIST_CONTACT_ESTATE, key, row, sizeof(row), &len)
	    || len < FZN_PUBKEY_LEN + 2u || !estate_key(w->hash, row, len, filed)
	    || memcmp(filed, key, FZN_PUBKEY_LEN) != 0)
		return 1;
	if (!w->fn(w->ctx, row, len)) {
		w->stopped = 1;
		return 0;
	}
	return 1;
}

fzn_contact_device_err_t fzn_contact_estate_each(const fzn_persist_ops_t *store,
                                                 const fzn_hash_ops_t *hash,
                                                 int (*fn)(void *ctx, const uint8_t *row,
                                                           size_t len),
                                                 void *ctx)
{
	struct estate_each_walk w;

	if (!store || !store->load || !hash || !hash->hash || !fn)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	memset(&w, 0, sizeof(w));
	w.store = store;
	w.hash = hash;
	w.fn = fn;
	w.ctx = ctx;
	if (!fzn_persist_each(store, FZN_PERSIST_CONTACT_ESTATE, estate_each_walked, &w)
	    && !w.stopped)
		return FZN_CONTACT_DEVICE_ERR_BACKEND;
	return FZN_CONTACT_DEVICE_OK;
}

const uint8_t *fzn_contact_estate_row_owner(const uint8_t *row, size_t len)
{
	return row && len >= FZN_PUBKEY_LEN + 2u ? row : NULL;
}

/* WHEN THE k KEPT FOR `owner` WAS HEARD from its host: 1 with it in
 * `*heard_ms`, 0 for none kept. */
static int kept_k_heard(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash,
                        const uint8_t owner[FZN_PUBKEY_LEN], uint64_t *heard_ms)
{
	uint8_t row[ESTATE_K_ROW_LEN], key[FZN_PUBKEY_LEN], got[ESTATE_K_ROW_LEN];
	size_t len = 0;

	memset(row, 0, sizeof(row));
	memcpy(row, owner, FZN_PUBKEY_LEN);
	row[FZN_PUBKEY_LEN] = ESTATE_K_KIND;
	if (!estate_key(hash, row, sizeof(row), key)
	    || !store->load(store->ctx, FZN_PERSIST_CONTACT_ESTATE, key, got, sizeof(got), &len)
	    || len != sizeof(got) || memcmp(got, owner, FZN_PUBKEY_LEN) != 0
	    || got[FZN_PUBKEY_LEN] != ESTATE_K_KIND)
		return 0;
	*heard_ms = fzn_get_be64(got + FZN_PUBKEY_LEN + 2u);
	return 1;
}

fzn_contact_device_err_t fzn_contact_estate_take_row(const fzn_persist_ops_t *store,
                                                     const fzn_hash_ops_t *hash,
                                                     const fzn_sign_ops_t *sign, uint32_t stream,
                                                     const uint8_t *row, size_t len)
{
	static FZN_PER_THREAD fzn_contact_estate_item_t item;
	static FZN_PER_THREAD fzn_contact_act_t act;

	if (!store || !store->load || !hash || !hash->hash || !sign || !row)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	if (len < FZN_PUBKEY_LEN + 2u)
		return FZN_CONTACT_DEVICE_ERR_REFUSED;
	/* A k ONLY WHEN HEARD LATER than the one kept: a member's copy may be
	 * older than the host's word, and the host's lowering of k must still
	 * reach every member. */
	if (len == ESTATE_K_ROW_LEN && row[FZN_PUBKEY_LEN] == ESTATE_K_KIND) {
		uint64_t heard = fzn_get_be64(row + FZN_PUBKEY_LEN + 2u), kept = 0;

		if (row[FZN_PUBKEY_LEN + 1u] == 0u)
			return FZN_CONTACT_DEVICE_ERR_REFUSED;
		if (kept_k_heard(store, hash, row, &kept) && heard <= kept)
			return FZN_CONTACT_DEVICE_OK;
		return fzn_contact_estate_keep_k(store, hash, row, row[FZN_PUBKEY_LEN + 1u], heard);
	}
	/* A ROOT'S SETTING OF k, sec 799: kept as one from the host is. */
	if (row[FZN_PUBKEY_LEN] == ESTATE_KSET_KIND)
		return fzn_contact_estate_keep_k_setting(store, hash, sign, row, row + KSET_ROW_HEAD,
		                                         len - KSET_ROW_HEAD);
	/* AN ACT ROW, sec 783: kept as one from the contact's host is. */
	if (row[FZN_PUBKEY_LEN] == ESTATE_ACT_KIND) {
		if (len <= ACT_ROW_HEAD || len - ACT_ROW_HEAD > FZN_CONTACT_ACT_MAX)
			return FZN_CONTACT_DEVICE_ERR_REFUSED;
		act.spine = row[ACT_ROW_HEAD - 1u] ? 1 : 0;
		act.len = len - ACT_ROW_HEAD;
		memcpy(act.bytes, row + ACT_ROW_HEAD, act.len);
		return fzn_contact_act_keep(store, hash, sign, row, row + FZN_PUBKEY_LEN + 1u, stream,
		                            &act);
	}
	if (fzn_contact_estate_item_decode(row + FZN_PUBKEY_LEN, len - FZN_PUBKEY_LEN, &item)
	    != FZN_CONTACT_DEVICE_OK)
		return FZN_CONTACT_DEVICE_ERR_REFUSED;
	return fzn_contact_estate_keep(store, hash, sign, row, &item);
}

static void rows_query(const fzn_contact_rows_querying_t *q, uint8_t *request,
                       size_t *request_len)
{
	uint32_t wrote = 0;

	(void)fzn_contact_devices_wire_fzn_contact_devices_kept_estate_build(request, FZN_CONTACT_DEVICES_KEPT_ESTATE_LEN, FZN_CMD_CONTACTS,
	                                                                 FZN_CONTACT_DEVICES_KEPT_ESTATE, q->from, &wrote);
	*request_len = FZN_CONTACT_DEVICES_KEPT_ESTATE_LEN;
}

int fzn_contact_rows_query_begin(fzn_contact_rows_querying_t *q,
                                 void (*take)(void *ctx, const uint8_t *row, size_t len),
                                 void *take_ctx, uint8_t *request, size_t cap,
                                 size_t *request_len)
{
	if (!q || !take || !request || cap < FZN_CONTACT_DEVICES_KEPT_ESTATE_LEN || !request_len)
		return 0;
	q->take = take;
	q->take_ctx = take_ctx;
	q->from = 0;
	q->count = 0;
	q->live = 1;
	rows_query(q, request, request_len);
	return 1;
}

int fzn_contact_rows_query_step(fzn_contact_rows_querying_t *q, const uint8_t *reply,
                                size_t reply_len, uint8_t *request, size_t cap,
                                size_t *request_len, int *done)
{
	size_t k, n;
	situ_msg_t m;
	situ_view_t v, e;
	uint8_t more;

	if (!q || !q->live || !request || cap < FZN_CONTACT_DEVICES_KEPT_ESTATE_LEN || !request_len
	    || !done)
		return 0;
	*done = 1;
	q->live = 0;
	/* EVERY ROW'S LENGTH READ BEFORE ANY IS TAKEN, sec 1388: the page
	 * whole as the schema says, each row 34 to 1710 bytes. */
	if (!page_view(&m, reply, reply_len, FZN_CONTACT_DEVICES_KEPT_ROWS_HEAD_LEN, PAGE_ROWS, &v)
	    || fzn_contact_devices_wire_fzn_contact_devices_kept_rows_from_get(v) != q->from)
		return 0;
	n = fzn_contact_devices_wire_fzn_contact_devices_kept_rows_count_get(v);
	more = fzn_contact_devices_wire_fzn_contact_devices_kept_rows_more_get(v);
	if (more && n == 0u)
		return 0;
	for (k = 0; k < n; k++) {
		if (fzn_contact_devices_wire_fzn_contact_devices_kept_rows_rows_at(v, (uint32_t)k, &e) != SITU_OK)
			return 0;
		q->take(q->take_ctx, fzn_contact_devices_wire_fzn_contact_estate_row_owner_ptr(e),
		        fzn_contact_devices_wire_fzn_contact_estate_row_len_get(e));
		q->count++;
	}
	if (!more || q->from > UINT32_MAX - n)
		return 1;
	q->from += (uint32_t)n;
	*done = 0;
	q->live = 1;
	rows_query(q, request, request_len);
	return 1;
}

size_t fzn_contact_rows_answer(const uint8_t *request, size_t request_len,
                               int (*row_at)(void *ctx, size_t i, uint8_t *out, size_t *len),
                               void *ctx, uint8_t *reply, size_t reply_cap)
{
	static FZN_PER_THREAD uint8_t row[FZN_CONTACT_ESTATE_ROW_MAX];
	size_t at = FZN_CONTACT_DEVICES_KEPT_ROWS_HEAD_LEN, i, n = 0, len = 0;
	uint32_t from;
	situ_msg_t m;
	situ_view_t v;

	if (!request || !row_at || !reply || request_len != FZN_CONTACT_DEVICES_KEPT_ESTATE_LEN
	    || reply_cap < FZN_CONTACT_DEVICES_KEPT_ROWS_HEAD_LEN)
		return 0;
	/* THE QUERY READ AS THE SCHEMA SAYS, sec 1388. */
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_contact_devices_wire_fzn_contact_devices_kept_estate_view(&m, 0u, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_kept_estate_validate(v) != SITU_OK)
		return 0;
	if (reply_cap > FZN_CONTACT_DEVICES_REPLY_MAX)
		reply_cap = FZN_CONTACT_DEVICES_REPLY_MAX;
	from = fzn_contact_devices_wire_fzn_contact_devices_kept_estate_from_get(v);
	reply[0] = FZN_CMD_CONTACTS;
	reply[1] = FZN_CONTACT_DEVICES_KEPT_ROWS;
	fzn_put_be32(reply + 2, from);
	reply[7] = 0u;
	for (i = from; row_at(ctx, i, row, &len); i++) {
		if (len < FZN_PUBKEY_LEN + 2u || len > sizeof(row))
			break;
		/* ONE PAST THE ROOM IS THE NEXT PAGE'S. */
		if (n == 255u || at + 2u + len > reply_cap) {
			reply[7] = 1u;
			break;
		}
		fzn_put_be16(reply + at, (uint16_t)len);
		memcpy(reply + at + 2u, row, len);
		at += 2u + len;
		n++;
	}
	reply[6] = (uint8_t)n;
	return at;
}

/* ---- a contact's act log, sec 783 ---------------------------------------- */

static void acts_query(const fzn_contact_acts_querying_t *q, uint8_t *request,
                       size_t *request_len)
{
	uint32_t wrote = 0;

	(void)fzn_contact_devices_wire_fzn_contact_devices_acts_build(request, FZN_CONTACT_DEVICES_ACTS_LEN, FZN_CMD_CONTACTS,
	                                                              FZN_CONTACT_DEVICES_ACTS, q->key, q->from, &wrote);
	*request_len = FZN_CONTACT_DEVICES_ACTS_LEN;
}

int fzn_contact_acts_query_begin(fzn_contact_acts_querying_t *q,
                                 const uint8_t key[FZN_PUBKEY_LEN],
                                 void (*take)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN],
                                              const fzn_contact_act_t *act),
                                 void *take_ctx, uint8_t *request, size_t cap,
                                 size_t *request_len)
{
	if (!q || !key || !take || !request || cap < FZN_CONTACT_DEVICES_ACTS_LEN || !request_len)
		return 0;
	memcpy(q->key, key, FZN_PUBKEY_LEN);
	q->take = take;
	q->take_ctx = take_ctx;
	q->from = 0;
	q->count = 0;
	q->live = 1;
	acts_query(q, request, request_len);
	return 1;
}

int fzn_contact_acts_query_step(fzn_contact_acts_querying_t *q, const uint8_t *reply,
                                size_t reply_len, uint8_t *request, size_t cap,
                                size_t *request_len, int *done)
{
	static FZN_PER_THREAD fzn_contact_act_t act;
	size_t k, n;
	situ_msg_t m;
	situ_view_t v, e;
	uint8_t more;
	int pass;

	if (!q || !q->live || !request || cap < FZN_CONTACT_DEVICES_ACTS_LEN || !request_len
	    || !done)
		return 0;
	*done = 1;
	q->live = 0;
	/* EVERY ENTRY READ BEFORE ANY IS TAKEN, sec 1388: the page whole as
	 * the schema says -- each entry 2 to 1025 bytes, its spine flag 0 or
	 * 1 -- and a spine entry exactly a spine's length, the codec's. */
	if (!page_view(&m, reply, reply_len, FZN_CONTACT_DEVICES_ACT_ENTRIES_HEAD_LEN, PAGE_ACTS, &v)
	    || fzn_contact_devices_wire_fzn_contact_devices_act_entries_from_get(v) != q->from)
		return 0;
	n = fzn_contact_devices_wire_fzn_contact_devices_act_entries_count_get(v);
	more = fzn_contact_devices_wire_fzn_contact_devices_act_entries_more_get(v);
	if (more && n == 0u)
		return 0;
	for (pass = 0; pass < 2; pass++)
		for (k = 0; k < n; k++) {
			size_t len;

			if (fzn_contact_devices_wire_fzn_contact_devices_act_entries_entries_at(v, (uint32_t)k, &e) != SITU_OK)
				return 0;
			len = fzn_contact_devices_wire_fzn_contact_act_listed_len_get(e);
			act.spine = fzn_contact_devices_wire_fzn_contact_act_listed_spine_get(e);
			if (act.spine == 1u && len != 1u + FZN_CONTACT_ACT_SPINE_LEN)
				return 0;
			if (pass == 0)
				continue;
			act.len = len - 1u;
			memcpy(act.bytes, fzn_contact_devices_wire_fzn_contact_act_listed_bytes_ptr(e), act.len);
			q->take(q->take_ctx, q->key, &act);
			q->count++;
		}
	if (!more || q->from > UINT32_MAX - n)
		return 1;
	q->from += (uint32_t)n;
	*done = 0;
	q->live = 1;
	acts_query(q, request, request_len);
	return 1;
}

size_t fzn_contact_acts_answer(const uint8_t *request, size_t request_len,
                               int (*act_at)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN],
                                             size_t i, fzn_contact_act_t *out),
                               void *ctx, uint8_t *reply, size_t reply_cap)
{
	static FZN_PER_THREAD fzn_contact_act_t act;
	size_t at = FZN_CONTACT_DEVICES_ACT_ENTRIES_HEAD_LEN, i, n = 0;
	uint32_t from;
	situ_msg_t m;
	situ_view_t v;
	const uint8_t *key;

	if (!request || !act_at || !reply || request_len != FZN_CONTACT_DEVICES_ACTS_LEN
	    || reply_cap < FZN_CONTACT_DEVICES_ACT_ENTRIES_HEAD_LEN)
		return 0;
	/* THE QUERY READ AS THE SCHEMA SAYS, sec 1388. */
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_contact_devices_wire_fzn_contact_devices_acts_view(&m, 0u, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_acts_validate(v) != SITU_OK)
		return 0;
	if (reply_cap > FZN_CONTACT_DEVICES_REPLY_MAX)
		reply_cap = FZN_CONTACT_DEVICES_REPLY_MAX;
	from = fzn_contact_devices_wire_fzn_contact_devices_acts_from_get(v);
	key = fzn_contact_devices_wire_fzn_contact_devices_acts_key_ptr(v);
	reply[0] = FZN_CMD_CONTACTS;
	reply[1] = FZN_CONTACT_DEVICES_ACT_ENTRIES;
	fzn_put_be32(reply + 2, from);
	reply[7] = 0u;
	for (i = from; act_at(ctx, key, i, &act); i++) {
		if (act.len == 0u || act.len > FZN_CONTACT_ACT_MAX)
			break;
		if (n == 255u || at + 3u + act.len > reply_cap) {
			reply[7] = 1u;
			break;
		}
		fzn_put_be16(reply + at, (uint16_t)(1u + act.len));
		reply[at + 2u] = act.spine ? 1u : 0u;
		memcpy(reply + at + 3u, act.bytes, act.len);
		at += 3u + act.len;
		n++;
	}
	reply[6] = (uint8_t)n;
	return at;
}

int fzn_contact_acts_kept_add(void *kept, int spine, const uint8_t *bytes, size_t len)
{
	fzn_contact_acts_kept_t *k = kept;

	if (len > FZN_CONTACT_ACT_MAX)
		return 0;
	if (k->n == k->cap) {
		const size_t cap = k->cap ? k->cap * 2u : 16u;
		fzn_contact_act_t *more = realloc(k->rows, cap * sizeof(*more));

		if (!more)
			return 0;
		k->rows = more;
		k->cap = cap;
	}
	k->rows[k->n].spine = spine;
	k->rows[k->n].len = len;
	memcpy(k->rows[k->n].bytes, bytes, len);
	k->n++;
	return 1;
}

int fzn_contact_acts_kept_at(fzn_contact_acts_kept_t *kept,
                             int (*list)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN], fzn_contact_acts_kept_t *kept),
                             void *ctx, const uint8_t key[FZN_PUBKEY_LEN], size_t i, fzn_contact_act_t *out)
{
	if (i == 0 || !kept->listed || memcmp(kept->key, key, FZN_PUBKEY_LEN) != 0) {
		kept->n = 0;
		memcpy(kept->key, key, FZN_PUBKEY_LEN);
		kept->listed = 1;
		if (!list(ctx, key, kept))
			kept->n = 0;
	}
	if (i >= kept->n)
		return 0;
	*out = kept->rows[i];
	return 1;
}

/* WHETHER `act` IS AN ENTRY OF `key`'s LOG THIS NODE MAY KEEP. */
static int act_checked(const fzn_contact_act_t *act, const uint8_t key[FZN_PUBKEY_LEN],
                       uint32_t stream, const fzn_sign_ops_t *sign)
{
	fzn_record_t rec;

	if (act->spine)
		return act->len == FZN_CONTACT_ACT_SPINE_LEN;
	return act->len <= FZN_CONTACT_ACT_MAX
	       && fzn_record_open(act->bytes, act->len, &rec) == FZN_RECORD_OK
	       && memcmp(fzn_record_issuer(rec), key, FZN_PUBKEY_LEN) == 0
	       && fzn_record_stream(rec) == stream && fzn_record_verify(rec, sign) == FZN_RECORD_OK;
}

fzn_contact_device_err_t fzn_contact_act_keep(const fzn_persist_ops_t *store,
                                              const fzn_hash_ops_t *hash,
                                              const fzn_sign_ops_t *sign,
                                              const uint8_t owner[FZN_PUBKEY_LEN],
                                              const uint8_t key[FZN_PUBKEY_LEN],
                                              uint32_t stream, const fzn_contact_act_t *act)
{
	static FZN_PER_THREAD uint8_t row[ACT_ROW_HEAD + FZN_CONTACT_ACT_MAX];
	uint8_t rkey[FZN_PUBKEY_LEN];
	size_t len;

	if (!store || !store->save || !hash || !hash->hash || !sign || !owner || !key || !act)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	if (!act_checked(act, key, stream, sign))
		return FZN_CONTACT_DEVICE_ERR_REFUSED;
	memcpy(row, owner, FZN_PUBKEY_LEN);
	row[FZN_PUBKEY_LEN] = ESTATE_ACT_KIND;
	memcpy(row + FZN_PUBKEY_LEN + 1u, key, FZN_PUBKEY_LEN);
	row[ACT_ROW_HEAD - 1u] = act->spine ? 1u : 0u;
	memcpy(row + ACT_ROW_HEAD, act->bytes, act->len);
	len = ACT_ROW_HEAD + act->len;
	if (!estate_key(hash, row, len, rkey))
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	return store->save(store->ctx, FZN_PERSIST_CONTACT_ESTATE, rkey, row, len)
	               ? FZN_CONTACT_DEVICE_OK
	               : FZN_CONTACT_DEVICE_ERR_BACKEND;
}

struct cut_keys_walk {
	const uint8_t *owner;
	uint8_t (*out)[FZN_PUBKEY_LEN];
	size_t cap, n;
};

static void cut_key_add(struct cut_keys_walk *w, const uint8_t key[FZN_PUBKEY_LEN])
{
	size_t i;

	for (i = 0; i < w->n && i < w->cap; i++)
		if (memcmp(w->out[i], key, FZN_PUBKEY_LEN) == 0)
			return;
	if (w->n < w->cap)
		memcpy(w->out[w->n], key, FZN_PUBKEY_LEN);
	w->n++;
}

static int cut_key_walked(void *ctx, const uint8_t *row, size_t len)
{
	static const uint8_t NOTHING[32] = { 0 };
	static FZN_PER_THREAD fzn_contact_estate_item_t item;
	struct cut_keys_walk *w = ctx;
	fzn_revocation_record_t rec;

	if (memcmp(row, w->owner, FZN_PUBKEY_LEN) != 0 || row[FZN_PUBKEY_LEN] == ESTATE_K_KIND
	    || row[FZN_PUBKEY_LEN] == ESTATE_ACT_KIND
	    || fzn_contact_estate_item_decode(row + FZN_PUBKEY_LEN, len - FZN_PUBKEY_LEN, &item)
	               != FZN_CONTACT_DEVICE_OK)
		return 1;
	if (item.kind == FZN_CONTACT_ESTATE_VOTE
	    && fzn_revocation_open(item.record, item.record_len, &rec) == FZN_CHAIN_OK
	    && !fzn_revocation_is_withdrawal(rec)
	    && memcmp(fzn_revocation_cut(rec), NOTHING, sizeof(NOTHING)) != 0)
		cut_key_add(w, fzn_revocation_grantee(rec));
	if (item.kind == FZN_CONTACT_ESTATE_CHANGE && item.record_len == FZN_ROOT_REMOVE_LEN
	    && memcmp(item.record + FZN_ROOT_SET_OFF_CUT, NOTHING, sizeof(NOTHING)) != 0)
		cut_key_add(w, item.record + FZN_ROOT_SET_OFF_SUBJECT);
	if (item.kind == FZN_CONTACT_ESTATE_TRUSTED) {
		fzn_trusted_set_record_t r;
		size_t i;

		/* Its signatures were asked when it was kept; here only what it names. */
		if (fzn_trusted_set_read(item.record, item.record_len, &r) == FZN_TRUSTED_SET_OK)
			for (i = 0; i < r.gone_count; i++)
				if (memcmp(r.gone + i * sizeof(fzn_trusted_gone_t) + FZN_PUBKEY_LEN, NOTHING, sizeof(NOTHING)) != 0)
					cut_key_add(w, r.gone + i * sizeof(fzn_trusted_gone_t));
	}
	return 1;
}

fzn_contact_device_err_t fzn_contact_estate_cut_keys(const fzn_persist_ops_t *store,
                                                     const fzn_hash_ops_t *hash,
                                                     const uint8_t owner[FZN_PUBKEY_LEN],
                                                     uint8_t (*out)[FZN_PUBKEY_LEN], size_t cap,
                                                     size_t *count)
{
	struct cut_keys_walk w;
	fzn_contact_device_err_t err;

	if (!count)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	*count = 0;
	if (!owner || (!out && cap))
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	w.owner = owner;
	w.out = out;
	w.cap = cap;
	w.n = 0;
	err = fzn_contact_estate_each(store, hash, cut_key_walked, &w);
	if (err != FZN_CONTACT_DEVICE_OK)
		return err;
	*count = w.n;
	return w.n > cap ? FZN_CONTACT_DEVICE_ERR_ROOM : FZN_CONTACT_DEVICE_OK;
}

fzn_contact_device_err_t fzn_contact_estate_cut_keys_all(const fzn_persist_ops_t *store,
                                                         const fzn_hash_ops_t *hash,
                                                         const uint8_t owner[FZN_PUBKEY_LEN],
                                                         uint8_t (**list)[FZN_PUBKEY_LEN],
                                                         size_t *room, size_t *count)
{
	fzn_contact_device_err_t err;
	size_t n = 0;

	if (!count)
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	*count = 0;
	if (!list || !room || (!*list && *room))
		return FZN_CONTACT_DEVICE_ERR_MALFORMED;
	/* LISTED, AND AGAIN INTO ROOM FOR WHAT THE FIRST COUNTED: nothing
	 * writes the slot between the two. */
	for (;;) {
		uint8_t (*more)[FZN_PUBKEY_LEN];
		size_t want;

		err = fzn_contact_estate_cut_keys(store, hash, owner, *list, *room, &n);
		if (err != FZN_CONTACT_DEVICE_ERR_ROOM)
			break;
		if (n > SIZE_MAX / 2u / FZN_PUBKEY_LEN)
			return FZN_CONTACT_DEVICE_ERR_ROOM;
		want = n + n / 4u + 1u;
		more = realloc(*list, want * sizeof(**list));
		if (!more)
			return FZN_CONTACT_DEVICE_ERR_ROOM;
		*list = more;
		*room = want;
	}
	if (err == FZN_CONTACT_DEVICE_OK)
		*count = n;
	return err;
}

/* ---- the estate built ---------------------------------------------------- */

struct fzn_contact_estate {
	uint8_t owner[FZN_PUBKEY_LEN];
	int first_gone;
	fzn_cap_id_t member;
	uint8_t k;
	fzn_root_set_t set;
	fzn_root_change_t *changes;
	uint8_t *flags;
	fzn_root_view_t view;
	fzn_root_ops_t ops;
	fzn_revocation_store_t store;
	fzn_revocation_t *entries;
	fzn_revocation_admin_t *admins;
	fzn_revocation_confirm_t *confirms;
	fzn_revocation_kept_t *kept;
	/* What the walk gathered for the owner, admitted once the tables are
	 * sized. */
	fzn_contact_estate_item_t *items;
	size_t n_items, cap_items;
	/* ITS KEYS' ACT LOGS, sec 783: each entry's id, predecessor and
	 * subject, and whether a record vouched for them; read by the two act
	 * logs below. */
	struct estate_act {
		uint8_t key[FZN_PUBKEY_LEN], id[32], prev[32], subject[32];
		int verified;
	} *acts;
	size_t n_acts, cap_acts;
	fzn_act_log_ops_t lenient, strict;
	const fzn_hash_ops_t *hash;
	/* ITS ROOTS' SETTINGS OF k, sec 799, judged once the root set is
	 * built: each setter's, its version and its count (0 for a clear). */
	struct estate_kset {
		uint8_t setter[FZN_PUBKEY_LEN];
		uint64_t version;
		uint8_t k;
	} *ksets;
	size_t n_ksets, cap_ksets;
	/* ITS TRUSTED SET, sec 1868, which rules in place of the root set once its founding
	 * has come. */
	fzn_node_trusted_t trusted;
	/* WHEN EACH OF ITS VOTES WAS ISSUED, sec 2051: the store keeps a vote's triple and
	 * not its time, and the gathered records go once it is built. */
	struct estate_vote_at {
		uint8_t issuer[FZN_PUBKEY_LEN], grantee[FZN_PUBKEY_LEN];
		uint64_t at;
	} *vote_at;
	size_t n_vote_at;
};

struct estate_walk {
	const fzn_persist_ops_t *store;
	const fzn_hash_ops_t *hash;
	const fzn_sign_ops_t *sign;
	fzn_contact_estate_t *e;
	int failed;
};

static int estate_kset_add(fzn_contact_estate_t *e, const fzn_setting_t *s, uint8_t k)
{
	if (e->n_ksets == e->cap_ksets) {
		size_t cap = e->cap_ksets ? e->cap_ksets * 2u : 4u;
		struct estate_kset *more = realloc(e->ksets, cap * sizeof(*more));

		if (!more)
			return 0;
		e->ksets = more;
		e->cap_ksets = cap;
	}
	memcpy(e->ksets[e->n_ksets].setter, s->setter, FZN_PUBKEY_LEN);
	e->ksets[e->n_ksets].version = s->version;
	e->ksets[e->n_ksets].k = k;
	e->n_ksets++;
	return 1;
}

static int estate_add(fzn_contact_estate_t *e, const fzn_contact_estate_item_t *item)
{
	if (e->n_items == e->cap_items) {
		size_t cap = e->cap_items ? e->cap_items * 2u : 16u;
		fzn_contact_estate_item_t *more = realloc(e->items, cap * sizeof(*more));

		if (!more)
			return 0;
		e->items = more;
		e->cap_items = cap;
	}
	e->items[e->n_items++] = *item;
	return 1;
}

/* ONE ACT ROW INTO THE ESTATE'S TABLE: a record's fields, checked when it
 * was kept, or a spine entry's, its word. 0 out of memory. */
static int estate_act_add(fzn_contact_estate_t *e, const fzn_hash_ops_t *hash,
                          const uint8_t *row, size_t len)
{
	const uint8_t *bytes = row + ACT_ROW_HEAD;
	size_t n = len - ACT_ROW_HEAD;
	struct estate_act *a;
	fzn_record_t rec;

	if (e->n_acts == e->cap_acts) {
		size_t cap = e->cap_acts ? e->cap_acts * 2u : 16u;
		struct estate_act *more = realloc(e->acts, cap * sizeof(*more));

		if (!more)
			return 0;
		e->acts = more;
		e->cap_acts = cap;
	}
	a = &e->acts[e->n_acts];
	memcpy(a->key, row + FZN_PUBKEY_LEN + 1u, FZN_PUBKEY_LEN);
	if (row[ACT_ROW_HEAD - 1u]) {
		if (n != FZN_CONTACT_ACT_SPINE_LEN)
			return 1;
		memcpy(a->id, bytes, 32u);
		memcpy(a->prev, bytes + 32u, 32u);
		memcpy(a->subject, bytes + 64u, 32u);
		a->verified = 0;
	} else {
		if (fzn_record_open(bytes, n, &rec) != FZN_RECORD_OK
		    || !fzn_record_id(rec, hash, a->id))
			return 1;
		memcpy(a->prev, fzn_record_prev(rec), 32u);
		memcpy(a->subject, fzn_record_subject(rec), 32u);
		/* ONE THAT IS LOST, sec 2178, says what was before it on its word, as an entry does. */
		a->verified = fzn_record_nothing(rec) != FZN_RECORD_LOST;
	}
	e->n_acts++;
	return 1;
}

static const struct estate_act *estate_act_find(const fzn_contact_estate_t *e,
                                                const uint8_t key[FZN_PUBKEY_LEN],
                                                const uint8_t id[32])
{
	size_t i;

	for (i = 0; i < e->n_acts; i++)
		if (memcmp(e->acts[i].id, id, 32u) == 0
		    && memcmp(e->acts[i].key, key, FZN_PUBKEY_LEN) == 0)
			return &e->acts[i];
	return NULL;
}

/* DOWN `key`'s LOG FROM `cut`, looking for `act`: 1 found, 0 the log held
 * whole in records to its first act and the act not in it, -1 unknown --
 * no cut held, a spine entry on the way, or a gap. */
static int estate_act_walk(const fzn_contact_estate_t *e, const uint8_t key[FZN_PUBKEY_LEN],
                           const uint8_t cut[32], const uint8_t act[32], int *unverified)
{
	static const uint8_t NOTHING[32] = { 0 };
	const struct estate_act *cur = estate_act_find(e, key, cut);
	size_t steps;

	*unverified = 0;
	for (steps = 0; cur && steps <= e->n_acts; steps++) {
		if (!cur->verified)
			*unverified = 1;
		if (memcmp(cur->subject, act, 32u) == 0)
			return 1;
		if (memcmp(cur->prev, NOTHING, 32u) == 0)
			return *unverified ? -1 : 0;
		cur = estate_act_find(e, key, cur->prev);
	}
	return -1;
}

/* `act` SHOWN PAST `cut` FROM ABOVE, sec 801: a record of `key`'s whose
 * subject is `act`, and from it down to the line nothing but records, each
 * naming the one before under its signature. That takes only the acts newer
 * than the line, which a journal's window keeps, where the walk down from
 * the line needs the key's oldest, which the window lets go as spine
 * entries. A host cannot forge it: every link is the key's own signature.
 * 1 shown; 0 not -- a spine entry on the way, a gap, or no such record. */
static int estate_act_above(const fzn_contact_estate_t *e, const uint8_t key[FZN_PUBKEY_LEN],
                            const uint8_t cut[32], const uint8_t act[32])
{
	static const uint8_t NOTHING[32] = { 0 };
	size_t i, steps;

	for (i = 0; i < e->n_acts; i++) {
		const struct estate_act *cur = &e->acts[i];

		if (!cur->verified || memcmp(cur->key, key, FZN_PUBKEY_LEN) != 0
		    || memcmp(cur->subject, act, 32u) != 0)
			continue;
		for (steps = 0; cur && cur->verified && steps <= e->n_acts; steps++) {
			/* AT THE LINE is not past it. */
			if (memcmp(cur->id, cut, 32u) == 0 || memcmp(cur->prev, NOTHING, 32u) == 0)
				break;
			if (memcmp(cur->prev, cut, 32u) == 0)
				return 1;
			cur = estate_act_find(e, key, cur->prev);
		}
	}
	return 0;
}

/* A REVOKED KEY'S ACT STANDS unless shown not to: what it granted is kept.
 * Found at or below the line, it stands; shown past it from above (sec
 * 801), or absent from a log held whole in records, it does not; unknown
 * stands. */
static int lenient_stands(void *ctx, const uint8_t key[FZN_PUBKEY_LEN],
                          const uint8_t cut[FZN_REVOCATION_ID_LEN],
                          const uint8_t act[FZN_REVOCATION_ID_LEN])
{
	int unverified, below = estate_act_walk(ctx, key, cut, act, &unverified);

	if (below == 1)
		return 1;
	if (estate_act_above(ctx, key, cut, act))
		return 0;
	return below != 0;
}

/* A REMOVED ROOT'S ACT COUNTS only when shown to, through records alone. */
static int strict_stands(void *ctx, const uint8_t key[FZN_PUBKEY_LEN],
                         const uint8_t cut[FZN_REVOCATION_ID_LEN],
                         const uint8_t act[FZN_REVOCATION_ID_LEN])
{
	int unverified;

	return estate_act_walk(ctx, key, cut, act, &unverified) == 1 && !unverified;
}

static int estate_row_walked(void *arg, const uint8_t key[FZN_PUBKEY_LEN])
{
	static FZN_PER_THREAD uint8_t row[ESTATE_ROW_MAX];
	static FZN_PER_THREAD fzn_contact_estate_item_t item;
	struct estate_walk *w = arg;
	uint8_t filed[FZN_PUBKEY_LEN];
	size_t len = 0;

	/* FILED UNDER ITSELF, and the owner's, or passed over. */
	if (!w->store->load(w->store->ctx, FZN_PERSIST_CONTACT_ESTATE, key, row, sizeof(row), &len)
	    || len < FZN_PUBKEY_LEN + 2u || !estate_key(w->hash, row, len, filed)
	    || memcmp(filed, key, FZN_PUBKEY_LEN) != 0
	    || memcmp(row, w->e->owner, FZN_PUBKEY_LEN) != 0)
		return 1;
	if (len == ESTATE_K_ROW_LEN && row[FZN_PUBKEY_LEN] == ESTATE_K_KIND) {
		w->e->k = row[FZN_PUBKEY_LEN + 1u] > w->e->k ? row[FZN_PUBKEY_LEN + 1u] : w->e->k;
		return 1;
	}
	if (row[FZN_PUBKEY_LEN] == ESTATE_KSET_KIND) {
		fzn_setting_t s;
		uint8_t k;

		if (len > KSET_ROW_HEAD
		    && k_setting_open(w->e->owner, row + KSET_ROW_HEAD, len - KSET_ROW_HEAD, w->sign, &s,
		                      &k)
		    && !estate_kset_add(w->e, &s, k)) {
			w->failed = 1;
			return 0;
		}
		return 1;
	}
	if (row[FZN_PUBKEY_LEN] == ESTATE_ACT_KIND) {
		if (len > ACT_ROW_HEAD && !estate_act_add(w->e, w->hash, row, len)) {
			w->failed = 1;
			return 0;
		}
		return 1;
	}
	if (fzn_contact_estate_item_decode(row + FZN_PUBKEY_LEN, len - FZN_PUBKEY_LEN, &item)
	    != FZN_CONTACT_DEVICE_OK)
		return 1;
	if (!estate_add(w->e, &item)) {
		w->failed = 1;
		return 0;
	}
	return 1;
}

/* THE ROOT'S OWN RECORDS, sec 776's slot, as votes with no chain. */
static int estate_root_walked(void *arg, const uint8_t key[FZN_PUBKEY_LEN])
{
	static FZN_PER_THREAD fzn_contact_estate_item_t item;
	struct estate_walk *w = arg;
	uint8_t row[REVOCATION_ROW_LEN];
	fzn_revocation_record_t rec;
	size_t len = 0;

	(void)key;
	if (!w->store->load(w->store->ctx, FZN_PERSIST_CONTACT_REVOCATION, key, row, sizeof(row),
	                    &len)
	    || fzn_persist_head_check(row, len, FZN_REVOCATION_LEN, FZN_PERSIST_BLOB_REVOCATION)
	               != FZN_PERSIST_OK
	    || fzn_revocation_open(row + FZN_PERSIST_HEAD_LEN, FZN_REVOCATION_LEN, &rec)
	               != FZN_CHAIN_OK
	    || memcmp(fzn_revocation_issuer(rec), w->e->owner, FZN_PUBKEY_LEN) != 0)
		return 1;
	memset(&item, 0, sizeof(item));
	item.kind = FZN_CONTACT_ESTATE_VOTE;
	item.record_len = FZN_REVOCATION_LEN;
	memcpy(item.record, row + FZN_PERSIST_HEAD_LEN, FZN_REVOCATION_LEN);
	if (!estate_add(w->e, &item)) {
		w->failed = 1;
		return 0;
	}
	return 1;
}

static int open_hops(const fzn_contact_estate_item_t *item, fzn_chain_hop_t *hops)
{
	size_t i;

	for (i = 0; i < item->hop_count; i++)
		if (fzn_hop_open(item->hops[i], FZN_HOP_LEN, &hops[i]) != FZN_CHAIN_OK)
			return 0;
	return 1;
}

/* A REVOCATION of `owner` of its own estate, or the withdrawal of one, into `rec`. */
static int about_the_first(const fzn_contact_estate_item_t *it, const uint8_t owner[FZN_PUBKEY_LEN], fzn_revocation_record_t *rec)
{
	return it->kind == FZN_CONTACT_ESTATE_VOTE && it->record_len == FZN_REVOCATION_LEN
	       && fzn_revocation_open(it->record, it->record_len, rec) == FZN_CHAIN_OK
	       && memcmp(fzn_revocation_grantee(*rec), owner, FZN_PUBKEY_LEN) == 0;
}

/* THE CHANGES that put somebody in charge by the word of the first host, or of one so put,
 * marked in `counts`, whatever came after. Not the root set's word: with the first host
 * put out and none of its acts kept, the act that put the other in charge goes too, and
 * nobody is left to have done it. EACH IS MARKED ONCE and looks at the rest once, so a
 * contact's tangle of them costs its square and no more. */
static void mark_charged(const fzn_contact_estate_t *e, uint8_t *counts, size_t *queue)
{
	const fzn_root_change_t *const c = e->set.changes;
	size_t i, at, n = 0;

	for (i = 0; i < e->set.used; i++)
		if (c[i].object == (uint8_t)FZN_OBJECT_ROOT_ADD && memcmp(c[i].signer, e->owner, FZN_PUBKEY_LEN) == 0) {
			counts[i] = 1u;
			queue[n++] = i;
		}
	for (at = 0; at < n; at++)
		for (i = 0; i < e->set.used; i++)
			if (!counts[i] && c[i].object == (uint8_t)FZN_OBJECT_ROOT_ADD
			    && memcmp(c[i].signer, c[queue[at]].subject, FZN_PUBKEY_LEN) == 0) {
				counts[i] = 1u;
				queue[n++] = i;
			}
}

static int ever_in_charge(const fzn_contact_estate_t *e, const uint8_t *counts, const uint8_t key[FZN_PUBKEY_LEN])
{
	size_t i;

	for (i = 0; i < e->set.used; i++)
		if (counts[i] && memcmp(e->set.changes[i].subject, key, FZN_PUBKEY_LEN) == 0)
			return 1;
	return 0;
}

/* JUDGED FROM THE ITEMS and not from the store, which asks of a chain and takes no
 * record of a root put out: the first host's answer to being revoked is to put that root
 * out, and that must not bring it back. */
static int first_taken_back(const fzn_contact_estate_t *e, const uint8_t *counts)
{
	fzn_revocation_record_t rec, later;
	int put_out = 0;
	size_t i, j;

	for (i = 0; i < e->set.used && !put_out; i++)
		put_out = e->set.changes[i].object == (uint8_t)FZN_OBJECT_ROOT_REMOVE
		          && memcmp(e->set.changes[i].subject, e->owner, FZN_PUBKEY_LEN) == 0
		          && memcmp(e->set.changes[i].signer, e->owner, FZN_PUBKEY_LEN) != 0
		          && ever_in_charge(e, counts, e->set.changes[i].signer);
	for (i = 0; i < e->n_items; i++) {
		const uint8_t *issuer;

		if (!about_the_first(&e->items[i], e->owner, &rec) || fzn_revocation_is_withdrawal(rec)
		    || memcmp(fzn_revocation_capability(rec), &e->member, sizeof(e->member)) != 0)
			continue;
		issuer = fzn_revocation_issuer(rec);
		/* BY SOMEBODY IN CHARGE: as the trusted set has it, or before there is one by
		 * the root log, where one the first host put out meanwhile is heard still. */
		if (memcmp(issuer, e->owner, FZN_PUBKEY_LEN) == 0
		    || (e->trusted.now ? !fzn_node_trusted_stands(&e->trusted, issuer)
		                       : !ever_in_charge(e, counts, issuer) || (!put_out && !fzn_root_view_stands(&e->view, issuer))))
			continue;
		/* TAKEN BACK BY WHO SAID IT, in that epoch or a later one. */
		for (j = 0; j < e->n_items; j++)
			if (about_the_first(&e->items[j], e->owner, &later) && fzn_revocation_is_withdrawal(later)
			    && memcmp(fzn_revocation_issuer(later), issuer, FZN_PUBKEY_LEN) == 0
			    && memcmp(fzn_revocation_capability(later), &e->member, sizeof(e->member)) == 0
			    && fzn_revocation_epoch(later) >= fzn_revocation_epoch(rec))
				break;
		if (j == e->n_items)
			return 1;
	}
	return 0;
}

/* BY THE TRUSTED SET where there is one, sec 1868: the same three questions a node of that
 * estate's asks of its own (`node/roots.c`). */
static int estate_member(void *ctx, const uint8_t key[FZN_PUBKEY_LEN])
{
	return fzn_node_trusted_member(&((const fzn_contact_estate_t *)ctx)->trusted, key);
}

static int estate_counts(void *ctx, const uint8_t key[FZN_PUBKEY_LEN], const uint8_t act[FZN_REVOCATION_ID_LEN])
{
	const fzn_contact_estate_t *e = ctx;

	return fzn_node_trusted_counts(&e->trusted, key, act, &e->strict);
}

fzn_contact_device_err_t fzn_contact_estate_device_verify(const fzn_contact_estate_t *e, const fzn_contact_device_t *d,
                                                          const fzn_sign_ops_t *sign, const fzn_cap_id_t *member,
                                                          uint64_t now)
{
	fzn_chain_hop_t hops[FZN_CHAIN_MAX_HOPS];
	fzn_prekey_record_t record;
	fzn_chain_t chain;
	const uint8_t *from;
	size_t i;
	const fzn_contact_device_err_t err = fzn_contact_device_verify(d, sign, member, now);

	if (err != FZN_CONTACT_DEVICE_ERR_REFUSED || !e || !e->trusted.now || memcmp(d->owner, e->owner, FZN_PUBKEY_LEN) != 0)
		return err;
	if (fzn_prekey_open(d->record, FZN_PREKEY_LEN_TOTAL, &record) != FZN_PREKEY_OK || fzn_prekey_verify(record, sign) != FZN_PREKEY_OK)
		return FZN_CONTACT_DEVICE_ERR_REFUSED;
	for (i = 0; i < d->hop_count; i++)
		if (fzn_hop_open(d->hops[i], FZN_HOP_LEN, &hops[i]) != FZN_CHAIN_OK)
			return FZN_CONTACT_DEVICE_ERR_REFUSED;
	/* FROM ONE IN CHARGE WITH A SAY: one put out, or without a say in a fight, vouches
	 * for nobody, so a thief who put the others out has nobody vouched for by them. */
	from = d->hop_count ? fzn_hop_grantor(hops[0]) : record.host;
	if (!fzn_node_trusted_stands(&e->trusted, from))
		return FZN_CONTACT_DEVICE_ERR_REFUSED;
	if (d->hop_count == 0u)
		return FZN_CONTACT_DEVICE_OK;
	return fzn_chain_verify(hops, d->hop_count, from, member, now, sign, NULL, NULL, &chain) == FZN_CHAIN_OK
	                       && memcmp(chain.grantee, record.host, FZN_PUBKEY_LEN) == 0
	               ? FZN_CONTACT_DEVICE_OK
	               : FZN_CONTACT_DEVICE_ERR_REFUSED;
}

struct first_walk {
	const fzn_persist_ops_t *store;
	void (*named)(void *ctx, const uint8_t owner[FZN_PUBKEY_LEN]);
	void *ctx;
};

static int first_row_walked(void *arg, const uint8_t key[FZN_PUBKEY_LEN])
{
	static FZN_PER_THREAD uint8_t row[ESTATE_ROW_MAX];
	static FZN_PER_THREAD fzn_contact_estate_item_t item;
	const struct first_walk *w = arg;
	fzn_revocation_record_t rec;
	size_t len = 0;

	if (w->store->load(w->store->ctx, FZN_PERSIST_CONTACT_ESTATE, key, row, sizeof(row), &len)
	    && len > FZN_PUBKEY_LEN + 2u && row[FZN_PUBKEY_LEN] == (uint8_t)FZN_CONTACT_ESTATE_VOTE
	    && fzn_contact_estate_item_decode(row + FZN_PUBKEY_LEN, len - FZN_PUBKEY_LEN, &item) == FZN_CONTACT_DEVICE_OK
	    && about_the_first(&item, row, &rec) && !fzn_revocation_is_withdrawal(rec))
		w->named(w->ctx, row);
	return 1;
}

int fzn_contact_estate_first_named(const fzn_persist_ops_t *store, void (*named)(void *ctx, const uint8_t owner[FZN_PUBKEY_LEN]),
                                   void *ctx)
{
	struct first_walk w = { store, named, ctx };

	return store && store->load && named && fzn_persist_each(store, FZN_PERSIST_CONTACT_ESTATE, first_row_walked, &w);
}

int fzn_contact_estate_first_gone(const fzn_contact_estate_t *e)
{
	return e && e->first_gone;
}

int fzn_contact_estate_in_doubt(const fzn_contact_estate_t *e)
{
	return e && e->trusted.now && e->trusted.in_doubt;
}

size_t fzn_contact_estate_trusted_count(const fzn_contact_estate_t *e)
{
	return e ? e->trusted.count : 0u;
}

const uint8_t *fzn_contact_estate_trusted_at(const fzn_contact_estate_t *e, size_t i, size_t *len)
{
	if (!e || !len || i >= e->trusted.count)
		return NULL;
	*len = e->trusted.rows[i].len;
	return e->trusted.rows[i].bytes;
}

/* A VOTE'S TIME KEPT, the earliest for its issuer and grantee, sec 2051: not a withdrawal,
 * and for the member capability. Out of memory, not kept, and its device is out at no known
 * time. */
static void vote_at_keep(fzn_contact_estate_t *e, fzn_revocation_record_t rec)
{
	struct estate_vote_at *more;
	size_t i;

	if (fzn_revocation_is_withdrawal(rec) || memcmp(fzn_revocation_capability(rec), &e->member, sizeof(e->member)) != 0)
		return;
	for (i = 0; i < e->n_vote_at; i++)
		if (memcmp(e->vote_at[i].issuer, fzn_revocation_issuer(rec), FZN_PUBKEY_LEN) == 0
		    && memcmp(e->vote_at[i].grantee, fzn_revocation_grantee(rec), FZN_PUBKEY_LEN) == 0) {
			if (fzn_revocation_issued_at(rec) < e->vote_at[i].at)
				e->vote_at[i].at = fzn_revocation_issued_at(rec);
			return;
		}
	more = realloc(e->vote_at, (e->n_vote_at + 1u) * sizeof(*more));
	if (!more)
		return;
	e->vote_at = more;
	memcpy(more[e->n_vote_at].issuer, fzn_revocation_issuer(rec), FZN_PUBKEY_LEN);
	memcpy(more[e->n_vote_at].grantee, fzn_revocation_grantee(rec), FZN_PUBKEY_LEN);
	more[e->n_vote_at++].at = fzn_revocation_issued_at(rec);
}

fzn_contact_estate_t *fzn_contact_estate_open(const fzn_persist_ops_t *store,
                                              const uint8_t owner[FZN_PUBKEY_LEN],
                                              const fzn_cap_id_t *member,
                                              const fzn_cap_id_t *admin,
                                              const fzn_sign_ops_t *sign,
                                              const fzn_hash_ops_t *hash)
{
	fzn_contact_estate_t *e;
	struct estate_walk w;
	fzn_chain_hop_t hops[FZN_CHAIN_MAX_HOPS];
	uint8_t *settings = NULL;
	size_t i, n_changes = 0, n_settings = 0, n_confirms = 0, n_votes = 0, room;
	uint8_t resolved;

	if (!store || !store->load || !owner || !member || !admin || !sign || !hash || !hash->hash)
		return NULL;
	e = calloc(1u, sizeof(*e));
	if (!e)
		return NULL;
	memcpy(e->owner, owner, FZN_PUBKEY_LEN);
	e->member = *member;
	memset(&w, 0, sizeof(w));
	w.store = store;
	w.hash = hash;
	w.sign = sign;
	w.e = e;
	if (!fzn_persist_each(store, FZN_PERSIST_CONTACT_ESTATE, estate_row_walked, &w) || w.failed
	    || !fzn_persist_each(store, FZN_PERSIST_CONTACT_REVOCATION, estate_root_walked, &w)
	    || w.failed)
		goto fail;
	for (i = 0; i < e->n_items; i++) {
		const fzn_contact_estate_item_t *it = &e->items[i];

		if (it->kind == FZN_CONTACT_ESTATE_CHANGE)
			*(it->record_len == FZN_QUORUM_SET_LEN ? &n_settings : &n_changes) += 1u;
		else if (it->kind == FZN_CONTACT_ESTATE_CONFIRM)
			n_confirms++;
		else if (it->kind == FZN_CONTACT_ESTATE_TRUSTED)
			continue;
		else
			n_votes++;
	}
	/* THE ROOT SET, the owner its genesis, and a view of it with no act log:
	 * nothing a removed root did stands here. */
	room = n_changes + 1u;
	e->changes = calloc(room, sizeof(*e->changes));
	e->flags = calloc(FZN_ROOT_VIEW_FLAGS(room), 1u);
	if (!e->changes || !e->flags
	    || fzn_root_set_init(&e->set, owner, e->changes, room) != FZN_ROOT_LOG_OK)
		goto fail;
	for (i = 0; i < e->n_items; i++)
		if (e->items[i].kind == FZN_CONTACT_ESTATE_CHANGE
		    && e->items[i].record_len != FZN_QUORUM_SET_LEN)
			(void)fzn_root_set_admit(&e->set, e->items[i].record, e->items[i].record_len, sign,
			                         hash);
	/* THE ACT LOGS, sec 783: strict for a removed root, lenient for a
	 * revoked key -- each the reading that drops nothing its estate keeps. */
	e->hash = hash;
	e->strict.stands = strict_stands;
	e->strict.ctx = e;
	e->lenient.stands = lenient_stands;
	e->lenient.ctx = e;
	if (fzn_root_view_init_with(&e->view, &e->set, &e->strict, e->flags, room)
	    != FZN_ROOT_LOG_OK)
		goto fail;
	fzn_root_view_ops(&e->view, &e->ops);
	for (i = 0; i < e->n_items; i++) {
		fzn_trusted_set_record_t r;
		size_t at = 0;

		/* A CONTACT'S HOST may tell as many as it likes of one signer, sec 2220. */
		if (e->items[i].kind == FZN_CONTACT_ESTATE_TRUSTED
		    && !(fzn_trusted_set_open(e->items[i].record, e->items[i].record_len, sign, hash, &r) == FZN_TRUSTED_SET_OK
		         && fzn_node_trusted_many(&e->trusted, &r) != FZN_NODE_TRUSTED_FEW)
		    && fzn_node_trusted_take(&e->trusted, owner, e->items[i].record, e->items[i].record_len, sign, hash, &at)
		               == FZN_NODE_TRUSTED_ROOM)
			goto fail;
	}
	if (!fzn_node_trusted_judge(&e->trusted, NULL, 0u, &e->strict, sign, hash))
		goto fail;
	if (e->trusted.now) {
		e->ops.member = estate_member;
		e->ops.counts = estate_counts;
		e->ops.hand_cut = NULL;
		e->ops.ctx = e;
	}
	/* k: THE LARGER of what the roots' settings resolve to and the host's. */
	if (n_settings) {
		size_t at = 0;

		settings = calloc(n_settings, FZN_QUORUM_SET_LEN);
		if (!settings)
			goto fail;
		for (i = 0; i < e->n_items; i++)
			if (e->items[i].kind == FZN_CONTACT_ESTATE_CHANGE
			    && e->items[i].record_len == FZN_QUORUM_SET_LEN)
				memcpy(settings + (at++) * FZN_QUORUM_SET_LEN, e->items[i].record,
				       FZN_QUORUM_SET_LEN);
	}
	resolved = n_settings <= FZN_ROOT_SET_MAX
	                   ? fzn_quorum_resolve(settings, n_settings, &e->ops, hash, 1u)
	                   : 1u;
	free(settings);
	if (resolved > e->k)
		e->k = resolved;
	/* A ROOT'S SETTING, where one stands, is the estate's k whatever any
	 * host said (sec 799): of a setter in the root set, the higher version
	 * and then the greater setter, as `state/setting.h` decides. A clear,
	 * or a value that is no count, leaves the reading above. */
	{
		const struct estate_kset *won = NULL;

		for (i = 0; i < e->n_ksets; i++) {
			const struct estate_kset *c = &e->ksets[i];

			if (!e->ops.member || !e->ops.member(e->ops.ctx, c->setter))
				continue;
			if (!won || c->version > won->version
			    || (c->version == won->version
			        && memcmp(c->setter, won->setter, FZN_PUBKEY_LEN) > 0))
				won = c;
		}
		if (won && won->k)
			e->k = won->k;
	}
	if (!e->k)
		e->k = 1u;
	/* THE STORE: the root set, k and the admin capability, confirmations. */
	room = n_votes + n_confirms + 8u;
	e->entries = calloc(room, sizeof(*e->entries));
	e->admins = calloc(room, sizeof(*e->admins));
	e->confirms = calloc(n_confirms + 8u, sizeof(*e->confirms));
	/* EVERY RECORD, sec 2220: two of the contact's hosts may tell two of one device, and
	 * which was listed first is not to matter. */
	e->kept = calloc(room, sizeof(*e->kept));
	if (!e->entries || !e->admins || !e->confirms || !e->kept
	    || fzn_revocation_store_init(&e->store, e->entries, room) != FZN_CHAIN_OK
	    || fzn_revocation_store_set_kept(&e->store, e->kept, room) != FZN_CHAIN_OK
	    || fzn_revocation_store_set_quorum(&e->store, e->k, admin, e->admins, room)
	               != FZN_CHAIN_OK
	    || fzn_revocation_store_set_roots(&e->store, &e->ops, hash) != FZN_CHAIN_OK
	    || fzn_revocation_store_set_confirmations(&e->store, e->confirms, n_confirms + 8u, hash)
	               != FZN_CHAIN_OK
	    || fzn_revocation_store_set_acts(&e->store, &e->lenient) != FZN_CHAIN_OK)
		goto fail;
	/* CONFIRMATIONS, THEN VOTES, each with its signer's chain; one that will
	 * not admit -- a stranger's, a stale copy -- is passed over. */
	for (i = 0; i < e->n_items; i++) {
		const fzn_contact_estate_item_t *it = &e->items[i];

		if (it->kind == FZN_CONTACT_ESTATE_CONFIRM && open_hops(it, hops))
			(void)fzn_revocation_confirm_admit(&e->store, it->record, it->record_len, hops,
			                                   it->hop_count, owner, sign);
	}
	for (i = 0; i < e->n_items; i++) {
		const fzn_contact_estate_item_t *it = &e->items[i];
		fzn_revocation_record_t rec;

		if (it->kind != FZN_CONTACT_ESTATE_VOTE || !open_hops(it, hops)
		    || fzn_revocation_open(it->record, it->record_len, &rec) != FZN_CHAIN_OK)
			continue;
		(void)fzn_revocation_admit(&e->store,
		                           it->hop_count
		                                   ? fzn_revocation_offer_chain(rec, hops, it->hop_count)
		                                   : fzn_revocation_offer_root(rec),
		                           owner, sign, hash, NULL);
		vote_at_keep(e, rec);
	}
	{
		uint8_t *const counts = calloc(e->set.used + 1u, sizeof(*counts));
		size_t *const queue = calloc(e->set.used + 1u, sizeof(*queue));
		const int held = counts && queue;

		if (held) {
			mark_charged(e, counts, queue);
			e->first_gone = first_taken_back(e, counts);
		}
		free(counts);
		free(queue);
		if (!held)
			goto fail;
	}
	free(e->items);
	e->items = NULL;
	e->n_items = e->cap_items = 0;
	return e;
fail:
	fzn_contact_estate_close(e);
	return NULL;
}

int fzn_contact_estate_revoked(const fzn_contact_estate_t *e, const fzn_contact_device_t *d)
{
	fzn_chain_hop_t hops[FZN_CHAIN_MAX_HOPS];
	uint8_t revoked[FZN_CHAIN_MAX_HOPS];
	uint8_t grantors[FZN_CHAIN_MAX_HOPS][FZN_PUBKEY_LEN], grantees[FZN_CHAIN_MAX_HOPS][FZN_PUBKEY_LEN];
	size_t i;

	if (!e || !d || d->hop_count == 0u || d->hop_count > FZN_CHAIN_MAX_HOPS
	    || memcmp(d->owner, e->owner, FZN_PUBKEY_LEN) != 0)
		return 0;
	for (i = 0; i < d->hop_count; i++)
		if (fzn_hop_open(d->hops[i], FZN_HOP_LEN, &hops[i]) != FZN_CHAIN_OK)
			return 0;
	fzn_revocation_covers_chain(&e->store, hops, d->hop_count, &e->member, revoked);
	/* THE DEVICE'S OWN GRANT, as its estate judges it; a key above it by
	 * whether its grant of the next lies before its line, the act logs
	 * saying (sec 783) -- a line with nothing behind it keeping nothing. */
	if (revoked[d->hop_count - 1u])
		return 1;
	for (i = 0; i < d->hop_count; i++) {
		memcpy(grantors[i], fzn_hop_grantor(hops[i]), FZN_PUBKEY_LEN);
		memcpy(grantees[i], fzn_hop_grantee(hops[i]), FZN_PUBKEY_LEN);
	}
	for (i = 0; i + 1u < d->hop_count; i++) {
		uint8_t act[FZN_REVOCATION_ID_LEN];

		if (!revoked[i])
			continue;
		if (!e->hash->hash(e->hash->ctx, act, sizeof(act), d->hops[i + 1u], FZN_HOP_LEN)
		    || !fzn_revocation_act_stands(&e->store, (const uint8_t(*)[FZN_PUBKEY_LEN])grantors,
		                                  (const uint8_t(*)[FZN_PUBKEY_LEN])grantees,
		                                  d->hop_count, &e->member, i, act))
			return 1;
	}
	return 0;
}

/* WHETHER `key` IS ONE OF `d`'s: its own, a grantee on its chain, or the owner's for the
 * first host. */
static int of_device(const fzn_contact_device_t *d, const uint8_t key[FZN_PUBKEY_LEN])
{
	fzn_chain_hop_t hop;
	size_t i;

	if (memcmp(fzn_contact_device_key(d), key, FZN_PUBKEY_LEN) == 0)
		return 1;
	for (i = 0; i < d->hop_count && i < FZN_CHAIN_MAX_HOPS; i++)
		if (fzn_hop_open(d->hops[i], FZN_HOP_LEN, &hop) == FZN_CHAIN_OK
		    && memcmp(fzn_hop_grantee(hop), key, FZN_PUBKEY_LEN) == 0)
			return 1;
	return 0;
}

uint64_t fzn_contact_estate_out_since(const fzn_contact_estate_t *e, const fzn_contact_device_t *d)
{
	uint8_t id[FZN_REVOCATION_ID_LEN];
	uint64_t since = 0;
	size_t i;
	int withdrawn = 0;

	if (!e || !d || memcmp(d->owner, e->owner, FZN_PUBKEY_LEN) != 0)
		return 0;
	/* EACH VOTE NAMING ONE OF ITS KEYS THAT THE STORE HOLDS LIVE: one taken back since has
	 * no time of its. */
	for (i = 0; i < e->n_vote_at; i++)
		if (of_device(d, e->vote_at[i].grantee)
		    && fzn_revocation_lookup(&e->store, e->vote_at[i].issuer, &e->member, e->vote_at[i].grantee, id,
		                             &withdrawn)
		    && !withdrawn && (!since || e->vote_at[i].at < since))
			since = e->vote_at[i].at;
	return since;
}

uint8_t fzn_contact_estate_k(const fzn_contact_estate_t *e)
{
	return e ? e->k : 0u;
}

void fzn_contact_estate_close(fzn_contact_estate_t *e)
{
	if (!e)
		return;
	free(e->items);
	free(e->acts);
	free(e->ksets);
	free(e->changes);
	free(e->flags);
	free(e->entries);
	free(e->admins);
	free(e->confirms);
	free(e->kept);
	fzn_node_trusted_free(&e->trusted);
	free(e->vote_at);
	free(e);
}

/* ---- lines told back, sec 2043 --------------------------------------------------------- */

#define LINE_FROM_LEN (FZN_PUBKEY_LEN + 8u)
#define LINES_TOLD_LEN (1u + 4u + 1u + 8u + FZN_PUBKEY_LEN + 8u)

/* THE ROW OF A LINE'S DEVICE, or of how far a device was told: a hash of a word and what it
 * names, so neither can be taken for a key of another slot's or for each other. */
static int line_row(const fzn_hash_ops_t *hash, const char *word, const uint8_t *a, size_t a_len, const uint8_t *b,
                    size_t b_len, uint8_t row[FZN_PUBKEY_LEN])
{
	uint8_t in[24u + 2u * FZN_PUBKEY_LEN + 16u];
	size_t w = strlen(word);

	if (!hash || !hash->hash || w + a_len + b_len > sizeof(in))
		return 0;
	memcpy(in, word, w);
	memcpy(in + w, a, a_len);
	if (b_len)
		memcpy(in + w + a_len, b, b_len);
	return hash->hash(hash->ctx, row, FZN_PUBKEY_LEN, in, w + a_len + b_len);
}

int fzn_contact_line_from_keep(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t contact[FZN_PUBKEY_LEN],
                               const uint8_t id[16], const uint8_t device[FZN_PUBKEY_LEN], uint64_t filed_ms)
{
	uint8_t row[FZN_PUBKEY_LEN], bytes[LINE_FROM_LEN];

	if (!store || !store->save || !contact || !id || !device
	    || !line_row(hash, "fzn line from", contact, FZN_PUBKEY_LEN, id, 16u, row))
		return 0;
	memcpy(bytes, device, FZN_PUBKEY_LEN);
	fzn_put_be64(bytes + FZN_PUBKEY_LEN, filed_ms);
	return store->save(store->ctx, FZN_PERSIST_LINE_FROM, row, bytes, sizeof(bytes));
}

int fzn_contact_line_from_get(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t contact[FZN_PUBKEY_LEN],
                              const uint8_t id[16], uint8_t device[FZN_PUBKEY_LEN], uint64_t *filed_ms)
{
	uint8_t row[FZN_PUBKEY_LEN], bytes[LINE_FROM_LEN + 1u];
	size_t len = 0;

	if (!store || !store->load || !contact || !id || !device
	    || !line_row(hash, "fzn line from", contact, FZN_PUBKEY_LEN, id, 16u, row)
	    || !store->load(store->ctx, FZN_PERSIST_LINE_FROM, row, bytes, sizeof(bytes), &len) || len != LINE_FROM_LEN)
		return 0;
	memcpy(device, bytes, FZN_PUBKEY_LEN);
	if (filed_ms)
		*filed_ms = fzn_get_be64(bytes + FZN_PUBKEY_LEN);
	return 1;
}

int fzn_contact_lines_told_get(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t device[FZN_PUBKEY_LEN],
                               fzn_contact_lines_told_t *out)
{
	uint8_t row[FZN_PUBKEY_LEN], bytes[LINES_TOLD_LEN + 1u];
	size_t len = 0;

	if (!store || !store->load || !device || !out || !line_row(hash, "fzn lines told", device, FZN_PUBKEY_LEN, NULL, 0u, row))
		return 0;
	memset(out, 0, sizeof(*out));
	/* NONE KEPT: nothing told yet, from the newest. */
	if (!store->load(store->ctx, FZN_PERSIST_LINE_FROM, row, bytes, sizeof(bytes), &len))
		return 1;
	if (len != LINES_TOLD_LEN || bytes[0] > 1u || bytes[5] > 1u)
		return 0;
	out->done = bytes[0];
	out->told = fzn_get_be32(bytes + 1u);
	out->begun = bytes[5];
	out->at = fzn_get_be64(bytes + 6u);
	memcpy(out->device, bytes + 14u, FZN_PUBKEY_LEN);
	out->seq = fzn_get_be64(bytes + 14u + FZN_PUBKEY_LEN);
	return 1;
}

int fzn_contact_lines_told_put(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t device[FZN_PUBKEY_LEN],
                               const fzn_contact_lines_told_t *t)
{
	uint8_t row[FZN_PUBKEY_LEN], bytes[LINES_TOLD_LEN];

	if (!store || !store->save || !device || !t || !line_row(hash, "fzn lines told", device, FZN_PUBKEY_LEN, NULL, 0u, row))
		return 0;
	bytes[0] = (uint8_t)(t->done != 0);
	fzn_put_be32(bytes + 1u, t->told);
	bytes[5] = (uint8_t)(t->begun != 0);
	fzn_put_be64(bytes + 6u, t->at);
	memcpy(bytes + 14u, t->device, FZN_PUBKEY_LEN);
	fzn_put_be64(bytes + 14u + FZN_PUBKEY_LEN, t->seq);
	return store->save(store->ctx, FZN_PERSIST_LINE_FROM, row, bytes, sizeof(bytes));
}

int fzn_contact_lines_told_forget(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t device[FZN_PUBKEY_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN];

	if (!store || !store->remove || !device || !line_row(hash, "fzn lines told", device, FZN_PUBKEY_LEN, NULL, 0u, row))
		return 0;
	return store->remove(store->ctx, FZN_PERSIST_LINE_FROM, row);
}

int fzn_contact_devices_line_told(const uint8_t device[FZN_PUBKEY_LEN], const uint8_t id[16], uint64_t stime, const char *text,
                                  size_t len, uint8_t *request, size_t cap, size_t *request_len)
{
	uint32_t wrote = 0;

	if (!device || !id || (!text && len) || len > 512u || !request || !request_len || cap > UINT32_MAX
	    || fzn_contact_devices_wire_fzn_contact_devices_line_told_build(request, (uint32_t)cap, FZN_CMD_CONTACTS,
	                                                                    FZN_CONTACT_DEVICES_LINE_TOLD, device, id, stime,
	                                                                    (const uint8_t *)text, (uint32_t)len, &wrote)
	               != SITU_OK)
		return 0;
	*request_len = wrote;
	return 1;
}

size_t fzn_contact_devices_line_told_answer(const uint8_t *request, size_t request_len,
                                            uint8_t (*take)(void *ctx, const uint8_t device[FZN_PUBKEY_LEN], const uint8_t id[16],
                                                            uint64_t stime, const char *text, size_t len),
                                            void *ctx, uint8_t *reply, size_t reply_cap)
{
	uint32_t wrote = 0, need = 0;
	situ_msg_t m;
	situ_view_t v;
	uint8_t outcome;

	if (!request || !reply || !take || request_len < 2u || request_len > FZN_CONTACT_DEVICES_LINE_TOLD_MAX
	    || request[0] != FZN_CMD_CONTACTS || request[1] != FZN_CONTACT_DEVICES_LINE_TOLD || reply_cap > UINT32_MAX)
		return 0;
	/* THE TEXT IS THE REST, exactly: a length that disagrees is not a line. */
	if (fzn_contact_devices_wire_fzn_contact_devices_line_told_required(request, (uint32_t)request_len, &need) != SITU_OK
	    || need != request_len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_contact_devices_wire_fzn_contact_devices_line_told_view(&m, 0u, (uint32_t)request_len, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_line_told_validate(v) != SITU_OK)
		return 0;
	outcome = take(ctx, fzn_contact_devices_wire_fzn_contact_devices_line_told_device_ptr(v),
	               fzn_contact_devices_wire_fzn_contact_devices_line_told_id_ptr(v),
	               fzn_contact_devices_wire_fzn_contact_devices_line_told_stime_get(v),
	               (const char *)fzn_contact_devices_wire_fzn_contact_devices_line_told_text_ptr(v),
	               fzn_contact_devices_wire_fzn_contact_devices_line_told_text_len_get(v));
	if (outcome > FZN_CONTACT_LINE_MARKED)
		outcome = FZN_CONTACT_LINE_REFUSED;
	if (fzn_contact_devices_wire_fzn_contact_devices_line_taken_build(
	            reply, (uint32_t)reply_cap, FZN_CMD_CONTACTS, FZN_CONTACT_DEVICES_LINE_TAKEN,
	            fzn_contact_devices_wire_fzn_contact_devices_line_told_id_ptr(v), outcome, &wrote)
	    != SITU_OK)
		return 0;
	return wrote;
}

int fzn_contact_devices_line_taken_reply(const uint8_t *reply, size_t reply_len, const uint8_t id[16])
{
	situ_msg_t m;
	situ_view_t v;

	if (!reply || !id || reply_len != FZN_CONTACT_DEVICES_LINE_TAKEN_LEN || reply[0] != FZN_CMD_CONTACTS
	    || reply[1] != FZN_CONTACT_DEVICES_LINE_TAKEN)
		return -1;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
	if (fzn_contact_devices_wire_fzn_contact_devices_line_taken_view(&m, 0u, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_line_taken_validate(v) != SITU_OK
	    || memcmp(fzn_contact_devices_wire_fzn_contact_devices_line_taken_id_ptr(v), id, 16u) != 0)
		return -1;
	return fzn_contact_devices_wire_fzn_contact_devices_line_taken_outcome_get(v);
}

/* ---- two devices answering as one key, sec 2064 -------------------------------------- */

int fzn_contact_devices_line_show(const uint8_t *record, size_t record_len, uint8_t *request, size_t cap,
                                  size_t *request_len)
{
	uint32_t wrote = 0;

	if (!record || !record_len || record_len > FZN_CONTACT_DEVICES_LINE_RECORD_MAX || !request || !request_len
	    || cap > UINT32_MAX
	    || fzn_contact_devices_wire_fzn_contact_devices_line_show_build(request, (uint32_t)cap, FZN_CMD_CONTACTS,
	                                                                    FZN_CONTACT_DEVICES_LINE_SHOW, record,
	                                                                    (uint32_t)record_len, &wrote)
	               != SITU_OK)
		return 0;
	*request_len = wrote;
	return 1;
}

size_t fzn_contact_devices_line_show_answer(const uint8_t *request, size_t request_len,
                                            void (*seen)(void *ctx, const uint8_t *record, size_t len, uint8_t *prev,
                                                         size_t cap, size_t *prev_len),
                                            void *ctx, uint8_t *reply, size_t reply_cap)
{
	static FZN_PER_THREAD uint8_t prev[FZN_CONTACT_DEVICES_LINE_RECORD_MAX];
	size_t prev_len = 0;
	uint32_t wrote = 0, need = 0;
	situ_msg_t m;
	situ_view_t v;

	if (!request || !reply || !seen || request_len < 5u || request_len > FZN_CONTACT_DEVICES_LINE_MAX
	    || reply_cap > UINT32_MAX || request[0] != FZN_CMD_CONTACTS || request[1] != FZN_CONTACT_DEVICES_LINE_SHOW)
		return 0;
	/* THE RECORD IS THE REST, exactly. */
	if (fzn_contact_devices_wire_fzn_contact_devices_line_show_required(request, (uint32_t)request_len, &need) != SITU_OK
	    || need != request_len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_contact_devices_wire_fzn_contact_devices_line_show_view(&m, 0u, (uint32_t)request_len, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_line_show_validate(v) != SITU_OK)
		return 0;
	seen(ctx, fzn_contact_devices_wire_fzn_contact_devices_line_show_record_ptr(v),
	     fzn_contact_devices_wire_fzn_contact_devices_line_show_record_len_get(v), prev, sizeof(prev), &prev_len);
	if (prev_len > sizeof(prev))
		prev_len = 0;
	if (fzn_contact_devices_wire_fzn_contact_devices_line_seen_build(reply, (uint32_t)reply_cap, FZN_CMD_CONTACTS,
	                                                                 FZN_CONTACT_DEVICES_LINE_SEEN, prev,
	                                                                 (uint32_t)prev_len, &wrote)
	    != SITU_OK)
		return 0;
	return wrote;
}

int fzn_contact_devices_line_seen_reply(const uint8_t *reply, size_t reply_len, const uint8_t **record,
                                        size_t *record_len)
{
	uint32_t need = 0;
	situ_msg_t m;
	situ_view_t v;

	if (!reply || !record || !record_len || reply_len < 4u || reply_len > FZN_CONTACT_DEVICES_LINE_MAX
	    || reply[0] != FZN_CMD_CONTACTS || reply[1] != FZN_CONTACT_DEVICES_LINE_SEEN)
		return 0;
	if (fzn_contact_devices_wire_fzn_contact_devices_line_seen_required(reply, (uint32_t)reply_len, &need) != SITU_OK
	    || need != reply_len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
	if (fzn_contact_devices_wire_fzn_contact_devices_line_seen_view(&m, 0u, (uint32_t)reply_len, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_line_seen_validate(v) != SITU_OK)
		return 0;
	*record = fzn_contact_devices_wire_fzn_contact_devices_line_seen_record_ptr(v);
	*record_len = fzn_contact_devices_wire_fzn_contact_devices_line_seen_record_len_get(v);
	return 1;
}

int fzn_contact_devices_line_unheld(const uint8_t id[32], uint8_t *request, size_t cap, size_t *request_len)
{
	uint32_t wrote = 0;

	if (!id || !request || !request_len || cap > UINT32_MAX
	    || fzn_contact_devices_wire_fzn_contact_devices_line_unheld_build(request, (uint32_t)cap, FZN_CMD_CONTACTS,
	                                                                      FZN_CONTACT_DEVICES_LINE_UNHELD, id, &wrote)
	               != SITU_OK)
		return 0;
	*request_len = wrote;
	return 1;
}

size_t fzn_contact_devices_line_unheld_answer(const uint8_t *request, size_t request_len,
                                              int (*take)(void *ctx, const uint8_t id[32]), void *ctx, uint8_t *reply,
                                              size_t reply_cap)
{
	uint32_t wrote = 0;
	situ_msg_t m;
	situ_view_t v;
	int taken;

	if (!request || !reply || !take || request_len != FZN_CONTACT_DEVICES_LINE_UNHELD_LEN || reply_cap > UINT32_MAX
	    || request[0] != FZN_CMD_CONTACTS || request[1] != FZN_CONTACT_DEVICES_LINE_UNHELD)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_contact_devices_wire_fzn_contact_devices_line_unheld_view(&m, 0u, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_line_unheld_validate(v) != SITU_OK)
		return 0;
	taken = take(ctx, fzn_contact_devices_wire_fzn_contact_devices_line_unheld_id_ptr(v));
	if (fzn_contact_devices_wire_fzn_contact_devices_taken_build(reply, (uint32_t)reply_cap, FZN_CMD_CONTACTS,
	                                                             FZN_CONTACT_DEVICES_TAKEN, taken ? 1u : 0u, &wrote)
	    != SITU_OK)
		return 0;
	return wrote;
}

/* ---- group lines told back, a line disowned, the alarm kept, sec 2062 ---------------------- */

#define GROUP_LINE_FROM_LEN (FZN_PUBKEY_LEN + 16u + 8u)

int fzn_contact_group_line_from_keep(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t group[FZN_PUBKEY_LEN],
                                     const uint8_t filed[16], const uint8_t host[FZN_PUBKEY_LEN], const uint8_t id[16],
                                     uint64_t filed_ms)
{
	uint8_t row[FZN_PUBKEY_LEN], bytes[GROUP_LINE_FROM_LEN];

	if (!store || !store->save || !group || !filed || !host || !id
	    || !line_row(hash, "fzn group line from", group, FZN_PUBKEY_LEN, filed, 16u, row))
		return 0;
	memcpy(bytes, host, FZN_PUBKEY_LEN);
	memcpy(bytes + FZN_PUBKEY_LEN, id, 16u);
	fzn_put_be64(bytes + FZN_PUBKEY_LEN + 16u, filed_ms);
	return store->save(store->ctx, FZN_PERSIST_LINE_FROM, row, bytes, sizeof(bytes));
}

int fzn_contact_group_line_from_get(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t group[FZN_PUBKEY_LEN],
                                    const uint8_t filed[16], uint8_t host[FZN_PUBKEY_LEN], uint8_t id[16])
{
	uint8_t row[FZN_PUBKEY_LEN], bytes[GROUP_LINE_FROM_LEN + 1u];
	size_t len = 0;

	if (!store || !store->load || !group || !filed || !host || !id
	    || !line_row(hash, "fzn group line from", group, FZN_PUBKEY_LEN, filed, 16u, row)
	    || !store->load(store->ctx, FZN_PERSIST_LINE_FROM, row, bytes, sizeof(bytes), &len) || len != GROUP_LINE_FROM_LEN)
		return 0;
	memcpy(host, bytes, FZN_PUBKEY_LEN);
	memcpy(id, bytes + FZN_PUBKEY_LEN, 16u);
	return 1;
}

/* HOW FAR A DEVICE'S LINES IN ONE GROUP WERE TOLD: as `fzn lines told`, a row per device and
 * group. */
int fzn_contact_group_lines_told_get(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t device[FZN_PUBKEY_LEN],
                                     const uint8_t group[FZN_PUBKEY_LEN], fzn_contact_lines_told_t *out)
{
	uint8_t row[FZN_PUBKEY_LEN], bytes[LINES_TOLD_LEN + 1u];
	size_t len = 0;

	if (!store || !store->load || !device || !group || !out
	    || !line_row(hash, "fzn group lines told", device, FZN_PUBKEY_LEN, group, FZN_PUBKEY_LEN, row))
		return 0;
	memset(out, 0, sizeof(*out));
	if (!store->load(store->ctx, FZN_PERSIST_LINE_FROM, row, bytes, sizeof(bytes), &len))
		return 1;
	if (len != LINES_TOLD_LEN || bytes[0] > 1u || bytes[5] > 1u)
		return 0;
	out->done = bytes[0];
	out->told = fzn_get_be32(bytes + 1u);
	out->begun = bytes[5];
	out->at = fzn_get_be64(bytes + 6u);
	memcpy(out->device, bytes + 14u, FZN_PUBKEY_LEN);
	out->seq = fzn_get_be64(bytes + 14u + FZN_PUBKEY_LEN);
	return 1;
}

int fzn_contact_group_lines_told_put(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t device[FZN_PUBKEY_LEN],
                                     const uint8_t group[FZN_PUBKEY_LEN], const fzn_contact_lines_told_t *t)
{
	uint8_t row[FZN_PUBKEY_LEN], bytes[LINES_TOLD_LEN];

	if (!store || !store->save || !device || !group || !t
	    || !line_row(hash, "fzn group lines told", device, FZN_PUBKEY_LEN, group, FZN_PUBKEY_LEN, row))
		return 0;
	bytes[0] = (uint8_t)(t->done != 0);
	fzn_put_be32(bytes + 1u, t->told);
	bytes[5] = (uint8_t)(t->begun != 0);
	fzn_put_be64(bytes + 6u, t->at);
	memcpy(bytes + 14u, t->device, FZN_PUBKEY_LEN);
	fzn_put_be64(bytes + 14u + FZN_PUBKEY_LEN, t->seq);
	return store->save(store->ctx, FZN_PERSIST_LINE_FROM, row, bytes, sizeof(bytes));
}

int fzn_contact_group_lines_told_forget(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash,
                                        const uint8_t device[FZN_PUBKEY_LEN], const uint8_t group[FZN_PUBKEY_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN];

	if (!store || !store->remove || !device || !group
	    || !line_row(hash, "fzn group lines told", device, FZN_PUBKEY_LEN, group, FZN_PUBKEY_LEN, row))
		return 0;
	return store->remove(store->ctx, FZN_PERSIST_LINE_FROM, row);
}

int fzn_contact_devices_group_line_told(const uint8_t device[FZN_PUBKEY_LEN], const uint8_t group[FZN_PUBKEY_LEN], const uint8_t id[16],
                                        uint64_t stime, const char *text, size_t len, uint8_t *request, size_t cap,
                                        size_t *request_len)
{
	uint32_t wrote = 0;

	if (!device || !group || !id || (!text && len) || len > 512u || !request || !request_len || cap > UINT32_MAX
	    || fzn_contact_devices_wire_fzn_contact_devices_group_line_told_build(
	               request, (uint32_t)cap, FZN_CMD_CONTACTS, FZN_CONTACT_DEVICES_GROUP_LINE_TOLD, device, group, id, stime,
	               (const uint8_t *)text, (uint32_t)len, &wrote)
	               != SITU_OK)
		return 0;
	*request_len = wrote;
	return 1;
}

size_t fzn_contact_devices_group_line_told_answer(const uint8_t *request, size_t request_len,
                                                  uint8_t (*take)(void *ctx, const uint8_t device[FZN_PUBKEY_LEN],
                                                                  const uint8_t group[FZN_PUBKEY_LEN], const uint8_t id[16],
                                                                  uint64_t stime, const char *text, size_t len),
                                                  void *ctx, uint8_t *reply, size_t reply_cap)
{
	uint32_t wrote = 0, need = 0;
	situ_msg_t m;
	situ_view_t v;
	uint8_t outcome;

	if (!request || !reply || !take || request_len < 2u || request_len > FZN_CONTACT_DEVICES_GROUP_LINE_TOLD_MAX
	    || request[0] != FZN_CMD_CONTACTS || request[1] != FZN_CONTACT_DEVICES_GROUP_LINE_TOLD || reply_cap > UINT32_MAX)
		return 0;
	/* THE TEXT IS THE REST, exactly, as a LINE_TOLD's. */
	if (fzn_contact_devices_wire_fzn_contact_devices_group_line_told_required(request, (uint32_t)request_len, &need)
	            != SITU_OK
	    || need != request_len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_contact_devices_wire_fzn_contact_devices_group_line_told_view(&m, 0u, (uint32_t)request_len, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_group_line_told_validate(v) != SITU_OK)
		return 0;
	outcome = take(ctx, fzn_contact_devices_wire_fzn_contact_devices_group_line_told_device_ptr(v),
	               fzn_contact_devices_wire_fzn_contact_devices_group_line_told_group_ptr(v),
	               fzn_contact_devices_wire_fzn_contact_devices_group_line_told_id_ptr(v),
	               fzn_contact_devices_wire_fzn_contact_devices_group_line_told_stime_get(v),
	               (const char *)fzn_contact_devices_wire_fzn_contact_devices_group_line_told_text_ptr(v),
	               fzn_contact_devices_wire_fzn_contact_devices_group_line_told_text_len_get(v));
	if (outcome > FZN_CONTACT_LINE_MARKED)
		outcome = FZN_CONTACT_LINE_REFUSED;
	if (fzn_contact_devices_wire_fzn_contact_devices_line_taken_build(
	            reply, (uint32_t)reply_cap, FZN_CMD_CONTACTS, FZN_CONTACT_DEVICES_LINE_TAKEN,
	            fzn_contact_devices_wire_fzn_contact_devices_group_line_told_id_ptr(v), outcome, &wrote)
	    != SITU_OK)
		return 0;
	return wrote;
}

static const uint8_t NO_GROUP[FZN_PUBKEY_LEN];

int fzn_contact_devices_line_disown(const uint8_t *group, const uint8_t id[16], uint8_t *request, size_t cap, size_t *request_len)
{
	uint32_t wrote = 0;

	if (!id || !request || !request_len || cap > UINT32_MAX
	    || fzn_contact_devices_wire_fzn_contact_devices_line_disown_build(request, (uint32_t)cap, FZN_CMD_CONTACTS,
	                                                                      FZN_CONTACT_DEVICES_LINE_DISOWN,
	                                                                      group ? group : NO_GROUP, id, &wrote)
	               != SITU_OK)
		return 0;
	*request_len = wrote;
	return 1;
}

size_t fzn_contact_devices_line_disown_answer(const uint8_t *request, size_t request_len,
                                              uint8_t (*take)(void *ctx, const uint8_t *group, const uint8_t id[16]), void *ctx,
                                              uint8_t *reply, size_t reply_cap)
{
	uint32_t wrote = 0;
	situ_msg_t m;
	situ_view_t v;
	const uint8_t *group;
	uint8_t outcome;

	if (!request || !reply || !take || request_len != FZN_CONTACT_DEVICES_LINE_DISOWN_LEN || request[0] != FZN_CMD_CONTACTS
	    || request[1] != FZN_CONTACT_DEVICES_LINE_DISOWN || reply_cap > UINT32_MAX)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_contact_devices_wire_fzn_contact_devices_line_disown_view(&m, 0u, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_line_disown_validate(v) != SITU_OK)
		return 0;
	group = fzn_contact_devices_wire_fzn_contact_devices_line_disown_group_ptr(v);
	outcome = take(ctx, memcmp(group, NO_GROUP, FZN_PUBKEY_LEN) == 0 ? NULL : group,
	               fzn_contact_devices_wire_fzn_contact_devices_line_disown_id_ptr(v));
	if (outcome > FZN_CONTACT_DISOWN_NONE)
		outcome = FZN_CONTACT_DISOWN_REFUSED;
	if (fzn_contact_devices_wire_fzn_contact_devices_line_disowned_build(
	            reply, (uint32_t)reply_cap, FZN_CMD_CONTACTS, FZN_CONTACT_DEVICES_LINE_DISOWNED,
	            fzn_contact_devices_wire_fzn_contact_devices_line_disown_id_ptr(v), outcome, &wrote)
	    != SITU_OK)
		return 0;
	return wrote;
}

int fzn_contact_devices_line_disowned_reply(const uint8_t *reply, size_t reply_len, const uint8_t id[16])
{
	situ_msg_t m;
	situ_view_t v;

	if (!reply || !id || reply_len != FZN_CONTACT_DEVICES_LINE_DISOWNED_LEN || reply[0] != FZN_CMD_CONTACTS
	    || reply[1] != FZN_CONTACT_DEVICES_LINE_DISOWNED)
		return -1;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
	if (fzn_contact_devices_wire_fzn_contact_devices_line_disowned_view(&m, 0u, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_line_disowned_validate(v) != SITU_OK
	    || memcmp(fzn_contact_devices_wire_fzn_contact_devices_line_disowned_id_ptr(v), id, 16u) != 0)
		return -1;
	return fzn_contact_devices_wire_fzn_contact_devices_line_disowned_outcome_get(v);
}

/* THE DISOWNS ASKED OF ONE CONTACT, in pieces of DISOWN_PIECE: piece K under a hash of the
 * contact and K, the pieces from 0 with none missing, every one full but the last. */
#define DISOWN_PIECE 64u
#define DISOWN_ENTRY_LEN (FZN_PUBKEY_LEN + 16u + 8u)

static int disown_piece_row(const fzn_hash_ops_t *hash, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t k,
                            uint8_t row[FZN_PUBKEY_LEN])
{
	uint8_t at[4];

	fzn_put_be32(at, k);
	return line_row(hash, "fzn lines disown", contact, FZN_PUBKEY_LEN, at, sizeof(at), row);
}

/* PIECE K: its entries' count, -1 for none kept, -2 for a row that will not read. */
static long disown_piece(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t contact[FZN_PUBKEY_LEN],
                         uint32_t k, uint8_t bytes[DISOWN_PIECE * DISOWN_ENTRY_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN];
	size_t len = 0;

	if (!disown_piece_row(hash, contact, k, row))
		return -2;
	if (!store->load(store->ctx, FZN_PERSIST_LINE_FROM, row, bytes, DISOWN_PIECE * DISOWN_ENTRY_LEN, &len))
		return -1;
	if (!len || len % DISOWN_ENTRY_LEN)
		return -2;
	return (long)(len / DISOWN_ENTRY_LEN);
}

static int disown_piece_put(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t contact[FZN_PUBKEY_LEN],
                            uint32_t k, const uint8_t *bytes, size_t n)
{
	uint8_t row[FZN_PUBKEY_LEN];

	if (!disown_piece_row(hash, contact, k, row))
		return 0;
	if (!n)
		return store->remove && store->remove(store->ctx, FZN_PERSIST_LINE_FROM, row);
	return store->save(store->ctx, FZN_PERSIST_LINE_FROM, row, bytes, n * DISOWN_ENTRY_LEN);
}

static void disown_read(const uint8_t *e, fzn_contact_disown_t *out)
{
	memcpy(out->group, e, FZN_PUBKEY_LEN);
	memcpy(out->id, e + FZN_PUBKEY_LEN, 16u);
	out->at = fzn_get_be64(e + FZN_PUBKEY_LEN + 16u);
}

int fzn_contact_disown_get(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t contact[FZN_PUBKEY_LEN],
                           size_t at, fzn_contact_disown_t *out)
{
	static FZN_PER_THREAD uint8_t bytes[DISOWN_PIECE * DISOWN_ENTRY_LEN];
	long n;

	if (!store || !store->load || !contact || !out || at / DISOWN_PIECE > UINT32_MAX)
		return 0;
	n = disown_piece(store, hash, contact, (uint32_t)(at / DISOWN_PIECE), bytes);
	if (n < 0 || (size_t)n <= at % DISOWN_PIECE)
		return 0;
	disown_read(bytes + (at % DISOWN_PIECE) * DISOWN_ENTRY_LEN, out);
	return 1;
}

int fzn_contact_disown_next(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t contact[FZN_PUBKEY_LEN],
                            size_t *place, size_t *at, size_t sent, size_t most, fzn_contact_disown_t *out)
{
	int began;

	if (!place || !at)
		return 0;
	if (*at == FZN_CONTACT_DISOWN_START)
		*at = *place;
	if (sent < most) {
		if (fzn_contact_disown_get(store, hash, contact, *at, out))
			return 1;
		/* THE END, or a list grown shorter than where this talk began: the
		 * next from the first, and this one too if it has asked nothing. */
		began = *at == *place && *place;
		*place = 0;
		if (sent || !began)
			return 0;
		*at = 0;
		return fzn_contact_disown_get(store, hash, contact, 0, out);
	}
	*place = *at;
	return 0;
}

/* WHERE `group`/`id` IS KEPT among `contact`'s, and how many there are: 1 found, 0 not, -1
 * for pieces that will not read. */
static int disown_find(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t contact[FZN_PUBKEY_LEN],
                       const uint8_t group[FZN_PUBKEY_LEN], const uint8_t id[16], size_t *found, size_t *count)
{
	static FZN_PER_THREAD uint8_t bytes[DISOWN_PIECE * DISOWN_ENTRY_LEN];
	uint32_t k;
	int hit = 0;

	*count = 0;
	for (k = 0;; k++) {
		const long n = disown_piece(store, hash, contact, k, bytes);
		long i;

		if (n == -1)
			return hit;
		if (n < 0)
			return -1;
		for (i = 0; i < n && !hit; i++) {
			const uint8_t *e = bytes + (size_t)i * DISOWN_ENTRY_LEN;

			if (memcmp(e, group, FZN_PUBKEY_LEN) == 0 && memcmp(e + FZN_PUBKEY_LEN, id, 16u) == 0) {
				*found = *count + (size_t)i;
				hit = 1;
			}
		}
		*count += (size_t)n;
		if ((size_t)n < DISOWN_PIECE)
			return hit;
	}
}

int fzn_contact_disown_add(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t contact[FZN_PUBKEY_LEN],
                           const uint8_t *group, const uint8_t id[16], uint64_t at_ms)
{
	static FZN_PER_THREAD uint8_t bytes[DISOWN_PIECE * DISOWN_ENTRY_LEN];
	const uint8_t *g = group ? group : NO_GROUP;
	size_t found = 0, count = 0;
	long n;
	int r;

	if (!store || !store->load || !store->save || !contact || !id)
		return 0;
	r = disown_find(store, hash, contact, g, id, &found, &count);
	if (r != 0)
		return r == 1;
	if (count / DISOWN_PIECE > UINT32_MAX)
		return 0;
	n = count % DISOWN_PIECE ? disown_piece(store, hash, contact, (uint32_t)(count / DISOWN_PIECE), bytes) : 0;
	if (n < 0)
		return 0;
	memcpy(bytes + (size_t)n * DISOWN_ENTRY_LEN, g, FZN_PUBKEY_LEN);
	memcpy(bytes + (size_t)n * DISOWN_ENTRY_LEN + FZN_PUBKEY_LEN, id, 16u);
	fzn_put_be64(bytes + (size_t)n * DISOWN_ENTRY_LEN + FZN_PUBKEY_LEN + 16u, at_ms);
	return disown_piece_put(store, hash, contact, (uint32_t)(count / DISOWN_PIECE), bytes, (size_t)n + 1u);
}

int fzn_contact_disown_drop(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const uint8_t contact[FZN_PUBKEY_LEN],
                            const uint8_t *group, const uint8_t id[16])
{
	static FZN_PER_THREAD uint8_t bytes[DISOWN_PIECE * DISOWN_ENTRY_LEN], last[DISOWN_PIECE * DISOWN_ENTRY_LEN];
	const uint8_t *g = group ? group : NO_GROUP;
	size_t found = 0, count = 0;
	uint32_t hole_k, last_k;
	long hole_n, last_n;
	int r;

	if (!store || !store->load || !store->save || !contact || !id)
		return 0;
	r = disown_find(store, hash, contact, g, id, &found, &count);
	if (r <= 0)
		return r == 0;
	/* THE LAST ENTRY MOVES INTO THE HOLE, so the pieces stay whole from the first. */
	hole_k = (uint32_t)(found / DISOWN_PIECE);
	last_k = (uint32_t)((count - 1u) / DISOWN_PIECE);
	last_n = disown_piece(store, hash, contact, last_k, last);
	if (last_n <= 0)
		return 0;
	if (hole_k == last_k) {
		memmove(last + (found % DISOWN_PIECE) * DISOWN_ENTRY_LEN, last + (size_t)(last_n - 1) * DISOWN_ENTRY_LEN,
		        DISOWN_ENTRY_LEN);
		return disown_piece_put(store, hash, contact, last_k, last, (size_t)last_n - 1u);
	}
	hole_n = disown_piece(store, hash, contact, hole_k, bytes);
	if (hole_n <= 0)
		return 0;
	memcpy(bytes + (found % DISOWN_PIECE) * DISOWN_ENTRY_LEN, last + (size_t)(last_n - 1) * DISOWN_ENTRY_LEN, DISOWN_ENTRY_LEN);
	/* THE HOLE FILLED FIRST: cut off between the two, the moved entry is kept twice, and asked
	 * twice, rather than lost. */
	return disown_piece_put(store, hash, contact, hole_k, bytes, (size_t)hole_n)
	       && disown_piece_put(store, hash, contact, last_k, last, (size_t)last_n - 1u);
}

/* THE ALARM'S TABLE, one row. */
#define TOLD_ALARM_LEN (FZN_PUBKEY_LEN + 1u + 4u + 8u)

int fzn_contact_told_alarms_put(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, const fzn_contact_told_alarm_t *a,
                                size_t n)
{
	uint8_t row[FZN_PUBKEY_LEN], bytes[FZN_CONTACT_TOLD_ALARMS_MAX * TOLD_ALARM_LEN];
	size_t i, k = 0;

	if (!store || !store->save || (!a && n) || n > FZN_CONTACT_TOLD_ALARMS_MAX
	    || !line_row(hash, "fzn lines told alarms", NO_GROUP, 0u, NULL, 0u, row))
		return 0;
	for (i = 0; i < n; i++) {
		uint8_t *e;

		if (!a[i].at)
			continue;
		e = bytes + k++ * TOLD_ALARM_LEN;
		memcpy(e, a[i].key, FZN_PUBKEY_LEN);
		e[FZN_PUBKEY_LEN] = (uint8_t)(a[i].group != 0);
		fzn_put_be32(e + FZN_PUBKEY_LEN + 1u, a[i].lines > UINT32_MAX ? UINT32_MAX : (uint32_t)a[i].lines);
		fzn_put_be64(e + FZN_PUBKEY_LEN + 5u, a[i].at);
	}
	if (!k)
		return !store->remove || store->remove(store->ctx, FZN_PERSIST_LINE_FROM, row);
	return store->save(store->ctx, FZN_PERSIST_LINE_FROM, row, bytes, k * TOLD_ALARM_LEN);
}

int fzn_contact_told_alarms_get(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, fzn_contact_told_alarm_t *out,
                                size_t cap, size_t *n)
{
	uint8_t row[FZN_PUBKEY_LEN], bytes[FZN_CONTACT_TOLD_ALARMS_MAX * TOLD_ALARM_LEN];
	size_t len = 0, i;

	if (!store || !store->load || !out || !n || !line_row(hash, "fzn lines told alarms", NO_GROUP, 0u, NULL, 0u, row))
		return 0;
	*n = 0;
	if (!store->load(store->ctx, FZN_PERSIST_LINE_FROM, row, bytes, sizeof(bytes), &len))
		return 1;
	if (len % TOLD_ALARM_LEN || len / TOLD_ALARM_LEN > cap)
		return 0;
	for (i = 0; i < len / TOLD_ALARM_LEN; i++) {
		const uint8_t *e = bytes + i * TOLD_ALARM_LEN;

		if (e[FZN_PUBKEY_LEN] > 1u)
			return 0;
		memcpy(out[i].key, e, FZN_PUBKEY_LEN);
		out[i].group = e[FZN_PUBKEY_LEN];
		out[i].lines = fzn_get_be32(e + FZN_PUBKEY_LEN + 1u);
		out[i].at = fzn_get_be64(e + FZN_PUBKEY_LEN + 5u);
	}
	*n = len / TOLD_ALARM_LEN;
	return 1;
}
