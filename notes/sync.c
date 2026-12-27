/* See sync.h. */

#include "sync.h"
#include "../wire/generated/sync_wire.h"
#include "../wire/generated/sync_wire_build.h"
#include "../wire/generated/persist_wire.h"
#include "../wire/generated/persist_wire_build.h"

#include "../constant_time/constant_time.h"
#include "../wire/bytes.h"
#include "../node/scratch.h"

#include <stdlib.h>
#include <string.h>

const char *fzn_notes_sync_err_str(fzn_notes_sync_err_t err)
{
	switch (err) {
	case FZN_NOTES_SYNC_OK:
		return "ok";
	case FZN_NOTES_SYNC_MALFORMED:
		return "malformed";
	case FZN_NOTES_SYNC_NO_ANSWER:
		return "the peer did not answer";
	case FZN_NOTES_SYNC_SHAPE:
		return "the peer's answer does not parse";
	case FZN_NOTES_SYNC_STORE:
		return "this node's store refused";
	}
	return "unknown";
}

static int is_type(const uint8_t *b, size_t len, uint8_t type)
{
	return len >= FZN_NOTES_SYNC_HEAD_LEN && b[0] == FZN_CMD_NOTES && b[1] == type;
}

static int key_order(const void *a, const void *b)
{
	return memcmp(a, b, FZN_PUBKEY_LEN);
}

/* ---- the server ---------------------------------------------------------- */

/* WHERE `id` STANDS in `scope`, or its count. */
static size_t scope_at(const fzn_notes_sync_scope_t *scope, const uint8_t *id)
{
	size_t low = 0, high = scope->count, i;

	if (!scope->sorted) {
		for (i = 0; i < scope->count; i++)
			if (memcmp(scope->ids[i], id, FZN_TREE_ID_LEN) == 0)
				return i;
		return scope->count;
	}
	while (low < high) {
		size_t mid = low + (high - low) / 2u;

		if (memcmp(scope->ids[mid], id, FZN_TREE_ID_LEN) < 0)
			low = mid + 1u;
		else
			high = mid;
	}
	return low < scope->count && memcmp(scope->ids[low], id, FZN_TREE_ID_LEN) == 0 ? low
	                                                                               : scope->count;
}

static int in_scope(const fzn_notes_sync_scope_t *scope, const uint8_t *id)
{
	return !scope || scope_at(scope, id) < scope->count;
}

/* `rec` within `scope`: its note in it, and the record no older than the
 * note's floor where the scope has one -- a group share that does not
 * catch up a later member, sec 655. */
int fzn_notes_sync_scope_admits(const fzn_notes_sync_scope_t *scope, fzn_record_t rec)
{
	const uint8_t *id = fzn_record_subject(rec);
	size_t i;

	if (!scope)
		return 1;
	i = scope_at(scope, id);
	if (i == scope->count)
		return 0;
	return !scope->floor_ms || fzn_record_issued_ms(rec) >= scope->floor_ms[i];
}

/* What this store offers: its claims, IN KEY ORDER so a page means the same
 * thing on every call, without a note pending purge, and within `scope`. */
/* A CALLER'S TABLES, grown to the notes there are (sec 1826). */
struct offer_room {
	uint8_t (*keys)[FZN_PUBKEY_LEN];
	uint64_t *seqs;
	size_t keys_cap, seqs_cap;
};

static int room_for(void **table, size_t *cap, size_t need, size_t size);

static size_t offered(const fzn_notes_store_t *store, const fzn_notes_sync_scope_t *scope, struct offer_room *r)
{
	static uint8_t record[FZN_RECORD_MAX_LEN];
	uint8_t (*keys)[FZN_PUBKEY_LEN];
	uint64_t *seqs;
	size_t count = 0, i, n = 0;

	if (fzn_notes_claims_all(store, &r->keys, &r->keys_cap, &count) != FZN_NOTES_OK
	    || !room_for((void **)&r->seqs, &r->seqs_cap, count ? count : 1u, sizeof(*r->seqs)))
		return 0;
	keys = r->keys;
	seqs = r->seqs;
	qsort(keys, count, FZN_PUBKEY_LEN, key_order);
	for (i = 0; i < count; i++) {
		fzn_record_t rec;
		size_t len = 0;

		if (fzn_notes_get_key(store, keys[i], record, sizeof(record), &len) != FZN_NOTES_OK
		    || fzn_record_open(record, len, &rec) != FZN_RECORD_OK
		    || (fzn_notes_purge_pending(store, fzn_record_subject(rec)) && !fzn_notes_record_trashed(rec))
		    || !fzn_notes_sync_scope_admits(scope, rec))
			continue;
		if (n != i)
			memcpy(keys[n], keys[i], FZN_PUBKEY_LEN);
		seqs[n++] = fzn_record_seq(rec);
	}
	return n;
}

/* ROOM FOR `need` of `size` bytes in `*table`, grown by doubling. What no memory
 * leaves out is asked for at the next round. */
static int room_for(void **table, size_t *cap, size_t need, size_t size)
{
	size_t grown = *cap ? *cap : 64u;
	void *at;

	if (need <= *cap)
		return 1;
	while (grown < need)
		grown *= 2u;
	at = realloc(*table, grown * size);
	if (!at)
		return 0;
	*table = at;
	*cap = grown;
	return 1;
}

static size_t answer_index(const fzn_notes_store_t *store, const fzn_notes_sync_scope_t *scope,
                           const uint8_t *request, size_t request_len, uint8_t *reply,
                           size_t cap)
{
	static struct offer_room room; /* grown to the notes there are (sec 1826) */
	size_t total, from, n = 0, i, len;
	situ_msg_t m, out;
	situ_view_t q, v, e;

	/* THE QUERY READ AS THE SCHEMA SAYS, sec 1392. */
	if (request_len != FZN_NOTES_SYNC_INDEX_QUERY_LEN || cap < FZN_NOTES_SYNC_INDEX_HEAD_LEN)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_sync_wire_fzn_notes_sync_index_query_view(&m, 0u, &q) != SITU_OK
	    || fzn_sync_wire_fzn_notes_sync_index_query_validate(q) != SITU_OK)
		return 0;
	from = fzn_sync_wire_fzn_notes_sync_index_query_from_get(q);
	total = offered(store, scope, &room);
	if (from > total)
		from = total;
	/* THE PAGE WRITTEN THROUGH ITS VIEW, sec 1392: as many claims as
	 * fit, counted first, then each through `claims_at`. */
	n = total - from;
	if (n > (cap - FZN_NOTES_SYNC_INDEX_HEAD_LEN) / FZN_NOTES_SYNC_CLAIM_LEN)
		n = (cap - FZN_NOTES_SYNC_INDEX_HEAD_LEN) / FZN_NOTES_SYNC_CLAIM_LEN;
	if (n > 0xffffu)
		n = 0xffffu;
	len = FZN_NOTES_SYNC_INDEX_HEAD_LEN + (n * FZN_NOTES_SYNC_CLAIM_LEN);
	memset(reply, 0, len);
	situ_msg_init(&out, reply, (uint32_t)len);
	if (fzn_sync_wire_fzn_notes_sync_index_view(&out, 0u, (uint32_t)len, &v) != SITU_OK)
		return 0;
	fzn_sync_wire_fzn_notes_sync_index_version_set(v, FZN_CMD_NOTES);
	fzn_sync_wire_fzn_notes_sync_index_type_set(v, FZN_SYNC_WIRE_FZN_NOTES_SYNC_TYPE_INDEX);
	fzn_sync_wire_fzn_notes_sync_index_total_set(v, (uint32_t)total);
	fzn_sync_wire_fzn_notes_sync_index_from_set(v, (uint32_t)from);
	fzn_sync_wire_fzn_notes_sync_index_count_set(&out, v, (uint16_t)n);
	for (i = 0; i < n; i++) {
		if (fzn_sync_wire_fzn_notes_sync_index_claims_at(v, (uint32_t)i, &e) != SITU_OK)
			return 0;
		memcpy(fzn_sync_wire_fzn_notes_sync_claim_key_ptr(e), room.keys[from + i], FZN_PUBKEY_LEN);
		fzn_sync_wire_fzn_notes_sync_claim_seq_set(e, room.seqs[from + i]);
	}
	return len;
}

static size_t answer_records(const fzn_notes_store_t *store,
                             const fzn_notes_sync_scope_t *scope, const uint8_t *request,
                             size_t request_len, uint8_t *reply, size_t cap)
{
	static uint8_t record[FZN_RECORD_MAX_LEN];
	size_t asked, i, used = FZN_NOTES_SYNC_LIST_HEAD_LEN, n = 0;
	situ_msg_t m, out;
	situ_view_t q, v, e;
	uint32_t need = 0;
	const uint8_t *keys;

	/* THE QUERY READ AS THE SCHEMA SAYS, sec 1392: 1 to 16 keys and
	 * EXACTLY THEM. */
	if (request_len < FZN_NOTES_SYNC_LIST_HEAD_LEN || cap < FZN_NOTES_SYNC_LIST_HEAD_LEN
	    || request_len > UINT32_MAX
	    || fzn_sync_wire_fzn_notes_sync_records_query_required(request, (uint32_t)request_len, &need) != SITU_OK
	    || need != request_len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_sync_wire_fzn_notes_sync_records_query_view(&m, 0u, (uint32_t)request_len, &q) != SITU_OK
	    || fzn_sync_wire_fzn_notes_sync_records_query_validate(q) != SITU_OK
	    || fzn_sync_wire_fzn_notes_sync_records_query_keys_at(q, 0u, &e) != SITU_OK)
		return 0;
	asked = fzn_sync_wire_fzn_notes_sync_records_query_count_get(q);
	keys = situ_base(e);
	for (i = 0; i < asked; i++) {
		const uint8_t *key = keys + (i * FZN_PUBKEY_LEN);
		fzn_record_t rec;
		size_t len = 0;

		/* Absent, damaged and pending purge are all left out: a peer
		 * asking for them gets the rest. A pending note's trash is
		 * given, so the peer sees what it was written over (sec 2023). */
		if (fzn_notes_get_key(store, key, record, sizeof(record), &len) != FZN_NOTES_OK
		    || fzn_record_open(record, len, &rec) != FZN_RECORD_OK
		    || (fzn_notes_purge_pending(store, fzn_record_subject(rec)) && !fzn_notes_record_trashed(rec))
		    || !fzn_notes_sync_scope_admits(scope, rec))
			continue;
		if (cap - used < 2u + len)
			break;
		fzn_put_be16(reply + used, (uint16_t)len);
		memcpy(reply + used + 2u, record, len);
		used += 2u + len;
		n++;
	}
	/* THE HEAD WRITTEN THROUGH ITS VIEW, sec 1392, the records already in
	 * their places. */
	situ_msg_init(&out, reply, (uint32_t)used);
	if (fzn_sync_wire_fzn_notes_sync_records_view(&out, 0u, (uint32_t)used, &v) != SITU_OK)
		return 0;
	fzn_sync_wire_fzn_notes_sync_records_version_set(v, FZN_CMD_NOTES);
	fzn_sync_wire_fzn_notes_sync_records_type_set(v, FZN_SYNC_WIRE_FZN_NOTES_SYNC_TYPE_RECORDS);
	fzn_sync_wire_fzn_notes_sync_records_count_set(&out, v, (uint8_t)n);
	return used;
}

static int admits(fzn_notes_policy_t policy, const uint8_t *key)
{
	size_t i;
	int found = 0;

	if (!policy.spelled || !key)
		return 0;
	for (i = 0; i < policy.admitted_count; i++)
		found |= fzn_ct_memeq(policy.admitted[i].key, key, FZN_PUBKEY_LEN);
	return found;
}

/* ---- stage two's messages through situ's code, sec 1393 ----------------- */

/* A PURGE, or its ack, built: `erased` < 0 for a purge. */
static size_t purge_build(uint8_t *out, const uint8_t id[FZN_TREE_ID_LEN], int erased)
{
	uint32_t wrote = 0;

	if (erased < 0)
		return fzn_sync_wire_fzn_notes_sync_purge_build(out, FZN_NOTES_SYNC_PURGE_LEN, FZN_CMD_NOTES,
		                                                FZN_SYNC_WIRE_FZN_NOTES_SYNC_TYPE_PURGE, id, &wrote)
		                       == SITU_OK
		               ? wrote
		               : 0u;
	return fzn_sync_wire_fzn_notes_sync_purge_ack_build(out, FZN_NOTES_SYNC_PURGE_ACK_LEN, FZN_CMD_NOTES,
	                                                    FZN_SYNC_WIRE_FZN_NOTES_SYNC_TYPE_PURGE_ACK, id, (uint8_t)erased,
	                                                    &wrote)
	                       == SITU_OK
	               ? wrote
	               : 0u;
}

/* A PURGE ACK READ AS THE SCHEMA SAYS -- `erased` 0 or 1 -- of note `id`
 * where one is named: 1 with `*erased`. */
static int ack_read(const uint8_t *b, size_t len, const uint8_t *id, uint8_t *erased)
{
	situ_msg_t m;
	situ_view_t v;

	if (!is_type(b, len, FZN_NOTES_SYNC_PURGE_ACK) || len != FZN_NOTES_SYNC_PURGE_ACK_LEN)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)b, (uint32_t)len);
	if (fzn_sync_wire_fzn_notes_sync_purge_ack_view(&m, 0u, &v) != SITU_OK
	    || fzn_sync_wire_fzn_notes_sync_purge_ack_validate(v) != SITU_OK
	    || (id && memcmp(fzn_sync_wire_fzn_notes_sync_purge_ack_id_ptr(v), id, FZN_TREE_ID_LEN) != 0))
		return 0;
	*erased = fzn_sync_wire_fzn_notes_sync_purge_ack_erased_get(v);
	return 1;
}

/* A LIST OF NOTE IDS -- purges or lacks -- read whole as the schema says:
 * at most 16, EXACTLY THEM. 1 with `*ids` the first, `*count` of them. */
static int ids_read(const uint8_t *b, size_t len, uint8_t type, const uint8_t **ids, size_t *count)
{
	situ_msg_t m;
	situ_view_t v, e;
	uint32_t need = 0;
	situ_err_t ok;

	if (!is_type(b, len, type) || len < FZN_NOTES_SYNC_LIST_HEAD_LEN || len > UINT32_MAX)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)b, (uint32_t)len);
	if (type == FZN_NOTES_SYNC_PURGES) {
		ok = fzn_sync_wire_fzn_notes_sync_purges_required(b, (uint32_t)len, &need);
		ok = ok == SITU_OK && need == len ? fzn_sync_wire_fzn_notes_sync_purges_view(&m, 0u, (uint32_t)len, &v)
		                                  : SITU_ERR_BOUNDS;
		ok = ok == SITU_OK ? fzn_sync_wire_fzn_notes_sync_purges_validate(v) : ok;
		if (ok != SITU_OK)
			return 0;
		*count = fzn_sync_wire_fzn_notes_sync_purges_count_get(v);
		ok = *count ? fzn_sync_wire_fzn_notes_sync_purges_ids_at(v, 0u, &e) : SITU_OK;
	} else {
		ok = fzn_sync_wire_fzn_notes_sync_lacks_required(b, (uint32_t)len, &need);
		ok = ok == SITU_OK && need == len ? fzn_sync_wire_fzn_notes_sync_lacks_view(&m, 0u, (uint32_t)len, &v)
		                                  : SITU_ERR_BOUNDS;
		ok = ok == SITU_OK ? fzn_sync_wire_fzn_notes_sync_lacks_validate(v) : ok;
		if (ok != SITU_OK)
			return 0;
		*count = fzn_sync_wire_fzn_notes_sync_lacks_count_get(v);
		ok = *count ? fzn_sync_wire_fzn_notes_sync_lacks_ids_at(v, 0u, &e) : SITU_OK;
	}
	if (ok != SITU_OK)
		return 0;
	*ids = *count ? situ_base(e) : NULL;
	return 1;
}

static size_t answer_purge(const fzn_notes_store_t *store, fzn_notes_policy_t policy,
                           const uint8_t *sender, const uint8_t *request, size_t request_len,
                           uint8_t *reply, size_t cap)
{
	uint8_t answer = FZN_NOTES_SYNC_NOT_ERASED;
	situ_msg_t m;
	situ_view_t v;
	const uint8_t *id;

	/* READ AS THE SCHEMA SAYS, sec 1393. */
	if (request_len != FZN_NOTES_SYNC_PURGE_LEN || cap < FZN_NOTES_SYNC_PURGE_ACK_LEN)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_sync_wire_fzn_notes_sync_purge_view(&m, 0u, &v) != SITU_OK
	    || fzn_sync_wire_fzn_notes_sync_purge_validate(v) != SITU_OK)
		return 0;
	id = fzn_sync_wire_fzn_notes_sync_purge_id_ptr(v);
	/* ERASED ONLY FOR A WRITER THIS NODE ADMITS, and only when it really
	 * is gone: a store that cannot remove must not say erased. NOT A
	 * CHANGE THE EMPTYING NEVER SAW, sec 2023: that is sent to the asker,
	 * which withdraws the purge on filing it. */
	if (admits(policy, sender) && !fzn_notes_purge_outlived(store, id)
	    && fzn_notes_erase_note(store, id, NULL) == FZN_NOTES_OK)
		answer = FZN_NOTES_SYNC_ERASED;
	return purge_build(reply, id, answer);
}

/* ---- partners ------------------------------------------------------------- */

#define PARTNER_BODY 8u
#define PARTNER_BLOB ((size_t)FZN_PERSIST_HEAD_LEN + PARTNER_BODY)

/* A node pulled notes from this one at `now_ms`. Best effort: a partner not
 * recorded is asked about by no purge, which costs convergence, not safety. */
static void partner_seen(const fzn_notes_store_t *store, const uint8_t *key, uint64_t now_ms)
{
	uint8_t blob[PARTNER_BLOB];
	uint32_t wrote = 0;

	/* THE BODY BUILT BY THE GENERATED BUILDER, sec 1398. */
	if (fzn_persist_head_write(blob, sizeof(blob), PARTNER_BODY, FZN_PERSIST_BLOB_NOTE_PARTNER)
	            != FZN_PERSIST_OK
	    || fzn_persist_wire_fzn_persist_note_partner_body_build(blob + FZN_PERSIST_HEAD_LEN, PARTNER_BODY, now_ms, &wrote) != SITU_OK)
		return;
	(void)store->ops->save(store->ops->ctx, FZN_PERSIST_NOTE_PARTNER, key, blob, sizeof(blob));
}

fzn_notes_err_t fzn_notes_partners(const fzn_notes_store_t *store,
                                   uint8_t (*keys)[FZN_PUBKEY_LEN], size_t cap, size_t *count)
{
	if (!store || !store->ops || !keys || !count)
		return FZN_NOTES_ERR_MALFORMED;
	*count = 0;
	if (!store->ops->list
	    || !store->ops->list(store->ops->ctx, FZN_PERSIST_NOTE_PARTNER, (uint8_t *)keys, cap,
	                         count))
		return FZN_NOTES_ERR_BACKEND;
	return FZN_NOTES_OK;
}

struct partners_taking {
	uint8_t (**keys)[FZN_PUBKEY_LEN];
	size_t *room, *count;
	int short_of_memory;
};

static int partner_take(void *arg, const uint8_t subject[FZN_PUBKEY_LEN])
{
	struct partners_taking *t = arg;

	if (*t->count == *t->room) {
		const size_t room = *t->room ? *t->room * 2u : 64u;
		void *more = room <= SIZE_MAX / FZN_PUBKEY_LEN ? realloc(*t->keys, room * FZN_PUBKEY_LEN) : NULL;

		if (!more) {
			t->short_of_memory = 1;
			return 0;
		}
		*t->keys = more;
		*t->room = room;
	}
	memcpy((*t->keys)[(*t->count)++], subject, FZN_PUBKEY_LEN);
	return 1;
}

fzn_notes_err_t fzn_notes_partners_all(const fzn_notes_store_t *store,
                                       uint8_t (**keys)[FZN_PUBKEY_LEN], size_t *room,
                                       size_t *count)
{
	struct partners_taking t;

	if (!store || !store->ops || !keys || !room || !count)
		return FZN_NOTES_ERR_MALFORMED;
	*count = 0;
	t.keys = keys;
	t.room = room;
	t.count = count;
	t.short_of_memory = 0;
	if (!fzn_persist_each(store->ops, FZN_PERSIST_NOTE_PARTNER, partner_take, &t)
	    || t.short_of_memory) {
		*count = 0;
		return FZN_NOTES_ERR_BACKEND;
	}
	return FZN_NOTES_OK;
}

fzn_notes_err_t fzn_notes_partner_seen_at(const fzn_notes_store_t *store,
                                          const uint8_t key[FZN_PUBKEY_LEN], uint64_t *ms)
{
	uint8_t blob[PARTNER_BLOB];
	size_t len = 0;
	situ_msg_t m;
	situ_view_t b;

	if (!store || !store->ops || !key || !ms)
		return FZN_NOTES_ERR_MALFORMED;
	if (!store->ops->load(store->ops->ctx, FZN_PERSIST_NOTE_PARTNER, key, blob, sizeof(blob),
	                      &len))
		return FZN_NOTES_ERR_ABSENT;
	situ_msg_init(&m, blob, (uint32_t)len);
	if (fzn_persist_head_check(blob, len, PARTNER_BODY, FZN_PERSIST_BLOB_NOTE_PARTNER)
	            != FZN_PERSIST_OK
	    || fzn_persist_wire_fzn_persist_note_partner_body_view(&m, FZN_PERSIST_HEAD_LEN, &b) != SITU_OK)
		return FZN_NOTES_ERR_SHAPE;
	*ms = fzn_persist_wire_fzn_persist_note_partner_body_last_pull_get(b);
	return FZN_NOTES_OK;
}

fzn_notes_err_t fzn_notes_partner_seen_clamped(const fzn_notes_store_t *store,
                                               const uint8_t key[FZN_PUBKEY_LEN],
                                               uint64_t now_ms, uint64_t *ms)
{
	fzn_notes_err_t err = fzn_notes_partner_seen_at(store, key, ms);

	if (err != FZN_NOTES_OK)
		return err;
	if (*ms > now_ms) {
		partner_seen(store, key, now_ms);
		*ms = now_ms;
	}
	return FZN_NOTES_OK;
}

/* PURGES_QUERY: this store's purges that pin `sender` and it has not
 * answered. */
static size_t answer_purges(const fzn_notes_store_t *store, const uint8_t *sender,
                            uint8_t *reply, size_t cap)
{
	static uint8_t ids[FZN_NOTES_PURGE_MAX][FZN_TREE_ID_LEN];
	uint8_t pins[FZN_NOTES_SYNC_PURGES_MAX][FZN_TREE_ID_LEN];
	size_t count = 0, i, n = 0;
	uint32_t wrote = 0;

	if (cap < FZN_NOTES_SYNC_LIST_HEAD_LEN)
		return 0;
	if (sender && fzn_notes_purge_list(store, ids, FZN_NOTES_PURGE_MAX, &count) == FZN_NOTES_OK)
		for (i = 0; i < count && n < FZN_NOTES_SYNC_PURGES_MAX; i++) {
			/* FROM THE FEW PIECES ITS KEY COULD BE IN, sec 2088: a
			 * purge of a thousand hosts is not read whole for each. */
			if (!fzn_notes_purge_pins(store, ids[i], sender)
			    || cap - FZN_NOTES_SYNC_LIST_HEAD_LEN < (n + 1u) * FZN_TREE_ID_LEN)
				continue;
			memcpy(pins[n], ids[i], FZN_TREE_ID_LEN);
			n++;
		}
	/* BUILT BY THE GENERATED BUILDER, sec 1393. */
	if (fzn_sync_wire_fzn_notes_sync_purges_build(reply, (uint32_t)cap, FZN_CMD_NOTES,
	                                              FZN_SYNC_WIRE_FZN_NOTES_SYNC_TYPE_PURGES, (const uint8_t *)pins,
	                                              (uint32_t)(n * FZN_TREE_ID_LEN), &wrote)
	    != SITU_OK)
		return 0;
	return wrote;
}

/* PURGE_ACK as a request: `sender` erased a note this store is purging.
 * Recorded only when the purge pins `sender`; the purge finishes here once
 * every pinned host has answered. Echoed, with ERASED when recorded. */
static size_t answer_ack(const fzn_notes_store_t *store, const uint8_t *sender,
                         const uint8_t *request, size_t request_len, uint8_t *reply, size_t cap)
{
	uint8_t recorded = FZN_NOTES_SYNC_NOT_ERASED, erased = 0;
	int complete = 0;
	const uint8_t *id = request + 2;

	/* READ AS THE SCHEMA SAYS, sec 1393: `erased` 0 or 1. */
	if (cap < FZN_NOTES_SYNC_PURGE_ACK_LEN || !ack_read(request, request_len, NULL, &erased))
		return 0;
	if (sender && erased == FZN_NOTES_SYNC_ERASED
	    && fzn_notes_purge_answer(store, id, sender, &complete) == FZN_NOTES_OK) {
		recorded = FZN_NOTES_SYNC_ERASED;
		if (complete)
			(void)fzn_notes_purge_finish(store, id);
	}
	return purge_build(reply, id, recorded);
}

/* ---- wrap keys, sec 520 ---------------------------------------------------- */

/* The notes this store indexes, each once: every claim's subject. */
static int id_order(const void *a, const void *b)
{
	return memcmp(a, b, FZN_TREE_ID_LEN);
}

/* THE NOTE IDS HELD, each once, into the caller's table `*ids` grown to them
 * (sec 1826): no notes, a row. */
static size_t held_ids(const fzn_notes_store_t *store, uint8_t (**ids_room)[FZN_TREE_ID_LEN], size_t *ids_cap)
{
	/* GROWN TO THE NOTES THERE ARE (sec 1826). */
	static uint8_t (*keys)[FZN_PUBKEY_LEN];
	static size_t keys_room;
	static uint8_t record[FZN_RECORD_MAX_LEN];
	uint8_t (*ids)[FZN_TREE_ID_LEN];
	size_t count = 0, i, j = 0, n = 0;

	if (fzn_notes_claims_all(store, &keys, &keys_room, &count) != FZN_NOTES_OK
	    || !room_for((void **)ids_room, ids_cap, count ? count : 1u, FZN_TREE_ID_LEN))
		return 0;
	fzn_scratch_used((void **)ids_room, ids_cap); /* scratch, sec 1828 */
	ids = *ids_room;
	for (i = 0; i < count; i++) {
		fzn_record_t rec;
		size_t len = 0;

		if (fzn_notes_get_key(store, keys[i], record, sizeof(record), &len) != FZN_NOTES_OK
		    || fzn_record_open(record, len, &rec) != FZN_RECORD_OK)
			continue;
		memcpy(ids[n++], fzn_record_subject(rec), FZN_TREE_ID_LEN);
	}
	/* EACH ONCE, as two writers' claims on a note name it twice. */
	if (n > 1u)
		qsort(ids, n, FZN_TREE_ID_LEN, id_order);
	for (i = 0; i < n; i++)
		if (!i || memcmp(ids[i], ids[j - 1u], FZN_TREE_ID_LEN) != 0) {
			if (i != j)
				memcpy(ids[j], ids[i], FZN_TREE_ID_LEN);
			j++;
		}
	return j;
}

static int listed(const uint8_t (*ids)[FZN_TREE_ID_LEN], size_t n, const uint8_t *id)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (memcmp(ids[i], id, FZN_TREE_ID_LEN) == 0)
			return 1;
	return 0;
}

/* WRAPS: the keys held for the notes asked about, within `scope`. */
static size_t answer_wraps(const fzn_notes_store_t *store, const fzn_notes_sync_scope_t *scope,
                           const uint8_t *request, size_t request_len, uint8_t *reply,
                           size_t cap)
{
	size_t count, i, at = FZN_NOTES_SYNC_LIST_HEAD_LEN, n = 0;
	situ_msg_t m;
	situ_view_t v, e;
	uint32_t need = 0;
	const uint8_t *asked = NULL;

	/* READ AS THE SCHEMA SAYS, sec 1393: at most 16 ids, EXACTLY THEM. */
	if (request_len < FZN_NOTES_SYNC_LIST_HEAD_LEN || request_len > UINT32_MAX
	    || fzn_sync_wire_fzn_notes_sync_wraps_query_required(request, (uint32_t)request_len, &need) != SITU_OK
	    || need != request_len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_sync_wire_fzn_notes_sync_wraps_query_view(&m, 0u, (uint32_t)request_len, &v) != SITU_OK
	    || fzn_sync_wire_fzn_notes_sync_wraps_query_validate(v) != SITU_OK)
		return 0;
	count = fzn_sync_wire_fzn_notes_sync_wraps_query_count_get(v);
	if (count && fzn_sync_wire_fzn_notes_sync_wraps_query_ids_at(v, 0u, &e) == SITU_OK)
		asked = situ_base(e);
	if ((count && !asked) || count > FZN_NOTES_SYNC_WRAPS_MAX
	    || cap < FZN_NOTES_SYNC_LIST_HEAD_LEN + (count * FZN_NOTES_SYNC_WRAP_ENTRY_LEN))
		return 0;
	for (i = 0; i < count; i++) {
		const uint8_t *id = asked + (i * FZN_TREE_ID_LEN);

		if (!in_scope(scope, id) || fzn_notes_purged(store, id)
		    || fzn_notes_wrap_get(store, id, reply + at + FZN_TREE_ID_LEN) != FZN_NOTES_OK)
			continue;
		memcpy(reply + at, id, FZN_TREE_ID_LEN);
		at += FZN_NOTES_SYNC_WRAP_ENTRY_LEN;
		n++;
	}
	/* THE HEAD WRITTEN THROUGH ITS VIEW, sec 1393, the keys in place. */
	situ_msg_init(&m, reply, (uint32_t)at);
	if (fzn_sync_wire_fzn_notes_sync_wraps_view(&m, 0u, (uint32_t)at, &v) != SITU_OK)
		return 0;
	fzn_sync_wire_fzn_notes_sync_wraps_version_set(v, FZN_CMD_NOTES);
	fzn_sync_wire_fzn_notes_sync_wraps_type_set(v, FZN_SYNC_WIRE_FZN_NOTES_SYNC_TYPE_WRAPS);
	fzn_sync_wire_fzn_notes_sync_wraps_count_set(&m, v, (uint8_t)n);
	return at;
}

/* LACKS: the notes this store indexes with no key, the first that fit. */
static size_t answer_lacks(const fzn_notes_store_t *store, size_t request_len, uint8_t *reply,
                           size_t cap)
{
	/* GROWN TO THE NOTES THERE ARE (sec 1826). */
	static uint8_t (*ids)[FZN_TREE_ID_LEN];
	static size_t ids_cap;
	uint8_t key[FZN_NOTE_WRAP_KEY_LEN], lacks[FZN_NOTES_SYNC_WRAPS_MAX][FZN_TREE_ID_LEN];
	size_t held, i, n = 0;
	uint32_t wrote = 0;

	if (request_len != FZN_NOTES_SYNC_HEAD_LEN
	    || cap < FZN_NOTES_SYNC_LIST_HEAD_LEN + (FZN_NOTES_SYNC_WRAPS_MAX * FZN_TREE_ID_LEN))
		return 0;
	held = held_ids(store, &ids, &ids_cap);
	for (i = 0; i < held && n < FZN_NOTES_SYNC_WRAPS_MAX; i++) {
		if (fzn_notes_purged(store, ids[i])
		    || fzn_notes_wrap_get(store, ids[i], key) != FZN_NOTES_ERR_ABSENT)
			continue;
		memcpy(lacks[n], ids[i], FZN_TREE_ID_LEN);
		n++;
	}
	memset(key, 0, sizeof(key));
	/* BUILT BY THE GENERATED BUILDER, sec 1393. */
	if (fzn_sync_wire_fzn_notes_sync_lacks_build(reply, (uint32_t)cap, FZN_CMD_NOTES, FZN_SYNC_WIRE_FZN_NOTES_SYNC_TYPE_LACKS,
	                                             (const uint8_t *)lacks, (uint32_t)(n * FZN_TREE_ID_LEN), &wrote)
	    != SITU_OK)
		return 0;
	return wrote;
}

/* Take `count` entries of `bytes` for the notes this store indexes. */
static size_t take_wraps(const fzn_notes_store_t *store, const uint8_t *bytes, size_t count,
                         size_t *refused)
{
	/* GROWN TO THE NOTES THERE ARE (sec 1826). */
	static uint8_t (*ids)[FZN_TREE_ID_LEN];
	static size_t ids_cap;
	size_t held, i, taken = 0;

	held = held_ids(store, &ids, &ids_cap);

	for (i = 0; i < count; i++) {
		const uint8_t *e = bytes + (i * FZN_NOTES_SYNC_WRAP_ENTRY_LEN);

		if (listed((const uint8_t (*)[FZN_TREE_ID_LEN])ids, held, e)
		    && fzn_notes_wrap_put(store, e, e + FZN_TREE_ID_LEN) == FZN_NOTES_OK)
			taken++;
		else if (refused)
			(*refused)++;
	}
	return taken;
}

/* GIVE, from an admitted member: taken for the notes indexed here. */
static size_t answer_give(const fzn_notes_store_t *store, const uint8_t *request,
                          size_t request_len, uint8_t *reply, size_t cap)
{
	size_t count;
	situ_msg_t m;
	situ_view_t v, e;
	uint32_t need = 0, wrote = 0;
	const uint8_t *keys = NULL;

	/* READ AS THE SCHEMA SAYS, sec 1393: at most 16 keys, EXACTLY THEM. */
	if (request_len < FZN_NOTES_SYNC_LIST_HEAD_LEN || cap < FZN_NOTES_SYNC_LIST_HEAD_LEN
	    || request_len > UINT32_MAX
	    || fzn_sync_wire_fzn_notes_sync_give_required(request, (uint32_t)request_len, &need) != SITU_OK
	    || need != request_len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_sync_wire_fzn_notes_sync_give_view(&m, 0u, (uint32_t)request_len, &v) != SITU_OK
	    || fzn_sync_wire_fzn_notes_sync_give_validate(v) != SITU_OK)
		return 0;
	count = fzn_sync_wire_fzn_notes_sync_give_count_get(v);
	if (count && fzn_sync_wire_fzn_notes_sync_give_keys_at(v, 0u, &e) == SITU_OK)
		keys = situ_base(e);
	if (count && !keys)
		return 0;
	if (fzn_sync_wire_fzn_notes_sync_given_build(reply, FZN_NOTES_SYNC_LIST_HEAD_LEN, FZN_CMD_NOTES,
	                                             FZN_SYNC_WIRE_FZN_NOTES_SYNC_TYPE_GIVEN,
	                                             (uint8_t)take_wraps(store, keys, count, NULL), &wrote)
	    != SITU_OK)
		return 0;
	return FZN_NOTES_SYNC_LIST_HEAD_LEN;
}

size_t fzn_notes_sync_answer(const fzn_notes_store_t *store, fzn_notes_policy_t policy,
                             const uint8_t *sender, uint64_t now_ms, const uint8_t *request,
                             size_t request_len, uint8_t *reply, size_t reply_cap)
{
	if (!store || !request || !reply)
		return 0;
	if (is_type(request, request_len, FZN_NOTES_SYNC_PURGE))
		return answer_purge(store, policy, sender, request, request_len, reply, reply_cap);
	if (is_type(request, request_len, FZN_NOTES_SYNC_PURGE_ACK))
		return answer_ack(store, admits(policy, sender) ? sender : NULL, request,
		                  request_len, reply, reply_cap);
	if (is_type(request, request_len, FZN_NOTES_SYNC_PURGES_QUERY)
	    && request_len == FZN_NOTES_SYNC_PURGES_QUERY_LEN) {
		/* A NODE THIS ONE ADMITS, ASKING FOR ITS PURGES, HOLDS COPIES: a
		 * partner. Every member asks this each round since sec 519, when
		 * members stopped asking for the index. */
		if (admits(policy, sender))
			partner_seen(store, sender, now_ms);
		return answer_purges(store, admits(policy, sender) ? sender : NULL, reply,
		                     reply_cap);
	}
	/* WRAP KEYS, sec 520: a member's, both ways. A sender this node does
	 * not admit is answered nothing. */
	if (is_type(request, request_len, FZN_NOTES_SYNC_WRAPS_QUERY))
		return admits(policy, sender)
		               ? answer_wraps(store, NULL, request, request_len, reply, reply_cap)
		               : 0;
	if (is_type(request, request_len, FZN_NOTES_SYNC_LACKS_QUERY))
		return admits(policy, sender) ? answer_lacks(store, request_len, reply, reply_cap) : 0;
	if (is_type(request, request_len, FZN_NOTES_SYNC_GIVE))
		return admits(policy, sender) ? answer_give(store, request, request_len, reply, reply_cap)
		                              : 0;
	if (is_type(request, request_len, FZN_NOTES_SYNC_INDEX_QUERY)) {
		/* A NODE THIS ONE ADMITS, PULLING, HOLDS COPIES: a partner. */
		if (admits(policy, sender))
			partner_seen(store, sender, now_ms);
		return answer_index(store, NULL, request, request_len, reply, reply_cap);
	}
	if (is_type(request, request_len, FZN_NOTES_SYNC_RECORDS_QUERY))
		return answer_records(store, NULL, request, request_len, reply, reply_cap);
	return 0;
}

/* The distinct writers of what `scope` reaches, sorted, a page of them from
 * the query's `from`: as many as fit `cap`, sec 2088. */
static size_t answer_writers(const fzn_notes_store_t *store, const fzn_notes_sync_scope_t *scope,
                             const uint8_t *request, size_t request_len, uint8_t *reply,
                             size_t cap)
{
	static struct offer_room room; /* grown to the notes there are (sec 1826) */
	/* GROWN TO THE WRITERS THERE ARE, sec 2088: one a claim at most. */
	static uint8_t (*writers)[FZN_PUBKEY_LEN];
	static size_t writers_room;
	static uint8_t record[FZN_RECORD_MAX_LEN];
	size_t total, from, page, i, n = 0;
	situ_msg_t m;
	situ_view_t q;
	uint32_t wrote = 0;

	/* THE QUERY READ AS THE SCHEMA SAYS, sec 1392. */
	if (request_len != FZN_NOTES_SYNC_WRITERS_QUERY_LEN || cap < FZN_NOTES_SYNC_WRITERS_HEAD_LEN
	    || cap > UINT32_MAX)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_sync_wire_fzn_notes_sync_writers_query_view(&m, 0u, &q) != SITU_OK
	    || fzn_sync_wire_fzn_notes_sync_writers_query_validate(q) != SITU_OK)
		return 0;
	from = fzn_sync_wire_fzn_notes_sync_writers_query_from_get(q);
	total = offered(store, scope, &room);
	if (total > writers_room) {
		void *more = realloc(writers, total * FZN_PUBKEY_LEN);

		/* NO MEMORY TO NAME THEM is no answer, never a short list, which
		 * would refuse some writers' notes with nothing saying why. */
		if (!more)
			return 0;
		writers = more;
		writers_room = total;
	}
	for (i = 0; i < total; i++) {
		fzn_record_t rec;
		size_t len = 0;

		if (fzn_notes_get_key(store, room.keys[i], record, sizeof(record), &len) != FZN_NOTES_OK
		    || fzn_record_open(record, len, &rec) != FZN_RECORD_OK)
			continue;
		memcpy(writers[n++], fzn_record_issuer(rec), FZN_PUBKEY_LEN);
	}
	/* EACH ONCE, in key order, so a page from `from` is the same page
	 * asked twice. */
	if (n)
		qsort(writers, n, FZN_PUBKEY_LEN, key_order);
	for (i = 0, total = 0; i < n; i++)
		if (total == 0u || memcmp(writers[total - 1u], writers[i], FZN_PUBKEY_LEN) != 0)
			memmove(writers[total++], writers[i], FZN_PUBKEY_LEN);
	if (from > total)
		from = total;
	page = total - from;
	if (page > (cap - FZN_NOTES_SYNC_WRITERS_HEAD_LEN) / FZN_PUBKEY_LEN)
		page = (cap - FZN_NOTES_SYNC_WRITERS_HEAD_LEN) / FZN_PUBKEY_LEN;
	if (page > 0xffffu)
		page = 0xffffu;
	if (total > UINT32_MAX
	    || fzn_sync_wire_fzn_notes_sync_writers_build(reply, (uint32_t)cap, FZN_CMD_NOTES,
	                                                  FZN_SYNC_WIRE_FZN_NOTES_SYNC_TYPE_WRITERS,
	                                                  (uint32_t)total, (uint32_t)from,
	                                                  writers ? (const uint8_t *)(writers + from)
	                                                          : (const uint8_t *)"",
	                                                  (uint32_t)(page * FZN_PUBKEY_LEN), &wrote)
	               != SITU_OK)
		return 0;
	return wrote;
}

uint64_t fzn_notes_sync_scope_digest(const fzn_notes_store_t *store, const fzn_notes_sync_scope_t *scope)
{
	static struct offer_room room;
	const size_t n = offered(store, scope, &room);
	uint64_t h = 14695981039346656037ull;
	size_t i, k;

	for (i = 0; i < n; i++) {
		for (k = 0; k < FZN_PUBKEY_LEN; k++)
			h = (h ^ room.keys[i][k]) * 1099511628211ull;
		for (k = 0; k < 8u; k++)
			h = (h ^ (uint8_t)(room.seqs[i] >> (8u * k))) * 1099511628211ull;
	}
	return h ^ n;
}

size_t fzn_notes_sync_answer_scoped(const fzn_notes_store_t *store,
                                    const fzn_notes_sync_scope_t *scope, const uint8_t *request,
                                    size_t request_len, uint8_t *reply, size_t reply_cap)
{
	if (!store || !scope || !request || !reply)
		return 0;
	if (is_type(request, request_len, FZN_NOTES_SYNC_INDEX_QUERY))
		return answer_index(store, scope, request, request_len, reply, reply_cap);
	if (is_type(request, request_len, FZN_NOTES_SYNC_RECORDS_QUERY))
		return answer_records(store, scope, request, request_len, reply, reply_cap);
	if (is_type(request, request_len, FZN_NOTES_SYNC_WRITERS_QUERY))
		return answer_writers(store, scope, request, request_len, reply, reply_cap);
	/* A CONTACT'S WRAP KEYS, sec 520: only for notes in its scope. */
	if (is_type(request, request_len, FZN_NOTES_SYNC_WRAPS_QUERY))
		return answer_wraps(store, scope, request, request_len, reply, reply_cap);
	return 0;
}

/* ---- the puller ---------------------------------------------------------- */

/* Whether this store lacks the claim `key`, or holds it below `seq`. */
static int wanted(const fzn_notes_store_t *store, const uint8_t key[FZN_PUBKEY_LEN], uint64_t seq)
{
	static uint8_t record[FZN_RECORD_MAX_LEN];
	fzn_record_t rec;
	size_t len = 0;
	fzn_notes_err_t err = fzn_notes_get_key(store, key, record, sizeof(record), &len);

	if (err == FZN_NOTES_ERR_ABSENT)
		return 1;
	/* A held record that will not read is damage: fetching replaces it. */
	if (err != FZN_NOTES_OK || fzn_record_open(record, len, &rec) != FZN_RECORD_OK)
		return 1;
	return fzn_record_seq(rec) < seq;
}

/* A RECORDS_QUERY for `count` claims' keys, into `request`: its length. */
static size_t fetch_request(uint8_t (*keys)[FZN_PUBKEY_LEN], size_t count, uint8_t *request)
{
	uint32_t wrote = 0;

	if (fzn_sync_wire_fzn_notes_sync_records_query_build(request, (uint32_t)(FZN_NOTES_SYNC_LIST_HEAD_LEN + count * FZN_PUBKEY_LEN),
	                                                     FZN_CMD_NOTES, FZN_SYNC_WIRE_FZN_NOTES_SYNC_TYPE_RECORDS_QUERY,
	                                                     (const uint8_t *)keys, (uint32_t)(count * FZN_PUBKEY_LEN), &wrote)
	    != SITU_OK)
		return 0;
	return wrote;
}

/* ITS RECORDS, put: only what was asked for, nothing this node is purging. */
static fzn_notes_sync_err_t fetch_take(const fzn_notes_store_t *store, fzn_notes_policy_t policy,
                                       const fzn_sign_ops_t *sign,
                                       uint8_t (*keys)[FZN_PUBKEY_LEN], size_t count,
                                       const uint8_t *reply, size_t reply_len,
                                       fzn_notes_sync_tally_t *tally)
{
	size_t i, n;
	situ_msg_t m;
	situ_view_t v, e;
	uint32_t need = 0;

	/* THE PAGE'S FRAME READ AS THE SCHEMA SAYS, sec 1392, and each record
	 * taken as it is read, as before; EXACTLY ITS RECORDS checked once all
	 * are, by `required`, where the hand walk's last check was. */
	if (!is_type(reply, reply_len, FZN_NOTES_SYNC_RECORDS) || reply_len < FZN_NOTES_SYNC_LIST_HEAD_LEN
	    || reply_len > UINT32_MAX)
		return FZN_NOTES_SYNC_SHAPE;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
	if (fzn_sync_wire_fzn_notes_sync_records_view(&m, 0u, (uint32_t)reply_len, &v) != SITU_OK
	    || (n = fzn_sync_wire_fzn_notes_sync_records_count_get(v)) > count)
		return FZN_NOTES_SYNC_SHAPE;
	for (i = 0; i < n; i++) {
		uint8_t key[FZN_PUBKEY_LEN];
		fzn_record_t rec;
		size_t len, j;
		int asked = 0, wrote = 0;
		const uint8_t *record;

		if (fzn_sync_wire_fzn_notes_sync_records_records_at(v, (uint32_t)i, &e) != SITU_OK)
			return FZN_NOTES_SYNC_SHAPE;
		len = fzn_sync_wire_fzn_notes_sync_record_len_get(e);
		if (len == 0u || len > FZN_RECORD_MAX_LEN)
			return FZN_NOTES_SYNC_SHAPE;
		record = fzn_sync_wire_fzn_notes_sync_record_record_ptr(e);
		tally->fetched++;
		/* ONLY WHAT WAS ASKED FOR: a pull is not a way to push. */
		if (fzn_record_open(record, len, &rec) != FZN_RECORD_OK
		    || fzn_notes_claim_key(store, fzn_record_subject(rec), fzn_record_issuer(rec), key)
		               != FZN_NOTES_OK) {
			tally->refused++;
			continue;
		}
		for (j = 0; j < count && !asked; j++)
			asked = memcmp(keys[j], key, FZN_PUBKEY_LEN) == 0;
		/* AND NOTHING THIS NODE IS PURGING: it asked for it to go -- but
		 * a version not trashed may be a change the emptying never saw,
		 * which the store takes and withdraws the purge for, sec 2023. */
		if (!asked || (fzn_notes_purge_pending(store, fzn_record_subject(rec)) && fzn_notes_record_trashed(rec))) {
			tally->refused++;
			continue;
		}
		if (fzn_notes_put(store, record, len, policy, sign, &wrote, NULL) != FZN_NOTES_OK)
			tally->refused++;
		else if (wrote)
			tally->learned++;
	}
	if (fzn_sync_wire_fzn_notes_sync_records_required(reply, (uint32_t)reply_len, &need) != SITU_OK
	    || need != reply_len)
		return FZN_NOTES_SYNC_SHAPE;
	return FZN_NOTES_SYNC_OK;
}

/* ---- the pull as steps, sec 636 ------------------------------------------- */

enum { PULL_WRITERS = 1, PULL_INDEX = 2, PULL_RECORDS = 3, PULL_OVER = 4 };

static fzn_notes_sync_err_t pull_end(fzn_notes_pulling_t *p, int *done, fzn_notes_sync_err_t err)
{
	p->phase = PULL_OVER;
	*done = 1;
	return err;
}

/* THE NEXT PAGE OF THE SHARER'S WRITERS, from those taken so far. */
static void pull_writers_query(const fzn_notes_pulling_t *p, uint8_t *request, size_t *len)
{
	uint32_t wrote = 0;

	(void)fzn_sync_wire_fzn_notes_sync_writers_query_build(request, FZN_NOTES_SYNC_WRITERS_QUERY_LEN, FZN_CMD_NOTES,
	                                                       FZN_SYNC_WIRE_FZN_NOTES_SYNC_TYPE_WRITERS_QUERY,
	                                                       (uint32_t)p->n_writers, &wrote);
	*len = FZN_NOTES_SYNC_WRITERS_QUERY_LEN;
}

static void pull_index_query(const fzn_notes_pulling_t *p, uint8_t *request, size_t *len)
{
	uint32_t wrote = 0;

	(void)fzn_sync_wire_fzn_notes_sync_index_query_build(request, FZN_NOTES_SYNC_INDEX_QUERY_LEN, FZN_CMD_NOTES,
	                                                     FZN_SYNC_WIRE_FZN_NOTES_SYNC_TYPE_INDEX_QUERY, (uint32_t)p->from,
	                                                     &wrote);
	*len = FZN_NOTES_SYNC_INDEX_QUERY_LEN;
}

/* THE RECORDS, a batch at a time, from `p->at` on; the end once none is
 * left. */
static fzn_notes_sync_err_t pull_next_batch(fzn_notes_pulling_t *p, uint8_t *request,
                                            size_t *len, int *done)
{
	if (p->at >= p->n_want)
		return pull_end(p, done, FZN_NOTES_SYNC_OK);
	p->batch = p->n_want - p->at < FZN_NOTES_SYNC_KEYS_MAX ? p->n_want - p->at
	                                                       : FZN_NOTES_SYNC_KEYS_MAX;
	p->phase = PULL_RECORDS;
	*len = fetch_request(p->want + p->at, p->batch, request);
	return FZN_NOTES_SYNC_OK;
}

static fzn_notes_sync_err_t pull_begin(fzn_notes_pulling_t *p, const fzn_notes_store_t *store,
                                       const fzn_sign_ops_t *sign, uint8_t *request, size_t cap,
                                       size_t *request_len, int *done)
{
	if (!p || !store || !sign || !request || cap < FZN_NOTES_SYNC_PULL_REQUEST_MAX
	    || !request_len || !done)
		return FZN_NOTES_SYNC_MALFORMED;
	memset(&p->tally, 0, sizeof(p->tally));
	p->store = store;
	p->sign = sign;
	p->from = p->total = p->pages = p->n_want = p->at = p->n_writers = 0;
	*done = 0;
	return FZN_NOTES_SYNC_OK;
}

fzn_notes_sync_err_t fzn_notes_sync_pull_begin(fzn_notes_pulling_t *p,
                                               const fzn_notes_store_t *store,
                                               fzn_notes_policy_t policy,
                                               const fzn_sign_ops_t *sign, uint8_t *request,
                                               size_t cap, size_t *request_len, int *done)
{
	fzn_notes_sync_err_t err = pull_begin(p, store, sign, request, cap, request_len, done);

	if (err != FZN_NOTES_SYNC_OK)
		return err;
	p->policy = policy;
	p->phase = PULL_INDEX;
	pull_index_query(p, request, request_len);
	return FZN_NOTES_SYNC_OK;
}

fzn_notes_sync_err_t fzn_notes_sync_pull_shared_begin(fzn_notes_pulling_t *p,
                                                      const fzn_notes_store_t *store,
                                                      const fzn_sign_ops_t *sign,
                                                      uint8_t *request, size_t cap,
                                                      size_t *request_len, int *done)
{
	fzn_notes_sync_err_t err = pull_begin(p, store, sign, request, cap, request_len, done);

	if (err != FZN_NOTES_SYNC_OK)
		return err;
	p->phase = PULL_WRITERS;
	pull_writers_query(p, request, request_len);
	return FZN_NOTES_SYNC_OK;
}

fzn_notes_sync_err_t fzn_notes_sync_pull_step(fzn_notes_pulling_t *p, const uint8_t *reply,
                                              size_t reply_len, uint8_t *request, size_t cap,
                                              size_t *request_len, int *done)
{
	fzn_notes_sync_err_t err;
	size_t count, total, i;
	situ_msg_t m;
	situ_view_t v, e;
	uint32_t need = 0;

	if (!p || p->phase < PULL_WRITERS || p->phase > PULL_RECORDS || !request
	    || cap < FZN_NOTES_SYNC_PULL_REQUEST_MAX || !request_len || !done)
		return FZN_NOTES_SYNC_MALFORMED;
	*done = 0;
	if (!reply)
		return pull_end(p, done, FZN_NOTES_SYNC_NO_ANSWER);
	if (p->phase == PULL_WRITERS) {
		/* WHO WROTE WHAT IS SHARED, sec 437: the writers admitted, in the
		 * sharer's tree alone. */
		/* READ WHOLE AS THE SCHEMA SAYS, sec 1392: EXACTLY ITS WRITERS,
		 * a page of them from the first not yet taken, sec 2088. */
		if (reply_len < FZN_NOTES_SYNC_WRITERS_HEAD_LEN || reply_len > UINT32_MAX
		    || !is_type(reply, reply_len, FZN_NOTES_SYNC_WRITERS)
		    || fzn_sync_wire_fzn_notes_sync_writers_required(reply, (uint32_t)reply_len, &need) != SITU_OK
		    || need != reply_len)
			return pull_end(p, done, FZN_NOTES_SYNC_SHAPE);
		situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
		if (fzn_sync_wire_fzn_notes_sync_writers_view(&m, 0u, (uint32_t)reply_len, &v) != SITU_OK
		    || fzn_sync_wire_fzn_notes_sync_writers_validate(v) != SITU_OK)
			return pull_end(p, done, FZN_NOTES_SYNC_SHAPE);
		count = fzn_sync_wire_fzn_notes_sync_writers_count_get(v);
		total = fzn_sync_wire_fzn_notes_sync_writers_total_get(v);
		/* THE PAGE ASKED, no more than is left, and some of it unless
		 * none is: a page that moves nothing on would be asked for ever. */
		/* NOR MORE WRITERS THAN A STORE HOLDS NOTES, each having written
		 * one: the list is kept whole, and a sharer that said four
		 * thousand million had this host keep all it cared to name
		 * (sec 2130). */
		if (total > FZN_NOTES_MAX || fzn_sync_wire_fzn_notes_sync_writers_from_get(v) != p->n_writers
		    || count > total - (total < p->n_writers ? total : p->n_writers)
		    || (count == 0u && p->n_writers < total))
			return pull_end(p, done, FZN_NOTES_SYNC_SHAPE);
		if (p->n_writers + count > p->writers_cap) {
			size_t room = p->writers_cap ? p->writers_cap : 64u;
			void *more;

			while (room < p->n_writers + count)
				room *= 2u;
			more = realloc(p->writers, room * sizeof(*p->writers));
			if (!more)
				return pull_end(p, done, FZN_NOTES_SYNC_STORE);
			p->writers = more;
			p->writers_cap = room;
		}
		for (i = 0; i < count; i++) {
			if (fzn_sync_wire_fzn_notes_sync_writers_writers_at(v, (uint32_t)i, &e) != SITU_OK)
				return pull_end(p, done, FZN_NOTES_SYNC_SHAPE);
			memcpy(p->writers[p->n_writers + i].key, fzn_sync_wire_fzn_notes_sync_writer_key_ptr(e),
			       FZN_PUBKEY_LEN);
		}
		p->n_writers += count;
		/* MORE TO COME: the next page. A share whose writers changed
		 * between pages is taken as its pages said; a writer missed is
		 * refused this pull and named the next. */
		if (p->n_writers < total) {
			pull_writers_query(p, request, request_len);
			return FZN_NOTES_SYNC_OK;
		}
		count = p->n_writers;
		/* NOBODY WROTE ANYTHING SHARED: nothing to pull, and an empty
		 * policy denies, so there is no pull to make either. */
		if (count == 0u)
			return pull_end(p, done, FZN_NOTES_SYNC_OK);
		p->policy = fzn_notes_policy_writers(p->writers, count);
		p->phase = PULL_INDEX;
		pull_index_query(p, request, request_len);
		return FZN_NOTES_SYNC_OK;
	}
	if (p->phase == PULL_INDEX) {
		/* THE INDEX, a page at a time. At most one page a claim, and a
		 * store this size: the bound is never the one that stops it. */
		/* READ WHOLE AS THE SCHEMA SAYS, sec 1392: EXACTLY ITS CLAIMS; the
		 * page asked, and no more than is left, the codec's. */
		if (!is_type(reply, reply_len, FZN_NOTES_SYNC_INDEX) || reply_len < FZN_NOTES_SYNC_INDEX_HEAD_LEN
		    || reply_len > UINT32_MAX
		    || fzn_sync_wire_fzn_notes_sync_index_required(reply, (uint32_t)reply_len, &need) != SITU_OK
		    || need != reply_len)
			return pull_end(p, done, FZN_NOTES_SYNC_SHAPE);
		situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
		if (fzn_sync_wire_fzn_notes_sync_index_view(&m, 0u, (uint32_t)reply_len, &v) != SITU_OK
		    || fzn_sync_wire_fzn_notes_sync_index_validate(v) != SITU_OK)
			return pull_end(p, done, FZN_NOTES_SYNC_SHAPE);
		p->total = fzn_sync_wire_fzn_notes_sync_index_total_get(v);
		count = fzn_sync_wire_fzn_notes_sync_index_count_get(v);
		if (fzn_sync_wire_fzn_notes_sync_index_from_get(v) != p->from
		    || count > p->total - p->from || (count == 0u && p->from < p->total))
			return pull_end(p, done, FZN_NOTES_SYNC_SHAPE);
		for (i = 0; i < count; i++) {
			const uint8_t *c;

			if (fzn_sync_wire_fzn_notes_sync_index_claims_at(v, (uint32_t)i, &e) != SITU_OK)
				return pull_end(p, done, FZN_NOTES_SYNC_SHAPE);
			c = fzn_sync_wire_fzn_notes_sync_claim_key_ptr(e);
			if (p->n_want < FZN_NOTES_MAX
			    && wanted(p->store, c, fzn_sync_wire_fzn_notes_sync_claim_seq_get(e))
			    && room_for((void **)&p->want, &p->want_cap, p->n_want + 1u,
			                sizeof(*p->want)))
				memcpy(p->want[p->n_want++], c, FZN_PUBKEY_LEN);
		}
		p->from += count;
		if (p->from < p->total && ++p->pages <= FZN_NOTES_MAX) {
			pull_index_query(p, request, request_len);
			return FZN_NOTES_SYNC_OK;
		}
		p->tally.offered = p->total;
		p->at = 0;
		return pull_next_batch(p, request, request_len, done);
	}
	err = fetch_take(p->store, p->policy, p->sign, p->want + p->at, p->batch, reply, reply_len,
	                 &p->tally);
	if (err != FZN_NOTES_SYNC_OK)
		return pull_end(p, done, err);
	p->at += p->batch;
	return pull_next_batch(p, request, request_len, done);
}

/* A PULL DRIVEN BY ITS STEPS through `ask`: the one-call forms below. */
static fzn_notes_sync_err_t pull_drive(fzn_notes_pulling_t *p, fzn_notes_sync_err_t err,
                                       uint8_t *request, size_t request_len, int done,
                                       fzn_notes_sync_ask_t ask, void *ask_ctx,
                                       fzn_notes_sync_tally_t *tally)
{
	static uint8_t reply[FZN_NOTES_SYNC_REPLY_MAX];
	size_t reply_len;
	int answered;

	while (err == FZN_NOTES_SYNC_OK && !done) {
		/* Asked first, apart from the step: see `record/exchange.c`. */
		reply_len = 0;
		answered = ask(ask_ctx, request, request_len, reply, sizeof(reply), &reply_len);
		err = fzn_notes_sync_pull_step(p, answered ? reply : NULL, reply_len, request,
		                               FZN_NOTES_SYNC_PULL_REQUEST_MAX, &request_len, &done);
	}
	*tally = p->tally;
	return err;
}

fzn_notes_sync_err_t fzn_notes_sync_pull(const fzn_notes_store_t *store,
                                         fzn_notes_policy_t policy, const fzn_sign_ops_t *sign,
                                         fzn_notes_sync_ask_t ask, void *ask_ctx,
                                         fzn_notes_sync_tally_t *tally)
{
	static fzn_notes_pulling_t p;
	static uint8_t request[FZN_NOTES_SYNC_PULL_REQUEST_MAX];
	size_t request_len = 0;
	int done = 0;
	fzn_notes_sync_err_t err;

	if (!store || !sign || !ask || !tally)
		return FZN_NOTES_SYNC_MALFORMED;
	memset(tally, 0, sizeof(*tally));
	err = fzn_notes_sync_pull_begin(&p, store, policy, sign, request, sizeof(request),
	                                &request_len, &done);
	return pull_drive(&p, err, request, request_len, done, ask, ask_ctx, tally);
}

/* THE RECIPIENT OF A SHARE, sec 437: the sharer's writers first. */
fzn_notes_sync_err_t fzn_notes_sync_pull_shared(const fzn_notes_store_t *store,
                                                const fzn_sign_ops_t *sign,
                                                fzn_notes_sync_ask_t ask, void *ask_ctx,
                                                fzn_notes_sync_tally_t *tally)
{
	static fzn_notes_pulling_t p;
	static uint8_t request[FZN_NOTES_SYNC_PULL_REQUEST_MAX];
	size_t request_len = 0;
	int done = 0;
	fzn_notes_sync_err_t err;

	if (!store || !sign || !ask || !tally)
		return FZN_NOTES_SYNC_MALFORMED;
	memset(tally, 0, sizeof(*tally));
	err = fzn_notes_sync_pull_shared_begin(&p, store, sign, request, sizeof(request),
	                                       &request_len, &done);
	return pull_drive(&p, err, request, request_len, done, ask, ask_ctx, tally);
}

/* ---- asking for purges, as steps (sec 636) -------------------------------- */

enum { PURGES_OWN = 1, PURGES_LIST = 2, PURGES_ACK = 3, PURGES_DONE = 4 };

static fzn_notes_sync_err_t purges_end(fzn_notes_purging_t *g, int *done,
                                       fzn_notes_sync_err_t err)
{
	g->phase = PURGES_DONE;
	*done = 1;
	return err;
}

/* THE NEXT OF THE HOST'S PURGES this node erases, its ack written; or the
 * end. ERASED ONLY FOR A HOST THIS NODE ADMITS. A host it does not is not
 * answered at all: its purge waits, as it should. */
static fzn_notes_sync_err_t purges_next_ack(fzn_notes_purging_t *g, uint8_t *request,
                                            size_t *request_len, int *done)
{
	for (; g->at < g->n_listed; g->at++) {
		const uint8_t *id = g->listed[g->at];

		/* NOT A CHANGE THE EMPTYING NEVER SAW, sec 2023, as for a PURGE. */
		if (!admits(g->policy, g->host) || fzn_notes_purge_outlived(g->store, id)
		    || fzn_notes_erase_note(g->store, id, NULL) != FZN_NOTES_OK) {
			g->tally.declined++;
			continue;
		}
		*request_len = purge_build(request, id, FZN_NOTES_SYNC_ERASED);
		g->phase = PURGES_ACK;
		return FZN_NOTES_SYNC_OK;
	}
	return purges_end(g, done, FZN_NOTES_SYNC_OK);
}

/* THE NEXT OWN PURGE THAT PINS THE HOST, asked; once none is left, the
 * host's own purges asked for. A purge every host has answered and still
 * queued is finished on the way. */
static fzn_notes_sync_err_t purges_next_own(fzn_notes_purging_t *g, uint8_t *request,
                                            size_t *request_len, int *done)
{
	for (; g->at < g->n_own; g->at++) {
		const uint8_t *id = g->own[g->at];
		size_t asked = 0, answered = 0;

		/* THE HEAD'S COUNTS, and the pieces only where the host's key
		 * could be, sec 2088. */
		if (fzn_notes_purge_counts(g->store, id, &asked, &answered) != FZN_NOTES_OK)
			continue;
		/* EVERY HOST ANSWERED AND THE PURGE STILL QUEUED: the erase after
		 * the last answer failed, and no host is owed a question any more,
		 * so nothing below would ever reach it. Finish it first. Reported
		 * by fuzzypickles, whose purge had the same edge (their sec 191). */
		if (answered == asked) {
			if (fzn_notes_purge_finish(g->store, id) != FZN_NOTES_OK)
				return purges_end(g, done, FZN_NOTES_SYNC_STORE);
			g->tally.finished++;
			continue;
		}
		/* ONLY A HOST THE PURGE PINNED, AND ONLY UNTIL IT ANSWERS. */
		if (!fzn_notes_purge_pins(g->store, id, g->host))
			continue;
		*request_len = purge_build(request, id, -1);
		g->tally.asked++;
		g->phase = PURGES_OWN;
		return FZN_NOTES_SYNC_OK;
	}
	/* THE HOST'S PURGES THAT PIN THIS NODE: erase, then say so. */
	{
		uint32_t wrote = 0;

		(void)fzn_sync_wire_fzn_notes_sync_purges_query_build(request, FZN_NOTES_SYNC_PURGES_QUERY_LEN, FZN_CMD_NOTES,
		                                                      FZN_SYNC_WIRE_FZN_NOTES_SYNC_TYPE_PURGES_QUERY, &wrote);
	}
	*request_len = FZN_NOTES_SYNC_PURGES_QUERY_LEN;
	g->phase = PURGES_LIST;
	return FZN_NOTES_SYNC_OK;
}

fzn_notes_sync_err_t fzn_notes_sync_purges_begin(fzn_notes_purging_t *g,
                                                 const fzn_notes_store_t *store,
                                                 fzn_notes_policy_t policy,
                                                 const uint8_t host[FZN_PUBKEY_LEN],
                                                 uint8_t *request, size_t cap,
                                                 size_t *request_len, int *done)
{
	if (!g || !store || !host || !request || cap < FZN_NOTES_SYNC_PURGE_ACK_LEN
	    || !request_len || !done)
		return FZN_NOTES_SYNC_MALFORMED;
	memset(&g->tally, 0, sizeof(g->tally));
	g->store = store;
	g->policy = policy;
	memcpy(g->host, host, FZN_PUBKEY_LEN);
	g->n_own = g->n_listed = g->at = 0;
	*done = 0;
	if (fzn_notes_purge_list(store, g->own, FZN_NOTES_PURGE_MAX, &g->n_own) != FZN_NOTES_OK)
		return purges_end(g, done, FZN_NOTES_SYNC_STORE);
	return purges_next_own(g, request, request_len, done);
}

fzn_notes_sync_err_t fzn_notes_sync_purges_step(fzn_notes_purging_t *g, const uint8_t *reply,
                                                size_t reply_len, uint8_t *request,
                                                size_t cap, size_t *request_len, int *done)
{
	size_t i, n = 0;
	uint8_t erased = 0;
	const uint8_t *ids = NULL;

	if (!g || g->phase < PURGES_OWN || g->phase > PURGES_ACK || !request
	    || cap < FZN_NOTES_SYNC_PURGE_ACK_LEN || !request_len || !done)
		return FZN_NOTES_SYNC_MALFORMED;
	*done = 0;
	if (!reply)
		return purges_end(g, done, FZN_NOTES_SYNC_NO_ANSWER);
	if (g->phase == PURGES_OWN) {
		const uint8_t *id = g->own[g->at];
		int complete = 0;

		/* READ AS THE SCHEMA SAYS, sec 1393: this note's, 0 or 1. */
		if (!ack_read(reply, reply_len, id, &erased))
			return purges_end(g, done, FZN_NOTES_SYNC_SHAPE);
		g->at++;
		if (erased != FZN_NOTES_SYNC_ERASED) {
			g->tally.refused++;
			return purges_next_own(g, request, request_len, done);
		}
		g->tally.erased++;
		/* GONE MEANWHILE: another host's answer, awaited beside this
		 * one, completed its consent and finished it. */
		{
			size_t asked = 0, answered = 0;

			if (fzn_notes_purge_counts(g->store, id, &asked, &answered) != FZN_NOTES_OK)
				return purges_next_own(g, request, request_len, done);
		}
		if (fzn_notes_purge_answer(g->store, id, g->host, &complete) != FZN_NOTES_OK)
			return purges_end(g, done, FZN_NOTES_SYNC_STORE);
		/* CONSENT COMPLETE: erase here too, then drop the entry. */
		if (complete) {
			if (fzn_notes_purge_finish(g->store, id) != FZN_NOTES_OK)
				return purges_end(g, done, FZN_NOTES_SYNC_STORE);
			g->tally.finished++;
		}
		return purges_next_own(g, request, request_len, done);
	}
	if (g->phase == PURGES_LIST) {
		/* READ WHOLE AS THE SCHEMA SAYS, sec 1393. */
		if (!ids_read(reply, reply_len, FZN_NOTES_SYNC_PURGES, &ids, &n) || n > FZN_NOTES_SYNC_PURGES_MAX)
			return purges_end(g, done, FZN_NOTES_SYNC_SHAPE);
		g->n_listed = n;
		for (i = 0; i < g->n_listed; i++)
			memcpy(g->listed[i], ids + (i * FZN_TREE_ID_LEN), FZN_TREE_ID_LEN);
		g->at = 0;
		return purges_next_ack(g, request, request_len, done);
	}
	/* ACK: the host took this node's erasure; read as the schema says,
	 * sec 1393, so an `erased` past 1 is refused where it was ignored. */
	if (!ack_read(reply, reply_len, g->listed[g->at], &erased))
		return purges_end(g, done, FZN_NOTES_SYNC_SHAPE);
	g->tally.taken++;
	g->at++;
	return purges_next_ack(g, request, request_len, done);
}

fzn_notes_sync_err_t fzn_notes_sync_purges(const fzn_notes_store_t *store,
                                           fzn_notes_policy_t policy,
                                           const uint8_t host[FZN_PUBKEY_LEN],
                                           fzn_notes_sync_ask_t ask, void *ask_ctx,
                                           fzn_notes_purge_tally_t *tally)
{
	static fzn_notes_purging_t g;
	uint8_t request[FZN_NOTES_SYNC_PURGE_ACK_LEN];
	uint8_t reply[FZN_NOTES_SYNC_LIST_HEAD_LEN + (FZN_NOTES_SYNC_PURGES_MAX * FZN_TREE_ID_LEN)];
	size_t request_len = 0, reply_len;
	fzn_notes_sync_err_t err;
	int done = 0, answered;

	if (!store || !host || !ask || !tally)
		return FZN_NOTES_SYNC_MALFORMED;
	memset(tally, 0, sizeof(*tally));
	err = fzn_notes_sync_purges_begin(&g, store, policy, host, request, sizeof(request),
	                                  &request_len, &done);
	while (err == FZN_NOTES_SYNC_OK && !done) {
		/* Asked first, apart from the step: see `record/exchange.c`. */
		reply_len = 0;
		answered = ask(ask_ctx, request, request_len, reply, sizeof(reply), &reply_len);
		err = fzn_notes_sync_purges_step(&g, answered ? reply : NULL, reply_len, request,
		                                 sizeof(request), &request_len, &done);
	}
	*tally = g.tally;
	return err;
}

/* ---- the wrap puller, sec 520, as steps (sec 636) ---------------------------- */

enum { WRAPS_ASKING = 1, WRAPS_LACKS = 2, WRAPS_GIVING = 3, WRAPS_DONE = 4 };

static fzn_notes_sync_err_t wraps_end(fzn_notes_wrapping_t *w, int *done,
                                      fzn_notes_sync_err_t err)
{
	w->phase = WRAPS_DONE;
	*done = 1;
	return err;
}

/* THE NEXT REQUEST: a page of what this store lacks, then -- for a member
 * -- what the peer lacks; or the end. */
static fzn_notes_sync_err_t wraps_next(fzn_notes_wrapping_t *w, uint8_t *request,
                                       size_t *request_len, int *done)
{
	if (w->phase == WRAPS_ASKING && w->from < w->n_lacking) {
		w->count = w->n_lacking - w->from < FZN_NOTES_SYNC_WRAPS_MAX
		                   ? w->n_lacking - w->from
		                   : FZN_NOTES_SYNC_WRAPS_MAX;
		uint32_t wrote = 0;

		(void)fzn_sync_wire_fzn_notes_sync_wraps_query_build(request, (uint32_t)(FZN_NOTES_SYNC_LIST_HEAD_LEN + w->count * FZN_TREE_ID_LEN),
		                                                     FZN_CMD_NOTES, FZN_SYNC_WIRE_FZN_NOTES_SYNC_TYPE_WRAPS_QUERY,
		                                                     (const uint8_t *)w->lacking[w->from],
		                                                     (uint32_t)(w->count * FZN_TREE_ID_LEN), &wrote);
		*request_len = FZN_NOTES_SYNC_LIST_HEAD_LEN + (w->count * FZN_TREE_ID_LEN);
		w->tally.asked += w->count;
		return FZN_NOTES_SYNC_OK;
	}
	if (w->phase == WRAPS_ASKING && w->give) {
		/* WHAT THE PEER LACKS, given from what this store holds. */
		uint32_t wrote = 0;

		(void)fzn_sync_wire_fzn_notes_sync_lacks_query_build(request, FZN_NOTES_SYNC_HEAD_LEN, FZN_CMD_NOTES,
		                                                     FZN_SYNC_WIRE_FZN_NOTES_SYNC_TYPE_LACKS_QUERY, &wrote);
		*request_len = FZN_NOTES_SYNC_HEAD_LEN;
		w->phase = WRAPS_LACKS;
		return FZN_NOTES_SYNC_OK;
	}
	return wraps_end(w, done, FZN_NOTES_SYNC_OK);
}

fzn_notes_sync_err_t fzn_notes_sync_wraps_begin(fzn_notes_wrapping_t *w,
                                                const fzn_notes_store_t *store, int give,
                                                uint8_t *request, size_t cap,
                                                size_t *request_len, int *done)
{
	/* GROWN TO THE NOTES THERE ARE (sec 1826). */
	static uint8_t (*ids)[FZN_TREE_ID_LEN];
	static size_t ids_cap;
	uint8_t key[FZN_NOTE_WRAP_KEY_LEN];
	size_t held, i;

	if (!w || !store || !request || cap < FZN_NOTES_SYNC_WRAPS_REPLY_MAX || !request_len
	    || !done)
		return FZN_NOTES_SYNC_MALFORMED;
	memset(&w->tally, 0, sizeof(w->tally));
	w->store = store;
	w->give = give;
	w->n_lacking = 0;
	w->from = 0;
	w->phase = WRAPS_ASKING;
	*done = 0;
	held = held_ids(store, &ids, &ids_cap);
	for (i = 0; i < held; i++)
		if (!fzn_notes_purged(store, ids[i])
		    && fzn_notes_wrap_get(store, ids[i], key) == FZN_NOTES_ERR_ABSENT
		    && room_for((void **)&w->lacking, &w->lacking_cap, w->n_lacking + 1u,
		                sizeof(*w->lacking)))
			memcpy(w->lacking[w->n_lacking++], ids[i], FZN_TREE_ID_LEN);
	memset(key, 0, sizeof(key));
	return wraps_next(w, request, request_len, done);
}

fzn_notes_sync_err_t fzn_notes_sync_wraps_step(fzn_notes_wrapping_t *w, const uint8_t *reply,
                                               size_t reply_len, uint8_t *request, size_t cap,
                                               size_t *request_len, int *done)
{
	size_t i;

	if (!w || w->phase < WRAPS_ASKING || w->phase > WRAPS_GIVING || !request
	    || cap < FZN_NOTES_SYNC_WRAPS_REPLY_MAX || !request_len || !done)
		return FZN_NOTES_SYNC_MALFORMED;
	*done = 0;
	/* A GIVE'S KEYS are wiped once it is answered, or is not. */
	if (w->phase == WRAPS_GIVING)
		memset(request, 0, w->given_len);
	if (!reply)
		return wraps_end(w, done, FZN_NOTES_SYNC_NO_ANSWER);
	if (w->phase == WRAPS_ASKING) {
		size_t got, j;
		situ_msg_t m;
		situ_view_t v, e;
		uint32_t need = 0;
		const uint8_t *keys = NULL;

		/* READ WHOLE AS THE SCHEMA SAYS, sec 1393: no more than asked,
		 * EXACTLY THEM. */
		if (!is_type(reply, reply_len, FZN_NOTES_SYNC_WRAPS) || reply_len < FZN_NOTES_SYNC_LIST_HEAD_LEN
		    || reply_len > UINT32_MAX
		    || fzn_sync_wire_fzn_notes_sync_wraps_required(reply, (uint32_t)reply_len, &need) != SITU_OK
		    || need != reply_len)
			return wraps_end(w, done, FZN_NOTES_SYNC_SHAPE);
		situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
		if (fzn_sync_wire_fzn_notes_sync_wraps_view(&m, 0u, (uint32_t)reply_len, &v) != SITU_OK
		    || fzn_sync_wire_fzn_notes_sync_wraps_validate(v) != SITU_OK
		    || (got = fzn_sync_wire_fzn_notes_sync_wraps_count_get(v)) > w->count
		    || (got && fzn_sync_wire_fzn_notes_sync_wraps_keys_at(v, 0u, &e) != SITU_OK))
			return wraps_end(w, done, FZN_NOTES_SYNC_SHAPE);
		keys = got ? situ_base(e) : NULL;
		/* ONLY WHAT WAS ASKED: a key for a note not asked about is not
		 * taken, however this store might index it. */
		for (j = 0; j < got; j++)
			if (!listed((const uint8_t (*)[FZN_TREE_ID_LEN])w->lacking + w->from, w->count,
			            keys + (j * FZN_NOTES_SYNC_WRAP_ENTRY_LEN)))
				return wraps_end(w, done, FZN_NOTES_SYNC_SHAPE);
		/* AND SO HELD: what was asked is what `lacking` found, so the claims are not
		 * read again a page, sec 945. A note purged since, as the loop answers between
		 * pages, is refused by the put. */
		for (j = 0; j < got; j++) {
			const uint8_t *k = keys + (j * FZN_NOTES_SYNC_WRAP_ENTRY_LEN);

			if (fzn_notes_wrap_put(w->store, k, k + FZN_TREE_ID_LEN) == FZN_NOTES_OK)
				w->tally.taken++;
			else
				w->tally.refused++;
		}
		w->from += w->count;
		return wraps_next(w, request, request_len, done);
	}
	if (w->phase == WRAPS_LACKS) {
		size_t count = 0, at = FZN_NOTES_SYNC_LIST_HEAD_LEN, n = 0;
		const uint8_t *ids = NULL;
		situ_msg_t m;
		situ_view_t v;

		/* READ WHOLE AS THE SCHEMA SAYS, sec 1393. */
		if (!ids_read(reply, reply_len, FZN_NOTES_SYNC_LACKS, &ids, &count) || count > FZN_NOTES_SYNC_WRAPS_MAX)
			return wraps_end(w, done, FZN_NOTES_SYNC_SHAPE);
		for (i = 0; i < count; i++) {
			const uint8_t *id = ids + (i * FZN_TREE_ID_LEN);

			if (fzn_notes_purged(w->store, id)
			    || fzn_notes_wrap_get(w->store, id, request + at + FZN_TREE_ID_LEN)
			               != FZN_NOTES_OK)
				continue;
			memcpy(request + at, id, FZN_TREE_ID_LEN);
			at += FZN_NOTES_SYNC_WRAP_ENTRY_LEN;
			n++;
		}
		if (n == 0u) {
			memset(request, 0, at);
			return wraps_end(w, done, FZN_NOTES_SYNC_OK);
		}
		/* THE HEAD WRITTEN THROUGH ITS VIEW, sec 1393, the keys in place. */
		situ_msg_init(&m, request, (uint32_t)at);
		if (fzn_sync_wire_fzn_notes_sync_give_view(&m, 0u, (uint32_t)at, &v) != SITU_OK)
			return wraps_end(w, done, FZN_NOTES_SYNC_MALFORMED);
		fzn_sync_wire_fzn_notes_sync_give_version_set(v, FZN_CMD_NOTES);
		fzn_sync_wire_fzn_notes_sync_give_type_set(v, FZN_SYNC_WIRE_FZN_NOTES_SYNC_TYPE_GIVE);
		fzn_sync_wire_fzn_notes_sync_give_count_set(&m, v, (uint8_t)n);
		w->given_n = n;
		w->given_len = at;
		*request_len = at;
		w->phase = WRAPS_GIVING;
		return FZN_NOTES_SYNC_OK;
	}
	/* GIVING: the keys given, how many taken. */
	{
		situ_msg_t m;
		situ_view_t v;

		/* READ AS THE SCHEMA SAYS, sec 1393: at most 16, and no more than
		 * given. */
		if (!is_type(reply, reply_len, FZN_NOTES_SYNC_GIVEN) || reply_len != FZN_NOTES_SYNC_LIST_HEAD_LEN)
			return wraps_end(w, done, FZN_NOTES_SYNC_SHAPE);
		situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
		if (fzn_sync_wire_fzn_notes_sync_given_view(&m, 0u, &v) != SITU_OK
		    || fzn_sync_wire_fzn_notes_sync_given_validate(v) != SITU_OK
		    || fzn_sync_wire_fzn_notes_sync_given_taken_get(v) > w->given_n)
			return wraps_end(w, done, FZN_NOTES_SYNC_SHAPE);
		w->tally.given = fzn_sync_wire_fzn_notes_sync_given_taken_get(v);
	}
	return wraps_end(w, done, FZN_NOTES_SYNC_OK);
}

fzn_notes_sync_err_t fzn_notes_sync_wraps(const fzn_notes_store_t *store,
                                          fzn_notes_sync_ask_t ask, void *ask_ctx, int give,
                                          fzn_notes_wrap_tally_t *tally)
{
	static fzn_notes_wrapping_t w;
	static uint8_t request[FZN_NOTES_SYNC_WRAPS_REPLY_MAX];
	static uint8_t reply[FZN_NOTES_SYNC_WRAPS_REPLY_MAX];
	size_t request_len = 0, reply_len;
	fzn_notes_sync_err_t err;
	int done = 0, answered;

	if (!store || !ask || !tally)
		return FZN_NOTES_SYNC_MALFORMED;
	memset(tally, 0, sizeof(*tally));
	err = fzn_notes_sync_wraps_begin(&w, store, give, request, sizeof(request), &request_len,
	                                 &done);
	while (err == FZN_NOTES_SYNC_OK && !done) {
		/* Asked first, apart from the step: see `record/exchange.c`. */
		reply_len = 0;
		answered = ask(ask_ctx, request, request_len, reply, sizeof(reply), &reply_len);
		err = fzn_notes_sync_wraps_step(&w, answered ? reply : NULL, reply_len, request,
		                                sizeof(request), &request_len, &done);
	}
	*tally = w.tally;
	return err;
}
