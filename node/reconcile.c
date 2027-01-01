/* See reconcile.h. */

#include "reconcile.h"
#include "../wire/generated/reconcile_wire.h"
#include "../wire/generated/reconcile_wire_build.h"

#include "../wire/bytes.h"
#include "../record/bucket_sum.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* A class too large to list answers this count, and no digest. */
#define COUNT_FULL 0xffffffffu

const char *fzn_reconcile_err_str(fzn_reconcile_err_t err)
{
	switch (err) {
	case FZN_RECONCILE_OK:
		return "ok";
	case FZN_RECONCILE_ERR_MALFORMED:
		return "malformed";
	case FZN_RECONCILE_ERR_NO_ANSWER:
		return "the peer did not answer";
	case FZN_RECONCILE_ERR_SHAPE:
		return "the peer answered something that is not a reconciliation message";
	case FZN_RECONCILE_ERR_STORE:
		return "this node's store would not list or keep";
	case FZN_RECONCILE_ERR_UNSHOWN:
		return "the record where the stream is said to begin was not shown";
	case FZN_RECONCILE_ERR_CONFLICT:
		return "a second peer tells the stream otherwise";
	}
	return "unknown";
}

/* THE OBJECT REFUSED, noted in `tally` for its caller to say. */
static void note_refused(fzn_reconcile_tally_t *tally, uint8_t cls, const uint8_t *object,
                         size_t len)
{
	tally->refused_class = cls ? cls : 0xffu;
	if (len >= FZN_RECORD_OFF_SEQ) {
		memcpy(tally->refused_issuer, object + FZN_RECORD_OFF_ISSUER,
		       sizeof(tally->refused_issuer));
		tally->refused_stream = fzn_get_be32(object + FZN_RECORD_OFF_STREAM);
		tally->refused_kind = fzn_get_be32(object + FZN_RECORD_OFF_KIND);
	}
}

static int is(const uint8_t *m, size_t len, uint8_t type)
{
	return m && len >= 2u && m[0] == (uint8_t)FZN_CMD_RECONCILE && m[1] == type;
}

/* ---- the server ------------------------------------------------------------ */

static void buckets_query(uint8_t request[FZN_RECONCILE_BUCKETS_QUERY_LEN], uint8_t kind, uint32_t from);

/* One class's ids, ascending, as answered. NOT THE ROUND'S OWN, which each
 * talk keeps (sec 2116): a node answering a peer while it is in the middle
 * of its own round -- or one process playing both sides, as a suite does --
 * would otherwise overwrite the list the round is searching, and fetch what
 * it holds. sec 555. */
/* GROWN, sec 970: a class's every id, served. */
static uint8_t (*served_ids)[FZN_HOLDINGS_ID_LEN];
/* NAMED APART from the buckets' `served_room` below: two file-scope
 * statics of one name are one variable in C, and the ids' room once
 * passed for the buckets', so a peer was answered `unsupported`. */
static size_t served_ids_room;

static size_t answer_digest(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash,
                            uint8_t *reply, size_t reply_cap)
{
	const size_t len = FZN_RECONCILE_DIGEST_HEAD_LEN + (size_t)FZN_HOLDINGS_CLASSES * FZN_RECONCILE_CLASS_LEN;
	size_t c;
	situ_msg_t m;
	situ_view_t v, e;

	if (reply_cap < len)
		return 0;
	/* WRITTEN THROUGH ITS VIEW, sec 1391: the count before the classes,
	 * each class through `classes_at` and its setters. */
	memset(reply, 0, len);
	situ_msg_init(&m, reply, (uint32_t)len);
	if (fzn_reconcile_wire_fzn_reconcile_digest_view(&m, 0u, (uint32_t)len, &v) != SITU_OK)
		return 0;
	fzn_reconcile_wire_fzn_reconcile_digest_version_set(v, (uint8_t)FZN_CMD_RECONCILE);
	fzn_reconcile_wire_fzn_reconcile_digest_type_set(v, FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_DIGEST);
	fzn_reconcile_wire_fzn_reconcile_digest_count_set(&m, v, (uint8_t)FZN_HOLDINGS_CLASSES);
	for (c = 0; c < FZN_HOLDINGS_CLASSES; c++) {
		size_t count = 0;
		fzn_holdings_err_t err;

		if (fzn_reconcile_wire_fzn_reconcile_digest_classes_at(v, (uint32_t)c, &e) != SITU_OK)
			return 0;
		fzn_reconcile_wire_fzn_reconcile_class_class_set(e, (uint8_t)c);
		err = fzn_holdings_digest(store, hash, (fzn_holdings_class_t)c,
		                          fzn_reconcile_wire_fzn_reconcile_class_digest_ptr(e), &count);
		if (err == FZN_HOLDINGS_FULL) {
			fzn_reconcile_wire_fzn_reconcile_class_count_set(e, COUNT_FULL);
			memset(fzn_reconcile_wire_fzn_reconcile_class_digest_ptr(e), 0, FZN_HOLDINGS_ID_LEN);
		} else if (err != FZN_HOLDINGS_OK) {
			return 0;
		} else {
			fzn_reconcile_wire_fzn_reconcile_class_count_set(e, (uint32_t)count);
		}
	}
	return len;
}

static size_t answer_ids(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash,
                         const uint8_t *request, size_t request_len, uint8_t *reply,
                         size_t reply_cap)
{
	size_t n = 0, from, count, room, len;
	uint8_t cls;
	situ_msg_t m, out;
	situ_view_t q, v;

	/* THE QUERY READ AS THE SCHEMA SAYS, sec 1391: a class of at most 8. */
	if (request_len != FZN_RECONCILE_IDS_QUERY_LEN || reply_cap < FZN_RECONCILE_IDS_HEAD_LEN)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_reconcile_wire_fzn_reconcile_ids_query_view(&m, 0u, &q) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_ids_query_validate(q) != SITU_OK)
		return 0;
	cls = fzn_reconcile_wire_fzn_reconcile_ids_query_class_get(q);
	from = fzn_reconcile_wire_fzn_reconcile_ids_query_from_get(q);
	if (fzn_holdings_ids_all(store, hash, (fzn_holdings_class_t)cls, &served_ids,
	                         &served_ids_room, &n) != FZN_HOLDINGS_OK)
		return 0;
	count = from < n ? n - from : 0u;
	room = (reply_cap - FZN_RECONCILE_IDS_HEAD_LEN) / FZN_HOLDINGS_ID_LEN;
	if (count > room)
		count = room;
	if (count > 0xffffu)
		count = 0xffffu;
	/* WRITTEN THROUGH ITS VIEW, sec 1391: the head, the count before the
	 * ids, the ids one after another where the run starts. */
	len = FZN_RECONCILE_IDS_HEAD_LEN + (count * FZN_HOLDINGS_ID_LEN);
	situ_msg_init(&out, reply, (uint32_t)len);
	if (fzn_reconcile_wire_fzn_reconcile_ids_view(&out, 0u, (uint32_t)len, &v) != SITU_OK)
		return 0;
	fzn_reconcile_wire_fzn_reconcile_ids_version_set(v, (uint8_t)FZN_CMD_RECONCILE);
	fzn_reconcile_wire_fzn_reconcile_ids_type_set(v, FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_IDS);
	fzn_reconcile_wire_fzn_reconcile_ids_class_set(v, cls);
	fzn_reconcile_wire_fzn_reconcile_ids_total_set(v, (uint32_t)n);
	fzn_reconcile_wire_fzn_reconcile_ids_from_set(v, (uint32_t)from);
	fzn_reconcile_wire_fzn_reconcile_ids_count_set(&out, v, (uint16_t)count);
	if (count) {
		situ_view_t first;

		if (fzn_reconcile_wire_fzn_reconcile_ids_ids_at(v, 0u, &first) != SITU_OK)
			return 0;
		memcpy(situ_base(first), served_ids[from], count * FZN_HOLDINGS_ID_LEN);
	}
	return len;
}

/* ---- a class by sums, sec 2093 ------------------------------------------- */

/* AN ID'S BUCKET AND ITS PART OF THE SUM: its first bytes, an id being a hash. */
static void class_sums_of(const uint8_t (*ids)[FZN_HOLDINGS_ID_LEN], size_t n, uint32_t buckets, uint8_t *sums)
{
	size_t i;

	memset(sums, 0, (size_t)buckets * FZN_BUCKET_SUM_LEN);
	for (i = 0; i < n; i++)
		fzn_bucket_sum_add(sums + (size_t)fzn_bucket_of(ids[i], 0u, buckets) * FZN_BUCKET_SUM_LEN, ids[i]);
}

static size_t answer_class_sums(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash,
                                const uint8_t *request, size_t request_len, uint8_t *reply,
                                size_t reply_cap)
{
	static uint8_t sums[FZN_BUCKET_SUM_MAX * FZN_BUCKET_SUM_LEN];
	size_t n = 0;
	uint32_t buckets, wrote = 0;
	uint8_t cls;
	situ_msg_t m;
	situ_view_t q;

	if (request_len != FZN_RECONCILE_CLASS_SUMS_QUERY_LEN)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_reconcile_wire_fzn_reconcile_class_sums_query_view(&m, 0u, &q) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_class_sums_query_validate(q) != SITU_OK)
		return 0;
	cls = fzn_reconcile_wire_fzn_reconcile_class_sums_query_class_get(q);
	buckets = fzn_reconcile_wire_fzn_reconcile_class_sums_query_bucket_count_get(q);
	if (!fzn_buckets_valid(buckets, FZN_BUCKET_SUM_MAX)
	    || reply_cap < FZN_RECONCILE_CLASS_SUMS_HEAD_LEN + (size_t)buckets * FZN_BUCKET_SUM_LEN
	    || fzn_holdings_ids_all(store, hash, (fzn_holdings_class_t)cls, &served_ids, &served_ids_room, &n)
	               != FZN_HOLDINGS_OK
	    || n > UINT32_MAX)
		return 0;
	class_sums_of((const uint8_t (*)[FZN_HOLDINGS_ID_LEN])served_ids, n, buckets, sums);
	if (fzn_reconcile_wire_fzn_reconcile_class_sums_build(reply, (uint32_t)reply_cap, (uint8_t)FZN_CMD_RECONCILE,
	                                                      FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_CLASS_SUMS, cls,
	                                                      (uint32_t)n, sums, buckets * FZN_BUCKET_SUM_LEN, &wrote)
	    != SITU_OK)
		return 0;
	return wrote;
}

/* THE IDS OF THE BUCKETS ASKED, ascending and paged as a whole class's are:
 * `total` theirs alone, `from` counted among them. */
static size_t answer_class_bucket_ids(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash,
                                      const uint8_t *request, size_t request_len, uint8_t *reply,
                                      size_t reply_cap)
{
	const uint8_t *wanted;
	size_t n = 0, i, total = 0, from, room, put = 0, len;
	uint32_t buckets;
	uint8_t cls, *at = NULL;
	situ_msg_t m, out;
	situ_view_t q, v, first;

	if (request_len != FZN_RECONCILE_CLASS_BUCKET_IDS_QUERY_LEN || reply_cap < FZN_RECONCILE_IDS_HEAD_LEN)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_reconcile_wire_fzn_reconcile_class_bucket_ids_query_view(&m, 0u, &q) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_class_bucket_ids_query_validate(q) != SITU_OK)
		return 0;
	cls = fzn_reconcile_wire_fzn_reconcile_class_bucket_ids_query_class_get(q);
	buckets = fzn_reconcile_wire_fzn_reconcile_class_bucket_ids_query_bucket_count_get(q);
	from = fzn_reconcile_wire_fzn_reconcile_class_bucket_ids_query_from_get(q);
	wanted = fzn_reconcile_wire_fzn_reconcile_class_bucket_ids_query_wanted_ptr(q);
	if (!fzn_buckets_valid(buckets, FZN_BUCKET_SUM_MAX)
	    || fzn_holdings_ids_all(store, hash, (fzn_holdings_class_t)cls, &served_ids, &served_ids_room, &n)
	               != FZN_HOLDINGS_OK)
		return 0;
	room = (reply_cap - FZN_RECONCILE_IDS_HEAD_LEN) / FZN_HOLDINGS_ID_LEN;
	if (room > 0xffffu)
		room = 0xffffu;
	/* COUNTED FIRST, so the message is sized to what it carries. */
	for (i = 0; i < n; i++)
		if (fzn_bucket_wanted(wanted, fzn_bucket_of(served_ids[i], 0u, buckets)) && total++ >= from && put < room)
			put++;
	if (total > UINT32_MAX)
		return 0;
	len = FZN_RECONCILE_IDS_HEAD_LEN + (put * FZN_HOLDINGS_ID_LEN);
	situ_msg_init(&out, reply, (uint32_t)len);
	if (fzn_reconcile_wire_fzn_reconcile_ids_view(&out, 0u, (uint32_t)len, &v) != SITU_OK)
		return 0;
	fzn_reconcile_wire_fzn_reconcile_ids_version_set(v, (uint8_t)FZN_CMD_RECONCILE);
	fzn_reconcile_wire_fzn_reconcile_ids_type_set(v, FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_IDS);
	fzn_reconcile_wire_fzn_reconcile_ids_class_set(v, cls);
	fzn_reconcile_wire_fzn_reconcile_ids_total_set(v, (uint32_t)total);
	fzn_reconcile_wire_fzn_reconcile_ids_from_set(v, (uint32_t)from);
	fzn_reconcile_wire_fzn_reconcile_ids_count_set(&out, v, (uint16_t)put);
	if (put) {
		if (fzn_reconcile_wire_fzn_reconcile_ids_ids_at(v, 0u, &first) != SITU_OK)
			return 0;
		at = situ_base(first);
	}
	for (i = 0, total = 0; at && i < n; i++)
		if (fzn_bucket_wanted(wanted, fzn_bucket_of(served_ids[i], 0u, buckets)) && total++ >= from && put) {
			memcpy(at, served_ids[i], FZN_HOLDINGS_ID_LEN);
			at += FZN_HOLDINGS_ID_LEN;
			put--;
		}
	return len;
}

struct serving {
	const uint8_t *wanted;  /* the ids asked for */
	size_t n_wanted;
	uint8_t *reply;
	size_t at, cap, count;
};

static int serve_one(void *ctx, const uint8_t id[FZN_HOLDINGS_ID_LEN], const uint8_t *object,
                     size_t len)
{
	struct serving *s = (struct serving *)ctx;
	size_t i;

	for (i = 0; i < s->n_wanted; i++)
		if (memcmp(s->wanted + (i * FZN_HOLDINGS_ID_LEN), id, FZN_HOLDINGS_ID_LEN) == 0)
			break;
	if (i == s->n_wanted || len > FZN_RECONCILE_OBJECT_MAX)
		return 1;
	/* AS MANY AS FIT: the asker asks again for the rest. */
	if (s->cap - s->at < 2u + len)
		return 0;
	fzn_put_be16(s->reply + s->at, (uint16_t)len);
	memcpy(s->reply + s->at + 2u, object, len);
	s->at += 2u + len;
	s->count++;
	return 1;
}

static size_t answer_objects(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash,
                             const uint8_t *request, size_t request_len, uint8_t *reply,
                             size_t reply_cap)
{
	struct serving s;
	size_t n;
	situ_msg_t m, out;
	situ_view_t q, v, first;
	uint32_t need = 0;
	uint8_t cls;

	/* THE QUERY READ AS THE SCHEMA SAYS, sec 1391: a class of at most 8,
	 * 1 to 32 ids and EXACTLY THEM. */
	if (request_len < FZN_RECONCILE_OBJECTS_QUERY_HEAD_LEN || request_len > UINT32_MAX
	    || reply_cap < FZN_RECONCILE_OBJECTS_HEAD_LEN
	    || fzn_reconcile_wire_fzn_reconcile_objects_query_required(request, (uint32_t)request_len, &need) != SITU_OK
	    || need != request_len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_reconcile_wire_fzn_reconcile_objects_query_view(&m, 0u, (uint32_t)request_len, &q) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_objects_query_validate(q) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_objects_query_ids_at(q, 0u, &first) != SITU_OK)
		return 0;
	cls = fzn_reconcile_wire_fzn_reconcile_objects_query_class_get(q);
	n = fzn_reconcile_wire_fzn_reconcile_objects_query_count_get(q);
	if (n > FZN_RECONCILE_ASK_MAX)
		return 0;
	s.wanted = situ_base(first);
	s.n_wanted = n;
	s.reply = reply;
	s.at = FZN_RECONCILE_OBJECTS_HEAD_LEN;
	s.cap = reply_cap;
	s.count = 0;
	if (fzn_holdings_each(store, hash, (fzn_holdings_class_t)cls, serve_one, &s, NULL)
	    != FZN_HOLDINGS_OK)
		return 0;
	/* THE HEAD WRITTEN THROUGH ITS VIEW, sec 1391, the objects already in
	 * their places, each written as it was found. */
	situ_msg_init(&out, reply, (uint32_t)s.at);
	if (fzn_reconcile_wire_fzn_reconcile_objects_view(&out, 0u, (uint32_t)s.at, &v) != SITU_OK)
		return 0;
	fzn_reconcile_wire_fzn_reconcile_objects_version_set(v, (uint8_t)FZN_CMD_RECONCILE);
	fzn_reconcile_wire_fzn_reconcile_objects_type_set(v, FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_OBJECTS);
	fzn_reconcile_wire_fzn_reconcile_objects_class_set(v, cls);
	fzn_reconcile_wire_fzn_reconcile_objects_count_set(&out, v, (uint16_t)s.count);
	return s.at;
}

/* A STREAM'S BASE, the id below it, and its spine from `from`: as many
 * entries as fit, up to what this journal has received -- from the spine
 * below its base and from the records above it, so a peer that cut less is
 * a witness to a bridge another peer serves (sec 557) -- stopping at the
 * first it cannot give. */
static size_t answer_base(fzn_node_journal_t *journal, const uint8_t *request, size_t request_len,
                          uint8_t *reply, size_t reply_cap)
{
	uint8_t below[FZN_RECORD_ID_LEN];
	uint64_t base, from, seq, received;
	size_t at = FZN_RECONCILE_BASE_HEAD_LEN, count = 0;
	uint32_t stream;
	const uint8_t *issuer;
	situ_msg_t m, out;
	situ_view_t q, v;

	/* THE QUERY READ AS THE SCHEMA SAYS, sec 1391: a `from` of at least 1. */
	if (!journal || request_len != FZN_RECONCILE_BASE_QUERY_LEN
	    || reply_cap < FZN_RECONCILE_BASE_HEAD_LEN)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_reconcile_wire_fzn_reconcile_base_query_view(&m, 0u, &q) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_base_query_validate(q) != SITU_OK)
		return 0;
	issuer = fzn_reconcile_wire_fzn_reconcile_base_query_issuer_ptr(q);
	stream = fzn_reconcile_wire_fzn_reconcile_base_query_stream_get(q);
	from = fzn_reconcile_wire_fzn_reconcile_base_query_from_get(q);
	base = fzn_node_journal_base_below(journal, issuer, stream, below);
	received = fzn_node_journal_received(journal, issuer, stream);
	if (stream == FZN_NODE_JOURNAL_STREAM)
		for (seq = from; seq <= received && count < 0xffffu
		                 && reply_cap - at >= FZN_NODE_JOURNAL_SPINE_ENTRY;
		     seq++) {
			if (!fzn_node_journal_spine_entry(journal, issuer, seq, reply + at))
				break;
			at += FZN_NODE_JOURNAL_SPINE_ENTRY;
			count++;
		}
	/* THE HEAD WRITTEN THROUGH ITS VIEW, sec 1391, the spine already in
	 * its place. */
	situ_msg_init(&out, reply, (uint32_t)at);
	if (fzn_reconcile_wire_fzn_reconcile_base_view(&out, 0u, (uint32_t)at, &v) != SITU_OK)
		return 0;
	fzn_reconcile_wire_fzn_reconcile_base_version_set(v, (uint8_t)FZN_CMD_RECONCILE);
	fzn_reconcile_wire_fzn_reconcile_base_type_set(v, FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_BASE);
	fzn_reconcile_wire_fzn_reconcile_base_base_set(v, base);
	memcpy(fzn_reconcile_wire_fzn_reconcile_base_below_ptr(v), below, sizeof(below));
	fzn_reconcile_wire_fzn_reconcile_base_from_set(v, from);
	fzn_reconcile_wire_fzn_reconcile_base_count_set(&out, v, (uint16_t)count);
	return at;
}

/* ---- append-only kinds, by bucket, sec 564 --------------------------------- */

/* Every bucket of a kind, the answer's, in a list grown to fit (sec 791).
 * Not the round's: a round lists none of its own, asking for each of the
 * peer's in turn. */
static fzn_bucket_t *served_buckets;
static size_t served_room;

static int served(const fzn_reconcile_gate_t *gate, uint8_t kind,
                  const uint8_t subject[FZN_PUBKEY_LEN])
{
	return !gate || (gate->serves && gate->serves(gate->ctx, (fzn_buckets_kind_t)kind, subject));
}

static size_t answer_buckets(const fzn_buckets_t *b, const fzn_reconcile_gate_t *gate,
                             const uint8_t *request, size_t request_len, uint8_t *reply,
                             size_t reply_cap)
{
	size_t n = 0, from, count, room, i, at = FZN_RECONCILE_BUCKETS_HEAD_LEN;
	situ_msg_t m, out;
	situ_view_t q, v, e;
	uint8_t kind;

	/* THE QUERY READ AS THE SCHEMA SAYS, sec 1389: a kind of at most 3
	 * the generated validate's. */
	if (request_len != FZN_RECONCILE_BUCKETS_QUERY_LEN || reply_cap < FZN_RECONCILE_BUCKETS_HEAD_LEN)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_reconcile_wire_fzn_reconcile_buckets_query_view(&m, 0u, &q) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_buckets_query_validate(q) != SITU_OK)
		return 0;
	kind = fzn_reconcile_wire_fzn_reconcile_buckets_query_kind_get(q);
	/* TOO MANY TO LIST answers a count this cannot reach and no buckets,
	 * so the asker counts it full rather than taking a part for the whole. */
	switch (fzn_buckets_list_all(b, (fzn_buckets_kind_t)kind, &served_buckets,
	                             &served_room, &n)) {
	case FZN_BUCKETS_OK:
		break;
	case FZN_BUCKETS_FULL:
		n = COUNT_FULL;
		break;
	default:
		return 0;
	}
	/* ONLY WHAT THE CALLER MAY HOLD, before paging, so the positions it
	 * pages by are the same each time it asks. */
	if (n != COUNT_FULL && gate) {
		size_t kept = 0;

		for (i = 0; i < n; i++)
			if (served(gate, kind, served_buckets[i].subject))
				served_buckets[kept++] = served_buckets[i];
		n = kept;
	}
	from = fzn_reconcile_wire_fzn_reconcile_buckets_query_from_get(q);
	count = n != COUNT_FULL && from < n ? n - from : 0u;
	room = (reply_cap - FZN_RECONCILE_BUCKETS_HEAD_LEN) / FZN_RECONCILE_BUCKET_LEN;
	if (count > room)
		count = room;
	/* THE PAGE WRITTEN THROUGH ITS VIEW, sec 1389: its length known first,
	 * the count before the buckets so each is found in its place. */
	at = FZN_RECONCILE_BUCKETS_HEAD_LEN + count * FZN_RECONCILE_BUCKET_LEN;
	memset(reply, 0, at);
	situ_msg_init(&out, reply, (uint32_t)at);
	if (fzn_reconcile_wire_fzn_reconcile_buckets_view(&out, 0u, (uint32_t)at, &v) != SITU_OK)
		return 0;
	fzn_reconcile_wire_fzn_reconcile_buckets_version_set(v, (uint8_t)FZN_CMD_RECONCILE);
	fzn_reconcile_wire_fzn_reconcile_buckets_type_set(v, FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_BUCKETS);
	fzn_reconcile_wire_fzn_reconcile_buckets_kind_set(v, kind);
	fzn_reconcile_wire_fzn_reconcile_buckets_total_set(v, (uint32_t)n);
	fzn_reconcile_wire_fzn_reconcile_buckets_from_set(v, (uint32_t)from);
	fzn_reconcile_wire_fzn_reconcile_buckets_count_set(&out, v, (uint16_t)count);
	for (i = 0; i < count; i++) {
		const fzn_bucket_t *k = &served_buckets[from + i];

		if (fzn_reconcile_wire_fzn_reconcile_buckets_buckets_at(v, (uint32_t)i, &e) != SITU_OK)
			return 0;
		memcpy(fzn_reconcile_wire_fzn_reconcile_bucket_subject_ptr(e), k->subject, FZN_PUBKEY_LEN);
		fzn_reconcile_wire_fzn_reconcile_bucket_month_set(e, k->month);
		fzn_reconcile_wire_fzn_reconcile_bucket_count_set(e, k->count);
		memcpy(fzn_reconcile_wire_fzn_reconcile_bucket_digest_ptr(e), k->digest, FZN_BUCKETS_ID_LEN);
	}
	return at;
}

static size_t answer_bucket_ids(const fzn_buckets_t *b, const fzn_reconcile_gate_t *gate,
                                const uint8_t *request, size_t request_len, uint8_t *reply,
                                size_t reply_cap)
{
	uint64_t total = 0;
	size_t count = 0, room, len;
	uint32_t month, from;
	situ_msg_t m, out;
	situ_view_t q, v;
	const uint8_t *subject;
	uint8_t kind;

	/* THE QUERY READ AS THE SCHEMA SAYS, sec 1389. */
	if (request_len != FZN_RECONCILE_BUCKET_IDS_QUERY_LEN || reply_cap < FZN_RECONCILE_BUCKET_IDS_HEAD_LEN)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_reconcile_wire_fzn_reconcile_bucket_ids_query_view(&m, 0u, &q) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_bucket_ids_query_validate(q) != SITU_OK)
		return 0;
	kind = fzn_reconcile_wire_fzn_reconcile_bucket_ids_query_kind_get(q);
	subject = fzn_reconcile_wire_fzn_reconcile_bucket_ids_query_subject_ptr(q);
	month = fzn_reconcile_wire_fzn_reconcile_bucket_ids_query_month_get(q);
	from = fzn_reconcile_wire_fzn_reconcile_bucket_ids_query_from_get(q);
	room = (reply_cap - FZN_RECONCILE_BUCKET_IDS_HEAD_LEN) / FZN_BUCKETS_ID_LEN;
	if (room > 0xffffu)
		room = 0xffffu;
	/* A BUCKET THE CALLER MAY NOT HOLD names no ids, as one not held. */
	if (served(gate, kind, subject)
	    && (fzn_buckets_ids(b, (fzn_buckets_kind_t)kind, subject, month, from,
	                        (uint8_t(*)[FZN_BUCKETS_ID_LEN])(reply
	                                                         + FZN_RECONCILE_BUCKET_IDS_HEAD_LEN),
	                        room, &count, &total)
	                != FZN_BUCKETS_OK
	        || total > 0xffffffffu))
		return 0;
	/* THE HEAD WRITTEN THROUGH ITS VIEW, sec 1389, the ids already in
	 * their place. */
	len = FZN_RECONCILE_BUCKET_IDS_HEAD_LEN + count * FZN_BUCKETS_ID_LEN;
	situ_msg_init(&out, reply, (uint32_t)len);
	if (fzn_reconcile_wire_fzn_reconcile_bucket_ids_view(&out, 0u, (uint32_t)len, &v) != SITU_OK)
		return 0;
	fzn_reconcile_wire_fzn_reconcile_bucket_ids_version_set(v, (uint8_t)FZN_CMD_RECONCILE);
	fzn_reconcile_wire_fzn_reconcile_bucket_ids_type_set(v, FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_BUCKET_IDS);
	fzn_reconcile_wire_fzn_reconcile_bucket_ids_kind_set(v, kind);
	memcpy(fzn_reconcile_wire_fzn_reconcile_bucket_ids_subject_ptr(v), subject, FZN_PUBKEY_LEN);
	fzn_reconcile_wire_fzn_reconcile_bucket_ids_month_set(v, month);
	fzn_reconcile_wire_fzn_reconcile_bucket_ids_total_set(v, (uint32_t)total);
	fzn_reconcile_wire_fzn_reconcile_bucket_ids_from_set(v, from);
	fzn_reconcile_wire_fzn_reconcile_bucket_ids_count_set(&out, v, (uint16_t)count);
	return len;
}

static void bucket_ids_query(uint8_t request[FZN_RECONCILE_BUCKET_IDS_QUERY_LEN], uint8_t kind,
                             const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month, uint32_t from);

/* THE LISTS OF MANY BUCKETS, sec 2278: each answered as `answer_bucket_ids` answers it alone,
 * and none so long that it leaves the others no room. */
static size_t answer_lists(const fzn_buckets_t *b, const fzn_reconcile_gate_t *gate, const uint8_t *request,
                           size_t request_len, uint8_t *reply, size_t reply_cap)
{
	const size_t most = FZN_RECONCILE_BUCKET_IDS_HEAD_LEN + (FZN_RECONCILE_LIST_SHORT + 1u) * FZN_BUCKETS_ID_LEN;
	uint8_t one[FZN_RECONCILE_BUCKET_IDS_QUERY_LEN], kind;
	size_t at = FZN_RECONCILE_LISTS_HEAD_LEN, k, n, len;
	uint32_t need = 0;
	situ_msg_t m;
	situ_view_t v, e;

	if (request_len < FZN_RECONCILE_LISTS_QUERY_HEAD_LEN || request_len > FZN_RECONCILE_REQUEST_MAX
	    || fzn_reconcile_wire_fzn_reconcile_lists_query_required(request, (uint32_t)request_len, &need) != SITU_OK
	    || need != request_len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_reconcile_wire_fzn_reconcile_lists_query_view(&m, 0u, (uint32_t)request_len, &v) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_lists_query_validate(v) != SITU_OK)
		return 0;
	kind = fzn_reconcile_wire_fzn_reconcile_lists_query_kind_get(v);
	n = fzn_reconcile_wire_fzn_reconcile_lists_query_count_get(v);
	for (k = 0; k < n && at + 4u + FZN_RECONCILE_BUCKET_IDS_HEAD_LEN + FZN_BUCKETS_ID_LEN <= reply_cap; k++) {
		const size_t room = reply_cap - at - 4u;

		if (fzn_reconcile_wire_fzn_reconcile_lists_query_wanted_at(v, (uint32_t)k, &e) != SITU_OK)
			return 0;
		bucket_ids_query(one, kind, fzn_reconcile_wire_fzn_reconcile_list_from_subject_ptr(e),
		                 fzn_reconcile_wire_fzn_reconcile_list_from_month_get(e),
		                 fzn_reconcile_wire_fzn_reconcile_list_from_from_get(e));
		len = answer_bucket_ids(b, gate, one, sizeof(one), reply + at + 4u, room < most ? room : most);
		if (!len)
			return 0;
		fzn_put_be32(reply + at, (uint32_t)len);
		at += 4u + len;
	}
	if (!k)
		return 0;
	reply[0] = (uint8_t)FZN_CMD_RECONCILE;
	reply[1] = (uint8_t)FZN_RECONCILE_LISTS;
	reply[2] = (uint8_t)k;
	return at;
}

static uint8_t served_item[FZN_BUCKETS_ITEM_MAX];

/* WHETHER ITS KIND CAN STILL READ AN ITEM IT KEEPS, sec 600: its last
 * byte, through `filer` -- the last, since a kind may make the first up, as
 * the logs kind does a segment's name. One whose file is gone is not held,
 * however its row reads -- else a keeper that lost a piece would be counted
 * holding it, and refuse it back as held already. */
static int readable(const fzn_reconcile_filer_t *filer, const uint8_t *ref, size_t ref_len,
                    uint64_t size)
{
	uint8_t probe;

	return filer && filer->read && size > 0u
	       && filer->read(filer->ctx, ref, ref_len, size - 1u, &probe, 1u);
}

/* PAST ANY END: whether an item is held, asked for its length and no byte. */
#define HOLDS_ASKED_AT 0xffffffffu

static size_t answer_item(const fzn_reconcile_server_t *srv, const fzn_buckets_t *b,
                          const fzn_reconcile_gate_t *gate, const uint8_t *request,
                          size_t request_len, uint8_t *reply, size_t reply_cap)
{
	uint8_t subject[FZN_PUBKEY_LEN], ref[FZN_BUCKETS_REF_MAX];
	size_t len = 0, n = 0, ref_len = 0;
	uint64_t size = 0;
	uint32_t offset;
	fzn_buckets_err_t err;
	const struct fzn_reconcile_filer *kind_filer;
	situ_msg_t m, out;
	situ_view_t q, v;
	const uint8_t *id;
	uint8_t kind;

	/* THE QUERY READ AS THE SCHEMA SAYS, sec 1389. */
	if (request_len != FZN_RECONCILE_ITEM_QUERY_LEN || reply_cap < FZN_RECONCILE_ITEM_HEAD_LEN)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_reconcile_wire_fzn_reconcile_item_query_view(&m, 0u, &q) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_item_query_validate(q) != SITU_OK)
		return 0;
	kind = fzn_reconcile_wire_fzn_reconcile_item_query_kind_get(q);
	id = fzn_reconcile_wire_fzn_reconcile_item_query_id_ptr(q);
	offset = fzn_reconcile_wire_fzn_reconcile_item_query_offset_get(q);
	err = fzn_buckets_item(b, (fzn_buckets_kind_t)kind, id, served_item,
	                       sizeof(served_item), &len, subject, NULL);
	if (err != FZN_BUCKETS_OK && err != FZN_BUCKETS_ABSENT && err != FZN_BUCKETS_LARGE)
		return 0;
	kind_filer = srv ? srv->takers[kind] : NULL;
	/* ONE ITS KIND KEEPS is read through the kind, sec 570; a kind that
	 * cannot read it serves it as not held. */
	if (err == FZN_BUCKETS_LARGE) {
		if (!kind_filer || !kind_filer->read
		    || fzn_buckets_ref(b, (fzn_buckets_kind_t)kind, id, ref, &ref_len, &size)
		               != FZN_BUCKETS_OK
		    || !readable(kind_filer, ref, ref_len, size))
			size = 0;
		len = (size_t)size;
	}
	if (err != FZN_BUCKETS_ABSENT && !served(gate, kind, subject)
	    && !(gate && gate->serves_item && gate->serves_item(gate->ctx, (fzn_buckets_kind_t)kind, subject, id)))
		len = 0;
	if (offset == HOLDS_ASKED_AT && len && gate && gate->going && gate->going(gate->ctx, (fzn_buckets_kind_t)kind, id))
		len = 0;
	/* NOT HELD answers 0 of 0; an offset past the end, nothing of all. */
	if (offset < len) {
		n = len - offset;
		if (n > reply_cap - FZN_RECONCILE_ITEM_HEAD_LEN)
			n = reply_cap - FZN_RECONCILE_ITEM_HEAD_LEN;
		if (n > 0xffffu)
			n = 0xffffu;
		if (err == FZN_BUCKETS_LARGE) {
			if (!kind_filer->read(kind_filer->ctx, ref, ref_len, offset,
			                      reply + FZN_RECONCILE_ITEM_HEAD_LEN, n))
				return 0;
		} else {
			memcpy(reply + FZN_RECONCILE_ITEM_HEAD_LEN, served_item + offset, n);
		}
	}
	/* THE HEAD WRITTEN THROUGH ITS VIEW, sec 1389, the bytes already in
	 * their place. */
	situ_msg_init(&out, reply, (uint32_t)(FZN_RECONCILE_ITEM_HEAD_LEN + n));
	if (fzn_reconcile_wire_fzn_reconcile_item_view(&out, 0u, (uint32_t)(FZN_RECONCILE_ITEM_HEAD_LEN + n), &v) != SITU_OK)
		return 0;
	fzn_reconcile_wire_fzn_reconcile_item_version_set(v, (uint8_t)FZN_CMD_RECONCILE);
	fzn_reconcile_wire_fzn_reconcile_item_type_set(v, FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_ITEM);
	fzn_reconcile_wire_fzn_reconcile_item_kind_set(v, kind);
	memcpy(fzn_reconcile_wire_fzn_reconcile_item_id_ptr(v), id, FZN_BUCKETS_ID_LEN);
	fzn_reconcile_wire_fzn_reconcile_item_total_set(v, (uint32_t)len);
	fzn_reconcile_wire_fzn_reconcile_item_offset_set(v, offset);
	fzn_reconcile_wire_fzn_reconcile_item_len_set(&out, v, (uint16_t)n);
	return FZN_RECONCILE_ITEM_HEAD_LEN + n;
}

/* ---- push, the receiver's half, sec 569 ---------------------------------- */

/* PIECES HELD OF ITEMS PUSHED, one per sender and item: a push resumes from
 * what is held, and a slot wanted when all are taken is the oldest's. */
static struct staged {
	int used;
	uint64_t age;
	uint8_t sender[FZN_PUBKEY_LEN];
	uint8_t kind;
	uint8_t id[FZN_BUCKETS_ID_LEN];
	uint32_t total, held;
	uint8_t bytes[FZN_BUCKETS_ITEM_MAX];
} staged[FZN_RECONCILE_STAGED_MAX];
static uint64_t staged_clock;

/* MANY ITEMS OF ONE BUCKET, sec 2253: of each place wanted its bytes, or that nothing is behind
 * it -- let go by this host's rules, or not the caller's to have -- or that it is asked for
 * alone. As many as fit. A listed id let go was one ask to be told so, and an item was one ask
 * to be given it. */
static size_t answer_items(const fzn_buckets_t *b, const fzn_reconcile_gate_t *gate, const uint8_t *request,
                           size_t request_len, uint8_t *reply, size_t reply_cap)
{
	static uint8_t ids[FZN_RECONCILE_MANY_MAX][FZN_BUCKETS_ID_LEN];
	uint8_t subject[FZN_PUBKEY_LEN];
	const uint8_t *want;
	size_t at = FZN_RECONCILE_ITEMS_HEAD_LEN, n = 0, i, count = 0;
	uint64_t total = 0;
	situ_msg_t m, out;
	situ_view_t q, v;
	fzn_buckets_kind_t kind;

	if (request_len != FZN_RECONCILE_ITEMS_QUERY_LEN || reply_cap < FZN_RECONCILE_ITEMS_HEAD_LEN)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_reconcile_wire_fzn_reconcile_items_query_view(&m, 0u, &q) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_items_query_validate(q) != SITU_OK)
		return 0;
	kind = (fzn_buckets_kind_t)fzn_reconcile_wire_fzn_reconcile_items_query_kind_get(q);
	want = fzn_reconcile_wire_fzn_reconcile_items_query_want_ptr(q);
	if (fzn_buckets_ids(b, kind, fzn_reconcile_wire_fzn_reconcile_items_query_subject_ptr(q),
	                    fzn_reconcile_wire_fzn_reconcile_items_query_month_get(q),
	                    fzn_reconcile_wire_fzn_reconcile_items_query_from_get(q), ids, FZN_RECONCILE_MANY_MAX, &n, &total)
	    != FZN_BUCKETS_OK)
		return 0;
	/* ANOTHER LIST than the caller was given: none of it. */
	if (n && memcmp(ids[0], fzn_reconcile_wire_fzn_reconcile_items_query_first_ptr(q), FZN_BUCKETS_ID_LEN) != 0)
		n = 0;
	for (i = 0; i < n; i++) {
		fzn_reconcile_wire_fzn_reconcile_many_t what = FZN_RECONCILE_WIRE_FZN_RECONCILE_MANY_WHOLE;
		fzn_buckets_err_t err;
		size_t len = 0;

		if (!(want[i / 8u] >> (i % 8u) & 1u))
			continue;
		err = fzn_buckets_item(b, kind, ids[i], served_item, sizeof(served_item), &len, subject, NULL);
		if (err == FZN_BUCKETS_ABSENT
		    || (err == FZN_BUCKETS_OK && !served(gate, (uint8_t)kind, subject)
		        && !(gate && gate->serves_item && gate->serves_item(gate->ctx, kind, subject, ids[i])))) {
			what = FZN_RECONCILE_WIRE_FZN_RECONCILE_MANY_NOTHING;
			len = 0;
		} else if (err != FZN_BUCKETS_OK || len > 0xffffu
		           || FZN_RECONCILE_ITEMS_HEAD_LEN + FZN_RECONCILE_ONE_HEAD_LEN + len > reply_cap) {
			what = FZN_RECONCILE_WIRE_FZN_RECONCILE_MANY_ALONE;
			len = 0;
		}
		if (at + FZN_RECONCILE_ONE_HEAD_LEN + len > reply_cap)
			break;
		reply[at] = (uint8_t)what;
		fzn_put_be16(reply + at + 1u, (uint16_t)len);
		if (len)
			memcpy(reply + at + FZN_RECONCILE_ONE_HEAD_LEN, served_item, len);
		at += FZN_RECONCILE_ONE_HEAD_LEN + len;
		count++;
	}
	/* THE HEAD WRITTEN THROUGH ITS VIEW, the items already in their places. */
	situ_msg_init(&out, reply, (uint32_t)at);
	if (fzn_reconcile_wire_fzn_reconcile_items_view(&out, 0u, (uint32_t)at, &v) != SITU_OK)
		return 0;
	fzn_reconcile_wire_fzn_reconcile_items_version_set(v, (uint8_t)FZN_CMD_RECONCILE);
	fzn_reconcile_wire_fzn_reconcile_items_type_set(v, FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_ITEMS);
	fzn_reconcile_wire_fzn_reconcile_items_kind_set(v, (uint8_t)kind);
	fzn_reconcile_wire_fzn_reconcile_items_from_set(v, fzn_reconcile_wire_fzn_reconcile_items_query_from_get(q));
	fzn_reconcile_wire_fzn_reconcile_items_count_set(&out, v, (uint16_t)count);
	return at;
}

/* HOW A PUSH IS ANSWERED, sec 2102: ITEM_TOOK to an ITEM_PUT; ITEM_TOOK_RULED
 * to an ITEM_PUT_RULED, naming the rule its kind took the piece for where it
 * took it. */
struct took_form {
	int ruled;
	int named;
	uint8_t rule[FZN_RECONCILE_RULE_LEN];
};

static size_t answer_took(const struct took_form *form, uint8_t *reply, size_t reply_cap, uint8_t kind,
                          const uint8_t *id, fzn_reconcile_took_t took, uint32_t held)
{
	static const uint8_t none[FZN_RECONCILE_RULE_LEN];
	uint32_t wrote = 0;

	if (form->ruled) {
		if (reply_cap < FZN_RECONCILE_ITEM_TOOK_RULED_LEN
		    || fzn_reconcile_wire_fzn_reconcile_item_took_ruled_build(
		               reply, FZN_RECONCILE_ITEM_TOOK_RULED_LEN, (uint8_t)FZN_CMD_RECONCILE,
		               FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_ITEM_TOOK_RULED, kind, id,
		               (fzn_reconcile_wire_fzn_reconcile_took_t)took, held, form->named ? 1u : 0u,
		               form->named ? form->rule : none, &wrote)
		               != SITU_OK)
			return 0;
		return FZN_RECONCILE_ITEM_TOOK_RULED_LEN;
	}
	if (reply_cap < FZN_RECONCILE_ITEM_TOOK_LEN
	    || fzn_reconcile_wire_fzn_reconcile_item_took_build(reply, FZN_RECONCILE_ITEM_TOOK_LEN, (uint8_t)FZN_CMD_RECONCILE,
	                                                        FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_ITEM_TOOK, kind, id,
	                                                        (fzn_reconcile_wire_fzn_reconcile_took_t)took, held, &wrote)
	               != SITU_OK)
		return 0;
	return FZN_RECONCILE_ITEM_TOOK_LEN;
}

static struct staged *staged_for(const uint8_t *sender, uint8_t kind, const uint8_t *id)
{
	size_t i;

	for (i = 0; i < FZN_RECONCILE_STAGED_MAX; i++)
		if (staged[i].used && staged[i].kind == kind
		    && memcmp(staged[i].sender, sender, FZN_PUBKEY_LEN) == 0
		    && memcmp(staged[i].id, id, FZN_BUCKETS_ID_LEN) == 0)
			return &staged[i];
	return NULL;
}

static struct staged *staged_take(void)
{
	struct staged *oldest = &staged[0];
	size_t i;

	for (i = 0; i < FZN_RECONCILE_STAGED_MAX; i++) {
		if (!staged[i].used)
			return &staged[i];
		if (staged[i].age < oldest->age)
			oldest = &staged[i];
	}
	return oldest;
}

static void staged_free(struct staged *st)
{
	if (st->total <= FZN_BUCKETS_ITEM_MAX)
		memset(st->bytes, 0, st->held);
	st->used = 0;
}

/* A LARGE ITEM HELD BY ITS ROW WHOSE BYTES ARE GONE, sec 600: taken again
 * when pushed. One let go is not lost -- its kind let it go, and it stays
 * held so nothing brings it back. */
static int lost(const fzn_buckets_t *b, const fzn_reconcile_filer_t *taker, uint8_t kind,
                const uint8_t id[FZN_BUCKETS_ID_LEN])
{
	uint8_t ref[FZN_BUCKETS_REF_MAX];
	size_t ref_len = 0;
	uint64_t size = 0;

	return fzn_buckets_ref(b, (fzn_buckets_kind_t)kind, id, ref, &ref_len, &size)
	               == FZN_BUCKETS_OK
	       && !readable(taker, ref, ref_len, size);
}

static size_t answer_put(const fzn_reconcile_server_t *srv, const uint8_t *request,
                         size_t request_len, uint8_t *reply, size_t reply_cap)
{
	const struct fzn_reconcile_filer *taker;
	fzn_buckets_t b = { srv->store, srv->hash };
	const uint8_t *subject, *id, *bytes;
	uint8_t kind, got[FZN_BUCKETS_ID_LEN];
	uint32_t month, total, offset, need = 0;
	struct staged *st;
	struct took_form form;
	size_t n;
	situ_msg_t m;
	situ_view_t v;

	/* THE PIECE READ AS THE SCHEMA SAYS, sec 1389: a kind of at most 3, a
	 * total of 1 to 64 MiB and EXACTLY ITS BYTES; that they lie inside the
	 * item, the codec's. ITEM_PUT_RULED is the same piece, its pusher asking
	 * which rule takes it (sec 2102). */
	memset(&form, 0, sizeof(form));
	form.ruled = request_len >= 2u && request[1] == (uint8_t)FZN_RECONCILE_ITEM_PUT_RULED;
	if (request_len < FZN_RECONCILE_ITEM_PUT_HEAD_LEN || request_len > UINT32_MAX)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (form.ruled) {
		if (fzn_reconcile_wire_fzn_reconcile_item_put_ruled_required(request, (uint32_t)request_len, &need) != SITU_OK
		    || need != request_len
		    || fzn_reconcile_wire_fzn_reconcile_item_put_ruled_view(&m, 0u, (uint32_t)request_len, &v) != SITU_OK
		    || fzn_reconcile_wire_fzn_reconcile_item_put_ruled_validate(v) != SITU_OK)
			return 0;
		kind = fzn_reconcile_wire_fzn_reconcile_item_put_ruled_kind_get(v);
		subject = fzn_reconcile_wire_fzn_reconcile_item_put_ruled_subject_ptr(v);
		id = fzn_reconcile_wire_fzn_reconcile_item_put_ruled_id_ptr(v);
		month = fzn_reconcile_wire_fzn_reconcile_item_put_ruled_month_get(v);
		total = fzn_reconcile_wire_fzn_reconcile_item_put_ruled_total_get(v);
		offset = fzn_reconcile_wire_fzn_reconcile_item_put_ruled_offset_get(v);
		n = fzn_reconcile_wire_fzn_reconcile_item_put_ruled_len_get(v);
		bytes = fzn_reconcile_wire_fzn_reconcile_item_put_ruled_bytes_ptr(v);
	} else {
		if (fzn_reconcile_wire_fzn_reconcile_item_put_required(request, (uint32_t)request_len, &need) != SITU_OK
		    || need != request_len
		    || fzn_reconcile_wire_fzn_reconcile_item_put_view(&m, 0u, (uint32_t)request_len, &v) != SITU_OK
		    || fzn_reconcile_wire_fzn_reconcile_item_put_validate(v) != SITU_OK)
			return 0;
		kind = fzn_reconcile_wire_fzn_reconcile_item_put_kind_get(v);
		subject = fzn_reconcile_wire_fzn_reconcile_item_put_subject_ptr(v);
		id = fzn_reconcile_wire_fzn_reconcile_item_put_id_ptr(v);
		month = fzn_reconcile_wire_fzn_reconcile_item_put_month_get(v);
		total = fzn_reconcile_wire_fzn_reconcile_item_put_total_get(v);
		offset = fzn_reconcile_wire_fzn_reconcile_item_put_offset_get(v);
		n = fzn_reconcile_wire_fzn_reconcile_item_put_len_get(v);
		bytes = fzn_reconcile_wire_fzn_reconcile_item_put_bytes_ptr(v);
	}
	if (total > FZN_BUCKETS_LARGE_MAX || offset > total || n > total - offset)
		return 0;
	taker = srv->takers[kind];
	/* A NODE THAT TAKES NO PUSHES OF THE KIND, or none so large, says so,
	 * rather than falling through. */
	if (!taker || !taker->file || !srv->sender
	    || (total > FZN_BUCKETS_ITEM_MAX && (!taker->stage || !taker->finish)))
		return answer_took(&form, reply, reply_cap, kind, id, FZN_RECONCILE_TOOK_NOT_WANTED, 0u);
	st = staged_for(srv->sender, kind, id);
	/* JUDGED BEFORE ANY BYTE IS KEPT: held already, a bucket let go, or one
	 * this node's rules would not hold. */
	if (!st) {
		if (fzn_buckets_has(&b, (fzn_buckets_kind_t)kind, id) && !lost(&b, taker, kind, id))
			return answer_took(&form, reply, reply_cap, kind, id, FZN_RECONCILE_TOOK_HELD, 0u);
		if (fzn_buckets_gone(&b, (fzn_buckets_kind_t)kind, subject, month)
		    || (taker->wanted && !taker->wanted(taker->ctx, subject, month)))
			return answer_took(&form, reply, reply_cap, kind, id, FZN_RECONCILE_TOOK_NOT_WANTED,
			                   0u);
		/* AN EMPTY FIRST PIECE asks only where to start: nothing is staged
		 * until bytes come. */
		if (offset != 0u || n == 0u)
			return answer_took(&form, reply, reply_cap, kind, id, FZN_RECONCILE_TOOK_MORE, 0u);
		st = staged_take();
		if (st->used)
			staged_free(st);
		st->used = 1;
		memcpy(st->sender, srv->sender, FZN_PUBKEY_LEN);
		st->kind = kind;
		memcpy(st->id, id, FZN_BUCKETS_ID_LEN);
		st->total = total;
		st->held = 0u;
	}
	st->age = ++staged_clock;
	/* ONE ITEM, ONE LENGTH, in order: anything else is answered with what
	 * is held, and the pusher goes on from there. */
	if (total != st->total) {
		staged_free(st);
		return answer_took(&form, reply, reply_cap, kind, id, FZN_RECONCILE_TOOK_MORE, 0u);
	}
	if (offset != st->held)
		return answer_took(&form, reply, reply_cap, kind, id, FZN_RECONCILE_TOOK_MORE, st->held);
	/* TAKEN FOR A RULE HERE, sec 2099: the kind counts the piece against it,
	 * and names it to a pusher that asked (sec 2102). */
	if (taker->pushed)
		form.named = taker->pushed(taker->ctx, subject, month, form.rule) == 1;
	/* A LARGE ITEM'S PIECES go to its kind, sec 570; this keeps only how
	 * far it is. */
	if (st->total > FZN_BUCKETS_ITEM_MAX) {
		if (!taker->stage(taker->ctx, id, st->total, st->held,
		                  bytes, n)) {
			staged_free(st);
			return answer_took(&form, reply, reply_cap, kind, id, FZN_RECONCILE_TOOK_REFUSED, 0u);
		}
	} else {
		memcpy(st->bytes + st->held, bytes, n);
	}
	st->held += (uint32_t)n;
	if (st->held < st->total)
		return answer_took(&form, reply, reply_cap, kind, id, FZN_RECONCILE_TOOK_MORE, st->held);
	if (st->total > FZN_BUCKETS_ITEM_MAX) {
		fzn_node_apply_outcome_t out = taker->finish(taker->ctx, subject, month, id, st->total);

		st->held = 0u;
		staged_free(st);
		return answer_took(&form, reply, reply_cap, kind, id,
		                   out == FZN_NODE_APPLY_APPLIED || out == FZN_NODE_APPLY_WAITING
		                           ? FZN_RECONCILE_TOOK_KEPT
		                           : FZN_RECONCILE_TOOK_REFUSED,
		                   out == FZN_NODE_APPLY_APPLIED || out == FZN_NODE_APPLY_WAITING
		                           ? total
		                           : 0u);
	}
	/* WHOLE: its id's, or nothing; then judged as an item fetched. */
	if (!fzn_buckets_id(srv->hash, st->bytes, st->total, got)
	    || memcmp(got, id, FZN_BUCKETS_ID_LEN) != 0) {
		staged_free(st);
		return answer_took(&form, reply, reply_cap, kind, id, FZN_RECONCILE_TOOK_REFUSED, 0u);
	}
	switch (taker->file(taker->ctx, subject, month, st->bytes, st->total)) {
	case FZN_NODE_APPLY_APPLIED:
	case FZN_NODE_APPLY_WAITING:
		staged_free(st);
		return answer_took(&form, reply, reply_cap, kind, id, FZN_RECONCILE_TOOK_KEPT, total);
	default:
		/* REFUSED, or this store would not keep it: either way the pusher
		 * is told no, and a store that failed is offered it again next
		 * round, since it still lacks it. */
		staged_free(st);
		return answer_took(&form, reply, reply_cap, kind, id, FZN_RECONCILE_TOOK_REFUSED, 0u);
	}
}

size_t fzn_reconcile_answer(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash,
                            fzn_node_journal_t *journal, const uint8_t *request,
                            size_t request_len, uint8_t *reply, size_t reply_cap)
{
	return fzn_reconcile_answer_gated(store, hash, journal, NULL, request, request_len, reply,
	                                  reply_cap);
}

size_t fzn_reconcile_answer_gated(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash,
                                  fzn_node_journal_t *journal, const fzn_reconcile_gate_t *gate,
                                  const uint8_t *request, size_t request_len, uint8_t *reply,
                                  size_t reply_cap)
{
	fzn_reconcile_server_t srv;

	memset(&srv, 0, sizeof(srv));
	srv.store = store;
	srv.hash = hash;
	srv.journal = journal;
	srv.gate = gate;
	return fzn_reconcile_serve(&srv, request, request_len, reply, reply_cap);
}

/* A ROUND'S FIRST QUESTIONS, sec 2141, each answered as alone into its part. */
static size_t answer_opening(const fzn_reconcile_server_t *srv, const uint8_t *request, size_t request_len,
                             uint8_t *reply, size_t reply_cap)
{
	uint8_t one[FZN_RECONCILE_BUCKETS_QUERY_LEN];
	size_t at = 3u, k, n, len;
	uint32_t need = 0;
	situ_msg_t m;
	situ_view_t v, e;

	if (request_len > FZN_RECONCILE_OPENING_QUERY_MAX || reply_cap < FZN_RECONCILE_REPLY_MIN)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_reconcile_wire_fzn_reconcile_opening_query_required(request, (uint32_t)request_len, &need) != SITU_OK
	    || need != request_len
	    || fzn_reconcile_wire_fzn_reconcile_opening_query_view(&m, 0u, (uint32_t)request_len, &v) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_opening_query_validate(v) != SITU_OK)
		return 0;
	n = fzn_reconcile_wire_fzn_reconcile_opening_query_count_get(v);
	for (k = 0; k <= n; k++) {
		if (reply_cap < at + 4u)
			return 0;
		one[0] = (uint8_t)FZN_CMD_RECONCILE;
		one[1] = (uint8_t)FZN_RECONCILE_DIGEST_QUERY;
		len = FZN_RECONCILE_DIGEST_QUERY_LEN;
		if (k) {
			if (fzn_reconcile_wire_fzn_reconcile_opening_query_kinds_at(v, (uint32_t)(k - 1u), &e) != SITU_OK)
				return 0;
			buckets_query(one, fzn_reconcile_wire_fzn_reconcile_kind_kind_get(e), 0u);
			len = FZN_RECONCILE_BUCKETS_QUERY_LEN;
		}
		len = fzn_reconcile_serve(srv, one, len, reply + at + 4u, reply_cap - at - 4u);
		fzn_put_be32(reply + at, (uint32_t)len);
		at += 4u + len;
	}
	reply[0] = (uint8_t)FZN_CMD_RECONCILE;
	reply[1] = (uint8_t)FZN_RECONCILE_OPENING;
	reply[2] = (uint8_t)(n + 1u);
	return at;
}

size_t fzn_reconcile_serve(const fzn_reconcile_server_t *srv, const uint8_t *request,
                           size_t request_len, uint8_t *reply, size_t reply_cap)
{
	const fzn_persist_ops_t *store = srv ? srv->store : NULL;
	const fzn_hash_ops_t *hash = srv ? srv->hash : NULL;
	fzn_node_journal_t *journal = srv ? srv->journal : NULL;
	const fzn_reconcile_gate_t *gate = srv ? srv->gate : NULL;

	if (!store || !hash || !hash->hash || !request || !reply || request_len < 2u
	    || request[0] != (uint8_t)FZN_CMD_RECONCILE)
		return 0;
	if (request[1] == (uint8_t)FZN_RECONCILE_OPENING_QUERY)
		return answer_opening(srv, request, request_len, reply, reply_cap);
	if (request[1] == (uint8_t)FZN_RECONCILE_BASE_QUERY)
		return answer_base(journal, request, request_len, reply, reply_cap);
	if (request[1] == (uint8_t)FZN_RECONCILE_DIGEST_QUERY)
		return request_len == FZN_RECONCILE_DIGEST_QUERY_LEN
		               ? answer_digest(store, hash, reply, reply_cap)
		               : 0u;
	if (request[1] == (uint8_t)FZN_RECONCILE_IDS_QUERY)
		return answer_ids(store, hash, request, request_len, reply, reply_cap);
	if (request[1] == (uint8_t)FZN_RECONCILE_CLASS_SUMS_QUERY)
		return answer_class_sums(store, hash, request, request_len, reply, reply_cap);
	if (request[1] == (uint8_t)FZN_RECONCILE_CLASS_BUCKET_IDS_QUERY)
		return answer_class_bucket_ids(store, hash, request, request_len, reply, reply_cap);
	if (request[1] == (uint8_t)FZN_RECONCILE_OBJECTS_QUERY)
		return answer_objects(store, hash, request, request_len, reply, reply_cap);
	{
		fzn_buckets_t b = { store, hash };

		if (request[1] == (uint8_t)FZN_RECONCILE_BUCKETS_QUERY)
			return answer_buckets(&b, gate, request, request_len, reply, reply_cap);
		if (request[1] == (uint8_t)FZN_RECONCILE_BUCKET_IDS_QUERY)
			return answer_bucket_ids(&b, gate, request, request_len, reply, reply_cap);
		if (request[1] == (uint8_t)FZN_RECONCILE_ITEM_QUERY)
			return answer_item(srv, &b, gate, request, request_len, reply, reply_cap);
		if (request[1] == (uint8_t)FZN_RECONCILE_ITEMS_QUERY)
			return answer_items(&b, gate, request, request_len, reply, reply_cap);
		if (request[1] == (uint8_t)FZN_RECONCILE_LISTS_QUERY)
			return answer_lists(&b, gate, request, request_len, reply, reply_cap);
		if (request[1] == (uint8_t)FZN_RECONCILE_ITEM_PUT || request[1] == (uint8_t)FZN_RECONCILE_ITEM_PUT_RULED)
			return answer_put(srv, request, request_len, reply, reply_cap);
	}
	return 0;
}

/* ---- the round ------------------------------------------------------------- */

/* ---- what need not be done again, sec 1882 ------------------------------- */

enum { SETTLED_ITEM = 1, SETTLED_TAKEN = 2, SETTLED_PUSHED = 3, SETTLED_OBJECT = 4, THROUGH_TAKEN = 5, THROUGH_PUSHED = 6,
       SETTLED_CLASS = 7, SETTLED_WITHHELD = 8, SETTLED_SINGLY = 9, SETTLED_UNLISTED = 10 };

/* ROWS LIVE AT MOST, 40 bytes each: 262144 judgements in six hours is an estate
 * of thousands whole, some 20 MB; past it all are judged again once. */
#define SETTLED_MAX 262144u

void fzn_reconcile_settled_free(fzn_reconcile_settled_t *s)
{
	if (!s)
		return;
	free(s->rows);
	free(s->through);
	s->rows = NULL;
	s->through = NULL;
	s->cap = s->used = 0;
	s->through_cap = s->through_used = 0;
}

/* THE KEY OF (what, whose, a, b), hashed so that whoever chooses an id
 * chooses neither its place nor another peer's. */
static int settled_key(const fzn_reconcile_settled_t *s, uint8_t what, const uint8_t a[32], const uint8_t b[32],
                       uint8_t key[32])
{
	uint8_t in[1u + FZN_PUBKEY_LEN + 64u];

	if (!s || !s->hash || !s->hash->hash)
		return 0;
	memset(in, 0, sizeof(in));
	in[0] = what;
	/* AN OBJECT'S JUDGEMENT IS THIS NODE'S, whoever sent it. */
	if (what != SETTLED_OBJECT)
		memcpy(in + 1u, s->peer, FZN_PUBKEY_LEN);
	memcpy(in + 1u + FZN_PUBKEY_LEN, a, 32u);
	if (b)
		memcpy(in + 1u + FZN_PUBKEY_LEN + 32u, b, 32u);
	return s->hash->hash(s->hash->ctx, key, 32u, in, sizeof(in));
}

/* WHETHER WHAT WAS NOTED `until` still holds at `now`. Nothing is noted further on
 * than FZN_RECONCILE_SETTLED_S, so what ends later was noted before the clock was set
 * back, and is over: held to, a year ahead put right was a year of not asking (sec 2224). */
static int holds(uint64_t until, uint64_t now)
{
	return until > now && until - now <= FZN_RECONCILE_SETTLED_S;
}

/* Where `key` is, or the empty place it would go. The table is never full. */
static size_t settled_at(const struct fzn_reconcile_settled_row *rows, size_t cap, const uint8_t key[32])
{
	uint64_t h;
	size_t at;

	memcpy(&h, key, sizeof(h));
	for (at = (size_t)(h % cap); rows[at].until && memcmp(rows[at].key, key, 32u) != 0; at = (at + 1u) % cap)
		;
	return at;
}

static int settled(const fzn_reconcile_settled_t *s, uint8_t what, const uint8_t a[32], const uint8_t b[32])
{
	uint8_t key[32];

	if (!s || !s->cap || !settled_key(s, what, a, b, key))
		return 0;
	return holds(s->rows[settled_at(s->rows, s->cap, key)].until, s->now);
}

static void settle(fzn_reconcile_settled_t *s, uint8_t what, const uint8_t a[32], const uint8_t b[32])
{
	uint8_t key[32];
	size_t at, i;

	if (!settled_key(s, what, a, b, key))
		return;
	if ((s->used + 1u) * 4u > s->cap * 3u) {
		struct fzn_reconcile_settled_row *more;
		size_t live = 0, cap = 256u;

		for (i = 0; i < s->cap; i++)
			live += (size_t)holds(s->rows[i].until, s->now);
		/* PAST SETTLED_MAX ALL FORGOTTEN, as `through` is: a row is noted for
		 * what a peer lists, and one listing ids without end is to grow no table
		 * here without end. */
		if (live >= SETTLED_MAX) {
			memset(s->rows, 0, s->cap * sizeof(*s->rows));
			live = s->used = 0;
		}
		while (cap < (live + 1u) * 2u)
			cap *= 2u;
		more = calloc(cap, sizeof(*more));
		if (!more) {
			if (!s->cap)
				return;
			memset(s->rows, 0, s->cap * sizeof(*s->rows));
			s->used = 0;
		} else {
			for (i = 0; i < s->cap; i++)
				if (holds(s->rows[i].until, s->now))
					more[settled_at(more, cap, s->rows[i].key)] = s->rows[i];
			free(s->rows);
			s->rows = more;
			s->cap = cap;
			s->used = live;
		}
	}
	at = settled_at(s->rows, s->cap, key);
	if (!s->rows[at].until)
		s->used++;
	memcpy(s->rows[at].key, key, 32u);
	s->rows[at].until = s->now + FZN_RECONCILE_SETTLED_S;
}

/* ---- the asking side as steps, sec 2116 -------------------------------------
 *
 * EACH EXCHANGE A CONVERSATION'S STEPS, so a round asks all its peers at once
 * (`node/talk.h`): the class round, a kind's buckets fetched, and pushed, each
 * written as it was -- loops with an ask in them -- and resumed where it asked
 * when the answer comes. What lives across an ask is kept in the exchange's
 * frame in the talk, never on the stack; the blocking calls drive the same
 * steps with their `ask`, so one body answers both. At 300 hosts the round
 * asked its nine peers in turn, some 54 trips one after another, and waited
 * 11 of a 19.5 s round for them (sec 2108).
 *
 * THE RESUMPTION is a switch on the line last asked from -- Duff's device, as
 * protothreads use it: a `case` inside the loops. Two rules follow, and every
 * machine below keeps them: no ask inside another `switch`, and nothing read
 * after an ask that was set on the stack before it.
 */
enum { STEP_DONE = 0, STEP_ASK = 1 };

#define STEP_CAT_(a, b) a##b
#define STEP_CAT(a, b) STEP_CAT_(a, b)
/* A machine's body, between these two. */
#define STEP_BEGIN(f)                                                                         \
	if ((f)->line < 0)                                                                    \
		return STEP_DONE;                                                             \
	switch ((f)->line) {                                                                  \
	case 0:
#define STEP_END(f)                                                                           \
	}                                                                                     \
	(f)->err = FZN_RECONCILE_OK;                                                          \
	(f)->line = -1;                                                                       \
	return STEP_DONE
/* THE REQUEST IN `t->request`, `len` bytes, asked: resumed here with its answer
 * in `t->reply`, NULL for none. */
#define STEP_ASK_FOR(f, len)                                                                  \
	do {                                                                                  \
		t->request_len = (len);                                                       \
		(f)->line = __LINE__;                                                         \
		return STEP_ASK;                                                              \
	case __LINE__:;                                                                       \
	} while (0)
/* ANOTHER MACHINE, begun by the caller, run to its end from here. */
#define STEP_AWAIT(f, go)                                                                     \
	do {                                                                                  \
		(f)->line = __LINE__;                                                         \
		goto STEP_CAT(awaited_, __LINE__);                                            \
	case __LINE__:                                                                        \
	STEP_CAT(awaited_, __LINE__):                                                         \
		if ((go)(t) == STEP_ASK)                                                      \
			return STEP_ASK;                                                      \
	} while (0)
#define STEP_DONE_WITH(f, e)                                                                  \
	do {                                                                                  \
		(f)->err = (e);                                                               \
		(f)->line = -1;                                                               \
		return STEP_DONE;                                                             \
	} while (0)

/* A PEER'S IDS OF ONE BUCKET sifted once they are this many, 128 KiB: past any
 * bucket but a busy conversation's month. */
#define PEER_IDS_SIFT 4096u

/* WHAT EACH EXCHANGE KEEPS ACROSS AN ASK, its frame: one each, since a talk
 * runs one exchange at a time and each nests in one way only -- a class round
 * its fetch, a kind's buckets a bucket and that an item, a push an item. */
struct fetch_frame {
	int line;
	fzn_reconcile_err_t err;
	uint8_t cls;
	size_t n, start, batch;
};

struct round_frame {
	int line;
	fzn_reconcile_err_t err;
	fzn_node_apply_t *ap;
	const fzn_reconcile_notes_t *notes;
	fzn_reconcile_tally_t *tally;
	uint8_t theirs[FZN_HOLDINGS_CLASSES][FZN_HOLDINGS_ID_LEN];
	uint32_t their_count[FZN_HOLDINGS_CLASSES];
	int listed[FZN_HOLDINGS_CLASSES];
	uint8_t state[32], wanted[FZN_BUCKET_SUM_WANTED_LEN];
	size_t c, n_mine, n_lacked, from, total, skipped;
	uint32_t buckets;
	int stated, by_sums;
};

struct item_frame {
	int line;
	fzn_reconcile_err_t err;
	fzn_buckets_kind_t kind;
	uint8_t id[FZN_BUCKETS_ID_LEN];
	const fzn_reconcile_filer_t *filer;
	const uint8_t *subject;
	uint32_t month;
	size_t got, total, len;
	/* `skipped`: large, and another talk staging one, sec 2116. `resumed`:
	 * gone on with from where it was broken off, sec 2130. */
	int is_large, skipped, resumed;
	fzn_node_apply_outcome_t large;
};

/* A LIST OF IDS AS IT IS GONE THROUGH, sec 2209: how many, their sum, and whether
 * the first `count` of them made the digest the bucket was said to have. */
struct walked {
	uint64_t places, count;
	uint8_t sum[FZN_BUCKETS_ID_LEN], digest[FZN_BUCKETS_ID_LEN];
	int all;
};

struct take_frame {
	int line;
	fzn_reconcile_err_t err;
	const fzn_buckets_t *b;
	fzn_buckets_kind_t kind;
	const fzn_reconcile_filer_t *filer;
	uint8_t subject[FZN_PUBKEY_LEN];
	uint32_t month;
	fzn_reconcile_bucket_tally_t *tally;
	uint64_t from, total, through;
	size_t count, i, skipped;
	/* THE PLACES OF THE PAGE asked for at once, sec 2253, from `many_at`; and whether the rest of
	 * this page is asked for one by one. */
	size_t many_at;
	uint8_t many[FZN_RECONCILE_MANY_MAX / 8u];
	int singly;
	uint8_t last[FZN_BUCKETS_ID_LEN], through_sum[FZN_BUCKETS_ID_LEN];
	struct walked walked;
	int seen, clean;
};

struct buckets_frame {
	int line;
	fzn_reconcile_err_t err;
	const fzn_buckets_t *b;
	fzn_buckets_kind_t kind;
	const fzn_reconcile_filer_t *filer;
	fzn_reconcile_bucket_tally_t *tally;
	uint64_t from, total;
	size_t count, i, lacked_before, nothing_before;
	fzn_bucket_t mine;
};

struct put_frame {
	int line;
	fzn_reconcile_err_t err;
	const fzn_buckets_t *b;
	fzn_buckets_kind_t kind;
	fzn_bucket_t k;
	uint8_t id[FZN_BUCKETS_ID_LEN];
	const fzn_reconcile_filer_t *filer;
	const fzn_reconcile_sent_t *sent;
	fzn_reconcile_bucket_tally_t *tally;
	uint8_t ref[FZN_BUCKETS_REF_MAX];
	size_t len, offset, tries, sends, ref_len, n;
	uint64_t size;
	int asking, large, ruled;
};

struct push_frame {
	int line;
	fzn_reconcile_err_t err;
	const fzn_buckets_t *b;
	fzn_buckets_kind_t kind;
	const fzn_reconcile_gate_t *gate;
	const fzn_reconcile_filer_t *filer;
	const fzn_reconcile_sent_t *sent;
	fzn_reconcile_bucket_tally_t *tally;
	size_t n_own, n_peer, i, p;
	uint64_t total, from;
	const fzn_bucket_t *theirs;
	uint8_t ids[64][FZN_BUCKETS_ID_LEN];
	size_t n_ids, sift_at, got, j, lacked_before, unsendable, kept_before;
	uint64_t at, mine, their_from, through, their_total, their_at;
	uint8_t last[FZN_BUCKETS_ID_LEN], expected[FZN_BUCKETS_ID_LEN], through_sum[FZN_BUCKETS_ID_LEN];
	struct walked walked;
	int overflow, clean, whole;
};

struct fzn_reconcile_talk {
	/* THE EXCHANGE UNDER WAY, and where its outcome is. */
	int (*go)(fzn_reconcile_talk_t *t);
	const fzn_reconcile_err_t *err;
	/* ITS LAST REQUEST, and whether it is out: an answer is the exchange's only
	 * then. */
	uint8_t request[FZN_RECONCILE_REQUEST_MAX];
	size_t request_len;
	int asked;
	/* The answer, borrowed for the step. */
	const uint8_t *reply;
	size_t reply_len;
	fzn_reconcile_claims_t *claims;
	/* WHOSE ANSWERS THESE ARE this pass, where the caller said (sec 2130): what
	 * a peer listed and did not give is noted as its. */
	int with;
	uint8_t peer[FZN_PUBKEY_LEN];
	/* THE PEER'S ANSWER TO THE ROUND'S FIRST QUESTIONS, sec 2141, and where in
	 * it each is: the digest's, then the kinds'. NULL where it gave none. */
	uint8_t *opening;
	struct {
		size_t at, len;
		uint8_t kind;
	} parts[1u + FZN_RECONCILE_OPENING_KINDS];
	size_t n_parts;
	/* What the class round lacks of one class, grown to it up to
	 * FZN_HOLDINGS_MAX, and those of them applied, as many as it lacks --
	 * both let go when the exchange ends (sec 2126). Calloc'd whole at a
	 * talk's first round and kept, a block taken from freed heap was cleared
	 * whole, 128 KiB of each of a round's nine talks. And its own ids, grown
	 * (sec 970). */
	uint8_t (*lacked)[FZN_HOLDINGS_ID_LEN], (*took)[FZN_HOLDINGS_ID_LEN];
	size_t lacked_room, took_room, n_took;
	uint8_t (*ids_buf)[FZN_HOLDINGS_ID_LEN];
	size_t held_ids_room;
	uint8_t fetched_item[FZN_BUCKETS_ITEM_MAX], pushed_item[FZN_BUCKETS_ITEM_MAX];
	/* THIS NODE'S BUCKETS, THE PEER'S, AND THE PEER'S IDS OF ONE, each grown to
	 * fit and kept between rounds (sec 791): a bucket per subject a month
	 * accrues for ever, and a month of one busy conversation can hold more
	 * lines than any room chosen for it. */
	fzn_bucket_t *own_buckets, *peer_buckets;
	size_t own_room, peer_room;
	uint8_t (*peer_ids)[FZN_BUCKETS_ID_LEN];
	size_t peer_ids_room;
	/* A PAGE OF THE PEER'S BUCKETS, AND OF ONE'S IDS, gone through while other
	 * answers come: the whole of what it sent, 67 KiB from a node, since what is
	 * left of a page is sent again with the next (sec 2224). */
	fzn_bucket_t *listed_buckets;
	size_t listed_buckets_room;
	uint8_t (*listed_ids)[FZN_BUCKETS_ID_LEN];
	size_t listed_ids_room;
	/* WHAT CAME OF THAT PAGE'S ITEMS, many in one answer (sec 2253): the answer, and of each
	 * place what it says, 0 for nothing yet. `singly`: this peer answers no such ask. */
	uint8_t *many;
	size_t many_room;
	struct came {
		uint32_t at;
		uint16_t len;
		uint8_t what;
	} *came;
	size_t came_room;
	int singly;
	/* THE LISTS OF BUCKETS TO COME, asked for together (sec 2278): each the answer its own ask
	 * would have had, until it is used. `unlisted`: this peer answers no such ask. */
	uint8_t *lists;
	size_t lists_room, n_lists;
	struct {
		uint32_t at, len;
	} list[FZN_RECONCILE_LISTS_MAX];
	int unlisted;
	struct round_frame round;
	struct fetch_frame fetch;
	struct buckets_frame buckets;
	struct take_frame take;
	struct item_frame item;
	struct push_frame push;
	struct put_frame put;
};

/* WHAT THE TALKS OF ONE PASS HAVE TAKEN TO FETCH, sec 2116: an object or an item
 * lacked from several peers at once is fetched from the first that lists it,
 * where asked in turn the second found it held. Kept for the pass: one whose
 * fetch fails is fetched next round. And the one talk staging a large item, the
 * kinds having one place to put it together. */
struct fzn_reconcile_claims {
	struct claim {
		const fzn_reconcile_talk_t *owner; /* NULL: an empty place */
		uint8_t what;
		/* ITS OWNER'S PEER DID NOT GIVE IT when it last listed it, sec 2130:
		 * another talk that lists it takes it over. */
		uint8_t weak;
		/* LET GO by an owner that failed, sec 2139: the place kept, so those
		 * after it are found, and the next talk to list it takes it. And
		 * whether another talk passed it over for that owner. */
		uint8_t let_go, wanted;
		uint8_t id[FZN_BUCKETS_ID_LEN];
	} *rows;
	size_t cap, used;
	const fzn_reconcile_talk_t *stager;
	int stager_weak;
	/* WHAT EACH PEER LISTED AND DID NOT GIVE, kept past the pass, sec 2130. */
	fzn_reconcile_settled_t withheld;
	/* A LARGE ITEM BROKEN OFF part way, and from whom: gone on with from there
	 * where the same peer lists it next, as the pushes do from what is held. */
	struct {
		int on;
		uint8_t peer[FZN_PUBKEY_LEN], id[FZN_BUCKETS_ID_LEN];
		fzn_buckets_kind_t kind;
		size_t got, total;
	} partial;
	/* Asked of another talk's claim, and found it, since the last clear. */
	size_t passed;
};

_Static_assert(FZN_HOLDINGS_ID_LEN == FZN_BUCKETS_ID_LEN, "an object's id and an item's are claimed alike");

fzn_reconcile_claims_t *fzn_reconcile_claims_new(void)
{
	return calloc(1u, sizeof(fzn_reconcile_claims_t));
}

void fzn_reconcile_claims_clear(fzn_reconcile_claims_t *c)
{
	if (!c)
		return;
	if (c->rows)
		memset(c->rows, 0, c->cap * sizeof(*c->rows));
	c->used = 0;
	c->stager = NULL;
	c->stager_weak = 0;
	c->passed = 0;
}

size_t fzn_reconcile_claims_passed(const fzn_reconcile_claims_t *c)
{
	return c ? c->passed : 0u;
}

void fzn_reconcile_claims_let_go(fzn_reconcile_claims_t *c, const fzn_reconcile_talk_t *t)
{
	size_t i;

	for (i = 0; c && t && i < c->cap; i++)
		if (c->rows[i].owner == t)
			c->rows[i].let_go = 1;
}

size_t fzn_reconcile_claims_left(const fzn_reconcile_claims_t *c)
{
	size_t i, n = 0;

	for (i = 0; c && i < c->cap; i++)
		n += c->rows[i].owner && c->rows[i].let_go && c->rows[i].wanted;
	return n;
}

void fzn_reconcile_claims_free(fzn_reconcile_claims_t *c)
{
	if (!c)
		return;
	free(c->rows);
	fzn_reconcile_settled_free(&c->withheld);
	free(c);
}

void fzn_reconcile_talk_with(fzn_reconcile_talk_t *t, const uint8_t peer[FZN_PUBKEY_LEN], const fzn_hash_ops_t *hash,
                             uint64_t now)
{
	if (!t)
		return;
	t->with = peer && hash && hash->hash && t->claims;
	if (!t->with)
		return;
	memcpy(t->peer, peer, FZN_PUBKEY_LEN);
	t->claims->withheld.hash = hash;
	t->claims->withheld.now = now;
}

/* THE ROW'S SECOND HALF for `what`, a claim's. */
static void withheld_what(uint8_t what, uint8_t b[32])
{
	memset(b, 0, 32u);
	b[0] = what;
}

/* WHETHER THE TALK'S PEER LISTED (`what`, `id`) AND DID NOT GIVE IT, within
 * FZN_RECONCILE_SETTLED_S. */
static int withheld(fzn_reconcile_talk_t *t, uint8_t what, const uint8_t id[FZN_BUCKETS_ID_LEN])
{
	uint8_t b[32];

	if (!t->with)
		return 0;
	withheld_what(what, b);
	memcpy(t->claims->withheld.peer, t->peer, FZN_PUBKEY_LEN);
	return settled(&t->claims->withheld, SETTLED_WITHHELD, id, b);
}

static size_t claim_at(const struct claim *rows, size_t cap, uint8_t what, const uint8_t id[FZN_BUCKETS_ID_LEN])
{
	size_t at = ((size_t)id[0] | (size_t)id[1] << 8 | (size_t)id[2] << 16 | (size_t)id[3] << 24) ^ what;

	for (at &= cap - 1u; rows[at].owner; at = (at + 1u) & (cap - 1u))
		if (rows[at].what == what && memcmp(rows[at].id, id, FZN_BUCKETS_ID_LEN) == 0)
			break;
	return at;
}

/* `t` TO FETCH (`what`, `id`): 1 when it may -- taken now, or by it already, or
 * with no claims kept -- and 0 when another talk of the pass has it. `what` is
 * a class, or 0x40 and a kind. With no room to grow the table, 1: fetched as
 * when asked in turn, perhaps twice. */
static int claim(fzn_reconcile_talk_t *t, uint8_t what, const uint8_t id[FZN_BUCKETS_ID_LEN])
{
	fzn_reconcile_claims_t *c = t->claims;
	size_t at;

	if (!c)
		return 1;
	if ((c->used + 1u) * 2u > c->cap) {
		const size_t cap = c->cap ? c->cap * 2u : 256u;
		struct claim *more = calloc(cap, sizeof(*more));
		size_t i;

		if (!more)
			return 1;
		for (i = 0; i < c->cap; i++)
			if (c->rows[i].owner)
				more[claim_at(more, cap, c->rows[i].what, c->rows[i].id)] = c->rows[i];
		free(c->rows);
		c->rows = more;
		c->cap = cap;
	}
	at = claim_at(c->rows, c->cap, what, id);
	if (c->rows[at].owner && c->rows[at].let_go) {
		c->rows[at].owner = t;
		c->rows[at].let_go = c->rows[at].wanted = 0;
		c->rows[at].weak = (uint8_t)withheld(t, what, id);
		return 1;
	}
	if (c->rows[at].owner) {
		if (c->rows[at].owner == t)
			return 1;
		/* TAKEN OVER from a peer that did not give it last time, by one not
		 * known to: else a peer that lists what it never gives, first each
		 * pass, keeps it from this node for good (sec 2130). */
		if (c->rows[at].weak && !withheld(t, what, id)) {
			c->rows[at].owner = t;
			c->rows[at].weak = c->rows[at].wanted = 0;
			return 1;
		}
		c->rows[at].wanted = 1;
		c->passed++;
		return 0;
	}
	c->rows[at].owner = t;
	c->rows[at].what = what;
	c->rows[at].weak = (uint8_t)withheld(t, what, id);
	memcpy(c->rows[at].id, id, FZN_BUCKETS_ID_LEN);
	c->used++;
	return 1;
}

#define CLAIM_KIND(kind) ((uint8_t)(0x40u | (unsigned)(kind)))
/* THE STAGING PLACE, as `withheld` knows it: no class's and no kind's. */
#define CLAIM_STAGER 0xffu

/* THE TALK'S CLAIM TO (`what`, `id`) another's to take over from now. */
static void claim_weaken(fzn_reconcile_talk_t *t, uint8_t what, const uint8_t id[FZN_BUCKETS_ID_LEN])
{
	fzn_reconcile_claims_t *c = t->claims;
	size_t at;

	if (!c || !c->cap)
		return;
	at = claim_at(c->rows, c->cap, what, id);
	if (c->rows[at].owner == t)
		c->rows[at].weak = 1;
}

/* (`what`, `id`) LISTED BY THE TALK'S PEER AND NOT GIVEN: noted as its, and the
 * claim another's to take over from now. */
static void withhold(fzn_reconcile_talk_t *t, uint8_t what, const uint8_t id[FZN_BUCKETS_ID_LEN])
{
	fzn_reconcile_claims_t *c = t->claims;
	uint8_t b[32];

	if (!t->with)
		return;
	withheld_what(what, b);
	memcpy(c->withheld.peer, t->peer, FZN_PUBKEY_LEN);
	settle(&c->withheld, SETTLED_WITHHELD, id, b);
	if (what != CLAIM_STAGER)
		claim_weaken(t, what, id);
}

static const uint8_t no_id[FZN_BUCKETS_ID_LEN];

/* THE ONE STAGER OF THE PASS, `t` for its item, or 0 while another is. */
static int stager_take(fzn_reconcile_talk_t *t)
{
	int weak;

	if (!t->claims)
		return 1;
	if (t->claims->stager == t)
		return 1;
	weak = withheld(t, CLAIM_STAGER, no_id) || withheld(t, CLAIM_KIND(t->item.kind), t->item.id);
	/* NOT FROM ONE THAT LAST STAGED AN ITEM WHOLE, sec 2130; from one that
	 * broke its last off, or this one before, by one that did not. */
	if (t->claims->stager && (weak || !t->claims->stager_weak))
		return 0;
	t->claims->stager = t;
	t->claims->stager_weak = weak;
	return 1;
}

static void stager_let_go(fzn_reconcile_talk_t *t)
{
	if (t->claims && t->claims->stager == t)
		t->claims->stager = NULL;
}

static int round_go(fzn_reconcile_talk_t *t);

/* A CLASS ROUND BROKEN OFF: what it had claimed and not fetched, the peer's to
 * give and not given. */
static void round_broken_off(fzn_reconcile_talk_t *t)
{
	size_t i;

	if (t->go != round_go || t->round.err == FZN_RECONCILE_OK || !t->lacked)
		return;
	for (i = t->fetch.start; i < t->round.n_lacked; i++)
		withhold(t, (uint8_t)t->round.c, t->lacked[i]);
}

/* WHAT THE CLASS ROUND LACKED AND TOOK LET GO, sec 2126: the round's own, and
 * a talk is kept between rounds, nine of them at once. */
static void round_let_go(fzn_reconcile_talk_t *t)
{
	free(t->lacked);
	free(t->took);
	t->lacked = t->took = NULL;
	t->lacked_room = t->took_room = t->n_took = 0;
}

fzn_reconcile_talk_t *fzn_reconcile_talk_new(fzn_reconcile_claims_t *claims)
{
	fzn_reconcile_talk_t *t = calloc(1u, sizeof(*t));

	if (t)
		t->claims = claims;
	return t;
}

void fzn_reconcile_talk_free(fzn_reconcile_talk_t *t)
{
	if (!t)
		return;
	stager_let_go(t);
	round_let_go(t);
	free(t->ids_buf);
	free(t->own_buckets);
	free(t->opening);
	free(t->peer_buckets);
	free(t->peer_ids);
	free(t->listed_buckets);
	free(t->listed_ids);
	free(t->many);
	free(t->lists);
	free(t->came);
	free(t);
}

size_t fzn_reconcile_talk_room(const fzn_reconcile_talk_t *t)
{
	return t ? t->lacked_room * sizeof(*t->lacked) + t->took_room * sizeof(*t->took)
	                   + t->held_ids_room * sizeof(*t->ids_buf) + t->own_room * sizeof(*t->own_buckets)
	                   + t->peer_room * sizeof(*t->peer_buckets) + t->peer_ids_room * sizeof(*t->peer_ids)
	                   + t->listed_buckets_room * sizeof(*t->listed_buckets)
	                   + t->listed_ids_room * sizeof(*t->listed_ids) + t->many_room
	                   + t->came_room * sizeof(*t->came)
	         : 0u;
}

/* AN EXCHANGE BEGUN in `t`: `go` its machine, `err` its frame's outcome. */
static void talk_begin(fzn_reconcile_talk_t *t, int (*go)(fzn_reconcile_talk_t *), const fzn_reconcile_err_t *err)
{
	stager_let_go(t);
	t->go = go;
	t->err = err;
	t->asked = 0;
	t->reply = NULL;
	t->reply_len = 0;
}

size_t fzn_reconcile_opening(const uint8_t *kinds, size_t n, uint8_t *request, size_t cap)
{
	if ((n && !kinds) || n > FZN_RECONCILE_OPENING_KINDS || !request || cap < 3u + n)
		return 0;
	request[0] = (uint8_t)FZN_CMD_RECONCILE;
	request[1] = (uint8_t)FZN_RECONCILE_OPENING_QUERY;
	request[2] = (uint8_t)n;
	if (n)
		memcpy(request + 3, kinds, n);
	return 3u + n;
}

int fzn_reconcile_talk_opened(fzn_reconcile_talk_t *t, const uint8_t *kinds, size_t n, const uint8_t *reply,
                              size_t reply_len)
{
	uint32_t need = 0;
	situ_msg_t m;
	situ_view_t v, e;
	size_t k;

	if (!t)
		return 0;
	free(t->opening);
	t->opening = NULL;
	t->n_parts = 0;
	if (!reply || (n && !kinds) || n > FZN_RECONCILE_OPENING_KINDS || !is(reply, reply_len, (uint8_t)FZN_RECONCILE_OPENING)
	    || reply_len > UINT32_MAX
	    || fzn_reconcile_wire_fzn_reconcile_opening_required(reply, (uint32_t)reply_len, &need) != SITU_OK
	    || need != reply_len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
	if (fzn_reconcile_wire_fzn_reconcile_opening_view(&m, 0u, (uint32_t)reply_len, &v) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_opening_validate(v) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_opening_count_get(v) != n + 1u || !(t->opening = malloc(reply_len)))
		return 0;
	memcpy(t->opening, reply, reply_len);
	for (k = 0; k <= n; k++) {
		if (fzn_reconcile_wire_fzn_reconcile_opening_parts_at(v, (uint32_t)k, &e) != SITU_OK)
			break;
		t->parts[k].at = (size_t)(fzn_reconcile_wire_fzn_reconcile_part_bytes_ptr(e) - reply);
		t->parts[k].len = fzn_reconcile_wire_fzn_reconcile_part_len_get(e);
		t->parts[k].kind = k ? kinds[k - 1u] : 0u;
	}
	t->n_parts = k;
	return 1;
}

/* THE REQUEST JUST WRITTEN, ANSWERED ALREADY as the round opened: its answer into
 * the step's, or 0. The digest is asked once; a kind's first page by its fetch
 * and by its push, both of the peer as it stood -- what is pushed to it that it
 * took since, it says it holds. */
static int opened(fzn_reconcile_talk_t *t)
{
	size_t k;

	for (k = 0; k < t->n_parts; k++) {
		uint8_t one[FZN_RECONCILE_BUCKETS_QUERY_LEN];

		if (!t->parts[k].len)
			continue;
		if (k)
			buckets_query(one, t->parts[k].kind, 0u);
		if (k ? t->request_len == sizeof(one) && memcmp(t->request, one, sizeof(one)) == 0
		      : t->request_len == FZN_RECONCILE_DIGEST_QUERY_LEN && t->request[1] == (uint8_t)FZN_RECONCILE_DIGEST_QUERY) {
			t->reply = t->opening + t->parts[k].at;
			t->reply_len = t->parts[k].len;
			return 1;
		}
	}
	return 0;
}

int fzn_reconcile_talk_step(fzn_reconcile_talk_t *t, const uint8_t *reply, size_t reply_len, uint8_t *request,
                            size_t cap, size_t *request_len, fzn_reconcile_err_t *err)
{
	int r;

	if (!t || !t->go) {
		if (err)
			*err = FZN_RECONCILE_ERR_MALFORMED;
		return 0;
	}
	t->reply = t->asked ? reply : NULL;
	t->reply_len = t->asked && reply ? reply_len : 0u;
	t->asked = 0;
	r = t->go(t);
	while (r == STEP_ASK && opened(t))
		r = t->go(t);
	/* A REQUEST THE CALLER CANNOT CARRY is one never answered: the exchange
	 * ends as for a peer that did not answer. */
	while (r == STEP_ASK && (!request || !request_len || t->request_len > cap)) {
		t->reply = NULL;
		t->reply_len = 0;
		r = t->go(t);
	}
	t->reply = NULL;
	if (r == STEP_ASK) {
		memcpy(request, t->request, t->request_len);
		*request_len = t->request_len;
		t->asked = 1;
		return 1;
	}
	stager_let_go(t);
	round_broken_off(t);
	round_let_go(t);
	if (err)
		*err = *t->err;
	return 0;
}

/* THE BLOCKING CALLS' DRIVER: the exchange begun in `t` asked through `ask`
 * until it ends. */
static fzn_reconcile_err_t drive(fzn_reconcile_talk_t *t, fzn_reconcile_ask_t ask, void *ask_ctx, uint8_t *reply,
                                 size_t reply_cap)
{
	const uint8_t *answer = NULL;
	size_t answer_len = 0;

	for (;;) {
		t->reply = answer;
		t->reply_len = answer_len;
		if (t->go(t) != STEP_ASK)
			break;
		answer_len = 0;
		answer = ask(ask_ctx, t->request, t->request_len, reply, reply_cap, &answer_len) ? reply : NULL;
	}
	t->reply = NULL;
	stager_let_go(t);
	round_let_go(t);
	return *t->err;
}

/* Fetch and apply `lacked[0 .. n)`, `FZN_RECONCILE_ASK_MAX` at a time: each
 * object hashed to one of the ids asked, so a peer sends nothing it was not
 * asked for; what does not fit is asked again; a batch that brings nothing
 * is given up on for the round -- the peer no longer holds it. */
static int fetch_go(fzn_reconcile_talk_t *t)
{
	struct fetch_frame *f = &t->fetch;
	fzn_node_apply_t *ap = t->round.ap;
	fzn_reconcile_tally_t *tally = t->round.tally;
	uint8_t got[FZN_RECONCILE_ASK_MAX];
	size_t qlen, count, i, j, kept;
	fzn_node_apply_tally_t at;
	situ_msg_t m;
	situ_view_t v, e;
	uint32_t need;

	STEP_BEGIN(f);
	while (f->start < f->n) {
		f->batch = f->n - f->start < FZN_RECONCILE_ASK_MAX ? f->n - f->start : FZN_RECONCILE_ASK_MAX;
		qlen = FZN_RECONCILE_OBJECTS_QUERY_HEAD_LEN + (f->batch * FZN_HOLDINGS_ID_LEN);
		/* THE QUERY WRITTEN THROUGH ITS VIEW, sec 1391: the count before
		 * the ids, the ids one after another where the run starts. */
		memset(t->request, 0, qlen);
		situ_msg_init(&m, t->request, (uint32_t)qlen);
		if (fzn_reconcile_wire_fzn_reconcile_objects_query_view(&m, 0u, (uint32_t)qlen, &v) != SITU_OK)
			STEP_DONE_WITH(f, FZN_RECONCILE_ERR_MALFORMED);
		fzn_reconcile_wire_fzn_reconcile_objects_query_version_set(v, (uint8_t)FZN_CMD_RECONCILE);
		fzn_reconcile_wire_fzn_reconcile_objects_query_type_set(v, FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_OBJECTS_QUERY);
		fzn_reconcile_wire_fzn_reconcile_objects_query_class_set(v, f->cls);
		fzn_reconcile_wire_fzn_reconcile_objects_query_count_set(&m, v, (uint8_t)f->batch);
		if (fzn_reconcile_wire_fzn_reconcile_objects_query_ids_at(v, 0u, &e) != SITU_OK)
			STEP_DONE_WITH(f, FZN_RECONCILE_ERR_MALFORMED);
		memcpy(situ_base(e), t->lacked[f->start], f->batch * FZN_HOLDINGS_ID_LEN);
		STEP_ASK_FOR(f, qlen);
		if (!t->reply)
			STEP_DONE_WITH(f, FZN_RECONCILE_ERR_NO_ANSWER);
		/* THE PAGE'S FRAME READ AS THE SCHEMA SAYS, and each object taken
		 * as it is read, as before; EXACTLY ITS OBJECTS checked once all
		 * are, by `required`, where the hand walk's last check was. */
		if (!is(t->reply, t->reply_len, (uint8_t)FZN_RECONCILE_OBJECTS)
		    || t->reply_len < FZN_RECONCILE_OBJECTS_HEAD_LEN || t->reply_len > UINT32_MAX)
			STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
		situ_msg_init(&m, (uint8_t *)(uintptr_t)t->reply, (uint32_t)t->reply_len);
		if (fzn_reconcile_wire_fzn_reconcile_objects_view(&m, 0u, (uint32_t)t->reply_len, &v) != SITU_OK
		    || fzn_reconcile_wire_fzn_reconcile_objects_class_get(v) != f->cls)
			STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
		count = fzn_reconcile_wire_fzn_reconcile_objects_count_get(v);
		kept = 0;
		memset(got, 0, sizeof(got));
		for (i = 0; i < count; i++) {
			uint8_t id[FZN_HOLDINGS_ID_LEN];
			const uint8_t *object;
			size_t len;

			if (fzn_reconcile_wire_fzn_reconcile_objects_objects_at(v, (uint32_t)i, &e) != SITU_OK)
				STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
			len = fzn_reconcile_wire_fzn_reconcile_object_len_get(e);
			object = fzn_reconcile_wire_fzn_reconcile_object_object_ptr(e);
			if (!ap->hash->hash(ap->hash->ctx, id, sizeof(id), object, len))
				STEP_DONE_WITH(f, FZN_RECONCILE_ERR_STORE);
			for (j = 0; j < f->batch; j++)
				if (!got[j] && memcmp(t->lacked[f->start + j], id, sizeof(id)) == 0)
					break;
			if (j == f->batch) {
				/* UNASKED, or asked once and sent twice. */
				tally->refused++;
			} else {
				fzn_node_apply_outcome_t outcome;

				got[j] = 1;
				kept++;
				memset(&at, 0, sizeof(at));
				outcome = f->cls == (uint8_t)FZN_HOLDINGS_NOTES ? t->round.notes->file(t->round.notes->ctx, object, len)
				                                                 : fzn_node_apply_object(ap, object, len, &at);
				if (outcome == FZN_NODE_APPLY_NOT_SAVED)
					STEP_DONE_WITH(f, FZN_RECONCILE_ERR_STORE);
				switch (outcome) {
				case FZN_NODE_APPLY_APPLIED:
					tally->applied++;
					if (t->n_took < t->took_room)
						memcpy(t->took[t->n_took++], id, sizeof(id));
					break;
				case FZN_NODE_APPLY_WAITING:
					tally->waiting++;
					break;
				case FZN_NODE_APPLY_NOT_SAVED:
					break;
				case FZN_NODE_APPLY_REFUSED:
					tally->refused++;
					note_refused(tally, f->cls, object, len);
					break;
				}
			}
		}
		need = 0;
		if (fzn_reconcile_wire_fzn_reconcile_objects_required(t->reply, (uint32_t)t->reply_len, &need) != SITU_OK
		    || need != t->reply_len)
			STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
		if (kept == 0u) {
			for (i = 0; i < f->batch; i++)
				withhold(t, f->cls, t->lacked[f->start + i]);
			f->start += f->batch;
			continue;
		}
		/* WHAT DID NOT FIT IS ASKED AGAIN: moved to the batch's end, so the
		 * next request starts at it and the rest follows unbroken. */
		{
			uint8_t later[FZN_RECONCILE_ASK_MAX][FZN_HOLDINGS_ID_LEN];

			for (i = 0, j = 0; i < f->batch; i++)
				if (!got[i])
					memcpy(later[j++], t->lacked[f->start + i], FZN_HOLDINGS_ID_LEN);
			f->start += f->batch - j;
			if (j)
				memcpy(t->lacked[f->start], later, j * FZN_HOLDINGS_ID_LEN);
		}
	}
	STEP_END(f);
}

/* WHO MAY SAY WHAT, as this node holds it, in one hash: what an object judged and not
 * kept was judged by. Settings and notes are left out, sec 1884: one that a newer one
 * stands over is not brought back by another, and a setting written every minute, as a
 * hold renewed is, had every such object fetched and judged anew every minute. 0 when a
 * class would not be listed, and nothing is noted then. */
static int held_state(const fzn_node_apply_t *ap, uint8_t state[32])
{
	uint8_t all[FZN_HOLDINGS_CLASSES][FZN_HOLDINGS_ID_LEN];
	size_t c;

	memset(all, 0, sizeof(all));
	for (c = 0; c < FZN_HOLDINGS_CLASSES; c++)
		if (c != FZN_HOLDINGS_SETTINGS && c != FZN_HOLDINGS_NOTES
		    && fzn_holdings_digest(ap->store, ap->hash, (fzn_holdings_class_t)c, all[c], NULL)
		               != FZN_HOLDINGS_OK)
			return 0;
	return ap->hash->hash(ap->hash->ctx, state, 32u, all[0], sizeof(all));
}

/* WHAT WAS APPLIED AND IS NOT HELD is counted apart and noted, with the state
 * it was judged in. */
static void note_unkept(fzn_reconcile_talk_t *t, fzn_holdings_class_t cls, const uint8_t state[32],
                        fzn_reconcile_tally_t *tally)
{
	fzn_node_apply_t *ap = t->round.ap;
	size_t held = 0, i;

	if (!t->n_took
	    || fzn_holdings_ids_all(ap->store, ap->hash, cls, &t->ids_buf, &t->held_ids_room, &held) != FZN_HOLDINGS_OK)
		return;
	for (i = 0; i < t->n_took; i++) {
		if (fzn_holdings_among((const uint8_t(*)[FZN_HOLDINGS_ID_LEN])t->ids_buf, held, t->took[i]))
			continue;
		tally->applied--;
		tally->unkept++;
		settle(ap->settled, SETTLED_OBJECT, t->took[i], state);
	}
}

/* HOW MANY BUCKETS `wanted` names. */
static size_t differ_of(const uint8_t *wanted, uint32_t buckets)
{
	size_t n = 0;
	uint32_t b;

	for (b = 0; b < buckets; b++)
		n += (size_t)fzn_bucket_wanted(wanted, b);
	return n;
}

/* THE PEER'S SUMS OF CLASS `cls` in `buckets`, the answer in `t->reply`,
 * against this node's `n_mine` ids in `t->ids_buf`: 1 with the buckets that
 * differ in `wanted`; 0 where the peer answered no sums, a host from before, so
 * the class is listed whole. */
static int class_sums_differ(const fzn_reconcile_talk_t *t, uint8_t cls, uint32_t buckets, size_t n_mine,
                             uint8_t wanted[FZN_BUCKET_SUM_WANTED_LEN])
{
	static uint8_t mine[FZN_BUCKET_SUM_MAX * FZN_BUCKET_SUM_LEN];
	uint32_t need = 0, b;
	situ_msg_t m;
	situ_view_t v, at;

	if (!is(t->reply, t->reply_len, (uint8_t)FZN_RECONCILE_CLASS_SUMS) || t->reply_len > UINT32_MAX
	    || fzn_reconcile_wire_fzn_reconcile_class_sums_required(t->reply, (uint32_t)t->reply_len, &need) != SITU_OK
	    || need != t->reply_len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)t->reply, (uint32_t)t->reply_len);
	if (fzn_reconcile_wire_fzn_reconcile_class_sums_view(&m, 0u, (uint32_t)t->reply_len, &v) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_class_sums_validate(v) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_class_sums_class_get(v) != cls
	    || fzn_reconcile_wire_fzn_reconcile_class_sums_bucket_count_get(v) != buckets)
		return 0;
	class_sums_of((const uint8_t (*)[FZN_HOLDINGS_ID_LEN])t->ids_buf, n_mine, buckets, mine);
	memset(wanted, 0, FZN_BUCKET_SUM_WANTED_LEN);
	for (b = 0; b < buckets; b++) {
		if (fzn_reconcile_wire_fzn_reconcile_class_sums_sums_at(v, b, &at) != SITU_OK)
			return 0;
		if (memcmp(fzn_reconcile_wire_fzn_reconcile_sum_sum_ptr(at), mine + (size_t)b * FZN_BUCKET_SUM_LEN,
		           FZN_BUCKET_SUM_LEN)
		    != 0)
			fzn_bucket_want(wanted, b);
	}
	return 1;
}

static int round_go(fzn_reconcile_talk_t *t)
{
	struct round_frame *f = &t->round;
	fzn_node_apply_t *ap = f->ap;
	fzn_reconcile_tally_t *tally = f->tally;
	uint32_t wrote, need;
	situ_msg_t m;
	situ_view_t v, e, first;
	size_t n, count, i, asked_len;
	const uint8_t *ids;

	STEP_BEGIN(f);
	wrote = 0;
	(void)fzn_reconcile_wire_fzn_reconcile_digest_query_build(t->request, FZN_RECONCILE_DIGEST_QUERY_LEN,
	                                                          (uint8_t)FZN_CMD_RECONCILE,
	                                                          FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_DIGEST_QUERY, &wrote);
	STEP_ASK_FOR(f, FZN_RECONCILE_DIGEST_QUERY_LEN);
	if (!t->reply)
		STEP_DONE_WITH(f, FZN_RECONCILE_ERR_NO_ANSWER);
	/* EXACTLY ITS CLASSES by `required`, read through the view -- and
	 * NOT `validate`d, deliberately (sec 1391): the schema bounds a
	 * class at 8 and the count at 9, and a newer peer's digest naming a
	 * class this build does not know is passed over, not refused. */
	need = 0;
	if (!is(t->reply, t->reply_len, (uint8_t)FZN_RECONCILE_DIGEST) || t->reply_len < FZN_RECONCILE_DIGEST_HEAD_LEN
	    || t->reply_len > UINT32_MAX
	    || fzn_reconcile_wire_fzn_reconcile_digest_required(t->reply, (uint32_t)t->reply_len, &need) != SITU_OK
	    || need != t->reply_len)
		STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
	situ_msg_init(&m, (uint8_t *)(uintptr_t)t->reply, (uint32_t)t->reply_len);
	if (fzn_reconcile_wire_fzn_reconcile_digest_view(&m, 0u, (uint32_t)t->reply_len, &v) != SITU_OK)
		STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
	memset(f->listed, 0, sizeof(f->listed));
	for (n = 0; n < fzn_reconcile_wire_fzn_reconcile_digest_count_get(v); n++) {
		uint8_t cls;

		if (fzn_reconcile_wire_fzn_reconcile_digest_classes_at(v, (uint32_t)n, &e) != SITU_OK)
			STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
		cls = fzn_reconcile_wire_fzn_reconcile_class_class_get(e);
		/* A CLASS THIS BUILD DOES NOT KNOW is a newer peer's, passed over. */
		if (cls >= FZN_HOLDINGS_CLASSES)
			continue;
		f->listed[cls] = 1;
		f->their_count[cls] = fzn_reconcile_wire_fzn_reconcile_class_count_get(e);
		memcpy(f->theirs[cls], fzn_reconcile_wire_fzn_reconcile_class_digest_ptr(e), FZN_HOLDINGS_ID_LEN);
	}
	for (f->c = 0; f->c < FZN_HOLDINGS_CLASSES; f->c++) {
		{
			uint8_t mine[FZN_HOLDINGS_ID_LEN];
			size_t my_count = 0;
			fzn_holdings_err_t herr;

			f->n_mine = 0;
			f->n_lacked = 0;
			memset(&t->fetch, 0, sizeof(t->fetch));
			f->from = 0;
			f->skipped = 0;
			if (!f->listed[f->c] || f->their_count[f->c] == 0u)
				continue;
			/* NOTE CLAIMS ONLY WHERE THERE IS A NOTES STORE to file them. */
			if (f->c == FZN_HOLDINGS_NOTES && (!f->notes || !f->notes->file))
				continue;
			if (f->their_count[f->c] == COUNT_FULL) {
				tally->full++;
				continue;
			}
			herr = fzn_holdings_digest(ap->store, ap->hash, (fzn_holdings_class_t)f->c, mine, &my_count);
			if (herr == FZN_HOLDINGS_OK && my_count == f->their_count[f->c]
			    && memcmp(mine, f->theirs[f->c], sizeof(mine)) == 0)
				continue;
			if (herr == FZN_HOLDINGS_FULL) {
				tally->full++;
				continue;
			}
			/* ONCE A ROUND, where the first class differs: one taken after that is
			 * judged again next round, when the state has settled. */
			if (f->stated < 0)
				f->stated = ap->settled && held_state(ap, f->state);
			/* THEIRS AS IT WAS when its ids were gone through and none was lacking,
			 * and nothing changed here since: one held there and superseded here makes
			 * two differ for good, and every id was listed for it every round. sec
			 * 1884. */
			if (herr == FZN_HOLDINGS_OK && f->stated > 0
			    && settled(ap->settled, SETTLED_CLASS, f->theirs[f->c], f->state))
				continue;
			if (herr != FZN_HOLDINGS_OK
			    || fzn_holdings_ids_all(ap->store, ap->hash, (fzn_holdings_class_t)f->c, &t->ids_buf,
			                            &t->held_ids_room, &f->n_mine) != FZN_HOLDINGS_OK)
				STEP_DONE_WITH(f, FZN_RECONCILE_ERR_STORE);
		}
		tally->classes++;
		f->total = f->their_count[f->c];
		/* BY SUMS FIRST, sec 2093, where the class is more than a bucket: only
		 * the ids of a bucket whose sums differ are listed. A peer that answers
		 * otherwise -- a host from before, not knowing the message -- is listed
		 * whole, as ever. */
		f->buckets = fzn_buckets_for(f->n_mine > f->total ? f->n_mine : f->total, FZN_RECONCILE_CLASS_IDS_A_BUCKET,
		                             FZN_BUCKET_SUM_MAX);
		f->by_sums = 0;
		if (f->buckets > 1u) {
			wrote = 0;
			(void)fzn_reconcile_wire_fzn_reconcile_class_sums_query_build(
			        t->request, FZN_RECONCILE_CLASS_SUMS_QUERY_LEN, (uint8_t)FZN_CMD_RECONCILE,
			        FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_CLASS_SUMS_QUERY, (uint8_t)f->c, (uint16_t)f->buckets,
			        &wrote);
			STEP_ASK_FOR(f, FZN_RECONCILE_CLASS_SUMS_QUERY_LEN);
			if (!t->reply)
				STEP_DONE_WITH(f, FZN_RECONCILE_ERR_NO_ANSWER);
			if (class_sums_differ(t, (uint8_t)f->c, f->buckets, f->n_mine, f->wanted)) {
				const size_t differ = differ_of(f->wanted, f->buckets);

				f->by_sums = 1;
				tally->summed++;
				tally->buckets_differ += differ;
				/* AS MANY AS THE FIRST PAGE SAYS THOSE BUCKETS HOLD; none
				 * where no bucket differs, the digests' difference being
				 * their counts' alone. */
				f->total = differ ? UINT32_MAX : 0u;
			}
		}
		/* THEIR IDS, A PAGE AT A TIME, each this node does not hold
		 * noted. A page that brings none ends the listing: a peer whose
		 * class shrank since its digest is asked again next round. */
		while (f->from < f->total && f->n_lacked < FZN_HOLDINGS_MAX) {
			wrote = 0;
			if (f->by_sums) {
				(void)fzn_reconcile_wire_fzn_reconcile_class_bucket_ids_query_build(
				        t->request, FZN_RECONCILE_CLASS_BUCKET_IDS_QUERY_LEN, (uint8_t)FZN_CMD_RECONCILE,
				        FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_CLASS_BUCKET_IDS_QUERY, (uint8_t)f->c,
				        (uint16_t)f->buckets, (uint32_t)f->from, f->wanted, &wrote);
				asked_len = FZN_RECONCILE_CLASS_BUCKET_IDS_QUERY_LEN;
			} else {
				(void)fzn_reconcile_wire_fzn_reconcile_ids_query_build(t->request, FZN_RECONCILE_IDS_QUERY_LEN,
				                                                       (uint8_t)FZN_CMD_RECONCILE,
				                                                       FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_IDS_QUERY,
				                                                       (uint8_t)f->c, (uint32_t)f->from, &wrote);
				asked_len = FZN_RECONCILE_IDS_QUERY_LEN;
			}
			STEP_ASK_FOR(f, asked_len);
			if (!t->reply)
				STEP_DONE_WITH(f, FZN_RECONCILE_ERR_NO_ANSWER);
			/* THE PAGE READ WHOLE AS THE SCHEMA SAYS, sec 1391, of the
			 * class and page asked. */
			need = 0;
			if (!is(t->reply, t->reply_len, (uint8_t)FZN_RECONCILE_IDS) || t->reply_len < FZN_RECONCILE_IDS_HEAD_LEN
			    || t->reply_len > UINT32_MAX
			    || fzn_reconcile_wire_fzn_reconcile_ids_required(t->reply, (uint32_t)t->reply_len, &need) != SITU_OK
			    || need != t->reply_len)
				STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
			situ_msg_init(&m, (uint8_t *)(uintptr_t)t->reply, (uint32_t)t->reply_len);
			if (fzn_reconcile_wire_fzn_reconcile_ids_view(&m, 0u, (uint32_t)t->reply_len, &v) != SITU_OK
			    || fzn_reconcile_wire_fzn_reconcile_ids_validate(v) != SITU_OK
			    || fzn_reconcile_wire_fzn_reconcile_ids_class_get(v) != (uint8_t)f->c
			    || fzn_reconcile_wire_fzn_reconcile_ids_from_get(v) != f->from)
				STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
			count = fzn_reconcile_wire_fzn_reconcile_ids_count_get(v);
			if (f->by_sums)
				f->total = fzn_reconcile_wire_fzn_reconcile_ids_total_get(v);
			tally->ids_listed += count;
			if (count == 0u)
				break;
			if (fzn_reconcile_wire_fzn_reconcile_ids_ids_at(v, 0u, &first) != SITU_OK)
				STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
			ids = situ_base(first);
			for (i = 0; i < count && f->n_lacked < FZN_HOLDINGS_MAX; i++) {
				const uint8_t *id = ids + (i * FZN_HOLDINGS_ID_LEN);

				if (fzn_holdings_among((const uint8_t(*)[FZN_HOLDINGS_ID_LEN])t->ids_buf, f->n_mine, id)
				    || (f->stated > 0 && settled(ap->settled, SETTLED_OBJECT, id, f->state)))
					continue;
				/* ANOTHER PEER'S TALK FETCHES IT this pass, sec 2116. */
				if (!claim(t, (uint8_t)f->c, id)) {
					f->skipped++;
					continue;
				}
				/* ROOM AS LACKED, doubling from 64 to FZN_HOLDINGS_MAX. */
				if (f->n_lacked == t->lacked_room) {
					size_t room = t->lacked_room ? 2u * t->lacked_room : 64u;
					void *more;

					if (room > FZN_HOLDINGS_MAX)
						room = FZN_HOLDINGS_MAX;
					more = realloc(t->lacked, room * sizeof(*t->lacked));
					if (!more)
						STEP_DONE_WITH(f, FZN_RECONCILE_ERR_STORE);
					t->lacked = more;
					t->lacked_room = room;
				}
				memcpy(t->lacked[f->n_lacked++], id, FZN_HOLDINGS_ID_LEN);
			}
			f->from += count;
		}
		tally->lacked += f->n_lacked;
		if (f->stated > 0 && f->from >= f->total && f->n_lacked == 0u && f->skipped == 0u)
			settle(ap->settled, SETTLED_CLASS, f->theirs[f->c], f->state);
		/* AS MANY TAKEN AS LACKED at the most, the room of the class before
		 * let go. */
		t->n_took = 0;
		free(t->took);
		t->took = NULL;
		t->took_room = 0;
		if (f->n_lacked) {
			if (!(t->took = malloc(f->n_lacked * sizeof(*t->took))))
				STEP_DONE_WITH(f, FZN_RECONCILE_ERR_STORE);
			t->took_room = f->n_lacked;
		}
		memset(&t->fetch, 0, sizeof(t->fetch));
		t->fetch.cls = (uint8_t)f->c;
		t->fetch.n = f->n_lacked;
		STEP_AWAIT(f, fetch_go);
		if (f->stated > 0)
			note_unkept(t, (fzn_holdings_class_t)f->c, f->state, tally);
		if (t->fetch.err != FZN_RECONCILE_OK)
			STEP_DONE_WITH(f, t->fetch.err);
	}
	STEP_END(f);
}

fzn_reconcile_err_t fzn_reconcile_round_begin(fzn_reconcile_talk_t *t, fzn_node_apply_t *ap,
                                              const fzn_reconcile_notes_t *notes, fzn_reconcile_tally_t *tally)
{
	if (!t || !ap || !ap->store || !ap->hash || !ap->hash->hash || !tally)
		return FZN_RECONCILE_ERR_MALFORMED;
	memset(tally, 0, sizeof(*tally));
	round_let_go(t);
	memset(&t->round, 0, sizeof(t->round));
	t->round.ap = ap;
	t->round.notes = notes;
	t->round.tally = tally;
	t->round.stated = -1;
	talk_begin(t, round_go, &t->round.err);
	return FZN_RECONCILE_OK;
}

fzn_reconcile_err_t fzn_reconcile_round(fzn_node_apply_t *ap, const fzn_reconcile_notes_t *notes,
                                        fzn_reconcile_ask_t ask, void *ask_ctx, uint8_t *reply,
                                        size_t reply_cap, fzn_reconcile_tally_t *tally)
{
	fzn_reconcile_talk_t *t;
	fzn_reconcile_err_t err;

	if (!ap || !ap->store || !ap->hash || !ap->hash->hash || !ask || !reply || !tally
	    || reply_cap < FZN_RECONCILE_REPLY_MIN)
		return FZN_RECONCILE_ERR_MALFORMED;
	t = fzn_reconcile_talk_new(NULL);
	if (!t)
		return FZN_RECONCILE_ERR_STORE;
	err = fzn_reconcile_round_begin(t, ap, notes, tally);
	if (err == FZN_RECONCILE_OK)
		err = drive(t, ask, ask_ctx, reply, reply_cap);
	fzn_reconcile_talk_free(t);
	return err;
}

/* ---- append-only kinds, the round's half --------------------------------- */

/* ---- the asking side's messages, through situ's code, sec 1390 ---------- */

/* AN ITEM'S QUERY, from `offset`. */
static void item_query(uint8_t request[FZN_RECONCILE_ITEM_QUERY_LEN], uint8_t kind,
                       const uint8_t id[FZN_BUCKETS_ID_LEN], uint32_t offset)
{
	uint32_t wrote = 0;

	(void)fzn_reconcile_wire_fzn_reconcile_item_query_build(request, FZN_RECONCILE_ITEM_QUERY_LEN, (uint8_t)FZN_CMD_RECONCILE,
	                                                        FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_ITEM_QUERY, kind, id,
	                                                        offset, &wrote);
}

/* AN ITEM'S ANSWER READ WHOLE AS THE SCHEMA SAYS -- a total of at most 64
 * MiB, EXACTLY ITS BYTES -- and of the item and offset asked: 1 with `v`,
 * in `m`, the caller's. */
static int item_answer(situ_msg_t *m, const uint8_t *reply, size_t reply_len, uint8_t kind,
                       const uint8_t id[FZN_BUCKETS_ID_LEN], uint32_t offset, situ_view_t *v)
{
	uint32_t need = 0;

	if (!is(reply, reply_len, (uint8_t)FZN_RECONCILE_ITEM) || reply_len < FZN_RECONCILE_ITEM_HEAD_LEN
	    || reply_len > UINT32_MAX
	    || fzn_reconcile_wire_fzn_reconcile_item_required(reply, (uint32_t)reply_len, &need) != SITU_OK
	    || need != reply_len)
		return 0;
	situ_msg_init(m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
	return fzn_reconcile_wire_fzn_reconcile_item_view(m, 0u, (uint32_t)reply_len, v) == SITU_OK
	       && fzn_reconcile_wire_fzn_reconcile_item_validate(*v) == SITU_OK
	       && fzn_reconcile_wire_fzn_reconcile_item_kind_get(*v) == kind
	       && memcmp(fzn_reconcile_wire_fzn_reconcile_item_id_ptr(*v), id, FZN_BUCKETS_ID_LEN) == 0
	       && fzn_reconcile_wire_fzn_reconcile_item_offset_get(*v) == offset;
}

/* A BUCKETS QUERY, from `from`. */
static void buckets_query(uint8_t request[FZN_RECONCILE_BUCKETS_QUERY_LEN], uint8_t kind, uint32_t from)
{
	uint32_t wrote = 0;

	(void)fzn_reconcile_wire_fzn_reconcile_buckets_query_build(request, FZN_RECONCILE_BUCKETS_QUERY_LEN,
	                                                           (uint8_t)FZN_CMD_RECONCILE,
	                                                           FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_BUCKETS_QUERY, kind,
	                                                           from, &wrote);
}

/* A BUCKETS PAGE READ WHOLE AS THE SCHEMA SAYS -- EXACTLY ITS BUCKETS --
 * and of the kind and page asked: 1 with `v`, in `m`, the caller's. */
static int buckets_page(situ_msg_t *m, const uint8_t *reply, size_t reply_len, uint8_t kind, uint32_t from,
                        situ_view_t *v)
{
	uint32_t need = 0;

	if (!is(reply, reply_len, (uint8_t)FZN_RECONCILE_BUCKETS) || reply_len < FZN_RECONCILE_BUCKETS_HEAD_LEN
	    || reply_len > UINT32_MAX
	    || fzn_reconcile_wire_fzn_reconcile_buckets_required(reply, (uint32_t)reply_len, &need) != SITU_OK
	    || need != reply_len)
		return 0;
	situ_msg_init(m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
	return fzn_reconcile_wire_fzn_reconcile_buckets_view(m, 0u, (uint32_t)reply_len, v) == SITU_OK
	       && fzn_reconcile_wire_fzn_reconcile_buckets_validate(*v) == SITU_OK
	       && fzn_reconcile_wire_fzn_reconcile_buckets_kind_get(*v) == kind
	       && fzn_reconcile_wire_fzn_reconcile_buckets_from_get(*v) == from;
}

/* ONE BUCKET OF A PAGE, into `out`. 0 when its place does not read. */
static int bucket_at(situ_view_t v, size_t i, fzn_bucket_t *out)
{
	situ_view_t e;

	if (fzn_reconcile_wire_fzn_reconcile_buckets_buckets_at(v, (uint32_t)i, &e) != SITU_OK)
		return 0;
	memcpy(out->subject, fzn_reconcile_wire_fzn_reconcile_bucket_subject_ptr(e), FZN_PUBKEY_LEN);
	out->month = fzn_reconcile_wire_fzn_reconcile_bucket_month_get(e);
	out->count = fzn_reconcile_wire_fzn_reconcile_bucket_count_get(e);
	memcpy(out->digest, fzn_reconcile_wire_fzn_reconcile_bucket_digest_ptr(e), FZN_BUCKETS_ID_LEN);
	return 1;
}

/* A BUCKET'S IDS QUERY, from `from`. */
static void bucket_ids_query(uint8_t request[FZN_RECONCILE_BUCKET_IDS_QUERY_LEN], uint8_t kind,
                             const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month, uint32_t from)
{
	uint32_t wrote = 0;

	(void)fzn_reconcile_wire_fzn_reconcile_bucket_ids_query_build(request, FZN_RECONCILE_BUCKET_IDS_QUERY_LEN,
	                                                              (uint8_t)FZN_CMD_RECONCILE,
	                                                              FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_BUCKET_IDS_QUERY,
	                                                              kind, subject, month, from, &wrote);
}

/* A BUCKET'S IDS PAGE READ WHOLE AS THE SCHEMA SAYS -- EXACTLY ITS IDS --
 * and of the bucket and page asked: 1 with `v`, in `m`, and `*ids` the
 * first of its ids, one after another. */
static int bucket_ids_page(situ_msg_t *m, const uint8_t *reply, size_t reply_len, uint8_t kind,
                           const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month, uint32_t from, situ_view_t *v,
                           const uint8_t **ids)
{
	uint32_t need = 0;
	situ_view_t e;

	if (!is(reply, reply_len, (uint8_t)FZN_RECONCILE_BUCKET_IDS) || reply_len < FZN_RECONCILE_BUCKET_IDS_HEAD_LEN
	    || reply_len > UINT32_MAX
	    || fzn_reconcile_wire_fzn_reconcile_bucket_ids_required(reply, (uint32_t)reply_len, &need) != SITU_OK
	    || need != reply_len)
		return 0;
	situ_msg_init(m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
	if (fzn_reconcile_wire_fzn_reconcile_bucket_ids_view(m, 0u, (uint32_t)reply_len, v) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_bucket_ids_validate(*v) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_bucket_ids_kind_get(*v) != kind
	    || memcmp(fzn_reconcile_wire_fzn_reconcile_bucket_ids_subject_ptr(*v), subject, FZN_PUBKEY_LEN) != 0
	    || fzn_reconcile_wire_fzn_reconcile_bucket_ids_month_get(*v) != month
	    || fzn_reconcile_wire_fzn_reconcile_bucket_ids_from_get(*v) != from)
		return 0;
	*ids = fzn_reconcile_wire_fzn_reconcile_bucket_ids_count_get(*v)
	                       && fzn_reconcile_wire_fzn_reconcile_bucket_ids_ids_at(*v, 0u, &e) == SITU_OK
	               ? situ_base(e)
	               : NULL;
	return 1;
}

fzn_reconcile_err_t fzn_reconcile_peer_holds(fzn_buckets_kind_t kind,
                                             const uint8_t id[FZN_BUCKETS_ID_LEN],
                                             fzn_reconcile_ask_t ask, void *ask_ctx,
                                             uint8_t *reply, size_t reply_cap, int *held)
{
	uint8_t request[FZN_RECONCILE_ITEM_QUERY_LEN];
	size_t reply_len = 0;
	situ_msg_t m;
	situ_view_t v;

	if (!held)
		return FZN_RECONCILE_ERR_MALFORMED;
	*held = 0;
	if (!id || !ask || !reply || reply_cap < FZN_RECONCILE_ITEM_HEAD_LEN
	    || (unsigned)kind >= FZN_BUCKETS_KINDS)
		return FZN_RECONCILE_ERR_MALFORMED;
	/* PAST ANY END: the length, and no byte. */
	item_query(request, (uint8_t)kind, id, HOLDS_ASKED_AT);
	if (!ask(ask_ctx, request, sizeof(request), reply, reply_cap, &reply_len))
		return FZN_RECONCILE_ERR_NO_ANSWER;
	if (!item_answer(&m, reply, reply_len, (uint8_t)kind, id, HOLDS_ASKED_AT, &v))
		return FZN_RECONCILE_ERR_SHAPE;
	*held = fzn_reconcile_wire_fzn_reconcile_item_total_get(v) > 0u;
	return FZN_RECONCILE_OK;
}

/* ONE ITEM BY ID, whole, in as many pieces as the replies take. One that
 * fits a row lands in the talk's fetched_item, `len` bytes, 0 when the peer no
 * longer holds it. One past FZN_BUCKETS_ITEM_MAX goes piece by piece to the
 * kind's STAGE and then FINISH (sec 570), its outcome in `large` with `len` 0;
 * a kind that takes none, or a stage that refuses, is REFUSED and asked no
 * more. A large one while another talk of the pass stages one is `skipped`,
 * for the next round: the kinds have one place to put an item together. */
static int item_go(fzn_reconcile_talk_t *t)
{
	struct item_frame *f = &t->item;
	const fzn_reconcile_filer_t *filer = f->filer;
	situ_msg_t m;
	situ_view_t v;
	size_t n;

	STEP_BEGIN(f);
	if (t->with && t->claims->partial.on && t->claims->partial.kind == f->kind
	    && memcmp(t->claims->partial.id, f->id, FZN_BUCKETS_ID_LEN) == 0
	    && memcmp(t->claims->partial.peer, t->peer, FZN_PUBKEY_LEN) == 0) {
		if (!stager_take(t)) {
			f->skipped = 1;
			STEP_DONE_WITH(f, FZN_RECONCILE_OK);
		}
		f->got = t->claims->partial.got;
		f->total = t->claims->partial.total;
		f->is_large = f->resumed = 1;
		t->claims->partial.on = 0;
	}
	do {
		item_query(t->request, (uint8_t)f->kind, f->id, (uint32_t)f->got);
		STEP_ASK_FOR(f, FZN_RECONCILE_ITEM_QUERY_LEN);
		if (!t->reply)
			STEP_DONE_WITH(f, FZN_RECONCILE_ERR_NO_ANSWER);
		if (!item_answer(&m, t->reply, t->reply_len, (uint8_t)f->kind, f->id, (uint32_t)f->got, &v))
			STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
		/* ONE LENGTH FOR THE WHOLE ITEM: a peer that changes it part way
		 * is answering for another item. */
		if (f->got == 0u) {
			f->total = fzn_reconcile_wire_fzn_reconcile_item_total_get(v);
			if (f->total > FZN_BUCKETS_LARGE_MAX)
				STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
			f->is_large = f->total > FZN_BUCKETS_ITEM_MAX;
			if (f->is_large && (!filer->stage || !filer->finish)) {
				f->large = FZN_NODE_APPLY_REFUSED;
				STEP_DONE_WITH(f, FZN_RECONCILE_OK);
			}
			if (f->is_large && !stager_take(t)) {
				f->skipped = 1;
				STEP_DONE_WITH(f, FZN_RECONCILE_OK);
			}
		} else if (f->resumed && fzn_reconcile_wire_fzn_reconcile_item_total_get(v) == 0u) {
			/* LET GO BY THE PEER since it was broken off. */
			f->is_large = 0;
			f->total = 0u;
		} else if (fzn_reconcile_wire_fzn_reconcile_item_total_get(v) != f->total) {
			STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
		}
		if (f->total == 0u)
			STEP_DONE_WITH(f, FZN_RECONCILE_OK);
		n = fzn_reconcile_wire_fzn_reconcile_item_len_get(v);
		/* A PIECE THAT MOVES NOTHING ends it, or a peer could keep this
		 * asking for ever. */
		if (n == 0u || n > f->total - f->got)
			STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
		/* THE STAGING PLACE TAKEN OVER by another talk since this was asked. */
		if (f->is_large && !stager_take(t)) {
			f->skipped = 1;
			STEP_DONE_WITH(f, FZN_RECONCILE_OK);
		}
		if (f->is_large) {
			if (!filer->stage(filer->ctx, f->id, f->total, f->got, fzn_reconcile_wire_fzn_reconcile_item_bytes_ptr(v),
			                  n)) {
				/* WHAT WAS STAGED IS GONE, another item put together there
				 * since: this one from its start. */
				if (f->resumed) {
					f->resumed = 0;
					f->got = 0u;
					continue;
				}
				f->large = FZN_NODE_APPLY_REFUSED;
				STEP_DONE_WITH(f, FZN_RECONCILE_OK);
			}
		} else {
			memcpy(t->fetched_item + f->got, fzn_reconcile_wire_fzn_reconcile_item_bytes_ptr(v), n);
		}
		f->got += n;
	} while (f->got < f->total);
	if (f->is_large)
		f->large = filer->finish(filer->ctx, f->subject, f->month, f->id, f->total);
	else
		f->len = f->total;
	STEP_END(f);
}

/* HOW FAR ONE BUCKET WAS GONE THROUGH with this peer, sec 1884: its row, made where
 * there is none with `make`, or NULL. Few are ever wanted, those that differ and change,
 * so they are looked through; past THROUGH_MAX they are all forgotten. Good until the
 * next call. */
#define THROUGH_MAX 4096u
static struct fzn_reconcile_through *through_of(fzn_reconcile_settled_t *s, uint8_t what, fzn_buckets_kind_t kind,
                                                const uint8_t *subject, uint32_t month, int make)
{
	uint8_t key[32], where[32];
	struct fzn_reconcile_through *t = NULL;
	size_t i;

	if (!s)
		return NULL;
	memset(where, 0, sizeof(where));
	where[0] = (uint8_t)kind;
	fzn_put_be32(where + 1, month);
	if (!settled_key(s, what, subject, where, key))
		return NULL;
	for (i = 0; i < s->through_used; i++)
		if (memcmp(s->through[i].key, key, sizeof(key)) == 0) {
			if (holds(s->through[i].until, s->now))
				return &s->through[i];
			t = &s->through[i];
			break;
		}
	if (!make)
		return NULL;
	if (!t) {
		if (s->through_used == s->through_cap) {
			const size_t cap = s->through_cap ? s->through_cap * 2u : 64u;
			struct fzn_reconcile_through *more =
			        cap <= THROUGH_MAX ? realloc(s->through, cap * sizeof(*more)) : NULL;

			if (more) {
				s->through = more;
				s->through_cap = cap;
			} else if (s->through_cap) {
				s->through_used = 0;
			} else {
				return NULL;
			}
		}
		t = &s->through[s->through_used++];
	}
	memset(t, 0, sizeof(*t));
	memcpy(t->key, key, sizeof(key));
	/* FROM WHEN IT WAS BEGUN, not from when it last grew: so every id is looked at
	 * again in the end, whatever the peer did to its list. */
	t->until = s->now + FZN_RECONCILE_SETTLED_S;
	return t;
}

/* A WALK OF A BUCKET'S IDS begun at `places`, of the sum `sum`, or at its start; and an
 * id more, at the place `at` counted from 1 -- one summed before is not again. */
static void walked_look(struct walked *w, const fzn_buckets_t *b, fzn_buckets_kind_t kind, const uint8_t *subject,
                        uint32_t month)
{
	uint8_t digest[FZN_BUCKETS_ID_LEN];

	if (w->places == w->count)
		w->all = fzn_buckets_digest_of(b, kind, subject, month, w->places, w->sum, digest)
		         && memcmp(digest, w->digest, sizeof(digest)) == 0;
}

static void walked_from(struct walked *w, uint64_t places, const uint8_t *sum)
{
	w->places = places;
	w->all = 0;
	if (places)
		memcpy(w->sum, sum, sizeof(w->sum));
	else
		memset(w->sum, 0, sizeof(w->sum));
}

static void walked_add(struct walked *w, uint64_t at, const uint8_t *id, const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                       const uint8_t *subject, uint32_t month)
{
	if (at <= w->places)
		return;
	fzn_buckets_sum_add(w->sum, id);
	w->places = at;
	walked_look(w, b, kind, subject, month);
}

/* THE LIST WAS NOT WHAT WAS GONE THROUGH, a newer id moved to a place before the one
 * gone on from or one gone between two pages: what was noted of it is forgotten. */
static void through_forget(fzn_reconcile_settled_t *s, uint8_t what, fzn_buckets_kind_t kind, const uint8_t *subject,
                           uint32_t month)
{
	struct fzn_reconcile_through *far = through_of(s, what, kind, subject, month, 0);

	if (far)
		far->until = 0;
}

/* HOW AN ITEM CLAIMED ENDED, sec 2130: one the peer listed and did not give is
 * noted as withheld, and a large one broken off part way is kept to go on with. */
static void item_ended(fzn_reconcile_talk_t *t)
{
	const struct item_frame *f = &t->item;

	/* ONE LEFT FOR ANOTHER TALK'S STAGING is that talk's to take, where its
	 * peer lists it too: claimed here still, none would this pass. */
	if (f->skipped)
		claim_weaken(t, CLAIM_KIND(f->kind), f->id);
	if (!t->with || f->skipped)
		return;
	if (f->err == FZN_RECONCILE_OK
	    && (f->is_large ? f->large != FZN_NODE_APPLY_REFUSED : f->len != 0u))
		return;
	withhold(t, CLAIM_KIND(f->kind), f->id);
	if (!f->is_large || !f->got)
		return;
	withhold(t, CLAIM_STAGER, no_id);
	if (f->err != FZN_RECONCILE_ERR_NO_ANSWER || t->claims->stager != t)
		return;
	t->claims->partial.on = 1;
	memcpy(t->claims->partial.peer, t->peer, FZN_PUBKEY_LEN);
	memcpy(t->claims->partial.id, f->id, FZN_BUCKETS_ID_LEN);
	t->claims->partial.kind = f->kind;
	t->claims->partial.got = f->got;
	t->claims->partial.total = f->total;
}

/* HOW FAR THE BUCKET WAS GONE THROUGH, noted: at its end, and where it is broken
 * off, so a bucket longer than one pass has time for goes on where it was. */
static void take_through(const struct take_frame *f)
{
	struct fzn_reconcile_through *far =
	        f->through ? through_of(f->filer->settled, THROUGH_TAKEN, f->kind, f->subject, f->month, 1) : NULL;

	if (far) {
		far->theirs = f->through;
		memcpy(far->last_theirs, f->last, sizeof(f->last));
		memcpy(far->sum_theirs, f->through_sum, sizeof(f->through_sum));
	}
}

/* `list` (room `*room`) grown to hold `want` of `size` bytes each: the
 * list, moved or not, or NULL when it cannot grow, `list` then kept. */
static void *grown(void *list, size_t *room, size_t want, size_t size)
{
	size_t n = *room ? *room : 64u;
	void *more;

	if (want <= *room)
		return list;
	while (n < want) {
		if (n > SIZE_MAX / 2u)
			return NULL;
		n *= 2u;
	}
	if (n > SIZE_MAX / size || !(more = realloc(list, n * size)))
		return NULL;
	*room = n;
	return more;
}

/* ---- the lists of many buckets at once, sec 2278 ------------------------------ */

/* ONE MORE BUCKET in the ask `t->request` is made into, its ids from `from`: left out where
 * they are too many to be asked for with others'. */
static void list_add(fzn_reconcile_talk_t *t, size_t *n, const fzn_bucket_t *k, uint64_t from)
{
	uint8_t *at = t->request + FZN_RECONCILE_LISTS_QUERY_HEAD_LEN + *n * FZN_RECONCILE_LIST_FROM_LEN;

	if (from > k->count || k->count - from > FZN_RECONCILE_LIST_SHORT || from > UINT32_MAX)
		return;
	memcpy(at, k->subject, FZN_PUBKEY_LEN);
	fzn_put_be32(at + FZN_PUBKEY_LEN, k->month);
	fzn_put_be32(at + FZN_PUBKEY_LEN + 4u, (uint32_t)from);
	(*n)++;
}

/* THE ASK FOR `n` OF THEM, its length; 0 for fewer than two, each then asked for alone. */
static size_t lists_query(fzn_reconcile_talk_t *t, fzn_buckets_kind_t kind, size_t n)
{
	if (n < 2u)
		return 0;
	t->request[0] = (uint8_t)FZN_CMD_RECONCILE;
	t->request[1] = (uint8_t)FZN_RECONCILE_LISTS_QUERY;
	t->request[2] = (uint8_t)kind;
	t->request[3] = (uint8_t)n;
	return FZN_RECONCILE_LISTS_QUERY_HEAD_LEN + n * FZN_RECONCILE_LIST_FROM_LEN;
}

/* ITS ANSWER kept: 1, or 0 where it is no such answer, an older host's. */
static int lists_came(fzn_reconcile_talk_t *t)
{
	situ_cursor_t c = { 0 };
	situ_msg_t m;
	situ_view_t v, part;
	uint32_t need = 0;
	uint8_t *kept;
	size_t k, n;

	t->n_lists = 0;
	if (!is(t->reply, t->reply_len, (uint8_t)FZN_RECONCILE_LISTS) || t->reply_len < FZN_RECONCILE_LISTS_HEAD_LEN
	    || t->reply_len > UINT32_MAX
	    || fzn_reconcile_wire_fzn_reconcile_lists_required(t->reply, (uint32_t)t->reply_len, &need) != SITU_OK
	    || need != t->reply_len)
		return 0;
	kept = grown(t->lists, &t->lists_room, t->reply_len, 1u);
	if (!kept)
		return 0;
	t->lists = kept;
	memcpy(kept, t->reply, t->reply_len);
	situ_msg_init(&m, kept, (uint32_t)t->reply_len);
	if (fzn_reconcile_wire_fzn_reconcile_lists_view(&m, 0u, (uint32_t)t->reply_len, &v) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_lists_validate(v) != SITU_OK)
		return 0;
	n = fzn_reconcile_wire_fzn_reconcile_lists_count_get(v);
	for (k = 0; k < n && k < FZN_RECONCILE_LISTS_MAX; k++) {
		if (fzn_reconcile_wire_fzn_reconcile_lists_parts_next(v, &c, &part) != SITU_OK)
			return 0;
		t->list[k].at = (uint32_t)(fzn_reconcile_wire_fzn_reconcile_part_bytes_ptr(part) - kept);
		t->list[k].len = fzn_reconcile_wire_fzn_reconcile_part_len_get(part);
	}
	t->n_lists = k;
	return 1;
}

/* THE LIST OF (`subject`, `month`) FROM `from`, where it came with others: 1, `t->reply` then
 * what its own ask would have been answered. */
static int list_here(fzn_reconcile_talk_t *t, fzn_buckets_kind_t kind, const uint8_t subject[FZN_PUBKEY_LEN],
                     uint32_t month, uint64_t from)
{
	const uint8_t *listed;
	situ_msg_t m;
	situ_view_t v;
	size_t k;

	for (k = 0; k < t->n_lists; k++)
		if (bucket_ids_page(&m, t->lists + t->list[k].at, t->list[k].len, (uint8_t)kind, subject, month, (uint32_t)from,
		                    &v, &listed)) {
			t->reply = t->lists + t->list[k].at;
			t->reply_len = t->list[k].len;
			t->list[k].len = 0;
			return 1;
		}
	return 0;
}

/* WHERE THE PEER'S LIST OF A BUCKET IS ASKED FROM by `take_go`: the last one gone through. */
static uint64_t taken_from(const fzn_reconcile_filer_t *filer, fzn_buckets_kind_t kind, const fzn_bucket_t *k)
{
	const struct fzn_reconcile_through *far = through_of(filer->settled, THROUGH_TAKEN, kind, k->subject, k->month, 0);

	return far && far->theirs ? far->theirs - 1u : 0u;
}

/* WHETHER A LIST OF `k` IS HERE, come with others. */
static int list_came(const fzn_reconcile_talk_t *t, const fzn_bucket_t *k)
{
	size_t l;

	for (l = 0; l < t->n_lists; l++)
		if (t->list[l].len >= FZN_RECONCILE_BUCKET_IDS_HEAD_LEN
		    && memcmp(t->lists + t->list[l].at + 3u, k->subject, FZN_PUBKEY_LEN) == 0
		    && fzn_get_be32(t->lists + t->list[l].at + 3u + FZN_PUBKEY_LEN) == k->month)
			return 1;
	return 0;
}

/* THE LISTS OF THE PAGE'S BUCKETS from the one gone through, those that differ: the ask's
 * length, 0 where it is not worth one or the first of them has come already. */
static size_t lists_to_take(fzn_reconcile_talk_t *t)
{
	const struct buckets_frame *f = &t->buckets;
	size_t i, n = 0;

	if (t->unlisted)
		return 0;
	for (i = f->i; i < f->count && n < FZN_RECONCILE_LISTS_MAX; i++) {
		const fzn_bucket_t *k = &t->listed_buckets[i];
		fzn_bucket_t mine;

		if (i == f->i && list_came(t, k))
			return 0;
		if (!k->count || fzn_buckets_gone(f->b, f->kind, k->subject, k->month)
		    || fzn_buckets_bucket(f->b, f->kind, k->subject, k->month, &mine) != FZN_BUCKETS_OK
		    || (mine.count == k->count && memcmp(mine.digest, k->digest, FZN_BUCKETS_ID_LEN) == 0)
		    || settled(f->filer->settled, SETTLED_TAKEN, k->digest, mine.digest))
			continue;
		list_add(t, &n, k, taken_from(f->filer, f->kind, k));
		/* THE FIRST IS TOO LONG for company: asked for alone. */
		if (!n)
			return 0;
	}
	return lists_query(t, f->kind, n);
}

/* WHAT AN ITEM ASKED FOR WITH MANY came to: `came`'s `what`. */
enum { CAME_NOTHING = 1, CAME_WHOLE, CAME_ALONE };

/* THE PLACES OF THE PAGE FROM THE ONE GONE THROUGH that this node lacks and no other talk
 * fetches, asked for at once: how many, the ask in `t->request`. Fewer than two are not worth
 * one, nor the kinds whose items are files, asked for alone whatever was answered. */
static size_t many_query(fzn_reconcile_talk_t *t)
{
	struct take_frame *f = &t->take;
	situ_msg_t m;
	situ_view_t v;
	size_t n = 0, i;

	if (t->singly || f->singly || (f->kind != FZN_BUCKETS_MESSAGES && f->kind != FZN_BUCKETS_RECORDS))
		return 0;
	memset(f->many, 0, sizeof(f->many));
	f->many_at = f->i;
	for (i = 0; i < FZN_RECONCILE_MANY_MAX && f->i + i < f->count; i++) {
		const uint8_t *id = t->listed_ids[f->i + i];

		if (i && (fzn_buckets_has(f->b, f->kind, id) || settled(f->filer->settled, SETTLED_ITEM, id, NULL)
		          || !claim(t, CLAIM_KIND(f->kind), id)))
			continue;
		f->many[i / 8u] |= (uint8_t)(1u << (i % 8u));
		n++;
	}
	if (n < 2u)
		return 0;
	memset(t->request, 0, FZN_RECONCILE_ITEMS_QUERY_LEN);
	situ_msg_init(&m, t->request, FZN_RECONCILE_ITEMS_QUERY_LEN);
	if (fzn_reconcile_wire_fzn_reconcile_items_query_view(&m, 0u, &v) != SITU_OK)
		return 0;
	fzn_reconcile_wire_fzn_reconcile_items_query_version_set(v, (uint8_t)FZN_CMD_RECONCILE);
	fzn_reconcile_wire_fzn_reconcile_items_query_type_set(v, FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_ITEMS_QUERY);
	fzn_reconcile_wire_fzn_reconcile_items_query_kind_set(v, (uint8_t)f->kind);
	memcpy(fzn_reconcile_wire_fzn_reconcile_items_query_subject_ptr(v), f->subject, FZN_PUBKEY_LEN);
	fzn_reconcile_wire_fzn_reconcile_items_query_month_set(v, f->month);
	fzn_reconcile_wire_fzn_reconcile_items_query_from_set(v, (uint32_t)(f->from - f->count + f->i));
	memcpy(fzn_reconcile_wire_fzn_reconcile_items_query_first_ptr(v), t->listed_ids[f->i], FZN_BUCKETS_ID_LEN);
	memcpy(fzn_reconcile_wire_fzn_reconcile_items_query_want_ptr(v), f->many, sizeof(f->many));
	return n;
}

/* THOSE ASKED FOR AT ONCE AND NOT GIVEN, from the one gone through: noted as one asked for alone
 * is, sec 2130. All of them are claimed, so a peer that lists and never gives would else keep
 * them, bar one a pass, from the peer beside it. */
static void many_withheld(fzn_reconcile_talk_t *t)
{
	const struct take_frame *f = &t->take;
	size_t i;

	if (!t->with)
		return;
	for (i = f->i > f->many_at ? f->i - f->many_at : 0u; i < FZN_RECONCILE_MANY_MAX && f->many_at + i < f->count; i++)
		if ((f->many[i / 8u] >> (i % 8u) & 1u) && !t->came[f->many_at + i].what)
			withhold(t, CLAIM_KIND(f->kind), t->listed_ids[f->many_at + i]);
}

/* ITS ANSWER, kept, and what it says of each place: 1, or 0 where it is no such answer --
 * an older host's -- and nothing is noted. */
static int many_came(fzn_reconcile_talk_t *t)
{
	struct take_frame *f = &t->take;
	situ_cursor_t c = { 0 };
	situ_msg_t m;
	situ_view_t v, one;
	uint32_t need = 0;
	size_t i, n;
	uint8_t *kept;

	if (!is(t->reply, t->reply_len, (uint8_t)FZN_RECONCILE_ITEMS) || t->reply_len < FZN_RECONCILE_ITEMS_HEAD_LEN
	    || t->reply_len > UINT32_MAX
	    || fzn_reconcile_wire_fzn_reconcile_items_required(t->reply, (uint32_t)t->reply_len, &need) != SITU_OK
	    || need != t->reply_len)
		return 0;
	kept = grown(t->many, &t->many_room, t->reply_len, 1u);
	if (!kept)
		return 0;
	t->many = kept;
	memcpy(kept, t->reply, t->reply_len);
	situ_msg_init(&m, kept, (uint32_t)t->reply_len);
	if (fzn_reconcile_wire_fzn_reconcile_items_view(&m, 0u, (uint32_t)t->reply_len, &v) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_items_validate(v) != SITU_OK
	    || fzn_reconcile_wire_fzn_reconcile_items_kind_get(v) != (uint8_t)f->kind
	    || fzn_reconcile_wire_fzn_reconcile_items_from_get(v) != (uint32_t)(f->from - f->count + f->many_at))
		return 0;
	n = fzn_reconcile_wire_fzn_reconcile_items_count_get(v);
	/* NONE OF WHAT WAS WANTED: its list is another now. */
	if (!n)
		f->singly = 1;
	for (i = 0; n && i < FZN_RECONCILE_MANY_MAX && f->many_at + i < f->count; i++) {
		struct came *to = &t->came[f->many_at + i];

		if (!(f->many[i / 8u] >> (i % 8u) & 1u))
			continue;
		if (fzn_reconcile_wire_fzn_reconcile_items_items_next(v, &c, &one) != SITU_OK)
			return 0;
		n--;
		switch (fzn_reconcile_wire_fzn_reconcile_one_what_get(one)) {
		case FZN_RECONCILE_WIRE_FZN_RECONCILE_MANY_NOTHING:
			to->what = CAME_NOTHING;
			break;
		case FZN_RECONCILE_WIRE_FZN_RECONCILE_MANY_WHOLE:
			to->len = fzn_reconcile_wire_fzn_reconcile_one_len_get(one);
			to->at = (uint32_t)(fzn_reconcile_wire_fzn_reconcile_one_bytes_ptr(one) - kept);
			to->what = to->len && to->len <= FZN_BUCKETS_ITEM_MAX ? CAME_WHOLE : CAME_ALONE;
			break;
		case FZN_RECONCILE_WIRE_FZN_RECONCILE_MANY_ALONE:
			to->what = CAME_ALONE;
			break;
		}
	}
	return 1;
}

/* ONE OF THE PEER'S BUCKETS that differs from this node's: its ids paged,
 * and each this node lacks fetched, checked against its id, and filed. */
/* THE PLACE OF THE ID GONE THROUGH in `take_go`, counted from 1. */
#define TAKE_AT (f->from - f->count + f->i + 1u)
static int take_go(fzn_reconcile_talk_t *t)
{
	struct take_frame *f = &t->take;
	const fzn_reconcile_filer_t *filer = f->filer;
	fzn_reconcile_bucket_tally_t *tally = f->tally;
	situ_msg_t m;
	situ_view_t v;
	const uint8_t *listed;
	/* THE ID gone through: set where each is begun, and as a step resumes, from
	 * the frame's place. */
	const uint8_t *listed_id = t->listed_ids && f->i < f->count ? t->listed_ids[f->i] : NULL;
	struct fzn_reconcile_through *far;
	uint8_t id[FZN_BUCKETS_ID_LEN];
	fzn_node_apply_outcome_t outcome;
	size_t len;
	struct came *came;

	STEP_BEGIN(f);
	far = through_of(filer->settled, THROUGH_TAKEN, f->kind, f->subject, f->month, 0);
	/* THE LAST ONE GONE THROUGH is asked for again, to see that it is where it was. */
	f->through = far ? far->theirs : 0;
	f->seen = f->through > 0u;
	f->clean = 1;
	if (f->seen) {
		memcpy(f->last, far->last_theirs, sizeof(f->last));
		memcpy(f->through_sum, far->sum_theirs, sizeof(f->through_sum));
		f->from = f->through - 1u;
	}
	walked_from(&f->walked, f->through, f->through_sum);
	walked_look(&f->walked, f->b, f->kind, f->subject, f->month);
	do {
		if (!list_here(t, f->kind, f->subject, f->month, f->from)) {
			bucket_ids_query(t->request, (uint8_t)f->kind, f->subject, f->month, (uint32_t)f->from);
			STEP_ASK_FOR(f, FZN_RECONCILE_BUCKET_IDS_QUERY_LEN);
		}
		if (!t->reply) {
			take_through(f);
			STEP_DONE_WITH(f, FZN_RECONCILE_ERR_NO_ANSWER);
		}
		listed = NULL;
		if (!bucket_ids_page(&m, t->reply, t->reply_len, (uint8_t)f->kind, f->subject, f->month, (uint32_t)f->from,
		                     &v, &listed))
			STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
		f->total = fzn_reconcile_wire_fzn_reconcile_bucket_ids_total_get(v);
		f->count = fzn_reconcile_wire_fzn_reconcile_bucket_ids_count_get(v);
		if (f->seen) {
			f->seen = 0;
			if (f->count == 0u || memcmp(listed, f->last, sizeof(f->last)) != 0) {
				/* ANOTHER LIST than the one gone through: from its start. */
				f->from = f->through = 0;
				walked_from(&f->walked, 0, NULL);
				f->total = 1;
				continue;
			}
		}
		/* A PAGE THAT BRINGS NONE ends the listing: a bucket that shrank
		 * since is asked again next round. */
		if (f->count == 0u)
			break;
		{
			uint8_t(*page)[FZN_BUCKETS_ID_LEN] = grown(t->listed_ids, &t->listed_ids_room, f->count, sizeof(*t->listed_ids));

			if (!page)
				STEP_DONE_WITH(f, FZN_RECONCILE_ERR_STORE);
			t->listed_ids = page;
			memcpy(page, listed, f->count * FZN_BUCKETS_ID_LEN);
			memset(f->many, 0, sizeof(f->many));
			came = grown(t->came, &t->came_room, f->count, sizeof(*t->came));
			if (!came)
				STEP_DONE_WITH(f, FZN_RECONCILE_ERR_STORE);
			t->came = came;
			memset(came, 0, f->count * sizeof(*came));
			f->singly = 0;
		}
		f->from += f->count;
		for (f->i = 0; f->i < f->count; f->i++) {
			listed_id = t->listed_ids[f->i];
			walked_add(&f->walked, TAKE_AT, listed_id, f->b, f->kind, f->subject, f->month);
			if (fzn_buckets_has(f->b, f->kind, listed_id) || settled(filer->settled, SETTLED_ITEM, listed_id, NULL)) {
				/* NOTHING BEFORE IT LACKING: the next round starts here. */
				if (f->clean && TAKE_AT > f->through) {
					f->through = TAKE_AT;
					memcpy(f->last, listed_id, sizeof(f->last));
					memcpy(f->through_sum, f->walked.sum, sizeof(f->through_sum));
				}
				continue;
			}
			/* ANOTHER PEER'S TALK FETCHES IT this pass, sec 2116: lacking here
			 * still, so the next round does not start past it. */
			if (!claim(t, CLAIM_KIND(f->kind), listed_id)) {
				f->skipped++;
				f->clean = 0;
				continue;
			}
			tally->lacked++;
			/* WITH THE OTHERS LACKING ON THIS PAGE, sec 2253. */
			if (!t->came[f->i].what && many_query(t)) {
				STEP_ASK_FOR(f, FZN_RECONCILE_ITEMS_QUERY_LEN);
				if (!t->reply) {
					many_withheld(t);
					take_through(f);
					STEP_DONE_WITH(f, FZN_RECONCILE_ERR_NO_ANSWER);
				}
				if (!many_came(t)) {
					t->singly = 1;
					settle(filer->settled, SETTLED_SINGLY, no_id, NULL);
				}
			}
			memset(&t->item, 0, sizeof(t->item));
			t->item.kind = f->kind;
			memcpy(t->item.id, listed_id, FZN_BUCKETS_ID_LEN);
			t->item.filer = filer;
			t->item.subject = f->subject;
			t->item.month = f->month;
			t->item.large = FZN_NODE_APPLY_REFUSED;
			came = &t->came[f->i];
			if (came->what == CAME_NOTHING) {
				t->item.line = -1;
			} else if (came->what == CAME_WHOLE) {
				t->item.line = -1;
				t->item.len = t->item.got = t->item.total = came->len;
				memcpy(t->fetched_item, t->many + came->at, came->len);
			}
			STEP_AWAIT(f, item_go);
			item_ended(t);
			stager_let_go(t);
			if (t->item.err != FZN_RECONCILE_OK) {
				many_withheld(t);
				take_through(f);
				STEP_DONE_WITH(f, t->item.err);
			}
			if (t->item.skipped) {
				f->skipped++;
				f->clean = 0;
				continue;
			}
			outcome = t->item.large;
			if (!t->item.is_large) {
				len = t->item.len;
				/* LISTED AND NO LONGER THERE, let go by the peer's rules. */
				if (len == 0u) {
					tally->nothing++;
					settle(filer->settled, SETTLED_ITEM, listed_id, NULL);
					if (f->clean && TAKE_AT > f->through) {
						f->through = TAKE_AT;
						memcpy(f->last, listed_id, sizeof(f->last));
						memcpy(f->through_sum, f->walked.sum, sizeof(f->through_sum));
					}
					continue;
				}
				/* WHAT WAS ASKED FOR, or nothing: an item is its id's. A
				 * large one the kind checked in FINISH. */
				if (!fzn_buckets_id(f->b->hash, t->fetched_item, len, id))
					STEP_DONE_WITH(f, FZN_RECONCILE_ERR_STORE);
				if (memcmp(id, listed_id, sizeof(id)) != 0) {
					withhold(t, CLAIM_KIND(f->kind), listed_id);
					f->clean = 0;
					tally->refused++;
					continue;
				}
				outcome = filer->file(filer->ctx, f->subject, f->month, t->fetched_item, len);
			}
			if (outcome != FZN_NODE_APPLY_APPLIED) {
				f->clean = 0;
				/* NOT TAKEN AS THIS PEER LISTS IT, under a bucket that is not
				 * its own perhaps: another's list of it is still tried. */
				if (outcome != FZN_NODE_APPLY_NOT_SAVED)
					withhold(t, CLAIM_KIND(f->kind), listed_id);
			} else if (f->clean && TAKE_AT > f->through) {
				f->through = TAKE_AT;
				memcpy(f->last, listed_id, sizeof(f->last));
				memcpy(f->through_sum, f->walked.sum, sizeof(f->through_sum));
			}
			if (outcome == FZN_NODE_APPLY_NOT_SAVED)
				STEP_DONE_WITH(f, FZN_RECONCILE_ERR_STORE);
			switch (outcome) {
			case FZN_NODE_APPLY_APPLIED:
				tally->applied++;
				break;
			case FZN_NODE_APPLY_WAITING:
				tally->waiting++;
				break;
			case FZN_NODE_APPLY_NOT_SAVED:
				break;
			case FZN_NODE_APPLY_REFUSED:
				tally->refused++;
				break;
			}
		}
	} while (f->from < f->total);
	if (f->walked.all) {
		take_through(f);
	} else {
		tally->moved++;
		through_forget(filer->settled, THROUGH_TAKEN, f->kind, f->subject, f->month);
	}
	STEP_END(f);
}
#undef TAKE_AT

static int buckets_go(fzn_reconcile_talk_t *t)
{
	struct buckets_frame *f = &t->buckets;
	const fzn_reconcile_filer_t *filer = f->filer;
	fzn_reconcile_bucket_tally_t *tally = f->tally;
	situ_msg_t m;
	situ_view_t v;
	fzn_bucket_t *page;
	/* THE BUCKET gone through, set as `take_go` sets its id. */
	const fzn_bucket_t *listed = t->listed_buckets && f->i < f->count ? &t->listed_buckets[f->i] : NULL;
	size_t i;

	STEP_BEGIN(f);
	do {
		buckets_query(t->request, (uint8_t)f->kind, (uint32_t)f->from);
		STEP_ASK_FOR(f, FZN_RECONCILE_BUCKETS_QUERY_LEN);
		if (!t->reply)
			STEP_DONE_WITH(f, FZN_RECONCILE_ERR_NO_ANSWER);
		if (!buckets_page(&m, t->reply, t->reply_len, (uint8_t)f->kind, (uint32_t)f->from, &v))
			STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
		f->total = fzn_reconcile_wire_fzn_reconcile_buckets_total_get(v);
		if (f->total == COUNT_FULL) {
			tally->full = 1;
			STEP_DONE_WITH(f, FZN_RECONCILE_OK);
		}
		f->count = fzn_reconcile_wire_fzn_reconcile_buckets_count_get(v);
		if (f->count == 0u)
			break;
		page = grown(t->listed_buckets, &t->listed_buckets_room, f->count, sizeof(*t->listed_buckets));
		if (!page)
			STEP_DONE_WITH(f, FZN_RECONCILE_ERR_STORE);
		t->listed_buckets = page;
		for (i = 0; i < f->count; i++)
			if (!bucket_at(v, i, &page[i]))
				STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
		f->from += f->count;
		for (f->i = 0; f->i < f->count; f->i++) {
			listed = &t->listed_buckets[f->i];
			if (listed->count == 0u)
				continue;
			if (fzn_buckets_gone(f->b, f->kind, listed->subject, listed->month)) {
				tally->passed++;
				continue;
			}
			if (fzn_buckets_bucket(f->b, f->kind, listed->subject, listed->month, &f->mine)
			    != FZN_BUCKETS_OK)
				STEP_DONE_WITH(f, FZN_RECONCILE_ERR_STORE);
			if (f->mine.count == listed->count
			    && memcmp(f->mine.digest, listed->digest, FZN_BUCKETS_ID_LEN) == 0)
				continue;
			/* THE RULES ARE ASKED ONLY OF A BUCKET THAT DIFFERS: asking costs
			 * the kind a walk of what it holds, and one that agrees needs
			 * nothing fetched either way. sec 566. */
			if (filer->wanted && !filer->wanted(filer->ctx, listed->subject, listed->month)) {
				if (filer->passed_over)
					filer->passed_over(filer->ctx, listed->subject, listed->month,
					                   listed->count);
				tally->passed++;
				continue;
			}
			/* GONE THROUGH ALREADY, both as they are now. */
			if (settled(filer->settled, SETTLED_TAKEN, listed->digest, f->mine.digest))
				continue;
			tally->buckets++;
			f->lacked_before = tally->lacked;
			f->nothing_before = tally->nothing;
			/* ITS LIST WITH THE NEXT ONES', sec 2278. */
			if ((i = lists_to_take(t)) != 0u) {
				STEP_ASK_FOR(f, i);
				if (!t->reply)
					STEP_DONE_WITH(f, FZN_RECONCILE_ERR_NO_ANSWER);
				if (!lists_came(t)) {
					t->unlisted = 1;
					settle(filer->settled, SETTLED_UNLISTED, no_id, NULL);
				}
			}
			if (filer->taking)
				filer->taking(filer->ctx, listed->subject, listed->month, 1);
			memset(&t->take, 0, sizeof(t->take));
			t->take.b = f->b;
			t->take.kind = f->kind;
			t->take.filer = filer;
			memcpy(t->take.subject, listed->subject, FZN_PUBKEY_LEN);
			t->take.month = listed->month;
			t->take.tally = tally;
			t->take.walked.count = listed->count;
			memcpy(t->take.walked.digest, listed->digest, FZN_BUCKETS_ID_LEN);
			STEP_AWAIT(f, take_go);
			if (filer->taking)
				filer->taking(filer->ctx, listed->subject, listed->month, 0);
			if (t->take.err != FZN_RECONCILE_OK)
				STEP_DONE_WITH(f, t->take.err);
			/* NOTHING TO TAKE, every id accounted for -- none left to another
			 * peer's talk (sec 2116). */
			if (tally->lacked - f->lacked_before == tally->nothing - f->nothing_before && !t->take.skipped
			    && t->take.walked.all)
				settle(filer->settled, SETTLED_TAKEN, listed->digest, f->mine.digest);
		}
	} while (f->from < f->total);
	STEP_END(f);
}

fzn_reconcile_err_t fzn_reconcile_buckets_begin(fzn_reconcile_talk_t *t, const fzn_buckets_t *b,
                                                fzn_buckets_kind_t kind, const fzn_reconcile_filer_t *filer,
                                                fzn_reconcile_bucket_tally_t *tally)
{
	if (!t || !b || !b->store || !b->hash || !b->hash->hash || (unsigned)kind >= FZN_BUCKETS_KINDS || !filer
	    || !filer->file || !tally)
		return FZN_RECONCILE_ERR_MALFORMED;
	memset(tally, 0, sizeof(*tally));
	memset(&t->buckets, 0, sizeof(t->buckets));
	t->buckets.b = b;
	t->buckets.kind = kind;
	t->buckets.filer = filer;
	t->buckets.tally = tally;
	/* A PEER THAT ANSWERED NO ASK FOR MANY, an older host: not asked so again for a while. */
	t->singly = settled(filer->settled, SETTLED_SINGLY, no_id, NULL);
	t->unlisted = settled(filer->settled, SETTLED_UNLISTED, no_id, NULL);
	t->n_lists = 0;
	talk_begin(t, buckets_go, &t->buckets.err);
	return FZN_RECONCILE_OK;
}

fzn_reconcile_err_t fzn_reconcile_buckets(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                          const fzn_reconcile_filer_t *filer,
                                          fzn_reconcile_ask_t ask, void *ask_ctx,
                                          uint8_t *reply, size_t reply_cap,
                                          fzn_reconcile_bucket_tally_t *tally)
{
	fzn_reconcile_talk_t *t;
	fzn_reconcile_err_t err;

	if (!b || !b->store || !b->hash || !b->hash->hash || (unsigned)kind >= FZN_BUCKETS_KINDS
	    || !filer || !filer->file || !ask || !reply || !tally
	    || reply_cap < FZN_RECONCILE_REPLY_MIN)
		return FZN_RECONCILE_ERR_MALFORMED;
	t = fzn_reconcile_talk_new(NULL);
	if (!t)
		return FZN_RECONCILE_ERR_STORE;
	err = fzn_reconcile_buckets_begin(t, b, kind, filer, tally);
	if (err == FZN_RECONCILE_OK)
		err = drive(t, ask, ask_ctx, reply, reply_cap);
	fzn_reconcile_talk_free(t);
	return err;
}

/* ---- push, the pusher's half, sec 569 ------------------------------------- */

static int by_id(const void *a, const void *b)
{
	return memcmp(a, b, FZN_BUCKETS_ID_LEN);
}

static int by_bucket(const void *a, const void *b)
{
	const fzn_bucket_t *x = a, *y = b;
	const int d = memcmp(x->subject, y->subject, FZN_PUBKEY_LEN);

	return d ? d : x->month < y->month ? -1 : x->month > y->month;
}

/* THE PEER'S IDS SO FAR, sorted, each once, and only those this node holds: what
 * a push compares is whether one of its own is among them, so the rest is a list
 * as long as the peer cares to make it (sec 2130). */
static void peer_ids_sift(fzn_reconcile_talk_t *t, struct push_frame *f)
{
	size_t i, n = 0;

	qsort(t->peer_ids, f->n_ids, FZN_BUCKETS_ID_LEN, by_id);
	for (i = 0; i < f->n_ids; i++) {
		if ((n && memcmp(t->peer_ids[n - 1u], t->peer_ids[i], FZN_BUCKETS_ID_LEN) == 0)
		    || !fzn_buckets_has(f->b, f->kind, t->peer_ids[i]))
			continue;
		if (n != i)
			memcpy(t->peer_ids[n], t->peer_ids[i], FZN_BUCKETS_ID_LEN);
		n++;
	}
	f->n_ids = n;
	f->sift_at = 2u * n > PEER_IDS_SIFT ? 2u * n : PEER_IDS_SIFT;
}

/* THE PEER'S LISTS OF THE BUCKETS PUSHED from the one gone through, as `lists_to_take` does
 * of those taken. */
static size_t lists_to_push(fzn_reconcile_talk_t *t)
{
	const struct push_frame *f = &t->push;
	size_t i, n = 0;

	if (t->unlisted || list_came(t, &t->own_buckets[f->i]))
		return 0;
	for (i = f->i; i < f->n_own && n < FZN_RECONCILE_LISTS_MAX; i++) {
		const fzn_bucket_t *k = &t->own_buckets[i], *theirs;
		const struct fzn_reconcile_through *far;

		theirs = f->n_peer ? bsearch(k, t->peer_buckets, f->n_peer, sizeof(*k), by_bucket) : NULL;
		if (!theirs || (theirs->count == k->count && memcmp(theirs->digest, k->digest, FZN_BUCKETS_ID_LEN) == 0)
		    || (f->filer && settled(f->filer->settled, SETTLED_PUSHED, theirs->digest, k->digest))
		    || (f->gate && (!f->gate->serves || !f->gate->serves(f->gate->ctx, f->kind, k->subject))))
			continue;
		far = f->filer ? through_of(f->filer->settled, THROUGH_PUSHED, f->kind, k->subject, k->month, 0) : NULL;
		list_add(t, &n, theirs, far && far->mine && far->theirs ? far->theirs - 1u : 0u);
		if (!n)
			return 0;
	}
	return lists_query(t, f->kind, n);
}

/* HOW FAR BOTH LISTS OF A BUCKET PUSHED WERE GONE THROUGH, noted at its end and
 * where it is broken off.
 *
 * OF THEIRS AS FAR AS THIS NODE TOOK THEM: one past that is not here yet, and
 * once it is, is to be found among theirs and not sent back to them. */
static void push_through(const struct push_frame *f, const fzn_bucket_t *k)
{
	const struct fzn_reconcile_through *taken;
	struct fzn_reconcile_through *far;
	uint8_t t_last[FZN_BUCKETS_ID_LEN];
	uint64_t t_at;

	if (!f->theirs || !f->filer || !f->through)
		return;
	taken = through_of(f->filer->settled, THROUGH_TAKEN, f->kind, k->subject, k->month, 0);
	t_at = taken ? taken->theirs : 0u;
	if (!t_at)
		return;
	memcpy(t_last, taken->last_theirs, sizeof(t_last));
	far = through_of(f->filer->settled, THROUGH_PUSHED, f->kind, k->subject, k->month, 1);
	if (far) {
		far->mine = f->through;
		memcpy(far->last_mine, f->last, sizeof(f->last));
		memcpy(far->sum_mine, f->through_sum, sizeof(f->through_sum));
		far->theirs = t_at;
		memcpy(far->last_theirs, t_last, sizeof(t_last));
	}
}

/* ONE ITEM SENT, a piece at a time from wherever the peer says it holds,
 * until it says kept, held, refused or not wanted. THE FIRST PIECE IS
 * EMPTY: it asks where to start, so an item the peer holds or will not
 * take costs no bytes, and a push broken off resumes without resending
 * what arrived. Bounded: a peer that moves backward or not at all is given
 * three times the pieces the item takes, and then the item is left for the
 * next round.
 *
 * FOR THE PEER'S RULE, sec 2102: where `sent` counts it, each piece asks
 * which rule takes it, and one the peer names is told to `took_for`. A
 * peer from before answers that in words: the piece is sent again as ever,
 * and so is the rest of this push (`tally->unnamed_peer`). */
static int put_go(fzn_reconcile_talk_t *t)
{
	struct put_frame *f = &t->put;
	const fzn_reconcile_filer_t *filer = f->filer;
	const fzn_reconcile_sent_t *sent = f->sent;
	fzn_reconcile_bucket_tally_t *tally = f->tally;
	fzn_buckets_err_t got;
	uint32_t held;
	uint8_t said;
	situ_msg_t m;
	situ_view_t v;

	STEP_BEGIN(f);
	got = fzn_buckets_item(f->b, f->kind, f->id, t->pushed_item, sizeof(t->pushed_item), &f->len, NULL, NULL);
	/* ONE ITS KIND KEEPS is read through the kind, piece by piece. */
	if (got == FZN_BUCKETS_LARGE) {
		if (!filer || !filer->read
		    || fzn_buckets_ref(f->b, f->kind, f->id, f->ref, &f->ref_len, &f->size) != FZN_BUCKETS_OK)
			STEP_DONE_WITH(f, FZN_RECONCILE_OK);
		/* ITS FILE GONE, or short of its end: this one passed over and
		 * counted, and the push goes on (sec 2224). */
		if (!readable(filer, f->ref, f->ref_len, f->size)) {
			tally->unread++;
			STEP_DONE_WITH(f, FZN_RECONCILE_OK);
		}
		f->len = (size_t)f->size;
		f->large = 1;
	} else if (got != FZN_BUCKETS_OK) {
		STEP_DONE_WITH(f, FZN_RECONCILE_OK); /* let go since it was listed */
	}
	f->tries = 3u * (f->len / FZN_RECONCILE_PIECE_MAX + 2u);
	f->asking = 1;
	while (f->sends++ < f->tries) {
		f->n = f->len - f->offset < FZN_RECONCILE_PIECE_MAX ? f->len - f->offset : FZN_RECONCILE_PIECE_MAX;
		f->ruled = sent && sent->took_for && !tally->unnamed_peer;
		if (f->asking)
			f->n = 0u;
		f->asking = 0;
		/* EACH PIECE WRITTEN THROUGH ITS VIEW, sec 1390: the head set, the
		 * length before the bytes so they are found in their place. */
		memset(t->request, 0, FZN_RECONCILE_ITEM_PUT_HEAD_LEN);
		situ_msg_init(&m, t->request, (uint32_t)(FZN_RECONCILE_ITEM_PUT_HEAD_LEN + f->n));
		if (fzn_reconcile_wire_fzn_reconcile_item_put_view(&m, 0u, (uint32_t)(FZN_RECONCILE_ITEM_PUT_HEAD_LEN + f->n), &v)
		    != SITU_OK)
			STEP_DONE_WITH(f, FZN_RECONCILE_ERR_MALFORMED);
		fzn_reconcile_wire_fzn_reconcile_item_put_version_set(v, (uint8_t)FZN_CMD_RECONCILE);
		fzn_reconcile_wire_fzn_reconcile_item_put_type_set(v, FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_ITEM_PUT);
		fzn_reconcile_wire_fzn_reconcile_item_put_kind_set(v, (uint8_t)f->kind);
		memcpy(fzn_reconcile_wire_fzn_reconcile_item_put_subject_ptr(v), f->k.subject, FZN_PUBKEY_LEN);
		fzn_reconcile_wire_fzn_reconcile_item_put_month_set(v, f->k.month);
		memcpy(fzn_reconcile_wire_fzn_reconcile_item_put_id_ptr(v), f->id, FZN_BUCKETS_ID_LEN);
		fzn_reconcile_wire_fzn_reconcile_item_put_total_set(v, (uint32_t)f->len);
		fzn_reconcile_wire_fzn_reconcile_item_put_offset_set(v, (uint32_t)f->offset);
		fzn_reconcile_wire_fzn_reconcile_item_put_len_set(&m, v, (uint16_t)f->n);
		if (f->large) {
			if (f->n && !filer->read(filer->ctx, f->ref, f->ref_len, f->offset,
			                         fzn_reconcile_wire_fzn_reconcile_item_put_bytes_ptr(v), f->n)) {
				tally->unread++;
				STEP_DONE_WITH(f, FZN_RECONCILE_OK);
			}
		} else {
			memcpy(fzn_reconcile_wire_fzn_reconcile_item_put_bytes_ptr(v), t->pushed_item + f->offset, f->n);
		}
		/* ITEM_PUT_RULED IS ITEM_PUT'S LAYOUT, its type apart: the piece
		 * written once, its type set through the ruled message's view. */
		if (f->ruled) {
			if (fzn_reconcile_wire_fzn_reconcile_item_put_ruled_view(&m, 0u, (uint32_t)(FZN_RECONCILE_ITEM_PUT_HEAD_LEN + f->n),
			                                                       &v)
			    != SITU_OK)
				STEP_DONE_WITH(f, FZN_RECONCILE_ERR_MALFORMED);
			fzn_reconcile_wire_fzn_reconcile_item_put_ruled_type_set(v, FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_ITEM_PUT_RULED);
		}
		STEP_ASK_FOR(f, FZN_RECONCILE_ITEM_PUT_HEAD_LEN + f->n);
		if (!t->reply)
			STEP_DONE_WITH(f, FZN_RECONCILE_ERR_NO_ANSWER);
		/* THE ANSWER READ AS THE SCHEMA SAYS, sec 1390: a `took` of its
		 * enum, of the item pushed -- and to a ruled piece, the rule. */
		situ_msg_init(&m, (uint8_t *)(uintptr_t)t->reply, (uint32_t)t->reply_len);
		if (f->ruled && is(t->reply, t->reply_len, (uint8_t)FZN_RECONCILE_ITEM_TOOK_RULED)
		    && t->reply_len == FZN_RECONCILE_ITEM_TOOK_RULED_LEN) {
			if (fzn_reconcile_wire_fzn_reconcile_item_took_ruled_view(&m, 0u, &v) != SITU_OK
			    || fzn_reconcile_wire_fzn_reconcile_item_took_ruled_validate(v) != SITU_OK
			    || fzn_reconcile_wire_fzn_reconcile_item_took_ruled_kind_get(v) != (uint8_t)f->kind
			    || memcmp(fzn_reconcile_wire_fzn_reconcile_item_took_ruled_id_ptr(v), f->id, FZN_BUCKETS_ID_LEN) != 0)
				STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
			held = fzn_reconcile_wire_fzn_reconcile_item_took_ruled_held_get(v);
			said = (uint8_t)fzn_reconcile_wire_fzn_reconcile_item_took_ruled_took_get(v);
			/* THE PIECE AND ITS ANSWER, the peer's rule's, as the peer
			 * counts them served for it. */
			if (fzn_reconcile_wire_fzn_reconcile_item_took_ruled_ruled_get(v)) {
				tally->named++;
				sent->took_for(sent->ctx, fzn_reconcile_wire_fzn_reconcile_item_took_ruled_rule_ptr(v),
				               FZN_RECONCILE_ITEM_PUT_HEAD_LEN + f->n, t->reply_len);
			}
		} else if (is(t->reply, t->reply_len, (uint8_t)FZN_RECONCILE_ITEM_TOOK)
		           && t->reply_len == FZN_RECONCILE_ITEM_TOOK_LEN) {
			if (fzn_reconcile_wire_fzn_reconcile_item_took_view(&m, 0u, &v) != SITU_OK
			    || fzn_reconcile_wire_fzn_reconcile_item_took_validate(v) != SITU_OK
			    || fzn_reconcile_wire_fzn_reconcile_item_took_kind_get(v) != (uint8_t)f->kind
			    || memcmp(fzn_reconcile_wire_fzn_reconcile_item_took_id_ptr(v), f->id, FZN_BUCKETS_ID_LEN) != 0)
				STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
			held = fzn_reconcile_wire_fzn_reconcile_item_took_held_get(v);
			said = (uint8_t)fzn_reconcile_wire_fzn_reconcile_item_took_took_get(v);
		} else if (f->ruled) {
			/* A HOST FROM BEFORE, knowing no ITEM_PUT_RULED: this piece
			 * again as ITEM_PUT, from where it was, and the rest of the
			 * push as ever. */
			tally->unnamed_peer = 1;
			f->asking = f->n == 0u;
			continue;
		} else {
			STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
		}
		if (said == FZN_RECONCILE_TOOK_MORE) {
			if (held > f->len)
				STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
			f->offset = held;
			continue;
		}
		switch (said) {
		case FZN_RECONCILE_TOOK_KEPT:
			tally->sent++;
			/* THE SENT HOOK SEES A ROW'S ITEM; a large one it is not shown. */
			if (sent && sent->kept && !f->large)
				sent->kept(sent->ctx, f->k.subject, f->k.month, t->pushed_item, f->len);
			break;
		case FZN_RECONCILE_TOOK_HELD:
			tally->held++;
			break;
		case FZN_RECONCILE_TOOK_REFUSED:
			tally->refused++;
			break;
		case FZN_RECONCILE_TOOK_NOT_WANTED:
			tally->passed++;
			break;
		default:
			STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
		}
		STEP_DONE_WITH(f, FZN_RECONCILE_OK);
	}
	STEP_END(f);
}

/* AN ITEM'S PUSH BEGUN in `t`, its bucket `k`. */
static void put_begin(fzn_reconcile_talk_t *t, const fzn_buckets_t *b, fzn_buckets_kind_t kind, const fzn_bucket_t *k,
                      const uint8_t id[FZN_BUCKETS_ID_LEN], const fzn_reconcile_filer_t *filer,
                      const fzn_reconcile_sent_t *sent, fzn_reconcile_bucket_tally_t *tally)
{
	memset(&t->put, 0, sizeof(t->put));
	t->put.b = b;
	t->put.kind = kind;
	t->put.k = *k;
	memcpy(t->put.id, id, FZN_BUCKETS_ID_LEN);
	t->put.filer = filer;
	t->put.sent = sent;
	t->put.tally = tally;
}

fzn_reconcile_err_t fzn_reconcile_push_one(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                           const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
                                           const uint8_t id[FZN_BUCKETS_ID_LEN],
                                           const fzn_reconcile_filer_t *filer,
                                           fzn_reconcile_ask_t ask, void *ask_ctx,
                                           uint8_t *reply, size_t reply_cap,
                                           fzn_reconcile_bucket_tally_t *tally)
{
	fzn_reconcile_talk_t *t;
	fzn_reconcile_err_t err;
	fzn_bucket_t k;

	if (!b || !b->store || !b->hash || (unsigned)kind >= FZN_BUCKETS_KINDS || !subject || !id
	    || !ask || !reply || !tally || reply_cap < FZN_RECONCILE_REPLY_MIN)
		return FZN_RECONCILE_ERR_MALFORMED;
	memset(tally, 0, sizeof(*tally));
	memset(&k, 0, sizeof(k));
	memcpy(k.subject, subject, FZN_PUBKEY_LEN);
	k.month = month;
	t = fzn_reconcile_talk_new(NULL);
	if (!t)
		return FZN_RECONCILE_ERR_STORE;
	put_begin(t, b, kind, &k, id, filer, NULL, tally);
	talk_begin(t, put_go, &t->put.err);
	err = drive(t, ask, ask_ctx, reply, reply_cap);
	fzn_reconcile_talk_free(t);
	return err;
}

fzn_reconcile_err_t fzn_reconcile_fetch_one(fzn_buckets_kind_t kind,
                                            const uint8_t id[FZN_BUCKETS_ID_LEN],
                                            const fzn_hash_ops_t *hash, uint8_t *out,
                                            size_t cap, size_t *len, fzn_reconcile_ask_t ask,
                                            void *ask_ctx, uint8_t *reply, size_t reply_cap)
{
	uint8_t request[FZN_RECONCILE_ITEM_QUERY_LEN], got_id[FZN_BUCKETS_ID_LEN];
	size_t got = 0, total = 0, reply_len = 0, n;
	situ_msg_t m;
	situ_view_t v;

	if (len)
		*len = 0;
	if ((unsigned)kind >= FZN_BUCKETS_KINDS || !id || !hash || !hash->hash || !out || !len
	    || !ask || !reply || reply_cap < FZN_RECONCILE_REPLY_MIN)
		return FZN_RECONCILE_ERR_MALFORMED;
	do {
		item_query(request, (uint8_t)kind, id, (uint32_t)got);
		if (!ask(ask_ctx, request, sizeof(request), reply, reply_cap, &reply_len))
			return FZN_RECONCILE_ERR_NO_ANSWER;
		if (!item_answer(&m, reply, reply_len, (uint8_t)kind, id, (uint32_t)got, &v))
			return FZN_RECONCILE_ERR_SHAPE;
		/* ONE LENGTH FOR THE WHOLE ITEM, and room for it here. */
		if (got == 0u) {
			total = fzn_reconcile_wire_fzn_reconcile_item_total_get(v);
			if (total > cap)
				return FZN_RECONCILE_ERR_SHAPE;
		} else if (fzn_reconcile_wire_fzn_reconcile_item_total_get(v) != total) {
			return FZN_RECONCILE_ERR_SHAPE;
		}
		if (total == 0u)
			return FZN_RECONCILE_OK;
		n = fzn_reconcile_wire_fzn_reconcile_item_len_get(v);
		/* A PIECE THAT MOVES NOTHING ends it, or a peer could keep this
		 * asking for ever. */
		if (n == 0u || n > total - got)
			return FZN_RECONCILE_ERR_SHAPE;
		memcpy(out + got, fzn_reconcile_wire_fzn_reconcile_item_bytes_ptr(v), n);
		got += n;
	} while (got < total);
	if (!fzn_buckets_id(hash, out, total, got_id)
	    || memcmp(got_id, id, FZN_BUCKETS_ID_LEN) != 0)
		return FZN_RECONCILE_ERR_SHAPE;
	*len = total;
	return FZN_RECONCILE_OK;
}

static int push_go(fzn_reconcile_talk_t *t)
{
	struct push_frame *f = &t->push;
	const fzn_reconcile_filer_t *filer = f->filer;
	fzn_reconcile_bucket_tally_t *tally = f->tally;
	/* THIS NODE'S BUCKET gone through: set where each is begun, and as a step
	 * resumes, from the frame's place. */
	const fzn_bucket_t *k = t->own_buckets && f->i < f->n_own ? &t->own_buckets[f->i] : NULL;
	struct fzn_reconcile_through *far;
	situ_msg_t m;
	situ_view_t v;
	size_t count, i;
	const uint8_t *listed;

	STEP_BEGIN(f);
	{
		const fzn_buckets_err_t own = fzn_buckets_list_all(f->b, f->kind, &t->own_buckets, &t->own_room, &f->n_own);

		if (own == FZN_BUCKETS_FULL) {
			tally->full = 1;
			STEP_DONE_WITH(f, FZN_RECONCILE_OK);
		}
		if (own != FZN_BUCKETS_OK)
			STEP_DONE_WITH(f, FZN_RECONCILE_ERR_STORE);
	}
	if (f->n_own == 0u)
		STEP_DONE_WITH(f, FZN_RECONCILE_OK);
	/* THE PEER'S BUCKETS, every page: what it would be served of this kind
	 * is what it is compared on. */
	do {
		buckets_query(t->request, (uint8_t)f->kind, (uint32_t)f->from);
		STEP_ASK_FOR(f, FZN_RECONCILE_BUCKETS_QUERY_LEN);
		if (!t->reply)
			STEP_DONE_WITH(f, FZN_RECONCILE_ERR_NO_ANSWER);
		if (!buckets_page(&m, t->reply, t->reply_len, (uint8_t)f->kind, (uint32_t)f->from, &v))
			STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
		f->total = fzn_reconcile_wire_fzn_reconcile_buckets_total_get(v);
		if (f->total == COUNT_FULL) {
			tally->full = 1;
			STEP_DONE_WITH(f, FZN_RECONCILE_OK);
		}
		count = fzn_reconcile_wire_fzn_reconcile_buckets_count_get(v);
		if (count == 0u)
			break;
		/* ONLY THOSE THIS NODE HOLDS, each once and in their order: a push looks
		 * at no other, and a list kept as it came was as long as the peer cared
		 * to make it (sec 2130). */
		for (i = 0; i < count; i++) {
			fzn_bucket_t one, *more;

			if (!bucket_at(v, i, &one))
				STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
			if (!bsearch(&one, t->own_buckets, f->n_own, sizeof(one), by_bucket)
			    || (f->n_peer && by_bucket(&t->peer_buckets[f->n_peer - 1u], &one) >= 0))
				continue;
			more = grown(t->peer_buckets, &t->peer_room, f->n_peer + 1u, sizeof(*t->peer_buckets));
			if (!more) {
				tally->full = 1;
				STEP_DONE_WITH(f, FZN_RECONCILE_OK);
			}
			t->peer_buckets = more;
			t->peer_buckets[f->n_peer++] = one;
		}
		f->from += count;
	} while (f->from < f->total);
	/* BOTH ASCENDING by subject and then month, so one walk pairs them. */
	for (f->i = 0; f->i < f->n_own; f->i++) {
		k = &t->own_buckets[f->i];
		f->theirs = NULL;
		f->n_ids = 0;
		f->sift_at = PEER_IDS_SIFT;
		f->at = 0;
		f->mine = 0;
		f->overflow = 0;
		f->clean = 1;
		f->whole = 1;
		f->their_from = 0;
		f->through = 0;
		walked_from(&f->walked, 0, NULL);
		f->walked.count = k->count;
		memcpy(f->walked.digest, k->digest, FZN_BUCKETS_ID_LEN);
		while (f->p < f->n_peer) {
			int d = memcmp(t->peer_buckets[f->p].subject, k->subject, FZN_PUBKEY_LEN);

			if (d > 0 || (d == 0 && t->peer_buckets[f->p].month >= k->month))
				break;
			f->p++;
		}
		if (f->p < f->n_peer && memcmp(t->peer_buckets[f->p].subject, k->subject, FZN_PUBKEY_LEN) == 0
		    && t->peer_buckets[f->p].month == k->month)
			f->theirs = &t->peer_buckets[f->p];
		if (f->theirs && f->theirs->count == k->count
		    && memcmp(f->theirs->digest, k->digest, FZN_BUCKETS_ID_LEN) == 0)
			continue;
		/* NOT THE PEER'S TO BE GIVEN, by this node's own gate. */
		if (f->gate && (!f->gate->serves || !f->gate->serves(f->gate->ctx, f->kind, k->subject))) {
			tally->passed++;
			continue;
		}
		/* NOR NOW, sec 2137: its kind holds it back. */
		if (f->sent && f->sent->sends && !f->sent->sends(f->sent->ctx, k->subject, k->month)) {
			tally->passed++;
			continue;
		}
		if (f->theirs && filer && settled(filer->settled, SETTLED_PUSHED, f->theirs->digest, k->digest))
			continue;
		tally->buckets++;
		f->lacked_before = tally->lacked;
		f->unsendable = 0;
		/* FROM WHERE BOTH LISTS WERE GONE THROUGH, where each is as it was there. */
		far = f->theirs && filer ? through_of(filer->settled, THROUGH_PUSHED, f->kind, k->subject, k->month, 0) : NULL;
		if (far && far->mine && far->theirs) {
			if (fzn_buckets_ids(f->b, f->kind, k->subject, k->month, far->mine - 1u, f->ids, 1u, &f->got, &f->mine)
			    != FZN_BUCKETS_OK)
				STEP_DONE_WITH(f, FZN_RECONCILE_ERR_STORE);
			if (f->got == 1u && memcmp(f->ids[0], far->last_mine, sizeof(f->last)) == 0) {
				f->at = f->through = far->mine;
				memcpy(f->last, far->last_mine, sizeof(f->last));
				memcpy(f->through_sum, far->sum_mine, sizeof(f->through_sum));
				walked_from(&f->walked, f->through, f->through_sum);
				walked_look(&f->walked, f->b, f->kind, k->subject, k->month);
				f->their_from = far->theirs;
				f->whole = 0;
			}
		}
		/* WHAT IT HOLDS OF THIS BUCKET, sorted to be searched. */
		if (f->theirs) {
			f->their_total = 0;
			f->their_at = f->whole ? 0u : f->their_from - 1u;
			if (!f->whole)
				memcpy(f->expected, far->last_theirs, sizeof(f->expected));
			if ((i = lists_to_push(t)) != 0u) {
				STEP_ASK_FOR(f, i);
				if (!t->reply)
					STEP_DONE_WITH(f, FZN_RECONCILE_ERR_NO_ANSWER);
				if (!lists_came(t)) {
					t->unlisted = 1;
					if (filer)
						settle(filer->settled, SETTLED_UNLISTED, no_id, NULL);
				}
			}
			do {
				if (!list_here(t, f->kind, k->subject, k->month, f->their_at)) {
					bucket_ids_query(t->request, (uint8_t)f->kind, k->subject, k->month, (uint32_t)f->their_at);
					STEP_ASK_FOR(f, FZN_RECONCILE_BUCKET_IDS_QUERY_LEN);
				}
				if (!t->reply)
					STEP_DONE_WITH(f, FZN_RECONCILE_ERR_NO_ANSWER);
				listed = NULL;
				if (!bucket_ids_page(&m, t->reply, t->reply_len, (uint8_t)f->kind, k->subject, k->month,
				                     (uint32_t)f->their_at, &v, &listed))
					STEP_DONE_WITH(f, FZN_RECONCILE_ERR_SHAPE);
				f->their_total = fzn_reconcile_wire_fzn_reconcile_bucket_ids_total_get(v);
				count = fzn_reconcile_wire_fzn_reconcile_bucket_ids_count_get(v);
				if (!f->whole && f->their_at == f->their_from - 1u
				    && (count == 0u || memcmp(listed, f->expected, sizeof(f->expected)) != 0)) {
					/* ANOTHER LIST than it was: all of both. */
					f->whole = 1;
					f->their_at = f->at = f->through = 0;
					walked_from(&f->walked, 0, NULL);
					f->their_total = 1;
					continue;
				}
				if (count == 0u)
					break;
				{
					uint8_t(*more)[FZN_BUCKETS_ID_LEN] =
					        grown(t->peer_ids, &t->peer_ids_room, f->n_ids + count, sizeof(*t->peer_ids));

					if (!more) {
						f->overflow = 1;
						break;
					}
					t->peer_ids = more;
				}
				memcpy(t->peer_ids[f->n_ids], listed, count * FZN_BUCKETS_ID_LEN);
				f->n_ids += count;
				if (f->n_ids >= f->sift_at)
					peer_ids_sift(t, f);
				f->their_at += count;
			} while (f->their_at < f->their_total);
			/* NO ROOM TO COMPARE, the list not grown: the bucket is left,
			 * not half sent. */
			if (f->overflow) {
				tally->full = 1;
				continue;
			}
			/* A BUCKET IT LISTS NOTHING OF leaves no array (sec 2128). */
			if (f->n_ids)
				qsort(t->peer_ids, f->n_ids, FZN_BUCKETS_ID_LEN, by_id);
		}
		/* EACH OF THIS NODE'S IT LACKS, sent. */
		do {
			if (fzn_buckets_ids(f->b, f->kind, k->subject, k->month, f->at, f->ids, 64u, &f->got, &f->mine)
			    != FZN_BUCKETS_OK)
				STEP_DONE_WITH(f, FZN_RECONCILE_ERR_STORE);
			for (f->j = 0; f->j < f->got; f->j++) {
				size_t item_len = 0;

				walked_add(&f->walked, f->at + f->j + 1u, f->ids[f->j], f->b, f->kind, k->subject, k->month);
				f->kept_before = tally->sent + tally->held;
				if (f->n_ids && bsearch(f->ids[f->j], t->peer_ids, f->n_ids, FZN_BUCKETS_ID_LEN, by_id)) {
					if (f->clean) {
						f->through = f->at + f->j + 1u;
						memcpy(f->last, f->ids[f->j], sizeof(f->last));
						memcpy(f->through_sum, f->walked.sum, sizeof(f->through_sum));
					}
					continue;
				}
				tally->lacked++;
				/* LET GO HERE: an id, with nothing to send. */
				if (fzn_buckets_item(f->b, f->kind, f->ids[f->j], t->pushed_item, sizeof(t->pushed_item), &item_len,
				                     NULL, NULL)
				    == FZN_BUCKETS_ABSENT) {
					f->unsendable++;
					if (f->clean) {
						f->through = f->at + f->j + 1u;
						memcpy(f->last, f->ids[f->j], sizeof(f->last));
						memcpy(f->through_sum, f->walked.sum, sizeof(f->through_sum));
					}
					continue;
				}
				put_begin(t, f->b, f->kind, k, f->ids[f->j], filer, f->sent, tally);
				STEP_AWAIT(f, put_go);
				if (t->put.err != FZN_RECONCILE_OK) {
					push_through(f, k);
					STEP_DONE_WITH(f, t->put.err);
				}
				f->clean = f->clean && tally->sent + tally->held > f->kept_before;
				if (f->clean) {
					f->through = f->at + f->j + 1u;
					memcpy(f->last, f->ids[f->j], sizeof(f->last));
					memcpy(f->through_sum, f->walked.sum, sizeof(f->through_sum));
				}
			}
			f->at += f->got;
		} while (f->got && f->at < f->mine);
		if (!f->walked.all) {
			tally->moved++;
			if (filer)
				through_forget(filer->settled, THROUGH_PUSHED, f->kind, k->subject, k->month);
			continue;
		}
		if (f->theirs && filer && tally->lacked - f->lacked_before == f->unsendable)
			settle(filer->settled, SETTLED_PUSHED, f->theirs->digest, k->digest);
		push_through(f, k);
	}
	STEP_END(f);
}

fzn_reconcile_err_t fzn_reconcile_push_begin(fzn_reconcile_talk_t *t, const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                             const fzn_reconcile_gate_t *gate, const fzn_reconcile_filer_t *filer,
                                             const fzn_reconcile_sent_t *sent, fzn_reconcile_bucket_tally_t *tally)
{
	if (!t || !b || !b->store || !b->hash || !b->hash->hash || (unsigned)kind >= FZN_BUCKETS_KINDS || !tally)
		return FZN_RECONCILE_ERR_MALFORMED;
	memset(tally, 0, sizeof(*tally));
	memset(&t->push, 0, sizeof(t->push));
	t->push.b = b;
	t->push.kind = kind;
	t->push.gate = gate;
	t->push.filer = filer;
	t->push.sent = sent;
	t->push.tally = tally;
	t->unlisted = filer && settled(filer->settled, SETTLED_UNLISTED, no_id, NULL);
	t->n_lists = 0;
	talk_begin(t, push_go, &t->push.err);
	return FZN_RECONCILE_OK;
}

fzn_reconcile_err_t fzn_reconcile_push(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                       const fzn_reconcile_gate_t *gate,
                                       const fzn_reconcile_filer_t *filer,
                                       const fzn_reconcile_sent_t *sent,
                                       fzn_reconcile_ask_t ask, void *ask_ctx, uint8_t *reply,
                                       size_t reply_cap, fzn_reconcile_bucket_tally_t *tally)
{
	fzn_reconcile_talk_t *t;
	fzn_reconcile_err_t err;

	if (!b || !b->store || !b->hash || !b->hash->hash || (unsigned)kind >= FZN_BUCKETS_KINDS
	    || !ask || !reply || !tally || reply_cap < FZN_RECONCILE_REPLY_MIN)
		return FZN_RECONCILE_ERR_MALFORMED;
	t = fzn_reconcile_talk_new(NULL);
	if (!t)
		return FZN_RECONCILE_ERR_STORE;
	err = fzn_reconcile_push_begin(t, b, kind, gate, filer, sent, tally);
	if (err == FZN_RECONCILE_OK)
		err = drive(t, ask, ask_ctx, reply, reply_cap);
	fzn_reconcile_talk_free(t);
	return err;
}

/* ---- a stream behind a peer's base ------------------------------------- */

/* A BRIDGE AS IT COMES, grown by what a peer sent and not by what it says is
 * to come: sec 2224. */
struct bridge {
	uint8_t (*entries)[FZN_NODE_JOURNAL_SPINE_ENTRY];
	size_t room;
};

static int bridge_grown(struct bridge *b, size_t want)
{
	size_t room = b->room ? b->room : 256u;
	void *more;

	if (want <= b->room)
		return 1;
	while (room < want)
		room *= 2u;
	if (!(more = realloc(b->entries, room * sizeof(*b->entries))))
		return 0;
	b->entries = more;
	b->room = room;
	return 1;
}

/* ONE PEER'S BRIDGE for `issuer`'s `stream` from `held` + 1: its base and the
 * id below it into `*base` and `below`, and up to `want` entries -- or, with
 * `want` of 0, as many as reach just below its base -- into `out`, `*n` of
 * them. A peer that runs out of entries early ends the bridge there. */
static fzn_reconcile_err_t bridge_of(fzn_reconcile_ask_t ask, void *ask_ctx,
                                     const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream,
                                     uint64_t held, uint64_t want, uint8_t *reply,
                                     size_t reply_cap, uint64_t *base,
                                     uint8_t below[FZN_RECORD_ID_LEN],
                                     struct bridge *out, size_t *n)
{
	uint8_t request[FZN_RECONCILE_BASE_QUERY_LEN];
	size_t have = 0;
	int first = 1;

	*n = 0;
	*base = 0;
	for (;;) {
		size_t reply_len = 0, count;
		uint32_t wrote = 0, need = 0;
		situ_msg_t m;
		situ_view_t v, e;

		(void)fzn_reconcile_wire_fzn_reconcile_base_query_build(request, FZN_RECONCILE_BASE_QUERY_LEN,
		                                                        (uint8_t)FZN_CMD_RECONCILE,
		                                                        FZN_RECONCILE_WIRE_FZN_RECONCILE_TYPE_BASE_QUERY, issuer,
		                                                        stream, held + 1u + have, &wrote);
		if (!ask(ask_ctx, request, sizeof(request), reply, reply_cap, &reply_len))
			return FZN_RECONCILE_ERR_NO_ANSWER;
		/* EXACTLY ITS ENTRIES by `required`, read through the view -- not
		 * `validate`d: the schema says a base of at least 1, which every
		 * base this code sends is (a stream with none answers 1), and a
		 * base below 2 from any peer is read below as nothing to bridge,
		 * as it always was, not refused (sec 1391). */
		if (!is(reply, reply_len, (uint8_t)FZN_RECONCILE_BASE) || reply_len < FZN_RECONCILE_BASE_HEAD_LEN
		    || reply_len > UINT32_MAX
		    || fzn_reconcile_wire_fzn_reconcile_base_required(reply, (uint32_t)reply_len, &need) != SITU_OK
		    || need != reply_len)
			return FZN_RECONCILE_ERR_SHAPE;
		situ_msg_init(&m, reply, (uint32_t)reply_len);
		if (fzn_reconcile_wire_fzn_reconcile_base_view(&m, 0u, (uint32_t)reply_len, &v) != SITU_OK
		    || fzn_reconcile_wire_fzn_reconcile_base_from_get(v) != held + 1u + have)
			return FZN_RECONCILE_ERR_SHAPE;
		if (first) {
			*base = fzn_reconcile_wire_fzn_reconcile_base_base_get(v);
			memcpy(below, fzn_reconcile_wire_fzn_reconcile_base_below_ptr(v), FZN_RECORD_ID_LEN);
			if (!want) {
				/* THE PEER'S OWN BRIDGE: to just below its base, or
				 * nothing for a peer not ahead of this journal. */
				if (*base < 2u || *base - 1u <= held || stream != FZN_NODE_JOURNAL_STREAM)
					return FZN_RECONCILE_OK;
				want = *base - 1u - held;
			}
			if (want > FZN_RECONCILE_BRIDGE_MAX)
				return FZN_RECONCILE_ERR_STORE;
			first = 0;
		} else if (fzn_reconcile_wire_fzn_reconcile_base_base_get(v) != *base) {
			/* THE PEER CUT AGAIN between two pages: next round. */
			*n = 0;
			return FZN_RECONCILE_OK;
		}
		count = fzn_reconcile_wire_fzn_reconcile_base_count_get(v);
		if (count > want - have)
			count = (size_t)(want - have);
		if (count && fzn_reconcile_wire_fzn_reconcile_base_entries_at(v, 0u, &e) != SITU_OK)
			return FZN_RECONCILE_ERR_SHAPE;
		if (!bridge_grown(out, have + count))
			return FZN_RECONCILE_ERR_STORE;
		if (count)
			memcpy(out->entries[have], situ_base(e), count * FZN_NODE_JOURNAL_SPINE_ENTRY);
		have += count;
		*n = have;
		if (have >= want || count == 0u)
			return FZN_RECONCILE_OK;
	}
}

static fzn_reconcile_err_t rebase_by(struct bridge *bridge, struct bridge *witnessed, fzn_node_journal_t *journal,
                                     fzn_reconcile_ask_t ask, void *ask_ctx,
                                     const fzn_reconcile_witness_t *witnesses, size_t n_witnesses,
                                     const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint8_t *reply,
                                     size_t reply_cap, uint64_t *base, size_t *confirmed)
{
	uint8_t below[FZN_RECORD_ID_LEN], their_below[FZN_RECORD_ID_LEN];
	uint64_t held, theirs = 0, other = 0;
	size_t have = 0, w, agreed = 0;
	fzn_reconcile_err_t err;

	if (base)
		*base = 0;
	if (confirmed)
		*confirmed = 0;
	if (!journal || !ask || !issuer || !reply || reply_cap < FZN_RECONCILE_REPLY_MIN
	    || (n_witnesses && !witnesses))
		return FZN_RECONCILE_ERR_MALFORMED;
	held = fzn_node_journal_received(journal, issuer, stream);
	err = bridge_of(ask, ask_ctx, issuer, stream, held, 0u, reply, reply_cap, &theirs, below,
	                bridge, &have);
	if (err != FZN_RECONCILE_OK)
		return err;
	if (theirs < 2u || theirs - 1u <= held)
		return FZN_RECONCILE_OK;
	if (stream == FZN_NODE_JOURNAL_STREAM && have != theirs - 1u - held)
		return have ? FZN_RECONCILE_ERR_SHAPE : FZN_RECONCILE_OK;
	/* EVERY OTHER PEER OF THE ESTATE IS A WITNESS, sec 557: the subjects
	 * are the one part of a bridge its ends do not check, so each entry a
	 * witness can give for the same sequence must be the same -- id,
	 * predecessor and subject. A witness that disagrees anywhere refuses
	 * the move; one that cannot answer, or gives none, confirms nothing. */
	for (w = 0; w < n_witnesses; w++) {
		size_t got = 0, i;

		if (!witnesses[w].ask)
			continue;
		/* A STREAM WITHOUT A BRIDGE is confirmed by the same base, and the same id below. */
		if (!have) {
			agreed += bridge_of(witnesses[w].ask, witnesses[w].ctx, issuer, stream, held, 0u, reply, reply_cap,
			                    &other, their_below, witnessed, &got)
			                  == FZN_RECONCILE_OK
			          && other == theirs && memcmp(their_below, below, FZN_RECORD_ID_LEN) == 0;
			continue;
		}
		if (bridge_of(witnesses[w].ask, witnesses[w].ctx, issuer, stream, held, have, reply,
		              reply_cap, &other, their_below, witnessed, &got)
		    != FZN_RECONCILE_OK
		    || got == 0u)
			continue;
		for (i = 0; i < got; i++)
			if (memcmp(witnessed->entries[i], bridge->entries[i], FZN_NODE_JOURNAL_SPINE_ENTRY) != 0)
				return FZN_RECONCILE_ERR_CONFLICT;
		agreed++;
		if (confirmed)
			(*confirmed)++;
	}
	/* THE RECORD AT THE BASE SHOWN, sec 2203, signed by the stream's own key and naming
	 * the one below: a base is the peer's word, and one said too high left this host
	 * refusing everything the key wrote until its numbers came there. A stream cut whole
	 * -- by an older build, as a cut leaves the last now -- shows none, and is moved on
	 * another peer's word beside this one's, or where the estate has no other. Else it
	 * waits: for the key's next record, or for a peer that has one. */
	if (fzn_exchange_record_shown(journal->sign, ask, ask_ctx, issuer, stream, theirs, reply, reply_cap, their_below)
	            ? memcmp(their_below, below, FZN_RECORD_ID_LEN) != 0
	            : n_witnesses && !agreed)
		return FZN_RECONCILE_ERR_UNSHOWN;
	if (fzn_node_journal_rebase(journal, issuer, stream, theirs, below,
	                            (const uint8_t(*)[FZN_NODE_JOURNAL_SPINE_ENTRY])bridge->entries, have)
	    != FZN_NODE_JOURNAL_OK)
		return FZN_RECONCILE_ERR_STORE;
	if (base)
		*base = theirs;
	return FZN_RECONCILE_OK;
}

fzn_reconcile_err_t fzn_reconcile_rebase(fzn_node_journal_t *journal, fzn_reconcile_ask_t ask,
                                         void *ask_ctx, const fzn_reconcile_witness_t *witnesses,
                                         size_t n_witnesses, const uint8_t issuer[FZN_PUBKEY_LEN],
                                         uint32_t stream, uint8_t *reply, size_t reply_cap,
                                         uint64_t *base, size_t *confirmed)
{
	struct bridge bridge = { NULL, 0 }, witnessed = { NULL, 0 };
	const fzn_reconcile_err_t err = rebase_by(&bridge, &witnessed, journal, ask, ask_ctx, witnesses, n_witnesses,
	                                          issuer, stream, reply, reply_cap, base, confirmed);

	free(bridge.entries);
	free(witnessed.entries);
	return err;
}
