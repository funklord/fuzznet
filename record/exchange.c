/* See exchange.h. */

#include "exchange.h"
#include "../wire/generated/exchange_wire.h"
#include "../wire/generated/exchange_wire_build.h"

#include "../wire/bytes.h"

#include <stdlib.h>
#include <string.h>

/* THE OFFSETS, pinned as literals against `record/exchange_wire.situ`, which
 * `make schema` compares with situ's own reading of it. The queries, the
 * digest and the pushed answer are written and read through the code situ
 * generates from it (sec 1384); the pages of records are written a record
 * at a time and read a record at a time, each admitted as it is read, so
 * those keep their offsets. */
_Static_assert(FZN_EXCHANGE_POSITION_LEN == 32u + 4u + 8u, "exchange: a position is not 44 bytes");
_Static_assert(FZN_EXCHANGE_RECORDS_QUERY_LEN == 2u + 32u + 4u + 8u + 2u,
               "exchange: a records query is not 48 bytes");

const char *fzn_exchange_err_str(fzn_exchange_err_t err)
{
	switch (err) {
	case FZN_EXCHANGE_OK:
		return "ok";
	case FZN_EXCHANGE_ERR_MALFORMED:
		return "malformed argument";
	case FZN_EXCHANGE_ERR_NO_ANSWER:
		return "the peer did not answer";
	case FZN_EXCHANGE_ERR_SHAPE:
		return "the peer's answer is not a journal message";
	case FZN_EXCHANGE_ERR_STORE:
		return "a record was admitted and not kept";
	}
	return "unknown";
}

static int is(const uint8_t *m, size_t len, uint8_t type)
{
	return m && len >= 2u && m[0] == (uint8_t)FZN_CMD_EXCHANGE && m[1] == type;
}

/* ---- the server ------------------------------------------------------ */

static size_t answer_digest(const fzn_journal_t *journal, const uint8_t *request,
                            size_t request_len, uint8_t *reply, size_t reply_cap)
{
	/* THIS HOST'S POSITIONS, grown to its journal, sec 992: a host past
	 * the old 8192 streams offered only the first of them. */
	static fzn_sync_position_t *held;
	static size_t held_room;
	size_t total, dropped = 0, from, room, i, at, want;

	situ_msg_t m;
	situ_view_t v;

	if (request_len != FZN_EXCHANGE_DIGEST_QUERY_LEN || reply_cap < FZN_EXCHANGE_DIGEST_HEAD_LEN)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_exchange_wire_fzn_exchange_digest_query_view(&m, 0u, &v) != SITU_OK
	    || fzn_exchange_wire_fzn_exchange_digest_query_validate(v) != SITU_OK)
		return 0;
	want = journal->used < FZN_SYNC_MAX_POSITIONS ? journal->used : FZN_SYNC_MAX_POSITIONS;
	/* AN EMPTY JOURNAL ANSWERS TOO, an empty digest: room is had first. */
	if (want > held_room || !held) {
		size_t grow = held_room ? held_room : 64u;
		fzn_sync_position_t *more;

		while (grow < want)
			grow *= 2u;
		more = realloc(held, grow * sizeof(*more));
		if (more) {
			held = more;
			held_room = grow;
		}
	}
	if (!held)
		return 0;
	total = fzn_sync_digest(journal, held, held_room < FZN_SYNC_MAX_POSITIONS
	                                               ? held_room : FZN_SYNC_MAX_POSITIONS,
	                        &dropped);
	from = fzn_exchange_wire_fzn_exchange_digest_query_from_get(v);
	if (from > total)
		from = total;
	room = (reply_cap - FZN_EXCHANGE_DIGEST_HEAD_LEN) / FZN_EXCHANGE_POSITION_LEN;
	reply[0] = (uint8_t)FZN_CMD_EXCHANGE;
	reply[1] = (uint8_t)FZN_EXCHANGE_DIGEST;
	fzn_put_be32(reply + 2, (uint32_t)total);
	fzn_put_be32(reply + 6, (uint32_t)from);
	at = FZN_EXCHANGE_DIGEST_HEAD_LEN;
	for (i = from; i < total && i - from < room; i++) {
		memcpy(reply + at, held[i].issuer, FZN_PUBKEY_LEN);
		fzn_put_be32(reply + at + 32u, held[i].stream);
		fzn_put_be64(reply + at + 36u, held[i].received);
		at += FZN_EXCHANGE_POSITION_LEN;
	}
	fzn_put_be32(reply + 10, (uint32_t)(i - from));
	return at;
}

static size_t answer_records(const fzn_journal_t *journal, fzn_record_store_t *store,
                             const uint8_t *request, size_t request_len, uint8_t *reply,
                             size_t reply_cap)
{
	uint8_t buf[FZN_RECORD_MAX_LEN];
	const uint8_t *issuer;
	uint32_t stream;
	uint64_t from, max, last, seq;
	size_t at = FZN_EXCHANGE_RECORDS_HEAD_LEN, count = 0;
	fzn_record_t rec;

	situ_msg_t m;
	situ_view_t v;

	if (request_len != FZN_EXCHANGE_RECORDS_QUERY_LEN || reply_cap < FZN_EXCHANGE_RECORDS_HEAD_LEN)
		return 0;
	/* READ AS THE SCHEMA SAYS: a `from` and a `max` of at least 1 the
	 * generated validate's. */
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_exchange_wire_fzn_exchange_records_query_view(&m, 0u, &v) != SITU_OK
	    || fzn_exchange_wire_fzn_exchange_records_query_validate(v) != SITU_OK)
		return 0;
	issuer = fzn_exchange_wire_fzn_exchange_records_query_issuer_ptr(v);
	stream = fzn_exchange_wire_fzn_exchange_records_query_stream_get(v);
	from = fzn_exchange_wire_fzn_exchange_records_query_from_get(v);
	max = fzn_exchange_wire_fzn_exchange_records_query_max_get(v);
	/* ONLY WHAT THE JOURNAL HAS RECEIVED: a record the store holds past the
	 * position is one this host has not admitted, so it is not offered. */
	last = fzn_journal_next(journal, issuer, stream) - 1u;
	for (seq = from; seq <= last && count < max && count < 0xffffu; seq++) {
		if (fzn_record_store_get(store, issuer, stream, seq, buf, sizeof(buf), &rec)
		            != FZN_RECORD_STORE_OK
		    || (journal->offers && !journal->offers(journal->offers_ctx, rec)))
			break;
		if (reply_cap - at < 2u + rec.len)
			break;
		fzn_put_be16(reply + at, (uint16_t)rec.len);
		memcpy(reply + at + 2u, rec.base, rec.len);
		at += 2u + rec.len;
		count++;
	}
	reply[0] = (uint8_t)FZN_CMD_EXCHANGE;
	reply[1] = (uint8_t)FZN_EXCHANGE_RECORDS;
	fzn_put_be16(reply + 2, (uint16_t)count);
	return at;
}

/* ---- the digest by buckets, sec 2075 ---------------------------------- */

/* A POSITION'S HASH, KEPT BESIDE IT by its place in the journal until the
 * position moves: a round sums the journal once for each peer that asks and
 * once for each it asks, and most positions stand still between. One journal
 * at a time -- the one the exchange serves; another asked of starts again. */
static struct {
	const fzn_journal_t *journal;
	size_t room;
	struct item {
		uint8_t issuer[FZN_PUBKEY_LEN];
		uint32_t stream;
		uint64_t received;
		uint8_t hash[FZN_BUCKET_SUM_LEN];
		int known;
	} *items;
} kept;

static int position_hash(const fzn_journal_t *journal, size_t i, const fzn_hash_ops_t *hash,
                         uint8_t out[FZN_BUCKET_SUM_LEN])
{
	const fzn_journal_entry_t *e = &journal->entries[i];
	struct item *it;
	uint8_t bytes[FZN_EXCHANGE_POSITION_LEN];

	if (kept.journal != journal) {
		size_t k;

		for (k = 0; k < kept.room; k++)
			kept.items[k].known = 0;
		kept.journal = journal;
	}
	if (i >= kept.room) {
		size_t grow = kept.room ? kept.room : 64u, k;
		struct item *more;

		while (grow <= i)
			grow *= 2u;
		if (!(more = realloc(kept.items, grow * sizeof(*more))))
			return 0;
		for (k = kept.room; k < grow; k++)
			more[k].known = 0;
		kept.items = more;
		kept.room = grow;
	}
	it = &kept.items[i];
	if (it->known && it->stream == e->stream && it->received == e->received
	    && memcmp(it->issuer, e->issuer, FZN_PUBKEY_LEN) == 0) {
		memcpy(out, it->hash, FZN_BUCKET_SUM_LEN);
		return 1;
	}
	/* HASHED AS IT CROSSES IN A DIGEST: issuer, stream and received. */
	memcpy(bytes, e->issuer, FZN_PUBKEY_LEN);
	fzn_put_be32(bytes + 32u, e->stream);
	fzn_put_be64(bytes + 36u, e->received);
	if (!hash->hash(hash->ctx, it->hash, FZN_BUCKET_SUM_LEN, bytes, sizeof(bytes))) {
		it->known = 0;
		return 0;
	}
	memcpy(it->issuer, e->issuer, FZN_PUBKEY_LEN);
	it->stream = e->stream;
	it->received = e->received;
	it->known = 1;
	memcpy(out, it->hash, FZN_BUCKET_SUM_LEN);
	return 1;
}

/* THE POSITIONS A DIGEST NAMES: as many as `fzn_sync_digest` lists. */
static size_t digest_span(const fzn_journal_t *journal)
{
	return journal->used < FZN_SYNC_MAX_POSITIONS ? journal->used : FZN_SYNC_MAX_POSITIONS;
}

int fzn_exchange_sums(const fzn_journal_t *journal, const fzn_hash_ops_t *hash, uint32_t buckets,
                      uint8_t *sums, size_t *positions)
{
	size_t i, n;

	if (!journal || (!journal->entries && journal->used) || !hash || !hash->hash || !sums
	    || !positions || !fzn_buckets_valid(buckets, FZN_BUCKET_SUM_MAX))
		return 0;
	memset(sums, 0, (size_t)buckets * FZN_BUCKET_SUM_LEN);
	n = digest_span(journal);
	for (i = 0; i < n; i++) {
		const fzn_journal_entry_t *e = &journal->entries[i];
		uint8_t h[FZN_BUCKET_SUM_LEN];

		if (!position_hash(journal, i, hash, h))
			return 0;
		fzn_bucket_sum_add(sums + (size_t)fzn_bucket_of(e->issuer, e->stream, buckets)
		                                  * FZN_BUCKET_SUM_LEN,
		                   h);
	}
	*positions = n;
	return 1;
}

static size_t answer_buckets(const fzn_journal_t *journal, const fzn_hash_ops_t *hash,
                             const uint8_t *request, size_t request_len, uint8_t *reply,
                             size_t reply_cap)
{
	static uint8_t sums[FZN_BUCKET_SUM_MAX * FZN_BUCKET_SUM_LEN];
	size_t positions = 0;
	uint32_t buckets, wrote = 0;
	situ_msg_t m;
	situ_view_t v;

	if (request_len != FZN_EXCHANGE_BUCKETS_QUERY_LEN)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_exchange_wire_fzn_exchange_buckets_query_view(&m, 0u, &v) != SITU_OK
	    || fzn_exchange_wire_fzn_exchange_buckets_query_validate(v) != SITU_OK)
		return 0;
	buckets = fzn_exchange_wire_fzn_exchange_buckets_query_bucket_count_get(v);
	if (!fzn_buckets_valid(buckets, FZN_BUCKET_SUM_MAX)
	    || reply_cap < FZN_EXCHANGE_BUCKETS_HEAD_LEN + (size_t)buckets * FZN_BUCKET_SUM_LEN
	    || !fzn_exchange_sums(journal, hash, buckets, sums, &positions))
		return 0;
	if (fzn_exchange_wire_fzn_exchange_buckets_build(reply, (uint32_t)reply_cap, (uint8_t)FZN_CMD_EXCHANGE,
	                                                FZN_EXCHANGE_WIRE_FZN_EXCHANGE_TYPE_BUCKETS,
	                                                (uint32_t)positions, sums,
	                                                buckets * FZN_BUCKET_SUM_LEN, &wrote)
	    != SITU_OK)
		return 0;
	return wrote;
}

/* A DIGEST OF THE POSITIONS IN THE BUCKETS ASKED, paged as the whole one is:
 * `total` theirs alone, `from` counted among them. Which bucket a position
 * is in needs no hash. */
static size_t answer_bucket_digest(const fzn_journal_t *journal, const uint8_t *request,
                                   size_t request_len, uint8_t *reply, size_t reply_cap)
{
	const uint8_t *wanted;
	size_t i, n, total = 0, from, room, at = FZN_EXCHANGE_DIGEST_HEAD_LEN, put = 0;
	uint32_t buckets;
	situ_msg_t m;
	situ_view_t v;

	if (request_len != FZN_EXCHANGE_BUCKET_DIGEST_QUERY_LEN || reply_cap < FZN_EXCHANGE_DIGEST_HEAD_LEN)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_exchange_wire_fzn_exchange_bucket_digest_query_view(&m, 0u, &v) != SITU_OK
	    || fzn_exchange_wire_fzn_exchange_bucket_digest_query_validate(v) != SITU_OK)
		return 0;
	buckets = fzn_exchange_wire_fzn_exchange_bucket_digest_query_bucket_count_get(v);
	if (!fzn_buckets_valid(buckets, FZN_BUCKET_SUM_MAX))
		return 0;
	wanted = fzn_exchange_wire_fzn_exchange_bucket_digest_query_wanted_ptr(v);
	from = fzn_exchange_wire_fzn_exchange_bucket_digest_query_from_get(v);
	room = (reply_cap - FZN_EXCHANGE_DIGEST_HEAD_LEN) / FZN_EXCHANGE_POSITION_LEN;
	n = digest_span(journal);
	for (i = 0; i < n; i++) {
		const fzn_journal_entry_t *e = &journal->entries[i];

		if (!fzn_bucket_wanted(wanted, fzn_bucket_of(e->issuer, e->stream, buckets)))
			continue;
		if (total++ < from || put >= room)
			continue;
		memcpy(reply + at, e->issuer, FZN_PUBKEY_LEN);
		fzn_put_be32(reply + at + 32u, e->stream);
		fzn_put_be64(reply + at + 36u, e->received);
		at += FZN_EXCHANGE_POSITION_LEN;
		put++;
	}
	reply[0] = (uint8_t)FZN_CMD_EXCHANGE;
	reply[1] = (uint8_t)FZN_EXCHANGE_DIGEST;
	fzn_put_be32(reply + 2, (uint32_t)total);
	fzn_put_be32(reply + 6, (uint32_t)(from > total ? total : from));
	fzn_put_be32(reply + 10, (uint32_t)put);
	return at;
}

size_t fzn_exchange_answer_hashed(const fzn_journal_t *journal, fzn_record_store_t *store,
                                  const fzn_hash_ops_t *hash, const uint8_t *request,
                                  size_t request_len, uint8_t *reply, size_t reply_cap)
{
	if (!journal || !store || !request || !reply)
		return 0;
	if (hash && hash->hash && is(request, request_len, (uint8_t)FZN_EXCHANGE_BUCKETS_QUERY))
		return answer_buckets(journal, hash, request, request_len, reply, reply_cap);
	if (hash && hash->hash && is(request, request_len, (uint8_t)FZN_EXCHANGE_BUCKET_DIGEST_QUERY))
		return answer_bucket_digest(journal, request, request_len, reply, reply_cap);
	return fzn_exchange_answer(journal, store, request, request_len, reply, reply_cap);
}

size_t fzn_exchange_answer(const fzn_journal_t *journal, fzn_record_store_t *store,
                           const uint8_t *request, size_t request_len, uint8_t *reply,
                           size_t reply_cap)
{
	if (!journal || !store || !request || !reply)
		return 0;
	if (is(request, request_len, (uint8_t)FZN_EXCHANGE_DIGEST_QUERY))
		return answer_digest(journal, request, request_len, reply, reply_cap);
	if (is(request, request_len, (uint8_t)FZN_EXCHANGE_RECORDS_QUERY))
		return answer_records(journal, store, request, request_len, reply, reply_cap);
	return 0;
}

/* ---- the client ------------------------------------------------------ */

/* A RECORD ADMITTED PUT IN THE STORE, sec 2178. ONE THAT SAYS NOTHING IS HERE never takes the
 * place of the record it is said of, which may stand there from before: that one stays, and
 * the next is held against its id. 1, or 0 for a store that refused. */
static int stored(const fzn_journal_t *journal, fzn_record_store_t *store, const fzn_sign_ops_t *sign,
                  const fzn_hash_ops_t *hash, fzn_record_t rec)
{
	uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN];
	fzn_journal_entry_t *e;
	fzn_record_t there;

	if (fzn_record_nothing(rec) == FZN_RECORD_LOST
	    && fzn_record_store_get(store, fzn_record_issuer(rec), fzn_record_stream(rec), fzn_record_seq(rec), buf,
	                            sizeof(buf), &there)
	               == FZN_RECORD_STORE_OK
	    && !fzn_record_nothing(there) && fzn_record_verify(there, sign) == FZN_RECORD_OK
	    && fzn_record_id(there, hash, id) && fzn_record_ids_link(id, fzn_record_subject(rec))
	    && fzn_record_ids_link(fzn_record_prev(there), fzn_record_prev(rec))) {
		if ((e = fzn_journal_entry(journal, fzn_record_issuer(rec), fzn_record_stream(rec))) != NULL) {
			memcpy(e->head, id, sizeof(id));
			e->has_head = 1;
		}
		return 1;
	}
	if (fzn_record_store_put(store, rec) != FZN_RECORD_STORE_OK)
		return 0;
	if (fzn_record_nothing(rec) && journal->lost)
		journal->lost(journal->lost_ctx, rec);
	return 1;
}

/* One RECORDS reply against the range it answers: every record admitted
 * that can be, from `*next` on. 1 to ask again, 0 when the stream is done for
 * the round -- empty, a refusal, or a fork. */
static int take_records(fzn_journal_t *journal, fzn_record_store_t *store,
                        const fzn_sign_ops_t *sign, const fzn_hash_ops_t *hash,
                        const fzn_sync_request_t *want, const uint8_t *reply, size_t reply_len,
                        uint64_t *next, uint64_t *left, fzn_exchange_tally_t *tally,
                        fzn_exchange_err_t *err)
{
	uint8_t id[FZN_RECORD_ID_LEN];
	size_t count, at = FZN_EXCHANGE_RECORDS_HEAD_LEN, i;

	if (!is(reply, reply_len, (uint8_t)FZN_EXCHANGE_RECORDS)
	    || reply_len < FZN_EXCHANGE_RECORDS_HEAD_LEN) {
		*err = FZN_EXCHANGE_ERR_SHAPE;
		return 0;
	}
	count = fzn_get_be16(reply + 2);
	if (count == 0u) {
		if (tally->missing < FZN_EXCHANGE_MISSED_MAX) {
			memcpy(tally->missed[tally->missing].issuer, want->issuer, FZN_PUBKEY_LEN);
			tally->missed[tally->missing].stream = want->stream;
		}
		tally->missing++;
		return 0;
	}
	for (i = 0; i < count; i++) {
		fzn_record_t rec;
		size_t len;
		fzn_journal_err_t jerr;

		if (reply_len - at < 2u) {
			*err = FZN_EXCHANGE_ERR_SHAPE;
			return 0;
		}
		len = fzn_get_be16(reply + at);
		if (reply_len - at - 2u < len) {
			*err = FZN_EXCHANGE_ERR_SHAPE;
			return 0;
		}
		/* EXACTLY THE NEXT ONE ASKED FOR, of the stream asked about,
		 * signed by its issuer: anything else ends the stream's round. */
		if (fzn_record_open(reply + at + 2u, len, &rec) != FZN_RECORD_OK
		    || memcmp(fzn_record_issuer(rec), want->issuer, FZN_PUBKEY_LEN) != 0
		    || fzn_record_stream(rec) != want->stream || fzn_record_seq(rec) != *next
		    || fzn_record_verify(rec, sign) != FZN_RECORD_OK || !fzn_record_id(rec, hash, id)) {
			tally->refused++;
			return 0;
		}
		at += 2u + len;
		jerr = fzn_journal_admit_chained(journal, want->issuer, want->stream, *next,
		                                 fzn_record_prev(rec), id);
		if (jerr == FZN_JOURNAL_ERR_FORK) {
			if (tally->forks < FZN_EXCHANGE_MISSED_MAX) {
				memcpy(tally->forked[tally->forks].issuer, want->issuer, FZN_PUBKEY_LEN);
				tally->forked[tally->forks].stream = want->stream;
			}
			tally->forks++;
			return 0;
		}
		if (jerr == FZN_JOURNAL_OK) {
			/* ADMITTED, THEN STORED: see the header. */
			if (!stored(journal, store, sign, hash, rec)) {
				*err = FZN_EXCHANGE_ERR_STORE;
				return 0;
			}
			tally->learned++;
		} else if (jerr != FZN_JOURNAL_ERR_DUPLICATE) {
			tally->refused++;
			return 0;
		}
		(*next)++;
		if (--(*left) == 0u)
			return 0;
	}
	return 1;
}

/* ---- the digest, paged: a pull's and a push's first requests ---------- */

static void digest_query(const fzn_exchange_digest_t *d, uint8_t *request, size_t *len)
{
	uint32_t wrote = 0;

	/* THE PAGE OF THE BUCKETS WANTED, sec 2075. */
	if (d->buckets) {
		(void)fzn_exchange_wire_fzn_exchange_bucket_digest_query_build(
		        request, FZN_EXCHANGE_BUCKET_DIGEST_QUERY_LEN, (uint8_t)FZN_CMD_EXCHANGE,
		        FZN_EXCHANGE_WIRE_FZN_EXCHANGE_TYPE_BUCKET_DIGEST_QUERY, (uint16_t)d->buckets,
		        (uint32_t)d->n, d->wanted, &wrote);
		*len = FZN_EXCHANGE_BUCKET_DIGEST_QUERY_LEN;
		return;
	}

	(void)fzn_exchange_wire_fzn_exchange_digest_query_build(request, FZN_EXCHANGE_DIGEST_QUERY_LEN,
	                                                        (uint8_t)FZN_CMD_EXCHANGE,
	                                                        FZN_EXCHANGE_WIRE_FZN_EXCHANGE_TYPE_DIGEST_QUERY,
	                                                        (uint32_t)d->n, &wrote);
	*len = FZN_EXCHANGE_DIGEST_QUERY_LEN;
}

static void digest_begin(fzn_exchange_digest_t *d, uint8_t *request, size_t *len)
{
	d->n = d->total = d->pages = 0;
	d->buckets = 0;
	digest_query(d, request, len);
}

/* A DIGEST PAGE taken into `d`, bounded by what a planner will look at:
 * -1 when it is not one, 1 with the next page's query in `request`, 0 when
 * the digest is read. */
static int digest_take(fzn_exchange_digest_t *d, const uint8_t *reply, size_t reply_len,
                       uint8_t *request, size_t *request_len)
{
	size_t i, count;
	situ_msg_t m;
	situ_view_t v, at;
	uint32_t need = 0;

	/* THE PAGE READ WHOLE, AS THE SCHEMA SAYS: version, type and every
	 * position accounted for, `required` against the length. That it
	 * answers the page asked, and holds no more than is left, the
	 * codec's. */
	if (!is(reply, reply_len, (uint8_t)FZN_EXCHANGE_DIGEST)
	    || reply_len < FZN_EXCHANGE_DIGEST_HEAD_LEN || reply_len > UINT32_MAX
	    || fzn_exchange_wire_fzn_exchange_digest_required(reply, (uint32_t)reply_len, &need) != SITU_OK
	    || need != reply_len)
		return -1;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
	if (fzn_exchange_wire_fzn_exchange_digest_view(&m, 0u, (uint32_t)reply_len, &v) != SITU_OK
	    || fzn_exchange_wire_fzn_exchange_digest_validate(v) != SITU_OK)
		return -1;
	d->total = fzn_exchange_wire_fzn_exchange_digest_total_get(v);
	count = fzn_exchange_wire_fzn_exchange_digest_count_get(v);
	if (fzn_exchange_wire_fzn_exchange_digest_from_get(v) != d->n || count > d->total - d->n
	    || (count == 0u && d->n < d->total))
		return -1;
	/* ROOM FOR WHAT THE PEER SAYS IT HOLDS, up to the ceiling, sec 992. */
	{
		size_t want = d->total < FZN_SYNC_MAX_POSITIONS ? d->total : FZN_SYNC_MAX_POSITIONS;

		if (want > d->room) {
			size_t grow = d->room ? d->room : 64u;
			fzn_sync_position_t *more;

			while (grow < want)
				grow *= 2u;
			more = realloc(d->theirs, grow * sizeof(*more));
			if (!more)
				return -1;
			d->theirs = more;
			d->room = grow;
		}
	}
	for (i = 0; i < count && d->n < FZN_SYNC_MAX_POSITIONS && d->n < d->room; i++, d->n++) {
		if (fzn_exchange_wire_fzn_exchange_digest_positions_at(v, (uint32_t)i, &at) != SITU_OK)
			return -1;
		memcpy(d->theirs[d->n].issuer, fzn_exchange_wire_fzn_exchange_position_issuer_ptr(at), FZN_PUBKEY_LEN);
		d->theirs[d->n].stream = fzn_exchange_wire_fzn_exchange_position_stream_get(at);
		d->theirs[d->n].received = fzn_exchange_wire_fzn_exchange_position_received_get(at);
	}
	if (d->n < d->total && d->n < FZN_SYNC_MAX_POSITIONS
	    && ++d->pages <= FZN_SYNC_MAX_POSITIONS) {
		digest_query(d, request, request_len);
		return 1;
	}
	return 0;
}

/* ---- the pull as steps, sec 636 ------------------------------------------ */

enum { PULL_DIGEST = 1, PULL_RECORDS = 2, PULL_DONE = 3, PULL_BUCKETS = 4, PULL_BUCKET_DIGEST = 5 };

static void records_query(const fzn_exchange_pulling_t *p, uint8_t *request, size_t *len)
{
	const fzn_sync_request_t *want = &p->plan_out[p->want];
	uint32_t wrote = 0;

	(void)fzn_exchange_wire_fzn_exchange_records_query_build(
	        request, FZN_EXCHANGE_RECORDS_QUERY_LEN, (uint8_t)FZN_CMD_EXCHANGE,
	        FZN_EXCHANGE_WIRE_FZN_EXCHANGE_TYPE_RECORDS_QUERY, want->issuer, want->stream, p->next,
	        (uint16_t)(p->left > 0xffffu ? 0xffffu : p->left), &wrote);
	*len = FZN_EXCHANGE_RECORDS_QUERY_LEN;
}

/* THE PLAN'S NEXT REQUEST with anything to page, from `p->want` on; the
 * pull done when none is left. */
static void next_want(fzn_exchange_pulling_t *p, uint8_t *request, size_t *len, int *done)
{
	for (; p->want < p->plan.request_count; p->want++) {
		p->next = p->plan_out[p->want].from;
		p->left = p->plan_out[p->want].count;
		if (p->left) {
			records_query(p, request, len);
			return;
		}
	}
	p->phase = PULL_DONE;
	*done = 1;
}

/* THE PLAN'S ROOM MADE `rows`, the pull over where it cannot be. */
static int plan_room(fzn_exchange_pulling_t *p, size_t rows)
{
	fzn_sync_request_t *grown = realloc(p->plan_out, rows * sizeof(*grown));

	if (!grown) {
		p->phase = PULL_DONE;
		return 0;
	}
	p->plan_out = grown;
	p->plan_room = rows;
	return 1;
}

/* THE PLAN MADE from the digest into its room, the pull over where it cannot be. */
static int plan_made(fzn_exchange_pulling_t *p)
{
	if (fzn_sync_plan_fetch(p->journal, p->digest.theirs, p->digest.n, p->max_per_request,
	                        p->plan_out, p->plan_room, &p->plan)
	    != FZN_SYNC_OK) {
		p->phase = PULL_DONE;
		return 0;
	}
	return 1;
}

/* THE PEER'S DIGEST READ: the plan made from it, and its first request. */
static fzn_exchange_err_t plan_digest(fzn_exchange_pulling_t *p, uint8_t *request,
                                      size_t *request_len, int *done)
{
	p->tally.positions = p->digest.n;
	/* ROOM FOR THE RANGES THERE ARE, sec 2123: room for a request a
	 * position (sec 992) was the peer's whole digest again, 56 bytes a
	 * position, held by every talk from round to round -- where a round
	 * plans a few ranges. The plan counts what did not fit (`truncated`,
	 * one a range); where any did not, the room is made what the plan
	 * needs and it is made again, from the same inputs. A room grown so
	 * goes back to the first at the next plan: a member catching up plans
	 * a range a stream for a few rounds, and then a few. */
	if (p->plan_room != FZN_EXCHANGE_PLAN_FIRST && !plan_room(p, FZN_EXCHANGE_PLAN_FIRST))
		return FZN_EXCHANGE_ERR_MALFORMED;
	if (!plan_made(p))
		return FZN_EXCHANGE_ERR_MALFORMED;
	if (p->plan.truncated) {
		p->tally.planned_again = 1;
		if (!plan_room(p, p->plan.request_count + p->plan.truncated) || !plan_made(p))
			return FZN_EXCHANGE_ERR_MALFORMED;
	}
	p->tally.requested = p->plan.request_count;
	p->phase = PULL_RECORDS;
	p->want = 0;
	next_want(p, request, request_len, done);
	return FZN_EXCHANGE_OK;
}

/* THE POSITIONS OF THE BUCKETS WHOSE SUMS AGREED, added to the digest as
 * the peer's: they are this host's own. 0 without room. */
static int digest_add_agreed(fzn_exchange_pulling_t *p)
{
	fzn_exchange_digest_t *d = &p->digest;
	const fzn_journal_t *journal = p->journal;
	size_t i, n = digest_span(journal);

	if (d->n + n > d->room) {
		size_t grow = d->room ? d->room : 64u;
		fzn_sync_position_t *more;

		while (grow < d->n + n)
			grow *= 2u;
		if (!(more = realloc(d->theirs, grow * sizeof(*more))))
			return 0;
		d->theirs = more;
		d->room = grow;
	}
	for (i = 0; i < n && d->n < FZN_SYNC_MAX_POSITIONS; i++) {
		const fzn_journal_entry_t *e = &journal->entries[i];

		if (d->buckets && fzn_bucket_wanted(d->wanted, fzn_bucket_of(e->issuer, e->stream, d->buckets)))
			continue;
		memcpy(d->theirs[d->n].issuer, e->issuer, FZN_PUBKEY_LEN);
		d->theirs[d->n].stream = e->stream;
		d->theirs[d->n].received = e->received;
		d->n++;
	}
	d->total = d->n;
	return 1;
}

/* THE PEER'S SUMS against this host's: 1 with the query for the buckets that
 * differ in `request`, 0 when none does and the digest is whole, -1 when the
 * answer is not sums -- an older host, read whole instead -- and -2 when this
 * host could not sum its own. */
static int buckets_take(fzn_exchange_pulling_t *p, const uint8_t *reply, size_t reply_len,
                        uint8_t *request, size_t *request_len)
{
	static uint8_t mine[FZN_BUCKET_SUM_MAX * FZN_BUCKET_SUM_LEN];
	fzn_exchange_digest_t *d = &p->digest;
	size_t positions = 0, b, differ = 0;
	uint32_t need = 0, buckets;
	situ_msg_t m;
	situ_view_t v, at;

	if (!is(reply, reply_len, (uint8_t)FZN_EXCHANGE_BUCKETS) || reply_len > UINT32_MAX
	    || fzn_exchange_wire_fzn_exchange_buckets_required(reply, (uint32_t)reply_len, &need) != SITU_OK
	    || need != reply_len)
		return -1;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
	if (fzn_exchange_wire_fzn_exchange_buckets_view(&m, 0u, (uint32_t)reply_len, &v) != SITU_OK
	    || fzn_exchange_wire_fzn_exchange_buckets_validate(v) != SITU_OK)
		return -1;
	buckets = fzn_exchange_wire_fzn_exchange_buckets_bucket_count_get(v);
	if (buckets != p->tally.buckets
	    || !fzn_exchange_sums(p->journal, p->hash, buckets, mine, &positions))
		return buckets != p->tally.buckets ? -1 : -2;
	memset(d->wanted, 0, sizeof(d->wanted));
	for (b = 0; b < buckets; b++) {
		if (fzn_exchange_wire_fzn_exchange_buckets_sums_at(v, (uint32_t)b, &at) != SITU_OK)
			return -1;
		if (memcmp(fzn_exchange_wire_fzn_exchange_bucket_sum_ptr(at), mine + b * FZN_BUCKET_SUM_LEN,
		           FZN_BUCKET_SUM_LEN) != 0) {
			fzn_bucket_want(d->wanted, (uint32_t)b);
			differ++;
		}
	}
	p->tally.buckets_differ = differ;
	d->n = d->total = d->pages = 0;
	d->buckets = buckets;
	if (!differ)
		return 0;
	digest_query(d, request, request_len);
	return 1;
}

fzn_exchange_err_t fzn_exchange_pull_begin_buckets(fzn_exchange_pulling_t *p, fzn_journal_t *journal,
                                                   fzn_record_store_t *store,
                                                   const fzn_sign_ops_t *sign,
                                                   const fzn_hash_ops_t *hash,
                                                   uint64_t max_per_request, uint8_t *request,
                                                   size_t cap, size_t *request_len)
{
	fzn_exchange_err_t err = fzn_exchange_pull_begin(p, journal, store, sign, hash, max_per_request,
	                                                 request, cap, request_len);
	uint32_t wrote = 0;

	if (err != FZN_EXCHANGE_OK)
		return err;
	if (cap < FZN_EXCHANGE_BUCKET_DIGEST_QUERY_LEN)
		return FZN_EXCHANGE_OK; /* no room for its pages: the whole digest */
	p->tally.buckets = fzn_buckets_even(digest_span(journal), FZN_EXCHANGE_POSITION_LEN,
	                                    FZN_BUCKET_SUM_MAX);
	(void)fzn_exchange_wire_fzn_exchange_buckets_query_build(request, FZN_EXCHANGE_BUCKETS_QUERY_LEN,
	                                                        (uint8_t)FZN_CMD_EXCHANGE,
	                                                        FZN_EXCHANGE_WIRE_FZN_EXCHANGE_TYPE_BUCKETS_QUERY,
	                                                        (uint16_t)p->tally.buckets, &wrote);
	*request_len = FZN_EXCHANGE_BUCKETS_QUERY_LEN;
	p->phase = PULL_BUCKETS;
	return FZN_EXCHANGE_OK;
}

fzn_exchange_err_t fzn_exchange_pull_begin(fzn_exchange_pulling_t *p, fzn_journal_t *journal,
                                           fzn_record_store_t *store, const fzn_sign_ops_t *sign,
                                           const fzn_hash_ops_t *hash, uint64_t max_per_request,
                                           uint8_t *request, size_t cap, size_t *request_len)
{
	if (!p || !journal || !store || !sign || !sign->verify || !hash || !hash->hash || !request
	    || cap < FZN_EXCHANGE_RECORDS_QUERY_LEN || !request_len || max_per_request == 0u)
		return FZN_EXCHANGE_ERR_MALFORMED;
	memset(&p->tally, 0, sizeof(p->tally));
	p->journal = journal;
	p->store = store;
	p->sign = sign;
	p->hash = hash;
	p->max_per_request = max_per_request;
	p->phase = PULL_DIGEST;
	p->want = 0;
	digest_begin(&p->digest, request, request_len);
	return FZN_EXCHANGE_OK;
}

fzn_exchange_err_t fzn_exchange_pull_step(fzn_exchange_pulling_t *p, const uint8_t *reply,
                                          size_t reply_len, uint8_t *request, size_t cap,
                                          size_t *request_len, int *done)
{
	fzn_exchange_err_t err = FZN_EXCHANGE_OK;

	if (!p || !request || cap < FZN_EXCHANGE_RECORDS_QUERY_LEN || !request_len || !done
	    || (p->phase != PULL_DIGEST && p->phase != PULL_RECORDS && p->phase != PULL_BUCKETS
	        && p->phase != PULL_BUCKET_DIGEST)
	    || ((p->phase == PULL_BUCKETS || p->phase == PULL_BUCKET_DIGEST)
	        && cap < FZN_EXCHANGE_BUCKET_DIGEST_QUERY_LEN))
		return FZN_EXCHANGE_ERR_MALFORMED;
	*done = 0;
	if (!reply) {
		p->phase = PULL_DONE;
		return FZN_EXCHANGE_ERR_NO_ANSWER;
	}
	if (p->phase == PULL_BUCKETS) {
		int more = buckets_take(p, reply, reply_len, request, request_len);

		if (more == -2) {
			p->phase = PULL_DONE;
			return FZN_EXCHANGE_ERR_MALFORMED;
		}
		if (more == -1) {
			/* NO SUMS: an older host, whose digest is read whole. */
			p->tally.buckets_refused = 1;
			p->tally.buckets = 0;
			p->phase = PULL_DIGEST;
			digest_begin(&p->digest, request, request_len);
			return FZN_EXCHANGE_OK;
		}
		if (more) {
			p->phase = PULL_BUCKET_DIGEST;
			return FZN_EXCHANGE_OK;
		}
		if (!digest_add_agreed(p)) {
			p->phase = PULL_DONE;
			return FZN_EXCHANGE_ERR_MALFORMED;
		}
		return plan_digest(p, request, request_len, done);
	}
	if (p->phase == PULL_BUCKET_DIGEST) {
		int more = digest_take(&p->digest, reply, reply_len, request, request_len);

		if (more < 0) {
			p->phase = PULL_DONE;
			return FZN_EXCHANGE_ERR_SHAPE;
		}
		if (more)
			return FZN_EXCHANGE_OK;
		if (!digest_add_agreed(p)) {
			p->phase = PULL_DONE;
			return FZN_EXCHANGE_ERR_MALFORMED;
		}
		return plan_digest(p, request, request_len, done);
	}
	if (p->phase == PULL_DIGEST) {
		int more = digest_take(&p->digest, reply, reply_len, request, request_len);

		if (more < 0) {
			p->phase = PULL_DONE;
			return FZN_EXCHANGE_ERR_SHAPE;
		}
		if (more)
			return FZN_EXCHANGE_OK;
		return plan_digest(p, request, request_len, done);
	}
	/* RECORDS: the answer taken; the same request paged on, or the next. */
	if (take_records(p->journal, p->store, p->sign, p->hash, &p->plan_out[p->want], reply,
	                 reply_len, &p->next, &p->left, &p->tally, &err)
	    && p->left) {
		records_query(p, request, request_len);
		return FZN_EXCHANGE_OK;
	}
	if (err != FZN_EXCHANGE_OK) {
		p->phase = PULL_DONE;
		return err;
	}
	p->want++;
	next_want(p, request, request_len, done);
	return FZN_EXCHANGE_OK;
}

void fzn_exchange_pull_end(fzn_exchange_pulling_t *p)
{
	if (!p)
		return;
	free(p->digest.theirs);
	free(p->plan_out);
	p->digest.theirs = NULL;
	p->digest.room = 0;
	p->plan_out = NULL;
	p->plan_room = 0;
}

int fzn_exchange_record_shown(const fzn_sign_ops_t *sign, fzn_exchange_ask_t ask, void *ask_ctx,
                              const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq, uint8_t *reply,
                              size_t reply_cap, uint8_t prev[FZN_RECORD_ID_LEN])
{
	uint8_t request[FZN_EXCHANGE_RECORDS_QUERY_LEN];
	uint32_t wrote = 0;
	size_t len = 0, at = FZN_EXCHANGE_RECORDS_HEAD_LEN;
	fzn_record_t rec;

	if (!sign || !ask || !issuer || !reply || !prev || reply_cap < FZN_EXCHANGE_REPLY_MIN
	    || fzn_exchange_wire_fzn_exchange_records_query_build(request, sizeof(request), (uint8_t)FZN_CMD_EXCHANGE,
	                                                          FZN_EXCHANGE_WIRE_FZN_EXCHANGE_TYPE_RECORDS_QUERY,
	                                                          issuer, stream, seq, 1u, &wrote)
	               != SITU_OK
	    || !ask(ask_ctx, request, wrote, reply, reply_cap, &len) || !is(reply, len, (uint8_t)FZN_EXCHANGE_RECORDS)
	    || len < at + 2u || fzn_get_be16(reply + 2) == 0u || len < at + 2u + fzn_get_be16(reply + at)
	    || fzn_record_open(reply + at + 2u, fzn_get_be16(reply + at), &rec) != FZN_RECORD_OK
	    || fzn_record_seq(rec) != seq || fzn_record_stream(rec) != stream
	    || memcmp(fzn_record_issuer(rec), issuer, FZN_PUBKEY_LEN) != 0
	    || fzn_record_verify(rec, sign) != FZN_RECORD_OK)
		return 0;
	memcpy(prev, fzn_record_prev(rec), FZN_RECORD_ID_LEN);
	return 1;
}

/* THE PULL, the steps above driven by `ask` one request at a time. */
fzn_exchange_err_t fzn_exchange_pull(fzn_journal_t *journal, fzn_record_store_t *store,
                                     const fzn_sign_ops_t *sign, const fzn_hash_ops_t *hash,
                                     uint64_t max_per_request, fzn_exchange_ask_t ask,
                                     void *ask_ctx, uint8_t *reply, size_t reply_cap,
                                     fzn_exchange_tally_t *tally)
{
	static fzn_exchange_pulling_t p;
	uint8_t request[FZN_EXCHANGE_RECORDS_QUERY_LEN];
	size_t request_len = 0, reply_len;
	fzn_exchange_err_t err;
	int done = 0, answered;

	if (!ask || !reply || !tally || reply_cap < FZN_EXCHANGE_REPLY_MIN)
		return FZN_EXCHANGE_ERR_MALFORMED;
	memset(tally, 0, sizeof(*tally));
	err = fzn_exchange_pull_begin(&p, journal, store, sign, hash, max_per_request, request,
	                              sizeof(request), &request_len);
	if (err != FZN_EXCHANGE_OK)
		return err;
	while (err == FZN_EXCHANGE_OK && !done) {
		/* ASKED FIRST, apart from the step: in one call's arguments the
		 * order is unspecified, and `reply_len` could be read before the
		 * answer set it. */
		reply_len = 0;
		answered = ask(ask_ctx, request, request_len, reply, reply_cap, &reply_len);
		err = fzn_exchange_pull_step(&p, answered ? reply : NULL, reply_len, request,
		                             sizeof(request), &request_len, &done);
	}
	*tally = p.tally;
	return err;
}

/* ---- the push, sec 512 ------------------------------------------------- */

_Static_assert(FZN_EXCHANGE_PUSHED_LEN == 2u + (4u * 2u), "exchange: PUSHED is not 10 bytes");

size_t fzn_exchange_take_push(fzn_journal_t *journal, fzn_record_store_t *store,
                              const fzn_sign_ops_t *sign, const fzn_hash_ops_t *hash,
                              const uint8_t *request, size_t request_len, uint8_t *reply,
                              size_t reply_cap)
{
	size_t count, at = FZN_EXCHANGE_PUSH_HEAD_LEN, i;
	unsigned taken = 0, held = 0, refused = 0, forks = 0;

	if (!journal || !store || !sign || !sign->verify || !hash || !hash->hash || !reply
	    || !is(request, request_len, (uint8_t)FZN_EXCHANGE_PUSH)
	    || request_len < FZN_EXCHANGE_PUSH_HEAD_LEN || reply_cap < FZN_EXCHANGE_PUSHED_LEN)
		return 0;
	count = fzn_get_be16(request + 2);
	for (i = 0; i < count; i++) {
		uint8_t id[FZN_RECORD_ID_LEN];
		const uint8_t *issuer;
		fzn_journal_err_t jerr;
		fzn_record_t rec;
		uint32_t stream;
		uint64_t seq;
		size_t len;

		if (request_len - at < 2u
		    || request_len - at - 2u < (len = fzn_get_be16(request + at))
		    || fzn_record_open(request + at + 2u, len, &rec) != FZN_RECORD_OK
		    || fzn_record_verify(rec, sign) != FZN_RECORD_OK || !fzn_record_id(rec, hash, id)) {
			refused++;
			break;
		}
		at += 2u + len;
		issuer = fzn_record_issuer(rec);
		stream = fzn_record_stream(rec);
		seq = fzn_record_seq(rec);
		/* THE NEXT ONE OR NOTHING: a record ahead of the position is a gap
		 * the pusher should not have left, and one behind it is held. */
		if (seq < fzn_journal_next(journal, issuer, stream)) {
			held++;
			continue;
		}
		jerr = fzn_journal_admit_chained(journal, issuer, stream, seq, fzn_record_prev(rec), id);
		if (jerr == FZN_JOURNAL_ERR_FORK) {
			forks++;
			break;
		}
		if (jerr == FZN_JOURNAL_ERR_DUPLICATE) {
			held++;
			continue;
		}
		/* ADMITTED, THEN STORED, as a pull stores. */
		if (jerr != FZN_JOURNAL_OK || !stored(journal, store, sign, hash, rec)) {
			refused++;
			break;
		}
		taken++;
	}
	{
		uint32_t wrote = 0;

		if (fzn_exchange_wire_fzn_exchange_pushed_build(reply, (uint32_t)FZN_EXCHANGE_PUSHED_LEN, (uint8_t)FZN_CMD_EXCHANGE,
		                                                FZN_EXCHANGE_WIRE_FZN_EXCHANGE_TYPE_PUSHED, (uint16_t)taken,
		                                                (uint16_t)held, (uint16_t)refused, (uint16_t)forks, &wrote)
		    != SITU_OK)
			return 0;
	}
	return FZN_EXCHANGE_PUSHED_LEN;
}

/* ---- the push as steps, sec 636 ------------------------------------------ */

enum { PUSH_DIGEST = 1, PUSH_OFFERS = 2, PUSH_DONE = 3 };

/* THE BOUNDS OF POSITION `p->at`: the peer's next, and this host's last. */
static void offer_bounds(fzn_exchange_pushing_t *p)
{
	const fzn_sync_position_t *theirs;

	if (p->at >= p->digest.n)
		return;
	theirs = &p->digest.theirs[p->at];
	p->mine = fzn_journal_next(p->journal, theirs->issuer, theirs->stream) - 1u;
	p->seq = theirs->received + 1u;
}

/* THE NEXT PUSH, from `p->at`'s next record on: as many records as fit in
 * `cap`. A position with nothing to offer -- none held further, or its
 * next not in the store, or too large for `cap` -- is passed over; the push
 * done when none is left. */
static void next_offer(fzn_exchange_pushing_t *p, uint8_t *message, size_t cap, size_t *len,
                       int *done)
{
	for (; p->at < p->digest.n; p->at++, offer_bounds(p)) {
		const fzn_sync_position_t *theirs = &p->digest.theirs[p->at];
		size_t at = FZN_EXCHANGE_PUSH_HEAD_LEN, count = 0;

		while (p->seq <= p->mine && count < 0xffffu) {
			uint8_t buf[FZN_RECORD_MAX_LEN];
			fzn_record_t rec;

			if (fzn_record_store_get(p->store, theirs->issuer, theirs->stream, p->seq, buf,
			                         sizeof(buf), &rec) != FZN_RECORD_STORE_OK
			    || (p->journal->offers && !p->journal->offers(p->journal->offers_ctx, rec))
			    || cap - at < 2u + rec.len)
				break;
			fzn_put_be16(message + at, (uint16_t)rec.len);
			memcpy(message + at + 2u, rec.base, rec.len);
			at += 2u + rec.len;
			count++;
			p->seq++;
		}
		if (count) {
			message[0] = (uint8_t)FZN_CMD_EXCHANGE;
			message[1] = (uint8_t)FZN_EXCHANGE_PUSH;
			fzn_put_be16(message + 2, (uint16_t)count);
			p->tally.offered += count;
			*len = at;
			return;
		}
	}
	p->phase = PUSH_DONE;
	*done = 1;
}

fzn_exchange_err_t fzn_exchange_push_begin(fzn_exchange_pushing_t *p, fzn_journal_t *journal,
                                           fzn_record_store_t *store, uint8_t *message,
                                           size_t cap, size_t *message_len)
{
	if (!p || !journal || !store || !message || cap < FZN_EXCHANGE_REPLY_MIN || !message_len)
		return FZN_EXCHANGE_ERR_MALFORMED;
	memset(&p->tally, 0, sizeof(p->tally));
	p->journal = journal;
	p->store = store;
	p->phase = PUSH_DIGEST;
	p->at = 0;
	digest_begin(&p->digest, message, message_len);
	return FZN_EXCHANGE_OK;
}

fzn_exchange_err_t fzn_exchange_push_begin_read(fzn_exchange_pushing_t *p, fzn_journal_t *journal,
                                                fzn_record_store_t *store,
                                                fzn_exchange_digest_t *read, uint8_t *message,
                                                size_t cap, size_t *message_len, int *done)
{
	if (!p || !journal || !store || !read || (read->n && !read->theirs) || read->n != read->total
	    || !message || cap < FZN_EXCHANGE_REPLY_MIN || !message_len || !done)
		return FZN_EXCHANGE_ERR_MALFORMED;
	*done = 0;
	memset(&p->tally, 0, sizeof(p->tally));
	p->journal = journal;
	p->store = store;
	/* THE DIGEST READ, TAKEN, sec 2123: a copy was the peer's whole digest
	 * a second time, 48 bytes a position in every talk, kept from round to
	 * round; the pull is over and reads it no more. The push's own room goes,
	 * and `read` is left empty, to grow again at its next begin. */
	if (p->digest.theirs != read->theirs)
		free(p->digest.theirs);
	p->digest.theirs = read->theirs;
	p->digest.room = read->room;
	p->digest.n = p->digest.total = read->n;
	read->theirs = NULL;
	read->room = read->n = read->total = read->pages = 0;
	p->digest.pages = 0;
	p->tally.positions = p->digest.n;
	p->phase = PUSH_OFFERS;
	p->at = 0;
	offer_bounds(p);
	next_offer(p, message, cap, message_len, done);
	return FZN_EXCHANGE_OK;
}

void fzn_exchange_push_end(fzn_exchange_pushing_t *p)
{
	if (!p)
		return;
	free(p->digest.theirs);
	p->digest.theirs = NULL;
	p->digest.room = 0;
}

fzn_exchange_err_t fzn_exchange_push_step(fzn_exchange_pushing_t *p, const uint8_t *reply,
                                          size_t reply_len, uint8_t *message, size_t cap,
                                          size_t *message_len, int *done)
{
	situ_msg_t m;
	situ_view_t v;

	if (!p || !message || cap < FZN_EXCHANGE_REPLY_MIN || !message_len || !done
	    || (p->phase != PUSH_DIGEST && p->phase != PUSH_OFFERS))
		return FZN_EXCHANGE_ERR_MALFORMED;
	*done = 0;
	if (!reply) {
		p->phase = PUSH_DONE;
		return FZN_EXCHANGE_ERR_NO_ANSWER;
	}
	if (p->phase == PUSH_DIGEST) {
		int more = digest_take(&p->digest, reply, reply_len, message, message_len);

		if (more < 0) {
			p->phase = PUSH_DONE;
			return FZN_EXCHANGE_ERR_SHAPE;
		}
		if (more)
			return FZN_EXCHANGE_OK;
		/* EVERY STREAM THE PEER LISTS that this journal holds further. */
		p->tally.positions = p->digest.n;
		p->phase = PUSH_OFFERS;
		p->at = 0;
		offer_bounds(p);
		next_offer(p, message, cap, message_len, done);
		return FZN_EXCHANGE_OK;
	}
	if (!is(reply, reply_len, (uint8_t)FZN_EXCHANGE_PUSHED) || reply_len != FZN_EXCHANGE_PUSHED_LEN) {
		p->phase = PUSH_DONE;
		return FZN_EXCHANGE_ERR_SHAPE;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
	if (fzn_exchange_wire_fzn_exchange_pushed_view(&m, 0u, &v) != SITU_OK
	    || fzn_exchange_wire_fzn_exchange_pushed_validate(v) != SITU_OK) {
		p->phase = PUSH_DONE;
		return FZN_EXCHANGE_ERR_SHAPE;
	}
	p->tally.taken += fzn_exchange_wire_fzn_exchange_pushed_taken_get(v);
	p->tally.held += fzn_exchange_wire_fzn_exchange_pushed_held_get(v);
	p->tally.refused += fzn_exchange_wire_fzn_exchange_pushed_refused_get(v);
	p->tally.forks += fzn_exchange_wire_fzn_exchange_pushed_forks_get(v);
	/* A MESSAGE NOT WHOLLY TAKEN ends the stream for the round: whatever
	 * came after the refusal would be refused too. */
	if (fzn_exchange_wire_fzn_exchange_pushed_refused_get(v) || fzn_exchange_wire_fzn_exchange_pushed_forks_get(v)) {
		p->at++;
		offer_bounds(p);
	}
	next_offer(p, message, cap, message_len, done);
	return FZN_EXCHANGE_OK;
}

fzn_exchange_err_t fzn_exchange_push(fzn_journal_t *journal, fzn_record_store_t *store,
                                     fzn_exchange_ask_t ask, void *ask_ctx, uint8_t *reply,
                                     size_t reply_cap, fzn_exchange_push_tally_t *tally)
{
	static fzn_exchange_pushing_t p;
	static uint8_t message[FZN_EXCHANGE_PUSH_HEAD_LEN + 16u * (2u + FZN_RECORD_MAX_LEN)];
	/* A message as large as the smaller of the caller's buffer and this
	 * one, so the peer can answer it in a reply of the same size. */
	size_t cap = reply_cap < sizeof(message) ? reply_cap : sizeof(message);
	size_t message_len = 0, reply_len;
	fzn_exchange_err_t err;
	int done = 0, answered;

	if (!ask || !reply || !tally || reply_cap < FZN_EXCHANGE_REPLY_MIN)
		return FZN_EXCHANGE_ERR_MALFORMED;
	memset(tally, 0, sizeof(*tally));
	err = fzn_exchange_push_begin(&p, journal, store, message, cap, &message_len);
	if (err != FZN_EXCHANGE_OK)
		return err;
	while (err == FZN_EXCHANGE_OK && !done) {
		/* Asked first, apart from the step, as the pull's driver does. */
		reply_len = 0;
		answered = ask(ask_ctx, message, message_len, reply, reply_cap, &reply_len);
		err = fzn_exchange_push_step(&p, answered ? reply : NULL, reply_len, message, cap,
		                             &message_len, &done);
	}
	*tally = p.tally;
	return err;
}
