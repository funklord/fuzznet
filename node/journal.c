/* See journal.h. */

#include "journal.h"

#include <string.h>

const char *fzn_node_journal_err_str(fzn_node_journal_err_t err)
{
	switch (err) {
	case FZN_NODE_JOURNAL_OK:
		return "ok";
	case FZN_NODE_JOURNAL_MALFORMED:
		return "malformed argument";
	case FZN_NODE_JOURNAL_STORE:
		return "the record store would not open, read or write";
	case FZN_NODE_JOURNAL_FULL:
		return "no room to follow another stream";
	case FZN_NODE_JOURNAL_REFUSED:
		return "the record would not be signed or admitted";
	case FZN_NODE_JOURNAL_WAITING:
		return "restored from a backup, and catching up with this user's other devices";
	}
	return "unknown";
}

fzn_node_journal_err_t fzn_node_journal_use(fzn_node_journal_t *nj, fzn_journal_entry_t *entries,
                                           size_t capacity)
{
	if (!nj || fzn_journal_use(&nj->journal, entries, capacity) != FZN_JOURNAL_OK)
		return FZN_NODE_JOURNAL_MALFORMED;
	return FZN_NODE_JOURNAL_OK;
}

fzn_node_journal_err_t fzn_node_journal_init_store(fzn_node_journal_t *nj,
                                                   const fzn_record_store_ops_t *ops,
                                                   const fzn_sign_ops_t *sign,
                                                   const fzn_hash_ops_t *hash)
{
	if (!nj || !ops || !ops->get || !ops->put || !sign || !sign->verify || !hash || !hash->hash)
		return FZN_NODE_JOURNAL_MALFORMED;
	memset(nj, 0, sizeof(*nj));
	if (fzn_journal_init(&nj->journal, nj->entries, FZN_NODE_JOURNAL_STREAMS_MAX)
	    != FZN_JOURNAL_OK)
		return FZN_NODE_JOURNAL_MALFORMED;
	nj->store.ops = ops;
	nj->store.log = NULL;
	nj->sign = sign;
	nj->hash = hash;
	return FZN_NODE_JOURNAL_OK;
}

#ifdef FZN_RECORD_STORE_FILE_ON
fzn_node_journal_err_t fzn_node_journal_init(fzn_node_journal_t *nj, const char *dir,
                                             const fzn_sign_ops_t *sign,
                                             const fzn_hash_ops_t *hash)
{
	static fzn_record_store_file_t opening;
	const fzn_record_store_ops_t *ops;
	fzn_node_journal_err_t err;

	if (!nj || !dir)
		return FZN_NODE_JOURNAL_MALFORMED;
	/* OPENED BESIDE THE JOURNAL, THEN MOVED IN: init clears the struct, and
	 * the ops point into the file backend, so they must be re-pointed at
	 * the copy the journal keeps. */
	memset(&opening, 0, sizeof(opening));
	ops = fzn_record_store_file_open(&opening, dir);
	if (!ops)
		return FZN_NODE_JOURNAL_STORE;
	err = fzn_node_journal_init_store(nj, ops, sign, hash);
	if (err != FZN_NODE_JOURNAL_OK) {
		fzn_record_store_file_close(&opening);
		return err;
	}
	nj->file = opening;
	nj->file.ops.ctx = &nj->file;
	/* A JOURNAL THAT GOES ON WHEN ITS DISK WILL NOT, sec 917. */
	fzn_record_held_init(&nj->held, &nj->file.ops, 0u);
	nj->store.ops = &nj->held.ops;
	nj->has_file = 1;
	return FZN_NODE_JOURNAL_OK;
}

size_t fzn_node_journal_flush(fzn_node_journal_t *nj, size_t *held, size_t *bytes)
{
	size_t done = 0;

	if (nj && nj->has_file && (nj->held.rows || nj->held.stuck))
		done = fzn_record_held_flush(&nj->held);
	if (held)
		*held = nj && nj->has_file ? nj->held.rows : 0u;
	if (bytes)
		*bytes = nj && nj->has_file ? nj->held.bytes : 0u;
	return done;
}
#endif

void fzn_node_journal_close(fzn_node_journal_t *nj)
{
#ifdef FZN_RECORD_STORE_FILE_ON
	if (nj && nj->has_file)
		fzn_record_store_file_close(&nj->file);
#else
	(void)nj;
#endif
}

/* `key`'s position on `stream`, or NULL when not followed. */
/* ---- each stream's base, sec 547 --------------------------------------------- */

/* A base row: the first sequence held, then the id of the record before it. */
#define BASE_ROW (8u + FZN_RECORD_ID_LEN)

static int base_row(const fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream,
                    uint8_t row[FZN_PUBKEY_LEN])
{
	static const char DOMAIN[] = "fuzznet.journal.base";
	uint8_t in[sizeof(DOMAIN) - 1u + FZN_PUBKEY_LEN + 4u];
	size_t at = sizeof(DOMAIN) - 1u;

	memcpy(in, DOMAIN, at);
	memcpy(in + at, key, FZN_PUBKEY_LEN);
	fzn_put_be32(in + at + FZN_PUBKEY_LEN, stream);
	return nj->hash->hash(nj->hash->ctx, row, FZN_PUBKEY_LEN, in, sizeof(in));
}

/* `key`'s `stream`'s base and the id below it: 1 and all zero when none is
 * kept, as a stream never cut starts. A row of another shape, or naming a
 * base of 1 or less, is none -- nothing below 1 can have been cut. */
static uint64_t base_get(const fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN],
                         uint32_t stream, uint8_t below[FZN_RECORD_ID_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN], bytes[BASE_ROW];
	size_t len = 0;
	uint64_t base;

	memset(below, 0, FZN_RECORD_ID_LEN);
	if (!nj->keep || !nj->keep->load || !base_row(nj, key, stream, row)
	    || !nj->keep->load(nj->keep->ctx, FZN_PERSIST_JOURNAL_BASE, row, bytes, sizeof(bytes),
	                       &len)
	    || len != BASE_ROW || (base = fzn_get_be64(bytes)) <= 1u)
		return 1u;
	memcpy(below, bytes + 8u, FZN_RECORD_ID_LEN);
	return base;
}

uint64_t fzn_node_journal_base(const fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN],
                               uint32_t stream)
{
	uint8_t below[FZN_RECORD_ID_LEN];

	if (!nj || !key)
		return 1u;
	return base_get(nj, key, stream, below);
}

/* BY THE JOURNAL'S INDEX, sec 2075, where a scan of every entry made a cut of
 * every stream square in the streams held. */
static fzn_journal_entry_t *entry_of(const fzn_node_journal_t *nj,
                                     const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream)
{
	return fzn_journal_entry(&nj->journal, key, stream);
}

fzn_node_journal_err_t fzn_node_journal_follow(fzn_node_journal_t *nj,
                                               const uint8_t key[FZN_PUBKEY_LEN],
                                               size_t *replayed)
{
	return fzn_node_journal_follow_stream(nj, key, FZN_NODE_JOURNAL_STREAM, replayed);
}

fzn_node_journal_err_t fzn_node_journal_follow_stream(fzn_node_journal_t *nj,
                                                      const uint8_t key[FZN_PUBKEY_LEN],
                                                      uint32_t stream, size_t *replayed)
{
	uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN], below[FZN_RECORD_ID_LEN];
	fzn_journal_entry_t *e;
	fzn_journal_err_t jerr;
	uint64_t seq, base;
	size_t n = 0;

	if (replayed)
		*replayed = 0;
	if (!nj || !key)
		return FZN_NODE_JOURNAL_MALFORMED;
	if (entry_of(nj, key, stream))
		return FZN_NODE_JOURNAL_OK;
	base = base_get(nj, key, stream, below);
	jerr = fzn_journal_anchor(&nj->journal, key, stream, base - 1u);
	if (jerr == FZN_JOURNAL_ERR_FULL)
		return FZN_NODE_JOURNAL_FULL;
	if (jerr != FZN_JOURNAL_OK || !(e = entry_of(nj, key, stream)))
		return FZN_NODE_JOURNAL_MALFORMED;
	/* CUT BELOW ITS BASE, sec 547: the head is the record the cut let go
	 * last, so the first one held must name it, and what was cut was
	 * applied before it went. */
	if (base > 1u) {
		memcpy(e->head, below, sizeof(below));
		e->has_head = 1;
		if (fzn_journal_confirm(&nj->journal, key, stream, base - 1u) != FZN_JOURNAL_OK)
			return FZN_NODE_JOURNAL_MALFORMED;
	}
	/* WHAT THE STORE HOLDS, through the same checks a pull applies: a
	 * record edited on disk stops the stream there rather than being
	 * believed. */
	for (seq = base;; seq++) {
		fzn_record_t rec;
		fzn_record_store_err_t serr;

		serr = fzn_record_store_get(&nj->store, key, stream, seq, buf, sizeof(buf), &rec);
		if (serr == FZN_RECORD_STORE_ERR_ABSENT)
			break;
		if (serr != FZN_RECORD_STORE_OK || fzn_record_verify(rec, nj->sign) != FZN_RECORD_OK
		    || !nj->hash->hash(nj->hash->ctx, id, sizeof(id), rec.base, rec.len)
		    || fzn_journal_admit_chained(&nj->journal, key, stream, seq, fzn_record_prev(rec),
		                                 id) != FZN_JOURNAL_OK)
			break;
		n++;
	}
	if (replayed)
		*replayed = n;
	return FZN_NODE_JOURNAL_OK;
}

fzn_node_journal_err_t fzn_node_journal_append(fzn_node_journal_t *nj,
                                               const uint8_t issuer[FZN_PUBKEY_LEN],
                                               const fzn_sign_ops_t *sign, uint32_t kind,
                                               const uint8_t subject[FZN_SUBJECT_LEN],
                                               const uint8_t *body, size_t body_len,
                                               uint64_t now, uint8_t id_out[FZN_RECORD_ID_LEN])
{
	return fzn_node_journal_append_on(nj, issuer, FZN_NODE_JOURNAL_STREAM, sign, kind, subject,
	                                  body, body_len, now, id_out);
}

fzn_node_journal_err_t fzn_node_journal_append_on(fzn_node_journal_t *nj,
                                                  const uint8_t issuer[FZN_PUBKEY_LEN],
                                                  uint32_t stream, const fzn_sign_ops_t *sign,
                                                  uint32_t kind,
                                                  const uint8_t subject[FZN_SUBJECT_LEN],
                                                  const uint8_t *body, size_t body_len,
                                                  uint64_t now,
                                                  uint8_t id_out[FZN_RECORD_ID_LEN])
{
	uint8_t buf[FZN_RECORD_MAX_LEN];
	size_t len = 0;

	return fzn_node_journal_write(nj, issuer, stream, sign, kind, subject, body, body_len, now,
	                              buf, sizeof(buf), &len, id_out);
}

fzn_node_journal_err_t fzn_node_journal_write(fzn_node_journal_t *nj,
                                              const uint8_t issuer[FZN_PUBKEY_LEN],
                                              uint32_t stream, const fzn_sign_ops_t *sign,
                                              uint32_t kind,
                                              const uint8_t subject[FZN_SUBJECT_LEN],
                                              const uint8_t *body, size_t body_len, uint64_t now,
                                              uint8_t *buf, size_t cap, size_t *out_len,
                                              uint8_t id_out[FZN_RECORD_ID_LEN])
{
	uint8_t id[FZN_RECORD_ID_LEN];
	const fzn_journal_entry_t *e;
	fzn_node_journal_err_t err;
	fzn_record_t rec;
	uint64_t seq;
	size_t len = 0;

	if (!nj || !issuer || !sign || !sign->sign || !subject || (body_len && !body) || !buf
	    || !out_len || cap < FZN_RECORD_MAX_LEN)
		return FZN_NODE_JOURNAL_MALFORMED;
	if (nj->catching_up || nj->leaving)
		return FZN_NODE_JOURNAL_WAITING;
	err = fzn_node_journal_follow_stream(nj, issuer, stream, NULL);
	if (err != FZN_NODE_JOURNAL_OK)
		return err;
	e = entry_of(nj, issuer, stream);
	/* THE HEAD MUST BE KNOWN to be named: a stream this node writes is
	 * followed from the beginning, so it always is. */
	if (!e || !e->has_head)
		return FZN_NODE_JOURNAL_REFUSED;
	seq = e->received + 1u;
	if (fzn_record_sign(issuer, subject, stream, kind, seq, seq == 1u ? NULL : e->head, now,
	                    body, body_len, sign, buf, cap, &len) != FZN_RECORD_OK
	    || fzn_record_open(buf, len, &rec) != FZN_RECORD_OK
	    || !nj->hash->hash(nj->hash->ctx, id, sizeof(id), buf, len))
		return FZN_NODE_JOURNAL_REFUSED;
	/* KEPT, THEN ADMITTED, sec 523: admitted first, a store that refused
	 * the record left the chain naming a head nothing holds, and every
	 * write after it chained to a record no follower could fetch. The
	 * stream's own next record, at the head's sequence plus one and naming
	 * the head, is one the chain takes. */
	if (fzn_record_store_put(&nj->store, rec) != FZN_RECORD_STORE_OK)
		return FZN_NODE_JOURNAL_STORE;
	if (fzn_journal_admit_chained(&nj->journal, issuer, stream, seq, fzn_record_prev(rec), id)
	    != FZN_JOURNAL_OK)
		return FZN_NODE_JOURNAL_REFUSED;
	*out_len = len;
	if (id_out)
		memcpy(id_out, id, sizeof(id));
	return FZN_NODE_JOURNAL_OK;
}

fzn_node_journal_err_t fzn_node_journal_append_object(fzn_node_journal_t *nj,
                                                      const uint8_t issuer[FZN_PUBKEY_LEN],
                                                      const fzn_sign_ops_t *sign,
                                                      const uint8_t *object, size_t len,
                                                      uint64_t now,
                                                      uint8_t id[FZN_RECORD_ID_LEN])
{
	uint8_t subject[FZN_SUBJECT_LEN];

	if (!nj || !object || len < 2u || len > FZN_RECORD_BODY_MAX
	    || !FZN_OBJECT_IS_LIBRARY(object[1])
	    || !nj->hash->hash(nj->hash->ctx, subject, sizeof(subject), object, len))
		return FZN_NODE_JOURNAL_MALFORMED;
	return fzn_node_journal_append(nj, issuer, sign, object[1], subject, object, len, now, id);
}

fzn_node_journal_err_t fzn_node_journal_append_extension(fzn_node_journal_t *nj,
                                                         const uint8_t issuer[FZN_PUBKEY_LEN],
                                                         const fzn_sign_ops_t *sign,
                                                         const uint8_t *object, size_t len,
                                                         uint64_t now,
                                                         uint8_t id[FZN_RECORD_ID_LEN])
{
	uint8_t subject[FZN_SUBJECT_LEN];

	if (!nj || !object || len < 2u || len > FZN_RECORD_BODY_MAX
	    || object[0] != (uint8_t)FZN_SIGNED_VERSION || object[1] == 0u
	    || FZN_OBJECT_IS_LIBRARY(object[1])
	    || !nj->hash->hash(nj->hash->ctx, subject, sizeof(subject), object, len))
		return FZN_NODE_JOURNAL_MALFORMED;
	return fzn_node_journal_append(nj, issuer, sign, object[1], subject, object, len, now, id);
}

/* ---- the act log, sec 506 --------------------------------------------- */

static fzn_journal_entry_t *estate_entry(const fzn_node_journal_t *nj,
                                          const uint8_t key[FZN_PUBKEY_LEN])
{
	return entry_of(nj, key, FZN_NODE_JOURNAL_STREAM);
}

uint64_t fzn_node_journal_received(const fzn_node_journal_t *nj,
                                   const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream)
{
	const fzn_journal_entry_t *e;

	if (!nj || !key)
		return 0;
	e = entry_of(nj, key, stream);
	return e ? e->received : 0u;
}

int fzn_node_journal_forked(const fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN])
{
	const fzn_journal_entry_t *e;

	if (!nj || !key)
		return 0;
	e = estate_entry(nj, key);
	return e && e->forked;
}

int fzn_node_journal_head(const fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN],
                          uint8_t id[FZN_RECORD_ID_LEN])
{
	const fzn_journal_entry_t *e;

	if (!nj || !key || !id)
		return 0;
	e = estate_entry(nj, key);
	if (!e || e->forked || !e->has_head || e->received == 0u)
		return 0;
	memcpy(id, e->head, FZN_RECORD_ID_LEN);
	return 1;
}

int fzn_node_journal_head_record(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN], uint8_t *out,
                                 size_t cap, size_t *len)
{
	uint8_t got[FZN_RECORD_ID_LEN];
	const fzn_journal_entry_t *e;
	fzn_record_t rec;

	if (!nj || !key || !out || !len)
		return 0;
	e = estate_entry(nj, key);
	if (!e || !e->has_head || e->received == 0u
	    || fzn_record_store_get(&nj->store, key, FZN_NODE_JOURNAL_STREAM, e->received, out, cap, &rec)
	               != FZN_RECORD_STORE_OK
	    || !nj->hash->hash(nj->hash->ctx, got, sizeof(got), rec.base, rec.len)
	    || memcmp(got, e->head, sizeof(got)) != 0)
		return 0;
	*len = rec.len;
	return 1;
}

/* ---- the spine, sec 546 ---------------------------------------------------- */

/* An entry: the record's id, its predecessor's, and its subject. */
#define SPINE_ENTRY FZN_NODE_JOURNAL_SPINE_ENTRY
#define SPINE_CHUNK 16u
#define SPINE_ROW (SPINE_ENTRY * SPINE_CHUNK)

static int spine_row(const fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN],
                     uint64_t chunk, uint8_t row[FZN_PUBKEY_LEN])
{
	static const char DOMAIN[] = "fuzznet.journal.spine";
	uint8_t in[sizeof(DOMAIN) - 1u + FZN_PUBKEY_LEN + 8u];
	size_t at = sizeof(DOMAIN) - 1u;

	memcpy(in, DOMAIN, at);
	memcpy(in + at, key, FZN_PUBKEY_LEN);
	fzn_put_be64(in + at + FZN_PUBKEY_LEN, chunk);
	return nj->hash->hash(nj->hash->ctx, row, FZN_PUBKEY_LEN, in, sizeof(in));
}

/* Entry `seq` of `key`'s spine into `entry` (SPINE_ENTRY bytes): 0 when none
 * is kept -- an all-zero id is none. */
static int spine_get(const fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN], uint64_t seq,
                     uint8_t entry[SPINE_ENTRY])
{
	static const uint8_t NONE[FZN_RECORD_ID_LEN];
	uint8_t row[FZN_PUBKEY_LEN], bytes[SPINE_ROW];
	size_t len = 0, k = (size_t)((seq - 1u) % SPINE_CHUNK);

	if (!nj->keep || !nj->keep->load || seq == 0u || !spine_row(nj, key, (seq - 1u) / SPINE_CHUNK, row)
	    || !nj->keep->load(nj->keep->ctx, FZN_PERSIST_JOURNAL_SPINE, row, bytes, sizeof(bytes),
	                        &len)
	    || len != SPINE_ROW)
		return 0;
	memcpy(entry, bytes + (k * SPINE_ENTRY), SPINE_ENTRY);
	return memcmp(entry, NONE, FZN_RECORD_ID_LEN) != 0;
}

/* Put `entry` (SPINE_ENTRY bytes) as `key`'s spine entry `seq`. */
static fzn_node_journal_err_t spine_put(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN],
                                        uint64_t seq, const uint8_t entry[SPINE_ENTRY])
{
	uint8_t row[FZN_PUBKEY_LEN], bytes[SPINE_ROW];
	size_t len = 0;

	if (!spine_row(nj, key, (seq - 1u) / SPINE_CHUNK, row))
		return FZN_NODE_JOURNAL_STORE;
	if (!nj->keep->load(nj->keep->ctx, FZN_PERSIST_JOURNAL_SPINE, row, bytes, sizeof(bytes), &len)
	    || len != SPINE_ROW)
		memset(bytes, 0, sizeof(bytes));
	memcpy(bytes + ((size_t)((seq - 1u) % SPINE_CHUNK) * SPINE_ENTRY), entry, SPINE_ENTRY);
	return nj->keep->save(nj->keep->ctx, FZN_PERSIST_JOURNAL_SPINE, row, bytes, sizeof(bytes))
	               ? FZN_NODE_JOURNAL_OK
	               : FZN_NODE_JOURNAL_STORE;
}

/* `key`'s estate record `seq` as a spine entry, from the record held. */
static int entry_of_record(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN], uint64_t seq,
                           uint8_t entry[SPINE_ENTRY])
{
	static uint8_t buf[FZN_RECORD_MAX_LEN];
	fzn_record_t rec;

	if (fzn_record_store_get(&nj->store, key, FZN_NODE_JOURNAL_STREAM, seq, buf, sizeof(buf), &rec)
	            != FZN_RECORD_STORE_OK
	    || !nj->hash->hash(nj->hash->ctx, entry, FZN_RECORD_ID_LEN, rec.base, rec.len))
		return 0;
	memcpy(entry + FZN_RECORD_ID_LEN, fzn_record_prev(rec), FZN_RECORD_ID_LEN);
	memcpy(entry + (2u * FZN_RECORD_ID_LEN), fzn_record_subject(rec), FZN_SUBJECT_LEN);
	return 1;
}

fzn_node_journal_err_t fzn_node_journal_spine_keep(fzn_node_journal_t *nj,
                                                   const uint8_t key[FZN_PUBKEY_LEN],
                                                   uint64_t seq)
{
	uint8_t entry[SPINE_ENTRY];

	if (!nj || !key || seq == 0u || !nj->keep || !nj->keep->load || !nj->keep->save)
		return FZN_NODE_JOURNAL_MALFORMED;
	if (!entry_of_record(nj, key, seq, entry))
		return FZN_NODE_JOURNAL_STORE;
	return spine_put(nj, key, seq, entry);
}

int fzn_node_journal_spine_entry(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN],
                                 uint64_t seq, uint8_t entry[FZN_NODE_JOURNAL_SPINE_ENTRY])
{
	if (!nj || !key || !entry || seq == 0u)
		return 0;
	return entry_of_record(nj, key, seq, entry) || spine_get(nj, key, seq, entry);
}

/* Write `key`'s `stream`'s base row: `base`, and the id below it. */
static fzn_node_journal_err_t base_write(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN],
                                         uint32_t stream, uint64_t base,
                                         const uint8_t below[FZN_RECORD_ID_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN], bytes[BASE_ROW];

	if (!base_row(nj, key, stream, row))
		return FZN_NODE_JOURNAL_STORE;
	fzn_put_be64(bytes, base);
	memcpy(bytes + 8u, below, FZN_RECORD_ID_LEN);
	return nj->keep->save(nj->keep->ctx, FZN_PERSIST_JOURNAL_BASE, row, bytes, sizeof(bytes))
	               ? FZN_NODE_JOURNAL_OK
	               : FZN_NODE_JOURNAL_STORE;
}

fzn_node_journal_err_t fzn_node_journal_base_set(fzn_node_journal_t *nj,
                                                 const uint8_t key[FZN_PUBKEY_LEN],
                                                 uint32_t stream, uint64_t base)
{
	static uint8_t buf[FZN_RECORD_MAX_LEN];
	uint8_t below[FZN_RECORD_ID_LEN];
	const fzn_journal_entry_t *e;
	fzn_record_t rec;

	if (!nj || !key || !nj->keep || !nj->keep->load || !nj->keep->save
	    || !(e = entry_of(nj, key, stream)) || base <= base_get(nj, key, stream, below)
	    || base - 1u > e->received)
		return FZN_NODE_JOURNAL_MALFORMED;
	if (fzn_record_store_get(&nj->store, key, stream, base - 1u, buf, sizeof(buf), &rec)
	            != FZN_RECORD_STORE_OK
	    || !nj->hash->hash(nj->hash->ctx, below, sizeof(below), rec.base, rec.len))
		return FZN_NODE_JOURNAL_STORE;
	return base_write(nj, key, stream, base, below);
}

uint64_t fzn_node_journal_base_below(const fzn_node_journal_t *nj,
                                     const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream,
                                     uint8_t below[FZN_RECORD_ID_LEN])
{
	if (!nj || !key || !below)
		return 1u;
	return base_get(nj, key, stream, below);
}

fzn_node_journal_err_t fzn_node_journal_rebase(fzn_node_journal_t *nj,
                                               const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream,
                                               uint64_t base, const uint8_t below[FZN_RECORD_ID_LEN],
                                               const uint8_t (*entries)[FZN_NODE_JOURNAL_SPINE_ENTRY],
                                               size_t n_entries)
{
	uint8_t own_below[FZN_RECORD_ID_LEN];
	fzn_journal_entry_t *e;
	fzn_node_journal_err_t err;
	uint64_t own_base, held, seq;
	size_t i;

	if (!nj || !key || !below || !nj->keep || !nj->keep->load || !nj->keep->save
	    || !(e = entry_of(nj, key, stream)) || e->forked || base < 2u)
		return FZN_NODE_JOURNAL_MALFORMED;
	held = e->received;
	if (base - 1u <= held)
		return FZN_NODE_JOURNAL_OK;
	/* THE ESTATE STREAM BRIDGES THE GAP IN ITS SPINE, an entry for every
	 * sequence it never held, chained from the id the peer's next record
	 * names down to the head this journal admitted: checked at both ends,
	 * and only the subjects between taken on the peer's word. Another
	 * stream needs none. */
	if (stream == FZN_NODE_JOURNAL_STREAM) {
		if (!entries || n_entries != base - 1u - held
		    || memcmp(entries[n_entries - 1u], below, FZN_RECORD_ID_LEN) != 0)
			return FZN_NODE_JOURNAL_REFUSED;
		for (i = 1; i < n_entries; i++)
			if (memcmp(entries[i] + FZN_RECORD_ID_LEN, entries[i - 1u], FZN_RECORD_ID_LEN) != 0)
				return FZN_NODE_JOURNAL_REFUSED;
		if (e->has_head && memcmp(entries[0] + FZN_RECORD_ID_LEN, e->head, FZN_RECORD_ID_LEN) != 0)
			return FZN_NODE_JOURNAL_REFUSED;
	} else if (n_entries) {
		return FZN_NODE_JOURNAL_REFUSED;
	}
	/* WHAT THIS JOURNAL HELD GOES BELOW THE NEW BASE, as a cut takes it:
	 * the spine first, then the peer's bridge, then the base, then the
	 * records let go. */
	own_base = base_get(nj, key, stream, own_below);
	if (stream == FZN_NODE_JOURNAL_STREAM) {
		for (seq = own_base; seq <= held; seq++)
			if ((err = fzn_node_journal_spine_keep(nj, key, seq)) != FZN_NODE_JOURNAL_OK)
				return err;
		for (i = 0; i < n_entries; i++)
			if ((err = spine_put(nj, key, held + 1u + i, entries[i])) != FZN_NODE_JOURNAL_OK)
				return err;
	}
	if ((err = base_write(nj, key, stream, base, below)) != FZN_NODE_JOURNAL_OK)
		return err;
	if (own_base <= held && nj->store.ops->cut
	    && fzn_record_store_cut(&nj->store, key, stream, own_base, held + 1u)
	               != FZN_RECORD_STORE_OK)
		return FZN_NODE_JOURNAL_STORE;
	/* AND THE JOURNAL MOVED UP, the head the id below the base, what lies
	 * under it applied -- reconciliation brought its state. */
	if (fzn_journal_anchor(&nj->journal, key, stream, base - 1u) != FZN_JOURNAL_OK)
		return FZN_NODE_JOURNAL_MALFORMED;
	memcpy(e->head, below, FZN_RECORD_ID_LEN);
	e->has_head = 1;
	if (fzn_journal_confirm(&nj->journal, key, stream, base - 1u) != FZN_JOURNAL_OK)
		return FZN_NODE_JOURNAL_MALFORMED;
	return FZN_NODE_JOURNAL_OK;
}

uint64_t fzn_node_journal_cut_point(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN],
                                    uint32_t stream, uint64_t limit, uint64_t older_than_ms)
{
	static uint8_t buf[FZN_RECORD_MAX_LEN];
	uint8_t below[FZN_RECORD_ID_LEN];
	const fzn_journal_entry_t *e;
	uint64_t seq;

	if (!nj || !key)
		return 1u;
	seq = base_get(nj, key, stream, below);
	if (!(e = entry_of(nj, key, stream)))
		return seq;
	for (; seq <= limit && seq <= e->received; seq++) {
		fzn_record_t rec;

		if (fzn_record_store_get(&nj->store, key, stream, seq, buf, sizeof(buf), &rec)
		            != FZN_RECORD_STORE_OK
		    || fzn_record_issued_ms(rec) >= older_than_ms)
			break;
	}
	return seq;
}

fzn_node_journal_err_t fzn_node_journal_cut(fzn_node_journal_t *nj,
                                            const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream,
                                            uint64_t below, size_t *cut)
{
	uint8_t id[FZN_RECORD_ID_LEN];
	const fzn_journal_entry_t *e;
	fzn_node_journal_err_t err;
	uint64_t base, seq;

	if (cut)
		*cut = 0;
	if (!nj || !key || !nj->keep || !(e = entry_of(nj, key, stream)) || below - 1u > e->received)
		return FZN_NODE_JOURNAL_MALFORMED;
	base = base_get(nj, key, stream, id);
	if (below <= base)
		return FZN_NODE_JOURNAL_OK;
	if (!nj->store.ops->cut)
		return FZN_NODE_JOURNAL_STORE;
	/* THE SPINE FIRST: an estate act's standing outlives its record. */
	if (stream == FZN_NODE_JOURNAL_STREAM)
		for (seq = base; seq < below; seq++)
			if ((err = fzn_node_journal_spine_keep(nj, key, seq)) != FZN_NODE_JOURNAL_OK)
				return err;
	/* THEN THE BASE, so no reader starts in the hole about to open. */
	if ((err = fzn_node_journal_base_set(nj, key, stream, below)) != FZN_NODE_JOURNAL_OK)
		return err;
	if (fzn_record_store_cut(&nj->store, key, stream, base, below) != FZN_RECORD_STORE_OK)
		return FZN_NODE_JOURNAL_STORE;
	if (cut)
		*cut = (size_t)(below - base);
	return FZN_NODE_JOURNAL_OK;
}

int fzn_node_journal_id_at(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq,
                           uint8_t id[FZN_RECORD_ID_LEN])
{
	uint8_t buf[FZN_RECORD_MAX_LEN];
	const fzn_journal_entry_t *e;
	fzn_record_t rec;
	uint64_t base;

	if (!nj || !key || !id || !(e = entry_of(nj, key, stream)) || seq > e->received)
		return 0;
	base = base_get(nj, key, stream, id);
	if (seq < base)
		return seq + 1u == base;
	return fzn_record_store_get(&nj->store, key, stream, seq, buf, sizeof(buf), &rec) == FZN_RECORD_STORE_OK
	       && nj->hash->hash(nj->hash->ctx, id, FZN_RECORD_ID_LEN, rec.base, rec.len);
}

fzn_node_journal_err_t fzn_node_journal_take_back(fzn_node_journal_t *nj,
                                                  const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream,
                                                  uint64_t after)
{
	uint8_t head[FZN_RECORD_ID_LEN];
	fzn_journal_entry_t *e;
	uint64_t base;

	if (!nj || !key || !(e = entry_of(nj, key, stream)))
		return FZN_NODE_JOURNAL_MALFORMED;
	if (e->received <= after)
		return FZN_NODE_JOURNAL_OK;
	/* THE HEAD IT GOES BACK TO: the record there, or what the base says lay
	 * below it, all-zero for a stream from its beginning. */
	base = base_get(nj, key, stream, head);
	if (after + 1u < base)
		return FZN_NODE_JOURNAL_MALFORMED;
	if (after >= base && !fzn_node_journal_id_at(nj, key, stream, after, head))
		return FZN_NODE_JOURNAL_STORE;
	/* WHO KEEPS A PLACE IN IT writes that down first, or a stop between leaves that place
	 * past records that are gone, and as many of those that come passed over. */
	if (nj->taking_back && !nj->taking_back(nj->taking_back_ctx, key, stream, after))
		return FZN_NODE_JOURNAL_STORE;
	if (fzn_record_store_cut(&nj->store, key, stream, after + 1u, e->received + 1u) != FZN_RECORD_STORE_OK)
		return FZN_NODE_JOURNAL_STORE;
	e->received = after;
	if (e->applied > after)
		e->applied = after;
	memcpy(e->head, head, sizeof(head));
	e->has_head = 1;
	e->forked = 0;
	return FZN_NODE_JOURNAL_OK;
}

int fzn_node_journal_stands(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN],
                            const uint8_t cut[FZN_RECORD_ID_LEN],
                            const uint8_t act[FZN_SUBJECT_LEN])
{
	static uint8_t buf[FZN_RECORD_MAX_LEN];
	uint8_t want[FZN_RECORD_ID_LEN], got[FZN_RECORD_ID_LEN];
	const fzn_journal_entry_t *e;
	fzn_record_t rec;
	uint64_t seq;
	int below = 0;

	if (!nj || !key || !cut || !act)
		return 0;
	e = estate_entry(nj, key);
	if (!e || !e->has_head || e->received == 0u)
		return 0;
	/* DOWN FROM THE HEAD THIS JOURNAL ADMITTED, each record hashed against
	 * the id the one above it names -- the store is not trusted, as
	 * `fzn_record_store_stands` does not trust it -- until the cut, then on
	 * down looking for the act. */
	memcpy(want, e->head, sizeof(want));
	for (seq = e->received; seq >= 1u; seq--) {
		uint8_t entry[SPINE_ENTRY];
		const uint8_t *subject, *prev;
		fzn_record_store_err_t serr = fzn_record_store_get(&nj->store, key,
		                                                   FZN_NODE_JOURNAL_STREAM, seq, buf,
		                                                   sizeof(buf), &rec);

		if (serr == FZN_RECORD_STORE_OK) {
			if (!nj->hash->hash(nj->hash->ctx, got, sizeof(got), rec.base, rec.len))
				return 0;
			subject = fzn_record_subject(rec);
			prev = fzn_record_prev(rec);
		} else if (serr == FZN_RECORD_STORE_ERR_ABSENT && spine_get(nj, key, seq, entry)) {
			/* CUT, AND KEPT IN THE SPINE when it was held, its id the
			 * one the record above must name like any record's. */
			memcpy(got, entry, sizeof(got));
			prev = entry + FZN_RECORD_ID_LEN;
			subject = entry + (2u * FZN_RECORD_ID_LEN);
		} else {
			return 0;
		}
		if (memcmp(got, want, sizeof(got)) != 0)
			return 0;
		if (!below && memcmp(got, cut, sizeof(got)) == 0)
			below = 1;
		if (below && memcmp(subject, act, FZN_SUBJECT_LEN) == 0)
			return 1;
		memcpy(want, prev, sizeof(want));
	}
	return 0;
}

int fzn_node_journal_act_log(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN],
                             int (*fn)(void *ctx, int spine, const uint8_t *bytes, size_t len),
                             void *ctx)
{
	static uint8_t buf[FZN_RECORD_MAX_LEN];
	uint8_t want[FZN_RECORD_ID_LEN], got[FZN_RECORD_ID_LEN];
	const fzn_journal_entry_t *e;
	fzn_record_t rec;
	uint64_t seq;

	if (!nj || !key || !fn)
		return 0;
	e = estate_entry(nj, key);
	if (!e || !e->has_head || e->received == 0u)
		return 0;
	memcpy(want, e->head, sizeof(want));
	for (seq = e->received; seq >= 1u; seq--) {
		uint8_t entry[SPINE_ENTRY];
		fzn_record_store_err_t serr = fzn_record_store_get(&nj->store, key,
		                                                   FZN_NODE_JOURNAL_STREAM, seq, buf,
		                                                   sizeof(buf), &rec);
		int ok;

		if (serr == FZN_RECORD_STORE_OK) {
			if (!nj->hash->hash(nj->hash->ctx, got, sizeof(got), rec.base, rec.len)
			    || memcmp(got, want, sizeof(got)) != 0)
				return 1;
			memcpy(want, fzn_record_prev(rec), sizeof(want));
			ok = fn(ctx, 0, rec.base, rec.len);
		} else if (serr == FZN_RECORD_STORE_ERR_ABSENT && spine_get(nj, key, seq, entry)) {
			if (memcmp(entry, want, sizeof(want)) != 0)
				return 1;
			memcpy(want, entry + FZN_RECORD_ID_LEN, sizeof(want));
			ok = fn(ctx, 1, entry, sizeof(entry));
		} else {
			return 1;
		}
		if (!ok)
			return 1;
	}
	return 1;
}

static int acts_stands(void *ctx, const uint8_t key[FZN_PUBKEY_LEN],
                       const uint8_t cut[FZN_REVOCATION_ID_LEN],
                       const uint8_t act[FZN_REVOCATION_ID_LEN])
{
	return fzn_node_journal_stands((fzn_node_journal_t *)ctx, key, cut, act);
}

void fzn_node_journal_acts(fzn_node_journal_t *nj, fzn_act_log_ops_t *ops)
{
	if (!ops)
		return;
	ops->stands = acts_stands;
	ops->ctx = nj;
}

size_t fzn_node_journal_answer(fzn_node_journal_t *nj, const uint8_t *request,
                               size_t request_len, uint8_t *reply, size_t reply_cap)
{
	size_t n;

	if (!nj)
		return 0;
	/* A PUSH IS TAKEN HERE, where the signer and the hash are: the
	 * exchange's own answer reads and never admits. sec 512. */
	n = fzn_exchange_take_push(&nj->journal, &nj->store, nj->sign, nj->hash, request,
	                           request_len, reply, reply_cap);
	if (n)
		return n;
	return fzn_exchange_answer_hashed(&nj->journal, &nj->store, nj->hash, request, request_len,
	                                  reply, reply_cap);
}

fzn_exchange_err_t fzn_node_journal_push(fzn_node_journal_t *nj, fzn_exchange_ask_t ask,
                                         void *ask_ctx, uint8_t *reply, size_t reply_cap,
                                         fzn_exchange_push_tally_t *tally)
{
	if (!nj)
		return FZN_EXCHANGE_ERR_MALFORMED;
	return fzn_exchange_push(&nj->journal, &nj->store, ask, ask_ctx, reply, reply_cap, tally);
}

fzn_exchange_err_t fzn_node_journal_pull(fzn_node_journal_t *nj, fzn_exchange_ask_t ask,
                                         void *ask_ctx, uint8_t *reply, size_t reply_cap,
                                         fzn_exchange_tally_t *tally)
{
	if (!nj)
		return FZN_EXCHANGE_ERR_MALFORMED;
	return fzn_exchange_pull(&nj->journal, &nj->store, nj->sign, nj->hash,
	                         FZN_NODE_JOURNAL_WINDOW, ask, ask_ctx, reply, reply_cap, tally);
}
