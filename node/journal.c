/* See journal.h. */

#define _POSIX_C_SOURCE 200809L /* clock_gettime, nanosleep: persist/file_time.h */

#include "journal.h"
#include "journal_place.h"
#ifdef FZN_RECORD_STORE_FILE_ON
#include "../persist/file_time.h"
#endif

#include <stdlib.h>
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

static int offers(void *ctx, fzn_record_t rec);
static void lost_told(void *ctx, fzn_record_t rec);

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
	nj->journal.offers = offers;
	nj->journal.offers_ctx = nj;
	nj->journal.lost = lost_told;
	nj->journal.lost_ctx = nj;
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
#endif
	if (nj)
		fzn_journal_lost_free(&nj->lost);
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

/* ---- ids, where one may not be known, sec 2178 ------------------------------ */

static int is_own(const fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN])
{
	return nj->own && memcmp(nj->own, key, FZN_PUBKEY_LEN) == 0;
}

static void head_of(const fzn_journal_entry_t *e, uint8_t id[FZN_RECORD_ID_LEN])
{
	memcpy(id, e->has_head ? e->head : FZN_RECORD_ID_UNKNOWN, FZN_RECORD_ID_LEN);
}

static void head_is(fzn_journal_entry_t *e, const uint8_t id[FZN_RECORD_ID_LEN])
{
	e->has_head = !fzn_record_id_unknown(id);
	if (e->has_head)
		memcpy(e->head, id, FZN_RECORD_ID_LEN);
	else
		memset(e->head, 0, FZN_RECORD_ID_LEN);
}

/* Record `seq` out of the store, where it proves by itself: its id, as the next one names it,
 * into `id`. */
static int proved(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq,
                  uint8_t buf[FZN_RECORD_MAX_LEN], fzn_record_t *rec, uint8_t id[FZN_RECORD_ID_LEN])
{
	return fzn_record_store_get(&nj->store, key, stream, seq, buf, FZN_RECORD_MAX_LEN, rec) == FZN_RECORD_STORE_OK
	       && fzn_record_verify(*rec, nj->sign) == FZN_RECORD_OK && fzn_record_id(*rec, nj->hash, id);
}

/* ---- what is lost, sec 2178 ------------------------------------------------- */

/* THE LIST as it is now in its file, where it has one. */
static int lost_save(fzn_node_journal_t *nj)
{
	return !nj->lost.unsaved || !nj->lost_path || !nj->own || !nj->own_sign
	       || fzn_journal_lost_save(&nj->lost, nj->lost_path, nj->own, nj->own_sign, nj->hash);
}

int fzn_node_journal_lost_save(fzn_node_journal_t *nj) { return nj && lost_save(nj); }

/* A RECORD READ OR TAKEN IN that says one is lost: listed, if it is not. One put aside and
 * lost is its own writer's to look for. */
static void lost_note(fzn_node_journal_t *nj, fzn_record_t rec)
{
	const uint32_t kind = fzn_record_nothing(rec);
	fzn_journal_lost_t row;

	nj->bridge |= kind == FZN_RECORD_LOST && fzn_record_stream(rec) == FZN_NODE_JOURNAL_STREAM && is_own(nj, fzn_record_issuer(rec));
	if ((kind != FZN_RECORD_LOST && (kind != FZN_RECORD_GONE || !is_own(nj, fzn_record_issuer(rec))))
	    || fzn_journal_lost_of(&nj->lost, fzn_record_issuer(rec), fzn_record_stream(rec), fzn_record_seq(rec)))
		return;
	memset(&row, 0, sizeof(row));
	memcpy(row.key, fzn_record_issuer(rec), sizeof(row.key));
	row.stream = fzn_record_stream(rec);
	row.at = row.seq = fzn_record_seq(rec);
	memcpy(row.id, fzn_record_subject(rec), sizeof(row.id));
	memcpy(row.before, fzn_record_prev(rec), sizeof(row.before));
	row.when = fzn_record_issued_ms(rec);
	row.found = nj->now_s;
	if (kind == FZN_RECORD_GONE && !(row.gone = fzn_record_gone_read(rec, &row.seq, row.before)))
		return;
	(void)fzn_journal_lost_add(&nj->lost, &row);
}

static void lost_told(void *ctx, fzn_record_t rec) { lost_note((fzn_node_journal_t *)ctx, rec); }

void fzn_node_journal_lost_noted(fzn_node_journal_t *nj, fzn_record_t rec)
{
	if (nj)
		lost_note(nj, rec);
}

/* THIS HOST'S OWN `row` SAID IN ITS SLOT, and read back.
 *
 * NOT WHERE THE DISK ONLY FAILED TO READ, a cable out or no descriptor left: what stands there
 * may be whole. Where an earlier run had that too it is written, or nothing after it would
 * ever go to another device. */
static int nothing_put(fzn_node_journal_t *nj, const fzn_journal_lost_t *row)
{
	uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN];
	fzn_record_t rec;
	size_t len = 0;

#ifdef FZN_RECORD_STORE_FILE_ON
	if (nj->has_file && !row->old && !fzn_record_store_file_reads(&nj->file, nj->own, row->stream, row->at))
		return 0;
#endif
	return nj->own_sign
	       && fzn_record_sign_nothing(nj->own, row->stream, FZN_RECORD_LOST, row->at, row->id, row->before, row->when,
	                                  NULL, 0u, nj->own_sign, buf, sizeof(buf), &len)
	                  == FZN_RECORD_OK
	       && fzn_record_open(buf, len, &rec) == FZN_RECORD_OK && fzn_record_store_put(&nj->store, rec) == FZN_RECORD_STORE_OK
	       && proved(nj, nj->own, row->stream, row->at, buf, &rec, id) && fzn_record_nothing(rec) == FZN_RECORD_LOST;
}

/* EVERY RECORD OF THE STREAM ON THE DISK: none held in memory for it, and the file synced. */
static int durable(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream)
{
#ifdef FZN_RECORD_STORE_FILE_ON
	uint64_t inode, size, modified, changed;

	if (nj->has_file)
		return !nj->held.rows && fzn_record_store_file_stands(&nj->file, key, stream, 1, &inode, &size, &modified, &changed);
#else
	(void)key;
	(void)stream;
#endif
	return 1;
}

int fzn_node_journal_durable(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream)
{
	return nj && key && durable(nj, key, stream);
}

/* RECORDS OF THIS HOST'S OWN `stream` THAT CANNOT BE READ, from `at` to the next that can or to
 * `last`: each said to be lost in its own slot, which nothing else is ever written to. What
 * is known of them: `head`, the id of the one before; the one above names the last, or it is
 * `top`. How many, `head` then the last one's; 0 where nothing can be written.
 *
 * LISTED BEFORE A SLOT IS TOUCHED, the list synced and read back. Until it is, and while a
 * slot will not take it, the stream goes on all the same, and `fzn_node_journal_over`
 * tries again. */
static uint64_t own_lost(fzn_node_journal_t *nj, uint32_t stream, uint64_t at, uint64_t last,
                         const uint8_t top[FZN_RECORD_ID_LEN], uint8_t head[FZN_RECORD_ID_LEN])
{
	uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN], under[FZN_RECORD_ID_LEN];
	fzn_journal_lost_t row;
	fzn_record_t rec;
	uint64_t n = 1u, i;

	if (!nj->own_sign)
		return 0;
	memset(&row, 0, sizeof(row));
	memcpy(row.key, nj->own, sizeof(row.key));
	row.stream = stream;
	row.found = nj->now_s;
	while (at + n <= last && !proved(nj, nj->own, stream, at + n, buf, &rec, id))
		n++;
	/* AS OLD AS THE ONE ABOVE, which it cannot be older than, for the rules that cut. */
	if (at + n <= last) {
		const fzn_journal_lost_t *above = fzn_journal_lost_of(&nj->lost, nj->own, stream, at + n);

		row.when = fzn_record_issued_ms(rec);
		/* ONE THAT SAYS IT IS LOST knows no more of this one than the list does. */
		memcpy(id, fzn_record_nothing(rec) == FZN_RECORD_LOST && above ? above->before : fzn_record_prev(rec), sizeof(id));
	} else {
		row.when = at > 1u && proved(nj, nj->own, stream, at - 1u, buf, &rec, id) ? fzn_record_issued_ms(rec)
		                                                                          : nj->now_s * 1000u;
		memcpy(id, top, sizeof(id));
	}
	for (i = 0; i < n; i++) {
		const fzn_journal_lost_t *was = fzn_journal_lost_of(&nj->lost, nj->own, stream, at + i);

		row.at = row.seq = at + i;
		memcpy(row.id, i + 1u == n ? id : FZN_RECORD_ID_UNKNOWN, sizeof(row.id));
		memcpy(row.before, i ? under : head, sizeof(row.before));
		if (was && fzn_record_id_unknown(row.id))
			memcpy(row.id, was->id, sizeof(row.id));
		if (was && fzn_record_id_unknown(row.before))
			memcpy(row.before, was->before, sizeof(row.before));
		if (!fzn_journal_lost_add(&nj->lost, &row))
			return 0;
		memcpy(under, row.id, sizeof(under));
	}
	if (!lost_save(nj))
		nj->over = 1;
	else
		for (i = 0; i < n; i++)
			if (!nothing_put(nj, fzn_journal_lost_of(&nj->lost, nj->own, stream, at + i)))
				nj->over = 1;
	(void)durable(nj, nj->own, stream);
	memcpy(head, id, sizeof(id));
	nj->found_lost += n;
	nj->found_stream = stream;
	nj->found_at = at;
	nj->bridge |= stream == FZN_NODE_JOURNAL_STREAM;
	return n;
}

/* WHAT STANDS IN THE PLACE OF `row`'s record: 0 nothing, or that it is lost; 1 the record itself,
 * come again; -1 another. That is known by the row, or by what stands above, which names it:
 * a build that knows nothing of what is lost ends the stream there and writes on, under
 * numbers that were used. One that nothing tells of is taken for such. */
static int stands_there(fzn_node_journal_t *nj, const fzn_journal_lost_t *row)
{
	uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN], next[FZN_RECORD_ID_LEN];
	const fzn_journal_lost_t *at = row;
	uint64_t seq = row->at;
	fzn_record_t rec;

	if (row->gone || !proved(nj, row->key, row->stream, seq, buf, &rec, id) || fzn_record_nothing(rec))
		return 0;
	while (fzn_record_id_unknown(at->id)) {
		if (!proved(nj, row->key, row->stream, ++seq, buf, &rec, next) || memcmp(fzn_record_prev(rec), id, sizeof(id)) != 0)
			return -1;
		if (!(at = fzn_journal_lost_of(&nj->lost, row->key, row->stream, seq)))
			return 1;
		if (fzn_record_nothing(rec))
			return -1;
		memcpy(id, next, sizeof(id));
	}
	return memcmp(id, at->id, sizeof(id)) == 0 ? 1 : -1;
}

static int written_over(fzn_node_journal_t *nj, const fzn_journal_lost_t *row)
{
	return is_own(nj, row->key) && stands_there(nj, row) < 0;
}

/* WHETHER `row`'s SLOT SAYS IT as the list has it, and after what: the record below, or where an older build's is over
 * that one, what the list knows of it. Until that was found this one may have named the
 * older build's, and is then to be put again, the list first. */
static int nothing_said(fzn_node_journal_t *nj, fzn_journal_lost_t *row)
{
	const fzn_journal_lost_t *under = fzn_journal_lost_of(&nj->lost, row->key, row->stream, row->at - 1u);
	uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN], below[FZN_RECORD_ID_LEN];
	const uint8_t *is = NULL;
	fzn_record_t rec;

	if (under && !under->gone && !written_over(nj, under))
		is = fzn_record_id_unknown(under->id) ? NULL : under->id;
	else if (row->at > 1u && proved(nj, row->key, row->stream, row->at - 1u, buf, &rec, below))
		is = !under || under->gone ? below : memcmp(row->before, below, sizeof(below)) == 0 ? under->id : NULL;
	if (is && memcmp(row->before, is, sizeof(row->before)) != 0) {
		memcpy(row->before, is, sizeof(row->before));
		nj->lost.unsaved = 1;
	}
	return proved(nj, row->key, row->stream, row->at, buf, &rec, id)
	       && (fzn_record_nothing(rec) != FZN_RECORD_LOST
	           || (memcmp(row->before, fzn_record_prev(rec), sizeof(row->before)) == 0
	               && memcmp(row->id, fzn_record_subject(rec), sizeof(row->id)) == 0));
}

/* THE ROWS OF `key`'s `stream` whose record is there let go. */
static void lost_back(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream)
{
	size_t i = fzn_journal_lost_from(&nj->lost, key, stream, UINT64_MAX);

	/* FROM THE TOP, as one that is there is known by those above it. */
	while (i-- > 0u && nj->lost.rows[i].stream == stream && memcmp(nj->lost.rows[i].key, key, FZN_PUBKEY_LEN) == 0)
		if (stands_there(nj, &nj->lost.rows[i]) > 0)
			(void)fzn_journal_lost_drop(&nj->lost, key, stream, nj->lost.rows[i].at, nj->lost.rows[i].at + 1u);
}

/* RECORD `seq` OF THIS HOST'S OWN `stream` PROVES AND DOES NOT NAME THE ONE UNDER IT, `named` what
 * it names: those under it, down to the last one listed as lost, are what such a build wrote.
 * They are listed, for `fzn_node_journal_over`, and the stream is read on. */
static int own_apart(fzn_node_journal_t *nj, uint32_t stream, uint64_t seq, uint64_t when,
                     const uint8_t named[FZN_RECORD_ID_LEN])
{
	uint8_t below[FZN_RECORD_ID_LEN];
	const fzn_journal_lost_t *was_of;
	fzn_journal_lost_t row;
	uint64_t from = seq - 1u;
	size_t i = fzn_journal_lost_from(&nj->lost, nj->own, stream, seq);

	if (seq <= base_get(nj, nj->own, stream, below))
		return 0;
	/* ONE OF THOSE ITSELF, and what stood under it said to be lost already: it names its own
	 * kind, and nothing of ours. */
	was_of = fzn_journal_lost_of(&nj->lost, nj->own, stream, seq);
	if (was_of && written_over(nj, was_of)) {
		nj->over = 1;
		return 1;
	}
	while (i-- > 0u && is_own(nj, nj->lost.rows[i].key) && nj->lost.rows[i].stream == stream)
		if (written_over(nj, &nj->lost.rows[i])) {
			from = nj->lost.rows[i].at;
			break;
		}
	memset(&row, 0, sizeof(row));
	memcpy(row.key, nj->own, sizeof(row.key));
	row.stream = stream;
	row.found = nj->now_s;
	row.when = when;
	for (; from < seq; from++) {
		const fzn_journal_lost_t *was = fzn_journal_lost_of(&nj->lost, nj->own, stream, from);

		row.at = row.seq = from;
		memcpy(row.before, was ? was->before : FZN_RECORD_ID_UNKNOWN, sizeof(row.before));
		memcpy(row.id, from + 1u == seq ? named : was ? was->id : FZN_RECORD_ID_UNKNOWN, sizeof(row.id));
		if (!fzn_journal_lost_add(&nj->lost, &row))
			return 0;
	}
	(void)lost_save(nj);
	nj->over = 1;
	return 1;
}

/* A RECORD SAYING THE SAME, of the same time, at `*from` or above in the stream: 1 with `*from`
 * past it. What is to be written again is known by what it says, and never by how many
 * others came before it. */
static int said_from(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream, uint64_t *from,
                     fzn_record_t want)
{
	const uint64_t last = fzn_node_journal_received(nj, key, stream);
	uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN];
	fzn_record_t rec;
	uint64_t seq;

	for (seq = *from; seq <= last; seq++)
		if (fzn_record_store_get(&nj->store, key, stream, seq, buf, sizeof(buf), &rec) == FZN_RECORD_STORE_OK
		    && fzn_record_says_same(rec, want) && proved(nj, key, stream, seq, buf, &rec, id)) {
			*from = seq + 1u;
			return 1;
		}
	return 0;
}

/* THE RECORDS SAID TO BE LOST AROUND `at`, one after another: the first and the last of them, the
 * id of the last and of the one before the first, as far as this host knows them. 1, or 0
 * where the record at `at` is not one. */
static int run_of(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream, uint64_t at,
                  uint64_t *from, uint64_t *last, uint8_t before[FZN_RECORD_ID_LEN], uint8_t id[FZN_RECORD_ID_LEN])
{
	uint8_t buf[FZN_RECORD_MAX_LEN], own[FZN_RECORD_ID_LEN];
	fzn_record_t rec;

	if (!proved(nj, key, stream, at, buf, &rec, own) || fzn_record_nothing(rec) != FZN_RECORD_LOST)
		return 0;
	*from = *last = at;
	memcpy(before, fzn_record_prev(rec), FZN_RECORD_ID_LEN);
	memcpy(id, own, FZN_RECORD_ID_LEN);
	while (*from > 1u && proved(nj, key, stream, *from - 1u, buf, &rec, own)) {
		if (fzn_record_nothing(rec) != FZN_RECORD_LOST) {
			memcpy(before, own, FZN_RECORD_ID_LEN);
			break;
		}
		(*from)--;
		memcpy(before, fzn_record_prev(rec), FZN_RECORD_ID_LEN);
	}
	while (proved(nj, key, stream, *last + 1u, buf, &rec, own)) {
		if (fzn_record_nothing(rec) != FZN_RECORD_LOST) {
			if (!fzn_record_id_unknown(fzn_record_prev(rec)))
				memcpy(id, fzn_record_prev(rec), FZN_RECORD_ID_LEN);
			break;
		}
		(*last)++;
		memcpy(id, own, FZN_RECORD_ID_LEN);
	}
	return 1;
}

/* A BRIDGE OVER RECORD `at` that is lost, in a record from it to `top`: 1 with what it says. */
static int bridge_over(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream, uint64_t at,
                       uint64_t top, uint64_t *from, uint64_t *last, uint8_t before[FZN_RECORD_ID_LEN])
{
	uint8_t buf[FZN_RECORD_MAX_LEN];
	fzn_record_t rec;
	uint64_t seq;

	for (seq = at + 1u; seq <= top; seq++)
		if (fzn_record_store_get(&nj->store, key, stream, seq, buf, sizeof(buf), &rec) == FZN_RECORD_STORE_OK
		    && fzn_record_bridge_read(rec, from, last, before) && *from <= at && at <= *last)
			return 1;
	return 0;
}

static fzn_node_journal_err_t write_as(fzn_node_journal_t *nj, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream,
                                       const fzn_sign_ops_t *sign, uint32_t nothing, uint32_t kind,
                                       const uint8_t subject[FZN_SUBJECT_LEN], const uint8_t *body, size_t body_len,
                                       uint64_t now, uint8_t *buf, size_t cap, size_t *out_len,
                                       uint8_t id_out[FZN_RECORD_ID_LEN]);

/* ONE SAID at the end of this host's own stream, over the lost ones around `at`. */
static fzn_node_journal_err_t bridge_say(fzn_node_journal_t *nj, uint32_t stream, uint64_t at)
{
	uint8_t before[FZN_RECORD_ID_LEN], id[FZN_RECORD_ID_LEN], body[FZN_RECORD_BRIDGE_LEN], buf[FZN_RECORD_MAX_LEN];
	uint64_t from, last;
	size_t len;

	if (!nj->own_sign || !run_of(nj, nj->own, stream, at, &from, &last, before, id))
		return FZN_NODE_JOURNAL_REFUSED;
	fzn_record_bridge_write(from, last, before, body);
	return write_as(nj, nj->own, stream, nj->own_sign, FZN_RECORD_BRIDGE, 0u, id, body, sizeof(body), nj->now_s * 1000u,
	                buf, sizeof(buf), &len, NULL);
}

size_t fzn_node_journal_bridge(fzn_node_journal_t *nj)
{
	const uint64_t top = nj && nj->own ? fzn_node_journal_received(nj, nj->own, FZN_NODE_JOURNAL_STREAM) : 0u;
	uint8_t before[FZN_RECORD_ID_LEN], id[FZN_RECORD_ID_LEN];
	uint64_t from, last = 0;
	size_t i, n = 0;

	if (!nj || !nj->bridge || !nj->own || !nj->own_sign || nj->catching_up || nj->leaving)
		return 0;
	nj->bridge = 0;
	for (i = fzn_journal_lost_from(&nj->lost, nj->own, FZN_NODE_JOURNAL_STREAM, 0u);
	     i < nj->lost.n && is_own(nj, nj->lost.rows[i].key) && nj->lost.rows[i].stream == FZN_NODE_JOURNAL_STREAM; i++) {
		const uint64_t at = nj->lost.rows[i].at;

		if (at <= last || nj->lost.rows[i].gone || bridge_over(nj, nj->own, FZN_NODE_JOURNAL_STREAM, at, top, &from, &last, before))
			continue;
		if (!run_of(nj, nj->own, FZN_NODE_JOURNAL_STREAM, at, &from, &last, before, id))
			continue;
		if (bridge_say(nj, FZN_NODE_JOURNAL_STREAM, at) == FZN_NODE_JOURNAL_OK)
			n++;
		else
			nj->bridge = 1;
	}
	return n;
}

/* `fzn_node_journal_write`, or with `nothing` one of those that say so (`record/record.h`). */
static fzn_node_journal_err_t write_as(fzn_node_journal_t *nj, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream,
                                       const fzn_sign_ops_t *sign, uint32_t nothing, uint32_t kind,
                                       const uint8_t subject[FZN_SUBJECT_LEN], const uint8_t *body, size_t body_len,
                                       uint64_t now, uint8_t *buf, size_t cap, size_t *out_len,
                                       uint8_t id_out[FZN_RECORD_ID_LEN])
{
	uint8_t id[FZN_RECORD_ID_LEN], head[FZN_RECORD_ID_LEN];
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
	/* THE HEAD MUST BE KNOWN to be named, and under a record that is lost and was the last
	 * nobody knows it: a bridge stands between, which alone may name one not known. */
	if (e && !e->has_head && nothing != FZN_RECORD_BRIDGE && is_own(nj, issuer)) {
		if ((err = bridge_say(nj, stream, e->received)) != FZN_NODE_JOURNAL_OK)
			return err;
		e = entry_of(nj, issuer, stream);
	}
	if (!e || (!e->has_head && nothing != FZN_RECORD_BRIDGE))
		return FZN_NODE_JOURNAL_REFUSED;
	seq = e->received + 1u;
	head_of(e, head);
	if ((nothing ? fzn_record_sign_nothing(issuer, stream, nothing, seq, subject, head, now, body, body_len, sign, buf, cap,
	                                       &len)
	             : fzn_record_sign(issuer, subject, stream, kind, seq, seq == 1u ? NULL : head, now, body, body_len, sign,
	                               buf, cap, &len))
	            != FZN_RECORD_OK
	    || fzn_record_open(buf, len, &rec) != FZN_RECORD_OK || !fzn_record_id(rec, nj->hash, id))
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
	lost_note(nj, rec);
	*out_len = len;
	if (id_out)
		memcpy(id_out, id, sizeof(id));
	return FZN_NODE_JOURNAL_OK;
}

fzn_node_journal_err_t fzn_node_journal_say_again(fzn_node_journal_t *nj, uint32_t stream, uint64_t *from,
                                                  fzn_record_t rec, int *wrote)
{
	uint8_t made[FZN_RECORD_MAX_LEN];
	fzn_node_journal_err_t err;
	size_t len;

	if (wrote)
		*wrote = 0;
	if (!nj || !nj->own || !nj->own_sign || !from || !wrote)
		return FZN_NODE_JOURNAL_MALFORMED;
	if (said_from(nj, nj->own, stream, from, rec))
		return FZN_NODE_JOURNAL_OK;
	err = write_as(nj, nj->own, stream, nj->own_sign, fzn_record_nothing(rec), fzn_record_kind(rec),
	               fzn_record_subject(rec), fzn_record_body(rec), fzn_record_body_len(rec), fzn_record_issued_at(rec), made,
	               sizeof(made), &len, NULL);
	*wrote = err == FZN_NODE_JOURNAL_OK;
	if (*wrote)
		*from = fzn_node_journal_received(nj, nj->own, stream) + 1u;
	return err;
}

fzn_node_journal_err_t fzn_node_journal_say_gone(fzn_node_journal_t *nj, uint32_t stream, uint64_t *from,
                                                 const fzn_journal_lost_t *lost, int *wrote)
{
	uint8_t body[FZN_RECORD_GONE_LEN], buf[FZN_RECORD_MAX_LEN];
	fzn_record_t rec;
	size_t len = 0;

	if (!nj || !nj->own || !nj->own_sign || !lost)
		return FZN_NODE_JOURNAL_MALFORMED;
	fzn_record_gone_write(lost->seq, lost->before, body);
	if (fzn_record_sign_nothing(nj->own, stream, FZN_RECORD_GONE, 2u, lost->id, FZN_RECORD_ID_UNKNOWN, lost->when, body,
	                            sizeof(body), nj->own_sign, buf, sizeof(buf), &len)
	            != FZN_RECORD_OK
	    || fzn_record_open(buf, len, &rec) != FZN_RECORD_OK)
		return FZN_NODE_JOURNAL_REFUSED;
	return fzn_node_journal_say_again(nj, stream, from, rec, wrote);
}

int fzn_node_journal_say_lost(fzn_node_journal_t *nj, uint32_t stream, const uint8_t id[FZN_RECORD_ID_LEN])
{
	uint8_t head[FZN_RECORD_ID_LEN];
	fzn_journal_entry_t *e;

	if (!nj || !nj->own || !id || !(e = entry_of(nj, nj->own, stream)))
		return 0;
	head_of(e, head);
	if (own_lost(nj, stream, e->received + 1u, e->received + 1u, id, head) != 1u)
		return 0;
	e->received++;
	head_is(e, head);
	return 1;
}

int fzn_node_journal_found_lost(fzn_node_journal_t *nj, uint32_t stream, uint64_t seq)
{
	uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN], head[FZN_RECORD_ID_LEN];
	const fzn_journal_entry_t *e;
	fzn_record_t rec;

	if (!nj || !nj->own || !(e = entry_of(nj, nj->own, stream)) || seq == 0u || seq > e->received)
		return 0;
	if (proved(nj, nj->own, stream, seq, buf, &rec, id))
		return 1;
	if (seq == 1u)
		memset(head, 0, sizeof(head));
	else if (!fzn_node_journal_id_at(nj, nj->own, stream, seq - 1u, head))
		memcpy(head, FZN_RECORD_ID_UNKNOWN, sizeof(head));
	head_of(e, id);
	return own_lost(nj, stream, seq, e->received, id, head) && proved(nj, nj->own, stream, seq, buf, &rec, id);
}

/* ---- where a stream stood, sec 2178 ---------------------------------------- */

/* Whether `seq` of `p`'s stream has yet to be read again. */
static int not_yet_read(const fzn_journal_place_t *p, uint64_t seq)
{
	return p && p->checking && seq >= p->at && seq <= p->seq;
}

/* Whether record `seq` is to be proved before it goes by: not read this run. */
static int doubtful(const fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq)
{
	return not_yet_read(fzn_journal_place_of(nj->places, key, stream), seq);
}

static int offers(void *ctx, fzn_record_t rec)
{
	fzn_node_journal_t *nj = (fzn_node_journal_t *)ctx;
	const fzn_journal_lost_t *row = fzn_journal_lost_of(&nj->lost, fzn_record_issuer(rec), fzn_record_stream(rec),
	                                                    fzn_record_seq(rec));

	/* NOT ONE THAT STANDS WHERE ANOTHER'S PLACE IS, as others hold that one. */
	if (row && !row->gone && written_over(nj, row))
		return 0;
	return !doubtful(nj, fzn_record_issuer(rec), fzn_record_stream(rec), fzn_record_seq(rec))
	       || fzn_record_verify(rec, nj->sign) == FZN_RECORD_OK;
}

fzn_record_store_err_t fzn_node_journal_read(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN],
                                             uint32_t stream, uint64_t seq, uint8_t *buf, size_t cap,
                                             fzn_record_t *rec)
{
	fzn_record_store_err_t err;

	if (!nj)
		return FZN_RECORD_STORE_ERR_MALFORMED;
	err = fzn_record_store_get(&nj->store, key, stream, seq, buf, cap, rec);
	if (err == FZN_RECORD_STORE_OK && doubtful(nj, key, stream, seq)
	    && fzn_record_verify(*rec, nj->sign) != FZN_RECORD_OK)
		return FZN_RECORD_STORE_ERR_SHAPE;
	return err;
}

int fzn_node_journal_again(const fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream)
{
	const fzn_journal_place_t *p = nj ? fzn_journal_place_of(nj->places, key, stream) : NULL;

	return p && p->checking;
}

#ifdef FZN_RECORD_STORE_FILE_ON
/* The file as it is, or all zero and 0 for one whose time says nothing of it. */
static int file_state(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream, int synced,
                      fzn_journal_file_state_t *out)
{
	memset(out, 0, sizeof(*out));
	return nj->has_file
	       && fzn_record_store_file_stands(&nj->file, key, stream, synced, &out->inode, &out->size,
	                                       &out->modified, &out->changed);
}

/* AS IT IS ABOUT TO BE READ, once the clock has ticked past it, which it has but for a file
 * written a moment ago: not known where a change could still leave its time alone. NOT FOR AN EMPTY
 * ONE, which vouches for nothing: each stream's is made as it is first followed, and a tick waited
 * for at each held the first start of a host with 300 devices for half a minute. */
static void file_as_read(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream,
                         fzn_journal_file_state_t *out)
{
	if (!file_state(nj, key, stream, 0, out) || !out->size || !fzn_file_time_wait(out->changed)
	    || !file_state(nj, key, stream, 0, out))
		memset(out, 0, sizeof(*out));
}
#endif

/* WHERE THE STREAM IS TAKEN FROM: the sequence `e` was moved up to by its place, or
 * `base` less one with `e` as it was. `below` is the id under the base.
 *
 * NOT WHILE A RECORD MAY BE REFUSED (`fzn_journal_t.refuse`), as a mending does: each
 * is then to be asked about. */
static uint64_t place_taken(fzn_node_journal_t *nj, fzn_journal_entry_t *e, uint64_t base,
                            const uint8_t below[FZN_RECORD_ID_LEN])
{
#ifdef FZN_RECORD_STORE_FILE_ON
	fzn_journal_place_t *p = fzn_journal_place_of(nj->places, e->issuer, e->stream);
	uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN];
	fzn_journal_file_state_t now;
	fzn_record_t rec;
	int same;

	if (!p || !p->seq)
		return base - 1u;
	/* THE STORE'S OWN LAST RECORD OF THEN, by its id: what it chains to is every
	 * record under it. A base put back to an earlier one speaks of records that
	 * were cut. */
	if (nj->journal.refuse || base < p->base || base > p->seq
	    || fzn_record_store_get(&nj->store, e->issuer, e->stream, p->seq, buf, sizeof(buf), &rec)
	               != FZN_RECORD_STORE_OK
	    || fzn_record_verify(rec, nj->sign) != FZN_RECORD_OK
	    || !fzn_record_id(rec, nj->hash, id)
	    || memcmp(id, p->id, sizeof(id)) != 0) {
		p->seq = 0;
		return base - 1u;
	}
	same = fzn_journal_file_state_known(&p->file) && file_state(nj, e->issuer, e->stream, 0, &now)
	       && fzn_journal_file_state_same(&now, &p->file);
	if (!same && (!nj->steps_stream || e->stream != nj->steps_stream)) {
		p->seq = 0;
		return base - 1u;
	}
	if (!same) {
		file_as_read(nj, e->issuer, e->stream, &p->file);
		p->checking = 1;
		nj->again++;
		p->at = base;
		memcpy(p->before, below, sizeof(p->before));
	}
	nj->stood++;
	e->received = p->seq;
	memcpy(e->head, id, sizeof(id));
	e->has_head = 1;
	return p->seq;
#else
	(void)nj;
	(void)e;
	(void)below;
	return base - 1u;
#endif
}

/* `p`'S NEXT RECORD read again and proved: 1, or 0. */
static int again_one(fzn_node_journal_t *nj, fzn_journal_place_t *p)
{
	uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN];
	fzn_record_t rec;

	if (fzn_record_store_get(&nj->store, p->key, p->stream, p->at, buf, sizeof(buf), &rec) != FZN_RECORD_STORE_OK
	    || fzn_record_verify(rec, nj->sign) != FZN_RECORD_OK
	    || !fzn_record_links(p->before, rec)
	    || !fzn_record_id(rec, nj->hash, id)
	    || (p->at == p->seq && memcmp(id, p->id, sizeof(id)) != 0))
		return 0;
	lost_note(nj, rec);
	memcpy(p->before, id, sizeof(id));
	p->at++;
	return 1;
}

/* `p`'S NEXT RECORD, OF THIS HOST'S OWN, is not what was to stand there: gone on past it,
 * however that is. How many, 0 where nothing can be written. */
static uint64_t own_past(fzn_node_journal_t *nj, fzn_journal_place_t *p)
{
	uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN];
	fzn_record_t rec;

	if (!proved(nj, p->key, p->stream, p->at, buf, &rec, id))
		return own_lost(nj, p->stream, p->at, p->seq, p->id, p->before);
	if (!fzn_record_links(p->before, rec))
		(void)own_apart(nj, p->stream, p->at, fzn_record_issued_ms(rec), fzn_record_prev(rec));
	lost_note(nj, rec);
	memcpy(p->before, id, sizeof(id));
	return 1u;
}

/* `p`'S STREAM READ ON from `p->at`, at most `*most` records: 1 once it is at its end,
 * which leaves `p` with nothing begun. */
static int read_on(fzn_node_journal_t *nj, fzn_journal_place_t *p, size_t *most, fzn_node_journal_broken_t *what,
                   int *broke)
{
	fzn_journal_entry_t *e = entry_of(nj, p->key, p->stream);
	uint8_t below[FZN_RECORD_ID_LEN];
	const uint64_t base = base_get(nj, p->key, p->stream, below);

	/* CUT meanwhile: from its base as it is. */
	if (base > p->at) {
		p->at = base;
		memcpy(p->before, below, sizeof(below));
	}
	while (e && *most && p->at <= p->seq) {
		(*most)--;
		if (again_one(nj, p))
			continue;
		if (is_own(nj, p->key)) {
			const uint64_t n = own_past(nj, p);

			if (n) {
				p->at += n;
				*most -= n - 1u < *most ? (size_t)(n - 1u) : *most;
				continue;
			}
			/* NOT EVEN TO BE SAID, for want of memory: the next start reads it. */
			memset(&p->file, 0, sizeof(p->file));
			break;
		}
		memcpy(what->key, p->key, sizeof(what->key));
		what->stream = p->stream;
		what->seq = p->at;
		what->held = e->received;
		*broke = FZN_NODE_JOURNAL_BROKE;
		/* BACK TO THE ONE BEFORE IT, whose id is known. */
		e->received = p->at - 1u;
		if (e->applied > e->received)
			e->applied = e->received;
		head_is(e, p->before);
		p->seq = e->received;
		memcpy(p->id, p->before, sizeof(p->id));
	}
	if (e && p->at <= p->seq && !*most)
		return 0;
	p->checking = 0;
	p->at = 0;
	p->whole = nj->now_s;
	return 1;
}

size_t fzn_node_journal_again_step(fzn_node_journal_t *nj, size_t most, fzn_node_journal_broken_t *what,
                                   int *broke)
{
	size_t i, left = 0;

	if (broke)
		*broke = 0;
	if (!nj || !nj->places || !what || !broke)
		return 0;
	for (i = 0; i < nj->places->n; i++) {
		fzn_journal_place_t *p = &nj->places->rows[i];

		if (!p->checking)
			continue;
		/* ONE AT A TIME IS SAID: the next at the next call. */
		if (*broke || !most || !read_on(nj, p, &most, what, broke))
			left++;
	}
	nj->again = left;
	return nj->again;
}

/* Whether all of `p`'s stream is to be read: begun, or not read for as long as that lasts.
 * One dated later than that from now was dated by a clock since set back. */
static int whole_due(const fzn_node_journal_t *nj, const fzn_journal_place_t *p)
{
	const uint64_t lasts = nj->whole_s ? nj->whole_s : FZN_NODE_JOURNAL_WHOLE_S;

	if (p->checking || !p->seq)
		return 0;
	return p->at || (nj->now_s && (nj->now_s >= p->whole + lasts || p->whole > nj->now_s + lasts));
}

int fzn_node_journal_slow_step(fzn_node_journal_t *nj, size_t most, fzn_node_journal_broken_t *what,
                               int *broke, size_t *read, size_t *done)
{
	fzn_journal_place_t *p = NULL;
	const size_t all = most;
	size_t i;

	if (broke)
		*broke = 0;
	if (read)
		*read = 0;
	if (done)
		*done = 0;
	if (!nj || !nj->places || !what || !broke)
		return 0;
	/* ONE BEGUN IS ENDED FIRST, then the one read longest ago. */
	for (i = 0; i < nj->places->n; i++) {
		fzn_journal_place_t *q = &nj->places->rows[i];

		if (whole_due(nj, q) && (!p || (q->at && !p->at) || (!q->at == !p->at && q->whole < p->whole)))
			p = q;
	}
	if (!p)
		return 0;
	if (!p->at) {
		p->at = base_get(nj, p->key, p->stream, p->before);
#ifdef FZN_RECORD_STORE_FILE_ON
		file_as_read(nj, p->key, p->stream, &p->began);
#endif
	}
	if (read_on(nj, p, &most, what, broke)) {
		if (done)
			*done = 1u;
#ifdef FZN_RECORD_STORE_FILE_ON
		/* READ WHOLE, its file as when that began, whatever moved it before. */
		if (*broke != FZN_NODE_JOURNAL_BROKE && fzn_journal_file_state_known(&p->began)) {
			fzn_journal_file_state_t now;

			if (file_state(nj, p->key, p->stream, 0, &now) && fzn_journal_file_state_same(&now, &p->began))
				p->file = now;
		}
#endif
	}
	if (read)
		*read = all - most;
	return 1;
}

int fzn_node_journal_doubt(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq,
                           fzn_node_journal_broken_t *what)
{
	uint8_t buf[FZN_RECORD_MAX_LEN];
	fzn_journal_entry_t *e;
	fzn_journal_place_t p;
	fzn_record_t rec;
	size_t one = 1u;
	int broke = 0;

	if (!nj || !key || !what || !(e = entry_of(nj, key, stream)) || !e->has_head || seq > e->received)
		return 0;
	memset(&p, 0, sizeof(p));
	memcpy(p.key, key, sizeof(p.key));
	p.stream = stream;
	p.seq = e->received;
	memcpy(p.id, e->head, sizeof(p.id));
	p.at = base_get(nj, key, stream, p.before);
	if (seq < p.at)
		return 0;
	/* THE ID OF THE ONE BEFORE IT, which is where the stream goes back to. */
	if (seq > p.at && !proved(nj, key, stream, seq - 1u, buf, &rec, p.before))
		return 0;
	p.at = seq;
	(void)read_on(nj, &p, &one, what, &broke);
	return broke;
}

int fzn_node_journal_lost_next(const fzn_node_journal_t *nj, fzn_journal_lost_t *run, uint64_t *n)
{
	size_t i;

	if (!nj || !run || !n)
		return 0;
	/* PAST THE LAST RUN GIVEN, by where that was: rows come and go between. */
	i = fzn_journal_lost_from(&nj->lost, run->key, run->stream, run->at + *n);
	if (i >= nj->lost.n)
		return 0;
	*run = nj->lost.rows[i];
	for (*n = 1u; ++i < nj->lost.n && nj->lost.rows[i].stream == run->stream && nj->lost.rows[i].at == run->at + *n
	              && nj->lost.rows[i].seq == run->seq + *n && nj->lost.rows[i].gone == run->gone
	              && memcmp(nj->lost.rows[i].key, run->key, FZN_PUBKEY_LEN) == 0;
	     (*n)++)
		;
	return 1;
}

int fzn_node_journal_over(fzn_node_journal_t *nj, fzn_node_journal_broken_t *what, size_t *n)
{
	uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN];
	fzn_journal_lost_t row;
	const fzn_journal_entry_t *e;
	fzn_record_t rec;
	uint64_t from, last, above, seq;
	size_t i;
	int wrote, later = 0;

	if (n)
		*n = 0;
	if (!nj || !nj->over || !nj->own || !nj->own_sign || !what || !n || nj->catching_up || nj->leaving)
		return 0;
	nj->over = 0;
	/* THOSE NOT SAID IN THEIR SLOTS YET, and those that can be read after all. */
	for (i = nj->lost.n; i-- > 0u;) {
		fzn_journal_lost_t *r = &nj->lost.rows[i];

		if (!is_own(nj, r->key) || r->gone || !(e = entry_of(nj, nj->own, r->stream)) || r->at > e->received)
			continue;
		if (stands_there(nj, r) > 0)
			(void)fzn_journal_lost_drop(&nj->lost, nj->own, r->stream, r->at, r->at + 1u);
		else if (!nothing_said(nj, r) && (!lost_save(nj) || !nothing_put(nj, r)))
			later = 1;
	}
	for (i = 0; i < nj->lost.n; i++) {
		row = nj->lost.rows[i];
		if (!is_own(nj, row.key) || row.gone || !(e = entry_of(nj, nj->own, row.stream)) || row.at > e->received
		    || !written_over(nj, &row))
			continue;
		from = row.at;
		for (last = from; i + 1u < nj->lost.n && nj->lost.rows[i + 1u].at == last + 1u
		                  && nj->lost.rows[i + 1u].stream == row.stream && written_over(nj, &nj->lost.rows[i + 1u]);
		     i++)
			last++;
		memcpy(what->key, nj->own, sizeof(what->key));
		what->stream = row.stream;
		what->seq = from;
		what->held = e->received;
		/* WRITTEN AGAIN AT THE END and on the disk there, before the slot says that what was
		 * to stand in it is lost. */
		for (seq = from, above = last + 1u; seq <= last; seq++) {
			if (!proved(nj, nj->own, row.stream, seq, buf, &rec, id)
			    || fzn_node_journal_say_again(nj, row.stream, &above, rec, &wrote) != FZN_NODE_JOURNAL_OK) {
				nj->over = 1;
				return 0;
			}
			*n += (size_t)wrote;
		}
		nj->over = 1; /* another place, or this one again */
		if (!durable(nj, nj->own, row.stream))
			return 0;
		/* FROM THE LAST DOWN: one left with another under it would name that as what was lost. */
		for (seq = last; seq >= from; seq--)
			if (!nothing_put(nj, fzn_journal_lost_of(&nj->lost, nj->own, row.stream, seq)))
				return 0;
		return durable(nj, nj->own, row.stream);
	}
	nj->over = later;
	return 0;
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
		return seq + 1u == base && !fzn_record_id_unknown(id);
	if (seq == e->received && e->has_head) {
		memcpy(id, e->head, FZN_RECORD_ID_LEN);
		return 1;
	}
	return fzn_node_journal_read(nj, key, stream, seq, buf, sizeof(buf), &rec) == FZN_RECORD_STORE_OK
	       && fzn_record_id(rec, nj->hash, id) && !fzn_record_id_unknown(id);
}

/* ONE OF THOSE OFFERED for what is lost. */
struct offered {
	fzn_record_t rec;
	uint8_t id[FZN_RECORD_ID_LEN];
	int is, taken; /* it is a record of that number, and the one that is lost */
};

/* THE IDS KNOWN of record `at`, which is lost: its own and the one's before it. By its row, by
 * what stands next to it, and by those offered with it that were taken. */
static void ids_known(fzn_node_journal_t *nj, const fzn_journal_lost_t *row, const struct offered *under,
                      const struct offered *above, uint8_t own[FZN_RECORD_ID_LEN], uint8_t before[FZN_RECORD_ID_LEN])
{
	uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN];
	fzn_record_t rec;

	memcpy(own, row->id, FZN_RECORD_ID_LEN);
	memcpy(before, row->before, FZN_RECORD_ID_LEN);
	if (under && under->taken)
		memcpy(before, under->id, FZN_RECORD_ID_LEN);
	else if (!row->gone && row->at > 1u && !fzn_node_journal_id_at(nj, row->key, row->stream, row->at - 1u, before))
		memcpy(before, FZN_RECORD_ID_UNKNOWN, FZN_RECORD_ID_LEN);
	if (!fzn_record_id_unknown(own))
		return;
	if (above && above->taken)
		memcpy(own, fzn_record_prev(above->rec), FZN_RECORD_ID_LEN);
	else if (!row->gone && proved(nj, row->key, row->stream, row->at + 1u, buf, &rec, id))
		memcpy(own, fzn_record_prev(rec), FZN_RECORD_ID_LEN);
}

/* WHICH OF THE `m` OFFERED ARE THE ONES LOST from `at`: by their ids, from either end, as each
 * one taken tells the ids of those next to it. How many.
 *
 * ONE THAT ONLY FOLLOWS THE ONE BELOW, its own id not known, may be of another history that
 * parted there, of a device restored twice: it is not taken where what is offered after it is
 * not ours. Taken, it would keep the true ones out for good. */
static size_t offered_judged(fzn_node_journal_t *nj, const fzn_journal_lost_t *first, struct offered *o, size_t m)
{
	uint8_t own[FZN_RECORD_ID_LEN], before[FZN_RECORD_ID_LEN];
	size_t i, n = 0, was;

	do {
		was = n;
		for (i = 0; i < m; i++) {
			const fzn_journal_lost_t *row = fzn_journal_lost_of(&nj->lost, first->key, first->stream, first->at + i);

			/* WHAT AN OLDER BUILD WROTE THERE is written again first, or it was the only copy. */
			if (o[i].taken || !o[i].is || !row || row->gone != first->gone || row->seq != first->seq + i
			    || written_over(nj, row))
				continue;
			ids_known(nj, row, i ? &o[i - 1u] : NULL, i + 1u < m ? &o[i + 1u] : NULL, own, before);
			if ((fzn_record_id_unknown(own) && fzn_record_id_unknown(before))
			    || (!fzn_record_id_unknown(own) && memcmp(own, o[i].id, sizeof(own)) != 0)
			    || (!fzn_record_id_unknown(before) && memcmp(before, fzn_record_prev(o[i].rec), sizeof(before)) != 0))
				continue;
			o[i].taken = 1;
			n++;
		}
	} while (n != was);
	for (i = m; i-- > 0u;) {
		const fzn_journal_lost_t *row = fzn_journal_lost_of(&nj->lost, first->key, first->stream, first->at + i);

		if (!o[i].taken || !row || i + 1u == m || !o[i + 1u].is || o[i + 1u].taken)
			continue;
		ids_known(nj, row, NULL, NULL, own, before);
		if (fzn_record_id_unknown(own)) {
			o[i].taken = 0;
			n--;
		}
	}
	return n;
}

/* `row`'S RECORD PUT IN ITS PLACE: 1 once it is on the disk there, and the row gone. */
static int put_in_place(fzn_node_journal_t *nj, const fzn_journal_lost_t *row, fzn_record_t rec)
{
	uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN], back[FZN_RECORD_ID_LEN];
	fzn_journal_entry_t *e = entry_of(nj, row->key, row->stream);
	fzn_record_t there;

	if (!e || !fzn_record_id(rec, nj->hash, id) || fzn_record_store_put(&nj->store, rec) != FZN_RECORD_STORE_OK
	    || !proved(nj, row->key, row->stream, row->at, buf, &there, back) || memcmp(back, id, sizeof(id)) != 0)
		return 0;
	if (e->received == row->at)
		head_is(e, id);
	return 1;
}

size_t fzn_node_journal_fill(fzn_node_journal_t *nj, const fzn_journal_lost_t *first, const uint8_t *bytes, size_t len,
                             void (*put)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq),
                             void *ctx)
{
	const int own = nj && first && is_own(nj, first->key);
	struct offered *o;
	size_t at, one, m = 0, i, done = 0;
	uint64_t above;
	int wrote;

	if (!nj || !first || !bytes || (first->gone && (!own || nj->catching_up || nj->leaving))
	    || !entry_of(nj, first->key, first->stream) || !(o = calloc(len / FZN_RECORD_MIN_LEN + 1u, sizeof(*o))))
		return 0;
	for (at = 0; len - at >= 2u + FZN_RECORD_MIN_LEN; at += 2u + one, m++) {
		one = fzn_get_be16(bytes + at);
		if (one > len - at - 2u || one < FZN_RECORD_MIN_LEN || fzn_record_open(bytes + at + 2u, one, &o[m].rec) != FZN_RECORD_OK)
			break;
		o[m].is = !fzn_record_nothing(o[m].rec) && memcmp(fzn_record_issuer(o[m].rec), first->key, FZN_PUBKEY_LEN) == 0
		          && fzn_record_stream(o[m].rec) == first->stream && fzn_record_seq(o[m].rec) == first->seq + m
		          && fzn_record_verify(o[m].rec, nj->sign) == FZN_RECORD_OK && fzn_record_id(o[m].rec, nj->hash, o[m].id);
	}
	if (!offered_judged(nj, first, o, m)) {
		free(o);
		return 0;
	}
	/* THEIR IDS WRITTEN DOWN FIRST: a stop once a slot has its record leaves a row that says
	 * so, and not one for a record written over. */
	for (i = 0; i < m; i++)
		if (o[i].taken) {
			fzn_journal_lost_t *row = fzn_journal_lost_of(&nj->lost, first->key, first->stream, first->at + i);

			memcpy(row->id, o[i].id, sizeof(row->id));
			memcpy(row->before, fzn_record_prev(o[i].rec), sizeof(row->before));
			nj->lost.unsaved = 1;
		}
	if (own && !lost_save(nj)) {
		free(o);
		return 0;
	}
	for (i = 0, above = 0; i < m; i++) {
		const fzn_journal_lost_t *row = fzn_journal_lost_of(&nj->lost, first->key, first->stream, first->at + i);

		if (!o[i].taken)
			continue;
		if (above <= row->at)
			above = row->at + 1u;
		/* ONE PUT ASIDE AND LOST has its number no more: what it says is written anew. */
		if (row->gone ? fzn_node_journal_say_again(nj, first->stream, &above, o[i].rec, &wrote) != FZN_NODE_JOURNAL_OK
		              : !put_in_place(nj, row, o[i].rec))
			o[i].taken = 0;
	}
	if (durable(nj, first->key, first->stream))
		for (i = 0; i < m; i++)
			if (o[i].taken) {
				(void)fzn_journal_lost_drop(&nj->lost, first->key, first->stream, first->at + i, first->at + i + 1u);
				done++;
			}
	(void)lost_save(nj);
	for (i = 0; put && !first->gone && i < m; i++)
		if (o[i].taken)
			put(ctx, first->key, first->stream, first->at + i);
	free(o);
	return done;
}

/* HOW FAR `key`'s `stream` was known to go, 0 for not known, and the last one's id. */
static uint64_t stood_at(const fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream,
                         uint8_t id[FZN_RECORD_ID_LEN])
{
	const fzn_journal_place_t *p = fzn_journal_place_of(nj->places, key, stream);

	memcpy(id, p && p->seq ? p->id : FZN_RECORD_ID_UNKNOWN, FZN_RECORD_ID_LEN);
	return p ? p->seq : 0u;
}

/* HOW FAR AN OWN STREAM GOES: the last slot that anything was written to, or the number it was
 * known to have come to. A taking back empties its slots from the top and says so first. */
#define ABOVE_LOOK 64u /* looked past the end, of a store that cannot say how much it holds */

static uint64_t own_end(fzn_node_journal_t *nj, const fzn_journal_entry_t *e, uint64_t stood)
{
	uint8_t buf[FZN_RECORD_MAX_LEN];
	uint64_t last = (stood > e->received ? stood : e->received) + ABOVE_LOOK;
	fzn_record_t rec;
#ifdef FZN_RECORD_STORE_FILE_ON
	uint64_t inode, size, modified, changed;

	if (nj->has_file && fzn_record_store_file_stands(&nj->file, e->issuer, e->stream, 0, &inode, &size, &modified, &changed))
		last = (size + FZN_RECORD_STORE_FILE_SLOT - 1u) / FZN_RECORD_STORE_FILE_SLOT;
#endif
	while (last > e->received && last > stood
	       && fzn_record_store_get(&nj->store, e->issuer, e->stream, last, buf, sizeof(buf), &rec)
	                  == FZN_RECORD_STORE_ERR_ABSENT)
		last--;
	return last > stood ? last : stood;
}

/* AN OWN STREAM GONE ON WITH, at a start, where reading it stopped: what is above is this host's
 * too, and each was answered ok. To the last of it, each that cannot be read said to be lost
 * in its place. `stood`: how far it was known to go, `top` the id of that one.
 *
 * WHERE ALL FROM A LOST ONE UP IS WHAT AN OLDER BUILD WROTE, past all that stood there, the stream
 * has another history than the one others hold: said to `nj->parted`. */
static void own_on(fzn_node_journal_t *nj, fzn_journal_entry_t *e, uint64_t stood, const uint8_t top[FZN_RECORD_ID_LEN])
{
	uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN], head[FZN_RECORD_ID_LEN];
	const uint64_t end = own_end(nj, e, stood);
	fzn_record_t rec;
	uint64_t n;
	size_t i;

	while (e->received < end) {
		const uint64_t at = e->received + 1u;

		head_of(e, head);
		if (proved(nj, e->issuer, e->stream, at, buf, &rec, id)) {
			/* A LOST ONE of this host's own follows what is there, whatever it names. */
			if (!fzn_record_links(head, rec) && fzn_record_nothing(rec) != FZN_RECORD_LOST
			    && !own_apart(nj, e->stream, at, fzn_record_issued_ms(rec), fzn_record_prev(rec)))
				break;
			if (nj->journal.refuse && nj->journal.refuse(nj->journal.refuse_ctx, e->issuer, e->stream, at, id))
				break;
			lost_note(nj, rec);
			n = 1u;
		} else {
			if (!(n = own_lost(nj, e->stream, at, end, end == stood ? top : FZN_RECORD_ID_UNKNOWN, head)))
				break;
			memcpy(id, head, sizeof(id));
		}
		e->received += n;
		e->forked = 0;
		head_is(e, id);
		nj->replayed++;
	}
	lost_back(nj, e->issuer, e->stream);
	nj->bridge |= e->stream == FZN_NODE_JOURNAL_STREAM;
	for (i = fzn_journal_lost_from(&nj->lost, e->issuer, e->stream, 0u);
	     i < nj->lost.n && is_own(nj, nj->lost.rows[i].key) && nj->lost.rows[i].stream == e->stream; i++) {
		const uint64_t at = nj->lost.rows[i].at;
		uint64_t seq = at;

		if (at > e->received || nj->lost.rows[i].gone)
			continue;
		if (!written_over(nj, &nj->lost.rows[i])) {
			nj->over |= !nothing_said(nj, &nj->lost.rows[i]);
			continue;
		}
		nj->over = 1;
		while (proved(nj, e->issuer, e->stream, seq, buf, &rec, head) && !fzn_record_nothing(rec) && seq < e->received
		       && proved(nj, e->issuer, e->stream, seq + 1u, buf, &rec, id) && !fzn_record_nothing(rec)
		       && memcmp(fzn_record_prev(rec), head, sizeof(head)) == 0)
			seq++;
		if (seq == e->received && nj->parted && nj->parted(nj->parted_ctx, e->stream, at - 1u)) {
			(void)fzn_journal_lost_drop(&nj->lost, e->issuer, e->stream, at, UINT64_MAX);
			(void)lost_save(nj);
		}
		break;
	}
}

#ifdef FZN_RECORD_STORE_FILE_ON
/* Whether `e` is a stream that has a place: `*base` its own. */
static int has_place(const fzn_node_journal_t *nj, const fzn_journal_entry_t *e, uint64_t *base)
{
	uint8_t below[FZN_RECORD_ID_LEN];

	if (e->forked || !e->has_head || e->received < FZN_NODE_JOURNAL_PLACE_LEAST)
		return 0;
	*base = base_get(nj, e->issuer, e->stream, below);
	return e->received + 1u - *base >= FZN_NODE_JOURNAL_PLACE_LEAST;
}

/* Whether nothing of `e`'s came or went since `p` was as it is. */
static int unmoved(const fzn_journal_entry_t *e, const fzn_journal_place_t *p, uint64_t base)
{
	return p && p->seq == e->received && p->base == base && memcmp(p->id, e->head, sizeof(p->id)) == 0;
}

/* A STREAM READ WHOLE JUST NOW, its file `was` when that began. */
static void place_made(fzn_node_journal_t *nj, const fzn_journal_entry_t *e, const fzn_journal_file_state_t *was)
{
	fzn_journal_place_t *p = fzn_journal_place_of(nj->places, e->issuer, e->stream);
	uint64_t base;

	/* TAKEN FROM ITS PLACE, and what came after that read on to here. */
	if (p && p->seq) {
		p->seq = e->received;
		memcpy(p->id, e->head, sizeof(p->id));
		return;
	}
	if (nj->journal.refuse || !has_place(nj, e, &base) || !(p = fzn_journal_place_add(nj->places, e->issuer, e->stream)))
		return;
	p->base = base;
	p->seq = e->received;
	memcpy(p->id, e->head, sizeof(p->id));
	p->file = *was;
	p->whole = nj->now_s;
	p->at = 0;
}

size_t fzn_node_journal_places_sync(fzn_node_journal_t *nj, size_t most)
{
	size_t i, left = 0;

	if (!nj || !nj->places || !nj->has_file)
		return 0;
	for (i = 0; i < nj->journal.used; i++) {
		const fzn_journal_entry_t *e = &nj->journal.entries[i];
		fzn_journal_place_t *p = fzn_journal_place_of(nj->places, e->issuer, e->stream);
		uint64_t base;

		if (!has_place(nj, e, &base) || (p && (p->checking || p->synced == e->received || unmoved(e, p, base))))
			continue;
		if (!most) {
			left++;
			continue;
		}
		most--;
		if (!p) {
			if (!(p = fzn_journal_place_add(nj->places, e->issuer, e->stream)))
				continue;
			/* EVERY RECORD OF IT came in this run, and was proved as it did. */
			p->whole = nj->now_s;
		}
		p->synced = e->received;
		if (!file_state(nj, e->issuer, e->stream, 1, &p->fresh) || fzn_file_time_of(p->fresh.changed) == FZN_FILE_TIME_NEVER)
			memset(&p->fresh, 0, sizeof(p->fresh));
	}
	return left;
}

int fzn_node_journal_places_save(fzn_node_journal_t *nj, const char *path, const fzn_sign_ops_t *sign,
                                 size_t *unknown)
{
	fzn_journal_places_t more = { NULL, 0, 0 };
	size_t i, unread = 0;
	uint64_t newest = 0;

	if (unknown)
		*unknown = 0;
	/* WHAT IS LOST FIRST: what is under a place is not read at the next start, so what one of
	 * them says is lost is to be on the list. */
	if (!nj || !nj->places || !path || !nj->has_file || nj->held.rows || !lost_save(nj)
	    || (nj->journal.used && !(more.rows = calloc(nj->journal.used, sizeof(*more.rows)))))
		return 0;
	more.room = nj->journal.used;
	/* ONE WAIT FOR ALL OF THEM: once the clock has ticked past the newest. */
	for (i = 0; i < nj->places->n; i++)
		if (nj->places->rows[i].fresh.changed > newest)
			newest = nj->places->rows[i].fresh.changed;
	if (newest)
		(void)fzn_file_time_wait(newest);
	for (i = 0; i < nj->journal.used; i++) {
		const fzn_journal_entry_t *e = &nj->journal.entries[i];
		const fzn_journal_place_t *old = fzn_journal_place_of(nj->places, e->issuer, e->stream);
		fzn_journal_place_t *p = &more.rows[more.n];
		fzn_journal_file_state_t now;
		uint64_t base = 0;

		const int lasts = has_place(nj, e, &base);

		if (!old || !lasts)
			continue;
		*p = *old;
		if (old->checking) {
			memset(&p->file, 0, sizeof(p->file));
		} else if (unmoved(e, old, base)) {
			/* NOTHING OF IT CAME, so nothing here wrote its file: one that
			 * changed was changed by another, and is to be read. */
			if (!file_state(nj, e->issuer, e->stream, 0, &now) || !fzn_journal_file_state_same(&now, &old->file))
				memset(&p->file, 0, sizeof(p->file));
		} else if (old->synced == e->received) {
			p->base = base;
			p->seq = e->received;
			memcpy(p->id, e->head, sizeof(p->id));
			if (fzn_file_time_of(old->fresh.changed) == FZN_FILE_TIME_PAST
			    && file_state(nj, e->issuer, e->stream, 0, &now) && fzn_journal_file_state_same(&now, &old->fresh))
				p->file = now;
			else
				memset(&p->file, 0, sizeof(p->file));
		} else if (!old->seq) {
			continue;
		} else {
			/* MOVED AGAIN SINCE ITS SYNC: as far as it was known before. */
			memset(&p->file, 0, sizeof(p->file));
		}
		memset(&p->fresh, 0, sizeof(p->fresh));
		p->synced = 0;
		unread += !fzn_journal_file_state_known(&p->file);
		more.n++;
	}
	fzn_journal_places_sort(more.rows, more.n);
	if (!fzn_journal_places_save(&more, path, sign, nj->hash)) {
		free(more.rows);
		return 0;
	}
	free(nj->places->rows);
	nj->places->rows = more.rows;
	nj->places->n = more.n;
	nj->places->room = more.room;
	if (unknown)
		*unknown = unread;
	return 1;
}
#endif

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
	uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN], below[FZN_RECORD_ID_LEN], top[FZN_RECORD_ID_LEN];
	fzn_journal_entry_t *e;
	fzn_journal_err_t jerr;
	uint64_t seq, base;
	size_t n = 0;
	uint64_t stood;
#ifdef FZN_RECORD_STORE_FILE_ON
	fzn_journal_file_state_t was;
#endif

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
		head_is(e, below);
		if (fzn_journal_confirm(&nj->journal, key, stream, base - 1u) != FZN_JOURNAL_OK)
			return FZN_NODE_JOURNAL_MALFORMED;
	}
	/* WHAT THE STORE HOLDS, through the same checks a pull applies: a
	 * record edited on disk stops the stream there rather than being
	 * believed. FROM WHERE IT STOOD, sec 2178, where that is known. */
#ifdef FZN_RECORD_STORE_FILE_ON
	if (nj->places)
		file_as_read(nj, key, stream, &was);
#endif
	/* THE LIST SAVED BEFORE THE CUT, by a host stopped in it. */
	(void)fzn_journal_lost_drop(&nj->lost, key, stream, 0u, base);
	stood = stood_at(nj, key, stream, top);
	for (seq = place_taken(nj, e, base, below) + 1u;; seq++) {
		fzn_record_t rec;
		fzn_record_store_err_t serr;

		serr = fzn_record_store_get(&nj->store, key, stream, seq, buf, sizeof(buf), &rec);
		if (serr == FZN_RECORD_STORE_ERR_ABSENT)
			break;
		if (serr != FZN_RECORD_STORE_OK || fzn_record_verify(rec, nj->sign) != FZN_RECORD_OK
		    || !fzn_record_id(rec, nj->hash, id)
		    || fzn_journal_admit_chained(&nj->journal, key, stream, seq, fzn_record_prev(rec),
		                                 id) != FZN_JOURNAL_OK)
			break;
		lost_note(nj, rec);
		n++;
	}
	nj->replayed += n;
	if (!is_own(nj, key))
		lost_back(nj, key, stream);
	else
		own_on(nj, e, stood, top);
#ifdef FZN_RECORD_STORE_FILE_ON
	if (nj->places)
		place_made(nj, e, &was);
#endif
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
	return write_as(nj, issuer, stream, sign, 0u, kind, subject, body, body_len, now, buf, cap, out_len, id_out);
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
	fzn_node_journal_t *const at = (fzn_node_journal_t *)(uintptr_t)nj;
	uint8_t buf[FZN_RECORD_MAX_LEN];
	fzn_record_t rec;
	uint64_t seq;

	if (!nj || !key || !id)
		return 0;
	e = estate_entry(nj, key);
	if (!e || e->forked || e->received == 0u)
		return 0;
	/* THE LAST THAT IS HERE: a line drawn at one that is lost would let go of what is below
	 * it, for all who have it so. */
	for (seq = e->received; seq; seq--) {
		const fzn_record_store_err_t err = fzn_record_store_get(&at->store, key, FZN_NODE_JOURNAL_STREAM, seq, buf, sizeof(buf), &rec);

		if ((err != FZN_RECORD_STORE_OK || fzn_record_nothing(rec) != FZN_RECORD_LOST)
		    && fzn_node_journal_id_at(at, key, FZN_NODE_JOURNAL_STREAM, seq, id))
			return 1;
		if (err != FZN_RECORD_STORE_OK)
			break;
	}
	return 0;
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
	    || fzn_record_nothing(rec) == FZN_RECORD_LOST || !fzn_record_id(rec, nj->hash, got)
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

/* Put `n` entries of SPINE_ENTRY bytes, `seq` and on, all of one row of
 * `key`'s spine. */
static fzn_node_journal_err_t spine_put(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN],
                                        uint64_t seq, const uint8_t *entries, size_t n)
{
	uint8_t row[FZN_PUBKEY_LEN], bytes[SPINE_ROW];
	size_t len = 0;

	if (!spine_row(nj, key, (seq - 1u) / SPINE_CHUNK, row))
		return FZN_NODE_JOURNAL_STORE;
	if (!nj->keep->load(nj->keep->ctx, FZN_PERSIST_JOURNAL_SPINE, row, bytes, sizeof(bytes), &len)
	    || len != SPINE_ROW)
		memset(bytes, 0, sizeof(bytes));
	memcpy(bytes + ((size_t)((seq - 1u) % SPINE_CHUNK) * SPINE_ENTRY), entries, n * SPINE_ENTRY);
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
	    || !fzn_record_id(rec, nj->hash, entry))
		return 0;
	memcpy(entry + FZN_RECORD_ID_LEN, fzn_record_prev(rec), FZN_RECORD_ID_LEN);
	memcpy(entry + (2u * FZN_RECORD_ID_LEN), fzn_record_subject(rec), FZN_SUBJECT_LEN);
	/* ONE THAT IS LOST, sec 2178, is linked to those below by a bridge over it, and else by
	 * nothing: a spine has no bridges in it, so that is settled here. */
	if (fzn_record_nothing(rec) == FZN_RECORD_LOST) {
		uint8_t before[FZN_RECORD_ID_LEN];
		uint64_t from, last;

		memset(entry + (2u * FZN_RECORD_ID_LEN), 0, FZN_SUBJECT_LEN);
		if (!bridge_over(nj, key, FZN_NODE_JOURNAL_STREAM, seq, fzn_node_journal_received(nj, key, FZN_NODE_JOURNAL_STREAM),
		                 &from, &last, before))
			memset(entry + FZN_RECORD_ID_LEN, 0, FZN_RECORD_ID_LEN);
		else
			memcpy(entry + FZN_RECORD_ID_LEN, seq == from ? before : FZN_RECORD_ID_UNKNOWN, FZN_RECORD_ID_LEN);
	}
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
	return spine_put(nj, key, seq, entry, 1u);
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
	uint8_t below[FZN_RECORD_ID_LEN];
	const fzn_journal_entry_t *e;

	if (!nj || !key || !nj->keep || !nj->keep->load || !nj->keep->save
	    || !(e = entry_of(nj, key, stream)) || base <= base_get(nj, key, stream, below)
	    || base - 1u > e->received)
		return FZN_NODE_JOURNAL_MALFORMED;
	/* UNDER ONE THAT IS LOST, its id is what the one above says, or not known. */
	if (!fzn_node_journal_id_at(nj, key, stream, base - 1u, below)) {
		uint8_t buf[FZN_RECORD_MAX_LEN];
		fzn_record_t rec;

		if (fzn_node_journal_read(nj, key, stream, base - 1u, buf, sizeof(buf), &rec) != FZN_RECORD_STORE_OK
		    || fzn_record_nothing(rec) != FZN_RECORD_LOST)
			return FZN_NODE_JOURNAL_STORE;
		memcpy(below, FZN_RECORD_ID_UNKNOWN, sizeof(below));
	}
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
	size_t i, n;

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
			if (!fzn_record_ids_link(entries[i - 1u], entries[i] + FZN_RECORD_ID_LEN))
				return FZN_NODE_JOURNAL_REFUSED;
		if (e->has_head && !fzn_record_ids_link(e->head, entries[0] + FZN_RECORD_ID_LEN))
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
		/* A ROW AT A TIME, each written once: a store may sync each write. */
		for (i = 0; i < n_entries; i += n) {
			n = SPINE_CHUNK - (size_t)((held + i) % SPINE_CHUNK);
			n = n < n_entries - i ? n : n_entries - i;
			if ((err = spine_put(nj, key, held + 1u + i, entries[i], n)) != FZN_NODE_JOURNAL_OK)
				return err;
		}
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
	head_is(e, below);
	(void)fzn_journal_lost_drop(&nj->lost, key, stream, 0u, base);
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
	uint64_t seq, from, last;

	if (!nj || !key)
		return 1u;
	seq = base_get(nj, key, stream, below);
	if (!(e = entry_of(nj, key, stream)))
		return seq;
	for (; seq <= limit && seq < e->received; seq++) {
		fzn_record_t rec;

		if (fzn_node_journal_read(nj, key, stream, seq, buf, sizeof(buf), &rec)
		            != FZN_RECORD_STORE_OK
		    || fzn_record_issued_ms(rec) >= older_than_ms)
			break;
		/* NOT PAST A LOST ONE OF THE ESTATE'S that no bridge is over yet, or nothing
		 * below it would stand any more. */
		if (stream == FZN_NODE_JOURNAL_STREAM && fzn_record_nothing(rec) == FZN_RECORD_LOST
		    && !bridge_over(nj, key, stream, seq, e->received, &from, &last, below))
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
	(void)fzn_journal_lost_drop(&nj->lost, key, stream, 0u, below);
	if (cut)
		*cut = (size_t)(below - base);
	return FZN_NODE_JOURNAL_OK;
}

fzn_node_journal_err_t fzn_node_journal_take_back(fzn_node_journal_t *nj,
                                                  const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream,
                                                  uint64_t after)
{
	uint8_t head[FZN_RECORD_ID_LEN];
	fzn_journal_place_t *place;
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
	/* THE ONE THERE IS LOST, and its id not known: what comes next is taken at its word. */
	if (after >= base && !fzn_node_journal_id_at(nj, key, stream, after, head))
		memcpy(head, FZN_RECORD_ID_UNKNOWN, sizeof(head));
	/* WHO KEEPS A PLACE IN IT writes that down first, or a stop between leaves that place
	 * past records that are gone, and as many of those that come passed over. */
	if (nj->taking_back && !nj->taking_back(nj->taking_back_ctx, key, stream, after))
		return FZN_NODE_JOURNAL_STORE;
	/* AND SO DOES THIS: how far it went, and what of that is lost. A start that found the slots
	 * empty and the number known would say every one of them to be lost. */
	place = fzn_journal_place_of(nj->places, key, stream);
	if (place && place->checking && place->seq > after) {
		place->seq = after;
		memcpy(place->id, head, sizeof(head));
	} else if (place && place->seq > after) {
		place->seq = place->at = place->synced = 0;
	}
	(void)fzn_journal_lost_drop(&nj->lost, key, stream, after + 1u, UINT64_MAX);
	if (is_own(nj, key)
	    && (!lost_save(nj)
	        || (nj->places && nj->places_path && nj->own_sign
	            && !fzn_journal_places_save(nj->places, nj->places_path, nj->own_sign, nj->hash))))
		return FZN_NODE_JOURNAL_STORE;
	if (fzn_record_store_cut(&nj->store, key, stream, after + 1u, e->received + 1u) != FZN_RECORD_STORE_OK)
		return FZN_NODE_JOURNAL_STORE;
	e->received = after;
	if (e->applied > after)
		e->applied = after;
	head_is(e, head);
	e->forked = 0;
	return FZN_NODE_JOURNAL_OK;
}

/* DOWN PAST THE LOST ONES AROUND `*seq` in a walk under `top`, which names a cut, sec 2178. What a
 * lost one says of the record before it is its writer's word alone, and a device removed
 * could write one to hang what it signed after under the cut. A bridge that `top` takes in
 * was written before that. 1 with `*seq` the first of them and `want` the id of the one
 * before; 2 where record `*seq` has come back and those from it down hold to that id, so it
 * is judged as any; 0 where nothing vouches. */
static int down_past(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN], uint64_t top, uint64_t *seq, int lost,
                     uint8_t want[FZN_RECORD_ID_LEN])
{
	uint8_t buf[FZN_RECORD_MAX_LEN], before[FZN_RECORD_ID_LEN], next[FZN_RECORD_ID_LEN], id[FZN_RECORD_ID_LEN];
	uint64_t from, last, at;
	fzn_record_t rec;

	if (!bridge_over(nj, key, FZN_NODE_JOURNAL_STREAM, *seq, top, &from, &last, before))
		return 0;
	memcpy(next, FZN_RECORD_ID_UNKNOWN, sizeof(next));
	for (at = *seq; !lost && at >= from; at--) {
		if (fzn_record_store_get(&nj->store, key, FZN_NODE_JOURNAL_STREAM, at, buf, sizeof(buf), &rec) != FZN_RECORD_STORE_OK
		    || fzn_record_nothing(rec) == FZN_RECORD_LOST || !fzn_record_id(rec, nj->hash, id)
		    || !fzn_record_ids_link(id, next))
			break;
		memcpy(next, fzn_record_prev(rec), sizeof(next));
		if (at == from && memcmp(next, before, sizeof(next)) == 0)
			return 2;
	}
	*seq = from;
	memcpy(want, before, FZN_RECORD_ID_LEN);
	return 1;
}

int fzn_node_journal_stands(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN],
                            const uint8_t cut[FZN_RECORD_ID_LEN],
                            const uint8_t act[FZN_SUBJECT_LEN])
{
	static uint8_t buf[FZN_RECORD_MAX_LEN];
	uint8_t want[FZN_RECORD_ID_LEN], got[FZN_RECORD_ID_LEN];
	const fzn_journal_entry_t *e;
	fzn_record_t rec;
	uint64_t seq, top = 0;

	if (!nj || !key || !cut || !act)
		return 0;
	e = estate_entry(nj, key);
	if (!e || e->received == 0u)
		return 0;
	/* DOWN FROM THE HEAD THIS JOURNAL ADMITTED, each record hashed against
	 * the id the one above it names -- the store is not trusted, as
	 * `fzn_record_store_stands` does not trust it -- until the cut, then on
	 * down looking for the act. */
	head_of(e, want);
	for (seq = e->received; seq >= 1u; seq--) {
		uint8_t entry[SPINE_ENTRY];
		const uint8_t *subject, *prev;
		fzn_record_store_err_t serr;
		int lost = 0;

		serr = fzn_record_store_get(&nj->store, key, FZN_NODE_JOURNAL_STREAM, seq, buf, sizeof(buf), &rec);
		if (serr == FZN_RECORD_STORE_OK) {
			if (!fzn_record_id(rec, nj->hash, got))
				return 0;
			lost = fzn_record_nothing(rec) == FZN_RECORD_LOST;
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
		if (!fzn_record_ids_link(got, want))
			return 0;
		/* THE CUT, by the record's own id, or where that is lost by the one that names it. */
		if (!top && (memcmp(got, cut, sizeof(got)) == 0 || memcmp(want, cut, sizeof(want)) == 0))
			top = seq;
		if (top && serr == FZN_RECORD_STORE_OK && (lost || fzn_record_id_unknown(want))) {
			const int past = down_past(nj, key, top, &seq, lost, want);

			if (!past)
				return 0;
			if (past == 1)
				continue;
		}
		if (top && !lost && memcmp(subject, act, FZN_SUBJECT_LEN) == 0)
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
	if (!e || e->received == 0u)
		return 0;
	head_of(e, want);
	for (seq = e->received; seq >= 1u; seq--) {
		uint8_t entry[SPINE_ENTRY];
		fzn_record_store_err_t serr;
		int ok;

		serr = fzn_record_store_get(&nj->store, key, FZN_NODE_JOURNAL_STREAM, seq, buf, sizeof(buf), &rec);
		if (serr == FZN_RECORD_STORE_OK) {
			if (!fzn_record_id(rec, nj->hash, got) || !fzn_record_ids_link(got, want))
				return 1;
			memcpy(want, fzn_record_prev(rec), sizeof(want));
			ok = fn(ctx, 0, rec.base, rec.len);
		} else if (serr == FZN_RECORD_STORE_ERR_ABSENT && spine_get(nj, key, seq, entry)) {
			if (!fzn_record_ids_link(entry, want))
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
