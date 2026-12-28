/* See journal.h. */

#define _POSIX_C_SOURCE 200809L /* clock_gettime, nanosleep: persist/file_time.h */

#include "journal.h"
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

/* ---- where a stream stood, sec 2178 ---------------------------------------- */

/* Whether `seq` of `p`'s stream has yet to be read again. */
static int not_yet_read(const fzn_journal_place_t *p, uint64_t seq)
{
	return p && p->checking && seq >= p->at && seq <= p->seq;
}

fzn_record_store_err_t fzn_node_journal_read(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN],
                                             uint32_t stream, uint64_t seq, uint8_t *buf, size_t cap,
                                             fzn_record_t *rec)
{
	fzn_record_store_err_t err;

	if (!nj)
		return FZN_RECORD_STORE_ERR_MALFORMED;
	err = fzn_record_store_get(&nj->store, key, stream, seq, buf, cap, rec);
	if (err == FZN_RECORD_STORE_OK
	    && (not_yet_read(fzn_journal_place_of(nj->places, key, stream), seq)
	        || fzn_node_journal_broken_at(nj, key, stream, seq))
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
 * written a moment ago: not known where a change could still leave its time alone. */
static void file_as_read(fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream,
                         fzn_journal_file_state_t *out)
{
	if (!file_state(nj, key, stream, 0, out) || !fzn_file_time_wait(out->changed)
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
	    || !nj->hash->hash(nj->hash->ctx, id, sizeof(id), rec.base, rec.len)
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
	    || memcmp(fzn_record_prev(rec), p->before, FZN_RECORD_ID_LEN) != 0
	    || !nj->hash->hash(nj->hash->ctx, id, sizeof(id), rec.base, rec.len)
	    || (p->at == p->seq && memcmp(id, p->id, sizeof(id)) != 0))
		return 0;
	memcpy(p->before, id, sizeof(id));
	p->at++;
	return 1;
}

static int is_own(const fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN])
{
	return nj->own && memcmp(nj->own, key, FZN_PUBKEY_LEN) == 0;
}

/* Record `seq` of this host's `stream` out of the store, where it proves by itself. */
static int own_stands(fzn_node_journal_t *nj, uint32_t stream, uint64_t seq, uint8_t buf[FZN_RECORD_MAX_LEN],
                      fzn_record_t *rec)
{
	return fzn_record_store_get(&nj->store, nj->own, stream, seq, buf, FZN_RECORD_MAX_LEN, rec) == FZN_RECORD_STORE_OK
	       && fzn_record_verify(*rec, nj->sign) == FZN_RECORD_OK;
}

/* RECORD `from` OF THIS HOST'S `stream` BROKE, and those after it that do not prove either,
 * up to `last`: noted, how many. `id` is the one's before it, and then the last of
 * theirs, which the next one names, or is `top`. */
static uint64_t own_broke(fzn_node_journal_t *nj, uint32_t stream, uint64_t from, uint64_t last,
                          const uint8_t top[FZN_RECORD_ID_LEN], uint8_t id[FZN_RECORD_ID_LEN])
{
	uint8_t buf[FZN_RECORD_MAX_LEN];
	fzn_record_t next;
	uint64_t n = 1u;

	while (from + n <= last && !own_stands(nj, stream, from + n, buf, &next))
		n++;
	(void)fzn_journal_break_add(nj->places, stream, from, n, id);
	memcpy(id, from + n <= last ? fzn_record_prev(next) : top, FZN_RECORD_ID_LEN);
	return n;
}

/* A BREAK NOT SAID YET, in `*what` where `*broke` says nothing else: how many are left. */
static size_t break_said(fzn_node_journal_t *nj, fzn_node_journal_broken_t *what, int *broke)
{
	size_t i, left = 0;

	for (i = 0; i < nj->places->n_breaks; i++) {
		fzn_journal_break_t *b = &nj->places->breaks[i];

		if (b->said || !nj->own)
			continue;
		if (*broke) {
			left++;
			continue;
		}
		memcpy(what->key, nj->own, sizeof(what->key));
		what->stream = b->stream;
		what->seq = b->from;
		what->held = fzn_node_journal_received(nj, nj->own, b->stream);
		b->said = 1;
		*broke = FZN_NODE_JOURNAL_BROKE_STUCK;
	}
	return left;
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
		if (again_one(nj, p)) {
			/* IT WAS SAID TO BE BROKEN, and is as it was. */
			if (nj->places->n_breaks && fzn_node_journal_broken_at(nj, p->key, p->stream, p->at - 1u))
				fzn_journal_breaks_drop(nj->places, p->stream, p->at - 1u, p->at);
			continue;
		}
		if (is_own(nj, p->key)) {
			const uint64_t n = own_broke(nj, p->stream, p->at, p->seq, p->id, p->before);

			p->at += n;
			*most -= n - 1u < *most ? (size_t)(n - 1u) : *most;
			continue;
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
		memcpy(e->head, p->before, sizeof(e->head));
		e->has_head = 1;
		p->seq = e->received;
		memcpy(p->id, p->before, sizeof(p->id));
	}
	if (e && p->at <= p->seq)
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
	nj->again = left + break_said(nj, what, broke);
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
	(void)break_said(nj, what, broke);
	if (read)
		*read = all - most;
	return 1;
}

int fzn_node_journal_broken(const fzn_node_journal_t *nj, size_t i, uint32_t *stream, uint64_t *seq, uint64_t *n)
{
	if (!nj || !nj->own || !nj->places || i >= nj->places->n_breaks)
		return 0;
	*stream = nj->places->breaks[i].stream;
	*seq = nj->places->breaks[i].from;
	*n = nj->places->breaks[i].n;
	return 1;
}

int fzn_node_journal_broken_at(const fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream,
                               uint64_t seq)
{
	return nj && nj->places && nj->places->n_breaks && is_own(nj, key)
	       && fzn_journal_break_of(nj->places, stream, seq) != NULL;
}

int fzn_node_journal_give(fzn_node_journal_t *nj, uint32_t stream, uint64_t from, const uint8_t *bytes, size_t len)
{
	uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN];
	const fzn_journal_entry_t *e;
	const fzn_journal_break_t *b;
	fzn_record_t rec, there;
	uint64_t seq;
	size_t at, n;

	if (!nj || !nj->own || !nj->places || !bytes || !(e = entry_of(nj, nj->own, stream))
	    || !(b = fzn_journal_break_of(nj->places, stream, from)) || b->from != from)
		return 0;
	memcpy(id, b->before, sizeof(id));
	for (seq = from, at = 0; at < len; seq++, at += 2u + n) {
		n = len - at < 2u ? len : fzn_get_be16(bytes + at);
		if (seq > e->received || n > len - at - 2u || fzn_record_open(bytes + at + 2u, n, &rec) != FZN_RECORD_OK
		    || memcmp(fzn_record_issuer(rec), nj->own, FZN_PUBKEY_LEN) != 0 || fzn_record_stream(rec) != stream
		    || fzn_record_seq(rec) != seq || memcmp(fzn_record_prev(rec), id, sizeof(id)) != 0
		    || fzn_record_verify(rec, nj->sign) != FZN_RECORD_OK
		    || !nj->hash->hash(nj->hash->ctx, id, sizeof(id), rec.base, rec.len))
			return 0;
	}
	/* THE NEXT ONE HERE NAMES THE LAST OF THEM, or the head does. */
	if (seq != from + b->n
	    || (seq > e->received ? memcmp(e->head, id, sizeof(id)) != 0
	                          : !own_stands(nj, stream, seq, buf, &there)
	                                    || memcmp(fzn_record_prev(there), id, sizeof(id)) != 0))
		return 0;
	for (at = 0; at < len; at += 2u + n) {
		n = fzn_get_be16(bytes + at);
		if (fzn_record_open(bytes + at + 2u, n, &rec) != FZN_RECORD_OK
		    || fzn_record_store_put(&nj->store, rec) != FZN_RECORD_STORE_OK)
			return 0;
	}
	fzn_journal_breaks_drop(nj->places, stream, from, from + 1u);
	return 1;
}

/* How far `key`'s `stream` was known to go, 0 for not known. */
static uint64_t stood_at(const fzn_node_journal_t *nj, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream)
{
	const fzn_journal_place_t *p = fzn_journal_place_of(nj->places, key, stream);

	return p ? p->seq : 0u;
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

/* AN OWN STREAM THAT STOPPED AT A RECORD THAT BROKE, at a start: the records above it are
 * this host's, and each was answered ok. The stream goes on to the last of them, past each
 * that broke. `stood`: how far it was known to go, 0 for not known.
 *
 * NOT WHILE A RECORD MAY BE REFUSED (`fzn_journal_t.refuse`), nor where the next one proves
 * and is of another history: neither is damage. A take-back empties what it takes from the
 * top, so nothing of it is found here. */
#define ABOVE_LOOK 64u /* records looked past one that broke: a block is six */
static void own_above(fzn_node_journal_t *nj, fzn_journal_entry_t *e, uint64_t stood)
{
	uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN];
	fzn_journal_place_t *p;
	fzn_record_t rec;
	uint64_t base;
	int any = 0;

	if (!nj->places || !is_own(nj, e->issuer) || nj->journal.refuse || e->forked)
		return;
	for (;;) {
		const uint64_t at = e->received + 1u, most = (stood > at ? stood : at) + ABOVE_LOOK;
		const fzn_record_store_err_t err = fzn_record_store_get(&nj->store, e->issuer, e->stream, at, buf, sizeof(buf), &rec);
		uint64_t next = at + 1u;

		if (!e->has_head)
			memset(e->head, 0, sizeof(e->head));
		if (err == FZN_RECORD_STORE_OK && fzn_record_verify(rec, nj->sign) == FZN_RECORD_OK) {
			if (!any || memcmp(fzn_record_prev(rec), e->head, sizeof(e->head)) != 0
			    || !nj->hash->hash(nj->hash->ctx, id, sizeof(id), rec.base, rec.len))
				break;
			memcpy(e->head, id, sizeof(id));
			e->received = at;
			nj->replayed++;
			continue;
		}
		while (next <= most && !own_stands(nj, e->stream, next, buf, &rec))
			next++;
		if (next > most) {
			/* THE LAST OF ALL BROKE, whose id is written down: bytes that are no record, and
			 * it was known to go past them. With nothing there at all, and nothing above, the
			 * store is one of an earlier day. */
			p = fzn_journal_place_of(nj->places, e->issuer, e->stream);
			if (stood < at || err == FZN_RECORD_STORE_ERR_ABSENT || !p)
				break;
			memcpy(id, p->id, sizeof(id));
			next = stood + 1u;
		} else {
			memcpy(id, fzn_record_prev(rec), sizeof(id));
		}
		if (!fzn_journal_break_add(nj->places, e->stream, at, next - at, e->head))
			break;
		memcpy(e->head, id, sizeof(id));
		e->received = next - 1u;
		e->has_head = 1;
		any = 1;
	}
	if (!any)
		return;
	nj->again++;
	/* A SHORT ONE HAS A PLACE TOO, or a break at its end would be forgotten. */
	if (!has_place(nj, e, &base) && (p = fzn_journal_place_add(nj->places, e->issuer, e->stream)) != NULL) {
		p->base = base_get(nj, e->issuer, e->stream, id);
		p->seq = e->received;
		memcpy(p->id, e->head, sizeof(p->id));
	}
}

static int has_break(const fzn_node_journal_t *nj, const fzn_journal_entry_t *e)
{
	size_t i;

	for (i = 0; is_own(nj, e->issuer) && i < nj->places->n_breaks; i++)
		if (nj->places->breaks[i].stream == e->stream)
			return 1;
	return 0;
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
	fzn_journal_places_t more = { NULL, 0, 0, NULL, 0, 0 };
	size_t i, unread = 0;
	uint64_t newest = 0;

	if (unknown)
		*unknown = 0;
	if (!nj || !nj->places || !path || !nj->has_file || nj->held.rows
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
		uint8_t below[FZN_RECORD_ID_LEN];
		uint64_t base = 0;

		const int lasts = has_place(nj, e, &base);

		/* A SHORT ONE WITH A RECORD THAT BROKE is kept too, to be read whole. */
		if (!old || (!lasts && (e->forked || !has_break(nj, e))))
			continue;
		*p = *old;
		if (!lasts) {
			p->base = base_get(nj, e->issuer, e->stream, below);
			p->seq = e->received;
			memcpy(p->id, e->head, sizeof(p->id));
			memset(&p->file, 0, sizeof(p->file));
		} else if (old->checking) {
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
	more.breaks = nj->places->breaks;
	more.n_breaks = nj->places->n_breaks;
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
	uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN], below[FZN_RECORD_ID_LEN];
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
		memcpy(e->head, below, sizeof(below));
		e->has_head = 1;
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
	stood = stood_at(nj, key, stream);
	for (seq = place_taken(nj, e, base, below) + 1u;; seq++) {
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
	nj->replayed += n;
#ifdef FZN_RECORD_STORE_FILE_ON
	own_above(nj, e, stood);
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
	if (fzn_node_journal_read(nj, key, stream, base - 1u, buf, sizeof(buf), &rec)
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

		if (fzn_node_journal_read(nj, key, stream, seq, buf, sizeof(buf), &rec)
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
			if (!fzn_node_journal_broken_at(nj, key, stream, seq)
			    && (err = fzn_node_journal_spine_keep(nj, key, seq)) != FZN_NODE_JOURNAL_OK)
				return err;
	/* THEN THE BASE, so no reader starts in the hole about to open. */
	if ((err = fzn_node_journal_base_set(nj, key, stream, below)) != FZN_NODE_JOURNAL_OK)
		return err;
	if (fzn_record_store_cut(&nj->store, key, stream, base, below) != FZN_RECORD_STORE_OK)
		return FZN_NODE_JOURNAL_STORE;
	if (is_own(nj, key))
		fzn_journal_breaks_drop(nj->places, stream, 0u, below);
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
	/* AND NO FURTHER is it read again, as what comes now is others: a record that broke
	 * above went with them. */
	if (is_own(nj, key))
		fzn_journal_breaks_drop(nj->places, stream, after + 1u, UINT64_MAX);
	place = fzn_journal_place_of(nj->places, key, stream);
	if (place && place->checking && place->seq > after) {
		place->seq = after;
		memcpy(place->id, head, sizeof(head));
	} else if (place && place->seq > after) {
		place->seq = place->at = place->synced = 0;
	}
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
