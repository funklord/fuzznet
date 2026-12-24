/* See store.h. */

#include "store.h"

#include "../constant_time/constant_time.h"
#include "../wire/bytes.h"
#include "../node/scratch.h"
#include "../tree/tree.h"

#include <stdlib.h>
#include <string.h>

/* Sixteen bytes, as this tree's other derivation labels are, so a claim key's
 * input collides with no other hash input here. */
static const char CLAIM_LABEL[16] = "fuzznet-note-v1\0";

#define NOTE_BLOB_MAX ((size_t)FZN_PERSIST_HEAD_LEN + FZN_RECORD_MAX_LEN)

const char *fzn_notes_err_str(fzn_notes_err_t err)
{
	switch (err) {
	case FZN_NOTES_OK:
		return "ok";
	case FZN_NOTES_ERR_MALFORMED:
		return "malformed";
	case FZN_NOTES_ERR_DENIED:
		return "not admitted as a note";
	case FZN_NOTES_ERR_FULL:
		return "no room for another note";
	case FZN_NOTES_ERR_EQUIVOCATION:
		return "one writer signed two records at one sequence";
	case FZN_NOTES_ERR_BACKEND:
		return "the store refused";
	case FZN_NOTES_ERR_ABSENT:
		return "not held here";
	case FZN_NOTES_ERR_SHAPE:
		return "the store returned something else";
	case FZN_NOTES_ERR_UNSUPPORTED:
		return "the store cannot forget";
	case FZN_NOTES_ERR_PENDING:
		return "the note's content is not here yet";
	case FZN_NOTES_ERR_PURGED:
		return "the note was purged here";
	}
	return "unknown";
}

const char *fzn_notes_denial_str(fzn_notes_denial_t why)
{
	switch (why) {
	case FZN_NOTES_DENIAL_NONE:
		return "admitted";
	case FZN_NOTES_DENIAL_POLICY_UNSPELLED:
		return "no policy was stated, so nothing is admitted";
	case FZN_NOTES_DENIAL_MALFORMED:
		return "not the shape of a record";
	case FZN_NOTES_DENIAL_KIND:
		return "a record, and not a note";
	case FZN_NOTES_DENIAL_SIGNATURE:
		return "not what its issuer signed";
	case FZN_NOTES_DENIAL_NOT_ADMITTED:
		return "this host accepts no notes from that key";
	}
	return "unknown";
}

static fzn_notes_verdict_t deny(fzn_notes_denial_t *why, fzn_notes_denial_t reason)
{
	if (why)
		*why = reason;
	return FZN_NOTES_DENIED;
}

fzn_notes_verdict_t fzn_notes_admit(fzn_notes_policy_t policy, const uint8_t *record,
                                    size_t record_len, const fzn_sign_ops_t *sign,
                                    fzn_notes_denial_t *why)
{
	fzn_record_t rec;
	size_t i;
	int admitted = 0;

	if (why)
		*why = FZN_NOTES_DENIAL_NONE;
	/* THE UNSPELLED POLICY FIRST: not deciding must not come out as yes. */
	if (!policy.spelled)
		return deny(why, FZN_NOTES_DENIAL_POLICY_UNSPELLED);
	if (!record || !sign || fzn_record_open(record, record_len, &rec) != FZN_RECORD_OK)
		return deny(why, FZN_NOTES_DENIAL_MALFORMED);
	if (fzn_record_kind(rec) != FZN_NOTE_KIND || fzn_record_stream(rec) != FZN_NOTE_STREAM)
		return deny(why, FZN_NOTES_DENIAL_KIND);
	if (fzn_record_verify(rec, sign) != FZN_RECORD_OK)
		return deny(why, FZN_NOTES_DENIAL_SIGNATURE);
	/* THE EMPTY SET DENIES BY THE LOOP, not by a special case. Constant
	 * time, because the issuer is a key an attacker chose compared against
	 * keys this host holds. */
	for (i = 0; i < policy.admitted_count; i++)
		if (fzn_ct_memeq(policy.admitted[i].key, fzn_record_issuer(rec), FZN_PUBKEY_LEN))
			admitted = 1;
	if (!admitted)
		return deny(why, FZN_NOTES_DENIAL_NOT_ADMITTED);
	return FZN_NOTES_ADMITTED;
}

fzn_notes_err_t fzn_notes_store_init(fzn_notes_store_t *store, const fzn_persist_ops_t *ops,
                                     const fzn_hash_ops_t *hash)
{
	if (!store || !ops || !ops->load || !ops->save || !ops->list || !hash || !hash->hash)
		return FZN_NOTES_ERR_MALFORMED;
	memset(store, 0, sizeof(*store));
	store->ops = ops;
	store->hash = hash;
	store->purged = NULL;
	store->purged_ctx = NULL;
	store->purging = NULL;
	store->purging_ctx = NULL;
	store->history = 0;
	store->filed = NULL;
	return FZN_NOTES_OK;
}

fzn_notes_err_t fzn_notes_claim_key(const fzn_notes_store_t *store,
                                    const uint8_t id[FZN_SUBJECT_LEN],
                                    const uint8_t issuer[FZN_PUBKEY_LEN],
                                    uint8_t out[FZN_PUBKEY_LEN])
{
	uint8_t input[sizeof(CLAIM_LABEL) + FZN_SUBJECT_LEN + FZN_PUBKEY_LEN];

	if (!store || !store->hash || !id || !issuer || !out)
		return FZN_NOTES_ERR_MALFORMED;
	memcpy(input, CLAIM_LABEL, sizeof(CLAIM_LABEL));
	memcpy(input + sizeof(CLAIM_LABEL), id, FZN_SUBJECT_LEN);
	memcpy(input + sizeof(CLAIM_LABEL) + FZN_SUBJECT_LEN, issuer, FZN_PUBKEY_LEN);
	if (!store->hash->hash(store->hash->ctx, out, FZN_PUBKEY_LEN, input, sizeof(input)))
		return FZN_NOTES_ERR_BACKEND;
	return FZN_NOTES_OK;
}

/* The record under `key`, opened, its bytes in `blob` past the head. ABSENT
 * when nothing is there; SHAPE when what is there is no record. */
static fzn_notes_err_t load_key(const fzn_notes_store_t *store, const uint8_t key[FZN_PUBKEY_LEN],
                                uint8_t *blob, size_t cap, size_t *record_len, fzn_record_t *rec)
{
	size_t len = 0;

	if (!store->ops->load(store->ops->ctx, FZN_PERSIST_NOTE, key, blob, cap, &len))
		return FZN_NOTES_ERR_ABSENT;
	if (len <= FZN_PERSIST_HEAD_LEN
	    || fzn_persist_head_check(blob, len, len - FZN_PERSIST_HEAD_LEN, FZN_PERSIST_BLOB_NOTE)
	               != FZN_PERSIST_OK
	    || fzn_record_open(blob + FZN_PERSIST_HEAD_LEN, len - FZN_PERSIST_HEAD_LEN, rec)
	               != FZN_RECORD_OK)
		return FZN_NOTES_ERR_SHAPE;
	*record_len = len - FZN_PERSIST_HEAD_LEN;
	return FZN_NOTES_OK;
}

fzn_notes_err_t fzn_notes_claims(const fzn_notes_store_t *store,
                                 uint8_t (*keys)[FZN_PUBKEY_LEN], size_t cap, size_t *count)
{
	if (!store || !store->ops || !keys || !count)
		return FZN_NOTES_ERR_MALFORMED;
	*count = 0;
	if (!store->ops->list(store->ops->ctx, FZN_PERSIST_NOTE, (uint8_t *)keys, cap, count))
		return FZN_NOTES_ERR_BACKEND;
	return FZN_NOTES_OK;
}

fzn_notes_err_t fzn_notes_claims_all(const fzn_notes_store_t *store, uint8_t (**keys)[FZN_PUBKEY_LEN],
                                     size_t *room, size_t *count)
{
	if (!store || !store->ops || !keys || !room || !count)
		return FZN_NOTES_ERR_MALFORMED;
	*count = 0;
	/* THE STORE'S LIST SAYS ONLY THAT THE ROOM WAS SHORT, so the room doubles
	 * until the listing fits: from 64 rows, to FZN_NOTES_MAX at most. */
	for (;;) {
		size_t cap;
		void *more;

		if (*keys && store->ops->list(store->ops->ctx, FZN_PERSIST_NOTE, (uint8_t *)*keys, *room, count)) {
			/* SCRATCH, given back idle (sec 1828): each caller lists
			 * into it before it reads. */
			fzn_scratch_used((void **)keys, room);
			return FZN_NOTES_OK;
		}
		*count = 0;
		if (*keys && *room >= FZN_NOTES_MAX)
			return FZN_NOTES_ERR_BACKEND;
		cap = *keys && *room ? 2u * *room : 64u;
		if (cap > FZN_NOTES_MAX)
			cap = FZN_NOTES_MAX;
		if (!(more = realloc(*keys, cap * sizeof(**keys))))
			return FZN_NOTES_ERR_BACKEND;
		*keys = more;
		*room = cap;
	}
}

/* ---- history, sec 581 ---------------------------------------------- */

static uint8_t history_rows[FZN_NOTES_HISTORY_MAX][FZN_PUBKEY_LEN];

fzn_notes_err_t fzn_notes_history_each(const fzn_notes_store_t *store,
                                       fzn_notes_history_fn fn, void *ctx)
{
	static uint8_t blob[NOTE_BLOB_MAX];
	size_t count = 0, i, len;
	fzn_record_t rec;

	if (!store || !store->ops || !fn)
		return FZN_NOTES_ERR_MALFORMED;
	if (!store->ops->list(store->ops->ctx, FZN_PERSIST_NOTE_HISTORY, (uint8_t *)history_rows,
	                      FZN_NOTES_HISTORY_MAX, &count))
		return FZN_NOTES_ERR_BACKEND;
	for (i = 0; i < count; i++) {
		len = 0;
		if (!store->ops->load(store->ops->ctx, FZN_PERSIST_NOTE_HISTORY, history_rows[i], blob,
		                      sizeof(blob), &len)
		    || len <= FZN_PERSIST_HEAD_LEN
		    || fzn_persist_head_check(blob, len, len - FZN_PERSIST_HEAD_LEN,
		                              FZN_PERSIST_BLOB_NOTE)
		               != FZN_PERSIST_OK
		    || fzn_record_open(blob + FZN_PERSIST_HEAD_LEN, len - FZN_PERSIST_HEAD_LEN, &rec)
		               != FZN_RECORD_OK)
			continue;
		fn(ctx, history_rows[i], rec);
	}
	return FZN_NOTES_OK;
}

fzn_notes_err_t fzn_notes_history_get(const fzn_notes_store_t *store,
                                      const uint8_t row[FZN_PUBKEY_LEN], uint8_t *out,
                                      size_t cap, size_t *out_len)
{
	static uint8_t blob[NOTE_BLOB_MAX];
	fzn_record_t rec;
	size_t len = 0;

	if (!store || !store->ops || !row || !out || !out_len)
		return FZN_NOTES_ERR_MALFORMED;
	if (!store->ops->load(store->ops->ctx, FZN_PERSIST_NOTE_HISTORY, row, blob, sizeof(blob),
	                      &len))
		return FZN_NOTES_ERR_ABSENT;
	if (len <= FZN_PERSIST_HEAD_LEN
	    || fzn_persist_head_check(blob, len, len - FZN_PERSIST_HEAD_LEN, FZN_PERSIST_BLOB_NOTE)
	               != FZN_PERSIST_OK
	    || fzn_record_open(blob + FZN_PERSIST_HEAD_LEN, len - FZN_PERSIST_HEAD_LEN, &rec)
	               != FZN_RECORD_OK
	    || len - FZN_PERSIST_HEAD_LEN > cap)
		return FZN_NOTES_ERR_SHAPE;
	memcpy(out, blob + FZN_PERSIST_HEAD_LEN, len - FZN_PERSIST_HEAD_LEN);
	*out_len = len - FZN_PERSIST_HEAD_LEN;
	return FZN_NOTES_OK;
}

fzn_notes_err_t fzn_notes_history_remove(const fzn_notes_store_t *store,
                                         const uint8_t row[FZN_PUBKEY_LEN])
{
	if (!store || !store->ops || !row)
		return FZN_NOTES_ERR_MALFORMED;
	if (!store->ops->remove)
		return FZN_NOTES_ERR_UNSUPPORTED;
	return store->ops->remove(store->ops->ctx, FZN_PERSIST_NOTE_HISTORY, row)
	               ? FZN_NOTES_OK
	               : FZN_NOTES_ERR_BACKEND;
}

struct history_pick {
	const uint8_t *id;              /* the note whose rows are wanted, or NULL */
	uint8_t rows[FZN_NOTES_HISTORY_MAX][FZN_PUBKEY_LEN];
	size_t count;
	uint8_t oldest[FZN_PUBKEY_LEN];
	uint64_t oldest_ms;
	int any;
};

static void pick_row(void *ctx, const uint8_t row[FZN_PUBKEY_LEN], fzn_record_t rec)
{
	struct history_pick *p = (struct history_pick *)ctx;

	if (p->id) {
		if (memcmp(fzn_record_subject(rec), p->id, FZN_SUBJECT_LEN) == 0
		    && p->count < FZN_NOTES_HISTORY_MAX)
			memcpy(p->rows[p->count++], row, FZN_PUBKEY_LEN);
		return;
	}
	if (!p->any || fzn_record_issued_ms(rec) < p->oldest_ms) {
		memcpy(p->oldest, row, FZN_PUBKEY_LEN);
		p->oldest_ms = fzn_record_issued_ms(rec);
		p->any = 1;
	}
}

fzn_notes_err_t fzn_notes_history_forget(const fzn_notes_store_t *store,
                                         const uint8_t id[FZN_SUBJECT_LEN])
{
	static struct history_pick p;
	fzn_notes_err_t err;
	size_t i;

	if (!store || !store->ops || !id)
		return FZN_NOTES_ERR_MALFORMED;
	memset(&p, 0, sizeof(p));
	p.id = id;
	err = fzn_notes_history_each(store, pick_row, &p);
	for (i = 0; err == FZN_NOTES_OK && i < p.count; i++)
		err = fzn_notes_history_remove(store, p.rows[i]);
	return err;
}

/* KEEP `bytes`, the record a newer one supersedes, as a version: under a hash
 * of its bytes, the oldest version let go first when FZN_NOTES_HISTORY_MAX
 * are held. A version that cannot be kept does not stop the newer record.
 * `late` for one that came after the record that superseded it. */
static void history_keep(const fzn_notes_store_t *store, const uint8_t *bytes, size_t len, int late)
{
	static uint8_t blob[NOTE_BLOB_MAX];
	static struct history_pick p;
	uint8_t row[FZN_PUBKEY_LEN];
	size_t count = 0;

	if (!store->hash->hash(store->hash->ctx, row, sizeof(row), bytes, len)
	    || (late && store->ops->load(store->ops->ctx, FZN_PERSIST_NOTE_HISTORY, row, blob, sizeof(blob), &count))
	    || fzn_persist_head_write(blob, sizeof(blob), len, FZN_PERSIST_BLOB_NOTE)
	               != FZN_PERSIST_OK)
		return;
	count = 0;
	if (store->ops->list(store->ops->ctx, FZN_PERSIST_NOTE_HISTORY, (uint8_t *)history_rows,
	                     FZN_NOTES_HISTORY_MAX, &count)
	    && count >= FZN_NOTES_HISTORY_MAX) {
		memset(&p, 0, sizeof(p));
		/* ONE COME LATE takes nobody's place: what is held may be newer. */
		if (late || fzn_notes_history_each(store, pick_row, &p) != FZN_NOTES_OK || !p.any
		    || fzn_notes_history_remove(store, p.oldest) != FZN_NOTES_OK)
			return;
	}
	memcpy(blob + FZN_PERSIST_HEAD_LEN, bytes, len);
	(void)store->ops->save(store->ops->ctx, FZN_PERSIST_NOTE_HISTORY, row, blob,
	                       FZN_PERSIST_HEAD_LEN + len);
}

/* THE BASES `rec` NAMES, sec 1987: their count, 0 for a record that is no
 * version-4 note, and where they are. Read by the offsets `notes/note.h`
 * and `tree/tree.h` state, since the store links neither: the layout is
 * `notes/note_row.situ`'s and `fzn_note_meta_open` its checked reader, and
 * this only finds the bases, in a body exactly the length they tile. */
static size_t record_bases(fzn_record_t rec, const uint8_t **bases)
{
	const uint8_t *body = fzn_record_body(rec), *meta = body + FZN_TREE_OFF_CONTENT;
	const size_t len = fzn_record_body_len(rec);
	size_t count;

	if (len < FZN_TREE_OFF_CONTENT + FZN_NOTE_META_LEN + 1u
	    || meta[FZN_NOTE_META_OFF_VERSION] != FZN_NOTE_META_VERSION_BASES)
		return 0;
	count = meta[FZN_NOTE_META_LEN];
	if (count == 0u || count > FZN_NOTE_BASES_MAX
	    || len != FZN_TREE_OFF_CONTENT + FZN_NOTE_META_LEN + 1u + count * FZN_NOTE_BASE_LEN)
		return 0;
	*bases = meta + FZN_NOTE_META_LEN + 1u;
	return count;
}

static int names(const uint8_t *bases, size_t count, const uint8_t h[FZN_PUBKEY_LEN])
{
	size_t b;

	for (b = 0; b < count; b++)
		if (memcmp(bases + b * FZN_NOTE_BASE_LEN, h, FZN_NOTE_BASE_LEN) == 0)
			return 1;
	return 0;
}

/* ANOTHER WRITER'S VERSION THIS ONE WAS WRITTEN OVER IS THE NOTE'S HISTORY, sec
 * 1987, as one this writer's newer record supersedes is: kept when `rec` names
 * it, and `rec` itself, come late, when a claim held names it. Each admitted
 * writer's claim on the note is looked at, which is a person's devices. */
static void history_over(const fzn_notes_store_t *store, fzn_notes_policy_t policy,
                         fzn_record_t rec, const uint8_t *record, size_t record_len)
{
	static uint8_t other[FZN_RECORD_MAX_LEN];
	const uint8_t *mine = NULL, *theirs = NULL;
	uint8_t own[FZN_PUBKEY_LEN], h[FZN_PUBKEY_LEN];
	size_t i, len, n_mine;
	int late = 0;

	if (!store->hash->hash(store->hash->ctx, own, sizeof(own), record, record_len))
		return;
	n_mine = record_bases(rec, &mine);
	for (i = 0; policy.admitted && i < policy.admitted_count; i++) {
		fzn_record_t o;

		if (fzn_ct_memeq(policy.admitted[i].key, fzn_record_issuer(rec), FZN_PUBKEY_LEN))
			continue;
		len = 0;
		if (fzn_notes_get(store, fzn_record_subject(rec), policy.admitted[i].key, other,
		                  sizeof(other), &len)
		            != FZN_NOTES_OK
		    || fzn_record_open(other, len, &o) != FZN_RECORD_OK
		    || !store->hash->hash(store->hash->ctx, h, sizeof(h), other, len))
			continue;
		if (n_mine && names(mine, n_mine, h))
			history_keep(store, other, len, 0);
		if (!late) {
			const size_t n_theirs = record_bases(o, &theirs);

			late = n_theirs && names(theirs, n_theirs, own);
		}
	}
	if (late)
		history_keep(store, record, record_len, 1);
}

fzn_notes_err_t fzn_notes_put(const fzn_notes_store_t *store, const uint8_t *record,
                              size_t record_len, fzn_notes_policy_t policy,
                              const fzn_sign_ops_t *sign, int *wrote, fzn_notes_denial_t *why)
{
	static uint8_t held[NOTE_BLOB_MAX], blob[NOTE_BLOB_MAX];
	/* GROWN TO THE NOTES THERE ARE (sec 1826): none held, a few hundred bytes. */
	static uint8_t (*keys)[FZN_PUBKEY_LEN];
	static size_t keys_room;
	uint8_t key[FZN_PUBKEY_LEN];
	fzn_record_t rec, held_rec;
	size_t held_len = 0, count = 0;
	fzn_notes_err_t err;

	if (wrote)
		*wrote = 0;
	if (!store || !store->ops || !record || record_len > FZN_RECORD_MAX_LEN)
		return FZN_NOTES_ERR_MALFORMED;
	/* ADMISSION FIRST, AND INSIDE. */
	if (fzn_notes_admit(policy, record, record_len, sign, why) != FZN_NOTES_ADMITTED)
		return FZN_NOTES_ERR_DENIED;
	if (fzn_record_open(record, record_len, &rec) != FZN_RECORD_OK)
		return FZN_NOTES_ERR_MALFORMED;
	/* AFTER ADMISSION, so a refusal of who wrote it still reads as one. */
	if (fzn_notes_purged(store, fzn_record_subject(rec)))
		return FZN_NOTES_ERR_PURGED;
	err = fzn_notes_claim_key(store, fzn_record_subject(rec), fzn_record_issuer(rec), key);
	if (err != FZN_NOTES_OK)
		return err;

	err = load_key(store, key, held, sizeof(held), &held_len, &held_rec);
	if (err == FZN_NOTES_OK) {
		const uint8_t *bytes = held + FZN_PERSIST_HEAD_LEN;

		/* SUPERSESSION, BEFORE ANYTHING IS WRITTEN. */
		if (fzn_record_seq(rec) == fzn_record_seq(held_rec)
		    && !(held_len == record_len && memcmp(bytes, record, record_len) == 0))
			return FZN_NOTES_ERR_EQUIVOCATION;
		if (fzn_record_seq(rec) <= fzn_record_seq(held_rec)) {
			/* A VERSION COME AFTER THE ONE THAT SUPERSEDED IT, sec 1883: a
			 * host told of the newest first, as a round tells it, kept no
			 * earlier one, whichever came later. */
			if (store->history && fzn_record_seq(rec) < fzn_record_seq(held_rec))
				history_keep(store, record, record_len, 1);
			return FZN_NOTES_OK;
		}
		/* THE VERSION SUPERSEDED, KEPT, sec 581. */
		if (store->history)
			history_keep(store, bytes, held_len, 0);
	} else if (err == FZN_NOTES_ERR_ABSENT) {
		/* A NEW CLAIM, AND THE BOUND IS CHECKED BEFORE IT IS WRITTEN. A
		 * backend holding more than the bound fails the list, which
		 * refuses too. */
		size_t bound = store->bound ? store->bound : FZN_NOTES_MAX;

		/* WELL UNDER IT, a backend can say so without reading every claim, which
		 * was the square of a first pull, sec 945. At the bound, the list decides. */
		if (!store->at_most || !store->at_most(store->at_most_ctx, &count) || count >= bound) {
			if (fzn_notes_claims_all(store, &keys, &keys_room, &count) != FZN_NOTES_OK)
				return FZN_NOTES_ERR_FULL;
			if (count >= bound)
				return FZN_NOTES_ERR_FULL;
		}
	}
	/* SHAPE falls through: a held record that will not open is damage, and
	 * damage must not freeze a note against a good record replacing it. */

	if (fzn_persist_head_write(blob, sizeof(blob), record_len, FZN_PERSIST_BLOB_NOTE)
	    != FZN_PERSIST_OK)
		return FZN_NOTES_ERR_MALFORMED;
	memcpy(blob + FZN_PERSIST_HEAD_LEN, record, record_len);
	if (!store->ops->save(store->ops->ctx, FZN_PERSIST_NOTE, key, blob,
	                      FZN_PERSIST_HEAD_LEN + record_len))
		return FZN_NOTES_ERR_BACKEND;
	if (wrote)
		*wrote = 1;
	if (store->history)
		history_over(store, policy, rec, record, record_len);
	/* A VERSION FILED IS TOLD, sec 2023: a version not trashed of a note
	 * being emptied, changed on another device or restored there, withdraws
	 * the purge (`fzn_notes_purge_filed`), and the note is listed again. */
	if (store->filed)
		store->filed(store, rec);
	return FZN_NOTES_OK;
}

fzn_notes_err_t fzn_notes_get_key(const fzn_notes_store_t *store,
                                  const uint8_t key[FZN_PUBKEY_LEN], uint8_t *out, size_t cap,
                                  size_t *out_len)
{
	static uint8_t blob[NOTE_BLOB_MAX];
	uint8_t check[FZN_PUBKEY_LEN];
	fzn_record_t rec;
	size_t len = 0;
	fzn_notes_err_t err;

	if (!store || !store->ops || !key || !out || !out_len)
		return FZN_NOTES_ERR_MALFORMED;
	err = load_key(store, key, blob, sizeof(blob), &len, &rec);
	if (err != FZN_NOTES_OK)
		return err;
	/* WHAT CAME BACK MUST BE FILED WHERE IT IS: its own (id, writer) must
	 * hash to the key it was found under, or the backend handed back
	 * another claim's record -- perhaps perfectly well signed. */
	err = fzn_notes_claim_key(store, fzn_record_subject(rec), fzn_record_issuer(rec), check);
	if (err != FZN_NOTES_OK)
		return err;
	if (!fzn_ct_memeq(check, key, FZN_PUBKEY_LEN))
		return FZN_NOTES_ERR_SHAPE;
	if (cap < len)
		return FZN_NOTES_ERR_MALFORMED;
	memcpy(out, blob + FZN_PERSIST_HEAD_LEN, len);
	*out_len = len;
	return FZN_NOTES_OK;
}

fzn_notes_err_t fzn_notes_get(const fzn_notes_store_t *store, const uint8_t id[FZN_SUBJECT_LEN],
                              const uint8_t issuer[FZN_PUBKEY_LEN], uint8_t *out, size_t cap,
                              size_t *out_len)
{
	uint8_t key[FZN_PUBKEY_LEN];
	fzn_notes_err_t err = fzn_notes_claim_key(store, id, issuer, key);

	if (err != FZN_NOTES_OK)
		return err;
	return fzn_notes_get_key(store, key, out, cap, out_len);
}

#define PURGED_BODY 1u
#define PURGED_BLOB ((size_t)FZN_PERSIST_HEAD_LEN + PURGED_BODY)

fzn_notes_err_t fzn_notes_mark_purged(const fzn_notes_store_t *store,
                                      const uint8_t id[FZN_SUBJECT_LEN])
{
	uint8_t blob[PURGED_BLOB];

	if (!store || !store->ops || !store->ops->save || !id)
		return FZN_NOTES_ERR_MALFORMED;
	/* ONCE: a mark held already is a purge this host has told of, and the
	 * retries an erase is owed must not tell it again. */
	if (fzn_notes_purged(store, id))
		return FZN_NOTES_OK;
	/* WHAT ONLY THE NOTE NAMES goes first, sec 1645: after the mark its
	 * text no longer reads. A crash between leaves a note being purged
	 * anyway, its erase retried, and what was let go asked again for
	 * nothing. */
	if (store->purging)
		store->purging(store->purging_ctx, id);
	if (fzn_persist_head_write(blob, sizeof(blob), PURGED_BODY, FZN_PERSIST_BLOB_NOTE_PURGED)
	    != FZN_PERSIST_OK)
		return FZN_NOTES_ERR_MALFORMED;
	blob[FZN_PERSIST_HEAD_LEN] = 1u;
	if (!store->ops->save(store->ops->ctx, FZN_PERSIST_NOTE_PURGED, id, blob, sizeof(blob)))
		return FZN_NOTES_ERR_BACKEND;
	/* ITS HISTORY GOES WITH IT, sec 581: a purge leaves nothing of the
	 * note, and no version can be kept after, `fzn_notes_put` refusing a
	 * purged note before it supersedes anything. */
	if (fzn_notes_history_forget(store, id) != FZN_NOTES_OK)
		return FZN_NOTES_ERR_BACKEND;
	if (store->purged)
		store->purged(store->purged_ctx, id);
	return FZN_NOTES_OK;
}

int fzn_notes_purged(const fzn_notes_store_t *store, const uint8_t id[FZN_SUBJECT_LEN])
{
	uint8_t blob[PURGED_BLOB + 1u];
	size_t len = 0;

	if (!store || !store->ops || !store->ops->load || !id)
		return 0;
	if (!store->ops->load(store->ops->ctx, FZN_PERSIST_NOTE_PURGED, id, blob, sizeof(blob),
	                      &len))
		return 0;
	/* ANY ROW IS A MARK: one that will not read as one is still a note a
	 * user asked to be gone. */
	(void)fzn_persist_head_check(blob, len, PURGED_BODY, FZN_PERSIST_BLOB_NOTE_PURGED);
	return 1;
}

#define WRAP_BLOB ((size_t)FZN_PERSIST_HEAD_LEN + FZN_NOTE_WRAP_KEY_LEN)

fzn_notes_err_t fzn_notes_wrap_get(const fzn_notes_store_t *store,
                                   const uint8_t id[FZN_SUBJECT_LEN],
                                   uint8_t out[FZN_NOTE_WRAP_KEY_LEN])
{
	uint8_t blob[WRAP_BLOB + 1u];
	size_t len = 0;

	if (!store || !store->ops || !store->ops->load || !id || !out)
		return FZN_NOTES_ERR_MALFORMED;
	if (!store->ops->load(store->ops->ctx, FZN_PERSIST_NOTE_WRAP, id, blob, sizeof(blob), &len))
		return FZN_NOTES_ERR_ABSENT;
	if (fzn_persist_head_check(blob, len, FZN_NOTE_WRAP_KEY_LEN, FZN_PERSIST_BLOB_NOTE_WRAP)
	    != FZN_PERSIST_OK)
		return FZN_NOTES_ERR_SHAPE;
	memcpy(out, blob + FZN_PERSIST_HEAD_LEN, FZN_NOTE_WRAP_KEY_LEN);
	memset(blob, 0, sizeof(blob));
	return FZN_NOTES_OK;
}

fzn_notes_err_t fzn_notes_wrap_put(const fzn_notes_store_t *store,
                                   const uint8_t id[FZN_SUBJECT_LEN],
                                   const uint8_t key[FZN_NOTE_WRAP_KEY_LEN])
{
	uint8_t blob[WRAP_BLOB], held[FZN_NOTE_WRAP_KEY_LEN];
	fzn_notes_err_t err;
	int same;

	if (!store || !store->ops || !store->ops->save || !id || !key)
		return FZN_NOTES_ERR_MALFORMED;
	if (fzn_notes_purged(store, id))
		return FZN_NOTES_ERR_PURGED;
	err = fzn_notes_wrap_get(store, id, held);
	if (err == FZN_NOTES_OK) {
		same = fzn_ct_memeq(held, key, sizeof(held));
		memset(held, 0, sizeof(held));
		return same ? FZN_NOTES_OK : FZN_NOTES_ERR_EQUIVOCATION;
	}
	if (err != FZN_NOTES_ERR_ABSENT)
		return err;
	if (fzn_persist_head_write(blob, sizeof(blob), FZN_NOTE_WRAP_KEY_LEN,
	                           FZN_PERSIST_BLOB_NOTE_WRAP)
	    != FZN_PERSIST_OK)
		return FZN_NOTES_ERR_MALFORMED;
	memcpy(blob + FZN_PERSIST_HEAD_LEN, key, FZN_NOTE_WRAP_KEY_LEN);
	err = store->ops->save(store->ops->ctx, FZN_PERSIST_NOTE_WRAP, id, blob, sizeof(blob))
	              ? FZN_NOTES_OK
	              : FZN_NOTES_ERR_BACKEND;
	memset(blob, 0, sizeof(blob));
	return err;
}

fzn_notes_err_t fzn_notes_wrap_erase(const fzn_notes_store_t *store,
                                     const uint8_t id[FZN_SUBJECT_LEN])
{
	uint8_t held[FZN_NOTE_WRAP_KEY_LEN];
	fzn_notes_err_t err;

	if (!store || !store->ops || !id)
		return FZN_NOTES_ERR_MALFORMED;
	err = fzn_notes_wrap_get(store, id, held);
	memset(held, 0, sizeof(held));
	if (err == FZN_NOTES_ERR_ABSENT)
		return FZN_NOTES_OK;
	if (!store->ops->remove)
		return FZN_NOTES_ERR_UNSUPPORTED;
	return store->ops->remove(store->ops->ctx, FZN_PERSIST_NOTE_WRAP, id) ? FZN_NOTES_OK
	                                                                      : FZN_NOTES_ERR_BACKEND;
}

fzn_notes_err_t fzn_notes_erase(const fzn_notes_store_t *store,
                                const uint8_t id[FZN_SUBJECT_LEN],
                                const uint8_t issuer[FZN_PUBKEY_LEN])
{
	uint8_t key[FZN_PUBKEY_LEN];
	fzn_notes_err_t err = fzn_notes_claim_key(store, id, issuer, key);

	if (err != FZN_NOTES_OK)
		return err;
	if (!store->ops->remove)
		return FZN_NOTES_ERR_UNSUPPORTED;
	if (!store->ops->remove(store->ops->ctx, FZN_PERSIST_NOTE, key))
		return FZN_NOTES_ERR_BACKEND;
	return FZN_NOTES_OK;
}
