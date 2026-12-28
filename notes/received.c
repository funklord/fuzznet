/* See received.h. */

#include "received.h"
#include "../wire/generated/persist_wire.h"
#include "../wire/generated/persist_wire_build.h"
#include "../node/scratch.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ROOM FOR `need` ROWS of `size` in `*table`, grown to it (sec 1826): a view of
 * no notes takes none. 0 without memory. */
static int rows_for(void *table, size_t *cap, size_t need, size_t size)
{
	void **t = (void **)table, *more;

	if (need <= *cap && *t) {
		fzn_scratch_used(t, cap);
		return 1;
	}
	if (!(more = realloc(*t, (need ? need : 1u) * size)))
		return 0;
	*t = more;
	*cap = need ? need : 1u;
	/* SCRATCH, given back idle (sec 1828): filled before every read. */
	fzn_scratch_used(t, cap);
	return 1;
}

/* Sixteen bytes, as this tree's other derivation labels are. */
static const char ROW_LABEL[16] = "fuzznet-recvd-v1";
/* A sharer's wrap key for a note, sec 520: its own label, so no wrap row is
 * ever a note row's key, nor one sharer's another's. */
static const char WRAP_LABEL[16] = "fuzznet-rcvwrap1";

static int wrap_key_of(const fzn_hash_ops_t *hash, const uint8_t sharer[FZN_PUBKEY_LEN],
                       const uint8_t id[FZN_PUBKEY_LEN], uint8_t out[FZN_PUBKEY_LEN])
{
	uint8_t input[sizeof(WRAP_LABEL) + (2u * FZN_PUBKEY_LEN)];

	memcpy(input, WRAP_LABEL, sizeof(WRAP_LABEL));
	memcpy(input + sizeof(WRAP_LABEL), sharer, FZN_PUBKEY_LEN);
	memcpy(input + sizeof(WRAP_LABEL) + FZN_PUBKEY_LEN, id, FZN_PUBKEY_LEN);
	return hash->hash(hash->ctx, out, FZN_PUBKEY_LEN, input, sizeof(input));
}

#define PREFIX_LEN (2u * FZN_PUBKEY_LEN) /* sharer | claim key */
#define ROW_MAX ((size_t)FZN_PERSIST_HEAD_LEN + PREFIX_LEN + FZN_RECORD_MAX_LEN)

static int row_key(const fzn_notes_received_t *seam, const uint8_t claim[FZN_PUBKEY_LEN],
                   uint8_t out[FZN_PUBKEY_LEN])
{
	uint8_t input[sizeof(ROW_LABEL) + PREFIX_LEN];

	memcpy(input, ROW_LABEL, sizeof(ROW_LABEL));
	memcpy(input + sizeof(ROW_LABEL), seam->sharer, FZN_PUBKEY_LEN);
	memcpy(input + sizeof(ROW_LABEL) + FZN_PUBKEY_LEN, claim, FZN_PUBKEY_LEN);
	return seam->hash->hash(seam->hash->ctx, out, FZN_PUBKEY_LEN, input, sizeof(input));
}

/* A row as it is stored, checked to be a SHARED_NOTE blob; its record is
 * the bytes past the prefix. */
/* MOVES WITH ANY SHARED ROW WRITTEN, by whichever sharer: all three writes are here. */
static uint64_t rows_written;
/* And every wrap key, which makes a row readable. */
static uint64_t keys_written;

/* EVERY ROW'S KEY, room on the heap at first use, sec 941: 64 MB a caller, and static
 * memory larger than RAM and swap is refused at exec. Each caller's its own, kept. */
static int rows_room(uint8_t (**keys)[FZN_PUBKEY_LEN])
{
	if (!*keys)
		*keys = malloc(FZN_NOTES_RECEIVED_ROWS * (size_t)FZN_PUBKEY_LEN);
	return *keys != NULL;
}

/* A ROW'S PARTS, read through the body's view, sec 1398: whose share,
 * which claim, and the record it holds. */
typedef struct {
	const uint8_t *sharer, *claim, *record;
	size_t record_len;
} shared_row_t;

static int row_read(const fzn_persist_ops_t *base, const uint8_t key[FZN_PUBKEY_LEN],
                    uint8_t *row, size_t *len, shared_row_t *r)
{
	situ_msg_t m;
	situ_view_t b;

	*len = 0;
	if (!base->load(base->ctx, FZN_PERSIST_SHARED_NOTE, key, row, ROW_MAX, len)
	    || *len <= FZN_PERSIST_HEAD_LEN + PREFIX_LEN || *len > ROW_MAX
	    || fzn_persist_head_check(row, *len, *len - FZN_PERSIST_HEAD_LEN,
	                              FZN_PERSIST_BLOB_SHARED_NOTE)
	               != FZN_PERSIST_OK)
		return 0;
	situ_msg_init(&m, row, (uint32_t)*len);
	if (fzn_persist_wire_fzn_persist_shared_note_body_view(&m, FZN_PERSIST_HEAD_LEN, (uint32_t)(*len - FZN_PERSIST_HEAD_LEN), &b)
	    != SITU_OK)
		return 0;
	r->sharer = fzn_persist_wire_fzn_persist_shared_note_body_sharer_ptr(b);
	r->claim = fzn_persist_wire_fzn_persist_shared_note_body_claim_ptr(b);
	r->record = fzn_persist_wire_fzn_persist_shared_note_body_record_ptr(b);
	r->record_len = fzn_persist_wire_fzn_persist_shared_note_body_record_len(b);
	return 1;
}

static int seam_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                     size_t cap, size_t *len)
{
	const fzn_notes_received_t *seam = (const fzn_notes_received_t *)ctx;
	static uint8_t row[ROW_MAX];
	shared_row_t r;
	uint8_t key[FZN_PUBKEY_LEN];
	size_t n = 0;

	/* A WRAP KEY THE SHARER GAVE, sec 520, filed apart from this node's
	 * own under a key of the sharer and the note. */
	if (slot == FZN_PERSIST_NOTE_WRAP) {
		if (!subject || !wrap_key_of(seam->hash, seam->sharer, subject, key))
			return 0;
		return seam->base->load(seam->base->ctx, FZN_PERSIST_NOTE_WRAP, key, out, cap, len);
	}
	/* NOTHING BUT NOTES AND THEIR WRAP KEYS: no purge, no partner is held
	 * in a sharer's tree, so each reads absent. */
	if (slot != FZN_PERSIST_NOTE || !subject || !row_key(seam, subject, key)
	    || !row_read(seam->base, key, row, &n, &r))
		return 0;
	/* THE ROW IT SAYS IT IS: this sharer's, this claim's. */
	if (memcmp(r.sharer, seam->sharer, FZN_PUBKEY_LEN) != 0
	    || memcmp(r.claim, subject, FZN_PUBKEY_LEN) != 0)
		return 0;
	if (fzn_persist_head_write(out, cap, r.record_len, FZN_PERSIST_BLOB_NOTE) != FZN_PERSIST_OK)
		return 0;
	memcpy(out + FZN_PERSIST_HEAD_LEN, r.record, r.record_len);
	*len = FZN_PERSIST_HEAD_LEN + r.record_len;
	return 1;
}

static int seam_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                     const uint8_t *bytes, size_t len)
{
	const fzn_notes_received_t *seam = (const fzn_notes_received_t *)ctx;
	static uint8_t row[ROW_MAX];
	uint8_t key[FZN_PUBKEY_LEN];
	size_t record_len;
	uint32_t wrote = 0;

	if (slot == FZN_PERSIST_NOTE_WRAP) {
		if (!subject || !bytes || !wrap_key_of(seam->hash, seam->sharer, subject, key))
			return 0;
		keys_written++;
		return seam->base->save(seam->base->ctx, FZN_PERSIST_NOTE_WRAP, key, bytes, len);
	}
	/* A SHARER'S TREE IS WRITTEN ONLY BY PULLING: a purge or a partner
	 * saved here would be this node acting in a tree it does not own. */
	if (slot != FZN_PERSIST_NOTE || !subject || !bytes || len <= FZN_PERSIST_HEAD_LEN
	    || fzn_persist_head_check(bytes, len, len - FZN_PERSIST_HEAD_LEN, FZN_PERSIST_BLOB_NOTE)
	               != FZN_PERSIST_OK)
		return 0;
	record_len = len - FZN_PERSIST_HEAD_LEN;
	/* THE BODY BUILT BY THE GENERATED BUILDER, sec 1398. */
	if (fzn_persist_head_write(row, sizeof(row), PREFIX_LEN + record_len,
	                           FZN_PERSIST_BLOB_SHARED_NOTE)
	            != FZN_PERSIST_OK
	    || !row_key(seam, subject, key)
	    || fzn_persist_wire_fzn_persist_shared_note_body_build(row + FZN_PERSIST_HEAD_LEN, (uint32_t)(PREFIX_LEN + record_len),
	                                               seam->sharer, subject, bytes + FZN_PERSIST_HEAD_LEN,
	                                               (uint32_t)record_len, &wrote)
	               != SITU_OK)
		return 0;
	rows_written++;
	return seam->base->save(seam->base->ctx, FZN_PERSIST_SHARED_NOTE, key, row,
	                        FZN_PERSIST_HEAD_LEN + PREFIX_LEN + record_len);
}

static int seam_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max,
                     size_t *count)
{
	const fzn_notes_received_t *seam = (const fzn_notes_received_t *)ctx;
	static uint8_t (*keys)[FZN_PUBKEY_LEN];
	static uint8_t row[ROW_MAX];
	uint8_t check[FZN_PUBKEY_LEN];
	size_t held = 0, i, n = 0, len;

	if (!count)
		return 0;
	*count = 0;
	if (slot != FZN_PERSIST_NOTE)
		return 1;
	if (!rows_room(&keys))
		return 0;
	if (!seam->base->list(seam->base->ctx, FZN_PERSIST_SHARED_NOTE, (uint8_t *)keys,
	                      FZN_NOTES_RECEIVED_ROWS, &held))
		return 0;
	for (i = 0; i < held; i++) {
		shared_row_t r;

		if (!row_read(seam->base, keys[i], row, &len, &r)
		    || memcmp(r.sharer, seam->sharer, FZN_PUBKEY_LEN) != 0)
			continue;
		/* FILED WHERE IT SAYS, or it is not listed: a row copied under
		 * another key would otherwise name a claim twice. */
		if (!row_key(seam, r.claim, check)
		    || memcmp(check, keys[i], FZN_PUBKEY_LEN) != 0)
			continue;
		/* TRUNCATION IS A FAILURE, as `persist.h` asks of every list. */
		if (n >= max)
			return 0;
		if (out)
			memcpy(out + (n * FZN_PUBKEY_LEN), r.claim, FZN_PUBKEY_LEN);
		n++;
	}
	*count = n;
	return 1;
}

/* NO MORE THAN THIS MANY CLAIMS: counted once a seam, and every shared row written
 * since taken as a new claim of this tree, whichever it was. sec 945. */
int fzn_notes_received_at_most(void *ctx, size_t *count)
{
	fzn_notes_received_t *seam = (fzn_notes_received_t *)ctx;

	if (!seam->counted) {
		if (!seam_list(ctx, FZN_PERSIST_NOTE, NULL, SIZE_MAX, &seam->claims))
			return 0;
		seam->counted = 1;
		seam->counted_at = rows_written;
	}
	*count = seam->claims + (size_t)(rows_written - seam->counted_at);
	return 1;
}

static int seam_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	const fzn_notes_received_t *seam = (const fzn_notes_received_t *)ctx;
	uint8_t key[FZN_PUBKEY_LEN];

	if (slot == FZN_PERSIST_NOTE_WRAP) {
		if (!subject || !seam->base->remove
		    || !wrap_key_of(seam->hash, seam->sharer, subject, key))
			return 0;
		return seam->base->remove(seam->base->ctx, FZN_PERSIST_NOTE_WRAP, key);
	}
	if (slot != FZN_PERSIST_NOTE)
		return 1; /* nothing else is held, so it is gone */
	if (!subject || !seam->base->remove || !row_key(seam, subject, key))
		return 0;
	rows_written++;
	return seam->base->remove(seam->base->ctx, FZN_PERSIST_SHARED_NOTE, key);
}

uint64_t fzn_notes_received_moved(void)
{
	return rows_written + keys_written;
}

uint64_t fzn_notes_received_stamp(void *ctx)
{
	const fzn_notes_received_t *seam = (const fzn_notes_received_t *)ctx;
	uint64_t who = 0;
	size_t i;

	for (i = 0; i < sizeof(who); i++)
		who = (who << 8) | seam->sharer[i];
	return rows_written ^ who;
}

fzn_notes_err_t fzn_notes_received_ops(fzn_notes_received_t *seam, const fzn_persist_ops_t *base,
                                       const fzn_hash_ops_t *hash,
                                       const uint8_t sharer[FZN_PUBKEY_LEN],
                                       fzn_persist_ops_t *ops)
{
	if (!seam || !base || !base->load || !base->save || !base->list || !hash || !hash->hash
	    || !sharer || !ops)
		return FZN_NOTES_ERR_MALFORMED;
	seam->base = base;
	seam->hash = hash;
	memcpy(seam->sharer, sharer, FZN_PUBKEY_LEN);
	seam->counted = 0;
	ops->load = seam_load;
	ops->save = seam_save;
	ops->list = seam_list;
	ops->remove = seam_remove;
	ops->ctx = seam;
	/* NO WALK OF ITS OWN: `fzn_persist_each` walks it through
	 * `seam_list`, which filters the base's rows by sharer. sec 704. */
	ops->each = NULL;
	/* NOR A STAMP: its rows are the base's, filtered. sec 971. */
	ops->stamp = NULL;
	return FZN_NOTES_OK;
}

fzn_notes_err_t fzn_notes_received_forget(const fzn_persist_ops_t *base,
                                          const fzn_hash_ops_t *hash,
                                          const uint8_t sharer[FZN_PUBKEY_LEN], size_t *removed)
{
	static uint8_t (*keys)[FZN_PUBKEY_LEN];
	static uint8_t row[ROW_MAX];
	size_t held = 0, i, n = 0, len;

	if (removed)
		*removed = 0;
	if (!rows_room(&keys))
		return FZN_NOTES_ERR_BACKEND;
	if (!base || !base->list || !base->load || !hash || !hash->hash || !sharer)
		return FZN_NOTES_ERR_MALFORMED;
	if (!base->remove)
		return FZN_NOTES_ERR_UNSUPPORTED;
	if (!base->list(base->ctx, FZN_PERSIST_SHARED_NOTE, (uint8_t *)keys, FZN_NOTES_RECEIVED_ROWS,
	                &held))
		return FZN_NOTES_ERR_BACKEND;
	for (i = 0; i < held; i++) {
		fzn_record_t rec;
		uint8_t wrap_row[FZN_PUBKEY_LEN];
		shared_row_t r;

		if (!row_read(base, keys[i], row, &len, &r) || memcmp(r.sharer, sharer, FZN_PUBKEY_LEN) != 0)
			continue;
		/* ITS NOTE'S WRAP KEY FIRST, while the row still names the note:
		 * a key left with no row naming it could never be found again. So a
		 * refused removal stops here, the row kept to name it, sec 746: it
		 * was ignored, and the row went regardless. */
		if (fzn_record_open(r.record, r.record_len, &rec)
		            == FZN_RECORD_OK
		    && wrap_key_of(hash, sharer, fzn_record_subject(rec), wrap_row)
		    && !base->remove(base->ctx, FZN_PERSIST_NOTE_WRAP, wrap_row))
			break;
		rows_written++;
		if (!base->remove(base->ctx, FZN_PERSIST_SHARED_NOTE, keys[i]))
			break;
		n++;
	}
	if (removed)
		*removed = n;
	return i < held ? FZN_NOTES_ERR_BACKEND : FZN_NOTES_OK;
}

static int by_id(const void *a, const void *b)
{
	return memcmp((*(const fzn_tree_node_t *const *)a)->id,
	              (*(const fzn_tree_node_t *const *)b)->id, FZN_TREE_ID_LEN);
}

/* WHERE `id`'S FIRST CLAIM STANDS in `claims`, sorted by id; `count` when none does. */
static size_t first_claim(const fzn_tree_node_t *const *claims, size_t count, const uint8_t *id)
{
	size_t low = 0, high = count;

	while (low < high) {
		size_t mid = low + (high - low) / 2u;

		if (memcmp(claims[mid]->id, id, FZN_TREE_ID_LEN) < 0)
			low = mid + 1u;
		else
			high = mid;
	}
	return low < count && memcmp(claims[low]->id, id, FZN_TREE_ID_LEN) == 0 ? low : count;
}

/* THE CLAIMS SORTED, so a parent is looked up: asked of every claim, each page of a
 * sharer's tree cost the square of what it held, sec 942. */
size_t fzn_notes_received_roots(const fzn_notes_view_t *view, const fzn_tree_node_t **out,
                                size_t cap)
{
	/* GROWN TO THE VIEW'S NOTES (sec 1826). */
	static const fzn_tree_node_t **claims;
	static uint8_t *seen;
	static size_t claims_cap, seen_cap;
	size_t n = 0, i, k, at;

	if (!view || !out || !rows_for(&claims, &claims_cap, view->count, sizeof(*claims))
	    || !rows_for(&seen, &seen_cap, view->count, sizeof(*seen)))
		return 0;
	for (i = 0; i < view->count; i++)
		claims[i] = &view->nodes[i];
	if (view->count > 1u)
		qsort(claims, view->count, sizeof(claims[0]), by_id);
	memset(seen, 0, view->count);
	for (i = 0; i < view->count && n < cap; i++) {
		int parent_held = 0;

		/* ONCE, however many writers claim it. */
		at = first_claim(claims, view->count, view->nodes[i].id);
		if (seen[at])
			continue;
		seen[at] = 1u;
		/* ANY CLAIM ON THIS NOTE naming a held parent places it. */
		for (k = at; k < view->count && !parent_held
		             && memcmp(claims[k]->id, view->nodes[i].id, FZN_TREE_ID_LEN) == 0;
		     k++)
			parent_held = first_claim(claims, view->count, claims[k]->parent) != view->count;
		if (!parent_held)
			out[n++] = &view->nodes[i];
	}
	return n;
}

fzn_notes_err_t fzn_notes_received_sharers(const fzn_persist_ops_t *base,
                                           uint8_t (*out)[FZN_PUBKEY_LEN], size_t cap,
                                           size_t *count)
{
	static uint8_t (*keys)[FZN_PUBKEY_LEN];
	static uint8_t row[ROW_MAX];
	size_t held = 0, i, j, n = 0, len;

	if (!base || !base->list || !base->load || !out || !count)
		return FZN_NOTES_ERR_MALFORMED;
	*count = 0;
	if (!rows_room(&keys))
		return FZN_NOTES_ERR_BACKEND;
	if (!base->list(base->ctx, FZN_PERSIST_SHARED_NOTE, (uint8_t *)keys, FZN_NOTES_RECEIVED_ROWS,
	                &held))
		return FZN_NOTES_ERR_BACKEND;
	for (i = 0; i < held; i++) {
		int seen = 0;
		shared_row_t r;

		if (!row_read(base, keys[i], row, &len, &r))
			continue;
		for (j = 0; j < n && !seen; j++)
			seen = memcmp(out[j], r.sharer, FZN_PUBKEY_LEN) == 0;
		if (seen)
			continue;
		/* MORE SHARERS THAN ROOM is a failure, not a short answer: a
		 * caller keeping what they name would drop the rest's texts. */
		if (n >= cap)
			return FZN_NOTES_ERR_FULL;
		memcpy(out[n++], r.sharer, FZN_PUBKEY_LEN);
	}
	*count = n;
	return FZN_NOTES_OK;
}
