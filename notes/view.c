/* See view.h. */

#include "view.h"
#include "../node/scratch.h"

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

/* WHERE EACH LOADED CLAIM'S RECORD IS in the arena, while a load folds. */
struct held_at {
	uint32_t at, len;
};

static const fzn_tree_node_t *by_id_nodes;

static int by_id(const void *a, const void *b)
{
	const uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
	int cmp = memcmp(by_id_nodes[x].id, by_id_nodes[y].id, FZN_TREE_ID_LEN);

	return cmp ? cmp : (x > y) - (x < y);
}

/* FOLD what another claim of the same note was written over, sec 1987: the
 * claims sorted by note, and in each note held more than once, a claim whose
 * record's hash another names among its bases is marked in `gone`. Where every
 * claim of a note is named, none is: nobody holding both could write that. 0
 * when there is no memory to look, and nothing is folded. */
static int fold(const fzn_notes_store_t *store, fzn_notes_view_t *view,
                const struct held_at *where, uint8_t *gone)
{
	static uint32_t *idx;
	static size_t idx_cap;
	static uint8_t (*hashes)[FZN_NOTE_BASE_LEN];
	static size_t hashes_cap;
	static fzn_note_meta_t *metas;
	static size_t metas_cap;
	size_t i, end, j, k, b;

	if (!rows_for(&idx, &idx_cap, view->count, sizeof(*idx)))
		return 0;
	for (i = 0; i < view->count; i++)
		idx[i] = (uint32_t)i;
	by_id_nodes = view->nodes;
	qsort(idx, view->count, sizeof(*idx), by_id);
	for (i = 0; i < view->count; i = end) {
		size_t n, folded = 0;

		for (end = i + 1u; end < view->count
		     && memcmp(view->nodes[idx[end]].id, view->nodes[idx[i]].id, FZN_TREE_ID_LEN) == 0;
		     end++)
			;
		n = end - i;
		if (n < 2u)
			continue;
		if (!rows_for(&hashes, &hashes_cap, n, sizeof(*hashes))
		    || !rows_for(&metas, &metas_cap, n, sizeof(*metas)))
			return 0;
		for (j = 0; j < n; j++) {
			uint8_t h[FZN_PUBKEY_LEN];
			const fzn_tree_node_t *node = &view->nodes[idx[i + j]];

			/* THE HASH THE STORE KEEPS A VERSION UNDER, its first bytes. */
			if (!store->hash->hash(store->hash->ctx, h, sizeof(h), view->arena + where[idx[i + j]].at,
			                       where[idx[i + j]].len))
				return 0;
			memcpy(hashes[j], h, FZN_NOTE_BASE_LEN);
			if (fzn_note_meta_open(node->content_type, node->content, node->content_len, &metas[j])
			    != FZN_NOTE_OK)
				metas[j].base_count = 0;
		}
		for (j = 0; j < n; j++)
			for (k = 0; k < n && !gone[idx[i + j]]; k++) {
				if (k == j)
					continue;
				for (b = 0; b < metas[k].base_count; b++)
					if (memcmp(metas[k].bases[b], hashes[j], FZN_NOTE_BASE_LEN) == 0) {
						gone[idx[i + j]] = 1u;
						folded++;
						break;
					}
			}
		if (folded == n)
			for (j = 0; j < n; j++)
				gone[idx[i + j]] = 0u;
	}
	return 1;
}

fzn_notes_err_t fzn_notes_view_load(const fzn_notes_store_t *store, fzn_notes_view_t *view)
{
	/* WHERE EACH RECORD IS, and which fold (sec 1987), grown as the keys are. */
	static struct held_at *where;
	static size_t where_cap;
	static uint8_t *gone;
	static size_t gone_cap;
	/* GROWN TO THE NOTES THERE ARE (sec 1826): none held, a few hundred bytes. */
	static uint8_t (*keys)[FZN_PUBKEY_LEN];
	static size_t keys_room;
	fzn_tree_walk_t walk;
	size_t count = 0, i;
	fzn_notes_err_t err;
	uint64_t stamp;


	if (!store || !view)
		return FZN_NOTES_ERR_MALFORMED;
	/* NOTHING WRITTEN SINCE, sec 928: as loaded. */
	stamp = store->stamp ? store->stamp(store->stamp_ctx) : 0u;
	if (store->stamp && view->loaded_from == store->ops && view->loaded_at == stamp)
		return FZN_NOTES_OK;
	view->loaded_from = NULL;
	view->generation++;
	view->arena_used = 0;
	view->count = 0;
	view->unreadable = 0;
	view->folded = 0;
	memset(view->mark, 0, sizeof(view->mark));
	err = fzn_notes_claims_all(store, &keys, &keys_room, &count);
	if (err != FZN_NOTES_OK)
		return err;
	if (!rows_for(&where, &where_cap, count, sizeof(*where)) || !rows_for(&gone, &gone_cap, count, 1u))
		return FZN_NOTES_ERR_BACKEND;

	for (i = 0; i < count; i++) {
		uint8_t *slot = view->arena + view->arena_used;
		size_t got = 0;
		fzn_record_t rec;
		fzn_tree_node_t node;

		/* THE ARENA HOLDS EVERY CLAIM AT FULL SIZE, so this cannot run
		 * out for a store within its bound; checked anyway, since a
		 * truncated traversal would fall on the user with most notes. */
		if (sizeof(view->arena) - view->arena_used < (size_t)FZN_RECORD_MAX_LEN)
			return FZN_NOTES_ERR_FULL;
		if (fzn_notes_get_key(store, keys[i], slot, FZN_RECORD_MAX_LEN, &got) != FZN_NOTES_OK
		    || fzn_record_open(slot, got, &rec) != FZN_RECORD_OK
		    || fzn_record_kind(rec) != FZN_NOTE_KIND
		    || fzn_tree_open(rec, &node) != FZN_TREE_OK) {
			view->unreadable++;
			continue;
		}
		where[view->count].at = (uint32_t)view->arena_used;
		where[view->count].len = (uint32_t)got;
		view->arena_used += got;
		view->nodes[view->count] = node;
		view->writers[view->count] = fzn_record_issuer(rec);
		view->count++;
	}
	/* WHAT ANOTHER CLAIM WAS WRITTEN OVER, LEFT OUT, sec 1987: the claims
	 * left keep their order, so a note's two versions stand as they were
	 * read. No memory to look folds nothing, and shows every version. */
	if (view->count > 1u) {
		memset(gone, 0, view->count);
		if (fold(store, view, where, gone)) {
			size_t kept = 0;

			for (i = 0; i < view->count; i++) {
				if (gone[i]) {
					view->folded++;
					continue;
				}
				view->nodes[kept] = view->nodes[i];
				view->writers[kept] = view->writers[i];
				kept++;
			}
			view->count = kept;
		}
	}
	if (view->count > 0u
	    && fzn_tree_reachable_ordered(view->nodes, view->count, view->mark, sizeof(view->mark),
	                                  view->order, view->queue, FZN_NOTES_MAX, &walk)
	               != FZN_TREE_OK)
		return FZN_NOTES_ERR_MALFORMED;
	if (store->stamp) {
		view->loaded_from = store->ops;
		view->loaded_at = stamp;
	}
	return FZN_NOTES_OK;
}

int fzn_notes_view_took(const fzn_notes_store_t *store, fzn_notes_view_t *view, uint64_t stamp,
                        const uint8_t *record, size_t len)
{
	uint8_t *slot;
	fzn_record_t rec;
	fzn_tree_node_t node;
	size_t i;

	if (!store || !view || !record || !store->stamp || view->loaded_from != store->ops
	    || view->loaded_at != stamp || view->count >= FZN_NOTES_MAX
	    || sizeof(view->arena) - view->arena_used < len)
		return 0;
	slot = view->arena + view->arena_used;
	memcpy(slot, record, len);
	if (fzn_record_open(slot, len, &rec) != FZN_RECORD_OK
	    || fzn_record_kind(rec) != FZN_NOTE_KIND || fzn_tree_open(rec, &node) != FZN_TREE_OK)
		return 0;
	/* A NODE HELD UNDER ITS ID already is not a new note: read afresh. */
	for (i = 0; i < view->count; i++)
		if (memcmp(view->nodes[i].id, node.id, FZN_TREE_ID_LEN) == 0) {
			view->loaded_from = NULL;
			return 0;
		}
	view->mark[view->count] = fzn_tree_is_root(node.parent) ? 1u : 0u;
	for (i = 0; i < view->count && !view->mark[view->count]; i++)
		if (view->mark[i] && memcmp(view->nodes[i].id, node.parent, FZN_TREE_ID_LEN) == 0)
			view->mark[view->count] = 1u;
	view->arena_used += len;
	view->nodes[view->count] = node;
	view->writers[view->count] = fzn_record_issuer(rec);
	view->count++;
	view->generation++;
	view->loaded_at = store->stamp(store->stamp_ctx);
	return 1;
}

fzn_notes_err_t fzn_notes_children(const fzn_notes_view_t *view,
                                   const uint8_t parent[FZN_TREE_ID_LEN],
                                   const fzn_tree_node_t **out, size_t cap, size_t *count,
                                   int *truncated)
{
	fzn_tree_walk_t walk;

	if (!view || !parent || !out || !count)
		return FZN_NOTES_ERR_MALFORMED;
	*count = 0;
	if (truncated)
		*truncated = 0;
	if (view->count == 0u)
		return FZN_NOTES_OK;
	if (fzn_tree_children(view->nodes, view->count, parent, out, cap, &walk) != FZN_TREE_OK)
		return FZN_NOTES_ERR_MALFORMED;
	*count = walk.emitted;
	if (truncated)
		*truncated = walk.truncated;
	return FZN_NOTES_OK;
}

fzn_notes_err_t fzn_notes_top_level(const fzn_notes_view_t *view, const fzn_tree_node_t **out,
                                    size_t cap, size_t *count, int *truncated)
{
	static const uint8_t root[FZN_TREE_ID_LEN];
	size_t n = 0, i;
	int cut = 0;
	fzn_notes_err_t err;

	if (!view || !out || !count)
		return FZN_NOTES_ERR_MALFORMED;
	err = fzn_notes_children(view, root, out, cap, &n, &cut);
	if (err != FZN_NOTES_OK)
		return err;
	/* WHAT THE ROOT CANNOT REACH, after its children: a node in a cycle
	 * or waiting for its parent is shown here rather than nowhere. */
	for (i = 0; i < view->count && !cut; i++) {
		if (view->mark[i])
			continue;
		if (n >= cap) {
			cut = 1;
			break;
		}
		out[n++] = &view->nodes[i];
	}
	*count = n;
	if (truncated)
		*truncated = cut;
	return FZN_NOTES_OK;
}

int fzn_notes_reachable(const fzn_notes_view_t *view, size_t i)
{
	return view && i < view->count && view->mark[i] != 0u;
}

static int claim_cmp(const void *a, const void *b)
{
	const fzn_tree_node_t *x = *(const fzn_tree_node_t *const *)a;
	const fzn_tree_node_t *y = *(const fzn_tree_node_t *const *)b;
	int cmp = memcmp(x->id, y->id, FZN_TREE_ID_LEN);

	return cmp ? cmp : memcmp(x->parent, y->parent, FZN_TREE_ID_LEN);
}

/* THE CLAIMS SORTED, so one note's stand together, its parents in order: every pair
 * compared cost two thirds of a page at 3000 notes, sec 940. */
size_t fzn_notes_contested(const fzn_notes_view_t *view, uint8_t (*out)[FZN_TREE_ID_LEN],
                           size_t cap)
{
	/* GROWN TO THE VIEW'S NOTES (sec 1826). */
	static const fzn_tree_node_t **claims;
	static size_t claims_cap;
	size_t found = 0, i, end;

	if (!view || !rows_for(&claims, &claims_cap, view->count, sizeof(*claims)))
		return 0;
	for (i = 0; i < view->count; i++)
		claims[i] = &view->nodes[i];
	if (view->count > 1u)
		qsort(claims, view->count, sizeof(claims[0]), claim_cmp);
	for (i = 0; i < view->count; i = end) {
		const uint8_t *id = claims[i]->id;

		for (end = i + 1u;
		     end < view->count && memcmp(claims[end]->id, id, FZN_TREE_ID_LEN) == 0; end++)
			;
		/* ONE CLAIM LEFT is the note as its writers last agreed it; two
		 * are two versions neither written over the other, wherever they
		 * put it (sec 1987). Before, two under one parent were "two
		 * writers agreeing", and a note changed on two devices showed
		 * twice with nothing said. */
		if (end - i < 2u)
			continue;
		if (out && found < cap)
			memcpy(out[found], id, FZN_TREE_ID_LEN);
		found++;
	}
	return found;
}
