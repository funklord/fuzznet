/* See author.h. */

#include "author.h"
#include "../node/scratch.h"

#include <stdlib.h>
#include <string.h>

/* Where a new last child goes when there are none: room to insert before. */
#define FIRST_ORDER 1000u

/* A note as held: its placement and its meta. Its payload is opened only
 * when an edit changes it, into `payload`, and a note view over that buffer
 * is safe while the successor is built in others. */
typedef struct held {
	uint8_t parent[FZN_TREE_ID_LEN];
	uint64_t order;
	uint16_t content_type;
	fzn_note_meta_t meta;
} held_t;

/* The one payload buffer: opening the held note's, then writing the new. */
static uint8_t payload_in[FZN_NOTE_PAYLOAD_MAX];
static uint8_t payload_out[FZN_NOTE_PAYLOAD_MAX];

static int is_root(const uint8_t id[FZN_TREE_ID_LEN])
{
	static const uint8_t zero[FZN_TREE_ID_LEN];

	return memcmp(id, zero, FZN_TREE_ID_LEN) == 0;
}

static int author_ok(const fzn_notes_author_t *a)
{
	return a && a->store && a->view && a->issuer && a->sign && a->sign->sign && a->seal
	       && a->open && a->chain;
}

/* `ref`'s key wrapped, or unwrapped -- one operation -- under `id`'s wrap
 * key in `store`, into `out`. PENDING when the store holds none. sec 520. */
static fzn_notes_err_t wrapped(const fzn_notes_store_t *store, const uint8_t id[FZN_TREE_ID_LEN],
                               const fzn_note_blob_ref_t *ref, fzn_note_blob_ref_t *out)
{
	uint8_t wk[FZN_NOTE_WRAP_KEY_LEN];
	fzn_notes_err_t err = fzn_notes_wrap_get(store, id, wk);

	if (err == FZN_NOTES_ERR_ABSENT)
		return FZN_NOTES_ERR_PENDING;
	if (err != FZN_NOTES_OK)
		return err;
	*out = *ref;
	if (fzn_note_wrap(store->hash, wk, ref->root, ref->key, out->key) != FZN_NOTE_OK)
		err = FZN_NOTES_ERR_MALFORMED;
	memset(wk, 0, sizeof(wk));
	return err;
}

fzn_notes_err_t fzn_notes_read(const fzn_notes_store_t *store, fzn_notes_open_fn open,
                               void *ctx, const fzn_tree_node_t *node, fzn_note_meta_t *meta,
                               uint8_t *buf, size_t cap, fzn_note_t *out)
{
	fzn_note_blob_ref_t plain;
	fzn_notes_err_t err;
	size_t len = 0;
	int opened;

	if (!store || !node || !meta || !buf || !out)
		return FZN_NOTES_ERR_MALFORMED;
	if (fzn_note_meta_open(node->content_type, node->content, node->content_len, meta)
	    != FZN_NOTE_OK)
		return FZN_NOTES_ERR_SHAPE;
	if (!open)
		return FZN_NOTES_ERR_PENDING;
	err = wrapped(store, node->id, &meta->content, &plain);
	if (err != FZN_NOTES_OK)
		return err;
	opened = open(ctx, &plain, buf, cap, &len) && len == meta->content.length;
	memset(plain.key, 0, sizeof(plain.key));
	if (!opened)
		return FZN_NOTES_ERR_PENDING;
	return fzn_note_payload_open(buf, len, out) == FZN_NOTE_OK ? FZN_NOTES_OK
	                                                           : FZN_NOTES_ERR_SHAPE;
}

int fzn_notes_ref_of(const fzn_tree_node_t *node, fzn_note_blob_ref_t *ref)
{
	fzn_note_meta_t meta;

	if (!node || !ref
	    || fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta)
	               != FZN_NOTE_OK)
		return 0;
	*ref = meta.content;
	return 1;
}

/* An order after every child `parent` has, `id` aside -- so a note moved
 * within its own parent goes to the end rather than staying past itself. */
static fzn_notes_err_t order_after(const fzn_notes_view_t *view,
                                   const uint8_t parent[FZN_TREE_ID_LEN], const uint8_t *id,
                                   uint64_t *out)
{
	uint64_t high = 0;
	size_t i;
	int any = 0;
	fzn_tree_err_t err;

	for (i = 0; i < view->count; i++) {
		if (memcmp(view->nodes[i].parent, parent, FZN_TREE_ID_LEN) != 0)
			continue;
		if (id && memcmp(view->nodes[i].id, id, FZN_TREE_ID_LEN) == 0)
			continue;
		if (!any || view->nodes[i].order > high)
			high = view->nodes[i].order;
		any = 1;
	}
	if (!any) {
		*out = FIRST_ORDER;
		return FZN_NOTES_OK;
	}
	/* EXHAUSTED STILL WRITES A KEY, which ties and is ordered by id. */
	err = fzn_tree_order_between(high, UINT64_MAX, out);
	return err == FZN_TREE_OK || err == FZN_TREE_ORDER_EXHAUSTED ? FZN_NOTES_OK
	                                                             : FZN_NOTES_ERR_MALFORMED;
}

static fzn_notes_err_t take(const fzn_tree_node_t *node, held_t *h)
{
	memcpy(h->parent, node->parent, FZN_TREE_ID_LEN);
	h->order = node->order;
	h->content_type = node->content_type;
	/* A NOTE THIS BUILD CANNOT READ IS NOT EDITED. Writing its fields back
	 * as empty -- which is what an edit of unreadable content would do --
	 * deletes what a newer host wrote. fuzzypickles' edit took the
	 * placement and carried on; this refuses. */
	if (fzn_note_meta_open(node->content_type, node->content, node->content_len, &h->meta)
	    != FZN_NOTE_OK)
		return FZN_NOTES_ERR_SHAPE;
	return FZN_NOTES_OK;
}

/* The note `id` as the view shows it, sec 1987: the version `row` names
 * where it is set, else this host's own claim where that is one the view
 * shows, else the first. Before, this host's own claim came first even when
 * another device's edit had been written over it, so the next edit here
 * undid that one. */
/* WHOSE VERSION THE WRITE UNDER WAY IS OF, sec 2011: set by `held_note`,
 * read by `bases_of`, and cleared by every write, so a create -- which has
 * no version before it -- names none. */
static struct {
	int set;
	uint8_t writer[FZN_PUBKEY_LEN];
} edited;

static fzn_notes_err_t held_note(const fzn_notes_author_t *a, const uint8_t id[FZN_TREE_ID_LEN],
                                 held_t *h)
{
	const fzn_tree_node_t *first = NULL, *own = NULL, *nth = NULL, *chosen;
	const uint8_t *first_by = NULL, *nth_by = NULL;
	size_t i, seen = 0;
	fzn_notes_err_t err;

	edited.set = 0;
	err = fzn_notes_view_load(a->store, a->view);
	if (err != FZN_NOTES_OK)
		return err;
	for (i = 0; i < a->view->count; i++) {
		if (memcmp(a->view->nodes[i].id, id, FZN_TREE_ID_LEN) != 0)
			continue;
		if (!first) {
			first = &a->view->nodes[i];
			first_by = a->view->writers[i];
		}
		if (!own && memcmp(a->view->writers[i], a->issuer, FZN_PUBKEY_LEN) == 0)
			own = &a->view->nodes[i];
		if (++seen == a->row) {
			nth = &a->view->nodes[i];
			nth_by = a->view->writers[i];
		}
	}
	chosen = a->row ? nth : own ? own : first;
	if (!chosen)
		return FZN_NOTES_ERR_ABSENT;
	edited.set = 1;
	memcpy(edited.writer, a->row ? nth_by : own ? a->issuer : first_by, FZN_PUBKEY_LEN);
	return take(chosen, h);
}

int fzn_notes_version_of(const fzn_notes_store_t *store, const uint8_t id[FZN_TREE_ID_LEN],
                         const uint8_t writer[FZN_PUBKEY_LEN], uint8_t out[FZN_NOTE_BASE_LEN])
{
	static uint8_t record[FZN_RECORD_MAX_LEN];
	uint8_t h[FZN_PUBKEY_LEN];
	size_t len = 0;

	if (!store || !id || !writer || !out
	    || fzn_notes_get(store, id, writer, record, sizeof(record), &len) != FZN_NOTES_OK
	    || !store->hash->hash(store->hash->ctx, h, sizeof(h), record, len))
		return 0;
	memcpy(out, h, FZN_NOTE_BASE_LEN);
	return 1;
}

/* Whether the view shows `writer`'s claim on `id`: one no other names. */
static int shown_in(const fzn_notes_view_t *view, const uint8_t id[FZN_TREE_ID_LEN],
                    const uint8_t writer[FZN_PUBKEY_LEN])
{
	size_t i;

	for (i = 0; i < view->count; i++)
		if (memcmp(view->nodes[i].id, id, FZN_TREE_ID_LEN) == 0
		    && memcmp(view->writers[i], writer, FZN_PUBKEY_LEN) == 0)
			return 1;
	return 0;
}

/* WHAT THIS WRITE IS WRITTEN OVER, sec 1987: every claim on `id` another
 * admitted writer has here, by the first bytes of its record's hash -- the
 * row the store keeps a version under -- into `meta`'s bases. Folded ones
 * too, so a version written over stays so; and a version the view shows
 * beside the one edited, so an edit settles a conflict, as the person
 * making it was shown. At most FZN_NOTE_BASES_MAX: past that a claim not
 * named shows again, beside this one, and is said rather than lost. */
static void bases_of(const fzn_notes_author_t *a, const uint8_t id[FZN_TREE_ID_LEN],
                     fzn_note_meta_t *meta)
{
	uint8_t was[FZN_NOTE_BASE_LEN];
	size_t i;
	/* THE VERSION SEEN, sec 2011: where a client said which it saw, and the
	 * version edited is another writer's that is not it, that one came
	 * while the person typed. This host's own is a version this host wrote
	 * since -- the save's own first step, or another program here -- and
	 * is replaced whatever is named, one claim a writer. */
	const int seen_is_edited = !a->seen || !edited.set
	                           || memcmp(edited.writer, a->issuer, FZN_PUBKEY_LEN) == 0
	                           || (fzn_notes_version_of(a->store, id, edited.writer, was)
	                               && memcmp(was, a->seen, FZN_NOTE_BASE_LEN) == 0);

	meta->base_count = 0;
	for (i = 0; a->policy.spelled && a->policy.admitted && i < a->policy.admitted_count; i++) {
		const uint8_t *by = a->policy.admitted[i].key;
		uint8_t h[FZN_NOTE_BASE_LEN];

		if (memcmp(by, a->issuer, FZN_PUBKEY_LEN) == 0 || !fzn_notes_version_of(a->store, id, by, h))
			continue;
		/* A VERSION THE VIEW SHOWS, named only where it was seen: the one
		 * edited, and with a row named those beside it, which the person
		 * was shown as a conflict. Said nothing of what was seen, every
		 * one, as sec 1987 has it. Where the version edited came while
		 * somebody typed, none. A version already written over is named
		 * whatever was seen, so it stays so. */
		if (a->seen && shown_in(a->view, id, by)) {
			const int is_edited = edited.set && memcmp(edited.writer, by, FZN_PUBKEY_LEN) == 0;

			if (!seen_is_edited || (!is_edited && !a->row))
				continue;
		}
		if (meta->base_count >= FZN_NOTE_BASES_MAX)
			break;
		memcpy(meta->bases[meta->base_count++], h, FZN_NOTE_BASE_LEN);
	}
}

/* WHETHER THE INDEX WILL TAKE A RECORD of `id` from this host: its key in
 * the admitted set, and room for the claim -- held already, or a place left.
 * Asked before the chain, which cannot take a record back. */
static fzn_notes_err_t index_takes(const fzn_notes_author_t *a, const uint8_t id[FZN_TREE_ID_LEN])
{
	/* GROWN TO THE NOTES THERE ARE (sec 1826): none held, a few hundred bytes. */
	static uint8_t (*keys)[FZN_PUBKEY_LEN];
	static size_t keys_room;
	static uint8_t record[FZN_RECORD_MAX_LEN];
	size_t i, count = 0, len = 0;
	int admitted = 0;
	fzn_notes_err_t err;


	for (i = 0; a->policy.spelled && a->policy.admitted && i < a->policy.admitted_count; i++)
		admitted |= memcmp(a->policy.admitted[i].key, a->issuer, FZN_PUBKEY_LEN) == 0;
	if (!admitted)
		return FZN_NOTES_ERR_DENIED;
	if (fzn_notes_get(a->store, id, a->issuer, record, sizeof(record), &len) == FZN_NOTES_OK)
		return FZN_NOTES_OK;
	err = fzn_notes_claims_all(a->store, &keys, &keys_room, &count);
	if (err != FZN_NOTES_OK)
		return err;
	return count < FZN_NOTES_MAX ? FZN_NOTES_OK : FZN_NOTES_ERR_FULL;
}

/* Build, chain as this host's next note record, and put. */
/* THE CLAIM `write_note` LAST WROTE, for a view to take (sec 962). */
static const uint8_t *written_record;
static size_t written_len;

static fzn_notes_err_t write_note(const fzn_notes_author_t *a,
                                  const uint8_t id[FZN_TREE_ID_LEN],
                                  const uint8_t parent[FZN_TREE_ID_LEN], uint64_t order,
                                  uint16_t content_type, const fzn_note_meta_t *meta,
                                  uint64_t now_ms)
{
	static uint8_t content[FZN_NOTE_META_MAX];
	static uint8_t body[FZN_RECORD_BODY_MAX];
	static uint8_t record[FZN_RECORD_MAX_LEN];
	static fzn_note_meta_t over;
	size_t body_len = 0, record_len = 0, content_len = 0;
	int wrote = 0;

	written_len = 0;
	fzn_notes_err_t err;

	/* NAMING WHAT IT IS WRITTEN OVER, sec 1987, whatever the meta it was
	 * given named: that was what the version edited was written over. */
	over = *meta;
	bases_of(a, id, &over);
	edited.set = 0;
	if (fzn_note_meta_write_len(&over, content, sizeof(content), &content_len) != FZN_NOTE_OK
	    || fzn_tree_body(parent, order, content_type, content, content_len, body,
	                     sizeof(body), &body_len)
	               != FZN_TREE_OK)
		return FZN_NOTES_ERR_MALFORMED;
	/* THE CHAIN LAST, after everything that can refuse: a record in the
	 * history cannot be taken back, so one the index would not take is
	 * never made. */
	err = index_takes(a, id);
	if (err != FZN_NOTES_OK)
		return err;
	if (!a->chain(a->chain_ctx, a->issuer, a->sign, FZN_NOTE_KIND, id, body, body_len, now_ms,
	              record, sizeof(record), &record_len))
		return FZN_NOTES_ERR_BACKEND;
	err = fzn_notes_put(a->store, record, record_len, a->policy, a->sign, &wrote, NULL);
	if (err != FZN_NOTES_OK)
		return err;
	written_record = record;
	written_len = wrote ? record_len : 0u;
	/* A RECORD THE INDEX CALLS OLDER than the one it holds from this host
	 * is a store kept before sec 517, whose own records were numbered by a
	 * counter the chain starts below. It is not migrated: said, not
	 * dropped. */
	return wrote ? FZN_NOTES_OK : FZN_NOTES_ERR_SHAPE;
}

/* Seal `fields`' title, text and labels as a new blob, its reference into
 * `ref`, after checking the shape `content_type` requires. */
static fzn_notes_err_t seal_payload(const fzn_notes_author_t *a, uint16_t content_type,
                                    const fzn_note_t *fields, fzn_note_blob_ref_t *ref)
{
	size_t len = 0;
	fzn_note_err_t nerr;

	if (fzn_note_shape_ok(content_type, fields) != FZN_NOTE_OK)
		return FZN_NOTES_ERR_MALFORMED;
	nerr = fzn_note_payload_write(fields, payload_out, sizeof(payload_out), &len);
	if (nerr != FZN_NOTE_OK)
		return FZN_NOTES_ERR_MALFORMED;
	if (!a->seal(a->text_ctx, payload_out, len, ref))
		return FZN_NOTES_ERR_BACKEND;
	return FZN_NOTES_OK;
}

fzn_notes_err_t fzn_notes_create(const fzn_notes_author_t *author,
                                 const uint8_t parent[FZN_TREE_ID_LEN], uint16_t content_type,
                                 const fzn_note_t *fields, uint64_t now_ms,
                                 uint8_t id_out[FZN_TREE_ID_LEN])
{
	return fzn_notes_create_dated(author, parent, content_type, fields, now_ms, now_ms, now_ms, id_out);
}

fzn_notes_err_t fzn_notes_create_dated(const fzn_notes_author_t *author,
                                       const uint8_t parent[FZN_TREE_ID_LEN],
                                       uint16_t content_type, const fzn_note_t *fields,
                                       uint64_t created_at_ms, uint64_t edited_at_ms,
                                       uint64_t now_ms,
                                       uint8_t id_out[FZN_TREE_ID_LEN])
{
	fzn_note_meta_t meta;
	fzn_note_t content;
	uint64_t order = 0, stamp;
	fzn_notes_err_t err;

	if (!author_ok(author) || !author->rng || !author->rng->fill || !parent || !fields
	    || !id_out)
		return FZN_NOTES_ERR_MALFORMED;
	if (!fzn_note_type_writable(content_type))
		return FZN_NOTES_ERR_MALFORMED;
	if (fields->flags & (uint8_t)~FZN_NOTE_META_FLAGS_KNOWN)
		return FZN_NOTES_ERR_MALFORMED;
	/* THE CONTENT ALONE goes into the payload; flags and colour are the
	 * meta's. */
	memset(&content, 0, sizeof(content));
	content.title = fields->title;
	content.title_len = fields->title_len;
	content.text = fields->text;
	content.text_len = fields->text_len;
	content.labels = fields->labels;
	content.labels_len = fields->labels_len;
	memset(&meta, 0, sizeof(meta));
	meta.flags = fields->flags;
	meta.colour = fields->colour;
	meta.created_at_ms = created_at_ms ? created_at_ms : now_ms;
	meta.edited_at_ms = edited_at_ms && edited_at_ms < now_ms ? edited_at_ms : now_ms;
	if (!author->rng->fill(author->rng->ctx, id_out, FZN_TREE_ID_LEN))
		return FZN_NOTES_ERR_BACKEND;
	/* THE ALL-ZERO ID IS THE ROOT, which is not a node. */
	if (is_root(id_out))
		id_out[0] = 1u;
	/* THE WRAP KEY FIRST, sec 520, kept before anything names it: a record
	 * here must never wrap under a key this host does not hold. */
	{
		uint8_t wk[FZN_NOTE_WRAP_KEY_LEN];

		err = author->rng->fill(author->rng->ctx, wk, sizeof(wk))
		              ? fzn_notes_wrap_put(author->store, id_out, wk)
		              : FZN_NOTES_ERR_BACKEND;
		memset(wk, 0, sizeof(wk));
		if (err != FZN_NOTES_OK)
			return err;
	}
	err = seal_payload(author, content_type, &content, &meta.content);
	if (err == FZN_NOTES_OK)
		err = wrapped(author->store, id_out, &meta.content, &meta.content);
	if (err != FZN_NOTES_OK) {
		(void)fzn_notes_wrap_erase(author->store, id_out);
		return err;
	}
	err = fzn_notes_view_load(author->store, author->view);
	if (err != FZN_NOTES_OK)
		return err;
	stamp = author->store->stamp ? author->store->stamp(author->store->stamp_ctx) : 0u;
	err = order_after(author->view, parent, NULL, &order);
	if (err == FZN_NOTES_OK)
		err = write_note(author, id_out, parent, order, content_type, &meta, now_ms);
	/* THE VIEW KEPT CURRENT, sec 962: the claim just written taken into
	 * it, as the next add would otherwise read every claim again. */
	if (err == FZN_NOTES_OK)
		(void)fzn_notes_view_took(author->store, author->view, stamp, written_record,
		                          written_len);
	/* A NOTE NEVER WRITTEN keeps no wrap key behind it. */
	if (err != FZN_NOTES_OK)
		(void)fzn_notes_wrap_erase(author->store, id_out);
	return err;
}

fzn_notes_err_t fzn_notes_edit(const fzn_notes_author_t *author,
                               const uint8_t id[FZN_TREE_ID_LEN], unsigned which,
                               const fzn_note_t *with, uint8_t set, uint8_t clear,
                               uint64_t now_ms)
{
	static held_t h;
	fzn_note_meta_t meta;
	fzn_notes_err_t err;

	if (!author_ok(author) || !id)
		return FZN_NOTES_ERR_MALFORMED;
	if ((which & ~FZN_NOTES_EDIT_FIELDS) != 0u || (which && !with)
	    || (set & (uint8_t)~FZN_NOTES_EDIT_FLAGS) != 0u
	    || (clear & (uint8_t)~FZN_NOTES_EDIT_FLAGS) != 0u || (set & clear) != 0u
	    || (which == 0u && set == 0u && clear == 0u))
		return FZN_NOTES_ERR_MALFORMED;
	/* The root is not a node and has no record to supersede. */
	if (is_root(id))
		return FZN_NOTES_ERR_ABSENT;
	err = held_note(author, id, &h);
	if (err != FZN_NOTES_OK)
		return err;

	/* WHATEVER THIS EDIT DOES NOT NAME KEEPS WHAT THE NOTE SAID. */
	meta = h.meta;
	if (which & (FZN_NOTES_EDIT_TITLE | FZN_NOTES_EDIT_TEXT | FZN_NOTES_EDIT_LABELS)) {
		fzn_note_blob_ref_t plain;
		fzn_note_t content;
		size_t len = 0;
		int opened;

		/* THE HELD PAYLOAD, OPENED, so the fields this edit keeps are kept:
		 * a content edit of a note whose blob, or wrap key, is not here
		 * yet would otherwise write those fields back empty. */
		err = wrapped(author->store, id, &h.meta.content, &plain);
		if (err != FZN_NOTES_OK)
			return err;
		opened = author->open(author->text_ctx, &plain, payload_in, sizeof(payload_in), &len);
		memset(plain.key, 0, sizeof(plain.key));
		if (!opened || len != h.meta.content.length)
			return FZN_NOTES_ERR_PENDING;
		if (fzn_note_payload_open(payload_in, len, &content) != FZN_NOTE_OK)
			return FZN_NOTES_ERR_SHAPE;
		if (which & FZN_NOTES_EDIT_TITLE) {
			content.title = with->title;
			content.title_len = with->title_len;
		}
		if (which & FZN_NOTES_EDIT_TEXT) {
			content.text = with->text;
			content.text_len = with->text_len;
		}
		if (which & FZN_NOTES_EDIT_LABELS) {
			content.labels = with->labels;
			content.labels_len = with->labels_len;
		}
		/* A NEW BLOB UNDER A NEW KEY: `blob/` forbids a key reused across
		 * different contents. */
		err = seal_payload(author, h.content_type, &content, &meta.content);
		if (err == FZN_NOTES_OK)
			err = wrapped(author->store, id, &meta.content, &meta.content);
		if (err != FZN_NOTES_OK)
			return err;
	}
	if (which & FZN_NOTES_EDIT_COLOUR)
		meta.colour = with->colour;
	meta.flags = (uint8_t)((meta.flags | set) & ~clear);
	/* The note's own creation time; only the edit time moves. */
	meta.edited_at_ms = now_ms;
	/* SAME PARENT, SAME ORDER, SAME TYPE: an edit is not a move. */
	return write_note(author, id, h.parent, h.order, h.content_type, &meta, now_ms);
}

/* WHETHER `id` IS `at` OR ABOVE IT, by any writer's claim on the way up:
 * moving `id` under `at` would then make a cycle, and the notes in it would
 * leave the tree for the top of the view. Each claim is walked once, so a
 * cycle the view already holds -- concurrent moves on two hosts can make
 * one -- ends the walk. sec 453. */
static int above(const fzn_notes_view_t *view, const uint8_t id[FZN_TREE_ID_LEN],
                 const uint8_t at[FZN_TREE_ID_LEN])
{
	/* GROWN TO THE VIEW'S NOTES (sec 1826). */
	static uint8_t *seen;
	static size_t *stack, seen_cap;
	size_t top = 0, i, k;

	if (memcmp(id, at, FZN_TREE_ID_LEN) == 0)
		return 1;
	if (view->count > seen_cap) {
		uint8_t *more_seen = realloc(seen, view->count);
		size_t *more_stack;

		if (more_seen)
			seen = more_seen;
		if (!more_seen || !(more_stack = realloc(stack, view->count * sizeof(*stack))))
			return 1; /* NO MEMORY: refused as a move under itself would be */
		stack = more_stack;
		seen_cap = view->count;
	}
	/* SCRATCH, sec 1828: one count for both, so both go together. */
	fzn_scratch_used((void **)&seen, &seen_cap);
	fzn_scratch_used((void **)&stack, &seen_cap);
	if (view->count)
		memset(seen, 0, view->count);
	for (i = 0; i < view->count; i++)
		if (memcmp(view->nodes[i].id, at, FZN_TREE_ID_LEN) == 0) {
			seen[i] = 1;
			stack[top++] = i;
		}
	while (top) {
		const uint8_t *up = view->nodes[stack[--top]].parent;

		if (memcmp(up, id, FZN_TREE_ID_LEN) == 0)
			return 1;
		if (is_root(up))
			continue;
		for (k = 0; k < view->count; k++)
			if (!seen[k] && memcmp(view->nodes[k].id, up, FZN_TREE_ID_LEN) == 0) {
				seen[k] = 1;
				stack[top++] = k;
			}
	}
	return 0;
}

fzn_notes_err_t fzn_notes_move(const fzn_notes_author_t *author,
                               const uint8_t id[FZN_TREE_ID_LEN],
                               const uint8_t parent[FZN_TREE_ID_LEN], uint64_t now_ms)
{
	static held_t h;
	fzn_note_meta_t meta;
	uint64_t order = 0;
	fzn_notes_err_t err;

	if (!author_ok(author) || !id || !parent)
		return FZN_NOTES_ERR_MALFORMED;
	if (memcmp(id, parent, FZN_TREE_ID_LEN) == 0)
		return FZN_NOTES_ERR_MALFORMED;
	if (is_root(id))
		return FZN_NOTES_ERR_ABSENT;
	err = held_note(author, id, &h);
	if (err != FZN_NOTES_OK)
		return err;
	err = fzn_notes_view_load(author->store, author->view);
	if (err != FZN_NOTES_OK)
		return err;
	/* NOT UNDER ITS OWN DESCENDANT, as not under itself. */
	if (above(author->view, id, parent))
		return FZN_NOTES_ERR_MALFORMED;
	err = order_after(author->view, parent, id, &order);
	if (err != FZN_NOTES_OK)
		return err;
	/* THE SAME CONTENT, so the same reference: a move is placement only. */
	meta = h.meta;
	meta.edited_at_ms = now_ms;
	return write_note(author, id, parent, order, h.content_type, &meta, now_ms);
}

/* ---- history trimmed, sec 581 ----------------------------------------- */

struct trim_version {
	uint8_t id[FZN_SUBJECT_LEN];
	uint8_t row[FZN_PUBKEY_LEN];
	uint64_t ms;
	uint64_t bytes;
};

static struct {
	struct trim_version at[FZN_NOTES_HISTORY_MAX];
	size_t count;
} trim;

static void trim_take(void *ctx, const uint8_t row[FZN_PUBKEY_LEN], fzn_record_t record)
{
	struct trim_version *v;
	fzn_tree_node_t node;
	fzn_note_blob_ref_t ref;
	const uint8_t *at;
	size_t len = 0;

	(void)ctx;
	if (trim.count >= FZN_NOTES_HISTORY_MAX)
		return;
	v = &trim.at[trim.count++];
	memcpy(v->id, fzn_record_subject(record), FZN_SUBJECT_LEN);
	memcpy(v->row, row, FZN_PUBKEY_LEN);
	v->ms = fzn_record_issued_ms(record);
	fzn_record_signed_bytes(record, &at, &len);
	v->bytes = (uint64_t)len + FZN_SIG_LEN;
	if (fzn_tree_open(record, &node) == FZN_TREE_OK && fzn_notes_ref_of(&node, &ref))
		v->bytes += ref.length;
}

/* By note, then newest first. */
static int trim_order(const void *a, const void *b)
{
	const struct trim_version *x = (const struct trim_version *)a;
	const struct trim_version *y = (const struct trim_version *)b;
	int c = memcmp(x->id, y->id, FZN_SUBJECT_LEN);

	if (c)
		return c;
	if (x->ms != y->ms)
		return x->ms > y->ms ? -1 : 1;
	return memcmp(x->row, y->row, FZN_PUBKEY_LEN);
}

static int trim_within(const fzn_retain_rule_t *r, const struct trim_version *v,
                       uint64_t counted, uint64_t bytes, uint64_t now_us)
{
	uint64_t at_us = v->ms * 1000u;

	switch (r->limit) {
	case FZN_RETAIN_AGE:
		return at_us >= now_us || now_us - at_us <= r->value;
	case FZN_RETAIN_SIZE:
		return bytes < r->value;
	case FZN_RETAIN_COUNT:
		return counted < r->value;
	}
	return 1;
}

int fzn_notes_history_held(const fzn_notes_store_t *store, fzn_retain_held_fn fn, void *ctx)
{
	size_t i;

	if (!store || !fn)
		return 0;
	trim.count = 0;
	if (fzn_notes_history_each(store, trim_take, NULL) != FZN_NOTES_OK)
		return 0;
	qsort(trim.at, trim.count, sizeof(trim.at[0]), trim_order);
	for (i = 0; i < trim.count; i++)
		if (!fn(ctx, trim.at[i].id, NULL, 0u, trim.at[i].ms * 1000u, trim.at[i].bytes))
			break;
	return 1;
}

fzn_notes_err_t fzn_notes_history_trim(const fzn_notes_store_t *store,
                                       const fzn_retain_rule_t *rules, size_t n_rules,
                                       uint64_t now_ms, size_t *removed)
{
	uint64_t counted[FZN_RETAIN_RULES_MAX], bytes[FZN_RETAIN_RULES_MAX];
	int applies[FZN_RETAIN_RULES_MAX], any = 0, drops = 0, keeps = 0;
	uint64_t now_us = now_ms * 1000u;
	fzn_notes_err_t err;
	size_t r, i;

	if (!removed)
		return FZN_NOTES_ERR_MALFORMED;
	*removed = 0;
	if (!store || (!rules && n_rules) || n_rules > FZN_RETAIN_RULES_MAX)
		return FZN_NOTES_ERR_MALFORMED;
	/* THE POLICY, as `fzn_retain_policy_drops` reads it -- keep wins --
	 * read here so the notes library does not link the log's retention. */
	for (r = 0; r < n_rules; r++) {
		applies[r] = rules[r].data == FZN_RETAIN_HISTORY && rules[r].kind != FZN_RETAIN_POLICY;
		any |= applies[r];
		if (rules[r].data == FZN_RETAIN_HISTORY && rules[r].kind == FZN_RETAIN_POLICY) {
			drops |= rules[r].drop;
			keeps |= !rules[r].drop;
		}
	}
	if (keeps)
		drops = 0;
	if (!any && !drops)
		return FZN_NOTES_OK;
	trim.count = 0;
	err = fzn_notes_history_each(store, trim_take, NULL);
	if (err != FZN_NOTES_OK)
		return err;
	qsort(trim.at, trim.count, sizeof(trim.at[0]), trim_order);
	for (i = 0; i < trim.count; i++) {
		const struct trim_version *v = &trim.at[i];
		int pruned = 0, kept = 0;

		/* EACH NOTE ITS OWN LIST. */
		if (i == 0 || memcmp(v->id, trim.at[i - 1u].id, FZN_SUBJECT_LEN) != 0)
			for (r = 0; r < n_rules; r++)
				counted[r] = bytes[r] = 0u;
		for (r = 0; r < n_rules; r++) {
			int within;

			if (!applies[r])
				continue;
			within = trim_within(&rules[r], v, counted[r], bytes[r], now_us);
			if (rules[r].kind == FZN_RETAIN_PRUNE && !within)
				pruned = 1;
			if (rules[r].kind == FZN_RETAIN_KEEP && within)
				kept = 1;
			counted[r]++;
			bytes[r] += v->bytes;
		}
		if (kept || (!pruned && !drops))
			continue;
		err = fzn_notes_history_remove(store, v->row);
		if (err != FZN_NOTES_OK)
			return err;
		(*removed)++;
	}
	return FZN_NOTES_OK;
}
