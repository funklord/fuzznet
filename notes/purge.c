/* See purge.h. */

#include "purge.h"
#include "../wire/generated/persist_wire.h"

#include "../constant_time/constant_time.h"
#include "../wire/bytes.h"
#include "../node/scratch.h"

#include <stdlib.h>
#include <string.h>

/* THE OLD ROW, sec 427, read and no longer written: its hosts counted in a
 * u8 at most 32, after two stamps. */
#define OLD_OFF_HOSTS 17u
#define HOST_LEN (FZN_PUBKEY_LEN + 1u)
#define OLD_ASK_MAX 32u
#define OLD_BODY_LEN(n) ((size_t)OLD_OFF_HOSTS + ((size_t)(n) * HOST_LEN))
#define OLD_BLOB_MAX ((size_t)FZN_PERSIST_HEAD_LEN + OLD_BODY_LEN(OLD_ASK_MAX))

/* THE HEAD AND A PIECE, sec 2088: fixed, and small. */
#define HEAD_BODY ((size_t)FZN_PERSIST_WIRE_FZN_PERSIST_NOTE_PURGE_HEAD_BODY_SIZE_FIXED)
#define PIECE_BODY(n) ((size_t)1u + ((size_t)(n) * HOST_LEN))
#define PIECE_BLOB_MAX ((size_t)FZN_PERSIST_HEAD_LEN + PIECE_BODY(FZN_NOTES_PURGE_PIECE))
/* A ROW UNDER THE NOTE'S ID is read into room for either form. */
#define ROW_MAX (OLD_BLOB_MAX > FZN_PERSIST_HEAD_LEN + HEAD_BODY ? OLD_BLOB_MAX \
                                                                 : FZN_PERSIST_HEAD_LEN + HEAD_BODY)

_Static_assert(FZN_PERSIST_WIRE_FZN_PERSIST_NOTE_PURGE_HOSTS_BODY_SIZE_MAX
                   == PIECE_BODY(FZN_NOTES_PURGE_PIECE),
               "a piece of FZN_NOTES_PURGE_PIECE hosts is the schema's largest");

/* WHAT THE ROW UNDER THE NOTE'S ID SAYS: the head's counts, or the old row's
 * whole set in `old`. */
struct head {
	int old;
	uint64_t queued_at, last_push;
	size_t asked, answered;
};

static size_t pieces_of(size_t n)
{
	return (n + FZN_NOTES_PURGE_PIECE - 1u) / FZN_NOTES_PURGE_PIECE;
}

static size_t piece_count(size_t n, size_t k)
{
	size_t left = n - (k * FZN_NOTES_PURGE_PIECE);

	return left < FZN_NOTES_PURGE_PIECE ? left : FZN_NOTES_PURGE_PIECE;
}

void fzn_notes_purge_free(fzn_notes_purge_t *p)
{
	if (!p)
		return;
	free(p->asked);
	free(p->answered);
	p->asked = NULL;
	p->answered = NULL;
	p->room = 0;
	p->asked_count = 0;
}

/* ROOM FOR `n` HOSTS, the set kept as it stands. 0 for no memory. */
static int grow(fzn_notes_purge_t *p, size_t n)
{
	void *a, *b;
	size_t more;

	if (n <= p->room)
		return 1;
	more = p->room ? p->room : 16u;
	while (more < n)
		more *= 2u;
	if (more > SIZE_MAX / FZN_PUBKEY_LEN)
		return 0;
	a = realloc(p->asked, more * FZN_PUBKEY_LEN);
	if (!a)
		return 0;
	p->asked = a;
	b = realloc(p->answered, more);
	if (!b)
		return 0;
	p->answered = b;
	p->room = more;
	return 1;
}

/* A PIECE'S ROW, under a hash of the note's id and the piece's number: a
 * subject no other purge's piece and no note's row shares. */
static int piece_subject(const fzn_notes_store_t *store, const uint8_t id[FZN_TREE_ID_LEN], size_t k,
                         uint8_t subject[FZN_PUBKEY_LEN])
{
	static const char DOMAIN[] = "fuzznet notes purge hosts";
	uint8_t in[sizeof(DOMAIN) + FZN_TREE_ID_LEN + 4u];

	if (!store->hash || !store->hash->hash || k > UINT32_MAX)
		return 0;
	memcpy(in, DOMAIN, sizeof(DOMAIN));
	memcpy(in + sizeof(DOMAIN), id, FZN_TREE_ID_LEN);
	fzn_put_be32(in + sizeof(DOMAIN) + FZN_TREE_ID_LEN, (uint32_t)k);
	return store->hash->hash(store->hash->ctx, subject, FZN_PUBKEY_LEN, in, sizeof(in));
}

/* THE ROW UNDER THE NOTE'S ID, either form, READ AS ITS SCHEMA SAYS (sec
 * 1398): EXACTLY its fields, each `answered` 0 or 1. The old form's set is
 * copied into `old_set`, when given. */
static fzn_notes_err_t head_read(const fzn_notes_store_t *store, const uint8_t id[FZN_TREE_ID_LEN],
                                 struct head *h, fzn_notes_purge_t *old_set)
{
	uint8_t blob[ROW_MAX];
	const uint8_t *body = blob + FZN_PERSIST_HEAD_LEN;
	size_t len = 0, n, i;
	situ_msg_t m;
	situ_view_t b, e;
	uint32_t need = 0;

	if (!store->ops->load(store->ops->ctx, FZN_PERSIST_NOTE_PURGE, id, blob, sizeof(blob), &len))
		return FZN_NOTES_ERR_ABSENT;
	memset(h, 0, sizeof(*h));
	if (len < FZN_PERSIST_HEAD_LEN)
		return FZN_NOTES_ERR_SHAPE;
	if (blob[1] == FZN_PERSIST_BLOB_NOTE_PURGE_HEAD) {
		if (fzn_persist_head_check(blob, len, HEAD_BODY, FZN_PERSIST_BLOB_NOTE_PURGE_HEAD) != FZN_PERSIST_OK)
			return FZN_NOTES_ERR_SHAPE;
		situ_msg_init(&m, blob, (uint32_t)len);
		if (fzn_persist_wire_fzn_persist_note_purge_head_body_view(&m, FZN_PERSIST_HEAD_LEN, &b)
		            != SITU_OK
		    || fzn_persist_wire_fzn_persist_note_purge_head_body_validate(b) != SITU_OK)
			return FZN_NOTES_ERR_SHAPE;
		h->queued_at = fzn_persist_wire_fzn_persist_note_purge_head_body_queued_at_get(b);
		h->last_push = fzn_persist_wire_fzn_persist_note_purge_head_body_last_push_get(b);
		h->asked = fzn_persist_wire_fzn_persist_note_purge_head_body_asked_count_get(b);
		h->answered = fzn_persist_wire_fzn_persist_note_purge_head_body_answered_count_get(b);
		/* MORE ANSWERS THAN HOSTS is no count this module writes. */
		if (h->answered > h->asked)
			return FZN_NOTES_ERR_SHAPE;
		return FZN_NOTES_OK;
	}
	/* THE OLD ROW, sec 427: at least one host, at most 32. */
	if (len < FZN_PERSIST_HEAD_LEN + OLD_OFF_HOSTS
	    || fzn_persist_wire_fzn_persist_note_purge_body_required(body, (uint32_t)(len - FZN_PERSIST_HEAD_LEN), &need)
	               != SITU_OK
	    || fzn_persist_head_check(blob, len, need, FZN_PERSIST_BLOB_NOTE_PURGE) != FZN_PERSIST_OK)
		return FZN_NOTES_ERR_SHAPE;
	situ_msg_init(&m, blob, (uint32_t)len);
	if (fzn_persist_wire_fzn_persist_note_purge_body_view(&m, FZN_PERSIST_HEAD_LEN, need, &b) != SITU_OK
	    || fzn_persist_wire_fzn_persist_note_purge_body_validate(b) != SITU_OK)
		return FZN_NOTES_ERR_SHAPE;
	n = fzn_persist_wire_fzn_persist_note_purge_body_asked_count_get(b);
	if (n == 0u || n > OLD_ASK_MAX)
		return FZN_NOTES_ERR_SHAPE;
	h->old = 1;
	h->queued_at = fzn_persist_wire_fzn_persist_note_purge_body_queued_at_get(b);
	h->last_push = fzn_persist_wire_fzn_persist_note_purge_body_last_push_get(b);
	h->asked = n;
	for (i = 0; i < n; i++) {
		if (fzn_persist_wire_fzn_persist_note_purge_body_asked_at(b, (uint32_t)i, &e) != SITU_OK)
			return FZN_NOTES_ERR_SHAPE;
		h->answered += fzn_persist_wire_fzn_persist_purge_host_answered_get(e) ? 1u : 0u;
		if (!old_set)
			continue;
		if (!grow(old_set, n))
			return FZN_NOTES_ERR_BACKEND;
		memcpy(old_set->asked[i], fzn_persist_wire_fzn_persist_purge_host_host_ptr(e), FZN_PUBKEY_LEN);
		old_set->answered[i] = fzn_persist_wire_fzn_persist_purge_host_answered_get(e);
	}
	return FZN_NOTES_OK;
}

static fzn_notes_err_t head_save(const fzn_notes_store_t *store, const uint8_t id[FZN_TREE_ID_LEN],
                                 const struct head *h)
{
	uint8_t blob[FZN_PERSIST_HEAD_LEN + HEAD_BODY];
	situ_msg_t m;
	situ_view_t b;

	if (h->asked == 0u || h->asked > UINT32_MAX || h->answered > h->asked
	    || fzn_persist_head_write(blob, sizeof(blob), HEAD_BODY, FZN_PERSIST_BLOB_NOTE_PURGE_HEAD)
	               != FZN_PERSIST_OK)
		return FZN_NOTES_ERR_MALFORMED;
	memset(blob + FZN_PERSIST_HEAD_LEN, 0, HEAD_BODY);
	situ_msg_init(&m, blob, (uint32_t)sizeof(blob));
	if (fzn_persist_wire_fzn_persist_note_purge_head_body_view(&m, FZN_PERSIST_HEAD_LEN, &b)
	    != SITU_OK)
		return FZN_NOTES_ERR_MALFORMED;
	fzn_persist_wire_fzn_persist_note_purge_head_body_queued_at_set(b, h->queued_at);
	fzn_persist_wire_fzn_persist_note_purge_head_body_last_push_set(b, h->last_push);
	fzn_persist_wire_fzn_persist_note_purge_head_body_asked_count_set(b, (uint32_t)h->asked);
	fzn_persist_wire_fzn_persist_note_purge_head_body_answered_count_set(b, (uint32_t)h->answered);
	return store->ops->save(store->ops->ctx, FZN_PERSIST_NOTE_PURGE, id, blob, sizeof(blob))
	               ? FZN_NOTES_OK
	               : FZN_NOTES_ERR_BACKEND;
}

/* PIECE `k` OF A SET OF `n`, its hosts into `hosts` and `answered`: EXACTLY
 * the count its place in the set gives, in key order. */
static fzn_notes_err_t piece_read(const fzn_notes_store_t *store, const uint8_t id[FZN_TREE_ID_LEN],
                                  size_t n, size_t k, uint8_t (*hosts)[FZN_PUBKEY_LEN],
                                  uint8_t *answered)
{
	uint8_t blob[PIECE_BLOB_MAX], subject[FZN_PUBKEY_LEN];
	const size_t want = piece_count(n, k);
	size_t len = 0, i;
	situ_msg_t m;
	situ_view_t b, e;

	if (!piece_subject(store, id, k, subject))
		return FZN_NOTES_ERR_MALFORMED;
	/* A PIECE MISSING under a head is a purge that will not read: still
	 * pending, the side that cannot bring a note back. */
	if (!store->ops->load(store->ops->ctx, FZN_PERSIST_NOTE_PURGE_HOSTS, subject, blob, sizeof(blob), &len)
	    || fzn_persist_head_check(blob, len, PIECE_BODY(want), FZN_PERSIST_BLOB_NOTE_PURGE_HOSTS)
	               != FZN_PERSIST_OK)
		return FZN_NOTES_ERR_SHAPE;
	situ_msg_init(&m, blob, (uint32_t)len);
	if (fzn_persist_wire_fzn_persist_note_purge_hosts_body_view(&m, FZN_PERSIST_HEAD_LEN, (uint32_t)PIECE_BODY(want), &b)
	            != SITU_OK
	    || fzn_persist_wire_fzn_persist_note_purge_hosts_body_validate(b) != SITU_OK
	    || fzn_persist_wire_fzn_persist_note_purge_hosts_body_count_get(b) != want)
		return FZN_NOTES_ERR_SHAPE;
	for (i = 0; i < want; i++) {
		if (fzn_persist_wire_fzn_persist_note_purge_hosts_body_hosts_at(b, (uint32_t)i, &e) != SITU_OK)
			return FZN_NOTES_ERR_SHAPE;
		memcpy(hosts[i], fzn_persist_wire_fzn_persist_purge_host_host_ptr(e), FZN_PUBKEY_LEN);
		answered[i] = fzn_persist_wire_fzn_persist_purge_host_answered_get(e);
		/* IN KEY ORDER, once each, or no search over it holds. */
		if (i > 0u && memcmp(hosts[i - 1u], hosts[i], FZN_PUBKEY_LEN) >= 0)
			return FZN_NOTES_ERR_SHAPE;
	}
	return FZN_NOTES_OK;
}

static fzn_notes_err_t piece_save(const fzn_notes_store_t *store, const fzn_notes_purge_t *p, size_t k)
{
	uint8_t blob[PIECE_BLOB_MAX], subject[FZN_PUBKEY_LEN];
	const size_t want = piece_count(p->asked_count, k), first = k * FZN_NOTES_PURGE_PIECE;
	size_t i;
	situ_msg_t m;
	situ_view_t b, e;

	if (!piece_subject(store, p->id, k, subject)
	    || fzn_persist_head_write(blob, sizeof(blob), PIECE_BODY(want), FZN_PERSIST_BLOB_NOTE_PURGE_HOSTS)
	               != FZN_PERSIST_OK)
		return FZN_NOTES_ERR_MALFORMED;
	memset(blob + FZN_PERSIST_HEAD_LEN, 0, PIECE_BODY(want));
	situ_msg_init(&m, blob, (uint32_t)(FZN_PERSIST_HEAD_LEN + PIECE_BODY(want)));
	if (fzn_persist_wire_fzn_persist_note_purge_hosts_body_view(&m, FZN_PERSIST_HEAD_LEN, (uint32_t)PIECE_BODY(want), &b)
	    != SITU_OK)
		return FZN_NOTES_ERR_MALFORMED;
	fzn_persist_wire_fzn_persist_note_purge_hosts_body_count_set(&m, b, (uint8_t)want);
	for (i = 0; i < want; i++) {
		if (fzn_persist_wire_fzn_persist_note_purge_hosts_body_hosts_at(b, (uint32_t)i, &e) != SITU_OK)
			return FZN_NOTES_ERR_MALFORMED;
		memcpy(fzn_persist_wire_fzn_persist_purge_host_host_ptr(e), p->asked[first + i], FZN_PUBKEY_LEN);
		fzn_persist_wire_fzn_persist_purge_host_answered_set(e, p->answered[first + i] ? 1u : 0u);
	}
	return store->ops->save(store->ops->ctx, FZN_PERSIST_NOTE_PURGE_HOSTS, subject, blob,
	                        FZN_PERSIST_HEAD_LEN + PIECE_BODY(want))
	               ? FZN_NOTES_OK
	               : FZN_NOTES_ERR_BACKEND;
}

static int host_order(const void *a, const void *b)
{
	return memcmp(a, b, FZN_PUBKEY_LEN);
}

/* THE SET INTO KEY ORDER, each answer moved with its host: the old row's
 * was in the order it was asked. Few, and only on the way to a write. */
static void set_sort(fzn_notes_purge_t *p)
{
	size_t i, j;

	for (i = 1; i < p->asked_count; i++)
		for (j = i; j > 0 && memcmp(p->asked[j - 1u], p->asked[j], FZN_PUBKEY_LEN) > 0; j--) {
			uint8_t k[FZN_PUBKEY_LEN], a = p->answered[j];

			memcpy(k, p->asked[j], FZN_PUBKEY_LEN);
			memcpy(p->asked[j], p->asked[j - 1u], FZN_PUBKEY_LEN);
			memcpy(p->asked[j - 1u], k, FZN_PUBKEY_LEN);
			p->answered[j] = p->answered[j - 1u];
			p->answered[j - 1u] = a;
		}
}

/* THE WHOLE PURGE WRITTEN, in this form: every piece, THEN the head. A
 * crash between leaves pieces no head names, which the next write of the
 * same purge overwrites, and never a head naming pieces not written. The
 * old row is replaced here, at its first change. */
static fzn_notes_err_t save(const fzn_notes_store_t *store, fzn_notes_purge_t *p)
{
	struct head h;
	size_t k, i;
	fzn_notes_err_t err;

	set_sort(p);
	memset(&h, 0, sizeof(h));
	h.queued_at = p->queued_at_ms;
	h.last_push = p->last_push_ms;
	h.asked = p->asked_count;
	for (i = 0; i < p->asked_count; i++)
		h.answered += p->answered[i] ? 1u : 0u;
	if (h.asked == 0u)
		return FZN_NOTES_ERR_MALFORMED;
	for (k = 0; k < pieces_of(p->asked_count); k++) {
		err = piece_save(store, p, k);
		if (err != FZN_NOTES_OK)
			return err;
	}
	return head_save(store, p->id, &h);
}

/* THE ENTRY DROPPED: its head, which is what says a purge is queued, THEN
 * its pieces. A crash between, or a piece the backend would not remove,
 * leaves a piece no head names: space, and overwritten by the next purge of
 * the note. The other order could leave a head whose pieces are gone, a
 * purge that never reads and never ends. */
static int drop(const fzn_notes_store_t *store, const uint8_t id[FZN_TREE_ID_LEN])
{
	struct head h;
	uint8_t subject[FZN_PUBKEY_LEN];
	size_t k, pieces = 0;

	if (head_read(store, id, &h, NULL) == FZN_NOTES_OK && !h.old)
		pieces = pieces_of(h.asked);
	if (!store->ops->remove(store->ops->ctx, FZN_PERSIST_NOTE_PURGE, id))
		return 0;
	for (k = 0; k < pieces; k++)
		if (piece_subject(store, id, k, subject))
			(void)store->ops->remove(store->ops->ctx, FZN_PERSIST_NOTE_PURGE_HOSTS, subject);
	return 1;
}

fzn_notes_err_t fzn_notes_purge_get(const fzn_notes_store_t *store,
                                    const uint8_t id[FZN_TREE_ID_LEN], fzn_notes_purge_t *out)
{
	struct head h;
	size_t k;
	fzn_notes_err_t err;

	if (!store || !store->ops || !id || !out)
		return FZN_NOTES_ERR_MALFORMED;
	err = head_read(store, id, &h, out);
	if (err != FZN_NOTES_OK)
		return err;
	memcpy(out->id, id, FZN_TREE_ID_LEN);
	out->queued_at_ms = h.queued_at;
	out->last_push_ms = h.last_push;
	out->asked_count = h.asked;
	if (h.old) {
		set_sort(out);
		return FZN_NOTES_OK;
	}
	if (!grow(out, h.asked))
		return FZN_NOTES_ERR_BACKEND;
	for (k = 0; k < pieces_of(h.asked); k++) {
		const size_t first = k * FZN_NOTES_PURGE_PIECE;

		err = piece_read(store, id, h.asked, k, out->asked + first, out->answered + first);
		if (err != FZN_NOTES_OK)
			return err;
		/* AND IN ORDER ACROSS PIECES: the last of one before the first of
		 * the next. */
		if (k > 0u && memcmp(out->asked[first - 1u], out->asked[first], FZN_PUBKEY_LEN) >= 0)
			return FZN_NOTES_ERR_SHAPE;
	}
	return FZN_NOTES_OK;
}

fzn_notes_err_t fzn_notes_purge_counts(const fzn_notes_store_t *store,
                                       const uint8_t id[FZN_TREE_ID_LEN], size_t *asked,
                                       size_t *answered)
{
	struct head h;
	fzn_notes_err_t err;

	if (!store || !store->ops || !id || !asked || !answered)
		return FZN_NOTES_ERR_MALFORMED;
	err = head_read(store, id, &h, NULL);
	if (err != FZN_NOTES_OK)
		return err;
	*asked = h.asked;
	*answered = h.answered;
	return FZN_NOTES_OK;
}

/* WHERE `host` IS IN A SET OF `n` held in pieces: the piece read into
 * `hosts`, and the place in it, by halving over the pieces. 0 when it is
 * not in the set; -1 when a piece will not read. */
static int find_host(const fzn_notes_store_t *store, const uint8_t id[FZN_TREE_ID_LEN], size_t n,
                     const uint8_t host[FZN_PUBKEY_LEN], uint8_t (*hosts)[FZN_PUBKEY_LEN],
                     uint8_t *answered, size_t *piece, size_t *at)
{
	size_t lo = 0, hi = pieces_of(n);

	while (lo < hi) {
		const size_t k = lo + ((hi - lo) / 2u), count = piece_count(n, k);
		size_t i;

		if (piece_read(store, id, n, k, hosts, answered) != FZN_NOTES_OK)
			return -1;
		if (memcmp(host, hosts[0], FZN_PUBKEY_LEN) < 0) {
			hi = k;
			continue;
		}
		if (memcmp(host, hosts[count - 1u], FZN_PUBKEY_LEN) > 0) {
			lo = k + 1u;
			continue;
		}
		for (i = 0; i < count; i++)
			if (memcmp(hosts[i], host, FZN_PUBKEY_LEN) == 0) {
				*piece = k;
				*at = i;
				return 1;
			}
		return 0;
	}
	return 0;
}

int fzn_notes_purge_pins(const fzn_notes_store_t *store, const uint8_t id[FZN_TREE_ID_LEN],
                         const uint8_t host[FZN_PUBKEY_LEN])
{
	static fzn_notes_purge_t old;
	uint8_t hosts[FZN_NOTES_PURGE_PIECE][FZN_PUBKEY_LEN], answered[FZN_NOTES_PURGE_PIECE];
	struct head h;
	size_t k = 0, at = 0, i;

	if (!store || !store->ops || !id || !host || head_read(store, id, &h, &old) != FZN_NOTES_OK)
		return 0;
	if (h.old) {
		for (i = 0; i < h.asked; i++)
			if (!old.answered[i] && fzn_ct_memeq(old.asked[i], host, FZN_PUBKEY_LEN))
				return 1;
		return 0;
	}
	return find_host(store, id, h.asked, host, hosts, answered, &k, &at) == 1 && !answered[at];
}

int fzn_notes_purge_pending(const fzn_notes_store_t *store, const uint8_t id[FZN_TREE_ID_LEN])
{
	struct head h;

	/* A ROW THAT WILL NOT READ IS STILL A PURGE: it is kept out of view
	 * and out of what is pushed, the side that cannot bring a note back.
	 * The head alone answers, and a head whose pieces will not read is
	 * pending as well. */
	if (!store || !store->ops || !id)
		return 1;
	return head_read(store, id, &h, NULL) != FZN_NOTES_ERR_ABSENT;
}

/* ONE VERSION OF THE NOTE, as `fzn_notes_purge_outlived` weighs it. */
struct version {
	uint8_t hash[FZN_NOTE_BASE_LEN];
	fzn_note_meta_t meta;
	int read;
};

int fzn_notes_purge_outlived(const fzn_notes_store_t *store, const uint8_t id[FZN_TREE_ID_LEN])
{
	/* GROWN TO THE NOTES THERE ARE (sec 1826), as the erase's. */
	static uint8_t (*keys)[FZN_PUBKEY_LEN];
	static size_t keys_room;
	static uint8_t record[FZN_RECORD_MAX_LEN];
	/* A ROW A WRITER OF THE NOTE, grown as they are found. */
	static struct version *held;
	static size_t held_room;
	size_t count = 0, i, j, b, n = 0, named = 0;
	int live = 0;

	if (!store || !store->ops || !store->hash || !id
	    || fzn_notes_claims_all(store, &keys, &keys_room, &count) != FZN_NOTES_OK)
		return 0;
	/* EVERY CLAIM ON THE NOTE, one a writer: its hash, as a base names it,
	 * and its meta. One that will not read stands for nothing either way. */
	for (i = 0; i < count; i++) {
		fzn_record_t rec;
		fzn_tree_node_t node;
		uint8_t h[FZN_PUBKEY_LEN];
		size_t len = 0;

		if (fzn_notes_get_key(store, keys[i], record, sizeof(record), &len) != FZN_NOTES_OK
		    || fzn_record_open(record, len, &rec) != FZN_RECORD_OK
		    || memcmp(fzn_record_subject(rec), id, FZN_TREE_ID_LEN) != 0
		    || fzn_record_kind(rec) != FZN_NOTE_KIND || fzn_tree_open(rec, &node) != FZN_TREE_OK
		    || !store->hash->hash(store->hash->ctx, h, sizeof(h), record, len))
			continue;
		if (n == held_room) {
			const size_t more = held_room ? held_room * 2u : 4u;
			void *grown = realloc(held, more * sizeof(*held));

			/* NO MEMORY TO LOOK keeps the note: nothing is erased that
			 * might be the one change made since. */
			if (!grown)
				return 1;
			held = grown;
			held_room = more;
		}
		memcpy(held[n].hash, h, FZN_NOTE_BASE_LEN);
		held[n].read = fzn_note_meta_open(node.content_type, node.content, node.content_len, &held[n].meta)
		               == FZN_NOTE_OK;
		n++;
	}
	/* AS THE VIEW FOLDS, sec 1987: a version another names among its bases
	 * was written over; where every one is named, none is. What is left
	 * and not trashed is a change the emptying never saw. */
	for (i = 0; i < n; i++) {
		int over = 0;

		for (j = 0; j < n && !over; j++)
			for (b = 0; j != i && held[j].read && b < held[j].meta.base_count && !over; b++)
				over = memcmp(held[j].meta.bases[b], held[i].hash, FZN_NOTE_BASE_LEN) == 0;
		named += over ? 1u : 0u;
		if (!over && held[i].read && !(held[i].meta.flags & FZN_NOTE_FLAG_TRASHED))
			live = 1;
	}
	if (named == n)
		for (i = 0, live = 0; i < n; i++)
			live |= held[i].read && !(held[i].meta.flags & FZN_NOTE_FLAG_TRASHED);
	return live;
}

int fzn_notes_record_trashed(fzn_record_t rec)
{
	fzn_tree_node_t node;
	fzn_note_meta_t meta;

	return fzn_record_kind(rec) == FZN_NOTE_KIND && fzn_tree_open(rec, &node) == FZN_TREE_OK
	       && fzn_note_meta_open(node.content_type, node.content, node.content_len, &meta) == FZN_NOTE_OK
	       && (meta.flags & FZN_NOTE_FLAG_TRASHED);
}

int fzn_notes_purge_withdraw(const fzn_notes_store_t *store, const uint8_t id[FZN_TREE_ID_LEN])
{
	if (!store || !store->ops || !store->ops->remove || !id || !fzn_notes_purge_pending(store, id)
	    || !fzn_notes_purge_outlived(store, id))
		return 0;
	/* THE ENTRY ALONE: nothing was erased here, and the note is listed
	 * again, as each of its versions stands. */
	return drop(store, id);
}

void fzn_notes_purge_filed(const fzn_notes_store_t *store, fzn_record_t rec)
{
	if (fzn_record_kind(rec) == FZN_NOTE_KIND && !fzn_notes_record_trashed(rec))
		(void)fzn_notes_purge_withdraw(store, fzn_record_subject(rec));
}

fzn_notes_err_t fzn_notes_purge_add(const fzn_notes_store_t *store,
                                    const uint8_t id[FZN_TREE_ID_LEN], fzn_notes_asking_t asking,
                                    uint64_t now_ms, int *complete)
{
	static fzn_notes_purge_t p;
	static uint8_t ids[FZN_NOTES_PURGE_MAX][FZN_PUBKEY_LEN];
	size_t i, count = 0, n = 0;

	if (complete)
		*complete = 0;
	if (!store || !store->ops || !id || !complete)
		return FZN_NOTES_ERR_MALFORMED;
	/* AN UNSPELLED SET IS NOT AN EMPTY ONE: see purge.h. */
	if (!asking.spelled || (asking.count && !asking.hosts))
		return FZN_NOTES_ERR_MALFORMED;
	if (fzn_notes_purge_pending(store, id))
		return FZN_NOTES_OK;

	/* GROWN TO THE SET ASKED, sec 2088: as many hosts as the estate has. */
	if (!grow(&p, asking.count))
		return FZN_NOTES_ERR_BACKEND;
	memset(p.id, 0, sizeof(p.id));
	memcpy(p.id, id, FZN_TREE_ID_LEN);
	p.queued_at_ms = now_ms;
	p.last_push_ms = 0;
	for (i = 0; i < asking.count; i++)
		memcpy(p.asked[i], asking.hosts[i].key, FZN_PUBKEY_LEN);
	/* DEDUPLICATED, in key order: a host named twice could never be
	 * answered twice, and the pieces are searched by key. */
	if (asking.count)
		qsort(p.asked, asking.count, FZN_PUBKEY_LEN, host_order);
	for (i = 0; i < asking.count; i++)
		if (n == 0u || memcmp(p.asked[n - 1u], p.asked[i], FZN_PUBKEY_LEN) != 0)
			memmove(p.asked[n++], p.asked[i], FZN_PUBKEY_LEN);
	p.asked_count = n;
	/* NOBODY ASKED BEFORE ANYBODY WAS leaves no table, and memset takes no null (sec 2128). */
	if (n)
		memset(p.answered, 0, n);
	/* NOBODY TO ASK IS CONSENT, and nothing is queued for it: an entry
	 * with no host to answer is one nothing could ever clear. */
	if (p.asked_count == 0u) {
		*complete = 1;
		return FZN_NOTES_OK;
	}
	/* NO HASH, NO PIECES: refused before anything is written. */
	if (!store->hash || !store->hash->hash)
		return FZN_NOTES_ERR_MALFORMED;
	if (!store->ops->list
	    || !store->ops->list(store->ops->ctx, FZN_PERSIST_NOTE_PURGE, (uint8_t *)ids,
	                         FZN_NOTES_PURGE_MAX, &count)
	    || count >= FZN_NOTES_PURGE_MAX)
		return FZN_NOTES_ERR_FULL;
	return save(store, &p);
}

fzn_notes_err_t fzn_notes_purge_answer(const fzn_notes_store_t *store,
                                       const uint8_t id[FZN_TREE_ID_LEN],
                                       const uint8_t host[FZN_PUBKEY_LEN], int *complete)
{
	static fzn_notes_purge_t p;
	uint8_t hosts[FZN_NOTES_PURGE_PIECE][FZN_PUBKEY_LEN], answered[FZN_NOTES_PURGE_PIECE];
	struct head h;
	size_t i, k = 0, at = 0, done = 0;
	int changed = 0, found;
	fzn_notes_err_t err;

	if (complete)
		*complete = 0;
	if (!store || !store->ops || !id || !host || !complete)
		return FZN_NOTES_ERR_MALFORMED;
	err = head_read(store, id, &h, NULL);
	if (err != FZN_NOTES_OK)
		return err;
	/* THE OLD ROW: read whole, and written in this form if it changed. */
	if (h.old) {
		err = fzn_notes_purge_get(store, id, &p);
		if (err != FZN_NOTES_OK)
			return err;
		for (i = 0; i < p.asked_count; i++) {
			if (!p.answered[i] && fzn_ct_memeq(p.asked[i], host, FZN_PUBKEY_LEN)) {
				p.answered[i] = 1u;
				changed = 1;
			}
			done += p.answered[i] ? 1u : 0u;
		}
		if (changed) {
			err = save(store, &p);
			if (err != FZN_NOTES_OK)
				return err;
		}
		*complete = done == p.asked_count;
		return FZN_NOTES_OK;
	}
	/* ONE PIECE READ AND WRITTEN, sec 2088, and the count after it: a
	 * crash between leaves the count short, which the next round's
	 * `fzn_notes_purge_due` counts again, and never over. A host outside
	 * the pinned set is ignored rather than refused: it cannot advance or
	 * block consent. */
	found = find_host(store, id, h.asked, host, hosts, answered, &k, &at);
	if (found < 0)
		return FZN_NOTES_ERR_SHAPE;
	if (found && !answered[at]) {
		const size_t first = k * FZN_NOTES_PURGE_PIECE, count = piece_count(h.asked, k);

		if (!grow(&p, first + count))
			return FZN_NOTES_ERR_BACKEND;
		memcpy(p.id, id, FZN_TREE_ID_LEN);
		p.asked_count = h.asked;
		memcpy(p.asked + first, hosts, count * FZN_PUBKEY_LEN);
		memcpy(p.answered + first, answered, count);
		p.answered[first + at] = 1u;
		err = piece_save(store, &p, k);
		if (err != FZN_NOTES_OK)
			return err;
		h.answered = h.answered < h.asked ? h.answered + 1u : h.asked;
		err = head_save(store, id, &h);
		if (err != FZN_NOTES_OK)
			return err;
	}
	*complete = h.answered == h.asked;
	return FZN_NOTES_OK;
}

fzn_notes_err_t fzn_notes_erase_note(const fzn_notes_store_t *store,
                                     const uint8_t id[FZN_TREE_ID_LEN], size_t *erased)
{
	/* GROWN TO THE NOTES THERE ARE (sec 1826): none held, a few hundred bytes. */
	static uint8_t (*keys)[FZN_PUBKEY_LEN];
	static size_t keys_room;
	static uint8_t record[FZN_RECORD_MAX_LEN];
	size_t count = 0, i, gone = 0;
	fzn_notes_err_t err;

	if (erased)
		*erased = 0;
	if (!store || !store->ops || !id)
		return FZN_NOTES_ERR_MALFORMED;
	/* A BACKEND THAT CANNOT FORGET must not let a host answer "erased". */
	if (!store->ops->remove)
		return FZN_NOTES_ERR_UNSUPPORTED;
	/* THE MARK FIRST, sec 518: a crash after it leaves claims the index
	 * no longer adds to, and erasing them is retried; one before it leaves
	 * a note still whole. The other order leaves a note gone from the
	 * index and filed again from its writers' streams. */
	err = fzn_notes_mark_purged(store, id);
	if (err != FZN_NOTES_OK)
		return err;
	/* THE WRAP KEY GOES WITH IT, sec 520: every shell the note leaves holds
	 * a content key only this unwrapped. */
	err = fzn_notes_wrap_erase(store, id);
	if (err != FZN_NOTES_OK)
		return err;
	err = fzn_notes_claims_all(store, &keys, &keys_room, &count);
	if (err != FZN_NOTES_OK)
		return err;
	/* EVERY CLAIM ON THE NOTE: a node carries one per writer. */
	for (i = 0; i < count; i++) {
		fzn_record_t rec;
		size_t len = 0;

		if (fzn_notes_get_key(store, keys[i], record, sizeof(record), &len) != FZN_NOTES_OK
		    || fzn_record_open(record, len, &rec) != FZN_RECORD_OK
		    || memcmp(fzn_record_subject(rec), id, FZN_TREE_ID_LEN) != 0)
			continue;
		if (!store->ops->remove(store->ops->ctx, FZN_PERSIST_NOTE, keys[i]))
			return FZN_NOTES_ERR_BACKEND;
		gone++;
	}
	if (erased)
		*erased = gone;
	return FZN_NOTES_OK;
}

fzn_notes_err_t fzn_notes_purge_finish(const fzn_notes_store_t *store,
                                       const uint8_t id[FZN_TREE_ID_LEN])
{
	fzn_notes_err_t err;

	if (!store || !store->ops || !id)
		return FZN_NOTES_ERR_MALFORMED;
	/* A BACKEND THAT CANNOT FORGET finishes nothing, as the erase says. */
	if (!store->ops->remove)
		return FZN_NOTES_ERR_UNSUPPORTED;
	/* A CHANGE IT NEVER SAW, come since it was asked: kept, the purge
	 * withdrawn rather than finished, sec 2023. */
	if (fzn_notes_purge_outlived(store, id))
		return drop(store, id) ? FZN_NOTES_OK : FZN_NOTES_ERR_BACKEND;
	err = fzn_notes_erase_note(store, id, NULL);
	if (err != FZN_NOTES_OK)
		return err;
	/* LAST: the entry is what remembers the note is still to go. */
	if (!drop(store, id))
		return FZN_NOTES_ERR_BACKEND;
	return FZN_NOTES_OK;
}

fzn_notes_err_t fzn_notes_purge_list(const fzn_notes_store_t *store,
                                     uint8_t (*ids)[FZN_TREE_ID_LEN], size_t cap, size_t *count)
{
	if (!store || !store->ops || !ids || !count)
		return FZN_NOTES_ERR_MALFORMED;
	*count = 0;
	if (!store->ops->list
	    || !store->ops->list(store->ops->ctx, FZN_PERSIST_NOTE_PURGE, (uint8_t *)ids, cap, count))
		return FZN_NOTES_ERR_BACKEND;
	return FZN_NOTES_OK;
}

fzn_notes_err_t fzn_notes_purge_due(const fzn_notes_store_t *store, uint64_t now_ms,
                                    uint8_t (*ids)[FZN_TREE_ID_LEN], size_t cap, size_t *count)
{
	static uint8_t keys[FZN_NOTES_PURGE_MAX][FZN_PUBKEY_LEN];
	static fzn_notes_purge_t p;
	struct head h;
	size_t held = 0, i, j, n = 0;
	fzn_notes_err_t err;

	if (!store || !store->ops || !ids || !count)
		return FZN_NOTES_ERR_MALFORMED;
	*count = 0;
	if (!store->ops->list
	    || !store->ops->list(store->ops->ctx, FZN_PERSIST_NOTE_PURGE, (uint8_t *)keys,
	                         FZN_NOTES_PURGE_MAX, &held))
		return FZN_NOTES_ERR_BACKEND;
	for (i = 0; i < held && n < cap; i++) {
		if (fzn_notes_purge_get(store, keys[i], &p) != FZN_NOTES_OK)
			continue;
		if (p.last_push_ms != 0u && now_ms - p.last_push_ms < FZN_NOTES_PURGE_RETRY_MS
		    && now_ms >= p.last_push_ms)
			continue;
		p.last_push_ms = now_ms;
		/* THE HEAD ALONE, its answers counted again from the pieces just
		 * read, so a count an answer's crash left short is mended within a
		 * round. The old row is written whole, in this form. */
		if (head_read(store, p.id, &h, NULL) == FZN_NOTES_OK && !h.old) {
			h.last_push = now_ms;
			for (j = 0, h.answered = 0; j < p.asked_count; j++)
				h.answered += p.answered[j] ? 1u : 0u;
			err = head_save(store, p.id, &h);
		} else {
			err = save(store, &p);
		}
		if (err != FZN_NOTES_OK)
			return err;
		memcpy(ids[n++], p.id, FZN_TREE_ID_LEN);
	}
	*count = n;
	return FZN_NOTES_OK;
}

fzn_notes_err_t fzn_notes_purge_release(const fzn_notes_store_t *store, uint64_t now_ms,
                                        uint64_t age_ms, fzn_notes_purge_heard_fn heard,
                                        void *heard_ctx, size_t *released, size_t *finished)
{
	static uint8_t keys[FZN_NOTES_PURGE_MAX][FZN_PUBKEY_LEN];
	static fzn_notes_purge_t p;
	size_t held = 0, i, j, done;
	fzn_notes_err_t err;

	if (!store || !store->ops || !heard || !released || !finished)
		return FZN_NOTES_ERR_MALFORMED;
	*released = 0;
	*finished = 0;
	if (!store->ops->list
	    || !store->ops->list(store->ops->ctx, FZN_PERSIST_NOTE_PURGE, (uint8_t *)keys,
	                         FZN_NOTES_PURGE_MAX, &held))
		return FZN_NOTES_ERR_BACKEND;
	for (i = 0; i < held; i++) {
		int changed = 0;

		if (fzn_notes_purge_get(store, keys[i], &p) != FZN_NOTES_OK)
			continue;
		/* STAMPED BY A CLOCK SINCE SET BACK: age it from now. */
		if (p.queued_at_ms > now_ms) {
			p.queued_at_ms = now_ms;
			err = save(store, &p);
			if (err != FZN_NOTES_OK)
				return err;
			continue;
		}
		if (now_ms - p.queued_at_ms <= age_ms)
			continue;
		for (j = 0, done = 0; j < p.asked_count; j++) {
			if (!p.answered[j] && !heard(heard_ctx, p.asked[j], now_ms)) {
				p.answered[j] = 1u;
				changed = 1;
				(*released)++;
			}
			done += p.answered[j] ? 1u : 0u;
		}
		if (changed) {
			err = save(store, &p);
			if (err != FZN_NOTES_OK)
				return err;
		}
		/* EVERY HOST ANSWERED, NOW OR IN AN EARLIER ROUND: an all-answered
		 * purge still queued is one whose erase failed after the last
		 * answer, and this is the retry nothing else would make. */
		if (done == p.asked_count) {
			err = fzn_notes_purge_finish(store, p.id);
			if (err != FZN_NOTES_OK)
				return err;
			(*finished)++;
		}
	}
	return FZN_NOTES_OK;
}

fzn_notes_err_t fzn_notes_purge_trash(const fzn_notes_store_t *store, fzn_notes_view_t *view,
                                      const uint8_t self[FZN_PUBKEY_LEN],
                                      fzn_notes_asking_t asking, uint64_t now_ms,
                                      size_t *queued)
{
	/* GROWN TO THE VIEW'S NOTES (sec 1826): none, nothing. */
	static uint8_t (*ids)[FZN_TREE_ID_LEN];
	static size_t ids_cap;
	size_t i, j, n = 0, started = 0;
	fzn_notes_err_t err;

	if (queued)
		*queued = 0;
	if (!store || !view || !self || !asking.spelled)
		return FZN_NOTES_ERR_MALFORMED;
	err = fzn_notes_view_load(store, view);
	if (err != FZN_NOTES_OK)
		return err;
	if (view->count > ids_cap) {
		void *more = realloc(ids, view->count * sizeof(*ids));

		if (!more)
			return FZN_NOTES_ERR_BACKEND;
		ids = more;
		ids_cap = view->count;
	}
	fzn_scratch_used((void **)&ids, &ids_cap); /* scratch, sec 1828 */
	/* THIS HOST'S OWN TRASHED CLAIMS, the ids copied out before anything
	 * is erased under the view. */
	for (i = 0; i < view->count; i++) {
		fzn_note_meta_t meta;

		if (!fzn_ct_memeq(view->writers[i], self, FZN_PUBKEY_LEN)
		    || fzn_note_meta_open(view->nodes[i].content_type, view->nodes[i].content,
		                          view->nodes[i].content_len, &meta)
		               != FZN_NOTE_OK
		    || !(meta.flags & FZN_NOTE_FLAG_TRASHED))
			continue;
		memcpy(ids[n++], view->nodes[i].id, FZN_TREE_ID_LEN);
	}
	/* A NOTE ANOTHER DEVICE CHANGED and did not trash is not emptied, sec
	 * 2023: its version stands in the view beside the trashed one, and is
	 * the note. The view has folded what was written over, as the store's
	 * own test (`fzn_notes_purge_outlived`) does. */
	for (i = 0, j = 0; i < n; i++) {
		size_t k;
		int kept = 0;

		for (k = 0; k < view->count && !kept; k++) {
			fzn_note_meta_t meta;

			kept = memcmp(view->nodes[k].id, ids[i], FZN_TREE_ID_LEN) == 0
			       && fzn_note_meta_open(view->nodes[k].content_type, view->nodes[k].content,
			                             view->nodes[k].content_len, &meta)
			                  == FZN_NOTE_OK
			       && !(meta.flags & FZN_NOTE_FLAG_TRASHED);
		}
		if (!kept)
			memmove(ids[j++], ids[i], FZN_TREE_ID_LEN);
	}
	n = j;
	for (i = 0; i < n; i++) {
		int complete = 0;

		err = fzn_notes_purge_add(store, ids[i], asking, now_ms, &complete);
		if (err != FZN_NOTES_OK)
			return err;
		started++;
		if (complete) {
			err = fzn_notes_erase_note(store, ids[i], NULL);
			if (err != FZN_NOTES_OK)
				return err;
		}
	}
	if (queued)
		*queued = started;
	return FZN_NOTES_OK;
}
