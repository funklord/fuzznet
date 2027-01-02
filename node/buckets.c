/* See buckets.h. Rows are `node/buckets_row.situ`'s, written by the
 * builders situ generates from it and read through its views and
 * `validate` (sec 1382); the offsets below are only for the sizes of the
 * buffers that hold them. */

#include "buckets.h"
#include "../wire/generated/buckets_row.h"
#include "../wire/generated/buckets_row_build.h"

#include "../wire/bytes.h"

#include <limits.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#define VERSION 1u
/* fzn_buckets_bucket */
#define B_KIND 1u
#define B_SUBJECT 2u
#define B_MONTH (B_SUBJECT + FZN_PUBKEY_LEN)
#define B_COUNT (B_MONTH + 4u)
#define B_SUM (B_COUNT + 8u)
#define B_LEN (B_SUM + FZN_BUCKETS_ID_LEN)
/* fzn_buckets_gone */
#define G_LEN (B_MONTH + 4u)
/* fzn_buckets_item */
#define I_INDEXED (B_MONTH + 4u)
#define I_LEN (I_INDEXED + 1u)
#define I_ITEM (I_LEN + 2u)
/* fzn_buckets_ref, sec 570: the same head, then the size and the ref. */
#define REF_VERSION 2u
/* fzn_buckets_let_go_ids, sec 2261: 240 ids of 16 bytes, so that a row with its head is
 * within the 4096 bytes a file takes at the least. */
#define GONE_VERSION 4u
#define GONE_ID 16u
#define GONE_IDS 240u
#define GONE_DEPTH 31u
#define GONE_LEN (6u + GONE_IDS * GONE_ID)
/* fzn_buckets_let_go, sec 572: the head alone. */
#define LET_GO_VERSION 3u
#define L_LEN (I_INDEXED + 1u)
#define R_SIZE (I_INDEXED + 1u)
#define R_LEN (R_SIZE + 8u)
#define R_REF (R_LEN + 2u)
#define ROW_MAX (I_ITEM + FZN_BUCKETS_ITEM_MAX)
/* fzn_buckets_byref, sec 571. */
#define BR_ID 2u
#define BR_SIZE (BR_ID + FZN_BUCKETS_ID_LEN)
#define BR_LEN (BR_SIZE + 8u)
#define CHUNK_BYTES (FZN_BUCKETS_CHUNK * FZN_BUCKETS_ID_LEN)

const char *fzn_buckets_err_str(fzn_buckets_err_t err)
{
	switch (err) {
	case FZN_BUCKETS_OK:
		return "ok";
	case FZN_BUCKETS_MALFORMED:
		return "malformed";
	case FZN_BUCKETS_BACKEND:
		return "the store would not list, load or keep";
	case FZN_BUCKETS_FULL:
		return "more buckets of the kind than are listed";
	case FZN_BUCKETS_GONE:
		return "the bucket was let go here";
	case FZN_BUCKETS_ABSENT:
		return "no such item here";
	case FZN_BUCKETS_LARGE:
		return "the item is kept by its kind, not in a row";
	}
	return "unknown";
}

static int ready(const fzn_buckets_t *b, fzn_buckets_kind_t kind)
{
	return b && b->store && b->store->load && b->store->save && b->hash && b->hash->hash
	       && ((unsigned)kind < FZN_BUCKETS_KINDS || kind == FZN_BUCKETS_ASIDE);
}

int fzn_buckets_id(const fzn_hash_ops_t *hash, const uint8_t *item, size_t len,
                   uint8_t id[FZN_BUCKETS_ID_LEN])
{
	return hash && hash->hash && item && len && id
	       && hash->hash(hash->ctx, id, FZN_BUCKETS_ID_LEN, item, len);
}

/* A row's place: a domain, the kind, then `key` (a subject or an id), and
 * the month and a number where the row has them. */
static int row_of(const fzn_buckets_t *b, const char *domain, fzn_buckets_kind_t kind,
                  const uint8_t key[32], int with_month, uint32_t month, int with_n, uint32_t n,
                  uint8_t row[FZN_PUBKEY_LEN])
{
	uint8_t in[32u + 1u + 32u + 4u + 4u];
	size_t at = strlen(domain);

	if (at > 32u)
		return 0;
	memcpy(in, domain, at);
	in[at++] = (uint8_t)kind;
	memcpy(in + at, key, 32u);
	at += 32u;
	if (with_month) {
		fzn_put_be32(in + at, month);
		at += 4u;
	}
	if (with_n) {
		fzn_put_be32(in + at, n);
		at += 4u;
	}
	return b->hash->hash(b->hash->ctx, row, FZN_PUBKEY_LEN, in, at);
}

/* A BUCKET'S ROW, its count nought and its sum zero, built. */
static void bucket_new(uint8_t bytes[B_LEN], fzn_buckets_kind_t kind,
                       const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month)
{
	static const uint8_t zero[FZN_BUCKETS_ID_LEN];
	uint32_t wrote = 0;

	memset(bytes, 0, B_LEN);
	(void)fzn_buckets_row_fzn_buckets_bucket_build(bytes, B_LEN, VERSION, (fzn_buckets_row_fzn_buckets_kind_t)kind,
	                                               subject, month, 0u, zero, &wrote);
}

/* A BUCKET'S ROW, VIEWED, for its count and sum. */
static situ_view_t bucket_view(uint8_t bytes[B_LEN], situ_msg_t *m)
{
	situ_view_t v;

	situ_msg_init(m, bytes, B_LEN);
	(void)fzn_buckets_row_fzn_buckets_bucket_view(m, 0u, &v);
	return v;
}

static uint64_t bucket_count(uint8_t bytes[B_LEN])
{
	situ_msg_t m;

	return fzn_buckets_row_fzn_buckets_bucket_count_get(bucket_view(bytes, &m));
}

/* WHAT A BUCKET'S OR A GONE ROW SAYS IT IS, read as the schema says: the
 * row whole, this kind, and -- where the caller names them -- this subject
 * and month. */
static int bucket_is(uint8_t *row, size_t len, fzn_buckets_kind_t kind, const uint8_t *subject,
                     int with_month, uint32_t month)
{
	situ_msg_t m;
	situ_view_t v;

	if (len != B_LEN)
		return 0;
	situ_msg_init(&m, row, (uint32_t)len);
	return fzn_buckets_row_fzn_buckets_bucket_view(&m, 0u, &v) == SITU_OK
	       && fzn_buckets_row_fzn_buckets_bucket_validate(v) == SITU_OK
	       && fzn_buckets_row_fzn_buckets_bucket_kind_get(v) == (fzn_buckets_row_fzn_buckets_kind_t)kind
	       && (!subject || memcmp(fzn_buckets_row_fzn_buckets_bucket_subject_ptr(v), subject, FZN_PUBKEY_LEN) == 0)
	       && (!with_month || fzn_buckets_row_fzn_buckets_bucket_month_get(v) == month);
}

static int gone_is(uint8_t *row, size_t len, fzn_buckets_kind_t kind, const uint8_t subject[FZN_PUBKEY_LEN],
                   uint32_t month)
{
	situ_msg_t m;
	situ_view_t v;

	if (len != G_LEN)
		return 0;
	situ_msg_init(&m, row, (uint32_t)len);
	return fzn_buckets_row_fzn_buckets_gone_view(&m, 0u, &v) == SITU_OK
	       && fzn_buckets_row_fzn_buckets_gone_validate(v) == SITU_OK
	       && fzn_buckets_row_fzn_buckets_gone_kind_get(v) == (fzn_buckets_row_fzn_buckets_kind_t)kind
	       && memcmp(fzn_buckets_row_fzn_buckets_gone_subject_ptr(v), subject, FZN_PUBKEY_LEN) == 0
	       && fzn_buckets_row_fzn_buckets_gone_month_get(v) == month;
}

/* The bucket's row, read: 1 held, 0 not held, -1 the store failed, ROW_DAMAGED the
 * row is not this bucket's. */
#define ROW_DAMAGED (-2)
static int bucket_load(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                       const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
                       uint8_t bytes[B_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN];
	size_t len = 0;

	if (!row_of(b, "fuzznet.bucket", kind, subject, 1, month, 0, 0u, row))
		return -1;
	/* ONE THAT COULD NOT BE READ is not begun anew, its count nought, sec 2263. */
	if (!b->store->load(b->store->ctx, FZN_PERSIST_BUCKET, row, bytes, B_LEN, &len))
		return len == FZN_PERSIST_LOAD_FAILED ? -1 : 0;
	return bucket_is(bytes, len, kind, subject, 1, month) ? 1 : ROW_DAMAGED;
}

static int digest_of(const fzn_buckets_t *b, const uint8_t bytes[B_LEN],
                     uint8_t digest[FZN_BUCKETS_ID_LEN])
{
	static const char DOMAIN[] = "fuzznet.bucket.digest";
	uint8_t in[sizeof(DOMAIN) - 1u + B_LEN - 1u];

	memcpy(in, DOMAIN, sizeof(DOMAIN) - 1u);
	memcpy(in + sizeof(DOMAIN) - 1u, bytes + 1u, B_LEN - 1u);
	return b->hash->hash(b->hash->ctx, digest, FZN_BUCKETS_ID_LEN, in, sizeof(in));
}

static int fill(const fzn_buckets_t *b, uint8_t bytes[B_LEN], fzn_bucket_t *out)
{
	situ_msg_t m;
	situ_view_t v = bucket_view(bytes, &m);

	memcpy(out->subject, fzn_buckets_row_fzn_buckets_bucket_subject_ptr(v), FZN_PUBKEY_LEN);
	out->month = fzn_buckets_row_fzn_buckets_bucket_month_get(v);
	out->count = fzn_buckets_row_fzn_buckets_bucket_count_get(v);
	return digest_of(b, bytes, out->digest);
}

int fzn_buckets_gone(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                     const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month)
{
	uint8_t row[FZN_PUBKEY_LEN], bytes[G_LEN];
	size_t len = 0;

	return ready(b, kind) && subject
	       && row_of(b, "fuzznet.bucket.gone", kind, subject, 1, month, 0, 0u, row)
	       && b->store->load(b->store->ctx, FZN_PERSIST_BUCKET_IDS, row, bytes, sizeof(bytes),
	                         &len)
	       && gone_is(bytes, len, kind, subject, month);
}

/* An item's row, read: what it is (1 an item, 2 a ref, 3 let go), its
 * mark, head, and the item's bytes or the ref and size. Pointers into the
 * buffer it was read into. */
typedef struct row_read {
	int what;
	uint8_t indexed;
	const uint8_t *subject;
	uint32_t month;
	const uint8_t *data;
	size_t data_len;
	uint64_t size;
} row_read_t;

/* ONE ROW READ AS THE SCHEMA SAYS, sec 1382: its version names which of
 * the three it is, and that one's `required`, view and `validate` take it
 * -- every byte accounted for, the lengths and the mark in bounds; a ref of
 * size nought, which the schema does not refuse, the codec's. 0 for none
 * of them, or another kind's. */
static int row_read(uint8_t *bytes, size_t len, fzn_buckets_kind_t kind, row_read_t *r)
{
	situ_msg_t m;
	situ_view_t v;
	uint32_t need = 0;

	memset(r, 0, sizeof(*r));
	if (len < 1u || len > ROW_MAX)
		return 0;
	situ_msg_init(&m, bytes, (uint32_t)len);
	if (bytes[0] == VERSION) {
		if (fzn_buckets_row_fzn_buckets_item_required(bytes, (uint32_t)len, &need) != SITU_OK || need != len
		    || fzn_buckets_row_fzn_buckets_item_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
		    || fzn_buckets_row_fzn_buckets_item_validate(v) != SITU_OK
		    || fzn_buckets_row_fzn_buckets_item_kind_get(v) != (fzn_buckets_row_fzn_buckets_kind_t)kind)
			return 0;
		r->what = 1;
		r->indexed = fzn_buckets_row_fzn_buckets_item_indexed_get(v);
		r->subject = fzn_buckets_row_fzn_buckets_item_subject_ptr(v);
		r->month = fzn_buckets_row_fzn_buckets_item_month_get(v);
		r->data = fzn_buckets_row_fzn_buckets_item_item_ptr(v);
		r->data_len = fzn_buckets_row_fzn_buckets_item_len_get(v);
		return 1;
	}
	if (bytes[0] == REF_VERSION) {
		if (fzn_buckets_row_fzn_buckets_ref_required(bytes, (uint32_t)len, &need) != SITU_OK || need != len
		    || fzn_buckets_row_fzn_buckets_ref_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
		    || fzn_buckets_row_fzn_buckets_ref_validate(v) != SITU_OK
		    || fzn_buckets_row_fzn_buckets_ref_kind_get(v) != (fzn_buckets_row_fzn_buckets_kind_t)kind
		    || fzn_buckets_row_fzn_buckets_ref_size_get(v) < 1u)
			return 0;
		r->what = 2;
		r->indexed = fzn_buckets_row_fzn_buckets_ref_indexed_get(v);
		r->subject = fzn_buckets_row_fzn_buckets_ref_subject_ptr(v);
		r->month = fzn_buckets_row_fzn_buckets_ref_month_get(v);
		r->data = fzn_buckets_row_fzn_buckets_ref_ref_ptr(v);
		r->data_len = fzn_buckets_row_fzn_buckets_ref_len_get(v);
		r->size = fzn_buckets_row_fzn_buckets_ref_size_get(v);
		return 2;
	}
	if (bytes[0] == LET_GO_VERSION) {
		if (len != L_LEN || fzn_buckets_row_fzn_buckets_let_go_view(&m, 0u, &v) != SITU_OK
		    || fzn_buckets_row_fzn_buckets_let_go_validate(v) != SITU_OK
		    || fzn_buckets_row_fzn_buckets_let_go_kind_get(v) != (fzn_buckets_row_fzn_buckets_kind_t)kind)
			return 0;
		r->what = 3;
		r->indexed = fzn_buckets_row_fzn_buckets_let_go_indexed_get(v);
		r->subject = fzn_buckets_row_fzn_buckets_let_go_subject_ptr(v);
		r->month = fzn_buckets_row_fzn_buckets_let_go_month_get(v);
		return 3;
	}
	return 0;
}

/* THE MARK SET on a row of any of the three, by its own view. */
static void set_indexed(uint8_t *bytes, size_t len, uint8_t indexed)
{
	situ_msg_t m;
	situ_view_t v;

	situ_msg_init(&m, bytes, (uint32_t)len);
	if (bytes[0] == VERSION && fzn_buckets_row_fzn_buckets_item_view(&m, 0u, (uint32_t)len, &v) == SITU_OK)
		fzn_buckets_row_fzn_buckets_item_indexed_set(v, indexed);
	else if (bytes[0] == REF_VERSION && fzn_buckets_row_fzn_buckets_ref_view(&m, 0u, (uint32_t)len, &v) == SITU_OK)
		fzn_buckets_row_fzn_buckets_ref_indexed_set(v, indexed);
	else if (bytes[0] == LET_GO_VERSION && fzn_buckets_row_fzn_buckets_let_go_view(&m, 0u, &v) == SITU_OK)
		fzn_buckets_row_fzn_buckets_let_go_indexed_set(v, indexed);
}

/* THE ROW OF `id`, read into `out` (ROW_MAX) and parsed into `r`: 1 an
 * item held in it, 2 a ref to one its kind keeps (sec 570), 3 one let go
 * (sec 572), 0 none or not this kind's; its length into `*len`. */
static int row_load(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                    const uint8_t id[FZN_BUCKETS_ID_LEN], uint8_t *out, size_t *len, row_read_t *r)
{
	uint8_t row[FZN_PUBKEY_LEN];

	*len = 0;
	memset(r, 0, sizeof(*r));
	if (!row_of(b, "fuzznet.bucket.item", kind, id, 0, 0u, 0, 0u, row)
	    || !b->store->load(b->store->ctx, FZN_PERSIST_BUCKET_ITEM, row, out, ROW_MAX, len))
		return 0;
	return row_read(out, *len, kind, r);
}

static int item_save(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                     const uint8_t id[FZN_BUCKETS_ID_LEN], const uint8_t *bytes, size_t len)
{
	uint8_t row[FZN_PUBKEY_LEN];

	return row_of(b, "fuzznet.bucket.item", kind, id, 0, 0u, 0, 0u, row)
	       && b->store->save(b->store->ctx, FZN_PERSIST_BUCKET_ITEM, row, bytes, len);
}

/* ---- the ids let go of, sec 2261 -------------------------------------------
 *
 * An item let go leaves its id listed for good (sec 572), so that its bucket's digest stands
 * and nobody's copy is fetched again. Each was a row of its own, 39 bytes in a file of 4096:
 * a host that held 2000 records kept 83,000 such, 340 MB, and more each minute. They share
 * rows now, by how the id begins: one row for all, until it is full and gives its ids to
 * sixteen, a half byte further on, and so on. An id is asked about in one read, or two or
 * three where there are many. */

/* THE ROW of the ids whose first `depth` half bytes are `id`'s. */
static int gone_row(const fzn_buckets_t *b, fzn_buckets_kind_t kind, const uint8_t *id, unsigned depth,
                    uint8_t row[FZN_PUBKEY_LEN])
{
	uint8_t key[32];

	memset(key, 0, sizeof(key));
	memcpy(key, id, depth / 2u);
	if (depth & 1u)
		key[depth / 2u] = id[depth / 2u] & 0xf0u;
	return row_of(b, "fuzznet.bucket.let-go", kind, key, 1, depth, 0, 0u, row);
}

static unsigned half_byte(const uint8_t *id, unsigned at)
{
	return at & 1u ? id[at / 2u] & 0x0fu : id[at / 2u] >> 4;
}

/* One such row, its ids into `ids`: 1 and how many, 2 where it gave them further on, 0 for
 * none or one that is not this, -1 where the store failed. */
static int gone_load(const fzn_buckets_t *b, fzn_buckets_kind_t kind, const uint8_t *id, unsigned depth,
                     uint8_t ids[GONE_IDS * GONE_ID], size_t *n)
{
	uint8_t row[FZN_PUBKEY_LEN], bytes[GONE_LEN];
	situ_msg_t m;
	situ_view_t v;
	uint32_t need = 0;
	size_t len = 0;

	*n = 0;
	if (!gone_row(b, kind, id, depth, row))
		return -1;
	if (!b->store->load(b->store->ctx, FZN_PERSIST_BUCKET_IDS, row, bytes, sizeof(bytes), &len))
		return len == FZN_PERSIST_LOAD_FAILED ? -1 : 0;
	if (len > sizeof(bytes))
		return 0;
	situ_msg_init(&m, bytes, (uint32_t)len);
	if (fzn_buckets_row_fzn_buckets_let_go_ids_required(bytes, (uint32_t)len, &need) != SITU_OK || need != len
	    || fzn_buckets_row_fzn_buckets_let_go_ids_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_buckets_row_fzn_buckets_let_go_ids_validate(v) != SITU_OK
	    || fzn_buckets_row_fzn_buckets_let_go_ids_kind_get(v) != (fzn_buckets_row_fzn_buckets_kind_t)kind
	    || fzn_buckets_row_fzn_buckets_let_go_ids_depth_get(v) != depth
	    || fzn_buckets_row_fzn_buckets_let_go_ids_len_get(v) % GONE_ID != 0u)
		return 0;
	if (fzn_buckets_row_fzn_buckets_let_go_ids_split_get(v))
		return 2;
	*n = fzn_buckets_row_fzn_buckets_let_go_ids_len_get(v) / GONE_ID;
	memcpy(ids, fzn_buckets_row_fzn_buckets_let_go_ids_ids_ptr(v), *n * GONE_ID);
	return 1;
}

/* Written; one of no ids is removed. */
static int gone_save(const fzn_buckets_t *b, fzn_buckets_kind_t kind, const uint8_t *id, unsigned depth, int split,
                     const uint8_t *ids, size_t n)
{
	uint8_t row[FZN_PUBKEY_LEN], bytes[GONE_LEN];
	uint32_t wrote = 0;

	if (!gone_row(b, kind, id, depth, row))
		return 0;
	if (!n && !split)
		return b->store->remove(b->store->ctx, FZN_PERSIST_BUCKET_IDS, row);
	return fzn_buckets_row_fzn_buckets_let_go_ids_build(bytes, GONE_LEN, GONE_VERSION, (fzn_buckets_row_fzn_buckets_kind_t)kind,
	                                                    (uint8_t)depth, split ? 1u : 0u, ids, (uint32_t)(n * GONE_ID), &wrote)
	               == SITU_OK
	       && b->store->save(b->store->ctx, FZN_PERSIST_BUCKET_IDS, row, bytes, wrote);
}

static int gone_order(const void *x, const void *y)
{
	return memcmp(x, y, GONE_ID);
}

/* `n` IDS, in order and each once, put where they belong from `depth` on. `fresh`: what stands
 * there is of a split that was cut, and counts for nothing. THE SIXTEEN BEFORE THE ONE, so a
 * split cut part way leaves the full row as it was. */
static int gone_put(const fzn_buckets_t *b, fzn_buckets_kind_t kind, const uint8_t *ids, size_t n, unsigned depth, int fresh)
{
	uint8_t held[GONE_IDS * GONE_ID], *all = NULL;
	size_t n_held = 0, i, k, out = 0;
	int is = 0, ok = 1;

	if (!n)
		return 1;
	if (!fresh)
		is = gone_load(b, kind, ids, depth, held, &n_held);
	if (is < 0)
		return 0;
	if (is != 2) {
		all = malloc((n + n_held) * GONE_ID);
		if (!all)
			return 0;
		memcpy(all, held, n_held * GONE_ID);
		memcpy(all + n_held * GONE_ID, ids, n * GONE_ID);
		qsort(all, n + n_held, GONE_ID, gone_order);
		for (i = 0; i < n + n_held; i++)
			if (!out || memcmp(all + (out - 1u) * GONE_ID, all + i * GONE_ID, GONE_ID) != 0) {
				memmove(all + out * GONE_ID, all + i * GONE_ID, GONE_ID);
				out++;
			}
		if (out <= GONE_IDS) {
			ok = (out == n_held) || gone_save(b, kind, ids, depth, 0, all, out);
			free(all);
			return ok;
		}
		ids = all;
		n = out;
		fresh = 1;
	}
	if (depth == GONE_DEPTH)
		ok = 0;
	for (i = 0; ok && i < 16u && fresh; i++) {
		uint8_t at[GONE_ID];

		/* WHAT A CUT SPLIT LEFT where none of these goes. */
		for (k = 0; k < n && half_byte(ids + k * GONE_ID, depth) != i; k++)
			;
		if (k < n)
			continue;
		memcpy(at, ids, sizeof(at));
		at[depth / 2u] = (uint8_t)(depth & 1u ? (at[depth / 2u] & 0xf0u) | i : i << 4);
		ok = gone_save(b, kind, at, depth + 1u, 0, NULL, 0u);
	}
	for (i = 0; ok && i < n; i = k) {
		const unsigned of = half_byte(ids + i * GONE_ID, depth);

		for (k = i + 1u; k < n && half_byte(ids + k * GONE_ID, depth) == of; k++)
			;
		ok = gone_put(b, kind, ids + i * GONE_ID, k - i, depth + 1u, fresh);
	}
	if (ok && fresh)
		ok = gone_save(b, kind, ids, depth, 1, NULL, 0u);
	free(all);
	return ok;
}

/* WHETHER `id` is let go of; where it is, `take_out` has it there no more: 1, 0, or -1 where
 * the store failed. */
static int gone_has(const fzn_buckets_t *b, fzn_buckets_kind_t kind, const uint8_t id[FZN_BUCKETS_ID_LEN], int take_out)
{
	uint8_t ids[GONE_IDS * GONE_ID];
	unsigned depth;
	size_t n = 0, i;

	for (depth = 0; depth <= GONE_DEPTH; depth++) {
		const int is = gone_load(b, kind, id, depth, ids, &n);

		if (is <= 0)
			return is;
		if (is == 2)
			continue;
		for (i = 0; i < n && memcmp(ids + i * GONE_ID, id, GONE_ID) != 0; i++)
			;
		if (i == n)
			return 0;
		if (!take_out)
			return 1;
		memmove(ids + i * GONE_ID, ids + (i + 1u) * GONE_ID, (n - i - 1u) * GONE_ID);
		return gone_save(b, kind, id, depth, 0, ids, n - 1u) ? 1 : -1;
	}
	return 0;
}

/* ITEMS LET GO AND TAKEN AGAIN in this process, whichever store: a memo of what is let go that
 * was filled before is worth nothing after. */
static uint64_t items_revived;

/* Chunk `c` of a bucket's ids, into `out` (CHUNK_BYTES): its length in
 * bytes, -1 where the store failed, or ROW_DAMAGED where there is none or it is not one. */
static long chunk_load(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                       const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month, uint32_t c,
                       uint8_t out[CHUNK_BYTES])
{
	uint8_t row[FZN_PUBKEY_LEN];
	size_t len = 0;

	if (!row_of(b, "fuzznet.bucket.ids", kind, subject, 1, month, 1, c, row))
		return -1;
	if (!b->store->load(b->store->ctx, FZN_PERSIST_BUCKET_IDS, row, out, CHUNK_BYTES, &len))
		return len == FZN_PERSIST_LOAD_FAILED ? -1 : ROW_DAMAGED;
	return len % FZN_BUCKETS_ID_LEN ? ROW_DAMAGED : (long)len;
}

/* sum += id, modulo 2^256. */
void fzn_buckets_sum_add(uint8_t sum[FZN_BUCKETS_ID_LEN], const uint8_t id[FZN_BUCKETS_ID_LEN])
{
	unsigned carry = 0;
	size_t i;

	for (i = FZN_BUCKETS_ID_LEN; i > 0u; i--) {
		unsigned v = (unsigned)sum[i - 1u] + id[i - 1u] + carry;

		sum[i - 1u] = (uint8_t)v;
		carry = v >> 8;
	}
}

/* sum -= id, modulo 2^256. */
static void sum_sub(uint8_t sum[FZN_BUCKETS_ID_LEN], const uint8_t id[FZN_BUCKETS_ID_LEN])
{
	unsigned borrow = 0;
	size_t i;

	for (i = FZN_BUCKETS_ID_LEN; i > 0u; i--) {
		unsigned v = 256u + sum[i - 1u] - id[i - 1u] - borrow;

		sum[i - 1u] = (uint8_t)v;
		borrow = v < 256u;
	}
}

static fzn_buckets_err_t mend_sweep(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                    const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month);
static int damage_mended(const fzn_buckets_t *b, fzn_buckets_kind_t kind, const uint8_t subject[FZN_PUBKEY_LEN],
                         uint32_t month);

/* TAKE `id` UNDER (kind, subject, month), its row -- an item or a ref,
 * its mark at I_INDEXED -- in `row_bytes`. */
static fzn_buckets_err_t take(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                              const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
                              const uint8_t id[FZN_BUCKETS_ID_LEN], uint8_t *row_bytes,
                              size_t row_len, int *added)
{
	static uint8_t held_row[ROW_MAX];
	uint8_t bucket[B_LEN], chunk[CHUNK_BYTES], row[FZN_PUBKEY_LEN];
	uint64_t count;
	size_t in_chunk, held_len = 0;
	int held, indexed = 0;
	row_read_t was;
	int what;

	if (fzn_buckets_gone(b, kind, subject, month))
		return FZN_BUCKETS_GONE;
	/* A SWEEP CUT PART WAY, sec 2158, finished before anything is put after it. */
	if (kind == FZN_BUCKETS_MESSAGES && mend_sweep(b, kind, subject, month) != FZN_BUCKETS_OK)
		return FZN_BUCKETS_BACKEND;
	/* TAKEN AND INDEXED ALREADY: nothing to do. Saved but not indexed --
	 * a crash between the two -- is indexed now. LET GO AND TAKEN AGAIN --
	 * its kind found the same bytes again, a file back where it was -- is
	 * restored where it stands, its id counted already (sec 572). Only a
	 * kind's own keeping comes here for such an id: a let-go id is held, so
	 * nothing fetches or is pushed it. */
	what = row_load(b, kind, id, held_row, &held_len, &was);
	if (!what) {
		const int gone = held_len == FZN_PERSIST_LOAD_FAILED ? -1 : gone_has(b, kind, id, 0);

		if (gone < 0)
			return FZN_BUCKETS_BACKEND;
		if (gone) {
			what = 3;
			was.indexed = 1u;
		}
	}
	switch (what) {
	case 3:
		if (was.indexed != 1u)
			break;
		set_indexed(row_bytes, row_len, 1u);
		/* THE ITEM, AND THEN ITS ID LET GO NO MORE: a crash between leaves both, and the
		 * item is what is read first. */
		if (!item_save(b, kind, id, row_bytes, row_len) || (!held_len && gone_has(b, kind, id, 1) < 0))
			return FZN_BUCKETS_BACKEND;
		items_revived++;
		if (added)
			*added = 1;
		return FZN_BUCKETS_OK;
	case 1:
	case 2:
		if (was.indexed == 1u)
			return FZN_BUCKETS_OK;
		break;
	default:
		break;
	}
	held = bucket_load(b, kind, subject, month, bucket);
	if (held == ROW_DAMAGED && damage_mended(b, kind, subject, month))
		held = bucket_load(b, kind, subject, month, bucket);
	if (held < 0)
		return FZN_BUCKETS_BACKEND;
	if (!held)
		bucket_new(bucket, kind, subject, month);
	count = bucket_count(bucket);
	if (count / FZN_BUCKETS_CHUNK >= UINT32_MAX)
		return FZN_BUCKETS_FULL;
	/* THE ROW, THEN THE ID AND COUNT, THEN THE MARK. A crash before the
	 * count leaves an item no listing names, taken again next time -- its
	 * id written over, since a chunk is read only as far as the count. One
	 * after the count, before the mark, leaves its id the last counted,
	 * which this finds rather than counting it twice. */
	set_indexed(row_bytes, row_len, 0u);
	if (!item_save(b, kind, id, row_bytes, row_len))
		return FZN_BUCKETS_BACKEND;
	if (count > 0u) {
		size_t last = (size_t)((count - 1u) % FZN_BUCKETS_CHUNK);
		long n = chunk_load(b, kind, subject, month, (uint32_t)((count - 1u) / FZN_BUCKETS_CHUNK),
		                    chunk);

		/* ITS LAST CHUNK DAMAGED, sec 2440: the bucket is made whole of what is left, and
		 * this put after that. Nothing was ever added to such a one again. */
		if (n != -1 && n < (long)((last + 1u) * FZN_BUCKETS_ID_LEN) && damage_mended(b, kind, subject, month)) {
			held = bucket_load(b, kind, subject, month, bucket);
			if (held < 0)
				return FZN_BUCKETS_BACKEND;
			if (!held)
				bucket_new(bucket, kind, subject, month);
			count = bucket_count(bucket);
			last = count ? (size_t)((count - 1u) % FZN_BUCKETS_CHUNK) : 0u;
			n = count ? chunk_load(b, kind, subject, month, (uint32_t)((count - 1u) / FZN_BUCKETS_CHUNK), chunk)
			          : (long)FZN_BUCKETS_ID_LEN;
		}
		if (n < (long)((last + 1u) * FZN_BUCKETS_ID_LEN))
			return FZN_BUCKETS_BACKEND;
		indexed = count && memcmp(chunk + last * FZN_BUCKETS_ID_LEN, id, FZN_BUCKETS_ID_LEN) == 0;
	}
	if (!indexed) {
		in_chunk = (size_t)(count % FZN_BUCKETS_CHUNK);
		/* The chunk being filled is the one just read, unless the last id
		 * closed it. */
		if (in_chunk == 0u)
			memset(chunk, 0, sizeof(chunk));
		memcpy(chunk + in_chunk * FZN_BUCKETS_ID_LEN, id, FZN_BUCKETS_ID_LEN);
		if (!row_of(b, "fuzznet.bucket.ids", kind, subject, 1, month, 1,
		            (uint32_t)(count / FZN_BUCKETS_CHUNK), row)
		    || !b->store->save(b->store->ctx, FZN_PERSIST_BUCKET_IDS, row, chunk,
		                       (in_chunk + 1u) * FZN_BUCKETS_ID_LEN))
			return FZN_BUCKETS_BACKEND;
		{
			situ_msg_t m;
			situ_view_t v = bucket_view(bucket, &m);

			fzn_buckets_row_fzn_buckets_bucket_count_set(v, count + 1u);
			fzn_buckets_sum_add(fzn_buckets_row_fzn_buckets_bucket_sum_ptr(v), id);
		}
		if (!row_of(b, "fuzznet.bucket", kind, subject, 1, month, 0, 0u, row)
		    || !b->store->save(b->store->ctx, FZN_PERSIST_BUCKET, row, bucket, B_LEN))
			return FZN_BUCKETS_BACKEND;
	}
	set_indexed(row_bytes, row_len, 1u);
	if (!item_save(b, kind, id, row_bytes, row_len))
		return FZN_BUCKETS_BACKEND;
	if (added)
		*added = 1;
	return FZN_BUCKETS_OK;
}

fzn_buckets_err_t fzn_buckets_add(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                  const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
                                  const uint8_t *item, size_t len, int *added)
{
	static uint8_t row_bytes[ROW_MAX];
	uint8_t id[FZN_BUCKETS_ID_LEN];
	uint32_t wrote = 0;

	if (added)
		*added = 0;
	if (!ready(b, kind) || !subject || !item || len == 0u || len > FZN_BUCKETS_ITEM_MAX
	    || !fzn_buckets_id(b->hash, item, len, id)
	    || fzn_buckets_row_fzn_buckets_item_build(row_bytes, ROW_MAX, VERSION, (fzn_buckets_row_fzn_buckets_kind_t)kind,
	                                              subject, month, 0u, item, (uint32_t)len, &wrote)
	               != SITU_OK)
		return FZN_BUCKETS_MALFORMED;
	return take(b, kind, subject, month, id, row_bytes, wrote, added);
}

fzn_buckets_err_t fzn_buckets_add_ref(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                      const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
                                      const uint8_t id[FZN_BUCKETS_ID_LEN], uint64_t size,
                                      const uint8_t *ref, size_t ref_len, int *added)
{
	uint8_t row_bytes[R_REF + FZN_BUCKETS_REF_MAX];
	fzn_buckets_err_t err;
	uint32_t wrote = 0;

	if (added)
		*added = 0;
	if (!ready(b, kind) || !subject || !id || !ref || ref_len == 0u
	    || ref_len > FZN_BUCKETS_REF_MAX || size == 0u || size > FZN_BUCKETS_LARGE_MAX
	    || fzn_buckets_row_fzn_buckets_ref_build(row_bytes, (uint32_t)sizeof(row_bytes), REF_VERSION,
	                                             (fzn_buckets_row_fzn_buckets_kind_t)kind, subject, month, 0u, size,
	                                             ref, (uint32_t)ref_len, &wrote)
	               != SITU_OK)
		return FZN_BUCKETS_MALFORMED;
	err = take(b, kind, subject, month, id, row_bytes, wrote, added);
	if (err != FZN_BUCKETS_OK)
		return err;
	/* AND WHAT THE REF WAS TAKEN AS, so a scan knows the file. sec 571. */
	{
		uint8_t key[FZN_BUCKETS_ID_LEN], row[FZN_PUBKEY_LEN], br[BR_LEN];
		uint32_t br_len = 0;

		if (fzn_buckets_row_fzn_buckets_byref_build(br, BR_LEN, VERSION, (fzn_buckets_row_fzn_buckets_kind_t)kind, id,
		                                            size, &br_len)
		            != SITU_OK
		    || !b->hash->hash(b->hash->ctx, key, sizeof(key), ref, ref_len)
		    || !row_of(b, "fuzznet.bucket.byref", kind, key, 0, 0u, 0, 0u, row)
		    || !b->store->save(b->store->ctx, FZN_PERSIST_BUCKET_IDS, row, br, sizeof(br)))
			return FZN_BUCKETS_BACKEND;
	}
	return FZN_BUCKETS_OK;
}

fzn_buckets_err_t fzn_buckets_by_ref(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                     const uint8_t *ref, size_t ref_len,
                                     uint8_t id[FZN_BUCKETS_ID_LEN], uint64_t *size)
{
	uint8_t key[FZN_BUCKETS_ID_LEN], row[FZN_PUBKEY_LEN], br[BR_LEN];
	size_t len = 0;
	situ_msg_t m;
	situ_view_t v;

	if (!ready(b, kind) || !ref || ref_len == 0u || ref_len > FZN_BUCKETS_REF_MAX || !id
	    || !size)
		return FZN_BUCKETS_MALFORMED;
	if (!b->hash->hash(b->hash->ctx, key, sizeof(key), ref, ref_len)
	    || !row_of(b, "fuzznet.bucket.byref", kind, key, 0, 0u, 0, 0u, row))
		return FZN_BUCKETS_BACKEND;
	if (!b->store->load(b->store->ctx, FZN_PERSIST_BUCKET_IDS, row, br, sizeof(br), &len))
		return len == FZN_PERSIST_LOAD_FAILED ? FZN_BUCKETS_BACKEND : FZN_BUCKETS_ABSENT;
	if (len != BR_LEN)
		return FZN_BUCKETS_ABSENT;
	/* READ AS THE SCHEMA SAYS, sec 1382. */
	situ_msg_init(&m, br, BR_LEN);
	if (fzn_buckets_row_fzn_buckets_byref_view(&m, 0u, &v) != SITU_OK
	    || fzn_buckets_row_fzn_buckets_byref_validate(v) != SITU_OK
	    || fzn_buckets_row_fzn_buckets_byref_kind_get(v) != (fzn_buckets_row_fzn_buckets_kind_t)kind)
		return FZN_BUCKETS_ABSENT;
	memcpy(id, fzn_buckets_row_fzn_buckets_byref_id_ptr(v), FZN_BUCKETS_ID_LEN);
	*size = fzn_buckets_row_fzn_buckets_byref_size_get(v);
	return FZN_BUCKETS_OK;
}

int fzn_buckets_has(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                    const uint8_t id[FZN_BUCKETS_ID_LEN])
{
	static uint8_t bytes[ROW_MAX];
	size_t len = 0;
	row_read_t r;

	if (!ready(b, kind) || !id)
		return 0;
	if (row_load(b, kind, id, bytes, &len, &r))
		return r.indexed == 1u;
	/* ONE THAT COULD NOT BE ASKED ABOUT is not fetched for that. */
	return len == FZN_PERSIST_LOAD_FAILED || gone_has(b, kind, id, 0) != 0;
}

fzn_buckets_err_t fzn_buckets_item(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                   const uint8_t id[FZN_BUCKETS_ID_LEN], uint8_t *out,
                                   size_t cap, size_t *len, uint8_t subject[FZN_PUBKEY_LEN],
                                   uint32_t *month)
{
	static uint8_t bytes[ROW_MAX];
	size_t n = 0;
	row_read_t r;
	int what;

	if (!ready(b, kind) || !id || !out || !len)
		return FZN_BUCKETS_MALFORMED;
	*len = 0;
	what = row_load(b, kind, id, bytes, &n, &r);
	/* LET GO, it is served as not held: what a node holding none of it
	 * would answer. */
	if (!what || what == 3 || r.indexed != 1u)
		return FZN_BUCKETS_ABSENT;
	if (subject)
		memcpy(subject, r.subject, FZN_PUBKEY_LEN);
	if (month)
		*month = r.month;
	if (what == 2)
		return FZN_BUCKETS_LARGE;
	if (r.data_len > cap)
		return FZN_BUCKETS_MALFORMED;
	memcpy(out, r.data, r.data_len);
	*len = r.data_len;
	return FZN_BUCKETS_OK;
}

fzn_buckets_err_t fzn_buckets_ref(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                  const uint8_t id[FZN_BUCKETS_ID_LEN],
                                  uint8_t ref[FZN_BUCKETS_REF_MAX], size_t *ref_len,
                                  uint64_t *size)
{
	static uint8_t bytes[ROW_MAX];
	size_t n = 0;
	row_read_t r;

	if (!ready(b, kind) || !id || !ref || !ref_len || !size)
		return FZN_BUCKETS_MALFORMED;
	*ref_len = 0;
	*size = 0;
	if (row_load(b, kind, id, bytes, &n, &r) != 2 || r.indexed != 1u)
		return FZN_BUCKETS_ABSENT;
	*ref_len = r.data_len;
	memcpy(ref, r.data, r.data_len);
	*size = r.size;
	return FZN_BUCKETS_OK;
}

fzn_buckets_err_t fzn_buckets_let_go_many(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                          const uint8_t (*ids)[FZN_BUCKETS_ID_LEN], size_t n, size_t *went)
{
	static uint8_t bytes[ROW_MAX];
	uint8_t row[FZN_PUBKEY_LEN], (*some)[GONE_ID];
	size_t i, k = 0, len = 0;
	row_read_t r;
	int ok;

	if (went)
		*went = 0;
	if (!ready(b, kind) || (n && !ids) || !b->store->remove)
		return FZN_BUCKETS_MALFORMED;
	if (!n)
		return FZN_BUCKETS_OK;
	if (n > SIZE_MAX / sizeof(*some) || !(some = malloc(n * sizeof(*some))))
		return FZN_BUCKETS_BACKEND;
	/* THE HEAD OF ONE LET GO BEFORE sec 2261 goes the same way. */
	for (i = 0, ok = 1; ok && i < n; i++) {
		if (row_load(b, kind, ids[i], bytes, &len, &r) && r.indexed == 1u)
			memcpy(some[k++], ids[i], GONE_ID);
		ok = len != FZN_PERSIST_LOAD_FAILED;
	}
	qsort(some, k, sizeof(*some), gone_order);
	/* NAMED AS LET GO, AND THEN THE ROWS GONE: cut between, an item is there still, is what
	 * is read first, and is let go of the next time. */
	ok = ok && gone_put(b, kind, some[0], k, 0u, 0);
	free(some);
	for (i = 0; ok && i < n; i++)
		if (row_load(b, kind, ids[i], bytes, &len, &r) && r.indexed == 1u)
			ok = row_of(b, "fuzznet.bucket.item", kind, ids[i], 0, 0u, 0, 0u, row)
			     && b->store->remove(b->store->ctx, FZN_PERSIST_BUCKET_ITEM, row);
	if (ok && went)
		*went = k;
	return ok ? FZN_BUCKETS_OK : FZN_BUCKETS_BACKEND;
}

fzn_buckets_err_t fzn_buckets_let_go(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                     const uint8_t id[FZN_BUCKETS_ID_LEN])
{
	size_t went = 0;
	fzn_buckets_err_t err;

	if (!id)
		return FZN_BUCKETS_MALFORMED;
	err = fzn_buckets_let_go_many(b, kind, (const uint8_t (*)[FZN_BUCKETS_ID_LEN])id, 1u, &went);
	if (err != FZN_BUCKETS_OK || went)
		return err;
	switch (gone_has(b, kind, id, 0)) {
	case 1:
		return FZN_BUCKETS_OK;
	case 0:
		return FZN_BUCKETS_ABSENT;
	default:
		return FZN_BUCKETS_BACKEND;
	}
}

int fzn_buckets_digest_of(const fzn_buckets_t *b, fzn_buckets_kind_t kind, const uint8_t subject[FZN_PUBKEY_LEN],
                          uint32_t month, uint64_t count, const uint8_t sum[FZN_BUCKETS_ID_LEN],
                          uint8_t digest[FZN_BUCKETS_ID_LEN])
{
	uint8_t bytes[B_LEN];
	situ_msg_t m;
	situ_view_t v;

	if (!ready(b, kind) || !subject || !sum || !digest)
		return 0;
	bucket_new(bytes, kind, subject, month);
	v = bucket_view(bytes, &m);
	fzn_buckets_row_fzn_buckets_bucket_count_set(v, count);
	memcpy(fzn_buckets_row_fzn_buckets_bucket_sum_ptr(v), sum, FZN_BUCKETS_ID_LEN);
	return digest_of(b, bytes, digest);
}

fzn_buckets_err_t fzn_buckets_bucket(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                     const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
                                     fzn_bucket_t *out)
{
	uint8_t bytes[B_LEN];
	int held;

	if (!ready(b, kind) || !subject || !out)
		return FZN_BUCKETS_MALFORMED;
	held = bucket_load(b, kind, subject, month, bytes);
	if (held == ROW_DAMAGED && damage_mended(b, kind, subject, month))
		held = bucket_load(b, kind, subject, month, bytes);
	if (held < 0)
		return FZN_BUCKETS_BACKEND;
	if (!held) {
		bucket_new(bytes, kind, subject, month);
	}
	return fill(b, bytes, out) ? FZN_BUCKETS_OK : FZN_BUCKETS_BACKEND;
}

static int by_place(const void *a, const void *c)
{
	const fzn_bucket_t *x = (const fzn_bucket_t *)a, *y = (const fzn_bucket_t *)c;
	int d = memcmp(x->subject, y->subject, FZN_PUBKEY_LEN);

	if (d)
		return d;
	return x->month < y->month ? -1 : x->month > y->month;
}

/* ONE WALK OF THE BUCKET ROWS, sec 791: each of `kind` held and not gone,
 * into `*out` -- room `*room`, grown when `grow` -- through the store's
 * walk, so no buffer of every row's name bounds how many there are. */
typedef struct listing {
	const fzn_buckets_t *b;
	fzn_buckets_kind_t kind;
	fzn_bucket_t **out;
	size_t *room;
	int grow;
	size_t held;
	fzn_buckets_err_t err;
} listing_t;

static int list_one(void *arg, const uint8_t subject[FZN_PUBKEY_LEN])
{
	listing_t *l = (listing_t *)arg;
	uint8_t bytes[B_LEN];
	size_t len = 0;

	/* ONE DAMAGED IS PASSED OVER, sec 2440, as another kind's is: it ended the listing, and with
	 * it every conversation's round with every other device. One the store could not read just
	 * now ends it still, since what is missing from a list is asked for. */
	if (!l->b->store->load(l->b->store->ctx, FZN_PERSIST_BUCKET, subject, bytes, sizeof(bytes),
	                       &len)) {
		if (len != FZN_PERSIST_LOAD_FAILED)
			return 1;
		l->err = FZN_BUCKETS_BACKEND;
		return 0;
	}
	/* ANOTHER KIND'S, OR NOT A BUCKET: passed over. A gone bucket's row
	 * left by a crash part way through its drop is not offered. */
	if (!bucket_is(bytes, len, l->kind, NULL, 0, 0u))
		return 1;
	{
		situ_msg_t m;
		situ_view_t v = bucket_view(bytes, &m);

		if (fzn_buckets_gone(l->b, l->kind, fzn_buckets_row_fzn_buckets_bucket_subject_ptr(v),
		                     fzn_buckets_row_fzn_buckets_bucket_month_get(v)))
			return 1;
	}
	if (l->held >= *l->room) {
		size_t want = *l->room ? 2u * *l->room : 64u;
		fzn_bucket_t *more;

		if (!l->grow || want < *l->room || want > SIZE_MAX / sizeof(fzn_bucket_t)
		    || !(more = realloc(*l->out, want * sizeof(fzn_bucket_t)))) {
			l->err = FZN_BUCKETS_FULL;
			return 0;
		}
		*l->out = more;
		*l->room = want;
	}
	if (!fill(l->b, bytes, &(*l->out)[l->held])) {
		l->err = FZN_BUCKETS_BACKEND;
		return 0;
	}
	l->held++;
	return 1;
}

/* THE SLOT'S ROWS, each to `list_one`: through the store's walk, or, for
 * a backend without one, its list into a room of FZN_PERSIST_EACH_FALLBACK
 * as `fzn_persist_each` gives -- not called, so this module links without
 * the persist module's own. */
static int each_row(const fzn_persist_ops_t *ops, listing_t *l)
{
	static uint8_t room[FZN_PERSIST_EACH_FALLBACK * FZN_PUBKEY_LEN];
	size_t found = 0, i;

	if (ops->each)
		return ops->each(ops->ctx, FZN_PERSIST_BUCKET, list_one, l);
	if (!ops->list || !ops->list(ops->ctx, FZN_PERSIST_BUCKET, room, FZN_PERSIST_EACH_FALLBACK,
	                             &found))
		return 0;
	for (i = 0; i < found; i++)
		if (!list_one(l, room + i * FZN_PUBKEY_LEN))
			break;
	return 1;
}

static fzn_buckets_err_t list_rows(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                   fzn_bucket_t **out, size_t *room, int grow, size_t *count)
{
	listing_t l;

	memset(&l, 0, sizeof(l));
	l.b = b;
	l.kind = kind;
	l.out = out;
	l.room = room;
	l.grow = grow;
	l.err = FZN_BUCKETS_OK;
	if (!each_row(b->store, &l))
		return l.err != FZN_BUCKETS_OK ? l.err : FZN_BUCKETS_BACKEND;
	if (l.err != FZN_BUCKETS_OK)
		return l.err;
	if (l.held)
		qsort(*out, l.held, sizeof(**out), by_place);
	*count = l.held;
	return FZN_BUCKETS_OK;
}

fzn_buckets_err_t fzn_buckets_list(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                   fzn_bucket_t *out, size_t max, size_t *count)
{
	size_t room = max;

	if (count)
		*count = 0;
	if (!ready(b, kind) || !out || !count)
		return FZN_BUCKETS_MALFORMED;
	/* A LIST THAT DOES NOT FIT FAILS, by the persist ops' own rule. */
	return list_rows(b, kind, &out, &room, 0, count);
}

fzn_buckets_err_t fzn_buckets_list_all(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                       fzn_bucket_t **list, size_t *room, size_t *count)
{
	if (count)
		*count = 0;
	if (!ready(b, kind) || !list || !room || !count || (!*list && *room))
		return FZN_BUCKETS_MALFORMED;
	return list_rows(b, kind, list, room, 1, count);
}

fzn_buckets_err_t fzn_buckets_ids(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                  const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
                                  uint64_t from, uint8_t (*ids)[FZN_BUCKETS_ID_LEN], size_t max,
                                  size_t *count, uint64_t *total)
{
	uint8_t bucket[B_LEN], chunk[CHUNK_BYTES];
	uint64_t n, at;
	size_t got = 0;
	int held, mended = 0;

	if (count)
		*count = 0;
	if (total)
		*total = 0;
	if (!ready(b, kind) || !subject || !ids || !count || !total)
		return FZN_BUCKETS_MALFORMED;
again:
	held = bucket_load(b, kind, subject, month, bucket);
	if (held == ROW_DAMAGED && damage_mended(b, kind, subject, month))
		held = bucket_load(b, kind, subject, month, bucket);
	if (held < 0)
		return FZN_BUCKETS_BACKEND;
	if (!held || fzn_buckets_gone(b, kind, subject, month))
		return FZN_BUCKETS_OK;
	n = bucket_count(bucket);
	*total = n;
	got = 0;
	for (at = from; at < n && got < max;) {
		uint32_t c = (uint32_t)(at / FZN_BUCKETS_CHUNK);
		long len = chunk_load(b, kind, subject, month, c, chunk);
		size_t k = (size_t)(at % FZN_BUCKETS_CHUNK);

		if (len == -1)
			return FZN_BUCKETS_BACKEND;
		for (; len > 0 && k * FZN_BUCKETS_ID_LEN < (size_t)len && at < n && got < max; k++, at++)
			memcpy(ids[got++], chunk + k * FZN_BUCKETS_ID_LEN, FZN_BUCKETS_ID_LEN);
		/* A CHUNK DAMAGED, or shorter than the count says: mended, sec 2440, and listed from
		 * there, once. The bucket was never listed again, here or to another device. */
		if (k < FZN_BUCKETS_CHUNK && at < n && got < max) {
			if (mended++ || !damage_mended(b, kind, subject, month))
				return FZN_BUCKETS_BACKEND;
			goto again;
		}
	}
	*count = got;
	return FZN_BUCKETS_OK;
}

/* ---- the items held, sec 2258 ---------------------------------------------- */

void fzn_buckets_let_go_free(fzn_buckets_let_go_memo_t *memo)
{
	if (!memo)
		return;
	free(memo->rows);
	free(memo->heads);
	memset(memo, 0, sizeof(*memo));
}

/* THE PLACE OF `chunk` among `rows`: its own, or the empty one it would have. The name is a
 * hash's bytes, so any of them spread it. */
static fzn_buckets_spent_t *spent_at(fzn_buckets_spent_t *rows, size_t cap, const uint8_t chunk[FZN_BUCKETS_CHUNK_NAME])
{
	size_t at = (size_t)fzn_get_be32(chunk) & (cap - 1u);

	while (rows[at].items && memcmp(rows[at].chunk, chunk, FZN_BUCKETS_CHUNK_NAME) != 0)
		at = (at + 1u) & (cap - 1u);
	return &rows[at];
}

static uint64_t spent_of(fzn_buckets_let_go_memo_t *memo, const uint8_t chunk[FZN_BUCKETS_CHUNK_NAME])
{
	if (memo->revived != items_revived)
		fzn_buckets_let_go_free(memo);
	memo->revived = items_revived;
	return memo->cap ? spent_at(memo->rows, memo->cap, chunk)->items : 0u;
}

/* With no room it is not remembered, and is read again. */
static void spent_set(fzn_buckets_let_go_memo_t *memo, const uint8_t chunk[FZN_BUCKETS_CHUNK_NAME], uint64_t items)
{
	fzn_buckets_spent_t *row;

	if (memo->n * 2u >= memo->cap) {
		const size_t want = memo->cap ? memo->cap * 2u : 64u;
		fzn_buckets_spent_t *grown = want <= SIZE_MAX / 2u / sizeof(*grown) ? calloc(want, sizeof(*grown)) : NULL;
		size_t i;

		if (!grown)
			return;
		for (i = 0; i < memo->cap; i++)
			if (memo->rows[i].items)
				*spent_at(grown, want, memo->rows[i].chunk) = memo->rows[i];
		free(memo->rows);
		memo->rows = grown;
		memo->cap = want;
	}
	row = spent_at(memo->rows, memo->cap, chunk);
	if (!row->items) {
		memcpy(row->chunk, chunk, FZN_BUCKETS_CHUNK_NAME);
		memo->n++;
	}
	row->items = items;
}

/* A HEAD FOUND, sec 2261, to be moved: 0 with no room, and it is found again. */
static int head_found(fzn_buckets_let_go_memo_t *memo, const uint8_t id[FZN_BUCKETS_ID_LEN])
{
	if (memo->n_heads == memo->cap_heads) {
		const size_t want = memo->cap_heads ? memo->cap_heads * 2u : 64u;
		uint8_t (*more)[FZN_BUCKETS_ID_LEN] = want <= SIZE_MAX / 2u / sizeof(*more)
		                                              ? realloc(memo->heads, want * sizeof(*more)) : NULL;

		if (!more)
			return 0;
		memo->heads = more;
		memo->cap_heads = want;
	}
	memcpy(memo->heads[memo->n_heads++], id, FZN_BUCKETS_ID_LEN);
	memo->heads_in_order = 0;
	return 1;
}

fzn_buckets_err_t fzn_buckets_heads_move(const fzn_buckets_t *b, fzn_buckets_kind_t kind, fzn_buckets_let_go_memo_t *memo,
                                         size_t most, size_t *moved)
{
	size_t n;
	fzn_buckets_err_t err;

	if (moved)
		*moved = 0;
	if (!memo)
		return FZN_BUCKETS_MALFORMED;
	n = memo->n_heads < most ? memo->n_heads : most;
	/* IN ORDER, so that a few go to the same rows. */
	if (n && !memo->heads_in_order)
		qsort(memo->heads, memo->n_heads, sizeof(*memo->heads), gone_order);
	memo->heads_in_order = 1;
	err = fzn_buckets_let_go_many(b, kind, (const uint8_t (*)[FZN_BUCKETS_ID_LEN])(memo->heads + (memo->n_heads - n)), n, moved);
	/* FAILED, THEY ARE FORGOTTEN, and found after the next start: a store that is full is not
	 * asked the same every tick. */
	memo->n_heads = err == FZN_BUCKETS_OK ? memo->n_heads - n : 0u;
	if (!memo->n_heads) {
		free(memo->heads);
		memo->heads = NULL;
		memo->cap_heads = 0;
	}
	return err;
}

void fzn_buckets_walk_begin(fzn_buckets_walk_t *w, fzn_buckets_kind_t kind, const uint8_t subject[FZN_PUBKEY_LEN],
                            uint32_t month, uint64_t from)
{
	memset(w, 0, sizeof(*w));
	w->kind = kind;
	memcpy(w->subject, subject, FZN_PUBKEY_LEN);
	w->month = month;
	w->at = from;
}

/* The next one held, of `want`, what `row_load` says: 1 bytes, 2 a ref. */
static int walk_to(const fzn_buckets_t *b, fzn_buckets_let_go_memo_t *memo, fzn_buckets_walk_t *w, int want,
                   uint8_t id[FZN_BUCKETS_ID_LEN], uint8_t *out, size_t cap, size_t *len)
{
	static uint8_t bytes[ROW_MAX];

	if (!w || !id || !out || !len || !ready(b, w->kind))
		return -1;
	for (;;) {
		size_t n = 0;
		row_read_t r;
		int what;

		if (w->k == w->n) {
			const uint64_t first = w->at - w->at % FZN_BUCKETS_CHUNK;
			uint8_t name[FZN_BUCKETS_ID_LEN];
			uint64_t total = 0;

			if (fzn_buckets_ids(b, w->kind, w->subject, w->month, first, w->ids, FZN_BUCKETS_CHUNK, &w->n, &total)
			    != FZN_BUCKETS_OK)
				return -1;
			w->k = (size_t)(w->at - first);
			if (w->k >= w->n) {
				w->k = w->n = 0;
				return 0;
			}
			/* A FULL ONE ALONE: what is still filled is another with each item, and would
			 * leave one behind each time. */
			w->items = 0;
			w->named = memo && w->n == FZN_BUCKETS_CHUNK
			           && b->hash->hash(b->hash->ctx, name, sizeof(name), &w->ids[0][0], sizeof(w->ids));
			if (w->named) {
				memcpy(w->chunk, name, sizeof(w->chunk));
				w->items = spent_of(memo, w->chunk);
			}
		}
		memcpy(id, w->ids[w->k], FZN_BUCKETS_ID_LEN);
		w->at++;
		if (w->items >> w->k++ & 1u)
			continue;
		what = row_load(b, w->kind, id, bytes, &n, &r);
		/* LET GO: no row, or the head of one from before sec 2261, which is moved soon. */
		if (w->named && (what == 3 ? !b->store->remove || head_found(memo, id) : !what && !n)) {
			w->items |= (uint64_t)1u << (w->k - 1u);
			spent_set(memo, w->chunk, w->items);
		}
		if (what != want || r.indexed != 1u || r.data_len > cap)
			continue;
		memcpy(out, r.data, r.data_len);
		*len = r.data_len;
		return 1;
	}
}

int fzn_buckets_walk_next(const fzn_buckets_t *b, fzn_buckets_let_go_memo_t *memo, fzn_buckets_walk_t *w,
                          uint8_t id[FZN_BUCKETS_ID_LEN], uint8_t *out, size_t cap, size_t *len)
{
	return walk_to(b, memo, w, 1, id, out, cap, len);
}

int fzn_buckets_walk_ref(const fzn_buckets_t *b, fzn_buckets_let_go_memo_t *memo, fzn_buckets_walk_t *w,
                         uint8_t id[FZN_BUCKETS_ID_LEN], uint8_t ref[FZN_BUCKETS_REF_MAX], size_t *len)
{
	return walk_to(b, memo, w, 2, id, ref, FZN_BUCKETS_REF_MAX, len);
}

fzn_buckets_err_t fzn_buckets_drop(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                   const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month)
{
	uint8_t row[FZN_PUBKEY_LEN], gone[G_LEN], bucket[B_LEN], chunk[CHUNK_BYTES];
	uint64_t n, c;
	int held;

	if (!ready(b, kind) || !subject || !b->store->remove)
		return FZN_BUCKETS_MALFORMED;
	{
		uint32_t wrote = 0;

		if (fzn_buckets_row_fzn_buckets_gone_build(gone, G_LEN, VERSION, (fzn_buckets_row_fzn_buckets_kind_t)kind,
		                                           subject, month, &wrote)
		    != SITU_OK)
			return FZN_BUCKETS_MALFORMED;
	}
	if (!row_of(b, "fuzznet.bucket.gone", kind, subject, 1, month, 0, 0u, row)
	    || !b->store->save(b->store->ctx, FZN_PERSIST_BUCKET_IDS, row, gone, sizeof(gone)))
		return FZN_BUCKETS_BACKEND;
	/* MENDED FIRST where it is damaged, sec 2440: what a rule lets go of is gone whole. */
	(void)damage_mended(b, kind, subject, month);
	held = bucket_load(b, kind, subject, month, bucket);
	if (held < 0)
		return FZN_BUCKETS_BACKEND;
	if (!held)
		return FZN_BUCKETS_OK;
	n = bucket_count(bucket);
	for (c = 0; c * FZN_BUCKETS_CHUNK < n; c++) {
		long len = chunk_load(b, kind, subject, month, (uint32_t)c, chunk);
		size_t k;

		if (len < 0)
			return FZN_BUCKETS_BACKEND;
		for (k = 0; k * FZN_BUCKETS_ID_LEN < (size_t)len; k++)
			if (!row_of(b, "fuzznet.bucket.item", kind, chunk + k * FZN_BUCKETS_ID_LEN, 0, 0u,
			            0, 0u, row)
			    || !b->store->remove(b->store->ctx, FZN_PERSIST_BUCKET_ITEM, row)
			    || gone_has(b, kind, chunk + k * FZN_BUCKETS_ID_LEN, 1) < 0)
				return FZN_BUCKETS_BACKEND;
		if (!row_of(b, "fuzznet.bucket.ids", kind, subject, 1, month, 1, (uint32_t)c, row)
		    || !b->store->remove(b->store->ctx, FZN_PERSIST_BUCKET_IDS, row))
			return FZN_BUCKETS_BACKEND;
	}
	return row_of(b, "fuzznet.bucket", kind, subject, 1, month, 0, 0u, row)
	               && b->store->remove(b->store->ctx, FZN_PERSIST_BUCKET, row)
	               ? FZN_BUCKETS_OK
	               : FZN_BUCKETS_BACKEND;
}

/* ---- items taken out of a bucket, sec 2158 --------------------------------- */

#define SW_LEN 46u

/* A bucket's ids as they are to be, being written. */
typedef struct writing {
	uint8_t bucket[B_LEN], chunk[CHUNK_BYTES];
	uint64_t n;
} writing_t;

static int sweeping_row(const fzn_buckets_t *b, fzn_buckets_kind_t kind, const uint8_t subject[FZN_PUBKEY_LEN],
                        uint32_t month, uint8_t row[FZN_PUBKEY_LEN])
{
	return row_of(b, "fuzznet.bucket.sweeping", kind, subject, 1, month, 0, 0u, row);
}

/* THE CHUNK HOLDING THE LAST ID WRITTEN, saved: all of it, or what there is. */
static int writing_chunk(const fzn_buckets_t *b, const writing_t *w, fzn_buckets_kind_t kind,
                         const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month)
{
	const uint64_t last = w->n - 1u;
	uint8_t row[FZN_PUBKEY_LEN];

	return w->n == 0u
	       || (row_of(b, "fuzznet.bucket.ids", kind, subject, 1, month, 1, (uint32_t)(last / FZN_BUCKETS_CHUNK), row)
	           && b->store->save(b->store->ctx, FZN_PERSIST_BUCKET_IDS, row, w->chunk,
	                             (size_t)(last % FZN_BUCKETS_CHUNK + 1u) * FZN_BUCKETS_ID_LEN));
}

static int writing_put(const fzn_buckets_t *b, writing_t *w, fzn_buckets_kind_t kind,
                       const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month, const uint8_t id[FZN_BUCKETS_ID_LEN])
{
	situ_msg_t m;
	const size_t k = (size_t)(w->n % FZN_BUCKETS_CHUNK);

	memcpy(w->chunk + k * FZN_BUCKETS_ID_LEN, id, FZN_BUCKETS_ID_LEN);
	fzn_buckets_sum_add(fzn_buckets_row_fzn_buckets_bucket_sum_ptr(bucket_view(w->bucket, &m)), id);
	w->n++;
	return k + 1u < FZN_BUCKETS_CHUNK || writing_chunk(b, w, kind, subject, month);
}

/* THE WRITING DONE: its last chunk, its count, and the chunks past it that the
 * bucket had before, of `had` ids, removed. */
static int writing_end(const fzn_buckets_t *b, writing_t *w, fzn_buckets_kind_t kind,
                       const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month, uint64_t had)
{
	uint8_t row[FZN_PUBKEY_LEN];
	situ_msg_t m;
	uint64_t c;

	fzn_buckets_row_fzn_buckets_bucket_count_set(bucket_view(w->bucket, &m), w->n);
	if ((w->n % FZN_BUCKETS_CHUNK && !writing_chunk(b, w, kind, subject, month))
	    || !row_of(b, "fuzznet.bucket", kind, subject, 1, month, 0, 0u, row)
	    || !(w->n ? b->store->save(b->store->ctx, FZN_PERSIST_BUCKET, row, w->bucket, B_LEN)
	              : b->store->remove(b->store->ctx, FZN_PERSIST_BUCKET, row)))
		return 0;
	for (c = (w->n + FZN_BUCKETS_CHUNK - 1u) / FZN_BUCKETS_CHUNK; c * FZN_BUCKETS_CHUNK < had; c++)
		if (!row_of(b, "fuzznet.bucket.ids", kind, subject, 1, month, 1, (uint32_t)c, row)
		    || !b->store->remove(b->store->ctx, FZN_PERSIST_BUCKET_IDS, row))
			return 0;
	return 1;
}

static int id_order(const void *x, const void *y)
{
	return memcmp(x, y, FZN_BUCKETS_ID_LEN);
}

/* EVERY ID A BUCKET'S CHUNKS NAME, of `had`, into `*ids` (freed by the caller):
 * how many, or -1. */
static long ids_read(const fzn_buckets_t *b, fzn_buckets_kind_t kind, const uint8_t subject[FZN_PUBKEY_LEN],
                     uint32_t month, uint64_t had, int whole, uint8_t (**ids)[FZN_BUCKETS_ID_LEN])
{
	uint8_t chunk[CHUNK_BYTES];
	size_t n = 0, k;
	uint64_t c;

	*ids = NULL;
	if (had > (uint64_t)LONG_MAX / FZN_BUCKETS_ID_LEN
	    || !(*ids = malloc((size_t)(had ? had : 1u) * FZN_BUCKETS_ID_LEN)))
		return -1;
	for (c = 0; c * FZN_BUCKETS_CHUNK < had; c++) {
		const long len = chunk_load(b, kind, subject, month, (uint32_t)c, chunk);

		if (len == -1 || (len < 0 && whole))
			return -1;
		for (k = 0; len > 0 && k * FZN_BUCKETS_ID_LEN < (size_t)len && n < had; k++)
			memcpy((*ids)[n++], chunk + k * FZN_BUCKETS_ID_LEN, FZN_BUCKETS_ID_LEN);
	}
	return whole && n != had ? -1 : (long)n;
}

/* A SWEEP CUT PART WAY: ids are written lowest first, so each that stays is
 * named by a chunk still, at its old place or its new one -- maybe both -- and
 * one that went has no row. So the bucket is what its chunks name, once each,
 * that a row stands for. A bucket no sweep was cut in is left alone. */
static fzn_buckets_err_t mend_sweep(const fzn_buckets_t *b, fzn_buckets_kind_t kind,
                                    const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month)
{
	static uint8_t item[ROW_MAX];
	uint8_t row[FZN_PUBKEY_LEN], bytes[SW_LEN], (*ids)[FZN_BUCKETS_ID_LEN] = NULL;
	writing_t w;
	size_t len = 0;
	row_read_t r;
	situ_msg_t m;
	situ_view_t v;
	uint64_t had;
	long n, i;
	int ok = 1;

	if (!sweeping_row(b, kind, subject, month, row))
		return FZN_BUCKETS_BACKEND;
	if (!b->store->load(b->store->ctx, FZN_PERSIST_BUCKET_IDS, row, bytes, sizeof(bytes), &len) || len != SW_LEN)
		return FZN_BUCKETS_OK;
	situ_msg_init(&m, bytes, SW_LEN);
	if (fzn_buckets_row_fzn_buckets_sweeping_view(&m, 0u, &v) != SITU_OK
	    || fzn_buckets_row_fzn_buckets_sweeping_validate(v) != SITU_OK)
		return FZN_BUCKETS_OK;
	had = fzn_buckets_row_fzn_buckets_sweeping_had_get(v);
	n = ids_read(b, kind, subject, month, had, 0, &ids);
	if (n > 1)
		qsort(ids, (size_t)n, FZN_BUCKETS_ID_LEN, id_order);
	bucket_new(w.bucket, kind, subject, month);
	w.n = 0;
	for (i = 0; ok && i < n; i++)
		if ((i == 0 || memcmp(ids[i], ids[i - 1], FZN_BUCKETS_ID_LEN) != 0)
		    && row_load(b, FZN_BUCKETS_MESSAGES, ids[i], item, &len, &r))
			ok = writing_put(b, &w, kind, subject, month, ids[i]);
	free(ids);
	return n >= 0 && ok && writing_end(b, &w, kind, subject, month, had) && b->store->remove(b->store->ctx, FZN_PERSIST_BUCKET_IDS, row)
	               ? FZN_BUCKETS_OK
	               : FZN_BUCKETS_BACKEND;
}

/* ---- a bucket whose rows are damaged, sec 2440 ------------------------------ */

static uint64_t buckets_mended;

uint64_t fzn_buckets_mended(void)
{
	return buckets_mended;
}

/* THE IDS OF ITEMS that say they are of the bucket, from their own rows. */
typedef struct finding {
	const fzn_buckets_t *b;
	fzn_buckets_kind_t kind;
	const uint8_t *subject;
	uint32_t month;
	uint8_t (*ids)[FZN_BUCKETS_ID_LEN];
	size_t n, room;
	int ok;
} finding_t;

static int find_one(void *arg, const uint8_t row[FZN_PUBKEY_LEN])
{
	static uint8_t bytes[ROW_MAX];
	finding_t *f = (finding_t *)arg;
	uint8_t id[FZN_BUCKETS_ID_LEN];
	uint64_t size = 0;
	size_t len = 0;
	fzn_buckets_err_t err;
	row_read_t r;
	int what;

	/* ONE THE STORE WILL NOT GIVE JUST NOW may be of the bucket: made without it, the bucket
	 * would be whole and never looked at again, and the item in nobody's list. */
	if (!f->b->store->load(f->b->store->ctx, FZN_PERSIST_BUCKET_ITEM, row, bytes, sizeof(bytes), &len))
		return f->ok = len != FZN_PERSIST_LOAD_FAILED;
	what = row_read(bytes, len, f->kind, &r);
	if ((what != 1 && what != 2) || r.indexed != 1u || r.month != f->month
	    || memcmp(r.subject, f->subject, FZN_PUBKEY_LEN) != 0)
		return 1;
	err = what == 1 ? (fzn_buckets_id(f->b->hash, r.data, r.data_len, id) ? FZN_BUCKETS_OK : FZN_BUCKETS_BACKEND)
	                : fzn_buckets_by_ref(f->b, f->kind, r.data, r.data_len, id, &size);
	if (err != FZN_BUCKETS_OK)
		return f->ok = err != FZN_BUCKETS_BACKEND;
	if (f->n == f->room) {
		const size_t want = f->room ? 2u * f->room : 64u;
		uint8_t (*more)[FZN_BUCKETS_ID_LEN] = realloc(f->ids, want * sizeof(*more));

		if (!more) {
			f->ok = 0;
			return 0;
		}
		f->ids = more;
		f->room = want;
	}
	memcpy(f->ids[f->n++], id, FZN_BUCKETS_ID_LEN);
	return 1;
}

/* THE ITEMS' ROWS, each to `find_one`, as `each_row` goes through the buckets'. */
static int find_all(finding_t *f)
{
	static uint8_t room[FZN_PERSIST_EACH_FALLBACK * FZN_PUBKEY_LEN];
	const fzn_persist_ops_t *ops = f->b->store;
	size_t found = 0, i;

	f->ok = 1;
	if (ops->each)
		return ops->each(ops->ctx, FZN_PERSIST_BUCKET_ITEM, find_one, f) && f->ok;
	if (!ops->list || !ops->list(ops->ctx, FZN_PERSIST_BUCKET_ITEM, room, FZN_PERSIST_EACH_FALLBACK, &found))
		return 0;
	for (i = 0; i < found && find_one(f, room + i * FZN_PUBKEY_LEN); i++)
		;
	return f->ok;
}

/* Ids lost from one bucket, at the most, for it to be mended. */
#define DAMAGE_MOST (1u << 20)

/* THE BUCKET MADE WHOLE where its row or a chunk of its ids is damaged: of the ids its chunks
 * still give, each where it stands, and of those its items' own rows say, in the places that
 * lost theirs. What is found nowhere -- an id let go of -- is of it no more, and another
 * device that lists it is told it is held. 1 where there was damage and it is mended. THE COUNT
 * FIRST, AND THEN THE CHUNKS, so that one cut between is damaged still, and mended the next
 * time. */
static int damage_mended(const fzn_buckets_t *b, fzn_buckets_kind_t kind, const uint8_t subject[FZN_PUBKEY_LEN],
                         uint32_t month)
{
	uint8_t bucket[B_LEN], chunk[CHUNK_BYTES], row[FZN_PUBKEY_LEN];
	uint8_t (*ids)[FZN_BUCKETS_ID_LEN] = NULL, (*more)[FZN_BUCKETS_ID_LEN];
	uint8_t (*there)[FZN_BUCKETS_ID_LEN] = NULL;
	/* A MESSAGE'S ITEM IS IN ONE OF TWO, and its row does not say which. */
	const fzn_buckets_kind_t beside = kind == FZN_BUCKETS_ASIDE ? FZN_BUCKETS_MESSAGES : FZN_BUCKETS_ASIDE;
	const int two = kind == FZN_BUCKETS_ASIDE || kind == FZN_BUCKETS_MESSAGES;
	uint8_t (*theirs)[FZN_BUCKETS_ID_LEN] = NULL;
	long n_theirs = 0;
	const int held = bucket_load(b, kind, subject, month, bucket);
	uint64_t had = held == 1 ? bucket_count(bucket) : UINT64_MAX, c, chunks;
	uint8_t *have = NULL, *more_have;
	size_t places = 0, n_there = 0, total, tail, i, k, from = 0;
	int bad = held == ROW_DAMAGED, ok = 0;
	finding_t f;
	situ_msg_t m;

	memset(&f, 0, sizeof(f));
	if ((held != 1 && held != ROW_DAMAGED) || !b->store->remove)
		return 0;
	/* EACH PLACE, and whether its id is known. */
	for (c = 0; had == UINT64_MAX || c * FZN_BUCKETS_CHUNK < had; c++) {
		const long len = chunk_load(b, kind, subject, month, (uint32_t)c, chunk);
		const size_t of = had == UINT64_MAX || had - c * FZN_BUCKETS_CHUNK > FZN_BUCKETS_CHUNK
		                          ? FZN_BUCKETS_CHUNK : (size_t)(had - c * FZN_BUCKETS_CHUNK);
		const size_t got = len > 0 ? (size_t)len / FZN_BUCKETS_ID_LEN : 0u;

		if (len == -1)
			goto done;
		/* HOW MANY THERE WERE IS NOT KNOWN: as far as chunks come. */
		if (had == UINT64_MAX && !got)
			break;
		/* A COUNT THAT CANNOT BE is not gone through to its end. */
		if (places - n_there > DAMAGE_MOST || !(more = realloc(ids, (places + of) * sizeof(*ids))))
			goto done;
		ids = more;
		if (!(more_have = realloc(have, places + of)))
			goto done;
		have = more_have;
		bad |= got < of && had != UINT64_MAX;
		for (k = 0; k < of; k++) {
			have[places + k] = k < got;
			if (k < got) {
				memcpy(ids[places + k], chunk + k * FZN_BUCKETS_ID_LEN, FZN_BUCKETS_ID_LEN);
				n_there++;
			}
		}
		places += of;
	}
	if (!bad || (two && bucket_load(b, beside, subject, month, bucket) == 1
	             && (n_theirs = ids_read(b, beside, subject, month, bucket_count(bucket), 0, &theirs)) < 0))
		goto done;
	f.b = b;
	f.kind = two ? FZN_BUCKETS_MESSAGES : kind;
	f.subject = subject;
	f.month = month;
	if (!find_all(&f))
		goto done;
	/* THOSE OF THE ITEMS THAT NO CHUNK NAMES. */
	if (n_theirs > 1)
		qsort(theirs, (size_t)n_theirs, FZN_BUCKETS_ID_LEN, id_order);
	if (n_there && !(there = malloc(n_there * sizeof(*there))))
		goto done;
	for (i = k = 0; i < places; i++)
		if (have[i])
			memcpy(there[k++], ids[i], FZN_BUCKETS_ID_LEN);
	if (n_there > 1u)
		qsort(there, n_there, FZN_BUCKETS_ID_LEN, id_order);
	for (i = k = 0; i < f.n; i++)
		if ((!n_there || !bsearch(f.ids[i], there, n_there, FZN_BUCKETS_ID_LEN, id_order))
		    && (!n_theirs || !bsearch(f.ids[i], theirs, (size_t)n_theirs, FZN_BUCKETS_ID_LEN, id_order)))
			memmove(f.ids[k++], f.ids[i], FZN_BUCKETS_ID_LEN);
	f.n = k;
	total = n_there + f.n;
	if (total > places) {
		if (!(more = realloc(ids, total * sizeof(*ids))))
			goto done;
		ids = more;
		if (!(more_have = realloc(have, total)))
			goto done;
		have = more_have;
		memset(have + places, 0, total - places);
	}
	/* EACH PLACE WITHOUT ONE GIVEN IT: of the items found, then the last that stand past the end. */
	for (i = 0, tail = places; i < total; i++) {
		if (have[i])
			continue;
		if (from < f.n) {
			memcpy(ids[i], f.ids[from++], FZN_BUCKETS_ID_LEN);
			continue;
		}
		while (tail > total && !have[tail - 1u])
			tail--;
		if (tail <= total)
			goto done;
		memcpy(ids[i], ids[--tail], FZN_BUCKETS_ID_LEN);
	}
	bucket_new(bucket, kind, subject, month);
	fzn_buckets_row_fzn_buckets_bucket_count_set(bucket_view(bucket, &m), total);
	for (i = 0; i < total; i++)
		fzn_buckets_sum_add(fzn_buckets_row_fzn_buckets_bucket_sum_ptr(bucket_view(bucket, &m)), ids[i]);
	if (!row_of(b, "fuzznet.bucket", kind, subject, 1, month, 0, 0u, row)
	    || !(total ? b->store->save(b->store->ctx, FZN_PERSIST_BUCKET, row, bucket, B_LEN)
	               : b->store->remove(b->store->ctx, FZN_PERSIST_BUCKET, row)))
		goto done;
	chunks = ((uint64_t)total + FZN_BUCKETS_CHUNK - 1u) / FZN_BUCKETS_CHUNK;
	for (c = 0; c < chunks; c++) {
		const size_t at = (size_t)c * FZN_BUCKETS_CHUNK, n = total - at < FZN_BUCKETS_CHUNK ? total - at : FZN_BUCKETS_CHUNK;

		/* THE SAME BYTES ARE NOT WRITTEN AGAIN by the store. */
		if (!row_of(b, "fuzznet.bucket.ids", kind, subject, 1, month, 1, (uint32_t)c, row)
		    || !b->store->save(b->store->ctx, FZN_PERSIST_BUCKET_IDS, row, ids[at], n * FZN_BUCKETS_ID_LEN))
			goto done;
	}
	for (; c * FZN_BUCKETS_CHUNK < places; c++)
		if (!row_of(b, "fuzznet.bucket.ids", kind, subject, 1, month, 1, (uint32_t)c, row)
		    || !b->store->remove(b->store->ctx, FZN_PERSIST_BUCKET_IDS, row))
			goto done;
	ok = 1;
	buckets_mended++;
done:
	free(ids);
	free(have);
	free(there);
	free(theirs);
	free(f.ids);
	return ok;
}

/* `n` IDS put after those `kind` holds already, those it names among its last
 * passed over: a sweep cut between the two buckets lists them again. */
static int ids_append(const fzn_buckets_t *b, fzn_buckets_kind_t kind, const uint8_t subject[FZN_PUBKEY_LEN],
                      uint32_t month, uint8_t (*ids)[FZN_BUCKETS_ID_LEN], size_t n)
{
	uint8_t (*there)[FZN_BUCKETS_ID_LEN] = NULL;
	writing_t w;
	long held, len = 0;
	size_t i;
	int ok;

	if (!n)
		return 1;
	(void)damage_mended(b, kind, subject, month);
	held = bucket_load(b, kind, subject, month, w.bucket);
	if (held < 0)
		return 0;
	if (!held)
		bucket_new(w.bucket, kind, subject, month);
	w.n = bucket_count(w.bucket);
	held = ids_read(b, kind, subject, month, w.n, 1, &there);
	ok = held >= 0;
	if (held > 1)
		qsort(there, (size_t)held, FZN_BUCKETS_ID_LEN, id_order);
	if (ok && w.n % FZN_BUCKETS_CHUNK) {
		len = chunk_load(b, kind, subject, month, (uint32_t)(w.n / FZN_BUCKETS_CHUNK), w.chunk);
		ok = len >= (long)(w.n % FZN_BUCKETS_CHUNK * FZN_BUCKETS_ID_LEN);
	}
	for (i = 0; ok && i < n; i++)
		if (!held || !bsearch(ids[i], there, (size_t)held, FZN_BUCKETS_ID_LEN, id_order))
			ok = writing_put(b, &w, kind, subject, month, ids[i]);
	free(there);
	return ok && writing_end(b, &w, kind, subject, month, 0u);
}

/* THE IDS FROM PLACE `lo` ON WRITTEN AS THEY ARE TO BE, `n` of them now in `ids` where
 * there were `had` of the bucket in all: each chunk that `moved` says, lowest first, the
 * last with what it holds; then the bucket with its count, and then the chunks past it
 * removed. An id moved down is in its new place before its old one goes. */
static int part_written(const fzn_buckets_t *b, uint8_t bucket[B_LEN], fzn_buckets_kind_t kind,
                        const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month, uint64_t lo, uint64_t had,
                        const uint8_t (*ids)[FZN_BUCKETS_ID_LEN], const uint8_t *moved, uint64_t n)
{
	const uint64_t count = lo + n;
	uint8_t row[FZN_PUBKEY_LEN];
	situ_msg_t m;
	uint64_t c;

	for (c = lo / FZN_BUCKETS_CHUNK; c * FZN_BUCKETS_CHUNK < count; c++) {
		const uint64_t from = c * FZN_BUCKETS_CHUNK, to = from + FZN_BUCKETS_CHUNK < count ? from + FZN_BUCKETS_CHUNK : count;

		if (!moved[c - lo / FZN_BUCKETS_CHUNK] && to % FZN_BUCKETS_CHUNK == 0u)
			continue;
		if (!row_of(b, "fuzznet.bucket.ids", kind, subject, 1, month, 1, (uint32_t)c, row)
		    || !b->store->save(b->store->ctx, FZN_PERSIST_BUCKET_IDS, row, ids[from - lo],
		                       (size_t)(to - from) * FZN_BUCKETS_ID_LEN))
			return 0;
	}
	fzn_buckets_row_fzn_buckets_bucket_count_set(bucket_view(bucket, &m), count);
	if (!row_of(b, "fuzznet.bucket", kind, subject, 1, month, 0, 0u, row)
	    || !(count ? b->store->save(b->store->ctx, FZN_PERSIST_BUCKET, row, bucket, B_LEN)
	               : b->store->remove(b->store->ctx, FZN_PERSIST_BUCKET, row)))
		return 0;
	for (; c * FZN_BUCKETS_CHUNK < had; c++)
		if (!row_of(b, "fuzznet.bucket.ids", kind, subject, 1, month, 1, (uint32_t)c, row)
		    || !b->store->remove(b->store->ctx, FZN_PERSIST_BUCKET_IDS, row))
			return 0;
	return 1;
}

fzn_buckets_err_t fzn_buckets_sweep_part(const fzn_buckets_t *b, fzn_buckets_kind_t kind, fzn_buckets_kind_t to,
                                         const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
                                         fzn_buckets_judge_fn judge, void *ctx, uint64_t *at, uint64_t most, size_t *went)
{
	static uint8_t item[ROW_MAX];
	uint8_t row[FZN_PUBKEY_LEN], bytes[SW_LEN], bucket[B_LEN], chunk[CHUNK_BYTES];
	uint8_t (*ids)[FZN_BUCKETS_ID_LEN] = NULL, (*out)[FZN_BUCKETS_ID_LEN] = NULL, *goes = NULL, *moved = NULL;
	fzn_buckets_err_t err = FZN_BUCKETS_BACKEND;
	size_t len = 0, n_out = 0, k;
	uint32_t wrote = 0;
	situ_msg_t m;
	row_read_t r;
	uint64_t had, lo, n, i, c;
	int held;

	if (went)
		*went = 0;
	if (!ready(b, kind) || !ready(b, to) || !b->store->remove || !subject || !judge || !went || !at || !most
	    || (kind != FZN_BUCKETS_MESSAGES && kind != FZN_BUCKETS_ASIDE)
	    || (to != FZN_BUCKETS_MESSAGES && to != FZN_BUCKETS_ASIDE))
		return FZN_BUCKETS_MALFORMED;
	if (mend_sweep(b, kind, subject, month) != FZN_BUCKETS_OK
	    || (to != kind && mend_sweep(b, to, subject, month) != FZN_BUCKETS_OK))
		return FZN_BUCKETS_BACKEND;
	if (*at == UINT64_MAX)
		(void)damage_mended(b, kind, subject, month);
	if ((held = bucket_load(b, kind, subject, month, bucket)) < 0)
		return FZN_BUCKETS_BACKEND;
	had = held ? bucket_count(bucket) : 0u;
	if (*at > had)
		*at = had;
	if (*at == 0u)
		return FZN_BUCKETS_OK;
	/* A MONTH LET GO WHOLE takes nothing back: what was aside goes with it. */
	if (to != kind && fzn_buckets_gone(b, to, subject, month))
		to = kind;
	/* WHOLE CHUNKS FROM THE LAST NOT LOOKED AT, `most` ids or a chunk's more. */
	lo = *at > most ? (*at - most) / FZN_BUCKETS_CHUNK * FZN_BUCKETS_CHUNK : 0u;
	n = had - lo;
	if (n > (uint64_t)LONG_MAX / FZN_BUCKETS_ID_LEN || !(ids = malloc((size_t)n * FZN_BUCKETS_ID_LEN))
	    || !(out = malloc((size_t)(*at - lo) * FZN_BUCKETS_ID_LEN)) || !(goes = calloc((size_t)(*at - lo), 1u))
	    || !(moved = calloc((size_t)(n / FZN_BUCKETS_CHUNK + 1u), 1u)))
		goto done;
	for (i = 0, c = lo / FZN_BUCKETS_CHUNK; i < n; c++) {
		const long got = chunk_load(b, kind, subject, month, (uint32_t)c, chunk);

		for (k = 0; got > 0 && k * FZN_BUCKETS_ID_LEN < (size_t)got && i < n; k++)
			memcpy(ids[i++], chunk + k * FZN_BUCKETS_ID_LEN, FZN_BUCKETS_ID_LEN);
		if (got <= 0)
			goto done;
	}
	for (i = 0; i < *at - lo; i++)
		/* NO ROW, or one that is not an item, is nothing to judge: it stays as it is. */
		if (row_load(b, FZN_BUCKETS_MESSAGES, ids[i], item, &len, &r) == 1 && !judge(ctx, ids[i], r.data, r.data_len)) {
			goes[i] = 1u;
			memcpy(out[n_out++], ids[i], FZN_BUCKETS_ID_LEN);
		}
	if (!n_out) {
		*at = lo;
		err = FZN_BUCKETS_OK;
		goto done;
	}
	/* LISTED THERE FIRST, so a crash leaves an item listed twice and never
	 * nowhere; then the writing SAID, then the rows gone, then the ids again. */
	if ((to != kind && !ids_append(b, to, subject, month, out, n_out))
	    || fzn_buckets_row_fzn_buckets_sweeping_build(bytes, SW_LEN, VERSION, (fzn_buckets_row_fzn_buckets_kind_t)kind,
	                                                  subject, month, had, &wrote)
	               != SITU_OK
	    || !sweeping_row(b, kind, subject, month, row)
	    || !b->store->save(b->store->ctx, FZN_PERSIST_BUCKET_IDS, row, bytes, sizeof(bytes)))
		goto done;
	if (to == kind)
		for (k = 0; k < n_out; k++)
			if (!row_of(b, "fuzznet.bucket.item", FZN_BUCKETS_MESSAGES, out[k], 0, 0u, 0, 0u, row)
			    || !b->store->remove(b->store->ctx, FZN_PERSIST_BUCKET_ITEM, row))
				goto done;
	for (k = 0; k < n_out; k++)
		sum_sub(fzn_buckets_row_fzn_buckets_bucket_sum_ptr(bucket_view(bucket, &m)), out[k]);
	/* EACH THAT WENT HAS THE LAST ID THAT STAYS PUT IN ITS PLACE, so that only its own
	 * chunk is written again and not all that follow it. */
	for (i = 0; i < n && i < *at - lo; i++) {
		if (!goes[i])
			continue;
		while (n > i && n <= *at - lo && goes[n - 1u])
			n--;
		if (n <= i)
			break;
		memcpy(ids[i], ids[--n], FZN_BUCKETS_ID_LEN);
		moved[i / FZN_BUCKETS_CHUNK] = 1u;
	}
	if (!part_written(b, bucket, kind, subject, month, lo, had, (const uint8_t (*)[FZN_BUCKETS_ID_LEN])ids, moved, n)
	    || !sweeping_row(b, kind, subject, month, row) || !b->store->remove(b->store->ctx, FZN_PERSIST_BUCKET_IDS, row))
		goto done;
	*at = lo;
	*went = n_out;
	err = FZN_BUCKETS_OK;
done:
	free(ids);
	free(out);
	free(goes);
	free(moved);
	/* CUT: the ids are made again in another order, so all are judged again. */
	if (err != FZN_BUCKETS_OK)
		*at = UINT64_MAX;
	return err;
}

fzn_buckets_err_t fzn_buckets_sweep(const fzn_buckets_t *b, fzn_buckets_kind_t kind, fzn_buckets_kind_t to,
                                    const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month,
                                    fzn_buckets_judge_fn judge, void *ctx, size_t *went)
{
	uint64_t at = UINT64_MAX;

	return fzn_buckets_sweep_part(b, kind, to, subject, month, judge, ctx, &at, UINT64_MAX, went);
}
