/* See person_picture.h. */

#include "person_picture.h"

#include <stdlib.h>
#include <string.h>

#include "../wire/cmd.h"
#include "../wire/generated/contact_devices_wire.h"
#include "../wire/generated/contact_devices_wire_build.h"
#include "../wire/generated/person_picture_row.h"
#include "../wire/generated/person_picture_row_build.h"
#include "contact_devices.h"

#define ROW_MAX (43u + FZN_PERSON_PICTURE_MAX)

const uint8_t fzn_person_picture_own[FZN_PUBKEY_LEN];

static const uint8_t PNG[8] = { 0x89u, 'P', 'N', 'G', 0x0du, 0x0au, 0x1au, 0x0au };

int fzn_person_picture_none(const uint8_t hash[32])
{
	return memcmp(hash, fzn_person_picture_own, FZN_PERSON_PICTURE_HASH_LEN) == 0;
}

int fzn_person_picture_cmp(uint64_t a_at, const uint8_t a_hash[32], uint64_t b_at, const uint8_t b_hash[32])
{
	return a_at != b_at ? (a_at > b_at ? 1 : -1) : memcmp(a_hash, b_hash, FZN_PERSON_PICTURE_HASH_LEN);
}

int fzn_person_picture_known(const uint8_t *bytes, size_t len)
{
	return bytes && ((len > 3u && bytes[0] == 0xffu && bytes[1] == 0xd8u && bytes[2] == 0xffu)
	                 || (len > sizeof(PNG) && memcmp(bytes, PNG, sizeof(PNG)) == 0));
}

/* ---- whether one is plain ------------------------------------------------ */

static uint32_t be32(const uint8_t *p)
{
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static const char *const CUT_SHORT = "the picture is cut short, or something follows its end";
static const char *const SAYS_MORE = "the picture carries more than what draws it, such as where it was taken";

/* A PNG'S CHUNKS that say only how it is drawn. */
static int chunk_plain(const uint8_t *type)
{
	static const char *const plain[] = { "IHDR", "PLTE", "IDAT", "IEND", "tRNS", "gAMA", "cHRM", "sRGB", "pHYs", "sBIT", "bKGD" };
	size_t i;

	for (i = 0; i < sizeof(plain) / sizeof(plain[0]); i++)
		if (memcmp(type, plain[i], 4u) == 0)
			return 1;
	return 0;
}

static const char *png_refused(const uint8_t *b, size_t len)
{
	size_t at = sizeof(PNG);

	while (len - at >= 12u) {
		const uint32_t n = be32(b + at);

		if (n > len - at - 12u)
			return CUT_SHORT;
		if (!chunk_plain(b + at + 4u))
			return SAYS_MORE;
		if (memcmp(b + at + 4u, "IEND", 4u) == 0)
			return n == 0u && at + 12u == len ? NULL : CUT_SHORT;
		at += 12u + n;
	}
	return CUT_SHORT;
}

/* A JPEG'S SEGMENTS to its end: tables, frames and scans, a JFIF head without a
 * small picture of its own, and Adobe's one word on its colours. */
static const char *jpeg_refused(const uint8_t *b, size_t len)
{
	size_t at = 2u;

	while (len - at >= 2u) {
		uint8_t marker;
		size_t n;

		if (b[at] != 0xffu)
			return CUT_SHORT;
		marker = b[at + 1u];
		if (marker == 0xffu) {
			at++;
			continue;
		}
		if (marker == 0xd9u)
			return at + 2u == len ? NULL : CUT_SHORT;
		if (len - at < 4u)
			return CUT_SHORT;
		n = (size_t)b[at + 2u] << 8 | b[at + 3u];
		if (n < 2u || n > len - at - 2u)
			return CUT_SHORT;
		if (marker == 0xe0u ? (n != 16u || memcmp(b + at + 4u, "JFIF", 5u) != 0)
		                    : marker == 0xeeu ? (n != 14u || memcmp(b + at + 4u, "Adobe", 5u) != 0)
		                                      : (marker < 0xc0u || marker > 0xdfu || (marker >= 0xd0u && marker <= 0xd7u)))
			return SAYS_MORE;
		at += 2u + n;
		/* A SCAN'S OWN BYTES run to the next marker that is not one of
		 * theirs: a stuffed FF, or a restart. */
		if (marker == 0xdau)
			while (at < len && !(b[at] == 0xffu && at + 1u < len && b[at + 1u] != 0u && (b[at + 1u] < 0xd0u || b[at + 1u] > 0xd7u)))
				at++;
	}
	return CUT_SHORT;
}

const char *fzn_person_picture_refused(const uint8_t *bytes, size_t len)
{
	if (len > FZN_PERSON_PICTURE_MAX)
		return "a person's picture is at most 48 KiB";
	if (!fzn_person_picture_known(bytes, len))
		return "a person's picture is a JPEG or a PNG";
	return bytes[0] == 0xffu ? jpeg_refused(bytes, len) : png_refused(bytes, len);
}

/* ---- the rows ------------------------------------------------------------ */

static int hash_is(const fzn_person_pictures_t *t, const uint8_t hash[32], const uint8_t *bytes, size_t len)
{
	uint8_t is[FZN_PERSON_PICTURE_HASH_LEN];

	return t->hash && t->hash->hash && t->hash->hash(t->hash->ctx, is, sizeof(is), bytes, len)
	       && memcmp(is, hash, sizeof(is)) == 0;
}

static fzn_person_picture_t *row_new(fzn_person_pictures_t *t, const uint8_t key[FZN_PUBKEY_LEN])
{
	if (t->n == t->cap) {
		const size_t cap = t->cap ? 2u * t->cap : 8u;
		fzn_person_picture_t *more = realloc(t->row, cap * sizeof(*more));

		if (!more)
			return NULL;
		t->row = more;
		t->cap = cap;
	}
	memset(&t->row[t->n], 0, sizeof(t->row[0]));
	memcpy(t->row[t->n].key, key, FZN_PUBKEY_LEN);
	return &t->row[t->n++];
}

/* THE ROW OF `key` AS KEPT, its view in `*v`; the bytes good until the next. */
static int row_load(fzn_person_pictures_t *t, const uint8_t key[FZN_PUBKEY_LEN], situ_view_t *v)
{
	static uint8_t blob[ROW_MAX];
	size_t len = 0;
	situ_msg_t m;

	if (!t->store->load(t->store->ctx, FZN_PERSIST_PERSON_PICTURE, key, blob, sizeof(blob), &len) || len > sizeof(blob))
		return 0;
	situ_msg_init(&m, blob, (uint32_t)len);
	return fzn_person_picture_row_person_picture_view(&m, 0u, (uint32_t)len, v) == SITU_OK
	       && fzn_person_picture_row_person_picture_validate(*v) == SITU_OK
	       && (fzn_person_picture_row_person_picture_bytes_len_get(*v) == 0u)
	                  == fzn_person_picture_none(fzn_person_picture_row_person_picture_hash_ptr(*v));
}

static int row_read(void *ctx, const uint8_t key[FZN_PUBKEY_LEN])
{
	fzn_person_pictures_t *const t = ctx;
	fzn_person_picture_t *r;
	situ_view_t v;

	if (!row_load(t, key, &v) || !(r = row_new(t, key))) {
		t->unread++;
		return 1;
	}
	r->kept = 1;
	r->at = fzn_person_picture_row_person_picture_at_get(v);
	r->len = fzn_person_picture_row_person_picture_bytes_len_get(v);
	memcpy(r->hash, fzn_person_picture_row_person_picture_hash_ptr(v), sizeof(r->hash));
	return 1;
}

fzn_person_picture_t *fzn_person_picture_of(fzn_person_pictures_t *t, const uint8_t key[FZN_PUBKEY_LEN])
{
	size_t i;

	if (!t || !key || !t->store || !t->store->load)
		return NULL;
	if (!t->loaded) {
		t->loaded = 1;
		(void)fzn_persist_each(t->store, FZN_PERSIST_PERSON_PICTURE, row_read, t);
	}
	for (i = 0; i < t->n; i++)
		if (memcmp(t->row[i].key, key, FZN_PUBKEY_LEN) == 0)
			return &t->row[i];
	return NULL;
}

fzn_person_picture_t *fzn_person_picture_seat(fzn_person_pictures_t *t, const uint8_t key[FZN_PUBKEY_LEN])
{
	fzn_person_picture_t *const r = fzn_person_picture_of(t, key);

	return r || !t || !key || !t->store ? r : row_new(t, key);
}

static int row_save(fzn_person_pictures_t *t, const uint8_t key[FZN_PUBKEY_LEN], uint64_t at, const uint8_t hash[32],
                    const uint8_t *bytes, size_t len)
{
	uint8_t *blob = malloc(ROW_MAX);
	uint32_t wrote = 0;
	int ok;

	if (!blob)
		return 0;
	ok = fzn_person_picture_row_person_picture_build(blob, ROW_MAX, 1u, at, hash, bytes, (uint32_t)len, &wrote) == SITU_OK
	     && t->store->save(t->store->ctx, FZN_PERSIST_PERSON_PICTURE, key, blob, wrote);
	free(blob);
	return ok;
}

fzn_person_picture_err_t fzn_person_picture_keep(fzn_person_pictures_t *t, const uint8_t key[FZN_PUBKEY_LEN], uint64_t at,
                                                 const uint8_t hash[32], const uint8_t *bytes, size_t len)
{
	const int own = key && memcmp(key, fzn_person_picture_own, FZN_PUBKEY_LEN) == 0;
	uint8_t *held = NULL;
	size_t held_len = 0;
	fzn_person_picture_t *r;
	int cmp, same, saved;

	if (!t || !t->store || !t->store->save || !key || !hash || (len && !bytes) || (len && fzn_person_picture_none(hash)))
		return FZN_PERSON_PICTURE_MALFORMED;
	if (len > FZN_PERSON_PICTURE_MAX)
		return FZN_PERSON_PICTURE_REFUSED;
	r = fzn_person_picture_of(t, key);
	cmp = r ? fzn_person_picture_cmp(at, hash, r->at, r->hash) : 1;
	if (cmp < 0 && !own && ++r->older < FZN_PERSON_PICTURE_OLDER_TIMES)
		return FZN_PERSON_PICTURE_OLDER;
	same = r && memcmp(hash, r->hash, FZN_PERSON_PICTURE_HASH_LEN) == 0;
	if (cmp == 0) {
		r->older = 0;
		/* SEATED AND NOT KEPT, one who has none is written once, below. */
		if (r->kept)
			return FZN_PERSON_PICTURE_SAME;
	}
	if (same && r->len) {
		/* THE SAME PICTURE BY A LATER WORD: its bytes are here. */
		if (!(held = malloc(FZN_PERSON_PICTURE_MAX)))
			return FZN_PERSON_PICTURE_MEMORY;
		if (fzn_person_picture_bytes(t, key, held, FZN_PERSON_PICTURE_MAX, &held_len)) {
			bytes = held;
			len = held_len;
		}
	}
	if (!fzn_person_picture_none(hash) && (!fzn_person_picture_known(bytes, len) || !hash_is(t, hash, bytes, len))) {
		free(held);
		return FZN_PERSON_PICTURE_REFUSED;
	}
	saved = row_save(t, key, at, hash, bytes, len);
	free(held);
	if (!saved)
		return FZN_PERSON_PICTURE_BACKEND;
	if (!r && !(r = row_new(t, key)))
		return FZN_PERSON_PICTURE_MEMORY;
	r->kept = 1;
	r->at = at;
	memcpy(r->hash, hash, sizeof(r->hash));
	r->len = (uint32_t)len;
	r->older = 0;
	return same ? FZN_PERSON_PICTURE_SAME : FZN_PERSON_PICTURE_OK;
}

int fzn_person_picture_bytes(fzn_person_pictures_t *t, const uint8_t key[FZN_PUBKEY_LEN], uint8_t *out, size_t cap, size_t *len)
{
	const fzn_person_picture_t *const r = fzn_person_picture_of(t, key);
	situ_view_t v;
	size_t n;

	if (!r || !r->len || !out || !len || !row_load(t, key, &v))
		return 0;
	n = fzn_person_picture_row_person_picture_bytes_len_get(v);
	if (n != r->len || n > cap || memcmp(fzn_person_picture_row_person_picture_hash_ptr(v), r->hash, sizeof(r->hash)) != 0
	    || !hash_is(t, r->hash, fzn_person_picture_row_person_picture_bytes_ptr(v), n))
		return 0;
	memcpy(out, fzn_person_picture_row_person_picture_bytes_ptr(v), n);
	*len = n;
	return 1;
}

int fzn_person_picture_forget(fzn_person_pictures_t *t, const uint8_t key[FZN_PUBKEY_LEN])
{
	fzn_person_picture_t *const r = fzn_person_picture_of(t, key);

	if (!r)
		return 0;
	if (r->kept && (!t->store->remove || !t->store->remove(t->store->ctx, FZN_PERSIST_PERSON_PICTURE, key)))
		return -1;
	*r = t->row[--t->n];
	return 1;
}

void fzn_person_pictures_free(fzn_person_pictures_t *t)
{
	if (!t)
		return;
	free(t->row);
	memset(t, 0, sizeof(*t));
}

/* ---- the messages -------------------------------------------------------- */

size_t fzn_person_picture_ask(const uint8_t have[32], uint8_t *out, size_t cap)
{
	uint32_t wrote = 0;

	return have && out && cap >= FZN_PERSON_PICTURE_ASK_LEN
	                       && fzn_contact_devices_wire_fzn_contact_devices_picture_ask_build(
	                                  out, FZN_PERSON_PICTURE_ASK_LEN, FZN_CMD_CONTACTS, FZN_CONTACT_DEVICES_PICTURE_ASK, have,
	                                  &wrote) == SITU_OK
	               ? wrote
	               : 0u;
}

size_t fzn_person_picture_news(uint64_t at, const uint8_t hash[32], uint8_t *out, size_t cap)
{
	uint32_t wrote = 0;

	return hash && out && cap >= FZN_PERSON_PICTURE_NEWS_LEN
	                       && fzn_contact_devices_wire_fzn_contact_devices_picture_news_build(
	                                  out, FZN_PERSON_PICTURE_NEWS_LEN, FZN_CMD_CONTACTS, FZN_CONTACT_DEVICES_PICTURE_NEWS, at,
	                                  hash, &wrote) == SITU_OK
	               ? wrote
	               : 0u;
}

/* WHETHER WHAT IS SAID AGREES WITH ITSELF. */
static int said_agrees(const fzn_person_picture_said_t *s)
{
	const int none = fzn_person_picture_none(s->hash);

	switch (s->state) {
	case FZN_PERSON_PICTURE_SAYS_NONE:
		return none && !s->len;
	case FZN_PERSON_PICTURE_SAYS_SAME:
	case FZN_PERSON_PICTURE_SAYS_LATER:
		return !none && !s->len;
	case FZN_PERSON_PICTURE_SAYS_HERE:
		return !none && s->len <= FZN_PERSON_PICTURE_MAX && fzn_person_picture_known(s->bytes, s->len);
	}
	return 0;
}

size_t fzn_person_picture_answer(const fzn_person_picture_said_t *s, uint8_t *out, size_t cap)
{
	uint32_t wrote = 0;

	if (!s || !s->hash || !out || !said_agrees(s) || cap < 43u + s->len)
		return 0;
	return fzn_contact_devices_wire_fzn_contact_devices_picture_build(out, (uint32_t)(43u + s->len), FZN_CMD_CONTACTS,
	                                                                  FZN_CONTACT_DEVICES_PICTURE, (uint8_t)s->state, s->at,
	                                                                  s->hash, s->bytes, (uint32_t)s->len, &wrote)
	                       == SITU_OK
	               ? wrote
	               : 0u;
}

/* A MESSAGE OF `type`, no longer than `most`, ready to be viewed. */
static int begins(const uint8_t *msg, size_t len, uint8_t type, size_t most, situ_msg_t *m)
{
	if (!msg || len < 2u || len > most || msg[0] != FZN_CMD_CONTACTS || msg[1] != type)
		return 0;
	situ_msg_init(m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	return 1;
}

int fzn_person_picture_ask_read(const uint8_t *msg, size_t len, const uint8_t **have)
{
	situ_msg_t m;
	situ_view_t v;

	if (!have || len != FZN_PERSON_PICTURE_ASK_LEN || !begins(msg, len, FZN_CONTACT_DEVICES_PICTURE_ASK, len, &m)
	    || fzn_contact_devices_wire_fzn_contact_devices_picture_ask_view(&m, 0u, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_picture_ask_validate(v) != SITU_OK)
		return 0;
	*have = fzn_contact_devices_wire_fzn_contact_devices_picture_ask_have_ptr(v);
	return 1;
}

int fzn_person_picture_news_read(const uint8_t *msg, size_t len, uint64_t *at, const uint8_t **hash)
{
	situ_msg_t m;
	situ_view_t v;

	if (!at || !hash || len != FZN_PERSON_PICTURE_NEWS_LEN || !begins(msg, len, FZN_CONTACT_DEVICES_PICTURE_NEWS, len, &m)
	    || fzn_contact_devices_wire_fzn_contact_devices_picture_news_view(&m, 0u, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_picture_news_validate(v) != SITU_OK)
		return 0;
	*at = fzn_contact_devices_wire_fzn_contact_devices_picture_news_at_get(v);
	*hash = fzn_contact_devices_wire_fzn_contact_devices_picture_news_hash_ptr(v);
	return 1;
}

int fzn_person_picture_answer_read(const uint8_t *msg, size_t len, fzn_person_picture_said_t *said)
{
	situ_msg_t m;
	situ_view_t v;

	if (!said || !begins(msg, len, FZN_CONTACT_DEVICES_PICTURE, FZN_PERSON_PICTURE_ANSWER_MAX, &m)
	    || fzn_contact_devices_wire_fzn_contact_devices_picture_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_contact_devices_wire_fzn_contact_devices_picture_validate(v) != SITU_OK)
		return 0;
	said->state = (fzn_person_picture_state_t)fzn_contact_devices_wire_fzn_contact_devices_picture_state_get(v);
	said->at = fzn_contact_devices_wire_fzn_contact_devices_picture_at_get(v);
	said->hash = fzn_contact_devices_wire_fzn_contact_devices_picture_hash_ptr(v);
	said->bytes = fzn_contact_devices_wire_fzn_contact_devices_picture_bytes_ptr(v);
	said->len = fzn_contact_devices_wire_fzn_contact_devices_picture_bytes_len(v);
	return said_agrees(said);
}
