/* See contact.h. */

#include "contact.h"
#include "../wire/generated/persist_wire.h"
#include "../wire/generated/persist_wire_build.h"

#include "../wire/bytes.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#define BODY_LEN(n) (1u + (size_t)(n) + 8u)
#define BLOB_MAX ((size_t)FZN_PERSIST_HEAD_LEN + BODY_LEN(FZN_CONTACT_NAME_MAX))

const char *fzn_contact_err_str(fzn_contact_err_t err)
{
	switch (err) {
	case FZN_CONTACT_OK:
		return "ok";
	case FZN_CONTACT_ERR_MALFORMED:
		return "malformed";
	case FZN_CONTACT_ERR_NAME:
		return "not a contact name: 1 to 32 of A-Z, a-z, 0-9 and _";
	case FZN_CONTACT_ERR_TAKEN:
		/* ONLY A GROUP'S NOW, sec 893; said for either since sec 865, when a
		 * group's name clashing was answered as a contact's alone. */
		return "a contact or a group already has that name";
	case FZN_CONTACT_ERR_ABSENT:
		return "no such contact";
	case FZN_CONTACT_ERR_FULL:
		return "no room for another contact";
	case FZN_CONTACT_ERR_BACKEND:
		return "the store refused";
	case FZN_CONTACT_ERR_SHAPE:
		return "a contact entry will not read";
	case FZN_CONTACT_ERR_ROOM:
		return "more contacts held than the caller had room for";
	case FZN_CONTACT_ERR_AMBIGUOUS:
		return "two contacts have that name: give the key";
	}
	return "unknown";
}

int fzn_contact_name_ok(const char *name, size_t len)
{
	size_t i;

	if (!name || len == 0u || len > FZN_CONTACT_NAME_MAX)
		return 0;
	for (i = 0; i < len; i++) {
		char c = name[i];

		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		      || c == '_'))
			return 0;
	}
	return 1;
}

size_t fzn_contact_name_nth(const char *name, size_t len, size_t nth,
                            char out[FZN_CONTACT_NAME_MAX])
{
	char tail[24];
	int k;

	if (!out || nth == 0u || !fzn_contact_name_ok(name, len))
		return 0;
	if (nth == 1u) {
		memcpy(out, name, len);
		return len;
	}
	k = snprintf(tail, sizeof(tail), "_%zu", nth);
	if (k <= 0 || (size_t)k >= FZN_CONTACT_NAME_MAX)
		return 0;
	if (len > FZN_CONTACT_NAME_MAX - (size_t)k)
		len = FZN_CONTACT_NAME_MAX - (size_t)k;
	memcpy(out, name, len);
	memcpy(out + len, tail, (size_t)k);
	return len + (size_t)k;
}

fzn_contact_err_t fzn_contact_get(const fzn_persist_ops_t *store,
                                  const uint8_t key[FZN_PUBKEY_LEN], fzn_contact_t *out)
{
	uint8_t blob[BLOB_MAX];
	const uint8_t *body = blob + FZN_PERSIST_HEAD_LEN, *name;
	size_t len = 0, n;
	situ_msg_t m;
	situ_view_t b;
	uint32_t need = 0;

	if (!store || !store->load || !key || !out)
		return FZN_CONTACT_ERR_MALFORMED;
	if (!store->load(store->ctx, FZN_PERSIST_CONTACT, key, blob, sizeof(blob), &len))
		return FZN_CONTACT_ERR_ABSENT;
	/* READ AS THE SCHEMA SAYS, sec 1398, the name then the contact's own
	 * rule for one. */
	if (len < FZN_PERSIST_HEAD_LEN + 1u
	    || fzn_persist_wire_fzn_persist_contact_body_required(body, (uint32_t)(len - FZN_PERSIST_HEAD_LEN), &need) != SITU_OK
	    || fzn_persist_head_check(blob, len, need, FZN_PERSIST_BLOB_CONTACT) != FZN_PERSIST_OK)
		return FZN_CONTACT_ERR_SHAPE;
	situ_msg_init(&m, blob, (uint32_t)len);
	if (fzn_persist_wire_fzn_persist_contact_body_view(&m, FZN_PERSIST_HEAD_LEN, need, &b) != SITU_OK
	    || fzn_persist_wire_fzn_persist_contact_body_validate(b) != SITU_OK)
		return FZN_CONTACT_ERR_SHAPE;
	n = fzn_persist_wire_fzn_persist_contact_body_name_len_get(b);
	name = fzn_persist_wire_fzn_persist_contact_body_name_ptr(b);
	if (n > FZN_CONTACT_NAME_MAX || !fzn_contact_name_ok((const char *)name, n))
		return FZN_CONTACT_ERR_SHAPE;
	memset(out, 0, sizeof(*out));
	memcpy(out->key, key, FZN_PUBKEY_LEN);
	memcpy(out->name, name, n);
	out->name_len = n;
	out->added_at_ms = fzn_persist_wire_fzn_persist_contact_body_added_at_get(b);
	return FZN_CONTACT_OK;
}

static int name_order(const void *a, const void *b)
{
	const fzn_contact_t *x = (const fzn_contact_t *)a, *y = (const fzn_contact_t *)b;

	return strcmp(x->name, y->name);
}

/* ONE ROW, walked into a contact for `fn`: a row that will not read is
 * passed over, as the list always passed it over. */
struct contacts_walk {
	const fzn_persist_ops_t *store;
	int (*fn)(void *ctx, const fzn_contact_t *c);
	void *ctx;
};

static int contact_walked(void *arg, const uint8_t key[FZN_PUBKEY_LEN])
{
	struct contacts_walk *w = arg;
	fzn_contact_t c;

	if (fzn_contact_get(w->store, key, &c) != FZN_CONTACT_OK)
		return 1;
	return w->fn(w->ctx, &c);
}

fzn_contact_err_t fzn_contact_each(const fzn_persist_ops_t *store,
                                   int (*fn)(void *ctx, const fzn_contact_t *c), void *ctx)
{
	struct contacts_walk w;

	if (!store || !fn)
		return FZN_CONTACT_ERR_MALFORMED;
	w.store = store;
	w.fn = fn;
	w.ctx = ctx;
	return fzn_persist_each(store, FZN_PERSIST_CONTACT, contact_walked, &w)
	       ? FZN_CONTACT_OK
	       : FZN_CONTACT_ERR_BACKEND;
}

/* INTO THE CALLER'S ROOM while there is any, and counted past it. */
struct contacts_into {
	fzn_contact_t *out;
	size_t cap, n;
};

static int contact_into(void *ctx, const fzn_contact_t *c)
{
	struct contacts_into *in = ctx;

	if (in->n < in->cap)
		in->out[in->n] = *c;
	in->n++;
	return 1;
}

fzn_contact_err_t fzn_contact_list(const fzn_persist_ops_t *store, fzn_contact_t *out,
                                   size_t cap, size_t *count)
{
	struct contacts_into in;
	fzn_contact_err_t err;

	if (!store || (!out && cap) || !count)
		return FZN_CONTACT_ERR_MALFORMED;
	*count = 0;
	in.out = out;
	in.cap = cap;
	in.n = 0;
	err = fzn_contact_each(store, contact_into, &in);
	if (err != FZN_CONTACT_OK)
		return err;
	*count = in.n;
	if (in.n > cap)
		return FZN_CONTACT_ERR_ROOM;
	qsort(out, in.n, sizeof(out[0]), name_order);
	return FZN_CONTACT_OK;
}

/* THOSE NAMED, counted as the walk passes them. */
struct contacts_named {
	const char *name;
	size_t len;
	const uint8_t *except;
	uint8_t (*keys)[FZN_PUBKEY_LEN];
	size_t cap, n;
};

static int contact_named(void *ctx, const fzn_contact_t *c)
{
	struct contacts_named *f = ctx;

	if (c->name_len == f->len && memcmp(c->name, f->name, f->len) == 0
	    && !(f->except && memcmp(c->key, f->except, FZN_PUBKEY_LEN) == 0)) {
		if (f->n < f->cap)
			memcpy(f->keys[f->n], c->key, FZN_PUBKEY_LEN);
		f->n++;
	}
	return 1;
}

fzn_contact_err_t fzn_contact_named(const fzn_persist_ops_t *store, const char *name,
                                    size_t name_len, const uint8_t *except,
                                    uint8_t (*keys)[FZN_PUBKEY_LEN], size_t cap, size_t *count)
{
	struct contacts_named f;
	fzn_contact_err_t err;

	if (!store || !name || !count || (cap && !keys))
		return FZN_CONTACT_ERR_MALFORMED;
	if (!fzn_contact_name_ok(name, name_len))
		return FZN_CONTACT_ERR_NAME;
	f.name = name;
	f.len = name_len;
	f.except = except;
	f.keys = keys;
	f.cap = cap;
	f.n = 0;
	err = fzn_contact_each(store, contact_named, &f);
	if (err != FZN_CONTACT_OK)
		return err;
	*count = f.n;
	return FZN_CONTACT_OK;
}

static int hex_digit(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

/* `name` AS A KEY: 1 when it is 64 hex digits. */
static int key_of(const char *name, size_t len, uint8_t key[FZN_PUBKEY_LEN])
{
	size_t i;

	if (len != FZN_PUBKEY_LEN * 2u)
		return 0;
	for (i = 0; i < FZN_PUBKEY_LEN; i++) {
		int hi = hex_digit(name[2u * i]), lo = hex_digit(name[2u * i + 1u]);

		if (hi < 0 || lo < 0)
			return 0;
		key[i] = (uint8_t)(hi * 16 + lo);
	}
	return 1;
}

static int (*contact_stands)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN]);
static void *contact_stands_ctx;

void fzn_contact_stands_by(int (*stands)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN]), void *ctx)
{
	contact_stands = stands;
	contact_stands_ctx = ctx;
}

fzn_contact_err_t fzn_contact_find(const fzn_persist_ops_t *store, const char *name,
                                   size_t name_len, fzn_contact_t *out)
{
	uint8_t keys[2][FZN_PUBKEY_LEN], key[FZN_PUBKEY_LEN];
	size_t n = 0;
	fzn_contact_err_t err;

	if (!store || !name || !out)
		return FZN_CONTACT_ERR_MALFORMED;
	if (key_of(name, name_len, key))
		return fzn_contact_get(store, key, out);
	err = fzn_contact_named(store, name, name_len, NULL, keys, 2u, &n);
	if (err != FZN_CONTACT_OK)
		return err;
	if (n > 1u) {
		uint8_t all[16][FZN_PUBKEY_LEN];
		size_t i, stands = 0, at = 0;

		/* ONE TAKEN BACK does not hold its name against the one there is now, sec 1879. */
		if (!contact_stands || n > 16u || fzn_contact_named(store, name, name_len, NULL, all, 16u, &n) != FZN_CONTACT_OK || n > 16u)
			return FZN_CONTACT_ERR_AMBIGUOUS;
		for (i = 0; i < n; i++)
			if (contact_stands(contact_stands_ctx, all[i])) {
				stands++;
				at = i;
			}
		return stands == 1u ? fzn_contact_get(store, all[at], out) : FZN_CONTACT_ERR_AMBIGUOUS;
	}
	return n ? fzn_contact_get(store, keys[0], out) : FZN_CONTACT_ERR_ABSENT;
}

/* WHAT AN ADD MUST KNOW of the contacts held: whether this key is one, and
 * when it was added. */
struct contacts_adding {
	const uint8_t *key;
	int held;
	uint64_t added;
};

static int contact_adding(void *ctx, const fzn_contact_t *c)
{
	struct contacts_adding *a = ctx;

	if (memcmp(c->key, a->key, FZN_PUBKEY_LEN) == 0) {
		a->held = 1;
		a->added = c->added_at_ms;
		return 0;
	}
	return 1;
}

fzn_contact_err_t fzn_contact_add(const fzn_persist_ops_t *store,
                                  const uint8_t key[FZN_PUBKEY_LEN], const char *name,
                                  size_t name_len, uint64_t now_ms)
{
	struct contacts_adding a;
	uint8_t blob[BLOB_MAX];
	fzn_contact_err_t err;
	uint32_t wrote = 0;

	if (!store || !store->save || !key || !name)
		return FZN_CONTACT_ERR_MALFORMED;
	if (!fzn_contact_name_ok(name, name_len))
		return FZN_CONTACT_ERR_NAME;
	a.key = key;
	a.held = 0;
	a.added = now_ms;
	err = fzn_contact_each(store, contact_adding, &a);
	if (err != FZN_CONTACT_OK)
		return err;
	/* THE BODY BUILT BY THE GENERATED BUILDER, sec 1398. */
	if (fzn_persist_head_write(blob, sizeof(blob), BODY_LEN(name_len), FZN_PERSIST_BLOB_CONTACT)
	            != FZN_PERSIST_OK
	    || fzn_persist_wire_fzn_persist_contact_body_build(blob + FZN_PERSIST_HEAD_LEN, (uint32_t)BODY_LEN(name_len),
	                                           (const uint8_t *)name, (uint32_t)name_len, a.added, &wrote)
	               != SITU_OK)
		return FZN_CONTACT_ERR_MALFORMED;
	if (!store->save(store->ctx, FZN_PERSIST_CONTACT, key, blob,
	                 FZN_PERSIST_HEAD_LEN + BODY_LEN(name_len)))
		return FZN_CONTACT_ERR_BACKEND;
	return FZN_CONTACT_OK;
}

fzn_contact_err_t fzn_contact_remove(const fzn_persist_ops_t *store,
                                     const uint8_t key[FZN_PUBKEY_LEN])
{
	fzn_contact_t c;
	fzn_contact_err_t err;

	if (!store || !key)
		return FZN_CONTACT_ERR_MALFORMED;
	if (!store->remove)
		return FZN_CONTACT_ERR_BACKEND;
	err = fzn_contact_get(store, key, &c);
	if (err == FZN_CONTACT_ERR_ABSENT)
		return err;
	if (!store->remove(store->ctx, FZN_PERSIST_CONTACT, key))
		return FZN_CONTACT_ERR_BACKEND;
	return FZN_CONTACT_OK;
}
