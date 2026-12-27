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
		return "not a name: 1 to 32 bytes of UTF-8 text, no control characters or %, no space at either end, not beginning @";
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

/* ONE UTF-8 CHARACTER at `b`, `n` bytes left: its length, 0 for bytes that
 * are not one -- cut short, overlong, a surrogate, past U+10FFFF -- with
 * the code point in *cp. */
static size_t utf8_one(const uint8_t *b, size_t n, uint32_t *cp)
{
	size_t k, i;
	uint32_t c;

	if (b[0] < 0x80u) {
		*cp = b[0];
		return 1u;
	}
	if (b[0] >= 0xc2u && b[0] <= 0xdfu) {
		k = 2u;
		c = b[0] & 0x1fu;
	} else if (b[0] >= 0xe0u && b[0] <= 0xefu) {
		k = 3u;
		c = b[0] & 0x0fu;
	} else if (b[0] >= 0xf0u && b[0] <= 0xf4u) {
		k = 4u;
		c = b[0] & 0x07u;
	} else {
		return 0;
	}
	if (n < k)
		return 0;
	for (i = 1; i < k; i++) {
		if ((b[i] & 0xc0u) != 0x80u)
			return 0;
		c = (c << 6) | (b[i] & 0x3fu);
	}
	if ((k == 3u && c < 0x800u) || (k == 4u && (c < 0x10000u || c > 0x10ffffu))
	    || (c >= 0xd800u && c <= 0xdfffu))
		return 0;
	*cp = c;
	return k;
}

/* WHAT A NAME MAY NOT HOLD, sec 2017: what breaks a line or a listing --
 * the controls, C0, DEL and C1, and the line and paragraph separators --
 * what turns text another way round to show one name as another (the
 * bidirectional embeddings, overrides and isolates), and `%`, which in a
 * text verb begins an escape, so a word holding one is always the escaped
 * form and never a name. */
static int name_refuses(uint32_t c)
{
	return c < 0x20u || c == 0x7fu || (c >= 0x80u && c <= 0x9fu) || c == '%' || c == 0x2028u
	       || c == 0x2029u || (c >= 0x202au && c <= 0x202eu) || (c >= 0x2066u && c <= 0x2069u);
}

/* WHAT SHOWS AS NOTHING, sec 2037: Unicode's format characters (category
 * Cf) -- the zero-width space and non-joiner, the left-to-right and
 * right-to-left marks, the word joiner and invisible operators, the byte
 * order mark, the soft hyphen, the interlinear annotation marks, the tags
 * and the rest of Cf as Unicode 15 lists it -- and the two Hangul fillers,
 * letters that draw nothing. "Bob" and "Bob" with any of them inside show
 * alike, and are two names. The joiner and the tags as emoji use them are
 * judged apart, in emoji_joined. */
static int invisible(uint32_t c)
{
	return c == 0xadu || (c >= 0x600u && c <= 0x605u) || c == 0x61cu || c == 0x6ddu || c == 0x70fu
	       || (c >= 0x890u && c <= 0x891u) || c == 0x8e2u || c == 0x180eu || (c >= 0x200bu && c <= 0x200fu)
	       || (c >= 0x2060u && c <= 0x2064u) || (c >= 0x2066u && c <= 0x206fu) || c == 0x3164u || c == 0xfeffu
	       || c == 0xffa0u || (c >= 0xfff9u && c <= 0xfffbu) || c == 0x110bdu || c == 0x110cdu
	       || (c >= 0x13430u && c <= 0x1343fu) || (c >= 0x1bca0u && c <= 0x1bca3u)
	       || (c >= 0x1d173u && c <= 0x1d17au) || c == 0xe0001u || (c >= 0xe0020u && c <= 0xe007fu);
}

/* A PICTURE AN EMOJI SEQUENCE JOINS: the pictographs' blocks, the symbols
 * and dingbats, and the presentation selector one may end on. */
static int pictograph(uint32_t c)
{
	return (c >= 0x1f000u && c <= 0x1faffu) || (c >= 0x2300u && c <= 0x23ffu) || (c >= 0x2600u && c <= 0x27bfu)
	       || (c >= 0x2b00u && c <= 0x2bffu) || c == 0xfe0fu;
}

/* THE TWO FORMAT CHARACTERS EMOJI ARE WRITTEN WITH, taken there alone: the
 * zero-width joiner between two pictures (a family, a profession), and a
 * flag's tags after the black flag, ended by the cancel tag (England,
 * Scotland). Anywhere else they draw nothing, and are refused as the rest. */
static int emoji_joined(const uint32_t *cp, size_t n, size_t i)
{
	if (cp[i] == 0x200du)
		return i > 0u && i + 1u < n && pictograph(cp[i - 1u]) && pictograph(cp[i + 1u]) && cp[i + 1u] != 0xfe0fu;
	if (cp[i] >= 0xe0020u && cp[i] <= 0xe007eu)
		return i > 0u && i + 1u < n && (cp[i - 1u] == 0x1f3f4u || (cp[i - 1u] >= 0xe0020u && cp[i - 1u] <= 0xe007eu))
		       && cp[i + 1u] >= 0xe0020u && cp[i + 1u] <= 0xe007fu;
	if (cp[i] == 0xe007fu)
		return i > 0u && cp[i - 1u] >= 0xe0020u && cp[i - 1u] <= 0xe007eu;
	return 0;
}

int fzn_contact_name_ok(const char *name, size_t len)
{
	const uint8_t *b = (const uint8_t *)name;
	uint32_t cp[FZN_CONTACT_NAME_MAX];
	size_t i, k, n = 0;
	uint32_t c = 0;

	/* 1 TO 32 BYTES, not characters: the bound every record and message
	 * carrying a name was written to. Not beginning `@`, which names a
	 * group where a verb takes either, nor beginning or ending with a
	 * space, which looks like the name without it; and not `-` alone,
	 * which a listing writes for no name. */
	if (!name || len == 0u || len > FZN_CONTACT_NAME_MAX || b[0] == '@' || b[0] == ' '
	    || b[len - 1u] == ' ' || (len == 1u && b[0] == '-'))
		return 0;
	for (i = 0; i < len; i += k) {
		k = utf8_one(b + i, len - i, &c);
		if (!k || name_refuses(c))
			return 0;
		cp[n++] = c;
	}
	for (i = 0; i < n; i++)
		if (invisible(cp[i]) && !emoji_joined(cp, n, i))
			return 0;
	return 1;
}

static int hex_value(uint8_t c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	return c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

/* THE TEXT FORM READ BACK: local/escape.h's %XX, either case. Read here and
 * not by fzn_unescape, because this module is linked alone into a score of
 * test programs that link nothing of local/; the shape is the one sec 668
 * settled. */
static int unescape(const uint8_t *in, size_t n, char *out, size_t cap, size_t *len)
{
	size_t i, o = 0;

	for (i = 0; i < n; i++) {
		uint8_t c = in[i];

		if (c == '%') {
			int hi, lo;

			if (i + 2u >= n)
				return 0;
			hi = hex_value(in[i + 1u]);
			lo = hex_value(in[i + 2u]);
			if (hi < 0 || lo < 0)
				return 0;
			c = (uint8_t)((hi << 4) | lo);
			i += 2u;
		}
		if (o >= cap)
			return 0;
		out[o++] = (char)c;
	}
	*len = o;
	return 1;
}

int fzn_contact_name_word(const uint8_t *word, size_t n, char out[FZN_CONTACT_NAME_MAX], size_t *len)
{
	size_t got = 0;

	if (!word || !out || !len || !unescape(word, n, out, FZN_CONTACT_NAME_MAX, &got)
	    || !fzn_contact_name_ok(out, got))
		return 0;
	*len = got;
	return 1;
}

size_t fzn_contact_name_escape(const char *name, size_t len, char *out, size_t cap)
{
	static const char HEX[] = "0123456789abcdef";
	size_t i, o = 0;

	for (i = 0; i < len; i++) {
		uint8_t c = (uint8_t)name[i];

		if (c <= ' ' || c == '%' || c == ',' || c == ':' || c == 0x7fu) {
			if (cap - o < 4u)
				return 0;
			out[o++] = '%';
			out[o++] = HEX[c >> 4];
			out[o++] = HEX[c & 15u];
		} else {
			if (cap - o < 2u)
				return 0;
			out[o++] = (char)c;
		}
	}
	if (o >= cap)
		return 0;
	out[o] = '\0';
	return o;
}

size_t fzn_contact_name_value(const char *name, size_t len, char *out, size_t cap)
{
	static const char HEX[] = "0123456789abcdef";
	size_t i, o = 0;

	if (!name || !out)
		return 0;
	for (i = 0; i < len; i++) {
		uint8_t c = (uint8_t)name[i];

		/* PAST ASCII AS IT STANDS, sec 2087: a setting's value is UTF-8
		 * that draws, so "\xc3\x85sa Berg" is its own value where sec
		 * 2078 wrote "%c3%85sa Berg"; a byte no name holds stays %XX. */
		if (c < 0x20u || c == 0x7fu || c == '%') {
			if (cap - o < 4u)
				return 0;
			out[o++] = '%';
			out[o++] = HEX[c >> 4];
			out[o++] = HEX[c & 15u];
		} else {
			if (cap - o < 2u)
				return 0;
			out[o++] = (char)c;
		}
	}
	if (o >= cap)
		return 0;
	out[o] = '\0';
	return o;
}

size_t fzn_contact_who_word(const uint8_t *w, size_t n, char *out, size_t cap)
{
	const size_t at = n && w[0] == '@' ? 1u : 0u;
	size_t k;

	if (!w || !out || !cap)
		return 0;
	if (n > at && fzn_contact_name_ok((const char *)w + at, n - at)) {
		if (cap < at + 1u)
			return 0;
		out[0] = '@';
		k = fzn_contact_name_escape((const char *)w + at, n - at, out + at, cap - at);
		return k ? at + k : 0u;
	}
	if (!n || n >= cap || memchr(w, ' ', n) || memchr(w, '\n', n) || memchr(w, '\r', n) || memchr(w, '\0', n))
		return 0;
	memcpy(out, w, n);
	out[n] = '\0';
	return n;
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
	/* CUT BETWEEN CHARACTERS, never inside one, and a space it would end
	 * on dropped, so the name it makes is one too. */
	if (len > FZN_CONTACT_NAME_MAX - (size_t)k) {
		len = FZN_CONTACT_NAME_MAX - (size_t)k;
		while (len && (((uint8_t)name[len] & 0xc0u) == 0x80u || name[len - 1u] == ' '))
			len--;
	}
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
	/* NONE MAY COME WITH NO ROOM AT ALL, a count asked for, and qsort takes no null. */
	if (in.n)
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

	char word[FZN_CONTACT_NAME_MAX];

	if (!store || !name || !out)
		return FZN_CONTACT_ERR_MALFORMED;
	if (key_of(name, name_len, key))
		return fzn_contact_get(store, key, out);
	/* A NAME AS A TEXT VERB TYPED IT, sec 2017: no name holds a `%`, so one
	 * there is the escape, and the name it stands for is meant. */
	if (memchr(name, '%', name_len)) {
		if (!fzn_contact_name_word((const uint8_t *)name, name_len, word, &name_len))
			return FZN_CONTACT_ERR_NAME;
		name = word;
	}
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
