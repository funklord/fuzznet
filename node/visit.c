/* See visit.h. */

#include "visit.h"

#include "../constant_time/constant_time.h"
#include "../hex/base32.h"
#include "../session/box.h"
#include "../wire/bytes.h"
#include "../wire/generated/visit_wire.h"
#include "../wire/generated/visit_wire_build.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#define ENTERED_LEN ((size_t)FZN_VISIT_WIRE_ENTERED_SIZE_FIXED)
#define DOOR_MS ((uint64_t)FZN_VISIT_DOOR_S * 1000u)

/* WHAT A DOOR'S SIGNATURE IS OF: this and the record before it, so it can be
 * taken for nothing else this key signs. */
static const char DOOR_LABEL[] = "fuzznet visit door 1";
static const char KEY_LABEL[] = "fuzznet visit line 1";
static const char COOKIE_LABEL[] = "fuzznet visit cookie 1";
static const char OUTSIDE_LABEL[] = "fuzznet visit outside 1";
static const char ENTER_LABEL[] = "fuzznet visit enter 1";
#define BY_KEY_LEN (FZN_PUBKEY_LEN + FZN_SIG_LEN)
#define ENTER_SIGNED_LEN (sizeof(ENTER_LABEL) + 3u * FZN_PUBKEY_LEN + FZN_VISIT_NONCE_LEN + FZN_AGREE_PUBLIC_LEN)

/* WHAT A KEY SIGNS to be let in: the host, its door's key, whose key, and the
 * attempt's own nonce and key. */
static void enter_signed(uint8_t out[ENTER_SIGNED_LEN], const uint8_t *host, const uint8_t *door, const uint8_t *key,
                         const uint8_t *nonce, const uint8_t *reply_key)
{
	uint8_t *at = out;

	memcpy(at, ENTER_LABEL, sizeof(ENTER_LABEL));
	memcpy(at += sizeof(ENTER_LABEL), host, FZN_PUBKEY_LEN);
	memcpy(at += FZN_PUBKEY_LEN, door, FZN_AGREE_PUBLIC_LEN);
	memcpy(at += FZN_AGREE_PUBLIC_LEN, key, FZN_PUBKEY_LEN);
	memcpy(at += FZN_PUBKEY_LEN, nonce, FZN_VISIT_NONCE_LEN);
	memcpy(at + FZN_VISIT_NONCE_LEN, reply_key, FZN_AGREE_PUBLIC_LEN);
}

/* ---- the code --------------------------------------------------------------- */

#define FIXED_LEN (2u * FZN_PUBKEY_LEN + 2u)

static int where_ok(const char *w, size_t len)
{
	size_t i;

	if (!len || len > FZN_VISIT_WHERE_MAX)
		return 0;
	for (i = 0; i < len; i++)
		if (!((w[i] >= 'a' && w[i] <= 'z') || (w[i] >= 'A' && w[i] <= 'Z') || (w[i] >= '0' && w[i] <= '9')
		      || w[i] == '.' || w[i] == '-' || w[i] == ':'))
			return 0;
	return 1;
}

int fzn_visit_where_inside(const char *where)
{
	static const char *const LOCAL[] = { ".local", ".lan", ".home", ".internal", ".home.arpa", ".localdomain" };
	unsigned b[4];
	char c;
	size_t i, n = where ? strlen(where) : 0u;

	if (!n)
		return 1;
	if (strchr(where, ':')) {
		/* fc00::/7, fe80::/10, ::1 and a mapped address, which nobody types. */
		const char a = (char)(where[0] | 0x20), d = (char)(where[1] | 0x20);

		if (!strcmp(where, "::1") || !strcmp(where, "::"))
			return 1;
		return n > 4u && where[4] == ':' && a == 'f'
		       && (d == 'c' || d == 'd' || (d == 'e' && strchr("89abAB", where[2]) != NULL));
	}
	if (sscanf(where, "%3u.%3u.%3u.%3u%c", &b[0], &b[1], &b[2], &b[3], &c) == 4)
		return b[0] == 10u || b[0] == 127u || b[0] == 0u || (b[0] == 192u && b[1] == 168u)
		       || (b[0] == 172u && b[1] >= 16u && b[1] < 32u) || (b[0] == 169u && b[1] == 254u)
		       || (b[0] == 100u && b[1] >= 64u && b[1] < 128u);
	if (!strchr(where, '.'))
		return 1;
	for (i = 0; i < sizeof(LOCAL) / sizeof(LOCAL[0]); i++)
		if (n > strlen(LOCAL[i]) && !strcasecmp(where + n - strlen(LOCAL[i]), LOCAL[i]))
			return 1;
	return 0;
}

size_t fzn_visit_code_text(const fzn_visit_code_t *c, char *out, size_t cap)
{
	uint8_t raw[FIXED_LEN + FZN_VISIT_WHERE_MAX];

	if (!c || !out || cap < FZN_VISIT_TEXT_MAX || !c->port || !where_ok(c->where, c->where_len))
		return 0;
	memcpy(raw, c->host, FZN_PUBKEY_LEN);
	memcpy(raw + FZN_PUBKEY_LEN, c->box, FZN_AGREE_PUBLIC_LEN);
	fzn_put_be16(raw + 2u * FZN_PUBKEY_LEN, c->port);
	memcpy(raw + FIXED_LEN, c->where, c->where_len);
	memcpy(out, FZN_VISIT_TEXT_PREFIX, FZN_VISIT_TEXT_PREFIX_LEN);
	return FZN_VISIT_TEXT_PREFIX_LEN
	       + fzn_base32_encode(raw, FIXED_LEN + c->where_len, out + FZN_VISIT_TEXT_PREFIX_LEN);
}

int fzn_visit_code_parse(const char *text, size_t len, fzn_visit_code_t *out)
{
	uint8_t raw[FIXED_LEN + FZN_VISIT_WHERE_MAX];
	size_t n = 0;

	if (!text || !out || len <= FZN_VISIT_TEXT_PREFIX_LEN
	    || memcmp(text, FZN_VISIT_TEXT_PREFIX, FZN_VISIT_TEXT_PREFIX_LEN) != 0
	    || !fzn_base32_decode(text + FZN_VISIT_TEXT_PREFIX_LEN, len - FZN_VISIT_TEXT_PREFIX_LEN, raw,
	                          sizeof(raw), &n)
	    || n <= FIXED_LEN)
		return 0;
	memset(out, 0, sizeof(*out));
	memcpy(out->host, raw, FZN_PUBKEY_LEN);
	memcpy(out->box, raw + FZN_PUBKEY_LEN, FZN_AGREE_PUBLIC_LEN);
	out->port = fzn_get_be16(raw + 2u * FZN_PUBKEY_LEN);
	out->where_len = n - FIXED_LEN;
	memcpy(out->where, raw + FIXED_LEN, out->where_len);
	return out->port != 0u && where_ok(out->where, out->where_len);
}

/* ---- what both ends do ------------------------------------------------------- */

static int ops_ok(const fzn_visit_ops_t *o)
{
	return o && o->agree && o->hash && o->hash->hash && o->aead && o->aead->seal && o->aead->open && o->rng
	       && o->rng->fill && o->sign;
}

static int draw(const fzn_visit_ops_t *o, fzn_agree_secret_t *out)
{
	uint8_t seed[FZN_AGREE_SECRET_LEN];
	int ok;

	memset(out, 0, sizeof(*out));
	ok = o->rng->fill(o->rng->ctx, seed, sizeof(seed))
	     && fzn_agree_secret_install(out, o->agree, seed) == FZN_AGREE_OK;
	fzn_wipe(seed, sizeof(seed));
	return ok;
}

static size_t boxed(const fzn_visit_ops_t *o, const uint8_t *to, const uint8_t *plain, size_t len, uint8_t *out,
                    size_t cap)
{
	size_t n = 0;

	return fzn_box_seal(o->agree, o->hash, o->aead, o->rng, to, plain, len, out, cap, &n) == FZN_BOX_OK ? n : 0u;
}

/* THE PROOF of having `host_box`, the code's, for one box. */
static int proof_of(const fzn_hash_ops_t *hash, const uint8_t host_box[FZN_AGREE_PUBLIC_LEN], const uint8_t *box,
                    size_t len, uint8_t proof[16])
{
	uint8_t in[sizeof(OUTSIDE_LABEL) + FZN_AGREE_PUBLIC_LEN + FZN_UDP_DATAGRAM_MAX], whole[32];

	if (len > FZN_UDP_DATAGRAM_MAX)
		return 0;
	memcpy(in, OUTSIDE_LABEL, sizeof(OUTSIDE_LABEL));
	memcpy(in + sizeof(OUTSIDE_LABEL), host_box, FZN_AGREE_PUBLIC_LEN);
	memcpy(in + sizeof(OUTSIDE_LABEL) + FZN_AGREE_PUBLIC_LEN, box, len);
	if (hash->hash(hash->ctx, whole, sizeof(whole), in, sizeof(OUTSIDE_LABEL) + FZN_AGREE_PUBLIC_LEN + len) != 1)
		return 0;
	memcpy(proof, whole, 16u);
	return 1;
}

size_t fzn_visit_proved(const fzn_hash_ops_t *hash, const uint8_t host_box[FZN_AGREE_PUBLIC_LEN], const uint8_t *box,
                        size_t len, uint8_t *out, size_t cap)
{
	uint8_t proof[16];
	uint32_t wrote = 0;

	if (!hash || !hash->hash || !host_box || !box || !len || !out || cap < FZN_VISIT_OUTSIDE_LEN
	    || cap - FZN_VISIT_OUTSIDE_LEN < len || len > FZN_UDP_DATAGRAM_MAX - FZN_VISIT_OUTSIDE_LEN
	    || !proof_of(hash, host_box, box, len, proof))
		return 0;
	memmove(out + FZN_VISIT_OUTSIDE_LEN, box, len);
	if (fzn_visit_wire_outside_build(out, FZN_VISIT_OUTSIDE_LEN, FZN_VISIT_OUTSIDE_MARK, 1u, proof, &wrote) != SITU_OK
	    || wrote != FZN_VISIT_OUTSIDE_LEN)
		return 0;
	return FZN_VISIT_OUTSIDE_LEN + len;
}

int fzn_visit_proof_ok(const fzn_hash_ops_t *hash, const uint8_t host_box[FZN_AGREE_PUBLIC_LEN],
                       const uint8_t *datagram, size_t len, const uint8_t **box, size_t *box_len)
{
	uint8_t proof[16];
	situ_msg_t m;
	situ_view_t v;

	if (!hash || !hash->hash || !host_box || !datagram || !box || !box_len || len <= FZN_VISIT_OUTSIDE_LEN
	    || len > FZN_UDP_DATAGRAM_MAX)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)datagram, (uint32_t)len);
	if (fzn_visit_wire_outside_view(&m, 0u, &v) != SITU_OK || fzn_visit_wire_outside_validate(v) != SITU_OK
	    || !proof_of(hash, host_box, datagram + FZN_VISIT_OUTSIDE_LEN, len - FZN_VISIT_OUTSIDE_LEN, proof)
	    || !fzn_ct_memeq(proof, fzn_visit_wire_outside_proof_ptr(v), sizeof(proof)))
		return 0;
	*box = datagram + FZN_VISIT_OUTSIDE_LEN;
	*box_len = len - FZN_VISIT_OUTSIDE_LEN;
	return 1;
}

/* SAID AT A DOOR: the box to `to`, behind its proof. */
static size_t knocked(const fzn_visit_ops_t *o, const uint8_t *host_box, const uint8_t *to, const uint8_t *plain,
                      size_t len, uint8_t *out, size_t cap)
{
	const size_t n = cap > FZN_VISIT_OUTSIDE_LEN
	                         ? boxed(o, to, plain, len, out + FZN_VISIT_OUTSIDE_LEN, cap - FZN_VISIT_OUTSIDE_LEN)
	                         : 0u;

	return n ? fzn_visit_proved(o->hash, host_box, out + FZN_VISIT_OUTSIDE_LEN, n, out, cap) : 0u;
}

static int unboxed(const fzn_visit_ops_t *o, const fzn_agree_secret_t *secret, const uint8_t *box, size_t len,
                   uint8_t *out, size_t cap, size_t *n)
{
	return fzn_box_open(secret, o->agree, o->hash, o->aead, box, len, out, cap, n) == FZN_BOX_OK;
}

static int lines_key(const fzn_visit_ops_t *o, const uint8_t secret[FZN_VISIT_SECRET_LEN],
                     uint8_t key[FZN_AEAD_KEY_LEN])
{
	uint8_t in[sizeof(KEY_LABEL) + FZN_VISIT_SECRET_LEN];
	int ok;

	memcpy(in, KEY_LABEL, sizeof(KEY_LABEL));
	memcpy(in + sizeof(KEY_LABEL), secret, FZN_VISIT_SECRET_LEN);
	ok = o->hash->hash(o->hash->ctx, key, FZN_AEAD_KEY_LEN, in, sizeof(in));
	fzn_wipe(in, sizeof(in));
	return ok;
}

/* A TEXT SAID: its head, sealed behind it, the text padded with noughts to a step
 * of its way's. The nonce is whose it is and its number, each used once under
 * the visit's key. */
static size_t say(const fzn_visit_ops_t *o, const uint8_t key[FZN_AEAD_KEY_LEN], fzn_visit_wire_way_t way,
                  uint64_t handle, uint32_t number, uint32_t at_ms, const char *text, size_t len, uint8_t *out,
                  size_t cap)
{
	const size_t step = way == FZN_VISIT_WIRE_WAY_LINE ? FZN_VISIT_LINE_STEP : FZN_VISIT_REPLY_STEP;
	uint8_t nonce[FZN_AEAD_NONCE_LEN] = { 0 };
	uint32_t wrote = 0;
	size_t padded;

	/* A NOUGHT in it would be taken for padding. */
	if (len > FZN_VISIT_TEXT_ROOM || memchr(text, 0, len))
		return 0;
	padded = len ? (len + step - 1u) / step * step : step;
	if (padded > FZN_VISIT_TEXT_ROOM)
		padded = FZN_VISIT_TEXT_ROOM;
	if (cap < FZN_VISIT_HEAD_LEN + padded + FZN_AEAD_TAG_LEN
	    || fzn_visit_wire_said_build(out, FZN_VISIT_HEAD_LEN, FZN_VISIT_MARK, 1u, way, handle, number, at_ms, &wrote)
	               != SITU_OK
	    || wrote != FZN_VISIT_HEAD_LEN)
		return 0;
	nonce[0] = (uint8_t)way;
	fzn_put_be32(nonce + 1, number);
	memcpy(out + FZN_VISIT_HEAD_LEN, text, len);
	memset(out + FZN_VISIT_HEAD_LEN + len, 0, padded - len);
	return o->aead->seal(o->aead->ctx, key, nonce, out, FZN_VISIT_HEAD_LEN, out + FZN_VISIT_HEAD_LEN, padded,
	                     out + FZN_VISIT_HEAD_LEN + padded)
	               ? FZN_VISIT_HEAD_LEN + padded + FZN_AEAD_TAG_LEN
	               : 0u;
}

/* ITS HEAD, read: 1 with whose way, which visit and which number. */
static int head_of(const uint8_t *datagram, size_t len, fzn_visit_wire_way_t way, uint64_t *handle, uint32_t *number,
                   uint32_t *at_ms)
{
	situ_msg_t m;
	situ_view_t v;

	if (!datagram || len < FZN_VISIT_HEAD_LEN + FZN_AEAD_TAG_LEN || len > FZN_UDP_DATAGRAM_MAX)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)datagram, (uint32_t)len);
	if (fzn_visit_wire_said_view(&m, 0u, &v) != SITU_OK || fzn_visit_wire_said_validate(v) != SITU_OK
	    || fzn_visit_wire_said_way_get(v) != way)
		return 0;
	*handle = fzn_visit_wire_said_handle_get(v);
	*number = fzn_visit_wire_said_number_get(v);
	*at_ms = fzn_visit_wire_said_at_ms_get(v);
	return *handle != 0u;
}

/* ITS TEXT, NUL-ended, into `out`. */
static int heard(const fzn_visit_ops_t *o, const uint8_t key[FZN_AEAD_KEY_LEN], fzn_visit_wire_way_t way,
                 uint32_t number, const uint8_t *datagram, size_t len, char *out, size_t cap, size_t *out_len)
{
	uint8_t nonce[FZN_AEAD_NONCE_LEN] = { 0 };
	size_t n = len - FZN_VISIT_HEAD_LEN - FZN_AEAD_TAG_LEN;

	if (cap < n + 1u)
		return 0;
	nonce[0] = (uint8_t)way;
	fzn_put_be32(nonce + 1, number);
	memcpy(out, datagram + FZN_VISIT_HEAD_LEN, n);
	if (!o->aead->open(o->aead->ctx, key, nonce, datagram, FZN_VISIT_HEAD_LEN, (uint8_t *)out, n,
	                   datagram + FZN_VISIT_HEAD_LEN + n)) {
		fzn_wipe(out, n);
		return 0;
	}
	while (n && !out[n - 1u])
		n--;
	out[n] = '\0';
	*out_len = n;
	return 1;
}

/* A RECORD OF A LENGTH ITS OWN BYTES SAY, viewed whole: the macro's `what`
 * one of the schema's structs whose size varies. */
#define WHOLE(what, plain, len, m, v)                                                           \
	(situ_msg_init((m), (uint8_t *)(uintptr_t)(plain), (uint32_t)(len)),                    \
	 fzn_visit_wire_##what##_view((m), 0u, (uint32_t)(len), (v)) == SITU_OK                 \
	         && fzn_visit_wire_##what##_validate(*(v)) == SITU_OK)

/* ---- the host --------------------------------------------------------------- */

void fzn_visit_host_init(fzn_visit_host_t *h, const fzn_visit_ops_t *ops, const uint8_t self[FZN_PUBKEY_LEN],
                         const uint8_t box[FZN_AGREE_PUBLIC_LEN])
{
	if (!h)
		return;
	memset(h, 0, sizeof(*h));
	if (ops)
		h->ops = *ops;
	if (self)
		memcpy(h->self, self, FZN_PUBKEY_LEN);
	if (box)
		memcpy(h->box, box, FZN_AGREE_PUBLIC_LEN);
}

int fzn_visit_host_box(const fzn_visit_host_t *h, const uint8_t *datagram, size_t len, const uint8_t **box,
                       size_t *box_len)
{
	return h && ops_ok(&h->ops) && fzn_visit_proof_ok(h->ops.hash, h->box, datagram, len, box, box_len);
}

void fzn_visit_host_rekey(fzn_visit_host_t *h, const uint8_t box[FZN_AGREE_PUBLIC_LEN])
{
	if (h && box)
		memcpy(h->box, box, FZN_AGREE_PUBLIC_LEN);
}

void fzn_visit_host_release(fzn_visit_host_t *h)
{
	size_t i;

	if (!h)
		return;
	for (i = 0; i < h->n_rows; i++) {
		fzn_wipe(h->rows[i], sizeof(*h->rows[i]));
		free(h->rows[i]);
	}
	free(h->rows);
	free(h->refused);
	fzn_wipe(h, sizeof(*h));
}

/* NOW'S DOOR KEY, drawn where there is none or its time is up, and the one
 * before kept as long again for whoever was just told it. */
static fzn_visit_door_t *door_now(fzn_visit_host_t *h, uint64_t now_ms)
{
	fzn_visit_door_t fresh;

	if (h->door[1].secret.live && (now_ms < h->door[1].drawn_ms || now_ms - h->door[1].drawn_ms >= 2u * DOOR_MS))
		fzn_wipe(&h->door[1], sizeof(h->door[1]));
	if (h->door[0].secret.live && now_ms >= h->door[0].drawn_ms && now_ms - h->door[0].drawn_ms < DOOR_MS)
		return &h->door[0];
	if (!draw(&h->ops, &fresh.secret))
		return NULL;
	fresh.drawn_ms = now_ms;
	fzn_wipe(&h->door[1], sizeof(h->door[1]));
	if (h->door[0].secret.live && now_ms >= h->door[0].drawn_ms && now_ms - h->door[0].drawn_ms < 2u * DOOR_MS)
		h->door[1] = h->door[0];
	h->door[0] = fresh;
	fzn_wipe(&fresh, sizeof(fresh));
	return &h->door[0];
}

/* `from`'S COOKIE for `door`: FZN_VISIT_COOKIE_LEN bytes. 1, or 0. */
static int cookie_of(fzn_visit_host_t *h, const fzn_visit_door_t *door, const uint8_t *from, size_t from_len,
                     uint8_t out[FZN_VISIT_COOKIE_LEN])
{
	uint8_t in[sizeof(COOKIE_LABEL) + FZN_AEAD_KEY_LEN + FZN_AGREE_PUBLIC_LEN + 64u], whole[32];
	const size_t head = sizeof(in) - 64u;
	int ok;

	if (!from || !from_len || from_len > 64u)
		return 0;
	if (!h->cookie_drawn) {
		if (!h->ops.rng->fill(h->ops.rng->ctx, h->cookie_key, sizeof(h->cookie_key)))
			return 0;
		h->cookie_drawn = 1;
	}
	memcpy(in, COOKIE_LABEL, sizeof(COOKIE_LABEL));
	memcpy(in + sizeof(COOKIE_LABEL), h->cookie_key, FZN_AEAD_KEY_LEN);
	memcpy(in + head - FZN_AGREE_PUBLIC_LEN, fzn_agree_secret_public(&door->secret), FZN_AGREE_PUBLIC_LEN);
	memcpy(in + head, from, from_len);
	ok = h->ops.hash->hash(h->ops.hash->ctx, whole, sizeof(whole), in, head + from_len);
	memcpy(out, whole, FZN_VISIT_COOKIE_LEN);
	fzn_wipe(in, sizeof(in));
	return ok;
}

int fzn_visit_is_hello(const uint8_t *plain, size_t len)
{
	situ_msg_t m;
	situ_view_t v;

	if (!plain || len != FZN_VISIT_WIRE_HELLO_SIZE_FIXED)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)plain, (uint32_t)len);
	return fzn_visit_wire_hello_view(&m, 0u, &v) == SITU_OK && fzn_visit_wire_hello_validate(v) == SITU_OK;
}

size_t fzn_visit_host_hello(fzn_visit_host_t *h, const uint8_t *plain, size_t len, const uint8_t *from,
                            size_t from_len, const char *audience,
                            uint64_t now_ms, uint8_t *out, size_t cap)
{
	static const uint8_t NONE[FZN_SIG_LEN];
	uint8_t signed_[sizeof(DOOR_LABEL) + FZN_VISIT_WIRE_DOOR_SIZE_MAX], *const record = signed_ + sizeof(DOOR_LABEL);
	uint8_t cookie[FZN_VISIT_COOKIE_LEN];
	const fzn_visit_door_t *door;
	situ_msg_t m;
	situ_view_t v;
	uint32_t wrote = 0;

	if (!h || !ops_ok(&h->ops) || !h->ops.sign->sign || !audience
	    || !fzn_node_auth_audience_ok(audience, strlen(audience)) || !fzn_visit_is_hello(plain, len)
	    || !(door = door_now(h, now_ms)) || !cookie_of(h, door, from, from_len, cookie))
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)plain, (uint32_t)len);
	if (fzn_visit_wire_hello_view(&m, 0u, &v) != SITU_OK)
		return 0;
	memcpy(signed_, DOOR_LABEL, sizeof(DOOR_LABEL));
	if (fzn_visit_wire_door_build(record, FZN_VISIT_WIRE_DOOR_SIZE_MAX, 2u, 1u, fzn_visit_wire_hello_nonce_ptr(v), h->self,
	                              fzn_agree_secret_public(&door->secret), cookie,
	                              (uint32_t)((DOOR_MS - (now_ms - door->drawn_ms)) / 1000u + 1u),
	                              (const uint8_t *)audience, (uint32_t)strlen(audience), NONE, &wrote)
	            != SITU_OK
	    || wrote <= FZN_SIG_LEN
	    || !h->ops.sign->sign(h->ops.sign->ctx, record + wrote - FZN_SIG_LEN, signed_,
	                          sizeof(DOOR_LABEL) + wrote - FZN_SIG_LEN))
		return 0;
	return boxed(&h->ops, fzn_visit_wire_hello_reply_key_ptr(v), record, wrote, out, cap);
}

static size_t entered(fzn_visit_host_t *h, const uint8_t *nonce, const uint8_t *to, fzn_visit_wire_answer_t answer,
                      uint32_t again_s, const fzn_visitor_t *who, uint8_t *out, size_t cap)
{
	static const uint8_t NONE[FZN_VISIT_SECRET_LEN];
	uint8_t plain[FZN_VISIT_WIRE_ENTERED_SIZE_FIXED];
	uint32_t wrote = 0;
	size_t n = 0;

	if (fzn_visit_wire_entered_build(plain, sizeof(plain), 4u, 1u, nonce, answer, again_s, who ? who->handle : 0u,
	                                 who ? who->secret : NONE, who ? who->idle_s : 0u, who ? who->life_s : 0u, &wrote)
	    == SITU_OK)
		n = boxed(&h->ops, to, plain, wrote, out, cap);
	fzn_wipe(plain, sizeof(plain));
	return n;
}

/* WHOEVER ASKS BY A KEY HOLDS IT, and means this door now. */
static int key_signed(const fzn_visit_host_t *h, const fzn_visit_door_t *door, const fzn_visit_attempt_t *a)
{
	uint8_t msg[ENTER_SIGNED_LEN];

	if (a->credential_len != BY_KEY_LEN || !h->ops.sign->verify)
		return 0;
	enter_signed(msg, h->self, fzn_agree_secret_public(&door->secret), a->credential, a->nonce, a->reply_key);
	return h->ops.sign->verify(h->ops.sign->ctx, a->credential, msg, sizeof(msg), a->credential + FZN_PUBKEY_LEN);
}

int fzn_visit_host_enter(fzn_visit_host_t *h, const uint8_t *box, size_t len, const uint8_t *from, size_t from_len,
                         uint64_t now_ms,
                         fzn_visit_attempt_t *a, uint8_t *out, size_t cap, size_t *out_len)
{
	uint8_t plain[FZN_UDP_DATAGRAM_MAX], cookie[FZN_VISIT_COOKIE_LEN];
	size_t n = 0, i, opened = 0, name_len;
	situ_msg_t m;
	situ_view_t v;
	int got = 0;

	if (!h || !ops_ok(&h->ops) || !box || !a || !out || !out_len || !fzn_box_is(box, len) || len > sizeof(plain))
		return 0;
	for (i = 0; i < 2u && !got; i++) {
		got = h->door[i].secret.live && now_ms >= h->door[i].drawn_ms
		      && now_ms - h->door[i].drawn_ms < 2u * DOOR_MS
		      && unboxed(&h->ops, &h->door[i].secret, box, len, plain, sizeof(plain), &n);
		if (got)
			opened = i;
	}
	if (!got || !WHOLE(enter, plain, n, &m, &v) || !cookie_of(h, &h->door[opened], from, from_len, cookie)
	    || !fzn_ct_memeq(cookie, fzn_visit_wire_enter_cookie_ptr(v), sizeof(cookie))) {
		fzn_wipe(plain, sizeof(plain));
		return 0;
	}
	memset(a, 0, sizeof(*a));
	memcpy(a->nonce, fzn_visit_wire_enter_nonce_ptr(v), sizeof(a->nonce));
	memcpy(a->reply_key, fzn_visit_wire_enter_reply_key_ptr(v), sizeof(a->reply_key));
	name_len = fzn_visit_wire_enter_principal_len(v);
	memcpy(a->principal, fzn_visit_wire_enter_principal_ptr(v), name_len);
	a->credential_len = fzn_visit_wire_enter_credential_len(v);
	memcpy(a->credential, fzn_visit_wire_enter_credential_ptr(v), a->credential_len);
	a->by_key = fzn_visit_wire_enter_method_get(v) == FZN_VISIT_WIRE_METHOD_KEY;
	fzn_wipe(plain, sizeof(plain));
	/* ANSWERED BEFORE: the same answer, and nothing checked again. */
	for (i = 0; i < h->n_rows; i++)
		if (fzn_ct_memeq(h->rows[i]->nonce, a->nonce, sizeof(a->nonce))
		    && fzn_ct_memeq(h->rows[i]->reply_key, a->reply_key, sizeof(a->reply_key))) {
			*out_len = entered(h, a->nonce, a->reply_key, FZN_VISIT_WIRE_ANSWER_IN, 0u, h->rows[i], out, cap);
			fzn_wipe(a, sizeof(*a));
			return *out_len ? 2 : 0;
		}
	for (i = 0; h->refused && i < FZN_VISIT_REFUSALS; i++)
		if (fzn_ct_memeq(h->refused[i], a->nonce, sizeof(a->nonce))) {
			*out_len = entered(h, a->nonce, a->reply_key, FZN_VISIT_WIRE_ANSWER_REFUSED, 0u, NULL, out, cap);
			fzn_wipe(a, sizeof(*a));
			return *out_len ? 2 : 0;
		}
	/* ALL OF THE NAME, sec 2430: with a nought in it, it was the name before the nought. */
	if (!fzn_node_auth_principal_ok(a->principal, name_len)
	    || (a->by_key && !key_signed(h, &h->door[opened], a))) {
		fzn_wipe(a, sizeof(*a));
		return 0;
	}
	if (a->by_key)
		a->credential_len = FZN_PUBKEY_LEN;
	return 1;
}

size_t fzn_visit_host_in(fzn_visit_host_t *h, const fzn_visit_attempt_t *a, const char *principal,
                         const char *audience, const char *source, uint32_t idle_s, uint32_t life_s,
                         uint64_t now_ms, uint8_t *out, size_t cap)
{
	fzn_visitor_t *who, **rows;
	uint8_t drawn[8];
	size_t i, n;

	if (!h || !ops_ok(&h->ops) || !a || !principal || strlen(principal) >= sizeof(who->principal) || !audience || !source
	    || !idle_s || !life_s || life_s > FZN_VISIT_LIFE_S || strlen(audience) >= sizeof(who->audience)
	    || strlen(source) >= sizeof(who->source) || !(who = calloc(1, sizeof(*who))))
		return 0;
	/* A HANDLE NOBODY HAS, never 0. */
	do {
		if (!h->ops.rng->fill(h->ops.rng->ctx, drawn, sizeof(drawn)))
			goto no;
		who->handle = fzn_get_be64(drawn);
		for (i = 0; i < h->n_rows && h->rows[i]->handle != who->handle; i++)
			;
	} while (!who->handle || i < h->n_rows);
	if (!h->ops.rng->fill(h->ops.rng->ctx, who->secret, sizeof(who->secret))
	    || !lines_key(&h->ops, who->secret, who->key))
		goto no;
	memcpy(who->nonce, a->nonce, sizeof(who->nonce));
	memcpy(who->reply_key, a->reply_key, sizeof(who->reply_key));
	memcpy(who->principal, principal, strlen(principal) + 1u);
	memcpy(who->audience, audience, strlen(audience) + 1u);
	memcpy(who->source, source, strlen(source) + 1u);
	who->by_key = a->by_key;
	if (a->by_key)
		memcpy(who->pubkey, a->credential, sizeof(who->pubkey));
	who->entered_ms = who->heard_ms = now_ms;
	who->idle_s = idle_s;
	who->life_s = life_s;
	n = entered(h, a->nonce, a->reply_key, FZN_VISIT_WIRE_ANSWER_IN, 0u, who, out, cap);
	if (!n || !(rows = realloc(h->rows, (h->n_rows + 1u) * sizeof(*rows))))
		goto no;
	h->rows = rows;
	h->rows[h->n_rows++] = who;
	return n;
no:
	fzn_wipe(who, sizeof(*who));
	free(who);
	return 0;
}

/* AN ATTEMPT OVER, its answer from here on `refused`. */
static void spent(fzn_visit_host_t *h, const uint8_t nonce[FZN_VISIT_NONCE_LEN])
{
	/* WITHOUT MEMORY it may be judged again, as it was until then. */
	if (!h->refused && !(h->refused = calloc(FZN_VISIT_REFUSALS, sizeof(*h->refused))))
		return;
	memcpy(h->refused[h->refused_at], nonce, FZN_VISIT_NONCE_LEN);
	h->refused_at = (h->refused_at + 1u) % FZN_VISIT_REFUSALS;
}

size_t fzn_visit_host_not(fzn_visit_host_t *h, const fzn_visit_attempt_t *a, uint32_t busy_s,
                          uint8_t *out, size_t cap)
{
	if (!h || !ops_ok(&h->ops) || !a)
		return 0;
	/* BUSY IS NO ANSWER to keep: the same attempt may be judged yet. Nor is a
	 * key's refusal, which costs nothing to say again. */
	if (!busy_s && !a->by_key && !a->unremembered)
		spent(h, a->nonce);
	return entered(h, a->nonce, a->reply_key,
	               busy_s ? FZN_VISIT_WIRE_ANSWER_BUSY : FZN_VISIT_WIRE_ANSWER_REFUSED, busy_s, NULL, out, cap);
}

static int over(const fzn_visitor_t *who, uint64_t now_ms)
{
	return now_ms < who->heard_ms || now_ms - who->heard_ms >= (uint64_t)who->idle_s * 1000u
	       || now_ms - who->entered_ms >= (uint64_t)who->life_s * 1000u;
}

int fzn_visit_host_line(fzn_visit_host_t *h, const uint8_t *datagram, size_t len, uint64_t now_ms,
                        fzn_visitor_t **who, char *line, size_t cap, size_t *line_len)
{
	uint64_t handle, since;
	uint32_t number, at_ms;
	fzn_visitor_t *of;

	if (!h || !ops_ok(&h->ops) || !who || !line || !line_len
	    || !head_of(datagram, len, FZN_VISIT_WIRE_WAY_LINE, &handle, &number, &at_ms))
		return 0;
	of = fzn_visit_host_find(h, handle);
	if (!of || over(of, now_ms)
	    || !heard(&h->ops, of->key, FZN_VISIT_WIRE_WAY_LINE, number, datagram, len, line, cap, line_len))
		return 0;
	*who = of;
	/* ITS OWN LAST ONE, come again: the same reply, a few times. One older is
	 * never run; one past the next is, as its visitor gave up on those between,
	 * which are older from then on. */
	if (number == of->number) {
		if (!of->reply_len || of->resent >= FZN_VISIT_RESENDS)
			return 0;
		of->resent++;
		return 2;
	}
	if (number < of->number)
		return 0;
	/* LATE, or from a clock that cannot be: whoever held it back does not choose
	 * when it runs. */
	since = now_ms - of->entered_ms;
	if (since > (uint64_t)at_ms + FZN_VISIT_LATE_MS || at_ms > since + FZN_VISIT_LATE_MS)
		return 0;
	of->before = of->number;
	of->number = number;
	of->reply_len = 0;
	of->resent = 0;
	of->heard_ms = now_ms;
	return 1;
}

void fzn_visit_host_later(fzn_visitor_t *who)
{
	if (who)
		who->number = who->before;
}

fzn_visitor_t *fzn_visit_host_find(const fzn_visit_host_t *h, uint64_t handle)
{
	size_t i;

	for (i = 0; h && i < h->n_rows; i++)
		if (h->rows[i]->handle == handle)
			return h->rows[i];
	return NULL;
}

int fzn_visit_host_reply(fzn_visit_host_t *h, fzn_visitor_t *who, const char *text, size_t len)
{
	if (!h || !ops_ok(&h->ops) || !who || !text || !who->number)
		return 0;
	who->reply_len = say(&h->ops, who->key, FZN_VISIT_WIRE_WAY_REPLY, who->handle, who->number, 0u, text, len, who->reply,
	                     sizeof(who->reply));
	return who->reply_len != 0u;
}

void fzn_visit_host_out(fzn_visit_host_t *h, fzn_visitor_t *who)
{
	size_t i;

	if (!h || !who)
		return;
	for (i = 0; i < h->n_rows && h->rows[i] != who; i++)
		;
	if (i == h->n_rows)
		return;
	/* THEIR ATTEMPT IS SPENT: recorded and sent again while its door key
	 * stands, it would let in a visit nobody holds. */
	spent(h, who->nonce);
	h->rows[i] = h->rows[--h->n_rows];
	fzn_wipe(who, sizeof(*who));
	free(who);
}

size_t fzn_visit_host_sweep(fzn_visit_host_t *h, uint64_t now_ms,
                            void (*out)(void *ctx, const fzn_visitor_t *who), void *ctx)
{
	size_t i = 0, n = 0;

	if (!h)
		return 0;
	while (i < h->n_rows) {
		if (!over(h->rows[i], now_ms)) {
			i++;
			continue;
		}
		if (out)
			out(ctx, h->rows[i]);
		fzn_visit_host_out(h, h->rows[i]);
		n++;
	}
	/* AND A DOOR KEY PAST ITS TIME, so it is not there to be taken. */
	for (i = 0; i < 2u; i++)
		if (h->door[i].secret.live
		    && (now_ms < h->door[i].drawn_ms || now_ms - h->door[i].drawn_ms >= 2u * DOOR_MS))
			fzn_wipe(&h->door[i], sizeof(h->door[i]));
	return n;
}

/* ---- the visitor's machine --------------------------------------------------- */

size_t fzn_visit_begin(fzn_visit_t *v, const fzn_visit_ops_t *ops, const fzn_visit_code_t *code,
                       uint8_t *out, size_t cap)
{
	static const uint8_t PAD[144];
	uint8_t plain[FZN_VISIT_WIRE_HELLO_SIZE_FIXED];
	uint32_t wrote = 0;

	if (!v || !ops_ok(ops) || !code || !out)
		return 0;
	fzn_visit_end(v);
	v->code = *code;
	if (!ops->rng->fill(ops->rng->ctx, v->nonce, sizeof(v->nonce)) || !draw(ops, &v->reply)
	    || fzn_visit_wire_hello_build(plain, sizeof(plain), 1u, 1u, v->nonce, fzn_agree_secret_public(&v->reply), PAD,
	                                  &wrote)
	               != SITU_OK)
		return 0;
	v->state = FZN_VISIT_ASKING;
	return knocked(ops, code->box, code->box, plain, wrote, out, cap);
}

static int door_take(fzn_visit_t *v, const fzn_visit_ops_t *ops, const uint8_t *plain, size_t n)
{
	uint8_t signed_[sizeof(DOOR_LABEL) + FZN_VISIT_WIRE_DOOR_SIZE_MAX];
	situ_msg_t m;
	situ_view_t d;
	size_t len;

	if (n <= FZN_SIG_LEN || n > FZN_VISIT_WIRE_DOOR_SIZE_MAX || !WHOLE(door, plain, n, &m, &d)
	    || !fzn_ct_memeq(fzn_visit_wire_door_nonce_ptr(d), v->nonce, sizeof(v->nonce))
	    || !fzn_ct_memeq(fzn_visit_wire_door_host_ptr(d), v->code.host, FZN_PUBKEY_LEN))
		return 0;
	memcpy(signed_, DOOR_LABEL, sizeof(DOOR_LABEL));
	memcpy(signed_ + sizeof(DOOR_LABEL), plain, n - FZN_SIG_LEN);
	/* BY THE KEY THE CODE NAMES, or somebody between would read the
	 * password with a door of their own. */
	if (!ops->sign->verify
	    || !ops->sign->verify(ops->sign->ctx, v->code.host, signed_, sizeof(DOOR_LABEL) + n - FZN_SIG_LEN,
	                          plain + n - FZN_SIG_LEN))
		return 0;
	len = fzn_visit_wire_door_audience_len(d);
	memcpy(v->audience, fzn_visit_wire_door_audience_ptr(d), len);
	v->audience[len] = '\0';
	if (!fzn_node_auth_audience_ok(v->audience, len))
		return 0;
	memcpy(v->door_key, fzn_visit_wire_door_door_key_ptr(d), sizeof(v->door_key));
	memcpy(v->cookie, fzn_visit_wire_door_cookie_ptr(d), sizeof(v->cookie));
	v->state = FZN_VISIT_AT_DOOR;
	return 1;
}

static int entered_take(fzn_visit_t *v, const fzn_visit_ops_t *ops, const uint8_t *plain, size_t n)
{
	situ_msg_t m;
	situ_view_t e;

	if (n != ENTERED_LEN)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)plain, (uint32_t)n);
	if (fzn_visit_wire_entered_view(&m, 0u, &e) != SITU_OK || fzn_visit_wire_entered_validate(e) != SITU_OK
	    || !fzn_ct_memeq(fzn_visit_wire_entered_nonce_ptr(e), v->nonce, sizeof(v->nonce)))
		return 0;
	switch (fzn_visit_wire_entered_answer_get(e)) {
	case FZN_VISIT_WIRE_ANSWER_IN:
		v->handle = fzn_visit_wire_entered_handle_get(e);
		if (!v->handle || !lines_key(ops, fzn_visit_wire_entered_secret_ptr(e), v->key))
			return 0;
		v->idle_s = fzn_visit_wire_entered_idle_s_get(e);
		v->life_s = fzn_visit_wire_entered_life_s_get(e);
		v->number = 0;
		v->state = FZN_VISIT_IN;
		break;
	case FZN_VISIT_WIRE_ANSWER_REFUSED:
		v->state = FZN_VISIT_REFUSED;
		break;
	case FZN_VISIT_WIRE_ANSWER_BUSY:
		v->again_s = fzn_visit_wire_entered_again_s_get(e);
		v->state = FZN_VISIT_BUSY;
		break;
	default:
		return 0;
	}
	fzn_agree_secret_wipe(&v->reply);
	return 1;
}

int fzn_visit_take(fzn_visit_t *v, const fzn_visit_ops_t *ops, const uint8_t *datagram, size_t len)
{
	uint8_t plain[FZN_UDP_DATAGRAM_MAX];
	size_t n = 0;
	int moved = 0;

	if (!v || !ops_ok(ops) || !datagram || len > sizeof(plain)
	    || (v->state != FZN_VISIT_ASKING && v->state != FZN_VISIT_ENTERING) || !fzn_box_is(datagram, len)
	    || !unboxed(ops, &v->reply, datagram, len, plain, sizeof(plain), &n))
		return 0;
	moved = v->state == FZN_VISIT_ASKING ? door_take(v, ops, plain, n) : entered_take(v, ops, plain, n);
	fzn_wipe(plain, sizeof(plain));
	return moved;
}

/* ASKED TO BE LET IN, by `method` and its credential; by a key, its signature is
 * made here, once the attempt has its nonce. */
static size_t enter(fzn_visit_t *v, const fzn_visit_ops_t *ops, fzn_visit_wire_method_t method,
                    const char *principal, const uint8_t *credential, size_t credential_len, uint64_t now_ms,
                    uint8_t *out, size_t cap)
{
	static const uint8_t PAD[FZN_AUTH_PRINCIPAL_MAX + FZN_AUTH_PASSWORD_MAX];
	uint8_t plain[FZN_VISIT_WIRE_ENTER_SIZE_MAX], by_key[BY_KEY_LEN], msg[ENTER_SIGNED_LEN];
	uint32_t wrote = 0;
	size_t n = 0;

	if (!v || !ops_ok(ops)
	    || (v->state != FZN_VISIT_AT_DOOR && v->state != FZN_VISIT_REFUSED && v->state != FZN_VISIT_BUSY) || !principal
	    || !credential || !credential_len || credential_len > FZN_AUTH_PASSWORD_MAX
	    || !fzn_node_auth_principal_ok(principal, strlen(principal)) || !out
	    || !ops->rng->fill(ops->rng->ctx, v->nonce, sizeof(v->nonce)) || !draw(ops, &v->reply))
		return 0;
	if (method == FZN_VISIT_WIRE_METHOD_KEY) {
		enter_signed(msg, v->code.host, v->door_key, credential, v->nonce, fzn_agree_secret_public(&v->reply));
		memcpy(by_key, credential, FZN_PUBKEY_LEN);
		if (!ops->sign->sign || !ops->sign->sign(ops->sign->ctx, by_key + FZN_PUBKEY_LEN, msg, sizeof(msg)))
			return 0;
		credential = by_key;
		credential_len = sizeof(by_key);
	}
	if (fzn_visit_wire_enter_build(plain, sizeof(plain), 3u, 1u, v->nonce, fzn_agree_secret_public(&v->reply), v->cookie, method,
	                               (const uint8_t *)principal, (uint32_t)strlen(principal), credential,
	                               (uint32_t)credential_len, PAD,
	                               (uint32_t)(sizeof(PAD) - strlen(principal) - credential_len), &wrote)
	    == SITU_OK)
		n = knocked(ops, v->code.box, v->door_key, plain, wrote, out, cap);
	fzn_wipe(plain, sizeof(plain));
	if (!n)
		return 0;
	memcpy(v->principal, principal, strlen(principal) + 1u);
	v->entered_ms = now_ms;
	v->state = FZN_VISIT_ENTERING;
	return n;
}

size_t fzn_visit_enter(fzn_visit_t *v, const fzn_visit_ops_t *ops, const char *principal,
                       const uint8_t *password, size_t password_len, uint64_t now_ms, uint8_t *out, size_t cap)
{
	return enter(v, ops, FZN_VISIT_WIRE_METHOD_PASSWORD, principal, password, password_len, now_ms, out, cap);
}

size_t fzn_visit_enter_key(fzn_visit_t *v, const fzn_visit_ops_t *ops, const uint8_t self[FZN_PUBKEY_LEN],
                           const char *principal, uint64_t now_ms, uint8_t *out, size_t cap)
{
	return enter(v, ops, FZN_VISIT_WIRE_METHOD_KEY, principal, self, FZN_PUBKEY_LEN, now_ms, out, cap);
}

size_t fzn_visit_line(fzn_visit_t *v, const fzn_visit_ops_t *ops, const char *line, size_t len, uint64_t now_ms,
                      uint8_t *out, size_t cap)
{
	size_t n;

	if (!v || !ops_ok(ops) || v->state != FZN_VISIT_IN || !line || !len || !out || v->number == UINT32_MAX
	    || now_ms < v->entered_ms || now_ms - v->entered_ms > UINT32_MAX)
		return 0;
	n = say(ops, v->key, FZN_VISIT_WIRE_WAY_LINE, v->handle, v->number + 1u,
	        (uint32_t)(now_ms - v->entered_ms), line, len, out, cap);
	if (n)
		v->number++;
	return n;
}

int fzn_visit_reply(fzn_visit_t *v, const fzn_visit_ops_t *ops, const uint8_t *datagram, size_t len,
                    char *out, size_t cap, size_t *out_len)
{
	uint64_t handle;
	uint32_t number, at_ms;

	return v && ops_ok(ops) && v->state == FZN_VISIT_IN && out && out_len
	       && head_of(datagram, len, FZN_VISIT_WIRE_WAY_REPLY, &handle, &number, &at_ms) && handle == v->handle
	       && number == v->number
	       && heard(ops, v->key, FZN_VISIT_WIRE_WAY_REPLY, number, datagram, len, out, cap, out_len);
}

void fzn_visit_end(fzn_visit_t *v)
{
	if (v)
		fzn_wipe(v, sizeof(*v));
}
