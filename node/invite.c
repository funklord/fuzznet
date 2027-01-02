/* See invite.h. */

#include "invite.h"

#include "../constant_time/constant_time.h"
#include "../hex/base32.h"
#include "../wire/bytes.h"
#include "../wire/drawable.h"

#include <stdlib.h>
#include <string.h>

static const uint8_t MARK_ASK[FZN_INVITE_MARK_LEN] = { 'F', 'Z', 'I', 1u };
static const uint8_t MARK_ANSWER[FZN_INVITE_MARK_LEN] = { 'F', 'Z', 'I', 2u };
static const uint8_t MARK_REFUSAL[FZN_INVITE_MARK_LEN] = { 'F', 'Z', 'I', 3u };
/* WHAT A REFUSAL'S SIGNATURE IS OVER, after this: the secret, the device's key, the words. */
static const char REFUSAL_LABEL[] = "fzn/invite-refused";

static int where_ok(const char *w, size_t len)
{
	size_t i;

	if (!len || len > FZN_INVITE_WHERE_MAX)
		return 0;
	for (i = 0; i < len; i++) {
		char c = w[i];

		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		      || c == '.' || c == '-' || c == ':'))
			return 0;
	}
	return 1;
}

size_t fzn_invite_text(const fzn_invite_t *in, char *out, size_t cap)
{
	uint8_t raw[FZN_INVITE_FIXED_LEN + FZN_INVITE_WHERE_MAX];
	size_t n = 0, at;

	if (!in || !out || cap < FZN_INVITE_TEXT_MAX || !in->port || !where_ok(in->where, in->where_len))
		return 0;
	memcpy(raw + n, in->host, FZN_PUBKEY_LEN);
	n += FZN_PUBKEY_LEN;
	memcpy(raw + n, in->agree, FZN_PUBKEY_LEN);
	n += FZN_PUBKEY_LEN;
	memcpy(raw + n, in->secret, FZN_INVITE_SECRET_LEN);
	n += FZN_INVITE_SECRET_LEN;
	fzn_put_be16(raw + n, in->port);
	n += 2u;
	memcpy(raw + n, in->where, in->where_len);
	n += in->where_len;
	memcpy(out, FZN_INVITE_TEXT_PREFIX, FZN_INVITE_TEXT_PREFIX_LEN);
	at = FZN_INVITE_TEXT_PREFIX_LEN;
	at += fzn_base32_encode(raw, n, out + at);
	fzn_wipe(raw, sizeof(raw));
	return at;
}

int fzn_invite_parse(const char *text, size_t len, fzn_invite_t *out)
{
	uint8_t raw[FZN_INVITE_FIXED_LEN + FZN_INVITE_WHERE_MAX + 1u];
	size_t n = 0;

	if (!text || !out || len <= FZN_INVITE_TEXT_PREFIX_LEN
	    || memcmp(text, FZN_INVITE_TEXT_PREFIX, FZN_INVITE_TEXT_PREFIX_LEN) != 0)
		return 0;
	if (!fzn_base32_decode(text + FZN_INVITE_TEXT_PREFIX_LEN, len - FZN_INVITE_TEXT_PREFIX_LEN, raw, sizeof(raw), &n))
		return 0;
	if (n <= FZN_INVITE_FIXED_LEN || n > FZN_INVITE_FIXED_LEN + FZN_INVITE_WHERE_MAX)
		return 0;
	memset(out, 0, sizeof(*out));
	memcpy(out->host, raw, FZN_PUBKEY_LEN);
	memcpy(out->agree, raw + FZN_PUBKEY_LEN, FZN_PUBKEY_LEN);
	memcpy(out->secret, raw + 2u * FZN_PUBKEY_LEN, FZN_INVITE_SECRET_LEN);
	out->port = fzn_get_be16(raw + 2u * FZN_PUBKEY_LEN + FZN_INVITE_SECRET_LEN);
	out->where_len = n - FZN_INVITE_FIXED_LEN;
	memcpy(out->where, raw + FZN_INVITE_FIXED_LEN, out->where_len);
	fzn_wipe(raw, sizeof(raw));
	return out->port != 0u && where_ok(out->where, out->where_len);
}

int fzn_invite_kind(const uint8_t *plain, size_t len)
{
	if (!plain || len < FZN_INVITE_MARK_LEN)
		return 0;
	if (memcmp(plain, MARK_ASK, FZN_INVITE_MARK_LEN) == 0
	    && (len == FZN_INVITE_ASK_LEN
	        || (len > FZN_INVITE_ASK_LEN + 1u && plain[FZN_INVITE_ASK_LEN] && plain[FZN_INVITE_ASK_LEN] <= FZN_INVITE_NAME_MAX
	            && len == FZN_INVITE_ASK_LEN + 1u + plain[FZN_INVITE_ASK_LEN])))
		return 1;
	if (memcmp(plain, MARK_ANSWER, FZN_INVITE_MARK_LEN) == 0 && len > FZN_INVITE_ANSWER_HEAD
	    && len <= FZN_INVITE_ANSWER_MAX)
		return 2;
	if (memcmp(plain, MARK_REFUSAL, FZN_INVITE_MARK_LEN) == 0 && len > FZN_INVITE_REFUSAL_HEAD
	    && len <= FZN_INVITE_REFUSAL_MAX && plain[FZN_INVITE_REFUSAL_HEAD - 1u] == len - FZN_INVITE_REFUSAL_HEAD)
		return 3;
	return 0;
}

static int why_ok(const char *why, size_t n)
{
	size_t i;

	if (!n || n > FZN_INVITE_WHY_MAX)
		return 0;
	for (i = 0; i < n; i++)
		if ((unsigned char)why[i] < 0x20u || (unsigned char)why[i] > 0x7eu)
			return 0;
	return 1;
}

/* WHAT IS SIGNED, into `msg`: its length. */
static size_t refusal_signed(const uint8_t secret[FZN_INVITE_SECRET_LEN], const uint8_t device[FZN_PUBKEY_LEN],
                             const char *why, size_t n,
                             uint8_t msg[sizeof(REFUSAL_LABEL) + FZN_INVITE_SECRET_LEN + FZN_PUBKEY_LEN
                                         + FZN_INVITE_WHY_MAX])
{
	size_t at = 0;

	memcpy(msg, REFUSAL_LABEL, sizeof(REFUSAL_LABEL));
	at += sizeof(REFUSAL_LABEL);
	memcpy(msg + at, secret, FZN_INVITE_SECRET_LEN);
	at += FZN_INVITE_SECRET_LEN;
	memcpy(msg + at, device, FZN_PUBKEY_LEN);
	at += FZN_PUBKEY_LEN;
	memcpy(msg + at, why, n);
	return at + n;
}

size_t fzn_invite_refusal(const uint8_t secret[FZN_INVITE_SECRET_LEN], const uint8_t device[FZN_PUBKEY_LEN],
                          const char *why, const fzn_sign_ops_t *sign, uint8_t out[FZN_INVITE_REFUSAL_MAX])
{
	uint8_t msg[sizeof(REFUSAL_LABEL) + FZN_INVITE_SECRET_LEN + FZN_PUBKEY_LEN + FZN_INVITE_WHY_MAX];
	const size_t n = why ? strlen(why) : 0u;
	size_t len;

	if (!secret || !device || !out || !sign || !sign->sign || !why_ok(why, n))
		return 0;
	len = refusal_signed(secret, device, why, n, msg);
	memcpy(out, MARK_REFUSAL, FZN_INVITE_MARK_LEN);
	memcpy(out + FZN_INVITE_MARK_LEN, secret, FZN_INVITE_SECRET_LEN);
	if (!sign->sign(sign->ctx, out + FZN_INVITE_MARK_LEN + FZN_INVITE_SECRET_LEN, msg, len))
		return 0;
	out[FZN_INVITE_REFUSAL_HEAD - 1u] = (uint8_t)n;
	memcpy(out + FZN_INVITE_REFUSAL_HEAD, why, n);
	return FZN_INVITE_REFUSAL_HEAD + n;
}

int fzn_invite_refusal_open(const uint8_t *plain, size_t len, const uint8_t secret[FZN_INVITE_SECRET_LEN],
                            const uint8_t host[FZN_PUBKEY_LEN], const uint8_t device[FZN_PUBKEY_LEN],
                            const fzn_sign_ops_t *verify, char why[FZN_INVITE_WHY_MAX + 1u])
{
	uint8_t msg[sizeof(REFUSAL_LABEL) + FZN_INVITE_SECRET_LEN + FZN_PUBKEY_LEN + FZN_INVITE_WHY_MAX];
	const char *words = (const char *)plain + FZN_INVITE_REFUSAL_HEAD;
	size_t n;

	if (!why)
		return 0;
	why[0] = '\0';
	if (!secret || !host || !device || !verify || !verify->verify || fzn_invite_kind(plain, len) != 3
	    || fzn_ct_memeq(plain + FZN_INVITE_MARK_LEN, secret, FZN_INVITE_SECRET_LEN) == 0)
		return 0;
	n = len - FZN_INVITE_REFUSAL_HEAD;
	if (!why_ok(words, n)
	    || !verify->verify(verify->ctx, host, msg, refusal_signed(secret, device, words, n, msg),
	                       plain + FZN_INVITE_MARK_LEN + FZN_INVITE_SECRET_LEN))
		return 0;
	memcpy(why, words, n);
	why[n] = '\0';
	return 1;
}

void fzn_invite_ask(const uint8_t secret[FZN_INVITE_SECRET_LEN],
                    const uint8_t record[FZN_PREKEY_LEN_TOTAL], uint8_t out[FZN_INVITE_ASK_LEN])
{
	memcpy(out, MARK_ASK, FZN_INVITE_MARK_LEN);
	memcpy(out + FZN_INVITE_MARK_LEN, secret, FZN_INVITE_SECRET_LEN);
	memcpy(out + FZN_INVITE_MARK_LEN + FZN_INVITE_SECRET_LEN, record, FZN_PREKEY_LEN_TOTAL);
}

size_t fzn_invite_ask_named(const uint8_t secret[FZN_INVITE_SECRET_LEN], const uint8_t record[FZN_PREKEY_LEN_TOTAL],
                            const char *name, uint8_t out[FZN_INVITE_ASK_NAMED_MAX])
{
	const size_t n = name ? strlen(name) : 0u;

	fzn_invite_ask(secret, record, out);
	if (!n || n > FZN_INVITE_NAME_MAX)
		return FZN_INVITE_ASK_LEN;
	out[FZN_INVITE_ASK_LEN] = (uint8_t)n;
	memcpy(out + FZN_INVITE_ASK_LEN + 1u, name, n);
	return FZN_INVITE_ASK_LEN + 1u + n;
}

int fzn_invite_ask_name(const uint8_t *plain, size_t len, char name[FZN_INVITE_NAME_MAX + 1u])
{
	name[0] = '\0';
	if (fzn_invite_kind(plain, len) != 1 || len == FZN_INVITE_ASK_LEN)
		return 0;
	/* A NAME THAT CANNOT BE SHOWN IS NONE, sec 2430, and the ask waits on a person: one
	 * with a nought in it was taken for the name before the nought. */
	if (!fzn_text_drawable(plain + FZN_INVITE_ASK_LEN + 1u, plain[FZN_INVITE_ASK_LEN])
	    || fzn_text_hides(plain + FZN_INVITE_ASK_LEN + 1u, plain[FZN_INVITE_ASK_LEN]))
		return 0;
	memcpy(name, plain + FZN_INVITE_ASK_LEN + 1u, plain[FZN_INVITE_ASK_LEN]);
	name[plain[FZN_INVITE_ASK_LEN]] = '\0';
	return 1;
}

size_t fzn_invite_answer(const uint8_t secret[FZN_INVITE_SECRET_LEN], const uint8_t *card,
                         size_t card_len, size_t part, uint8_t *out)
{
	size_t parts = FZN_INVITE_PARTS(card_len), at = part * FZN_INVITE_PART_MAX, n;

	if (!card || !card_len || part >= parts || parts > 255u)
		return 0;
	n = card_len - at < FZN_INVITE_PART_MAX ? card_len - at : FZN_INVITE_PART_MAX;
	memcpy(out, MARK_ANSWER, FZN_INVITE_MARK_LEN);
	memcpy(out + FZN_INVITE_MARK_LEN, secret, FZN_INVITE_SECRET_LEN);
	out[FZN_INVITE_MARK_LEN + FZN_INVITE_SECRET_LEN] = (uint8_t)part;
	out[FZN_INVITE_MARK_LEN + FZN_INVITE_SECRET_LEN + 1u] = (uint8_t)parts;
	memcpy(out + FZN_INVITE_ANSWER_HEAD, card + at, n);
	return FZN_INVITE_ANSWER_HEAD + n;
}

/* "MACHINE" or "MACHINE PROGRAM", or nothing: what may be said of a host. */
static int here_ok(const char *here, size_t n)
{
	size_t i;

	if (!n)
		return 1;
	if (n < 16u || n == 17u || n > FZN_INVITE_HERE_MAX)
		return 0;
	for (i = 0; i < n; i++) {
		const char ch = here[i];

		if (i < 16u ? !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))
		    : i == 16u ? ch != ' '
		               : !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
		                   || ch == '.' || ch == '_' || ch == '-'))
			return 0;
	}
	return 1;
}

size_t fzn_invite_here_put(uint8_t *card, size_t len, const char *here)
{
	const size_t n = here ? strlen(here) : 0u;

	if (!card || !len || len > FZN_PROVISION_MAX_LEN || !here_ok(here, n))
		return 0;
	if (n)
		memcpy(card + len, here, n);
	card[len + n] = (uint8_t)n;
	return len + n + 1u;
}

int fzn_invite_here_take(const uint8_t *card, size_t *len, char *here)
{
	size_t n;

	if (!card || !len || !here || *len < 2u || *len > FZN_INVITE_CARD_MAX)
		return 0;
	n = card[*len - 1u];
	if (n + 1u >= *len || !here_ok((const char *)card + *len - 1u - n, n))
		return 0;
	memcpy(here, card + *len - 1u - n, n);
	here[n] = '\0';
	*len -= n + 1u;
	return 1;
}

int fzn_invite_card_take(fzn_invite_card_t *c, const uint8_t secret[FZN_INVITE_SECRET_LEN],
                         const uint8_t *plain, size_t len)
{
	size_t part, parts, n, i, at;

	if (!c || !secret || fzn_invite_kind(plain, len) != 2
	    || !fzn_ct_memeq(plain + FZN_INVITE_MARK_LEN, secret, FZN_INVITE_SECRET_LEN))
		return 0;
	part = plain[FZN_INVITE_MARK_LEN + FZN_INVITE_SECRET_LEN];
	parts = plain[FZN_INVITE_MARK_LEN + FZN_INVITE_SECRET_LEN + 1u];
	n = len - FZN_INVITE_ANSWER_HEAD;
	at = part * FZN_INVITE_PART_MAX;
	if (!parts || part >= parts || parts > sizeof(c->have) || at + n > sizeof(c->bytes)
	    || (part + 1u < parts && n != FZN_INVITE_PART_MAX) || (c->parts && parts != c->parts))
		return 0;
	c->parts = parts;
	memcpy(c->bytes + at, plain + FZN_INVITE_ANSWER_HEAD, n);
	c->have[part] = 1u;
	if (part + 1u == parts)
		c->len = at + n;
	for (i = 0; i < parts; i++)
		if (!c->have[i])
			return 0;
	return 1;
}

static int live(const fzn_invite_open_t *r, uint64_t now)
{
	return r->used && !r->ended && (r->claimed || r->expires_at > now);
}

static fzn_invite_open_t *row_filled(fzn_invite_open_t *r,
                                     const uint8_t secret[FZN_INVITE_SECRET_LEN], int delegable,
                                     int confirm, uint64_t expires_at)
{
	fzn_wipe(r, sizeof(*r));
	r->used = 1;
	memcpy(r->secret, secret, FZN_INVITE_SECRET_LEN);
	r->expires_at = expires_at;
	r->delegable = delegable;
	r->confirm = confirm;
	return r;
}

fzn_invite_open_t *fzn_invites_add(fzn_invites_t *t, const uint8_t secret[FZN_INVITE_SECRET_LEN],
                                   int delegable, int confirm, uint64_t now, uint64_t expires_at)
{
	size_t i;

	if (!t || !secret)
		return NULL;
	for (i = 0; i < t->cap; i++) {
		fzn_invite_open_t *r = &t->rows[i];

		/* A CLAIMED ROW lives to answer its device again, and an ended one
		 * to say so (sec 2189); each gives way once its life has passed. */
		if (r->used && r->expires_at > now)
			continue;
		return row_filled(r, secret, delegable, confirm, expires_at);
	}
	{
		size_t cap = t->cap ? t->cap * 2u : 16u;
		fzn_invite_open_t *more = calloc(cap, sizeof(*more));

		if (!more)
			return NULL;
		if (t->cap) {
			memcpy(more, t->rows, t->cap * sizeof(*more));
			fzn_wipe(t->rows, t->cap * sizeof(*more));
		}
		free(t->rows);
		t->rows = more;
		i = t->cap;
		t->cap = cap;
		return row_filled(&t->rows[i], secret, delegable, confirm, expires_at);
	}
}

fzn_invite_open_t *fzn_invites_find(fzn_invites_t *t, const uint8_t secret[FZN_INVITE_SECRET_LEN],
                                    const uint8_t device[FZN_PUBKEY_LEN], uint64_t now)
{
	size_t i;

	if (!t || !secret || !device)
		return NULL;
	for (i = 0; i < t->cap; i++) {
		fzn_invite_open_t *r = &t->rows[i];

		if (!r->used || !fzn_ct_memeq(r->secret, secret, FZN_INVITE_SECRET_LEN))
			continue;
		if (r->claimed)
			return fzn_ct_memeq(r->device, device, FZN_PUBKEY_LEN) ? r : NULL;
		if (r->ended || r->expires_at <= now
		    || (r->asked && !fzn_ct_memeq(r->device, device, FZN_PUBKEY_LEN)))
			return NULL;
		return r;
	}
	return NULL;
}

fzn_invite_open_t *fzn_invites_named(fzn_invites_t *t, const uint8_t secret[FZN_INVITE_SECRET_LEN],
                                     const char *name, uint64_t now)
{
	size_t i;

	if (!t || !secret || !name || !name[0])
		return NULL;
	for (i = 0; i < t->cap; i++) {
		fzn_invite_open_t *r = &t->rows[i];

		if (!r->used || !fzn_ct_memeq(r->secret, secret, FZN_INVITE_SECRET_LEN))
			continue;
		if (r->ended || r->claimed || r->approved || !r->misnamed || r->expires_at <= now || strcmp(r->machine, name) != 0)
			return NULL;
		r->misnamed = 0;
		r->asked = 0;
		fzn_wipe(r->device, sizeof(r->device));
		return r;
	}
	return NULL;
}

fzn_invite_open_t *fzn_invites_waiting(fzn_invites_t *t, const uint8_t device[FZN_PUBKEY_LEN],
                                       uint64_t now)
{
	size_t i;

	if (!t || !device)
		return NULL;
	for (i = 0; i < t->cap; i++) {
		fzn_invite_open_t *r = &t->rows[i];

		if (r->used && !r->ended && r->asked && !r->claimed && r->expires_at > now
		    && fzn_ct_memeq(r->device, device, FZN_PUBKEY_LEN))
			return r;
	}
	return NULL;
}

void fzn_invite_end(fzn_invite_open_t *r, int turned_away, uint64_t now)
{
	if (!r || !r->used || r->claimed)
		return;
	r->ended = 1;
	r->turned_away = turned_away;
	r->approved = 0;
	r->kept = 0;
	if (r->expires_at > now + FZN_INVITE_ASK_FOR_S)
		r->expires_at = now + FZN_INVITE_ASK_FOR_S;
}

fzn_invite_open_t *fzn_invites_row(fzn_invites_t *t, const uint8_t secret[FZN_INVITE_SECRET_LEN])
{
	size_t i;

	for (i = 0; t && secret && i < t->cap; i++)
		if (t->rows[i].used && fzn_ct_memeq(t->rows[i].secret, secret, FZN_INVITE_SECRET_LEN))
			return &t->rows[i];
	return NULL;
}

static const char WHY_USED[] = "that code was used by another device: ask for a new one";
static const char WHY_NO[] = "the person there said no to this device";
static const char WHY_ENDED[] = "that code was ended there: ask for a new one";
static const char WHY_PAST[] = "that code is past its time: ask for a new one";

int fzn_invite_why_final(const char *why)
{
	return why && (!strcmp(why, WHY_USED) || !strcmp(why, WHY_NO) || !strcmp(why, WHY_ENDED) || !strcmp(why, WHY_PAST));
}

const char *fzn_invite_why_not(const fzn_invite_open_t *r, const uint8_t device[FZN_PUBKEY_LEN], uint64_t now)
{
	const int its = r && device && fzn_ct_memeq(r->device, device, FZN_PUBKEY_LEN);

	if (!r || !device || !r->used)
		return NULL;
	if (r->claimed)
		return its ? NULL : WHY_USED;
	if (r->ended)
		return r->turned_away && its ? WHY_NO : WHY_ENDED;
	if (r->expires_at <= now)
		return WHY_PAST;
	if (r->asked && !its)
		return "another device is waiting by that code: ask for a new one";
	return NULL;
}

size_t fzn_invites_clear(fzn_invites_t *t, uint64_t now)
{
	size_t i, n = 0;

	if (!t)
		return 0;
	for (i = 0; i < t->cap; i++) {
		if (!live(&t->rows[i], now) || t->rows[i].claimed)
			continue;
		n++;
		fzn_invite_end(&t->rows[i], 0, now);
	}
	return n;
}

size_t fzn_invites_live(const fzn_invites_t *t, uint64_t now)
{
	size_t i, n = 0;

	if (!t)
		return 0;
	for (i = 0; i < t->cap; i++)
		if (live(&t->rows[i], now) && !t->rows[i].claimed)
			n++;
	return n;
}
