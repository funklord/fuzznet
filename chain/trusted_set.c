/* See trusted_set.h. */

#include "trusted_set.h"
#include "../wire/bytes.h"
#include "../wire/generated/trusted_set_record.h"
#include "../wire/generated/trusted_set_record_build.h"

#include <string.h>

#define LIST_MAX 255u
#define FIXED_LEN 39u /* every byte but the three lists' */

_Static_assert(sizeof(fzn_trusted_gone_t) == FZN_PUBKEY_LEN + FZN_TRUSTED_SET_ID_LEN, "a member gone is written as it lies");

const char *fzn_trusted_set_err_str(fzn_trusted_set_err_t err)
{
	switch (err) {
	case FZN_TRUSTED_SET_OK:
		return "ok";
	case FZN_TRUSTED_SET_ERR_MALFORMED:
		return "malformed";
	case FZN_TRUSTED_SET_ERR_SHAPE:
		return "not a trusted set's record";
	case FZN_TRUSTED_SET_ERR_SIGNATURE:
		return "a signature in the record is not the key's beside it";
	case FZN_TRUSTED_SET_ERR_ROOM:
		return "no room for the record";
	case FZN_TRUSTED_SET_ERR_CRYPTO:
		return "the signer or the hash would not run";
	}
	return "unknown";
}

size_t fzn_trusted_set_len(size_t members, size_t gone, size_t signatures)
{
	return FIXED_LEN + members * FZN_PUBKEY_LEN + gone * sizeof(fzn_trusted_gone_t) + signatures * FZN_TRUSTED_SIGNATURE_LEN;
}

size_t fzn_trusted_set_len_with(size_t members, size_t gone, size_t fallbacks, size_t signatures)
{
	return fzn_trusted_set_len(members, gone, signatures) + (fallbacks ? 1u + fallbacks * FZN_PUBKEY_LEN : 0u);
}

/* ---- writing --------------------------------------------------------------- */

/* IN ORDER by the key each element of `size` opens with. 0 for one key twice. */
static int put_in_order(uint8_t *list, size_t n, size_t size)
{
	uint8_t held[sizeof(fzn_trusted_gone_t)];
	size_t i, j;

	for (i = 1; i < n; i++) {
		memcpy(held, list + i * size, size);
		for (j = i; j > 0 && memcmp(list + (j - 1u) * size, held, FZN_PUBKEY_LEN) > 0; j--)
			memcpy(list + j * size, list + (j - 1u) * size, size);
		memcpy(list + j * size, held, size);
	}
	for (i = 1; i < n; i++)
		if (memcmp(list + (i - 1u) * size, list + i * size, FZN_PUBKEY_LEN) == 0)
			return 0;
	return 1;
}

fzn_trusted_set_err_t fzn_trusted_set_write(const fzn_trusted_set_draft_t *draft, uint8_t *out, size_t cap, size_t *len)
{
	uint32_t wrote = 0;
	size_t need;

	if (!draft || !out || !len || !draft->members || draft->member_count == 0u || draft->member_count > LIST_MAX
	    || (draft->founding && draft->halt)
	    || draft->gone_count > LIST_MAX || (draft->gone_count && !draft->gone) || draft->k == 0u
	    || draft->k > draft->member_count)
		return FZN_TRUSTED_SET_ERR_MALFORMED;
	if (!put_in_order(draft->members[0], draft->member_count, FZN_PUBKEY_LEN)
	    || !put_in_order((uint8_t *)draft->gone, draft->gone_count, sizeof(fzn_trusted_gone_t))
	    || draft->fallback_count > draft->member_count || (draft->fallback_count && !draft->fallbacks)
	    || (draft->fallback_count && !put_in_order(draft->fallbacks[0], draft->fallback_count, FZN_PUBKEY_LEN)))
		return FZN_TRUSTED_SET_ERR_MALFORMED;
	/* EACH FALLBACK A MEMBER. */
	{
		size_t i, j;

		for (i = 0; i < draft->fallback_count; i++) {
			for (j = 0; j < draft->member_count && memcmp(draft->members[j], draft->fallbacks[i], FZN_PUBKEY_LEN) != 0; j++)
				;
			if (j == draft->member_count)
				return FZN_TRUSTED_SET_ERR_MALFORMED;
		}
	}
	need = fzn_trusted_set_len_with(draft->member_count, draft->gone_count, draft->fallback_count, 0u);
	if (cap < need)
		return FZN_TRUSTED_SET_ERR_ROOM;
	/* THE SECOND VERSION only where there is a fallback, sec 1939. */
	if (draft->fallback_count) {
		if (fzn_trusted_set_record_fzn_trusted_set2_build(
		            out, (uint32_t)need, 2u,
		            draft->founding ? (uint8_t)FZN_OBJECT_TRUSTED_FOUNDING
		            : draft->halt   ? (uint8_t)FZN_OBJECT_TRUSTED_HALT
		                            : (uint8_t)FZN_OBJECT_TRUSTED_CHANGE,
		            draft->follows, draft->round, draft->k, draft->members[0], (uint32_t)(draft->member_count * FZN_PUBKEY_LEN),
		            (const uint8_t *)draft->gone, (uint32_t)(draft->gone_count * sizeof(fzn_trusted_gone_t)), draft->fallbacks[0],
		            (uint32_t)(draft->fallback_count * FZN_PUBKEY_LEN), NULL, 0u, &wrote)
		            != SITU_OK
		    || wrote != need)
			return FZN_TRUSTED_SET_ERR_MALFORMED;
		*len = need;
		return FZN_TRUSTED_SET_OK;
	}
	if (fzn_trusted_set_record_fzn_trusted_set_build(
	            out, (uint32_t)need, (uint8_t)FZN_SIGNED_VERSION,
	            draft->founding ? (uint8_t)FZN_OBJECT_TRUSTED_FOUNDING
	            : draft->halt   ? (uint8_t)FZN_OBJECT_TRUSTED_HALT
	                            : (uint8_t)FZN_OBJECT_TRUSTED_CHANGE,
	            draft->follows,
	            draft->round, draft->k, draft->members[0], (uint32_t)(draft->member_count * FZN_PUBKEY_LEN), (const uint8_t *)draft->gone,
	            (uint32_t)(draft->gone_count * sizeof(fzn_trusted_gone_t)), NULL, 0u, &wrote)
	            != SITU_OK
	    || wrote != need)
		return FZN_TRUSTED_SET_ERR_MALFORMED;
	*len = need;
	return FZN_TRUSTED_SET_OK;
}

/* ---- reading --------------------------------------------------------------- */

/* THE PARTS of a record, its signatures not looked at; `*covered` the bytes they and
 * the id are over. */
static fzn_trusted_set_err_t parts(const uint8_t *bytes, size_t len, fzn_trusted_set_record_t *out, size_t *covered)
{
	situ_msg_t m;
	situ_view_t v;

	if (len > fzn_trusted_set_len_with(LIST_MAX, LIST_MAX, LIST_MAX, LIST_MAX) || len < 1u)
		return FZN_TRUSTED_SET_ERR_SHAPE;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);
	/* THE SECOND VERSION, with fallbacks, sec 1939. */
	if (bytes[0] == 2u) {
		if (fzn_trusted_set_record_fzn_trusted_set2_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
		    || fzn_trusted_set_record_fzn_trusted_set2_validate(v) != SITU_OK)
			return FZN_TRUSTED_SET_ERR_SHAPE;
		memset(out, 0, sizeof(*out));
		out->founding = fzn_trusted_set_record_fzn_trusted_set2_object_get(v) == (uint8_t)FZN_OBJECT_TRUSTED_FOUNDING;
		out->halt = fzn_trusted_set_record_fzn_trusted_set2_object_get(v) == (uint8_t)FZN_OBJECT_TRUSTED_HALT;
		out->round = fzn_trusted_set_record_fzn_trusted_set2_round_get(v);
		out->k = fzn_trusted_set_record_fzn_trusted_set2_k_get(v);
		out->follows = fzn_trusted_set_record_fzn_trusted_set2_follows_ptr(v);
		out->member_count = fzn_trusted_set_record_fzn_trusted_set2_member_count_get(v);
		out->members = fzn_trusted_set_record_fzn_trusted_set2_member_count_ptr(v) + 1;
		out->gone_count = fzn_trusted_set_record_fzn_trusted_set2_gone_count_get(v);
		out->gone = bytes + fzn_trusted_set_record_fzn_trusted_set2_gone_offset(v);
		out->fallback_count = fzn_trusted_set_record_fzn_trusted_set2_fallback_count_get(v);
		out->fallbacks = fzn_trusted_set_record_fzn_trusted_set2_fallback_count_ptr(v) + 1;
		out->signature_count = fzn_trusted_set_record_fzn_trusted_set2_signature_count_get(v);
		*covered = fzn_trusted_set_record_fzn_trusted_set2_signature_count_offset(v);
		out->signatures = bytes + *covered + 1u;
		out->body_len = *covered + 1u;
		out->aged = 1;
		{
			size_t i;

			for (i = 0; i < out->fallback_count; i++)
				if (!fzn_trusted_set_member(out, out->fallbacks + i * FZN_PUBKEY_LEN))
					return FZN_TRUSTED_SET_ERR_SHAPE;
		}
		if (out->k > out->member_count
		    || len != fzn_trusted_set_len_with(out->member_count, out->gone_count, out->fallback_count, out->signature_count))
			return FZN_TRUSTED_SET_ERR_SHAPE;
		return FZN_TRUSTED_SET_OK;
	}
	if (fzn_trusted_set_record_fzn_trusted_set_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_trusted_set_record_fzn_trusted_set_validate(v) != SITU_OK)
		return FZN_TRUSTED_SET_ERR_SHAPE;
	memset(out, 0, sizeof(*out));
	out->founding = fzn_trusted_set_record_fzn_trusted_set_object_get(v) == (uint8_t)FZN_OBJECT_TRUSTED_FOUNDING;
	out->halt = fzn_trusted_set_record_fzn_trusted_set_object_get(v) == (uint8_t)FZN_OBJECT_TRUSTED_HALT;
	out->round = fzn_trusted_set_record_fzn_trusted_set_round_get(v);
	out->k = fzn_trusted_set_record_fzn_trusted_set_k_get(v);
	out->follows = fzn_trusted_set_record_fzn_trusted_set_follows_ptr(v);
	out->member_count = fzn_trusted_set_record_fzn_trusted_set_member_count_get(v);
	out->members = fzn_trusted_set_record_fzn_trusted_set_member_count_ptr(v) + 1;
	out->gone_count = fzn_trusted_set_record_fzn_trusted_set_gone_count_get(v);
	out->gone = bytes + fzn_trusted_set_record_fzn_trusted_set_gone_offset(v);
	out->signature_count = fzn_trusted_set_record_fzn_trusted_set_signature_count_get(v);
	*covered = fzn_trusted_set_record_fzn_trusted_set_signature_count_offset(v);
	out->signatures = bytes + *covered + 1u;
	out->body_len = *covered + 1u;
	out->aged = 1;
	if (out->k > out->member_count || len != fzn_trusted_set_len(out->member_count, out->gone_count, out->signature_count))
		return FZN_TRUSTED_SET_ERR_SHAPE;
	return FZN_TRUSTED_SET_OK;
}

fzn_trusted_set_err_t fzn_trusted_set_read(const uint8_t *bytes, size_t len, fzn_trusted_set_record_t *out)
{
	size_t covered = 0;

	return bytes && out ? parts(bytes, len, out, &covered) : FZN_TRUSTED_SET_ERR_MALFORMED;
}

fzn_trusted_set_err_t fzn_trusted_set_open(const uint8_t *bytes, size_t len, const fzn_sign_ops_t *sign,
                                           const fzn_hash_ops_t *hash, fzn_trusted_set_record_t *out)
{
	fzn_trusted_set_err_t err;
	size_t covered = 0, i;

	if (!bytes || !sign || !sign->verify || !hash || !hash->hash || !out)
		return FZN_TRUSTED_SET_ERR_MALFORMED;
	err = parts(bytes, len, out, &covered);
	if (err != FZN_TRUSTED_SET_OK)
		return err;
	for (i = 0; i < out->signature_count; i++) {
		const uint8_t *const s = out->signatures + i * FZN_TRUSTED_SIGNATURE_LEN;

		if (!sign->verify(sign->ctx, s, bytes, covered, s + FZN_PUBKEY_LEN))
			return FZN_TRUSTED_SET_ERR_SIGNATURE;
	}
	return hash->hash(hash->ctx, out->id, sizeof(out->id), bytes, covered) ? FZN_TRUSTED_SET_OK : FZN_TRUSTED_SET_ERR_CRYPTO;
}

/* ---- signing --------------------------------------------------------------- */

/* PUT ONE IN, in its place by its key. The count is the byte before the list. */
static fzn_trusted_set_err_t put_signature(uint8_t *record, size_t cap, size_t *len, size_t covered, const uint8_t *key,
                                           const uint8_t *signature)
{
	uint8_t *const list = record + covered + 1u;
	const size_t n = record[covered];
	size_t at = 0;

	while (at < n && memcmp(list + at * FZN_TRUSTED_SIGNATURE_LEN, key, FZN_PUBKEY_LEN) < 0)
		at++;
	if (at < n && memcmp(list + at * FZN_TRUSTED_SIGNATURE_LEN, key, FZN_PUBKEY_LEN) == 0)
		return FZN_TRUSTED_SET_OK;
	if (n == LIST_MAX || cap < *len || cap - *len < FZN_TRUSTED_SIGNATURE_LEN)
		return FZN_TRUSTED_SET_ERR_ROOM;
	memmove(list + (at + 1u) * FZN_TRUSTED_SIGNATURE_LEN, list + at * FZN_TRUSTED_SIGNATURE_LEN,
	        (n - at) * FZN_TRUSTED_SIGNATURE_LEN);
	memcpy(list + at * FZN_TRUSTED_SIGNATURE_LEN, key, FZN_PUBKEY_LEN);
	memcpy(list + at * FZN_TRUSTED_SIGNATURE_LEN + FZN_PUBKEY_LEN, signature, FZN_SIG_LEN);
	record[covered] = (uint8_t)(n + 1u);
	*len += FZN_TRUSTED_SIGNATURE_LEN;
	return FZN_TRUSTED_SET_OK;
}

fzn_trusted_set_err_t fzn_trusted_set_sign(uint8_t *record, size_t cap, size_t *len, const uint8_t key[FZN_PUBKEY_LEN],
                                           const fzn_sign_ops_t *sign)
{
	fzn_trusted_set_record_t r;
	uint8_t signature[FZN_SIG_LEN];
	fzn_trusted_set_err_t err;
	size_t covered = 0;

	if (!record || !len || !key || !sign || !sign->sign)
		return FZN_TRUSTED_SET_ERR_MALFORMED;
	err = parts(record, *len, &r, &covered);
	if (err != FZN_TRUSTED_SET_OK)
		return err;
	if (!sign->sign(sign->ctx, signature, record, covered))
		return FZN_TRUSTED_SET_ERR_CRYPTO;
	return put_signature(record, cap, len, covered, key, signature);
}

fzn_trusted_set_err_t fzn_trusted_set_gather(uint8_t *record, size_t cap, size_t *len, const uint8_t *other, size_t other_len)
{
	fzn_trusted_set_record_t r, o;
	fzn_trusted_set_err_t err;
	size_t covered = 0, theirs = 0, i;

	if (!record || !len || !other)
		return FZN_TRUSTED_SET_ERR_MALFORMED;
	err = parts(record, *len, &r, &covered);
	if (err == FZN_TRUSTED_SET_OK)
		err = parts(other, other_len, &o, &theirs);
	if (err != FZN_TRUSTED_SET_OK)
		return err;
	if (covered != theirs || memcmp(record, other, covered) != 0)
		return FZN_TRUSTED_SET_ERR_MALFORMED;
	for (i = 0; i < o.signature_count && err == FZN_TRUSTED_SET_OK; i++)
		err = put_signature(record, cap, len, covered, o.signatures + i * FZN_TRUSTED_SIGNATURE_LEN,
		                    o.signatures + i * FZN_TRUSTED_SIGNATURE_LEN + FZN_PUBKEY_LEN);
	return err;
}

uint8_t fzn_trusted_set_k_offered(uint8_t k, size_t members)
{
	const size_t most = members > 2u ? members - 1u : members ? 1u : 0u;

	if (k == 0u && members)
		return 1u;
	return k < most ? k : (uint8_t)most;
}

/* ---- judging --------------------------------------------------------------- */

int fzn_trusted_set_member(const fzn_trusted_set_record_t *record, const uint8_t key[FZN_PUBKEY_LEN])
{
	size_t i;

	for (i = 0; record && key && i < record->member_count; i++)
		if (memcmp(record->members + i * FZN_PUBKEY_LEN, key, FZN_PUBKEY_LEN) == 0)
			return 1;
	return 0;
}

int fzn_trusted_set_fallback(const fzn_trusted_set_record_t *record, const uint8_t key[FZN_PUBKEY_LEN])
{
	size_t i;

	for (i = 0; record && key && i < record->fallback_count; i++)
		if (memcmp(record->fallbacks + i * FZN_PUBKEY_LEN, key, FZN_PUBKEY_LEN) == 0)
			return 1;
	return 0;
}

/* ---- the members of a set as bits, sec 2220 ------------------------------------ */

/* ONE BIT A MEMBER of the set being followed, at the most 255 of them. What follows a set is
 * judged by who of ITS members signed it and whom of them it keeps, and one who signs a
 * thousand records is to cost a thousand of these, not a thousand times a thousand. */
#define KEY_WORDS 4u
struct keys {
	uint64_t w[KEY_WORDS];
};

static void add_key(struct keys *k, size_t at)
{
	k->w[at / 64u] |= (uint64_t)1 << (at % 64u);
}

static int all_in(const struct keys *a, const struct keys *b)
{
	size_t i;

	for (i = 0; i < KEY_WORDS; i++)
		if (a->w[i] & ~b->w[i])
			return 0;
	return 1;
}

static int same_keys(const struct keys *a, const struct keys *b)
{
	return all_in(a, b) && all_in(b, a);
}

static size_t how_many(const struct keys *k)
{
	size_t i, n = 0;
	uint64_t w;

	for (i = 0; i < KEY_WORDS; i++)
		for (w = k->w[i]; w; w &= w - 1u)
			n++;
	return n;
}

/* `now`'s members among `n` keys of `each` bytes at `list`. */
static struct keys keys_of(const fzn_trusted_set_record_t *now, const uint8_t *list, size_t n, size_t each)
{
	struct keys out = { { 0 } };
	size_t i, j;

	for (i = 0; i < n; i++)
		for (j = 0; j < now->member_count && j < KEY_WORDS * 64u; j++)
			if (memcmp(now->members + j * FZN_PUBKEY_LEN, list + i * each, FZN_PUBKEY_LEN) == 0) {
				add_key(&out, j);
				break;
			}
	return out;
}

static struct keys signers_of(const fzn_trusted_set_record_t *c, const fzn_trusted_set_record_t *now)
{
	return keys_of(now, c->signatures, c->signature_count, FZN_TRUSTED_SIGNATURE_LEN);
}

static struct keys kept_by(const fzn_trusted_set_record_t *c, const fzn_trusted_set_record_t *now)
{
	return keys_of(now, c->members, c->member_count, FZN_PUBKEY_LEN);
}

static int follows_by_id(const fzn_trusted_set_record_t *c, const fzn_trusted_set_record_t *now)
{
	return !c->founding && memcmp(c->follows, now->id, sizeof(now->id)) == 0;
}

/* ---- what may follow a set ------------------------------------------------------- */

/* HOW `may` JUDGES, sec 1931: as ever; under a halt on `now`, lifts alone; with one further on,
 * what a lift wants and no less, or failing any, what leads to it. */
enum { AS_EVER, LIFTS_ONLY, STRONG_ONLY, TOWARD_ONLY };

/* WHAT IS ASKED OF EACH RECORD that follows `now`, worked out once for all of them. */
struct after {
	const fzn_trusted_set_record_t *records, *now;
	size_t count;
	struct keys fallbacks;
	int answered;       /* one who is no fallback signed something that follows it, sec 1939 */
	int mode;
	struct keys pressed; /* who signed a halt on it */
	const fzn_trusted_set_record_t *toward; /* what leads to a halt further on, where one alone does */
};

/* SIGNED, of `now`'s members, by fallbacks alone: slow (sec 1939). */
static int slow(const struct after *f, const struct keys *signers)
{
	return f->now->fallback_count && how_many(signers) && all_in(signers, &f->fallbacks);
}

static struct after after_set(const fzn_trusted_set_record_t *records, size_t count, const fzn_trusted_set_record_t *now)
{
	struct after f;
	size_t i;

	memset(&f, 0, sizeof(f));
	f.records = records;
	f.count = count;
	f.now = now;
	if (!now->fallback_count)
		return f;
	f.fallbacks = keys_of(now, now->fallbacks, now->fallback_count, FZN_PUBKEY_LEN);
	for (i = 0; i < count && !f.answered; i++)
		if (follows_by_id(&records[i], now)) {
			const struct keys by = signers_of(&records[i], now);

			f.answered = how_many(&by) && !slow(&f, &by);
		}
	return f;
}

/* ONE THAT MAY FOLLOW `now`, with `least` signatures at the least: `by` who signed it. What
 * fallbacks alone signed is held back while it is a halt, or not a week old here, or answered. */
static int follows(const struct after *f, const fzn_trusted_set_record_t *c, size_t least, struct keys *by)
{
	if (!follows_by_id(c, f->now))
		return 0;
	*by = signers_of(c, f->now);
	return how_many(by) >= least && !(slow(f, by) && (c->halt || !c->aged || f->answered));
}

/* THE SET AS IT IS: `c` has `now`'s members and k. */
static int same_set(const fzn_trusted_set_record_t *c, const fzn_trusted_set_record_t *now)
{
	size_t i;

	if (c->member_count != now->member_count || c->k != now->k)
		return 0;
	for (i = 0; i < now->member_count; i++)
		if (!fzn_trusted_set_member(c, now->members + i * FZN_PUBKEY_LEN))
			return 0;
	return 1;
}

static int a_halt(const struct after *f, const fzn_trusted_set_record_t *c, struct keys *by)
{
	return c->halt && follows(f, c, f->now->k, by) && same_set(c, f->now);
}

const fzn_trusted_set_record_t *fzn_trusted_set_halted(const fzn_trusted_set_record_t *records, size_t count,
                                                       const fzn_trusted_set_record_t *now)
{
	struct after f;
	struct keys by;
	size_t i;

	if (!records || !now)
		return NULL;
	/* NO HALT IS SLOW, so who answered whom is not asked. */
	memset(&f, 0, sizeof(f));
	f.now = now;
	if (now->fallback_count)
		f.fallbacks = keys_of(now, now->fallbacks, now->fallback_count, FZN_PUBKEY_LEN);
	for (i = 0; i < count; i++)
		if (records[i].halt && a_halt(&f, &records[i], &by))
			return &records[i];
	return NULL;
}

/* THE RECORD OF THE LINE TO `n` that follows `now`: `n` itself, one before it, or NULL. */
static const fzn_trusted_set_record_t *first_after(const fzn_trusted_set_record_t *records, size_t count,
                                                   const fzn_trusted_set_record_t *now, const fzn_trusted_set_record_t *n)
{
	const fzn_trusted_set_record_t *before;
	size_t steps;

	for (steps = 0; n && steps <= count; steps++, n = before) {
		before = fzn_trusted_set_before(records, count, n);
		if (before == now)
			return n;
	}
	return NULL;
}

/* WHAT IS ASKED UNDER A HALT, on `now` or further on, sec 1931: `f->mode`, and what that wants.
 * How many records after `now` lead to one further on into `*toward`, two standing for more. */
static void halts_after(struct after *f, size_t *toward)
{
	size_t i;

	*toward = 0;
	for (i = 0; i < f->count; i++) {
		const fzn_trusted_set_record_t *const h = &f->records[i], *p, *c;
		struct after on;
		struct keys by;

		if (!h->halt)
			continue;
		if (a_halt(f, h, &by)) {
			size_t j;

			f->mode = LIFTS_ONLY;
			for (j = 0; j < KEY_WORDS; j++)
				f->pressed.w[j] |= by.w[j];
			continue;
		}
		p = fzn_trusted_set_before(f->records, f->count, h);
		if (!p || p == f->now || !(c = first_after(f->records, f->count, f->now, p)))
			continue;
		memset(&on, 0, sizeof(on));
		on.now = p;
		if (p->fallback_count)
			on.fallbacks = keys_of(p, p->fallbacks, p->fallback_count, FZN_PUBKEY_LEN);
		if (!a_halt(&on, h, &by))
			continue;
		if (f->mode == AS_EVER)
			f->mode = STRONG_ONLY;
		if (c->halt || !follows(f, c, f->now->k, &by) || c == f->toward)
			continue;
		(*toward)++;
		f->toward = c;
	}
}

/* ONE THAT MAY GO after `now`, signed `by`: never a halt. */
static int may(const struct after *f, const fzn_trusted_set_record_t *c, size_t least, struct keys *by)
{
	const size_t strong = f->now->k > 2u ? f->now->k : 2u;

	if (c->halt || !follows(f, c, least, by))
		return 0;
	switch (f->mode) {
	case LIFTS_ONLY:
		/* BY MORE THAN ONE DEVICE CAN GIVE, or by every member who signed a halt, with the set
		 * as it was. */
		return how_many(by) >= strong || (same_set(c, f->now) && all_in(&f->pressed, by));
	case STRONG_ONLY:
		return how_many(by) >= strong;
	case TOWARD_ONLY:
		return c == f->toward;
	default:
		return 1;
	}
}

/* THOSE THAT MAY GO, BY WHO SIGNED THEM: for each hand, or hands together, whom every one of
 * theirs keeps. As many as a table holds; past that each record is held against each. */
#define HANDS_MAX 256u
struct hands {
	struct keys by[HANDS_MAX], all_keep[HANDS_MAX];
	size_t n;
	int over;
};

static void gather_hands(const struct after *f, size_t least, struct hands *h)
{
	size_t i, j, w;

	h->n = 0;
	h->over = 0;
	for (i = 0; i < f->count; i++) {
		struct keys by, keeps;

		if (!may(f, &f->records[i], least, &by))
			continue;
		keeps = kept_by(&f->records[i], f->now);
		for (j = 0; j < h->n && !same_keys(&h->by[j], &by); j++)
			;
		if (j == HANDS_MAX) {
			h->over = 1;
			return;
		}
		if (j == h->n) {
			h->by[h->n] = by;
			h->all_keep[h->n++] = keeps;
		}
		for (w = 0; w < KEY_WORDS; w++)
			h->all_keep[j].w[w] &= keeps.w[w];
	}
}

/* WHETHER ONE SIGNED `by` THAT KEEPS `keeps` GIVES WAY to one signed by as many: that leaves
 * out a signer of its, and it none of that one's. */
static int gives_way(const struct after *f, size_t least, const struct hands *h, const struct keys *by, const struct keys *keeps)
{
	size_t i;

	for (i = 0; !h->over && i < h->n; i++)
		if (!all_in(by, &h->all_keep[i]) && all_in(&h->by[i], keeps))
			return 1;
	for (i = 0; h->over && i < f->count; i++) {
		struct keys other, others;

		if (!may(f, &f->records[i], least, &other) || !all_in(&other, keeps))
			continue;
		others = kept_by(&f->records[i], f->now);
		if (!all_in(by, &others))
			return 1;
	}
	return 0;
}

/* WHETHER ANY TWO that may follow `now` are at odds -- one leaves out a signer of the other --
 * those that give way left aside where `h`; none standing at all is a ring, and as bad.
 * By counting who signed how many, and not by twos. */
static int any_at_odds(const struct after *f, size_t least, const struct hands *h)
{
	size_t signed_n[KEY_WORDS * 64u] = { 0 };
	size_t i, k, n = 0;
	int pass;

	for (pass = 0; pass < 2; pass++)
		for (i = 0; i < f->count; i++) {
			struct keys by, keeps;

			if (!may(f, &f->records[i], least, &by))
				continue;
			keeps = kept_by(&f->records[i], f->now);
			if (h && gives_way(f, least, h, &by, &keeps))
				continue;
			n++;
			for (k = 0; k < f->now->member_count && k < KEY_WORDS * 64u; k++) {
				const size_t its = (size_t)(by.w[k / 64u] >> (k % 64u) & 1u);

				if (!pass)
					signed_n[k] += its;
				else if (!(keeps.w[k / 64u] >> (k % 64u) & 1u) && signed_n[k] > its)
					return 1;
			}
		}
	return n == 0u && h;
}

static const fzn_trusted_set_record_t *next_of(const fzn_trusted_set_record_t *records, size_t count,
                                               const fzn_trusted_set_record_t *now, int *in_doubt)
{
	struct after f = after_set(records, count, now);
	const fzn_trusted_set_record_t *best = NULL;
	struct hands hands;
	size_t i, least = now->k, toward = 0;
	struct keys by, keeps;
	int odds, any = 0;

	/* WHAT HAS STOOD HERE FOR GOOD GOES, whatever came later -- an answer to what a fallback
	 * alone signed too, sec 2220: that had its week, and its month after. */
	for (i = 0; i < count; i++)
		if (records[i].settled && !records[i].halt && follows_by_id(&records[i], now)) {
			by = signers_of(&records[i], now);
			if (how_many(&by) >= least)
				return &records[i];
		}
	/* HALTED, and nothing lifts it: silence. A HALT FURTHER ON freezes the line to it: off it
	 * only what a lift wants goes, and two lines each to a halt are silence. */
	halts_after(&f, &toward);
	for (i = 0; f.mode != AS_EVER && !any && i < count; i++)
		any = may(&f, &records[i], least, &by);
	if (f.mode == LIFTS_ONLY && !any) {
		*in_doubt = 1;
		return NULL;
	}
	if (f.mode == STRONG_ONLY && !any) {
		f.mode = TOWARD_ONLY;
		if (toward > 1u) {
			*in_doubt = 1;
			return NULL;
		}
	}
	odds = any_at_odds(&f, least, NULL);
	if (odds) {
		for (i = 0; i < count; i++)
			if (may(&f, &records[i], least, &by))
				least = how_many(&by);
		gather_hands(&f, least, &hands);
		if (any_at_odds(&f, least, &hands)) {
			*in_doubt = 1;
			return NULL;
		}
	}
	for (i = 0; i < count; i++) {
		const fzn_trusted_set_record_t *const c = &records[i];

		if (!may(&f, c, least, &by))
			continue;
		keeps = kept_by(c, now);
		if (!(odds && gives_way(&f, least, &hands, &by, &keeps))
		    && (!best || c->round > best->round
		        || (c->round == best->round && memcmp(c->id, best->id, sizeof(c->id)) < 0)))
			best = c;
	}
	return best;
}

const fzn_trusted_set_record_t *fzn_trusted_set_judge(const fzn_trusted_set_record_t *records, size_t count,
                                                      const uint8_t founding[FZN_TRUSTED_SET_ID_LEN], int *in_doubt)
{
	const fzn_trusted_set_record_t *now = NULL, *next;
	struct keys by;
	size_t i, steps;

	if (!records || !founding || !in_doubt)
		return NULL;
	*in_doubt = 0;
	for (i = 0; i < count && !now; i++)
		if (records[i].founding && memcmp(records[i].id, founding, sizeof(records[i].id)) == 0)
			now = &records[i];
	if (!now)
		return NULL;
	by = signers_of(now, now);
	if (how_many(&by) < now->k)
		return NULL;
	/* EACH IS FOLLOWED ONCE AT THE MOST: an id holds the one before it, so there is no
	 * way round, and `steps` is there for a hash that is not one. */
	for (steps = 0; steps < count; steps++) {
		next = next_of(records, count, now, in_doubt);
		if (!next)
			break;
		now = next;
	}
	return now;
}

int fzn_trusted_set_suspended(const fzn_trusted_set_record_t *records, size_t count, const fzn_trusted_set_record_t *now,
                              const uint8_t key[FZN_PUBKEY_LEN], const fzn_trusted_set_record_t **out)
{
	struct after f;
	struct keys by;
	size_t i, most = 0;

	if (!records || !now || !key || !out || !fzn_trusted_set_member(now, key))
		return 0;
	/* A HALT LEAVES EVERYBODY WITHOUT A SAY, each act kept to its cut in the halt. */
	if ((*out = fzn_trusted_set_halted(records, count, now)) != NULL)
		return 1;
	f = after_set(records, count, now);
	for (i = 0; i < count; i++)
		if (!records[i].halt && follows(&f, &records[i], now->k, &by) && how_many(&by) > most)
			most = how_many(&by);
	for (i = 0; most && i < count; i++)
		if (!records[i].halt && follows(&f, &records[i], most, &by) && !fzn_trusted_set_member(&records[i], key)) {
			*out = &records[i];
			return 1;
		}
	return 0;
}

const uint8_t *fzn_trusted_set_cut(const fzn_trusted_set_record_t *record, const uint8_t key[FZN_PUBKEY_LEN])
{
	size_t i;

	for (i = 0; record && key && i < record->gone_count; i++)
		if (memcmp(record->gone + i * sizeof(fzn_trusted_gone_t), key, FZN_PUBKEY_LEN) == 0)
			return record->gone + i * sizeof(fzn_trusted_gone_t) + FZN_PUBKEY_LEN;
	return NULL;
}

const fzn_trusted_set_record_t *fzn_trusted_set_before(const fzn_trusted_set_record_t *records, size_t count,
                                                       const fzn_trusted_set_record_t *record)
{
	size_t i;

	if (!records || !record || record->founding)
		return NULL;
	/* WHERE IT WAS FOUND BEFORE, if it is there still. */
	if (record->after && record->after <= count && memcmp(records[record->after - 1u].id, record->follows, sizeof(record->id)) == 0)
		return &records[record->after - 1u];
	for (i = 0; i < count; i++)
		if (memcmp(records[i].id, record->follows, sizeof(records[i].id)) == 0)
			return &records[i];
	return NULL;
}
