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

/* WHETHER `c` IS SIGNED, of `now`'s members, by fallbacks alone: slow (sec 1939). */
static int by_fallbacks_alone(const fzn_trusted_set_record_t *c, const fzn_trusted_set_record_t *now)
{
	size_t i, n = 0;

	for (i = 0; i < c->signature_count; i++) {
		const uint8_t *const key = c->signatures + i * FZN_TRUSTED_SIGNATURE_LEN;

		if (!fzn_trusted_set_member(now, key))
			continue;
		if (!fzn_trusted_set_fallback(now, key))
			return 0;
		n++;
	}
	return n > 0u;
}

/* HOW MANY of `now`'s members signed `c`. */
static size_t signed_by(const fzn_trusted_set_record_t *c, const fzn_trusted_set_record_t *now)
{
	size_t i, n = 0;

	for (i = 0; i < c->signature_count; i++)
		n += (size_t)fzn_trusted_set_member(now, c->signatures + i * FZN_TRUSTED_SIGNATURE_LEN);
	return n;
}

/* WHETHER `a` leaves out a member of `now` who signed `b`. */
static int leaves_out(const fzn_trusted_set_record_t *a, const fzn_trusted_set_record_t *b, const fzn_trusted_set_record_t *now)
{
	size_t i;

	for (i = 0; i < b->signature_count; i++) {
		const uint8_t *const key = b->signatures + i * FZN_TRUSTED_SIGNATURE_LEN;

		if (fzn_trusted_set_member(now, key) && !fzn_trusted_set_member(a, key))
			return 1;
	}
	return 0;
}

static int follows_by_id(const fzn_trusted_set_record_t *c, const fzn_trusted_set_record_t *now)
{
	return !c->founding && memcmp(c->follows, now->id, sizeof(now->id)) == 0;
}

/* SLOW AND NOT YET, sec 1939: signed by fallbacks alone, and a halt, or not a week old here, or
 * answered -- another following `now` signed by one of its members who is no fallback. */
static int held_back(const fzn_trusted_set_record_t *records, size_t count, const fzn_trusted_set_record_t *now,
                     const fzn_trusted_set_record_t *c)
{
	size_t i;

	if (!now->fallback_count || !by_fallbacks_alone(c, now))
		return 0;
	if (c->halt || !c->aged)
		return 1;
	for (i = 0; i < count; i++)
		if (follows_by_id(&records[i], now) && signed_by(&records[i], now) && !by_fallbacks_alone(&records[i], now))
			return 1;
	return 0;
}

/* ONE THAT MAY FOLLOW `now`, with `least` signatures at the least, and not held back. */
static int follows(const fzn_trusted_set_record_t *records, size_t count, const fzn_trusted_set_record_t *c,
                   const fzn_trusted_set_record_t *now, size_t least)
{
	return follows_by_id(c, now) && signed_by(c, now) >= least && !held_back(records, count, now, c);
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

static int a_halt(const fzn_trusted_set_record_t *records, size_t count, const fzn_trusted_set_record_t *c,
                  const fzn_trusted_set_record_t *now)
{
	return c->halt && follows(records, count, c, now, now->k) && same_set(c, now);
}

const fzn_trusted_set_record_t *fzn_trusted_set_halted(const fzn_trusted_set_record_t *records, size_t count,
                                                       const fzn_trusted_set_record_t *now)
{
	size_t i;

	for (i = 0; records && now && i < count; i++)
		if (a_halt(records, count, &records[i], now))
			return &records[i];
	return NULL;
}

static int signed_it(const fzn_trusted_set_record_t *c, const uint8_t *key)
{
	size_t i;

	for (i = 0; i < c->signature_count; i++)
		if (memcmp(c->signatures + i * FZN_TRUSTED_SIGNATURE_LEN, key, FZN_PUBKEY_LEN) == 0)
			return 1;
	return 0;
}

/* WHETHER `c` LIFTS the halt on `now`: signed by more than one device can give, or by every
 * member who signed a halt, with the set as it was. */
static int lifts(const fzn_trusted_set_record_t *records, size_t count, const fzn_trusted_set_record_t *now,
                 const fzn_trusted_set_record_t *c)
{
	size_t i, j;

	if (signed_by(c, now) >= (now->k > 2u ? now->k : 2u))
		return 1;
	if (!same_set(c, now))
		return 0;
	for (i = 0; i < count; i++)
		for (j = 0; a_halt(records, count, &records[i], now) && j < records[i].signature_count; j++) {
			const uint8_t *const key = records[i].signatures + j * FZN_TRUSTED_SIGNATURE_LEN;

			if (fzn_trusted_set_member(now, key) && !signed_it(c, key))
				return 0;
		}
	return 1;
}

/* WHETHER `x` IS `n`, or one before it. */
static int on_line(const fzn_trusted_set_record_t *records, size_t count, const fzn_trusted_set_record_t *x,
                   const fzn_trusted_set_record_t *n)
{
	size_t steps;

	for (steps = 0; n && steps <= count; steps++, n = fzn_trusted_set_before(records, count, n))
		if (n == x)
			return 1;
	return 0;
}

/* WHETHER A HALT FURTHER ON, after `now` and not on it, has `c` on its line: NULL `c` for any
 * at all. */
static int toward_halt(const fzn_trusted_set_record_t *records, size_t count, const fzn_trusted_set_record_t *now,
                       const fzn_trusted_set_record_t *c)
{
	size_t i;

	for (i = 0; i < count; i++) {
		const fzn_trusted_set_record_t *const p = records[i].halt ? fzn_trusted_set_before(records, count, &records[i]) : NULL;

		if (p && p != now && a_halt(records, count, &records[i], p) && on_line(records, count, now, p) && (!c || on_line(records, count, c, p)))
			return 1;
	}
	return 0;
}

/* HOW `may` JUDGES, sec 1931: as ever; under a halt on `now`, lifts alone; with one further on,
 * what a lift wants and no less, or failing any, what leads to it. */
enum { AS_EVER, LIFTS_ONLY, STRONG_ONLY, TOWARD_ONLY };

/* ONE THAT MAY GO after `now`: never a halt. */
static int may(const fzn_trusted_set_record_t *records, size_t count, const fzn_trusted_set_record_t *now, size_t least, int mode,
               const fzn_trusted_set_record_t *c)
{
	if (c->halt || !follows(records, count, c, now, least))
		return 0;
	switch (mode) {
	case LIFTS_ONLY:
		return lifts(records, count, now, c);
	case STRONG_ONLY:
		return signed_by(c, now) >= (now->k > 2u ? now->k : 2u);
	case TOWARD_ONLY:
		return toward_halt(records, count, now, c);
	default:
		return 1;
	}
}

/* WHETHER `c` GIVES WAY to one signed by as many: it leaves out a signer of `c`, and
 * `c` none of its. */
static int gives_way(const fzn_trusted_set_record_t *records, size_t count, const fzn_trusted_set_record_t *now, size_t least,
                     int halted, const fzn_trusted_set_record_t *c)
{
	size_t i;

	for (i = 0; i < count; i++)
		if (&records[i] != c && may(records, count, now, least, halted, &records[i]) && leaves_out(&records[i], c, now)
		    && !leaves_out(c, &records[i], now))
			return 1;
	return 0;
}

/* WHETHER ANY TWO that may follow `now` are at odds, those that give way left aside
 * where `standing`; none standing at all is a ring, and as bad. */
static int any_at_odds(const fzn_trusted_set_record_t *records, size_t count, const fzn_trusted_set_record_t *now, size_t least,
                       int halted, int standing)
{
	size_t i, j, n = 0;

	for (i = 0; i < count; i++) {
		if (!may(records, count, now, least, halted, &records[i])
		    || (standing && gives_way(records, count, now, least, halted, &records[i])))
			continue;
		n++;
		for (j = i + 1u; j < count; j++)
			if (may(records, count, now, least, halted, &records[j])
			    && !(standing && gives_way(records, count, now, least, halted, &records[j]))
			    && (leaves_out(&records[i], &records[j], now) || leaves_out(&records[j], &records[i], now)))
				return 1;
	}
	return n == 0u && standing;
}

static const fzn_trusted_set_record_t *next_of(const fzn_trusted_set_record_t *records, size_t count,
                                               const fzn_trusted_set_record_t *now, int *in_doubt)
{
	const fzn_trusted_set_record_t *best = NULL;
	size_t i, least = now->k, toward = 0;
	int odds, halted, any = 0;

	/* WHAT HAS STOOD HERE FOR GOOD GOES, whatever came later -- an answer to what a fallback
	 * alone signed too, sec 2220: that had its week, and its month after. */
	for (i = 0; i < count; i++)
		if (records[i].settled && !records[i].halt && follows_by_id(&records[i], now) && signed_by(&records[i], now) >= least)
			return &records[i];
	/* HALTED, and nothing lifts it: silence. A HALT FURTHER ON freezes the line to it: off it
	 * only what a lift wants goes, and two lines each to a halt are silence. */
	halted = fzn_trusted_set_halted(records, count, now) ? LIFTS_ONLY : toward_halt(records, count, now, NULL) ? STRONG_ONLY : AS_EVER;
	for (i = 0; halted != AS_EVER && !any && i < count; i++)
		any = may(records, count, now, least, halted, &records[i]);
	if (halted == LIFTS_ONLY && !any) {
		*in_doubt = 1;
		return NULL;
	}
	if (halted == STRONG_ONLY && !any) {
		halted = TOWARD_ONLY;
		for (i = 0; i < count; i++)
			toward += (size_t)may(records, count, now, least, halted, &records[i]);
		if (toward > 1u) {
			*in_doubt = 1;
			return NULL;
		}
	}
	odds = any_at_odds(records, count, now, least, halted, 0);
	if (odds) {
		for (i = 0; i < count; i++)
			if (may(records, count, now, least, halted, &records[i]))
				least = signed_by(&records[i], now);
		if (any_at_odds(records, count, now, least, halted, 1)) {
			*in_doubt = 1;
			return NULL;
		}
	}
	for (i = 0; i < count; i++) {
		const fzn_trusted_set_record_t *const c = &records[i];

		if (may(records, count, now, least, halted, c) && !(odds && gives_way(records, count, now, least, halted, c))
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
	size_t i, steps;

	if (!records || !founding || !in_doubt)
		return NULL;
	*in_doubt = 0;
	for (i = 0; i < count && !now; i++)
		if (records[i].founding && memcmp(records[i].id, founding, sizeof(records[i].id)) == 0)
			now = &records[i];
	if (!now || signed_by(now, now) < now->k)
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
	size_t i, most = 0;

	if (!records || !now || !key || !out || !fzn_trusted_set_member(now, key))
		return 0;
	/* A HALT LEAVES EVERYBODY WITHOUT A SAY, each act kept to its cut in the halt. */
	if ((*out = fzn_trusted_set_halted(records, count, now)) != NULL)
		return 1;
	for (i = 0; i < count; i++)
		if (!records[i].halt && follows(records, count, &records[i], now, now->k) && signed_by(&records[i], now) > most)
			most = signed_by(&records[i], now);
	for (i = 0; most && i < count; i++)
		if (!records[i].halt && follows(records, count, &records[i], now, most) && !fzn_trusted_set_member(&records[i], key)) {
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
	for (i = 0; i < count; i++)
		if (memcmp(records[i].id, record->follows, sizeof(records[i].id)) == 0)
			return &records[i];
	return NULL;
}
