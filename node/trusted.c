/* See trusted.h. */

#include "trusted.h"

#include <stdlib.h>
#include <string.h>

#include "../chain/root_log.h"
#include "../local/per_thread.h"

/* ---- what is held ----------------------------------------------------------- */

static int room_for_one(fzn_node_trusted_t *t)
{
	const size_t room = t->room ? 2u * t->room : 8u;
	const size_t now = t->now ? (size_t)(t->now - t->records) : 0u;
	fzn_node_trusted_row_t *rows;
	fzn_trusted_set_record_t *records;
	uint8_t **kept;

	if (t->count < t->room)
		return 1;
	rows = realloc(t->rows, room * sizeof(*rows));
	if (!rows)
		return 0;
	t->rows = rows;
	kept = realloc(t->kept, room * sizeof(*kept));
	if (!kept)
		return 0;
	t->kept = kept;
	records = realloc(t->records, room * sizeof(*records));
	if (!records)
		return 0;
	t->records = records;
	if (t->now)
		t->now = &records[now];
	t->room = room;
	return 1;
}

static size_t row_of(const fzn_node_trusted_t *t, const uint8_t id[FZN_TRUSTED_SET_ID_LEN])
{
	size_t i;

	for (i = 0; i < t->count && memcmp(t->records[i].id, id, FZN_TRUSTED_SET_ID_LEN) != 0; i++)
		;
	return i;
}

/* WHETHER `key` SIGNED `r`. */
static int signed_it(const fzn_trusted_set_record_t *r, const uint8_t key[FZN_PUBKEY_LEN])
{
	size_t i;

	for (i = 0; i < r->signature_count; i++)
		if (memcmp(r->signatures + i * FZN_TRUSTED_SIGNATURE_LEN, key, FZN_PUBKEY_LEN) == 0)
			return 1;
	return 0;
}

/* ROW `at` KNOWS WHERE the one it follows lies, and those that follow it know where it does. */
static void link_row(fzn_node_trusted_t *t, size_t at)
{
	fzn_trusted_set_record_t *const r = &t->records[at];
	size_t i;

	for (i = 0; i < t->count; i++) {
		if (!r->founding && memcmp(t->records[i].id, r->follows, FZN_TRUSTED_SET_ID_LEN) == 0)
			r->after = i + 1u;
		if (!t->records[i].founding && memcmp(t->records[i].follows, r->id, FZN_TRUSTED_SET_ID_LEN) == 0)
			t->records[i].after = at + 1u;
	}
}

/* WHETHER `r` IS LEFT BEHIND by what is settled: back from it lies the founding, and not that. */
static int left_behind(const fzn_node_trusted_t *t, const fzn_trusted_set_record_t *r, const fzn_trusted_set_record_t *settled)
{
	const fzn_trusted_set_record_t *before;
	size_t steps;

	for (steps = 0; settled && r != settled && !r->founding && steps <= t->count; steps++, r = before)
		if ((before = fzn_trusted_set_before(t->records, t->count, r)) == NULL)
			return 0;
	return settled && r != settled && r->founding;
}

fzn_node_trusted_many_t fzn_node_trusted_many(const fzn_node_trusted_t *t, const fzn_trusted_set_record_t *r)
{
	const fzn_trusted_set_record_t *settled;
	size_t s, i, n;
	int behind;

	if (!t || !r || row_of(t, r->id) < t->count)
		return FZN_NODE_TRUSTED_FEW;
	for (settled = t->now; settled && !settled->settled; settled = fzn_trusted_set_before(t->records, t->count, settled))
		;
	behind = left_behind(t, r, settled);
	for (s = 0; s < r->signature_count; s++) {
		const uint8_t *const key = r->signatures + s * FZN_TRUSTED_SIGNATURE_LEN;

		for (i = 0, n = 0; i < t->count && n < FZN_NODE_TRUSTED_EACH_MAX; i++)
			n += !t->records[i].settled && signed_it(&t->records[i], key)
			     && left_behind(t, &t->records[i], settled) == behind;
		if (n < FZN_NODE_TRUSTED_EACH_MAX)
			return FZN_NODE_TRUSTED_FEW;
	}
	return behind ? FZN_NODE_TRUSTED_NEVER : FZN_NODE_TRUSTED_WAITS;
}

fzn_node_trusted_took_t fzn_node_trusted_take(fzn_node_trusted_t *t, const uint8_t genesis[FZN_PUBKEY_LEN], const uint8_t *bytes,
                                              size_t len, const fzn_sign_ops_t *sign, const fzn_hash_ops_t *hash, size_t *at)
{
	fzn_trusted_set_record_t r;
	uint8_t whole[FZN_NODE_TRUSTED_MAX], *copy;
	size_t i, whole_len, s;
	int mine = 0;

	if (!t || !genesis || !bytes || !at || fzn_trusted_set_open(bytes, len, sign, hash, &r) != FZN_TRUSTED_SET_OK)
		return FZN_NODE_TRUSTED_REFUSED;
	for (s = 0; s < r.signature_count; s++)
		mine |= memcmp(r.signatures + s * FZN_TRUSTED_SIGNATURE_LEN, genesis, FZN_PUBKEY_LEN) == 0;
	if (r.founding && !mine)
		return FZN_NODE_TRUSTED_REFUSED;
	if (len > FZN_NODE_TRUSTED_MAX)
		return FZN_NODE_TRUSTED_ROOM;
	*at = row_of(t, r.id);
	if (*at < t->count) {
		fzn_node_trusted_row_t *const row = &t->rows[*at];

		memcpy(whole, row->bytes, row->len);
		whole_len = row->len;
		if (fzn_trusted_set_gather(whole, sizeof(whole), &whole_len, bytes, len) != FZN_TRUSTED_SET_OK)
			return FZN_NODE_TRUSTED_ROOM;
		if (whole_len == row->len)
			return FZN_NODE_TRUSTED_HELD;
		copy = malloc(whole_len);
		if (!copy)
			return FZN_NODE_TRUSTED_ROOM;
		memcpy(copy, whole, whole_len);
		free(row->bytes);
		row->bytes = copy;
		row->len = whole_len;
	} else {
		copy = malloc(len);
		if (!copy || !room_for_one(t)) {
			free(copy);
			return FZN_NODE_TRUSTED_ROOM;
		}
		memcpy(copy, bytes, len);
		memset(&t->rows[t->count], 0, sizeof(t->rows[0]));
		t->rows[t->count].bytes = copy;
		t->rows[t->count].len = len;
		t->kept[t->count++] = NULL;
	}
	i = *at;
	/* READ AGAIN where it lies now: a record points into its bytes. */
	if (fzn_trusted_set_open(t->rows[i].bytes, t->rows[i].len, sign, hash, &t->records[i]) != FZN_TRUSTED_SET_OK)
		return FZN_NODE_TRUSTED_REFUSED;
	t->records[i].settled = t->rows[i].settled;
	link_row(t, i);
	free(t->kept[i]);
	t->kept[i] = NULL;
	return FZN_NODE_TRUSTED_KEPT;
}

/* ---- what each signer did ---------------------------------------------------- */

/* THE RECORD OF ROW `at` AS `signer` LOGGED IT, its signature the only one. 0 without one. */
static size_t logged_by(const fzn_node_trusted_t *t, size_t at, const uint8_t *signer, uint8_t out[FZN_NODE_TRUSTED_MAX])
{
	fzn_trusted_set_record_t r = t->records[at];
	const fzn_node_trusted_row_t *const row = &t->rows[at];
	const size_t body = r.body_len;
	const size_t n = row->bytes[body - 1u];
	size_t i;

	for (i = 0; i < n; i++) {
		const uint8_t *const s = row->bytes + body + i * FZN_TRUSTED_SIGNATURE_LEN;

		if (memcmp(s, signer, FZN_PUBKEY_LEN) != 0)
			continue;
		memcpy(out, row->bytes, body);
		out[body - 1u] = 1u;
		memcpy(out + body, s, FZN_TRUSTED_SIGNATURE_LEN);
		return body + FZN_TRUSTED_SIGNATURE_LEN;
	}
	return 0;
}

int fzn_node_trusted_act(const fzn_node_trusted_t *t, size_t at, const uint8_t signer[FZN_PUBKEY_LEN], const fzn_hash_ops_t *hash,
                         uint8_t act[FZN_TRUSTED_SET_ID_LEN])
{
	uint8_t one[FZN_NODE_TRUSTED_MAX];
	size_t len;

	if (!t || at >= t->count || !signer || !hash || !hash->hash || !act)
		return 0;
	len = logged_by(t, at, signer, one);
	return len && hash->hash(hash->ctx, act, FZN_TRUSTED_SET_ID_LEN, one, len);
}

/* ROW `at` READ WITHOUT what a key marked lost signed past its line. 0 without the memory. */
static int read_without(fzn_node_trusted_t *t, size_t at, const fzn_root_hand_t *lost, size_t lost_count,
                        const fzn_act_log_ops_t *acts, const fzn_sign_ops_t *sign, const fzn_hash_ops_t *hash)
{
	fzn_node_trusted_row_t *const row = &t->rows[at];
	uint8_t act[FZN_TRUSTED_SET_ID_LEN], *copy = NULL;
	size_t body, i, j;

	if (fzn_trusted_set_open(row->bytes, row->len, sign, hash, &t->records[at]) != FZN_TRUSTED_SET_OK)
		return 0;
	t->records[at].settled = row->settled;
	body = t->records[at].body_len;
	/* A FOUNDING IS THE ESTATE'S NAME, and no mark on its first key takes it back (sec 1937): what
	 * that key did after the line falls, and the set it began stays. Without this an estate whose
	 * first device is marked lost had no set at all, and with the root log retired nobody in
	 * charge. */
	if (t->records[at].founding)
		lost_count = 0;
	for (i = 0; i < lost_count; i++) {
		if (!fzn_node_trusted_act(t, at, lost[i].key, hash, act)
		    || (acts && acts->stands && acts->stands(acts->ctx, lost[i].key, lost[i].cut, act)))
			continue;
		if (!copy) {
			copy = malloc(row->len);
			if (!copy)
				return 0;
			memcpy(copy, row->bytes, row->len);
		}
		for (j = 0; j < copy[body - 1u]; j++) {
			uint8_t *const s = copy + body + j * FZN_TRUSTED_SIGNATURE_LEN;

			if (memcmp(s, lost[i].key, FZN_PUBKEY_LEN) != 0)
				continue;
			copy[body - 1u]--;
			memmove(s, s + FZN_TRUSTED_SIGNATURE_LEN, (copy[body - 1u] - j) * FZN_TRUSTED_SIGNATURE_LEN);
			break;
		}
	}
	free(t->kept[at]);
	t->kept[at] = copy;
	link_row(t, at);
	if (!copy)
		return 1;
	/* SETTLED BY A THIEF'S WORD ALONE is not settled. */
	if (fzn_trusted_set_open(copy, body + copy[body - 1u] * FZN_TRUSTED_SIGNATURE_LEN, sign, hash, &t->records[at])
	    != FZN_TRUSTED_SET_OK)
		return 0;
	t->records[at].settled = row->settled && t->records[at].signature_count > 0u;
	link_row(t, at);
	return 1;
}

int fzn_node_trusted_judge(fzn_node_trusted_t *t, const struct fzn_root_hand *lost, size_t lost_count, const fzn_act_log_ops_t *acts,
                           const fzn_sign_ops_t *sign, const fzn_hash_ops_t *hash)
{
	const fzn_trusted_set_record_t *founding = NULL;
	size_t i;

	if (!t)
		return 0;
	for (i = 0; i < t->count; i++)
		if ((lost_count || t->kept[i]) && !read_without(t, i, lost, lost_count, acts, sign, hash))
			return 0;
	/* THE FIRST DEVICE'S OWN, and where its key was in two places and made two, the lower:
	 * every host is to take the same. */
	for (i = 0; i < t->count; i++)
		if (t->records[i].founding && t->records[i].signature_count >= t->records[i].k
		    && (!founding || memcmp(t->records[i].id, founding->id, FZN_TRUSTED_SET_ID_LEN) < 0))
			founding = &t->records[i];
	/* A WEEK STOOD HERE, for what fallbacks alone signed (sec 1939): by when it was first held, and
	 * none where no clock said. */
	for (i = 0; i < t->count; i++)
		t->records[i].aged = t->clock_us && t->rows[i].heard_us && t->clock_us() >= t->rows[i].heard_us + FZN_NODE_TRUSTED_FALLBACK_US;
	t->in_doubt = 0;
	t->now = founding ? fzn_trusted_set_judge(t->records, t->count, founding->id, &t->in_doubt) : NULL;
	return 1;
}

int fzn_node_trusted_slow_pending(const fzn_node_trusted_t *t, uint64_t *until_us)
{
	size_t i, j, by, others;
	int pending = 0;

	if (until_us)
		*until_us = 0;
	for (i = 0; t && t->now && t->now->fallback_count && i < t->count; i++) {
		const fzn_trusted_set_record_t *const r = &t->records[i];

		if (r->aged || r->founding || r->halt || memcmp(r->follows, t->now->id, FZN_TRUSTED_SET_ID_LEN) != 0)
			continue;
		/* SIGNED BY FALLBACKS OF THE SET IN FORCE, and by none of its other members. */
		for (j = 0, by = 0, others = 0; j < r->signature_count; j++) {
			const uint8_t *const key = r->signatures + j * FZN_TRUSTED_SIGNATURE_LEN;

			if (!fzn_trusted_set_member(t->now, key))
				continue;
			if (fzn_trusted_set_fallback(t->now, key))
				by++;
			else
				others++;
		}
		if (!by || others)
			continue;
		pending = 1;
		if (!until_us)
			break;
		if (t->rows[i].heard_us
		    && (!*until_us || t->rows[i].heard_us + FZN_NODE_TRUSTED_FALLBACK_US < *until_us))
			*until_us = t->rows[i].heard_us + FZN_NODE_TRUSTED_FALLBACK_US;
	}
	return pending;
}

/* ---- what they come to -------------------------------------------------------- */

int fzn_node_trusted_stands(const fzn_node_trusted_t *t, const uint8_t key[FZN_PUBKEY_LEN])
{
	const fzn_trusted_set_record_t *out = NULL;

	return t && t->now && fzn_trusted_set_member(t->now, key)
	       && !(t->in_doubt && fzn_trusted_set_suspended(t->records, t->count, t->now, key, &out));
}

int fzn_node_trusted_waiting(const fzn_node_trusted_t *t, const uint8_t key[FZN_PUBKEY_LEN], uint64_t now_us, uint64_t waits_us,
                             uint64_t *until_us)
{
	const fzn_trusted_set_record_t *r, *before;
	uint64_t heard;
	size_t i;

	if (!t || !t->now || !key || waits_us == FZN_NODE_TRUSTED_NO_WAIT || !fzn_trusted_set_member(t->now, key))
		return 0;
	/* THE RECORD THAT PUT IT IN: the first of the line it has been in since. */
	for (r = t->now; (before = fzn_trusted_set_before(t->records, t->count, r)) && fzn_trusted_set_member(before, key); r = before)
		;
	if (r->founding || !before)
		return 0;
	heard = t->rows[r - t->records].heard_us;
	if (!waits_us)
		waits_us = FZN_NODE_TRUSTED_WAITS_US;
	if (!heard || now_us >= heard + waits_us || heard + waits_us < heard)
		return 0;
	/* SOMEBODY THERE TO OBJECT: in the set before, and no signer of this one. */
	for (i = 0; i < before->member_count; i++) {
		const uint8_t *m = before->members + i * FZN_PUBKEY_LEN;

		if (memcmp(m, key, FZN_PUBKEY_LEN) != 0 && !signed_it(r, m)) {
			if (until_us)
				*until_us = heard + waits_us;
			return 1;
		}
	}
	return 0;
}

int fzn_node_trusted_member(const fzn_node_trusted_t *t, const uint8_t key[FZN_PUBKEY_LEN])
{
	const fzn_trusted_set_record_t *r;

	for (r = t ? t->now : NULL; r; r = fzn_trusted_set_before(t->records, t->count, r))
		if (fzn_trusted_set_member(r, key) || fzn_trusted_set_cut(r, key))
			return 1;
	return 0;
}

int fzn_node_trusted_counts(const fzn_node_trusted_t *t, const uint8_t key[FZN_PUBKEY_LEN], const uint8_t act[FZN_REVOCATION_ID_LEN],
                            const fzn_act_log_ops_t *acts)
{
	const fzn_trusted_set_record_t *r, *out = NULL;
	const uint8_t *cut = NULL;

	if (!t || !t->now || !key || !act)
		return 0;
	if (fzn_trusted_set_member(t->now, key)) {
		if (!t->in_doubt || !fzn_trusted_set_suspended(t->records, t->count, t->now, key, &out))
			return 1;
		cut = fzn_trusted_set_cut(out, key);
	}
	for (r = t->now; r && !cut; r = fzn_trusted_set_before(t->records, t->count, r))
		cut = fzn_trusted_set_cut(r, key);
	return cut && acts && acts->stands && acts->stands(acts->ctx, key, cut, act);
}

/* ---- a person's change --------------------------------------------------------- */

static int same_members(const fzn_trusted_set_record_t *r, const uint8_t (*members)[FZN_PUBKEY_LEN], size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (!fzn_trusted_set_member(r, members[i]))
			return 0;
	return r->member_count == n;
}

/* THE SET TO ANSWER FROM: see `fzn_node_trusted_make`. */
static const fzn_trusted_set_record_t *before_the_theft(const fzn_node_trusted_t *t, const fzn_trusted_set_record_t *base,
                                                        const uint8_t *subject, const uint8_t *cut, const uint8_t *by,
                                                        const fzn_hash_ops_t *hash, const fzn_act_log_ops_t *acts)
{
	const fzn_trusted_set_record_t *r, *before;
	uint8_t act[FZN_TRUSTED_SET_ID_LEN];

	for (r = base; r && !r->settled; r = before) {
		before = fzn_trusted_set_before(t->records, t->count, r);
		if (!before || !fzn_trusted_set_member(before, by) || !fzn_trusted_set_member(before, subject))
			break;
		if (fzn_node_trusted_act(t, (size_t)(r - t->records), subject, hash, act)
		    && !(cut && acts && acts->stands && acts->stands(acts->ctx, subject, cut, act)))
			base = before;
	}
	return base;
}

/* ROW `at` SIGNED by `by` beside those who have: their signature alone goes out. */
static fzn_node_trusted_made_t sign_beside(const fzn_node_trusted_t *t, size_t at, const uint8_t by[FZN_PUBKEY_LEN],
                                           const fzn_sign_ops_t *sign, uint8_t *out, size_t *len)
{
	const fzn_trusted_set_record_t *const r = &t->records[at];
	size_t s;

	for (s = 0; s < r->signature_count; s++)
		if (memcmp(r->signatures + s * FZN_TRUSTED_SIGNATURE_LEN, by, FZN_PUBKEY_LEN) == 0)
			return FZN_NODE_TRUSTED_ALREADY;
	*len = r->body_len;
	memcpy(out, t->rows[at].bytes, *len);
	out[*len - 1u] = 0u;
	return fzn_trusted_set_sign(out, FZN_NODE_TRUSTED_MAX, len, by, sign) == FZN_TRUSTED_SET_OK ? FZN_NODE_TRUSTED_MADE
	                                                                                             : FZN_NODE_TRUSTED_FAILED;
}

/* `subject` GONE ALREADY, and `by`, in the set that let it go, has not said so: it says so
 * too, sec 1881. The one gone may have put out who did it, which nobody here has heard yet,
 * and then they are counted. */
static fzn_node_trusted_made_t gone_signed_too(const fzn_node_trusted_t *t, const uint8_t *subject, const uint8_t by[FZN_PUBKEY_LEN],
                                               const fzn_sign_ops_t *sign, uint8_t *out, size_t *len)
{
	const fzn_trusted_set_record_t *r, *before;

	for (r = t->now; r && !r->settled; r = before) {
		before = fzn_trusted_set_before(t->records, t->count, r);
		if (!fzn_trusted_set_cut(r, subject))
			continue;
		return before && fzn_trusted_set_member(before, by) ? sign_beside(t, (size_t)(r - t->records), by, sign, out, len)
		                                                   : FZN_NODE_TRUSTED_ALREADY;
	}
	return FZN_NODE_TRUSTED_ALREADY;
}

/* WHETHER `x` PUT `by` OUT: a record held, signed by `x`, `by` in the set it follows and not
 * in its own. */
static int put_out_by(const fzn_node_trusted_t *t, const uint8_t x[FZN_PUBKEY_LEN], const uint8_t by[FZN_PUBKEY_LEN])
{
	size_t i;

	for (i = 0; i < t->count; i++) {
		const fzn_trusted_set_record_t *const r = &t->records[i];
		const fzn_trusted_set_record_t *before;

		if (r->founding || r->halt || !signed_it(r, x) || fzn_trusted_set_member(r, by))
			continue;
		before = fzn_trusted_set_before(t->records, t->count, r);
		if (before && fzn_trusted_set_member(before, by))
			return 1;
	}
	return 0;
}

long fzn_node_trusted_put_out_answer(const fzn_node_trusted_t *t, const uint8_t by[FZN_PUBKEY_LEN])
{
	size_t i, g;

	if (!t || !by)
		return -1;
	for (i = 0; i < t->count; i++) {
		const fzn_trusted_set_record_t *const r = &t->records[i];
		const fzn_trusted_set_record_t *before;

		if (r->founding || r->halt || !r->gone_count || signed_it(r, by) || !fzn_trusted_set_member(r, by))
			continue;
		before = fzn_trusted_set_before(t->records, t->count, r);
		if (!before || !fzn_trusted_set_member(before, by))
			continue;
		/* NOT UNDER A HALT, sec 2175: its lift is two devices' word, each its person's, and
		 * this one is given with nobody there. */
		if (fzn_trusted_set_halted(t->records, t->count, before))
			continue;
		for (g = 0; g < r->gone_count; g++) {
			const uint8_t *const x = r->gone + g * sizeof(fzn_trusted_gone_t);

			if (memcmp(x, by, FZN_PUBKEY_LEN) != 0 && fzn_trusted_set_member(before, x) && put_out_by(t, x, by))
				return (long)i;
		}
	}
	return -1;
}

fzn_node_trusted_made_t fzn_node_trusted_sign_beside(const fzn_node_trusted_t *t, size_t at, const uint8_t by[FZN_PUBKEY_LEN],
                                                     const fzn_sign_ops_t *sign, uint8_t *out, size_t *len)
{
	if (!t || at >= t->count || !by || !sign || !out || !len)
		return FZN_NODE_TRUSTED_FAILED;
	return sign_beside(t, at, by, sign, out, len);
}

/* THE FALLBACKS OF `base` into `out`, `skip` left out (NULL: none), `add` put in (NULL: none). */
static size_t fallbacks_of(const fzn_trusted_set_record_t *base, const uint8_t *skip, const uint8_t *add,
                           uint8_t (*out)[FZN_PUBKEY_LEN])
{
	size_t i, n = 0;

	for (i = 0; i < base->fallback_count; i++)
		if (!skip || memcmp(base->fallbacks + i * FZN_PUBKEY_LEN, skip, FZN_PUBKEY_LEN) != 0)
			memcpy(out[n++], base->fallbacks + i * FZN_PUBKEY_LEN, FZN_PUBKEY_LEN);
	if (add)
		memcpy(out[n++], add, FZN_PUBKEY_LEN);
	return n;
}

static fzn_node_trusted_made_t make_as(const fzn_node_trusted_t *t, int remove, const uint8_t subject[FZN_PUBKEY_LEN],
                                       const uint8_t *cut, int fallback, const uint8_t by[FZN_PUBKEY_LEN], const fzn_sign_ops_t *sign,
                                       const fzn_hash_ops_t *hash, const fzn_act_log_ops_t *acts, uint8_t *out, size_t *len);

fzn_node_trusted_made_t fzn_node_trusted_make(const fzn_node_trusted_t *t, int remove, const uint8_t subject[FZN_PUBKEY_LEN],
                                              const uint8_t *cut, const uint8_t by[FZN_PUBKEY_LEN], const fzn_sign_ops_t *sign,
                                              const fzn_hash_ops_t *hash, const fzn_act_log_ops_t *acts, uint8_t *out,
                                              size_t *len)
{
	return make_as(t, remove, subject, cut, 0, by, sign, hash, acts, out, len);
}

fzn_node_trusted_made_t fzn_node_trusted_make_fallback(const fzn_node_trusted_t *t, const uint8_t subject[FZN_PUBKEY_LEN],
                                                       const uint8_t by[FZN_PUBKEY_LEN], const fzn_sign_ops_t *sign,
                                                       const fzn_hash_ops_t *hash, uint8_t *out, size_t *len)
{
	return make_as(t, 0, subject, NULL, 1, by, sign, hash, NULL, out, len);
}

static fzn_node_trusted_made_t make_as(const fzn_node_trusted_t *t, int remove, const uint8_t subject[FZN_PUBKEY_LEN],
                                       const uint8_t *cut, int fallback, const uint8_t by[FZN_PUBKEY_LEN], const fzn_sign_ops_t *sign,
                                       const fzn_hash_ops_t *hash, const fzn_act_log_ops_t *acts, uint8_t *out, size_t *len)
{
	static FZN_PER_THREAD uint8_t fbs[256][FZN_PUBKEY_LEN];
	uint8_t members[256][FZN_PUBKEY_LEN];
	const fzn_trusted_set_record_t *base, *was_out = NULL;
	fzn_trusted_set_draft_t d;
	fzn_trusted_gone_t gone;
	size_t i, n = 0;

	if (!t || !t->now || !subject || !by || !sign || !out || !len)
		return FZN_NODE_TRUSTED_FAILED;
	/* FROM THE SET IN FORCE, where this one is in it: a fight too is answered from there,
	 * being about what follows it. One put out answers from the last it was in, which
	 * nothing settled may lie after. */
	for (base = t->now; base && !fzn_trusted_set_member(base, by);
	     base = base->settled ? NULL : fzn_trusted_set_before(t->records, t->count, base))
		;
	if (!base || (!remove && (base != t->now || (t->in_doubt && fzn_trusted_set_suspended(t->records, t->count, base, by, &was_out)))))
		return FZN_NODE_TRUSTED_NOT_ONE;
	if (remove && !fzn_trusted_set_member(base, subject))
		return gone_signed_too(t, subject, by, sign, out, len);
	if (!remove && fzn_trusted_set_member(base, subject))
		return FZN_NODE_TRUSTED_ALREADY;
	if (remove)
		base = before_the_theft(t, base, subject, cut, by, hash, acts);
	if (!remove && fzn_node_trusted_member(t, subject))
		return FZN_NODE_TRUSTED_WAS_ONE;
	if (remove && base->member_count == 1u)
		return FZN_NODE_TRUSTED_LAST;
	if (base->member_count + 1u > sizeof(members) / sizeof(members[0]) - 1u)
		return FZN_NODE_TRUSTED_FAILED;
	for (i = 0; i < base->member_count; i++)
		if (!remove || memcmp(base->members + i * FZN_PUBKEY_LEN, subject, FZN_PUBKEY_LEN) != 0)
			memcpy(members[n++], base->members + i * FZN_PUBKEY_LEN, FZN_PUBKEY_LEN);
	if (!remove)
		memcpy(members[n++], subject, FZN_PUBKEY_LEN);

	/* ASKED FOR ALREADY, by another: signed as well. */
	for (i = 0; i < t->count; i++) {
		const fzn_trusted_set_record_t *const r = &t->records[i];

		if (!r->founding && !r->halt && memcmp(r->follows, base->id, FZN_TRUSTED_SET_ID_LEN) == 0
		    && same_members(r, (const uint8_t (*)[FZN_PUBKEY_LEN])members, n)
		    && (remove || fzn_trusted_set_fallback(r, subject) == (fallback != 0)))
			return sign_beside(t, i, by, sign, out, len);
	}

	memset(&d, 0, sizeof(d));
	memset(&gone, 0, sizeof(gone));
	memcpy(d.follows, base->id, sizeof(d.follows));
	/* k AS IT WAS, and no more than there are: the last of two leaves one. */
	d.k = base->k < n ? base->k : (uint8_t)n;
	d.members = members;
	d.member_count = n;
	/* THE FALLBACKS GO ON, less one taken out, and the one put in as such (sec 1939). */
	d.fallback_count = fallbacks_of(base, remove ? subject : NULL, fallback && !remove ? subject : NULL, fbs);
	d.fallbacks = fbs;
	if (remove) {
		memcpy(gone.key, subject, sizeof(gone.key));
		if (cut)
			memcpy(gone.cut, cut, sizeof(gone.cut));
		d.gone = &gone;
		d.gone_count = 1u;
	}
	return fzn_trusted_set_write(&d, out, FZN_NODE_TRUSTED_MAX, len) == FZN_TRUSTED_SET_OK
	                       && fzn_trusted_set_sign(out, FZN_NODE_TRUSTED_MAX, len, by, sign) == FZN_TRUSTED_SET_OK
	               ? FZN_NODE_TRUSTED_MADE
	               : FZN_NODE_TRUSTED_FAILED;
}

/* ---- settling, and the end ------------------------------------------------------ */

size_t fzn_node_trusted_settle(fzn_node_trusted_t *t, uint64_t now_us, int (*saved)(void *ctx, size_t row), void *ctx)
{
	const fzn_trusted_set_record_t *r;
	size_t n = 0;

	if (!t || !saved)
		return 0;
	/* ONLY WHAT IS IN FORCE, and not the record a fight is about what follows: that one
	 * stands, and its followers are none of them let stand. */
	for (r = t->now; r; r = fzn_trusted_set_before(t->records, t->count, r)) {
		const size_t at = (size_t)(r - t->records);
		fzn_node_trusted_row_t *const row = &t->rows[at];

		if (row->settled || !row->heard_us || now_us < row->heard_us
		    || now_us - row->heard_us < (t->settles_us ? t->settles_us : FZN_NODE_TRUSTED_SETTLES_US))
			continue;
		row->settled = 1;
		if (!saved(ctx, at)) {
			row->settled = 0;
			continue;
		}
		t->records[at].settled = 1;
		n++;
	}
	return n;
}

/* ---- a halt, sec 1931 ---------------------------------------------------------- */

const fzn_trusted_set_record_t *fzn_node_trusted_halted(const fzn_node_trusted_t *t)
{
	return t && t->now ? fzn_trusted_set_halted(t->records, t->count, t->now) : NULL;
}

static int signed_by_key(const fzn_trusted_set_record_t *r, const uint8_t *key)
{
	size_t s;

	for (s = 0; s < r->signature_count; s++)
		if (memcmp(r->signatures + s * FZN_TRUSTED_SIGNATURE_LEN, key, FZN_PUBKEY_LEN) == 0)
			return 1;
	return 0;
}

/* THE SET IN FORCE AGAIN, as a record of `halt` or none that follows it, signed by `by`, with
 * `k` (0: as it is). */
static fzn_node_trusted_made_t as_it_is_k(const fzn_node_trusted_t *t, int halt, uint8_t k, const uint8_t *by, fzn_trusted_gone_t *gone,
                                          size_t gone_count, const fzn_sign_ops_t *sign, uint8_t *out, size_t *len);

static fzn_node_trusted_made_t as_it_is(const fzn_node_trusted_t *t, int halt, const uint8_t *by, fzn_trusted_gone_t *gone,
                                        size_t gone_count, const fzn_sign_ops_t *sign, uint8_t *out, size_t *len)
{
	return as_it_is_k(t, halt, 0u, by, gone, gone_count, sign, out, len);
}

fzn_node_trusted_made_t fzn_node_trusted_k(const fzn_node_trusted_t *t, uint8_t k, const uint8_t by[FZN_PUBKEY_LEN],
                                           const fzn_sign_ops_t *sign, uint8_t *out, size_t *len)
{
	size_t i;

	if (!t || !t->now || !by || !sign || !out || !len || !k || k > t->now->member_count)
		return FZN_NODE_TRUSTED_FAILED;
	if (!fzn_trusted_set_member(t->now, by) || fzn_node_trusted_halted(t))
		return FZN_NODE_TRUSTED_NOT_ONE;
	if (k == t->now->k)
		return FZN_NODE_TRUSTED_ALREADY;
	/* ASKED FOR ALREADY, by another: signed as well, which is how it reaches the k it takes. */
	for (i = 0; i < t->count; i++)
		if (!t->records[i].founding && !t->records[i].halt && memcmp(t->records[i].follows, t->now->id, FZN_TRUSTED_SET_ID_LEN) == 0
		    && t->records[i].k == k && !t->records[i].gone_count
		    && same_members(&t->records[i], (const uint8_t (*)[FZN_PUBKEY_LEN])t->now->members, t->now->member_count))
			return sign_beside(t, i, by, sign, out, len);
	return as_it_is_k(t, 0, k, by, NULL, 0u, sign, out, len);
}

static fzn_node_trusted_made_t as_it_is_k(const fzn_node_trusted_t *t, int halt, uint8_t k, const uint8_t *by, fzn_trusted_gone_t *gone,
                                          size_t gone_count, const fzn_sign_ops_t *sign, uint8_t *out, size_t *len)
{
	uint8_t members[256][FZN_PUBKEY_LEN];
	fzn_trusted_set_draft_t d;
	size_t i;

	if (t->now->member_count > sizeof(members) / sizeof(members[0]))
		return FZN_NODE_TRUSTED_FAILED;
	for (i = 0; i < t->now->member_count; i++)
		memcpy(members[i], t->now->members + i * FZN_PUBKEY_LEN, FZN_PUBKEY_LEN);
	memset(&d, 0, sizeof(d));
	d.halt = halt;
	memcpy(d.follows, t->now->id, sizeof(d.follows));
	d.round = t->now->round;
	d.k = k ? k : t->now->k;
	d.members = members;
	d.member_count = t->now->member_count;
	{
		static FZN_PER_THREAD uint8_t fbs[256][FZN_PUBKEY_LEN];

		d.fallback_count = fallbacks_of(t->now, NULL, NULL, fbs);
		d.fallbacks = fbs;
	}
	d.gone = gone;
	d.gone_count = gone_count;
	return fzn_trusted_set_write(&d, out, FZN_NODE_TRUSTED_MAX, len) == FZN_TRUSTED_SET_OK
	                       && fzn_trusted_set_sign(out, FZN_NODE_TRUSTED_MAX, len, by, sign) == FZN_TRUSTED_SET_OK
	               ? FZN_NODE_TRUSTED_MADE
	               : FZN_NODE_TRUSTED_FAILED;
}

/* HOW MANY OF `now`'s MEMBERS signed `r`. */
static size_t members_signed(const fzn_trusted_set_record_t *r, const fzn_trusted_set_record_t *now)
{
	size_t s, n = 0;

	for (s = 0; s < r->signature_count; s++)
		n += (size_t)fzn_trusted_set_member(now, r->signatures + s * FZN_TRUSTED_SIGNATURE_LEN);
	return n;
}

/* THE HALT TO SIGN, sec 2034: the one that stands, else of those pressed on the set in force the
 * one most of its members signed, and of two alike the lower id -- so that every device pressing
 * it signs the same, however each heard of the others. -1 for none. */
static ptrdiff_t halt_to_sign(const fzn_node_trusted_t *t)
{
	const fzn_trusted_set_record_t *const h = fzn_node_trusted_halted(t);
	ptrdiff_t best = -1;
	size_t i;

	if (h)
		return h - t->records;
	for (i = 0; i < t->count; i++) {
		const fzn_trusted_set_record_t *const r = &t->records[i];

		if (!r->halt || memcmp(r->follows, t->now->id, FZN_TRUSTED_SET_ID_LEN) != 0
		    || r->member_count != t->now->member_count || r->k != t->now->k
		    || !same_members(r, (const uint8_t (*)[FZN_PUBKEY_LEN])t->now->members, t->now->member_count))
			continue;
		if (best < 0 || members_signed(r, t->now) > members_signed(&t->records[best], t->now)
		    || (members_signed(r, t->now) == members_signed(&t->records[best], t->now)
		        && memcmp(r->id, t->records[best].id, FZN_TRUSTED_SET_ID_LEN) < 0))
			best = (ptrdiff_t)i;
	}
	return best;
}

fzn_node_trusted_made_t fzn_node_trusted_halt(const fzn_node_trusted_t *t, const uint8_t by[FZN_PUBKEY_LEN], fzn_trusted_gone_t *gone,
                                              size_t gone_count, const fzn_sign_ops_t *sign, uint8_t *out, size_t *len)
{
	ptrdiff_t at;

	if (!t || !t->now || !by || !sign || !out || !len || (gone_count && !gone))
		return FZN_NODE_TRUSTED_FAILED;
	if (!fzn_trusted_set_member(t->now, by))
		return FZN_NODE_TRUSTED_NOT_ONE;
	/* PRESSED ALREADY, by another or by `by`: signed beside it, as a vote is, sec 2034. A halt
	 * of its own, its cuts drawn here, was a second record with one signature where k asked
	 * for two, and nothing was halted however many pressed. The cuts are the first presser's. */
	at = halt_to_sign(t);
	if (at >= 0)
		return sign_beside(t, (size_t)at, by, sign, out, len);
	return as_it_is(t, 1, by, gone, gone_count, sign, out, len);
}

int fzn_node_trusted_pressed(const fzn_node_trusted_t *t, const uint8_t by[FZN_PUBKEY_LEN])
{
	size_t i;

	for (i = 0; t && t->now && by && i < t->count; i++)
		if (t->records[i].halt && memcmp(t->records[i].follows, t->now->id, FZN_TRUSTED_SET_ID_LEN) == 0
		    && signed_by_key(&t->records[i], by))
			return 1;
	return 0;
}

size_t fzn_node_trusted_halt_wants(const fzn_node_trusted_t *t, const uint8_t *by, int *by_signed)
{
	ptrdiff_t at;
	size_t s;

	if (by_signed)
		*by_signed = 0;
	if (!t || !t->now || fzn_node_trusted_halted(t) || (at = halt_to_sign(t)) < 0)
		return 0;
	s = members_signed(&t->records[at], t->now);
	if (by_signed && by)
		*by_signed = signed_by_key(&t->records[at], by);
	return t->now->k > s ? (size_t)t->now->k - s : 1u;
}

/* A LIFT OF THE HALT THAT STANDS: the set as it is, following it, nobody gone. */
static int a_lift_asked(const fzn_node_trusted_t *t, const fzn_trusted_set_record_t *r)
{
	return !r->founding && !r->halt && memcmp(r->follows, t->now->id, FZN_TRUSTED_SET_ID_LEN) == 0
	       && r->member_count == t->now->member_count && r->k == t->now->k && !r->gone_count
	       && same_members(r, (const uint8_t (*)[FZN_PUBKEY_LEN])t->now->members, t->now->member_count);
}

size_t fzn_node_trusted_unhalt_wants(const fzn_node_trusted_t *t, const uint8_t *by)
{
	const fzn_trusted_set_record_t *const h = fzn_node_trusted_halted(t);
	size_t i, s, fewest = 0;

	if (!h)
		return 0;
	/* OF THE LIFTS ASKED -- the set as it is, following it -- the one fewest of those who
	 * pressed have yet to sign; with none asked, every one who pressed. */
	for (i = 0; i < t->count; i++) {
		const fzn_trusted_set_record_t *const r = &t->records[i];
		size_t left = 0;

		if (!a_lift_asked(t, r) || (by && !signed_by_key(r, by)))
			continue;
		for (s = 0; s < h->signature_count; s++) {
			const uint8_t *const key = h->signatures + s * FZN_TRUSTED_SIGNATURE_LEN;

			left += (size_t)(fzn_trusted_set_member(t->now, key) && !signed_by_key(r, key));
		}
		/* OR MORE THAN ONE DEVICE CAN GIVE, whoever pressed (`lifts`). */
		s = (t->now->k > 2u ? t->now->k : 2u);
		if (members_signed(r, t->now) >= s)
			left = 0;
		else if (s - members_signed(r, t->now) < left)
			left = s - members_signed(r, t->now);
		if (!left)
			return 0;
		if (!fewest || left < fewest)
			fewest = left;
	}
	return fewest;
}

fzn_node_trusted_made_t fzn_node_trusted_unhalt(const fzn_node_trusted_t *t, const uint8_t by[FZN_PUBKEY_LEN], const fzn_sign_ops_t *sign,
                                                uint8_t *out, size_t *len)
{
	const fzn_trusted_set_record_t *const h = fzn_node_trusted_halted(t);
	size_t i;

	if (!h || !by || !sign || !out || !len)
		return FZN_NODE_TRUSTED_NOT_ONE;
	for (i = 0; i < t->count && !(t->records[i].halt && memcmp(t->records[i].follows, t->now->id, FZN_TRUSTED_SET_ID_LEN) == 0
	                               && signed_by_key(&t->records[i], by));
	     i++)
		;
	if (i == t->count)
		return FZN_NODE_TRUSTED_NOT_ONE;
	/* ASKED FOR ALREADY, by another who pressed one: signed as well. */
	for (i = 0; i < t->count; i++)
		if (!t->records[i].founding && !t->records[i].halt && memcmp(t->records[i].follows, t->now->id, FZN_TRUSTED_SET_ID_LEN) == 0
		    && t->records[i].member_count == t->now->member_count && t->records[i].k == t->now->k && !t->records[i].gone_count
		    && same_members(&t->records[i], (const uint8_t (*)[FZN_PUBKEY_LEN])t->now->members, t->now->member_count))
			return sign_beside(t, i, by, sign, out, len);
	return as_it_is(t, 0, by, NULL, 0u, sign, out, len);
}

size_t fzn_node_trusted_settle_to(fzn_node_trusted_t *t, const uint8_t id[FZN_TRUSTED_SET_ID_LEN],
                                  int (*saved)(void *ctx, size_t row), void *ctx)
{
	const fzn_trusted_set_record_t *r = NULL;
	size_t i, n = 0;

	if (!t || !id || !saved)
		return 0;
	for (i = 0; i < t->count && !r; i++)
		if (memcmp(t->records[i].id, id, FZN_TRUSTED_SET_ID_LEN) == 0)
			r = &t->records[i];
	for (; r; r = fzn_trusted_set_before(t->records, t->count, r)) {
		const size_t at = (size_t)(r - t->records);
		fzn_node_trusted_row_t *const row = &t->rows[at];

		if (row->settled)
			continue;
		row->settled = 1;
		if (!saved(ctx, at)) {
			row->settled = 0;
			continue;
		}
		/* AS A ROW READ IS, sec 1868: settled by a thief's word alone is not. */
		t->records[at].settled = t->records[at].signature_count > 0u;
		n++;
	}
	return n;
}

int fzn_node_trusted_settled_id(const fzn_node_trusted_t *t, uint8_t id[FZN_TRUSTED_SET_ID_LEN])
{
	const fzn_trusted_set_record_t *r;

	for (r = t ? t->now : NULL; r; r = fzn_trusted_set_before(t->records, t->count, r))
		if (r->settled) {
			memcpy(id, r->id, FZN_TRUSTED_SET_ID_LEN);
			return 1;
		}
	return 0;
}

static int in_members(const fzn_trusted_set_record_t *r, const uint8_t *key)
{
	size_t i;

	for (i = 0; i < r->member_count; i++)
		if (memcmp(r->members + i * FZN_PUBKEY_LEN, key, FZN_PUBKEY_LEN) == 0)
			return 1;
	return 0;
}

int fzn_node_trusted_by(const fzn_node_trusted_t *t, const uint8_t key[FZN_PUBKEY_LEN], int gone, uint8_t by[FZN_PUBKEY_LEN])
{
	const fzn_trusted_set_record_t *r = t ? t->now : NULL;
	size_t steps, i;

	/* BACK FROM WHAT IS IN FORCE to the change it came by. */
	if (!r || in_members(r, key) == gone)
		return 0;
	for (steps = 0; steps <= t->count; steps++) {
		const fzn_trusted_set_record_t *before = NULL;

		for (i = 0; !r->founding && i < t->count && !before; i++)
			if (memcmp(t->records[i].id, r->follows, FZN_TRUSTED_SET_ID_LEN) == 0)
				before = &t->records[i];
		if (!before && gone)
			return 0; /* never was one, or before what is held */
		if (!before || in_members(before, key) == gone) {
			if (!r->signature_count)
				return 0;
			memcpy(by, r->signatures, FZN_PUBKEY_LEN);
			return 1;
		}
		r = before;
	}
	return 0;
}

size_t fzn_node_trusted_out_wants(const fzn_node_trusted_t *t, const uint8_t subject[FZN_PUBKEY_LEN], const uint8_t *by,
                                  int *by_signed)
{
	const fzn_trusted_set_record_t *was;
	size_t i, j, fewest = 0;

	if (by_signed)
		*by_signed = 0;
	if (!t || !t->now || !subject || !fzn_trusted_set_member(t->now, subject))
		return 0;
	for (i = 0; i < t->count; i++) {
		const fzn_trusted_set_record_t *const r = &t->records[i];
		size_t s = 0, wants;
		int mine = 0;

		if (r->founding || r->halt || fzn_trusted_set_member(r, subject) || !fzn_trusted_set_cut(r, subject))
			continue;
		/* FOLLOWING THE SET IN FORCE OR ONE BEFORE IT, which had `subject` in it: a removal
		 * goes before what it undoes (`fzn_node_trusted_make`). */
		for (was = t->now; was && memcmp(was->id, r->follows, FZN_TRUSTED_SET_ID_LEN) != 0;
		     was = fzn_trusted_set_before(t->records, t->count, was))
			;
		if (!was || !fzn_trusted_set_member(was, subject))
			continue;
		for (j = 0; j < r->signature_count; j++) {
			const uint8_t *const key = r->signatures + j * FZN_TRUSTED_SIGNATURE_LEN;

			if (fzn_trusted_set_member(was, key) && !fzn_trusted_set_fallback(was, key))
				s++;
			if (by && memcmp(key, by, FZN_PUBKEY_LEN) == 0)
				mine = 1;
		}
		wants = was->k > s ? (size_t)was->k - s : 1u;
		if (!fewest || wants < fewest)
			fewest = wants;
		if (by_signed && mine)
			*by_signed = 1;
	}
	return fewest;
}

size_t fzn_node_trusted_in_wants(const fzn_node_trusted_t *t, const uint8_t subject[FZN_PUBKEY_LEN])
{
	size_t i, j, fewest = 0;

	if (!t || !t->now || !subject || fzn_trusted_set_member(t->now, subject))
		return 0;
	for (i = 0; i < t->count; i++) {
		const fzn_trusted_set_record_t *const r = &t->records[i];
		size_t s = 0, wants;

		if (r->founding || r->halt || !fzn_trusted_set_member(r, subject)
		    || memcmp(r->follows, t->now->id, FZN_TRUSTED_SET_ID_LEN) != 0)
			continue;
		for (j = 0; j < r->signature_count; j++) {
			const uint8_t *const key = r->signatures + j * FZN_TRUSTED_SIGNATURE_LEN;

			s += (size_t)(fzn_trusted_set_member(t->now, key) && !fzn_trusted_set_fallback(t->now, key));
		}
		wants = t->now->k > s ? (size_t)t->now->k - s : 1u;
		if (!fewest || wants < fewest)
			fewest = wants;
	}
	return fewest;
}

void fzn_node_trusted_free(fzn_node_trusted_t *t)
{
	size_t i;

	if (!t)
		return;
	for (i = 0; i < t->count; i++) {
		free(t->rows[i].bytes);
		free(t->kept[i]);
	}
	free(t->rows);
	free(t->kept);
	free(t->records);
	memset(t, 0, sizeof(*t));
}
