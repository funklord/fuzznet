#include "asker_room.h"

#include "../constant_time/constant_time.h"

#include <stdlib.h>
#include <string.h>

#define COOKIE_EPOCH_MS 600000u
#define WHERE_MAX 128u

/* What of `row` is not made up at `now`. */
static uint64_t short_of(const fzn_asker_room_t *r, const fzn_asker_row_t *row, uint64_t now)
{
	const uint64_t since = now > row->at_ms ? now - row->at_ms : 0u;
	/* IN SECONDS FIRST where the product would not fit. */
	const uint64_t made = since > UINT64_MAX / (r->a_second + 1u) ? UINT64_MAX : since * r->a_second / 1000u;

	return row->spent > made ? row->spent - made : 0u;
}

int fzn_asker_room_has(const fzn_asker_room_t *r, const uint8_t who[32], uint64_t now_ms)
{
	size_t i;

	if (!r || !who)
		return 1;
	for (i = 0; i < r->n; i++)
		if (memcmp(r->row[i].who, who, sizeof(r->row[i].who)) == 0)
			return short_of(r, &r->row[i], now_ms) < r->burst;
	return 1;
}

int fzn_asker_room_any(const fzn_asker_room_t *r, uint64_t now_ms)
{
	size_t i;

	for (i = 0; r && i < r->n; i++)
		if (short_of(r, &r->row[i], now_ms) >= r->burst)
			return 1;
	return 0;
}

int fzn_asker_room_took(fzn_asker_room_t *r, const uint8_t who[32], uint64_t bytes, uint64_t now_ms)
{
	fzn_asker_row_t *to = NULL;
	uint64_t was;
	size_t i;

	if (!r || !who)
		return 0;
	for (i = 0; i < r->n; i++)
		if (memcmp(r->row[i].who, who, sizeof(r->row[i].who)) == 0) {
			to = &r->row[i];
			break;
		}
	for (i = 0; !to && i < r->n; i++)
		if (!short_of(r, &r->row[i], now_ms))
			to = &r->row[i];
	if (!to && r->n == r->cap) {
		const size_t cap = r->cap ? r->cap * 2u : 8u;
		fzn_asker_row_t *const row = cap > SIZE_MAX / sizeof(*row) ? NULL : realloc(r->row, cap * sizeof(*row));

		if (!row)
			return 0;
		r->row = row;
		r->cap = cap;
	}
	if (!to) {
		to = &r->row[r->n++];
		memset(to, 0, sizeof(*to));
	}
	was = memcmp(to->who, who, sizeof(to->who)) == 0 ? short_of(r, to, now_ms) : 0u;
	memcpy(to->who, who, sizeof(to->who));
	to->at_ms = now_ms;
	to->spent = bytes > UINT64_MAX - was ? UINT64_MAX : was + bytes;
	return 1;
}

void fzn_asker_room_free(fzn_asker_room_t *r)
{
	if (!r)
		return;
	free(r->row);
	r->row = NULL;
	r->n = r->cap = 0;
}

/* OF THE KEY FIRST, then what it is for, so neither kind of bytes is the other. */
static int proof_hash(const fzn_asker_proofs_t *p, const uint8_t who[32], const void *where, size_t where_len, uint64_t epoch,
                      uint8_t out[FZN_ASKER_COOKIE_LEN])
{
	uint8_t in[32 + 32 + 8 + WHERE_MAX];
	size_t i;

	if (!p || !p->hash || !who || !where || where_len > WHERE_MAX)
		return 0;
	memcpy(in, p->key, 32u);
	memcpy(in + 32, who, 32u);
	for (i = 0; i < 8u; i++)
		in[64 + i] = (uint8_t)(epoch >> (8u * i));
	memcpy(in + 72, where, where_len);
	return p->hash->hash(p->hash->ctx, out, FZN_ASKER_COOKIE_LEN, in, 72u + where_len) != 0;
}

void fzn_asker_cookie(const fzn_asker_proofs_t *p, const uint8_t who[32], const void *where, size_t where_len,
                      uint64_t now_ms, uint8_t cookie[FZN_ASKER_COOKIE_LEN])
{
	if (!proof_hash(p, who, where, where_len, now_ms / COOKIE_EPOCH_MS, cookie))
		memset(cookie, 0, FZN_ASKER_COOKIE_LEN);
}

static int lately(const fzn_asker_proved_t *row, uint64_t now_ms)
{
	return now_ms >= row->at_ms && now_ms - row->at_ms < FZN_ASKER_PROVED_MS;
}

int fzn_asker_cookie_back(fzn_asker_proofs_t *p, const uint8_t who[32], const void *where, size_t where_len,
                          uint64_t now_ms, const uint8_t cookie[FZN_ASKER_COOKIE_LEN])
{
	const uint64_t epoch = now_ms / COOKIE_EPOCH_MS;
	uint8_t was[FZN_ASKER_COOKIE_LEN], of[FZN_ASKER_COOKIE_LEN];
	fzn_asker_proved_t *to = NULL;
	size_t i;

	if (!cookie || !proof_hash(p, who, where, where_len, epoch, was))
		return 0;
	if (!fzn_ct_memeq(was, cookie, sizeof(was))
	    && (!epoch || !proof_hash(p, who, where, where_len, epoch - 1u, was) || !fzn_ct_memeq(was, cookie, sizeof(was))))
		return 0;
	if (!proof_hash(p, who, where, where_len, UINT64_MAX, of))
		return 0;
	for (i = 0; i < p->n; i++) {
		if (memcmp(p->row[i].of, of, sizeof(of)) == 0) {
			p->row[i].at_ms = now_ms;
			return 1;
		}
		if (!to && !lately(&p->row[i], now_ms))
			to = &p->row[i];
	}
	if (!to && p->n == p->cap) {
		const size_t cap = p->cap ? p->cap * 2u : 8u;
		fzn_asker_proved_t *const row = cap > SIZE_MAX / sizeof(*row) ? NULL : realloc(p->row, cap * sizeof(*row));

		if (!row)
			return 0;
		p->row = row;
		p->cap = cap;
	}
	if (!to)
		to = &p->row[p->n++];
	memcpy(to->of, of, sizeof(of));
	to->at_ms = now_ms;
	return 1;
}

int fzn_asker_proved(const fzn_asker_proofs_t *p, const uint8_t who[32], const void *where, size_t where_len, uint64_t now_ms)
{
	uint8_t of[FZN_ASKER_COOKIE_LEN];
	size_t i;

	if (!p || !p->n || !proof_hash(p, who, where, where_len, UINT64_MAX, of))
		return 0;
	for (i = 0; i < p->n; i++)
		if (memcmp(p->row[i].of, of, sizeof(of)) == 0)
			return lately(&p->row[i], now_ms);
	return 0;
}

void fzn_asker_proofs_free(fzn_asker_proofs_t *p)
{
	if (!p)
		return;
	free(p->row);
	p->row = NULL;
	p->n = p->cap = 0;
}
