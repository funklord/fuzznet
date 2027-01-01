#include "asker_room.h"

#include <stdlib.h>
#include <string.h>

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
