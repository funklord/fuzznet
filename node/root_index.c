#include "root_index.h"

#include <stdlib.h>
#include <string.h>

#include "../blob/blob.h"

static const uint8_t *row_at(const void *rows, size_t each, size_t i)
{
	return (const uint8_t *)rows + i * each;
}

static size_t falls_at(const fzn_root_index_t *x, const uint8_t *root)
{
	uint64_t h = x->seed, part;
	size_t i;

	for (i = 0; i + sizeof(part) <= FZN_BLOB_HASH_LEN; i += sizeof(part)) {
		memcpy(&part, root + i, sizeof(part));
		h = (h ^ part) * 0x9e3779b97f4a7c15u;
		h ^= h >> 32;
	}
	return (size_t)h & (x->room - 1u);
}

/* `root`'S SLOT, or the empty one it would take. */
static size_t slot_of(const fzn_root_index_t *x, const void *rows, size_t each, const uint8_t *root)
{
	size_t s = falls_at(x, root);

	while (x->places[s] && memcmp(row_at(rows, each, x->places[s] - 1u), root, FZN_BLOB_HASH_LEN) != 0)
		s = (s + 1u) & (x->room - 1u);
	return s;
}

size_t fzn_root_index_find(const fzn_root_index_t *x, const void *rows, size_t each, size_t n, const uint8_t *root)
{
	size_t i;

	if (!n)
		return SIZE_MAX;
	if (x->room) {
		i = x->places[slot_of(x, rows, each, root)];
		return i ? i - 1u : SIZE_MAX;
	}
	for (i = 0; i < n; i++)
		if (!memcmp(row_at(rows, each, i), root, FZN_BLOB_HASH_LEN))
			return i;
	return SIZE_MAX;
}

void fzn_root_index_free(fzn_root_index_t *x)
{
	free(x->places);
	memset(x, 0, sizeof(*x));
}

void fzn_root_index_made(fzn_root_index_t *x, const void *rows, size_t each, size_t n)
{
	size_t room = 64u, i;

	/* HALF EMPTY AT LEAST, and a quarter full once made. */
	while (room / 4u < n && room <= SIZE_MAX / 2u / sizeof(*x->places))
		room *= 2u;
	fzn_root_index_free(x);
	if (n >= UINT32_MAX || room / 4u < n || !(x->places = calloc(room, sizeof(*x->places))))
		return;
	x->room = room;
	x->seed = (uint64_t)(uintptr_t)x->places * 0xbf58476d1ce4e5b9u;
	for (i = 0; i < n; i++)
		x->places[slot_of(x, rows, each, row_at(rows, each, i))] = (uint32_t)i + 1u;
}

void fzn_root_index_added(fzn_root_index_t *x, const void *rows, size_t each, size_t n)
{
	if (!n)
		return;
	if (!x->room || x->room / 2u < n) {
		fzn_root_index_made(x, rows, each, n);
		return;
	}
	x->places[slot_of(x, rows, each, row_at(rows, each, n - 1u))] = (uint32_t)n;
}

void fzn_root_index_removed(fzn_root_index_t *x, const void *rows, size_t each, size_t n, size_t at)
{
	const size_t all = x->room - 1u;
	size_t hole, s;

	if (!x->room || at >= n)
		return;
	/* THE LAST'S NUMBER FIRST, while each row is still where its slot says. */
	hole = slot_of(x, rows, each, row_at(rows, each, at));
	s = slot_of(x, rows, each, row_at(rows, each, n - 1u));
	x->places[hole] = 0;
	/* THOSE AFTER IT BACK over the hole, where they fell at it or before it: an empty slot ends
	 * a search. */
	{
		size_t next = hole;

		for (;;) {
			size_t fell;

			next = (next + 1u) & all;
			if (!x->places[next])
				break;
			fell = falls_at(x, row_at(rows, each, x->places[next] - 1u));
			if (((next - fell) & all) < ((next - hole) & all))
				continue;
			x->places[hole] = x->places[next];
			x->places[next] = 0;
			if (s == next)
				s = hole;
			hole = next;
		}
	}
	if (at != n - 1u)
		x->places[s] = (uint32_t)at + 1u;
}
