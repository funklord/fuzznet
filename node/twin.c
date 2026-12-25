/* Two hosts running as one: see twin.h. */

#include "twin.h"

#include <stdlib.h>
#include <string.h>

static fzn_twin_row_t *row_of(const fzn_twin_t *t, const uint8_t key[FZN_PUBKEY_LEN])
{
	size_t i;

	for (i = 0; t && i < t->used; i++)
		if (memcmp(t->rows[i].key, key, FZN_PUBKEY_LEN) == 0)
			return &t->rows[i];
	return NULL;
}

int fzn_twin_met(fzn_twin_t *t, const uint8_t key[FZN_PUBKEY_LEN], const uint8_t line[FZN_RECORD_ID_LEN],
                 uint64_t now_ms)
{
	fzn_twin_row_t *r;

	if (!t || !key || !line)
		return 0;
	if ((r = row_of(t, key)) != NULL) {
		/* MOVED ON since it was first met: the other line is written to still. */
		if (memcmp(r->line, line, FZN_RECORD_ID_LEN) != 0)
			r->moved_ms = now_ms;
		r->last_ms = now_ms;
		return 1;
	}
	if (t->used == t->cap) {
		const size_t grown = t->cap ? t->cap * 2u : 4u;
		fzn_twin_row_t *more;

		if (grown < t->cap || grown > SIZE_MAX / sizeof(*more) || !(more = realloc(t->rows, grown * sizeof(*more))))
			return 0;
		t->rows = more;
		t->cap = grown;
	}
	r = &t->rows[t->used++];
	memset(r, 0, sizeof(*r));
	memcpy(r->key, key, FZN_PUBKEY_LEN);
	memcpy(r->line, line, FZN_RECORD_ID_LEN);
	r->first_ms = r->last_ms = now_ms;
	return 1;
}

static void drop(fzn_twin_t *t, size_t i)
{
	t->rows[i] = t->rows[--t->used];
}

void fzn_twin_over(fzn_twin_t *t, const uint8_t key[FZN_PUBKEY_LEN])
{
	fzn_twin_row_t *r = key ? row_of(t, key) : NULL;

	if (r)
		drop(t, (size_t)(r - t->rows));
}

int fzn_twin_judged(const fzn_twin_t *t, size_t i, uint64_t now_ms, uint64_t apart_ms, uint64_t hold_ms)
{
	const fzn_twin_row_t *r;

	if (!t || i >= t->used)
		return 0;
	r = &t->rows[i];
	return r->moved_ms && r->moved_ms >= r->first_ms && r->moved_ms - r->first_ms >= apart_ms
	       && now_ms >= r->last_ms && now_ms - r->last_ms < hold_ms;
}

void fzn_twin_forget(fzn_twin_t *t, uint64_t now_ms, uint64_t hold_ms)
{
	size_t i = 0;

	while (t && i < t->used) {
		if (now_ms >= t->rows[i].last_ms && now_ms - t->rows[i].last_ms >= hold_ms)
			drop(t, i);
		else
			i++;
	}
}

void fzn_twin_free(fzn_twin_t *t)
{
	if (!t)
		return;
	free(t->rows);
	t->rows = NULL;
	t->used = t->cap = 0;
}

/* ---- a friend the only third, sec 2064 ----------------------------------- */

static int grow(void **rows, size_t *cap, size_t used, size_t size)
{
	size_t grown;
	void *more;

	if (used < *cap)
		return 1;
	grown = *cap ? *cap * 2u : 4u;
	if (grown < *cap || grown > SIZE_MAX / size || !(more = realloc(*rows, grown * size)))
		return 0;
	*rows = more;
	*cap = grown;
	return 1;
}

int fzn_twin_shown_swap(fzn_twin_shown_t *t, const uint8_t key[FZN_PUBKEY_LEN], const uint8_t *record, size_t len,
                        uint8_t *prev, size_t cap, size_t *prev_len)
{
	fzn_twin_shown_row_t *r = NULL;
	uint8_t *copy;
	size_t i;

	if (!t || !key || !record || !len || !prev || !prev_len)
		return 0;
	for (i = 0; i < t->used && !r; i++)
		if (memcmp(t->rows[i].key, key, FZN_PUBKEY_LEN) == 0)
			r = &t->rows[i];
	if (!(copy = malloc(len)))
		return 0;
	if (!r) {
		if (!grow((void **)&t->rows, &t->cap, t->used, sizeof(*t->rows))) {
			free(copy);
			return 0;
		}
		r = &t->rows[t->used++];
		memset(r, 0, sizeof(*r));
		memcpy(r->key, key, FZN_PUBKEY_LEN);
	}
	*prev_len = 0;
	if (r->record && r->len <= cap) {
		memcpy(prev, r->record, r->len);
		*prev_len = r->len;
	}
	memcpy(copy, record, len);
	free(r->record);
	r->record = copy;
	r->len = len;
	return 1;
}

void fzn_twin_shown_free(fzn_twin_shown_t *t)
{
	size_t i;

	if (!t)
		return;
	for (i = 0; i < t->used; i++)
		free(t->rows[i].record);
	free(t->rows);
	t->rows = NULL;
	t->used = t->cap = 0;
}

int fzn_twin_apart_met(fzn_twin_apart_t *t, const uint8_t key[FZN_PUBKEY_LEN], const uint8_t whose[FZN_PUBKEY_LEN],
                       uint64_t now_ms)
{
	fzn_twin_apart_row_t *r = NULL;
	size_t i;

	if (!t || !key || !whose)
		return 0;
	for (i = 0; i < t->used && !r; i++)
		if (memcmp(t->rows[i].key, key, FZN_PUBKEY_LEN) == 0)
			r = &t->rows[i];
	if (!r) {
		if (!grow((void **)&t->rows, &t->cap, t->used, sizeof(*t->rows)))
			return 0;
		r = &t->rows[t->used++];
		memset(r, 0, sizeof(*r));
		memcpy(r->key, key, FZN_PUBKEY_LEN);
		r->first_ms = now_ms;
	}
	memcpy(r->whose, whose, FZN_PUBKEY_LEN);
	r->last_ms = now_ms;
	return 1;
}

int fzn_twin_apart_judged(const fzn_twin_apart_t *t, size_t i, uint64_t now_ms, uint64_t apart_ms, uint64_t hold_ms)
{
	const fzn_twin_apart_row_t *r;

	if (!t || i >= t->used)
		return 0;
	r = &t->rows[i];
	return r->last_ms >= r->first_ms && r->last_ms - r->first_ms >= apart_ms && now_ms >= r->last_ms
	       && now_ms - r->last_ms < hold_ms;
}

void fzn_twin_apart_forget(fzn_twin_apart_t *t, uint64_t now_ms, uint64_t hold_ms)
{
	size_t i = 0;

	while (t && i < t->used) {
		if (now_ms >= t->rows[i].last_ms && now_ms - t->rows[i].last_ms >= hold_ms)
			t->rows[i] = t->rows[--t->used];
		else
			i++;
	}
}

void fzn_twin_apart_free(fzn_twin_apart_t *t)
{
	if (!t)
		return;
	free(t->rows);
	t->rows = NULL;
	t->used = t->cap = 0;
}
