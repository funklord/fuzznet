/* See metered.h. */

#include "metered.h"
#include "../wire/generated/metered_wire.h"

#include <stdlib.h>
#include <string.h>

/* THE WORDS ARE THE SCHEMA'S. */
#define SAME(a, b) typedef char same_##a[(int)(a) == (int)(b) ? 1 : -1]
SAME(FZN_METERED_UNKNOWN, FZN_METERED_WIRE_WORD_UNKNOWN);
SAME(FZN_METERED_FREE, FZN_METERED_WIRE_WORD_FREE);
SAME(FZN_METERED_PAID, FZN_METERED_WIRE_WORD_METERED);
SAME(FZN_METERED_BY_NOBODY, FZN_METERED_WIRE_WHY_NOBODY);
SAME(FZN_METERED_BY_SYSTEM, FZN_METERED_WIRE_WHY_SYSTEM);
SAME(FZN_METERED_BY_PROGRAM, FZN_METERED_WIRE_WHY_PROGRAM);
SAME(FZN_METERED_BY_CHOICE, FZN_METERED_WIRE_WHY_CHOSEN);
#undef SAME

int fzn_metered_by(const fzn_metered_t *m, fzn_metered_why_t *why)
{
	fzn_metered_why_t by = FZN_METERED_BY_NOBODY;
	fzn_metered_word_t word = FZN_METERED_UNKNOWN;

	if (m && m->chosen != FZN_METERED_UNKNOWN) {
		by = FZN_METERED_BY_CHOICE;
		word = m->chosen;
	} else if (m && m->program != FZN_METERED_UNKNOWN) {
		by = FZN_METERED_BY_PROGRAM;
		word = m->program;
	} else if (m && m->system != FZN_METERED_UNKNOWN) {
		by = FZN_METERED_BY_SYSTEM;
		word = m->system;
	}
	if (why)
		*why = by;
	return word == FZN_METERED_PAID;
}

int fzn_metered_judge(fzn_metered_t *m, uint64_t now_ms)
{
	const int is = fzn_metered_by(m, NULL);
	int changed;

	if (!m)
		return 0;
	changed = is != m->metered;
	if (changed || !m->since_ms)
		m->since_ms = now_ms ? now_ms : 1u;
	m->metered = is;
	if (!is)
		m->now = 0;
	return changed;
}

int fzn_metered_holding(const fzn_metered_t *m)
{
	return m && m->metered && !m->now;
}

int fzn_metered_waits(const fzn_metered_t *m, uint64_t length, uint64_t limit, int in_person)
{
	return !in_person && length > limit && fzn_metered_holding(m);
}

fzn_metered_host_t *fzn_metered_hosts_of(fzn_metered_hosts_t *h, const uint8_t key[FZN_PUBKEY_LEN])
{
	size_t i;

	for (i = 0; h && key && i < h->count; i++)
		if (memcmp(h->rows[i].key, key, FZN_PUBKEY_LEN) == 0)
			return &h->rows[i];
	return NULL;
}

int fzn_metered_hosts_note(fzn_metered_hosts_t *h, const uint8_t key[FZN_PUBKEY_LEN], uint64_t at_ms)
{
	fzn_metered_host_t *row;

	if (!h || !key)
		return -1;
	if ((row = fzn_metered_hosts_of(h, key)) != NULL) {
		row->at_ms = at_ms;
		return 0;
	}
	if (h->count == h->room) {
		const size_t room = h->room ? 2u * h->room : 4u;
		fzn_metered_host_t *more = realloc(h->rows, room * sizeof(*more));

		if (!more)
			return -1;
		h->rows = more;
		h->room = room;
	}
	row = &h->rows[h->count++];
	memset(row, 0, sizeof(*row));
	memcpy(row->key, key, FZN_PUBKEY_LEN);
	row->at_ms = at_ms;
	return 1;
}

int fzn_metered_hosts_forget(fzn_metered_hosts_t *h, const uint8_t key[FZN_PUBKEY_LEN])
{
	fzn_metered_host_t *row = fzn_metered_hosts_of(h, key);

	if (!row)
		return 0;
	*row = h->rows[--h->count];
	return 1;
}

size_t fzn_metered_hosts_expire(fzn_metered_hosts_t *h, uint64_t now_ms)
{
	size_t i = 0, gone = 0;

	while (h && i < h->count) {
		if (now_ms < h->rows[i].at_ms) {
			i++;
			continue;
		}
		h->rows[i] = h->rows[--h->count];
		gone++;
	}
	return gone;
}

void fzn_metered_hosts_free(fzn_metered_hosts_t *h)
{
	if (!h)
		return;
	free(h->rows);
	memset(h, 0, sizeof(*h));
}
