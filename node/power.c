/* See power.h. */
#include "power.h"

#include <stdlib.h>
#include <string.h>

#include "../wire/generated/power_row.h"
#include "../wire/generated/power_row_build.h"

#define ROW_MAX (FZN_POWER_ROW_POWER_ROW_SIZE_MIN + FZN_POWER_TEXT_MAX)

static int subject_of(const fzn_node_power_t *p, uint8_t kind, const uint8_t key[FZN_PUBKEY_LEN], uint8_t out[FZN_PUBKEY_LEN])
{
	uint8_t in[1u + FZN_PUBKEY_LEN];

	in[0] = kind;
	/* THE ESTATE'S HAS NO KEY IN ITS NAME, so there is one whichever it is. */
	if (kind == FZN_POWER_ESTATE)
		memset(in + 1, 0, FZN_PUBKEY_LEN);
	else
		memcpy(in + 1, key, FZN_PUBKEY_LEN);
	return p->hash->hash(p->hash->ctx, out, FZN_PUBKEY_LEN, in, sizeof(in));
}

static int save(const fzn_node_power_t *p, const fzn_power_t *r)
{
	uint8_t subject[FZN_PUBKEY_LEN], row[ROW_MAX];
	uint32_t wrote = 0;

	return subject_of(p, r->kind, r->key, subject)
	       && fzn_power_row_power_row_build(row, sizeof(row), 1u, r->kind, r->present, r->seen, r->at_s, r->key, r->by,
	                                        (const uint8_t *)r->text, (uint32_t)strlen(r->text), &wrote)
	                  == SITU_OK
	       && p->store->save(p->store->ctx, FZN_PERSIST_POWER, subject, row, wrote);
}

static void drop(fzn_node_power_t *p, size_t at)
{
	uint8_t subject[FZN_PUBKEY_LEN];

	if (subject_of(p, p->rows[at].kind, p->rows[at].key, subject))
		(void)p->store->remove(p->store->ctx, FZN_PERSIST_POWER, subject);
	p->rows[at] = p->rows[--p->count];
}

static fzn_power_t *room(fzn_node_power_t *p)
{
	if (p->count == p->room) {
		const size_t more = p->room ? p->room * 2u : 32u;
		fzn_power_t *const rows = realloc(p->rows, more * sizeof(*rows));

		if (!rows) {
			p->short_of = 1;
			return NULL;
		}
		p->rows = rows;
		p->room = more;
	}
	memset(&p->rows[p->count], 0, sizeof(p->rows[0]));
	return &p->rows[p->count++];
}

/* FROM WHERE THE LAST WAS, as a pass goes through them in the order of the one before. */
static fzn_power_t *find(fzn_node_power_t *p, uint8_t kind, const uint8_t key[FZN_PUBKEY_LEN])
{
	size_t i;

	for (i = 0; i < p->count; i++) {
		const size_t at = (p->next + i) % p->count;

		if (p->rows[at].kind == kind && memcmp(p->rows[at].key, key, FZN_PUBKEY_LEN) == 0) {
			p->next = at + 1u;
			return &p->rows[at];
		}
	}
	return NULL;
}

/* A ROW THAT DOES NOT READ is passed over: what it was of is met again and told, which
 * costs a word too many and loses none. */
static int load_one(void *arg, const uint8_t subject[FZN_PUBKEY_LEN])
{
	fzn_node_power_t *const p = arg;
	uint8_t row[ROW_MAX];
	size_t len = 0;
	uint32_t need = 0;
	situ_msg_t m;
	situ_view_t v;
	fzn_power_t *r;

	if (!p->store->load(p->store->ctx, FZN_PERSIST_POWER, subject, row, sizeof(row), &len)
	    || fzn_power_row_power_row_required(row, (uint32_t)len, &need) != SITU_OK || need != len)
		return 1;
	situ_msg_init(&m, row, (uint32_t)len);
	if (fzn_power_row_power_row_view(&m, 0u, (uint32_t)len, &v) != SITU_OK || fzn_power_row_power_row_validate(v) != SITU_OK
	    || !(r = room(p)))
		return 1;
	r->kind = fzn_power_row_power_row_kind_get(v);
	r->present = fzn_power_row_power_row_present_get(v);
	r->seen = fzn_power_row_power_row_seen_get(v);
	r->at_s = fzn_power_row_power_row_at_s_get(v);
	memcpy(r->key, fzn_power_row_power_row_key_ptr(v), FZN_PUBKEY_LEN);
	memcpy(r->by, fzn_power_row_power_row_by_ptr(v), FZN_PUBKEY_LEN);
	memcpy(r->text, fzn_power_row_power_row_text_ptr(v), fzn_power_row_power_row_text_len(v));
	return 1;
}

int fzn_node_power_begin(fzn_node_power_t *p, const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash,
                         const uint8_t estate[FZN_PUBKEY_LEN], uint64_t now_s)
{
	size_t i;

	if (!p || !store || !store->load || !store->save || !store->remove || !hash || !hash->hash || !estate || !now_s)
		return 0;
	p->store = store;
	p->hash = hash;
	p->now_s = now_s;
	p->short_of = 0;
	if (!p->since_s) {
		p->count = 0;
		if (!fzn_persist_each(store, FZN_PERSIST_POWER, load_one, p) || p->short_of)
			return 0;
		for (i = 0; i < p->count && p->rows[i].kind != FZN_POWER_ESTATE; i++)
			;
		if (i < p->count) {
			memcpy(p->estate, p->rows[i].key, FZN_PUBKEY_LEN);
			p->since_s = p->rows[i].at_s;
			p->rows[i] = p->rows[--p->count];
		}
	}
	if (!p->since_s || memcmp(p->estate, estate, FZN_PUBKEY_LEN) != 0) {
		fzn_power_t here;

		while (p->count)
			drop(p, p->count - 1u);
		memset(&here, 0, sizeof(here));
		here.present = here.seen = 1;
		here.at_s = now_s;
		memcpy(here.key, estate, FZN_PUBKEY_LEN);
		if (!save(p, &here)) {
			p->since_s = 0;
			return 0;
		}
		memcpy(p->estate, estate, FZN_PUBKEY_LEN);
		p->since_s = now_s;
	}
	for (i = 0; i < p->count; i++)
		p->rows[i].met = 0;
	p->next = 0;
	p->passing = 1;
	return 1;
}

void fzn_node_power_met(fzn_node_power_t *p, fzn_power_kind_t kind, const uint8_t key[FZN_PUBKEY_LEN], const char *text)
{
	fzn_power_t *r;
	const size_t len = text ? strlen(text) : 0u;
	char line[FZN_POWER_TEXT_MAX + 1u];

	if (!p->passing || kind == FZN_POWER_ESTATE)
		return;
	memset(line, 0, sizeof(line));
	if (len)
		memcpy(line, text, len < FZN_POWER_TEXT_MAX ? len : FZN_POWER_TEXT_MAX);
	r = find(p, (uint8_t)kind, key);
	if (!r) {
		if (!(r = room(p)))
			return;
		r->kind = (uint8_t)kind;
		memcpy(r->key, key, FZN_PUBKEY_LEN);
	}
	if (r->met)
		return;
	r->met = 1;
	/* CHANGED, which `end` sees: not there before, or there and saying something else. */
	if (!r->present || strcmp(r->text, line) != 0) {
		r->present = 0;
		memcpy(r->text, line, sizeof(line));
	}
}

size_t fzn_node_power_end(fzn_node_power_t *p, const uint8_t self[FZN_PUBKEY_LEN], uint64_t settle_s, fzn_power_who_t who, void *ctx)
{
	const int found = p->now_s < p->since_s + settle_s;
	size_t i, told = 0;

	if (!p->passing)
		return 0;
	p->passing = 0;
	/* SHORT OF MEMORY, what was not met may be there: read again next time. */
	if (p->short_of) {
		p->since_s = 0;
		return 0;
	}
	for (i = 0; i < p->count;) {
		fzn_power_t *const r = &p->rows[i];

		if (r->met == r->present) {
			if (!r->present && r->seen && (r->at_s < p->now_s && p->now_s - r->at_s > FZN_POWER_KEPT_S)) {
				drop(p, i);
				continue;
			}
			i++;
			continue;
		}
		if (!r->met && found) {
			drop(p, i);
			continue;
		}
		if (!who || !who(ctx, (fzn_power_kind_t)r->kind, r->key, !r->met, r->by))
			memset(r->by, 0, FZN_PUBKEY_LEN);
		r->present = r->met;
		r->at_s = found ? 0u : p->now_s;
		r->seen = found || memcmp(r->by, self, FZN_PUBKEY_LEN) == 0;
		told += !r->seen;
		/* NOT KEPT, it is told again after a restart, which is the better way to be wrong. */
		(void)save(p, r);
		i++;
	}
	return told;
}

size_t fzn_node_power_within(const fzn_node_power_t *p, uint64_t now_s, uint64_t span_s)
{
	size_t i, n = 0;

	for (i = 0; p && i < p->count; i++)
		n += p->rows[i].at_s && p->rows[i].at_s <= now_s && now_s - p->rows[i].at_s < span_s;
	return n;
}

const fzn_power_t *fzn_node_power_change(const fzn_node_power_t *p, size_t want)
{
	const fzn_power_t *last = NULL;
	size_t n, i;

	/* A FEW AT A TIME, and few there are: picked out one after another. */
	for (n = 0; n <= want; n++) {
		const fzn_power_t *next = NULL;

		for (i = 0; i < p->count; i++) {
			const fzn_power_t *const r = &p->rows[i];

			if (!r->at_s || (last && (r->at_s > last->at_s || (r->at_s == last->at_s && r <= last))))
				continue;
			if (!next || r->at_s > next->at_s)
				next = r;
		}
		if (!(last = next))
			return NULL;
	}
	return last;
}

size_t fzn_node_power_unseen(const fzn_node_power_t *p)
{
	size_t i, n = 0;

	for (i = 0; i < p->count; i++)
		n += p->rows[i].at_s && !p->rows[i].seen;
	return n;
}

size_t fzn_node_power_see(fzn_node_power_t *p, uint64_t at_s)
{
	size_t i, n = 0;

	for (i = 0; i < p->count; i++)
		if (p->rows[i].at_s && p->rows[i].at_s <= at_s && !p->rows[i].seen) {
			p->rows[i].seen = 1;
			(void)save(p, &p->rows[i]);
			n++;
		}
	return n;
}

void fzn_node_power_free(fzn_node_power_t *p)
{
	if (!p)
		return;
	free(p->rows);
	memset(p, 0, sizeof(*p));
}
