/* A group's lines as a host holds them: project.md sec 629, and the header. */
#include "group_lines.h"

#include <stdlib.h>
#include <string.h>

#include "../wire/bytes.h"

const char *fzn_group_lines_err_str(fzn_group_lines_err_t err)
{
	switch (err) {
	case FZN_GROUP_LINES_OK:
		return "ok";
	case FZN_GROUP_LINES_ERR_MALFORMED:
		return "malformed";
	case FZN_GROUP_LINES_ERR_HELD:
		return "already held";
	case FZN_GROUP_LINES_ERR_GAP:
		return "the line before it is not held";
	case FZN_GROUP_LINES_ERR_ABSENT:
		return "no such line";
	case FZN_GROUP_LINES_ERR_BACKEND:
		return "the store refused";
	case FZN_GROUP_LINES_ERR_UNSAID:
		return "its host has not said it came that far";
	}
	return "unknown";
}

/* VERSION 2 CARRIES A BASE, sec 664; a version 1 head reads as base 0. */
#define HEAD_VERSION 2u
#define HEAD_LEN_V1 (1u + FZN_GROUP_ID_LEN + FZN_PUBKEY_LEN + 4u + 4u)
#define HEAD_LEN (HEAD_LEN_V1 + 4u)

/* A HIGH WATER: its version, what was said, and when. */
#define WATER_VERSION 1u
#define WATER_LEN (1u + 4u + 8u)
/* A CHECK'S ROW: its version, the place agreed up to, the run it was found in. */
#define CHECKED_VERSION 1u
#define CHECKED_LEN (1u + 4u + 8u)

/* A ROW'S SUBJECT: the hash of a label and the parts that name it. */
static int subject_of(const fzn_hash_ops_t *hash, char kind, const uint8_t *group,
                      const uint8_t *key, uint32_t n, uint8_t out[FZN_PUBKEY_LEN])
{
	uint8_t in[1u + FZN_GROUP_ID_LEN + FZN_PUBKEY_LEN + 4u];

	in[0] = (uint8_t)kind;
	memcpy(in + 1, group, FZN_GROUP_ID_LEN);
	memcpy(in + 1 + FZN_GROUP_ID_LEN, key, FZN_PUBKEY_LEN);
	fzn_put_be32(in + 1 + FZN_GROUP_ID_LEN + FZN_PUBKEY_LEN, n);
	return hash->hash(hash->ctx, out, FZN_PUBKEY_LEN, in, sizeof(in));
}

static int usable(const fzn_group_lines_t *l)
{
	return l && l->store && l->store->load && l->store->save && l->hash && l->hash->hash;
}

static int head_decode(const uint8_t *in, size_t len, fzn_group_line_head_t *out)
{
	if (!((len == HEAD_LEN && in[0] == HEAD_VERSION) || (len == HEAD_LEN_V1 && in[0] == 1u)))
		return 0;
	memcpy(out->group, in + 1, FZN_GROUP_ID_LEN);
	memcpy(out->host, in + 1 + FZN_GROUP_ID_LEN, FZN_PUBKEY_LEN);
	out->have = fzn_get_be32(in + 1 + FZN_GROUP_ID_LEN + FZN_PUBKEY_LEN);
	out->filed = fzn_get_be32(in + 1 + FZN_GROUP_ID_LEN + FZN_PUBKEY_LEN + 4u);
	out->base = len == HEAD_LEN ? fzn_get_be32(in + HEAD_LEN_V1) : 0u;
	return out->filed <= out->have && out->base <= out->have;
}

static fzn_group_lines_err_t head_save(const fzn_group_lines_t *l, const fzn_group_line_head_t *h)
{
	uint8_t bytes[HEAD_LEN], subject[FZN_PUBKEY_LEN];

	bytes[0] = HEAD_VERSION;
	memcpy(bytes + 1, h->group, FZN_GROUP_ID_LEN);
	memcpy(bytes + 1 + FZN_GROUP_ID_LEN, h->host, FZN_PUBKEY_LEN);
	fzn_put_be32(bytes + 1 + FZN_GROUP_ID_LEN + FZN_PUBKEY_LEN, h->have);
	fzn_put_be32(bytes + 1 + FZN_GROUP_ID_LEN + FZN_PUBKEY_LEN + 4u, h->filed);
	fzn_put_be32(bytes + HEAD_LEN_V1, h->base);
	if (!subject_of(l->hash, 'h', h->group, h->host, 0u, subject)
	    || !l->store->save(l->store->ctx, FZN_PERSIST_GROUP_LINE_HEAD, subject, bytes,
	                       sizeof(bytes)))
		return FZN_GROUP_LINES_ERR_BACKEND;
	return FZN_GROUP_LINES_OK;
}

fzn_group_lines_err_t fzn_group_lines_head(const fzn_group_lines_t *l,
                                           const uint8_t group[FZN_GROUP_ID_LEN],
                                           const uint8_t host[FZN_PUBKEY_LEN],
                                           fzn_group_line_head_t *out)
{
	uint8_t bytes[HEAD_LEN], subject[FZN_PUBKEY_LEN];
	size_t n = 0;

	/* NB: `bytes` is a version 2 head's size, which a version 1 fits. */
	if (!usable(l) || !group || !host || !out)
		return FZN_GROUP_LINES_ERR_MALFORMED;
	memset(out, 0, sizeof(*out));
	memcpy(out->group, group, FZN_GROUP_ID_LEN);
	memcpy(out->host, host, FZN_PUBKEY_LEN);
	if (!subject_of(l->hash, 'h', group, host, 0u, subject))
		return FZN_GROUP_LINES_ERR_BACKEND;
	if (!l->store->load(l->store->ctx, FZN_PERSIST_GROUP_LINE_HEAD, subject, bytes, sizeof(bytes),
	                    &n))
		return FZN_GROUP_LINES_OK;
	return head_decode(bytes, n, out) ? FZN_GROUP_LINES_OK : FZN_GROUP_LINES_ERR_BACKEND;
}

/* THE HEADS OF ONE GROUP, walked from every group's, sec 913. */
struct heads_walk {
	const fzn_group_lines_t *l;
	const uint8_t *group;
	fzn_group_line_head_t *out;
	size_t cap, count;
};

static int head_walked(void *arg, const uint8_t subject[FZN_PUBKEY_LEN])
{
	struct heads_walk *w = arg;
	uint8_t bytes[HEAD_LEN];
	size_t len = 0;

	if (w->l->store->load(w->l->store->ctx, FZN_PERSIST_GROUP_LINE_HEAD, subject, bytes,
	                      sizeof(bytes), &len)
	    && head_decode(bytes, len, &w->out[w->count])
	    && memcmp(w->out[w->count].group, w->group, FZN_GROUP_ID_LEN) == 0)
		w->count++;
	return w->count < w->cap;
}

fzn_group_lines_err_t fzn_group_lines_heads(const fzn_group_lines_t *l,
                                            const uint8_t group[FZN_GROUP_ID_LEN],
                                            fzn_group_line_head_t *out, size_t cap,
                                            size_t *count)
{
	struct heads_walk w;

	if (!usable(l) || !group || !out || !count)
		return FZN_GROUP_LINES_ERR_MALFORMED;
	*count = 0;
	if (!cap)
		return FZN_GROUP_LINES_OK;
	w.l = l;
	w.group = group;
	w.out = out;
	w.cap = cap;
	w.count = 0;
	if (!fzn_persist_each(l->store, FZN_PERSIST_GROUP_LINE_HEAD, head_walked, &w))
		return FZN_GROUP_LINES_ERR_BACKEND;
	*count = w.count;
	return FZN_GROUP_LINES_OK;
}

fzn_group_lines_err_t fzn_group_lines_water(const fzn_group_lines_t *l,
                                            const uint8_t group[FZN_GROUP_ID_LEN],
                                            const uint8_t host[FZN_PUBKEY_LEN],
                                            fzn_group_line_water_t *out)
{
	uint8_t bytes[WATER_LEN], subject[FZN_PUBKEY_LEN];
	size_t n = 0;

	if (!usable(l) || !group || !host || !out)
		return FZN_GROUP_LINES_ERR_MALFORMED;
	if (!subject_of(l->hash, 'w', group, host, 0u, subject))
		return FZN_GROUP_LINES_ERR_BACKEND;
	if (!l->store->load(l->store->ctx, FZN_PERSIST_GROUP_LINE_WATER, subject, bytes, sizeof(bytes),
	                    &n))
		return FZN_GROUP_LINES_ERR_ABSENT;
	if (n != WATER_LEN || bytes[0] != WATER_VERSION)
		return FZN_GROUP_LINES_ERR_BACKEND;
	out->have = fzn_get_be32(bytes + 1);
	out->at = fzn_get_be64(bytes + 5);
	return FZN_GROUP_LINES_OK;
}

static int head_order(const void *a, const void *b)
{
	return memcmp(((const fzn_group_line_head_t *)a)->host,
	              ((const fzn_group_line_head_t *)b)->host, FZN_PUBKEY_LEN);
}

void fzn_group_lines_sort(fzn_group_line_head_t *heads, size_t n)
{
	if (heads && n > 1u)
		qsort(heads, n, sizeof(*heads), head_order);
}

size_t fzn_group_lines_page(const fzn_group_line_head_t *heads, size_t n, size_t per_page,
                            size_t page, size_t *first, fzn_group_lines_range_t *range)
{
	size_t at, count;

	memset(range, 0, sizeof(*range));
	*first = 0;
	if (per_page == 0u)
		per_page = 1u;
	if (per_page > FZN_GROUP_LINES_PAGE_MAX)
		per_page = FZN_GROUP_LINES_PAGE_MAX;
	if (!heads)
		n = 0;
	if (n == 0u || page > (n - 1u) / per_page) {
		/* NO HEADS: page 0 stands for every key. Past the last: none. */
		range->end = page == 0u;
		if (!range->end)
			memset(range->hi, 0, sizeof(range->hi));
		return 0;
	}
	at = page * per_page;
	count = n - at < per_page ? n - at : per_page;
	*first = at;
	if (page > 0u)
		memcpy(range->lo, heads[at].host, FZN_PUBKEY_LEN);
	if (at + count >= n)
		range->end = 1;
	else
		memcpy(range->hi, heads[at + count].host, FZN_PUBKEY_LEN);
	return count;
}

int fzn_group_lines_in_range(const fzn_group_lines_range_t *range,
                             const uint8_t host[FZN_PUBKEY_LEN])
{
	return memcmp(host, range->lo, FZN_PUBKEY_LEN) >= 0
	       && (range->end || memcmp(host, range->hi, FZN_PUBKEY_LEN) < 0);
}

int fzn_group_lines_named_ok(const uint8_t *named, size_t entries,
                             const fzn_group_lines_range_t *range)
{
	size_t k;

	for (k = 0; k < entries; k++) {
		const uint8_t *e = named + k * FZN_GROUP_LINES_NAMED_LEN;

		if (!fzn_group_lines_in_range(range, e)
		    || (k > 0u && memcmp(e - FZN_GROUP_LINES_NAMED_LEN, e, FZN_PUBKEY_LEN) >= 0))
			return 0;
	}
	return 1;
}

int fzn_group_lines_named(const uint8_t *named, size_t entries,
                          const uint8_t host[FZN_PUBKEY_LEN], uint32_t *have)
{
	size_t lo = 0, hi = entries;

	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2u;
		const uint8_t *e = named + mid * FZN_GROUP_LINES_NAMED_LEN;
		int c = memcmp(host, e, FZN_PUBKEY_LEN);

		if (c == 0) {
			*have = fzn_get_be32(e + FZN_PUBKEY_LEN);
			return 1;
		}
		if (c < 0)
			hi = mid;
		else
			lo = mid + 1u;
	}
	return 0;
}

int fzn_group_lines_water_said(const uint8_t *named, size_t entries,
                               const fzn_group_lines_range_t *range,
                               const uint8_t self[FZN_PUBKEY_LEN], uint32_t *have)
{
	*have = 0;
	if (!fzn_group_lines_in_range(range, self))
		return 0;
	(void)fzn_group_lines_named(named, entries, self, have);
	return 1;
}

fzn_group_lines_err_t fzn_group_lines_water_keep(const fzn_group_lines_t *l,
                                                 const uint8_t group[FZN_GROUP_ID_LEN],
                                                 const uint8_t host[FZN_PUBKEY_LEN],
                                                 uint32_t have, uint64_t at)
{
	uint8_t bytes[WATER_LEN], subject[FZN_PUBKEY_LEN];
	fzn_group_line_water_t was;

	if (!usable(l) || !group || !host)
		return FZN_GROUP_LINES_ERR_MALFORMED;
	if (fzn_group_lines_water(l, group, host, &was) == FZN_GROUP_LINES_OK && was.have == have)
		return FZN_GROUP_LINES_OK;
	bytes[0] = WATER_VERSION;
	fzn_put_be32(bytes + 1, have);
	fzn_put_be64(bytes + 5, at);
	if (!subject_of(l->hash, 'w', group, host, 0u, subject)
	    || !l->store->save(l->store->ctx, FZN_PERSIST_GROUP_LINE_WATER, subject, bytes,
	                       sizeof(bytes)))
		return FZN_GROUP_LINES_ERR_BACKEND;
	return FZN_GROUP_LINES_OK;
}

void fzn_group_lines_water_forget(const fzn_group_lines_t *l,
                                  const uint8_t group[FZN_GROUP_ID_LEN],
                                  const uint8_t host[FZN_PUBKEY_LEN])
{
	uint8_t subject[FZN_PUBKEY_LEN];

	if (usable(l) && group && host && l->store->remove
	    && subject_of(l->hash, 'w', group, host, 0u, subject))
		(void)l->store->remove(l->store->ctx, FZN_PERSIST_GROUP_LINE_WATER, subject);
	if (usable(l) && group && host && l->store->remove && subject_of(l->hash, 'c', group, host, 0u, subject))
		(void)l->store->remove(l->store->ctx, FZN_PERSIST_GROUP_LINE_WATER, subject);
	if (usable(l) && group && host && l->store->remove && subject_of(l->hash, 'n', group, host, 0u, subject))
		(void)l->store->remove(l->store->ctx, FZN_PERSIST_GROUP_LINE_WATER, subject);
}

fzn_group_lines_err_t fzn_group_lines_checked(const fzn_group_lines_t *l, const uint8_t group[FZN_GROUP_ID_LEN],
                                              const uint8_t host[FZN_PUBKEY_LEN], fzn_group_line_checked_t *out)
{
	uint8_t bytes[CHECKED_LEN], subject[FZN_PUBKEY_LEN];
	size_t n = 0;

	if (!usable(l) || !group || !host || !out)
		return FZN_GROUP_LINES_ERR_MALFORMED;
	if (!subject_of(l->hash, 'c', group, host, 0u, subject))
		return FZN_GROUP_LINES_ERR_BACKEND;
	if (!l->store->load(l->store->ctx, FZN_PERSIST_GROUP_LINE_WATER, subject, bytes, sizeof(bytes), &n))
		return FZN_GROUP_LINES_ERR_ABSENT;
	if (n != CHECKED_LEN || bytes[0] != CHECKED_VERSION)
		return FZN_GROUP_LINES_ERR_BACKEND;
	out->agreed = fzn_get_be32(bytes + 1);
	out->run = fzn_get_be64(bytes + 5);
	return FZN_GROUP_LINES_OK;
}

fzn_group_lines_err_t fzn_group_lines_checked_keep(const fzn_group_lines_t *l, const uint8_t group[FZN_GROUP_ID_LEN],
                                                   const uint8_t host[FZN_PUBKEY_LEN], uint32_t agreed, uint64_t run)
{
	uint8_t bytes[CHECKED_LEN], subject[FZN_PUBKEY_LEN];
	fzn_group_line_checked_t was;

	if (!usable(l) || !group || !host)
		return FZN_GROUP_LINES_ERR_MALFORMED;
	if (fzn_group_lines_checked(l, group, host, &was) == FZN_GROUP_LINES_OK && was.agreed == agreed && was.run == run)
		return FZN_GROUP_LINES_OK;
	bytes[0] = CHECKED_VERSION;
	fzn_put_be32(bytes + 1, agreed);
	fzn_put_be64(bytes + 5, run);
	if (!subject_of(l->hash, 'c', group, host, 0u, subject)
	    || !l->store->save(l->store->ctx, FZN_PERSIST_GROUP_LINE_WATER, subject, bytes, sizeof(bytes)))
		return FZN_GROUP_LINES_ERR_BACKEND;
	return FZN_GROUP_LINES_OK;
}

/* ---- how far a host said it has numbered, sec 2203 ----------------------- */

fzn_group_lines_err_t fzn_group_lines_last(const fzn_group_lines_t *l, const uint8_t group[FZN_GROUP_ID_LEN],
                                           const uint8_t host[FZN_PUBKEY_LEN], uint8_t bytes[FZN_GROUP_LAST_LEN],
                                           fzn_group_last_t *out)
{
	uint8_t row[FZN_GROUP_LAST_LEN], subject[FZN_PUBKEY_LEN];
	size_t n = 0;

	if (!usable(l) || !group || !host || !out)
		return FZN_GROUP_LINES_ERR_MALFORMED;
	if (!subject_of(l->hash, 'n', group, host, 0u, subject))
		return FZN_GROUP_LINES_ERR_BACKEND;
	if (!l->store->load(l->store->ctx, FZN_PERSIST_GROUP_LINE_WATER, subject, row, sizeof(row), &n))
		return FZN_GROUP_LINES_ERR_ABSENT;
	if (!fzn_group_last_read(row, n, NULL, out))
		return FZN_GROUP_LINES_ERR_BACKEND;
	if (bytes)
		memcpy(bytes, row, sizeof(row));
	return FZN_GROUP_LINES_OK;
}

/* HOW FAR `host` MAY HAVE NUMBERED: as it said, or what is believed of one that says nothing. */
static uint32_t numbered_to(const fzn_group_lines_t *l, const uint8_t *group, const uint8_t *host)
{
	fzn_group_last_t said;

	return fzn_group_lines_last(l, group, host, NULL, &said) == FZN_GROUP_LINES_OK
	                       && said.last > FZN_GROUP_LINES_UNSAID_MAX
	               ? said.last
	               : FZN_GROUP_LINES_UNSAID_MAX;
}

/* EVERY LINE OF `h`'s PAST `to` LET GO. */
static fzn_group_lines_err_t drop_past(const fzn_group_lines_t *l, fzn_group_line_head_t *h, uint32_t to, size_t *dropped)
{
	uint8_t subject[FZN_PUBKEY_LEN];
	const uint32_t had = h->have;
	uint32_t s = h->base > to ? h->base : to;
	fzn_group_lines_err_t err;

	h->have = to;
	h->filed = h->filed < to ? h->filed : to;
	h->base = h->base <= to ? h->base : to;
	/* THE HEAD FIRST: a stop here leaves lines no head names, which the true ones replace. */
	err = head_save(l, h);
	for (s++; err == FZN_GROUP_LINES_OK && s <= had; s++) {
		if (!subject_of(l->hash, 'l', h->group, h->host, s, subject)
		    || !l->store->remove(l->store->ctx, FZN_PERSIST_GROUP_LINE, subject))
			return FZN_GROUP_LINES_ERR_BACKEND;
		(*dropped)++;
	}
	return err;
}

fzn_group_lines_err_t fzn_group_lines_ask_again(const fzn_group_lines_t *l, const uint8_t group[FZN_GROUP_ID_LEN],
                                                const uint8_t host[FZN_PUBKEY_LEN], uint32_t n, size_t *dropped)
{
	fzn_group_line_head_t h;
	fzn_group_lines_err_t err;

	if (!usable(l) || !l->store->remove || !group || !host || !dropped || !n)
		return FZN_GROUP_LINES_ERR_MALFORMED;
	*dropped = 0;
	err = fzn_group_lines_head(l, group, host, &h);
	if (err != FZN_GROUP_LINES_OK || n > h.have || n <= h.base)
		return err;
	return drop_past(l, &h, n - 1u, dropped);
}

uint32_t fzn_group_lines_gone_to(const fzn_group_lines_t *l, const fzn_group_line_head_t *head,
                                 int (*gone)(void *ctx, uint64_t stime), void *ctx)
{
	static uint8_t bytes[FZN_GROUP_LINE_MAX];
	static fzn_group_line_t line;
	uint32_t s, upto = head->base;
	size_t len;
	int is;

	for (s = head->base + 1u; s <= head->have && s; s++) {
		len = 0;
		if (fzn_group_lines_get(l, head->group, head->host, s, bytes, sizeof(bytes), &len) != FZN_GROUP_LINES_OK
		    || fzn_group_line_peek(bytes, len, &line) != FZN_GROUP_LINE_OK)
			break;
		is = gone(ctx, line.stime);
		if (!is)
			break;
		if (is > 0)
			upto = s;
	}
	return upto;
}

/* LINES HELD PAST WHAT THEIR HOST SAID, looked at against its word `said`. */
static fzn_group_lines_err_t claimed_drop(const fzn_group_lines_t *l, const fzn_group_last_t *said, size_t *dropped)
{
	static uint8_t bytes[FZN_GROUP_LINE_MAX];
	static fzn_group_line_t line;
	fzn_group_line_head_t h;
	fzn_group_lines_err_t err = fzn_group_lines_head(l, said->group, said->host, &h);
	uint32_t to = said->last;
	size_t len = 0;

	if (err != FZN_GROUP_LINES_OK || h.have <= said->last)
		return err;
	/* PASSED OVER ITS LAST: what was below is not here to go on from. */
	if (h.base > said->last)
		to = 0;
	/* ONE IT WROTE SINCE, and an older host passed on without the newer word. */
	else if (fzn_group_lines_get(l, said->group, said->host, said->last + 1u, bytes, sizeof(bytes), &len)
	                 == FZN_GROUP_LINES_OK
	         && fzn_group_line_peek(bytes, len, &line) == FZN_GROUP_LINE_OK && line.stime > said->at)
		return FZN_GROUP_LINES_OK;
	return drop_past(l, &h, to, dropped);
}

fzn_group_lines_err_t fzn_group_lines_last_take(const fzn_group_lines_t *l, const uint8_t *bytes, size_t len,
                                                const fzn_sign_ops_t *sign, const uint8_t self[FZN_PUBKEY_LEN],
                                                size_t *dropped)
{
	fzn_group_last_t said, kept;
	uint8_t subject[FZN_PUBKEY_LEN];

	if (dropped)
		*dropped = 0;
	if (!usable(l) || !l->store->remove || !sign || !self || !dropped || !fzn_group_last_read(bytes, len, NULL, &said))
		return FZN_GROUP_LINES_ERR_MALFORMED;
	/* NO FURTHER THAN THE ONE KEPT: old news, and not worth a signature's check. */
	if (fzn_group_lines_last(l, said.group, said.host, NULL, &kept) == FZN_GROUP_LINES_OK && kept.last >= said.last)
		return FZN_GROUP_LINES_OK;
	if (!fzn_group_last_read(bytes, len, sign, &said))
		return FZN_GROUP_LINES_ERR_MALFORMED;
	if (memcmp(said.host, self, FZN_PUBKEY_LEN) != 0) {
		const fzn_group_lines_err_t err = claimed_drop(l, &said, dropped);

		/* THE WORD IS KEPT LAST: a stop before it has the lines looked at again. */
		if (err != FZN_GROUP_LINES_OK)
			return err;
	}
	return subject_of(l->hash, 'n', said.group, said.host, 0u, subject)
	                       && l->store->save(l->store->ctx, FZN_PERSIST_GROUP_LINE_WATER, subject, bytes, len)
	               ? FZN_GROUP_LINES_OK
	               : FZN_GROUP_LINES_ERR_BACKEND;
}

fzn_group_lines_err_t fzn_group_lines_given(const fzn_group_lines_t *l, uint32_t n, const uint8_t *bytes, size_t len,
                                            int first, int by_writer)
{
	static fzn_group_line_t peeked;
	fzn_group_line_head_t h;
	fzn_group_last_t said;
	fzn_group_lines_err_t err;

	if (!usable(l) || !bytes || fzn_group_line_peek(bytes, len, &peeked) != FZN_GROUP_LINE_OK)
		return FZN_GROUP_LINES_ERR_MALFORMED;
	err = fzn_group_lines_head(l, peeked.group, peeked.host, &h);
	if (err != FZN_GROUP_LINES_OK)
		return err;
	if (n > h.have && !by_writer) {
		uint32_t to = FZN_GROUP_LINES_UNSAID_MAX;

		if (fzn_group_lines_last(l, peeked.group, peeked.host, NULL, &said) == FZN_GROUP_LINES_OK) {
			to = said.last;
			if (n == h.have + 1u)
				to = to > UINT32_MAX - FZN_GROUP_LINES_PAST_MAX ? UINT32_MAX : to + FZN_GROUP_LINES_PAST_MAX;
		}
		if (n > to)
			return FZN_GROUP_LINES_ERR_UNSAID;
	}
	return (first ? fzn_group_lines_put_from : fzn_group_lines_put)(l, n, bytes, len);
}

fzn_group_lines_err_t fzn_group_lines_put(const fzn_group_lines_t *l, uint32_t n,
                                          const uint8_t *bytes, size_t len)
{
	static fzn_group_line_t peeked;
	fzn_group_line_head_t h;
	uint8_t subject[FZN_PUBKEY_LEN];
	fzn_group_lines_err_t err;

	if (!usable(l) || !bytes || n == 0u
	    || fzn_group_line_peek(bytes, len, &peeked) != FZN_GROUP_LINE_OK)
		return FZN_GROUP_LINES_ERR_MALFORMED;
	err = fzn_group_lines_head(l, peeked.group, peeked.host, &h);
	if (err != FZN_GROUP_LINES_OK)
		return err;
	if (n <= h.have)
		return FZN_GROUP_LINES_ERR_HELD;
	if (n != h.have + 1u)
		return FZN_GROUP_LINES_ERR_GAP;
	/* THE LINE FIRST, then the head: a head never names a line not held. */
	if (!subject_of(l->hash, 'l', peeked.group, peeked.host, n, subject)
	    || !l->store->save(l->store->ctx, FZN_PERSIST_GROUP_LINE, subject, bytes, len))
		return FZN_GROUP_LINES_ERR_BACKEND;
	h.have = n;
	return head_save(l, &h);
}

fzn_group_lines_err_t fzn_group_lines_trim(const fzn_group_lines_t *l,
                                           const uint8_t group[FZN_GROUP_ID_LEN],
                                           const uint8_t host[FZN_PUBKEY_LEN], uint32_t upto,
                                           size_t *removed)
{
	fzn_group_line_head_t h;
	uint8_t subject[FZN_PUBKEY_LEN];
	fzn_group_lines_err_t err;
	uint32_t s;

	if (removed)
		*removed = 0;
	if (!usable(l) || !group || !host || !l->store->remove)
		return FZN_GROUP_LINES_ERR_MALFORMED;
	err = fzn_group_lines_head(l, group, host, &h);
	if (err != FZN_GROUP_LINES_OK || upto <= h.base)
		return err;
	/* THE LINES FIRST, then the head, sec 746, as a conversation's trim
	 * removes a row before saving its head (sec 523): the text goes
	 * whatever happens after. The head was saved first, so a head never
	 * named a line it would serve and not find; but a removal refused, or
	 * a crash between, left lines below the base, which no later trim
	 * reaches, and their text stayed past its rule for good. Now such a
	 * crash leaves the old base naming lines gone, ABSENT as a line not
	 * yet held is, and the next trim starts from it again. */
	{
		uint32_t from = h.base + 1u, held_to = h.have < upto ? h.have : upto;

		/* THE LINES HELD BETWEEN the old base and `upto`, and no others. */
		for (s = from; s <= held_to; s++) {
			if (!subject_of(l->hash, 'l', group, host, s, subject))
				return FZN_GROUP_LINES_ERR_BACKEND;
			if (!l->store->remove(l->store->ctx, FZN_PERSIST_GROUP_LINE, subject))
				return FZN_GROUP_LINES_ERR_BACKEND;
			if (removed)
				(*removed)++;
		}
		h.base = upto;
		if (h.have < upto)
			h.have = upto;
		if (h.filed < upto)
			h.filed = upto;
		err = head_save(l, &h);
		if (err != FZN_GROUP_LINES_OK)
			return err;
	}
	return FZN_GROUP_LINES_OK;
}

fzn_group_lines_err_t fzn_group_lines_put_from(const fzn_group_lines_t *l, uint32_t n,
                                               const uint8_t *bytes, size_t len)
{
	static fzn_group_line_t peeked;
	fzn_group_line_head_t h;
	fzn_group_lines_err_t err;

	if (!usable(l) || !bytes || n == 0u
	    || fzn_group_line_peek(bytes, len, &peeked) != FZN_GROUP_LINE_OK)
		return FZN_GROUP_LINES_ERR_MALFORMED;
	err = fzn_group_lines_head(l, peeked.group, peeked.host, &h);
	if (err != FZN_GROUP_LINES_OK)
		return err;
	if (n > h.have + 1u) {
		err = fzn_group_lines_trim(l, peeked.group, peeked.host, n - 1u, NULL);
		if (err != FZN_GROUP_LINES_OK)
			return err;
	}
	return fzn_group_lines_put(l, n, bytes, len);
}

fzn_group_lines_err_t fzn_group_lines_get(const fzn_group_lines_t *l,
                                          const uint8_t group[FZN_GROUP_ID_LEN],
                                          const uint8_t host[FZN_PUBKEY_LEN], uint32_t n,
                                          uint8_t *out, size_t cap, size_t *len)
{
	uint8_t subject[FZN_PUBKEY_LEN];

	if (!usable(l) || !group || !host || !out || !len)
		return FZN_GROUP_LINES_ERR_MALFORMED;
	if (!subject_of(l->hash, 'l', group, host, n, subject)
	    || !l->store->load(l->store->ctx, FZN_PERSIST_GROUP_LINE, subject, out, cap, len))
		return FZN_GROUP_LINES_ERR_ABSENT;
	return FZN_GROUP_LINES_OK;
}

/* WHETHER line `id` of `host`'s is held at a place past `n`. */
static int held_after(const fzn_group_lines_t *l, const fzn_group_line_head_t *h, uint32_t n,
                      const uint8_t id[FZN_GROUP_LINE_ID_LEN])
{
	static uint8_t bytes[FZN_GROUP_LINE_MAX];
	static fzn_group_line_t at;
	size_t len = 0;
	uint32_t s;

	for (s = h->have; s > n; s--)
		if (fzn_group_lines_get(l, h->group, h->host, s, bytes, sizeof(bytes), &len) == FZN_GROUP_LINES_OK
		    && fzn_group_line_peek(bytes, len, &at) == FZN_GROUP_LINE_OK
		    && memcmp(at.id, id, FZN_GROUP_LINE_ID_LEN) == 0)
			return 1;
	return 0;
}

/* WHICH OF `given` ARE HELD at any place of `h`, by their ids: each line held is read once. */
static void mark_held(const fzn_group_lines_t *l, const fzn_group_line_head_t *h, fzn_group_line_given_t *given, size_t count)
{
	static uint8_t bytes[FZN_GROUP_LINE_MAX];
	static fzn_group_line_t at, theirs;
	size_t i, len = 0;
	uint32_t s;

	for (s = h->base + 1u; s <= h->have && s; s++) {
		if (fzn_group_lines_get(l, h->group, h->host, s, bytes, sizeof(bytes), &len) != FZN_GROUP_LINES_OK
		    || fzn_group_line_peek(bytes, len, &at) != FZN_GROUP_LINE_OK)
			continue;
		for (i = 0; i < count; i++)
			if (!given[i].held && fzn_group_line_peek(given[i].bytes, given[i].len, &theirs) == FZN_GROUP_LINE_OK
			    && memcmp(at.id, theirs.id, FZN_GROUP_LINE_ID_LEN) == 0)
				given[i].held = 1;
	}
}

fzn_group_lines_err_t fzn_group_lines_own_back(const fzn_group_lines_t *l, const uint8_t group[FZN_GROUP_ID_LEN],
                                               const uint8_t self[FZN_PUBKEY_LEN], fzn_group_line_given_t *given,
                                               size_t count, uint32_t served, size_t *taken, size_t *again)
{
	static uint8_t bytes[FZN_GROUP_LINE_MAX];
	static fzn_group_line_t mine, theirs;
	uint8_t subject[FZN_PUBKEY_LEN];
	fzn_group_line_head_t h;
	fzn_group_lines_err_t err;
	size_t i, len = 0;
	int marked = 0;

	if (!usable(l) || !group || !self || (!given && count) || !taken || !again)
		return FZN_GROUP_LINES_ERR_MALFORMED;
	*taken = *again = 0;
	err = fzn_group_lines_head(l, group, self, &h);
	/* THE CONTESTED FOUND, AND THOSE PAST THE LAST TAKEN. */
	for (i = 0; i < count && err == FZN_GROUP_LINES_OK; i++) {
		given[i].contested = 0;
		if (fzn_group_line_peek(given[i].bytes, given[i].len, &theirs) != FZN_GROUP_LINE_OK
		    || memcmp(theirs.group, group, FZN_GROUP_ID_LEN) != 0 || memcmp(theirs.host, self, FZN_PUBKEY_LEN) != 0
		    || given[i].n <= h.base)
			continue;
		if (given[i].n > h.have) {
			if (given[i].n > numbered_to(l, group, self))
				continue;
			/* PAST A GAP, and held already: it is not where it is said to be, and taking it there
			 * would let go of every line below, one only this host has among them (sec 2268). */
			if (given[i].n > h.have + 1u) {
				if (!marked) {
					size_t k;

					for (k = 0; k < count; k++)
						given[k].held = 0;
					mark_held(l, &h, given, count);
					marked = 1;
				}
				if (given[i].held)
					continue;
			}
			err = fzn_group_lines_put_from(l, given[i].n, given[i].bytes, given[i].len);
			if (err == FZN_GROUP_LINES_OK) {
				(*taken)++;
				err = fzn_group_lines_head(l, group, self, &h);
			}
			continue;
		}
		given[i].contested = fzn_group_lines_get(l, group, self, given[i].n, bytes, sizeof(bytes), &len) == FZN_GROUP_LINES_OK
		                     && fzn_group_line_peek(bytes, len, &mine) == FZN_GROUP_LINE_OK
		                     && memcmp(mine.id, theirs.id, FZN_GROUP_LINE_ID_LEN) != 0
		                     && !held_after(l, &h, given[i].n, theirs.id);
	}
	/* WHAT THIS HOST HOLDS THERE PUT AGAIN FIRST, so that a stop here loses none. */
	for (i = 0; i < count && err == FZN_GROUP_LINES_OK; i++) {
		if (!given[i].contested || given[i].n <= h.base)
			continue;
		if (fzn_group_lines_get(l, group, self, given[i].n, bytes, sizeof(bytes), &len) != FZN_GROUP_LINES_OK
		    || fzn_group_line_peek(bytes, len, &mine) != FZN_GROUP_LINE_OK
		    || fzn_group_line_peek(given[i].bytes, given[i].len, &theirs) != FZN_GROUP_LINE_OK)
			continue;
		if (!held_after(l, &h, given[i].n, mine.id)) {
			err = fzn_group_lines_put(l, h.have + 1u, bytes, len);
			if (err != FZN_GROUP_LINES_OK)
				break;
			h.have++;
			(*again)++;
		}
		if (given[i].n <= served) {
			err = fzn_group_lines_put(l, h.have + 1u, given[i].bytes, given[i].len);
			if (err != FZN_GROUP_LINES_OK)
				break;
			h.have++;
			(*again)++;
		}
	}
	/* THEN THE PLACES, given to the lines the others hold there. */
	for (i = 0; i < count && err == FZN_GROUP_LINES_OK; i++)
		if (given[i].contested && given[i].n > h.base
		    && (!subject_of(l->hash, 'l', group, self, given[i].n, subject)
		        || !l->store->save(l->store->ctx, FZN_PERSIST_GROUP_LINE, subject, given[i].bytes, given[i].len)))
			err = FZN_GROUP_LINES_ERR_BACKEND;
	/* THIS USER'S OWN are in their conversation already, or come by their journal: none waits
	 * to be filed. */
	if (*taken || *again) {
		const fzn_group_lines_err_t filed = fzn_group_lines_filed(l, group, self, h.have);

		if (err == FZN_GROUP_LINES_OK)
			err = filed;
	}
	return err;
}

fzn_group_lines_err_t fzn_group_lines_filed(const fzn_group_lines_t *l,
                                            const uint8_t group[FZN_GROUP_ID_LEN],
                                            const uint8_t host[FZN_PUBKEY_LEN], uint32_t filed)
{
	fzn_group_line_head_t h;
	fzn_group_lines_err_t err = fzn_group_lines_head(l, group, host, &h);

	if (err != FZN_GROUP_LINES_OK)
		return err;
	if (filed > h.have)
		return FZN_GROUP_LINES_ERR_MALFORMED;
	h.filed = filed;
	return head_save(l, &h);
}

int fzn_group_lines_filed_id(const fzn_hash_ops_t *hash, const uint8_t host[FZN_PUBKEY_LEN],
                             const uint8_t id[FZN_GROUP_LINE_ID_LEN],
                             uint8_t out[FZN_GROUP_LINE_ID_LEN])
{
	static const char label[] = "fuzznet group line filed";
	uint8_t in[sizeof(label) - 1u + FZN_PUBKEY_LEN + FZN_GROUP_LINE_ID_LEN];

	if (!hash || !hash->hash || !host || !id || !out)
		return 0;
	memcpy(in, label, sizeof(label) - 1u);
	memcpy(in + sizeof(label) - 1u, host, FZN_PUBKEY_LEN);
	memcpy(in + sizeof(label) - 1u + FZN_PUBKEY_LEN, id, FZN_GROUP_LINE_ID_LEN);
	return hash->hash(hash->ctx, out, FZN_GROUP_LINE_ID_LEN, in, sizeof(in));
}

fzn_group_lines_err_t fzn_group_lines_sender_keep(const fzn_group_lines_t *l,
                                                  const uint8_t group[FZN_GROUP_ID_LEN],
                                                  const uint8_t filed_id[FZN_GROUP_LINE_ID_LEN],
                                                  const uint8_t sender[FZN_PUBKEY_LEN])
{
	uint8_t key[FZN_PUBKEY_LEN], subject[FZN_PUBKEY_LEN];

	if (!usable(l) || !group || !filed_id || !sender)
		return FZN_GROUP_LINES_ERR_MALFORMED;
	memset(key, 0, sizeof(key));
	memcpy(key, filed_id, FZN_GROUP_LINE_ID_LEN);
	if (!subject_of(l->hash, 's', group, key, 0u, subject)
	    || !l->store->save(l->store->ctx, FZN_PERSIST_GROUP_LINE_SENDER, subject, sender,
	                       FZN_PUBKEY_LEN))
		return FZN_GROUP_LINES_ERR_BACKEND;
	return FZN_GROUP_LINES_OK;
}

fzn_group_lines_err_t fzn_group_lines_sender(const fzn_group_lines_t *l,
                                             const uint8_t group[FZN_GROUP_ID_LEN],
                                             const uint8_t filed_id[FZN_GROUP_LINE_ID_LEN],
                                             uint8_t sender[FZN_PUBKEY_LEN])
{
	uint8_t key[FZN_PUBKEY_LEN], subject[FZN_PUBKEY_LEN];
	size_t n = 0;

	if (!usable(l) || !group || !filed_id || !sender)
		return FZN_GROUP_LINES_ERR_MALFORMED;
	memset(key, 0, sizeof(key));
	memcpy(key, filed_id, FZN_GROUP_LINE_ID_LEN);
	if (!subject_of(l->hash, 's', group, key, 0u, subject)
	    || !l->store->load(l->store->ctx, FZN_PERSIST_GROUP_LINE_SENDER, subject, sender,
	                       FZN_PUBKEY_LEN, &n)
	    || n != FZN_PUBKEY_LEN)
		return FZN_GROUP_LINES_ERR_ABSENT;
	return FZN_GROUP_LINES_OK;
}

fzn_group_lines_err_t fzn_group_lines_same_keep(const fzn_group_lines_t *l, const uint8_t group[FZN_GROUP_ID_LEN],
                                                const uint8_t other[FZN_GROUP_LINE_ID_LEN],
                                                const uint8_t filed_id[FZN_GROUP_LINE_ID_LEN])
{
	uint8_t key[FZN_PUBKEY_LEN] = { 0 }, subject[FZN_PUBKEY_LEN], row[FZN_PUBKEY_LEN] = { 0 };

	if (!usable(l) || !group || !other || !filed_id)
		return FZN_GROUP_LINES_ERR_MALFORMED;
	memcpy(key, other, FZN_GROUP_LINE_ID_LEN);
	memcpy(row, filed_id, FZN_GROUP_LINE_ID_LEN);
	if (!subject_of(l->hash, 'a', group, key, 0u, subject)
	    || !l->store->save(l->store->ctx, FZN_PERSIST_GROUP_LINE_SENDER, subject, row, sizeof(row)))
		return FZN_GROUP_LINES_ERR_BACKEND;
	return FZN_GROUP_LINES_OK;
}

fzn_group_lines_err_t fzn_group_lines_same(const fzn_group_lines_t *l, const uint8_t group[FZN_GROUP_ID_LEN],
                                           const uint8_t other[FZN_GROUP_LINE_ID_LEN],
                                           uint8_t filed_id[FZN_GROUP_LINE_ID_LEN])
{
	uint8_t key[FZN_PUBKEY_LEN] = { 0 }, subject[FZN_PUBKEY_LEN], row[FZN_PUBKEY_LEN];
	size_t n = 0;

	if (!usable(l) || !group || !other || !filed_id)
		return FZN_GROUP_LINES_ERR_MALFORMED;
	memcpy(key, other, FZN_GROUP_LINE_ID_LEN);
	if (!subject_of(l->hash, 'a', group, key, 0u, subject)
	    || !l->store->load(l->store->ctx, FZN_PERSIST_GROUP_LINE_SENDER, subject, row, sizeof(row), &n)
	    || n != sizeof(row))
		return FZN_GROUP_LINES_ERR_ABSENT;
	memcpy(filed_id, row, FZN_GROUP_LINE_ID_LEN);
	return FZN_GROUP_LINES_OK;
}

int fzn_group_lines_issued_again(const fzn_group_lines_t *l, const uint8_t group[FZN_GROUP_ID_LEN],
                                 const uint8_t host[FZN_PUBKEY_LEN], uint32_t from, uint32_t have,
                                 const uint8_t id[FZN_GROUP_LINE_ID_LEN],
                                 const uint8_t committed[FZN_GROUP_SECRET_LEN], const fzn_aead_ops_t *aead)
{
	static uint8_t bytes[FZN_GROUP_LINE_MAX];
	static fzn_group_line_t later;
	size_t len = 0;
	uint32_t s;

	if (!usable(l) || !group || !host || !id || !committed || !aead)
		return 0;
	for (s = from + 1u; s <= have; s++)
		if (fzn_group_lines_get(l, group, host, s, bytes, sizeof(bytes), &len) == FZN_GROUP_LINES_OK
		    && fzn_group_line_peek(bytes, len, &later) == FZN_GROUP_LINE_OK
		    && memcmp(later.id, id, FZN_GROUP_LINE_ID_LEN) == 0
		    && fzn_group_line_open(bytes, len, committed, l->hash, aead, &later) == FZN_GROUP_LINE_OK)
			return 1;
	return 0;
}

fzn_group_lines_err_t fzn_group_lines_reissue(const fzn_group_lines_t *l, const uint8_t group[FZN_GROUP_ID_LEN],
                                              const uint8_t host[FZN_PUBKEY_LEN], uint32_t epoch,
                                              const uint8_t lost[FZN_GROUP_SECRET_LEN],
                                              const uint8_t committed[FZN_GROUP_SECRET_LEN],
                                              const fzn_aead_ops_t *aead, const fzn_random_ops_t *rng,
                                              size_t *issued)
{
	static uint8_t bytes[FZN_GROUP_LINE_MAX], again[FZN_GROUP_LINE_MAX];
	static fzn_group_line_t line;
	fzn_group_line_head_t head;
	fzn_group_lines_err_t err;
	size_t len = 0, again_len = 0;
	uint32_t s, newest;

	if (!usable(l) || !group || !host || !lost || !committed || !aead || !rng || !issued)
		return FZN_GROUP_LINES_ERR_MALFORMED;
	*issued = 0;
	err = fzn_group_lines_head(l, group, host, &head);
	if (err != FZN_GROUP_LINES_OK)
		return err;
	/* THE LINES HELD WHEN THE CALL BEGAN: those it puts are not looked at. */
	newest = head.have;
	/* FROM THE BASE, sec 664: none below it is held. */
	for (s = head.base + 1u; s <= newest; s++) {
		if (fzn_group_lines_get(l, group, host, s, bytes, sizeof(bytes), &len) != FZN_GROUP_LINES_OK
		    || fzn_group_line_peek(bytes, len, &line) != FZN_GROUP_LINE_OK || line.epoch != epoch
		    || fzn_group_line_open(bytes, len, committed, l->hash, aead, &line) == FZN_GROUP_LINE_OK
		    || fzn_group_line_open(bytes, len, lost, l->hash, aead, &line) != FZN_GROUP_LINE_OK
		    || fzn_group_lines_issued_again(l, group, host, s, head.have, line.id, committed, aead))
			continue;
		if (fzn_group_line_seal(&line, committed, l->hash, aead, rng, again, sizeof(again), &again_len)
		    != FZN_GROUP_LINE_OK)
			return FZN_GROUP_LINES_ERR_MALFORMED;
		err = fzn_group_lines_put(l, head.have + 1u, again, again_len);
		if (err == FZN_GROUP_LINES_OK)
			err = fzn_group_lines_filed(l, group, host, head.have + 1u);
		if (err != FZN_GROUP_LINES_OK)
			return err;
		head.have++;
		(*issued)++;
	}
	return FZN_GROUP_LINES_OK;
}
