/* See last_way.h. */

#include "last_way.h"

#include <stdlib.h>
#include <string.h>

#include "../wire/generated/last_way_row.h"
#include "../wire/generated/last_way_row_build.h"

#define ROW_MAX (12u + FZN_UDP_HOST_MAX)

static int letters(const char *s, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') || s[i] == '.'
		      || s[i] == ':' || s[i] == '-'))
			return 0;
	return n > 0u && n < FZN_UDP_HOST_MAX;
}

static fzn_last_way_t *row_new(fzn_last_ways_t *w)
{
	if (w->n == w->cap) {
		const size_t cap = w->cap ? 2u * w->cap : 8u;
		fzn_last_way_t *more = realloc(w->row, cap * sizeof(*more));

		if (!more)
			return NULL;
		w->row = more;
		w->cap = cap;
	}
	memset(&w->row[w->n], 0, sizeof(w->row[0]));
	return &w->row[w->n++];
}

static int row_read(void *ctx, const uint8_t host[32])
{
	fzn_last_ways_t *const w = ctx;
	fzn_last_way_t *r;
	uint8_t blob[ROW_MAX];
	size_t len = 0, n;
	situ_msg_t m;
	situ_view_t v;

	w->unread++;
	if (!w->store->load(w->store->ctx, FZN_PERSIST_LAST_WAY, host, blob, sizeof(blob), &len) || len > sizeof(blob))
		return 1;
	situ_msg_init(&m, blob, (uint32_t)len);
	if (fzn_last_way_row_last_way_view(&m, 0u, (uint32_t)len, &v) != SITU_OK || fzn_last_way_row_last_way_validate(v) != SITU_OK)
		return 1;
	n = fzn_last_way_row_last_way_address_len_get(v);
	if (!letters((const char *)fzn_last_way_row_last_way_address_ptr(v), n) || !(r = row_new(w)))
		return 1;
	memcpy(r->host, host, sizeof(r->host));
	memcpy(r->at, fzn_last_way_row_last_way_address_ptr(v), n);
	r->port = fzn_last_way_row_last_way_port_get(v);
	r->since_us = fzn_last_way_row_last_way_since_us_get(v);
	w->unread--;
	return 1;
}

static void read_once(fzn_last_ways_t *w)
{
	if (w->loaded || !w->store || !w->store->load)
		return;
	w->loaded = 1;
	(void)fzn_persist_each(w->store, FZN_PERSIST_LAST_WAY, row_read, w);
}

fzn_last_way_t *fzn_last_way_of(fzn_last_ways_t *w, const uint8_t host[32])
{
	size_t i;

	if (!w || !host)
		return NULL;
	read_once(w);
	for (i = 0; i < w->n; i++)
		if (memcmp(w->row[i].host, host, sizeof(w->row[i].host)) == 0)
			return &w->row[i];
	return NULL;
}

fzn_last_way_err_t fzn_last_way_news(fzn_last_ways_t *w, const uint8_t host[32], const char *at, uint16_t port,
                                     uint64_t now_ms)
{
	fzn_last_way_t *r;

	if (!w || !w->store || !w->store->save || !host || !at || !port || !letters(at, strlen(at)))
		return FZN_LAST_WAY_MALFORMED;
	if (!(r = fzn_last_way_of(w, host)))
		return FZN_LAST_WAY_OK;
	if (r->port == port && strcmp(r->at, at) == 0) {
		r->heard_ms = now_ms;
		return FZN_LAST_WAY_SAME;
	}
	if (r->heard_ms && now_ms - r->heard_ms < FZN_LAST_WAY_QUIET_MS)
		return FZN_LAST_WAY_SAME;
	return r->written_ms && now_ms - r->written_ms < FZN_LAST_WAY_EVERY_MS ? FZN_LAST_WAY_WAITS : FZN_LAST_WAY_OK;
}

fzn_last_way_err_t fzn_last_way_heard(fzn_last_ways_t *w, const uint8_t host[32], const char *at, uint16_t port,
                                      uint64_t now_us, uint64_t now_ms)
{
	const fzn_last_way_err_t news = fzn_last_way_news(w, host, at, port, now_ms);
	uint8_t blob[ROW_MAX];
	uint32_t wrote = 0;
	fzn_last_way_t *r;

	if (news != FZN_LAST_WAY_OK)
		return news;
	if (!(r = fzn_last_way_of(w, host)) && !(r = row_new(w)))
		return FZN_LAST_WAY_MEMORY;
	memcpy(r->host, host, sizeof(r->host));
	memset(r->at, 0, sizeof(r->at));
	memcpy(r->at, at, strlen(at));
	r->port = port;
	r->since_us = now_us;
	r->heard_ms = r->written_ms = now_ms;
	r->said = 0;
	if (fzn_last_way_row_last_way_build(blob, sizeof(blob), 1u, now_us, port, (const uint8_t *)at, (uint32_t)strlen(at), &wrote)
	    != SITU_OK)
		return FZN_LAST_WAY_MALFORMED;
	return w->store->save(w->store->ctx, FZN_PERSIST_LAST_WAY, host, blob, wrote) ? FZN_LAST_WAY_OK : FZN_LAST_WAY_BACKEND;
}

int fzn_last_way_forget(fzn_last_ways_t *w, const uint8_t host[32])
{
	fzn_last_way_t *const r = fzn_last_way_of(w, host);

	if (!r)
		return 1;
	if (!w->store || !w->store->remove || !w->store->remove(w->store->ctx, FZN_PERSIST_LAST_WAY, host))
		return 0;
	*r = w->row[--w->n];
	return 1;
}

void fzn_last_ways_free(fzn_last_ways_t *w)
{
	if (!w)
		return;
	free(w->row);
	memset(w, 0, sizeof(*w));
}
