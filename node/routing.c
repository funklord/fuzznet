/* See routing.h. */

#include "routing.h"

#include "../wire/generated/routing_record.h"
#include "../wire/generated/routing_record_build.h"

#include <string.h>

#include "../wire/bytes.h"

#define LABEL "fuzznet.routing"

const char *fzn_routing_err_str(fzn_routing_err_t err)
{
	switch (err) {
	case FZN_ROUTING_OK:
		return "ok";
	case FZN_ROUTING_ERR_MALFORMED:
		return "malformed";
	case FZN_ROUTING_ERR_SHAPE:
		return "not a routing manifest";
	case FZN_ROUTING_ERR_REFUSED:
		return "its hash, chain or signature does not hold";
	case FZN_ROUTING_ERR_STALE:
		return "no newer than the one kept";
	case FZN_ROUTING_ERR_ABSENT:
		return "none kept";
	case FZN_ROUTING_ERR_BACKEND:
		return "the store refused";
	case FZN_ROUTING_ERR_FULL:
		return "full, of entries no worse";
	}
	return "unknown";
}

static int address_ok(const char *a, size_t n)
{
	size_t i;

	if (!a || n == 0u || n > FZN_ROUTING_ADDRESS_MAX)
		return 0;
	for (i = 0; i < n; i++) {
		char c = a[i];

		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		      || c == '.' || c == '-' || c == ':'))
			return 0;
	}
	return 1;
}

/* Canonical order: metric, then address bytes, then port. */
static int cmp(const fzn_routing_entry_t *a, const fzn_routing_entry_t *b)
{
	size_t n = a->address_len < b->address_len ? a->address_len : b->address_len;
	int d;

	if (a->metric != b->metric)
		return a->metric < b->metric ? -1 : 1;
	d = memcmp(a->address, b->address, n);
	if (d)
		return d;
	if (a->address_len != b->address_len)
		return a->address_len < b->address_len ? -1 : 1;
	if (a->port != b->port)
		return a->port < b->port ? -1 : 1;
	return 0;
}

fzn_routing_err_t fzn_routing_add(fzn_routing_t *r, const char *address, size_t address_len,
                                  uint16_t port, uint8_t transport, uint8_t metric)
{
	fzn_routing_entry_t e;
	size_t at, i;

	if (!r || r->n >= FZN_ROUTING_ENTRIES_MAX || !address_ok(address, address_len) || !port)
		return FZN_ROUTING_ERR_MALFORMED;
	memset(&e, 0, sizeof(e));
	memcpy(e.address, address, address_len);
	e.address_len = address_len;
	e.port = port;
	e.transport = transport;
	e.metric = metric;
	for (at = 0; at < r->n && cmp(&r->entries[at], &e) < 0; at++)
		;
	/* THE SAME ADDRESS AND PORT ONCE, whatever its metric. */
	for (i = 0; i < r->n; i++)
		if (r->entries[i].port == port && r->entries[i].address_len == address_len
		    && memcmp(r->entries[i].address, address, address_len) == 0)
			return FZN_ROUTING_ERR_MALFORMED;
	memmove(&r->entries[at + 1u], &r->entries[at], (r->n - at) * sizeof(e));
	r->entries[at] = e;
	r->n++;
	return FZN_ROUTING_OK;
}

fzn_routing_err_t fzn_routing_offer(fzn_routing_t *r, const char *address, size_t address_len,
                                    uint16_t port, uint8_t transport, uint8_t metric)
{
	fzn_routing_entry_t e;
	size_t i;

	if (!r || r->n > FZN_ROUTING_ENTRIES_MAX || !address_ok(address, address_len) || !port)
		return FZN_ROUTING_ERR_MALFORMED;
	if (r->n < FZN_ROUTING_ENTRIES_MAX)
		return fzn_routing_add(r, address, address_len, port, transport, metric);
	for (i = 0; i < r->n; i++)
		if (r->entries[i].port == port && r->entries[i].address_len == address_len
		    && memcmp(r->entries[i].address, address, address_len) == 0)
			return FZN_ROUTING_ERR_MALFORMED;
	memset(&e, 0, sizeof(e));
	memcpy(e.address, address, address_len);
	e.address_len = address_len;
	e.port = port;
	e.transport = transport;
	e.metric = metric;
	/* THE WORST IS THE LAST: the entries are kept in canonical order. */
	if (cmp(&e, &r->entries[r->n - 1u]) >= 0)
		return FZN_ROUTING_ERR_FULL;
	r->n--;
	return fzn_routing_add(r, address, address_len, port, transport, metric);
}

/* The document's bytes, `public_relay` to the last entry, into `out`. */
static size_t document(const fzn_routing_t *r, uint8_t *out, size_t cap)
{
	size_t at = 0, i;

	if (cap < 2u)
		return 0;
	out[at++] = r->public_relay ? 1u : 0u;
	out[at++] = (uint8_t)r->n;
	for (i = 0; i < r->n; i++) {
		const fzn_routing_entry_t *e = &r->entries[i];

		if (cap - at < 1u + e->address_len + 4u)
			return 0;
		out[at++] = (uint8_t)e->address_len;
		memcpy(out + at, e->address, e->address_len);
		at += e->address_len;
		fzn_put_be16(out + at, e->port);
		at += 2u;
		out[at++] = e->transport;
		out[at++] = e->metric;
	}
	return at;
}

int fzn_routing_content_hash(const fzn_routing_t *r, const fzn_hash_ops_t *hash,
                             uint8_t out[FZN_ROUTING_HASH_LEN])
{
	uint8_t doc[2u + FZN_ROUTING_ENTRIES_MAX * (1u + FZN_ROUTING_ADDRESS_MAX + 4u)];
	size_t n;

	if (!r || !hash || !hash->hash || !out || r->n > FZN_ROUTING_ENTRIES_MAX)
		return 0;
	n = document(r, doc, sizeof(doc));
	return n && hash->hash(hash->ctx, out, FZN_ROUTING_HASH_LEN, doc, n);
}

/* The statement as signed: the label and its NUL, then the 82 bytes. */
static size_t statement(const fzn_routing_t *r, uint8_t out[sizeof(LABEL) + FZN_ROUTING_STATEMENT_LEN])
{
	uint8_t *s = out + sizeof(LABEL);

	memcpy(out, LABEL, sizeof(LABEL));
	s[0] = 1u;
	s[1] = 1u;
	fzn_put_be64(s + 2, r->generation);
	fzn_put_be64(s + 10, r->timestamp_ms);
	memcpy(s + 18, r->content_hash, FZN_ROUTING_HASH_LEN);
	memcpy(s + 50, r->signer, FZN_PUBKEY_LEN);
	return sizeof(LABEL) + FZN_ROUTING_STATEMENT_LEN;
}

fzn_routing_err_t fzn_routing_sign(fzn_routing_t *r, const fzn_hash_ops_t *hash,
                                   const fzn_sign_ops_t *sign,
                                   const uint8_t signer[FZN_PUBKEY_LEN],
                                   const uint8_t (*hops)[FZN_HOP_LEN], size_t hop_count,
                                   uint64_t generation, uint64_t now_ms)
{
	uint8_t msg[sizeof(LABEL) + FZN_ROUTING_STATEMENT_LEN];

	if (!r || !sign || !sign->sign || !signer || hop_count > FZN_CHAIN_MAX_HOPS
	    || (hop_count && !hops))
		return FZN_ROUTING_ERR_MALFORMED;
	if (!fzn_routing_content_hash(r, hash, r->content_hash))
		return FZN_ROUTING_ERR_MALFORMED;
	r->generation = generation;
	r->timestamp_ms = now_ms;
	memcpy(r->signer, signer, FZN_PUBKEY_LEN);
	if (hop_count)
		memcpy(r->hops, hops, hop_count * FZN_HOP_LEN);
	r->hop_count = hop_count;
	if (!sign->sign(sign->ctx, r->sig, msg, statement(r, msg)))
		return FZN_ROUTING_ERR_MALFORMED;
	return FZN_ROUTING_OK;
}

fzn_routing_err_t fzn_routing_verify(const fzn_routing_t *r, const fzn_hash_ops_t *hash,
                                     const fzn_sign_ops_t *sign,
                                     const uint8_t root[FZN_PUBKEY_LEN],
                                     const fzn_cap_id_t *admin, uint64_t now)
{
	uint8_t msg[sizeof(LABEL) + FZN_ROUTING_STATEMENT_LEN], got[FZN_ROUTING_HASH_LEN];
	fzn_chain_hop_t hops[FZN_CHAIN_MAX_HOPS];
	fzn_chain_t chain;
	size_t i;

	if (!r || !hash || !sign || !sign->verify || !root || r->hop_count > FZN_CHAIN_MAX_HOPS)
		return FZN_ROUTING_ERR_MALFORMED;
	/* THE DOCUMENT IS THE ONE THE STATEMENT NAMES. */
	if (!fzn_routing_content_hash(r, hash, got)
	    || memcmp(got, r->content_hash, FZN_ROUTING_HASH_LEN) != 0)
		return FZN_ROUTING_ERR_REFUSED;
	/* THE SIGNER IS THE ROOT, or an admin by a chain from it. */
	if (r->hop_count == 0u) {
		if (memcmp(r->signer, root, FZN_PUBKEY_LEN) != 0)
			return FZN_ROUTING_ERR_REFUSED;
	} else {
		if (!admin)
			return FZN_ROUTING_ERR_REFUSED;
		for (i = 0; i < r->hop_count; i++)
			if (fzn_hop_open(r->hops[i], FZN_HOP_LEN, &hops[i]) != FZN_CHAIN_OK)
				return FZN_ROUTING_ERR_REFUSED;
		if (fzn_chain_verify(hops, r->hop_count, root, admin, now, sign, NULL, NULL, &chain)
		            != FZN_CHAIN_OK
		    || memcmp(chain.grantee, r->signer, FZN_PUBKEY_LEN) != 0)
			return FZN_ROUTING_ERR_REFUSED;
	}
	if (!sign->verify(sign->ctx, r->signer, msg, statement(r, msg), r->sig))
		return FZN_ROUTING_ERR_REFUSED;
	return FZN_ROUTING_OK;
}

uint64_t fzn_routing_generation_next(const fzn_routing_t *held, uint64_t now_ms)
{
	const uint64_t next = held && held->generation < UINT64_MAX ? held->generation + 1u : 1u;

	return next > now_ms / 1000u ? next : now_ms / 1000u;
}

int fzn_routing_signed_long_ago(const fzn_routing_t *held, uint64_t now_ms)
{
	return now_ms > held->timestamp_ms && now_ms - held->timestamp_ms >= FZN_ROUTING_SIGNED_AGAIN_MS;
}

int fzn_routing_newer(const fzn_routing_t *a, const fzn_routing_t *b)
{
	if (a->generation != b->generation)
		return a->generation > b->generation;
	return memcmp(a->signer, b->signer, FZN_PUBKEY_LEN) > 0;
}

fzn_routing_err_t fzn_routing_encode(const fzn_routing_t *r, uint8_t *out, size_t cap,
                                     size_t *len)
{
	uint8_t entries[FZN_ROUTING_ENTRIES_MAX * (1u + FZN_ROUTING_ADDRESS_MAX + 4u)];
	uint32_t at = 0, wrote = 0;
	size_t i;

	if (len)
		*len = 0;
	if (!r || !out || !len || r->n > FZN_ROUTING_ENTRIES_MAX || r->hop_count > FZN_CHAIN_MAX_HOPS
	    || cap > UINT32_MAX)
		return FZN_ROUTING_ERR_MALFORMED;
	/* BUILT AS THE SCHEMA LAYS IT OUT (secs 1335, 1338): each entry by the
	 * generated entry builder, the manifest round them -- by situ's builder
	 * since ebe22699 counts each counted run on its own. */
	for (i = 0; i < r->n; i++) {
		const fzn_routing_entry_t *e = &r->entries[i];
		uint32_t one = 0;

		if (fzn_routing_record_fzn_routing_entry_build(entries + at, (uint32_t)(sizeof(entries) - at),
		                                               (const uint8_t *)e->address, (uint32_t)e->address_len,
		                                               e->port, e->transport, e->metric, &one)
		    != SITU_OK)
			return FZN_ROUTING_ERR_MALFORMED;
		at += one;
	}
	if (fzn_routing_record_fzn_routing_build(out, (uint32_t)cap, 1u, 1u, r->generation, r->timestamp_ms,
	                                         r->content_hash, r->signer, (uint8_t)(r->public_relay ? 1u : 0u),
	                                         entries, at, &r->hops[0][0], (uint32_t)(r->hop_count * FZN_HOP_LEN), r->sig,
	                                         &wrote)
	    != SITU_OK)
		return FZN_ROUTING_ERR_MALFORMED;
	*len = wrote;
	return FZN_ROUTING_OK;
}

fzn_routing_err_t fzn_routing_decode(const uint8_t *bytes, size_t len, fzn_routing_t *out)
{
	fzn_routing_t r;
	situ_msg_t m;
	situ_view_t v;
	uint32_t need = 0, i;
	size_t k;

	if (!bytes || !out)
		return FZN_ROUTING_ERR_MALFORMED;
	memset(&r, 0, sizeof(r));
	/* READ AS THE SCHEMA SAYS, EXACTLY ITS LENGTH (sec 1335): versions,
	 * addresses' letters, ports, counts and every hop a chain hop the
	 * generated validate's. */
	if (len > UINT32_MAX || fzn_routing_record_fzn_routing_required(bytes, (uint32_t)len, &need) != SITU_OK
	    || need != len)
		return FZN_ROUTING_ERR_SHAPE;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);
	if (fzn_routing_record_fzn_routing_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_routing_record_fzn_routing_validate(v) != SITU_OK)
		return FZN_ROUTING_ERR_SHAPE;
	r.generation = fzn_routing_record_fzn_routing_generation_get(v);
	r.timestamp_ms = fzn_routing_record_fzn_routing_timestamp_ms_get(v);
	memcpy(r.content_hash, fzn_routing_record_fzn_routing_content_hash_ptr(v), FZN_ROUTING_HASH_LEN);
	memcpy(r.signer, fzn_routing_record_fzn_routing_signer_ptr(v), FZN_PUBKEY_LEN);
	r.public_relay = fzn_routing_record_fzn_routing_public_relay_get(v);
	if (fzn_routing_record_fzn_routing_entry_count_get(v) > FZN_ROUTING_ENTRIES_MAX)
		return FZN_ROUTING_ERR_SHAPE;
	/* IN CANONICAL ORDER, EACH ADDRESS AND PORT ONCE: one document has one
	 * encoding, so one hash -- the codec's to check. */
	for (i = 0; i < fzn_routing_record_fzn_routing_entry_count_get(v); i++) {
		fzn_routing_entry_t e;
		situ_view_t one;

		if (fzn_routing_record_fzn_routing_entries_at(v, i, &one) != SITU_OK)
			return FZN_ROUTING_ERR_SHAPE;
		memset(&e, 0, sizeof(e));
		e.address_len = fzn_routing_record_fzn_routing_entry_address_len_get(one);
		memcpy(e.address, fzn_routing_record_fzn_routing_entry_address_ptr(one), e.address_len);
		e.port = fzn_routing_record_fzn_routing_entry_port_get(one);
		e.transport = fzn_routing_record_fzn_routing_entry_transport_get(one);
		e.metric = fzn_routing_record_fzn_routing_entry_metric_get(one);
		if (r.n > 0u && cmp(&r.entries[r.n - 1u], &e) >= 0)
			return FZN_ROUTING_ERR_SHAPE;
		for (k = 0; k < r.n; k++)
			if (r.entries[k].port == e.port && r.entries[k].address_len == e.address_len
			    && memcmp(r.entries[k].address, e.address, e.address_len) == 0)
				return FZN_ROUTING_ERR_SHAPE;
		r.entries[r.n++] = e;
	}
	r.hop_count = fzn_routing_record_fzn_routing_hop_count_get(v);
	if (r.hop_count > FZN_CHAIN_MAX_HOPS)
		return FZN_ROUTING_ERR_SHAPE;
	memcpy(r.hops, bytes + fzn_routing_record_fzn_routing_hops_offset(v), r.hop_count * FZN_HOP_LEN);
	memcpy(r.sig, fzn_routing_record_fzn_routing_sig_ptr(v), FZN_SIG_LEN);
	*out = r;
	return FZN_ROUTING_OK;
}

fzn_routing_err_t fzn_routing_keep(const fzn_persist_ops_t *store,
                                   const uint8_t root[FZN_PUBKEY_LEN], const fzn_routing_t *r)
{
	static uint8_t bytes[FZN_ROUTING_MAX];
	fzn_routing_t held;
	size_t len = 0;

	if (!store || !store->save || !root || !r)
		return FZN_ROUTING_ERR_MALFORMED;
	if (fzn_routing_load(store, root, &held) == FZN_ROUTING_OK && !fzn_routing_newer(r, &held))
		return FZN_ROUTING_ERR_STALE;
	if (fzn_routing_encode(r, bytes, sizeof(bytes), &len) != FZN_ROUTING_OK)
		return FZN_ROUTING_ERR_MALFORMED;
	return store->save(store->ctx, FZN_PERSIST_ROUTING, root, bytes, len)
	               ? FZN_ROUTING_OK
	               : FZN_ROUTING_ERR_BACKEND;
}

fzn_routing_err_t fzn_routing_load(const fzn_persist_ops_t *store,
                                   const uint8_t root[FZN_PUBKEY_LEN], fzn_routing_t *out)
{
	static uint8_t bytes[FZN_ROUTING_MAX];
	size_t len = 0;

	if (!store || !store->load || !root || !out)
		return FZN_ROUTING_ERR_MALFORMED;
	if (!store->load(store->ctx, FZN_PERSIST_ROUTING, root, bytes, sizeof(bytes), &len))
		return FZN_ROUTING_ERR_ABSENT;
	return fzn_routing_decode(bytes, len, out) == FZN_ROUTING_OK ? FZN_ROUTING_OK
	                                                               : FZN_ROUTING_ERR_ABSENT;
}
