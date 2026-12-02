#include "siblings.h"

#include <string.h>

#include "../constant_time/constant_time.h"
#include "../wire/generated/heard_row.h"
#include "../wire/generated/heard_row_build.h"

const char *fzn_node_siblings_err_str(fzn_node_siblings_err_t err)
{
	switch (err) {
	case FZN_NODE_SIBLINGS_OK:
		return "ok";
	case FZN_NODE_SIBLINGS_MALFORMED:
		return "malformed";
	case FZN_NODE_SIBLINGS_REFUSED:
		return "not a prekey its carrier signed about itself";
	case FZN_NODE_SIBLINGS_STALE:
		return "a newer prekey is kept for that host";
	case FZN_NODE_SIBLINGS_BACKEND:
		return "the store would not";
	case FZN_NODE_SIBLINGS_ROOM:
		return "more siblings are kept than the room given";
	}
	return "unknown";
}

fzn_node_siblings_err_t fzn_node_siblings_learn(const fzn_persist_ops_t *store,
                                                const fzn_sign_ops_t *verify,
                                                const uint8_t *bytes, size_t len,
                                                const uint8_t carrier[FZN_PUBKEY_LEN])
{
	uint8_t kept[FZN_PREKEY_LEN_TOTAL];
	fzn_prekey_record_t record, held;
	size_t kept_len = 0;

	if (!store || !store->load || !store->save || !verify || !bytes || !carrier)
		return FZN_NODE_SIBLINGS_MALFORMED;
	if (len != FZN_PREKEY_LEN_TOTAL || fzn_prekey_open(bytes, len, &record) != FZN_PREKEY_OK
	    || !fzn_ct_memeq(record.host, carrier, FZN_PUBKEY_LEN)
	    || fzn_prekey_verify(record, verify) != FZN_PREKEY_OK)
		return FZN_NODE_SIBLINGS_REFUSED;
	/* THE NEWEST PER HOST: a row that will not open is replaced, as one
	 * nobody could have used. */
	if (store->load(store->ctx, FZN_PERSIST_SIBLING_PREKEY, record.host, kept, sizeof(kept),
	                &kept_len)
	    && kept_len == FZN_PREKEY_LEN_TOTAL
	    && fzn_prekey_open(kept, kept_len, &held) == FZN_PREKEY_OK) {
		if (memcmp(kept, bytes, len) == 0)
			return FZN_NODE_SIBLINGS_OK;
		if (held.created_at >= record.created_at)
			return FZN_NODE_SIBLINGS_STALE;
	}
	return store->save(store->ctx, FZN_PERSIST_SIBLING_PREKEY, record.host, bytes, len)
	               ? FZN_NODE_SIBLINGS_OK
	               : FZN_NODE_SIBLINGS_BACKEND;
}

fzn_node_siblings_err_t fzn_node_siblings_prekey(const fzn_persist_ops_t *store,
                                                 const uint8_t host[FZN_PUBKEY_LEN],
                                                 uint8_t out[FZN_PREKEY_LEN_TOTAL])
{
	fzn_prekey_record_t record;
	size_t len = 0;

	if (!store || !store->load || !host || !out)
		return FZN_NODE_SIBLINGS_MALFORMED;
	/* WHAT IT SAYS IT IS, under its own place: a record filed under another
	 * host is not that host's. */
	if (!store->load(store->ctx, FZN_PERSIST_SIBLING_PREKEY, host, out, FZN_PREKEY_LEN_TOTAL,
	                 &len)
	    || len != FZN_PREKEY_LEN_TOTAL || fzn_prekey_open(out, len, &record) != FZN_PREKEY_OK
	    || !fzn_ct_memeq(record.host, host, FZN_PUBKEY_LEN))
		return FZN_NODE_SIBLINGS_BACKEND;
	return FZN_NODE_SIBLINGS_OK;
}

/* WALKED, sec 704: every host counted, as many as fit kept. */
struct siblings_into {
	uint8_t (*hosts)[FZN_PUBKEY_LEN];
	size_t cap, n;
	/* The store asked whether each is unlinked; NULL lists every one. */
	const fzn_persist_ops_t *store;
	/* ONLY THOSE THE ESTATE UNLINKED and this host did not, sec 1606. */
	int estate_only;
};

/* THE ESTATE'S WORD, sec 1606: one daemon, one settings store. */
static fzn_node_siblings_estate_fn estate_unlinked;
static void *estate_ctx;

void fzn_node_siblings_estate(fzn_node_siblings_estate_fn unlinked, void *ctx)
{
	estate_unlinked = unlinked;
	estate_ctx = ctx;
}

int fzn_node_siblings_unlinked_estate(const uint8_t host[FZN_PUBKEY_LEN])
{
	return host && estate_unlinked && estate_unlinked(estate_ctx, host) == 1;
}

/* AN UNLINKED MARK, sec 1595, in `node/heard_row.situ`'s layout: the
 * version, then the time -- here the unlink's. */
#define UNLINKED_LEN FZN_HEARD_ROW_FZN_HEARD_SIZE_FIXED

/* THE MARK HERE, sec 1595, with when. */
static int marked_here(const fzn_persist_ops_t *store, const uint8_t host[FZN_PUBKEY_LEN],
                       uint64_t *at_us)
{
	uint8_t row[UNLINKED_LEN + 1u];
	size_t len = 0;
	situ_msg_t m;
	situ_view_t v;

	if (at_us)
		*at_us = 0;
	if (!store || !store->load || !host
	    || !store->load(store->ctx, FZN_PERSIST_HOST_UNLINKED, host, row, sizeof(row), &len)
	    || len != UNLINKED_LEN)
		return 0;
	situ_msg_init(&m, row, (uint32_t)len);
	if (fzn_heard_row_fzn_heard_view(&m, 0u, &v) != SITU_OK
	    || fzn_heard_row_fzn_heard_validate(v) != SITU_OK)
		return 0;
	if (at_us)
		*at_us = fzn_heard_row_fzn_heard_at_us_get(v);
	return 1;
}

int fzn_node_siblings_unlinked(const fzn_persist_ops_t *store, const uint8_t host[FZN_PUBKEY_LEN],
                               uint64_t *at_us)
{
	return marked_here(store, host, at_us) || fzn_node_siblings_unlinked_estate(host);
}

fzn_node_siblings_err_t fzn_node_siblings_unlink(const fzn_persist_ops_t *store,
                                                 const uint8_t host[FZN_PUBKEY_LEN],
                                                 uint64_t at_us)
{
	uint8_t row[UNLINKED_LEN];
	uint32_t wrote = 0;

	if (!store || !store->save || !host)
		return FZN_NODE_SIBLINGS_MALFORMED;
	if (fzn_heard_row_fzn_heard_build(row, sizeof(row), 1u, at_us, &wrote) != SITU_OK
	    || wrote != UNLINKED_LEN)
		return FZN_NODE_SIBLINGS_MALFORMED;
	return store->save(store->ctx, FZN_PERSIST_HOST_UNLINKED, host, row, sizeof(row))
	               ? FZN_NODE_SIBLINGS_OK
	               : FZN_NODE_SIBLINGS_BACKEND;
}

fzn_node_siblings_err_t fzn_node_siblings_relink(const fzn_persist_ops_t *store,
                                                 const uint8_t host[FZN_PUBKEY_LEN])
{
	if (!store || !store->remove || !host)
		return FZN_NODE_SIBLINGS_MALFORMED;
	return store->remove(store->ctx, FZN_PERSIST_HOST_UNLINKED, host) ? FZN_NODE_SIBLINGS_OK
	                                                                  : FZN_NODE_SIBLINGS_BACKEND;
}

static int sibling_into(void *arg, const uint8_t host[FZN_PUBKEY_LEN])
{
	struct siblings_into *in = arg;

	/* NOT ONE UNLINKED HERE, sec 1595: every caller of the listing is a way
	 * this host reaches its siblings, and an unlinked one is reached by
	 * none. */
	if (in->estate_only ? !fzn_node_siblings_unlinked_estate(host)
	                          || (in->store && marked_here(in->store, host, NULL))
	                    : in->store && fzn_node_siblings_unlinked(in->store, host, NULL))
		return 1;
	if (in->n < in->cap)
		memcpy(in->hosts[in->n], host, FZN_PUBKEY_LEN);
	in->n++;
	return 1;
}

fzn_node_siblings_err_t fzn_node_siblings_list(const fzn_persist_ops_t *store,
                                               uint8_t (*hosts)[FZN_PUBKEY_LEN], size_t cap,
                                               size_t *count)
{
	struct siblings_into in;

	if (!count)
		return FZN_NODE_SIBLINGS_MALFORMED;
	*count = 0;
	if (!store || (!store->list && !store->each) || (!hosts && cap))
		return FZN_NODE_SIBLINGS_MALFORMED;
	in.hosts = hosts;
	in.cap = cap;
	in.n = 0;
	in.store = store->load ? store : NULL;
	in.estate_only = 0;
	if (!fzn_persist_each(store, FZN_PERSIST_SIBLING_PREKEY, sibling_into, &in))
		return FZN_NODE_SIBLINGS_BACKEND;
	*count = in.n;
	return in.n > cap ? FZN_NODE_SIBLINGS_ROOM : FZN_NODE_SIBLINGS_OK;
}

fzn_node_siblings_err_t fzn_node_siblings_list_unlinked(const fzn_persist_ops_t *store,
                                                        uint8_t (*hosts)[FZN_PUBKEY_LEN],
                                                        size_t cap, size_t *count)
{
	struct siblings_into in;

	if (!count)
		return FZN_NODE_SIBLINGS_MALFORMED;
	*count = 0;
	if (!store || (!store->list && !store->each) || (!hosts && cap))
		return FZN_NODE_SIBLINGS_MALFORMED;
	in.hosts = hosts;
	in.cap = cap;
	in.n = 0;
	in.store = NULL;
	in.estate_only = 0;
	if (!fzn_persist_each(store, FZN_PERSIST_HOST_UNLINKED, sibling_into, &in))
		return FZN_NODE_SIBLINGS_BACKEND;
	/* AND THE SIBLINGS THE ESTATE UNLINKED, sec 1606, each once: one marked
	 * here as well is listed above. */
	in.store = store->load ? store : NULL;
	in.estate_only = 1;
	if (estate_unlinked && !fzn_persist_each(store, FZN_PERSIST_SIBLING_PREKEY, sibling_into, &in))
		return FZN_NODE_SIBLINGS_BACKEND;
	*count = in.n;
	return in.n > cap ? FZN_NODE_SIBLINGS_ROOM : FZN_NODE_SIBLINGS_OK;
}
