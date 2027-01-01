/* A contact request: project.md sec 619, and the header. */
#include "contact_request.h"

#include <stdlib.h>
#include <string.h>

#include "../wire/bytes.h"
#include "../wire/generated/contact_request_record.h"
#include "../wire/generated/contact_request_record_build.h"

const char *fzn_contact_request_err_str(fzn_contact_request_err_t err)
{
	switch (err) {
	case FZN_CONTACT_REQUEST_OK:
		return "ok";
	case FZN_CONTACT_REQUEST_ERR_MALFORMED:
		return "malformed";
	case FZN_CONTACT_REQUEST_ERR_SHAPE:
		return "not a contact request";
	case FZN_CONTACT_REQUEST_ERR_REFUSED:
		return "its card or signature does not hold";
	case FZN_CONTACT_REQUEST_ERR_NOT_HERE:
		return "for another host";
	case FZN_CONTACT_REQUEST_ERR_EXPIRED:
		return "expired, or claims too long a life";
	case FZN_CONTACT_REQUEST_ERR_ABSENT:
		return "none held";
	case FZN_CONTACT_REQUEST_ERR_BACKEND:
		return "the store refused";
	case FZN_CONTACT_REQUEST_ERR_ROOM:
		return "more are held than the room given";
	}
	return "unknown";
}

/* Everything the signature covers, into `out` with the signature zero --
 * built by the code situ generates from `node/contact_request_record.situ`
 * (sec 1339); the length before the signature, or 0. */
static size_t body(const fzn_contact_request_t *r, const uint8_t sig[FZN_SIG_LEN], uint8_t *out, size_t cap)
{
	static const uint8_t zero[FZN_SIG_LEN];
	static uint8_t card[FZN_CONTACT_CARD_MAX];
	size_t card_len = 0;
	uint32_t wrote = 0;

	if (cap > UINT32_MAX
	    || fzn_contact_card_encode(&r->card, card, sizeof(card), &card_len) != FZN_CONTACT_CARD_OK
	    || fzn_contact_request_record_fzn_contact_request_build(out, (uint32_t)cap,
	                                                            r->knows ? FZN_CONTACT_REQUEST_VERSION_KNOWS
	                                                                     : FZN_CONTACT_REQUEST_VERSION,
	                                                            (uint8_t)FZN_OBJECT_CONTACT_REQUEST, r->target, card,
	                                                            (uint32_t)card_len, r->nonce, r->expires_at,
	                                                            sig ? sig : zero, &wrote)
	               != SITU_OK)
		return 0;
	return wrote - FZN_SIG_LEN;
}

fzn_contact_request_err_t fzn_contact_request_sign(fzn_contact_request_t *r,
                                                   const fzn_sign_ops_t *sign)
{
	static uint8_t bytes[FZN_CONTACT_REQUEST_MAX];
	size_t n;

	if (!r || !sign || !sign->sign)
		return FZN_CONTACT_REQUEST_ERR_MALFORMED;
	n = body(r, NULL, bytes, sizeof(bytes));
	if (!n || !sign->sign(sign->ctx, r->sig, bytes, n))
		return FZN_CONTACT_REQUEST_ERR_MALFORMED;
	return FZN_CONTACT_REQUEST_OK;
}

fzn_contact_request_err_t fzn_contact_request_encode(const fzn_contact_request_t *r,
                                                     uint8_t *out, size_t cap, size_t *len)
{
	size_t n;

	if (!r || !out || !len)
		return FZN_CONTACT_REQUEST_ERR_MALFORMED;
	n = body(r, r->sig, out, cap);
	if (!n)
		return FZN_CONTACT_REQUEST_ERR_MALFORMED;
	*len = n + FZN_SIG_LEN;
	return FZN_CONTACT_REQUEST_OK;
}

fzn_contact_request_err_t fzn_contact_request_decode(const uint8_t *bytes, size_t len,
                                                     fzn_contact_request_t *out)
{
	situ_msg_t m;
	situ_view_t v;
	uint32_t need = 0;

	if (!bytes || !out)
		return FZN_CONTACT_REQUEST_ERR_MALFORMED;
	memset(out, 0, sizeof(*out));
	/* EXACTLY ITS LENGTH: one request, one encoding. Its version, tag and
	 * the card's layout are the generated validate's; the card's own
	 * checks are its codec's. */
	if (len > UINT32_MAX
	    || fzn_contact_request_record_fzn_contact_request_required(bytes, (uint32_t)len, &need) != SITU_OK
	    || need != len)
		return FZN_CONTACT_REQUEST_ERR_SHAPE;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);
	if (fzn_contact_request_record_fzn_contact_request_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_contact_request_record_fzn_contact_request_validate(v) != SITU_OK
	    || fzn_contact_card_decode_carried(fzn_contact_request_record_fzn_contact_request_card_ptr(v),
	                               fzn_contact_request_record_fzn_contact_request_card_len_get(v), &out->card)
	               != FZN_CONTACT_CARD_OK)
		return FZN_CONTACT_REQUEST_ERR_SHAPE;
	memcpy(out->target, fzn_contact_request_record_fzn_contact_request_target_ptr(v), FZN_PUBKEY_LEN);
	memcpy(out->nonce, fzn_contact_request_record_fzn_contact_request_nonce_ptr(v), FZN_CONTACT_REQUEST_NONCE_LEN);
	out->expires_at = fzn_contact_request_record_fzn_contact_request_expires_at_get(v);
	out->knows = fzn_contact_request_record_fzn_contact_request_version_get(v) == FZN_CONTACT_REQUEST_VERSION_KNOWS;
	memcpy(out->sig, fzn_contact_request_record_fzn_contact_request_sig_ptr(v), FZN_SIG_LEN);
	return FZN_CONTACT_REQUEST_OK;
}

fzn_contact_request_err_t fzn_contact_request_verify(const fzn_contact_request_t *r,
                                                     const fzn_sign_ops_t *sign,
                                                     const fzn_cap_id_t *member,
                                                     const uint8_t self[FZN_PUBKEY_LEN],
                                                     uint64_t now)
{
	static uint8_t bytes[FZN_CONTACT_REQUEST_MAX];
	size_t n;

	if (!r || !sign || !sign->verify || !member || !self)
		return FZN_CONTACT_REQUEST_ERR_MALFORMED;
	if (memcmp(r->target, self, FZN_PUBKEY_LEN) != 0)
		return FZN_CONTACT_REQUEST_ERR_NOT_HERE;
	/* THE ASKER'S CARD ON ITS OWN WORD, sec 1995: from a device paired by one in charge
	 * other than the first its chain starts there, and this host holds no set of the
	 * asker's to judge it by. Whether the device is the asker's is the set's to say,
	 * when this host is told it (`keep_device`). */
	if (fzn_contact_card_verify_worded(&r->card, sign, member, now) != FZN_CONTACT_CARD_OK)
		return FZN_CONTACT_REQUEST_ERR_REFUSED;
	n = body(r, NULL, bytes, sizeof(bytes));
	if (!n || !sign->verify(sign->ctx, fzn_contact_device_key(&r->card.host), bytes, n, r->sig))
		return FZN_CONTACT_REQUEST_ERR_REFUSED;
	if (r->expires_at < now || r->expires_at - now > FZN_CONTACT_REQUEST_LIFE_MAX)
		return FZN_CONTACT_REQUEST_ERR_EXPIRED;
	return FZN_CONTACT_REQUEST_OK;
}

/* ---- asked of this user ------------------------------------------------- */

#define HELD_MAX (8u + FZN_CONTACT_REQUEST_MAX)

fzn_contact_request_err_t fzn_contact_request_get(const fzn_persist_ops_t *store,
                                                  const uint8_t root[FZN_PUBKEY_LEN],
                                                  fzn_contact_request_held_t *out)
{
	static uint8_t bytes[HELD_MAX];
	size_t len = 0;

	if (!store || !store->load || !root || !out)
		return FZN_CONTACT_REQUEST_ERR_MALFORMED;
	if (!store->load(store->ctx, FZN_PERSIST_CONTACT_REQUEST, root, bytes, sizeof(bytes), &len)
	    || len < 8u
	    || fzn_contact_request_decode(bytes + 8, len - 8u, &out->request)
	               != FZN_CONTACT_REQUEST_OK
	    /* FILED UNDER ITS ASKER'S ROOT, or a row nobody kept. */
	    || memcmp(out->request.card.host.owner, root, FZN_PUBKEY_LEN) != 0)
		return FZN_CONTACT_REQUEST_ERR_ABSENT;
	out->received_at = fzn_get_be64(bytes);
	return FZN_CONTACT_REQUEST_OK;
}

/* EVERY HELD REQUEST to `fn`, walked: a row that does not read is
 * skipped. sec 704. */
struct request_walk {
	const fzn_persist_ops_t *store;
	int (*fn)(void *ctx, const fzn_contact_request_held_t *held);
	void *ctx;
};

static int request_walked(void *arg, const uint8_t root[FZN_PUBKEY_LEN])
{
	static fzn_contact_request_held_t held;
	struct request_walk *w = arg;

	if (fzn_contact_request_get(w->store, root, &held) != FZN_CONTACT_REQUEST_OK)
		return 1;
	return w->fn(w->ctx, &held);
}

fzn_contact_request_err_t fzn_contact_request_each(const fzn_persist_ops_t *store,
                                                   int (*fn)(void *ctx,
                                                             const fzn_contact_request_held_t *held),
                                                   void *ctx)
{
	struct request_walk w;

	if (!store || !store->load || !fn)
		return FZN_CONTACT_REQUEST_ERR_MALFORMED;
	w.store = store;
	w.fn = fn;
	w.ctx = ctx;
	return fzn_persist_each(store, FZN_PERSIST_CONTACT_REQUEST, request_walked, &w)
	               ? FZN_CONTACT_REQUEST_OK
	               : FZN_CONTACT_REQUEST_ERR_BACKEND;
}

struct request_into {
	fzn_contact_request_held_t *out;
	size_t cap, n;
};

static int request_into(void *ctx, const fzn_contact_request_held_t *held)
{
	struct request_into *in = ctx;

	if (in->n < in->cap)
		in->out[in->n] = *held;
	in->n++;
	return 1;
}

static int oldest_first(const void *a, const void *b)
{
	const fzn_contact_request_held_t *x = a, *y = b;

	return x->received_at < y->received_at ? -1 : x->received_at > y->received_at;
}

fzn_contact_request_err_t fzn_contact_request_list(const fzn_persist_ops_t *store,
                                                   fzn_contact_request_held_t *out, size_t cap,
                                                   size_t *count)
{
	struct request_into in;
	fzn_contact_request_err_t err;

	if (!count)
		return FZN_CONTACT_REQUEST_ERR_MALFORMED;
	*count = 0;
	if (!store || (!out && cap))
		return FZN_CONTACT_REQUEST_ERR_MALFORMED;
	in.out = out;
	in.cap = cap;
	in.n = 0;
	err = fzn_contact_request_each(store, request_into, &in);
	if (err != FZN_CONTACT_REQUEST_OK)
		return err;
	*count = in.n;
	if (in.n > cap)
		return FZN_CONTACT_REQUEST_ERR_ROOM;
	if (in.n > 1u)
		qsort(out, in.n, sizeof(*out), oldest_first);
	return FZN_CONTACT_REQUEST_OK;
}

/* WHAT A KEEP LEARNS IN ONE WALK: how many are held, the oldest, and up to
 * EXPIRED_BATCH of those past their expiry -- removed once the walk is
 * over, since a walker may not remove from the slot it walks. */
#define EXPIRED_BATCH 64u

struct request_room {
	uint64_t now;
	size_t held, expired;
	uint8_t gone[EXPIRED_BATCH][FZN_PUBKEY_LEN];
	int has_oldest;
	uint64_t oldest_at;
	uint8_t oldest[FZN_PUBKEY_LEN];
};

static int request_counted(void *ctx, const fzn_contact_request_held_t *held)
{
	struct request_room *r = ctx;

	r->held++;
	if (held->request.expires_at < r->now) {
		if (r->expired < EXPIRED_BATCH)
			memcpy(r->gone[r->expired++], held->request.card.host.owner, FZN_PUBKEY_LEN);
		return 1;
	}
	if (!r->has_oldest || held->received_at < r->oldest_at) {
		r->has_oldest = 1;
		r->oldest_at = held->received_at;
		memcpy(r->oldest, held->request.card.host.owner, FZN_PUBKEY_LEN);
	}
	return 1;
}

fzn_contact_request_err_t fzn_contact_request_keep(const fzn_persist_ops_t *store,
                                                   const fzn_contact_request_t *r, uint64_t now,
                                                   size_t *evicted)
{
	static uint8_t bytes[HELD_MAX];
	static struct request_room room;
	fzn_contact_request_held_t same;
	fzn_contact_request_err_t err;
	size_t len = 0, i;

	if (evicted)
		*evicted = 0;
	if (!store || !store->save || !store->remove || !r)
		return FZN_CONTACT_REQUEST_ERR_MALFORMED;
	if (fzn_contact_request_encode(r, bytes + 8, sizeof(bytes) - 8u, &len)
	    != FZN_CONTACT_REQUEST_OK)
		return FZN_CONTACT_REQUEST_ERR_MALFORMED;
	/* ROOM FOR A NEW ONE, unless it only replaces its asker's earlier
	 * request: the expired go first, then the oldest while full. ONE THAT
	 * REPLACES keeps the first one's time (sec 1799): the asker's node says
	 * its request again each round, and a list ordered by that time moved
	 * its rows under a person choosing one (fuzzypickles, 20261212T1705Z). */
	if (fzn_contact_request_get(store, r->card.host.owner, &same) == FZN_CONTACT_REQUEST_OK) {
		fzn_put_be64(bytes, same.received_at);
	} else {
		fzn_put_be64(bytes, now);
		for (;;) {
			memset(&room, 0, sizeof(room));
			room.now = now;
			err = fzn_contact_request_each(store, request_counted, &room);
			if (err != FZN_CONTACT_REQUEST_OK)
				return err;
			for (i = 0; i < room.expired; i++)
				if (!store->remove(store->ctx, FZN_PERSIST_CONTACT_REQUEST, room.gone[i]))
					return FZN_CONTACT_REQUEST_ERR_BACKEND;
			room.held -= room.expired;
			if (room.expired == EXPIRED_BATCH)
				continue;
			if (room.held < FZN_CONTACT_REQUESTS_MAX || !room.has_oldest)
				break;
			if (!store->remove(store->ctx, FZN_PERSIST_CONTACT_REQUEST, room.oldest))
				return FZN_CONTACT_REQUEST_ERR_BACKEND;
			if (evicted)
				(*evicted)++;
		}
	}
	return store->save(store->ctx, FZN_PERSIST_CONTACT_REQUEST, r->card.host.owner, bytes,
	                   8u + len)
	               ? FZN_CONTACT_REQUEST_OK
	               : FZN_CONTACT_REQUEST_ERR_BACKEND;
}

fzn_contact_request_err_t fzn_contact_request_drop(const fzn_persist_ops_t *store,
                                                   const uint8_t root[FZN_PUBKEY_LEN])
{
	fzn_contact_request_held_t held;

	if (!store || !store->remove || !root)
		return FZN_CONTACT_REQUEST_ERR_MALFORMED;
	if (fzn_contact_request_get(store, root, &held) != FZN_CONTACT_REQUEST_OK)
		return FZN_CONTACT_REQUEST_ERR_ABSENT;
	return store->remove(store->ctx, FZN_PERSIST_CONTACT_REQUEST, root)
	               ? FZN_CONTACT_REQUEST_OK
	               : FZN_CONTACT_REQUEST_ERR_BACKEND;
}

/* ---- refused by this user, sec 858 -------------------------------------- */

#define REFUSED_LEN (FZN_CONTACT_REQUEST_NONCE_LEN + 8u)
/* IN PLACE OF ITS EXPIRY, where one that says `knows` was refused, sec 2192: for good. */
#define REFUSED_KNOWS UINT64_MAX

/* 1 WHERE THIS USER REFUSED, for good, whatever of ROOT's says that the two are contacts. */
int fzn_contact_request_refused_known(const fzn_persist_ops_t *store, const uint8_t root[FZN_PUBKEY_LEN])
{
	uint8_t bytes[REFUSED_LEN];
	size_t len = 0;

	return store && store->load && root
	       && store->load(store->ctx, FZN_PERSIST_CONTACT_REFUSED, root, bytes, sizeof(bytes), &len) && len == sizeof(bytes)
	       && fzn_get_be64(bytes + FZN_CONTACT_REQUEST_NONCE_LEN) == REFUSED_KNOWS;
}

fzn_contact_request_err_t fzn_contact_request_refuse(const fzn_persist_ops_t *store,
                                                     const uint8_t root[FZN_PUBKEY_LEN])
{
	fzn_contact_request_held_t held;
	uint8_t bytes[REFUSED_LEN];
	int for_good;

	if (!store || !store->save || !store->remove || !root)
		return FZN_CONTACT_REQUEST_ERR_MALFORMED;
	if (fzn_contact_request_get(store, root, &held) != FZN_CONTACT_REQUEST_OK)
		return FZN_CONTACT_REQUEST_ERR_ABSENT;
	memcpy(bytes, held.request.nonce, FZN_CONTACT_REQUEST_NONCE_LEN);
	for_good = held.request.knows
	           || fzn_contact_request_refused_known(store, root);
	fzn_put_be64(bytes + FZN_CONTACT_REQUEST_NONCE_LEN, for_good ? REFUSED_KNOWS : held.request.expires_at);
	/* THE REFUSAL KEPT FIRST: a cut between the two leaves the request
	 * held and refused, shown until refused again, never lost unrefused. */
	if (!store->save(store->ctx, FZN_PERSIST_CONTACT_REFUSED, root, bytes, sizeof(bytes)))
		return FZN_CONTACT_REQUEST_ERR_BACKEND;
	return store->remove(store->ctx, FZN_PERSIST_CONTACT_REQUEST, root)
	               ? FZN_CONTACT_REQUEST_OK
	               : FZN_CONTACT_REQUEST_ERR_BACKEND;
}

fzn_contact_request_err_t fzn_contact_request_pass(const fzn_persist_ops_t *store, const fzn_contact_request_t *r)
{
	fzn_contact_request_held_t held;
	uint8_t bytes[REFUSED_LEN];

	if (!store || !store->save || !store->remove || !r)
		return FZN_CONTACT_REQUEST_ERR_MALFORMED;
	memcpy(bytes, r->nonce, FZN_CONTACT_REQUEST_NONCE_LEN);
	fzn_put_be64(bytes + FZN_CONTACT_REQUEST_NONCE_LEN,
	             r->knows || fzn_contact_request_refused_known(store, r->card.host.owner) ? REFUSED_KNOWS : r->expires_at);
	if (!store->save(store->ctx, FZN_PERSIST_CONTACT_REFUSED, r->card.host.owner, bytes, sizeof(bytes)))
		return FZN_CONTACT_REQUEST_ERR_BACKEND;
	/* ONE THEY ASKED AFRESH since, held here, is another. */
	if (fzn_contact_request_get(store, r->card.host.owner, &held) != FZN_CONTACT_REQUEST_OK
	    || memcmp(held.request.nonce, r->nonce, FZN_CONTACT_REQUEST_NONCE_LEN) != 0)
		return FZN_CONTACT_REQUEST_OK;
	return store->remove(store->ctx, FZN_PERSIST_CONTACT_REQUEST, r->card.host.owner) ? FZN_CONTACT_REQUEST_OK
	                                                                                  : FZN_CONTACT_REQUEST_ERR_BACKEND;
}

int fzn_contact_request_refused(const fzn_persist_ops_t *store, const fzn_contact_request_t *r,
                                uint64_t now)
{
	uint8_t bytes[REFUSED_LEN];
	size_t len = 0;
	uint64_t expires;

	if (!store || !store->load || !r
	    || !store->load(store->ctx, FZN_PERSIST_CONTACT_REFUSED, r->card.host.owner, bytes,
	                    sizeof(bytes), &len)
	    || len != sizeof(bytes))
		return 0;
	expires = fzn_get_be64(bytes + FZN_CONTACT_REQUEST_NONCE_LEN);
	if (now >= expires) {
		if (store->remove)
			(void)store->remove(store->ctx, FZN_PERSIST_CONTACT_REFUSED, r->card.host.owner);
		return 0;
	}
	return (r->knows && expires == REFUSED_KNOWS) || memcmp(bytes, r->nonce, FZN_CONTACT_REQUEST_NONCE_LEN) == 0;
}

/* ---- asked by this user ------------------------------------------------- */

#define ASKED_MAX (1u + 2u + FZN_CONTACT_CARD_MAX + FZN_CONTACT_REQUEST_MAX)

fzn_contact_request_err_t fzn_contact_asked_get(const fzn_persist_ops_t *store,
                                                const uint8_t root[FZN_PUBKEY_LEN],
                                                fzn_contact_asked_t *out)
{
	static uint8_t bytes[ASKED_MAX];
	size_t len = 0, card_len;

	if (!store || !store->load || !root || !out)
		return FZN_CONTACT_REQUEST_ERR_MALFORMED;
	memset(out, 0, sizeof(*out));
	if (!store->load(store->ctx, FZN_PERSIST_CONTACT_ASKED, root, bytes, sizeof(bytes), &len)
	    || len < 3u || bytes[0] > 1u)
		return FZN_CONTACT_REQUEST_ERR_ABSENT;
	card_len = fzn_get_be16(bytes + 1);
	if (len < 3u + card_len
	    || fzn_contact_card_decode_carried(bytes + 3, card_len, &out->card) != FZN_CONTACT_CARD_OK
	    || fzn_contact_request_decode(bytes + 3 + card_len, len - 3u - card_len, &out->request)
	               != FZN_CONTACT_REQUEST_OK
	    || memcmp(out->card.host.owner, root, FZN_PUBKEY_LEN) != 0)
		return FZN_CONTACT_REQUEST_ERR_ABSENT;
	out->answered = bytes[0];
	return FZN_CONTACT_REQUEST_OK;
}

fzn_contact_request_err_t fzn_contact_asked_keep(const fzn_persist_ops_t *store,
                                                 const fzn_contact_asked_t *a)
{
	static uint8_t bytes[ASKED_MAX];
	size_t card_len = 0, req_len = 0;

	if (!store || !store->save || !a)
		return FZN_CONTACT_REQUEST_ERR_MALFORMED;
	if (fzn_contact_card_encode(&a->card, bytes + 3, sizeof(bytes) - 3u, &card_len)
	            != FZN_CONTACT_CARD_OK
	    || fzn_contact_request_encode(&a->request, bytes + 3 + card_len,
	                                  sizeof(bytes) - 3u - card_len, &req_len)
	               != FZN_CONTACT_REQUEST_OK)
		return FZN_CONTACT_REQUEST_ERR_MALFORMED;
	bytes[0] = a->answered ? 1u : 0u;
	fzn_put_be16(bytes + 1, (uint16_t)card_len);
	return store->save(store->ctx, FZN_PERSIST_CONTACT_ASKED, a->card.host.owner, bytes,
	                   3u + card_len + req_len)
	               ? FZN_CONTACT_REQUEST_OK
	               : FZN_CONTACT_REQUEST_ERR_BACKEND;
}

/* EVERY REQUEST THIS USER SENT to `fn`, walked. sec 704. */
struct asked_walk {
	const fzn_persist_ops_t *store;
	int (*fn)(void *ctx, const fzn_contact_asked_t *asked);
	void *ctx;
};

static int asked_walked(void *arg, const uint8_t root[FZN_PUBKEY_LEN])
{
	static fzn_contact_asked_t asked;
	struct asked_walk *w = arg;

	if (fzn_contact_asked_get(w->store, root, &asked) != FZN_CONTACT_REQUEST_OK)
		return 1;
	return w->fn(w->ctx, &asked);
}

fzn_contact_request_err_t fzn_contact_asked_each(const fzn_persist_ops_t *store,
                                                 int (*fn)(void *ctx,
                                                           const fzn_contact_asked_t *asked),
                                                 void *ctx)
{
	struct asked_walk w;

	if (!store || !store->load || !fn)
		return FZN_CONTACT_REQUEST_ERR_MALFORMED;
	w.store = store;
	w.fn = fn;
	w.ctx = ctx;
	return fzn_persist_each(store, FZN_PERSIST_CONTACT_ASKED, asked_walked, &w)
	               ? FZN_CONTACT_REQUEST_OK
	               : FZN_CONTACT_REQUEST_ERR_BACKEND;
}

fzn_contact_request_err_t fzn_contact_asked_drop(const fzn_persist_ops_t *store, const uint8_t root[FZN_PUBKEY_LEN])
{
	static fzn_contact_asked_t a;

	if (!store || !store->remove || !root)
		return FZN_CONTACT_REQUEST_ERR_MALFORMED;
	if (fzn_contact_asked_get(store, root, &a) != FZN_CONTACT_REQUEST_OK)
		return FZN_CONTACT_REQUEST_OK;
	return store->remove(store->ctx, FZN_PERSIST_CONTACT_ASKED, root) ? FZN_CONTACT_REQUEST_OK : FZN_CONTACT_REQUEST_ERR_BACKEND;
}

struct asked_into {
	fzn_contact_asked_t *out;
	size_t cap, n;
};

static int asked_into(void *ctx, const fzn_contact_asked_t *asked)
{
	struct asked_into *in = ctx;

	if (in->n < in->cap)
		in->out[in->n] = *asked;
	in->n++;
	return 1;
}

fzn_contact_request_err_t fzn_contact_asked_list(const fzn_persist_ops_t *store,
                                                 fzn_contact_asked_t *out, size_t cap,
                                                 size_t *count)
{
	struct asked_into in;
	fzn_contact_request_err_t err;

	if (!count)
		return FZN_CONTACT_REQUEST_ERR_MALFORMED;
	*count = 0;
	if (!store || (!out && cap))
		return FZN_CONTACT_REQUEST_ERR_MALFORMED;
	in.out = out;
	in.cap = cap;
	in.n = 0;
	err = fzn_contact_asked_each(store, asked_into, &in);
	if (err != FZN_CONTACT_REQUEST_OK)
		return err;
	*count = in.n;
	return in.n > cap ? FZN_CONTACT_REQUEST_ERR_ROOM : FZN_CONTACT_REQUEST_OK;
}

fzn_contact_request_err_t fzn_contact_asked_answered(const fzn_persist_ops_t *store,
                                                     const uint8_t root[FZN_PUBKEY_LEN])
{
	static fzn_contact_asked_t a;

	if (fzn_contact_asked_get(store, root, &a) != FZN_CONTACT_REQUEST_OK)
		return FZN_CONTACT_REQUEST_ERR_ABSENT;
	if (a.answered)
		return FZN_CONTACT_REQUEST_OK;
	a.answered = 1;
	return fzn_contact_asked_keep(store, &a);
}
