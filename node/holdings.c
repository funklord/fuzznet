/* See holdings.h. */

#include "holdings.h"

#include "settings.h"
#include "trusted.h"
#include "../chain/chain.h"
#include "../chain/revocation.h"
#include "../chain/root_log.h"
#include "../chain/succession.h"
#include "../roster/roster.h"
#include "../wire/bytes.h"
#include "../wire/generated/trusted_row.h"

#include <stdlib.h>
#include <string.h>

const char *fzn_holdings_err_str(fzn_holdings_err_t err)
{
	switch (err) {
	case FZN_HOLDINGS_OK:
		return "ok";
	case FZN_HOLDINGS_MALFORMED:
		return "malformed";
	case FZN_HOLDINGS_BACKEND:
		return "the store could not list or load";
	case FZN_HOLDINGS_FULL:
		return "more objects of the class than are listed";
	}
	return "unknown";
}

/* WHERE A CLASS'S OBJECT SITS IN ITS ROW: after a persist head, after a
 * setting row's own head, or the whole row; at a fixed length or to the
 * row's end; under one of up to four tags. And where a class's objects are kept in two
 * slots, the second's shape: the trusted set's records are the estate's roots as the root
 * log's are (sec 1868), and a class of their own would be one an older peer refuses the
 * whole digest for. */
enum head { HEAD_NONE, HEAD_PERSIST, HEAD_SETTING, HEAD_TRUSTED };

static const struct class_shape {
	fzn_persist_slot_t slot;
	enum head head;
	size_t len; /* 0: to the row's end */
	uint8_t tags[4];
	const struct class_shape *also;
} TRUSTED = {
	FZN_PERSIST_TRUSTED, HEAD_TRUSTED, 0u, { FZN_OBJECT_TRUSTED_FOUNDING, FZN_OBJECT_TRUSTED_CHANGE, FZN_OBJECT_TRUSTED_HALT }, NULL,
}, SHAPES[FZN_HOLDINGS_CLASSES] = {
	[FZN_HOLDINGS_GRANTS] = { FZN_PERSIST_GRANT, HEAD_NONE, FZN_HOP_LEN, { FZN_OBJECT_HOP }, NULL },
	[FZN_HOLDINGS_ROOTS] = {
		FZN_PERSIST_ROOT_CHANGE, HEAD_PERSIST, 0u,
		{
			FZN_OBJECT_ROOT_ADD, FZN_OBJECT_ROOT_REMOVE,
			FZN_OBJECT_QUORUM_SET, FZN_OBJECT_RETENTION_SET,
		},
		&TRUSTED,
	},
	[FZN_HOLDINGS_VOTES] = { FZN_PERSIST_VOTE, HEAD_PERSIST, FZN_REVOCATION_LEN,
	                         { FZN_OBJECT_REVOCATION, FZN_OBJECT_WITHDRAWAL }, NULL },
	[FZN_HOLDINGS_CONFIRMS] = { FZN_PERSIST_ADMIN_CONFIRM, HEAD_PERSIST, FZN_ADMIN_CONFIRM_LEN,
	                            { FZN_OBJECT_ADMIN_CONFIRM }, NULL },
	[FZN_HOLDINGS_RETENTION] = { FZN_PERSIST_ADMIN_RETENTION, HEAD_PERSIST,
	                             FZN_RETENTION_SET_LEN, { FZN_OBJECT_RETENTION_SET }, NULL },
	[FZN_HOLDINGS_ROSTER] = {
		FZN_PERSIST_ROSTER, HEAD_PERSIST, FZN_ROSTER_MIN_LEN,
		{ FZN_OBJECT_ROSTER_ADD, FZN_OBJECT_ROSTER_REMOVE, FZN_OBJECT_ROSTER_SET },
		NULL,
	},
	[FZN_HOLDINGS_SUCCESSIONS] = { FZN_PERSIST_SUCCESSION, HEAD_PERSIST, FZN_SUCCESSION_LEN,
	                               { FZN_OBJECT_SUCCESSION }, NULL },
	[FZN_HOLDINGS_SETTINGS] = { FZN_PERSIST_SETTING, HEAD_SETTING, 0u, { FZN_OBJECT_SETTING }, NULL },
	[FZN_HOLDINGS_NOTES] = { FZN_PERSIST_NOTE, HEAD_PERSIST, 0u, { FZN_OBJECT_RECORD }, NULL },
};

/* The class's object in `row`: its offset and length, or 0. */
static int object_in(const struct class_shape *shape, const uint8_t *row, size_t len, size_t *at,
                     size_t *object_len)
{
	size_t start = 0, n, i;

	if (shape->head == HEAD_PERSIST)
		start = FZN_PERSIST_HEAD_LEN;
	else if (shape->head == HEAD_TRUSTED)
		start = FZN_TRUSTED_ROW_TRUSTED_ROW_SIZE_MIN;
	else if (shape->head == HEAD_SETTING && !(start = fzn_node_settings_row_setting(row, len)))
		return 0;
	if (len <= start + 2u)
		return 0;
	n = shape->len ? shape->len : len - start;
	if (len - start < n || row[start] != (uint8_t)FZN_SIGNED_VERSION)
		return 0;
	for (i = 0; i < sizeof(shape->tags) && shape->tags[i]; i++)
		if (row[start + 1u] == shape->tags[i]) {
			*at = start;
			*object_len = n;
			return 1;
		}
	return 0;
}

/* A CLASS'S SUBJECTS, every one, into room grown to hold them, sec 970: a
 * walk, as `list` refuses past its caller's room. */
struct subjects {
	uint8_t (*s)[FZN_PUBKEY_LEN];
	size_t n, room;
	int failed;
};

static int subject_in(void *arg, const uint8_t subject[FZN_PUBKEY_LEN])
{
	struct subjects *w = arg;

	if (w->n == w->room) {
		size_t room = w->room ? w->room * 2u : 256u;
		uint8_t (*more)[FZN_PUBKEY_LEN] = realloc(w->s, room * sizeof(*more));

		if (!more) {
			w->failed = 1;
			return 0;
		}
		w->s = more;
		w->room = room;
	}
	memcpy(w->s[w->n++], subject, FZN_PUBKEY_LEN);
	return 1;
}

fzn_holdings_err_t fzn_holdings_each(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash,
                                     fzn_holdings_class_t cls, fzn_holdings_fn each, void *ctx,
                                     size_t *count)
{
	static uint8_t row[4096];
	const struct class_shape *shape;
	struct subjects w;
	size_t i, handed = 0;
	int stopped = 0;
	fzn_holdings_err_t err = FZN_HOLDINGS_OK;

	_Static_assert(sizeof(row) >= FZN_TRUSTED_ROW_TRUSTED_ROW_SIZE_MIN + FZN_NODE_TRUSTED_MAX,
	               "a row of the trusted set is read whole");
	if (count)
		*count = 0;
	if (!store || (!store->list && !store->each) || !store->load || !hash || !hash->hash || !each
	    || (unsigned)cls >= FZN_HOLDINGS_CLASSES)
		return FZN_HOLDINGS_MALFORMED;
	memset(&w, 0, sizeof(w));
	for (shape = &SHAPES[cls]; shape && err == FZN_HOLDINGS_OK && !stopped; shape = shape->also) {
		w.n = 0;
		/* A WALK THAT DID NOT END FAILS: a class listed in part is not a class
		 * digested. */
		if (!fzn_persist_each(store, shape->slot, subject_in, &w) || w.failed) {
			err = FZN_HOLDINGS_BACKEND;
			break;
		}
		for (i = 0; i < w.n; i++) {
			uint8_t id[FZN_HOLDINGS_ID_LEN];
			size_t len = 0, at = 0, object_len = 0;

			if (!store->load(store->ctx, shape->slot, w.s[i], row, sizeof(row), &len)) {
				err = FZN_HOLDINGS_BACKEND;
				break;
			}
			if (!object_in(shape, row, len, &at, &object_len))
				continue;
			if (!hash->hash(hash->ctx, id, sizeof(id), row + at, object_len)) {
				err = FZN_HOLDINGS_BACKEND;
				break;
			}
			handed++;
			if (!each(ctx, id, row + at, object_len)) {
				stopped = 1;
				break;
			}
		}
	}
	free(w.s);
	if (count)
		*count = handed;
	return err;
}

struct collecting {
	uint8_t (*ids)[FZN_HOLDINGS_ID_LEN];
	size_t max, n;
	int full;
	/* GROWN, sec 970: `ids` is `*grown`, realloc'd past `max`. */
	uint8_t (**grown)[FZN_HOLDINGS_ID_LEN];
	size_t *room;
};

static int collect(void *ctx, const uint8_t id[FZN_HOLDINGS_ID_LEN], const uint8_t *object,
                   size_t len)
{
	struct collecting *c = (struct collecting *)ctx;

	(void)object;
	(void)len;
	if (c->n >= c->max && c->grown) {
		size_t room = c->max ? c->max * 2u : 256u;
		uint8_t (*more)[FZN_HOLDINGS_ID_LEN] = realloc(*c->grown, room * sizeof(*more));

		if (more) {
			*c->grown = c->ids = more;
			*c->room = c->max = room;
		}
	}
	if (c->n >= c->max) {
		c->full = 1;
		return 0;
	}
	memcpy(c->ids[c->n++], id, FZN_HOLDINGS_ID_LEN);
	return 1;
}

static int by_id(const void *a, const void *b)
{
	return memcmp(a, b, FZN_HOLDINGS_ID_LEN);
}

fzn_holdings_err_t fzn_holdings_ids(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash,
                                    fzn_holdings_class_t cls,
                                    uint8_t (*ids)[FZN_HOLDINGS_ID_LEN], size_t max,
                                    size_t *count)
{
	struct collecting c;
	fzn_holdings_err_t err;

	if (!ids || !count)
		return FZN_HOLDINGS_MALFORMED;
	*count = 0;
	c.ids = ids;
	c.max = max;
	c.n = 0;
	c.full = 0;
	c.grown = NULL;
	c.room = NULL;
	err = fzn_holdings_each(store, hash, cls, collect, &c, NULL);
	if (err != FZN_HOLDINGS_OK)
		return err;
	if (c.full)
		return FZN_HOLDINGS_FULL;
	if (c.n)
		qsort(ids, c.n, FZN_HOLDINGS_ID_LEN, by_id);
	*count = c.n;
	return FZN_HOLDINGS_OK;
}

/* A CLASS KEPT WHILE ITS SLOT STANDS, sec 971: every digest -- served and
 * asked, each round, of every peer -- read and hashed the whole class again,
 * 60 per cent of a member's time in an estate of 30 (sec 969). Kept by store,
 * hash and the slot's stamp, so a store that cannot say (`stamp` NULL or 0)
 * is read whole as before. */
static struct kept_class {
	const fzn_persist_ops_t *store;
	const fzn_hash_ops_t *hash;
	uint64_t stamp;
	uint8_t (*ids)[FZN_HOLDINGS_ID_LEN];
	size_t n, room;
	uint8_t digest[FZN_HOLDINGS_ID_LEN];
	int has_digest;
} kept[FZN_HOLDINGS_CLASSES];

static uint64_t stamp_of(const fzn_persist_ops_t *store, fzn_holdings_class_t cls)
{
	const struct class_shape *const also = SHAPES[cls].also;
	const uint64_t one = store->stamp ? store->stamp(store->ctx, SHAPES[cls].slot) : 0u,
	               two = also && one ? store->stamp(store->ctx, also->slot) : 1u;

	/* BOTH SLOTS' where there are two: each only ever goes up, and so does their sum. */
	return one && two ? (also ? one + two : one) : 0u;
}

/* The kept class, when it is still what the store holds. */
static struct kept_class *kept_now(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash,
                                   fzn_holdings_class_t cls)
{
	struct kept_class *k = &kept[cls];
	uint64_t at = stamp_of(store, cls);

	return at && k->stamp == at && k->store == store && k->hash == hash ? k : NULL;
}

/* Keep `n` ids just read, at the slot's stamp now. */
static void keep(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash,
                 fzn_holdings_class_t cls, const uint8_t (*ids)[FZN_HOLDINGS_ID_LEN], size_t n)
{
	struct kept_class *k = &kept[cls];
	uint64_t at = stamp_of(store, cls);

	k->stamp = 0;
	k->has_digest = 0;
	if (!at)
		return;
	if (n > k->room) {
		uint8_t (*more)[FZN_HOLDINGS_ID_LEN] = realloc(k->ids, n * sizeof(*more));

		if (!more)
			return;
		k->ids = more;
		k->room = n;
	}
	if (n)
		memcpy(k->ids, ids, n * FZN_HOLDINGS_ID_LEN);
	k->n = n;
	k->store = store;
	k->hash = hash;
	k->stamp = at;
}

fzn_holdings_err_t fzn_holdings_ids_all(const fzn_persist_ops_t *store,
                                        const fzn_hash_ops_t *hash, fzn_holdings_class_t cls,
                                        uint8_t (**ids)[FZN_HOLDINGS_ID_LEN], size_t *room,
                                        size_t *count)
{
	struct collecting c;
	struct kept_class *k;
	fzn_holdings_err_t err;

	if (!ids || !room || !count)
		return FZN_HOLDINGS_MALFORMED;
	*count = 0;
	if (!store || !hash || (unsigned)cls >= FZN_HOLDINGS_CLASSES)
		return FZN_HOLDINGS_MALFORMED;
	if ((k = kept_now(store, hash, cls)) != NULL) {
		if (k->n > *room || !*ids) {
			uint8_t (*more)[FZN_HOLDINGS_ID_LEN] = realloc(*ids, (k->n ? k->n : 1u)
			                                                              * sizeof(*more));

			if (!more)
				return FZN_HOLDINGS_BACKEND;
			*ids = more;
			*room = k->n ? k->n : 1u;
		}
		if (k->n)
			memcpy(*ids, k->ids, k->n * FZN_HOLDINGS_ID_LEN);
		*count = k->n;
		return FZN_HOLDINGS_OK;
	}
	c.ids = *ids;
	c.max = *ids ? *room : 0;
	c.n = 0;
	c.full = 0;
	c.grown = ids;
	c.room = room;
	err = fzn_holdings_each(store, hash, cls, collect, &c, NULL);
	if (err != FZN_HOLDINGS_OK)
		return err;
	if (c.full)
		return FZN_HOLDINGS_BACKEND;
	if (c.n)
		qsort(*ids, c.n, FZN_HOLDINGS_ID_LEN, by_id);
	*count = c.n;
	keep(store, hash, cls, (const uint8_t(*)[FZN_HOLDINGS_ID_LEN])*ids, c.n);
	return FZN_HOLDINGS_OK;
}

int fzn_holdings_among(const uint8_t (*ids)[FZN_HOLDINGS_ID_LEN], size_t count,
                       const uint8_t id[FZN_HOLDINGS_ID_LEN])
{
	return ids && id && count && bsearch(id, ids, count, FZN_HOLDINGS_ID_LEN, by_id) != NULL;
}

fzn_holdings_err_t fzn_holdings_digest(const fzn_persist_ops_t *store,
                                       const fzn_hash_ops_t *hash, fzn_holdings_class_t cls,
                                       uint8_t digest[FZN_HOLDINGS_ID_LEN], size_t *count)
{
	static const char DOMAIN[] = "fuzznet.holdings";
	/* GROWN, sec 970, and kept for the next digest. */
	static uint8_t (*ids)[FZN_HOLDINGS_ID_LEN], *in;
	static size_t ids_room, in_room;
	size_t n = 0, at = sizeof(DOMAIN) - 1u;
	fzn_holdings_err_t err;

	struct kept_class *k;

	if (count)
		*count = 0;
	if (!digest)
		return FZN_HOLDINGS_MALFORMED;
	if (store && hash && (unsigned)cls < FZN_HOLDINGS_CLASSES
	    && (k = kept_now(store, hash, cls)) != NULL && k->has_digest) {
		memcpy(digest, k->digest, FZN_HOLDINGS_ID_LEN);
		if (count)
			*count = k->n;
		return FZN_HOLDINGS_OK;
	}
	err = fzn_holdings_ids_all(store, hash, cls, &ids, &ids_room, &n);
	if (err != FZN_HOLDINGS_OK)
		return err;
	if (at + 1u + 8u + (n * FZN_HOLDINGS_ID_LEN) > in_room) {
		size_t want = at + 1u + 8u + (n * FZN_HOLDINGS_ID_LEN);
		uint8_t *more = realloc(in, want);

		if (!more)
			return FZN_HOLDINGS_BACKEND;
		in = more;
		in_room = want;
	}
	if (n)
		memcpy(in + at + 1u + 8u, ids, n * FZN_HOLDINGS_ID_LEN);
	memcpy(in, DOMAIN, at);
	in[at] = (uint8_t)cls;
	fzn_put_be64(in + at + 1u, (uint64_t)n);
	if (!hash->hash(hash->ctx, digest, FZN_HOLDINGS_ID_LEN, in,
	                at + 1u + 8u + (n * FZN_HOLDINGS_ID_LEN)))
		return FZN_HOLDINGS_BACKEND;
	if ((k = kept_now(store, hash, cls)) != NULL && k->n == n) {
		memcpy(k->digest, digest, FZN_HOLDINGS_ID_LEN);
		k->has_digest = 1;
	}
	if (count)
		*count = n;
	return FZN_HOLDINGS_OK;
}
