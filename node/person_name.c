/* See person_name.h. */

#include "person_name.h"

#include <stdlib.h>
#include <string.h>

#include "../contact/contact.h"
#include "../wire/bytes.h"
#include "../wire/cmd.h"
#include "../wire/generated/person_name_record.h"
#include "../wire/generated/person_name_record_build.h"
#include "types.h"

#define ASK_HEAD 163u
#define SAID_HEAD 5u

/* ---- one statement -------------------------------------------------------- */

static int whole(const fzn_person_name_t *n)
{
	return n && n->name_len <= FZN_PERSON_NAME_LEN_MAX && (!n->name_len || fzn_contact_name_ok(n->name, n->name_len));
}

size_t fzn_person_name_encode(const fzn_person_name_t *n, uint8_t *out, size_t cap)
{
	uint32_t wrote = 0;

	return whole(n) && out && cap <= UINT32_MAX
	                       && fzn_person_name_record_fzn_person_name_build(out, (uint32_t)cap, 1u, (uint8_t)FZN_OBJECT_PERSON_NAME,
	                                                                       n->root, n->host, n->at, (const uint8_t *)n->name,
	                                                                       n->name_len, n->sig, &wrote)
	                                  == SITU_OK
	               ? wrote
	               : 0u;
}

static void of_view(situ_view_t v, fzn_person_name_t *out)
{
	memset(out, 0, sizeof(*out));
	memcpy(out->root, fzn_person_name_record_fzn_person_name_root_ptr(v), FZN_PUBKEY_LEN);
	memcpy(out->host, fzn_person_name_record_fzn_person_name_host_ptr(v), FZN_PUBKEY_LEN);
	out->at = fzn_person_name_record_fzn_person_name_at_get(v);
	out->name_len = fzn_person_name_record_fzn_person_name_name_len_get(v);
	memcpy(out->name, fzn_person_name_record_fzn_person_name_name_ptr(v), out->name_len);
	memcpy(out->sig, fzn_person_name_record_fzn_person_name_sig_ptr(v), FZN_SIG_LEN);
}

int fzn_person_name_decode(const uint8_t *bytes, size_t len, fzn_person_name_t *out)
{
	situ_msg_t m;
	situ_view_t v;
	uint32_t need = 0;

	if (!bytes || !out || len > UINT32_MAX
	    || fzn_person_name_record_fzn_person_name_required(bytes, (uint32_t)len, &need) != SITU_OK || need != len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);
	if (fzn_person_name_record_fzn_person_name_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_person_name_record_fzn_person_name_validate(v) != SITU_OK)
		return 0;
	of_view(v, out);
	return whole(out);
}

int fzn_person_name_sign(fzn_person_name_t *n, const fzn_sign_ops_t *sign)
{
	uint8_t bytes[FZN_PERSON_NAME_RECORD_MAX];
	const size_t len = fzn_person_name_encode(n, bytes, sizeof(bytes));

	return len && sign && sign->sign && sign->sign(sign->ctx, n->sig, bytes, len - FZN_SIG_LEN);
}

static int signed_by_its_host(const fzn_person_name_t *n, const fzn_sign_ops_t *sign)
{
	uint8_t bytes[FZN_PERSON_NAME_RECORD_MAX];
	const size_t len = fzn_person_name_encode(n, bytes, sizeof(bytes));

	return len && sign && sign->verify && sign->verify(sign->ctx, n->host, bytes, len - FZN_SIG_LEN, n->sig);
}

int fzn_person_name_cmp(const fzn_person_name_t *a, const fzn_person_name_t *b)
{
	if (a->at != b->at)
		return a->at > b->at ? 1 : -1;
	/* THE NAMES ARE PADDED WITH ZEROS, and hold none. */
	return memcmp(a->name, b->name, FZN_PERSON_NAME_LEN_MAX);
}

/* ---- the rows ------------------------------------------------------------- */

static fzn_person_name_t *row_new(fzn_person_names_t *t)
{
	if (t->n == t->cap) {
		const size_t cap = t->cap ? 2u * t->cap : 16u;
		fzn_person_name_t *more = realloc(t->row, cap * sizeof(*more));

		if (!more)
			return NULL;
		t->row = more;
		t->cap = cap;
	}
	return &t->row[t->n++];
}

static int row_read(void *ctx, const uint8_t key[FZN_PUBKEY_LEN])
{
	fzn_person_names_t *const t = ctx;
	uint8_t bytes[FZN_PERSON_NAME_RECORD_MAX];
	fzn_person_name_t n, *r;
	size_t len = 0;

	if (!t->store->load(t->store->ctx, FZN_PERSIST_PERSON_NAME, key, bytes, sizeof(bytes), &len)
	    || len > sizeof(bytes) || !fzn_person_name_decode(bytes, len, &n) || memcmp(n.root, key, FZN_PUBKEY_LEN) != 0
	    || !(r = row_new(t))) {
		t->unread++;
		return 1;
	}
	*r = n;
	return 1;
}

static fzn_person_name_t *row_of(fzn_person_names_t *t, const uint8_t root[FZN_PUBKEY_LEN])
{
	size_t i;

	if (!t || !t->store || !t->store->load)
		return NULL;
	if (!t->loaded) {
		t->loaded = 1;
		(void)fzn_persist_each(t->store, FZN_PERSIST_PERSON_NAME, row_read, t);
	}
	for (i = 0; root && i < t->n; i++)
		if (memcmp(t->row[i].root, root, FZN_PUBKEY_LEN) == 0)
			return &t->row[i];
	return NULL;
}

const fzn_person_name_t *fzn_person_name_of(fzn_person_names_t *t, const uint8_t root[FZN_PUBKEY_LEN])
{
	return row_of(t, root);
}

fzn_person_name_err_t fzn_person_name_keep(fzn_person_names_t *t, const fzn_person_name_t *n, const fzn_sign_ops_t *sign,
                                           uint64_t now, int over)
{
	uint8_t bytes[FZN_PERSON_NAME_RECORD_MAX];
	fzn_person_name_t *r;
	size_t len;
	int same;

	if (!t || !t->store || !t->store->save || !whole(n) || !(len = fzn_person_name_encode(n, bytes, sizeof(bytes))))
		return FZN_PERSON_NAME_MALFORMED;
	r = row_of(t, n->root);
	same = r && fzn_person_name_cmp(n, r) == 0;
	if (r && !over && fzn_person_name_cmp(n, r) <= 0)
		return FZN_PERSON_NAME_SAME;
	if (n->at > now + FZN_PERSON_NAME_AHEAD_S || !signed_by_its_host(n, sign))
		return FZN_PERSON_NAME_REFUSED;
	if (!t->store->save(t->store->ctx, FZN_PERSIST_PERSON_NAME, n->root, bytes, len) || (!r && !(r = row_new(t))))
		return FZN_PERSON_NAME_BACKEND;
	*r = *n;
	r->gen = ++t->gen;
	return same ? FZN_PERSON_NAME_SAME : FZN_PERSON_NAME_OK;
}

int fzn_person_name_forget(fzn_person_names_t *t, const uint8_t root[FZN_PUBKEY_LEN])
{
	fzn_person_name_t *const r = row_of(t, root);

	if (!r)
		return 0;
	if (!t->store->remove || !t->store->remove(t->store->ctx, FZN_PERSIST_PERSON_NAME, r->root))
		return -1;
	*r = t->row[--t->n];
	t->gen++;
	return 1;
}

void fzn_person_names_free(fzn_person_names_t *t)
{
	free(t->row);
	memset(t, 0, sizeof(*t));
}

/* ---- a group's ------------------------------------------------------------ */

int fzn_person_name_in_group(const fzn_group_t *g, const fzn_person_name_t *n)
{
	const fzn_group_host_t *const h = fzn_group_host(g, n->host);

	return h && memcmp(h->owner, n->root, FZN_PUBKEY_LEN) == 0 && fzn_group_is_member(g, n->root);
}

static size_t sixteenth(const fzn_person_name_t *n)
{
	return n->root[0] >> 4;
}

int fzn_group_names_sums(fzn_person_names_t *t, const fzn_hash_ops_t *hash, fzn_person_name_counts_fn counts, void *ctx,
                         uint8_t sums[FZN_GROUP_NAMES_SUMS][FZN_GROUP_NAMES_SUM_LEN])
{
	size_t i, k;

	memset(sums, 0, (size_t)FZN_GROUP_NAMES_SUMS * FZN_GROUP_NAMES_SUM_LEN);
	(void)row_of(t, NULL);
	for (i = 0; t && i < t->n; i++) {
		const fzn_person_name_t *const r = &t->row[i];
		uint8_t said[FZN_PUBKEY_LEN + 8u + FZN_PERSON_NAME_LEN_MAX], is[32];

		if (!counts(ctx, r))
			continue;
		/* WHAT IT SAYS, and not who signed it: two hosts of one person say the same. */
		memcpy(said, r->root, FZN_PUBKEY_LEN);
		fzn_put_be64(said + FZN_PUBKEY_LEN, r->at);
		memcpy(said + FZN_PUBKEY_LEN + 8u, r->name, FZN_PERSON_NAME_LEN_MAX);
		if (!hash || !hash->hash || !hash->hash(hash->ctx, is, sizeof(is), said, sizeof(said)))
			return 0;
		for (k = 0; k < FZN_GROUP_NAMES_SUM_LEN; k++)
			sums[sixteenth(r)][k] ^= is[k];
	}
	return 1;
}

size_t fzn_group_names_ask(fzn_person_names_t *t, const uint8_t group[32],
                           const uint8_t sums[FZN_GROUP_NAMES_SUMS][FZN_GROUP_NAMES_SUM_LEN], const uint8_t *own, uint64_t since,
                           fzn_person_name_counts_fn counts, void *ctx, uint8_t *out, size_t cap)
{
	uint8_t names[FZN_GROUP_NAMES_TOLD_MAX * FZN_PERSON_NAME_RECORD_MAX];
	size_t i, n = 0, used = 0;
	uint32_t wrote = 0;

	(void)row_of(t, NULL);
	for (i = 0; t && i < t->n && n < FZN_GROUP_NAMES_TOLD_MAX; i++)
		if ((t->row[i].gen > since || (own && memcmp(t->row[i].root, own, FZN_PUBKEY_LEN) == 0)) && counts(ctx, &t->row[i])) {
			used += fzn_person_name_encode(&t->row[i], names + used, sizeof(names) - used);
			n++;
		}
	return out && cap <= UINT32_MAX
	                       && fzn_person_name_record_fzn_group_names_ask_build(out, (uint32_t)cap, FZN_CMD_GROUPS,
	                                                                           FZN_SUBCMD_GROUPS_NAMES_ASK, group, sums[0], names,
	                                                                           (uint32_t)used, &wrote)
	                                  == SITU_OK
	               ? wrote
	               : 0u;
}

size_t fzn_group_names_answer(fzn_person_names_t *t, const uint8_t ours[FZN_GROUP_NAMES_SUMS][FZN_GROUP_NAMES_SUM_LEN],
                              const uint8_t theirs[FZN_GROUP_NAMES_SUMS][FZN_GROUP_NAMES_SUM_LEN],
                              fzn_person_name_counts_fn counts, void *ctx, uint8_t *out, size_t cap)
{
	size_t i, n = 0, used = 0, got = 0;
	uint32_t wrote = 0;
	uint8_t *names, more = 0;

	if (!out || cap < SAID_HEAD || cap > UINT32_MAX || !(names = malloc(cap)))
		return 0;
	(void)row_of(t, NULL);
	for (i = 0; t && i < t->n; i++) {
		const fzn_person_name_t *const r = &t->row[i];

		if (memcmp(ours[sixteenth(r)], theirs[sixteenth(r)], FZN_GROUP_NAMES_SUM_LEN) == 0 || !counts(ctx, r))
			continue;
		if (n == 1024u || used + FZN_PERSON_NAME_RECORD_MAX > cap - SAID_HEAD) {
			more = 1;
			break;
		}
		used += fzn_person_name_encode(r, names + used, cap - used);
		n++;
	}
	if (fzn_person_name_record_fzn_group_names_said_build(out, (uint32_t)cap, FZN_CMD_GROUPS, FZN_SUBCMD_GROUPS_NAMES, more, names,
	                                                      (uint32_t)used, &wrote)
	    == SITU_OK)
		got = wrote;
	free(names);
	return got;
}

int fzn_group_names_ask_read(const uint8_t *msg, size_t len, const uint8_t **group, const uint8_t **sums)
{
	situ_msg_t m;
	situ_view_t v;
	uint32_t need = 0;

	if (!msg || len > UINT32_MAX || fzn_person_name_record_fzn_group_names_ask_required(msg, (uint32_t)len, &need) != SITU_OK
	    || need != len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (fzn_person_name_record_fzn_group_names_ask_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_person_name_record_fzn_group_names_ask_validate(v) != SITU_OK)
		return 0;
	*group = fzn_person_name_record_fzn_group_names_ask_group_ptr(v);
	*sums = fzn_person_name_record_fzn_group_names_ask_sums_ptr(v);
	return 1;
}

int fzn_group_names_each(const uint8_t *msg, size_t len, fzn_person_name_each_fn each, void *ctx, int *more)
{
	const uint8_t *group, *sums;
	size_t at, n, i;

	if (more)
		*more = 0;
	if (fzn_group_names_ask_read(msg, len, &group, &sums)) {
		at = ASK_HEAD;
		n = msg[ASK_HEAD - 1u];
	} else {
		situ_msg_t m;
		situ_view_t v;
		uint32_t need = 0;

		if (!msg || len > UINT32_MAX || fzn_person_name_record_fzn_group_names_said_required(msg, (uint32_t)len, &need) != SITU_OK
		    || need != len)
			return 0;
		situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
		if (fzn_person_name_record_fzn_group_names_said_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
		    || fzn_person_name_record_fzn_group_names_said_validate(v) != SITU_OK)
			return 0;
		if (more)
			*more = fzn_person_name_record_fzn_group_names_said_more_get(v);
		at = SAID_HEAD;
		n = fzn_person_name_record_fzn_group_names_said_names_count(v);
	}
	/* EACH IS WHOLE, the schema says; one whose name is none we would take is passed over. */
	for (i = 0; i < n; i++) {
		fzn_person_name_t one;
		uint32_t need = 0;

		if (fzn_person_name_record_fzn_person_name_required(msg + at, (uint32_t)(len - at), &need) != SITU_OK || need > len - at)
			return 0;
		if (fzn_person_name_decode(msg + at, need, &one))
			each(ctx, &one);
		at += need;
	}
	return 1;
}
