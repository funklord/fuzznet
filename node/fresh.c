/* The keys two hosts talk under, made anew. node/fresh.h says what and why. */

#include "fresh.h"

#include <stdlib.h>
#include <string.h>

#include "../constant_time/constant_time.h"
#include "../wire/seal.h"

#define FIRST_CAP 16u

#define KEY_DOMAIN "fuzznet frame key once 1"
#define CKEY_DOMAIN "fuzznet frame commit once 1"

void fzn_node_fresh_release(fzn_node_fresh_t *t)
{
	if (!t)
		return;
	if (t->rows)
		fzn_wipe(t->rows, t->cap * sizeof(*t->rows));
	free(t->rows);
	t->rows = NULL;
	t->cap = 0;
}

/* BY ITS FIRST BYTES, which are a hash's: open addressing, never more than half full. */
static size_t place(const fzn_node_fresh_row_t *rows, size_t cap, const uint8_t lasting[FZN_AEAD_KEY_LEN])
{
	size_t at, i;

	memcpy(&at, lasting, sizeof(at));
	for (i = 0; i < cap; i++) {
		const fzn_node_fresh_row_t *row = &rows[(at + i) & (cap - 1u)];

		if (!row->used || fzn_ct_memeq(row->lasting, lasting, FZN_AEAD_KEY_LEN))
			break;
	}
	return (at + i) & (cap - 1u);
}

static size_t in_use(const fzn_node_fresh_t *t)
{
	size_t i, n = 0;

	for (i = 0; i < t->cap; i++)
		n += t->rows[i].used;
	return n;
}

/* EVERY ROW IN USE placed again among `cap`, and what held them wiped: a row taken out of
 * its run would hide the ones after it. */
static int placed_again(fzn_node_fresh_t *t, size_t cap)
{
	fzn_node_fresh_row_t *rows = calloc(cap, sizeof(*rows));
	size_t i;

	if (!rows)
		return 0;
	for (i = 0; i < t->cap; i++)
		if (t->rows[i].used)
			rows[place(rows, cap, t->rows[i].lasting)] = t->rows[i];
	fzn_node_fresh_release(t);
	t->rows = rows;
	t->cap = cap;
	return 1;
}

fzn_node_fresh_row_t *fzn_node_fresh_row(fzn_node_fresh_t *t, const uint8_t lasting[FZN_AEAD_KEY_LEN], int make)
{
	fzn_node_fresh_row_t *row;

	if (!t || !lasting)
		return NULL;
	if (t->cap) {
		row = &t->rows[place(t->rows, t->cap, lasting)];
		if (row->used)
			return row;
	}
	if (!make)
		return NULL;
	if ((in_use(t) + 1u) * 2u > t->cap && !placed_again(t, t->cap ? t->cap * 2u : FIRST_CAP))
		return NULL;
	row = &t->rows[place(t->rows, t->cap, lasting)];
	memcpy(row->lasting, lasting, FZN_AEAD_KEY_LEN);
	row->used = 1;
	return row;
}

const fzn_node_fresh_pair_t *fzn_node_fresh_pair(const fzn_node_fresh_row_t *row, unsigned nth)
{
	const fzn_node_fresh_pair_t *all[3];
	unsigned i;

	if (!row)
		return NULL;
	all[0] = &row->now;
	all[1] = &row->next;
	all[2] = &row->before;
	for (i = 0; i < 3u; i++)
		if (all[i]->made_ms && !nth--)
			return all[i];
	return NULL;
}

const fzn_node_fresh_pair_t *fzn_node_fresh_sealing(const fzn_node_fresh_row_t *row)
{
	return row && row->now.made_ms ? &row->now : NULL;
}

static int made(const fzn_random_ops_t *rng, const fzn_agree_ops_t *agree, uint8_t secret[FZN_AGREE_SECRET_LEN],
                uint8_t public_out[FZN_SESSION_ONCE_LEN])
{
	return rng && rng->fill && agree && agree->public_of && agree->agree
	       && rng->fill(rng->ctx, secret, FZN_AGREE_SECRET_LEN) && agree->public_of(agree->ctx, public_out, secret);
}

/* ONE OF THE TWO KEYS, a hash of what they are for and what the exchange came to. */
static int labelled(const fzn_hash_ops_t *hash, const char *domain, size_t len, const uint8_t root[FZN_AEAD_KEY_LEN],
                    uint8_t *out, size_t out_len)
{
	uint8_t in[32u + FZN_AEAD_KEY_LEN];
	int ok;

	memcpy(in, domain, len);
	memcpy(in + len, root, FZN_AEAD_KEY_LEN);
	ok = hash->hash(hash->ctx, out, out_len, in, len + FZN_AEAD_KEY_LEN) != 0;
	fzn_wipe(in, sizeof(in));
	return ok;
}

/* THE PAIR, from the row's secret and the other end's half. The secret is gone after. */
static int agreed(fzn_node_fresh_row_t *row, const uint8_t theirs[FZN_SESSION_ONCE_LEN], const fzn_hash_ops_t *hash,
                  const fzn_agree_ops_t *agree, uint64_t now_ms, fzn_node_fresh_pair_t *out)
{
	uint8_t shared[FZN_AGREE_SHARED_LEN], root[FZN_AEAD_KEY_LEN];
	int ok;

	ok = hash && hash->hash && agree && agree->agree && agree->agree(agree->ctx, shared, row->secret, theirs)
	     && fzn_session_root_once(root, hash, row->lasting, shared, row->ask_once, row->grant_once)
	     && labelled(hash, KEY_DOMAIN, sizeof(KEY_DOMAIN) - 1u, root, out->key, sizeof(out->key))
	     && labelled(hash, CKEY_DOMAIN, sizeof(CKEY_DOMAIN) - 1u, root, out->ckey, sizeof(out->ckey));
	fzn_wipe(row->secret, sizeof(row->secret));
	fzn_wipe(shared, sizeof(shared));
	fzn_wipe(root, sizeof(root));
	if (ok)
		out->made_ms = now_ms ? now_ms : 1u;
	else
		fzn_wipe(out, sizeof(*out));
	return ok;
}

/* `pair` IN USE, and the one that was heard under a while longer. */
static void in_its_place(fzn_node_fresh_row_t *row, fzn_node_fresh_pair_t *pair, uint64_t now_ms)
{
	if (row->now.made_ms) {
		row->before = row->now;
		row->until_ms = now_ms + FZN_NODE_FRESH_BEFORE_MS;
	}
	row->now = *pair;
	fzn_wipe(pair, sizeof(*pair));
}

int fzn_node_fresh_ask(fzn_node_fresh_row_t *row, const fzn_random_ops_t *rng, const fzn_agree_ops_t *agree,
                       uint8_t once_out[FZN_SESSION_ONCE_LEN])
{
	if (!row || !once_out)
		return 0;
	if (!row->asking && !made(rng, agree, row->secret, row->ask_once)) {
		fzn_wipe(row->secret, sizeof(row->secret));
		return 0;
	}
	row->asking = 1;
	memcpy(once_out, row->ask_once, FZN_SESSION_ONCE_LEN);
	return 1;
}

int fzn_node_fresh_granted(fzn_node_fresh_row_t *row, const uint8_t grant[FZN_NODE_FRESH_GRANT_LEN],
                           const fzn_hash_ops_t *hash, const fzn_agree_ops_t *agree, uint64_t now_ms)
{
	fzn_node_fresh_pair_t pair = { { 0 }, { 0 }, 0 };

	if (!row || !row->asking || !grant || memcmp(grant + FZN_SESSION_ONCE_LEN, row->ask_once, FZN_SESSION_ONCE_LEN) != 0)
		return 0;
	row->asking = 0;
	memcpy(row->grant_once, grant, FZN_SESSION_ONCE_LEN);
	if (!agreed(row, grant, hash, agree, now_ms, &pair))
		return 0;
	in_its_place(row, &pair, now_ms);
	/* AND A WORD OF WHAT WENT UNDER THE ONE BEFORE is not of these. */
	memset(row->sent, 0, sizeof(row->sent));
	return 1;
}

int fzn_node_fresh_grant(fzn_node_fresh_row_t *row, const uint8_t ask_once[FZN_SESSION_ONCE_LEN],
                         const fzn_hash_ops_t *hash, const fzn_random_ops_t *rng, const fzn_agree_ops_t *agree,
                         uint64_t now_ms, uint8_t grant_out[FZN_NODE_FRESH_GRANT_LEN])
{
	if (!row || !ask_once || !grant_out)
		return 0;
	/* THE SAME ASK AGAIN, its answer lost or late: the same answer. In use already, too,
	 * where a frame under it came first. */
	if (memcmp(row->ask_once, ask_once, FZN_SESSION_ONCE_LEN) != 0 || (!row->next.made_ms && !row->now.made_ms)) {
		fzn_wipe(&row->next, sizeof(row->next));
		memcpy(row->ask_once, ask_once, FZN_SESSION_ONCE_LEN);
		if (!made(rng, agree, row->secret, row->grant_once) || !agreed(row, ask_once, hash, agree, now_ms, &row->next)) {
			fzn_wipe(row->secret, sizeof(row->secret));
			memset(row->ask_once, 0, sizeof(row->ask_once));
			return 0;
		}
	}
	memcpy(grant_out, row->grant_once, FZN_SESSION_ONCE_LEN);
	memcpy(grant_out + FZN_SESSION_ONCE_LEN, ask_once, FZN_SESSION_ONCE_LEN);
	return 1;
}

const fzn_node_fresh_pair_t *fzn_node_fresh_of(const fzn_node_fresh_row_t *row, const uint8_t *frame, size_t len,
                                               const fzn_hash_ops_t *hash)
{
	const fzn_node_fresh_pair_t *pair;
	uint8_t derived[FZN_COMMITMENT_LEN];
	fzn_peek_t head;
	unsigned nth;

	if (!row || !fzn_node_fresh_pair(row, 0u) || fzn_seal_peek(frame, len, &head) != FZN_SEAL_OK)
		return NULL;
	for (nth = 0; (pair = fzn_node_fresh_pair(row, nth)) != NULL; nth++)
		if (fzn_commitment_for_nonce(hash, pair->ckey, head.nonce, derived) == FZN_COMMITMENT_OK
		    && fzn_commitment_check(derived, head.commitment) == FZN_COMMITMENT_OK)
			return pair;
	return NULL;
}

void fzn_node_fresh_heard(fzn_node_fresh_row_t *row, const uint8_t ckey[FZN_COMMITMENT_KEY_LEN], uint64_t now_ms)
{
	if (row && ckey && row->next.made_ms && fzn_ct_memeq(row->next.ckey, ckey, FZN_COMMITMENT_KEY_LEN))
		in_its_place(row, &row->next, now_ms);
}

void fzn_node_fresh_sent(fzn_node_fresh_row_t *row, const uint8_t nonce[FZN_AEAD_NONCE_LEN], uint64_t now_ms)
{
	if (!row || !nonce)
		return;
	memcpy(row->sent[row->sent_at], nonce, FZN_NODE_FRESH_SENT_LEN);
	row->sent_at = (row->sent_at + 1u) % FZN_NODE_FRESH_SENT;
	row->sent_ms = now_ms;
	if (!row->silent_ms)
		row->silent_ms = now_ms;
}

int fzn_node_fresh_unopened(fzn_node_fresh_row_t *row, const uint8_t nonce[FZN_AEAD_NONCE_LEN])
{
	size_t i;

	if (!row || !nonce || !row->now.made_ms)
		return 0;
	for (i = 0; i < FZN_NODE_FRESH_SENT; i++)
		if (memcmp(row->sent[i], nonce, FZN_NODE_FRESH_SENT_LEN) == 0)
			break;
	if (i == FZN_NODE_FRESH_SENT)
		return 0;
	memset(row->sent, 0, sizeof(row->sent));
	return 1;
}

void fzn_node_fresh_drop(fzn_node_fresh_row_t *row)
{
	if (!row)
		return;
	fzn_wipe(&row->now, sizeof(row->now));
	fzn_wipe(&row->next, sizeof(row->next));
	fzn_wipe(&row->before, sizeof(row->before));
	memset(row->sent, 0, sizeof(row->sent));
	row->silent_ms = 0;
}

void fzn_node_fresh_age(fzn_node_fresh_t *t, uint64_t now_ms, uint64_t most_ms)
{
	size_t i, gone = 0;

	for (i = 0; t && i < t->cap; i++) {
		fzn_node_fresh_row_t *row = &t->rows[i];

		if (!row->used)
			continue;
		if (row->before.made_ms && now_ms >= row->until_ms)
			fzn_wipe(&row->before, sizeof(row->before));
		if (row->now.made_ms && now_ms - row->now.made_ms >= most_ms)
			fzn_wipe(&row->now, sizeof(row->now));
		if (row->next.made_ms && now_ms - row->next.made_ms >= most_ms)
			fzn_wipe(&row->next, sizeof(row->next));
		if (!fzn_node_fresh_pair(row, 0u) && !row->asking && !row->wanted && now_ms >= row->wait_ms) {
			fzn_wipe(row, sizeof(*row));
			gone++;
		}
	}
	/* WITH NO MEMORY they stay where they are, and a row past a gap is made anew. */
	if (gone)
		(void)placed_again(t, t->cap);
}
