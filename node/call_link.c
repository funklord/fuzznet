/* Two in a call who share no keys, sec 2391: call_link.h. */
#include "call_link.h"

#include <string.h>

#include "../constant_time/constant_time.h"

static const uint8_t DOMAIN[] = "fuzznet call link 1";

int fzn_call_link_begin(fzn_call_link_t *l, const uint8_t call[FZN_LIVE_CALL_LEN], const uint8_t host[FZN_PUBKEY_LEN],
                        const fzn_random_ops_t *rng, const fzn_agree_ops_t *agree)
{
	if (!l)
		return 0;
	memset(l, 0, sizeof(*l));
	if (!call || !host || !rng || !rng->fill || !agree || !agree->public_of)
		return 0;
	memcpy(l->call, call, FZN_LIVE_CALL_LEN);
	memcpy(l->host, host, FZN_PUBKEY_LEN);
	if (rng->fill(rng->ctx, l->mine, FZN_SESSION_ASK_LEN) && rng->fill(rng->ctx, l->secret, sizeof(l->secret))
	    && agree->public_of(agree->ctx, l->mine + FZN_SESSION_ASK_LEN, l->secret))
		return 1;
	fzn_wipe(l, sizeof(*l));
	return 0;
}

int fzn_call_link_take(fzn_call_link_t *l, const uint8_t me[FZN_PUBKEY_LEN], const uint8_t theirs[FZN_CALL_LINK_HALF_LEN],
                       const fzn_hash_ops_t *hash, const fzn_agree_ops_t *agree)
{
	uint8_t in[sizeof(DOMAIN) + FZN_LIVE_CALL_LEN + 2u * FZN_PUBKEY_LEN], root[FZN_AEAD_KEY_LEN], shared[FZN_AGREE_SHARED_LEN];
	uint8_t grant[FZN_SESSION_GRANT_LEN];
	const uint8_t *ask, *answer;
	fzn_session_end_t end;
	size_t at = sizeof(DOMAIN);
	unsigned i;
	int first, made;

	if (!l || !me || !theirs || !hash || !hash->hash || !agree || !agree->agree)
		return -1;
	/* THE LOWER KEY IS THE ONE THAT ASKED, as either end works out for itself. */
	if (!(first = memcmp(me, l->host, FZN_PUBKEY_LEN)))
		return -1;
	if (l->up && memcmp(l->theirs, theirs, FZN_CALL_LINK_HALF_LEN) == 0)
		return 0;
	for (i = 0; i < l->n_taken; i++)
		if (memcmp(l->taken[i], theirs + FZN_SESSION_ASK_LEN, sizeof(l->taken[i])) == 0)
			return -1;
	if (l->n_taken == FZN_CALL_LINK_HALVES)
		return -1;
	first = first < 0;
	ask = first ? l->mine : theirs;
	answer = first ? theirs : l->mine;
	memcpy(in, DOMAIN, sizeof(DOMAIN));
	memcpy(in + at, l->call, FZN_LIVE_CALL_LEN);
	at += FZN_LIVE_CALL_LEN;
	memcpy(in + at, first ? me : l->host, FZN_PUBKEY_LEN);
	at += FZN_PUBKEY_LEN;
	memcpy(in + at, first ? l->host : me, FZN_PUBKEY_LEN);
	memset(grant, 0, sizeof(grant));
	memcpy(grant, answer, FZN_SESSION_ASK_LEN);
	made = hash->hash(hash->ctx, root, sizeof(root), in, sizeof(in))
	       && agree->agree(agree->ctx, shared, l->secret, theirs + FZN_SESSION_ASK_LEN)
	       && fzn_session_root_once(root, hash, root, shared, ask + FZN_SESSION_ASK_LEN, answer + FZN_SESSION_ASK_LEN)
	       && fzn_session_end_derive(&end, hash, root, ask, grant, first);
	if (made) {
		end.sent = l->end.sent;
		l->end = end;
		memcpy(l->theirs, theirs, FZN_CALL_LINK_HALF_LEN);
		memcpy(l->taken[l->n_taken++], theirs + FZN_SESSION_ASK_LEN, sizeof(l->taken[0]));
		l->up = 1;
	}
	fzn_wipe(root, sizeof(root));
	fzn_wipe(shared, sizeof(shared));
	fzn_wipe(&end, sizeof(end));
	return made ? 1 : -1;
}

int fzn_call_link_takes(const fzn_call_link_t *l, const fzn_live_word_t *w)
{
	return l && w && w->kind != FZN_LIVE_RING && memcmp(w->call, l->call, FZN_LIVE_CALL_LEN) == 0;
}

int fzn_call_link_tells(int from_tells, int to_tells) { return from_tells && to_tells; }
