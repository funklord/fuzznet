/* The sessions a host granted. node/sessions.h says what and why. */

#include "sessions.h"

#include <stdlib.h>
#include <string.h>

#include "../constant_time/constant_time.h"
#include "../wire/bytes.h"

#define HANDLE_AT FZN_SESSION_RANDOM_LEN
#define FIRST_CAP 8u
/* HOW MUCH LATER, in seconds by its own clock, the other end spoke in a session than in the one
 * spoken in, for it to have that one no more: asks that crossed are over by then. */
#define ALONE_S 2u

void fzn_node_sessions_drop(fzn_node_session_t *s)
{
	if (s)
		fzn_wipe(s, sizeof(*s));
}

size_t fzn_node_sessions_drop_all(fzn_node_sessions_t *t, const uint8_t sender[FZN_PUBKEY_LEN])
{
	size_t i, n = 0;

	for (i = 0; t && sender && i < t->cap; i++)
		if (t->table[i].used && (t->table[i].confirmed || t->table[i].old || !t->table[i].initiator)
		    && memcmp(t->table[i].sender, sender, FZN_PUBKEY_LEN) == 0) {
			fzn_node_sessions_drop(&t->table[i]);
			n++;
		}
	return n;
}

/* A FREE SLOT, the table grown if there is none. Its index, or `SIZE_MAX`. */
static size_t free_slot(fzn_node_sessions_t *t)
{
	fzn_node_session_t *more;
	size_t i, cap;

	for (i = 0; i < t->cap; i++)
		if (!t->table[i].used)
			return i;
	cap = t->cap ? t->cap * 2u : FIRST_CAP;
	if (cap > (size_t)FZN_NODE_SESSION_SLOT_MASK + 1u)
		return SIZE_MAX;
	/* NO `realloc`, which would leave the keys in the memory it gives back. */
	if (!(more = calloc(cap, sizeof(*more))))
		return SIZE_MAX;
	if (t->cap) {
		memcpy(more, t->table, t->cap * sizeof(*more));
		fzn_wipe(t->table, t->cap * sizeof(*t->table));
	}
	free(t->table);
	t->table = more;
	i = t->cap;
	t->cap = cap;
	return i;
}

/* A KEY FOR ONE SESSION: its secret and public half. */
static int once_made(const fzn_random_ops_t *rng, const fzn_agree_ops_t *agree,
                     uint8_t secret[FZN_AGREE_SECRET_LEN], uint8_t public_out[FZN_SESSION_ONCE_LEN])
{
	return agree && agree->public_of && agree->agree && rng->fill(rng->ctx, secret, FZN_AGREE_SECRET_LEN)
	       && agree->public_of(agree->ctx, public_out, secret);
}

/* `s`'S KEYS, from the exchange as it stands in it: from the pair's key, and from what
 * the two keys made for it agree on, where they were made. The secret is gone after. */
static int keys_derived(fzn_node_session_t *s, const fzn_hash_ops_t *hash, const fzn_agree_ops_t *agree)
{
	uint8_t shared[FZN_AGREE_SHARED_LEN], root[FZN_AEAD_KEY_LEN];
	const uint8_t *theirs = s->initiator ? s->grant_once : s->ask_once;
	int ok;

	if (!s->once)
		return fzn_session_end_derive(&s->end, hash, s->root, s->ask, s->grant, s->initiator);
	ok = agree && agree->agree && agree->agree(agree->ctx, shared, s->secret, theirs)
	     && fzn_session_root_once(root, hash, s->root, shared, s->ask_once, s->grant_once)
	     && fzn_session_end_derive(&s->end, hash, root, s->ask, s->grant, s->initiator);
	fzn_wipe(s->secret, sizeof(s->secret));
	fzn_wipe(shared, sizeof(shared));
	fzn_wipe(root, sizeof(root));
	return ok;
}

/* WHEN `s` WAS GRANTED, as the grant says it: in no other way do both ends know it alike. */
static uint64_t granted_at(const fzn_node_session_t *s)
{
	return fzn_get_be64(s->grant + HANDLE_AT + 4u);
}

int fzn_node_sessions_grant(fzn_node_sessions_t *t, const uint8_t sender[FZN_PUBKEY_LEN],
                            const uint8_t capability[FZN_CAP_ID_LEN],
                            const uint8_t root[FZN_AEAD_KEY_LEN],
                            const uint8_t ask[FZN_SESSION_ASK_LEN], uint64_t now_ms,
                            const fzn_hash_ops_t *hash, const fzn_random_ops_t *rng,
                            uint8_t grant_out[FZN_SESSION_GRANT_LEN])
{
	return fzn_node_sessions_grant_once(t, sender, capability, root, ask, NULL, now_ms, hash, rng,
	                                    NULL, grant_out, NULL);
}

int fzn_node_sessions_grant_once(fzn_node_sessions_t *t, const uint8_t sender[FZN_PUBKEY_LEN],
                                 const uint8_t capability[FZN_CAP_ID_LEN],
                                 const uint8_t root[FZN_AEAD_KEY_LEN],
                                 const uint8_t ask[FZN_SESSION_ASK_LEN],
                                 const uint8_t once[FZN_SESSION_ONCE_LEN], uint64_t now_ms,
                                 const fzn_hash_ops_t *hash, const fzn_random_ops_t *rng,
                                 const fzn_agree_ops_t *agree,
                                 uint8_t grant_out[FZN_SESSION_GRANT_LEN],
                                 uint8_t once_out[FZN_SESSION_ONCE_LEN])
{
	fzn_node_session_t *s;
	uint32_t drawn;
	size_t i;

	if (!t || !sender || !capability || !root || !ask || !hash || !rng || !rng->fill
	    || !grant_out || (once && !once_out))
		return 0;
	for (i = 0; i < t->cap; i++) {
		s = &t->table[i];
		if (!s->used || s->confirmed || s->initiator
		    || memcmp(s->sender, sender, FZN_PUBKEY_LEN) != 0)
			continue;
		/* THE SAME ASK AGAIN: its answer was lost, and the first grant
		 * is the one it may yet hear. */
		if (memcmp(s->ask, ask, FZN_SESSION_ASK_LEN) == 0
		    && memcmp(s->root, root, FZN_AEAD_KEY_LEN) == 0 && s->once == (once != NULL)
		    && (!once || memcmp(s->ask_once, once, FZN_SESSION_ONCE_LEN) == 0)) {
			memcpy(grant_out, s->grant, FZN_SESSION_GRANT_LEN);
			if (once)
				memcpy(once_out, s->grant_once, FZN_SESSION_ONCE_LEN);
			return 1;
		}
		/* ANOTHER: one unconfirmed a sender, the newest. */
		fzn_node_sessions_drop(s);
	}
	/* LATER THAN ANY THE SENDER GRANTED THIS HOST, whatever the two clocks say: which of two is
	 * the later is read from the grants. One that only asks, as a device does, is told the time. */
	for (i = 0; i < t->cap; i++) {
		s = &t->table[i];
		if (s->used && s->initiator && s->confirmed && granted_at(s) >= now_ms && granted_at(s) != UINT64_MAX
		    && memcmp(s->sender, sender, FZN_PUBKEY_LEN) == 0)
			now_ms = granted_at(s) + 1u;
	}
	if ((i = free_slot(t)) == SIZE_MAX)
		return 0;
	s = &t->table[i];
	if (!rng->fill(rng->ctx, s->grant, FZN_SESSION_RANDOM_LEN)
	    || !rng->fill(rng->ctx, (uint8_t *)&drawn, sizeof(drawn))
	    || (once && !once_made(rng, agree, s->secret, s->grant_once))) {
		fzn_node_sessions_drop(s);
		return 0;
	}
	fzn_put_be32(s->grant + HANDLE_AT,
	             (drawn & ~FZN_NODE_SESSION_SLOT_MASK) | (uint32_t)i);
	fzn_put_be64(s->grant + HANDLE_AT + 4u, now_ms);
	memcpy(s->sender, sender, FZN_PUBKEY_LEN);
	memcpy(s->capability, capability, FZN_CAP_ID_LEN);
	memcpy(s->root, root, FZN_AEAD_KEY_LEN);
	memcpy(s->ask, ask, FZN_SESSION_ASK_LEN);
	if (once) {
		s->once = 1;
		memcpy(s->ask_once, once, FZN_SESSION_ONCE_LEN);
	}
	if (!keys_derived(s, hash, agree)) {
		fzn_node_sessions_drop(s);
		return 0;
	}
	memcpy(grant_out, s->grant, FZN_SESSION_GRANT_LEN);
	if (once)
		memcpy(once_out, s->grant_once, FZN_SESSION_ONCE_LEN);
	s->used = 1;
	s->confirmed = 0;
	s->made = ++t->made;
	return 1;
}

/* THIS HOST'S ASK OF `peer` STILL WAITING, or NULL. */
static fzn_node_session_t *asking(fzn_node_sessions_t *t, const uint8_t peer[FZN_PUBKEY_LEN])
{
	size_t i;

	for (i = 0; i < t->cap; i++)
		if (t->table[i].used && t->table[i].initiator && !t->table[i].confirmed
		    && memcmp(t->table[i].sender, peer, FZN_PUBKEY_LEN) == 0)
			return &t->table[i];
	return NULL;
}

int fzn_node_sessions_ask(fzn_node_sessions_t *t, const uint8_t peer[FZN_PUBKEY_LEN],
                          const uint8_t capability[FZN_CAP_ID_LEN],
                          const uint8_t root[FZN_AEAD_KEY_LEN], const fzn_random_ops_t *rng,
                          uint8_t ask_out[FZN_SESSION_ASK_LEN])
{
	return fzn_node_sessions_ask_once(t, peer, capability, root, rng, NULL, ask_out, NULL);
}

int fzn_node_sessions_ask_once(fzn_node_sessions_t *t, const uint8_t peer[FZN_PUBKEY_LEN],
                               const uint8_t capability[FZN_CAP_ID_LEN],
                               const uint8_t root[FZN_AEAD_KEY_LEN], const fzn_random_ops_t *rng,
                               const fzn_agree_ops_t *agree, uint8_t ask_out[FZN_SESSION_ASK_LEN],
                               uint8_t once_out[FZN_SESSION_ONCE_LEN])
{
	fzn_node_session_t *s;
	uint32_t drawn;
	size_t i;

	if (!t || !peer || !capability || !root || !rng || !rng->fill || !ask_out || (agree && !once_out))
		return 0;
	if ((s = asking(t, peer)) != NULL && memcmp(s->root, root, FZN_AEAD_KEY_LEN) == 0
	    && s->once == (agree != NULL)) {
		memcpy(ask_out, s->ask, FZN_SESSION_ASK_LEN);
		if (agree)
			memcpy(once_out, s->ask_once, FZN_SESSION_ONCE_LEN);
		return 1;
	}
	if (s)
		fzn_node_sessions_drop(s);
	if ((i = free_slot(t)) == SIZE_MAX)
		return 0;
	s = &t->table[i];
	if (!rng->fill(rng->ctx, ask_out, FZN_SESSION_RANDOM_LEN)
	    || !rng->fill(rng->ctx, (uint8_t *)&drawn, sizeof(drawn))
	    || (agree && !once_made(rng, agree, s->secret, s->ask_once))) {
		fzn_node_sessions_drop(s);
		return 0;
	}
	if (agree) {
		s->once = 1;
		memcpy(once_out, s->ask_once, FZN_SESSION_ONCE_LEN);
	}
	fzn_put_be32(ask_out + HANDLE_AT, (drawn & ~FZN_NODE_SESSION_SLOT_MASK) | (uint32_t)i);
	memcpy(s->sender, peer, FZN_PUBKEY_LEN);
	memcpy(s->capability, capability, FZN_CAP_ID_LEN);
	memcpy(s->root, root, FZN_AEAD_KEY_LEN);
	memcpy(s->ask, ask_out, FZN_SESSION_ASK_LEN);
	/* FOUND BY ITS HANDLE before the grant comes, as `find` reads `hears_as`. */
	s->end.hears_as = fzn_get_be32(ask_out + HANDLE_AT);
	s->used = 1;
	s->initiator = 1;
	s->confirmed = 0;
	s->made = ++t->made;
	return 1;
}

/* WHETHER `a` COMES AFTER `b`, both of one sender, sec 2391: told alike at both ends. Two that one
 * end asked, by the order they were made in, as it asks one at a time. One asked by each end, by
 * the grants' times, where a host's own is later than any it was granted; and by the asks where
 * those are the same. */
static int comes_after(const fzn_node_session_t *a, const fzn_node_session_t *b)
{
	if (a->initiator == b->initiator)
		return a->made > b->made;
	if (granted_at(a) != granted_at(b))
		return granted_at(a) > granted_at(b);
	return memcmp(a->ask, b->ask, FZN_SESSION_ASK_LEN) > 0;
}

/* WHETHER TO SPEAK IN `s`, a frame of it opened, and not in `spoken`. */
static int gone_to(const fzn_node_session_t *s, const fzn_node_session_t *spoken)
{
	/* ONE EACH END ASKED, sec 2391: known at both, the later is spoken in. But the other end may have
	 * no more of one than this host does of the other, as after its program was started again; so
	 * a frame said before what was last heard in the one spoken in moves nothing, having
	 * been held back on its way, and somebody who goes on speaking in the other alone is followed. */
	if (s->initiator != spoken->initiator && s->said_until) {
		if (s->said_until < spoken->said_until)
			return 0;
		if (spoken->said_until && s->said_until > spoken->said_until + ALONE_S)
			return 1;
	}
	return !s->confirmed || comes_after(s, spoken);
}

/* `s` STANDS: a frame of it opened, or the grant of this host's ask was taken. */
static void stands(fzn_node_sessions_t *t, fzn_node_session_t *s)
{
	fzn_node_session_t *spoken, *first;
	size_t i, n;

	/* A FRAME OF THE ONE SPOKEN IN: nothing to do, and each frame comes here. */
	if (s->confirmed && !s->old)
		return;
	spoken = fzn_node_sessions_of(t, s->sender);
	if (!spoken || gone_to(s, spoken)) {
		if (spoken) {
			spoken->old = 1;
			spoken->renew_ms = 0;
		}
		s->old = 0;
		s->renew_ms = 0;
	} else if (!s->confirmed) {
		s->old = 1;
	} else {
		return;
	}
	s->confirmed = 1;
	/* THOSE LEFT ARE HEARD IN YET, what was said in them being on its way: the last few. */
	for (;;) {
		for (i = n = 0, first = NULL; i < t->cap; i++) {
			fzn_node_session_t *const other = &t->table[i];

			if (!other->used || !other->old || memcmp(other->sender, s->sender, FZN_PUBKEY_LEN) != 0)
				continue;
			n++;
			if (!first || other->made < first->made)
				first = other;
		}
		if (n <= FZN_NODE_SESSIONS_LEFT)
			return;
		fzn_node_sessions_drop(first);
	}
}

int fzn_node_sessions_asked(fzn_node_sessions_t *t, const uint8_t peer[FZN_PUBKEY_LEN],
                            const uint8_t grant[FZN_SESSION_GRANT_LEN], const fzn_hash_ops_t *hash,
                            const uint8_t *to, unsigned to_len)
{
	return fzn_node_sessions_asked_once(t, peer, grant, NULL, hash, NULL, to, to_len);
}

int fzn_node_sessions_asked_once(fzn_node_sessions_t *t, const uint8_t peer[FZN_PUBKEY_LEN],
                                 const uint8_t grant[FZN_SESSION_GRANT_LEN],
                                 const uint8_t once[FZN_SESSION_ONCE_LEN], const fzn_hash_ops_t *hash,
                                 const fzn_agree_ops_t *agree, const uint8_t *to, unsigned to_len)
{
	fzn_node_session_t *s;

	if (!t || !peer || !grant || !hash || (to_len && !to) || to_len > sizeof(s->from)
	    || !(s = asking(t, peer)) || s->once != (once != NULL))
		return 0;
	memcpy(s->grant, grant, FZN_SESSION_GRANT_LEN);
	if (once)
		memcpy(s->grant_once, once, FZN_SESSION_ONCE_LEN);
	if (!keys_derived(s, hash, agree)) {
		fzn_node_sessions_drop(s);
		return 0;
	}
	if (to_len)
		memcpy(s->from, to, to_len);
	s->from_len = to_len;
	stands(t, s);
	return 1;
}

fzn_node_session_t *fzn_node_sessions_find(fzn_node_sessions_t *t, uint32_t handle)
{
	size_t slot = handle & FZN_NODE_SESSION_SLOT_MASK;

	if (!t || slot >= t->cap || !t->table[slot].used || t->table[slot].end.hears_as != handle)
		return NULL;
	return &t->table[slot];
}

fzn_node_session_t *fzn_node_sessions_of(fzn_node_sessions_t *t,
                                         const uint8_t sender[FZN_PUBKEY_LEN])
{
	size_t i;

	if (!t || !sender)
		return NULL;
	for (i = 0; i < t->cap; i++)
		if (t->table[i].used && t->table[i].confirmed && !t->table[i].old
		    && memcmp(t->table[i].sender, sender, FZN_PUBKEY_LEN) == 0)
			return &t->table[i];
	return NULL;
}

void fzn_node_sessions_confirm(fzn_node_sessions_t *t, fzn_node_session_t *s, uint32_t expires_at)
{
	if (!t || !s)
		return;
	s->answered = 1;
	if (expires_at > s->said_until)
		s->said_until = expires_at;
	stands(t, s);
}

void fzn_node_sessions_release(fzn_node_sessions_t *t)
{
	if (!t)
		return;
	if (t->table)
		fzn_wipe(t->table, t->cap * sizeof(*t->table));
	free(t->table);
	t->table = NULL;
	t->cap = 0;
}
