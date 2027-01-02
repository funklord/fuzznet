/* Relaying's two tables: project.md sec 622, and the header. */
#include "relay.h"

#include <string.h>

void fzn_node_relay_init(fzn_node_relay_t *r)
{
	if (!r)
		return;
	memset(r, 0, sizeof(*r));
	r->routes = r->own_routes;
	r->sessions = r->own_sessions;
	r->sessions_cap = FZN_NODE_RELAY_SESSIONS_MAX;
	r->seen = r->own_seen;
	r->routes_cap = FZN_NODE_RELAY_ROUTES_MAX;
	r->seen_cap = FZN_NODE_RELAY_SEEN_MAX;
}

int fzn_node_relay_use(fzn_node_relay_t *r, fzn_node_relay_route_t *routes, size_t routes_cap,
                       fzn_node_relay_seen_t *seen, size_t seen_cap)
{
	if (!r || !r->routes || !routes || !seen || routes_cap < r->routes_cap
	    || seen_cap < r->seen_cap)
		return 0;
	memcpy(routes, r->routes, r->routes_cap * sizeof(*routes));
	memcpy(seen, r->seen, r->seen_cap * sizeof(*seen));
	r->routes = routes;
	r->seen = seen;
	r->routes_cap = routes_cap;
	r->seen_cap = seen_cap;
	return 1;
}

int fzn_node_relay_use_sessions(fzn_node_relay_t *r, fzn_node_relay_session_t *sessions, size_t cap)
{
	if (!r || !r->sessions || !sessions || cap < r->sessions_cap)
		return 0;
	memcpy(sessions, r->sessions, r->sessions_top * sizeof(*sessions));
	r->sessions = sessions;
	r->sessions_cap = cap;
	return 1;
}

void fzn_node_relay_route(fzn_node_relay_t *r, const uint8_t target[FZN_PUBKEY_LEN], uint32_t msg,
                          const fzn_udp_addr_t *back, uint64_t now)
{
	size_t i, pick;

	if (!r || !r->routes || !target || !back)
		return;
	pick = r->routes_cap;
	/* THE SAME PAIR, else an empty or ended route, else the nearest its
	 * end. */
	for (i = 0; i < r->routes_cap && pick == r->routes_cap; i++)
		if (r->routes[i].used && r->routes[i].msg == msg
		    && memcmp(r->routes[i].target, target, FZN_PUBKEY_LEN) == 0)
			pick = i;
	for (i = 0; i < r->routes_cap && pick == r->routes_cap; i++)
		if (!r->routes[i].used || r->routes[i].until <= now)
			pick = i;
	if (pick == r->routes_cap) {
		pick = 0;
		for (i = 1; i < r->routes_cap; i++)
			if (r->routes[i].until < r->routes[pick].until)
				pick = i;
	}
	memcpy(r->routes[pick].target, target, FZN_PUBKEY_LEN);
	r->routes[pick].msg = msg;
	r->routes[pick].back = *back;
	r->routes[pick].until = now + FZN_NODE_RELAY_ROUTE_S;
	r->routes[pick].own = 0;
	r->routes[pick].used = 1;
}

void fzn_node_relay_route_own(fzn_node_relay_t *r, const uint8_t target[FZN_PUBKEY_LEN],
                              uint32_t msg, const fzn_udp_addr_t *back, uint64_t now)
{
	size_t i;

	fzn_node_relay_route(r, target, msg, back, now);
	for (i = 0; r && r->routes && target && i < r->routes_cap; i++)
		if (r->routes[i].used && r->routes[i].msg == msg
		    && memcmp(r->routes[i].target, target, FZN_PUBKEY_LEN) == 0)
			r->routes[i].own = 1;
}

int fzn_node_relay_owns(const fzn_node_relay_t *r, const uint8_t sender[FZN_PUBKEY_LEN],
                        uint32_t msg, uint64_t now)
{
	size_t i;

	for (i = 0; r && r->routes && sender && i < r->routes_cap; i++)
		if (r->routes[i].used && r->routes[i].own && r->routes[i].msg == msg
		    && r->routes[i].until > now
		    && memcmp(r->routes[i].target, sender, FZN_PUBKEY_LEN) == 0)
			return 1;
	return 0;
}

int fzn_node_relay_back(const fzn_node_relay_t *r, const uint8_t sender[FZN_PUBKEY_LEN],
                        uint32_t msg, uint64_t now, fzn_udp_addr_t *back)
{
	size_t i;

	if (!r || !sender || !back)
		return 0;
	for (i = 0; i < r->routes_cap; i++) {
		const fzn_node_relay_route_t *e = &r->routes[i];

		if (e->used && e->until > now && e->msg == msg
		    && memcmp(e->target, sender, FZN_PUBKEY_LEN) == 0) {
			*back = e->back;
			return 1;
		}
	}
	return 0;
}

static int same_at(const fzn_udp_addr_t *a, const fzn_udp_addr_t *b)
{
	return a->len == b->len && memcmp(a->storage, b->storage, a->len) == 0;
}

/* ONE WAY's place: the same way, else an empty or ended one, else the nearest
 * its end -- never `keep`, the other way just placed. */
static fzn_node_relay_session_t *way_place(fzn_node_relay_t *r, const fzn_udp_addr_t *from,
                                           uint32_t handle, uint64_t now,
                                           const fzn_node_relay_session_t *keep)
{
	fzn_node_relay_session_t *pick = NULL;
	size_t i;

	for (i = 0; i < r->sessions_top && !pick; i++)
		if (r->sessions[i].used && r->sessions[i].handle == handle
		    && same_at(&r->sessions[i].from, from))
			pick = &r->sessions[i];
	for (i = 0; i < r->sessions_top && !pick; i++)
		if (&r->sessions[i] != keep && (!r->sessions[i].used || r->sessions[i].until <= now))
			pick = &r->sessions[i];
	if (pick)
		return pick;
	if (r->sessions_top < r->sessions_cap)
		return &r->sessions[r->sessions_top++];
	/* NONE FREE: the nearest its end. */
	for (i = 0; i < r->sessions_top; i++)
		if (&r->sessions[i] != keep && (!pick || r->sessions[i].until < pick->until))
			pick = &r->sessions[i];
	return pick;
}

/* WHETHER `at` IS WHERE A HOST OTHER THAN `key` has said hello from of late, sec 2276: an ask
 * for a session's ways that came from there has that host's address forged on it. Two relays
 * each told that the other asked sent one frame back and forth without end, a session's frame
 * having no hop count to end it. */
static int anothers(const fzn_node_relay_t *r, const uint8_t key[FZN_PUBKEY_LEN], const fzn_udp_addr_t *at, uint64_t now)
{
	size_t i;

	for (i = 0; key && i < r->seen_cap; i++)
		if (r->seen[i].used && r->seen[i].when + FZN_NODE_RELAY_ANOTHERS_S >= now && same_at(&r->seen[i].at, at)
		    && memcmp(r->seen[i].key, key, FZN_PUBKEY_LEN) != 0)
			return 1;
	return 0;
}

int fzn_node_relay_session(fzn_node_relay_t *r, const fzn_udp_addr_t *a, uint32_t a_handle,
                           const fzn_udp_addr_t *b, uint32_t b_handle, uint64_t now,
                           const uint8_t owner[FZN_PUBKEY_LEN], const uint8_t other[FZN_PUBKEY_LEN])
{
	fzn_node_relay_session_t *one, *two;

	if (!r || !a || !b || !a->len || !b->len || same_at(a, b) || anothers(r, owner, a, now))
		return 0;
	one = way_place(r, a, b_handle, now, NULL);
	one->from = *a;
	one->to = *b;
	one->handle = b_handle;
	one->until = now + FZN_NODE_RELAY_SESSION_S;
	one->used = 1;
	if (owner)
		memcpy(one->owner, owner, FZN_PUBKEY_LEN);
	else
		memset(one->owner, 0, FZN_PUBKEY_LEN);
	if (other)
		memcpy(one->other, other, FZN_PUBKEY_LEN);
	else
		memset(one->other, 0, FZN_PUBKEY_LEN);
	two = way_place(r, b, a_handle, now, one);
	two->from = *b;
	two->to = *a;
	two->handle = a_handle;
	two->until = now + FZN_NODE_RELAY_SESSION_S;
	two->used = 1;
	memcpy(two->owner, one->owner, FZN_PUBKEY_LEN);
	memcpy(two->other, one->other, FZN_PUBKEY_LEN);
	return 1;
}

size_t fzn_node_relay_sessions_judge(fzn_node_relay_t *r, uint64_t now,
                                     const char *(*why_not)(void *ctx, const uint8_t owner[FZN_PUBKEY_LEN],
                                                            const uint8_t other[FZN_PUBKEY_LEN]),
                                     void *ctx)
{
	size_t i, k, ended = 0;

	for (i = 0; r && why_not && i < r->sessions_top; i++) {
		fzn_node_relay_session_t *w = &r->sessions[i];

		if (!w->used || w->until <= now || !why_not(ctx, w->owner, w->other))
			continue;
		/* THE OTHER WAY WITH IT, and any other session of the two: asked of once. */
		for (k = r->sessions_top; k-- > i;)
			if (r->sessions[k].used && memcmp(r->sessions[k].owner, w->owner, FZN_PUBKEY_LEN) == 0
			    && memcmp(r->sessions[k].other, w->other, FZN_PUBKEY_LEN) == 0) {
				r->sessions[k].used = 0;
				ended++;
			}
	}
	return ended;
}

int fzn_node_relay_session_to(fzn_node_relay_t *r, const fzn_udp_addr_t *from, uint32_t handle,
                              uint64_t now, fzn_udp_addr_t *to, uint8_t owner[FZN_PUBKEY_LEN])
{
	size_t i;

	if (!r || !from || !to)
		return 0;
	for (i = 0; i < r->sessions_top; i++) {
		fzn_node_relay_session_t *w = &r->sessions[i];

		if (w->used && w->until > now && w->handle == handle && same_at(&w->from, from)) {
			*to = w->to;
			if (owner)
				memcpy(owner, w->owner, FZN_PUBKEY_LEN);
			w->until = now + FZN_NODE_RELAY_SESSION_S;
			return 1;
		}
	}
	return 0;
}

void fzn_node_relay_saw(fzn_node_relay_t *r, const uint8_t key[FZN_PUBKEY_LEN],
                        const fzn_udp_addr_t *at, uint64_t now)
{
	size_t i, pick;

	if (!r || !r->seen || !key || !at)
		return;
	if (r->on_saw)
		r->on_saw(r->on_saw_ctx, key, at, now);
	pick = r->seen_cap;
	/* THE SAME KEY, else an empty slot, else the oldest. */
	for (i = 0; i < r->seen_cap && pick == r->seen_cap; i++)
		if (r->seen[i].used && memcmp(r->seen[i].key, key, FZN_PUBKEY_LEN) == 0)
			pick = i;
	for (i = 0; i < r->seen_cap && pick == r->seen_cap; i++)
		if (!r->seen[i].used)
			pick = i;
	if (pick == r->seen_cap) {
		pick = 0;
		for (i = 1; i < r->seen_cap; i++)
			if (r->seen[i].when < r->seen[pick].when)
				pick = i;
	}
	if (!r->seen[pick].used || memcmp(r->seen[pick].key, key, FZN_PUBKEY_LEN) != 0 || r->seen[pick].at.len != at->len
	    || memcmp(r->seen[pick].at.storage, at->storage, at->len) != 0)
		r->moved = 1;
	memcpy(r->seen[pick].key, key, FZN_PUBKEY_LEN);
	r->seen[pick].at = *at;
	r->seen[pick].when = now;
	r->seen[pick].used = 1;
}

void fzn_node_relay_clock_moved(fzn_node_relay_t *r, int64_t step_s)
{
	const uint64_t by = (uint64_t)(step_s < 0 ? -step_s : step_s);
	size_t i;

	for (i = 0; r && i < r->seen_cap; i++)
		if (r->seen[i].used)
			r->seen[i].when = step_s >= 0 ? r->seen[i].when + by : r->seen[i].when > by ? r->seen[i].when - by : 0u;
	/* AND THE SESSIONS, sec 2252: put forward, the clock ended every one that was talking. */
	for (i = 0; r && i < r->sessions_top; i++)
		if (r->sessions[i].used)
			r->sessions[i].until += (uint64_t)step_s;
}

int fzn_node_relay_where(const fzn_node_relay_t *r, const uint8_t key[FZN_PUBKEY_LEN],
                         fzn_udp_addr_t *at, uint64_t *when)
{
	size_t i;

	if (!r || !key || !at)
		return 0;
	for (i = 0; i < r->seen_cap; i++)
		if (r->seen[i].used && memcmp(r->seen[i].key, key, FZN_PUBKEY_LEN) == 0) {
			*at = r->seen[i].at;
			if (when)
				*when = r->seen[i].when;
			return 1;
		}
	return 0;
}

/* ---- who may ask, sec 762 ------------------------------------------------- */

const char *fzn_node_relay_refuse_relay(const fzn_node_relay_asker_t *asker, int enabled,
                                        unsigned hops, int own)
{
	if (!enabled)
		return "this host relays nothing";
	if (!asker || (!asker->member && !asker->contact))
		return "relayed only for this estate and its contacts";
	if (hops == 0u)
		return "relayed already: one hop and never two";
	if (!own)
		return "not a frame of the asker's own";
	return NULL;
}

const char *fzn_node_relay_refuse_between(const fzn_node_relay_asker_t *asker, const fzn_node_relay_asker_t *target,
                                          int between)
{
	if (!asker || !target)
		return "relayed only for this estate and its contacts";
	if (asker->member || target->member)
		return NULL;
	if (asker->contact && target->contact && memcmp(asker->owner, target->owner, FZN_PUBKEY_LEN) == 0)
		return NULL;
	if (!target->contact)
		return "that host is nobody this one knows";
	return between ? NULL : "this host carries nothing between its user's contacts";
}

int fzn_node_relay_mark(const fzn_hash_ops_t *hash, const uint8_t nonce[16], const uint8_t key[FZN_PUBKEY_LEN],
                        uint8_t mark[32])
{
	static const char LABEL[] = "fzn/relay-carries";
	uint8_t in[sizeof(LABEL) + 16u + FZN_PUBKEY_LEN];

	if (!hash || !hash->hash || !nonce || !key || !mark)
		return 0;
	memcpy(in, LABEL, sizeof(LABEL));
	memcpy(in + sizeof(LABEL), nonce, 16u);
	memcpy(in + sizeof(LABEL) + 16u, key, FZN_PUBKEY_LEN);
	return hash->hash(hash->ctx, mark, 32u, in, sizeof(in)) != 0;
}

const char *fzn_node_relay_refuse_introduce(const fzn_node_relay_asker_t *asker)
{
	return asker && asker->member ? NULL : "introductions only within this estate";
}

const char *fzn_node_relay_refuse_search(const fzn_node_relay_asker_t *asker)
{
	return asker && (asker->member || asker->contact || asker->group_member)
	               ? NULL
	               : "a search only for this estate, its contacts and its groups' members";
}

const char *fzn_node_relay_refuse_notify(const fzn_node_relay_asker_t *asker,
                                         const fzn_node_relay_asker_t *about)
{
	if (!asker || !about)
		return "only this estate, or a contact about its own, introduces";
	if (!asker->member) {
		if (!asker->contact || !about->contact
		    || memcmp(asker->owner, about->owner, FZN_PUBKEY_LEN) != 0)
			return "only this estate, or a contact about its own, introduces";
		return NULL;
	}
	return about->member || about->contact ? NULL : "not a host this one knows";
}

const char *fzn_node_relay_refuse_time(const fzn_node_relay_asker_t *asker)
{
	return asker && (asker->member || asker->contact || asker->client) ? NULL
	                                                                   : "clocks only for this estate, its contacts and its apps";
}

const char *fzn_node_relay_refuse_local(fzn_origin_t origin)
{
	return origin == FZN_ORIGIN_SAME_USER ? NULL
	                                       : "where this host is reached is its own user's";
}
