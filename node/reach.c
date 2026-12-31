/* Where a host is reached. node/reach.h says what and why. */
#include "reach.h"

#include <arpa/inet.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static uint64_t hold_of(fzn_reach_source_t source)
{
	return source == FZN_REACH_HELLO        ? FZN_REACH_HELLO_S
	       : source == FZN_REACH_INTRODUCED ? FZN_REACH_INTRODUCED_S
	       : source == FZN_REACH_SESSION    ? FZN_REACH_SESSION_S
	                                        : 0u;
}

static int same_remote(const fzn_udp_addr_t *a, const fzn_udp_addr_t *b)
{
	return a->len == b->len && memcmp(a->storage, b->storage, a->len) == 0;
}

static int held(const fzn_reach_pair_t *p, uint64_t now)
{
	return p->used && (p->until == 0u || p->until > now);
}

void fzn_reach_init(fzn_reach_t *r, fzn_reach_pair_t *pairs, size_t cap)
{
	if (!r)
		return;
	r->pairs = pairs;
	r->cap = pairs ? cap : 0u;
	r->top = 0u;
	if (pairs && cap)
		memset(pairs, 0, cap * sizeof(*pairs));
}

int fzn_reach_full(const fzn_reach_t *r, uint64_t now)
{
	size_t i;

	if (!r || !r->pairs)
		return 0;
	if (r->top < r->cap) /* a pair never taken is free, sec 2074 */
		return 0;
	for (i = 0; i < r->cap; i++)
		if (!held(&r->pairs[i], now))
			return 0;
	return 1;
}

/* 0 is none, and stays so. */
static uint64_t moved_by(uint64_t at, int64_t step_s)
{
	if (!at)
		return 0;
	if (step_s >= 0)
		return at + (uint64_t)step_s;
	return at > (uint64_t)-step_s ? at - (uint64_t)-step_s : 1u;
}

void fzn_reach_clock_moved(fzn_reach_t *r, int64_t step_s)
{
	size_t i;

	for (i = 0; r && r->pairs && i < r->top; i++) {
		fzn_reach_pair_t *const p = &r->pairs[i];

		if (!p->used)
			continue;
		p->learnt = moved_by(p->learnt, step_s);
		p->until = moved_by(p->until, step_s);
		p->first = moved_by(p->first, step_s);
		p->previous = moved_by(p->previous, step_s);
	}
}

int fzn_reach_use(fzn_reach_t *r, fzn_reach_pair_t *pairs, size_t cap)
{
	if (!r || !pairs || cap < r->cap)
		return 0;
	/* Past `top` no pair was ever taken, so the rest is cleared. */
	if (r->pairs && r->top)
		memcpy(pairs, r->pairs, r->top * sizeof(*pairs));
	memset(pairs + r->top, 0, (cap - r->top) * sizeof(*pairs));
	r->pairs = pairs;
	r->cap = cap;
	return 1;
}

int fzn_reach_room(fzn_reach_t *r, size_t first, uint64_t now, size_t *grown_to)
{
	fzn_reach_pair_t *was, *grown;
	size_t cap;

	if (grown_to)
		*grown_to = 0u;
	if (!r)
		return 0;
	if (r->pairs && r->cap && !fzn_reach_full(r, now))
		return 1;
	cap = r->pairs && r->cap ? r->cap : 0u;
	if (cap > SIZE_MAX / 2u / sizeof(*grown))
		return 0;
	cap = cap ? cap * 2u : (first ? first : 1u);
	if (!(grown = calloc(cap, sizeof(*grown))))
		return 0;
	was = r->pairs && r->cap ? r->pairs : NULL;
	if (!fzn_reach_use(r, grown, cap)) {
		free(grown);
		return 0;
	}
	free(was);
	if (grown_to)
		*grown_to = cap;
	return 1;
}

void fzn_reach_learn(fzn_reach_t *r, const uint8_t host[FZN_PUBKEY_LEN], fzn_reach_local_t local,
                     const fzn_udp_addr_t *remote, fzn_reach_source_t source, uint64_t now)
{
	size_t i, pick;
	uint64_t hold = hold_of(source);

	if (!r || !r->pairs || !r->cap || !host || !remote || remote->len > sizeof(remote->storage))
		return;
	pick = r->cap;
	/* THE SAME WAY, else a free or lapsed pair, else the oldest learnt. */
	for (i = 0; i < r->top && pick == r->cap; i++)
		if (r->pairs[i].used && r->pairs[i].local == local
		    && memcmp(r->pairs[i].host, host, FZN_PUBKEY_LEN) == 0
		    && same_remote(&r->pairs[i].remote, remote))
			pick = i;
	for (i = 0; i < r->cap && pick == r->cap; i++)
		if (!held(&r->pairs[i], now)) /* at `top` at the furthest */
			pick = i;
	if (pick == r->cap) {
		pick = 0;
		for (i = 1; i < r->cap; i++)
			if (r->pairs[i].learnt < r->pairs[pick].learnt)
				pick = i;
	}
	/* A SOURCE NEVER DEMOTES ITS WAY while the better one holds: a manifest
	 * repeating an address a hello proved leaves the hello's word standing. */
	if (r->pairs[pick].used && held(&r->pairs[pick], now) && r->pairs[pick].source > source
	    && memcmp(r->pairs[pick].host, host, FZN_PUBKEY_LEN) == 0)
		return;
	if (!r->pairs[pick].used || r->pairs[pick].source != source || r->pairs[pick].local != local
	    || memcmp(r->pairs[pick].host, host, FZN_PUBKEY_LEN) != 0
	    || !same_remote(&r->pairs[pick].remote, remote) || now > r->pairs[pick].learnt + FZN_REACH_LIVE_S)
		r->pairs[pick].first = now;
	if (!r->pairs[pick].used || r->pairs[pick].source != source || r->pairs[pick].local != local
	    || memcmp(r->pairs[pick].host, host, FZN_PUBKEY_LEN) != 0 || !same_remote(&r->pairs[pick].remote, remote))
		r->pairs[pick].previous = 0u;
	else if (now > r->pairs[pick].learnt)
		r->pairs[pick].previous = r->pairs[pick].learnt;
	memcpy(r->pairs[pick].host, host, FZN_PUBKEY_LEN);
	r->pairs[pick].remote = *remote;
	r->pairs[pick].local = local;
	r->pairs[pick].source = source;
	r->pairs[pick].learnt = now;
	r->pairs[pick].until = hold ? now + hold : 0u;
	r->pairs[pick].used = 1;
	if (pick >= r->top)
		r->top = pick + 1u;
}

int fzn_reach_best(const fzn_reach_t *r, const uint8_t host[FZN_PUBKEY_LEN], uint64_t now,
                   fzn_reach_pair_t *out)
{
	const fzn_reach_pair_t *best = NULL;
	size_t i;

	if (!r || !r->pairs || !host)
		return 0;
	for (i = 0; i < r->top; i++) {
		const fzn_reach_pair_t *p = &r->pairs[i];

		if (!held(p, now) || memcmp(p->host, host, FZN_PUBKEY_LEN) != 0)
			continue;
		if (!best || p->source > best->source
		    || (p->source == best->source && p->learnt > best->learnt))
			best = p;
	}
	if (!best)
		return 0;
	if (out)
		*out = *best;
	return 1;
}

int fzn_reach_pick(const fzn_reach_t *r, const uint8_t host[FZN_PUBKEY_LEN], const fzn_udp_addr_t *asked_at,
                   int failed, uint64_t now, fzn_reach_pair_t *out)
{
	const fzn_reach_pair_t *in_use = NULL, *other = NULL, *told = NULL, *pick = NULL;
	fzn_reach_pair_t best;
	size_t i;

	if (!fzn_reach_best(r, host, now, &best))
		return 0;
	if (out)
		*out = best;
	if (!asked_at)
		return 1;
	for (i = 0; i < r->top; i++) {
		const fzn_reach_pair_t *p = &r->pairs[i];

		if (!held(p, now) || memcmp(p->host, host, FZN_PUBKEY_LEN) != 0)
			continue;
		if (same_remote(&p->remote, asked_at)) {
			if (!in_use || p->source > in_use->source)
				in_use = p;
		} else if (p->source == FZN_REACH_HELLO) {
			if (!other || p->learnt > other->learnt)
				other = p;
		} else if (p->source == FZN_REACH_INTRODUCED && (!told || p->learnt > told->learnt)) {
			told = p;
		}
	}
	if (!in_use)
		return 1;
	if (failed) {
		if (other && other->learnt + FZN_REACH_LIVE_S >= in_use->learnt)
			pick = other;
		else if (told && told->learnt > in_use->learnt)
			pick = told;
		/* NOT BACK to the hello it was introduced for, which failed first: where neither
		 * leads anywhere, the relay that does is known by the way in use. */
		else if (in_use->source == FZN_REACH_INTRODUCED && other && other->learnt < in_use->learnt)
			pick = in_use;
	} else if (in_use->source == FZN_REACH_HELLO) {
		if (other && in_use->learnt >= other->first && in_use->learnt + FZN_REACH_LIVE_S >= other->learnt)
			pick = in_use;
	} else if (in_use->source == FZN_REACH_INTRODUCED && other && in_use->learnt > other->learnt) {
		pick = in_use;
	}
	if (pick && out)
		*out = *pick;
	return 1;
}

int fzn_reach_faster(uint32_t in_use_ms, uint32_t other_ms)
{
	return other_ms < in_use_ms / 2u && in_use_ms - other_ms >= FZN_REACH_FASTER_MS;
}

int fzn_reach_beside(const fzn_reach_t *r, const uint8_t host[FZN_PUBKEY_LEN], const fzn_udp_addr_t *asked_at,
                     uint64_t now, fzn_reach_pair_t *out)
{
	const fzn_reach_pair_t *in_use = NULL, *beside = NULL;
	size_t i;

	if (!r || !r->pairs || !host || !asked_at)
		return 0;
	/* THE WAY IN USE AS HELLOS HAVE IT: of the hellos heard there, the newest. */
	for (i = 0; i < r->top; i++) {
		const fzn_reach_pair_t *p = &r->pairs[i];

		if (held(p, now) && memcmp(p->host, host, FZN_PUBKEY_LEN) == 0 && same_remote(&p->remote, asked_at)
		    && p->source == FZN_REACH_HELLO && (!in_use || p->learnt > in_use->learnt))
			in_use = p;
	}
	if (!in_use || !in_use->previous)
		return 0;
	for (i = 0; i < r->top; i++) {
		const fzn_reach_pair_t *p = &r->pairs[i];

		if (!held(p, now) || memcmp(p->host, host, FZN_PUBKEY_LEN) != 0 || same_remote(&p->remote, asked_at)
		    || p->source != FZN_REACH_HELLO || p->learnt + FZN_REACH_LIVE_S < now || p->learnt < in_use->previous
		    || p->first > in_use->previous)
			continue;
		if (!beside || p->learnt > beside->learnt)
			beside = p;
	}
	if (!beside)
		return 0;
	if (out)
		*out = *beside;
	return 1;
}

int fzn_reach_begun(const fzn_reach_t *r, const uint8_t host[FZN_PUBKEY_LEN], const fzn_udp_addr_t *remote,
                    uint64_t now, uint64_t *silent_s)
{
	size_t i;

	if (!r || !r->pairs || !host || !remote)
		return 0;
	for (i = 0; i < r->top; i++) {
		const fzn_reach_pair_t *p = &r->pairs[i];

		if (!held(p, now) || p->source != FZN_REACH_HELLO || memcmp(p->host, host, FZN_PUBKEY_LEN) != 0
		    || !same_remote(&p->remote, remote) || p->learnt != now)
			continue;
		if (p->first != now)
			return 0;
		if (silent_s)
			*silent_s = p->previous && p->previous < now ? now - p->previous : 0u;
		return 1;
	}
	return 0;
}

static int asked_long_ago(uint64_t probed_at_ms, uint64_t now_ms, uint64_t gap)
{
	return !probed_at_ms || now_ms < probed_at_ms || now_ms - probed_at_ms >= gap;
}

int fzn_reach_doubt_due(uint32_t asked, uint32_t lost_in_row, uint64_t probed_at_ms, uint64_t now_ms)
{
	const uint64_t gap = asked < FZN_REACH_PROBE_SETTLE && lost_in_row < FZN_REACH_PROBE_LOST
	                             ? FZN_REACH_DOUBT_MS
	                             : FZN_REACH_PROBE_EVERY_MS;

	return asked_long_ago(probed_at_ms, now_ms, gap);
}

int fzn_reach_probe_due(uint64_t answered, uint32_t lost_in_row, uint64_t probed_at_ms, uint64_t now_ms)
{
	const uint64_t gap = answered < FZN_REACH_PROBE_SETTLE && lost_in_row < FZN_REACH_PROBE_LOST
	                             ? FZN_REACH_PROBE_SOON_MS
	                             : FZN_REACH_PROBE_EVERY_MS;

	return asked_long_ago(probed_at_ms, now_ms, gap);
}

void fzn_reach_floor_note(fzn_reach_floor_t *f, uint32_t ms)
{
	if (!f)
		return;
	f->ms[f->next % FZN_REACH_FLOOR_N] = ms;
	f->next = (f->next + 1u) % FZN_REACH_FLOOR_N;
	if (f->n < FZN_REACH_FLOOR_N)
		f->n++;
}

int fzn_reach_floor_of(const fzn_reach_floor_t *f, uint32_t *ms)
{
	uint32_t least;
	unsigned i;

	if (!f || !f->n)
		return 0;
	least = f->ms[0];
	for (i = 1; i < f->n && i < FZN_REACH_FLOOR_N; i++)
		if (f->ms[i] < least)
			least = f->ms[i];
	if (ms)
		*ms = least;
	return 1;
}

int fzn_reach_floor_last(const fzn_reach_floor_t *f, uint32_t *ms)
{
	if (!f || !f->n)
		return 0;
	if (ms)
		*ms = f->ms[(f->next + FZN_REACH_FLOOR_N - 1u) % FZN_REACH_FLOOR_N];
	return 1;
}

int fzn_reach_outdone(const fzn_reach_times_t *in_use, const fzn_reach_times_t *other)
{
	return fzn_reach_faster(in_use->measure, other->measure) && fzn_reach_faster(in_use->floor, other->floor);
}

int fzn_reach_in_doubt(const fzn_reach_times_t *in_use, const fzn_reach_times_t *other)
{
	return fzn_reach_faster(in_use->last, other->last) && !fzn_reach_outdone(in_use, other);
}

size_t fzn_reach_ways(const fzn_reach_t *r, const uint8_t host[FZN_PUBKEY_LEN], uint64_t now,
                      fzn_udp_addr_t *out, size_t cap)
{
	size_t i, j, n = 0;

	if (!r || !r->pairs || !host || !out)
		return 0;
	for (i = 0; i < r->top && n < cap; i++) {
		const fzn_reach_pair_t *p = &r->pairs[i];

		if (!held(p, now) || memcmp(p->host, host, FZN_PUBKEY_LEN) != 0)
			continue;
		for (j = 0; j < n && !same_remote(&out[j], &p->remote); j++)
			;
		if (j == n)
			out[n++] = p->remote;
	}
	return n;
}

size_t fzn_reach_live(const fzn_reach_t *r, const uint8_t host[FZN_PUBKEY_LEN], uint64_t now,
                      fzn_udp_addr_t *out, size_t cap)
{
	size_t i, j, n = 0;

	if (!r || !r->pairs || !host || !out)
		return 0;
	for (i = 0; i < r->top && n < cap; i++) {
		const fzn_reach_pair_t *p = &r->pairs[i];

		if (!held(p, now) || p->source != FZN_REACH_HELLO || memcmp(p->host, host, FZN_PUBKEY_LEN) != 0
		    || (now > p->learnt && now - p->learnt > FZN_REACH_LIVE_S))
			continue;
		for (j = 0; j < n && !same_remote(&out[j], &p->remote); j++)
			;
		if (j == n)
			out[n++] = p->remote;
	}
	return n;
}

/* AN ADDRESS NOBODY OUTSIDE REACHES: a home's network's, a link's, this machine's, or one a
 * provider shares out (100.64/10, which some VPNs number their hosts from too). A name is none. */
static int home_address(const char *text)
{
	uint8_t a[16];

	if (strncmp(text, "::ffff:", 7) == 0)
		text += 7;
	if (inet_pton(AF_INET, text, a) == 1)
		return a[0] == 10u || a[0] == 127u || (a[0] == 172u && (a[1] & 0xf0u) == 16u) || (a[0] == 192u && a[1] == 168u)
		       || (a[0] == 169u && a[1] == 254u) || (a[0] == 100u && (a[1] & 0xc0u) == 64u);
	if (inet_pton(AF_INET6, text, a) == 1)
		return (a[0] & 0xfeu) == 0xfcu || (a[0] == 0xfeu && (a[1] & 0xc0u) == 0x80u) || strcmp(text, "::1") == 0;
	return 0;
}

int fzn_reach_onward(const char *from, const char *at, int told)
{
	if (!from || !at)
		return 0;
	return !told || (home_address(at) && !home_address(from));
}
