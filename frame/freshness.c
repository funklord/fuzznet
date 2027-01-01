/* Command expiry and the replay window. See freshness.h. */

#include "freshness.h"

/* Diagnostics through flog, vendored and possibly absent. sec 209. */
#ifdef FZN_FLOG_ON
#include "flog.h"
#define FRESH_LOG(w, sub, sev, ...)                                                        \
	do {                                                                               \
		if ((w) && (w)->log)                                                       \
			flog_printf((w)->log, sub, sev, FLOG_MSG_NONE, __VA_ARGS__);        \
	} while (0)
#else
#define FRESH_LOG(w, sub, sev, ...) ((void)0)
#endif

#include <string.h>

/* Nonces are compared with plain memcmp, deliberately, and the reason is
 * worth writing down because the rest of this library is careful about it.
 *
 * chain.c uses a constant-time comparison because sec 4.4a requires one and
 * names tag comparison specifically. Here there is nothing to leak: a nonce
 * travels in the CLEAR in the frame header (wire/frame.situ puts it outside
 * the seal, because a receiver must have it before it can decrypt
 * anything), so an attacker comparing against one already knows it. And the
 * membership of the window is not secret either -- the return value says
 * whether a nonce was present, which is strictly more than any timing
 * signal would.
 *
 * Using the constant-time helper anyway would cost nothing and read as
 * cargo cult. Saying which comparisons are load-bearing is the more useful
 * habit, since a reader who finds memcmp here and cannot see why will
 * eventually "fix" it somewhere it matters. */
static int nonce_eq(const uint8_t *a, const uint8_t *b)
{
	return memcmp(a, b, FZN_NONCE_LEN) == 0;
}

/* The far edge of what this receiver will remember a nonce for.
 *
 * SATURATING, because `now + max_ahead` is arithmetic on two values the
 * caller chose and uint64 wraps silently. A wrapped horizon is small, so
 * every legitimate expiry lands past it and the receiver refuses everything
 * -- an outage with no visible cause, near the top of the clock's range where
 * nobody tests. Saturating at UINT64_MAX means a caller who asks for a
 * horizon wider than the clock gets one exactly that wide, which is what they
 * asked for.
 *
 * IT IS NOT "STILL BOUNDED BY THE SWEEP", WHICH THIS COMMENT USED TO CLAIM.
 * `fzn_replay_expire` keeps an entry while `expires_at > now`, and UINT64_MAX
 * is greater than every representable `now` -- so a horizon at the top of the
 * range admits frames nothing ever reclaims. Measured: `max_ahead` of
 * UINT64_MAX, eight frames claiming that expiry, a sweep at UINT64_MAX - 1
 * dropping NONE of them, and every genuine frame afterwards refused with
 * WINDOW_FULL. That is freshness.h's own incident reproduced with the horizon
 * in place.
 *
 * So a horizon at or near the top of the range is an unlimited horizon in
 * practice, and restores exactly the defect the horizon exists to close. The
 * header refuses `max_ahead == 0` because "an unlimited default is the one a
 * caller gets by forgetting the field"; this is the same hazard at the other
 * end of the range, reached deliberately rather than by omission, and it is
 * named here rather than refused because no threshold between "large" and
 * "too large" can be justified from inside this file. The sizing rule is the
 * one that answers it: capacity must hold what arrives within max_ahead, so a
 * max_ahead no capacity can satisfy is a number the consumer has not
 * finished choosing. */
static uint64_t horizon_of(uint64_t now, uint64_t max_ahead)
{
	return max_ahead > UINT64_MAX - now ? UINT64_MAX : now + max_ahead;
}

fzn_fresh_err_t fzn_freshness_check(uint64_t expires_at, fzn_expiry_rule_t kind, uint64_t now,
                                     uint64_t max_ahead)
{
	/* Before anything else, and for every argument. See freshness.h: a
	 * `max_ahead` of 0 is a broken caller rather than a broken frame, and
	 * reading it as "no horizon" would make the unbounded behaviour the
	 * one somebody gets by forgetting the field. */
	if (max_ahead == 0)
		return FZN_FRESH_ERR_MALFORMED;

	/* THE ONLY THING `kind` DECIDES IS WHAT AN ABSENT EXPIRY MEANS, which
	 * is why it is tested here and nowhere below.
	 *
	 * sec 4.3: a grant's expiry is optional and absent by default, and
	 * authority is ended by revocation rather than by a clock. For a
	 * command both halves are mandatory, and the second is the one an
	 * implementation forgets -- refusing a passed expiry while accepting
	 * an absent one exempts anybody who omits the field, which is worse
	 * than not having the rule. */
	if (expires_at == 0)
		return kind == FZN_EXPIRY_OPTIONAL ? FZN_FRESH_OK : FZN_FRESH_ERR_NO_EXPIRY;

	/* A STATED EXPIRY IS HELD TO THE SAME TWO BOUNDS WHATEVER THE RULE
	 * WAS, and the structure says so rather than repeating itself in two
	 * branches.
	 *
	 * A grant that DOES state an expiry is still held to it -- see sec 14,
	 * where the wording is recorded as ambiguous and this reading chosen
	 * because it fails closed. And the horizon is not keyed on the rule
	 * either, which is the half a reader expects to find: `fzn_replay_admit`
	 * records anything carrying a nonzero expiry, branching on
	 * `expires_at` and not on `kind`, so an OPTIONAL frame with a
	 * far-future expiry pins a slot exactly as a REQUIRED one does. A
	 * horizon that applied to commands alone would have left the wedge
	 * open under a different label. */
	if (expires_at <= now)
		return FZN_FRESH_ERR_EXPIRED;

	/* STRICTLY GREATER THAN, so an expiry landing exactly on the horizon
	 * is admitted. `now + max_ahead` is the last instant this receiver
	 * sized itself to remember, and a sender computing its expiry from the
	 * agreed lifetime hits it exactly whenever the clocks agree -- so `>=`
	 * here would refuse the ordinary case and leave the horizon usable
	 * only by senders that undershoot it. */
	if (expires_at > horizon_of(now, max_ahead))
		return FZN_FRESH_ERR_HORIZON;

	return FZN_FRESH_OK;
}

/* HOW LONG an expired entry may keep its slot in a window with an index, in the clock's units. */
#define REPLAY_SWEEP_LATE 8u

/* WHERE `nonce` FALLS in the index: six halves of it against six of the seed (NH, whose two nonces
 * fall together by chance alone whoever chose them), stirred so that its low bits are of all. */
static size_t slot_of(const fzn_replay_window_t *w, const uint8_t *nonce)
{
	uint64_t h = 0;
	size_t i;

	for (i = 0; i < 6u; i += 2u) {
		const uint32_t a = (uint32_t)nonce[4u * i] | (uint32_t)nonce[4u * i + 1u] << 8 | (uint32_t)nonce[4u * i + 2u] << 16
		                   | (uint32_t)nonce[4u * i + 3u] << 24;
		const uint32_t b = (uint32_t)nonce[4u * i + 4u] | (uint32_t)nonce[4u * i + 5u] << 8
		                   | (uint32_t)nonce[4u * i + 6u] << 16 | (uint32_t)nonce[4u * i + 7u] << 24;

		h += (uint64_t)(uint32_t)(a + w->seed[i]) * (uint32_t)(b + w->seed[i + 1u]);
	}
	h ^= h >> 33;
	h *= 0xff51afd7ed558ccdu;
	h ^= h >> 33;
	return (size_t)h & (w->index_len - 1u);
}

/* THE SLOT THAT HAS `nonce`, or the free one it would take. The index is at most half full. */
static uint32_t *index_at(const fzn_replay_window_t *w, const uint8_t *nonce)
{
	size_t s = slot_of(w, nonce);

	while (w->index[s] && !nonce_eq(w->entries[w->index[s] - 1u].nonce, nonce))
		s = (s + 1u) & (w->index_len - 1u);
	return &w->index[s];
}

static void index_made(fzn_replay_window_t *w)
{
	size_t i;

	if (!w->index)
		return;
	memset(w->index, 0, w->index_len * sizeof(*w->index));
	for (i = 0; i < w->used; i++)
		*index_at(w, w->entries[i].nonce) = (uint32_t)(i + 1u);
}

fzn_fresh_err_t fzn_replay_index(fzn_replay_window_t *window, uint32_t *slots, size_t len,
                                 const uint8_t seed[FZN_REPLAY_SEED_LEN])
{
	if (!window || !window->entries || window->used > window->capacity)
		return FZN_FRESH_ERR_MALFORMED;
	window->index = NULL;
	window->index_len = 0;
	if (!slots)
		return FZN_FRESH_OK;
	if (!seed || !len || (len & (len - 1u)) || window->capacity > len / 2u || len > UINT32_MAX / 2u)
		return FZN_FRESH_ERR_MALFORMED;
	memcpy(window->seed, seed, sizeof(window->seed));
	window->index = slots;
	window->index_len = len;
	index_made(window);
	return FZN_FRESH_OK;
}

void fzn_replay_set_log(fzn_replay_window_t *window, struct flog_t *log)
{
	if (!window)
		return;

	window->log = log;
}

fzn_fresh_err_t fzn_replay_init(fzn_replay_window_t *window, fzn_replay_entry_t *entries,
                                 size_t capacity, uint64_t max_ahead)
{
	/* `max_ahead == 0` beside `capacity == 0` because they fail the same
	 * way and the header says so: both are a field somebody forgot, and
	 * reading either as "unlimited" hands the caller the unbounded window
	 * as a default. */
	if (!window || !entries || capacity == 0 || max_ahead == 0)
		return FZN_FRESH_ERR_MALFORMED;

	window->entries = entries;
	window->capacity = capacity;
	window->used = 0;
	/* Quiet unless somebody asks. */
	window->log = NULL;
	window->max_ahead = max_ahead;
	window->soonest = 0;
	window->index = NULL;
	window->index_len = 0;
	memset(window->seed, 0, sizeof(window->seed));

	return FZN_FRESH_OK;
}

size_t fzn_replay_expirable(const fzn_replay_window_t *window, uint64_t now)
{
	size_t due = 0;

	if (!window || !window->entries)
		return 0;
	/* The same refusal `fzn_replay_expire` makes, and for a weaker version
	 * of its reason: this loop only READS, so a `used` past `capacity`
	 * reads outside the array without writing outside it. Reading outside
	 * it is still reading outside it. */
	if (window->used > window->capacity)
		return 0;

	/* `> now` KEEPS, exactly as the compaction below does. The boundary has
	 * to be the same one or this answers about a window the other function
	 * would not produce -- and a report that disagrees with the operation it
	 * describes is worse than no report. */
	for (size_t i = 0; i < window->used; i++) {
		if (window->entries[i].expires_at <= now)
			due++;
	}

	return due;
}

size_t fzn_replay_expire(fzn_replay_window_t *window, uint64_t now)
{
	size_t kept = 0;
	size_t dropped;

	if (!window || !window->entries)
		return 0;

	/* The worst of the three, because this loop WRITES: it compacts in
	 * place with `entries[kept] = entries[i]` over a range bounded by
	 * `used`. A `used` past `capacity` therefore reads outside the array
	 * and can write outside it too. Refuse to touch a window whose fields
	 * disagree rather than compacting one. */
	if (window->used > window->capacity)
		return 0;

	/* NOTHING DUE YET, sec 2280. Every frame came through here, and a host that answers
	 * hundreds of others holds a hundred thousand of them: most of its processor went on
	 * copying nothing. */
	if (window->soonest > now)
		return 0;
	window->soonest = UINT64_MAX;

	/* Compact in place, preserving order. Order is not required by
	 * anything here, but a stable window is one a test can compare with
	 * memcmp, and that property is cheap to keep and annoying to
	 * reintroduce.
	 *
	 * `> now` KEEPS, so an entry expiring exactly at `now` is dropped. It
	 * has to be the same boundary `fzn_freshness_check` draws, where
	 * `expires_at <= now` is EXPIRED: an entry the freshness check would
	 * refuse anyway is memory held for nothing, and keeping it costs a slot
	 * the sizing formula already spent. `>= now` here would hold every
	 * entry one tick longer than the horizon it was admitted under, which
	 * is the formula quietly being wrong by one. */
	for (size_t i = 0; i < window->used; i++) {
		if (window->entries[i].expires_at > now) {
			if (window->entries[i].expires_at < window->soonest)
				window->soonest = window->entries[i].expires_at;
			if (kept != i)
				window->entries[kept] = window->entries[i];
			kept++;
		}
	}

	dropped = window->used - kept;
	window->used = kept;
	if (dropped)
		index_made(window);

	return dropped;
}

fzn_fresh_err_t fzn_replay_admit(fzn_replay_window_t *window,
                                  const uint8_t nonce[FZN_NONCE_LEN], uint64_t expires_at,
                                  fzn_expiry_rule_t kind, uint64_t now)
{
	fzn_fresh_err_t err;
	uint32_t *slot = NULL;
	size_t from = 0, to;

	if (!window || !window->entries || !nonce)
		return FZN_FRESH_ERR_MALFORMED;

	/* Checked here as well as in the sweep below, and not left to it.
	 * `fzn_replay_expire` refuses a window whose fields disagree rather
	 * than compacting one, which is right -- but refusing means it returns
	 * without repairing anything, so the scan further down would still run
	 * over the bad range. The guard has to be at each entry point that
	 * reads `used`, not at one of them. */
	if (window->used > window->capacity)
		return FZN_FRESH_ERR_MALFORMED;

	/* Before anything that can return early, so "reclaimed on every call"
	 * is true rather than nearly true.
	 *
	 * It used to sit below the two returns beneath this, which meant a
	 * refused frame and an unexpiring grant both skipped it -- so traffic
	 * made entirely of grants, or entirely of stale commands, left dead
	 * entries holding slots indefinitely. Found by frame/test/
	 * freshness_fuzz on its first run, against the invariant that every
	 * live entry is unexpired.
	 *
	 * The consequence was memory rather than a hole: the path that
	 * matters, a fresh command meeting a full window, always swept before
	 * the capacity check. But `fzn_replay_expire` is exported precisely so
	 * a quiet receiver can hand memory back, and a claim in a header that
	 * is only usually true is the kind that gets relied on.
	 *
	 * WITH AN INDEX, a few seconds' worth at a time while there is room: what has expired is
	 * refused below before it is looked for, so it costs nothing but its slot, and each sweep
	 * makes the index anew. */
	if (!window->index || window->used >= window->capacity / 2u || now >= window->soonest + REPLAY_SWEEP_LATE)
		(void)fzn_replay_expire(window, now);

	/* Freshness first, so a stale frame never costs a slot. Doing it the
	 * other way round lets a stranger fill the window with rubbish that
	 * was going to be refused anyway -- the denial of service this bound
	 * exists to prevent, introduced by the bound itself.
	 *
	 * THE WINDOW'S OWN HORIZON, not one this call was handed. See
	 * freshness.h: the horizon and the capacity are two halves of one
	 * sizing decision, so a per-call horizon would let a caller widen what
	 * it must remember without widening the storage that holds it.
	 *
	 * A window built by hand rather than by `fzn_replay_init` -- which the
	 * header invites, since a window is a VALUE a test may construct
	 * directly -- reaches this with `max_ahead == 0` and is refused
	 * FZN_FRESH_ERR_MALFORMED by the check itself. That is the same answer
	 * `fzn_replay_init` would have given, at the other entry point, which
	 * is the rule the two guards above this already follow. */
	err = fzn_freshness_check(expires_at, kind, now, window->max_ahead);
	if (err != FZN_FRESH_OK)
		return err;

	/* A grant may legitimately carry no expiry, and there is nothing to
	 * remember it until. It is also not the thing replay protection is
	 * for: sec 4.3 has authority ended by revocation, and re-presenting a
	 * grant is how a chain is verified rather than an attack. Recording
	 * one would fill the window with entries that never expire, which is
	 * exactly the unbounded set this design avoids. */
	if (expires_at == 0)
		return FZN_FRESH_OK;

	/* BY THE INDEX, the one entry that can be it, or none. */
	to = window->used;
	if (window->index) {
		slot = index_at(window, nonce);
		from = *slot ? *slot - 1u : 0u;
		to = *slot ? *slot : 0u;
	}
	for (size_t i = from; i < to; i++) {
		if (nonce_eq(window->entries[i].nonce, nonce)) {
			/* THE SECURITY EVENT THIS MODULE EXISTS FOR, and the
			 * return value reaches a caller that may do nothing
			 * with it. One replay is a retransmission; a stream of
			 * them is somebody trying, and only a log
			 * accumulates. */
			FRESH_LOG(window, "frame/replay", FLOG_WARN,
			          "refusing a nonce already in the window, %zu of %zu "
			          "entries held",
			          window->used, window->capacity);
			return FZN_FRESH_ERR_REPLAY;
		}
	}

	/* Refused rather than evicted. Making room by dropping the oldest
	 * LIVE entry would reopen it to replay, so an attacker who can
	 * generate traffic could flush the window and then replay anything
	 * recorded. See freshness.h. */
	/* >= rather than ==, for the reason chain/revocation.c gives at the
	 * same place: the append below writes at `entries[used]`, and an
	 * equality test lets a corrupt `used` through. */
	if (window->used >= window->capacity) {
		/* FRESH FRAMES ARE BEING REFUSED, and the cause is not in the
		 * return value. Nothing here prunes on its own --
		 * `fzn_replay_expire` is the consumer's to call -- so this is
		 * either nobody expiring or a capacity below the arrival rate
		 * the horizon implies, and those want different fixes. */
		FRESH_LOG(window, "frame/replay", FLOG_CRIT,
		          "replay window full at %zu entries, so every fresh frame is now "
		          "refused; nothing prunes here but fzn_replay_expire",
		          window->capacity);
		return FZN_FRESH_ERR_WINDOW_FULL;
	}

	memcpy(window->entries[window->used].nonce, nonce, FZN_NONCE_LEN);
	window->entries[window->used].expires_at = expires_at;
	window->used++;
	if (expires_at < window->soonest)
		window->soonest = expires_at;
	if (slot)
		*slot = (uint32_t)window->used;

	return FZN_FRESH_OK;
}

/* See freshness.h.
 *
 * NO `default:` LABEL, and that is the mechanism rather than an oversight.
 * `-Wswitch` -- which `-Wall` turns on -- warns about an enumerated switch
 * that omits a case only when there is no default, so leaving it out is what
 * makes the compiler notice a code added to fzn_fresh_err_t and not rendered here. A
 * default would silence exactly the warning worth having and turn a new code
 * into a silent "unknown" in somebody's log.
 *
 * The fallback then lives after the switch, where it catches a value that is
 * not an enumerator at all -- which no amount of compiler help can rule out,
 * since the argument may have come from a cast or from the wire. */
const char *fzn_fresh_err_str(fzn_fresh_err_t err)
{
	switch (err) {
	case FZN_FRESH_OK:
		return "ok";
	case FZN_FRESH_ERR_MALFORMED:
		return "malformed argument";
	case FZN_FRESH_ERR_EXPIRED:
		return "expiry has passed";
	case FZN_FRESH_ERR_NO_EXPIRY:
		return "command carries no expiry";
	case FZN_FRESH_ERR_REPLAY:
		return "nonce already seen";
	case FZN_FRESH_ERR_WINDOW_FULL:
		return "replay window full of live entries";
	case FZN_FRESH_ERR_HORIZON:
		return "expiry beyond the replay horizon";
	}

	return "unknown";
}
