/*
 * WHERE A HOST IS REACHED, sec 1036: a host's candidate pairs, and the one
 * rule every sender asks. Seven stores answered the question before this, each
 * read by its own code in its own order, and none modelled the local side --
 * though sec 1031's fault was measured to be the socket an ask left from.
 *
 * A PAIR is a local socket and a remote address, by the remote host's key,
 * with where it was learnt and when, and how long that source holds:
 *
 *     ADVERTISED   the address a host says it is at       held until replaced
 *     MANIFEST     a contact's, as its manifest gave it   held until replaced
 *     INTRODUCED   where an introducer saw it (sec 698)   FZN_REACH_INTRODUCED_S
 *     HELLO        where it said hello from (sec 697)     FZN_REACH_HELLO_S
 *     SESSION      where a session's frame came from      FZN_REACH_SESSION_S
 *
 * THE RULE, sec 1030's -- as direct as possible, a measured way before a told
 * one: of a host's pairs still held, the one whose source proved it most
 * lately, HELLO, then SESSION, then INTRODUCED, then MANIFEST, then ADVERTISED;
 * of two of one source, the newer. A hello is first because it came to this
 * host's serving socket through whatever NAT is in the way, so the way back is
 * open; an advertised address may sit behind a NAT nothing outside reaches.
 *
 * THE TABLE IS THE CALLER'S, of any size, as the node's other tables are (sec
 * 704): a full one gives its oldest pair way, one past its hold first -- or,
 * grown by `fzn_reach_room` (sec 2092), only a lapsed one.
 */
#ifndef FZN_NODE_REACH_H
#define FZN_NODE_REACH_H

#include <stddef.h>
#include <stdint.h>

#include "../chain/chain.h"
#include "../net/udp.h"

#define FZN_REACH_HELLO_S 300u
#define FZN_REACH_INTRODUCED_S 600u
#define FZN_REACH_SESSION_S 300u
/* A WAY IS LIVE that was heard this lately: hosts say hello every 20 s, and one hello lost is
 * no way lost. */
#define FZN_REACH_LIVE_S 50u

typedef enum fzn_reach_source {
	FZN_REACH_ADVERTISED = 1,
	FZN_REACH_MANIFEST = 2,
	FZN_REACH_INTRODUCED = 3,
	FZN_REACH_SESSION = 4,
	FZN_REACH_HELLO = 5
} fzn_reach_source_t;

/* WHICH OF THIS HOST'S SOCKETS a pair sends from. */
typedef enum fzn_reach_local {
	FZN_REACH_SERVING = 1, /* the socket this host serves on, which its hellos leave from */
	FZN_REACH_TARGET = 2   /* a round's target's own socket, which an introduction punches for */
} fzn_reach_local_t;

typedef struct fzn_reach_pair {
	uint8_t host[FZN_PUBKEY_LEN];
	fzn_udp_addr_t remote;
	fzn_reach_local_t local;
	fzn_reach_source_t source;
	uint64_t learnt, until; /* seconds; `until` 0 is held until replaced */
	uint64_t first;         /* since when it is learnt again and again, no FZN_REACH_LIVE_S between */
	uint64_t previous;      /* when it was learnt before `learnt`, 0 for never or by another source */
	int used;
} fzn_reach_pair_t;

typedef struct fzn_reach {
	fzn_reach_pair_t *pairs;
	size_t cap;
	/* PAST THE LAST PAIR EVER USED, sec 2074: what every look reads to, not
	 * `cap`. A pair is taken at the first place free, so they stay together
	 * below it. Every frame sent read all 4096 pairs, 11 % of a host's
	 * instructions at 300 hosts. */
	size_t top;
} fzn_reach_t;

/* `pairs`, `cap` of them, cleared: the caller's, outliving `r`. */
void fzn_reach_init(fzn_reach_t *r, fzn_reach_pair_t *pairs, size_t cap);

/* THE CLOCK ITS TIMES ARE BY WAS PUT `step_s` SECONDS ON, or back: every way is of the same moment
 * as before, or one learnt before it was put back went before any learnt since (sec 2250). */
void fzn_reach_clock_moved(fzn_reach_t *r, int64_t step_s);

/* 1 WHEN A WAY LEARNT AT `now` COULD PUT ANOTHER OUT: every pair held. A
 * caller growing its table grows it then (sec 2066), so the oldest goes only
 * at the size it would have had from the start. */
int fzn_reach_full(const fzn_reach_t *r, uint64_t now);

/* THE TABLE MOVED onto `pairs`, `cap` of them and no fewer than it has: what
 * it holds copied in the same places, the rest cleared. 1, or 0 and nothing
 * changed. The pairs it had are the caller's to free. */
int fzn_reach_use(fzn_reach_t *r, fzn_reach_pair_t *pairs, size_t cap);

/* ROOM FOR A WAY MORE, sec 2092, for a table whose pairs are the heap's (or
 * none yet): where every pair is held, the table doubled -- `first` pairs where
 * it had none -- and the pairs it had freed, so a way learnt next puts out no
 * live way. No bound but the memory there is: the oldest held way goes only
 * where the heap refuses, as a lapsed one goes before it either way. 1 where
 * there is room, `*grown_to` (where not NULL) the new size or 0 for none made;
 * 0 where the table is full and could not grow. */
int fzn_reach_room(fzn_reach_t *r, size_t first, uint64_t now, size_t *grown_to);

/* `host` MAY BE REACHED at `remote` from `local`, learnt from `source` at `now`:
 * the same host, local and remote replaced, else a free pair, else the oldest. */
void fzn_reach_learn(fzn_reach_t *r, const uint8_t host[FZN_PUBKEY_LEN], fzn_reach_local_t local,
                     const fzn_udp_addr_t *remote, fzn_reach_source_t source, uint64_t now);

/* THE PAIR TO USE for `host` at `now`, into `out`, by the rule above: 1, or 0
 * when none is held. */
int fzn_reach_best(const fzn_reach_t *r, const uint8_t host[FZN_PUBKEY_LEN], uint64_t now,
                   fzn_reach_pair_t *out);

/* THE PAIR TO USE for `host`, asked at `asked_at` until now (NULL for nowhere), whose last ask
 * there went unanswered where `failed`, sec 1916: `fzn_reach_best`'s, but
 *
 *     answered   the way in use while it is live, as long as it was heard since the other
 *                began: two ways both live, a cable and a VPN, are otherwise changed for
 *                each other at every hello. A way that began since is a host that moved.
 *                An introduced way stays, too, that is newer than the last hello.
 *     failed     another live way; else an introduction newer than the hello that led where
 *                nobody answered; and an introduced way is not left for a hello older than
 *                it, as two that both fail would be changed for each other at every round
 *
 * `asked_at` is compared by its bytes. 1, or 0 when none is held. */
int fzn_reach_pick(const fzn_reach_t *r, const uint8_t host[FZN_PUBKEY_LEN], const fzn_udp_addr_t *asked_at,
                   int failed, uint64_t now, fzn_reach_pair_t *out);

/* WHETHER ANOTHER WAY IS SO MUCH FASTER that it is worth leaving the one in use for, sec 1934:
 * both measured, `other_ms` under half of `in_use_ms` and at least FZN_REACH_FASTER_MS less. The
 * margin is what keeps two ways near each other from being changed for each other as their
 * measures move; a cable and a VPN through another country are not near. */
#define FZN_REACH_FASTER_MS 20u
int fzn_reach_faster(uint32_t in_use_ms, uint32_t other_ms);

/* THE OTHER WAY LIVE BESIDE THE ONE IN USE, the one a faster way is looked for among, sec 1994:
 * a hello of `host` at another remote than `asked_at`, heard within FZN_REACH_LIVE_S of `now`,
 * and heard both before and since the hello at the way in use before its last -- `first` no
 * later, `learnt` no earlier. A host says hello at every way at once, so two ways both live are
 * heard together, however irregular the hellos of a busy host; the way a host moved from was
 * last heard before it moved, and the one it was at while away began after the way it came back
 * to was last heard. Taken as a way beside, by a measure from before the move, the host was
 * asked where nobody was. The newest such, into `out`: 1, or 0 when none, or nothing is in use
 * at `asked_at`, or it was heard there once. */
int fzn_reach_beside(const fzn_reach_t *r, const uint8_t host[FZN_PUBKEY_LEN], const fzn_udp_addr_t *asked_at,
                     uint64_t now, fzn_reach_pair_t *out);

/* HEARD AGAIN, sec 1994: whether the hello of `host` at `remote` learnt at `now` began that way
 * again -- the first heard there, or the first after FZN_REACH_LIVE_S unheard -- and into
 * `silent_s`, where not NULL, how long it was unheard, 0 where it was not held. What was asked
 * there before went into a way that was gone: a host whose asks there were all lost as a network
 * went down measured it as losing everything, so it never asked there again, slow as the other
 * way became. 1 or 0. */
int fzn_reach_begun(const fzn_reach_t *r, const uint8_t host[FZN_PUBKEY_LEN], const fzn_udp_addr_t *remote,
                    uint64_t now, uint64_t *silent_s);

/* THE FLOOR OF A WAY, sec 1994: the least of the last FZN_REACH_FLOOR_N times to an answer on
 * it. A way's measure, losses counted, is also the host's load -- a reply of fifty pieces, a
 * loop held -- and two ways to one busy host measured at different moments were 6 and 146 ms
 * apart, along two cables alike. The least of a few is the way's own: a VPN through another
 * country is slow in every answer, and a busy host is fast in some. */
#define FZN_REACH_FLOOR_N 8u
typedef struct fzn_reach_floor {
	uint32_t ms[FZN_REACH_FLOOR_N];
	unsigned n, next;
} fzn_reach_floor_t;

void fzn_reach_floor_note(fzn_reach_floor_t *f, uint32_t ms);
/* The least of what was noted, into `ms`: 1, or 0 where nothing was. */
int fzn_reach_floor_of(const fzn_reach_floor_t *f, uint32_t *ms);
/* The last noted, into `ms`: 1, or 0 where nothing was. */
int fzn_reach_floor_last(const fzn_reach_floor_t *f, uint32_t *ms);

/* WHAT A WAY ANSWERED IN: its last answer, its measure with losses counted, and its floor, ms. */
typedef struct fzn_reach_times {
	uint32_t last, measure, floor;
} fzn_reach_times_t;

/* Whether `in_use` is measured so much slower than `other` that it is left for it: by the
 * measures (sec 1934) and by the floors (sec 1994). */
int fzn_reach_outdone(const fzn_reach_times_t *in_use, const fzn_reach_times_t *other);

/* WHETHER THE WAY IN USE IS IN DOUBT, and both ways to be asked again soon, sec 2174: its last
 * answer was slower than the last of the way beside it by sec 1934's margin, and what is held of
 * the two does not say so yet. A measure moves an eighth a sample and a floor is the least of
 * FZN_REACH_FLOOR_N answers, and an idle round asks a host one thing where it asked a dozen: a
 * way that slowed was left after as many minutes, and one that had been slow once, asked once a
 * minute, was taken again after as many. Asked soon (`fzn_reach_doubt_due`) it is settled in a
 * few seconds, by answers that go on so, or by the first that does not; and ways that answer as
 * they did are asked nothing. */
int fzn_reach_in_doubt(const fzn_reach_times_t *in_use, const fzn_reach_times_t *other);

/* WHETHER A WAY NOTHING IS SENT ON IS TO BE ASKED NOW, sec 2107: a way beside the one in use
 * (`fzn_reach_beside`) carries nothing, so it is never measured, and only ways measured are
 * compared (sec 1934) -- a cable come up beside a VPN through another country was never taken.
 * So it is asked something small now and then, its answer measured as any other. `answered`
 * is how many answers its leg has had, `lost_in_row` its asks unanswered since the last,
 * `probed_at_ms` when it was last asked so, 0 for never, all monotonic.
 *
 *     settling   every FZN_REACH_PROBE_SOON_MS until FZN_REACH_PROBE_SETTLE answers: a leg's
 *                measure begins at a pessimistic prior and moves an eighth a sample (sec
 *                202), so a few answers leave it near the prior, slower than any way in use
 *     settled    every FZN_REACH_PROBE_EVERY_MS, which keeps the measure within the half hour
 *                a comparison takes (sec 1934) and follows a way that changes
 *     silent     every FZN_REACH_PROBE_EVERY_MS from FZN_REACH_PROBE_LOST in a row unanswered:
 *                a way whose hellos come through and whose asks do not is not asked often */
#define FZN_REACH_PROBE_SETTLE 32u
#define FZN_REACH_PROBE_SOON_MS 2000u
#define FZN_REACH_PROBE_EVERY_MS 60000u
#define FZN_REACH_PROBE_LOST 3u
int fzn_reach_probe_due(uint64_t answered, uint32_t lost_in_row, uint64_t probed_at_ms, uint64_t now_ms);

/* AND WHETHER ONE OF TWO WAYS IN DOUBT IS, sec 2174, asked `asked` times since the doubt began:
 * every FZN_REACH_DOUBT_MS, about as close together as a round's asks were, for as many as a
 * measure takes to settle; then once a minute, since two ways at the very margin, or one losing
 * some, are in doubt for good; and so from FZN_REACH_PROBE_LOST in a row unanswered. */
#define FZN_REACH_DOUBT_MS 500u
int fzn_reach_doubt_due(uint32_t asked, uint32_t lost_in_row, uint64_t probed_at_ms, uint64_t now_ms);

/* EVERY WAY STILL HELD for `host` at `now`, each remote once, into `out`, at
 * most `cap` of them: how many were written. A hello said at each, sec 1907,
 * finds a host back where it was before its newest way, which is gone. */
size_t fzn_reach_ways(const fzn_reach_t *r, const uint8_t host[FZN_PUBKEY_LEN], uint64_t now,
                      fzn_udp_addr_t *out, size_t cap);

/* EVERY WAY `host` WAS HEARD AT within FZN_REACH_LIVE_S of `now`, by its hellos, each remote
 * once, into `out`, at most `cap`: how many were written, sec 2014. A ring is said at each: a
 * host whose mapping changed is heard at its new way at its next hello, and a ring said only
 * where the session last heard it goes to the port that is gone until something else moves it. */
size_t fzn_reach_live(const fzn_reach_t *r, const uint8_t host[FZN_PUBKEY_LEN], uint64_t now,
                      fzn_udp_addr_t *out, size_t cap);

/* WHETHER WHAT CAME FROM `from` IS TO GO ON, sec 1918, to a host asked at `at`, both address
 * text: whether whoever gave it here may not reach that host itself. `told` is whether `at` is
 * where that host says it is.
 *
 *     not where it says    behind a router, which lets in only whom it said hello to: 1
 *     where it says        1 only for an address of a home's own network, when what came did
 *                          not come from one -- a phone outside, and a laptop beside this host
 *
 * So in a home, or among servers, where each reaches each, nobody passes anything on. */
int fzn_reach_onward(const char *from, const char *at, int told);

#endif /* FZN_NODE_REACH_H */
