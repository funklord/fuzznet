/*
 * PEERS WHOSE CLOCKS DISAGREE WITH THIS NODE'S, sec 717: one row a peer,
 * from the frames of its own (they opened under its session) refused for
 * their expiry (`node/serve.h`'s `on_stale`). For a client to show, where
 * the log line of sec 714 was only for a person reading a log: the
 * requirement fuzzypickles stated, inbox 20261023T2309Z.
 *
 *     list clock [FROM]   ->   ok TOTAL FROM KEY,DIR,SECONDS,AT ...
 *
 * KEY the peer's, in full; DIR `behind` when its frames arrive already
 * expired (its clock behind this one's, or this one ahead) and `ahead` when
 * they arrive past this node's horizon; SECONDS how far outside the window
 * the frame landed, as last measured -- for `behind`, how long it had
 * already expired when it came, which is the clocks' disagreement less the
 * request's life; for `ahead`, how far past the horizon, the disagreement
 * less the skew the horizon allows. A lower bound on the disagreement, not
 * the disagreement: the life is the sender's choice, which this node does
 * not know. AT when last seen, in seconds since the epoch by this node's
 * clock. A row not seen for FZN_NODE_CLOCKS_KEEP_S is forgotten, so a
 * client drops its notice when the row is gone. Paged by FROM, as `list
 * contact` is. The node's own user's alone.
 *
 * THE TABLE IS THE CALLER'S, grown by it on ROOM, as the node's other
 * tables are (sec 704): a row a peer, so as many as the peers that have
 * drifted.
 *
 * WHAT THE PEER WHOSE CLOCK IS WRONG LEARNS: nothing from here. Its frames
 * are dropped unanswered by design -- a reply is an oracle to anyone
 * holding a session -- so the notice is this side's to show.
 */
#ifndef FZN_NODE_CLOCKS_H
#define FZN_NODE_CLOCKS_H

#include <stddef.h>
#include <stdint.h>

#include "../chain/authz.h"
#include "../local/vocabulary.h"
#include "../chain/chain.h"
#include "../persist/persist.h"
#include "../session/session.h"

/* Ten minutes: two request lifetimes. A peer still drifting refreshes its
 * row with every request it sends; one quiet this long is taken to have
 * agreed again, or gone. */
#define FZN_NODE_CLOCKS_KEEP_S 600u

typedef struct fzn_node_clock {
	uint8_t peer[FZN_PUBKEY_LEN];
	int ahead;        /* 1: its frames past the horizon; 0: already expired */
	uint64_t seconds; /* how far outside the window, a lower bound on the skew */
	uint64_t at;      /* when last seen, this node's clock, seconds */
} fzn_node_clock_t;

typedef struct fzn_node_clocks {
	fzn_node_clock_t *rows; /* the caller's */
	size_t used, cap;
} fzn_node_clocks_t;

typedef enum fzn_node_clocks_err {
	FZN_NODE_CLOCKS_OK = 0,      /* the row was there and is refreshed */
	FZN_NODE_CLOCKS_NEW = 1,     /* a row new, or its direction changed */
	FZN_NODE_CLOCKS_ROOM = -1,   /* no room for a new row: grow and note again */
	FZN_NODE_CLOCKS_MALFORMED = -2
} fzn_node_clocks_err_t;

/* Point `c` at `rows`, `cap` of them, empty. */
void fzn_node_clocks_init(fzn_node_clocks_t *c, fzn_node_clock_t *rows, size_t cap);

/* Move `c` onto `rows`, `cap` of them, keeping what it holds. 0 when `cap`
 * is smaller than what is held. */
int fzn_node_clocks_use(fzn_node_clocks_t *c, fzn_node_clock_t *rows, size_t cap);

/* Note `peer`'s frame refused for its clock: `ahead`, by `seconds`, at
 * `now`. Rows not seen since `now - FZN_NODE_CLOCKS_KEEP_S` are forgotten
 * first. */
fzn_node_clocks_err_t fzn_node_clocks_note(fzn_node_clocks_t *c,
                                           const uint8_t peer[FZN_PUBKEY_LEN], int ahead,
                                           uint64_t seconds, uint64_t now);

/* THE ROWS NOW, sec 1184: those past their keeping forgotten at `now`,
 * then how many remain, `c->rows[0]` on. */
size_t fzn_node_clocks_current(fzn_node_clocks_t *c, uint64_t now);

/* The answer to `request` if it is `list clock`, into `reply` (`cap`
 * bytes), its length; 0 for any other request. Rows past their keeping are
 * forgotten first, at `now`. */
size_t fzn_node_clocks_local(fzn_node_clocks_t *c, fzn_origin_t origin,
                             const fzn_request_t *request, uint64_t now, char *reply,
                             size_t cap);

/* ---- the time probe and offsets per peer, sec 719 stage 1 -------------- */

/* THE PROBE, version 2 (`node/types.h`):
 *     ask     2 | FZN_SUBCMD_TIME_ASK | nonce[16]
 *     answer  2 | FZN_SUBCMD_TIME_REPLY     | nonce[16] | time_ms (u64, big-endian)
 * A node answers an ask whatever its frame's expiry (`node/remote.c`), so
 * that two clocks already too far apart for any other request can still
 * be measured; answering changes nothing, so a replayed ask gains nothing
 * but the answer. The nonce, echoed, ties an answer to its ask. */
#define FZN_NODE_TIME_NONCE_LEN 16u
#define FZN_NODE_TIME_ASK_LEN (2u + FZN_NODE_TIME_NONCE_LEN)
#define FZN_NODE_TIME_ANSWER_LEN (2u + FZN_NODE_TIME_NONCE_LEN + 8u)
/* The farthest apart two clocks may be and still be measured: about 73
 * million years, far past any clock in use and a quarter of the signed
 * range, so that offsets add without overflowing. */
#define FZN_NODE_TIME_SPAN_MS ((uint64_t)INT64_MAX / 4u)

/* Whether `payload` is a time ask. */
int fzn_node_time_is_ask(const uint8_t *payload, size_t len);

/* The ask for `nonce` into `out`, its length; 0 when it does not fit. */
size_t fzn_node_time_ask(const uint8_t nonce[FZN_NODE_TIME_NONCE_LEN], uint8_t *out, size_t cap);

/* The answer to `ask` at `now_ms` into `out`, its length; 0 for an ask
 * that is not one or an answer that does not fit. */
size_t fzn_node_time_answer(const uint8_t *ask, size_t ask_len, uint64_t now_ms, uint8_t *out,
                            size_t cap);

/* AN ANSWER TAKEN: 1 when `answer` answers the ask for `nonce`, with the
 * peer's offset -- its clock less this one's, in milliseconds -- from an ask
 * sent at `sent_ms` and answered at `got_ms` by this node's clock, and the
 * round trip; 0 otherwise. The offset is the peer's time less the
 * midpoint of the two, good to half the round trip. */
int fzn_node_time_take(const uint8_t *answer, size_t len,
                       const uint8_t nonce[FZN_NODE_TIME_NONCE_LEN], uint64_t sent_ms,
                       uint64_t got_ms, int64_t *offset_ms, uint64_t *rtt_ms);

/* THE SAMPLES A PEER'S OFFSET IS FILTERED FROM, NTP's clock filter: of the
 * last few, the one with the least round trip, whose error is the least
 * bounded. Few by nature -- a window, not a store. */
#define FZN_NODE_OFFSET_SAMPLES 8u

typedef struct fzn_node_offset {
	uint8_t peer[FZN_PUBKEY_LEN];
	int64_t offset_ms[FZN_NODE_OFFSET_SAMPLES];
	uint64_t rtt_ms[FZN_NODE_OFFSET_SAMPLES];
	size_t n, next;     /* samples held, and where the next goes */
	uint64_t at;        /* when last sampled, this node's clock, seconds */
	int estate;         /* 1: a device of this node's own estate, counted in its time */
	int missed;         /* 1: asked among other things since, and not answered */
} fzn_node_offset_t;

typedef struct fzn_node_offsets {
	fzn_node_offset_t *rows; /* the caller's */
	size_t used, cap;
} fzn_node_offsets_t;

void fzn_node_offsets_init(fzn_node_offsets_t *o, fzn_node_offset_t *rows, size_t cap);

/* Move `o` onto `rows`, keeping what it holds; 0 when `cap` is too small. */
int fzn_node_offsets_use(fzn_node_offsets_t *o, fzn_node_offset_t *rows, size_t cap);

/* A SAMPLE of `peer`'s offset at `now` (seconds); `estate` 1 for a device of
 * this node's own estate, whose clock estate time is made of, 0 for any
 * other peer -- a contact's never moves it (sec 719). Rows not sampled
 * since `now - FZN_NODE_CLOCKS_KEEP_S` are forgotten first. OK, NEW for a
 * peer not held before, ROOM to grow and note again. A sample a minute or more
 * from those before it is of a clock that was put right, or wrong, and they are
 * let go (sec 2247): the filter would go by the best of them for as long as it
 * is held, eight samples on. */
fzn_node_clocks_err_t fzn_node_offsets_note(fzn_node_offsets_t *o,
                                            const uint8_t peer[FZN_PUBKEY_LEN], int estate,
                                            int64_t offset_ms, uint64_t rtt_ms, uint64_t now);

/* THIS NODE'S CLOCK WAS MOVED by `step_ms`, sec 2186: every peer's offset is that much less
 * than it was, so the estate's time goes on as before it, and is measured again as ever. */
void fzn_node_offsets_stepped(fzn_node_offsets_t *o, int64_t step_ms);

/* `peer`'s filtered offset and its round trip: 1 when it has one, 0 when
 * this node holds no sample of it. */
int fzn_node_offsets_of(const fzn_node_offsets_t *o, const uint8_t peer[FZN_PUBKEY_LEN],
                        int64_t *offset_ms, uint64_t *rtt_ms);

/* When `peer` was last sampled, 0 for never. */
uint64_t fzn_node_offsets_at(const fzn_node_offsets_t *o, const uint8_t peer[FZN_PUBKEY_LEN]);

/* ITS CLOCK WAS ASKED WITH OTHER THINGS AND NOTHING CAME, sec 2247: what goes with others is
 * refused where the clocks have moved apart, and a time ask alone is answered then too. */
void fzn_node_offsets_missed(fzn_node_offsets_t *o, const uint8_t peer[FZN_PUBKEY_LEN]);

/* Whether it may be asked with others: sampled, and no such ask unanswered since. */
int fzn_node_offsets_with_others(const fzn_node_offsets_t *o, const uint8_t peer[FZN_PUBKEY_LEN]);

/* `list offset [FROM]` -> `ok TOTAL FROM KEY,OFFSET_MS,RTT_MS,AT ...`: every
 * peer sampled, its filtered offset (its clock less this one's, signed),
 * that sample's round trip, and when last sampled. 0 for another request. */
size_t fzn_node_offsets_local(fzn_node_offsets_t *o, fzn_origin_t origin,
                              const fzn_request_t *request, uint64_t now, char *reply,
                              size_t cap);

/* ---- estate time, sec 719 stage 2 --------------------------------------- */

/* THE HOLDER'S THRESHOLD, 2026-10-24: a node's clock is wrong when it is
 * more than a minute from its estate's, measured against at least two
 * other devices -- one other alone cannot say which of the two is wrong. A
 * minute is where hellos begin to fail (sec 719's survey). */
#define FZN_NODE_CLOCK_WRONG_MS 60000
#define FZN_NODE_CLOCK_DEVICES_MIN 2u

typedef enum fzn_node_clock_state {
	FZN_NODE_CLOCK_UNSURE = 0, /* fewer than FZN_NODE_CLOCK_DEVICES_MIN others measured */
	FZN_NODE_CLOCK_RIGHT = 1,  /* within the threshold of its estate's time */
	FZN_NODE_CLOCK_WRONG = 2   /* past it: this node's own clock is the one off */
} fzn_node_clock_state_t;

/* THIS NODE'S OFFSET TO ITS ESTATE at `now`: the median of its own clock,
 * counted as one at zero, and each estate device's offset sampled within
 * FZN_NODE_CLOCKS_KEEP_S. `*offset_ms` the estate's time less this node's;
 * `*devices` the other devices it rests on. A contact counts for nothing. */
fzn_node_clock_state_t fzn_node_clock_estate(const fzn_node_offsets_t *o, uint64_t now,
                                             int64_t *offset_ms, size_t *devices);

/*
 * WHETHER THE TIME MAY BE GONE BY, for what is done once at a time and cannot be undone, as a
 * line written for later is sent (sec 2186).
 *
 * A clock that is a day ahead makes every such time come at once. By how much it is ahead is
 * kept from the last to say so -- the estate's time where that is measured, else another
 * device or a contact -- until one says otherwise, however long they are gone: a day's
 * difference does not mend itself. A clock that somebody moves, seen as a wall clock that
 * ran more or less than the one that counts while a machine sleeps by
 * FZN_NODE_CLOCK_WRONG_MS or more, is that much further ahead, or less, of what it was
 * before. What waits for a time waits for the slower of the two, so it is never early while
 * either is right.
 */
typedef struct fzn_node_clock_watch {
	uint64_t wall, boot; /* as last looked at, ms; boot 0 before the first */
	int64_t ahead_ms;    /* of what was last said to be right, or was before it was moved */
} fzn_node_clock_watch_t;

/* LOOKED AT, by the wall clock and the boot clock, ms: how far it was moved since the last
 * look, 0 for not. */
int64_t fzn_node_clock_look(fzn_node_clock_watch_t *w, uint64_t wall_ms, uint64_t boot_ms);

/* SOMEBODY'S WORD ON IT: `offset_ms` their time less this clock's. */
void fzn_node_clock_said(fzn_node_clock_watch_t *w, int64_t offset_ms);

/* HOW MUCH LONGER TO WAIT than this clock says, ms, 0 while nobody doubts it. */
uint64_t fzn_node_clock_doubt(const fzn_node_clock_watch_t *w);

/* THE DOUBT KEPT over a restart, in the slot of what is known of lines' senders
 * (FZN_PERSIST_LINE_FROM) under a hash of its own; none is no row. 1, or 0 where the store or
 * the hash failed. */
int fzn_node_clock_keep(const fzn_node_clock_watch_t *w, const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash);
int fzn_node_clock_kept(fzn_node_clock_watch_t *w, const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash);

/*
 * WHETHER THIS HOST IS JUST BACK, sec 2214: started, or awake again, and no round answered
 * since. What it holds is as old as its sleep, so what it does by its own record alone -- a
 * change put back, itself switched off, a line sent -- it leaves until it has heard another,
 * or has been back for a time without one.
 */
typedef struct fzn_node_back {
	uint64_t up, mono; /* as last looked at, ms, the clock that runs through a sleep and the one that does not */
	uint64_t since;    /* back since, by `up`'s clock; 0 before the first look */
	uint64_t away_ms;  /* for how long it was away, 0 for a start */
	unsigned times;    /* how often it came back, its start among them */
	int heard;         /* a round asked since then was answered */
} fzn_node_back_t;

/* AWAY FOR THIS LONG IT HEARD NOTHING, ms: asleep, by the one clock past the other; stopped, as
 * a phone's app is in the background, between two looks; and in the middle of a round, whose
 * steps may take a while of themselves. */
#define FZN_NODE_BACK_SLEPT_MS 5000u
#define FZN_NODE_BACK_STOPPED_MS 10000u
#define FZN_NODE_BACK_IN_ROUND_MS 30000u

/* LOOKED AT each pass of the loop, `between` two rounds or in one: 1 where it started or is back
 * since the last look. */
int fzn_node_back_look(fzn_node_back_t *b, uint64_t boot_ms, uint64_t mono_ms, int between);

/* A ROUND ANSWERED, one asked when `times` was so: an answer asked for before a sleep says
 * nothing of what was missed in it. */
void fzn_node_back_answered(fzn_node_back_t *b, unsigned times);

/* 1 WHILE IT IS TO WAIT: nothing heard since it is back, for `wait_ms` at the most. */
int fzn_node_back_unheard(const fzn_node_back_t *b, uint64_t boot_ms, uint64_t wait_ms);

/*
 * HOW LONG THIS HOST HAS HEARD THE OTHERS without a break, sec 2214, for what cannot be gone back
 * on: from a round that was answered and brought nothing more to learn, over every one answered
 * since. A coming back, or FZN_NODE_HEARING_GAP_MS with none answered, is a break: a host awake
 * with its network down hears no more than one asleep.
 */
typedef struct fzn_node_hearing {
	uint64_t since, last; /* `fzn_node_back_t`'s clock that runs through a sleep; 0 for none */
	unsigned times;       /* the coming back it is of */
} fzn_node_hearing_t;

#define FZN_NODE_HEARING_GAP_MS 600000u

/* A ROUND ANSWERED, asked when the host had come back `times` times; `lacked` what it brought. */
void fzn_node_hearing_answered(fzn_node_hearing_t *h, uint64_t boot_ms, unsigned times, size_t lacked);
/* 1 WHERE IT HAS HEARD THEM for `ms` and does still, `times` its comings back now. */
int fzn_node_hearing_for(const fzn_node_hearing_t *h, uint64_t boot_ms, unsigned times, uint64_t ms);

/* HOW FAR THIS NODE'S CLOCK IS AHEAD of the slowest of its estate's devices asked within
 * FZN_NODE_CLOCKS_KEEP_S, ms, 0 for less than FZN_NODE_CLOCK_WRONG_MS. `*asked` how many. */
uint64_t fzn_node_clock_ahead(const fzn_node_offsets_t *o, uint64_t now, size_t *asked);

/* The state's word: `unsure`, `right` or `wrong`; `unknown` for a value
 * that is none of them. */
const char *fzn_node_clock_state_str(fzn_node_clock_state_t state);

/* `get clock` -> `ok OFFSET_MS DEVICES STATE`: this node's offset to its
 * estate (the estate's time less this node's, signed), the other devices it
 * rests on, and whether this node's own clock is `right`, `wrong` or
 * `unsure`. 0 for another request. */
size_t fzn_node_clock_local(const fzn_node_offsets_t *o, fzn_origin_t origin,
                            const fzn_request_t *request, uint64_t now, char *reply, size_t cap);

#endif /* FZN_NODE_CLOCKS_H */
