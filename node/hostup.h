/*
 * A HOST HELD ON BY WHAT NEEDS IT, project.md sec 1815: the holder's,
 * 2026-12-13. A backup machine is kept off most of the time; a backup run,
 * its maintenance, or a person at a phone holds it as needed, every member of
 * the estate that sees it silent while a hold stands wakes it, and when no
 * hold has stood for its idle time it switches itself off.
 *
 * A HOLD IS A MEMBER OF THE RESERVED LIST `hostup` (sec 854), keyed
 * `TARGET.HOLDER.DIGEST` -- the first eight bytes of each host's key and of the
 * SHA-256 of the holder's word for why, in hex -- valued `FROM FOR EVERY TAG`,
 * the times in ms. So it is
 * carried to every host of the estate as records are, resolves newest first
 * and the same on each, and a target that was off reads every hold written
 * meanwhile at its first round. Nothing here is a second store.
 *
 * A HOLD ENDS BY ITSELF: it stands from FROM for FOR, and with EVERY again
 * each EVERY after -- a nightly backup is one hold written once. A holder
 * that dies leaves nothing holding past its window, so nothing has to notice
 * it died; one still working writes its hold again before the window ends.
 *
 * WHO WAKES AND WHO SWITCHES OFF is the daemon's (`fzn_node_wake_due`,
 * `fzn_node_idle_due` decide; node/wake.h sends). Switching off is only ever
 * the target's own act, by a command its own command line gave
 * (`--switch-off=`), never by a setting another host could write.
 */
#ifndef FZN_NODE_HOSTUP_H
#define FZN_NODE_HOSTUP_H

#include <stddef.h>
#include <stdint.h>

#include "records.h"

#define FZN_NODE_HOSTUP_LIST "hostup"
/* THE PLAIN SWITCH (sec 1827; the holder: "switching on a machine only to
 * find fuzznet keeps switching it off could be very annoying"). ON is no
 * hold: a machine switched on -- by a person, outside fuzznet, or by `on` --
 * stays on, its idle time not switching it off, until it is turned off;
 * then hostup's holds and idle time rule it again. Each is a request in its
 * list, keyed `TARGET.HOLDER`, valued when it was made in ms:
 *   `hoston`  wake it if it is off, once -- served when it is heard after, or
 *             says so itself in `hostserved` (sec 2213);
 *             and keep it on, if made since it last stopped
 *   `hostoff` it is on no more: off now if nothing holds it, else when the
 *             holds and idle time say -- never a hold of its own, and never
 *             stopping a person's own shutdown
 * A machine that starts with no hold standing and no `on` since it last
 * stopped was switched on outside fuzznet, and is on in this sense too. */
#define FZN_NODE_HOSTUP_ON_LIST "hoston"
#define FZN_NODE_HOSTUP_OFF_LIST "hostoff"
/* WOKEN BY THE ESTATE: a host that sends a wake files it here, `TARGET.HOLDER`
 * valued when; never taken back with the hold that asked it, so a machine
 * whose hold was let go before it could read it still knows it was woken,
 * not switched on by a person (raidcfgd, inbox 20261214T0404Z). */
#define FZN_NODE_HOSTUP_WOKE_LIST "hostwoke"
/* TURNED ON, AND WAS: the target's own word, valued with when the `on` it
 * served was made, so that a host which was away meanwhile does not wake it again. */
#define FZN_NODE_HOSTUP_SERVED_LIST "hostserved"
/* AN `on` IS WAITED ON this long and no longer, sec 2213. */
#define FZN_NODE_HOSTUP_ON_WAKES_MS 3600000u
/* A HOST IN A HOLD'S KEY: the first bytes of its key, as sixteen hex digits. */
#define FZN_NODE_HOSTUP_ID_LEN 8u
/* A TAG, a-z 0-9 `_` `-`: what the hold is for -- backup, maintenance. */
/* NO CAP OF ITS OWN (the holder: no arbitrary limits, 2026-12-13): the hold is
 * keyed by the tag's digest, its key one length whatever the tag, and the tag
 * rides the value beside the times, within the record's 256 bytes -- the one
 * real limit, checked at the write. This bounds the buffer alone. */
#define FZN_NODE_HOSTUP_TAG_MAX FZN_SETTING_VALUE_MAX

typedef struct fzn_node_hostup {
	const fzn_node_records_t *records;
	const uint8_t *self; /* this host's key, FZN_PUBKEY_LEN bytes */
	/* A TARGET A PERSON NAMED -- a host's name, as `host/name` says it -- to
	 * its key: 1 found. `self` and hex digits are read here; NULL reads only
	 * those. */
	int (*named)(void *ctx, const uint8_t *w, size_t n, uint8_t key[FZN_PUBKEY_LEN]);
	void *named_ctx;
	/* TOLD OF A HOLD WRITTEN HERE, for a round to carry it. May be NULL. */
	void (*changed)(void);
	/* HOW LONG SINCE THE TARGET'S MACHINE WAS HEARD, in seconds: 1, or 0 for
	 * never or not known. May be NULL: `get hostup` then says `-`. */
	int (*heard)(void *ctx, const uint8_t id[FZN_NODE_HOSTUP_ID_LEN], uint64_t *ago_s);
	void *heard_ctx;
	/* WHAT THE ESTATE'S TIME IS AHEAD of `records->now_ms`, ms, less than 0 for behind, sec 2251: a hold
	 * is filed by the estate's time and told by this host's. NULL: by this host's as it is. */
	int64_t (*ahead_ms)(void);
	/* WHETHER `host` IS OUT OF THE ESTATE, sec 2289: what it held stands no more. A hold of every
	 * night is written once, so a laptop lost kept the machine it named up each of them. NULL: none is. */
	int (*out)(const uint8_t host[FZN_PUBKEY_LEN]);
} fzn_node_hostup_t;

typedef struct fzn_node_hostup_hold {
	uint8_t target[FZN_NODE_HOSTUP_ID_LEN];
	uint8_t holder[FZN_NODE_HOSTUP_ID_LEN];
	char tag[FZN_NODE_HOSTUP_TAG_MAX + 1u];
	size_t tag_len;
	uint64_t from_ms, for_ms, every_ms; /* every 0: once */
	uint64_t at;                        /* when it was written, ms */
	uint8_t by[FZN_PUBKEY_LEN];         /* the host that wrote it */
} fzn_node_hostup_hold_t;

typedef enum fzn_node_hostup_err {
	FZN_NODE_HOSTUP_OK = 0,
	FZN_NODE_HOSTUP_MALFORMED = -1, /* a target, tag or time out of shape */
	FZN_NODE_HOSTUP_ABSENT = -2,    /* no such hold, or no such host */
	FZN_NODE_HOSTUP_BACKEND = -3    /* not read, or not kept */
} fzn_node_hostup_err_t;

/* WHETHER `h` HOLDS at `now`: 1, `*until` the end of the window it is in; 0,
 * `*next` the start of its next window, UINT64_MAX for none. Either may be
 * NULL. */
int fzn_node_hostup_hold_stands(const fzn_node_hostup_hold_t *h, uint64_t now, uint64_t *until, uint64_t *next);

/* HOLD `target` for this host, as `tag`: from `from_ms` (0 for now) for
 * `for_ms`, again every `every_ms` (0 for once). Written again, the same key
 * takes the new window -- how a holder still working keeps it. */
fzn_node_hostup_err_t fzn_node_hostup_add(const fzn_node_hostup_t *n,
                                      const uint8_t target[FZN_NODE_HOSTUP_ID_LEN], const uint8_t *tag,
                                      size_t tag_len, uint64_t from_ms, uint64_t for_ms,
                                      uint64_t every_ms);

/* LET IT GO: `holder` the first bytes of the holding host's key, NULL for
 * this host's own. Any host may let any hold go -- an estate is one user's --
 * as a person clears a hold left by a laptop that went away. */
fzn_node_hostup_err_t fzn_node_hostup_remove(const fzn_node_hostup_t *n,
                                         const uint8_t target[FZN_NODE_HOSTUP_ID_LEN],
                                         const uint8_t holder[FZN_NODE_HOSTUP_ID_LEN],
                                         const uint8_t *tag, size_t tag_len);

/* EVERY HOLD WRITTEN AND NOT LET GO, standing now or not, to `each` in order of
 * key; none of a host that is `out`. 1, or 0 when the records could not be read. */
int fzn_node_hostup_each(const fzn_node_hostup_t *n, void (*each)(void *ctx, const fzn_node_hostup_hold_t *h),
                        void *ctx);

/* LET GO WHAT A HOST THAT IS `out` HELD, for good, each told to `gone`: how many. For a host that
 * may say so for the estate; to every other they count for nothing as it is. */
size_t fzn_node_hostup_let_go_out(const fzn_node_hostup_t *n, void (*gone)(void *ctx, const fzn_node_hostup_hold_t *h), void *ctx);

/* WHERE A TARGET STANDS at `now`: how many hold it, until when the last of
 * them, and when the next not yet holding starts (UINT64_MAX for none). */
typedef struct fzn_node_hostup_state {
	size_t holding;
	uint64_t until;
	uint64_t next;
} fzn_node_hostup_state_t;

int fzn_node_hostup_of(const fzn_node_hostup_t *n, const uint8_t target[FZN_NODE_HOSTUP_ID_LEN], uint64_t now,
                      fzn_node_hostup_state_t *out);

/* THE PLAIN SWITCH: a request to turn `target` on or off, made now; and
 * when the newest of either kind for it was made, ms, 0 for none. */
fzn_node_hostup_err_t fzn_node_hostup_on(const fzn_node_hostup_t *n, const uint8_t target[FZN_NODE_HOSTUP_ID_LEN]);
fzn_node_hostup_err_t fzn_node_hostup_off(const fzn_node_hostup_t *n, const uint8_t target[FZN_NODE_HOSTUP_ID_LEN]);
uint64_t fzn_node_hostup_switched(const fzn_node_hostup_t *n, const uint8_t target[FZN_NODE_HOSTUP_ID_LEN], int on);
/* A WAKE SENT to `target`, filed now; and the newest filed for it, ms, 0 none. */
fzn_node_hostup_err_t fzn_node_hostup_woke(const fzn_node_hostup_t *n, const uint8_t target[FZN_NODE_HOSTUP_ID_LEN]);
uint64_t fzn_node_hostup_woken(const fzn_node_hostup_t *n, const uint8_t target[FZN_NODE_HOSTUP_ID_LEN]);

/* THE NEWEST `on` FOR THIS HOST said to be served, by this host: once an `on`. 1 where that is
 * filed now, 0 where there is nothing to say or it could not be; and whether the newest for `target`
 * still wants a wake at `now`: made after any `off`, not served, not past its hour. */
int fzn_node_hostup_serve(const fzn_node_hostup_t *n);
int fzn_node_hostup_on_wanted(const fzn_node_hostup_t *n, const uint8_t target[FZN_NODE_HOSTUP_ID_LEN], uint64_t now,
                              uint64_t wakes_ms);

/* A TARGET IS SILENT when not heard from for this long: past a few rounds, so
 * a host up and answering is not woken for one round's delay. */
#define FZN_NODE_WAKE_SILENT_MS 180000u
/* A WAKE IS SENT AGAIN this often while it stays silent and held: a packet may
 * be lost, and a machine takes minutes to boot. */
#define FZN_NODE_WAKE_EVERY_MS 60000u

/* ONE HOST WAKES A TARGET at a time (sec 2213), and the next where it is still silent this long
 * after: more than a machine takes to start and answer. */
#define FZN_NODE_WAKE_TURN_MS 300000u

/* 1 WHEN A WAKE IS DUE for a held target last heard from at `heard_ms` (0
 * never), one last sent at `sent_ms` (0 never), silent once not heard for
 * `silent_ms` (FZN_NODE_WAKE_SILENT_MS but in a test). */
int fzn_node_wake_due(uint64_t now, uint64_t heard_ms, uint64_t sent_ms, uint64_t silent_ms);

/* THIS HOST'S IDLE CLOCK, zeroed at start. */
typedef struct fzn_node_idle {
	uint64_t started;   /* when this host started, ms */
	uint64_t caught_up; /* when a pull was first answered since that or `woke`, ms; 0 not yet */
	uint64_t since;     /* when a hold last stood on it, ms; 0 none since start */
	uint64_t asked;     /* when it last asked to be switched off, ms; 0 never */
	uint64_t woke;      /* when it last woke from a sleep, ms; 0 not since it started */
} fzn_node_idle_t;

/* AWAKE AGAIN at `now`, sec 2214: holds and switches written while it slept have not reached
 * it, as at a start, so it is to hear another host before it switches itself off. */
void fzn_node_idle_woke(fzn_node_idle_t *s, uint64_t now);

/* 1 WHEN THIS HOST SHOULD SWITCH ITSELF OFF NOW, its holds `st` at `now`, and
 * `idle_ms` its idle time (0: never). Not before it has heard another host
 * since it started or woke -- holds written while it was off reach it in a round --
 * nor while one is about to start, nor twice in one idle time. */
int fzn_node_idle_due(fzn_node_idle_t *s, const fzn_node_hostup_state_t *st, uint64_t now,
                      uint64_t idle_ms);

/* WHETHER IT MAY SWITCH OFF WAS NOT TO BE LEARNED at `now`: due again `again_ms` later rather
 * than an idle time later, as one that was told no is (sec 2269). */
void fzn_node_idle_unsaid(fzn_node_idle_t *s, uint64_t now, uint64_t idle_ms, uint64_t again_ms);

/* The verbs, as a local handler, `ctx` a `fzn_node_hostup_t`; 0 for a request
 * that is not one. TARGET is `self`, a host's name, or sixteen hex digits or
 * more of its key; times in seconds, AT in seconds since 1970.
 *
 *     add hostup TARGET TAG SECONDS [at=AT] [every=SECONDS]
 *     remove hostup TARGET TAG [HOLDER]
 *     get hostup TARGET       ok held UNTIL COUNT HEARD, or ok idle NEXT HEARD --
 *                           NEXT `-` for none, HEARD seconds since its machine
 *                           was heard, `-` for never
 *     list hostup [FROM]      ok FROM SHOWN MORE, then
 *                           TARGET,HOLDER,TAG,FROM,FOR,EVERY,UNTIL (UNTIL 0: not holding)
 */
size_t fzn_node_hostup_local(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
                            char *reply, size_t reply_cap);

#endif /* FZN_NODE_HOSTUP_H */
