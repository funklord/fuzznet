/*
 * A DEVICE OF ONE'S OWN MADE TO RING, so that it is found: project.md sec 2183.
 *
 * TWO HALVES, both plain state with the clock given, so a test steps them. At
 * the device, `fzn_rings_here_t`: who asks it to ring and until when, and what a
 * program there made of it. At the one who asks, `fzn_rings_out_t`: each program
 * of the device asked, asked again while it says nothing, and what is true of
 * the whole.
 *
 * THE WORDS BETWEEN THEM are the procedure `ring` (sec 853), called at each
 * program of the device: `ring ID SECONDS` or `stop ID`, answered `STATE LEFT`.
 * A device from before this has no such procedure, and says so itself.
 *
 * ASKED OVER AND OVER, never told: the one who asks learns by asking that it
 * rings, that somebody ended it there, or that its time is out. So the device
 * keeps nobody's address, and an ID it knows is never a new ring, though asked
 * twice, late, or after it ended.
 *
 * IT RINGS ONLY WHERE A PROGRAM SAYS THAT IT SOUNDS. The daemon tells the
 * programs there (`event ring`), and one that shows it takes it up, again every
 * few seconds while it does. With none by FZN_RING_TAKE_MS, nothing there can
 * sound -- a server with nobody at it -- and that is what is answered.
 *
 * ENDED BY HAND TWICE RUNNING, IT RINGS FOR THAT ONE NO MORE FOR A WHILE, sec 2194: ended
 * once, it was found. One that asks again at once and is ended again is refused ten
 * minutes, an hour where it does so once more, then a day each time. And one that its
 * person bars, until they let it again, or one in charge of the estate has it let. An asker is answered `ended`
 * with the seconds left, or `denied`, both words of sec 2183 a device from before
 * this one reads.
 */
#ifndef FZN_NODE_RING_H
#define FZN_NODE_RING_H

#include <stddef.h>
#include <stdint.h>

#define FZN_RING_KEY_LEN 32u
#define FZN_RING_ID_HEX 16u
/* HOW LONG IT RINGS, and how long one that is not reached is asked again. */
#define FZN_RING_FOR_S 120u
#define FZN_RING_TRY_S 300u
/* A PROGRAM THERE TAKES IT UP within the first, and says so again within the
 * second, or is taken to have gone. */
#define FZN_RING_TAKE_MS 8000u
#define FZN_RING_TAKEN_MS 15000u
/* HOW LONG THE ONE WHO ASKED can still read how it ended. */
#define FZN_RING_KEPT_S 600u
/* AT ONCE: a ring begun this soon after the same one's last was ended by hand, or after
 * it was let again. Later it is somebody looking for a phone they have mislaid anew. */
#define FZN_RING_SOON_S 120u
/* HOW LONG ONE THAT DOES SO IS REFUSED when it is ended again, the first, the second and
 * each later time. */
#define FZN_RING_REFUSE_1_S 600u
#define FZN_RING_REFUSE_2_S 3600u
#define FZN_RING_REFUSE_3_S 86400u
#define FZN_RING_REFUSE_STEPS 3u
/* A RING LASTS TWO MINUTES, so one more for each `call/ring-refill` of a minute, as
 * a call has it, would be no limit: this many of them for each. */
#define FZN_RING_REFILLS 10u

typedef enum fzn_ring_state {
	FZN_RING_NONE = 0,
	FZN_RING_ASKING,     /* not reached yet, or no longer: asked again */
	FZN_RING_TOLD,       /* reached; no program there has taken it up yet */
	FZN_RING_SHOWN,      /* a program there shows it and cannot sound */
	FZN_RING_RINGS,      /* a program there sounds */
	FZN_RING_SILENT,     /* nothing there can sound */
	FZN_RING_ENDED,      /* ended by somebody at the device */
	FZN_RING_OVER,       /* it rang its time out */
	FZN_RING_STOPPED,    /* ended by the one who asked */
	FZN_RING_BUSY,       /* asked too often: refused (sec 1074's guard) */
	FZN_RING_DENIED,     /* that device lets this one make it ring no more */
	FZN_RING_OLDER,      /* a fuzznet from before this */
	FZN_RING_UNREACHED,  /* never reached, and given up */
	/* OF A DEVICE THIS ONE RINGS FOR NO MORE, in what is listed here; no answer. */
	FZN_RING_REFUSED,    /* for a time, having been ended by hand */
	FZN_RING_BARRED,     /* until it is let again */
	FZN_RING_STATES
} fzn_ring_state_t;

/* ITS WORD, as the verbs and the procedure say it; and the state of one, NONE
 * for no word of these. */
const char *fzn_ring_word(fzn_ring_state_t state);
fzn_ring_state_t fzn_ring_of(const char *word, size_t n);
/* WHETHER IT IS OVER: nothing more comes of it. */
int fzn_ring_final(fzn_ring_state_t state);

/* ---- at the device ---- */

typedef struct fzn_ring_here {
	uint8_t who[FZN_RING_KEY_LEN];
	char id[FZN_RING_ID_HEX + 1u];
	uint64_t since_ms, until_ms;
	int taken;              /* a program here took it up at some time */
	fzn_ring_state_t ended; /* NONE while it lives */
	int soon;               /* it was begun at once after its last was ended by hand */
	unsigned step;          /* times it was ended by hand having done that, one after another */
	uint64_t refused_ms;    /* and refused until, 0 never */
	uint64_t forget_ms;     /* until when another is at once, 0 never ended by hand */
	int barred;             /* until its person lets it again */
	uint64_t said_ms;       /* when that was said here, or let, by the wall's clock: 0 never */
	uint64_t let;           /* the last word of one in charge that it be let, 0 none */
	uint64_t doubt_s;       /* read back with a clock that was behind: until when it was stored for, 0 no doubt */
	int unsaved;            /* what is held against it is another than what is stored */
} fzn_ring_here_t;

typedef struct fzn_rings_here {
	fzn_ring_here_t *rows; /* one for each who ever asked */
	size_t n, cap;
	uint64_t taken_ms; /* when a program last said it has it, 0 never */
	int sounds;
} fzn_rings_here_t;

void fzn_rings_here_free(fzn_rings_here_t *r);
/* WHETHER `id` of `who` is known, living or over: not a new ring. */
int fzn_ring_here_known(const fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], const char *id);
/* RING for `who`, `for_s` seconds and FZN_RING_FOR_S at the most: 1 for a new
 * one, 0 for one known already, whose time is not made longer, -1 where there
 * is no memory. A new one ends the same asker's last. */
int fzn_ring_here_begin(fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], const char *id, unsigned for_s,
                        uint64_t now_ms);
/* ENDED BY THE ONE WHO ASKED: 1 where it lived. One not heard of yet will not ring. */
int fzn_ring_here_stop(fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], const char *id, uint64_t now_ms);
/* `who` HELD TO WHAT `other` DID, another program of its machine: its next ring is at once
 * where the other's would be. 0 where there is no memory. */
int fzn_ring_here_like(fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], const uint8_t other[FZN_RING_KEY_LEN]);
/* ENDED BY SOMEBODY HERE, whoever asks: how many lived. Each that had asked again at once
 * is refused a while. */
size_t fzn_ring_here_end(fzn_rings_here_t *r, uint64_t now_ms);
/* `who` MADE NO LONGER WELCOME while it rings, marked lost or taken out: 1 where it
 * lived. */
int fzn_ring_here_out(fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], uint64_t now_ms);
/* `who` RINGS THIS DEVICE NO MORE, what it rings now ended with it; or again, with
 * nothing held against it. 0 where there is no memory. */
int fzn_ring_here_bar(fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], uint64_t now_ms);
void fzn_ring_here_allow(fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN]);
/* `let`, THE WORD OF ONE IN CHARGE that `who` be let: 1 where it is not the last one taken,
 * which it is now, and whoever calls lets it. */
int fzn_ring_here_let(fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], uint64_t let);
/* WHEN what is held against `who` was said here, by the wall's clock, and by that, what
 * another program of this device holds against it: taken where it was said later, 1. */
void fzn_ring_here_said(fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], uint64_t wall_ms);
int fzn_ring_here_adopt(fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], unsigned step, int barred,
                        uint64_t until_s, uint64_t said_ms, uint64_t wall_s, uint64_t now_ms);
/* WHETHER `who` IS REFUSED: BARRED, REFUSED with `*left_s` of it left, or NONE. */
fzn_ring_state_t fzn_ring_here_refused(const fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], uint64_t now_ms,
                                       unsigned *left_s);
/* A REFUSAL AS IT WAS STORED, in seconds of the wall's clock, which a restart does
 * not begin anew: until `until_s`, it being `wall_s` now. One further off than its
 * step is long was stored by another clock than this one, which has not been set yet:
 * it holds for the shortest step, and is looked at again when the clock can be right
 * (`fzn_ring_here_clock`). 0 where there is no memory. */
int fzn_ring_here_restore(fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], unsigned step, int barred,
                          uint64_t until_s, uint64_t wall_s, uint64_t now_ms);
void fzn_ring_here_clock(fzn_rings_here_t *r, uint64_t wall_s, uint64_t now_ms);
/* WHAT TO STORE of `h`: 1 with `*until_s`, 0 where nothing is held against it. */
int fzn_ring_here_stored(const fzn_ring_here_t *h, uint64_t wall_s, uint64_t now_ms, uint64_t *until_s);
/* A PROGRAM HERE HAS IT, sounding or only shown: how many live. Said again
 * every few seconds. */
size_t fzn_ring_here_take(fzn_rings_here_t *r, int sounds, uint64_t now_ms);
/* HOW `id` of `who` STANDS, `*left_s` what it still has, or, ended by hand, how long
 * `who` is refused; NONE where unknown. */
fzn_ring_state_t fzn_ring_here_state(const fzn_rings_here_t *r, const uint8_t who[FZN_RING_KEY_LEN], const char *id,
                                     uint64_t now_ms, unsigned *left_s);
/* THOSE WHOSE TIME IS OUT, ended: how many just were. */
size_t fzn_ring_here_expire(fzn_rings_here_t *r, uint64_t now_ms);
size_t fzn_ring_here_live(const fzn_rings_here_t *r);

/* ---- at the one who asks ---- */

typedef struct fzn_ring_leg {
	uint8_t host[FZN_RING_KEY_LEN];
	fzn_ring_state_t state;
	uint64_t next_ms;  /* when it is asked next */
	uint64_t heard_ms; /* when it first said that it has the ring, 0 not yet */
	int waiting;       /* an ask of it is out */
	unsigned silences; /* asks in a row that nothing came of */
	unsigned stops;    /* times it is still to be told to stop */
	uint64_t again_ms; /* ended by hand there: refused until, 0 not said */
} fzn_ring_leg_t;

typedef struct fzn_ring_out {
	uint8_t key[FZN_RING_KEY_LEN]; /* as it was asked for */
	char id[FZN_RING_ID_HEX + 1u];
	uint32_t serial; /* never 0 and never given twice */
	uint64_t began_ms, ended_ms;
	uint64_t insist_ms; /* a refusal is asked again until then, 0 not */
	fzn_ring_state_t state; /* as last told */
	fzn_ring_leg_t *legs;
	size_t n;
} fzn_ring_out_t;

typedef struct fzn_rings_out {
	fzn_ring_out_t *rows;
	size_t n, cap;
	uint32_t serial;
} fzn_rings_out_t;

void fzn_rings_out_free(fzn_rings_out_t *r);
/* THE DEVICE `key` MADE TO RING, `n` programs of it asked. One that rings or
 * is asked for already is answered as it stands, so a request sent twice makes
 * one ring; one that ended is begun anew under `id`. NULL for no memory.
 * Borrowed until the next begin or expire. */
fzn_ring_out_t *fzn_ring_out_begin(fzn_rings_out_t *r, const uint8_t key[FZN_RING_KEY_LEN],
                                   const uint8_t (*hosts)[FZN_RING_KEY_LEN], size_t n, const char *id, uint64_t now_ms);
fzn_ring_out_t *fzn_ring_out_of(fzn_rings_out_t *r, const uint8_t key[FZN_RING_KEY_LEN]);
fzn_ring_out_t *fzn_ring_out_serial(fzn_rings_out_t *r, uint32_t serial);
/* THE DEVICE IS BEING TOLD TO LET THIS ONE, by one in charge: a refusal is asked again for
 * FZN_RING_INSIST_S, until it has heard. */
#define FZN_RING_INSIST_S 90u
void fzn_ring_out_insist(fzn_ring_out_t *o, uint64_t now_ms);
/* WHAT TO ASK of leg `i` now: 0 nothing, 1 to ring, `*for_s` seconds, 2 to stop. */
int fzn_ring_leg_due(const fzn_ring_out_t *o, size_t i, uint64_t now_ms, unsigned *for_s);
void fzn_ring_leg_asked(fzn_ring_out_t *o, size_t i);
/* AND WHAT CAME OF IT: `said` the state it answered, ASKING for no answer, with the
 * seconds it said beside it. */
void fzn_ring_leg_said(fzn_ring_out_t *o, size_t i, fzn_ring_state_t said, unsigned left_s, uint64_t now_ms);
/* ENDED BY THE ONE WHO ASKED: 1 where it was not over. */
int fzn_ring_out_stop(fzn_ring_out_t *o, uint64_t now_ms);
/* THE WHOLE LOOKED AT: 1 where its state is another than last told, in
 * `o->state`. */
int fzn_ring_out_settle(fzn_ring_out_t *o, uint64_t now_ms);
/* THE LONGEST any program of it still has, seconds; ended by hand there, the longest
 * until it may be asked again. */
unsigned fzn_ring_out_left(const fzn_ring_out_t *o, uint64_t now_ms);
/* THOSE OVER FZN_RING_KEPT_S AGO dropped. */
void fzn_rings_out_expire(fzn_rings_out_t *r, uint64_t now_ms);

/* ---- the words between them ---- */

/* `ring ID SECONDS` or `stop ID`: 1 for the first, 2 for the second, 0 for
 * neither. */
int fzn_ring_ask_read(const uint8_t *args, size_t len, char id[FZN_RING_ID_HEX + 1u], unsigned *for_s);
size_t fzn_ring_ask_write(int what, const char *id, unsigned for_s, char *out, size_t cap);
/* `STATE LEFT`: NONE for no answer of these. LEFT that will not read is 0. */
fzn_ring_state_t fzn_ring_answer_read(const uint8_t *answer, size_t len, unsigned *left_s);

#endif /* FZN_NODE_RING_H */
