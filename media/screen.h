/*
 * A SCREEN SHOWN IN A CALL, less the pixels: fuzznet sec 2182.
 *
 * A camera's picture is small and moves; a screen is large and mostly stands
 * still, and is worth showing only where its text can be read. So it is not
 * squeezed into one frame as the camera's is: it is cut into tiles (media/
 * screen_wire.situ), each sent whole when it changed, few a second and sharp,
 * as VNC sends rectangles. This says which tile goes next and how fast, at the
 * end that shows, and what is held and what is missing at the end that looks.
 * Pictures, capture and channels are the caller's (gui/call_screen.h).
 *
 * A LOST TILE IS ASKED FOR. Once a second the end that shows says what version
 * each tile is, and each that looks answers with those it has not: so one lost,
 * one never sent to somebody who joined late, and one replaced meanwhile are
 * all the same word, and saying it twice does nothing.
 *
 * HOW FAST is found out: from FZN_SCREEN_RATE_FIRST bytes a second up while
 * there is more to send than went, down when what arrives has begun to stand
 * in queues -- the call's sound would wait in the same ones -- or when most of
 * it was lost. The slowest of several that look sets it.
 *
 * Allocation-free, no clock: MS is the caller's, any that only goes on.
 */
#ifndef FZN_MEDIA_SCREEN_H
#define FZN_MEDIA_SCREEN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* THE STREAM OF A CALL that carries it, node/live.h's FZN_LIVE_SCREEN. */
#define FZN_SCREEN_STREAM 3u
#define FZN_SCREEN_SIDE_MAX 2560u
#define FZN_SCREEN_TILE_W 256u
#define FZN_SCREEN_TILE_H 128u
#define FZN_SCREEN_TILES_MAX 200u
/* A TILE'S WORD, less its picture; and the longest word that is no tile. */
#define FZN_SCREEN_TILE_HEAD 9u
#define FZN_SCREEN_WORD_MAX (4u + 2u * FZN_SCREEN_TILES_MAX)

#define FZN_SCREEN_RATE_FIRST 100000u
#define FZN_SCREEN_RATE_LEAST 16000u
#define FZN_SCREEN_RATE_MOST 250000u
/* STANDING IN QUEUES this long is too fast. */
#define FZN_SCREEN_WAITED_MS 200u
#define FZN_SCREEN_STATE_MS 1000u
/* NOTHING HEARD of a screen for this long: it is shown no more. */
#define FZN_SCREEN_SILENT_MS 6000u
/* AND ANOTHER PICTURE IS MADE for a peer no oftener than this. */
#define FZN_SCREEN_NEW_MS 500u
/* TILES UNPACKED FOR A PEER in a second: half as many again as one sends. */
#define FZN_SCREEN_TILES_A_SECOND 150u

typedef enum fzn_screen_kind {
	FZN_SCREEN_STATE = 1,
	FZN_SCREEN_TILE = 2,
	FZN_SCREEN_SEEN = 3,
	FZN_SCREEN_OVER = 4
} fzn_screen_kind_t;

/* ONE WORD READ, pointing into the caller's bytes. */
typedef struct fzn_screen_word {
	fzn_screen_kind_t kind;
	uint8_t share;
	uint16_t width, height; /* STATE, TILE */
	const uint8_t *versions; /* STATE, one a tile */
	uint16_t number;         /* TILE */
	uint8_t version;
	const uint8_t *picture;
	size_t picture_len;
	uint16_t waited_ms; /* SEEN */
	const uint8_t *missing; /* two bytes each */
	size_t missing_n;
} fzn_screen_word_t;

/* `bytes` READ: 1, or 0 when it is no word of a screen's -- a state whose
 * versions are not its tiles', a tile outside its screen. */
int fzn_screen_read(const uint8_t *bytes, size_t len, fzn_screen_word_t *out);
/* A WORD WRITTEN, its length; 0 when it is malformed or `cap` short. */
size_t fzn_screen_write(const fzn_screen_word_t *w, uint8_t *out, size_t cap);

/* THE TILES of a screen this large, 0 where it is too large; and where tile
 * `number` is in it. */
size_t fzn_screen_tiles(unsigned width, unsigned height);
void fzn_screen_tile_at(unsigned width, unsigned height, size_t number, unsigned *x, unsigned *y, unsigned *w,
                        unsigned *h);

/* ---- the end that shows --------------------------------------------------- */

typedef struct fzn_screen_out {
	uint8_t share;
	uint16_t width, height;
	size_t tiles, at; /* AT: where the turn has come to */
	uint8_t version[FZN_SCREEN_TILES_MAX];
	uint8_t changed[FZN_SCREEN_TILES_MAX]; /* what is in it is not what was sent */
	uint8_t wanted[FZN_SCREEN_TILES_MAX];  /* asked for again */
	uint64_t sent_ms[FZN_SCREEN_TILES_MAX];
	uint32_t rate;    /* bytes a second */
	int64_t may;      /* bytes that may go now, times 1000 */
	uint64_t may_ms;  /* as of when; 0 never */
	uint64_t slowed_ms, state_ms, seen_ms;
	uint32_t since;   /* tiles sent since somebody last answered */
	uint8_t short_of; /* there was more to send than the rate let go */
} fzn_screen_out_t;

/* A SHOWING BEGUN, numbered after `share`: nothing sent, nothing to send. */
void fzn_screen_out_begin(fzn_screen_out_t *o, uint8_t share);
/* THE SCREEN IS THIS LARGE: 1 when that is news, every tile then to be sent
 * under a number of its own; 0 as before; -1 too large. */
int fzn_screen_out_size(fzn_screen_out_t *o, unsigned width, unsigned height);
void fzn_screen_out_changed(fzn_screen_out_t *o, size_t number);
/* THE TILE TO SEND NOW, or -1: none waiting, or the rate used up. */
int fzn_screen_out_next(fzn_screen_out_t *o, uint64_t now_ms);
/* THE VERSION tile `number` goes out as. */
uint8_t fzn_screen_out_version(const fzn_screen_out_t *o, size_t number);
/* IT WENT, `bytes` long. */
void fzn_screen_out_sent(fzn_screen_out_t *o, size_t number, size_t bytes, uint64_t now_ms);
/* AND ANYTHING ELSE that went the same way. */
void fzn_screen_out_spent(fzn_screen_out_t *o, size_t bytes);
/* THE STATE, once FZN_SCREEN_STATE_MS: its length, or 0 when it is not time. */
size_t fzn_screen_out_state(fzn_screen_out_t *o, uint64_t now_ms, uint8_t *out, size_t cap);
/* WHAT ONE WHO LOOKS ANSWERED: 1 when it is of this showing. */
int fzn_screen_out_heard(fzn_screen_out_t *o, const fzn_screen_word_t *seen, uint64_t now_ms);

/* ---- the end that looks --------------------------------------------------- */

typedef struct fzn_screen_in {
	uint8_t live, share;
	uint8_t over, over_share; /* the showing last ended, whose late tiles are nothing */
	uint16_t width, height;
	size_t tiles;
	uint8_t held[FZN_SCREEN_TILES_MAX]; /* the version held, 0 for none */
	uint64_t heard_ms;
	uint64_t over_ms; /* as of when OVER */
	uint64_t new_ms;  /* the last picture made anew; 0 never */
	uint64_t second_ms; /* the second the tiles unpacked are counted in */
	uint32_t unpacked;
	/* THE WAY'S QUICKEST, arrival less the sender's time, and the newest's. */
	int64_t quickest, newest;
	uint8_t timed;
} fzn_screen_in_t;

typedef enum fzn_screen_took {
	FZN_SCREEN_TOOK_NOTHING = 0,
	FZN_SCREEN_TOOK_NEW = 1,  /* a showing begun, or of another size: a picture of WIDTH by HEIGHT, nothing in it */
	FZN_SCREEN_TOOK_OVER = 2,
	FZN_SCREEN_TOOK_WORD = 4, /* of the showing held */
} fzn_screen_took_t;

/* A WORD TAKEN, sent at `at_ms` by the sender's clock: what it did, NEW and
 * WORD together for the first of a showing. */
int fzn_screen_in_take(fzn_screen_in_t *in, const fzn_screen_word_t *w, uint32_t at_ms, uint64_t now_ms);
/* ANOTHER OF THE CALL looked at from here on: nothing kept of the one before,
 * but how lately a picture was made and how many tiles were unpacked. */
void fzn_screen_in_another(fzn_screen_in_t *in);
/* WHETHER A TILE is newer than the one held -- one that arrives behind a
 * later is not drawn over it; and one drawn, said so. */
int fzn_screen_in_news(const fzn_screen_in_t *in, const fzn_screen_word_t *tile);
void fzn_screen_in_drew(fzn_screen_in_t *in, const fzn_screen_word_t *tile);
/* WHETHER ONE MORE MAY BE UNPACKED this second, and counted where it may. */
int fzn_screen_in_may(fzn_screen_in_t *in, uint64_t now_ms);
/* THE ANSWER TO A STATE: its length. */
size_t fzn_screen_in_seen(const fzn_screen_in_t *in, const fzn_screen_word_t *state, uint8_t *out, size_t cap);
/* WHETHER ONE IS SHOWN: nothing heard of it for FZN_SCREEN_SILENT_MS is none. */
int fzn_screen_in_live(const fzn_screen_in_t *in, uint64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif /* FZN_MEDIA_SCREEN_H */
