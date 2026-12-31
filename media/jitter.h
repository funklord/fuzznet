/*
 * A CALL'S FRAMES PUT BACK IN ORDER: fuzznet sec 1234, moved from
 * fuzzypickles' call_media, so every front end has the same jitter buffer
 * whatever codec it carries -- mu-law, Opus, a picture.
 *
 * Playing starts once FZN_JITTER_START frames are held (60 ms of 20 ms
 * frames); after that each pull is the next frame in sequence, or a gap
 * where it did not come, counted lost rather than waited for: a frame late
 * is a frame lost (sec 1017). Past FZN_JITTER_CATCH_UP held it skips ahead
 * to the newest FZN_JITTER_START, so a stall does not become a lasting
 * delay.
 *
 * HELD TO A TARGET, NOT ONLY CAPPED (sec 1791, from roc-toolkit's latency
 * tuner): two ends' clocks differ by up to a hundred parts in a million, so
 * a buffer that only plays one frame a pull drains or fills over a call. A
 * slower sender drained it in seven minutes, and from then on every frame
 * came just after its turn -- 21 per cent of a ten-minute call lost. So:
 *   - EMPTY, it waits: a pull with the next frame missing and nothing newer
 *     held is a gap played without moving on (`waited`), not a loss, and
 *     the frame that comes next is played next;
 *   - STANDING ABOVE ITS TARGET for a whole window of FZN_JITTER_WINDOW
 *     pulls (a second), one frame is let go (`trimmed`): a faster sender,
 *     or a burst after a stall, does not become lasting delay;
 *   - THE TARGET follows the network: a frame arriving after its turn
 *     raises it, up to FZN_JITTER_TARGET_MAX, and the next pull waits once
 *     to make the room; FZN_JITTER_CALM windows with none lower it, down to
 *     one. It counts the frames held after a pull.
 * A frame dropped or waited for is 20 ms of sound; roc-toolkit resamples
 * instead, which a codec-blind buffer cannot -- a front end that can may.
 *
 * A SENDER THAT NUMBERS FROM ITS FIRST FRAME ANEW, its window started again
 * in the call (sec 2151 keeps the call for that), is behind all it said
 * before: each frame was late, and it was not heard for as long as the call
 * had lasted. Where nothing was taken for FZN_JITTER_SILENT pulls and what
 * comes is further behind than the slots reach, playing starts over from it.
 *
 * SEQUENCE NUMBERS COMPARED SERIALLY, so a call that runs past 2^32 frames
 * keeps its order, where fuzzypickles' ordered map put frame 0 before frame
 * 2^32 - 1. Fixed size, nothing allocated.
 */
#ifndef FZN_MEDIA_JITTER_H
#define FZN_MEDIA_JITTER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FZN_JITTER_SLOTS 16u
#define FZN_JITTER_FRAME_MAX 512u
#define FZN_JITTER_START 3u
#define FZN_JITTER_CATCH_UP 10u
#define FZN_JITTER_TARGET_START 2u /* held after a pull, once playing */
#define FZN_JITTER_TARGET_MAX 8u
#define FZN_JITTER_WINDOW 50u      /* pulls: a second of 20 ms frames */
#define FZN_JITTER_CALM 10u        /* windows without a late frame */
#define FZN_JITTER_SILENT 25u      /* pulls with no frame taken: half a second */

typedef struct fzn_jitter_slot {
	uint32_t seq;
	uint16_t len;
	uint8_t used;
	uint8_t frame[FZN_JITTER_FRAME_MAX];
} fzn_jitter_slot_t;

typedef struct fzn_jitter {
	/* ENTRIES, not `slots`: Qt defines `slots` as a macro, and a Qt front
	 * end includes this (as node/asks.h found). */
	fzn_jitter_slot_t entries[FZN_JITTER_SLOTS];
	uint32_t next;
	int playing;
	uint64_t lost;
	/* HELD TO ITS TARGET (sec 1791). */
	unsigned target, grow, late_now, calm, pulls, low;
	uint64_t late, waited, trimmed;
	/* A SENDER BEGUN AGAIN, sec 2224: pulls since a frame was taken, the frames
	 * come since from further back than the slots reach, and how often that was
	 * taken for one that numbers from its first frame anew. */
	unsigned quiet, behind, begun;
} fzn_jitter_t;

void fzn_jitter_init(fzn_jitter_t *j);

/* A FRAME ARRIVED, by its sequence number: 1 kept, 0 not -- one already
 * played past, or longer than FZN_JITTER_FRAME_MAX. */
int fzn_jitter_take(fzn_jitter_t *j, uint32_t seq, const uint8_t *frame, size_t len);

/* THE NEXT FRAME TO PLAY: 0 while buffering; 1 with the frame in `frame`
 * and `*len` its length, or with `*len` 0 for one that did not come. */
int fzn_jitter_pull(fzn_jitter_t *j, uint8_t *frame, size_t cap, size_t *len);

/* Frames held now, and frames counted lost since init. */
size_t fzn_jitter_held(const fzn_jitter_t *j);
uint64_t fzn_jitter_lost(const fzn_jitter_t *j);
/* Frames held after a pull it aims at now; frames that came after their
 * turn; pulls that waited, the buffer empty or making room; frames let go
 * to bring a standing delay down. */
unsigned fzn_jitter_target(const fzn_jitter_t *j);
uint64_t fzn_jitter_late(const fzn_jitter_t *j);
uint64_t fzn_jitter_waited(const fzn_jitter_t *j);
uint64_t fzn_jitter_trimmed(const fzn_jitter_t *j);

#ifdef __cplusplus
}
#endif

#endif /* FZN_MEDIA_JITTER_H */
