/*
 * A CALL'S SOUND, through the node, for any front end: fuzznet sec 1235,
 * step 2 of taking a call's media into fuzznet (sec 1234). What
 * fuzzypickles' call_audio did each 20 ms, without its devices: what the
 * microphone gave goes out as mu-law frames (`add frame`), what arrived is
 * read (`list frame`) into the jitter buffer, a frame is played, and once a
 * second the other end's report of this one's sound is read (`get call ID
 * quality`). A Qt window drives it with QAudioSource and QAudioSink
 * (gui/call_audio.h); a terminal or a phone's own audio API can drive it
 * the same way.
 *
 * 8 kHz mono, 16-bit samples, a frame 160 of them. Stream 0, mu-law --
 * what every build reads, so a call with fuzzypickles' window sounds both
 * ways. Nothing here reads a clock: every call takes `now_ms`.
 *
 * A BETTER CODEC WHERE THE FRONT END HAS ONE, sec 1254: given a codec
 * (`fzn_call_sound_codec`) -- Opus through FFmpeg, in gui/call_opus.h --
 * this end sends it on stream 1 at the codec's rate, and plays stream 1
 * while it arrives and stream 0 otherwise, mu-law repeated up to the
 * codec's rate. An end given a codec sends stream 1 alone, as
 * fuzzypickles' did since its 9a50512: two such ends hear each other at
 * 48 kHz; an end with no codec still sends mu-law, which one with a codec
 * plays; an end that reads stream 0 alone -- a build from before -- hears
 * nothing from one sending Opus, the price fuzzypickles took for a call
 * that sounds better than a telephone. The codec is the front end's, so
 * this library links no FFmpeg.
 *
 * EACH PERSON OF A CALL OF SEVERAL ON THEIR OWN, sec 2350: a frame says who sent
 * it (sec 1024), and each sender numbers from nought. Each has a buffer, a
 * decoder and a concealment of their own here, and what they say is played
 * together. In one buffer, as it was, two people's numbers ran into each other:
 * of two who spoke at once one was heard, and that in pieces.
 */
#ifndef FZN_LOCAL_CALL_SOUND_H
#define FZN_LOCAL_CALL_SOUND_H

#include <stddef.h>
#include <stdint.h>

#include "rpc.h"
#include "rpc_err.h"
#include "../media/jitter.h"
#include "../media/conceal.h"
#include "../media/ulaw.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 20 MS AT 48 kHz, the most samples a frame of any codec holds here. */
#define FZN_CALL_SOUND_FRAME_MAX 960u
#define FZN_CALL_SOUND_ULAW_STREAM 0u
#define FZN_CALL_SOUND_CODED_STREAM 1u
#define FZN_CALL_SOUND_REDUNDANT_PCT 1u
/* A WORD TO THE OTHER END, sec 2105, not sound: a frame of one byte on a
 * stream of its own, past the streams a node measures (0 to 3), so it costs
 * no report. An end from before reads streams 0 to 2 alone and passes it
 * by; a node passes any stream on. AWAY: this end's phone has taken the
 * call's sound -- a telephone call answered, as a rule -- said once a
 * second while it lasts, and held at the other end AWAY_MS past the last. */
#define FZN_CALL_SOUND_WORD_STREAM 4u
#define FZN_CALL_SOUND_WORD_AWAY 1u
#define FZN_CALL_SOUND_AWAY_MS 2500u
/* MUTED, sec 2350: this end's person has muted their microphone -- said at once
 * and once a second while it lasts, as what goes out meanwhile is silence, which
 * somebody who only listens sends too. An end from before passes it by. */
#define FZN_CALL_SOUND_WORD_MUTED 2u
/* SPEAKING: the mean of a frame's samples, without their signs, past this --
 * a quiet voice at a telephone's level, above a room -- and for so long after,
 * as a person pauses between words. */
#define FZN_CALL_SOUND_SPEAKS 400u
#define FZN_CALL_SOUND_SPOKE_MS 700u
/* THE MOST HEARD AT ONCE: what is mixed each 20 ms is time a phone has little
 * of, and a hub that named new senders without end would take all memory. */
#define FZN_CALL_SOUND_SPEAKERS_MAX 64u
/* A SENDER OF WHOM NOTHING CAME for so many turns, 10 s of them, is let go. */
#define FZN_CALL_SOUND_GONE_PLAYS 500u

/* A CODEC, the front end's: RATE in Hz, a whole multiple of 8000; FRAME the
 * samples in 20 ms at it, at most FZN_CALL_SOUND_FRAME_MAX. ENCODE takes one
 * frame's samples and writes a packet of at most `cap` -- FZN_RPC_FRAME_MAX,
 * what one `add frame` carries: its length, 0 for none this time, negative
 * for a failure. DECODE takes a packet -- NULL and 0 for one that
 * did not come, which a codec may conceal -- and writes samples: their
 * count, at most `cap`, or negative.
 * A DECODER'S STATE IS ONE SENDER'S: `decoder` makes another, which DECODE is
 * then given for CTX, and `let_go` frees it. Both NULL for a codec whose
 * decoder keeps none; a codec that keeps one and gives neither plays a call of
 * several through the one it has. */
typedef struct fzn_call_codec {
	void *ctx;
	unsigned rate;
	unsigned frame;
	int (*encode)(void *ctx, const int16_t *pcm, size_t n, uint8_t *packet, size_t cap);
	int (*decode)(void *ctx, const uint8_t *packet, size_t len, int16_t *pcm, size_t cap);
	void *(*decoder)(void *ctx);
	void (*let_go)(void *decoder);
} fzn_call_codec_t;

/* ONE WHO IS HEARD: by FROM, as their frames say, 0 the caller. */
typedef struct fzn_call_speaker {
	uint16_t from;
	uint8_t used;
	fzn_jitter_t jitter;
	/* what arrived on the codec's stream, and the decoder that is theirs: NULL
	 * for the codec's own. */
	fzn_jitter_t coded;
	void *decoder;
	/* A LOST FRAME CONCEALED, sec 1792: mu-law's at 8 kHz, the codec's at
	 * its rate where it makes nothing of a frame that did not come. */
	fzn_conceal_t conceal, conceal_coded;
	unsigned idle; /* turns played since a frame of theirs came */
	/* WHAT THEY SAID OF THEMSELVES, and whether they were heard to speak:
	 * `_new` as it happens, `_at` when that was next looked at. */
	uint8_t away_new, away_seen, muted_new, muted_seen, spoke_new, spoke_seen;
	uint64_t away_at, muted_at, spoke_at;
} fzn_call_speaker_t;

/* HOW ONE OF THEM IS NOW, for a window to show. */
typedef struct fzn_call_heard {
	uint16_t from;
	uint8_t speaking, muted, away;
} fzn_call_heard_t;

typedef struct fzn_call_sound {
	char id[FZN_RPC_ID_HEX + 1];
	uint32_t seq;        /* the next frame sent */
	uint64_t from;       /* where the node's frames are read from next */
	uint64_t started_ms; /* a frame's AT counts from here */
	/* THE FIRST HEARD, in a call of two the only one, and the others. */
	fzn_call_speaker_t first;
	fzn_call_speaker_t **more;
	size_t n_more, more_cap;
	int16_t pending[FZN_CALL_SOUND_FRAME_MAX];
	size_t pending_n;
	/* THE CODEC, NULL for mu-law alone. */
	const fzn_call_codec_t *codec;
	int muted;
	/* EACH FRAME SAID AGAIN beside the next (sec 1793): `redundant` 1 once
	 * the other end has reported FZN_CALL_SOUND_REDUNDANT_PCT lost or more,
	 * for the rest of the call -- the copies hide the loss that turned them
	 * on -- or set by the front end. The last frame sent, to say again. */
	int redundant;
	uint8_t last[FZN_JITTER_FRAME_MAX];
	size_t last_len;
	uint32_t last_seq, last_at;
	/* As the other end last reported this one's sound: `have` 0 until it
	 * has. The round trip is -1 where this end's clock cannot say. */
	int have_quality;
	unsigned loss_pct;
	long trip_ms;
	uint32_t word_seq; /* this end's own words, numbered apart (sec 2105) */
} fzn_call_sound_t;

/* Carry call `id` (FZN_RPC_ID_HEX hex digits) from `now_ms`: 0, or -1 for
 * an id of the wrong shape. Nothing of an earlier call is freed: `stop` does. */
int fzn_call_sound_start(fzn_call_sound_t *s, const char *id, uint64_t now_ms);

/* THE CALL CARRIED NO MORE: what each one heard had is let go. Before the
 * codec's own end. */
void fzn_call_sound_stop(fzn_call_sound_t *s);

/* A CODEC FOR THIS CALL, after start and before the first frame: 0, or -1
 * for one whose rate or frame this cannot carry. NULL goes back to mu-law.
 * The codec is not copied: it must outlive the call. */
int fzn_call_sound_codec(fzn_call_sound_t *s, const fzn_call_codec_t *codec);

/* WHAT THE DEVICES RUN AT: the codec's rate and frame, or 8000 and 160. */
unsigned fzn_call_sound_rate(const fzn_call_sound_t *s);
size_t fzn_call_sound_frame(const fzn_call_sound_t *s);

/* SAMPLES CAPTURED, at fzn_call_sound_rate, mono: every whole frame they make goes out --
 * silence in its place while muted, so the other end's reports go on --
 * and, `redundant`, the frame before it again, under its own number: a
 * receiver keeps one of each number, so a frame lost alone is had from its
 * copy 20 ms later, at no added delay and about twice the bytes. The
 * frames sent, or a negative FZN_RPC_ code when the node would not take one
 * (the call gone, as a rule). */
int fzn_call_sound_send(fzn_call_sound_t *s, fzn_rpc_t *c, const int16_t *pcm, size_t n,
                        uint64_t now_ms);

/* THE CALL OVER, as the node's last refusal says (sec 2109): `the call
 * ended: WHY` for one it ended in the last 30 s, `no such call` for one
 * it never had or forgot. 1 where a front end should stop the call's sound
 * -- close its devices, stop its timer, tell its window -- and 0 for any
 * other failure (the node not answering, a frame refused), which may pass.
 * Asked after `fzn_call_sound_send` or `_receive` returned negative: a
 * front end that went on asking asked a hundred times a second with the
 * microphone open (fuzzypickles, Android). */
int fzn_call_sound_over(const fzn_rpc_t *c);

/* WHAT ARRIVED, read into the jitter buffer: a few reads at most. The
 * frames taken, or a negative FZN_RPC_ code. */
int fzn_call_sound_receive(fzn_call_sound_t *s, fzn_rpc_t *c);

/* THE NEXT 20 MS TO PLAY, everybody's together, into `out`, fzn_call_sound_frame samples at
 * fzn_call_sound_rate -- `out` holds FZN_CALL_SOUND_FRAME_MAX where a codec
 * is given, FZN_ULAW_FRAME_SAMPLES otherwise: 1, a frame that did not come
 * concealed (sec 1792) -- its pitch carried on, fading to silence by 60 ms;
 * 0 while buffering, `out` untouched. Two at once are added, and held at the
 * loudest a sample says. */
int fzn_call_sound_play(fzn_call_sound_t *s, int16_t *out);

/* AWAY SAID TO THE OTHER END (sec 2105): this end's phone has taken the
 * call's sound. A front end says it once a second while that lasts. 1 when
 * the node took it, 0 when it did not go on, or a negative FZN_RPC_ code. */
int fzn_call_sound_say_away(fzn_call_sound_t *s, fzn_rpc_t *c, uint64_t now_ms);

/* MUTED said likewise, while this end is (sec 2350). */
int fzn_call_sound_say_muted(fzn_call_sound_t *s, fzn_rpc_t *c, uint64_t now_ms);

/* EACH ONE HEARD SINCE THE CALL BEGAN and how they are at `now_ms`, into `out`:
 * how many, at most `cap`. Looked at after `receive` and `play`. */
size_t fzn_call_sound_heard(fzn_call_sound_t *s, uint64_t now_ms, fzn_call_heard_t *out, size_t cap);

/* WHETHER ANY OTHER END SAID IT IS AWAY within FZN_CALL_SOUND_AWAY_MS of
 * `now_ms`: 1 or 0. Looked at after `fzn_call_sound_receive`, which reads
 * the word with the sound. */
int fzn_call_sound_away(fzn_call_sound_t *s, uint64_t now_ms);

/* HOW THIS END IS HEARD, read from the node: 1 with `have_quality` and the
 * rest set, 0 when the other end has not reported yet, or a negative
 * FZN_RPC_ code. */
int fzn_call_sound_quality(fzn_call_sound_t *s, fzn_rpc_t *c, uint64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif /* FZN_LOCAL_CALL_SOUND_H */
