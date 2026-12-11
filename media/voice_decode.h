/*
 * A VOICE MESSAGE'S SOUND, decoded in C: project.md sec 1778, for a host
 * without Qt -- a terminal client plays one on its own machine. The window
 * plays through gui/voice_message.h, a packet a tick as its speaker empties.
 *
 * The file is read by `media/voice.h`'s reader, which is given what
 * somebody sent and checks every page; each packet alone goes to FFmpeg's
 * Opus decoder, with no demuxer, as the window's player does. What the
 * encoder put before the sound (the head's pre-skip) is dropped, a stereo
 * file is made mono, and the samples are handed on at 48 kHz as they come.
 *
 * Through FFmpeg where the build has it (FZN_MEDIA_DECODE_ON), as
 * media/decode.h is; elsewhere it answers FZN_MEDIA_DECODE_NONE, so a host
 * links this file either way. The interface names nothing of FFmpeg's.
 */
#ifndef FZN_MEDIA_VOICE_DECODE_H
#define FZN_MEDIA_VOICE_DECODE_H

#include "decode.h"

#include <stddef.h>
#include <stdint.h>

/* `samples` of mono sound at 48 kHz (FZN_VOICE_RATE) handed on: nonzero to go on. */
typedef int (*fzn_voice_heard_t)(void *ctx, const int16_t *mono, size_t samples);

/* THE MESSAGE IN `b`, which stays the caller's, handed to `heard` as it
 * decodes. `stop`, where not NULL, is read between packets.
 *
 * FZN_MEDIA_DECODE_OK when it was heard to its end -- or to where it is
 * damaged, as a player stops there; NO_SOUND for what is no voice message,
 * or a build whose FFmpeg has no Opus decoder; STOPPED where `stop` was set
 * or `heard` returned 0; NONE without FFmpeg. */
fzn_media_decode_result_t fzn_voice_decode(const uint8_t *b, size_t len, fzn_voice_heard_t heard, void *ctx,
                                           const volatile int *stop);

#endif
