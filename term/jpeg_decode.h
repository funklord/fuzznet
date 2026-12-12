/*
 * jpeg_decode.h -- a JPEG to RGBA, for the tiers that need pixels (sec 1786).
 *
 * A PHONE'S PHOTOGRAPH IS A JPEG, and `term/png_decode.h` reads PNG alone, so
 * a terminal client drew a picture line as its words. The decoder is the
 * system's libjpeg-turbo, the holder's choice (2026-12-12): fuzzed without
 * end upstream, on every desktop and phone, and optional here as FFmpeg is --
 * a build without it links this file all the same, and every call says there
 * is no decoder.
 *
 * THE SAME PICTURE TYPE AS A PNG'S: `fzn_png_t`, w*h*4 bytes of RGBA, opaque,
 * freed by `fzn_png_free`, so a client draws either through one path.
 *
 * SCALED AS IT IS DECODED, not refused: a photograph is 12 million pixels and
 * a terminal draws a few thousand cells. libjpeg decodes at 1/2, 1/4 or 1/8
 * of the size for less work than the whole, so the largest of those within
 * `max_pixels` is what comes out. Only a picture more than 64 times
 * `max_pixels` -- too large even at an eighth -- is refused, before any of it
 * is decoded: its size is the file's word, and libjpeg's buffers for a
 * progressive picture follow the whole picture's size, not the scaled one.
 *
 * UPRIGHT, as the phone that took it meant: EXIF's orientation (read by
 * `media/tags.h`) turned or mirrored into the pixels, so a portrait is not
 * drawn on its side.
 *
 * WHAT IS REFUSED, each with its reason in *why: not a JPEG; cut short; more
 * than FZN_JPEG_SCANS_MAX progressive scans (a picture of ten thousand empty
 * scans takes minutes to decode for nothing, the limit libjpeg-turbo's own
 * TurboJPEG API applies); colours libjpeg cannot turn into RGB, such as an
 * Adobe CMYK file's; and whatever else libjpeg calls an error. Data it calls
 * merely corrupt -- a camera's stray bytes before a marker -- is drawn.
 */
#ifndef FZN_TERM_JPEG_DECODE_H
#define FZN_TERM_JPEG_DECODE_H

#include <stddef.h>
#include <stdint.h>

#include "png_decode.h"

#define FZN_JPEG_SCANS_MAX 500u

/* Whether `data` opens as a JPEG does: its start-of-image and a marker. */
int fzn_jpeg_is(const uint8_t *data, size_t len);

/*
 * The header alone: the picture's size as stored, before any orientation.
 * FZN_RPC_OK, or a failure with *why set.
 */
int fzn_jpeg_probe(const uint8_t *data, size_t len, unsigned *w, unsigned *h, const char **why);

/*
 * Decoded to RGBA, upright, at the largest of 1, 1/2, 1/4 or 1/8 of its size
 * whose pixels are at most `max_pixels`. On FZN_RPC_OK the caller owns
 * out->rgba and fzn_png_free()s it; on a failure *why says why and nothing
 * is allocated. FZN_RPC_ERR_BUFFER_TOO_SMALL for a picture past 64 times
 * `max_pixels`; FZN_RPC_ERR_MALFORMED for the rest, a build without a
 * decoder included.
 */
int fzn_jpeg_decode(const uint8_t *data, size_t len, unsigned max_pixels, fzn_png_t *out,
                    const char **why);

#endif /* FZN_TERM_JPEG_DECODE_H */
