/*
 * png_decode.h -- PNG to RGBA, for the tiers that need actual pixels.
 *
 * FUZZNET'S SINCE SEC 1587, with term_gfx.h and sticker_draw.h (sec 1584):
 * written by fuzzypickles for its terminal client (to its 2ccfa361), and
 * moved once the holder chose miniz, whose `tinfl` alone it inflates with.
 * "tui/" below is fuzzypickles' terminal client, "core" its library.
 *
 * WHY THIS EXISTS AT ALL. fuzzypickles sec 15 puts the renderer seam in the
 * frontend -- "format parse/validate/store in C, rendering in gui/ and the
 * Android JNI layer" -- and the Qt client gets its pixels from Qt's own
 * decoders. tui/ has no such library and must stay C (fuzzypickles sec 1 confines C++ to
 * gui/), so the half-block tier, which composites alpha itself, needs a
 * decoder of its own. The kitty tier does not: fuzzypickles sec 15 has it carry an RGBA
 * PNG, so those bytes go to the terminal untouched and only their header is
 * read here, to size the picture and to refuse handing a terminal something
 * that is not a PNG.
 *
 * WHAT IT REFUSES, AND WHY REFUSING IS THE RIGHT ANSWER. Only 8-bit
 * non-interlaced images are decoded. 16-bit samples and Adam7 interlacing
 * are real PNG features and both are rejected rather than approximated,
 * because fuzzypickles sec 15's fallback is a description string that says what the
 * sticker is -- which is a better outcome than a picture drawn from
 * misread bytes, and unlike a wrong picture it tells the user something
 * true. Every refusal carries a reason for the same purpose.
 *
 * An APNG decodes here as its default image, which is the still frame every
 * compliant PNG reader sees: the animation chunks are ancillary and are
 * skipped. fuzzypickles sec 15's renderer rule is ONE FRAME, NOT A PLAYER, so that is
 * exactly what is wanted -- a terminal running an animation timer per
 * sticker is how a chat client comes to burn a core doing nothing.
 *
 * CHUNK CRCs ARE NOT CHECKED, deliberately. The bytes arrive inside a
 * content-addressed blob (fuzzypickles sec 11) whose hash the blob layer has already
 * verified, so a CRC would re-check integrity that is established and would
 * say nothing about the case that matters here: a well-formed pack built by
 * someone hostile, whose every CRC is correct. The bounds checks below are
 * what stand in front of that, and they are checked on every field.
 */
#ifndef FZN_TERM_PNG_DECODE_H
#define FZN_TERM_PNG_DECODE_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
	unsigned w, h;
	uint8_t *rgba; /* w*h*4, straight (not premultiplied) alpha */
} fzn_png_t;

/*
 * Reads the header only: the signature and IHDR. Cheap, allocates nothing,
 * and is what the kitty tier uses to size a picture whose bytes it is about
 * to pass through -- so a rendition claiming to be a PNG and not being one
 * is caught before the terminal sees it, rather than by the terminal.
 *
 * FZN_RPC_OK, or FZN_RPC_ERR_MALFORMED with *why set.
 */
int fzn_png_probe(const uint8_t *data, size_t len, unsigned *w, unsigned *h, const char **why);

/*
 * Decodes to RGBA. `max_pixels` bounds w*h and is a refusal, not a clamp:
 * the dimensions come out of the file, so without a ceiling the pack decides
 * how much memory this host allocates -- the same lever core closes by never
 * offering an extract-to-heap.
 *
 * On FZN_RPC_OK the caller owns out->rgba and must fzn_png_free() it. On failure
 * *why names the cause, and nothing is allocated.
 */
int fzn_png_decode(const uint8_t *data, size_t len, unsigned max_pixels, fzn_png_t *out,
                   const char **why);

void fzn_png_free(fzn_png_t *p);

#endif /* FZN_TERM_PNG_DECODE_H */
