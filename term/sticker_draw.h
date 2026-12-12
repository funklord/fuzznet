/*
 * sticker_draw.h -- turning pixels into whatever this terminal understands.
 *
 * FUZZNET'S SINCE SEC 1584, the register's terminal graphics (sec 1070):
 * written by fuzzypickles for its terminal client, and any terminal client
 * of the node draws a sticker or a cover the same way. It takes pixels; a
 * decoder for them is the client's.
 *
 * The tiers fuzzypickles sec 15 defines, as encoders. term_gfx.h decides WHICH
 * of these to call; this file knows nothing about capabilities and holds no
 * state, so every function here is a pure function of its arguments and the
 * awkward cases -- a picture wider than the pane, a fully transparent pixel,
 * a payload that needs chunking -- are all reachable from a unit test.
 *
 * EVERYTHING GOES OUT THROUGH A CALLBACK rather than into a caller buffer,
 * because a kitty transmission is the whole PNG in base64 and sizing a buffer
 * for it would mean either an allocation that the picture chooses or a cap
 * that silently truncates. A callback also lets the test capture exactly what
 * the terminal would have received, which is the only way to assert on an
 * escape sequence.
 *
 * WHY THIS BYPASSES ncurses. Neither truecolor SGR pairs nor an APC graphics
 * payload can be expressed as curses attributes -- curses would have to be
 * told about 2^24 colour pairs for the first and would escape the second as
 * text. So the picture is written straight to the terminal, over an area
 * curses has been asked to leave blank, and the whole screen is repainted
 * when it comes down. That is the same take-over-the-pane interaction
 * fuzzypickles' do_show_qr already performs, and the reason a sticker is shown full-screen
 * on demand rather than inline in the log.
 */
#ifndef FZN_TERM_STICKER_DRAW_H
#define FZN_TERM_STICKER_DRAW_H

#include <stddef.h>
#include <stdint.h>

/* Returns 0 on success, non-zero to abort the drawing. */
typedef int (*fzn_gfx_write_fn)(void *ctx, const char *bytes, size_t len);

/*
 * Widest picture, in cells, the half-block encoder will draw. A row of
 * entirely distinct colours costs two SGR sequences per cell, and this is
 * what bounds the buffer that holds one. A terminal wider than this draws a
 * narrower sticker rather than failing -- the caller clamps -- because a
 * 600-column window is a reason to see less of the screen used, not a reason
 * to see nothing.
 */
#define FZN_GFX_MAX_COLS 512

/*
 * Straight-alpha composite of one RGBA pixel over an opaque background.
 *
 * fuzzypickles sec 15 makes this ours at three of the five tiers: sixel is
 * palette-indexed with no alpha at all, half-blocks are two solid colours,
 * and libcaca has no notion of it either. Only kitty carries true alpha, and
 * that is the reason it is the top tier.
 *
 * The background is the terminal's, which cannot be read back reliably, so
 * the caller supplies what it believes it to be -- getting it wrong shows as
 * a halo around an antialiased edge rather than as an error, which is why it
 * is a parameter and not a constant.
 */
void fzn_gfx_blend(const uint8_t px[4], const uint8_t bg[3], uint8_t out[3]);

/*
 * The cell box a picture should occupy, keeping its aspect ratio.
 *
 * cell_w/cell_h are the terminal's reported cell size in pixels; 0 for
 * either means it did not say, and then a cell is taken to be 1:2, which
 * makes a half-block pixel square and is the same assumption draw_qr already
 * makes for its module grid.
 *
 * `cap_to_source` is the down-only rule, and it belongs to the tier rather
 * than to the picture. A half-block cell IS one pixel, so asking for more
 * cells than the source has pixels only duplicates them -- gui/'s renderer
 * refuses the same thing for the same reason, and fuzzypickles sec 15 is explicit that a
 * bigger picture is a different rendition rather than this one stretched.
 * kitty scales in real pixels and passes 0.
 */
void fzn_gfx_fit(unsigned img_w, unsigned img_h, unsigned max_cols, unsigned max_rows, int cell_w,
                 int cell_h, int cap_to_source, unsigned *out_cols, unsigned *out_rows);

/*
 * Nearest-neighbour resample of an RGBA image into a caller buffer of
 * dst_w*dst_h*4.
 *
 * Nearest rather than averaged, deliberately: at half-block resolution a
 * sticker is a few dozen cells across and a box filter turns its outline into
 * a grey smear, while nearest keeps the edges that make it recognisable at
 * all. The alpha channel resamples with the colour, so a transparent pixel
 * stays transparent instead of being averaged into a fringe.
 */
void fzn_gfx_scale(const uint8_t *src, unsigned src_w, unsigned src_h, uint8_t *dst,
                   unsigned dst_w, unsigned dst_h);

/*
 * One row of half-blocks: U+2580 UPPER HALF BLOCK with the top pixel as the
 * foreground and the bottom pixel as the background, so one cell carries two
 * pixels. `top` and `bot` are w RGBA pixels each; `bot` may be NULL for an
 * odd final row, which then draws only the top half.
 *
 * Repeated colours are not re-sent -- a sticker is mostly flat regions, and
 * an SGR pair per cell is 40 bytes each, which over ssh is felt.
 *
 * Returns the bytes written, or -1 if `cap` will not hold the row. Refusing
 * rather than truncating: half an SGR sequence on a terminal is not half a
 * picture, it is a terminal left in an unknown colour.
 */
int fzn_gfx_halfblock_row(const uint8_t *top, const uint8_t *bot, unsigned w,
                          const uint8_t bg[3], char *out, size_t cap);

/*
 * The whole picture in half-blocks, at (origin_row, origin_col), 1-based as
 * the terminal counts. `rgba` is already scaled to the cell box: w columns by
 * h rows of pixels, so it occupies (h+1)/2 character rows.
 */
int fzn_gfx_halfblock_draw(const uint8_t *rgba, unsigned w, unsigned h, const uint8_t bg[3],
                           unsigned origin_row, unsigned origin_col, fzn_gfx_write_fn write_fn,
                           void *ctx);

/*
 * The kitty graphics protocol: transmit a PNG and display it at
 * (origin_row, origin_col) in a cols x rows cell box.
 *
 * THE PNG GOES ACROSS UNTOUCHED (f=100), which is what fuzzypickles sec 15 means by
 * "RGBA PNG, true alpha" -- the terminal decodes it and composites it
 * itself, so this is the one tier where nothing here has to guess at the
 * background colour.
 *
 * Chunked at 4096 base64 characters per escape, which the protocol requires
 * for anything larger, with m=1 on every chunk but the last. Every escape
 * carries q=2 ("suppress all responses"): a reply would arrive as an APC
 * string in the input stream, and the key decoder in fuzzypickles' keys.c understands CSI
 * and SS3 only -- it would drop the ESC and type the rest of the answer into
 * whatever field has focus.
 *
 * `z` IS THE STACKING ORDER, and it is the whole reason fuzzypickles sec 15 puts this tier
 * at the top of its list rather than merely first among equals. The protocol
 * draws an image with a NEGATIVE z below the terminal's text and above the
 * cell background; zero or positive puts it over the text. That is precisely
 * the difference between LINE's pop-up sticker, which takes the screen, and
 * its EFFECT sticker, which plays in the chat background with the
 * conversation still readable on top -- and no other tier can express it,
 * because a half-block owns its whole cell and a sixel has no layering at
 * all.
 *
 * FZN_GFX_Z_BEHIND_TEXT rather than a bare -1 at the call sites, because the
 * protocol has a second threshold nobody wants by accident: below
 * INT32_MIN/2 the image goes under the cell BACKGROUND too, where an opaque
 * background hides it completely. One named constant, one meaning.
 */
#define FZN_GFX_Z_ABOVE_TEXT 0
#define FZN_GFX_Z_BEHIND_TEXT (-1)
int fzn_gfx_kitty_draw(const uint8_t *png, size_t png_len, unsigned cols, unsigned rows,
                       unsigned origin_row, unsigned origin_col, int z,
                       fzn_gfx_write_fn write_fn, void *ctx);

/*
 * THE SAME FROM PIXELS (f=32): `rgba` w x h, straight alpha, as
 * fzn_png_decode and fzn_jpeg_decode give it -- so a photograph decoded here
 * reaches kitty at its own resolution, not as half-blocks (fuzzypickles'
 * 20261212T1335Z). SENT UNCOMPRESSED, four bytes a pixel in base64: decode
 * at the size the cells show (the decoders' `max_pixels`), not the camera's.
 * 0, or -1 for no pixels or a write that failed.
 */
int fzn_gfx_kitty_draw_rgba(const uint8_t *rgba, unsigned w, unsigned h, unsigned cols, unsigned rows,
                            unsigned origin_row, unsigned origin_col, int z,
                            fzn_gfx_write_fn write_fn, void *ctx);

/*
 * Removes every image this program placed. Needed because a kitty image is
 * not made of cells: repainting the screen through curses puts text back
 * where the picture was and leaves the picture on top of it.
 */
int fzn_gfx_kitty_clear(fzn_gfx_write_fn write_fn, void *ctx);

#endif /* FZN_TERM_STICKER_DRAW_H */
