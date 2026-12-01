/*
 * term_gfx.h -- what this terminal can actually draw, asked rather than assumed.
 *
 * FUZZNET'S SINCE SEC 1584, the register's terminal graphics (sec 1070):
 * written by fuzzypickles for its terminal client, and any terminal client
 * of the node draws a sticker or a cover the same way. It takes pixels; a
 * decoder for them is the client's.
 *
 * fuzzypickles sec 15 names five ways to show a sticker in a terminal, best
 * first, and the whole point of the list is that a client picks the best one
 * the terminal really supports and degrades honestly the rest of the way
 * down. This module answers "which one", and nothing else: it does no
 * drawing (sticker_draw.h) and holds no picture.
 *
 * THE PATTERN IS fuzzypickles' tui/keys.h's, DELIBERATELY. One batched query at startup, a
 * device-attributes reply as the fence, a bounded timeout for the case where
 * nothing answers at all -- a pipe, TERM=dumb, a pty with no terminal behind
 * it. Probing the protocols one at a time would cost one round trip each,
 * which over ssh is what a user feels at startup; and assuming any of them
 * from $TERM is how a sticker comes to be drawn as several kilobytes of
 * escape sequence printed as text.
 *
 * The tiers, from fuzzypickles sec 15:
 *
 *   FZN_GFX_KITTY       kitty graphics protocol. RGBA PNG, so true alpha,
 *                       and z-index, which is the only thing that makes an
 *                       EFFECT sticker (drawn behind the text) possible.
 *   FZN_GFX_SIXEL       real pixels, but palette-indexed with no alpha, so
 *                       the compositing against the background is ours.
 *   FZN_GFX_HALFBLOCK   U+2580 with a truecolor foreground and background:
 *                       two pixels per cell, no protocol needed, works
 *                       almost everywhere. Preferred over libcaca wherever
 *                       truecolor exists, which fuzzypickles sec 15 is explicit about.
 *   FZN_GFX_CACA        libcaca, for 16-colour terminals only.
 *   FZN_GFX_DESCRIPTION the sticker's description string. Always available,
 *                       and what a pipe or a log gets.
 *
 * WHICH OF THOSE THIS BUILD CAN ACTUALLY EMIT is a separate question from
 * which the terminal supports, and the two are kept apart on purpose --
 * see FZN_GFX_BUILT below. Detection reports the terminal's real answer
 * whether or not we can use it, so the startup line can say "this terminal
 * speaks sixel, we are drawing half-blocks" rather than silently pretending
 * the terminal said no.
 */
#ifndef FZN_TERM_TERM_GFX_H
#define FZN_TERM_TERM_GFX_H

#include <stddef.h>

/* Ordered worst to best, so a comparison is a preference. */
typedef enum {
	FZN_GFX_DESCRIPTION = 0,
	FZN_GFX_CACA = 1,
	FZN_GFX_HALFBLOCK = 2,
	FZN_GFX_SIXEL = 3,
	FZN_GFX_KITTY = 4
} fzn_gfx_tier_t;

/*
 * What the terminal said. Every field is an ANSWER, not a guess: nothing here
 * is inferred from $TERM, which lies both ways (a tmux inside kitty, an
 * xterm-256color that is really foot).
 */
typedef struct {
	int kitty;     /* answered the kitty graphics query */
	int sixel;     /* listed attribute 4 in its device attributes */
	int truecolor; /* reported direct 24-bit colour */
	int colors;    /* palette entries, as ncurses reports them */
	/* Pixel size of one character cell, 0 when the terminal did not say.
	 * Used to keep a sticker's aspect ratio right: a half-block pixel is
	 * cell_w wide and cell_h/2 tall, and assuming those are equal squashes
	 * every sticker on a terminal whose cells are not exactly 1:2. */
	int cell_w, cell_h;
	/*
	 * The terminal's background colour, and whether it said. Three of the
	 * five tiers composite alpha themselves, and they composite against
	 * THIS -- guessing black is what puts a dark halo around every
	 * antialiased sticker on a light terminal, which looks like a bad
	 * sticker rather than like a wrong assumption. Asked with OSC 11, which
	 * most terminals answer; black stands in when they do not, because a
	 * terminal that will not say is overwhelmingly a dark one.
	 */
	int bg_known;
	unsigned char bg[3];
	/* Whether anything replied at all. Distinguishes "this terminal supports
	 * none of it" from "there is no terminal here", which are the same tier
	 * but not the same sentence to print. */
	int answered;
} fzn_gfx_caps_t;

/*
 * The tiers this build can emit. Kitty, half-blocks and the description are
 * implemented; sixel and libcaca are not, and the reasons are worth stating
 * because a missing bit here is the difference between a tier that degrades
 * and a tier that lies:
 *
 *   SIXEL needs a palette quantiser (sixel is palette-indexed and has no
 *   alpha, so both the quantisation and the compositing are ours) plus the
 *   terminal's cell geometry to size the image in pixels. Its only advantage
 *   over half-blocks is vertical resolution, and every terminal that speaks
 *   sixel also has truecolor, so the tier-down costs resolution and nothing
 *   else. Detection for it is real; when an encoder appears, this line is
 *   the only change needed.
 *
 *   CACA needs libcaca, which is a new runtime dependency on the client
 *   package (see DEPENDS in tui/Makefile) rather than a piece of code, and
 *   that is a packaging decision rather than one to make in passing. Until
 *   then a 16-colour terminal falls to the description, which is exactly
 *   what fuzzypickles sec 15 says that tier is for.
 */
#define FZN_GFX_BUILT \
  ((1u << FZN_GFX_KITTY) | (1u << FZN_GFX_HALFBLOCK) | (1u << FZN_GFX_DESCRIPTION))

/*
 * The best tier that this terminal supports AND `built` can emit.
 *
 * `built` is a parameter rather than a constant read from the header so the
 * table above and the tier-down below it can both be tested: the interesting
 * case is a terminal that supports something this build does not, and that
 * is unreachable if the mask is baked in. Callers pass FZN_GFX_BUILT.
 *
 * Pure. Never returns a tier outside `built`, and FZN_GFX_DESCRIPTION is
 * always a legal answer -- fuzzypickles sec 15 makes it the one that is always available.
 */
fzn_gfx_tier_t fzn_gfx_tier_select(const fzn_gfx_caps_t *caps, unsigned built);

/*
 * Asks the terminal what it can do and fills *out.
 *
 * Writes to out_fd and reads from in_fd, both of which must already be in
 * raw/cbreak mode with echo off -- this runs after the client's raw mode (fuzzypickles' fzp_kbd_enable()), which
 * has already consumed its own replies.
 *
 * `ncurses_colors` is COLORS, and `colorterm` is $COLORTERM or NULL. Both are
 * passed in rather than read here: the first is ncurses' business and the
 * second is the environment's, and a function that reaches for either is one
 * that cannot be exercised.
 *
 * Never blocks longer than timeout_ms, and that bound applies only to the
 * case where nothing answers -- a terminal that replies ends the wait as soon
 * as its device-attributes reply lands.
 */
void fzn_gfx_detect(int in_fd, int out_fd, int timeout_ms, int ncurses_colors,
                    const char *colorterm, fzn_gfx_caps_t *out);

/*
 * The reply parser, split out for the same reason fuzzypickles' keys.h splits its decoder
 * from its terminal I/O: staging a terminal that answers the graphics query
 * but not the colour one, or one whose replies arrive in the wrong order, is
 * a one-liner here and a flaky experiment against a live terminal.
 *
 * Additive -- fields are only ever set, never cleared -- so it may be called
 * repeatedly as more bytes arrive.
 */
void fzn_gfx_scan_reply(const unsigned char *buf, size_t len, fzn_gfx_caps_t *out);

/*
 * 1 once the device-attributes reply is present. That reply is the fence:
 * every terminal worth the name answers it, so its arrival means a missing
 * kitty or colour reply is a real "no" rather than a slow one.
 */
int fzn_gfx_reply_complete(const unsigned char *buf, size_t len);

/* A tier's name, for the startup line and for a diagnostic that has to say
 * which one it picked. Never NULL. */
const char *fzn_gfx_tier_name(fzn_gfx_tier_t tier);

#endif /* FZN_TERM_TERM_GFX_H */
