/*
 * Unit tests for drawing a picture in a terminal (sec 1584; fuzzypickles
 * sec 15's tiers): what the terminal can draw, asked rather than assumed,
 * and each tier's encoder.
 *
 * Everything under test here is a pure function of its arguments, which is
 * why the tiers were built that way: the interesting cases are a terminal
 * that answers the graphics query and not the colour one, a device-attributes
 * reply whose parameters merely CONTAIN the digit that means sixel, and a
 * picture one pixel taller than the cells it has to fit in. Each is a few
 * lines here and a flaky experiment against a live terminal.
 *
 * Moved from fuzzypickles' tui/test/sticker_gfx_test.c (to its 714b0f51)
 * with the drawing; its PNG decoder's cases stayed with the decoder.
 */
#include "../sticker_draw.h"
#include "../term_gfx.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../../local/rpc_err.h"

static int failures = 0;

#define CHECK(cond)                                                   \
  do {                                                                \
    if (!(cond)) {                                                    \
      fprintf(stderr, "FAIL term_gfx_test.c:%d: %s\n", __LINE__, #cond);  \
      failures++;                                                     \
    }                                                                 \
  } while (0)

#define CHECK_STR(got, want)                                                            \
  do {                                                                                  \
    if (strcmp((got), (want)) != 0) {                                                   \
      fprintf(stderr, "FAIL term_gfx_test.c:%d: got [%s] want [%s]\n", __LINE__, (got),  \
              (want));                                                                  \
      failures++;                                                                       \
    }                                                                                   \
  } while (0)

/* ---- tier selection ---- */

/*
 * The whole point of the tier table: the best thing the terminal supports AND
 * this build can emit. The second half is what makes a terminal speaking
 * sixel land on half-blocks rather than on a tier that draws nothing, and it
 * is unreachable unless the built-mask is a parameter -- which is why it is
 * one.
 */
static void test_tier_selection(void) {
	const unsigned all = (1u << FZN_GFX_KITTY) | (1u << FZN_GFX_SIXEL) |
	                      (1u << FZN_GFX_HALFBLOCK) | (1u << FZN_GFX_CACA) |
	                      (1u << FZN_GFX_DESCRIPTION);
	fzn_gfx_caps_t c;

	/* Everything supported, everything built: the top tier wins. */
	memset(&c, 0, sizeof(c));
	c.kitty = c.sixel = c.truecolor = 1;
	c.colors = 256;
	CHECK(fzn_gfx_tier_select(&c, all) == FZN_GFX_KITTY);
	/* ...and with kitty missing from the build, the next one down. */
	CHECK(fzn_gfx_tier_select(&c, all & ~(1u << FZN_GFX_KITTY)) == FZN_GFX_SIXEL);
	/* This build, which has no sixel encoder. */
	CHECK(fzn_gfx_tier_select(&c, FZN_GFX_BUILT) == FZN_GFX_KITTY);

	/* A sixel terminal that does not speak kitty, against THIS build: sixel
	 * is detected, is not emittable, and half-blocks take it. */
	memset(&c, 0, sizeof(c));
	c.sixel = c.truecolor = 1;
	c.colors = 256;
	CHECK(fzn_gfx_tier_select(&c, all) == FZN_GFX_SIXEL);
	CHECK(fzn_gfx_tier_select(&c, FZN_GFX_BUILT) == FZN_GFX_HALFBLOCK);

	/* Truecolor and nothing else: fuzzypickles sec 15's half-block tier, which needs no
	 * protocol at all. */
	memset(&c, 0, sizeof(c));
	c.truecolor = 1;
	c.colors = 256;
	CHECK(fzn_gfx_tier_select(&c, FZN_GFX_BUILT) == FZN_GFX_HALFBLOCK);

	/* Sixel without truecolor. Half-blocks need 24-bit colour, so with no
	 * sixel encoder built this falls past them -- to libcaca where it exists,
	 * and to the description where it does not, which is this build. */
	memset(&c, 0, sizeof(c));
	c.sixel = 1;
	c.colors = 16;
	CHECK(fzn_gfx_tier_select(&c, all) == FZN_GFX_SIXEL);
	CHECK(fzn_gfx_tier_select(&c, all & ~(1u << FZN_GFX_SIXEL)) == FZN_GFX_CACA);
	CHECK(fzn_gfx_tier_select(&c, FZN_GFX_BUILT) == FZN_GFX_DESCRIPTION);

	/* A 16-colour terminal is exactly what fuzzypickles sec 15 reserves libcaca for. */
	memset(&c, 0, sizeof(c));
	c.colors = 16;
	CHECK(fzn_gfx_tier_select(&c, all) == FZN_GFX_CACA);
	/* ...and a monochrome one is below even that. */
	c.colors = 2;
	CHECK(fzn_gfx_tier_select(&c, all) == FZN_GFX_DESCRIPTION);

	/* Nothing answered: the always-available tier, which is the one a pipe
	 * and a log get. */
	memset(&c, 0, sizeof(c));
	CHECK(fzn_gfx_tier_select(&c, all) == FZN_GFX_DESCRIPTION);
	CHECK(fzn_gfx_tier_select(&c, FZN_GFX_BUILT) == FZN_GFX_DESCRIPTION);
}

/* ---- reply parsing ---- */

static void scan(const char *reply, fzn_gfx_caps_t *out) {
	memset(out, 0, sizeof(*out));
	fzn_gfx_scan_reply((const unsigned char *)reply, strlen(reply), out);
}

static void test_reply_full(void) {
	/* What a kitty-class terminal actually sends back to the batched query,
	 * in the order it was asked. */
	fzn_gfx_caps_t c;
	scan("\033_Gi=31;OK\033\\"
	     "\033P1+r524742=38\033\\"
	     "\033]11;rgb:1e1e/1e1e/2d2d\033\\"
	     "\033[6;21;10t"
	     "\033[?62;4;22c",
	     &c);
	CHECK(c.kitty == 1);
	CHECK(c.truecolor == 1);
	CHECK(c.sixel == 1);
	CHECK(c.answered == 1);
	CHECK(c.cell_w == 10);
	CHECK(c.cell_h == 21);
	CHECK(c.bg_known == 1);
	CHECK(c.bg[0] == 0x1e && c.bg[1] == 0x1e && c.bg[2] == 0x2d);
	CHECK(fzn_gfx_tier_select(&c, FZN_GFX_BUILT) == FZN_GFX_KITTY);
}

static void test_reply_plain_terminal(void) {
	/* Answers the fence and nothing else: a definite no to all of it, which
	 * is the case the fence exists to distinguish from a slow reply. */
	fzn_gfx_caps_t c;
	scan("\033[?62;22c", &c);
	CHECK(c.kitty == 0);
	CHECK(c.sixel == 0);
	CHECK(c.truecolor == 0);
	CHECK(c.bg_known == 0);
	CHECK(c.answered == 1);
	CHECK(fzn_gfx_tier_select(&c, FZN_GFX_BUILT) == FZN_GFX_DESCRIPTION);
}

static void test_reply_nothing(void) {
	/* A pipe, TERM=dumb, a pty with nothing behind it. */
	fzn_gfx_caps_t c;
	scan("", &c);
	CHECK(c.answered == 0);
	CHECK(fzn_gfx_tier_select(&c, FZN_GFX_BUILT) == FZN_GFX_DESCRIPTION);
}

static void test_reply_sixel_digit_traps(void) {
	/*
	 * The reason the device-attributes reply is parsed as a parameter list
	 * rather than searched for a "4". Attribute 14 is 8-bit interface
	 * architecture and attribute 24 is a terminal size; neither says sixel,
	 * and a substring search reports both as one.
	 */
	fzn_gfx_caps_t c;
	scan("\033[?62;14;24c", &c);
	CHECK(c.answered == 1);
	CHECK(c.sixel == 0);

	/* And the real thing still parses, in each position it can appear. */
	scan("\033[?4;6c", &c);
	CHECK(c.sixel == 1);
	scan("\033[?62;22;4c", &c);
	CHECK(c.sixel == 1);
}

static void test_reply_truecolor_traps(void) {
	fzn_gfx_caps_t c;

	/* A terminal that knows the request and has neither capability answers
	 * with a leading 0. That is a no, not a parse failure. */
	scan("\033P0+r524742\033\\\033[?62c", &c);
	CHECK(c.truecolor == 0);

	/*
	 * The reason only NAMES are compared. Here the hex of "RGB" appears as
	 * some other capability's VALUE; searching the reply for those digits
	 * would report direct colour on a terminal that never claimed it, and the
	 * result would be a screen of unreadable half-blocks on somebody else's
	 * machine.
	 */
	scan("\033P1+r736574=524742\033\\\033[?62c", &c);
	CHECK(c.truecolor == 0);

	/* Either capability name is enough, and either may come second. */
	scan("\033P1+r736574=31;5463=\033\\\033[?62c", &c);
	CHECK(c.truecolor == 1);
}

static void test_reply_kitty_refusal(void) {
	/* A terminal that implements the protocol but refused this image is not
	 * one to send a sticker to; only OK counts. */
	fzn_gfx_caps_t c;
	scan("\033_Gi=31;ENOENT:no such file\033\\\033[?62c", &c);
	CHECK(c.kitty == 0);
	CHECK(fzn_gfx_tier_select(&c, FZN_GFX_BUILT) == FZN_GFX_DESCRIPTION);
}

static void test_reply_osc11_short_form(void) {
	/* Components are one to four hex digits and scale by their own width.
	 * Reading the first two digits of "f" would make white nearly black. */
	fzn_gfx_caps_t c;
	scan("\033]11;rgb:f/f/f\033\\\033[?62c", &c);
	CHECK(c.bg_known == 1);
	CHECK(c.bg[0] == 255 && c.bg[1] == 255 && c.bg[2] == 255);

	scan("\033]11;rgb:ffff/ffff/ffff\007\033[?62c", &c);
	CHECK(c.bg_known == 1);
	CHECK(c.bg[0] == 255 && c.bg[1] == 255 && c.bg[2] == 255);
}

static void test_reply_fence(void) {
	/*
	 * The fence decides when to stop waiting. Until the device-attributes
	 * reply lands, a missing kitty answer might merely be a slow one -- which
	 * over ssh it routinely is.
	 */
	const char *partial = "\033_Gi=31;OK\033\\";
	const char *whole = "\033_Gi=31;OK\033\\\033[?62;4c";
	CHECK(fzn_gfx_reply_complete((const unsigned char *)partial, strlen(partial)) == 0);
	CHECK(fzn_gfx_reply_complete((const unsigned char *)whole, strlen(whole)) == 1);
	/* The cell-size reply is not a fence, though it is a CSI ending in a
	 * letter. */
	const char *cells = "\033[6;21;10t";
	CHECK(fzn_gfx_reply_complete((const unsigned char *)cells, strlen(cells)) == 0);
}

/*
 * Drives the real query loop against a socketpair standing in for the
 * terminal, exactly as keys_test does for the keyboard negotiation. The reply
 * is pre-loaded so this single-threaded test does not have to race the
 * function's own poll loop.
 *
 * Worth having on top of the parser tests above: the batching, the fence and
 * the timeout live in this function and in none of the pure ones.
 */
static void detect_against(const char *reply, size_t reply_len, int colours,
                           const char *colorterm, fzn_gfx_caps_t *out, char *sent,
                           size_t sent_cap) {
	int sv[2];
	memset(out, 0, sizeof(*out));
	sent[0] = '\0';
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
		failures++;
		return;
	}
	if (reply_len && write(sv[1], reply, reply_len) < 0) failures++;
	fzn_gfx_detect(sv[0], sv[0], 100, colours, colorterm, out);
	ssize_t got = read(sv[1], sent, sent_cap - 1);
	sent[got > 0 ? (size_t)got : 0] = '\0';
	close(sv[0]);
	close(sv[1]);
}

static void test_detect_batches_one_round_trip(void) {
	fzn_gfx_caps_t c;
	char sent[512];
	detect_against("\033[?62c", 6, 8, NULL, &c, sent, sizeof(sent));

	/* All of it goes out together. Probed one at a time this would cost four
	 * round trips before the first frame, which over ssh is the whole of a
	 * noticeable startup delay. */
	CHECK(strstr(sent, "\033_Gi=31") != NULL);  /* kitty graphics */
	CHECK(strstr(sent, "\033P+q524742") != NULL); /* RGB capability */
	CHECK(strstr(sent, "\033]11;?") != NULL);   /* background colour */
	CHECK(strstr(sent, "\033[16t") != NULL);    /* cell size */
	CHECK(strstr(sent, "\033[c") != NULL);      /* the fence */
	/* The fence goes last, or a terminal answering in order would have its
	 * later replies arrive after the wait had already ended. */
	CHECK(strstr(sent, "\033[c") > strstr(sent, "\033]11;?"));
}

static void test_detect_reads_a_real_answer(void) {
	fzn_gfx_caps_t c;
	char sent[512];
	detect_against("\033_Gi=31;OK\033\\\033[?62;4c", 20, 256, NULL, &c, sent, sizeof(sent));
	CHECK(c.kitty == 1);
	CHECK(c.sixel == 1);
	CHECK(c.answered == 1);
	CHECK(fzn_gfx_tier_select(&c, FZN_GFX_BUILT) == FZN_GFX_KITTY);
}

static void test_detect_survives_silence(void) {
	/* A pipe, TERM=dumb, a pty with nothing behind it. The bound applies to
	 * exactly this case, and the answer is the description tier -- which is
	 * what fuzzypickles sec 15 says a pipe and a log get. */
	fzn_gfx_caps_t c;
	char sent[512];
	detect_against(NULL, 0, 0, NULL, &c, sent, sizeof(sent));
	CHECK(c.answered == 0);
	CHECK(c.kitty == 0 && c.sixel == 0);
	CHECK(fzn_gfx_tier_select(&c, FZN_GFX_BUILT) == FZN_GFX_DESCRIPTION);

	/*
	 * ...but the two answers that need no round trip still stand. terminfo's
	 * direct-colour entry and $COLORTERM are both a yes on their own, so a
	 * terminal that ignores every query above still gets half-blocks rather
	 * than a description.
	 */
	detect_against(NULL, 0, 1 << 24, NULL, &c, sent, sizeof(sent));
	CHECK(c.truecolor == 1);
	CHECK(fzn_gfx_tier_select(&c, FZN_GFX_BUILT) == FZN_GFX_HALFBLOCK);

	detect_against(NULL, 0, 256, "truecolor", &c, sent, sizeof(sent));
	CHECK(c.truecolor == 1);
	detect_against(NULL, 0, 256, "24bit", &c, sent, sizeof(sent));
	CHECK(c.truecolor == 1);
	/* Anything else is not a claim of direct colour. */
	detect_against(NULL, 0, 256, "yes", &c, sent, sizeof(sent));
	CHECK(c.truecolor == 0);
}

/* ---- compositing ---- */

static void test_blend(void) {
	uint8_t out[3];
	const uint8_t black[3] = { 0, 0, 0 };
	const uint8_t white[3] = { 255, 255, 255 };

	const uint8_t opaque[4] = { 10, 20, 30, 255 };
	fzn_gfx_blend(opaque, white, out);
	CHECK(out[0] == 10 && out[1] == 20 && out[2] == 30);

	/* Fully transparent is the background exactly -- not "nearly", which is
	 * what a truncating divide gives and what shows as a seam around a
	 * sticker's edge. */
	const uint8_t clear[4] = { 255, 0, 0, 0 };
	fzn_gfx_blend(clear, white, out);
	CHECK(out[0] == 255 && out[1] == 255 && out[2] == 255);
	fzn_gfx_blend(clear, black, out);
	CHECK(out[0] == 0 && out[1] == 0 && out[2] == 0);

	/* Half alpha over black is half the colour, rounded. */
	const uint8_t half[4] = { 200, 100, 50, 128 };
	fzn_gfx_blend(half, black, out);
	CHECK(out[0] == 100 && out[1] == 50 && out[2] == 25);

	/* The same pixel over white lands halfway to white, which is the whole
	 * reason the background is a parameter rather than assumed black. */
	fzn_gfx_blend(half, white, out);
	CHECK(out[0] == 227 && out[1] == 177 && out[2] == 152);

	/*
	 * Rounded, not truncated. 3 at half alpha over black is 1.5, and every
	 * case above happens to land on the same byte either way -- so without
	 * this one the rounding could be deleted with every assertion still
	 * green, which across a whole antialiased outline is a visible darkening.
	 */
	const uint8_t faint[4] = { 3, 3, 3, 128 };
	fzn_gfx_blend(faint, black, out);
	CHECK(out[0] == 2 && out[1] == 2 && out[2] == 2);
}

/* ---- half-blocks ---- */

static void test_halfblock_row_exact(void) {
	/* One cell, two pixels: the top is the foreground and the bottom is the
	 * background of U+2580, which is what gets two pixels into one cell. */
	const uint8_t top[4] = { 255, 0, 0, 255 };
	const uint8_t bot[4] = { 0, 0, 255, 255 };
	const uint8_t bg[3] = { 0, 0, 0 };
	char out[256];
	int n = fzn_gfx_halfblock_row(top, bot, 1, bg, out, sizeof(out));
	CHECK(n > 0);
	out[n > 0 ? n : 0] = '\0';
	CHECK_STR(out, "\033[38;2;255;0;0m\033[48;2;0;0;255m\xe2\x96\x80\033[0m");
}

static void test_halfblock_row_alpha_and_odd_row(void) {
	const uint8_t bg[3] = { 30, 30, 45 };
	char out[256];

	/* A transparent top pixel composites to the terminal's background. */
	const uint8_t clear_top[4] = { 255, 255, 255, 0 };
	int n = fzn_gfx_halfblock_row(clear_top, NULL, 1, bg, out, sizeof(out));
	CHECK(n > 0);
	out[n > 0 ? n : 0] = '\0';
	CHECK_STR(out, "\033[38;2;30;30;45m\033[48;2;30;30;45m\xe2\x96\x80\033[0m");

	/*
	 * A missing bottom row -- an odd-height picture's last one -- is the
	 * background, NOT a repeat of the top pixel, which would draw the final
	 * pixel row of every such sticker at double height.
	 *
	 * The top pixel here is deliberately opaque and unlike the background:
	 * with the transparent one above, foreground and background composite to
	 * the same colour, so that case alone passes whichever the code picks.
	 */
	const uint8_t solid_top[4] = { 200, 10, 10, 255 };
	n = fzn_gfx_halfblock_row(solid_top, NULL, 1, bg, out, sizeof(out));
	CHECK(n > 0);
	out[n > 0 ? n : 0] = '\0';
	CHECK_STR(out, "\033[38;2;200;10;10m\033[48;2;30;30;45m\xe2\x96\x80\033[0m");
}

static void test_halfblock_row_suppresses_repeats(void) {
	/*
	 * A sticker is mostly flat regions and an SGR pair costs about 40 bytes
	 * per cell, which over ssh is felt. Two identical cells must cost one
	 * colour change, not two.
	 */
	const uint8_t top[8] = { 1, 2, 3, 255, 1, 2, 3, 255 };
	const uint8_t bot[8] = { 4, 5, 6, 255, 4, 5, 6, 255 };
	const uint8_t bg[3] = { 0, 0, 0 };
	char out[256];
	int n = fzn_gfx_halfblock_row(top, bot, 2, bg, out, sizeof(out));
	CHECK(n > 0);
	out[n > 0 ? n : 0] = '\0';
	CHECK_STR(out, "\033[38;2;1;2;3m\033[48;2;4;5;6m\xe2\x96\x80\xe2\x96\x80\033[0m");

	/* ...and a change is still emitted when the colour really changes. */
	const uint8_t top2[8] = { 1, 2, 3, 255, 9, 9, 9, 255 };
	n = fzn_gfx_halfblock_row(top2, bot, 2, bg, out, sizeof(out));
	CHECK(n > 0);
	out[n > 0 ? n : 0] = '\0';
	CHECK_STR(out,
	          "\033[38;2;1;2;3m\033[48;2;4;5;6m\xe2\x96\x80"
	          "\033[38;2;9;9;9m\xe2\x96\x80\033[0m");
}

static void test_halfblock_row_refuses_short_buffer(void) {
	/* Refusing beats truncating: half an SGR sequence is not half a picture,
	 * it is a terminal left in an unknown colour. */
	const uint8_t px[4] = { 1, 2, 3, 255 };
	const uint8_t bg[3] = { 0, 0, 0 };
	char out[8];
	CHECK(fzn_gfx_halfblock_row(px, px, 1, bg, out, sizeof(out)) == -1);
}

/* Collects everything an encoder writes, so a test can assert on exactly what
 * the terminal would have received. */
typedef struct {
	char buf[65536];
	size_t len;
	/*
	 * Which single write refuses, or -1 for none. ONE write rather than
	 * "every write from here on", because failing all of them is passed by
	 * code that ignores the result it was given and then trips over the next
	 * one anyway -- the abort has to be seen coming from the write it
	 * actually happened on.
	 */
	int fail_at;
	int writes;
} capture_t;

static int capture_write(void *ctx, const char *bytes, size_t len) {
	capture_t *c = ctx;
	if (c->fail_at >= 0 && c->writes == c->fail_at) { c->writes++; return -1; }
	c->writes++;
	if (c->len + len >= sizeof(c->buf)) return -1;
	memcpy(c->buf + c->len, bytes, len);
	c->len += len;
	c->buf[c->len] = '\0';
	return 0;
}

static void capture_init(capture_t *c) {
	memset(c, 0, sizeof(*c));
	c->fail_at = -1;
}

static void test_halfblock_draw_positions_every_row(void) {
	/*
	 * Two pixel rows per character row, each positioned absolutely. Absolute
	 * rather than relative because the pane this draws into does not start at
	 * column 1 and the terminal may scroll underneath.
	 */
	uint8_t rgba[4 * 4]; /* 1 wide, 4 tall */
	for (int i = 0; i < 4; i++) {
		rgba[i * 4 + 0] = (uint8_t)(i * 10);
		rgba[i * 4 + 1] = 0;
		rgba[i * 4 + 2] = 0;
		rgba[i * 4 + 3] = 255;
	}
	const uint8_t bg[3] = { 0, 0, 0 };
	capture_t cap;
	capture_init(&cap);
	CHECK(fzn_gfx_halfblock_draw(rgba, 1, 4, bg, 5, 12, capture_write, &cap) == 0);
	CHECK_STR(cap.buf,
	          "\033[5;12H\033[38;2;0;0;0m\033[48;2;10;0;0m\xe2\x96\x80\033[0m"
	          "\033[6;12H\033[38;2;20;0;0m\033[48;2;30;0;0m\xe2\x96\x80\033[0m");

	/*
	 * A terminal that stops accepting output is reported, not ignored: the
	 * caller has to put the log back rather than leave half a picture on the
	 * screen. Checked at each kind of write in turn -- the positioning and
	 * the row itself -- because a return value dropped on one of them is
	 * still caught by the other unless they are separated.
	 */
	capture_init(&cap);
	cap.fail_at = 0; /* the first position */
	CHECK(fzn_gfx_halfblock_draw(rgba, 1, 4, bg, 5, 12, capture_write, &cap) == -1);
	capture_init(&cap);
	cap.fail_at = 1; /* the first row's pixels */
	CHECK(fzn_gfx_halfblock_draw(rgba, 1, 4, bg, 5, 12, capture_write, &cap) == -1);
}

/* ---- fitting and scaling ---- */

static void test_fit(void) {
	unsigned cols = 0, rows = 0;

	/* A square sticker in an 80x24 pane, cells unreported so 1:2 is assumed:
	 * 48 cells wide by 24 rows is 48 by 48 half-block pixels. Square. */
	fzn_gfx_fit(240, 240, 80, 24, 0, 0, 1, &cols, &rows);
	CHECK(cols == 48 && rows == 24);

	/* Down only, for the tiers where a cell IS a pixel: asking for more cells
	 * than the source has pixels only duplicates them. */
	fzn_gfx_fit(10, 10, 80, 24, 0, 0, 1, &cols, &rows);
	CHECK(cols == 10 && rows == 5);

	/*
	 * The same rule where it bites on the COLUMNS. At the assumed 1:2 cell
	 * the width and height caps say the same thing, so the case above passes
	 * with either one alone -- it takes a cell that is not 1:2 to tell them
	 * apart. With 10x30 cells this picture is 30 cells by 10 rows; without a
	 * cap on the columns it comes out 45 wide, which is a 30-pixel image
	 * stretched across 45 cells.
	 */
	fzn_gfx_fit(30, 30, 80, 24, 10, 30, 1, &cols, &rows);
	CHECK(cols == 30 && rows == 10);

	/* kitty scales in real pixels, so it is not capped to the source and
	 * fills the pane instead. Same picture, same pane, different tier. */
	fzn_gfx_fit(10, 10, 80, 24, 0, 0, 0, &cols, &rows);
	CHECK(cols == 48 && rows == 24);

	/* A wide picture is limited by the columns rather than the rows. */
	fzn_gfx_fit(400, 100, 80, 24, 0, 0, 0, &cols, &rows);
	CHECK(cols == 80 && rows == 10);

	/*
	 * Cells that are not 1:2. A 10x30 cell is taller than the assumption, so
	 * the same square picture needs FEWER rows to stay square -- which is the
	 * entire reason the cell size is asked for.
	 */
	fzn_gfx_fit(240, 240, 80, 24, 10, 30, 0, &cols, &rows);
	CHECK(cols == 72 && rows == 24);

	/* No room at all is a refusal, not a one-cell picture. */
	fzn_gfx_fit(240, 240, 0, 24, 0, 0, 1, &cols, &rows);
	CHECK(cols == 0 && rows == 0);
}

static void test_scale(void) {
	/* 2x2 -> 4x4 replicates each source pixel into a 2x2 block. */
	uint8_t src[2 * 2 * 4] = {
		1, 0, 0, 255,  2, 0, 0, 255,
		3, 0, 0, 255,  4, 0, 0, 255,
	};
	uint8_t dst[4 * 4 * 4];
	memset(dst, 0xaa, sizeof(dst));
	fzn_gfx_scale(src, 2, 2, dst, 4, 4);
	CHECK(dst[0] == 1 && dst[4] == 1 && dst[8] == 2 && dst[12] == 2);
	CHECK(dst[16 * 2 + 0] == 3 && dst[16 * 2 + 8] == 4);

	/* Downscaling samples the middle of each destination pixel's footprint,
	 * so a 4x1 strip halved takes one from each half rather than both from
	 * the same end. */
	uint8_t strip[4 * 4] = {
		10, 0, 0, 255,  20, 0, 0, 255,  30, 0, 0, 255,  40, 0, 0, 255,
	};
	uint8_t half[2 * 4];
	fzn_gfx_scale(strip, 4, 1, half, 2, 1);
	CHECK(half[0] == 20 && half[4] == 40);

	/* Alpha travels with the colour: a transparent pixel stays transparent
	 * rather than being averaged into a fringe. */
	uint8_t clear[2 * 4] = { 255, 255, 255, 0, 1, 2, 3, 255 };
	uint8_t out2[2 * 4];
	fzn_gfx_scale(clear, 2, 1, out2, 2, 1);
	CHECK(out2[3] == 0 && out2[7] == 255);
}

/* ---- kitty transmission ---- */

static int b64_value(char c) {
	if (c >= 'A' && c <= 'Z') return c - 'A';
	if (c >= 'a' && c <= 'z') return c - 'a' + 26;
	if (c >= '0' && c <= '9') return c - '0' + 52;
	if (c == '+') return 62;
	if (c == '/') return 63;
	return -1;
}

/*
 * An independent base64 reader, written here rather than shared with the
 * encoder: a test that decodes with the encoder's own tables checks that the
 * code agrees with itself, which it always does.
 */
static size_t b64_decode(const char *in, size_t len, uint8_t *out, size_t cap) {
	size_t n = 0;
	/* Unsigned and masked: a signed accumulator overflows after four
	 * characters, which UBSan reports and which is the sort of thing a test
	 * is allowed to have exactly once. */
	unsigned acc = 0;
	int bits = 0;
	for (size_t i = 0; i < len; i++) {
		if (in[i] == '=') break;
		int v = b64_value(in[i]);
		if (v < 0) return (size_t)-1;
		acc = ((acc << 6) | (unsigned)v) & 0xffffffu;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			if (n >= cap) return (size_t)-1;
			out[n++] = (uint8_t)((acc >> bits) & 0xff);
		}
	}
	return n;
}

static void test_kitty_transmit(void) {
	/*
	 * A payload big enough to need several escapes -- the protocol caps one
	 * at 4096 base64 characters, and a picture is far larger than that, so
	 * the chunking is on the path every real sticker takes.
	 */
	static uint8_t png[10000];
	for (size_t i = 0; i < sizeof(png); i++) png[i] = (uint8_t)(i * 7 + (i >> 3));

	capture_t cap;
	capture_init(&cap);
	CHECK(fzn_gfx_kitty_draw(png, sizeof(png), 40, 20, 3, 7, FZN_GFX_Z_ABOVE_TEXT,
	                          capture_write, &cap) == 0);

	/* Positioned first, then the image at the cursor. */
	CHECK(strncmp(cap.buf, "\033[3;7H", 6) == 0);
	/* f=100 is the PNG going across untouched, which is what carries the
	 * alpha fuzzypickles sec 15 puts at the top of the list. */
	CHECK(strstr(cap.buf, "\033_Gf=100,a=T,q=2,c=40,r=20,z=0,m=1;") == cap.buf + 6);
	/* q=2 suppresses the reply. Without it the answer arrives as an APC
	 * string in the input stream, which fuzzypickles' keys.c does not decode and would
	 * type into whatever field has focus. */
	CHECK(strstr(cap.buf, "q=2") != NULL);

	/* Walk the escapes: reassemble the payload, check the chunk sizes and
	 * that exactly the last one says m=0. */
	uint8_t back[sizeof(png)];
	size_t back_len = 0;
	const char *p = cap.buf;
	int chunks = 0, saw_final = 0;
	while ((p = strstr(p, "\033_G")) != NULL) {
		const char *semi = strchr(p, ';');
		const char *st = strstr(p, "\033\\");
		CHECK(semi != NULL && st != NULL && semi < st);
		if (!semi || !st) break;
		size_t hdr_len = (size_t)(semi - p);
		char hdr[128];
		if (hdr_len >= sizeof(hdr)) hdr_len = sizeof(hdr) - 1;
		memcpy(hdr, p, hdr_len);
		hdr[hdr_len] = '\0';
		if (strstr(hdr, "m=0")) saw_final = 1;
		else CHECK(strstr(hdr, "m=1") != NULL);
		/* Every chunk but the last must be a continuation, so a final m=0
		 * in the middle would leave the terminal holding half an image. */
		CHECK(!saw_final || st + 2 >= cap.buf + cap.len);

		size_t payload = (size_t)(st - semi - 1);
		CHECK(payload <= 4096);
		size_t got = b64_decode(semi + 1, payload, back + back_len, sizeof(back) - back_len);
		CHECK(got != (size_t)-1);
		if (got == (size_t)-1) break;
		back_len += got;
		chunks++;
		p = st + 2;
	}
	CHECK(chunks > 1); /* the fixture is deliberately larger than one chunk */
	CHECK(saw_final == 1);
	CHECK(back_len == sizeof(png));
	CHECK(back_len == sizeof(png) && memcmp(back, png, sizeof(png)) == 0);

	/* Deleting is not optional: a kitty image is not made of cells, so
	 * repainting text does not cover it. */
	capture_init(&cap);
	CHECK(fzn_gfx_kitty_clear(capture_write, &cap) == 0);
	CHECK_STR(cap.buf, "\033_Ga=d,d=A,q=2\033\\");
}


/* FROM PIXELS (f=32), fuzzypickles' 20261212T1335Z: a decoded photograph
 * sent at its own resolution, its sides said, chunked as a PNG is, and the
 * pixels back whole; none refused. */
static void test_kitty_from_pixels(void) {
	static uint8_t rgba[50 * 40 * 4];
	for (size_t i = 0; i < sizeof(rgba); i++) rgba[i] = (uint8_t)(i * 13 + (i >> 5));

	capture_t cap;
	capture_init(&cap);
	CHECK(fzn_gfx_kitty_draw_rgba(rgba, 50, 40, 12, 6, 2, 5, FZN_GFX_Z_ABOVE_TEXT, capture_write, &cap) == 0);
	CHECK(strncmp(cap.buf, "\033[2;5H", 6) == 0);
	CHECK(strstr(cap.buf, "\033_Gf=32,s=50,v=40,a=T,q=2,c=12,r=6,z=0,m=1;") == cap.buf + 6);

	uint8_t back[sizeof(rgba)];
	size_t back_len = 0;
	const char *p = cap.buf;
	int chunks = 0;
	while ((p = strstr(p, "\033_G")) != NULL) {
		const char *semi = strchr(p, ';');
		const char *st = strstr(p, "\033\\");
		if (!semi || !st || semi > st) break;
		size_t got = b64_decode(semi + 1, (size_t)(st - semi - 1), back + back_len, sizeof(back) - back_len);
		if (got == (size_t)-1) break;
		back_len += got;
		chunks++;
		p = st + 2;
	}
	CHECK(chunks > 1);
	CHECK(back_len == sizeof(rgba) && memcmp(back, rgba, sizeof(rgba)) == 0);

	capture_init(&cap);
	CHECK(fzn_gfx_kitty_draw_rgba(NULL, 50, 40, 12, 6, 2, 5, 0, capture_write, &cap) == -1);
	CHECK(fzn_gfx_kitty_draw_rgba(rgba, 0, 40, 12, 6, 2, 5, 0, capture_write, &cap) == -1);
	CHECK(cap.len == 0);
}

static void test_the_stacking_order_reaches_the_terminal(void) {
	/*
	 * The z-index is the only thing that can put a sticker BEHIND the
	 * conversation (fuzzypickles sec 15's effect kind), and it lives in one field of one
	 * escape. If it is dropped, or sent on a continuation chunk where the
	 * protocol ignores it, the picture silently covers the text instead of
	 * playing under it -- which looks like a pop-up rather than like a bug.
	 */
	static const uint8_t png[] = {
		  0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n',
		  0, 0, 0, 13, 'I', 'H', 'D', 'R', 0, 0, 0, 4, 0, 0, 0, 4, 8, 2, 0, 0, 0,
	};
	capture_t cap;

	/* capture_init, NOT memset: fail_at is -1 for "inject nothing", so a
	 * zeroed struct fails the very first write and every assertion below it
	 * reports on a draw that never happened. fuzzypickles sec 14 already has
	 * this fault injector getting a test wrong once; it got this one too. */
	capture_init(&cap);
	CHECK(fzn_gfx_kitty_draw(png, sizeof(png), 10, 5, 2, 3, FZN_GFX_Z_BEHIND_TEXT, capture_write,
	                          &cap) == 0);
	CHECK(strstr(cap.buf, "z=-1") != NULL);
	/* On the escape that carries the placement, a=T, and not a later one. */
	CHECK(strstr(cap.buf, "a=T") != NULL);
	CHECK(strstr(cap.buf, "z=-1") > strstr(cap.buf, "a=T"));

	capture_init(&cap);
	CHECK(fzn_gfx_kitty_draw(png, sizeof(png), 10, 5, 2, 3, FZN_GFX_Z_ABOVE_TEXT, capture_write,
	                          &cap) == 0);
	CHECK(strstr(cap.buf, "z=0") != NULL);
	CHECK(strstr(cap.buf, "z=-1") == NULL);

	/*
	 * The two constants are not the same thing. One sign error turns every
	 * effect sticker into a pop-up, silently, so it is worth a line rather
	 * than trusting the names.
	 */
	CHECK(FZN_GFX_Z_BEHIND_TEXT < 0);
	CHECK(FZN_GFX_Z_ABOVE_TEXT >= 0);
	/* And never past the protocol's second threshold, below which the image
	 * goes under the cell BACKGROUND and an opaque one hides it entirely. */
	CHECK(FZN_GFX_Z_BEHIND_TEXT > (-2147483647 - 1) / 2);
}

int main(void) {
	test_tier_selection();
	test_reply_full();
	test_reply_plain_terminal();
	test_reply_nothing();
	test_reply_sixel_digit_traps();
	test_reply_truecolor_traps();
	test_reply_kitty_refusal();
	test_reply_osc11_short_form();
	test_reply_fence();
	test_detect_batches_one_round_trip();
	test_detect_reads_a_real_answer();
	test_detect_survives_silence();
	test_blend();
	test_halfblock_row_exact();
	test_halfblock_row_alpha_and_odd_row();
	test_halfblock_row_suppresses_repeats();
	test_halfblock_row_refuses_short_buffer();
	test_halfblock_draw_positions_every_row();
	test_fit();
	test_scale();
	test_kitty_transmit();
	test_kitty_from_pixels();
	test_the_stacking_order_reaches_the_terminal();

	if (failures) {
		fprintf(stderr, "%d failure(s)\n", failures);
		return 1;
	}
	printf("term_gfx_test: all checks passed\n");
	return 0;
}
