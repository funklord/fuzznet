/* sticker_draw.h, sec 1584: moved from fuzzypickles' tui/ (to its 714b0f51). */
#include "sticker_draw.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../local/rpc_err.h"

/* U+2580 UPPER HALF BLOCK. The glyph draw_qr already proves is available:
 * the terminal fills the top half with the foreground colour and the bottom
 * half with the background, which is what gets two pixels into one cell. */
static const char HALF_BLOCK[] = "\xe2\x96\x80";

void fzn_gfx_blend(const uint8_t px[4], const uint8_t bg[3], uint8_t out[3]) {
	unsigned a = px[3];
	for (int i = 0; i < 3; i++) {
		/* +127 rather than a truncating divide: rounding down here biases
		 * every partially transparent pixel toward the background, which
		 * across a whole antialiased outline reads as a dark halo. */
		out[i] = (uint8_t)((px[i] * a + bg[i] * (255u - a) + 127u) / 255u);
	}
}

void fzn_gfx_fit(unsigned img_w, unsigned img_h, unsigned max_cols, unsigned max_rows, int cell_w,
                 int cell_h, int cap_to_source, unsigned *out_cols, unsigned *out_rows) {
	if (cell_w <= 0 || cell_h <= 0) {
		/* The terminal did not report its cell size. 1:2 is the ratio
		 * draw_qr already assumes and is right for almost every font at
		 * almost every size; being wrong here tilts the aspect slightly, it
		 * does not break the picture. */
		cell_w = 1;
		cell_h = 2;
	}
	unsigned cols = max_cols, rows = max_rows;
	if (cap_to_source) {
		if (cols > img_w) cols = img_w;
		if (rows > (img_h + 1) / 2) rows = (img_h + 1) / 2;
	}
	if (cols == 0 || rows == 0 || img_w == 0 || img_h == 0) {
		*out_cols = 0;
		*out_rows = 0;
		return;
	}

	/* Widest that fits, then the height its aspect implies; if that is too
	 * tall, pin the height instead. Rounded rather than truncated at both
	 * steps, since a one-cell error on a picture twenty cells tall is a
	 * visible squash. */
	unsigned long long num = (unsigned long long)cols * (unsigned)cell_w * img_h;
	unsigned long long den = (unsigned long long)(unsigned)cell_h * img_w;
	unsigned want_rows = (unsigned)((num + den / 2) / den);
	if (want_rows == 0) want_rows = 1;
	if (want_rows <= rows) {
		*out_cols = cols;
		*out_rows = want_rows;
		return;
	}
	num = (unsigned long long)rows * (unsigned)cell_h * img_w;
	den = (unsigned long long)(unsigned)cell_w * img_h;
	unsigned want_cols = (unsigned)((num + den / 2) / den);
	if (want_cols == 0) want_cols = 1;
	if (want_cols > cols) want_cols = cols;
	*out_cols = want_cols;
	*out_rows = rows;
}

void fzn_gfx_scale(const uint8_t *src, unsigned src_w, unsigned src_h, uint8_t *dst,
                   unsigned dst_w, unsigned dst_h) {
	if (!dst_w || !dst_h || !src_w || !src_h) return;
	for (unsigned y = 0; y < dst_h; y++) {
		/* Sample from the middle of the destination pixel's footprint, not
		 * its corner: sampling at the corner shifts the whole picture half a
		 * source pixel up and left, which on a 24-row sticker crops a visible
		 * sliver off two edges. */
		unsigned sy = (unsigned)(((unsigned long long)y * 2 + 1) * src_h / (2ull * dst_h));
		if (sy >= src_h) sy = src_h - 1;
		for (unsigned x = 0; x < dst_w; x++) {
			unsigned sx = (unsigned)(((unsigned long long)x * 2 + 1) * src_w / (2ull * dst_w));
			if (sx >= src_w) sx = src_w - 1;
			memcpy(dst + ((size_t)y * dst_w + x) * 4, src + ((size_t)sy * src_w + sx) * 4, 4);
		}
	}
}

/* Appends into a bounded buffer, reporting overflow rather than truncating.
 * Every caller here treats a short buffer as a refusal to draw. */
static int append(char *out, size_t cap, size_t *n, const char *s, size_t len) {
	if (*n + len > cap) return -1;
	memcpy(out + *n, s, len);
	*n += len;
	return 0;
}

int fzn_gfx_halfblock_row(const uint8_t *top, const uint8_t *bot, unsigned w, const uint8_t bg[3],
                          char *out, size_t cap) {
	size_t n = 0;
	uint8_t last_fg[3], last_bg[3];
	int have_fg = 0, have_bg = 0;
	char sgr[32];

	for (unsigned x = 0; x < w; x++) {
		uint8_t fg[3], bk[3];
		fzn_gfx_blend(top + (size_t)x * 4, bg, fg);
		if (bot) fzn_gfx_blend(bot + (size_t)x * 4, bg, bk);
		else     memcpy(bk, bg, 3);   /* odd final row: the half below is just background */

		if (!have_fg || memcmp(fg, last_fg, 3) != 0) {
			int len = snprintf(sgr, sizeof(sgr), "\033[38;2;%u;%u;%um", fg[0], fg[1], fg[2]);
			if (append(out, cap, &n, sgr, (size_t)len) != 0) return -1;
			memcpy(last_fg, fg, 3);
			have_fg = 1;
		}
		if (!have_bg || memcmp(bk, last_bg, 3) != 0) {
			int len = snprintf(sgr, sizeof(sgr), "\033[48;2;%u;%u;%um", bk[0], bk[1], bk[2]);
			if (append(out, cap, &n, sgr, (size_t)len) != 0) return -1;
			memcpy(last_bg, bk, 3);
			have_bg = 1;
		}
		if (append(out, cap, &n, HALF_BLOCK, sizeof(HALF_BLOCK) - 1) != 0) return -1;
	}
	/* Hand the terminal back its own colours. Without this the pane's last
	 * sticker colour is what the next thing printed inherits, including the
	 * user's shell if the client exits from here. */
	if (append(out, cap, &n, "\033[0m", 4) != 0) return -1;
	return (int)n;
}

int fzn_gfx_halfblock_draw(const uint8_t *rgba, unsigned w, unsigned h, const uint8_t bg[3],
                           unsigned origin_row, unsigned origin_col, fzn_gfx_write_fn write_fn,
                           void *ctx) {
	/* Worst case per cell is two full SGR sequences and the glyph; sized for
	 * that so a row of entirely distinct colours still fits. */
	static char row[64 * 512];
	char pos[32];
	for (unsigned y = 0; y < h; y += 2) {
		const uint8_t *top = rgba + (size_t)y * w * 4;
		const uint8_t *bot = (y + 1 < h) ? rgba + (size_t)(y + 1) * w * 4 : NULL;
		int len = fzn_gfx_halfblock_row(top, bot, w, bg, row, sizeof(row));
		if (len < 0) return -1;
		int plen = snprintf(pos, sizeof(pos), "\033[%u;%uH", origin_row + y / 2, origin_col);
		if (write_fn(ctx, pos, (size_t)plen) != 0) return -1;
		if (write_fn(ctx, row, (size_t)len) != 0) return -1;
	}
	return 0;
}

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* Encodes up to 3 input bytes into 4 output characters. Returns the input
 * consumed. */
static size_t b64_triplet(const uint8_t *in, size_t avail, char out[4]) {
	uint32_t v = (uint32_t)in[0] << 16;
	if (avail > 1) v |= (uint32_t)in[1] << 8;
	if (avail > 2) v |= in[2];
	out[0] = B64[(v >> 18) & 0x3f];
	out[1] = B64[(v >> 12) & 0x3f];
	out[2] = avail > 1 ? B64[(v >> 6) & 0x3f] : '=';
	out[3] = avail > 2 ? B64[v & 0x3f] : '=';
	return avail > 3 ? 3 : avail;
}

/* The protocol's limit on one escape's payload. */
#define KITTY_CHUNK 4096

/* THE BYTES IN CHUNKS of KITTY_CHUNK base64 characters, the first escape
 * opening with `first_keys` and every one but the last saying m=1. */
static int kitty_send(const uint8_t *bytes, size_t len, const char *first_keys, unsigned origin_row,
                      unsigned origin_col, fzn_gfx_write_fn write_fn, void *ctx) {
	char pos[32];
	int plen = snprintf(pos, sizeof(pos), "\033[%u;%uH", origin_row, origin_col);
	if (write_fn(ctx, pos, (size_t)plen) != 0) return -1;

	char chunk[KITTY_CHUNK];
	char hdr[160];
	size_t off = 0;
	int first = 1;
	do {
		size_t used = 0;
		size_t taken = 0;
		while (used + 4 <= sizeof(chunk) && off + taken < len) {
			size_t avail = len - off - taken;
			taken += b64_triplet(bytes + off + taken, avail, chunk + used);
			used += 4;
		}
		off += taken;
		int more = off < len ? 1 : 0;
		int hlen;
		if (first) {
			hlen = snprintf(hdr, sizeof(hdr), "\033_G%s,m=%d;", first_keys, more);
			first = 0;
		} else {
			hlen = snprintf(hdr, sizeof(hdr), "\033_Gm=%d;", more);
		}
		if (hlen < 0 || (size_t)hlen >= sizeof(hdr)) return -1;
		if (write_fn(ctx, hdr, (size_t)hlen) != 0) return -1;
		if (used && write_fn(ctx, chunk, used) != 0) return -1;
		if (write_fn(ctx, "\033\\", 2) != 0) return -1;
		if (!more) break;
	} while (off < len);
	return 0;
}

int fzn_gfx_kitty_draw(const uint8_t *png, size_t png_len, unsigned cols, unsigned rows,
                       unsigned origin_row, unsigned origin_col, int z,
                       fzn_gfx_write_fn write_fn, void *ctx) {
	char keys[96];
	/* f=100: PNG, decoded by the terminal, so alpha survives -- the
	 * property that puts this tier at the top of fuzzypickles sec 15's list. */
	/* z is sent always, not only when it is non-zero: the terminal
	 * remembers nothing between placements, but a reader of this
	 * stream should not have to know the default to know what was
	 * meant. */
	snprintf(keys, sizeof(keys), "f=100,a=T,q=2,c=%u,r=%u,z=%d", cols, rows, z);
	return kitty_send(png, png_len, keys, origin_row, origin_col, write_fn, ctx);
}

int fzn_gfx_kitty_draw_rgba(const uint8_t *rgba, unsigned w, unsigned h, unsigned cols, unsigned rows,
                            unsigned origin_row, unsigned origin_col, int z,
                            fzn_gfx_write_fn write_fn, void *ctx) {
	char keys[128];
	/* f=32: RGBA, s and v its sides -- what a JPEG decoded here is, which
	 * has no PNG to send (fuzzypickles' 20261212T1335Z). */
	if (!rgba || !w || !h || (uint64_t)w * h > SIZE_MAX / 4u) return -1;
	snprintf(keys, sizeof(keys), "f=32,s=%u,v=%u,a=T,q=2,c=%u,r=%u,z=%d", w, h, cols, rows, z);
	return kitty_send(rgba, (size_t)w * h * 4u, keys, origin_row, origin_col, write_fn, ctx);
}

int fzn_gfx_kitty_clear(fzn_gfx_write_fn write_fn, void *ctx) {
	/* a=d,d=A: delete all placements and free the image data with them, so a
	 * log full of stickers does not accumulate in the terminal's memory. */
	static const char del[] = "\033_Ga=d,d=A,q=2\033\\";
	return write_fn(ctx, del, sizeof(del) - 1);
}
