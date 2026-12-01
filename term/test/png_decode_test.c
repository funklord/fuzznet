/*
 * Unit tests for a terminal client's PNG decoder (png_decode.h, sec 1587),
 * and for a decoded picture drawn through the encoders (sec 1584).
 *
 * Moved from fuzzypickles' tui/test/sticker_gfx_test.c (to its 2ccfa361)
 * with the decoder: a PNG using every scanline filter, a palette, a colour
 * key, the refusals, a mutated file, and one picture from bytes to cells.
 *
 * The PNG fixtures are built byte by byte -- real zlib streams, real CRCs --
 * rather than checked in as binaries nobody can read or change, so a test
 * can say "this image is a red pixel and a transparent one" in a form the
 * next person can edit.
 */
#include "../png_decode.h"
#include "../sticker_draw.h"
#include "../term_gfx.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../local/rpc_err.h"

static int failures = 0;

#define CHECK(cond)                                                   \
  do {                                                                \
    if (!(cond)) {                                                    \
      fprintf(stderr, "FAIL png_decode_test.c:%d: %s\n", __LINE__, #cond);  \
      failures++;                                                     \
    }                                                                 \
  } while (0)

#define CHECK_STR(got, want)                                                            \
  do {                                                                                  \
    if (strcmp((got), (want)) != 0) {                                                   \
      fprintf(stderr, "FAIL png_decode_test.c:%d: got [%s] want [%s]\n", __LINE__, (got),  \
              (want));                                                                  \
      failures++;                                                                       \
    }                                                                                   \
  } while (0)

/* ---- half-blocks ---- */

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

/* ---- PNG fixtures, built here rather than checked in ---- */

static void put32(uint8_t *p, uint32_t v) {
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

static uint32_t crc32_of(const uint8_t *data, size_t len) {
	uint32_t crc = 0xffffffffu;
	for (size_t i = 0; i < len; i++) {
		crc ^= data[i];
		for (int k = 0; k < 8; k++) crc = (crc >> 1) ^ (0xedb88320u & (uint32_t)(-(int32_t)(crc & 1)));
	}
	return crc ^ 0xffffffffu;
}

/* Appends one chunk, with the CRC a real PNG carries -- so these fixtures are
 * files any other tool would also read, even though this decoder does not
 * check it (see png_decode.h on why). */
static size_t add_chunk(uint8_t *out, size_t off, const char *type, const uint8_t *data,
                        size_t len) {
	put32(out + off, (uint32_t)len);
	memcpy(out + off + 4, type, 4);
	if (len) memcpy(out + off + 8, data, len);
	put32(out + off + 8 + len, crc32_of(out + off + 4, len + 4));
	return off + 12 + len;
}

/*
 * A zlib stream of STORED deflate blocks. Stored rather than compressed
 * because miniz is compiled here without its compressor (a reader needs only to
 * read), and a stored block is four bytes of header -- which keeps the
 * fixture something a reader can follow.
 */
static size_t zlib_stored(const uint8_t *raw, size_t len, uint8_t *out) {
	size_t n = 0;
	out[n++] = 0x78; /* CM=8, CINFO=7 */
	out[n++] = 0x01; /* FCHECK such that the header is a multiple of 31 */
	size_t off = 0;
	do {
		size_t block = len - off > 65535 ? 65535 : len - off;
		out[n++] = (off + block >= len) ? 1 : 0;
		out[n++] = (uint8_t)(block & 0xff);
		out[n++] = (uint8_t)(block >> 8);
		out[n++] = (uint8_t)(~block & 0xff);
		out[n++] = (uint8_t)((~block >> 8) & 0xff);
		memcpy(out + n, raw + off, block);
		n += block;
		off += block;
	} while (off < len);

	uint32_t a = 1, b = 0;
	for (size_t i = 0; i < len; i++) {
		a = (a + raw[i]) % 65521;
		b = (b + a) % 65521;
	}
	put32(out + n, (b << 16) | a);
	return n + 4;
}

/* Assembles a whole PNG: signature, IHDR, optional PLTE/tRNS, IDAT, IEND. */
static size_t make_png(uint8_t *out, unsigned w, unsigned h, unsigned depth, unsigned colour,
                       unsigned interlace, const uint8_t *plte, size_t plte_len,
                       const uint8_t *trns, size_t trns_len, const uint8_t *raw, size_t raw_len) {
	static const uint8_t sig[8] = { 0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n' };
	memcpy(out, sig, 8);
	size_t off = 8;

	uint8_t ihdr[13];
	put32(ihdr, w);
	put32(ihdr + 4, h);
	ihdr[8] = (uint8_t)depth;
	ihdr[9] = (uint8_t)colour;
	ihdr[10] = 0;
	ihdr[11] = 0;
	ihdr[12] = (uint8_t)interlace;
	off = add_chunk(out, off, "IHDR", ihdr, sizeof(ihdr));
	if (plte) off = add_chunk(out, off, "PLTE", plte, plte_len);
	if (trns) off = add_chunk(out, off, "tRNS", trns, trns_len);

	static uint8_t z[1 << 20];
	size_t zlen = zlib_stored(raw, raw_len, z);
	off = add_chunk(out, off, "IDAT", z, zlen);
	return add_chunk(out, off, "IEND", NULL, 0);
}

static void test_png_rgba(void) {
	/* 2x2 RGBA, filter 0 on both rows. The transparent pixel is the one that
	 * matters: it is what the half-block tier composites against the
	 * terminal's background. */
	const uint8_t raw[] = {
		0, 255, 0, 0, 255,  0, 255, 0, 255,
		0, 0, 0, 255, 255,  9, 9, 9, 0,
	};
	static uint8_t png[4096];
	size_t len = make_png(png, 2, 2, 8, 6, 0, NULL, 0, NULL, 0, raw, sizeof(raw));

	fzn_png_t img;
	const char *why = "unset";
	CHECK(fzn_png_decode(png, len, 1 << 20, &img, &why) == FZN_RPC_OK);
	CHECK(why == NULL);
	CHECK(img.w == 2 && img.h == 2);
	CHECK(img.rgba[0] == 255 && img.rgba[1] == 0 && img.rgba[2] == 0 && img.rgba[3] == 255);
	CHECK(img.rgba[4] == 0 && img.rgba[5] == 255 && img.rgba[6] == 0 && img.rgba[7] == 255);
	CHECK(img.rgba[8] == 0 && img.rgba[9] == 0 && img.rgba[10] == 255 && img.rgba[11] == 255);
	CHECK(img.rgba[15] == 0); /* the transparent one */
	fzn_png_free(&img);

	unsigned w = 0, h = 0;
	CHECK(fzn_png_probe(png, len, &w, &h, &why) == FZN_RPC_OK);
	CHECK(w == 2 && h == 2);
}

static void test_png_filters(void) {
	/*
	 * Every scanline filter a real encoder emits. This is the half of the
	 * decoder that a fixture using filter 0 throughout never touches -- and
	 * a wrong Paeth predictor produces a picture that is recognisably the
	 * sticker with its colours smeared, which is exactly the failure that
	 * survives a glance.
	 */
	const uint8_t raw[] = {
		/* row 0, None:  (10,20,30) (40,50,60) */
		0, 10, 20, 30, 40, 50, 60,
		/* row 1, Sub: each pixel adds the one to its left */
		1, 1, 1, 1, 2, 2, 2,
		/* row 2, Up: adds the reconstructed row above */
		2, 0, 0, 0, 1, 1, 1,
		/* row 3, Average: adds (left + above) / 2 */
		3, 0, 0, 0, 0, 0, 0,
		/* row 4, Paeth */
		4, 0, 0, 0, 0, 0, 0,
	};
	static uint8_t png[4096];
	size_t len = make_png(png, 2, 5, 8, 2, 0, NULL, 0, NULL, 0, raw, sizeof(raw));

	fzn_png_t img;
	const char *why = "unset";
	CHECK(fzn_png_decode(png, len, 1 << 20, &img, &why) == FZN_RPC_OK);
	CHECK(img.w == 2 && img.h == 5);

	const uint8_t want[5][6] = {
		{ 10, 20, 30, 40, 50, 60 },  /* None */
		{ 1, 1, 1, 3, 3, 3 },        /* Sub: 1,1,1 then +2 each */
		{ 1, 1, 1, 4, 4, 4 },        /* Up: previous row + 0 / +1 */
		{ 0, 0, 0, 2, 2, 2 },        /* Average: (0+1)/2 = 0, then (0+4)/2 = 2 */
		{ 0, 0, 0, 2, 2, 2 },        /* Paeth */
	};
	for (unsigned y = 0; y < 5; y++) {
		for (unsigned x = 0; x < 2; x++) {
			const uint8_t *px = img.rgba + ((size_t)y * 2 + x) * 4;
			CHECK(px[0] == want[y][x * 3 + 0]);
			CHECK(px[1] == want[y][x * 3 + 1]);
			CHECK(px[2] == want[y][x * 3 + 2]);
			CHECK(px[3] == 255); /* no alpha channel means opaque */
		}
	}
	fzn_png_free(&img);
}

static void test_png_palette(void) {
	/* A palette image with tRNS -- what an imported pack's smaller renditions
	 * routinely are, and the case where alpha lives in a side table rather
	 * than in the pixels. */
	const uint8_t plte[] = { 255, 0, 0, 0, 255, 0, 0, 0, 255 };
	const uint8_t trns[] = { 255, 0 }; /* entry 0 opaque, entry 1 invisible */
	const uint8_t raw[] = { 0, 0, 1, 2 };
	static uint8_t png[4096];
	size_t len = make_png(png, 3, 1, 8, 3, 0, plte, sizeof(plte), trns, sizeof(trns), raw,
	                       sizeof(raw));

	fzn_png_t img;
	const char *why = "unset";
	CHECK(fzn_png_decode(png, len, 1 << 20, &img, &why) == FZN_RPC_OK);
	CHECK(img.rgba[0] == 255 && img.rgba[3] == 255);
	CHECK(img.rgba[4 + 1] == 255 && img.rgba[4 + 3] == 0);
	/* An entry past the end of tRNS is opaque, which is what the spec says
	 * and not what a zero-filled table would give. */
	CHECK(img.rgba[8 + 2] == 255 && img.rgba[8 + 3] == 255);
	fzn_png_free(&img);

	/* An index the palette does not have is refused rather than read past. */
	const uint8_t bad_raw[] = { 0, 7 };
	len = make_png(png, 1, 1, 8, 3, 0, plte, sizeof(plte), NULL, 0, bad_raw, sizeof(bad_raw));
	CHECK(fzn_png_decode(png, len, 1 << 20, &img, &why) == FZN_RPC_ERR_MALFORMED);
	CHECK_STR(why, "palette index out of range");
}

static void test_png_grey_alpha_and_colour_key(void) {
	/* Greyscale + alpha. */
	const uint8_t raw[] = { 0, 200, 128 };
	static uint8_t png[4096];
	size_t len = make_png(png, 1, 1, 8, 4, 0, NULL, 0, NULL, 0, raw, sizeof(raw));
	fzn_png_t img;
	const char *why = "unset";
	CHECK(fzn_png_decode(png, len, 1 << 20, &img, &why) == FZN_RPC_OK);
	CHECK(img.rgba[0] == 200 && img.rgba[1] == 200 && img.rgba[2] == 200 && img.rgba[3] == 128);
	fzn_png_free(&img);

	/* Truecolour with a tRNS colour key: one exact colour is transparent.
	 * Without it a sticker's cut-out background composites as a solid block. */
	const uint8_t key[] = { 0, 255, 0, 0, 0, 255 }; /* magenta-free: (255,0,255) */
	const uint8_t rgb_raw[] = { 0, 255, 0, 255, 1, 2, 3 };
	len = make_png(png, 2, 1, 8, 2, 0, NULL, 0, key, sizeof(key), rgb_raw, sizeof(rgb_raw));
	CHECK(fzn_png_decode(png, len, 1 << 20, &img, &why) == FZN_RPC_OK);
	CHECK(img.rgba[3] == 0);   /* the keyed pixel */
	CHECK(img.rgba[7] == 255); /* everything else */
	fzn_png_free(&img);
}

static void test_png_refusals(void) {
	/*
	 * Each of these is a real PNG that this decoder will not read, and each
	 * gets a reason of its own. Telling a user "malformed" about a perfectly
	 * valid interlaced file is fuzzypickles sec 14's diagnostic-naming-the-wrong-cause,
	 * and it sends them looking at the pack instead of at the client.
	 */
	static uint8_t png[4096];
	fzn_png_t img;
	const char *why = "unset";
	const uint8_t raw[] = { 0, 1, 2, 3 };

	size_t len = make_png(png, 1, 1, 8, 2, 1, NULL, 0, NULL, 0, raw, 4);
	CHECK(fzn_png_decode(png, len, 1 << 20, &img, &why) == FZN_RPC_ERR_MALFORMED);
	CHECK_STR(why, "interlaced");

	len = make_png(png, 1, 1, 16, 2, 0, NULL, 0, NULL, 0, raw, 4);
	CHECK(fzn_png_decode(png, len, 1 << 20, &img, &why) == FZN_RPC_ERR_MALFORMED);
	CHECK_STR(why, "not 8 bits per sample");

	len = make_png(png, 1, 1, 8, 9, 0, NULL, 0, NULL, 0, raw, 4);
	CHECK(fzn_png_decode(png, len, 1 << 20, &img, &why) == FZN_RPC_ERR_MALFORMED);
	CHECK_STR(why, "unknown colour type");

	/* Not a PNG at all -- which is what the kitty tier's probe stands in
	 * front of, so a terminal is never handed a rendition that lied about
	 * its format. */
	const uint8_t webp[] = "RIFF\0\0\0\0WEBPVP8 ";
	CHECK(fzn_png_decode(webp, sizeof(webp), 1 << 20, &img, &why) == FZN_RPC_ERR_MALFORMED);
	CHECK_STR(why, "not a PNG");
	unsigned w, h;
	CHECK(fzn_png_probe(webp, sizeof(webp), &w, &h, &why) == FZN_RPC_ERR_MALFORMED);

	/*
	 * A pixel count past the ceiling is refused rather than allocated. The
	 * dimensions come out of the file, so without this the pack decides how
	 * much memory this host takes -- and the refusal must come BEFORE the
	 * allocation, which is why the fixture's header claims a size its data
	 * could never fill.
	 */
	len = make_png(png, 4000, 4000, 8, 6, 0, NULL, 0, NULL, 0, raw, 4);
	CHECK(fzn_png_decode(png, len, 1024, &img, &why) == FZN_RPC_ERR_BUFFER_TOO_SMALL);
	CHECK_STR(why, "too large to draw");

	/* Truncated: the header is fine and the data is not there. */
	len = make_png(png, 2, 2, 8, 6, 0, NULL, 0, NULL, 0, raw, 4);
	CHECK(fzn_png_decode(png, len, 1 << 20, &img, &why) == FZN_RPC_ERR_MALFORMED);
	CHECK_STR(why, "corrupt compressed data");

	/* No IEND: a file that stops in the middle, which is what a partial
	 * fetch or a truncated write leaves behind. */
	len = make_png(png, 2, 2, 8, 6, 0, NULL, 0, NULL, 0, raw, 4);
	CHECK(fzn_png_decode(png, len - 12, 1 << 20, &img, &why) == FZN_RPC_ERR_MALFORMED);
	CHECK_STR(why, "truncated PNG");
}

/*
 * The path a real sticker takes at the half-block tier, end to end: a PNG
 * comes out of a pack, is decoded, is fitted to a pane, is scaled and is
 * drawn. Asserted on the OUTPUT COLOURS rather than on "something was
 * written", because an all-background picture is exactly what a broken
 * decoder or a scaler that never sampled produces -- and it would still
 * write plenty of bytes.
 */
static void test_end_to_end_halfblock(void) {
	/* 4x4: red on the top half, blue on the bottom, fully opaque. */
	uint8_t raw[4 * (1 + 4 * 4)];
	size_t n = 0;
	for (unsigned y = 0; y < 4; y++) {
		raw[n++] = 0;
		for (unsigned x = 0; x < 4; x++) {
			raw[n++] = y < 2 ? 255 : 0;
			raw[n++] = 0;
			raw[n++] = y < 2 ? 0 : 255;
			raw[n++] = 255;
		}
	}
	static uint8_t png[4096];
	size_t len = make_png(png, 4, 4, 8, 6, 0, NULL, 0, NULL, 0, raw, n);

	fzn_png_t img;
	const char *why = "unset";
	CHECK(fzn_png_decode(png, len, 1 << 20, &img, &why) == FZN_RPC_OK);

	unsigned cols = 0, rows = 0;
	fzn_gfx_fit(img.w, img.h, 80, 24, 0, 0, 1, &cols, &rows);
	CHECK(cols == 4 && rows == 2);

	uint8_t scaled[4 * 4 * 4];
	fzn_gfx_scale(img.rgba, img.w, img.h, scaled, cols, rows * 2);

	const uint8_t bg[3] = { 0, 0, 0 };
	capture_t cap;
	capture_init(&cap);
	CHECK(fzn_gfx_halfblock_draw(scaled, cols, rows * 2, bg, 1, 1, capture_write, &cap) == 0);

	/* The top character row is red over red; the bottom is blue over blue.
	 * Both colours must appear, or the picture drew as one flat block. */
	CHECK(strstr(cap.buf, "\033[1;1H\033[38;2;255;0;0m\033[48;2;255;0;0m") == cap.buf);
	CHECK(strstr(cap.buf, "\033[2;1H\033[38;2;0;0;255m\033[48;2;0;0;255m") != NULL);
	/* Four cells per row, two rows. */
	size_t blocks = 0;
	for (const char *p = cap.buf; (p = strstr(p, "\xe2\x96\x80")) != NULL; p += 3) blocks++;
	CHECK(blocks == 8);
	fzn_png_free(&img);
}

/*
 * An empty IDAT first, then the real one (fuzzypickles sec 279). Legal PNG, and the
 * first chunk found nothing allocated -- memcpy reached a NULL destination,
 * which UBSan names; here it must simply decode.
 */
static void test_png_empty_idat_first(void) {
	static uint8_t ok[4096];
	const uint8_t ga[] = {0, 200, 100};
	const size_t ok_len = make_png(ok, 1, 1, 8, 4, 0, NULL, 0, NULL, 0, ga, sizeof(ga));
	/* Signature and IHDR are the first 33 bytes; splice an empty IDAT after. */
	static uint8_t png[4096];
	memcpy(png, ok, 33);
	size_t off = add_chunk(png, 33, "IDAT", NULL, 0);
	memcpy(png + off, ok + 33, ok_len - 33);
	off += ok_len - 33;
	fzn_png_t img;
	const char *why = "unset";
	CHECK(fzn_png_decode(png, off, 1 << 20, &img, &why) == FZN_RPC_OK);
	CHECK(why == NULL && img.w == 1 && img.h == 1 && img.rgba[3] == 100);
	if (why == NULL) fzn_png_free(&img);
}

/*
 * THE DECODER SURVIVES A HOSTILE PNG (fuzzypickles sec 279). Sticker art comes from a
 * peer's pack, and png_decode.h says the bounds checks are what stand in
 * front of a well-formed pack built by someone hostile -- so they are fed
 * mutated PNGs, seeded and reproducible as core's fuzzers are
 * (FZP_FUZZ_SEED, FZP_FUZZ_ITERS). Every answer must be a picture inside
 * its ceiling or a refusal with a reason; under SANITIZE=1 it must also
 * stay inside its buffers.
 */
static uint64_t png_rng = 0x5eed9e6ULL;
static uint64_t png_rnd(void) {
	png_rng ^= png_rng >> 12;
	png_rng ^= png_rng << 25;
	png_rng ^= png_rng >> 27;
	return png_rng * 0x2545F4914F6CDD1DULL;
}

static void test_png_survives_mutation(void) {
	const char *seed_env = getenv("FZP_FUZZ_SEED");
	const char *iters_env = getenv("FZP_FUZZ_ITERS");
	if (seed_env) png_rng = strtoull(seed_env, NULL, 0) | 1;
	const size_t iters = iters_env ? (size_t)strtoull(iters_env, NULL, 0) : 20000;

	/* Seeds across the decoder's paths: RGBA, filtered RGB rows, a palette
	 * with transparency, grey with alpha. */
	static uint8_t seeds[4][4096];
	size_t seed_len[4];
	const uint8_t rgba[] = {0, 255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 0, 255, 255, 9, 9, 9, 0};
	seed_len[0] = make_png(seeds[0], 2, 2, 8, 6, 0, NULL, 0, NULL, 0, rgba, sizeof(rgba));
	uint8_t rgb[5 * 7];
	for (size_t i = 0; i < sizeof(rgb); i++) rgb[i] = (uint8_t)(i % 7 == 0 ? (i / 7) % 5 : i * 13);
	seed_len[1] = make_png(seeds[1], 2, 5, 8, 2, 0, NULL, 0, NULL, 0, rgb, sizeof(rgb));
	const uint8_t plte[] = {255, 0, 0, 0, 255, 0, 0, 0, 255};
	const uint8_t trns[] = {255, 128};
	const uint8_t pal[] = {0, 0, 1, 2};
	seed_len[2] = make_png(seeds[2], 3, 1, 8, 3, 0, plte, sizeof(plte), trns, sizeof(trns), pal,
	                       sizeof(pal));
	const uint8_t ga[] = {0, 200, 100};
	seed_len[3] = make_png(seeds[3], 1, 1, 8, 4, 0, NULL, 0, NULL, 0, ga, sizeof(ga));

	static uint8_t buf[8192];
	const size_t ceiling = 1u << 16;
	int decoded = 0;
	for (size_t it = 0; it < iters; it++) {
		const size_t k = (size_t)(png_rnd() % 4);
		size_t n = seed_len[k];
		memcpy(buf, seeds[k], n);
		switch (png_rnd() % 4) {
		case 0:
			for (int m = 0, c = 1 + (int)(png_rnd() % 4); m < c; m++)
				buf[png_rnd() % n] = (uint8_t)png_rnd();
			break;
		case 1:
			n = png_rnd() % n;
			break;
		case 2: /* a dimension or a chunk length made large */
			buf[8 + 4 + 4 + (png_rnd() % 8)] = (uint8_t)(0x80 | png_rnd());
			break;
		default:
			buf[8 + (png_rnd() % 8)] = (uint8_t)png_rnd(); /* IHDR's own length and type */
			break;
		}
		unsigned w = 0, h = 0;
		const char *why = NULL;
		if (fzn_png_probe(buf, n, &w, &h, &why) != FZN_RPC_OK) CHECK(why != NULL);
		fzn_png_t img;
		why = NULL;
		if (fzn_png_decode(buf, n, ceiling, &img, &why) == FZN_RPC_OK) {
			CHECK(img.rgba != NULL && (size_t)img.w * img.h <= ceiling);
			decoded++;
			fzn_png_free(&img);
		} else {
			CHECK(why != NULL);
		}
	}
	/* Mutations that keep a PNG valid are common enough that some decode;
	 * none would mean every input was refused at the first check. */
	CHECK(decoded > 0);
}

int main(void) {
	test_png_rgba();
	test_png_filters();
	test_png_palette();
	test_png_grey_alpha_and_colour_key();
	test_png_empty_idat_first();
	test_png_survives_mutation();
	test_png_refusals();
	test_end_to_end_halfblock();

	if (failures) {
		fprintf(stderr, "%d failure(s)\n", failures);
		return 1;
	}
	printf("png_decode_test: all checks passed\n");
	return 0;
}
