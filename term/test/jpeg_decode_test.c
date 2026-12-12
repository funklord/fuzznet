/*
 * Unit tests for a terminal client's JPEG decoder (jpeg_decode.h, sec 1786).
 *
 * THE PICTURES ARE MADE HERE, by libjpeg's own encoder, rather than checked
 * in: a 64 by 48 picture of four quarters -- red, green, blue and white --
 * so a test can say which quarter came out where, after a scale or a turn,
 * and a file can be cut, padded or given an EXIF block in a form the next
 * person can read.
 */
#define _GNU_SOURCE
#include "../jpeg_decode.h"
#include "../sent_smaller.h"
#include "../../media/placeless.h"

#include <stdio.h>
#include <ftw.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>

#include <jpeglib.h>

#include "../../local/rpc_err.h"

static int failures, checks;

#define CHECK(cond, said)                                                              \
	do {                                                                               \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			fprintf(stderr, "  FAIL jpeg_decode_test.c:%d: %s\n", __LINE__, (said));   \
			failures++;                                                                \
		}                                                                              \
	} while (0)

#define W 64u
#define H 48u

/* THE QUARTERS: top left red, top right green, bottom left blue, bottom
 * right white. */
static const uint8_t QUARTER[4][3] = { { 255, 0, 0 }, { 0, 255, 0 }, { 0, 0, 255 }, { 255, 255, 255 } };

static unsigned quarter_at(unsigned x, unsigned y, unsigned w, unsigned h)
{
	return (y >= h / 2u ? 2u : 0u) + (x >= w / 2u ? 1u : 0u);
}

/* A JPEG of the quarters, `cmyk` in four inks, `progressive` in scans, with
 * EXIF's orientation `turn` (0 for no EXIF at all). Malloced into *out. */
static size_t make(uint8_t **out, int progressive, unsigned turn, int cmyk)
{
	struct jpeg_compress_struct c;
	struct jpeg_error_mgr e;
	unsigned char *buf = NULL;
	unsigned long len = 0;
	uint8_t row[W * 4u];
	JSAMPROW rows[1] = { row };
	unsigned x;

	c.err = jpeg_std_error(&e);
	jpeg_create_compress(&c);
	jpeg_mem_dest(&c, &buf, &len);
	c.image_width = W;
	c.image_height = H;
	c.input_components = cmyk ? 4 : 3;
	c.in_color_space = cmyk ? JCS_CMYK : JCS_RGB;
	jpeg_set_defaults(&c);
	jpeg_set_quality(&c, 95, TRUE);
	if (progressive)
		jpeg_simple_progression(&c);
	jpeg_start_compress(&c, TRUE);
	if (turn) {
		/* "Exif", a big-endian TIFF head, one IFD of one entry: 0x0112
		 * orientation, a SHORT, `turn`. */
		const uint8_t exif[] = { 'E', 'x', 'i', 'f', 0, 0, 'M', 'M', 0, 42, 0, 0, 0, 8, 0, 1,
		                         0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, (uint8_t)turn, 0, 0, 0, 0, 0, 0 };

		jpeg_write_marker(&c, JPEG_APP0 + 1, exif, (unsigned)sizeof(exif));
	}
	while (c.next_scanline < H) {
		for (x = 0; x < W; x++) {
			const uint8_t *q = QUARTER[quarter_at(x, c.next_scanline, W, H)];

			if (cmyk) {
				row[4u * x] = (uint8_t)(255u - q[0]);
				row[4u * x + 1u] = (uint8_t)(255u - q[1]);
				row[4u * x + 2u] = (uint8_t)(255u - q[2]);
				row[4u * x + 3u] = 0;
			} else {
				memcpy(row + 3u * x, q, 3u);
			}
		}
		(void)jpeg_write_scanlines(&c, rows, 1);
	}
	jpeg_finish_compress(&c);
	jpeg_destroy_compress(&c);
	*out = buf;
	return (size_t)len;
}

/* Whether pixel (x, y) of `p` is near quarter `q`'s colour, opaque. */
static int near(const fzn_png_t *p, unsigned x, unsigned y, unsigned q)
{
	const uint8_t *px = p->rgba + ((size_t)y * p->w + x) * 4u;
	unsigned i;

	for (i = 0; i < 3u; i++)
		if (abs((int)px[i] - (int)QUARTER[q][i]) > 40)
			return 0;
	return px[3] == 255u;
}

/* Each quarter's middle where `p` should have it. */
static int quarters(const fzn_png_t *p, const unsigned want[4])
{
	return near(p, p->w / 4u, p->h / 4u, want[0]) && near(p, 3u * p->w / 4u, p->h / 4u, want[1])
	       && near(p, p->w / 4u, 3u * p->h / 4u, want[2]) && near(p, 3u * p->w / 4u, 3u * p->h / 4u, want[3]);
}

static void test_a_picture_whole(void)
{
	static const unsigned as_made[4] = { 0, 1, 2, 3 };
	uint8_t *j = NULL;
	size_t n = make(&j, 0, 0, 0);
	fzn_png_t p;
	const char *why = "";
	unsigned w = 0, h = 0;

	CHECK(fzn_jpeg_is(j, n) && !fzn_jpeg_is((const uint8_t *)"\x89PNG", 4u), "a JPEG was not told from a PNG");
	CHECK(fzn_jpeg_probe(j, n, &w, &h, &why) == FZN_RPC_OK && w == W && h == H, "the header's size was not read");
	CHECK(fzn_jpeg_decode(j, n, W * H, &p, &why) == FZN_RPC_OK && p.w == W && p.h == H && quarters(&p, as_made),
	      "a picture within the bound was not decoded whole, its quarters where they were made");
	fzn_png_free(&p);
	free(j);
	n = make(&j, 1, 0, 0);
	CHECK(fzn_jpeg_decode(j, n, W * H, &p, &why) == FZN_RPC_OK && quarters(&p, as_made),
	      "a progressive picture was not decoded");
	fzn_png_free(&p);
	free(j);
}

/* SCALED TO THE BOUND: the largest eighth within it, and refused only past
 * an eighth. */
static void test_scaled_to_fit(void)
{
	static const unsigned as_made[4] = { 0, 1, 2, 3 };
	uint8_t *j = NULL;
	size_t n = make(&j, 0, 0, 0);
	fzn_png_t p;
	const char *why = "";

	CHECK(fzn_jpeg_decode(j, n, W * H - 1u, &p, &why) == FZN_RPC_OK && p.w == W / 2u && p.h == H / 2u
	              && quarters(&p, as_made),
	      "a picture one pixel past the bound was not halved");
	fzn_png_free(&p);
	CHECK(fzn_jpeg_decode(j, n, (W / 8u) * (H / 8u), &p, &why) == FZN_RPC_OK && p.w == W / 8u && p.h == H / 8u,
	      "a picture was not decoded at an eighth where only that fits");
	fzn_png_free(&p);
	CHECK(fzn_jpeg_decode(j, n, (W / 8u) * (H / 8u) - 1u, &p, &why) == FZN_RPC_ERR_BUFFER_TOO_SMALL && !p.rgba
	              && !strcmp(why, "too large to draw"),
	      "a picture past 64 times the bound was not refused");
	/* THE FILE'S WORD FOR ITS SIZE, refused before anything is decoded: a
	 * frame header saying 60000 by 60000. */
	for (size_t i = 0; i + 9u < n; i++)
		if (j[i] == 0xffu && j[i + 1u] == 0xc0u) {
			j[i + 5u] = 0xeau, j[i + 6u] = 0x60u, j[i + 7u] = 0xeau, j[i + 8u] = 0x60u;
			break;
		}
	CHECK(fzn_jpeg_decode(j, n, 1000000u, &p, &why) == FZN_RPC_ERR_BUFFER_TOO_SMALL && !p.rgba,
	      "a header claiming 60000 by 60000 was decoded");
	free(j);
	/* AND A PROGRESSIVE ONE, whose buffers libjpeg sizes from the whole
	 * picture: 4000 by 4000 within a bound of 1000 refused by its header,
	 * nothing of it decoded. */
	n = make(&j, 1, 0, 0);
	for (size_t i = 0; i + 9u < n; i++)
		if (j[i] == 0xffu && j[i + 1u] == 0xc2u) {
			j[i + 5u] = 0x0fu, j[i + 6u] = 0xa0u, j[i + 7u] = 0x0fu, j[i + 8u] = 0xa0u;
			break;
		}
	CHECK(fzn_jpeg_decode(j, n, 1000u, &p, &why) == FZN_RPC_ERR_BUFFER_TOO_SMALL && !p.rgba
	              && !strcmp(why, "too large to draw"),
	      "a progressive header claiming 4000 by 4000 was not refused before its decode");
	free(j);
}

/* UPRIGHT: each of EXIF's turns, the quarters where they land. Made red,
 * green over blue, white; a quarter turn clockwise (6) puts blue at the top
 * left. */
static void test_turned_upright(void)
{
	static const unsigned land[9][4] = {
		{ 0, 0, 0, 0 },
		{ 0, 1, 2, 3 }, /* 1 */
		{ 1, 0, 3, 2 }, /* 2 mirrored */
		{ 3, 2, 1, 0 }, /* 3 a half turn */
		{ 2, 3, 0, 1 }, /* 4 flipped */
		{ 0, 2, 1, 3 }, /* 5 across the leading diagonal */
		{ 2, 0, 3, 1 }, /* 6 a quarter clockwise */
		{ 3, 1, 2, 0 }, /* 7 across the other */
		{ 1, 3, 0, 2 }, /* 8 a quarter the other way */
	};
	unsigned turn;

	for (turn = 1; turn <= 8u; turn++) {
		uint8_t *j = NULL;
		size_t n = make(&j, 0, turn, 0);
		fzn_png_t p;
		const char *why = "";
		const int sideways = turn >= 5u;
		char said[80];

		snprintf(said, sizeof said, "orientation %u was not turned upright", turn);
		CHECK(fzn_jpeg_decode(j, n, W * H, &p, &why) == FZN_RPC_OK && p.w == (sideways ? H : W)
		              && p.h == (sideways ? W : H) && quarters(&p, land[turn]),
		      said);
		fzn_png_free(&p);
		free(j);
	}
}

/* THE REFUSALS, each with its reason; and stray bytes a camera leaves, drawn. */
static void test_refused_and_drawn_past(void)
{
	static const unsigned as_made[4] = { 0, 1, 2, 3 };
	uint8_t *j = NULL, *more;
	size_t n = make(&j, 0, 0, 0), i, last = 0, sos = 0;
	fzn_png_t p;
	const char *why = "";

	CHECK(fzn_jpeg_decode((const uint8_t *)"\x89PNG\r\n\x1a\n", 8u, W * H, &p, &why) == FZN_RPC_ERR_MALFORMED
	              && !strcmp(why, "not a JPEG"),
	      "a PNG was taken for a JPEG");
	CHECK(fzn_jpeg_decode(j, n / 2u, W * H, &p, &why) == FZN_RPC_ERR_MALFORMED && !p.rgba
	              && !strcmp(why, "cut short"),
	      "a file cut in half was drawn, or refused for something else");
	CHECK(fzn_jpeg_decode(j, 40u, W * H, &p, &why) == FZN_RPC_ERR_MALFORMED && !p.rgba,
	      "a file cut inside its header was drawn");
	/* TWO STRAY BYTES BEFORE ITS FRAME MARKER: libjpeg warns of extraneous
	 * data, and it is drawn. (Before the end marker they would be taken as
	 * the last scan's fill, and say nothing.) */
	for (i = 0; i + 1u < n && !(j[i] == 0xffu && j[i + 1u] == 0xc0u); i++)
		;
	more = malloc(n + 2u);
	memcpy(more, j, i);
	more[i] = 0x12u, more[i + 1u] = 0x34u;
	memcpy(more + i + 2u, j + i, n - i);
	CHECK(i + 1u < n && fzn_jpeg_decode(more, n + 2u, W * H, &p, &why) == FZN_RPC_OK && quarters(&p, as_made),
	      "stray bytes before the frame marker were refused");
	fzn_png_free(&p);
	free(more);
	free(j);

	/* COLOURS IT CANNOT TURN INTO RGB: Adobe's four inks. */
	n = make(&j, 0, 0, 1);
	CHECK(fzn_jpeg_decode(j, n, W * H, &p, &why) == FZN_RPC_ERR_MALFORMED && !p.rgba
	              && !strcmp(why, "colours this decoder cannot draw"),
	      "a CMYK picture was not refused for its colours");
	free(j);

	/* A SCAN BOMB: a progressive picture's last scan said 600 times more,
	 * each a refinement libjpeg warns of and decodes again. */
	n = make(&j, 1, 0, 0);
	for (i = 0; i + 1u < n; i++)
		if (j[i] == 0xffu && j[i + 1u] == 0xdau)
			last = i;
	sos = n - 2u - last;
	more = malloc(n + 600u * sos);
	memcpy(more, j, n - 2u);
	for (i = 0; i < 600u; i++)
		memcpy(more + n - 2u + i * sos, j + last, sos);
	more[n - 2u + 600u * sos] = 0xffu, more[n - 1u + 600u * sos] = 0xd9u;
	CHECK(fzn_jpeg_decode(more, n + 600u * sos, W * H, &p, &why) == FZN_RPC_ERR_MALFORMED && !p.rgba
	              && !strcmp(why, "more scans than a picture needs"),
	      "a picture of 600 scans more was decoded");
	free(more);
	free(j);
}

/* A PHOTOGRAPH SENT SMALLER, sec 1794: a strip 3000 wide with EXIF's
 * quarter turn comes out upright, 2560 on its longer side, with nothing the
 * camera wrote; asked whole, or small, none is drawn; and the copy's
 * directory goes with it. Staged in a directory of the test's own. */
static int write_file(const char *path, const uint8_t *b, size_t n)
{
	FILE *f = fopen(path, "wb");
	int ok = f && fwrite(b, 1, n, f) == n;

	if (f && fclose(f) != 0)
		ok = 0;
	return ok;
}

static size_t make_sized(uint8_t **out, unsigned w, unsigned h, unsigned turn)
{
	struct jpeg_compress_struct c;
	struct jpeg_error_mgr e;
	unsigned char *buf = NULL;
	unsigned long len = 0;
	static uint8_t row[3000 * 3];
	JSAMPROW rows[1] = { row };
	unsigned x;

	c.err = jpeg_std_error(&e);
	jpeg_create_compress(&c);
	jpeg_mem_dest(&c, &buf, &len);
	c.image_width = w;
	c.image_height = h;
	c.input_components = 3;
	c.in_color_space = JCS_RGB;
	jpeg_set_defaults(&c);
	jpeg_set_quality(&c, 98, TRUE);
	jpeg_start_compress(&c, TRUE);
	if (turn) {
		const uint8_t exif[] = { 'E', 'x', 'i', 'f', 0, 0, 'M', 'M', 0, 42, 0, 0, 0, 8, 0, 1,
		                         0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, (uint8_t)turn, 0, 0, 0, 0, 0, 0 };

		jpeg_write_marker(&c, JPEG_APP0 + 1, exif, (unsigned)sizeof(exif));
	}
	while (c.next_scanline < h) {
		for (x = 0; x < w * 3u; x++)
			row[x] = (uint8_t)((x * 37u + c.next_scanline * 11u) ^ (x >> 4));
		(void)jpeg_write_scanlines(&c, rows, 1);
	}
	jpeg_finish_compress(&c);
	jpeg_destroy_compress(&c);
	*out = buf;
	return (size_t)len;
}

static int rm_one(const char *path, const struct stat *st, int flag, struct FTW *ftw)
{
	(void)st;
	(void)ftw;
	return flag == FTW_DP ? rmdir(path) : unlink(path);
}

static void test_a_photograph_sent_smaller(void)
{
	char home[] = "/tmp/fzn-sent-XXXXXX", path[512], copy[1024], dir[1024];
	uint8_t *j = NULL, *back;
	unsigned w = 0, h = 0;
	int smaller = -1;
	const char *why = "";
	size_t n;
	FILE *f;
	long got;

	if (!mkdtemp(home)) {
		CHECK(0, "no directory for the test");
		return;
	}
	setenv("XDG_CACHE_HOME", home, 1);
	snprintf(path, sizeof(path), "%s/strip.jpg", home);
	n = make_sized(&j, 3000u, 40u, 6u);
	CHECK(write_file(path, j, n), "fixture: the strip was not written");
	free(j);
	CHECK(fzn_media_sent_copy(path, 0, copy, sizeof(copy), &smaller, &why) == 1 && smaller == 1,
	      "a photograph past the side was not drawn smaller");
	f = fopen(copy, "rb");
	back = malloc(4u * 1024u * 1024u);
	got = f && back ? (long)fread(back, 1, 4u * 1024u * 1024u, f) : -1;
	if (f)
		fclose(f);
	CHECK(got > 0 && fzn_jpeg_probe(back, (size_t)got, &w, &h, &why) == 0 && w == 34u && h == 2560u,
	      "the smaller copy was not upright with its longer side 2560");
	CHECK(got > 0 && !memmem(back, (size_t)got, "Exif", 4u), "the smaller copy kept what the camera wrote");
	free(back);
	snprintf(dir, sizeof(dir), "%s", copy);
	*strrchr(dir, '/') = '\0';
	fzn_media_placeless_free(copy);
	CHECK(access(copy, F_OK) != 0 && access(dir, F_OK) != 0, "the copy or its directory stayed");
	/* ASKED WHOLE: none drawn, and this one says nowhere, so it goes as it is. */
	CHECK(fzn_media_sent_copy(path, 1, copy, sizeof(copy), &smaller, &why) == 0 && smaller == 0 && !copy[0],
	      "a photograph asked whole was drawn smaller");
	/* SMALL ALREADY: as it is. */
	n = make_sized(&j, 300u, 200u, 0u);
	snprintf(path, sizeof(path), "%s/small.jpg", home);
	CHECK(write_file(path, j, n) && fzn_media_sent_copy(path, 0, copy, sizeof(copy), &smaller, &why) == 0
	              && !copy[0],
	      "a small photograph was drawn again");
	free(j);
	CHECK(unlink(path) == 0, "fixture: the small photograph was not there to remove");
	/* ITS OWN DIRECTORY CLEARED whatever was found: a failed check above
	 * leaves a copy behind, and a test that fails must not also litter. */
	(void)nftw(home, rm_one, 16, FTW_DEPTH | FTW_PHYS);
	CHECK(access(home, F_OK) != 0, "the test's directory stayed");
}

static void test_the_suite_can_tell_pass_from_fail(void)
{
	const int before = failures;

	CHECK(0, "deliberate");
	if (failures == before + 1)
		failures = before;
	else
		failures++;
}

int main(void)
{
	test_a_picture_whole();
	test_scaled_to_fit();
	test_turned_upright();
	test_refused_and_drawn_past();
	test_a_photograph_sent_smaller();
	test_the_suite_can_tell_pass_from_fail();
	if (failures) {
		fprintf(stderr, "jpeg_decode_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("jpeg_decode_test: all %d checks passed\n", checks);
	return 0;
}
