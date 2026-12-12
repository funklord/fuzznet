/* A JPEG to RGBA over the system's libjpeg-turbo: sec 1786, `jpeg_decode.h`. */
#include "jpeg_decode.h"

#include <stdlib.h>
#include <string.h>

#include "../local/rpc_err.h"
#include "../media/tags.h"

int fzn_jpeg_is(const uint8_t *data, size_t len)
{
	return data && len >= 3u && data[0] == 0xffu && data[1] == 0xd8u && data[2] == 0xffu;
}

#ifdef FZN_JPEG_ON
#include <setjmp.h>
#include <stdio.h> /* jpeglib.h wants FILE and size_t declared first */

#include <jpeglib.h>
#include <jerror.h>

/* THE PICTURE TURNED UPRIGHT, EXIF's eight: 1 as stored; 2 mirrored; 3 a half
 * turn; 4 flipped; 5 mirrored across the leading diagonal; 6 a quarter turn
 * clockwise; 7 across the other diagonal; 8 a quarter turn the other way. A
 * new buffer in *rgba, or 0 with the old one left as it was. */
static int upright(uint8_t **rgba, unsigned *w, unsigned *h, unsigned orientation)
{
	const unsigned sw = *w, sh = *h, turned = orientation >= 5u;
	const unsigned dw = turned ? sh : sw, dh = turned ? sw : sh;
	uint8_t *to;
	unsigned x, y;

	if (orientation < 2u || orientation > 8u)
		return 1;
	if (!(to = malloc((size_t)dw * dh * 4u)))
		return 0;
	for (y = 0; y < dh; y++)
		for (x = 0; x < dw; x++) {
			unsigned sx, sy;

			switch (orientation) {
			case 2: sx = sw - 1u - x; sy = y; break;
			case 3: sx = sw - 1u - x; sy = sh - 1u - y; break;
			case 4: sx = x; sy = sh - 1u - y; break;
			case 5: sx = y; sy = x; break;
			case 6: sx = y; sy = sh - 1u - x; break;
			case 7: sx = sw - 1u - y; sy = sh - 1u - x; break;
			default: sx = sw - 1u - y; sy = x; break; /* 8 */
			}
			memcpy(to + ((size_t)y * dw + x) * 4u, *rgba + ((size_t)sy * sw + sx) * 4u, 4u);
		}
	free(*rgba);
	*rgba = to;
	*w = dw;
	*h = dh;
	return 1;
}

/* EXIF's orientation, 1 to 8, from the tags `media/tags.h` reads; 1 where
 * the file says none. */
static unsigned orientation_of(const uint8_t *data, size_t len)
{
	fzn_media_tags_t tags;
	size_t i;

	memset(&tags, 0, sizeof(tags));
	(void)fzn_media_tags_read(data, len < FZN_MEDIA_TAGS_HEAD ? len : FZN_MEDIA_TAGS_HEAD, &tags);
	for (i = 0; i < tags.count; i++)
		if (!strcmp(tags.tags[i].name, "orientation") && tags.tags[i].value_len == 1u
		    && tags.tags[i].value[0] >= '1' && tags.tags[i].value[0] <= '8')
			return (unsigned)(tags.tags[i].value[0] - '0');
	return 1u;
}

/* LIBJPEG'S ERRORS LAND HERE: its default ends the process. The reason is kept
 * and the decode jumps back to where it began, which frees what it took. */
struct failure {
	struct jpeg_error_mgr pub;
	jmp_buf back;
	const char *why;
	int too_large;
};

static void on_error(j_common_ptr c)
{
	struct failure *f = (struct failure *)c->err;

	if (!f->why)
		f->why = c->err->msg_code == JERR_CONVERSION_NOTIMPL || c->err->msg_code == JERR_BAD_J_COLORSPACE
		                 ? "colours this decoder cannot draw"
		                 : "not a JPEG this decoder can read";
	longjmp(f->back, 1);
}

/* A WARNING IS DRAWN PAST, save one: the file cut short, whose missing rows
 * libjpeg would fill grey. Messages go nowhere -- libjpeg's go to stderr,
 * which a terminal client is drawing on. */
static void on_message(j_common_ptr c, int level)
{
	struct failure *f = (struct failure *)c->err;

	if (level < 0 && c->err->msg_code == JWRN_JPEG_EOF) {
		f->why = "cut short";
		longjmp(f->back, 1);
	}
}

static void on_progress(j_common_ptr c)
{
	struct failure *f = (struct failure *)c->err;

	if (c->is_decompressor && ((j_decompress_ptr)c)->input_scan_number > (int)FZN_JPEG_SCANS_MAX) {
		f->why = "more scans than a picture needs";
		longjmp(f->back, 1);
	}
}

/* ONE DECODE'S STATE, kept where a longjmp cannot lose it. */
struct decode {
	struct jpeg_decompress_struct c;
	struct failure f;
	struct jpeg_progress_mgr progress;
	uint8_t *rgba;
	unsigned w, h;
	int made;
};

static void fail(struct decode *d, const char *why, int too_large)
{
	d->f.why = why;
	d->f.too_large = too_large;
	longjmp(d->f.back, 1);
}

static void begin(struct decode *d, const uint8_t *data, size_t len)
{
	d->c.err = jpeg_std_error(&d->f.pub);
	d->f.pub.error_exit = on_error;
	d->f.pub.emit_message = on_message;
	d->progress.progress_monitor = on_progress;
	jpeg_create_decompress(&d->c);
	d->made = 1;
	d->c.progress = &d->progress;
	jpeg_mem_src(&d->c, data, (unsigned long)len);
}

/* THE WHOLE OF ONE DECODE, every failure a longjmp through fail(). */
static void decode(struct decode *d, const uint8_t *data, size_t len, unsigned max_pixels)
{
	unsigned scale = 1u;
	uint64_t whole;
	JSAMPROW row;

	begin(d, data, len);
	if (jpeg_read_header(&d->c, TRUE) != JPEG_HEADER_OK)
		fail(d, "no picture in it", 0);
	whole = (uint64_t)d->c.image_width * d->c.image_height;
	if (!whole || whole > 64u * (uint64_t)max_pixels)
		fail(d, "too large to draw", 1);
	/* THE LARGEST EIGHTH THAT FITS: libjpeg rounds a scaled side up. */
	while (scale < 8u
	       && (uint64_t)((d->c.image_width + scale - 1u) / scale) * ((d->c.image_height + scale - 1u) / scale)
	                  > max_pixels)
		scale *= 2u;
	d->c.scale_num = 1u;
	d->c.scale_denom = scale;
	d->c.out_color_space = JCS_EXT_RGBA;
	(void)jpeg_start_decompress(&d->c);
	d->w = d->c.output_width;
	d->h = d->c.output_height;
	if (d->c.output_components != 4)
		fail(d, "colours this decoder cannot draw", 0);
	/* AN EIGHTH ROUNDED UP can still be past the bound, a side of 17 being
	 * three eighths: the picture's whole size was within it. */
	if ((uint64_t)d->w * d->h > max_pixels)
		fail(d, "too large to draw at an eighth of its size", 1);
	if (!(d->rgba = malloc((size_t)d->w * d->h * 4u)))
		fail(d, "no room to draw it", 0);
	while (d->c.output_scanline < d->h) {
		row = d->rgba + (size_t)d->c.output_scanline * d->w * 4u;
		if (jpeg_read_scanlines(&d->c, &row, 1) != 1)
			fail(d, "cut short", 0);
	}
	(void)jpeg_finish_decompress(&d->c);
	if (!upright(&d->rgba, &d->w, &d->h, orientation_of(data, len)))
		fail(d, "no room to turn it upright", 0);
}

int fzn_jpeg_probe(const uint8_t *data, size_t len, unsigned *w, unsigned *h, const char **why)
{
	struct decode *d;
	int rc;

	if (!fzn_jpeg_is(data, len) || len > (unsigned long)-1) {
		*why = "not a JPEG";
		return FZN_RPC_ERR_MALFORMED;
	}
	if (!(d = calloc(1u, sizeof(*d)))) {
		*why = "no room to read it";
		return FZN_RPC_ERR_MALFORMED;
	}
	if (setjmp(d->f.back)) {
		*why = d->f.why ? d->f.why : "not a JPEG this decoder can read";
		rc = FZN_RPC_ERR_MALFORMED;
	} else {
		begin(d, data, len);
		if (jpeg_read_header(&d->c, TRUE) != JPEG_HEADER_OK) {
			*why = "no picture in it";
			rc = FZN_RPC_ERR_MALFORMED;
		} else {
			*w = d->c.image_width;
			*h = d->c.image_height;
			rc = FZN_RPC_OK;
		}
	}
	if (d->made)
		jpeg_destroy_decompress(&d->c);
	free(d);
	return rc;
}

int fzn_jpeg_decode(const uint8_t *data, size_t len, unsigned max_pixels, fzn_png_t *out,
                    const char **why)
{
	struct decode *d;
	int rc;

	memset(out, 0, sizeof(*out));
	if (!fzn_jpeg_is(data, len) || len > (unsigned long)-1) {
		*why = "not a JPEG";
		return FZN_RPC_ERR_MALFORMED;
	}
	/* ON THE HEAP, NOT THE STACK: what changes between setjmp and a longjmp
	 * must not be a local, and two threads may each draw a picture. */
	if (!(d = calloc(1u, sizeof(*d)))) {
		*why = "no room to read it";
		return FZN_RPC_ERR_MALFORMED;
	}
	if (setjmp(d->f.back)) {
		*why = d->f.why ? d->f.why : "not a JPEG this decoder can read";
		rc = d->f.too_large ? FZN_RPC_ERR_BUFFER_TOO_SMALL : FZN_RPC_ERR_MALFORMED;
		free(d->rgba);
	} else {
		decode(d, data, len, max_pixels);
		out->w = d->w;
		out->h = d->h;
		out->rgba = d->rgba;
		rc = FZN_RPC_OK;
	}
	if (d->made)
		jpeg_destroy_decompress(&d->c);
	free(d);
	return rc;
}
#else
int fzn_jpeg_probe(const uint8_t *data, size_t len, unsigned *w, unsigned *h, const char **why)
{
	(void)data;
	(void)len;
	(void)w;
	(void)h;
	*why = "this build has no JPEG decoder";
	return FZN_RPC_ERR_MALFORMED;
}

int fzn_jpeg_decode(const uint8_t *data, size_t len, unsigned max_pixels, fzn_png_t *out,
                    const char **why)
{
	(void)data;
	(void)len;
	(void)max_pixels;
	memset(out, 0, sizeof(*out));
	*why = "this build has no JPEG decoder";
	return FZN_RPC_ERR_MALFORMED;
}
#endif
