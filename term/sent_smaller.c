/* What is sent of a picture, in C: term/sent_smaller.h, sec 1794. */
#define _POSIX_C_SOURCE 200809L

#include "sent_smaller.h"

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../media/placeless.h"
#include "jpeg_decode.h"

#ifdef FZN_JPEG_ON
#include <setjmp.h>

#include <jpeglib.h>

/* THE MOST BYTES OF A FILE READ TO BE DRAWN SMALLER: past it, sent as the
 * window would send one it could not read. */
#define READ_MAX (256u * 1024u * 1024u)

static uint8_t *read_all(const char *path, size_t *len)
{
	struct stat st;
	uint8_t *b;
	size_t at = 0;
	int fd = open(path, O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return NULL;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 12 || (uint64_t)st.st_size > READ_MAX
	    || !(b = malloc((size_t)st.st_size))) {
		close(fd);
		return NULL;
	}
	while (at < (size_t)st.st_size) {
		const ssize_t got = read(fd, b + at, (size_t)st.st_size - at);

		if (got <= 0) {
			free(b);
			close(fd);
			return NULL;
		}
		at += (size_t)got;
	}
	close(fd);
	*len = at;
	return b;
}

/* `p` AVERAGED DOWN to `tw` x `th` (each no larger than its side): every
 * pixel of the copy the mean of the source pixels its area covers. */
static uint8_t *averaged(const fzn_png_t *p, unsigned tw, unsigned th)
{
	uint8_t *out = malloc((size_t)tw * th * 3u);
	unsigned x, y;

	if (!out)
		return NULL;
	for (y = 0; y < th; y++) {
		const unsigned y0 = (unsigned)((uint64_t)y * p->h / th), y1 = (unsigned)((uint64_t)(y + 1u) * p->h / th);

		for (x = 0; x < tw; x++) {
			const unsigned x0 = (unsigned)((uint64_t)x * p->w / tw), x1 = (unsigned)((uint64_t)(x + 1u) * p->w / tw);
			uint64_t sum[3] = { 0, 0, 0 }, n = 0;
			unsigned sx, sy, k;

			for (sy = y0; sy < (y1 > y0 ? y1 : y0 + 1u); sy++)
				for (sx = x0; sx < (x1 > x0 ? x1 : x0 + 1u); sx++) {
					const uint8_t *px = p->rgba + ((size_t)sy * p->w + sx) * 4u;

					for (k = 0; k < 3u; k++)
						sum[k] += px[k];
					n++;
				}
			for (k = 0; k < 3u; k++)
				out[((size_t)y * tw + x) * 3u + k] = (uint8_t)((sum[k] + n / 2u) / n);
		}
	}
	return out;
}

struct failure {
	struct jpeg_error_mgr pub;
	jmp_buf back;
};

static void on_error(j_common_ptr c)
{
	longjmp(((struct failure *)c->err)->back, 1);
}

static void on_message(j_common_ptr c, int level)
{
	(void)c;
	(void)level;
}

/* ONE ENCODE'S STATE, on the heap: what changes between setjmp and longjmp. */
struct encode {
	struct jpeg_compress_struct c;
	struct failure f;
	FILE *out;
	int made, ok;
};

/* `rgb` w x h WRITTEN as a JPEG at FZN_SENT_QUALITY to `path`: 1, or 0. */
static int written_jpeg(const char *path, const uint8_t *rgb, unsigned w, unsigned h)
{
	struct encode *e = calloc(1u, sizeof(*e));
	int fd, ok;
	JSAMPROW row;

	if (!e)
		return 0;
	if ((fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600)) < 0 || !(e->out = fdopen(fd, "wb"))) {
		if (fd >= 0)
			close(fd);
		free(e);
		return 0;
	}
	if (!setjmp(e->f.back)) {
		e->c.err = jpeg_std_error(&e->f.pub);
		e->f.pub.error_exit = on_error;
		e->f.pub.emit_message = on_message;
		jpeg_create_compress(&e->c);
		e->made = 1;
		jpeg_stdio_dest(&e->c, e->out);
		e->c.image_width = w;
		e->c.image_height = h;
		e->c.input_components = 3;
		e->c.in_color_space = JCS_RGB;
		jpeg_set_defaults(&e->c);
		jpeg_set_quality(&e->c, FZN_SENT_QUALITY, TRUE);
		jpeg_start_compress(&e->c, TRUE);
		while (e->c.next_scanline < h) {
			row = (JSAMPROW)(uintptr_t)(rgb + (size_t)e->c.next_scanline * w * 3u);
			(void)jpeg_write_scanlines(&e->c, &row, 1);
		}
		jpeg_finish_compress(&e->c);
		e->ok = 1;
	}
	if (e->made)
		jpeg_destroy_compress(&e->c);
	ok = e->ok;
	if (fclose(e->out) != 0)
		ok = 0;
	free(e);
	return ok;
}

/* THE PHOTOGRAPH DRAWN SMALLER into a staged copy: 1, or 0 to send it as the
 * window would one it could not draw smaller. */
static int drawn_smaller(const char *path, char *copy, size_t cap)
{
	size_t len = 0;
	uint8_t *b = read_all(path, &len), *rgb = NULL;
	unsigned w = 0, h = 0, longer, scale, tw, th;
	const char *why = NULL;
	fzn_png_t pic;
	struct stat st;
	int ok = 0;

	memset(&pic, 0, sizeof(pic));
	if (!b)
		return 0;
	if (!fzn_jpeg_is(b, len) || fzn_jpeg_probe(b, len, &w, &h, &why) != 0 || !w || !h) {
		free(b);
		return 0;
	}
	longer = w > h ? w : h;
	if (longer <= FZN_SENT_SIDE && len <= FZN_SENT_BYTES) {
		free(b);
		return 0;
	}
	/* THE LARGEST EIGHTH still at least the side: decoded so, averaged down. */
	for (scale = 8u; scale > 1u && (longer + scale - 1u) / scale < (longer < FZN_SENT_SIDE ? longer : FZN_SENT_SIDE);
	     scale /= 2u)
		;
	if (fzn_jpeg_decode(b, len, ((w + scale - 1u) / scale) * ((h + scale - 1u) / scale), &pic, &why) != 0) {
		free(b);
		return 0;
	}
	free(b);
	/* UPRIGHT NOW: the sides as decoded, the longer at most FZN_SENT_SIDE. */
	if ((pic.w > pic.h ? pic.w : pic.h) > FZN_SENT_SIDE) {
		tw = pic.w >= pic.h ? FZN_SENT_SIDE : (unsigned)((uint64_t)pic.w * FZN_SENT_SIDE / pic.h);
		th = pic.h > pic.w ? FZN_SENT_SIDE : (unsigned)((uint64_t)pic.h * FZN_SENT_SIDE / pic.w);
	} else {
		tw = pic.w;
		th = pic.h;
	}
	if (tw && th && (rgb = averaged(&pic, tw, th)) != NULL && fzn_media_stage_named(path, copy, cap)
	    && written_jpeg(copy, rgb, tw, th) && stat(copy, &st) == 0 && st.st_size > 0 && (size_t)st.st_size < len)
		ok = 1;
	free(rgb);
	fzn_png_free(&pic);
	if (!ok && copy[0]) {
		fzn_media_placeless_free(copy);
		copy[0] = '\0';
	}
	return ok;
}
#endif

int fzn_media_sent_copy(const char *path, int whole, char *copy, size_t cap, int *smaller, const char **why)
{
	if (smaller)
		*smaller = 0;
	if (why)
		*why = NULL;
	if (!copy || !cap)
		return -1;
	copy[0] = '\0';
#ifdef FZN_JPEG_ON
	if (!whole && path && drawn_smaller(path, copy, cap)) {
		if (smaller)
			*smaller = 1;
		return 1;
	}
#else
	(void)whole;
#endif
	return fzn_media_placeless_copy(path, copy, cap, why);
}
