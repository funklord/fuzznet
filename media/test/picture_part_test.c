/*
 * picture_part_test -- a picture cut out of another, found
 * (media/picture_part.h, project.md sec 2300). Pictures made here, so that it
 * needs no file and no decoder: pieces of them, made smaller, turned each of
 * eight ways, and with a border put round, found where they were cut; two
 * pictures, two overlapping views and a blank one, never; and among
 * sixty, the picture a piece was cut from among the likeliest.
 */
#include "../picture_part.h"

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define W 480u
#define H 360u

static int checks, failures;

#define CHECK(cond, ...)                                                       \
	do {                                                                   \
		checks++;                                                      \
		if (!(cond)) {                                                 \
			failures++;                                            \
			fprintf(stderr, "  FAIL picture_part_test.c:%d: ", __LINE__); \
			fprintf(stderr, __VA_ARGS__);                          \
			fputc('\n', stderr);                                   \
		}                                                              \
	} while (0)

static uint32_t state;

static uint32_t next(void)
{
	state ^= state << 13;
	state ^= state >> 17;
	state ^= state << 5;
	return state >> 4;
}

/* A PICTURE of blocks and discs over a slope of light, by its number. */
static void painted(unsigned number, uint8_t *grey)
{
	unsigned i, x, y;

	state = 88172645u + number * 7919u;
	for (i = 0; i < 20u; i++)
		(void)next();
	{
		const unsigned ax = next() % 100u, ay = next() % 100u;

		for (y = 0; y < H; y++)
			for (x = 0; x < W; x++)
				grey[y * W + x] = (uint8_t)(60u + ax * x / W + ay * y / H);
	}
	for (i = 0; i < 90u; i++) {
		const int cx = (int)(next() % W), cy = (int)(next() % H), r = 8 + (int)(next() % 40u), round = next() % 2u != 0;
		const uint8_t light = (uint8_t)(next() % 256u);
		const int ry = round ? r : 5 + (int)(next() % 40u);
		int px, py;

		for (py = cy - ry; py <= cy + ry; py++)
			for (px = cx - r; px <= cx + r; px++)
				if (px >= 0 && py >= 0 && px < (int)W && py < (int)H
				    && (!round || (px - cx) * (px - cx) + (py - cy) * (py - cy) <= r * r))
					grey[py * (int)W + px] = light;
	}
}

/* The corners of the piece of `grey` at left, top of w by h, made `to_w` wide. */
static int piece(const uint8_t *grey, unsigned left, unsigned top, unsigned w, unsigned h, unsigned to_w,
                 fzn_media_picture_marks_t *out)
{
	const unsigned to_h = h * to_w / w;
	uint8_t *small = malloc((size_t)to_w * to_h);
	unsigned x, y;
	int ok;

	if (!small)
		return 0;
	for (y = 0; y < to_h; y++)
		for (x = 0; x < to_w; x++) {
			const double fx = left + (x + 0.5) * w / to_w - 0.5, fy = top + (y + 0.5) * h / to_h - 0.5;
			const unsigned ix = fx < 0 ? 0 : (unsigned)fx, iy = fy < 0 ? 0 : (unsigned)fy;
			const unsigned jx = ix + 1u < W ? ix + 1u : ix, jy = iy + 1u < H ? iy + 1u : iy;
			const double dx = fx < 0 ? 0 : fx - ix, dy = fy < 0 ? 0 : fy - iy;

			small[y * to_w + x] = (uint8_t)((grey[iy * W + ix] * (1 - dx) + grey[iy * W + jx] * dx) * (1 - dy)
			                                + (grey[jy * W + ix] * (1 - dx) + grey[jy * W + jx] * dx) * dy);
		}
	ok = fzn_media_picture_marks_make(small, to_w, to_h, to_w, out);
	free(small);
	return ok;
}

/* `in`, w by h, as the camera would have stored it to be turned upright by
 * `orientation`: EXIF's, each undone. */
static void stored(const uint8_t *in, unsigned w, unsigned h, int orientation, uint8_t *out, unsigned *ow, unsigned *oh)
{
	unsigned x, y;

	*ow = orientation > 4 ? h : w;
	*oh = orientation > 4 ? w : h;
	for (y = 0; y < *oh; y++)
		for (x = 0; x < *ow; x++) {
			unsigned ux = x, uy = y;

			switch (orientation) {
			case 2: ux = w - 1u - x; break;
			case 3: ux = w - 1u - x; uy = h - 1u - y; break;
			case 4: uy = h - 1u - y; break;
			case 5: ux = y; uy = x; break;
			case 6: ux = w - 1u - y; uy = x; break;
			case 7: ux = w - 1u - y; uy = h - 1u - x; break;
			case 8: ux = y; uy = h - 1u - x; break;
			}
			out[y * *ow + x] = in[uy * w + ux];
		}
}

static int close_to(const fzn_media_picture_place_t *p, double left, double top, double width, double height)
{
	return fabs(p->left - left) < 0.02 && fabs(p->top - top) < 0.02 && fabs(p->width - width) < 0.03
	       && fabs(p->height - height) < 0.03;
}

static uint8_t grey[W * H], other[W * H], framed[(W + 80u) * (H + 80u)];
static fzn_media_picture_marks_t whole, part, another;

static void one(void)
{
	fzn_media_picture_place_t at;
	unsigned number, x, y;
	int o;

	for (number = 0; number < 6u; number++) {
		painted(number, grey);
		painted(number + 100u, other);
		CHECK(fzn_media_picture_marks_make(grey, W, H, W, &whole) && whole.count > 100u && whole.width == 400u
		              && whole.height == 300u,
		      "picture %u has %u corners", number, whole.count);

		/* THREE QUARTERS OF IT, and half made smaller. */
		CHECK(piece(grey, 60, 40, 360, 270, 360, &part) && fzn_media_picture_part_of(&part, &whole, 1, &at)
		              && close_to(&at, 60.0 / W, 40.0 / H, 0.75, 0.75) && at.orientation == 1,
		      "picture %u: a piece of three quarters was not found where it was cut", number);
		CHECK(piece(grey, 120, 100, 240, 180, 200, &part) && fzn_media_picture_part_of(&part, &whole, 1, &at)
		              && close_to(&at, 120.0 / W, 100.0 / H, 0.5, 0.5),
		      "picture %u: a half, made smaller, was not found where it was cut", number);
		/* AND THE WHOLE IS NO PIECE OF IT, though either way is found. */
		CHECK(!fzn_media_picture_part_of(&whole, &part, 0, NULL), "picture %u is a piece of its half", number);
		CHECK(fzn_media_picture_cut(&whole, &part, 1, &at) == 2 && fzn_media_picture_cut(&part, &whole, 1, &at) == 1,
		      "picture %u: its half was not found both ways about", number);
		/* ANOTHER'S it is not, nor is the other whole. */
		CHECK(fzn_media_picture_marks_make(other, W, H, W, &another)
		              && !fzn_media_picture_cut(&part, &another, 1, NULL)
		              && !fzn_media_picture_cut(&whole, &another, 1, NULL),
		      "picture %u is a piece of another", number);
		/* TWO VIEWS, each with what the other has not. */
		CHECK(piece(grey, 0, 0, 300, 225, 300, &part) && piece(grey, 120, 90, 300, 225, 300, &another)
		              && !fzn_media_picture_cut(&part, &another, 1, NULL),
		      "picture %u: two overlapping views are a piece of each other", number);
		/* NEARLY THE SAME, as the next shot of a set is. */
		CHECK(piece(grey, 0, 0, 400, 300, 400, &part) && piece(grey, 16, 12, 400, 300, 400, &another)
		              && !fzn_media_picture_cut(&part, &another, 1, NULL),
		      "picture %u: the camera moved a little, and one is a piece of the other", number);

		/* A BORDER: the picture is a piece of it. */
		memset(framed, 250, sizeof(framed));
		for (y = 0; y < H; y++)
			memcpy(&framed[(y + 40u) * (W + 80u) + 40u], &grey[y * W], W);
		CHECK(fzn_media_picture_marks_make(framed, W + 80u, H + 80u, W + 80u, &another)
		              && fzn_media_picture_cut(&another, &whole, 1, &at) == 2
		              && close_to(&at, 40.0 / (W + 80.0), 40.0 / (H + 80.0), W / (W + 80.0), H / (H + 80.0)),
		      "picture %u: a border hid it", number);
	}
	/* TURNED EACH WAY, the way said, and back from the other end. */
	painted(3, grey);
	CHECK(fzn_media_picture_marks_make(grey, W, H, W, &whole), "no corners");
	for (o = 1; o <= 8; o++) {
		unsigned w, h;

		for (y = 0; y < 270u; y++)
			for (x = 0; x < 360u; x++)
				other[y * 360u + x] = grey[(y + 40u) * W + x + 60u];
		stored(other, 360, 270, o, framed, &w, &h);
		CHECK(fzn_media_picture_marks_make(framed, w, h, w, &part) && fzn_media_picture_part_of(&part, &whole, 0, &at)
		              && at.orientation == o && close_to(&at, 60.0 / W, 40.0 / H, 0.75, 0.75),
		      "a piece turned by %d was not found, or as %d", o, at.orientation);
		CHECK(o == 1 || !fzn_media_picture_part_of(&part, &whole, 1, NULL), "turned by %d it was found unturned", o);
		CHECK(fzn_media_picture_cut(&whole, &part, o == 6 ? 8 : o == 8 ? 6 : o, &at) == 2 && at.orientation == o,
		      "turned by %d, it was not found from the whole", o);
	}
	/* NOTHING TO GO BY, and what is no picture. */
	memset(other, 200, sizeof(other));
	CHECK(fzn_media_picture_marks_make(other, W, H, W, &another) && !another.count
	              && !fzn_media_picture_cut(&another, &another, 0, NULL),
	      "a blank picture has corners, or is a piece of itself");
	CHECK(!fzn_media_picture_marks_make(NULL, W, H, W, &another) && !fzn_media_picture_marks_make(grey, 0, H, W, &another)
	              && !fzn_media_picture_marks_make(grey, W, H, W - 1u, &another) && !another.width,
	      "no picture has corners");
	CHECK(fzn_media_picture_marks_make(grey, 1, H, W, &another) && !another.count, "a line has corners");
	CHECK(!fzn_media_picture_part_of(&part, &whole, 9, NULL) && !fzn_media_picture_part_of(NULL, &whole, 0, NULL),
	      "an orientation there is not, or no picture, was found");
}

static void many(void)
{
	enum { N = 60 };
	static fzn_media_picture_marks_t *marks[N];
	fzn_media_picture_likely_t likely[FZN_MEDIA_PICTURE_LIKELY];
	fzn_media_picture_parts_t *parts;
	unsigned i, found = 0, wrong = 0, sorted = 1;
	size_t n, k;

	for (i = 0; i < N; i++) {
		if (i == 7u)
			continue; /* one that would not be read */
		painted(i, grey);
		marks[i] = malloc(sizeof(*marks[i]));
		if (!marks[i] || !fzn_media_picture_marks_make(grey, W, H, W, marks[i])) {
			CHECK(0, "no memory");
			return;
		}
	}
	parts = fzn_media_picture_parts_make((const fzn_media_picture_marks_t *const *)marks, N);
	CHECK(parts != NULL, "no index");
	for (i = 0; parts && i < N; i += 10u) {
		unsigned w, h;
		const int o = 1 + (int)(i / 10u % 8u) + (i > 30u);

		painted(i, grey);
		if (!piece(grey, 90, 60, 300, 225, 300, &part))
			continue;
		stored(grey, W, H, o, framed, &w, &h);
		CHECK(fzn_media_picture_marks_make(framed, w, h, w, &part), "no corners");
		n = fzn_media_picture_parts_likely(parts, &part, 1, likely, FZN_MEDIA_PICTURE_LIKELY);
		for (k = 0; k < n; k++) {
			sorted &= !k || likely[k].shared <= likely[k - 1u].shared;
			if (!fzn_media_picture_cut(&part, marks[likely[k].at], likely[k].orientation, NULL))
				continue;
			found += likely[k].at == i && likely[k].orientation == o;
			wrong += likely[k].at != i;
		}
	}
	CHECK(found == N / 10u && !wrong && sorted, "%u of %u found, %u wrong", found, N / 10u, wrong);
	CHECK(fzn_media_picture_parts_likely(parts, &part, 1, likely, 1) == 1 && likely[0].at == 50u,
	      "the likeliest alone is not the one");
	fzn_media_picture_parts_free(parts);
	parts = fzn_media_picture_parts_make(NULL, 0);
	CHECK(parts && !fzn_media_picture_parts_likely(parts, &part, 1, likely, 1), "among none, one was likely");
	fzn_media_picture_parts_free(parts);
	fzn_media_picture_parts_free(NULL);
	for (i = 0; i < N; i++)
		free(marks[i]);
}

int main(void)
{
	one();
	many();
	if (failures) {
		fprintf(stderr, "media picture_part_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("media picture_part_test: all %d checks passed\n", checks);
	return 0;
}
