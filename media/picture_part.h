/*
 * WHETHER ONE PICTURE IS A PART CUT OUT OF ANOTHER, or the other with a
 * border put round it: project.md sec 2300. media/picture_print.h tells a
 * picture saved again; a crop has other light in every cell of that print,
 * and is not found by it.
 *
 * CORNERS, each described by 256 comparisons of two points about it, at
 * eight sizes of the picture (ORB's method: Rublee and others, 2011). The
 * corners of a part are the whole's, moved and scaled alike, so a pair of
 * matches proposes such a move and the others vote on it. Then the picture
 * itself decides, for corners alone agree on two photographs of one label:
 * the piece of the whole found must print (picture_print.h) as the part.
 *
 * TURNED OR MIRRORED TOO: the 256 pairs are 32, each in all eight of EXIF's
 * orientations, so the corners of the picture turned are its own with the
 * bits of each byte in another order. Nothing is decoded again for it.
 *
 * AMONG MANY: the corners of some thousands of pictures are looked up in an
 * index, and only the pairs sharing several are compared, at a millisecond
 * or so a pair.
 *
 * Plain C over grey pixels, and no decoder: the caller's own, or
 * fzn_media_picture_grey_file. qtview compiles this file and
 * picture_print.c into itself.
 */
#ifndef FZN_MEDIA_PICTURE_PART_H
#define FZN_MEDIA_PICTURE_PART_H

#include <stddef.h>
#include <stdint.h>

#include "picture_print.h"

#define FZN_MEDIA_PICTURE_MARKS 600u     /* corners kept of a picture, the strongest */
#define FZN_MEDIA_PICTURE_MARKS_SIDE 400u /* the longer side it is made small to for them */
#define FZN_MEDIA_PICTURE_SMALL_SIDE 128u /* and for the piece that decides */

typedef struct fzn_media_picture_mark {
	uint8_t around[32]; /* the comparisons: a byte a pair of points, a bit an orientation */
	uint16_t x, y;      /* 64ths of a pixel, in the picture made small */
	uint16_t scale;     /* 64ths: of the size it was found at */
	uint16_t spare;
} fzn_media_picture_mark_t;

/* A picture's corners and the picture made small, some 40 KB and no
 * pointer: it may be written to a pipe or kept in a file, by one build for
 * itself. */
typedef struct fzn_media_picture_marks {
	uint16_t width, height; /* of the picture made small, 0 for none */
	uint16_t small_width, small_height;
	uint32_t count;
	fzn_media_picture_mark_t mark[FZN_MEDIA_PICTURE_MARKS];
	uint8_t small[FZN_MEDIA_PICTURE_SMALL_SIDE * FZN_MEDIA_PICTURE_SMALL_SIDE];
} fzn_media_picture_marks_t;

/* Of `grey`, a byte a pixel, `stride` bytes a row, the top first and already
 * upright: 1, or 0 where there is no picture or no memory. Sides of 400 or
 * more are worth giving; more than that is made small here. */
int fzn_media_picture_marks_make(const uint8_t *grey, unsigned width, unsigned height, size_t stride,
                                 fzn_media_picture_marks_t *out);

/* Where a part lies, in fractions of the whole's sides, and which way round:
 * `orientation`, EXIF's, turns the part as it is stored to how it stands in
 * the whole. */
typedef struct fzn_media_picture_place {
	double left, top, width, height;
	int orientation;
	unsigned distance; /* of the two prints, bits of 144 */
	unsigned agreeing; /* corners of the part found where they should be */
} fzn_media_picture_place_t;

/* 1 where `part` is a piece of `whole`, turned by `orientation` 1 to 8, or
 * by any of them for 0. Two views of one scene overlap, and are two
 * pictures: the part must lie inside. */
int fzn_media_picture_part_of(const fzn_media_picture_marks_t *part, const fzn_media_picture_marks_t *whole,
                              int orientation, fzn_media_picture_place_t *place);

/* EITHER IN THE OTHER: 1 where `a` is a piece of `b`, `orientation` turning
 * `a`; 2 where `b` is one of `a`, turned the other way, `place` then saying
 * where in `a`; 0 for neither. */
int fzn_media_picture_cut(const fzn_media_picture_marks_t *a, const fzn_media_picture_marks_t *b, int orientation,
                          fzn_media_picture_place_t *place);

/* ---- among many ------------------------------------------------------------------ */

typedef struct fzn_media_picture_parts fzn_media_picture_parts_t;

typedef struct fzn_media_picture_likely {
	size_t at;       /* of `marks` */
	int orientation; /* which turns what was asked about to how it stands in that one */
	float shared;    /* corners looked up alike, one that many have counting for less */
} fzn_media_picture_likely_t;

/* Over `n` pictures, each `marks[i]` NULL or one with corners, which must
 * outlive it: NULL where memory ran out. Some 19 KB a picture besides. */
fzn_media_picture_parts_t *fzn_media_picture_parts_make(const fzn_media_picture_marks_t *const *marks, size_t n);
void fzn_media_picture_parts_free(fzn_media_picture_parts_t *parts);

/* HOW MANY of the likeliest are worth comparing, at a few milliseconds each. */
#define FZN_MEDIA_PICTURE_LIKELY 16u

/* The pictures that `marks` may be a part of, or have a part of: the
 * likeliest first, at most `cap`, and how many; `turned` 1 for every way
 * round. Nothing of `parts` changes, so threads may ask at once. SIZE_MAX
 * where memory ran out. */
size_t fzn_media_picture_parts_likely(const fzn_media_picture_parts_t *parts, const fzn_media_picture_marks_t *marks,
                                      int turned, fzn_media_picture_likely_t *out, size_t cap);

#endif
