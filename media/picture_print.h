/*
 * WHAT A PICTURE LOOKS LIKE, as a print two copies share: project.md sec
 * 1704. A photograph saved again smaller, at another quality or in another
 * format, and a video encoded again, are the same picture to a person and
 * different bytes -- different roots -- to the library; this print is
 * what tells them for the same.
 *
 * A DIFFERENCE HASH, both ways: the picture's brightness averaged into a
 * 9 by 9 grid, then whether each cell is brighter than the one to its
 * right (72 bits) and than the one below it (72 bits) -- 144 bits, which
 * outlast a change of size, of quality, of format and of colour balance,
 * since they read only which way the light changes. TURNED UPRIGHT FIRST,
 * by the orientation the file says (EXIF's 1 to 8, or a video's rotation),
 * so a copy an editor turned for good prints as the one a camera only
 * marked as turned.
 *
 * Decoded through FFmpeg, as media/decode.h is, where the build has it:
 * every picture format FFmpeg opens (JPEG, PNG, WebP, GIF, BMP, TIFF), the
 * first frame; and of a video, the frames at FZN_MEDIA_VIDEO_PRINTS points
 * spread through it. Read through libavutil's own description of each pixel
 * format, so nothing beyond the four libraries decode.h already links is
 * needed. Elsewhere every call says there is no print.
 *
 * The bytes are anybody's: FFmpeg reads them, in the host's child process
 * that hears a tune (sec 1457), never in the host's loop.
 */
#ifndef FZN_MEDIA_PICTURE_PRINT_H
#define FZN_MEDIA_PICTURE_PRINT_H

#include <stddef.h>
#include <stdint.h>

#define FZN_MEDIA_PICTURE_GRID 9u
#define FZN_MEDIA_PICTURE_PRINT_LEN 18u  /* 144 bits */
#define FZN_MEDIA_PICTURE_PRINT_BITS 144u
#define FZN_MEDIA_PICTURE_PRINT_TEXT 36u /* in hex */
#define FZN_MEDIA_VIDEO_PRINTS 5u        /* at 10, 30, 50, 70 and 90 per cent */

typedef struct fzn_media_picture_print {
	uint8_t bits[FZN_MEDIA_PICTURE_PRINT_LEN];
} fzn_media_picture_print_t;

/* The print of a grid of brightness, `grid[row * 9 + column]`, already
 * upright. */
void fzn_media_picture_print_grid(const uint32_t grid[FZN_MEDIA_PICTURE_GRID * FZN_MEDIA_PICTURE_GRID],
                                  fzn_media_picture_print_t *out);

/* THE GRID OF GREY PIXELS, for a caller with a decoder of its own: `grey` a
 * byte a pixel, `stride` bytes a row, and of it the piece from `left`, `top`
 * to `right`, `bottom`, in fractions of its sides (0 0 1 1 for the whole).
 * Each cell is the mean of what it covers, in the range a decoded file's
 * are. 0 where there is no such piece. */
int fzn_media_picture_grid_grey(const uint8_t *grey, unsigned width, unsigned height, size_t stride, double left,
                                double top, double right, double bottom,
                                uint32_t grid[FZN_MEDIA_PICTURE_GRID * FZN_MEDIA_PICTURE_GRID]);

/* `grid` turned upright in place from EXIF orientation `orientation` (1 to
 * 8; anything else is taken as 1): 2 mirrored, 3 turned half round, 4
 * upside down mirrored, 5 mirrored across the diagonal, 6 to be turned a
 * quarter clockwise, 7 across the other diagonal, 8 a quarter anticlockwise. */
void fzn_media_picture_upright(uint32_t grid[FZN_MEDIA_PICTURE_GRID * FZN_MEDIA_PICTURE_GRID], int orientation);

/* How many of the 144 bits differ: under 20 for two copies of one picture,
 * near 72 for two unrelated (sec 1704 measures both). */
unsigned fzn_media_picture_distance(const fzn_media_picture_print_t *a, const fzn_media_picture_print_t *b);

/* WHICH OF THOSE CELLS ARE EQUAL, a bit for each of the print's: what a
 * print cannot say by itself, and needs to be turned exactly. */
void fzn_media_picture_even_grid(const uint32_t grid[FZN_MEDIA_PICTURE_GRID * FZN_MEDIA_PICTURE_GRID],
                                 fzn_media_picture_print_t *out);

/* THE PRINT OF THE PICTURE TURNED by `orientation`, from its print alone, as
 * fzn_media_picture_upright turns a grid (sec 2300): a copy an editor turned
 * or mirrored for good, with nothing in the file to say so, is found by the
 * prints a catalogue already has. With `even`, its equal cells, exactly;
 * NULL takes none for equal, so that a flat part of a page or a drawing comes
 * out the other way -- of photographs hardly a bit, of screenshots many. */
void fzn_media_picture_print_turned(const fzn_media_picture_print_t *in, const fzn_media_picture_print_t *even,
                                    int orientation, fzn_media_picture_print_t *out);

/* HOW MUCH A PRINT SAYS: the bits, of 144, that differ from the nearest print
 * of no picture at all -- a blank, whose cells are all equal, or a smooth
 * shade from one side to the other, whose bits are all one way. Every blank
 * page prints as every other, white or black or blue, so a print saying less
 * than FZN_MEDIA_PICTURE_PLAIN is like nothing (sec 2300). */
#define FZN_MEDIA_PICTURE_PLAIN 20u
unsigned fzn_media_picture_print_says(const fzn_media_picture_print_t *p);

/* As 36 lower-case hex digits and a NUL, into `out` of at least 37 bytes. */
void fzn_media_picture_print_text(const fzn_media_picture_print_t *p, char *out);
/* Read back from exactly 36 hex digits: 0 where it is not that. */
int fzn_media_picture_print_read(const char *text, size_t len, fzn_media_picture_print_t *out);

/* HOW NEAR a piece of a picture and a part cut out of it print
 * (media/picture_part.h), which measure it on fewer pixels than two whole
 * files. */
#define FZN_MEDIA_PICTURE_PART_NEAR 20u

typedef enum fzn_media_picture_result {
	FZN_MEDIA_PICTURE_OK = 0,
	FZN_MEDIA_PICTURE_NONE = 1,      /* this build has no decoder */
	FZN_MEDIA_PICTURE_NO_PICTURE = 2 /* it would not open, or holds no picture */
} fzn_media_picture_result_t;

/* The grid of the picture at `path`, its first frame, turned upright from
 * EXIF `orientation` (0 or 1 for as stored); and the print of it. */
fzn_media_picture_result_t fzn_media_picture_grid_file(const char *path, int orientation,
                                                       uint32_t grid[FZN_MEDIA_PICTURE_GRID * FZN_MEDIA_PICTURE_GRID]);
fzn_media_picture_result_t fzn_media_picture_print_file(const char *path, int orientation,
                                                        fzn_media_picture_print_t *out);

/* The picture at `path`, its first frame, in grey: a byte a pixel, row after
 * row with nothing between, upright from EXIF `orientation`, neither side
 * over `side`, each pixel the mean of what it covers. `*out` the caller's to
 * free, NULL where there is none. */
fzn_media_picture_result_t fzn_media_picture_grey_file(const char *path, int orientation, unsigned side, uint8_t **out,
                                                       unsigned *width, unsigned *height);

/* The prints of the video at `path`: one at each of FZN_MEDIA_VIDEO_PRINTS
 * points spread through its length, turned upright by the rotation its
 * stream says. `*count` how many were printed, at most FZN_MEDIA_VIDEO_PRINTS:
 * a video too short to seek prints what it can. */
fzn_media_picture_result_t fzn_media_video_print_file(const char *path,
                                                      fzn_media_picture_print_t out[FZN_MEDIA_VIDEO_PRINTS],
                                                      size_t *count);

#endif
