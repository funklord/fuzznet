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

/* `grid` turned upright in place from EXIF orientation `orientation` (1 to
 * 8; anything else is taken as 1): 2 mirrored, 3 turned half round, 4
 * upside down mirrored, 5 mirrored across the diagonal, 6 to be turned a
 * quarter clockwise, 7 across the other diagonal, 8 a quarter anticlockwise. */
void fzn_media_picture_upright(uint32_t grid[FZN_MEDIA_PICTURE_GRID * FZN_MEDIA_PICTURE_GRID], int orientation);

/* How many of the 144 bits differ: under 20 for two copies of one picture,
 * near 72 for two unrelated (sec 1704 measures both). */
unsigned fzn_media_picture_distance(const fzn_media_picture_print_t *a, const fzn_media_picture_print_t *b);

/* As 36 lower-case hex digits and a NUL, into `out` of at least 37 bytes. */
void fzn_media_picture_print_text(const fzn_media_picture_print_t *p, char *out);
/* Read back from exactly 36 hex digits: 0 where it is not that. */
int fzn_media_picture_print_read(const char *text, size_t len, fzn_media_picture_print_t *out);

typedef enum fzn_media_picture_result {
	FZN_MEDIA_PICTURE_OK = 0,
	FZN_MEDIA_PICTURE_NONE = 1,      /* this build has no decoder */
	FZN_MEDIA_PICTURE_NO_PICTURE = 2 /* it would not open, or holds no picture */
} fzn_media_picture_result_t;

/* The print of the picture at `path`, its first frame, turned upright from
 * EXIF `orientation` (0 or 1 for as stored). */
fzn_media_picture_result_t fzn_media_picture_print_file(const char *path, int orientation,
                                                        fzn_media_picture_print_t *out);

/* The prints of the video at `path`: one at each of FZN_MEDIA_VIDEO_PRINTS
 * points spread through its length, turned upright by the rotation its
 * stream says. `*count` how many were printed, at most FZN_MEDIA_VIDEO_PRINTS:
 * a video too short to seek prints what it can. */
fzn_media_picture_result_t fzn_media_video_print_file(const char *path,
                                                      fzn_media_picture_print_t out[FZN_MEDIA_VIDEO_PRINTS],
                                                      size_t *count);

#endif
