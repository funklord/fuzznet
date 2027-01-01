/*
 * THE LIBRARY'S DUPLICATES, and which copy trumps: project.md sec 1704.
 *
 * A duplicate is the same picture, tune or video as other bytes -- a
 * photograph saved again smaller, a tune as MP3 and as FLAC, a video
 * encoded again -- told by what the host holding each printed of it
 * (media/picture_print.h, media/fingerprint.h) or by the recording
 * AcoustID named. Byte-identical copies are already one file, being one
 * root.
 *
 * FOUND WITHOUT COMPARING EVERY PAIR: a library of 100,000 photographs is
 * five billion pairs. A picture's 144 bits are cut into 16 pieces of 9,
 * and two prints within FZN_DUPLICATES_PICTURE_NEAR bits share at least
 * one piece whole, so only prints sharing a piece are compared; a tune's
 * window is indexed by its sub-fingerprints, as AcoustID's own index is,
 * and only windows sharing FZN_DUPLICATES_SOUND_SHARED of them are
 * compared; recordings by their id. Each match joins two files' groups.
 *
 * AND KEPT APART WHERE A PERSON WOULD: a picture is no duplicate of one
 * whose `taken` differs, or whose shape (width over height) differs by more
 * than 2 per cent, where both say -- so the shots of a burst, alike to the
 * eye and to the print, stay each other's; a tune or a video none of one
 * whose length differs by more than FZN_DUPLICATES_LENGTH_MS. Only files of
 * one kind are compared: a tune and its music video are not duplicates.
 *
 * TURNED OR MIRRORED FOR GOOD, sec 2300: a picture is looked up all eight
 * ways round. A BLANK PICTURE, or one smooth shade, is like nothing: all of
 * them print alike. WHAT MAY BE REMOVED without a person is less than what
 * is shown them, `fzn_duplicates_sure`.
 *
 * A PERSON'S WORD COMES FIRST: a copy they chose to keep (`kept`) trumps
 * its group whatever the order says; between two so chosen, the order.
 *
 * WHICH COPY TRUMPS, the person's order (FZN_DUPLICATES_TRUMP_DEFAULT):
 * each word a way one copy is better than another, compared only where
 * both copies say it, the first that differs deciding; the root last, so
 * every host that holds the same catalogue orders a group alike -- which
 * is what lets each remove its own trumped copies with nothing recorded.
 */
#ifndef FZN_NODE_DUPLICATES_H
#define FZN_NODE_DUPLICATES_H

#include <stddef.h>
#include <stdint.h>

#include "../media/fingerprint.h"
#include "../media/picture_print.h"

#define FZN_DUPLICATES_PICTURE_NEAR 15u      /* of 144 bits */
#define FZN_DUPLICATES_TURNED_NEAR 12u       /* and of a picture turned, looked for seven ways more */
#define FZN_DUPLICATES_PICTURE_SAME 3u       /* of two of one size, neither dated, to be one for sure */
#define FZN_DUPLICATES_SOUND_NEAR 0.15       /* of fzn_media_sound_print_distance */
#define FZN_DUPLICATES_SOUND_SHARED 4u       /* sub-fingerprints two windows share to be compared */
#define FZN_DUPLICATES_LENGTH_MS 2000u       /* a tune's or a video's, between copies */
#define FZN_DUPLICATES_RECORDING_MS 3000u    /* the same recording's copies */
#define FZN_DUPLICATES_ID_MAX 36u

typedef enum fzn_duplicates_kind {
	FZN_DUPLICATES_OTHER = 0,
	FZN_DUPLICATES_TUNE = 1,
	FZN_DUPLICATES_PICTURE = 2,
	FZN_DUPLICATES_VIDEO = 3
} fzn_duplicates_kind_t;

/* The methods, as bits; FZN_DUPLICATES_ALL every one. */
#define FZN_DUPLICATES_RECORDING 1u
#define FZN_DUPLICATES_SOUND 2u
#define FZN_DUPLICATES_LOOKS 4u /* pictures and videos */
#define FZN_DUPLICATES_ALL 7u

/* What one file's catalogue says, as the finder reads it. A value nobody
 * gave is 0, or empty, or `has_` 0. */
typedef struct fzn_duplicates_file {
	uint8_t root[32];
	fzn_duplicates_kind_t kind;
	int lossless;            /* 1 lossless, 0 lossy, -1 not known: by its kind */
	unsigned format;         /* its media type, any number one type alone has; 0 not known */
	uint64_t bytes;          /* the file's length */
	uint64_t duration_ms;
	uint32_t width, height;
	uint64_t taken;          /* as the catalogue's `taken`, 0 for none */
	int kept;                /* a person's word (`kept`): 0 none, 1 this copy, 2 this copy only */
	unsigned said;           /* how many things it says of itself: tags, a title */
	char recording[FZN_DUPLICATES_ID_MAX + 1u];
	int has_sound;
	uint32_t sound[FZN_MEDIA_SOUND_PRINT_N];
	int has_picture;
	fzn_media_picture_print_t picture;
	int has_even;
	fzn_media_picture_print_t even; /* its equal cells, for a caller that has the picture (picture_print.h) */
	size_t video_n;
	fzn_media_picture_print_t video[FZN_MEDIA_VIDEO_PRINTS];
	int media, printed;      /* the caller's, for its count of what is not compared yet (sec 2206) */
} fzn_duplicates_file_t;

/* THE TRUMP ORDER: at most FZN_DUPLICATES_TRUMP_MAX of these, the first
 * deciding. */
typedef enum fzn_duplicates_trump {
	FZN_TRUMP_LOSSLESS = 0, /* lossless over lossy */
	FZN_TRUMP_PIXELS = 1,   /* more pixels */
	FZN_TRUMP_RATE = 2,     /* more bytes a second of it, or bytes a pixel */
	FZN_TRUMP_LONGER = 3,   /* longer */
	FZN_TRUMP_SAID = 4,     /* says more of itself */
	FZN_TRUMP_LARGER = 5,   /* more bytes */
	FZN_TRUMP_SMALLER = 6   /* fewer bytes: for a phone keeping less */
} fzn_duplicates_trump_t;
#define FZN_DUPLICATES_TRUMP_MAX 7u
#define FZN_DUPLICATES_TRUMP_DEFAULT "lossless pixels rate longer said"

/* `text`, words apart by single spaces, each one of `lossless pixels rate
 * longer said larger smaller`, none twice and not both `larger` and
 * `smaller`, into `order`: how many, or 0 where it is not that. */
size_t fzn_duplicates_trump_read(const char *text, size_t len, fzn_duplicates_trump_t order[FZN_DUPLICATES_TRUMP_MAX]);

/* < 0 where `a` trumps `b`, > 0 where `b` trumps `a`; never 0 for two roots. */
int fzn_duplicates_compare(const fzn_duplicates_file_t *a, const fzn_duplicates_file_t *b,
                           const fzn_duplicates_trump_t *order, size_t order_n);

/* `lossless` for a kind, as media types say it. */
int fzn_duplicates_lossless(const char *kind, size_t len);

/* A NUMBER FOR media type `kind`, `len` bytes, the same for the same type
 * and never 0: `fzn_duplicates_file_t.format` (sec 1797). */
unsigned fzn_duplicates_format(const char *kind, size_t len);

/* WHETHER `f` IS THE COPY THAT TRUMPS ITS GROUP for sure enough to be
 * removed with nobody asked. A group may be joined by a third, and is shown
 * to a person for less: a picture is sure only where its own print is near
 * the trump's the same way up -- one turned or mirrored may have been meant
 * -- and not where both are of one size with no camera's date and more than
 * FZN_DUPLICATES_PICTURE_SAME bits apart, as two screenshots or two pages
 * of one book are. Any other kind, and a recording's copies, always. */
int fzn_duplicates_sure(const fzn_duplicates_file_t *f, const fzn_duplicates_file_t *trump);

/* THE GROUPS of `files`, by `methods`: `group[i]`, for each file, the index
 * of the file that trumps its group -- itself where it does, or where it is
 * in none; and `how[i]` the method that joined it (0 for none). Both of `n`
 * entries, the caller's. 0 where memory ran out, the groups then unset. */
int fzn_duplicates_find(const fzn_duplicates_file_t *files, size_t n, unsigned methods,
                        const fzn_duplicates_trump_t *order, size_t order_n, size_t *group, unsigned *how);

/* THE SAME GROUPS KEPT AS THE FILES CHANGE, sec 2206, and not found again
 * among all of them: 20,000 pictures took the node's loop two thirds of a
 * second at each finding, a minute apart, and whoever asked between waited
 * for one of their own. What one file is looked up by stands in an index,
 * so taking one in compares it with the few that share a piece of it, and
 * a file changed or gone has its own group alone looked at again.
 *
 * The groups are those `fzn_duplicates_find` makes of the same files, each
 * file's method the first of recording, sound and looks that joins it to
 * any. One thing may differ: a sub-fingerprint many windows hold says
 * nothing of any (duplicates.c, SOUND_BUCKET_MAX), and here a window is
 * judged by how many held it as it came.
 *
 * Every array is `n` long and by one index, a file's for as long as it is
 * kept; an index nobody has says `root` zero, a kind of
 * FZN_DUPLICATES_OTHER and no group. */
typedef struct fzn_duplicates_index {
	fzn_duplicates_file_t *files;
	size_t *group;  /* the copy that trumps its group, itself where it is in none */
	unsigned *how;  /* the method that joined it, 0 where it is in none */
	size_t n;
	size_t kept;    /* of the `n`, those with a file */
	size_t groups;
	uint64_t moved; /* one more at each change of any group */
	struct fzn_duplicates_inside *in;
} fzn_duplicates_index_t;

/* Empty, to group by `methods` and `order`: 0 where memory ran out. */
int fzn_duplicates_index_init(fzn_duplicates_index_t *ix, unsigned methods, const fzn_duplicates_trump_t *order,
                              size_t order_n);
void fzn_duplicates_index_free(fzn_duplicates_index_t *ix);

/* ONE FILE AS IT IS NOW, new or changed, and one that is no longer: 0 where
 * memory ran out, the index then to be made again. */
int fzn_duplicates_index_put(fzn_duplicates_index_t *ix, const fzn_duplicates_file_t *f);
void fzn_duplicates_index_drop(fzn_duplicates_index_t *ix, const uint8_t root[32]);

/* THE GROUPS A CHANGE BROKE, looked at again, at most `most` files of them:
 * nonzero while some are left, whose groups are not yet to be believed. */
int fzn_duplicates_index_settle(fzn_duplicates_index_t *ix, size_t most);

/* Where `root` is, or SIZE_MAX. */
size_t fzn_duplicates_index_at(const fzn_duplicates_index_t *ix, const uint8_t root[32]);

#endif
