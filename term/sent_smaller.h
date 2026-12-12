/*
 * WHAT IS SENT OF A PICTURE, in C: sec 1794, fuzzypickles' 20261212T1335Z.
 *
 * The window sends a photograph of more than FZN_SENT_SIDE on its longer side,
 * or a JPEG past FZN_SENT_BYTES, drawn again at that size -- upright, at
 * FZN_SENT_QUALITY, with nothing the camera wrote -- and anything else with
 * where it was taken zeroed (sec 1773, `gui/sent_copy.h`, over Qt). A host
 * without Qt -- a terminal, `fuzznet message-send-file` -- sent the photograph
 * whole, its place alone taken out (sec 1782). This is the window's rule for
 * a JPEG, over libjpeg-turbo as `term/jpeg_decode.h` is, so the three send a
 * photograph one way; a PNG past the side goes as it is, its place taken
 * out, as before.
 *
 * THE SMALLER COPY is decoded at the largest of 1, 1/2, 1/4 and 1/8 that is
 * still at least the side, averaged down to it, and written anew: no EXIF,
 * so no place, nothing to take out. Where it would not be smaller, or cannot
 * be made, the photograph goes as `fzn_media_placeless_copy` has it -- as the
 * window does. A build without libjpeg-turbo makes none.
 */
#ifndef FZN_TERM_SENT_SMALLER_H
#define FZN_TERM_SENT_SMALLER_H

#include <stddef.h>

/* The longer side of a photograph as it is sent, and the most bytes of one
 * that is sent as it is (the window's too). */
#define FZN_SENT_SIDE 2560
#define FZN_SENT_BYTES (3 * 1024 * 1024)
#define FZN_SENT_QUALITY 85

#ifdef __cplusplus
extern "C" {
#endif

/* THE FILE AT `path` MADE READY TO SEND, unless `whole` is asked:
 *   0  as it is: `copy` empty;
 *   1  a copy in `copy` (`cap` of room), to send in its place: `*smaller` 1
 *      for a photograph drawn smaller, 0 for one with its place zeroed;
 *  -1  where it was taken could not be taken out, `*why` saying why: not to
 *      be sent.
 * `smaller` and `why` may be NULL. fzn_media_placeless_free removes a copy. */
int fzn_media_sent_copy(const char *path, int whole, char *copy, size_t cap, int *smaller, const char **why);

#ifdef __cplusplus
}
#endif

#endif /* FZN_TERM_SENT_SMALLER_H */
