/*
 * A FILE SENT WITHOUT WHERE IT WAS TAKEN, as one call: project.md sec 1782.
 *
 * What a picture or a video says of where it was taken (`fzn_media_place_spans`,
 * secs 1773 and 1779) is written over in zeroes in a copy, and the copy is what
 * a program hands its node to send. The window does this through Qt
 * (`gui/sent_copy.h`), and draws a large photograph smaller besides; this is
 * the same taking out, in C, for a host without Qt -- the command line and a
 * terminal client -- so that they do it one way.
 *
 * THE COPY IS NAMED AS THE FILE IS, in a directory of its own made for it,
 * so a node that names what it sends by the file it is given names it
 * `beach.jpg`, not a staging name. That directory is this user's alone (0700),
 * in `$XDG_CACHE_HOME/fuzznet`, else `~/.cache/fuzznet`, else `$TMPDIR` or
 * `/tmp`, where the window stages too; the copy is no more readable than the
 * file it came from. `fzn_media_placeless_free` removes both.
 *
 * WHAT CANNOT BE TAKEN OUT IS NOT SENT: a file that says where in more places
 * than are counted, or one that cannot be read or copied, is refused with why.
 */
#ifndef FZN_MEDIA_PLACELESS_H
#define FZN_MEDIA_PLACELESS_H

#include <stddef.h>

/* THE FILE AT `path` made ready to send:
 *   0  it says nothing of where it was taken, or is no file this reads -- send it
 *      as it is; `copy` empty;
 *   1  a copy without the place made, its path in `copy`, `cap` of room;
 *  -1  where it was taken could not be taken out, `*why` saying why: not to be
 *      sent. */
int fzn_media_placeless_copy(const char *path, char *copy, size_t cap, const char **why);

/* WHERE A COPY OF `path` GOES, keeping its name: a directory `send-XXXXXX`
 * made for it, this user's alone, under the staging directory above; its path
 * in `copy`, `cap` of room, nothing written there yet. 1, or 0 with `copy`
 * empty. fzn_media_placeless_free removes both. */
int fzn_media_stage_named(const char *path, char *copy, size_t cap);

/* The copy `copy` names gone, and the directory made for it. Nothing for an
 * empty one. */
void fzn_media_placeless_free(const char *copy);

#endif
