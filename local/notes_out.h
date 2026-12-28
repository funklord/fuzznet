/*
 * A FOLDER OF NOTES TAKEN OUT AS FILES, project.md sec 2195: everything in it, and in
 * what is under it, in a directory a person can read without this program and take to
 * another. A step at a time, so a window goes on answering and a terminal can say how
 * far it is.
 *
 *   a note        TITLE.md: front matter (its title, when it was made, its labels, its
 *                 colour, pinned, archived), an empty line, its text as it is
 *   a list        the same, its items as `- [ ]` and `- [x]`
 *   its files     beside it under their own names, named at the end of it
 *   a folder      a directory; so is a note that has notes under it
 *   people        contacts.vcf in the directory of their folder
 *   events, tasks calendar.ics there
 *   mail          mail.mbox there
 *
 * `fzn_notes_import_text` (`notes/import.h`) reads the notes back, and an import of
 * the directory brings in the whole of it. What is in the trash is left out, an
 * earlier version of a note is not written, and each of a note's versions side by
 * side is a file. Nothing there already is written over: the directory is a new one,
 * and a name taken gets ` (2)`.
 *
 * The files of a note and the last three are written by the node, on its own file
 * system (sec 662), so this is for a node on the same machine.
 */
#ifndef FZN_LOCAL_NOTES_OUT_H
#define FZN_LOCAL_NOTES_OUT_H

#include <stddef.h>
#include <stdint.h>

#include "rpc.h"

typedef struct fzn_notes_out fzn_notes_out_t;

typedef struct fzn_notes_out_said {
	size_t notes;   /* notes and lists written */
	size_t files;   /* files that were attached */
	size_t others;  /* people, events, tasks and mail */
	size_t folders; /* directories made, the first not counted */
	size_t left;    /* what could not be written, the first few named in `names` */
	char names[600];
	char path[512]; /* the directory made */
	char why[256];  /* what stopped it, where a step answers -1 */
} fzn_notes_out_said_t;

/* `folder` (zeros for the top) into a new directory called `name` in `dir`, an
 * absolute path on one line. NULL, and why in `said`, where it cannot be made.
 * `c` is used at every step until it is let go. */
fzn_notes_out_t *fzn_notes_out_begin(fzn_rpc_t *c, const uint8_t folder[32], const char *dir, const char *name,
                                     fzn_notes_out_said_t *said);
/* THE NEXT NOTE, OR PART OF A FILE: 1 while there is more, 0 when it is all out, -1
 * where it cannot go on (`said->why`), what is written staying. */
int fzn_notes_out_step(fzn_notes_out_t *o, fzn_notes_out_said_t *said);
void fzn_notes_out_end(fzn_notes_out_t *o);

/* A NAME A FILE MAY HAVE, on Windows and a phone's card too, for a title: `_` for
 * what none holds, 150 bytes at most and never within a character, "untitled" for
 * nothing. */
void fzn_notes_out_name(const char *title, size_t len, char *out, size_t cap);

#endif
