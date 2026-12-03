/*
 * AN ITEM AS LINES, project.md sec 1626: the text form a person edits an
 * item's fields in -- an address-book entry's, an event's -- one field a
 * line,
 *     KIND[ (TYPE)][ *]: VALUE
 * the kind's name, the type words in brackets, `*` where it is preferred,
 * and the value with a newline written `\n` and a backslash `\\`, so a
 * field stays one line. The notebook (gui/notebook_view.cpp) and a
 * terminal both edit an item this way, through this one formatter and
 * parser, so what one writes the other reads the same (fuzzypickles' ask,
 * inbox 20261202T2240Z).
 *
 * The kinds' names are the item type's: `names[k]` is kind k's, `names[0]`
 * unused. A kind past the names -- one a newer host wrote -- is written
 * `#K` and read back as kind K, so an edit keeps it.
 */
#ifndef FZN_PIM_ITEM_LINES_H
#define FZN_PIM_ITEM_LINES_H

#include "item.h"

#include <stddef.h>
#include <stdint.h>

typedef enum fzn_item_lines_why {
	FZN_ITEM_LINES_OK = 0,
	FZN_ITEM_LINES_NO_COLON = 1, /* a line that is not `KIND: VALUE` */
	FZN_ITEM_LINES_NO_KIND = 2,  /* a kind the item type does not name */
	FZN_ITEM_LINES_TOO_LONG = 3, /* a field or the item past its bounds */
	FZN_ITEM_LINES_REFUSED = 4   /* a kind the item type does not write */
} fzn_item_lines_why_t;

/* `body`'s fields as lines, NUL-terminated: 1 with `*len` bytes in `out`,
 * or 0 for a body that is not an item, or no room. */
int fzn_item_lines_write(const uint8_t *body, size_t body_len, const char *const *names, size_t n_names, char *out,
                         size_t cap, size_t *len);

/* `len` bytes of lines read back into an item body in `out` (`cap`),
 * built in `scratch` (`scratch_cap`, a body's bound): 1 with `*out_len`,
 * or 0 with the first line that does not read in `*bad_line`, from 1, and
 * why in `*why`. `writes(kind)`, where given, says which kinds the item
 * type writes. An empty line is passed over. */
int fzn_item_lines_read(const char *text, size_t len, const char *const *names, size_t n_names,
                        int (*writes)(int kind), uint8_t *scratch, size_t scratch_cap, uint8_t *out, size_t cap,
                        size_t *out_len, size_t *bad_line, fzn_item_lines_why_t *why);

#endif /* FZN_PIM_ITEM_LINES_H */
