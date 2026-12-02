/*
 * A PIM ITEM's FIELDS, project.md sec 1625: one layout for every kind of
 * item the one item store keeps (sec 1616), `pim/item.situ` -- an
 * address-book entry's (`pim/person.h`), an event's (`pim/event.h`). An
 * item is its fields, each a kind, a preference, a type word and a value;
 * what a kind means is the item type's own.
 *
 * Read, a kind is any number from 1: a kind a newer host writes still
 * reads here. Written, an item type says which kinds it writes, and its
 * own `add` refuses the rest.
 */
#ifndef FZN_PIM_ITEM_H
#define FZN_PIM_ITEM_H

#include <stddef.h>
#include <stdint.h>

/* The longest a type word or a value is: a u16's reach. */
#define FZN_ITEM_TEXT_MAX 65535u

typedef struct fzn_item_field {
	int kind;
	uint8_t pref;
	const uint8_t *type;
	size_t type_len;
	const uint8_t *value;
	size_t value_len;
} fzn_item_field_t;

/* AN ITEM BUILT a field at a time into the caller's buffer, then finished
 * into a body. A field that does not fit, or is not one, sets `failed`,
 * and the finish refuses. */
typedef struct fzn_item_builder {
	uint8_t *fields;
	size_t cap, used;
	int failed;
} fzn_item_builder_t;

void fzn_item_begin(fzn_item_builder_t *b, uint8_t *scratch, size_t cap);
/* A kind from 1 to 255; a preference to 100. */
void fzn_item_add(fzn_item_builder_t *b, int kind, uint8_t pref, const uint8_t *type, size_t type_len,
                  const uint8_t *value, size_t value_len);
/* 1 with the body's `*len` bytes in `out`, or 0. */
int fzn_item_finish(const fzn_item_builder_t *b, uint8_t *out, size_t cap, size_t *len);

/* Whether `len` bytes are one item, and exactly one. */
int fzn_item_valid(const uint8_t *body, size_t len);

/* How many fields, and field `index` into `*out` (its pointers into
 * `body`): 1, or 0 past the last or for a body that is not one. */
size_t fzn_item_count(const uint8_t *body, size_t len);
int fzn_item_field(const uint8_t *body, size_t len, size_t index, fzn_item_field_t *out);

#endif /* FZN_PIM_ITEM_H */
