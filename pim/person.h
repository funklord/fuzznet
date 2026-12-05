/*
 * AN ADDRESS-BOOK ENTRY, project.md sec 1621: a person, or an organisation,
 * kept as a note of the PERSON type (notes/note.h) -- the holder's one item
 * store, address book first (2026-12-02, sec 1616). The note's title is the
 * name shown, its labels the entry's categories, and its text the entry's
 * fields, laid out by `pim/item.situ` as every item's are (sec 1625).
 *
 * A FIELD is a kind (below), a preference (vCard's PREF, 1 the most
 * preferred, 0 none), a type word as vCard writes it (`home`, `work,voice`;
 * empty for none) and a value. A name's five parts and an address's seven,
 * and an organisation's units, are kept as vCard writes them: separated by
 * `;`, a part's own `;`, `,` and `\` escaped. Every other value is kept
 * as itself.
 *
 * vCard 3.0 and 4.0 (RFC 6350) are read in and written out here: one
 * entry per BEGIN:VCARD. A property this build does not map is kept as
 * OTHER, its name and parameters as written in the type and its value as
 * written, and written back out as it came -- an entry read in and written
 * out loses nothing. vCard 2.1's bare parameters (`TEL;CELL:`) are not in
 * the content-line grammar, and a card holding one is refused and said.
 */
#ifndef FZN_PIM_PERSON_H
#define FZN_PIM_PERSON_H

#include "item.h"

#include <stddef.h>
#include <stdint.h>

enum fzn_person_field_kind {
	FZN_PERSON_NAME = 1,
	FZN_PERSON_EMAIL = 2,
	FZN_PERSON_PHONE = 3,
	FZN_PERSON_ADDRESS = 4,
	FZN_PERSON_ORG = 5,
	FZN_PERSON_TITLE = 6,
	FZN_PERSON_URL = 7,
	FZN_PERSON_BIRTHDAY = 8,
	FZN_PERSON_NOTE = 9,
	FZN_PERSON_NICKNAME = 10,
	/* A fuzznet contact's key, 64 hex digits: this entry is that peer. */
	FZN_PERSON_CONTACT = 11,
	FZN_PERSON_UID = 12,
	FZN_PERSON_OTHER = 13
};

/* The longest a type word or a value is: an item's (sec 1625). */
#define FZN_PERSON_TEXT_MAX FZN_ITEM_TEXT_MAX

/* AN ENTRY IS AN ITEM, sec 1625: its fields and its builder are
 * `pim/item.h`'s, the kinds above its own. */
typedef fzn_item_field_t fzn_person_field_t;
typedef fzn_item_builder_t fzn_person_builder_t;

void fzn_person_begin(fzn_person_builder_t *b, uint8_t *scratch, size_t cap);
void fzn_person_add(fzn_person_builder_t *b, int kind, uint8_t pref, const uint8_t *type, size_t type_len,
                    const uint8_t *value, size_t value_len);
/* 1 with the body's `*len` bytes in `out`, or 0. */
int fzn_person_finish(const fzn_person_builder_t *b, uint8_t *out, size_t cap, size_t *len);

/* THE KINDS' NAMES, as an entry's lines write them (`pim/item_lines.h`):
 * `fzn_person_kind_names[k]` is kind k's, FZN_PERSON_KIND_NAMES of them,
 * [0] unused; and whether this build writes kind k. */
#define FZN_PERSON_KIND_NAMES 14u
extern const char *const fzn_person_kind_names[FZN_PERSON_KIND_NAMES];
int fzn_person_kind_known(int kind);

/* Whether `len` bytes are one entry, and exactly one. */
int fzn_person_valid(const uint8_t *body, size_t len);

/* How many fields, and field `index` into `*out` (its pointers into
 * `body`): 1, or 0 past the last or for a body that is not one. */
size_t fzn_person_count(const uint8_t *body, size_t len);
int fzn_person_field(const uint8_t *body, size_t len, size_t index, fzn_person_field_t *out);

/* TWO ENTRIES FOR ONE PERSON MADE ONE, sec 1687: every field of `keep`,
 * and each of `other`'s it does not already say -- one of a kind an entry
 * has once (a name, a birthday, a UID, a contact, an organisation, a
 * title) only where `keep` has none; any other unless an equal one is
 * held, an email equal in any case and a phone by its digits. 1 with the
 * entry in `out` (built in `scratch`), or 0 where either is not an entry
 * or the result does not fit. */
int fzn_person_merge(const uint8_t *keep, size_t keep_len, const uint8_t *other, size_t other_len, uint8_t *scratch,
                     size_t scratch_cap, uint8_t *out, size_t cap, size_t *out_len);

/* ---- vCard --------------------------------------------------------------- */

typedef enum fzn_person_refusal {
	FZN_PERSON_UNPARSED = 1, /* a line not in the grammar, no name, no END */
	FZN_PERSON_TOO_LONG = 2  /* a line or a value past what an entry holds */
} fzn_person_refusal_t;

/* One entry read: its name (FN, or one made from N, ORG or EMAIL), its
 * categories NUL-separated, and its body; `left_out` how many of its
 * pictures and sounds -- PHOTO, LOGO, SOUND -- were past what an entry
 * holds and left out, the rest of the card kept (sec 1699). Return
 * nonzero to stop. */
typedef int (*fzn_person_take_fn)(void *ctx, const uint8_t *name, size_t name_len,
                                  const uint8_t *labels, size_t labels_len, const uint8_t *body,
                                  size_t body_len, size_t left_out);
/* One card refused, by the name it had where it had one. */
typedef void (*fzn_person_refused_fn)(void *ctx, fzn_person_refusal_t why, const uint8_t *name,
                                      size_t name_len);

/* Each card of `len` bytes of vCard, taken or refused; 1, or 0 when `take`
 * stopped it. */
int fzn_person_from_vcard(const uint8_t *vcf, size_t len, fzn_person_take_fn take, void *ctx,
                          fzn_person_refused_fn refused, void *refused_ctx);

/* An entry as one vCard 4.0, BEGIN to END, CRLF lines folded at 75
 * octets: 1 with `*len` bytes in `out`, NUL-terminated, or 0 when it does
 * not fit or the body is not one. */
int fzn_person_to_vcard(const uint8_t *name, size_t name_len, const uint8_t *labels, size_t labels_len,
                        const uint8_t *body, size_t body_len, char *out, size_t cap, size_t *len);

#endif /* FZN_PIM_PERSON_H */
