/* An address-book entry: pim/person.h, sec 1621. */
#include "person.h"

#include <string.h>

const char *const fzn_person_kind_names[FZN_PERSON_KIND_NAMES] = {
	"", "name", "email", "phone", "address", "org", "title", "url", "birthday", "note", "nickname", "contact", "uid",
	"other"
};

int fzn_person_kind_known(int kind)
{
	return kind >= FZN_PERSON_NAME && kind <= FZN_PERSON_OTHER;
}

/* ---- the entry: an item, of the address book's kinds (sec 1625) -------- */

void fzn_person_begin(fzn_person_builder_t *b, uint8_t *scratch, size_t cap)
{
	fzn_item_begin(b, scratch, cap);
}

void fzn_person_add(fzn_person_builder_t *b, int kind, uint8_t pref, const uint8_t *type, size_t type_len,
                    const uint8_t *value, size_t value_len)
{
	/* ONLY THE KINDS THIS BUILD KNOWS are written; one a newer host wrote
	 * is read, never made here. */
	if (b && (kind < FZN_PERSON_NAME || kind > FZN_PERSON_OTHER)) {
		b->failed = 1;
		return;
	}
	fzn_item_add(b, kind, pref, type, type_len, value, value_len);
}

int fzn_person_finish(const fzn_person_builder_t *b, uint8_t *out, size_t cap, size_t *len)
{
	return fzn_item_finish(b, out, cap, len);
}

int fzn_person_valid(const uint8_t *body, size_t len)
{
	return fzn_item_valid(body, len);
}

size_t fzn_person_count(const uint8_t *body, size_t len)
{
	return fzn_item_count(body, len);
}

int fzn_person_field(const uint8_t *body, size_t len, size_t index, fzn_person_field_t *out)
{
	return fzn_item_field(body, len, index, out);
}
