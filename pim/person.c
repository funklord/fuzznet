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

/* ---- two entries made one, sec 1687 --------------------------------------- */

/* A kind an entry says once: the second is not added beside the first. */
static int once_only(int kind)
{
	return kind == FZN_PERSON_NAME || kind == FZN_PERSON_BIRTHDAY || kind == FZN_PERSON_UID
	       || kind == FZN_PERSON_CONTACT || kind == FZN_PERSON_ORG || kind == FZN_PERSON_TITLE;
}

/* A phone's digits, and a leading `+`, into `out`: its length. */
static size_t digits(const uint8_t *v, size_t n, uint8_t *out, size_t cap)
{
	size_t i, k = 0;

	for (i = 0; i < n && k < cap; i++)
		if ((v[i] >= '0' && v[i] <= '9') || (v[i] == '+' && k == 0))
			out[k++] = v[i];
	return k;
}

/* Whether two values of `kind` say the same. */
static int same_value(int kind, const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len)
{
	size_t i;

	if (kind == FZN_PERSON_PHONE) {
		uint8_t da[64], db[64];
		size_t na = digits(a, a_len, da, sizeof(da)), nb = digits(b, b_len, db, sizeof(db));

		return na && na == nb && !memcmp(da, db, na);
	}
	if (a_len != b_len)
		return 0;
	if (kind == FZN_PERSON_EMAIL) {
		for (i = 0; i < a_len; i++)
			if ((a[i] >= 'A' && a[i] <= 'Z' ? a[i] | 0x20 : a[i]) != (b[i] >= 'A' && b[i] <= 'Z' ? b[i] | 0x20 : b[i]))
				return 0;
		return 1;
	}
	return !memcmp(a, b, a_len);
}

int fzn_person_merge(const uint8_t *keep, size_t keep_len, const uint8_t *other, size_t other_len, uint8_t *scratch,
                     size_t scratch_cap, uint8_t *out, size_t cap, size_t *out_len)
{
	fzn_person_builder_t b;
	fzn_person_field_t f, g;
	size_t i, j;

	if (!out_len || !fzn_person_valid(keep, keep_len) || !fzn_person_valid(other, other_len))
		return 0;
	fzn_person_begin(&b, scratch, scratch_cap);
	for (i = 0; fzn_person_field(keep, keep_len, i, &f); i++)
		fzn_person_add(&b, f.kind, f.pref, f.type, f.type_len, f.value, f.value_len);
	for (i = 0; fzn_person_field(other, other_len, i, &f); i++) {
		int held = 0;

		for (j = 0; !held && fzn_person_field(keep, keep_len, j, &g); j++) {
			if (g.kind != f.kind)
				continue;
			if (once_only(f.kind))
				held = 1;
			else if (f.kind == FZN_PERSON_OTHER)
				held = g.type_len == f.type_len && !memcmp(g.type, f.type, f.type_len)
				       && same_value(f.kind, g.value, g.value_len, f.value, f.value_len);
			else
				held = same_value(f.kind, g.value, g.value_len, f.value, f.value_len);
		}
		if (!held)
			fzn_person_add(&b, f.kind, f.pref, f.type, f.type_len, f.value, f.value_len);
	}
	return fzn_person_finish(&b, out, cap, out_len);
}
