/* A PIM item's fields: pim/item.h, sec 1625. Moved from pim/person.c, the
 * address book's, when the calendar came to share it. */
#include "item.h"
#include "../wire/generated/item.h"
#include "../wire/generated/item_build.h"

#include <string.h>

/* ---- the item ------------------------------------------------------------ */

void fzn_item_begin(fzn_item_builder_t *b, uint8_t *scratch, size_t cap)
{
	if (!b)
		return;
	b->fields = scratch;
	b->cap = scratch ? cap : 0u;
	b->used = 0;
	b->failed = !scratch;
}

void fzn_item_add(fzn_item_builder_t *b, int kind, uint8_t pref, const uint8_t *type, size_t type_len,
                    const uint8_t *value, size_t value_len)
{
	/* EACH STRING A `text` FIRST, its length before it, which the field
	 * takes whole. */
	static uint8_t type_text[FZN_ITEM_TEXT_MAX + 2u], value_text_built[FZN_ITEM_TEXT_MAX + 2u];
	uint32_t wrote = 0, tn = 0, vn = 0;

	if (!b || b->failed)
		return;
	if (kind < 1 || kind > 255 || pref > 100u || type_len > FZN_ITEM_TEXT_MAX
	    || value_len > FZN_ITEM_TEXT_MAX || (!type && type_len) || (!value && value_len)
	    || b->cap - b->used > UINT32_MAX
	    || fzn_item_text_build(type_text, sizeof(type_text), type ? type : (const uint8_t *)"",
	                             (uint32_t)type_len, &tn)
	               != SITU_OK
	    || fzn_item_text_build(value_text_built, sizeof(value_text_built), value ? value : (const uint8_t *)"",
	                             (uint32_t)value_len, &vn)
	               != SITU_OK
	    || fzn_item_field_build(b->fields + b->used, (uint32_t)(b->cap - b->used), (uint8_t)kind, pref,
	                              type_text, tn, value_text_built, vn, &wrote)
	               != SITU_OK) {
		b->failed = 1;
		return;
	}
	b->used += wrote;
}

int fzn_item_finish(const fzn_item_builder_t *b, uint8_t *out, size_t cap, size_t *len)
{
	uint32_t wrote = 0;

	if (!b || b->failed || !out || !len || cap > UINT32_MAX || b->used > UINT32_MAX
	    || fzn_item_body_build(out, (uint32_t)cap, 1u, b->fields, (uint32_t)b->used, &wrote) != SITU_OK)
		return 0;
	*len = wrote;
	return 1;
}

static int open_body(const uint8_t *body, size_t len, situ_msg_t *msg, situ_view_t *view)
{
	uint32_t need = 0;

	if (!body || len > UINT32_MAX || fzn_item_body_required(body, (uint32_t)len, &need) != SITU_OK
	    || need != len)
		return 0;
	situ_msg_init(msg, (uint8_t *)(uintptr_t)body, (uint32_t)len);
	return fzn_item_body_view(msg, 0, (uint32_t)len, view) == SITU_OK
	       && fzn_item_body_validate(*view) == SITU_OK;
}

int fzn_item_valid(const uint8_t *body, size_t len)
{
	situ_msg_t msg;
	situ_view_t view;

	return open_body(body, len, &msg, &view);
}

size_t fzn_item_count(const uint8_t *body, size_t len)
{
	situ_msg_t msg;
	situ_view_t view;

	return open_body(body, len, &msg, &view) ? fzn_item_body_count_get(view) : 0u;
}

int fzn_item_field(const uint8_t *body, size_t len, size_t index, fzn_item_field_t *out)
{
	situ_msg_t msg;
	situ_view_t view, f, type, value;

	if (!out || !open_body(body, len, &msg, &view) || index >= fzn_item_body_count_get(view)
	    || fzn_item_body_fields_at(view, (uint32_t)index, &f) != SITU_OK
	    || fzn_item_field_type_view(f, &type) != SITU_OK || fzn_item_field_value_view(f, &value) != SITU_OK)
		return 0;
	out->kind = (int)fzn_item_field_what_get(f);
	out->pref = fzn_item_field_pref_get(f);
	out->type = fzn_item_text_bytes_ptr(type);
	out->type_len = fzn_item_text_bytes_len(type);
	out->value = fzn_item_text_bytes_ptr(value);
	out->value_len = fzn_item_text_bytes_len(value);
	return 1;
}
