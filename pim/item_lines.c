/* An item as lines: pim/item_lines.h, sec 1626. Moved into C from the
 * notebook's own, so a terminal parses as the notebook does. */
#include "item_lines.h"

#include <stdio.h>
#include <string.h>

struct out {
	char *at;
	size_t cap, used;
	int failed;
};

static void put(struct out *o, const void *s, size_t n)
{
	if (o->failed || o->used + n >= o->cap) {
		o->failed = 1;
		return;
	}
	memcpy(o->at + o->used, s, n);
	o->used += n;
	o->at[o->used] = '\0';
}

int fzn_item_lines_write(const uint8_t *body, size_t body_len, const char *const *names, size_t n_names, char *out,
                         size_t cap, size_t *len)
{
	struct out o = { out, cap, 0, 0 };
	fzn_item_field_t f;
	size_t i, k;

	if (!out || !cap || !len || !names || !fzn_item_valid(body, body_len))
		return 0;
	out[0] = '\0';
	for (i = 0; fzn_item_field(body, body_len, i, &f); i++) {
		if (i)
			put(&o, "\n", 1u);
		if (f.kind > 0 && (size_t)f.kind < n_names && names[f.kind]) {
			put(&o, names[f.kind], strlen(names[f.kind]));
		} else {
			char unknown[8];
			int w = snprintf(unknown, sizeof(unknown), "#%d", f.kind);

			put(&o, unknown, (size_t)w);
		}
		/* A TYPE's `:` AND `\` ESCAPED, sec 1691: an invitation's
		 * `CN="Sales: Ann"` ended the head at its `: `, and the line did
		 * not read, so no edit of the event could be saved. */
		if (f.type_len) {
			put(&o, " (", 2u);
			for (k = 0; k < f.type_len; k++) {
				if (f.type[k] == ':' || f.type[k] == '\\')
					put(&o, "\\", 1u);
				put(&o, &f.type[k], 1u);
			}
			put(&o, ")", 1u);
		}
		/* A PREFERENCE's RANK where it is not 1, sec 1691: vCard's PREF
		 * runs 1 to 100, and a bare `*` read back as 1 changed it. */
		if (f.pref == 1u) {
			put(&o, " *", 2u);
		} else if (f.pref) {
			char rank[8];
			int w = snprintf(rank, sizeof(rank), " *%u", (unsigned)f.pref);

			put(&o, rank, (size_t)w);
		}
		put(&o, ": ", 2u);
		for (k = 0; k < f.value_len; k++) {
			if (f.value[k] == '\\')
				put(&o, "\\\\", 2u);
			else if (f.value[k] == '\n')
				put(&o, "\\n", 2u);
			/* A TAB, A RETURN, and a space at either end, sec 1691: the
			 * reader trims a line's blanks, as the editor gives it back,
			 * so a value's own were lost on any edit. */
			else if (f.value[k] == '\t')
				put(&o, "\\t", 2u);
			else if (f.value[k] == '\r')
				put(&o, "\\r", 2u);
			else if (f.value[k] == ' ' && (k == 0 || k + 1u == f.value_len))
				put(&o, "\\s", 2u);
			else
				put(&o, &f.value[k], 1u);
		}
	}
	if (o.failed)
		return 0;
	*len = o.used;
	return 1;
}

static int blank(char c)
{
	return c == ' ' || c == '\t' || c == '\r';
}

static int same(const char *a, size_t n, const char *b)
{
	size_t i;

	if (strlen(b) != n)
		return 0;
	for (i = 0; i < n; i++) {
		char x = a[i] >= 'A' && a[i] <= 'Z' ? (char)(a[i] + 32) : a[i];
		char y = b[i] >= 'A' && b[i] <= 'Z' ? (char)(b[i] + 32) : b[i];

		if (x != y)
			return 0;
	}
	return 1;
}

int fzn_item_lines_read(const char *text, size_t len, const char *const *names, size_t n_names,
                        int (*writes)(int kind), uint8_t *scratch, size_t scratch_cap, uint8_t *out, size_t cap,
                        size_t *out_len, size_t *bad_line, fzn_item_lines_why_t *why)
{
	static uint8_t value[FZN_ITEM_TEXT_MAX], type[FZN_ITEM_TEXT_MAX];
	fzn_item_builder_t b;
	size_t at = 0, line = 0;

	if (!bad_line || !why)
		return 0;
	*bad_line = 0;
	*why = FZN_ITEM_LINES_OK;
	if ((!text && len) || !names || !scratch || !out || !out_len)
		return 0;
	fzn_item_begin(&b, scratch, scratch_cap);
	while (at <= len) {
		size_t start = at, end, colon, head_end, type_at = 0, type_len = 0, v = 0, i, k;
		int kind = 0, pref = 0;

		while (at < len && text[at] != '\n')
			at++;
		end = at++;
		line++;
		/* TRIMMED, as the notebook's editor gives it back. */
		while (start < end && blank(text[start]))
			start++;
		while (end > start && blank(text[end - 1u]))
			end--;
		if (start == end) {
			if (at > len)
				break;
			continue;
		}
		*bad_line = line;
		/* THE HEAD ENDS AT THE FIRST ": ", or at a ":" ending the line --
		 * not one escaped in a type, `\:`. */
		for (colon = start; colon + 1u < end && !(text[colon] == ':' && text[colon + 1u] == ' '); colon++)
			if (text[colon] == '\\' && colon + 2u < end)
				colon++;
		if (colon + 1u >= end) {
			if (text[end - 1u] != ':') {
				*why = FZN_ITEM_LINES_NO_COLON;
				return 0;
			}
			colon = end - 1u;
		}
		head_end = colon;
		while (head_end > start && blank(text[head_end - 1u]))
			head_end--;
		/* `*`, or `*N` with its rank. */
		for (i = head_end; i > start && text[i - 1u] >= '0' && text[i - 1u] <= '9'; i--)
			;
		if (i > start && text[i - 1u] == '*' && head_end - i <= 3u) {
			size_t d;

			pref = 0;
			for (d = i; d < head_end; d++)
				pref = (pref * 10) + (text[d] - '0');
			if (i == head_end)
				pref = 1;
			if (pref < 1 || pref > 255) {
				*why = FZN_ITEM_LINES_NO_KIND;
				return 0;
			}
			head_end = i - 1u;
			while (head_end > start && blank(text[head_end - 1u]))
				head_end--;
		}
		if (head_end > start && text[head_end - 1u] == ')') {
			for (i = start; i + 1u < head_end && !(text[i] == ' ' && text[i + 1u] == '('); i++)
				;
			if (i + 1u < head_end) {
				type_at = i + 2u;
				type_len = head_end - 1u - type_at;
				head_end = i;
			}
		}
		for (i = 1; i < n_names; i++)
			if (names[i] && same(text + start, head_end - start, names[i]))
				kind = (int)i;
		if (!kind && head_end - start >= 2u && text[start] == '#') {
			for (i = start + 1u; i < head_end && text[i] >= '0' && text[i] <= '9' && kind < 256; i++)
				kind = (kind * 10) + (text[i] - '0');
			if (i != head_end || kind < 1 || kind > 255)
				kind = 0;
		}
		if (!kind) {
			*why = FZN_ITEM_LINES_NO_KIND;
			return 0;
		}
		if (writes && (size_t)kind < n_names && !writes(kind)) {
			*why = FZN_ITEM_LINES_REFUSED;
			return 0;
		}
		/* `\n` A NEWLINE, `\\` A BACKSLASH. */
		for (i = colon + 2u <= end ? colon + 2u : end; i < end; i++) {
			if (v == sizeof(value)) {
				*why = FZN_ITEM_LINES_TOO_LONG;
				return 0;
			}
			if (text[i] == '\\' && i + 1u < end) {
				i++;
				value[v++] = text[i] == 'n'   ? (uint8_t)'\n'
				             : text[i] == 't' ? (uint8_t)'\t'
				             : text[i] == 'r' ? (uint8_t)'\r'
				             : text[i] == 's' ? (uint8_t)' '
				                              : (uint8_t)text[i];
			} else {
				value[v++] = (uint8_t)text[i];
			}
		}
		/* THE TYPE UNESCAPED, `\:` and `\\`. */
		if (type_len > sizeof(type)) {
			*why = FZN_ITEM_LINES_TOO_LONG;
			return 0;
		}
		for (i = 0, k = 0; i < type_len; i++) {
			if (text[type_at + i] == '\\' && i + 1u < type_len)
				i++;
			type[k++] = (uint8_t)text[type_at + i];
		}
		fzn_item_add(&b, kind, (uint8_t)pref, type, k, value, v);
		if (b.failed) {
			*why = FZN_ITEM_LINES_TOO_LONG;
			return 0;
		}
		if (at > len)
			break;
	}
	*bad_line = 0;
	if (!fzn_item_finish(&b, out, cap, out_len)) {
		*why = FZN_ITEM_LINES_TOO_LONG;
		return 0;
	}
	return 1;
}
