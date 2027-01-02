/* See import.h. */

#define _POSIX_C_SOURCE 200809L /* gmtime_r */
#include "import.h"

#include "text.h"
#include "../wire/bytes.h"
#include "../wire/generated/json.h"
#include "../wire/json_walk.h"
#include "../pim/content_line.h"
#include "../pim/person.h"
#include "../pim/event.h"
#include "../pim/task.h"
#include "../pim/mail.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

/* One past a title's and labels' bounds, sec 513: these bound the scratch,
 * not what is accepted, and a field past its bound reaches the author whole
 * enough to be refused there rather than cut here. */
#define TITLE_CAP (FZN_NOTE_TITLE_MAX + 1u)
#define LABELS_CAP (FZN_NOTE_LABELS_MAX + 1u)
#define ITEM_CAP 0xffffu

/* The scratch a parsed note lives in while its callback runs. */
static uint8_t title[TITLE_CAP], text[FZN_NOTE_TEXT_MAX], labels[LABELS_CAP];
static uint8_t item[ITEM_CAP];

static void refuse(fzn_notes_import_refused_fn fn, void *ctx, fzn_notes_import_refusal_t why,
                   const uint8_t *t, size_t t_len)
{
	if (fn)
		fn(ctx, why, t, t_len);
}

/* ---- Keep: its JSON through situ (sec 1471) ------------------------------
 *
 * A Takeout note is one JSON object, framed and validated by situ's JSON
 * (`wire/json_walk.h`) and walked member by member; a key inside an
 * attachment or a list item is that member's, never the note's. What is
 * this file's own is reading a string's escapes, which situ frames and
 * does not spell out. */

typedef enum str_result { STR_OK, STR_LONG, STR_BAD } str_result_t;

static int hex4(const uint8_t *s, size_t len, size_t at, unsigned *out)
{
	unsigned v = 0;
	size_t i;

	if (len < at + 4u)
		return 0;
	for (i = 0; i < 4u; i++) {
		uint8_t c = s[at + i];

		v <<= 4;
		if (c >= '0' && c <= '9')
			v |= (unsigned)(c - '0');
		else if (c >= 'a' && c <= 'f')
			v |= (unsigned)(c - 'a' + 10);
		else if (c >= 'A' && c <= 'F')
			v |= (unsigned)(c - 'A' + 10);
		else
			return 0;
	}
	*out = v;
	return 1;
}

/* Append `n` bytes, or note that the value ran past `cap`. */
static void put(uint8_t *out, size_t cap, size_t *n, const uint8_t *b, size_t k, int *over)
{
	if (*over || !out || cap - *n < k) {
		*over = 1;
		return;
	}
	memcpy(out + *n, b, k);
	*n += k;
}

static void put_utf8(uint8_t *out, size_t cap, size_t *n, unsigned cp, int *over)
{
	uint8_t b[4];
	size_t k;

	if (cp < 0x80u) {
		b[0] = (uint8_t)cp;
		k = 1;
	} else if (cp < 0x800u) {
		b[0] = (uint8_t)(0xc0u | (cp >> 6));
		b[1] = (uint8_t)(0x80u | (cp & 0x3fu));
		k = 2;
	} else if (cp < 0x10000u) {
		b[0] = (uint8_t)(0xe0u | (cp >> 12));
		b[1] = (uint8_t)(0x80u | ((cp >> 6) & 0x3fu));
		b[2] = (uint8_t)(0x80u | (cp & 0x3fu));
		k = 3;
	} else {
		b[0] = (uint8_t)(0xf0u | (cp >> 18));
		b[1] = (uint8_t)(0x80u | ((cp >> 12) & 0x3fu));
		b[2] = (uint8_t)(0x80u | ((cp >> 6) & 0x3fu));
		b[3] = (uint8_t)(0x80u | (cp & 0x3fu));
		k = 4;
	}
	put(out, cap, n, b, k, over);
}

/*
 * A string's framed characters, `len` of them, decoded into `out`: LONG
 * when it ran past `cap`, BAD when it holds what no note may -- a NUL, raw
 * or escaped, a lone surrogate, an escape JSON does not have.
 */
static str_result_t keep_string(const uint8_t *s, size_t len, uint8_t *out, size_t cap, size_t *out_len)
{
	size_t i, n = 0;
	int over = 0;

	for (i = 0; i < len; i++) {
		uint8_t c = s[i];
		unsigned cp, low;

		if (c == 0u)
			return STR_BAD;
		if (c != '\\') {
			put(out, cap, &n, &c, 1u, &over);
			continue;
		}
		if (++i >= len)
			return STR_BAD;
		switch (s[i]) {
		case 'n': c = '\n'; break;
		case 't': c = '\t'; break;
		case 'r': c = '\r'; break;
		case 'b': c = '\b'; break;
		case 'f': c = '\f'; break;
		case '"': c = '"'; break;
		case '\\': c = '\\'; break;
		case '/': c = '/'; break;
		case 'u':
			/* \uXXXX, and a surrogate pair as one code point. A lone
			 * surrogate is no character, so the note is refused rather
			 * than given one. */
			if (!hex4(s, len, i + 1u, &cp))
				return STR_BAD;
			i += 4u;
			/* A NUL IS NO PART OF A NOTE: `notes/note.h` gives a title
			 * no NUL, and labels are separated by one. fuzzypickles'
			 * copy refuses it too. */
			if (cp == 0u || (cp >= 0xdc00u && cp <= 0xdfffu))
				return STR_BAD;
			if (cp >= 0xd800u && cp <= 0xdbffu) {
				if (len < i + 7u || s[i + 1u] != '\\' || s[i + 2u] != 'u'
				    || !hex4(s, len, i + 3u, &low) || low < 0xdc00u || low > 0xdfffu)
					return STR_BAD;
				i += 6u;
				cp = 0x10000u + ((cp - 0xd800u) << 10) + (low - 0xdc00u);
			}
			put_utf8(out, cap, &n, cp, &over);
			continue;
		default:
			return STR_BAD;
		}
		put(out, cap, &n, &c, 1u, &over);
	}
	*out_len = n;
	return over ? STR_LONG : STR_OK;
}

/* A TITLE PAST THE LIMIT, SHORTENED, sec 982: `n` bytes of whole characters
 * held, cut to at most FZN_NOTE_TITLE_MAX at a character's start. A long
 * title refused the whole note, its text with it, where fuzzypickles' import
 * kept the note and cut the title; the text is what the note is. */
static size_t title_cut(const uint8_t *t, size_t n)
{
	size_t keep = n < FZN_NOTE_TITLE_MAX ? n : FZN_NOTE_TITLE_MAX;

	while (keep && keep < n && (t[keep] & 0xc0u) == 0x80u)
		keep--;
	return keep;
}

/* KEEP'S COLOURS by the names its export writes, as Keep paints them
 * (0xRRGGBBAA, opaque); DEFAULT and a name not here are unset, sec 985. */
static uint32_t keep_colour(const uint8_t *name, size_t len)
{
	static const struct {
		const char *name;
		uint32_t rgba;
	} named[] = {
		{ "RED", 0xF28B82FFu },    { "ORANGE", 0xFBBC04FFu }, { "YELLOW", 0xFFF475FFu },
		{ "GREEN", 0xCCFF90FFu },  { "TEAL", 0xA7FFEBFFu },   { "BLUE", 0xCBF0F8FFu },
		{ "CERULEAN", 0xAECBFAFFu }, { "GRAY", 0xE8EAEDFFu }, { "PURPLE", 0xD7AEFBFFu },
		{ "PINK", 0xFDCFE8FFu },   { "BROWN", 0xE6C9A8FFu },
	};
	size_t i;

	for (i = 0; i < sizeof(named) / sizeof(named[0]); i++)
		if (strlen(named[i].name) == len && memcmp(named[i].name, name, len) == 0)
			return named[i].rgba;
	return 0u;
}

/* THE NOTE BEING READ, and what reading it found. */
struct keep_read {
	fzn_notes_import_entry_t *e;
	int bad, too_long, have_list;
	/* the list item or label being read */
	size_t item_len;
	int item_checked, have_item;
};

/* A value's string into `out`: its result, and STR_OK with nothing taken
 * -- `*taken` 0 -- for a value that is no string, which is left as if
 * absent, as a `null` title is. */
static str_result_t value_string(const situ_view_t *v, uint8_t *out, size_t cap, size_t *out_len, int *taken)
{
	const char *chars;
	size_t len;

	*taken = fzn_json_walk_string(v, &chars, &len);
	if (!*taken)
		return STR_OK;
	return keep_string((const uint8_t *)chars, len, out, cap, out_len);
}

static int is_true(const situ_view_t *v)
{
	return fzn_json_value_kind_get(*v) == 't';
}

/* A number's leading digits, or 0 for none or one past 64 bits. */
static uint64_t value_uint(const situ_view_t *v)
{
	const char *t;
	size_t len, i;
	uint64_t n = 0;

	if (!fzn_json_walk_number(v, &t, &len))
		return 0;
	for (i = 0; i < len && t[i] >= '0' && t[i] <= '9'; i++) {
		if (n > (UINT64_MAX - (uint64_t)(t[i] - '0')) / 10u)
			return 0; /* absurd: as absent */
		n = n * 10u + (uint64_t)(t[i] - '0');
	}
	return n;
}

/* A list item's or label's member: its text or name, and an item's tick. */
static int item_member(const char *key, size_t len, const situ_view_t *held, void *ctx, const char *text_key)
{
	struct keep_read *k = ctx;
	int taken = 0;
	str_result_t r;

	if (fzn_json_walk_key_is(key, len, text_key)) {
		r = value_string(held, item, sizeof(item), &k->item_len, &taken);
		k->bad |= r == STR_BAD;
		k->too_long |= r == STR_LONG;
		k->have_item |= taken;
	} else if (!strcmp(text_key, "text") && fzn_json_walk_key_is(key, len, "isChecked")) {
		k->item_checked = is_true(held);
		k->have_item = 1;
	}
	return 1;
}

static int list_member(const char *key, size_t len, const situ_view_t *held, void *ctx)
{
	return item_member(key, len, held, ctx, "text");
}

static int label_member(const char *key, size_t len, const situ_view_t *held, void *ctx)
{
	return item_member(key, len, held, ctx, "name");
}

/* A checklist's item, as notes/note.h keeps it: flags (u8) | text_len
 * (u16) | text. */
static int list_item(const situ_view_t *held, void *ctx)
{
	struct keep_read *k = ctx;
	fzn_notes_import_entry_t *e = k->e;

	k->item_len = 0;
	k->item_checked = 0;
	k->have_item = 0;
	if (!fzn_json_walk_members(held, list_member, k) || !k->have_item)
		return 1;
	{
		uint8_t head[3];
		size_t n = e->text_len;
		int over = 0;

		head[0] = k->item_checked ? FZN_NOTE_ITEM_FLAG_CHECKED : 0u;
		fzn_put_be16(head + 1, (uint16_t)k->item_len);
		put(text, sizeof(text), &n, head, 3u, &over);
		put(text, sizeof(text), &n, item, k->item_len, &over);
		k->too_long |= over;
		e->text_len = n;
	}
	return 1;
}

static int label(const situ_view_t *held, void *ctx)
{
	struct keep_read *k = ctx;
	fzn_notes_import_entry_t *e = k->e;
	size_t n = e->labels_len;
	int over = 0;
	const uint8_t nul = 0;

	k->item_len = 0;
	k->have_item = 0;
	if (!fzn_json_walk_members(held, label_member, k) || !k->item_len)
		return 1;
	/* A label with a NUL in it would split into two. */
	if (memchr(item, 0, k->item_len))
		k->bad = 1;
	if (n)
		put(labels, sizeof(labels), &n, &nul, 1u, &over);
	put(labels, sizeof(labels), &n, item, k->item_len, &over);
	k->too_long |= over;
	e->labels_len = n;
	return 1;
}

/* THE NAMES of the files beside the note being read. */
static uint8_t files[8192];

/* A NAME TO OPEN IN THE NOTE'S OWN DIRECTORY, and nothing that leads out of it:
 * the export is a file from elsewhere, and says what it likes. */
static int file_name_ok(const uint8_t *name, size_t n)
{
	size_t i;

	if (!n || name[0] == '.')
		return 0;
	for (i = 0; i < n; i++)
		if (name[i] < 0x20u || name[i] == 0x7fu || name[i] == '/' || name[i] == '\\')
			return 0;
	return 1;
}

static int attachment_member(const char *key, size_t len, const situ_view_t *held, void *ctx)
{
	struct keep_read *k = ctx;
	fzn_notes_import_entry_t *e = k->e;
	uint8_t name[256];
	size_t n = 0;
	int taken = 0, over = 0;
	const uint8_t nul = 0;

	/* ONE THAT IS NO NAME is left, and counted as left: no fault of the note. */
	if (!fzn_json_walk_key_is(key, len, "filePath")
	    || value_string(held, name, sizeof(name), &n, &taken) != STR_OK || !taken || !file_name_ok(name, n)
	    || e->files_len + n + 1u > sizeof(files))
		return 1;
	if (e->files_len)
		put(files, sizeof(files), &e->files_len, &nul, 1u, &over);
	put(files, sizeof(files), &e->files_len, name, n, &over);
	return 1;
}

static int attachment(const situ_view_t *held, void *ctx)
{
	if (fzn_json_value_kind_get(*held) != '{')
		return 1;
	((struct keep_read *)ctx)->e->attachments++;
	(void)fzn_json_walk_members(held, attachment_member, ctx);
	return 1;
}

static int note_member(const char *key, size_t len, const situ_view_t *held, void *ctx)
{
	struct keep_read *k = ctx;
	fzn_notes_import_entry_t *e = k->e;
	str_result_t r = STR_OK;
	int taken = 0;

	if (fzn_json_walk_key_is(key, len, "title")) {
		r = value_string(held, title, sizeof(title), &e->title_len, &taken);
		if (r == STR_LONG) {
			e->title_len = title_cut(title, e->title_len);
			r = STR_OK;
		}
	} else if (fzn_json_walk_key_is(key, len, "textContent") && !k->have_list) {
		r = value_string(held, text, sizeof(text), &e->text_len, &taken);
	} else if (fzn_json_walk_key_is(key, len, "listContent")) {
		/* THE LIST WINS over any text beside it: Keep writes one or the
		 * other, and a list's items are what the note is. */
		k->have_list = 1;
		e->content_type = FZN_NOTE_TYPE_LIST;
		e->text_len = 0;
		(void)fzn_json_walk_elements(held, list_item, k);
	} else if (fzn_json_walk_key_is(key, len, "labels")) {
		(void)fzn_json_walk_elements(held, label, k);
	} else if (fzn_json_walk_key_is(key, len, "attachments")) {
		(void)fzn_json_walk_elements(held, attachment, k);
	} else if (fzn_json_walk_key_is(key, len, "color")) {
		uint8_t name[16];
		size_t name_len = 0;

		r = value_string(held, name, sizeof(name), &name_len, &taken);
		if (r == STR_OK && taken)
			e->colour = keep_colour(name, name_len);
		r = r == STR_LONG ? STR_OK : r;
	} else if (fzn_json_walk_key_is(key, len, "isPinned")) {
		e->flags |= is_true(held) ? FZN_NOTE_FLAG_PINNED : 0u;
	} else if (fzn_json_walk_key_is(key, len, "isArchived")) {
		e->flags |= is_true(held) ? FZN_NOTE_FLAG_ARCHIVED : 0u;
	} else if (fzn_json_walk_key_is(key, len, "isTrashed")) {
		e->flags |= is_true(held) ? FZN_NOTE_FLAG_TRASHED : 0u;
	} else if (fzn_json_walk_key_is(key, len, "createdTimestampUsec")) {
		e->created_at_ms = value_uint(held) / 1000u;
	} else if (fzn_json_walk_key_is(key, len, "userEditedTimestampUsec")) {
		e->edited_at_ms = value_uint(held) / 1000u;
	}
	k->bad |= r == STR_BAD;
	k->too_long |= r == STR_LONG;
	return 1;
}

fzn_notes_err_t fzn_notes_import_keep(const uint8_t *json, size_t len, fzn_notes_import_fn fn,
                                      void *ctx, fzn_notes_import_refused_fn refused,
                                      void *refused_ctx)
{
	fzn_notes_import_entry_t e;
	struct keep_read k;
	situ_msg_t msg;
	situ_view_t note;

	if (!json || !fn)
		return FZN_NOTES_ERR_MALFORMED;
	memset(&e, 0, sizeof(e));
	memset(&k, 0, sizeof(k));
	e.content_type = FZN_NOTE_TYPE_NOTE;
	e.title = title;
	e.text = text;
	e.labels = labels;
	e.files = files;
	k.e = &e;
	/* ONE JSON OBJECT, whole: a file cut short or not JSON imports
	 * nothing of itself, where a scan would have kept what it had read. */
	if (!fzn_json_walk_frame((const char *)json, len, &msg, &note) || !fzn_json_walk_members(&note, note_member, &k))
		k.bad = 1;

	if (k.bad) {
		refuse(refused, refused_ctx, FZN_NOTES_IMPORT_UNPARSED, title, e.title_len);
		return FZN_NOTES_OK;
	}
	if (k.too_long) {
		refuse(refused, refused_ctx, FZN_NOTES_IMPORT_TOO_LONG, title, e.title_len);
		return FZN_NOTES_OK;
	}
	/* NOTHING BUT A PICTURE is a note (sec 1853). */
	if (e.title_len == 0u && e.text_len == 0u && !e.attachments) {
		refuse(refused, refused_ctx, FZN_NOTES_IMPORT_UNPARSED, title, 0u);
		return FZN_NOTES_OK;
	}
	return fn(ctx, &e) ? FZN_NOTES_ERR_FULL : FZN_NOTES_OK;
}

/* ---- a text file, sec 2195 ------------------------------------------------- */

/* THE LINE AT `*at`, without its end, CR LF's CR included; 0 past the last. */
static int text_line(const uint8_t *s, size_t len, size_t *at, const uint8_t **l, size_t *n)
{
	const uint8_t *end;

	if (*at >= len)
		return 0;
	*l = s + *at;
	end = memchr(*l, '\n', len - *at);
	*n = end ? (size_t)(end - *l) : len - *at;
	*at += *n + (end ? 1u : 0u);
	if (*n && (*l)[*n - 1u] == '\r')
		(*n)--;
	return 1;
}

static int blank(const uint8_t *l, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (l[i] != ' ' && l[i] != '\t')
			return 0;
	return 1;
}

static void trim(const uint8_t **l, size_t *n)
{
	while (*n && (**l == ' ' || **l == '\t')) {
		(*l)++;
		(*n)--;
	}
	while (*n && ((*l)[*n - 1u] == ' ' || (*l)[*n - 1u] == '\t'))
		(*n)--;
}

static int starts(const uint8_t *l, size_t n, const char *with)
{
	const size_t k = strlen(with);

	return n >= k && memcmp(l, with, k) == 0;
}

/* `YYYY-MM-DD[ T]HH:MM[:SS[.mmm]]`, read as UTC, in milliseconds; 0 for none. */
static uint64_t text_time(const uint8_t *v, size_t n)
{
	unsigned f[7] = { 0, 1, 1, 0, 0, 0, 0 };
	size_t i = 0, k;
	int64_t y, days;
	unsigned m, doy;

	for (k = 0; k < 7u && i < n; k++) {
		const size_t most = k == 0 ? 4u : k == 6u ? 3u : 2u;
		size_t got = 0;
		unsigned value = 0;

		while (i < n && got < most && v[i] >= '0' && v[i] <= '9') {
			value = (value * 10u) + (unsigned)(v[i++] - '0');
			got++;
		}
		if (got < (k == 6u ? 1u : most))
			break;
		for (; k == 6u && got < 3u; got++)
			value *= 10u;
		f[k] = value;
		if (i < n && (v[i] == '-' || v[i] == ':' || v[i] == 'T' || v[i] == ' ' || v[i] == '.'))
			i++;
		else
			i = k == 5u ? n : i;
	}
	if (k < 3u || f[0] < 1970u || !f[1] || f[1] > 12u || !f[2] || f[2] > 31u || f[3] > 23u || f[4] > 59u || f[5] > 60u)
		return 0;
	/* DAYS FROM 1970, the year begun in March. */
	y = (int64_t)f[0] - (f[1] <= 2u);
	m = f[1] > 2u ? f[1] - 3u : f[1] + 9u;
	doy = (((153u * m) + 2u) / 5u) + f[2] - 1u;
	days = (y / 400 * 146097) + ((y % 400) * 365) + ((y % 400) / 4) - ((y % 400) / 100) + (int64_t)doy - 719468;
	return ((((((uint64_t)days * 24u) + f[3]) * 60u) + f[4]) * 60u + f[5]) * 1000u + f[6];
}

/* A VALUE OF FRONT MATTER without its quotes, in place of `*l`: a double-quoted
 * one's `\\` and `\"` and `\n` undone, into `item`. */
static void text_value(const uint8_t **l, size_t *n)
{
	size_t i, used = 0;

	trim(l, n);
	if (*n < 2u || ((*l)[0] != '"' && (*l)[0] != '\'') || (*l)[*n - 1u] != (*l)[0])
		return;
	(*n) -= 2u;
	(*l)++;
	if ((*l)[-1] == '\'')
		return;
	for (i = 0; i < *n && used < sizeof(item); i++) {
		if ((*l)[i] == '\\' && i + 1u < *n) {
			i++;
			item[used++] = (*l)[i] == 'n' ? '\n' : (*l)[i];
		} else {
			item[used++] = (*l)[i];
		}
	}
	*l = item;
	*n = used;
}

/* ONE LABEL MORE, unquoted, a `#` before it off. */
static void text_label(fzn_notes_import_entry_t *e, const uint8_t *l, size_t n, int *over)
{
	const uint8_t nul = 0;

	text_value(&l, &n);
	if (n && l[0] == '#') {
		l++;
		n--;
	}
	if (!n)
		return;
	if (e->labels_len)
		put(labels, sizeof(labels), &e->labels_len, &nul, 1u, over);
	put(labels, sizeof(labels), &e->labels_len, l, n, over);
}

/* FRONT MATTER at the start of `s`, into `e`: how many bytes it is, 0 where there
 * is none or where it says what no note here holds, which stays in the text. */
static size_t text_front(const uint8_t *s, size_t len, fzn_notes_import_entry_t *e, int *named, int *over)
{
	size_t at = 0, n;
	const uint8_t *l;
	int tags = 0, others = 0, titled = 0;

	*named = 0;
	if (!text_line(s, len, &at, &l, &n) || n != 3u || memcmp(l, "---", 3u) != 0)
		return 0;
	while (text_line(s, len, &at, &l, &n)) {
		const uint8_t *colon, *v;
		size_t key, v_len;

		if (n == 3u && memcmp(l, "---", 3u) == 0) {
			*named = titled;
			return others ? 0u : at;
		}
		if (blank(l, n))
			continue;
		/* `  - one`, of the tags above it. */
		if (tags && (l[0] == ' ' || l[0] == '\t' || l[0] == '-')) {
			trim(&l, &n);
			if (n && l[0] == '-')
				text_label(e, l + 1, n - 1u, over);
			continue;
		}
		tags = 0;
		colon = memchr(l, ':', n);
		if (!colon) {
			others = 1;
			continue;
		}
		key = (size_t)(colon - l);
		v = colon + 1;
		v_len = n - key - 1u;
		trim(&v, &v_len);
		if ((key == 4u && !memcmp(l, "tags", 4u)) || (key == 6u && !memcmp(l, "labels", 6u))) {
			tags = 1;
			if (v_len >= 2u && v[0] == '[' && v[v_len - 1u] == ']') {
				v++;
				v_len -= 2u;
			}
			while (v_len) {
				const uint8_t *comma = memchr(v, ',', v_len);
				const size_t one = comma ? (size_t)(comma - v) : v_len;

				text_label(e, v, one, over);
				v += one + (comma ? 1u : 0u);
				v_len -= one + (comma ? 1u : 0u);
			}
		} else if (key == 7u && !memcmp(l, "created", 7u)) {
			text_value(&v, &v_len);
			e->created_at_ms = text_time(v, v_len);
			others |= !e->created_at_ms;
		} else if (key == 5u && !memcmp(l, "title", 5u)) {
			text_value(&v, &v_len);
			e->title_len = 0;
			put(title, sizeof(title), &e->title_len, v, v_len, over);
			titled = 1;
		} else if (key == 5u && !memcmp(l, "color", 5u)) {
			unsigned hi = 0, lo = 0;

			text_value(&v, &v_len);
			if (v_len == 7u && v[0] == '#' && hex4(v, v_len, 1u, &hi) && hex4(v, v_len, 3u, &lo))
				e->colour = ((((uint32_t)hi << 8) | (lo & 0xffu)) << 8) | 0xffu;
			else
				others = 1;
		} else if ((key == 7u && !memcmp(l, "updated", 7u)) || (key == 8u && !memcmp(l, "modified", 8u))) {
			/* ONE THAT DOES NOT READ is the file's own time, below. */
			text_value(&v, &v_len);
			e->edited_at_ms = text_time(v, v_len);
		} else if (key == 6u && !memcmp(l, "pinned", 6u)) {
			e->flags |= starts(v, v_len, "true") ? FZN_NOTE_FLAG_PINNED : 0u;
		} else if (key == 8u && !memcmp(l, "archived", 8u)) {
			e->flags |= starts(v, v_len, "true") ? FZN_NOTE_FLAG_ARCHIVED : 0u;
		} else {
			others = 1;
		}
	}
	/* NEVER CLOSED: a line of dashes, not front matter, and nothing read of it. */
	e->labels_len = 0;
	e->created_at_ms = 0;
	e->flags = 0;
	e->colour = 0;
	*over = 0;
	return 0;
}

/* WHETHER A FILE CALLED `stem` IS HOW A NOTE CALLED `t` IS WRITTEN: letter for
 * letter, `_` for one no file's name holds, ` (2)` after it where two were called
 * alike, and cut where a name was too long. */
static int text_named(const uint8_t *t, size_t n, const uint8_t *stem, size_t k)
{
	size_t i, bare = k;

	for (i = 0; i < n && i < k && (t[i] == stem[i] || (stem[i] == '_' && (t[i] < 0x20u || strchr("/\\:*?\"<>|. ", t[i])))); i++)
		;
	if (i == k && (k == n || k >= 150u))
		return 1;
	if (bare > 4u && stem[bare - 1u] == ')') {
		bare--;
		while (bare && stem[bare - 1u] >= '0' && stem[bare - 1u] <= '9')
			bare--;
		return bare > 2u && stem[bare - 1u] == '(' && stem[bare - 2u] == ' ' && i == bare - 2u && (i == n || i >= 150u);
	}
	return 0;
}

/* `- [ ] ` or `- [x] `, or the box alone: past it, or 0. */
static size_t text_box(const uint8_t *l, size_t n, int *ticked)
{
	size_t i = 0;

	while (i < n && (l[i] == ' ' || l[i] == '\t'))
		i++;
	if (n - i >= 2u && (l[i] == '-' || l[i] == '*' || l[i] == '+') && l[i + 1u] == ' ')
		i += 2u;
	if (n - i < 3u || l[i] != '[' || l[i + 2u] != ']' || (l[i + 1u] != ' ' && l[i + 1u] != 'x' && l[i + 1u] != 'X')
	    || (n - i > 3u && l[i + 3u] != ' '))
		return 0;
	*ticked = l[i + 1u] != ' ';
	return n - i > 3u ? i + 4u : i + 3u;
}

/* THE PICTURE `l` NAMES from `*at` on, `![x](name)` or `![[name]]`, `%20` and its
 * like undone: its length in `out`, `*at` past it, and `*whole` where it is the
 * whole line; 0 for none. */
static size_t text_picture(const uint8_t *l, size_t n, size_t *at, uint8_t *out, size_t cap, int *whole)
{
	size_t i, from = *at;

	for (i = from; i + 3u < n; i++) {
		size_t open, close, used = 0, k;
		int wiki;

		if (l[i] != '!' || l[i + 1u] != '[')
			continue;
		wiki = l[i + 2u] == '[';
		for (open = i + 2u; !wiki && open + 1u < n && !(l[open] == ']' && l[open + 1u] == '('); open++)
			;
		open += wiki ? 1u : 2u;
		for (close = open; close < n && l[close] != (wiki ? ']' : ')') && l[close] != '|'; close++)
			;
		if (close >= n)
			continue;
		for (k = open; k < close && used < cap; k++) {
			unsigned v = 0;

			if (l[k] == '%' && k + 2u < close) {
				static const char HEX[] = "0123456789abcdef";
				const char *hi = strchr(HEX, l[k + 1u] | 0x20), *lo = strchr(HEX, l[k + 2u] | 0x20);

				if (hi && lo && *hi && *lo) {
					v = (unsigned)((hi - HEX) << 4 | (lo - HEX));
					k += 2u;
					out[used++] = (uint8_t)v;
					continue;
				}
			}
			out[used++] = l[k];
		}
		while (close < n && l[close] != (wiki ? ']' : ')'))
			close++;
		close += wiki ? 2u : 1u;
		*whole = blank(l, i) && close <= n && blank(l + close, n - close);
		*at = close < n ? close : n;
		if (used && used < cap)
			return used;
	}
	*at = n;
	return 0;
}

fzn_notes_err_t fzn_notes_import_text(const uint8_t *data, size_t len, const char *name, uint64_t saved_at_ms,
                                      fzn_notes_import_fn fn, void *ctx, fzn_notes_import_refused_fn refused,
                                      void *refused_ctx)
{
	fzn_notes_import_entry_t e;
	const uint8_t *l, *stem = (const uint8_t *)name, nl = '\n', nul = 0;
	const char *dot = name ? strrchr(name, '.') : NULL;
	size_t stem_len = dot && dot != name ? (size_t)(dot - name) : name ? strlen(name) : 0u;
	size_t at, n, i, kept = 0, end = 0;
	int over = 0, listed = 0, ticked = 0, other = 0, titled = 0;
	fzn_notes_err_t err;

	if ((!data && len) || !name || !fn)
		return FZN_NOTES_ERR_MALFORMED;
	memset(&e, 0, sizeof(e));
	e.title = title;
	e.text = text;
	e.labels = labels;
	e.files = files;
	if (len >= 3u && data[0] == 0xefu && data[1] == 0xbbu && data[2] == 0xbfu) {
		data += 3u;
		len -= 3u;
	}
	if (len && (memchr(data, 0, len) || (len >= 2u && ((data[0] == 0xffu && data[1] == 0xfeu) || (data[0] == 0xfeu && data[1] == 0xffu))))) {
		refuse(refused, refused_ctx, FZN_NOTES_IMPORT_UNPARSED, stem, stem_len);
		return FZN_NOTES_OK;
	}
	if (len > FZN_NOTE_TEXT_MAX) {
		refuse(refused, refused_ctx, FZN_NOTES_IMPORT_TOO_LONG, stem, stem_len);
		return FZN_NOTES_OK;
	}
	/* NOT UTF-8 IS LATIN-1, made UTF-8 before anything of it is read. */
	if (len && !situ_utf8_valid(data, (uint32_t)len)) {
		uint8_t *whole = malloc(2u * len);

		if (!whole)
			return FZN_NOTES_ERR_FULL;
		for (i = 0, n = 0; i < len; i++)
			put_utf8(whole, 2u * len, &n, data[i], &over);
		err = n > FZN_NOTE_TEXT_MAX ? FZN_NOTES_OK
		                            : fzn_notes_import_text(whole, n, name, saved_at_ms, fn, ctx, refused, refused_ctx);
		if (n > FZN_NOTE_TEXT_MAX)
			refuse(refused, refused_ctx, FZN_NOTES_IMPORT_TOO_LONG, stem, stem_len);
		free(whole);
		return err;
	}
	at = text_front(data, len, &e, &titled, &over);
	if (!titled) {
		e.title_len = 0;
		put(title, sizeof(title), &e.title_len, stem, stem_len, &over);
	}
	/* THE EMPTY LINE after front matter is its own. */
	i = at;
	if (at && text_line(data, len, &i, &l, &n) && blank(l, n))
		at = i;
	/* THE FIRST LINE THAT SAYS ANYTHING, where it is the file's own name. */
	i = at;
	while (text_line(data, len, &i, &l, &n) && blank(l, n))
		;
	if (!titled && n > 2u && i > at && l[0] == '#' && l[1] == ' ') {
		l += 2;
		n -= 2u;
		trim(&l, &n);
		if (text_named(l, n, stem, stem_len)) {
			e.title_len = 0;
			put(title, sizeof(title), &e.title_len, l, n, &over);
			at = i;
			if (text_line(data, len, &i, &l, &n) && blank(l, n))
				at = i;
		}
	}
	for (i = at; text_line(data, len, &i, &l, &n);) {
		const size_t box = text_box(l, n, &ticked);
		size_t from = 0;
		int whole = 0;

		listed |= box != 0u;
		if (!box && text_picture(l, n, &from, item, sizeof(item), &whole) && whole)
			continue;
		other |= !box && !blank(l, n);
	}
	e.content_type = listed && !other ? FZN_NOTE_TYPE_LIST : FZN_NOTE_TYPE_NOTE;
	while (text_line(data, len, &at, &l, &n)) {
		size_t from = 0, k;
		int whole = 0, only = 0;
		const size_t box = e.content_type == FZN_NOTE_TYPE_LIST ? text_box(l, n, &ticked) : 0u;

		if (box) {
			uint8_t head[3];

			if (n - box > ITEM_CAP) {
				over = 1;
				continue;
			}
			head[0] = ticked ? FZN_NOTE_ITEM_FLAG_CHECKED : 0u;
			fzn_put_be16(head + 1, (uint16_t)(n - box));
			put(text, sizeof(text), &e.text_len, head, 3u, &over);
			put(text, sizeof(text), &e.text_len, l + box, n - box, &over);
			continue;
		}
		while ((k = text_picture(l, n, &from, item, sizeof(item), &whole)) != 0u) {
			if (!file_name_ok(item, k))
				continue; /* a page on the web, or a directory of its own: the text keeps it */
			/* NAMED TWICE is one file. */
			for (i = 0; i < e.files_len && !(strlen((const char *)files + i) == k && !memcmp(files + i, item, k));)
				i += strlen((const char *)files + i) + 1u;
			if (i < e.files_len) {
				only |= whole;
				continue;
			}
			e.attachments++;
			if (e.files_len + k + 2u > sizeof(files))
				continue;
			if (e.files_len)
				put(files, sizeof(files), &e.files_len, &nul, 1u, &over);
			put(files, sizeof(files), &e.files_len, item, k, &over);
			files[e.files_len] = 0u;
			only |= whole;
		}
		if (e.content_type == FZN_NOTE_TYPE_LIST)
			continue;
		if (kept)
			put(text, sizeof(text), &e.text_len, &nl, 1u, &over);
		put(text, sizeof(text), &e.text_len, l, n, &over);
		kept++;
		if (!only && !blank(l, n))
			end = e.text_len;
	}
	/* THE PICTURES AFTER THE LAST WORDS come as files, not as lines. */
	if (e.files_len && e.content_type == FZN_NOTE_TYPE_NOTE)
		e.text_len = end;
	if (over) {
		refuse(refused, refused_ctx, FZN_NOTES_IMPORT_TOO_LONG, stem, stem_len);
		return FZN_NOTES_OK;
	}
	if (!e.created_at_ms) {
		e.created_at_ms = saved_at_ms;
		e.by_file_time = 1;
	}
	if (!e.edited_at_ms)
		e.edited_at_ms = saved_at_ms;
	return fn(ctx, &e) ? FZN_NOTES_ERR_FULL : FZN_NOTES_OK;
}

/* ---- KNotes: iCalendar VJOURNAL ---------------------------------------- */

/* A logical line, unfolded: room for an escaped text at the bound. Read
 * by `pim/content_line.h` since sec 1617, the grammar vCard shares. */
static uint8_t line[(2u * FZN_NOTE_TEXT_MAX) + 1024u];

/* Whether `l` is `name:VALUE`, the value compared without case. */
static int is_marker(const fzn_content_line_t *l, const char *name, const char *value)
{
	size_t i, n = strlen(value);

	if (!fzn_content_line_is(l, name) || l->params || l->group || l->value_len != n)
		return 0;
	for (i = 0; i < n; i++)
		if ((l->value[i] & 0xdfu) != ((uint8_t)value[i] & 0xdfu))
			return 0;
	return 1;
}

fzn_notes_err_t fzn_notes_import_knotes(const uint8_t *ics, size_t len, fzn_notes_import_fn fn,
                                        void *ctx, fzn_notes_import_refused_fn refused,
                                        void *refused_ctx)
{
	fzn_notes_import_entry_t e;
	size_t at = 0;
	int in = 0, too_long = 0, bad = 0;

	if (!ics || !fn)
		return FZN_NOTES_ERR_MALFORMED;
	memset(&e, 0, sizeof(e));
	for (;;) {
		fzn_content_line_t l;
		fzn_content_line_err_t got = fzn_content_line_next(ics, len, &at, line, sizeof(line), &l);

		if (got == FZN_CONTENT_LINE_END)
			break;
		/* NOTHING CUT: a line past the buffer is this note refused. A
		 * line not in the grammar says nothing, as it never did. */
		if (got == FZN_CONTENT_LINE_TOO_LONG) {
			too_long |= in;
			continue;
		}
		if (got != FZN_CONTENT_LINE_OK)
			continue;
		if (is_marker(&l, "BEGIN", "VJOURNAL")) {
			/* ONE LEFT OPEN by this one lost its END: refused, as one
			 * never ended at the end of the file is below, and not
			 * dropped without a word (sec 1614). */
			if (in)
				refuse(refused, refused_ctx, FZN_NOTES_IMPORT_UNPARSED, title, e.title_len);
			/* RESET WHOLE, the time included, or one entry's key becomes
			 * the next one's and a re-import matches the wrong note. */
			memset(&e, 0, sizeof(e));
			e.content_type = FZN_NOTE_TYPE_NOTE;
			e.title = title;
			e.text = text;
			e.labels = labels;
			in = 1;
			too_long = 0;
			bad = 0;
			continue;
		}
		if (!in)
			continue;
		if (is_marker(&l, "END", "VJOURNAL")) {
			in = 0;
			if (bad)
				refuse(refused, refused_ctx, FZN_NOTES_IMPORT_UNPARSED, title, e.title_len);
			else if (too_long)
				refuse(refused, refused_ctx, FZN_NOTES_IMPORT_TOO_LONG, title, e.title_len);
			else if (e.title_len == 0u && e.text_len == 0u)
				refuse(refused, refused_ctx, FZN_NOTES_IMPORT_UNPARSED, title, 0u);
			else if (fn(ctx, &e))
				return FZN_NOTES_ERR_FULL;
			continue;
		}
		if (fzn_content_line_is(&l, "SUMMARY")) {
			int r = fzn_content_line_text(l.value, l.value_len, title, sizeof(title), &e.title_len);

			if (r == 0) {
				e.title_len = title_cut(title, sizeof(title));
				r = 1;
			}
			bad |= r < 0;
		} else if (fzn_content_line_is(&l, "DESCRIPTION")) {
			int r = fzn_content_line_text(l.value, l.value_len, text, sizeof(text), &e.text_len);

			too_long |= r == 0;
			bad |= r < 0;
		}
		else if (fzn_content_line_is(&l, "CREATED")) {
			/* UTC by RFC 5545 section 3.8.7.1; any other form, undated. */
			fzn_content_time_t t;

			e.created_at_ms = fzn_content_line_time(l.value, l.value_len, &t) && t.has_time && t.utc
			                          ? fzn_content_time_utc_ms(&t)
			                          : 0u;
		}
		/* DTSTAMP IS NOT TAKEN. fuzzypickles used it when CREATED was
		 * absent; it is when the export was written, the same for every
		 * note in a file, so it would be stored as each note's creation
		 * time -- a date the note does not have. Undated is the honest
		 * answer, and is counted. */
	}
	/* A VJOURNAL begun and never ended is a truncated file: refused, since
	 * half a note stored as a whole one is the silent loss this refuses. */
	if (in)
		refuse(refused, refused_ctx, FZN_NOTES_IMPORT_UNPARSED, title, e.title_len);
	return FZN_NOTES_OK;
}

/* ---- vCard, sec 1621 ------------------------------------------------------ */

struct vcard_run {
	fzn_notes_import_fn fn;
	void *ctx;
	fzn_notes_import_refused_fn refused;
	void *refused_ctx;
};

static int vcard_take(void *ctx, const uint8_t *name, size_t name_len, const uint8_t *cats, size_t cats_len,
                      const uint8_t *body, size_t body_len, size_t left_out)
{
	struct vcard_run *v = ctx;
	fzn_notes_import_entry_t e;

	/* A LABEL LIST PAST A NOTE'S BOUND, or a name past a title's, is the
	 * card refused rather than cut (sec 982's rule for titles: cut where
	 * a listing shows it, the whole kept -- here the whole is a field). */
	if (cats_len > FZN_NOTE_LABELS_MAX) {
		refuse(v->refused, v->refused_ctx, FZN_NOTES_IMPORT_TOO_LONG, name, name_len);
		return 0;
	}
	memset(&e, 0, sizeof(e));
	e.content_type = FZN_NOTE_TYPE_PERSON;
	/* A PHOTO LEFT OUT, sec 1699, said as a Keep note's files are: imported
	 * without what it had attached, which is still in the file. */
	e.attachments = left_out ? 1 : 0;
	e.title = name;
	e.title_len = title_cut(name, name_len < FZN_NOTE_TITLE_MAX ? name_len : FZN_NOTE_TITLE_MAX);
	e.text = body;
	e.text_len = body_len;
	e.labels = cats;
	e.labels_len = cats_len;
	return v->fn(v->ctx, &e) ? 1 : 0;
}

static void vcard_refused(void *ctx, fzn_person_refusal_t why, const uint8_t *name, size_t name_len)
{
	struct vcard_run *v = ctx;

	refuse(v->refused, v->refused_ctx,
	       why == FZN_PERSON_TOO_LONG ? FZN_NOTES_IMPORT_TOO_LONG : FZN_NOTES_IMPORT_UNPARSED, name, name_len);
}

fzn_notes_err_t fzn_notes_import_vcard(const uint8_t *vcf, size_t len, fzn_notes_import_fn fn, void *ctx,
                                       fzn_notes_import_refused_fn refused, void *refused_ctx)
{
	struct vcard_run v = { fn, ctx, refused, refused_ctx };

	if (!vcf || !fn)
		return FZN_NOTES_ERR_MALFORMED;
	return fzn_person_from_vcard(vcf, len, vcard_take, &v, vcard_refused, &v) ? FZN_NOTES_OK
	                                                                          : FZN_NOTES_ERR_FULL;
}

/* ---- events, sec 1626 ---------------------------------------------------- */

/* AN EVENT OR A TASK, as the run says: `struct item_run` carries the type. */
struct item_run {
	struct vcard_run v;
	uint16_t type;
};

static int event_take(void *ctx, const uint8_t *summary, size_t summary_len, const uint8_t *cats, size_t cats_len,
                      const uint8_t *body, size_t body_len, size_t left_out)
{
	struct item_run *ir = ctx;
	struct vcard_run *v = &ir->v;
	fzn_notes_import_entry_t e;

	if (cats_len > FZN_NOTE_LABELS_MAX) {
		refuse(v->refused, v->refused_ctx, FZN_NOTES_IMPORT_TOO_LONG, summary, summary_len);
		return 0;
	}
	memset(&e, 0, sizeof(e));
	e.content_type = ir->type;
	/* AN ATTACHMENT LEFT OUT, sec 1700: said as a note's files are. */
	e.attachments = left_out ? 1 : 0;
	e.title = summary;
	e.title_len = title_cut(summary, summary_len < FZN_NOTE_TITLE_MAX ? summary_len : FZN_NOTE_TITLE_MAX);
	e.text = body;
	e.text_len = body_len;
	e.labels = cats;
	e.labels_len = cats_len;
	return v->fn(v->ctx, &e) ? 1 : 0;
}

static void event_refused(void *ctx, fzn_ical_refusal_t why, const uint8_t *summary, size_t summary_len)
{
	struct vcard_run *v = &((struct item_run *)ctx)->v;

	refuse(v->refused, v->refused_ctx,
	       why == FZN_ICAL_TOO_LONG ? FZN_NOTES_IMPORT_TOO_LONG : FZN_NOTES_IMPORT_UNPARSED, summary, summary_len);
}

fzn_notes_err_t fzn_notes_import_events(const uint8_t *ics, size_t len, fzn_notes_import_fn fn, void *ctx,
                                        fzn_notes_import_refused_fn refused, void *refused_ctx)
{
	struct item_run ir = { { fn, ctx, refused, refused_ctx }, FZN_NOTE_TYPE_EVENT };

	if (!ics || !fn)
		return FZN_NOTES_ERR_MALFORMED;
	return fzn_event_from_ical(ics, len, event_take, &ir, event_refused, &ir) ? FZN_NOTES_OK : FZN_NOTES_ERR_FULL;
}

fzn_notes_err_t fzn_notes_import_tasks(const uint8_t *ics, size_t len, fzn_notes_import_fn fn, void *ctx,
                                       fzn_notes_import_refused_fn refused, void *refused_ctx)
{
	struct item_run ir = { { fn, ctx, refused, refused_ctx }, FZN_NOTE_TYPE_TASK };

	if (!ics || !fn)
		return FZN_NOTES_ERR_MALFORMED;
	return fzn_task_from_ical(ics, len, event_take, &ir, event_refused, &ir) ? FZN_NOTES_OK : FZN_NOTES_ERR_FULL;
}

/* ---- mail, sec 1636 ------------------------------------------------------ */

/* One message: its subject decoded for the title, its Date for the
 * creation time, the bytes as they came for the text. */
/* THE MAIL IMPORT's BOUND, sec 1640: what one message may be, its parts set
 * aside -- the node's file import's, 16 MiB. */
#define MAIL_MAX (16u * 1024u * 1024u)

static int imported_before(fzn_notes_import_run_t *run, const fzn_notes_import_entry_t *e,
                           uint8_t update_id[FZN_TREE_ID_LEN]);
static uint64_t written_there(const fzn_notes_import_entry_t *e);
static int in_page(fzn_notes_import_run_t *run);
static void page_timed(fzn_notes_import_run_t *run);

/* WHETHER A MAIL of `len` bytes ENDS THE PAGE BEFORE IT, sec 2179: its parts
 * are more than a page sets aside beside others. */
static int page_of_its_own(fzn_notes_import_run_t *run, size_t len)
{
	if (!run || !fzn_notes_import_in_page(run))
		return 0;
	run->heavy = run->entry_bounded && len > run->entry_max;
	if (!run->heavy || run->seen == run->from)
		return 0;
	run->stopped = 1;
	run->next = run->seen;
	return 1;
}

/* A MAIL HELD ALREADY, known before its parts are kept, sec 1711: a
 * re-imported export put every attachment again before the take found the
 * mail held by its Message-ID, and the files were left with nothing naming
 * them. Asked of the raw message, as the take compares it; counted where
 * the take would count it. -1 not held (go on as before), 0 held, 1 held
 * and past the page (stop). */
static int mail_held(fzn_notes_import_run_t *run, const uint8_t *msg, size_t len, const char *subject_text,
                     size_t subject_len)
{
	fzn_notes_import_entry_t e;
	uint8_t id[FZN_TREE_ID_LEN];
	char mid[1024];
	size_t mid_n = 0;
	int page, held;

	if (!run || !run->author || !fzn_mail_message_id(msg, len, mid, sizeof(mid), &mid_n))
		return -1;
	memset(&e, 0, sizeof(e));
	e.content_type = FZN_NOTE_TYPE_MAIL;
	e.text = msg;
	e.text_len = len;
	/* TITLED AS THE TAKE TITLES IT, by its subject. */
	e.title = (const uint8_t *)subject_text;
	e.title_len = title_cut(e.title, subject_len < FZN_NOTE_TITLE_MAX ? subject_len : FZN_NOTE_TITLE_MAX);
	/* AS IT CAME, not as it would be kept, so its length says nothing of an unread one. */
	page = (int)run->unread_count;
	held = imported_before(run, &e, id);
	run->unread_count = (size_t)page;
	if (held != 1)
		return -1;
	page = in_page(run);
	if (page > 0) {
		run->already++;
		page_timed(run);
	}
	return page < 0;
}

static int mail_one(const uint8_t *msg, size_t len, fzn_notes_import_fn fn, void *ctx,
                    fzn_notes_import_refused_fn refused, void *refused_ctx, fzn_mail_keep_fn keep, void *keep_ctx)
{
	static uint8_t split[FZN_NOTE_TEXT_MAX];
	static char raw[4096], subject[4096];
	fzn_notes_import_entry_t e;
	size_t head = fzn_mail_body_at(msg, len), raw_n = 0, subject_n = 0;
	int64_t date;

	if (!fzn_mail_header(msg, head, "subject", 0, raw, sizeof(raw), &raw_n)
	    || !fzn_mail_words(raw, raw_n, subject, sizeof(subject), &subject_n))
		subject_n = 0;
	if (!fzn_mail_header(msg, head, "from", 0, raw, sizeof(raw), &raw_n)
	    && !fzn_mail_header(msg, head, "message-id", 0, raw, sizeof(raw), &raw_n)) {
		refuse(refused, refused_ctx, FZN_NOTES_IMPORT_UNPARSED, (const uint8_t *)subject, subject_n);
		return 0;
	}
	/* OUR OWN HEADER, from outside: forged, and read as ours it would
	 * fetch whatever file it names into the message (sec 1640). */
	if (fzn_mail_parts_named(msg, len)) {
		refuse(refused, refused_ctx, FZN_NOTES_IMPORT_UNPARSED, (const uint8_t *)subject, subject_n);
		return 0;
	}
	if (len > FZN_NOTE_TEXT_MAX) {
		size_t split_len = 0, parts = 0;

		/* HELD ALREADY: counted, nothing set aside again (sec 1711). */
		if (fn == fzn_notes_import_take) {
			const int held = mail_held((fzn_notes_import_run_t *)ctx, msg, len, subject, subject_n);
			if (held >= 0)
				return held;
		}

		if (fn == fzn_notes_import_take && page_of_its_own((fzn_notes_import_run_t *)ctx, len))
			return 1;
		/* PAST A NOTE: the attachments set aside, the rest kept. */
		if (!keep || !fzn_mail_split(msg, len, keep, keep_ctx, split, sizeof(split), &split_len, &parts) || !parts) {
			if (fn == fzn_notes_import_take && ((fzn_notes_import_run_t *)ctx)->waiting)
				return 1;
			refuse(refused, refused_ctx, FZN_NOTES_IMPORT_TOO_LONG, (const uint8_t *)subject, subject_n);
			return 0;
		}
		msg = split;
		len = split_len;
	}
	memset(&e, 0, sizeof(e));
	e.content_type = FZN_NOTE_TYPE_MAIL;
	e.title = (const uint8_t *)subject;
	e.title_len = title_cut(e.title, subject_n < FZN_NOTE_TITLE_MAX ? subject_n : FZN_NOTE_TITLE_MAX);
	e.text = msg;
	e.text_len = len;
	/* FLAGGED WHERE IT WAS KEPT, sec 1698: pinned, the note's own mark. */
	if (fzn_mail_flagged(msg, len))
		e.flags |= FZN_NOTE_FLAG_PINNED;
	if (fzn_mail_date(msg, len, &date) && date > 0)
		e.created_at_ms = (uint64_t)date * 1000u;
	return fn(ctx, &e) ? 1 : 0;
}

/* Whether the line at `at` opens `From ` (an mbox's separator) or, with
 * `quoted`, `>From `, `>>From `... (mboxrd's escape of one in a body). */
static int from_line(const uint8_t *s, size_t len, size_t at, int quoted)
{
	if (quoted) {
		if (at >= len || s[at] != '>')
			return 0;
		while (at < len && s[at] == '>')
			at++;
	}
	return len - at >= 5u && memcmp(s + at, "From ", 5u) == 0;
}

fzn_notes_err_t fzn_notes_import_mail(const uint8_t *data, size_t len, fzn_notes_import_fn fn, void *ctx,
                                      fzn_notes_import_refused_fn refused, void *refused_ctx, fzn_mail_keep_fn keep,
                                      void *keep_ctx)
{
	/* ALLOCATED WHEN AN MBOX COMES (sec 1826; 16 MiB): its message is copied
	 * here only to give its `>From` lines back. */
	static uint8_t *msg;
	size_t at, start, k;

	if (!data || !fn)
		return FZN_NOTES_ERR_MALFORMED;
	if (!from_line(data, len, 0, 0))
		return mail_one(data, len, fn, ctx, refused, refused_ctx, keep, keep_ctx) ? FZN_NOTES_ERR_FULL : FZN_NOTES_OK;
	if (!msg && !(msg = malloc(MAIL_MAX)))
		return FZN_NOTES_ERR_BACKEND;
	/* AN MBOX: each message from the line after its `From ` line up to
	 * the empty line before the next. */
	at = 0;
	while (at < len) {
		int too_long = 0;

		while (at < len && data[at] != '\n')
			at++;
		start = at < len ? at + 1u : len;
		k = 0;
		for (at = start; at < len;) {
			size_t end = at, next;

			while (end < len && data[end] != '\n')
				end++;
			next = end < len ? end + 1u : len;
			/* THE NEXT MESSAGE: a `From ` line after an empty one. */
			if (from_line(data, len, at, 0) && at >= 2u
			    && (data[at - 2u] == '\n' || (at >= 3u && data[at - 2u] == '\r' && data[at - 3u] == '\n')))
				break;
			if (from_line(data, len, at, 1))
				at++;
			if (k + (next - at) > MAIL_MAX)
				too_long = 1;
			else
				memcpy(msg + k, data + at, next - at);
			k += next - at;
			at = next;
		}
		/* THE EMPTY LINE an mbox puts between two messages is its own. */
		if (!too_long && k >= 4u && !memcmp(msg + k - 4u, "\r\n\r\n", 4u))
			k -= 2u;
		else if (!too_long && k >= 2u && msg[k - 2u] == '\n' && msg[k - 1u] == '\n')
			k -= 1u;
		if (too_long) {
			refuse(refused, refused_ctx, FZN_NOTES_IMPORT_TOO_LONG, NULL, 0);
		} else if (k && mail_one(msg, k, fn, ctx, refused, refused_ctx, keep, keep_ctx)) {
			return FZN_NOTES_ERR_FULL;
		}
	}
	return FZN_NOTES_OK;
}

/* ---- the run ------------------------------------------------------------- */

/* WHETHER THE PAGE ENDS BEFORE ENTRY `at`: past its count, its bytes
 * (sec 1711) or its time (sec 2013), the last two only past its first
 * entry. One answer for in_page and the question asked before a mail's
 * parts are kept, so a mail is never kept and then passed over. */
static int page_over(const fzn_notes_import_run_t *run, size_t at)
{
	if (!run->batch)
		return 0;
	if (at - run->from >= run->batch)
		return 1;
	return at > run->from && ((run->budget && run->kept >= run->budget) || run->late);
}

int fzn_notes_import_in_page(const fzn_notes_import_run_t *run)
{
	const size_t at = run->seen;

	if (run->stopped || run->waiting || at < run->from)
		return 0;
	return !page_over(run, at);
}

/* THE PAGE'S TIME, read once an entry has been taken, sec 2013: `late`
 * is what in_page asks, so the answer cannot change between asking
 * whether a mail is in the page and taking it. */
static void page_timed(fzn_notes_import_run_t *run)
{
	if (run->clock_ms && run->until_ms && !run->late && run->clock_ms(run->clock_ctx) >= run->until_ms)
		run->late = 1;
}

/* WHETHER THIS ENTRY IS IN THE PAGE, sec 991: 1 to take it, 0 to pass it
 * over, -1 past the page -- the run then stops. */
static int in_page(fzn_notes_import_run_t *run)
{
	size_t at = run->seen++;

	/* STOPPED ALREADY: NEXT stays the entry it stopped before. */
	if (run->stopped || run->waiting)
		return -1;
	if (at < run->from)
		return 0;
	if (page_over(run, at)) {
		run->stopped = 1;
		run->next = at;
		return -1;
	}
	return 1;
}

void fzn_notes_import_refuse(void *ctx, fzn_notes_import_refusal_t why, const uint8_t *t,
                             size_t t_len)
{
	fzn_notes_import_run_t *run = (fzn_notes_import_run_t *)ctx;

	if (!run)
		return;
	if (!run->in_take && in_page(run) <= 0)
		return;
	run->refused++;
	if (run->on_refused)
		run->on_refused(run->refused_ctx, why, t, t_len);
}

/* Whether a note with this creation time and title is held already: the
 * time from each meta, and the title only where the time agrees, read from
 * its payload. 1 when one is, 0 when none is -- and -1 when none is but a
 * note made at that time has content not here yet, so whether it is this
 * one cannot be told (sec 577).
 *
 * ONE LOOKED FOR BY ITS FIELDS IS TOLD FROM AN UNREAD ONE BY ITS LENGTH, sec
 * 2440, which the meta says: the same card imported on another device is as long.
 * Without that, one card that could never be read here refused every other, for
 * ever. What may still come twice is a card changed since, which Merge duplicates
 * mends; refusing all of them lost the whole address book for it. */
static void unread_met(fzn_notes_import_run_t *run, const fzn_tree_node_t *node, const fzn_note_meta_t *meta)
{
	size_t i;

	for (i = 0; i < run->unread_count; i++)
		if (memcmp(run->unread[i], node->id, FZN_TREE_ID_LEN) == 0)
			return;
	if (run->unread_count == FZN_NOTES_IMPORT_UNREAD_MAX)
		return;
	memcpy(run->unread[run->unread_count], node->id, FZN_TREE_ID_LEN);
	run->unread_ms[run->unread_count++] = meta->created_at_ms;
}

/* Said after an entry was imported over them, each by the day it was made. */
static void unread_said(fzn_notes_import_run_t *run)
{
	for (; run->unread_said < run->unread_count; run->unread_said++) {
		const time_t at = (time_t)(run->unread_ms[run->unread_said] / 1000u);
		struct tm day;
		char made[32];
		size_t n = gmtime_r(&at, &day) ? strftime(made, sizeof(made), "%Y-%m-%d", &day) : 0u;

		if (run->on_refused)
			run->on_refused(run->refused_ctx, FZN_NOTES_IMPORT_UNREAD, (const uint8_t *)made, n);
	}
}

/* THE TYPES LOOKED FOR BY WHAT THEY HOLD, dated or not: an address-book
 * entry, an event and a task by their fields (secs 1621, 1626, 1629), a
 * mail by its Message-ID (sec 1636) -- a card has no creation time, and a
 * mail's Date is the sender's, two of whose messages may share it. */
static int by_fields(uint16_t type)
{
	return type == FZN_NOTE_TYPE_PERSON || type == FZN_NOTE_TYPE_EVENT || type == FZN_NOTE_TYPE_TASK
	       || type == FZN_NOTE_TYPE_MAIL;
}

/* THE SAME ONE: a mail by its Message-ID where both carry one, else by
 * every byte, as the other types are. */
static int same_held(uint16_t type, const uint8_t *a, size_t an, const uint8_t *b, size_t bn)
{
	char ia[1024], ib[1024];
	size_t na = 0, nb = 0;

	if (type == FZN_NOTE_TYPE_MAIL && fzn_mail_message_id(a, an, ia, sizeof(ia), &na)
	    && fzn_mail_message_id(b, bn, ib, sizeof(ib), &nb))
		return na == nb && memcmp(ia, ib, na) == 0;
	return an == bn && memcmp(a, b, an) == 0;
}

/* AN ITEM'S UID AND REVISION, sec 1659: the UID its kind's own field, the
 * revision SEQUENCE and LAST-MODIFIED for an event or a task (RFC 5545
 * 3.8.7.4, 3.8.7.3), REV for an entry (RFC 6350 6.7.4), the last two kept
 * as OTHER fields under their heads (secs 1621, 1626). A stamp is its
 * digits only, so 1995-10-31T22:27:10Z and 19951031T222710Z read alike.
 * An event's or a task's RECURRENCE-ID is part of its name (RFC 5545
 * 3.8.4.4): a series and one occurrence moved out of it share a UID and
 * are two items. */
struct revision {
	const uint8_t *uid;
	size_t uid_len;
	char occurrence[24];
	size_t occurrence_len;
	int has_sequence;
	unsigned long sequence;
	char stamp[24];
	size_t stamp_len;
};

static int uid_kind(uint16_t type)
{
	switch (type) {
	case FZN_NOTE_TYPE_PERSON:
		return FZN_PERSON_UID;
	case FZN_NOTE_TYPE_EVENT:
		return FZN_EVENT_UID;
	case FZN_NOTE_TYPE_TASK:
		return FZN_TASK_UID;
	default:
		return 0;
	}
}

static int other_kind(uint16_t type)
{
	return type == FZN_NOTE_TYPE_PERSON ? FZN_PERSON_OTHER
	       : type == FZN_NOTE_TYPE_EVENT ? FZN_EVENT_OTHER
	                                     : FZN_TASK_OTHER;
}

/* Whether a kept head names `name`: its name, any case, up to a parameter. */
static int head_is(const uint8_t *h, size_t n, const char *name)
{
	size_t i, len = strlen(name);

	if (n < len || (n > len && h[len] != ';'))
		return 0;
	for (i = 0; i < len; i++)
		if ((h[i] | 0x20) != (name[i] | 0x20))
			return 0;
	return 1;
}

/* A value's digits, as far as `cap` holds them. */
static size_t digits(const uint8_t *v, size_t n, char *out, size_t cap)
{
	size_t k, got = 0;

	for (k = 0; k < n && got < cap; k++)
		if (v[k] >= '0' && v[k] <= '9')
			out[got++] = (char)v[k];
	return got;
}

static void revision_of(uint16_t type, const uint8_t *body, size_t len, struct revision *r)
{
	const int uid = uid_kind(type), other = other_kind(type);
	const char *stamp_head = type == FZN_NOTE_TYPE_PERSON ? "REV" : "LAST-MODIFIED";
	size_t i, k, n = fzn_item_count(body, len);
	fzn_item_field_t f;

	memset(r, 0, sizeof(*r));
	for (i = 0; i < n; i++) {
		if (!fzn_item_field(body, len, i, &f))
			break;
		if (f.kind == uid && f.value_len && !r->uid) {
			r->uid = f.value;
			r->uid_len = f.value_len;
		} else if (f.kind == other && type != FZN_NOTE_TYPE_PERSON
		           && head_is(f.type, f.type_len, "SEQUENCE") && f.value_len && f.value_len < 10) {
			unsigned long v = 0;

			for (k = 0; k < f.value_len && f.value[k] >= '0' && f.value[k] <= '9'; k++)
				v = v * 10u + (unsigned long)(f.value[k] - '0');
			if (k == f.value_len) {
				r->has_sequence = 1;
				r->sequence = v;
			}
		} else if (f.kind == other && type != FZN_NOTE_TYPE_PERSON
		           && head_is(f.type, f.type_len, "RECURRENCE-ID")) {
			r->occurrence_len = digits(f.value, f.value_len, r->occurrence, sizeof(r->occurrence));
			/* An occurrence named by no date is still one, apart from
			 * the series. */
			if (!r->occurrence_len)
				r->occurrence[r->occurrence_len++] = '-';
		} else if (f.kind == other && head_is(f.type, f.type_len, stamp_head)) {
			r->stamp_len = digits(f.value, f.value_len, r->stamp, sizeof(r->stamp));
			/* A date at least, or no stamp to go by. */
			if (r->stamp_len < 8)
				r->stamp_len = 0;
		}
	}
}

/* WHETHER `in` IS A LATER REVISION than `held`, the two of one UID: a
 * higher SEQUENCE, or the same one (absent reads as 0, RFC 5545) and a
 * later stamp. Neither said is not later: the same item, as it was. */
static int later_revision(const struct revision *in, const struct revision *held)
{
	size_t n;
	int c;

	if (in->sequence != held->sequence)
		return in->sequence > held->sequence;
	if (!in->stamp_len || !held->stamp_len)
		return 0;
	n = in->stamp_len < held->stamp_len ? in->stamp_len : held->stamp_len;
	c = memcmp(in->stamp, held->stamp, n);
	return c > 0;
}

/* HELD NOTES BY THEIR KEY, each read once a page (sec 1713): an entry
 * looked for by its fields has no creation time to pass the others over by,
 * so every held note was read and opened again for every entry -- a page of
 * 256 cards against a book of a few hundred people outlasted the client's
 * request (fuzzypickles, 20261207T0432Z). A held note of the entry's type is
 * keyed the first time a page reads it, by what can make it the same one:
 * its UID and occurrence, a mail its subject and Message-ID, any other its
 * title and every byte; only one whose key is the entry's is read again and
 * compared in full. Keyed by the note's id, which an import's edit keeps
 * along with the UID.
 *
 * KEPT FROM PAGE TO PAGE, sec 2013, and from one import to the next: begun
 * afresh for each run, every page of a 3000-mail import read and opened
 * every held mail again, a second's work by the last pages. A key is
 * kept beside a digest of the note's sealed content as the view holds it,
 * which any edit of the note changes, so a key whose note has changed
 * since is made again and never trusted; and an unreadable note is
 * passed over only in the run that found it so, as its key may yet come.
 * The digest is compared once a run, the first time an entry meets the
 * note: within one request nothing but the run writes, and its own edit
 * keeps the UID its key is made of. Compared for every entry, it cost a
 * page against 3000 held mails more than its time. Not reentrant, as
 * this file's buffers are not. */
struct held_key {
	uint8_t id[FZN_TREE_ID_LEN];
	uint64_t key;
	uint64_t content; /* the digest of the sealed content keyed */
	uint32_t run;     /* the run that last found the key true */
	uint8_t state;    /* 0 free, 1 keyed, 2 unreadable: never the same one */
};
static struct held_key *held_keys;
static size_t held_cap, held_used;
/* THE RUN NOW KEYING, counted up as each begins. */
static uint32_t held_run;

static uint64_t key_mix(uint64_t h, const void *p, size_t n)
{
	const uint8_t *b = (const uint8_t *)p;
	size_t i;

	h = (h ^ (uint64_t)n) * 1099511628211ull;
	for (i = 0; i < n; i++)
		h = (h ^ b[i]) * 1099511628211ull;
	return h;
}

/* The same key for an entry and a held note exactly when imported_before's
 * comparison below could call them the same one. */
static uint64_t held_key_of(uint16_t type, const uint8_t *name, size_t name_len, const uint8_t *body,
                            size_t body_len)
{
	uint64_t h = key_mix(14695981039346656037ull, &type, sizeof(type));
	struct revision r;
	char mid[1024];
	size_t mid_n = 0;

	if (uid_kind(type)) {
		revision_of(type, body, body_len, &r);
		if (r.uid)
			return key_mix(key_mix(key_mix(h, "u", 1u), r.uid, r.uid_len), r.occurrence, r.occurrence_len);
	}
	h = key_mix(key_mix(h, "t", 1u), name, name_len);
	if (type == FZN_NOTE_TYPE_MAIL && fzn_mail_message_id(body, body_len, mid, sizeof(mid), &mid_n))
		return key_mix(key_mix(h, "m", 1u), mid, mid_n);
	return key_mix(key_mix(h, "b", 1u), body, body_len);
}

/* A note known by its time and its title: the title, its time being asked first. */
static uint64_t dated_key_of(const uint8_t *name, size_t name_len)
{
	return key_mix(key_mix(14695981039346656037ull, "d", 1u), name, name_len);
}

static struct held_key *held_slot(const uint8_t id[FZN_TREE_ID_LEN])
{
	uint64_t h;
	size_t i;

	memcpy(&h, id, sizeof(h));
	for (i = (size_t)h & (held_cap - 1u);; i = (i + 1u) & (held_cap - 1u))
		if (!held_keys[i].state || memcmp(held_keys[i].id, id, FZN_TREE_ID_LEN) == 0)
			return &held_keys[i];
}

/* Room for one more, the table at most half full; 0 when none could be had,
 * and the page reads as before. */
static int held_room(void)
{
	struct held_key *old = held_keys;
	const size_t old_cap = held_cap;
	size_t i;

	if (held_cap && (held_used + 1u) * 2u <= held_cap)
		return 1;
	held_keys = (struct held_key *)calloc(old_cap ? old_cap * 2u : 1024u, sizeof(*held_keys));
	if (!held_keys) {
		held_keys = old;
		return 0;
	}
	held_cap = old_cap ? old_cap * 2u : 1024u;
	held_used = 0;
	for (i = 0; i < old_cap; i++)
		if (old[i].state) {
			*held_slot(old[i].id) = old[i];
			held_used++;
		}
	free(old);
	return 1;
}

static int imported_before(fzn_notes_import_run_t *run,
                           const fzn_notes_import_entry_t *e, uint8_t update_id[FZN_TREE_ID_LEN])
{
	static uint8_t payload[FZN_NOTE_PAYLOAD_MAX];
	const fzn_notes_view_t *view = run->author->view;
	struct revision in, held;
	const int fields = by_fields(e->content_type);
	const size_t as_long = FZN_NOTE_PAYLOAD_HEADER_LEN + e->title_len + e->text_len + e->labels_len;
	const uint64_t want = fields ? held_key_of(e->content_type, e->title, e->title_len, e->text, e->text_len)
	                             : dated_key_of(e->title, e->title_len);
	size_t i;
	int unknown = 0;

	if (uid_kind(e->content_type))
		revision_of(e->content_type, e->text, e->text_len, &in);
	else
		memset(&in, 0, sizeof(in));

	if (fzn_notes_view_load(run->author->store, run->author->view) != FZN_NOTES_OK)
		return 0;
	if (!run->keyed) {
		held_run++;
		run->keyed = 1;
	}
	for (i = 0; i < view->count; i++) {
		struct held_key *k = NULL;
		uint64_t content = 0;
		int fresh = 0;
		fzn_note_meta_t meta;
		fzn_note_t note;

		/* BY FIELDS, only its own type can be the same one, and of those
		 * only one whose key is the entry's -- a key made of the note as it
		 * is now, and an unreadable one passed over in this run alone. */
		if (fields) {
			if (view->nodes[i].content_type != e->content_type)
				continue;
		} else if (fzn_note_meta_open(view->nodes[i].content_type, view->nodes[i].content, view->nodes[i].content_len,
		                              &meta) != FZN_NOTE_OK
		           || meta.created_at_ms != e->created_at_ms) {
			continue;
		}
		/* A DATED ENTRY TOO, sec 2195, by its title among those of its time: a
		 * folder of files copied in one go is thousands of one second, and each
		 * was read against every one before it. */
		if (fields || !by_fields(view->nodes[i].content_type)) {
			if (held_room()) {
				k = held_slot(view->nodes[i].id);
				if (k->state && k->run != held_run) {
					content = key_mix(14695981039346656037ull, view->nodes[i].content,
					                  view->nodes[i].content_len);
					if (k->content == content && k->state == 1)
						k->run = held_run;
					else
						fresh = 1;
				}
				fresh |= !k->state;
				if (!fresh && (k->state == 2 || k->key != want))
					continue;
				if (fresh && !content)
					content = key_mix(14695981039346656037ull, view->nodes[i].content,
					                  view->nodes[i].content_len);
			}
		}
		if (fzn_note_meta_open(view->nodes[i].content_type, view->nodes[i].content,
		                       view->nodes[i].content_len, &meta)
		            != FZN_NOTE_OK
		    || (!fields && meta.created_at_ms != e->created_at_ms))
			continue;
		run->read++;
		switch (fzn_notes_read(run->author->store, run->author->open, run->author->text_ctx,
		                       &view->nodes[i], &meta, payload, sizeof(payload), &note)) {
		case FZN_NOTES_OK:
			if (k && fresh) {
				if (!k->state)
					held_used++;
				memcpy(k->id, view->nodes[i].id, FZN_TREE_ID_LEN);
				k->key = fields ? held_key_of(view->nodes[i].content_type, note.title, note.title_len, note.text,
				                              note.text_len)
				                : dated_key_of(note.title, note.title_len);
				k->content = content;
				k->run = held_run;
				k->state = 1;
				if (k->key != want)
					break;
			}
			/* ONE UID, ONE ITEM, sec 1659: a held item of the same type
			 * and UID is this one. A later revision replaces its fields;
			 * any other is the item as held, edits kept (fuzzypickles
			 * sec 22's skip-and-report). */
			if (in.uid && view->nodes[i].content_type == e->content_type) {
				revision_of(e->content_type, note.text, note.text_len, &held);
				if (held.uid && held.uid_len == in.uid_len
				    && memcmp(held.uid, in.uid, in.uid_len) == 0
				    && held.occurrence_len == in.occurrence_len
				    && memcmp(held.occurrence, in.occurrence, in.occurrence_len) == 0) {
					if ((note.title_len == e->title_len
					     && memcmp(note.title, e->title, e->title_len) == 0
					     && note.text_len == e->text_len
					     && memcmp(note.text, e->text, e->text_len) == 0)
					    || !later_revision(&in, &held)) {
						memcpy(update_id, view->nodes[i].id, FZN_TREE_ID_LEN);
						return 1;
					}
					memcpy(update_id, view->nodes[i].id, FZN_TREE_ID_LEN);
					return 2;
				}
			}
			/* ANOTHER FILE of that name and second, sec 2219: the held one is as
			 * it came in, and says something else. One changed here since cannot
			 * be told from it, and is taken for the same. */
			if (e->by_file_time && meta.edited_at_ms == written_there(e)
			    && (note.text_len != e->text_len || memcmp(note.text, e->text, e->text_len) != 0))
				break;
			/* AN ENTRY IS THE SAME ONE only with the same fields, sec 1621:
			 * two people may share a name, and neither has a creation
			 * time to tell them apart. */
			if (note.title_len == e->title_len
			    && memcmp(note.title, e->title, e->title_len) == 0
			    && (!by_fields(e->content_type)
			        || (view->nodes[i].content_type == e->content_type
			            && same_held(e->content_type, note.text, note.text_len, e->text, e->text_len)))) {
				memcpy(update_id, view->nodes[i].id, FZN_TREE_ID_LEN);
				return 1;
			}
			break;
		case FZN_NOTES_ERR_PENDING:
			/* not keyed: asked again when it may have come */
			if (fields && meta.content.length != as_long)
				unread_met(run, &view->nodes[i], &meta);
			else
				unknown = 1;
			break;
		default:
			if (k && fresh) {
				if (!k->state)
					held_used++;
				memcpy(k->id, view->nodes[i].id, FZN_TREE_ID_LEN);
				k->content = content;
				k->run = held_run;
				k->state = 2;
			}
			break;
		}
	}
	return unknown ? -1 : 0;
}

/* WHEN `e` WAS CHANGED LAST where it comes from, or made; 0 for one revised here by its
 * own fields, which is changed when that is done. */
static uint64_t written_there(const fzn_notes_import_entry_t *e)
{
	if (e->content_type == FZN_NOTE_TYPE_PERSON || e->content_type == FZN_NOTE_TYPE_EVENT
	    || e->content_type == FZN_NOTE_TYPE_TASK)
		return 0;
	return e->edited_at_ms > e->created_at_ms ? e->edited_at_ms : e->created_at_ms;
}

static int take_one(fzn_notes_import_run_t *run, const fzn_notes_import_entry_t *e);

int fzn_notes_import_take(void *ctx, const fzn_notes_import_entry_t *e)
{
	fzn_notes_import_run_t *run = (fzn_notes_import_run_t *)ctx;
	int page, stop;

	if (!run || !run->author || !e)
		return 1;
	if (run->ready && e->files_len && fzn_notes_import_in_page(run)) {
		uint8_t held[FZN_TREE_ID_LEN];
		const int before = e->created_at_ms ? imported_before(run, e, held) : 0;
		const int ready = before < 0 ? 0 : run->ready(run->files_ctx, e, before ? held : NULL, run->seen > run->from);

		if (ready < 0)
			run->waiting = 1;
		else if (ready > 0) {
			run->stopped = 1;
			run->next = run->seen;
		}
		if (ready)
			return 1;
	}
	page = in_page(run);
	if (page <= 0)
		return page < 0;
	run->in_take = 1;
	stop = take_one(run, e);
	run->in_take = 0;
	page_timed(run);
	return stop;
}

static int take_one(fzn_notes_import_run_t *run, const fzn_notes_import_entry_t *e)
{
	uint8_t id[FZN_TREE_ID_LEN];
	fzn_note_t note;
	fzn_notes_err_t err;

	/* AN ITEM IS LOOKED FOR BY ITS FIELDS, dated or not (secs 1621, 1626). */
	if (e->created_at_ms || by_fields(e->content_type)) {
		uint8_t held_id[FZN_TREE_ID_LEN];
		int before = imported_before(run, e, held_id);

		/* A LATER REVISION OF A HELD ITEM, sec 1659: its title and fields
		 * replace the held one's as an edit, so the version it replaces
		 * stays in the note's history (sec 581); labels, colour and
		 * flags are the user's own and stay. */
		if (before == 2) {
			memset(&note, 0, sizeof(note));
			note.title = e->title;
			note.title_len = e->title_len;
			note.text = e->text;
			note.text_len = e->text_len;
			err = fzn_notes_edit(run->author, held_id, FZN_NOTES_EDIT_TITLE | FZN_NOTES_EDIT_TEXT,
			                     &note, 0, 0, run->now_ms);
			if (err != FZN_NOTES_OK) {
				fzn_notes_import_refuse(run, err == FZN_NOTES_ERR_MALFORMED ? FZN_NOTES_IMPORT_TOO_LONG
				                                                             : FZN_NOTES_IMPORT_FAILED,
				                        e->title, e->title_len);
				return err == FZN_NOTES_ERR_FULL;
			}
			run->updated++;
			return 0;
		}
		if (before > 0) {
			run->already++;
			/* THE FILES AN EARLIER IMPORT LEFT, sec 1853, brought now. */
			if (run->files && e->files_len && run->files(run->files_ctx, e, held_id, 1))
				run->attached++;
			return 0;
		}
		/* NOT TOLD APART IS NOT NEW: a copy written now would sync to every
		 * device as a duplicate once the content arrives. Refused and named,
		 * so the user imports again later and loses nothing. */
		if (before < 0) {
			run->pending++;
			fzn_notes_import_refuse(run, FZN_NOTES_IMPORT_PENDING, e->title, e->title_len);
			return 0;
		}
	}
	memset(&note, 0, sizeof(note));
	note.title = e->title;
	note.title_len = e->title_len;
	note.text = e->text;
	note.text_len = e->text_len;
	note.labels = e->labels;
	note.labels_len = e->labels_len;
	note.colour = e->colour;
	note.flags = e->flags;
	if (run->place && !run->place(run->place_ctx, run->folder)) {
		fzn_notes_import_refuse(run, FZN_NOTES_IMPORT_FAILED, e->title, e->title_len);
		return 0;
	}
	/* LAST YEAR'S NOTE IS LAST YEAR'S, sec 2195: found by a search it said the day of
	 * the import, as every note brought in did. */
	err = fzn_notes_create_dated(run->author, run->folder, e->content_type, &note, e->created_at_ms,
	                             written_there(e), run->now_ms, id);
	if (err != FZN_NOTES_OK) {
		/* A title or labels past their bounds land here, as does a store
		 * or a seal that refused: named either way. */
		fzn_notes_import_refuse(run, err == FZN_NOTES_ERR_MALFORMED ? FZN_NOTES_IMPORT_TOO_LONG
		                                                             : FZN_NOTES_IMPORT_FAILED,
		                        e->title, e->title_len);
		return err == FZN_NOTES_ERR_FULL;
	}
	run->imported++;
	unread_said(run);
	if (run->made)
		run->made(run->made_ctx, e, id);
	if (e->attachments && (run->files ? run->files(run->files_ctx, e, id, 0) : e->attachments))
		run->attached++;
	/* UNDATED is a note's lack; a card has no creation time to lack. */
	if (!e->created_at_ms && !by_fields(e->content_type))
		run->undated++;
	return 0;
}
