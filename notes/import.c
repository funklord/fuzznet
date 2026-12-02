/* See import.h. */

#include "import.h"

#include "text.h"
#include "../wire/bytes.h"
#include "../wire/generated/json.h"
#include "../wire/json_walk.h"

#include <string.h>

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

static int attachment(const situ_view_t *held, void *ctx)
{
	if (fzn_json_value_kind_get(*held) == '{')
		((struct keep_read *)ctx)->e->attachments++;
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
	if (e.title_len == 0u && e.text_len == 0u) {
		refuse(refused, refused_ctx, FZN_NOTES_IMPORT_UNPARSED, title, 0u);
		return FZN_NOTES_OK;
	}
	return fn(ctx, &e) ? FZN_NOTES_ERR_FULL : FZN_NOTES_OK;
}

/* ---- KNotes: iCalendar VJOURNAL ---------------------------------------- */

/* A logical line, unfolded: room for an escaped text at the bound. */
static uint8_t line[(2u * FZN_NOTE_TEXT_MAX) + 1024u];

/* Unfold the line at `*at` into `line`; 0 when it ran past the buffer, and
 * the rest of it is still consumed. */
static int ics_line(const uint8_t *s, size_t len, size_t *at, size_t *line_len)
{
	size_t i = *at, n = 0;
	int fits = 1;

	for (;;) {
		for (; i < len && s[i] != '\n'; i++) {
			if (s[i] == '\r')
				continue;
			if (n < sizeof(line))
				line[n++] = s[i];
			else
				fits = 0;
		}
		if (i < len)
			i++;
		/* A line starting with a space or a tab continues the last. */
		if (i < len && (s[i] == ' ' || s[i] == '\t')) {
			i++;
			continue;
		}
		break;
	}
	*at = i;
	*line_len = n;
	return fits;
}

static int upper_eq(uint8_t a, char b)
{
	return (a >= 'a' && a <= 'z' ? (uint8_t)(a - 32) : a) == (uint8_t)b;
}

/* The value of property `name` -- its parameters skipped -- or NULL. Names
 * are case-insensitive (RFC 5545 section 3.1). */
static const uint8_t *ics_value(size_t line_len, const char *name, size_t *v_len)
{
	size_t n = strlen(name), i;

	if (line_len <= n)
		return NULL;
	for (i = 0; i < n; i++)
		if (!upper_eq(line[i], name[i]))
			return NULL;
	if (line[n] != ':' && line[n] != ';')
		return NULL;
	for (i = n; i < line_len && line[i] != ':'; i++)
		;
	if (i >= line_len)
		return NULL;
	*v_len = line_len - i - 1u;
	return line + i + 1u;
}

/* TEXT unescaping (RFC 5545 section 3.3.11): \n, \N, and an escaped
 * character as itself. 0 when it ran past `cap`, -1 for a NUL. */
static int ics_unescape(const uint8_t *v, size_t v_len, uint8_t *out, size_t cap,
                        size_t *out_len)
{
	size_t i, n = 0;

	for (i = 0; i < v_len; i++) {
		uint8_t c = v[i];

		if (c == '\\' && i + 1u < v_len) {
			c = v[++i];
			if (c == 'n' || c == 'N')
				c = '\n';
		}
		if (c == 0u)
			return -1;
		if (n == cap)
			return 0;
		out[n++] = c;
	}
	*out_len = n;
	return 1;
}

/* YYYYMMDDTHHMMSSZ, UTC only; 0 for anything else. */
static uint64_t ics_datetime_ms(const uint8_t *v, size_t len)
{
	unsigned y, mo, d, h, mi, s;
	long long era, yoe, doy, doe, days;
	unsigned ye;
	size_t i;

	if (len != 16u || v[8] != 'T' || v[15] != 'Z')
		return 0;
	for (i = 0; i < 15u; i++)
		if (i != 8u && (v[i] < '0' || v[i] > '9'))
			return 0;
#define D2(a) (((unsigned)(v[a] - '0') * 10u) + (unsigned)(v[(a) + 1] - '0'))
	y = (D2(0) * 100u) + D2(2);
	mo = D2(4);
	d = D2(6);
	h = D2(9);
	mi = D2(11);
	s = D2(13);
#undef D2
	if (mo < 1u || mo > 12u || d < 1u || d > 31u || h > 23u || mi > 59u || s > 60u)
		return 0;
	/* Days from the civil date, Howard Hinnant's algorithm, as theirs. */
	ye = mo <= 2u ? y - 1u : y;
	era = (long long)ye / 400;
	yoe = (long long)ye - (era * 400);
	doy = ((153 * ((long long)mo + (mo > 2u ? -3 : 9)) + 2) / 5) + d - 1;
	doe = (yoe * 365) + (yoe / 4) - (yoe / 100) + doy;
	days = (era * 146097) + doe - 719468;
	if (days < 0)
		return 0;
	return (((uint64_t)days * 86400u) + (h * 3600u) + (mi * 60u) + s) * 1000u;
}

fzn_notes_err_t fzn_notes_import_knotes(const uint8_t *ics, size_t len, fzn_notes_import_fn fn,
                                        void *ctx, fzn_notes_import_refused_fn refused,
                                        void *refused_ctx)
{
	fzn_notes_import_entry_t e;
	size_t at = 0, line_len = 0;
	int in = 0, too_long = 0, bad = 0;

	if (!ics || !fn)
		return FZN_NOTES_ERR_MALFORMED;
	memset(&e, 0, sizeof(e));
	while (at < len) {
		const uint8_t *v;
		size_t v_len = 0;
		int fits = ics_line(ics, len, &at, &line_len);

		if (line_len >= 14u && memcmp(line, "BEGIN:VJOURNAL", 14u) == 0) {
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
		if (line_len >= 12u && memcmp(line, "END:VJOURNAL", 12u) == 0) {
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
		/* NOTHING CUT: a line past the buffer is this note refused. */
		if (!fits) {
			too_long = 1;
			continue;
		}
		if ((v = ics_value(line_len, "SUMMARY", &v_len)) != NULL) {
			int r = ics_unescape(v, v_len, title, sizeof(title), &e.title_len);

			if (r == 0) {
				e.title_len = title_cut(title, sizeof(title));
				r = 1;
			}
			bad |= r < 0;
		} else if ((v = ics_value(line_len, "DESCRIPTION", &v_len)) != NULL) {
			int r = ics_unescape(v, v_len, text, sizeof(text), &e.text_len);

			too_long |= r == 0;
			bad |= r < 0;
		}
		else if ((v = ics_value(line_len, "CREATED", &v_len)) != NULL)
			e.created_at_ms = ics_datetime_ms(v, v_len);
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

/* ---- the run ------------------------------------------------------------- */

/* WHETHER THIS ENTRY IS IN THE PAGE, sec 991: 1 to take it, 0 to pass it
 * over, -1 past the page -- the run then stops. */
static int in_page(fzn_notes_import_run_t *run)
{
	size_t at = run->seen++;

	if (at < run->from)
		return 0;
	if (run->batch && at - run->from >= run->batch) {
		run->stopped = 1;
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
 * one cannot be told (sec 577). */
static int imported_before(const fzn_notes_import_run_t *run,
                           const fzn_notes_import_entry_t *e)
{
	static uint8_t payload[FZN_NOTE_PAYLOAD_MAX];
	const fzn_notes_view_t *view = run->author->view;
	size_t i;
	int unknown = 0;

	if (fzn_notes_view_load(run->author->store, run->author->view) != FZN_NOTES_OK)
		return 0;
	for (i = 0; i < view->count; i++) {
		fzn_note_meta_t meta;
		fzn_note_t note;

		if (fzn_note_meta_open(view->nodes[i].content_type, view->nodes[i].content,
		                       view->nodes[i].content_len, &meta)
		            != FZN_NOTE_OK
		    || meta.created_at_ms != e->created_at_ms)
			continue;
		switch (fzn_notes_read(run->author->store, run->author->open, run->author->text_ctx,
		                       &view->nodes[i], &meta, payload, sizeof(payload), &note)) {
		case FZN_NOTES_OK:
			if (note.title_len == e->title_len
			    && memcmp(note.title, e->title, e->title_len) == 0)
				return 1;
			break;
		case FZN_NOTES_ERR_PENDING:
			unknown = 1;
			break;
		default:
			break;
		}
	}
	return unknown ? -1 : 0;
}

static int take_one(fzn_notes_import_run_t *run, const fzn_notes_import_entry_t *e);

int fzn_notes_import_take(void *ctx, const fzn_notes_import_entry_t *e)
{
	fzn_notes_import_run_t *run = (fzn_notes_import_run_t *)ctx;
	int page, stop;

	if (!run || !run->author || !e)
		return 1;
	page = in_page(run);
	if (page <= 0)
		return page < 0;
	run->in_take = 1;
	stop = take_one(run, e);
	run->in_take = 0;
	return stop;
}

static int take_one(fzn_notes_import_run_t *run, const fzn_notes_import_entry_t *e)
{
	uint8_t id[FZN_TREE_ID_LEN];
	fzn_note_t note;
	fzn_notes_err_t err;

	if (e->created_at_ms) {
		int before = imported_before(run, e);

		if (before > 0) {
			run->already++;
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
	err = fzn_notes_create_dated(run->author, run->folder, e->content_type, &note,
	                             e->created_at_ms, run->now_ms, id);
	if (err != FZN_NOTES_OK) {
		/* A title or labels past their bounds land here, as does a store
		 * or a seal that refused: named either way. */
		fzn_notes_import_refuse(run, err == FZN_NOTES_ERR_MALFORMED ? FZN_NOTES_IMPORT_TOO_LONG
		                                                             : FZN_NOTES_IMPORT_FAILED,
		                        e->title, e->title_len);
		return err == FZN_NOTES_ERR_FULL;
	}
	run->imported++;
	if (e->attachments)
		run->attached++;
	if (!e->created_at_ms)
		run->undated++;
	return 0;
}
