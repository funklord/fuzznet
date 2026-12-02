/* vCard in and out for an address-book entry: pim/person.h, sec 1621. Apart
 * from pim/person.c, so a reader of entries -- the notes' shape check among
 * them -- links no vCard. */
#include "person.h"
#include "content_line.h"

#include <stdio.h>
#include <string.h>

/* ---- vCard in ------------------------------------------------------------ */

/* WHICH PROPERTY IS WHICH KIND, and whether its value is TEXT, escapes and
 * all (`text` 1: kept unescaped) or kept as written (structured, a URI, a
 * date). */
static const struct {
	const char *name;
	int kind;
	int text;
} MAPPED[] = {
	{ "N", FZN_PERSON_NAME, 0 },         { "EMAIL", FZN_PERSON_EMAIL, 1 },
	{ "TEL", FZN_PERSON_PHONE, 0 },      { "ADR", FZN_PERSON_ADDRESS, 0 },
	{ "ORG", FZN_PERSON_ORG, 0 },        { "TITLE", FZN_PERSON_TITLE, 1 },
	{ "URL", FZN_PERSON_URL, 0 },        { "BDAY", FZN_PERSON_BIRTHDAY, 0 },
	{ "NOTE", FZN_PERSON_NOTE, 1 },      { "NICKNAME", FZN_PERSON_NICKNAME, 0 },
	{ "X-FUZZNET-CONTACT", FZN_PERSON_CONTACT, 0 }, { "UID", FZN_PERSON_UID, 0 },
};
#define MAPPED_N (sizeof(MAPPED) / sizeof(MAPPED[0]))

/* The scratch one card is built in: a body's bound, its fields, a name and
 * labels, and a logical line. */
#define BODY_MAX (256u * 1024u)
static uint8_t fields[BODY_MAX], body[BODY_MAX], labels[4096], card_name[256], line[BODY_MAX];
static uint8_t value_text[FZN_PERSON_TEXT_MAX];

/* Whether every parameter of `l` is one a mapped property keeps: TYPE and
 * PREF read, VALUE and CHARSET said by the kind itself. */
static int plain_params(const fzn_content_line_t *l)
{
	size_t i;

	for (i = 0; i < l->params; i++) {
		static const char *const OK[4] = { "TYPE", "PREF", "VALUE", "CHARSET" };
		size_t k;
		int known = 0;

		for (k = 0; k < 4u; k++) {
			fzn_content_line_t one;

			memset(&one, 0, sizeof(one));
			one.name = l->param[i].name;
			one.name_len = l->param[i].name_len;
			known |= fzn_content_line_is(&one, OK[k]);
		}
		if (!known)
			return 0;
	}
	return 1;
}

struct card {
	fzn_person_builder_t b;
	size_t name_len, labels_len;
	int has_fn, too_long, bad;
	/* A NAME TO SHOW where there is no FN, best first: N's given and
	 * family, ORG, EMAIL. */
	uint8_t fallback[256];
	size_t fallback_len;
	int fallback_rank;
};

static void fallback(struct card *c, int rank, const uint8_t *v, size_t n)
{
	if (c->fallback_rank && c->fallback_rank <= rank)
		return;
	if (n > sizeof(c->fallback))
		n = sizeof(c->fallback);
	memcpy(c->fallback, v, n);
	c->fallback_len = n;
	c->fallback_rank = rank;
}

/* N's given and family parts, unescaped, as "given family". */
static void name_from_n(struct card *c, const uint8_t *v, size_t n)
{
	const uint8_t *part[2] = { NULL, NULL };
	size_t len[2] = { 0, 0 }, i, k = 0, start = 0;
	uint8_t out[256];
	size_t o = 0;

	for (i = 0; i <= n && k < 2u; i++)
		if (i == n || (v[i] == ';' && (i == 0 || v[i - 1u] != '\\'))) {
			part[k] = v + start;
			len[k++] = i - start;
			start = i + 1u;
		}
	/* family is part 0, given part 1: shown given first. */
	for (k = 2; k-- > 0;) {
		size_t got = 0;

		if (!part[k] || !len[k])
			continue;
		if (o && o < sizeof(out))
			out[o++] = ' ';
		if (fzn_content_line_text(part[k], len[k], out + o, sizeof(out) - o, &got) == 1)
			o += got;
	}
	if (o)
		fallback(c, 1, out, o);
}

static void type_of(const fzn_content_line_t *l, uint8_t *out, size_t cap, size_t *n)
{
	const fzn_content_param_t *p = fzn_content_line_param(l, "TYPE");
	size_t at = 0;
	const uint8_t *v;
	size_t vn;

	*n = 0;
	while (p && fzn_content_line_param_value(p, &at, &v, &vn)) {
		size_t i;

		if (*n && *n < cap)
			out[(*n)++] = ',';
		for (i = 0; i < vn && *n < cap; i++)
			out[(*n)++] = (uint8_t)(v[i] >= 'A' && v[i] <= 'Z' ? v[i] + 32 : v[i]);
	}
}

static uint8_t pref_of(const fzn_content_line_t *l)
{
	const fzn_content_param_t *p = fzn_content_line_param(l, "PREF");
	size_t at = 0, vn, i;
	const uint8_t *v;
	unsigned n = 0;

	if (!p || !fzn_content_line_param_value(p, &at, &v, &vn) || !vn || vn > 3u)
		return 0;
	for (i = 0; i < vn; i++) {
		if (v[i] < '0' || v[i] > '9')
			return 0;
		n = (n * 10u) + (unsigned)(v[i] - '0');
	}
	return n >= 1u && n <= 100u ? (uint8_t)n : 0u;
}

/* One property of a card into it. */
static void property(struct card *c, const fzn_content_line_t *l, const uint8_t *raw_head, size_t head_len)
{
	size_t i, n = 0;

	if (fzn_content_line_is(l, "VERSION") || fzn_content_line_is(l, "PRODID"))
		return;
	if (fzn_content_line_is(l, "FN")) {
		int r = fzn_content_line_text(l->value, l->value_len, card_name, sizeof(card_name), &c->name_len);

		c->bad |= r < 0;
		/* A NAME PAST A TITLE'S BOUND is kept whole as a field, and the
		 * title cut where a listing shows it (sec 982's rule). */
		if (r == 0) {
			c->name_len = sizeof(card_name) - 1u;
			while (c->name_len && (card_name[c->name_len] & 0xc0u) == 0x80u)
				c->name_len--;
		}
		c->has_fn = 1;
		return;
	}
	if (fzn_content_line_is(l, "CATEGORIES")) {
		size_t start = 0, j;
		int escaped = 0;

		/* A COMMA-SEPARATED TEXT LIST, each a label: split at a comma no
		 * backslash escapes, then each read as TEXT. */
		for (j = 0; j <= l->value_len; j++) {
			size_t got = 0;

			if (j < l->value_len && (escaped || l->value[j] != ',')) {
				escaped = !escaped && l->value[j] == '\\';
				continue;
			}
			if (c->labels_len && c->labels_len < sizeof(labels))
				labels[c->labels_len++] = '\0';
			if (fzn_content_line_text(l->value + start, j - start, labels + c->labels_len,
			                          sizeof(labels) - c->labels_len, &got)
			    != 1) {
				c->too_long = 1;
				return;
			}
			c->labels_len += got;
			start = j + 1u;
		}
		return;
	}
	for (i = 0; i < MAPPED_N; i++)
		if (fzn_content_line_is(l, MAPPED[i].name) && plain_params(l)) {
			uint8_t type[256];
			size_t type_len = 0;
			const uint8_t *value = l->value;

			n = l->value_len;
			if (MAPPED[i].text) {
				int r = fzn_content_line_text(l->value, l->value_len, value_text, sizeof(value_text), &n);

				if (r <= 0) {
					c->bad |= r < 0;
					c->too_long |= r == 0;
					return;
				}
				value = value_text;
			}
			type_of(l, type, sizeof(type), &type_len);
			if (MAPPED[i].kind == FZN_PERSON_NAME)
				name_from_n(c, l->value, l->value_len);
			else if (MAPPED[i].kind == FZN_PERSON_ORG)
				fallback(c, 2, l->value, l->value_len);
			else if (MAPPED[i].kind == FZN_PERSON_EMAIL)
				fallback(c, 3, value, n);
			if (n > FZN_PERSON_TEXT_MAX)
				c->too_long = 1;
			fzn_person_add(&c->b, MAPPED[i].kind, pref_of(l), type, type_len, value, n);
			return;
		}
	/* ANYTHING ELSE, KEPT AS IT CAME: its head as the type, its value as
	 * written. */
	if (head_len > 1024u || l->value_len > FZN_PERSON_TEXT_MAX) {
		c->too_long = 1;
		return;
	}
	fzn_person_add(&c->b, FZN_PERSON_OTHER, 0, raw_head, head_len, l->value, l->value_len);
}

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

static void refuse(fzn_person_refused_fn refused, void *ctx, fzn_person_refusal_t why, const struct card *c)
{
	if (refused)
		refused(ctx, why, c->has_fn ? card_name : c->fallback, c->has_fn ? c->name_len : c->fallback_len);
}

int fzn_person_from_vcard(const uint8_t *vcf, size_t len, fzn_person_take_fn take, void *ctx,
                          fzn_person_refused_fn refused, void *refused_ctx)
{
	static struct card c;
	size_t at = 0;
	int in = 0;

	if (!vcf || !take)
		return 1;
	for (;;) {
		fzn_content_line_t l;
		fzn_content_line_err_t got = fzn_content_line_next(vcf, len, &at, line, sizeof(line), &l);

		if (got == FZN_CONTENT_LINE_END)
			break;
		if (got == FZN_CONTENT_LINE_TOO_LONG) {
			c.too_long |= in;
			continue;
		}
		/* A LINE NOT IN THE GRAMMAR inside a card is that card refused:
		 * vCard 2.1's bare parameters are the usual one. */
		if (got != FZN_CONTENT_LINE_OK) {
			c.bad |= in;
			continue;
		}
		if (is_marker(&l, "BEGIN", "VCARD")) {
			if (in)
				refuse(refused, refused_ctx, FZN_PERSON_UNPARSED, &c);
			memset(&c, 0, sizeof(c));
			fzn_person_begin(&c.b, fields, sizeof(fields));
			in = 1;
			continue;
		}
		if (!in)
			continue;
		if (is_marker(&l, "END", "VCARD")) {
			size_t body_len = 0;
			const uint8_t *shown = c.has_fn ? card_name : c.fallback;
			size_t shown_len = c.has_fn ? c.name_len : c.fallback_len;

			in = 0;
			if (c.bad || !shown_len)
				refuse(refused, refused_ctx, FZN_PERSON_UNPARSED, &c);
			else if (c.too_long || !fzn_person_finish(&c.b, body, sizeof(body), &body_len))
				refuse(refused, refused_ctx, FZN_PERSON_TOO_LONG, &c);
			else if (take(ctx, shown, shown_len, labels, c.labels_len, body, body_len))
				return 0;
			continue;
		}
		/* The head as the line held it: everything before the value's
		 * colon, which the reader left in `line`. */
		property(&c, &l, l.group ? l.group : l.name, (size_t)(l.value - 1 - (l.group ? l.group : l.name)));
	}
	/* A CARD BEGUN AND NEVER ENDED is a truncated file: refused. */
	if (in)
		refuse(refused, refused_ctx, FZN_PERSON_UNPARSED, &c);
	return 1;
}

/* ---- vCard out ----------------------------------------------------------- */

struct out {
	char *at;
	size_t cap, used;
	int failed;
};

static void put_line(struct out *o, const char *line_text, size_t n)
{
	if (o->failed || o->used + n >= o->cap) {
		o->failed = 1;
		return;
	}
	memcpy(o->at + o->used, line_text, n);
	o->used += n;
	o->at[o->used] = '\0';
}

static void write_line(struct out *o, const char *prop, const fzn_person_field_t *f, int text)
{
	static char buf[(FZN_PERSON_TEXT_MAX * 3u) + 4096u];
	fzn_content_param_t p[2];
	char pref[4];
	size_t n = 0, k = 0;

	if (f && f->type_len) {
		p[k].name = (const uint8_t *)"TYPE";
		p[k].name_len = 4u;
		p[k].values = f->type;
		p[k++].values_len = f->type_len;
	}
	if (f && f->pref) {
		int w = snprintf(pref, sizeof(pref), "%u", (unsigned)f->pref);

		p[k].name = (const uint8_t *)"PREF";
		p[k].name_len = 4u;
		p[k].values = (const uint8_t *)pref;
		p[k++].values_len = (size_t)w;
	}
	if (!fzn_content_line_write(buf, sizeof(buf), &n, prop, p, k, f ? f->value : NULL, f ? f->value_len : 0u, text)) {
		o->failed = 1;
		return;
	}
	put_line(o, buf, n);
}

int fzn_person_to_vcard(const uint8_t *shown, size_t shown_len, const uint8_t *cats, size_t cats_len,
                        const uint8_t *entry, size_t entry_len, char *out, size_t cap, size_t *len)
{
	static char buf[(FZN_PERSON_TEXT_MAX * 3u) + 4096u];
	struct out o = { out, cap, 0, 0 };
	size_t count = fzn_person_count(entry, entry_len), i, n;
	fzn_person_field_t f;

	if (!out || !cap || !len || (!shown && shown_len) || (!cats && cats_len) || !fzn_person_valid(entry, entry_len))
		return 0;
	out[0] = '\0';
	put_line(&o, "BEGIN:VCARD\r\nVERSION:4.0\r\n", 26u);
	memset(&f, 0, sizeof(f));
	f.value = shown;
	f.value_len = shown_len;
	write_line(&o, "FN", &f, 1);
	if (cats_len) {
		/* THE LABELS AS ONE TEXT LIST, each escaped and joined by commas. */
		size_t at = 0, w = 0;

		while (at <= cats_len && !o.failed) {
			size_t end = at;

			while (end < cats_len && cats[end] != '\0')
				end++;
			for (; at < end && w + 2u < sizeof(value_text); at++) {
				if (cats[at] == ',' || cats[at] == '\\' || cats[at] == ';')
					value_text[w++] = '\\';
				value_text[w++] = cats[at];
			}
			if (at < end) {
				o.failed = 1;
				break;
			}
			if (end < cats_len && w < sizeof(value_text))
				value_text[w++] = ',';
			at = end + 1u;
		}
		memset(&f, 0, sizeof(f));
		f.value = value_text;
		f.value_len = w;
		write_line(&o, "CATEGORIES", &f, 0);
	}
	for (i = 0; i < count && !o.failed; i++) {
		size_t m;

		if (!fzn_person_field(entry, entry_len, i, &f)) {
			o.failed = 1;
			break;
		}
		if (f.kind == FZN_PERSON_OTHER) {
			if (!fzn_content_line_write_head(buf, sizeof(buf), &n, f.type, f.type_len, f.value, f.value_len, 0))
				o.failed = 1;
			else
				put_line(&o, buf, n);
			continue;
		}
		for (m = 0; m < MAPPED_N && MAPPED[m].kind != f.kind; m++)
			;
		if (m == MAPPED_N) {
			o.failed = 1;
			break;
		}
		write_line(&o, MAPPED[m].name, &f, MAPPED[m].text);
	}
	put_line(&o, "END:VCARD\r\n", 11u);
	if (o.failed)
		return 0;
	*len = o.used;
	return 1;
}
