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
static int param_is(const fzn_content_param_t *p, const char *name)
{
	fzn_content_line_t one;

	memset(&one, 0, sizeof(one));
	one.name = p->name;
	one.name_len = p->name_len;
	return fzn_content_line_is(&one, name);
}

/* Whether a parameter's one value is `want`, without case. */
static int value_is(const fzn_content_param_t *p, const char *want)
{
	fzn_content_line_t one;
	size_t at = 0, vn;
	const uint8_t *v;

	if (!fzn_content_line_param_value(p, &at, &v, &vn))
		return 0;
	memset(&one, 0, sizeof(one));
	one.name = v;
	one.name_len = vn;
	return fzn_content_line_is(&one, want);
}

/* Whether every parameter of `l` is one a mapped property keeps: TYPE and
 * PREF read, VALUE said by the kind itself, and since sec 1622 vCard
 * 2.1's ENCODING and CHARSET where this reads them -- quoted-printable
 * and 8-bit, UTF-8, ASCII and Latin-1. A value in base64, or another
 * character set, is kept as it came. */
static int plain_params(const fzn_content_line_t *l)
{
	size_t i;

	for (i = 0; i < l->params; i++) {
		const fzn_content_param_t *p = &l->param[i];

		if (param_is(p, "TYPE") || param_is(p, "PREF") || param_is(p, "VALUE"))
			continue;
		if (param_is(p, "ENCODING")
		    && (value_is(p, "QUOTED-PRINTABLE") || value_is(p, "8BIT") || value_is(p, "7BIT")))
			continue;
		if (param_is(p, "CHARSET")
		    && (value_is(p, "UTF-8") || value_is(p, "US-ASCII") || value_is(p, "ISO-8859-1")))
			continue;
		return 0;
	}
	return 1;
}

/* A VALUE AS ITS LINE SAYS IT IS WRITTEN, decoded (sec 1622): quoted-
 * printable's `=XX` read, and Latin-1 turned to UTF-8. 1 with it in
 * `*out`/`*n`, 0 for one that does not decode or will not fit. */
static uint8_t decoded[FZN_PERSON_TEXT_MAX * 2u];

static int decode(const fzn_content_line_t *l, const uint8_t **out, size_t *n)
{
	static uint8_t qp[FZN_PERSON_TEXT_MAX * 2u];
	const uint8_t *v = l->value;
	size_t vn = l->value_len, i, k = 0;
	int latin1 = 0, quoted = 0;

	for (i = 0; i < l->params; i++) {
		quoted |= param_is(&l->param[i], "ENCODING") && value_is(&l->param[i], "QUOTED-PRINTABLE");
		latin1 |= param_is(&l->param[i], "CHARSET") && value_is(&l->param[i], "ISO-8859-1");
	}
	if (quoted) {
		for (i = 0; i < vn; i++) {
			if (k == sizeof(qp))
				return 0;
			if (v[i] == '=') {
				unsigned hi, lo;

				/* `=` AND TWO HEX DIGITS, or the value is not one. */
				if (i + 2u >= vn)
					return 0;
				hi = v[i + 1u] <= '9' ? (unsigned)(v[i + 1u] - '0') : (unsigned)((v[i + 1u] | 0x20) - 'a' + 10);
				lo = v[i + 2u] <= '9' ? (unsigned)(v[i + 2u] - '0') : (unsigned)((v[i + 2u] | 0x20) - 'a' + 10);
				if (hi > 15u || lo > 15u)
					return 0;
				qp[k++] = (uint8_t)((hi << 4) | lo);
				i += 2u;
			} else {
				qp[k++] = v[i];
			}
		}
		v = qp;
		vn = k;
	}
	if (latin1) {
		for (i = 0, k = 0; i < vn; i++) {
			if (k + 2u > sizeof(decoded))
				return 0;
			if (v[i] < 0x80u) {
				decoded[k++] = v[i];
			} else {
				decoded[k++] = (uint8_t)(0xc0u | (v[i] >> 6));
				decoded[k++] = (uint8_t)(0x80u | (v[i] & 0x3fu));
			}
		}
		v = decoded;
		vn = k;
	}
	*out = v;
	*n = vn;
	return 1;
}

struct card {
	fzn_person_builder_t b;
	size_t name_len, labels_len;
	int has_fn, too_long, bad;
	size_t left_out; /* pictures and sounds past an entry's bound, sec 1699 */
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

/* EVERY TYPE's values, lower case, joined by commas -- vCard 2.1 writes one
 * TYPE a word (`TEL;CELL;VOICE:`) -- `pref` among them taken out and said
 * in `*pref`, as 3.0 writes a preference. */
static void type_of(const fzn_content_line_t *l, uint8_t *out, size_t cap, size_t *n, int *pref)
{
	size_t p;

	*n = 0;
	*pref = 0;
	for (p = 0; p < l->params; p++) {
		size_t at = 0, vn;
		const uint8_t *v;

		if (!param_is(&l->param[p], "TYPE"))
			continue;
		while (fzn_content_line_param_value(&l->param[p], &at, &v, &vn)) {
			fzn_content_line_t word;
			size_t i;

			memset(&word, 0, sizeof(word));
			word.name = v;
			word.name_len = vn;
			if (fzn_content_line_is(&word, "PREF")) {
				*pref = 1;
				continue;
			}
			if (*n && *n < cap && out[*n - 1u] != ',')
				out[(*n)++] = ',';
			/* A COMMA IN A QUOTED WORD separates as one outside does: the
			 * words are kept comma-joined, so it could not be told apart
			 * read back (sec 1690). No separator follows a separator,
			 * so an empty word (`TYPE=cell,`) adds none. */
			for (i = 0; i < vn && *n < cap; i++)
				if (v[i] != ',' || (*n && out[*n - 1u] != ','))
					out[(*n)++] = (uint8_t)(v[i] >= 'A' && v[i] <= 'Z' ? v[i] + 32 : v[i]);
		}
	}
	while (*n && out[*n - 1u] == ',')
		(*n)--;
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

/* A LINE BREAK IS A NEWLINE: 2.1's quoted `=0D=0A` keeps its CR, which the
 * writer would drop, and a round trip would differ. The length left. */
static size_t newlines(uint8_t *t, size_t n)
{
	size_t from, to;

	for (from = 0, to = 0; from < n; from++)
		if (!(t[from] == '\r' && from + 1u < n && t[from + 1u] == '\n'))
			t[to++] = t[from];
	return to;
}

/* One property of a card into it. */
static void property(struct card *c, const fzn_content_line_t *l, const uint8_t *raw_head, size_t head_len)
{
	size_t i, n = 0;
	const uint8_t *dv = l->value;
	size_t dn = l->value_len;
	const int plain = plain_params(l);

	if (fzn_content_line_is(l, "VERSION") || fzn_content_line_is(l, "PRODID"))
		return;
	/* DECODED FIRST where the line says how it is written, sec 1622: a
	 * value that says quoted-printable and is not is the card refused. */
	if (plain && !decode(l, &dv, &dn)) {
		c->bad = 1;
		return;
	}
	/* A NAME OR CATEGORIES IN A FORM NOT READ HERE -- base64, a character
	 * set other than three -- is the card refused: stored as written it
	 * would show as bytes. */
	if (!plain && (fzn_content_line_is(l, "FN") || fzn_content_line_is(l, "CATEGORIES"))) {
		for (i = 0; i < l->params; i++)
			if (param_is(&l->param[i], "ENCODING") || param_is(&l->param[i], "CHARSET")) {
				c->bad = 1;
				return;
			}
	}
	if (fzn_content_line_is(l, "FN")) {
		int r = fzn_content_line_text(dv, dn, card_name, sizeof(card_name), &c->name_len);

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
		for (j = 0; j <= dn; j++) {
			size_t got = 0;

			if (j < dn && (escaped || dv[j] != ',')) {
				escaped = !escaped && dv[j] == '\\';
				continue;
			}
			if (c->labels_len && c->labels_len < sizeof(labels))
				labels[c->labels_len++] = '\0';
			if (fzn_content_line_text(dv + start, j - start, labels + c->labels_len,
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
		if (fzn_content_line_is(l, MAPPED[i].name) && plain) {
			uint8_t type[256], pref;
			size_t type_len = 0;
			const uint8_t *value = dv;
			int typed_pref = 0;

			n = dn;
			if (MAPPED[i].text) {
				int r = fzn_content_line_text(dv, dn, value_text, sizeof(value_text), &n);

				if (r <= 0) {
					c->bad |= r < 0;
					c->too_long |= r == 0;
					return;
				}
				n = newlines(value_text, n);
				value = value_text;
			}
			type_of(l, type, sizeof(type), &type_len, &typed_pref);
			pref = pref_of(l);
			if (!pref && typed_pref)
				pref = 1u;
			if (MAPPED[i].kind == FZN_PERSON_NAME)
				name_from_n(c, dv, dn);
			else if (MAPPED[i].kind == FZN_PERSON_ORG)
				fallback(c, 2, dv, dn);
			else if (MAPPED[i].kind == FZN_PERSON_EMAIL)
				fallback(c, 3, value, n);
			if (n > FZN_PERSON_TEXT_MAX)
				c->too_long = 1;
			fzn_person_add(&c->b, MAPPED[i].kind, pref, type, type_len, value, n);
			return;
		}
	/* ANYTHING ELSE, KEPT AS IT CAME: its head as the type, its value as
	 * written. A PICTURE OR A SOUND past what an entry holds is left out
	 * and counted, the person kept, sec 1699: a phone's contact photo runs
	 * past 64 KiB as base64, and refusing the card lost the person. */
	if (l->value_len > FZN_PERSON_TEXT_MAX
	    && (fzn_content_line_is(l, "PHOTO") || fzn_content_line_is(l, "LOGO") || fzn_content_line_is(l, "SOUND"))) {
		c->left_out++;
		return;
	}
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
		fzn_content_line_err_t got = fzn_content_line_next_vcard(vcf, len, &at, line, sizeof(line), &l);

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
			else if (take(ctx, shown, shown_len, labels, c.labels_len, body, body_len, c.left_out))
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
	static uint8_t quoted[(FZN_PERSON_TEXT_MAX * 2u) + 2u];
	fzn_content_param_t p[2];
	char pref[4];
	size_t n = 0, k = 0, quoted_len = 0;

	/* A TYPE WORD holding `;` or `:`, read quoted, written quoted, or it
	 * ends the parameter (sec 1690). */
	if (f && f->type_len) {
		if (!fzn_content_param_quote(f->type, f->type_len, 1, quoted, sizeof(quoted), &quoted_len)) {
			o->failed = 1;
			return;
		}
		p[k].name = (const uint8_t *)"TYPE";
		p[k].name_len = 4u;
		p[k].values = quoted;
		p[k++].values_len = quoted_len;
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
