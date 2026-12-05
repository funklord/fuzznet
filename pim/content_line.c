/* Content lines, vCard's and iCalendar's: pim/content_line.h, sec 1617. */
#include "content_line.h"

#include <string.h>

static int name_byte(uint8_t c)
{
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
}

static uint8_t upper(uint8_t c)
{
	return c >= 'a' && c <= 'z' ? (uint8_t)(c - 32u) : c;
}

static int same_name(const uint8_t *a, size_t n, const char *b)
{
	size_t i;

	if (!a || !b || strlen(b) != n)
		return 0;
	for (i = 0; i < n; i++)
		if (upper(a[i]) != upper((uint8_t)b[i]))
			return 0;
	return 1;
}

/* A name at `*i` of `n`: its length, 0 for none. */
static size_t token(const uint8_t *b, size_t n, size_t *i)
{
	size_t start = *i;

	while (*i < n && name_byte(b[*i]))
		(*i)++;
	return *i - start;
}

/* A parameter's values from `*i`: plain text up to `,` `;` `:`, or a
 * quoted string, each separated by `,`. 1, or 0 for one not closed or a
 * control byte in it. */
static int values(const uint8_t *b, size_t n, size_t *i)
{
	for (;;) {
		if (*i < n && b[*i] == '"') {
			for ((*i)++; *i < n && b[*i] != '"'; (*i)++)
				if (b[*i] < 0x20u && b[*i] != '\t')
					return 0;
			if (*i == n)
				return 0;
			(*i)++;
		} else {
			while (*i < n && b[*i] != ',' && b[*i] != ';' && b[*i] != ':') {
				if (b[*i] == '"' || (b[*i] < 0x20u && b[*i] != '\t'))
					return 0;
				(*i)++;
			}
		}
		if (*i < n && b[*i] == ',') {
			(*i)++;
			continue;
		}
		return 1;
	}
}

static fzn_content_line_err_t parse(const uint8_t *b, size_t n, fzn_content_line_t *out, int bare)
{
	fzn_content_line_t l;
	size_t i = 0, k;

	memset(&l, 0, sizeof(l));
	l.name = b;
	if (!(l.name_len = token(b, n, &i)))
		return FZN_CONTENT_LINE_MALFORMED;
	if (i < n && b[i] == '.') {
		l.group = l.name;
		l.group_len = l.name_len;
		i++;
		l.name = b + i;
		if (!(l.name_len = token(b, n, &i)))
			return FZN_CONTENT_LINE_MALFORMED;
	}
	while (i < n && b[i] == ';') {
		fzn_content_param_t *p;

		if (l.params == FZN_CONTENT_LINE_PARAMS_MAX)
			return FZN_CONTENT_LINE_MALFORMED;
		p = &l.param[l.params++];
		i++;
		p->name = b + i;
		if (!(p->name_len = token(b, n, &i)) || i == n)
			return FZN_CONTENT_LINE_MALFORMED;
		/* A BARE PARAMETER, vCard 2.1's `TEL;CELL:`, is a TYPE value
		 * where the caller reads that dialect (sec 1622). */
		if (bare && (b[i] == ';' || b[i] == ':')) {
			p->values = p->name;
			p->values_len = p->name_len;
			p->name = (const uint8_t *)"TYPE";
			p->name_len = 4u;
			continue;
		}
		if (b[i] != '=')
			return FZN_CONTENT_LINE_MALFORMED;
		k = ++i;
		if (!values(b, n, &i))
			return FZN_CONTENT_LINE_MALFORMED;
		p->values = b + k;
		p->values_len = i - k;
	}
	if (i == n || b[i] != ':')
		return FZN_CONTENT_LINE_MALFORMED;
	l.value = b + i + 1u;
	l.value_len = n - i - 1u;
	*out = l;
	return FZN_CONTENT_LINE_OK;
}

/* Whether the line so far names quoted-printable before its colon and ends
 * in `=`, a soft line break that joins the next physical line. */
static int soft_break(const uint8_t *b, size_t n)
{
	static const char QP[] = "QUOTED-PRINTABLE";
	size_t i, colon;

	if (!n || b[n - 1u] != '=')
		return 0;
	for (colon = 0; colon < n && b[colon] != ':'; colon++)
		;
	for (i = 0; i + sizeof(QP) - 1u <= colon; i++) {
		size_t k;

		for (k = 0; k < sizeof(QP) - 1u && upper(b[i + k]) == (uint8_t)QP[k]; k++)
			;
		if (k == sizeof(QP) - 1u)
			return 1;
	}
	return 0;
}

static fzn_content_line_err_t next_line(const uint8_t *s, size_t len, size_t *at, uint8_t *buf, size_t cap,
                                        fzn_content_line_t *out, int bare)
{
	size_t i, n;
	int fits;

	if (!s || !at || !buf || !out)
		return FZN_CONTENT_LINE_MALFORMED;
	for (;;) {
		i = *at;
		n = 0;
		fits = 1;
		if (i >= len)
			return FZN_CONTENT_LINE_END;
		for (;;) {
			for (; i < len && s[i] != '\n'; i++) {
				if (s[i] == '\r')
					continue;
				if (n < cap)
					buf[n++] = s[i];
				else
					fits = 0;
			}
			if (i < len)
				i++;
			/* A LINE BEGINNING WITH A SPACE OR A TAB continues the last. */
			if (i < len && (s[i] == ' ' || s[i] == '\t')) {
				i++;
				continue;
			}
			/* AND IN vCard 2.1, a quoted-printable value's `=` at the
			 * end of a line: the `=` dropped, the next line joined. */
			if (bare && fits && i < len && soft_break(buf, n)) {
				n--;
				continue;
			}
			break;
		}
		*at = i;
		if (!fits)
			return FZN_CONTENT_LINE_TOO_LONG;
		if (n)
			return parse(buf, n, out, bare);
	}
}

fzn_content_line_err_t fzn_content_line_next(const uint8_t *s, size_t len, size_t *at, uint8_t *buf,
                                             size_t cap, fzn_content_line_t *out)
{
	return next_line(s, len, at, buf, cap, out, 0);
}

fzn_content_line_err_t fzn_content_line_next_vcard(const uint8_t *s, size_t len, size_t *at, uint8_t *buf,
                                                   size_t cap, fzn_content_line_t *out)
{
	return next_line(s, len, at, buf, cap, out, 1);
}

int fzn_content_line_is(const fzn_content_line_t *line, const char *name)
{
	return line && same_name(line->name, line->name_len, name);
}

const fzn_content_param_t *fzn_content_line_param(const fzn_content_line_t *line, const char *name)
{
	size_t i;

	if (!line || !name)
		return NULL;
	for (i = 0; i < line->params && i < FZN_CONTENT_LINE_PARAMS_MAX; i++)
		if (same_name(line->param[i].name, line->param[i].name_len, name))
			return &line->param[i];
	return NULL;
}

int fzn_content_line_param_value(const fzn_content_param_t *param, size_t *at, const uint8_t **value,
                                 size_t *value_len)
{
	const uint8_t *b;
	size_t n, i;

	if (!param || !at || !value || !value_len || !param->values || *at > param->values_len)
		return 0;
	b = param->values;
	n = param->values_len;
	i = *at;
	if (i == n && (i != 0u || n != 0u))
		return 0;
	if (i < n && b[i] == '"') {
		size_t start = ++i;

		while (i < n && b[i] != '"')
			i++;
		*value = b + start;
		*value_len = i - start;
		if (i < n)
			i++;
	} else {
		size_t start = i;

		while (i < n && b[i] != ',')
			i++;
		*value = b + start;
		*value_len = i - start;
	}
	/* PAST THE COMMA, or at the end; an empty last value read once. */
	*at = i < n ? i + 1u : n + 1u;
	return 1;
}

int fzn_content_line_text(const uint8_t *value, size_t len, uint8_t *out, size_t cap,
                          size_t *out_len)
{
	size_t i, n = 0;

	if ((!value && len) || !out_len || (!out && cap))
		return 0;
	for (i = 0; i < len; i++) {
		uint8_t c = value[i];

		if (c == '\\' && i + 1u < len) {
			c = value[++i];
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

static int digits(const uint8_t *v, size_t at, size_t n, unsigned *out)
{
	size_t i;

	*out = 0;
	for (i = at; i < at + n; i++) {
		if (v[i] < '0' || v[i] > '9')
			return 0;
		*out = (*out * 10u) + (unsigned)(v[i] - '0');
	}
	return 1;
}

int fzn_content_line_time(const uint8_t *value, size_t len, fzn_content_time_t *out)
{
	fzn_content_time_t t;
	unsigned y, mo, d, h = 0, mi = 0, s = 0;
	static const uint8_t days[12] = { 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };

	if (!value || !out || (len != 8u && len != 15u && len != 16u))
		return 0;
	memset(&t, 0, sizeof(t));
	if (!digits(value, 0, 4, &y) || !digits(value, 4, 2, &mo) || !digits(value, 6, 2, &d))
		return 0;
	if (len > 8u) {
		if (value[8] != 'T' || !digits(value, 9, 2, &h) || !digits(value, 11, 2, &mi)
		    || !digits(value, 13, 2, &s) || (len == 16u && value[15] != 'Z'))
			return 0;
		t.has_time = 1;
		t.utc = len == 16u;
	}
	if (mo < 1u || mo > 12u || d < 1u || d > days[mo - 1u] || h > 23u || mi > 59u || s > 60u)
		return 0;
	/* THE 29TH OF FEBRUARY in a leap year alone. */
	if (mo == 2u && d == 29u && !((y % 4u == 0u && y % 100u != 0u) || y % 400u == 0u))
		return 0;
	t.year = (uint16_t)y;
	t.month = (uint8_t)mo;
	t.day = (uint8_t)d;
	t.hour = (uint8_t)h;
	t.minute = (uint8_t)mi;
	t.second = (uint8_t)s;
	*out = t;
	return 1;
}

uint64_t fzn_content_time_utc_ms(const fzn_content_time_t *t)
{
	long long era, yoe, doy, doe, days;
	unsigned ye;

	if (!t || (t->has_time && !t->utc) || t->month < 1u || t->month > 12u)
		return 0;
	/* Days from the civil date, Howard Hinnant's algorithm, as theirs. */
	ye = t->month <= 2u ? (unsigned)t->year - 1u : t->year;
	era = (long long)ye / 400;
	yoe = (long long)ye - (era * 400);
	doy = ((153 * ((long long)t->month + (t->month > 2u ? -3 : 9)) + 2) / 5) + t->day - 1;
	doe = (yoe * 365) + (yoe / 4) - (yoe / 100) + doy;
	days = (era * 146097) + doe - 719468;
	if (days < 0 || t->year == 0u)
		return 0;
	return (((uint64_t)days * 86400u) + (t->hour * 3600u) + (t->minute * 60u) + t->second) * 1000u;
}

/* ---- writing ------------------------------------------------------------- */

struct folded {
	char *out;
	size_t cap, n, line; /* bytes written, and on this physical line */
};

/* One byte of the unfolded line, folded at 75 octets: a fold goes before
 * a byte that would pass it, and never before a UTF-8 continuation byte
 * -- the character's first byte is held to start the next line instead,
 * which `need` says. */
static int emit(struct folded *f, const uint8_t *b, size_t need)
{
	size_t i;

	if (f->line + need > 75u) {
		if (f->n + 3u >= f->cap)
			return 0;
		memcpy(f->out + f->n, "\r\n ", 3u);
		f->n += 3u;
		f->line = 1u;
	}
	if (f->n + need >= f->cap)
		return 0;
	for (i = 0; i < need; i++)
		f->out[f->n++] = (char)b[i];
	f->line += need;
	return 1;
}

/* The bytes of one character starting `b[0]`, at most `left`. */
static size_t char_len(const uint8_t *b, size_t left)
{
	size_t n = b[0] >= 0xf0u ? 4u : b[0] >= 0xe0u ? 3u : b[0] >= 0xc0u ? 2u : 1u, i;

	if (n > left)
		n = left;
	for (i = 1; i < n; i++)
		if ((b[i] & 0xc0u) != 0x80u)
			return i;
	return n;
}

static int emit_text(struct folded *f, const uint8_t *b, size_t n)
{
	size_t i = 0;

	while (i < n) {
		size_t k = char_len(b + i, n - i);

		if (!emit(f, b + i, k))
			return 0;
		i += k;
	}
	return 1;
}

static int is_name(const char *s)
{
	size_t i;

	if (!s || !s[0])
		return 0;
	for (i = 0; s[i]; i++)
		if (!name_byte((uint8_t)s[i]))
			return 0;
	return 1;
}

/* `:` and the value, escaped where `text`, then CRLF. */
static int finish_value(struct folded *f, const uint8_t *value, size_t value_len, int text, size_t *len)
{
	size_t i;

	if (!emit(f, (const uint8_t *)":", 1u))
		return 0;
	for (i = 0; i < value_len;) {
		uint8_t c = value[i];
		uint8_t esc[2] = { '\\', 0 };

		if (text && (c == '\n' || c == '\\' || c == ';' || c == ',')) {
			esc[1] = c == '\n' ? (uint8_t)'n' : c;
			if (!emit(f, esc, 2u))
				return 0;
			i++;
		} else if (text && c == '\r') {
			i++;
		} else if (c == '\r' || c == '\n' || c == 0u) {
			return 0;
		} else {
			size_t k = char_len(value + i, value_len - i);

			if (!emit(f, value + i, k))
				return 0;
			i += k;
		}
	}
	if (f->n + 2u >= f->cap)
		return 0;
	memcpy(f->out + f->n, "\r\n", 3u);
	*len = f->n + 2u;
	return 1;
}

int fzn_content_line_write(char *out, size_t cap, size_t *len, const char *name,
                           const fzn_content_param_t *params, size_t n_params, const uint8_t *value,
                           size_t value_len, int text)
{
	struct folded f = { out, cap, 0, 0 };
	size_t i, j;

	if (!out || !cap || !len || !is_name(name) || (!params && n_params) || (!value && value_len))
		return 0;
	out[0] = '\0';
	if (!emit_text(&f, (const uint8_t *)name, strlen(name)))
		return 0;
	for (i = 0; i < n_params; i++) {
		const fzn_content_param_t *p = &params[i];

		if (!p->name || !p->name_len || (!p->values && p->values_len))
			return 0;
		for (j = 0; j < p->name_len; j++)
			if (!name_byte(p->name[j]))
				return 0;
		for (j = 0; j < p->values_len; j++)
			if (p->values[j] < 0x20u && p->values[j] != '\t')
				return 0;
		if (!emit(&f, (const uint8_t *)";", 1u) || !emit_text(&f, p->name, p->name_len)
		    || !emit(&f, (const uint8_t *)"=", 1u) || !emit_text(&f, p->values, p->values_len))
			return 0;
	}
	return finish_value(&f, value, value_len, text, len);
}

int fzn_content_param_quote(const uint8_t *v, size_t len, int list, uint8_t *out, size_t cap, size_t *n)
{
	size_t at = 0, end, i, k = 0;

	if (!n || (!v && len) || !out)
		return 0;
	while (at <= len) {
		int quote = 0;

		for (end = at; end < len && !(list && v[end] == ','); end++)
			;
		for (i = at; i < end; i++) {
			if (v[i] == '"')
				return 0;
			if (v[i] == ';' || v[i] == ':' || (!list && v[i] == ','))
				quote = 1;
		}
		if (k + (end - at) + (quote ? 2u : 0u) + (end < len ? 1u : 0u) > cap)
			return 0;
		if (quote)
			out[k++] = '"';
		memcpy(out + k, v + at, end - at);
		k += end - at;
		if (quote)
			out[k++] = '"';
		if (end >= len)
			break;
		out[k++] = ',';
		at = end + 1u;
	}
	*n = k;
	return 1;
}

int fzn_content_line_write_head(char *out, size_t cap, size_t *len, const uint8_t *head,
                                size_t head_len, const uint8_t *value, size_t value_len, int text)
{
	struct folded f = { out, cap, 0, 0 };
	uint8_t line[1025];
	fzn_content_line_t l;

	if (!out || !cap || !len || !head || !head_len || head_len > 1024u || (!value && value_len))
		return 0;
	out[0] = '\0';
	/* THE HEAD IS ONE: a line of it and an empty value parses whole. */
	memcpy(line, head, head_len);
	line[head_len] = ':';
	if (parse(line, head_len + 1u, &l, 1) != FZN_CONTENT_LINE_OK || l.value_len != 0u)
		return 0;
	if (!emit_text(&f, head, head_len))
		return 0;
	return finish_value(&f, value, value_len, text, len);
}
