/* A mail message read: pim/mail.h, sec 1635. */
#include "mail.h"

#include <string.h>

/* THE TEXT'S BOUND: what one part decodes to before its charset is made
 * UTF-8. A message past it is no note's text either. */
#define TEXT_MAX (1024u * 1024u)

static int lower(int c)
{
	return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
}

static int same_word(const char *a, size_t an, const char *b)
{
	size_t i;

	for (i = 0; i < an && b[i]; i++)
		if (lower((unsigned char)a[i]) != lower((unsigned char)b[i]))
			return 0;
	return i == an && !b[i];
}

static int is_wsp(int c)
{
	return c == ' ' || c == '\t';
}

static int hex_of(int c)
{
	return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

/* One line from `at`: its bytes up to (not including) its CR LF or LF,
 * and where the next starts. 0 at the end. */
static int next_line(const uint8_t *s, size_t len, size_t *at, size_t *from, size_t *n)
{
	size_t i = *at;

	if (i >= len)
		return 0;
	*from = i;
	while (i < len && s[i] != '\n')
		i++;
	*n = i - *from;
	if (*n && s[*from + *n - 1u] == '\r')
		(*n)--;
	*at = i < len ? i + 1u : len;
	return 1;
}

size_t fzn_mail_body_at(const uint8_t *msg, size_t len)
{
	size_t at = 0, from, n;

	if (!msg)
		return 0;
	while (next_line(msg, len, &at, &from, &n))
		if (!n)
			return at;
	return len;
}

/* What `fzn_mail_header` reads; with `cut`, as much of a longer value as
 * there is room for, where it is otherwise none. */
static int header_of(const uint8_t *head, size_t len, const char *name, size_t index, int cut, char *out, size_t cap,
                     size_t *out_len)
{
	size_t at = 0, from, n, k = 0;
	int in = 0;

	if (!head || !name || !out || !out_len)
		return 0;
	while (next_line(head, len, &at, &from, &n) && n) {
		const char *l = (const char *)head + from;
		size_t colon;

		if (is_wsp(l[0])) {
			/* A FOLDED LINE: the line break goes, the white space
			 * that folded it stays (RFC 5322 section 2.2.3). */
			if (in) {
				if (n > cap - k) {
					if (!cut)
						return 0;
					n = cap - k;
				}
				memcpy(out + k, l, n);
				k += n;
			}
			continue;
		}
		if (in)
			break;
		for (colon = 0; colon < n && l[colon] != ':'; colon++)
			;
		if (colon == n)
			continue;
		/* obs-ftext lets white space stand before the colon. */
		{
			size_t name_end = colon;

			while (name_end && is_wsp(l[name_end - 1u]))
				name_end--;
			if (!same_word(l, name_end, name))
				continue;
		}
		if (index--)
			continue;
		in = 1;
		for (colon++; colon < n && is_wsp(l[colon]); colon++)
			;
		k = n - colon;
		if (k > cap) {
			if (!cut)
				return 0;
			k = cap;
		}
		memcpy(out, l + colon, k);
	}
	if (!in)
		return 0;
	while (k && is_wsp(out[k - 1u]))
		k--;
	*out_len = k;
	return 1;
}

int fzn_mail_header(const uint8_t *head, size_t len, const char *name, size_t index, char *out, size_t cap,
                    size_t *out_len)
{
	return header_of(head, len, name, index, 0, out, cap, out_len);
}

/* WHAT A PART IS, sec 2224: its Content-Type or Content-Disposition, as far as
 * there is room. What it is stands first and its parameters after, so one
 * with a long name is still an attachment, or a photo; read as no header at
 * all, a file was the mail's text. */
static int header_begins(const uint8_t *head, size_t len, const char *name, char *out, size_t cap, size_t *out_len)
{
	return header_of(head, len, name, 0, 1, out, cap, out_len);
}

/* ---- charsets ------------------------------------------------------------ */

typedef enum { CS_UTF8, CS_LATIN1, CS_1252, CS_UNKNOWN } charset_t;

static charset_t charset_of(const char *name, size_t n)
{
	size_t star;

	/* RFC 2231's language suffix, `utf-8*sv`, is no part of the name. */
	for (star = 0; star < n && name[star] != '*'; star++)
		;
	n = star;
	if (same_word(name, n, "utf-8") || same_word(name, n, "utf8") || same_word(name, n, "us-ascii")
	    || same_word(name, n, "ascii"))
		return CS_UTF8;
	if (same_word(name, n, "iso-8859-1") || same_word(name, n, "latin1") || same_word(name, n, "iso8859-1")
	    || same_word(name, n, "l1"))
		return CS_LATIN1;
	if (same_word(name, n, "windows-1252") || same_word(name, n, "cp1252"))
		return CS_1252;
	return CS_UNKNOWN;
}

/* Windows-1252's 0x80-0x9F, the rest being Latin-1's; 0 where it has none. */
static const uint16_t cp1252_high[32] = {
	0x20ac, 0,      0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021, 0x02c6, 0x2030, 0x0160,
	0x2039, 0x0152, 0,      0x017d, 0,      0,      0x2018, 0x2019, 0x201c, 0x201d, 0x2022,
	0x2013, 0x2014, 0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0,      0x017e, 0x0178
};

static int put_code(char *out, size_t cap, size_t *k, unsigned c)
{
	if (c < 0x80u) {
		if (*k + 1u > cap)
			return 0;
		out[(*k)++] = (char)c;
	} else if (c < 0x800u) {
		if (*k + 2u > cap)
			return 0;
		out[(*k)++] = (char)(0xc0u | (c >> 6));
		out[(*k)++] = (char)(0x80u | (c & 0x3fu));
	} else {
		if (*k + 3u > cap)
			return 0;
		out[(*k)++] = (char)(0xe0u | (c >> 12));
		out[(*k)++] = (char)(0x80u | ((c >> 6) & 0x3fu));
		out[(*k)++] = (char)(0x80u | (c & 0x3fu));
	}
	return 1;
}

/* `n` bytes in `cs` appended to `out` as UTF-8. */
static int to_utf8(charset_t cs, const uint8_t *in, size_t n, char *out, size_t cap, size_t *k)
{
	size_t i;

	if (cs == CS_UTF8) {
		if (*k + n > cap)
			return 0;
		memcpy(out + *k, in, n);
		*k += n;
		return 1;
	}
	for (i = 0; i < n; i++) {
		unsigned c = in[i];

		if (cs == CS_1252 && c >= 0x80u && c < 0xa0u)
			c = cp1252_high[c - 0x80u] ? cp1252_high[c - 0x80u] : 0xfffdu;
		if (!put_code(out, cap, k, c))
			return 0;
	}
	return 1;
}

/* ---- transfer encodings -------------------------------------------------- */

static int b64_of(int c)
{
	return c >= 'A' && c <= 'Z' ? c - 'A'
	       : c >= 'a' && c <= 'z' ? c - 'a' + 26
	       : c >= '0' && c <= '9' ? c - '0' + 52
	       : c == '+'              ? 62
	       : c == '/'              ? 63
	                               : -1;
}

/* Base64 into `out`, anything outside the alphabet passed over, ending at
 * `=`: the bytes written, or (size_t)-1 for no room; `out` NULL counts. */
static size_t base64_decode(const uint8_t *in, size_t n, uint8_t *out, size_t cap)
{
	uint32_t acc = 0;
	size_t i, k = 0;
	int bits = 0;

	for (i = 0; i < n && in[i] != '='; i++) {
		int v = b64_of(in[i]);

		if (v < 0)
			continue;
		acc = (acc << 6) | (uint32_t)v;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			/* NO OUTPUT: only counted. */
			if (out && k == cap)
				return (size_t)-1;
			if (out)
				out[k] = (uint8_t)(acc >> bits);
			k++;
		}
	}
	return k;
}

/* Quoted-printable into `out`: `=XX` a byte, `=` at a line's end a soft
 * break; with `header`, RFC 2047's Q, `_` a space. `out` NULL counts. */
static size_t qp_decode(const uint8_t *in, size_t n, uint8_t *out, size_t cap, int header)
{
	size_t i, k = 0;

	for (i = 0; i < n; i++) {
		uint8_t c = in[i];

		if (c == '=') {
			int hi = i + 2u < n ? hex_of(in[i + 1u]) : -1, lo = i + 2u < n ? hex_of(in[i + 2u]) : -1;

			if (i + 1u < n && (in[i + 1u] == '\n' || (in[i + 1u] == '\r' && i + 2u < n && in[i + 2u] == '\n'))) {
				i += in[i + 1u] == '\r' ? 2u : 1u;
				continue;
			}
			if (hi >= 0 && lo >= 0) {
				c = (uint8_t)((hi << 4) | lo);
				i += 2u;
			}
		} else if (header && c == '_') {
			c = ' ';
		}
		if (out && k == cap)
			return (size_t)-1;
		if (out)
			out[k] = c;
		k++;
	}
	return k;
}

/* ---- RFC 2047 ------------------------------------------------------------ */

/* An encoded word at `s` (`n` left): its length, and its text decoded and
 * made UTF-8 appended to `out`; 0 where none is there, or one in a
 * charset not read here. */
static size_t encoded_word(const char *s, size_t n, char *out, size_t cap, size_t *k)
{
	static uint8_t bytes[1024];
	size_t q1, q2, end, got;
	charset_t cs;
	int b;

	if (n < 8u || s[0] != '=' || s[1] != '?')
		return 0;
	for (q1 = 2u; q1 < n && s[q1] != '?'; q1++)
		;
	if (q1 + 3u >= n || s[q1 + 2u] != '?')
		return 0;
	b = lower((unsigned char)s[q1 + 1u]) == 'b';
	if (!b && lower((unsigned char)s[q1 + 1u]) != 'q')
		return 0;
	for (q2 = q1 + 3u; q2 + 1u < n && !(s[q2] == '?' && s[q2 + 1u] == '='); q2++)
		if (s[q2] == ' ' || s[q2] == '\t')
			return 0;
	if (q2 + 1u >= n)
		return 0;
	end = q2 + 2u;
	cs = charset_of(s + 2u, q1 - 2u);
	if (cs == CS_UNKNOWN)
		return 0;
	got = b ? base64_decode((const uint8_t *)s + q1 + 3u, q2 - (q1 + 3u), bytes, sizeof(bytes))
	        : qp_decode((const uint8_t *)s + q1 + 3u, q2 - (q1 + 3u), bytes, sizeof(bytes), 1);
	if (got == (size_t)-1 || !to_utf8(cs, bytes, got, out, cap, k))
		return 0;
	return end;
}

int fzn_mail_words(const char *in, size_t len, char *out, size_t cap, size_t *out_len)
{
	size_t i = 0, k = 0, space_at = 0, space_n = 0;
	int after_word = 0;

	if (!in || !out || !out_len)
		return 0;
	while (i < len) {
		size_t mark = k, used;

		if (is_wsp(in[i])) {
			/* WHITE SPACE held, so that between two encoded words
			 * it can be dropped (RFC 2047 section 6.2). */
			if (!space_n)
				space_at = i;
			space_n++;
			i++;
			continue;
		}
		if (in[i] == '=' && i + 1u < len && in[i + 1u] == '?') {
			if (space_n && !after_word) {
				if (k + space_n > cap)
					return 0;
				memcpy(out + k, in + space_at, space_n);
				k += space_n;
				mark = k;
			}
			used = encoded_word(in + i, len - i, out, cap, &k);
			if (used) {
				i += used;
				space_n = 0;
				after_word = 1;
				continue;
			}
			k = mark;
			if (space_n && after_word) {
				if (k + space_n > cap)
					return 0;
				memcpy(out + k, in + space_at, space_n);
				k += space_n;
			}
		} else if (space_n) {
			if (k + space_n > cap)
				return 0;
			memcpy(out + k, in + space_at, space_n);
			k += space_n;
		}
		space_n = 0;
		after_word = 0;
		if (k == cap)
			return 0;
		out[k++] = in[i++];
	}
	if (space_n) {
		if (k + space_n > cap)
			return 0;
		memcpy(out + k, in + space_at, space_n);
		k += space_n;
	}
	*out_len = k;
	return 1;
}

/* ---- the Message-ID and the date ----------------------------------------- */

int fzn_mail_message_id(const uint8_t *msg, size_t len, char *out, size_t cap, size_t *out_len)
{
	char v[1024];
	size_t n = 0, a, b;

	if (!msg || !out || !out_len
	    || !fzn_mail_header(msg, fzn_mail_body_at(msg, len), "message-id", 0, v, sizeof(v), &n))
		return 0;
	for (a = 0; a < n && v[a] != '<'; a++)
		;
	for (b = a; b < n && v[b] != '>'; b++)
		;
	if (a < n && b < n) {
		a++;
	} else {
		/* NO BRACKETS, as some senders write it: the value trimmed. */
		for (a = 0; a < n && is_wsp(v[a]); a++)
			;
		b = n;
	}
	if (a >= b || b - a > cap)
		return 0;
	memcpy(out, v + a, b - a);
	*out_len = b - a;
	return 1;
}

/* AN ID's HASH, FNV-1a over its bytes, 0 never: 0 says "none". */
static uint64_t id_hash(const char *id, size_t n)
{
	uint64_t h = 0xcbf29ce484222325ull;
	size_t i;

	for (i = 0; i < n; i++) {
		h ^= (uint8_t)id[i];
		h *= 0x100000001b3ull;
	}
	return h ? h : 1u;
}

/* Each `<id>` of a header's value, in order, onto `refs`: the oldest let go
 * once `cap` are held, so the last `cap` stay. */
static void ids_of(const char *v, size_t n, uint64_t *refs, size_t cap, size_t *count, size_t *seen)
{
	size_t a = 0, b;

	while (a < n) {
		for (; a < n && v[a] != '<'; a++)
			;
		for (b = a; b < n && v[b] != '>'; b++)
			;
		if (b >= n)
			return;
		if (b > a + 1u) {
			const uint64_t h = id_hash(v + a + 1u, b - a - 1u);

			if (*count < cap) {
				refs[(*count)++] = h;
			} else if (cap) {
				memmove(refs, refs + 1, (cap - 1u) * sizeof(*refs));
				refs[cap - 1u] = h;
			}
			(*seen)++;
		}
		a = b + 1u;
	}
}

void fzn_mail_thread_ids(const uint8_t *msg, size_t len, uint64_t *self, uint64_t *refs, size_t cap, size_t *n)
{
	static char v[8192];
	char id[1024];
	size_t head, got = 0, seen = 0, id_len = 0, k = 0, reply = 0, reply_seen = 0;
	uint64_t answers[1];

	if (self)
		*self = 0;
	if (n)
		*n = 0;
	if (!msg || !self || !refs || !n)
		return;
	if (fzn_mail_message_id(msg, len, id, sizeof(id), &id_len))
		*self = id_hash(id, id_len);
	head = fzn_mail_body_at(msg, len);
	if (fzn_mail_header(msg, head, "references", 0, v, sizeof(v), &k))
		ids_of(v, k, refs, cap, &got, &seen);
	/* IN-REPLY-TO's id, after References where they do not already end
	 * with it: some senders write only one of the two. */
	if (fzn_mail_header(msg, head, "in-reply-to", 0, v, sizeof(v), &k)) {
		ids_of(v, k, answers, 1u, &reply, &reply_seen);
		if (reply && (!got || refs[got - 1u] != answers[0]))
			ids_of(v, k, refs, cap, &got, &seen);
	}
	*n = got;
}

/* Days from 1970-01-01 to a civil date (Howard Hinnant's algorithm). */
static int64_t days_of(int64_t y, unsigned m, unsigned d)
{
	int64_t era;
	unsigned yoe, doy, doe;

	y -= m <= 2u;
	era = (y >= 0 ? y : y - 399) / 400;
	yoe = (unsigned)(y - era * 400);
	doy = (153u * (m > 2u ? m - 3u : m + 9u) + 2u) / 5u + d - 1u;
	doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
	return era * 146097 + (int64_t)doe - 719468;
}

static int number(const char *s, size_t n, size_t *at, int64_t *v, size_t most)
{
	size_t start = *at;

	*v = 0;
	while (*at < n && s[*at] >= '0' && s[*at] <= '9' && *at - start < most)
		*v = (*v * 10) + (s[(*at)++] - '0');
	return *at > start;
}

static void skip_space(const char *s, size_t n, size_t *at)
{
	while (*at < n && (is_wsp(s[*at]) || s[*at] == '\r' || s[*at] == '\n'))
		(*at)++;
	/* A COMMENT, `(...)`, as obs-zone writers add: passed over. */
	if (*at < n && s[*at] == '(') {
		while (*at < n && s[*at] != ')')
			(*at)++;
		if (*at < n)
			(*at)++;
		skip_space(s, n, at);
	}
}

int fzn_mail_date(const uint8_t *msg, size_t len, int64_t *utc)
{
	static const char months[] = "janfebmaraprmayjunjulaugsepoctnovdec";
	char v[256];
	size_t n = 0, at = 0, m;
	int64_t day, year, hour, minute, second = 0, zone = 0;
	unsigned month = 0;

	if (!msg || !utc || !fzn_mail_header(msg, fzn_mail_body_at(msg, len), "date", 0, v, sizeof(v), &n))
		return 0;
	skip_space(v, n, &at);
	/* THE DAY's NAME, optional: three letters and a comma. */
	if (at + 4u <= n && !(v[at] >= '0' && v[at] <= '9')) {
		while (at < n && v[at] != ',')
			at++;
		if (at == n)
			return 0;
		at++;
		skip_space(v, n, &at);
	}
	if (!number(v, n, &at, &day, 2u) || day < 1 || day > 31)
		return 0;
	skip_space(v, n, &at);
	for (m = 0; m < 12u && at + 3u <= n; m++)
		if (lower((unsigned char)v[at]) == months[m * 3u] && lower((unsigned char)v[at + 1u]) == months[m * 3u + 1u]
		    && lower((unsigned char)v[at + 2u]) == months[m * 3u + 2u]) {
			month = (unsigned)m + 1u;
			break;
		}
	if (!month)
		return 0;
	at += 3u;
	skip_space(v, n, &at);
	{
		size_t from = at;

		if (!number(v, n, &at, &year, 4u))
			return 0;
		/* obs-year: two digits read as RFC 5322 section 4.3 says. */
		if (at - from == 2u)
			year += year < 50 ? 2000 : 1900;
		else if (at - from == 3u)
			year += 1900;
	}
	skip_space(v, n, &at);
	if (!number(v, n, &at, &hour, 2u) || at >= n || v[at++] != ':' || !number(v, n, &at, &minute, 2u))
		return 0;
	if (at < n && v[at] == ':') {
		at++;
		if (!number(v, n, &at, &second, 2u))
			return 0;
	}
	if (hour > 23 || minute > 59 || second > 60)
		return 0;
	skip_space(v, n, &at);
	if (at < n && (v[at] == '+' || v[at] == '-')) {
		int64_t hhmm;
		size_t from = at + 1u;
		int negative = v[at] == '-';

		at++;
		if (!number(v, n, &at, &hhmm, 4u) || at - from != 4u)
			return 0;
		zone = ((hhmm / 100) * 3600 + (hhmm % 100) * 60) * (negative ? -1 : 1);
	} else if (at < n) {
		/* obs-zone: the American names; any other, military letters
		 * included, read as -0000, as the RFC says. */
		static const struct {
			const char *name;
			int hours;
		} zones[] = { { "est", -5 }, { "edt", -4 }, { "cst", -6 }, { "cdt", -5 },
		              { "mst", -7 }, { "mdt", -6 }, { "pst", -8 }, { "pdt", -7 } };
		size_t z, w;

		for (w = at; w < n && !is_wsp(v[w]) && v[w] != '('; w++)
			;
		for (z = 0; z < sizeof(zones) / sizeof(zones[0]); z++)
			if (same_word(v + at, w - at, zones[z].name))
				zone = zones[z].hours * 3600;
	}
	*utc = days_of(year, month, (unsigned)day) * 86400 + hour * 3600 + minute * 60 + second - zone;
	return 1;
}

/* ---- the MIME tree ------------------------------------------------------- */

/* A PARAMETER of a Content-Type or Content-Disposition value, quoted or
 * not, its name in any case: 1 with its value (quotes and backslashes
 * taken out) in `out`. */
static int param_of(const char *v, size_t n, const char *name, char *out, size_t cap, size_t *out_len)
{
	size_t at = 0;

	while (at < n) {
		size_t name_at, name_n, k = 0;

		while (at < n && v[at] != ';')
			at++;
		if (at == n)
			return 0;
		at++;
		while (at < n && (is_wsp(v[at]) || v[at] == '\r' || v[at] == '\n'))
			at++;
		name_at = at;
		while (at < n && v[at] != '=' && v[at] != ';' && !is_wsp(v[at]))
			at++;
		name_n = at - name_at;
		while (at < n && is_wsp(v[at]))
			at++;
		if (at == n || v[at] != '=')
			continue;
		at++;
		while (at < n && is_wsp(v[at]))
			at++;
		if (at < n && v[at] == '"') {
			for (at++; at < n && v[at] != '"'; at++) {
				if (v[at] == '\\' && at + 1u < n)
					at++;
				if (k < cap)
					out[k++] = v[at];
			}
			if (at < n)
				at++;
		} else {
			while (at < n && v[at] != ';' && !is_wsp(v[at])) {
				if (k < cap)
					out[k++] = v[at];
				at++;
			}
		}
		if (same_word(v + name_at, name_n, name)) {
			*out_len = k;
			return k < cap;
		}
	}
	return 0;
}

/* The value's first word, `type/subtype` or `attachment`, lowered. */
static size_t first_word(const char *v, size_t n, char *out, size_t cap)
{
	size_t i, k = 0;

	for (i = 0; i < n && is_wsp(v[i]); i++)
		;
	for (; i < n && v[i] != ';' && !is_wsp(v[i]) && k + 1u < cap; i++)
		out[k++] = (char)lower((unsigned char)v[i]);
	out[k] = '\0';
	return k;
}

/* Whether the line at `l` (`n`) is `--BOUNDARY`, and `*last` where it is
 * `--BOUNDARY--`. */
static int is_delimiter(const uint8_t *l, size_t n, const char *b, size_t bn, int *last)
{
	while (n && is_wsp(l[n - 1u]))
		n--;
	if (n < bn + 2u || l[0] != '-' || l[1] != '-' || memcmp(l + 2, b, bn) != 0)
		return 0;
	if (n == bn + 2u) {
		*last = 0;
		return 1;
	}
	if (n == bn + 4u && l[bn + 2u] == '-' && l[bn + 3u] == '-') {
		*last = 1;
		return 1;
	}
	return 0;
}

/* THE PARTS OF A MULTIPART BODY, one a call: 1 with where it begins and ends. A part
 * ends before the line break that precedes its delimiter (RFC 2046 section 5.1.1), and
 * the last at the end of what there is where the closing delimiter never came (sec
 * 2184): a mail cut in transit shows what arrived of it, as mail programs do. */
struct parts_walk {
	const uint8_t *body;
	size_t len;
	const char *boundary;
	size_t boundary_len, at, part_at;
	int in, over;
};

static int next_part(struct parts_walk *p, size_t *begins, size_t *ends)
{
	size_t from, ln;
	int last = 0;

	while (!p->over && next_line(p->body, p->len, &p->at, &from, &ln)) {
		const int was_in = p->in;

		if (!is_delimiter(p->body + from, ln, p->boundary, p->boundary_len, &last))
			continue;
		*begins = p->part_at;
		*ends = from;
		p->over = last;
		p->in = 1;
		p->part_at = p->at;
		if (!was_in)
			continue;
		if (*ends > *begins && p->body[*ends - 1u] == '\n')
			(*ends)--;
		if (*ends > *begins && p->body[*ends - 1u] == '\r')
			(*ends)--;
		return 1;
	}
	if (p->over || !p->in || p->part_at >= p->len)
		return 0;
	p->over = 1;
	*begins = p->part_at;
	*ends = p->len;
	return 1;
}

/* 1 with the text, 0 for an entity holding none, -1 for text that does
 * not fit -- which ends the walk, rather than a later part being answered
 * as though it were the first. */
static int entity_text(const uint8_t *e, size_t len, unsigned depth, char *out, size_t cap, size_t *out_len)
{
	static uint8_t decoded[TEXT_MAX];
	char type[256], v[1024], word[64], boundary[256], charset[64];
	size_t head = fzn_mail_body_at(e, len), n = 0, bn = 0, cn = 0, got;
	const uint8_t *body = e + head;
	size_t body_len = len - head;
	charset_t cs = CS_UTF8;

	if (depth > FZN_MAIL_DEPTH_MAX)
		return 0;
	/* WITH NO Content-Type, text/plain in US-ASCII (RFC 2045 section 5.2). */
	if (!header_begins(e, head, "content-type", v, sizeof(v), &n))
		n = 0;
	(void)first_word(v, n, type, sizeof(type));
	if (!n)
		strcpy(type, "text/plain");
	/* AN ATTACHMENT is a file, not the text, whatever its type. */
	{
		char d[256];
		size_t dn = 0;

		if (header_begins(e, head, "content-disposition", d, sizeof(d), &dn)
		    && first_word(d, dn, word, sizeof(word)) && !strcmp(word, "attachment"))
			return 0;
	}
	if (!strncmp(type, "multipart/", 10u)) {
		struct parts_walk p = { body, body_len, boundary, 0, 0, 0, 0, 0 };
		size_t begins, ends;

		if (!param_of(v, n, "boundary", boundary, sizeof(boundary), &bn) || !bn)
			return 0;
		p.boundary_len = bn;
		while (next_part(&p, &begins, &ends)) {
			const int got_text = entity_text(body + begins, ends - begins, depth + 1u, out, cap, out_len);

			if (got_text)
				return got_text;
		}
		return 0;
	}
	if (strcmp(type, "text/plain") != 0)
		return 0;
	if (param_of(v, n, "charset", charset, sizeof(charset), &cn)) {
		cs = charset_of(charset, cn);
		if (cs == CS_UNKNOWN)
			return 0;
	}
	if (fzn_mail_header(e, head, "content-transfer-encoding", 0, v, sizeof(v), &n)) {
		(void)first_word(v, n, word, sizeof(word));
		got = !strcmp(word, "base64")             ? base64_decode(body, body_len, decoded, sizeof(decoded))
		      : !strcmp(word, "quoted-printable") ? qp_decode(body, body_len, decoded, sizeof(decoded), 0)
		      : body_len <= sizeof(decoded)       ? (memcpy(decoded, body, body_len), body_len)
		                                          : (size_t)-1;
	} else {
		got = body_len <= sizeof(decoded) ? (memcpy(decoded, body, body_len), body_len) : (size_t)-1;
	}
	if (got == (size_t)-1)
		return -1;
	*out_len = 0;
	return to_utf8(cs, decoded, got, out, cap, out_len) ? 1 : -1;
}

int fzn_mail_text(const uint8_t *msg, size_t len, char *out, size_t cap, size_t *out_len)
{
	if (!msg || !out || !out_len)
		return 0;
	return entity_text(msg, len, 0, out, cap, out_len) == 1;
}

/* ---- attachments set aside, sec 1640 ------------------------------------- */

#define PART_HEADER "X-Fuzznet-Part: "

/* The output so far, and a span of the message appended to it. */
struct writer {
	uint8_t *out;
	size_t cap, k;
	int full;
};

static void put(struct writer *w, const void *b, size_t n)
{
	/* NO OUTPUT AT ALL: a walk that only counts. */
	if (!w->out)
		return;
	if (w->full || n > w->cap - w->k) {
		w->full = 1;
		return;
	}
	memcpy(w->out + w->k, b, n);
	w->k += n;
}

/* Whether the headers end in an empty line -- `fzn_mail_body_at` gives
 * the length both for a message with none and for one whose empty line is
 * its last. */
static int has_blank_line(const uint8_t *e, size_t head)
{
	if (head == 1u)
		return e[0] == '\n';
	if (head == 2u && e[0] == '\r')
		return e[1] == '\n';
	return head >= 2u && e[head - 1u] == '\n'
	       && (e[head - 2u] == '\n' || (head >= 3u && e[head - 2u] == '\r' && e[head - 3u] == '\n'));
}

/* Where an entity's empty line begins -- the place a header is added --
 * and whether its lines end CR LF. */
static size_t blank_line_at(const uint8_t *e, size_t head, int *crlf)
{
	*crlf = head >= 2u && e[head - 2u] == '\r';
	return head - (*crlf ? 2u : 1u);
}

/* The split's walk over one entity at `e` (`len`): copied to `w`, a leaf
 * set aside unless it is the text or the message's only part. */
static int split_entity(const uint8_t *e, size_t len, unsigned depth, int root, fzn_mail_keep_fn keep, void *ctx,
                        struct writer *w, size_t *parts)
{
	char v[1024], type[256], boundary[256], word[64];
	size_t head = fzn_mail_body_at(e, len), n = 0, bn = 0;
	const uint8_t *body = e + head;
	const size_t body_len = len - head;
	int attachment = 0;

	if (depth > FZN_MAIL_DEPTH_MAX)
		return 0;
	if (!header_begins(e, head, "content-type", v, sizeof(v), &n))
		n = 0;
	(void)first_word(v, n, type, sizeof(type));
	if (!n)
		strcpy(type, "text/plain");
	{
		char d[256];
		size_t dn = 0;

		attachment = header_begins(e, head, "content-disposition", d, sizeof(d), &dn)
		             && first_word(d, dn, word, sizeof(word)) && !strcmp(word, "attachment");
	}
	if (!strncmp(type, "multipart/", 10u) && param_of(v, n, "boundary", boundary, sizeof(boundary), &bn) && bn) {
		struct parts_walk p = { body, body_len, boundary, bn, 0, 0, 0, 0 };
		size_t begins, ends, copied = 0;

		/* THE HEADERS AND EVERY DELIMITER copied, the preamble and what follows
		 * the last too; each part between two walked in its turn. */
		put(w, e, head);
		while (next_part(&p, &begins, &ends)) {
			put(w, body + copied, begins - copied);
			if (!split_entity(body + begins, ends - begins, depth + 1u, 0, keep, ctx, w, parts))
				return 0;
			copied = ends;
		}
		put(w, body + copied, body_len - copied);
		return !w->full;
	}
	/* A LEAF: kept in place where it is the text, or the message's only
	 * part; otherwise its headers, the name it is kept by, no body. */
	if (root || (!strcmp(type, "text/plain") && !attachment) || !has_blank_line(e, head)) {
		put(w, e, len);
		return !w->full;
	}
	{
		char name[512];
		size_t name_len = 0;
		int crlf;
		const size_t blank = blank_line_at(e, head, &crlf);

		if (!keep || !keep(ctx, body, body_len, name, sizeof(name), &name_len) || !name_len
		    || memchr(name, '\n', name_len) || memchr(name, '\r', name_len))
			return 0;
		put(w, e, blank);
		put(w, PART_HEADER, sizeof(PART_HEADER) - 1u);
		put(w, name, name_len);
		put(w, crlf ? "\r\n" : "\n", crlf ? 2u : 1u);
		put(w, e + blank, head - blank);
		(*parts)++;
	}
	return !w->full;
}

int fzn_mail_split(const uint8_t *msg, size_t len, fzn_mail_keep_fn keep, void *ctx, uint8_t *out, size_t cap,
                   size_t *out_len, size_t *parts)
{
	struct writer w = { out, cap, 0, 0 };

	if (!msg || !out || !out_len || !parts)
		return 0;
	*parts = 0;
	/* A MESSAGE ALREADY NAMING A PART was not split here: its own header
	 * would be read as ours on the way back. */
	if (fzn_mail_parts_named(msg, len))
		return 0;
	if (!split_entity(msg, len, 0, 1, keep, ctx, &w, parts) || w.full)
		return 0;
	*out_len = w.k;
	return 1;
}

/* WHERE AN ENTITY's `X-Fuzznet-Part:` LINE IS, in its headers: 1 with the
 * line's start, its name and the line's end; 0 for none. Folded headers are
 * not ours: the split writes the line whole. */
static int part_line(const uint8_t *e, size_t head, size_t *line_at, const char **name, size_t *name_len,
                     size_t *line_end)
{
	size_t at = 0, from, n;

	while (next_line(e, head, &at, &from, &n) && n)
		if (n > sizeof(PART_HEADER) - 1u && !memcmp(e + from, PART_HEADER, sizeof(PART_HEADER) - 1u)) {
			*line_at = from;
			*name = (const char *)e + from + sizeof(PART_HEADER) - 1u;
			*name_len = n - (sizeof(PART_HEADER) - 1u);
			*line_end = at;
			return 1;
		}
	return 0;
}

/* The join's walk, the split's mirror: a leaf naming a part has the line
 * taken out and its body fetched; `fetch` NULL only counts them. */
struct each {
	fzn_mail_part_name_fn fn;
	void *ctx;
};

static int join_entity(const uint8_t *e, size_t len, unsigned depth, fzn_mail_fetch_fn fetch, void *ctx,
                       struct writer *w, size_t *named, const struct each *each)
{
	char v[1024], type[256], boundary[256];
	size_t head = fzn_mail_body_at(e, len), n = 0, bn = 0, line_at, line_end, name_len;
	const uint8_t *body = e + head;
	const size_t body_len = len - head;
	const char *name;

	if (depth > FZN_MAIL_DEPTH_MAX)
		return 0;
	if (!header_begins(e, head, "content-type", v, sizeof(v), &n))
		n = 0;
	(void)first_word(v, n, type, sizeof(type));
	if (!strncmp(type, "multipart/", 10u) && param_of(v, n, "boundary", boundary, sizeof(boundary), &bn) && bn) {
		struct parts_walk p = { body, body_len, boundary, bn, 0, 0, 0, 0 };
		size_t begins, ends, copied = 0;

		put(w, e, head);
		while (next_part(&p, &begins, &ends)) {
			put(w, body + copied, begins - copied);
			if (!join_entity(body + begins, ends - begins, depth + 1u, fetch, ctx, w, named, each))
				return 0;
			copied = ends;
		}
		put(w, body + copied, body_len - copied);
		return !w->full;
	}
	if (!part_line(e, head, &line_at, &name, &name_len, &line_end)) {
		put(w, e, len);
		return !w->full;
	}
	(*named)++;
	if (each && each->fn)
		each->fn(each->ctx, name, name_len);
	put(w, e, line_at);
	put(w, e + line_end, head - line_end);
	if (fetch) {
		size_t got = 0;

		if (w->full || !fetch(ctx, name, name_len, w->out + w->k, w->cap - w->k, &got) || got > w->cap - w->k)
			return 0;
		w->k += got;
	}
	return !w->full;
}

int fzn_mail_join(const uint8_t *msg, size_t len, fzn_mail_fetch_fn fetch, void *ctx, uint8_t *out, size_t cap,
                  size_t *out_len)
{
	struct writer w = { out, cap, 0, 0 };
	size_t named = 0;

	if (!msg || !out || !out_len || !fetch || !join_entity(msg, len, 0, fetch, ctx, &w, &named, NULL) || w.full)
		return 0;
	*out_len = w.k;
	return 1;
}

size_t fzn_mail_parts_each(const uint8_t *msg, size_t len, fzn_mail_part_name_fn fn, void *ctx)
{
	struct writer w = { NULL, 0, 0, 0 };
	const struct each each = { fn, ctx };
	size_t named = 0;

	/* WALKED, NOT COPIED: the writer has no output. */
	if (!msg)
		return 0;
	(void)join_entity(msg, len, 0, NULL, NULL, &w, &named, &each);
	return named;
}

size_t fzn_mail_parts_named(const uint8_t *msg, size_t len)
{
	return fzn_mail_parts_each(msg, len, NULL, NULL);
}

/* ---- attachments, sec 1643 ----------------------------------------------- */

size_t fzn_mail_decode(const uint8_t *body, size_t len, const char *encoding, uint8_t *out, size_t cap)
{
	const size_t en = encoding ? strlen(encoding) : 0u;

	if (!body && len)
		return (size_t)-1;
	if (!en || same_word(encoding, en, "7bit") || same_word(encoding, en, "8bit")
	    || same_word(encoding, en, "binary")) {
		if (!out)
			return len;
		if (len > cap)
			return (size_t)-1;
		if (len)
			memcpy(out, body, len);
		return len;
	}
	if (same_word(encoding, en, "base64"))
		return base64_decode(body, len, out, cap);
	if (same_word(encoding, en, "quoted-printable"))
		return qp_decode(body, len, out, cap, 0);
	return (size_t)-1;
}

/* RFC 2231's `%XX` appended to `raw`: 0 for no room. */
static int percent_append(const char *s, size_t n, uint8_t *raw, size_t cap, size_t *k)
{
	size_t i;

	for (i = 0; i < n; i++) {
		int c = (unsigned char)s[i];

		if (c == '%' && i + 2u < n && hex_of(s[i + 1u]) >= 0 && hex_of(s[i + 2u]) >= 0) {
			c = (hex_of(s[i + 1u]) << 4) | hex_of(s[i + 2u]);
			i += 2u;
		}
		if (*k == cap)
			return 0;
		raw[(*k)++] = (uint8_t)c;
	}
	return 1;
}

/* RFC 2231's FIRST SEGMENT, `charset'language'value`, its value appended
 * to `raw`; one with no quotes is read as the value alone. */
static int extended_first(const char *seg, size_t sn, uint8_t *raw, size_t cap, size_t *rn, charset_t *cs)
{
	const char *q1 = memchr(seg, '\'', sn);
	const char *q2 = q1 ? memchr(q1 + 1, '\'', sn - (size_t)(q1 + 1 - seg)) : NULL;
	size_t from = 0;

	if (q1 && q2) {
		*cs = charset_of(seg, (size_t)(q1 - seg));
		if (*cs == CS_UNKNOWN)
			*cs = CS_UTF8;
		from = (size_t)(q2 + 1 - seg);
	}
	return percent_append(seg + from, sn - from, raw, cap, rn);
}

/* `base*`, `base*N` or `base*N*` into `out`: an RFC 2231 parameter's name.
 * `index` (size_t)-1 for none; `base` is this file's own short word. */
static void param_name(char *out, size_t cap, const char *base, size_t index, int star)
{
	char digits[24];
	size_t k = strlen(base), d = 0;

	memcpy(out, base, k);
	out[k++] = '*';
	if (index != (size_t)-1) {
		do
			digits[d++] = (char)('0' + (index % 10u));
		while ((index /= 10u) && d < sizeof(digits));
		while (d && k + 2u < cap)
			out[k++] = digits[--d];
		if (star)
			out[k++] = '*';
	}
	out[k] = '\0';
}

/* A FILE NAME in the parameter `base` of a header's value: RFC 2231's
 * `base*=utf-8''...` or its continuations `base*0*=`, `base*1=` ..., or a
 * plain `base=`, whose RFC 2047 words mailers write against the RFC and
 * readers decode anyway. 1 with the name as UTF-8; a charset not read
 * here leaves the bytes as they came. */
static int name_param(const char *v, size_t n, const char *base, char *out, size_t cap, size_t *out_len)
{
	char pname[64], seg[1024];
	uint8_t raw[1024];
	size_t rn = 0, sn = 0, segments = 0;
	charset_t cs = CS_UTF8;

	param_name(pname, sizeof(pname), base, (size_t)-1, 0);
	if (param_of(v, n, pname, seg, sizeof(seg), &sn)) {
		if (!extended_first(seg, sn, raw, sizeof(raw), &rn, &cs))
			return 0;
		segments = 1u;
	} else {
		for (; segments < 64u; segments++) {
			int encoded = 1;

			param_name(pname, sizeof(pname), base, segments, 1);
			if (!param_of(v, n, pname, seg, sizeof(seg), &sn)) {
				encoded = 0;
				param_name(pname, sizeof(pname), base, segments, 0);
				if (!param_of(v, n, pname, seg, sizeof(seg), &sn))
					break;
			}
			if (encoded && !segments) {
				if (!extended_first(seg, sn, raw, sizeof(raw), &rn, &cs))
					return 0;
			} else if (encoded) {
				if (!percent_append(seg, sn, raw, sizeof(raw), &rn))
					return 0;
			} else {
				if (sn > sizeof(raw) - rn)
					return 0;
				memcpy(raw + rn, seg, sn);
				rn += sn;
			}
		}
	}
	if (segments) {
		*out_len = 0;
		return rn && to_utf8(cs, raw, rn, out, cap, out_len);
	}
	if (!param_of(v, n, base, seg, sizeof(seg), &sn) || !sn)
		return 0;
	return fzn_mail_words(seg, sn, out, cap, out_len) && *out_len;
}

struct attach_walk {
	fzn_mail_attachment_fn fn;
	void *ctx;
	size_t count;
	int stop;
};

static void attach_entity(const uint8_t *e, size_t len, unsigned depth, struct attach_walk *aw)
{
	char v[2048], d[2048], type[256], boundary[256], word[64], encoding[64], name[1024];
	size_t head = fzn_mail_body_at(e, len), n = 0, dn = 0, bn = 0, name_len = 0, line_at = 0, line_end = 0, i;
	const uint8_t *body = e + head;
	const size_t body_len = len - head;
	const char *part = NULL;
	size_t part_len = 0;
	int attachment;
	fzn_mail_attachment_t a;

	if (aw->stop || depth > FZN_MAIL_DEPTH_MAX)
		return;
	if (!header_begins(e, head, "content-type", v, sizeof(v), &n))
		n = 0;
	(void)first_word(v, n, type, sizeof(type));
	if (!n || !type[0])
		strcpy(type, "text/plain");
	if (!header_begins(e, head, "content-disposition", d, sizeof(d), &dn))
		dn = 0;
	attachment = dn && first_word(d, dn, word, sizeof(word)) && !strcmp(word, "attachment");
	if (!strncmp(type, "multipart/", 10u)) {
		struct parts_walk p = { body, body_len, boundary, 0, 0, 0, 0, 0 };
		size_t begins, ends;

		if (!param_of(v, n, "boundary", boundary, sizeof(boundary), &bn) || !bn)
			return;
		p.boundary_len = bn;
		while (!aw->stop && next_part(&p, &begins, &ends))
			attach_entity(body + begins, ends - begins, depth + 1u, aw);
		return;
	}
	if (!(dn && name_param(d, dn, "filename", name, sizeof(name), &name_len))
	    && !(n && name_param(v, n, "name", name, sizeof(name), &name_len)))
		name_len = 0;
	/* THE TEXT, and an HTML alternative, are no file to a reader. */
	if (!attachment && !name_len && !strncmp(type, "text/", 5u))
		return;
	/* THE SENDER's WORDS, never a path: whatever directory they name is
	 * no part of the file. */
	for (i = name_len; i > 0; i--)
		if (name[i - 1u] == '/' || name[i - 1u] == '\\') {
			memmove(name, name + i, name_len - i);
			name_len -= i;
			break;
		}
	if (!fzn_mail_header(e, head, "content-transfer-encoding", 0, d, sizeof(d), &dn)
	    || !first_word(d, dn, encoding, sizeof(encoding)))
		encoding[0] = '\0';
	memset(&a, 0, sizeof(a));
	if (part_line(e, head, &line_at, &part, &part_len, &line_end)) {
		a.part = part;
		a.part_len = part_len;
		a.size = FZN_MAIL_SIZE_UNKNOWN;
	} else {
		a.body = body;
		a.body_len = body_len;
		a.size = fzn_mail_decode(body, body_len, encoding, NULL, 0);
	}
	a.index = aw->count++;
	a.name = name;
	a.name_len = name_len;
	a.type = type;
	a.encoding = encoding;
	if (aw->fn && !aw->fn(aw->ctx, &a))
		aw->stop = 1;
}

size_t fzn_mail_attachments_each(const uint8_t *msg, size_t len, fzn_mail_attachment_fn fn, void *ctx)
{
	struct attach_walk aw = { fn, ctx, 0, 0 };

	if (!msg)
		return 0;
	attach_entity(msg, len, 0, &aw);
	return aw.count;
}

/* ---- an mbox entry written, sec 1655 ------------------------------------ */

/* THE ADDRESS a header names: what its angle brackets hold, else its first
 * word -- printable and without spaces, as a `From ` line needs it. */
static int mbox_address(const uint8_t *head, size_t len, const char *name, char *out, size_t cap, size_t *out_len)
{
	static char v[1024];
	size_t n = 0, a, b, i;

	if (!fzn_mail_header(head, len, name, 0, v, sizeof(v), &n))
		return 0;
	for (a = 0; a < n && v[a] != '<'; a++)
		;
	if (a < n) {
		for (b = ++a; b < n && v[b] != '>'; b++)
			;
	} else {
		for (a = 0; a < n && (v[a] == ' ' || v[a] == '\t'); a++)
			;
		for (b = a; b < n && v[b] != ' ' && v[b] != '\t'; b++)
			;
	}
	if (b <= a || b - a >= cap)
		return 0;
	for (i = a; i < b; i++)
		if ((unsigned char)v[i] <= 0x20u || (unsigned char)v[i] >= 0x7fu)
			return 0;
	memcpy(out, v + a, b - a);
	*out_len = b - a;
	return 1;
}

/* `Www Mmm dd hh:mm:ss yyyy`, asctime's form, for seconds since 1970 UTC. */
static size_t mbox_date(int64_t t, char out[25])
{
	static const char days[] = "SunMonTueWedThuFriSat", months[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
	int64_t z, era, y, secs;
	unsigned doe, yoe, doy, mp, d, m, wd;

	/* YEARS 1970 TO 9999 ONLY: four digits, and no date before the first. */
	if (t < 0 || t > 253402300799)
		t = 0;
	z = t / 86400;
	secs = t % 86400;
	wd = (unsigned)((z + 4) % 7);
	z += 719468;
	era = z / 146097;
	doe = (unsigned)(z - era * 146097);
	yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
	y = (int64_t)yoe + era * 400;
	doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
	mp = (5u * doy + 2u) / 153u;
	d = doy - (153u * mp + 2u) / 5u + 1u;
	m = mp < 10u ? mp + 3u : mp - 9u;
	y += m <= 2u;
	memcpy(out, days + 3u * wd, 3u);
	out[3] = ' ';
	memcpy(out + 4, months + 3u * (m - 1u), 3u);
	out[7] = ' ';
	out[8] = d < 10u ? ' ' : (char)('0' + d / 10u);
	out[9] = (char)('0' + d % 10u);
	out[10] = ' ';
	out[11] = (char)('0' + secs / 36000);
	out[12] = (char)('0' + secs / 3600 % 10);
	out[13] = ':';
	out[14] = (char)('0' + secs % 3600 / 600);
	out[15] = (char)('0' + secs % 3600 / 60 % 10);
	out[16] = ':';
	out[17] = (char)('0' + secs % 60 / 10);
	out[18] = (char)('0' + secs % 10);
	out[19] = ' ';
	out[20] = (char)('0' + y / 1000);
	out[21] = (char)('0' + y / 100 % 10);
	out[22] = (char)('0' + y / 10 % 10);
	out[23] = (char)('0' + y % 10);
	out[24] = '\0';
	return 24u;
}

int fzn_mail_mboxrd(const uint8_t *msg, size_t len, int64_t when, fzn_mail_write_fn fn, void *ctx)
{
	char line[128 + 1024], sender[1024];
	const size_t head = fzn_mail_body_at(msg, len);
	size_t sender_len = 0, k, at, start, i;
	const char *end = "\n";
	int64_t utc;

	if (!fn || (!msg && len))
		return 0;
	/* AN EMPTY RETURN-PATH, `<>`, is a bounce's: its From says more. */
	if (!mbox_address(msg, head, "return-path", sender, sizeof(sender), &sender_len)
	    && !mbox_address(msg, head, "from", sender, sizeof(sender), &sender_len)) {
		memcpy(sender, "MAILER-DAEMON", 13u);
		sender_len = 13u;
	}
	if (fzn_mail_date(msg, len, &utc))
		when = utc;
	memcpy(line, "From ", 5u);
	memcpy(line + 5, sender, sender_len);
	k = 5u + sender_len;
	line[k++] = ' ';
	k += mbox_date(when, line + k);
	/* THE ENDING its own last line has, else its first's, else LF. */
	if (len && msg[len - 1u] == '\n') {
		if (len >= 2u && msg[len - 2u] == '\r')
			end = "\r\n";
	} else {
		for (i = 0; i < len && msg[i] != '\n'; i++)
			;
		if (i < len && i > 0u && msg[i - 1u] == '\r')
			end = "\r\n";
	}
	memcpy(line + k, end, strlen(end));
	k += strlen(end);
	if (!fn(ctx, (const uint8_t *)line, k))
		return 0;
	/* EACH LINE OPENING `>*From ` one `>` deeper: what is written up to
	 * it goes first. */
	for (start = 0, at = 0; at < len;) {
		size_t q = at;

		while (q < len && msg[q] == '>')
			q++;
		if (len - q >= 5u && !memcmp(msg + q, "From ", 5u)) {
			if ((at > start && !fn(ctx, msg + start, at - start)) || !fn(ctx, (const uint8_t *)">", 1u))
				return 0;
			start = at;
		}
		while (at < len && msg[at] != '\n')
			at++;
		if (at < len)
			at++;
	}
	if (len > start && !fn(ctx, msg + start, len - start))
		return 0;
	if (len && msg[len - 1u] != '\n' && !fn(ctx, (const uint8_t *)end, strlen(end)))
		return 0;
	return fn(ctx, (const uint8_t *)end, strlen(end));
}

/* THUNDERBIRD'S FLAGS, `X-Mozilla-Status`, written `%4.4x` of the low 16
 * bits: 1 with `*flags_out`, or 0 where it holds no four hex digits. */
static int mozilla_flags(const uint8_t *msg, size_t head, unsigned *flags_out)
{
	char status[64];
	size_t n = 0, i;
	unsigned flags = 0;

	if (!fzn_mail_header(msg, head, "x-mozilla-status", 0, status, sizeof(status), &n))
		return 0;
	for (i = 0; i < n && (status[i] == ' ' || status[i] == '\t'); i++)
		;
	if (n - i != 4u)
		return 0;
	for (; i < n; i++) {
		const char c = status[i];
		const int d = c >= '0' && c <= '9' ? c - '0'
		              : c >= 'a' && c <= 'f' ? c - 'a' + 10
		              : c >= 'A' && c <= 'F' ? c - 'A' + 10
		                                     : -1;

		if (d < 0)
			return 0;
		flags = (flags << 4) | (unsigned)d;
	}
	*flags_out = flags;
	return 1;
}

/* A HEADER `name` HOLDING THE LETTER `letter`, as mutt writes its flags. */
static int header_holds(const uint8_t *msg, size_t head, const char *name, char letter)
{
	char value[64];
	size_t n = 0;

	return fzn_mail_header(msg, head, name, 0, value, sizeof(value), &n) && memchr(value, letter, n) != NULL;
}

int fzn_mail_seen(const uint8_t *msg, size_t len)
{
	size_t head;
	unsigned flags = 0;

	if (!msg)
		return 0;
	head = fzn_mail_body_at(msg, len);
	/* mutt's Status R, or Thunderbird's Read 0x0001. */
	return header_holds(msg, head, "status", 'R') || (mozilla_flags(msg, head, &flags) && (flags & 0x0001u));
}

int fzn_mail_flagged(const uint8_t *msg, size_t len)
{
	size_t head;
	unsigned flags = 0;

	if (!msg)
		return 0;
	head = fzn_mail_body_at(msg, len);
	/* mutt's X-Status F, or Thunderbird's Marked 0x0004. */
	return header_holds(msg, head, "x-status", 'F') || (mozilla_flags(msg, head, &flags) && (flags & 0x0004u));
}
