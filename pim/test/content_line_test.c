/*
 * content_line_test -- vCard's and iCalendar's content lines, project.md
 * sec 1617: read with a group, parameters quoted and listed, folded by a
 * space and by a tab and across a UTF-8 character, names without case;
 * lines not in the grammar and lines past the buffer consumed and said;
 * TEXT escapes; dates and times; lines written, folded at 75 octets and
 * read back as written; and a sample cut at every length and mangled
 * 20000 ways, seeded, in buffers of exactly its length, so `sancheck`
 * sees any read past them.
 */
#include "../content_line.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                  \
	do {                                                                               \
		checks++;                                                                  \
		if (!(cond)) {                                                             \
			failures++;                                                        \
			fprintf(stderr, "  FAIL content_line_test.c:%d: %s\n", __LINE__, what); \
		}                                                                          \
	} while (0)

static int is(const uint8_t *b, size_t n, const char *want)
{
	return b && n == strlen(want) && memcmp(b, want, n) == 0;
}

static const char VCARD[] =
        "BEGIN:VCARD\r\n"
        "VERSION:4.0\r\n"
        "\r\n"
        "item1.TEL;TYPE=work,voice;PREF=1:tel:+46-8-555-0100\r\n"
        "fn:Ann\r\n"
        " a Svensson\n"
        "NOTE;LANGUAGE=\"sv;se\":rad ett\\nrad tv\xc3\r\n"
        "\t\xa5 \\, \\; \\\\ slut\r\n"
        "no colon here\r\n"
        "BAD;=x:y\r\n"
        "Q;X=\"open:v\r\n"
        "END:VCARD\r\n";

static void test_read(void)
{
	static uint8_t buf[512], text[256];
	fzn_content_line_t l;
	const fzn_content_param_t *p;
	const uint8_t *v;
	size_t at = 0, k = 0, n = 0;
	const uint8_t *s = (const uint8_t *)VCARD;
	size_t len = sizeof(VCARD) - 1u;

	CHECK(fzn_content_line_next(s, len, &at, buf, sizeof(buf), &l) == FZN_CONTENT_LINE_OK
	              && fzn_content_line_is(&l, "begin") && is(l.value, l.value_len, "VCARD"),
	      "a line reads, its name without case");
	CHECK(fzn_content_line_next(s, len, &at, buf, sizeof(buf), &l) == FZN_CONTENT_LINE_OK
	              && fzn_content_line_is(&l, "VERSION"),
	      "the next");
	CHECK(fzn_content_line_next(s, len, &at, buf, sizeof(buf), &l) == FZN_CONTENT_LINE_OK
	              && is(l.group, l.group_len, "item1") && fzn_content_line_is(&l, "TEL")
	              && l.params == 2u && is(l.value, l.value_len, "tel:+46-8-555-0100"),
	      "an empty line is passed over; a group, two parameters, a value holding a colon");
	p = fzn_content_line_param(&l, "type");
	CHECK(p && fzn_content_line_param_value(p, &k, &v, &n) && is(v, n, "work")
	              && fzn_content_line_param_value(p, &k, &v, &n) && is(v, n, "voice")
	              && !fzn_content_line_param_value(p, &k, &v, &n)
	              && fzn_content_line_param(&l, "PREF") && !fzn_content_line_param(&l, "LANGUAGE"),
	      "a parameter's values one at a time, by name without case");
	CHECK(fzn_content_line_next(s, len, &at, buf, sizeof(buf), &l) == FZN_CONTENT_LINE_OK
	              && fzn_content_line_is(&l, "FN") && is(l.value, l.value_len, "Anna Svensson"),
	      "a line folded by a space after a bare LF is one line");
	CHECK(fzn_content_line_next(s, len, &at, buf, sizeof(buf), &l) == FZN_CONTENT_LINE_OK
	              && fzn_content_line_is(&l, "NOTE")
	              && (k = 0, p = fzn_content_line_param(&l, "LANGUAGE")) != NULL
	              && fzn_content_line_param_value(p, &k, &v, &n) && is(v, n, "sv;se")
	              && fzn_content_line_text(l.value, l.value_len, text, sizeof(text), &n) == 1
	              && is(text, n, "rad ett\nrad tv\xc3\xa5 , ; \\ slut"),
	      "a quoted value holding a semicolon; folded by a tab inside a UTF-8 character; "
	      "TEXT escapes read");
	CHECK(fzn_content_line_next(s, len, &at, buf, sizeof(buf), &l) == FZN_CONTENT_LINE_MALFORMED
	              && fzn_content_line_next(s, len, &at, buf, sizeof(buf), &l)
	                         == FZN_CONTENT_LINE_MALFORMED
	              && fzn_content_line_next(s, len, &at, buf, sizeof(buf), &l)
	                         == FZN_CONTENT_LINE_MALFORMED,
	      "no colon, a parameter with no name, a quote never closed: each consumed and said");
	CHECK(fzn_content_line_next(s, len, &at, buf, sizeof(buf), &l) == FZN_CONTENT_LINE_OK
	              && fzn_content_line_is(&l, "END")
	              && fzn_content_line_next(s, len, &at, buf, sizeof(buf), &l) == FZN_CONTENT_LINE_END,
	      "and the lines after them read, to the end");

	at = 0;
	CHECK(fzn_content_line_next(s, len, &at, buf, 11u, &l) == FZN_CONTENT_LINE_OK
	              && fzn_content_line_next(s, len, &at, buf, 11u, &l) == FZN_CONTENT_LINE_OK
	              && fzn_content_line_next(s, len, &at, buf, 11u, &l) == FZN_CONTENT_LINE_TOO_LONG
	              && fzn_content_line_next(s, len, &at, buf, 11u, &l) == FZN_CONTENT_LINE_TOO_LONG
	              && fzn_content_line_next(s, len, &at, buf, 11u, &l) == FZN_CONTENT_LINE_TOO_LONG
	              && fzn_content_line_next(s, len, &at, buf, 11u, &l) == FZN_CONTENT_LINE_TOO_LONG
	              && fzn_content_line_next(s, len, &at, buf, 11u, &l) == FZN_CONTENT_LINE_MALFORMED,
	      "a line past the buffer is consumed and said, not cut, folded lines whole, and the "
	      "next that fits reads");
	CHECK(fzn_content_line_text((const uint8_t *)"a\\nb", 4u, text, 2u, &n) == 0
	              && fzn_content_line_text((const uint8_t *)"a\0b", 3u, text, sizeof(text), &n) == -1,
	      "TEXT past its room, or holding a NUL, is said");
}

/* vCard's DIALECTS, sec 1622: a bare parameter a TYPE value, and a
 * quoted-printable soft line break joined -- neither in the strict reader. */
static void test_vcard_dialect(void)
{
	static const char v21[] = "TEL;CELL;PREF:+46 70\r\nNOTE;ENCODING=QUOTED-PRINTABLE:one=\r\ntwo\r\n"
	                          "X:ends=\r\nnext:line\r\n";
	static uint8_t buf[256];
	const uint8_t *s = (const uint8_t *)v21;
	fzn_content_line_t l;
	const uint8_t *v;
	size_t at = 0, k = 0, n = 0;

	CHECK(fzn_content_line_next_vcard(s, sizeof(v21) - 1u, &at, buf, sizeof(buf), &l) == FZN_CONTENT_LINE_OK
	              && l.params == 2u && fzn_content_line_param(&l, "TYPE")
	              && fzn_content_line_param_value(&l.param[0], &k, &v, &n) && is(v, n, "CELL")
	              && (k = 0, fzn_content_line_param_value(&l.param[1], &k, &v, &n)) && is(v, n, "PREF"),
	      "bare parameters read as TYPE values");
	CHECK(fzn_content_line_next_vcard(s, sizeof(v21) - 1u, &at, buf, sizeof(buf), &l) == FZN_CONTENT_LINE_OK
	              && is(l.value, l.value_len, "onetwo"),
	      "a quoted-printable soft line break joins the next line, the = dropped");
	CHECK(fzn_content_line_next_vcard(s, sizeof(v21) - 1u, &at, buf, sizeof(buf), &l) == FZN_CONTENT_LINE_OK
	              && is(l.value, l.value_len, "ends="),
	      "an = at the end of a line not quoted-printable is the value's own");
	at = 0;
	CHECK(fzn_content_line_next(s, sizeof(v21) - 1u, &at, buf, sizeof(buf), &l) == FZN_CONTENT_LINE_MALFORMED,
	      "the strict reader still refuses a bare parameter");
}

static void test_time(void)
{
	fzn_content_time_t t;

	CHECK(fzn_content_line_time((const uint8_t *)"20231114T221320Z", 16u, &t) && t.utc && t.has_time
	              && fzn_content_time_utc_ms(&t) == 1700000000000ull,
	      "a UTC date-time");
	CHECK(fzn_content_line_time((const uint8_t *)"20231114T221320", 15u, &t) && !t.utc
	              && t.has_time && fzn_content_time_utc_ms(&t) == 0u,
	      "a floating one has no UTC instant");
	CHECK(fzn_content_line_time((const uint8_t *)"20240229", 8u, &t) && !t.has_time
	              && fzn_content_time_utc_ms(&t) == 1709164800000ull,
	      "a date, at midnight UTC, on a leap day");
	CHECK(!fzn_content_line_time((const uint8_t *)"20230229", 8u, &t)
	              && !fzn_content_line_time((const uint8_t *)"20231131", 8u, &t)
	              && !fzn_content_line_time((const uint8_t *)"20231114T246000Z", 16u, &t)
	              && !fzn_content_line_time((const uint8_t *)"2023-11-14", 10u, &t)
	              && !fzn_content_line_time((const uint8_t *)"20231114X221320Z", 16u, &t),
	      "the 29th of February past a leap year, a 31st of November, an hour 24, another "
	      "form: refused");
}

static void test_write(void)
{
	static char out[4096];
	static uint8_t buf[4096], text[4096];
	static uint8_t value[600];
	fzn_content_param_t p[1];
	fzn_content_line_t l;
	size_t len = 0, at = 0, n = 0, i, line_start = 0;
	int folds_ok = 1;

	/* A LONG VALUE of three-byte characters and the bytes TEXT escapes. */
	for (i = 0; i + 3u <= 540u; i += 3u)
		memcpy(value + i, "\xe2\x82\xac", 3u);
	memcpy(value + 540, "a,b;c\\d\ne", 9u);
	p[0].name = (const uint8_t *)"LANGUAGE";
	p[0].name_len = 8u;
	p[0].values = (const uint8_t *)"\"sv;se\"";
	p[0].values_len = 7u;
	CHECK(fzn_content_line_write(out, sizeof(out), &len, "NOTE", p, 1u, value, 549u, 1)
	              && len == strlen(out) && len > 2u && memcmp(out + len - 2u, "\r\n", 2u) == 0,
	      "a line is written, ended CRLF");
	for (i = 0; i < len; i++)
		if (out[i] == '\n') {
			size_t octets = i - 1u - line_start;

			folds_ok = folds_ok && octets <= 75u
			           && (i + 2u >= len || ((uint8_t)out[i + 2u] & 0xc0u) != 0x80u);
			line_start = i + 1u;
		}
	CHECK(folds_ok, "folded at 75 octets, never inside a UTF-8 character");
	CHECK(fzn_content_line_next((const uint8_t *)out, len, &at, buf, sizeof(buf), &l)
	                      == FZN_CONTENT_LINE_OK
	              && fzn_content_line_is(&l, "NOTE")
	              && fzn_content_line_text(l.value, l.value_len, text, sizeof(text), &n) == 1
	              && n == 549u && memcmp(text, value, 549u) == 0,
	      "and it reads back to the value written");
	CHECK(!fzn_content_line_write(out, sizeof(out), &len, "BAD NAME", NULL, 0u,
	                              (const uint8_t *)"x", 1u, 0)
	              && !fzn_content_line_write(out, sizeof(out), &len, "X", NULL, 0u,
	                                         (const uint8_t *)"a\r\nb", 4u, 0)
	              && !fzn_content_line_write(out, 10u, &len, "X", NULL, 0u, value, 100u, 0),
	      "a name that is not one, a line break in a value not TEXT, no room: refused");
}

static uint32_t next_rand(uint32_t *seed)
{
	*seed = (*seed * 1103515245u) + 12345u;
	return (*seed >> 16) & 0x7fffu;
}

/* Every line of `len` bytes read into a buffer of `cap`, each line's parts
 * inside it. 1, or 0 for a part outside, or a pass that did not end. */
static int read_all(const uint8_t *s, size_t len, size_t cap)
{
	uint8_t *buf = malloc(cap ? cap : 1u);
	fzn_content_line_t l;
	size_t at = 0, passes = 0, i;
	fzn_content_line_err_t got;
	int ok = 1;

	if (!buf)
		return 0;
	while ((got = fzn_content_line_next(s, len, &at, buf, cap, &l)) != FZN_CONTENT_LINE_END) {
		if (++passes > len + 1u) {
			ok = 0;
			break;
		}
		if (got != FZN_CONTENT_LINE_OK)
			continue;
		ok = ok && l.name >= buf && l.name + l.name_len <= buf + cap && l.value >= buf
		     && l.value + l.value_len <= buf + cap && l.params <= FZN_CONTENT_LINE_PARAMS_MAX;
		for (i = 0; i < l.params; i++) {
			size_t k = 0, n;
			const uint8_t *v;

			while (fzn_content_line_param_value(&l.param[i], &k, &v, &n))
				ok = ok && v >= buf && v + n <= buf + cap;
		}
	}
	free(buf);
	return ok;
}

/* A PARAMETER's VALUE QUOTED where it must be, sec 1690. */
static void test_quote(void)
{
	uint8_t out[64];
	size_t n = 0;

	CHECK(fzn_content_param_quote((const uint8_t *)"cell,voice", 10u, 1, out, sizeof(out), &n) && n == 10u
	              && !memcmp(out, "cell,voice", n),
	      "a plain list as it is");
	CHECK(fzn_content_param_quote((const uint8_t *)"cell;x,voice", 12u, 1, out, sizeof(out), &n) && n == 14u
	              && !memcmp(out, "\"cell;x\",voice", n),
	      "a list's element holding ; quoted alone");
	CHECK(fzn_content_param_quote((const uint8_t *)"My,Zone", 7u, 0, out, sizeof(out), &n) && n == 9u
	              && !memcmp(out, "\"My,Zone\"", n),
	      "a single value holding , quoted whole");
	CHECK(!fzn_content_param_quote((const uint8_t *)"a\"b", 3u, 0, out, sizeof(out), &n)
	              && !fzn_content_param_quote((const uint8_t *)"a;b", 3u, 0, out, 4u, &n),
	      "a value holding \" refused, as no room is");
}

static void test_mangled(void)
{
	static const char with[] = "\r\n \t:;,=\"\\.\0aZ\xc3";
	const size_t len = sizeof(VCARD) - 1u;
	size_t cut, bad = 0, i;
	uint32_t seed = 7u;

	for (cut = 0; cut <= len; cut++) {
		uint8_t *m = malloc(cut ? cut : 1u);

		if (!m)
			break;
		memcpy(m, VCARD, cut);
		bad += (size_t)(!read_all(m, cut, 64u)) + (size_t)(!read_all(m, cut, 8u));
		free(m);
	}
	CHECK(bad == 0u, "a card cut at every length read no part outside its buffer");
	for (i = 0; i < 20000u; i++) {
		uint8_t *m = malloc(len);
		unsigned k, rounds = 1u + next_rand(&seed) % 4u;

		if (!m)
			break;
		memcpy(m, VCARD, len);
		for (k = 0; k < rounds; k++)
			m[next_rand(&seed) % len] = (uint8_t)with[next_rand(&seed) % (sizeof(with) - 1u)];
		bad += (size_t)(!read_all(m, len, 128u));
		free(m);
	}
	CHECK(bad == 0u, "a card mangled 20000 ways read no part outside its buffer, and ended");
}

int main(void)
{
	test_quote();
	test_read();
	test_vcard_dialect();
	test_time();
	test_write();
	test_mangled();
	if (failures) {
		fprintf(stderr, "content_line_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("content_line_test: all %d checks passed\n", checks);
	return 0;
}
