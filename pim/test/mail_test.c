/*
 * mail_test -- a mail message read, project.md sec 1635: headers unfolded
 * and found in any case; RFC 2047's words in UTF-8, Latin-1 and Q and B,
 * the space between two dropped and an unknown charset left as written;
 * the Message-ID; dates with and without a day's name, an obsolete zone
 * and a two-digit year; the text of a plain message, of a multipart one
 * with a quoted-printable Latin-1 part, of a base64 one, an attachment
 * passed over, a tree deeper than the bound not walked, and a first text
 * past the room refused rather than a later one answered.
 */
#define _GNU_SOURCE /* memmem */

#include "../mail.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                              \
	do {                                                                           \
		checks++;                                                              \
		if (!(cond)) {                                                         \
			failures++;                                                    \
			fprintf(stderr, "  FAIL mail_test.c:%d: %s\n", __LINE__, what); \
		}                                                                      \
	} while (0)

static char out[65536];
static size_t out_len;

static int is(const char *want)
{
	return out_len == strlen(want) && !memcmp(out, want, out_len);
}

#define M(s) ((const uint8_t *)(s)), (sizeof(s) - 1u)

static const char plain[] = "From: Grace Hopper <grace@example.org>\r\n"
                            "To: Anna <anna@example.org>\r\n"
                            "Subject: the compiler,\r\n"
                            "  at last\r\n"
                            "message-id:  <1234.5678@example.org>\r\n"
                            "Date: Tue, 3 Dec 2024 09:15:00 +0100\r\n"
                            "\r\n"
                            "It runs.\r\n";

static void test_headers(void)
{
	size_t head = fzn_mail_body_at(M(plain));

	CHECK(head == sizeof(plain) - 1u - 10u, "the body starts after the empty line");
	CHECK(fzn_mail_header((const uint8_t *)plain, head, "subject", 0, out, sizeof(out), &out_len)
	              && is("the compiler,  at last"),
	      "a folded header unfolded, its white space kept");
	CHECK(fzn_mail_header((const uint8_t *)plain, head, "FROM", 0, out, sizeof(out), &out_len)
	              && is("Grace Hopper <grace@example.org>"),
	      "found in any case");
	CHECK(!fzn_mail_header((const uint8_t *)plain, head, "cc", 0, out, sizeof(out), &out_len), "none absent");
	CHECK(fzn_mail_message_id(M(plain), out, sizeof(out), &out_len) && is("1234.5678@example.org"),
	      "the Message-ID, its brackets off");
	CHECK(fzn_mail_text(M(plain), out, sizeof(out), &out_len) && is("It runs.\r\n"),
	      "a message with no Content-Type is plain text");
	{
		static const char lf[] = "Subject: one\nX: y\n\nbody\n";

		CHECK(fzn_mail_body_at(M(lf)) == sizeof(lf) - 1u - 5u
		              && fzn_mail_header((const uint8_t *)lf, 18u, "x", 0, out, sizeof(out), &out_len) && is("y"),
		      "LF line ends read as CR LF");
	}
}

static void test_words(void)
{
	static const char a[] = "=?utf-8?Q?Gr=C3=A5_morgon?= =?ISO-8859-1?B?5OT2?= and =?koi8-r?B?AAA=?= done";

	CHECK(fzn_mail_words(a, sizeof(a) - 1u, out, sizeof(out), &out_len)
	              && is("Gr\xc3\xa5 morgon\xc3\xa4\xc3\xa4\xc3\xb6 and =?koi8-r?B?AAA=?= done"),
	      "Q and B words decoded to UTF-8, the space between two dropped, an unknown charset left as written");
	CHECK(fzn_mail_words("a  b", 4u, out, sizeof(out), &out_len) && is("a  b"), "plain text kept");
	CHECK(fzn_mail_words("=?utf-8?q?x?= y", 15u, out, sizeof(out), &out_len) && is("x y"),
	      "the space after a word before plain text kept");
	CHECK(fzn_mail_words("=?windows-1252?Q?=80?=", 22u, out, sizeof(out), &out_len) && is("\xe2\x82\xac"),
	      "Windows-1252's euro");
}

static void test_dates(void)
{
	static const char d1[] = "Date: Tue, 3 Dec 2024 09:15:00 +0100\r\n\r\n";
	static const char d2[] = "Date: 3 Dec 2024 08:15 GMT\r\n\r\n";
	static const char d3[] = "Date: Tue, 03 Dec 24 03:15:00 EST (Eastern)\r\n\r\n";
	static const char d4[] = "Date: tomorrow\r\n\r\n";
	static const char d5[] = "Date: Mon, 2 Dec 2024 23:15:00 -0900\r\n\r\n";
	int64_t t = 0;

	CHECK(fzn_mail_date(M(d1), &t) && t == 1733213700, "a full date, its zone taken off");
	CHECK(fzn_mail_date(M(d2), &t) && t == 1733213700, "no day's name, no seconds, GMT");
	CHECK(fzn_mail_date(M(d3), &t) && t == 1733213700, "a two-digit year, an American zone, a comment");
	CHECK(!fzn_mail_date(M(d4), &t), "a date that does not read refused");
	CHECK(fzn_mail_date(M(d5), &t) && t == 1733213700, "a zone west of Greenwich, the day before");
}

static const char alt[] = "MIME-Version: 1.0\r\n"
                          "Content-Type: multipart/mixed; boundary=\"outer b\"\r\n"
                          "\r\n"
                          "preamble\r\n"
                          "--outer b\r\n"
                          "Content-Type: multipart/alternative;\r\n"
                          "  boundary=inner\r\n"
                          "\r\n"
                          "--inner\r\n"
                          "Content-Type: text/html\r\n"
                          "\r\n"
                          "<p>no</p>\r\n"
                          "--inner\r\n"
                          "Content-Type: text/plain; charset=ISO-8859-1\r\n"
                          "Content-Transfer-Encoding: quoted-printable\r\n"
                          "\r\n"
                          "R=E4ksm=F6rg=E5s, a long line wrapped =\r\n"
                          "here.\r\n"
                          "--inner--\r\n"
                          "--outer b\r\n"
                          "Content-Type: text/plain\r\n"
                          "Content-Disposition: attachment; filename=a.txt\r\n"
                          "\r\n"
                          "the attachment\r\n"
                          "--outer b--\r\n";

static int keep(void *ctx, const uint8_t *body, size_t len, char *name, size_t cap, size_t *name_len);
static int fetch(void *ctx, const char *name, size_t name_len, uint8_t *to, size_t cap, size_t *len);
static size_t kept_n;

static void test_mime(void)
{
	static const char b64[] = "Content-Type: text/plain; charset=utf-8\r\n"
	                          "Content-Transfer-Encoding: base64\r\n"
	                          "\r\n"
	                          "R3LDpSBt\r\nb3Jnb24=\r\n";
	static const char attached[] = "Content-Type: multipart/mixed; boundary=x\r\n\r\n"
	                               "--x\r\nContent-Type: text/plain\r\nContent-Disposition: attachment\r\n\r\nno\r\n"
	                               "--x--\r\n";
	char deep[4096];
	size_t k = 0, i;

	CHECK(fzn_mail_text(M(alt), out, sizeof(out), &out_len)
	              && is("R\xc3\xa4ksm\xc3\xb6rg\xc3\xa5s, a long line wrapped here."),
	      "the plain alternative read: quoted-printable undone, Latin-1 made UTF-8, the html passed over");
	CHECK(fzn_mail_text(M(b64), out, sizeof(out), &out_len) && is("Gr\xc3\xa5 morgon"), "base64 undone");
	CHECK(!fzn_mail_text(M(attached), out, sizeof(out), &out_len), "an attachment is no text");
	for (i = 0; i < 12u; i++)
		k += (size_t)snprintf(deep + k, sizeof(deep) - k, "Content-Type: multipart/mixed; boundary=b%zu\r\n\r\n--b%zu\r\n",
		                      i, i);
	k += (size_t)snprintf(deep + k, sizeof(deep) - k, "Content-Type: text/plain\r\n\r\ndeep\r\n");
	for (i = 12u; i-- > 0;)
		k += (size_t)snprintf(deep + k, sizeof(deep) - k, "--b%zu--\r\n", i);
	CHECK(!fzn_mail_text((const uint8_t *)deep, k, out, sizeof(out), &out_len), "a tree deeper than the bound not walked");
	{
		static uint8_t deep_out[8192];
		size_t dn = 0, dparts = 0;

		kept_n = 0;
		CHECK(!fzn_mail_split((const uint8_t *)deep, k, keep, NULL, deep_out, sizeof(deep_out), &dn, &dparts)
		              && !fzn_mail_join((const uint8_t *)deep, k, fetch, NULL, deep_out, sizeof(deep_out), &dn),
		      "nor split, nor joined (sec 1640)");
	}
	{
		/* THE INNER ONE NEVER CLOSED, the outer ending it; and the whole cut. */
		static const char inner[] = "Content-Type: multipart/mixed; boundary=o\r\n\r\n"
		                            "--o\r\nContent-Type: multipart/alternative; boundary=i\r\n\r\n"
		                            "--i\r\nContent-Type: text/plain\r\n\r\nthe text\r\n--o--\r\n",
		                  whole[] = "Content-Type: multipart/mixed; boundary=x\r\n\r\n"
		                            "--x\r\nContent-Type: text/plain\r\n\r\nas far as it ca";

		CHECK(fzn_mail_text(M(inner), out, sizeof(out), &out_len) && is("the text"),
		      "a part its own delimiter never closed was not read to the outer one");
		CHECK(fzn_mail_text(M(whole), out, sizeof(out), &out_len) && is("as far as it ca"),
		      "the text of a mail cut in its last part was not read to the end");
	}
	CHECK(!fzn_mail_text(M(alt), out, 10u, &out_len), "a text past the room refused");
	{
		static const char two[] = "Content-Type: multipart/mixed; boundary=x\r\n\r\n"
		                          "--x\r\nContent-Type: text/plain\r\n\r\nthe first, a long text\r\n"
		                          "--x\r\nContent-Type: text/plain\r\n\r\nshort\r\n--x--\r\n";

		CHECK(!fzn_mail_text(M(two), out, 10u, &out_len),
		      "the first text past the room is refused, not answered by a later part that fits (mail_fuzz)");
	}
}

/* WHAT WAS SET ASIDE, by name: "p0", "p1"... sec 1640. */
static const uint8_t *kept[8];
static size_t kept_len[8];
static int refuse_keep;

static int keep(void *ctx, const uint8_t *body, size_t len, char *name, size_t cap, size_t *name_len)
{
	(void)ctx;
	if (refuse_keep || kept_n >= 8u || cap < 4u)
		return 0;
	kept[kept_n] = body;
	kept_len[kept_n] = len;
	*name_len = (size_t)snprintf(name, cap, "p%zu", kept_n);
	kept_n++;
	return 1;
}

static int fetch(void *ctx, const char *name, size_t name_len, uint8_t *to, size_t cap, size_t *len)
{
	size_t i;

	(void)ctx;
	if (name_len != 2u || name[0] != 'p' || (i = (size_t)(name[1] - '0')) >= kept_n || kept_len[i] > cap)
		return 0;
	memcpy(to, kept[i], kept_len[i]);
	*len = kept_len[i];
	return 1;
}

static char names[64];
static size_t names_len;

static void name_seen(void *ctx, const char *name, size_t len)
{
	(void)ctx;
	if (names_len + len + 1u < sizeof(names)) {
		memcpy(names + names_len, name, len);
		names_len += len;
		names[names_len++] = ' ';
	}
}

static void test_split(void)
{
	static uint8_t split[8192], joined[8192];
	static const char forged[] = "Content-Type: multipart/mixed; boundary=x\r\n\r\n"
	                             "--x\r\nContent-Type: image/png\r\nX-Fuzznet-Part: p0\r\n\r\n--x--\r\n";
	static const char quoted[] = "Subject: a forward\r\n\r\nX-Fuzznet-Part: p0\r\n";
	static const char cut[] = "Content-Type: multipart/mixed; boundary=x\r\n\r\n"
	                          "--x\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
	                          "--x\r\nContent-Type: image/jpeg\r\nContent-Transfer-Encoding: base64\r\n\r\n/9j/4AAQ",
	                  cut_at[] = "Content-Type: multipart/mixed; boundary=x\r\n\r\n"
	                             "--x\r\nContent-Type: text/html\r\n\r\n<p>\r\n--x\r\n";
	static const char lf[] = "Content-Type: multipart/mixed; boundary=x\n\n"
	                         "--x\nContent-Type: text/plain\n\nhello\n"
	                         "--x\nContent-Type: image/png\nContent-Transfer-Encoding: base64\n\niVBORw0KGgo=\n--x--\n";
	size_t n = 0, j = 0, parts = 9;

	kept_n = 0;
	CHECK(fzn_mail_split(M(alt), keep, NULL, split, sizeof(split), &n, &parts) && parts == 2u && kept_n == 2u,
	      "the HTML alternative and the attachment set aside, the text kept");
	CHECK(memmem(split, n, "X-Fuzznet-Part: p0\r\n", 20u) && memmem(split, n, "X-Fuzznet-Part: p1\r\n", 20u)
	              && !memmem(split, n, "<p>no</p>", 9u) && !memmem(split, n, "the attachment", 14u),
	      "each named after its headers, its body gone");
	CHECK(kept_len[1] == 14u && !memcmp(kept[1], "the attachment", 14u),
	      "a body set aside as it came, up to the line break its delimiter owns");
	CHECK(fzn_mail_text(split, n, out, sizeof(out), &out_len)
	              && is("R\xc3\xa4ksm\xc3\xb6rg\xc3\xa5s, a long line wrapped here."),
	      "the split message's text reads as the whole's");
	CHECK(fzn_mail_parts_named(split, n) == 2u && fzn_mail_parts_named(M(alt)) == 0u, "the parts named counted");
	names_len = 0;
	CHECK(fzn_mail_parts_each(split, n, name_seen, NULL) == 2u && names_len == 6u && !memcmp(names, "p0 p1 ", 6u),
	      "and each named, in order");
	CHECK(fzn_mail_join(split, n, fetch, NULL, joined, sizeof(joined), &j) && j == sizeof(alt) - 1u
	              && !memcmp(joined, alt, j),
	      "joined again, byte for byte");
	CHECK(!fzn_mail_join(split, n, fetch, NULL, joined, j - 1u, &j), "a join past the room refused");
	kept_n = 0;
	CHECK(fzn_mail_split(M(lf), keep, NULL, split, sizeof(split), &n, &parts) && parts == 1u
	              && memmem(split, n, "base64\nX-Fuzznet-Part: p0\n\n\n--x--", 33u)
	              && fzn_mail_join(split, n, fetch, NULL, joined, sizeof(joined), &j) && j == sizeof(lf) - 1u
	              && !memcmp(joined, lf, j),
	      "LF line ends kept, the image set aside and joined back");
	kept_n = 0;
	CHECK(fzn_mail_split(M(plain), keep, NULL, split, sizeof(split), &n, &parts) && parts == 0u
	              && n == sizeof(plain) - 1u && !memcmp(split, plain, n),
	      "a message of one part is not split");
	CHECK(!fzn_mail_split(M(forged), keep, NULL, split, sizeof(split), &n, &parts)
	              && fzn_mail_parts_named(M(forged)) == 1u,
	      "a message already naming a part is refused");
	CHECK(fzn_mail_parts_named(M(quoted)) == 0u, "a body's line is no header");
	/* CUT BEFORE ITS CLOSING DELIMITER, sec 2184: the last part is what came of
	 * it, set aside and joined back; one cut right after a delimiter has none. */
	kept_n = 0;
	CHECK(fzn_mail_split(M(cut), keep, NULL, split, sizeof(split), &n, &parts) && parts == 1u && kept_len[0] == 8u
	              && !memcmp(kept[0], "/9j/4AAQ", 8u) && fzn_mail_parts_named(split, n) == 1u
	              && fzn_mail_join(split, n, fetch, NULL, joined, sizeof(joined), &j) && j == sizeof(cut) - 1u
	              && !memcmp(joined, cut, j),
	      "a mail cut in its last part was not split and joined back");
	CHECK(!fzn_mail_text(M(cut_at), out, sizeof(out), &out_len), "nothing after a delimiter was read as an empty text");
	refuse_keep = 1;
	CHECK(!fzn_mail_split(M(alt), keep, NULL, split, sizeof(split), &n, &parts), "a part refused refuses the split");
	refuse_keep = 0;
}

/* ---- attachments, sec 1643 ---- */

static char seen[1024];
static size_t seen_len;

static int attachment_seen(void *ctx, const fzn_mail_attachment_t *a)
{
	int k = snprintf(seen + seen_len, sizeof(seen) - seen_len, "%zu:%.*s:%s:%s:%zu:%d;", a->index, (int)a->name_len,
	                 a->name, a->type, a->encoding, a->size == FZN_MAIL_SIZE_UNKNOWN ? (size_t)9999 : a->size,
	                 a->part ? 1 : 0);

	if (k > 0 && (size_t)k < sizeof(seen) - seen_len)
		seen_len += (size_t)k;
	return ctx == NULL;
}

/* A HEADER PAST THE ROOM IT IS READ INTO, sec 2224: a name of forty letters
 * of Cyrillic, percent-encoded as RFC 2231 has it, is 240 bytes of a
 * Content-Disposition. What it is stands first in it, and is read. */
static void test_a_long_name_is_an_attachment_still(void)
{
	static uint8_t split[16384], joined[16384];
	static char mail[16384];
	static const unsigned LETTERS[] = { 20u, 60u, 160u, 400u };
	size_t i, k, at, n = 0, j = 0, parts, wrong_text = 0, wrong_split = 0, wrong_seen = 0;

	for (i = 0; i < sizeof(LETTERS) / sizeof(LETTERS[0]); i++) {
		at = (size_t)snprintf(mail, sizeof(mail),
		                      "Content-Type: multipart/mixed; boundary=x\r\n\r\n"
		                      "--x\r\nContent-Type: text/html\r\n\r\n<p>hi</p>\r\n"
		                      "--x\r\nContent-Type: text/plain\r\n"
		                      "Content-Disposition: attachment; filename*=UTF-8''");
		for (k = 0; k < LETTERS[i]; k++)
			at += (size_t)snprintf(mail + at, sizeof(mail) - at, "%%D0%%B0");
		at += (size_t)snprintf(mail + at, sizeof(mail) - at, "\r\n\r\nthe file\r\n--x--\r\n");
		wrong_text += fzn_mail_text((const uint8_t *)mail, at, out, sizeof(out), &out_len) != 0;
		kept_n = 0;
		parts = 0;
		wrong_split += !fzn_mail_split((const uint8_t *)mail, at, keep, NULL, split, sizeof(split), &n, &parts)
		               || parts != 2u || memmem(split, n, "the file", 8u)
		               || !fzn_mail_join(split, n, fetch, NULL, joined, sizeof(joined), &j) || j != at
		               || memcmp(joined, mail, at) != 0;
		seen_len = 0;
		wrong_seen += fzn_mail_attachments_each((const uint8_t *)mail, at, attachment_seen, (void *)1) != 1u;
	}
	CHECK(wrong_text == 0u, "a file attached under a long name was shown as the mail's text");
	CHECK(wrong_split == 0u, "a file attached under a long name was not set aside, or not joined back");
	CHECK(wrong_seen == 0u, "a file attached under a long name was not listed");
}

/* THE SAME OF A Content-Type: a photo whose type is followed by more than is
 * read of it is a photo, not text. */
static void test_a_long_type_is_that_type_still(void)
{
	static uint8_t split[8192];
	static char mail[8192];
	size_t at, n = 0, parts = 0;

	at = (size_t)snprintf(mail, sizeof(mail),
	                      "Content-Type: multipart/mixed; boundary=x\r\n\r\n"
	                      "--x\r\nContent-Type: image/jpeg; name=\"%01500d.jpg\"\r\n\r\nJFIF\r\n"
	                      "--x\r\nContent-Type: text/plain\r\n\r\nthe text\r\n--x--\r\n",
	                      0);
	CHECK(fzn_mail_text((const uint8_t *)mail, at, out, sizeof(out), &out_len) && is("the text"),
	      "a photo of a long name was read as the mail's text");
	kept_n = 0;
	CHECK(fzn_mail_split((const uint8_t *)mail, at, keep, NULL, split, sizeof(split), &n, &parts) && parts == 1u
	              && !memmem(split, n, "JFIF", 4u),
	      "a photo of a long name was not set aside");
}

static void test_attachments(void)
{
	static const char photo[] =
	        "Content-Type: multipart/mixed; boundary=x\r\n\r\n"
	        "--x\r\nContent-Type: text/plain\r\n\r\nHere is the photo of the harbour.\r\n"
	        "--x\r\nContent-Type: image/jpeg; name=\"ignored.jpg\"\r\n"
	        "Content-Disposition: attachment; filename=\"C:\\\\photos\\\\harbour.jpg\"\r\n"
	        "Content-Transfer-Encoding: base64\r\n\r\n"
	        "/9j/4AAQ\r\nSkZJRg==\r\n"
	        "--x\r\nContent-Type: application/pdf; name=\"=?utf-8?Q?r=C3=A4kning.pdf?=\"\r\n\r\n"
	        "%PDF\r\n"
	        "--x\r\nContent-Type: text/plain\r\nContent-Disposition: inline;\r\n"
	        " filename*0*=iso-8859-1''%E5r;\r\n filename*1=\".txt\"\r\n"
	        "Content-Transfer-Encoding: quoted-printable\r\n\r\n"
	        "a=3Db\r\n"
	        "--x\r\nContent-Type: text/calendar; charset=utf-8\r\n"
	        "Content-Disposition: attachment; filename*=UTF-8''m%C3%B6te.ics\r\n\r\nBEGIN\r\n"
	        "--x--\r\n";
	static uint8_t split[4096], decoded[64];
	size_t n = 0, parts = 0;

	seen_len = 0;
	CHECK(fzn_mail_attachments_each(M(alt), attachment_seen, NULL) == 1u
	              && !strcmp(seen, "0:a.txt:text/plain::14:0;"),
	      "the text and the html alternative are no attachment; the file marked one is");
	seen_len = 0;
	CHECK(fzn_mail_attachments_each(M(photo), attachment_seen, NULL) == 4u
	              && !strcmp(seen, "0:harbour.jpg:image/jpeg:base64:10:0;"
	                               "1:r\xc3\xa4kning.pdf:application/pdf::4:0;"
	                               "2:\xc3\xa5r.txt:text/plain:quoted-printable:3:0;"
	                               "3:m\xc3\xb6te.ics:text/calendar::5:0;"),
	      "each named: a disposition's filename over a type's name, its directory taken off; RFC 2047 in a "
	      "name; RFC 2231 continued in Latin-1, and extended in UTF-8; decoded sizes");
	CHECK(fzn_mail_attachments_each(M(photo), attachment_seen, (void *)1) == 1u, "a walk stopped by its caller stops");
	CHECK(fzn_mail_attachments_each(M(plain), NULL, NULL) == 0u, "a plain message has none");
	{
		static const char cut[] = "Content-Type: multipart/mixed; boundary=x\r\n\r\n"
		                          "--x\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
		                          "--x\r\nContent-Type: image/jpeg; name=a.jpg\r\n\r\nJFIF";

		seen_len = 0;
		CHECK(fzn_mail_attachments_each(M(cut), attachment_seen, NULL) == 1u && !strcmp(seen, "0:a.jpg:image/jpeg::4:0;"),
		      "the photo a mail was cut in is not among its files");
	}
	kept_n = 0;
	seen_len = 0;
	CHECK(fzn_mail_split(M(photo), keep, NULL, split, sizeof(split), &n, &parts) && parts == 3u
	              && fzn_mail_attachments_each(split, n, attachment_seen, NULL) == 4u
	              && !strncmp(seen, "0:harbour.jpg:image/jpeg:base64:9999:1;", 39u),
	      "a part set aside still listed, by name, its size not known here");
	CHECK(fzn_mail_decode((const uint8_t *)"/9j/4AAQ\r\nSkZJRg==", 20u, "BASE64", decoded, sizeof(decoded)) == 10u
	              && !memcmp(decoded, "\xff\xd8\xff\xe0\x00\x10JFIF", 10u),
	      "base64 undone, in any case");
	CHECK(fzn_mail_decode((const uint8_t *)"a=3Db=\r\nc", 9u, "quoted-printable", decoded, sizeof(decoded)) == 4u
	              && !memcmp(decoded, "a=bc", 4u),
	      "quoted-printable undone");
	CHECK(fzn_mail_decode((const uint8_t *)"raw", 3u, "", decoded, 2u) == (size_t)-1
	              && fzn_mail_decode((const uint8_t *)"raw", 3u, "8bit", NULL, 0) == 3u,
	      "none: past the room refused, counted without an output");
	CHECK(fzn_mail_decode((const uint8_t *)"begin 644", 9u, "x-uuencode", NULL, 0) == (size_t)-1,
	      "an encoding not read here refused");
}

/* AN MBOX ENTRY WRITTEN, sec 1655: mboxrd, its `From ` lines quoted one
 * deeper, ended in the message's own line ending. */
static int gather(void *ctx, const uint8_t *bytes, size_t len)
{
	size_t *most = ctx;

	if (out_len + len > sizeof(out) || out_len + len > *most)
		return 0;
	memcpy(out + out_len, bytes, len);
	out_len += len;
	return 1;
}

/* A MAIL's PLACE IN A CONVERSATION, sec 1662. */
static void test_thread_ids(void)
{
	static const char refs[] = "Message-ID: <c@x>\r\nReferences: <a@x>\r\n <b@x>\r\nIn-Reply-To: <b@x>\r\n\r\nbody";
	static const char reply[] = "Message-ID: <d@x>\r\nReferences: <a@x>\r\nIn-Reply-To: <c@x> (Ann)\r\n\r\n";
	static const char none[] = "Subject: x\r\n\r\nbody";
	uint64_t self = 9, ids[FZN_MAIL_THREAD_REFS], a = 0, b = 0, c = 0, cut[2];
	size_t n = 9;
	char many[2048];
	int k, at;

	fzn_mail_thread_ids(M("Message-ID: <a@x>\r\n\r\n"), &a, ids, FZN_MAIL_THREAD_REFS, &n);
	fzn_mail_thread_ids(M("Message-ID: <b@x>\r\n\r\n"), &b, ids, FZN_MAIL_THREAD_REFS, &n);
	fzn_mail_thread_ids(M(refs), &c, ids, FZN_MAIL_THREAD_REFS, &n);
	CHECK(a && b && c && a != b && n == 2u && ids[0] == a && ids[1] == b,
	      "References read in order across a fold, an In-Reply-To ending them not added twice");
	fzn_mail_thread_ids(M(reply), &self, ids, FZN_MAIL_THREAD_REFS, &n);
	CHECK(n == 2u && ids[0] == a && ids[1] == c, "an In-Reply-To they do not end with added after them");
	fzn_mail_thread_ids(M(none), &self, ids, FZN_MAIL_THREAD_REFS, &n);
	CHECK(self == 0 && n == 0, "no Message-ID and nothing answered");
	at = snprintf(many, sizeof(many), "References:");
	for (k = 0; k < 20; k++)
		at += snprintf(many + at, sizeof(many) - (size_t)at, " <%d@x>", k);
	snprintf(many + at, sizeof(many) - (size_t)at, "\r\n\r\n");
	fzn_mail_thread_ids((const uint8_t *)many, strlen(many), &self, ids, FZN_MAIL_THREAD_REFS, &n);
	fzn_mail_thread_ids(M("Message-ID: <19@x>\r\n\r\n"), &cut[1], cut, 0, &n);
	CHECK(n == 0, "a message answering nothing answers none");
	fzn_mail_thread_ids((const uint8_t *)many, strlen(many), &self, ids, FZN_MAIL_THREAD_REFS, &n);
	CHECK(n == FZN_MAIL_THREAD_REFS && ids[FZN_MAIL_THREAD_REFS - 1u] == cut[1],
	      "past the room, the nearest kept: the last of twenty last");
}

static void test_mboxrd(void)
{
	static const char crlf[] = "From: Grace Hopper <grace@example.org>\r\n"
	                           "Date: Tue, 3 Dec 2024 09:15:00 +0100\r\n"
	                           "\r\n"
	                           "From here on\r\n"
	                           ">From there\r\n"
	                           "Fromage\r\n";
	static const char lf[] = "Return-Path: <>\n"
	                         "Subject: bounced\n"
	                         "\n"
	                         "no last line ending";
	static const char want_crlf[] = "From grace@example.org Tue Dec  3 08:15:00 2024\r\n"
	                                "From: Grace Hopper <grace@example.org>\r\n"
	                                "Date: Tue, 3 Dec 2024 09:15:00 +0100\r\n"
	                                "\r\n"
	                                ">From here on\r\n"
	                                ">>From there\r\n"
	                                "Fromage\r\n"
	                                "\r\n";
	static const char want_lf[] = "From MAILER-DAEMON Wed Dec  4 12:00:00 2024\n"
	                              "Return-Path: <>\n"
	                              "Subject: bounced\n"
	                              "\n"
	                              "no last line ending\n"
	                              "\n";
	size_t most = sizeof(out);

	out_len = 0;
	CHECK(fzn_mail_mboxrd(M(crlf), 0, gather, &most) && out_len == sizeof(want_crlf) - 1u
	              && !memcmp(out, want_crlf, out_len),
	      "its sender's address and its Date in UTC on the From line, From lines quoted, CRLF kept");
	out_len = 0;
	CHECK(fzn_mail_mboxrd(M(lf), 1733313600, gather, &most) && out_len == sizeof(want_lf) - 1u
	              && !memcmp(out, want_lf, out_len),
	      "an empty Return-Path and no From: MAILER-DAEMON; no Date: the time given; its last line ended");
	out_len = 0;
	most = 60u;
	CHECK(!fzn_mail_mboxrd(M(crlf), 0, gather, &most), "a write refused stops it");
	out_len = 0;
	most = sizeof(out);
	CHECK(fzn_mail_mboxrd(M(lf), -5, gather, &most) && !memcmp(out, "From MAILER-DAEMON Thu Jan  1 00:00:00 1970\n", 44u),
	      "a time before 1970 written as its first second");
}

/* READ WHERE IT WAS KEPT, sec 1694: `Status:` holding R. */
static void test_seen(void)
{
	static const char read_[] = "From: a@b\nStatus: RO\nSubject: x\n\nbody\n";
	static const char old[] = "From: a@b\nStatus: O\n\nStatus: R in the body\n";
	static const char none[] = "From: a@b\nX-Status: A\n\nbody\n";
	static const char folded[] = "From: a@b\nstatus:\n R\n\nbody\n";

	CHECK(fzn_mail_seen((const uint8_t *)read_, sizeof(read_) - 1u) == 1, "Status: RO read as unread");
	CHECK(fzn_mail_seen((const uint8_t *)old, sizeof(old) - 1u) == 0, "Status: O, or an R in the body, read as read");
	CHECK(fzn_mail_seen((const uint8_t *)none, sizeof(none) - 1u) == 0, "no Status read as read");
	CHECK(fzn_mail_seen((const uint8_t *)folded, sizeof(folded) - 1u) == 1, "a folded status, in any case, missed");
	{
		static const char tb_read[] = "From: a@b\nX-Mozilla-Status: 0001\nX-Mozilla-Status2: 00000000\n\nx\n";
		static const char tb_replied[] = "From: a@b\nX-Mozilla-Status: 0003\n\nx\n";
		static const char tb_new[] = "From: a@b\nX-Mozilla-Status: 0000\n\nx\n";
		static const char tb_flagged[] = "From: a@b\nX-Mozilla-Status: 0004\n\nx\n";
		static const char tb_bad[] = "From: a@b\nX-Mozilla-Status: 01\n\nx\n";

		CHECK(fzn_mail_seen((const uint8_t *)tb_read, sizeof(tb_read) - 1u) == 1
		              && fzn_mail_seen((const uint8_t *)tb_replied, sizeof(tb_replied) - 1u) == 1,
		      "Thunderbird's Read flag missed");
		CHECK(fzn_mail_seen((const uint8_t *)tb_new, sizeof(tb_new) - 1u) == 0
		              && fzn_mail_seen((const uint8_t *)tb_flagged, sizeof(tb_flagged) - 1u) == 0
		              && fzn_mail_seen((const uint8_t *)tb_bad, sizeof(tb_bad) - 1u) == 0,
		      "Thunderbird's flags without Read, or not four hex digits, read as read");
	}
	/* FLAGGED, sec 1698: X-Status F, or Thunderbird's Marked. */
	{
		static const char mutt_f[] = "From: a@b\nStatus: RO\nX-Status: AF\n\nx\n";
		static const char mutt_a[] = "From: a@b\nX-Status: A\n\nF\n";
		static const char tb_marked[] = "From: a@b\nX-Mozilla-Status: 0005\n\nx\n";

		CHECK(fzn_mail_flagged((const uint8_t *)mutt_f, sizeof(mutt_f) - 1u) == 1
		              && fzn_mail_flagged((const uint8_t *)tb_marked, sizeof(tb_marked) - 1u) == 1,
		      "a flag kept by mutt or Thunderbird missed");
		static const char tb_read_only[] = "From: a@b\nX-Mozilla-Status: 0001\n\nx\n";

		CHECK(fzn_mail_flagged((const uint8_t *)mutt_a, sizeof(mutt_a) - 1u) == 0
		              && fzn_mail_flagged((const uint8_t *)read_, sizeof(read_) - 1u) == 0
		              && fzn_mail_flagged((const uint8_t *)tb_read_only, sizeof(tb_read_only) - 1u) == 0,
		      "a mail replied to, or only read, taken as flagged");
	}
}

int main(void)
{
	test_headers();
	test_words();
	test_dates();
	test_mime();
	test_split();
	test_attachments();
	test_a_long_name_is_an_attachment_still();
	test_a_long_type_is_that_type_still();
	test_mboxrd();
	test_thread_ids();
	test_seen();
	if (failures) {
		fprintf(stderr, "mail_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("mail_test: all %d checks passed\n", checks);
	return 0;
}
