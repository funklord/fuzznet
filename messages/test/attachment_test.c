/* attachment_test -- a file sent in a conversation, its reference
 * fuzznet's, sec 794: written as `fzn:file/`, read as that or as
 * fuzzypickles' `fzp:file/`, and every name or size the format will not
 * carry refused rather than cleaned. */
#include "../attachment.h"
#include "../reply.h"
#include "../../wire/drawable.h"

#include <stdio.h>
#include <string.h>

static int failures;
static int checks;

static void check_at(int ok, int line, const char *what)
{
	checks++;
	if (!ok) {
		failures++;
		printf("  FAIL attachment_test.c:%d: %s\n", line, what);
	}
}

#define CHECK(cond, what) check_at((cond) ? 1 : 0, __LINE__, (what))

#define ROOT "0101010101010101010101010101010101010101010101010101010101010101"
#define KEY "0202020202020202020202020202020202020202020202020202020202020202"

static int parses(const char *text, fzn_attachment_t *a)
{
	return fzn_attachment_parse(text, strlen(text), a);
}

static void test_written_and_read_back(void)
{
	fzn_attachment_t a, b;
	char out[FZN_ATTACHMENT_REF_MAX + 1u];
	size_t len = 0;

	memset(&a, 0, sizeof(a));
	memset(a.root, 0x01, sizeof(a.root));
	memset(a.key, 0x02, sizeof(a.key));
	a.size = 1048576u;
	memcpy(a.name, "holiday photo.jpg", 17u);
	a.name_len = 17u;
	CHECK(fzn_attachment_format(&a, out, sizeof(out), &len)
	              && strcmp(out, "fzn:file/" ROOT "/" KEY "/1048576 holiday photo.jpg") == 0
	              && len == strlen(out),
	      "written under fzn:, its root and key in hex, the size, a space and the name");
	CHECK(parses(out, &b) && memcmp(&a, &b, sizeof(a)) == 0, "and read back as it was");
	CHECK(parses("fzp:file/" ROOT "/" KEY "/1048576 holiday photo.jpg", &b)
	              && memcmp(&a, &b, sizeof(a)) == 0,
	      "fuzzypickles' fzp: reference reads as the same file");
	CHECK(parses("fzn:file/" ROOT "/" KEY "/0 empty", &b) && b.size == 0u,
	      "an empty file is a file");
	CHECK(parses("fzn:file/" ROOT "/" KEY "/18446744073709551615 big", &b)
	              && b.size == 18446744073709551615ull,
	      "the largest size a u64 holds");
	CHECK(!fzn_attachment_format(&a, out, 40u, &len), "a room too small is refused, not cut");
}

/* WITH WORDS, sec 2290: a newline after the reference, and whatever its sender wrote. */
static void test_with_words(void)
{
	static const char REF[] = "fzn:file/" ROOT "/" KEY "/1048576 holiday photo.jpg";
	char out[700], words[520];
	fzn_attachment_t plain, a;
	size_t n;

	CHECK(parses(REF, &plain), "fixture: a reference");
	n = fzn_message_caption_write(REF, strlen(REF), "us at the lake", 14u, out, sizeof(out));
	CHECK(n == strlen(REF) + 15u && out[strlen(REF)] == '\n' && !strcmp(out + strlen(REF) + 1u, "us at the lake"),
	      "the words were not written after the reference, on a line of their own");
	CHECK(fzn_attachment_parse(out, n, &a) && memcmp(&a, &plain, sizeof(a)) == 0, "a file sent with words was not read as the file");
	CHECK(fzn_message_caption_at(out, n) == strlen(REF) + 1u && fzn_message_caption_at(REF, strlen(REF)) == strlen(REF),
	      "where a file's words begin was not told, or a file sent with none has some");
	out[2] = 'p';
	CHECK(fzn_attachment_parse(out, n, &a) && fzn_message_caption_at(out, n) == strlen(REF) + 1u,
	      "words after fuzzypickles' scheme were not read");
	/* WORDS ARE ANYBODY'S: past the longest reference, of several lines, and any bytes. */
	memset(words, 'w', sizeof(words));
	memcpy(words, "one\ntwo\x1b[31m\xe2\x80\xae\0", 17u);
	n = fzn_message_caption_write(REF, strlen(REF), words, FZN_ATTACHMENT_WORDS_MAX, out, sizeof(out));
	CHECK(n > FZN_ATTACHMENT_REF_MAX && fzn_attachment_parse(out, n, &a) && !strcmp(a.name, "holiday photo.jpg")
	              && n - fzn_message_caption_at(out, n) == FZN_ATTACHMENT_WORDS_MAX,
	      "the most words a file goes with were not read after it, or reached into its name");
	/* THE MOST THERE ARE fits an answer, whatever the file is called. */
	CHECK(43u + FZN_ATTACHMENT_REF_MAX + 1u + FZN_ATTACHMENT_WORDS_MAX == 512u, "the most words are not what a line has left");
	CHECK(fzn_message_caption_write(REF, strlen(REF), "", 0u, out, sizeof(out)) == strlen(REF) && !strcmp(out, REF),
	      "a file with no words was not its reference alone");
	CHECK(!fzn_message_caption_write(REF, strlen(REF), "ab", 2u, out, strlen(REF) + 3u)
	              && fzn_message_caption_write(REF, strlen(REF), "ab", 2u, out, strlen(REF) + 4u),
	      "the room asked for was not the line's and its NUL");
	/* ONE THAT HIDES ITS NAME, or cannot be read, is so with words too, and they are told. */
	{
		static const char HIDES[] = "fzn:file/" ROOT "/" KEY "/10 report\xe2\x80\xae" "fdp.xbap\nlook",
		                  WRONG[] = "fzn:file/" ROOT "/" KEY "/012 bill.pdf\nlook";
		fzn_attachment_hidden_t h;

		CHECK(!parses(HIDES, &a) && fzn_attachment_hidden(HIDES, strlen(HIDES), &h)
		              && !strcmp(h.name_shown, "report<U+202E>fdp.xbap")
		              && !strcmp(HIDES + fzn_message_caption_at(HIDES, strlen(HIDES)), "look"),
		      "a name that hides was not refused for it beside words, or took them in");
		CHECK(!parses(WRONG, &a) && fzn_attachment_unreadable(WRONG, strlen(WRONG))
		              && !strcmp(WRONG + fzn_message_caption_at(WRONG, strlen(WRONG)), "look"),
		      "a reference that cannot be read was not said as one beside words");
	}
	/* NO FILE, no words of one. */
	CHECK(!fzn_message_caption_at("hello\nthere", 11u) && !fzn_message_caption_at(REF, 138u)
	              && !fzn_message_caption_at("fzn:file/" ROOT "x" KEY "/1 a\nb", strlen(REF)) && !fzn_message_caption_at(NULL, 0),
	      "words of a file were found in what names none");
}

static void test_what_is_refused(void)
{
	fzn_attachment_t x;

	/* A NAME A TERMINAL WOULD ACT ON, sec 1822 (fuzzypickles' tui-picture-show):
	 * C1 as UTF-8 (U+009D, OSC), a raw C1 byte, and malformed UTF-8. */
	CHECK(!parses("fzn:file/" ROOT "/" KEY "/3 osc\xc2\x9d" "0;owned\xc2\x9cname.png", &x),
	      "a name holding U+009D was read");
	CHECK(!parses("fzn:file/" ROOT "/" KEY "/3 raw\x9b" "31mred.png", &x), "a name holding a raw 0x9b was read");
	CHECK(!parses("fzn:file/" ROOT "/" KEY "/3 cut\xc3", &x), "a name ending inside a character was read");
	CHECK(parses("fzn:file/" ROOT "/" KEY "/3 sm\xc3\xb6rg\xc3\xa5s.jpg", &x), "a name in UTF-8 was refused");
	/* A NAME THAT HIDES ITS ENDING, sec 2071 (fuzzypickles, 20261225T1436Z):
	 * U+202E turns "fdp.xbap" round to show as "pabx.pdf" beside Open; so do
	 * the marks and isolates, and what draws nothing shows two names alike. */
	CHECK(!parses("fzn:file/" ROOT "/" KEY "/10 report\xe2\x80\xae" "fdp.xbap", &x),
	      "a name holding U+202E (right-to-left override) was read");
	CHECK(!parses("fzn:file/" ROOT "/" KEY "/10 a\xe2\x80\x8f.pdf", &x), "a name holding U+200F was read");
	CHECK(!parses("fzn:file/" ROOT "/" KEY "/10 a\xe2\x81\xa7" "fdp.exe", &x), "a name holding U+2067 was read");
	CHECK(!parses("fzn:file/" ROOT "/" KEY "/10 a\xe2\x80\xaa.pdf", &x), "a name holding U+202A was read");
	CHECK(!parses("fzn:file/" ROOT "/" KEY "/10 in\xe2\x80\x8bvoice.pdf", &x),
	      "a name holding U+200B (zero-width space) was read");
	CHECK(!parses("fzn:file/" ROOT "/" KEY "/10 a\xd8\x9c.pdf", &x), "a name holding U+061C was read");
	CHECK(parses("fzn:file/" ROOT "/" KEY "/10 \xf0\x9f\x91\xa8\xe2\x80\x8d\xf0\x9f\x91\xa9.jpg", &x),
	      "a name holding an emoji joined by U+200D was refused");
	CHECK(parses("fzn:file/" ROOT "/" KEY "/10 \xd7\xa9\xd7\x9c\xd7\x95\xd7\x9d.pdf", &x),
	      "a name written right to left, in Hebrew, was refused");
	{
		fzn_attachment_t own;
		char out[FZN_ATTACHMENT_REF_MAX + 1u];
		size_t len = 0;

		memset(&own, 0, sizeof(own));
		memcpy(own.name, "report\xe2\x80\xae" "fdp.xbap", 17u);
		own.name_len = 17u;
		CHECK(!fzn_attachment_format(&own, out, sizeof(out), &len), "a name holding U+202E was written");
	}
	/* AND SAID AS ONE REFUSED, sec 2089: the reference read for its size and
	 * its name with what hides written out, where a view had shown the raw
	 * `fzn:file/...`; a name read, or a reference otherwise wrong, is none. */
	{
		fzn_attachment_hidden_t h;
		static const char REF[] = "fzn:file/" ROOT "/" KEY "/10 report\xe2\x80\xae" "fdp.xbap";

		CHECK(fzn_attachment_hidden(REF, strlen(REF), &h) && h.size == 10u
		              && !strcmp(h.name_shown, "report<U+202E>fdp.xbap") && h.name_shown_len == 22u,
		      "a reference refused for U+202E was not read as one, its sign written out");
		CHECK(fzn_attachment_hidden("fzn:file/" ROOT "/" KEY "/3 a\xc2\xad" "b",
		                            strlen("fzn:file/" ROOT "/" KEY "/3 a\xc2\xad" "b"), &h)
		              && !strcmp(h.name_shown, "a<U+00AD>b"),
		      "a soft hyphen was not written out as <U+00AD>");
		CHECK(!fzn_attachment_hidden("fzn:file/" ROOT "/" KEY "/10 report.pdf",
		                             strlen("fzn:file/" ROOT "/" KEY "/10 report.pdf"), &h),
		      "a reference that is read was said as refused");
		CHECK(!fzn_attachment_hidden("fzn:file/" ROOT "/" KEY "/01 a\xe2\x80\xae" "b",
		                             strlen("fzn:file/" ROOT "/" KEY "/01 a\xe2\x80\xae" "b"), &h)
		              && !fzn_attachment_hidden("fzn:file/" ROOT "/" KEY "/1 .a\xe2\x80\xae" "b",
		                                        strlen("fzn:file/" ROOT "/" KEY "/1 .a\xe2\x80\xae" "b"), &h),
		      "a reference wrong besides its hiding name was said as one refused for it");
		/* EVERY BYTE A SIGN, the room's worst: 32 soft hyphens, 256 bytes. */
		char many[9u + 64u + 1u + 64u + 1u + 2u + 64u + 1u];
		int n = snprintf(many, sizeof(many), "fzn:file/" ROOT "/" KEY "/1 ");
		for (int k = 0; k < 32; k++, n += 2)
			memcpy(many + n, "\xc2\xad", 2u);
		CHECK(fzn_attachment_hidden(many, (size_t)n, &h) && h.name_shown_len == FZN_ATTACHMENT_NAME_SHOWN_MAX,
		      "a name of 32 soft hyphens did not fit its room written out");
	}
	/* AND ONE REFUSED FOR ANYTHING ELSE, sec 2094 (fuzzypickles): its scheme
	 * and two whole fields, and then what is not read -- a leading zero, a
	 * path, no name -- is a file not to be had, where it was shown as its
	 * raw text; anything less, or a reference read, is not. */
	{
#define UNREADABLE(s) fzn_attachment_unreadable(s, strlen(s))
		CHECK(UNREADABLE("fzn:file/" ROOT "/" KEY "/012 bill.pdf") && UNREADABLE("fzn:file/" ROOT "/" KEY "/12 ../bill.pdf")
		              && UNREADABLE("fzn:file/" ROOT "/" KEY "/12") && UNREADABLE("fzn:file/" ROOT "/" KEY "/")
		              && UNREADABLE("fzp:file/" ROOT "/" KEY "/x"),
		      "a reference refused for its size or its name was not said as one that cannot be read");
		CHECK(!UNREADABLE("fzn:file/" ROOT "/" KEY "/10 report.pdf")
		              && !UNREADABLE("fzn:file/" ROOT "/" KEY "/10 report\xe2\x80\xae" "fdp.xbap"),
		      "a reference read, or one refused for its name hiding, was said as one that cannot be read");
		CHECK(!UNREADABLE("fzn:file/") && !UNREADABLE("fzn:file/" ROOT) && !UNREADABLE("fzn:file/" ROOT "/")
		              && !UNREADABLE("fzn:file/" ROOT "/" KEY) && !UNREADABLE("fzn:file/" ROOT "/" ROOT "0/12 a")
		              && !UNREADABLE("fzx:file/" ROOT "/" KEY "/12"),
		      "less than the scheme and two whole fields was said as a reference");
		/* LOWER CASE, as only a sender writing a reference writes it. */
#define LOWER_AB "abababababababababababababababababababababababababababababababab"
#define UPPER_AB "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"
		CHECK(UNREADABLE("fzn:file/" LOWER_AB "/" KEY "/012 a") && !UNREADABLE("fzn:file/" UPPER_AB "/" KEY "/012 a")
		              && !UNREADABLE("fzn:file/" ROOT "/" UPPER_AB "/012 a"),
		      "a field in upper case was said as a reference");
#undef LOWER_AB
#undef UPPER_AB
		/* ITS LENGTH IS THE TEXT'S: nothing past it read. */
		CHECK(!fzn_attachment_unreadable("fzn:file/" ROOT "/" KEY "/12", 9u + 64u + 1u + 64u),
		      "a field cut by the length was read past it");
#undef UNREADABLE
	}
	static const char *const BAD[] = {
		"fzn:file/",
		"fzx:file/" ROOT "/" KEY "/1 a",
		"fzn:file/" ROOT "/" KEY "/1",
		"fzn:file/" ROOT "/" KEY "/1 ",
		"fzn:file/" ROOT "/" KEY "/ a",
		"fzn:file/" ROOT "/" KEY "/01 a",
		"fzn:file/" ROOT "/" KEY "/18446744073709551616 a",
		"fzn:file/" ROOT "/" KEY "/123456789012345678901 a",
		"fzn:file/" ROOT "/" KEY "/1 ../etc",
		"fzn:file/" ROOT "/" KEY "/1 .hidden",
		"fzn:file/" ROOT "/" KEY "/1 a/b",
		"fzn:file/" ROOT "/" KEY "/1 a\\b",
		"fzn:file/" ROOT "/" KEY "/1 a\n",
		"fzn:file/" ROOT "/" KEY "/1 \nb",
		"fzn:file/" ROOT "/" KEY "/1\nb",
		"fzn:file/" ROOT "/" KEY "/1 a \nb",
		"fzn:file/" ROOT "/" KEY "\n/1 a",
		"fzn:file/" ROOT "/" KEY "/1  lead",
		"fzn:file/" ROOT "/" KEY "/1 trail ",
		"fzn:file/" ROOT "/" KEY "/1 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"fzn:file/0101/" KEY "/1 a",
		"fzn:file/" ROOT KEY "/1 a",
		"fzn:file/" ROOT "/" KEY "x1 a",
		"fzn:file/" "g101010101010101010101010101010101010101010101010101010101010101" "/" KEY
		"/1 a",
		"hello there",
	};
	fzn_attachment_t a;
	size_t i;
	int all = 1;

	for (i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++) {
		int refused = !parses(BAD[i], &a);

		if (!refused)
			printf("    taken: %s\n", BAD[i]);
		all &= refused;
	}
	CHECK(all, "a wrong scheme, a missing name, a size with a leading zero or past a u64, a "
	           "name that climbs, hides, separates, is past 64 bytes, or is followed by a "
	           "newline and nothing, and "
	           "hex that is short, missing its separator or not hex are refused");
	memset(&a, 0, sizeof(a));
	memcpy(a.name, "../x", 4u);
	a.name_len = 4u;
	{
		char out[FZN_ATTACHMENT_REF_MAX + 1u];
		size_t len = 0;

		CHECK(!fzn_attachment_format(&a, out, sizeof(out), &len) && (a.name_len = 0u, 1)
		              && !fzn_attachment_format(&a, out, sizeof(out), &len),
		      "and no name it would refuse is written, an empty one neither");
	}
}

static void test_the_suite_can_tell_pass_from_fail(void)
{
	int before = failures;

	CHECK(0, "deliberate");
	CHECK(failures == before + 1, "a failing check did not count");
	failures = before;
	checks -= 1;
}

/* A KIND BY ITS NAME, sec 1574, whatever the case of the extension; none
 * for a name with no extension, or one that is only an extension. */
static void test_a_kind_by_name(void)
{
	const char *k;

	CHECK(fzn_attachment_voice("voice-7s.opus", 13u) && fzn_attachment_voice("voice-1234s.opus", 16u)
	              && !fzn_attachment_voice("voice-s.opus", 12u) && !fzn_attachment_voice("voice-1x2s.opus", 15u)
	              && !fzn_attachment_voice("vojce-12s.opus", 14u),
	      "what a voice message is called");
	CHECK((k = fzn_attachment_kind("holiday.JPG", 11u)) && !strcmp(k, "image/jpeg"),
	      "a photograph by its extension");
	CHECK((k = fzn_attachment_kind("a.b.flac", 8u)) && !strcmp(k, "audio/flac"), "the last extension");
	CHECK((k = fzn_attachment_kind("clip.mp4x", 8u)) && !strcmp(k, "video/mp4"), "the length given, not the string's");
	CHECK(!fzn_attachment_kind("README", 6u) && !fzn_attachment_kind(".png", 4u)
	              && !fzn_attachment_kind("trailing.", 9u) && !fzn_attachment_kind("x.zzz", 5u),
	      "a kind for a name with no known extension");
}

/* A SENDER'S OWN NAME WITHOUT WHAT HIDES, sec 2086: the rule the window and
 * `file-send` share. `file-send` refused "10 report<U+202E>fdp.txt" for
 * control characters where the window sent it as "10 reportfdp.txt". */
static int unhidden_is(const char *name, const char *want)
{
	unsigned char out[128];
	const size_t k = fzn_text_unhidden((const unsigned char *)name, strlen(name), out, sizeof(out));

	return k != (size_t)-1 && k == strlen(want) && memcmp(out, want, k) == 0;
}

static void test_a_name_without_what_hides(void)
{
	CHECK(unhidden_is("10 report\xe2\x80\xae" "fdp.txt", "10 reportfdp.txt"),
	      "an override kept in a sender's own name");
	CHECK(unhidden_is("a\xe2\x80\x8f" "b\xe2\x81\xa7" "c\xe2\x80\xaa" "d\xe2\x80\x8b" ".txt", "abcd.txt"),
	      "a mark, an isolate, an embedding or a zero-width space kept");
	CHECK(unhidden_is("\xf0\x9f\x91\xa8\xe2\x80\x8d\xf0\x9f\x92\xbb.png", "\xf0\x9f\x91\xa8\xe2\x80\x8d\xf0\x9f\x92\xbb.png"),
	      "the joiner inside an emoji taken out");
	CHECK(unhidden_is("a\xe2\x80\x8d" "b.txt", "ab.txt"), "a joiner between letters kept");
	CHECK(unhidden_is("\xd7\xa9\xd7\x9c\xd7\x95\xd7\x9d.txt", "\xd7\xa9\xd7\x9c\xd7\x95\xd7\x9d.txt"),
	      "a Hebrew name changed");
	{
		unsigned char out[4];
		CHECK(fzn_text_unhidden((const unsigned char *)"report.txt", 10u, out, sizeof(out)) == (size_t)-1,
		      "a name written past its room");
	}
}

/* FITTED TO 64 BYTES, sec 2106: the window's rule, the command line's now too. */
static int fit_is(const char *in, size_t max, const char *want)
{
	char out[FZN_ATTACHMENT_NAME_MAX];
	const size_t n = fzn_attachment_name_fit(in, strlen(in), max, out, sizeof(out));

	return want ? n == strlen(want) && memcmp(out, want, n) == 0 : n == (size_t)-1;
}

static void test_a_name_fitted(void)
{
	/* THE WINDOW'S OWN CASE (conversation_view_test), the same answer. */
	static const char LONG_SV[] = "Kv\xc3\xa4ll vid sj\xc3\xb6n med familjen och hunden p\xc3\xa5 bryggan i solnedg\xc3\xa5ngen 2026.jpg";

	CHECK(fit_is("short.jpg", 64u, "short.jpg"), "a name that fits changed");
	CHECK(fit_is(LONG_SV, 64u, "Kv\xc3\xa4ll vid sj\xc3\xb6n med familjen och hunden p\xc3\xa5 bryggan i solne.jpg"),
	      "a long name not shortened at its stem as the window shortens it");
	CHECK(fit_is("PXL_20261224_031522847.PORTRAIT.ORIGINAL_EXPOSURE_BRACKETED_SEQUENCE_ok.txt", 64u,
	             "PXL_20261224_031522847.PORTRAIT.ORIGINAL_EXPOSURE_BRACKETED_.txt"),
	      "a camera's long name not shortened as the window shortens it");
	{
		char out[FZN_ATTACHMENT_NAME_MAX];
		const size_t n = fzn_attachment_name_fit(LONG_SV, sizeof(LONG_SV) - 1u, 64u, out, sizeof(out));

		CHECK(n != (size_t)-1 && n <= 64u && memcmp(out + n - 4u, ".jpg", 4u) == 0 && fzn_text_drawable((const unsigned char *)out, n),
		      "a long name is past 64 bytes, lost its extension, or cut a character");
	}
	/* WHOLE CHARACTERS: a two-byte one at the edge goes whole. */
	CHECK(fit_is("abcdefgh\xc3\xa4.txt", 12u, "abcdefgh.txt") && fit_is("abcdefgh\xc3\xa4.txt", 13u, "abcdefgh.txt")
	              && fit_is("abcdefgh\xc3\xa4.txt", 14u, "abcdefgh\xc3\xa4.txt"),
	      "a character cut in half, or one that fits dropped");
	CHECK(fit_is("abc  .d.txt", 10u, "abc.txt") || fit_is("abc  .d.txt", 10u, "abc  .d.txt") ? fit_is("abc   x.txt", 9u, "abc.txt") : 0,
	      "a shortened stem ends in a space or a dot");
	CHECK(fit_is("a.verylongextensionthatisnotone", 10u, "a.verylong"), "a long last part kept as an extension");
	CHECK(fit_is("\xff\xfe.txt", 64u, NULL) && fit_is("x.txt", 0u, NULL) && fit_is("x.txt", 65u, NULL), "what is no name fitted");
}

int main(void)
{
	test_a_name_fitted();
	test_a_name_without_what_hides();
	test_a_kind_by_name();
	test_written_and_read_back();
	test_with_words();
	test_what_is_refused();
	test_the_suite_can_tell_pass_from_fail();
	printf("attachment_test: %d checks, %d failure(s)\n", checks, failures);
	return failures == 0 ? 0 : 1;
}
