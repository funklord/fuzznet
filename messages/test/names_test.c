/* names_test -- whom a group's line names, sec 2156: the marks written and
 * read back, each that its words do not bear out refused, a reader's own names
 * put in, a name as a person types it; and the reader given noise, and marks
 * turned a byte at a time, since anybody in a group writes them. */
#include "../names.h"
#include "../reply.h"
#include "../../hex/hex.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
static int checks;

static void check_at(int ok, int line, const char *what)
{
	checks++;
	if (!ok) {
		failures++;
		printf("  FAIL names_test.c:%d: %s\n", line, what);
	}
}

#define CHECK(cond, what) check_at((cond) ? 1 : 0, __LINE__, (what))

static uint8_t anna[32], bo[32], eve[32], other_anna[32];

/* A text of WORDS and one mark as given, past what the writer would write. */
static size_t raw(char *out, size_t cap, const char *words, unsigned version, unsigned count, const unsigned (*marks)[2],
                  size_t n)
{
	size_t at = (size_t)snprintf(out, cap, "%s " FZN_MESSAGE_NAMES_SCHEME "%02x%02x", words, version, count), i, k;

	for (i = 0; i < n; i++) {
		at += (size_t)snprintf(out + at, cap - at, "%04x%02x", marks[i][0], marks[i][1]);
		for (k = 0; k < FZN_MESSAGE_NAMES_KEY_LEN; k++)
			at += (size_t)snprintf(out + at, cap - at, "%02x", anna[k]);
	}
	return at;
}

static int one(const char *words, unsigned at, unsigned len)
{
	const unsigned mark[1][2] = { { at, len } };
	fzn_message_names_t names;
	char text[1024];
	const size_t n = raw(text, sizeof(text), words, 1u, 1u, mark, 1u);
	const int read = fzn_message_names_parse(text, n, &names);

	CHECK(read ? names.n == 1u && names.words_len == strlen(words) : names.n == 0u && names.words_len == n,
	      "a text read for its marks said neither the words nor the whole of it");
	return read;
}

static void test_written_and_read(void)
{
	static const char WORDS[] = "@anna and @bo, at eight?";
	fzn_message_name_t marks[2] = { { 0, 5, { 0 } }, { 10, 3, { 0 } } };
	fzn_message_names_t names;
	char text[600], again[600];
	uint8_t id[FZN_MESSAGE_ID_LEN] = { 1 };
	size_t n, own_len = 0, r;

	memcpy(marks[0].key, anna, sizeof(marks[0].key));
	memcpy(marks[1].key, bo, sizeof(marks[1].key));
	n = fzn_message_names_write(WORDS, strlen(WORDS), marks, 2u, text, sizeof(text));
	CHECK(n == strlen(WORDS) + FZN_MESSAGE_NAMES_TAIL_LEN(2u) && !strncmp(text, WORDS, strlen(WORDS))
	              && !strncmp(text + strlen(WORDS), " fzn:names/0102000005", 21u),
	      "the words were not first and the marks after them");
	CHECK(fzn_message_names_parse(text, n, &names) && names.n == 2u && names.words_len == strlen(WORDS)
	              && names.mark[1].at == 10u && names.mark[1].len == 3u && !memcmp(names.mark[1].key, bo, 16u),
	      "the marks written were not read back");
	CHECK(fzn_message_names_user(text, n, anna) && fzn_message_names_user(text, n, bo)
	              && !fzn_message_names_user(text, n, eve) && !fzn_message_names_user(WORDS, strlen(WORDS), anna),
	      "whom a line names was not told by the key");
	/* IN A REPLY AND AN EDIT, the end of the line's own text. */
	r = fzn_message_reply_write(id, text, n, again, sizeof(again));
	CHECK(r && fzn_message_names_user(again, r, bo)
	              && !memcmp(fzn_message_own_words(again, r, &own_len), WORDS, strlen(WORDS)) && own_len == strlen(WORDS),
	      "a reply's own text was not read for its marks, or its words not told from them");
	CHECK(fzn_message_names_write(WORDS, strlen(WORDS), marks, 0, text, sizeof(text)) == strlen(WORDS) && !strcmp(text, WORDS),
	      "words that name nobody were not left as they are");
	CHECK(!fzn_message_names_write(WORDS, strlen(WORDS), marks, 2u, text, strlen(WORDS) + FZN_MESSAGE_NAMES_TAIL_LEN(2u))
	              && fzn_message_names_write(WORDS, strlen(WORDS), marks, 2u, text,
	                                         strlen(WORDS) + FZN_MESSAGE_NAMES_TAIL_LEN(2u) + 1u),
	      "the room asked for was not the text's and its NUL");
	marks[1].at = 3u;
	CHECK(!fzn_message_names_write(WORDS, strlen(WORDS), marks, 2u, text, sizeof(text)),
	      "a mark no reader would take was written");
}

/* IN THE WORDS A FILE CAME WITH, sec 2290: each mark counted from where they begin, so that
 * none is ever in the file's name. */
static void test_with_a_file(void)
{
	static const char REF[] = "fzn:file/0101010101010101010101010101010101010101010101010101010101010101/"
	                          "0202020202020202020202020202020202020202020202020202020202020202/12 @anna.jpg";
	static const char WORDS[] = "@anna by the lake";
	fzn_message_name_t mark = { 0, 5, { 0 } };
	fzn_message_names_t names;
	char marked[200], text[600], said[700];
	size_t n, at;

	memcpy(mark.key, anna, sizeof(mark.key));
	n = fzn_message_names_write(WORDS, strlen(WORDS), &mark, 1u, marked, sizeof(marked));
	at = strlen(REF) + 1u;
	n = fzn_message_caption_write(REF, strlen(REF), marked, n, text, sizeof(text));
	CHECK(n && fzn_message_names_parse(text, n, &names) && names.n == 1u && names.mark[0].at == at
	              && names.words_len == at + strlen(WORDS) && fzn_message_names_user(text, n, anna),
	      "a name in a file's words was not read there");
	n = fzn_message_names_say(text, n, NULL, NULL, said, sizeof(said));
	CHECK(n == at + strlen(WORDS) && !memcmp(said, REF, strlen(REF)) && !strcmp(said + at, WORDS),
	      "a file and its words were not said as they are without the marks");
	/* WITH NO WORDS, or marks and nothing before them, none is read. */
	n = (size_t)snprintf(text, sizeof(text), "%s%s", REF, marked + strlen(WORDS));
	CHECK(!fzn_message_names_parse(text, n, &names) && names.words_len == n, "a name was read in the name of a file");
	n = (size_t)snprintf(text, sizeof(text), "%s\n%s", REF, marked + strlen(WORDS));
	CHECK(!fzn_message_names_parse(text, n, &names), "a name was read where a file has no words");
	/* FROM THE WORDS, not from the line: the same place counted from the other is no mark. */
	{
		const unsigned right[1][2] = { { 3, 5 } }, wrong[1][2] = { { (unsigned)at + 3u, 5 } },
		               in_name[1][2] = { { (unsigned)(strlen(REF) - 9u), 5 } }, far[1][2] = { { 65535u, 5 } };

		(void)snprintf(said, sizeof(said), "%s\nhi @anna", REF);
		n = raw(text, sizeof(text), said, 1u, 1u, right, 1u);
		CHECK(fzn_message_names_parse(text, n, &names) && names.mark[0].at == at + 3u, "a mark in a file's words was refused");
		n = raw(text, sizeof(text), said, 1u, 1u, wrong, 1u);
		CHECK(!fzn_message_names_parse(text, n, &names), "a mark counted from the line's beginning was taken");
		n = raw(text, sizeof(text), said, 1u, 1u, in_name, 1u);
		CHECK(!fzn_message_names_parse(text, n, &names), "a mark in a file's name was taken");
		n = raw(text, sizeof(text), said, 1u, 1u, far, 1u);
		CHECK(!fzn_message_names_parse(text, n, &names), "a mark past a file's words was taken");
	}
}

/* WHAT A STRANGER MAY SEND: each is the words it came as, and no mark. */
static void test_not_borne_out(void)
{
	static const unsigned TWICE[2][2] = { { 0, 5 }, { 3, 3 } }, BACK[2][2] = { { 6, 5 }, { 0, 5 } };
	fzn_message_names_t names;
	unsigned many[FZN_MESSAGE_NAMES_MAX + 1u][2];
	char text[1400], words[64] = "";
	size_t n, i;

	CHECK(one("@anna, hi", 0, 5), "a mark borne out by the words was refused");
	CHECK(one("hi @anna", 3, 5), "a mark at the words' end was refused");
	CHECK(!one("hi @anna", 3, 6), "a mark past the words' end was taken");
	CHECK(!one("hi @anna", 200, 5), "a mark outside the words was taken");
	CHECK(!one("hi @anna", 2, 5) && !one("hi anna.", 3, 4), "a mark at no @ was taken");
	CHECK(!one("hi @anna", 3, 0) && !one("hi @anna", 3, 1), "a mark of no name was taken");
	/* @zo\xc3\xab, its last letter two bytes. */
	CHECK(one("hi @zo\xc3\xab", 3, 5) && !one("hi @zo\xc3\xab", 3, 4), "a mark ended inside a letter");
	n = raw(text, sizeof(text), "@anna @bo x", 1u, 2u, TWICE, 2u);
	CHECK(!fzn_message_names_parse(text, n, &names), "a mark inside another was taken");
	n = raw(text, sizeof(text), "@anna @anna", 1u, 2u, BACK, 2u);
	CHECK(!fzn_message_names_parse(text, n, &names), "marks out of their order were taken");
	n = raw(text, sizeof(text), "@anna", 2u, 1u, TWICE, 1u);
	CHECK(!fzn_message_names_parse(text, n, &names), "marks of another version were taken");
	n = raw(text, sizeof(text), "@anna", 1u, 2u, TWICE, 1u);
	CHECK(!fzn_message_names_parse(text, n, &names), "fewer marks than said were taken");
	n = raw(text, sizeof(text), "@anna @bo", 1u, 1u, TWICE, 2u);
	CHECK(!fzn_message_names_parse(text, n, &names), "more marks than said were taken");
	n = raw(text, sizeof(text), "@anna", 1u, 0u, TWICE, 0u);
	CHECK(!fzn_message_names_parse(text, n, &names), "no mark was taken as marks");
	for (i = 0; i < FZN_MESSAGE_NAMES_MAX + 1u; i++) {
		many[i][0] = (unsigned)(3u * i);
		many[i][1] = 2u;
		strcat(words, "@a ");
	}
	n = raw(text, sizeof(text), words, 1u, FZN_MESSAGE_NAMES_MAX, (const unsigned(*)[2])many, FZN_MESSAGE_NAMES_MAX);
	CHECK(fzn_message_names_parse(text, n, &names) && names.n == FZN_MESSAGE_NAMES_MAX, "as many as a line names were refused");
	n = raw(text, sizeof(text), words, 1u, FZN_MESSAGE_NAMES_MAX + 1u, (const unsigned(*)[2])many, FZN_MESSAGE_NAMES_MAX + 1u);
	CHECK(!fzn_message_names_parse(text, n, &names), "more than a line names were taken");
	/* ONE SPELLING, at the end, after a space. */
	n = raw(text, sizeof(text), "@anna", 1u, 1u, TWICE, 1u);
	text[n] = ' ';
	CHECK(!fzn_message_names_parse(text, n + 1u, &names) && names.words_len == n + 1u, "marks before the end were taken");
	text[5] = '\n';
	CHECK(!fzn_message_names_parse(text, n, &names), "marks on a line of their own were taken");
	text[5] = ' ';
	for (i = 6u; i < n; i++)
		if (text[i] >= 'a' && text[i] <= 'f' && i > 16u) {
			text[i] = (char)(text[i] - 'a' + 'A');
			break;
		}
	CHECK(i < n && !fzn_message_names_parse(text, n, &names), "marks in upper case were taken");
}

static size_t my_name(void *ctx, const uint8_t key[FZN_MESSAGE_NAMES_KEY_LEN], const char *as, size_t as_len, char *out,
                      size_t cap)
{
	const char *name = !memcmp(key, anna, FZN_MESSAGE_NAMES_KEY_LEN) ? (const char *)ctx : NULL;

	if (!name)
		return as_len == 2u ? fzn_message_name_unknown(key, as, as_len, out, cap) : 0u;
	if (strlen(name) >= cap)
		return cap;
	memcpy(out, name, strlen(name));
	return strlen(name);
}

static void test_said_by_the_reader(void)
{
	static const char WORDS[] = "hi @anna and @bo!";
	fzn_message_name_t marks[2] = { { 3, 5, { 0 } }, { 13, 3, { 0 } } };
	char text[600], out[64], small[14], mum[] = "Mum", longer[] = "somebody of a very long name indeed";
	size_t n;

	memcpy(marks[0].key, anna, sizeof(marks[0].key));
	memcpy(marks[1].key, bo, sizeof(marks[1].key));
	n = fzn_message_names_write(WORDS, strlen(WORDS), marks, 2u, text, sizeof(text));
	CHECK(fzn_message_names_say(text, n, my_name, mum, out, sizeof(out)) == 27u && !strcmp(out, "hi @Mum and @bo (b0b0b0b0)!"),
	      "a name was not the reader's own, or one it has none for not said with its key");
	CHECK(fzn_message_names_say(text, n, NULL, NULL, out, sizeof(out)) == strlen(WORDS) && !strcmp(out, WORDS),
	      "the words were not said without their marks");
	CHECK(fzn_message_names_say(text, n, my_name, longer, out, 40u) == strlen(WORDS) && !strcmp(out, WORDS),
	      "names too long for the room did not leave the words as written");
	CHECK(fzn_message_names_say(text, n, my_name, longer, small, sizeof(small)) == 13u && !strcmp(small, "hi @anna and "),
	      "words too long for the room were not cut");
	{
		const size_t by_key = fzn_message_name_unknown(bo, "b0b0b0b0b0b0b0b0", 16u, out, sizeof(out));

		CHECK(by_key == 16u && fzn_message_name_unknown(bo, "a1a1a1a1a1a1a1a1", 16u, out, sizeof(out)) == 27u,
		      "one called by the key was given its digits twice, or by another's key not given them");
	}
	CHECK(fzn_message_names_say("plain words", 11u, my_name, mum, out, sizeof(out)) == 11u && !strcmp(out, "plain words"),
	      "a line that names nobody was not said as it is");
}

static char turned_room[600];

static void test_as_typed(void)
{
	const fzn_message_person_t people[] = { { "Anna", 4u, anna },         { "Anna Lind", 9u, eve },
		                                { "bo", 2u, bo },             { "zo\xc3\xab", 4u, other_anna } };
	const fzn_message_person_t twins[] = { { "Anna", 4u, anna }, { "Anna", 4u, other_anna }, { "bo", 2u, bo } };
	const uint8_t *chosen[] = { other_anna, bo, anna };
	fzn_message_name_t out[4];
	const char *t = "@anna, @Anna Lind (@bo) and @zo\xc3\xab";
	size_t n = fzn_message_names_find(t, strlen(t), people, 4u, NULL, 0, out, 4u);

	CHECK(n == 4u && out[0].at == 0 && out[0].len == 5u && !memcmp(out[0].key, anna, 16u) && out[1].len == 10u
	              && !memcmp(out[1].key, eve, 16u) && !memcmp(out[2].key, bo, 16u) && !memcmp(out[3].key, other_anna, 16u),
	      "names typed were not found, the longest that fits and whatever its case");
	t = "me@bo.se @bob @bo-lisa @bo_x @anna-";
	n = fzn_message_names_find(t, strlen(t), people, 4u, NULL, 0, out, 4u);
	CHECK(n == 1u && out[0].at == 29u, "an address, or a word that only begins as a name, named somebody");
	t = "@Anna @bo @Anna @Anna";
	CHECK(fzn_message_names_find(t, strlen(t), twins, 3u, NULL, 0, out, 4u) == 1u && !memcmp(out[0].key, bo, 16u),
	      "a name two have stood for one nobody chose");
	n = fzn_message_names_find(t, strlen(t), twins, 3u, chosen, 3u, out, 4u);
	CHECK(n == 4u && !memcmp(out[0].key, other_anna, 16u) && !memcmp(out[2].key, anna, 16u) && !memcmp(out[3].key, anna, 16u),
	      "a name two have was not whoever was chosen for it, in turn");
	{
		char marked[600], many[40] = "";

		n = fzn_message_names_mark("hi @bo", 6u, twins, 3u, NULL, 0, marked, sizeof(marked));
		CHECK(n == 6u + FZN_MESSAGE_NAMES_TAIL_LEN(1u) && fzn_message_names_user(marked, n, bo)
		              && fzn_message_names_mark("hi bo", 5u, twins, 3u, NULL, 0, marked, sizeof(marked)) == 5u
		              && !fzn_message_names_mark("hi @bo", 6u, twins, 3u, NULL, 0, marked, 40u),
		      "words were not sent with whom they name, or were with no room for it");
		while (strlen(many) < 32u)
			strcat(many, "@bo ");
		CHECK(fzn_message_names_mark(many, strlen(many), twins, 3u, NULL, 0, marked, sizeof(marked)) != 0u,
		      "eight names were refused");
		strcpy(marked, "@bo @bo @bo @bo @bo @bo @bo @bo @bo @bo @bo");
		CHECK(!fzn_message_names_mark(marked, strlen(marked), twins, 3u, NULL, 0, turned_room, sizeof(turned_room)),
		      "more names than a line carries were sent");
	}
	CHECK(fzn_message_names_find(t, strlen(t), twins, 3u, chosen, 3u, out, 1u) == 4u, "how many there are was cut with the room");
}

/* WHAT IS READ HOLDS, whatever the bytes: every mark inside the words, in
 * order, at an @ and between letters; in a room of exactly the text's length,
 * for a sanitizer to see a read past it. */
static void holds(const char *text, size_t len, size_t *taken)
{
	fzn_message_names_t names;
	char *exact = malloc(len ? len : 1u), out[700], mum[] = "M";
	size_t i, from = 0, said;
	int ok = 1;

	if (!exact)
		return;
	memcpy(exact, text, len);
	if (fzn_message_names_parse(exact, len, &names)) {
		(*taken)++;
		ok = names.n >= 1u && names.n <= FZN_MESSAGE_NAMES_MAX && names.words_len < len;
		for (i = 0; ok && i < names.n; i++) {
			const size_t at = names.mark[i].at, end = at + names.mark[i].len;

			ok = at >= from && end <= names.words_len && end >= at + 2u && exact[at] == '@'
			     && (end == names.words_len || ((unsigned char)exact[end] & 0xc0u) != 0x80u);
			from = end;
		}
	} else {
		ok = names.n == 0u && names.words_len == len;
	}
	said = fzn_message_names_say(exact, len, my_name, mum, out, sizeof(out));
	CHECK(ok && said < sizeof(out) && out[said] == '\0', "marks were read that the words do not bear out");
	(void)fzn_message_names_user(exact, len, anna);
	free(exact);
}

static void test_noise(void)
{
	static const char WORDS[] = "@anna och @bo, \xc3\xa5tta p\xc3\xa5 @\xc3\x85sa?";
	static const char SIGNS[] = "@ 0123456789abcdef/:fznames\xc3\xa5\n";
	fzn_message_name_t marks[3] = { { 0, 5, { 0 } }, { 10, 3, { 0 } }, { 25, 5, { 0 } } };
	char text[600], turned[600];
	unsigned long x = 2156u;
	size_t n, i, k, taken = 0;

	n = fzn_message_names_write(WORDS, strlen(WORDS), marks, 3u, text, sizeof(text));
	CHECK(n != 0u, "the line to turn was not written");
	/* EACH BYTE TURNED to every other, and the line cut at every length. */
	for (i = 0; i < n; i++)
		for (k = 0; k < 256u; k++) {
			memcpy(turned, text, n);
			turned[i] = (char)k;
			holds(turned, n, &taken);
		}
	CHECK(taken > n, "no turned line was read at all, so nothing was judged");
	for (i = 0; i <= n; i++)
		holds(text, i, &taken);
	/* NOISE of what marks are made of, half of it after a true head. */
	for (i = 0; i < 200000u; i++) {
		size_t len, keep = i & 1u ? strlen(WORDS) + 11u : 0u;

		x = x * 1103515245u + 12345u;
		len = keep + (x >> 16) % (sizeof(text) - keep - 1u);
		memcpy(turned, text, keep);
		for (k = keep; k < len; k++) {
			x = x * 1103515245u + 12345u;
			turned[k] = keep ? "0123456789abcdef"[(x >> 16) & (x >> 20 & 1u ? 15u : 1u)]
			                 : SIGNS[(x >> 16) % (sizeof(SIGNS) - 1u)];
		}
		holds(turned, len, &taken);
	}
}

int main(void)
{
	memset(anna, 0xa1, sizeof(anna));
	memset(bo, 0xb0, sizeof(bo));
	memset(eve, 0xe5, sizeof(eve));
	memset(other_anna, 0xa2, sizeof(other_anna));
	test_written_and_read();
	test_with_a_file();
	test_not_borne_out();
	test_said_by_the_reader();
	test_as_typed();
	test_noise();
	if (failures) {
		printf("names_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("names_test: all %d checks passed\n", checks);
	return 0;
}
