/*
 * A fuzz harness for a file sent in a conversation, `messages/attachment.c`:
 * sec 689's journey 2, 1:1 chat, the input sec 794 added to it. The
 * reference rides a line's text, so a contact writes it, and every client
 * that shows an attachment reads it through `fzn_attachment_parse`.
 *
 * THE CLAIMS, from attachment.h: a reference is whole or it is refused; a
 * name it gives is one a client may show and save under -- 1 to 64 bytes,
 * no `/` or `\`, no control byte, no leading dot, no space at either end;
 * and a file has one spelling, save the scheme fuzzypickles wrote and the
 * case of the hex.
 *
 * Each case makes a random attachment -- its name drawn from every character
 * the rules allow, in UTF-8 of every length (sec 1822) -- formats it, and bends the text with
 * even odds: bits flipped, cut short, grown, a slice repeated or two bytes
 * swapped. Every parse reads a copy that ends where a page no process may
 * read begins, so a read one byte past the end faults in any build, not
 * only one under the sanitizer -- `make test` runs none.
 *
 * THE PROPERTIES:
 *   1. ROUND TRIP: a formatted reference parses back as the attachment it
 *      was made from, and so does the same under `fzp:` with its hex in
 *      either case.
 *   2. ONE SPELLING: a bent text that parses is exactly what formatting its
 *      parse writes, once its scheme is read as `fzn:` and its hex as lower
 *      case. Formatting refuses a name the rules forbid, so this also holds
 *      every parsed name to them.
 *   3. WORDS, sec 2290: half the files go with some, of any bytes. They read
 *      back as they were written and take nothing from the file, and both
 *      properties above hold with them there.
 *
 * FLOORS: a run in which no bent text parsed, or none was refused, has not
 * tested what it claims.
 */

#include "../attachment.h"
#include "../reply.h"
#include "../../wire/drawable.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define FUZZ_DEFAULT_CASES 20000u
#define FUZZ_MIN_CASES 2000u

/* Where the two hex fields lie: after "fzn:file/", and after the first and
 * its "/". */
#define ROOT_AT 9u
#define KEY_AT (ROOT_AT + 2u * FZN_ATTACHMENT_ROOT_LEN + 1u)
#define HEX_END (KEY_AT + 2u * FZN_ATTACHMENT_KEY_LEN)

static int failures;

static void fail(const char *what, unsigned long c)
{
	failures++;
	if (failures <= 10)
		fprintf(stderr, "  FAIL attachment_fuzz.c: case %lu: %s\n", c, what);
}

static uint64_t state = 0x6a09e667f3bcc909ull;

static uint64_t next(void)
{
	state ^= state << 13;
	state ^= state >> 7;
	state ^= state << 17;
	return state;
}

/* ONE CHARACTER A NAME MAY HOLD, sec 1822's rule: printable ASCII but `/`
 * and `\`, or UTF-8 from U+00A0 on -- two, three and four bytes, never a
 * surrogate or C1, nor one that draws nothing or turns the writing
 * (sec 2071) -- its bytes into `out`; how many. */
static size_t name_char(unsigned char out[4])
{
	for (;;) {
		const uint64_t r = next();
		uint32_t cp;

		switch (r % 5u) {
		case 0:
		case 1: {
			const unsigned char c = (unsigned char)(0x20u + (r >> 8) % 95u);

			if (c == '/' || c == '\\')
				continue;
			out[0] = c;
			return 1;
		}
		case 2:
			cp = 0xa0u + (uint32_t)((r >> 8) % (0x800u - 0xa0u));
			if (fzn_cp_unseen(cp))
				continue;
			out[0] = (unsigned char)(0xc0u | (cp >> 6));
			out[1] = (unsigned char)(0x80u | (cp & 0x3fu));
			return 2;
		case 3:
			cp = 0x800u + (uint32_t)((r >> 8) % (0x10000u - 0x800u));
			if (cp >= 0xd800u && cp <= 0xdfffu)
				continue;
			if (fzn_cp_unseen(cp))
				continue;
			out[0] = (unsigned char)(0xe0u | (cp >> 12));
			out[1] = (unsigned char)(0x80u | ((cp >> 6) & 0x3fu));
			out[2] = (unsigned char)(0x80u | (cp & 0x3fu));
			return 3;
		default:
			cp = 0x10000u + (uint32_t)((r >> 8) % (0x110000u - 0x10000u));
			if (fzn_cp_unseen(cp))
				continue;
			out[0] = (unsigned char)(0xf0u | (cp >> 18));
			out[1] = (unsigned char)(0x80u | ((cp >> 12) & 0x3fu));
			out[2] = (unsigned char)(0x80u | ((cp >> 6) & 0x3fu));
			out[3] = (unsigned char)(0x80u | (cp & 0x3fu));
			return 4;
		}
	}
}

static void make(fzn_attachment_t *a)
{
	unsigned char c[4];
	size_t i, n, target;

	memset(a, 0, sizeof(*a));
	for (i = 0; i < FZN_ATTACHMENT_ROOT_LEN; i++)
		a->root[i] = (uint8_t)next();
	for (i = 0; i < FZN_ATTACHMENT_KEY_LEN; i++)
		a->key[i] = (uint8_t)next();
	a->size = next() >> (next() % 64u);
	target = 1u + (size_t)(next() % FZN_ATTACHMENT_NAME_MAX);
	/* WHOLE CHARACTERS to the length drawn: no leading dot or space, no
	 * trailing space, and at least one. */
	do {
		n = name_char(c);
	} while (c[0] == '.' || c[0] == ' ' || n > target);
	memcpy(a->name, c, n);
	a->name_len = n;
	while (a->name_len < target) {
		n = name_char(c);
		if (a->name_len + n > target)
			break;
		memcpy(a->name + a->name_len, c, n);
		a->name_len += n;
	}
	while (a->name[a->name_len - 1u] == ' ')
		a->name_len--;
	a->name[a->name_len] = '\0';
}

static int same(const fzn_attachment_t *a, const fzn_attachment_t *b)
{
	return memcmp(a->root, b->root, sizeof(a->root)) == 0
	       && memcmp(a->key, b->key, sizeof(a->key)) == 0 && a->size == b->size
	       && a->name_len == b->name_len && memcmp(a->name, b->name, a->name_len) == 0
	       && b->name[b->name_len] == '\0';
}

#define TEXT_MAX (FZN_ATTACHMENT_REF_MAX + 1u + FZN_ATTACHMENT_WORDS_MAX + 16u)

/* Parse `len` bytes copied to end where an unreadable page begins. */
static char *guarded_end;

static int parse_exact(const char *text, size_t len, fzn_attachment_t *out)
{
	memcpy(guarded_end - len, text, len);
	return fzn_attachment_parse(guarded_end - len, len, out);
}

static size_t caption_exact(const char *text, size_t len)
{
	memcpy(guarded_end - len, text, len);
	return fzn_message_caption_at(guarded_end - len, len);
}

static void guard(void)
{
	long page = sysconf(_SC_PAGESIZE);
	char *map;

	if (page <= 0 || (size_t)page < TEXT_MAX)
		abort();
	map = mmap(NULL, 2u * (size_t)page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
	           -1, 0);
	if (map == MAP_FAILED || mprotect(map + page, (size_t)page, PROT_NONE) != 0)
		abort();
	guarded_end = map + page;
}

/* As line_fuzz's bend, over a text: never returns it unchanged. */
static size_t bend(char *b, size_t len, size_t cap)
{
	static char was[TEXT_MAX];
	size_t k, i, j;
	char t;

	memcpy(was, b, len);
	switch (next() % 5u) {
	case 1:
		if (len)
			return (size_t)(next() % len);
		break;
	case 2:
		if (len < cap) {
			for (k = 1u + next() % 8u; k > 0u && len < cap; k--)
				b[len++] = (char)next();
			return len;
		}
		break;
	case 3:
		if (len >= 8u) {
			i = next() % (len - 4u);
			for (j = 0; j < 4u && i + j + 4u < len && b[i + j] == b[i + j + 4u]; j++)
				;
			if (j < 4u && i + j + 4u < len) {
				memmove(b + i + 4u, b + i, len - i - 4u);
				return len;
			}
		}
		break;
	case 4:
		if (len >= 2u) {
			i = next() % len;
			j = next() % len;
			if (b[i] != b[j]) {
				t = b[i];
				b[i] = b[j];
				b[j] = t;
				return len;
			}
		}
		break;
	default:
		break;
	}
	for (k = 1u + next() % 2u; k > 0u && len; k--)
		b[next() % len] ^= (char)(1u << (next() % 8u));
	if (len && memcmp(b, was, len) == 0)
		b[next() % len] ^= 0x01;
	return len;
}

/* `text` as fuzznet writes it: `fzn:` for `fzp:`, the hex in lower case. */
static void canonical(char *text, size_t len)
{
	size_t i;

	if (len >= 3u && memcmp(text, "fzp", 3u) == 0)
		text[2] = 'n';
	for (i = ROOT_AT; i < HEX_END && i < len; i++)
		if (text[i] >= 'A' && text[i] <= 'F')
			text[i] = (char)(text[i] - 'A' + 'a');
}

int main(int argc, char **argv)
{
	static char text[TEXT_MAX], bent[TEXT_MAX];
	static char again[TEXT_MAX], ref[FZN_ATTACHMENT_REF_MAX + 1u];
	unsigned long cases = FUZZ_DEFAULT_CASES, c;
	unsigned long bent_parsed = 0, bent_refused = 0, worded = 0, bent_worded = 0;

	if (argc > 1)
		cases = strtoul(argv[1], NULL, 10);
	if (cases < FUZZ_MIN_CASES)
		cases = FUZZ_MIN_CASES;
	guard();

	for (c = 0; c < cases; c++) {
		fzn_attachment_t a, back;
		char words[FZN_ATTACHMENT_WORDS_MAX];
		size_t len = 0, again_len = 0, n, i, words_len = 0, at;

		make(&a);
		if (!fzn_attachment_format(&a, ref, sizeof(ref), &len)) {
			fail("an attachment the rules allow did not format", c);
			continue;
		}
		/* WITH WORDS as often as not, sec 2290: any bytes at all. */
		if (next() & 1u)
			words_len = 1u + (size_t)(next() % sizeof(words));
		for (i = 0; i < words_len; i++)
			words[i] = (char)next();
		at = len;
		len = fzn_message_caption_write(ref, len, words, words_len, text, sizeof(text));
		if (len != at + (words_len ? 1u + words_len : 0u))
			fail("the words a file goes with were not written after it", c);
		at = words_len ? at + 1u : len;
		worded += words_len != 0u;
		if (caption_exact(text, len) != at || memcmp(text + at, words, words_len) != 0)
			fail("a file's words do not read back as they were written", c);
		if (!parse_exact(text, len, &back) || !same(&a, &back))
			fail("a formatted reference does not parse back as its attachment", c);

		/* FUZZYPICKLES' SCHEME, and the hex in either case. */
		memcpy(bent, text, len);
		bent[2] = 'p';
		for (i = ROOT_AT; i < HEX_END; i++)
			if (bent[i] >= 'a' && bent[i] <= 'f' && (next() & 1u))
				bent[i] = (char)(bent[i] - 'a' + 'A');
		if (!parse_exact(bent, len, &back) || !same(&a, &back))
			fail("an fzp: reference with upper-case hex does not parse as its attachment", c);

		/* BENT. */
		memcpy(bent, text, len);
		n = bend(bent, len, sizeof(bent));
		if (!parse_exact(bent, n, &back)) {
			bent_refused++;
			continue;
		}
		bent_parsed++;
		at = caption_exact(bent, n);
		bent_worded += at < n;
		canonical(bent, n);
		if (!at || !fzn_attachment_format(&back, ref, sizeof(ref), &again_len)
		    || !(again_len = fzn_message_caption_write(ref, again_len, bent + at, n - at, again, sizeof(again))))
			fail("a bent reference parsed to a name the rules forbid", c);
		else if (again_len != n || memcmp(again, bent, n) != 0)
			fail("a bent reference parsed that is not the one spelling of its parse", c);
	}

	if (bent_parsed == 0u)
		fail("no bent reference parsed: one spelling was never asked of one", cases);
	if (worded == 0u || bent_worded == 0u)
		fail("no file with words was read, whole or bent", cases);
	if (bent_refused == 0u)
		fail("no bent reference was refused", cases);
	printf("attachment_fuzz: %lu cases, %lu bent parsed, %lu bent refused, %d failure(s)\n",
	       cases, bent_parsed, bent_refused, failures);
	return failures ? 1 : 0;
}
