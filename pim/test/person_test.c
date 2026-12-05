/*
 * person_test -- an address-book entry, project.md sec 1621: built and
 * walked; vCard 3.0 and 4.0 read -- FN, N, EMAIL with TYPE and PREF, TEL as a
 * URI, ADR, ORG, BDAY, NOTE's escapes, CATEGORIES, and a property this build
 * does not map kept as it came; a card with no FN named from N, then ORG; a
 * 2.1 card's bare parameter, a card never ended and one with no name refused
 * and said; the round trip, vCard in, out and in again, the same entry byte
 * for byte; and a file cut at every length and mangled, in buffers of
 * exactly its length for `sancheck`.
 */
#include "../person.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                \
	do {                                                                             \
		checks++;                                                                \
		if (!(cond)) {                                                           \
			failures++;                                                      \
			fprintf(stderr, "  FAIL person_test.c:%d: %s\n", __LINE__, what); \
		}                                                                        \
	} while (0)

static int is(const uint8_t *b, size_t n, const char *want)
{
	return n == strlen(want) && (n == 0 || memcmp(b, want, n) == 0);
}

#define MAX_TAKEN 8u

static struct taken {
	uint8_t name[256], labels[512], body[8192];
	size_t name_len, labels_len, body_len;
} got[MAX_TAKEN];
static size_t n_got, n_refused;
static fzn_person_refusal_t refusals[8];

static size_t last_left_out;

static int take(void *ctx, const uint8_t *name, size_t name_len, const uint8_t *labels, size_t labels_len,
                const uint8_t *body, size_t body_len, size_t left_out)
{
	struct taken *t = &got[n_got % MAX_TAKEN];

	(void)ctx;
	last_left_out = left_out;
	n_got++;
	if (name_len > sizeof(t->name) || labels_len > sizeof(t->labels) || body_len > sizeof(t->body))
		return 0;
	memcpy(t->name, name, name_len);
	memcpy(t->labels, labels, labels_len);
	memcpy(t->body, body, body_len);
	t->name_len = name_len;
	t->labels_len = labels_len;
	t->body_len = body_len;
	return 0;
}

static void refused(void *ctx, fzn_person_refusal_t why, const uint8_t *name, size_t name_len)
{
	(void)ctx;
	(void)name;
	(void)name_len;
	refusals[n_refused % 8u] = why;
	n_refused++;
}

static void reset(void)
{
	n_got = 0;
	n_refused = 0;
}

static const char CARDS[] =
        "BEGIN:VCARD\r\n"
        "VERSION:4.0\r\n"
        "FN:Anna Svensson\r\n"
        "N:Svensson;Anna;;Dr.;\r\n"
        "EMAIL;TYPE=work;PREF=1:anna@example.org\r\n"
        "EMAIL;TYPE=home:anna\\,s@example.net\r\n"
        "TEL;VALUE=uri;TYPE=cell,voice:tel:+46-70-555-0100\r\n"
        "ADR;TYPE=home:;;Storgatan 1;Stockholm;;111 22;Sweden\r\n"
        "ORG:Example AB;Research\r\n"
        "BDAY:19800214\r\n"
        "NOTE:met at the conference\\nsecond line\r\n"
        "CATEGORIES:friends,work\\, past\r\n"
        "X-ABC;X-PARAM=\"a;b\":kept as it came\r\n"
        "PRODID:-//Example//Exporter//EN\r\n"
        "END:VCARD\r\n"
        "BEGIN:VCARD\r\n"
        "VERSION:3.0\r\n"
        "N:Berg;Erik;;;\r\n"
        "TEL;TYPE=WORK:+46 8 555 0199\r\n"
        "END:VCARD\r\n"
        "BEGIN:VCARD\r\n"
        "VERSION:3.0\r\n"
        "ORG:Acme Ltd\r\n"
        "END:VCARD\r\n";

static void test_build(void)
{
	static uint8_t scratch[1024], body[1024];
	fzn_person_builder_t b;
	fzn_person_field_t f;
	size_t len = 0;

	fzn_person_begin(&b, scratch, sizeof(scratch));
	fzn_person_add(&b, FZN_PERSON_EMAIL, 1, (const uint8_t *)"work", 4u, (const uint8_t *)"a@b.c", 5u);
	fzn_person_add(&b, FZN_PERSON_CONTACT, 0, NULL, 0u,
	               (const uint8_t *)"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", 64u);
	CHECK(fzn_person_finish(&b, body, sizeof(body), &len) && fzn_person_valid(body, len)
	              && fzn_person_count(body, len) == 2u,
	      "an entry of two fields is built");
	/* THE BYTES sec 1621 STORED, unchanged by the move to one item layout
	 * (sec 1625): version, count, then kind, pref, type and value each a
	 * u16 length and its bytes. */
	{
		static const uint8_t was[] = { 1, 0, 2, 2, 1, 0, 4, 'w', 'o', 'r', 'k', 0, 5, 'a', '@', 'b', '.', 'c', 11, 0,
			                       0, 0, 0, 64 };

		CHECK(len == sizeof(was) + 64u && memcmp(body, was, sizeof(was)) == 0,
		      "an entry is laid out byte for byte as sec 1621 stored it");
	}
	CHECK(fzn_person_field(body, len, 0, &f) && f.kind == FZN_PERSON_EMAIL && f.pref == 1u
	              && is(f.type, f.type_len, "work") && is(f.value, f.value_len, "a@b.c")
	              && fzn_person_field(body, len, 1, &f) && f.kind == FZN_PERSON_CONTACT && f.type_len == 0u
	              && !fzn_person_field(body, len, 2, &f),
	      "and walked back field by field");
	CHECK(!fzn_person_valid(body, len - 1u) && !fzn_person_valid(body, len + 1u),
	      "a body cut short, or with a byte after it, is not one");
	fzn_person_begin(&b, scratch, sizeof(scratch));
	fzn_person_add(&b, 99, 0, NULL, 0u, NULL, 0u);
	CHECK(b.failed && !fzn_person_finish(&b, body, sizeof(body), &len), "a kind that is not one fails the entry");
	fzn_person_begin(&b, scratch, 8u);
	fzn_person_add(&b, FZN_PERSON_NOTE, 0, NULL, 0u, (const uint8_t *)"far too long for eight", 22u);
	CHECK(b.failed, "a field past the scratch fails the entry, not cut");
}

static void test_vcard_in(void)
{
	fzn_person_field_t f;
	size_t i, kinds[14] = { 0 };

	reset();
	CHECK(fzn_person_from_vcard((const uint8_t *)CARDS, sizeof(CARDS) - 1u, take, NULL, refused, NULL)
	              && n_got == 3u && n_refused == 0u,
	      "three cards, three entries");
	CHECK(is(got[0].name, got[0].name_len, "Anna Svensson")
	              && got[0].labels_len == 18u && memcmp(got[0].labels, "friends\0work, past", 18u) == 0,
	      "FN is the name, CATEGORIES the labels, an escaped comma inside one");
	for (i = 0; fzn_person_field(got[0].body, got[0].body_len, i, &f); i++)
		kinds[f.kind]++;
	CHECK(i == 9u && kinds[FZN_PERSON_NAME] == 1u && kinds[FZN_PERSON_EMAIL] == 2u
	              && kinds[FZN_PERSON_PHONE] == 1u && kinds[FZN_PERSON_ADDRESS] == 1u
	              && kinds[FZN_PERSON_ORG] == 1u && kinds[FZN_PERSON_BIRTHDAY] == 1u
	              && kinds[FZN_PERSON_NOTE] == 1u && kinds[FZN_PERSON_OTHER] == 1u,
	      "nine fields: VERSION and PRODID not kept, the X- property kept");
	CHECK(fzn_person_field(got[0].body, got[0].body_len, 1, &f) && f.kind == FZN_PERSON_EMAIL && f.pref == 1u
	              && is(f.type, f.type_len, "work") && is(f.value, f.value_len, "anna@example.org")
	              && fzn_person_field(got[0].body, got[0].body_len, 2, &f)
	              && is(f.value, f.value_len, "anna,s@example.net"),
	      "EMAIL's TYPE and PREF read, its escapes read");
	CHECK(fzn_person_field(got[0].body, got[0].body_len, 3, &f) && f.kind == FZN_PERSON_PHONE
	              && is(f.type, f.type_len, "cell,voice") && is(f.value, f.value_len, "tel:+46-70-555-0100")
	              && fzn_person_field(got[0].body, got[0].body_len, 4, &f)
	              && is(f.value, f.value_len, ";;Storgatan 1;Stockholm;;111 22;Sweden"),
	      "a TEL URI and an address's seven parts kept as written");
	CHECK(fzn_person_field(got[0].body, got[0].body_len, 7, &f) && f.kind == FZN_PERSON_NOTE
	              && is(f.value, f.value_len, "met at the conference\nsecond line")
	              && fzn_person_field(got[0].body, got[0].body_len, 8, &f) && f.kind == FZN_PERSON_OTHER
	              && is(f.type, f.type_len, "X-ABC;X-PARAM=\"a;b\"") && is(f.value, f.value_len, "kept as it came"),
	      "NOTE's newline read; the X- property's head and value as they came");
	CHECK(is(got[1].name, got[1].name_len, "Erik Berg") && is(got[2].name, got[2].name_len, "Acme Ltd"),
	      "no FN: named from N's given and family, then from ORG");
}

/* vCard 2.1, AS PHONES EXPORT IT, sec 1622: bare TYPE words, PREF among them,
 * quoted-printable values with soft line breaks, a Latin-1 address, and a
 * base64 photo kept as it came. */
static const char CARD21[] =
        "BEGIN:VCARD\r\n"
        "VERSION:2.1\r\n"
        "N;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:=C3=85berg;Bj=C3=B6rn;;;\r\n"
        "FN;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:Bj=C3=B6rn =C3=85berg\r\n"
        "TEL;CELL;PREF:+46701234567\r\n"
        "TEL;HOME;VOICE:08-123456\r\n"
        "EMAIL;HOME:bjorn@example.se\r\n"
        "ADR;HOME;CHARSET=ISO-8859-1;ENCODING=QUOTED-PRINTABLE:;;Storv=E4gen 3;Ume=E5;;901 00;Sverige\r\n"
        "NOTE;ENCODING=QUOTED-PRINTABLE:first line=0D=0A=\r\n"
        "second line\r\n"
        "PHOTO;ENCODING=BASE64;JPEG:/9j/4AAQ\r\n"
        " SkZJRg==\r\n"
        "\r\n"
        "END:VCARD\r\n";

static void test_vcard_21(void)
{
	static char out[16384];
	static struct taken first;
	fzn_person_field_t f;
	size_t len = 0;

	reset();
	CHECK(fzn_person_from_vcard((const uint8_t *)CARD21, sizeof(CARD21) - 1u, take, NULL, refused, NULL)
	              && n_got == 1u && n_refused == 0u && is(got[0].name, got[0].name_len, "Bj\xc3\xb6rn \xc3\x85" "berg"),
	      "a 2.1 card is read, its quoted-printable UTF-8 name decoded");
	CHECK(fzn_person_count(got[0].body, got[0].body_len) == 7u
	              && fzn_person_field(got[0].body, got[0].body_len, 0, &f) && f.kind == FZN_PERSON_NAME
	              && is(f.value, f.value_len, "\xc3\x85" "berg;Bj\xc3\xb6rn;;;"),
	      "seven fields, N decoded");
	CHECK(fzn_person_field(got[0].body, got[0].body_len, 1, &f) && f.kind == FZN_PERSON_PHONE && f.pref == 1u
	              && is(f.type, f.type_len, "cell") && fzn_person_field(got[0].body, got[0].body_len, 2, &f)
	              && f.pref == 0u && is(f.type, f.type_len, "home,voice"),
	      "bare TYPE words read, PREF among them a preference");
	CHECK(fzn_person_field(got[0].body, got[0].body_len, 4, &f) && f.kind == FZN_PERSON_ADDRESS
	              && is(f.value, f.value_len, ";;Storv\xc3\xa4gen 3;Ume\xc3\xa5;;901 00;Sverige")
	              && fzn_person_field(got[0].body, got[0].body_len, 5, &f) && f.kind == FZN_PERSON_NOTE
	              && is(f.value, f.value_len, "first line\nsecond line"),
	      "a Latin-1 address turned to UTF-8; a soft line break joined and a CRLF a newline");
	CHECK(fzn_person_field(got[0].body, got[0].body_len, 6, &f) && f.kind == FZN_PERSON_OTHER
	              && is(f.type, f.type_len, "PHOTO;ENCODING=BASE64;JPEG") && is(f.value, f.value_len, "/9j/4AAQSkZJRg=="),
	      "a base64 photo kept as it came");
	first = got[0];
	CHECK(fzn_person_to_vcard(first.name, first.name_len, first.labels, first.labels_len, first.body, first.body_len,
	                          out, sizeof(out), &len)
	              && (reset(), fzn_person_from_vcard((const uint8_t *)out, len, take, NULL, refused, NULL)) && n_got == 1u
	              && got[0].body_len == first.body_len && memcmp(got[0].body, first.body, first.body_len) == 0,
	      "written out as 4.0 and read back, the same entry");
}

static void test_refused(void)
{
	static const char *const BAD[] = {
		"BEGIN:VCARD\r\nVERSION:2.1\r\nFN;CHARSET=SHIFT_JIS:\x93\xfa\r\nEND:VCARD\r\n",
		"BEGIN:VCARD\r\nVERSION:4.0\r\nEMAIL:\r\nEND:VCARD\r\n",
		"BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Cut off\r\n",
		"BEGIN:VCARD\r\nFN:Open\r\nBEGIN:VCARD\r\nFN:Whole\r\nEND:VCARD\r\n",
	};
	static const size_t WANT_GOT[] = { 0, 0, 0, 1 };
	size_t i;
	int all = 1;

	for (i = 0; i < 4u; i++) {
		reset();
		(void)fzn_person_from_vcard((const uint8_t *)BAD[i], strlen(BAD[i]), take, NULL, refused, NULL);
		all = all && n_got == WANT_GOT[i] && n_refused == 1u && refusals[0] == FZN_PERSON_UNPARSED;
	}
	CHECK(all, "a name in a character set not read here, a card with no name, one never ended, and one the "
	           "next begins inside: each refused and said");
}

static void test_round_trip(void)
{
	static char out[16384];
	static struct taken first[3];
	size_t i, len = 0;
	int same = 1;

	reset();
	(void)fzn_person_from_vcard((const uint8_t *)CARDS, sizeof(CARDS) - 1u, take, NULL, refused, NULL);
	memcpy(first, got, sizeof(first));
	for (i = 0; i < 3u; i++) {
		size_t before = n_got;

		if (!fzn_person_to_vcard(first[i].name, first[i].name_len, first[i].labels, first[i].labels_len,
		                         first[i].body, first[i].body_len, out, sizeof(out), &len)) {
			same = 0;
			continue;
		}
		(void)fzn_person_from_vcard((const uint8_t *)out, len, take, NULL, refused, NULL);
		same = same && n_got == before + 1u && got[before].body_len == first[i].body_len
		       && memcmp(got[before].body, first[i].body, first[i].body_len) == 0
		       && got[before].name_len == first[i].name_len
		       && memcmp(got[before].name, first[i].name, first[i].name_len) == 0
		       && got[before].labels_len == first[i].labels_len
		       && memcmp(got[before].labels, first[i].labels, first[i].labels_len) == 0;
	}
	CHECK(same && n_refused == 0u, "each entry written as vCard 4.0 and read back is the same entry, byte for byte");
	CHECK(fzn_person_to_vcard(first[0].name, first[0].name_len, first[0].labels, first[0].labels_len,
	                          first[0].body, first[0].body_len, out, sizeof(out), &len)
	              && strstr(out, "EMAIL;TYPE=work;PREF=1:anna@example.org\r\n")
	              && strstr(out, "X-ABC;X-PARAM=\"a;b\":kept as it came\r\n")
	              && strstr(out, "CATEGORIES:friends,work\\, past\r\n") && !strstr(out, "PRODID"),
	      "written as vCard writes it: parameters, an unmapped property as it came, the labels a list");
}

static uint32_t next_rand(uint32_t *seed)
{
	*seed = (*seed * 1103515245u) + 12345u;
	return (*seed >> 16) & 0x7fffu;
}

static void test_mangled(void)
{
	static const char with[] = "\r\n :;,=\"\\\0Aa";
	const size_t len = sizeof(CARDS) - 1u;
	size_t cut, i, bad = 0;
	uint32_t seed = 11u;

	for (cut = 0; cut <= len; cut++) {
		uint8_t *m = malloc(cut ? cut : 1u);

		if (!m)
			break;
		memcpy(m, CARDS, cut);
		reset();
		(void)fzn_person_from_vcard(m, cut, take, NULL, refused, NULL);
		for (i = 0; i < n_got && i < MAX_TAKEN; i++)
			bad += (size_t)(!fzn_person_valid(got[i].body, got[i].body_len));
		bad += (size_t)(n_got > 3u);
		free(m);
	}
	for (i = 0; i < 20000u; i++) {
		uint8_t *m = malloc(len);
		unsigned k, rounds = 1u + next_rand(&seed) % 4u;
		size_t j;

		if (!m)
			break;
		memcpy(m, CARDS, len);
		for (k = 0; k < rounds; k++)
			m[next_rand(&seed) % len] = (uint8_t)with[next_rand(&seed) % (sizeof(with) - 1u)];
		reset();
		(void)fzn_person_from_vcard(m, len, take, NULL, refused, NULL);
		for (j = 0; j < n_got && j < MAX_TAKEN; j++)
			bad += (size_t)(!fzn_person_valid(got[j].body, got[j].body_len));
		free(m);
	}
	CHECK(bad == 0u, "cut and mangled, every entry taken is a valid body, and no more than the cards");
}

/* ---- a type word read and written back the same, sec 1690 ---- */

static void test_type_words(void)
{
	static const char cards[] = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ann\r\nTEL;TYPE=\"cell;work\":+46 1\r\n"
	                            "TEL;TYPE=cell,,\"home,fax\",:+46 2\r\nEND:VCARD\r\n";
	static uint8_t first[8192];
	static char vcf[8192];
	size_t first_len, vcf_len = 0;

	n_got = 0;
	CHECK(fzn_person_from_vcard((const uint8_t *)cards, sizeof(cards) - 1u, take, NULL, refused, NULL) && n_got == 1u
	              && fzn_person_to_vcard(got[0].name, got[0].name_len, NULL, 0u, got[0].body, got[0].body_len, vcf,
	                                     sizeof(vcf), &vcf_len),
	      "fixture: a card with a quoted type word and an empty one");
	CHECK(strstr(vcf, "TEL;TYPE=\"cell;work\":+46 1\r\n") && strstr(vcf, "TEL;TYPE=cell,home,fax:+46 2\r\n"),
	      "a word holding ; written quoted; an empty word dropped and a comma in a word a separator");
	first_len = got[0].body_len;
	memcpy(first, got[0].body, first_len);
	n_got = 0;
	CHECK(fzn_person_from_vcard((const uint8_t *)vcf, vcf_len, take, NULL, refused, NULL) && n_got == 1u
	              && got[0].body_len == first_len && !memcmp(got[0].body, first, first_len),
	      "and read back the same entry, byte for byte (vcal_fuzz)");
}

/* ---- two entries made one, sec 1687 ---- */

static void test_merge(void)
{
	static const char cards[] =
	        "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:a@x\r\nFN:Anna Svensson\r\nEMAIL:anna@example.org\r\n"
	        "TEL:+46 8 555 01 01\r\nBDAY:19800302\r\nEND:VCARD\r\n"
	        "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:b@x\r\nFN:anna svensson\r\nEMAIL:Anna@Example.org\r\n"
	        "EMAIL:anna@work.example\r\nTEL:+46-8-5550101\r\nTEL:070 123 45 67\r\nBDAY:19810101\r\n"
	        "ORG:Acme\r\nNOTE:Met at the fair\r\nEND:VCARD\r\n";
	static uint8_t work[8192], merged[8192];
	static char vcf[8192];
	size_t merged_len = 0, vcf_len = 0;

	n_got = 0;
	CHECK(fzn_person_from_vcard((const uint8_t *)cards, sizeof(cards) - 1u, take, NULL, refused, NULL) && n_got == 2u,
	      "fixture: two cards for one person");
	CHECK(fzn_person_merge(got[0].body, got[0].body_len, got[1].body, got[1].body_len, work, sizeof(work), merged,
	                       sizeof(merged), &merged_len)
	              && fzn_person_to_vcard(got[0].name, got[0].name_len, NULL, 0u, merged, merged_len, vcf, sizeof(vcf),
	                                     &vcf_len),
	      "the two made one");
	CHECK(strstr(vcf, "UID:a@x\r\n") && !strstr(vcf, "UID:b@x") && strstr(vcf, "BDAY:19800302\r\n")
	              && !strstr(vcf, "19810101"),
	      "the kept entry's UID and birthday stand; the other's are not added beside them");
	CHECK(strstr(vcf, "EMAIL:anna@example.org\r\n") && !strstr(vcf, "Anna@Example.org")
	              && strstr(vcf, "EMAIL:anna@work.example\r\n"),
	      "an email equal in another case is not added twice; a new one is");
	CHECK(strstr(vcf, "TEL:+46 8 555 01 01\r\n") && !strstr(vcf, "+46-8-5550101") && strstr(vcf, "TEL:070 123 45 67\r\n"),
	      "a phone with the same digits is not added twice; a new one is");
	CHECK(strstr(vcf, "ORG:Acme\r\n") && strstr(vcf, "NOTE:Met at the fair\r\n"),
	      "what the kept entry did not say is taken from the other");
	CHECK(!fzn_person_merge(got[0].body, got[0].body_len, (const uint8_t *)"x", 1u, work, sizeof(work), merged,
	                        sizeof(merged), &merged_len),
	      "a body that is no entry is refused");
}

/* A PHOTO PAST AN ENTRY's BOUND, sec 1699: left out and counted, the person
 * kept; any other property that long still refuses the card. */
static int holds(const uint8_t *b, size_t n, const char *s)
{
	const size_t k = strlen(s);
	size_t i;

	for (i = 0; i + k <= n; i++)
		if (!memcmp(b + i, s, k))
			return 1;
	return 0;
}

static void test_big_photo(void)
{
	static char card[90000];
	size_t k, at;
	int i;

	for (i = 0; i < 2; i++) {
		at = (size_t)snprintf(card, sizeof(card), "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Anna\r\nTEL:+46 8 555 0100\r\n%s:",
		                      i ? "X-BIG" : "PHOTO;ENCODING=b;TYPE=JPEG");
		for (k = 0; k < 70000u; k++)
			card[at++] = 'A';
		at += (size_t)snprintf(card + at, sizeof(card) - at, "\r\nEND:VCARD\r\n");
		reset();
		last_left_out = 99;
		(void)fzn_person_from_vcard((const uint8_t *)card, at, take, NULL, refused, NULL);
		if (!i)
			CHECK(n_got == 1u && n_refused == 0u && last_left_out == 1u && got[0].body_len < 1000u
			              && holds(got[0].body, got[0].body_len, "555 0100")
			              && !holds(got[0].body, got[0].body_len, "AAAA"),
			      "a person with a photo past the bound refused, or the photo kept, or not counted");
		else
			CHECK(n_got == 0u && n_refused == 1u, "another property past the bound not refused");
	}
}

int main(void)
{
	test_big_photo();
	test_merge();
	test_type_words();
	test_build();
	test_vcard_in();
	test_vcard_21();
	test_refused();
	test_round_trip();
	test_mangled();
	if (failures) {
		fprintf(stderr, "person_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("person_test: all %d checks passed\n", checks);
	return 0;
}
