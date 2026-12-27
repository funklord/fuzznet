/* contact_test -- the contact list: names, one name per key, rename, remove,
 * order and bound, over `persist/`'s seam in memory. sec 435. */

#include "../contact.h"
#include "../../state/setting.h"

#include <stdio.h>
#include <string.h>

static int failures;
static int checks;

static void check_at(int ok, int line, const char *what)
{
	checks++;
	if (ok)
		return;
	failures++;
	fprintf(stderr, "  FAIL contact_test.c:%d: %s\n", line, what);
}

#define CHECK(cond, what) check_at((cond) ? 1 : 0, __LINE__, what)

#define MEM_ROWS 3100u

struct row {
	int used;
	fzn_persist_slot_t slot;
	uint8_t subject[FZN_PUBKEY_LEN];
	uint8_t bytes[2200];
	size_t len;
};

static struct row rows[MEM_ROWS];
static int no_list;

static struct row *find(fzn_persist_slot_t slot, const uint8_t *subject)
{
	size_t i;

	for (i = 0; i < MEM_ROWS; i++)
		if (rows[i].used && rows[i].slot == slot && subject
		    && memcmp(rows[i].subject, subject, FZN_PUBKEY_LEN) == 0)
			return &rows[i];
	return NULL;
}

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                    size_t cap, size_t *len)
{
	struct row *r = find(slot, subject);

	(void)ctx;
	if (!r || r->len > cap)
		return 0;
	memcpy(out, r->bytes, r->len);
	*len = r->len;
	return 1;
}

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                    const uint8_t *bytes, size_t len)
{
	struct row *r = find(slot, subject);
	size_t i;

	(void)ctx;
	for (i = 0; !r && i < MEM_ROWS; i++)
		if (!rows[i].used)
			r = &rows[i];
	if (!r || !subject || len > sizeof(r->bytes))
		return 0;
	r->used = 1;
	r->slot = slot;
	memcpy(r->subject, subject, FZN_PUBKEY_LEN);
	memcpy(r->bytes, bytes, len);
	r->len = len;
	return 1;
}

static int mem_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max, size_t *count)
{
	size_t i, n = 0;

	(void)ctx;
	if (no_list)
		return 0;
	for (i = 0; i < MEM_ROWS; i++)
		if (rows[i].used && rows[i].slot == slot) {
			if (n == max)
				return 0;
			memcpy(out + (n * FZN_PUBKEY_LEN), rows[i].subject, FZN_PUBKEY_LEN);
			n++;
		}
	*count = n;
	return 1;
}

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	struct row *r = find(slot, subject);

	(void)ctx;
	if (r)
		r->used = 0;
	return 1;
}

static const fzn_persist_ops_t OPS = { mem_load, mem_save, mem_list, mem_remove, NULL, NULL, NULL };

static uint8_t only[FZN_PUBKEY_LEN];
static int only_one(void *ctx, const uint8_t key[FZN_PUBKEY_LEN]) { return memcmp(ctx, key, FZN_PUBKEY_LEN) == 0; }
static const uint8_t *got_key(const fzn_persist_ops_t *ops, size_t which)
{
	static uint8_t keys[2][FZN_PUBKEY_LEN];
	size_t n = 0;

	(void)fzn_contact_named(ops, "alice", 5u, NULL, keys, 2u, &n);
	return keys[which];
}

static void key_of(uint8_t k, uint8_t out[FZN_PUBKEY_LEN])
{
	memset(out, k, FZN_PUBKEY_LEN);
}

int main(void)
{
	static fzn_contact_t all[3100];
	uint8_t a[FZN_PUBKEY_LEN], b[FZN_PUBKEY_LEN], c[FZN_PUBKEY_LEN];
	fzn_contact_t got;
	size_t n = 0, i;
	int ok = 1;

	key_of(0xaa, a);
	key_of(0xbb, b);
	key_of(0xcc, c);

	/* ---- names */
	{
		char nth[FZN_CONTACT_NAME_MAX];
		size_t named = fzn_contact_name_nth("bob", 3u, 1u, nth);

		CHECK(named == 3u && memcmp(nth, "bob", 3u) == 0, "the first of a name keeps it");
		named = fzn_contact_name_nth("bob", 3u, 2u, nth);
		CHECK(named == 5u && memcmp(nth, "bob_2", 5u) == 0, "the second is name_2");
		named = fzn_contact_name_nth("abcdefghijklmnopqrstuvwxyz012345", 32u, 12u, nth);
		CHECK(named == 32u && memcmp(nth + 29, "_12", 3u) == 0 && fzn_contact_name_ok(nth, named),
		      "a name at its limit is cut to fit, and is still a name");
		CHECK(fzn_contact_name_nth("bob", 3u, 0u, nth) == 0u
		              && fzn_contact_name_nth("b\tb", 3u, 2u, nth) == 0u,
		      "no nth, or no name, is 0");
		/* CUT BETWEEN CHARACTERS, sec 2017: 15 two-byte characters and
		 * `ab`, cut for `_12`, ends on a whole character. */
		named = fzn_contact_name_nth("\xc3\xa5\xc3\xa5\xc3\xa5\xc3\xa5\xc3\xa5\xc3\xa5\xc3\xa5\xc3\xa5"
		                             "\xc3\xa5\xc3\xa5\xc3\xa5\xc3\xa5\xc3\xa5\xc3\xa5\xc3\xa5" "ab",
		                             32u, 12u, nth);
		CHECK(named == 31u && fzn_contact_name_ok(nth, named) && memcmp(nth + 28, "_12", 3u) == 0,
		      "a name of many-byte characters is cut between them, and is still a name");
		named = fzn_contact_name_nth("abcdefghijklmnopqrstuvwxyzab cde", 32u, 12u, nth);
		CHECK(named == 31u && nth[27] == 'b' && fzn_contact_name_ok(nth, named),
		      "a cut that would end on a space drops it");
	}
	/* ---- what a name may hold, sec 2017 */
	CHECK(fzn_contact_name_ok("alice_2", 7u) && !fzn_contact_name_ok("", 0u)
	              && fzn_contact_name_ok("al ice", 6u) && fzn_contact_name_ok("alice-2", 7u)
	              && !fzn_contact_name_ok("x", 0u)
	              && fzn_contact_name_ok("abcdefghijklmnopqrstuvwxyz012345", 32u)
	              && !fzn_contact_name_ok("abcdefghijklmnopqrstuvwxyz0123456", 33u),
	      "a name is 1 to 32 bytes, spaces and punctuation allowed");
	CHECK(fzn_contact_name_ok("Our family", 10u) && fzn_contact_name_ok("\xc3\x85sa Berg", 9u)
	              && fzn_contact_name_ok("O'Brien, Pat", 12u) && fzn_contact_name_ok("\xe5\xae\xb6\xe6\x97\x8f", 6u)
	              && fzn_contact_name_ok("\xf0\x9f\x8f\xa0 home", 9u),
	      "a name as people write one: spaces, letters past ASCII, punctuation, an emoji");
	CHECK(!fzn_contact_name_ok("a\tb", 3u) && !fzn_contact_name_ok("a\nb", 3u)
	              && !fzn_contact_name_ok("a\rb", 3u) && !fzn_contact_name_ok("a\x7f", 2u)
	              && !fzn_contact_name_ok("a\xc2\x85", 3u) && !fzn_contact_name_ok("a\0b", 3u)
	              && !fzn_contact_name_ok("a\xe2\x80\xa8", 4u) && !fzn_contact_name_ok("a\xe2\x80\xae", 4u),
	      "a control character, a line separator or a direction override is refused");
	CHECK(!fzn_contact_name_ok("50% off", 7u) && !fzn_contact_name_ok(" lead", 5u)
	              && !fzn_contact_name_ok("trail ", 6u) && !fzn_contact_name_ok("@crew", 5u)
	              && fzn_contact_name_ok("me@home", 7u) && !fzn_contact_name_ok("-", 1u)
	              && fzn_contact_name_ok("--", 2u),
	      "a %, a space at either end, a leading @ and a lone - are refused");
	CHECK(!fzn_contact_name_ok("\xff", 1u) && !fzn_contact_name_ok("\xc3", 1u)
	              && !fzn_contact_name_ok("\xc0\xa0", 2u) && !fzn_contact_name_ok("\xed\xa0\x80", 3u)
	              && !fzn_contact_name_ok("\xf4\x90\x80\x80", 4u) && !fzn_contact_name_ok("\xe0\x80\xa0", 3u),
	      "bytes that are not UTF-8 -- stray, cut short, overlong, a surrogate, past U+10FFFF -- are refused");
	/* ---- a name as a text verb carries it */
	{
		char word[FZN_CONTACT_NAME_WORD_MAX + 1u], back[FZN_CONTACT_NAME_MAX];
		size_t len = 0, w = fzn_contact_name_escape("Our family, too", 15u, word, sizeof(word));

		CHECK(w && !strcmp(word, "Our%20family%2c%20too"), "a name escaped as one word");
		CHECK(fzn_contact_name_word((const uint8_t *)word, w, back, &len) && len == 15u
		              && memcmp(back, "Our family, too", 15u) == 0,
		      "and read back as the name");
		CHECK(fzn_contact_name_word((const uint8_t *)"alice", 5u, back, &len) && len == 5u,
		      "a word with no escape is the name as it stands");
		CHECK(!fzn_contact_name_word((const uint8_t *)"a%09b", 5u, back, &len)
		              && !fzn_contact_name_word((const uint8_t *)"a%2", 3u, back, &len)
		              && !fzn_contact_name_word((const uint8_t *)"a%zz", 4u, back, &len)
		              && !fzn_contact_name_word((const uint8_t *)"50%25", 5u, back, &len),
		      "an escape of what no name holds, cut short or not hex is refused");
		CHECK(fzn_contact_name_escape("abc", 3u, word, 3u) == 0u, "an escape past its room is 0");
	}
	/* ---- a name as an estate setting carries it: UTF-8 as it stands since
	 * sec 2087, and the cells sec 2078 wrote, %XX past ASCII, still read */
	{
		static const char wide[] = "\xc3\xa5\xc3\xa4\xc3\xb6 \xc3\x85\xc3\x84\xc3\x96 \xc3\xa9\xc3\xa8\xc3\xaa "
		                           "\xc3\xbc\xc3\x9f\xc3\xb8 \xc3\xa6\xc3\xa7";
		char value[FZN_CONTACT_NAME_WORD_MAX + 1u], back[FZN_CONTACT_NAME_MAX];
		size_t len = 0, v = fzn_contact_name_value("\xc3\x85sa Berg", 9u, value, sizeof(value));

		CHECK(v == 9u && !strcmp(value, "\xc3\x85sa Berg"), "a name past ASCII is not its own value");
		CHECK(fzn_setting_value_ok((const uint8_t *)value, v), "and a setting does not carry it");
		CHECK(fzn_contact_name_word((const uint8_t *)value, v, back, &len) && len == 9u
		              && memcmp(back, "\xc3\x85sa Berg", 9u) == 0,
		      "and it is not read back as the name");
		CHECK(fzn_contact_name_word((const uint8_t *)"%c3%85sa Berg", 13u, back, &len) && len == 9u
		              && memcmp(back, "\xc3\x85sa Berg", 9u) == 0
		              && fzn_contact_name_word((const uint8_t *)"%C3%85sa%20Berg", 15u, back, &len) && len == 9u
		              && memcmp(back, "\xc3\x85sa Berg", 9u) == 0,
		      "a cell sec 2078 wrote, past ASCII as %XX, is no longer read as the name");
		v = fzn_contact_name_value("Mum & Dad", 9u, value, sizeof(value));
		CHECK(v == 9u && !strcmp(value, "Mum & Dad"), "an ASCII name is the value it always was");
		CHECK(sizeof(wide) - 1u == FZN_CONTACT_NAME_MAX && fzn_contact_name_ok(wide, sizeof(wide) - 1u),
		      "a name of the most bytes, nearly all past ASCII");
		v = fzn_contact_name_value(wide, sizeof(wide) - 1u, value, sizeof(value));
		CHECK(v == FZN_CONTACT_NAME_MAX && fzn_contact_name_word((const uint8_t *)value, v, back, &len)
		              && len == FZN_CONTACT_NAME_MAX && memcmp(back, wide, len) == 0,
		      "is carried whole, in its own bytes");
		CHECK(fzn_contact_name_value("\xc3\x85sa", 4u, value, 4u) == 0u
		              && fzn_contact_name_value("\xc3\x85sa", 4u, value, 5u) == 4u,
		      "a value past its room is 0");
	}
	CHECK(fzn_contact_add(&OPS, a, "al\tice", 6u, 1u) == FZN_CONTACT_ERR_NAME,
	      "a name with a tab is refused");
	/* ---- what shows as nothing, sec 2037 */
	CHECK(!fzn_contact_name_ok("Bob\xe2\x80\x8b", 6u) && !fzn_contact_name_ok("B\xe2\x80\x8cob", 6u)
	              && !fzn_contact_name_ok("\xe2\x80\x8e" "Bob", 6u) && !fzn_contact_name_ok("Bob\xe2\x80\x8f", 6u)
	              && !fzn_contact_name_ok("Bo\xe2\x81\xa0" "b", 6u) && !fzn_contact_name_ok("Bo\xe2\x81\xa4" "b", 6u)
	              && !fzn_contact_name_ok("\xef\xbb\xbf" "Bob", 6u) && !fzn_contact_name_ok("Bo\xc2\xad" "b", 5u)
	              && !fzn_contact_name_ok("\xe2\x81\xa8" "Bob", 6u) && !fzn_contact_name_ok("Bob\xd8\x9c", 5u)
	              && !fzn_contact_name_ok("\xe3\x85\xa4", 3u) && !fzn_contact_name_ok("Bob\xf3\xa0\x80\x81", 7u),
	      "a zero-width space, a joiner between letters, a direction mark, a word joiner, an invisible "
	      "operator, a byte order mark, a soft hyphen, an isolate, Arabic's letter mark, a Hangul filler "
	      "and a language tag are refused");
	CHECK(!fzn_contact_name_ok("B\xe2\x80\x8dob", 6u) && !fzn_contact_name_ok("\xe2\x80\x8d\xf0\x9f\x91\xa9", 7u)
	              && !fzn_contact_name_ok("\xf0\x9f\x91\xa8\xe2\x80\x8d", 7u),
	      "a zero-width joiner anywhere but between two pictures is refused");
	CHECK(fzn_contact_name_ok("\xf0\x9f\x91\xa8\xe2\x80\x8d\xf0\x9f\x91\xa9\xe2\x80\x8d\xf0\x9f\x91\xa7", 18u)
	              && fzn_contact_name_ok("\xe2\x9d\xa4\xef\xb8\x8f\xe2\x80\x8d\xf0\x9f\x94\xa5", 13u),
	      "a family and a heart on fire, pictures joined by zero-width joiners, are names");
	/* England's flag: the black flag, the tags g b e n g, the cancel tag. */
	CHECK(fzn_contact_name_ok("\xf0\x9f\x8f\xb4\xf3\xa0\x81\xa7\xf3\xa0\x81\xa2\xf3\xa0\x81\xa5\xf3\xa0\x81\xae"
	                          "\xf3\xa0\x81\xa7\xf3\xa0\x81\xbf", 28u)
	              && !fzn_contact_name_ok("\xf0\x9f\x8f\xb4\xf3\xa0\x81\xa7\xf3\xa0\x81\xa2", 12u)
	              && !fzn_contact_name_ok("Bob\xf3\xa0\x81\xa7\xf3\xa0\x81\xbf", 11u),
	      "a flag's tags after the black flag and ended are a name; left open, or after a letter, refused");
	/* ---- a contact or a group as one word, from what binary carried */
	{
		char word[FZN_CONTACT_WHO_WORD_MAX + 1u];
		static const char key[] = "5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e";

		CHECK(fzn_contact_who_word((const uint8_t *)"Our Bob", 7u, word, sizeof(word)) == 9u
		              && !strcmp(word, "Our%20Bob"),
		      "a contact's name with a space is one escaped word");
		CHECK(fzn_contact_who_word((const uint8_t *)"@Our family", 11u, word, sizeof(word)) == 13u
		              && !strcmp(word, "@Our%20family"),
		      "a group's name with a space is `@` and one escaped word");
		CHECK(fzn_contact_who_word((const uint8_t *)key, 64u, word, sizeof(word)) == 64u && !strcmp(word, key)
		              && fzn_contact_who_word((const uint8_t *)"Our%20Bob", 9u, word, sizeof(word)) == 9u
		              && !strcmp(word, "Our%20Bob"),
		      "a key, and a word escaped already, stand as they are");
		CHECK(!fzn_contact_who_word((const uint8_t *)"a b%", 4u, word, sizeof(word))
		              && !fzn_contact_who_word((const uint8_t *)"a\nb", 3u, word, sizeof(word))
		              && !fzn_contact_who_word((const uint8_t *)"", 0u, word, sizeof(word))
		              && !fzn_contact_who_word((const uint8_t *)"Our Bob", 7u, word, 9u),
		      "a space no name holds, a line break, nothing, or no room is no word");
	}

	/* ---- add, get, find */
	/* ---- none, counted with no room to put any in: a sanitized run stops here where
	 * the empty list is sorted. */
	n = 7u;
	CHECK(fzn_contact_list(&OPS, NULL, 0u, &n) == FZN_CONTACT_OK && n == 0u, "no contact is counted as none");
	CHECK(fzn_contact_add(&OPS, a, "alice", 5u, 100u) == FZN_CONTACT_OK, "alice is added");
	CHECK(fzn_contact_get(&OPS, a, &got) == FZN_CONTACT_OK && !strcmp(got.name, "alice")
	              && got.name_len == 5u && got.added_at_ms == 100u,
	      "and read back with when she was added");
	CHECK(fzn_contact_find(&OPS, "alice", 5u, &got) == FZN_CONTACT_OK
	              && memcmp(got.key, a, FZN_PUBKEY_LEN) == 0,
	      "and found by name");
	/* ---- a name two people share, sec 893 */
	{
		char hex[FZN_PUBKEY_LEN * 2u + 1u];
		uint8_t others[2][FZN_PUBKEY_LEN];
		size_t k, count = 0;

		CHECK(fzn_contact_add(&OPS, b, "alice", 5u, 200u) == FZN_CONTACT_OK,
		      "a second key under her name is kept");
		CHECK(fzn_contact_find(&OPS, "alice", 5u, &got) == FZN_CONTACT_ERR_AMBIGUOUS,
		      "and the name is refused, not guessed");
		/* ONE ALONE OF THEM STANDS, sec 1879, and is who is meant. */
		fzn_contact_stands_by(only_one, &only);
		memcpy(only, got_key(&OPS, 0), sizeof(only));
		CHECK(fzn_contact_find(&OPS, "alice", 5u, &got) == FZN_CONTACT_OK && !memcmp(got.key, only, sizeof(only)), "one taken back holds its name against the one there is");
		memcpy(only, got_key(&OPS, 1), sizeof(only));
		CHECK(fzn_contact_find(&OPS, "alice", 5u, &got) == FZN_CONTACT_OK && !memcmp(got.key, only, sizeof(only)), "which of them is meant does not go by which stands");
		memset(only, 0, sizeof(only));
		CHECK(fzn_contact_find(&OPS, "alice", 5u, &got) == FZN_CONTACT_ERR_AMBIGUOUS, "with none of them standing, one is taken for the other");
		fzn_contact_stands_by(NULL, NULL);
		CHECK(fzn_contact_named(&OPS, "alice", 5u, a, others, 2u, &count) == FZN_CONTACT_OK
		              && count == 1u && memcmp(others[0], b, FZN_PUBKEY_LEN) == 0,
		      "the other holder is named");
		CHECK(fzn_contact_named(&OPS, "alice", 5u, NULL, NULL, 0u, &count) == FZN_CONTACT_OK
		              && count == 2u,
		      "and both are counted with no room given");
		for (k = 0; k < FZN_PUBKEY_LEN; k++)
			snprintf(hex + 2u * k, 3u, "%02x", b[k]);
		CHECK(fzn_contact_find(&OPS, hex, FZN_PUBKEY_LEN * 2u, &got) == FZN_CONTACT_OK
		              && memcmp(got.key, b, FZN_PUBKEY_LEN) == 0,
		      "her key finds the one meant");
		hex[0] = hex[0] == 'f' ? 'e' : 'f';
		CHECK(fzn_contact_find(&OPS, hex, FZN_PUBKEY_LEN * 2u, &got) == FZN_CONTACT_ERR_ABSENT,
		      "a key held by no contact is absent");
		hex[0] = 'x';
		CHECK(fzn_contact_find(&OPS, hex, FZN_PUBKEY_LEN * 2u, &got) == FZN_CONTACT_ERR_NAME,
		      "64 characters that are no key are no name either");
	}
	CHECK(fzn_contact_add(&OPS, b, "bob", 3u, 200u) == FZN_CONTACT_OK
	              && fzn_contact_add(&OPS, c, "carol", 5u, 300u) == FZN_CONTACT_OK,
	      "bob and carol are added");

	/* ---- rename keeps the time */
	CHECK(fzn_contact_add(&OPS, a, "aaron", 5u, 999u) == FZN_CONTACT_OK
	              && fzn_contact_get(&OPS, a, &got) == FZN_CONTACT_OK && !strcmp(got.name, "aaron")
	              && got.added_at_ms == 100u,
	      "a rename keeps when the contact was added");
	CHECK(fzn_contact_find(&OPS, "alice", 5u, &got) == FZN_CONTACT_ERR_ABSENT,
	      "and the old name is free");

	/* ---- order */
	CHECK(fzn_contact_list(&OPS, all, 8u, &n) == FZN_CONTACT_OK && n == 3u
	              && !strcmp(all[0].name, "aaron") && !strcmp(all[1].name, "bob")
	              && !strcmp(all[2].name, "carol"),
	      "the list is in name order");

	/* ---- remove */
	CHECK(fzn_contact_remove(&OPS, b) == FZN_CONTACT_OK
	              && fzn_contact_get(&OPS, b, &got) == FZN_CONTACT_ERR_ABSENT,
	      "bob is removed");
	CHECK(fzn_contact_remove(&OPS, b) == FZN_CONTACT_ERR_ABSENT,
	      "and removing him again says there is none");

	/* ---- NO BOUND, sec 704: 3000 contacts, more than a caller's first
	 * room; a list into less answers room with the count rather than the
	 * first so many, and into enough lists them all in name order. Past 64
	 * a contact was once refused, and a list of more stopped short. */
	for (i = 0; i < 3000u && ok; i++) {
		uint8_t k[FZN_PUBKEY_LEN];
		char name[8];

		memset(k, 0, sizeof(k));
		k[0] = 1u;
		k[1] = (uint8_t)i;
		k[2] = (uint8_t)(i >> 8);
		snprintf(name, sizeof(name), "n%04zu", i);
		ok = fzn_contact_add(&OPS, k, name, strlen(name), 1u) == FZN_CONTACT_OK;
	}
	CHECK(ok, "3000 contacts were not all added");
	CHECK(fzn_contact_list(&OPS, all, FZN_CONTACTS_MAX, &n) == FZN_CONTACT_ERR_ROOM
	              && n > 3000u,
	      "a list of more contacts than its room did not answer room with the count");
	CHECK(fzn_contact_list(&OPS, all, sizeof(all) / sizeof(all[0]), &n) == FZN_CONTACT_OK
	              && n > 3000u && strcmp(all[0].name, all[1].name) < 0
	              && strcmp(all[n - 2u].name, all[n - 1u].name) < 0,
	      "the contacts did not list whole, in name order");
	CHECK(fzn_contact_add(&OPS, b, "bob", 3u, 1u) == FZN_CONTACT_OK,
	      "a contact past 3000 was refused");
	CHECK(fzn_contact_add(&OPS, a, "aaron_r", 7u, 1u) == FZN_CONTACT_OK,
	      "though renaming one held still works");

	/* ---- a name with a space, kept and found as typed and as escaped, sec 2017 */
	CHECK(fzn_contact_add(&OPS, b, "Our family", 10u, 1u) == FZN_CONTACT_OK
	              && fzn_contact_get(&OPS, b, &got) == FZN_CONTACT_OK && !strcmp(got.name, "Our family"),
	      "a name with a space is kept as it was given");
	CHECK(fzn_contact_find(&OPS, "Our family", 10u, &got) == FZN_CONTACT_OK && !memcmp(got.key, b, FZN_PUBKEY_LEN)
	              && fzn_contact_find(&OPS, "Our%20family", 12u, &got) == FZN_CONTACT_OK
	              && !memcmp(got.key, b, FZN_PUBKEY_LEN) && fzn_contact_find(&OPS, "Our%20Family", 12u, &got) == FZN_CONTACT_ERR_ABSENT
	              && fzn_contact_find(&OPS, "Our%2", 5u, &got) == FZN_CONTACT_ERR_NAME,
	      "and found by it, as typed or escaped; a bad escape is no name");

	/* ---- damage and a store that cannot list */
	{
		struct row *r = find(FZN_PERSIST_CONTACT, c);

		if (r)
			r->bytes[FZN_PERSIST_HEAD_LEN] = 40u;
		CHECK(r && fzn_contact_get(&OPS, c, &got) == FZN_CONTACT_ERR_SHAPE,
		      "an entry whose name length lies is refused");
	}
	no_list = 1;
	CHECK(fzn_contact_add(&OPS, b, "bob", 3u, 1u) == FZN_CONTACT_ERR_BACKEND
	              && fzn_contact_list(&OPS, all, 8u, &n) == FZN_CONTACT_ERR_BACKEND,
	      "a store that cannot list refuses, rather than adding past names it cannot see");

	if (failures) {
		fprintf(stderr, "contact_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("contact_test: all %d checks passed\n", checks);
	return 0;
}
