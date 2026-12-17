/* contact_test -- the contact list: names, one name per key, rename, remove,
 * order and bound, over `persist/`'s seam in memory. sec 435. */

#include "../contact.h"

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
		              && fzn_contact_name_nth("b b", 3u, 2u, nth) == 0u,
		      "no nth, or no name, is 0");
	}
	CHECK(fzn_contact_name_ok("alice_2", 7u) && !fzn_contact_name_ok("", 0u)
	              && !fzn_contact_name_ok("al ice", 6u) && !fzn_contact_name_ok("alice-2", 7u)
	              && !fzn_contact_name_ok("x", 0u)
	              && fzn_contact_name_ok("abcdefghijklmnopqrstuvwxyz012345", 32u)
	              && !fzn_contact_name_ok("abcdefghijklmnopqrstuvwxyz0123456", 33u),
	      "a name is 1 to 32 of [A-Za-z0-9_]");
	CHECK(fzn_contact_add(&OPS, a, "al ice", 6u, 1u) == FZN_CONTACT_ERR_NAME,
	      "a name with a space is refused");

	/* ---- add, get, find */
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
