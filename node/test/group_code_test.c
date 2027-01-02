/* node group_code_test -- joining a group by a code, sec 2270: the code as text, whose ask and
 * whose answer is taken, and the rows both ends keep. A stub signature keyed by a key's first
 * byte, as contact_card_test's; an in-memory store, no files. */

#include "../group_code.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                       \
	do {                                                                                    \
		checks++;                                                                       \
		if (!(cond)) {                                                                  \
			failures++;                                                             \
			fprintf(stderr, "  FAIL group_code_test.c:%d: %s\n", __LINE__, what); \
		}                                                                               \
	} while (0)

static void mac(uint8_t out[FZN_SIG_LEN], uint8_t key, const uint8_t *msg, size_t len)
{
	uint64_t h = 0xcbf29ce484222325ull ^ key;
	size_t i;

	for (i = 0; i < len; i++)
		h = (h ^ msg[i]) * 0x100000001b3ull;
	for (i = 0; i < FZN_SIG_LEN; i++) {
		h = (h ^ (uint64_t)i) * 0x100000001b3ull;
		out[i] = (uint8_t)(h >> 56);
	}
}

static uint8_t signing_as;

static int stub_sign(void *ctx, uint8_t sig[FZN_SIG_LEN], const uint8_t *msg, size_t len)
{
	(void)ctx;
	mac(sig, signing_as, msg, len);
	return 1;
}

static int stub_verify(void *ctx, const uint8_t pk[FZN_PUBKEY_LEN], const uint8_t *msg, size_t len,
                       const uint8_t sig[FZN_SIG_LEN])
{
	uint8_t want[FZN_SIG_LEN];

	(void)ctx;
	mac(want, pk[0], msg, len);
	return memcmp(want, sig, FZN_SIG_LEN) == 0;
}

static const fzn_sign_ops_t SIGN = { stub_verify, stub_sign, NULL };


/* ---- a store of every slot ---------------------------------------------- */

#define ROWS 48u
#define ROW_MAX FZN_GROUP_JOIN_ROW_MAX

static struct {
	int used;
	fzn_persist_slot_t slot;
	uint8_t subject[32];
	uint8_t bytes[ROW_MAX];
	size_t len;
} rows[ROWS];

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                    size_t cap, size_t *len)
{
	size_t i;

	(void)ctx;
	for (i = 0; i < ROWS; i++)
		if (rows[i].used && rows[i].slot == slot && memcmp(rows[i].subject, subject, 32u) == 0
		    && rows[i].len <= cap) {
			memcpy(out, rows[i].bytes, rows[i].len);
			*len = rows[i].len;
			return 1;
		}
	return 0;
}

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                    const uint8_t *bytes, size_t len)
{
	size_t i, free_one = ROWS;

	(void)ctx;
	if (len > ROW_MAX)
		return 0;
	for (i = 0; i < ROWS; i++) {
		if (rows[i].used && rows[i].slot == slot && memcmp(rows[i].subject, subject, 32u) == 0)
			break;
		if (!rows[i].used && free_one == ROWS)
			free_one = i;
	}
	if (i == ROWS)
		i = free_one;
	if (i == ROWS)
		return 0;
	rows[i].used = 1;
	rows[i].slot = slot;
	memcpy(rows[i].subject, subject, 32u);
	memcpy(rows[i].bytes, bytes, len);
	rows[i].len = len;
	return 1;
}

static int mem_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max, size_t *count)
{
	size_t i, n = 0;

	(void)ctx;
	for (i = 0; i < ROWS; i++)
		if (rows[i].used && rows[i].slot == slot) {
			if (n == max)
				return 0;
			memcpy(out + 32u * n++, rows[i].subject, 32u);
		}
	*count = n;
	return 1;
}

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	size_t i;

	(void)ctx;
	for (i = 0; i < ROWS; i++)
		if (rows[i].used && rows[i].slot == slot && memcmp(rows[i].subject, subject, 32u) == 0)
			rows[i].used = 0;
	return 1;
}

static const fzn_persist_ops_t STORE = { mem_load, mem_save, mem_list, mem_remove, NULL, NULL, NULL };

/* ---- fixtures ----------------------------------------------------------- */

static uint8_t here[32], group[32];
static fzn_cap_id_t member;

/* The card of the person whose root, their own device, is all `first`. */
static void card_of(fzn_contact_card_t *c, uint8_t first, const char *name)
{
	uint8_t root[32], agree[FZN_PREKEY_LEN];

	memset(c, 0, sizeof(*c));
	memset(root, first, sizeof(root));
	memcpy(c->host.owner, root, 32u);
	memset(agree, first ^ 0x5au, sizeof(agree));
	signing_as = first;
	(void)fzn_prekey_issue(root, agree, 1000u, &SIGN, c->host.record);
	memcpy(c->host.address, "10.0.0.9", 8u);
	c->host.address_len = 8u;
	c->host.port = 47009u;
	c->name_len = strlen(name);
	memcpy(c->name, name, c->name_len);
	(void)fzn_contact_card_sign(c, &SIGN);
}

static void code_of(fzn_group_code_t *c)
{
	memset(c, 0, sizeof(*c));
	memcpy(c->group, group, sizeof(group));
	memset(c->secret, 0x33, sizeof(c->secret));
	c->expires_at = 9000u;
	memcpy(c->name, "kin", 3u);
	c->name_len = 3u;
	card_of(&c->card, 0x44, "Ada");
}

static void ask_of(fzn_group_ask_t *a, uint8_t first)
{
	memset(a, 0, sizeof(*a));
	memcpy(a->target, here, sizeof(here));
	memcpy(a->group, group, sizeof(group));
	memset(a->secret, 0x33, sizeof(a->secret));
	memset(a->nonce, 0x21, sizeof(a->nonce));
	a->asked_at = 1500u;
	a->expires_at = 3000u;
	card_of(&a->card, first, "Bob");
}

/* ---- the code ------------------------------------------------------------- */

static void test_the_code(void)
{
	static fzn_group_code_t c, back;
	static char text[FZN_GROUP_CODE_TEXT_MAX], around[FZN_GROUP_CODE_TEXT_MAX + 8u];
	size_t n;

	code_of(&c);
	n = fzn_group_code_text(&c, text, sizeof(text));
	CHECK(n > 5u && strlen(text) == n && memcmp(text, "FZG1:", 5u) == 0, "a code is no text");
	CHECK(fzn_group_code_from_text(text, n, &back) && memcmp(back.group, group, 32u) == 0 && memcmp(back.secret, c.secret, 16u) == 0
	              && back.expires_at == 9000u && back.name_len == 3u && strcmp(back.name, "kin") == 0
	              && memcmp(&back.card, &c.card, sizeof(c.card)) == 0,
	      "a code read again says another thing");
	(void)snprintf(around, sizeof(around), " \n%s\r\n ", text);
	CHECK(fzn_group_code_from_text(around, strlen(around), &back), "a code with a line end around it, as it is pasted, is none");
	CHECK(!fzn_group_code_from_text(text, n - 1u, &back) && !fzn_group_code_from_text(text, n - 9u, &back), "half a code is one");
	text[2] = 'C';
	CHECK(!fzn_group_code_from_text(text, n, &back), "a contact card's text is a group's code");
	memcpy(c.name, "k\nn", 3u);
	CHECK(!fzn_group_code_text(&c, text, sizeof(text)), "a code says a name that is none");
	code_of(&c);
	CHECK(!fzn_group_code_text(&c, text, 40u), "a code written past its room");
}

/* ---- the ask ------------------------------------------------------------------ */

static void test_the_ask(void)
{
	static fzn_group_ask_t a, back;
	static uint8_t bytes[FZN_GROUP_ASK_MAX + 1u];
	uint8_t other[32];
	size_t n, k;

	ask_of(&a, 0x61);
	n = fzn_group_ask_make(&a, &SIGN, bytes, FZN_GROUP_ASK_MAX);
	CHECK(n && fzn_group_code_kind(bytes, n) == 1 && fzn_group_ask_read(bytes, n, &SIGN, &member, here, 2000u, &back)
	              && back.asked_at == 1500u && memcmp(back.group, group, 32u) == 0 && memcmp(back.secret, a.secret, 16u) == 0
	              && memcmp(back.nonce, a.nonce, 16u) == 0 && back.card.host.owner[0] == 0x61u && back.card.name_len == 3u,
	      "an ask does not hold at the device it is for");
	CHECK(!fzn_group_ask_unknown(bytes, n), "an ask of today is one of an unknown form");
	bytes[0] = 2u;
	CHECK(fzn_group_code_kind(bytes, n) == 1 && fzn_group_ask_unknown(bytes, n)
	              && !fzn_group_ask_read(bytes, n, &SIGN, &member, here, 2000u, &back),
	      "an ask of a later version is not told from nothing at all");
	/* AS FIRST SHIPPED, sec 2296: eight bytes shorter, when it was asked told by its end. */
	ask_of(&a, 0x61);
	k = n;
	n = fzn_group_ask_make_first(&a, &SIGN, bytes, FZN_GROUP_ASK_MAX);
	CHECK(n == k - 8u && fzn_group_code_kind(bytes, n) == 1 && !fzn_group_ask_unknown(bytes, n)
	              && fzn_group_ask_read(bytes, n, &SIGN, &member, here, 2000u, &back) && back.asked_at == 1500u
	              && back.expires_at == 1500u + FZN_GROUP_ASK_FIRST_LIFE && memcmp(back.nonce, a.nonce, 16u) == 0
	              && back.card.host.owner[0] == 0x61u,
	      "an ask as first shipped does not hold");
	bytes[90] ^= 0x01u;
	CHECK(!fzn_group_ask_read(bytes, n, &SIGN, &member, here, 2000u, &back), "an ask as first shipped and changed held");
	CHECK(fzn_group_ask_unknown(bytes, n - 1u), "half an ask is of a known form");
	/* A PHONE AT HOME, which says nowhere that it is reached. */
	ask_of(&a, 0x61);
	a.card.host.port = 0;
	a.card.host.address_len = 0;
	a.card.host.address[0] = '\0';
	a.card.carried = 1;
	signing_as = 0x61;
	(void)fzn_contact_card_sign(&a.card, &SIGN);
	n = fzn_group_ask_make(&a, &SIGN, bytes, FZN_GROUP_ASK_MAX);
	CHECK(n && fzn_group_ask_read(bytes, n, &SIGN, &member, here, 2000u, &back) && !back.card.host.port,
	      "one who is reached nowhere cannot ask");
	ask_of(&a, 0x61);
	n = fzn_group_ask_make(&a, &SIGN, bytes, FZN_GROUP_ASK_MAX);
	memset(other, 0x45, sizeof(other));
	CHECK(!fzn_group_ask_read(bytes, n, &SIGN, &member, other, 2000u, &back), "an ask for another device held");
	CHECK(!fzn_group_ask_read(bytes, n, &SIGN, &member, here, 3001u, &back), "an ask past its end held");
	CHECK(!fzn_group_ask_read(bytes, n - 1u, &SIGN, &member, here, 2000u, &back)
	              && !fzn_group_ask_read(bytes, n + 1u, &SIGN, &member, here, 2000u, &back),
	      "an ask a byte short or long held");
	/* EVERY BYTE IS UNDER A SIGNATURE, the card's or the ask's. */
	for (k = 0; k < n; k++) {
		bytes[k] ^= 0x01u;
		if (fzn_group_ask_read(bytes, n, &SIGN, &member, here, 2000u, &back))
			break;
		bytes[k] ^= 0x01u;
	}
	CHECK(k == n, "a byte of an ask changed on its way and it held");
	/* ANOTHER'S CARD, which anybody may have: signed by who sends it and not by its device. */
	ask_of(&a, 0x61);
	signing_as = 0x62;
	n = fzn_group_ask_make(&a, &SIGN, bytes, FZN_GROUP_ASK_MAX);
	CHECK(n && !fzn_group_ask_read(bytes, n, &SIGN, &member, here, 2000u, &back), "somebody joined another with their card");
	ask_of(&a, 0x61);
	a.expires_at = 2000u + FZN_GROUP_ASK_LIFE_MAX + 1u;
	n = fzn_group_ask_make(&a, &SIGN, bytes, FZN_GROUP_ASK_MAX);
	CHECK(n && !fzn_group_ask_read(bytes, n, &SIGN, &member, here, 2000u, &back), "an ask good for ever held");
	CHECK(!fzn_group_code_kind(bytes, 1u) && !fzn_group_code_kind(NULL, 9u) && !fzn_group_code_kind((const uint8_t *)"\1\x95", 2u),
	      "what is none of them is an ask or an answer");
}

/* ---- the answer --------------------------------------------------------------- */

static void test_the_answer(void)
{
	static fzn_group_ask_t a;
	uint8_t bytes[FZN_GROUP_ANSWER_MAX], self[32], nonce[16];
	char why[FZN_GROUP_ANSWER_WHY_MAX + 1u], long_why[FZN_GROUP_ANSWER_WHY_MAX + 2u];
	size_t n, k;

	ask_of(&a, 0x61);
	memset(self, 0x61, sizeof(self));
	signing_as = here[0];
	n = fzn_group_answer_make(&a, NULL, &SIGN, bytes, sizeof(bytes));
	CHECK(n && fzn_group_code_kind(bytes, n) == 2
	              && fzn_group_answer_read(bytes, n, &SIGN, here, self, group, a.nonce, why) == 1 && !why[0],
	      "let in, and not told");
	for (k = 0; k < n; k++) {
		bytes[k] ^= 0x01u;
		if (fzn_group_answer_read(bytes, n, &SIGN, here, self, group, a.nonce, why))
			break;
		bytes[k] ^= 0x01u;
	}
	CHECK(k == n, "a byte of an answer changed on its way and it is believed");
	n = fzn_group_answer_make(&a, "no more", &SIGN, bytes, sizeof(bytes));
	CHECK(n && fzn_group_answer_read(bytes, n, &SIGN, here, self, group, a.nonce, why) == 2 && strcmp(why, "no more") == 0,
	      "turned away, and not told why");
	{
		/* LET IN, WITH A WHY, sec 2430: signed as it stands, and none that is written. */
		uint8_t in[FZN_GROUP_ANSWER_MAX];
		const size_t verdict = 2u + sizeof(self) + sizeof(group) + sizeof(nonce);

		CHECK(fzn_group_answer_make(&a, NULL, &SIGN, in, sizeof(in)) && in[verdict] != bytes[verdict], "no verdict where it is");
		in[0] = bytes[verdict];
		bytes[verdict] = in[verdict];
		mac(bytes + n - FZN_SIG_LEN, signing_as, bytes, n - FZN_SIG_LEN);
		CHECK(!fzn_group_answer_read(bytes, n, &SIGN, here, self, group, a.nonce, why), "let in, and told why not");
		bytes[verdict] = in[0];
		mac(bytes + n - FZN_SIG_LEN, signing_as, bytes, n - FZN_SIG_LEN);
	}
	memset(nonce, 0x22, sizeof(nonce));
	CHECK(!fzn_group_answer_read(bytes, n, &SIGN, here, self, group, nonce, why), "the answer to an ask before is this one's");
	signing_as = 0x62;
	n = fzn_group_answer_make(&a, "no more", &SIGN, bytes, sizeof(bytes));
	CHECK(n && !fzn_group_answer_read(bytes, n, &SIGN, here, self, group, a.nonce, why), "somebody else turned them away");
	signing_as = here[0];
	memset(long_why, 'x', sizeof(long_why));
	long_why[sizeof(long_why) - 1u] = '\0';
	CHECK(!fzn_group_answer_make(&a, long_why, &SIGN, bytes, sizeof(bytes)) && !fzn_group_answer_make(&a, "a\x1b[2J", &SIGN, bytes, sizeof(bytes)),
	      "an answer says what no screen should show, or more than fits");
}

/* ---- the code open here ---------------------------------------------------------- */

static void test_the_open_code(void)
{
	static fzn_group_ask_t a;
	fzn_group_code_open_t o, back;

	ask_of(&a, 0x61);
	memset(&o, 0, sizeof(o));
	memset(o.secret, 0x33, sizeof(o.secret));
	o.made_at = 1000u;
	o.expires_at = 2500u;
	o.used = 4u;
	o.removals = 2u;
	CHECK(!fzn_group_code_get(&STORE, group, &back), "a code nobody made is open");
	CHECK(fzn_group_code_keep(&STORE, group, &o) && fzn_group_code_get(&STORE, group, &back) && back.expires_at == 2500u
	              && back.made_at == 1000u && back.used == 4u && back.removals == 2u && memcmp(back.secret, o.secret, 16u) == 0,
	      "the code open is not kept as it is");
	CHECK(!fzn_group_code_refuses(&back, &a, 2499u), "a code that is good lets nobody in");
	CHECK(fzn_group_code_refuses(&back, &a, 2500u) != NULL, "a code past its end lets somebody in");
	a.secret[15] ^= 1u;
	CHECK(fzn_group_code_refuses(&back, &a, 2000u) != NULL, "another secret lets somebody in");
	/* NO TELLING a code that was taken back from one that never was. */
	CHECK(fzn_group_code_refuses(NULL, &a, 2000u) == fzn_group_code_refuses(&back, &a, 2000u), "a guess learns that a code is open");
	CHECK(fzn_group_code_end(&STORE, group) && !fzn_group_code_get(&STORE, group, &back), "a code taken back is open");
}

/* ---- the groups asked to join ----------------------------------------------------- */

struct seen {
	size_t n;
	fzn_group_join_t last;
};

static int see(void *ctx, const fzn_group_join_t *j)
{
	struct seen *s = ctx;

	s->n++;
	s->last = *j;
	return 1;
}

static void test_the_joins(void)
{
	static fzn_group_join_t j, back;
	static struct seen s;

	memset(&j, 0, sizeof(j));
	code_of(&j.code);
	j.state = FZN_GROUP_JOIN_REFUSED;
	j.asked_at = 1000u;
	j.until = 9000u;
	memset(j.nonce, 0x21, sizeof(j.nonce));
	memcpy(j.self, "Bob", 3u);
	j.self_len = 3u;
	(void)snprintf(j.why, sizeof(j.why), "no more");
	CHECK(fzn_group_join_keep(&STORE, &j) && fzn_group_join_get(&STORE, group, &back) && memcmp(&back, &j, sizeof(j)) == 0,
	      "a group asked to join is not kept as it is");
	s.n = 0;
	CHECK(fzn_group_join_each(&STORE, see, &s) && s.n == 1u && strcmp(s.last.why, "no more") == 0, "the groups asked to join are not listed");
	CHECK(fzn_group_join_drop(&STORE, group) && !fzn_group_join_get(&STORE, group, &back), "one let go of is there");
}

int main(void)
{
	memset(here, 0x44, sizeof(here));
	memset(group, 0xaa, sizeof(group));
	member.b[0] = 1;
	test_the_code();
	test_the_ask();
	test_the_answer();
	test_the_open_code();
	test_the_joins();
	if (failures) {
		fprintf(stderr, "group_code_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("group_code_test: all %d checks passed\n", checks);
	return 0;
}
