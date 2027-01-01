/* person_name_test -- what people in a group call themselves, sec 2267: whose word is
 * taken, which of two stands, what is kept, and the messages that pass them on.
 *
 * An in-memory store; no files, no forks, fixed loops. Signatures and hashes are
 * stand-ins that tell bytes and keys apart, which is all that is asked of them here.
 */

#include "../person_name.h"

#include "../schema.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                      \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL person_name_test.c:%d: %s\n", __LINE__, what); \
		}                                                                              \
	} while (0)

#define ROWS 80

static struct row {
	int used;
	uint8_t subject[32];
	uint8_t bytes[FZN_PERSON_NAME_RECORD_MAX];
	size_t len;
} rows[ROWS];
static int fail_saves;

static struct row *row_of(const uint8_t *subject, int make)
{
	int i;

	for (i = 0; i < ROWS; i++)
		if (rows[i].used && memcmp(rows[i].subject, subject, 32u) == 0)
			return &rows[i];
	for (i = 0; make && i < ROWS; i++)
		if (!rows[i].used) {
			rows[i].used = 1;
			memcpy(rows[i].subject, subject, 32u);
			return &rows[i];
		}
	return NULL;
}

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out, size_t cap, size_t *len)
{
	struct row *r = slot == FZN_PERSIST_PERSON_NAME ? row_of(subject, 0) : NULL;

	(void)ctx;
	if (!r || r->len > cap)
		return 0;
	memcpy(out, r->bytes, r->len);
	*len = r->len;
	return 1;
}

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, const uint8_t *bytes, size_t len)
{
	struct row *r;

	(void)ctx;
	if (fail_saves || slot != FZN_PERSIST_PERSON_NAME || len > sizeof(rows[0].bytes) || !(r = row_of(subject, 1)))
		return 0;
	memcpy(r->bytes, bytes, len);
	r->len = len;
	return 1;
}

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	struct row *r = slot == FZN_PERSIST_PERSON_NAME ? row_of(subject, 0) : NULL;

	(void)ctx;
	if (r)
		r->used = 0;
	return 1;
}

static int mem_each(void *ctx, fzn_persist_slot_t slot, int (*fn)(void *arg, const uint8_t subject[FZN_PUBKEY_LEN]), void *arg)
{
	int i;

	(void)ctx;
	for (i = 0; slot == FZN_PERSIST_PERSON_NAME && i < ROWS; i++)
		if (rows[i].used && !fn(arg, rows[i].subject))
			return 0;
	return 1;
}

static int toy_hash(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
	uint64_t h = 1469598103934665603u;
	size_t i;

	(void)ctx;
	for (i = 0; i < in_len; i++)
		h = (h ^ in[i]) * 1099511628211u;
	for (i = 0; i < out_len; i++) {
		h = (h ^ i) * 1099511628211u;
		out[i] = (uint8_t)(h >> 32) | 1u;
	}
	return 1;
}

static uint8_t signing_as;

static int toy_sign(void *ctx, uint8_t sig[FZN_SIG_LEN], const uint8_t *msg, size_t len)
{
	(void)toy_hash(ctx, sig, FZN_SIG_LEN, msg, len);
	sig[0] = signing_as;
	return 1;
}

static int toy_verify(void *ctx, const uint8_t key[FZN_PUBKEY_LEN], const uint8_t *msg, size_t len, const uint8_t sig[FZN_SIG_LEN])
{
	uint8_t want[FZN_SIG_LEN];

	(void)toy_hash(ctx, want, sizeof(want), msg, len);
	want[0] = key[0];
	return memcmp(want, sig, sizeof(want)) == 0;
}

static const fzn_sign_ops_t SIGN = { toy_verify, toy_sign, NULL };
static const fzn_hash_ops_t HASH = { toy_hash, NULL };
static fzn_persist_ops_t STORE;

#define NOW 1000000u

/* ROOT's NAME, said at AT by the host ROOT + HOST. */
static fzn_person_name_t said(uint8_t root, uint8_t host, uint64_t at, const char *name)
{
	fzn_person_name_t n;

	memset(&n, 0, sizeof(n));
	memset(n.root, root, sizeof(n.root));
	memset(n.host, root + host, sizeof(n.host));
	n.at = at;
	n.name_len = (uint8_t)strlen(name);
	memcpy(n.name, name, n.name_len);
	signing_as = n.host[0];
	(void)fzn_person_name_sign(&n, &SIGN);
	return n;
}

static const char *name_of(fzn_person_names_t *t, uint8_t root)
{
	uint8_t key[32];
	const fzn_person_name_t *r;

	memset(key, root, sizeof(key));
	r = fzn_person_name_of(t, key);
	return r ? r->name : "(none)";
}

static void whose_word_is_taken(void)
{
	fzn_person_names_t t = { .store = &STORE }, later = { .store = &STORE };
	fzn_person_name_t n = said(0x10, 1, 500, "Ada L"), back;
	uint8_t bytes[FZN_PERSON_NAME_RECORD_MAX + 1u];
	size_t len = fzn_person_name_encode(&n, bytes, sizeof(bytes));

	CHECK(len == FZN_PERSON_NAME_RECORD_MIN + 5u && fzn_person_name_decode(bytes, len, &back) && !strcmp(back.name, "Ada L")
	              && back.at == 500u && !memcmp(back.sig, n.sig, sizeof(n.sig)),
	      "a statement did not read back as itself");
	bytes[len] = 0;
	CHECK(!fzn_person_name_decode(bytes, len - 1u, &back) && !fzn_person_name_decode(bytes, len + 1u, &back),
	      "one cut short, or with a byte after it, was read");
	bytes[75] = '\n';
	CHECK(!fzn_person_name_decode(bytes, len, &back), "a name with a line's end in it was read");

	CHECK(fzn_person_name_keep(&t, &n, &SIGN, NOW, 0) == FZN_PERSON_NAME_OK && !strcmp(name_of(&t, 0x10), "Ada L"), "a name was not kept");
	n = said(0x10, 1, 600, "Ada");
	n.name[0] = 'I';
	CHECK(fzn_person_name_keep(&t, &n, &SIGN, NOW, 0) == FZN_PERSON_NAME_REFUSED && !strcmp(name_of(&t, 0x10), "Ada L"),
	      "a name its host did not sign was taken");
	n = said(0x10, 1, NOW + FZN_PERSON_NAME_AHEAD_S + 1u, "Ada");
	CHECK(fzn_person_name_keep(&t, &n, &SIGN, NOW, 0) == FZN_PERSON_NAME_REFUSED, "one dated past the clock, which would stand for ever, was taken");
	n = said(0x10, 1, 400, "Before");
	CHECK(fzn_person_name_keep(&t, &n, &SIGN, NOW, 0) == FZN_PERSON_NAME_SAME && !strcmp(name_of(&t, 0x10), "Ada L"), "an older word was taken");
	/* OF ONE VERSION the greater, whichever comes first; and another host saying the same is no news. */
	n = said(0x10, 2, 500, "Zoe");
	CHECK(fzn_person_name_keep(&t, &n, &SIGN, NOW, 0) == FZN_PERSON_NAME_OK && !strcmp(name_of(&t, 0x10), "Zoe"), "two words of one version do not settle");
	n = said(0x10, 1, 500, "Ada L");
	CHECK(fzn_person_name_keep(&t, &n, &SIGN, NOW, 0) == FZN_PERSON_NAME_SAME && !strcmp(name_of(&t, 0x10), "Zoe"), "or do by which came last");
	/* ITS HOST GONE, another of theirs says the same in its place. */
	n = said(0x10, 3, 500, "Zoe");
	CHECK(fzn_person_name_keep(&t, &n, &SIGN, NOW, 1) == FZN_PERSON_NAME_SAME && t.row[0].host[0] == 0x13, "the host that says it was not changed");
	n = said(0x10, 3, 700, "");
	CHECK(fzn_person_name_keep(&t, &n, &SIGN, NOW, 0) == FZN_PERSON_NAME_OK && !strcmp(name_of(&t, 0x10), ""), "a name could not be taken back");

	/* AS A START FINDS IT; and one the store would not write is not said to be kept. */
	n = said(0x20, 1, 500, "Bo");
	(void)fzn_person_name_keep(&t, &n, &SIGN, NOW, 0);
	CHECK(!strcmp(name_of(&later, 0x20), "Bo") && later.n == 2u && !later.unread, "what was kept is not there after a start");
	n = said(0x30, 1, 500, "Cy");
	fail_saves = 1;
	CHECK(fzn_person_name_keep(&t, &n, &SIGN, NOW, 0) == FZN_PERSON_NAME_BACKEND && !strcmp(name_of(&t, 0x30), "(none)"), "one not written is held");
	fail_saves = 0;
	CHECK(fzn_person_name_forget(&t, said(0x20, 1, 1, "x").root) == 1 && !strcmp(name_of(&t, 0x20), "(none)")
	              && fzn_person_name_forget(&t, said(0x20, 1, 1, "x").root) == 0 && !strcmp(name_of(&t, 0x10), ""),
	      "one let go is there, or took another with it");
	fzn_person_names_free(&t);
	fzn_person_names_free(&later);
	memset(rows, 0, sizeof(rows));
}

/* WHO COUNTS: everybody but root 0x77, who is not in the group. */
static int counts(void *ctx, const fzn_person_name_t *n)
{
	(void)ctx;
	return n->root[0] != 0x77;
}

struct taken {
	fzn_person_names_t *t;
	size_t n;
};

static void take(void *ctx, const fzn_person_name_t *n)
{
	struct taken *const w = ctx;

	w->n++;
	(void)fzn_person_name_keep(w->t, n, &SIGN, NOW, 0);
}

static void passed_on(void)
{
	static uint8_t ask[FZN_GROUP_NAMES_ASK_MAX], answer[65536];
	static fzn_persist_ops_t other_store;
	fzn_person_names_t a = { .store = &STORE }, b;
	uint8_t group[32], sa[FZN_GROUP_NAMES_SUMS][FZN_GROUP_NAMES_SUM_LEN], sb[FZN_GROUP_NAMES_SUMS][FZN_GROUP_NAMES_SUM_LEN];
	const uint8_t *g, *sums;
	struct taken w = { &b, 0 };
	fzn_person_name_t n;
	size_t i, len;
	int more = 7;

	memset(group, 0xaa, sizeof(group));
	other_store = STORE;
	memset(&b, 0, sizeof(b));
	b.store = &other_store;
	b.loaded = 1; /* the store is one: b begins with nothing */
	for (i = 1; i < 60; i++) {
		char name[16];

		snprintf(name, sizeof(name), "P%zu", i);
		n = said((uint8_t)(i * 4u), 1, 500, name);
		(void)fzn_person_name_keep(&a, &n, &SIGN, NOW, 0);
	}
	n = said(0x77, 1, 500, "Nobody");
	(void)fzn_person_name_keep(&a, &n, &SIGN, NOW, 0);
	CHECK(fzn_group_names_sums(&a, &HASH, counts, NULL, sa) && fzn_group_names_sums(&b, &HASH, counts, NULL, sb) && memcmp(sa, sb, sizeof(sa)) != 0,
	      "two that hold other names have the same sums");
	len = fzn_group_names_ask(&b, group, (const uint8_t(*)[8])sb, NULL, 0, counts, NULL, ask, sizeof(ask));
	CHECK(len == 163u && fzn_group_names_ask_read(ask, len, &g, &sums) && !memcmp(g, group, 32u) && !memcmp(sums, sb, sizeof(sb)),
	      "an asking of somebody who knows nobody did not read back");
	CHECK(!fzn_group_names_ask_read(ask, len - 1u, &g, &sums), "one cut short was read");
	len = fzn_group_names_answer(&a, (const uint8_t(*)[8])sa, (const uint8_t(*)[8])sb, counts, NULL, answer, sizeof(answer));
	CHECK(len && fzn_group_names_each(answer, len, take, &w, &more) && w.n == 59u && !more && b.n == 59u && !strcmp(name_of(&b, 0x77), "(none)"),
	      "not everybody in the group is named, or one is who is not in it");
	(void)fzn_group_names_sums(&b, &HASH, counts, NULL, sb);
	CHECK(!memcmp(sa, sb, sizeof(sa)), "one told everything has other sums");
	len = fzn_group_names_answer(&a, (const uint8_t(*)[8])sa, (const uint8_t(*)[8])sb, counts, NULL, answer, sizeof(answer));
	w.n = 0;
	CHECK(len == 5u && fzn_group_names_each(answer, len, take, &w, &more) && !w.n, "one who knows them all is told them again");

	/* ONE CHANGED: his sixteenth alone is told. */
	n = said(0x14, 1, 501, "Eve");
	(void)fzn_person_name_keep(&a, &n, &SIGN, NOW, 0);
	(void)fzn_group_names_sums(&a, &HASH, counts, NULL, sa);
	len = fzn_group_names_answer(&a, (const uint8_t(*)[8])sa, (const uint8_t(*)[8])sb, counts, NULL, answer, sizeof(answer));
	CHECK(fzn_group_names_each(answer, len, take, &w, &more) && w.n == 4u && !strcmp(name_of(&b, 0x14), "Eve"),
	      "one name changed brought more than its sixteenth, or not itself");
	/* AND TOLD WITH AN ASKING, as what was learned since the last. */
	len = fzn_group_names_ask(&a, group, (const uint8_t(*)[8])sa, NULL, a.gen - 1u, counts, NULL, ask, sizeof(ask));
	w.n = 0;
	CHECK(fzn_group_names_each(ask, len, take, &w, NULL) && w.n == 1u, "an asking does not say what was learned since the last");
	len = fzn_group_names_ask(&a, group, (const uint8_t(*)[8])sa, NULL, 0u, counts, NULL, ask, sizeof(ask));
	w.n = 0;
	CHECK(len && fzn_group_names_each(ask, len, take, &w, NULL) && w.n == FZN_GROUP_NAMES_TOLD_MAX, "an asking carries more than it may, or nothing");

	n = said(0x24, 1, 1, "x");
	len = fzn_group_names_ask(&a, group, (const uint8_t(*)[8])sa, n.root, a.gen, counts, NULL, ask, sizeof(ask));
	w.n = 0;
	CHECK(fzn_group_names_each(ask, len, take, &w, NULL) && w.n == 1u, "a first asking does not tell who this person is");

	/* NO ROOM FOR ALL: some, and that there are more. */
	memset(sb, 0, sizeof(sb));
	len = fzn_group_names_answer(&a, (const uint8_t(*)[8])sa, (const uint8_t(*)[8])sb, counts, NULL, answer, 1000u);
	w.n = 0;
	CHECK(len && len <= 1000u && fzn_group_names_each(answer, len, take, &w, &more) && w.n >= 5u && more, "one short answer says it is all, or nothing");
	fzn_person_names_free(&a);
	fzn_person_names_free(&b);
}

/* WHOSE HOST SAYS IT: a group of Ada (0x10), whose host 0x11 is listed, and of Bo (0x20), with 0x21. */
static void in_a_group(void)
{
	fzn_group_t *const g = calloc(1, sizeof(*g));
	fzn_person_name_t n;
	size_t i;

	if (!g) {
		CHECK(0, "no memory for a group");
		return;
	}
	for (i = 0; i < 2u; i++) {
		memset(g->members[i], (int)(0x10u * (i + 1u)), FZN_PUBKEY_LEN);
		memset(g->hosts[i].owner, (int)(0x10u * (i + 1u)), FZN_PUBKEY_LEN);
		memset(g->hosts[i].key, (int)(0x10u * (i + 1u) + 1u), FZN_PUBKEY_LEN);
	}
	g->n_members = g->n_hosts = 2u;
	n = said(0x10, 1, 500, "Ada");
	CHECK(fzn_person_name_in_group(g, &n), "a member's name from her own host does not count");
	n = said(0x10, 0x11, 500, "Ada");
	CHECK(!fzn_person_name_in_group(g, &n), "Bo's host says what Ada is called");
	n = said(0x10, 2, 500, "Ada");
	CHECK(!fzn_person_name_in_group(g, &n), "a host the group does not list says it");
	g->n_members = 1u;
	n = said(0x20, 1, 500, "Bo");
	CHECK(!fzn_person_name_in_group(g, &n), "one who is no member has a name in the group");
	free(g);
}

static void the_word(void)
{
	const uint8_t *name;
	size_t len;

	CHECK(fzn_node_name_word_read((const uint8_t *)"called none", 11u, &name, &len) && len == 4u && !memcmp(name, "none", 4u),
	      "one called none is nobody");
	CHECK(fzn_node_name_word_read((const uint8_t *)"none", 4u, &name, &len) && !len, "no name did not read");
	CHECK(!fzn_node_name_word_read((const uint8_t *)"called ", 7u, &name, &len) && !fzn_node_name_word_read((const uint8_t *)"Ada Lovelace", 12u, &name, &len),
	      "what is no name was read as one");
}

int main(void)
{
	STORE.load = mem_load;
	STORE.save = mem_save;
	STORE.remove = mem_remove;
	STORE.each = mem_each;
	whose_word_is_taken();
	passed_on();
	in_a_group();
	the_word();
	{
		const int before = failures;

		CHECK(0, "deliberate");
		if (failures != before + 1) {
			fprintf(stderr, "person_name_test: a check that fails does not count\n");
			return 1;
		}
		failures = before;
		checks--;
	}
	if (failures) {
		fprintf(stderr, "node person_name_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("node person_name_test: all %d checks passed\n", checks);
	return 0;
}
