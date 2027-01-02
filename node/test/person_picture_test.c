/* person_picture_test -- a person's picture, sec 2225: what may be one, what is
 * kept of a contact's, which of two words stands, and the messages.
 *
 * An in-memory store; no files, no forks, fixed loops. The hash is a stand-in
 * that tells different bytes apart, which is all that is asked of it here.
 */

#include "../person_picture.h"

#include "../schema.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                         \
	do {                                                                                      \
		checks++;                                                                         \
		if (!(cond)) {                                                                    \
			failures++;                                                               \
			fprintf(stderr, "  FAIL person_picture_test.c:%d: %s\n", __LINE__, what); \
		}                                                                                 \
	} while (0)

#define ROWS 24

static struct row {
	int used;
	uint8_t subject[32];
	uint8_t bytes[43u + FZN_PERSON_PICTURE_MAX];
	size_t len;
} rows[ROWS];
static int saves, loads, fail_saves;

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
	struct row *r = slot == FZN_PERSIST_PERSON_PICTURE ? row_of(subject, 0) : NULL;

	(void)ctx;
	loads++;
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
	saves++;
	if (fail_saves || slot != FZN_PERSIST_PERSON_PICTURE || len > sizeof(rows[0].bytes) || !(r = row_of(subject, 1)))
		return 0;
	memcpy(r->bytes, bytes, len);
	r->len = len;
	return 1;
}

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	struct row *r = slot == FZN_PERSIST_PERSON_PICTURE ? row_of(subject, 0) : NULL;

	(void)ctx;
	if (r)
		r->used = 0;
	return 1;
}

static int mem_each(void *ctx, fzn_persist_slot_t slot, int (*fn)(void *arg, const uint8_t subject[FZN_PUBKEY_LEN]), void *arg)
{
	int i;

	(void)ctx;
	for (i = 0; slot == FZN_PERSIST_PERSON_PICTURE && i < ROWS; i++)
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

/* A JPEG by its segments alone: a JFIF head, a table, a frame, a scan with a
 * stuffed FF and a restart in it, and its end. */
static const uint8_t JPEG[] = { 0xff, 0xd8, 0xff, 0xe0, 0, 16, 'J', 'F', 'I', 'F', 0, 1, 1, 0, 0, 1, 0, 1, 0, 0,
	                        0xff, 0xdb, 0, 4, 1, 2, 0xff, 0xc0, 0, 3, 8, 0xff, 0xda, 0, 3, 1, 0x55, 0xff, 0, 0xff, 0xd3, 0x12,
	                        0xff, 0xd9 };
/* A PNG by its chunks alone. */
static const uint8_t PNG[] = { 0x89, 'P', 'N', 'G', 13, 10, 26, 10, 0, 0, 0, 2, 'I', 'H', 'D', 'R', 7, 7, 0, 0, 0, 0,
	                       0, 0, 0, 1, 'I', 'D', 'A', 'T', 9, 0, 0, 0, 0, 0, 0, 0, 0, 'I', 'E', 'N', 'D', 0, 0, 0, 0 };

static void refused_ones(void)
{
	static uint8_t big[FZN_PERSON_PICTURE_MAX + 1u];
	uint8_t b[128];
	size_t cut;
	int whole = 0;

	CHECK(!fzn_person_picture_refused(JPEG, sizeof(JPEG)), "a plain JPEG was refused");
	CHECK(!fzn_person_picture_refused(PNG, sizeof(PNG)), "a plain PNG was refused");
	CHECK(fzn_person_picture_refused((const uint8_t *)"GIF89a....", 10u), "a GIF may be a person's picture");
	CHECK(fzn_person_picture_refused(NULL, 0u), "nothing may be a person's picture");
	/* CUT ANYWHERE it is refused, and read no further than it goes. */
	for (cut = 0; cut < sizeof(JPEG); cut++) {
		uint8_t *part = malloc(cut ? cut : 1u);

		memcpy(part, JPEG, cut);
		whole += fzn_person_picture_refused(part, cut) == NULL;
		free(part);
	}
	for (cut = 0; cut < sizeof(PNG); cut++) {
		uint8_t *part = malloc(cut ? cut : 1u);

		memcpy(part, PNG, cut);
		whole += fzn_person_picture_refused(part, cut) == NULL;
		free(part);
	}
	CHECK(whole == 0, "a picture cut short was taken for a whole one");
	/* SOMETHING AFTER THE END. */
	memcpy(b, JPEG, sizeof(JPEG));
	b[sizeof(JPEG)] = 'x';
	CHECK(fzn_person_picture_refused(b, sizeof(JPEG) + 1u), "a JPEG with something after it was taken");
	memcpy(b, PNG, sizeof(PNG));
	b[sizeof(PNG)] = 'x';
	CHECK(fzn_person_picture_refused(b, sizeof(PNG) + 1u), "a PNG with something after it was taken");
	/* WHERE IT WAS TAKEN: an EXIF segment, a comment, a JFIF head that is longer. */
	memcpy(b, JPEG, 20u);
	memcpy(b + 20, "\xff\xe1\x00\x08" "Exif\0\0", 10u);
	memcpy(b + 30, JPEG + 20, sizeof(JPEG) - 20u);
	CHECK(fzn_person_picture_refused(b, sizeof(JPEG) + 10u), "a JPEG that says where it was taken was let through");
	b[21] = 0xfe;
	CHECK(fzn_person_picture_refused(b, sizeof(JPEG) + 10u), "a JPEG with a comment was let through");
	b[21] = 0xe2;
	CHECK(fzn_person_picture_refused(b, sizeof(JPEG) + 10u), "a JPEG with a profile was let through");
	memcpy(b, PNG, sizeof(PNG));
	memcpy(b + 26, "tEXt", 4u);
	CHECK(fzn_person_picture_refused(b, sizeof(PNG)), "a PNG with words in it was let through");
	memcpy(b + 26, "eXIf", 4u);
	CHECK(fzn_person_picture_refused(b, sizeof(PNG)), "a PNG that says where it was taken was let through");
	/* TOO LARGE, whole as it is: one PNG chunk of all the rest. */
	memcpy(big, PNG, sizeof(PNG));
	cut = sizeof(big) - 8u - 14u - 12u - 12u;
	big[22] = 0, big[23] = (uint8_t)(cut >> 16), big[24] = (uint8_t)(cut >> 8), big[25] = (uint8_t)cut;
	memcpy(big + sizeof(big) - 12u, PNG + sizeof(PNG) - 12u, 12u);
	CHECK(fzn_person_picture_refused(big, sizeof(big)), "a picture of more than 48 KiB was let through");
	cut--;
	big[23] = (uint8_t)(cut >> 16), big[24] = (uint8_t)(cut >> 8), big[25] = (uint8_t)cut;
	memcpy(big + sizeof(big) - 13u, PNG + sizeof(PNG) - 12u, 12u);
	CHECK(!fzn_person_picture_refused(big, sizeof(big) - 1u), "one of 48 KiB was refused");
}

static void messages(void)
{
	static uint8_t out[FZN_PERSON_PICTURE_ANSWER_MAX + 1u];
	uint8_t h[32], none[32];
	fzn_person_picture_said_t s, r;
	const uint8_t *p;
	uint64_t at = 0;
	size_t n, i;
	int took = 0;

	memset(h, 0x42, sizeof(h));
	memset(none, 0, sizeof(none));
	n = fzn_person_picture_ask(h, out, sizeof(out));
	CHECK(n == FZN_PERSON_PICTURE_ASK_LEN && fzn_person_picture_ask_read(out, n, &p) && memcmp(p, h, 32u) == 0, "an ask did not read back");
	CHECK(!fzn_person_picture_ask_read(out, n - 1u, &p) && !fzn_person_picture_ask_read(out, n + 1u, &p), "an ask of another length was read");
	n = fzn_person_picture_news(77u, h, out, sizeof(out));
	CHECK(n == FZN_PERSON_PICTURE_NEWS_LEN && fzn_person_picture_news_read(out, n, &at, &p) && at == 77u && memcmp(p, h, 32u) == 0,
	      "news did not read back");
	CHECK(!fzn_person_picture_news_read(out, n - 1u, &at, &p), "news cut short was read");

	memset(&s, 0, sizeof(s));
	s.state = FZN_PERSON_PICTURE_SAYS_HERE;
	s.at = 9u;
	s.hash = h;
	s.bytes = JPEG;
	s.len = sizeof(JPEG);
	n = fzn_person_picture_answer(&s, out, sizeof(out));
	CHECK(n == 43u + sizeof(JPEG) && fzn_person_picture_answer_read(out, n, &r) && r.at == 9u && r.len == sizeof(JPEG)
	              && memcmp(r.bytes, JPEG, r.len) == 0 && memcmp(r.hash, h, 32u) == 0,
	      "an answer did not read back");
	for (i = 0; i < 47u; i++)
		took += fzn_person_picture_answer_read(out, i, &r);
	CHECK(took == 0, "an answer cut before its picture begins was read");
	out[43] = 'G';
	CHECK(!fzn_person_picture_answer_read(out, n, &r), "an answer whose bytes are no picture was read");
	out[43] = 0xff;
	out[2] = 0;
	CHECK(!fzn_person_picture_answer_read(out, n, &r), "none, with bytes, was read");
	out[2] = 1;
	CHECK(!fzn_person_picture_answer_read(out, n, &r), "the same, with bytes, was read");
	out[2] = 4;
	CHECK(!fzn_person_picture_answer_read(out, n, &r), "a state nobody named was read");
	out[2] = 2;
	memset(out + 11, 0, 32u);
	CHECK(!fzn_person_picture_answer_read(out, n, &r), "a picture of no hash was read");
	s.bytes = NULL;
	s.len = 0;
	CHECK(!fzn_person_picture_answer(&s, out, sizeof(out)), "a picture without its bytes was written");
	s.state = FZN_PERSON_PICTURE_SAYS_LATER;
	CHECK(fzn_person_picture_answer(&s, out, sizeof(out)) == 43u && fzn_person_picture_answer_read(out, 43u, &r)
	              && r.state == FZN_PERSON_PICTURE_SAYS_LATER && r.len == 0u,
	      "one still to come did not read back");
	s.state = FZN_PERSON_PICTURE_SAYS_NONE;
	CHECK(!fzn_person_picture_answer(&s, out, sizeof(out)), "none, with a hash, was written");
	s.hash = none;
	CHECK(fzn_person_picture_answer(&s, out, sizeof(out)) == 43u && fzn_person_picture_answer_read(out, 43u, &r), "none did not read back");
	/* ONE LONGER THAN A PICTURE MAY BE, said by whoever sent it. */
	memset(out, 0xff, sizeof(out));
	out[0] = 11u, out[1] = 87u, out[2] = 2u, out[44] = 0xd8;
	CHECK(fzn_person_picture_answer_read(out, sizeof(out) - 1u, &r) && r.len == FZN_PERSON_PICTURE_MAX, "one of 48 KiB was not read");
	CHECK(!fzn_person_picture_answer_read(out, sizeof(out), &r), "one of more than 48 KiB was read");
}

/* A GROUP'S, sec 2265: asked by its id and hash, answered with that hash and the bytes. */
static void group_messages(void)
{
	static uint8_t out[FZN_PERSON_PICTURE_ANSWER_MAX + 1u];
	const uint8_t *id, *hash, *bytes;
	uint8_t g[32], h[32], none[32];
	size_t n, i, len = 0;
	int took = 0;

	memset(g, 0x33, sizeof(g));
	memset(h, 0x44, sizeof(h));
	memset(none, 0, sizeof(none));
	n = fzn_group_picture_ask(g, h, out, sizeof(out));
	CHECK(n == FZN_GROUP_PICTURE_ASK_LEN && fzn_group_picture_ask_read(out, n, &id, &hash) && memcmp(id, g, 32u) == 0
	              && memcmp(hash, h, 32u) == 0,
	      "an ask for a group's picture did not read back");
	CHECK(!fzn_group_picture_ask_read(out, n - 1u, &id, &hash) && !fzn_group_picture_ask_read(out, n + 1u, &id, &hash),
	      "an ask for a group's picture of another length was read");
	CHECK(!fzn_group_picture_ask(g, h, out, n - 1u), "an ask that does not fit was written");
	n = fzn_group_picture_answer(h, JPEG, sizeof(JPEG), out, sizeof(out));
	CHECK(n > sizeof(JPEG) + 32u && fzn_group_picture_answer_read(out, n, &hash, &bytes, &len) && len == sizeof(JPEG)
	              && memcmp(hash, h, 32u) == 0 && memcmp(bytes, JPEG, len) == 0,
	      "a group's picture did not read back");
	for (i = 0; i < n - sizeof(JPEG) + 1u; i++)
		took += fzn_group_picture_answer_read(out, i, &hash, &bytes, &len);
	CHECK(took == 0, "an answer cut before its picture begins was read");
	CHECK(!fzn_group_picture_answer(h, JPEG, 0u, out, sizeof(out))
	              && !fzn_group_picture_answer(h, JPEG, sizeof(JPEG), out, n - 1u),
	      "an answer of no bytes, or one that does not fit, was written");
	out[n - sizeof(JPEG)] = 'G';
	CHECK(!fzn_group_picture_answer_read(out, n, &hash, &bytes, &len), "an answer whose bytes are no picture was read");
}

/* WHO IS ASKED FOR A GROUP'S PICTURE: one at a time, none twice till all were, then after a wait. */
static void group_wants(void)
{
	fzn_group_picture_wants_t t;
	uint8_t g[2][32], h[2][32], host[3][32];
	uint64_t now = 1000000u;
	unsigned i, due = 0;

	memset(&t, 0, sizeof(t));
	for (i = 0; i < 2u; i++) {
		memset(g[i], 0x31 + (int)i, 32u);
		memset(h[i], 0x41 + (int)i, 32u);
	}
	for (i = 0; i < 3u; i++)
		memset(host[i], 0x51 + (int)i, 32u);
	CHECK(!fzn_group_picture_want_ask(&t, g[0], host[0], now), "a picture nobody wants was asked for");
	CHECK(fzn_group_picture_want(&t, g[0], h[0], now) == 1 && fzn_group_picture_want(&t, g[0], h[0], now) == 0
	              && fzn_group_picture_want(&t, g[1], h[1], now) == 1 && t.n == 2u,
	      "two groups' pictures were not wanted once each");
	CHECK(fzn_group_picture_want_ask(&t, g[0], host[0], now) != NULL && !fzn_group_picture_want_ask(&t, g[0], host[1], now),
	      "one was asked of two hosts at once, or of none");
	CHECK(fzn_group_picture_want_ask(&t, g[1], host[1], now) != NULL, "another group's waited for the first's");
	fzn_group_picture_want_vain(&t, g[0], host[0]);
	CHECK(!fzn_group_picture_want_ask(&t, g[0], host[0], now), "a host that has it not was asked again before the others");
	{
		const uint8_t *const asked = fzn_group_picture_want_ask(&t, g[0], host[1], now);

		CHECK(asked && memcmp(asked, h[0], 32u) == 0, "the next host was not asked once the first had it not");
	}
	/* ONE THAT NEVER SAYS ANYTHING gives the others their turn. */
	CHECK(!fzn_group_picture_want_ask(&t, g[0], host[2], now + 9999u) && fzn_group_picture_want_ask(&t, g[0], host[2], now + 10000u) != NULL,
	      "a host's answer was waited for not at all, or for ever");
	fzn_group_picture_want_vain(&t, g[0], host[1]);
	fzn_group_picture_want_vain(&t, g[0], host[2]);
	now += 20000u;
	fzn_group_picture_wants_round(&t, now); /* some were asked in the round before this */
	CHECK(!fzn_group_picture_want_ask(&t, g[0], host[0], now), "the first was asked again at once");
	fzn_group_picture_wants_round(&t, now); /* and nobody in that one */
	CHECK(!fzn_group_picture_want_ask(&t, g[0], host[0], now + 59999u) && fzn_group_picture_want_ask(&t, g[0], host[0], now + 60000u) != NULL,
	      "everybody asked in vain, and they are asked again at once, or never");
	/* A LONGER WAIT EACH TIME, eight minutes at the most. */
	for (i = 0; i < 9u; i++) {
		now += 480000u;
		(void)fzn_group_picture_want_ask(&t, g[0], host[0], now);
		fzn_group_picture_wants_round(&t, now);
		fzn_group_picture_want_vain(&t, g[0], host[0]);
		fzn_group_picture_wants_round(&t, now);
	}
	CHECK(!fzn_group_picture_want_ask(&t, g[0], host[0], now + 479999u) && fzn_group_picture_want_ask(&t, g[0], host[0], now + 480000u) != NULL,
	      "the wait did not grow, or grew past eight minutes");
	/* ANOTHER PICTURE CHOSEN is asked of everybody afresh. */
	fzn_group_picture_want_vain(&t, g[0], host[0]);
	CHECK(fzn_group_picture_want(&t, g[0], h[1], now) == 1 && fzn_group_picture_want_ask(&t, g[0], host[0], now) != NULL,
	      "another picture waited as the one before it did");
	fzn_group_picture_want_drop(&t, g[0]);
	CHECK(t.n == 1u && !fzn_group_picture_wanted(&t, g[0]) && fzn_group_picture_wanted(&t, g[1]), "the wrong one was let go");
	/* ROUNDS FOR IT, five and no more. */
	CHECK(!fzn_group_picture_wants_due(&t, 1000000u + 2999u), "a round was begun at once");
	for (i = 0; i < 600u; i++)
		due += (unsigned)fzn_group_picture_wants_due(&t, 1003000u + i * 1000u);
	CHECK(due == 5u, "not five rounds were brought forward for one picture");
	/* SOMEBODY IS BACK, sec 2306: asked again at once, and a round begun for it though the five are
	 * spent and the others wait, who are not asked again for it. */
	now += 2000000u;
	CHECK(fzn_group_picture_wants_again(&t, host[1], now) == 0u && !fzn_group_picture_wants_due(&t, now), "a round was begun for what waits for nobody");
	fzn_group_picture_want_vain(&t, g[1], host[0]);
	fzn_group_picture_want_vain(&t, g[1], host[1]);
	fzn_group_picture_wants_round(&t, now);
	fzn_group_picture_wants_round(&t, now);
	CHECK(!fzn_group_picture_want_ask(&t, g[1], host[1], now), "the wait had not begun");
	CHECK(fzn_group_picture_wants_again(&t, host[1], now) == 1u && fzn_group_picture_wants_due(&t, now) && !fzn_group_picture_wants_due(&t, now),
	      "no round was begun as somebody came back, or more than one");
	CHECK(!fzn_group_picture_want_ask(&t, g[1], host[0], now) && fzn_group_picture_want_ask(&t, g[1], host[1], now) != NULL,
	      "whoever is back was not asked, or those who had it not were");
	fzn_group_picture_want_vain(&t, g[1], host[1]);
	fzn_group_picture_wants_round(&t, now);
	fzn_group_picture_wants_round(&t, now);
	CHECK(!fzn_group_picture_want_ask(&t, g[1], host[0], now + 59999u) && fzn_group_picture_want_ask(&t, g[1], host[0], now + 60000u) != NULL,
	      "the wait began anew for one that is back, or never ends");
	/* TWO BACK within ten seconds have one round between them, ten seconds after the last. */
	now += 200000u;
	fzn_group_picture_want_vain(&t, g[1], host[0]);
	(void)fzn_group_picture_wants_again(&t, host[1], now);
	CHECK(fzn_group_picture_wants_due(&t, now), "a round did not begin as one came back");
	(void)fzn_group_picture_wants_again(&t, host[2], now + 1000u);
	(void)fzn_group_picture_wants_again(&t, host[0], now + 2000u);
	CHECK(!fzn_group_picture_wants_due(&t, now + 9999u) && fzn_group_picture_wants_due(&t, now + 10000u)
	              && !fzn_group_picture_wants_due(&t, now + 10001u),
	      "each host that is back began a round of its own, or the second none");
	/* THE LAST OF A HUNDRED IS ASKED, with somebody back at every one, sec 2306: it alone has it. */
	fzn_group_picture_want_drop(&t, g[1]);
	(void)fzn_group_picture_want(&t, g[1], h[1], now);
	for (i = 0; i < 400u && due != 100u; i++) {
		uint8_t m[32];
		unsigned k;

		(void)fzn_group_picture_wants_again(&t, host[0], now);
		for (k = 0; k < 100u; k++) {
			memset(m, (int)k, sizeof(m));
			if (fzn_group_picture_want_ask(&t, g[1], m, now)) {
				fzn_group_picture_want_vain(&t, g[1], m);
				due = k + 1u;
				break;
			}
		}
		fzn_group_picture_wants_round(&t, now);
		now += 9000u;
	}
	CHECK(due == 100u && i <= 100u, "the last of a hundred was never asked while somebody was back every few seconds");
	fzn_group_picture_want_drop(&t, g[1]);
	free(t.row);
}

static void words(void)
{
	uint8_t h[32], want[32], none[32];
	char hex[65];
	int i;

	memset(none, 0, sizeof(none));
	for (i = 0; i < 32; i++) {
		want[i] = (uint8_t)(i * 7 + 3);
		snprintf(hex + 2 * i, 3u, "%02x", want[i]);
	}
	CHECK(fzn_node_picture_word_read((const uint8_t *)hex, 64u, h) && memcmp(h, want, 32u) == 0, "a hash did not read back");
	CHECK(fzn_node_picture_word_read((const uint8_t *)"none", 4u, h) && memcmp(h, none, 32u) == 0, "none did not read as none");
	CHECK(!fzn_node_picture_word_read((const uint8_t *)hex, 63u, h) && !fzn_node_picture_word_read((const uint8_t *)"some", 4u, h),
	      "what is no word was read as one");
	hex[5] = 'G';
	CHECK(!fzn_node_picture_word_read((const uint8_t *)hex, 64u, h), "a word that is not hex was read");
}

int main(void)
{
	static uint8_t out[FZN_PERSON_PICTURE_MAX];
	const fzn_hash_ops_t hash = { toy_hash, NULL };
	fzn_persist_ops_t store;
	fzn_person_pictures_t t, again;
	uint8_t a[32], b[32], hj[32], hp[32], none[32], other[32];
	size_t len = 0;
	int i, had;

	memset(&store, 0, sizeof(store));
	store.load = mem_load;
	store.save = mem_save;
	store.remove = mem_remove;
	store.each = mem_each;
	memset(&t, 0, sizeof(t));
	memset(&again, 0, sizeof(again));
	t.store = again.store = &store;
	t.hash = again.hash = &hash;
	memset(a, 0xaa, sizeof(a));
	memset(b, 0xbb, sizeof(b));
	memset(none, 0, sizeof(none));
	memset(other, 0x11, sizeof(other));
	(void)toy_hash(NULL, hj, 32u, JPEG, sizeof(JPEG));
	(void)toy_hash(NULL, hp, 32u, PNG, sizeof(PNG));

	refused_ones();
	messages();
	group_messages();
	group_wants();
	words();

	CHECK(!fzn_person_picture_of(&t, a), "somebody never asked has a row");
	CHECK(fzn_person_picture_keep(&t, a, 5u, hj, JPEG, sizeof(JPEG)) == FZN_PERSON_PICTURE_OK
	              && fzn_person_picture_bytes(&t, a, out, sizeof(out), &len) && len == sizeof(JPEG) && memcmp(out, JPEG, len) == 0,
	      "a picture was not kept");
	/* AT REST: the same word again and again costs the store nothing. */
	had = saves + loads;
	for (i = 0; i < 50; i++)
		if (fzn_person_picture_keep(&t, a, 5u, hj, NULL, 0u) != FZN_PERSON_PICTURE_SAME)
			break;
	CHECK(i == 50 && saves + loads == had, "the picture held said again cost the store something");

	/* NOT WHAT THEY WERE SAID TO BE, and nothing of it kept. */
	CHECK(fzn_person_picture_keep(&t, a, 6u, hp, JPEG, sizeof(JPEG)) == FZN_PERSON_PICTURE_REFUSED
	              && fzn_person_picture_keep(&t, a, 6u, other, NULL, 0u) == FZN_PERSON_PICTURE_REFUSED
	              && fzn_person_picture_keep(&t, a, 6u, none, JPEG, sizeof(JPEG)) == FZN_PERSON_PICTURE_MALFORMED
	              && fzn_person_picture_of(&t, a)->at == 5u,
	      "bytes that are not of their hash were kept");
	(void)toy_hash(NULL, other, 32u, (const uint8_t *)"GIF89a", 6u);
	CHECK(fzn_person_picture_keep(&t, a, 6u, other, (const uint8_t *)"GIF89a", 6u) == FZN_PERSON_PICTURE_REFUSED, "what is no picture was kept");

	/* THE SAME PICTURE BY A LATER WORD needs no bytes; another replaces it. */
	CHECK(fzn_person_picture_keep(&t, a, 7u, hj, NULL, 0u) == FZN_PERSON_PICTURE_SAME && fzn_person_picture_of(&t, a)->at == 7u
	              && fzn_person_picture_bytes(&t, a, out, sizeof(out), &len) && len == sizeof(JPEG),
	      "the same picture by a later word was lost");
	CHECK(fzn_person_picture_keep(&t, a, 8u, hp, PNG, sizeof(PNG)) == FZN_PERSON_PICTURE_OK
	              && fzn_person_picture_bytes(&t, a, out, sizeof(out), &len) && len == sizeof(PNG),
	      "another picture did not replace it");

	/* AN OLDER WORD, of a host that has not heard: left once, taken when it is
	 * said again with nothing newer between, and counted from anew where it was. */
	CHECK(fzn_person_picture_keep(&t, a, 5u, hj, JPEG, sizeof(JPEG)) == FZN_PERSON_PICTURE_OLDER && fzn_person_picture_of(&t, a)->at == 8u,
	      "an older word took a newer one's place");
	CHECK(fzn_person_picture_keep(&t, a, 8u, hp, NULL, 0u) == FZN_PERSON_PICTURE_SAME
	              && fzn_person_picture_keep(&t, a, 5u, hj, JPEG, sizeof(JPEG)) == FZN_PERSON_PICTURE_OLDER,
	      "an older word was taken though the newer was said between");
	CHECK(fzn_person_picture_keep(&t, a, 5u, hj, JPEG, sizeof(JPEG)) == FZN_PERSON_PICTURE_OK && fzn_person_picture_of(&t, a)->at == 5u,
	      "a word their hosts all say now was never taken");
	CHECK(fzn_person_picture_cmp(5u, hj, 5u, hj) == 0 && fzn_person_picture_cmp(6u, none, 5u, hj) > 0
	              && (fzn_person_picture_cmp(5u, hj, 5u, hp) > 0) == (memcmp(hj, hp, 32u) > 0),
	      "two words are not told apart as they should be");

	/* THIS PERSON'S OWN is whatever the caller says, older or not. */
	CHECK(fzn_person_picture_keep(&t, fzn_person_picture_own, 9u, hp, PNG, sizeof(PNG)) == FZN_PERSON_PICTURE_OK
	              && fzn_person_picture_keep(&t, fzn_person_picture_own, 3u, hj, JPEG, sizeof(JPEG)) == FZN_PERSON_PICTURE_OK,
	      "this person's own did not follow the caller");

	/* TAKEN AWAY, and one who never had any: a row that says so, once. */
	CHECK(fzn_person_picture_keep(&t, a, 10u, none, NULL, 0u) == FZN_PERSON_PICTURE_OK && fzn_person_picture_of(&t, a)->len == 0u
	              && !fzn_person_picture_bytes(&t, a, out, sizeof(out), &len),
	      "one taken away is still there");
	CHECK(fzn_person_picture_seat(&t, b) && !fzn_person_picture_of(&t, b)->kept && !row_of(b, 0), "a seat was written");
	CHECK(fzn_person_picture_keep(&t, b, 0u, none, NULL, 0u) == FZN_PERSON_PICTURE_SAME && row_of(b, 0), "one who has none was not kept");
	had = saves;
	CHECK(fzn_person_picture_keep(&t, b, 0u, none, NULL, 0u) == FZN_PERSON_PICTURE_SAME && saves == had, "none said again was written again");

	/* READ BACK, as after a restart. */
	CHECK(fzn_person_picture_of(&again, a) && again.n == 3u && again.unread == 0u && fzn_person_picture_of(&again, a)->at == 10u
	              && fzn_person_picture_of(&again, a)->kept && fzn_person_picture_bytes(&again, fzn_person_picture_own, out, sizeof(out), &len)
	              && len == sizeof(JPEG),
	      "it did not read back");

	/* CHANGED ON THE DISK: not given for what it was. */
	row_of(fzn_person_picture_own, 0)->bytes[60] ^= 1u;
	CHECK(!fzn_person_picture_bytes(&again, fzn_person_picture_own, out, sizeof(out), &len), "bytes that changed in the store were given");

	/* FORGOTTEN, from the middle. */
	CHECK(fzn_person_picture_forget(&t, a) == 1 && !row_of(a, 0) && !fzn_person_picture_of(&t, a) && fzn_person_picture_of(&t, b)
	              && fzn_person_picture_of(&t, fzn_person_picture_own) && fzn_person_picture_forget(&t, a) == 0,
	      "one forgotten is kept, or took another with it");
	for (i = 0; i < 15; i++) {
		memset(other, i + 1, sizeof(other));
		if (fzn_person_picture_keep(&t, other, 1u, hj, JPEG, sizeof(JPEG)) != FZN_PERSON_PICTURE_OK)
			break;
	}
	CHECK(i == 15 && t.n == 17u, "more than the table begins with were not kept");

	fail_saves = 1;
	CHECK(fzn_person_picture_keep(&t, a, 1u, hj, JPEG, sizeof(JPEG)) == FZN_PERSON_PICTURE_BACKEND && !fzn_person_picture_of(&t, a),
	      "a refused write was kept in memory");
	fail_saves = 0;
	/* A ROW NOT ONE is counted and passed over. */
	fzn_person_pictures_free(&again);
	again.store = &store;
	row_of(b, 0)->bytes[0] = 2u;
	CHECK(!fzn_person_picture_of(&again, b) && again.unread == 1u, "a version-2 row was read");

	fzn_person_pictures_free(&t);
	fzn_person_pictures_free(&again);
	if (failures) {
		fprintf(stderr, "person_picture_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("person_picture_test: all %d checks passed\n", checks);
	return 0;
}
