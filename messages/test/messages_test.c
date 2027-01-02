/* messages_test -- conversations in the journal, sec 526: lines sealed
 * under a key per conversation and month, listed newest first across a
 * user's devices, marked, rebuilt, and trimmed only by a key destroyed on
 * purpose. Real Ed25519, BLAKE2b and XChaCha20-Poly1305 throughout. */

#include "../messages.h"
#include "../reply.h"
#include "../../chain/sign_monocypher.h"
#include "../../session/aead_monocypher.h"
#include "../../session/hash_monocypher.h"

#include <monocypher-ed25519.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
static int checks;

static void check_at(int ok, int line, const char *what)
{
	checks++;
	if (ok)
		return;
	failures++;
	fprintf(stderr, "  FAIL messages_test.c:%d: %s\n", line, what);
}

#define CHECK(cond, what) check_at((cond) ? 1 : 0, __LINE__, what)

/* ---- randomness and a clock ------------------------------------------------- */

static uint8_t rng_counter;

static int counter_fill(void *ctx, uint8_t *out, size_t len)
{
	size_t i;

	(void)ctx;
	for (i = 0; i < len; i++)
		out[i] = (uint8_t)(rng_counter++ * 37u + 11u);
	return 1;
}

static const fzn_random_ops_t RNG = { counter_fill, NULL };

/* 2026-10-08 12:00 UTC, which is epoch (2026 - 1970) * 12 + 9 = 681. */
#define OCTOBER_2026 1791460800000ull
static uint64_t clock_ms;

static uint64_t now_ms(void)
{
	return clock_ms += 1000u;
}

/* ---- a persist store in memory ----------------------------------------------- */

#define ROWS 640u

typedef struct row {
	int used;
	fzn_persist_slot_t slot;
	int has_subject;
	uint8_t subject[FZN_PUBKEY_LEN];
	size_t len;
	uint8_t bytes[4096];
} row_t;

typedef struct mem {
	row_t rows[ROWS];
} mem_t;

static row_t *find(mem_t *m, fzn_persist_slot_t slot, const uint8_t *subject)
{
	size_t i;

	for (i = 0; i < ROWS; i++)
		if (m->rows[i].used && m->rows[i].slot == slot
		    && m->rows[i].has_subject == (subject != NULL)
		    && (!subject || memcmp(m->rows[i].subject, subject, FZN_PUBKEY_LEN) == 0))
			return &m->rows[i];
	return NULL;
}

/* States read, for a walk that must not read the done lines below its
 * floor again. */
static size_t state_loads;
/* And rows of lines kept, sec 2185. */
static size_t slot_loads;

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                    size_t cap, size_t *len)
{
	row_t *r = find((mem_t *)ctx, slot, subject);

	state_loads += slot == FZN_PERSIST_MESSAGE_STATE;
	slot_loads += slot == FZN_PERSIST_MESSAGE_SLIP;
	if (!r || r->len > cap)
		return 0;
	memcpy(out, r->bytes, r->len);
	*len = r->len;
	return 1;
}

/* SAVES LEFT BEFORE A POWER CUT, or -1 for none: the cut save and every one
 * after it do not land, as a crash between two would leave them. */
static long saves_left = -1;

/* Line rows holding an edit's words written over by one without them, sec 2170: an
 * operation journal keeps what such a row said, where a removal first erases it. */
static size_t line_rewrites;

static int holds_changed(const uint8_t *bytes, size_t len)
{
	size_t i;

	for (i = 0; i + 8u <= len; i++)
		if (memcmp(bytes + i, "-changed", 8u) == 0)
			return 1;
	return 0;
}

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                    const uint8_t *bytes, size_t len)
{
	mem_t *m = (mem_t *)ctx;
	row_t *r = find(m, slot, subject);
	size_t i;

	if (saves_left == 0)
		return 0;
	if (saves_left > 0)
		saves_left--;
	if (len > sizeof(r->bytes))
		return 0;
	for (i = 0; !r && i < ROWS; i++)
		if (!m->rows[i].used)
			r = &m->rows[i];
	if (!r)
		return 0;
	line_rewrites += r->used && slot == FZN_PERSIST_MESSAGE_LINE && holds_changed(r->bytes, r->len)
	                 && !holds_changed(bytes, len);
	r->used = 1;
	r->slot = slot;
	r->has_subject = subject != NULL;
	if (subject)
		memcpy(r->subject, subject, FZN_PUBKEY_LEN);
	memcpy(r->bytes, bytes, len);
	r->len = len;
	return 1;
}

static int mem_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max, size_t *count)
{
	mem_t *m = (mem_t *)ctx;
	size_t i, n = 0;

	for (i = 0; i < ROWS; i++)
		if (m->rows[i].used && m->rows[i].slot == slot && m->rows[i].has_subject) {
			if (n >= max)
				return 0;
			memcpy(out + (n * FZN_PUBKEY_LEN), m->rows[i].subject, FZN_PUBKEY_LEN);
			n++;
		}
	*count = n;
	return 1;
}

/* Line rows removed, for a trim that must remove before it saves. */
static size_t line_removes;

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	row_t *r = find((mem_t *)ctx, slot, subject);

	line_removes += slot == FZN_PERSIST_MESSAGE_LINE && r != NULL;

	if (r)
		memset(r, 0, sizeof(*r));
	return 1;
}

static size_t rows_in(mem_t *m, fzn_persist_slot_t slot)
{
	size_t i, n = 0;

	for (i = 0; i < ROWS; i++)
		n += m->rows[i].used && m->rows[i].slot == slot;
	return n;
}

/* A STORE FOR A DEEP CONVERSATION, sec 613: rows by hash, on the heap,
 * since the one above is searched end to end and holds a few hundred. */
#define DEEP_SLOTS 32768u

static struct {
	int used;
	fzn_persist_slot_t slot;
	uint8_t subject[FZN_PUBKEY_LEN];
	size_t len;
	uint8_t *bytes;
} deep_rows[DEEP_SLOTS];
static int deep;
/* Index rows read, for a page that must cost its own lines; and lines'
 * rows read, for what is still to settle (sec 1989). */
static size_t index_loads, line_loads;

static size_t deep_find(fzn_persist_slot_t slot, const uint8_t *subject, int *found)
{
	size_t h = ((size_t)subject[0] << 8 | subject[1]) ^ ((size_t)subject[2] << 16) ^ (size_t)slot;

	for (h %= DEEP_SLOTS;; h = (h + 1u) % DEEP_SLOTS)
		if (!deep_rows[h].used
		    || (deep_rows[h].slot == slot
		        && memcmp(deep_rows[h].subject, subject, FZN_PUBKEY_LEN) == 0)) {
			*found = deep_rows[h].used;
			return h;
		}
}

static int deep_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                     size_t cap, size_t *len)
{
	int found;
	size_t h;

	(void)ctx;
	state_loads += slot == FZN_PERSIST_MESSAGE_STATE;
	index_loads += slot == FZN_PERSIST_MESSAGE_INDEX;
	line_loads += slot == FZN_PERSIST_MESSAGE_LINE;
	if (!subject)
		return 0;
	h = deep_find(slot, subject, &found);
	if (!found || deep_rows[h].len > cap)
		return 0;
	memcpy(out, deep_rows[h].bytes, deep_rows[h].len);
	*len = deep_rows[h].len;
	return 1;
}

static int deep_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                     const uint8_t *bytes, size_t len)
{
	uint8_t *copy;
	int found;
	size_t h;

	(void)ctx;
	if (!subject || !(copy = malloc(len ? len : 1u)))
		return 0;
	h = deep_find(slot, subject, &found);
	free(deep_rows[h].bytes);
	memcpy(copy, bytes, len);
	deep_rows[h].used = 1;
	deep_rows[h].slot = slot;
	memcpy(deep_rows[h].subject, subject, FZN_PUBKEY_LEN);
	deep_rows[h].bytes = copy;
	deep_rows[h].len = len;
	return 1;
}

/* Removal empties the row's bytes and keeps its place, so a search past it
 * goes on. */
static int deep_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	int found;
	size_t h;

	(void)ctx;
	if (!subject)
		return 1;
	h = deep_find(slot, subject, &found);
	if (found) {
		deep_rows[h].slot = (fzn_persist_slot_t)-1;
		memset(deep_rows[h].subject, 0, FZN_PUBKEY_LEN);
	}
	return 1;
}

static void deep_clear(void)
{
	size_t i;

	for (i = 0; i < DEEP_SLOTS; i++) {
		free(deep_rows[i].bytes);
		memset(&deep_rows[i], 0, sizeof(deep_rows[i]));
	}
}

/* ---- one record store in memory, shared by both devices' journals ---------- */

/* Room for a conversation past FZN_MESSAGES_WALK_MAX, sec 613, and for
 * 5200 lines and a mark of each, sec 1989. */
#define RECS (2u * 5200u + 160u)

static struct rec {
	uint8_t issuer[FZN_PUBKEY_LEN];
	uint32_t stream;
	uint64_t seq;
	size_t len;
	uint8_t bytes[FZN_RECORD_MAX_LEN];
} recs[RECS];
static size_t n_recs;

static int rec_put(void *ctx, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq,
                   const uint8_t *bytes, size_t len)
{
	(void)ctx;
	if (n_recs >= RECS)
		return 0;
	memcpy(recs[n_recs].issuer, issuer, FZN_PUBKEY_LEN);
	recs[n_recs].stream = stream;
	recs[n_recs].seq = seq;
	recs[n_recs].len = len;
	memcpy(recs[n_recs].bytes, bytes, len);
	n_recs++;
	return 1;
}

/* Every record read, for a listing that must read one conversation only. */
static size_t rec_reads;

static int rec_get(void *ctx, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq,
                   uint8_t *out, size_t cap, size_t *len_out, int *found_out)
{
	size_t i;

	(void)ctx;
	rec_reads++;
	*found_out = 0;
	for (i = 0; i < n_recs; i++)
		if (recs[i].seq == seq && recs[i].stream == stream
		    && memcmp(recs[i].issuer, issuer, FZN_PUBKEY_LEN) == 0) {
			*found_out = 1;
			if (recs[i].len > cap)
				return 0;
			memcpy(out, recs[i].bytes, recs[i].len);
			*len_out = recs[i].len;
			return 1;
		}
	return 1;
}

static fzn_record_store_ops_t rops = { rec_put, rec_get, NULL, NULL };

/* ---- two devices of one user, and two contacts ----------------------------- */

typedef struct device {
	fzn_sign_monocypher_t key;
	fzn_sign_ops_t sign;
	uint8_t pub[FZN_PUBKEY_LEN];
	mem_t store;
	fzn_persist_ops_t store_ops;
	fzn_node_journal_t journal;
	fzn_messages_t m;
} device_t;

static device_t A, B;
static fzn_aead_ops_t AEAD;
static fzn_hash_ops_t HASH;
static uint8_t devices[2][FZN_PUBKEY_LEN];
static uint8_t X[FZN_PUBKEY_LEN], Y[FZN_PUBKEY_LEN];

static void device_up(device_t *d, uint8_t seed_byte, size_t device_count)
{
	uint8_t seed[32];

	memset(d, 0, sizeof(*d));
	memset(seed, seed_byte, sizeof(seed));
	crypto_ed25519_key_pair(d->key.secret_key, d->pub, seed);
	d->key.can_sign = 1;
	fzn_sign_monocypher_init(&d->sign, &d->key);
	d->store_ops.load = mem_load;
	d->store_ops.save = mem_save;
	d->store_ops.list = mem_list;
	d->store_ops.remove = mem_remove;
	d->store_ops.ctx = &d->store;
	(void)fzn_node_journal_init_store(&d->journal, &rops, &d->sign, &HASH);
	(void)fzn_node_journal_follow_stream(&d->journal, d->pub, FZN_MESSAGE_STREAM, NULL);
	d->m.store = &d->store_ops;
	d->m.journal = &d->journal;
	d->m.issuer = d->pub;
	d->m.sign = &d->sign;
	d->m.rng = &RNG;
	d->m.aead = &AEAD;
	d->m.hash = &HASH;
	d->m.now = now_ms;
	d->m.devices = (const uint8_t(*)[FZN_PUBKEY_LEN])devices;
	d->m.device_count = device_count;
}

/* Both devices fresh, A listing its own lines only until it follows B. */
static void setup(void)
{
	memset(recs, 0, sizeof(recs));
	n_recs = 0;
	rng_counter = 0;
	clock_ms = OCTOBER_2026;
	device_up(&B, 0x22, 1u);
	device_up(&A, 0x11, 1u);
	memcpy(devices[0], A.pub, FZN_PUBKEY_LEN);
	memcpy(devices[1], B.pub, FZN_PUBKEY_LEN);
	/* B lists B's own stream: its own first. */
	B.m.devices = (const uint8_t(*)[FZN_PUBKEY_LEN])devices[1];
}

static void id_of(uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t n)
{
	memset(id, n, FZN_MESSAGE_ID_LEN);
}

static int write_line(device_t *d, const uint8_t *contact, uint8_t direction, uint8_t n,
                      const char *text)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];

	id_of(id, n);
	return fzn_messages_write(&d->m, contact, direction, id, clock_ms, text, strlen(text))
	       == FZN_MESSAGES_OK;
}

static int mark(device_t *d, const uint8_t *contact, uint8_t direction, uint8_t n,
                uint8_t state)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];

	id_of(id, n);
	return fzn_messages_mark(&d->m, contact, direction, id, state) == FZN_MESSAGES_OK;
}

static fzn_message_t page[FZN_MESSAGES_PAGE_MAX];
static size_t count;
static int more;

static int list(device_t *d, const uint8_t *contact, size_t offset, size_t cap)
{
	return fzn_messages_page(&d->m, contact, offset, page, cap, &count, &more)
	       == FZN_MESSAGES_OK;
}

static int is_line(size_t i, uint8_t n, uint8_t direction, const char *text)
{
	return i < count && page[i].id[0] == n && page[i].direction == direction
	       && page[i].readable && page[i].text_len == strlen(text)
	       && memcmp(page[i].text, text, page[i].text_len) == 0;
}

/* ---- cases ------------------------------------------------------------------- */

static void test_the_epoch(void)
{
	CHECK(fzn_message_epoch_of(0u) == 0u, "January 1970 is epoch 0");
	CHECK(fzn_message_epoch_of(OCTOBER_2026) == 681u, "October 2026 is epoch 681");
	/* 2024-02-29 00:00 and 2025-12-31 23:59:59 UTC. */
	CHECK(fzn_message_epoch_of(1709164800000ull) == 649u, "a leap day is February's");
	CHECK(fzn_message_epoch_of(1767225599000ull) == 671u
	              && fzn_message_epoch_of(1767225600000ull) == 672u,
	      "the last second of a year is December's, the next January's");
	/* From `date -u -d 2026-10-01 +%s` and `-d 2000-03-01`: not from the
	 * code under test, which the trim's fixtures also use. */
	CHECK(fzn_message_epoch_start(681u) == 1790812800000ull
	              && fzn_message_epoch_start(362u) == 951868800000ull,
	      "a month starts at its first millisecond, past a leap February of a 400th year");
	{
		uint32_t e;
		int all = 1;

		for (e = 1u; e < 2400u; e++)
			all = all && fzn_message_epoch_of(fzn_message_epoch_start(e)) == e
			      && fzn_message_epoch_of(fzn_message_epoch_start(e) - 1u) == e - 1u;
		CHECK(all, "and every month's start is its own, the millisecond before the last's");
	}
}

static void test_the_codec(void)
{
	uint8_t key[FZN_CONVERSATION_KEY_LEN], other[FZN_CONVERSATION_KEY_LEN], nonce[FZN_AEAD_NONCE_LEN];
	uint8_t id[FZN_MESSAGE_ID_LEN], body[FZN_RECORD_BODY_MAX], text[FZN_MESSAGE_TEXT_MAX];
	uint8_t out[FZN_MESSAGE_TEXT_MAX];
	fzn_message_part_t p;
	fzn_message_mark_t mk, back;
	uint8_t mb[FZN_MESSAGE_MARK_LEN];
	size_t len = 0, n = 0;

	memset(key, 0x4b, sizeof(key));
	memset(other, 0x4c, sizeof(other));
	memset(nonce, 0x6e, sizeof(nonce));
	id_of(id, 7u);
	memset(text, 'q', sizeof(text));
	CHECK(fzn_message_parts_for(0u) == 1u && fzn_message_parts_for(FZN_MESSAGE_PART_MAX) == 1u
	              && fzn_message_parts_for(FZN_MESSAGE_PART_MAX + 1u) == 2u
	              && fzn_message_parts_for(FZN_MESSAGE_TEXT_MAX) == 2u
	              && fzn_message_parts_for(FZN_MESSAGE_TEXT_MAX + 1u) == 0u,
	      "a text takes one part to 440 bytes, two to 512, and none past");
	CHECK(fzn_message_line_seal(&AEAD, key, X, FZN_MESSAGE_OUT, id, 5u, 681u, nonce, text, 5u,
	                            0u, 1u, body, &len)
	              && len == FZN_MESSAGE_LINE_HEAD + 5u
	              && memcmp(body + FZN_MESSAGE_LINE_HEAD, text, 5u) != 0
	              && fzn_message_line_read(body, len, &p)
	              && fzn_message_line_open(&AEAD, key, X, &p, out, sizeof(out), &n) && n == 5u
	              && memcmp(out, text, 5u) == 0,
	      "a line seals, reads and opens to its text, which is not in the clear");
	CHECK(!fzn_message_line_open(&AEAD, other, X, &p, out, sizeof(out), &n),
	      "under another key it does not open");
	CHECK(!fzn_message_line_open(&AEAD, key, Y, &p, out, sizeof(out), &n),
	      "nor in another conversation");
	p.direction = FZN_MESSAGE_IN;
	CHECK(!fzn_message_line_open(&AEAD, key, X, &p, out, sizeof(out), &n),
	      "nor with its direction turned round");
	p.direction = FZN_MESSAGE_OUT;
	p.epoch = 680u;
	CHECK(!fzn_message_line_open(&AEAD, key, X, &p, out, sizeof(out), &n),
	      "nor moved to another month");
	CHECK(fzn_message_line_seal(&AEAD, key, X, FZN_MESSAGE_OUT, id, 5u, 681u, nonce, text, 500u,
	                            0u, 2u, body, &len)
	              && len == FZN_RECORD_BODY_MAX,
	      "the first of two parts is full");
	body[FZN_MESSAGE_LINE_OFF_PART] = 1u;
	body[FZN_MESSAGE_LINE_OFF_PARTS] = 1u;
	CHECK(!fzn_message_line_read(body, len, &p), "a second part of a one-part line is refused");
	body[FZN_MESSAGE_LINE_OFF_PART] = 0u;
	body[FZN_MESSAGE_LINE_OFF_PARTS] = 2u;
	CHECK(!fzn_message_line_read(body, len - 1u, &p),
	      "and a first part short of full is two encodings of a line, refused");
	CHECK(!fzn_message_line_seal(&AEAD, key, X, FZN_MESSAGE_OUT, id, 5u, 681u, nonce, text, 5u,
	                             0u, 2u, body, &len),
	      "a part count the text does not take is not sealed");
	mk.direction = FZN_MESSAGE_OUT;
	mk.state = FZN_MESSAGE_NOT_DELIVERED;
	memcpy(mk.id, id, sizeof(id));
	CHECK(fzn_message_mark_write(&mk, mb) && fzn_message_mark_read(mb, sizeof(mb), &back)
	              && memcmp(&back, &mk, sizeof(mk)) == 0,
	      "a mark reads back as written");
	mb[FZN_MESSAGE_MARK_OFF_STATE] = 8u;
	CHECK(!fzn_message_mark_read(mb, sizeof(mb), &back), "an unknown state is refused");
}

static void test_lines_list_newest_first(void)
{
	char longer[501];

	setup();
	memset(longer, 'L', 500u);
	longer[500] = '\0';
	longer[0] = 'S';
	longer[499] = 'E';
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 1u, "hello x")
	              && write_line(&A, X, FZN_MESSAGE_IN, 2u, "hi")
	              && write_line(&A, Y, FZN_MESSAGE_OUT, 3u, "hello y")
	              && write_line(&A, X, FZN_MESSAGE_OUT, 4u, longer)
	              && write_line(&A, X, FZN_MESSAGE_IN, 5u, ""),
	      "fixture: five lines, one of them two parts and one empty");
	CHECK(rows_in(&A.store, FZN_PERSIST_CONVERSATION_KEY) == 2u,
	      "one key per conversation for the month, drawn by its first line");
	CHECK(list(&A, X, 0u, FZN_MESSAGES_PAGE_MAX) && count == 4u && !more
	              && is_line(0, 5u, FZN_MESSAGE_IN, "") && is_line(1, 4u, FZN_MESSAGE_OUT, longer)
	              && is_line(2, 2u, FZN_MESSAGE_IN, "hi")
	              && is_line(3, 1u, FZN_MESSAGE_OUT, "hello x"),
	      "x's conversation, newest first, the long line whole and its direction kept");
	CHECK(list(&A, NULL, 0u, 2u) && count == 2u && more && is_line(0, 5u, FZN_MESSAGE_IN, "")
	              && is_line(1, 4u, FZN_MESSAGE_OUT, longer),
	      "everyone's, two to a page, with more to come");
	CHECK(list(&A, NULL, 2u, 2u) && count == 2u && more
	              && is_line(0, 3u, FZN_MESSAGE_OUT, "hello y")
	              && is_line(1, 2u, FZN_MESSAGE_IN, "hi"),
	      "and the next page, the other conversation among them");
	CHECK(list(&A, NULL, 4u, 2u) && count == 1u && !more,
	      "and the last, with nothing after it");
	CHECK(list(&A, NULL, FZN_MESSAGES_WALK_MAX, 1u) && count == 0u && !more,
	      "a page past the last line is empty, at any depth (sec 2006)");
	{
		char too_long[FZN_MESSAGE_TEXT_MAX + 2u];
		uint8_t id[FZN_MESSAGE_ID_LEN];

		memset(too_long, 'x', sizeof(too_long));
		id_of(id, 9u);
		CHECK(fzn_messages_write(&A.m, X, FZN_MESSAGE_OUT, id, 1u, too_long,
		                         FZN_MESSAGE_TEXT_MAX + 1u)
		              == FZN_MESSAGES_ERR_TEXT,
		      "a text past 512 bytes is refused");
	}
}

/* SEC 521: a hand-off given up on stays in the conversation, its text
 * whole, marked not delivered. */
static void test_a_hand_off_given_up_on_stays(void)
{
	setup();
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 1u, "via your laptop")
	              && mark(&A, X, FZN_MESSAGE_OUT, 1u, FZN_MESSAGE_HANDED_OVER),
	      "fixture: a message handed to another device, as this device's own line");
	CHECK(list(&A, X, 0u, 5u) && count == 1u && page[0].state == FZN_MESSAGE_HANDED_OVER,
	      "it shows, handed over");
	CHECK(mark(&A, X, FZN_MESSAGE_OUT, 1u, FZN_MESSAGE_NOT_DELIVERED) && list(&A, X, 0u, 5u)
	              && count == 1u && is_line(0, 1u, FZN_MESSAGE_OUT, "via your laptop")
	              && page[0].state == FZN_MESSAGE_NOT_DELIVERED,
	      "given up on, it stays as the user's own line, text whole, not delivered");
}

/* A's journal reopened over the same records, following both devices'
 * streams: what the journal sync leaves A holding. A's store is kept. */
/* A `seen` that counts what it is told. */
static void count_seen(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                       const uint8_t device[FZN_PUBKEY_LEN], int held)
{
	(void)contact;
	(void)epoch;
	(void)device;
	(void)held;
	(*(size_t *)ctx)++;
}

static void sync_a(void)
{
	uint64_t at[2] = { 0u, 0u };

	(void)fzn_node_journal_init_store(&A.journal, &rops, &A.sign, &HASH);
	(void)fzn_node_journal_follow_stream(&A.journal, A.pub, FZN_MESSAGE_STREAM, NULL);
	(void)fzn_node_journal_follow_stream(&A.journal, B.pub, FZN_MESSAGE_STREAM, NULL);
	A.m.device_count = 2u;
	/* AND TAKEN IN, as the daemon does after a pull: from the beginning
	 * here, which takes in only what A had not. */
	(void)fzn_messages_absorb(&A.m, at, NULL, NULL, NULL);
}

/* What the key carriage will do, which is not built: B's conversation keys,
 * copied into A's store. */
/* B's keys given to A as node/messages carries them, through
 * `fzn_messages_key_take`, which opens A's rows that waited for them: every
 * key B holds for x and y in the months the cases write in. */
static void keys_b_to_a(void)
{
	uint8_t key[FZN_CONVERSATION_KEY_LEN];
	const uint8_t *contacts[2] = { X, Y };
	uint32_t epoch;
	size_t c;

	for (c = 0; c < 2u; c++)
		for (epoch = 676u; epoch <= 682u; epoch++)
			if (fzn_messages_key_get(&B.m, contacts[c], epoch, B.pub, 0u, key))
				(void)fzn_messages_key_take(&A.m, contacts[c], epoch, B.pub, key, NULL);
	memset(key, 0, sizeof(key));
}

/* TWO DEVICES: B's lines reach A's listing once A follows B's stream, as
 * shells until B's keys reach A; a line both wrote is shown once; and the
 * newest mark wins wherever it was made. */
static void test_two_devices(void)
{
	uint8_t one[FZN_MESSAGE_ID_LEN];
	size_t marks = 0;

	id_of(one, 1u);

	setup();
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 1u, "from a")
	              && write_line(&B, X, FZN_MESSAGE_IN, 2u, "to b")
	              && write_line(&A, X, FZN_MESSAGE_IN, 2u, "to b")
	              && mark(&A, X, FZN_MESSAGE_OUT, 1u, FZN_MESSAGE_DELIVERED),
	      "fixture: a line each, one received by both, and A's mark");
	sync_a();
	CHECK(list(&A, X, 0u, 5u) && count == 2u && is_line(0, 2u, FZN_MESSAGE_IN, "to b")
	              && is_line(1, 1u, FZN_MESSAGE_OUT, "from a")
	              && page[1].state == FZN_MESSAGE_DELIVERED,
	      "A lists both devices' lines, the one both received once, as A wrote it last");
	CHECK(write_line(&B, X, FZN_MESSAGE_OUT, 7u, "b's own") && list(&A, X, 0u, 5u)
	              && count == 2u,
	      "a line B writes later is not A's until the sync carries it");
	CHECK(mark(&B, X, FZN_MESSAGE_OUT, 1u, FZN_MESSAGE_SETTLED)
	              && fzn_messages_state(&A.m, X, FZN_MESSAGE_OUT, one) == FZN_MESSAGE_DELIVERED,
	      "fixture: B settles A's line, and A has not seen it");
	sync_a();
	CHECK(list(&A, X, 0u, 5u) && count == 3u && page[0].id[0] == 7u && !page[0].readable
	              && page[0].direction == FZN_MESSAGE_OUT,
	      "carried, B's line is listed on A as a shell: B's key has not reached A");
	keys_b_to_a();
	CHECK(fzn_messages_reindex(&A.m, &marks) == FZN_MESSAGES_OK && marks == 2u,
	      "A reindexes both devices' marks");
	CHECK(list(&A, X, 0u, 5u) && count == 3u && is_line(0, 7u, FZN_MESSAGE_OUT, "b's own")
	              && is_line(2, 1u, FZN_MESSAGE_OUT, "from a")
	              && page[2].state == FZN_MESSAGE_SETTLED,
	      "with B's key it opens, and the newest mark, B's, is the line's state on A");
	CHECK(fzn_messages_forget_epoch(&A.m, X, 681u) == FZN_MESSAGES_OK && list(&A, X, 0u, 5u)
	              && count == 3u && !page[0].readable && !page[1].readable && !page[2].readable,
	      "forgetting the month takes both devices' keys for it on A");
}

/* A CONVERSATION IN THE ORDER IT WAS WRITTEN, sec 725: B writes line 2,
 * then A writes line 1. A indexes its own line at once and learns B's
 * after, so in the order learned B's earlier line was A's newest; in the
 * order written it is the older, as on every host. A read mark through the
 * newest then leaves nothing unread. */
static void test_written_order_not_learned(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t unread = 99u;
	int beyond = 1;

	setup();
	CHECK(write_line(&B, X, FZN_MESSAGE_IN, 2u, "written first, at b")
	              && write_line(&A, X, FZN_MESSAGE_IN, 1u, "written after, at a"),
	      "fixture: B's line written, then A's");
	sync_a();
	keys_b_to_a();
	CHECK(list(&A, X, 0u, 5u) && count == 2u && page[0].id[0] == 1u && page[1].id[0] == 2u,
	      "A lists the line it learned last as the newest, not the one written last");
	/* AND EVERY LINE'S ORDER STILL NAMES THEM: the insertion moved A's own
	 * line one place on in its conversation, and the entry naming it went
	 * with it, so everyone's listing holds both lines, each once. */
	CHECK(list(&A, NULL, 0u, 5u) && count == 2u
	              && ((page[0].id[0] == 1u && page[1].id[0] == 2u)
	                  || (page[0].id[0] == 2u && page[1].id[0] == 1u))
	              && page[0].readable && page[1].readable,
	      "everyone's listing lost or doubled a line its conversation's insertion moved");
	id_of(id, 1u);
	CHECK(fzn_messages_read_up_to(&A.m, X, id) == FZN_MESSAGES_OK
	              && fzn_messages_unread(&A.m, X, &unread, &beyond) == FZN_MESSAGES_OK
	              && unread == 0u,
	      "read through the newest line written, a line is still unread");
}

/* B's view of A's records, as sync_a gives A B's. */
static void sync_b(void)
{
	uint64_t at[2] = { 0u, 0u };

	(void)fzn_node_journal_init_store(&B.journal, &rops, &B.sign, &HASH);
	(void)fzn_node_journal_follow_stream(&B.journal, B.pub, FZN_MESSAGE_STREAM, NULL);
	(void)fzn_node_journal_follow_stream(&B.journal, A.pub, FZN_MESSAGE_STREAM, NULL);
	B.m.devices = (const uint8_t(*)[FZN_PUBKEY_LEN])devices;
	B.m.device_count = 2u;
	(void)fzn_messages_absorb(&B.m, at, NULL, NULL, NULL);
}

/* B's records past `after` taken out of what everybody reads, into `out`. */
static size_t taken_out(uint64_t after, struct rec *out, size_t room)
{
	size_t i, kept = 0, n = 0;

	for (i = 0; i < n_recs; i++) {
		if (memcmp(recs[i].issuer, B.pub, FZN_PUBKEY_LEN) == 0 && recs[i].seq > after && n < room)
			out[n++] = recs[i];
		else
			recs[kept++] = recs[i];
	}
	n_recs = kept;
	return n;
}

/* `n` lines of X's listed on `d`, each of these once and readable. */
static int lists(device_t *d, const uint8_t *contact, const char *const *texts, const uint8_t *ids, size_t n)
{
	size_t i, k, hits;

	if (!list(d, contact, 0u, FZN_MESSAGES_PAGE_MAX) || count != n)
		return 0;
	for (k = 0; k < n; k++) {
		for (hits = 0, i = 0; i < count; i++)
			hits += (size_t)is_line(i, ids[k], FZN_MESSAGE_OUT, texts[k]);
		if (hits != 1u)
			return 0;
	}
	return 1;
}

/* THE LINES STILL TO SETTLE of `d`: `n` of them, each with its own words. */
static size_t owing_right;
static const char *const *owing_texts;

static int owing_one(void *ctx, const fzn_message_t *line)
{
	const char *said = line->id[0] >= 1u && line->id[0] <= 5u ? owing_texts[line->id[0] - 1u] : "";

	(void)ctx;
	owing_right += line->text_len == strlen(said) && memcmp(line->text, said, line->text_len) == 0;
	return 1;
}

static int owes_each(device_t *d, const char *const *texts, size_t n)
{
	owing_right = 0;
	owing_texts = texts;
	return fzn_messages_unsettled(&d->m, owing_one, NULL) == FZN_MESSAGES_OK && owing_right == n;
}

/* ANOTHER HOST THAT NEVER HAD THE LINES WRITTEN ALONE, sec 2184: A has the true line alone. B,
 * its stream taken back, hears A's clear of all up to the last number of that line before it
 * has the line itself: said of 4 and 5, and of neither of the two it wrote alone under their
 * numbers. Or, `by_item`, A is given the first of those two as an item, under a number the
 * journal has 4 at: 4 keeps it, and goes with all the rest when B clears. Or that item comes
 * before 4 does, and gives the number up to it. */
static void test_a_number_said_by_another_host(void)
{
	static const char *const TEXTS[] = { "before", "alone, the first", "alone, the second", "true, the first",
	                                     "true, the second" };
	static const char *const WITH_ITEM[] = { "before", "alone, the first", "true, the first", "true, the second" };
	static const uint8_t WITH_ITEM_IDS[] = { 1u, 2u, 4u, 5u };
	static struct rec true_line[4], alone[4];
	static device_t lost;
	static uint8_t item[FZN_MESSAGES_ITEM_MAX];
	const uint8_t was = X[FZN_PUBKEY_LEN - 1u];
	size_t n_true, n_alone, i, by_item;
	fzn_record_t rec;

	for (by_item = 0; by_item < 3u; by_item++) {
		setup();
		X[FZN_PUBKEY_LEN - 1u] = (uint8_t)(was + 0x51u + by_item);
		CHECK(write_line(&B, X, FZN_MESSAGE_OUT, 1u, TEXTS[0]), "fixture: the line before the backup");
		sync_a();
		lost = B;
		lost.store_ops.ctx = &lost.store;
		lost.m.store = &lost.store_ops;
		lost.m.journal = &lost.journal;
		(void)fzn_node_journal_init_store(&lost.journal, &rops, &B.sign, &HASH);
		(void)fzn_node_journal_follow_stream(&lost.journal, B.pub, FZN_MESSAGE_STREAM, NULL);
		clock_ms += 1000u;
		CHECK(write_line(&lost, X, FZN_MESSAGE_OUT, 4u, TEXTS[3]) && write_line(&lost, X, FZN_MESSAGE_OUT, 5u, TEXTS[4]),
		      "fixture: the lines after it");
		if (by_item < 2u) {
			sync_a();
			CHECK(list(&A, X, 0u, FZN_MESSAGES_PAGE_MAX) && count == 3u, "fixture: the true line is not on A");
		}
		n_true = taken_out(1u, true_line, 4u);
		clock_ms += 1000u;
		CHECK(write_line(&B, X, FZN_MESSAGE_OUT, 2u, TEXTS[1]) && write_line(&B, X, FZN_MESSAGE_OUT, 3u, TEXTS[2]),
		      "fixture: the lines written alone");
		n_alone = taken_out(1u, alone, 4u);
		clock_ms += 1000u;
		if (by_item) {
			item[0] = 1u;
			item[1] = (uint8_t)(alone[0].len >> 8);
			item[2] = (uint8_t)alone[0].len;
			memcpy(item + 3, alone[0].bytes, alone[0].len);
			CHECK(fzn_messages_file(&A.m, item, 3u + alone[0].len, NULL, NULL, NULL) == FZN_MESSAGES_OK
			              && list(&A, X, 0u, FZN_MESSAGES_PAGE_MAX) && count == (by_item == 1u ? 4u : 2u),
			      "a line that came as an item, under a number the journal has another at, is not listed beside it");
		} else {
			CHECK(fzn_messages_clear(&A.m, X, NULL, 0u) == FZN_MESSAGES_OK, "fixture: A clears");
		}
		CHECK(fzn_messages_taken_back(&B.m, B.pub, 1u) == FZN_MESSAGES_OK, "fixture: taken back");
		sync_b();
		for (i = 0; i < n_true; i++)
			recs[n_recs++] = true_line[i];
		sync_b();
		if (by_item == 2u) {
			sync_a();
			keys_b_to_a();
			CHECK(lists(&A, X, WITH_ITEM, WITH_ITEM_IDS, 4u),
			      "a line of the journal's under a number an item had stands in its place");
		}
		for (i = 0; i < n_alone; i++)
			CHECK(fzn_record_open(alone[i].bytes, alone[i].len, &rec) == FZN_RECORD_OK
			              && fzn_node_journal_append_on(&B.journal, B.pub, FZN_MESSAGE_STREAM, &B.sign,
			                                            fzn_record_kind(rec), fzn_record_subject(rec),
			                                            fzn_record_body(rec), fzn_record_body_len(rec), clock_ms,
			                                            NULL)
			                         == FZN_NODE_JOURNAL_OK,
			      "fixture: written again");
		sync_b();
		if (by_item) {
			CHECK(list(&B, X, 0u, FZN_MESSAGES_PAGE_MAX) && count == 5u && fzn_messages_clear(&B.m, X, NULL, 0u) == FZN_MESSAGES_OK,
			      "fixture: B clears");
			sync_a();
			CHECK(list(&A, X, 0u, FZN_MESSAGES_PAGE_MAX) && count == 0u,
			      "an item took a number from the journal's line, and that line outlives a clear");
			continue;
		}
		sync_a();
		CHECK(list(&B, X, 0u, FZN_MESSAGES_PAGE_MAX) && count == 2u && is_line(0, 3u, FZN_MESSAGE_OUT, TEXTS[2])
		              && is_line(1u, 2u, FZN_MESSAGE_OUT, TEXTS[1]) && list(&A, X, 0u, FZN_MESSAGES_PAGE_MAX)
		              && count == 2u,
		      "a clear by a host that never had them lets go lines written under numbers used before");
	}
	X[FZN_PUBKEY_LEN - 1u] = was;
}

/* A STREAM TAKEN BACK AND MENDED, sec 2184. B is backed up with line 1, writes 4 and 5
 * and marks 1 handed over, and is lost; put back it writes 2 and 3 alone, which A takes.
 * Then its stream is taken back to line 1 on both, the true one learnt -- 4 and 5 under
 * the numbers 2 and 3 had -- and those two written again after it. */
static void test_a_stream_taken_back(void)
{
	static const char *const TEXTS[] = { "before", "alone, the first", "alone, the second", "true, the first",
	                                     "true, the second" };
	static const uint8_t IDS[] = { 1u, 2u, 3u, 4u, 5u };
	static struct rec true_line[4], alone[4];
	static device_t lost;
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t n_true, n_alone, i, by_item;
	const uint8_t was = X[FZN_PUBKEY_LEN - 1u];
	uint64_t at;
	fzn_record_t rec;

	/* AND a clear by B with its lines off their numbers, before they come again. */
	for (by_item = 0; by_item < 3u; by_item++) {
		setup();
		/* A CONTACT OF ITS OWN: a clear is remembered over a store begun anew. */
		X[FZN_PUBKEY_LEN - 1u] = (uint8_t)(was + 0x41u + by_item);
		CHECK(write_line(&B, X, FZN_MESSAGE_OUT, 1u, TEXTS[0]), "fixture: the line before the backup");
		lost = B;
		lost.store_ops.ctx = &lost.store;
		lost.m.store = &lost.store_ops;
		lost.m.journal = &lost.journal;
		(void)fzn_node_journal_init_store(&lost.journal, &rops, &B.sign, &HASH);
		(void)fzn_node_journal_follow_stream(&lost.journal, B.pub, FZN_MESSAGE_STREAM, NULL);
		clock_ms += 1000u;
		CHECK(write_line(&lost, X, FZN_MESSAGE_OUT, 4u, TEXTS[3]) && write_line(&lost, X, FZN_MESSAGE_OUT, 5u, TEXTS[4])
		              && mark(&lost, X, FZN_MESSAGE_OUT, 1u, FZN_MESSAGE_HANDED_OVER),
		      "fixture: the lines after it");
		n_true = taken_out(1u, true_line, 4u);
		clock_ms += 1000u;
		CHECK(n_true == 3u && write_line(&B, X, FZN_MESSAGE_OUT, 2u, TEXTS[1])
		              && write_line(&B, X, FZN_MESSAGE_OUT, 3u, TEXTS[2]),
		      "fixture: the lines written alone");
		sync_a();
		keys_b_to_a();
		CHECK(lists(&A, X, TEXTS, IDS, 3u) && lists(&B, X, TEXTS, IDS, 3u), "fixture: they are not on both");
		/* AN ITEM OF THE TRUE LINE'S first, from a host that heard it, where a
		 * reconcile outruns the journal. */
		if (by_item == 1u) {
			static uint8_t item[FZN_MESSAGES_ITEM_MAX];

			item[0] = 1u;
			item[1] = (uint8_t)(true_line[0].len >> 8);
			item[2] = (uint8_t)true_line[0].len;
			memcpy(item + 3, true_line[0].bytes, true_line[0].len);
			CHECK(fzn_messages_file(&A.m, item, 3u + true_line[0].len, NULL, NULL, NULL) == FZN_MESSAGES_OK
			              && list(&A, X, 0u, 5u) && count == 4u,
			      "a line that came as an item, under a number another line has, is listed nowhere");
		}
		/* TAKEN BACK on both, and the true line and then the two again. */
		n_alone = taken_out(1u, alone, 4u);
		for (i = 0; i < n_true; i++)
			recs[n_recs++] = true_line[i];
		(void)fzn_node_journal_init_store(&B.journal, &rops, &B.sign, &HASH);
		(void)fzn_node_journal_follow_stream(&B.journal, B.pub, FZN_MESSAGE_STREAM, NULL);
		CHECK(fzn_messages_taken_back(&B.m, B.pub, 1u) == FZN_MESSAGES_OK
		              && fzn_messages_taken_back(&A.m, B.pub, 1u) == FZN_MESSAGES_OK
		              && fzn_messages_taken_back(&A.m, B.pub, 9u) == FZN_MESSAGES_OK
		              && fzn_messages_taken_in(&A.m, B.pub) == 1u,
		      "where a stream is taken in from was not taken back with it");
		CHECK(lists(&B, X, TEXTS, IDS, 3u), "the lines that went are out of the list until they come again");
		if (by_item == 2u) {
			fzn_message_slip_t kept;
			char says[FZN_MESSAGE_TEXT_MAX + 1u] = "";

			at = 0u;
			CHECK(fzn_messages_absorb(&B.m, &at, NULL, NULL, NULL) == FZN_MESSAGES_OK
			              && lists(&B, X, TEXTS, IDS, 5u),
			      "fixture: all five, two off their numbers");
			for (i = 0; i < count && page[i].id[0] != 2u; i++)
				;
			/* KEPT BY ITS ID while its row is off its number, sec 2185. */
			id_of(id, 2u);
			CHECK(fzn_messages_keep(&B.m, X, FZN_MESSAGE_OUT, id, NULL, TEXTS[1], strlen(TEXTS[1])) == FZN_MESSAGES_OK
			              && fzn_messages_slip_get(&B.m, FZN_MESSAGE_SLIP_KEPT, X, FZN_MESSAGE_OUT, id, &kept, says)
			              && !strcmp(says, TEXTS[1]) && i < count && kept.at == page[i].stime
			              && memcmp(kept.who, B.pub, FZN_PUBKEY_LEN) == 0,
			      "a line whose row was moved aside is not kept as itself");
			CHECK(fzn_messages_clear(&B.m, X, NULL, 0u) == FZN_MESSAGES_OK
			              && list(&B, X, 0u, FZN_MESSAGES_PAGE_MAX) && count == 0u,
			      "a clear with lines off their numbers leaves some");
		}
		for (i = 0; i < n_alone; i++)
			CHECK(fzn_record_open(alone[i].bytes, alone[i].len, &rec) == FZN_RECORD_OK
			              && fzn_node_journal_append_on(&B.journal, B.pub, FZN_MESSAGE_STREAM, &B.sign,
			                                            fzn_record_kind(rec), fzn_record_subject(rec),
			                                            fzn_record_body(rec), fzn_record_body_len(rec), clock_ms,
			                                            NULL)
			                         == FZN_NODE_JOURNAL_OK,
			      "fixture: written again");
		at = 0u;
		CHECK(fzn_messages_absorb(&B.m, &at, NULL, NULL, NULL) == FZN_MESSAGES_OK, "fixture: B takes its own in");
		sync_a();
		if (by_item == 2u) {
			CHECK(list(&B, X, 0u, FZN_MESSAGES_PAGE_MAX) && count == 0u && list(&A, X, 0u, FZN_MESSAGES_PAGE_MAX)
			              && count == 0u,
			      "a line cleared before it came again is listed once more");
			goto after_clear;
		}
		CHECK(lists(&B, X, TEXTS, IDS, 5u) && lists(&A, X, TEXTS, IDS, 5u),
		      "a line under a number another had is missing, or stands in its place");
		CHECK(lists(&B, NULL, TEXTS, IDS, 5u) && lists(&A, NULL, TEXTS, IDS, 5u),
		      "and in everyone's listing");
		id_of(id, 1u);
		CHECK(fzn_messages_state(&A.m, X, FZN_MESSAGE_OUT, id) == FZN_MESSAGE_HANDED_OVER
		              && fzn_messages_state(&B.m, X, FZN_MESSAGE_OUT, id) == FZN_MESSAGE_HANDED_OVER,
		      "what the true line says of a line of before was never taken in");
		CHECK(owes_each(&B, TEXTS, 5u), "what a moved line is still owed names another's row");
		/* THE SAME NUMBERS ON BOTH now: cleared on the one, each line is gone on the
		 * other, and what is written after stays. */
		CHECK(fzn_messages_clear(&A.m, X, NULL, 0u) == FZN_MESSAGES_OK, "fixture: A clears");
		sync_b();
		CHECK(list(&A, X, 0u, FZN_MESSAGES_PAGE_MAX) && count == 0u && list(&B, X, 0u, FZN_MESSAGES_PAGE_MAX)
		              && count == 0u,
		      "a line that came again is left by another host's clear");
	after_clear:
		clock_ms += 1000u;
		CHECK(write_line(&B, X, FZN_MESSAGE_OUT, 6u, "after the clear"), "fixture: a line after it");
		sync_a();
		CHECK(list(&B, X, 0u, FZN_MESSAGES_PAGE_MAX) && count == 1u && is_line(0, 6u, FZN_MESSAGE_OUT, "after the clear")
		              && list(&A, X, 0u, FZN_MESSAGES_PAGE_MAX) && count == 1u,
		      "a clear after a mending lets go what is written after it");
	}
	X[FZN_PUBKEY_LEN - 1u] = was;
}

/* Contact X's line `n`, sent at `stime`, filed on `d` as a delivery is. */
static int file_line(device_t *d, uint8_t n, uint64_t stime)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];

	id_of(id, n);
	return fzn_messages_write(&d->m, X, FZN_MESSAGE_IN, id, stime, "from x", 6u)
	       == FZN_MESSAGES_OK;
}

/* ONE ORDER WHERE TWO DEVICES FILED A CONTACT'S LINES IN OPPOSITE ORDERS,
 * sec 744: X sends line 1, then line 2; A files 2 before 1 and B files 1
 * before 2, each under its own place and time, as two hosts given the same
 * deliveries in different orders do. Each then learns the other's copies,
 * kept once. Ordered by each copy's own filing, A listed 1 newest and B
 * 2 -- journal 2's read position meaning two things (sec 739). By the
 * time X wrote them, both list 2 newest. */
static void test_filed_apart_listed_alike(void)
{
	setup();
	CHECK(file_line(&A, 2u, OCTOBER_2026 + 200u) && file_line(&B, 1u, OCTOBER_2026 + 100u)
	              && file_line(&A, 1u, OCTOBER_2026 + 100u)
	              && file_line(&B, 2u, OCTOBER_2026 + 200u),
	      "fixture: A files 2 then 1, B files 1 then 2");
	sync_a();
	sync_b();
	CHECK(list(&A, X, 0u, 5u) && count == 2u && page[0].id[0] == 2u && page[1].id[0] == 1u,
	      "A lists X's lines in the order A filed them, not the order X wrote them");
	CHECK(list(&B, X, 0u, 5u) && count == 2u && page[0].id[0] == 2u && page[1].id[0] == 1u,
	      "B lists X's lines in the order B filed them, not the order X wrote them");
}

/* A STORE FROM BEFORE MARKS, sec 575: its lines marked once, by the
 * upgrade. Made here by taking one line's mark and the pass's own flag out
 * of a store, their rows found as the store finds them. */
static int index_row_of(const char *what, const uint8_t key[FZN_PUBKEY_LEN], uint8_t row[32])
{
	static const char DOMAIN[] = "fuzznet.message.";
	uint8_t in[sizeof(DOMAIN) - 1u + 8u + FZN_PUBKEY_LEN + 4u];
	size_t at = sizeof(DOMAIN) - 1u;

	memset(in, 0, sizeof(in));
	memcpy(in, DOMAIN, at);
	memcpy(in + at, what, strlen(what));
	memcpy(in + at + 8u, key, FZN_PUBKEY_LEN);
	return HASH.hash(HASH.ctx, row, 32u, in, sizeof(in));
}

/* ---- a contact's line stamped far ahead, sec 2221 ------------------------------ */

#define YEAR_MS 31536000000ull
/* Written now, by a clock that is right: before it is filed, and after all that was. */
#define WRITTEN_NOW (clock_ms + 500u)

/* X's lines on `d`, the oldest first, into `out`; how many. */
static size_t ids_on(device_t *d, uint8_t *out, size_t cap)
{
	size_t n = 0, i, from;

	for (from = 0; list(d, X, from, 7u) && count; from += count)
		for (i = 0; i < count && n < cap; i++)
			out[n++] = page[i].id[0];
	for (i = 0; i < n / 2u; i++) {
		const uint8_t one = out[i];

		out[i] = out[n - 1u - i];
		out[n - 1u - i] = one;
	}
	return n;
}

static int ids_are(device_t *d, const char *want)
{
	uint8_t got[64];
	size_t n = ids_on(d, got, sizeof(got)), i;

	if (n != strlen(want))
		return 0;
	for (i = 0; i < n; i++)
		if (got[i] != (uint8_t)(want[i] - '0'))
			return 0;
	return 1;
}

static int unread_on(device_t *d, size_t want)
{
	size_t n = 0;
	int over = 0;

	return fzn_messages_unread(&d->m, X, &n, &over) == FZN_MESSAGES_OK && n == want;
}

/* THE LINE STANDS WHERE IT WAS FILED, its stamp as X wrote it: what comes after it is newer,
 * and unread once it alone was read. It was the newest for the year it was ahead. */
static void test_a_stamp_far_ahead(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	uint64_t at = 0;

	setup();
	CHECK(file_line(&A, 1u, WRITTEN_NOW) && file_line(&A, 5u, clock_ms + YEAR_MS) && file_line(&A, 2u, WRITTEN_NOW)
	              && write_line(&A, X, FZN_MESSAGE_OUT, 3u, "mine") && file_line(&A, 4u, WRITTEN_NOW),
	      "fixture: five lines, the second stamped a year ahead");
	CHECK(ids_are(&A, "15234"), "a line stamped a year ahead does not stand where it was filed");
	id_of(id, 5u);
	CHECK(fzn_messages_line_stime(&A.m, X, FZN_MESSAGE_IN, id, &at) && at > clock_ms + YEAR_MS / 2u,
	      "the stamp of a line put where it was filed is not shown as written");
	CHECK(fzn_messages_read_up_to(&A.m, X, id) == FZN_MESSAGES_OK && unread_on(&A, 2u),
	      "what came after a line stamped far ahead counts as read with it");
	CHECK(fzn_messages_said_at(&A.m, X, &at) == FZN_MESSAGES_OK && at <= clock_ms, "a contact said something in the future");
	sync_b();
	CHECK(ids_are(&B, "15234") && unread_on(&B, 2u), "another of the user's hosts puts it elsewhere");
	/* A DAY AHEAD AT MOST is a clock somewhat wrong, by its stamp as ever. */
	setup();
	CHECK(file_line(&A, 1u, clock_ms + FZN_MESSAGE_AHEAD_MAX_MS - 5000u) && file_line(&A, 2u, WRITTEN_NOW) && ids_are(&A, "21"),
	      "a line stamped within a day ahead is not placed by its stamp");
}

/* FILED BY BOTH, each at its own time and among other lines: the same place on both once each
 * has the other's, whichever came first there. */
static void test_a_far_stamp_filed_twice(void)
{
	uint64_t far;

	setup();
	far = clock_ms + YEAR_MS;
	CHECK(file_line(&A, 5u, far) && file_line(&A, 1u, WRITTEN_NOW) && file_line(&A, 2u, WRITTEN_NOW) && file_line(&B, 5u, far)
	              && file_line(&B, 3u, WRITTEN_NOW),
	      "fixture: one line filed by both");
	CHECK(ids_are(&B, "53"), "fixture: B alone");
	sync_a();
	CHECK(ids_are(&A, "5123"), "a later copy moved a line filed sooner");
	sync_b();
	CHECK(ids_are(&B, "5123"), "a line filed sooner by another host does not go back to there");
	CHECK(unread_on(&A, 4u) && unread_on(&B, 4u), "a line put back is counted other than once");
	/* THE PAGE AT EVERY OFFSET, the place it left being filled. */
	{
		static const uint8_t want[] = { 3u, 2u, 1u, 5u };
		size_t i;
		int ok = 1;

		for (i = 0; i < 4u; i++)
			ok &= list(&B, X, i, 1u) && count == 1u && page[0].id[0] == want[i];
		CHECK(ok && list(&B, X, 4u, 1u) && count == 0u, "a line put back is listed at the wrong offset");
	}
}

/* IN EVERY ORDER, twenty fixed seeds: lines filed by either or both, a third of them stamped
 * days to a year ahead, the two taking each other's in at random moments. */
static void test_far_stamps_in_every_order(void)
{
	uint8_t a[64], b[64];
	uint32_t seed, r;
	size_t n, na, nb, moved = 0;
	int same = 1, once = 1;

	for (seed = 1u; seed <= 20u; seed++) {
		uint8_t waiting[8];
		uint64_t stamp[8];
		size_t w = 0;

		setup();
		r = seed * 2654435761u;
		for (n = 1u; n <= 40u; n++) {
			uint64_t at = WRITTEN_NOW;

			r = r * 1664525u + 1013904223u;
			if ((r >> 8) % 3u == 0u)
				at += FZN_MESSAGE_AHEAD_MAX_MS + (r >> 10) * 1000ull;
			if ((r >> 4) % 4u == 0u && w < 8u) {
				/* THE OTHER'S COPY LATER, its first sent to this one alone. */
				waiting[w] = (uint8_t)n;
				stamp[w++] = at;
			}
			same &= file_line((r >> 16) % 2u ? &A : &B, (uint8_t)n, at);
			if (w && (r >> 20) % 3u == 0u) {
				w--;
				same &= file_line((r >> 24) % 2u ? &A : &B, waiting[w], stamp[w]);
				moved++;
			}
			if ((r >> 27) % 4u == 0u)
				sync_a();
			if ((r >> 28) % 5u == 0u)
				sync_b();
		}
		sync_a();
		sync_b();
		sync_a();
		na = ids_on(&A, a, sizeof(a));
		nb = ids_on(&B, b, sizeof(b));
		once &= na == 40u && nb == 40u;
		same &= na == nb && memcmp(a, b, na) == 0;
	}
	CHECK(moved > 30u, "fixture: lines filed twice");
	CHECK(once, "a line filed at either host is not listed once at both");
	CHECK(same, "two hosts of one user list a conversation in different orders");
}

/* THE MOVE CUT AT EVERY SAVE: the line listed once, in its place, once the record is taken in
 * again. More than one chunk of lines between. */
static void test_a_line_put_back_and_cut(void)
{
	static mem_t kept;
	uint8_t got[64];
	uint64_t at[2];
	size_t i, cuts = 0, n;
	int cut = 1, wrong = 0;
	long k;

	for (k = 0; cut && k < 64; k++) {
		setup();
		CHECK(file_line(&A, 50u, clock_ms + YEAR_MS), "fixture");
		for (i = 1u; i <= 20u; i++)
			CHECK(file_line(&B, (uint8_t)i, WRITTEN_NOW), "fixture");
		CHECK(file_line(&B, 50u, clock_ms + YEAR_MS - 1000u * 21u) && file_line(&B, 21u, WRITTEN_NOW), "fixture");
		saves_left = k;
		sync_b();
		cut = saves_left == 0;
		saves_left = -1;
		cuts += (size_t)cut;
		memcpy(&kept, &B.store, sizeof(kept));
		device_up(&B, 0x22, 2u);
		memcpy(&B.store, &kept, sizeof(kept));
		at[0] = at[1] = 0u;
		sync_b();
		n = ids_on(&B, got, sizeof(got));
		for (i = 0; i < n; i++)
			wrong += got[i] != (i ? i : 50u);
		wrong += n != 22u;
	}
	CHECK(cuts > 6u && !cut, "fixture: the move cut at each of its saves");
	CHECK(!wrong, "a line put back where it was filed, cut part way, is listed other than once in its place");
}

/* A STORE FROM BEFORE: its lines stood by their stamps, and are put where they were filed when
 * it is opened, a few a step, or at the first line put in among them. */
static void test_far_stamps_from_before(void)
{
	uint8_t nobody[FZN_PUBKEY_LEN], row[32], was[8], now[8];
	uint64_t left, total;
	size_t i, j, steps, found;
	int rebuilt, way;

	for (way = 0; way < 3; way++) {
		setup();
		CHECK(fzn_messages_upgrade(&A.m, &rebuilt) == FZN_MESSAGES_OK, "fixture: a store at this layout");
		CHECK(file_line(&A, 1u, WRITTEN_NOW) && file_line(&A, 2u, WRITTEN_NOW) && file_line(&A, 3u, WRITTEN_NOW)
		              && file_line(&A, 8u, clock_ms + YEAR_MS) && file_line(&A, 9u, clock_ms + 2u * YEAR_MS),
		      "fixture");
		/* THE LAST TWO FILED BETWEEN 1 AND 2, which is what their rows say. */
		for (j = 8u; j <= 9u; j++) {
			CHECK(list(&A, X, 9u - j, 1u) && count == 1u && page[0].id[0] == j, "fixture: the line");
			for (i = 0; i < 8u; i++) {
				was[i] = (uint8_t)(page[0].written_at >> (56u - 8u * i));
				now[i] = (uint8_t)((OCTOBER_2026 + 1000u + j) >> (56u - 8u * i));
			}
			for (i = found = 0; i < ROWS; i++) {
				size_t at;

				if (!A.store.rows[i].used || A.store.rows[i].slot != FZN_PERSIST_MESSAGE_LINE)
					continue;
				for (at = 0; at + 8u <= A.store.rows[i].len; at++)
					if (memcmp(A.store.rows[i].bytes + at, was, 8u) == 0) {
						memcpy(A.store.rows[i].bytes + at, now, 8u);
						found++;
						break;
					}
			}
			CHECK(found == 1u, "fixture: the row's time");
		}
		memset(nobody, 0, sizeof(nobody));
		CHECK(index_row_of("aheadv", nobody, row) && mem_remove(&A.store, FZN_PERSIST_MESSAGE_INDEX, row)
		              && list(&A, X, 0u, 1u) && page[0].id[0] == 9u,
		      "fixture: a store from before");
		if (way == 0) {
			for (steps = 0, left = 1u; left && steps < 50u; steps++)
				CHECK(fzn_messages_upgrade_step(&A.m, 1u, &left, &total) == FZN_MESSAGES_OK, "a step failed");
			CHECK(!left, "the steps never end");
		} else if (way == 1) {
			CHECK(fzn_messages_upgrade(&A.m, &rebuilt) == FZN_MESSAGES_OK, "the upgrade failed");
		} else {
			CHECK(file_line(&A, 7u, OCTOBER_2026 + 1200u) && ids_are(&A, "189723"),
			      "a line put in among those of a store from before is not in its place");
			continue;
		}
		CHECK(ids_are(&A, "18923"), "the lines of a store from before stand by their far stamps");
		CHECK(file_line(&A, 4u, WRITTEN_NOW) && ids_are(&A, "189234") && unread_on(&A, 6u), "a line after them is not the newest");
	}
}

/* HOW LONG LINES STAY and what a line was changed to, past one stamped far ahead. */
static void test_far_stamps_do_not_stop_a_walk(void)
{
	fzn_message_term_t term;
	size_t gone = 0, i;

	setup();
	CHECK(file_line(&A, 1u, WRITTEN_NOW) && file_line(&A, 5u, clock_ms + YEAR_MS) && file_line(&A, 2u, WRITTEN_NOW), "fixture");
	memset(&term, 0, sizeof(term));
	term.since = OCTOBER_2026 - 1000u;
	term.seconds = 60u;
	A.m.hold_ms = 1u;
	(void)fzn_messages_fade(&A.m, X, &term, 1u, &gone);
	clock_ms += 7200000u;
	for (i = 0; i < 6u && gone < 3u; i++) {
		size_t one = 0;

		(void)fzn_messages_fade(&A.m, X, &term, 1u, &one);
		gone += one;
	}
	CHECK(gone == 3u && ids_are(&A, ""), "a line stamped far ahead stays past its time, and those after it");
	/* NOR THE LOOK FOR A LINE'S LAST CHANGE, a long one stamped far ahead between them. */
	{
		static const char LONG[] = "a line as long as a change of one is, so that it is looked at for one and passed, "
		                           "and longer still";
		static char edit[FZN_MESSAGE_TEXT_MAX], now[FZN_MESSAGE_TEXT_MAX];
		uint8_t id[FZN_MESSAGE_ID_LEN], other[FZN_MESSAGE_ID_LEN], own[FZN_MESSAGE_ID_LEN];
		size_t len = 0, n;

		setup();
		id_of(id, 1u);
		id_of(other, 5u);
		n = fzn_message_edit_write(id, "changed", 7u, edit, sizeof(edit));
		CHECK(file_line(&A, 1u, WRITTEN_NOW)
		              && fzn_messages_write(&A.m, X, FZN_MESSAGE_IN, other, clock_ms + YEAR_MS, LONG, sizeof(LONG) - 1u)
		                         == FZN_MESSAGES_OK,
		      "fixture: a line, and one far ahead");
		id_of(other, 6u);
		CHECK(n && fzn_messages_write(&A.m, X, FZN_MESSAGE_IN, other, WRITTEN_NOW, edit, n) == FZN_MESSAGES_OK,
		      "fixture: the change");
		CHECK(fzn_messages_line_now(&A.m, X, FZN_MESSAGE_IN, id, NULL, NULL, own, now, &len) && len == 7u
		              && memcmp(now, "changed", 7u) == 0,
		      "a line stamped far ahead hides a later change of one before it");
	}
	/* A POLL STANDS AS IT WAS ASKED, sec 2272, and let go takes its votes and its end along. */
	{
		static const char POLL[] = "fzn:poll/one Lunch?\nPizza\nSushi";
		static char said[FZN_MESSAGE_TEXT_MAX], now[FZN_MESSAGE_TEXT_MAX];
		uint8_t id[FZN_MESSAGE_ID_LEN], other[FZN_MESSAGE_ID_LEN], own[FZN_MESSAGE_ID_LEN];
		size_t len = 0, n;

		setup();
		id_of(id, 1u);
		id_of(other, 2u);
		n = fzn_message_edit_write(id, "Shall I pay?", 12u, said, sizeof(said));
		CHECK(fzn_messages_write(&A.m, X, FZN_MESSAGE_IN, id, clock_ms, POLL, sizeof(POLL) - 1u) == FZN_MESSAGES_OK
		              && fzn_messages_write(&A.m, X, FZN_MESSAGE_IN, other, clock_ms + 1u, said, n) == FZN_MESSAGES_OK
		              && fzn_messages_line_now(&A.m, X, FZN_MESSAGE_IN, id, NULL, NULL, own, now, &len)
		              && len == sizeof(POLL) - 1u && memcmp(now, POLL, len) == 0,
		      "a poll was said in other words than it was asked in");
		id_of(other, 3u);
		n = fzn_message_vote_write(id, 2u, said, sizeof(said));
		CHECK(n && fzn_messages_write(&A.m, X, FZN_MESSAGE_OUT, other, clock_ms + 2u, said, n) == FZN_MESSAGES_OK, "fixture: a vote");
		id_of(other, 4u);
		n = fzn_message_poll_end_write(id, said, sizeof(said));
		CHECK(n && fzn_messages_write(&A.m, X, FZN_MESSAGE_IN, other, clock_ms + 3u, said, n) == FZN_MESSAGES_OK
		              && list(&A, X, 0u, 8u) && count == 4u,
		      "fixture: its end");
		CHECK(fzn_messages_let_go(&A.m, X, FZN_MESSAGE_IN, id) == FZN_MESSAGES_OK && list(&A, X, 0u, 8u) && count == 0u,
		      "a poll was let go and what was said of it stood");
	}
}

/* A READING OF A TIME NOT COME counts as told now, and what is written after it is unread. */
static void test_a_reading_far_ahead(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN], row[32], b[64];
	uint64_t at = 0;
	size_t len = 0;

	setup();
	id_of(id, 1u);
	CHECK(fzn_messages_seen(&A.m, X, id, clock_ms + YEAR_MS) == FZN_MESSAGES_OK && fzn_messages_seen_at(&A.m, X, &at)
	              && at <= clock_ms,
	      "a contact's reading a year ahead reads what is not written yet");
	sync_b();
	CHECK(fzn_messages_seen_at(&B.m, X, &at) && at <= clock_ms, "and on another of the user's hosts");
	CHECK(fzn_messages_seen(&A.m, X, id, clock_ms + 5000u) == FZN_MESSAGES_OK && fzn_messages_seen_at(&A.m, X, &at)
	              && at > clock_ms,
	      "a reading by a clock seconds apart is not taken as said");
	/* KEPT BY A PROGRAM FROM BEFORE. */
	CHECK(index_row_of("seen", X, row) && mem_load(&A.store, FZN_PERSIST_MESSAGE_INDEX, row, b, sizeof(b), &len) && len == 32u,
	      "fixture: the row");
	b[16] = 0x0f;
	CHECK(mem_save(&A.store, FZN_PERSIST_MESSAGE_INDEX, row, b, len) && fzn_messages_seen_at(&A.m, X, &at) && at <= clock_ms,
	      "a reading kept far ahead stands");
	at = clock_ms + 10000u;
	CHECK(fzn_messages_seen(&A.m, X, id, at) == FZN_MESSAGES_OK && fzn_messages_seen_at(&A.m, X, &at) && at > clock_ms,
	      "a reading kept far ahead bars every later one");
}

/* A LINE WRITTEN BEFORE EVERY ONE HELD, however many, sec 1987: placed
 * oldest, once. Before, an insertion looked back over a conversation's
 * last 64 (sec 725) and a line written before all of them was appended,
 * newest, for good. Both at the old edge and past it. */
static void test_the_written_order_window(void)
{
	size_t i, at_oldest = 0, seen = 0, total = 0;
	int past;
	uint8_t n;

	for (past = 0; past < 2; past++) {
		setup();
		/* B's line first, so it is written before everything after. */
		CHECK(write_line(&B, X, FZN_MESSAGE_IN, 200u, "written first, at b"),
		      "fixture: B's line");
		/* Then A's own: the old window's 64, or one more. */
		for (n = 1; n <= (past ? 65u : 64u); n++)
			if (!write_line(&A, X, FZN_MESSAGE_OUT, n, "a"))
				break;
		CHECK(n == (past ? 66u : 65u), "fixture: A's lines");
		sync_a();
		keys_b_to_a();
		seen = 0;
		for (i = 0; list(&A, X, i, 1u) && count == 1u; i++) {
			seen += page[0].id[0] == 200u;
			at_oldest = page[0].id[0] == 200u;
		}
		total = i;
		CHECK(at_oldest && seen == 1u && total == (past ? 66u : 65u),
		      past ? "a line written before more than 64 held was not placed oldest, once"
		           : "a line written before 64 held was not placed oldest, once");
	}
}

/* A BACKLOG A SENDER AT A TIME, sec 1987 (fuzzypickles' week of a group of
 * three): B files 80 of X's lines, A writes 80 of its own between them, and
 * each learns the other's whole. Both list the 160 in the order written,
 * interleaved, however far back each late line goes; everyone's listing
 * holds each once; and a read mark through one line leaves the same lines
 * unread on both. Before, each list held the other's block past the last
 * 64 appended, out of place for good, and the same read mark counted a
 * different number unread on each. */
static void test_a_backlog_in_its_place(void)
{
	static uint8_t found[256];
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t i, k, wrong_a = 160u, wrong_b = 160u, total = 0, unread_a = 999u, unread_b = 998u;
	int beyond = 1, ok = 1;

	setup();
	for (k = 1; k <= 80u && ok; k++) {
		id_of(id, (uint8_t)(100u + k));
		ok = fzn_messages_write(&B.m, X, FZN_MESSAGE_IN, id, OCTOBER_2026 + 20u * k + 10u,
		                        "b", 1u)
		     == FZN_MESSAGES_OK;
	}
	for (k = 1; k <= 80u && ok; k++) {
		id_of(id, (uint8_t)k);
		ok = fzn_messages_write(&A.m, X, FZN_MESSAGE_OUT, id, OCTOBER_2026 + 20u * k, "a", 1u)
		     == FZN_MESSAGES_OK;
	}
	CHECK(ok, "fixture: B files 80 of X's lines, A writes 80 between them");
	sync_a();
	keys_b_to_a();
	sync_b();
	/* Newest first: B's 80th, A's 80th, B's 79th, ... A's 1st. */
	for (wrong_a = wrong_b = 0, i = 0; i < 160u; i += FZN_MESSAGES_PAGE_MAX) {
		size_t j;

		if (!list(&A, X, i, FZN_MESSAGES_PAGE_MAX) || count != FZN_MESSAGES_PAGE_MAX) {
			wrong_a = 160u;
			break;
		}
		for (j = 0; j < count; j++) {
			size_t at = i + j;
			uint8_t want = (uint8_t)(at % 2u ? 80u - at / 2u : 180u - at / 2u);

			wrong_a += page[j].id[0] != want;
		}
	}
	for (i = 0; i < 160u; i += FZN_MESSAGES_PAGE_MAX) {
		size_t j;

		if (!list(&B, X, i, FZN_MESSAGES_PAGE_MAX) || count != FZN_MESSAGES_PAGE_MAX) {
			wrong_b = 160u;
			break;
		}
		for (j = 0; j < count; j++) {
			size_t at = i + j;
			uint8_t want = (uint8_t)(at % 2u ? 80u - at / 2u : 180u - at / 2u);

			wrong_b += page[j].id[0] != want;
		}
	}
	CHECK(wrong_a == 0u, "A lists a backlog out of the order it was written");
	CHECK(wrong_b == 0u, "B lists a backlog out of the order it was written");
	memset(found, 0, sizeof(found));
	for (i = 0; list(&A, NULL, i, FZN_MESSAGES_PAGE_MAX) && count; i += count)
		for (k = 0; k < count; k++)
			found[page[k].id[0]]++;
	for (k = 1, ok = 1; k <= 80u; k++)
		ok &= found[k] == 1u && found[100u + k] == 1u;
	for (k = 0; k < 256u; k++)
		total += found[k];
	CHECK(ok && total == 160u, "everyone's listing lost or doubled a line a backlog moved");
	/* READ THROUGH A's 30th, at A: B's 30th to 80th are unread, 51, on both. */
	id_of(id, 30u);
	CHECK(fzn_messages_read_up_to(&A.m, X, id) == FZN_MESSAGES_OK
	              && fzn_messages_unread(&A.m, X, &unread_a, &beyond) == FZN_MESSAGES_OK,
	      "fixture: A reads through its own 30th line");
	sync_b();
	CHECK(fzn_messages_unread(&B.m, X, &unread_b, &beyond) == FZN_MESSAGES_OK
	              && unread_a == 51u && unread_b == 51u,
	      "a read mark through one line leaves other lines unread on each device");
}

/* A LINE CUT AT EVERY SAVE, sec 733: a power cut after the line's record and
 * before any of the saves that index it, then a restart. The next line is
 * taken, and once taken in, every line is listed once. An append once
 * refused any chunk longer than its count, so a cut between an entry and
 * its count stopped the conversation for good. Cut in a conversation
 * already held, and in a new one, whose first line adds it to the list of
 * conversations; and, `earlier`, with the cut line stamped before the one
 * held, so it is put in its place rather than appended (sec 746). */
static int cut_at(long k, const uint8_t *contact, int earlier, int *cut)
{
	static mem_t kept;
	uint64_t at[1];
	int n1 = 0, n2 = 0, n3 = 0;
	size_t i, recorded;

	setup();
	if (!write_line(&A, X, FZN_MESSAGE_OUT, 1u, "before"))
		return 0;
	recorded = n_recs;
	saves_left = k;
	if (earlier) {
		uint8_t id[FZN_MESSAGE_ID_LEN];

		id_of(id, 2u);
		*cut = fzn_messages_write(&A.m, contact, FZN_MESSAGE_OUT, id, OCTOBER_2026 - 1000u,
		                          "cut", 3u)
		       != FZN_MESSAGES_OK;
	} else {
		*cut = !write_line(&A, contact, FZN_MESSAGE_OUT, 2u, "cut");
	}
	saves_left = -1;
	if (!*cut)
		return 1;
	/* LISTED ONCE WHERE ITS RECORD WAS WRITTEN: a cut at the month's key,
	 * kept before anything is sealed, leaves no record and no line. */
	recorded = n_recs != recorded;
	/* STARTED AGAIN: the store as the cut left it, all else fresh. */
	memcpy(&kept, &A.store, sizeof(kept));
	device_up(&A, 0x11, 1u);
	memcpy(&A.store, &kept, sizeof(kept));
	/* RECORDED AND NOT LISTED, the store says it is behind (sec 1848), which is
	 * what has a start take the line in before anybody asks. */
	n2 = 0;
	for (i = 0; list(&A, contact, 0u, 8u) && i < count; i++)
		n2 += page[i].id[0] == 2u;
	if (recorded && !n2 && !fzn_messages_behind(&A.m)) {
		fprintf(stderr, "    cut at save %ld: the line is listed nowhere and nothing says so\n", k);
		return 0;
	}
	n2 = 0;
	if (!write_line(&A, contact, FZN_MESSAGE_OUT, 3u, "after")) {
		fprintf(stderr, "    cut at save %ld: the next line was refused\n", k);
		return 0;
	}
	at[0] = 0u;
	if (fzn_messages_absorb(&A.m, at, NULL, NULL, NULL) != FZN_MESSAGES_OK) {
		fprintf(stderr, "    cut at save %ld: the lines would not be taken in\n", k);
		return 0;
	}
	if (fzn_messages_behind(&A.m)) {
		fprintf(stderr, "    cut at save %ld: all taken in, it is still behind\n", k);
		return 0;
	}
	if (!list(&A, X, 0u, 8u))
		return 0;
	for (i = 0; i < count; i++)
		n1 += page[i].id[0] == 1u;
	if (contact != X && !list(&A, contact, 0u, 8u))
		return 0;
	for (i = 0; i < count; i++) {
		n2 += page[i].id[0] == 2u;
		n3 += page[i].id[0] == 3u;
	}
	if (n1 != 1 || n2 != (int)recorded || n3 != 1) {
		fprintf(stderr, "    cut at save %ld: listed %d, %d and %d times\n", k, n1, n2, n3);
		return 0;
	}
	/* AND A LINE AT A TIME, sec 790: an offset read as a place where the
	 * cut left an entry twice would show a line on two pages. */
	n1 = n2 = n3 = 0;
	for (i = 0; i < 8u && list(&A, contact, i, 1u) && count == 1u; i++) {
		n1 += page[0].id[0] == 1u;
		n2 += page[0].id[0] == 2u;
		n3 += page[0].id[0] == 3u;
	}
	if ((contact == X && n1 != 1) || n2 != (int)recorded || n3 != 1) {
		fprintf(stderr, "    cut at save %ld: paged %d, %d and %d times\n", k, n1, n2, n3);
		return 0;
	}
	/* AND EVERYONE'S LISTING ONCE EACH, sec 1987: a cut between a line's
	 * place in every line's order and its mark takes it in again, and every
	 * line's order then names it twice. */
	n1 = n2 = n3 = 0;
	if (!list(&A, NULL, 0u, 8u))
		return 0;
	for (i = 0; i < count; i++) {
		n1 += page[i].id[0] == 1u;
		n2 += page[i].id[0] == 2u;
		n3 += page[i].id[0] == 3u;
	}
	if (n1 != 1 || n2 != (int)recorded || n3 != 1) {
		fprintf(stderr, "    cut at save %ld: everyone's listed %d, %d and %d times\n", k, n1, n2, n3);
		return 0;
	}
	/* AND FOUND BY ITS ID, sec 2170, which is by its mark: the save after its place. */
	if (recorded) {
		uint8_t id[FZN_MESSAGE_ID_LEN];
		uint64_t stime = 0;

		id_of(id, 2u);
		if (!fzn_messages_held(&A.m, contact, FZN_MESSAGE_OUT, id)
		    || !fzn_messages_line_stime(&A.m, contact, FZN_MESSAGE_OUT, id, &stime)) {
			fprintf(stderr, "    cut at save %ld: listed, and not found by its id\n", k);
			return 0;
		}
	}
	return 1;
}

static void test_a_line_cut_at_every_save(void)
{
	const uint8_t *contacts[3] = { X, Y, X };
	int cuts[3] = { 0, 0, 0 }, ends[3] = { 0, 0, 0 }, all_ok = 1, cut = 0;
	size_t c;
	long k;

	for (c = 0; c < 3u; c++)
		for (k = 0; k < 64; k++) {
			all_ok &= cut_at(k, contacts[c], c == 2u, &cut);
			if (!cut) {
				ends[c] = 1;
				break;
			}
			cuts[c]++;
		}
	CHECK(cuts[0] && cuts[1] && cuts[2] && ends[0] && ends[1] && ends[2],
	      "fixture: a line's saves were cut, and a budget passed them all, in each conversation "
	      "and put in its place");
	CHECK(all_ok, "a line cut at a save stopped the conversation, or was listed other than once");
}

/* THE SAME IN A CONVERSATION OF MORE THAN ONE CHUNK (sec 2184), a line put in before all of
 * it: a cut between two chunks' moving left the last line past the count, written over. */
static void test_a_line_put_in_a_long_conversation(void)
{
	static mem_t kept;
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t i, from, held_once, cuts = 0;
	uint64_t at[1];
	int cut = 1, wrong = 0;
	long k;

	for (k = 0; cut && k < 64; k++) {
		setup();
		for (i = 1u; i <= 20u; i++)
			CHECK(write_line(&A, X, FZN_MESSAGE_OUT, (uint8_t)i, "before"), "fixture");
		id_of(id, 21u);
		saves_left = k;
		cut = fzn_messages_write(&A.m, X, FZN_MESSAGE_OUT, id, OCTOBER_2026 - 1000u, "cut", 3u) != FZN_MESSAGES_OK;
		saves_left = -1;
		cuts += (size_t)cut;
		memcpy(&kept, &A.store, sizeof(kept));
		device_up(&A, 0x11, 1u);
		memcpy(&A.store, &kept, sizeof(kept));
		at[0] = 0u;
		CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 22u, "after") && fzn_messages_absorb(&A.m, at, NULL, NULL, NULL) == FZN_MESSAGES_OK,
		      "a line cut as it was put in stops a long conversation");
		for (held_once = 0, from = 0; list(&A, X, from, FZN_MESSAGES_PAGE_MAX) && count; from += count)
			for (i = 0; i < count; i++)
				held_once += page[i].id[0] != 21u;
		wrong += held_once != 21u;
	}
	CHECK(cuts > 4u && !cut && !wrong, "a line put in before others and cut loses the last of them");
}

/* A WINDOW IS NOT REBUILT FROM, sec 560: A's stream held from part way --
 * here its base moved past the first record -- and a reindex refuses before
 * clearing anything, both lines still listed; while the base is the start
 * the same reindex runs. */
static void test_no_reindex_from_a_window(void)
{
	size_t marks = 0;

	setup();
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 1u, "one")
	              && write_line(&A, X, FZN_MESSAGE_OUT, 2u, "two") && list(&A, X, 0u, 5u)
	              && count == 2u,
	      "fixture: A writes two lines");
	A.journal.keep = &A.store_ops;
	CHECK(fzn_messages_reindex(&A.m, &marks) == FZN_MESSAGES_OK && list(&A, X, 0u, 5u)
	              && count == 2u,
	      "a reindex over a whole journal did not run");
	CHECK(fzn_node_journal_base_set(&A.journal, A.pub, FZN_MESSAGE_STREAM, 2u)
	                      == FZN_NODE_JOURNAL_OK
	              && fzn_messages_reindex(&A.m, &marks) == FZN_MESSAGES_ERR_WINDOW
	              && list(&A, X, 0u, 5u) && count == 2u,
	      "a reindex over a window ran, or cleared the index before refusing");
}

/* THE NEWEST MARK WINS by when it was written, not by which device's
 * stream a reindex reads first: here the older is B's, read last. */
static void test_the_newest_mark_wins(void)
{
	size_t marks = 0;

	setup();
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 1u, "one")
	              && mark(&B, X, FZN_MESSAGE_OUT, 1u, FZN_MESSAGE_DELIVERED)
	              && mark(&A, X, FZN_MESSAGE_OUT, 1u, FZN_MESSAGE_SETTLED),
	      "fixture: B marks the line, then A marks it later");
	sync_a();
	CHECK(fzn_messages_reindex(&A.m, &marks) == FZN_MESSAGES_OK && marks == 2u
	              && list(&A, X, 0u, 5u) && page[0].state == FZN_MESSAGE_SETTLED,
	      "A's later mark is the state, though B's stream is read after A's");
}

/* A MARK AFTER THE CLOCK STEPS BACK, sec 723: estate time steps back when a
 * device that was ahead learns it, and a later mark of the device's own
 * must still be the state -- one past the held stamp, as a setting's
 * version is one past every version held. */
static void test_a_mark_after_the_clock_steps_back(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];

	setup();
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 1u, "one") && write_line(&A, X, FZN_MESSAGE_IN, 2u, "two")
	              && write_line(&A, X, FZN_MESSAGE_OUT, 3u, "mine"),
	      "fixture: two lines in, one out");
	id_of(id, 1u);
	CHECK(fzn_messages_read_up_to(&A.m, X, id) == FZN_MESSAGES_OK
	              && mark(&A, X, FZN_MESSAGE_OUT, 3u, FZN_MESSAGE_DELIVERED),
	      "fixture: read to the first, and the line out delivered");
	clock_ms -= 900000u;
	id_of(id, 2u);
	CHECK(fzn_messages_read_up_to(&A.m, X, id) == FZN_MESSAGES_OK
	              && fzn_messages_read_position(&A.m, X, id) && id[0] == 2u,
	      "a read mark made after the clock stepped back lost to the device's own earlier one");
	CHECK(mark(&A, X, FZN_MESSAGE_OUT, 3u, FZN_MESSAGE_SETTLED)
	              && list(&A, X, 0u, 5u) && page[0].state == FZN_MESSAGE_SETTLED,
	      "a delivery mark made after the clock stepped back lost to the device's own earlier one");
}

/* A READ AT THE LINE ALREADY READ, sec 1084: no record -- nothing to carry to the
 * user's other hosts -- and the position stands; a read further on writes one. */
static void test_a_read_where_read_writes_nothing(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN], held[FZN_MESSAGE_ID_LEN];
	size_t before;

	setup();
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 1u, "one") && write_line(&A, X, FZN_MESSAGE_IN, 2u, "two"),
	      "fixture: two lines in");
	id_of(id, 1u);
	CHECK(fzn_messages_read_up_to(&A.m, X, id) == FZN_MESSAGES_OK, "fixture: read to the first");
	before = n_recs;
	CHECK(fzn_messages_read_up_to(&A.m, X, id) == FZN_MESSAGES_OK && n_recs == before
	              && fzn_messages_read_position(&A.m, X, held) && held[0] == 1u,
	      "a read at the line already read wrote a record");
	id_of(id, 2u);
	CHECK(fzn_messages_read_up_to(&A.m, X, id) == FZN_MESSAGES_OK && n_recs == before + 1u
	              && fzn_messages_read_position(&A.m, X, held) && held[0] == 2u,
	      "a read further on wrote no record, or did not move the position");
}

/* FROM THE STORE ALONE, sec 536: a page of x's lines, and a page of
 * everyone's, read no journal record at all -- the rows and the index are
 * enough. */
static void test_one_conversation_reads_only_its_own(void)
{
	size_t i;

	setup();
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 1u, "x one"), "fixture: x's first line");
	for (i = 0; i < 30u; i++)
		CHECK(write_line(&A, Y, FZN_MESSAGE_IN, (uint8_t)(40u + i), "y"), "fixture: y's lines");
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 2u, "x two"), "fixture: x's second line");
	rec_reads = 0;
	CHECK(list(&A, X, 0u, 5u) && count == 2u && !more && is_line(0, 2u, FZN_MESSAGE_IN, "x two")
	              && is_line(1, 1u, FZN_MESSAGE_OUT, "x one"),
	      "x's page holds x's two lines, newest first");
	CHECK(rec_reads == 0u, "and read no record, x's or y's thirty");
	CHECK(list(&A, NULL, 0u, 5u) && count == 5u && more && is_line(0, 2u, FZN_MESSAGE_IN, "x two")
	              && rec_reads == 0u,
	      "everyone's page too: newest first, from the store, no record read");
}

/* IMPORT, deduplicated by id and direction, by any device. */
static void test_import_keeps_a_line_once(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	int written = -1;

	setup();
	id_of(id, 5u);
	CHECK(write_line(&B, X, FZN_MESSAGE_IN, 5u, "held on b"), "fixture: B holds a line");
	sync_a();
	CHECK(fzn_messages_held(&A.m, X, FZN_MESSAGE_IN, id), "absorbed, A holds it");
	CHECK(fzn_messages_import(&A.m, X, FZN_MESSAGE_IN, id, 1u, "held on b", 9u, &written)
	                      == FZN_MESSAGES_OK
	              && written == 0,
	      "importing it on A writes nothing");
	CHECK(fzn_messages_import(&A.m, X, FZN_MESSAGE_OUT, id, 1u, "the reply", 9u, &written)
	                      == FZN_MESSAGES_OK
	              && written == 1,
	      "the same id the other way is another line, and is written");
	id_of(id, 6u);
	CHECK(fzn_messages_import(&A.m, X, FZN_MESSAGE_IN, id, 1u, "new", 3u, &written)
	                      == FZN_MESSAGES_OK
	              && written == 1
	              && fzn_messages_import(&A.m, X, FZN_MESSAGE_IN, id, 1u, "new", 3u, &written)
	                         == FZN_MESSAGES_OK
	              && written == 0,
	      "a new one is written, and importing it twice writes it once");
}

/* READ STATE: a position per conversation, the newest wins wherever it was
 * written, and unread counts the IN lines above it. */
static void test_read_state_travels(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t unread = 99u;
	int beyond = 1;

	setup();
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 1u, "one") && write_line(&A, X, FZN_MESSAGE_IN, 2u, "two")
	              && write_line(&A, X, FZN_MESSAGE_OUT, 3u, "mine")
	              && write_line(&A, X, FZN_MESSAGE_IN, 4u, "three"),
	      "fixture: three lines in, one out");
	CHECK(fzn_messages_unread(&A.m, X, &unread, &beyond) == FZN_MESSAGES_OK && unread == 3u && !beyond,
	      "nothing read: three unread, the line out not among them");
	id_of(id, 2u);
	CHECK(fzn_messages_read_up_to(&A.m, X, id) == FZN_MESSAGES_OK
	              && fzn_messages_unread(&A.m, X, &unread, &beyond) == FZN_MESSAGES_OK && unread == 1u,
	      "read up to the second: one unread above it");
	id_of(id, 4u);
	sync_a();
	CHECK(fzn_messages_read_up_to(&B.m, X, id) == FZN_MESSAGES_OK, "fixture: B reads to the last");
	sync_a();
	CHECK(fzn_messages_read_position(&A.m, X, id) && id[0] == 4u
	              && fzn_messages_unread(&A.m, X, &unread, &beyond) == FZN_MESSAGES_OK && unread == 0u,
	      "read on B, carried and absorbed: nothing unread on A");
	id_of(id, 2u);
	CHECK(fzn_messages_read_up_to(&A.m, X, id) == FZN_MESSAGES_OK
	              && fzn_messages_read_position(&A.m, X, id) && id[0] == 2u,
	      "and a later read on A, though further back, is the newest and stands");
	/* AN OLDER READ ARRIVING LATER does not move it. */
	id_of(id, 1u);
	CHECK(fzn_messages_read_up_to(&B.m, X, id) == FZN_MESSAGES_OK, "fixture: B reads to the first");
	id_of(id, 3u);
	CHECK(fzn_messages_read_up_to(&A.m, X, id) == FZN_MESSAGES_OK,
	      "fixture: then A, later, to the third");
	sync_a();
	CHECK(fzn_messages_read_position(&A.m, X, id) && id[0] == 3u,
	      "B's read, absorbed after A's newer one, does not replace it");
}

/* WHEN SOMEBODY ELSE LAST SAID SOMETHING, sec 2168: not this user's own line,
 * nor a reaction; the same on the user's other device. */
static void test_said_at(void)
{
	const uint64_t was = clock_ms;
	uint8_t id[FZN_MESSAGE_ID_LEN];
	uint64_t at = 9u;
	char text[96];
	size_t n;

	setup();
	CHECK(fzn_messages_said_at(&B.m, X, &at) == FZN_MESSAGES_OK && at == 0u, "something was said where nothing was");
	clock_ms = was + 1000u;
	CHECK(write_line(&B, X, FZN_MESSAGE_OUT, 1u, "mine"), "fixture: a line out");
	CHECK(fzn_messages_said_at(&B.m, X, &at) == FZN_MESSAGES_OK && at == 0u, "this user's own line was somebody else's");
	clock_ms = was + 2000u;
	CHECK(write_line(&B, X, FZN_MESSAGE_IN, 2u, "theirs"), "fixture: a line in");
	clock_ms = was + 3000u;
	CHECK(write_line(&B, X, FZN_MESSAGE_OUT, 3u, "mine again"), "fixture: a line out after it");
	clock_ms = was + 4000u;
	id_of(id, 3u);
	n = fzn_message_reaction_write(id, "ok", 2u, text, sizeof(text));
	CHECK(n && write_line(&B, X, FZN_MESSAGE_IN, 4u, text), "fixture: a reaction to it");
	CHECK(fzn_messages_said_at(&B.m, X, &at) == FZN_MESSAGES_OK && at == was + 2000u,
	      "the newest line of theirs was not the one said last, their reaction to another aside");
	sync_a();
	keys_b_to_a();
	at = 0;
	CHECK(fzn_messages_said_at(&A.m, X, &at) == FZN_MESSAGES_OK && at == was + 2000u,
	      "the user's other device has another answer");
	clock_ms = was;
}

/* THE CONTACT'S READING, sec 1269: kept by the line's time, an older
 * telling moving nothing back; carried to the user's other device; rebuilt
 * by a reindex; and what this device told, its own row. */
static void test_the_contacts_reading(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN], got[FZN_MESSAGE_ID_LEN];
	uint64_t at = 0;
	size_t marks = 0;

	setup();
	CHECK(!fzn_messages_seen_at(&A.m, X, &at), "a contact had read something before saying so");
	id_of(id, 3u);
	CHECK(fzn_messages_seen(&A.m, X, id, 3000u) == FZN_MESSAGES_OK && fzn_messages_seen_at(&A.m, X, &at) && at == 3000u,
	      "the contact's reading was not kept");
	id_of(id, 2u);
	CHECK(fzn_messages_seen(&A.m, X, id, 2000u) == FZN_MESSAGES_OK && fzn_messages_seen_at(&A.m, X, &at) && at == 3000u,
	      "an older telling moved the contact's reading back");
	sync_b();
	CHECK(fzn_messages_seen_at(&B.m, X, &at) && at == 3000u, "the contact's reading was not carried to the other device");
	CHECK(fzn_messages_reindex(&A.m, &marks) == FZN_MESSAGES_OK && fzn_messages_seen_at(&A.m, X, &at) && at == 3000u,
	      "a reindex did not rebuild the contact's reading");
	id_of(id, 7u);
	CHECK(!fzn_messages_told_at(&A.m, X, got) && fzn_messages_told(&A.m, X, id) && fzn_messages_told_at(&A.m, X, got)
	              && got[0] == 7u,
	      "what this device told was not kept");
}

/* A GROUP'S MEMBERS' READING, sec 1273: each member's newest time kept,
 * an older telling moving nothing; counted at or past a line's time;
 * carried to the other device; rebuilt by a reindex; and past
 * FZN_MESSAGES_READERS_MAX members the oldest time gives way. */
static void test_the_members_reading(void)
{
	uint8_t group[FZN_PUBKEY_LEN], member[FZN_PUBKEY_LEN];
	size_t marks = 0, i;
	int all = 1;

	setup();
	memset(group, 0x47, sizeof(group));
	memset(member, 0x61, sizeof(member));
	CHECK(fzn_messages_read_by(&A.m, group, 1u) == 0u, "a group was read before anybody said so");
	CHECK(fzn_messages_member_seen(&A.m, group, member, 3000u) == FZN_MESSAGES_OK
	              && fzn_messages_member_seen(&A.m, group, member, 2000u) == FZN_MESSAGES_OK
	              && fzn_messages_read_by(&A.m, group, 3000u) == 1u,
	      "a member's reading was not kept, or an older telling moved it back");
	member[0] = 0x62;
	CHECK(fzn_messages_member_seen(&A.m, group, member, 1500u) == FZN_MESSAGES_OK
	              && fzn_messages_read_by(&A.m, group, 1000u) == 2u && fzn_messages_read_by(&A.m, group, 2000u) == 1u
	              && fzn_messages_read_by(&A.m, group, 3001u) == 0u,
	      "the members at or past a line's time were not counted");
	/* B, NOT YET KNOWING A's 3000, tells 2000 for the same member: taken
	 * in by A, it moves nothing back. */
	member[0] = 0x61;
	CHECK(fzn_messages_member_seen(&B.m, group, member, 2500u) == FZN_MESSAGES_OK, "fixture: B's older telling");
	sync_a();
	sync_b();
	CHECK(fzn_messages_read_by(&A.m, group, 3000u) == 1u && fzn_messages_read_by(&B.m, group, 3000u) == 1u,
	      "another device's older telling moved a member's reading back");
	CHECK(fzn_messages_read_by(&B.m, group, 1000u) == 2u, "the members' reading was not carried to the other device");
	CHECK(fzn_messages_reindex(&A.m, &marks) == FZN_MESSAGES_OK && fzn_messages_read_by(&A.m, group, 1000u) == 2u,
	      "a reindex did not rebuild the members' reading");
	for (i = 0; i < FZN_MESSAGES_READERS_MAX; i++) {
		member[0] = (uint8_t)(0x80u + i);
		all = all && fzn_messages_member_seen(&A.m, group, member, 5000u + i) == FZN_MESSAGES_OK;
	}
	CHECK(all && fzn_messages_read_by(&A.m, group, 0u) == FZN_MESSAGES_READERS_MAX
	              && fzn_messages_read_by(&A.m, group, 5000u) == FZN_MESSAGES_READERS_MAX,
	      "past the most members kept, the oldest times did not give way");
}

/* A CALL'S HISTORY, sec 1255: kept newest first by when it was rung, not
 * a line -- nothing unread for it, the conversation's lines untouched;
 * carried to the user's other device; one per call, an answered one
 * winning over the same call missed elsewhere; the oldest let go past the
 * most; and rebuilt by a reindex. A body out of its ranges refused. */
static void test_call_history_travels(void)
{
	fzn_message_call_t c, got[FZN_MESSAGES_CALLS_MAX + 2u];
	uint8_t body[FZN_MESSAGE_CALL_MAX_LEN];
	size_t n = 0, unread = 99u, marks = 0, i;
	int beyond = 1;

	setup();
	memset(&c, 0, sizeof(c));
	c.direction = FZN_MESSAGE_IN;
	c.kinds = 1u;
	c.outcome = FZN_MESSAGE_CALL_MISSED;
	memset(c.id, 0xa1, sizeof(c.id));
	c.started = 1000u;
	CHECK(fzn_messages_call(&A.m, X, &c) == FZN_MESSAGES_OK, "a missed call was not kept");
	c.direction = FZN_MESSAGE_OUT;
	c.kinds = 3u;
	c.outcome = FZN_MESSAGE_CALL_ANSWERED;
	memset(c.id, 0xb2, sizeof(c.id));
	c.started = 2000u;
	c.seconds = 252u;
	CHECK(fzn_messages_call(&A.m, X, &c) == FZN_MESSAGES_OK
	              && fzn_messages_calls(&A.m, X, got, 4u, &n) == FZN_MESSAGES_OK && n == 2u
	              && got[0].started == 2000u && got[0].seconds == 252u && got[0].kinds == 3u
	              && got[0].direction == FZN_MESSAGE_OUT && got[1].outcome == FZN_MESSAGE_CALL_MISSED,
	      "the calls were not kept newest first, each as written");
	CHECK(fzn_messages_unread(&A.m, X, &unread, &beyond) == FZN_MESSAGES_OK && unread == 0u
	              && list(&A, X, 0u, 5u) && count == 0u,
	      "a call was counted unread, or listed as a line");
	/* ON B: carried; and B's answer to the call A missed wins. */
	sync_b();
	CHECK(fzn_messages_calls(&B.m, X, got, 4u, &n) == FZN_MESSAGES_OK && n == 2u && got[1].id[0] == 0xa1,
	      "the calls were not carried to the user's other device");
	c.direction = FZN_MESSAGE_IN;
	c.kinds = 1u;
	memset(c.id, 0xa1, sizeof(c.id));
	c.started = 1000u;
	c.seconds = 61u;
	CHECK(fzn_messages_call(&B.m, X, &c) == FZN_MESSAGES_OK, "fixture: B answered the call A missed");
	sync_a();
	CHECK(fzn_messages_calls(&A.m, X, got, 4u, &n) == FZN_MESSAGES_OK && n == 2u
	              && got[1].outcome == FZN_MESSAGE_CALL_ANSWERED && got[1].seconds == 61u,
	      "the same call answered on B did not replace it missed on A, once");
	c.outcome = FZN_MESSAGE_CALL_ELSEWHERE;
	c.seconds = 0u;
	CHECK(fzn_messages_call(&A.m, X, &c) == FZN_MESSAGES_OK
	              && fzn_messages_calls(&A.m, X, got, 4u, &n) == FZN_MESSAGES_OK && n == 2u
	              && got[1].outcome == FZN_MESSAGE_CALL_ANSWERED,
	      "an answered call was replaced by the same call said otherwise");
	/* THE MOST: the oldest let go. */
	c.outcome = FZN_MESSAGE_CALL_NO_ANSWER;
	for (i = 0; i < FZN_MESSAGES_CALLS_MAX; i++) {
		memset(c.id, (int)(0x10u + i), sizeof(c.id));
		c.started = 3000u + i;
		(void)fzn_messages_call(&A.m, X, &c);
	}
	CHECK(fzn_messages_calls(&A.m, X, got, FZN_MESSAGES_CALLS_MAX + 2u, &n) == FZN_MESSAGES_OK
	              && n == FZN_MESSAGES_CALLS_MAX && got[0].started == 3000u + FZN_MESSAGES_CALLS_MAX - 1u
	              && got[n - 1u].started == 3000u,
	      "past the most, the oldest calls were not the ones let go");
	CHECK(fzn_messages_reindex(&A.m, &marks) == FZN_MESSAGES_OK
	              && fzn_messages_calls(&A.m, X, got, FZN_MESSAGES_CALLS_MAX + 2u, &n) == FZN_MESSAGES_OK
	              && n == FZN_MESSAGES_CALLS_MAX && got[0].started == 3000u + FZN_MESSAGES_CALLS_MAX - 1u,
	      "a reindex did not rebuild the call history from the records");
	/* LEFT AND TAKEN UP AGAIN, sec 2350: of two answered, the longer is kept, in whichever
	 * order they come. */
	c = got[0];
	c.outcome = FZN_MESSAGE_CALL_ANSWERED;
	c.seconds = 300u;
	(void)fzn_messages_call(&A.m, X, &c);
	c.seconds = 700u;
	(void)fzn_messages_call(&A.m, X, &c);
	c.seconds = 90u;
	(void)fzn_messages_call(&A.m, X, &c);
	CHECK(fzn_messages_calls(&A.m, X, got, FZN_MESSAGES_CALLS_MAX + 2u, &n) == FZN_MESSAGES_OK
	              && n == FZN_MESSAGES_CALLS_MAX && got[0].outcome == FZN_MESSAGE_CALL_ANSWERED && got[0].seconds == 700u,
	      "of a call left and taken up again, the time in it was not the longest said");
	c.kinds = 0u;
	CHECK(!fzn_message_call_write(&c, body, sizeof(body)), "a call with no kind was written");
	c.kinds = 1u;
	CHECK(fzn_message_call_write(&c, body, sizeof(body)) == FZN_MESSAGE_CALL_LEN,
	      "a call naming no caller was not written as version 1");
	body[FZN_MESSAGE_CALL_OFF_OUTCOME] = 9u;
	CHECK(!fzn_message_call_read(body, FZN_MESSAGE_CALL_LEN, &c), "a call of no outcome was read");
}

/* WHO RANG, KEPT, sec 2054: a call naming its caller written as version 2,
 * carried to the user's other device and read back with it; a row holding
 * version 1 and version 2 bodies side by side read whole, oldest first
 * let go as before; and a version 2 short of its caller, or past a cap,
 * refused. */
static void test_call_names_its_caller(void)
{
	fzn_message_call_t c, got[4];
	uint8_t body[FZN_MESSAGE_CALL_MAX_LEN];
	size_t n = 0;

	setup();
	memset(&c, 0, sizeof(c));
	c.direction = FZN_MESSAGE_IN;
	c.kinds = 1u;
	c.outcome = FZN_MESSAGE_CALL_ANSWERED;
	memset(c.id, 0xc1, sizeof(c.id));
	c.started = 1000u;
	c.seconds = 7u;
	CHECK(fzn_messages_call(&A.m, X, &c) == FZN_MESSAGES_OK, "fixture: a call naming no caller");
	c.has_caller = 1u;
	memset(c.caller, 0x5c, sizeof(c.caller));
	memset(c.id, 0xc2, sizeof(c.id));
	c.started = 2000u;
	CHECK(fzn_message_call_write(&c, body, sizeof(body)) == FZN_MESSAGE_CALL2_LEN && body[0] == 2u
	              && body[FZN_MESSAGE_CALL_OFF_CALLER] == 0x5cu,
	      "a call naming its caller was not written as version 2");
	CHECK(!fzn_message_call_write(&c, body, FZN_MESSAGE_CALL2_LEN - 1u), "a version 2 was written past its room");
	CHECK(!fzn_message_call_read(body, FZN_MESSAGE_CALL2_LEN - 1u, &got[0])
	              && fzn_message_call_len(body, FZN_MESSAGE_CALL2_LEN - 1u) == 0u,
	      "a version 2 short of its caller was read");
	CHECK(fzn_messages_call(&A.m, X, &c) == FZN_MESSAGES_OK
	              && fzn_messages_calls(&A.m, X, got, 4u, &n) == FZN_MESSAGES_OK && n == 2u
	              && got[0].id[0] == 0xc2 && got[0].has_caller && got[0].caller[31] == 0x5c
	              && got[1].id[0] == 0xc1 && !got[1].has_caller && got[1].seconds == 7u,
	      "a row of both versions was not read whole, each as written");
	sync_b();
	CHECK(fzn_messages_calls(&B.m, X, got, 4u, &n) == FZN_MESSAGES_OK && n == 2u && got[0].has_caller
	              && got[0].caller[0] == 0x5c && !got[1].has_caller,
	      "who rang was not carried to the user's other device");
}

/* THE ORDER A REBUILD GIVES is the order the lines were written, whichever
 * device wrote them; and taking a stream in again from the beginning adds
 * nothing. */
static void test_reindex_orders_by_writing(void)
{
	size_t marks = 0, before;
	uint64_t at[2] = { 0u, 0u };

	setup();
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 1u, "a1") && write_line(&B, X, FZN_MESSAGE_IN, 2u, "b2")
	              && write_line(&A, X, FZN_MESSAGE_OUT, 3u, "a3")
	              && write_line(&B, X, FZN_MESSAGE_IN, 4u, "b4"),
	      "fixture: A and B write in turn");
	sync_a();
	keys_b_to_a();
	CHECK(fzn_messages_reindex(&A.m, &marks) == FZN_MESSAGES_OK && list(&A, X, 0u, 5u)
	              && count == 4u && is_line(0, 4u, FZN_MESSAGE_IN, "b4")
	              && is_line(1, 3u, FZN_MESSAGE_OUT, "a3") && is_line(2, 2u, FZN_MESSAGE_IN, "b2")
	              && is_line(3, 1u, FZN_MESSAGE_OUT, "a1"),
	      "rebuilt, the conversation lists as it was written");
	CHECK(mark(&B, X, FZN_MESSAGE_IN, 2u, FZN_MESSAGE_DELIVERED), "fixture: B marks a line");
	sync_a();
	before = rows_in(&A.store, FZN_PERSIST_MESSAGE_INDEX);
	/* A MARK TAKEN IN AGAIN is what a cursor ignored would show: index
	 * entries are also kept once by the recent-entries check, marks not. */
	CHECK(fzn_messages_absorb(&A.m, at, NULL, NULL, &marks) == FZN_MESSAGES_OK && marks == 0u
	              && rows_in(&A.store, FZN_PERSIST_MESSAGE_INDEX) == before && list(&A, X, 0u, 5u)
	              && count == 4u,
	      "and an absorb from the beginning again takes nothing in twice");
}

/* THE SAME LINE FROM TWO DEVICES, FAR APART, sec 575: A writes a line and
 * seventy more; B writes the same line, outside the 64 a look back would
 * reach. Taken in, it is kept once -- and a rebuilt index, its marks
 * cleared with it, keeps it once again. */
static void test_the_same_line_far_apart(void)
{
	size_t marks = 0, rows;
	uint8_t n;
	int all = 1;

	setup();
	all &= write_line(&A, X, FZN_MESSAGE_IN, 1u, "the line");
	for (n = 2u; n < 72u; n++)
		all &= write_line(&A, X, FZN_MESSAGE_OUT, n, "filler");
	all &= write_line(&B, X, FZN_MESSAGE_IN, 1u, "the line");
	CHECK(all, "fixture: A's line and seventy after it, then B's copy of the first");
	rows = rows_in(&A.store, FZN_PERSIST_MESSAGE_LINE);
	sync_a();
	CHECK(rows == 71u && rows_in(&A.store, FZN_PERSIST_MESSAGE_LINE) == 71u,
	      "B's copy of a line A wrote seventy lines before was kept again");
	CHECK(fzn_messages_reindex(&A.m, &marks) == FZN_MESSAGES_OK
	              && list(&A, X, 0u, FZN_MESSAGES_PAGE_MAX) && more,
	      "a rebuilt index lists nothing, its marks left behind");
	{
		size_t total = 0, offset = 0, ones = 0, i;

		/* EVERY PAGE, counting the line's copies. */
		while (offset < 80u && list(&A, X, offset, FZN_MESSAGES_PAGE_MAX) && count) {
			for (i = 0; i < count; i++)
				ones += page[i].id[0] == 1u && page[i].direction == FZN_MESSAGE_IN;
			total += count;
			offset += count;
			if (!more)
				break;
		}
		CHECK(total == 71u && ones == 1u, "the rebuilt index does not list the line once");
	}
}

static void test_lines_from_before_marks(void)
{
	static const char DOMAIN[] = "fuzznet.message.lineid";
	uint8_t in[sizeof(DOMAIN) - 1u + FZN_PUBKEY_LEN + 1u + FZN_MESSAGE_ID_LEN];
	uint8_t key[FZN_PUBKEY_LEN], row[32], nobody[FZN_PUBKEY_LEN], id[FZN_MESSAGE_ID_LEN];
	int rebuilt = 0, all = 1;
	uint8_t n;

	setup();
	all &= write_line(&A, X, FZN_MESSAGE_IN, 1u, "the line");
	for (n = 2u; n < 72u; n++)
		all &= write_line(&A, X, FZN_MESSAGE_OUT, n, "filler");
	all &= fzn_messages_upgrade(&A.m, &rebuilt) == FZN_MESSAGES_OK;
	/* LINE 1's MARK AND THE PASS'S FLAG, taken out. */
	id_of(id, 1u);
	memcpy(in, DOMAIN, sizeof(DOMAIN) - 1u);
	memcpy(in + sizeof(DOMAIN) - 1u, X, FZN_PUBKEY_LEN);
	in[sizeof(DOMAIN) - 1u + FZN_PUBKEY_LEN] = FZN_MESSAGE_IN;
	memcpy(in + sizeof(DOMAIN) - 1u + FZN_PUBKEY_LEN + 1u, id, FZN_MESSAGE_ID_LEN);
	memset(nobody, 0, sizeof(nobody));
	/* EACH FOUND BEFORE IT IS TAKEN: a key derived wrong would take nothing,
	 * and the case would pass over a mark still there. */
	{
		uint8_t b[64];
		size_t len = 0;

		all &= HASH.hash(HASH.ctx, key, sizeof(key), in, sizeof(in))
		       && index_row_of("lineid", key, row)
		       && mem_load(&A.store, FZN_PERSIST_MESSAGE_INDEX, row, b, sizeof(b), &len)
		       && len == 49u && mem_remove(&A.store, FZN_PERSIST_MESSAGE_INDEX, row)
		       && index_row_of("lineids", nobody, row)
		       && mem_load(&A.store, FZN_PERSIST_MESSAGE_INDEX, row, b, sizeof(b), &len)
		       && len == 8u && mem_remove(&A.store, FZN_PERSIST_MESSAGE_INDEX, row);
	}
	CHECK(all, "fixture: a store whose first line has no mark, as before marks");
	CHECK(fzn_messages_upgrade(&A.m, &rebuilt) == FZN_MESSAGES_OK,
	      "the upgrade refused a store from before marks");
	CHECK(write_line(&B, X, FZN_MESSAGE_IN, 1u, "the line"), "fixture: B's copy of the first");
	sync_a();
	CHECK(rows_in(&A.store, FZN_PERSIST_MESSAGE_LINE) == 71u,
	      "a line indexed before marks was kept again from another device");
}

/* ---- trimming by the rules, sec 531 ------------------------------------------ */

/* A line written on the tenth of month `epoch` (678 July 2026 .. 681
 * October). */
static int write_in(device_t *d, uint32_t epoch, const uint8_t *contact, uint8_t n,
                    const char *text)
{
	clock_ms = fzn_message_epoch_start(epoch) + 9ull * 86400000u;
	return write_line(d, contact, FZN_MESSAGE_OUT, n, text);
}

static fzn_retain_rule_t rule_of(const char *line)
{
	fzn_retain_rule_t r;

	if (fzn_retain_parse(line, strlen(line), &r) != FZN_RETAIN_OK)
		memset(&r, 0, sizeof(r));
	return r;
}

/* Whether line `n` with `contact` reads, -1 when it is not listed. */
static int readable(device_t *d, const uint8_t *contact, uint8_t n)
{
	size_t i;

	if (!list(d, contact, 0u, FZN_MESSAGES_PAGE_MAX))
		return -1;
	for (i = 0; i < count; i++)
		if (page[i].id[0] == n)
			return page[i].readable;
	return -1;
}

static fzn_messages_trim_tally_t trimmed;

static int trim(device_t *d, const fzn_retain_rule_t *rules, size_t n)
{
	return fzn_messages_trim(&d->m, rules, n, OCTOBER_2026, &trimmed) == FZN_MESSAGES_OK;
}

/* THE CONVERSATIONS A TRIM TOLD, sec 2012: how many times, and each one. */
static size_t told_trimmed, told_x, told_y;

static void count_trimmed(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN])
{
	(void)ctx;
	told_trimmed++;
	told_x += memcmp(contact, X, FZN_PUBKEY_LEN) == 0;
	told_y += memcmp(contact, Y, FZN_PUBKEY_LEN) == 0;
}

/* WHAT A TRIM LET GO, sec 2136: the bytes and the times told, and the last rule. */
static uint64_t gone_bytes;
static size_t gone_told;
static fzn_retain_rule_t gone_by;

static void note_gone(void *ctx, const fzn_retain_rule_t *by, uint64_t bytes)
{
	(void)ctx;
	gone_told++;
	gone_bytes += bytes;
	memset(&gone_by, 0, sizeof(gone_by));
	if (by)
		gone_by = *by;
}

/* EACH MONTH LET GO TOLD WITH ITS BYTES AND THE RULE THAT HAD IT GO, sec 2136: the first prune
 * its newest line is past, and the drop policy where no keep holds it. */
static void test_a_trim_told_what_it_let_go(void)
{
	fzn_retain_rule_t r[2];

	setup();
	A.m.on_gone = note_gone;
	gone_told = 0;
	gone_bytes = 0;
	CHECK(write_in(&A, 678u, X, 1u, "july") && write_in(&A, 678u, X, 2u, "july too")
	              && write_in(&A, 679u, X, 3u, "august") && write_in(&A, 681u, X, 4u, "october"),
	      "fixture: two lines in July, one in August and one in October");
	r[0] = rule_of("prune messages count 9");
	r[1] = rule_of("prune messages age 60d");
	CHECK(trim(&A, r, 2u) && gone_told == 1u && gone_bytes == 12u && gone_by.limit == FZN_RETAIN_AGE,
	      "July's two lines were not told as twelve bytes the age let go");
	r[0] = rule_of("policy messages drop");
	CHECK(trim(&A, r, 1u) && gone_told == 2u && gone_bytes == 18u && gone_by.kind == FZN_RETAIN_POLICY,
	      "August was not told as let go by the policy, or July or October was told again");
	A.m.on_gone = NULL;
}

/* EVERY LINE TOLD for a weighing, sec 2138. */
static struct {
	size_t n, x;
	uint64_t bytes, newest, oldest, last;
	int back;
} each;

static int note_each(void *ctx, const uint8_t id[32], const uint8_t *name, size_t name_len, uint64_t at_us, uint64_t bytes)
{
	(void)ctx;
	(void)name;
	each.x += memcmp(id, X, 32u) == 0;
	each.back |= name_len != 0u || (each.x > 1u && memcmp(id, X, 32u) == 0 && at_us > each.last);
	each.last = at_us;
	each.n++;
	each.bytes += bytes;
	if (at_us > each.newest)
		each.newest = at_us;
	if (!each.oldest || at_us < each.oldest)
		each.oldest = at_us;
	return 1;
}

static void test_every_line_told(void)
{
	fzn_retain_rule_t r;

	setup();
	CHECK(write_in(&A, 678u, X, 1u, "july") && write_in(&A, 680u, X, 2u, "september")
	              && write_in(&A, 680u, X, 3u, "sept") && write_in(&A, 681u, Y, 4u, "october"),
	      "fixture: three of x's lines in two months and one of y's");
	memset(&each, 0, sizeof(each));
	CHECK(fzn_messages_each_line(&A.m, OCTOBER_2026, note_each, NULL) && each.n == 4u && each.x == 3u && each.bytes == 24u
	              && !each.back,
	      "each line was not told once with its bytes, a conversation's together and newest first");
	CHECK(each.newest <= OCTOBER_2026 * 1000u && each.oldest > fzn_message_epoch_start(678u) * 1000u
	              && each.oldest <= fzn_message_epoch_start(679u) * 1000u,
	      "a line was told as written past now, or outside its month");
	r = rule_of("prune messages age 60d");
	memset(&each, 0, sizeof(each));
	CHECK(trim(&A, &r, 1u) && fzn_messages_each_line(&A.m, OCTOBER_2026, note_each, NULL) && each.n == 3u,
	      "a month trimmed away was told as held");
}

/* THE RULE THAT HOLDS A MONTH HERE, sec 2136, for whose load its lines' fetching is. */
/* A ROW OF CONVERSATIONS THAT WILL NOT READ, sec 2440, ends no walk over them: the lines of every
 * one after it that were to go after a time stayed. */
static void test_a_walk_over_conversations(void)
{
	uint8_t who[FZN_PUBKEY_LEN];
	uint64_t c;
	size_t i, read = 0, bad = 0;
	int there, ok = 1;

	setup();
	for (i = 0; i < 40u; i++) {
		memset(who, 0, sizeof(who));
		who[0] = 0x40;
		who[1] = (uint8_t)(i + 1u);
		ok = ok && write_line(&A, who, FZN_MESSAGE_OUT, 1u, "x");
	}
	for (c = 0; (there = fzn_messages_conversation(&A.m, c, who)) > 0; c++)
		read++;
	CHECK(ok && read == 40u && there == 0, "fixture: forty conversations");
	memset(who, 0, sizeof(who));
	who[0] = 0x40;
	who[1] = 1u;
	for (i = 0; i < ROWS && !(A.store.rows[i].used && A.store.rows[i].slot == FZN_PERSIST_MESSAGE_INDEX
	                          && A.store.rows[i].len == 16u * FZN_PUBKEY_LEN
	                          && memcmp(A.store.rows[i].bytes, who, sizeof(who)) == 0); i++)
		;
	CHECK(i < ROWS, "fixture: the row of the first of them");
	if (i == ROWS)
		return;
	A.store.rows[i].len = 1u;
	for (c = read = 0; (there = fzn_messages_conversation(&A.m, c, who)) != 0; c++)
		if (there > 0)
			read++;
		else
			bad++;
	CHECK(bad && read && bad + read == 40u, "a row of conversations that will not read ended the walk over them");
}

static void test_the_rule_that_holds_a_month(void)
{
	fzn_retain_rule_t r[3], held;

	r[0] = rule_of("prune messages age 10d");
	CHECK(!fzn_messages_holder(r, 1u, OCTOBER_2026, X, 681u, &held), "a prune was said to hold a month");
	r[0] = rule_of("policy messages drop");
	r[1] = rule_of("keep messages age 50d");
	r[2] = rule_of("keep messages contact=5858585858585858585858585858585858585858585858585858585858585858 age 1000d");
	CHECK(fzn_messages_holder(r, 3u, OCTOBER_2026, X, 681u, &held) && !held.has_contact,
	      "the first keep reaching the month was not named");
	CHECK(fzn_messages_holder(r, 3u, OCTOBER_2026, X, 670u, &held) && held.has_contact,
	      "past the first keep's age, the second was not named");
	CHECK(!fzn_messages_holder(r, 3u, OCTOBER_2026, Y, 670u, &held),
	      "another's month was said to be held by x's rule, or by a keep it is past");
	r[0] = rule_of("policy messages keep");
	CHECK(fzn_messages_holder(r, 3u, OCTOBER_2026, Y, 670u, &held) && held.kind == FZN_RETAIN_POLICY && !held.drop,
	      "no keep reaching it, the keep policy was not named");
}

static size_t each_held;

static int count_each(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN], const uint8_t *name, size_t name_len, uint64_t at_us,
                      uint64_t size)
{
	(void)ctx, (void)subject, (void)name, (void)name_len, (void)at_us, (void)size;
	each_held++;
	return 1;
}

/* A DAMAGED ROW OF THE INDEX, sec 2440: cut short, as a disk leaves one, its last line is
 * passed by and the others are trimmed, told and looked through as ever -- in the same
 * conversation and in those after it. */
static void test_a_damaged_row_ends_no_walk(void)
{
	static fzn_message_t owed[4];
	fzn_retain_rule_t r = rule_of("prune messages age 60d");
	row_t *cut = NULL;
	uint64_t at = 0;
	size_t i, n = 0;
	int further = 0, wanted = 0;

	setup();
	CHECK(write_in(&A, 678u, X, 1u, "july") && write_in(&A, 679u, X, 2u, "august") && write_in(&A, 680u, X, 3u, "september")
	              && write_in(&A, 681u, X, 4u, "october") && write_in(&A, 678u, Y, 5u, "y in july"),
	      "fixture: x's lines from July to October, and one of y's in July");
	/* THE LONGEST ROW that begins with the device that wrote: x's entries. */
	for (i = 0; i < ROWS; i++)
		if (A.store.rows[i].used && A.store.rows[i].slot == FZN_PERSIST_MESSAGE_INDEX
		    && memcmp(A.store.rows[i].bytes, A.pub, FZN_PUBKEY_LEN) == 0 && (!cut || A.store.rows[i].len > cut->len))
			cut = &A.store.rows[i];
	CHECK(cut != NULL, "fixture: the index's row");
	if (!cut)
		return;
	cut->len--;
	/* READ FROM THE STORE, and not as it was last held. */
	CHECK(readable(&A, Y, 5u) == 1, "fixture: another conversation read since");
	each_held = 0;
	CHECK(fzn_messages_each_line(&A.m, OCTOBER_2026, count_each, NULL) && each_held == 4u,
	      "a damaged row ends the telling of what is held");
	CHECK(fzn_messages_owed(&A.m, X, FZN_MESSAGES_OWED_SEND, &at, owed, 4u, &n, &further) == FZN_MESSAGES_OK && n == 3u,
	      "a damaged row ends the looking for what is still to be sent");
	CHECK(fzn_messages_wanted(&A.m, &r, 1u, OCTOBER_2026, X, 677u, &wanted) == FZN_MESSAGES_OK,
	      "a damaged row has no month of its conversation asked for");
	CHECK(trim(&A, &r, 1u) && trimmed.months == 2u && trimmed.conversations == 2u && trimmed.passed == 1u,
	      "one damaged row ends the trim, of its conversation and of the others");
	CHECK(readable(&A, X, 1u) == 0 && readable(&A, X, 2u) == 1 && readable(&A, Y, 5u) == 0,
	      "what a rule lets go of is here still, beside a damaged row");
}

static void test_trimming_by_age(void)
{
	fzn_retain_rule_t r;
	size_t marks;
	uint8_t key[FZN_CONVERSATION_KEY_LEN];

	setup();
	A.m.on_trimmed = count_trimmed;
	told_trimmed = told_x = told_y = 0;
	CHECK(write_in(&A, 678u, X, 1u, "july") && write_in(&A, 679u, X, 2u, "august")
	              && write_in(&A, 680u, X, 3u, "september") && write_in(&A, 681u, X, 4u, "october")
	              && write_in(&A, 678u, Y, 5u, "y in july"),
	      "fixture: x's lines from July to October, and one of y's in July");
	CHECK(trim(&A, NULL, 0u) && trimmed.months == 0u && readable(&A, X, 1u) == 1,
	      "no rule trims nothing");
	CHECK(told_trimmed == 0u, "and tells of none");
	r = rule_of("prune messages age 60d");
	CHECK(trim(&A, &r, 1u) && trimmed.months == 2u && trimmed.conversations == 2u,
	      "older than 60 days by the month: July, of both conversations");
	CHECK(told_trimmed == 2u && told_x == 1u && told_y == 1u,
	      "each conversation a month went from told once, x and y (sec 2012)");
	CHECK(readable(&A, X, 1u) == 0 && readable(&A, X, 2u) == 1 && readable(&A, Y, 5u) == 0,
	      "July's lines are shells, listed, and August's read: it ended within 60 days");
	CHECK(trim(&A, &r, 1u) && trimmed.months == 0u, "trimming again finds nothing more");
	CHECK(told_trimmed == 2u, "and tells of nothing more");
	A.m.on_trimmed = NULL;
	memset(key, 0x77, sizeof(key));
	CHECK(fzn_messages_key_take(&A.m, X, 678u, A.pub, key, NULL) == FZN_MESSAGES_ERR_GONE,
	      "and a trimmed month takes no key back");
	r = rule_of("prune messages age 0d");
	CHECK(trim(&A, &r, 1u) && readable(&A, X, 4u) == 1,
	      "the current month is never trimmed, whatever the rule");
	CHECK(fzn_messages_reindex(&A.m, &marks) == FZN_MESSAGES_OK
	              && fzn_messages_key_take(&A.m, X, 679u, A.pub, key, NULL) == FZN_MESSAGES_ERR_GONE,
	      "a rebuilt index keeps what was trimmed: a tombstone is not derived");
	r = rule_of("prune messages age 0d");
	CHECK(trim(&A, &r, 1u) && trimmed.months == 0u && readable(&A, X, 4u) == 1,
	      "and after it, nothing comes back to be trimmed twice");
}

static void test_trimming_by_count_with_a_keep(void)
{
	fzn_retain_rule_t r[2];
	char line[160];

	setup();
	CHECK(write_in(&A, 678u, X, 1u, "july") && write_in(&A, 679u, X, 2u, "august")
	              && write_in(&A, 680u, X, 3u, "september") && write_in(&A, 681u, X, 4u, "october")
	              && write_in(&A, 678u, Y, 5u, "y in july") && write_in(&A, 679u, Y, 6u, "y in august"),
	      "fixture: x from July to October, y in July and August");
	snprintf(line, sizeof(line), "prune messages contact=%s count 1",
	         "5858585858585858585858585858585858585858585858585858585858585858");
	r[0] = rule_of(line);
	r[1] = rule_of("keep messages age 50d");
	CHECK(trim(&A, r, 2u) && trimmed.months == 1u && readable(&A, X, 1u) == 0
	              && readable(&A, X, 2u) == 1 && readable(&A, X, 3u) == 1,
	      "past x's newest line, kept within 50 days: only July goes");
	CHECK(readable(&A, Y, 5u) == 1, "and a rule for x does not touch y, past whose newest July is");
	CHECK(trim(&A, r, 1u) && trimmed.months == 2u && readable(&A, X, 2u) == 0
	              && readable(&A, X, 3u) == 0 && readable(&A, X, 4u) == 1,
	      "without the keep, August and September go too, October being current");
}

/* THE CURRENT MONTH STAYS even when every line of it is past a rule: a line
 * dated earlier can be written after it, from an import or a clock set
 * back, and push it out of a count. */
static void test_the_current_month_stays(void)
{
	fzn_retain_rule_t r;

	/* TWO OF OCTOBER'S, the first past the count. A conversation is in the
	 * order it was written (sec 725), so the line past the count is the one
	 * written first -- once this was September's line written later, which
	 * written order now places first, past the count, and trims. */
	setup();
	CHECK(write_in(&A, 681u, X, 4u, "october") && write_line(&A, X, FZN_MESSAGE_OUT, 3u,
	                                                         "october, after"),
	      "fixture: two of October's lines written, one after the other");
	clock_ms = OCTOBER_2026;
	r = rule_of("prune messages count 1");
	CHECK(trim(&A, &r, 1u) && trimmed.months == 0u && readable(&A, X, 4u) == 1
	              && readable(&A, X, 3u) == 1,
	      "past the count, October stays: it is the month new lines are sealed under");
}

static void test_trimming_by_size(void)
{
	fzn_retain_rule_t r;

	setup();
	CHECK(write_in(&A, 679u, X, 2u, "cccccc") && write_in(&A, 680u, X, 3u, "bbbbbb")
	              && write_in(&A, 681u, X, 4u, "aaaaaa"),
	      "fixture: six bytes a month, August to October");
	r = rule_of("prune messages size 10");
	CHECK(trim(&A, &r, 1u) && trimmed.months == 1u && readable(&A, X, 3u) == 1
	              && readable(&A, X, 2u) == 0,
	      "the newest ten bytes reach into September, which stays; August goes");
}

/* EACH, ALL TOGETHER, AND A DEFAULT, sec 793: two conversations of six
 * bytes a month from August to October. Ten bytes each keeps September of
 * both; ten bytes of everyone's together keeps neither September; a
 * default gives way to a rule naming a contact. */
static int two_conversations(void)
{
	setup();
	return write_in(&A, 679u, X, 2u, "cccccc") && write_in(&A, 680u, X, 3u, "bbbbbb")
	       && write_in(&A, 681u, X, 4u, "aaaaaa") && write_in(&A, 679u, Y, 5u, "ffffff")
	       && write_in(&A, 680u, Y, 6u, "eeeeee") && write_in(&A, 681u, Y, 7u, "dddddd");
}

static void test_each_all_and_a_default(void)
{
	fzn_retain_rule_t r[2];
	char line[FZN_RETAIN_TEXT_MAX];
	size_t i, marks = 0;
	int wanted = -1;

	CHECK(two_conversations(), "fixture: x and y, six bytes a month, August to October");
	r[0] = rule_of("prune messages contact=* size 10");
	CHECK(trim(&A, r, 1u) && trimmed.months == 2u && readable(&A, X, 3u) == 1
	              && readable(&A, Y, 6u) == 1 && readable(&A, X, 2u) == 0,
	      "each on its own: both keep September, and lose August");
	CHECK(two_conversations(), "fixture: again");
	r[0] = rule_of("prune messages contact=all size 10");
	CHECK(fzn_messages_wanted(&A.m, r, 1u, OCTOBER_2026, X, 680u, &wanted) == FZN_MESSAGES_OK
	              && wanted == 0,
	      "all together: September is not wanted, October's twelve bytes past ten");
	CHECK(trim(&A, r, 1u) && trimmed.months == 4u && readable(&A, X, 4u) == 1
	              && readable(&A, X, 3u) == 0 && readable(&A, Y, 6u) == 0,
	      "and trimmed: both lose September and August, and keep October");
	CHECK(two_conversations(), "fixture: again");
	r[0] = rule_of("prune messages contact=all size 30");
	CHECK(fzn_messages_wanted(&A.m, r, 1u, OCTOBER_2026, X, 679u, &wanted) == FZN_MESSAGES_OK
	              && wanted == 1 && trim(&A, r, 1u) && trimmed.months == 0u,
	      "thirty bytes together reach into August: wanted, and nothing trimmed");
	CHECK(fzn_messages_reindex(&A.m, &marks) == FZN_MESSAGES_OK,
	      "fixture: the store rebuilt from its journal");
	r[0] = rule_of("prune messages contact=all size 30");
	CHECK(trim(&A, r, 1u) && trimmed.months == 0u,
	      "after a reindex the months' sums are not counted twice");
	r[0] = rule_of("prune messages contact=all size 10");
	CHECK(trim(&A, r, 1u) && trimmed.months == 4u,
	      "nor lost: ten bytes together still lose September and August");
	/* AN UPGRADE SUMS THE MONTHS of a store kept before the sums were, once;
	 * a store kept since gains no second count. */
	CHECK(two_conversations(), "fixture: again");
	{
		int rebuilt = -1;

		CHECK(fzn_messages_upgrade(&A.m, &rebuilt) == FZN_MESSAGES_OK
		              && fzn_messages_upgrade(&A.m, &rebuilt) == FZN_MESSAGES_OK,
		      "fixture: the store upgraded, twice");
	}
	r[0] = rule_of("prune messages contact=all size 30");
	CHECK(trim(&A, r, 1u) && trimmed.months == 0u,
	      "after an upgrade the months' sums are not counted twice");
	r[0] = rule_of("prune messages contact=all size 10");
	CHECK(trim(&A, r, 1u) && trimmed.months == 4u, "nor lost");
	CHECK(two_conversations(), "fixture: again");
	r[0] = rule_of("prune messages default size 10");
	snprintf(line, sizeof(line), "prune messages contact=");
	for (i = 0; i < FZN_PUBKEY_LEN; i++)
		snprintf(line + strlen(line), 3u, "%02x", X[i]);
	snprintf(line + strlen(line), sizeof(line) - strlen(line), " size 100");
	r[1] = rule_of(line);
	CHECK(r[1].has_contact && trim(&A, r, 2u) && trimmed.months == 1u
	              && readable(&A, X, 2u) == 1 && readable(&A, Y, 5u) == 0,
	      "a default gives way to x's own rule: x keeps August, y loses it");
	CHECK(two_conversations(), "fixture: again");
	r[1] = rule_of("prune messages size 100");
	CHECK(trim(&A, r, 2u) && trimmed.months == 2u,
	      "beside a rule naming no contact the default holds for both");
}

/* A DEFAULT POLICY, sec 566: under drop only a keep rule holds a month,
 * and keep wins over drop. */
static void test_trimming_under_a_policy(void)
{
	fzn_retain_rule_t r[2];

	setup();
	CHECK(write_in(&A, 678u, X, 1u, "july") && write_in(&A, 679u, X, 2u, "august")
	              && write_in(&A, 680u, X, 3u, "september") && write_in(&A, 681u, X, 4u, "october")
	              && write_in(&A, 678u, Y, 5u, "y in july"),
	      "fixture: x from July to October, y in July");
	r[0] = rule_of("policy messages drop");
	r[1] = rule_of("policy messages keep");
	CHECK(trim(&A, r, 2u) && trimmed.months == 0u,
	      "a keep policy beside a drop one trims nothing: keep wins");
	r[1] = rule_of("keep messages age 50d");
	CHECK(trim(&A, r, 2u) && trimmed.months == 2u && readable(&A, X, 1u) == 0
	              && readable(&A, Y, 5u) == 0 && readable(&A, X, 2u) == 1,
	      "under drop, a keep of 50 days holds August on, and July goes from both");
	CHECK(trim(&A, r, 1u) && trimmed.months == 2u && readable(&A, X, 3u) == 0
	              && readable(&A, X, 4u) == 1,
	      "under drop alone every month goes but the current one");
}

/* WHAT A RECONCILER ASKS BEFORE FETCHING A MONTH, sec 566: whether the
 * trim would hold it, were it here. */
static void test_a_month_wanted(void)
{
	fzn_retain_rule_t r[2];
	int wanted = -1;

	setup();
	CHECK(write_in(&A, 678u, X, 1u, "july") && write_in(&A, 679u, X, 2u, "august")
	              && write_in(&A, 680u, X, 3u, "september") && write_in(&A, 681u, X, 4u, "october"),
	      "fixture: x from July to October");
#define WANTED(rules, n, epoch)                                                                    \
	(fzn_messages_wanted(&A.m, (rules), (n), OCTOBER_2026, X, (epoch), &wanted)                \
	         == FZN_MESSAGES_OK                                                                \
	 ? wanted                                                                                  \
	 : -1)
	CHECK(WANTED(NULL, 0u, 677u) == 1, "with no rule, June is wanted");
	r[0] = rule_of("policy messages drop");
	CHECK(WANTED(r, 1u, 677u) == 0 && WANTED(r, 1u, 681u) == 0,
	      "under drop alone no month is, the current one included (sec 886)");
	r[1] = rule_of("keep messages age 50d");
	CHECK(WANTED(r, 2u, 677u) == 0 && WANTED(r, 2u, 679u) == 1 && WANTED(r, 2u, 681u) == 1,
	      "under drop with a keep of 50 days, October and August are and June is not");
	r[0] = rule_of("prune messages count 4");
	CHECK(WANTED(r, 1u, 677u) == 0 && WANTED(r, 1u, 679u) == 1,
	      "past the newest four lines held, June is not wanted; August, with two newer, is");
	r[0] = rule_of("prune messages age 60d");
	CHECK(trim(&A, r, 1u) && trimmed.months == 1u && WANTED(NULL, 0u, 678u) == 0,
	      "a month trimmed here is not wanted, whatever the rules");
#undef WANTED
}

/* A SIBLING'S LINE OF A CONVERSATION KEPT BY NOBODY HERE, sec 886: read past,
 * its text in no row, this device's own kept. */
static int rows_hold(device_t *d, const char *text);

static int keeps_nothing(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN])
{
	(void)ctx;
	(void)contact;
	return 0;
}

static void test_a_host_that_keeps_none(void)
{
	setup();
	A.m.keeps = keeps_nothing;
	CHECK(write_in(&B, 681u, X, 1u, "b's line") && write_in(&A, 681u, X, 2u, "a's own"),
	      "fixture: a line of B's, and one of A's own");
	sync_a();
	keys_b_to_a();
	CHECK(readable(&A, X, 1u) == -1 && !rows_hold(&A, "b's line"),
	      "a sibling's line was kept by a host that keeps none of the conversation");
	CHECK(rows_hold(&A, "a's own"), "this host's own line was passed by");
	A.m.keeps = NULL;
}

/* EVERY DEVICE'S KEY FOR THE MONTH goes, and a trimmed month's lines are not
 * reported to whoever would ask for or give their keys. */
static void test_a_trim_reaches_every_device_key(void)
{
	fzn_retain_rule_t r;
	uint64_t at[2] = { 0u, 0u };
	size_t reported = 0;

	setup();
	CHECK(write_in(&B, 678u, X, 1u, "b in july"), "fixture: B writes in July");
	clock_ms = OCTOBER_2026;
	sync_a();
	keys_b_to_a();
	CHECK(readable(&A, X, 1u) == 1, "fixture: A reads B's July line");
	r = rule_of("prune messages age 30d");
	CHECK(trim(&A, &r, 1u) && trimmed.months == 1u && readable(&A, X, 1u) == 0,
	      "trimmed on A, B's key for July is gone from A too");
	CHECK(fzn_messages_absorb(&A.m, at, count_seen, &reported, NULL) == FZN_MESSAGES_OK
	              && reported == 0u,
	      "and its line is reported to no one, so its key is never asked for again");
}

/* ---- the store keeps the lines, sec 536 ---------------------------------------- */

/* A row's head alone, `line_record.situ`'s fzn_message_stored with neither text
 * nor parts. */
#define STORED_HEAD_LEN 115u

/* Whether the row of `d`'s own line under `seq` is there. */
static int row_of(device_t *d, uint64_t seq)
{
	static const char DOMAIN[] = "fuzznet.message.line";
	uint8_t in[sizeof(DOMAIN) - 1u + FZN_PUBKEY_LEN + 8u], row[FZN_PUBKEY_LEN];
	size_t i;

	memcpy(in, DOMAIN, sizeof(DOMAIN) - 1u);
	memcpy(in + sizeof(DOMAIN) - 1u, d->pub, FZN_PUBKEY_LEN);
	fzn_put_be64(in + sizeof(DOMAIN) - 1u + FZN_PUBKEY_LEN, seq);
	if (!HASH.hash(HASH.ctx, row, sizeof(row), in, sizeof(in)))
		return 0;
	for (i = 0; i < ROWS; i++)
		if (d->store.rows[i].used && d->store.rows[i].slot == FZN_PERSIST_MESSAGE_LINE
		    && memcmp(d->store.rows[i].subject, row, sizeof(row)) == 0)
			return 1;
	return 0;
}

/* Whether any line row, or a line kept, holds `text` in the clear. */
static int rows_hold(device_t *d, const char *text)
{
	size_t i, j, n = strlen(text);

	for (i = 0; i < ROWS; i++)
		if (d->store.rows[i].used
		    && (d->store.rows[i].slot == FZN_PERSIST_MESSAGE_LINE || d->store.rows[i].slot == FZN_PERSIST_MESSAGE_SLIP))
			for (j = 0; j + n <= d->store.rows[i].len; j++)
				if (memcmp(d->store.rows[i].bytes + j, text, n) == 0)
					return 1;
	return 0;
}

/* Every conversation key gone from `d`'s store. */
static void keys_gone(device_t *d)
{
	size_t i;

	for (i = 0; i < ROWS; i++)
		if (d->store.rows[i].used && d->store.rows[i].slot == FZN_PERSIST_CONVERSATION_KEY)
			memset(&d->store.rows[i], 0, sizeof(d->store.rows[i]));
}

/* Rows of the line slot, and of them those holding a head alone. */
static size_t line_rows(device_t *d, size_t *heads_only)
{
	size_t i, n = 0;

	*heads_only = 0;
	for (i = 0; i < ROWS; i++)
		if (d->store.rows[i].used && d->store.rows[i].slot == FZN_PERSIST_MESSAGE_LINE) {
			n++;
			*heads_only += d->store.rows[i].len == STORED_HEAD_LEN;
		}
	return n;
}

/* THE JOURNAL LET GO: every record gone, as a window cut past them would. */
static void journal_cut(void)
{
	memset(recs, 0, sizeof(recs));
	n_recs = 0;
}

static void test_the_store_outlives_the_journal(void)
{
	char long_text[FZN_MESSAGE_TEXT_MAX + 1u];
	size_t heads = 9;

	setup();
	memset(long_text, 'w', FZN_MESSAGE_TEXT_MAX);
	long_text[FZN_MESSAGE_TEXT_MAX] = '\0';
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 1u, "a short one")
	              && write_line(&B, X, FZN_MESSAGE_IN, 2u, long_text),
	      "fixture: A writes a line, B a line of two parts");
	clock_ms = OCTOBER_2026 + 60000u;
	sync_a();
	keys_b_to_a();
	CHECK(line_rows(&A, &heads) == 2u && heads == 0u && rows_hold(&A, "a short one"),
	      "A keeps both lines in rows, opened: the text is there in the clear");
	journal_cut();
	rec_reads = 0;
	CHECK(list(&A, X, 0u, 5u) && count == 2u && is_line(0, 2u, FZN_MESSAGE_IN, long_text)
	              && is_line(1, 1u, FZN_MESSAGE_OUT, "a short one") && rec_reads == 0u,
	      "with every record gone, x's page reads both whole, the long one from two parts");
	CHECK(list(&A, NULL, 0u, 5u) && count == 2u && is_line(0, 2u, FZN_MESSAGE_IN, long_text)
	              && page[0].written_at > page[1].written_at && rec_reads == 0u,
	      "and everyone's page, newest first, with when each was written kept");
	/* A ROW OF NO SHAPE, sec 1381: the short line's direction made one no
	 * line has. Read as the schema says it is no row, so the page holds
	 * the long line alone -- not a line of a direction nothing writes. */
	{
		size_t i, j, n = strlen("a short one"), bent = 0;

		for (i = 0; i < ROWS; i++)
			if (A.store.rows[i].used && A.store.rows[i].slot == FZN_PERSIST_MESSAGE_LINE)
				for (j = 0; j + n <= A.store.rows[i].len; j++)
					if (memcmp(A.store.rows[i].bytes + j, "a short one", n) == 0) {
						A.store.rows[i].bytes[89] = 3u; /* fzn_message_stored.direction */
						bent++;
						break;
					}
		CHECK(bent == 1u && list(&A, X, 0u, 5u) && count == 1u
		              && is_line(0, 2u, FZN_MESSAGE_IN, long_text),
		      "a row whose direction no line has was listed");
	}
}

/* A DEVICE THAT JOINED after another's first records went by their age: its journal begins past
 * them, and what is there is taken in, whatever its caller had read to. */
static void test_a_stream_that_begins_later(void)
{
	uint64_t at[2] = { 0u, 0u };
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t i;

	setup();
	CHECK(write_line(&B, X, FZN_MESSAGE_IN, 1u, "gone by age") && write_line(&B, X, FZN_MESSAGE_IN, 2u, "gone too")
	              && write_line(&B, X, FZN_MESSAGE_IN, 3u, "there"),
	      "fixture: three lines at B");
	(void)fzn_node_journal_init_store(&A.journal, &rops, &A.sign, &HASH);
	A.journal.keep = &A.store_ops;
	(void)fzn_node_journal_follow_stream(&A.journal, A.pub, FZN_MESSAGE_STREAM, NULL);
	(void)fzn_node_journal_follow_stream(&A.journal, B.pub, FZN_MESSAGE_STREAM, NULL);
	CHECK(fzn_node_journal_base_set(&A.journal, B.pub, FZN_MESSAGE_STREAM, 3u) == FZN_NODE_JOURNAL_OK, "fixture: it begins at 3");
	for (i = 0; i < n_recs; i++)
		if (recs[i].seq < 3u)
			recs[i].stream = 0u;
	A.m.device_count = 2u;
	at[1] = 2u;
	CHECK(fzn_messages_absorb(&A.m, at, NULL, NULL, NULL) == FZN_MESSAGES_OK && at[1] == 3u,
	      "a journal that begins past the first record is refused, and nothing of it is ever taken in");
	id_of(id, 3u);
	CHECK(fzn_messages_held(&A.m, X, FZN_MESSAGE_IN, id), "the line that is there was not taken in");
	at[1] = 0u;
	CHECK(fzn_messages_absorb(&A.m, at, NULL, NULL, NULL) == FZN_MESSAGES_OK && at[1] == 3u, "nor read again from nothing");
}

static void test_a_trimmed_month_keeps_heads_only(void)
{
	fzn_retain_rule_t r = rule_of("prune messages age 60d");
	size_t heads = 9, marks = 0;

	setup();
	CHECK(write_in(&A, 678u, X, 1u, "july") && write_in(&A, 679u, X, 2u, "august"),
	      "fixture: a line in July, one in August");
	line_removes = 0;
	CHECK(trim(&A, &r, 1u) && trimmed.months == 1u && line_rows(&A, &heads) == 2u
	              && heads == 1u && !rows_hold(&A, "july") && rows_hold(&A, "august"),
	      "July trimmed: its row keeps its head and its text is gone");
	CHECK(line_removes == 1u,
	      "removed before its head was saved, which erases an operation journal's copy");
	CHECK(fzn_messages_reindex(&A.m, &marks) == FZN_MESSAGES_OK && line_rows(&A, &heads) == 2u
	              && heads == 1u,
	      "and a rebuild from a journal that still holds July does not bring them back");
	journal_cut();
	CHECK(list(&A, X, 0u, 5u) && count == 2u && is_line(0, 2u, FZN_MESSAGE_OUT, "august")
	              && !page[1].readable && page[1].id[0] == 1u && page[1].stime != 0u
	              && page[1].written_at != 0u,
	      "July is listed as a shell with its times, from its head alone");
}

/* A TRIM CUT BETWEEN A ROW'S REMOVAL AND ITS HEAD, sec 746: the removal
 * lands and the head's save does not, as a power cut between them would.
 * Started again and trimmed again, July is listed as a shell, its head made
 * again from its record. It was listed nowhere: an entry whose row is gone
 * is skipped, and the pass passed it over too. */
static void test_a_trim_cut_after_the_removal(void)
{
	static mem_t kept;
	fzn_retain_rule_t r = rule_of("prune messages age 60d");
	int cut;

	setup();
	CHECK(write_in(&A, 678u, X, 1u, "july") && write_in(&A, 679u, X, 2u, "august"),
	      "fixture: a line in July, one in August");
	saves_left = 0;
	cut = !trim(&A, &r, 1u);
	saves_left = -1;
	CHECK(cut && !rows_hold(&A, "july"),
	      "fixture: the trim cut at its first save, July's row removed");
	memcpy(&kept, &A.store, sizeof(kept));
	device_up(&A, 0x11, 1u);
	memcpy(&A.store, &kept, sizeof(kept));
	CHECK(trim(&A, &r, 1u), "started again, the trim would not run");
	CHECK(list(&A, X, 0u, 5u) && count == 2u && is_line(0, 2u, FZN_MESSAGE_OUT, "august")
	              && !page[1].readable && page[1].id[0] == 1u && page[1].stime != 0u
	              && page[1].written_at != 0u && !rows_hold(&A, "july"),
	      "a line whose trim was cut after its row's removal is listed nowhere, or with text");
}

static void test_a_line_two_devices_wrote_is_kept_once(void)
{
	size_t heads = 9;

	setup();
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 7u, "the same line")
	              && write_line(&B, X, FZN_MESSAGE_OUT, 7u, "the same line"),
	      "fixture: A and B each write line 7");
	sync_a();
	CHECK(line_rows(&A, &heads) == 1u && list(&A, X, 0u, 5u) && count == 1u,
	      "A keeps one row for it, and lists it once");
}

/* A ROW UNDER ANOTHER LINE'S PLACE is not that line: copied over line 1's
 * row, line 2's bytes are refused there rather than shown as line 1. */
static void test_a_row_must_be_its_own_line(void)
{
	row_t *first = NULL, *second = NULL;
	size_t i;

	setup();
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 1u, "one") && write_line(&A, X, FZN_MESSAGE_OUT, 2u, "two"),
	      "fixture: two lines");
	for (i = 0; i < ROWS; i++)
		if (A.store.rows[i].used && A.store.rows[i].slot == FZN_PERSIST_MESSAGE_LINE) {
			if (!first)
				first = &A.store.rows[i];
			else
				second = &A.store.rows[i];
		}
	CHECK(first && second, "fixture: both rows found");
	if (!first || !second)
		return;
	memcpy(first->bytes, second->bytes, second->len);
	first->len = second->len;
	CHECK(list(&A, X, 0u, 5u) && count == 1u && page[0].text_len == 3u,
	      "one line lists, once: the copy under the other's place is passed over");
}

/* PAST WHAT KEEPING LOOKS BACK OVER: B's copy of a line arrives 64 lines
 * after A's, so the index holds it twice and the page alone shows it once. */
static void test_a_late_copy_is_listed_once(void)
{
	char text[8];
	uint8_t n;
	int ok = 1;

	setup();
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 7u, "seven"), "fixture: A writes line 7");
	for (n = 100u; n < 164u && ok; n++) {
		snprintf(text, sizeof(text), "%u", n);
		ok = write_line(&A, X, FZN_MESSAGE_OUT, n, text);
	}
	CHECK(ok && write_line(&B, X, FZN_MESSAGE_OUT, 7u, "seven"),
	      "fixture: 64 more of A's, then B's copy of line 7");
	sync_a();
	CHECK(list(&A, X, 60u, 20u) && count == 5u && !more,
	      "65 lines, not 66: the copy past the look-back is shown once");
}

static size_t texts_told;
static char text_told[32];

static void text_noted(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN],
                       uint32_t epoch, const uint8_t *text, size_t len)
{
	(void)ctx;
	(void)contact;
	(void)direction;
	(void)id;
	(void)epoch;
	texts_told++;
	(void)snprintf(text_told, sizeof(text_told), "%.*s", (int)len, (const char *)text);
}

/* A LINE THAT ARRIVES BEFORE ITS KEY waits sealed in its row, opens when
 * the key comes, and once opened needs no key to read. sec 539. What it
 * says is told once it can be read, so that a file it sends is known for
 * its own, sec 2315. */
static void test_a_line_waits_for_its_key(void)
{
	setup();
	texts_told = 0;
	A.m.on_text = text_noted;
	CHECK(write_line(&B, X, FZN_MESSAGE_IN, 3u, "from b"), "fixture: B writes a line");
	sync_a();
	CHECK(list(&A, X, 0u, 5u) && count == 1u && !page[0].readable && !rows_hold(&A, "from b"),
	      "A holds B's line before B's key: a shell, kept sealed");
	CHECK(texts_told == 0u, "words nobody could read were told");
	keys_b_to_a();
	CHECK(list(&A, X, 0u, 5u) && is_line(0, 3u, FZN_MESSAGE_IN, "from b")
	              && rows_hold(&A, "from b"),
	      "the key arrives and opens the row: readable, and kept opened");
	CHECK(texts_told > 0u && !strcmp(text_told, "from b"), "the words of a line opened late were not told");
	A.m.on_text = NULL;
	keys_gone(&A);
	journal_cut();
	CHECK(list(&A, X, 0u, 5u) && is_line(0, 3u, FZN_MESSAGE_IN, "from b"),
	      "and with every key and every record gone it still reads");
}

/* BESIDE A DAMAGED ROW, sec 2440: the key that comes opens the lines whose
 * entries read, where the newest's being cut short left them all sealed. */
static void test_a_key_opens_past_a_damaged_row(void)
{
	size_t i;

	setup();
	CHECK(write_line(&A, Y, FZN_MESSAGE_OUT, 9u, "elsewhere") && write_line(&B, X, FZN_MESSAGE_IN, 3u, "from b")
	              && write_line(&B, X, FZN_MESSAGE_IN, 4u, "and again"),
	      "fixture: two lines of B's, and one in another conversation");
	sync_a();
	for (i = 0; i < ROWS; i++)
		if (A.store.rows[i].used && A.store.rows[i].slot == FZN_PERSIST_MESSAGE_INDEX
		    && memcmp(A.store.rows[i].bytes, B.pub, FZN_PUBKEY_LEN) == 0 && A.store.rows[i].len % 2u == 0u)
			A.store.rows[i].len--;
	CHECK(readable(&A, Y, 9u) == 1, "fixture: another conversation read since");
	keys_b_to_a();
	CHECK(rows_hold(&A, "from b"), "a damaged row kept the lines past it sealed when their key came");
}

static void test_an_older_store_is_rebuilt_once(void)
{
	size_t i, heads = 9;
	int rebuilt = -1;

	setup();
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 1u, "before rows"),
	      "fixture: a line written");
	/* AS A STORE FROM BEFORE SEC 536 HOLDS IT: its index, no rows. */
	for (i = 0; i < ROWS; i++)
		if (A.store.rows[i].used && A.store.rows[i].slot == FZN_PERSIST_MESSAGE_LINE)
			memset(&A.store.rows[i], 0, sizeof(A.store.rows[i]));
	CHECK(list(&A, X, 0u, 5u) && count == 0u, "fixture: without its row the line is not listed");
	CHECK(fzn_messages_upgrade(&A.m, &rebuilt) == FZN_MESSAGES_OK && rebuilt == 1
	              && line_rows(&A, &heads) == 1u && list(&A, X, 0u, 5u)
	              && is_line(0, 1u, FZN_MESSAGE_OUT, "before rows"),
	      "the upgrade rebuilds it from the journal, and the line lists again");
	CHECK(fzn_messages_upgrade(&A.m, &rebuilt) == FZN_MESSAGES_OK && rebuilt == 0,
	      "once: a second upgrade rebuilds nothing");
	setup();
	CHECK(fzn_messages_upgrade(&A.m, &rebuilt) == FZN_MESSAGES_OK && rebuilt == 0,
	      "and a new store, with nothing to rebuild, says it rebuilt nothing");
}

/* A row of A's derived ones, named as messages.c names them. */
static int derived_row(const char *what, const uint8_t key[FZN_PUBKEY_LEN], uint32_t n,
                       uint8_t row[FZN_PUBKEY_LEN])
{
	static const char DOMAIN[] = "fuzznet.message.";
	uint8_t in[sizeof(DOMAIN) - 1u + 8u + FZN_PUBKEY_LEN + 4u];
	size_t at = sizeof(DOMAIN) - 1u, w = strlen(what);

	memset(in, 0, sizeof(in));
	memcpy(in, DOMAIN, at);
	memcpy(in + at, what, w > 8u ? 8u : w);
	fzn_put_be32(in + at + 8u + FZN_PUBKEY_LEN, n);
	memcpy(in + at + 8u, key, FZN_PUBKEY_LEN);
	return HASH.hash(HASH.ctx, row, FZN_PUBKEY_LEN, in, sizeof(in));
}

static int derived_save(const char *what, uint32_t n, const uint8_t *bytes, size_t len)
{
	static const uint8_t nobody[FZN_PUBKEY_LEN];
	uint8_t row[FZN_PUBKEY_LEN];

	return derived_row(what, nobody, n, row)
	       && mem_save(&A.store, FZN_PERSIST_MESSAGE_INDEX, row, bytes, len);
}

/* EVERY LINE'S ORDER IN THE OLD SHAPE, read into the new once, sec 1987: a
 * store at layout 2 named each line of everyone's listing by its
 * conversation and its place there. Made here by writing those rows as
 * they were and taking the new ones out; upgraded, everyone's listing holds
 * the lines in the order they were learned, each once, and the old rows
 * are gone. */
static void test_every_line_order_read_into_lines(void)
{
	static const uint8_t nobody[FZN_PUBKEY_LEN];
	uint8_t chunk[5u * (FZN_PUBKEY_LEN + 8u)], b[8], row[FZN_PUBKEY_LEN];
	const uint8_t *in[5] = { X, Y, X, Y, X };
	const uint64_t place[5] = { 0u, 0u, 1u, 1u, 2u };
	size_t i, len = 0;
	int rebuilt = -1, ok = 1;

	setup();
	CHECK(fzn_messages_upgrade(&A.m, &rebuilt) == FZN_MESSAGES_OK, "fixture: a new store");
	for (i = 0; i < 5u && ok; i++)
		ok = write_line(&A, in[i], FZN_MESSAGE_OUT, (uint8_t)(i + 1u), "line");
	for (i = 0; i < 5u; i++) {
		memcpy(chunk + i * (FZN_PUBKEY_LEN + 8u), in[i], FZN_PUBKEY_LEN);
		fzn_put_be64(chunk + i * (FZN_PUBKEY_LEN + 8u) + FZN_PUBKEY_LEN, place[i]);
	}
	fzn_put_be64(b, 5u);
	ok = ok && derived_save("allchnk", 0u, chunk, sizeof(chunk)) && derived_save("alls", 0u, b, 8u);
	fzn_put_be64(b, 2u);
	ok = ok && derived_save("layout", 0u, b, 8u) && derived_row("allsl", nobody, 0u, row)
	     && mem_remove(&A.store, FZN_PERSIST_MESSAGE_INDEX, row)
	     && derived_row("allslchk", nobody, 0u, row)
	     && mem_remove(&A.store, FZN_PERSIST_MESSAGE_INDEX, row);
	CHECK(ok && list(&A, NULL, 0u, 10u) && count == 0u,
	      "fixture: everyone's listing in the old shape, which this build does not read");
	CHECK(fzn_messages_upgrade(&A.m, &rebuilt) == FZN_MESSAGES_OK && rebuilt == 0
	              && list(&A, NULL, 0u, 10u) && count == 5u && page[0].id[0] == 5u
	              && page[1].id[0] == 4u && page[2].id[0] == 3u && page[3].id[0] == 2u
	              && page[4].id[0] == 1u,
	      "upgraded, everyone's listing does not hold every line once, in the order learned");
	CHECK(derived_row("alls", nobody, 0u, row)
	              && !mem_load(&A.store, FZN_PERSIST_MESSAGE_INDEX, row, b, sizeof(b), &len),
	      "the old shape's rows stay after the upgrade");
}

/* EVERYONE'S ORDER PUT BACK INTO THE OLD SHAPE, sec 2022: A's lines
 * `first` to `last` (ids), written to `in[id % 2]` in turn, named by their
 * conversation and their place there in the old rows, `places` the place in
 * its conversation of the line `first`'s conversation and the other's. At
 * layout `layout`; at layout 2 the new rows go, at 3 the new order is cut
 * back to `keep` lines, as a build from before sec 1987 left a store it
 * wrote into. */
static int old_shape(uint8_t first, uint8_t last, const uint8_t *in[2], uint64_t places[2], uint64_t layout,
                     uint64_t keep)
{
	static const uint8_t nobody[FZN_PUBKEY_LEN];
	uint8_t chunk[FZN_MESSAGES_INDEX_CHUNK * (FZN_PUBKEY_LEN + 8u)], b[8], row[FZN_PUBKEY_LEN];
	size_t at = 0, len = sizeof(chunk);
	uint32_t c = 0;
	unsigned n;
	int ok = 1;

	for (n = first; n <= last && ok; n++) {
		memcpy(chunk + at * (FZN_PUBKEY_LEN + 8u), in[n % 2u], FZN_PUBKEY_LEN);
		fzn_put_be64(chunk + at * (FZN_PUBKEY_LEN + 8u) + FZN_PUBKEY_LEN, places[n % 2u]++);
		if (++at == FZN_MESSAGES_INDEX_CHUNK || n == last) {
			len = at * (FZN_PUBKEY_LEN + 8u);
			ok = derived_save("allchnk", c++, chunk, len);
			at = 0;
		}
	}
	fzn_put_be64(b, (uint64_t)(last - first + 1u));
	ok = ok && derived_save("alls", 0u, b, 8u);
	fzn_put_be64(b, layout);
	ok = ok && derived_save("layout", 0u, b, 8u);
	if (layout == 2u)
		for (c = 0; ok && c * FZN_MESSAGES_INDEX_CHUNK < last; c++)
			ok = derived_row("allslchk", nobody, c, row) && (mem_remove(&A.store, FZN_PERSIST_MESSAGE_INDEX, row), 1);
	fzn_put_be64(b, layout == 2u ? 0u : keep);
	return ok && derived_save("allsl", 0u, b, 8u);
}

/* THE IDS OF A'S LINES LISTED, of `contact`'s or everyone's for NULL, every
 * page: how many, or -1 when a page was refused. */
static int ids_listed(const uint8_t *contact, uint8_t ids[64])
{
	size_t n = 0, i;

	do {
		if (!list(&A, contact, n, FZN_MESSAGES_PAGE_MAX))
			return -1;
		for (i = 0; i < count && n < 64u; i++)
			ids[n++] = page[i].id[0];
	} while (more && count && n < 64u);
	return (int)n;
}

/* Whether everyone's listing holds lines `last` down to 1, each once, in
 * that order. */
static int all_listed(uint8_t last)
{
	uint8_t ids[64];
	int i;

	if (ids_listed(NULL, ids) != last)
		return 0;
	for (i = 0; i < last; i++)
		if (ids[i] != (uint8_t)(last - i))
			return 0;
	return 1;
}

/* A 22000-LINE STORE'S FIRST START held a phone 1 to 3 minutes, and began
 * from nothing if ended (fuzzypickles, 2026-12-24): the old order is read
 * a step at a time now, whole chunks, from the newest down, and a line
 * written meanwhile, and one put in its written place below, keep their
 * order and every line once. */
static void test_every_line_order_read_a_step_at_a_time(void)
{
	static const uint8_t nobody[FZN_PUBKEY_LEN];
	const uint8_t *in[2];
	uint64_t places[2] = { 0u, 0u }, left = 9, total = 9;
	uint8_t b[8], row[FZN_PUBKEY_LEN], ids[64], mark_bytes[24];
	size_t len = 0;
	int rebuilt = -1, ok = 1;
	unsigned n;

	in[0] = Y;
	in[1] = X;
	setup();
	CHECK(fzn_messages_upgrade(&A.m, &rebuilt) == FZN_MESSAGES_OK, "fixture: a new store");
	for (n = 1; n <= 36u && ok; n++)
		ok = write_line(&A, in[n % 2u], FZN_MESSAGE_OUT, (uint8_t)n, "line");
	CHECK(ok && old_shape(1u, 36u, in, places, 2u, 0u) && ids_listed(NULL, ids) == 0,
	      "fixture: 36 lines, everyone's order in the old shape");
	CHECK(fzn_messages_upgrade_step(&A.m, 1u, &left, &total) == FZN_MESSAGES_OK && left == 2u && total == 3u
	              && ids_listed(NULL, ids) == 4 && ids[0] == 36u && ids[3] == 33u,
	      "a step reads one chunk, the newest, and everyone's listing holds its four lines meanwhile");
	clock_ms += 1000u;
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 37u, "meanwhile") && ids_listed(NULL, ids) == 5 && ids[0] == 37u
	              && ids[1] == 36u,
	      "a line written meanwhile is listed above what was read");
	saves_left = 0;
	CHECK(fzn_messages_upgrade_step(&A.m, 1u, &left, &total) == FZN_MESSAGES_ERR_BACKEND,
	      "fixture: a step the store refuses, as a start ended there");
	saves_left = -1;
	CHECK(fzn_messages_upgrade(&A.m, &rebuilt) == FZN_MESSAGES_OK && rebuilt == 0 && all_listed(37u),
	      "the upgrade goes on from the mark: everyone's 37 lines once each, in the order learned");
	CHECK(derived_row("alls", nobody, 0u, row)
	              && !mem_load(&A.store, FZN_PERSIST_MESSAGE_INDEX, row, b, sizeof(b), &len)
	              && derived_row("allsup", nobody, 0u, row)
	              && !mem_load(&A.store, FZN_PERSIST_MESSAGE_INDEX, row, b, sizeof(b), &len)
	              && fzn_messages_upgrade_step(&A.m, 4u, &left, &total) == FZN_MESSAGES_OK && left == 0u
	              && total == 0u,
	      "done, the old rows and the mark are gone, and a step finds nothing to read");

	/* STEPS THAT READ THE LAST CHUNK AND GO ON TO THE OLD ROWS: the mark
	 * says the reading is done before any old row goes, or the next step
	 * reads again what it names and finds it gone. */
	setup();
	places[0] = places[1] = 0u;
	ok = fzn_messages_upgrade(&A.m, &rebuilt) == FZN_MESSAGES_OK;
	for (n = 1; n <= 36u && ok; n++)
		ok = write_line(&A, in[n % 2u], FZN_MESSAGE_OUT, (uint8_t)n, "line");
	ok = ok && old_shape(1u, 36u, in, places, 2u, 0u);
	CHECK(ok && fzn_messages_upgrade_step(&A.m, 3u, &left, &total) == FZN_MESSAGES_OK && left == 1u
	              && derived_row("allsup", nobody, 0u, row)
	              && mem_load(&A.store, FZN_PERSIST_MESSAGE_INDEX, row, mark_bytes, sizeof(mark_bytes), &len)
	              && len == 24u && fzn_get_be64(mark_bytes + 16u) == 0u,
	      "a step that reads the last chunk leaves the mark saying none is left to read, the old rows still to go");
	for (n = 0; ok && left && n < 8u; n++)
		ok = fzn_messages_upgrade_step(&A.m, 1u, &left, &total) == FZN_MESSAGES_OK;
	CHECK(ok && left == 0u && all_listed(36u),
	      "and the old rows gone, every line is listed once, in the order learned");

	/* A LINE PUT IN BELOW, mid-way: the places the rest name move. */
	setup();
	places[0] = places[1] = 0u;
	ok = fzn_messages_upgrade(&A.m, &rebuilt) == FZN_MESSAGES_OK;
	clock_ms += 10000u;
	for (n = 1; n <= 36u && ok; n++)
		ok = write_line(&A, in[n % 2u], FZN_MESSAGE_OUT, (uint8_t)n, "line");
	CHECK(ok && old_shape(1u, 36u, in, places, 2u, 0u)
	              && fzn_messages_upgrade_step(&A.m, 1u, &left, &total) == FZN_MESSAGES_OK && left == 2u,
	      "fixture: 36 lines in the old shape, a chunk of them read");
	clock_ms -= 9000000u;
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 37u, "written before them") && ids_listed(X, ids) == 19
	              && ids[18] == 37u,
	      "a line of X's stamped before all of them is put in below them, moving every place");
	CHECK(fzn_messages_upgrade_step(&A.m, 4u, &left, &total) == FZN_MESSAGES_OK && left == 0u && total == 0u,
	      "and the reading was finished first, in one go");
	{
		int i, seen[38] = { 0 };

		ok = ids_listed(NULL, ids) == 37 && ids[0] == 37u;
		for (i = 0; ok && i < 37; i++)
			ok = ids[i] >= 1u && ids[i] <= 37u && !seen[ids[i]]++;
		CHECK(ok, "everyone's listing holds each of the 37 once, none named in another's place");
	}
}

/* LINES AN OLDER PROGRAM WROTE INTO A STORE AT THIS LAYOUT, sec 2022: a
 * build from before sec 1987 keeps everyone's order in the old rows alone,
 * so a store it had since this build read it -- an update undone, or the
 * node of an older package left running -- listed those lines in their
 * conversations and nowhere in everyone's listing (fuzzypickles,
 * 2026-12-24). Read in at the next upgrade, above what was listed. */
static void test_lines_an_older_program_wrote(void)
{
	const uint8_t *in[2];
	uint64_t places[2] = { 5u, 5u };
	uint8_t ids[64];
	int rebuilt = -1, ok = 1;
	unsigned n;

	in[0] = Y;
	in[1] = X;
	setup();
	CHECK(fzn_messages_upgrade(&A.m, &rebuilt) == FZN_MESSAGES_OK, "fixture: a new store");
	for (n = 1; n <= 14u && ok; n++)
		ok = write_line(&A, in[n % 2u], FZN_MESSAGE_OUT, (uint8_t)n, "line");
	/* 11 TO 14 AS THE OLDER PROGRAM WROTE THEM: in their conversations and
	 * the old order, not the new. */
	CHECK(ok && old_shape(11u, 14u, in, places, 3u, 10u) && ids_listed(NULL, ids) == 10 && ids_listed(X, ids) == 7,
	      "fixture: 14 lines, the last 4 in the old order alone");
	CHECK(fzn_messages_upgrade(&A.m, &rebuilt) == FZN_MESSAGES_OK && all_listed(14u),
	      "upgraded, everyone's listing does not hold the lines the older program wrote");
	CHECK(fzn_messages_upgrade(&A.m, &rebuilt) == FZN_MESSAGES_OK && all_listed(14u),
	      "and a second upgrade reads them in no second time");
	clock_ms += 1000u;
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 15u, "after") && all_listed(15u),
	      "a line written after goes above them");
}

static void test_reindex_rebuilds_from_nothing(void)
{
	size_t marks = 0, i;

	setup();
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 1u, "one")
	              && mark(&A, X, FZN_MESSAGE_OUT, 1u, FZN_MESSAGE_DELIVERED)
	              && mark(&A, X, FZN_MESSAGE_OUT, 1u, FZN_MESSAGE_SETTLED),
	      "fixture: a line, delivered then settled");
	/* A ROW NEWER THAN ANY MARK, so only clearing it can replace it. */
	for (i = 0; i < ROWS; i++)
		if (A.store.rows[i].used && A.store.rows[i].slot == FZN_PERSIST_MESSAGE_STATE) {
			A.store.rows[i].bytes[0] = FZN_MESSAGE_HANDED_OVER;
			memset(A.store.rows[i].bytes + 1, 0xff, 8u);
		}
	CHECK(list(&A, X, 0u, 5u) && page[0].state == FZN_MESSAGE_HANDED_OVER,
	      "fixture: its state row says something the journal never did, and later");
	CHECK(fzn_messages_reindex(&A.m, &marks) == FZN_MESSAGES_OK && marks == 2u
	              && list(&A, X, 0u, 5u) && page[0].state == FZN_MESSAGE_SETTLED,
	      "a reindex puts back the journal's latest mark");
}

/* NOTHING IS TRIMMED BY DEFAULT; a destroyed month's key leaves shells. */
static void test_a_month_forgotten_leaves_shells(void)
{
	uint32_t september;

	setup();
	clock_ms = OCTOBER_2026 - 31ull * 86400000u;
	september = fzn_message_epoch_of(clock_ms + 1000u);
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 1u, "september")
	              && write_line(&A, Y, FZN_MESSAGE_OUT, 2u, "y in september"),
	      "fixture: September's lines");
	clock_ms = OCTOBER_2026;
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 3u, "october") && september == 680u
	              && rows_in(&A.store, FZN_PERSIST_CONVERSATION_KEY) == 3u,
	      "and October's, under a key of its own");
	CHECK(fzn_messages_forget_epoch(&A.m, X, september) == FZN_MESSAGES_OK && list(&A, NULL, 0u, 5u)
	              && count == 3u && is_line(0, 3u, FZN_MESSAGE_OUT, "october")
	              && is_line(1, 2u, FZN_MESSAGE_OUT, "y in september") && !page[2].readable
	              && page[2].text_len == 0u && page[2].id[0] == 1u,
	      "forgetting x's September leaves its line listed as a shell, and nothing else");
}

/* WHETHER `words` ARE IN ANY ROW `d` KEEPS, opened -- the journal's records
 * are sealed, so only a row kept open can hold them. */
static int words_kept(device_t *d, const char *words)
{
	size_t i, n = strlen(words), k;

	for (i = 0; i < ROWS; i++)
		for (k = 0; d->store.rows[i].used && k + n <= d->store.rows[i].len; k++)
			if (memcmp(d->store.rows[i].bytes + k, words, n) == 0)
				return 1;
	return 0;
}

/* Whether `d` lists anything in `contact` whose text holds `words`, or the
 * line `n`. */
static int listed(device_t *d, const uint8_t *contact, const char *words, uint8_t n)
{
	size_t i;

	if (!list(d, contact, 0u, FZN_MESSAGES_PAGE_MAX))
		return 1;
	for (i = 0; i < count; i++)
		if (strstr(page[i].text, words) || page[i].id[0] == n)
			return 1;
	return 0;
}

/* An edit `n` of the line `named`, its new words `words`, written on `d`. */
static int write_edit(device_t *d, const uint8_t *contact, uint8_t direction, uint8_t n, uint8_t named,
                      const char *words)
{
	char text[FZN_MESSAGE_TEXT_MAX + 1u];
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t len;

	id_of(id, named);
	len = fzn_message_edit_write(id, words, strlen(words), text, sizeof(text));
	id_of(id, n);
	return len && fzn_messages_write(&d->m, contact, direction, id, clock_ms, text, len) == FZN_MESSAGES_OK;
}

/* Y A GROUP IN THESE CASES: this user's line there is named by its id
 * with every byte's top bit turned, as a host's hash names it (sec 1285). */
static int shared_in_y(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], const uint8_t device[FZN_PUBKEY_LEN],
                       const uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t out[FZN_MESSAGE_ID_LEN])
{
	size_t i;

	(void)ctx;
	(void)device;
	if (memcmp(contact, Y, FZN_PUBKEY_LEN) != 0)
		return 0;
	for (i = 0; i < FZN_MESSAGE_ID_LEN; i++)
		out[i] = id[i] ^ 0x80u;
	return 1;
}

/* EVERY EDIT OF A LINE TAKEN BACK GOES WITH IT, sec 2080: its writer's,
 * at this device and the user's other, one to one -- this user's and the
 * contact's -- and in a group by the id the members name this user's line
 * by; one kept after, from either way, let go as it comes; a reindex
 * brings none back; this user's edit of the contact's line was never
 * honoured and stays; and a store whose lines were taken back before has
 * their edits let go once, by the upgrade. Nothing counted unread. */
static void test_edits_go_with_their_line(void)
{
	const size_t rewrites = line_rewrites;
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t marks = 0, unread = 9u;
	int more_unread = 0, rebuilt = 0;

	setup();
	A.m.shared_id = shared_in_y;
	B.m.shared_id = shared_in_y;
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 1u, "oops") && write_edit(&A, X, FZN_MESSAGE_OUT, 2u, 1u, "mine-changed")
	              && write_line(&A, X, FZN_MESSAGE_IN, 3u, "theirs")
	              && write_edit(&A, X, FZN_MESSAGE_IN, 4u, 3u, "theirs-changed")
	              && write_edit(&A, X, FZN_MESSAGE_OUT, 5u, 3u, "mine-of-theirs")
	              && write_line(&A, X, FZN_MESSAGE_OUT, 6u, "fine"),
	      "fixture: a line of each, each edited by its writer, and the contact's by this user");
	sync_b();
	{
		uint8_t key[FZN_CONVERSATION_KEY_LEN];
		const uint32_t epoch = fzn_message_epoch_of(clock_ms);

		CHECK(fzn_messages_key_get(&A.m, X, epoch, A.pub, 0u, key)
		              && fzn_messages_key_take(&B.m, X, epoch, A.pub, key, NULL) == FZN_MESSAGES_OK
		              && words_kept(&B, "mine-changed") && words_kept(&B, "theirs-changed"),
		      "fixture: A's key carried to B, which holds the edits");
	}
	id_of(id, 1u);
	CHECK(fzn_messages_unsend(&A.m, X, FZN_MESSAGE_OUT, id) == FZN_MESSAGES_OK && !words_kept(&A, "mine-changed")
	              && !listed(&A, X, "mine-changed", 2u),
	      "an edit of this user's line taken back kept its words, or was listed");
	id_of(id, 3u);
	CHECK(fzn_messages_unsend(&A.m, X, FZN_MESSAGE_IN, id) == FZN_MESSAGES_OK && !words_kept(&A, "theirs-changed")
	              && !listed(&A, X, "theirs-changed", 4u),
	      "an edit of the contact's line taken back kept its words, or was listed");
	CHECK(words_kept(&A, "mine-of-theirs") && list(&A, X, 0u, 8u) && count == 4u
	              && is_line(0, 6u, FZN_MESSAGE_OUT, "fine"),
	      "this user's edit of the contact's line, never honoured, went too, or a line was lost");
	sync_b();
	CHECK(!words_kept(&B, "mine-changed") && !words_kept(&B, "theirs-changed") && !listed(&B, X, "changed", 2u)
	              && !listed(&B, X, "changed", 4u),
	      "the user's other device kept the edits of the lines taken back");
	/* KEPT AFTER: a late edit of each, delivered or written here. */
	CHECK(write_edit(&A, X, FZN_MESSAGE_IN, 7u, 3u, "late-theirs") && write_edit(&A, X, FZN_MESSAGE_OUT, 8u, 1u, "late-mine")
	              && !words_kept(&A, "late-theirs") && !words_kept(&A, "late-mine")
	              && !listed(&A, X, "late-", 7u) && !listed(&A, X, "late-", 8u),
	      "an edit that came after its line was taken back kept its words");
	sync_b();
	CHECK(!words_kept(&B, "late-theirs") && !words_kept(&B, "late-mine"),
	      "an edit absorbed after its line was taken back kept its words");
	CHECK(fzn_messages_unread(&A.m, X, &unread, &more_unread) == FZN_MESSAGES_OK && unread == 1u
	              && fzn_messages_reindex(&A.m, &marks) == FZN_MESSAGES_OK && !words_kept(&A, "mine-changed")
	              && !words_kept(&A, "theirs-changed") && !words_kept(&A, "late-theirs")
	              && !listed(&A, X, "changed", 2u) && list(&A, X, 0u, 8u) && count == 4u,
	      "an edit let go was counted unread -- the contact's line taken back is the one -- or a reindex "
	      "brought it back");
	/* IN A GROUP, this user's edit names the line by its shared id. */
	CHECK(write_line(&A, Y, FZN_MESSAGE_OUT, 20u, "group-oops"), "fixture: a line in a group");
	{
		char text[FZN_MESSAGE_TEXT_MAX + 1u];
		uint8_t shared[FZN_MESSAGE_ID_LEN];
		size_t len;

		id_of(id, 20u);
		(void)shared_in_y(NULL, Y, A.pub, id, shared);
		len = fzn_message_edit_write(shared, "group-changed", 13u, text, sizeof(text));
		id_of(id, 21u);
		CHECK(len && fzn_messages_write(&A.m, Y, FZN_MESSAGE_OUT, id, clock_ms, text, len) == FZN_MESSAGES_OK
		              && words_kept(&A, "group-changed"),
		      "fixture: its edit, by the shared id");
		sync_b();
		id_of(id, 20u);
		CHECK(fzn_messages_unsend(&A.m, Y, FZN_MESSAGE_OUT, id) == FZN_MESSAGES_OK
		              && !words_kept(&A, "group-changed") && !listed(&A, Y, "group-changed", 21u),
		      "an edit of a group line taken back, by its shared id, kept its words");
		sync_b();
		CHECK(!words_kept(&B, "group-changed"), "the other device kept the edit of a group line taken back");
		len = fzn_message_edit_write(shared, "group-late", 10u, text, sizeof(text));
		id_of(id, 22u);
		CHECK(len && fzn_messages_write(&A.m, Y, FZN_MESSAGE_OUT, id, clock_ms, text, len) == FZN_MESSAGES_OK
		              && !words_kept(&A, "group-late"),
		      "an edit of a group line written after it was taken back kept its words");
	}
	A.m.shared_id = NULL;
	B.m.shared_id = NULL;

	/* TAKEN BACK BEFORE THIS: marked, its unsend kept, its edit whole, in
	 * a store upgraded before the mend -- let go by the next upgrade. */
	setup();
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 11u, "before") && write_edit(&A, X, FZN_MESSAGE_OUT, 12u, 11u, "old-changed")
	              && fzn_messages_upgrade(&A.m, &rebuilt) == FZN_MESSAGES_OK,
	      "fixture: a line and its edit, the store upgraded");
	{
		char text[FZN_MESSAGE_TEXT_MAX + 1u];
		uint8_t row[32], nobody[FZN_PUBKEY_LEN], b[16];
		size_t len = 0;

		memset(nobody, 0, sizeof(nobody));
		CHECK(index_row_of("uedits", nobody, row) && mem_load(&A.store, FZN_PERSIST_MESSAGE_INDEX, row, b, sizeof(b), &len)
		              && len == 8u && mem_remove(&A.store, FZN_PERSIST_MESSAGE_INDEX, row),
		      "fixture: the mend's flag found and taken out, as before it");
		id_of(id, 11u);
		len = fzn_message_unsend_write(id, text, sizeof(text));
		id_of(id, 13u);
		CHECK(mark(&A, X, FZN_MESSAGE_OUT, 11u, FZN_MESSAGE_UNSENT) && len
		              && fzn_messages_write(&A.m, X, FZN_MESSAGE_OUT, id, clock_ms, text, len) == FZN_MESSAGES_OK
		              && words_kept(&A, "old-changed"),
		      "fixture: the line taken back as before, its unsend kept after it and its edit whole");
	}
	CHECK(fzn_messages_upgrade(&A.m, &rebuilt) == FZN_MESSAGES_OK && rebuilt == 0 && !words_kept(&A, "old-changed")
	              && !listed(&A, X, "old-changed", 12u),
	      "the upgrade left the edit of a line taken back before");
	CHECK(line_rewrites == rewrites,
	      "an edit let go was written over: an operation journal keeps what its row said");
}

/* A LINE TAKEN BACK HERE AND MARKED DELIVERED THERE AFTER, sec 2340, by a device that had not
 * heard: taken back on both, and its words let go, whichever word comes to which first. */
static void test_a_line_taken_back_before_it_was_marked(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];

	setup();
	id_of(id, 1u);
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 1u, "oops"), "fixture: a line of A's");
	sync_b();
	{
		uint8_t key[FZN_CONVERSATION_KEY_LEN];
		const uint32_t epoch = fzn_message_epoch_of(clock_ms);

		CHECK(fzn_messages_key_get(&A.m, X, epoch, A.pub, 0u, key)
		              && fzn_messages_key_take(&B.m, X, epoch, A.pub, key, NULL) == FZN_MESSAGES_OK,
		      "fixture: A's key carried to B");
	}
	CHECK(list(&B, X, 0u, 4u) && count == 1u && is_line(0, 1u, FZN_MESSAGE_OUT, "oops"), "fixture: B has the line");
	CHECK(fzn_messages_unsend(&A.m, X, FZN_MESSAGE_OUT, id) == FZN_MESSAGES_OK, "fixture: A takes it back");
	CHECK(mark(&B, X, FZN_MESSAGE_OUT, 1u, FZN_MESSAGE_SETTLED), "fixture: B, not having heard, settles it after");
	sync_b();
	CHECK(list(&B, X, 0u, 4u) && count == 1u && page[0].state == FZN_MESSAGE_UNSENT && !page[0].readable
	              && !rows_hold(&B, "oops"),
	      "a device that marked a line delivered after it was taken back elsewhere kept its words");
	sync_a();
	CHECK(list(&A, X, 0u, 4u) && count == 1u && page[0].state == FZN_MESSAGE_UNSENT && !page[0].readable,
	      "another device's later mark brought back a line taken back");
}

/* TWO DEVICES' MARKS OF ONE LINE: the newest stands on both, whichever is read last. */
static void test_the_newer_mark_stands(void)
{
	setup();
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 1u, "a line"), "fixture: a line of A's");
	sync_b();
	CHECK(mark(&B, X, FZN_MESSAGE_OUT, 1u, FZN_MESSAGE_NOT_DELIVERED) && mark(&A, X, FZN_MESSAGE_OUT, 1u, FZN_MESSAGE_SETTLED),
	      "fixture: B gives it up, and A has it delivered after");
	sync_a();
	sync_b();
	CHECK(list(&A, X, 0u, 4u) && count == 1u && page[0].state == FZN_MESSAGE_SETTLED,
	      "a line delivered is said to have failed by an older mark that came later");
	CHECK(list(&B, X, 0u, 4u) && count == 1u && page[0].state == FZN_MESSAGE_SETTLED, "the newer mark did not reach the other");
}

/* A LINE TAKEN BACK, sec 1284: its text let go, listed as a shell marked
 * unsent and its neighbour untouched; a delivery marked after it moves
 * nothing back; carried to the user's other device, which lets its own
 * copy go; kept a shell on a device whose mark came before the line; and
 * rebuilt so by a reindex. */
/* A LINE AND THE UNSEND THAT NAMES IT, sec 2340, found from either, whichever came first. */
static void test_the_unsend_of_a_line(void)
{
	char text[FZN_MESSAGE_TEXT_MAX + 1u];
	uint8_t id[FZN_MESSAGE_ID_LEN], unsend[FZN_MESSAGE_ID_LEN], by[FZN_MESSAGE_ID_LEN], line[FZN_MESSAGE_ID_LEN];
	size_t n, i;
	uint64_t at;

	setup();
	/* ONE TIME, as the clock goes on by itself. */
	at = clock_ms;
	id_of(id, 3u);
	n = fzn_message_unsend_write(id, text, sizeof(text));
	id_of(unsend, 9u);
	CHECK(n && fzn_messages_write(&A.m, X, FZN_MESSAGE_IN, unsend, at + 1000u, text, n) == FZN_MESSAGES_OK
	              && !fzn_messages_unsend_of(&A.m, X, unsend, by, line),
	      "an unsend was said to take back a line that is not here");
	/* MORE THAN A CHUNK of others between the two. */
	for (i = 0; i < FZN_MESSAGES_INDEX_CHUNK + 4u; i++) {
		uint8_t other[FZN_MESSAGE_ID_LEN] = { 0xee, (uint8_t)i, (uint8_t)(i >> 8) };

		CHECK(fzn_messages_write(&A.m, X, FZN_MESSAGE_IN, other, at + 1u + i % 900u, "x", 1u) == FZN_MESSAGES_OK,
		      "fixture: lines between");
	}
	CHECK(fzn_messages_write(&A.m, X, FZN_MESSAGE_IN, id, at, "oops", 4u) == FZN_MESSAGES_OK, "fixture: the line, late");
	CHECK(fzn_messages_unsend_of(&A.m, X, id, by, line) && !memcmp(by, unsend, sizeof(by)) && !memcmp(line, id, sizeof(line)),
	      "a line that came after its unsend does not find it");
	CHECK(fzn_messages_unsend_of(&A.m, X, unsend, by, line) && !memcmp(by, unsend, sizeof(by)) && !memcmp(line, id, sizeof(line)),
	      "an unsend does not find its line");
	/* NOT ONE SENT MORE THAN AN HOUR BEFORE, nor one nothing names. */
	id_of(id, 4u);
	n = fzn_message_unsend_write(id, text, sizeof(text));
	id_of(unsend, 10u);
	CHECK(n && fzn_messages_write(&A.m, X, FZN_MESSAGE_IN, unsend, at + FZN_MESSAGE_UNSEND_WINDOW_MS + 1u, text, n) == FZN_MESSAGES_OK
	              && fzn_messages_write(&A.m, X, FZN_MESSAGE_IN, id, at, "old", 3u) == FZN_MESSAGES_OK
	              && !fzn_messages_unsend_of(&A.m, X, id, by, line) && !fzn_messages_unsend_of(&A.m, X, unsend, by, line),
	      "a line was taken back later than the hour");
	id_of(id, 5u);
	CHECK(fzn_messages_write(&A.m, X, FZN_MESSAGE_IN, id, at, "stays", 5u) == FZN_MESSAGES_OK
	              && !fzn_messages_unsend_of(&A.m, X, id, by, line),
	      "a line nothing names was said to be taken back");
}

static void test_a_line_taken_back(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t marks = 0;

	setup();
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 1u, "oops") && write_line(&A, X, FZN_MESSAGE_OUT, 2u, "fine"),
	      "fixture: two lines");
	id_of(id, 1u);
	CHECK(fzn_messages_unsend(&A.m, X, FZN_MESSAGE_OUT, id) == FZN_MESSAGES_OK && list(&A, X, 0u, 4u)
	              && count == 2u && is_line(0, 2u, FZN_MESSAGE_OUT, "fine") && page[1].id[0] == 1u
	              && !page[1].readable && page[1].text_len == 0u && page[1].state == FZN_MESSAGE_UNSENT,
	      "a line taken back was not listed as a shell, unsent, beside its neighbour");
	CHECK(mark(&A, X, FZN_MESSAGE_OUT, 1u, FZN_MESSAGE_DELIVERED)
	              && fzn_messages_state(&A.m, X, FZN_MESSAGE_OUT, id) == FZN_MESSAGE_UNSENT,
	      "a delivery marked after the line was taken back brought it back");
	sync_b();
	/* AND A's KEY GIVEN B, which opens what waited for it: the neighbour,
	 * never the line taken back. */
	{
		uint8_t key[FZN_CONVERSATION_KEY_LEN];
		const uint32_t epoch = fzn_message_epoch_of(clock_ms);

		CHECK(fzn_messages_key_get(&A.m, X, epoch, A.pub, 0u, key)
		              && fzn_messages_key_take(&B.m, X, epoch, A.pub, key, NULL) == FZN_MESSAGES_OK,
		      "fixture: A's key carried to B");
	}
	CHECK(list(&B, X, 0u, 4u) && count == 2u && page[1].id[0] == 1u && !page[1].readable
	              && page[1].state == FZN_MESSAGE_UNSENT && is_line(0, 2u, FZN_MESSAGE_OUT, "fine"),
	      "the user's other device kept the text of a line taken back, or its key opened it");
	/* B TAKES BACK A LINE IT HAS NOT YET HEARD OF: the mark waits, and
	 * the line, when it comes, is kept a shell. */
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 3u, "late"), "fixture: a third line, on A alone");
	id_of(id, 3u);
	CHECK(fzn_messages_unsend(&B.m, X, FZN_MESSAGE_OUT, id) == FZN_MESSAGES_OK, "fixture: B takes it back first");
	sync_b();
	CHECK(list(&B, X, 0u, 4u) && count == 3u && page[0].id[0] == 3u && !page[0].readable
	              && page[0].text_len == 0u,
	      "a line whose taking back came before it was kept with its text");
	sync_a();
	CHECK(list(&A, X, 0u, 4u) && count == 3u && page[0].id[0] == 3u && !page[0].readable,
	      "the device that wrote the line kept its text after another device took it back");
	CHECK(fzn_messages_reindex(&A.m, &marks) == FZN_MESSAGES_OK && list(&A, X, 0u, 4u) && count == 3u
	              && !page[0].readable && !page[2].readable && page[2].state == FZN_MESSAGE_UNSENT
	              && is_line(1, 2u, FZN_MESSAGE_OUT, "fine"),
	      "a reindex brought back a line taken back");
	/* THE UNSEND ITSELF, a line that came in, is never listed or unread. */
	{
		char text[FZN_MESSAGE_TEXT_MAX + 1u];
		size_t n, unread = 0;
		int more = 0;

		id_of(id, 3u);
		n = fzn_message_unsend_write(id, text, sizeof(text));
		id_of(id, 9u);
		CHECK(n && fzn_messages_write(&A.m, X, FZN_MESSAGE_IN, id, clock_ms, text, n) == FZN_MESSAGES_OK
		              && list(&A, X, 0u, 4u) && count == 3u && page[0].id[0] == 3u
		              && fzn_messages_unread(&A.m, X, &unread, &more) == FZN_MESSAGES_OK && unread == 0u,
		      "an unsend that came in was listed as a line, or counted unread");
		CHECK(list(&A, NULL, 0u, 4u) && count == 3u, "an unsend was listed among everyone's lines");
		/* NOR A REACTION OR AN EDIT that came in (fuzzypickles, 2026-12-12):
		 * listed, for a client to fold into the line they name, and never
		 * counted as lines of their own. A line as long as they are is. */
		id_of(id, 2u);
		n = fzn_message_reaction_write(id, "ok", 2u, text, sizeof(text));
		id_of(id, 10u);
		CHECK(n && fzn_messages_write(&A.m, X, FZN_MESSAGE_IN, id, clock_ms + 1u, text, n) == FZN_MESSAGES_OK,
		      "fixture: a reaction came in");
		id_of(id, 2u);
		n = fzn_message_edit_write(id, "fine, then", 10u, text, sizeof(text));
		id_of(id, 11u);
		CHECK(n && fzn_messages_write(&A.m, X, FZN_MESSAGE_IN, id, clock_ms + 2u, text, n) == FZN_MESSAGES_OK
		              && list(&A, X, 0u, 8u) && count == 5u
		              && fzn_messages_unread(&A.m, X, &unread, &more) == FZN_MESSAGES_OK && unread == 0u,
		      "a reaction or an edit that came in was counted unread as a line, or not listed");
		/* NOR A VOTE, the shortest of them one taken back, or a poll's end, sec 2272. */
		id_of(id, 2u);
		n = fzn_message_vote_write(id, 0u, text, sizeof(text));
		id_of(id, 13u);
		CHECK(n && fzn_messages_write(&A.m, X, FZN_MESSAGE_IN, id, clock_ms + 2u, text, n) == FZN_MESSAGES_OK, "fixture: a vote");
		id_of(id, 2u);
		n = fzn_message_poll_end_write(id, text, sizeof(text));
		id_of(id, 14u);
		CHECK(n && fzn_messages_write(&A.m, X, FZN_MESSAGE_IN, id, clock_ms + 2u, text, n) == FZN_MESSAGES_OK
		              && list(&A, X, 0u, 8u) && count == 7u
		              && fzn_messages_unread(&A.m, X, &unread, &more) == FZN_MESSAGES_OK && unread == 0u,
		      "a vote or a poll's end that came in was counted unread as a line, or not listed");
		id_of(id, 12u);
		CHECK(fzn_messages_write(&A.m, X, FZN_MESSAGE_IN, id, clock_ms + 3u,
		                         "a line as long as an edit's head, and no edit at all", 52u) == FZN_MESSAGES_OK
		              && fzn_messages_unread(&A.m, X, &unread, &more) == FZN_MESSAGES_OK && unread == 1u,
		      "a long line that came in was not counted unread");
	}
}

/* sec 796: a conversation's lines told again, oldest first, in steps. */
static uint8_t told[8];
static uint32_t told_epoch[8];
static size_t n_told;

static void tell(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                 const uint8_t id[FZN_MESSAGE_ID_LEN], uint32_t epoch, const uint8_t *text,
                 size_t len)
{
	(void)ctx;
	(void)direction;
	(void)text;
	if (n_told < 8u && len && memcmp(contact, X, FZN_PUBKEY_LEN) == 0) {
		told_epoch[n_told] = epoch;
		told[n_told++] = id[0];
	}
}

static void test_lines_told_again(void)
{
	uint64_t at = 0;
	int more_lines = 0;

	setup();
	n_told = 0;
	clock_ms = OCTOBER_2026 - 31ull * 86400000u;
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 1u, "september")
	              && write_line(&A, Y, FZN_MESSAGE_IN, 2u, "y's"),
	      "fixture: September's lines, x's and y's");
	clock_ms = OCTOBER_2026;
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 3u, "october")
	              && write_line(&A, X, FZN_MESSAGE_OUT, 4u, "and more")
	              && fzn_messages_forget_epoch(&A.m, X, 680u) == FZN_MESSAGES_OK,
	      "fixture: October's two, and x's September let go");
	CHECK(fzn_messages_retell(&A.m, X, &at, 1u, tell, NULL, &more_lines) == FZN_MESSAGES_OK
	              && more_lines && at == 1u && n_told == 0u,
	      "a step of one looks at September's shell, tells nothing, and says more");
	CHECK(fzn_messages_retell(&A.m, X, &at, 8u, tell, NULL, &more_lines) == FZN_MESSAGES_OK
	              && !more_lines && at == 3u && n_told == 2u && told[0] == 3u && told[1] == 4u
	              && told_epoch[0] == 681u,
	      "the next tells x's October lines, oldest first, with their month, and ends");
	CHECK(fzn_messages_retell(&A.m, X, &at, 8u, tell, NULL, &more_lines) == FZN_MESSAGES_OK
	              && !more_lines && n_told == 2u,
	      "from the end, nothing more");
}

static void test_the_suite_can_tell_pass_from_fail(void)
{
	int before = failures;

	check_at(0, __LINE__, "deliberate");
	CHECK(failures == before + 1, "a failure counts");
	failures = before;
	checks -= 1;
}

/* FORTY-ONE DEVICES, sec 704: past the core's own working room of 32 a
 * merge is refused; given room of the caller's, every device's line is
 * taken in, oldest first across them. They were 32 for every listing. */
static void test_forty_one_devices(void)
{
	static device_t W;
	static uint8_t keys[41][FZN_PUBKEY_LEN];
	static fzn_messages_work_t work[64];
	static uint64_t work_at[64], at[41];
	size_t i, marks = 0;
	int wrote = 1;

	setup();
	memcpy(keys[0], A.pub, FZN_PUBKEY_LEN);
	for (i = 0; i < 40u && wrote; i++) {
		device_up(&W, (uint8_t)(0x40u + i), 1u);
		W.m.devices = (const uint8_t(*)[FZN_PUBKEY_LEN])W.pub;
		memcpy(keys[i + 1u], W.pub, FZN_PUBKEY_LEN);
		clock_ms += 1000u;
		wrote = write_line(&W, X, FZN_MESSAGE_IN, (uint8_t)(10u + i), "w");
	}
	CHECK(wrote, "fixture: forty devices' lines");
	(void)fzn_node_journal_init_store(&A.journal, &rops, &A.sign, &HASH);
	for (i = 0; i < 41u; i++)
		(void)fzn_node_journal_follow_stream(&A.journal, keys[i], FZN_MESSAGE_STREAM, NULL);
	A.m.devices = (const uint8_t(*)[FZN_PUBKEY_LEN])keys;
	A.m.device_count = 41u;
	CHECK(fzn_messages_absorb(&A.m, at, NULL, NULL, &marks) == FZN_MESSAGES_ERR_MALFORMED,
	      "the control: the core's own room of 32 merged 41 devices");
	A.m.work = work;
	A.m.work_at = work_at;
	A.m.work_cap = 64u;
	memset(at, 0, sizeof(at));
	CHECK(fzn_messages_absorb(&A.m, at, NULL, NULL, &marks) == FZN_MESSAGES_OK
	              && list(&A, X, 0u, 20u) && count == 20u && more
	              && page[0].id[0] == 49u && page[19].id[0] == 30u
	              && list(&A, X, 40u, 5u) && count == 0u,
	      "given room, 41 devices did not merge, newest first");
	CHECK(list(&A, X, 20u, 20u) && count == 20u && page[19].id[0] == 10u,
	      "the first device's line was not taken in");
	A.m.work = NULL;
	A.m.work_at = NULL;
	A.m.work_cap = 0u;
}


/* ---- what is owed, sec 613 --------------------------------------------------- */

/* AS A CALLER ASKS: again while a walk ended with none or room left, since one looks at
 * a few hundred lines at most (sec 2170). */
static int owed(device_t *d, const uint8_t *contact, uint8_t what, uint64_t *at, size_t cap)
{
	size_t all = 0;

	do {
		if (fzn_messages_owed(&d->m, contact, what, at, page + all, cap - all, &count, &more) != FZN_MESSAGES_OK)
			return 0;
		all += count;
	} while (more && all < cap);
	count = all;
	return 1;
}

/* THE LINES `what` ASKS FOR, from the beginning, are those whose ids begin with `ids`. */
static int owed_are(device_t *d, uint8_t what, const char *ids)
{
	uint64_t at = 0;
	size_t i;

	if (!owed(d, X, what, &at, FZN_MESSAGES_PAGE_MAX) || more || count != strlen(ids))
		return 0;
	for (i = 0; i < count; i++)
		if (page[i].id[0] != (uint8_t)(ids[i] - '0'))
			return 0;
	return 1;
}

/* LINES OWED, OLDEST FIRST, by each of the questions asked of them: those done read once
 * and passed from then on, and one owed again, or put in among them, found. */
static void test_what_is_owed(void)
{
	uint64_t at = 0;
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t loads;
	uint8_t n;
	int ok = 1;

	setup();
	for (n = 1; n <= 5; n++) {
		clock_ms = OCTOBER_2026 + n * 1000u;
		ok = ok && write_line(&A, X, FZN_MESSAGE_OUT, n, "owed");
	}
	CHECK(ok, "fixture: five lines being sent");
	CHECK(owed(&A, X, FZN_MESSAGES_OWED_SEND, &at, 2u) && count == 2u && more && is_line(0, 1u, FZN_MESSAGE_OUT, "owed")
	              && is_line(1, 2u, FZN_MESSAGE_OUT, "owed") && at == 2u,
	      "the oldest two, and more after them");
	CHECK(owed(&A, X, FZN_MESSAGES_OWED_SEND, &at, 5u) && count == 3u && !more && page[0].id[0] == 3u && at == 5u,
	      "then the other three, and the end");
	clock_ms += 1000u;
	CHECK(mark(&A, X, FZN_MESSAGE_OUT, 1u, FZN_MESSAGE_SETTLED)
	              && mark(&A, X, FZN_MESSAGE_OUT, 2u, FZN_MESSAGE_NOT_DELIVERED)
	              && mark(&A, X, FZN_MESSAGE_OUT, 3u, FZN_MESSAGE_DELIVERED)
	              && mark(&A, X, FZN_MESSAGE_OUT, 5u, FZN_MESSAGE_HANDED_OVER)
	              && write_line(&A, X, FZN_MESSAGE_IN, 6u, "came"),
	      "fixture: one settled, one given up, one delivered, one handed over; and one that came");
	CHECK(owed_are(&A, FZN_MESSAGES_OWED_SEND, "4") && owed_are(&A, FZN_MESSAGES_OWED_SETTLE, "34")
	              && page[0].state == FZN_MESSAGE_DELIVERED && owed_are(&A, FZN_MESSAGES_OWED_GIVE_UP, "45")
	              && owed_are(&A, FZN_MESSAGES_OWED_FILED, "6"),
	      "each question was not answered with its lines, and those alone");
	/* A LINE OWED AGAIN, by a mark made later. */
	clock_ms += 1000u;
	CHECK(mark(&A, X, FZN_MESSAGE_OUT, 2u, FZN_MESSAGE_DELIVERED) && owed_are(&A, FZN_MESSAGES_OWED_SETTLE, "234"),
	      "a given-up line delivered after all is owed its settlement again");
	clock_ms += 1000u;
	CHECK(mark(&A, X, FZN_MESSAGE_OUT, 2u, FZN_MESSAGE_SETTLED)
	              && mark(&A, X, FZN_MESSAGE_OUT, 3u, FZN_MESSAGE_SETTLED)
	              && mark(&A, X, FZN_MESSAGE_OUT, 4u, FZN_MESSAGE_SETTLED)
	              && mark(&A, X, FZN_MESSAGE_OUT, 5u, FZN_MESSAGE_NOT_DELIVERED)
	              && mark(&A, X, FZN_MESSAGE_IN, 6u, FZN_MESSAGE_SETTLED),
	      "fixture: every line done");
	for (n = 0; n < FZN_MESSAGES_OWED_KINDS; n++) {
		CHECK(owed_are(&A, n, ""), "nothing owed");
		loads = state_loads;
		CHECK(owed_are(&A, n, "") && state_loads == loads, "a conversation with nothing owed had a state read again");
	}
	/* DONE, THEN OWED AGAIN, with nothing else beside it owed. */
	clock_ms += 1000u;
	CHECK(mark(&A, X, FZN_MESSAGE_OUT, 3u, FZN_MESSAGE_DELIVERED) && owed_are(&A, FZN_MESSAGES_OWED_SETTLE, "3")
	              && mark(&A, X, FZN_MESSAGE_OUT, 3u, FZN_MESSAGE_HANDED_OVER)
	              && owed_are(&A, FZN_MESSAGES_OWED_GIVE_UP, "3") && mark(&A, X, FZN_MESSAGE_OUT, 3u, FZN_MESSAGE_SETTLED)
	              && owed_are(&A, FZN_MESSAGES_OWED_GIVE_UP, "") && owed_are(&A, FZN_MESSAGES_OWED_SETTLE, ""),
	      "a line passed as done and then owed again was not found, or stayed");
	/* PUT IN AMONG THEM: a line written before the third, learned
	 * now, goes in its place. */
	id_of(id, 9u);
	CHECK(fzn_messages_write(&A.m, X, FZN_MESSAGE_OUT, id, OCTOBER_2026 + 2500u, "late", 4u)
	                      == FZN_MESSAGES_OK
	              && list(&A, X, 0u, 7u) && count == 7u && page[4].id[0] == 9u,
	      "fixture: a line put in between the second and the third");
	CHECK(owed_are(&A, FZN_MESSAGES_OWED_SEND, "9") && is_line(0, 9u, FZN_MESSAGE_OUT, "late"),
	      "a line put in among lines passed was not found");
	at = 0;
	CHECK(fzn_messages_owed(&A.m, X, 0u, &at, page, FZN_MESSAGES_PAGE_MAX + 1u, &count, &more)
	                      == FZN_MESSAGES_ERR_MALFORMED
	              && fzn_messages_owed(&A.m, X, FZN_MESSAGES_OWED_KINDS, &at, page, 1u, &count, &more)
	                         == FZN_MESSAGES_ERR_MALFORMED,
	      "a walk wider than a page, or for nothing known, is refused");
	/* ANOTHER DEVICE'S: this host settles what it filed itself. */
	setup();
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 1u, "filed at A"), "fixture");
	sync_b();
	CHECK(write_line(&B, X, FZN_MESSAGE_IN, 2u, "filed at B") && owed_are(&B, FZN_MESSAGES_OWED_FILED, "2")
	              && owed_are(&A, FZN_MESSAGES_OWED_FILED, "1"),
	      "a line another device filed was this one's to settle");
}

static void deep_up(void)
{
	setup();
	A.store_ops.load = deep_load;
	A.store_ops.save = deep_save;
	A.store_ops.list = NULL;
	A.store_ops.remove = deep_remove;
	A.store_ops.ctx = &deep;
	deep_clear();
}

/* THE SAME AS LOOKING AT EVERY LINE, sec 2170: lines put in anywhere, marked anyhow, let
 * go, faded, all cleared and walked in between, by one fixed sequence of chances; after each, every question's
 * answer is what every line's own direction, device and state say it is. */
#define ANY_LINES 260u
static void test_owed_against_every_line(void)
{
	static struct {
		uint64_t stime;
		uint8_t direction;
	} at_all[ANY_LINES];
	static const uint8_t to[] = { FZN_MESSAGE_DELIVERED, FZN_MESSAGE_SETTLED, FZN_MESSAGE_SETTLED, FZN_MESSAGE_SETTLED,
		                      FZN_MESSAGE_HANDED_OVER, FZN_MESSAGE_NOT_DELIVERED };
	const fzn_message_term_t second = { OCTOBER_2026, 1u };
	uint32_t chance = 2170u, k, n = 0, step, wrong = 0, seen = 0, went = 0;
	uint64_t next;
	size_t gone;
	uint8_t id[FZN_MESSAGE_ID_LEN], what;
	int ok = 1;

	deep_up();
	for (step = 0; step < 1500u && ok && !wrong; step++) {
		chance = chance * 1103515245u + 12345u;
		k = chance >> 16;
		clock_ms = OCTOBER_2026 + step;
		memset(id, 0, sizeof(id));
		if (n < ANY_LINES && (k % 5u == 0u || n == 0u)) {
			at_all[n].direction = k & 64u ? FZN_MESSAGE_IN : FZN_MESSAGE_OUT;
			/* Mostly after all the others, else anywhere. */
			at_all[n].stime = OCTOBER_2026 + (k % 3u ? 1000u * n : 1000u * (k % (n + 1u)) + 7u);
			fzn_put_be32(id, n + 1u);
			ok = fzn_messages_write(&A.m, X, at_all[n].direction, id, at_all[n].stime, "any", 3u) == FZN_MESSAGES_OK;
			n++;
		} else if (k % 5u == 1u && (k >> 5) % 4u == 0u) {
			/* LET GO, secs 2158 to 2160, the step after or later: one still to send is
			 * still owed, and its words are there. */
			const uint32_t one = (k >> 7) % n;

			fzn_put_be32(id, one + 1u);
			ok = fzn_messages_let_go(&A.m, X, at_all[one].direction, id) == FZN_MESSAGES_OK;
		} else {
			const uint32_t one = k % n;

			fzn_put_be32(id, one + 1u);
			ok = fzn_messages_mark(&A.m, X, at_all[one].direction, id, to[(k >> 9) % sizeof(to)]) == FZN_MESSAGES_OK;
		}
		if (step == 700u)
			ok = ok && fzn_messages_clear(&A.m, X, NULL, 0u) == FZN_MESSAGES_OK;
		if (step % 3u == 0u)
			(void)fzn_messages_let_go_step(&A.m, &next);
		if (step % 20u == 0u && fzn_messages_fade(&A.m, X, &second, 1u, &gone) >= 0)
			went += (uint32_t)gone;
		if (step % 7u)
			continue;
		for (what = 0; what < FZN_MESSAGES_OWED_KINDS && ok; what++) {
			uint32_t want = 0, got = 0;
			uint64_t at = 0;

			for (k = 0; k < n; k++) {
				uint8_t st;

				memset(id, 0, sizeof(id));
				fzn_put_be32(id, k + 1u);
				st = fzn_messages_state(&A.m, X, at_all[k].direction, id);
				want += what == FZN_MESSAGES_OWED_FILED
				                ? at_all[k].direction == FZN_MESSAGE_IN && st == 0u
				                : at_all[k].direction == FZN_MESSAGE_OUT
				                          && (st == 0u || (what == FZN_MESSAGES_OWED_SETTLE && st == FZN_MESSAGE_DELIVERED)
				                              || (what == FZN_MESSAGES_OWED_GIVE_UP && st == FZN_MESSAGE_HANDED_OVER));
			}
			do {
				ok = owed(&A, X, what, &at, 3u);
				got += (uint32_t)count;
			} while (ok && more);
			wrong += got != want;
			seen += got;
		}
	}
	CHECK(ok && n == ANY_LINES && seen > 100u && went, "fixture: lines put in anywhere, marked anyhow, let go and faded");
	CHECK(!wrong, "the lines owed, by what was passed, were not those a look at every line finds");
	deep_clear();
}

/* WHAT A LONG CONVERSATION COSTS, sec 2170, counted in rows read: a walk for what is owed
 * with one of the first lines still waiting; a line looked for by its id; one filed. */
#define LONG_LINES 3000u
static void test_a_long_conversation_costs_its_few(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN], row[FZN_PUBKEY_LEN], in[22 + FZN_PUBKEY_LEN + 1 + FZN_MESSAGE_ID_LEN], key[FZN_PUBKEY_LEN];
	static const uint8_t before[1] = { 1u };
	size_t loads, first, again;
	uint64_t at = 0, stime = 0;
	uint32_t k;
	int ok = 1, written = 0;

	deep_up();
	memset(id, 0, sizeof(id));
	for (k = 0; k < LONG_LINES && ok; k++) {
		fzn_put_be32(id, k + 1u);
		clock_ms = OCTOBER_2026 + 10u * k;
		ok = fzn_messages_write(&A.m, X, FZN_MESSAGE_OUT, id, clock_ms, "long", 4u) == FZN_MESSAGES_OK
		     && (k == 40u || fzn_messages_mark(&A.m, X, FZN_MESSAGE_OUT, id, FZN_MESSAGE_SETTLED) == FZN_MESSAGES_OK);
	}
	CHECK(ok, "fixture: a long conversation, one of its first lines still to send");
	loads = index_loads + state_loads + line_loads;
	CHECK(owed(&A, X, FZN_MESSAGES_OWED_SEND, &at, 4u) && count == 1u && fzn_get_be32(page[0].id) == 41u,
	      "the line still to send was not found");
	first = index_loads + state_loads + line_loads - loads;
	/* A WALK ENDS after a few hundred lines, wherever it is, and says there is more. */
	at = 0;
	loads = index_loads + state_loads + line_loads;
	CHECK(fzn_messages_owed(&A.m, X, FZN_MESSAGES_OWED_GIVE_UP, &at, page, 4u, &count, &more) == FZN_MESSAGES_OK
	              && more && at > 0u && at < 600u && index_loads + state_loads + line_loads - loads < 900u,
	      "one walk for what is owed did not end after a few hundred lines");
	at = 0;
	loads = index_loads + state_loads + line_loads;
	CHECK(owed(&A, X, FZN_MESSAGES_OWED_SEND, &at, 4u) && count == 1u, "nor found again");
	again = index_loads + state_loads + line_loads - loads;
	printf("  %u lines, one of the first still to send: %zu rows read for it, and %zu from then on\n", LONG_LINES, first,
	       again);
	CHECK(first > LONG_LINES && again <= 24u, "a walk for one line owed read the conversation again");
	/* ONE PUT IN NEAR THE BEGINNING, and one marked back: the chunks they are in, no more. */
	fzn_put_be32(id, LONG_LINES + 1u);
	CHECK(fzn_messages_write(&A.m, X, FZN_MESSAGE_OUT, id, OCTOBER_2026 + 905u, "late", 4u) == FZN_MESSAGES_OK, "fixture");
	at = 0;
	loads = index_loads + state_loads + line_loads;
	CHECK(owed(&A, X, FZN_MESSAGES_OWED_SEND, &at, 4u) && count == 2u
	              && index_loads + state_loads + line_loads - loads <= 64u,
	      "a line put in near the beginning had the conversation read again, or was not found");
	/* BY ITS ID: the one row that says so, held or not; and its place by some halvings. */
	fzn_put_be32(id, 500u);
	loads = index_loads + state_loads + line_loads;
	CHECK(fzn_messages_held(&A.m, X, FZN_MESSAGE_OUT, id) && index_loads + state_loads + line_loads - loads == 1u,
	      "whether an old line is held was not told by one row");
	loads = index_loads + state_loads + line_loads;
	CHECK(fzn_messages_line_stime(&A.m, X, FZN_MESSAGE_OUT, id, &stime) && stime == OCTOBER_2026 + 4990u
	              && index_loads + state_loads + line_loads - loads < 40u,
	      "an old line's place was not found by halving");
	fzn_put_be32(id, LONG_LINES + 2u);
	loads = index_loads + state_loads + line_loads;
	CHECK(!fzn_messages_held(&A.m, X, FZN_MESSAGE_OUT, id) && index_loads + state_loads + line_loads - loads <= 2u,
	      "a line not held was looked for among all of them");
	loads = index_loads + state_loads + line_loads;
	CHECK(fzn_messages_import(&A.m, X, FZN_MESSAGE_IN, id, OCTOBER_2026 + 10u * LONG_LINES, "new", 3u, &written)
	                      == FZN_MESSAGES_OK
	              && written && index_loads + state_loads + line_loads - loads < 64u,
	      "a line filed cost the conversation's length");
	/* A MARK FROM BEFORE names no row: the line is walked for once, and named from then on. */
	fzn_put_be32(id, 700u);
	memcpy(in, "fuzznet.message.lineid", 22u);
	memcpy(in + 22, X, FZN_PUBKEY_LEN);
	in[22 + FZN_PUBKEY_LEN] = FZN_MESSAGE_OUT;
	memcpy(in + 22 + FZN_PUBKEY_LEN + 1, id, FZN_MESSAGE_ID_LEN);
	CHECK(HASH.hash(HASH.ctx, key, sizeof(key), in, sizeof(in)) && index_row_of("lineid", key, row)
	              && deep_save(NULL, FZN_PERSIST_MESSAGE_INDEX, row, before, sizeof(before)),
	      "fixture: a mark as it was before");
	loads = index_loads + state_loads + line_loads;
	CHECK(fzn_messages_line_stime(&A.m, X, FZN_MESSAGE_OUT, id, &stime) && stime == OCTOBER_2026 + 6990u
	              && index_loads + state_loads + line_loads - loads > LONG_LINES / 32u,
	      "a line with a mark from before was not found");
	loads = index_loads + state_loads + line_loads;
	CHECK(fzn_messages_line_stime(&A.m, X, FZN_MESSAGE_OUT, id, &stime)
	              && index_loads + state_loads + line_loads - loads < 40u,
	      "a line with a mark from before was walked for twice");
	/* A STORE FROM BEFORE: every line looked at once by the upgrade, a few hundred a step,
	 * and for the four questions, so that no round has them all to look at. */
	{
		static const uint8_t nobody[FZN_PUBKEY_LEN];
		uint64_t left = 1u, total = 0;
		size_t most = 0, steps = 0;

		CHECK(index_row_of("passv", nobody, row) && deep_remove(NULL, FZN_PERSIST_MESSAGE_INDEX, row),
		      "fixture: a store that says nothing of having been looked at");
		while (left && ok && steps++ < 1000u) {
			loads = index_loads + state_loads + line_loads;
			ok = fzn_messages_upgrade_step(&A.m, 8u, &left, &total) == FZN_MESSAGES_OK;
			if (index_loads + state_loads + line_loads - loads > most)
				most = index_loads + state_loads + line_loads - loads;
		}
		CHECK(ok && !left && steps > 20u && most < 900u, "an upgrade did not look at every line a step at a time");
		for (k = 0; k < FZN_MESSAGES_OWED_KINDS; k++) {
			at = 0;
			loads = index_loads + state_loads + line_loads;
			CHECK(owed(&A, X, (uint8_t)k, &at, 8u) && index_loads + state_loads + line_loads - loads < 200u,
			      "after the upgrade a walk read lines it had looked at");
		}
	}
	deep_clear();
}

/* PAST THE DEEPEST PAGE: the line at the bottom of a conversation deeper
 * than FZN_MESSAGES_WALK_MAX is owed, and found, where a page cannot reach
 * it. */
static void test_owed_past_the_deepest_page(void)
{
	uint64_t at = 0;
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t total = 0, k, n = FZN_MESSAGES_WALK_MAX + 8u, loads;
	int ok = 1, first = 0;

	setup();
	A.store_ops.load = deep_load;
	A.store_ops.save = deep_save;
	A.store_ops.list = NULL;
	A.store_ops.remove = deep_remove;
	A.store_ops.ctx = &deep;
	deep_clear();
	for (k = 0; k < n && ok; k++) {
		memset(id, 0, sizeof(id));
		fzn_put_be32(id, (uint32_t)k + 1u);
		clock_ms = OCTOBER_2026 + k;
		ok = fzn_messages_write(&A.m, X, FZN_MESSAGE_OUT, id, clock_ms, "deep", 4u)
		     == FZN_MESSAGES_OK;
	}
	CHECK(ok, "fixture: more lines being sent than the deepest walk");
	/* A PAGE AT ANY DEPTH, sec 790, read as a place: a few index rows,
	 * where walking down to it would read every chunk above. */
	loads = index_loads;
	CHECK(list(&A, X, n - 1u, 2u) && count == 1u && !more && fzn_get_be32(page[0].id) == 1u
	              && index_loads - loads < 8u,
	      "a page reaches the first line, past the deepest walk, reading a few index rows");
	CHECK(list(&A, X, n - 3u, 2u) && count == 2u && more && fzn_get_be32(page[0].id) == 3u
	              && fzn_get_be32(page[1].id) == 2u,
	      "and the page above it, newest first, with more after");
	CHECK(list(&A, X, n, 2u) && count == 0u && !more, "and past the end, nothing");
	do {
		if (!owed(&A, X, FZN_MESSAGES_OWED_SEND, &at, FZN_MESSAGES_PAGE_MAX))
			break;
		if (total == 0u && count)
			first = fzn_get_be32(page[0].id) == 1u;
		total += count;
	} while (more);
	CHECK(total == n && first, "the walk for what is owed reaches every one, the first first");
	/* THE NEWEST MARKED LINE, sec 789: where group sealing starts. */
	at = 7u;
	CHECK(!fzn_messages_last_marked(&A.m, X, A.pub, FZN_MESSAGE_OUT, &at) && at == 7u,
	      "no line marked, none found, and the place left alone");
	memset(id, 0, sizeof(id));
	fzn_put_be32(id, 1u);
	CHECK(fzn_messages_mark(&A.m, X, FZN_MESSAGE_OUT, id, FZN_MESSAGE_DELIVERED)
	                      == FZN_MESSAGES_OK
	              && fzn_messages_last_marked(&A.m, X, A.pub, FZN_MESSAGE_OUT, &at) && at == 0u,
	      "the first line marked is found at the bottom, past the deepest page");
	CHECK(!fzn_messages_last_marked(&A.m, X, A.pub, FZN_MESSAGE_IN, &at)
	              && !fzn_messages_last_marked(&A.m, X, B.pub, FZN_MESSAGE_OUT, &at),
	      "nor for another direction or another writer");
	fzn_put_be32(id, 3u);
	CHECK(fzn_messages_mark(&A.m, X, FZN_MESSAGE_OUT, id, FZN_MESSAGE_DELIVERED)
	                      == FZN_MESSAGES_OK
	              && fzn_messages_last_marked(&A.m, X, A.pub, FZN_MESSAGE_OUT, &at) && at == 2u,
	      "and the newest of two marked is the one found");
	deep_clear();
}

/* ---- the lines still to settle, sec 1989 ------------------------------------- */

static fzn_message_t unsettled[64];
static size_t n_unsettled, unsettled_seen;
/* The first byte of a contact whose lines `each` answers are not owed. */
static uint8_t not_owed_first;

static int unsettled_one(void *ctx, const fzn_message_t *line)
{
	(void)ctx;
	unsettled_seen++;
	if (line->contact[0] == not_owed_first)
		return 0;
	if (n_unsettled < sizeof(unsettled) / sizeof(unsettled[0]))
		unsettled[n_unsettled++] = *line;
	return 1;
}

static int settles_not_y(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN])
{
	(void)ctx;
	return memcmp(contact, Y, FZN_PUBKEY_LEN) != 0;
}

static int read_unsettled(device_t *d)
{
	n_unsettled = unsettled_seen = 0;
	return fzn_messages_unsettled(&d->m, unsettled_one, NULL) == FZN_MESSAGES_OK;
}

/* A LINE SENT FROM A DEVICE TAKEN OUT, sec 2043: marked first and then kept, as a contact's
 * telling has it, it is listed with its text and that mark; it is owed nothing -- neither
 * among the lines to deliver nor among those to settle; no delivery marked after moves it; and
 * the user's other device holds it so too. */
static void test_a_line_from_a_device_taken_out(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	uint64_t at = 0;

	setup();
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 1u, "mine"), "fixture: a line of the user's own");
	id_of(id, 2u);
	CHECK(mark(&A, X, FZN_MESSAGE_OUT, 2u, FZN_MESSAGE_TAKEN_OUT)
	              && fzn_messages_write(&A.m, X, FZN_MESSAGE_OUT, id, clock_ms, "thief", 5u) == FZN_MESSAGES_OK,
	      "fixture: a line told back, marked first");
	CHECK(list(&A, X, 0u, 4u) && count == 2u && is_line(0, 2u, FZN_MESSAGE_OUT, "thief")
	              && page[0].state == FZN_MESSAGE_TAKEN_OUT && is_line(1, 1u, FZN_MESSAGE_OUT, "mine")
	              && page[1].state == 0u,
	      "a line from a device taken out was not listed with its text and its mark");
	CHECK(owed(&A, X, FZN_MESSAGES_OWED_SEND, &at, 4u) && count == 1u && page[0].id[0] == 1u,
	      "a line from a device taken out was owed a delivery, as the user's own");
	CHECK(read_unsettled(&A) && n_unsettled == 1u && unsettled[0].id[0] == 1u,
	      "a line from a device taken out was among the user's lines still to settle");
	CHECK(mark(&A, X, FZN_MESSAGE_OUT, 2u, FZN_MESSAGE_DELIVERED)
	              && fzn_messages_state(&A.m, X, FZN_MESSAGE_OUT, id) == FZN_MESSAGE_TAKEN_OUT,
	      "a delivery marked after made a line from a device taken out the user's own");
	sync_b();
	CHECK(fzn_messages_state(&B.m, X, FZN_MESSAGE_OUT, id) == FZN_MESSAGE_TAKEN_OUT && read_unsettled(&B)
	              && n_unsettled == 1u && unsettled[0].id[0] == 1u,
	      "the user's other device did not hold the line as from a device taken out");
	/* A SHELL OF ANOTHER DEVICE'S, its key never come, opened with the text told; one open
	 * already keeps its own. */
	{
		uint8_t writer[FZN_PUBKEY_LEN];
		int readable = 1;

		CHECK(fzn_messages_line_writer(&B.m, X, FZN_MESSAGE_OUT, id, writer, &readable)
		              && !memcmp(writer, A.pub, FZN_PUBKEY_LEN) && !readable,
		      "a line another device wrote, its key not here, was not said to be that device's and unread");
		CHECK(fzn_messages_line_open(&B.m, X, FZN_MESSAGE_OUT, id, "told", 4u) == FZN_MESSAGES_OK && list(&B, X, 0u, 4u)
		              && is_line(0, 2u, FZN_MESSAGE_OUT, "told")
		              && fzn_messages_line_open(&B.m, X, FZN_MESSAGE_OUT, id, "other", 5u) == FZN_MESSAGES_OK
		              && list(&B, X, 0u, 4u) && is_line(0, 2u, FZN_MESSAGE_OUT, "told")
		              && fzn_messages_line_writer(&B.m, X, FZN_MESSAGE_OUT, id, writer, &readable) && readable,
		      "a shell was not opened with the text told, or an open line took another");
		id_of(id, 9u);
		CHECK(fzn_messages_line_open(&B.m, X, FZN_MESSAGE_OUT, id, "x", 1u) == FZN_MESSAGES_ERR_MALFORMED,
		      "a line not kept was opened");
	}
}

/* A LINE THAT CAME IN, DISOWNED BY ITS WRITER'S PERSON, sec 2062: listed with its text and its
 * mark, which no later mark moves -- an unsend from its writer's device included -- and which the
 * user's other device holds as well. */
static void test_a_line_disowned_by_its_writer(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];

	setup();
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 3u, "thief"), "fixture: a line that came in");
	id_of(id, 3u);
	CHECK(mark(&A, X, FZN_MESSAGE_IN, 3u, FZN_MESSAGE_DISOWNED) && list(&A, X, 0u, 4u) && count == 1u
	              && is_line(0, 3u, FZN_MESSAGE_IN, "thief") && page[0].state == FZN_MESSAGE_DISOWNED,
	      "a line disowned by its writer's person was not listed with its text and its mark");
	CHECK(mark(&A, X, FZN_MESSAGE_IN, 3u, FZN_MESSAGE_DELIVERED)
	              && fzn_messages_unsend(&A.m, X, FZN_MESSAGE_IN, id) == FZN_MESSAGES_OK
	              && fzn_messages_state(&A.m, X, FZN_MESSAGE_IN, id) == FZN_MESSAGE_DISOWNED && list(&A, X, 0u, 4u)
	              && is_line(0, 3u, FZN_MESSAGE_IN, "thief"),
	      "a mark or an unsend after moved a line disowned by its writer's person");
	sync_b();
	CHECK(fzn_messages_state(&B.m, X, FZN_MESSAGE_IN, id) == FZN_MESSAGE_DISOWNED,
	      "the user's other device did not hold the line as disowned");
}

/* Line number `k`'s id: its number, big-endian, then zeros. */
static void deep_id(uint8_t id[FZN_MESSAGE_ID_LEN], uint32_t k)
{
	memset(id, 0, FZN_MESSAGE_ID_LEN);
	fzn_put_be32(id, k);
}

static int deep_mark(device_t *d, const uint8_t *contact, uint32_t k, uint8_t state)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];

	deep_id(id, k);
	return fzn_messages_mark(&d->m, contact, FZN_MESSAGE_OUT, id, state) == FZN_MESSAGES_OK;
}

/* A ROW OF THE SET, as messages.c names it: what, whose, a number. */
static void owed_row(const char *what, uint8_t row[FZN_PUBKEY_LEN])
{
	static const char DOMAIN[] = "fuzznet.message.";
	static const uint8_t nobody[FZN_PUBKEY_LEN];
	uint8_t in[sizeof(DOMAIN) - 1u + 8u + FZN_PUBKEY_LEN + 4u];

	memset(in, 0, sizeof(in));
	memcpy(in, DOMAIN, sizeof(DOMAIN) - 1u);
	memcpy(in + sizeof(DOMAIN) - 1u, what, strlen(what));
	memcpy(in + sizeof(DOMAIN) - 1u + 8u, nobody, FZN_PUBKEY_LEN);
	HASH.hash(HASH.ctx, row, FZN_PUBKEY_LEN, in, sizeof(in));
}

/* WHAT IS STILL TO SETTLE, OF THOUSANDS KEPT: read from the lines still to
 * settle alone (fuzzypickles, 2026-12-24: seconds at 5000 lines, in which
 * no other request was answered). 5200 of this user's lines to x, all but
 * three settled, and lines from x and to y beside them: the three are
 * listed newest first, one past the newest 4096 among them, reading a few
 * rows each, where everyone's listing reads every line and is refused past
 * the newest 4096. A line settling leaves, one owed again comes back, a
 * line the caller says is owed nothing is let go, and a store from before
 * the set is walked for it once. */
static void test_what_is_still_to_settle(void)
{
	enum { LINES = 5200 };
	static const uint32_t owed_k[3] = { LINES, 1000u, 1u };
	uint8_t id[FZN_MESSAGE_ID_LEN], row[FZN_PUBKEY_LEN];
	size_t loads, k, walked, old_loads;
	int ok = 1, deep_refused = 0;

	setup();
	A.store_ops.load = deep_load;
	A.store_ops.save = deep_save;
	A.store_ops.list = NULL;
	A.store_ops.remove = deep_remove;
	A.store_ops.ctx = &deep;
	deep_clear();
	for (k = 1; k <= LINES && ok; k++) {
		deep_id(id, (uint32_t)k);
		clock_ms = OCTOBER_2026 + k * 10u;
		ok = fzn_messages_write(&A.m, X, FZN_MESSAGE_OUT, id, clock_ms, "owed", 4u) == FZN_MESSAGES_OK
		     && (k % 500u
		         || fzn_messages_write(&A.m, X, FZN_MESSAGE_IN, id, clock_ms + 1u, "back", 4u) == FZN_MESSAGES_OK);
	}
	deep_id(id, 7u);
	ok = ok && fzn_messages_write(&A.m, Y, FZN_MESSAGE_OUT, id, OCTOBER_2026 + 5u, "to y", 4u) == FZN_MESSAGES_OK;
	CHECK(ok, "fixture: 5200 lines to x, ten from x, one to y");
	for (k = 1; k <= LINES && ok; k++)
		if (k != owed_k[0] && k != owed_k[1] && k != owed_k[2])
			ok = deep_mark(&A, X, (uint32_t)k, FZN_MESSAGE_SETTLED);
	ok = ok && deep_mark(&A, X, owed_k[1], FZN_MESSAGE_DELIVERED) && deep_mark(&A, X, owed_k[2], FZN_MESSAGE_NOT_DELIVERED)
	     && deep_mark(&A, Y, 7u, FZN_MESSAGE_SETTLED);
	CHECK(ok, "fixture: all but three settled, one of those delivered and one given up, and y's settled");
	loads = index_loads + state_loads + line_loads;
	CHECK(read_unsettled(&A) && n_unsettled == 3u && fzn_get_be32(unsettled[0].id) == owed_k[0]
	              && fzn_get_be32(unsettled[1].id) == owed_k[1] && fzn_get_be32(unsettled[2].id) == owed_k[2]
	              && unsettled[0].state == 0u && unsettled[1].state == FZN_MESSAGE_DELIVERED
	              && unsettled[2].state == FZN_MESSAGE_NOT_DELIVERED && unsettled[0].direction == FZN_MESSAGE_OUT
	              && unsettled[0].readable && unsettled[0].text_len == 4u && unsettled[2].stime == OCTOBER_2026 + 10u,
	      "the three still to settle were not listed newest first, with their states and text");
	loads = index_loads + state_loads + line_loads - loads;
	CHECK(loads <= 3u * 8u + 4u, "the lines still to settle read more than a few rows each");
	/* EVERYONE'S LISTING, as the node answered before: every line read,
	 * page by page -- from where each ended since sec 2006, where every
	 * page was walked from the newest and refused past the newest 4096. */
	old_loads = index_loads + state_loads + line_loads;
	{
		fzn_messages_place_t from;

		memset(&from, 0, sizeof(from));
		for (walked = 0;;) {
			fzn_messages_err_t err =
			        fzn_messages_page_after(&A.m, NULL, &from, page, FZN_MESSAGES_PAGE_MAX, &count, &more);

			if (err == FZN_MESSAGES_ERR_DEEP)
				deep_refused = 1;
			if (err != FZN_MESSAGES_OK || !count)
				break;
			walked += count;
		}
	}
	old_loads = index_loads + state_loads + line_loads - old_loads;
	printf("messages_test: what is still to settle, of %u lines: %zu rows read, where everyone's "
	       "listing read %zu over %zu lines and was refused %s\n",
	       (unsigned)LINES, loads, old_loads, walked, deep_refused ? "past them" : "nowhere");
	CHECK(!deep_refused && walked == LINES + LINES / 500u + 1u && old_loads > 100u * loads,
	      "fixture: everyone's listing reads every line, at any depth since sec 2006");
	/* SETTLED, IT LEAVES; OWED AGAIN, IT COMES BACK. */
	clock_ms += 1000u;
	CHECK(deep_mark(&A, X, owed_k[1], FZN_MESSAGE_SETTLED) && read_unsettled(&A) && n_unsettled == 2u
	              && fzn_get_be32(unsettled[1].id) == owed_k[2],
	      "a line settling stayed among those still to settle");
	clock_ms += 1000u;
	CHECK(deep_mark(&A, X, 42u, FZN_MESSAGE_DELIVERED) && read_unsettled(&A) && n_unsettled == 3u
	              && fzn_get_be32(unsettled[1].id) == 42u && unsettled[1].state == FZN_MESSAGE_DELIVERED,
	      "a settled line marked delivered later was not owed again");
	/* NOT OWED WHERE IT IS: told so once, let go. */
	not_owed_first = X[0];
	CHECK(read_unsettled(&A) && n_unsettled == 0u && unsettled_seen == 3u, "fixture: x's lines said not owed");
	not_owed_first = 0;
	CHECK(read_unsettled(&A) && n_unsettled == 0u && unsettled_seen == 0u,
	      "a line said owed nothing was handed again");
	clock_ms += 1000u;
	CHECK(deep_mark(&A, X, 43u, FZN_MESSAGE_HANDED_OVER) && deep_mark(&A, X, 44u, FZN_MESSAGE_DELIVERED)
	              && deep_mark(&A, X, 43u, FZN_MESSAGE_SETTLED),
	      "fixture: one line owed again and settled, another owed again");
	/* A STORE FROM BEFORE THE SET: its rows gone, walked for it once. */
	owed_row("owedv", row);
	deep_remove(NULL, FZN_PERSIST_MESSAGE_INDEX, row);
	owed_row("owedn", row);
	deep_remove(NULL, FZN_PERSIST_MESSAGE_INDEX, row);
	loads = index_loads + state_loads + line_loads;
	CHECK(read_unsettled(&A) && n_unsettled == 4u && fzn_get_be32(unsettled[0].id) == owed_k[0]
	              && fzn_get_be32(unsettled[1].id) == 44u && fzn_get_be32(unsettled[2].id) == 42u
	              && fzn_get_be32(unsettled[3].id) == owed_k[2],
	      "a store from before the set did not list what is still to settle, those let go among them");
	CHECK(index_loads + state_loads + line_loads - loads > (size_t)LINES,
	      "fixture: a store from before the set is walked for it");
	loads = index_loads + state_loads + line_loads;
	CHECK(read_unsettled(&A) && n_unsettled == 4u && index_loads + state_loads + line_loads - loads <= 4u * 8u + 4u,
	      "a store from before the set was walked for it twice");
	/* TAKEN BACK, it is owed no more (fuzzypickles, 2026-12-24): nobody waits for the line. */
	CHECK(deep_mark(&A, X, owed_k[0], FZN_MESSAGE_UNSENT) && read_unsettled(&A) && n_unsettled == 3u,
	      "a line taken back was still listed as owed");
	{
		size_t i, found = 0;

		for (i = 0; i < n_unsettled; i++)
			found += fzn_get_be32(unsettled[i].id) == owed_k[0];
		CHECK(!found, "the line taken back was among those still to settle");
	}
	/* A CONVERSATION WHOSE LINES NEVER SETTLE, a group's (sec 2007): its
	 * lines are not put in, so no reading of the set lets them go. */
	A.m.settles = settles_not_y;
	clock_ms += 1000u;
	for (k = 100; k < 103; k++) {
		deep_id(id, (uint32_t)k);
		ok = fzn_messages_write(&A.m, Y, FZN_MESSAGE_OUT, id, clock_ms + k, "to y", 4u) == FZN_MESSAGES_OK;
		CHECK(ok, "fixture: a line to a conversation that never settles");
	}
	CHECK(read_unsettled(&A) && n_unsettled == 3u && unsettled_seen == 3u,
	      "a conversation whose lines never settle had them put among those still to settle");
	A.m.settles = NULL;
	deep_clear();
}

/* PAGES FROM WHERE THE LAST ENDED, sec 2006, of a year's store
 * (fuzzypickles, 2026-12-24): everyone's listing was refused past its
 * 4096th line, and every page of it, and of a conversation whose index is
 * not clean, was walked again from the newest. 4496 lines, three in four
 * to x and the rest to y: everyone's at an offset past 4096 answers; paged
 * from a place, everyone's and x's -- its index made unclean, as a store
 * from before sec 790 is -- each list every line once, newest first, a
 * page reading as many rows at the bottom as at the top; and a line put in
 * below the place between two pages is met in its place, nothing shown
 * twice or passed. */
static void test_pages_after_a_place(void)
{
	/* 4096 and 400 past it: FZN_MESSAGES_WALK_MAX + 400. */
	const size_t N = (size_t)FZN_MESSAGES_WALK_MAX + 400u;
	uint8_t id[FZN_MESSAGE_ID_LEN], row[FZN_PUBKEY_LEN];
	fzn_messages_place_t place;
	size_t k, total, first_loads = 0, worst_loads = 0, loads, pages, x_lines = 0;
	uint32_t last;
	int ok = 1, ordered, late_seen;

	setup();
	A.store_ops.load = deep_load;
	A.store_ops.save = deep_save;
	A.store_ops.list = NULL;
	A.store_ops.remove = deep_remove;
	A.store_ops.ctx = &deep;
	deep_clear();
	for (k = 1; k <= N && ok; k++) {
		deep_id(id, (uint32_t)k);
		clock_ms = OCTOBER_2026 + k * 10u;
		ok = fzn_messages_write(&A.m, k % 4u ? X : Y, k % 2u ? FZN_MESSAGE_IN : FZN_MESSAGE_OUT, id, clock_ms,
		                        "deep", 4u)
		     == FZN_MESSAGES_OK;
		x_lines += k % 4u != 0u;
	}
	CHECK(ok, "fixture: 4496 lines, to x and y");
	/* EVERYONE'S PAST THE DEEPEST WALK, by an offset, as `list message 4106`. */
	CHECK(list(&A, NULL, FZN_MESSAGES_WALK_MAX + 10u, 5u) && count == 5u && more
	              && fzn_get_be32(page[0].id) == N - FZN_MESSAGES_WALK_MAX - 10u
	              && fzn_get_be32(page[4].id) == N - FZN_MESSAGES_WALK_MAX - 14u,
	      "everyone's listing past its 4096th line was refused, or not the lines that far back");
	/* EVERYONE'S FROM A PLACE: each line once, newest first, every page alike. */
	memset(&place, 0, sizeof(place));
	total = pages = 0;
	last = UINT32_MAX;
	ordered = 1;
	do {
		loads = index_loads + line_loads + state_loads;
		if (fzn_messages_page_after(&A.m, NULL, &place, page, FZN_MESSAGES_PAGE_MAX, &count, &more)
		    != FZN_MESSAGES_OK)
			break;
		loads = index_loads + line_loads + state_loads - loads;
		if (!pages)
			first_loads = loads;
		if (loads > worst_loads)
			worst_loads = loads;
		for (k = 0; k < count; k++) {
			ordered &= fzn_get_be32(page[k].id) == last - 1u || last == UINT32_MAX;
			last = fzn_get_be32(page[k].id);
		}
		total += count;
		pages++;
	} while (more && count);
	printf("messages_test: everyone's %u lines from a place, %zu pages: %zu rows read by the first, %zu by the "
	       "dearest\n",
	       (unsigned)N, pages, first_loads, worst_loads);
	CHECK(total == N && ordered && last == 1u, "everyone's paged from a place did not list every line once, newest first");
	CHECK(worst_loads <= first_loads + 8u, "a page of everyone's from a place read more the deeper it was");
	/* X'S INDEX NOT CLEAN, as a store's from before sec 790: its offset a
	 * line counted, its place a place still. */
	CHECK(index_row_of("clean", X, row) && deep_remove(NULL, FZN_PERSIST_MESSAGE_INDEX, row),
	      "fixture: x's index made unclean");
	loads = index_loads;
	CHECK(list(&A, X, x_lines - 2u, 2u) && count == 2u && !more && fzn_get_be32(page[1].id) == 1u,
	      "fixture: x's oldest two by an offset");
	loads = index_loads - loads;
	memset(&place, 0, sizeof(place));
	total = pages = 0;
	worst_loads = 0;
	last = UINT32_MAX;
	ordered = 1;
	late_seen = 0;
	do {
		size_t before = index_loads + line_loads + state_loads;

		if (fzn_messages_page_after(&A.m, X, &place, page, FZN_MESSAGES_PAGE_MAX, &count, &more)
		    != FZN_MESSAGES_OK)
			break;
		before = index_loads + line_loads + state_loads - before;
		if (pages && before > worst_loads)
			worst_loads = before;
		if (!pages)
			first_loads = before;
		for (k = 0; k < count; k++) {
			const uint32_t n = fzn_get_be32(page[k].id);

			/* THE LATE LINE in its place, between 1001 and 1002 written. */
			if (n == N + 1u) {
				late_seen++;
				ordered &= last == 1002u;
				continue;
			}
			ordered &= n < last && n % 4u != 0u;
			last = n;
		}
		total += count;
		/* A LINE PUT IN BELOW THE PLACE between two pages, stamped
		 * between x's 1001st and 1002nd written. */
		if (pages++ == 3u) {
			deep_id(id, (uint32_t)N + 1u);
			ok = fzn_messages_write(&A.m, X, FZN_MESSAGE_IN, id, OCTOBER_2026 + 1001u * 10u + 5u, "late", 4u)
			     == FZN_MESSAGES_OK;
			CHECK(ok, "fixture: a late line put in below the place");
		}
	} while (more && count);
	printf("messages_test: x's %zu lines from a place, its index not clean, %zu pages: %zu rows read by the "
	       "first, %zu by the dearest; %zu index rows for one page by an offset at the bottom\n",
	       x_lines + 1u, pages, first_loads, worst_loads, loads);
	CHECK(total == x_lines + 1u && ordered && late_seen == 1 && last == 1u,
	      "x's lines from a place, a line put in between pages, were not each listed once in written order");
	CHECK(worst_loads <= first_loads + 8u, "a page of x's from a place read more the deeper it was");
	CHECK(loads > 150u, "fixture: x's offset at the bottom walked every place above it");
	deep_clear();
}

static int own_line_at(const uint8_t *conversation, uint8_t id_byte, uint64_t stime)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];

	memset(id, id_byte, sizeof(id));
	return fzn_messages_write(&A.m, conversation, FZN_MESSAGE_OUT, id, stime, "mine", 4u) == FZN_MESSAGES_OK;
}

/* BY WHEN A LINE WAS READ, sec 2157: when this host was told of the reading that
 * passed it, kept while a reader goes on with others' lines and moved by the next
 * of this user's; carried to the other device by its record; none for a row a
 * program from before kept; and a contact's as a member's. */
static void test_by_when_a_line_was_read(void)
{
	static fzn_messages_reader_t r[FZN_MESSAGES_READERS_MAX];
	uint8_t group[FZN_PUBKEY_LEN], member[FZN_PUBKEY_LEN], row[FZN_PUBKEY_LEN], id[FZN_MESSAGE_ID_LEN], old[32];
	const uint64_t at = OCTOBER_2026;
	uint64_t first, stime = 0;
	size_t marks = 0;

	setup();
	memset(group, 0x47, sizeof(group));
	memset(member, 0x61, sizeof(member));
	memset(id, 0x77, sizeof(id));
	CHECK(fzn_messages_readers(&A.m, group, r) == 0u, "a group nobody has read had a reader");
	CHECK(own_line_at(group, 0x01, at) && fzn_messages_member_seen(&A.m, group, member, at) == FZN_MESSAGES_OK
	              && fzn_messages_readers(&A.m, group, r) == 1u && !memcmp(r[0].reader, member, 8u) && r[0].stime == at
	              && r[0].told > at && r[0].told <= clock_ms,
	      "a member's reading was not said with when it was told");
	first = r[0].told;
	clock_ms += 3600000u;
	CHECK(fzn_messages_member_seen(&A.m, group, member, at + 500u) == FZN_MESSAGES_OK && fzn_messages_readers(&A.m, group, r) == 1u
	              && r[0].stime == at + 500u && r[0].told == first,
	      "a member who read on was said to have read this user's line only then");
	{
		char plus[80];
		size_t n = fzn_message_reaction_write(id, "+1", 2u, plus, sizeof(plus));

		id[0] = 0x78;
		CHECK(n && fzn_messages_write(&A.m, group, FZN_MESSAGE_OUT, id, at + 550u, plus, n) == FZN_MESSAGES_OK
		              && fzn_messages_member_seen(&A.m, group, member, at + 560u) == FZN_MESSAGES_OK
		              && fzn_messages_readers(&A.m, group, r) == 1u && r[0].stime == at + 560u && r[0].told == first,
		      "a reaction of this user's was taken for a line read later");
	}
	{
		uint8_t gone[FZN_MESSAGE_ID_LEN];

		memset(gone, 0x03, sizeof(gone));
		CHECK(own_line_at(group, 0x03, at + 580u) && fzn_messages_let_go(&A.m, group, FZN_MESSAGE_OUT, gone) == FZN_MESSAGES_OK
		              && fzn_messages_member_seen(&A.m, group, member, at + 590u) == FZN_MESSAGES_OK
		              && fzn_messages_readers(&A.m, group, r) == 1u && r[0].stime == at + 590u && r[0].told == first,
		      "a line of this user's let go was taken for one read later");
	}
	CHECK(own_line_at(group, 0x02, at + 600u) && fzn_messages_member_seen(&A.m, group, member, at + 600u) == FZN_MESSAGES_OK
	              && fzn_messages_readers(&A.m, group, r) == 1u && r[0].told > first + 3000000u,
	      "a member's reading of a later line was said with the time of an earlier");
	first = r[0].told;
	sync_b();
	CHECK(fzn_messages_readers(&B.m, group, r) == 1u && r[0].told && r[0].told <= clock_ms,
	      "the other device was not told by when");
	CHECK(fzn_messages_reindex(&A.m, &marks) == FZN_MESSAGES_OK && fzn_messages_readers(&A.m, group, r) == 1u
	              && r[0].stime == at + 600u && r[0].told && r[0].told <= first,
	      "a reindex did not rebuild by when a line was read");
	/* THE ROW OF BEFORE: two members, no times. */
	memset(old, 0x62, 8u);
	fzn_put_be64(old + 8u, 700u);
	memset(old + 16u, 0x63, 8u);
	fzn_put_be64(old + 24u, 900u);
	memset(group, 0x48, sizeof(group));
	CHECK(index_row_of("gseen", group, row) && A.m.store->save(A.m.store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, old, sizeof(old))
	              && fzn_messages_readers(&A.m, group, r) == 2u && r[0].reader[0] == 0x62 && r[0].stime == 700u && !r[0].told
	              && r[1].reader[7] == 0x63 && r[1].stime == 900u && !r[1].told && fzn_messages_read_by(&A.m, group, 800u) == 1u,
	      "the readers a program from before kept were lost, or said with a time");
	member[0] = 0x64;
	CHECK(fzn_messages_member_seen(&A.m, group, member, 1000u) == FZN_MESSAGES_OK && fzn_messages_readers(&A.m, group, r) == 3u
	              && fzn_messages_read_by(&A.m, group, 800u) == 2u,
	      "a reading after the old row left its readers behind");
	/* A CONTACT. */
	CHECK(fzn_messages_seen(&A.m, X, id, at) == FZN_MESSAGES_OK && fzn_messages_seen_at(&A.m, X, &stime) && stime == at
	              && fzn_messages_readers(&A.m, X, r) == 1u && !memcmp(r[0].reader, X, 8u) && r[0].stime == at && r[0].told,
	      "a contact's reading was not said with when it was told");
}

/* ---- lines let go, secs 2158 and 2159 --------------------------------------------- */

/* A DEVICE'S ITEMS, as node/buckets keeps them: whole, by month, some aside. */
#define ITEMS 1024u
typedef struct items {
	struct held_item {
		int used, aside;
		uint8_t contact[FZN_PUBKEY_LEN], id[32];
		uint32_t epoch;
		size_t len;
		uint8_t bytes[FZN_MESSAGES_ITEM_MAX];
	} i[ITEMS];
	/* A sweep that fails, for a store that does. */
	int broken;
} items_t;
static items_t items_a, items_b;

static int it_add(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch, const uint8_t *item, size_t len)
{
	items_t *t = ctx;
	uint8_t id[32];
	size_t k, room = ITEMS;

	(void)HASH.hash(HASH.ctx, id, sizeof(id), item, len);
	for (k = 0; k < ITEMS; k++) {
		if (t->i[k].used && memcmp(t->i[k].id, id, sizeof(id)) == 0)
			return 1;
		if (!t->i[k].used && room == ITEMS)
			room = k;
	}
	if (room == ITEMS || len > FZN_MESSAGES_ITEM_MAX)
		return 0;
	t->i[room].used = 1;
	t->i[room].aside = 0;
	t->i[room].epoch = epoch;
	t->i[room].len = len;
	memcpy(t->i[room].contact, contact, FZN_PUBKEY_LEN);
	memcpy(t->i[room].id, id, sizeof(id));
	memcpy(t->i[room].bytes, item, len);
	return 1;
}

static int it_drop(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch)
{
	items_t *t = ctx;
	size_t k;

	for (k = 0; k < ITEMS; k++)
		if (t->i[k].used && t->i[k].epoch == epoch && memcmp(t->i[k].contact, contact, FZN_PUBKEY_LEN) == 0)
			t->i[k].used = 0;
	return 1;
}

static int it_sweep(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch, int aside, int to,
                    int (*judge)(void *judge_ctx, const uint8_t id[32], const uint8_t *item, size_t len),
                    void *judge_ctx)
{
	items_t *t = ctx;
	size_t k;

	if (t->broken)
		return 0;
	for (k = 0; k < ITEMS; k++)
		if (t->i[k].used && t->i[k].aside == aside && t->i[k].epoch == epoch
		    && memcmp(t->i[k].contact, contact, FZN_PUBKEY_LEN) == 0
		    && !judge(judge_ctx, t->i[k].id, t->i[k].bytes, t->i[k].len)) {
			t->i[k].used = to != FZN_MESSAGES_ITEMS_AWAY;
			t->i[k].aside = to == FZN_MESSAGES_ITEMS_ASIDE;
		}
	return 1;
}

/* TWO SLOTS A CALL from the last, as node/buckets goes through a bucket's ids. */
static size_t part_judged;
static int it_sweep_part(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch, int aside, int to,
                         int (*judge)(void *judge_ctx, const uint8_t id[32], const uint8_t *item, size_t len),
                         void *judge_ctx, uint64_t *at, uint64_t most)
{
	items_t *t = ctx;
	uint64_t looked = 0;

	(void)most;
	if (t->broken)
		return 0;
	for (*at = *at > ITEMS ? ITEMS : *at; *at > 0u && looked < 2u; --*at) {
		struct held_item *h = &t->i[*at - 1u];

		if (!h->used || h->aside != aside || h->epoch != epoch || memcmp(h->contact, contact, FZN_PUBKEY_LEN) != 0)
			continue;
		looked++;
		part_judged++;
		if (!judge(judge_ctx, h->id, h->bytes, h->len)) {
			h->used = to != FZN_MESSAGES_ITEMS_AWAY;
			h->aside = to == FZN_MESSAGES_ITEMS_ASIDE;
		}
	}
	return 1;
}

static int it_months(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t **months, size_t *n)
{
	items_t *t = ctx;
	size_t k, w;

	*n = 0;
	if (!(*months = malloc(ITEMS * sizeof(**months))))
		return 0;
	for (k = 0; k < ITEMS; k++) {
		if (!t->i[k].used || memcmp(t->i[k].contact, contact, FZN_PUBKEY_LEN) != 0)
			continue;
		for (w = 0; w < *n && (*months)[w] != t->i[k].epoch; w++)
			;
		if (w == *n)
			(*months)[(*n)++] = t->i[k].epoch;
	}
	return 1;
}

static fzn_messages_items_t ops_a = { it_add, it_drop, &items_a, it_sweep, it_months, NULL };
static fzn_messages_items_t ops_b = { it_add, it_drop, &items_b, it_sweep, it_months, NULL };

/* How many of `t`'s items are served, and how many aside. */
static size_t served(const items_t *t)
{
	size_t k, n = 0;

	for (k = 0; k < ITEMS; k++)
		n += t->i[k].used && !t->i[k].aside;
	return n;
}

/* THE WORDS KEPT APART of line `n`, sec 2185, among what is handed on. */
static size_t served_words(const items_t *t, uint8_t n)
{
	fzn_message_slip_part_t p;
	fzn_record_t rec;
	size_t k, found = 0;

	for (k = 0; k < ITEMS; k++)
		if (t->i[k].used && !t->i[k].aside
		    && fzn_record_open(t->i[k].bytes + 3u, fzn_get_be16(t->i[k].bytes + 1u), &rec) == FZN_RECORD_OK
		    && fzn_record_kind(rec) == FZN_MESSAGE_SLIP_RECORD_KIND
		    && fzn_message_slip_read(fzn_record_body(rec), fzn_record_body_len(rec), &p))
			found += p.id[0] == n;
	return found;
}

static size_t set_aside(const items_t *t)
{
	size_t k, n = 0;

	for (k = 0; k < ITEMS; k++)
		n += t->i[k].used && t->i[k].aside;
	return n;
}

/* THE EXCHANGE BY BUCKET: every item one serves, filed by the other. */
static void exchange(device_t *from, const items_t *t, device_t *to)
{
	uint8_t contact[FZN_PUBKEY_LEN];
	uint32_t epoch;
	size_t k;

	(void)from;
	for (k = 0; k < ITEMS; k++)
		if (t->i[k].used && !t->i[k].aside)
			(void)fzn_messages_file(&to->m, t->i[k].bytes, t->i[k].len, contact, &epoch, NULL);
}

/* Every step due now. */
static uint64_t steps(device_t *d)
{
	uint64_t next = 0;
	int k;

	for (k = 0; k < 2000 && fzn_messages_let_go_step(&d->m, &next); k++)
		;
	return next;
}

static size_t let_go_told;
static int files_stay;

static int tell_let_go(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                       const uint8_t id[FZN_MESSAGE_ID_LEN], uint32_t epoch, const uint8_t *text, size_t len)
{
	(void)ctx;
	(void)contact;
	(void)direction;
	(void)id;
	(void)epoch;
	if (files_stay)
		return 0;
	let_go_told++;
	(void)text;
	(void)len;
	return 1;
}

/* Two devices with items, each following the other. */
/* RECORD `seq` OF `h`'S OWN SAID TO BE LOST in its place, as its journal does and lists, sec 2178;
 * what was there into `was`, NULL for not kept. */
static int lost_here(struct device *h, uint64_t seq, struct rec *was)
{
	uint8_t id[FZN_RECORD_ID_LEN], before[FZN_RECORD_ID_LEN];
	fzn_record_t rec;
	size_t i;

	for (i = 0; i < n_recs && (recs[i].seq != seq || memcmp(recs[i].issuer, h->pub, FZN_PUBKEY_LEN) != 0); i++)
		;
	if (i == n_recs || fzn_record_open(recs[i].bytes, recs[i].len, &rec) != FZN_RECORD_OK || !fzn_record_id(rec, h->journal.hash, id))
		return 0;
	if (was)
		*was = recs[i];
	memcpy(before, fzn_record_prev(rec), sizeof(before));
	if (fzn_record_sign_nothing(h->pub, FZN_MESSAGE_STREAM, FZN_RECORD_LOST, seq, id, before, fzn_record_issued_ms(rec), NULL, 0u,
	                            &h->sign, recs[i].bytes, sizeof(recs[i].bytes), &recs[i].len)
	            != FZN_RECORD_OK
	    || fzn_record_open(recs[i].bytes, recs[i].len, &rec) != FZN_RECORD_OK)
		return 0;
	fzn_node_journal_lost_noted(&h->journal, rec);
	return 1;
}

/* AND GIVEN BACK. */
static int found_here(struct device *h, const struct rec *was)
{
	size_t i;

	for (i = 0; i < n_recs && (recs[i].seq != was->seq || memcmp(recs[i].issuer, h->pub, FZN_PUBKEY_LEN) != 0); i++)
		;
	if (i == n_recs)
		return 0;
	recs[i] = *was;
	return fzn_journal_lost_drop(&h->journal.lost, h->pub, FZN_MESSAGE_STREAM, was->seq, was->seq + 1u) == 1u;
}

/* A RECORD OF OUR OWN LOST, sec 2178: what stands above it, and every other device's, is taken in
 * all the same. */
static void test_an_own_record_lost(void)
{
	uint64_t at[2] = { 0u, 0u };
	uint8_t n;
	int ok = 1;

	setup();
	for (n = 1u; n <= 5u; n++)
		ok = ok && write_line(&A, X, FZN_MESSAGE_OUT, n, "ours");
	ok = ok && write_line(&B, X, FZN_MESSAGE_OUT, 9u, "theirs");
	sync_a();
	CHECK(ok && fzn_node_journal_received(&A.journal, A.pub, FZN_MESSAGE_STREAM) == 5u, "fixture: lines at both");
	CHECK(lost_here(&A, 2u, NULL) && lost_here(&A, 4u, NULL), "fixture: two of them lost");
	CHECK(fzn_messages_absorb(&A.m, at, NULL, NULL, NULL) == FZN_MESSAGES_OK && at[0] == 5u && at[1] == 1u,
	      "a record of our own that is lost stops every line above it, and every other device's");
	fzn_journal_lost_free(&A.journal.lost);
}

static void setup_two(void)
{
	setup();
	memset(&items_a, 0, sizeof(items_a));
	memset(&items_b, 0, sizeof(items_b));
	A.m.items = &ops_a;
	B.m.items = &ops_b;
	A.m.on_let_go = B.m.on_let_go = tell_let_go;
	let_go_told = 0;
	files_stay = 0;
	A.m.device_count = B.m.device_count = 2u;
	B.m.devices = (const uint8_t(*)[FZN_PUBKEY_LEN])devices;
	/* THE LAST TEST'S CLEARS, kept in memory by the store's address, which is this
	 * test's too: asked of another conversation, they are read again. */
	{
		size_t n = 0;
		int beyond = 0;

		(void)fzn_messages_unread(&B.m, Y, &n, &beyond);
		/* AND WHAT IT KEPT, which one store's is held of at a time. */
		(void)fzn_messages_slip_list(&A.m, FZN_MESSAGE_SLIP_KEPT, &n);
		(void)fzn_messages_slip_list(&B.m, FZN_MESSAGE_SLIP_KEPT, &n);
	}
}

/* A and B given each other's keys and journals. */
static void both(void)
{
	uint8_t key[FZN_CONVERSATION_KEY_LEN];
	uint32_t e;

	sync_a();
	keys_b_to_a();
	sync_b();
	for (e = 676u; e <= 682u; e++)
		if (fzn_messages_key_get(&A.m, X, e, A.pub, 0u, key))
			(void)fzn_messages_key_take(&B.m, X, e, A.pub, key, NULL);
}

static size_t faded_of(device_t *d, const fzn_message_term_t *t, size_t n)
{
	size_t all = 0, gone = 0;
	int r, k;

	for (k = 0; k < 1000 && (r = fzn_messages_fade(&d->m, X, t, n, &gone)) == 1; k++)
		all += gone;
	return r == 0 ? all + gone : 999u;
}

static int let_go_n(device_t *d, uint8_t direction, uint8_t n)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];

	id_of(id, n);
	return fzn_messages_let_go(&d->m, X, direction, id) == FZN_MESSAGES_OK;
}

/* Every line listed, page by page. */
static size_t all_of(device_t *d, const uint8_t *contact)
{
	size_t n = 0;

	do {
		if (!list(d, contact, n, FZN_MESSAGES_PAGE_MAX))
			return 999u;
		n += count;
	} while (more && count);
	return n;
}

static size_t unread_of(device_t *d)
{
	size_t n = 99u;
	int beyond = 0;

	return fzn_messages_unread(&d->m, X, &n, &beyond) == FZN_MESSAGES_OK ? n : 99u;
}

static const uint8_t *lost_key;

static int lost_is(void *ctx, const uint8_t device[FZN_PUBKEY_LEN])
{
	(void)ctx;
	return lost_key && memcmp(device, lost_key, FZN_PUBKEY_LEN) == 0;
}

static int hear_n(device_t *d, uint8_t n)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];

	id_of(id, n);
	return fzn_messages_hear(&d->m, X, id) == FZN_MESSAGES_OK;
}

static int heard_n(device_t *d, uint8_t n)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];

	id_of(id, n);
	return fzn_messages_heard(&d->m, X, id);
}

/* sec 2360: A VOICE MESSAGE HEARD on one of a person's devices is known at the other, by the
 * journal or by the month's items alone, and goes with its line. */
static void test_a_line_heard(void)
{
	uint64_t at[2] = { 0u, 0u };
	fzn_retain_rule_t r;
	size_t marks = 0, before;

	setup_two();
	clock_ms = fzn_message_epoch_start(679u) + 9ull * 86400000u;
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 1u, "one") && write_line(&A, X, FZN_MESSAGE_IN, 2u, "two")
	              && write_line(&A, X, FZN_MESSAGE_IN, 3u, "three") && write_line(&A, X, FZN_MESSAGE_OUT, 4u, "ours"),
	      "fixture: three lines that came and one of ours");
	both();
	CHECK(!heard_n(&A, 1u) && hear_n(&A, 1u) && heard_n(&A, 1u) && !heard_n(&A, 2u) && !heard_n(&B, 1u),
	      "a line heard is not said so, or another is");
	CHECK(!hear_n(&A, 4u) && !hear_n(&A, 77u), "a line of our own, or one never held, was heard");
	before = n_recs;
	CHECK(hear_n(&A, 1u) && n_recs == before, "a line heard was written down again");
	CHECK(served(&items_a) == 5u && list(&A, X, 0u, 8u) && count == 4u, "that a line was heard is a line, or is not handed on");
	/* BY THE JOURNAL, and told so that an open window is. */
	(void)fzn_node_journal_init_store(&B.journal, &rops, &B.sign, &HASH);
	(void)fzn_node_journal_follow_stream(&B.journal, B.pub, FZN_MESSAGE_STREAM, NULL);
	(void)fzn_node_journal_follow_stream(&B.journal, A.pub, FZN_MESSAGE_STREAM, NULL);
	CHECK(fzn_messages_absorb(&B.m, at, NULL, NULL, &marks) == FZN_MESSAGES_OK && marks == 1u, "a line heard elsewhere is not counted");
	CHECK(heard_n(&B, 1u) && !heard_n(&B, 2u) && served(&items_b) == 5u, "a line heard at one device is new at the other");
	/* BY ITEMS ALONE, to a device the journal says nothing. */
	CHECK(hear_n(&A, 2u), "fixture: a second heard");
	journal_cut();
	CHECK(!heard_n(&B, 2u), "fixture: B knows already");
	exchange(&A, &items_a, &B);
	CHECK(heard_n(&B, 2u) && served(&items_b) == 6u, "what was heard is not learnt by the month's items");
	/* LET GO WITH THE LINE: a week at the host that is told, and not taken again. */
	CHECK(let_go_n(&A, FZN_MESSAGE_IN, 2u), "fixture: it let go");
	steps(&A);
	CHECK(!heard_n(&A, 2u) && heard_n(&A, 1u) && served(&items_a) == 5u, "a line let go is still said to be heard, or its item stays");
	exchange(&B, &items_b, &A);
	steps(&A);
	CHECK(!heard_n(&A, 2u) && served(&items_a) == 5u, "what was heard of a line let go came back");
	/* AND WITH ITS MONTH. */
	r = rule_of("policy messages drop");
	CHECK(heard_n(&B, 1u) && write_in(&B, 681u, X, 9u, "october") && trim(&B, &r, 1u), "fixture: the month trimmed");
	CHECK(!heard_n(&B, 1u), "a month let go still says what was heard of it");
	exchange(&A, &items_a, &B);
	CHECK(!heard_n(&B, 1u), "what was heard of a month let go came back");
}

/* AND A CONVERSATION CLEARED takes it, where a line written since keeps its own. */
static void test_heard_and_cleared(void)
{
	size_t undone = 0;

	setup_two();
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 1u, "one") && hear_n(&A, 1u), "fixture: one heard");
	both();
	CHECK(heard_n(&B, 1u) && fzn_messages_clear(&A.m, X, NULL, 0u) == FZN_MESSAGES_OK, "fixture: A clears");
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 2u, "two") && hear_n(&A, 2u), "fixture: one since");
	steps(&A);
	CHECK(!heard_n(&A, 1u) && heard_n(&A, 2u) && list(&A, X, 0u, 8u) && count == 1u && served(&items_a) == 3u,
	      "a clear left what was heard of a line it took, or took what it did not");
	/* BROUGHT BACK at the other, where the one that cleared was lost: heard still, and handed on. */
	both();
	exchange(&A, &items_a, &B);
	steps(&B);
	CHECK(list(&B, X, 0u, 8u) && count == 1u && set_aside(&items_b) == 2u && heard_n(&B, 2u), "fixture: B cleared, in its week");
	CHECK(fzn_messages_let_go_undo(&B.m, A.pub, &undone) == FZN_MESSAGES_OK && undone == 1u && list(&B, X, 0u, 8u) && count == 2u
	              && heard_n(&B, 1u) && heard_n(&B, 2u) && set_aside(&items_b) == 0u && served(&items_b) == 4u,
	      "a line brought back after a clear is not heard any more, or that stays aside");
}

/* sec 2158: ONE LINE LET GO, on both of a person's devices, and by every way it
 * could come back. */
static void test_a_line_let_go(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t undone = 9u;
	uint64_t next;
	int written = 1;

	setup_two();
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 1u, "keep this") && write_line(&A, X, FZN_MESSAGE_IN, 2u, "secret words")
	              && write_edit(&A, X, FZN_MESSAGE_IN, 3u, 2u, "secret, edited")
	              && write_line(&A, X, FZN_MESSAGE_IN, 4u, "and this"),
	      "fixture: three lines and an edit");
	both();
	CHECK(list(&B, X, 0u, 8u) && count == 4u && served(&items_b) == 4u && unread_of(&A) == 3u, "fixture: B has them");
	CHECK(let_go_n(&A, FZN_MESSAGE_IN, 2u) && list(&A, X, 0u, 8u) && count == 2u
	              && is_line(0, 4u, FZN_MESSAGE_IN, "and this") && is_line(1, 1u, FZN_MESSAGE_IN, "keep this")
	              && unread_of(&A) == 2u && list(&A, NULL, 0u, 8u) && count == 2u,
	      "a line let go, or its edit, is listed or counted");
	CHECK(rows_hold(&A, "secret"), "fixture: erased before a step");
	steps(&A);
	CHECK(!rows_hold(&A, "secret") && served(&items_a) == 4u && let_go_told == 2u,
	      "a line let go is still in the store, or its items are, or what it named was not said to go");
	id_of(id, 2u);
	CHECK(fzn_messages_import(&A.m, X, FZN_MESSAGE_IN, id, clock_ms, "secret words", 12u, &written) == FZN_MESSAGES_OK
	              && !written && fzn_messages_let_go_is(&A.m, X, FZN_MESSAGE_IN, id) && fzn_messages_held(&A.m, X, FZN_MESSAGE_IN, id),
	      "a line let go was taken again when its sender gave it again");
	/* B HAS NOT HEARD, and gives A its copies: they are not taken. Then A its
	 * acts by the same way, with no journal at all. */
	exchange(&B, &items_b, &A);
	steps(&A);
	CHECK(list(&A, X, 0u, 8u) && count == 2u && !rows_hold(&A, "secret") && served(&items_a) == 4u,
	      "a line let go came back from a host that had not heard");
	journal_cut();
	exchange(&A, &items_a, &B);
	CHECK(list(&B, X, 0u, 8u) && count == 2u && unread_of(&B) == 2u, "a host told by bucket still lists a line let go");
	next = steps(&B);
	CHECK(rows_hold(&B, "secret") && set_aside(&items_b) == 2u && served(&items_b) == 4u && next > clock_ms + 6u * 86400000u,
	      "a host told of a line let go erased it at once, or serves it");
	/* BROUGHT BACK, where the device that let it go was somebody else's. */
	CHECK(fzn_messages_let_go_undo(&B.m, B.pub, &undone) == FZN_MESSAGES_OK && undone == 0u
	              && fzn_messages_let_go_undo(&B.m, A.pub, &undone) == FZN_MESSAGES_OK && undone == 2u
	              && list(&B, X, 0u, 8u) && count == 4u && is_line(2, 2u, FZN_MESSAGE_IN, "secret words")
	              && served(&items_b) == 4u && set_aside(&items_b) == 0u && unread_of(&B) == 3u,
	      "what a lost device let go was not brought back");
	/* AND NOT TAKEN IN AGAIN from it, while it is marked lost. */
	B.m.lost = lost_is;
	lost_key = A.pub;
	exchange(&A, &items_a, &B);
	CHECK(list(&B, X, 0u, 8u) && count == 4u, "what a lost device let go was let go again by its item");
	B.m.lost = NULL;
	exchange(&A, &items_a, &B);
	steps(&B);
	clock_ms += 8u * 86400000u;
	steps(&B);
	CHECK(!rows_hold(&B, "secret") && served(&items_b) == 4u && set_aside(&items_b) == 0u && list(&B, X, 0u, 8u)
	              && count == 2u && steps(&B) == UINT64_MAX,
	      "a line let go elsewhere was not erased after its week");
	CHECK(fzn_messages_let_go_undo(&B.m, A.pub, &undone) == FZN_MESSAGES_OK && undone == 0u,
	      "what was erased was said to be brought back");
	id_of(id, 77u);
	CHECK(fzn_messages_let_go(&A.m, X, FZN_MESSAGE_IN, id) == FZN_MESSAGES_ERR_MALFORMED
	              && !fzn_messages_let_go_is(&A.m, X, FZN_MESSAGE_IN, id),
	      "a line never held was let go");
}

/* A LATE EDIT of a line let go says nothing here; and a line of this user's own that
 * is still to be sent is sent. */
static void test_let_go_before_it_is_sent(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	uint64_t at = 0;

	setup_two();
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 1u, "to be sent") && write_line(&A, X, FZN_MESSAGE_IN, 2u, "came"),
	      "fixture: a line still to send and one that came");
	CHECK(let_go_n(&A, FZN_MESSAGE_OUT, 1u) && let_go_n(&A, FZN_MESSAGE_IN, 2u) && list(&A, X, 0u, 8u) && count == 0u,
	      "fixture: both let go");
	steps(&A);
	CHECK(rows_hold(&A, "to be sent") && !rows_hold(&A, "came") && owed(&A, X, FZN_MESSAGES_OWED_SEND, &at, 4u) && count >= 1u
	              && page[0].id[0] == 1u,
	      "a line let go before it was sent is not to be sent");
	CHECK(mark(&A, X, FZN_MESSAGE_OUT, 1u, FZN_MESSAGE_DELIVERED), "fixture: delivered");
	clock_ms += 2u * 3600000u;
	steps(&A);
	CHECK(!rows_hold(&A, "to be sent") && served(&items_a) == 2u, "a line let go was kept once it had been sent");
	CHECK(write_edit(&A, X, FZN_MESSAGE_IN, 3u, 2u, "late words") && !rows_hold(&A, "late words"),
	      "a late edit of a line let go kept its words");
	/* NEVER DELIVERED: given up on after a week, and said so. */
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 5u, "nobody home") && let_go_n(&A, FZN_MESSAGE_OUT, 5u), "fixture: another");
	steps(&A);
	clock_ms += 8u * 86400000u;
	steps(&A);
	id_of(id, 5u);
	at = 0;
	CHECK(!rows_hold(&A, "nobody home") && fzn_messages_state(&A.m, X, FZN_MESSAGE_OUT, id) == FZN_MESSAGE_NOT_DELIVERED
	              && owed(&A, X, FZN_MESSAGES_OWED_SETTLE, &at, 20u) && count < 4u && page[0].id[0] != 5u && page[1].id[0] != 5u && page[2].id[0] != 5u,
	      "a line let go that nobody took is owed for ever");
}

/* A FILE THAT CANNOT GO NOW, a store that fails, and a step cut at every save: the
 * line is hidden all the while, and erased in the end. */
static void test_let_go_is_gone_on_with(void)
{
	int at, all = 1;

	setup_two();
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 1u, "with a file") && let_go_n(&A, FZN_MESSAGE_IN, 1u), "fixture: a line let go");
	files_stay = 1;
	CHECK(steps(&A) < clock_ms + 3600000u && rows_hold(&A, "with a file"), "a line whose file stays was erased");
	files_stay = 0;
	items_a.broken = 1;
	clock_ms += 120000u;
	CHECK(steps(&A) < UINT64_MAX, "a store that failed was not tried again");
	items_a.broken = 0;
	clock_ms += 120000u;
	CHECK(steps(&A) == UINT64_MAX && !rows_hold(&A, "with a file") && served(&items_a) == 1u,
	      "a line let go was not gone on with");
	/* EACH PLACE TWICE: cut and begun again at once, and cut with a step tried first. */
	for (at = 0; at < 48; at++) {
		setup_two();
		all &= write_line(&A, X, FZN_MESSAGE_IN, 1u, "one") && write_line(&A, X, FZN_MESSAGE_IN, 2u, "two");
		saves_left = at / 2;
		(void)let_go_n(&A, FZN_MESSAGE_IN, 1u);
		if (at % 2)
			steps(&A);
		saves_left = -1;
		sync_a();
		clock_ms += 120000u;
		steps(&A);
		all &= let_go_n(&A, FZN_MESSAGE_IN, 1u);
		steps(&A);
		all &= list(&A, X, 0u, 4u) && count == 1u && is_line(0, 2u, FZN_MESSAGE_IN, "two") && !rows_hold(&A, "one")
		       && unread_of(&A) == 1u && all_of(&A, NULL) == 1u;
	}
	CHECK(all, "letting a line go, cut part way, did not end the same");
}

/* sec 2158: WHAT A LINE TAKEN BACK SAID is handed on no more, and a host that heard
 * of neither the line nor its taking back takes the line as taken back. */
static void test_a_line_taken_back_is_handed_on_no_more(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];

	setup_two();
	id_of(id, 1u);
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 1u, "regretted") && served(&items_a) == 1u
	              && mark(&A, X, FZN_MESSAGE_OUT, 1u, FZN_MESSAGE_DELIVERED),
	      "fixture: a line delivered");
	exchange(&A, &items_a, &B);
	CHECK(fzn_messages_unsend(&A.m, X, FZN_MESSAGE_OUT, id) == FZN_MESSAGES_OK, "fixture: taken back");
	steps(&A);
	CHECK(served(&items_a) == 1u, "what a line taken back said is still handed on");
	journal_cut();
	exchange(&A, &items_a, &B);
	CHECK(fzn_messages_state(&B.m, X, FZN_MESSAGE_OUT, id) == FZN_MESSAGE_UNSENT,
	      "a host the journal does not reach never hears that a line was taken back");
	steps(&B);
	exchange(&B, &items_b, &A);
	CHECK(served(&items_a) == 1u && served(&items_b) == 1u && list(&A, X, 0u, 4u) && count == 1u
	              && page[0].state == FZN_MESSAGE_UNSENT && !page[0].readable,
	      "two hosts of which one took a line back do not end the same");
	/* AND BY A MARK ALONE, as a host without the line writes: B, which has it, hands it on
	 * no more. */
	setup_two();
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 1u, "regretted") && mark(&A, X, FZN_MESSAGE_OUT, 1u, FZN_MESSAGE_DELIVERED),
	      "fixture: another delivered");
	both();
	CHECK(served(&items_b) == 1u && mark(&A, X, FZN_MESSAGE_OUT, 1u, FZN_MESSAGE_UNSENT), "fixture: B has it");
	both();
	steps(&B);
	CHECK(fzn_messages_state(&B.m, X, FZN_MESSAGE_OUT, id) == FZN_MESSAGE_UNSENT && served(&items_b) == 0u
	              && !rows_hold(&B, "regretted"),
	      "a host told by a mark that a line was taken back still hands it on");
}

/* sec 2159: A CONVERSATION CLEARED: one record, whatever it held. */
/* A CLEAR AS A BUILD BEFORE SEC 2184 WROTE IT, by number alone, is read, and one with no head to
 * say is written so, that such a build obeys it. */
static void test_a_clear_as_first_written(void)
{
	fzn_message_place_t in[FZN_MESSAGE_CLEAR_PLACES_MAX], out[FZN_MESSAGE_CLEAR_PLACES_MAX];
	uint8_t old[6u + 17u] = { 1, 0, 0, 0, 2, 1, FZN_MESSAGE_PLACE_DEVICE }, body[FZN_RECORD_BODY_MAX];
	uint32_t epoch = 0;
	size_t i, n = 0;

	memset(old + 7, 0x77, FZN_MESSAGE_PLACE_KEY_LEN);
	old[sizeof(old) - 1u] = 9;
	CHECK(fzn_message_clear_read(old, sizeof(old), &epoch, out, &n) && epoch == 2u && n == 1u
	              && out[0].of == FZN_MESSAGE_PLACE_DEVICE && out[0].key[0] == 0x77 && out[0].upto == 9u && !out[0].head[0],
	      "a clear as first written is not read");
	CHECK(!fzn_message_clear_read(old, sizeof(old) - 1u, &epoch, out, &n), "one cut short is read");
	CHECK(fzn_message_clear_write(epoch, out, 1u, body, sizeof(body)) == sizeof(old) && !memcmp(body, old, sizeof(old)),
	      "a clear with no head to say is not written as an older build reads it");
	memset(in, 0, sizeof(in));
	for (i = 0; i < FZN_MESSAGE_CLEAR_PLACES_MAX; i++) {
		in[i].of = FZN_MESSAGE_PLACE_SEALER;
		in[i].upto = i + 1u;
	}
	n = 0;
	CHECK(fzn_message_clear_read(body, fzn_message_clear_write(3u, in, FZN_MESSAGE_CLEAR_PLACES_MAX, body, sizeof(body)),
	                             &epoch, out, &n)
	              && n == FZN_MESSAGE_CLEAR_PLACES_MAX && out[n - 1u].upto == n,
	      "the most places without a head do not come back");
	in[3].head[0] = 1u;
	CHECK(!fzn_message_clear_write(3u, in, FZN_MESSAGE_CLEAR_PLACES_MAX, body, sizeof(body)), "more with a head than fit are written");
	CHECK(fzn_message_clear_read(body, fzn_message_clear_write(3u, in, FZN_MESSAGE_CLEAR_HEADED_MAX, body, sizeof(body)),
	                             &epoch, out, &n)
	              && n == FZN_MESSAGE_CLEAR_HEADED_MAX && out[3].head[0] == 1u && !out[4].head[0] && body[0] == 2u,
	      "one with a head does not come back, or says it is of the first");
	/* THE SECOND'S LAYOUT WITH NO HEAD IN IT, sec 2430: what the first says, as another item. */
	in[3].head[0] = 0xa7u;
	n = fzn_message_clear_write(3u, in, 4u, body, sizeof(body));
	for (i = 0; i < n && body[i] != 0xa7u; i++)
		;
	CHECK(i < n && body[0] == 2u, "the head is not in what was written, so nothing was tried");
	body[i] = 0;
	CHECK(!fzn_message_clear_read(body, n, &epoch, out, &i), "a clear of the second layout with no head is read");
}

static void test_a_conversation_cleared(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	fzn_message_call_t call, calls[4];
	fzn_message_place_t sealed;
	size_t undone = 0, n = 0, recs_before;
	uint8_t i;
	int all = 1, written = 1;

	setup_two();
	for (i = 1; i <= 20u; i++)
		all &= write_line(&A, X, FZN_MESSAGE_IN, i, "before") && write_line(&B, X, FZN_MESSAGE_OUT, (uint8_t)(i + 100u), "before");
	all &= write_line(&A, Y, FZN_MESSAGE_IN, 60u, "another's");
	for (i = 1; i <= 20u; i++)
		all &= mark(&B, X, FZN_MESSAGE_OUT, (uint8_t)(i + 100u), FZN_MESSAGE_DELIVERED);
	memset(&call, 0, sizeof(call));
	call.direction = FZN_MESSAGE_IN;
	call.kinds = 1u;
	call.outcome = FZN_MESSAGE_CALL_MISSED;
	memset(call.id, 0xa1, sizeof(call.id));
	call.started = clock_ms / 1000u - 60u;
	all &= fzn_messages_call(&A.m, X, &call) == FZN_MESSAGES_OK;
	both();
	/* WRITTEN AT B AND NOT YET HERE when A clears: it stays, on both. */
	all &= write_line(&B, X, FZN_MESSAGE_IN, 70u, "not yet here");
	CHECK(all && all_of(&A, X) == 40u && all_of(&B, X) == 41u, "fixture: a conversation");
	memset(&sealed, 0, sizeof(sealed));
	sealed.of = FZN_MESSAGE_PLACE_SEALER;
	memcpy(sealed.key, Y, sizeof(sealed.key));
	sealed.upto = 7u;
	recs_before = n_recs;
	CHECK(fzn_messages_clear(&A.m, X, &sealed, 1u) == FZN_MESSAGES_OK && n_recs == recs_before + 1u
	              && all_of(&A, X) == 0u && unread_of(&A) == 0u && all_of(&A, NULL) == 1u
	              && fzn_messages_calls(&A.m, X, calls, 4u, &n) == FZN_MESSAGES_OK && n == 0u,
	      "a conversation cleared is listed, counted, or took a record a line");
	CHECK(fzn_messages_sealed_cleared(&A.m, X, Y, 7u) && !fzn_messages_sealed_cleared(&A.m, X, Y, 8u)
	              && !fzn_messages_sealed_cleared(&A.m, Y, Y, 7u),
	      "how far a member's sealed lines were let go was not kept");
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 71u, "after") && all_of(&A, X) == 1u && unread_of(&A) == 1u,
	      "a line that came after a clear is not listed");
	/* AND ONE WRITTEN BEFORE THE OTHERS that came only now: nobody has seen it. */
	steps(&A);
	id_of(id, 72u);
	CHECK(fzn_messages_import(&A.m, X, FZN_MESSAGE_IN, id, clock_ms - 90000u, "after, late", 11u, &written) == FZN_MESSAGES_OK
	              && written,
	      "fixture: a line late on its way");
	steps(&A);
	CHECK(all_of(&A, X) == 2u, "a line late on its way past a clear is not listed");
	id_of(id, 73u);
	CHECK(fzn_messages_import(&A.m, X, FZN_MESSAGE_IN, id, clock_ms - 80000u, "later still", 11u, &written) == FZN_MESSAGES_OK
	              && written && all_of(&A, X) == 3u,
	      "a line late past a clear that is done with is not listed");
	CHECK(!rows_hold(&A, "before") && rows_hold(&A, "after") && rows_hold(&A, "another's") && served(&items_a) == 5u,
	      "a conversation cleared was not erased, or something else was");
	both();
	CHECK(all_of(&A, X) == 4u && is_line(1, 70u, FZN_MESSAGE_IN, "not yet here") && all_of(&B, X) == 4u && all_of(&B, NULL) == 5u,
	      "the other device kept what was cleared, or lost what was not");
	exchange(&B, &items_b, &A);
	CHECK(all_of(&A, X) == 4u && !rows_hold(&A, "before"), "cleared lines came back by bucket");
	id_of(id, 5u);
	CHECK(fzn_messages_import(&A.m, X, FZN_MESSAGE_IN, id, clock_ms, "before", 6u, &written) == FZN_MESSAGES_OK && !written,
	      "a cleared line was taken again from its sender");
	/* HELD at B, then brought back whole. */
	steps(&B);
	CHECK(rows_hold(&B, "before") && set_aside(&items_b) == 40u && all_of(&B, X) == 4u
	              && list(&B, X, 1u, 20u) && count == 3u && page[0].id[0] == 70u,
	      "another device's clear was erased at once, or its lines still served");
	CHECK(fzn_messages_let_go_undo(&B.m, A.pub, &undone) == FZN_MESSAGES_OK && undone == 1u && all_of(&B, X) == 44u && set_aside(&items_b) == 0u
	              && fzn_messages_calls(&B.m, X, calls, 4u, &n) == FZN_MESSAGES_OK && n == 1u,
	      "a lost device's clear was not brought back");
	/* A NEW HOST'S FIRST EXCHANGE, items in any order, holds nothing cleared. */
	setup_two();
	all = 1;
	for (i = 1; i <= 5u; i++)
		all &= write_line(&A, X, FZN_MESSAGE_IN, i, "old words");
	exchange(&A, &items_a, &B);
	all &= fzn_messages_clear(&A.m, X, NULL, 0u) == FZN_MESSAGES_OK;
	steps(&A);
	journal_cut();
	exchange(&A, &items_a, &B);
	CHECK(all && all_of(&B, X) == 0u, "a host the journal does not reach never hears of a clear");
	/* AGAIN, by the same device: the earlier clear is said by the later. */
	all &= fzn_messages_clear(&A.m, X, NULL, 0u) == FZN_MESSAGES_OK;
	steps(&A);
	CHECK(all && served(&items_a) == 1u && rows_in(&A.store, FZN_PERSIST_MESSAGE_LETGO) == 4u,
	      "clears of one conversation gather one after another");
}

/* A LINE BOTH DEVICES WROTE, cleared where one copy had come: the other's copy is
 * the same line. */
static void test_a_clear_and_another_copy(void)
{
	setup_two();
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 1u, "twice") && write_line(&B, X, FZN_MESSAGE_IN, 1u, "twice")
	              && fzn_messages_clear(&A.m, X, NULL, 0u) == FZN_MESSAGES_OK,
	      "fixture: a line on two devices, cleared at one");
	both();
	steps(&A);
	steps(&B);
	both();
	CHECK(list(&A, X, 0u, 4u) && count == 0u && list(&B, X, 0u, 4u) && count == 0u,
	      "a line cleared came back as another device's copy of it");
}

/* ---- a stream taken back, by every way it may be cut short, sec 2184 ------------ */

/* B AS IT WAS BEFORE IT WAS PUT BACK FROM ITS BACKUP: its store and journal as they are. */
static device_t before;

static void parted(void)
{
	before = B;
	before.store_ops.ctx = &before.store;
	before.m.store = &before.store_ops;
	before.m.journal = &before.journal;
	(void)fzn_node_journal_init_store(&before.journal, &rops, &B.sign, &HASH);
	(void)fzn_node_journal_follow_stream(&before.journal, B.pub, FZN_MESSAGE_STREAM, NULL);
}

static void b_again(void)
{
	(void)fzn_node_journal_init_store(&B.journal, &rops, &B.sign, &HASH);
	(void)fzn_node_journal_follow_stream(&B.journal, B.pub, FZN_MESSAGE_STREAM, NULL);
}

static void learnt(const struct rec *r, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		recs[n_recs++] = r[i];
}

static int written_again(const struct rec *r, size_t n)
{
	fzn_record_t rec;
	size_t i;

	for (i = 0; i < n; i++)
		if (fzn_record_open(r[i].bytes, r[i].len, &rec) != FZN_RECORD_OK
		    || fzn_node_journal_append_on(&B.journal, B.pub, FZN_MESSAGE_STREAM, &B.sign, fzn_record_kind(rec),
		                                  fzn_record_subject(rec), fzn_record_body(rec), fzn_record_body_len(rec), clock_ms,
		                                  NULL)
		               != FZN_NODE_JOURNAL_OK)
			return 0;
	return 1;
}

/* The line that begins at record `i` of `n`, given to `d` by itself. */
static void given_item(device_t *d, const struct rec *r, size_t n, size_t i)
{
	static uint8_t item[FZN_MESSAGES_ITEM_MAX];
	fzn_message_part_t p;
	fzn_record_t rec;
	size_t at = 1u, k;

	if (i >= n || fzn_record_open(r[i].bytes, r[i].len, &rec) != FZN_RECORD_OK || fzn_record_kind(rec) != FZN_MESSAGE_LINE_KIND
	    || !fzn_message_line_read(fzn_record_body(rec), fzn_record_body_len(rec), &p) || p.part)
		return;
	item[0] = p.parts;
	for (k = 0; k < p.parts; k++) {
		item[at] = (uint8_t)(r[i + k].len >> 8);
		item[at + 1u] = (uint8_t)r[i + k].len;
		memcpy(item + at + 2u, r[i + k].bytes, r[i + k].len);
		at += 2u + r[i + k].len;
	}
	(void)fzn_messages_file(&d->m, item, at, NULL, NULL, NULL);
}

static unsigned chance_at;

static unsigned chance(unsigned n)
{
	chance_at = chance_at * 1103515245u + 12345u;
	return (chance_at >> 16) % n;
}

#define SAID_MAX 24u
static struct {
	uint8_t id;
	const uint8_t *contact;
	const char *text;
} said_by[SAID_MAX];
static size_t n_said;
static char in_two[500];

static void says_one(device_t *d, uint8_t id)
{
	said_by[n_said].id = id;
	said_by[n_said].contact = chance(2u) ? X : Y;
	said_by[n_said].text = chance(3u) ? (chance(2u) ? "short" : "words") : in_two;
	(void)write_line(d, said_by[n_said].contact, FZN_MESSAGE_OUT, id, said_by[n_said].text);
	n_said++;
}

/* EACH LINE SAID ONCE, in its conversation and in everyone's. */
static int each_once(device_t *d)
{
	const uint8_t *const of[2] = { X, Y };
	size_t c, k, i, hits, all = 0;

	for (c = 0; c < 2u; c++) {
		if (!list(d, of[c], 0u, FZN_MESSAGES_PAGE_MAX))
			return 0;
		all += count;
		for (k = 0; k < n_said; k++) {
			if (said_by[k].contact != of[c])
				continue;
			for (hits = 0, i = 0; i < count; i++)
				hits += (size_t)is_line(i, said_by[k].id, FZN_MESSAGE_OUT, said_by[k].text);
			if (hits != 1u)
				return 0;
		}
	}
	return all == n_said && list(d, NULL, 0u, FZN_MESSAGES_PAGE_MAX) && count == n_said;
}

/* A HOST STARTED AGAIN after the power went, if it did: what it was at is gone on with. */
static void power_back(void)
{
	if (saves_left == 0)
		saves_left = -1;
}

/* EVERY KEY B HAS HAD, as `d` holds them, given to `to`: what it wrote before it was put back
 * may be under one its backup had not. */
static void keys_of_b(device_t *d, device_t *to)
{
	const uint8_t *const of[2] = { X, Y };
	uint8_t key[FZN_CONVERSATION_KEY_LEN];
	uint32_t epoch;
	size_t c, n;

	for (c = 0; c < 2u; c++)
		for (epoch = 676u; epoch <= 682u; epoch++)
			for (n = 0; n < FZN_MESSAGES_KEYS_A_PLACE; n++)
				if (fzn_messages_key_get(&d->m, of[c], epoch, B.pub, n, key))
					(void)fzn_messages_key_take(&to->m, of[c], epoch, B.pub, key, NULL);
}

/* ONE MENDING OF LINES BY CHANCE, seen by A, which loses its power at its `cut`th save.
 * 1 all well, 0 not, and `*over` where the cut never came. */
static int one_mended(unsigned seed, long cut, int *over)
{
	static struct rec true_line[SAID_MAX * 2u], alone[SAID_MAX * 2u];
	uint8_t id = 1;
	uint64_t fork;
	unsigned k, n;
	size_t n_true, n_alone;
	long left;

	chance_at = seed;
	n_said = 0;
	setup();
	saves_left = -1;
	for (n = 1u + chance(3u), k = 0; k < n; k++)
		says_one(&B, id++);
	sync_a();
	keys_b_to_a();
	fork = fzn_node_journal_received(&B.journal, B.pub, FZN_MESSAGE_STREAM);
	parted();
	clock_ms += 1000u * chance(50u);
	for (n = 1u + chance(5u), k = 0; k < n; k++)
		says_one(&before, id++);
	n_true = taken_out(fork, true_line, SAID_MAX * 2u);
	clock_ms += 1000u * chance(50u);
	for (n = 1u + chance(5u), k = 0; k < n; k++)
		says_one(&B, id++);
	sync_a();
	keys_b_to_a();
	for (n = chance(3u), k = 0; k < n; k++)
		given_item(&A, true_line, n_true, chance((unsigned)n_true));
	n_alone = taken_out(fork, alone, SAID_MAX * 2u);
	b_again();
	(void)fzn_messages_taken_back(&B.m, B.pub, fork);
	/* A NOTES IT, and then the journal goes: a cut before the note is one before that. */
	saves_left = cut;
	if (!fzn_messages_back_note(&A.m, B.pub, fork)) {
		saves_left = -1;
		(void)fzn_messages_back_note(&A.m, B.pub, fork);
	}
	(void)fzn_messages_back_step(&A.m, chance(4u));
	power_back();
	left = saves_left;
	saves_left = -1;
	for (n = chance(3u), k = 0; k < n; k++)
		given_item(&A, true_line, n_true, chance((unsigned)n_true));
	learnt(true_line, n_true);
	b_again();
	sync_b();
	saves_left = left;
	if (chance(2u))
		sync_a();
	power_back();
	left = saves_left;
	saves_left = -1;
	(void)written_again(alone, n_alone);
	sync_b();
	saves_left = left;
	sync_a();
	*over = saves_left > 0;
	saves_left = -1;
	sync_a();
	sync_a();
	keys_of_b(&before, &B);
	keys_of_b(&before, &A);
	keys_of_b(&B, &A);
	return !fzn_messages_backs(&A.m)
	       && fzn_messages_taken_in(&A.m, B.pub) == fzn_node_journal_received(&B.journal, B.pub, FZN_MESSAGE_STREAM)
	       && each_once(&A) && each_once(&B);
}

static void test_a_mending_cut_anywhere(void)
{
	unsigned seed, wrong = 0, runs = 0, of = 0;
	long cut, at = 0;
	int over;

	memset(in_two, 'b', sizeof(in_two) - 1u);
	for (seed = 1; seed <= 24u; seed++)
		if (!one_mended(seed, -1, &over) && !wrong++)
			of = seed;
	if (wrong)
		fprintf(stderr, "  with no cut: %u of 24 wrong, seed %u the first\n", wrong, of);
	CHECK(!wrong, "a mending loses a line, or lists one twice");
	for (wrong = 0, seed = 1; seed <= 2u; seed++)
		for (over = 0, cut = 1; !over && cut < 2000; cut++, runs++)
			if (!one_mended(seed, cut, &over) && !wrong++) {
				of = seed;
				at = cut;
			}
	if (wrong)
		fprintf(stderr, "  %u of %u wrong, seed %u cut at %ld the first\n", wrong, runs, of, at);
	CHECK(!wrong && runs > 100u, "a mending cut short by the power loses a line, or lists one twice");
}

/* THE JOURNAL TAKEN BACK AND THE POWER GONE before the lines were: noted, and nothing taken in
 * until they are off their numbers. */
static void test_taken_back_after_a_stop(void)
{
	static struct rec true_line[4], alone[4];
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t n_true, n_alone;
	uint64_t at[2] = { 9u, 9u };

	setup();
	CHECK(write_line(&B, X, FZN_MESSAGE_OUT, 1u, "before"), "fixture: before");
	sync_a();
	keys_b_to_a();
	parted();
	CHECK(mark(&before, X, FZN_MESSAGE_OUT, 1u, FZN_MESSAGE_HANDED_OVER) && write_line(&before, X, FZN_MESSAGE_OUT, 4u, "true"),
	      "fixture: the true line");
	n_true = taken_out(1u, true_line, 4u);
	CHECK(write_line(&B, X, FZN_MESSAGE_OUT, 2u, "alone") && write_line(&B, X, FZN_MESSAGE_OUT, 3u, "alone too"),
	      "fixture: alone");
	sync_a();
	CHECK(fzn_messages_back_note(&A.m, B.pub, 2u) && fzn_messages_back_note(&A.m, B.pub, 1u)
	              && fzn_messages_back_note(&A.m, B.pub, 2u) && fzn_messages_backs(&A.m)
	              && fzn_messages_back_step(&A.m, 1u) == 1 && fzn_messages_taken_in(&A.m, B.pub) == 3u,
	      "a stream taken back is not noted, or done in one");
	n_alone = taken_out(1u, alone, 4u);
	learnt(true_line, n_true);
	b_again();
	(void)fzn_messages_taken_back(&B.m, B.pub, 1u);
	(void)written_again(alone, n_alone);
	/* THE CALLER HAD READ PAST where it ends now. */
	(void)fzn_node_journal_init_store(&A.journal, &rops, &A.sign, &HASH);
	(void)fzn_node_journal_follow_stream(&A.journal, A.pub, FZN_MESSAGE_STREAM, NULL);
	(void)fzn_node_journal_follow_stream(&A.journal, B.pub, FZN_MESSAGE_STREAM, NULL);
	CHECK(fzn_messages_absorb(&A.m, at, NULL, NULL, NULL) == FZN_MESSAGES_OK
	              && fzn_messages_absorb(&A.m, at, NULL, NULL, NULL) == FZN_MESSAGES_OK && !fzn_messages_backs(&A.m)
	              && list(&A, X, 0u, 9u) && count == 4u,
	      "after a stop with the journal taken back, what came under those numbers is passed over");
	id_of(id, 1u);
	CHECK(fzn_messages_state(&A.m, X, FZN_MESSAGE_OUT, id) == FZN_MESSAGE_HANDED_OVER, "and a mark among it");
}

/* A LINE WRITTEN with this device's own stream taken back and the lines not off their numbers yet, as
 * a start stopped between leaves it: they are first, or it goes off its number with them. */
static void test_written_before_all_is_taken_back(void)
{
	static struct rec alone[4];
	size_t i, n;

	setup();
	CHECK(write_line(&B, X, FZN_MESSAGE_OUT, 1u, "before") && write_line(&B, X, FZN_MESSAGE_OUT, 2u, "alone")
	              && write_line(&B, X, FZN_MESSAGE_OUT, 3u, "alone too"),
	      "fixture: three lines");
	n = taken_out(1u, alone, 4u);
	b_again();
	CHECK(n == 2u && fzn_messages_back_note(&B.m, B.pub, 1u) && fzn_messages_backs(&B.m), "fixture: taken back, and noted");
	CHECK(write_line(&B, X, FZN_MESSAGE_OUT, 5u, "after") && !fzn_messages_backs(&B.m)
	              && fzn_messages_taken_in(&B.m, B.pub) == 2u,
	      "a line is written on a number another line here still has");
	CHECK(fzn_messages_back_step(&B.m, SIZE_MAX) == 0 && fzn_messages_taken_in(&B.m, B.pub) == 2u && list(&B, X, 0u, 9u)
	              && count == 4u && list(&B, NULL, 0u, 9u) && count == 4u,
	      "and goes off it with that one");
	for (n = 0, i = 0; i < count; i++)
		n += (size_t)(is_line(i, 1u, FZN_MESSAGE_OUT, "before") + is_line(i, 2u, FZN_MESSAGE_OUT, "alone")
		              + is_line(i, 3u, FZN_MESSAGE_OUT, "alone too") + is_line(i, 5u, FZN_MESSAGE_OUT, "after"));
	CHECK(n == 4u, "with other words than were written");
}

/* THE LAST RECORDS LOST with the power, and nothing noted: others come under their numbers. */
static void test_a_journal_that_lost_its_end(void)
{
	static struct rec lost[4];
	size_t n_lost;

	setup();
	CHECK(write_line(&B, X, FZN_MESSAGE_OUT, 1u, "before") && write_line(&B, X, FZN_MESSAGE_OUT, 2u, "lost here"), "fixture");
	sync_a();
	keys_b_to_a();
	parted();
	n_lost = taken_out(1u, lost, 4u);
	sync_a();
	(void)fzn_node_journal_init_store(&before.journal, &rops, &B.sign, &HASH);
	(void)fzn_node_journal_follow_stream(&before.journal, B.pub, FZN_MESSAGE_STREAM, NULL);
	CHECK(n_lost == 1u && write_line(&before, X, FZN_MESSAGE_OUT, 3u, "under its number"), "fixture: another under the second");
	sync_a();
	CHECK(list(&A, X, 0u, 9u) && count == 3u && is_line(0, 3u, FZN_MESSAGE_OUT, "under its number"),
	      "a line is passed over where the journal had lost its end");
}

/* AS MANY LINES UNDER ONE NUMBER AS THERE ARE, and those of others are taken in all the same. */
static void test_many_lines_under_one_number(void)
{
	static struct rec one[2];
	static device_t other;
	unsigned k, kept = 0;

	setup();
	CHECK(write_line(&B, X, FZN_MESSAGE_OUT, 1u, "before"), "fixture: before");
	sync_a();
	keys_b_to_a();
	parted();
	for (k = 0; k < 90u; k++) {
		other = before;
		other.m.store = &other.store_ops;
		other.m.journal = &other.journal;
		(void)fzn_node_journal_init_store(&other.journal, &rops, &B.sign, &HASH);
		(void)fzn_node_journal_follow_stream(&other.journal, B.pub, FZN_MESSAGE_STREAM, NULL);
		(void)write_line(&other, Y, FZN_MESSAGE_OUT, (uint8_t)(10u + k), "one of many");
		(void)taken_out(1u, one, 2u);
		given_item(&A, one, 1u, 0u);
	}
	CHECK(write_line(&B, X, FZN_MESSAGE_OUT, 2u, "the journal's"), "fixture: the journal's under that number");
	sync_a();
	for (k = 0; list(&A, Y, k, FZN_MESSAGES_PAGE_MAX) && count; k += (unsigned)count)
		kept += (unsigned)count;
	CHECK(kept == 90u, "of many lines under one number some are not kept");
	CHECK(fzn_messages_taken_in(&A.m, B.pub) == 2u && list(&A, X, 0u, 9u) && count == 2u
	              && is_line(0, 2u, FZN_MESSAGE_OUT, "the journal's"),
	      "and with them no conversation takes in a line any more");
}

/* CLEARED AT A THIRD DEVICE, A, which had what B wrote alone and not the true line: the line
 * nobody there had seen stays, and what A cleared goes on both. B hears it with the numbers
 * free (0), with the true line under them (1), or before A knows of any mending (2). */
static void test_a_clear_at_a_third_device(void)
{
	static const char *const LEFT[] = { "true, the first", "true, the second" };
	static const uint8_t LEFT_IDS[] = { 4u, 5u };
	static struct rec true_line[4], alone[4];
	const uint8_t was = X[FZN_PUBKEY_LEN - 1u];
	size_t n_true, n_alone, how, k;

	for (how = 0; how < 3u; how++) {
		setup_two();
		X[FZN_PUBKEY_LEN - 1u] = (uint8_t)(was + 0x61u + how);
		CHECK(write_line(&B, X, FZN_MESSAGE_OUT, 1u, "before"), "fixture: before");
		both();
		parted();
		clock_ms += 1000u;
		CHECK(write_line(&before, X, FZN_MESSAGE_OUT, 4u, LEFT[0]) && write_line(&before, X, FZN_MESSAGE_OUT, 5u, LEFT[1]),
		      "fixture: the true line");
		n_true = taken_out(1u, true_line, 4u);
		clock_ms += 1000u;
		CHECK(write_line(&B, X, FZN_MESSAGE_OUT, 2u, "alone") && write_line(&B, X, FZN_MESSAGE_OUT, 3u, "alone too"),
		      "fixture: alone");
		both();
		clock_ms += 1000u;
		CHECK(all_of(&A, X) == 3u && fzn_messages_clear(&A.m, X, NULL, 0u) == FZN_MESSAGES_OK && all_of(&A, X) == 0u,
		      "fixture: cleared at A");
		/* THE TRUE LINE BY ITSELF, from a host that has it, before A follows. */
		if (how == 2u)
			given_item(&A, true_line, n_true, 0u);
		n_alone = taken_out(1u, alone, 4u);
		b_again();
		CHECK(fzn_messages_taken_back(&B.m, B.pub, 1u) == FZN_MESSAGES_OK, "fixture: B taken back");
		if (how == 0u)
			sync_b();
		learnt(true_line, n_true);
		b_again();
		sync_b();
		CHECK(written_again(alone, n_alone), "fixture: written again");
		sync_b();
		if (how != 2u)
			CHECK(fzn_messages_taken_back(&A.m, B.pub, 1u) == FZN_MESSAGES_OK, "fixture: A follows");
		else
			CHECK(fzn_messages_back_note(&A.m, B.pub, 1u), "fixture: A is to follow");
		for (k = 0; k < 4u; k++) {
			sync_a();
			(void)steps(&A);
			keys_b_to_a();
			sync_b();
			(void)steps(&B);
		}
		CHECK(lists(&A, X, LEFT, LEFT_IDS, 2u), "a line nobody had seen goes with a clear of others under its number");
		CHECK(lists(&B, X, LEFT, LEFT_IDS, 2u), "what was cleared at one device stays on the one that was mended");
		/* AND THE WORDS, once none waits any more for lines never settled. */
		clock_ms += 9u * 86400000u;
		(void)steps(&A);
		(void)steps(&B);
		CHECK(!rows_hold(&A, "alone") && !rows_hold(&B, "alone") && rows_hold(&A, LEFT[0]) && rows_hold(&B, LEFT[0]),
		      "the words of what was cleared are kept, or of what was not are gone");
	}
	X[FZN_PUBKEY_LEN - 1u] = was;
}

/* CLEARED BY THE RESTORED DEVICE ITSELF while it was alone: written again after the mending,
 * it lets go what stood there then, and no line of before the loss. */
static void test_a_clear_made_alone(void)
{
	static const char *const LEFT[] = { "true, the first" };
	static const uint8_t LEFT_IDS[] = { 4u };
	static struct rec true_line[4], alone[4];
	const uint8_t was = X[FZN_PUBKEY_LEN - 1u];
	size_t n_true, n_alone, k;

	setup_two();
	X[FZN_PUBKEY_LEN - 1u] = (uint8_t)(was + 0x71u);
	CHECK(write_line(&B, X, FZN_MESSAGE_OUT, 1u, "before"), "fixture: before");
	both();
	parted();
	clock_ms += 1000u;
	CHECK(write_line(&before, X, FZN_MESSAGE_OUT, 4u, LEFT[0]), "fixture: the true line");
	sync_a();
	n_true = taken_out(1u, true_line, 4u);
	clock_ms += 1000u;
	CHECK(write_line(&B, X, FZN_MESSAGE_OUT, 2u, "alone") && fzn_messages_clear(&B.m, X, NULL, 0u) == FZN_MESSAGES_OK
	              && all_of(&B, X) == 0u,
	      "fixture: a line and a clear alone");
	n_alone = taken_out(1u, alone, 4u);
	b_again();
	CHECK(fzn_messages_taken_back(&B.m, B.pub, 1u) == FZN_MESSAGES_OK, "fixture: taken back");
	learnt(true_line, n_true);
	b_again();
	sync_b();
	CHECK(n_alone == 2u && written_again(alone, n_alone), "fixture: written again");
	for (k = 0; k < 4u; k++) {
		sync_b();
		(void)steps(&B);
		sync_a();
		(void)steps(&A);
		keys_b_to_a();
	}
	CHECK(lists(&A, X, LEFT, LEFT_IDS, 1u) && lists(&B, X, LEFT, LEFT_IDS, 1u),
	      "a clear made while a device was alone lets go what it had never seen, or not what it had");
	X[FZN_PUBKEY_LEN - 1u] = was;
}

/* AND OF MANY LINES, said by name over several steps, while late ones come in under those
 * gone through, sec 2209: each is said. */
static void test_a_clear_told_while_lines_come(void)
{
	static struct rec true_line[4], alone[80];
	const uint8_t was = X[FZN_PUBKEY_LEN - 1u];
	uint8_t id[FZN_MESSAGE_ID_LEN], named[61] = { 0 };
	size_t n_true, n_alone, k, missed = 0;
	fzn_message_let_go_t g;
	uint64_t next = 0, early;
	fzn_record_t rec;
	int written = 0;
	uint8_t n;

	setup_two();
	X[FZN_PUBKEY_LEN - 1u] = (uint8_t)(was + 0x74u);
	CHECK(write_line(&B, X, FZN_MESSAGE_OUT, 99u, "before"), "fixture: before");
	early = clock_ms - 1000u;
	both();
	parted();
	clock_ms += 1000u;
	CHECK(write_line(&before, X, FZN_MESSAGE_OUT, 98u, "true"), "fixture: the true line");
	n_true = taken_out(1u, true_line, 4u);
	clock_ms += 1000u;
	for (n = 1u; n <= 60u; n++)
		CHECK(write_line(&B, X, FZN_MESSAGE_OUT, n, "alone"), "fixture: alone");
	CHECK(fzn_messages_clear(&B.m, X, NULL, 0u) == FZN_MESSAGES_OK && all_of(&B, X) == 0u, "fixture: cleared alone");
	n_alone = taken_out(1u, alone, 80u);
	b_again();
	CHECK(fzn_messages_taken_back(&B.m, B.pub, 1u) == FZN_MESSAGES_OK, "fixture: taken back");
	learnt(true_line, n_true);
	b_again();
	sync_b();
	CHECK(n_alone == 61u && written_again(alone, n_alone), "fixture: written again");
	sync_b();
	for (k = 0; k < 2000u && fzn_messages_let_go_step(&B.m, &next); k++) {
		id_of(id, (uint8_t)(100u + k));
		if (k < 20u)
			CHECK(fzn_messages_import(&B.m, X, FZN_MESSAGE_IN, id, early + k, "late", 4u, &written) == FZN_MESSAGES_OK && written,
			      "fixture: a late line");
	}
	for (k = 0; k < n_recs; k++)
		if (memcmp(recs[k].issuer, B.pub, FZN_PUBKEY_LEN) == 0
		    && fzn_record_open(recs[k].bytes, recs[k].len, &rec) == FZN_RECORD_OK && fzn_record_kind(rec) == FZN_MESSAGE_LET_GO_KIND
		    && fzn_message_let_go_read(fzn_record_body(rec), fzn_record_body_len(rec), &g) && g.id[0] <= 60u)
			named[g.id[0]] = 1u;
	for (n = 1u; n <= 60u; n++)
		missed += !named[n];
	CHECK(missed == 0u, "a line of a clear was not said by name, others having come in under it");
	X[FZN_PUBKEY_LEN - 1u] = was;
}

/* A CLEAR BROUGHT BACK, its device lost, after one of its lines went off its number. */
static void test_a_clear_undone_after_a_mending(void)
{
	static struct rec alone[4];
	size_t undone = 0;

	setup_two();
	CHECK(write_line(&B, X, FZN_MESSAGE_OUT, 1u, "before") && write_line(&B, X, FZN_MESSAGE_OUT, 2u, "second"), "fixture");
	both();
	CHECK(fzn_messages_clear(&A.m, X, NULL, 0u) == FZN_MESSAGES_OK, "fixture: cleared at A");
	sync_b();
	CHECK(all_of(&B, X) == 0u && taken_out(1u, alone, 4u) == 1u, "fixture: cleared at B");
	b_again();
	CHECK(fzn_messages_taken_back(&B.m, B.pub, 1u) == FZN_MESSAGES_OK && all_of(&B, X) == 0u,
	      "a line cleared is listed again as it goes off its number");
	CHECK(fzn_messages_let_go_undo(&B.m, A.pub, &undone) == FZN_MESSAGES_OK && all_of(&B, X) == 2u,
	      "a lost device's clear is not all brought back once a line of it went off its number");
}

/* A CLEAR SAID OF RECORDS NOT HERE YET erases nothing: it waits for the one it names. */
static void test_a_clear_waits_for_its_record(void)
{
	static struct rec alone[4];
	size_t n_alone;

	setup_two();
	/* LINES THAT CAME IN: one still to be sent keeps its words a week. */
	CHECK(write_line(&B, X, FZN_MESSAGE_IN, 1u, "before") && write_line(&B, X, FZN_MESSAGE_IN, 2u, "second"), "fixture");
	both();
	CHECK(fzn_messages_clear(&A.m, X, NULL, 0u) == FZN_MESSAGES_OK, "fixture: cleared to the second");
	n_alone = taken_out(1u, alone, 4u);
	b_again();
	CHECK(fzn_messages_taken_back(&B.m, B.pub, 1u) == FZN_MESSAGES_OK, "fixture: B's second gone");
	/* HELD AN HOUR ALONE, so the wait for the record is what keeps them. */
	B.m.hold_ms = 3600000u;
	sync_b();
	(void)steps(&B);
	clock_ms += 2u * 3600000u;
	(void)steps(&B);
	CHECK(rows_hold(&B, "before"), "a clear not known to be of what is here erases it");
	learnt(alone, n_alone);
	b_again();
	B.m.hold_ms = 3600000u;
	sync_b();
	clock_ms += 2u * 3600000u;
	(void)steps(&B);
	CHECK(all_of(&B, X) == 0u && !rows_hold(&B, "before") && !rows_hold(&B, "second"),
	      "a clear whose record came is not of the lines it says");
}

/* A KEY NOBODY HAS is looked for once, not at every line that comes. */
static void test_a_missing_key_costs_once(void)
{
	uint8_t key[FZN_CONVERSATION_KEY_LEN];
	uint32_t epoch;
	size_t was;

	deep_clear();
	setup();
	CHECK(write_line(&B, X, FZN_MESSAGE_IN, 1u, "sealed"), "fixture: a line under B's key");
	epoch = fzn_message_epoch_of(clock_ms);
	A.store_ops.load = deep_load;
	A.store_ops.save = deep_save;
	A.store_ops.remove = deep_remove;
	A.store_ops.list = NULL;
	sync_a();
	CHECK(fzn_messages_key_wanted(&A.m, X, epoch, B.pub), "fixture: its key is wanted");
	was = line_loads;
	CHECK(fzn_messages_key_wanted(&A.m, X, epoch, B.pub) && line_loads == was,
	      "a key known to be missing walks the conversation again");
	CHECK(fzn_messages_key_get(&B.m, X, epoch, B.pub, 0u, key)
	              && fzn_messages_key_take(&A.m, X, epoch, B.pub, key, NULL) == FZN_MESSAGES_OK
	              && !fzn_messages_key_wanted(&A.m, X, epoch, B.pub),
	      "a key that came is wanted still");
	deep_clear();
}

/* WHAT A STREAM TAKEN BACK COSTS, a line: the same for a long tail as for a short one. */
static void test_a_long_tail_taken_back(void)
{
	size_t n, was, cost[2];
	unsigned k;
	uint8_t id[FZN_MESSAGE_ID_LEN];
	uint64_t at;

	for (n = 0; n < 2u; n++) {
		const unsigned tail = n ? 1200u : 150u;

		deep_clear();
		setup();
		B.store_ops.load = deep_load;
		B.store_ops.save = deep_save;
		B.store_ops.remove = deep_remove;
		B.store_ops.list = NULL;
		for (k = 1; k <= tail + 50u; k++) {
			id_of(id, (uint8_t)k);
			id[1] = (uint8_t)(k >> 8);
			if (fzn_messages_write(&B.m, X, FZN_MESSAGE_OUT, id, clock_ms + k, "words", 5u) != FZN_MESSAGES_OK)
				break;
		}
		CHECK(k == tail + 51u, "fixture: a long conversation");
		was = index_loads;
		at = 0;
		CHECK(fzn_messages_taken_back(&B.m, B.pub, 50u) == FZN_MESSAGES_OK
		              && fzn_messages_absorb(&B.m, &at, NULL, NULL, NULL) == FZN_MESSAGES_OK
		              && fzn_messages_taken_in(&B.m, B.pub) == tail + 50u,
		      "a long tail taken back does not come again");
		cost[n] = (index_loads - was) / tail;
	}
	if (cost[1] > cost[0] + cost[0] / 2u)
		fprintf(stderr, "  %zu index rows read a line at a tail of 150, %zu at 1200\n", cost[0], cost[1]);
	CHECK(cost[1] <= cost[0] + cost[0] / 2u, "a long tail taken back costs its square");
	CHECK(list(&B, NULL, 0u, FZN_MESSAGES_PAGE_MAX) && count == FZN_MESSAGES_PAGE_MAX && page[0].readable
	              && list(&B, NULL, 800u, FZN_MESSAGES_PAGE_MAX) && count == FZN_MESSAGES_PAGE_MAX && page[0].readable,
	      "and a line that came again is out of everyone's listing");
	deep_clear();
}

/* THIS DEVICE'S OWN RECORDS THAT ARE LOST, sec 2178: what reads the stream again goes past them,
 * a line keeps its place by its row, and one given back is taken in. */
static void test_records_that_are_lost(void)
{
	static struct rec gone;
	uint8_t key[FZN_CONVERSATION_KEY_LEN];
	size_t i, k = 0, marks = 0, added = 0;
	uint64_t at = 0;

	setup();
	A.m.items = &ops_a;
	memset(&items_a, 0, sizeof(items_a));
	memset(in_two, 'b', sizeof(in_two) - 1u);
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 1u, "first") && write_line(&A, X, FZN_MESSAGE_OUT, 2u, "second, lost since")
	              && write_line(&A, X, FZN_MESSAGE_OUT, 3u, in_two) && write_line(&A, X, FZN_MESSAGE_OUT, 4u, "last"),
	      "fixture: four lines in five records");
	CHECK(lost_here(&A, 2u, NULL) && lost_here(&A, 3u, NULL), "fixture: 2 and 3 lost");
	memset(&items_a, 0, sizeof(items_a));
	CHECK(fzn_messages_items_backfill(&A.m, &added) == FZN_MESSAGES_OK && added == 2u && served(&items_a) == 2u,
	      "a record that is lost stops lines' items, or half a line is one");
	CHECK(fzn_messages_keys_note(&A.m, A.pub, &at, 5u, 100u, count_seen, &k) == FZN_MESSAGES_OK && at == 5u,
	      "a record that is lost stops the keys being looked for");
	at = 0;
	CHECK(fzn_messages_reindex(&A.m, &marks) == FZN_MESSAGES_OK && list(&A, X, 0u, 9u) && count == 4u
	              && is_line(0, 4u, FZN_MESSAGE_OUT, "last"),
	      "a record that is lost stops conversations built again, or its line is out of them");
	for (i = 0; i < count && page[i].id[0] != 2u; i++)
		;
	CHECK(is_line(i, 2u, FZN_MESSAGE_OUT, "second, lost since"), "and with other words than its row has");
	/* WHAT THE PERSON IS TOLD OF is only what is in no row: here every one of them is. */
	CHECK(fzn_messages_has(&A.m, A.pub, 2u) && fzn_messages_has(&A.m, A.pub, 3u) && fzn_messages_has(&A.m, A.pub, 4u)
	              && !fzn_messages_has(&A.m, A.pub, 6u) && !fzn_messages_has(&A.m, B.pub, 2u),
	      "a line whose words are here is said not to be, or the other way about");
	fzn_journal_lost_free(&A.journal.lost);
	/* ONE NEVER TAKEN IN here, given back: listed then, and once. */
	setup();
	CHECK(write_line(&A, Y, FZN_MESSAGE_OUT, 1u, "first") && write_line(&A, Y, FZN_MESSAGE_OUT, 2u, in_two), "fixture");
	CHECK(fzn_messages_key_get(&A.m, Y, fzn_message_epoch_of(clock_ms), A.pub, 0u, key), "fixture: its key");
	memset(&A.store, 0, sizeof(A.store));
	at = 0;
	CHECK(fzn_messages_key_take(&A.m, Y, fzn_message_epoch_of(clock_ms), A.pub, key, NULL) == FZN_MESSAGES_OK, "fixture: and again");
	CHECK(lost_here(&A, 2u, &gone) && fzn_messages_absorb(&A.m, &at, NULL, NULL, NULL) == FZN_MESSAGES_OK
	              && fzn_messages_taken_in(&A.m, A.pub) == 3u,
	      "fixture: the first half passed over");
	CHECK(found_here(&A, &gone) && fzn_messages_given(&A.m, A.pub, 2u) == FZN_MESSAGES_OK
	              && fzn_messages_given(&A.m, A.pub, 2u) == FZN_MESSAGES_OK && list(&A, Y, 0u, 9u) && count == 2u
	              && is_line(0, 2u, FZN_MESSAGE_OUT, in_two) && row_of(&A, 3u) && !row_of(&A, 2u),
	      "a record given back is not taken in, or twice, or on the number of its first half");
	fzn_journal_lost_free(&A.journal.lost);
	A.m.items = NULL;
}

/* A clock that stands until it is moved, for what goes to the moment. */
static uint64_t standing(void)
{
	return clock_ms;
}

static void setup_standing(void)
{
	setup_two();
	A.m.now = B.m.now = standing;
}

/* A LOST DEVICE'S WORD TAKEN BACK, sec 2209, after a pass had gone by the line it hid: the
 * line goes after its time as any other does, and is not under what a clear hides. */
static void test_what_an_undo_brings_back_is_looked_at(void)
{
	fzn_message_term_t t = { 0 };
	size_t undone = 0;

	setup_standing();
	t.since = clock_ms;
	t.seconds = 86400u;
	clock_ms += 1000u;
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 1u, "brought back") && ++clock_ms && write_line(&A, X, FZN_MESSAGE_IN, 2u, "beside it"),
	      "fixture: two lines for a day");
	both();
	CHECK(let_go_n(&B, FZN_MESSAGE_IN, 1u), "fixture: let go at B");
	sync_a();
	CHECK(all_of(&A, X) == 1u && faded_of(&A, &t, 1u) == 0u, "fixture: a pass, the line let go");
	CHECK(fzn_messages_let_go_undo(&A.m, B.pub, &undone) == FZN_MESSAGES_OK && undone == 1u && all_of(&A, X) == 2u,
	      "fixture: brought back");
	clock_ms += 86400000u;
	(void)faded_of(&A, &t, 1u);
	CHECK(!rows_hold(&A, "beside it") && !rows_hold(&A, "brought back"), "a line brought back never goes after its time");

	setup_standing();
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 1u, "cleared") && write_line(&A, X, FZN_MESSAGE_IN, 2u, "cleared too"), "fixture");
	both();
	CHECK(fzn_messages_clear(&A.m, X, NULL, 0u) == FZN_MESSAGES_OK && ++clock_ms
	              && write_line(&A, X, FZN_MESSAGE_IN, 3u, "after the clear"),
	      "fixture: cleared, and a line after it");
	both();
	clock_ms += FZN_MESSAGES_HOLD_MS - 1000u;
	CHECK(let_go_n(&B, FZN_MESSAGE_IN, 3u), "fixture: that one let go at B");
	sync_a();
	clock_ms += 1000u;
	(void)steps(&A);
	CHECK(all_of(&A, X) == 0u && !rows_hold(&A, "cleared too") && rows_hold(&A, "after the clear"), "fixture: the clear is done");
	CHECK(fzn_messages_let_go_undo(&A.m, B.pub, &undone) == FZN_MESSAGES_OK && undone == 1u && all_of(&A, X) == 1u,
	      "a line brought back stays hidden under a clear it came after");
}

/* A CLEAR FOUND TO BE OF OTHER LINES, sec 2209, after a pass had gone by what it hid: that goes
 * after its time as any other does. */
static void test_what_a_clear_hid_wrongly_is_looked_at(void)
{
	static struct rec alone[4];
	fzn_message_term_t t = { 0 };

	setup_standing();
	t.since = clock_ms;
	t.seconds = 86400u;
	clock_ms += 1000u;
	CHECK(write_line(&B, X, FZN_MESSAGE_IN, 1u, "hidden") && write_line(&B, X, FZN_MESSAGE_IN, 2u, "second"), "fixture");
	both();
	CHECK(fzn_messages_clear(&A.m, X, NULL, 0u) == FZN_MESSAGES_OK && taken_out(1u, alone, 4u), "fixture: cleared to the second");
	b_again();
	CHECK(fzn_messages_taken_back(&B.m, B.pub, 1u) == FZN_MESSAGES_OK, "fixture: B's second gone");
	sync_b();
	/* THE SECOND, off its number, is listed still. */
	CHECK(faded_of(&B, &t, 1u) == 0u && all_of(&B, X) == 1u && page[0].id[0] == 2u, "fixture: a pass, the line hidden");
	CHECK(write_line(&B, X, FZN_MESSAGE_IN, 3u, "another") && all_of(&B, X) >= 1u, "fixture: another line under that number");
	CHECK(rows_hold(&B, "hidden"), "fixture: the line hidden is here");
	clock_ms += 86400000u;
	(void)faded_of(&B, &t, 1u);
	CHECK(!rows_hold(&B, "another") && !rows_hold(&B, "hidden"), "a line a clear did not hide after all never goes after its time");
}

/* sec 2160: LINES THAT GO AFTER A DAY, on both of a person's devices, each by the terms
 * that stood when it was written. */
static void test_lines_that_go_after_a_time(void)
{
	fzn_message_term_t t[2];
	size_t was;

	setup_standing();
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 1u, "before it"), "fixture: a line before");
	clock_ms += 1000u;
	t[0].since = clock_ms;
	t[0].seconds = 86400u;
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 2u, "fzn:fade/86400"), "fixture: this user's word");
	clock_ms += 1000u;
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 3u, "mine sent")
	              && write_line(&A, X, FZN_MESSAGE_OUT, 4u, "mine unsent") && write_line(&A, X, FZN_MESSAGE_IN, 5u, "theirs")
	              && mark(&A, X, FZN_MESSAGE_OUT, 2u, FZN_MESSAGE_DELIVERED)
	              && mark(&A, X, FZN_MESSAGE_OUT, 3u, FZN_MESSAGE_DELIVERED),
	      "fixture: lines under it");
	both();
	was = served(&items_a);
	CHECK(all_of(&B, X) == 5u && faded_of(&A, t, 1u) == 0u, "a line went before its time");
	clock_ms += 86400000u - 1u;
	CHECK(faded_of(&A, t, 1u) == 0u, "a line went a moment before its time");
	clock_ms += 1u;
	CHECK(faded_of(&A, t, 1u) == 2u && !rows_hold(&A, "mine sent") && !rows_hold(&A, "theirs") && rows_hold(&A, "before it")
	              && rows_hold(&A, "mine unsent") && all_of(&A, X) == 3u && served(&items_a) == was - 2u && unread_of(&A) == 1u,
	      "lines past their time stayed, or one that was to stay went");
	/* THE OTHER DEVICE HAS THEM STILL, and gives none back. */
	exchange(&B, &items_b, &A);
	CHECK(all_of(&A, X) == 3u && !rows_hold(&A, "theirs"), "a line gone after its time came back from another device");
	/* A TERM HEARD OF ONLY NOW, when its lines are past it: a week's grace, in case it was
	 * said on a device that is somebody else's. */
	CHECK(faded_of(&B, t, 1u) == 0u && rows_hold(&B, "theirs"), "a term from the past erased at once");
	clock_ms += 7u * 86400000u - 1u;
	CHECK(faded_of(&B, t, 1u) == 0u, "a term from the past was not held a week");
	clock_ms += 1u;
	CHECK(faded_of(&B, t, 1u) == 2u && !rows_hold(&B, "theirs") && all_of(&B, X) == 3u, "nor carried out after it");
	/* THE LINE NEVER DELIVERED, a week past its day and no more. */
	CHECK(faded_of(&A, t, 1u) == 1u && !rows_hold(&A, "mine unsent") && all_of(&A, X) == 2u,
	      "a line nobody took stays for ever");
	/* A LINE A DAY AND MORE ON ITS WAY is there a day after it comes, though every line
	 * about it was looked through long ago; and one written once lines stay again stays. */
	t[1].since = clock_ms;
	t[1].seconds = 0u;
	CHECK(faded_of(&A, t, 2u) == 0u, "fixture: kept again");
	{
		uint8_t id[FZN_MESSAGE_ID_LEN];
		int written = 0;

		id_of(id, 6u);
		CHECK(fzn_messages_import(&A.m, X, FZN_MESSAGE_IN, id, t[0].since + 5u, "came late", 9u, &written) == FZN_MESSAGES_OK
		              && written && write_line(&A, X, FZN_MESSAGE_IN, 7u, "to stay"),
		      "fixture: a late line, and one to stay");
	}
	CHECK(faded_of(&A, t, 2u) == 0u && rows_hold(&A, "came late"), "a line late on its way went before anybody saw it");
	clock_ms += 86400000u;
	CHECK(faded_of(&A, t, 2u) == 1u && !rows_hold(&A, "came late") && rows_hold(&A, "to stay") && all_of(&A, X) == 3u,
	      "a late line did not go a day after it came, or one written after went");
}

/* ---- walks that go on while lines come ---------------------------------------------- */

/* A line of theirs stamped `ago` before now, given by its sender. */
static int came_late(device_t *d, uint8_t n, uint64_t ago, const char *text)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	int written = 0;

	id_of(id, n);
	return fzn_messages_import(&d->m, X, FZN_MESSAGE_IN, id, clock_ms - ago, text, strlen(text), &written) == FZN_MESSAGES_OK
	       && written;
}

/* A hundred and twenty lines, each a second after the last, cleared, and one step taken. */
static int cleared_part_way(void)
{
	uint64_t next = 0;
	int k, all = 1;

	setup_standing();
	for (k = 1; k <= 120; k++) {
		clock_ms += 1000u;
		all &= write_line(&A, X, FZN_MESSAGE_IN, (uint8_t)k, "before it");
	}
	clock_ms += 1000u;
	return all && fzn_messages_clear(&A.m, X, NULL, 0u) == FZN_MESSAGES_OK && fzn_messages_let_go_step(&A.m, &next) == 1
	       && rows_hold(&A, "before it");
}

/* sec 2159: A LINE THAT COMES WHILE A CLEAR IS BEING CARRIED OUT, at the end of the
 * conversation or in its written place among what was cleared: it is listed, and every
 * line that was cleared is erased. */
static void test_lines_that_come_while_a_clear_goes_on(void)
{
	CHECK(cleared_part_way() && write_line(&A, X, FZN_MESSAGE_IN, 200u, "a new line"), "fixture: a line amid a clear");
	steps(&A);
	CHECK(all_of(&A, X) == 1u && unread_of(&A) == 1u && list(&A, X, 0u, 4u) && is_line(0, 200u, FZN_MESSAGE_IN, "a new line")
	              && !rows_hold(&A, "before it"),
	      "a line that came while a conversation was being cleared is hidden for good");
	CHECK(cleared_part_way() && came_late(&A, 201u, 100500u, "a late line"), "fixture: a late line amid a clear");
	steps(&A);
	clock_ms += 30u * 86400000u;
	CHECK(steps(&A) == UINT64_MAX && !rows_hold(&A, "before it") && all_of(&A, X) == 1u && rows_hold(&A, "a late line"),
	      "a line cleared stayed in the store for ever, a late one having moved it past the walk");
	/* ABOVE WHAT IS STILL TO LOOK AT, among those looked at: listed as well. */
	CHECK(cleared_part_way() && came_late(&A, 202u, 1500u, "hardly late"), "fixture: one put in where the walk has been");
	steps(&A);
	CHECK(all_of(&A, X) == 1u && !rows_hold(&A, "before it"), "a line put in where a clear had been is not listed");
	/* ANOTHER CONVERSATION'S LINE moves nothing in this one. */
	CHECK(cleared_part_way() && write_line(&A, Y, FZN_MESSAGE_IN, 203u, "elsewhere"), "fixture: a line elsewhere");
	{
		uint8_t id[FZN_MESSAGE_ID_LEN];
		int written = 0;

		id_of(id, 204u);
		CHECK(fzn_messages_import(&A.m, Y, FZN_MESSAGE_IN, id, clock_ms - 5000u, "elsewhere, late", 15u, &written) == FZN_MESSAGES_OK
		              && written,
		      "fixture: a late one elsewhere");
	}
	steps(&A);
	CHECK(all_of(&A, X) == 0u && write_line(&A, X, FZN_MESSAGE_IN, 205u, "since") && all_of(&A, X) == 1u && all_of(&A, Y) == 2u,
	      "a late line elsewhere moved a clear's walk");
}

/* sec 2159: CLEARED EVERY DAY for forty days: the other device erases what each clear let
 * go a week after THAT clear, and what a later one let go not sooner. */
static void test_a_conversation_cleared_every_day(void)
{
	char text[32];
	int k, all = 1, kept = 1, went = 1;
	size_t undone = 0;

	setup_standing();
	for (k = 0; k < 40; k++) {
		snprintf(text, sizeof(text), "words of day %03d", k);
		all &= write_line(&A, X, FZN_MESSAGE_IN, (uint8_t)(k + 1), text) && fzn_messages_clear(&A.m, X, NULL, 0u) == FZN_MESSAGES_OK;
		both();
		steps(&A);
		steps(&B);
		all &= all_of(&A, X) == 0u && all_of(&B, X) == 0u && !rows_hold(&A, "words of day");
		kept &= rows_hold(&B, text);
		if (k >= 1) {
			snprintf(text, sizeof(text), "words of day %03d", k > 6 ? k - 6 : 0);
			kept &= rows_hold(&B, text);
		}
		if (k >= 7) {
			snprintf(text, sizeof(text), "words of day %03d", k - 7);
			went &= !rows_hold(&B, text);
		}
		clock_ms += 86400000u;
	}
	CHECK(all, "fixture: a line and a clear a day");
	CHECK(went, "a conversation cleared every day is never erased on the other device");
	CHECK(kept, "what a clear let go was erased on another device before its week was over");
	/* EACH IS SAID BY THE LAST once that is carried out: they do not gather. */
	CHECK(rows_in(&A.store, FZN_PERSIST_MESSAGE_LETGO) == 4u, "clears of one conversation gather at the device that made them");
	/* NOW B LEARNS THAT A IS SOMEBODY ELSE'S: the week's come back, and of those erased
	 * before not even that they were. */
	CHECK(fzn_messages_let_go_undo(&B.m, A.pub, &undone) == FZN_MESSAGES_OK && undone >= 6u && all_of(&B, X) == undone,
	      "a lost device's clears brought back lines that were erased long ago, empty");
	steps(&B);
	clock_ms += 30u * 86400000u;
	steps(&B);
	CHECK(all_of(&B, X) == undone && list(&B, X, 0u, 1u) && is_line(0, 40u, FZN_MESSAGE_IN, "words of day 039"),
	      "what was brought back went after all");
	/* CARRIED OUT TO THE LAST, on another run: one is left of forty. */
	setup_standing();
	for (k = 0; k < 10; k++) {
		all &= write_line(&A, X, FZN_MESSAGE_IN, (uint8_t)(k + 1), "every day") && fzn_messages_clear(&A.m, X, NULL, 0u) == FZN_MESSAGES_OK;
		both();
		steps(&A);
		steps(&B);
		clock_ms += 86400000u;
	}
	clock_ms += 8u * 86400000u;
	CHECK(all && steps(&B) == UINT64_MAX && !rows_hold(&B, "every day") && set_aside(&items_b) == 0u
	              && rows_in(&B.store, FZN_PERSIST_MESSAGE_LETGO) == 4u && served(&items_b) == 1u,
	      "clears of one conversation gather at the other device");
}

/* A LINE CLEARED AT ONE DEVICE BEFORE THE OTHER HAD IT, by the clear's item and then the
 * line's: known there as let go, and still when a later clear has taken that one's place;
 * and once the clear is undone, taken from its sender. */
static void test_a_line_cleared_before_it_came(void)
{
	size_t undone = 0;
	uint8_t id[FZN_MESSAGE_ID_LEN];
	int k;

	id_of(id, 1u);
	for (k = 0; k < 2; k++) {
		setup_standing();
		CHECK(write_line(&A, X, FZN_MESSAGE_IN, 1u, "twice") && fzn_messages_clear(&A.m, X, NULL, 0u) == FZN_MESSAGES_OK
		              && items_a.i[0].used && items_a.i[1].used,
		      "fixture: a line cleared, both to be handed on");
		journal_cut();
		items_a.i[0].used = 0;
		exchange(&A, &items_a, &B);
		items_a.i[0].used = 1;
		exchange(&A, &items_a, &B);
		steps(&B);
		CHECK(fzn_messages_let_go_is(&B.m, X, FZN_MESSAGE_IN, id) && all_of(&B, X) == 0u, "a line cleared before it came was kept");
		if (k == 0) {
			clock_ms += 1000u;
			CHECK(fzn_messages_clear(&A.m, X, NULL, 0u) == FZN_MESSAGES_OK, "fixture: cleared again");
			exchange(&A, &items_a, &B);
			/* AND THE LINE AFTER IT, which is the record it names (sec 2184). */
			exchange(&A, &items_a, &B);
			clock_ms += 8u * 86400000u;
			steps(&B);
			CHECK(rows_in(&B.store, FZN_PERSIST_MESSAGE_LETGO) == 4u && fzn_messages_let_go_is(&B.m, X, FZN_MESSAGE_IN, id)
			              && !came_late(&B, 1u, 0u, "twice") && all_of(&B, X) == 0u,
			      "a line an earlier clear let go came back once a later one had taken its place");
		} else
			CHECK(fzn_messages_let_go_undo(&B.m, A.pub, &undone) == FZN_MESSAGES_OK && undone == 1u
			              && !fzn_messages_let_go_is(&B.m, X, FZN_MESSAGE_IN, id) && came_late(&B, 1u, 0u, "twice")
			              && all_of(&B, X) == 1u,
			      "a line a lost device cleared is not taken from its sender once that is undone");
	}
}

/* sec 2160: THE EDITS OF A LINE PAST ITS TIME GO WITH IT, whoever's, though their own hour
 * is not up; in a group by the id the others name it by; one that comes while the line is
 * going says nothing. */
static void test_a_line_past_its_time_takes_its_edits(void)
{
	fzn_message_term_t t[1];
	size_t gone = 0;
	int r;

	setup_standing();
	A.m.shared_id = shared_in_y;
	t[0].since = clock_ms;
	t[0].seconds = 3600u;
	CHECK(faded_of(&A, t, 1u) == 0u && write_line(&A, X, FZN_MESSAGE_IN, 1u, "first words"), "fixture: a line for an hour");
	clock_ms += 30u * 60000u;
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 2u, "another"), "fixture: another half an hour on");
	clock_ms += 20u * 60000u;
	CHECK(write_edit(&A, X, FZN_MESSAGE_IN, 3u, 1u, "changed words") && write_edit(&A, X, FZN_MESSAGE_IN, 4u, 2u, "of another"),
	      "fixture: both changed");
	clock_ms += 10u * 60000u;
	CHECK(faded_of(&A, t, 1u) == 1u && all_of(&A, X) == 2u && !listed(&A, X, "changed words", 3u) && listed(&A, X, "of another", 0u),
	      "a line's new words were listed once the line had gone");
	steps(&A);
	CHECK(!rows_hold(&A, "changed words") && rows_hold(&A, "of another") && served(&items_a) == 2u,
	      "a line's new words stayed in the store once the line had gone");
	/* ONE THAT COMES BETWEEN TWO PIECES. */
	clock_ms += 30u * 60000u;
	CHECK((r = fzn_messages_fade(&A.m, X, t, 1u, &gone)) == 1 && write_edit(&A, X, FZN_MESSAGE_IN, 5u, 2u, "at the last moment")
	              && !rows_hold(&A, "at the last moment") && faded_of(&A, t, 1u) == 1u && !listed(&A, X, "at the last", 99u),
	      "an edit that came while its line was going was kept");
	steps(&A);
	/* IN A GROUP, where the others name this user's line by another id. */
	{
		uint8_t id[FZN_MESSAGE_ID_LEN], named[FZN_MESSAGE_ID_LEN];
		char text[FZN_MESSAGE_TEXT_MAX + 1u];
		size_t len, i, all = 0;

		id_of(id, 6u);
		for (i = 0; i < FZN_MESSAGE_ID_LEN; i++)
			named[i] = id[i] ^ 0x80u;
		CHECK(fzn_messages_fade(&A.m, Y, t, 1u, &gone) == 0 && write_line(&A, Y, FZN_MESSAGE_OUT, 6u, "to a group") && mark(&A, Y, FZN_MESSAGE_OUT, 6u, FZN_MESSAGE_DELIVERED),
		      "fixture: a line in a group");
		clock_ms += 50u * 60000u;
		len = fzn_message_edit_write(named, "to a group, changed", 19u, text, sizeof(text));
		id_of(id, 7u);
		CHECK(len && fzn_messages_write(&A.m, Y, FZN_MESSAGE_OUT, id, clock_ms, text, len) == FZN_MESSAGES_OK
		              && mark(&A, Y, FZN_MESSAGE_OUT, 7u, FZN_MESSAGE_DELIVERED),
		      "fixture: changed there");
		clock_ms += 10u * 60000u;
		while ((r = fzn_messages_fade(&A.m, Y, t, 1u, &gone)) == 1)
			all += gone;
		CHECK(r == 0 && all + gone == 1u && all_of(&A, Y) == 0u, "a group's line went and left its new words listed");
		steps(&A);
		CHECK(!rows_hold(&A, "to a group"), "nor were they erased");
	}
}

/* sec 2159: BUILT AGAIN FROM THE JOURNAL, a cleared conversation lists what came since. */
static void test_a_reindex_after_a_clear(void)
{
	size_t marks = 0;
	int k, all = 1;

	setup_standing();
	for (k = 1; k <= 10; k++)
		all &= write_line(&A, X, FZN_MESSAGE_IN, (uint8_t)k, "before it");
	all &= fzn_messages_clear(&A.m, X, NULL, 0u) == FZN_MESSAGES_OK;
	steps(&A);
	all &= write_line(&A, X, FZN_MESSAGE_IN, 11u, "after it");
	CHECK(all && all_of(&A, X) == 1u, "fixture: one since a clear");
	CHECK(fzn_messages_reindex(&A.m, &marks) == FZN_MESSAGES_OK && all_of(&A, X) == 1u && unread_of(&A) == 1u,
	      "a conversation built again hides what came since it was cleared");
	/* AND AMID THE CLEAR, whose walk was over the old index. */
	CHECK(cleared_part_way() && write_line(&A, X, FZN_MESSAGE_IN, 200u, "a new line")
	              && fzn_messages_reindex(&A.m, &marks) == FZN_MESSAGES_OK,
	      "fixture: built again amid a clear");
	steps(&A);
	CHECK(all_of(&A, X) == 1u, "a clear gone on with over an index built again hides what came since");
}

/* WHAT EACH SIDE SAID by a line is kept, the latest by its stamp; and more lines than a
 * piece takes, with the store failing at every place in turn, all go in the end and the
 * others stay. */
/* THE LINE PINNED is line `n` of `direction`, or none where `n` is 0. */
static int pinned_is(device_t *d, const uint8_t *contact, uint8_t direction, uint8_t n)
{
	uint8_t id[FZN_MESSAGE_ID_LEN], want[FZN_MESSAGE_ID_LEN], named[FZN_MESSAGE_ID_LEN], way = 0;
	uint64_t at = 0;

	id_of(want, n);
	if (!fzn_messages_pinned(&d->m, contact, &way, id, named, &at))
		return n == 0u;
	/* AS THE REST KNOW IT, this user's own of a group by another. */
	if (contact == Y && way == FZN_MESSAGE_OUT)
		id_of(want, (uint8_t)(n ^ 0x80u));
	if (memcmp(named, want, sizeof(named)) != 0)
		return 0;
	id_of(want, n);
	return n && way == direction && memcmp(id, want, sizeof(id)) == 0 && at > 0u;
}

/* A word pinning line `n`, or none, of `direction`, its own id `own`. */
static int write_pin(device_t *d, const uint8_t *contact, uint8_t direction, uint8_t own, uint8_t n)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	char text[64];

	id_of(id, n);
	return fzn_message_pin_write(n ? id : NULL, text, sizeof(text)) && write_line(d, contact, direction, own, text);
}

/* sec 2277: THE NEWEST WORD of either side says which line is pinned, however late it comes;
 * one before the line it names waits for it; and a line gone is pinned no more. */
static void test_a_line_pinned(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	char text[64];
	uint64_t first;
	int written = 0;
	size_t n;

	setup_standing();
	A.m.shared_id = shared_in_y;
	CHECK(pinned_is(&A, X, 0u, 0u), "a line was pinned before anybody pinned one");
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 1u, "at six by the bridge") && write_line(&A, X, FZN_MESSAGE_OUT, 2u, "the address"),
	      "fixture: two lines");
	clock_ms += 1000u;
	first = clock_ms;
	CHECK(write_pin(&A, X, FZN_MESSAGE_IN, 3u, 2u) && pinned_is(&A, X, FZN_MESSAGE_OUT, 2u), "what the other side pinned is not pinned");
	clock_ms += 1000u;
	CHECK(write_pin(&A, X, FZN_MESSAGE_OUT, 4u, 1u) && pinned_is(&A, X, FZN_MESSAGE_IN, 1u), "a later word did not stand");
	/* AN EARLIER ONE COME LATE, and one stamped years ahead. */
	id_of(id, 2u);
	n = fzn_message_pin_write(id, text, sizeof(text));
	id_of(id, 5u);
	CHECK(fzn_messages_import(&A.m, X, FZN_MESSAGE_IN, id, first + 500u, text, n, &written) == FZN_MESSAGES_OK && written
	              && pinned_is(&A, X, FZN_MESSAGE_IN, 1u),
	      "an earlier word come late stood over a later one");
	id_of(id, 6u);
	CHECK(fzn_messages_import(&A.m, X, FZN_MESSAGE_IN, id, clock_ms + FZN_MESSAGE_AHEAD_MAX_MS + 1000u, text, n, &written)
	                      == FZN_MESSAGES_OK
	              && written && pinned_is(&A, X, FZN_MESSAGE_IN, 1u),
	      "a word of a time not come yet pinned a line");
	/* FROM A DEVICE OF THIS USER'S TAKEN OUT, sec 2295, told back by the contact: marked so
	 * before it is kept, and not their word. */
	clock_ms += 1000u;
	CHECK(mark(&A, X, FZN_MESSAGE_OUT, 20u, FZN_MESSAGE_TAKEN_OUT) && write_pin(&A, X, FZN_MESSAGE_OUT, 20u, 2u)
	              && pinned_is(&A, X, FZN_MESSAGE_IN, 1u),
	      "a device taken out pinned a line");
	/* ONE BEFORE ITS LINE, sought in vain till the line is here. */
	clock_ms += 1000u;
	CHECK(write_pin(&A, X, FZN_MESSAGE_IN, 7u, 8u) && pinned_is(&A, X, 0u, 0u) && pinned_is(&A, X, 0u, 0u),
	      "a line not here was pinned, or the one before it still was");
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 8u, "come after its pin") && pinned_is(&A, X, FZN_MESSAGE_IN, 8u),
	      "a line come after the word that pins it was not pinned");
	id_of(id, 8u);
	CHECK(fzn_messages_let_go(&A.m, X, FZN_MESSAGE_IN, id) == FZN_MESSAGES_OK && pinned_is(&A, X, 0u, 0u),
	      "a line let go of was still pinned");
	clock_ms += 1000u;
	CHECK(write_pin(&A, X, FZN_MESSAGE_OUT, 9u, 2u) && pinned_is(&A, X, FZN_MESSAGE_OUT, 2u)
	              && mark(&A, X, FZN_MESSAGE_OUT, 2u, FZN_MESSAGE_UNSENT) && pinned_is(&A, X, 0u, 0u),
	      "a line taken back was still pinned");
	clock_ms += 1000u;
	CHECK(write_pin(&A, X, FZN_MESSAGE_OUT, 10u, 1u) && pinned_is(&A, X, FZN_MESSAGE_IN, 1u), "fixture: pinned again");
	clock_ms += 1000u;
	CHECK(write_pin(&A, X, FZN_MESSAGE_IN, 11u, 0u) && pinned_is(&A, X, 0u, 0u), "a line unpinned was still pinned");
	/* IN A GROUP this user's line goes by another id to the rest; no other conversation's. */
	CHECK(write_line(&A, Y, FZN_MESSAGE_OUT, 12u, "ours") && write_pin(&A, Y, FZN_MESSAGE_IN, 13u, 12u ^ 0x80u)
	              && pinned_is(&A, Y, FZN_MESSAGE_OUT, 12u) && pinned_is(&A, X, 0u, 0u),
	      "a member's pin of this user's line was not found by the id the group knows it by");
	A.m.shared_id = NULL;
	CHECK(pinned_is(&A, Y, FZN_MESSAGE_OUT, 12u), "a line once found was sought through the conversation again");
}

static void test_a_fade_is_heard_and_gone_on_with(void)
{
	fzn_message_term_t t[1];
	uint8_t id[FZN_MESSAGE_ID_LEN];
	uint64_t theirs_at = 0, ours_at = 0, first;
	uint32_t theirs = 9u, ours = 9u;
	size_t gone = 0, k;
	int written = 0, pieces = 0, r;

	setup_standing();
	fzn_messages_fade_said(&A.m, X, &theirs, &theirs_at, &ours, &ours_at);
	CHECK(!theirs && !theirs_at && !ours && !ours_at, "a side that said nothing had said something");
	first = clock_ms;
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 1u, "fzn:fade/3600"), "fixture: they say an hour");
	id_of(id, 2u);
	CHECK(fzn_messages_import(&A.m, X, FZN_MESSAGE_IN, id, first - 50u, "fzn:fade/86400", 14u, &written) == FZN_MESSAGES_OK
	              && write_line(&A, X, FZN_MESSAGE_OUT, 3u, "fzn:fade/604800"),
	      "fixture: an older word of theirs late, and this user's");
	fzn_messages_fade_said(&A.m, X, &theirs, &theirs_at, &ours, &ours_at);
	CHECK(theirs == 3600u && theirs_at == first && ours == 604800u && ours_at == first,
	      "what a side last said of its lines was not kept");
	/* ONE STAMPED DAYS AHEAD, sec 2203, stands over nothing said since. */
	id_of(id, 4u);
	CHECK(fzn_messages_import(&A.m, X, FZN_MESSAGE_IN, id, clock_ms + FZN_MESSAGE_AHEAD_MAX_MS + 1000u, "fzn:fade/60", 11u,
	                          &written) == FZN_MESSAGES_OK
	              && written,
	      "fixture: a word of theirs of a time not come yet");
	fzn_messages_fade_said(&A.m, X, &theirs, &theirs_at, &ours, &ours_at);
	CHECK(theirs == 3600u && theirs_at == first, "a word stamped days ahead stands over what they say now");
	/* NOTHING GOES BY ANOTHER'S WORD: no terms, no lines gone. */
	CHECK(fzn_messages_fade(&A.m, X, t, 0u, &gone) == -1, "lines were let go by no terms of this user's");
	setup_standing();
	A.store_ops.load = deep_load;
	A.store_ops.save = deep_save;
	A.store_ops.list = NULL;
	A.store_ops.remove = deep_remove;
	A.store_ops.ctx = &deep;
	deep_clear();
	t[0].since = clock_ms;
	t[0].seconds = 3600u;
	CHECK(faded_of(&A, t, 1u) == 0u, "fixture: seen at once");
	for (k = 0; k < 600u; k++) {
		memset(id, 0, sizeof(id));
		id[0] = (uint8_t)(k >> 8);
		id[1] = (uint8_t)k;
		id[2] = 1u;
		if (fzn_messages_import(&A.m, X, FZN_MESSAGE_IN, id, clock_ms + k, "one of many", 11u, &written)
		    != FZN_MESSAGES_OK)
			break;
	}
	CHECK(k == 600u && all_of(&A, X) == 600u, "fixture: six hundred lines");
	clock_ms += 3600000u + 300u;
	while ((r = fzn_messages_fade(&A.m, X, t, 1u, &gone)) == 1 && pieces < 1000)
		pieces++;
	CHECK(r == 0 && pieces >= 1 && all_of(&A, X) == 299u, "lines of the same hour did not go each at its own time");
	clock_ms += 300u;
	CHECK(faded_of(&A, t, 1u) == 299u && all_of(&A, X) == 0u && !served(&items_a),
	      "not every line went in the end");
	deep_clear();
}

/* A MONTH'S ITEMS GONE THROUGH IN PARTS, sec 2170, for one line let go and for lines past
 * their time: no step judges more than a part, another host's copy given between two of
 * them is not taken, and it all ends as in one go. */
static void test_items_go_in_parts(void)
{
	fzn_message_term_t t = { 0 };
	size_t gone = 0, most = 0, total = 0, was;
	uint64_t next = 0;
	int k, r = 1, all = 1;

	setup_two();
	ops_a.sweep_part = ops_b.sweep_part = it_sweep_part;
	for (k = 1; k <= 30; k++)
		all &= write_line(&A, X, FZN_MESSAGE_IN, (uint8_t)k, k == 7 ? "secret words" : "one of many");
	both();
	CHECK(all && served(&items_a) == 30u && served(&items_b) == 30u && let_go_n(&A, FZN_MESSAGE_IN, 7u), "fixture: thirty lines, one let go");
	for (k = 0, part_judged = 0; k < 2000 && fzn_messages_let_go_step(&A.m, &next); k++) {
		if (part_judged > most)
			most = part_judged;
		total += part_judged;
		part_judged = 0;
		exchange(&B, &items_b, &A);
	}
	CHECK(most == 2u && total == 31u && served(&items_a) == 30u && all_of(&A, X) == 29u && !rows_hold(&A, "secret"),
	      "one line let go judged its whole month in one step, or not all of it, or came back meanwhile");
	/* THE OTHER HOST sets it aside, then lets it go after the week. */
	both();
	steps(&B);
	CHECK(served(&items_b) == 30u && set_aside(&items_b) == 1u && rows_hold(&B, "secret"), "a line let go elsewhere was not set aside in parts");
	clock_ms += 8u * 86400000u;
	steps(&B);
	CHECK(served(&items_b) == 30u && set_aside(&items_b) == 0u && !rows_hold(&B, "secret"), "nor erased in parts after its week");
	/* AND BY TIME: B, whose own have not gone, gives its copies at every step. */
	setup_two();
	t.since = clock_ms;
	t.seconds = 3600u;
	CHECK(faded_of(&A, &t, 1u) == 0u, "fixture: the hour seen at once");
	for (k = 1; k <= 60; k++)
		all &= write_line(&A, X, FZN_MESSAGE_IN, (uint8_t)k, "one of many");
	both();
	clock_ms += 3600000u + 1u;
	for (k = 0, most = 0, part_judged = 0, was = all_of(&A, X); k < 2000 && r == 1; k++) {
		r = fzn_messages_fade(&A.m, X, &t, 1u, &gone);
		if (part_judged > most)
			most = part_judged;
		part_judged = 0;
		all &= gone <= 48u;
		exchange(&B, &items_b, &A);
	}
	CHECK(all && r == 0 && was == 60u && most == 2u && all_of(&A, X) == 0u && !rows_hold(&A, "one of many") && served(&items_a) == 0u,
	      "lines past their time judged a whole month in one step, or one came back while they went");
	ops_a.sweep_part = ops_b.sweep_part = NULL;
}

/* THE LINES SINCE ONE TIME, sec 2168: each of another's read once, oldest first, until one
 * is wanted; that one asked of again at the next, and passed once it is let go; a line
 * that comes late, below what was looked at, not missed. */
static size_t said_read;
static int said_wants(void *ctx, const char *text, size_t len)
{
	said_read++;
	return len == strlen(ctx) && memcmp(text, ctx, len) == 0;
}

static int said_since(fzn_messages_from_t *from, const char *what)
{
	int found = 9, left = 9;

	said_read = 0;
	return fzn_messages_said_after(&A.m, X, from, 3u, said_wants, (void *)(uintptr_t)what, &found, &left) == FZN_MESSAGES_OK
	               && !left
	               ? found
	               : 99;
}

static void test_said_after(void)
{
	const uint64_t was = clock_ms;
	fzn_messages_from_t from = { 0 };
	uint8_t id[FZN_MESSAGE_ID_LEN];
	uint64_t at = 0;
	int written = 0;

	setup_standing();
	from.after = clock_ms;
	CHECK(said_since(&from, "nabs") == 0 && said_read == 0u, "a line was read where there is none");
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 1u, "nabs"), "fixture: at the time itself");
	clock_ms += 10u;
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 2u, "nabs") && write_line(&A, X, FZN_MESSAGE_IN, 3u, "ab")
	              && write_line(&A, X, FZN_MESSAGE_IN, 4u, "other") && said_since(&from, "nabs") == 0 && said_read == 1u,
	      "a line at the time, one's own or one too short was asked of, or the one after was not");
	CHECK(said_since(&from, "nabs") == 0 && said_read == 0u, "lines looked at were read again");
	clock_ms += 10u;
	id_of(id, 5u);
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 5u, "nabs") && write_line(&A, X, FZN_MESSAGE_IN, 6u, "later")
	              && said_since(&from, "nabs") == 1 && said_read == 1u && said_since(&from, "nabs") == 1 && said_read == 1u
	              && fzn_messages_read_up_to(&A.m, X, id) == FZN_MESSAGES_OK && said_since(&from, "nabs") == 1,
	      "the line wanted was not found, not at once the next time, or no more once it was read");
	CHECK(let_go_n(&A, FZN_MESSAGE_IN, 5u) && said_since(&from, "nabs") == 0 && said_read == 1u, "the line wanted was let go and still found");
	id_of(id, 7u);
	CHECK(fzn_messages_import(&A.m, X, FZN_MESSAGE_IN, id, from.after + 5u, "nabs", 4u, &written) == FZN_MESSAGES_OK && written
	              && said_since(&from, "nabs") == 1,
	      "a line that came late, under those looked at, was missed");
	memset(&from, 0, sizeof(from));
	from.after = clock_ms;
	CHECK(said_since(&from, "nabs") == 0 && said_read == 0u, "a line before the time was asked of");
	/* WHAT WAS LET GO IS NOT SAID, sec 2180: a host it never came to has no other answer, and
	 * put away and then cleared, a conversation has nothing newer than it had. */
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 8u, "older") && ++clock_ms && write_line(&A, X, FZN_MESSAGE_IN, 9u, "newest")
	              && fzn_messages_said_at(&A.m, X, &at) == FZN_MESSAGES_OK && at == clock_ms && let_go_n(&A, FZN_MESSAGE_IN, 9u)
	              && fzn_messages_said_at(&A.m, X, &at) == FZN_MESSAGES_OK && at == clock_ms - 1u,
	      "a line let go was still the last thing said");
	/* A LINE WHOSE KEY COMES AFTER IT, sec 2209, passed by sealed: looked at once the key
	 * is here, and no line again and again for one that never comes. */
	memset(&from, 0, sizeof(from));
	from.after = clock_ms;
	clock_ms += 10u;
	CHECK(write_line(&B, X, FZN_MESSAGE_IN, 20u, "nabs"), "fixture: a line at B");
	sync_a();
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 21u, "later") && said_since(&from, "nabs") == 0 && said_read == 1u
	              && said_since(&from, "nabs") == 0 && said_read == 0u,
	      "fixture: passed by without its key");
	keys_b_to_a();
	CHECK(said_since(&from, "nabs") == 1, "a line whose key came after it was looked past is never looked at");
	CHECK(fzn_messages_clear(&A.m, X, NULL, 0u) == FZN_MESSAGES_OK && all_of(&A, X) == 0u
	              && fzn_messages_said_at(&A.m, X, &at) == FZN_MESSAGES_OK && at == 0u,
	      "a conversation cleared had something said in it");
	clock_ms = was;
}

/* WHAT IS UNREAD, where lines went: deleted, cleared or faded, sec 2156. The line
 * this user had read to goes like any other, and what they read before it is not
 * new again for that. */
static void test_the_unread_without_lines_let_go(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	fzn_message_term_t t = { 0 };

	setup_two();
	id_of(id, 2u);
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 1u, "read") && write_line(&A, X, FZN_MESSAGE_IN, 2u, "read to")
	              && write_line(&A, X, FZN_MESSAGE_IN, 3u, "new") && write_line(&A, X, FZN_MESSAGE_IN, 4u, "newer")
	              && fzn_messages_read_up_to(&A.m, X, id) == FZN_MESSAGES_OK && unread_of(&A) == 2u,
	      "fixture: read to the second of four");
	CHECK(let_go_n(&A, FZN_MESSAGE_IN, 2u) && unread_of(&A) == 2u, "the line read to let go, what was read before it was new again");
	steps(&A);
	CHECK(unread_of(&A) == 2u && let_go_n(&A, FZN_MESSAGE_IN, 3u) && unread_of(&A) == 1u,
	      "the line read to erased, what was read before it was new again, or a line let go was counted");
	CHECK(fzn_messages_clear(&A.m, X, NULL, 0u) == FZN_MESSAGES_OK && unread_of(&A) == 0u
	              && write_line(&A, X, FZN_MESSAGE_IN, 5u, "after it") && unread_of(&A) == 1u,
	      "a cleared conversation had lines unread, or one after it was not");
	steps(&A);
	t.since = clock_ms;
	t.seconds = 86400u;
	id_of(id, 6u);
	CHECK(unread_of(&A) == 1u && write_line(&A, X, FZN_MESSAGE_IN, 6u, "for a day")
	              && fzn_messages_read_up_to(&A.m, X, id) == FZN_MESSAGES_OK && faded_of(&A, &t, 1u) == 0u,
	      "fixture: read to a line that stays a day");
	clock_ms += 43200000u;
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 7u, "half a day on"), "fixture: a later one");
	clock_ms += 43200000u;
	CHECK(faded_of(&A, &t, 1u) >= 1u && !rows_hold(&A, "for a day") && rows_hold(&A, "half a day on") && unread_of(&A) == 1u,
	      "the line read to faded away, what was read before it was new again");
}

/* ---- lines kept, sec 2185 --------------------------------------------------------- */

static size_t slip_stands, slip_ends;
static char slip_text[FZN_MESSAGE_TEXT_MAX + 1u];

static void slip_told(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t what, uint8_t direction,
                      const uint8_t id[FZN_MESSAGE_ID_LEN], const uint8_t *text, size_t len, int stands)
{
	(void)ctx;
	(void)contact;
	(void)what;
	(void)direction;
	(void)id;
	slip_stands += stands != 0;
	slip_ends += stands == 0;
	memcpy(slip_text, text, len);
	slip_text[len] = '\0';
}

static int keep_n(device_t *d, const uint8_t *contact, uint8_t direction, uint8_t n, const char *text)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];

	id_of(id, n);
	return fzn_messages_keep(&d->m, contact, direction, id, NULL, text, strlen(text)) == FZN_MESSAGES_OK;
}

static int drop_n(device_t *d, const uint8_t *contact, uint8_t direction, uint8_t n)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];

	id_of(id, n);
	return fzn_messages_keep_no_more(&d->m, contact, direction, id) == FZN_MESSAGES_OK;
}

/* The lines `d` keeps, newest kept first, by their numbers: "3 1 ". */
static const char *kept_of(device_t *d)
{
	static char out[256];
	size_t n = 0, i, at = 0;
	const fzn_message_slip_t *k = fzn_messages_slip_list(&d->m, FZN_MESSAGE_SLIP_KEPT, &n);

	out[0] = '\0';
	for (i = 0; i < n && at + 8u < sizeof(out); i++)
		at += (size_t)snprintf(out + at, sizeof(out) - at, "%u%s ", k[i].id[0], k[i].opened ? "" : "?");
	return out;
}

/* What `d`'s kept copy of line `n` of `contact`'s says, "" for none. */
static const char *kept_says(device_t *d, const uint8_t *contact, uint8_t direction, uint8_t n)
{
	static char out[FZN_MESSAGE_TEXT_MAX + 1u];
	uint8_t id[FZN_MESSAGE_ID_LEN];
	fzn_message_slip_t k;

	id_of(id, n);
	memset(out, 0, sizeof(out));
	(void)fzn_messages_slip_get(&d->m, FZN_MESSAGE_SLIP_KEPT, contact, direction, id, &k, out);
	return out;
}

static void keys_across(void)
{
	uint8_t key[FZN_CONVERSATION_KEY_LEN];
	const uint8_t *c[2] = { X, Y };
	size_t i;

	for (i = 0; i < 2u; i++) {
		if (fzn_messages_key_get(&A.m, c[i], FZN_MESSAGE_SLIP_EPOCH, A.pub, 0u, key))
			(void)fzn_messages_key_take(&B.m, c[i], FZN_MESSAGE_SLIP_EPOCH, A.pub, key, NULL);
		if (fzn_messages_key_get(&B.m, c[i], FZN_MESSAGE_SLIP_EPOCH, B.pub, 0u, key))
			(void)fzn_messages_key_take(&A.m, c[i], FZN_MESSAGE_SLIP_EPOCH, B.pub, key, NULL);
	}
}

static void test_lines_kept(void)
{
	static char longest[FZN_MESSAGE_TEXT_MAX + 1u];
	uint8_t id[FZN_MESSAGE_ID_LEN];
	fzn_message_slip_t k;
	fzn_retain_rule_t rule = rule_of("prune messages age 60d");
	size_t undone = 0, waits = 0;
	int waiting = 0, wanted = 0;
	uint32_t epoch = 9u;
	uint8_t contact[FZN_PUBKEY_LEN];
	size_t i;

	setup_two();
	A.m.on_slip = B.m.on_slip = slip_told;
	slip_stands = slip_ends = 0;
	memset(longest, 'w', FZN_MESSAGE_TEXT_MAX);
	CHECK(write_in(&A, 678u, X, 1u, "the door code") && write_in(&A, 678u, Y, 2u, "the other") && write_in(&A, 678u, X, 3u, longest)
	              && write_in(&A, 680u, X, 4u, "newer"),
	      "fixture: lines of two people");
	clock_ms = OCTOBER_2026;
	both();
	CHECK(!strcmp(kept_of(&A), "") && keep_n(&A, X, FZN_MESSAGE_OUT, 1u, "the door code") && ++clock_ms
	              && keep_n(&A, Y, FZN_MESSAGE_OUT, 2u, "the other") && ++clock_ms && keep_n(&A, X, FZN_MESSAGE_OUT, 3u, longest),
	      "lines were not kept");
	CHECK(!strcmp(kept_of(&A), "3 2 1 ") && !strcmp(kept_says(&A, X, FZN_MESSAGE_OUT, 1u), "the door code")
	              && !strcmp(kept_says(&A, X, FZN_MESSAGE_OUT, 3u), longest) && slip_stands == 3u,
	      "the lines kept are not listed newest kept first, or not with their words");
	id_of(id, 1u);
	CHECK(fzn_messages_slip_get(&A.m, FZN_MESSAGE_SLIP_KEPT, X, FZN_MESSAGE_OUT, id, &k, NULL) && k.epoch == 678u
	              && k.at == fzn_message_epoch_start(678u) + 9ull * 86400000u && k.written >= OCTOBER_2026,
	      "what is kept does not say when the line was written");
	/* SAID AGAIN, as a client asks again that had no answer: nothing more is said. */
	undone = served(&items_a);
	CHECK(keep_n(&A, X, FZN_MESSAGE_OUT, 1u, "the door code") && !strcmp(kept_of(&A), "3 2 1 ") && served(&items_a) == undone
	              && slip_stands == 3u,
	      "a line kept already was kept again");
	id_of(id, 66u);
	CHECK(fzn_messages_keep(&A.m, X, FZN_MESSAGE_OUT, id, NULL, "nothing", 7u) == FZN_MESSAGES_ERR_MALFORMED,
	      "a line never held was kept");

	/* THE OTHER DEVICE, by the journal: shells until the key comes, then their words. */
	sync_b();
	CHECK(!strcmp(kept_of(&B), "3? 2? 1? "), "the other device does not know what is kept");
	keys_across();
	CHECK(!strcmp(kept_of(&B), "3 2 1 ") && !strcmp(kept_says(&B, X, FZN_MESSAGE_OUT, 3u), longest),
	      "the key opened nothing of what is kept");

	/* A RULE LETS THE MONTH GO, and the lines kept stay, here and to be handed on. */
	CHECK(trim(&A, &rule, 1u) && readable(&A, X, 1u) == 0 && !strcmp(kept_of(&A), "3 2 1 ")
	              && !strcmp(kept_says(&A, X, FZN_MESSAGE_OUT, 1u), "the door code"),
	      "a rule let a line kept go");
	CHECK(fzn_messages_wanted(&A.m, &rule, 1u, OCTOBER_2026, X, FZN_MESSAGE_SLIP_EPOCH, &wanted) == FZN_MESSAGES_OK && wanted
	              && fzn_messages_wanted(&A.m, &rule, 1u, OCTOBER_2026, X, 678u, &wanted) == FZN_MESSAGES_OK && !wanted,
	      "what is kept is not asked for of others under a rule that lets its month go");

	/* A DEVICE NEW HERE, past the journal's window, by items alone. */
	device_up(&B, 0x22, 2u);
	memset(&items_b, 0, sizeof(items_b));
	B.m.items = &ops_b;
	B.m.on_slip = slip_told;
	for (i = 0; i < ITEMS; i++)
		if (items_a.i[i].used && items_a.i[i].epoch == FZN_MESSAGE_SLIP_EPOCH) {
			CHECK(fzn_messages_file(&B.m, items_a.i[i].bytes, items_a.i[i].len, contact, &epoch, &waiting) == FZN_MESSAGES_OK
			              && epoch == FZN_MESSAGE_SLIP_EPOCH,
			      "an item of a line kept was not filed under no month");
			waits += (size_t)waiting;
		}
	keys_across();
	CHECK(waits == 3u && !strcmp(kept_of(&B), "3 2 1 ") && !strcmp(kept_says(&B, Y, FZN_MESSAGE_OUT, 2u), "the other"),
	      "a device new here did not get the lines kept, with every word");

	/* LET GO: erased here, and out of what is handed on. */
	slip_ends = 0;
	CHECK(drop_n(&A, X, FZN_MESSAGE_OUT, 1u) && !strcmp(kept_of(&A), "3 2 ") && !rows_hold(&A, "the door code")
	              && slip_ends == 1u && !strcmp(slip_text, "the door code") && drop_n(&A, X, FZN_MESSAGE_OUT, 1u),
	      "a line let go is still kept, or its words are");
	/* AND A COPY FROM ONE THAT HAS NOT HEARD does not bring it back. */
	exchange(&B, &items_b, &A);
	CHECK(!strcmp(kept_of(&A), "3 2 "), "a line let go was kept again by another device's older copy");
	/* ELSEWHERE IT IS HIDDEN A WEEK first, as a line let go is, and a lost device's is undone. */
	exchange(&A, &items_a, &B);
	CHECK(!strcmp(kept_of(&B), "3 2 ") && rows_hold(&B, "the door code") && fzn_messages_slip_step(&B.m) == 0u,
	      "a line let go on another device is still listed, or was erased at once");
	CHECK(fzn_messages_let_go_undo(&B.m, A.pub, &undone) == FZN_MESSAGES_OK && undone == 1u && !strcmp(kept_of(&B), "3 2 1 "),
	      "what a lost device let go is not kept again");
	B.m.lost = lost_is;
	lost_key = A.pub;
	exchange(&A, &items_a, &B);
	CHECK(!strcmp(kept_of(&B), "3 2 1 "), "a lost device let a kept line go");
	B.m.lost = NULL;
	exchange(&A, &items_a, &B);
	clock_ms += 8u * 86400000u;
	CHECK(fzn_messages_slip_step(&B.m) == 1u && !rows_hold(&B, "the door code") && !strcmp(kept_of(&B), "3 2 ")
	              && served(&items_b) == served(&items_a),
	      "a line let go elsewhere was not erased after its week, or is still handed on");
}

/* WHAT ENDS A KEPT LINE AND WHAT DOES NOT: its sender, and this user letting the line go;
 * not a conversation cleared. */
static void test_what_ends_a_kept_line(void)
{
	static const fzn_message_term_t DAY = { 1000u, 86400u };
	uint8_t id[FZN_MESSAGE_ID_LEN];

	setup_two();
	A.m.on_slip = slip_told;
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 1u, "taken back later") && write_line(&A, X, FZN_MESSAGE_IN, 2u, "let go by hand")
	              && write_line(&A, X, FZN_MESSAGE_IN, 3u, "cleared around") && keep_n(&A, X, FZN_MESSAGE_IN, 1u, "taken back later")
	              && keep_n(&A, X, FZN_MESSAGE_IN, 2u, "let go by hand") && keep_n(&A, X, FZN_MESSAGE_IN, 3u, "cleared around"),
	      "fixture: three lines kept");
	both();
	keys_across();
	id_of(id, 1u);
	slip_ends = 0;
	CHECK(fzn_messages_unsend(&A.m, X, FZN_MESSAGE_IN, id) == FZN_MESSAGES_OK && !strcmp(kept_of(&A), "3 2 ")
	              && slip_ends == 1u && !strcmp(kept_says(&A, X, FZN_MESSAGE_IN, 1u), ""),
	      "a line its sender took back is still kept");
	/* KEPT AGAIN by a device that had not heard: nothing to keep. */
	id_of(id, 1u);
	clock_ms++;
	CHECK(fzn_messages_keep_no_more(&B.m, X, FZN_MESSAGE_IN, id) == FZN_MESSAGES_OK && ++clock_ms
	              && keep_n(&B, X, FZN_MESSAGE_IN, 1u, "taken back later") && !strcmp(kept_of(&B), "1 3 2 "),
	      "fixture: B keeps it anew, not having heard");
	exchange(&B, &items_b, &A);
	CHECK(!strcmp(kept_of(&A), "3 2 ") && !rows_hold(&A, "taken back later"), "a line taken back was kept again by another device");
	CHECK(served_words(&items_a, 2u) == 1u && let_go_n(&A, FZN_MESSAGE_IN, 2u) && !strcmp(kept_of(&A), "3 "),
	      "a line this user deleted is still kept");
	CHECK(served_words(&items_a, 2u) == 0u && served_words(&items_a, 3u) == 1u, "the words of a line kept no longer are handed on still");
	CHECK(fzn_messages_clear(&A.m, X, NULL, 0u) == FZN_MESSAGES_OK && list(&A, X, 0u, 8u) && count == 0u, "fixture: cleared");
	steps(&A);
	CHECK(!strcmp(kept_of(&A), "3 ") && !strcmp(kept_says(&A, X, FZN_MESSAGE_IN, 3u), "cleared around"),
	      "a conversation cleared took a line kept with it");
	/* CHANGED BY ITS SENDER: this device's copy says so too. */
	id_of(id, 3u);
	CHECK(fzn_messages_slip_say(&A.m, FZN_MESSAGE_SLIP_KEPT, X, FZN_MESSAGE_IN, id, (const uint8_t *)"in other words", 14u)
	              && !strcmp(kept_says(&A, X, FZN_MESSAGE_IN, 3u), "in other words") && !rows_hold(&A, "cleared around"),
	      "a kept line changed by its sender says its old words");
	/* THE LAST SAID STANDS, whichever is heard last. */
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 31u, "kept on both"), "fixture: a line");
	both();
	keys_across();
	CHECK(keep_n(&B, X, FZN_MESSAGE_IN, 31u, "said at B") && ++clock_ms && keep_n(&A, X, FZN_MESSAGE_IN, 31u, "said after at A"),
	      "fixture: two devices keep it, each as it reads there");
	exchange(&B, &items_b, &A);
	exchange(&A, &items_a, &B);
	keys_across();
	CHECK(!strcmp(kept_says(&A, X, FZN_MESSAGE_IN, 31u), "said after at A") && !strcmp(kept_says(&B, X, FZN_MESSAGE_IN, 31u), "said after at A"),
	      "of two devices' words for one line the one heard last stands");
	/* WHAT A LINE SAYS NOW, its answer's head kept, and what it says once changed too late. */
	{
		char now[FZN_MESSAGE_TEXT_MAX], first[128], want[128];
		uint8_t own[FZN_MESSAGE_ID_LEN];
		size_t len = 0;
		int n;

		id_of(id, 3u);
		n = snprintf(first, sizeof(first), "fzn:reply/%032d first words", 7);
		CHECK(n > 0 && write_line(&A, Y, FZN_MESSAGE_IN, 21u, first) && write_edit(&A, Y, FZN_MESSAGE_IN, 22u, 21u, "second words")
		              && write_edit(&A, Y, FZN_MESSAGE_OUT, 23u, 21u, "not its writer's"),
		      "fixture: an answer and its edit");
		clock_ms += 25u * 3600000u;
		CHECK(write_edit(&A, Y, FZN_MESSAGE_IN, 24u, 21u, "a day late"), "fixture: an edit past its time");
		id_of(id, 21u);
		(void)snprintf(want, sizeof(want), "fzn:reply/%032d second words", 7);
		CHECK(fzn_messages_line_now(&A.m, Y, FZN_MESSAGE_IN, id, NULL, NULL, own, now, &len) && len == strlen(want)
		              && !memcmp(now, want, len) && !memcmp(own, id, sizeof(own)),
		      "a line does not say what its writer last changed it to in time");
		id_of(id, 88u);
		CHECK(!fzn_messages_line_now(&A.m, Y, FZN_MESSAGE_IN, id, NULL, NULL, own, now, &len), "a line not here says something");
	}
	/* UNDER A TERM, sec 2160: said to be going, which is for the caller to refuse. */
	CHECK(write_line(&A, X, FZN_MESSAGE_OUT, 9u, "goes in a day"), "fixture: a line");
	id_of(id, 9u);
	CHECK(fzn_messages_fades(&A.m, X, &DAY, 1u, FZN_MESSAGE_OUT, id) && !fzn_messages_fades(&A.m, X, &DAY, 0u, FZN_MESSAGE_OUT, id),
	      "a line under a time was not said to go, or one under none was");
}

/* ---- lines sent at a time, sec 2186 ------------------------------------------------ */

static fzn_messages_err_t later_n(device_t *d, const uint8_t *contact, uint8_t n, uint64_t at, const char *text)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];

	id_of(id, n);
	return fzn_messages_later(&d->m, contact, id, at, text, strlen(text));
}

static int later_end_n(device_t *d, const uint8_t *contact, uint8_t n, uint8_t how)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];

	id_of(id, n);
	return fzn_messages_later_end(&d->m, contact, id, how) == FZN_MESSAGES_OK;
}

/* What waits at `d`, the first to go first: "2:the words " with "!4" after the number of one
 * not sent, how it ended. */
static const char *waits_at(device_t *d)
{
	static char out[1024];
	char text[FZN_MESSAGE_TEXT_MAX + 1u];
	size_t n = 0, i, at = 0;
	const fzn_message_slip_t *k = fzn_messages_slip_list(&d->m, FZN_MESSAGE_SLIP_LATER, &n);
	fzn_message_slip_t one;

	out[0] = '\0';
	for (i = 0; i < n; i++) {
		memset(text, 0, sizeof(text));
		if (fzn_messages_slip_get(&d->m, FZN_MESSAGE_SLIP_LATER, k[i].contact, k[i].direction, k[i].id, &one, text))
			at += (size_t)(one.state ? snprintf(out + at, sizeof(out) - at, "%u!%u:%s ", one.id[0], one.state, text)
			                         : snprintf(out + at, sizeof(out) - at, "%u:%s ", one.id[0], text));
	}
	return out;
}

/* How line `n` written for later stands at `d`, whatever became of it. */
static int stands_at(device_t *d, uint8_t n)
{
	size_t k = 0, i;
	const fzn_message_slip_t *h = fzn_messages_slip_heads(&d->m, &k);

	for (i = 0; i < k; i++)
		if (h[i].what == FZN_MESSAGE_SLIP_LATER && h[i].id[0] == n)
			return h[i].state;
	return -1;
}

static void test_lines_for_later(void)
{
	const uint64_t DUE = OCTOBER_2026 + 3600000u;
	size_t before_again;
	uint8_t id[FZN_MESSAGE_ID_LEN];

	setup_two();
	A.m.on_slip = B.m.on_slip = slip_told;
	clock_ms = OCTOBER_2026;
	slip_stands = slip_ends = 0;
	CHECK(later_n(&A, X, 1u, DUE + 5u, "second") == FZN_MESSAGES_OK && later_n(&A, Y, 2u, DUE, "first") == FZN_MESSAGES_OK
	              && !strcmp(waits_at(&A), "2:first 1:second ") && slip_stands == 2u && !strcmp(kept_of(&A), ""),
	      "lines written for later do not wait, the first to go first, or are among those kept");
	CHECK(list(&A, X, 0u, 8u) && count == 0u, "a line written for later is in its conversation before it went");
	/* SAID AGAIN is one; other words, or another time, stand in its place. */
	before_again = served(&items_a);
	CHECK(later_n(&A, X, 1u, DUE + 5u, "second") == FZN_MESSAGES_OK && served(&items_a) == before_again, "a line asked again waits twice");
	clock_ms++;
	CHECK(later_n(&A, X, 1u, DUE - 5u, "sooner") == FZN_MESSAGES_OK && !strcmp(waits_at(&A), "1:sooner 2:first "),
	      "a line changed before it went is not what it was changed to, when it was changed to");
	sync_b();
	keys_across();
	CHECK(!strcmp(waits_at(&B), "1:sooner 2:first "), "this user's other device does not hold what waits");

	/* ONE NOT SENT keeps its words on both, to be sent all the same or let go. */
	clock_ms++;
	CHECK(later_end_n(&A, Y, 2u, FZN_MESSAGE_SLIP_GONE), "fixture: one not sent");
	exchange(&A, &items_a, &B);
	CHECK(!strcmp(waits_at(&A), "1:sooner 2!4:first ") && !strcmp(waits_at(&B), "1:sooner 2!4:first "),
	      "a line not sent lost its words, or is not said to be on the other device");
	device_up(&B, 0x22, 2u);
	memset(&items_b, 0, sizeof(items_b));
	B.m.items = &ops_b;
	exchange(&A, &items_a, &B);
	keys_across();
	CHECK(!strcmp(waits_at(&B), "1:sooner 2!4:first "), "a device new here takes a line not sent for one that waits, or without its words");
	clock_ms++;
	CHECK(later_n(&B, Y, 2u, DUE, "first") == FZN_MESSAGES_OK && !strcmp(waits_at(&B), "1:sooner 2:first "),
	      "a line not sent cannot be told to go again");

	/* SENT, on both by the journal: the line under the id it was written with, and it waits
	 * nowhere; its words here once. */
	clock_ms = DUE;
	id_of(id, 1u);
	CHECK(fzn_messages_write(&A.m, X, FZN_MESSAGE_OUT, id, DUE, "sooner", 6u) == FZN_MESSAGES_OK
	              && later_end_n(&A, X, 1u, FZN_MESSAGE_SLIP_SENT) && stands_at(&A, 1u) == FZN_MESSAGE_SLIP_SENT
	              && !strstr(waits_at(&A), "sooner") && later_n(&A, X, 1u, DUE + 9u, "again") == FZN_MESSAGES_ERR_MALFORMED,
	      "a line that went waits still, or could be written for later again");
	/* WHAT ANOTHER DEVICE SAYS AFTER, not having heard, changes nothing. */
	clock_ms += 5u;
	CHECK(later_n(&B, X, 1u, DUE + 7u, "changed too late") == FZN_MESSAGES_OK, "fixture: changed at B, which has not heard");
	exchange(&B, &items_b, &A);
	exchange(&A, &items_a, &B);
	CHECK(stands_at(&A, 1u) == FZN_MESSAGE_SLIP_SENT && stands_at(&B, 1u) == FZN_MESSAGE_SLIP_SENT && !strstr(waits_at(&B), "1:"),
	      "a line that went was made to wait again by a device that had not heard");
	/* THE ID IS SPENT where the line itself is not here to say so. */
	CHECK(later_n(&A, X, 9u, DUE + 99u, "elsewhere") == FZN_MESSAGES_OK && later_end_n(&A, X, 9u, FZN_MESSAGE_SLIP_SENT)
	              && later_n(&A, X, 9u, DUE + 99999u, "again") == FZN_MESSAGES_ERR_MALFORMED,
	      "a line sent was made to wait again under its id");
	setup_two();
	clock_ms = OCTOBER_2026;
	CHECK(later_n(&A, X, 5u, DUE, "both of us") == FZN_MESSAGES_OK, "fixture: one for both to send");
	both();
	keys_across();
	/* TWO THAT SENT IT, apart from each other: one line in each one's conversation. */
	id_of(id, 5u);
	clock_ms = DUE;
	CHECK(fzn_messages_write(&A.m, X, FZN_MESSAGE_OUT, id, DUE, "both of us", 10u) == FZN_MESSAGES_OK && later_end_n(&A, X, 5u, FZN_MESSAGE_SLIP_SENT)
	              && ++clock_ms && later_end_n(&B, X, 5u, FZN_MESSAGE_SLIP_BY_PERSON)
	              && fzn_messages_write(&B.m, X, FZN_MESSAGE_OUT, id, DUE + 1u, "both of us", 10u) == FZN_MESSAGES_OK,
	      "fixture: sent at A, and withdrawn and sent at B");
	both();
	exchange(&A, &items_a, &B);
	exchange(&B, &items_b, &A);
	CHECK(list(&A, X, 0u, 8u) && count == 1u && list(&B, X, 0u, 8u) && count == 1u, "a line two devices sent is there twice");
	CHECK(stands_at(&A, 5u) == FZN_MESSAGE_SLIP_SENT && stands_at(&B, 5u) == FZN_MESSAGE_SLIP_SENT,
	      "a line withdrawn at one device and sent at another is not said to be sent at both");
	CHECK(later_n(&A, X, 5u, DUE + 99u, "x") == FZN_MESSAGES_ERR_MALFORMED && later_n(&A, X, 6u, 0u, "x") == FZN_MESSAGES_ERR_MALFORMED
	              && later_n(&A, X, 6u, DUE, "") == FZN_MESSAGES_ERR_MALFORMED && later_end_n(&A, X, 77u, FZN_MESSAGE_SLIP_SENT)
	              && !later_end_n(&A, X, 5u, FZN_MESSAGE_SLIP_TAKEN_BACK) && !later_end_n(&A, X, 5u, 7u),
	      "what is no line for later was taken");
	/* WITHDRAWN at the other device: gone from both, its words after their week. */
	CHECK(later_n(&A, X, 8u, DUE + 99u, "never mind this") == FZN_MESSAGES_OK, "fixture: one to withdraw");
	both();
	keys_across();
	clock_ms++;
	CHECK(later_end_n(&B, X, 8u, FZN_MESSAGE_SLIP_BY_PERSON) && !strstr(waits_at(&B), "8:") && !rows_hold(&B, "never mind"),
	      "a line withdrawn waits, or its words do");
	exchange(&B, &items_b, &A);
	CHECK(!strstr(waits_at(&A), "8:"), "a line withdrawn at one device waits at the other");
}

/* THE NEWEST WORD STANDS on both devices, whichever came first; and a list of thousands is
 * read from the store once. */
static void test_kept_on_two_devices(void)
{
	char name[64];
	size_t n = 0, i, loads;
	uint8_t id[FZN_MESSAGE_ID_LEN];

	setup_two();
	CHECK(write_line(&A, X, FZN_MESSAGE_IN, 1u, "both see it"), "fixture");
	both();
	clock_ms += 10u;
	CHECK(keep_n(&A, X, FZN_MESSAGE_IN, 1u, "both see it"), "fixture: A keeps it");
	clock_ms += 10u;
	exchange(&A, &items_a, &B);
	keys_across();
	CHECK(drop_n(&B, X, FZN_MESSAGE_IN, 1u), "fixture: B lets it go");
	clock_ms += 10u;
	CHECK(drop_n(&A, X, FZN_MESSAGE_IN, 1u) && keep_n(&A, X, FZN_MESSAGE_IN, 1u, "both see it"),
	      "fixture: A lets it go and keeps it again, not having heard");
	exchange(&A, &items_a, &B);
	exchange(&B, &items_b, &A);
	CHECK(!strcmp(kept_of(&A), "1 ") && !strcmp(kept_of(&B), "1 "), "two devices do not agree on the newest word");
	for (i = 0; i < 60u; i++) {
		(void)snprintf(name, sizeof(name), "line %u", (unsigned)i);
		memset(id, 0, sizeof(id));
		id[0] = 200u;
		id[1] = (uint8_t)(i >> 8);
		id[2] = (uint8_t)i;
		clock_ms++;
		if (fzn_messages_write(&A.m, Y, FZN_MESSAGE_IN, id, clock_ms, name, strlen(name)) != FZN_MESSAGES_OK
		    || fzn_messages_keep(&A.m, Y, FZN_MESSAGE_IN, id, NULL, name, strlen(name)) != FZN_MESSAGES_OK)
			break;
	}
	CHECK(i == 60u && fzn_messages_slip_list(&A.m, FZN_MESSAGE_SLIP_KEPT, &n) && n == 61u, "sixty lines are not kept");
	loads = slot_loads;
	CHECK(fzn_messages_slip_list(&A.m, FZN_MESSAGE_SLIP_KEPT, &n)[0].id[2] == (uint8_t)59u && slot_loads - loads <= 1u,
	      "the lines kept are read from the store at each ask");
}

/* A `seen` that counts the keys said to be wanting for what is kept apart. */
static void count_not_held(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                           const uint8_t device[FZN_PUBKEY_LEN], int held)
{
	(void)contact;
	(void)device;
	*(size_t *)ctx += epoch == FZN_MESSAGE_SLIP_EPOCH && !held;
}

/* KEPT BY A DEVICE PUT BACK FROM A BACKUP, secs 2184 and 1764: what it kept before it was
 * lost and what it kept alone after are under the same numbers and two keys, and the second
 * is written again at a new time once the two are mended. */
static void test_kept_over_a_mending(void)
{
	static struct rec true_line[4], alone[4];
	static device_t lost;
	uint8_t key[FZN_CONVERSATION_KEY_LEN];
	size_t n_true, n_alone, i, n, not_held = 0;
	fzn_record_t rec;
	uint64_t at[2] = { 0u, 0u };
	int new_key = 0;

	setup_two();
	CHECK(write_line(&B, X, FZN_MESSAGE_IN, 1u, "one") && write_line(&B, X, FZN_MESSAGE_IN, 2u, "two")
	              && write_line(&B, X, FZN_MESSAGE_IN, 3u, "three"),
	      "fixture: three lines before the backup");
	both();
	lost = B;
	lost.store_ops.ctx = &lost.store;
	lost.m.store = &lost.store_ops;
	lost.m.journal = &lost.journal;
	lost.m.items = NULL;
	(void)fzn_node_journal_init_store(&lost.journal, &rops, &B.sign, &HASH);
	(void)fzn_node_journal_follow_stream(&lost.journal, B.pub, FZN_MESSAGE_STREAM, NULL);
	clock_ms += 1000u;
	CHECK(keep_n(&lost, X, FZN_MESSAGE_IN, 1u, "one")
	              && fzn_messages_key_get(&lost.m, X, FZN_MESSAGE_SLIP_EPOCH, B.pub, 0u, key)
	              && fzn_messages_key_take(&A.m, X, FZN_MESSAGE_SLIP_EPOCH, B.pub, key, NULL) == FZN_MESSAGES_OK,
	      "fixture: one kept before it was lost, its key at A");
	n_true = taken_out(3u, true_line, 4u);
	clock_ms += 1000u;
	CHECK(n_true == 1u && keep_n(&B, X, FZN_MESSAGE_IN, 2u, "two") && keep_n(&B, X, FZN_MESSAGE_IN, 3u, "three")
	              && later_n(&B, X, 9u, clock_ms + 60000u, "in a minute") == FZN_MESSAGES_OK,
	      "fixture: two kept alone, and one to go in a minute");
	both();
	CHECK(!strcmp(kept_of(&A), "3? 2? ") && fzn_messages_key_wanted(&A.m, X, FZN_MESSAGE_SLIP_EPOCH, B.pub),
	      "words under another key than the one held are not said to want it");
	CHECK(fzn_messages_key_get(&B.m, X, FZN_MESSAGE_SLIP_EPOCH, B.pub, 0u, key)
	              && fzn_messages_key_take(&A.m, X, FZN_MESSAGE_SLIP_EPOCH, B.pub, key, &new_key) == FZN_MESSAGES_OK
	              && new_key && !strcmp(kept_of(&A), "3 2 ")
	              && !fzn_messages_key_wanted(&A.m, X, FZN_MESSAGE_SLIP_EPOCH, B.pub),
	      "words are not opened by the second key of a device put back");
	memset(at, 0, sizeof(at));
	CHECK(fzn_messages_absorb(&A.m, at, count_not_held, &not_held, NULL) == FZN_MESSAGES_OK && !not_held,
	      "a key held is asked for again at every start");
	memset(at, 0, sizeof(at));
	clock_ms += 1000u;
	CHECK(drop_n(&A, X, FZN_MESSAGE_IN, 2u) && later_end_n(&A, X, 9u, FZN_MESSAGE_SLIP_SENT),
	      "fixture: A lets one go, and sends the other");
	/* MENDED: the true record under its number, the two after it, said again at a new time. */
	clock_ms += 1000u;
	n_alone = taken_out(3u, alone, 4u);
	for (i = 0; i < n_true; i++)
		recs[n_recs++] = true_line[i];
	(void)fzn_node_journal_init_store(&B.journal, &rops, &B.sign, &HASH);
	(void)fzn_node_journal_follow_stream(&B.journal, B.pub, FZN_MESSAGE_STREAM, NULL);
	(void)fzn_node_journal_follow_stream(&B.journal, A.pub, FZN_MESSAGE_STREAM, NULL);
	CHECK(n_alone == 3u && fzn_messages_taken_back(&B.m, B.pub, 3u) == FZN_MESSAGES_OK
	              && fzn_messages_taken_back(&A.m, B.pub, 3u) == FZN_MESSAGES_OK && !strcmp(kept_of(&A), "3 "),
	      "what is kept goes as a stream is taken back");
	for (i = 0; i < n_alone; i++)
		CHECK(fzn_record_open(alone[i].bytes, alone[i].len, &rec) == FZN_RECORD_OK
		              && fzn_node_journal_append_on(&B.journal, B.pub, FZN_MESSAGE_STREAM, &B.sign, fzn_record_kind(rec),
		                                            fzn_record_subject(rec), fzn_record_body(rec),
		                                            fzn_record_body_len(rec), clock_ms, NULL)
		                         == FZN_NODE_JOURNAL_OK,
		      "fixture: written again");
	(void)fzn_messages_absorb(&B.m, at, NULL, NULL, NULL);
	both();
	exchange(&A, &items_a, &B);
	exchange(&B, &items_b, &A);
	for (n = 0; fzn_messages_key_get(&A.m, X, FZN_MESSAGE_SLIP_EPOCH, B.pub, n, key); n++)
		(void)fzn_messages_key_take(&B.m, X, FZN_MESSAGE_SLIP_EPOCH, B.pub, key, NULL);
	CHECK(n == 2u && !strcmp(kept_of(&A), "3 1 ") && !strcmp(kept_of(&B), "3 1 "),
	      "after a mending a line let go is kept again, or one kept is not");
	/* AND WHAT WENT DOES NOT WAIT AGAIN, sec 2186, or it would be sent twice. */
	(void)fzn_messages_slip_list(&A.m, FZN_MESSAGE_SLIP_LATER, &n);
	CHECK(n == 0u && !fzn_messages_slip_list(&B.m, FZN_MESSAGE_SLIP_LATER, &n) && n == 0u,
	      "after a mending a line sent already waits to be sent");
	CHECK(!strcmp(kept_says(&A, X, FZN_MESSAGE_IN, 1u), "one") && !strcmp(kept_says(&B, X, FZN_MESSAGE_IN, 1u), "one")
	              && !strcmp(kept_says(&B, X, FZN_MESSAGE_IN, 3u), "three"),
	      "after a mending what is kept does not say what it did");
}

int main(void)
{
	fzn_aead_monocypher_init(&AEAD);
	fzn_hash_monocypher_init(&HASH);
	memset(X, 0x58, sizeof(X));
	memset(Y, 0x59, sizeof(Y));
	test_an_own_record_lost();
	test_the_suite_can_tell_pass_from_fail();
	test_the_epoch();
	test_the_codec();
	test_lines_list_newest_first();
	test_a_hand_off_given_up_on_stays();
	test_two_devices();
	test_written_order_not_learned();
	test_filed_apart_listed_alike();
	test_a_line_cut_at_every_save();
	test_a_line_put_in_a_long_conversation();
	test_the_written_order_window();
	test_a_stamp_far_ahead();
	test_a_far_stamp_filed_twice();
	test_far_stamps_in_every_order();
	test_a_line_put_back_and_cut();
	test_far_stamps_from_before();
	test_far_stamps_do_not_stop_a_walk();
	test_a_reading_far_ahead();
	test_a_backlog_in_its_place();
	test_no_reindex_from_a_window();
	test_the_newest_mark_wins();
	test_a_mark_after_the_clock_steps_back();
	test_a_read_where_read_writes_nothing();
	test_one_conversation_reads_only_its_own();
	test_import_keeps_a_line_once();
	test_read_state_travels();
	test_call_history_travels();
	test_call_names_its_caller();
	test_the_contacts_reading();
	test_said_at();
	test_the_members_reading();
	test_by_when_a_line_was_read();
	test_reindex_orders_by_writing();
	test_the_same_line_far_apart();
	test_lines_from_before_marks();
	test_trimming_by_age();
	test_a_damaged_row_ends_no_walk();
	test_a_trim_told_what_it_let_go();
	test_a_walk_over_conversations();
	test_the_rule_that_holds_a_month();
	test_every_line_told();
	test_the_store_outlives_the_journal();
	test_a_stream_that_begins_later();
	test_a_trimmed_month_keeps_heads_only();
	test_a_trim_cut_after_the_removal();
	test_a_line_two_devices_wrote_is_kept_once();
	test_an_older_store_is_rebuilt_once();
	test_a_row_must_be_its_own_line();
	test_a_late_copy_is_listed_once();
	test_a_line_waits_for_its_key();
	test_a_key_opens_past_a_damaged_row();
	test_trimming_by_count_with_a_keep();
	test_trimming_by_size();
	test_each_all_and_a_default();
	test_trimming_under_a_policy();
	test_a_month_wanted();
	test_a_host_that_keeps_none();
	test_the_current_month_stays();
	test_a_trim_reaches_every_device_key();
	test_every_line_order_read_into_lines();
	test_every_line_order_read_a_step_at_a_time();
	test_lines_an_older_program_wrote();
	test_reindex_rebuilds_from_nothing();
	test_a_month_forgotten_leaves_shells();
	test_the_unsend_of_a_line();
	test_a_line_taken_back();
	test_a_line_taken_back_before_it_was_marked();
	test_the_newer_mark_stands();
	test_edits_go_with_their_line();
	test_a_line_from_a_device_taken_out();
	test_a_line_disowned_by_its_writer();
	test_forty_one_devices();
	test_what_is_owed();
	test_a_long_conversation_costs_its_few();
	test_owed_past_the_deepest_page();
	test_what_is_still_to_settle();
	test_pages_after_a_place();
	test_lines_told_again();
	test_a_line_let_go();
	test_a_line_heard();
	test_heard_and_cleared();
	test_the_unread_without_lines_let_go();
	test_let_go_before_it_is_sent();
	test_let_go_is_gone_on_with();
	test_a_line_taken_back_is_handed_on_no_more();
	test_a_clear_as_first_written();
	test_a_conversation_cleared();
	test_a_clear_and_another_copy();
	test_lines_that_go_after_a_time();
	test_what_an_undo_brings_back_is_looked_at();
	test_a_fade_is_heard_and_gone_on_with();
	test_a_line_pinned();
	test_items_go_in_parts();
	test_lines_that_come_while_a_clear_goes_on();
	test_a_conversation_cleared_every_day();
	test_a_line_cleared_before_it_came();
	test_a_line_past_its_time_takes_its_edits();
	test_a_reindex_after_a_clear();
	test_said_after();
	test_a_stream_taken_back();
	test_a_number_said_by_another_host();
	test_a_mending_cut_anywhere();
	test_taken_back_after_a_stop();
	test_written_before_all_is_taken_back();
	test_a_journal_that_lost_its_end();
	test_many_lines_under_one_number();
	test_a_clear_at_a_third_device();
	test_a_clear_made_alone();
	test_a_clear_told_while_lines_come();
	test_a_clear_undone_after_a_mending();
	test_a_clear_waits_for_its_record();
	test_what_a_clear_hid_wrongly_is_looked_at();
	test_a_missing_key_costs_once();
	test_a_long_tail_taken_back();
	test_lines_kept();
	test_what_ends_a_kept_line();
	test_lines_for_later();
	test_kept_on_two_devices();
	test_kept_over_a_mending();
	test_records_that_are_lost();
	/* Last: it clears X, which is remembered for the store the next test would begin anew. */
	test_owed_against_every_line();
	if (failures) {
		fprintf(stderr, "messages_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("messages_test: all %d checks passed\n", checks);
	return 0;
}
