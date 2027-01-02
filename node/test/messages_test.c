/* node messages_test -- a node's conversations, sec 527: the verbs, what a
 * pull brings absorbed, and conversation keys carried between a user's
 * devices, a hub that pulls from nobody among them. Real Ed25519, BLAKE2b
 * and XChaCha20-Poly1305. */

#define _POSIX_C_SOURCE 200809L

#include "../messages.h"
#include "../../messages/attachment.h"
#include "../../messages/names.h"
#include "../../messages/reply.h"
#include "../../sticker/pack.h"
#include "../../hex/hex.h"
#include "../messages_binary.h"
#include "../search.h"
#include "../group_lines.h"
#include "../groups.h"
#include "../search_binary.h"
#include "../../chain/sign_monocypher.h"
#include "../../contact/contact.h"
#include "../../session/aead_monocypher.h"
#include "../../session/hash_monocypher.h"

#include <monocypher-ed25519.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int failures;
static int checks;

static void check_at(int ok, int line, const char *what)
{
	checks++;
	if (ok)
		return;
	failures++;
	fprintf(stderr, "  FAIL node/test/messages_test.c:%d: %s\n", line, what);
}

#define CHECK(cond, what) check_at((cond) ? 1 : 0, __LINE__, what)

static uint8_t rng_counter;

static int counter_fill(void *ctx, uint8_t *out, size_t len)
{
	size_t i;

	(void)ctx;
	for (i = 0; i < len; i++)
		out[i] = (uint8_t)(rng_counter++ * 53u + 7u);
	return 1;
}

static const fzn_random_ops_t RNG = { counter_fill, NULL };

/* 2026-10-08 12:00 UTC. */
static uint64_t clock_ms = 1791460800000ull;

static uint64_t now_ms(void)
{
	return clock_ms += 1000u;
}

/* ---- a persist store in memory ---------------------------------------------- */

/* Room for 260 months of lines, and since sec 793 two rows of sums a
 * month beside them. */
#define ROWS 3072u

typedef struct row {
	int used;
	fzn_persist_slot_t slot;
	int has_subject;
	uint8_t subject[FZN_PUBKEY_LEN];
	size_t len;
	/* A bucket's id chunk is 1632 bytes. */
	uint8_t bytes[2048];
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

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                    size_t cap, size_t *len)
{
	row_t *r = find((mem_t *)ctx, slot, subject);

	if (!r || r->len > cap)
		return 0;
	memcpy(out, r->bytes, r->len);
	*len = r->len;
	return 1;
}

/* SAVES LEFT BEFORE A POWER CUT, or -1 for none: the cut save and every one
 * after it do not land, as a crash between two would leave them. */
static long saves_left = -1;
static size_t saves_cut;

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                    const uint8_t *bytes, size_t len)
{
	mem_t *m = (mem_t *)ctx;
	row_t *r = find(m, slot, subject);
	size_t i;

	if (saves_left == 0) {
		saves_cut++;
		return 0;
	}
	if (saves_left > 0)
		saves_left--;
	if (len > sizeof(r->bytes))
		return 0;
	for (i = 0; !r && i < ROWS; i++)
		if (!m->rows[i].used)
			r = &m->rows[i];
	if (!r)
		return 0;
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

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	row_t *r = find((mem_t *)ctx, slot, subject);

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

/* ---- record stores: one shared, as the journal sync leaves every device,
 * and one per device, for hosts joined only by the exchange ---------------- */

#define RECS 320u

typedef struct recs {
	struct rec {
		uint8_t issuer[FZN_PUBKEY_LEN];
		uint32_t stream;
		uint64_t seq;
		size_t len;
		uint8_t bytes[FZN_RECORD_MAX_LEN];
	} r[RECS];
	size_t n;
} recs_t;

static recs_t shared;
/* Records looked up, for what a start costs. */
static size_t records_read;

static int rec_put(void *ctx, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq,
                   const uint8_t *bytes, size_t len)
{
	recs_t *s = (recs_t *)ctx;

	if (s->n >= RECS)
		return 0;
	memcpy(s->r[s->n].issuer, issuer, FZN_PUBKEY_LEN);
	s->r[s->n].stream = stream;
	s->r[s->n].seq = seq;
	s->r[s->n].len = len;
	memcpy(s->r[s->n].bytes, bytes, len);
	s->n++;
	return 1;
}

static int rec_get(void *ctx, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq,
                   uint8_t *out, size_t cap, size_t *len_out, int *found_out)
{
	recs_t *s = (recs_t *)ctx;
	size_t i;

	records_read++;
	*found_out = 0;
	for (i = 0; i < s->n; i++)
		if (s->r[i].seq == seq && s->r[i].stream == stream
		    && memcmp(s->r[i].issuer, issuer, FZN_PUBKEY_LEN) == 0) {
			*found_out = 1;
			if (s->r[i].len > cap)
				return 0;
			memcpy(out, s->r[i].bytes, s->r[i].len);
			*len_out = s->r[i].len;
			return 1;
		}
	return 1;
}

static fzn_record_store_ops_t rops = { rec_put, rec_get, &shared, NULL };

/* ---- three devices of one user: A, B, and H the hub -------------------------- */

typedef struct device {
	fzn_sign_monocypher_t key;
	fzn_sign_ops_t sign;
	uint8_t pub[FZN_PUBKEY_LEN];
	mem_t store;
	fzn_persist_ops_t store_ops;
	fzn_node_journal_t journal;
	fzn_node_messages_t nm;
	/* A host's own records, when it keeps them apart. */
	recs_t own;
	fzn_record_store_ops_t own_ops;
} device_t;

static device_t A, B, H;
static fzn_aead_ops_t AEAD;
static fzn_hash_ops_t HASH;
static uint8_t X[FZN_PUBKEY_LEN];

static void device_up(device_t *d, uint8_t seed_byte)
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
	(void)fzn_node_messages_init(&d->nm, &d->store_ops, &d->journal, d->pub, &d->sign, &RNG,
	                             &AEAD, &HASH, now_ms);
}

/* What the journal sync leaves `d` holding: its journal reopened over the
 * shared records, following every device, its store and cursors kept. */
static void synced(device_t *d)
{
	uint8_t keys[3][FZN_PUBKEY_LEN];

	memcpy(keys[0], A.pub, FZN_PUBKEY_LEN);
	memcpy(keys[1], B.pub, FZN_PUBKEY_LEN);
	memcpy(keys[2], H.pub, FZN_PUBKEY_LEN);
	(void)fzn_node_journal_init_store(&d->journal, &rops, &d->sign, &HASH);
	(void)fzn_node_messages_devices(&d->nm, (const uint8_t(*)[FZN_PUBKEY_LEN])keys, 3u);
}

static void setup(void)
{
	memset(&shared, 0, sizeof(shared));
	rng_counter = 0;
	device_up(&A, 0x11);
	device_up(&B, 0x22);
	device_up(&H, 0x33);
	synced(&A);
	synced(&B);
	synced(&H);
}

/* AN ASK THAT IS ANOTHER DEVICE'S ANSWER, from a member. */
typedef struct link {
	device_t *to;
	device_t *from;
	/* 1: add a key nobody asked for to a KEYS answer; 2: move the first
	 * key in one to a place nobody asked for. */
	int extra;
} link_t;

static int over(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply,
                size_t reply_cap, size_t *reply_len)
{
	link_t *l = (link_t *)ctx;
	size_t n = fzn_node_messages_remote(&l->to->nm, l->from->pub, request, request_len, reply,
	                                    reply_cap);

	if (!n)
		return 0;
	if (l->extra == 2 && reply[1] == FZN_NODE_MESSAGES_KEYS && reply[2] > 0u)
		memset(reply + FZN_NODE_MESSAGES_HEAD_LEN, 0x5e, FZN_PUBKEY_LEN);
	if (l->extra == 1 && reply[1] == FZN_NODE_MESSAGES_KEYS && n + FZN_NODE_MESSAGES_HELD_LEN
	                                                               <= reply_cap) {
		memset(reply + n, 0x5e, FZN_NODE_MESSAGES_HELD_LEN);
		reply[2]++;
		n += FZN_NODE_MESSAGES_HELD_LEN;
	}
	*reply_len = n;
	return 1;
}

static fzn_node_messages_tally_t t;

/* THE ROUND IN ONE CALL, as a caller asking in turn makes it. */
static int round_driven(device_t *from, device_t *to)
{
	link_t l = { to, from, 0 };

	memset(&t, 0, sizeof(t));
	return fzn_node_messages_round(&from->nm, over, &l, &t);
}

/* AND BY ITS STEPS, sec 636, as the loop drives it: every round below is
 * one. After a give is answered, its keys are wiped: what of the give the
 * next request does not overwrite is zero. */
static size_t keys_left, gives_seen;

static int round_with(device_t *from, device_t *to)
{
	static fzn_node_messages_rounding_t r;
	static uint8_t req[FZN_NODE_MESSAGES_REQUEST_MAX], out[FZN_NODE_MESSAGES_REPLY_MAX];
	link_t l = { to, from, 0 };
	size_t req_len = 0, out_len, turns = 0, k, gave;
	int ok, done = 0, answered;

	memset(&t, 0, sizeof(t));
	ok = fzn_node_messages_round_begin(&r, &from->nm, req, sizeof(req), &req_len, &done);
	while (ok && !done && turns++ < 64u) {
		gave = req[1] == FZN_NODE_MESSAGES_GIVE ? req_len : 0u;
		out_len = 0;
		answered = over(&l, req, req_len, out, sizeof(out), &out_len);
		ok = fzn_node_messages_round_step(&r, answered ? out : NULL, out_len, req, sizeof(req),
		                                  &req_len, &done);
		if (gave) {
			gives_seen++;
			for (k = done ? 0u : req_len; k < gave; k++)
				keys_left += req[k] != 0u;
		}
	}
	t.given += r.tally.given;
	t.refused += r.tally.refused;
	t.taken += r.tally.taken;
	t.lacking = r.tally.lacking;
	return ok;
}

/* ---- the verbs ---------------------------------------------------------------- */

static char reply[FZN_REPLY_MAX];

static size_t verb(device_t *d, fzn_origin_t origin, const char *line)
{
	fzn_request_t req;

	memset(reply, 0, sizeof(reply));
	if (!fzn_vocabulary_split((const uint8_t *)line, strlen(line), &req))
		return 0;
	return fzn_node_messages_local(&d->nm, origin, &req, reply, sizeof(reply));
}

static int replied(const char *start)
{
	return strncmp(reply, start, strlen(start)) == 0;
}

#define ID1 "01010101010101010101010101010101"
#define ID2 "02020202020202020202020202020202"
#define ID3 "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"
#define ID4 "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"
#define ID6 "1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a"
#define ID7 "1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b"
#define ID8 "1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c"
#define ID9 "1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d"
#define ID5 "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c"
#define FILE_ROOT "abababababababababababababababababababababababababababababababab"
#define FILE_KEY "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
#define OTHER_ROOT "efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef"

/* ONE FILE HELD, 4096 bytes, under 0xab..., its key 0xcd.... */
static int file_of_test(void *ctx, const uint8_t root[32], uint8_t key[32], uint64_t *length)
{
	size_t i;

	(void)ctx;
	for (i = 0; i < 32u; i++)
		if (root[i] != 0xabu)
			return 0;
	memset(key, 0xcd, 32u);
	*length = 4096u;
	return 1;
}

static void test_the_verbs(void)
{
	char line[600], path[64];
	FILE *f;
	size_t i;

	setup();
	CHECK(fzn_contact_add(&A.store_ops, X, "carol", 5u, 1u) == FZN_CONTACT_OK,
	      "fixture: carol is a contact");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "add message carol out " ID1 " hello%20there%0a")
	              && replied("ok"),
	      "a line added by the contact's name, the text's escapes undone");
	snprintf(line, sizeof(line), "add message %s in " ID2 " at 12345 hi",
	         "5858585858585858585858585858585858585858585858585858585858585858");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, line) && replied("ok"),
	      "and one by the contact's key, at the sender's time");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message carol") && replied("ok 0 2 0 ")
	              && strstr(reply, ",carol," ID2 ",in,-,12345,")
	              && strstr(reply, ",1,hi")
	              && strstr(reply, ",carol," ID1 ",out,-,")
	              && strstr(reply, ",1,hello%20there%0a"),
	      "carol's conversation lists both, newest first, names at the edge, text escaped");
	/* WHAT THIS HOST STILL OWES, sec 661: its own out lines, the in one not. */
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "get message owed") && replied("ok 1 0 0"),
	      "one line written and not delivered is held");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "set message carol out " ID1 " delivered")
	              && replied("ok") && verb(&A, FZN_ORIGIN_SAME_USER, "list message")
	              && strstr(reply, ID1 ",out,delivered,"),
	      "a line set delivered lists so");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "get message owed") && replied("ok 0 1 0"),
	      "and is owed as delivered, not held");
	/* GIVEN UP IS OWED NOTHING, sec 2007: it stays among those still to
	 * settle, and is counted neither held nor delivered. */
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "set message carol out " ID1 " not-delivered") && replied("ok")
	              && verb(&A, FZN_ORIGIN_SAME_USER, "get message owed") && replied("ok 0 0 0"),
	      "a line given up was owed as delivered");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "set message carol out " ID1 " delivered") && replied("ok")
	              && verb(&A, FZN_ORIGIN_SAME_USER, "get message owed") && replied("ok 0 1 0"),
	      "fixture: the line delivered again");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message 1") && replied("ok 1 1 0 ")
	              && strstr(reply, ID1),
	      "and a listing from 1 starts at the second");
	/* X's hex is all decimal digits, which a FROM is too. Its own
	 * conversation is in the order written (secs 725, 744), where the in
	 * line, stamped 12345, is the older though it was filed second;
	 * everyone's listing stays in the order learned. */
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER,
	           "list message 5858585858585858585858585858585858585858585858585858585858585858 1")
	              && replied("ok 1 1 0 ") && strstr(reply, ",carol," ID2 ","),
	      "a key of digits alone is WHO, not a page offset, and FROM still follows it");
	/* SEC 794: a file held here, sent as an attachment, its reference
	 * written by fuzznet. */
	A.nm.file_of = file_of_test;
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER,
	           "add message carol out " ID3 " attach " FILE_ROOT " holiday%20photo.jpg")
	              && replied("ok")
	              && verb(&A, FZN_ORIGIN_SAME_USER, "list message carol")
	              && strstr(reply, ID3 ",out,-,")
	              && strstr(reply, "fzn:file/" FILE_ROOT "/" FILE_KEY "/4096%20holiday%20photo.jpg"),
	      "the line's text is the file's reference: its root, key, length and name");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER,
	           "add message carol out " ID4 " attach " OTHER_ROOT " a.txt")
	              && replied("error"),
	      "a file not held here is refused");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER,
	           "add message carol out " ID4 " attach " FILE_ROOT " ..%2fetc")
	              && replied("malformed")
	              && verb(&A, FZN_ORIGIN_SAME_USER,
	                      "add message carol out " ID4 " attach " FILE_ROOT " a b")
	              && replied("malformed")
	              && verb(&A, FZN_ORIGIN_SAME_USER, "add message carol out " ID4 " attach "
	                                                FILE_ROOT)
	              && replied("malformed"),
	      "a name the reference does not carry, a raw space, and no name are refused");
	/* SEC 1395, fuzzypickles' ask: a file sent in reply to a line, the
	 * reply's head written before the reference. */
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER,
	           "add message carol out " ID5 " attach " FILE_ROOT " a.txt reply " ID3)
	              && replied("ok")
	              && verb(&A, FZN_ORIGIN_SAME_USER, "list message carol")
	              && strstr(reply, ID5 ",out,-,")
	              && strstr(reply, "fzn:reply/" ID3 "%20fzn:file/" FILE_ROOT "/" FILE_KEY "/4096%20a.txt"),
	      "a file sent in reply is the reply's head and then the file's reference");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER,
	           "add message carol out " ID4 " attach " FILE_ROOT " a.txt reply 0a0a")
	              && replied("malformed")
	              && verb(&A, FZN_ORIGIN_SAME_USER,
	                      "add message carol out " ID4 " attach " FILE_ROOT " a.txt reply " ID3 " x")
	              && replied("malformed")
	              && verb(&A, FZN_ORIGIN_SAME_USER,
	                      "add message carol out " ID4 " attach " FILE_ROOT " a.txt answer " ID3)
	              && replied("malformed"),
	      "a line answered that is no id, a word past it, and another word than reply are refused");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "set message carol out " ID5 " settled")
	              && replied("ok"),
	      "fixture: the reply settled, so what is owed below is as before");
	A.nm.file_of = NULL;
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER,
	           "add message carol out " ID4 " attach " FILE_ROOT " a.txt")
	              && replied("error"),
	      "a node holding no files holds none to attach");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "set message carol out " ID3 " settled")
	              && replied("ok"),
	      "fixture: the attachment settled, so what is owed below is as before");
	/* SEC 792: the months the rules held back, from the caller's table. */
	{
		static fzn_node_message_held_back_t table[3];

		memset(table, 0, sizeof(table));
		memset(table[0].contact, 0x58, FZN_PUBKEY_LEN);
		table[0].month = 680u;
		table[0].lines = 40u;
		memset(table[1].contact, 0x58, FZN_PUBKEY_LEN);
		table[1].month = 679u;
		table[1].lines = 2u;
		memset(table[2].contact, 0x77, FZN_PUBKEY_LEN);
		table[2].month = 681u;
		table[2].lines = 5u;
		CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "get message held-back") && replied("ok 0 0 0"),
		      "nothing held back with no table");
		A.nm.held_back = table;
		A.nm.n_held_back = 3u;
		CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "get message held-back")
		              && replied("ok 3 47 681"),
		      "every conversation's: three months, 47 lines, the newest October 2026");
		CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "get message carol held-back")
		              && replied("ok 2 42 680"),
		      "one conversation's: its two months alone");
		CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "get message carol later") && replied("malformed"),
		      "a get that is neither unread nor held-back is refused");
		CHECK(verb(&A, FZN_ORIGIN_LOCAL, "get message held-back") && replied("denied"),
		      "another user is not told");
		A.nm.held_back = NULL;
		A.nm.n_held_back = 0u;
	}
	/* SEC 790: one conversation pages at any depth, everyone's too since
	 * sec 2006, and a FROM past a size is not one. */
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message carol 5000") && replied("ok 5000 0 0"),
	      "a conversation's page past the deepest walk answers, here empty");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message 5000") && replied("ok 5000 0 0"),
	      "everyone's past the deepest walk was refused, where it answers, here empty");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message carol 99999999999999999999999")
	              && replied("malformed"),
	      "a FROM past what a size holds is refused");
	/* A GROUP NOT HELD HERE, sec 1096: said so, not the usage line. */
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message @nosuchcrew")
	              && replied("error no such group here"),
	      "a group not held was answered as a malformed line");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER,
	           "list message @b993300ab993300ab993300ab993300ab993300ab993300ab993300ab993300a")
	              && replied("error no such group here"),
	      "a group's id not held was answered as a malformed line");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "get message carol unread") && replied("ok 1 0"),
	      "one line in, nothing read: one unread");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "set message carol out " ID1 " settled")
	              && replied("ok") && verb(&A, FZN_ORIGIN_SAME_USER, "get message owed")
	              && replied("ok 0 0 0"),
	      "settled, it is owed no more");
	CHECK(verb(&A, FZN_ORIGIN_LOCAL, "get message owed") && replied("denied"),
	      "another user is not told what is owed");
	A.nm.fresh = 0;
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "set message carol read " ID2) && replied("ok")
	              && A.nm.fresh
	              && verb(&A, FZN_ORIGIN_SAME_USER, "get message carol unread")
	              && replied("ok 0 0"),
	      "read up to it, none unread, and the write marked fresh for the daemon to push");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "get message carol everything") && replied("malformed"),
	      "a get that is not unread is refused");
	/* AN ID IN UPPER CASE IS READ, sec 1147: a client's own hex is not
	 * refused for its case; the line it names is simply not here. */
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "set message carol out ABCDEFABCDEFABCDEFABCDEFABCDEFAB settled")
	              && !replied("malformed"),
	      "an id written in upper case was refused for its case");
	CHECK(verb(&A, FZN_ORIGIN_LOCAL, "list message") && replied("denied"),
	      "another user is refused");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "add message dave out " ID1 " hi")
	              && replied("malformed"),
	      "a name no contact holds is refused");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "add message carol out " ID1 " bad%zz")
	              && replied("malformed"),
	      "and a bad escape");
	/* ONE ESCAPED WORD, sec 651: a text that begins `file ` is not the file
	 * form unless it is written so, and a file's path is absolute. */
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER,
	           "add message carol out 05050505050505050505050505050505 file%20notes.txt")
	              && replied("ok"),
	      "an escaped text beginning file was not taken as a text");
	/* EITHER CASE READ, sec 654: an escape as the catalogue once wrote it. */
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER,
	           "add message carol out 08080808080808080808080808080808 a%2Cb")
	              && replied("ok"),
	      "an upper-case escape was refused");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER,
	           "add message carol out 06060606060606060606060606060606 two words")
	              && replied("malformed"),
	      "a raw space in a text was not refused");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER,
	           "add message carol out 07070707070707070707070707070707 file notes.txt")
	              && replied("malformed"),
	      "a file named by a relative path was read");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "set message carol out " ID1 " lost")
	              && replied("malformed"),
	      "and a state that is not one");
	CHECK(!verb(&A, FZN_ORIGIN_SAME_USER, "list note top"), "a verb not about messages is not ours");

	/* A TEXT BY FILE, the whole 512 bytes, and one byte past refused. */
	snprintf(path, sizeof(path), "/tmp/fzn-messages-test-%ld", (long)getpid());
	f = fopen(path, "wb");
	for (i = 0; f && i < FZN_MESSAGE_TEXT_MAX; i++)
		(void)fputc('w', f);
	if (f)
		(void)fclose(f);
	snprintf(line, sizeof(line), "add message carol out 03030303030303030303030303030303 file %s",
	         path);
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, line) && replied("ok"), "a 512-byte text from a file");
	f = fopen(path, "ab");
	if (f) {
		(void)fputc('w', f);
		(void)fclose(f);
	}
	snprintf(line, sizeof(line), "add message carol out 04040404040404040404040404040404 file %s",
	         path);
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, line) && replied("malformed"),
	      "and 513 refused whole");
	CHECK(unlink(path) == 0, "fixture: the file removed");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message carol") && replied("ok 0 ")
	              && strstr(reply, ",03030303030303030303030303030303,out,-,")
	              && !strstr(reply, "04040404040404040404040404040404")
	              && strstr(reply, ",05050505050505050505050505050505,out,-,")
	              && strstr(reply, ",file%20notes.txt")
	              && strstr(reply, ",a%2cb")
	              && !strstr(reply, "06060606060606060606060606060606")
	              && !strstr(reply, "07070707070707070707070707070707"),
	      "the long line is listed first, the escaped file text as a text, and the refused "
	      "ones nowhere");
}

/* THE VERBS NEED THIS NODE'S OWN USER, sec 689's authorization bar for the
 * 1:1 chat journey: every messages verb from each other origin is denied,
 * and none of them changes what the user reads. */
/* EVERY CONVERSATION'S NEWEST LINE IN ONE REPLY, sec 1136: carol's newest a
 * file, said by its name; bob's a long line, cut to what a list shows; dave
 * with none yet, listed last. Newest first. */
/* THE ANSWERS A BINARY LISTING WROTE, in order (sec 1155). */
static struct {
	uint8_t m[8][FZN_NODE_MESSAGES_BINARY_MAX];
	size_t len[8], n;
} bin;

static int bin_put(void *ctx, const uint8_t *msg, size_t len)
{
	(void)ctx;
	if (bin.n == 8u || len > sizeof(bin.m[0]))
		return 0;
	memcpy(bin.m[bin.n], msg, len);
	bin.len[bin.n++] = len;
	return 1;
}

static int nobody_stands(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN])
{
	(void)ctx;
	(void)contact;
	return 0;
}

static int bin_asked(device_t *d, uint8_t op)
{
	const uint8_t req[2] = { 0x0a, op };

	memset(&bin, 0, sizeof(bin));
	return fzn_node_messages_binary(&d->nm, req, sizeof(req), bin_put, NULL);
}

/* Answer `i` a newest row for KEY's first byte FIRST, of kind KIND, its time
 * STIME and its text starting TEXT. */
static int bin_newest(size_t i, uint8_t first, uint8_t kind, uint64_t stime, const char *text)
{
	const uint8_t *m = bin.m[i];
	uint64_t when = 0;
	size_t k, at, text_len;

	if (i >= bin.n || bin.len[i] < 2u + 32u + 8u + 3u || m[0] != 0x0a || m[1] != 0x82 || m[2] != first)
		return 0;
	for (k = 0; k < 8u; k++)
		when = (when << 8) | m[34u + k];
	at = 2u + 32u + 8u + 1u;
	if (when != stime || m[at] != kind)
		return 0;
	at += 1u + 1u + m[at + 1u];
	text_len = ((size_t)m[at] << 8) | m[at + 1u];
	return text_len >= strlen(text) && memcmp(m + at + 2u, text, strlen(text)) == 0;
}

/* A LINE ASKED AGAIN UNDER ITS ID, sec 2027: a client that waited out its
 * answer sends the same line again, by the verb or in binary, and is
 * answered ok -- one line listed, and not a record more in the stream. */
static void test_a_line_asked_again_is_one(void)
{
	static const uint8_t again[16] = { 0x0d, 0x0d, 0x0d, 0x0d, 0x0d, 0x0d, 0x0d, 0x0d,
		                           0x0d, 0x0d, 0x0d, 0x0d, 0x0d, 0x0d, 0x0d, 0x0d };
	const char *why = NULL;
	uint64_t head;

	setup();
	CHECK(fzn_contact_add(&A.store_ops, X, "carol", 5u, 1u) == FZN_CONTACT_OK, "fixture: carol is a contact");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "add message carol out " ID1 " once") && replied("ok"),
	      "fixture: a line sent");
	head = fzn_node_journal_received(&A.journal, A.pub, FZN_MESSAGE_STREAM);
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "add message carol out " ID1 " once") && replied("ok"),
	      "a line asked again by its id was not answered as the first");
	CHECK(fzn_node_journal_received(&A.journal, A.pub, FZN_MESSAGE_STREAM) == head,
	      "a line asked again by its id was written again");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message carol") && replied("ok 0 1 0 "),
	      "a line asked again by its id is listed twice");
	/* IN BINARY, the same. */
	CHECK(fzn_node_messages_send(&A.nm, X, again, 0, NULL, "twice", 5u, &why) == 1, "fixture: a line sent in binary");
	head = fzn_node_journal_received(&A.journal, A.pub, FZN_MESSAGE_STREAM);
	CHECK(fzn_node_messages_send(&A.nm, X, again, 0, NULL, "twice", 5u, &why) == 1
	              && fzn_node_journal_received(&A.journal, A.pub, FZN_MESSAGE_STREAM) == head,
	      "a line asked again in binary by its id was written again");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message carol") && replied("ok 0 2 0 "),
	      "the binary line asked again is listed other than once");
	/* A LINE PINNED, sec 2277, asked for in binary as it reads now, edited since; and none. */
	{
		static const uint8_t ask[] = { 0x0a, 0xbe, 5, 'c', 'a', 'r', 'o', 'l' };
		static const char pinned[] = "fzn:pin/0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d",
		                  edit[] = "fzn:edit/0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d thrice";
		uint8_t of[16];

		memset(&bin, 0, sizeof(bin));
		CHECK(fzn_node_messages_binary(&A.nm, ask, sizeof(ask), bin_put, NULL) == 1 && bin.n == 1u && bin.m[0][1] != 0xbf,
		      "a line was pinned where nobody pinned one");
		memset(of, 0x21, sizeof(of));
		CHECK(fzn_node_messages_send(&A.nm, X, of, 0, NULL, pinned, sizeof(pinned) - 1u, &why) == 1, "fixture: pinned");
		memset(of, 0x22, sizeof(of));
		CHECK(fzn_node_messages_send(&A.nm, X, of, 0, NULL, edit, sizeof(edit) - 1u, &why) == 1, "fixture: edited");
		memset(&bin, 0, sizeof(bin));
		CHECK(fzn_node_messages_binary(&A.nm, ask, sizeof(ask), bin_put, NULL) == 1 && bin.n == 2u && bin.m[0][1] == 0xbf
		              && !memcmp(bin.m[0] + 2, again, 16u) && bin.m[0][18] == 1u && bin.len[0] == 35u
		              && !memcmp(bin.m[0] + 27, "\0\6thrice", 8u),
		      "the line pinned was not answered as it reads now");
		memset(of, 0x23, sizeof(of));
		CHECK(fzn_node_messages_send(&A.nm, X, of, 0, NULL, "fzn:pin/none", 12u, &why) == 1, "fixture: unpinned");
		CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message carol") && replied("ok 0 5 0 "),
		      "what was said of the line at the top is not in the conversation");
		setup();
		CHECK(fzn_contact_add(&A.store_ops, X, "carol", 5u, 1u) == FZN_CONTACT_OK
		              && verb(&A, FZN_ORIGIN_SAME_USER, "add message carol out " ID1 " once") && replied("ok")
		              && fzn_node_messages_send(&A.nm, X, again, 0, NULL, "twice", 5u, &why) == 1,
		      "fixture: two lines again");
		head = fzn_node_journal_received(&A.journal, A.pub, FZN_MESSAGE_STREAM);
	}
	/* ANOTHER ID IS ANOTHER LINE, the same words or not. */
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "add message carol out " ID2 " once") && replied("ok")
	              && fzn_node_journal_received(&A.journal, A.pub, FZN_MESSAGE_STREAM) > head
	              && verb(&A, FZN_ORIGIN_SAME_USER, "list message carol") && replied("ok 0 3 0 "),
	      "the same words under another id were taken for the same line");
}

/* A READ MARK'S TEXT, sec 1273: written and read back; anything but
 * exactly the prefix and up to twenty digits is a line, not a mark. */
static void test_a_read_marks_text(void)
{
	char text[40];
	uint64_t at = 0;
	size_t n = fzn_node_messages_read_mark_write(1700000000123ull, text, sizeof(text));

	CHECK(n == 22u && !memcmp(text, "fzn:read/1700000000123", n)
	              && fzn_node_messages_read_mark_parse(text, n, &at) && at == 1700000000123ull,
	      "a read mark's text did not read back as its time");
	CHECK(!fzn_node_messages_read_mark_parse("fzn:read/", 9u, &at)
	              && !fzn_node_messages_read_mark_parse("fzn:read/12a", 12u, &at)
	              && !fzn_node_messages_read_mark_parse("fzn:read/ 12", 12u, &at)
	              && !fzn_node_messages_read_mark_parse("see fzn:read/12", 15u, &at)
	              && !fzn_node_messages_read_mark_parse("fzn:read/123456789012345678901", 30u, &at),
	      "a line that is not exactly a read mark was taken for one");
	CHECK(!fzn_node_messages_read_mark_write(1u, text, 10u), "a read mark was written past its room");
}

/* THE TYPING WORD, sec 1785: both states written and read back; a word of
 * another type, a state past 1, or a length not its own is none. */
static void test_the_typing_word(void)
{
	uint8_t word[8];
	int typing = -1;
	size_t n = fzn_node_messages_typing_write(1, word, sizeof(word));

	CHECK(n == FZN_NODE_MESSAGES_TYPING_LEN && word[0] == FZN_CMD_MESSAGES
	              && word[1] == FZN_NODE_MESSAGES_TYPING && fzn_node_messages_typing_read(word, n, &typing)
	              && typing == 1,
	      "typing did not read back as typing");
	n = fzn_node_messages_typing_write(0, word, sizeof(word));
	CHECK(n == FZN_NODE_MESSAGES_TYPING_LEN && fzn_node_messages_typing_read(word, n, &typing) && typing == 0,
	      "stopped did not read back as stopped");
	word[2] = 2u;
	CHECK(!fzn_node_messages_typing_read(word, n, &typing), "a typing state past 1 was taken");
	word[2] = 1u;
	CHECK(!fzn_node_messages_typing_read(word, n + 1u, &typing)
	              && !fzn_node_messages_typing_read(word, n - 1u, &typing),
	      "a typing word of the wrong length was taken");
	word[1] = FZN_NODE_MESSAGES_READ;
	CHECK(!fzn_node_messages_typing_read(word, n, &typing), "another word was taken for typing");
	CHECK(!fzn_node_messages_typing_write(1, word, 2u), "a typing word was written past its room");
}

/* ONE STAMPED A YEAR AHEAD, sec 2221: its conversation is as new as when it came, and no newer than
 * one somebody else wrote in since. */
static void test_a_conversation_from_a_wrong_clock(void)
{
	uint8_t bob[FZN_PUBKEY_LEN], id[FZN_MESSAGE_ID_LEN];
	char row[2u * FZN_PUBKEY_LEN + 40u];
	static fzn_message_t page[1];
	const char *b, *c;
	size_t count = 0;
	uint64_t came;
	int more = 0;

	setup();
	memset(bob, 0x62, sizeof(bob));
	memset(id, 0x41, sizeof(id));
	CHECK(fzn_contact_add(&A.store_ops, X, "carol", 5u, 1u) == FZN_CONTACT_OK
	              && fzn_contact_add(&A.store_ops, bob, "bob", 3u, 1u) == FZN_CONTACT_OK,
	      "fixture: two contacts");
	clock_ms += 1000u;
	came = clock_ms;
	CHECK(fzn_messages_write(&A.nm.m, bob, FZN_MESSAGE_IN, id, came + 31536000000ull, "far", 3u) == FZN_MESSAGES_OK,
	      "fixture: a line stamped a year ahead");
	clock_ms += 5000u;
	id[0] = 0x42u;
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_IN, id, clock_ms, "since", 5u) == FZN_MESSAGES_OK, "fixture: a line since");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message newest") && (b = strstr(reply, "6262626262")) != NULL
	              && (c = strstr(reply, ",text,since")) != NULL && c < b,
	      "a contact whose clock is a year ahead is first in the list for a year");
	CHECK(fzn_messages_page(&A.nm.m, bob, 0u, page, 1u, &count, &more) == FZN_MESSAGES_OK && count == 1u
	              && page[0].stime == came + 31536000000ull && page[0].written_at < came + 5000u,
	      "fixture: its stamp kept, and when it came");
	came = page[0].written_at;
	b = strstr(reply, "6262626262");
	(void)snprintf(row, sizeof(row), ",%llu,in", (unsigned long long)came);
	CHECK(b && (c = strstr(b, row)) != NULL && c < b + 2u * FZN_PUBKEY_LEN + 4u && bin_asked(&A, 0x80)
	              && bin_newest(1, 0x62, 1, came, "far"),
	      "the time of a line stamped far ahead is not when it came, in the list of conversations");
}

static void test_every_conversations_newest_line(void)
{
	static const char REF[] = "fzn:file/"
	                          "0303030303030303030303030303030303030303030303030303030303030303/"
	                          "0404040404040404040404040404040404040404040404040404040404040404/"
	                          "2500000%20photo.jpg";
	uint8_t bob[FZN_PUBKEY_LEN], dave[FZN_PUBKEY_LEN];
	char line[700], hex[2u * FZN_PUBKEY_LEN + 1u];
	size_t i;

	setup();
	memset(bob, 0x62, sizeof(bob));
	memset(dave, 0x64, sizeof(dave));
	CHECK(fzn_contact_add(&A.store_ops, X, "carol", 5u, 1u) == FZN_CONTACT_OK
	              && fzn_contact_add(&A.store_ops, bob, "bob", 3u, 1u) == FZN_CONTACT_OK
	              && fzn_contact_add(&A.store_ops, dave, "dave", 4u, 1u) == FZN_CONTACT_OK,
	      "fixture: carol, bob and dave are contacts");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "add message carol in " ID2 " at 12345 hi") && replied("ok"),
	      "fixture: carol's older line");
	snprintf(line, sizeof(line), "add message carol out " ID1 " at 30000 %s", REF);
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, line) && replied("ok"), "fixture: a file sent to carol, newer");
	snprintf(line, sizeof(line), "add message bob in " ID3 " at 20000 ");
	for (i = 0; i < 100u; i++)
		strcat(line, "a");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, line) && replied("ok"), "fixture: bob's long line");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message newest") && replied("ok 3 0 3 "),
	      "three conversations, every one shown");
	for (i = 0; i < FZN_PUBKEY_LEN; i++)
		snprintf(hex + 2u * i, 3u, "%02x", X[i]);
	{
		const char *carol = strstr(reply, hex), *b = strstr(reply, "6262626262"),
		           *d = strstr(reply, "6464646464");
		CHECK(carol && b && d && carol < b && b < d, "not newest first, with none yet last");
		CHECK(carol && strstr(carol, ",30000,out,-,file,photo.jpg") == carol + 2u * FZN_PUBKEY_LEN,
		      "carol's newest was not said as the file sent, by its name");
		CHECK(b && strstr(b, ",20000,in,-,text,") && strlen(strstr(b, ",text,") + 6) >= 60u
		              && strncmp(strstr(b, ",text,") + 6 + 60, " 6464", 5) == 0,
		      "bob's long line was not cut to sixty characters");
		CHECK(d && strstr(d, ",0,-,-,none,"), "dave, with no line yet, was not listed so");
	}
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message newest 2") && replied("ok 3 2 1 ")
	              && strstr(reply, "6464646464"),
	      "a page from 2 did not start at the third");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message newest x") && replied("malformed"),
	      "a FROM that is not a number was taken");

	/* THE SAME, IN BINARY, sec 1155: a row each in the same order, the same
	 * time, kind and text, and then an ok. */
	CHECK(bin_asked(&A, 0x80) && bin.n == 4u && bin_newest(0, X[0], 2, 30000u, "photo.jpg")
	              && bin_newest(1, 0x62, 1, 20000u, "aaaa") && bin_newest(2, 0x64, 0, 0u, "")
	              && bin.len[3] == 3u && bin.m[3][0] == 0x13 && bin.m[3][1] == 0,
	      "the newest lines in binary were not the text listing's, then an ok");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message unread") && bin_asked(&A, 0x81)
	              && bin.n >= 1u && (size_t)atoi(reply + 3) == bin.n - 1u && bin.m[bin.n - 1u][0] == 0x13,
	      "the unread counts in binary were not one a conversation, then an ok");
	/* NOBODY'S ANY MORE, sec 2289: counted in neither. */
	A.nm.stands = nobody_stands;
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message unread") && replied("ok 0 0 0") && bin_asked(&A, 0x81) && bin.n == 1u
	              && bin.m[0][0] == 0x13,
	      "the lines of nobody here were counted unread");
	A.nm.stands = NULL;
	CHECK(bin_asked(&A, 0x99) && bin.n == 1u && bin.m[0][0] == 0x13 && bin.m[0][1] == 2,
	      "no such listing was not malformed");

	/* A CALL NEWER THAN ANY LINE, sec 1270: dave's missed voice call, rung
	 * at 40 s, lists him first, as the call, in text and binary; carol's
	 * call older than her file leaves her listed by the file. */
	{
		fzn_message_call_t call;
		const uint8_t *m;
		size_t at;

		memset(&call, 0, sizeof(call));
		call.direction = FZN_MESSAGE_IN;
		call.kinds = 1u;
		call.outcome = FZN_MESSAGE_CALL_MISSED;
		memset(call.id, 0x31, sizeof(call.id));
		call.started = 40u;
		CHECK(fzn_messages_call(&A.nm.m, dave, &call) == FZN_MESSAGES_OK, "fixture: dave's missed call");
		call.direction = FZN_MESSAGE_OUT;
		call.outcome = FZN_MESSAGE_CALL_ANSWERED;
		call.seconds = 42u;
		memset(call.id, 0x32, sizeof(call.id));
		call.started = 1u;
		CHECK(fzn_messages_call(&A.nm.m, X, &call) == FZN_MESSAGES_OK, "fixture: carol's older call");
		CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message newest") && replied("ok 3 0 3 6464646464")
		              && strstr(reply, ",40000,in,-,call,2:1:0 "),
		      "a missed call newer than any line did not list its conversation first, as the call");
		CHECK(strstr(reply, ",30000,out,-,file,photo.jpg"), "a call older than the newest line displaced it");
		CHECK(bin_asked(&A, 0x80) && bin.n == 4u && bin_newest(0, 0x64, 5, 40000u, ""),
		      "the call in binary was not the newest row, of kind call");
		m = bin.m[0];
		at = 2u + 32u + 8u + 1u + 1u;
		at += 1u + m[at];
		at += 2u + (((size_t)m[at] << 8) | m[at + 1u]);
		CHECK(bin.len[0] == at + 6u && m[at] == FZN_MESSAGE_CALL_MISSED && m[at + 1u] == 1u
		              && m[at + 2u] == 0 && m[at + 5u] == 0,
		      "the call's outcome, kinds and seconds were not in its binary row");
	}

	/* A CONVERSATION'S LINES IN BINARY, sec 1159: carol's two, newest first,
	 * as `list message carol` has them -- id, direction, readable, time and
	 * her name -- then an ok; everyone's held to MAX; a key that is no
	 * contact or group refused, where no lines would read as an empty one. */
	{
		uint8_t req[41] = { 0x0a, 0x84, 1 };
		const uint8_t *m;

		memcpy(req + 3, X, 32);
		req[40] = 20;
		memset(&bin, 0, sizeof(bin));
		CHECK(fzn_node_messages_binary(&A.nm, req, sizeof(req), bin_put, NULL) && bin.n == 3u
		              && bin.m[2][0] == 0x13 && bin.m[2][1] == 0,
		      "carol's lines in binary were not two rows and an ok");
		m = bin.m[0];
		CHECK(bin.len[0] > 76u && m[1] == 0x85 && memcmp(m + 2, X, 32) == 0 && m[34] == 0x01 && m[49] == 0x01
		              && m[50] == 0 && m[51] == 1 && m[53] == 1 && m[60] == (30000u >> 8) && m[61] == (30000u & 0xffu)
		              && m[70] == 5 && memcmp(m + 71, "carol", 5) == 0,
		      "carol's newest line in binary was not the file sent, by its id, time and her name");
		m = bin.m[1];
		CHECK(m[34] == 0x02 && m[51] == 0 && m[53] == 1 && m[60] == (12345u >> 8) && m[61] == (12345u & 0xffu),
		      "carol's older line in binary was not the one she sent");
		req[2] = 0;
		memset(req + 3, 0, 32);
		req[40] = 2;
		memset(&bin, 0, sizeof(bin));
		CHECK(fzn_node_messages_binary(&A.nm, req, sizeof(req), bin_put, NULL) && bin.n == 3u
		              && bin.m[2][0] == 0x13 && bin.m[2][1] == 0,
		      "everyone's lines in binary were not held to the two asked");
		/* FROM ONE ON, sec 2006: the second of those, the place found from the
		 * lines passed. */
		{
			uint8_t second[16];

			memcpy(second, bin.m[1] + 34, 16u);
			req[38] = 1;
			req[40] = 1;
			memset(&bin, 0, sizeof(bin));
			CHECK(fzn_node_messages_binary(&A.nm, req, sizeof(req), bin_put, NULL) && bin.n == 2u
			              && memcmp(bin.m[0] + 34, second, 16u) == 0 && bin.m[1][0] == 0x13,
			      "everyone's lines in binary from one on were not the second line alone");
			req[38] = 0;
		}
		req[2] = 1;
		memset(req + 3, 0x77, 32);
		memset(&bin, 0, sizeof(bin));
		CHECK(fzn_node_messages_binary(&A.nm, req, sizeof(req), bin_put, NULL) && bin.n == 1u
		              && bin.m[0][0] == 0x13 && bin.m[0][1] == 3,
		      "a key that is no contact or group was listed as an empty conversation");
	}

	/* A CONVERSATION'S PAGE AFTER A PLACE, sec 2006: carol's by her name, a
	 * line a page -- her newest, then where the page ended with more to
	 * come, then an ok; from that place her older one, and nothing after
	 * it; a name nobody holds refused in words. */
	{
		uint8_t req[2u + 1u + 5u + 2u + 49u] = { 0x0a, 0x97, 5, 'c', 'a', 'r', 'o', 'l', 0, 1 };

		memset(&bin, 0, sizeof(bin));
		CHECK(fzn_node_messages_binary(&A.nm, req, sizeof(req), bin_put, NULL) && bin.n == 3u
		              && bin.m[0][1] == 0x85 && bin.m[0][34] == 0x01 && bin.m[1][1] == 0x98 && bin.len[1] == 52u
		              && bin.m[1][2] == 1 && bin.m[1][51] == 1 && bin.m[2][0] == 0x13 && bin.m[2][1] == 0,
		      "carol's first page after no place was not her newest line, where it ended and an ok");
		memcpy(req + 10, bin.m[1] + 2, 49u);
		memset(&bin, 0, sizeof(bin));
		CHECK(fzn_node_messages_binary(&A.nm, req, sizeof(req), bin_put, NULL) && bin.n == 3u
		              && bin.m[0][1] == 0x85 && bin.m[0][34] == 0x02 && bin.m[1][1] == 0x98 && bin.m[1][51] == 0
		              && bin.m[2][1] == 0,
		      "carol's page after the place given was not her older line alone, with nothing after it");
		memcpy(req + 3, "nobod", 5u);
		memset(&bin, 0, sizeof(bin));
		CHECK(fzn_node_messages_binary(&A.nm, req, sizeof(req), bin_put, NULL) && bin.n == 1u
		              && bin.m[0][0] == 0x13 && bin.m[0][1] == 3,
		      "a name nobody holds was listed as an empty conversation");
	}

	/* A CONVERSATION READ IN BINARY, sec 1223: carol's, to her newest line,
	 * ok; again at the same line, ok with `unchanged`, which tells nobody. */
	{
		uint8_t req[50] = { 0x0a, 0x87 }, lines[41] = { 0x0a, 0x84, 1 };

		memcpy(lines + 3, X, 32);
		lines[40] = 1;
		memset(&bin, 0, sizeof(bin));
		CHECK(fzn_node_messages_binary(&A.nm, lines, sizeof(lines), bin_put, NULL) && bin.n == 2u
		              && bin.m[0][1] == 0x85,
		      "fixture: carol's newest line");
		memcpy(req + 2, X, 32);
		memcpy(req + 34, bin.m[0] + 34, 16);
		memset(&bin, 0, sizeof(bin));
		CHECK(fzn_node_messages_binary(&A.nm, req, sizeof(req), bin_put, NULL) && bin.n == 1u
		              && bin.m[0][0] == 0x13 && bin.m[0][1] == 0 && bin.m[0][2] == 0,
		      "carol's conversation read in binary was not a bare ok");
		memset(&bin, 0, sizeof(bin));
		CHECK(fzn_node_messages_binary(&A.nm, req, sizeof(req), bin_put, NULL) && bin.n == 1u
		              && bin.m[0][1] == 0 && bin.m[0][2] == 9 && memcmp(bin.m[0] + 3, "unchanged", 9) == 0,
		      "a read at the line already read was not ok, unchanged");
	}

	/* A CONVERSATION'S LINES BY ITS NAME, sec 2007: the name made its key
	 * here, carol's newest line as by her key; a name nobody has is said
	 * malformed, for the client to ask the verb, whose refusal says why. */
	{
		uint8_t named[14] = { 0x0a, 0x99, 5, 'c', 'a', 'r', 'o', 'l', 0, 0, 0, 0, 0, 1 },
		        nobody[15] = { 0x0a, 0x99, 6, 'n', 'o', 'b', 'o', 'd', 'y', 0, 0, 0, 0, 0, 1 };

		memset(&bin, 0, sizeof(bin));
		CHECK(fzn_node_messages_binary(&A.nm, named, sizeof(named), bin_put, NULL) && bin.n == 2u
		              && bin.m[0][1] == 0x85 && memcmp(bin.m[0] + 2, X, 32) == 0 && bin.m[1][0] == 0x13
		              && bin.m[1][1] == 0,
		      "carol's lines asked by her name were not her newest line, then ok");
		memset(&bin, 0, sizeof(bin));
		CHECK(fzn_node_messages_binary(&A.nm, nobody, sizeof(nobody), bin_put, NULL) && bin.n == 1u
		              && bin.m[0][0] == 0x13 && bin.m[0][1] == 2u /* malformed */,
		      "a name nobody has was not said malformed, for the verb to explain");
	}

	/* A LINE SENT IN BINARY, sec 1161: written to carol as the verb writes
	 * it, listed by its id; a key nobody holds refused in words; a file not
	 * held here refused; an attachment's name too long malformed. */
	{
		uint8_t req[2 + 32 + 16 + 1 + 32 + 2 + 80] = { 0x0a, 0x86 };
		const size_t head = 2u + 32u + 16u + 1u + 32u;

		memcpy(req + 2, X, 32);
		memset(req + 34, 0x09, 16);
		req[head + 1] = 11;
		memcpy(req + head + 2, "hello there", 11);
		memset(&bin, 0, sizeof(bin));
		CHECK(fzn_node_messages_binary(&A.nm, req, head + 2u + 11u, bin_put, NULL) && bin.n == 1u
		              && bin.m[0][0] == 0x13 && bin.m[0][1] == 0,
		      "a line sent in binary was not taken");
		CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message carol")
		              && strstr(reply, ",09090909090909090909090909090909,out,-,") && strstr(reply, "hello%20there"),
		      "the line sent in binary was not carol's, by its id and text");
		memset(req + 2, 0x77, 32);
		memset(&bin, 0, sizeof(bin));
		CHECK(fzn_node_messages_binary(&A.nm, req, head + 2u + 11u, bin_put, NULL) && bin.n == 1u
		              && bin.m[0][1] == 3 && bin.len[0] > 4u && memcmp(bin.m[0] + 3, "no contact or group", 19) == 0,
		      "a line to a key nobody holds was not refused in words");
		memcpy(req + 2, X, 32);
		req[50] = 1;
		memset(req + 51, 0x5a, 32);
		req[head + 1] = 9;
		memcpy(req + head + 2, "photo.jpg", 9);
		memset(&bin, 0, sizeof(bin));
		CHECK(fzn_node_messages_binary(&A.nm, req, head + 2u + 9u, bin_put, NULL) && bin.n == 1u
		              && bin.m[0][1] == 3,
		      "an attachment of a file not held here was taken");
		req[head + 1] = 70;
		memset(req + head + 2, 'n', 70);
		memset(&bin, 0, sizeof(bin));
		CHECK(fzn_node_messages_binary(&A.nm, req, head + 2u + 70u, bin_put, NULL) && bin.n == 1u
		              && bin.m[0][1] == 2,
		      "an attachment's name past 64 bytes was not malformed");
	}
}

/* EVERY CONVERSATION'S PAST CALLS TOGETHER, sec 2155: contacts' and a group's,
 * newest first whichever they are in, two of one second in one order, and a
 * part of them past the newest. */
struct every_call {
	uint8_t first[8], whose[8];
	int group[8];
	size_t n;
};

static void every_call_put(void *ctx, const uint8_t whose[FZN_PUBKEY_LEN], int group, const fzn_message_call_t *c)
{
	struct every_call *e = ctx;

	if (e->n < 8u) {
		e->first[e->n] = c->id[0];
		e->whose[e->n] = whose[0];
		e->group[e->n] = group;
	}
	e->n++;
}

static void test_every_conversations_calls(void)
{
	static fzn_group_t crew;
	static const struct {
		uint8_t id, whose;
		uint64_t started;
	} RUNG[] = { { 0x11, 'X', 50 }, { 0x12, 'X', 10 }, { 0x13, 'b', 30 }, { 0x14, 'b', 20 }, { 0x15, 'g', 40 }, { 0x16, 'g', 20 } };
	static const uint8_t WANT[] = { 0x11, 0x15, 0x13, 0x14, 0x16, 0x12 };
	struct every_call got;
	uint8_t bob[FZN_PUBKEY_LEN];
	size_t i, total = 9;

	setup();
	memset(bob, 0x62, sizeof(bob));
	memset(&got, 0, sizeof(got));
	CHECK(fzn_node_messages_calls_each(&A.nm, 0, 10u, &total, every_call_put, &got) && !total && !got.n,
	      "nobody called, and there were calls");
	memset(&crew, 0, sizeof(crew));
	memset(crew.id, 0x9e, sizeof(crew.id));
	memcpy(crew.members[0], bob, FZN_PUBKEY_LEN);
	crew.n_members = 1;
	CHECK(fzn_contact_add(&A.store_ops, X, "carol", 5u, 1u) == FZN_CONTACT_OK
	              && fzn_contact_add(&A.store_ops, bob, "bob", 3u, 1u) == FZN_CONTACT_OK
	              && fzn_group_log_put(&A.store_ops, &crew) == FZN_GROUP_LOG_OK,
	      "fixture: two contacts and a group");
	for (i = 0; i < sizeof(RUNG) / sizeof(RUNG[0]); i++) {
		fzn_message_call_t call;

		memset(&call, 0, sizeof(call));
		call.direction = FZN_MESSAGE_IN;
		call.kinds = 1u;
		call.outcome = FZN_MESSAGE_CALL_MISSED;
		call.started = RUNG[i].started;
		memset(call.id, RUNG[i].id, sizeof(call.id));
		CHECK(fzn_messages_call(&A.nm.m, RUNG[i].whose == 'X' ? X : RUNG[i].whose == 'b' ? bob : crew.id, &call)
		              == FZN_MESSAGES_OK,
		      "fixture: a call kept");
	}
	CHECK(fzn_node_messages_calls_each(&A.nm, 0, 10u, &total, every_call_put, &got) && total == 6u && got.n == 6u
	              && !memcmp(got.first, WANT, sizeof(WANT)),
	      "the calls of three conversations were not one list, newest first");
	CHECK(got.group[1] && got.whose[1] == 0x9e && !got.group[2] && got.whose[2] == 0x62 && got.whose[0] == X[0],
	      "a call was not said to be in its own conversation");
	memset(&got, 0, sizeof(got));
	CHECK(fzn_node_messages_calls_each(&A.nm, 2u, 2u, &total, every_call_put, &got) && total == 6u && got.n == 2u
	              && got.first[0] == 0x13 && got.first[1] == 0x14,
	      "two past the two newest were not those");
	memset(&got, 0, sizeof(got));
	CHECK(fzn_node_messages_calls_each(&A.nm, 6u, 2u, &total, every_call_put, &got) && !got.n, "past the last there were more");
}

static void test_the_verbs_need_the_user(void)
{
	static const char *const verbs[] = {
		"add message carol out " ID2 " not%20from%20the%20user",
		"set message carol out " ID1 " delivered",
		"set message carol read " ID1,
		"list message carol",
		"list message",
		"get message owed",
		"get message carol unread",
	};
	static const fzn_origin_t origins[] = { FZN_ORIGIN_LOCAL, FZN_ORIGIN_REMOTE,
		                                (fzn_origin_t)0, (fzn_origin_t)99 };
	char before[sizeof(reply)], owed[sizeof(reply)];
	size_t v, o;
	int denied = 1;

	setup();
	CHECK(fzn_contact_add(&A.store_ops, X, "carol", 5u, 1u) == FZN_CONTACT_OK,
	      "fixture: carol is a contact");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "add message carol out " ID1 " hello") && replied("ok"),
	      "fixture: a line to carol");
	(void)verb(&A, FZN_ORIGIN_SAME_USER, "list message carol");
	memcpy(before, reply, sizeof(before));
	(void)verb(&A, FZN_ORIGIN_SAME_USER, "get message owed");
	memcpy(owed, reply, sizeof(owed));
	for (v = 0; v < sizeof(verbs) / sizeof(verbs[0]); v++)
		for (o = 0; o < sizeof(origins) / sizeof(origins[0]); o++)
			if (!verb(&A, origins[o], verbs[v]) || !replied("denied ")) {
				fprintf(stderr, "    %s, origin %d: %s\n", verbs[v], (int)origins[o], reply);
				denied = 0;
			}
	CHECK(denied, "every messages verb from another origin is denied");
	(void)verb(&A, FZN_ORIGIN_SAME_USER, "list message carol");
	CHECK(strcmp(reply, before) == 0, "the conversation is as it was");
	(void)verb(&A, FZN_ORIGIN_SAME_USER, "get message owed");
	CHECK(strcmp(reply, owed) == 0, "what is owed is as it was");
}

/* ---- keys between devices ------------------------------------------------------ */

static int readable_on(device_t *d)
{
	static fzn_message_t page[FZN_MESSAGES_PAGE_MAX];
	size_t count = 0, i;
	int more = 0, all = 1;

	if (fzn_messages_page(&d->nm.m, NULL, 0u, page, FZN_MESSAGES_PAGE_MAX, &count, &more)
	    != FZN_MESSAGES_OK)
		return -1;
	for (i = 0; i < count; i++)
		all &= page[i].readable;
	return count ? all : -1;
}

/* TOLD OF A LINE THAT OPENED, sec 2305. */
static size_t n_opened;
static void opened_said(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN])
{
	n_opened += ctx == &n_opened && !memcmp(contact, X, FZN_PUBKEY_LEN);
}

static void test_keys_travel(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];

	setup();
	A.nm.opened = opened_said;
	A.nm.opened_ctx = &n_opened;
	n_opened = 0;
	memset(id, 0x21, sizeof(id));
	CHECK(fzn_messages_write(&B.nm.m, X, FZN_MESSAGE_IN, id, 5u, "from b", 6u) == FZN_MESSAGES_OK,
	      "fixture: B writes a line");
	synced(&A);
	CHECK(fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK && t.lacking == 1u
	              && readable_on(&A) == 0,
	      "carried to A, B's line is a shell, and its key is lacked");
	CHECK(round_driven(&A, &B) && t.taken == 1u && t.lacking == 0u && readable_on(&A) == 1,
	      "A asks B, takes the key, and the line opens");
	CHECK(n_opened == 1u, "whoever shows the conversation is not told that its line opened");
	CHECK(round_with(&A, &B) && t.taken == 0u && n_opened == 1u,
	      "and asks no more for it, nor says again that it opened");
	id[0] = 0x22;
	CHECK(fzn_messages_write(&B.nm.m, X, FZN_MESSAGE_IN, id, 6u, "again", 5u) == FZN_MESSAGES_OK,
	      "fixture: B writes again, under the key A now holds");
	synced(&A);
	CHECK(fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK && t.lacking == 0u
	              && A.nm.n_gives == 0u && readable_on(&A) == 1,
	      "A reads it at once, and never offers B's key as its own");
}

/* THE HUB pulls from nobody, so it comes by keys only by being given them;
 * then a device that lacks one asks it there. */
static void test_keys_through_a_hub(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];

	setup();
	memset(id, 0x31, sizeof(id));
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, id, 5u, "from a", 6u) == FZN_MESSAGES_OK,
	      "fixture: A writes a line");
	synced(&A);
	CHECK(fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK && A.nm.n_gives == 1u,
	      "A notes its own key to give");
	CHECK(round_with(&A, &H) && t.given == 1u && A.nm.n_gives == 0u
	              && rows_in(&H.store, FZN_PERSIST_CONVERSATION_KEY) == 1u,
	      "A gives it to the hub, as its own, and gives it no more");
	synced(&B);
	CHECK(fzn_node_messages_absorb(&B.nm, &t) == FZN_MESSAGES_OK && t.lacking == 1u
	              && round_with(&B, &H) && t.taken == 1u && readable_on(&B) == 1,
	      "B, which never talks to A, asks the hub and reads A's line");
}

/* A LINE WRITTEN WHILE A GIVE IS OUT, sec 2209, of another conversation: its key comes
 * after those on their way, and is given too, where it went from the list for one sent. */
static void test_a_key_noted_while_one_is_given(void)
{
	static fzn_node_messages_rounding_t r;
	static uint8_t req[FZN_NODE_MESSAGES_REQUEST_MAX], out[FZN_NODE_MESSAGES_REPLY_MAX];
	uint8_t id[FZN_MESSAGE_ID_LEN], other[FZN_PUBKEY_LEN];
	link_t l = { &H, &A, 0 };
	size_t req_len = 0, out_len = 0;
	int ok, done = 0, turns = 0;

	setup();
	memcpy(other, X, sizeof(other));
	other[3] ^= 0x55;
	memset(id, 0x41, sizeof(id));
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, id, 5u, "one", 3u) == FZN_MESSAGES_OK
	              && fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK && A.nm.n_gives == 1u
	              && fzn_node_messages_round_begin(&r, &A.nm, req, sizeof(req), &req_len, &done) && !done,
	      "fixture: a key on its way to be given");
	id[0] = 0x42;
	CHECK(fzn_messages_write(&A.nm.m, other, FZN_MESSAGE_OUT, id, 6u, "two", 3u) == FZN_MESSAGES_OK
	              && fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK && A.nm.n_gives == 2u,
	      "fixture: another noted meanwhile");
	do {
		ok = over(&l, req, req_len, out, sizeof(out), &out_len)
		     && fzn_node_messages_round_step(&r, out, out_len, req, sizeof(req), &req_len, &done);
	} while (ok && !done && turns++ < 8);
	CHECK(ok && done && r.tally.given == 2u && A.nm.n_gives == 0u && rows_in(&H.store, FZN_PERSIST_CONVERSATION_KEY) == 2u,
	      "a key noted while another was given was dropped, and never given");
}

/* A START, sec 2170: what was taken in before is not read again at once. The keys of its
 * lines are noted, those this device gives and those it lacks, a step at a time; and what
 * came meanwhile is taken in without waiting for that. */
#define START_LINES 300u
static void test_a_start_notes_keys_in_steps(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t steps = 0, reads;
	uint32_t k;
	int ok = 1;

	setup();
	memset(id, 0, sizeof(id));
	for (k = 0; k < START_LINES && ok; k++) {
		fzn_put_be32(id, k + 1u);
		ok = fzn_messages_write(&B.nm.m, X, FZN_MESSAGE_IN, id, k + 1u, "old", 3u) == FZN_MESSAGES_OK;
	}
	fzn_put_be32(id, 1u);
	ok = ok && fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, id, 5u, "mine", 4u) == FZN_MESSAGES_OK;
	synced(&A);
	CHECK(ok && fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK && t.lacking == 1u && t.read == 1u,
	      "fixture: B's lines carried to A, their key lacked");
	CHECK(!fzn_node_messages_keys_left(&A.nm), "lines just taken in had their keys still to note");
	(void)fzn_node_messages_init(&A.nm, &A.store_ops, &A.journal, A.pub, &A.sign, &RNG, &AEAD, &HASH, now_ms);
	fzn_put_be32(id, START_LINES + 1u);
	CHECK(fzn_messages_write(&B.nm.m, X, FZN_MESSAGE_IN, id, START_LINES + 1u, "new", 3u) == FZN_MESSAGES_OK, "fixture");
	synced(&A);
	reads = records_read;
	CHECK(fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK && t.read == 1u
	              && fzn_messages_held(&A.nm.m, X, FZN_MESSAGE_IN, id),
	      "what came after a start was not taken in at once");
	CHECK(records_read - reads < 2u * FZN_NODE_MESSAGES_KEYS_STEP, "a start's first absorb read every line again");
	CHECK(fzn_node_messages_keys_left(&A.nm), "nothing was left to note after one step");
	while (fzn_node_messages_keys_left(&A.nm) && steps++ < 100u)
		CHECK(fzn_node_messages_keys_step(&A.nm) == FZN_MESSAGES_OK, "a step was refused");
	CHECK(steps >= 2u && steps < 10u && A.nm.n_lacks == 1u && A.nm.n_gives == 1u,
	      "after a start the key lacked, or the one to give, was not noted");
	CHECK(round_driven(&A, &B) && t.taken == 1u && readable_on(&A) == 1, "and so it was not asked for");
}

static int rec_cut(void *ctx, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint64_t from, uint64_t below)
{
	recs_t *s = (recs_t *)ctx;
	size_t i, n = 0;

	for (i = 0; i < s->n; i++)
		if (s->r[i].stream != stream || s->r[i].seq < from || s->r[i].seq >= below
		    || memcmp(s->r[i].issuer, issuer, FZN_PUBKEY_LEN) != 0)
			s->r[n++] = s->r[i];
	s->n = n;
	return 1;
}

/* A AND B followed at A as a start does, by a journal that can be cut. */
static void a_follows(void)
{
	static const fzn_record_store_ops_t cut_ops = { rec_put, rec_get, &shared, rec_cut };
	uint8_t keys[2][FZN_PUBKEY_LEN];

	memcpy(keys[0], A.pub, FZN_PUBKEY_LEN);
	memcpy(keys[1], B.pub, FZN_PUBKEY_LEN);
	(void)fzn_node_journal_init_store(&A.journal, &cut_ops, &A.sign, &HASH);
	A.journal.keep = &A.store_ops;
	(void)fzn_node_messages_devices(&A.nm, (const uint8_t(*)[FZN_PUBKEY_LEN])keys, 2u);
}

/* A STARTS AGAIN with what is at `path` of its keys, takes in what came, and has every key
 * noted: how many records it read for that. */
static size_t started_with_keys(fzn_message_keys_t *kept, const char *path)
{
	size_t steps = 0, before;

	(void)fzn_node_messages_init(&A.nm, &A.store_ops, &A.journal, A.pub, &A.sign, &RNG, &AEAD, &HASH, now_ms);
	fzn_message_keys_free(kept);
	(void)fzn_message_keys_load(kept, path, A.pub, &A.sign, &HASH);
	fzn_node_messages_use_keys_kept(&A.nm, kept);
	a_follows();
	before = records_read;
	CHECK(fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK, "a start's first absorb was refused");
	while (fzn_node_messages_keys_left(&A.nm) && steps++ < 100u)
		CHECK(fzn_node_messages_keys_step(&A.nm) == FZN_MESSAGES_OK, "a step was refused");
	return records_read - before;
}

/* THE KEYS A RUN NOTED, KEPT, sec 2178: the next reads the lines that came since, and has
 * the same keys lacked and to give as one that reads every line. */
static void test_a_start_takes_the_keys_kept(void)
{
	static const uint8_t Y[FZN_PUBKEY_LEN] = { 0x59, 9 };
	static fzn_message_keys_t kept;
	fzn_message_keys_mark_t other;
	uint8_t id[FZN_MESSAGE_ID_LEN];
	char path[64];
	uint32_t k;
	uint64_t end;
	size_t i;
	int ok = 1;
	FILE *f;

	setup();
	(void)snprintf(path, sizeof(path), "/tmp/fzn-message-keys-%ld", (long)getpid());
	memset(id, 0, sizeof(id));
	for (k = 0; k < START_LINES && ok; k++) {
		fzn_put_be32(id, k + 1u);
		ok = fzn_messages_write(&B.nm.m, X, FZN_MESSAGE_IN, id, k + 1u, "old", 3u) == FZN_MESSAGES_OK;
	}
	fzn_put_be32(id, 1u);
	ok = ok && fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, id, 5u, "mine", 4u) == FZN_MESSAGES_OK;
	a_follows();
	CHECK(ok && started_with_keys(&kept, path) >= START_LINES && A.nm.n_lacks == 1u && A.nm.n_gives == 1u,
	      "fixture: B's lines at A, their key lacked and its own to give");
	CHECK(fzn_node_messages_keys_save(&A.nm, path), "the keys were not saved");
	CHECK(started_with_keys(&kept, path) < 8u && A.nm.n_lacks == 1u && A.nm.n_gives == 1u,
	      "a start with the keys kept read the lines for them, or has not the same");

	/* A KILL: a line under another key came since, and nothing was saved. */
	fzn_put_be32(id, 7000u);
	CHECK(fzn_messages_write(&B.nm.m, Y, FZN_MESSAGE_IN, id, 9u, "new", 3u) == FZN_MESSAGES_OK, "fixture");
	a_follows();
	CHECK(fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK && A.nm.n_lacks == 2u, "fixture: a second key lacked");
	CHECK(started_with_keys(&kept, path) < 12u && A.nm.n_lacks == 2u && A.nm.n_gives == 1u,
	      "the key of a line that came after the keys were kept is not noted");

	/* NO ROOM for them, and then room: none is lost, and no line read for it. */
	{
		static fzn_node_message_key_t lacks[8], gives[8];

		CHECK(fzn_node_messages_keys_save(&A.nm, path), "fixture: saved");
		(void)fzn_node_messages_init(&A.nm, &A.store_ops, &A.journal, A.pub, &A.sign, &RNG, &AEAD, &HASH, now_ms);
		fzn_message_keys_free(&kept);
		CHECK(fzn_message_keys_load(&kept, path, A.pub, &A.sign, &HASH), "fixture: loaded");
		fzn_node_messages_use_keys_kept(&A.nm, &kept);
		a_follows();
		A.nm.keys_cap = 1u;
		(void)fzn_node_messages_absorb(&A.nm, &t);
		CHECK(A.nm.n_lacks == 1u && A.nm.keys_wanted, "fixture: a key past the room");
		i = records_read;
		CHECK(fzn_node_messages_use_keys(&A.nm, lacks, gives, 8u) && fzn_node_messages_keys_step(&A.nm) == FZN_MESSAGES_OK
		              && A.nm.n_lacks == 2u && A.nm.n_gives == 1u && records_read == i,
		      "a key past the room was not noted once there was some, or the lines were read for it");
	}

	/* THE KEY CAME while the host was down: asked of the store, not of the file. */
	{
		uint8_t key[FZN_CONVERSATION_KEY_LEN];
		size_t at;

		for (at = 0; at < A.nm.n_lacks && memcmp(A.nm.lacks[at].contact, Y, FZN_PUBKEY_LEN) != 0; at++)
			;
		CHECK(at < A.nm.n_lacks && fzn_messages_key_get(&B.nm.m, Y, A.nm.lacks[at].epoch, B.pub, 0u, key)
		              && fzn_messages_key_take(&A.nm.m, Y, A.nm.lacks[at].epoch, B.pub, key, NULL) == FZN_MESSAGES_OK,
		      "fixture: the key given");
		CHECK(started_with_keys(&kept, path) < 12u && A.nm.n_lacks == 1u && fzn_node_messages_keys_save(&A.nm, path),
		      "a key held since is still said to be lacked");
	}

	/* ANOTHER HISTORY: the file ends at a record that is not the store's. */
	end = fzn_node_journal_received(&A.journal, B.pub, FZN_MESSAGE_STREAM);
	memset(&other, 0, sizeof(other));
	memcpy(other.device, B.pub, FZN_PUBKEY_LEN);
	other.seq = end;
	memset(other.id, 0x77, sizeof(other.id));
	{
		static fzn_message_keys_t none;

		CHECK(fzn_message_keys_save(&none, &other, 1u, path, &A.sign, &HASH), "fixture: of another history");
	}
	CHECK(started_with_keys(&kept, path) >= START_LINES && A.nm.n_lacks == 1u && A.nm.n_gives == 1u,
	      "keys of another history were taken, and those of these lines are not known");

	/* SOME OF THE LINES UNDER A KEY CUT from the journal, and then all: nobody asks for it. */
	CHECK(fzn_node_messages_keys_save(&A.nm, path)
	              && fzn_node_journal_cut(&A.journal, B.pub, FZN_MESSAGE_STREAM, 100u, NULL) == FZN_NODE_JOURNAL_OK
	              && started_with_keys(&kept, path) < 12u && A.nm.n_lacks == 1u,
	      "the key of lines still in the journal is not asked for, as older ones were cut");
	CHECK(fzn_node_messages_keys_save(&A.nm, path)
	              && fzn_node_journal_cut(&A.journal, B.pub, FZN_MESSAGE_STREAM, end, NULL) == FZN_NODE_JOURNAL_OK,
	      "fixture: cut");
	CHECK(started_with_keys(&kept, path) < 12u && A.nm.n_lacks == 0u && A.nm.n_gives == 1u,
	      "a key no line in the journal is under is still asked for");

	/* A BYTE OF IT CHANGED, or its end gone: none of it is taken. */
	CHECK(fzn_node_messages_keys_save(&A.nm, path) && (f = fopen(path, "r+b")) != NULL, "fixture: the file");
	(void)fseek(f, 20, SEEK_SET);
	(void)fputc(0x5a, f);
	(void)fclose(f);
	fzn_message_keys_free(&kept);
	CHECK(!fzn_message_keys_load(&kept, path, A.pub, &A.sign, &HASH) && !kept.n && !kept.n_marks, "a file changed was taken");
	CHECK(started_with_keys(&kept, path) && fzn_node_messages_keys_save(&A.nm, path) && truncate(path, 100) == 0
	              && !fzn_message_keys_load(&kept, path, A.pub, &A.sign, &HASH),
	      "a file cut short was taken");

	/* RECORDS FOUND GONE from a stream: what comes in their place is new. */
	setup();
	a_follows();
	for (k = 0; k < 10u && ok; k++) {
		fzn_put_be32(id, k + 1u);
		ok = fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, id, k + 1u, "mine", 4u) == FZN_MESSAGES_OK;
	}
	CHECK(ok && fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK
	              && fzn_node_journal_take_back(&A.journal, A.pub, FZN_MESSAGE_STREAM, 5u) == FZN_NODE_JOURNAL_OK,
	      "fixture: five of ten records gone");
	CHECK(fzn_node_messages_back(&A.nm, A.pub, 5u), "fixture: told so");
	fzn_put_be32(id, 11u);
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, id, 11u, "mine", 4u) == FZN_MESSAGES_OK
	              && fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK
	              && fzn_messages_held(&A.nm.m, X, FZN_MESSAGE_OUT, id) && A.nm.cursors[0].at == 6u,
	      "a line written where records were gone is not taken in");
	/* AND FOUND GONE BY A START that read them all, before it had a cursor. */
	CHECK(fzn_node_journal_take_back(&A.journal, A.pub, FZN_MESSAGE_STREAM, 3u) == FZN_NODE_JOURNAL_OK, "fixture");
	(void)started_with_keys(&kept, path);
	CHECK(fzn_node_messages_back(&A.nm, A.pub, 3u), "fixture: told, as a start does");
	fzn_put_be32(id, 12u);
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, id, 12u, "mine", 4u) == FZN_MESSAGES_OK
	              && fzn_messages_held(&A.nm.m, X, FZN_MESSAGE_OUT, id),
	      "after a start that found records gone, a line written is listed nowhere");
	fzn_message_keys_free(&kept);
	CHECK(unlink(path) == 0, "the file of keys would not go");
}

static void test_keys_cannot_be_planted(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN], key[FZN_CONVERSATION_KEY_LEN];
	uint8_t give[FZN_NODE_MESSAGES_HEAD_LEN + FZN_PUBKEY_LEN + 4u + FZN_CONVERSATION_KEY_LEN];
	uint8_t out[FZN_NODE_MESSAGES_REPLY_MAX];
	link_t extra;
	size_t n;

	setup();
	memset(id, 0x41, sizeof(id));
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, id, 5u, "mine", 4u) == FZN_MESSAGES_OK
	              && fzn_messages_key_get(&A.nm.m, X, 681u, A.pub, 0u, key),
	      "fixture: A's line, and its key");
	CHECK(fzn_messages_key_take(&H.nm.m, X, 681u, A.pub, key, NULL) == FZN_MESSAGES_OK,
	      "fixture: the hub holds A's key");
	/* B GIVES A KEY FOR THE SAME CONVERSATION AND MONTH: it is kept as
	 * B's, never as A's, and A's at the hub is untouched. */
	give[0] = FZN_CMD_MESSAGES;
	give[1] = FZN_NODE_MESSAGES_GIVE;
	give[2] = 1u;
	memcpy(give + 3, X, FZN_PUBKEY_LEN);
	give[3 + FZN_PUBKEY_LEN] = 0;
	give[4 + FZN_PUBKEY_LEN] = 0;
	give[5 + FZN_PUBKEY_LEN] = 0x02;
	give[6 + FZN_PUBKEY_LEN] = 0xa9; /* 681 */
	memset(give + 7 + FZN_PUBKEY_LEN, 0x66, FZN_CONVERSATION_KEY_LEN);
	n = fzn_node_messages_remote(&H.nm, B.pub, give, sizeof(give), out, sizeof(out));
	{
		uint8_t held[FZN_CONVERSATION_KEY_LEN];

		CHECK(n == FZN_NODE_MESSAGES_GIVEN_LEN && out[2] == 1u
		              && fzn_messages_key_get(&H.nm.m, X, 681u, A.pub, 0u, held)
		              && memcmp(held, key, sizeof(key)) == 0
		              && fzn_messages_key_get(&H.nm.m, X, 681u, B.pub, 0u, held)
		              && held[0] == 0x66u,
		      "a key B gives is kept as B's, and A's is untouched");
	}
	/* A GIVES ANOTHER KEY FOR A PLACE THE HUB HOLDS ONE OF, sec 2184: kept beside it,
	 * and the first stands; the zeros of a key no longer held are none, and as many as
	 * are kept are no more. */
	{
		uint8_t held[FZN_CONVERSATION_KEY_LEN];
		uint8_t byte;

		memset(give + 7 + FZN_PUBKEY_LEN, 0x77, FZN_CONVERSATION_KEY_LEN);
		n = fzn_node_messages_remote(&H.nm, A.pub, give, sizeof(give), out, sizeof(out));
		CHECK(n == FZN_NODE_MESSAGES_GIVEN_LEN && out[2] == 1u && out[3] == 0u
		              && fzn_messages_key_get(&H.nm.m, X, 681u, A.pub, 0u, held) && !memcmp(held, key, sizeof(key))
		              && fzn_messages_key_get(&H.nm.m, X, 681u, A.pub, 1u, held) && held[0] == 0x77u,
		      "a different key for a place held is not beside the first");
		memset(give + 7 + FZN_PUBKEY_LEN, 0, FZN_CONVERSATION_KEY_LEN);
		n = fzn_node_messages_remote(&H.nm, A.pub, give, sizeof(give), out, sizeof(out));
		CHECK(n == FZN_NODE_MESSAGES_GIVEN_LEN && out[2] == 0u && out[3] == 1u, "zeros were taken for a key");
		for (byte = 0x78u; byte < 0x7bu; byte++) {
			memset(give + 7 + FZN_PUBKEY_LEN, byte, FZN_CONVERSATION_KEY_LEN);
			n = fzn_node_messages_remote(&H.nm, A.pub, give, sizeof(give), out, sizeof(out));
		}
		CHECK(n == FZN_NODE_MESSAGES_GIVEN_LEN && out[2] == 0u && out[3] == 1u
		              && fzn_messages_key_get(&H.nm.m, X, 681u, A.pub, 0u, held) && !memcmp(held, key, sizeof(key)),
		      "a key past as many as are kept was taken, or put another out");
	}
	/* AN ANSWER CARRYING A KEY NOBODY ASKED FOR is not taken. */
	synced(&B);
	CHECK(fzn_node_messages_absorb(&B.nm, &t) == FZN_MESSAGES_OK && t.lacking == 1u,
	      "fixture: B lacks A's key");
	extra.to = &H;
	extra.from = &B;
	extra.extra = 1;
	CHECK(fzn_node_messages_round(&B.nm, over, &extra, &t) == 0
	              && rows_in(&B.store, FZN_PERSIST_CONVERSATION_KEY) == 0u,
	      "an answer with more keys than were asked is refused whole");
	extra.extra = 2;
	memset(&t, 0, sizeof(t));
	CHECK(fzn_node_messages_round(&B.nm, over, &extra, &t) == 1 && t.taken == 0u
	              && rows_in(&B.store, FZN_PERSIST_CONVERSATION_KEY) == 0u && t.lacking == 1u,
	      "and a key for a place nobody asked for is not taken");
}

/* How many lines listed on `d` can be read. */
static int opened_on(device_t *d)
{
	static fzn_message_t page[FZN_MESSAGES_PAGE_MAX];
	size_t count = 0, i;
	int more = 0, n = 0;

	if (fzn_messages_page(&d->nm.m, NULL, 0u, page, FZN_MESSAGES_PAGE_MAX, &count, &more) != FZN_MESSAGES_OK)
		return -1;
	for (i = 0; i < count; i++)
		n += page[i].readable != 0;
	return n;
}

/* `d` STARTED TWICE, the second time with the keys the first noted, sec 2178, and in between
 * given the `key` of `from`, or NULL: how many are lacked then. */
static size_t lacked_with_keys_kept(device_t *d, const uint8_t *key, const uint8_t from[FZN_PUBKEY_LEN])
{
	static fzn_message_keys_t kept;
	char path[64];
	int k, steps, ok = 1;

	(void)snprintf(path, sizeof(path), "/tmp/fzn-message-two-keys-%ld", (long)getpid());
	(void)unlink(path);
	for (k = 0; k < 2; k++) {
		(void)fzn_node_messages_init(&d->nm, &d->store_ops, &d->journal, d->pub, &d->sign, &RNG, &AEAD, &HASH, now_ms);
		fzn_message_keys_free(&kept);
		ok = ok && fzn_message_keys_load(&kept, path, d->pub, &d->sign, &HASH) == k;
		fzn_node_messages_use_keys_kept(&d->nm, &kept);
		synced(d);
		ok = ok && fzn_node_messages_absorb(&d->nm, &t) == FZN_MESSAGES_OK;
		for (steps = 0; fzn_node_messages_keys_left(&d->nm) && steps < 100; steps++)
			ok = ok && fzn_node_messages_keys_step(&d->nm) == FZN_MESSAGES_OK;
		if (key && !k)
			ok = ok && fzn_messages_key_take(&d->nm.m, X, 681u, from, key, NULL) == FZN_MESSAGES_OK;
		ok = ok && fzn_node_messages_keys_save(&d->nm, path);
	}
	CHECK(ok && unlink(path) == 0, "two starts, the second with the keys the first noted");
	fzn_node_messages_use_keys_kept(&d->nm, NULL);
	fzn_message_keys_free(&kept);
	return d->nm.n_lacks;
}

/* A DEVICE THAT DREW TWO KEYS OF A MONTH, sec 2184: A writes a line, B learns it and its
 * key, and A is put back from a backup of before either. Its next line is under a key drawn
 * anew. Every line opens on all three, whatever each learnt first, over a start too. */
static void test_two_keys_of_a_month(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN], key[FZN_CONVERSATION_KEY_LEN];
	int k;

	setup();
	memset(id, 0x61, sizeof(id));
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, id, 5u, "before", 6u) == FZN_MESSAGES_OK, "fixture");
	synced(&B);
	CHECK(fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK && fzn_node_messages_absorb(&B.nm, &t) == FZN_MESSAGES_OK
	              && round_with(&A, &B) && opened_on(&B) == 1,
	      "fixture: B has A's line and its key");
	device_up(&A, 0x11);
	synced(&A);
	memset(id, 0x62, sizeof(id));
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, id, 6u, "after", 5u) == FZN_MESSAGES_OK
	              && fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK && opened_on(&A) == 1 && t.lacking == 1u,
	      "fixture: A put back, its line of before sealed under a key it lacks");
	CHECK(lacked_with_keys_kept(&A, NULL, NULL) == 1u && A.nm.n_gives == 1u,
	      "after a start that reads no line again, the second key of a month is asked for by nobody");
	synced(&B);
	synced(&H);
	CHECK(fzn_node_messages_absorb(&B.nm, &t) == FZN_MESSAGES_OK && t.lacking == 1u && opened_on(&B) == 1
	              && fzn_node_messages_absorb(&H.nm, &t) == FZN_MESSAGES_OK && t.lacking == 1u,
	      "a line under a device's other key was not seen to lack it");
	/* ONE OF THE TWO COMES TO H, which had neither, and it starts again. */
	CHECK(fzn_messages_key_get(&A.nm.m, X, 681u, A.pub, 0u, key)
	              && lacked_with_keys_kept(&H, key, A.pub) == 1u && opened_on(&H) == 1,
	      "one of two keys came, and after a start the other is asked for by nobody");
	CHECK(round_with(&B, &A) && t.taken == 1u && t.lacking == 0u && opened_on(&B) == 2,
	      "B did not take the key A drew after");
	CHECK(round_with(&A, &B) && t.taken == 1u && t.lacking == 0u && opened_on(&A) == 2,
	      "A did not have the key it drew before from B");
	for (k = 0; k < 2; k++)
		CHECK(round_with(&H, &B), "a round was refused");
	CHECK(t.lacking == 0u && opened_on(&H) == 2, "H did not have both keys in two rounds");
	/* OVER A START, nothing is lacked that is held. */
	(void)fzn_node_messages_init(&H.nm, &H.store_ops, &H.journal, H.pub, &H.sign, &RNG, &AEAD, &HASH, now_ms);
	synced(&H);
	CHECK(fzn_node_messages_absorb(&H.nm, &t) == FZN_MESSAGES_OK && t.lacking == 0u, "a start lacks a key held");
	CHECK(fzn_messages_forget_epoch(&H.nm.m, X, 681u) == FZN_MESSAGES_OK
	              && rows_in(&H.store, FZN_PERSIST_CONVERSATION_KEY) == 0u,
	      "a month let go left a key of it");
}

static void test_marks_are_absorbed(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];

	setup();
	memset(id, 0x51, sizeof(id));
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, id, 5u, "x", 1u) == FZN_MESSAGES_OK
	              && fzn_messages_mark(&B.nm.m, X, FZN_MESSAGE_OUT, id, FZN_MESSAGE_SETTLED)
	                         == FZN_MESSAGES_OK,
	      "fixture: A's line, settled on B");
	synced(&A);
	CHECK(fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK && t.marks == 1u
	              && fzn_messages_state(&A.nm.m, X, FZN_MESSAGE_OUT, id) == FZN_MESSAGE_SETTLED,
	      "B's mark, carried, is the line's state on A once absorbed");
	CHECK(fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK && t.marks == 0u,
	      "and an absorb with nothing new reads nothing");
}

/* A HAND-OFF GIVEN UP ON, sec 607: A's line to X, handed over, and X no
 * longer standing; A's line to Y, handed over, Y standing; and A's line to
 * X already delivered. Only the first is marked not delivered, once, and
 * the mark is B's state too once carried. */
/* ONE RECORD OF ONE DEVICE'S THAT WILL NOT READ, sec 2440: no line of any device was listed from
 * then on. The others' are, and its stream goes back to before it, to be had again. */
static void test_a_record_that_will_not_read(void)
{
	static struct rec good;
	static fzn_message_t page[8];
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t i, n = 0;
	int more = 0, ok = 1;

	setup();
	for (i = 1; i <= 3u; i++) {
		memset(id, (int)(0x60u + i), sizeof(id));
		ok = ok && fzn_messages_write(&B.nm.m, X, FZN_MESSAGE_IN, id, 5u, "from b", 6u) == FZN_MESSAGES_OK;
	}
	memset(id, 0x71, sizeof(id));
	ok = ok && fzn_messages_write(&H.nm.m, X, FZN_MESSAGE_IN, id, 5u, "from h", 6u) == FZN_MESSAGES_OK;
	synced(&A);
	for (i = 0; i < shared.n && !(shared.r[i].seq == 2u && !memcmp(shared.r[i].issuer, B.pub, FZN_PUBKEY_LEN)); i++)
		;
	CHECK(ok && i < shared.n && fzn_node_journal_received(&A.journal, B.pub, FZN_MESSAGE_STREAM) == 3u,
	      "fixture: three lines of B's and one of H's");
	good = shared.r[i];
	memset(shared.r[i].bytes, 0, sizeof(shared.r[i].bytes));
	CHECK(fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK
	              && fzn_messages_page(&A.nm.m, X, 0u, page, 8u, &n, &more) == FZN_MESSAGES_OK && n == 2u,
	      "one record that will not read kept every device's lines from being listed");
	CHECK(t.broken == 1u && t.broke.seq == 2u && !memcmp(t.broke.key, B.pub, FZN_PUBKEY_LEN)
	              && fzn_node_journal_received(&A.journal, B.pub, FZN_MESSAGE_STREAM) == 1u,
	      "its stream was not set back to before it, to be asked for again");
	CHECK(fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK && !t.broken, "and it was set back twice");
	shared.r[i] = good;
	synced(&A);
	CHECK(fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK && !t.broken
	              && fzn_messages_page(&A.nm.m, X, 0u, page, 8u, &n, &more) == FZN_MESSAGES_OK && n == 4u,
	      "had again, the lines from it on were not listed");
}

static uint8_t Y[FZN_PUBKEY_LEN];

static int y_stands(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN])
{
	(void)ctx;
	return memcmp(contact, Y, FZN_PUBKEY_LEN) == 0;
}

/* X WAS A CONTACT AND WAS REMOVED; nobody else was. */
static int x_removed(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN])
{
	(void)ctx;
	return memcmp(contact, X, FZN_PUBKEY_LEN) == 0;
}

static void test_a_hand_off_to_a_removed_contact_is_given_up(void)
{
	uint8_t id1[FZN_MESSAGE_ID_LEN], id2[FZN_MESSAGE_ID_LEN], id3[FZN_MESSAGE_ID_LEN];
	uint8_t id4[FZN_MESSAGE_ID_LEN], Z[FZN_PUBKEY_LEN];
	size_t marked = 9;

	setup();
	memset(Y, 0x77, sizeof(Y));
	memset(Z, 0x5a, sizeof(Z));
	memset(id4, 0x64, sizeof(id4));
	memset(id1, 0x61, sizeof(id1));
	memset(id2, 0x62, sizeof(id2));
	memset(id3, 0x63, sizeof(id3));
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, id1, 5u, "to x", 4u) == FZN_MESSAGES_OK
	              && fzn_messages_mark(&A.nm.m, X, FZN_MESSAGE_OUT, id1, FZN_MESSAGE_HANDED_OVER)
	                         == FZN_MESSAGES_OK
	              && fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, id2, 6u, "sent", 4u)
	                         == FZN_MESSAGES_OK
	              && fzn_messages_mark(&A.nm.m, X, FZN_MESSAGE_OUT, id2, FZN_MESSAGE_DELIVERED)
	                         == FZN_MESSAGES_OK
	              && fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_IN, id3, 7u, "from x", 6u)
	                         == FZN_MESSAGES_OK
	              && fzn_messages_write(&A.nm.m, Y, FZN_MESSAGE_OUT, id3, 8u, "to y", 4u)
	                         == FZN_MESSAGES_OK
	              && fzn_messages_mark(&A.nm.m, Y, FZN_MESSAGE_OUT, id3, FZN_MESSAGE_HANDED_OVER)
	                         == FZN_MESSAGES_OK
	              && fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, id4, 9u, "unsent", 6u)
	                         == FZN_MESSAGES_OK
	              && fzn_messages_write(&A.nm.m, Y, FZN_MESSAGE_OUT, id4, 10u, "unsent", 6u)
	                         == FZN_MESSAGES_OK
	              && fzn_messages_write(&A.nm.m, Z, FZN_MESSAGE_OUT, id4, 11u, "unsent", 6u)
	                         == FZN_MESSAGES_OK,
	      "fixture: lines to X and Y, handed over, delivered, received and still sent");
	CHECK(fzn_node_messages_give_up(&A.nm, y_stands, x_removed, NULL, &marked) == FZN_MESSAGES_OK
	              && marked == 2u,
	      "not two lines marked: the one handed over for X, which no longer stands, and the "
	      "one still being sent to it (sec 616)");
	CHECK(fzn_messages_state(&A.nm.m, Z, FZN_MESSAGE_OUT, id4) == 0u,
	      "a line still being sent to a key never a contact was given up on");
	CHECK(fzn_messages_state(&A.nm.m, X, FZN_MESSAGE_OUT, id4) == FZN_MESSAGE_NOT_DELIVERED
	              && fzn_messages_state(&A.nm.m, Y, FZN_MESSAGE_OUT, id4) == 0u,
	      "a line still being sent was marked for the contact that stands, or not for the one "
	      "that does not");
	CHECK(fzn_messages_state(&A.nm.m, X, FZN_MESSAGE_OUT, id1) == FZN_MESSAGE_NOT_DELIVERED,
	      "the line handed over for X is not marked not delivered");
	CHECK(fzn_messages_state(&A.nm.m, X, FZN_MESSAGE_OUT, id2) == FZN_MESSAGE_DELIVERED
	              && fzn_messages_state(&A.nm.m, X, FZN_MESSAGE_IN, id3) == 0u,
	      "a delivered line, or one received, was marked");
	CHECK(fzn_messages_state(&A.nm.m, Y, FZN_MESSAGE_OUT, id3) == FZN_MESSAGE_HANDED_OVER,
	      "a line handed over for a contact that stands was given up on");
	CHECK(fzn_node_messages_give_up(&A.nm, y_stands, x_removed, NULL, &marked) == FZN_MESSAGES_OK
	              && marked == 0u,
	      "a line given up on was marked again");
	/* THE ANSWER TRAVELS: B, which reads A's stream, holds the state too. */
	synced(&B);
	CHECK(fzn_node_messages_absorb(&B.nm, &t) == FZN_MESSAGES_OK
	              && fzn_messages_state(&B.nm.m, X, FZN_MESSAGE_OUT, id1)
	                         == FZN_MESSAGE_NOT_DELIVERED,
	      "the not-delivered mark is not B's state once carried");
	CHECK(fzn_node_messages_give_up(&A.nm, NULL, NULL, NULL, &marked) == FZN_MESSAGES_ERR_MALFORMED,
	      "a pass with no way to tell who stands was run");
}

/* ---- two hosts joined only by the exchange: what fzpd will run ---------- */

static device_t M, R; /* a member, and the hub it pulls from */

/* A HOST ANSWERING A MEMBER, as fuzznetd's admin dispatches it: the
 * journal's messages first, then the conversation keys. A PUSH taken is
 * noted, since the host absorbs after one. */
typedef struct serve {
	device_t *to;
	device_t *from;
	int pushed;
} serve_t;

static int serve(void *ctx, const uint8_t *request, size_t request_len, uint8_t *out,
                 size_t out_cap, size_t *out_len)
{
	serve_t *s = (serve_t *)ctx;
	size_t n = fzn_node_journal_answer(&s->to->journal, request, request_len, out, out_cap);

	if (n) {
		if (request_len >= 2u && request[0] == FZN_CMD_EXCHANGE
		    && request[1] == FZN_EXCHANGE_PUSH)
			s->pushed = 1;
	} else {
		n = fzn_node_messages_remote(&s->to->nm, s->from->pub, request, request_len, out,
		                             out_cap);
	}
	if (!n)
		return 0;
	*out_len = n;
	return 1;
}

/* A host over records of its own, following itself and `peer`. */
static void host_up(device_t *d, const device_t *peer)
{
	memset(&d->own, 0, sizeof(d->own));
	d->own_ops.put = rec_put;
	d->own_ops.get = rec_get;
	d->own_ops.ctx = &d->own;
	(void)fzn_node_journal_init_store(&d->journal, &d->own_ops, &d->sign, &HASH);
	(void)fzn_node_messages_init(&d->nm, &d->store_ops, &d->journal, d->pub, &d->sign, &RNG,
	                             &AEAD, &HASH, now_ms);
	(void)fzn_node_messages_devices(&d->nm, (const uint8_t(*)[FZN_PUBKEY_LEN])peer->pub, 1u);
}

/* ONE ROUND OF THE MEMBER WITH ITS HUB, in the order a host runs it: pull,
 * push, the hub absorbing what was pushed, the member absorbing what was
 * pulled, then the keys. */
static int member_round(void)
{
	static uint8_t buf[16384];
	serve_t s = { &R, &M, 0 };
	fzn_exchange_tally_t pulled;
	fzn_exchange_push_tally_t pushed;
	fzn_node_messages_tally_t absorbed;

	if (fzn_node_journal_pull(&M.journal, serve, &s, buf, sizeof(buf), &pulled)
	            != FZN_EXCHANGE_OK
	    || fzn_node_journal_push(&M.journal, serve, &s, buf, sizeof(buf), &pushed)
	               != FZN_EXCHANGE_OK
	    || (s.pushed && fzn_node_messages_absorb(&R.nm, &absorbed) != FZN_MESSAGES_OK)
	    || fzn_node_messages_absorb(&M.nm, &absorbed) != FZN_MESSAGES_OK)
		return 0;
	memset(&t, 0, sizeof(t));
	return fzn_node_messages_round(&M.nm, serve, &s, &t);
}

static int one_line_is(device_t *d, uint8_t first, uint8_t state, const char *text)
{
	static fzn_message_t page[FZN_MESSAGES_PAGE_MAX];
	size_t count = 0, i;
	int more = 0;

	if (fzn_messages_page(&d->nm.m, X, 0u, page, FZN_MESSAGES_PAGE_MAX, &count, &more)
	    != FZN_MESSAGES_OK)
		return 0;
	for (i = 0; i < count; i++)
		if (page[i].id[0] == first)
			return page[i].readable && page[i].state == state
			       && page[i].text_len == strlen(text)
			       && memcmp(page[i].text, text, page[i].text_len) == 0;
	return 0;
}

static void test_two_hosts_over_the_exchange(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t unread = 9u, before;
	int beyond = 1;

	setup();
	device_up(&M, 0x44);
	device_up(&R, 0x55);
	host_up(&M, &R);
	host_up(&R, &M);

	memset(id, 0x61, sizeof(id));
	CHECK(fzn_messages_write(&R.nm.m, X, FZN_MESSAGE_OUT, id, 1u, "from the hub", 12u)
	              == FZN_MESSAGES_OK,
	      "fixture: the hub writes a line");
	before = M.own.n;
	CHECK(member_round() && M.own.n > before && t.taken == 1u
	              && one_line_is(&M, 0x61, 0u, "from the hub"),
	      "a round pulls it into the member's own records, asks its key, and it opens");

	memset(id, 0x62, sizeof(id));
	CHECK(fzn_messages_write(&M.nm.m, X, FZN_MESSAGE_IN, id, 2u, "from the member", 15u)
	              == FZN_MESSAGES_OK,
	      "fixture: the member writes a line");
	before = R.own.n;
	CHECK(member_round() && R.own.n > before && t.given == 1u
	              && one_line_is(&R, 0x62, 0u, "from the member"),
	      "the next pushes it to the hub, gives its key, and it opens there");

	memset(id, 0x61, sizeof(id));
	CHECK(fzn_messages_mark(&M.nm.m, X, FZN_MESSAGE_OUT, id, FZN_MESSAGE_DELIVERED)
	                      == FZN_MESSAGES_OK
	              && fzn_messages_unread(&R.nm.m, X, &unread, &beyond) == FZN_MESSAGES_OK
	              && unread == 1u,
	      "fixture: the member marks the hub's line; one unread on the hub");
	memset(id, 0x62, sizeof(id));
	CHECK(fzn_messages_read_up_to(&M.nm.m, X, id) == FZN_MESSAGES_OK && member_round()
	              && one_line_is(&R, 0x61, FZN_MESSAGE_DELIVERED, "from the hub")
	              && fzn_messages_unread(&R.nm.m, X, &unread, &beyond) == FZN_MESSAGES_OK
	              && unread == 0u,
	      "a round carries the mark and the read position to the hub");

	/* SEC 521, across hosts: handed over, given up on, text whole. */
	memset(id, 0x63, sizeof(id));
	CHECK(fzn_messages_write(&M.nm.m, X, FZN_MESSAGE_OUT, id, 3u, "via another", 11u)
	                      == FZN_MESSAGES_OK
	              && fzn_messages_mark(&M.nm.m, X, FZN_MESSAGE_OUT, id, FZN_MESSAGE_HANDED_OVER)
	                         == FZN_MESSAGES_OK
	              && fzn_messages_mark(&M.nm.m, X, FZN_MESSAGE_OUT, id,
	                                   FZN_MESSAGE_NOT_DELIVERED)
	                         == FZN_MESSAGES_OK
	              && member_round()
	              && one_line_is(&R, 0x63, FZN_MESSAGE_NOT_DELIVERED, "via another"),
	      "a line handed over and given up on reaches the hub, not delivered, text whole");
}

/* THE KEY BEFORE THE LINE, sec 779: the member's journal pushed, the hub
 * absorbing it; with `keys_first`, the member's own lines absorbed and its
 * keys given before that, as fuzznetd's round now runs it. */
static int member_push(int keys_first)
{
	static uint8_t buf[16384];
	serve_t s = { &R, &M, 0 };
	fzn_exchange_push_tally_t pushed;
	fzn_node_messages_tally_t absorbed;

	memset(&t, 0, sizeof(t));
	if (keys_first
	    && (fzn_node_messages_absorb(&M.nm, &absorbed) != FZN_MESSAGES_OK
	        || !fzn_node_messages_round(&M.nm, serve, &s, &t)))
		return 0;
	return fzn_node_journal_push(&M.journal, serve, &s, buf, sizeof(buf), &pushed)
	               == FZN_EXCHANGE_OK
	       && s.pushed && fzn_node_messages_absorb(&R.nm, &absorbed) == FZN_MESSAGES_OK;
}

static void test_a_key_given_first_opens_its_line_on_arrival(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	setup();
	device_up(&M, 0x44);
	device_up(&R, 0x55);
	host_up(&M, &R);
	host_up(&R, &M);

	/* PUSHED FIRST: the hub holds the line and cannot open it until a keys
	 * exchange after -- the window a member's listing showed empty in. */
	memset(id, 0x71, sizeof(id));
	CHECK(fzn_messages_write(&M.nm.m, X, FZN_MESSAGE_IN, id, 1u, "line first", 10u)
	                      == FZN_MESSAGES_OK
	              && member_push(0) && !one_line_is(&R, 0x71, 0u, "line first"),
	      "a line pushed before its key opened at once, so the window this closes is not shown");

	/* GIVEN FIRST, between two hosts that share no key yet: the hub keeps
	 * the key it has no line for, and the line opens as it arrives. */
	setup();
	device_up(&M, 0x46);
	device_up(&R, 0x57);
	host_up(&M, &R);
	host_up(&R, &M);
	memset(id, 0x72, sizeof(id));
	CHECK(fzn_messages_write(&M.nm.m, X, FZN_MESSAGE_IN, id, 1u, "key first", 9u)
	                      == FZN_MESSAGES_OK
	              && member_push(1) && t.given == 1u && one_line_is(&R, 0x72, 0u, "key first"),
	      "a key given before its line did not open the line as it arrived");
}

/* ---- a returning device, sec 564: lines by bucket, not by journal ---------- */

/* EVERY ITEM `from` holds of conversation X, filed at `to` as a round
 * would file them: how many filed, and how many of those wait for a key. */
static int file_all(device_t *from, device_t *to, size_t *filed, size_t *waiting)
{
	static fzn_bucket_t buckets[512];
	static uint8_t ids[16][FZN_BUCKETS_ID_LEN], item[FZN_BUCKETS_ITEM_MAX];
	size_t nb = 0, b, n, i, len;
	uint64_t total;

	*filed = *waiting = 0;
	if (fzn_buckets_list(&from->nm.buckets, FZN_BUCKETS_MESSAGES, buckets, 512u, &nb)
	    != FZN_BUCKETS_OK)
		return 0;
	for (b = 0; b < nb; b++) {
		if (fzn_buckets_ids(&from->nm.buckets, FZN_BUCKETS_MESSAGES, buckets[b].subject,
		                    buckets[b].month, 0u, ids, 16u, &n, &total)
		    != FZN_BUCKETS_OK)
			return 0;
		for (i = 0; i < n; i++) {
			int wait = 0;
			fzn_messages_err_t err;

			if (fzn_buckets_has(&to->nm.buckets, FZN_BUCKETS_MESSAGES, ids[i]))
				continue;
			if (fzn_buckets_item(&from->nm.buckets, FZN_BUCKETS_MESSAGES, ids[i], item,
			                     sizeof(item), &len, NULL, NULL)
			    != FZN_BUCKETS_OK)
				return 0;
			err = fzn_node_messages_file(&to->nm, buckets[b].subject, buckets[b].month, item,
			                             len, &wait);
			if (err == FZN_MESSAGES_ERR_GONE)
				continue;
			if (err != FZN_MESSAGES_OK)
				return 0;
			(*filed)++;
			*waiting += (size_t)wait;
		}
	}
	return 1;
}

/* One item of `d`'s, the first of its first bucket, into `out`. */
static size_t first_item(device_t *d, uint8_t *out, uint8_t subject[FZN_PUBKEY_LEN],
                         uint32_t *month)
{
	fzn_bucket_t k;
	uint8_t id[1][FZN_BUCKETS_ID_LEN];
	size_t n = 0, len = 0;
	uint64_t total;

	if (fzn_buckets_list(&d->nm.buckets, FZN_BUCKETS_MESSAGES, &k, 1u, &n) != FZN_BUCKETS_OK
	    || n != 1u
	    || fzn_buckets_ids(&d->nm.buckets, FZN_BUCKETS_MESSAGES, k.subject, k.month, 0u, id, 1u,
	                       &n, &total)
	               != FZN_BUCKETS_OK
	    || n != 1u
	    || fzn_buckets_item(&d->nm.buckets, FZN_BUCKETS_MESSAGES, id[0], out,
	                        FZN_BUCKETS_ITEM_MAX, &len, subject, month)
	               != FZN_BUCKETS_OK)
		return 0;
	return len;
}

static void test_a_returning_device_files_lines(void)
{
	static uint8_t item[FZN_BUCKETS_ITEM_MAX];
	uint8_t id[FZN_MESSAGE_ID_LEN], subject[FZN_PUBKEY_LEN];
	char text[FZN_MESSAGE_TEXT_MAX];
	uint32_t month = 0;
	size_t filed = 0, waiting = 0, len;
	fzn_bucket_t r, m;
	serve_t s;

	setup();
	device_up(&M, 0x44);
	device_up(&R, 0x55);
	host_up(&M, &R);
	host_up(&R, &M);
	memset(text, 'z', sizeof(text));
	memset(id, 0x71, sizeof(id));
	CHECK(fzn_messages_write(&R.nm.m, X, FZN_MESSAGE_OUT, id, 1u, "one", 3u) == FZN_MESSAGES_OK,
	      "fixture: R writes a line");
	id[0] = 0x72;
	CHECK(fzn_messages_write(&R.nm.m, X, FZN_MESSAGE_IN, id, 2u, text, sizeof(text))
	              == FZN_MESSAGES_OK,
	      "fixture: R writes a line of two parts");
	CHECK(rows_in(&R.store, FZN_PERSIST_BUCKET_ITEM) == 2u
	              && rows_in(&R.store, FZN_PERSIST_BUCKET) == 1u,
	      "R's two lines are not two items in one bucket");

	/* M's journal holds none of R's stream: only the items reach it. */
	CHECK(file_all(&R, &M, &filed, &waiting) && filed == 2u && waiting == 2u,
	      "M did not file R's two lines, each waiting for R's key");
	CHECK(fzn_buckets_list(&R.nm.buckets, FZN_BUCKETS_MESSAGES, &r, 1u, &len) == FZN_BUCKETS_OK
	              && fzn_buckets_list(&M.nm.buckets, FZN_BUCKETS_MESSAGES, &m, 1u, &len)
	                         == FZN_BUCKETS_OK
	              && r.count == 2u && m.count == 2u
	              && memcmp(r.digest, m.digest, sizeof(r.digest)) == 0,
	      "after filing, M's bucket is not R's");
	CHECK(!one_line_is(&M, 0x71, 0u, "one"), "a line opened before its key was here");
	CHECK(file_all(&R, &M, &filed, &waiting) && filed == 0u,
	      "a second pass filed again what M holds");

	/* M RESTARTS before its key round: nothing in its journal names R's
	 * month, so only the wants kept in its store can ask for the key. */
	(void)fzn_node_messages_init(&M.nm, &M.store_ops, &M.journal, M.pub, &M.sign, &RNG, &AEAD,
	                             &HASH, now_ms);
	(void)fzn_node_messages_devices(&M.nm, (const uint8_t(*)[FZN_PUBKEY_LEN])R.pub, 1u);
	CHECK(fzn_node_messages_absorb(&M.nm, &t) == FZN_MESSAGES_OK && t.lacking == 1u,
	      "after a restart M does not lack the key its filed lines wait for");
	s.to = &R;
	s.from = &M;
	s.pushed = 0;
	memset(&t, 0, sizeof(t));
	CHECK(fzn_node_messages_round(&M.nm, serve, &s, &t) && t.taken == 1u
	              && one_line_is(&M, 0x71, 0u, "one"),
	      "the key was not taken, or the filed line did not open");
	id[0] = 0x72;
	{
		static fzn_message_t page[FZN_MESSAGES_PAGE_MAX];
		size_t count = 0, i;
		int more = 0, whole = 0;

		if (fzn_messages_page(&M.nm.m, X, 0u, page, FZN_MESSAGES_PAGE_MAX, &count, &more)
		    == FZN_MESSAGES_OK)
			for (i = 0; i < count; i++)
				if (page[i].id[0] == 0x72)
					whole = page[i].readable && page[i].text_len == sizeof(text)
					        && memcmp(page[i].text, text, sizeof(text)) == 0;
		CHECK(whole, "the line of two parts did not open whole");
	}
	CHECK(fzn_node_messages_absorb(&M.nm, &t) == FZN_MESSAGES_OK && t.lacking == 0u,
	      "a want whose key arrived is still kept");

	/* WHAT IS NOT FILED: a line under another month than it came from, a
	 * byte changed in its record, one a device not the user's signed. */
	len = first_item(&R, item, subject, &month);
	CHECK(len > 0u
	              && fzn_node_messages_file(&M.nm, subject, month + 1u, item, len, NULL)
	                         == FZN_MESSAGES_ERR_REFUSED,
	      "a line offered under another month was filed");
	item[len - 1u] ^= 0x01u;
	CHECK(fzn_node_messages_file(&M.nm, subject, month, item, len, NULL)
	              == FZN_MESSAGES_ERR_REFUSED,
	      "a line whose signature fails was filed");
	memset(id, 0x73, sizeof(id));
	CHECK(fzn_messages_write(&H.nm.m, X, FZN_MESSAGE_OUT, id, 3u, "other", 5u)
	                      == FZN_MESSAGES_OK
	              && (len = first_item(&H, item, subject, &month)) > 0u
	              && fzn_node_messages_file(&M.nm, subject, month, item, len, NULL)
	                         == FZN_MESSAGES_ERR_REFUSED,
	      "a line another user's device signed was filed");

	/* A TRIMMED MONTH lets its items go and takes none back. */
	CHECK(fzn_messages_forget_epoch(&M.nm.m, X, m.month) == FZN_MESSAGES_OK
	              && fzn_buckets_gone(&M.nm.buckets, FZN_BUCKETS_MESSAGES, X, m.month)
	              && rows_in(&M.store, FZN_PERSIST_BUCKET_ITEM) == 0u,
	      "a trimmed month kept its items");
	CHECK(file_all(&R, &M, &filed, &waiting) && filed == 0u
	              && rows_in(&M.store, FZN_PERSIST_BUCKET_ITEM) == 0u,
	      "a trimmed month took its items back");
}

/* A LINE PUSHED AND KEPT, sec 569: its key is this device's to give when
 * this device wrote it, and another device's when it did not. */
static void test_a_pushed_line_owes_its_key(void)
{
	static uint8_t item[FZN_BUCKETS_ITEM_MAX];
	uint8_t id[FZN_MESSAGE_ID_LEN], subject[FZN_PUBKEY_LEN];
	uint32_t month = 0;
	size_t len;

	setup();
	device_up(&M, 0x44);
	device_up(&R, 0x55);
	host_up(&M, &R);
	host_up(&R, &M);
	memset(id, 0x91, sizeof(id));
	CHECK(fzn_messages_write(&R.nm.m, X, FZN_MESSAGE_OUT, id, 1u, "pushed", 6u)
	              == FZN_MESSAGES_OK
	              && (len = first_item(&R, item, subject, &month)) > 0u,
	      "fixture: R writes a line and holds its item");
	R.nm.n_gives = 0;
	fzn_node_messages_pushed(&R.nm, subject, month, item, len);
	CHECK(R.nm.n_gives == 1u && memcmp(R.nm.gives[0].device, R.pub, FZN_PUBKEY_LEN) == 0
	              && R.nm.gives[0].epoch == month,
	      "R's own line pushed and kept did not owe R's key for its month");
	M.nm.n_gives = 0;
	fzn_node_messages_pushed(&M.nm, subject, month, item, len);
	CHECK(M.nm.n_gives == 0u, "a line another device wrote owed this device's key");
}

/* LINES TAKEN BEFORE ITEMS WERE KEPT get theirs from the journal, once. */
static void test_backfill_from_the_journal(void)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t added = 9u;

	setup();
	A.nm.m.items = NULL;
	B.nm.m.items = NULL;
	memset(id, 0x81, sizeof(id));
	CHECK(fzn_messages_write(&B.nm.m, X, FZN_MESSAGE_IN, id, 1u, "early", 5u) == FZN_MESSAGES_OK
	              && fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, id, 2u, "mine", 4u)
	                         == FZN_MESSAGES_OK,
	      "fixture: two lines written with no items kept");
	synced(&A);
	CHECK(fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK
	              && rows_in(&A.store, FZN_PERSIST_BUCKET_ITEM) == 0u,
	      "fixture: A absorbs B's line, keeping no item");
	A.nm.m.items = &A.nm.items;
	CHECK(fzn_messages_items_backfill(&A.nm.m, &added) == FZN_MESSAGES_OK && added == 2u
	              && rows_in(&A.store, FZN_PERSIST_BUCKET_ITEM) == 2u,
	      "the backfill did not keep both lines' items");
	CHECK(fzn_messages_items_backfill(&A.nm.m, &added) == FZN_MESSAGES_OK && added == 0u,
	      "a second backfill ran again");
	B.nm.m.items = &B.nm.items;
	id[0] = 0x82;
	CHECK(fzn_messages_write(&B.nm.m, X, FZN_MESSAGE_IN, id, 3u, "later", 5u) == FZN_MESSAGES_OK,
	      "fixture: B writes a line with items kept");
	synced(&A);
	CHECK(fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK
	              && rows_in(&A.store, FZN_PERSIST_BUCKET_ITEM) == 3u,
	      "a line A absorbed from the journal kept no item");
}

/* THE CUT POINT, sec 548: a line of two parts, absorbed. A cut never ends on
 * its first part -- that is read back when the last is taken in -- whether
 * the absorb stopped there or not; it goes no further than what was
 * absorbed; and nothing younger than the window's edge goes. */
static void test_a_cut_keeps_a_line_whole(void)
{
	static uint8_t buf[FZN_RECORD_MAX_LEN];
	uint8_t id[FZN_MESSAGE_ID_LEN];
	char text[FZN_MESSAGE_TEXT_MAX];
	uint64_t held, s, first = 0, *at = NULL;
	size_t k;

	setup();
	memset(id, 0x41, sizeof(id));
	memset(text, 'w', sizeof(text));
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, id, 7u, text, sizeof(text))
	              == FZN_MESSAGES_OK
	              && fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK,
	      "fixture: A writes a line of the whole 512 bytes, and absorbs it");
	/* AND ONE AFTER IT, which stays, sec 2203: a cut leaves the last record there is. */
	memset(id, 0x42, sizeof(id));
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, id, 8u, "after", 5u) == FZN_MESSAGES_OK
	              && fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK,
	      "fixture: A writes one more");
	held = fzn_node_journal_received(&A.journal, A.pub, FZN_MESSAGE_STREAM);
	for (s = 1u; s <= held && !first; s++) {
		fzn_message_part_t p;
		fzn_record_t rec;

		if (fzn_record_store_get(&A.journal.store, A.pub, FZN_MESSAGE_STREAM, s, buf,
		                         sizeof(buf), &rec) == FZN_RECORD_STORE_OK
		    && fzn_record_kind(rec) == FZN_MESSAGE_LINE_KIND
		    && fzn_message_line_read(fzn_record_body(rec), fzn_record_body_len(rec), &p)
		    && p.part == 0u && p.parts == 2u)
			first = s;
	}
	for (k = 0; k < A.nm.n_cursors; k++)
		if (memcmp(A.nm.cursors[k].key, A.pub, FZN_PUBKEY_LEN) == 0)
			at = &A.nm.cursors[k].at;
	CHECK(first != 0u && at && *at == held, "fixture: the line's first part, and A's cursor");
	if (!first || !at)
		return;
	CHECK(fzn_node_messages_cut_point(&A.nm, A.pub, UINT64_MAX) == held,
	      "everything absorbed and older did not go, but for the last record");
	*at = first;
	CHECK(fzn_node_messages_cut_point(&A.nm, A.pub, UINT64_MAX) == first,
	      "a cut ended on a line's first part");
	*at = first - 1u;
	CHECK(fzn_node_messages_cut_point(&A.nm, A.pub, UINT64_MAX) == first,
	      "a cut went past what was absorbed");
	*at = held;
	CHECK(fzn_node_messages_cut_point(&A.nm, A.pub, 0u) == 1u,
	      "a record younger than the window's edge went");
	/* A STREAM TAKEN BACK, sec 2184: read on from there, in this run and the next, and
	 * one that reached no further is left. */
	CHECK(fzn_node_messages_back(&A.nm, A.pub, held + 5u) && *at == held
	              && fzn_messages_taken_in(&A.nm.m, A.pub) == held
	              && fzn_node_messages_back(&A.nm, A.pub, first - 1u) && *at == first - 1u
	              && fzn_messages_back_step(&A.nm.m, SIZE_MAX) == 0
	              && fzn_messages_taken_in(&A.nm.m, A.pub) == first - 1u && !fzn_node_messages_keys_left(&A.nm),
	      "a stream taken back was not to be taken in from there");
}

/* ---- delivery to a contact, sec 613 ----------------------------------------- */

static device_t S, C; /* a sender, and its contact's host */

/* THE CONTACT'S HOST ANSWERING, as fuzznetd's contact branch does: the
 * line filed under the sender's key when it keeps messages. `mode` 1 does
 * not answer; 2 answers another line's id; 3 answers a length short; 4 a
 * byte too many (sec 1379). */
typedef struct contact_link {
	int keeps;
	int mode;
	size_t asked;
} contact_link_t;

static int to_contact(void *ctx, const uint8_t *request, size_t request_len, uint8_t *out,
                      size_t out_cap, size_t *out_len)
{
	contact_link_t *l = (contact_link_t *)ctx;
	size_t n;

	l->asked++;
	if (l->mode == 1)
		return 0;
	n = fzn_node_messages_contact(&C.nm, S.pub, l->keeps, request, request_len, out, out_cap);
	if (!n)
		return 0;
	if (l->mode == 2)
		out[2] ^= 0x01u;
	if (l->mode == 3)
		n--;
	if (l->mode == 4 && n < out_cap)
		out[n++] = 0u;
	*out_len = n;
	return 1;
}

static uint8_t state_of_line(device_t *d, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t first,
                             uint8_t direction, size_t *found)
{
	static fzn_message_t page[FZN_MESSAGES_PAGE_MAX];
	size_t count = 0, i;
	uint8_t state = 0xffu;
	int more = 0;

	*found = 0;
	if (fzn_messages_page(&d->nm.m, contact, 0u, page, FZN_MESSAGES_PAGE_MAX, &count, &more)
	    != FZN_MESSAGES_OK)
		return 0xffu;
	for (i = 0; i < count; i++)
		if (page[i].id[0] == first && page[i].direction == direction) {
			(*found)++;
			state = page[i].state;
		}
	return state;
}

static fzn_node_messages_delivery_t dv;

static int deliver(contact_link_t *l)
{
	return fzn_node_messages_deliver(&S.nm, C.pub, 0, to_contact, l, &dv) == FZN_MESSAGES_OK;
}

static void test_a_line_is_delivered_to_a_contact(void)
{
	contact_link_t l = { 1, 0, 0 };
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t found = 0;
	static fzn_message_t page[FZN_MESSAGES_PAGE_MAX];
	size_t count = 0;
	int more = 0;

	setup();
	device_up(&S, 0x66);
	device_up(&C, 0x77);
	host_up(&S, &S);
	host_up(&C, &C);

	memset(id, 0x71, sizeof(id));
	CHECK(fzn_messages_write(&S.nm.m, C.pub, FZN_MESSAGE_OUT, id, 7u, "hello there", 11u)
	              == FZN_MESSAGES_OK,
	      "fixture: the sender writes a line to its contact");
	memset(id, 0x72, sizeof(id));
	CHECK(fzn_messages_write(&S.nm.m, C.pub, FZN_MESSAGE_IN, id, 8u, "an earlier reply", 16u)
	              == FZN_MESSAGES_OK,
	      "fixture: and holds one it received");

	CHECK(deliver(&l) && dv.sent == 1u && dv.delivered == 1u && l.asked == 1u
	              && state_of_line(&S, C.pub, 0x71, FZN_MESSAGE_OUT, &found)
	                         == FZN_MESSAGE_DELIVERED
	              && found == 1u,
	      "the line being sent is offered alone, held, and marked delivered");
	CHECK(fzn_messages_page(&C.nm.m, S.pub, 0u, page, FZN_MESSAGES_PAGE_MAX, &count, &more)
	                      == FZN_MESSAGES_OK
	              && count == 1u && page[0].direction == FZN_MESSAGE_IN && page[0].id[0] == 0x71
	              && page[0].stime == 7u && page[0].readable && page[0].text_len == 11u
	              && memcmp(page[0].text, "hello there", 11u) == 0,
	      "the contact's host files it IN under the sender, time and text whole");
	CHECK(deliver(&l) && dv.sent == 0u && l.asked == 1u,
	      "a delivered line is not offered again");


	/* A RE-OFFER, as after a reply lost: held again, filed once. */
	{
		uint8_t req[FZN_NODE_MESSAGES_DELIVER_MAX], out[64];
		size_t n;

		req[0] = FZN_CMD_MESSAGES;
		req[1] = FZN_NODE_MESSAGES_DELIVER;
		memset(req + 2, 0x71, FZN_MESSAGE_ID_LEN);
		memset(req + 2 + FZN_MESSAGE_ID_LEN, 0, 8u);
		req[2 + FZN_MESSAGE_ID_LEN + 7] = 7u;
		req[2 + FZN_MESSAGE_ID_LEN + 8] = 0u;
		req[2 + FZN_MESSAGE_ID_LEN + 9] = 11u;
		memcpy(req + FZN_NODE_MESSAGES_DELIVER_HEAD_LEN, "hello there", 11u);
		n = fzn_node_messages_contact(&C.nm, S.pub, 1, req,
		                              FZN_NODE_MESSAGES_DELIVER_HEAD_LEN + 11u, out, sizeof(out));
		CHECK(n == FZN_NODE_MESSAGES_DELIVERED_LEN && out[2 + FZN_MESSAGE_ID_LEN]
		                                                     == FZN_NODE_MESSAGES_HELD
		              && fzn_messages_page(&C.nm.m, S.pub, 0u, page, FZN_MESSAGES_PAGE_MAX,
		                                   &count, &more)
		                         == FZN_MESSAGES_OK
		              && count == 1u,
		      "a re-offer is answered held and files nothing twice");
		CHECK(fzn_node_messages_contact(&C.nm, S.pub, 1, req,
		                                FZN_NODE_MESSAGES_DELIVER_HEAD_LEN + 10u, out,
		                                sizeof(out))
		                      == 0u
		              && fzn_node_messages_contact(&C.nm, S.pub, 1, req,
		                                           FZN_NODE_MESSAGES_DELIVER_HEAD_LEN + 12u,
		                                           out, sizeof(out))
		                         == 0u,
		      "a text shorter or longer than its length says is no delivery");
		req[1] = FZN_NODE_MESSAGES_GIVE;
		CHECK(fzn_node_messages_contact(&C.nm, S.pub, 1, req,
		                                FZN_NODE_MESSAGES_DELIVER_HEAD_LEN + 11u, out,
		                                sizeof(out))
		              == 0u,
		      "a member's message on the contact branch is not one");
	}

	/* BY STEPS, sec 636, over more lines than a page: each offered once,
	 * held, and marked, the page read again between them. */
	{
		static fzn_node_messages_delivering_t d;
		uint8_t req[FZN_NODE_MESSAGES_DELIVER_MAX], out[64];
		size_t req_len = 0, out_len, k, turns = 0;
		int done = 0;
		fzn_messages_err_t err;

		for (k = 0; k < FZN_MESSAGES_PAGE_MAX + 5u; k++) {
			memset(id, 0x30, sizeof(id));
			id[1] = (uint8_t)k;
			CHECK(fzn_messages_write(&S.nm.m, C.pub, FZN_MESSAGE_OUT, id, 20u + k, "by steps",
			                         8u) == FZN_MESSAGES_OK,
			      "fixture: a page and more of lines to send");
		}
		err = fzn_node_messages_deliver_begin(&d, &S.nm, C.pub, 0, req, sizeof(req), &req_len,
		                                      &done);
		while (err == FZN_MESSAGES_OK && !done && turns++ < 64u) {
			out_len = 0;
			(void)to_contact(&l, req, req_len, out, sizeof(out), &out_len);
			err = fzn_node_messages_deliver_step(&d, out, out_len, req, sizeof(req), &req_len,
			                                     &done);
		}
		CHECK(err == FZN_MESSAGES_OK && done && d.tally.sent == FZN_MESSAGES_PAGE_MAX + 5u
		              && d.tally.delivered == FZN_MESSAGES_PAGE_MAX + 5u
		              && deliver(&l) && dv.sent == 0u,
		      "a page and more of lines by steps were not each delivered once");
		CHECK(fzn_node_messages_deliver_begin(&d, &S.nm, C.pub, 1, req, sizeof(req), &req_len,
		                                      &done) == FZN_MESSAGES_OK
		              && !done
		              && fzn_node_messages_deliver_step(&d, NULL, 0, req, sizeof(req), &req_len,
		                                                &done) == FZN_MESSAGES_OK
		              && done && d.tally.unanswered == 1u
		              && fzn_node_messages_deliver_step(&d, out, 8, req, sizeof(req), &req_len,
		                                                &done) == FZN_MESSAGES_ERR_MALFORMED,
		      "a delivery with no answer did not end, counting it, refusing a step after");
	}
}

/* A DELIVERY CUT AT EVERY SAVE OF THE CONTACT'S HOST, sec 748: a crash
 * while the host files a line, then a restart, its store and records as the
 * cut left them. The sender heard no answer, so it offers the line again --
 * `absorb` 1 after the host has absorbed its journal, 0 before -- and the
 * line is answered held, filed once, and listed once, whole. */
static int unsend_on(void *ctx)
{
	return ctx != NULL;
}

/* TOLD BEFORE A LINE OF WHOM IS LET GO, sec 2180, with how many are held then. */
static uint8_t going_of[FZN_PUBKEY_LEN];
static size_t going_n, going_held;

static void going(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN])
{
	static fzn_message_t rows[FZN_MESSAGES_PAGE_MAX];
	device_t *d = ctx;
	int more = 0;

	memcpy(going_of, contact, FZN_PUBKEY_LEN);
	going_n++;
	going_held = 0;
	(void)fzn_messages_page(&d->nm.m, contact, 0u, rows, FZN_MESSAGES_PAGE_MAX, &going_held, &more);
}

/* A LINE LET GO, sec 2158, and A CONVERSATION CLEARED, sec 2159, by the verbs: for this
 * user alone, with unsend off, the contact's copies untouched, and a delivery again
 * bringing nothing back. */
static void test_let_go_and_cleared_by_the_verbs(void)
{
	contact_link_t l = { 1, 0, 0 };
	static fzn_message_t page[FZN_MESSAGES_PAGE_MAX];
	uint8_t id[FZN_MESSAGE_ID_LEN], group[FZN_PUBKEY_LEN], members_id[FZN_MESSAGE_ID_LEN];
	char line[256], to[2u * FZN_PUBKEY_LEN + 1u], from[2u * FZN_PUBKEY_LEN + 1u];
	size_t count = 0, i;
	uint8_t k;
	int more = 0;

	setup();
	device_up(&S, 0x66);
	device_up(&C, 0x77);
	host_up(&S, &S);
	host_up(&C, &C);
	for (i = 0; i < FZN_PUBKEY_LEN; i++) {
		(void)snprintf(to + 2u * i, 3u, "%02x", C.pub[i]);
		(void)snprintf(from + 2u * i, 3u, "%02x", S.pub[i]);
	}
	for (k = 0xa1; k <= 0xa3; k++) {
		memset(id, k, sizeof(id));
		CHECK(fzn_messages_write(&S.nm.m, C.pub, FZN_MESSAGE_OUT, id, clock_ms + k, "words", 5u) == FZN_MESSAGES_OK,
		      "fixture: a line written");
	}
	CHECK(deliver(&l), "fixture: three lines delivered");
	C.nm.letting_go = going;
	C.nm.letting_go_ctx = &C;
	going_n = 0;
	snprintf(line, sizeof(line), "remove message %s here in a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2", from);
	CHECK(verb(&C, FZN_ORIGIN_SAME_USER, line) && replied("ok") && going_n == 1u && going_held == 3u && !memcmp(going_of, S.pub, FZN_PUBKEY_LEN)
	              && fzn_messages_page(&C.nm.m, S.pub, 0u, page, FZN_MESSAGES_PAGE_MAX, &count, &more) == FZN_MESSAGES_OK
	              && count == 2u && page[0].id[0] == 0xa3 && page[1].id[0] == 0xa1,
	      "a line that came in, let go, was still listed");
	CHECK(verb(&C, FZN_ORIGIN_SAME_USER, line) && replied("ok"), "a line let go twice was refused the second time");
	snprintf(line, sizeof(line), "remove message %s here out a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2", from);
	CHECK(verb(&C, FZN_ORIGIN_SAME_USER, line) && replied("error "), "a line that is not here was let go");
	snprintf(line, sizeof(line), "remove message %s here both a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2", from);
	CHECK(verb(&C, FZN_ORIGIN_SAME_USER, line) && replied("malformed "), "a direction that is none was taken");
	snprintf(line, sizeof(line), "remove message %s here all now", from);
	CHECK(verb(&C, FZN_ORIGIN_SAME_USER, line) && replied("malformed "), "a clear with words after it was taken");
	CHECK(fzn_messages_page(&S.nm.m, C.pub, 0u, page, FZN_MESSAGES_PAGE_MAX, &count, &more) == FZN_MESSAGES_OK
	              && count == 3u && page[1].readable,
	      "the sender's copy of a line the contact let go for themselves went too");
	snprintf(line, sizeof(line), "remove message %s here all", from);
	going_n = 0;
	CHECK(verb(&C, FZN_ORIGIN_SAME_USER, line) && replied("ok") && going_n == 1u && going_held == 2u
	              && fzn_messages_page(&C.nm.m, S.pub, 0u, page, FZN_MESSAGES_PAGE_MAX, &count, &more) == FZN_MESSAGES_OK
	              && !count,
	      "a conversation cleared still listed a line");
	memset(id, 0xa4, sizeof(id));
	CHECK(fzn_messages_write(&S.nm.m, C.pub, FZN_MESSAGE_OUT, id, clock_ms + 0xa4u, "after", 5u) == FZN_MESSAGES_OK
	              && deliver(&l)
	              && fzn_messages_page(&C.nm.m, S.pub, 0u, page, FZN_MESSAGES_PAGE_MAX, &count, &more) == FZN_MESSAGES_OK
	              && count == 1u && page[0].id[0] == 0xa4 && page[0].readable,
	      "what came after a clear was not listed, or came with what was cleared");
	/* THIS USER'S GROUP LINE BY THE ID A LISTING GIVES. */
	memset(group, 0x9c, sizeof(group));
	memset(id, 0xb1, sizeof(id));
	CHECK(fzn_node_group_rename(&S.store_ops, group, "crew", 4u) == FZN_CONTACT_OK
	              && fzn_messages_write(&S.nm.m, group, FZN_MESSAGE_OUT, id, clock_ms, "crew", 4u) == FZN_MESSAGES_OK
	              && fzn_group_lines_filed_id(&HASH, S.pub, id, members_id),
	      "fixture: a line to a group");
	(void)snprintf(line, sizeof(line), "remove message @crew here out ");
	for (i = 0; i < FZN_MESSAGE_ID_LEN; i++)
		(void)snprintf(line + strlen(line), 3u, "%02x", members_id[i]);
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, line) && replied("ok")
	              && fzn_messages_page(&S.nm.m, group, 0u, page, FZN_MESSAGES_PAGE_MAX, &count, &more) == FZN_MESSAGES_OK
	              && !count,
	      "this user's group line was not let go by the id a listing gives");
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, "remove message @crew here all") && replied("ok"),
	      "a group's conversation was not cleared");
}

/* What the daemon keeps for one conversation, sec 2160: a table of one. */
static fzn_message_term_t stay_t[FZN_MESSAGE_TERMS_MAX];
static size_t stay_n;
static int stay_speaks, stay_puts;

static int stay_get(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], fzn_message_term_t out[FZN_MESSAGE_TERMS_MAX],
                    size_t *n)
{
	(void)ctx;
	(void)contact;
	memcpy(out, stay_t, sizeof(stay_t));
	*n = stay_n;
	return stay_n != 0u;
}

static const char *stay_put(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], const fzn_message_term_t *said, size_t n)
{
	(void)ctx;
	(void)contact;
	stay_puts++;
	memcpy(stay_t, said, n * sizeof(*said));
	stay_n = n;
	return NULL;
}

static int stay_speaks_for(void *ctx, const uint8_t group[FZN_PUBKEY_LEN])
{
	(void)ctx;
	(void)group;
	return stay_speaks;
}

/* HOW LONG LINES STAY, sec 2160: this user's devices told and the other side by one line,
 * once for a choice; a member who is no admin of a group tells nobody; and the words of it
 * are never sent as a line without the choice made. */
static void test_how_long_lines_stay(void)
{
	static fzn_message_t page[FZN_MESSAGES_PAGE_MAX];
	uint8_t group[FZN_PUBKEY_LEN];
	char line[256], to[2u * FZN_PUBKEY_LEN + 1u];
	size_t count = 0, i;
	int more = 0;

	setup();
	device_up(&S, 0x66);
	device_up(&C, 0x77);
	host_up(&S, &S);
	for (i = 0; i < FZN_PUBKEY_LEN; i++)
		(void)snprintf(to + 2u * i, 3u, "%02x", C.pub[i]);
	stay_n = 0;
	stay_puts = 0;
	snprintf(line, sizeof(line), "set message %s fade 86400", to);
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, line) && replied("denied "), "a choice nothing carries out was taken");
	S.nm.fade_get = stay_get;
	S.nm.fade_put = stay_put;
	S.nm.fade_speaks = stay_speaks_for;
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, line) && replied("ok") && stay_n == 1u && stay_t[0].seconds == 86400u
	              && fzn_messages_page(&S.nm.m, C.pub, 0u, page, FZN_MESSAGES_PAGE_MAX, &count, &more) == FZN_MESSAGES_OK
	              && count == 1u && page[0].direction == FZN_MESSAGE_OUT && page[0].text_len == 14u
	              && !memcmp(page[0].text, "fzn:fade/86400", 14u),
	      "how long lines stay was not kept, or not told");
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, line) && replied("ok")
	              && fzn_messages_page(&S.nm.m, C.pub, 0u, page, FZN_MESSAGES_PAGE_MAX, &count, &more) == FZN_MESSAGES_OK
	              && count == 1u,
	      "the same choice was told twice");
	snprintf(line, sizeof(line), "get message %s fade", to);
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, line) && replied("ok 86400 0 0"), "the choice was not said back");
	for (i = 0; i < 3u; i++) {
		static const char *const BAD[] = { "299", "31536001", "1d" };

		snprintf(line, sizeof(line), "set message %s fade %s", to, BAD[i]);
		CHECK(verb(&S, FZN_ORIGIN_SAME_USER, line) && replied("malformed "), "a time that is none was taken");
	}
	snprintf(line, sizeof(line), "add message %s out " ID1 " fzn:fade/3600", to);
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, line) && replied("malformed "), "a promise was sent that nothing keeps");
	/* A GROUP: told by an admin alone. */
	memset(group, 0x9d, sizeof(group));
	stay_n = 0;
	stay_speaks = 0;
	CHECK(fzn_node_group_rename(&S.store_ops, group, "crew", 4u) == FZN_CONTACT_OK
	              && verb(&S, FZN_ORIGIN_SAME_USER, "set message @crew fade 3600") && replied("ok") && stay_n == 1u
	              && fzn_messages_page(&S.nm.m, group, 0u, page, FZN_MESSAGES_PAGE_MAX, &count, &more) == FZN_MESSAGES_OK
	              && !count,
	      "a member who is no admin said it for the group, or not for themselves");
	stay_speaks = 1;
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, "set message @crew fade 7200") && replied("ok")
	              && fzn_messages_page(&S.nm.m, group, 0u, page, FZN_MESSAGES_PAGE_MAX, &count, &more) == FZN_MESSAGES_OK
	              && count == 1u && verb(&S, FZN_ORIGIN_SAME_USER, "get message @crew fade") && replied("ok 7200 7200 "),
	      "an admin's word was not told to the group");
}

/* A LINE TAKEN BACK, sec 1284: refused while unsend is off; on, the line
 * let go here, the unsend never listed, and once delivered the contact's
 * copy let go too, where the contact has unsend on and not where it is
 * off; an hour on, refused; and an unsend written as text refused. */
static void test_a_line_taken_back_across(void)
{
	contact_link_t l = { 1, 0, 0 };
	static fzn_message_t page[FZN_MESSAGES_PAGE_MAX];
	uint8_t id[FZN_MESSAGE_ID_LEN];
	char line[256], to[2u * FZN_PUBKEY_LEN + 1u];
	size_t count = 0, found = 0, i;
	int more = 0;

	setup();
	device_up(&S, 0x66);
	device_up(&C, 0x77);
	host_up(&S, &S);
	host_up(&C, &C);
	for (i = 0; i < FZN_PUBKEY_LEN; i++)
		(void)snprintf(to + 2u * i, 3u, "%02x", C.pub[i]);
	memset(id, 0x81, sizeof(id));
	CHECK(fzn_messages_write(&S.nm.m, C.pub, FZN_MESSAGE_OUT, id, clock_ms, "oops", 4u) == FZN_MESSAGES_OK
	              && deliver(&l),
	      "fixture: a line sent and delivered");
	snprintf(line, sizeof(line), "remove message %s 81818181818181818181818181818181", to);
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, line) && replied("denied ")
	              && state_of_line(&S, C.pub, 0x81, FZN_MESSAGE_OUT, &found) != FZN_MESSAGE_UNSENT,
	      "a line was taken back with unsend off");
	S.nm.unsends = unsend_on;
	S.nm.unsends_ctx = &S;
	C.nm.unsends = unsend_on;
	C.nm.unsends_ctx = &C;
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, line) && replied("ok")
	              && state_of_line(&S, C.pub, 0x81, FZN_MESSAGE_OUT, &found) == FZN_MESSAGE_UNSENT
	              && fzn_messages_page(&S.nm.m, C.pub, 0u, page, FZN_MESSAGES_PAGE_MAX, &count, &more)
	                         == FZN_MESSAGES_OK
	              && count == 1u && !page[0].readable && page[0].text_len == 0u,
	      "this user's line taken back was not let go here, or its unsend was listed");
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, "list message newest") && strstr(reply, ",unsent,"),
	      "the newest line, taken back, was not listed as unsent among every conversation's newest");
	CHECK(deliver(&l)
	              && fzn_messages_page(&C.nm.m, S.pub, 0u, page, FZN_MESSAGES_PAGE_MAX, &count, &more)
	                         == FZN_MESSAGES_OK
	              && count == 1u && page[0].id[0] == 0x81 && !page[0].readable
	              && page[0].state == FZN_MESSAGE_UNSENT,
	      "the contact's copy of a line taken back was kept, or the unsend listed there");
	/* THE CONTACT WITH UNSEND OFF keeps what it was sent. */
	C.nm.unsends = NULL;
	memset(id, 0x82, sizeof(id));
	CHECK(fzn_messages_write(&S.nm.m, C.pub, FZN_MESSAGE_OUT, id, clock_ms, "kept", 4u) == FZN_MESSAGES_OK
	              && deliver(&l),
	      "fixture: a second line delivered");
	snprintf(line, sizeof(line), "remove message %s 82828282828282828282828282828282", to);
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, line) && replied("ok") && deliver(&l)
	              && fzn_messages_page(&C.nm.m, S.pub, 0u, page, FZN_MESSAGES_PAGE_MAX, &count, &more)
	                         == FZN_MESSAGES_OK
	              && count == 2u && page[0].id[0] == 0x82 && page[0].readable && page[0].text_len == 4u,
	      "a contact with unsend off let a line go");
	/* AN HOUR ON, a line is this user's to keep. */
	memset(id, 0x83, sizeof(id));
	CHECK(fzn_messages_write(&S.nm.m, C.pub, FZN_MESSAGE_OUT, id, clock_ms - FZN_MESSAGE_UNSEND_WINDOW_MS - 5000u,
	                         "old", 3u) == FZN_MESSAGES_OK,
	      "fixture: a line over an hour old");
	snprintf(line, sizeof(line), "remove message %s 83838383838383838383838383838383", to);
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, line) && replied("denied ")
	              && state_of_line(&S, C.pub, 0x83, FZN_MESSAGE_OUT, &found) != FZN_MESSAGE_UNSENT,
	      "a line over an hour old was taken back");
	snprintf(line, sizeof(line), "add message %s out 84848484848484848484848484848484 fzn:unsend/83838383838383838383838383838383", to);
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, line) && replied("malformed "),
	      "an unsend written as a line's text was taken");
	/* NOR AN EDIT OF A LINE TAKEN BACK, sec 2080. */
	snprintf(line, sizeof(line),
	         "add message %s out 86868686868686868686868686868686 fzn:edit/81818181818181818181818181818181%%20later", to);
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, line) && replied("denied "), "a line taken back was changed after");
	/* IN A GROUP, sec 1285: this user's line listed under the id the other
	 * members file it by, the hash of its writing host and its id, and
	 * taken back by that id. */
	{
		uint8_t group[FZN_PUBKEY_LEN], members_id[FZN_MESSAGE_ID_LEN];
		char shared_hex[2u * FZN_MESSAGE_ID_LEN + 1u], own_hex[2u * FZN_MESSAGE_ID_LEN + 1u];

		memset(group, 0x9c, sizeof(group));
		memset(id, 0x91, sizeof(id));
		CHECK(fzn_node_group_rename(&S.store_ops, group, "crew", 4u) == FZN_CONTACT_OK
		              && fzn_messages_write(&S.nm.m, group, FZN_MESSAGE_OUT, id, clock_ms, "to%20the%20crew", 15u)
		                         == FZN_MESSAGES_OK
		              && fzn_group_lines_filed_id(&HASH, S.pub, id, members_id),
		      "fixture: a line to a group, and the id the members file it by");
		for (i = 0; i < FZN_MESSAGE_ID_LEN; i++) {
			(void)snprintf(shared_hex + 2u * i, 3u, "%02x", members_id[i]);
			(void)snprintf(own_hex + 2u * i, 3u, "%02x", id[i]);
		}
		CHECK(verb(&S, FZN_ORIGIN_SAME_USER, "list message @crew") && strstr(reply, shared_hex)
		              && !strstr(reply, own_hex),
		      "this user's group line was not listed under the id the members file it by");
		/* ITS EDIT, BY THE SHARED ID, goes with it, sec 2080. */
		{
			char edit[FZN_MESSAGE_TEXT_MAX + 1u];
			uint8_t edit_id[FZN_MESSAGE_ID_LEN];
			size_t n = fzn_message_edit_write(members_id, "crew-changed", 12u, edit, sizeof(edit));

			memset(edit_id, 0x94, sizeof(edit_id));
			CHECK(n && fzn_messages_write(&S.nm.m, group, FZN_MESSAGE_OUT, edit_id, clock_ms, edit, n)
			                   == FZN_MESSAGES_OK
			              && verb(&S, FZN_ORIGIN_SAME_USER, "list message @crew") && strstr(reply, "crew-changed"),
			      "fixture: this user's group line changed, by its shared id");
		}
		snprintf(line, sizeof(line), "remove message @crew %s", shared_hex);
		CHECK(verb(&S, FZN_ORIGIN_SAME_USER, line) && replied("ok")
		              && state_of_line(&S, group, 0x91, FZN_MESSAGE_OUT, &found) == FZN_MESSAGE_UNSENT,
		      "this user's group line was not taken back by its shared id");
		CHECK(verb(&S, FZN_ORIGIN_SAME_USER, "list message @crew") && !strstr(reply, "crew-changed"),
		      "the edit of a group line taken back was kept, or listed");
		snprintf(line, sizeof(line), "add message @crew out 95959595959595959595959595959595 fzn:edit/%s%%20later",
		         shared_hex);
		CHECK(verb(&S, FZN_ORIGIN_SAME_USER, line) && replied("denied "),
		      "a group line taken back was changed after");
		/* READ AT THIS USER'S OWN NEWEST LINE BY ITS LISTED ID, sec 1354:
		 * a member's line in, then this user's; read up to the listed
		 * newest, nothing is unread -- kept as given, the shared id named
		 * no line the count reaches, and the member's came back unread. */
		{
			uint8_t in_id[FZN_MESSAGE_ID_LEN], newest_shared[FZN_MESSAGE_ID_LEN], held[FZN_MESSAGE_ID_LEN];
			size_t unread = 99;
			int more_unread = 0;

			memset(in_id, 0x92, sizeof(in_id));
			memset(id, 0x93, sizeof(id));
			CHECK(fzn_messages_write(&S.nm.m, group, FZN_MESSAGE_IN, in_id, clock_ms + 1000u, "hi", 2u)
			                      == FZN_MESSAGES_OK
			              && fzn_messages_write(&S.nm.m, group, FZN_MESSAGE_OUT, id, clock_ms + 2000u, "yo", 2u)
			                         == FZN_MESSAGES_OK
			              && fzn_group_lines_filed_id(&HASH, S.pub, id, newest_shared),
			      "fixture: a member's line, then this user's newest");
			for (i = 0; i < FZN_MESSAGE_ID_LEN; i++)
				(void)snprintf(shared_hex + 2u * i, 3u, "%02x", newest_shared[i]);
			snprintf(line, sizeof(line), "set message @crew read %s", shared_hex);
			CHECK(verb(&S, FZN_ORIGIN_SAME_USER, line) && replied("ok")
			              && fzn_messages_read_position(&S.nm.m, group, held)
			              && memcmp(held, id, FZN_MESSAGE_ID_LEN) == 0
			              && fzn_messages_unread(&S.nm.m, group, &unread, &more_unread) == FZN_MESSAGES_OK && unread == 0u,
			      "a read at this user's own newest group line by its listed id left lines unread");
		}
	}
}

static int names_told;
static int names_tell(void *ctx, const uint8_t group[FZN_PUBKEY_LEN])
{
	(void)ctx;
	return group[0] == 0x9c && names_told;
}

/* EVERY CONVERSATION KEPT QUIET, and how often that was read. */
static int quiet_read;
static int group_quiet(void *ctx, const uint8_t *key)
{
	(void)ctx;
	quiet_read += !key;
	return key != NULL;
}

/* A LINE OF WORDS AND ONE MARK, `@` at `at` for `len` bytes, standing for
 * `key`, filed as a member's or a contact's at a stamp a second later. */
static int named_in(const uint8_t *conversation, uint8_t id_byte, const char *words, uint16_t at, uint8_t len,
                    const uint8_t *key, uint64_t later)
{
	fzn_message_name_t mark = { at, len, { 0 } };
	char text[FZN_MESSAGE_TEXT_MAX + 1u];
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t n;

	memcpy(mark.key, key, sizeof(mark.key));
	memset(id, id_byte, sizeof(id));
	n = fzn_message_names_write(words, strlen(words), &mark, 1u, text, sizeof(text));
	return n && fzn_messages_write(&S.nm.m, conversation, FZN_MESSAGE_IN, id, clock_ms + later, text, n) == FZN_MESSAGES_OK;
}

/* WHERE THIS USER IS NAMED, sec 2156: the unread lines of every group that
 * name them, by the key alone; none of a contact's, none once read; TELL as
 * the host's settings say it; and a line shown by this user's own names. */
static void test_lines_that_name_this_user(void)
{
	static uint8_t me[FZN_PUBKEY_LEN];
	static const uint8_t *user = me;
	uint8_t group[FZN_PUBKEY_LEN], anna[FZN_PUBKEY_LEN], stranger[FZN_PUBKEY_LEN];
	char hex[2u * FZN_PUBKEY_LEN + 1u];
	size_t i;

	setup();
	device_up(&S, 0x66);
	host_up(&S, &S);
	memset(me, 0x5e, sizeof(me));
	memset(group, 0x9c, sizeof(group));
	memset(anna, 0xa7, sizeof(anna));
	memset(stranger, 0xb8, sizeof(stranger));
	for (i = 0; i < FZN_PUBKEY_LEN; i++)
		(void)snprintf(hex + 2u * i, 3u, "%02x", group[i]);
	CHECK(fzn_node_group_rename(&S.store_ops, group, "crew", 4u) == FZN_CONTACT_OK
	              && fzn_contact_add(&S.store_ops, anna, "mum", 3u, 1u) == FZN_CONTACT_OK
	              && named_in(group, 0x11, "@nabs come", 0, 5, me, 1000u) && named_in(group, 0x12, "@nabs not you", 0, 5, stranger, 2000u)
	              && named_in(anna, 0x13, "@nabs one to one", 0, 5, me, 3000u) && named_in(group, 0x14, "again, @nabs", 7, 5, me, 4000u),
	      "fixture: three lines in crew, two of them naming this user, and a contact's");
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, "list message named") && replied("ok 0 0"),
	      "a node with no user of its own was named");
	S.nm.user = &user;
	S.nm.tells_named = names_tell;
	names_told = 1;
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, "list message named") && replied("ok 2 0 ") && !strncmp(reply + 7, hex, 64)
	              && strstr(reply, ",14141414141414141414141414141414,") && strstr(reply, ",11111111111111111111111111111111,")
	              && strstr(reply, ",1414") < strstr(reply, ",1111") && !strstr(reply, ",1313") && !strstr(reply, ",1212"),
	      "the lines naming this user were not the group's two, newest first");
	CHECK(!strcmp(reply + strcspn(reply, "\n") - 2, ",1\n") || strstr(reply, ",1 "), "a line to be told of was not said so");
	names_told = 0;
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, "list message named 1") && replied("ok 2 1 ") && strstr(reply, ",1111") && !strstr(reply, ",1414")
	              && strstr(reply, ",0"),
	      "a page from the second was not the second, or was told against the choice");
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, "list message named 9") && replied("ok 2 9")
	              && verb(&S, FZN_ORIGIN_SAME_USER, "list message named x") && replied("malformed "),
	      "a page past the last, or from no number, was not said so");
	/* KEPT QUIET, sec 2288: none of it to be told of, whatever this user's choice for the group. */
	names_told = 1;
	S.nm.quiet = group_quiet;
	quiet_read = 0;
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, "list message named 1") && replied("ok 2 1 ") && strstr(reply, ",0\n")
	              && quiet_read == 1,
	      "a line in a group kept quiet was to be told of, or what is quiet was not read once first");
	S.nm.quiet = NULL;
	names_told = 0;
	/* NAMED SINCE ONE TIME, sec 2168, which brings back a group muted and put away: read or
	 * not, by this user's choice for the group, and never by a contact's line. */
	{
		fzn_messages_from_t from = { 0 };
		uint64_t at = 0;

		CHECK(fzn_messages_said_at(&S.nm.m, group, &at) == FZN_MESSAGES_OK && at, "fixture: when it was said");
		from.after = at - 1u;
		CHECK(!fzn_node_messages_named_after(&S.nm, group, &from), "one who is not told of their name was");
		names_told = 1;
		CHECK(fzn_node_messages_named_after(&S.nm, group, &from) && fzn_node_messages_named_after(&S.nm, group, &from),
		      "a line since that names this user was not found");
		memset(&from, 0, sizeof(from));
		from.after = at;
		CHECK(!fzn_node_messages_named_after(&S.nm, group, &from), "a line of the time itself was one since");
		memset(&from, 0, sizeof(from));
		CHECK(!fzn_node_messages_named_after(&S.nm, anna, &from), "a contact's line named this user");
		names_told = 0;
	}
	/* IN BINARY, op 0xb9, a row each and an ok. */
	CHECK(bin_asked(&S, 0xb9) && bin.n == 3u && bin.len[0] == 2u + 32u + 16u + 8u + 1u && bin.m[0][1] == 0xba
	              && bin.m[0][2] == 0x9c && bin.m[0][34] == 0x14 && bin.m[1][34] == 0x11 && bin.m[0][58] == 0
	              && bin.m[2][0] == 0x13 && bin.m[2][1] == 0,
	      "the lines naming this user in binary were not the verb's, then an ok");
	/* AS THE LIST SHOWS IT: a contact by this user's name, a stranger by the
	 * writer's word and their key, and never the marks. */
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, "list message newest") && strstr(reply, "@nabs") && !strstr(reply, "names/"),
	      "the newest line was not said without its marks");
	CHECK(named_in(group, 0x15, "ask @anna", 4, 5, anna, 5000u) && verb(&S, FZN_ORIGIN_SAME_USER, "list message newest")
	              && strstr(reply, "@mum") && !strstr(reply, "@anna"),
	      "a contact named was not said by this user's own name for them");
	CHECK(named_in(group, 0x16, "ask @anna", 4, 5, stranger, 6000u) && verb(&S, FZN_ORIGIN_SAME_USER, "list message newest")
	              && strstr(reply, "@anna%20(b8b8b8b8)"),
	      "a stranger named as somebody known was not told from them");
	/* WHO HAS READ, sec 2157: the member by this user's name, a stranger by
	 * none, in pages; in binary the same; nobody of a conversation unknown. */
	CHECK(fzn_messages_member_seen(&S.nm.m, group, anna, 5000u) == FZN_MESSAGES_OK
	              && fzn_messages_member_seen(&S.nm.m, group, stranger, 7000u) == FZN_MESSAGES_OK
	              && verb(&S, FZN_ORIGIN_SAME_USER, "list message readers @crew") && replied("ok 2 0 a7a7a7a7a7a7a7a7,5000,")
	              && strstr(reply, ",mum b8b8b8b8b8b8b8b8,7000,"),
	      "who has read the group was not said by name, or a stranger by their key");
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, "list message readers @crew 1") && replied("ok 2 1 b8b8b8b8b8b8b8b8,7000,")
	              && verb(&S, FZN_ORIGIN_SAME_USER, "list message readers @crew 2") && replied("ok 2 2")
	              && verb(&S, FZN_ORIGIN_SAME_USER, "list message readers mum") && replied("ok 0 0")
	              && verb(&S, FZN_ORIGIN_SAME_USER, "list message readers") && replied("malformed ")
	              && verb(&S, FZN_ORIGIN_SAME_USER, "list message readers @nobody") && !replied("ok"),
	      "a page of who has read, a contact who told nothing, or no conversation, was answered wrongly");
	/* READ, and none is left. */
	snprintf(hex, sizeof(hex), "%s", "16161616161616161616161616161616");
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, "set message @crew read 16161616161616161616161616161616") && replied("ok")
	              && verb(&S, FZN_ORIGIN_SAME_USER, "list message named") && replied("ok 0 0"),
	      "a line read still named this user");
}

/* A LINE THAT NAMED THIS USER, AND WENT, sec 2156: deleted for them, faded away or
 * cleared, it is neither listed nor counted; the next one is. */
static void test_a_line_that_named_this_user_let_go(void)
{
	static uint8_t me[FZN_PUBKEY_LEN];
	static const uint8_t *user = me;
	uint8_t group[FZN_PUBKEY_LEN];
	fzn_message_term_t term = { 0 };
	size_t gone = 0, went = 0;
	int more = 1, piece;

	setup();
	device_up(&S, 0x66);
	host_up(&S, &S);
	memset(me, 0x5e, sizeof(me));
	memset(group, 0x9c, sizeof(group));
	S.nm.user = &user;
	S.nm.tells_named = names_tell;
	names_told = 1;
	term.since = clock_ms;
	term.seconds = 86400u;
	CHECK(fzn_node_group_rename(&S.store_ops, group, "crew", 4u) == FZN_CONTACT_OK
	              && named_in(group, 0x11, "@nabs one", 0, 5, me, 1000u) && named_in(group, 0x12, "@nabs two", 0, 5, me, 2000u)
	              && named_in(group, 0x13, "@nabs three", 0, 5, me, 43200000u)
	              && verb(&S, FZN_ORIGIN_SAME_USER, "list message named") && replied("ok 3 0 "),
	      "fixture: three lines naming this user");
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, "remove message @crew here in 12121212121212121212121212121212") && replied("ok")
	              && verb(&S, FZN_ORIGIN_SAME_USER, "list message named") && replied("ok 2 0 ") && !strstr(reply, ",1212")
	              && strstr(reply, ",1111") && strstr(reply, ",1313")
	              && verb(&S, FZN_ORIGIN_SAME_USER, "list message unread") && strstr(reply, ",2,0"),
	      "a line deleted for this user still named them, or was unread");
	CHECK(fzn_messages_fade(&S.nm.m, group, &term, 1u, &gone) == 0 && !gone, "fixture: the term is known");
	clock_ms += 86400000u + 60000u;
	/* IN PIECES, sec 2170, called again while it answers 1. */
	for (piece = 0; piece < 100 && more; piece++, went += gone)
		more = fzn_messages_fade(&S.nm.m, group, &term, 1u, &gone);
	CHECK(!more && went == 1u
	              && verb(&S, FZN_ORIGIN_SAME_USER, "list message named") && replied("ok 1 0 ") && strstr(reply, ",1313")
	              && verb(&S, FZN_ORIGIN_SAME_USER, "list message unread") && strstr(reply, ",1,0"),
	      "a line that faded away still named this user, or was unread");
	CHECK(verb(&S, FZN_ORIGIN_SAME_USER, "remove message @crew here all") && replied("ok")
	              && verb(&S, FZN_ORIGIN_SAME_USER, "list message named") && replied("ok 0 0"),
	      "a cleared group still named this user");
	CHECK(named_in(group, 0x14, "@nabs four", 0, 5, me, 1000u) && verb(&S, FZN_ORIGIN_SAME_USER, "list message named")
	              && replied("ok 1 0 ") && strstr(reply, ",1414"),
	      "after a clear, a new line that names this user was not said");
}

/* THE ONE SEARCH HERE, sec 1287: `list search` over the lines and the
 * contacts -- a reply found by its own words and not the line it names, a
 * reaction not at all, a contact by name, one store asked alone, a page
 * after a cursor, and another user refused. */
/* THE DAEMON'S PART, faked: the ask kept, two hosts asked. */
static uint8_t hosts_ask[1024];
static size_t hosts_ask_len;
static unsigned hosts_generation;

/* WHAT THE BINARY LEG SAID, each message in turn. */
static uint8_t search_msg[8][256];
static size_t search_said;

static int search_put(void *ctx, const uint8_t *msg, size_t len)
{
	(void)ctx;
	if (search_said >= 8u || len > sizeof(search_msg[0]))
		return 0;
	memcpy(search_msg[search_said++], msg, len);
	return 1;
}

static uint8_t hosts_with[FZN_PUBKEY_LEN];
static int hosts_has_with;
/* EVERY `with` ASKED since the count was cleared, the first eight. */
static uint8_t hosts_withs[8][FZN_PUBKEY_LEN];
static size_t hosts_n_withs;

static int hosts_asked_with(const uint8_t *key)
{
	size_t i;

	for (i = 0; i < hosts_n_withs && i < 8u; i++)
		if (!memcmp(hosts_withs[i], key, FZN_PUBKEY_LEN))
			return 1;
	return 0;
}

static size_t fake_ask_hosts(void *ctx, const uint8_t *ask, size_t len, const uint8_t *with, unsigned generation)
{
	(void)ctx;
	hosts_has_with = with != NULL;
	if (with)
		memcpy(hosts_with, with, FZN_PUBKEY_LEN);
	if (with && hosts_n_withs < 8u)
		memcpy(hosts_withs[hosts_n_withs], with, FZN_PUBKEY_LEN);
	hosts_n_withs += with != NULL;
	if (len > sizeof(hosts_ask))
		return 0;
	memcpy(hosts_ask, ask, len);
	hosts_ask_len = len;
	hosts_generation = generation;
	return 2u;
}

/* A CONVERSATION WRITTEN OUT, sec 1991: `get message WHO export PATH` writes
 * it oldest line first, each with when and who -- this user's own as "me" --
 * a line break going on under the line, a control byte as `?`, a file by
 * its name and size, a reply and a reaction by the line they name; `ok
 * LINES BYTES`. A file there already is not written over, a relative path
 * and a WHO not known are refused, and the file is this user's alone. */
static void test_a_conversation_written_out(void)
{
	static const char want[] =
	        "Conversation with carol, 9 lines, oldest first.\n"
	        "\n"
	        "2023-11-14 22:13 +0000 carol: hello\n"
	        "    world\n"
	        "2023-11-14 22:14 +0000 me: (in reply to carol's line of 2023-11-14 22:13 +0000) hi\n"
	        "2023-11-14 22:15 +0000 carol: (reacted ok to my line of 2023-11-14 22:14 +0000)\n"
	        "2023-11-14 22:16 +0000 carol: [file] holiday photo.jpg, 4096 bytes\n"
	        "2023-11-14 22:17 +0000 carol: a ?[2J trick\n"
	        "2023-11-14 22:18 +0000 carol: (a poll, one answer each) Lunch? 1. Pizza 2. Sushi\n"
	        "2023-11-14 22:19 +0000 me: (voted 2 in carol's line of 2023-11-14 22:18 +0000)\n"
	        "2023-11-14 22:20 +0000 me: (took back a vote in carol's line of 2023-11-14 22:18 +0000)\n"
	        "2023-11-14 22:21 +0000 carol: (ended the poll carol's line of 2023-11-14 22:18 +0000)\n";
	char path[256], line[300], got[2048], detail[64];
	const char *dir = getenv("TMPDIR");
	struct stat st;
	size_t n = 0;
	FILE *f;

	setup();
	setenv("TZ", "UTC", 1);
	tzset();
	snprintf(path, sizeof(path), "%s/fzn-export-test-%ld.txt", dir && dir[0] == '/' ? dir : "/tmp", (long)getpid());
	unlink(path);
	CHECK(fzn_contact_add(&A.store_ops, X, "carol", 5u, 1u) == FZN_CONTACT_OK, "fixture: carol is a contact");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "add message carol in " ID1 " at 1700000000000 hello%0aworld") && replied("ok")
	              && verb(&A, FZN_ORIGIN_SAME_USER,
	                      "add message carol out " ID2 " at 1700000060000 fzn:reply/" ID1 "%20hi")
	              && replied("ok")
	              && verb(&A, FZN_ORIGIN_SAME_USER, "add message carol in " ID3 " at 1700000120000 fzn:react/" ID2 "%20ok")
	              && replied("ok")
	              && verb(&A, FZN_ORIGIN_SAME_USER,
	                      "add message carol in " ID4 " at 1700000180000 fzn:file/" FILE_ROOT "/" FILE_KEY
	                      "/4096%20holiday%20photo.jpg")
	              && replied("ok")
	              && verb(&A, FZN_ORIGIN_SAME_USER, "add message carol in " ID5 " at 1700000240000 a%20%1b[2J%20trick")
	              && replied("ok"),
	      "fixture: five lines with carol: words over two lines, a reply, a reaction, a file, an escape");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER,
	           "add message carol in " ID6 " at 1700000300000 fzn:poll/one%20Lunch?%0aPizza%0aSushi")
	              && replied("ok")
	              && verb(&A, FZN_ORIGIN_SAME_USER, "add message carol out " ID7 " at 1700000360000 fzn:vote/" ID6 "%202")
	              && replied("ok")
	              && verb(&A, FZN_ORIGIN_SAME_USER, "add message carol out " ID8 " at 1700000420000 fzn:vote/" ID6)
	              && replied("ok")
	              && verb(&A, FZN_ORIGIN_SAME_USER, "add message carol in " ID9 " at 1700000480000 fzn:poll-end/" ID6)
	              && replied("ok"),
	      "fixture: a poll, a vote, one taken back, and its end");
	snprintf(line, sizeof(line), "get message carol export %s", path);
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, line) && replied("ok 9 "), "the conversation was not written out");
	f = fopen(path, "rb");
	if (f) {
		n = fread(got, 1, sizeof(got) - 1u, f);
		fclose(f);
	}
	got[n] = '\0';
	snprintf(detail, sizeof(detail), "ok 9 %zu", strlen(want));
	CHECK(!strcmp(got, want) && replied(detail),
	      "the text written was not each line oldest first with when and who, a file by its name and size, a "
	      "reply and a reaction by the line named, and an escape harmless; or its bytes not said");
	if (strcmp(got, want))
		fprintf(stderr, "wrote:\n%s\n", got);
	CHECK(stat(path, &st) == 0 && (st.st_mode & 0777) == 0600, "the file written was not this user's alone");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, line) && replied("error a file is there already"),
	      "a file there already was written over");
	unlink(path);
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "get message carol export out.txt") && replied("malformed"),
	      "a relative path was taken");
	snprintf(line, sizeof(line), "get message nobody export %s", path);
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, line) && !replied("ok") && access(path, F_OK) != 0,
	      "a conversation nobody here has was written out");
	snprintf(line, sizeof(line), "get message carol export %s", path);
	CHECK(verb(&A, FZN_ORIGIN_LOCAL, line) && replied("denied") && access(path, F_OK) != 0,
	      "another user wrote this user's conversation out");
	unlink(path);
}

/* A FILE SENT WITH WORDS, sec 2290: one line of the two, by the verb, from a file and in binary;
 * the list of conversations, a search and a conversation written out with both in them, and a
 * change of the words that leaves the file. */
static char kept_says[FZN_MESSAGE_NAMES_SAID_MAX];

static int kept_take(void *ctx, const fzn_node_kept_t *k)
{
	(void)ctx;
	(void)snprintf(kept_says, sizeof(kept_says), "%.*s", (int)k->text_len, k->text);
	return 0;
}

static void test_a_file_with_words(void)
{
	static const char REF[] = "fzn:file/" FILE_ROOT "/" FILE_KEY "/4096 holiday photo.jpg";
	static fzn_node_search_t s;
	fzn_request_t r;
	char path[256], line[900], got[2048], words[300], want[600];
	const char *dir = getenv("TMPDIR");
	size_t i, n;
	FILE *f;

	setup();
	setenv("TZ", "UTC", 1);
	tzset();
	A.nm.file_of = file_of_test;
	CHECK(fzn_contact_add(&A.store_ops, X, "carol", 5u, 1u) == FZN_CONTACT_OK, "fixture: carol is a contact");
#define SENDS(id, rest) (verb(&A, FZN_ORIGIN_SAME_USER, "add message carol out " id " attach " FILE_ROOT " holiday%20photo.jpg" rest))
	CHECK(SENDS(ID1, " words us%20at%0athe%20lake") && replied("ok") && verb(&A, FZN_ORIGIN_SAME_USER, "list message carol")
	              && strstr(reply, ID1 ",out,-,")
	              && strstr(reply, "fzn:file/" FILE_ROOT "/" FILE_KEY "/4096%20holiday%20photo.jpg%0aus%20at%0athe%20lake"),
	      "a file sent with words was not one line of its reference and them");
	CHECK(SENDS(ID2, " reply " ID1 " words again") && replied("ok") && verb(&A, FZN_ORIGIN_SAME_USER, "list message carol")
	              && strstr(reply, "fzn:reply/" ID1 "%20fzn:file/") && strstr(reply, "photo.jpg%0aagain"),
	      "a file sent with words in an answer was not both");
	CHECK(SENDS(ID3, " words") && replied("malformed") && SENDS(ID3, " words a b") && replied("malformed")
	              && SENDS(ID3, " reply " ID1 " again") && replied("malformed") && SENDS(ID3, " words-file there") && replied("malformed")
	              && SENDS(ID3, "%0ahi") && replied("malformed"),
	      "no words, a raw space, words with no word for them, a relative path or a newline in the name were taken");
	/* THE MOST THERE ARE, and a byte more, from a file as a client gives what does not fit a request. */
	snprintf(path, sizeof(path), "%s/fzn-words-test-%ld.txt", dir && dir[0] == '/' ? dir : "/tmp", (long)getpid());
	for (i = 0; i < 2u; i++) {
		memset(words, 'w', sizeof(words));
		f = fopen(path, "wb");
		CHECK(f && fwrite(words, 1u, FZN_ATTACHMENT_WORDS_MAX + 1u - i, f) && fclose(f) == 0, "fixture: words in a file");
		snprintf(line, sizeof(line), "add message carol out " ID3 " attach " FILE_ROOT " holiday%%20photo.jpg words-file %s", path);
		CHECK(verb(&A, FZN_ORIGIN_SAME_USER, line) && (i ? replied("ok") : replied("malformed a file goes with at most 244 bytes")),
		      i ? "the most words a file goes with were refused" : "more words than a file goes with were taken");
	}
	unlink(path);
	/* IN BINARY, the name and the words on two lines of one text. */
	{
		uint8_t req[2 + 32 + 16 + 1 + 32 + 2 + 80] = { 0x0a, 0x86 };
		const size_t head = 2u + 32u + 16u + 1u + 32u;

		memcpy(req + 2, X, 32);
		memset(req + 34, 0x09, 16);
		req[50] = 1;
		memset(req + 51, 0xab, 32);
		req[head + 1] = 10;
		memcpy(req + head + 2, "a.jpg\nsnow", 10);
		memset(&bin, 0, sizeof(bin));
		CHECK(fzn_node_messages_binary(&A.nm, req, head + 2u + 10u, bin_put, NULL) && bin.n == 1u && bin.m[0][1] == 0
		              && verb(&A, FZN_ORIGIN_SAME_USER, "list message carol") && strstr(reply, "/4096%20a.jpg%0asnow"),
		      "a file with words sent in binary was not one line of both");
		req[head + 1] = 6;
		memset(req + 34, 0x08, 16);
		memset(&bin, 0, sizeof(bin));
		CHECK(fzn_node_messages_binary(&A.nm, req, head + 2u + 6u, bin_put, NULL) && bin.n == 1u && bin.m[0][1] != 0,
		      "a name that ends in a newline, and no words, was taken");
	}
	/* IN THE LIST, the name and the first of the words, whatever the line answers. */
	clock_ms += 1000u;
	memset(words, 'z', 70u);
	words[70] = '\0';
	snprintf(line, sizeof(line), "add message carol out " ID4 " attach " FILE_ROOT " a.jpg reply " ID1 " words %s", words);
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, line) && replied("ok") && verb(&A, FZN_ORIGIN_SAME_USER, "list message newest"),
	      "fixture: a newest line");
	words[60] = '\0';
	snprintf(want, sizeof(want), ",file,a.jpg%%0a%s", words);
	n = strlen(want);
	CHECK(strstr(reply, want) && strncmp(strstr(reply, want) + n, "z", 1u) != 0,
	      "the newest line, an answer with a file and words, was not listed as the file and the first of them");
	/* SOUGHT by either, and shown with no reference in it. */
	s.messages = &A.nm;
	s.contacts = &A.store_ops;
	memset(&r, 0, sizeof(r));
	memset(reply, 0, sizeof(reply));
	CHECK(fzn_vocabulary_split((const uint8_t *)"list search lake", 16u, &r)
	              && fzn_node_search_local(&s, FZN_ORIGIN_SAME_USER, &r, reply, sizeof(reply)) && replied("ok 1 0 lines,") && strstr(reply, ",holiday%20photo.jpg%20us%20at%20the%20lake") && !strstr(reply, "fzn:"),
	      "a file was not found by the words it came with, or shown with its reference");
	/* WRITTEN OUT as a file and what was said with it. */
	snprintf(line, sizeof(line), "get message carol export %s", path);
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, line) && replied("ok"), "fixture: a conversation written out");
	f = fopen(path, "rb");
	n = f ? fread(got, 1u, sizeof(got) - 1u, f) : 0u;
	if (f)
		fclose(f);
	got[n] = '\0';
	unlink(path);
	CHECK(strstr(got, "me: [file] holiday photo.jpg, 4096 bytes: us at\n    the lake\n"), got);
	/* KEPT, AND CHANGED: the words are the change's and the file is the line's, here and once the
	 * line is gone from its conversation; the bare reference takes them away. */
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "set message carol keep out " ID1) && replied("ok"), "fixture: the line kept");
	clock_ms += 1000u;
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "add message carol out " ID5 " fzn:edit/" ID1 "%20by%20the%20sea") && replied("ok"),
	      "fixture: a change");
	fzn_node_messages_kept_changed(&A.nm, X, FZN_MESSAGE_OUT, (const uint8_t *)"fzn:edit/" ID1 " by the sea", 53u);
	(void)fzn_node_messages_kept_each(&A.nm, 0, 1u, kept_take, NULL);
	snprintf(want, sizeof(want), "%s\nby the sea", REF);
	CHECK(!strcmp(kept_says, want), kept_says);
	snprintf(line, sizeof(line), "fzn:edit/" ID1 " %s", REF);
	A.nm.m.on_late_edit(A.nm.m.on_late_edit_ctx, X, FZN_MESSAGE_OUT, (const uint8_t *)"\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e\x0e",
	                    clock_ms + 1000u, (const uint8_t *)line, strlen(line));
	(void)fzn_node_messages_kept_each(&A.nm, 0, 1u, kept_take, NULL);
	CHECK(!strcmp(kept_says, REF), kept_says);
#undef SENDS
	A.nm.file_of = NULL;
}

/* THE STICKERS THIS USER SENT LATELY, sec 1317: their own sticker lines,
 * newest first, each sticker once whatever its words; a line in, a
 * line of plain text and a sticker received are none of them. */
/* THE ANSWERS OF A LONGER BINARY LISTING, in order. */
static struct {
	uint8_t m[16][FZN_NODE_MESSAGES_BINARY_MAX];
	size_t len[16], n;
} rows;

static int rows_put(void *ctx, const uint8_t *msg, size_t len)
{
	(void)ctx;
	if (rows.n == 16u || len > sizeof(rows.m[0]))
		return 0;
	memcpy(rows.m[rows.n], msg, len);
	rows.len[rows.n++] = len;
	return 1;
}

/* THIS USER'S LINES NOT YET SETTLED, IN BINARY, sec 1989: the request
 * answered from the lines still to settle, a row each and then a STATUS
 * ok, each row byte for byte the row everyone's lines give it -- newest
 * written first, this user's own to a contact or to no one known, its
 * state as listed, read among them -- and nothing else: not a settled
 * line, read or not, not an incoming one, and not a group's, which is let
 * go once said owed nothing. */
static void test_the_lines_still_to_settle_in_binary(void)
{
	static const uint8_t lines_req[] = { 0x0a, 0x84, 0 }; /* then the key, from, max */
	uint8_t ask[2u + 1u + 32u + 4u + 2u], group[FZN_PUBKEY_LEN], nobody[FZN_PUBKEY_LEN], id[FZN_MESSAGE_ID_LEN];
	uint8_t want[16][FZN_NODE_MESSAGES_BINARY_MAX];
	size_t want_len[16], n_want = 0, i;
	int same;

	setup();
	memset(group, 0x9c, sizeof(group));
	memset(nobody, 0x6e, sizeof(nobody));
	CHECK(fzn_contact_add(&A.store_ops, X, "carol", 5u, 1u) == FZN_CONTACT_OK
	              && fzn_node_group_rename(&A.store_ops, group, "crew", 4u) == FZN_CONTACT_OK,
	      "fixture: carol a contact, crew a group");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "add message carol out " ID1 " at 10000 owed") && replied("ok")
	              && verb(&A, FZN_ORIGIN_SAME_USER, "add message carol out " ID2 " at 20000 delivered") && replied("ok")
	              && verb(&A, FZN_ORIGIN_SAME_USER, "set message carol out " ID2 " delivered") && replied("ok")
	              && verb(&A, FZN_ORIGIN_SAME_USER, "add message carol out " ID3 " at 30000 settled") && replied("ok")
	              && verb(&A, FZN_ORIGIN_SAME_USER, "set message carol out " ID3 " settled") && replied("ok")
	              && verb(&A, FZN_ORIGIN_SAME_USER, "add message carol in " ID4 " at 40000 in") && replied("ok")
	              && verb(&A, FZN_ORIGIN_SAME_USER, "add message carol out " ID5 " at 50000 given%20up") && replied("ok")
	              && verb(&A, FZN_ORIGIN_SAME_USER, "set message carol out " ID5 " not-delivered") && replied("ok"),
	      "fixture: carol's lines, one owed, one delivered, one settled, one in, one given up");
	memset(id, 0x71, sizeof(id));
	CHECK(fzn_messages_write(&A.nm.m, nobody, FZN_MESSAGE_OUT, id, 60000u, "nobody", 6u) == FZN_MESSAGES_OK,
	      "fixture: a line to a key no contact or group is");
	memset(id, 0x72, sizeof(id));
	CHECK(fzn_messages_write(&A.nm.m, group, FZN_MESSAGE_OUT, id, 70000u, "crew", 4u) == FZN_MESSAGES_OK
	              && fzn_messages_mark(&A.nm.m, group, FZN_MESSAGE_OUT, id, FZN_MESSAGE_DELIVERED) == FZN_MESSAGES_OK,
	      "fixture: a line to the group, sealed among its lines and marked delivered");
	/* CAROL READ UP TO THE SETTLED LINE: it and the two before it list as
	 * read, and the settled one is owed nothing all the same. */
	{
		uint8_t three[FZN_MESSAGE_ID_LEN];

		memset(three, 0x0a, sizeof(three));
		CHECK(fzn_messages_seen(&A.nm.m, X, three, 30000u) == FZN_MESSAGES_OK, "fixture: carol read through ID3");
	}
	/* EVERYONE'S LINES, as the clients' rule keeps them: this user's own,
	 * not a group's, not listed settled -- and not the settled one carol
	 * read, which everyone's lines list as read. */
	memset(ask, 0, sizeof(ask));
	memcpy(ask, lines_req, sizeof(lines_req));
	ask[2u + 1u + 32u + 4u] = 0xff;
	ask[2u + 1u + 32u + 4u + 1u] = 0xff;
	memset(&rows, 0, sizeof(rows));
	CHECK(fzn_node_messages_binary(&A.nm, ask, sizeof(ask), rows_put, NULL) && rows.n == 8u,
	      "fixture: everyone's seven lines, then a STATUS");
	for (i = 0; i + 1u < rows.n; i++) {
		const uint8_t *r = rows.m[i] + 2u;

		/* key 32, id 16, group, outgoing, state */
		if (r[48] || !r[49] || r[50] == 2u || r[32] == 0x0a)
			continue;
		memcpy(want[n_want], rows.m[i], rows.len[i]);
		want_len[n_want++] = rows.len[i];
	}
	CHECK(n_want == 4u, "fixture: four of everyone's lines are this user's own, owed something");
	memset(&rows, 0, sizeof(rows));
	CHECK(fzn_node_messages_binary(&A.nm, (const uint8_t[]){ 0x0a, 0x94 }, 2u, rows_put, NULL)
	              && rows.n == n_want + 1u && rows.m[n_want][0] == FZN_CMD_STATUS && rows.m[n_want][1] == 0,
	      "the lines still to settle were not a row each and a STATUS ok");
	for (same = 1, i = 0; i < n_want && i + 1u < rows.n; i++)
		same &= rows.len[i] == want_len[i] && memcmp(rows.m[i], want[i], want_len[i]) == 0;
	CHECK(same && rows.m[0][2] == 0x6e && rows.m[3][2 + 32] == 0x01 && rows.m[2][2 + 32 + 18] == 5u,
	      "the lines still to settle were not everyone's rows for them, byte for byte, newest first, "
	      "the delivered one carol read said read");
	memset(&rows, 0, sizeof(rows));
	CHECK(fzn_node_messages_binary(&A.nm, (const uint8_t[]){ 0x0a, 0x94 }, 2u, rows_put, NULL)
	              && rows.n == n_want + 1u && memcmp(rows.m[0], want[0], want_len[0]) == 0,
	      "the lines still to settle were not the same when asked again, the group's let go");
}

static void test_the_stickers_sent_lately(void)
{
	static fzn_sticker_ref_t sent[4];
	static const struct {
		int out;
		const char *text;
	} lines[] = {
		{ 1, "fzn:sticker/" "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
		     "/6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b/4096/7 waving" },
		{ 0, "fzn:sticker/" "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
		     "/6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b/4096/3 received" },
		{ 1, "plain words" },
		{ 1, "fzn:sticker/" "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
		     "/6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b/4096/9 dancing" },
		{ 1, "fzn:sticker/" "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
		     "/6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b/4096/7:hi waving" },
	};
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t i, n;

	setup();
	device_up(&A, 0x11);
	CHECK(fzn_contact_add(&A.store_ops, X, "carol", 5u, 1u) == FZN_CONTACT_OK, "fixture: carol");
	CHECK(fzn_node_messages_stickers_sent(&A.nm, 50u, sent, 4u) == 0u, "stickers were sent before any line");
	for (i = 0; i < sizeof(lines) / sizeof(lines[0]); i++) {
		memset(id, 0xe0 + (int)i, sizeof(id));
		CHECK(fzn_messages_write(&A.nm.m, X, lines[i].out ? FZN_MESSAGE_OUT : FZN_MESSAGE_IN, id, 1000u + i,
		                         lines[i].text, strlen(lines[i].text))
		              == FZN_MESSAGES_OK,
		      "fixture: a line");
	}
	n = fzn_node_messages_stickers_sent(&A.nm, 50u, sent, 4u);
	CHECK(n == 2u && sent[0].id == 7u && sent[1].id == 9u && sent[0].root[0] == 0x5a && !sent[0].text_len
	              && sent[0].description_len == 6u && !memcmp(sent[0].description, "waving", 6u),
	      "the stickers sent lately were not 7 then 9, each once, without their words");
	CHECK(fzn_node_messages_stickers_sent(&A.nm, 50u, sent, 1u) == 1u && sent[0].id == 7u,
	      "the stickers sent lately ran past the most asked");
}

static void test_the_search_here(void)
{
	static fzn_node_search_t s;
	fzn_request_t r;
	uint8_t id[FZN_MESSAGE_ID_LEN];
	char text[FZN_MESSAGE_TEXT_MAX + 1u], cursor[256], *row = NULL, *end = NULL;
	size_t n;

	setup();
	device_up(&A, 0x11);
	CHECK(fzn_contact_add(&A.store_ops, X, "carol", 5u, 1u) == FZN_CONTACT_OK, "fixture: carol");
	memset(id, 0xd1, sizeof(id));
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_IN, id, 1000u, "Dinner at eight?", 16u) == FZN_MESSAGES_OK,
	      "fixture: a line in");
	n = fzn_message_reply_write(id, "dinner sounds good", 18u, text, sizeof(text));
	memset(id, 0xd2, sizeof(id));
	CHECK(n && fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, id, 2000u, text, n) == FZN_MESSAGES_OK,
	      "fixture: a reply to it");
	memset(id, 0xd1, sizeof(id));
	n = fzn_message_reaction_write(id, "dinner", 6u, text, sizeof(text));
	memset(id, 0xd3, sizeof(id));
	CHECK(n && fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_IN, id, 3000u, text, n) == FZN_MESSAGES_OK,
	      "fixture: a reaction of the word itself");
	s.messages = &A.nm;
	s.contacts = &A.store_ops;
	memset(&r, 0, sizeof(r));
#define SEARCH(line)                                                                                         \
	(memset(reply, 0, sizeof(reply)), fzn_vocabulary_split((const uint8_t *)(line), strlen(line), &r)        \
	         ? fzn_node_search_local(&s, FZN_ORIGIN_SAME_USER, &r, reply, sizeof(reply))                     \
	         : 0u)
	CHECK(SEARCH("list search dinner") && replied("ok 2 0 lines,") && strstr(reply, ",dinner%20sounds%20good")
	              && strstr(reply, ",Dinner%20at%20eight?") && !strstr(reply, "fzn:"),
	      "a line and a reply were not found by their own words, or a reaction was");
	/* A POLL by its question and its answers, sec 2272, and no vote in it. */
	memset(id, 0xc1, sizeof(id));
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_IN, id, 3100u, "fzn:poll/any Which day?\nTuesday\nvote", 36u) == FZN_MESSAGES_OK,
	      "fixture: a poll");
	n = fzn_message_vote_write(id, 1u, text, sizeof(text));
	memset(id, 0xc2, sizeof(id));
	CHECK(n && fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_IN, id, 3200u, text, n) == FZN_MESSAGES_OK, "fixture: a vote");
	memset(id, 0xc1, sizeof(id));
	n = fzn_message_poll_end_write(id, text, sizeof(text));
	memset(id, 0xc3, sizeof(id));
	CHECK(n && fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_IN, id, 3300u, text, n) == FZN_MESSAGES_OK, "fixture: its end");
	CHECK(SEARCH("list search tuesday") && replied("ok 1 0 lines,") && strstr(reply, "Which%20day?") && !strstr(reply, "fzn:")
	              && SEARCH("list search vote") && replied("ok 1 0 lines,") && SEARCH("list search poll") && replied("ok 0"),
	      "a poll was not found by its own words, or what was said of it was found as a line");
	CHECK(SEARCH("list search in contacts carol") && replied("ok 1 0 contacts,") && strstr(reply, ",carol"),
	      "a contact was not found by name in that store alone");
	/* AN EDIT FOUND IS ITS LINE, sec 1783: a line of this user's, then
	 * its edit; found by its first words and its new, each time as the
	 * line edited, once, and never as the edit. */
	{
		uint8_t line_id[FZN_MESSAGE_ID_LEN], edit_id[FZN_MESSAGE_ID_LEN];
		char line_hex[2u * FZN_MESSAGE_ID_LEN + 1u], edit_hex[2u * FZN_MESSAGE_ID_LEN + 1u];
		size_t b;

		memset(line_id, 0xe1, sizeof(line_id));
		memset(edit_id, 0xe2, sizeof(edit_id));
		for (b = 0; b < FZN_MESSAGE_ID_LEN; b++) {
			fzn_hex_byte(line_id[b], line_hex + 2u * b);
			fzn_hex_byte(edit_id[b], edit_hex + 2u * b);
		}
		line_hex[2u * FZN_MESSAGE_ID_LEN] = edit_hex[2u * FZN_MESSAGE_ID_LEN] = '\0';
		CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, line_id, 2500u, "Lunch at noon", 13u)
		              == FZN_MESSAGES_OK,
		      "fixture: a line out");
		n = fzn_message_edit_write(line_id, "Lunch at one", 12u, text, sizeof(text));
		CHECK(n && fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, edit_id, 2600u, text, n) == FZN_MESSAGES_OK,
		      "fixture: its edit");
		CHECK(SEARCH("list search lunch") && replied("ok 1 0 lines,") && strstr(reply, line_hex)
		              && !strstr(reply, edit_hex),
		      "a line and its edit were not found once, as the line edited");
		CHECK(SEARCH("list search one") && replied("ok 1 0 lines,") && strstr(reply, line_hex)
		              && !strstr(reply, edit_hex) && strstr(reply, ",Lunch%20at%20one"),
		      "an edit's new words were found as the edit, not the line it changed");
	}
	/* WHOM A LINE NAMES, sec 2156: by its words, never by the marks after. */
	{
		n = fzn_message_names_write("Skates @anna", 12u, &(fzn_message_name_t){ 7, 5, { 0xfa, 0xce } }, 1u, text,
		                            sizeof(text));
		memset(id, 0xe4, sizeof(id));
		CHECK(n && fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_IN, id, 2700u, text, n) == FZN_MESSAGES_OK
		              && SEARCH("list search skates") && replied("ok 1 0 lines,") && strstr(reply, "@anna") && !strstr(reply, "names/"),
		      "a line that names somebody was not found by its words, or was shown with its marks");
		CHECK(SEARCH("list search names") && replied("ok 0 0"), "a line was found by the marks after its words");
	}
	CHECK(SEARCH("list search in contacts dinner") && replied("ok 0 0"), "a store not asked was searched");
	/* A FILTER, sec 1319: by the facets a line is tagged with -- who wrote
	 * it (carol, or this user), a contact's, any of two; one that selects
	 * nothing; a filter of only what to leave out refused (F14). */
	{
		static const uint8_t mine[FZN_PUBKEY_LEN] = { 0x77 };
		char line[300], carol[2u * FZN_PUBKEY_LEN + 1u], me[2u * FZN_PUBKEY_LEN + 1u];
		const uint8_t *const *saved = s.user;
		static const uint8_t *mine_at;

		for (n = 0; n < FZN_PUBKEY_LEN; n++) {
			fzn_hex_byte(X[n], carol + 2u * n);
			fzn_hex_byte(mine[n], me + 2u * n);
		}
		carol[2u * FZN_PUBKEY_LEN] = me[2u * FZN_PUBKEY_LEN] = '\0';
		mine_at = mine;
		s.user = &mine_at;
		snprintf(line, sizeof(line), "list search where from=%s dinner", carol);
		CHECK(SEARCH(line) && replied("ok 1 0 lines,") && strstr(reply, ",Dinner%20at%20eight?"),
		      "a filter by who wrote it did not find carol's line alone");
		snprintf(line, sizeof(line), "list search where with=contact not from=%s dinner", carol);
		CHECK(SEARCH(line) && replied("ok 1 0 lines,") && strstr(reply, ",dinner%20sounds%20good"),
		      "a filter leaving carol's lines out did not find this user's reply alone");
		snprintf(line, sizeof(line), "list search where from=%s|%s dinner", carol, me);
		CHECK(SEARCH(line) && replied("ok 2 0 lines,"), "a filter for either writer did not find both");
		CHECK(SEARCH("list search where with=group dinner") && replied("ok 0 0"),
		      "a filter for a group's lines found a contact's");
		/* AN EXCLUSION BESIDE WORDS, sec 1591: run against the words'
		 * hits, where it was refused before. */
		snprintf(line, sizeof(line), "list search not from=%s dinner", carol);
		CHECK(SEARCH(line) && replied("ok 1 0 lines,") && strstr(reply, ",dinner%20sounds%20good"),
		      "an exclusion of carol's lines beside words did not find this user's reply alone");
		snprintf(line, sizeof(line), "list search not from=%s", carol);
		CHECK(SEARCH(line) && replied("malformed"), "an exclusion with no words to take from was run");
		s.user = saved;
	}
	/* THE NEXT PAGE, after the first row. */
	CHECK(SEARCH("list search dinner") && (row = strchr(reply, ' ')) && (row = strchr(row + 1, ' '))
	              && (row = strchr(row + 1, ' ')) && (end = strchr(row + 1, ' ')),
	      "fixture: a first row");
	{
		/* STORE,KEY,SCORE,TIME of the first row: its first four fields. */
		char *f = row + 1;
		int commas = 0;
		size_t k = 0;

		while (f < end && commas < 4) {
			if (*f == ',')
				commas++;
			if (commas < 4)
				cursor[k++] = *f;
			f++;
		}
		cursor[k] = '\0';
	}
	snprintf(text, sizeof(text), "list search after %s dinner", cursor);
	CHECK(SEARCH(text) && replied("ok 1 0 lines,"), "the page after the first row was not the second alone");
	CHECK(fzn_vocabulary_split((const uint8_t *)"list search dinner", 18u, &r)
	              && fzn_node_search_local(&s, FZN_ORIGIN_LOCAL, &r, reply, sizeof(reply)) && replied("denied"),
	      "another user searched this user's stores");

	/* THIS USER'S OTHER HOSTS, sec 1287 steps 2 and 3: this host's hits at
	 * once; a host holding the same lines adds none; an answer to an
	 * earlier search is let go; a host's own line joins the page in its
	 * place; a host that never answers is said late. */
	{
		static uint8_t answer[FZN_SEARCH_ANSWER_MAX];
		fzn_search_hit_t far;
		size_t len;

		s.ask_hosts = fake_ask_hosts;
		CHECK(SEARCH("get search") && replied("error no search asked"), "a search never asked was answered");
		CHECK(SEARCH("fetch search dinner") && replied("ok 2") && hosts_ask_len && hosts_ask[0] == 26u,
		      "the search was not asked of this user's hosts");
		CHECK(SEARCH("get search") && replied("ok 2 0 2 0 0 lines,"), "this host's own hits were not there at once");
		/* A CONTACT'S HOST ASKING, sec 1291: carol is answered the lines of
		 * her own conversation; another contact none of them. */
		{
			static fzn_search_hit_t got[FZN_SEARCH_K_MAX];
			uint8_t other[FZN_PUBKEY_LEN];
			size_t count = 0;
			int more = 0;

			len = fzn_node_search_remote(&s, X, hosts_ask, hosts_ask_len, answer, sizeof(answer));
			CHECK(len && fzn_search_answer_read(answer, len, got, FZN_SEARCH_K_MAX, &count, &more)
			              && count == 2u && !strcmp(got[0].store, "lines"),
			      "a contact was not answered the lines of its own conversation");
			memset(other, 0x5a, sizeof(other));
			len = fzn_node_search_remote(&s, other, hosts_ask, hosts_ask_len, answer, sizeof(answer));
			CHECK(len && fzn_search_answer_read(answer, len, got, FZN_SEARCH_K_MAX, &count, &more) && count == 0u,
			      "a contact was answered another conversation's lines");
		}
		len = fzn_node_search_remote(&s, NULL, hosts_ask, hosts_ask_len, answer, sizeof(answer));
		CHECK(len, "a host holding the same stores did not answer the ask");
		fzn_node_search_answered(&s, hosts_generation, answer, len);
		CHECK(SEARCH("get search") && replied("ok 2 0 2 1 0 lines,"), "lines two hosts hold were counted twice");
		memset(&far, 0, sizeof(far));
		strcpy(far.store, "lines");
		memset(far.key, 0xee, 40u);
		far.key_len = 40u;
		far.score = 900u;
		far.time_ms = 5u;
		memcpy(far.snippet, "dinner far away", 15u);
		far.snippet_len = 15u;
		len = fzn_search_answer_write(&far, 1u, 0, answer, sizeof(answer));
		fzn_node_search_answered(&s, hosts_generation + 1u, answer, len);
		CHECK(SEARCH("get search") && replied("ok 2 0 2 1 0 "), "an answer to another search was taken");
		fzn_node_search_answered(&s, hosts_generation, answer, len);
		CHECK(SEARCH("get search") && replied("ok 3 0 2 2 0 lines,eeee") && strstr(reply, ",dinner%20far%20away"),
		      "a line only another host holds did not lead the page by its score");
		fzn_node_search_answered(&s, hosts_generation, NULL, 0u);
		CHECK(SEARCH("get search") && replied("ok 3 0 2 2 1 "), "a host that never answered was not said late");
		{
			const unsigned was = hosts_generation;
			char mine[40], last[40];
			unsigned i;

			CHECK(SEARCH("fetch search in nowhere dinner") && replied("ok 2") && SEARCH("get search") && replied("ok 0 0 2 0 0"),
			      "a new search kept the last one's hits");
			/* TWO SEARCHING AT ONCE, sec 2189: each by the id it was given. */
			(void)snprintf(mine, sizeof(mine), "get search %u", was);
			(void)snprintf(last, sizeof(last), "get search %u", hosts_generation);
			CHECK(was != hosts_generation && SEARCH(mine) && replied("ok 3 0 2 2 1 ") && SEARCH(last) && replied("ok 0 0 2 0 0"),
			      "a search was answered with another's hits, asked since");
			CHECK(SEARCH("get search 0") && replied("malformed") && SEARCH("get search x") && replied("malformed")
			              && SEARCH("get search 1 2") && replied("malformed"),
			      "a search asked for by what is no id was answered");
			/* THE ONE LONGEST UNASKED GOES, and one still looked at stays. */
			for (i = 0; i + 1u < FZN_NODE_SEARCHES_HELD; i++)
				CHECK(SEARCH("fetch search in nowhere dinner") && SEARCH(mine) && replied("ok 3 0 2 2 1 "),
				      "a search being looked at went for another");
			CHECK(SEARCH(last) && replied("error that search is no longer held"), "a search let go was answered");
			/* ONE THAT WILL NOT READ takes nobody's place. */
			(void)snprintf(last, sizeof(last), "get search %u", hosts_generation + 2u - FZN_NODE_SEARCHES_HELD);
			{
				static const uint8_t bad[3] = { 0xff, 0xff, 0xff };
				size_t n_asked = 0;
				unsigned bad_id = 0;

				CHECK(!fzn_node_search_fetch(&s, bad, sizeof(bad), NULL, &n_asked, &bad_id) && SEARCH(last)
				              && replied("ok 0 0 2 0 0"),
				      "a search refused cost another client theirs");
			}
			/* A START AGAIN COUNTS FROM ELSEWHERE, and never through 0. */
			fzn_node_search_ids_from(0xfffffffeu);
			CHECK(SEARCH("fetch search in nowhere dinner") && replied("ok 2 4294967295")
			              && SEARCH("fetch search in nowhere dinner") && replied("ok 2 1\n"),
			      "ids are not counted from where the start said, or one was 0");
		}
		/* NOR THIS USER'S CONTACTS, nor a group's lines where its log will
		 * not say the asker is a member. */
		{
			static fzn_search_hit_t got[FZN_SEARCH_K_MAX];
			uint8_t group[FZN_PUBKEY_LEN];
			size_t count = 0;
			int more = 0;

			memset(group, 0x9d, sizeof(group));
			memset(id, 0xd4, sizeof(id));
			CHECK(fzn_node_group_rename(&A.store_ops, group, "crew", 4u) == FZN_CONTACT_OK
			              && fzn_messages_write(&A.nm.m, group, FZN_MESSAGE_IN, id, 4000u, "carol to the crew", 17u)
			                         == FZN_MESSAGES_OK,
			      "fixture: a group's line naming carol");
			CHECK(SEARCH("fetch search carol") && SEARCH("get search") && replied("ok 2 0 2 0 0 "),
			      "fixture: this user finds carol and the crew's line");
			len = fzn_node_search_remote(&s, X, hosts_ask, hosts_ask_len, answer, sizeof(answer));
			CHECK(len && fzn_search_answer_read(answer, len, got, FZN_SEARCH_K_MAX, &count, &more) && count == 0u,
			      "a contact was answered this user's contacts, or a group's line with no log saying it is a member");
		}
		/* WITH A CONTACT, sec 1292: this host's stores run as carol -- her
		 * conversation's lines, not the crew's line nor carol the contact
		 * -- and carol's hosts asked, nobody else's. */
		CHECK(SEARCH("fetch search with carol carol") && replied("ok 2") && hosts_has_with
		              && !memcmp(hosts_with, X, FZN_PUBKEY_LEN),
		      "a search with carol did not ask carol's hosts");
		CHECK(SEARCH("get search") && replied("ok 0 0 2 0 0"),
		      "a search with carol found what carol does not read here");
		CHECK(SEARCH("fetch search with carol dinner") && SEARCH("get search") && replied("ok 2 0 2 0 0 lines,"),
		      "a search with carol did not find the lines of her conversation");
		CHECK(SEARCH("fetch search dinner") && !hosts_has_with, "a search with nobody asked a contact's hosts");
		CHECK(SEARCH("list search with nobody dinner") && replied("malformed"),
		      "a search with a name that is no contact searched");
		CHECK(SEARCH("list search with carol in contacts carol") && replied("ok 0 0"),
		      "a search with carol listed this user's contacts");
		/* WITH A GROUP, secs 1399-1400: this host's stores run within the
		 * crew's conversation -- its line, not carol's conversation nor
		 * carol the contact -- and this user's own hosts are asked, the ask
		 * naming the crew; its members no contact here, none of theirs. */
		CHECK(SEARCH("fetch search with @crew carol") && replied("ok 2") && !hosts_has_with && SEARCH("get search")
		              && replied("ok 1 0 2 0 0 lines,9d9d") && strstr(reply, "carol%20to%20the%20crew"),
		      "a search with the crew did not find the crew's line alone, or did not ask this user's hosts");
		{
			static fzn_search_ask_t read;
			static fzn_search_hit_t got[FZN_SEARCH_K_MAX];
			uint8_t crew[FZN_PUBKEY_LEN];
			size_t count = 0;
			int more = 0;

			memset(crew, 0x9d, sizeof(crew));
			CHECK(fzn_search_ask_read(hosts_ask, hosts_ask_len, &read) && read.query.within
			              && !memcmp(read.query.within, crew, FZN_PUBKEY_LEN),
			      "the ask this user's hosts were sent did not name the crew");
			len = fzn_node_search_remote(&s, NULL, hosts_ask, hosts_ask_len, answer, sizeof(answer));
			CHECK(len && fzn_search_answer_read(answer, len, got, FZN_SEARCH_K_MAX, &count, &more) && count == 1u
			              && !memcmp(got[0].key, crew, FZN_PUBKEY_LEN),
			      "this user's own host, asked within the crew, answered other than the crew's line");
			len = fzn_node_search_remote(&s, X, hosts_ask, hosts_ask_len, answer, sizeof(answer));
			CHECK(len && fzn_search_answer_read(answer, len, got, FZN_SEARCH_K_MAX, &count, &more) && count == 0u,
			      "carol, no member of the crew, was answered within it");
		}
		/* AND THE HOSTS OF ITS OTHER MEMBERS, sec 1400: the band's log names
		 * carol, a contact, and since sec 1406 dave, who is none -- both
		 * asked as well as this user's hosts; this user, a member too, not
		 * asked as one. */
		{
			static fzn_group_t band;
			static const uint8_t *me_at;
			const uint8_t *const *saved = s.user;
			uint8_t dave[FZN_PUBKEY_LEN], me[FZN_PUBKEY_LEN];
			char name[] = "band";

			memset(dave, 0xda, sizeof(dave));
			memset(me, 0x3e, sizeof(me));
			me_at = me;
			memset(&band, 0, sizeof(band));
			memset(band.id, 0x9e, sizeof(band.id));
			memcpy(band.members[0], X, FZN_PUBKEY_LEN);
			memcpy(band.members[1], dave, FZN_PUBKEY_LEN);
			memcpy(band.members[2], me, FZN_PUBKEY_LEN);
			band.n_members = 3;
			CHECK(fzn_node_group_rename(&A.store_ops, band.id, name, 4u) == FZN_CONTACT_OK
			              && fzn_group_log_put(&A.store_ops, &band) == FZN_GROUP_LOG_OK,
			      "fixture: a band whose log names carol, dave and this user");
			s.user = &me_at;
			hosts_n_withs = 0;
			CHECK(SEARCH("fetch search with @band carol") && replied("ok 6") && hosts_asked_with(X),
			      "a search with the band did not ask carol's hosts as well as this user's");
			CHECK(hosts_asked_with(dave), "a search with the band did not ask dave, a member who is no contact");
			CHECK(!hosts_asked_with(me) && hosts_n_withs == 2u,
			      "a search with the band asked this user as a member of it");
			s.user = saved;
		}
		CHECK(SEARCH("list search with @crew dinner") && replied("ok 0 0"),
		      "a search with the crew found carol's conversation");
		CHECK(SEARCH("list search with @nobody dinner") && replied("malformed")
		              && SEARCH("list search with @ dinner") && replied("malformed"),
		      "a search with a group that is none searched");
		/* KEYED BY BOTH ENDS, sec 1294: carol's conversation by this user's
		 * root XOR hers, as her hosts key it by hers XOR this user's. */
		{
			static const uint8_t *me;
			static uint8_t mine[FZN_PUBKEY_LEN];
			char want[2u * FZN_PUBKEY_LEN + 8u];
			size_t b;

			memset(mine, 0x0f, sizeof(mine));
			me = mine;
			s.user = &me;
			memcpy(want, "lines,", 6u);
			for (b = 0; b < FZN_PUBKEY_LEN; b++)
				snprintf(want + 6u + 2u * b, 3u, "%02x", (unsigned)(X[b] ^ mine[b]));
			CHECK(SEARCH("list search in lines dinner") && replied("ok 2 0 ") && strstr(reply, want),
			      "a contact's conversation was not keyed by both its ends");
			/* ONE CONVERSATION, sec 2143, named by that key, or a group's by its
			 * id: its lines alone are looked at, not everybody's -- a word in
			 * both found in the one asked for. */
			{
				char line[300], dinner[] = "dinner for the crew";
				uint8_t of_crew[FZN_MESSAGE_ID_LEN], crew[FZN_PUBKEY_LEN];
				size_t all;

				memset(crew, 0x9d, sizeof(crew));
				memset(of_crew, 0x4e, sizeof(of_crew));
				CHECK(fzn_messages_write(&A.nm.m, crew, FZN_MESSAGE_OUT, of_crew, 9000u, dinner, sizeof(dinner) - 1u)
				              == FZN_MESSAGES_OK
				              && SEARCH("list search in lines dinner") && replied("ok 3 0 "),
				      "fixture: a line of the crew's with the word carol's have");
				all = s.lines_looked;
				(void)snprintf(line, sizeof(line), "list search in lines where conversation=%.64s dinner", want + 6);
				CHECK(SEARCH(line) && replied("ok 2 0 ") && !strstr(reply, "crew") && s.lines_looked < all,
				      "one contact's conversation was not searched alone, or everybody's lines were looked at for it");
				CHECK(SEARCH("list search in lines where "
				             "conversation=9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d dinner")
				              && replied("ok 1 0 ") && strstr(reply, "dinner%20for%20the%20crew") && s.lines_looked < all,
				      "a group's conversation was not searched alone, or everybody's lines were looked at for it");
				CHECK(SEARCH("list search in lines where conversation=zz dinner") && replied("ok 0 0") && s.lines_looked == all,
				      "a conversation that is none found a line, or was not looked for");
				/* WHAT THE CREW SENT, sec 2144, by its kind and with no words: each
				 * found by its own kind and by no other. */
				{
#define A_FILE "fzn:file/" FILE_ROOT "/" FILE_KEY "/4096 "
					static const struct {
						const char *text, *kind, *shown;
					} SENT[] = {
						{ A_FILE "beach.jpg", "picture", ",beach.jpg" },
						{ A_FILE "waves.mp4", "video", ",waves.mp4" },
						{ A_FILE "voice-12s.opus", "voice", ",voice-12s.opus" },
						{ A_FILE "voice-notes.opus", "file", ",voice-notes.opus" },
						{ "fzn:reply/" ID3 " " A_FILE "bill.pdf", "file", ",bill.pdf" },
						{ "see HTTP://example.org/a it says", "link", "example.org" },
						{ "https is not http:// at all", NULL, NULL },
					};
					const size_t n_sent = sizeof(SENT) / sizeof(SENT[0]);
					size_t k, right = 0, wrong = 0;

					for (k = 0; k < n_sent; k++) {
						of_crew[0] = (uint8_t)(0xd0u + k);
						CHECK(fzn_messages_write(&A.nm.m, crew, FZN_MESSAGE_OUT, of_crew, 9001u + k, SENT[k].text,
						                         strlen(SENT[k].text)) == FZN_MESSAGES_OK,
						      "fixture: a line of each kind");
					}
					for (k = 0; k < n_sent; k++) {
						size_t j;

						if (!SENT[k].kind)
							continue;
						(void)snprintf(line, sizeof(line), "list search in lines where conversation=%s where holds=%s",
						               "9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d", SENT[k].kind);
						if (!SEARCH(line))
							continue;
						for (j = 0; j < n_sent; j++)
							if (SENT[j].shown && strstr(reply, SENT[j].shown)) {
								if (!strcmp(SENT[j].kind, SENT[k].kind))
									right++;
								else
									wrong++;
							}
					}
					/* TWO FILES, each seen in both of their asks. */
					CHECK(right == 8u && wrong == 0u, "a kind of line was not listed by it alone");
					CHECK(SEARCH("list search in lines where holds=picture|link") && replied("ok 2 0 ")
					              && strstr(reply, "beach") && strstr(reply, "example"),
					      "either of two kinds was not listed");
					CHECK(SEARCH("list search in lines where holds=picture beach") && replied("ok 1 0 ")
					              && SEARCH("list search in lines where holds=link beach") && replied("ok 0 0"),
					      "words within a kind did not narrow it");
					CHECK(SEARCH("list search in lines where genre=jazz") && replied("ok 0 0") && s.lines_looked == 0u,
					      "a listing of nothing a line has read the lines");
#undef A_FILE
				}
			}
			s.user = NULL;
		}
		/* IN BINARY, sec 1293: a LIST of carol's dinner lines as a PAGE and
		 * two HITs and ok; a GET of the search fetched; a with naming no
		 * contact refused. */
		{
			static uint8_t msg[512];
			fzn_search_query_t q;
			size_t ask_len;

			CHECK(fzn_search_query_init(&q, "dinner", 6u, 20u), "fixture: a query");
			ask_len = fzn_search_ask_write("dinner", 6u, &q, msg + 33u, sizeof(msg) - 33u);
			CHECK(ask_len > 2u, "fixture: an ask");
			msg[0] = FZN_CMD_SEARCH;
			msg[1] = 128u; /* list */
			msg[2] = 1u;
			memcpy(msg + 3, X, FZN_PUBKEY_LEN);
			search_said = 0;
			CHECK(fzn_node_search_binary(&s, msg, 33u + ask_len, search_put, NULL) && search_said == 4u
			              && search_msg[0][1] == 131u && search_msg[0][2] == 2u && search_msg[1][1] == 132u
			              && search_msg[2][1] == 132u && search_msg[3][0] == FZN_CMD_STATUS,
			      "a list in binary was not a page, two hits and ok");
			memset(msg + 3, 0x5b, FZN_PUBKEY_LEN);
			search_said = 0;
			CHECK(fzn_node_search_binary(&s, msg, 33u + ask_len, search_put, NULL) && search_said == 1u
			              && search_msg[0][0] == FZN_CMD_STATUS && search_msg[0][1] != 0u,
			      "a search with a key that is no contact was run");
			msg[1] = 130u; /* get */
			memset(msg + 2, 0, 4u); /* the last */
			search_said = 0;
			CHECK(fzn_node_search_binary(&s, msg, 6u, search_put, NULL) && search_said >= 2u && search_msg[0][1] == 131u
			              && search_msg[search_said - 1u][0] == FZN_CMD_STATUS,
			      "the search fetched was not got in binary");
			memset(msg + 2, 0xee, 4u);
			search_said = 0;
			CHECK(fzn_node_search_binary(&s, msg, 6u, search_put, NULL) && search_said == 1u
			              && search_msg[0][0] == FZN_CMD_STATUS && search_msg[0][1] != 0u,
			      "a search nobody asked was got in binary");
		}
		s.ask_hosts = NULL;
	}
#undef SEARCH
}

static int delivery_cut_at(long k, int absorb, int *cut)
{
	static fzn_message_t page[FZN_MESSAGES_PAGE_MAX];
	uint8_t req[FZN_NODE_MESSAGES_DELIVER_MAX], out[64];
	size_t req_len = FZN_NODE_MESSAGES_DELIVER_HEAD_LEN + 11u, count = 0, i, n, found = 0;
	int more = 0, whole = 0;

	setup();
	device_up(&S, 0x66);
	device_up(&C, 0x77);
	host_up(&S, &S);
	host_up(&C, &S);
	req[0] = FZN_CMD_MESSAGES;
	req[1] = FZN_NODE_MESSAGES_DELIVER;
	memset(req + 2, 0x71, FZN_MESSAGE_ID_LEN);
	memset(req + 2 + FZN_MESSAGE_ID_LEN, 0, 8u);
	req[2 + FZN_MESSAGE_ID_LEN + 7] = 7u;
	req[2 + FZN_MESSAGE_ID_LEN + 8] = 0u;
	req[2 + FZN_MESSAGE_ID_LEN + 9] = 11u;
	memcpy(req + FZN_NODE_MESSAGES_DELIVER_HEAD_LEN, "hello there", 11u);
	saves_cut = 0;
	saves_left = k;
	(void)fzn_node_messages_contact(&C.nm, S.pub, 1, req, req_len, out, sizeof(out));
	saves_left = -1;
	*cut = saves_cut != 0u;
	if (!*cut)
		return 1;
	/* STARTED AGAIN: its store and records kept, all else fresh. */
	(void)fzn_node_journal_init_store(&C.journal, &C.own_ops, &C.sign, &HASH);
	(void)fzn_node_messages_init(&C.nm, &C.store_ops, &C.journal, C.pub, &C.sign, &RNG, &AEAD,
	                             &HASH, now_ms);
	(void)fzn_node_messages_devices(&C.nm, (const uint8_t(*)[FZN_PUBKEY_LEN])S.pub, 1u);
	if (absorb && fzn_node_messages_absorb(&C.nm, &t) != FZN_MESSAGES_OK) {
		fprintf(stderr, "    cut at save %ld: the host would not absorb\n", k);
		return 0;
	}
	n = fzn_node_messages_contact(&C.nm, S.pub, 1, req, req_len, out, sizeof(out));
	if (n != FZN_NODE_MESSAGES_DELIVERED_LEN
	    || out[2 + FZN_MESSAGE_ID_LEN] != FZN_NODE_MESSAGES_HELD) {
		fprintf(stderr, "    cut at save %ld: the line offered again was not held\n", k);
		return 0;
	}
	if (fzn_node_messages_absorb(&C.nm, &t) != FZN_MESSAGES_OK
	    || fzn_messages_page(&C.nm.m, S.pub, 0u, page, FZN_MESSAGES_PAGE_MAX, &count, &more)
	               != FZN_MESSAGES_OK)
		return 0;
	for (i = 0; i < count; i++)
		if (page[i].id[0] == 0x71u && page[i].direction == FZN_MESSAGE_IN) {
			found++;
			whole += page[i].readable && page[i].stime == 7u && page[i].text_len == 11u
			         && memcmp(page[i].text, "hello there", 11u) == 0;
		}
	/* FILED ONCE, in the host's own stream: a listing shows an id once
	 * however often it was filed, so the records are counted. */
	for (i = 0, n = 0; i < C.own.n; i++) {
		fzn_record_t rec;

		n += C.own.r[i].stream == FZN_MESSAGE_STREAM
		     && fzn_record_open(C.own.r[i].bytes, C.own.r[i].len, &rec) == FZN_RECORD_OK
		     && fzn_record_kind(rec) == FZN_MESSAGE_LINE_KIND;
	}
	if (found != 1u || whole != 1 || n != 1u) {
		fprintf(stderr, "    cut at save %ld%s: listed %zu times, %d whole, filed %zu times\n",
		        k, absorb ? " absorbed first" : "", found, whole, n);
		return 0;
	}
	return 1;
}

static void test_a_delivery_cut_at_every_save(void)
{
	int cuts[2] = { 0, 0 }, ends[2] = { 0, 0 }, all_ok = 1, cut = 0, absorb;
	long k;

	for (absorb = 0; absorb < 2; absorb++)
		for (k = 0; k < 64; k++) {
			all_ok &= delivery_cut_at(k, absorb, &cut);
			if (!cut) {
				ends[absorb] = 1;
				break;
			}
			cuts[absorb]++;
		}
	CHECK(cuts[0] && cuts[1] && ends[0] && ends[1],
	      "fixture: a delivery's saves were cut, and a budget passed them all");
	CHECK(all_ok, "a delivery cut at a save was not held when offered again, or was filed or "
	              "listed other than once");
}

static void test_a_host_that_keeps_none_refuses(void)
{
	contact_link_t l = { 0, 0, 0 };
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t found = 0, count = 0;
	static fzn_message_t page[FZN_MESSAGES_PAGE_MAX];
	int more = 0;

	setup();
	device_up(&S, 0x66);
	device_up(&C, 0x77);
	host_up(&S, &S);
	host_up(&C, &C);
	memset(id, 0x81, sizeof(id));
	(void)fzn_messages_write(&S.nm.m, C.pub, FZN_MESSAGE_OUT, id, 1u, "one", 3u);
	memset(id, 0x82, sizeof(id));
	(void)fzn_messages_write(&S.nm.m, C.pub, FZN_MESSAGE_OUT, id, 2u, "two", 3u);

	CHECK(deliver(&l) && dv.sent == 1u && dv.refused == 1u && dv.delivered == 0u
	              && l.asked == 1u
	              && state_of_line(&S, C.pub, 0x81, FZN_MESSAGE_OUT, &found) == 0u
	              && state_of_line(&S, C.pub, 0x82, FZN_MESSAGE_OUT, &found) == 0u
	              && fzn_messages_page(&C.nm.m, S.pub, 0u, page, FZN_MESSAGES_PAGE_MAX, &count,
	                                   &more)
	                         == FZN_MESSAGES_OK
	              && count == 0u,
	      "refused: one offer, nothing filed there, both lines still being sent");

	l.keeps = 1;
	l.mode = 1;
	CHECK(deliver(&l) && dv.sent == 1u && dv.unanswered == 1u && l.asked == 2u
	              && state_of_line(&S, C.pub, 0x81, FZN_MESSAGE_OUT, &found) == 0u,
	      "unanswered: one offer, and the lines wait");
	l.mode = 2;
	CHECK(deliver(&l) && dv.unanswered == 1u && dv.delivered == 0u
	              && state_of_line(&S, C.pub, 0x82, FZN_MESSAGE_OUT, &found) == 0u,
	      "an answer naming another line is no answer, and marks nothing");
	l.mode = 3;
	CHECK(deliver(&l) && dv.unanswered == 1u && dv.delivered == 0u,
	      "an answer cut short is no answer");
	l.mode = 4;
	CHECK(deliver(&l) && dv.unanswered == 1u && dv.delivered == 0u,
	      "an answer a byte too long is no answer");
	l.mode = 0;
	CHECK(deliver(&l) && dv.sent == 2u && dv.delivered == 2u
	              && state_of_line(&S, C.pub, 0x81, FZN_MESSAGE_OUT, &found)
	                         == FZN_MESSAGE_DELIVERED
	              && state_of_line(&S, C.pub, 0x82, FZN_MESSAGE_OUT, &found)
	                         == FZN_MESSAGE_DELIVERED,
	      "a host that keeps them takes both");
}

static void test_another_devices_line_is_its_own_to_send(void)
{
	contact_link_t l = { 1, 0, 0 };
	uint8_t id[FZN_MESSAGE_ID_LEN];
	fzn_node_messages_tally_t absorbed;
	fzn_node_messages_delivery_t d;

	setup();
	device_up(&C, 0x77);
	host_up(&C, &C);
	memset(id, 0x91, sizeof(id));
	CHECK(fzn_messages_write(&A.nm.m, C.pub, FZN_MESSAGE_OUT, id, 1u, "from A", 6u)
	                      == FZN_MESSAGES_OK
	              && (synced(&B), fzn_node_messages_absorb(&B.nm, &absorbed)) == FZN_MESSAGES_OK
	              && round_with(&B, &A) && readable_on(&B) == 1,
	      "fixture: A writes a line, and B holds it and can read it");
	memcpy(S.pub, A.pub, FZN_PUBKEY_LEN); /* to_contact files under S's key */
	CHECK(fzn_node_messages_deliver(&B.nm, C.pub, 0, to_contact, &l, &d) == FZN_MESSAGES_OK
	              && d.sent == 0u && l.asked == 0u,
	      "B does not offer A's line");
	CHECK(fzn_node_messages_deliver(&A.nm, C.pub, 0, to_contact, &l, &d) == FZN_MESSAGES_OK
	              && d.sent == 1u && d.delivered == 1u,
	      "A does");
}

/* ---- settlement, sec 615 ----------------------------------------------------- */

/* THE RECIPIENT'S HOST IS A, B ANOTHER OF ITS USER'S DEVICES: a line S
 * delivers is filed at A, and A asks B whether it holds it. */
static int to_a(void *ctx, const uint8_t *request, size_t request_len, uint8_t *out,
                size_t out_cap, size_t *out_len)
{
	size_t n;

	(void)ctx;
	n = fzn_node_messages_contact(&A.nm, S.pub, 1, request, request_len, out, out_cap);
	if (!n)
		return 0;
	*out_len = n;
	return 1;
}

/* AND THE LINE MARKED SETTLED AT S WHILE THE OFFER IS OUT, as a person's `set message ...
 * settled` can be while a round offers it (fuzzypickles, 2026-12-24): `settled_meanwhile` is
 * the line's id. */
static uint8_t settled_meanwhile[16];

static int to_a_settled_meanwhile(void *ctx, const uint8_t *request, size_t request_len, uint8_t *out,
                                  size_t out_cap, size_t *out_len)
{
	(void)fzn_messages_mark(&S.nm.m, A.pub, FZN_MESSAGE_OUT, settled_meanwhile, FZN_MESSAGE_SETTLED);
	return to_a(ctx, request, request_len, out, out_cap, out_len);
}

static int b_keeps;

static int b_keeps_none(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN])
{
	(void)ctx;
	(void)contact;
	return b_keeps;
}

static fzn_node_messages_settlement_t st;

static int settle_a(link_t *to_b)
{
	fzn_node_messages_member_t member = { B.pub, to_b ? over : NULL, to_b };

	return fzn_node_messages_settle(&A.nm, &member, 1u, 16u, &st) == FZN_MESSAGES_OK;
}

static void test_a_line_settles_once_every_keeping_device_holds_it(void)
{
	link_t a_to_b = { &B, &A, 0 };
	fzn_node_messages_tally_t absorbed;
	fzn_node_messages_delivery_t d;
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t found = 0;

	setup();
	device_up(&S, 0x66);
	host_up(&S, &S);
	b_keeps = 1;
	B.nm.keeps = b_keeps_none;
	memset(id, 0xa1, sizeof(id));
	CHECK(fzn_messages_write(&S.nm.m, A.pub, FZN_MESSAGE_OUT, id, 1u, "settle me", 9u)
	                      == FZN_MESSAGES_OK
	              && fzn_node_messages_deliver(&S.nm, A.pub, 0, to_a, NULL, &d) == FZN_MESSAGES_OK
	              && d.delivered == 1u
	              && state_of_line(&S, A.pub, 0xa1, FZN_MESSAGE_OUT, &found)
	                         == FZN_MESSAGE_DELIVERED,
	      "fixture: S's line delivered to A");
	CHECK(settle_a(NULL) && st.weighed == 1u && st.settled == 0u && st.waiting == 1u,
	      "a member that cannot be reached leaves the line unsettled");
	CHECK(settle_a(&a_to_b) && st.settled == 0u && st.waiting == 1u,
	      "a member keeping messages and lacking the line leaves it unsettled");
	CHECK(fzn_node_messages_deliver(&S.nm, A.pub, 1, to_a, NULL, &d) == FZN_MESSAGES_OK
	              && d.sent == 1u && d.settled == 0u && d.delivered == 0u
	              && state_of_line(&S, A.pub, 0xa1, FZN_MESSAGE_OUT, &found)
	                         == FZN_MESSAGE_DELIVERED,
	      "re-offered before it settles, it stays delivered");
	synced(&B);
	CHECK(fzn_node_messages_absorb(&B.nm, &absorbed) == FZN_MESSAGES_OK && settle_a(&a_to_b)
	              && st.settled == 1u
	              && state_of_line(&A, S.pub, 0xa1, FZN_MESSAGE_IN, &found)
	                         == FZN_MESSAGE_SETTLED,
	      "once B holds it, A marks it settled");
	CHECK(settle_a(&a_to_b) && st.weighed == 0u, "a settled line is weighed no more");
	CHECK(fzn_node_messages_deliver(&S.nm, A.pub, 0, to_a, NULL, &d) == FZN_MESSAGES_OK
	              && d.sent == 0u,
	      "a delivered line is not offered when settlement is not due");
	CHECK(fzn_node_messages_deliver(&S.nm, A.pub, 1, to_a, NULL, &d) == FZN_MESSAGES_OK
	              && d.sent == 1u && d.settled == 1u
	              && state_of_line(&S, A.pub, 0xa1, FZN_MESSAGE_OUT, &found)
	                         == FZN_MESSAGE_SETTLED,
	      "re-offered when due, it is answered settled and marked so");
	CHECK(fzn_node_messages_deliver(&S.nm, A.pub, 1, to_a, NULL, &d) == FZN_MESSAGES_OK
	              && d.sent == 0u,
	      "a settled line is offered no more");

	/* B DECLINES: it keeps none of S's lines, so A settles without it. */
	memset(id, 0xa2, sizeof(id));
	b_keeps = 0;
	CHECK(fzn_messages_write(&S.nm.m, A.pub, FZN_MESSAGE_OUT, id, 2u, "again", 5u)
	                      == FZN_MESSAGES_OK
	              && fzn_node_messages_deliver(&S.nm, A.pub, 0, to_a, NULL, &d) == FZN_MESSAGES_OK
	              && d.delivered == 1u && settle_a(&a_to_b) && st.settled == 1u,
	      "a member keeping none of the conversation does not hold settlement up");
	b_keeps = 1;
	B.nm.keeps = NULL;

	/* NO OTHER DEVICE: settled at once. */
	memset(id, 0xa3, sizeof(id));
	CHECK(fzn_messages_write(&S.nm.m, A.pub, FZN_MESSAGE_OUT, id, 3u, "alone", 5u)
	                      == FZN_MESSAGES_OK
	              && fzn_node_messages_deliver(&S.nm, A.pub, 0, to_a, NULL, &d) == FZN_MESSAGES_OK
	              && fzn_node_messages_settle(&A.nm, NULL, 0u, 16u, &st) == FZN_MESSAGES_OK
	              && st.settled == 1u,
	      "a recipient with no other device settles a line at once");
	CHECK(fzn_node_messages_settle(&B.nm, NULL, 0u, 16u, &st) == FZN_MESSAGES_OK
	              && st.weighed == 0u,
	      "a device that filed none of them weighs none");

	/* SETTLED WHILE THE ROUND OFFERED IT: the round's `delivered` does not go over it. */
	memset(settled_meanwhile, 0xa4, sizeof(settled_meanwhile));
	CHECK(fzn_messages_write(&S.nm.m, A.pub, FZN_MESSAGE_OUT, settled_meanwhile, 3u, "meanwhile", 9u)
	                      == FZN_MESSAGES_OK
	              && fzn_node_messages_deliver(&S.nm, A.pub, 0, to_a_settled_meanwhile, NULL, &d) == FZN_MESSAGES_OK
	              && state_of_line(&S, A.pub, 0xa4, FZN_MESSAGE_OUT, &found) == FZN_MESSAGE_SETTLED,
	      "a line marked settled while a round offered it went back to delivered");

}

/* A CLIENT ANSWERED WHILE A MEMBER IS ASKED, sec 2193: it writes in a conversation listed
 * before the others, reads the list, and lets the line asked about go: it settles all the same, as its
 * writer is to offer it no more. */
static unsigned asked_of_b;

static int a_clients_meanwhile(void *ctx, const uint8_t *request, size_t request_len, uint8_t *answer,
                               size_t answer_cap, size_t *answer_len)
{
	uint8_t first[FZN_PUBKEY_LEN], id[FZN_MESSAGE_ID_LEN];
	char line[160], from[2u * FZN_PUBKEY_LEN + 1u];
	size_t i;

	if (!asked_of_b++) {
		for (i = 0; i < 40u; i++) {
			memset(first, 0x00, sizeof(first));
			first[31] = (uint8_t)(i + 1u);
			memset(id, 0x40 + (int)i, sizeof(id));
			(void)fzn_messages_write(&A.nm.m, first, FZN_MESSAGE_OUT, id, 5000u + i, "first", 5u);
		}
		(void)verb(&A, FZN_ORIGIN_SAME_USER, "list message newest");
		CHECK(replied("ok"), "fixture: the client reads its list");
		for (i = 0; i < FZN_PUBKEY_LEN; i++)
			(void)snprintf(from + 2u * i, 3u, "%02x", X[i]);
		(void)snprintf(line, sizeof(line), "remove message %s here in b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1", from);
		(void)verb(&A, FZN_ORIGIN_SAME_USER, line);
		CHECK(replied("ok"), "fixture: the client lets the line go");
	}
	return over(ctx, request, request_len, answer, answer_cap, answer_len);
}

static void test_settling_while_a_client_is_answered(void)
{
	link_t a_to_b = { &B, &A, 0 };
	fzn_node_messages_member_t member = { B.pub, a_clients_meanwhile, &a_to_b };
	uint8_t id[FZN_MESSAGE_ID_LEN], last[FZN_PUBKEY_LEN];
	size_t found = 0;

	setup();
	b_keeps = 0;
	B.nm.keeps = b_keeps_none;
	asked_of_b = 0;
	memset(last, 0xfe, sizeof(last));
	memset(id, 0xb1, sizeof(id));
	CHECK(memcmp(X, last, sizeof(last)) < 0 && fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_IN, id, 1u, "one", 3u) == FZN_MESSAGES_OK,
	      "fixture: a line from a contact");
	memset(id, 0xb2, sizeof(id));
	CHECK(fzn_messages_write(&A.nm.m, last, FZN_MESSAGE_IN, id, 2u, "two", 3u) == FZN_MESSAGES_OK,
	      "fixture: one from another, listed after");
	CHECK(fzn_node_messages_settle(&A.nm, &member, 1u, 16u, &st) == FZN_MESSAGES_OK && st.weighed == 2u,
	      "a conversation was passed over as a client had the list read again meanwhile");
	CHECK(st.settled == 2u && state_of_line(&A, last, 0xb2, FZN_MESSAGE_IN, &found) == FZN_MESSAGE_SETTLED,
	      "each is settled, the one let go while it was asked about too");
	b_keeps = 1;
	B.nm.keeps = NULL;
}

static void test_a_holds_question_is_exact(void)
{
	uint8_t req[FZN_NODE_MESSAGES_HOLDS_LEN + 1u], out[64];

	setup();
	memset(req, 0, sizeof(req));
	req[0] = FZN_CMD_MESSAGES;
	req[1] = FZN_NODE_MESSAGES_HOLDS;
	CHECK(fzn_node_messages_remote(&A.nm, B.pub, req, FZN_NODE_MESSAGES_HOLDS_LEN, out,
	                               sizeof(out))
	                      == FZN_NODE_MESSAGES_HOLDING_LEN
	              && out[2 + FZN_BUCKETS_ID_LEN] == FZN_NODE_MESSAGES_LACKS,
	      "an item not held is answered lacking");
	CHECK(fzn_node_messages_remote(&A.nm, B.pub, req, FZN_NODE_MESSAGES_HOLDS_LEN + 1u, out,
	                               sizeof(out))
	                      == 0u
	              && fzn_node_messages_remote(&A.nm, B.pub, req, FZN_NODE_MESSAGES_HOLDS_LEN - 1u,
	                                          out, sizeof(out))
	                         == 0u,
	      "a question a byte long or short was answered");
}

/* A WRITER GONE, sec 616: the device the caller says takes over sends it. */
static int takes;

static int b_takes_over(void *ctx, const uint8_t writer[FZN_PUBKEY_LEN],
                        const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	(void)ctx;
	(void)id;
	return takes && memcmp(writer, A.pub, FZN_PUBKEY_LEN) == 0;
}

static void test_a_line_is_taken_over_from_a_writer_gone(void)
{
	contact_link_t l = { 1, 0, 0 };
	uint8_t id[FZN_MESSAGE_ID_LEN];
	fzn_node_messages_tally_t absorbed;
	fzn_node_messages_delivery_t d;
	size_t found = 0;

	setup();
	device_up(&C, 0x77);
	host_up(&C, &C);
	memcpy(S.pub, A.pub, FZN_PUBKEY_LEN); /* to_contact files under S's key */
	memset(id, 0x92, sizeof(id));
	CHECK(fzn_messages_write(&A.nm.m, C.pub, FZN_MESSAGE_OUT, id, 1u, "orphan", 6u)
	                      == FZN_MESSAGES_OK
	              && (synced(&B), fzn_node_messages_absorb(&B.nm, &absorbed)) == FZN_MESSAGES_OK
	              && round_with(&B, &A) && readable_on(&B) == 1,
	      "fixture: A writes a line, and B holds it and can read it");
	B.nm.takes_over = b_takes_over;
	takes = 0;
	CHECK(fzn_node_messages_deliver(&B.nm, C.pub, 0, to_contact, &l, &d) == FZN_MESSAGES_OK
	              && d.sent == 0u,
	      "B sent A's line while A is not gone");
	takes = 1;
	CHECK(fzn_node_messages_deliver(&B.nm, C.pub, 0, to_contact, &l, &d) == FZN_MESSAGES_OK
	              && d.sent == 1u && d.delivered == 1u
	              && state_of_line(&B, C.pub, 0x92, FZN_MESSAGE_OUT, &found)
	                         == FZN_MESSAGE_DELIVERED,
	      "B, taking A's line over, delivered it and marked it");
	B.nm.takes_over = NULL;
}

static void test_which_hosts_keep_messages(void)
{
	fzn_retain_rule_t r[2];
	uint8_t other[FZN_PUBKEY_LEN];

	memset(r, 0, sizeof(r));
	memset(other, 0x4f, sizeof(other));
	CHECK(fzn_messages_keeps(NULL, 0u, X), "no rule keeps");
	r[0].kind = FZN_RETAIN_POLICY;
	r[0].data = FZN_RETAIN_MESSAGES;
	r[0].drop = 1;
	CHECK(!fzn_messages_keeps(r, 1u, X), "a drop policy keeps none");
	r[0].data = FZN_RETAIN_LOG;
	CHECK(fzn_messages_keeps(r, 1u, X), "a log policy says nothing of messages");
	r[0].data = FZN_RETAIN_MESSAGES;
	r[1].kind = FZN_RETAIN_KEEP;
	r[1].data = FZN_RETAIN_MESSAGES;
	r[1].has_contact = 1;
	memcpy(r[1].contact, other, FZN_PUBKEY_LEN);
	CHECK(!fzn_messages_keeps(r, 2u, X) && fzn_messages_keeps(r, 2u, other),
	      "under drop, a keep rule keeps its own conversation only");
	r[1].has_contact = 0;
	CHECK(fzn_messages_keeps(r, 2u, X), "and one naming none keeps every one");
	r[1].kind = FZN_RETAIN_PRUNE;
	CHECK(!fzn_messages_keeps(r, 2u, X), "a prune rule keeps nothing");
}

/* sec 796: every conversation's lines told again, in steps. */
static size_t retold[3];

static void retold_one(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                       const uint8_t id[FZN_MESSAGE_ID_LEN], uint32_t epoch, const uint8_t *text,
                       size_t len)
{
	(void)ctx;
	(void)contact;
	(void)direction;
	(void)epoch;
	(void)text;
	(void)len;
	if (id[0] >= 1u && id[0] <= 3u)
		retold[id[0] - 1u]++;
}

static void test_every_conversation_told_again(void)
{
	fzn_node_messages_retelling_t r;
	uint8_t id[FZN_MESSAGE_ID_LEN], Z[FZN_PUBKEY_LEN];
	size_t steps = 0;
	int done = 0, ok = 1;

	setup();
	memset(Y, 0x77, sizeof(Y));
	memset(Z, 0x5a, sizeof(Z));
	memset(retold, 0, sizeof(retold));
	memset(&r, 0, sizeof(r));
	memset(id, 1, sizeof(id));
	ok = fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, id, 5u, "x one", 5u) == FZN_MESSAGES_OK
	     && fzn_messages_write(&A.nm.m, Y, FZN_MESSAGE_IN, id, 6u, "y one", 5u) == FZN_MESSAGES_OK;
	memset(id, 2, sizeof(id));
	ok = ok && fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_IN, id, 7u, "x two", 5u) == FZN_MESSAGES_OK
	     && fzn_messages_write(&A.nm.m, Z, FZN_MESSAGE_OUT, id, 8u, "z two", 5u) == FZN_MESSAGES_OK;
	memset(id, 3, sizeof(id));
	ok = ok && fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, id, 9u, "x three", 7u)
	                   == FZN_MESSAGES_OK;
	CHECK(ok, "fixture: three lines with X, one with Y, one with Z, not written");
	while (!done && steps < 20u
	       && fzn_node_messages_retell(&A.nm, &r, 1u, retold_one, NULL, &done) == FZN_MESSAGES_OK)
		steps++;
	CHECK(done && steps > 3u && retold[0] == 2u && retold[1] == 2u && retold[2] == 1u,
	      "not every line of every conversation told once, in steps of one");
	CHECK(fzn_node_messages_retell(&A.nm, &r, 1u, retold_one, NULL, &done) == FZN_MESSAGES_OK
	              && done && retold[0] == 2u,
	      "a walk ended told something again");
	CHECK(fzn_node_messages_retell(&A.nm, &r, 0u, retold_one, NULL, &done)
	              == FZN_MESSAGES_ERR_MALFORMED,
	      "a step of nothing was taken");
}

static void test_the_suite_can_tell_pass_from_fail(void)
{
	int before = failures;

	check_at(0, __LINE__, "deliberate");
	CHECK(failures == before + 1, "a failure counts");
	failures = before;
	checks -= 1;
}

/* SEVENTY DEVICES, sec 704: listed into the struct's own 32 the rest are
 * wanted, and given room all 71 list; their 70 month keys overrun the own
 * 64 lacked, and given room the next absorb notes all 70 again -- where the
 * dropped were learned only at the next start. */
/* WANTS PAST 256, sec 704: R writes one line in each of 260 months, M
 * files them all without R's keys, and after a restart lacks all 260 --
 * where the wants were one row of 256, and the rest never kept. */
static void test_wants_past_one_row(void)
{
	static fzn_node_message_key_t lacks[512], gives[512];
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t filed = 0, waiting = 0, i;
	int wrote = 1;

	setup();
	device_up(&M, 0x46);
	device_up(&R, 0x57);
	host_up(&M, &R);
	host_up(&R, &M);
	for (i = 0; i < 260u && wrote; i++) {
		memset(id, 0x30, sizeof(id));
		id[0] = (uint8_t)(i >> 8);
		id[1] = (uint8_t)i;
		/* A MONTH APART, on the clock the device writes by. */
		clock_ms += 2678400000u;
		wrote = fzn_messages_write(&R.nm.m, X, FZN_MESSAGE_OUT, id, clock_ms, "w", 1u)
		        == FZN_MESSAGES_OK;
	}
	CHECK(wrote, "fixture: R writes a line in each of 260 months");
	CHECK(file_all(&R, &M, &filed, &waiting) && filed == 260u && waiting == 260u,
	      "M did not file 260 lines, each waiting for its month's key");
	(void)fzn_node_messages_init(&M.nm, &M.store_ops, &M.journal, M.pub, &M.sign, &RNG, &AEAD,
	                             &HASH, now_ms);
	(void)fzn_node_messages_use_keys(&M.nm, lacks, gives, 512u);
	(void)fzn_node_messages_devices(&M.nm, (const uint8_t(*)[FZN_PUBKEY_LEN])R.pub, 1u);
	CHECK(fzn_node_messages_absorb(&M.nm, &t) == FZN_MESSAGES_OK && t.lacking == 260u,
	      "after a restart M did not lack all 260 keys its filed lines wait for");
}

static void test_seventy_devices(void)
{
	static device_t W;
	static uint8_t keys[70][FZN_PUBKEY_LEN];
	static uint8_t room_devices[128][FZN_PUBKEY_LEN];
	static fzn_node_message_cursor_t room_cursors[128];
	static uint64_t room_at[128];
	static fzn_messages_work_t room_work[128];
	static fzn_node_message_key_t room_lacks[128], room_gives[128];
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t i, held;
	int wrote = 1;

	setup();
	for (i = 0; i < 70u && wrote; i++) {
		device_up(&W, (uint8_t)(0x80u + i));
		memcpy(keys[i], W.pub, FZN_PUBKEY_LEN);
		memset(id, (int)(0x40u + i), sizeof(id));
		wrote = fzn_messages_write(&W.nm.m, X, FZN_MESSAGE_IN, id, 10u + i, "w", 1u)
		        == FZN_MESSAGES_OK;
	}
	CHECK(wrote, "fixture: seventy devices' lines");
	(void)fzn_node_journal_init_store(&A.journal, &rops, &A.sign, &HASH);
	CHECK(fzn_node_messages_devices(&A.nm, (const uint8_t(*)[FZN_PUBKEY_LEN])keys, 70u) == 32u
	              && A.nm.devices_wanted == 71u,
	      "the control: the own 32 listed more, or did not say how many were wanted");
	CHECK(fzn_node_messages_use_devices(&A.nm, room_devices, room_cursors, room_at, room_work,
	                                    128u)
	              && fzn_node_messages_devices(&A.nm, (const uint8_t(*)[FZN_PUBKEY_LEN])keys,
	                                           70u)
	                         == 71u
	              && A.nm.devices_wanted == 0u,
	      "given room, the 71 devices did not all list");
	CHECK(fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK && t.lacking == 64u
	              && A.nm.keys_wanted == 65u && A.nm.dropped == 6u,
	      "the 70 keys did not overrun the own 64, saying so");
	CHECK(fzn_node_messages_use_keys(&A.nm, room_lacks, room_gives, 128u)
	              && fzn_node_messages_absorb(&A.nm, &t) == FZN_MESSAGES_OK && t.lacking == 70u,
	      "given room, the next absorb did not note the six dropped keys again");
	/* HOW FAR EACH IS TAKEN IN IS HELD BY ITS PLACE, sec 2278: once one has gone the others stand
	 * elsewhere, and what was held at a place would say of one come back what was so before. */
	for (i = held = 0; i < 71u; i++)
		held += (size_t)(room_work[i].known != 0);
	CHECK(held == 71u, "the control: what was taken in is not held");
	(void)fzn_node_messages_devices(&A.nm, (const uint8_t(*)[FZN_PUBKEY_LEN])keys, 70u);
	for (i = held = 0; i < 71u; i++)
		held += (size_t)(room_work[i].known != 0);
	CHECK(held == 71u, "the same devices told again let go of it");
	(void)fzn_node_messages_devices(&A.nm, (const uint8_t(*)[FZN_PUBKEY_LEN])(keys + 1), 69u);
	for (i = held = 0; i < 71u; i++)
		held += (size_t)(room_work[i].known != 0);
	CHECK(held == 0u, "a device gone, how far the others were taken in is held where they were");
}

/* A LINE SENT AT ITS TIME, sec 2186: by the verbs and in binary; by the device it was
 * written on, another a while after; once in each one's conversation however many sent it;
 * not where it cannot go, saying so; not by a clock just moved. */
static int later_refused, later_out;

static const char *later_refuses(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN])
{
	(void)ctx;
	return later_refused && !memcmp(contact, Y, FZN_PUBKEY_LEN) ? "you were taken out of this group" : NULL;
}

/* THE TIME AS IT IS: the other counts a second with each look. */
static uint64_t later_now(void)
{
	return clock_ms;
}

static int later_taken_out(void *ctx, const uint8_t device[FZN_PUBKEY_LEN])
{
	(void)ctx;
	return later_out && !memcmp(device, A.pub, FZN_PUBKEY_LEN);
}

/* One turn of `d`'s: what it did, "sent already gone barred out unsure". */
static const char *later_turn(device_t *d, uint64_t grace_ms, uint64_t ahead_ms, fzn_node_later_tally_t *tally)
{
	static char did[64];
	const fzn_node_later_turn_t turn = { grace_ms, ahead_ms, later_taken_out, NULL };

	(void)fzn_node_messages_later_step(&d->nm, &turn, tally);
	(void)snprintf(did, sizeof(did), "%zu %zu %zu %zu %zu %zu", tally->sent, tally->already, tally->gone, tally->barred,
	               tally->out, tally->unsure);
	return did;
}

/* A's and B's streams each other's, with their keys. */
static void later_both(void)
{
	fzn_node_messages_tally_t took;

	synced(&A);
	synced(&B);
	(void)fzn_node_messages_absorb(&A.nm, &took);
	(void)fzn_node_messages_absorb(&B.nm, &took);
	(void)round_driven(&B, &A);
	(void)round_driven(&A, &B);
}

/* How many lines of `key`'s `d` holds that say `text`. */
static size_t later_lines(device_t *d, const uint8_t key[FZN_PUBKEY_LEN], const char *text, uint64_t *stime)
{
	static fzn_message_t page[FZN_MESSAGES_PAGE_MAX];
	size_t n = 0, i, said = 0;
	int more = 0;

	(void)fzn_messages_page(&d->nm.m, key, 0u, page, FZN_MESSAGES_PAGE_MAX, &n, &more);
	for (i = 0; i < n; i++)
		if (page[i].direction == FZN_MESSAGE_OUT && page[i].text_len == strlen(text) && !memcmp(page[i].text, text, page[i].text_len)) {
			said++;
			if (stime)
				*stime = page[i].stime;
		}
	return said;
}

#define LATER(d, line) verb((d), FZN_ORIGIN_SAME_USER, (line))
static void test_a_line_sent_at_its_time(void)
{
	fzn_node_later_tally_t did;
	uint8_t crew[FZN_PUBKEY_LEN], req[256];
	const uint64_t DUE = clock_ms + 3600000u;
	char line[300], due[24];
	uint64_t stime = 0;
	size_t i;

	setup();
	memset(Y, 0x9e, sizeof(Y));
	memcpy(crew, Y, sizeof(crew));
	A.nm.m.now = B.nm.m.now = later_now;
	A.nm.refuses = B.nm.refuses = later_refuses;
	A.nm.file_of = file_of_test;
	later_refused = later_out = 0;
	(void)snprintf(due, sizeof(due), "%llu", (unsigned long long)DUE);
	for (i = 0; i < 2u; i++) {
		device_t *d = i ? &B : &A;

		CHECK(fzn_contact_add(&d->store_ops, X, "carol", 5u, 1u) == FZN_CONTACT_OK
		              && fzn_node_group_rename(&d->store_ops, crew, "crew", 4u) == FZN_CONTACT_OK,
		      "fixture: a contact and a group");
	}
	CHECK(LATER(&A, "list message later") && !strncmp(reply, "ok 0 0", 6u), "nothing waiting did not list as none");
	(void)snprintf(line, sizeof(line), "add message carol out " ID1 " later %s good%%20morning", due);
	CHECK(LATER(&A, line) && replied("ok") && LATER(&A, line) && replied("ok") && LATER(&A, "list message later") && replied("ok 1 0 5858")
	              && strstr(reply, ",carol," ID1 ",") && strstr(reply, due) && strstr(reply, ",waiting,0,1,good%20morning")
	              && !later_lines(&A, X, "good morning", NULL),
	      "a line for later is not listed as waiting, once, or is in its conversation");
	(void)snprintf(line, sizeof(line), "add message @crew out " ID2 " later %llu attach " FILE_ROOT " a.txt", (unsigned long long)DUE + 5000u);
	CHECK(LATER(&A, line) && replied("ok") && LATER(&A, "list message later in @crew") && replied("ok 1 0 9e9e") && strstr(reply, ",@crew,")
	              && strstr(reply, "a.txt") && !strstr(reply, "morning"),
	      "a file for later, or one conversation's alone, is not listed");
	{
		static const char *const BAD[] = { "in " ID3 " later 9999999999999 x", "out " ID3 " later x y", "out " ID3 " later 9999999999999", "out " ID3 " at 9999999999999",
			                           "out " ID3 " later 9999999999999 a b" };

		for (i = 0; i < sizeof(BAD) / sizeof(BAD[0]); i++) {
			(void)snprintf(line, sizeof(line), "add message carol %s", BAD[i]);
			CHECK(LATER(&A, line) && replied("malformed "), "what is no line for later was taken");
		}
		CHECK(LATER(&A, "add message carol out " ID3 " later 5000 x") && replied("error that time is past")
		              && LATER(&A, "add message " ID3 ID3 " out " ID3 " later 9999999999999 x") && replied("error "),
		      "a time past, or nobody of this user's, was taken");
	}
	/* WHAT IS OF ANOTHER LINE is for now. */
	{
		uint8_t of[FZN_MESSAGE_ID_LEN], mine[FZN_MESSAGE_ID_LEN];
		char edit[FZN_MESSAGE_TEXT_MAX + 1u];
		const char *why = NULL;
		size_t n;

		memset(of, 0x31, sizeof(of));
		memset(mine, 0x32, sizeof(mine));
		n = fzn_message_edit_write(of, "other words", 11u, edit, sizeof(edit));
		CHECK(n && fzn_node_messages_later(&A.nm, X, mine, DUE, 0, NULL, edit, n, &why) == -1 && why, "a change to a line waits for a time");
	}

	/* ITS WORDS' KEY NOT COME, sec 2259: it waits, and that is said. */
	{
		fzn_node_messages_tally_t took;
		const uint64_t then = clock_ms;

		synced(&B);
		(void)fzn_node_messages_absorb(&B.nm, &took);
		clock_ms = DUE + 40000u;
		CHECK(!strcmp(later_turn(&B, 30000u, 0u, &did), "0 0 0 0 0 0") && did.closed == 2u && !did.failed,
		      "lines whose words this device cannot open are passed over with nothing said");
		clock_ms = then;
	}
	/* ON THE OTHER DEVICE, and changed from it: other words, another time. */
	later_both();
	CHECK(LATER(&B, "list message later") && replied("ok 2 0 5858") && strstr(reply, "good%20morning") && strstr(reply, "a.txt"),
	      "this user's other device does not say what waits");
	clock_ms++;
	(void)snprintf(line, sizeof(line), "add message carol out " ID1 " later %llu good%%20evening", (unsigned long long)DUE + 60000u);
	CHECK(LATER(&B, line) && replied("ok"), "fixture: its words changed at B");
	clock_ms++;
	(void)snprintf(line, sizeof(line), "set message carol later " ID1 " %s", due);
	CHECK(LATER(&B, line) && replied("ok") && LATER(&B, "list message later") && strstr(reply, due) && strstr(reply, "good%20evening"),
	      "a line's time is not what it was moved to, its words as they were");
	later_both();
	CHECK(LATER(&A, "list message later") && replied("ok 2 0 ") && strstr(reply, "evening") && !strstr(reply, "morning"),
	      "what the other device changed is not so here");

	/* A CLEAR IS OF WHAT WAS SAID: what waits is not among it, nor counted as kept. */
	CHECK(LATER(&A, "remove message carol here all") && replied("ok") && !strstr(reply, "kept") && LATER(&A, "list message later")
	              && replied("ok 2 0 "),
	      "a chat cleared took what waits in it, or counted it as kept");
	/* NOT BEFORE, and by the other only a while after. B's word is the last: it is B's to send. */
	CHECK(!strcmp(later_turn(&B, 30000u, 0u, &did), "0 0 0 0 0 0") && did.next_ms == DUE, "a line was sent before its time");
	clock_ms = DUE + 500u;
	CHECK(!strcmp(later_turn(&A, 30000u, 0u, &did), "0 0 0 0 0 0") && did.next_ms == DUE + 5000u,
	      "a device sent at its time what another is to, or does not say when it is its own turn");
	CHECK(!strcmp(later_turn(&B, 30000u, UINT64_MAX, &did), "0 0 0 0 0 1") && LATER(&B, "list message later") && strstr(reply, ",clock,0,1,good%20evening"),
	      "a line went by a clock just moved, or is not said to wait for it");
	CHECK(!strcmp(later_turn(&B, 30000u, 86400000u, &did), "0 0 0 0 0 1") && did.next_ms == DUE + 86400000u, "a line went by a clock a day ahead of another's");
	CHECK(!strcmp(later_turn(&B, 30000u, 0u, &did), "1 0 0 0 0 0") && !did.late && later_lines(&B, X, "good evening", &stime) == 1u
	              && stime == clock_ms && LATER(&B, "list message later in carol") && replied("ok 0 0"),
	      "a line whose time has come was not sent, stamped with when it went");
	CHECK(!strcmp(later_turn(&B, 30000u, 0u, &did), "0 0 0 0 0 0"), "a line that went was sent again");

	/* A, APART FROM B, sends it after its while: its reader takes one of the two (sec 2027), and
	 * so do both of these. */
	clock_ms = DUE + 30000u;
	CHECK(!strcmp(later_turn(&A, 30000u, 0u, &did), "2 0 0 0 0 0") && later_lines(&A, X, "good evening", NULL) == 1u,
	      "a device that heard nothing of the other's sending did not send");
	later_both();
	CHECK(later_lines(&A, X, "good evening", &stime) == 1u && stime && later_lines(&B, X, "good evening", NULL) == 1u,
	      "a line two devices sent is there twice");
	CHECK(LATER(&A, "set message carol later " ID1 " now") && replied("error ") && LATER(&A, "remove message carol later " ID1) && replied("error "),
	      "a line that went could be sent or withdrawn still");

	/* WRITTEN BY THE OTHER, its word that it went not here: the line is, and is not sent again. */
	clock_ms += 1000u;
	(void)snprintf(line, sizeof(line), "add message carol out " ID3 " later %llu once", (unsigned long long)clock_ms + 1000u);
	CHECK(LATER(&A, line) && replied("ok"), "fixture: one more");
	clock_ms += 2000u;
	CHECK(LATER(&A, "add message carol out " ID3 " once") && replied("ok") && !strcmp(later_turn(&A, 0u, 0u, &did), "0 1 0 0 0 0")
	              && later_lines(&A, X, "once", NULL) == 1u,
	      "a line that is there already was sent again");

	/* LATE, and said so of that conversation: what is said of it is when it was to go, and went. */
	(void)snprintf(line, sizeof(line), "add message carol out " ID4 " later %llu overdue", (unsigned long long)clock_ms + 1000u);
	CHECK(LATER(&A, line) && replied("ok"), "fixture: one to be late");
	stime = clock_ms + 1000u;
	clock_ms += 7200000u;
	CHECK(!strcmp(later_turn(&A, 0u, 0u, &did), "1 0 0 0 0 0") && did.late == 1u && did.latest_ms == 7199000u, "a line two hours late is not said to be");
	(void)snprintf(line, sizeof(line), "," ID4 ",%llu,late,%llu,1,", (unsigned long long)stime, (unsigned long long)clock_ms);
	CHECK(LATER(&A, "list message later in carol") && replied("ok 1 0 ") && strstr(reply, line) && LATER(&A, "list message later")
	              && replied("ok 0 0") && later_lines(&A, X, "overdue", &stime) == 1u && stime == clock_ms,
	      "a conversation does not say which of its lines went late, and when it was to go");

	/* NOT SENT: no longer let to write there; nobody by that key; its device taken out. */
	clock_ms += 1000u;
	(void)snprintf(line, sizeof(line), "add message @crew out " ID5 " later %llu to%%20the%%20crew", (unsigned long long)clock_ms + 1000u);
	CHECK(LATER(&A, line) && replied("ok"), "fixture: one to a group");
	later_both();
	later_refused = 1;
	clock_ms += 2000u;
	CHECK(!strcmp(later_turn(&A, 0u, 0u, &did), "0 0 0 1 0 0") && !later_lines(&A, crew, "to the crew", NULL)
	              && LATER(&A, "list message later") && replied("ok 1 0 ") && strstr(reply, ",barred,0,1,to%20the%20crew"),
	      "a line was sent where this user may not write, or is not said not to be");
	CHECK(LATER(&A, "set message @crew later " ID5 " now") && replied("error you were taken out") && LATER(&A, "list message later") && replied("ok 1 0 "),
	      "a line not sent was sent all the same where it may not be, or is gone");
	later_refused = 0;
	clock_ms++;
	CHECK(LATER(&A, "set message @crew later " ID5 " now") && replied("ok") && later_lines(&A, crew, "to the crew", NULL) == 1u
	              && LATER(&A, "list message later") && replied("ok 0 0"),
	      "a line not sent could not be sent once it might");
	(void)snprintf(line, sizeof(line), "add message @crew out " ID1 " later %llu nobody", (unsigned long long)clock_ms + 1000u);
	CHECK(LATER(&A, line) && replied("ok"), "fixture: one more to it");
	later_both();
	clock_ms += 2000u;
	CHECK(A.store_ops.remove(A.store_ops.ctx, FZN_PERSIST_GROUP_LABEL, crew) && !strcmp(later_turn(&A, 0u, 0u, &did), "0 0 1 0 0 0")
	              && LATER(&A, "list message later") && replied("ok 1 0 9e9e") && strstr(reply, ",-," ID1) && strstr(reply, ",gone,0,1,nobody"),
	      "a line to a group that is here no more was sent, or is not said not to be");
	clock_ms++;
	CHECK(LATER(&A, "remove message 9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e later " ID1) && replied("ok")
	              && LATER(&A, "list message later") && replied("ok 0 0"),
	      "a line not sent was not let go");
	(void)snprintf(line, sizeof(line), "add message carol out " ID2 " later %llu from%%20a%%20lost%%20phone", (unsigned long long)clock_ms + 9000u);
	CHECK(LATER(&A, line) && replied("ok"), "fixture: one written on a device that is taken out");
	later_both();
	later_out = 1;
	CHECK(!strcmp(later_turn(&B, 0u, 0u, &did), "0 0 0 0 1 0") && LATER(&B, "list message later") && strstr(reply, ",taken-out,0,1,from%20a%20lost"),
	      "what a device taken out had waiting is not ended, and said to be");
	clock_ms += 90000u;
	CHECK(!strcmp(later_turn(&B, 0u, 0u, &did), "0 0 0 0 0 0") && !later_lines(&B, X, "from a lost phone", NULL), "what a device taken out had waiting was sent");
	later_out = 0;
	clock_ms++;
	CHECK(LATER(&A, "remove message carol later " ID2) && replied("ok"), "a line waiting was not withdrawn");

	/* IN BINARY: written, listed, moved, withdrawn, sent. */
	memset(req, 0, sizeof(req));
	req[0] = 0x0a;
	req[1] = 172u;
	memcpy(req + 2, X, FZN_PUBKEY_LEN);
	memset(req + 34, 0x71, FZN_MESSAGE_ID_LEN);
	fzn_put_be64(req + 50, clock_ms + 5000u);
	req[92] = 2u;
	memcpy(req + 93, "hi", 2u);
	memset(&bin, 0, sizeof(bin));
	CHECK(fzn_node_messages_binary(&A.nm, req, 95u, bin_put, NULL) && bin.n == 1u && bin.m[0][0] == 0x13 && bin.m[0][1] == 0,
	      "a line for later was not taken in binary");
	req[1] = 174u;
	req[2] = 1u;
	memcpy(req + 3, X, FZN_PUBKEY_LEN);
	memset(&bin, 0, sizeof(bin));
	CHECK(fzn_node_messages_binary(&A.nm, req, 35u, bin_put, NULL) && bin.n >= 2u && bin.m[0][1] == 175u && !memcmp(bin.m[0] + 2, X, 32u)
	              && bin.m[0][34] == 0x71 && bin.m[0][50] == 0 && bin.m[0][51] == 1 && bin.m[0][52] == 1
	              && fzn_get_be64(bin.m[0] + 53) == clock_ms + 5000u && !memcmp(bin.m[0] + 69, "\5carol\0\2hi", 10u),
	      "what waits in one conversation is not a row in binary");
	req[1] = 173u;
	memcpy(req + 2, X, FZN_PUBKEY_LEN);
	memset(req + 34, 0x71, FZN_MESSAGE_ID_LEN);
	req[50] = 1u;
	fzn_put_be64(req + 51, clock_ms + 7000u);
	clock_ms++;
	memset(&bin, 0, sizeof(bin));
	CHECK(fzn_node_messages_binary(&A.nm, req, 59u, bin_put, NULL) && bin.n == 1u && bin.m[0][1] == 0 && LATER(&A, "list message later")
	              && strstr(reply, ",waiting,0,1,hi"),
	      "a line was not moved in binary");
	req[50] = 2u;
	CHECK(fzn_node_messages_binary(&A.nm, req, 59u, bin_put, NULL) && later_lines(&A, X, "hi", NULL) == 1u, "a line was not sent at once in binary");
	req[50] = 3u;
	memset(&bin, 0, sizeof(bin));
	CHECK(fzn_node_messages_binary(&A.nm, req, 59u, bin_put, NULL) && bin.n == 1u && bin.m[0][1] != 0, "a line that went was withdrawn in binary");
}

struct first_id {
	uint8_t id[FZN_MESSAGE_ID_LEN];
	int n;
};

static void take_first_id(void *ctx, const fzn_node_line_t *l)
{
	struct first_id *f = ctx;

	if (!f->n++)
		memcpy(f->id, l->id, sizeof(f->id));
}

/* A's own record of a line for later, as a device that asks nothing would write it. */
static int later_written(uint8_t direction, uint8_t k, uint64_t at, const char *text)
{
	uint8_t key[FZN_CONVERSATION_KEY_LEN], nonce[24], body[FZN_RECORD_BODY_MAX];
	fzn_message_slip_part_t p;
	size_t len = 0;

	memset(&p, 0, sizeof(p));
	memset(nonce, k, sizeof(nonce));
	nonce[0] = direction;
	p.what = FZN_MESSAGE_SLIP_LATER;
	p.direction = direction;
	p.parts = 1u;
	memset(p.id, k, sizeof(p.id));
	p.at = at;
	p.said = clock_ms;
	p.text = (const uint8_t *)text;
	p.text_len = strlen(text);
	return fzn_messages_key_get(&A.nm.m, X, 0u, A.pub, 0u, key) && fzn_message_slip_seal(&AEAD, key, X, &p, nonce, body, &len)
	       && fzn_node_journal_append_on(&A.journal, A.pub, FZN_MESSAGE_STREAM, &A.sign, FZN_MESSAGE_SLIP_RECORD_KIND, X, body, len,
	                                     clock_ms, NULL)
	                  == FZN_NODE_JOURNAL_OK;
}

static void later_setup(int carol_at_b)
{
	setup();
	A.nm.m.now = B.nm.m.now = later_now;
	later_out = later_refused = 0;
	CHECK(fzn_contact_add(&A.store_ops, X, "carol", 5u, 1u) == FZN_CONTACT_OK
	              && (!carol_at_b || fzn_contact_add(&B.store_ops, X, "carol", 5u, 1u) == FZN_CONTACT_OK),
	      "fixture: a contact");
}

/* WHAT THE SECOND READING FOUND, sec 2186: the order a long text goes in, a device's records
 * that keep the rest, what no line for later may say, and who may say that one never goes. */
static void test_later_with_others(void)
{
	static const char *const IDS[] = { ID4, ID1, ID3 }, *const WORDS[] = { "first", "second", "third" };
	static fzn_message_t page[FZN_MESSAGES_PAGE_MAX];
	fzn_node_later_tally_t did;
	const uint64_t DUE = clock_ms + 3600000u;
	uint8_t id[FZN_MESSAGE_ID_LEN];
	char line[300], edit[128];
	size_t i, n = 0;
	int more = 0;

	/* THREE PIECES OF ONE TEXT, a millisecond apart, sent in one step: read in that order. */
	later_setup(1);
	for (i = 0; i < 3u; i++) {
		(void)snprintf(line, sizeof(line), "add message carol out %s later %llu %s", IDS[i], (unsigned long long)DUE + i, WORDS[i]);
		CHECK(LATER(&A, line) && replied("ok"), "fixture: a piece");
	}
	clock_ms = DUE + 400u;
	CHECK(!strcmp(later_turn(&A, 0u, 0u, &did), "3 0 0 0 0 0")
	              && fzn_messages_page(&A.nm.m, X, 0u, page, FZN_MESSAGES_PAGE_MAX, &n, &more) == FZN_MESSAGES_OK && n == 3u
	              && !memcmp(page[2].text, "first", 5u) && !memcmp(page[1].text, "second", 6u) && !memcmp(page[0].text, "third", 5u)
	              && page[2].stime == clock_ms && page[1].stime == clock_ms + 1u && page[0].stime == clock_ms + 2u,
	      "a long text sent for later is not read in the order it was written");

	/* A DEVICE'S RECORDS THAT ARE NO LINES FOR LATER keep nothing back. */
	later_setup(1);
	(void)snprintf(line, sizeof(line), "add message carol out " ID5 " later %llu seed", (unsigned long long)clock_ms + 900000000u);
	CHECK(LATER(&A, line) && replied("ok"), "fixture: a key");
	for (i = 0; i < 40u; i++)
		CHECK(later_written(FZN_MESSAGE_IN, (uint8_t)(0x40u + i), 1u, "x"), "fixture: a record going in");
	CHECK(fzn_message_unsend_write((const uint8_t *)"0123456789abcdef", edit, sizeof(edit)) && later_written(FZN_MESSAGE_OUT, 0x90, 2u, edit),
	      "fixture: an unsend for later");
	later_both();
	(void)snprintf(line, sizeof(line), "add message carol out " ID1 " later %llu good", (unsigned long long)clock_ms + 1000u);
	CHECK(LATER(&B, line) && replied("ok") && LATER(&B, "list message later") && replied("ok 3 0 "), "a record that is no line for later is listed");
	clock_ms += 3600000u;
	CHECK(!strcmp(later_turn(&B, 0u, 0u, &did), "1 0 0 0 0 0") && did.refused == 1u && later_lines(&B, X, "good", NULL) == 1u
	              && !later_lines(&B, X, edit, NULL) && LATER(&B, "list message later") && replied("ok 1 0 "),
	      "another device's records kept a line from going, or what takes a line back went");

	/* WHERE NOTHING CAN BE WRITTEN the first 32 do not keep the rest for good. */
	later_setup(1);
	for (i = 0; i < 33u; i++) {
		(void)snprintf(line, sizeof(line), "add message %s out 7777777777777777777777777777%04zx later %llu %s",
		               i < 32u ? "@lost" : "carol", i, (unsigned long long)clock_ms + 1000u + i, i < 32u ? "stuck" : "through");
		if (!i) {
			uint8_t lost[FZN_PUBKEY_LEN];

			memset(lost, 0x9c, sizeof(lost));
			CHECK(fzn_node_group_rename(&A.store_ops, lost, "lost", 4u) == FZN_CONTACT_OK
			              && fzn_node_group_rename(&B.store_ops, lost, "lost", 4u) == FZN_CONTACT_OK,
			      "fixture: a group");
		}
		CHECK(LATER(&A, line) && replied("ok"), "fixture: one of 33");
	}
	later_both();
	{
		uint8_t lost[FZN_PUBKEY_LEN];

		memset(lost, 0x9c, sizeof(lost));
		CHECK(B.store_ops.remove(B.store_ops.ctx, FZN_PERSIST_GROUP_LABEL, lost), "fixture: B has no such group");
	}
	clock_ms += 60000u;
	CHECK(!strcmp(later_turn(&B, 0u, 0u, &did), "0 0 0 0 0 0") && did.others == 32u && !strcmp(later_turn(&B, 0u, 0u, &did), "1 0 0 0 0 0")
	              && later_lines(&B, X, "through", NULL) == 1u,
	      "32 that cannot go from here keep one that can");

	/* A CONTACT THIS DEVICE HAS NOT HEARD OF: left to the one it was written on, which has. */
	later_setup(0);
	(void)snprintf(line, sizeof(line), "add message carol out " ID1 " later %llu good", (unsigned long long)clock_ms + 1000u);
	CHECK(LATER(&A, line) && replied("ok"), "fixture: a line to a contact");
	later_both();
	clock_ms += 61000u;
	CHECK(!strcmp(later_turn(&B, 30000u, 0u, &did), "0 0 0 0 0 0") && did.others == 1u, "a device that knows no such contact ended a line to it");
	later_both();
	CHECK(!strcmp(later_turn(&A, 30000u, 0u, &did), "1 0 0 0 0 0") && later_lines(&A, X, "good", NULL) == 1u,
	      "a line another device could not send was not sent by the one it was written on");

	/* THE WORD ITSELF is a line's. */
	CHECK(LATER(&A, "add message carol out " ID2 " later") && replied("ok") && later_lines(&A, X, "later", NULL) == 1u
	              && LATER(&A, "add message carol out " ID3 " at") && replied("ok") && later_lines(&A, X, "at", NULL) == 1u,
	      "a line that says \"later\", or \"at\", was refused");

	/* KEPT, CLEARED, AND THEN CHANGED BY ITS WRITER: what is kept says so. */
	memset(id, 0xe1, sizeof(id));
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_IN, id, clock_ms, "my pin is 1234", 14u) == FZN_MESSAGES_OK
	              && LATER(&A, "set message carol keep in e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1") && replied("ok"),
	      "fixture: a line kept");
	clock_ms += 1000u;
	CHECK(LATER(&A, "remove message carol here all") && replied("ok"), "fixture: its conversation cleared");
	for (more = 0; more < 2; more++) {
		n = fzn_message_edit_write(id, more ? "my pin is 7777" : "my pin is 9999", 14u, edit, sizeof(edit));
		id[0] = more ? 0xe3 : 0xe2;
		/* THE OLDER OF TWO CHANGES COMES LAST. */
		CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_IN, id, clock_ms + (more ? 1000u : 2000u), edit, n) == FZN_MESSAGES_OK, "fixture: a change");
		id[0] = 0xe1;
		CHECK(LATER(&A, "list message kept") && strstr(reply, "9999") && !strstr(reply, "1234") && !strstr(reply, "7777"),
		      "a kept line its writer changed after a clear says its old words");
	}
	/* A POLL IS NOT CHANGED so either, sec 2272, and is for later where a vote is not. */
	memset(id, 0xea, sizeof(id));
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_IN, id, clock_ms + 3000u, "fzn:poll/one Lunch?\nPizza\nSushi", 31u)
	                      == FZN_MESSAGES_OK
	              && LATER(&A, "set message carol keep in eaeaeaeaeaeaeaeaeaeaeaeaeaeaeaea") && replied("ok")
	              && LATER(&A, "remove message carol here all") && replied("ok"),
	      "fixture: a poll kept, and its conversation cleared");
	n = fzn_message_edit_write(id, "Shall I pay?", 12u, edit, sizeof(edit));
	id[0] = 0xeb;
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_IN, id, clock_ms + 4000u, edit, n) == FZN_MESSAGES_OK
	              && LATER(&A, "list message kept") && strstr(reply, "Lunch?") && !strstr(reply, "pay"),
	      "a poll kept was said in other words once its conversation was cleared");
	(void)snprintf(line, sizeof(line), "add message carol out " ID7 " later %llu fzn:vote/" ID6 "%%201", (unsigned long long)clock_ms + 1000u);
	CHECK(LATER(&A, line) && strstr(reply, "a line of its own"), "a vote was kept for later");
	(void)snprintf(line, sizeof(line), "add message carol out " ID7 " later %llu fzn:poll-end/" ID6, (unsigned long long)clock_ms + 1000u);
	CHECK(LATER(&A, line) && strstr(reply, "a line of its own"), "a poll's end was kept for later");
	(void)snprintf(line, sizeof(line), "add message carol out " ID7 " later %llu fzn:poll/one%%20Lunch?%%0aPizza%%0aSushi",
	               (unsigned long long)clock_ms + 1000u);
	CHECK(LATER(&A, line) && replied("ok"), "a poll could not wait for its time");
}

/* TWO DEVICES SENT ONE LINE TO A GROUP, sec 2186: its members have it by the one's id or by the
 * other's, and both devices list it by one and know both. */
static void test_a_group_line_two_devices_sent(void)
{
	fzn_node_later_tally_t did;
	struct first_id at_a = { { 0 }, 0 }, at_b = { { 0 }, 0 };
	uint8_t crew[FZN_PUBKEY_LEN], own[FZN_MESSAGE_ID_LEN], of_a[FZN_MESSAGE_ID_LEN], of_b[FZN_MESSAGE_ID_LEN], id[FZN_MESSAGE_ID_LEN];
	char line[300], hex[2u * FZN_MESSAGE_ID_LEN + 1u];
	size_t i;

	setup();
	A.nm.unsends = unsend_on;
	A.nm.unsends_ctx = &A;
	memset(crew, 0x9e, sizeof(crew));
	memset(own, 0x31, sizeof(own));
	A.nm.m.now = B.nm.m.now = later_now;
	CHECK(fzn_node_group_rename(&A.store_ops, crew, "crew", 4u) == FZN_CONTACT_OK
	              && fzn_node_group_rename(&B.store_ops, crew, "crew", 4u) == FZN_CONTACT_OK,
	      "fixture: a group");
	(void)snprintf(line, sizeof(line), "add message @crew out 31313131313131313131313131313131 later %llu both", (unsigned long long)clock_ms + 1000u);
	CHECK(LATER(&A, line) && replied("ok"), "fixture: a line for later");
	later_both();
	clock_ms += 60000u;
	CHECK(!strcmp(later_turn(&B, 0u, 0u, &did), "1 0 0 0 0 0"), "fixture: B sends it");
	clock_ms += 1000u;
	CHECK(!strcmp(later_turn(&A, 0u, 0u, &did), "1 0 0 0 0 0"), "fixture: and A, not having heard");
	later_both();
	CHECK(fzn_group_lines_filed_id(&HASH, A.pub, own, of_a) && fzn_group_lines_filed_id(&HASH, B.pub, own, of_b)
	              && fzn_node_messages_lines_each(&A.nm, crew, 0u, 5u, take_first_id, &at_a) == 1
	              && fzn_node_messages_lines_each(&B.nm, crew, 0u, 5u, take_first_id, &at_b) == 1 && at_a.n == 1 && at_b.n == 1
	              && !memcmp(at_a.id, of_b, sizeof(of_b)) && !memcmp(at_b.id, of_b, sizeof(of_b)),
	      "a line two devices sent to a group is not listed at both by the id of the first to send it");
	memcpy(id, of_a, sizeof(id));
	CHECK(fzn_node_messages_named_here(&A.nm, crew, id) && !memcmp(id, of_b, sizeof(id)) && !fzn_node_messages_named_here(&A.nm, X, id),
	      "the id of the second copy is not known for the line's");
	for (i = 0; i < sizeof(of_a); i++)
		(void)snprintf(hex + 2u * i, 3u, "%02x", of_a[i]);
	(void)snprintf(line, sizeof(line), "remove message @crew %s", hex);
	CHECK(LATER(&A, line) && replied("ok"), "a line is not taken back by the id of its second copy");
}

/* SOMEBODY BLOCKED WHO IS STILL NAMED HERE, sec 2297: a device of this user's that did not do the
 * blocking holds what it called them. Their lines are listed by their key, and neither a pin nor a
 * search of this user's says their words, found here or by a member's host. */
static uint8_t blocked_line[FZN_MESSAGE_ID_LEN];
static int of_blocked(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	(void)ctx;
	(void)contact;
	return memcmp(id, blocked_line, sizeof(blocked_line)) == 0;
}

#define SEARCH(line)                                                                                         \
	(memset(reply, 0, sizeof(reply)), fzn_vocabulary_split((const uint8_t *)(line), strlen(line), &r)        \
	         ? fzn_node_search_local(&s, FZN_ORIGIN_SAME_USER, &r, reply, sizeof(reply))                     \
	         : 0u)
static void test_the_words_of_one_blocked(void)
{
	static const char pin[] = "fzn:pin/b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1";
	static fzn_node_search_t s;
	static uint8_t answer[FZN_SEARCH_ANSWER_MAX];
	static fzn_node_pinned_t p;
	const fzn_group_lines_t lines = { &A.store_ops, &HASH };
	uint8_t id[FZN_MESSAGE_ID_LEN], crew[FZN_PUBKEY_LEN];
	char by_key[18] = ":";
	fzn_request_t r;
	size_t len, i;

	setup();
	device_up(&A, 0x11);
	memset(&s, 0, sizeof(s));
	s.messages = &A.nm;
	s.contacts = &A.store_ops;
	s.ask_hosts = fake_ask_hosts;
	memset(crew, 0x9d, sizeof(crew));
	memset(blocked_line, 0xb1, sizeof(blocked_line));
	memset(id, 0xb2, sizeof(id));
	for (i = 0; i < 8u; i++)
		(void)snprintf(by_key + 1u + 2u * i, 3u, "%02x", X[i]);
	CHECK(fzn_contact_add(&A.store_ops, X, "carol", 5u, 1u) == FZN_CONTACT_OK
	              && fzn_node_group_rename(&A.store_ops, crew, "crew", 4u) == FZN_CONTACT_OK
	              && fzn_group_lines_sender_keep(&lines, crew, blocked_line, X) == FZN_GROUP_LINES_OK
	              && fzn_messages_write(&A.nm.m, crew, FZN_MESSAGE_IN, blocked_line, clock_ms, "buy my watches", 14u) == FZN_MESSAGES_OK
	              && fzn_group_lines_sender_keep(&lines, crew, id, X) == FZN_GROUP_LINES_OK
	              && fzn_messages_write(&A.nm.m, crew, FZN_MESSAGE_IN, id, clock_ms + 1u, pin, sizeof(pin) - 1u) == FZN_MESSAGES_OK,
	      "fixture: carol's line to the crew, pinned by her");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message @crew 0") && strstr(reply, ":carol,") && !strstr(reply, by_key)
	              && fzn_node_messages_pinned(&A.nm, crew, &p) && p.len == 14u,
	      "fixture: she is listed by name, and her words pinned");
	CHECK(SEARCH("list search watches") && replied("ok 1 0 lines,") && SEARCH("fetch search watches"), "fixture: her line is found");
	len = fzn_node_search_remote(&s, NULL, hosts_ask, hosts_ask_len, answer, sizeof(answer));
	A.nm.m.unheard = of_blocked;
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message @crew 0") && strstr(reply, by_key), "one blocked is listed by the name she had");
	CHECK(fzn_node_messages_pinned(&A.nm, crew, &p) && p.len == 0u && !strstr((const char *)p.text, "watches"), "one blocked pinned her words at the top");
	CHECK(SEARCH("list search watches") && replied("ok 0 0") && SEARCH("fetch search watches"), "what one blocked wrote is found");
	fzn_node_search_answered(&s, hosts_generation, answer, len);
	CHECK(len && SEARCH("get search") && replied("ok 0 0 2 1 0"), "what one blocked wrote is found by another host");
}

/* sec 2411: WHO WROTE EACH of a group's lines, by their key where a client asks for it, two
 * contacts having one name; said once for several in a row, and to no client of before. */
static void test_who_wrote_a_groups_lines(void)
{
	static const uint8_t crew_words[] = "@crew";
	const fzn_group_lines_t lines = { &A.store_ops, &HASH };
	uint8_t id[FZN_MESSAGE_ID_LEN], crew[FZN_PUBKEY_LEN], ask[2u + 1u + 5u + 2u + 49u] = { 0x0a, 198u, 5u };
	size_t i;

	setup();
	device_up(&A, 0x11);
	memset(crew, 0x9d, sizeof(crew));
	CHECK(fzn_contact_add(&A.store_ops, X, "anna", 4u, 1u) == FZN_CONTACT_OK
	              && fzn_contact_add(&A.store_ops, Y, "anna", 4u, 1u) == FZN_CONTACT_OK
	              && fzn_node_group_rename(&A.store_ops, crew, "crew", 4u) == FZN_CONTACT_OK,
	      "fixture: two contacts of one name, and a group");
	/* OLDEST FIRST: one's, two of the other's, and one of ours. */
	for (i = 0; i < 4u; i++) {
		memset(id, (int)(0xc1u + i), sizeof(id));
		CHECK((i == 3u || fzn_group_lines_sender_keep(&lines, crew, id, i ? Y : X) == FZN_GROUP_LINES_OK)
		              && fzn_messages_write(&A.nm.m, crew, i == 3u ? FZN_MESSAGE_OUT : FZN_MESSAGE_IN, id, clock_ms + i, "words", 5u)
		                         == FZN_MESSAGES_OK,
		      "fixture: a line");
	}
	memcpy(ask + 3, crew_words, 5u);
	ask[9] = 8u;
	memset(&bin, 0, sizeof(bin));
	CHECK(fzn_node_messages_binary(&A.nm, ask, sizeof(ask), bin_put, NULL) == 1 && bin.n == 8u,
	      "four lines, whose two are, where the page ended and an ok are not eight answers");
	CHECK(bin.m[0][1] == 0x85u && bin.m[1][1] == 199u && bin.len[1] == 34u && memcmp(bin.m[1] + 2, Y, 32u) == 0 && bin.m[2][1] == 0x85u
	              && bin.m[3][1] == 0x85u && bin.m[4][1] == 199u && memcmp(bin.m[4] + 2, X, 32u) == 0 && bin.m[5][1] == 0x85u,
	      "whose key wrote a line is not said before it, once for two in a row, and not of one's own");
	ask[1] = 151u;
	memset(&bin, 0, sizeof(bin));
	CHECK(fzn_node_messages_binary(&A.nm, ask, sizeof(ask), bin_put, NULL) == 1 && bin.n == 6u && bin.m[1][1] == 0x85u,
	      "a client of before is sent what it would refuse the page for");
}

/* sec 2360: A VOICE MESSAGE HEARD, by the verb, and asked of the lines a list shows. */
static void test_a_voice_message_heard(void)
{
	static char ref[FZN_ATTACHMENT_REF_MAX + 64u], text[FZN_MESSAGE_TEXT_MAX];
	uint8_t id[FZN_MESSAGE_ID_LEN], crew[FZN_PUBKEY_LEN], ask[2u + 32u + 1u + 3u * 16u] = { 0x0a, 196u };
	fzn_attachment_t f;
	size_t n = 0, head, i;

	setup();
	device_up(&A, 0x11);
	memset(crew, 0x9d, sizeof(crew));
	memset(&f, 0, sizeof(f));
	f.size = 9000u;
	memcpy(f.name, "voice-12s.opus", f.name_len = 14u);
	CHECK(fzn_contact_add(&A.store_ops, X, "carol", 5u, 1u) == FZN_CONTACT_OK
	              && fzn_node_group_rename(&A.store_ops, crew, "crew", 4u) == FZN_CONTACT_OK
	              && fzn_attachment_format(&f, ref, sizeof(ref), &n),
	      "fixture: a contact and a group");
	memset(id, 0xe1, sizeof(id));
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_IN, id, clock_ms, ref, n) == FZN_MESSAGES_OK, "fixture: a voice message");
	/* THE CREW'S, sent in answer to a line. */
	head = fzn_message_reply_write(id, ref, n, text, sizeof(text));
	memset(id, 0xe2, sizeof(id));
	CHECK(head && fzn_messages_write(&A.nm.m, crew, FZN_MESSAGE_IN, id, clock_ms, text, head) == FZN_MESSAGES_OK, "fixture: another");
	memset(id, 0xe3, sizeof(id));
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_IN, id, clock_ms, "words", 5u) == FZN_MESSAGES_OK, "fixture: words");
	memset(id, 0xe4, sizeof(id));
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, id, clock_ms, ref, n) == FZN_MESSAGES_OK, "fixture: one of ours");

	A.nm.fresh = 0;
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "set message carol heard e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1") && replied("ok")
	              && !strstr(reply, "unchanged") && A.nm.fresh,
	      "a voice message was not heard, or the user's other devices are not told at once");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "set message carol heard e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1") && replied("ok unchanged"),
	      "one heard twice was said as a change");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "set message @crew heard e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2") && replied("ok"),
	      "a group's voice message, sent as an answer, was not heard");
	for (i = 0; i < 3u; i++) {
		static const char *const NONE[] = { "set message carol heard e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3",
			                            "set message carol heard e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4",
			                            "set message carol heard 77777777777777777777777777777777" };

		CHECK(verb(&A, FZN_ORIGIN_SAME_USER, NONE[i]) && replied("error "), "words, one of ours, or no line at all was heard");
	}
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "set message carol heard e1") && replied("malformed ")
	              && verb(&A, FZN_ORIGIN_SAME_USER, "set message carol heard") && replied("malformed "),
	      "what is no such request was taken");

	CHECK(verb(&A, FZN_ORIGIN_SAME_USER,
	           "list message heard carol e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3 e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1 "
	           "e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2")
	              && replied("ok e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1") && !strstr(reply, "e3e3") && !strstr(reply, "e2e2")
	              && verb(&A, FZN_ORIGIN_SAME_USER, "list message heard carol e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3") && replied("ok")
	              && !strstr(reply, "e3") && verb(&A, FZN_ORIGIN_SAME_USER, "list message heard carol") && replied("malformed "),
	      "which of these were heard was not said by the verb");
	/* OF THE LINES ASKED ABOUT, those of that conversation alone. */
	memcpy(ask + 2, X, 32u);
	ask[34] = 3u;
	memset(ask + 35, 0xe3, 16u);
	memset(ask + 51, 0xe1, 16u);
	memset(ask + 67, 0xe2, 16u);
	memset(&bin, 0, sizeof(bin));
	CHECK(fzn_node_messages_binary(&A.nm, ask, sizeof(ask), bin_put, NULL) == 1 && bin.n == 2u && bin.m[0][1] == 197u
	              && bin.len[0] == 18u && bin.m[0][2] == 0xe1 && bin.m[1][0] == 0x13 && bin.m[1][1] == 0,
	      "which of these were heard is not one row and an ok");
	memset(&bin, 0, sizeof(bin));
	CHECK(fzn_node_messages_binary(&A.nm, ask, sizeof(ask) - 1u, bin_put, NULL) == 1 && bin.n == 1u && bin.m[0][1] != 0,
	      "an ask cut short was answered");
}
#undef SEARCH

/* A LINE KEPT, sec 2185, by the verbs: by the id a conversation lists it by, its words as its
 * writer last changed them and nobody else's, past a clear; not one that goes after a time;
 * listed, and searched, by this user alone. */
static void test_lines_kept_by_the_verbs(void)
{
	static fzn_node_search_t s;
	static uint8_t answer[8192], ask[512];
	static fzn_search_hit_t got[FZN_SEARCH_K_MAX];
	const fzn_group_lines_t lines = { &A.store_ops, &HASH };
	uint8_t id[FZN_MESSAGE_ID_LEN], crew[FZN_PUBKEY_LEN], by_id[FZN_MESSAGE_ID_LEN];
	char line[300], byhex[33], edit[FZN_MESSAGE_TEXT_MAX + 1u];
	fzn_search_query_t q;
	size_t n, i, count = 0;
	fzn_request_t r;
	int more = 0, said_kept = 0;

	setup();
	device_up(&A, 0x11);
	stay_n = 0;
	A.nm.fade_get = stay_get;
	A.nm.fade_put = stay_put;
	memset(&s, 0, sizeof(s));
	s.messages = &A.nm;
	s.contacts = &A.store_ops;
	memset(crew, 0x9d, sizeof(crew));
	CHECK(fzn_contact_add(&A.store_ops, X, "carol", 5u, 1u) == FZN_CONTACT_OK
	              && fzn_node_group_rename(&A.store_ops, crew, "crew", 4u) == FZN_CONTACT_OK,
	      "fixture: a contact and a group");
	memset(id, 0xe1, sizeof(id));
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_IN, id, clock_ms, "the gate code", 13u) == FZN_MESSAGES_OK, "fixture: a line");
	/* THE CREW'S: one of carol's, changed by her and by somebody else, and one of this user's. */
	memset(id, 0xe2, sizeof(id));
	CHECK(fzn_group_lines_sender_keep(&lines, crew, id, X) == FZN_GROUP_LINES_OK
	              && fzn_messages_write(&A.nm.m, crew, FZN_MESSAGE_IN, id, clock_ms, "meet at six", 11u) == FZN_MESSAGES_OK,
	      "fixture: carol's line to the crew");
	for (i = 0; i < 2u; i++) {
		uint8_t of[FZN_MESSAGE_ID_LEN];

		memcpy(of, id, sizeof(of));
		of[0] = (uint8_t)(0xe5u + i);
		n = fzn_message_edit_write(id, i ? "forged words" : "meet at seven", i ? 12u : 13u, edit, sizeof(edit));
		CHECK(fzn_group_lines_sender_keep(&lines, crew, of, i ? crew : X) == FZN_GROUP_LINES_OK
		              && fzn_messages_write(&A.nm.m, crew, FZN_MESSAGE_IN, of, clock_ms + 1000u * (i + 1u), edit, n)
		                         == FZN_MESSAGES_OK,
		      "fixture: two changes of it, one another member's");
	}
	memset(id, 0xe3, sizeof(id));
	CHECK(fzn_messages_write(&A.nm.m, crew, FZN_MESSAGE_OUT, id, clock_ms, "I bring bread", 13u) == FZN_MESSAGES_OK
	              && fzn_group_lines_filed_id(&HASH, A.pub, id, by_id),
	      "fixture: this user's line to the crew");
	for (i = 0; i < 16u; i++)
		(void)snprintf(byhex + 2u * i, 3u, "%02x", by_id[i]);

	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message kept") && !strncmp(reply, "ok 0 0", 6u), "nothing kept did not list as none");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "set message carol keep in e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1") && replied("ok")
	              && !strstr(reply, "unchanged") && verb(&A, FZN_ORIGIN_SAME_USER, "set message carol keep in e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1")
	              && replied("ok unchanged"),
	      "a line was not kept, or kept twice was said as a change");
	clock_ms += 1000u;
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "set message @crew keep in e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2") && replied("ok"), "a group's line was not kept");
	clock_ms += 1000u;
	(void)snprintf(line, sizeof(line), "set message @crew keep out %s", byhex);
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, line) && replied("ok"), "this user's group line was not kept by the id a listing gives");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message kept") && replied("ok 3 0 9d9d") && strstr(reply, ",@crew,")
	              && strstr(reply, byhex) && strstr(reply, ",1,1,-,I%20bring%20bread") && strstr(reply, ",1,1,carol,meet%20at%20seven")
	              && strstr(reply, ",carol,e1e1") && strstr(reply, ",1,1,-,the%20gate%20code") && !strstr(reply, "forged"),
	      "the lines kept are not listed with their words, their writers and as their writers changed them");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message kept 2") && replied("ok 3 2 ") && strstr(reply, "gate") && !strstr(reply, "bread"),
	      "a page of the lines kept is not from where it was asked");
	for (i = 0; i < 4u; i++) {
		static const char *const BAD[] = { "set message carol keep e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1", "set message carol keep in e1",
			                           "list message kept x", "set message carol keep in e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1 x" };

		CHECK(verb(&A, FZN_ORIGIN_SAME_USER, BAD[i]) && replied("malformed "), "what is no such request was taken");
	}
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "set message carol keep in 77777777777777777777777777777777") && replied("error "),
	      "a line that is not here was kept");
	/* CHANGED AFTER IT WAS KEPT, by its writer: what is kept says so. */
	memset(id, 0xe1, sizeof(id));
	n = fzn_message_edit_write(id, "the new code", 12u, edit, sizeof(edit));
	id[0] = 0xe9;
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_IN, id, clock_ms, edit, n) == FZN_MESSAGES_OK, "fixture: a change");
	fzn_node_messages_kept_changed(&A.nm, X, FZN_MESSAGE_IN, (const uint8_t *)edit, n);
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message kept") && strstr(reply, "the%20new%20code") && !strstr(reply, "gate"),
	      "a kept line its writer changed says its old words");
	/* A POLL KEPT STANDS AS IT WAS ASKED, sec 2272. */
	memset(id, 0xea, sizeof(id));
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_IN, id, clock_ms, "fzn:poll/one Lunch?\nPizza\nSushi", 31u) == FZN_MESSAGES_OK
	              && verb(&A, FZN_ORIGIN_SAME_USER, "set message carol keep in eaeaeaeaeaeaeaeaeaeaeaeaeaeaeaea") && replied("ok"),
	      "fixture: a poll kept");
	n = fzn_message_edit_write(id, "Shall I pay?", 12u, edit, sizeof(edit));
	fzn_node_messages_kept_changed(&A.nm, X, FZN_MESSAGE_IN, (const uint8_t *)edit, n);
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message kept") && strstr(reply, "Lunch?") && !strstr(reply, "pay"),
	      "a poll kept was said in other words than it was asked in");
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "set message carol keep-no-more in eaeaeaeaeaeaeaeaeaeaeaeaeaeaeaea") && replied("ok"),
	      "fixture: kept no more");
	/* IN BINARY, each a row and then ok. */
	CHECK(bin_asked(&A, 155u) && bin.n == 4u && bin.m[3][0] == 0x13 && bin.m[3][1] == 0 && bin.m[0][1] == 156u
	              && !memcmp(bin.m[0] + 2, crew, 32u) && !memcmp(bin.m[0] + 34, by_id, 16u) && bin.m[0][50] == 1
	              && bin.m[0][51] == 1 && bin.m[0][52] == 1 && bin.m[0][53] == 1 && bin.m[2][50] == 0 && bin.m[2][51] == 0,
	      "the lines kept in binary are not three rows and an ok");

	/* WHICH OF ONE CONVERSATION'S, by the ids it lists them by. */
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "list message kept in @crew") && replied("ok 2 0 ") && strstr(reply, byhex)
	              && strstr(reply, "e2e2e2e2,in,") && !strstr(reply, "e1e1") && verb(&A, FZN_ORIGIN_SAME_USER, "list message kept in @crew 1")
	              && replied("ok 2 1 e2e2") && verb(&A, FZN_ORIGIN_SAME_USER, "list message kept in") && replied("malformed "),
	      "which of one conversation's lines are kept was not said");
	{
		uint8_t req[2u + FZN_PUBKEY_LEN] = { 0x0a, 157u };

		memcpy(req + 2, crew, FZN_PUBKEY_LEN);
		memset(&bin, 0, sizeof(bin));
		CHECK(fzn_node_messages_binary(&A.nm, req, sizeof(req), bin_put, NULL) && bin.n == 3u && bin.m[0][1] == 158u
		              && !memcmp(bin.m[0] + 2, by_id, 16u) && bin.m[0][18] == 1u && bin.m[1][2] == 0xe2 && bin.m[1][18] == 0u,
		      "which of one conversation's lines are kept was not said in binary");
	}
	/* CLEARED: said how many stay; they do, no longer in the conversation. */
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, "remove message @crew here all") && replied("ok kept 2")
	              && verb(&A, FZN_ORIGIN_SAME_USER, "list message kept") && replied("ok 3 0 ") && strstr(reply, ",0,1,-,I%20bring")
	              && strstr(reply, ",0,1,carol,meet%20at%20seven") && strstr(reply, ",1,1,-,the%20new"),
	      "a clear took what was kept, or did not say what it leaves");
	/* SEARCHED: those kept alone, gone from their conversation or not; an ordinary search
	 * finds one gone too; and a contact who asks is told of none. */
	memset(&r, 0, sizeof(r));
#define SEARCH(line)                                                                                         \
	(memset(reply, 0, sizeof(reply)), fzn_vocabulary_split((const uint8_t *)(line), strlen(line), &r)        \
	         ? fzn_node_search_local(&s, FZN_ORIGIN_SAME_USER, &r, reply, sizeof(reply))                     \
	         : 0u)
	CHECK(SEARCH("list search in lines where mark=kept") && replied("ok 3 0 ") && SEARCH("list search in lines where mark=kept bread")
	              && replied("ok 1 0 ") && strstr(reply, "bread") && SEARCH("list search in lines where mark=kept nothere")
	              && replied("ok 0 0"),
	      "a search of the lines kept is not of those alone");
	/* AND OF ONE CONVERSATION'S, as the find of a conversation asks. */
	for (i = 0; i < 32u; i++)
		(void)snprintf(line + 2u * i, 3u, "%02x", crew[i]);
	(void)snprintf(edit, sizeof(edit), "list search in lines where conversation=%.64s where mark=kept", line);
	CHECK(SEARCH(edit) && replied("ok 2 0 ") && !strstr(reply, "new code"), "a search of one conversation's kept lines is not of those alone");
	CHECK(SEARCH("list search in lines seven") && replied("ok 1 0 "), "a line kept and gone from its conversation is not found");
	s.ask_hosts = fake_ask_hosts;
	CHECK(SEARCH("fetch search in lines where mark=kept code") && hosts_ask_len, "fixture: an ask");
	n = fzn_node_search_remote(&s, X, hosts_ask, hosts_ask_len, answer, sizeof(answer));
	CHECK(n && fzn_search_answer_read(answer, n, got, FZN_SEARCH_K_MAX, &count, &more) && count == 0u,
	      "a contact was told what this user keeps");
	/* NOR BY WHAT IS LEFT OUT: one who asks for those not kept finds it all the same. */
	hosts_ask_len = 0;
	CHECK(SEARCH("fetch search in lines not mark=kept code") && hosts_ask_len, "fixture: an ask of those not kept");
	n = fzn_node_search_remote(&s, X, hosts_ask, hosts_ask_len, answer, sizeof(answer));
	CHECK(n && fzn_search_answer_read(answer, n, got, FZN_SEARCH_K_MAX, &count, &more) && count == 1u,
	      "a contact was told what this user keeps by what was left out");
	CHECK(fzn_search_query_init(&q, "code", 4u, 20u), "fixture: a query");
	n = fzn_search_ask_write("code", 4u, &q, ask, sizeof(ask));
	n = n ? fzn_node_search_remote(&s, X, ask, n, answer, sizeof(answer)) : 0u;
	for (i = 0; i + 4u <= n; i++)
		said_kept |= !memcmp(answer + i, "kept", 4u);
	CHECK(n && fzn_search_answer_read(answer, n, got, FZN_SEARCH_K_MAX, &count, &more) && count == 1u && !said_kept,
	      "a contact's search said that this user keeps the line, or did not find it");

#undef SEARCH
	/* KEPT NO MORE by the id that conversation listed, though it holds the line no more. */
	(void)snprintf(line, sizeof(line), "set message @crew keep-no-more out %s", byhex);
	CHECK(verb(&A, FZN_ORIGIN_SAME_USER, line) && replied("ok") && !strstr(reply, "unchanged")
	              && verb(&A, FZN_ORIGIN_SAME_USER, "list message kept") && replied("ok 2 0 ") && !strstr(reply, "bread")
	              && verb(&A, FZN_ORIGIN_SAME_USER, line) && replied("ok unchanged"),
	      "a line is kept that was let go");
	/* AFTER A TIME AGREED, sec 2160. */
	stay_t[0].since = 1u;
	stay_t[0].seconds = 86400u;
	stay_n = 1u;
	memset(id, 0xea, sizeof(id));
	CHECK(fzn_messages_write(&A.nm.m, X, FZN_MESSAGE_OUT, id, clock_ms, "goes in a day", 13u) == FZN_MESSAGES_OK
	              && verb(&A, FZN_ORIGIN_SAME_USER, "set message carol keep out eaeaeaeaeaeaeaeaeaeaeaeaeaeaeaea") && replied("denied ")
	              && fzn_node_messages_kept_count(&A.nm, NULL) == 2u,
	      "a line that goes after a time was kept");
	stay_n = 0;
}

int main(void)
{
	fzn_aead_monocypher_init(&AEAD);
	fzn_hash_monocypher_init(&HASH);
	memset(X, 0x58, sizeof(X));
	test_the_suite_can_tell_pass_from_fail();
	test_the_verbs();
	test_a_line_asked_again_is_one();
	test_a_read_marks_text();
	test_the_typing_word();
	test_every_conversations_newest_line();
	test_a_conversation_from_a_wrong_clock();
	test_every_conversations_calls();
	test_the_stickers_sent_lately();
	test_the_lines_still_to_settle_in_binary();
	test_a_conversation_written_out();
	test_a_file_with_words();
	test_the_verbs_need_the_user();
	test_keys_travel();
	test_keys_through_a_hub();
	test_a_key_noted_while_one_is_given();
	test_a_start_notes_keys_in_steps();
	test_a_start_takes_the_keys_kept();
	test_keys_cannot_be_planted();
	test_two_keys_of_a_month();
	test_marks_are_absorbed();
	test_a_record_that_will_not_read();
	test_a_hand_off_to_a_removed_contact_is_given_up();
	test_two_hosts_over_the_exchange();
	test_a_key_given_first_opens_its_line_on_arrival();
	test_a_cut_keeps_a_line_whole();
	test_a_returning_device_files_lines();
	test_backfill_from_the_journal();
	test_a_pushed_line_owes_its_key();
	test_a_line_is_delivered_to_a_contact();
	test_let_go_and_cleared_by_the_verbs();
	test_how_long_lines_stay();
	test_a_line_taken_back_across();
	test_lines_that_name_this_user();
	test_a_line_that_named_this_user_let_go();
	test_the_search_here();
	test_the_words_of_one_blocked();
	test_a_delivery_cut_at_every_save();
	test_a_host_that_keeps_none_refuses();
	test_another_devices_line_is_its_own_to_send();
	test_which_hosts_keep_messages();
	test_a_line_settles_once_every_keeping_device_holds_it();
	test_settling_while_a_client_is_answered();
	test_a_line_is_taken_over_from_a_writer_gone();
	test_a_holds_question_is_exact();
	test_seventy_devices();
	test_every_conversation_told_again();
	test_wants_past_one_row();
	CHECK(gives_seen > 0u && keys_left == 0u,
	      "a give by steps left its keys in the request, or no round gave any");
	test_lines_kept_by_the_verbs();
	test_a_voice_message_heard();
	test_a_line_sent_at_its_time();
	test_later_with_others();
	test_a_group_line_two_devices_sent();
	test_who_wrote_a_groups_lines();
	if (failures) {
		fprintf(stderr, "node messages_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("node messages_test: all %d checks passed\n", checks);
	return 0;
}
