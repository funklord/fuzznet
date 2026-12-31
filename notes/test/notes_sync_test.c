/* notes_sync_test -- two nodes' notes converging: an index, then only the
 * records a node lacks or holds older, admitted as any record is. sec 432.
 *
 * Two stores in one process over `persist/`'s seam in memory, each its own
 * table, and the "peer" is a function handing a request to the other store's
 * `fzn_notes_sync_answer` -- so a case can shrink a reply, push a record
 * nobody asked for, or answer with junk. The signer is a toy whose public key
 * is its secret. */

#include "../author.h"
#include "blob_stub.h"
/* A share of a thousand writers chains each, sec 2088. */
#define CHAIN_STUB_ISSUERS 1024u
#include "chain_stub.h"
#include "../purge.h"
#include "../received.h"
#include "../share.h"
#include "../sync.h"
#include "../../wire/bytes.h"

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
	fprintf(stderr, "  FAIL notes_sync_test.c:%d: %s\n", line, what);
}

#define CHECK(cond, what) check_at((cond) ? 1 : 0, __LINE__, what)

/* ---- a hash, a toy signer, randomness ----------------------------------- */

static void fnv(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len, uint8_t *out,
                size_t out_len)
{
	uint64_t h = 0xcbf29ce484222325ull;
	size_t i;

	for (i = 0; i < a_len; i++) {
		h ^= a[i];
		h *= 0x100000001b3ull;
	}
	for (i = 0; i < b_len; i++) {
		h ^= b[i];
		h *= 0x100000001b3ull;
	}
	for (i = 0; i < out_len; i++) {
		h ^= (uint64_t)i + 0x9e3779b97f4a7c15ull;
		h *= 0x100000001b3ull;
		out[i] = (uint8_t)(h >> 32);
	}
}

static int stub_hash(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
	(void)ctx;
	fnv(in, in_len, NULL, 0, out, out_len);
	return 1;
}

static const fzn_hash_ops_t HASH = { stub_hash, NULL };

static int toy_sign(void *ctx, uint8_t sig[FZN_SIG_LEN], const uint8_t *msg, size_t msg_len)
{
	fnv((const uint8_t *)ctx, FZN_PUBKEY_LEN, msg, msg_len, sig, FZN_SIG_LEN);
	return 1;
}

static int toy_verify(void *ctx, const uint8_t pubkey[FZN_PUBKEY_LEN], const uint8_t *msg,
                      size_t msg_len, const uint8_t sig[FZN_SIG_LEN])
{
	uint8_t want[FZN_SIG_LEN];

	(void)ctx;
	fnv(pubkey, FZN_PUBKEY_LEN, msg, msg_len, want, sizeof(want));
	return memcmp(want, sig, FZN_SIG_LEN) == 0;
}

static uint8_t KEY_A[FZN_PUBKEY_LEN], KEY_B[FZN_PUBKEY_LEN];

static uint64_t counter = 3;

static int counter_fill(void *ctx, uint8_t *out, size_t len)
{
	size_t i;

	(void)ctx;
	for (i = 0; i < len; i++)
		out[i] = (uint8_t)((counter * 131u + i * 7u) >> (i % 5u));
	counter++;
	return 1;
}

static const fzn_random_ops_t RNG = { counter_fill, NULL };

/* ---- persist over memory, one table per store --------------------------- */

#define MEM_ROWS 128u

struct row {
	int used;
	fzn_persist_slot_t slot;
	int has_subject;
	uint8_t subject[FZN_PUBKEY_LEN];
	/* Room for a shared note's row: a sharer and a claim key before the
	 * record. sec 437. */
	uint8_t bytes[FZN_PERSIST_HEAD_LEN + (2u * FZN_PUBKEY_LEN) + FZN_RECORD_MAX_LEN];
	size_t len;
	size_t chain; /* the next row in its bucket, one past its index; 0 none */
};

/* ITS OWN SIZE: MEM_ROWS for every case but a share of a thousand
 * writers, sec 2088, which lends both tables a larger room -- and its rows
 * found through buckets, since a walk of every row for every load made that
 * case take a minute. */
#define TABLE_BUCKETS 8192u

struct table {
	struct row *rows;
	size_t n;
	size_t bucket[TABLE_BUCKETS]; /* one past the first row's index; 0 none */
	size_t spare;                 /* where a free row is looked for first */
};

static size_t bucket_of(fzn_persist_slot_t slot, const uint8_t *subject)
{
	uint32_t h = 2166136261u ^ (uint32_t)slot;
	size_t i;

	for (i = 0; subject && i < FZN_PUBKEY_LEN; i++)
		h = (h ^ subject[i]) * 16777619u;
	return h % TABLE_BUCKETS;
}

static struct row *find(struct table *t, fzn_persist_slot_t slot, const uint8_t *subject)
{
	size_t i;

	for (i = t->bucket[bucket_of(slot, subject)]; i; i = t->rows[i - 1u].chain) {
		struct row *r = &t->rows[i - 1u];

		if (r->used && r->slot == slot && r->has_subject == (subject != NULL)
		    && (!subject || memcmp(r->subject, subject, FZN_PUBKEY_LEN) == 0))
			return r;
	}
	return NULL;
}

static void table_clear(struct table *t)
{
	memset(t->rows, 0, t->n * sizeof(*t->rows));
	memset(t->bucket, 0, sizeof(t->bucket));
	t->spare = 0;
}

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                    size_t cap, size_t *len)
{
	struct row *r = find((struct table *)ctx, slot, subject);

	if (!r || r->len > cap)
		return 0;
	memcpy(out, r->bytes, r->len);
	*len = r->len;
	return 1;
}

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                    const uint8_t *bytes, size_t len)
{
	struct table *t = (struct table *)ctx;
	struct row *r = find(t, slot, subject);
	size_t i;

	if (!r && len <= sizeof(r->bytes))
		for (i = 0; i < t->n; i++) {
			const size_t at = (t->spare + i) % t->n;

			if (!t->rows[at].used) {
				const size_t b = bucket_of(slot, subject);

				r = &t->rows[at];
				r->chain = t->bucket[b];
				t->bucket[b] = at + 1u;
				t->spare = at + 1u;
				break;
			}
		}
	if (!r || len > sizeof(r->bytes))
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
	struct table *t = (struct table *)ctx;
	size_t i, n = 0;

	for (i = 0; i < t->n; i++)
		if (t->rows[i].used && t->rows[i].slot == slot && t->rows[i].has_subject) {
			if (n == max)
				return 0;
			memcpy(out + (n * FZN_PUBKEY_LEN), t->rows[i].subject, FZN_PUBKEY_LEN);
			n++;
		}
	*count = n;
	return 1;
}

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	struct table *t = (struct table *)ctx;
	struct row *r = find(t, slot, subject);
	size_t *at;

	if (!r)
		return 1;
	/* OUT OF ITS BUCKET, then free. */
	for (at = &t->bucket[bucket_of(slot, subject)]; *at; at = &t->rows[*at - 1u].chain)
		if (&t->rows[*at - 1u] == r) {
			*at = r->chain;
			break;
		}
	r->used = 0;
	r->chain = 0;
	return 1;
}

/* A REMOVAL THAT FAILS FOR A NOTE while `refuse_note_removal` is set: the
 * erase after a purge's last answer, failing. */
static int refuse_note_removal;

static int remove_unless_note(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	if (refuse_note_removal && slot == FZN_PERSIST_NOTE)
		return 0;
	return mem_remove(ctx, slot, subject);
}

/* A WRAP KEY'S REMOVAL REFUSED, the next `refuse_wrap_removals` of them,
 * on B's store, sec 746. */
static int refuse_wrap_removals;

static int remove_unless_wrap(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	if (refuse_wrap_removals > 0 && slot == FZN_PERSIST_NOTE_WRAP) {
		refuse_wrap_removals--;
		return 0;
	}
	return mem_remove(ctx, slot, subject);
}

/* How many rows of `slot` a table holds. */
static size_t rows_of(const struct table *t, fzn_persist_slot_t slot)
{
	size_t i, n = 0;

	for (i = 0; i < t->n; i++)
		n += t->rows[i].used && t->rows[i].slot == slot;
	return n;
}

static struct row rows_a[MEM_ROWS], rows_b[MEM_ROWS];
static struct table table_a = { rows_a, MEM_ROWS, { 0 }, 0 }, table_b = { rows_b, MEM_ROWS, { 0 }, 0 };
static fzn_persist_ops_t ops_a = { mem_load, mem_save, mem_list, mem_remove, &table_a, NULL, NULL };
static fzn_persist_ops_t ops_b = { mem_load, mem_save, mem_list, mem_remove, &table_b, NULL, NULL };
static fzn_notes_store_t store_a, store_b;

/* ---- writing notes on A -------------------------------------------------- */

static fzn_notes_writer_t writers[2];
static fzn_notes_view_t view;
static fzn_sign_ops_t sign_a = { toy_verify, toy_sign, KEY_A };
static fzn_sign_ops_t sign_b = { toy_verify, toy_sign, KEY_B };

static fzn_notes_policy_t both(void)
{
	memcpy(writers[0].key, KEY_A, FZN_PUBKEY_LEN);
	memcpy(writers[1].key, KEY_B, FZN_PUBKEY_LEN);
	return fzn_notes_policy_writers(writers, 2u);
}

static fzn_notes_author_t author_on(fzn_notes_store_t *store, uint8_t *key, fzn_sign_ops_t *sign)
{
	fzn_notes_author_t a;

	memset(&a, 0, sizeof(a));
	a.store = store;
	a.view = &view;
	a.issuer = key;
	a.sign = sign;
	a.rng = &RNG;
	a.policy = both();
	blob_stub_attach(&a);
	chain_stub_attach(&a);
	return a;
}

static int write(fzn_notes_author_t *a, const char *title, uint8_t id[FZN_TREE_ID_LEN])
{
	static const uint8_t top[FZN_TREE_ID_LEN];
	fzn_note_t note;

	memset(&note, 0, sizeof(note));
	note.title = (const uint8_t *)title;
	note.title_len = strlen(title);
	return fzn_notes_create(a, top, FZN_NOTE_TYPE_NOTE, &note, 1u, id) == FZN_NOTES_OK;
}

/* A NOTE MADE TRASHED, as one a purge empties (sec 2023): a purge of a note
 * nobody trashed is one a change outlives, and erases nothing. */
static int write_trashed(fzn_notes_author_t *a, const char *title, uint8_t id[FZN_TREE_ID_LEN])
{
	static const uint8_t top[FZN_TREE_ID_LEN];
	fzn_note_t note;

	memset(&note, 0, sizeof(note));
	note.title = (const uint8_t *)title;
	note.title_len = strlen(title);
	note.flags = FZN_NOTE_FLAG_TRASHED;
	return fzn_notes_create(a, top, FZN_NOTE_TYPE_NOTE, &note, 1u, id) == FZN_NOTES_OK;
}

static size_t held(fzn_notes_store_t *store)
{
	static uint8_t keys[FZN_NOTES_MAX][FZN_PUBKEY_LEN];
	size_t n = 0;

	return fzn_notes_claims(store, keys, FZN_NOTES_MAX, &n) == FZN_NOTES_OK ? n : 0u;
}

static int title_is(fzn_notes_store_t *store, const uint8_t id[FZN_TREE_ID_LEN],
                    const uint8_t *writer, const char *title)
{
	uint8_t out[FZN_RECORD_MAX_LEN];
	size_t len = 0;
	fzn_record_t rec;
	fzn_tree_node_t node;
	const uint8_t *t;
	size_t t_len = 0;

	return fzn_notes_get(store, id, writer, out, sizeof(out), &len) == FZN_NOTES_OK
	       && fzn_record_open(out, len, &rec) == FZN_RECORD_OK
	       && fzn_tree_open(rec, &node) == FZN_TREE_OK
	       && (t = blob_stub_title(store, &node, &t_len)) != NULL && t_len == strlen(title)
	       && memcmp(t, title, t_len) == 0;
}

/* ---- the peer ------------------------------------------------------------ */

typedef struct peer {
	const fzn_notes_store_t *store;
	size_t cap;        /* below the puller's own, or 0 */
	int junk;          /* answer with nonsense */
	int quiet;         /* answer nothing */
	int push;          /* answer a records query with a record of `push_id` */
	uint8_t push_id[FZN_TREE_ID_LEN];
	unsigned asked;
	const uint8_t *sender; /* who the asker is, to the answering store */
} peer_t;

static int ask(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply,
               size_t reply_cap, size_t *reply_len)
{
	peer_t *p = (peer_t *)ctx;
	size_t cap = p->cap && p->cap < reply_cap ? p->cap : reply_cap;

	p->asked++;
	if (p->quiet)
		return 0;
	if (p->junk) {
		memset(reply, 0x02, 9u);
		*reply_len = 9u;
		return 1;
	}
	*reply_len = fzn_notes_sync_answer(p->store, both(), p->sender, 1u, request, request_len,
	                                   reply, cap);
	if (p->push && request_len >= 3u && request[1] == FZN_NOTES_SYNC_RECORDS_QUERY) {
		/* A RECORD NOBODY ASKED FOR, in place of what was. */
		uint8_t record[FZN_RECORD_MAX_LEN];
		size_t len = 0;

		if (fzn_notes_get(p->store, p->push_id, KEY_A, record, sizeof(record), &len)
		    == FZN_NOTES_OK) {
			reply[2] = 1u;
			reply[3] = (uint8_t)(len >> 8);
			reply[4] = (uint8_t)len;
			memcpy(reply + 5, record, len);
			*reply_len = 5u + len;
		}
	}
	return *reply_len > 0u;
}

/* THE WRAP KEYS a store lacks, asked of `from` as the node `as` (sec 520): a
 * member's server answers only a key it admits. */
static int wraps(const fzn_notes_store_t *to, peer_t *from, const uint8_t *as)
{
	const uint8_t *was = from->sender;
	fzn_notes_wrap_tally_t wt;
	int ok;

	from->sender = as;
	ok = fzn_notes_sync_wraps(to, ask, from, 0, &wt) == FZN_NOTES_SYNC_OK;
	from->sender = was;
	return ok;
}

/* ---- cases --------------------------------------------------------------- */

static void reset(void)
{
	table_clear(&table_a);
	table_clear(&table_b);
}

static void test_converge(void)
{
	fzn_notes_author_t a = author_on(&store_a, KEY_A, &sign_a);
	peer_t from_a = { &store_a, 0, 0, 0, 0, { 0 }, 0, NULL };
	peer_t from_b = { &store_b, 0, 0, 0, 0, { 0 }, 0, NULL };
	fzn_notes_sync_tally_t t;
	uint8_t one[FZN_TREE_ID_LEN], two[FZN_TREE_ID_LEN], three[FZN_TREE_ID_LEN];
	fzn_note_t with;

	reset();
	CHECK(write(&a, "one", one) && write(&a, "two", two) && write(&a, "three", three),
	      "fixture: three notes on A");
	CHECK(fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &from_a, &t) == FZN_NOTES_SYNC_OK
	              && t.offered == 3u && t.fetched == 3u && t.learned == 3u && t.refused == 0u
	              && held(&store_b) == 3u,
	      "B pulls A's three notes");
	CHECK(!title_is(&store_b, two, KEY_A, "two"),
	      "unreadable until its wrap key arrives, which is not in the records (sec 520)");
	CHECK(wraps(&store_b, &from_a, KEY_B) && title_is(&store_b, two, KEY_A, "two"),
	      "and holds them as A wrote them once it has");
	CHECK(fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &from_a, &t) == FZN_NOTES_SYNC_OK
	              && t.offered == 3u && t.fetched == 0u && t.learned == 0u,
	      "a second pull fetches nothing: the index says B is current");

	memset(&with, 0, sizeof(with));
	with.title = (const uint8_t *)"two, renamed";
	with.title_len = 12u;
	CHECK(fzn_notes_edit(&a, two, FZN_NOTES_EDIT_TITLE, &with, 0u, 0u, 2u) == FZN_NOTES_OK,
	      "fixture: A renames one");
	CHECK(fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &from_a, &t) == FZN_NOTES_SYNC_OK
	              && t.fetched == 1u && t.learned == 1u
	              && title_is(&store_b, two, KEY_A, "two, renamed"),
	      "after an edit, only the edited claim travels, under the wrap key B holds");
	CHECK(fzn_notes_sync_pull(&store_a, both(), &sign_a, ask, &from_b, &t) == FZN_NOTES_SYNC_OK
	              && t.offered == 3u && t.fetched == 0u,
	      "and A, pulling from B, finds nothing newer");

	CHECK(fzn_notes_sync_pull(&store_b, fzn_notes_policy_writers(writers + 1, 1u), &sign_b, ask,
	                          &from_a, &t)
	                      == FZN_NOTES_SYNC_OK
	              && t.learned == 0u,
	      "fixture: nothing to learn");
	reset();
	CHECK(write(&a, "one", one), "fixture: a note on A");
	CHECK(fzn_notes_sync_pull(&store_b, fzn_notes_policy_writers(writers + 1, 1u), &sign_b, ask,
	                          &from_a, &t)
	                      == FZN_NOTES_SYNC_OK
	              && t.fetched == 1u && t.refused == 1u && t.learned == 0u && held(&store_b) == 0u,
	      "a node B does not admit has its notes fetched and refused");
}

static void test_purge_rules(void)
{
	fzn_notes_author_t a = author_on(&store_a, KEY_A, &sign_a);
	peer_t from_a = { &store_a, 0, 0, 0, 0, { 0 }, 0, NULL };
	fzn_notes_sync_tally_t t;
	fzn_notes_writer_t ask_b;
	uint8_t x[FZN_TREE_ID_LEN], y[FZN_TREE_ID_LEN];
	int complete = 0;
	size_t erased = 0;
	fzn_note_t with;

	reset();
	memcpy(ask_b.key, KEY_B, FZN_PUBKEY_LEN);
	CHECK(write(&a, "x", x) && write(&a, "y", y), "fixture: two notes on A");
	CHECK(fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &from_a, &t) == FZN_NOTES_SYNC_OK
	              && held(&store_b) == 2u && wraps(&store_b, &from_a, KEY_B),
	      "fixture: B holds both, and their wrap keys");

	/* THE RESURRECTION: A purges x asking B; B consents and erases; A's
	 * next round must not hand x back. */
	CHECK(fzn_notes_purge_add(&store_a, x, fzn_notes_asking(&ask_b, 1u), 5u, &complete)
	                      == FZN_NOTES_OK
	              && !complete,
	      "fixture: A purges x, asking B");
	CHECK(fzn_notes_erase_note(&store_b, x, &erased) == FZN_NOTES_OK && erased == 1u,
	      "fixture: B consents and erases x");
	CHECK(fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &from_a, &t) == FZN_NOTES_SYNC_OK
	              && t.offered == 1u && held(&store_b) == 1u,
	      "A's index leaves out a note pending purge, so B does not take it back");

	/* AND THE PULLER'S SIDE: B is purging y, A edits it. */
	CHECK(fzn_notes_purge_add(&store_b, y, fzn_notes_asking(&ask_b, 1u), 6u, &complete)
	                      == FZN_NOTES_OK,
	      "fixture: B purges y");
	memset(&with, 0, sizeof(with));
	with.title = (const uint8_t *)"y again";
	with.title_len = 7u;
	CHECK(fzn_notes_edit(&a, y, FZN_NOTES_EDIT_TITLE, &with, 0u, 0u, 7u) == FZN_NOTES_OK,
	      "fixture: A edits y");
	/* A CHANGE THE EMPTYING NEVER SAW, sec 2023: taken, and the purge
	 * withdrawn, so the note is listed again rather than lost. */
	CHECK(fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &from_a, &t) == FZN_NOTES_SYNC_OK
	              && t.fetched == 1u && t.refused == 0u && t.learned == 1u
	              && title_is(&store_b, y, KEY_A, "y again") && !fzn_notes_purge_pending(&store_b, y),
	      "a version not trashed of a note this node is purging is taken, and the purge withdrawn");
	CHECK(fzn_notes_purge_add(&store_b, y, fzn_notes_asking(&ask_b, 1u), 8u, &complete) == FZN_NOTES_OK
	              && fzn_notes_edit(&a, y, 0u, NULL, FZN_NOTE_FLAG_TRASHED, 0u, 9u) == FZN_NOTES_OK,
	      "fixture: B purges y again, and A trashes it");
	CHECK(fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &from_a, &t) == FZN_NOTES_SYNC_OK
	              && t.fetched == 1u && t.refused == 1u && t.learned == 0u
	              && title_is(&store_b, y, KEY_A, "y again") && fzn_notes_purge_pending(&store_b, y),
	      "a trashed version of a note this node is purging is refused when it arrives");
}

static void test_peers_that_misbehave(void)
{
	fzn_notes_author_t a = author_on(&store_a, KEY_A, &sign_a);
	peer_t junk = { &store_a, 0, 1, 0, 0, { 0 }, 0, NULL };
	peer_t quiet = { &store_a, 0, 0, 1, 0, { 0 }, 0, NULL };
	peer_t pusher = { &store_a, 0, 0, 0, 1, { 0 }, 0, NULL };
	fzn_notes_sync_tally_t t;
	uint8_t one[FZN_TREE_ID_LEN], two[FZN_TREE_ID_LEN];
	peer_t from_a = { &store_a, 0, 0, 0, 0, { 0 }, 0, NULL };

	reset();
	CHECK(write(&a, "one", one) && write(&a, "two", two), "fixture: two notes on A");
	CHECK(fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &junk, &t) == FZN_NOTES_SYNC_SHAPE
	              && held(&store_b) == 0u,
	      "a peer answering nonsense is SHAPE, and nothing is taken");
	CHECK(fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &quiet, &t)
	              == FZN_NOTES_SYNC_NO_ANSWER,
	      "a peer answering nothing is no answer");
	/* B is given `one`, then asks for `two` and is pushed `one` instead. */
	CHECK(fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &from_a, &t) == FZN_NOTES_SYNC_OK
	              && fzn_notes_erase(&store_b, two, KEY_A) == FZN_NOTES_OK
	              && fzn_notes_erase(&store_b, one, KEY_A) == FZN_NOTES_OK,
	      "fixture: B empty again, its claims forgotten and nothing purged");
	memcpy(pusher.push_id, one, sizeof(one));
	CHECK(fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &pusher, &t) == FZN_NOTES_SYNC_OK
	              && t.refused == 0u,
	      "fixture: a record asked for is taken");
	CHECK(fzn_notes_erase(&store_b, two, KEY_A) == FZN_NOTES_OK, "fixture: B lacks two");
	CHECK(fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &pusher, &t) == FZN_NOTES_SYNC_OK
	              && t.fetched == 1u && t.refused == 1u
	              && !title_is(&store_b, two, KEY_A, "two"),
	      "a record the puller did not ask for is refused: a pull is not a push");
}

static void test_paging(void)
{
	fzn_notes_author_t a = author_on(&store_a, KEY_A, &sign_a);
	peer_t small = { &store_a, FZN_NOTES_SYNC_INDEX_HEAD_LEN + (2u * FZN_NOTES_SYNC_CLAIM_LEN),
		         0, 0, 0, { 0 }, 0, NULL };
	peer_t one_record = { &store_a, FZN_NOTES_SYNC_LIST_HEAD_LEN + 2u + 400u, 0, 0, 0, { 0 }, 0, NULL };
	fzn_notes_sync_tally_t t;
	uint8_t id[FZN_TREE_ID_LEN];
	char title[16];
	size_t i, rounds = 0;
	int ok = 1;

	reset();
	for (i = 0; i < 7u && ok; i++) {
		snprintf(title, sizeof(title), "note %zu", i);
		ok = write(&a, title, id);
	}
	CHECK(ok, "fixture: seven notes on A");
	/* AN INDEX OF TWO CLAIMS A PAGE: four pages, and every claim arrives. The
	 * records then come whole, at the puller's own reply size. */
	small.cap = FZN_NOTES_SYNC_INDEX_HEAD_LEN + (2u * FZN_NOTES_SYNC_CLAIM_LEN);
	CHECK(fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &small, &t) == FZN_NOTES_SYNC_OK
	              && t.offered == 7u && small.asked >= 4u,
	      "the index pages two claims at a time, every page asked for");
	/* RECORDS ONE AT A TIME: a batch arrives in part, and later rounds
	 * bring the rest. */
	reset();
	for (i = 0; i < 7u; i++) {
		snprintf(title, sizeof(title), "note %zu", i);
		(void)write(&a, title, id);
	}
	while (held(&store_b) < 7u && rounds++ < 10u)
		if (fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &one_record, &t)
		    != FZN_NOTES_SYNC_OK)
			break;
	CHECK(held(&store_b) == 7u && rounds > 1u && rounds <= 8u,
	      "a reply holding one record at a time converges over rounds");
}

/* A CHANGE THE EMPTYING NEVER SAW, sec 2023: a host asked to erase a note it
 * holds a version of that nothing trashed and nothing wrote over keeps it,
 * whichever side drives; the purging host is given the trash it holds, and
 * takes the change back, withdrawing its purge. */
static void test_purge_outlived(void)
{
	fzn_notes_author_t a = author_on(&store_a, KEY_A, &sign_a);
	fzn_notes_author_t b = author_on(&store_b, KEY_B, &sign_b);
	peer_t b_for_a = { &store_b, 0, 0, 0, 0, { 0 }, 0, KEY_A };
	peer_t a_for_b = { &store_a, 0, 0, 0, 0, { 0 }, 0, KEY_B };
	fzn_notes_sync_tally_t t;
	fzn_notes_purge_tally_t pt;
	fzn_notes_writer_t pin;
	uint8_t x[FZN_TREE_ID_LEN], u[FZN_TREE_ID_LEN], v[FZN_TREE_ID_LEN];
	int complete = 0;

	reset();
	memcpy(pin.key, KEY_B, FZN_PUBKEY_LEN);
	CHECK(write_trashed(&a, "x", x) && write_trashed(&a, "u", u)
	              && fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &a_for_b, &t) == FZN_NOTES_SYNC_OK
	              && held(&store_b) == 2u,
	      "fixture: x and u on A, trashed, and held by B");
	/* THE TRASH GIVEN while its purge waits: B must hold it to see that
	 * its own version was written over. */
	CHECK(write_trashed(&a, "v", v)
	              && fzn_notes_purge_add(&store_a, v, fzn_notes_asking(&pin, 1u), 9u, &complete) == FZN_NOTES_OK
	              && fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &a_for_b, &t) == FZN_NOTES_SYNC_OK
	              && t.learned == 1u && held(&store_b) == 3u,
	      "a trashed note pending purge is given to a sibling, as the trash it holds");
	CHECK(fzn_notes_edit(&b, x, 0u, NULL, 0u, FZN_NOTE_FLAG_TRASHED, 10u) == FZN_NOTES_OK
	              && fzn_notes_edit(&b, u, 0u, NULL, 0u, FZN_NOTE_FLAG_TRASHED, 10u) == FZN_NOTES_OK
	              && fzn_notes_purge_add(&store_a, x, fzn_notes_asking(&pin, 1u), 11u, &complete) == FZN_NOTES_OK
	              && fzn_notes_purge_add(&store_a, u, fzn_notes_asking(&pin, 1u), 11u, &complete) == FZN_NOTES_OK,
	      "fixture: B restores x and u, A empties its trash of them meanwhile");
	CHECK(fzn_notes_sync_purges(&store_a, both(), KEY_B, ask, &b_for_a, &pt) == FZN_NOTES_SYNC_OK
	              && pt.asked == 3u && pt.erased == 1u && pt.refused == 2u && pt.finished == 1u
	              && held(&store_b) == 4u && fzn_notes_purge_pending(&store_a, x),
	      "asked by A, B erases v and keeps the two it restored, answering not erased");
	CHECK(fzn_notes_sync_purges(&store_b, both(), KEY_A, ask, &a_for_b, &pt) == FZN_NOTES_SYNC_OK
	              && pt.taken == 0u && pt.declined == 2u && held(&store_b) == 4u,
	      "asked by its own pull, B declines the two it restored");
	CHECK(fzn_notes_sync_pull(&store_a, both(), &sign_a, ask, &b_for_a, &t) == FZN_NOTES_SYNC_OK
	              && !fzn_notes_purge_pending(&store_a, x) && !fzn_notes_purge_pending(&store_a, u)
	              && !fzn_notes_purged(&store_a, x),
	      "A takes B's restored versions, and withdraws both purges");
}

static void test_purge_conversation(void)
{
	fzn_notes_author_t a = author_on(&store_a, KEY_A, &sign_a);
	fzn_notes_author_t b = author_on(&store_b, KEY_B, &sign_b);
	/* A pulls from B: every request reaches B's store as from A. */
	peer_t b_for_a = { &store_b, 0, 0, 0, 0, { 0 }, 0, KEY_A };
	peer_t a_for_b = { &store_a, 0, 0, 0, 0, { 0 }, 0, KEY_B };
	peer_t stranger = { &store_b, 0, 0, 0, 0, { 0 }, 0, NULL };
	peer_t junk = { &store_b, 0, 1, 0, 0, { 0 }, 0, KEY_A };
	fzn_notes_sync_tally_t t;
	fzn_notes_purge_tally_t pt;
	fzn_notes_writer_t pin;
	uint8_t x[FZN_TREE_ID_LEN], y[FZN_TREE_ID_LEN], partners[4][FZN_PUBKEY_LEN];
	uint8_t stranger_key[FZN_PUBKEY_LEN];
	size_t n = 0;
	int complete = 0;

	reset();
	memset(stranger_key, 0x77, sizeof(stranger_key));
	stranger.sender = stranger_key;
	CHECK(write_trashed(&a, "x", x) && write_trashed(&b, "y", y), "fixture: x on A, y on B, trashed");
	CHECK(fzn_notes_sync_pull(&store_a, both(), &sign_a, ask, &b_for_a, &t) == FZN_NOTES_SYNC_OK
	              && fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &a_for_b, &t)
	                         == FZN_NOTES_SYNC_OK
	              && held(&store_a) == 2u && held(&store_b) == 2u,
	      "fixture: both hold both");
	CHECK(fzn_notes_partners(&store_b, partners, 4u, &n) == FZN_NOTES_OK && n == 1u
	              && memcmp(partners[0], KEY_A, FZN_PUBKEY_LEN) == 0,
	      "B recorded A, which pulled from it, as a partner");

	/* ---- A's purge, carried to B by A */
	memcpy(pin.key, KEY_B, FZN_PUBKEY_LEN);
	CHECK(fzn_notes_purge_add(&store_a, x, fzn_notes_asking(&pin, 1u), 9u, &complete)
	                      == FZN_NOTES_OK
	              && !complete,
	      "fixture: A purges x, pinning B");
	CHECK(fzn_notes_sync_purges(&store_a, both(), KEY_B, ask, &stranger, &pt) == FZN_NOTES_SYNC_OK
	              && pt.asked == 1u && pt.refused == 1u && pt.finished == 0u
	              && held(&store_b) == 2u && fzn_notes_purge_pending(&store_a, x),
	      "a node B does not admit is answered not erased, and the purge waits");
	CHECK(fzn_notes_sync_purges(&store_a, both(), KEY_B, ask, &b_for_a, &pt) == FZN_NOTES_SYNC_OK
	              && pt.asked == 1u && pt.erased == 1u && pt.finished == 1u
	              && held(&store_b) == 1u && held(&store_a) == 1u
	              && !fzn_notes_purge_pending(&store_a, x),
	      "B erases x for A, and A's purge completes and erases its own copy");

	/* FINISHED WHILE AWAITED, sec 636: another host's answer, awaited beside
	 * this one, completed the purge; this answer is passed over rather than
	 * failing on the store. */
	{
		static fzn_notes_purging_t g;
		uint8_t request[FZN_NOTES_SYNC_PURGE_ACK_LEN];
		uint8_t reply[FZN_NOTES_SYNC_LIST_HEAD_LEN + (FZN_NOTES_SYNC_PURGES_MAX * FZN_TREE_ID_LEN)];
		uint8_t z[FZN_TREE_ID_LEN];
		size_t request_len = 0, reply_len = 0, turns = 0;
		int done = 0;
		fzn_notes_sync_err_t err;

		memcpy(pin.key, KEY_B, FZN_PUBKEY_LEN);
		CHECK(write_trashed(&a, "z", z)
		              && fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &a_for_b, &t)
		                         == FZN_NOTES_SYNC_OK
		              && fzn_notes_purge_add(&store_a, z, fzn_notes_asking(&pin, 1u), 9u, &complete)
		                         == FZN_NOTES_OK,
		      "fixture: z on both, A purging it and pinning B");
		err = fzn_notes_sync_purges_begin(&g, &store_a, both(), KEY_B, request, sizeof(request),
		                                  &request_len, &done);
		CHECK(err == FZN_NOTES_SYNC_OK && !done
		              && fzn_notes_purge_finish(&store_a, z) == FZN_NOTES_OK,
		      "fixture: the purge asked of B, and finished meanwhile");
		while (err == FZN_NOTES_SYNC_OK && !done && turns++ < 16u) {
			reply_len = 0;
			(void)ask(&b_for_a, request, request_len, reply, sizeof(reply), &reply_len);
			err = fzn_notes_sync_purges_step(&g, reply, reply_len, request, sizeof(request),
			                                 &request_len, &done);
		}
		CHECK(err == FZN_NOTES_SYNC_OK && done && g.tally.erased == 1u
		              && g.tally.finished == 0u,
		      "an answer to a purge finished meanwhile failed the conversation, or finished it twice");
	}

	/* ---- B's purge, pinning its partner A, taken by A's pull */
	memcpy(pin.key, KEY_A, FZN_PUBKEY_LEN);
	CHECK(fzn_notes_purge_add(&store_b, y, fzn_notes_asking(&pin, 1u), 9u, &complete)
	                      == FZN_NOTES_OK,
	      "fixture: B purges y, pinning A");
	CHECK(fzn_notes_sync_purges(&store_a, fzn_notes_policy_writers(writers, 1u), KEY_B, ask,
	                            &b_for_a, &pt)
	                      == FZN_NOTES_SYNC_OK
	              && pt.taken == 0u && pt.declined == 1u && held(&store_a) == 1u,
	      "a host A does not admit has its purge declined, and A keeps y");
	CHECK(fzn_notes_sync_purges(&store_a, both(), KEY_B, ask, &b_for_a, &pt) == FZN_NOTES_SYNC_OK
	              && pt.taken == 1u && held(&store_a) == 0u && held(&store_b) == 0u
	              && !fzn_notes_purge_pending(&store_b, y),
	      "A takes B's purge through its own pull, and B's purge completes");
	CHECK(fzn_notes_sync_purges(&store_a, both(), KEY_B, ask, &b_for_a, &pt) == FZN_NOTES_SYNC_OK
	              && pt.asked == 0u && pt.taken == 0u,
	      "and a round with nothing pending asks nothing");

	/* ---- a store that cannot forget, and nonsense */
	{
		fzn_persist_ops_t no_remove = ops_b;
		fzn_notes_store_t fixed;
		peer_t fixed_for_a = { &fixed, 0, 0, 0, 0, { 0 }, 0, KEY_A };

		CHECK(write_trashed(&a, "z", x), "fixture: z on A, trashed");
		CHECK(fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &a_for_b, &t)
		              == FZN_NOTES_SYNC_OK,
		      "fixture: B holds z");
		memcpy(pin.key, KEY_B, FZN_PUBKEY_LEN);
		CHECK(fzn_notes_purge_add(&store_a, x, fzn_notes_asking(&pin, 1u), 9u, &complete)
		              == FZN_NOTES_OK,
		      "fixture: A purges z");
		no_remove.remove = NULL;
		CHECK(fzn_notes_store_init(&fixed, &no_remove, &HASH) == FZN_NOTES_OK
		              && fzn_notes_sync_purges(&store_a, both(), KEY_B, ask, &fixed_for_a, &pt)
		                         == FZN_NOTES_SYNC_OK
		              && pt.refused == 1u && fzn_notes_purge_pending(&store_a, x),
		      "a store that cannot forget answers not erased");
		CHECK(fzn_notes_sync_purges(&store_a, both(), KEY_B, ask, &junk, &pt)
		              == FZN_NOTES_SYNC_SHAPE,
		      "nonsense in answer is SHAPE");
	}

	/* ---- AN ERASE THAT FAILS AFTER THE LAST ANSWER, reported by
	 * fuzzypickles: B erases w for A and A records the answer, then A's own
	 * erase fails. Every pinned host has answered, so no question is owed;
	 * the next round must finish the purge anyway rather than hold w and its
	 * queue slot for good. */
	{
		static fzn_persist_ops_t flaky;
		static fzn_notes_store_t on_a;
		uint8_t w[FZN_TREE_ID_LEN];

		flaky = ops_a;
		flaky.remove = remove_unless_note;
		CHECK(fzn_notes_sync_purges(&store_a, both(), KEY_B, ask, &b_for_a, &pt)
		                      == FZN_NOTES_SYNC_OK
		              && !fzn_notes_purge_pending(&store_a, x),
		      "fixture: A's purge of z, which B could not forget, finished with B that can");
		CHECK(fzn_notes_store_init(&on_a, &flaky, &HASH) == FZN_NOTES_OK
		              && write_trashed(&a, "w", w)
		              && fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &a_for_b, &t)
		                         == FZN_NOTES_SYNC_OK,
		      "fixture: w on A and B");
		memcpy(pin.key, KEY_B, FZN_PUBKEY_LEN);
		refuse_note_removal = 1;
		CHECK(fzn_notes_purge_add(&on_a, w, fzn_notes_asking(&pin, 1u), 9u, &complete)
		                      == FZN_NOTES_OK
		              && fzn_notes_sync_purges(&on_a, both(), KEY_B, ask, &b_for_a, &pt)
		                         == FZN_NOTES_SYNC_STORE
		              && fzn_notes_purge_pending(&on_a, w),
		      "fixture: B erased w and A's own erase failed, the purge still queued");
		refuse_note_removal = 0;
		CHECK(fzn_notes_sync_purges(&on_a, both(), KEY_B, ask, &b_for_a, &pt)
		                      == FZN_NOTES_SYNC_OK
		              && pt.finished == 1u && pt.asked == 0u && !fzn_notes_purge_pending(&on_a, w),
		      "a purge every pinned host had answered was never finished after its erase "
		      "failed");
	}
}

/* ---- shares, sec 436 ------------------------------------------------------ */

static int write_under(fzn_notes_author_t *a, const uint8_t parent[FZN_TREE_ID_LEN],
                       const char *title, uint8_t id[FZN_TREE_ID_LEN])
{
	fzn_note_t note;

	memset(&note, 0, sizeof(note));
	note.title = (const uint8_t *)title;
	note.title_len = strlen(title);
	return fzn_notes_create(a, parent, FZN_NOTE_TYPE_NOTE, &note, 1u, id) == FZN_NOTES_OK;
}

static int has_id(const uint8_t (*ids)[FZN_TREE_ID_LEN], size_t n, const uint8_t *id)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (memcmp(ids[i], id, FZN_TREE_ID_LEN) == 0)
			return 1;
	return 0;
}

/* A contact's pull: answered by the scoped server over `scope`. */
typedef struct scoped_peer {
	const fzn_notes_store_t *store;
	const fzn_notes_sync_scope_t *scope;
} scoped_peer_t;

static int ask_scoped(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply,
                      size_t reply_cap, size_t *reply_len)
{
	scoped_peer_t *p = (scoped_peer_t *)ctx;

	*reply_len = fzn_notes_sync_answer_scoped(p->store, p->scope, request, request_len, reply,
	                                          reply_cap);
	return *reply_len > 0u;
}

static void test_share_table(void)
{
	uint8_t key_c[FZN_PUBKEY_LEN], f[FZN_TREE_ID_LEN], g[FZN_TREE_ID_LEN];
	uint8_t with[4][FZN_TREE_ID_LEN];
	fzn_notes_share_t all[4];
	fzn_cap_id_t one, two, plain;
	size_t n = 0, i;

	reset();
	memset(key_c, 0xc3, sizeof(key_c));
	memset(f, 0x11, sizeof(f));
	memset(g, 0x22, sizeof(g));
	CHECK(fzn_notes_share_capability(7u, 9u, &HASH, &one) == FZN_NOTES_OK
	              && fzn_notes_share_capability(7u, 9u, &HASH, &two) == FZN_NOTES_OK
	              && memcmp(one.b, two.b, FZN_CAP_ID_LEN) == 0,
	      "the share capability is one capability, whatever is shared");
	CHECK(fzn_service_capability(7u, 9u, NULL, 0, &HASH, &plain) == FZN_CHAIN_OK
	              && memcmp(one.b, plain.b, FZN_CAP_ID_LEN) != 0,
	      "and it is not the node's remote capability");
	CHECK(fzn_notes_share_capability(8u, 9u, &HASH, &two) == FZN_NOTES_OK
	              && memcmp(one.b, two.b, FZN_CAP_ID_LEN) != 0,
	      "nor another service's");

	CHECK(fzn_notes_share_add(&store_a, f, key_c, 5u) == FZN_NOTES_OK
	              && fzn_notes_share_add(&store_a, g, key_c, 6u) == FZN_NOTES_OK
	              && fzn_notes_share_add(&store_a, f, KEY_B, 7u) == FZN_NOTES_OK,
	      "two subtrees shared with C, one with B");
	CHECK(fzn_notes_share_add(&store_a, f, key_c, 99u) == FZN_NOTES_OK
	              && fzn_notes_share_list(&store_a, all, 4u, &n) == FZN_NOTES_OK && n == 3u,
	      "sharing again keeps one row");
	for (i = 0; i < n; i++)
		if (memcmp(all[i].subtree, f, FZN_TREE_ID_LEN) == 0
		    && memcmp(all[i].contact, key_c, FZN_PUBKEY_LEN) == 0)
			CHECK(all[i].shared_at_ms == 5u, "and keeps when it was shared");
	CHECK(fzn_notes_share_set_catch_up(&store_a, f, key_c, FZN_NOTES_SHARE_CATCH_UP_NO) == FZN_NOTES_OK
	              && fzn_notes_share_since(&store_a, f, key_c, 9u) == FZN_NOTES_OK
	              && fzn_notes_share_of(&store_a, f, key_c, &all[0]) == FZN_NOTES_OK && all[0].shared_at_ms == 5u
	              && fzn_notes_share_since(&store_a, f, key_c, 3u) == FZN_NOTES_OK
	              && fzn_notes_share_of(&store_a, f, key_c, &all[0]) == FZN_NOTES_OK && all[0].shared_at_ms == 3u
	              && all[0].catch_up == FZN_NOTES_SHARE_CATCH_UP_NO
	              && fzn_notes_share_since(&store_a, g, KEY_B, 3u) == FZN_NOTES_ERR_ABSENT,
	      "a share's time is set back to when another device made it, never on, and nothing else of it");
	CHECK(fzn_notes_share_with(&store_a, key_c, with, 4u, &n) == FZN_NOTES_OK && n == 2u
	              && has_id((const uint8_t (*)[FZN_TREE_ID_LEN])with, n, f)
	              && has_id((const uint8_t (*)[FZN_TREE_ID_LEN])with, n, g),
	      "C is shared both");
	CHECK(fzn_notes_share_with(&store_a, KEY_A, with, 4u, &n) == FZN_NOTES_OK && n == 0u,
	      "and a key shared nothing has nothing");
	CHECK(fzn_notes_share_remove(&store_a, g, key_c) == FZN_NOTES_OK
	              && fzn_notes_share_with(&store_a, key_c, with, 4u, &n) == FZN_NOTES_OK
	              && n == 1u && memcmp(with[0], f, FZN_TREE_ID_LEN) == 0,
	      "unsharing one subtree leaves the other");
	CHECK(fzn_notes_share_remove(&store_a, g, key_c) == FZN_NOTES_ERR_ABSENT,
	      "unsharing it again is ABSENT");

	/* A ROW FILED UNDER ANOTHER PAIR'S KEY is a share nobody made: copy B's
	 * row under a key of its own and it must not be listed. */
	{
		struct row *r = NULL;
		uint8_t subject[FZN_PUBKEY_LEN];

		for (i = 0; i < table_a.n; i++)
			if (table_a.rows[i].used && table_a.rows[i].slot == FZN_PERSIST_NOTE_SHARE
			    && table_a.rows[i].len > FZN_PERSIST_HEAD_LEN + FZN_TREE_ID_LEN
			    && memcmp(table_a.rows[i].bytes + FZN_PERSIST_HEAD_LEN + FZN_TREE_ID_LEN,
			              KEY_B, FZN_PUBKEY_LEN) == 0)
				r = &table_a.rows[i];
		memset(subject, 0x5a, sizeof(subject));
		CHECK(r && mem_save(&table_a, FZN_PERSIST_NOTE_SHARE, subject, r->bytes, r->len),
		      "fixture: B's row copied under another key");
		CHECK(fzn_notes_share_list(&store_a, all, 4u, &n) == FZN_NOTES_OK && n == 2u,
		      "and the copy is not a share");
	}
}

/* PAST THE 1024 A TABLE HELD, sec 958: 1100 subtrees shared with one
 * contact, in a store of its own sized for small rows -- each taken, listed
 * and shared with it, and all taken back when it is forgotten. */
#define MANY_SHARES 1100u

static struct small_row {
	int used;
	uint8_t subject[FZN_PUBKEY_LEN];
	uint8_t bytes[128];
	size_t len;
} small_rows[MANY_SHARES + 8u];

static struct small_row *small_find(const uint8_t *subject, int make)
{
	size_t i;
	struct small_row *free_one = NULL;

	for (i = 0; i < sizeof(small_rows) / sizeof(small_rows[0]); i++) {
		if (!small_rows[i].used) {
			if (!free_one)
				free_one = &small_rows[i];
			continue;
		}
		if (memcmp(small_rows[i].subject, subject, FZN_PUBKEY_LEN) == 0)
			return &small_rows[i];
	}
	if (!make || !free_one)
		return NULL;
	free_one->used = 1;
	memcpy(free_one->subject, subject, FZN_PUBKEY_LEN);
	return free_one;
}

static int small_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                      size_t cap, size_t *len)
{
	struct small_row *r = slot == FZN_PERSIST_NOTE_SHARE && subject ? small_find(subject, 0) : NULL;

	(void)ctx;
	if (!r || r->len > cap)
		return 0;
	memcpy(out, r->bytes, r->len);
	*len = r->len;
	return 1;
}

static int small_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                      const uint8_t *bytes, size_t len)
{
	struct small_row *r = slot == FZN_PERSIST_NOTE_SHARE && subject && len <= 128u
	                              ? small_find(subject, 1)
	                              : NULL;

	(void)ctx;
	if (!r)
		return 0;
	memcpy(r->bytes, bytes, len);
	r->len = len;
	return 1;
}

static int small_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max,
                      size_t *count)
{
	size_t i, n = 0;

	(void)ctx;
	for (i = 0; i < sizeof(small_rows) / sizeof(small_rows[0]); i++)
		if (slot == FZN_PERSIST_NOTE_SHARE && small_rows[i].used) {
			if (n == max)
				return 0;
			memcpy(out + n * FZN_PUBKEY_LEN, small_rows[i].subject, FZN_PUBKEY_LEN);
			n++;
		}
	*count = n;
	return 1;
}

static int small_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	struct small_row *r = slot == FZN_PERSIST_NOTE_SHARE && subject ? small_find(subject, 0) : NULL;

	(void)ctx;
	if (r)
		memset(r, 0, sizeof(*r));
	return 1;
}

static void test_many_shares(void)
{
	static fzn_persist_ops_t small_ops = { small_load, small_save, small_list, small_remove,
		                               NULL, NULL, NULL };
	static fzn_notes_share_t *all;
	static uint8_t with[MANY_SHARES + 8u][FZN_TREE_ID_LEN];
	fzn_notes_store_t big = store_a;
	uint8_t contact[FZN_PUBKEY_LEN], subtree[FZN_TREE_ID_LEN];
	size_t i, refused = 0, room = 0, n = 0, removed = 0;

#ifdef FZN_NOTES_SHARES_MAX
	return; /* a `small` build keeps its bound, tested in the table above */
#endif
	memset(small_rows, 0, sizeof(small_rows));
	big.ops = &small_ops;
	memset(contact, 0xc5, sizeof(contact));
	for (i = 0; i < MANY_SHARES; i++) {
		memset(subtree, 0x31, sizeof(subtree));
		memcpy(subtree, &i, sizeof(i));
		refused += fzn_notes_share_add(&big, subtree, contact, 1000u + i) != FZN_NOTES_OK;
	}
	CHECK(refused == 0u && fzn_notes_share_all(&big, &all, &room, &n) == FZN_NOTES_OK
	              && n == MANY_SHARES,
	      "a share past 1024 was refused, or not listed");
	CHECK(fzn_notes_share_with(&big, contact, with, MANY_SHARES + 8u, &n) == FZN_NOTES_OK
	              && n == MANY_SHARES,
	      "a contact was not shared every subtree past 1024");
	CHECK(fzn_notes_share_forget(&big, contact, &removed) == FZN_NOTES_OK
	              && removed == MANY_SHARES
	              && fzn_notes_share_all(&big, &all, &room, &n) == FZN_NOTES_OK && n == 0u,
	      "forgetting the contact did not take every share past 1024");
	free(all);
	all = NULL;
}

static void test_share_scope(void)
{
	fzn_notes_author_t a = author_on(&store_a, KEY_A, &sign_a);
	uint8_t f[FZN_TREE_ID_LEN], g[FZN_TREE_ID_LEN], h[FZN_TREE_ID_LEN], o[FZN_TREE_ID_LEN];
	uint8_t under_o[FZN_TREE_ID_LEN];
	static uint8_t reach[FZN_NOTES_MAX][FZN_TREE_ID_LEN];
	uint8_t seeds[2][FZN_TREE_ID_LEN];
	static uint8_t keys[FZN_NOTES_MAX][FZN_PUBKEY_LEN];
	uint8_t request[FZN_NOTES_SYNC_LIST_HEAD_LEN + (5u * FZN_PUBKEY_LEN)];
	static uint8_t reply[FZN_NOTES_SYNC_REPLY_MAX];
	uint8_t purge[FZN_NOTES_SYNC_PURGE_LEN];
	uint8_t partners[4][FZN_PUBKEY_LEN];
	fzn_notes_sync_scope_t scope = { 0 };
	scoped_peer_t from_a = { &store_a, &scope };
	fzn_notes_sync_tally_t t;
	fzn_notes_wrap_tally_t wt;
	size_t n = 0, i;

	reset();
	CHECK(write(&a, "folder", f) && write_under(&a, f, "child", g)
	              && write_under(&a, g, "grandchild", h) && write(&a, "other", o)
	              && write_under(&a, o, "under other", under_o),
	      "fixture: F above G above H, and O beside F with a note of its own");
	CHECK(fzn_notes_view_load(&store_a, &view) == FZN_NOTES_OK, "fixture: A's view");
	memcpy(seeds[0], f, FZN_TREE_ID_LEN);
	n = fzn_notes_share_reach(&view, (const uint8_t (*)[FZN_TREE_ID_LEN])seeds, 1u, reach,
	                          FZN_NOTES_MAX);
	CHECK(n == 3u && has_id((const uint8_t (*)[FZN_TREE_ID_LEN])reach, n, f)
	              && has_id((const uint8_t (*)[FZN_TREE_ID_LEN])reach, n, g)
	              && has_id((const uint8_t (*)[FZN_TREE_ID_LEN])reach, n, h),
	      "a share of F reaches F, G and H");
	CHECK(!has_id((const uint8_t (*)[FZN_TREE_ID_LEN])reach, n, o)
	              && !has_id((const uint8_t (*)[FZN_TREE_ID_LEN])reach, n, under_o),
	      "and not O, or what is under it");
	/* BOTH WAYS ROUND: claims lie in parent order, so a walk that runs past its
	 * parent's children meets the other tree from whichever sorts first. */
	memcpy(seeds[0], o, FZN_TREE_ID_LEN);
	n = fzn_notes_share_reach(&view, (const uint8_t (*)[FZN_TREE_ID_LEN])seeds, 1u, reach,
	                          FZN_NOTES_MAX);
	CHECK(n == 2u && has_id((const uint8_t (*)[FZN_TREE_ID_LEN])reach, n, under_o),
	      "a share of O reaches O and its note, and nothing of F");
	memcpy(seeds[0], g, FZN_TREE_ID_LEN);
	memcpy(seeds[1], f, FZN_TREE_ID_LEN);
	CHECK(fzn_notes_share_reach(&view, (const uint8_t (*)[FZN_TREE_ID_LEN])seeds, 2u, reach,
	                            FZN_NOTES_MAX)
	              == 3u,
	      "two shares, one inside the other, reach each note once");
	n = fzn_notes_share_reach(&view, (const uint8_t (*)[FZN_TREE_ID_LEN])seeds, 1u, reach,
	                          FZN_NOTES_MAX);
	CHECK(n == 2u && !has_id((const uint8_t (*)[FZN_TREE_ID_LEN])reach, n, f),
	      "a share of G reaches G and H, not its parent");
	CHECK(fzn_notes_share_reach(&view, (const uint8_t (*)[FZN_TREE_ID_LEN])seeds, 1u, reach, 1u)
	              == 1u,
	      "and no more than the room given");

	/* THE CONTACT PULLS the scope of G and nothing else. */
	scope.ids = (const uint8_t (*)[FZN_TREE_ID_LEN])reach;
	scope.floor_ms = NULL;
	scope.count = n;
	CHECK(fzn_notes_sync_pull(&store_b, both(), &sign_b, ask_scoped, &from_a, &t)
	                      == FZN_NOTES_SYNC_OK
	              && t.offered == 2u && t.learned == 2u && held(&store_b) == 2u
	              && fzn_notes_sync_wraps(&store_b, ask_scoped, &from_a, 0, &wt)
	                         == FZN_NOTES_SYNC_OK
	              && wt.taken == 2u
	              && title_is(&store_b, g, KEY_A, "child")
	              && title_is(&store_b, h, KEY_A, "grandchild"),
	      "a contact pulling a share of G gets G and H");
	CHECK(!title_is(&store_b, f, KEY_A, "folder") && !title_is(&store_b, o, KEY_A, "other"),
	      "and neither F nor O");
	/* A KEY OUT OF SCOPE, asked by id, is not given: knowing a note's id is
	 * not being shared it. sec 520. */
	{
		uint8_t q[FZN_NOTES_SYNC_LIST_HEAD_LEN + FZN_TREE_ID_LEN];
		uint8_t out[FZN_NOTES_SYNC_WRAPS_REPLY_MAX];
		size_t out_len = 0;

		q[0] = FZN_CMD_NOTES;
		q[1] = FZN_NOTES_SYNC_WRAPS_QUERY;
		q[2] = 1u;
		memcpy(q + FZN_NOTES_SYNC_LIST_HEAD_LEN, f, FZN_TREE_ID_LEN);
		CHECK(ask_scoped(&from_a, q, sizeof(q), out, sizeof(out), &out_len)
		              && out_len == FZN_NOTES_SYNC_LIST_HEAD_LEN && out[2] == 0u,
		      "a contact asking F's wrap key by its id is given none");
	}

	/* ASKED BY KEY for every claim A holds, it still answers the scope's. */
	CHECK(fzn_notes_claims(&store_a, keys, FZN_NOTES_MAX, &n) == FZN_NOTES_OK && n == 5u,
	      "fixture: A's five claim keys");
	request[0] = FZN_CMD_NOTES;
	request[1] = FZN_NOTES_SYNC_RECORDS_QUERY;
	request[2] = 5u;
	for (i = 0; i < 5u; i++)
		memcpy(request + FZN_NOTES_SYNC_LIST_HEAD_LEN + (i * FZN_PUBKEY_LEN), keys[i],
		       FZN_PUBKEY_LEN);
	CHECK(fzn_notes_sync_answer_scoped(&store_a, &scope, request, sizeof(request), reply,
	                                   sizeof(reply))
	                      > 0u
	              && reply[2] == 2u,
	      "a records query naming every key is answered with the two shared");
	scope.count = 0;
	CHECK(fzn_notes_sync_answer_scoped(&store_a, &scope, request, sizeof(request), reply,
	                                   sizeof(reply))
	                      > 0u
	              && reply[2] == 0u,
	      "and an empty scope answers none");

	purge[0] = FZN_CMD_NOTES;
	purge[1] = FZN_NOTES_SYNC_PURGE;
	memcpy(purge + 2, g, FZN_TREE_ID_LEN);
	scope.count = 2u;
	CHECK(fzn_notes_sync_answer_scoped(&store_a, &scope, purge, sizeof(purge), reply,
	                                   sizeof(reply))
	              == 0u,
	      "a contact's PURGE is not answered");
	CHECK(fzn_notes_partners(&store_a, partners, 4u, &n) == FZN_NOTES_OK && n == 0u,
	      "and a contact's pull made it no partner");
}

/* ---- a share received, sec 437 ------------------------------------------ */

/* A sharer that names only A as a writer, whatever else it serves. */
static int ask_liar(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply,
                    size_t reply_cap, size_t *reply_len)
{
	if (request_len == FZN_NOTES_SYNC_WRITERS_QUERY_LEN
	    && request[1] == FZN_NOTES_SYNC_WRITERS_QUERY
	    && reply_cap >= FZN_NOTES_SYNC_WRITERS_HEAD_LEN + FZN_PUBKEY_LEN) {
		memset(reply, 0, FZN_NOTES_SYNC_WRITERS_HEAD_LEN);
		reply[0] = FZN_CMD_NOTES;
		reply[1] = FZN_NOTES_SYNC_WRITERS;
		reply[5] = 1u;  /* one writer in all */
		reply[11] = 1u; /* and here */
		memcpy(reply + FZN_NOTES_SYNC_WRITERS_HEAD_LEN, KEY_A, FZN_PUBKEY_LEN);
		*reply_len = FZN_NOTES_SYNC_WRITERS_HEAD_LEN + FZN_PUBKEY_LEN;
		return 1;
	}
	return ask_scoped(ctx, request, request_len, reply, reply_cap, reply_len);
}

/* A sharer whose writers answer is `junk_len` bytes of nonsense, its total,
 * first and count `junk_total`, `junk_from` and `junk_count` when the count
 * is set. */
static size_t junk_len;
static int junk_count = -1;
static uint32_t junk_total, junk_from;

static int ask_junk(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply,
                    size_t reply_cap, size_t *reply_len)
{
	/* ONLY THE WRITERS ANSWER IS JUNK: the rest is the honest sharer's,
	 * so a refusal is the writers check's and nothing after it. */
	if (ctx && !(request_len == FZN_NOTES_SYNC_WRITERS_QUERY_LEN
	             && request[1] == FZN_NOTES_SYNC_WRITERS_QUERY))
		return ask_scoped(ctx, request, request_len, reply, reply_cap, reply_len);
	if (reply_cap < junk_len)
		return 0;
	reply[0] = FZN_CMD_NOTES;
	reply[1] = FZN_NOTES_SYNC_WRITERS;
	memset(reply + 2, 0x41, junk_len - 2u);
	if (junk_count >= 0 && junk_len >= FZN_NOTES_SYNC_WRITERS_HEAD_LEN) {
		fzn_put_be32(reply + 2, junk_total);
		fzn_put_be32(reply + 6, junk_from);
		reply[10] = (uint8_t)((unsigned)junk_count >> 8);
		reply[11] = (uint8_t)junk_count;
	}
	*reply_len = junk_len;
	return 1;
}

/* A FLOOR IN THE SCOPE, sec 655: a record issued before its note's floor
 * is not served -- what a group share that does not catch up a later
 * member gives it -- and a note with none is served whole. */
static void test_share_scope_floor(void)
{
	fzn_notes_author_t a = author_on(&store_a, KEY_A, &sign_a);
	uint8_t g[FZN_TREE_ID_LEN], h[FZN_TREE_ID_LEN];
	static uint8_t reach[FZN_NOTES_MAX][FZN_TREE_ID_LEN];
	static uint64_t floors[FZN_NOTES_MAX];
	fzn_notes_sync_scope_t scope = { 0 };
	scoped_peer_t from_a = { &store_a, &scope };
	static uint8_t record[FZN_RECORD_MAX_LEN];
	fzn_notes_sync_tally_t t;
	size_t n, i, len = 0;

	reset();
	CHECK(write(&a, "child", g) && write_under(&a, g, "grandchild", h),
	      "fixture: G above H");
	CHECK(fzn_notes_view_load(&store_a, &view) == FZN_NOTES_OK, "fixture: A's view");
	n = fzn_notes_share_reach(&view, (const uint8_t (*)[FZN_TREE_ID_LEN])&g, 1u, reach,
	                          FZN_NOTES_MAX);
	CHECK(n == 2u, "fixture: a share of G reaches G and H");
	/* G FLOORED PAST ITS RECORD, H NOT. */
	for (i = 0; i < n; i++)
		floors[i] = memcmp(reach[i], g, FZN_TREE_ID_LEN) == 0 ? UINT64_MAX : 0u;
	scope.ids = (const uint8_t (*)[FZN_TREE_ID_LEN])reach;
	scope.count = n;
	scope.floor_ms = floors;
	CHECK(fzn_notes_sync_pull(&store_b, both(), &sign_b, ask_scoped, &from_a, &t)
	                      == FZN_NOTES_SYNC_OK
	              && t.offered == 1u && t.learned == 1u && held(&store_b) == 1u
	              && fzn_notes_get(&store_b, h, KEY_A, record, sizeof(record), &len)
	                         == FZN_NOTES_OK,
	      "a floored scope served H, whose note has no floor");
	CHECK(fzn_notes_get(&store_b, g, KEY_A, record, sizeof(record), &len) != FZN_NOTES_OK,
	      "and not G, whose record is older than its floor");
}

/* THE BOUND OF A SHARER'S TREE, sec 945: a ceiling says "well under it" without reading
 * a row, and the rows decide at the bound, either way. */
static void test_received_bound(void)
{
	fzn_notes_author_t a = author_on(&store_a, KEY_A, &sign_a);
	uint8_t ids[6][FZN_TREE_ID_LEN];
	static uint8_t record[FZN_RECORD_MAX_LEN];
	fzn_notes_received_t seam, other_seam;
	fzn_persist_ops_t seam_ops, other_ops;
	fzn_notes_store_t tree, other;
	size_t i, len = 0;

	reset();
	for (i = 0; i < 6u; i++)
		CHECK(write(&a, "note", ids[i]), "fixture: a note on A");
	CHECK(fzn_notes_received_ops(&seam, &ops_b, &HASH, KEY_A, &seam_ops) == FZN_NOTES_OK
	              && fzn_notes_store_init(&tree, &seam_ops, &HASH) == FZN_NOTES_OK
	              && fzn_notes_received_ops(&other_seam, &ops_b, &HASH, KEY_B, &other_ops)
	                         == FZN_NOTES_OK
	              && fzn_notes_store_init(&other, &other_ops, &HASH) == FZN_NOTES_OK,
	      "fixture: two sharers' trees over one store");
	tree.at_most = fzn_notes_received_at_most;
	tree.at_most_ctx = &seam;
	tree.bound = 3u;
	for (i = 0; i < 3u; i++) {
		CHECK(fzn_notes_get(&store_a, ids[i], KEY_A, record, sizeof(record), &len) == FZN_NOTES_OK
		              && fzn_notes_put(&tree, record, len, both(), &sign_b, NULL, NULL)
		                         == FZN_NOTES_OK,
		      "a tree takes a note under its bound");
	}
	CHECK(fzn_notes_get(&store_a, ids[3], KEY_A, record, sizeof(record), &len) == FZN_NOTES_OK
	              && fzn_notes_put(&tree, record, len, both(), &sign_b, NULL, NULL)
	                         == FZN_NOTES_ERR_FULL,
	      "and not past it, though the seam counted before those were written");
	/* ANOTHER SHARER'S WRITES RAISE THE CEILING, and take no room in this tree. */
	for (i = 3u; i < 6u; i++)
		CHECK(fzn_notes_get(&store_a, ids[i], KEY_A, record, sizeof(record), &len)
		                      == FZN_NOTES_OK
		              && fzn_notes_put(&other, record, len, both(), &sign_b, NULL, NULL)
		                         == FZN_NOTES_OK,
		      "fixture: rows in another sharer's tree");
	tree.bound = 4u;
	CHECK(fzn_notes_get(&store_a, ids[3], KEY_A, record, sizeof(record), &len) == FZN_NOTES_OK
	              && fzn_notes_put(&tree, record, len, both(), &sign_b, NULL, NULL) == FZN_NOTES_OK,
	      "a ceiling at the bound is no refusal: the rows decide");
}

static void test_received(void)
{
	fzn_notes_author_t a = author_on(&store_a, KEY_A, &sign_a);
	fzn_notes_author_t b_on_a = author_on(&store_a, KEY_B, &sign_b);
	uint8_t f[FZN_TREE_ID_LEN], g[FZN_TREE_ID_LEN], h[FZN_TREE_ID_LEN], o[FZN_TREE_ID_LEN];
	uint8_t by_b[FZN_TREE_ID_LEN];
	static uint8_t reach[FZN_NOTES_MAX][FZN_TREE_ID_LEN];
	uint8_t seed[1][FZN_TREE_ID_LEN];
	fzn_notes_sync_scope_t scope = { 0 };
	scoped_peer_t from_a = { &store_a, &scope };
	fzn_notes_received_t seam, other_seam;
	fzn_persist_ops_t seam_ops, other_ops;
	fzn_notes_store_t from_alice, from_bob;
	fzn_notes_sync_tally_t t;
	fzn_notes_wrap_tally_t wt;
	const fzn_tree_node_t *top[8];
	size_t n = 0, i, removed = 0;
	int cut = 0;

	reset();
	CHECK(write(&a, "folder", f) && write_under(&a, f, "child", g)
	              && write_under(&a, g, "grandchild", h) && write(&a, "other", o)
	              && write_under(&b_on_a, g, "by b", by_b),
	      "fixture: on A, F above G above H, O beside F, and B's note under G");
	CHECK(fzn_notes_view_load(&store_a, &view) == FZN_NOTES_OK, "fixture: A's view");
	memcpy(seed[0], g, FZN_TREE_ID_LEN);
	scope.ids = (const uint8_t (*)[FZN_TREE_ID_LEN])reach;
	scope.floor_ms = NULL;
	scope.count = fzn_notes_share_reach(&view, (const uint8_t (*)[FZN_TREE_ID_LEN])seed, 1u,
	                                    reach, FZN_NOTES_MAX);
	CHECK(scope.count == 3u, "fixture: a share of G reaches G, H and B's note");

	CHECK(fzn_notes_received_ops(&seam, &ops_b, &HASH, KEY_A, &seam_ops) == FZN_NOTES_OK
	              && fzn_notes_store_init(&from_alice, &seam_ops, &HASH) == FZN_NOTES_OK
	              && fzn_notes_received_ops(&other_seam, &ops_b, &HASH, KEY_B, &other_ops)
	                         == FZN_NOTES_OK
	              && fzn_notes_store_init(&from_bob, &other_ops, &HASH) == FZN_NOTES_OK,
	      "B opens A's tree and another sharer's over its own store");
	CHECK(fzn_notes_received_ops(&seam, NULL, &HASH, KEY_A, &seam_ops)
	              == FZN_NOTES_ERR_MALFORMED,
	      "and a seam over nothing is refused");
	CHECK(fzn_notes_received_ops(&seam, &ops_b, &HASH, KEY_A, &seam_ops) == FZN_NOTES_OK,
	      "fixture: the seam again");

	CHECK(fzn_notes_sync_pull_shared(&from_alice, &sign_b, ask_scoped, &from_a, &t)
	                      == FZN_NOTES_SYNC_OK
	              && t.learned == 3u && t.refused == 0u && held(&from_alice) == 3u
	              && fzn_notes_sync_wraps(&from_alice, ask_scoped, &from_a, 0, &wt)
	                         == FZN_NOTES_SYNC_OK
	              && wt.taken == 3u,
	      "B pulls what A shared, both writers' notes, into A's tree, and their wrap keys");
	CHECK(title_is(&from_alice, h, KEY_A, "grandchild")
	              && title_is(&from_alice, by_b, KEY_B, "by b"),
	      "and holds them as they were written");
	CHECK(held(&store_b) == 0u, "while B's own tree holds none of them");
	CHECK(held(&from_bob) == 0u, "nor does another sharer's");

	/* THE SHARED TOP SURFACES IN A'S TREE, not in B's own. */
	CHECK(fzn_notes_view_load(&from_alice, &view) == FZN_NOTES_OK
	              && fzn_notes_top_level(&view, top, 8u, &n, &cut) == FZN_NOTES_OK && n == 3u,
	      "the view's top level is the wrong question: every shared note is unreachable");
	n = fzn_notes_received_roots(&view, top, 8u);
	CHECK(n == 1u && memcmp(top[0]->id, g, FZN_TREE_ID_LEN) == 0,
	      "the shared subtree's root is the one root of A's tree on B");
	CHECK(fzn_notes_received_roots(&view, top, 0u) == 0u, "and no more than the room given");

	/* A SECOND PULL is current. */
	CHECK(fzn_notes_sync_pull_shared(&from_alice, &sign_b, ask_scoped, &from_a, &t)
	                      == FZN_NOTES_SYNC_OK
	              && t.fetched == 0u,
	      "a second pull fetches nothing");
	/* BY STEPS, sec 636: no answer ends the pull, and a step after it is
	 * refused. */
	{
		static fzn_notes_pulling_t pull;
		static uint8_t req[FZN_NOTES_SYNC_PULL_REQUEST_MAX];
		size_t req_len = 0;
		int done = 0;

		CHECK(fzn_notes_sync_pull_shared_begin(&pull, &from_alice, &sign_b, req, sizeof(req),
		                                       &req_len, &done) == FZN_NOTES_SYNC_OK
		              && !done && req_len == FZN_NOTES_SYNC_WRITERS_QUERY_LEN
		              && fzn_notes_sync_pull_step(&pull, NULL, 0, req, sizeof(req), &req_len,
		                                          &done) == FZN_NOTES_SYNC_NO_ANSWER
		              && done
		              && fzn_notes_sync_pull_step(&pull, req, 4, req, sizeof(req), &req_len,
		                                          &done) == FZN_NOTES_SYNC_MALFORMED,
		      "a shared pull with no answer did not end, refusing a step after");
	}

	/* EACH WRITER ONCE: A wrote two of the three, B one. */
	{
		uint8_t q[FZN_NOTES_SYNC_WRITERS_QUERY_LEN] = { FZN_CMD_NOTES,
			                                       FZN_NOTES_SYNC_WRITERS_QUERY };
		static uint8_t out[FZN_NOTES_SYNC_REPLY_MAX];

		CHECK(fzn_notes_sync_answer_scoped(&store_a, &scope, q, sizeof(q), out, sizeof(out))
		                      == FZN_NOTES_SYNC_WRITERS_HEAD_LEN + (2u * FZN_PUBKEY_LEN)
		              && fzn_get_be32(out + 2) == 2u && out[11] == 2u,
		      "the sharer names its two writers, each once");
		CHECK(fzn_notes_sync_answer(&store_a, both(), KEY_B, 1u, q, sizeof(q), out,
		                            sizeof(out))
		              == 0u,
		      "and a member's sync does not answer a writers query");
	}

	/* ANOTHER SHARER'S TREE survives forgetting A's. */
	{
		uint8_t blob[FZN_PERSIST_HEAD_LEN + 1u], claim[FZN_PUBKEY_LEN];

		memset(claim, 0x2d, sizeof(claim));
		CHECK(fzn_persist_head_write(blob, sizeof(blob), 1u, FZN_PERSIST_BLOB_NOTE)
		                      == FZN_PERSIST_OK
		              && other_ops.save(other_ops.ctx, FZN_PERSIST_NOTE, claim, blob,
		                                sizeof(blob)),
		      "fixture: a row in another sharer's tree");
	}

	/* A WRAP KEY'S REMOVAL REFUSED, sec 746: the note's row stays, naming
	 * the key, so the next forget finds both. The row went regardless, and
	 * a key no row names could never be found again. */
	{
		fzn_persist_ops_t refusing = ops_b;
		size_t wraps = rows_of(&table_b, FZN_PERSIST_NOTE_WRAP),
		       shared = rows_of(&table_b, FZN_PERSIST_SHARED_NOTE);

		CHECK(wraps > 0u && shared > 0u, "fixture: B holds A's notes and their wrap keys");
		refusing.remove = remove_unless_wrap;
		refuse_wrap_removals = 1;
		CHECK(fzn_notes_received_forget(&refusing, &HASH, KEY_A, &removed) != FZN_NOTES_OK
		              && rows_of(&table_b, FZN_PERSIST_NOTE_WRAP) == wraps
		              && rows_of(&table_b, FZN_PERSIST_SHARED_NOTE) == shared,
		      "a forget whose wrap key's removal was refused removed the note naming it");
		refuse_wrap_removals = 0;
	}

	/* ONLY THE WRITERS THE SHARER NAMES. */
	CHECK(fzn_notes_received_forget(&ops_b, &HASH, KEY_A, &removed) == FZN_NOTES_OK && removed == 3u
	              && held(&from_alice) == 0u,
	      "forgetting A's share removes its three notes");
	{
		uint8_t keys[2][FZN_PUBKEY_LEN];
		size_t left = 0;

		CHECK(other_ops.list(other_ops.ctx, FZN_PERSIST_NOTE, (uint8_t *)keys, 2u, &left)
		              && left == 1u,
		      "and leaves the other sharer's");
	}
	CHECK(fzn_notes_sync_pull_shared(&from_alice, &sign_b, ask_liar, &from_a, &t)
	                      == FZN_NOTES_SYNC_OK
	              && t.learned == 2u && t.refused == 1u
	              && !title_is(&from_alice, by_b, KEY_B, "by b"),
	      "a writer the sharer does not name has its note refused");

	/* READ-ONLY: nothing but notes is held in a sharer's tree. */
	{
		uint8_t blob[16] = { 0 };

		CHECK(!from_alice.ops->save(from_alice.ops->ctx, FZN_PERSIST_NOTE_PURGE, KEY_B, blob,
		                            sizeof(blob)),
		      "nothing but a note is saved in A's tree");
	}

	/* A ROW COPIED UNDER ANOTHER KEY is not listed twice. */
	{
		struct row *r = NULL;
		uint8_t subject[FZN_PUBKEY_LEN];

		for (i = 0; i < table_b.n && !r; i++)
			if (table_b.rows[i].used && table_b.rows[i].slot == FZN_PERSIST_SHARED_NOTE)
				r = &table_b.rows[i];
		memset(subject, 0x6b, sizeof(subject));
		CHECK(r && mem_save(&table_b, FZN_PERSIST_SHARED_NOTE, subject, r->bytes, r->len),
		      "fixture: a row copied under another key");
		CHECK(held(&from_alice) == 2u, "and A's tree still holds two");
	}

	/* WHAT THE WRITERS ANSWER MAY NOT BE. */
	junk_len = 2u;
	CHECK(fzn_notes_sync_pull_shared(&from_alice, &sign_b, ask_junk, NULL, &t)
	              == FZN_NOTES_SYNC_SHAPE,
	      "a writers answer with no count is SHAPE");
	/* A PAGE, sec 2088: the one asked, moving on, and its keys there. */
	junk_count = 1;
	junk_total = 3u;
	junk_from = 1u;
	junk_len = FZN_NOTES_SYNC_WRITERS_HEAD_LEN + FZN_PUBKEY_LEN;
	/* THE REST HONEST, so the page's first alone can refuse it. */
	CHECK(fzn_notes_sync_pull_shared(&from_alice, &sign_b, ask_junk, &from_a, &t)
	              == FZN_NOTES_SYNC_SHAPE,
	      "a writers page from past the first asked is SHAPE");
	junk_count = 0;
	junk_from = 0;
	junk_len = FZN_NOTES_SYNC_WRITERS_HEAD_LEN;
	CHECK(fzn_notes_sync_pull_shared(&from_alice, &sign_b, ask_junk, NULL, &t)
	              == FZN_NOTES_SYNC_SHAPE,
	      "an empty writers page with writers left is SHAPE, not asked for ever");
	junk_count = 2;
	junk_total = 1u;
	junk_len = FZN_NOTES_SYNC_WRITERS_HEAD_LEN + (2u * FZN_PUBKEY_LEN);
	CHECK(fzn_notes_sync_pull_shared(&from_alice, &sign_b, ask_junk, NULL, &t)
	              == FZN_NOTES_SYNC_SHAPE,
	      "a writers page naming more than its total is SHAPE");
	/* ONLY THE LENGTH CHECK can refuse this one: a count within the
	 * total, naming two keys where one arrived. */
	junk_total = 2u;
	junk_len = FZN_NOTES_SYNC_WRITERS_HEAD_LEN + FZN_PUBKEY_LEN;
	CHECK(fzn_notes_sync_pull_shared(&from_alice, &sign_b, ask_junk, &from_a, &t)
	              == FZN_NOTES_SYNC_SHAPE,
	      "a writers answer naming two keys with one present is SHAPE");
	junk_count = -1;
	scope.count = 0;
	CHECK(fzn_notes_sync_pull_shared(&from_alice, &sign_b, ask_scoped, &from_a, &t)
	                      == FZN_NOTES_SYNC_OK
	              && t.offered == 0u,
	      "an empty share names no writers and pulls nothing");
	(void)o;
}

/* ---- a share of a thousand writers, sec 2088 ----------------------------- */

#define WIDE_WRITERS 1000u
#define WIDE_ROWS 4096u

/* A SHARE WRITTEN BY A THOUSAND MEMBERS: named a page at a time, where at
 * most 64 writers were once named and a share written by more was not
 * answered at all. */
static void test_share_wide(void)
{
	static struct row wide_a[WIDE_ROWS], wide_b[WIDE_ROWS];
	static fzn_notes_writer_t many[WIDE_WRITERS + 1u];
	static uint8_t reach[FZN_NOTES_MAX][FZN_TREE_ID_LEN];
	static uint8_t out[FZN_NOTES_SYNC_REPLY_MAX];
	struct row *was_a = table_a.rows, *was_b = table_b.rows;
	fzn_notes_author_t a = author_on(&store_a, KEY_A, &sign_a);
	uint8_t f[FZN_TREE_ID_LEN], id[FZN_TREE_ID_LEN], seed[1][FZN_TREE_ID_LEN];
	uint8_t q[FZN_NOTES_SYNC_WRITERS_QUERY_LEN] = { FZN_CMD_NOTES, FZN_NOTES_SYNC_WRITERS_QUERY };
	fzn_notes_sync_scope_t scope = { 0 };
	scoped_peer_t from_a = { &store_a, &scope };
	fzn_notes_received_t seam;
	fzn_persist_ops_t seam_ops;
	fzn_notes_store_t from_alice;
	fzn_notes_sync_tally_t t;
	size_t i, len;
	int ok = 1;

	table_a.rows = wide_a;
	table_a.n = WIDE_ROWS;
	table_b.rows = wide_b;
	table_b.n = WIDE_ROWS;
	reset();
	memcpy(many[0].key, KEY_A, FZN_PUBKEY_LEN);
	for (i = 1; i <= WIDE_WRITERS; i++) {
		memset(many[i].key, 0x6c, FZN_PUBKEY_LEN);
		many[i].key[0] = (uint8_t)(i >> 8);
		many[i].key[1] = (uint8_t)i;
	}
	a.policy = fzn_notes_policy_writers(many, WIDE_WRITERS + 1u);
	CHECK(write(&a, "shared by a thousand", f), "fixture: A's folder");
	for (i = 1; i <= WIDE_WRITERS && ok; i++) {
		fzn_sign_ops_t sign = { toy_verify, toy_sign, many[i].key };
		fzn_notes_author_t w = author_on(&store_a, many[i].key, &sign);

		w.policy = a.policy;
		ok = write_under(&w, f, "one of a thousand", id);
	}
	CHECK(ok, "fixture: a note under it by each of a thousand members");
	CHECK(fzn_notes_view_load(&store_a, &view) == FZN_NOTES_OK, "fixture: A's view");
	memcpy(seed[0], f, FZN_TREE_ID_LEN);
	scope.ids = (const uint8_t (*)[FZN_TREE_ID_LEN])reach;
	scope.count = fzn_notes_share_reach(&view, (const uint8_t (*)[FZN_TREE_ID_LEN])seed, 1u,
	                                    reach, FZN_NOTES_MAX);
	CHECK(scope.count == WIDE_WRITERS + 1u, "fixture: the share reaches all of them");

	len = fzn_notes_sync_answer_scoped(&store_a, &scope, q, sizeof(q), out, sizeof(out));
	CHECK(len > FZN_NOTES_SYNC_WRITERS_HEAD_LEN && fzn_get_be32(out + 2) == WIDE_WRITERS + 1u
	              && fzn_get_be32(out + 6) == 0u
	              && len == FZN_NOTES_SYNC_WRITERS_HEAD_LEN
	                                + (((size_t)out[10] << 8 | out[11]) * FZN_PUBKEY_LEN)
	              && ((size_t)out[10] << 8 | out[11]) < WIDE_WRITERS,
	      "the sharer names a thousand and one writers, a page at a time");

	CHECK(fzn_notes_received_ops(&seam, &ops_b, &HASH, KEY_A, &seam_ops) == FZN_NOTES_OK
	              && fzn_notes_store_init(&from_alice, &seam_ops, &HASH) == FZN_NOTES_OK,
	      "fixture: B opens A's tree");
	CHECK(fzn_notes_sync_pull_shared(&from_alice, &sign_b, ask_scoped, &from_a, &t)
	                      == FZN_NOTES_SYNC_OK
	              && t.learned == WIDE_WRITERS + 1u && t.refused == 0u
	              && held(&from_alice) == WIDE_WRITERS + 1u,
	      "B pulls the share whole, every writer's note admitted");

	table_a.rows = was_a;
	table_a.n = MEM_ROWS;
	table_b.rows = was_b;
	table_b.n = MEM_ROWS;
	reset();
}

/* A SHARER WHOSE WRITERS NEVER END, sec 2130: as many in each page as the
 * reply holds, and always more to come. */
static size_t endless_asks;

static int ask_endless(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply, size_t reply_cap,
                       size_t *reply_len)
{
	const uint16_t n = 100u;

	(void)ctx;
	endless_asks++;
	if (request_len != FZN_NOTES_SYNC_WRITERS_QUERY_LEN || request[1] != FZN_NOTES_SYNC_WRITERS_QUERY
	    || endless_asks > 10000u || reply_cap < FZN_NOTES_SYNC_WRITERS_HEAD_LEN + (size_t)n * FZN_PUBKEY_LEN)
		return 0;
	reply[0] = FZN_CMD_NOTES;
	reply[1] = FZN_NOTES_SYNC_WRITERS;
	fzn_put_be32(reply + 2, 0xffffffffu);
	memcpy(reply + 6, request + 2, 4u);
	reply[10] = (uint8_t)(n >> 8);
	reply[11] = (uint8_t)n;
	memset(reply + FZN_NOTES_SYNC_WRITERS_HEAD_LEN, 0x6d, (size_t)n * FZN_PUBKEY_LEN);
	*reply_len = FZN_NOTES_SYNC_WRITERS_HEAD_LEN + (size_t)n * FZN_PUBKEY_LEN;
	return 1;
}

static void test_share_writers_without_end(void)
{
	fzn_notes_received_t seam;
	fzn_persist_ops_t seam_ops;
	fzn_notes_store_t from_alice;
	fzn_notes_sync_tally_t t;

	reset();
	CHECK(fzn_notes_received_ops(&seam, &ops_b, &HASH, KEY_A, &seam_ops) == FZN_NOTES_OK
	              && fzn_notes_store_init(&from_alice, &seam_ops, &HASH) == FZN_NOTES_OK,
	      "fixture: B opens A's tree");
	endless_asks = 0;
	CHECK(fzn_notes_sync_pull_shared(&from_alice, &sign_b, ask_endless, NULL, &t) == FZN_NOTES_SYNC_SHAPE
	              && endless_asks == 1u,
	      "a sharer saying it has more writers than a store holds notes was asked for them all");
	reset();
}

/* ---- wrap keys, sec 520 ---------------------------------------------------- */

/* A GIFT OF ONE KEY, answered by `to`'s server as from `as`. */
static size_t give_one(const fzn_notes_store_t *to, const uint8_t *as,
                       const uint8_t id[FZN_TREE_ID_LEN], uint8_t fill)
{
	uint8_t msg[FZN_NOTES_SYNC_LIST_HEAD_LEN + FZN_NOTES_SYNC_WRAP_ENTRY_LEN];
	uint8_t out[FZN_NOTES_SYNC_LIST_HEAD_LEN];

	msg[0] = FZN_CMD_NOTES;
	msg[1] = FZN_NOTES_SYNC_GIVE;
	msg[2] = 1u;
	memcpy(msg + FZN_NOTES_SYNC_LIST_HEAD_LEN, id, FZN_TREE_ID_LEN);
	memset(msg + FZN_NOTES_SYNC_LIST_HEAD_LEN + FZN_TREE_ID_LEN, fill, FZN_NOTE_WRAP_KEY_LEN);
	if (fzn_notes_sync_answer(to, both(), as, 1u, msg, sizeof(msg), out, sizeof(out))
	    != FZN_NOTES_SYNC_LIST_HEAD_LEN)
		return 99u;
	return out[2];
}

/* THE EXCHANGE: asked by a member and refused a stranger; given to a node
 * that pulls from nobody; never planted for a note not indexed, never
 * replacing a key held, and gone with a purge. */
static void test_wrap_exchange(void)
{
	fzn_notes_author_t a = author_on(&store_a, KEY_A, &sign_a);
	peer_t from_a = { &store_a, 0, 0, 0, 0, { 0 }, 0, NULL };
	peer_t from_b = { &store_b, 0, 0, 0, 0, { 0 }, 0, NULL };
	fzn_notes_sync_tally_t t;
	fzn_notes_wrap_tally_t wt;
	uint8_t one[FZN_TREE_ID_LEN], two[FZN_TREE_ID_LEN], nowhere[FZN_TREE_ID_LEN];
	uint8_t stranger[FZN_PUBKEY_LEN], key[FZN_NOTE_WRAP_KEY_LEN];
	size_t erased = 0;

	reset();
	memset(stranger, 0x77, sizeof(stranger));
	memset(nowhere, 0x6e, sizeof(nowhere));
	CHECK(write(&a, "one", one)
	              && fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &from_a, &t)
	                         == FZN_NOTES_SYNC_OK,
	      "fixture: B holds A's note, and not its wrap key");
	from_a.sender = stranger;
	CHECK(fzn_notes_sync_wraps(&store_b, ask, &from_a, 0, &wt) == FZN_NOTES_SYNC_NO_ANSWER
	              && !title_is(&store_b, one, KEY_A, "one"),
	      "a node A does not admit is told no key");
	from_a.sender = KEY_B;
	CHECK(fzn_notes_sync_wraps(&store_b, ask, &from_a, 0, &wt) == FZN_NOTES_SYNC_OK
	              && wt.asked == 1u && wt.taken == 1u && title_is(&store_b, one, KEY_A, "one"),
	      "a member asking is given it, and reads the note");

	/* GIVEN, as to a hub: B pulls the records and asks nobody; A gives. */
	CHECK(write(&a, "two", two)
	              && fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &from_a, &t)
	                         == FZN_NOTES_SYNC_OK
	              && !title_is(&store_b, two, KEY_A, "two"),
	      "fixture: B holds A's second note, and not its key");
	from_b.sender = KEY_A;
	CHECK(fzn_notes_sync_wraps(&store_a, ask, &from_b, 1, &wt) == FZN_NOTES_SYNC_OK
	              && wt.asked == 0u && wt.given == 1u && title_is(&store_b, two, KEY_A, "two"),
	      "A asks B what it lacks and gives it the key");

	/* BY STEPS, sec 636: the give's keys wiped from the request once it is
	 * answered. */
	{
		static fzn_notes_wrapping_t w;
		static uint8_t request[FZN_NOTES_SYNC_WRAPS_REPLY_MAX], reply[FZN_NOTES_SYNC_WRAPS_REPLY_MAX];
		uint8_t three[FZN_TREE_ID_LEN];
		size_t request_len = 0, reply_len, i, nonzero = 0, turns = 0;
		int done = 0;
		fzn_notes_sync_err_t err;

		CHECK(write(&a, "three", three)
		              && fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &from_a, &t)
		                         == FZN_NOTES_SYNC_OK,
		      "fixture: B holds A's third note, and not its key");
		err = fzn_notes_sync_wraps_begin(&w, &store_a, 1, request, sizeof(request),
		                                 &request_len, &done);
		while (err == FZN_NOTES_SYNC_OK && !done && turns++ < 16u) {
			reply_len = 0;
			(void)ask(&from_b, request, request_len, reply, sizeof(reply), &reply_len);
			err = fzn_notes_sync_wraps_step(&w, reply, reply_len, request, sizeof(request),
			                                &request_len, &done);
		}
		for (i = 0; i < sizeof(request); i++)
			nonzero += request[i] != 0u;
		CHECK(err == FZN_NOTES_SYNC_OK && done && w.tally.given == 1u
		              && title_is(&store_b, three, KEY_A, "three"),
		      "a give by steps did not give B the third key");
		CHECK(nonzero == 0u, "a give's keys were left in the request after its answer");
	}

	/* A NOTE PURGED BETWEEN THE ASKING AND THE ANSWER, sec 945: the loop answers between
	 * the two, and the answer's key is not kept. */
	{
		static fzn_notes_wrapping_t w;
		static uint8_t request[FZN_NOTES_SYNC_WRAPS_REPLY_MAX], reply[FZN_NOTES_SYNC_WRAPS_REPLY_MAX];
		uint8_t four[FZN_TREE_ID_LEN];
		size_t request_len = 0, reply_len = 0;
		int done = 0;

		CHECK(write(&a, "four", four)
		              && fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &from_a, &t)
		                         == FZN_NOTES_SYNC_OK
		              && fzn_notes_sync_wraps_begin(&w, &store_b, 0, request, sizeof(request),
		                                            &request_len, &done)
		                         == FZN_NOTES_SYNC_OK
		              && !done && ask(&from_a, request, request_len, reply, sizeof(reply), &reply_len),
		      "fixture: B has asked A for the key of a fourth note, and been answered");
		CHECK(fzn_notes_mark_purged(&store_b, four) == FZN_NOTES_OK, "fixture: purged meanwhile");
		(void)fzn_notes_sync_wraps_step(&w, reply, reply_len, request, sizeof(request),
		                                &request_len, &done);
		CHECK(fzn_notes_wrap_get(&store_b, four, key) == FZN_NOTES_ERR_ABSENT
		              && w.tally.refused == 1u,
		      "a key arriving for a note purged since is not kept");
	}

	/* TWO WRITERS' CLAIMS ON ONE NOTE are one note to ask a key for, sec 945. */
	{
		fzn_notes_author_t b_on_a = author_on(&store_a, KEY_B, &sign_b);
		uint8_t five[FZN_TREE_ID_LEN];

		CHECK(write(&a, "five", five) && fzn_notes_move(&b_on_a, five, one, 9000u) == FZN_NOTES_OK
		              && fzn_notes_sync_pull(&store_b, both(), &sign_b, ask, &from_a, &t)
		                         == FZN_NOTES_SYNC_OK,
		      "fixture: B holds two writers' claims on a note, and not its key");
		CHECK(fzn_notes_sync_wraps(&store_b, ask, &from_a, 0, &wt) == FZN_NOTES_SYNC_OK
		              && wt.asked == 1u && wt.taken == 1u,
		      "its key is asked for once");
	}

	CHECK(give_one(&store_b, KEY_A, nowhere, 0x11) == 0u
	              && fzn_notes_wrap_get(&store_b, nowhere, key) == FZN_NOTES_ERR_ABSENT,
	      "a key for a note B does not index is not planted");
	CHECK(give_one(&store_b, KEY_A, one, 0x22) == 0u && title_is(&store_b, one, KEY_A, "one"),
	      "nor does a different key replace the one B holds");
	CHECK(give_one(&store_b, stranger, two, 0x33) == 99u,
	      "and a stranger's gift is not answered");

	/* A PURGE TAKES THE KEY, and none comes back. */
	CHECK(fzn_notes_erase_note(&store_b, one, &erased) == FZN_NOTES_OK
	              && fzn_notes_wrap_get(&store_b, one, key) == FZN_NOTES_ERR_ABSENT
	              && fzn_notes_wrap_put(&store_b, one, key) == FZN_NOTES_ERR_PURGED,
	      "a purge destroys the wrap key, and refuses one offered after");
}

/* ---- partners from the purge conversation, sec 519 ---------------------- */

/* A MEMBER ASKING FOR PURGES IS A PARTNER: since sec 519 members ask nobody
 * for the index, so the purges query each one sends every round is what
 * makes it a host a purge must pin. A host this store does not admit is
 * answered and recorded as nothing. */
static void test_partner_from_purges_query(void)
{
	uint8_t query[FZN_NOTES_SYNC_PURGES_QUERY_LEN] = { FZN_CMD_NOTES,
		                                           FZN_NOTES_SYNC_PURGES_QUERY };
	uint8_t out[FZN_NOTES_SYNC_REPLY_MAX], partners[4][FZN_PUBKEY_LEN], stranger[FZN_PUBKEY_LEN];
	size_t n = 9;

	reset();
	memset(stranger, 0x77, sizeof(stranger));
	CHECK(fzn_notes_sync_answer(&store_b, both(), stranger, 5u, query, sizeof(query), out,
	                            sizeof(out))
	                      > 0u
	              && fzn_notes_partners(&store_b, partners, 4u, &n) == FZN_NOTES_OK && n == 0u,
	      "a stranger asking for purges is answered and made no partner");
	CHECK(fzn_notes_sync_answer(&store_b, both(), KEY_A, 5u, query, sizeof(query), out,
	                            sizeof(out))
	                      > 0u
	              && fzn_notes_partners(&store_b, partners, 4u, &n) == FZN_NOTES_OK && n == 1u
	              && memcmp(partners[0], KEY_A, FZN_PUBKEY_LEN) == 0,
	      "a member asking for purges is recorded a partner");
}

int main(void)
{
	memset(KEY_A, 0xa1, sizeof(KEY_A));
	memset(KEY_B, 0xb2, sizeof(KEY_B));
	CHECK(fzn_notes_store_init(&store_a, &ops_a, &HASH) == FZN_NOTES_OK
	              && fzn_notes_store_init(&store_b, &ops_b, &HASH) == FZN_NOTES_OK,
	      "two stores open");
	/* STORES KEEPING A PURGE QUEUE, as the node's, sec 2023. */
	store_a.filed = fzn_notes_purge_filed;
	store_b.filed = fzn_notes_purge_filed;

	test_converge();
	test_purge_rules();
	test_peers_that_misbehave();
	test_paging();
	test_purge_conversation();
	test_purge_outlived();
	test_share_table();
	test_many_shares();
	test_share_scope();
	test_share_scope_floor();
	test_received();
	test_share_wide();
	test_share_writers_without_end();
	test_received_bound();
	test_partner_from_purges_query();
	test_wrap_exchange();

	if (failures) {
		fprintf(stderr, "notes_sync_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("notes_sync_test: all %d checks passed\n", checks);
	return 0;
}
