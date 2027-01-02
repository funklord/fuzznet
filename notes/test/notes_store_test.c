/* notes_store_test -- the notes model's store and view: who may write a note, how a
 * claim supersedes, what a host holds, and the tree it reads back. sec 425.
 *
 * The signer is a toy whose "public key" is its secret: a signature is a hash
 * of the key and the message. That is enough for what is under test -- a
 * record whose bytes or issuer moved stops verifying -- and needs no binding.
 * The backend is `persist/`'s seam over memory, with list and remove, and a
 * switch to take remove away. */

#include "../store.h"
#include "../author.h"
#include "../purge.h"
#include "../import.h"
#include "../text.h"
#include "../view.h"
#include "blob_stub.h"
#include "chain_stub.h"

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
	fprintf(stderr, "  FAIL notes_store_test.c:%d: %s\n", line, what);
}

#define CHECK(cond, what) check_at((cond) ? 1 : 0, __LINE__, what)

/* Where a purge row's host count sits, past its two times: purge.c's
 * OFF_COUNT, restated so a case can damage it. */
#define OFF_COUNT_FOR_TEST 16u

/* ---- a hash, and a signer built on it ----------------------------------- */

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

static const fzn_sign_ops_t VERIFY = { toy_verify, NULL, NULL };

static uint8_t KEY_A[FZN_PUBKEY_LEN], KEY_B[FZN_PUBKEY_LEN], KEY_C[FZN_PUBKEY_LEN];

/* ---- a persist backend over memory --------------------------------------- */

/* 4400 since sec 581: the history's bound is 4096 versions, and its case
 * holds them all with the claim beside them. */
#define MEM_ROWS 21000u

struct row {
	int used;
	fzn_persist_slot_t slot;
	int has_subject;
	uint8_t subject[FZN_PUBKEY_LEN];
	uint8_t bytes[FZN_PERSIST_HEAD_LEN + FZN_RECORD_MAX_LEN];
	size_t len;
};

static struct row rows[MEM_ROWS];

static struct row *find(fzn_persist_slot_t slot, const uint8_t *subject)
{
	size_t i;

	for (i = 0; i < MEM_ROWS; i++)
		if (rows[i].used && rows[i].slot == slot && rows[i].has_subject == (subject != NULL)
		    && (!subject || memcmp(rows[i].subject, subject, FZN_PUBKEY_LEN) == 0))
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

/* EVERY WRITE COUNTED, a stamp for a store that keeps one (sec 962). */
static uint64_t writes;

static uint64_t writes_stamp(void *ctx)
{
	(void)ctx;
	return writes;
}

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                    const uint8_t *bytes, size_t len)
{
	struct row *r = find(slot, subject);
	size_t i;

	(void)ctx;
	writes++;
	if (len > sizeof(r->bytes))
		return 0;
	for (i = 0; !r && i < MEM_ROWS; i++)
		if (!rows[i].used)
			r = &rows[i];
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
	size_t i, n = 0;

	(void)ctx;
	for (i = 0; i < MEM_ROWS; i++)
		if (rows[i].used && rows[i].slot == slot && rows[i].has_subject) {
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
	writes++;
	if (r)
		r->used = 0;
	return 1;
}

static fzn_persist_ops_t OPS = { mem_load, mem_save, mem_list, mem_remove, NULL, NULL, NULL };
static fzn_notes_store_t store;

static void wipe(void)
{
	memset(rows, 0, sizeof(rows));
}

/* ---- records ------------------------------------------------------------- */

static uint8_t buf[8][FZN_RECORD_MAX_LEN];
static size_t buf_len[8];

/* A node record by `key`, about note `id`, under `parent`, into buf[slot]. */
static size_t node_of(int slot, uint8_t *key, uint8_t id, uint8_t parent, uint64_t seq,
                      uint32_t kind, uint32_t stream, const char *content)
{
	uint8_t subject[FZN_SUBJECT_LEN], up[FZN_TREE_ID_LEN], body[FZN_RECORD_BODY_MAX];
	fzn_sign_ops_t signer = { NULL, toy_sign, NULL };
	size_t body_len = 0, len = 0;

	signer.ctx = key;
	memset(subject, 0, sizeof(subject));
	subject[0] = id;
	memset(up, 0, sizeof(up));
	up[0] = parent;
	if (fzn_tree_body(up, 100u * id, FZN_NOTE_TYPE_NOTE, (const uint8_t *)content,
	                  strlen(content), body, sizeof(body), &body_len) != FZN_TREE_OK
	    || fzn_record_sign(key, subject, stream, kind, seq, NULL, 1000u, body, body_len, &signer,
	                       buf[slot], FZN_RECORD_MAX_LEN, &len) != FZN_RECORD_OK) {
		CHECK(0, "fixture: a node record would not sign");
		return 0;
	}
	buf_len[slot] = len;
	return len;
}

static size_t note_of(int slot, uint8_t *key, uint8_t id, uint8_t parent, uint64_t seq,
                      const char *content)
{
	return node_of(slot, key, id, parent, seq, FZN_NOTE_KIND, FZN_NOTE_STREAM, content);
}

static fzn_notes_writer_t writers[2];

static fzn_notes_policy_t own_hosts(void)
{
	memcpy(writers[0].key, KEY_A, FZN_PUBKEY_LEN);
	memcpy(writers[1].key, KEY_B, FZN_PUBKEY_LEN);
	return fzn_notes_policy_writers(writers, 2u);
}

static fzn_notes_err_t put(int slot, int *wrote)
{
	fzn_notes_denial_t why;

	return fzn_notes_put(&store, buf[slot], buf_len[slot], own_hosts(), &VERIFY, wrote, &why);
}

static uint8_t subject_of(uint8_t id, uint8_t out[FZN_SUBJECT_LEN])
{
	memset(out, 0, FZN_SUBJECT_LEN);
	out[0] = id;
	return id;
}

/* ---- cases --------------------------------------------------------------- */

static void test_admission(void)
{
	fzn_notes_policy_t none, empty;
	fzn_notes_denial_t why;

	memset(&none, 0, sizeof(none));
	empty = fzn_notes_policy_writers(NULL, 0u);
	note_of(0, KEY_A, 1, 0, 1, "a");

	CHECK(fzn_notes_admit(own_hosts(), buf[0], buf_len[0], &VERIFY, &why) == FZN_NOTES_ADMITTED
	              && why == FZN_NOTES_DENIAL_NONE,
	      "a sibling's note is admitted");
	CHECK(fzn_notes_admit(none, buf[0], buf_len[0], &VERIFY, &why) == FZN_NOTES_DENIED
	              && why == FZN_NOTES_DENIAL_POLICY_UNSPELLED,
	      "a zeroed policy denies, before the record is read");
	CHECK(fzn_notes_admit(empty, buf[0], buf_len[0], &VERIFY, &why) == FZN_NOTES_DENIED
	              && why == FZN_NOTES_DENIAL_NOT_ADMITTED,
	      "an empty admitted set denies");
	CHECK(fzn_notes_admit(own_hosts(), buf[0], 10u, &VERIFY, &why) == FZN_NOTES_DENIED
	              && why == FZN_NOTES_DENIAL_MALFORMED,
	      "ten bytes are not a record");

	node_of(1, KEY_A, 1, 0, 1, FZN_NOTE_KIND + 1u, FZN_NOTE_STREAM, "a");
	CHECK(fzn_notes_admit(own_hosts(), buf[1], buf_len[1], &VERIFY, &why) == FZN_NOTES_DENIED
	              && why == FZN_NOTES_DENIAL_KIND,
	      "a sibling's record of another kind is not a note");
	node_of(1, KEY_A, 1, 0, 1, FZN_NOTE_KIND, FZN_NOTE_STREAM + 1u, "a");
	CHECK(fzn_notes_admit(own_hosts(), buf[1], buf_len[1], &VERIFY, &why) == FZN_NOTES_DENIED
	              && why == FZN_NOTES_DENIAL_KIND,
	      "a note record on another stream is refused");

	note_of(1, KEY_A, 1, 0, 1, "a");
	buf[1][buf_len[1] - 1u] ^= 0x01u;
	CHECK(fzn_notes_admit(own_hosts(), buf[1], buf_len[1], &VERIFY, &why) == FZN_NOTES_DENIED
	              && why == FZN_NOTES_DENIAL_SIGNATURE,
	      "a record whose signature moved is refused");

	note_of(1, KEY_C, 1, 0, 1, "a");
	CHECK(fzn_notes_admit(own_hosts(), buf[1], buf_len[1], &VERIFY, &why) == FZN_NOTES_DENIED
	              && why == FZN_NOTES_DENIAL_NOT_ADMITTED,
	      "a stranger with a good signature is refused");
	CHECK(fzn_notes_put(&store, buf[1], buf_len[1], own_hosts(), &VERIFY, NULL, &why)
	              == FZN_NOTES_ERR_DENIED
	              && why == FZN_NOTES_DENIAL_NOT_ADMITTED,
	      "and put asks the same question itself");
}

static void test_supersession(void)
{
	uint8_t id[FZN_SUBJECT_LEN], out[FZN_RECORD_MAX_LEN];
	fzn_record_t rec;
	size_t len = 0;
	int wrote = -1;

	wipe();
	subject_of(2, id);
	note_of(0, KEY_A, 2, 0, 5, "five");
	CHECK(put(0, &wrote) == FZN_NOTES_OK && wrote == 1, "a new claim is written");
	CHECK(fzn_notes_get(&store, id, KEY_A, out, sizeof(out), &len) == FZN_NOTES_OK
	              && len == buf_len[0] && memcmp(out, buf[0], len) == 0,
	      "and reads back byte for byte");
	CHECK(fzn_notes_get(&store, id, KEY_B, out, sizeof(out), &len) == FZN_NOTES_ERR_ABSENT,
	      "another writer's claim on it is not held");

	note_of(1, KEY_A, 2, 0, 3, "three");
	CHECK(put(1, &wrote) == FZN_NOTES_OK && wrote == 0, "an older record is OK and writes nothing");
	CHECK(put(0, &wrote) == FZN_NOTES_OK && wrote == 0, "the same record again writes nothing");
	CHECK(fzn_notes_get(&store, id, KEY_A, out, sizeof(out), &len) == FZN_NOTES_OK
	              && fzn_record_open(out, len, &rec) == FZN_RECORD_OK
	              && fzn_record_seq(rec) == 5u,
	      "and the newer one is still held");

	note_of(1, KEY_A, 2, 0, 5, "another five");
	CHECK(put(1, &wrote) == FZN_NOTES_ERR_EQUIVOCATION && wrote == 0,
	      "two records at one sequence are equivocation");

	note_of(1, KEY_A, 2, 0, 7, "seven");
	CHECK(put(1, &wrote) == FZN_NOTES_OK && wrote == 1, "a newer record replaces");
	CHECK(fzn_notes_get(&store, id, KEY_A, out, sizeof(out), &len) == FZN_NOTES_OK
	              && fzn_record_open(out, len, &rec) == FZN_RECORD_OK
	              && fzn_record_seq(rec) == 7u,
	      "and is what is read");
}

static void test_damage_and_misplacement(void)
{
	uint8_t id[FZN_SUBJECT_LEN], key[FZN_PUBKEY_LEN], other[FZN_PUBKEY_LEN];
	uint8_t out[FZN_RECORD_MAX_LEN];
	struct row *r, *s;
	size_t len = 0;
	int wrote = 0;

	wipe();
	subject_of(3, id);
	note_of(0, KEY_A, 3, 0, 4, "four");
	note_of(1, KEY_A, 4, 0, 4, "another note");
	CHECK(put(0, NULL) == FZN_NOTES_OK && put(1, NULL) == FZN_NOTES_OK, "fixture: two notes");
	CHECK(fzn_notes_claim_key(&store, id, KEY_A, key) == FZN_NOTES_OK, "fixture: a claim key");
	subject_of(4, id);
	CHECK(fzn_notes_claim_key(&store, id, KEY_A, other) == FZN_NOTES_OK, "fixture: another");
	r = find(FZN_PERSIST_NOTE, key);
	s = find(FZN_PERSIST_NOTE, other);
	CHECK(r && s, "fixture: both rows held");
	if (!r || !s)
		return;

	/* ANOTHER CLAIM'S RECORD UNDER THIS KEY: well signed, wrongly filed. */
	{
		struct row keep = *r;

		memcpy(r->bytes, s->bytes, s->len);
		r->len = s->len;
		CHECK(fzn_notes_get_key(&store, key, out, sizeof(out), &len) == FZN_NOTES_ERR_SHAPE,
		      "another claim's record under a key is refused");
		*r = keep;
	}
	/* A HELD RECORD THAT WILL NOT OPEN does not freeze its note. */
	r->bytes[FZN_PERSIST_HEAD_LEN] ^= 0xffu;
	subject_of(3, id);
	CHECK(fzn_notes_get(&store, id, KEY_A, out, sizeof(out), &len) == FZN_NOTES_ERR_SHAPE,
	      "a damaged record reads as damage");
	note_of(2, KEY_A, 3, 0, 2, "an older record, but readable");
	CHECK(put(2, &wrote) == FZN_NOTES_OK && wrote == 1
	              && fzn_notes_get(&store, id, KEY_A, out, sizeof(out), &len) == FZN_NOTES_OK,
	      "and a good record replaces it");
}

static void test_capacity_and_erase(void)
{
	uint8_t id[FZN_SUBJECT_LEN], out[FZN_RECORD_MAX_LEN];
	fzn_persist_ops_t no_remove = OPS;
	fzn_notes_store_t fixed;
	size_t i, len = 0;
	int ok = 1, wrote = 0;

	wipe();
	/* NO NOTES, NO TABLE TO SPEAK OF (sec 1826): the listing grows the
	 * caller's room to what there is, 64 rows at first, not FZN_NOTES_MAX. */
	{
		uint8_t (*keys)[FZN_PUBKEY_LEN] = NULL;
		size_t room = 0, count = 99;

		CHECK(fzn_notes_claims_all(&store, &keys, &room, &count) == FZN_NOTES_OK && count == 0 && room == 64u,
		      "an empty store's claims took more than a first room");
		free(keys);
	}
	store.bound = 1000u;
	for (i = 0; i < store.bound && ok; i++) {
		uint8_t key[FZN_PUBKEY_LEN];

		/* One writer per claim keeps every note id unique without
		 * running out of single-byte ids. */
		memcpy(key, KEY_A, sizeof(key));
		key[30] = (uint8_t)(KEY_A[30] ^ (i >> 8));
		key[31] = (uint8_t)i;
		memcpy(writers[0].key, key, FZN_PUBKEY_LEN);
		note_of(0, key, 9, 0, 1, "x");
		ok = fzn_notes_put(&store, buf[0], buf_len[0], fzn_notes_policy_writers(writers, 1u),
		                   &VERIFY, NULL, NULL)
		     == FZN_NOTES_OK;
	}
	CHECK(ok, "fixture: the store fills to its bound");
	{
		uint8_t (*keys)[FZN_PUBKEY_LEN] = NULL;
		size_t room = 0, count = 0;

		CHECK(fzn_notes_claims_all(&store, &keys, &room, &count) == FZN_NOTES_OK && count == 1000u
		              && room >= 1000u && room < 2048u,
		      "the claims' room did not grow to the thousand held, and no further");
		free(keys);
	}
	note_of(1, KEY_A, 10, 0, 1, "one too many");
	CHECK(put(1, NULL) == FZN_NOTES_ERR_FULL, "one claim past the bound is refused");
	store.bound = 0;
	subject_of(10, id);
	CHECK(fzn_notes_get(&store, id, KEY_A, out, sizeof(out), &len) == FZN_NOTES_ERR_ABSENT,
	      "and nothing was written for it");
	memcpy(writers[0].key, KEY_A, FZN_PUBKEY_LEN);
	{
		uint8_t key[FZN_PUBKEY_LEN];

		memcpy(key, KEY_A, sizeof(key));
		key[31] = 0u;
		memcpy(writers[0].key, key, FZN_PUBKEY_LEN);
		note_of(0, key, 9, 0, 2, "an edit at the bound");
		CHECK(fzn_notes_put(&store, buf[0], buf_len[0], fzn_notes_policy_writers(writers, 1u),
		                    &VERIFY, &wrote, NULL)
		              == FZN_NOTES_OK
		              && wrote == 1,
		      "an edit of a held claim is not a new claim, at the bound too");
		subject_of(9, id);
		CHECK(fzn_notes_erase(&store, id, key) == FZN_NOTES_OK
		              && fzn_notes_get(&store, id, key, out, sizeof(out), &len)
		                         == FZN_NOTES_ERR_ABSENT,
		      "an erased claim is gone");
		CHECK(put(1, NULL) == FZN_NOTES_OK, "and its room is free again");
		no_remove.remove = NULL;
		CHECK(fzn_notes_store_init(&fixed, &no_remove, &HASH) == FZN_NOTES_OK
		              && fzn_notes_erase(&fixed, id, key) == FZN_NOTES_ERR_UNSUPPORTED,
		      "a backend that cannot forget says so");
	}
	{
		fzn_persist_ops_t no_list = OPS;

		no_list.list = NULL;
		CHECK(fzn_notes_store_init(&fixed, &no_list, &HASH) == FZN_NOTES_ERR_MALFORMED,
		      "a backend that cannot list is refused at init");
	}
}

static void test_the_view(void)
{
	static fzn_notes_view_t view;
	const fzn_tree_node_t *out[16];
	uint8_t root[FZN_TREE_ID_LEN], up[FZN_TREE_ID_LEN], contested[4][FZN_TREE_ID_LEN];
	size_t n = 0, i, reach = 0;
	int cut = 0;

	wipe();
	memset(root, 0, sizeof(root));
	/* A folder (1) at the root with two children (2, 3); 4 claims a parent
	 * nobody holds; 5 and 6 point at each other. */
	note_of(0, KEY_A, 1, 0, 1, "folder");
	CHECK(put(0, NULL) == FZN_NOTES_OK, "fixture: 1");
	note_of(0, KEY_A, 3, 1, 2, "second child");
	CHECK(put(0, NULL) == FZN_NOTES_OK, "fixture: 3");
	note_of(0, KEY_A, 2, 1, 3, "first child");
	CHECK(put(0, NULL) == FZN_NOTES_OK, "fixture: 2");
	note_of(0, KEY_A, 4, 77, 4, "orphan");
	CHECK(put(0, NULL) == FZN_NOTES_OK, "fixture: 4");
	note_of(0, KEY_A, 5, 6, 5, "cycle a");
	CHECK(put(0, NULL) == FZN_NOTES_OK, "fixture: 5");
	note_of(0, KEY_A, 6, 5, 6, "cycle b");
	CHECK(put(0, NULL) == FZN_NOTES_OK, "fixture: 6");

	CHECK(fzn_notes_view_load(&store, &view) == FZN_NOTES_OK && view.count == 6u
	              && view.unreadable == 0u,
	      "the view holds six nodes");
	for (i = 0; i < view.count; i++)
		reach += (size_t)fzn_notes_reachable(&view, i);
	CHECK(reach == 3u, "the root reaches the folder and its two children");
	memset(up, 0, sizeof(up));
	up[0] = 1;
	CHECK(fzn_notes_children(&view, up, out, 16u, &n, &cut) == FZN_NOTES_OK && n == 2u && !cut
	              && out[0]->id[0] == 2u && out[1]->id[0] == 3u,
	      "the folder's children come in sibling order");
	CHECK(fzn_notes_top_level(&view, out, 16u, &n, &cut) == FZN_NOTES_OK && n == 4u && !cut
	              && out[0]->id[0] == 1u,
	      "top level is the folder, then the orphan and both halves of the cycle");
	CHECK(fzn_notes_top_level(&view, out, 2u, &n, &cut) == FZN_NOTES_OK && n == 2u && cut,
	      "a top level that does not fit says so");

	/* TWO WRITERS: one agrees on the place, one moves the note. */
	note_of(1, KEY_B, 2, 1, 1, "B's copy, same place");
	CHECK(put(1, NULL) == FZN_NOTES_OK, "fixture: B's claim on 2");
	/* TWO VERSIONS NEITHER WRITTEN OVER THE OTHER, sec 1987: a conflict,
	 * where both put the note. Before, "two writers agreeing", and a note
	 * changed on two devices showed twice with nothing said. */
	CHECK(fzn_notes_view_load(&store, &view) == FZN_NOTES_OK && view.count == 7u
	              && view.folded == 0u && fzn_notes_contested(&view, contested, 4u) == 1u
	              && contested[0][0] == 2u,
	      "two writers' versions of a note, neither over the other, are a contest in one place");
	CHECK(fzn_notes_children(&view, up, out, 16u, &n, &cut) == FZN_NOTES_OK && n == 3u,
	      "and the note is under the folder twice, once per claim");
	note_of(1, KEY_B, 2, 0, 2, "B moved it to the root");
	CHECK(put(1, NULL) == FZN_NOTES_OK, "fixture: B moves 2");
	CHECK(fzn_notes_view_load(&store, &view) == FZN_NOTES_OK
	              && fzn_notes_contested(&view, contested, 4u) == 1u && contested[0][0] == 2u,
	      "a note under two parents is contested, once");
	note_of(1, KEY_B, 1, 3, 3, "B moved the folder too");
	CHECK(put(1, NULL) == FZN_NOTES_OK, "fixture: B moves 1");
	CHECK(fzn_notes_view_load(&store, &view) == FZN_NOTES_OK
	              && fzn_notes_contested(&view, contested, 4u) == 2u
	              && memcmp(contested[0], contested[1], FZN_TREE_ID_LEN) < 0,
	      "contested ids come in order, for a caller to search");
	CHECK(fzn_notes_contested(&view, contested, 1u) == 2u,
	      "and the count is all of them, past what fits");
	note_of(1, KEY_B, 1, 0, 4, "B put the folder back");
	CHECK(put(1, NULL) == FZN_NOTES_OK, "fixture: B moves 1 back");
	CHECK(fzn_notes_children(&view, root, out, 16u, &n, &cut) == FZN_NOTES_OK && n == 2u,
	      "and shows at the root as well as in the folder");

	/* A CLAIM THAT WILL NOT READ AS A NODE is counted. */
	{
		struct row *r = NULL;

		for (i = 0; i < MEM_ROWS && !r; i++)
			if (rows[i].used && rows[i].slot == FZN_PERSIST_NOTE)
				r = &rows[i];
		if (r)
			r->bytes[FZN_PERSIST_HEAD_LEN + 10u] ^= 0x01u;
		CHECK(fzn_notes_view_load(&store, &view) == FZN_NOTES_OK && view.count == 7u
		              && view.unreadable == 1u,
		      "a damaged claim is counted as unreadable, not dropped silently");
	}
	{
		fzn_notes_view_t *v = &view;

		wipe();
		CHECK(fzn_notes_view_load(&store, v) == FZN_NOTES_OK && v->count == 0u
		              && fzn_notes_top_level(v, out, 16u, &n, &cut) == FZN_NOTES_OK && n == 0u,
		      "an empty store is an empty view");
	}
}

/* ---- authoring, sec 426 ---------------------------------------------------- */

static uint64_t counter = 7;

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

static int zero_fill(void *ctx, uint8_t *out, size_t len)
{
	(void)ctx;
	memset(out, 0, len);
	return 1;
}

static fzn_notes_view_t author_view;

static fzn_notes_author_t author_as(uint8_t *key, fzn_sign_ops_t *ops)
{
	fzn_notes_author_t a;

	memset(&a, 0, sizeof(a));
	ops->verify = toy_verify;
	ops->sign = toy_sign;
	ops->ctx = key;
	a.store = &store;
	a.view = &author_view;
	a.issuer = key;
	a.sign = ops;
	a.rng = &RNG;
	a.policy = own_hosts();
	blob_stub_attach(&a);
	chain_stub_attach(&a);
	return a;
}

static fzn_note_t titled(const char *title, const char *text)
{
	fzn_note_t n;

	memset(&n, 0, sizeof(n));
	n.title = (const uint8_t *)title;
	n.title_len = strlen(title);
	n.text = (const uint8_t *)text;
	n.text_len = strlen(text);
	return n;
}

/* This host's own claim on `id`, opened: its node, and its note -- the
 * payload's fields with the meta's flags, colour and times beside them, and
 * the content's reference in `own_ref`. */
static fzn_note_blob_ref_t own_ref;

static int own(uint8_t *key, const uint8_t id[FZN_TREE_ID_LEN], fzn_record_t *rec,
               fzn_tree_node_t *node, fzn_note_t *note)
{
	static uint8_t out[FZN_RECORD_MAX_LEN], payload[FZN_NOTE_PAYLOAD_MAX];
	fzn_note_meta_t meta;
	size_t len = 0;

	if (fzn_notes_get(&store, id, key, out, sizeof(out), &len) != FZN_NOTES_OK
	    || fzn_record_open(out, len, rec) != FZN_RECORD_OK
	    || fzn_tree_open(*rec, node) != FZN_TREE_OK
	    || fzn_notes_read(&store, blob_stub_open, NULL, node, &meta, payload, sizeof(payload), note)
	               != FZN_NOTES_OK)
		return 0;
	note->flags = meta.flags;
	note->colour = meta.colour;
	note->created_at_ms = meta.created_at_ms;
	note->edited_at_ms = meta.edited_at_ms;
	own_ref = meta.content;
	return 1;
}

static int says(const fzn_note_t *n, const char *title, const char *text)
{
	return n->title_len == strlen(title) && memcmp(n->title, title, n->title_len) == 0
	       && n->text_len == strlen(text) && memcmp(n->text, text, n->text_len) == 0;
}

static void test_authoring(void)
{
	fzn_sign_ops_t ops_a, ops_b, ops_c;
	fzn_notes_author_t a = author_as(KEY_A, &ops_a), b = author_as(KEY_B, &ops_b);
	fzn_notes_author_t c = author_as(KEY_C, &ops_c);
	uint8_t root[FZN_TREE_ID_LEN], folder[FZN_TREE_ID_LEN], one[FZN_TREE_ID_LEN];
	uint8_t two[FZN_TREE_ID_LEN], theirs[FZN_TREE_ID_LEN], stray[FZN_TREE_ID_LEN];
	fzn_note_t note, with;
	fzn_record_t rec;
	fzn_tree_node_t node;
	uint64_t seq_before;
	size_t n = 0;
	int cut = 0;
	const fzn_tree_node_t *out[8];

	wipe();
	memset(root, 0, sizeof(root));

	/* ---- create */
	note = titled("milk", "two pints");
	CHECK(fzn_notes_create(&a, root, FZN_NOTE_TYPE_NOTE, &note, 5000u, one) == FZN_NOTES_OK,
	      "a note is created");
	CHECK(own(KEY_A, one, &rec, &node, &note) && says(&note, "milk", "two pints")
	              && note.created_at_ms == 5000u && note.edited_at_ms == 5000u
	              && fzn_tree_is_root(node.parent),
	      "it holds its fields and its times, at the top level");
	note = titled("milk", "two pints");
	CHECK(fzn_notes_create(&a, root, FZN_NOTE_TYPE_NOTE, &note, 5001u, two) == FZN_NOTES_OK
	              && memcmp(one, two, sizeof(one)) != 0,
	      "the same text again is a second note, with its own id");
	CHECK(fzn_notes_view_load(&store, &author_view) == FZN_NOTES_OK
	              && fzn_notes_children(&author_view, root, out, 8u, &n, &cut) == FZN_NOTES_OK
	              && n == 2u && memcmp(out[0]->id, one, sizeof(one)) == 0,
	      "and comes after the first");
	memset(&note, 0, sizeof(note));
	CHECK(fzn_notes_create(&a, root, FZN_NOTE_TYPE_FOLDER, &note, 5002u, folder)
	              == FZN_NOTES_OK,
	      "a folder is created");
	note = titled("a folder", "with text");
	CHECK(fzn_notes_create(&a, root, FZN_NOTE_TYPE_FOLDER, &note, 5003u, stray)
	              == FZN_NOTES_ERR_MALFORMED,
	      "a folder holding text is refused at creation");
	CHECK(fzn_notes_create(&a, root, FZN_NOTE_TYPE_ATTACHMENT, &note, 5003u, stray)
	              == FZN_NOTES_ERR_MALFORMED,
	      "a type this build may not write is refused");
	note = titled("from a stranger", "");
	{
		size_t chained = chain_stub.chained;

		CHECK(fzn_notes_create(&c, root, FZN_NOTE_TYPE_NOTE, &note, 5003u, stray)
		                      == FZN_NOTES_ERR_DENIED
		              && chain_stub.chained == chained,
		      "a host outside its own admitted set cannot write a note, nor chain one");
	}

	/* ---- the chain, sec 517: every record the next of this host's
	 * stream, naming the one before; nothing written when the chain is
	 * missing or refuses. */
	{
		fzn_notes_author_t unchained = a;
		static const uint8_t zero[FZN_RECORD_ID_LEN];
		size_t chained = chain_stub.chained, i;
		uint64_t first_seq = 0;

		/* `own` reads into one buffer, so the first sequence is kept
		 * before the second record is read over it. */
		CHECK(own(KEY_A, one, &rec, &node, &note) && (first_seq = fzn_record_seq(rec)) > 0u
		              && own(KEY_A, two, &rec, &node, &note)
		              && fzn_record_seq(rec) == first_seq + 1u
		              && memcmp(fzn_record_prev(rec), zero, sizeof(zero)) != 0,
		      "the second note's record follows the first's, naming one before it");
		unchained.chain = NULL;
		note = titled("unchained", "");
		CHECK(fzn_notes_create(&unchained, root, FZN_NOTE_TYPE_NOTE, &note, 5004u, stray)
		                      == FZN_NOTES_ERR_MALFORMED
		              && chain_stub.chained == chained,
		      "an author with no chain writes nothing");
		chain_stub.refuse = 1;
		CHECK(fzn_notes_create(&a, root, FZN_NOTE_TYPE_NOTE, &note, 5004u, stray)
		                      == FZN_NOTES_ERR_BACKEND
		              && fzn_notes_view_load(&store, &author_view) == FZN_NOTES_OK
		              && fzn_notes_children(&author_view, root, out, 8u, &n, &cut)
		                         == FZN_NOTES_OK
		              && n == 3u,
		      "a chain that will not write leaves no note in the index");
		chain_stub.refuse = 0;
		/* A STORE FROM BEFORE THE CHAIN: its record of a note at a sequence
		 * past where the chain stands. Said, not silently dropped. */
		for (i = 0; i < chain_stub.count; i++)
			if (memcmp(chain_stub.issuer[i], KEY_A, FZN_PUBKEY_LEN) == 0)
				break;
		if (i < chain_stub.count) {
			uint64_t was = chain_stub.seq[i];

			/* Below `two`'s record, and on no sequence another of
			 * `two`'s records holds. */
			chain_stub.seq[i] = 0;
			CHECK(fzn_notes_edit(&a, two, 0u, NULL, FZN_NOTE_FLAG_PINNED, 0u, 5005u)
			              == FZN_NOTES_ERR_SHAPE,
			      "an edit the index holds a later record of is refused, not dropped");
			chain_stub.seq[i] = was;
		}
	}

	/* ---- edit */
	CHECK(own(KEY_A, one, &rec, &node, &note), "fixture: the first note");
	seq_before = fzn_record_seq(rec);
	with = titled("oat milk", "");
	CHECK(fzn_notes_edit(&a, one, FZN_NOTES_EDIT_TITLE, &with, 0u, 0u, 6000u) == FZN_NOTES_OK
	              && own(KEY_A, one, &rec, &node, &note) && says(&note, "oat milk", "two pints")
	              && note.created_at_ms == 5000u && note.edited_at_ms == 6000u
	              && fzn_record_seq(rec) > seq_before && fzn_tree_is_root(node.parent),
	      "a rename keeps the text, the creation time and the place");
	CHECK(fzn_notes_edit(&a, one, 0u, NULL, FZN_NOTE_FLAG_TRASHED | FZN_NOTE_FLAG_PINNED, 0u,
	                     6001u)
	              == FZN_NOTES_OK
	              && own(KEY_A, one, &rec, &node, &note)
	              && (note.flags & FZN_NOTE_FLAG_TRASHED) && (note.flags & FZN_NOTE_FLAG_PINNED),
	      "a note is trashed and pinned");
	with = titled("", "three pints");
	CHECK(fzn_notes_edit(&a, one, FZN_NOTES_EDIT_TEXT, &with, 0u, 0u, 6002u) == FZN_NOTES_OK
	              && own(KEY_A, one, &rec, &node, &note) && says(&note, "oat milk", "three pints")
	              && (note.flags & FZN_NOTE_FLAG_TRASHED) && (note.flags & FZN_NOTE_FLAG_PINNED),
	      "editing the text neither un-trashes nor unpins it");
	CHECK(fzn_notes_edit(&a, one, 0u, NULL, 0u, FZN_NOTE_FLAG_TRASHED, 6003u) == FZN_NOTES_OK
	              && own(KEY_A, one, &rec, &node, &note)
	              && !(note.flags & FZN_NOTE_FLAG_TRASHED) && (note.flags & FZN_NOTE_FLAG_PINNED),
	      "and is brought back from the trash, still pinned");
	/* ---- the content is a blob, sec 514: a text of any length up to the
	 * payload's bound is sealed whole; a flag edit keeps the reference, a
	 * content edit seals a new one, and a note whose content is not here
	 * can be flagged and not edited. */
	{
		static uint8_t long_text[5000];
		fzn_note_blob_ref_t first;

		memset(long_text, 'x', sizeof(long_text));
		memset(&with, 0, sizeof(with));
		with.text = long_text;
		with.text_len = sizeof(long_text);
		CHECK(fzn_notes_edit(&a, one, FZN_NOTES_EDIT_TEXT, &with, 0u, 0u, 6004u)
		              == FZN_NOTES_OK
		              && own(KEY_A, one, &rec, &node, &note) && note.text_len == 5000u
		              && note.title_len == 8u && memcmp(note.title, "oat milk", 8u) == 0
		              && own_ref.length == 9u + 8u + 5000u,
		      "a long text is sealed whole beside the title");
		first = own_ref;
		CHECK(fzn_notes_edit(&a, one, 0u, NULL, 0u, FZN_NOTE_FLAG_PINNED, 6005u) == FZN_NOTES_OK
		              && own(KEY_A, one, &rec, &node, &note)
		              && memcmp(&own_ref, &first, sizeof(first)) == 0,
		      "unpinning keeps the reference: the same content under the same key");
		with = titled("", "short again");
		CHECK(fzn_notes_edit(&a, one, FZN_NOTES_EDIT_TEXT, &with, 0u, 0u, 6006u)
		              == FZN_NOTES_OK
		              && own(KEY_A, one, &rec, &node, &note)
		              && says(&note, "oat milk", "short again")
		              && memcmp(own_ref.root, first.root, sizeof(first.root)) != 0,
		      "and a text edit seals a new blob");
		blob_stub.refuse = 1;
		with = titled("", "unsealed");
		CHECK(fzn_notes_edit(&a, one, FZN_NOTES_EDIT_TEXT, &with, 0u, 0u, 6007u)
		              != FZN_NOTES_OK
		              && own(KEY_A, one, &rec, &node, &note)
		              && says(&note, "oat milk", "short again"),
		      "a seal that fails writes nothing");
		blob_stub.refuse = 0;
		with = titled("gone", "soon");
		CHECK(fzn_notes_create(&a, root, FZN_NOTE_TYPE_NOTE, &with, 6008u, stray)
		              == FZN_NOTES_OK
		              && own(KEY_A, stray, &rec, &node, &note),
		      "fixture: a note whose content is about to go");
		blob_stub_drop(&own_ref);
		with = titled("renamed", "");
		CHECK(fzn_notes_edit(&a, stray, FZN_NOTES_EDIT_TITLE, &with, 0u, 0u, 6009u)
		              == FZN_NOTES_ERR_PENDING,
		      "a note whose content is not here cannot have it edited");
		CHECK(fzn_notes_edit(&a, stray, 0u, NULL, FZN_NOTE_FLAG_TRASHED, 0u, 6010u)
		              == FZN_NOTES_OK
		              && !own(KEY_A, stray, &rec, &node, &note),
		      "and can still be trashed, its content still not here");
	}
	CHECK(fzn_notes_edit(&a, one, 0u, NULL, FZN_NOTE_FLAG_TRASHED, FZN_NOTE_FLAG_TRASHED, 1u)
	              == FZN_NOTES_ERR_MALFORMED,
	      "setting and clearing one flag at once is refused");
	CHECK(fzn_notes_edit(&a, one, 0u, NULL, 0x08u, 0u, 1u) == FZN_NOTES_ERR_MALFORMED,
	      "version 1's blob flag is no flag an edit may set");
	CHECK(fzn_notes_edit(&a, one, 0u, NULL, 0u, 0u, 1u) == FZN_NOTES_ERR_MALFORMED,
	      "an edit that changes nothing is refused");
	CHECK(fzn_notes_edit(&a, root, 0u, NULL, FZN_NOTE_FLAG_PINNED, 0u, 1u)
	              == FZN_NOTES_ERR_ABSENT,
	      "the root is not a note");
	memset(stray, 0x77, sizeof(stray));
	CHECK(fzn_notes_edit(&a, stray, 0u, NULL, FZN_NOTE_FLAG_PINNED, 0u, 1u)
	              == FZN_NOTES_ERR_ABSENT,
	      "a note nobody holds is absent");

	/* ---- labels survive an edit that does not name them, as fuzzypickles
	 * found theirs did not (their sec 146) */
	{
		static const uint8_t labels[] = { 'h', 'o', 'm', 'e', 0, 'd', 'a', 'i', 'r', 'y' };
		uint8_t tagged[FZN_TREE_ID_LEN];
		const uint8_t *label = NULL;
		size_t label_len = 0;

		note = titled("cheese", "cheddar");
		note.labels = labels;
		note.labels_len = sizeof(labels);
		CHECK(fzn_notes_create(&a, root, FZN_NOTE_TYPE_NOTE, &note, 6500u, tagged)
		              == FZN_NOTES_OK,
		      "fixture: a note with two labels");
		with = titled("brie", "");
		CHECK(fzn_notes_edit(&a, tagged, FZN_NOTES_EDIT_TITLE, &with, 0u, 0u, 6600u)
		              == FZN_NOTES_OK
		              && own(KEY_A, tagged, &rec, &node, &note)
		              && note.labels_len == sizeof(labels)
		              && memcmp(note.labels, labels, sizeof(labels)) == 0
		              && fzn_note_label_count(&note) == 2u,
		      "a rename keeps the note's labels");
		memset(&with, 0, sizeof(with));
		with.labels = labels + 5;
		with.labels_len = 5u;
		CHECK(fzn_notes_edit(&a, tagged, FZN_NOTES_EDIT_LABELS, &with, 0u, 0u, 6700u)
		              == FZN_NOTES_OK
		              && own(KEY_A, tagged, &rec, &node, &note)
		              && fzn_note_label_count(&note) == 1u
		              && fzn_note_label(&note, 0u, &label, &label_len) == FZN_NOTE_OK
		              && label_len == 5u && memcmp(label, "dairy", 5u) == 0
		              && says(&note, "brie", "cheddar"),
		      "and an edit naming them replaces them, keeping the rest");
	}

	/* ---- another writer's note */
	note = titled("B's note", "from the phone");
	CHECK(fzn_notes_create(&b, folder, FZN_NOTE_TYPE_NOTE, &note, 7000u, theirs)
	              == FZN_NOTES_OK,
	      "a sibling writes a note into the folder");
	with = titled("renamed here", "");
	CHECK(fzn_notes_edit(&a, theirs, FZN_NOTES_EDIT_TITLE, &with, 0u, 0u, 7100u)
	              == FZN_NOTES_OK
	              && own(KEY_A, theirs, &rec, &node, &note)
	              && says(&note, "renamed here", "from the phone")
	              && note.created_at_ms == 7000u
	              && memcmp(node.parent, folder, sizeof(folder)) == 0,
	      "this host's edit of it keeps its text, its creation and its place");
	CHECK(own(KEY_B, theirs, &rec, &node, &note) && says(&note, "B's note", "from the phone"),
	      "and joins the sibling's claim rather than replacing it");
	CHECK(fzn_notes_edit(&a, theirs, 0u, NULL, FZN_NOTE_FLAG_PINNED, 0u, 7200u) == FZN_NOTES_OK
	              && own(KEY_A, theirs, &rec, &node, &note)
	              && says(&note, "renamed here", "from the phone"),
	      "a second edit starts from this host's own claim, not the sibling's");
	/* WRITTEN OVER, FOLDED, sec 1987: A's edit names B's claim, so the view
	 * shows the note once, A's; B's edit then starts from A's version, the
	 * one shown, and names it; a version B writes knowing nothing of A's is
	 * a conflict beside it, which A's next edit settles. */
	{
		size_t shown = 0, k;
		const fzn_tree_node_t *head = NULL;
		fzn_note_meta_t meta;

		CHECK(fzn_notes_view_load(&store, &author_view) == FZN_NOTES_OK && author_view.folded == 1u,
		      "the sibling's version A's edit was written over is folded");
		for (k = 0; k < author_view.count; k++)
			if (memcmp(author_view.nodes[k].id, theirs, sizeof(theirs)) == 0) {
				shown++;
				head = &author_view.nodes[k];
			}
		CHECK(shown == 1u && head
		              && fzn_note_meta_open(head->content_type, head->content, head->content_len, &meta)
		                         == FZN_NOTE_OK
		              && meta.base_count == 1u && (meta.flags & FZN_NOTE_FLAG_PINNED),
		      "and the note is shown once, A's version, naming the one it was written over");
		with = titled("renamed on the phone", "");
		CHECK(fzn_notes_edit(&b, theirs, FZN_NOTES_EDIT_TITLE, &with, 0u, 0u, 7300u) == FZN_NOTES_OK
		              && own(KEY_B, theirs, &rec, &node, &note)
		              && says(&note, "renamed on the phone", "from the phone")
		              && (note.flags & FZN_NOTE_FLAG_PINNED),
		      "the sibling's next edit starts from A's version, which it was shown");
		shown = 0;
		CHECK(fzn_notes_view_load(&store, &author_view) == FZN_NOTES_OK && author_view.folded == 1u,
		      "and A's version is folded under it in turn");
		for (k = 0; k < author_view.count; k++)
			shown += memcmp(author_view.nodes[k].id, theirs, sizeof(theirs)) == 0;
		CHECK(shown == 1u && fzn_notes_contested(&author_view, NULL, 0u) == 0u,
		      "once, and no contest");
	}

	/* ---- move */
	CHECK(fzn_notes_move(&a, two, folder, 8000u) == FZN_NOTES_OK
	              && own(KEY_A, two, &rec, &node, &note)
	              && memcmp(node.parent, folder, sizeof(folder)) == 0
	              && says(&note, "milk", "two pints") && note.edited_at_ms == 8000u,
	      "a move changes the parent and keeps the note");
	/* Two children: the sibling's note, shown once since sec 1987, and this. */
	CHECK(fzn_notes_view_load(&store, &author_view) == FZN_NOTES_OK
	              && fzn_notes_children(&author_view, folder, out, 8u, &n, &cut) == FZN_NOTES_OK
	              && n == 2u && memcmp(out[1]->id, two, sizeof(two)) == 0,
	      "and puts it last among the folder's children");
	CHECK(fzn_notes_move(&a, two, two, 8001u) == FZN_NOTES_ERR_MALFORMED,
	      "a note is not its own parent");
	/* NOR UNDER ITS OWN DESCENDANT, sec 453: `two` is in the folder now,
	 * and `deep` under `two`. */
	{
		uint8_t deep[FZN_TREE_ID_LEN];

		note = titled("deep", "");
		CHECK(fzn_notes_create(&a, two, FZN_NOTE_TYPE_NOTE, &note, 8002u, deep)
		              == FZN_NOTES_OK,
		      "fixture: a note under the moved one");
		CHECK(fzn_notes_move(&a, folder, two, 8003u) == FZN_NOTES_ERR_MALFORMED,
		      "a folder does not move under its own child");
		CHECK(fzn_notes_move(&a, folder, deep, 8003u) == FZN_NOTES_ERR_MALFORMED
		              && own(KEY_A, folder, &rec, &node, &note)
		              && memcmp(node.parent, root, sizeof(root)) == 0,
		      "nor under its grandchild, and it stays where it was");
		CHECK(fzn_notes_move(&a, deep, folder, 8004u) == FZN_NOTES_OK,
		      "while a note moves up under its own ancestor");
	}
	CHECK(fzn_notes_move(&a, stray, folder, 8001u) == FZN_NOTES_ERR_ABSENT,
	      "a note nobody holds does not move");

	/* ---- a random source that answers zeros does not make the root */
	{
		static const fzn_random_ops_t zeros = { zero_fill, NULL };
		fzn_notes_author_t z = a;

		z.rng = &zeros;
		note = titled("zeros", "");
		CHECK(fzn_notes_create(&z, root, FZN_NOTE_TYPE_NOTE, &note, 8500u, stray)
		              == FZN_NOTES_OK
		              && !fzn_tree_is_root(stray),
		      "an all-zero id is not taken: that is the root");
	}

	/* ---- a note this build cannot read is not edited */
	{
		uint8_t subject[FZN_SUBJECT_LEN], body[FZN_RECORD_BODY_MAX], bad[8];
		fzn_sign_ops_t signer = { NULL, toy_sign, KEY_B };
		size_t body_len = 0, len = 0;

		memset(bad, 0xee, sizeof(bad));
		memset(subject, 0x66, sizeof(subject));
		CHECK(fzn_tree_body(folder, 1u, 0x7777u, bad, sizeof(bad), body, sizeof(body),
		                    &body_len)
		                      == FZN_TREE_OK
		              && fzn_record_sign(KEY_B, subject, FZN_NOTE_STREAM, FZN_NOTE_KIND, 900u, NULL,
		                                 1u, body, body_len, &signer, buf[0], FZN_RECORD_MAX_LEN,
		                                 &len)
		                         == FZN_RECORD_OK,
		      "fixture: a node from a newer host this build cannot read");
		buf_len[0] = len;
		CHECK(put(0, NULL) == FZN_NOTES_OK, "fixture: it is held");
		CHECK(fzn_notes_edit(&a, subject, 0u, NULL, FZN_NOTE_FLAG_PINNED, 0u, 9000u)
		              == FZN_NOTES_ERR_SHAPE,
		      "editing it is refused rather than writing its fields back empty");
		CHECK(fzn_notes_get(&store, subject, KEY_A, buf[1], FZN_RECORD_MAX_LEN, &len)
		              == FZN_NOTES_ERR_ABSENT,
		      "and nothing was written for it");
	}
}

/* ---- purge, sec 427 ---------------------------------------------------- */

static int held_claims(const uint8_t id[FZN_TREE_ID_LEN])
{
	uint8_t out[FZN_RECORD_MAX_LEN];
	size_t len = 0;

	return (fzn_notes_get(&store, id, KEY_A, out, sizeof(out), &len) == FZN_NOTES_OK)
	       + (fzn_notes_get(&store, id, KEY_B, out, sizeof(out), &len) == FZN_NOTES_OK);
}

/* Heard from lately: KEY_C while `hear_c` is set, nobody else. */
static int hear_c;
static unsigned heard_asked;

static int heard_stub(void *ctx, const uint8_t host[FZN_PUBKEY_LEN], uint64_t now_ms)
{
	(void)ctx;
	(void)now_ms;
	heard_asked++;
	return hear_c && memcmp(host, KEY_C, FZN_PUBKEY_LEN) == 0;
}

/* ---- a change the emptying never saw, sec 2023 -------------------------- */

static void test_purge_outlived(void)
{
	static struct row was[MEM_ROWS];
	static uint8_t later[FZN_RECORD_MAX_LEN];
	fzn_sign_ops_t ops_a, ops_b;
	fzn_notes_author_t a = author_as(KEY_A, &ops_a), b = author_as(KEY_B, &ops_b);
	fzn_notes_writer_t hosts[1];
	uint8_t root[FZN_TREE_ID_LEN], id[FZN_TREE_ID_LEN];
	fzn_note_t note;
	size_t later_len = 0;
	int complete = -1, wrote = 0;

	wipe();
	memset(root, 0, sizeof(root));
	memcpy(hosts[0].key, KEY_B, FZN_PUBKEY_LEN);
	note = titled("errands", "bread");
	CHECK(fzn_notes_create(&a, root, FZN_NOTE_TYPE_NOTE, &note, 1u, id) == FZN_NOTES_OK
	              && fzn_notes_edit(&b, id, 0u, NULL, FZN_NOTE_FLAG_PINNED, 0u, 2u) == FZN_NOTES_OK,
	      "fixture: a note A and B have both written");
	CHECK(fzn_notes_purge_outlived(&store, id), "a note nobody trashed is one a purge would take a change from");
	/* B'S CHANGE MADE APART: B writes again on a copy of the store, and
	 * the store goes back to before it, as a device switched off holds it. */
	memcpy(was, rows, sizeof(rows));
	CHECK(fzn_notes_edit(&b, id, 0u, NULL, 0u, FZN_NOTE_FLAG_PINNED, 3u) == FZN_NOTES_OK
	              && fzn_notes_get(&store, id, KEY_B, later, sizeof(later), &later_len) == FZN_NOTES_OK,
	      "fixture: B's change, made apart");
	memcpy(rows, was, sizeof(rows));
	CHECK(fzn_notes_edit(&a, id, 0u, NULL, FZN_NOTE_FLAG_TRASHED, 0u, 4u) == FZN_NOTES_OK
	              && !fzn_notes_purge_outlived(&store, id),
	      "trashed over B's version, the note has nothing the emptying did not see");
	CHECK(fzn_notes_purge_add(&store, id, fzn_notes_asking(hosts, 1u), 5u, &complete) == FZN_NOTES_OK
	              && fzn_notes_purge_pending(&store, id),
	      "fixture: the trash emptied, B asked");
	CHECK(!fzn_notes_purge_withdraw(&store, id) && fzn_notes_purge_pending(&store, id),
	      "with nothing outliving it, a purge is not withdrawn");
	CHECK(fzn_notes_put(&store, later, later_len, own_hosts(), &VERIFY, &wrote, NULL) == FZN_NOTES_OK && wrote
	              && fzn_notes_purge_outlived(&store, id) && !fzn_notes_purge_pending(&store, id)
	              && held_claims(id) == 2 && !fzn_notes_purged(&store, id),
	      "B's change arriving withdraws the purge, and both versions are held");
	{
		size_t queued = 9;

		CHECK(fzn_notes_purge_trash(&store, &author_view, KEY_A, fzn_notes_asking(hosts, 1u), 6u, &queued)
		              == FZN_NOTES_OK
		              && queued == 0u && !fzn_notes_purge_pending(&store, id),
		      "emptying the trash leaves a note whose other version nobody trashed");
	}
	CHECK(fzn_notes_purge_add(&store, id, fzn_notes_asking(hosts, 1u), 6u, &complete) == FZN_NOTES_OK
	              && fzn_notes_purge_finish(&store, id) == FZN_NOTES_OK && held_claims(id) == 2
	              && !fzn_notes_purge_pending(&store, id) && !fzn_notes_purged(&store, id),
	      "a purge finished over a change it never saw erases nothing, and goes");
	/* A RESTORE ELSEWHERE is a change too: B untrashes over A's trash. */
	CHECK(fzn_notes_edit(&a, id, 0u, NULL, FZN_NOTE_FLAG_TRASHED, 0u, 7u) == FZN_NOTES_OK
	              && fzn_notes_edit(&b, id, 0u, NULL, FZN_NOTE_FLAG_TRASHED, 0u, 8u) == FZN_NOTES_OK
	              && !fzn_notes_purge_outlived(&store, id),
	      "fixture: trashed by both, written over in turn");
	CHECK(fzn_notes_purge_add(&store, id, fzn_notes_asking(hosts, 1u), 9u, &complete) == FZN_NOTES_OK
	              && fzn_notes_edit(&b, id, 0u, NULL, 0u, FZN_NOTE_FLAG_TRASHED, 10u) == FZN_NOTES_OK
	              && !fzn_notes_purge_pending(&store, id) && held_claims(id) == 2,
	      "a version restored over the trash withdraws the purge");
}

static void test_purge(void)
{
	fzn_sign_ops_t ops_a, ops_b;
	fzn_notes_author_t a = author_as(KEY_A, &ops_a), b = author_as(KEY_B, &ops_b);
	fzn_notes_writer_t hosts[3];
	fzn_notes_asking_t zeroed;
	fzn_notes_purge_t p = { 0 };
	uint8_t root[FZN_TREE_ID_LEN], one[FZN_TREE_ID_LEN], two[FZN_TREE_ID_LEN];
	uint8_t three[FZN_TREE_ID_LEN], due[4][FZN_TREE_ID_LEN];
	fzn_note_t note;
	size_t n = 0, erased = 0;
	int complete = -1;

	wipe();
	memset(root, 0, sizeof(root));
	memset(&zeroed, 0, sizeof(zeroed));
	memcpy(hosts[0].key, KEY_B, FZN_PUBKEY_LEN);
	memcpy(hosts[1].key, KEY_C, FZN_PUBKEY_LEN);
	memcpy(hosts[2].key, KEY_B, FZN_PUBKEY_LEN);
	note = titled("to go", "");
	CHECK(fzn_notes_create(&a, root, FZN_NOTE_TYPE_NOTE, &note, 1u, one) == FZN_NOTES_OK,
	      "fixture: a note");
	/* B edits it too, so it carries two claims; A trashes it over B's, so
	 * it is a note emptied as a trash empties one (sec 2023). */
	CHECK(fzn_notes_edit(&b, one, 0u, NULL, FZN_NOTE_FLAG_PINNED, 0u, 2u) == FZN_NOTES_OK
	              && fzn_notes_edit(&a, one, 0u, NULL, FZN_NOTE_FLAG_TRASHED, 0u, 3u) == FZN_NOTES_OK
	              && held_claims(one) == 2 && !fzn_notes_purge_outlived(&store, one),
	      "fixture: two writers' claims on it, trashed over both");

	CHECK(fzn_notes_purge_add(&store, one, zeroed, 10u, &complete) == FZN_NOTES_ERR_MALFORMED
	              && complete == 0 && !fzn_notes_purge_pending(&store, one),
	      "an unspelled set is refused, not read as nobody to ask");
	CHECK(fzn_notes_purge_add(&store, one, fzn_notes_asking(hosts, 3u), 10u, &complete)
	              == FZN_NOTES_OK
	              && complete == 0 && fzn_notes_purge_pending(&store, one),
	      "a purge is queued");
	CHECK(fzn_notes_purge_get(&store, one, &p) == FZN_NOTES_OK && p.asked_count == 2u
	              && p.queued_at_ms == 10u,
	      "with a host named twice asked once");
	CHECK(fzn_notes_purge_add(&store, one, fzn_notes_asking(hosts, 1u), 11u, &complete)
	              == FZN_NOTES_OK
	              && fzn_notes_purge_get(&store, one, &p) == FZN_NOTES_OK && p.asked_count == 2u
	              && p.queued_at_ms == 10u,
	      "queuing it again keeps the set pinned the first time");

	CHECK(fzn_notes_purge_answer(&store, one, KEY_A, &complete) == FZN_NOTES_OK && !complete,
	      "a host outside the pinned set does not advance it");
	CHECK(fzn_notes_purge_answer(&store, one, KEY_B, &complete) == FZN_NOTES_OK && !complete,
	      "one answer of two is not consent");
	CHECK(fzn_notes_purge_answer(&store, one, KEY_C, &complete) == FZN_NOTES_OK && complete,
	      "the last answer is");
	CHECK(fzn_notes_purge_answer(&store, one, KEY_C, &complete) == FZN_NOTES_OK && complete,
	      "and answering again changes nothing");
	{
		fzn_persist_ops_t no_remove = OPS;
		fzn_notes_store_t fixed;

		no_remove.remove = NULL;
		CHECK(fzn_notes_store_init(&fixed, &no_remove, &HASH) == FZN_NOTES_OK
		              && fzn_notes_purge_finish(&fixed, one) == FZN_NOTES_ERR_UNSUPPORTED
		              && fzn_notes_erase_note(&fixed, one, &erased) == FZN_NOTES_ERR_UNSUPPORTED
		              && fzn_notes_purge_pending(&store, one) && held_claims(one) == 2
		              && !fzn_notes_purged(&store, one),
		      "a store that cannot forget does not finish, keeps the purge, and marks nothing");
	}
	/* B's record of the note, kept to offer again once it is purged. */
	{
		static uint8_t kept[FZN_RECORD_MAX_LEN];
		size_t kept_len = 0;
		int wrote = 1;

		CHECK(fzn_notes_get(&store, one, KEY_B, kept, sizeof(kept), &kept_len) == FZN_NOTES_OK,
		      "fixture: B's record of the note");
		note = titled("bystander", "");
		CHECK(fzn_notes_create(&a, root, FZN_NOTE_TYPE_NOTE, &note, 4u, three) == FZN_NOTES_OK,
		      "fixture: a note nobody is purging");
		CHECK(fzn_notes_purge_finish(&store, one) == FZN_NOTES_OK && held_claims(one) == 0
		              && !fzn_notes_purge_pending(&store, one),
		      "finishing erases every writer's claim, then the purge");
		CHECK(held_claims(three) == 1, "and leaves every other note alone");
		/* THE MARK, sec 518: the note's records are still in its writers'
		 * streams, and none of them is filed again. */
		CHECK(fzn_notes_purged(&store, one) && !fzn_notes_purged(&store, three),
		      "the purged note is marked, and the bystander is not");
		CHECK(fzn_notes_put(&store, kept, kept_len, own_hosts(), &VERIFY, &wrote, NULL)
		                      == FZN_NOTES_ERR_PURGED
		              && held_claims(one) == 0,
		      "a record of the purged note offered again is refused, and nothing is filed");
		CHECK(fzn_notes_edit(&b, three, 0u, NULL, FZN_NOTE_FLAG_PINNED, 0u, 5u) == FZN_NOTES_OK
		              && held_claims(three) == 2,
		      "while another note takes a new writer's record as before");
	}

	/* ---- retry */
	note = titled("second", "");
	note.flags = FZN_NOTE_FLAG_TRASHED; /* emptied as a trash is, sec 2023 */
	CHECK(fzn_notes_create(&a, root, FZN_NOTE_TYPE_NOTE, &note, 3u, two) == FZN_NOTES_OK
	              && fzn_notes_purge_add(&store, two, fzn_notes_asking(hosts, 2u), 100u,
	                                     &complete)
	                         == FZN_NOTES_OK,
	      "fixture: a second purge");
	CHECK(fzn_notes_purge_due(&store, 1000u, due, 4u, &n) == FZN_NOTES_OK && n == 1u
	              && memcmp(due[0], two, sizeof(two)) == 0,
	      "a purge never asked is due");
	CHECK(fzn_notes_purge_due(&store, 1000u + FZN_NOTES_PURGE_RETRY_MS - 1u, due, 4u, &n)
	                      == FZN_NOTES_OK
	              && n == 0u,
	      "and not again before the retry interval");
	CHECK(fzn_notes_purge_due(&store, 1000u + FZN_NOTES_PURGE_RETRY_MS, due, 4u, &n)
	                      == FZN_NOTES_OK
	              && n == 1u,
	      "but at it");
	/* A CLOCK SET BACK, sec 469: the stamp is now in the future. A purge
	 * waiting for the clock to reach it would be wedged until it did --
	 * fuzzypickles met that on a phone booted years ahead -- so it is due at
	 * once and stamped again from the clock as it now reads. */
	CHECK(fzn_notes_purge_due(&store, 500u, due, 4u, &n) == FZN_NOTES_OK && n == 1u,
	      "a purge stamped in the future is due at once, not when the clock reaches it");
	CHECK(fzn_notes_purge_due(&store, 500u + FZN_NOTES_PURGE_RETRY_MS - 1u, due, 4u, &n)
	                      == FZN_NOTES_OK
	              && n == 0u,
	      "and is stamped again, so it is not asked again before an interval from then");

	/* ---- releasing what the silent pin, sec 472 */
	{
		uint8_t four[FZN_TREE_ID_LEN];
		size_t released = 9, finished = 9;

		CHECK(fzn_notes_purge_release(&store, 100u + 1000u, 1000u, heard_stub, NULL, &released,
		                              &finished)
		                      == FZN_NOTES_OK
		              && released == 0u && finished == 0u && fzn_notes_purge_pending(&store, two),
		      "a purge exactly the age old releases nobody");
		hear_c = 1;
		CHECK(fzn_notes_purge_release(&store, 100u + 1001u, 1000u, heard_stub, NULL, &released,
		                              &finished)
		                      == FZN_NOTES_OK
		              && released == 1u && finished == 0u && fzn_notes_purge_pending(&store, two)
		              && fzn_notes_purge_get(&store, two, &p) == FZN_NOTES_OK
		              && p.answered[0] && !p.answered[1],
		      "past it, the silent host is released and one heard from lately still pins");
		hear_c = 0;
		CHECK(fzn_notes_purge_release(&store, 100u + 1001u, 1000u, heard_stub, NULL, &released,
		                              &finished)
		                      == FZN_NOTES_OK
		              && released == 1u && finished == 1u && !fzn_notes_purge_pending(&store, two)
		              && held_claims(two) == 0,
		      "and once every host is answered or silent, the purge finishes");

		note = titled("fourth", "");
		note.flags = FZN_NOTE_FLAG_TRASHED; /* emptied as a trash is, sec 2023 */
		CHECK(fzn_notes_create(&a, root, FZN_NOTE_TYPE_NOTE, &note, 5u, four) == FZN_NOTES_OK
		              && fzn_notes_purge_add(&store, four, fzn_notes_asking(hosts, 2u),
		                                     1000000u, &complete)
		                         == FZN_NOTES_OK,
		      "fixture: a purge queued while the clock read far ahead");
		heard_asked = 0;
		CHECK(fzn_notes_purge_release(&store, 5000u, 1000u, heard_stub, NULL, &released,
		                              &finished)
		                      == FZN_NOTES_OK
		              && released == 0u && heard_asked == 0u
		              && fzn_notes_purge_get(&store, four, &p) == FZN_NOTES_OK
		              && p.queued_at_ms == 5000u,
		      "a purge queued in the future is stamped again from now, releasing nobody");
		CHECK(fzn_notes_purge_release(&store, 6001u, 1000u, heard_stub, NULL, &released,
		                              &finished)
		                      == FZN_NOTES_OK
		              && finished == 1u && !fzn_notes_purge_pending(&store, four),
		      "and ages from then, not from the clock that was wrong");

		/* EVERY HOST ANSWERED AND NOTHING FINISHED IT -- the erase after the
		 * last answer failed, as fuzzypickles found theirs could. Nobody is
		 * left to release, and the purge must finish anyway. */
		{
			uint8_t five[FZN_TREE_ID_LEN];

			note = titled("fifth", "");
			note.flags = FZN_NOTE_FLAG_TRASHED; /* emptied as a trash is, sec 2023 */
			CHECK(fzn_notes_create(&a, root, FZN_NOTE_TYPE_NOTE, &note, 6u, five) == FZN_NOTES_OK
			              && fzn_notes_purge_add(&store, five, fzn_notes_asking(hosts, 2u), 6001u,
			                                     &complete) == FZN_NOTES_OK
			              && fzn_notes_purge_answer(&store, five, KEY_B, &complete) == FZN_NOTES_OK
			              && fzn_notes_purge_answer(&store, five, KEY_C, &complete) == FZN_NOTES_OK
			              && complete && fzn_notes_purge_pending(&store, five),
			      "fixture: a purge every host answered, its erase never made");
			CHECK(fzn_notes_purge_release(&store, 6001u + 1001u, 1000u, heard_stub, NULL,
			                              &released, &finished) == FZN_NOTES_OK
			              && released == 0u && finished == 1u
			              && !fzn_notes_purge_pending(&store, five) && held_claims(five) == 0,
			      "a purge every host had answered was never finished by a release");
		}
		CHECK(fzn_notes_purge_release(&store, 6001u, 1000u, NULL, NULL, &released, &finished)
		              == FZN_NOTES_ERR_MALFORMED,
		      "with no measure of who was heard, nothing is released");
	}

	/* ---- the bound */
	{
		uint8_t id[FZN_TREE_ID_LEN];
		size_t i;
		int ok = 1;

		uint8_t queued[FZN_NOTES_PURGE_MAX][FZN_TREE_ID_LEN];

		CHECK(fzn_notes_purge_list(&store, queued, FZN_NOTES_PURGE_MAX, &n) == FZN_NOTES_OK
		              && n == 0u,
		      "fixture: the queue is empty, every purge above finished");
		memset(id, 0x40, sizeof(id));
		for (i = 0; i < FZN_NOTES_PURGE_MAX && ok; i++) {
			id[0] = (uint8_t)i;
			ok = fzn_notes_purge_add(&store, id, fzn_notes_asking(hosts, 1u), 7u, &complete)
			     == FZN_NOTES_OK;
		}
		CHECK(ok, "fixture: the queue fills to its bound");
		id[0] = 0xffu;
		CHECK(fzn_notes_purge_add(&store, id, fzn_notes_asking(hosts, 1u), 7u, &complete)
		              == FZN_NOTES_ERR_FULL
		              && !fzn_notes_purge_pending(&store, id),
		      "one purge past the bound is refused, and nothing queued");
	}

	/* ---- a host on its own */
	CHECK(fzn_notes_purge_add(&store, root, fzn_notes_asking(NULL, 0u), 5u, &complete)
	                      == FZN_NOTES_OK
	              && complete && !fzn_notes_purge_pending(&store, root),
	      "nobody to ask is consent at once, with nothing queued");

	/* ---- emptying the trash */
	wipe();
	note = titled("trashed", "");
	CHECK(fzn_notes_create(&a, root, FZN_NOTE_TYPE_NOTE, &note, 1u, one) == FZN_NOTES_OK
	              && fzn_notes_edit(&a, one, 0u, NULL, FZN_NOTE_FLAG_TRASHED, 0u, 2u)
	                         == FZN_NOTES_OK,
	      "fixture: a trashed note of A's");
	note = titled("kept", "");
	CHECK(fzn_notes_create(&a, root, FZN_NOTE_TYPE_NOTE, &note, 3u, two) == FZN_NOTES_OK,
	      "fixture: a note of A's not trashed");
	note = titled("B's trash", "");
	CHECK(fzn_notes_create(&b, root, FZN_NOTE_TYPE_NOTE, &note, 4u, three) == FZN_NOTES_OK
	              && fzn_notes_edit(&b, three, 0u, NULL, FZN_NOTE_FLAG_TRASHED, 0u, 5u)
	                         == FZN_NOTES_OK,
	      "fixture: a trashed note of B's");
	CHECK(fzn_notes_purge_trash(&store, &author_view, KEY_A, fzn_notes_asking(hosts, 1u), 9u,
	                            &n)
	                      == FZN_NOTES_OK
	              && n == 1u && fzn_notes_purge_pending(&store, one)
	              && !fzn_notes_purge_pending(&store, two)
	              && !fzn_notes_purge_pending(&store, three),
	      "emptying A's trash queues A's trashed note and nothing else");
	CHECK(fzn_notes_purge_trash(&store, &author_view, KEY_A, zeroed, 9u, &n)
	              == FZN_NOTES_ERR_MALFORMED,
	      "and refuses an unspelled set");
	CHECK(fzn_notes_purge_trash(&store, &author_view, KEY_B, fzn_notes_asking(NULL, 0u), 9u,
	                            &n)
	                      == FZN_NOTES_OK
	              && n == 1u && fzn_notes_get(&store, three, KEY_B, buf[0], FZN_RECORD_MAX_LEN,
	                                          &erased)
	                                     == FZN_NOTES_ERR_ABSENT
	              && !fzn_notes_purge_pending(&store, three),
	      "a host on its own empties its trash at once");

	/* ---- a purge row that will not read still holds the note back */
	{
		struct row *r = find(FZN_PERSIST_NOTE_PURGE, one);

		/* THE COUNT OF HOSTS, a u32 in the head since sec 2088, zeroed. */
		if (r)
			memset(r->bytes + FZN_PERSIST_HEAD_LEN + OFF_COUNT_FOR_TEST, 0, 4u);
		CHECK(r && fzn_notes_purge_get(&store, one, &p) == FZN_NOTES_ERR_SHAPE
		              && fzn_notes_purge_pending(&store, one),
		      "a damaged purge still counts as pending");
	}
	fzn_notes_purge_free(&p);
}

/* ---- a purge in an estate of a thousand hosts, sec 2088 ------------------ */

#define WIDE_HOSTS 1000u

/* The `i`th host of the wide estate: a key no other names. */
static void wide_key(uint8_t key[FZN_PUBKEY_LEN], size_t i)
{
	memset(key, 0x5a, FZN_PUBKEY_LEN);
	key[0] = (uint8_t)(i >> 8);
	key[1] = (uint8_t)i;
	key[FZN_PUBKEY_LEN - 1u] = (uint8_t)(i * 7u);
}

static size_t rows_in(fzn_persist_slot_t slot)
{
	size_t i, n = 0;

	for (i = 0; i < MEM_ROWS; i++)
		n += rows[i].used && rows[i].slot == slot;
	return n;
}

static void test_purge_wide(void)
{
	static fzn_notes_writer_t hosts[WIDE_HOSTS + 2u];
	fzn_sign_ops_t ops_a;
	fzn_notes_author_t a = author_as(KEY_A, &ops_a);
	fzn_notes_purge_t p;
	uint8_t root[FZN_TREE_ID_LEN], one[FZN_TREE_ID_LEN], two[FZN_TREE_ID_LEN];
	uint8_t key[FZN_PUBKEY_LEN];
	fzn_note_t note;
	size_t i, n = 0;
	int complete = -1, ok = 1;

	wipe();
	memset(&p, 0, sizeof(p));
	memset(root, 0, sizeof(root));
	for (i = 0; i < WIDE_HOSTS; i++)
		wide_key(hosts[i].key, i);
	/* TWO NAMED AGAIN, so the set is still deduplicated at this size. */
	wide_key(hosts[WIDE_HOSTS].key, 17u);
	wide_key(hosts[WIDE_HOSTS + 1u].key, WIDE_HOSTS - 1u);
	note = titled("to go from a thousand hosts", "");
	CHECK(fzn_notes_create(&a, root, FZN_NOTE_TYPE_NOTE, &note, 1u, one) == FZN_NOTES_OK
	              && fzn_notes_edit(&a, one, 0u, NULL, FZN_NOTE_FLAG_TRASHED, 0u, 2u) == FZN_NOTES_OK,
	      "fixture: a trashed note");
	CHECK(fzn_notes_purge_trash(&store, &author_view, KEY_A,
	                            fzn_notes_asking(hosts, WIDE_HOSTS + 2u), 10u, &n)
	                      == FZN_NOTES_OK
	              && n == 1u && fzn_notes_purge_pending(&store, one),
	      "emptying the trash in an estate of a thousand hosts queues the purge");
	CHECK(fzn_notes_purge_get(&store, one, &p) == FZN_NOTES_OK && p.asked_count == WIDE_HOSTS
	              && p.queued_at_ms == 10u,
	      "pinned to every host once");
	CHECK(rows_in(FZN_PERSIST_NOTE_PURGE) == 1u
	              && rows_in(FZN_PERSIST_NOTE_PURGE_HOSTS)
	                         == (WIDE_HOSTS + FZN_NOTES_PURGE_PIECE - 1u) / FZN_NOTES_PURGE_PIECE,
	      "held as a head and its hosts in pieces, no row grown with the estate");
	wide_key(key, 500u);
	CHECK(fzn_notes_purge_pins(&store, one, key) && !fzn_notes_purge_pins(&store, one, KEY_C),
	      "a host of the thousand is found pinned, one outside it is not");
	for (i = 0; i + 1u < WIDE_HOSTS && ok; i++) {
		wide_key(key, i);
		ok = fzn_notes_purge_answer(&store, one, key, &complete) == FZN_NOTES_OK && !complete;
	}
	CHECK(ok && fzn_notes_purge_pending(&store, one) && held_claims(one) == 1,
	      "every host but one answered: still waiting, the note held");
	CHECK(fzn_notes_purge_get(&store, one, &p) == FZN_NOTES_OK && p.asked_count == WIDE_HOSTS,
	      "and the set still reads whole");
	for (i = 0, n = 0; i < p.asked_count; i++)
		n += p.answered[i] ? 1u : 0u;
	CHECK(n == WIDE_HOSTS - 1u, "with every answer but one kept");
	wide_key(key, WIDE_HOSTS - 1u);
	CHECK(fzn_notes_purge_answer(&store, one, key, &complete) == FZN_NOTES_OK && complete,
	      "the last host's answer completes consent");
	{
		size_t asked = 0, answered = 0;

		CHECK(fzn_notes_purge_counts(&store, one, &asked, &answered) == FZN_NOTES_OK
		              && asked == WIDE_HOSTS && answered == WIDE_HOSTS
		              && !fzn_notes_purge_pins(&store, one, key),
		      "its head counts every answer, and the last host is pinned no longer");
	}
	CHECK(fzn_notes_purge_finish(&store, one) == FZN_NOTES_OK && !fzn_notes_purge_pending(&store, one)
	              && held_claims(one) == 0 && rows_in(FZN_PERSIST_NOTE_PURGE_HOSTS) == 0u,
	      "and the purge finishes, the note erased and every piece gone");

	/* RELEASED, sec 472, at this size too. */
	note = titled("released", "");
	CHECK(fzn_notes_create(&a, root, FZN_NOTE_TYPE_NOTE, &note, 3u, two) == FZN_NOTES_OK
	              && fzn_notes_edit(&a, two, 0u, NULL, FZN_NOTE_FLAG_TRASHED, 0u, 4u) == FZN_NOTES_OK
	              && fzn_notes_purge_add(&store, two, fzn_notes_asking(hosts, WIDE_HOSTS), 5u,
	                                     &complete)
	                         == FZN_NOTES_OK,
	      "fixture: a second purge of a thousand hosts");
	{
		size_t released = 0, finished = 0;

		hear_c = 0;
		CHECK(fzn_notes_purge_release(&store, 6000u, 1000u, heard_stub, NULL, &released,
		                              &finished)
		                      == FZN_NOTES_OK
		              && released == WIDE_HOSTS && finished == 1u
		              && !fzn_notes_purge_pending(&store, two) && held_claims(two) == 0,
		      "a thousand silent hosts are released and the purge finished");
	}

	/* THE OLD ROW, sec 427: a u8 count of at most 32, read as it was and
	 * written in the grown form at its first change. */
	{
		uint8_t blob[FZN_PERSIST_HEAD_LEN + 17u + (3u * (FZN_PUBKEY_LEN + 1u))];
		uint8_t *body = blob + FZN_PERSIST_HEAD_LEN;
		const uint8_t *three_keys[3] = { KEY_C, KEY_B, KEY_A };
		size_t asked = 0, answered = 0;

		memset(blob, 0, sizeof(blob));
		CHECK(fzn_persist_head_write(blob, sizeof(blob), sizeof(blob) - FZN_PERSIST_HEAD_LEN,
		                             FZN_PERSIST_BLOB_NOTE_PURGE)
		              == FZN_PERSIST_OK,
		      "fixture: an old row's head");
		body[7] = 21u;  /* queued at 21 */
		body[15] = 22u; /* last asked at 22 */
		body[16] = 3u;
		for (i = 0; i < 3u; i++) {
			memcpy(body + 17u + (i * (FZN_PUBKEY_LEN + 1u)), three_keys[i], FZN_PUBKEY_LEN);
			body[17u + (i * (FZN_PUBKEY_LEN + 1u)) + FZN_PUBKEY_LEN] = i == 1u ? 1u : 0u;
		}
		CHECK(OPS.save(NULL, FZN_PERSIST_NOTE_PURGE, two, blob, sizeof(blob)),
		      "fixture: an old row of three hosts, B answered, under a note's id");
		CHECK(fzn_notes_purge_pending(&store, two) && fzn_notes_purge_get(&store, two, &p) == FZN_NOTES_OK
		              && p.asked_count == 3u && p.queued_at_ms == 21u && p.last_push_ms == 22u
		              && fzn_notes_purge_counts(&store, two, &asked, &answered) == FZN_NOTES_OK
		              && asked == 3u && answered == 1u,
		      "an old row reads: its three hosts, its stamps, B's answer");
		CHECK(fzn_notes_purge_pins(&store, two, KEY_A) && !fzn_notes_purge_pins(&store, two, KEY_B),
		      "and pins the hosts that have not answered");
		CHECK(fzn_notes_purge_answer(&store, two, KEY_C, &complete) == FZN_NOTES_OK && !complete
		              && find(FZN_PERSIST_NOTE_PURGE, two)
		              && find(FZN_PERSIST_NOTE_PURGE, two)->bytes[1] == FZN_PERSIST_BLOB_NOTE_PURGE_HEAD
		              && rows_in(FZN_PERSIST_NOTE_PURGE_HOSTS) == 1u,
		      "an answer writes it in the grown form");
		CHECK(fzn_notes_purge_get(&store, two, &p) == FZN_NOTES_OK && p.asked_count == 3u
		              && p.queued_at_ms == 21u
		              && fzn_notes_purge_counts(&store, two, &asked, &answered) == FZN_NOTES_OK
		              && answered == 2u && fzn_notes_purge_pins(&store, two, KEY_A)
		              && !fzn_notes_purge_pins(&store, two, KEY_C),
		      "with every host and answer it held");
		CHECK(fzn_notes_purge_answer(&store, two, KEY_A, &complete) == FZN_NOTES_OK && complete
		              && fzn_notes_purge_finish(&store, two) == FZN_NOTES_OK
		              && !fzn_notes_purge_pending(&store, two)
		              && rows_in(FZN_PERSIST_NOTE_PURGE_HOSTS) == 0u,
		      "and the last answer completes it, nothing left behind");
	}
	fzn_notes_purge_free(&p);
}

/* ---- import, sec 429 ---------------------------------------------------- */

/* What a parser handed over, copied out of its scratch. */
static struct got {
	uint16_t type;
	uint8_t title[64], text[64], labels[64];
	size_t title_len, text_len, labels_len;
	uint8_t flags;
	uint64_t created, edited;
	uint32_t colour;
	size_t attachments;
} got[8];
static size_t got_count;
static size_t got_long_len, got_title_len;
static int refusals[8];
static size_t refusal_count;

static int collect(void *ctx, const fzn_notes_import_entry_t *e)
{
	struct got *g = &got[got_count % 8u];

	(void)ctx;
	got_count++;
	got_long_len = e->text_len;
	got_title_len = e->title_len;
	g->type = e->content_type;
	g->title_len = e->title_len < 64u ? e->title_len : 64u;
	g->text_len = e->text_len < 64u ? e->text_len : 64u;
	g->labels_len = e->labels_len < 64u ? e->labels_len : 64u;
	memcpy(g->title, e->title, g->title_len);
	memcpy(g->text, e->text, g->text_len);
	memcpy(g->labels, e->labels, g->labels_len);
	g->flags = e->flags;
	g->created = e->created_at_ms;
	g->edited = e->edited_at_ms;
	g->colour = e->colour;
	g->attachments = e->attachments;
	return 0;
}

static void note_refusal(void *ctx, fzn_notes_import_refusal_t why, const uint8_t *t, size_t n)
{
	(void)ctx;
	(void)t;
	(void)n;
	refusals[refusal_count % 8u] = (int)why;
	refusal_count++;
}

static void reset_collect(void)
{
	got_count = 0;
	refusal_count = 0;
	memset(got, 0, sizeof(got));
}

static fzn_notes_err_t keep(const char *json)
{
	return fzn_notes_import_keep((const uint8_t *)json, strlen(json), collect, NULL,
	                             note_refusal, NULL);
}

static int is(const uint8_t *b, size_t n, const char *want)
{
	return n == strlen(want) && memcmp(b, want, n) == 0;
}

static uint8_t big[(2u * FZN_NOTE_TEXT_MAX) + 4096u];

static void test_import_parsing(void)
{
	size_t i, n;

	/* ---- A TEXT FILE, sec 2195 */
	{
		static const struct {
			const char *data, *name;
			uint16_t type;
			const char *title, *text;
			size_t labels, files;
			uint64_t created, edited;
		} T[] = {
			{ "warm socks\n\nmap\n", "Packing.md", FZN_NOTE_TYPE_NOTE, "Packing", "warm socks\n\nmap", 0, 0, 5000, 0 },
			{ "# Packing\n\nsocks", "Packing.md", FZN_NOTE_TYPE_NOTE, "Packing", "socks", 0, 0, 5000, 0 },
			{ "# Another\n\nsocks", "Packing.md", FZN_NOTE_TYPE_NOTE, "Packing", "# Another\n\nsocks", 0, 0, 5000, 0 },
			{ "\xef\xbb\xbf- [ ] milk\r\n- [x] eggs\r\n", "shop.txt", FZN_NOTE_TYPE_LIST, "shop",
			  NULL, 0, 0, 5000, 0 },
			{ "for Sunday\n- [ ] milk\n", "shop.md", FZN_NOTE_TYPE_NOTE, "shop", "for Sunday\n- [ ] milk", 0, 0, 5000, 0 },
			{ "---\ntitle: \"Soup: \\\"red\\\"\"\ncreated: 2023-11-14T22:13:20.123Z\ntags:\n  - home\n  - \"#food\"\npinned: true\n---\n\nbeans\n",
			  "Soup_ _red_.md", FZN_NOTE_TYPE_NOTE, "Soup: \"red\"", "beans", 9, 0, 1700000000123u, 0 },
			{ "---\ntags: [a, b]\naliases: x\n---\nbeans", "s.md", FZN_NOTE_TYPE_NOTE, "s",
			  "---\ntags: [a, b]\naliases: x\n---\nbeans", 3, 0, 5000, 0 },
			{ "---\nnot front matter", "s.md", FZN_NOTE_TYPE_NOTE, "s", "---\nnot front matter", 0, 0, 5000, 0 },
			{ "the hut\n\n![](a%20b.jpg)\n![[c.png]]\n![](https://x.example/y.png)\n", "hut.md", FZN_NOTE_TYPE_NOTE, "hut",
			  "the hut\n\n![](a%20b.jpg)\n![[c.png]]\n![](https://x.example/y.png)", 0, 2, 5000, 0 },
			{ "the hut\n\n![](a%20b.jpg)\n", "hut.md", FZN_NOTE_TYPE_NOTE, "hut", "the hut", 0, 1, 5000, 0 },
			{ "caf\xe9", "l.txt", FZN_NOTE_TYPE_NOTE, "l", "caf\xc3\xa9", 0, 0, 5000, 0 },
			{ "", "empty.md", FZN_NOTE_TYPE_NOTE, "empty", "", 0, 0, 5000, 0 },
			{ "---\ncreated: 2023-11-14T22:13:20Z\nupdated: 2023-11-15T22:13:20Z\n---\n\nbeans\n", "s.md", FZN_NOTE_TYPE_NOTE, "s", "beans", 0, 0,
			  1700000000000u, 1700086400000u },
		};

		for (i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
			reset_collect();
			const fzn_notes_err_t e = fzn_notes_import_text((const uint8_t *)T[i].data, strlen(T[i].data), T[i].name, 5000u,
			                                                collect, NULL, note_refusal, NULL);
			const int well = e == FZN_NOTES_OK && got_count == 1u && got[0].type == T[i].type
			                 && is(got[0].title, got[0].title_len, T[i].title)
			                 && (!T[i].text || is(got[0].text, got[0].text_len, T[i].text)) && got[0].labels_len == T[i].labels
			                 && got[0].attachments == T[i].files && got[0].created == T[i].created
			                 && got[0].edited == (T[i].edited ? T[i].edited : 5000u);

			CHECK(well, "a note that is a text file was not read as it stands");
			if (!well)
				fprintf(stderr, "    %zu: type %u title [%.*s] text [%.*s] labels %zu files %zu at %llu\n", i, got[0].type,
				        (int)got[0].title_len, (const char *)got[0].title, (int)got[0].text_len, (const char *)got[0].text,
				        got[0].labels_len, got[0].attachments, (unsigned long long)got[0].created);
		}
		reset_collect();
		(void)fzn_notes_import_text((const uint8_t *)"- [ ] milk\n- [x] eggs", 21u, "shop.txt", 5000u, collect, NULL, note_refusal, NULL);
		CHECK(got[0].text_len == 14u && !memcmp(got[0].text, "\0\0\4milk\1\0\4eggs", 14u), "a list's items and ticks are not its own");
		reset_collect();
		(void)fzn_notes_import_text((const uint8_t *)"h\0i\0", 4u, "wide.txt", 5000u, collect, NULL, note_refusal, NULL);
		CHECK(!got_count && refusal_count == 1u && refusals[0] == FZN_NOTES_IMPORT_UNPARSED, "a file that is no text was taken as one");
		memset(big, 'a', FZN_NOTE_TEXT_MAX + 1u);
		reset_collect();
		(void)fzn_notes_import_text(big, FZN_NOTE_TEXT_MAX + 1u, "big.txt", 5000u, collect, NULL, note_refusal, NULL);
		CHECK(!got_count && refusal_count == 1u && refusals[0] == FZN_NOTES_IMPORT_TOO_LONG, "a text longer than a note was cut, or not said");
	}

	/* ---- Keep */
	reset_collect();
	CHECK(keep("{\"color\":\"DEFAULT\",\"isTrashed\":false,\"isPinned\":true,"
	           "\"isArchived\":false,\"textContent\":\"two pints\",\"title\":\"milk\","
	           "\"createdTimestampUsec\":1700000000123456,\"userEditedTimestampUsec\":1700000001000000,"
	           "\"labels\":[{\"name\":\"home\"},{\"name\":\"dairy\"}]}")
	              == FZN_NOTES_OK
	              && got_count == 1u && refusal_count == 0u,
	      "a Keep note is parsed");
	CHECK(got[0].type == FZN_NOTE_TYPE_NOTE && is(got[0].title, got[0].title_len, "milk")
	              && is(got[0].text, got[0].text_len, "two pints")
	              && got[0].flags == FZN_NOTE_FLAG_PINNED && got[0].created == 1700000000123u && got[0].edited == 1700000001000u,
	      "with its title, text, pin and creation time");
	CHECK(got[0].labels_len == 10u && memcmp(got[0].labels, "home\0dairy", 10u) == 0,
	      "and both its labels, separated as a note's are");
	CHECK(got[0].colour == 0u && got[0].attachments == 0u,
	      "DEFAULT is no colour, and no attachments are none");
	/* ITS COLOUR KEPT AND ITS FILES COUNTED, sec 985: Keep's export names
	 * a colour and lists each file beside the note. */
	reset_collect();
	CHECK(keep("{\"color\":\"RED\",\"title\":\"photo\",\"textContent\":\"x\","
	           "\"attachments\":[{\"filePath\":\"a.png\",\"mimetype\":\"image/png\"},"
	           "{\"filePath\":\"b.3gp\",\"mimetype\":\"audio/3gpp\"}]}")
	              == FZN_NOTES_OK
	              && got_count == 1u && got[0].colour == 0xF28B82FFu && got[0].attachments == 2u
	              && is(got[0].text, got[0].text_len, "x"),
	      "a Keep colour is kept and its attachments are counted");
	reset_collect();
	CHECK(keep("{\"color\":\"CHARTREUSE\",\"title\":\"odd\",\"textContent\":\"y\"}")
	              == FZN_NOTES_OK
	              && got_count == 1u && got[0].colour == 0u,
	      "a colour Keep does not name is unset, and the note kept");
	reset_collect();
	CHECK(keep("{\"attachments\":[{\"title\":\"not this\"}],\"title\":\"real\"}")
	              == FZN_NOTES_OK
	              && got_count == 1u && is(got[0].title, got[0].title_len, "real"),
	      "a key inside an attachment is not the note's");
	reset_collect();
	CHECK(keep("{\"title\":\"caf\\u00e9 \\ud83d\\ude00\"}") == FZN_NOTES_OK
	              && got_count == 1u
	              && is(got[0].title, got[0].title_len, "caf\xc3\xa9 \xf0\x9f\x98\x80"),
	      "\\u escapes decode to UTF-8, a surrogate pair as one character");
	reset_collect();
	CHECK(keep("{\"title\":\"half \\ud83d a pair\"}") == FZN_NOTES_OK && got_count == 0u
	              && refusal_count == 1u && refusals[0] == FZN_NOTES_IMPORT_UNPARSED,
	      "a lone surrogate refuses the note, which is named");
	reset_collect();
	CHECK(keep("{\"title\":\"a \\u0000 in it\"}") == FZN_NOTES_OK && got_count == 0u
	              && refusal_count == 1u && refusals[0] == FZN_NOTES_IMPORT_UNPARSED,
	      "a \\u0000 refuses its note: a title holds no NUL");
	{
		static const char raw[] = "{\"title\":\"a\0b\"}";

		reset_collect();
		CHECK(fzn_notes_import_keep((const uint8_t *)raw, sizeof(raw) - 1u, collect, NULL,
		                            note_refusal, NULL)
		                      == FZN_NOTES_OK
		              && got_count == 0u && refusal_count == 1u,
		      "as does a raw NUL byte inside a Keep string");
	}
	{
		static const char nul_ics[] = "BEGIN:VJOURNAL\r\nSUMMARY:a\0b\r\nEND:VJOURNAL\r\n";

		reset_collect();
		CHECK(fzn_notes_import_knotes((const uint8_t *)nul_ics, sizeof(nul_ics) - 1u,
		                              collect, NULL, note_refusal, NULL)
		                      == FZN_NOTES_OK
		              && got_count == 0u && refusal_count == 1u
		              && refusals[0] == FZN_NOTES_IMPORT_UNPARSED,
		      "and so does a NUL in a KNotes value");
	}
	reset_collect();
	CHECK(keep("{\"title\":\"shop\",\"textContent\":\"\",\"listContent\":["
	           "{\"text\":\"eggs\",\"isChecked\":true},"
	           "{\"text\":\"bread\",\"isChecked\":false}]}")
	              == FZN_NOTES_OK
	              && got_count == 1u && got[0].type == FZN_NOTE_TYPE_LIST,
	      "a Keep checklist is a list");
	{
		fzn_note_t list;
		fzn_note_item_t item;
		size_t cursor = 0;

		memset(&list, 0, sizeof(list));
		list.text = got[0].text;
		list.text_len = got[0].text_len;
		CHECK(fzn_note_item_next(&list, &cursor, &item) == FZN_NOTE_OK
		              && is(item.text, item.text_len, "eggs")
		              && item.flags == FZN_NOTE_ITEM_FLAG_CHECKED
		              && fzn_note_item_next(&list, &cursor, &item) == FZN_NOTE_OK
		              && is(item.text, item.text_len, "bread") && item.flags == 0u
		              && fzn_note_item_next(&list, &cursor, &item) == FZN_NOTE_ERR_SHORT,
		      "with its two items and their ticks");
	}
	/* A FILE CUT SHORT imports nothing of itself, sec 1471: the scan
	 * before situ kept whatever it had read -- a title and half a text,
	 * two of three items. Every cut of a checklist, refused and named. */
	{
		static const char whole[] = "{\"title\":\"shop\",\"listContent\":["
		                            "{\"text\":\"eggs\",\"isChecked\":true},"
		                            "{\"text\":\"bread\",\"isChecked\":false}]}";
		size_t cut, imported = 0;

		for (cut = 1; cut < sizeof(whole) - 1u; cut++) {
			reset_collect();
			(void)fzn_notes_import_keep((const uint8_t *)whole, cut, collect, NULL, note_refusal, NULL);
			imported += got_count != 0u || refusal_count != 1u;
		}
		CHECK(imported == 0u, "a Keep note cut short was imported, or not refused");
	}
	/* EVERY BYTE MANGLED, three ways, sec 1471: read or refused, never
	 * past the file -- the sanitized suite is what sees a read past it --
	 * and a note taken only with a title or a text. */
	{
		static const char whole[] = "{\"title\":\"shop \\u00e9\",\"labels\":[{\"name\":\"home\"}],"
		                            "\"listContent\":[{\"text\":\"eggs\",\"isChecked\":true}],"
		                            "\"createdTimestampUsec\":1700000000123456}";
		static const char with[3] = { '{', '"', '\0' };
		size_t at, bad = 0;
		int k;

		for (at = 0; at < sizeof(whole) - 1u; at++)
			for (k = 0; k < 3; k++) {
				uint8_t m[sizeof(whole) - 1u];

				memcpy(m, whole, sizeof(whole) - 1u);
				m[at] = (uint8_t)with[k];
				reset_collect();
				if (fzn_notes_import_keep(m, sizeof(whole) - 1u, collect, NULL, note_refusal, NULL)
				            != FZN_NOTES_OK
				    || got_count + refusal_count != 1u || (got_count && !got[0].title_len && !got[0].text_len))
					bad++;
			}
		CHECK(bad == 0u, "a mangled Keep note was neither one note nor one refusal");
	}
	reset_collect();
	CHECK(keep("{\"color\":\"RED\"}") == FZN_NOTES_OK && got_count == 0u
	              && refusal_count == 1u,
	      "an empty note is refused, not imported");
	/* A TEXT PAST THE BOUND is refused whole, never cut. */
	{
		static const char head[] = "{\"title\":\"huge\",\"textContent\":\"";

		n = sizeof(head) - 1u;
		memcpy(big, head, n);
	}
	for (i = 0; i < FZN_NOTE_TEXT_MAX + 10u; i++)
		big[n++] = 'x';
	memcpy(big + n, "\"}", 2u);
	n += 2u;
	reset_collect();
	CHECK(fzn_notes_import_keep(big, n, collect, NULL, note_refusal, NULL) == FZN_NOTES_OK
	              && got_count == 0u && refusal_count == 1u
	              && refusals[0] == FZN_NOTES_IMPORT_TOO_LONG,
	      "a text past the bound is refused as too long");

	/* A TITLE PAST THE BOUND, sec 982: the note kept, the title cut at a
	 * character's start, here two-byte characters, 300 bytes of them. */
	{
		static const char head[] = "{\"title\":\"";
		static const char tail[] = "\",\"textContent\":\"kept\"}";
		size_t k;

		n = sizeof(head) - 1u;
		memcpy(big, head, n);
		for (k = 0; k < 150u; k++) {
			big[n++] = 0xc3u;
			big[n++] = 0xa9u;
		}
		memcpy(big + n, tail, sizeof(tail) - 1u);
		n += sizeof(tail) - 1u;
	}
	reset_collect();
	got_title_len = 0;
	CHECK(fzn_notes_import_keep(big, n, collect, NULL, note_refusal, NULL) == FZN_NOTES_OK
	              && got_count == 1u && refusal_count == 0u && got_title_len <= FZN_NOTE_TITLE_MAX
	              && got_title_len >= FZN_NOTE_TITLE_MAX - 1u && got_title_len % 2u == 0u
	              && got[0].text_len == 4u && memcmp(got[0].text, "kept", 4u) == 0,
	      "a Keep note with a title past the bound was refused, or its title cut inside a "
	      "character");

	/* ---- KNotes */
	{
		static const char ics[] =
		        "BEGIN:VCALENDAR\r\n"
		        "BEGIN:VJOURNAL\r\n"
		        "SUMMARY;LANGUAGE=en:first\\, really\r\n"
		        "DESCRIPTION:line one\\nline \r\n"
		        " two\r\n"
		        "CREATED:20231114T221320Z\r\n"
		        "END:VJOURNAL\r\n"
		        "BEGIN:VJOURNAL\r\n"
		        "summary:second\r\n"
		        "DTSTAMP:20240101T000000Z\r\n"
		        "END:VJOURNAL\r\n"
		        "BEGIN:VJOURNAL\r\n"
		        "SUMMARY:never ended\r\n";

		reset_collect();
		CHECK(fzn_notes_import_knotes((const uint8_t *)ics, sizeof(ics) - 1u, collect, NULL,
		                              note_refusal, NULL)
		                      == FZN_NOTES_OK
		              && got_count == 2u,
		      "two KNotes journals are parsed");
		CHECK(is(got[0].title, got[0].title_len, "first, really")
		              && is(got[0].text, got[0].text_len, "line one\nline two")
		              && got[0].created == 1700000000000u,
		      "unfolded and unescaped, with the creation time");
		CHECK(is(got[1].title, got[1].title_len, "second") && got[1].created == 0u,
		      "a lower-case property name is read, and DTSTAMP is not a creation time");
		CHECK(refusal_count == 1u && refusals[0] == FZN_NOTES_IMPORT_UNPARSED,
		      "a journal never ended is refused, not taken half");
	}
	/* A KNOTES FILE CUT AND MANGLED, sec 1614, as the Keep note is above:
	 * every cut, and every byte replaced by each of the seven an ICS line
	 * is made of, in a buffer of exactly its length so that `sancheck`
	 * sees a read past it. Every journal begun is taken or refused, once,
	 * and none is taken whose END the bytes did not reach. */
	{
		static const char ics[] = "BEGIN:VCALENDAR\r\nBEGIN:VJOURNAL\r\n"
		                          "SUMMARY;LANGUAGE=en:first\\, really\r\n"
		                          "DESCRIPTION:line one\\nline \r\n two\\\\ \\N\r\n"
		                          "CREATED:20231114T221320Z\r\nEND:VJOURNAL\r\n"
		                          "BEGIN:VJOURNAL\r\nsummary:second\r\nEND:VJOURNAL\r\n"
		                          "END:VCALENDAR\r\n";
		static const char with[7] = { '\\', '\r', '\n', ' ', ':', ';', '\0' };
		const size_t len = sizeof(ics) - 1u;
		size_t at, ends, begins, bad = 0;
		int k;

		for (at = 0; at <= len; at++) {
			uint8_t *m = malloc(at ? at : 1u);
			const char *e;

			if (!m)
				break;
			memcpy(m, ics, at);
			for (ends = 0, e = ics; (e = strstr(e, "END:VJOURNAL")) && (size_t)(e - ics) + 12u <= at; e++)
				ends++;
			for (begins = 0, e = ics; (e = strstr(e, "BEGIN:VJOURNAL")) && (size_t)(e - ics) + 14u <= at; e++)
				begins++;
			reset_collect();
			if (fzn_notes_import_knotes(m, at, collect, NULL, note_refusal, NULL) != FZN_NOTES_OK
			    || got_count > ends || got_count + refusal_count != begins)
				bad++;
			free(m);
		}
		CHECK(bad == 0u, "a KNotes file cut short took a journal its bytes did not end, or lost one");
		for (at = 0; at < len; at++)
			for (k = 0; k < 7; k++) {
				uint8_t *m = malloc(len);

				if (!m)
					break;
				memcpy(m, ics, len);
				m[at] = (uint8_t)with[k];
				reset_collect();
				if (fzn_notes_import_knotes(m, len, collect, NULL, note_refusal, NULL) != FZN_NOTES_OK
				    || got_count + refusal_count < 1u || got_count + refusal_count > 2u)
					bad++;
				free(m);
			}
		CHECK(bad == 0u, "a mangled KNotes file lost a journal, or made one");
	}
	/* A JOURNAL THE NEXT ONE BEGINS INSIDE, its END lost, is refused --
	 * it was dropped without a word, neither taken nor counted. */
	{
		static const char ics[] = "BEGIN:VJOURNAL\r\nSUMMARY:lost end\r\n"
		                          "BEGIN:VJOURNAL\r\nSUMMARY:whole\r\nEND:VJOURNAL\r\n";

		reset_collect();
		CHECK(fzn_notes_import_knotes((const uint8_t *)ics, sizeof(ics) - 1u, collect, NULL,
		                              note_refusal, NULL)
		                      == FZN_NOTES_OK
		              && got_count == 1u && is(got[0].title, got[0].title_len, "whole")
		              && refusal_count == 1u && refusals[0] == FZN_NOTES_IMPORT_UNPARSED,
		      "a journal left open by the next is refused, not dropped");
	}
	/* A LONG DESCRIPTION, FOLDED, TAKEN WHOLE: fuzzypickles' copy cut it at
	 * 8 KiB without a word. */
	{
		static const char head[] = "BEGIN:VJOURNAL\r\nSUMMARY:long\r\nDESCRIPTION:";

		n = sizeof(head) - 1u;
		memcpy(big, head, n);
	}
	for (i = 0; i < 20000u; i++) {
		big[n++] = (uint8_t)('a' + (i % 26u));
		if (i % 70u == 69u) {
			memcpy(big + n, "\r\n ", 3u);
			n += 3u;
		}
	}
	{
		static const char tail[] = "\r\nEND:VJOURNAL\r\n";

		memcpy(big + n, tail, sizeof(tail) - 1u);
		n += sizeof(tail) - 1u;
	}
	reset_collect();
	CHECK(fzn_notes_import_knotes(big, n, collect, NULL, note_refusal, NULL) == FZN_NOTES_OK
	              && got_count == 1u && got_long_len == 20000u,
	      "a 20,000-byte folded description arrives whole");

	/* A SUMMARY PAST THE BOUND, sec 982: the note kept, its title cut at a
	 * character's start. */
	{
		static const char head[] = "BEGIN:VJOURNAL\r\nSUMMARY:";
		static const char tail[] = "\r\nDESCRIPTION:kept\r\nEND:VJOURNAL\r\n";
		size_t k;

		n = sizeof(head) - 1u;
		memcpy(big, head, n);
		for (k = 0; k < 150u; k++) {
			big[n++] = 0xc3u;
			big[n++] = 0xa9u;
		}
		memcpy(big + n, tail, sizeof(tail) - 1u);
		n += sizeof(tail) - 1u;
	}
	reset_collect();
	got_title_len = 0;
	CHECK(fzn_notes_import_knotes(big, n, collect, NULL, note_refusal, NULL) == FZN_NOTES_OK
	              && got_count == 1u && refusal_count == 0u && got_title_len <= FZN_NOTE_TITLE_MAX
	              && got_title_len % 2u == 0u && got_title_len >= FZN_NOTE_TITLE_MAX - 1u,
	      "a KNotes note with a summary past the bound was refused, or its title cut inside a "
	      "character");
}

/* HELD PEOPLE READ ONCE A PAGE, sec 1713 (fuzzypickles 20261207T0432Z):
 * cards have no creation time, so each was compared by reading every
 * held note again -- 40 cards against 40 held cost 40 x 40 reads. Now a
 * held note is read once a page to key it, and again only when its key is
 * the entry's: a book of 40 more costs one read per held person; the first
 * book again, every card recognised, one per held person and one per card;
 * a card with no UID, held, recognised by its fields as before. */
static size_t book(char *out, size_t cap, unsigned first, unsigned n, int with_uid)
{
	size_t len = 0;
	unsigned c;

	for (c = first; c < first + n; c++)
		len += (size_t)snprintf(out + len, cap - len,
		                        with_uid ? "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Contact %03u\r\nUID:card-%03u\r\nEND:VCARD\r\n"
		                                 : "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Contact %03u\r\nEND:VCARD\r\n",
		                        c, c);
	return len;
}

static void test_import_keyed_once(void)
{
	fzn_sign_ops_t ops_a;
	fzn_notes_author_t a = author_as(KEY_A, &ops_a);
	fzn_notes_import_run_t run;
	uint8_t root[FZN_TREE_ID_LEN];
	static char vcf[40u * 128u];
	fzn_note_t note;
	size_t len;

	wipe();
	memset(root, 0, sizeof(root));
	memset(&run, 0, sizeof(run));
	run.author = &a;
	memset(&note, 0, sizeof(note));
	CHECK(fzn_notes_create(&a, root, FZN_NOTE_TYPE_FOLDER, &note, 1u, run.folder) == FZN_NOTES_OK,
	      "fixture: a folder for the book");
	len = book(vcf, sizeof(vcf), 0u, 40u, 1);
	CHECK(fzn_notes_import_vcard((const uint8_t *)vcf, len, fzn_notes_import_take, &run, fzn_notes_import_refuse, &run)
	                      == FZN_NOTES_OK
	              && run.imported == 40u && run.read <= 40u,
	      "a first book of 40 was not imported, or its people read more than once each");

	run.imported = run.already = 0;
	run.read = 0;
	run.keyed = 0;
	len = book(vcf, sizeof(vcf), 100u, 40u, 1);
	CHECK(fzn_notes_import_vcard((const uint8_t *)vcf, len, fzn_notes_import_take, &run, fzn_notes_import_refuse, &run)
	                      == FZN_NOTES_OK
	              && run.imported == 40u && run.read <= 80u,
	      "40 more against 40 held read every held person again for each card");

	run.imported = run.already = 0;
	run.read = 0;
	run.keyed = 0;
	len = book(vcf, sizeof(vcf), 0u, 40u, 1);
	CHECK(fzn_notes_import_vcard((const uint8_t *)vcf, len, fzn_notes_import_take, &run, fzn_notes_import_refuse, &run)
	                      == FZN_NOTES_OK
	              && run.imported == 0u && run.already == 40u && run.read <= 80u + 40u,
	      "the first book again was not recognised whole, or each card read every person held");

	/* BY FIELDS, no UID: recognised by every byte, once held. */
	run.imported = run.already = 0;
	run.keyed = 0;
	len = book(vcf, sizeof(vcf), 300u, 3u, 0);
	(void)fzn_notes_import_vcard((const uint8_t *)vcf, len, fzn_notes_import_take, &run, fzn_notes_import_refuse, &run);
	CHECK(run.imported == 3u, "three cards with no UID were not imported");
	run.imported = run.already = 0;
	run.keyed = 0;
	(void)fzn_notes_import_vcard((const uint8_t *)vcf, len, fzn_notes_import_take, &run, fzn_notes_import_refuse, &run);
	CHECK(run.imported == 0u && run.already == 3u, "a card with no UID, held, was not recognised by its fields");
}

/* A PAGE BOUNDED BY ITS TIME, sec 2013: a page of 256 mails against 3000
 * held held a host's loop seconds. With a clock a tick a reading and the
 * page's end three ticks on, a page takes three cards and says where to
 * go on, and the pages together take the book whole. */
static uint64_t ticks;
static uint64_t tick_clock(void *ctx)
{
	(void)ctx;
	return ++ticks;
}

/* THE IDS THE IMPORT MADE, in order, for an edit to name one. */
static uint8_t made_ids[8][FZN_TREE_ID_LEN];
static size_t made_count;
static void made_id(void *ctx, const fzn_notes_import_entry_t *e, const uint8_t id[FZN_TREE_ID_LEN])
{
	(void)ctx;
	(void)e;
	if (made_count < 8u)
		memcpy(made_ids[made_count++], id, FZN_TREE_ID_LEN);
}

/* THE ENTRY A CARD IMPORTS AS, copied, so a held note can be edited into it. */
static uint8_t entry_title[256], entry_text[1024];
static size_t entry_title_len, entry_text_len;
static int keep_entry(void *ctx, const fzn_notes_import_entry_t *e)
{
	(void)ctx;
	if (e->title_len <= sizeof(entry_title) && e->text_len <= sizeof(entry_text)) {
		memcpy(entry_title, e->title, e->title_len);
		entry_title_len = e->title_len;
		memcpy(entry_text, e->text, e->text_len);
		entry_text_len = e->text_len;
	}
	return 0;
}

static void test_import_timed_pages(void)
{
	fzn_sign_ops_t ops_a;
	fzn_notes_author_t a = author_as(KEY_A, &ops_a);
	fzn_notes_import_run_t run;
	uint8_t root[FZN_TREE_ID_LEN], folder[FZN_TREE_ID_LEN];
	static char vcf[40u * 128u];
	fzn_note_t note;
	size_t len, from = 0, pages = 0, imported = 0, reads = 0, first = 0;

	wipe();
	memset(root, 0, sizeof(root));
	memset(&note, 0, sizeof(note));
	CHECK(fzn_notes_create(&a, root, FZN_NOTE_TYPE_FOLDER, &note, 1u, folder) == FZN_NOTES_OK,
	      "fixture: a folder for the book");
	len = book(vcf, sizeof(vcf), 700u, 10u, 1);
	do {
		memset(&run, 0, sizeof(run));
		run.author = &a;
		memcpy(run.folder, folder, sizeof(folder));
		run.from = from;
		run.batch = 256u;
		run.clock_ms = tick_clock;
		ticks = 0;
		run.until_ms = 3u;
		(void)fzn_notes_import_vcard((const uint8_t *)vcf, len, fzn_notes_import_take, &run,
		                             fzn_notes_import_refuse, &run);
		if (!pages)
			first = run.imported;
		imported += run.imported;
		from = run.stopped ? run.next : 0u;
		pages++;
	} while (from && pages < 20u);
	CHECK(first == 3u && pages == 4u && imported == 10u,
	      "a page past its time did not end after the card it was on, or the pages lost a card");

	/* KEYS KEPT FROM PAGE TO PAGE: 40 cards in pages of four read each held
	 * person about once in all, where keying afresh each page read every
	 * one held again each page, some 220 reads. */
	len = book(vcf, sizeof(vcf), 800u, 40u, 1);
	from = 0;
	pages = 0;
	do {
		memset(&run, 0, sizeof(run));
		run.author = &a;
		memcpy(run.folder, folder, sizeof(folder));
		run.from = from;
		run.batch = 4u;
		(void)fzn_notes_import_vcard((const uint8_t *)vcf, len, fzn_notes_import_take, &run,
		                             fzn_notes_import_refuse, &run);
		reads += run.read;
		from = run.stopped ? run.next : 0u;
		pages++;
	} while (from && pages < 20u);
	CHECK(pages == 10u && reads <= 60u,
	      "every page of an import read and keyed every held person again");

	/* AND NEVER TRUSTED PAST AN EDIT: three cards with no UID held and
	 * keyed, one of them edited into a fourth card's fields; that card
	 * imported is the held one, not a second copy. */
	memset(&run, 0, sizeof(run));
	run.author = &a;
	memcpy(run.folder, folder, sizeof(folder));
	made_count = 0;
	run.made = made_id;
	len = book(vcf, sizeof(vcf), 900u, 3u, 0);
	(void)fzn_notes_import_vcard((const uint8_t *)vcf, len, fzn_notes_import_take, &run, fzn_notes_import_refuse, &run);
	memset(&run, 0, sizeof(run));
	run.author = &a;
	memcpy(run.folder, folder, sizeof(folder));
	(void)fzn_notes_import_vcard((const uint8_t *)vcf, len, fzn_notes_import_take, &run, fzn_notes_import_refuse, &run);
	CHECK(made_count == 3u && run.already == 3u, "fixture: three cards with no UID, held and keyed");
	len = book(vcf, sizeof(vcf), 950u, 1u, 0);
	entry_title_len = entry_text_len = 0;
	(void)fzn_notes_import_vcard((const uint8_t *)vcf, len, keep_entry, NULL, NULL, NULL);
	memset(&note, 0, sizeof(note));
	note.title = entry_title;
	note.title_len = entry_title_len;
	note.text = entry_text;
	note.text_len = entry_text_len;
	CHECK(entry_text_len && fzn_notes_edit(&a, made_ids[0], FZN_NOTES_EDIT_TITLE | FZN_NOTES_EDIT_TEXT, &note,
	                                       0, 0, 5u) == FZN_NOTES_OK,
	      "fixture: a held card edited into another's fields");
	memset(&run, 0, sizeof(run));
	run.author = &a;
	memcpy(run.folder, folder, sizeof(folder));
	(void)fzn_notes_import_vcard((const uint8_t *)vcf, len, fzn_notes_import_take, &run, fzn_notes_import_refuse, &run);
	CHECK(run.imported == 0u && run.already == 1u,
	      "a held card edited since it was keyed was passed over by its old key, and imported twice");
}

static void test_import_run(void)
{
	fzn_sign_ops_t ops_a;
	fzn_notes_author_t a = author_as(KEY_A, &ops_a);
	fzn_notes_import_run_t run;
	uint8_t root[FZN_TREE_ID_LEN];
	static uint8_t payload[FZN_NOTE_PAYLOAD_MAX];
	fzn_note_t note;
	fzn_note_meta_t meta;
	size_t i, found = 0;
	static const char dated[] = "{\"title\":\"dated\",\"textContent\":\"x\","
	                            "\"createdTimestampUsec\":1600000000000000}";
	static const char undated[] = "{\"title\":\"undated\",\"textContent\":\"y\"}";

	wipe();
	memset(root, 0, sizeof(root));
	memset(&run, 0, sizeof(run));
	run.author = &a;
	note = titled("Imported", "");
	memset(&note, 0, sizeof(note));
	CHECK(fzn_notes_create(&a, root, FZN_NOTE_TYPE_FOLDER, &note, 1u, run.folder)
	              == FZN_NOTES_OK,
	      "fixture: a folder for the import");
	run.now_ms = 1700000000000u;

	CHECK(fzn_notes_import_keep((const uint8_t *)dated, sizeof(dated) - 1u,
	                            fzn_notes_import_take, &run, fzn_notes_import_refuse, &run)
	                      == FZN_NOTES_OK
	              && fzn_notes_import_keep((const uint8_t *)undated, sizeof(undated) - 1u,
	                                       fzn_notes_import_take, &run, fzn_notes_import_refuse,
	                                       &run)
	                         == FZN_NOTES_OK
	              && run.imported == 2u && run.undated == 1u && run.refused == 0u,
	      "two notes are imported, one undated");
	CHECK(fzn_notes_view_load(&store, &author_view) == FZN_NOTES_OK, "fixture: the view");
	for (i = 0; i < author_view.count; i++)
		if (fzn_notes_read(&store, blob_stub_open, NULL, &author_view.nodes[i], &meta, payload,
		                   sizeof(payload), &note)
		            == FZN_NOTES_OK
		    && is(note.title, note.title_len, "dated")
		    && meta.created_at_ms == 1600000000000u && meta.edited_at_ms == 1600000000000u
		    && memcmp(author_view.nodes[i].parent, run.folder, FZN_TREE_ID_LEN) == 0)
			found++;
	CHECK(found == 1u, "the dated note keeps its source's creation time, in the folder");

	CHECK(fzn_notes_import_keep((const uint8_t *)dated, sizeof(dated) - 1u,
	                            fzn_notes_import_take, &run, fzn_notes_import_refuse, &run)
	                      == FZN_NOTES_OK
	              && fzn_notes_import_keep((const uint8_t *)undated, sizeof(undated) - 1u,
	                                       fzn_notes_import_take, &run, fzn_notes_import_refuse,
	                                       &run)
	                         == FZN_NOTES_OK
	              && run.imported == 3u && run.already == 1u && run.undated == 2u,
	      "a second import recognises the dated note and cannot recognise the undated one");
	/* ---- two files of one name and one second, sec 2219: two directories copied in one go */
	{
		const size_t was = run.imported, held = run.already;
		uint8_t id[FZN_TREE_ID_LEN];
		int edited = 0;
#define TEXT_FILE(words) \
	(fzn_notes_import_text((const uint8_t *)(words), sizeof(words) - 1u, "readme.md", 1650000000000u, \
	                       fzn_notes_import_take, &run, fzn_notes_import_refuse, &run) == FZN_NOTES_OK)

		CHECK(TEXT_FILE("of the house") && TEXT_FILE("of the boat") && run.imported == was + 2u && run.already == held,
		      "of two files of one name and time, the second was taken for the first");
		CHECK(TEXT_FILE("of the house") && TEXT_FILE("of the boat") && run.imported == was + 2u && run.already == held + 2u,
		      "imported again, one of them came twice");
		CHECK(fzn_notes_view_load(&store, &author_view) == FZN_NOTES_OK, "fixture: the view");
		for (i = 0; i < author_view.count && !edited; i++)
			if (fzn_notes_read(&store, blob_stub_open, NULL, &author_view.nodes[i], &meta, payload, sizeof(payload), &note)
			            == FZN_NOTES_OK
			    && is(note.text, note.text_len, "of the boat")) {
				memcpy(id, author_view.nodes[i].id, sizeof(id));
				memset(&note, 0, sizeof(note));
				note.text = (const uint8_t *)"of the boat, sold";
				note.text_len = 17u;
				edited = fzn_notes_edit(&a, id, FZN_NOTES_EDIT_TEXT, &note, 0, 0, run.now_ms + 1u) == FZN_NOTES_OK;
			}
		CHECK(edited && TEXT_FILE("of the house") && TEXT_FILE("of the boat") && run.imported == was + 2u
		              && run.already == held + 4u,
		      "one changed here since came again");
#undef TEXT_FILE
		run.imported = was;
		run.already = held;
	}
	{
		static const char twin[] = "{\"title\":\"dated twin\",\"textContent\":\"z\","
		                           "\"createdTimestampUsec\":1600000000000000}";

		CHECK(fzn_notes_import_keep((const uint8_t *)twin, sizeof(twin) - 1u,
		                            fzn_notes_import_take, &run, fzn_notes_import_refuse, &run)
		                      == FZN_NOTES_OK
		              && run.imported == 4u && run.already == 1u,
		      "a note made in the same millisecond under another title is imported");

		/* ---- a held note whose content is not here, sec 577 */
		{
			fzn_note_blob_ref_t ref;
			size_t kept_len = 0;
			int dropped = 0;

			CHECK(fzn_notes_view_load(&store, &author_view) == FZN_NOTES_OK, "fixture: view");
			for (i = 0; i < author_view.count && !dropped; i++)
				if (fzn_notes_read(&store, blob_stub_open, NULL, &author_view.nodes[i], &meta,
				                   payload, sizeof(payload), &note)
				            == FZN_NOTES_OK
				    && is(note.title, note.title_len, "dated")
				    && fzn_notes_ref_of(&author_view.nodes[i], &ref)) {
					size_t slot = (((size_t)ref.root[0] << 8) | ref.root[1]);

					kept_len = blob_stub.len[slot - 1u];
					blob_stub_drop(&ref);
					dropped = 1;
				}
			CHECK(dropped, "fixture: the dated note's content dropped, as never fetched");
			run.on_refused = note_refusal;
			refusal_count = 0;
			CHECK(fzn_notes_import_keep((const uint8_t *)dated, sizeof(dated) - 1u,
			                            fzn_notes_import_take, &run, fzn_notes_import_refuse,
			                            &run)
			                      == FZN_NOTES_OK
			              && run.imported == 4u && run.already == 1u && run.refused == 1u
			              && run.pending == 1u && refusal_count == 1u
			              && refusals[0] == FZN_NOTES_IMPORT_PENDING,
			      "a note made at a held note's time, that note's content not here, is "
			      "refused as pending and not imported again");
			CHECK(fzn_notes_import_keep((const uint8_t *)twin, sizeof(twin) - 1u,
			                            fzn_notes_import_take, &run, fzn_notes_import_refuse,
			                            &run)
			                      == FZN_NOTES_OK
			              && run.imported == 4u && run.already == 2u && run.refused == 1u,
			      "the same time's other note, read and matching, is recognised all the same");
			if (dropped)
				blob_stub.len[(((size_t)ref.root[0] << 8) | ref.root[1]) - 1u] = kept_len;
			CHECK(fzn_notes_import_keep((const uint8_t *)dated, sizeof(dated) - 1u,
			                            fzn_notes_import_take, &run, fzn_notes_import_refuse,
			                            &run)
			                      == FZN_NOTES_OK
			              && run.imported == 4u && run.already == 3u && run.refused == 1u
			              && run.pending == 1u,
			      "once the content is here, importing again recognises it");
			run.on_refused = NULL;
			run.refused = 0;
		}
	}
	/* ---- a held card that cannot be read here, sec 2440: the same one is waited for, the
	 * others come in and it is named, once */
	{
#define CARD(name) "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:" name "\r\nEND:VCARD\r\n"
		static const char ada[] = CARD("Ada"), others[] = CARD("Bertil") CARD("Cecilia") CARD("Ada");
		const size_t was = run.imported;
		fzn_note_blob_ref_t ref;
		int dropped = 0;

		CHECK(fzn_notes_import_vcard((const uint8_t *)ada, sizeof(ada) - 1u, fzn_notes_import_take, &run,
		                             fzn_notes_import_refuse, &run) == FZN_NOTES_OK
		              && run.imported == was + 1u,
		      "fixture: a card held");
		CHECK(fzn_notes_view_load(&store, &author_view) == FZN_NOTES_OK, "fixture: view");
		for (i = 0; i < author_view.count && !dropped; i++)
			if (author_view.nodes[i].content_type == FZN_NOTE_TYPE_PERSON
			    && fzn_notes_ref_of(&author_view.nodes[i], &ref)) {
				blob_stub_drop(&ref);
				dropped = 1;
			}
		run.on_refused = note_refusal;
		refusal_count = 0;
		run.pending = run.refused = 0;
		CHECK(dropped
		              && fzn_notes_import_vcard((const uint8_t *)others, sizeof(others) - 1u, fzn_notes_import_take,
		                                        &run, fzn_notes_import_refuse, &run) == FZN_NOTES_OK
		              && run.imported == was + 3u,
		      "one card that cannot be read here kept every other from being imported");
		CHECK(run.pending == 1u && run.refused == 1u, "the card it may well be was imported a second time");
		CHECK(refusal_count == 2u && refusals[0] == FZN_NOTES_IMPORT_UNREAD && refusals[1] == FZN_NOTES_IMPORT_PENDING,
		      "the card that cannot be read was not named, or more than once");
		run.on_refused = NULL;
		run.refused = run.pending = 0;
#undef CARD
	}

	/* ---- a long text is sealed whole, and refused when the seal fails */
	{
		static const char head[] = "{\"title\":\"long\",\"createdTimestampUsec\":5,"
		                           "\"textContent\":\"";
		size_t n = sizeof(head) - 1u;

		memcpy(big, head, n);
		for (i = 0; i < 5000u; i++)
			big[n++] = 'z';
		memcpy(big + n, "\"}", 2u);
		n += 2u;
		run.imported = run.refused = 0;
		blob_stub.refuse = 1;
		CHECK(fzn_notes_import_keep(big, n, fzn_notes_import_take, &run,
		                            fzn_notes_import_refuse, &run)
		                      == FZN_NOTES_OK
		              && run.refused == 1u && run.imported == 0u,
		      "a note whose content will not seal is refused");
		blob_stub.refuse = 0;
		CHECK(fzn_notes_import_keep(big, n, fzn_notes_import_take, &run,
		                            fzn_notes_import_refuse, &run)
		                      == FZN_NOTES_OK
		              && run.imported == 1u,
		      "with a seal that works, it is imported");
		CHECK(fzn_notes_view_load(&store, &author_view) == FZN_NOTES_OK, "fixture: view");
		found = 0;
		for (i = 0; i < author_view.count; i++)
			if (fzn_notes_read(&store, blob_stub_open, NULL, &author_view.nodes[i], &meta, payload,
			                   sizeof(payload), &note)
			            == FZN_NOTES_OK
			    && is(note.title, note.title_len, "long") && note.text_len == 5000u)
				found++;
		CHECK(found == 1u, "its whole text sealed");
	}
}

/* THE HISTORY'S BOUND, sec 581: FZN_NOTES_HISTORY_MAX versions, the oldest
 * let go to keep the newest. One note, edited until its history is full and
 * once more. */
struct seqs {
	uint64_t low, high;
	size_t count;
};

static void seq_span(void *ctx, const uint8_t row[FZN_PUBKEY_LEN], fzn_record_t record)
{
	struct seqs *q = (struct seqs *)ctx;

	(void)row;
	if (!q->count || fzn_record_seq(record) < q->low)
		q->low = fzn_record_seq(record);
	if (!q->count || fzn_record_seq(record) > q->high)
		q->high = fzn_record_seq(record);
	q->count++;
}

/* A note record at `seq`, written at a time that rises with it. */
static int edit_at(uint64_t seq)
{
	uint8_t subject[FZN_SUBJECT_LEN], up[FZN_TREE_ID_LEN], body[FZN_RECORD_BODY_MAX];
	fzn_sign_ops_t signer = { NULL, toy_sign, NULL };
	size_t body_len = 0, len = 0;

	signer.ctx = KEY_A;
	subject_of(9, subject);
	memset(up, 0, sizeof(up));
	return fzn_tree_body(up, 900u, FZN_NOTE_TYPE_NOTE, (const uint8_t *)"v", 1u, body,
	                     sizeof(body), &body_len)
	               == FZN_TREE_OK
	       && fzn_record_sign(KEY_A, subject, FZN_NOTE_STREAM, FZN_NOTE_KIND, seq, NULL,
	                          1000u + seq, body, body_len, &signer, buf[0], FZN_RECORD_MAX_LEN,
	                          &len)
	                  == FZN_RECORD_OK
	       && (buf_len[0] = len, put(0, NULL) == FZN_NOTES_OK);
}

static void test_history_bound(void)
{
	struct seqs q;
	uint64_t seq;
	int ok = 1;

	wipe();
	store.history = 1;
	for (seq = 1; seq <= FZN_NOTES_HISTORY_MAX + 1u && ok; seq++)
		ok = edit_at(seq);
	memset(&q, 0, sizeof(q));
	CHECK(ok && fzn_notes_history_each(&store, seq_span, &q) == FZN_NOTES_OK
	              && q.count == FZN_NOTES_HISTORY_MAX && q.low == 1u
	              && q.high == FZN_NOTES_HISTORY_MAX,
	      "fixture: a history full to its bound");
	memset(&q, 0, sizeof(q));
	CHECK(edit_at(FZN_NOTES_HISTORY_MAX + 2u)
	              && fzn_notes_history_each(&store, seq_span, &q) == FZN_NOTES_OK
	              && q.count == FZN_NOTES_HISTORY_MAX && q.low == 2u
	              && q.high == FZN_NOTES_HISTORY_MAX + 1u,
	      "at the bound, the oldest version was not the one let go for the newest");
	wipe();
	/* THE NEWEST TOLD FIRST, sec 1883, as a round tells it: the earlier ones, coming
	 * after it, are kept, once each, and the newest stands. */
	CHECK(edit_at(9u) && edit_at(4u) && edit_at(6u) && edit_at(4u) && edit_at(9u), "fixture: told out of order");
	memset(&q, 0, sizeof(q));
	CHECK(fzn_notes_history_each(&store, seq_span, &q) == FZN_NOTES_OK && q.count == 2u && q.low == 4u && q.high == 6u,
	      "a version that came after a newer one was not kept, or the newer was");
	/* AND TAKES NOBODY'S PLACE where there is no more room. */
	wipe();
	for (ok = 1, seq = 10; seq <= FZN_NOTES_HISTORY_MAX + 10u && ok; seq++)
		ok = edit_at(seq);
	memset(&q, 0, sizeof(q));
	CHECK(ok && edit_at(3u) && fzn_notes_history_each(&store, seq_span, &q) == FZN_NOTES_OK
	              && q.count == FZN_NOTES_HISTORY_MAX && q.low == 10u,
	      "one come late pushed out a version that was held");
	store.history = 0;
	wipe();
}

/* ONE PERSON'S TWO DEVICES, sec 1987 (fuzzypickles, 2026-12-24: a note
 * edited on the second device never reached the first, and was listed twice
 * on both). Each edit starts from the version shown and names the other's
 * claim, so the note is shown once, the latest; the version written over is
 * the note's history; two edits made apart are both shown, a contest, and
 * an edit of either settles it. */
struct issued_by {
	const uint8_t *id, *key;
	size_t count;
};

static void count_issued(void *ctx, const uint8_t row[FZN_PUBKEY_LEN], fzn_record_t record)
{
	struct issued_by *q = ctx;

	(void)row;
	if (memcmp(fzn_record_subject(record), q->id, FZN_TREE_ID_LEN) == 0
	    && memcmp(fzn_record_issuer(record), q->key, FZN_PUBKEY_LEN) == 0)
		q->count++;
}

/* The versions the view shows of `id`, and the text of the one by `key`. */
static size_t shown_of(const uint8_t id[FZN_TREE_ID_LEN], const uint8_t *key, size_t *row,
                       fzn_note_t *note)
{
	static uint8_t payload[FZN_NOTE_PAYLOAD_MAX];
	fzn_note_meta_t meta;
	size_t i, n = 0;

	if (fzn_notes_view_load(&store, &author_view) != FZN_NOTES_OK)
		return 0;
	for (i = 0; i < author_view.count; i++) {
		if (memcmp(author_view.nodes[i].id, id, FZN_TREE_ID_LEN) != 0)
			continue;
		n++;
		if (memcmp(author_view.writers[i], key, FZN_PUBKEY_LEN) == 0) {
			if (row)
				*row = n;
			if (note
			    && fzn_notes_read(&store, blob_stub_open, NULL, &author_view.nodes[i], &meta,
			                      payload, sizeof(payload), note)
			               != FZN_NOTES_OK)
				memset(note, 0, sizeof(*note));
		}
	}
	return n;
}

static void test_two_devices(void)
{
	fzn_sign_ops_t ops_a, ops_b;
	fzn_notes_author_t a = author_as(KEY_A, &ops_a), b = author_as(KEY_B, &ops_b);
	uint8_t root[FZN_TREE_ID_LEN], id[FZN_TREE_ID_LEN];
	struct issued_by q;
	fzn_note_t note, with;
	size_t row = 0;

	wipe();
	store.history = 1;
	memset(root, 0, sizeof(root));
	note = titled("Second", "one");
	CHECK(fzn_notes_create(&a, root, FZN_NOTE_TYPE_NOTE, &note, 1000u, id) == FZN_NOTES_OK,
	      "fixture: the first device writes a note");
	with = titled("", "one two");
	CHECK(fzn_notes_edit(&b, id, FZN_NOTES_EDIT_TEXT, &with, 0u, 0u, 1100u) == FZN_NOTES_OK
	              && shown_of(id, KEY_B, NULL, &note) == 1u && says(&note, "Second", "one two")
	              && author_view.folded == 1u,
	      "the second device's edit is the note, shown once, the first's folded under it");
	memset(&q, 0, sizeof(q));
	q.id = id;
	q.key = KEY_A;
	CHECK(fzn_notes_history_each(&store, count_issued, &q) == FZN_NOTES_OK && q.count == 1u,
	      "and the first device's version is the note's history");
	with = titled("", "one two three");
	CHECK(fzn_notes_edit(&a, id, FZN_NOTES_EDIT_TEXT, &with, 0u, 0u, 1200u) == FZN_NOTES_OK
	              && shown_of(id, KEY_A, NULL, &note) == 1u
	              && says(&note, "Second", "one two three") && author_view.folded == 1u,
	      "the first device's next edit is the note, shown once");
	with = titled("Packing list", "");
	CHECK(fzn_notes_edit(&b, id, FZN_NOTES_EDIT_TITLE, &with, 0u, 0u, 1300u) == FZN_NOTES_OK
	              && shown_of(id, KEY_B, NULL, &note) == 1u
	              && says(&note, "Packing list", "one two three"),
	      "a rename on the second keeps the text the first wrote last");

	/* APART: the second device writes not having the first's last version. */
	b.policy = fzn_notes_policy_writers(&writers[1], 1u);
	with = titled("", "from the laptop");
	CHECK(fzn_notes_edit(&a, id, FZN_NOTES_EDIT_TEXT, &with, 0u, 0u, 1400u) == FZN_NOTES_OK,
	      "fixture: the first device edits");
	with = titled("", "from the phone");
	CHECK(fzn_notes_edit(&b, id, FZN_NOTES_EDIT_TEXT, &with, 0u, 0u, 1401u) == FZN_NOTES_OK,
	      "fixture: the second, not knowing it, edits too");
	b.policy = own_hosts();
	CHECK(shown_of(id, KEY_B, &row, &note) == 2u && says(&note, "Packing list", "from the phone")
	              && fzn_notes_contested(&author_view, NULL, 0u) == 1u,
	      "two versions written apart are both shown, and the note contested");
	/* NO ROW NAMED, this host's own version is the one edited, and settles it. */
	with = titled("Packing list, mine", "");
	CHECK(fzn_notes_edit(&a, id, FZN_NOTES_EDIT_TITLE, &with, 0u, 0u, 1450u) == FZN_NOTES_OK
	              && shown_of(id, KEY_A, NULL, &note) == 1u
	              && says(&note, "Packing list, mine", "from the laptop"),
	      "an edit naming no version starts from this host's own, and settles the contest");
	b.policy = fzn_notes_policy_writers(&writers[1], 1u);
	with = titled("", "from the phone again");
	CHECK(fzn_notes_edit(&b, id, FZN_NOTES_EDIT_TEXT, &with, 0u, 0u, 1460u) == FZN_NOTES_OK,
	      "fixture: the second device, apart, edits again");
	b.policy = own_hosts();
	CHECK(shown_of(id, KEY_B, &row, &note) == 2u && says(&note, "Packing list, mine", "from the phone again"),
	      "fixture: contested again");
	/* AND ON THE OTHER DEVICE ITS OWN, whichever the view meets first. */
	with = titled("Phone's choice", "");
	CHECK(fzn_notes_edit(&b, id, FZN_NOTES_EDIT_TITLE, &with, 0u, 0u, 1470u) == FZN_NOTES_OK
	              && shown_of(id, KEY_B, NULL, &note) == 1u
	              && says(&note, "Phone's choice", "from the phone again"),
	      "the second device's edit naming no version starts from its own");
	a.policy = fzn_notes_policy_writers(&writers[0], 1u);
	with = titled("", "from the laptop again");
	CHECK(fzn_notes_edit(&a, id, FZN_NOTES_EDIT_TEXT, &with, 0u, 0u, 1480u) == FZN_NOTES_OK,
	      "fixture: the first device, apart, edits again");
	a.policy = own_hosts();
	CHECK(shown_of(id, KEY_B, &row, &note) == 2u && says(&note, "Phone's choice", "from the phone again"),
	      "fixture: contested a third time");
	/* AN EDIT OF ONE SETTLES IT, the version named by its row. */
	a.row = row;
	with = titled("Packing list, settled", "");
	CHECK(fzn_notes_edit(&a, id, FZN_NOTES_EDIT_TITLE, &with, 0u, 0u, 1500u) == FZN_NOTES_OK
	              && shown_of(id, KEY_A, NULL, &note) == 1u
	              && says(&note, "Packing list, settled", "from the phone again")
	              && fzn_notes_contested(&author_view, NULL, 0u) == 0u,
	      "an edit of the second device's version settles it, from that version");
	a.row = 9u;
	CHECK(fzn_notes_edit(&a, id, FZN_NOTES_EDIT_TITLE, &with, 0u, 0u, 1600u) == FZN_NOTES_ERR_ABSENT,
	      "a version past those shown is not there");
	a.row = 0;

	/* WHAT WAS SEEN, sec 2011: A reads its version; B's edit comes, written
	 * over it; A's save over the version it read keeps B's beside it. */
	{
		uint8_t seen[FZN_NOTE_BASE_LEN], now_seen[FZN_NOTE_BASE_LEN];

		CHECK(fzn_notes_version_of(&store, id, KEY_A, seen), "A's version is named");
		with = titled("", "B typed this");
		CHECK(fzn_notes_edit(&b, id, FZN_NOTES_EDIT_TEXT, &with, 0u, 0u, 1700u) == FZN_NOTES_OK
		              && shown_of(id, KEY_B, NULL, &note) == 1u,
		      "fixture: B's edit over A's version is the note");
		a.seen = seen;
		with = titled("", "A typed this");
		CHECK(fzn_notes_edit(&a, id, FZN_NOTES_EDIT_TEXT, &with, 0u, 0u, 1710u) == FZN_NOTES_OK
		              && shown_of(id, KEY_A, NULL, &note) == 2u && says(&note, "Packing list, settled", "A typed this")
		              && fzn_notes_contested(&author_view, NULL, 0u) == 1u,
		      "a save over the version read keeps the one that came since beside it");
		with = titled("Still A", "");
		CHECK(fzn_notes_edit(&a, id, FZN_NOTES_EDIT_TITLE, &with, 0u, 0u, 1720u) == FZN_NOTES_OK
		              && shown_of(id, KEY_A, NULL, &note) == 2u && says(&note, "Still A", "A typed this"),
		      "and the save's next step, over this host's own, keeps it too");
		a.seen = NULL;
		CHECK(shown_of(id, KEY_B, &row, NULL) == 2u, "fixture: B's row");
		a.row = row;
		CHECK(fzn_notes_version_of(&store, id, KEY_B, now_seen), "B's version is named");
		a.seen = now_seen;
		with = titled("B's, kept", "");
		CHECK(fzn_notes_edit(&a, id, FZN_NOTES_EDIT_TITLE, &with, 0u, 0u, 1730u) == FZN_NOTES_OK
		              && shown_of(id, KEY_A, NULL, &note) == 1u && says(&note, "B's, kept", "B typed this"),
		      "a save of a row over the version read, seen as it is, settles the conflict");
		CHECK(fzn_notes_version_of(&store, id, KEY_A, seen), "fixture: A's version");
		a.row = 0;
		a.seen = seen;
		with = titled("", "A again");
		CHECK(fzn_notes_edit(&a, id, FZN_NOTES_EDIT_TEXT, &with, 0u, 0u, 1740u) == FZN_NOTES_OK
		              && shown_of(id, KEY_A, NULL, &note) == 1u && says(&note, "B's, kept", "A again"),
		      "and a save over the version it holds now is the note's next version, once");
		a.seen = NULL;
	}
	store.history = 0;
	wipe();
}

/* A VIEW KEPT CURRENT BY THE ADDS, sec 962, over a store with a stamp: after
 * each of 200 notes made in folders and at the root, it holds what a load of
 * every claim reads -- the same nodes, each reached alike -- and the next add
 * does not read every claim again. A write the view did not take still has
 * the next load read the store. */
static int same_view(const fzn_notes_view_t *x, const fzn_notes_view_t *y)
{
	size_t i, j;

	if (x->count != y->count)
		return 0;
	for (i = 0; i < x->count; i++) {
		for (j = 0; j < y->count; j++)
			if (memcmp(x->nodes[i].id, y->nodes[j].id, FZN_TREE_ID_LEN) == 0)
				break;
		if (j == y->count || x->mark[i] != y->mark[j]
		    || memcmp(x->nodes[i].parent, y->nodes[j].parent, FZN_TREE_ID_LEN) != 0
		    || x->nodes[i].order != y->nodes[j].order)
			return 0;
	}
	return 1;
}

static void test_a_view_kept_by_its_adds(void)
{
	static fzn_notes_view_t fresh;
	fzn_sign_ops_t ops_a;
	fzn_notes_author_t a = author_as(KEY_A, &ops_a);
	uint8_t root[FZN_TREE_ID_LEN], folder[FZN_TREE_ID_LEN], id[FZN_TREE_ID_LEN];
	fzn_note_t note = titled("n", "t");
	size_t i, differ = 0, made = 0;
	uint64_t generation;

	wipe();
	memset(root, 0, sizeof(root));
	store.stamp = writes_stamp;
	note = titled("f", "");
	made += fzn_notes_create(&a, root, FZN_NOTE_TYPE_FOLDER, &note, 7000u, folder)
	        == FZN_NOTES_OK;
	note = titled("n", "t");
	for (i = 0; i < 200u; i++) {
		made += fzn_notes_create(&a, i % 3u ? folder : root, FZN_NOTE_TYPE_NOTE, &note,
		                         7001u + i, id)
		        == FZN_NOTES_OK;
		memset(&fresh, 0, sizeof(fresh));
		if (fzn_notes_view_load(&store, &fresh) != FZN_NOTES_OK
		    || author_view.loaded_at != writes || !same_view(&author_view, &fresh))
			differ++;
	}
	CHECK(made == 201u && differ == 0u,
	      "a view kept by its adds was not what a load reads, or not current");
	/* AND A WRITE IT DID NOT TAKE: the next load reads the store. */
	generation = author_view.generation;
	writes++;
	CHECK(fzn_notes_view_load(&store, &author_view) == FZN_NOTES_OK
	              && author_view.generation != generation && author_view.loaded_at == writes,
	      "a view stood past a write it did not take");
	store.stamp = NULL;
	wipe();
}

int main(void)
{
	memset(KEY_A, 0xa1, sizeof(KEY_A));
	memset(KEY_B, 0xb2, sizeof(KEY_B));
	memset(KEY_C, 0xc3, sizeof(KEY_C));
	CHECK(fzn_notes_store_init(&store, &OPS, &HASH) == FZN_NOTES_OK, "the store opens");
	/* A STORE KEEPING A PURGE QUEUE, as the node's, sec 2023. */
	store.filed = fzn_notes_purge_filed;

	test_admission();
	test_supersession();
	test_damage_and_misplacement();
	test_capacity_and_erase();
	test_the_view();
	test_authoring();
	test_a_view_kept_by_its_adds();
	test_purge();
	test_purge_outlived();
	test_purge_wide();
	test_history_bound();
	test_two_devices();
	test_import_parsing();
	test_import_run();
	test_import_keyed_once();
	test_import_timed_pages();

	if (failures) {
		fprintf(stderr, "notes_store_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("notes_store_test: all %d checks passed\n", checks);
	return 0;
}
