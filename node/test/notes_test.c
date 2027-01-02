/* notes_test -- a node's notes as verbs: add, set, list, get and emptying the
 * trash, through `fzn_node_notes_local` as a local client's line reaches it.
 * sec 431.
 *
 * The signer is a toy whose "public key" is its secret: a signature is a hash
 * of the key and the message, enough for admission to tell writers apart. The
 * backend is `persist/`'s seam over memory, and the long-text hooks are a toy
 * blob store, so a long text's seal and open are exercised without a shelf. */

#define _POSIX_C_SOURCE 200809L

#include "../notes.h"
#include "../records.h"
#include "../../search/filter.h"
#include "../../notes/author.h"
#include "../journal.h"
#include "../../contact/contact.h"
#include "group_fixture.h"
#include "../../notes/received.h"
#include "../../notes/text.h"
#include "../../pim/event.h"
#include "../../notes/test/blob_stub.h"
#include "../../notes/test/chain_stub.h"
#include "../../wire/cmd.h"
#include "../../wire/generated/notes_local.h"
#include "../../wire/generated/notes_local_build.h"
#include "../../wire/status.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* A BINARY WRITE THAT SAYS NO VERSION SEEN, sec 2011. */
static const uint8_t UNSAID[16];

/* Whether `len` bytes at `s` hold `want` anywhere. */
static int holds(const char *s, size_t len, const char *want, size_t want_len)
{
	size_t i;

	for (i = 0; want_len <= len && i <= len - want_len; i++)
		if (!memcmp(s + i, want, want_len))
			return 1;
	return 0;
}

static int failures;
static int checks;

static void check_at(int ok, int line, const char *what)
{
	checks++;
	if (ok)
		return;
	failures++;
	fprintf(stderr, "  FAIL notes_test.c:%d: %s\n", line, what);
}

#define CHECK(cond, what) check_at((cond) ? 1 : 0, __LINE__, what)

/* ---- a hash, a toy signer, and randomness --------------------------------- */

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

static uint8_t SELF[FZN_PUBKEY_LEN], PEER[FZN_PUBKEY_LEN];
/* A third, its key below SELF's. */
static uint8_t LESSER[FZN_PUBKEY_LEN];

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

static fzn_sign_ops_t SIGN = { toy_verify, toy_sign, SELF };
static fzn_sign_ops_t PEER_SIGN = { toy_verify, toy_sign, PEER };
static fzn_sign_ops_t LESSER_SIGN = { toy_verify, toy_sign, LESSER };

static uint64_t counter = 11;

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

static uint64_t clock_ms = 1000;

static uint64_t now_ms(void)
{
	return clock_ms++;
}

/* ---- a persist backend over memory -------------------------------------- */

/* 384 since sec 581: each edit now keeps the version it supersedes as a
 * row of its own, and the purge-queue case edits a note past the queue's
 * bound with every row it holds. */
#define MEM_ROWS 384u

struct row {
	int used;
	fzn_persist_slot_t slot;
	int has_subject;
	uint8_t subject[FZN_PUBKEY_LEN];
	uint8_t bytes[FZN_PERSIST_HEAD_LEN + FZN_RECORD_MAX_LEN];
	size_t len;
};

static struct row rows[MEM_ROWS];

static struct row *find_row(fzn_persist_slot_t slot, const uint8_t *subject)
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
	struct row *r = find_row(slot, subject);

	(void)ctx;
	if (!r || r->len > cap)
		return 0;
	memcpy(out, r->bytes, r->len);
	*len = r->len;
	return 1;
}

/* NOTES WRITTEN, as the daemon's stamp counts them: a purge's row moves nothing. */
static uint64_t notes_written;

static uint64_t written_stamp(void *ctx)
{
	(void)ctx;
	return notes_written;
}

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                    const uint8_t *bytes, size_t len)
{
	struct row *r = find_row(slot, subject);
	size_t i;

	(void)ctx;
	notes_written += slot == FZN_PERSIST_NOTE;
	for (i = 0; !r && i < MEM_ROWS; i++)
		if (!rows[i].used)
			r = &rows[i];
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

/* A slot whose list fails while set, so a store that will not list is
 * seen; 0 for none. */
static fzn_persist_slot_t fail_list;

static size_t notes_lists;

static int mem_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max, size_t *count)
{
	size_t i, n = 0;

	(void)ctx;
	notes_lists++;
	if (fail_list && slot == fail_list)
		return 0;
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
	struct row *r = find_row(slot, subject);

	(void)ctx;
	notes_written += slot == FZN_PERSIST_NOTE;
	if (r)
		r->used = 0;
	return 1;
}

static fzn_persist_ops_t OPS = { mem_load, mem_save, mem_list, mem_remove, NULL, NULL, NULL };

/* ---- asking -------------------------------------------------------------- */

static fzn_node_notes_t notes;

/* A PART NAMED BY A FILE's REFERENCE, as the daemon names one: 144 hex. */
#define PART_REF "aa223344556677889900aabbccddeeff11223344556677889900aabbccddeeff" \
                 "0102030405060708090a0b0c0d0e0f100102030405060708090a0b0c0d0e0f10" \
                 "0000000000012345"

static int part_keep_ref(void *ctx, const uint8_t *body, size_t len, char *name, size_t cap, size_t *name_len)
{
	(void)ctx;
	(void)body;
	(void)len;
	if (cap < sizeof(PART_REF) - 1u)
		return 0;
	memcpy(name, PART_REF, sizeof(PART_REF) - 1u);
	*name_len = sizeof(PART_REF) - 1u;
	return 1;
}

static int put_file(const char *path, const char *text, size_t len);

/* A file beside a note kept, sec 1853: which were, each with a space after; its
 * reference a made one. */
static char beside_kept[512];
static int keep_beside(void *ctx, const char *path, uint8_t ref[FZN_NOTE_BLOB_REF_LEN])
{
	const size_t n = strlen(beside_kept);

	(void)ctx;
	(void)snprintf(beside_kept + n, sizeof(beside_kept) - n, "%s ", path);
	memset(ref, 0x5a, FZN_NOTE_BLOB_REF_LEN);
	return 1;
}
/* AN ENTRY'S FILES PUT APART, sec 2179: the most one puts in the call, how many
 * times each hook is to say "not yet" first, and how often each was asked. */
static uint64_t most_at_once;
static unsigned parts_not_yet, parts_asked_apart, files_not_yet, files_asked_apart;

static uint64_t at_once(void *ctx)
{
	(void)ctx;
	return most_at_once;
}

static int file_apart(void *ctx, const char *path)
{
	(void)ctx;
	(void)path;
	files_asked_apart++;
	if (!files_not_yet)
		return 1;
	files_not_yet--;
	return -1;
}

/* A PART'S READER, sec 2179: whether somebody else answers. */
static int read_later;
static unsigned read_asked;
/* 1 BY A CHILD, as a daemon has it, waited for; 2 by one that ends at once. */
static int read_child;
static pid_t read_pid = -1;

static int read_apart(void *ctx)
{
	(void)ctx;
	read_asked++;
	if (read_child) {
		int status = 0;

		(void)fflush(NULL);
		if ((read_pid = fork()) == 0) {
			if (read_child == 2)
				_exit(0); /* ended before it wrote anything */
			return 0;
		}
		return read_pid > 0 && waitpid(read_pid, &status, 0) == read_pid && WIFEXITED(status);
	}
	return read_later;
}

static char reply[FZN_REPLY_MAX + 1u];
static size_t reply_len;

/* Ask `line` as the node's own user, unless `origin` says otherwise. */
static fzn_reply_t ask_as(fzn_origin_t origin, const char *line)
{
	fzn_request_t request;
	const uint8_t *detail = NULL;
	size_t detail_len = 0;

	memset(&request, 0, sizeof(request));
	if (!fzn_vocabulary_split((const uint8_t *)line, strlen(line), &request))
		return FZN_REPLY_NONE;
	memset(reply, 0, sizeof(reply));
	reply_len = fzn_node_notes_local(&notes, origin, &request, reply, sizeof(reply) - 1u);
	if (reply_len == 0u)
		return FZN_REPLY_NONE;
	if (reply[reply_len - 1u] == '\n')
		reply_len--;
	reply[reply_len] = '\0';
	return fzn_reply_of((const uint8_t *)reply, reply_len, &detail, &detail_len);
}

static fzn_reply_t ask(const char *line)
{
	return ask_as(FZN_ORIGIN_SAME_USER, line);
}

/* The reply's detail, past "ok ". */
static const char *detail_of(void)
{
	const char *sp = strchr(reply, ' ');

	return sp ? sp + 1 : "";
}

static void id_of(const char *hex, uint8_t id[FZN_TREE_ID_LEN]);

static void take_id(char out[65])
{
	snprintf(out, 65, "%.64s", detail_of());
}

static int has(const char *needle)
{
	return strstr(reply, needle) != NULL;
}

/* Every note's content is sealed, sec 514: the node's shelf, stubbed. */
static void hooks(void)
{
	/* A PAGE HERE ENDS BY ITS COUNT, not by the load the suite meets: the
	 * time bound (sec 2013) is notes_store_test's and the live script's. */
	notes.import_ms = 600000u;
	notes.seal = blob_stub_seal;
	notes.open = blob_stub_open;
	notes.text_ctx = NULL;
	notes.chain = chain_stub_chain;
	notes.chain_ctx = NULL;
}

static void setup(size_t peers)
{
	memset(rows, 0, sizeof(rows));
	fzn_node_notes_free(&notes);
	CHECK(fzn_node_notes_init(&notes, &OPS, &HASH, &SIGN, &RNG, SELF,
	                          (const uint8_t (*)[FZN_PUBKEY_LEN])PEER, peers,
	                          (const uint8_t (*)[FZN_PUBKEY_LEN])PEER, peers, now_ms)
	              == FZN_NOTES_OK,
	      "the node's notes open");
	hooks();
}

/* ---- in binary, sec 1191 ------------------------------------------------ */

/* AS THE DAEMON WRITES THEM: a message past FZN_LOCAL_BINARY_MAX is
 * refused, as local_put refuses it, so a test sees what a socket would. */
static uint8_t said[16][FZN_LOCAL_BINARY_MAX];
static size_t said_len[16], n_said;

static int bput(void *ctx, const uint8_t *msg, size_t len)
{
	(void)ctx;
	if (n_said >= 16u || len > sizeof(said[0]))
		return 0;
	memcpy(said[n_said], msg, len);
	said_len[n_said++] = len;
	return 1;
}

/* The notes under `parent` in binary, as `origin`, from `sharer`'s tree or
 * this user's own: the messages said, in `said`. */
static int list_binary_as(fzn_origin_t origin, const uint8_t *sharer, const uint8_t parent[FZN_TREE_ID_LEN])
{
	uint8_t ask_msg[66];

	ask_msg[0] = FZN_CMD_NOTES;
	ask_msg[1] = FZN_NOTES_LOCAL_OP_NOTES;
	if (sharer)
		memcpy(ask_msg + 2, sharer, 32u);
	else
		memset(ask_msg + 2, 0, 32u);
	memcpy(ask_msg + 34, parent, 32u);
	n_said = 0;
	return fzn_node_notes_binary(&notes, origin, ask_msg, sizeof(ask_msg), bput, NULL);
}

/* Message `i` read as a note row into `b`; its copy in `copy`. */
static int row_at(size_t i, uint8_t *copy, situ_view_t *b)
{
	situ_msg_t m;
	situ_view_t v;

	if (i >= n_said)
		return 0;
	memcpy(copy, said[i], said_len[i]);
	situ_msg_init(&m, copy, (uint32_t)said_len[i]);
	return fzn_notes_local_message_view(&m, 0u, (uint32_t)said_len[i], &v) == SITU_OK
	       && fzn_notes_local_message_validate(v) == SITU_OK
	       && fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_NOTE_ROW
	       && fzn_notes_local_message_body_note_row_view(v, b) == SITU_OK;
}

static int status_at(size_t i, fzn_status_t want)
{
	fzn_status_t code;
	const uint8_t *why;
	size_t why_len;

	return i < n_said && fzn_status_read(said[i], said_len[i], &code, &why, &why_len) && code == want;
}

/* ANSWER `i` AS AN ENTRY'S ROW, sec 2007: 1 where it is one named `want`. */
static int book_row_is(size_t i, unsigned op, const char *want)
{
	static uint8_t copy[FZN_LOCAL_BINARY_MAX];
	situ_msg_t m;
	situ_view_t v, b;

	if (i >= n_said)
		return 0;
	memcpy(copy, said[i], said_len[i]);
	situ_msg_init(&m, copy, (uint32_t)said_len[i]);
	if (fzn_notes_local_message_view(&m, 0u, (uint32_t)said_len[i], &v) != SITU_OK
	    || fzn_notes_local_message_validate(v) != SITU_OK || fzn_notes_local_message_op_get(v) != op)
		return 0;
	return fzn_notes_local_message_body_person_row_view(v, &b) == SITU_OK
	       && fzn_notes_local_person_row_name_len(b) == strlen(want)
	       && !memcmp(fzn_notes_local_person_row_name_ptr(b), want, strlen(want));
}

static int title_is(situ_view_t b, const char *want)
{
	return fzn_notes_local_note_row_title_len(b) == strlen(want)
	       && memcmp(fzn_notes_local_note_row_title_ptr(b), want, strlen(want)) == 0;
}

/* Message `i`'s stamp, or 0 where it is no stamp row. */
static uint64_t stamp_at(size_t i)
{
	uint8_t copy[FZN_NODE_NOTES_BINARY_MAX];
	situ_msg_t m;
	situ_view_t v, b;

	if (i >= n_said)
		return 0;
	memcpy(copy, said[i], said_len[i]);
	situ_msg_init(&m, copy, (uint32_t)said_len[i]);
	if (fzn_notes_local_message_view(&m, 0u, (uint32_t)said_len[i], &v) != SITU_OK
	    || fzn_notes_local_message_op_get(v) != FZN_NOTES_LOCAL_OP_STAMP_ROW
	    || fzn_notes_local_message_body_stamp_row_view(v, &b) != SITU_OK)
		return 0;
	return fzn_notes_local_stamp_row_stamp_get(b);
}

/* THE SHARES IN BINARY, sec 1200: the one row's `to`, `catch_up` and name,
 * 1 when there was exactly one row and a STATUS ok. */
static int one_share(unsigned *to, unsigned *catch_up, char *name, size_t cap)
{
	static const uint8_t ask_shares[2] = { FZN_CMD_NOTES, FZN_NOTES_LOCAL_OP_SHARES };
	uint8_t copy[FZN_NODE_NOTES_BINARY_MAX];
	situ_msg_t m;
	situ_view_t v, b;
	size_t len;

	n_said = 0;
	if (!fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, ask_shares, sizeof(ask_shares), bput, NULL)
	    || n_said != 2u || !status_at(1, FZN_STATUS_OK))
		return 0;
	memcpy(copy, said[0], said_len[0]);
	situ_msg_init(&m, copy, (uint32_t)said_len[0]);
	if (fzn_notes_local_message_view(&m, 0u, (uint32_t)said_len[0], &v) != SITU_OK
	    || fzn_notes_local_message_body_share_row_view(v, &b) != SITU_OK)
		return 0;
	*to = fzn_notes_local_share_row_to_get(b);
	*catch_up = fzn_notes_local_share_row_catch_up_get(b);
	len = fzn_notes_local_share_row_name_len(b);
	if (len >= cap)
		return 0;
	memcpy(name, fzn_notes_local_share_row_name_ptr(b), len);
	name[len] = '\0';
	return 1;
}

static void hex_id(const char *hex, uint8_t out[FZN_TREE_ID_LEN])
{
	size_t i;

	for (i = 0; i < FZN_TREE_ID_LEN; i++) {
		unsigned v = 0;

		(void)sscanf(hex + (2u * i), "%2x", &v);
		out[i] = (uint8_t)v;
	}
}

/* NOBODY IS A CONTACT, sec 2289. */
static int stands_not(const uint8_t who[FZN_PUBKEY_LEN])
{
	(void)who;
	return 0;
}

/* THE NOTES UNDER A PARENT IN BINARY, sec 1191: `list note`'s rows, in its
 * order, each field as the text says it, the title and labels raw, then a
 * STATUS ok; another user denied, a request that is none refused. */
static void test_list_in_binary(void)
{
	static const uint8_t top[FZN_TREE_ID_LEN];
	uint8_t copy[FZN_NODE_NOTES_BINARY_MAX], shop_id[FZN_TREE_ID_LEN], milk_id[FZN_TREE_ID_LEN];
	char milk[65], shop[65], line[256];
	situ_view_t b;

	setup(0);
	CHECK(ask("add note top milk") == FZN_REPLY_OK, "fixture: a note");
	take_id(milk);
	CHECK(ask("add folder top Shop") == FZN_REPLY_OK, "fixture: a folder");
	take_id(shop);
	snprintf(line, sizeof(line), "add note %s eggs and, 100%% fresh", shop);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: a note in the folder");
	snprintf(line, sizeof(line), "set note %s labels shopping to%%20do", milk);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: labels");
	hex_id(milk, milk_id);
	hex_id(shop, shop_id);
	CHECK(list_binary_as(FZN_ORIGIN_SAME_USER, NULL, top) && n_said == 3u && status_at(2, FZN_STATUS_OK),
	      "the top was not two rows and a STATUS ok");
	CHECK(row_at(0, copy, &b) && memcmp(fzn_notes_local_note_row_id_ptr(b), milk_id, 32u) == 0
	              && fzn_notes_local_note_row_content_type_get(b) == 1u
	              && fzn_notes_local_note_row_flags_get(b) == 0u
	              && fzn_notes_local_note_row_reachable_get(b) == 1u
	              && fzn_notes_local_note_row_contested_get(b) == 0u && title_is(b, "milk")
	              && fzn_notes_local_note_row_labels_len(b) == 14u
	              && memcmp(fzn_notes_local_note_row_labels_ptr(b), "shopping\0to do", 14u) == 0,
	      "the first row was not the note, every field as `list note` gives it, its labels raw");
	CHECK(row_at(1, copy, &b) && memcmp(fzn_notes_local_note_row_id_ptr(b), shop_id, 32u) == 0
	              && title_is(b, "Shop"),
	      "the second row was not the folder, in the order added");
	CHECK(list_binary_as(FZN_ORIGIN_SAME_USER, NULL, shop_id) && n_said == 2u && row_at(0, copy, &b)
	              && title_is(b, "eggs and, 100% fresh") && status_at(1, FZN_STATUS_OK),
	      "the folder's child was not listed, its title raw");
	CHECK(list_binary_as(FZN_ORIGIN_LOCAL, NULL, top) && n_said == 1u && status_at(0, FZN_STATUS_DENIED),
	      "another user was not denied");
	{
		uint8_t wrong[2] = { FZN_CMD_NOTES, FZN_NOTES_LOCAL_OP_NOTE_ROW };

		/* A WHOLE ROW SENT AS A REQUEST, which parses: only its op says
		 * it is none (sec 1186). */
		CHECK(list_binary_as(FZN_ORIGIN_SAME_USER, NULL, top) && n_said == 3u, "fixture: a row to send");
		memcpy(copy, said[0], said_len[0]);
		{
			size_t row_len = said_len[0];

			n_said = 0;
			CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, copy, row_len, bput, NULL)
			              && n_said == 1u && status_at(0, FZN_STATUS_MALFORMED),
			      "a row sent as a request was answered as the listing");
		}
		n_said = 0;
		CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, wrong, sizeof(wrong), bput, NULL)
		              && n_said == 1u && status_at(0, FZN_STATUS_MALFORMED),
		      "a bare op was answered");
	}
	/* THE STAMP IN BINARY, sec 1199: `get notes`' number as a row, then ok;
	 * a write moves it. */
	{
		static const uint8_t ask_stamp[2] = { FZN_CMD_NOTES, FZN_NOTES_LOCAL_OP_STAMP };
		situ_msg_t m;
		situ_view_t v, sb;
		uint64_t first = 0;

		notes.store.stamp = written_stamp;
		CHECK(ask("get notes") == FZN_REPLY_OK, "fixture: the stamp in text");
		n_said = 0;
		CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, ask_stamp, sizeof(ask_stamp), bput, NULL)
		              && n_said == 2u && status_at(1, FZN_STATUS_OK),
		      "the stamp was not a row and a STATUS ok");
		memcpy(copy, said[0], said_len[0]);
		situ_msg_init(&m, copy, (uint32_t)said_len[0]);
		CHECK(fzn_notes_local_message_view(&m, 0u, (uint32_t)said_len[0], &v) == SITU_OK
		              && fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_STAMP_ROW
		              && fzn_notes_local_message_body_stamp_row_view(v, &sb) == SITU_OK
		              && (first = fzn_notes_local_stamp_row_stamp_get(sb)) != 0u
		              && first == strtoull(detail_of(), NULL, 10),
		      "the stamp in binary was not `get notes`' number");
		/* A NOTE FROM SOMEBODY ELSE MOVES IT, sec 2195, and so does the key it
		 * is read with. */
		{
			static fzn_notes_received_t theirs;
			fzn_persist_ops_t their_ops;
			fzn_notes_store_t their_tree;
			uint8_t who[FZN_PUBKEY_LEN], id[FZN_TREE_ID_LEN], rec[FZN_RECORD_MAX_LEN], wrap[FZN_NOTE_WRAP_KEY_LEN];
			uint64_t before;
			size_t len = 0;
			int put = 0;
			char hex[65];

			memset(who, 0x9d, sizeof(who));
			memset(wrap, 0x3c, sizeof(wrap));
			CHECK(ask("add note top milk") == FZN_REPLY_OK, "fixture: a note to copy");
			take_id(hex);
			id_of(hex, id);
			CHECK(ask("get notes") == FZN_REPLY_OK, "fixture: the stamp before");
			before = strtoull(detail_of(), NULL, 10);
			CHECK(fzn_notes_received_ops(&theirs, &OPS, &HASH, who, &their_ops) == FZN_NOTES_OK
			              && fzn_notes_store_init(&their_tree, &their_ops, &HASH) == FZN_NOTES_OK
			              && fzn_notes_get(&notes.store, id, SELF, rec, sizeof(rec), &len) == FZN_NOTES_OK
			              && fzn_notes_put(&their_tree, rec, len, notes.author.policy, &SIGN, &put, NULL) == FZN_NOTES_OK,
			      "fixture: it arrives in somebody else's tree");
			CHECK(ask("get notes") == FZN_REPLY_OK && strtoull(detail_of(), NULL, 10) != before,
			      "a note somebody shared did not move the stamp a view reads again by");
			before = strtoull(detail_of(), NULL, 10);
			CHECK(fzn_notes_wrap_put(&their_tree, id, wrap) == FZN_NOTES_OK && ask("get notes") == FZN_REPLY_OK
			              && strtoull(detail_of(), NULL, 10) != before,
			      "a shared note's key did not move it");
		}
		CHECK(ask("add note top later") == FZN_REPLY_OK, "fixture: a write");
		n_said = 0;
		CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, ask_stamp, sizeof(ask_stamp), bput, NULL)
		              && n_said == 2u && stamp_at(0) != first,
		      "a write did not move the stamp asked in binary");
		notes.store.stamp = NULL;
	}
}

/* Whether message `i` is a STATUS whose words hold `want`. */
static int why_has(size_t i, const char *want)
{
	fzn_status_t code;
	const uint8_t *why;
	size_t why_len, k, n = strlen(want);

	if (i >= n_said || !fzn_status_read(said[i], said_len[i], &code, &why, &why_len) || !why)
		return 0;
	for (k = 0; k + n <= why_len; k++)
		if (!memcmp(why + k, want, n))
			return 1;
	return 0;
}

/* A PIECE OF A TITLE AND TEXT AT ONCE in binary, sec 2002: the STATUS's
 * code, or -1 where none came. */
static int whole_piece(const uint8_t id[FZN_TREE_ID_LEN], const char *title, uint32_t total, uint32_t at,
                       const char *piece)
{
	uint8_t row[512], msg[520];
	uint32_t row_len = 0, msg_len = 0;
	fzn_status_t code;
	const uint8_t *why;
	size_t why_len;

	if (fzn_notes_local_whole_build(row, sizeof(row), id, (const uint8_t *)title, (uint32_t)strlen(title), total, at,
	                                (const uint8_t *)piece, (uint32_t)strlen(piece), &row_len) != SITU_OK
	    || fzn_notes_local_message_build_whole(msg, sizeof(msg), (uint8_t)FZN_CMD_NOTES, row, row_len, &msg_len)
	               != SITU_OK)
		return -1;
	n_said = 0;
	if (!fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, msg, msg_len, bput, NULL) || n_said != 1u
	    || !fzn_status_read(said[0], said_len[0], &code, &why, &why_len))
		return -1;
	return (int)code;
}

/* A TITLE AND TEXT AT ONCE, AND AN ITEM'S TEXT, IN BINARY, sec 2002: pieces
 * staged and saved as one change, a piece out of order refused, a
 * checklist refused as the verb refuses it; an item's words changed, its
 * tick kept. */
static void test_whole_and_item_words_in_binary(void)
{
	char note[65], list[65], line[256];
	uint8_t id[FZN_TREE_ID_LEN], list_id[FZN_TREE_ID_LEN], row[128], msg[140];
	uint32_t row_len = 0, msg_len = 0;

	setup(0);
	CHECK(ask("add note top first") == FZN_REPLY_OK, "fixture: a note");
	take_id(note);
	hex_id(note, id);
	CHECK(whole_piece(id, "Second", 5u, 0u, "hel") == (int)FZN_STATUS_OK
	              && whole_piece(id, "Second", 5u, 3u, "lo") == (int)FZN_STATUS_OK,
	      "two pieces of a title and text were not each ok");
	snprintf(line, sizeof(line), "get note %s", note);
	CHECK(ask(line) == FZN_REPLY_OK && has(" Second"), "the title was not saved with the text");
	snprintf(line, sizeof(line), "get note %s text", note);
	CHECK(ask(line) == FZN_REPLY_OK && has("hello"), "the text was not saved whole");
	CHECK(whole_piece(id, "Third", 5u, 3u, "lo") == (int)FZN_STATUS_ERROR, "a piece with nothing before it was taken");
	CHECK(ask("add list top Shop") == FZN_REPLY_OK, "fixture: a checklist");
	take_id(list);
	hex_id(list, list_id);
	CHECK(whole_piece(list_id, "Shop", 2u, 0u, "hi") == (int)FZN_STATUS_ERROR
	              && why_has(0, "a checklist's items"),
	      "a checklist's text was not refused as the verb refuses it");
	snprintf(line, sizeof(line), "add item %s egg", list);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: an item");
	snprintf(line, sizeof(line), "set note %s item 0 check", list);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: ticked");
	n_said = 0;
	CHECK(fzn_notes_local_item_words_build(row, sizeof(row), list_id, 0u, (const uint8_t *)"eggs", 4u, &row_len)
	                      == SITU_OK
	              && fzn_notes_local_message_build_item_words(msg, sizeof(msg), (uint8_t)FZN_CMD_NOTES, row, row_len,
	                                                          &msg_len) == SITU_OK
	              && fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, msg, msg_len, bput, NULL) && n_said == 1u
	              && status_at(0, FZN_STATUS_OK),
	      "an item's words were not changed in binary");
	snprintf(line, sizeof(line), "get note %s items", list);
	CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "1 0 1,eggs"), "the item's words and tick were not kept");
}

/* ONE NOTE IN BINARY, sec 1201: as `as` asks for `id` in `sharer`'s tree or
 * this user's own; the messages in `said`. */
static int note_binary_as(fzn_origin_t as, const uint8_t *sharer, const uint8_t id[FZN_TREE_ID_LEN])
{
	uint8_t ask_msg[66];

	ask_msg[0] = FZN_CMD_NOTES;
	ask_msg[1] = FZN_NOTES_LOCAL_OP_NOTE;
	if (sharer)
		memcpy(ask_msg + 2, sharer, 32u);
	else
		memset(ask_msg + 2, 0, 32u);
	memcpy(ask_msg + 34, id, 32u);
	n_said = 0;
	return fzn_node_notes_binary(&notes, as, ask_msg, sizeof(ask_msg), bput, NULL);
}

/* ONE NOTE WHOLE IN BINARY, sec 1201: its fields as `get note ID` says them,
 * its text in pieces in order, an attachment's reference in its row and no
 * text, another user denied, and a note nobody holds refused. */
static void test_note_in_binary(void)
{
	static uint8_t big[70000], back[70000];
	static const char REF[] = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
	                          "0102030405060708090a0b0c0d0e0f100102030405060708090a0b0c0d0e0f10"
	                          "0000000000012345";
	char note[65], att[65], line[512], path[64];
	uint8_t id[FZN_TREE_ID_LEN], copy[FZN_NODE_NOTES_BINARY_MAX];
	situ_msg_t m;
	situ_view_t v, b;
	size_t i, got = 0;
	int in_order = 1;
	FILE *f;

	setup(0);
	for (i = 0; i < sizeof(big); i++)
		big[i] = (uint8_t)('a' + (i % 26u));
	snprintf(path, sizeof(path), "/tmp/fzn-notes-test-%ld.bin", (long)getpid());
	f = fopen(path, "wb");
	CHECK(f && fwrite(big, 1u, sizeof(big), f) == sizeof(big), "fixture: a 70000-byte file");
	if (f)
		(void)fclose(f);
	CHECK(ask("add note top long") == FZN_REPLY_OK, "fixture: a note");
	take_id(note);
	snprintf(line, sizeof(line), "set note %s file %s", note, path);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: its text");
	(void)unlink(path);
	snprintf(line, sizeof(line), "set note %s labels a%%00b", note);
	(void)ask(line);
	snprintf(line, sizeof(line), "set note %s labels to%%20do", note);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: a label");
	hex_id(note, id);
	CHECK(note_binary_as(FZN_ORIGIN_SAME_USER, NULL, id) && n_said == 11u && status_at(10, FZN_STATUS_OK),
	      "a 70000-byte note was not a fields row, nine pieces under the local leg's bound and a STATUS ok");
	memcpy(copy, said[0], said_len[0]);
	situ_msg_init(&m, copy, (uint32_t)said_len[0]);
	CHECK(fzn_notes_local_message_view(&m, 0u, (uint32_t)said_len[0], &v) == SITU_OK
	              && fzn_notes_local_message_body_note_fields_view(v, &b) == SITU_OK
	              && fzn_notes_local_note_fields_content_type_get(b) == FZN_NOTE_TYPE_NOTE
	              && fzn_notes_local_note_fields_length_get(b) == sizeof(big)
	              && !fzn_notes_local_note_fields_pending_get(b) && fzn_notes_local_note_fields_reachable_get(b)
	              && fzn_notes_local_note_fields_title_len(b) == 4u
	              && !memcmp(fzn_notes_local_note_fields_title_ptr(b), "long", 4u)
	              && fzn_notes_local_note_fields_labels_len(b) == 5u
	              && !memcmp(fzn_notes_local_note_fields_labels_ptr(b), "to do", 5u)
	              && fzn_notes_local_note_fields_ref_len(b) == 0u,
	      "the note's fields were not `get note`'s, with its labels and no reference");
	for (i = 1; i < 10u; i++) {
		memcpy(copy, said[i], said_len[i]);
		situ_msg_init(&m, copy, (uint32_t)said_len[i]);
		if (fzn_notes_local_message_view(&m, 0u, (uint32_t)said_len[i], &v) != SITU_OK
		    || fzn_notes_local_message_body_note_text_view(v, &b) != SITU_OK
		    || fzn_notes_local_note_text_offset_get(b) != got) {
			in_order = 0;
			break;
		}
		memcpy(back + got, fzn_notes_local_note_text_piece_ptr(b), fzn_notes_local_note_text_piece_len(b));
		got += fzn_notes_local_note_text_piece_len(b);
	}
	CHECK(in_order && got == sizeof(big) && !memcmp(back, big, sizeof(big)),
	      "the text's pieces were not the text, in order and whole");
	/* AN ATTACHMENT: its reference in the row, no text after it. */
	snprintf(line, sizeof(line), "add attachment top %s film.mkv", REF);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: an attachment");
	take_id(att);
	hex_id(att, id);
	CHECK(note_binary_as(FZN_ORIGIN_SAME_USER, NULL, id) && n_said == 2u && status_at(1, FZN_STATUS_OK),
	      "an attachment was not a fields row and a STATUS ok");
	memcpy(copy, said[0], said_len[0]);
	situ_msg_init(&m, copy, (uint32_t)said_len[0]);
	CHECK(fzn_notes_local_message_view(&m, 0u, (uint32_t)said_len[0], &v) == SITU_OK
	              && fzn_notes_local_message_body_note_fields_view(v, &b) == SITU_OK
	              && fzn_notes_local_note_fields_ref_len(b) == FZN_NOTE_BLOB_REF_LEN
	              && fzn_notes_local_note_fields_ref_ptr(b)[0] == 0x11
	              && fzn_notes_local_note_fields_ref_ptr(b)[FZN_NOTE_BLOB_REF_LEN - 1u] == 0x45,
	      "an attachment's reference was not in its row");
	CHECK(note_binary_as(FZN_ORIGIN_LOCAL, NULL, id) && n_said == 1u && status_at(0, FZN_STATUS_DENIED),
	      "another user was not denied a note");
	memset(id, 0x77, sizeof(id));
	CHECK(note_binary_as(FZN_ORIGIN_SAME_USER, NULL, id) && n_said == 1u && status_at(0, FZN_STATUS_ERROR),
	      "a note nobody holds was answered");
}

/* THE WRITES IN BINARY, sec 1218: a note added and its id answered, its
 * title, labels and folder changed, a checklist's item added and ticked --
 * each as the verb would, read back by the verbs -- and a change to a note
 * nobody holds refused as an error, never as malformed. */
static void test_writes_in_binary(void)
{
	static const uint8_t top[FZN_TREE_ID_LEN];
	uint8_t msg[FZN_NODE_NOTES_BINARY_MAX], row[FZN_NODE_NOTES_BINARY_MAX], id[FZN_TREE_ID_LEN],
	        list[FZN_TREE_ID_LEN], nobody[FZN_TREE_ID_LEN], copy[FZN_NODE_NOTES_BINARY_MAX];
	uint32_t row_len = 0, msg_len = 0;
	char hex[65], line[256];
	situ_msg_t m;
	situ_view_t v, b;
	size_t i;

	setup(0);
	/* ADDED: a row with its id, then ok. */
	CHECK(fzn_notes_local_add_build(row, sizeof(row), top, FZN_NOTE_TYPE_NOTE, (const uint8_t *)"milk", 4u, &row_len)
	              == SITU_OK
	              && fzn_notes_local_message_build_add(msg, sizeof(msg), FZN_CMD_NOTES, row, row_len, &msg_len)
	                         == SITU_OK,
	      "fixture: an add");
	n_said = 0;
	CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, msg, msg_len, bput, NULL) && n_said == 2u
	              && status_at(1, FZN_STATUS_OK),
	      "an add was not a row and a STATUS ok");
	memcpy(copy, said[0], said_len[0]);
	situ_msg_init(&m, copy, (uint32_t)said_len[0]);
	CHECK(fzn_notes_local_message_view(&m, 0u, (uint32_t)said_len[0], &v) == SITU_OK
	              && fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_ADDED
	              && fzn_notes_local_message_body_added_view(v, &b) == SITU_OK,
	      "the add's row was not its id");
	memcpy(id, fzn_notes_local_added_id_ptr(b), FZN_TREE_ID_LEN);
	for (i = 0; i < FZN_TREE_ID_LEN; i++)
		snprintf(hex + 2u * i, 3, "%02x", id[i]);
	snprintf(line, sizeof(line), "get note %s", hex);
	CHECK(ask(line) == FZN_REPLY_OK && has(" milk"), "the note added was not there by its id");
	/* A TITLE, LABELS, then read back by the verbs. */
	CHECK(fzn_notes_local_change_build(row, sizeof(row), id, 1u, (const uint8_t *)"oat milk", 8u, 0u, UNSAID, &row_len) == SITU_OK
	              && fzn_notes_local_message_build_change(msg, sizeof(msg), FZN_CMD_NOTES, row, row_len, &msg_len)
	                         == SITU_OK,
	      "fixture: a title");
	n_said = 0;
	CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, msg, msg_len, bput, NULL) && n_said == 1u
	              && status_at(0, FZN_STATUS_OK) && ask(line) == FZN_REPLY_OK && has("oat%20milk"),
	      "a title changed in binary was not the note's");
	/* ITS ROW CARRIED, sec 2011: a second version of a note of one is not
	 * there, said as the verb says it; the first is. */
	CHECK(fzn_notes_local_change_build(row, sizeof(row), id, 1u, (const uint8_t *)"oat milk", 8u, 2u, UNSAID, &row_len)
	              == SITU_OK
	              && fzn_notes_local_message_build_change(msg, sizeof(msg), FZN_CMD_NOTES, row, row_len, &msg_len)
	                         == SITU_OK,
	      "fixture: a title of the second version");
	n_said = 0;
	CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, msg, msg_len, bput, NULL) && n_said == 1u
	              && status_at(0, FZN_STATUS_ERROR),
	      "a change in binary naming a version not there was not refused");
	CHECK(fzn_notes_local_change_build(row, sizeof(row), id, 1u, (const uint8_t *)"oat milk", 8u, 1u, UNSAID, &row_len)
	              == SITU_OK
	              && fzn_notes_local_message_build_change(msg, sizeof(msg), FZN_CMD_NOTES, row, row_len, &msg_len)
	                         == SITU_OK,
	      "fixture: a title of the first version");
	n_said = 0;
	CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, msg, msg_len, bput, NULL) && n_said == 1u
	              && status_at(0, FZN_STATUS_OK),
	      "a change in binary naming the version there was refused");
	CHECK(fzn_notes_local_change_build(row, sizeof(row), id, 2u, (const uint8_t *)"to do\0dairy", 11u, 0u, UNSAID, &row_len)
	              == SITU_OK
	              && fzn_notes_local_message_build_change(msg, sizeof(msg), FZN_CMD_NOTES, row, row_len, &msg_len)
	                         == SITU_OK,
	      "fixture: labels");
	n_said = 0;
	snprintf(line, sizeof(line), "get note %s meta", hex);
	CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, msg, msg_len, bput, NULL) && status_at(0, FZN_STATUS_OK)
	              && ask(line) == FZN_REPLY_OK && has("to%20do") && has("dairy"),
	      "labels changed in binary, one with a space, were not the note's");
	/* THE META IN BINARY, sec 1957: the colour and the labels, raw. */
	msg[0] = FZN_CMD_NOTES;
	msg[1] = FZN_NOTES_LOCAL_OP_META;
	memset(msg + 2, 0, 32u);
	memcpy(msg + 34, id, FZN_TREE_ID_LEN);
	n_said = 0;
	CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, msg, 66u, bput, NULL) && n_said == 2u
	              && status_at(1, FZN_STATUS_OK) && said_len[0] == 2u + 4u + 2u + 11u && said[0][1] == 0x98
	              && said[0][7] == 11u && memcmp(said[0] + 8, "to do\0dairy", 11u) == 0,
	      "a note's meta asked in binary was not its labels raw, then ok");
	/* A CHECKLIST'S ITEM, added then ticked. */
	CHECK(fzn_notes_local_add_build(row, sizeof(row), top, FZN_NOTE_TYPE_LIST, (const uint8_t *)"shop", 4u, &row_len)
	              == SITU_OK
	              && fzn_notes_local_message_build_add(msg, sizeof(msg), FZN_CMD_NOTES, row, row_len, &msg_len)
	                         == SITU_OK,
	      "fixture: a checklist");
	n_said = 0;
	(void)fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, msg, msg_len, bput, NULL);
	memcpy(copy, said[0], said_len[0]);
	situ_msg_init(&m, copy, (uint32_t)said_len[0]);
	CHECK(fzn_notes_local_message_view(&m, 0u, (uint32_t)said_len[0], &v) == SITU_OK
	              && fzn_notes_local_message_body_added_view(v, &b) == SITU_OK,
	      "fixture: the checklist's id");
	memcpy(list, fzn_notes_local_added_id_ptr(b), FZN_TREE_ID_LEN);
	for (i = 0; i < 2u; i++) {
		CHECK(fzn_notes_local_item_build(row, sizeof(row), list, i ? 2u : 1u, 0u, (const uint8_t *)"eggs",
		                                 i ? 0u : 4u, &row_len)
		              == SITU_OK
		              && fzn_notes_local_message_build_item(msg, sizeof(msg), FZN_CMD_NOTES, row, row_len,
		                                                    &msg_len)
		                         == SITU_OK,
		      "fixture: an item");
		n_said = 0;
		CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, msg, msg_len, bput, NULL)
		              && status_at(0, FZN_STATUS_OK),
		      "an item added or ticked in binary was refused");
	}
	for (i = 0; i < FZN_TREE_ID_LEN; i++)
		snprintf(hex + 2u * i, 3, "%02x", list[i]);
	snprintf(line, sizeof(line), "get note %s items", hex);
	CHECK(ask(line) == FZN_REPLY_OK && has("1,eggs"), "the item was not added and ticked");
	/* A NOTE NOBODY HOLDS: an error, never malformed. */
	memset(nobody, 0x5e, sizeof(nobody));
	CHECK(fzn_notes_local_change_build(row, sizeof(row), nobody, 7u, NULL, 0u, 0u, UNSAID, &row_len) == SITU_OK
	              && fzn_notes_local_message_build_change(msg, sizeof(msg), FZN_CMD_NOTES, row, row_len, &msg_len)
	                         == SITU_OK,
	      "fixture: a change to nobody's note");
	n_said = 0;
	CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, msg, msg_len, bput, NULL) && n_said == 1u
	              && status_at(0, FZN_STATUS_ERROR),
	      "a change to a note nobody holds was not an error");
	n_said = 0;
	CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_LOCAL, msg, msg_len, bput, NULL) && status_at(0, FZN_STATUS_DENIED),
	      "another user's write was not denied");
}

/* A NOTE'S TEXT IN PIECES, sec 1219: 20000 bytes in three, each answered
 * ok, saved once whole and read back by the verb; a piece out of order
 * refused; a checklist's text refused as the verb refuses it. */
static int text_piece(const uint8_t id[FZN_TREE_ID_LEN], const uint8_t *text, uint32_t total, uint32_t at,
                      uint32_t len)
{
	uint8_t row[FZN_NODE_NOTES_BINARY_MAX], msg[FZN_NODE_NOTES_BINARY_MAX];
	uint32_t row_len = 0, msg_len = 0;

	n_said = 0;
	return fzn_notes_local_text_build(row, sizeof(row), id, total, at, text + at, len, 0u, UNSAID, &row_len) == SITU_OK
	       && fzn_notes_local_message_build_text(msg, sizeof(msg), FZN_CMD_NOTES, row, row_len, &msg_len) == SITU_OK
	       && fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, msg, msg_len, bput, NULL) && n_said == 1u;
}

static void test_text_in_pieces(void)
{
	static uint8_t text[20000];
	uint8_t id[FZN_TREE_ID_LEN];
	char hex[65], line[160];
	size_t i;

	for (i = 0; i < sizeof(text); i++)
		text[i] = (uint8_t)('a' + i % 26u);
	setup(0);
	CHECK(ask("add note top long") == FZN_REPLY_OK, "fixture: a note");
	take_id(hex);
	hex_id(hex, id);
	CHECK(text_piece(id, text, 20000u, 0u, 8000u) && status_at(0, FZN_STATUS_OK)
	              && text_piece(id, text, 20000u, 8000u, 8000u) && status_at(0, FZN_STATUS_OK)
	              && text_piece(id, text, 20000u, 16000u, 4000u) && status_at(0, FZN_STATUS_OK),
	      "a text in three pieces was not taken, each answered ok");
	snprintf(line, sizeof(line), "get note %s text", hex);
	CHECK(ask(line) == FZN_REPLY_OK && has("abcdefghijklmnopqrstuvwxyzab") && has("defghijklmnopqrstuvwxyz"),
	      "the text saved in pieces was not the note's");
	CHECK(text_piece(id, text, 20000u, 0u, 8000u) && text_piece(id, text, 20000u, 16000u, 4000u)
	              && status_at(0, FZN_STATUS_ERROR),
	      "a piece past a gap was taken");
	CHECK(text_piece(id, text, 20000u, 8000u, 8000u) && status_at(0, FZN_STATUS_ERROR),
	      "a piece after a refused one was taken, the staging kept");
	CHECK(ask("add list top shopping") == FZN_REPLY_OK, "fixture: a checklist");
	take_id(hex);
	hex_id(hex, id);
	CHECK(text_piece(id, text, 5u, 0u, 5u) && status_at(0, FZN_STATUS_ERROR),
	      "a checklist's text was set in pieces");
	/* ITS ITEMS AT ONCE, sec 2440, by who says what version they were made of: taken while
	 * that stands, and busy once an item came, which stays. */
	{
		static const uint8_t bread[] = { 1, 0, 5, 'b', 'r', 'e', 'a', 'd' };
		uint8_t seen[16], row[128], msg[160];
		uint32_t row_len = 0, msg_len = 0;
		int k;

		for (k = 0; k < 2; k++) {
			if (!k) {
				snprintf(line, sizeof(line), "get note %s version", hex);
				CHECK(ask(line) == FZN_REPLY_OK && strlen(detail_of()) == 32u, "fixture: the list's version");
				for (i = 0; i < 16u; i++) {
					unsigned byte = 0;

					(void)sscanf(detail_of() + 2u * i, "%2x", &byte);
					seen[i] = (uint8_t)byte;
				}
			}
			n_said = 0;
			CHECK(fzn_notes_local_text_build(row, sizeof(row), id, sizeof(bread), 0u, bread, sizeof(bread), 0u, seen,
			                                 &row_len) == SITU_OK
			              && fzn_notes_local_message_build_text(msg, sizeof(msg), FZN_CMD_NOTES, row, row_len, &msg_len)
			                         == SITU_OK
			              && fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, msg, msg_len, bput, NULL),
			      "fixture: the list's items asked at once");
			CHECK(status_at(0, k ? FZN_STATUS_BUSY : FZN_STATUS_OK),
			      k ? "a list was written over an item added since it was read" : "a list as it was read was not written");
			if (!k) {
				snprintf(line, sizeof(line), "add item %s butter", hex);
				CHECK(ask(line) == FZN_REPLY_OK, "fixture: an item from elsewhere");
			}
		}
		snprintf(line, sizeof(line), "get note %s items", hex);
		CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "2 0 1,bread 0,butter"), "the list is not both's");
	}
}

/* A WRITE IN BINARY IS TOLD TO THE CALLER, sec 2208, as the verbs' are (sec 449): a window
 * asks so, and what it wrote waited out the minute before the person's other devices had it. */
static void test_binary_write_is_fresh(void)
{
	static const uint8_t top[FZN_TREE_ID_LEN];
	static uint8_t text[9000];
	uint8_t row[FZN_NODE_NOTES_BINARY_MAX], msg[FZN_NODE_NOTES_BINARY_MAX], id[FZN_TREE_ID_LEN],
	        nobody[FZN_TREE_ID_LEN];
	uint32_t row_len = 0, msg_len = 0;
	char hex[65];

	setup(0);
	memset(text, 'x', sizeof(text));
	notes.fresh = 0;
	n_said = 0;
	CHECK(fzn_notes_local_add_build(row, sizeof(row), top, FZN_NOTE_TYPE_NOTE, (const uint8_t *)"milk", 4u, &row_len)
	              == SITU_OK
	              && fzn_notes_local_message_build_add(msg, sizeof(msg), FZN_CMD_NOTES, row, row_len, &msg_len)
	                         == SITU_OK
	              && fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, msg, msg_len, bput, NULL)
	              && status_at(1, FZN_STATUS_OK),
	      "fixture: a note added in binary");
	CHECK(notes.fresh, "a note added in binary was not told to the caller, and waits for the next round");
	notes.fresh = 0;
	CHECK(list_binary_as(FZN_ORIGIN_SAME_USER, NULL, top) && n_said == 2u && !notes.fresh,
	      "a listing in binary was told to the caller as a write");
	memset(nobody, 0x5e, sizeof(nobody));
	CHECK(text_piece(nobody, text, 5u, 0u, 5u) && status_at(0, FZN_STATUS_ERROR) && !notes.fresh,
	      "a write in binary that was refused was told to the caller as one that took");
	CHECK(ask("add note top long") == FZN_REPLY_OK, "fixture: another note");
	take_id(hex);
	hex_id(hex, id);
	notes.fresh = 0;
	CHECK(text_piece(id, text, 9000u, 0u, 8000u) && status_at(0, FZN_STATUS_OK) && !notes.fresh,
	      "half a text, which is no write yet, was told to the caller");
	CHECK(text_piece(id, text, 9000u, 8000u, 1000u) && status_at(0, FZN_STATUS_OK) && notes.fresh,
	      "a text saved in binary was not told to the caller, and waits for the next round");
}

/* SHARES, THE TRASH AND ATTACHMENTS IN BINARY, sec 1220: a share to nobody
 * this node knows refused in the verb's words; the trash emptied answered
 * as a row of what was queued; an attachment made and answered with its
 * id, there by the verb as an attachment. */
static void test_share_trash_attach_in_binary(void)
{
	static const uint8_t top[FZN_TREE_ID_LEN];
	uint8_t row[FZN_NODE_NOTES_BINARY_MAX], msg[FZN_NODE_NOTES_BINARY_MAX], id[FZN_TREE_ID_LEN],
	        ref[72], copy[FZN_NODE_NOTES_BINARY_MAX];
	uint32_t row_len = 0, msg_len = 0;
	char hex[65], line[160];
	situ_msg_t m;
	situ_view_t v, b;
	size_t i;

	setup(0);
	CHECK(ask("add note top bin") == FZN_REPLY_OK, "fixture: a note");
	take_id(hex);
	hex_id(hex, id);
	CHECK(fzn_notes_local_share_build(row, sizeof(row), id, 1u, 2u, (const uint8_t *)"nobody", 6u, &row_len)
	              == SITU_OK
	              && fzn_notes_local_message_build_share(msg, sizeof(msg), FZN_CMD_NOTES, row, row_len, &msg_len)
	                         == SITU_OK,
	      "fixture: a share");
	n_said = 0;
	CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, msg, msg_len, bput, NULL) && n_said == 1u
	              && status_at(0, FZN_STATUS_ERROR),
	      "a share to nobody this node knows was not refused");
	snprintf(line, sizeof(line), "set note %s trash", hex);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: trashed");
	msg[0] = FZN_CMD_NOTES;
	msg[1] = FZN_NOTES_LOCAL_OP_TRASH_EMPTY;
	n_said = 0;
	CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, msg, 2u, bput, NULL) && n_said == 2u
	              && status_at(1, FZN_STATUS_OK),
	      "the trash emptied was not a row and a STATUS ok");
	memcpy(copy, said[0], said_len[0]);
	situ_msg_init(&m, copy, (uint32_t)said_len[0]);
	CHECK(fzn_notes_local_message_view(&m, 0u, (uint32_t)said_len[0], &v) == SITU_OK
	              && fzn_notes_local_message_body_trash_emptied_view(v, &b) == SITU_OK
	              && fzn_notes_local_trash_emptied_queued_get(b) == 1u,
	      "the trash's row did not say the one note queued");
	for (i = 0; i < sizeof(ref); i++)
		ref[i] = (uint8_t)(i + 1u);
	CHECK(fzn_notes_local_attach_build(row, sizeof(row), top, ref, (const uint8_t *)"film.mkv", 8u, &row_len)
	              == SITU_OK
	              && fzn_notes_local_message_build_attach(msg, sizeof(msg), FZN_CMD_NOTES, row, row_len, &msg_len)
	                         == SITU_OK,
	      "fixture: an attachment");
	n_said = 0;
	CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, msg, msg_len, bput, NULL) && n_said == 2u
	              && status_at(1, FZN_STATUS_OK),
	      "an attachment was not answered with its id and ok");
	memcpy(copy, said[0], said_len[0]);
	situ_msg_init(&m, copy, (uint32_t)said_len[0]);
	CHECK(fzn_notes_local_message_view(&m, 0u, (uint32_t)said_len[0], &v) == SITU_OK
	              && fzn_notes_local_message_body_added_view(v, &b) == SITU_OK,
	      "the attachment's row was not its id");
	memcpy(id, fzn_notes_local_added_id_ptr(b), FZN_TREE_ID_LEN);
	for (i = 0; i < FZN_TREE_ID_LEN; i++)
		snprintf(hex + 2u * i, 3, "%02x", id[i]);
	snprintf(line, sizeof(line), "get note %s ref", hex);
	CHECK(ask(line) == FZN_REPLY_OK && has("0102030405"), "the attachment was not there with its reference");
}

/* ---- cases --------------------------------------------------------------- */

static void test_add_list_get(void)
{
	char milk[65], shop[65], eggs[65], line[256];

	setup(0);
	CHECK(ask("add note top milk") == FZN_REPLY_OK && strlen(detail_of()) == 64u,
	      "a note is added, answering its id");
	take_id(milk);
	CHECK(ask("add folder top Shop") == FZN_REPLY_OK, "a folder is added");
	take_id(shop);
	snprintf(line, sizeof(line), "add note %s eggs and, 100%% fresh", shop);
	CHECK(ask(line) == FZN_REPLY_OK, "a note is added inside the folder");
	take_id(eggs);

	CHECK(ask("list note top") == FZN_REPLY_OK && !strncmp(detail_of(), "2 0 ", 4u)
	              && has(milk) && has(shop) && !has(eggs),
	      "the top level lists the note and the folder, not the folder's child");
	CHECK(strstr(reply, milk) < strstr(reply, shop), "in the order they were added");
	snprintf(line, sizeof(line), "%s,1,0,1,0,milk", milk);
	CHECK(has(line), "an item is id, type, flags, reachable, contested and title");
	snprintf(line, sizeof(line), "list note %s", shop);
	CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "1 0 ", 4u)
	              && has("eggs%20and%2c%20100%25%20fresh"),
	      "the folder's child is listed, its title escaped");

	snprintf(line, sizeof(line), "get note %s", milk);
	CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "1 0 ", 4u) && has(" blob 0 1 0 milk"),
	      "get answers the type, flags, times, parent, text length and title");
	snprintf(line, sizeof(line), "set note %s title oat milk", milk);
	CHECK(ask(line) == FZN_REPLY_OK, "a rename");
	snprintf(line, sizeof(line), "set note %s text two pints, cold", milk);
	CHECK(ask(line) == FZN_REPLY_OK, "a text");
	snprintf(line, sizeof(line), "get note %s text", milk);
	CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "15 0 two%20pints%2c%20cold"),
	      "the text reads back, escaped, from the start");
	snprintf(line, sizeof(line), "get note %s text 11", milk);
	CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "15 11 cold"),
	      "and from an offset");
	snprintf(line, sizeof(line), "get note %s", milk);
	CHECK(ask(line) == FZN_REPLY_OK && has(" blob 15 1 0 oat%20milk"),
	      "and the rename kept the text");

	snprintf(line, sizeof(line), "set note %s pin", milk);
	CHECK(ask(line) == FZN_REPLY_OK, "a pin");
	snprintf(line, sizeof(line), "get note %s", milk);
	CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "1 1 ", 4u), "is a flag of 1");
	snprintf(line, sizeof(line), "set note %s parent %s", milk, shop);
	CHECK(ask(line) == FZN_REPLY_OK, "a move");
	snprintf(line, sizeof(line), "list note %s", shop);
	CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "2 0 ", 4u) && has(milk),
	      "puts the note in the folder");

	CHECK(ask("get note nothex") == FZN_REPLY_MALFORMED, "an id that is not one is malformed");
	CHECK(ask("get note 0000000000000000000000000000000000000000000000000000000000000077")
	              == FZN_REPLY_ERROR,
	      "a note nobody holds is an error");
	snprintf(line, sizeof(line), "set note %s colour red", milk);
	CHECK(ask(line) == FZN_REPLY_MALFORMED, "a colour that is not RRGGBBAA was taken");
	snprintf(line, sizeof(line), "set note %s shade 1", milk);
	CHECK(ask(line) == FZN_REPLY_MALFORMED, "a field there is no verb for is malformed");
	/* LABELS AND A COLOUR, sec 869: set by verb, read back by `meta`, the
	 * labels listed beside the title, and cleared by naming none. */
	snprintf(line, sizeof(line), "set note %s labels shopping to%%20do", milk);
	CHECK(ask(line) == FZN_REPLY_OK, "labels were not set");
	snprintf(line, sizeof(line), "set note %s colour FF8000C0", milk);
	CHECK(ask(line) == FZN_REPLY_OK, "a colour was not set");
	snprintf(line, sizeof(line), "get note %s meta", milk);
	CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "FF8000C0 shopping%00to%20do"),
	      "the colour and labels did not read back, the labels NUL-apart and escaped");
	snprintf(line, sizeof(line), "list note %s", shop);
	CHECK(ask(line) == FZN_REPLY_OK && has(",oat%20milk,shopping%00to%20do"),
	      "the listing did not carry the labels beside the title");
	snprintf(line, sizeof(line), "get note %s text", milk);
	CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "15 0 two%20pints%2c%20cold"),
	      "setting labels and a colour lost the text");
	snprintf(line, sizeof(line), "set note %s labels", milk);
	CHECK(ask(line) == FZN_REPLY_OK, "labels were not cleared");
	snprintf(line, sizeof(line), "get note %s meta", milk);
	CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "FF8000C0 "),
	      "cleared labels still read, or the colour went with them");
	snprintf(line, sizeof(line), "set note %s labels a%%00b", milk);
	CHECK(ask(line) == FZN_REPLY_MALFORMED, "a label holding a NUL was taken");
	CHECK(ask_as(FZN_ORIGIN_LOCAL, "list note top") == FZN_REPLY_DENIED,
	      "another user is denied, reads included");
	CHECK(ask("get vote 0") == FZN_REPLY_NONE && ask("list peer") == FZN_REPLY_NONE,
	      "other subjects fall through to the node's other verbs");
}

static void test_long_text(void)
{
	static uint8_t big[5000];
	char note[65], line[512], path[64], out[64];
	FILE *f;
	size_t i, n;

	setup(0);
	for (i = 0; i < sizeof(big); i++)
		big[i] = (uint8_t)('a' + (i % 26u));
	snprintf(path, sizeof(path), "/tmp/fzn-notes-test-%ld.in", (long)getpid());
	snprintf(out, sizeof(out), "/tmp/fzn-notes-test-%ld.out", (long)getpid());
	f = fopen(path, "wb");
	CHECK(f && fwrite(big, 1u, sizeof(big), f) == sizeof(big), "fixture: a 5000-byte file");
	if (f)
		(void)fclose(f);

	CHECK(ask("add note top long") == FZN_REPLY_OK, "fixture: a note");
	take_id(note);
	snprintf(line, sizeof(line), "set note %s file %s", note, path);
	notes.seal = NULL;
	CHECK(ask(line) == FZN_REPLY_ERROR, "with no seal, no text is written");
	hooks();
	CHECK(ask(line) == FZN_REPLY_OK, "with one, the file's text is sealed whole");
	snprintf(line, sizeof(line), "get note %s", note);
	CHECK(ask(line) == FZN_REPLY_OK && has(" blob 5000 1 0 long"), "the note says blob, 5000 bytes");
	snprintf(line, sizeof(line), "get note %s text", note);
	CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "5000 0 abcdef", 13u),
	      "and is paged as any text is");
	snprintf(line, sizeof(line), "get note %s file %s", note, out);
	CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "5000"),
	      "it is written to a file, opened from its blob");
	/* AN ABSOLUTE PATH ONLY, sec 662. */
	snprintf(line, sizeof(line), "get note %s file fzn-notes-test-relative", note);
	CHECK(ask(line) == FZN_REPLY_MALFORMED && access("fzn-notes-test-relative", F_OK) != 0,
	      "a note's text written to a relative path was not refused");
	{
		static uint8_t back[6000];

		f = fopen(out, "rb");
		n = f ? fread(back, 1u, sizeof(back), f) : 0u;
		if (f)
			(void)fclose(f);
		CHECK(n == sizeof(big) && memcmp(back, big, n) == 0, "byte for byte");
	}
	{
		struct stat st;

		CHECK(stat(out, &st) == 0 && (st.st_mode & 077) == 0,
		      "into a file only its owner can read");
	}
	snprintf(line, sizeof(line), "set note %s text short again", note);
	CHECK(ask(line) == FZN_REPLY_OK, "a short text replaces it");
	snprintf(line, sizeof(line), "get note %s", note);
	CHECK(ask(line) == FZN_REPLY_OK && has(" blob 11 1 0 long"), "in a blob of its own");

	/* NOT HERE YET, sec 514: a note whose blob this node lacks lists by its
	 * meta, marked pending, with no title; its text is not read, and its
	 * content not edited, while pinning it still is. */
	{
		uint8_t root[FZN_BLOB_HASH_LEN];
		fzn_note_blob_ref_t ref;
		char item[100];

		blob_stub_last_root(root);
		memcpy(ref.root, root, sizeof(root));
		blob_stub_drop(&ref);
		snprintf(line, sizeof(line), "get note %s", note);
		CHECK(ask(line) == FZN_REPLY_OK && has(" pending ") && !has("long"),
		      "get says pending, and no title");
		snprintf(item, sizeof(item), "%s,1,%u,1,0,", note, FZN_NODE_NOTES_LIST_PENDING);
		CHECK(ask("list note top") == FZN_REPLY_OK && has(item),
		      "the listing marks it pending, untitled");
		snprintf(line, sizeof(line), "get note %s text", note);
		CHECK(ask(line) == FZN_REPLY_ERROR && has("not here yet"), "its text is not read");
		snprintf(line, sizeof(line), "set note %s title renamed", note);
		CHECK(ask(line) == FZN_REPLY_ERROR, "its title is not edited");
		snprintf(line, sizeof(line), "set note %s pin", note);
		CHECK(ask(line) == FZN_REPLY_OK, "and it is pinned all the same");
	}
	CHECK(remove(path) == 0 && remove(out) == 0, "the scratch files are removed");
}

static void test_paging(void)
{
	char line[256];
	size_t i, first = 0, from;
	unsigned long total = 0, at = 0;

	setup(0);
	for (i = 0; i < 40u; i++) {
		snprintf(line, sizeof(line), "add note top a rather long title for note number %02zu",
		         i);
		CHECK(ask(line) == FZN_REPLY_OK, "fixture: forty notes");
	}
	CHECK(ask("list note top") == FZN_REPLY_OK
	              && sscanf(detail_of(), "%lu %lu", &total, &at) == 2 && total == 40u
	              && at == 0u,
	      "a page says the total and where it starts");
	for (i = 0; i < reply_len; i++)
		first += reply[i] == ' ';
	first -= 2u; /* the head's two fields */
	CHECK(first > 0u && first < 40u && reply_len <= FZN_REPLY_MAX,
	      "it holds some notes, not all, and fits a line");
	from = first;
	snprintf(line, sizeof(line), "list note top %zu", from);
	CHECK(ask(line) == FZN_REPLY_OK && sscanf(detail_of(), "%lu %lu", &total, &at) == 2
	              && at == from,
	      "the next page starts where the last ended");
	CHECK(ask("list note top 41") == FZN_REPLY_MALFORMED, "past the end is malformed");
}

/* ITEMS as `get note ID items` says them, `FLAGS,WORDS` with a space between, into a
 * list's text. */
static size_t items_of(const char *list, uint8_t *text, size_t cap)
{
	size_t used = 0;

	while (*list) {
		const size_t len = strcspn(list + 2, " ");

		(void)fzn_note_item_put(text, cap, &used, (uint8_t)(list[0] - '0'), (const uint8_t *)list + 2, len);
		list += 2u + len;
		list += *list == ' ';
	}
	return used;
}

static int item_from(const uint8_t *who, const char *list, uint8_t what, uint16_t index, const char *words);

/* A LIST CHANGED ON TWO DEVICES APART, sec 2195: made one of both where that can be. */
static void test_lists_joined(void)
{
	static const struct {
		const char *here, *there, *want;
		int joined;
	} CASES[] = {
		{ "set note %s item 0 check", "0,milk 1,eggs 0,bread 0,jam", "4 0 1,milk 1,eggs 0,bread 0,jam", 1 },
		{ "remove item %s 1", "0,milk 0,eggs 1,bread", "2 0 0,milk 1,bread", 1 },
		{ "add item %s jam", "0,milk 0,eggs 0,bread 1,jam", "4 0 0,milk 0,eggs 0,bread 1,jam", 1 },
		{ "add item %s milk", "1,milk 0,eggs 0,bread", "4 0 1,milk 0,eggs 0,bread 0,milk", 1 },
		/* ONE TOOK OUT what the other ticked, and one changed the title too. */
		{ "remove item %s 2", "0,milk 0,eggs 1,bread", "2 0 0,milk 0,eggs", 0 },
		{ "set note %s title other", "0,milk 0,eggs 1,bread", "3 0 0,milk 0,eggs 0,bread", 0 },
	};
	static fzn_notes_writer_t all[3];
	static fzn_notes_received_t beside;
	static fzn_persist_ops_t beside_ops;
	static fzn_notes_store_t there;
	static uint8_t record[FZN_RECORD_MAX_LEN], text[256];
	uint8_t wrap[FZN_NOTE_WRAP_KEY_LEN];
	char list[65], line[256];
	uint8_t id[FZN_TREE_ID_LEN];
	size_t c, turn;

	setup(1);
	notes.store.stamp = written_stamp;
	memcpy(all[0].key, SELF, FZN_PUBKEY_LEN);
	memcpy(all[1].key, PEER, FZN_PUBKEY_LEN);
	memcpy(all[2].key, LESSER, FZN_PUBKEY_LEN);
	notes.author.policy = fzn_notes_policy_writers(all, 3u);
	CHECK(fzn_notes_received_ops(&beside, &OPS, &HASH, LESSER, &beside_ops) == FZN_NOTES_OK
	              && fzn_notes_store_init(&there, &beside_ops, &HASH) == FZN_NOTES_OK,
	      "fixture: the other device");
	for (c = 0; c < 2u * (sizeof(CASES) / sizeof(CASES[0])); c++) {
		static const char *const WORDS[] = { "milk", "eggs", "bread" };
		const size_t which = c / 2u;
		/* THE OTHER ONE'S TO DO, where its key is the greater. */
		const int ours = !(c & 1u), joined = ours && CASES[which].joined;
		fzn_notes_author_t other;
		fzn_note_t with;
		size_t len = 0;
		int put = 0;

		CHECK(ask("add list top food") == FZN_REPLY_OK, "fixture: a list");
		take_id(list);
		id_of(list, id);
		for (turn = 0; turn < 3u; turn++) {
			snprintf(line, sizeof(line), "add item %s %s", list, WORDS[turn]);
			CHECK(ask(line) == FZN_REPLY_OK, "fixture: an item");
		}
		/* THE OTHER DEVICE HAS IT, and each changes it, not seeing the other's. */
		CHECK(fzn_notes_get(&notes.store, id, SELF, record, sizeof(record), &len) == FZN_NOTES_OK
		              && fzn_notes_put(&there, record, len, notes.author.policy, &SIGN, &put, NULL) == FZN_NOTES_OK
		              && fzn_notes_wrap_get(&notes.store, id, wrap) == FZN_NOTES_OK
		              && fzn_notes_wrap_put(&there, id, wrap) == FZN_NOTES_OK,
		      "fixture: the list at the other device");
		other = notes.author;
		other.store = &there;
		other.issuer = ours ? LESSER : PEER;
		other.sign = ours ? &LESSER_SIGN : &PEER_SIGN;
		memset(&with, 0, sizeof(with));
		with.text = text;
		with.text_len = items_of(CASES[which].there, text, sizeof(text));
		CHECK(fzn_notes_edit(&other, id, FZN_NOTES_EDIT_TEXT, &with, 0u, 0u, now_ms()) == FZN_NOTES_OK,
		      "fixture: the other device's version");
		snprintf(line, sizeof(line), CASES[which].here, list);
		CHECK(ask(line) == FZN_REPLY_OK, "fixture: this device's version");
		CHECK(fzn_notes_get(&there, id, other.issuer, record, sizeof(record), &len) == FZN_NOTES_OK
		              && fzn_notes_put(&notes.store, record, len, notes.author.policy, other.sign, &put, NULL) == FZN_NOTES_OK,
		      "fixture: the other's comes here");
		snprintf(line, sizeof(line), "get note %s", list);
		CHECK(ask(line) == FZN_REPLY_OK && has(" 1 1 "), "fixture: two versions");
		/* A CONTACT'S TICK MEANWHILE, sec 2420, is asked for again: written, it let the other
		 * device's items go from every one. */
		{
			static const uint8_t carol[FZN_PUBKEY_LEN] = { 0xc4 };

			if (!c)
				CHECK(fzn_contact_add(&OPS, carol, "carol", 5u, 1u) == FZN_CONTACT_OK, "fixture: the contact carol");
			snprintf(line, sizeof(line), "add share %s carol", list);
			CHECK(ask(line) == FZN_REPLY_OK, "fixture: shared with carol");
			CHECK(item_from(carol, list, 1u, 0u, "salt") == (int)FZN_STATUS_BUSY, "a contact's item was written over two versions");
			snprintf(line, sizeof(line), "get note %s", list);
			CHECK(ask(line) == FZN_REPLY_OK && has(" 1 1 "), "a contact settled which of this user's versions stands");
		}
		(void)fzn_node_notes_lists_joined(&notes);
		CHECK(fzn_node_notes_lists_joined(&notes) == (joined ? 1u : 0u), "how many lists were made one was not so");
		CHECK(ask(line) == FZN_REPLY_OK && has(joined ? " 1 0 " : " 1 1 "), "whether the list is one now was not so");
		snprintf(line, sizeof(line), "get note %s items", list);
		CHECK(!ours || (ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), CASES[which].want)),
		      "the list was not what both did");
		CHECK(fzn_node_notes_lists_joined(&notes) == 0u && fzn_node_notes_lists_joined(&notes) == 0u,
		      "a list made one was made again");
		snprintf(line, sizeof(line), "set note %s keep", list);
		CHECK(joined || ask(line) == FZN_REPLY_OK, "fixture: the rest settled by hand");
	}
}

/* sec 940: pages come from a list kept, and say what a list worked out afresh would.
 * The stamp is on, as the daemon's is: with none every page works it out. */
static void test_pages_kept(void)
{
	char line[256], folder[65], bin[65], moved[65];
	uint8_t id[FZN_TREE_ID_LEN], up[FZN_TREE_ID_LEN];
	static fzn_notes_writer_t peer_only;
	fzn_notes_author_t other;
	unsigned long total = 0, at = 0;
	size_t i;

	setup(1);
	notes.store.stamp = written_stamp;
	for (i = 0; i < 40u; i++) {
		snprintf(line, sizeof(line), "add note top a rather long title for note number %02zu",
		         i);
		CHECK(ask(line) == FZN_REPLY_OK, "fixture: forty notes");
	}
	CHECK(ask("add folder top Shop") == FZN_REPLY_OK, "fixture: a folder");
	take_id(folder);
	CHECK(ask("add note top bin") == FZN_REPLY_OK, "fixture: a note to bin");
	take_id(bin);
	CHECK(ask("add note top moved") == FZN_REPLY_OK, "fixture: a note to dispute");
	take_id(moved);
	CHECK(ask("list note top") == FZN_REPLY_OK && !strncmp(detail_of(), "43 0 ", 5u),
	      "a list, kept");
	CHECK(ask("list note top 13") == FZN_REPLY_OK
	              && sscanf(detail_of(), "%lu %lu", &total, &at) == 2 && total == 43u && at == 13u,
	      "the next page comes from it");

	/* ANOTHER PARENT IS ANOTHER LIST. */
	snprintf(line, sizeof(line), "add note %s eggs", folder);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: a child");
	snprintf(line, sizeof(line), "list note %s", folder);
	CHECK(ask("list note top") == FZN_REPLY_OK, "fixture: the top kept");
	CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "1 0 ", 4u) && has("eggs"),
	      "a folder after the top is the folder's");

	/* A NOTE WRITTEN IS SEEN ON THE NEXT PAGE. */
	CHECK(ask("list note top") == FZN_REPLY_OK, "fixture: the top kept");
	CHECK(ask("add note top late") == FZN_REPLY_OK, "fixture: a note added");
	CHECK(ask("list note top 40") == FZN_REPLY_OK && !strncmp(detail_of(), "44 40 ", 6u)
	              && has("late"),
	      "a note added shows on the next page");

	/* A PLACE DISPUTED IS SAID ON THE PAGE, and a page kept does not hide it. */
	snprintf(line, sizeof(line), "%s,1,0,1,0,moved", moved);
	CHECK(ask("list note top 40") == FZN_REPLY_OK && has(line), "fixture: not yet disputed");
	for (i = 0; i < FZN_TREE_ID_LEN; i++) {
		unsigned v;

		(void)sscanf(moved + (2u * i), "%2x", &v);
		id[i] = (uint8_t)v;
		(void)sscanf(folder + (2u * i), "%2x", &v);
		up[i] = (uint8_t)v;
	}
	other = notes.author;
	other.issuer = PEER;
	other.sign = &PEER_SIGN;
	/* APART, sec 1987: a writer holding this host's version would name it,
	 * and the move would be the note's next place, no dispute. */
	memcpy(peer_only.key, PEER, FZN_PUBKEY_LEN);
	other.policy = fzn_notes_policy_writers(&peer_only, 1u);
	CHECK(fzn_notes_move(&other, id, up, now_ms()) == FZN_NOTES_OK,
	      "fixture: another writer moves the note, not having this host's version");
	snprintf(line, sizeof(line), "%s,1,0,1,1,moved", moved);
	CHECK(ask("list note top 40") == FZN_REPLY_OK && has(line),
	      "a note under two parents is said to be, on the page");
	snprintf(line, sizeof(line), "get note %s", moved);
	CHECK(ask(line) == FZN_REPLY_OK && has(" 1 1 moved"), "and by get note");
	/* EACH VERSION BY ITS ROW, sec 1987, and an edit of one settles it. */
	snprintf(line, sizeof(line), "get note %s row 1", moved);
	CHECK(ask(line) == FZN_REPLY_OK && has(" 1 1 moved"), "the second version, by its row");
	snprintf(line, sizeof(line), "get note %s row 2", moved);
	CHECK(ask(line) == FZN_REPLY_ERROR, "a row past the versions is not there");
	snprintf(line, sizeof(line), "get note %s row x", moved);
	CHECK(ask(line) == FZN_REPLY_MALFORMED, "a row that is no index is refused");
	snprintf(line, sizeof(line), "set note %s row 1 title moved", moved);
	CHECK(ask(line) == FZN_REPLY_OK, "an edit of the second version");
	snprintf(line, sizeof(line), "get note %s", moved);
	CHECK(ask(line) == FZN_REPLY_OK && has(" 0 moved"), "settles the dispute");
	snprintf(line, sizeof(line), "%s,1,0,1,0,moved", moved);
	CHECK(ask("list note top 40") == FZN_REPLY_OK && !has(line),
	      "and the note is where that version put it, the folder, and not at the top");
	/* KEPT AS IT IS, sec 1987: disputed again, and one version kept. */
	CHECK(fzn_notes_move(&other, id, up, now_ms()) == FZN_NOTES_OK,
	      "fixture: the other writer moves the note again, apart");
	snprintf(line, sizeof(line), "get note %s", moved);
	CHECK(ask(line) == FZN_REPLY_OK && has(" 1 1 moved"), "fixture: disputed again");
	snprintf(line, sizeof(line), "set note %s row 0 keep now", moved);
	CHECK(ask(line) == FZN_REPLY_MALFORMED, "keep takes nothing after it");
	snprintf(line, sizeof(line), "set note %s row 0 keep", moved);
	CHECK(ask(line) == FZN_REPLY_OK, "one version kept");
	snprintf(line, sizeof(line), "get note %s", moved);
	CHECK(ask(line) == FZN_REPLY_OK && has(" 0 moved"), "and the dispute is settled");
	/* WHICH VERSION A ROW IS, sec 2011: disputed again, each of its rows
	 * says which of two it is (the live test has them in two folders). */
	CHECK(fzn_notes_move(&other, id, up, now_ms()) == FZN_NOTES_OK,
	      "fixture: the other writer moves the note again, apart");
	{
		char folder_line[96], first[160], second[160];

		snprintf(folder_line, sizeof(folder_line), "list note %s", folder);
		snprintf(first, sizeof(first), "%s,1,0,1,1,moved,,0,2", moved);
		snprintf(second, sizeof(second), "%s,1,0,1,1,moved,,1,2", moved);
		CHECK(ask(folder_line) == FZN_REPLY_OK && has(first) && has(second),
		      "a note's two versions do not say which of two each is");
	}
	/* ONE VERSION ASKED IN BINARY, sec 2023: note_at's row from 1 names
	 * version 1 of 2, and the note's fields say so; a third is refused. */
	{
		static const uint8_t own[32];
		uint8_t ask_row[80], ask_msg[96], copy[FZN_LOCAL_BINARY_MAX];
		uint32_t row_len = 0, msg_len = 0;
		situ_msg_t m;
		situ_view_t v, b;

		CHECK(fzn_notes_local_note_at_ask_build(ask_row, sizeof(ask_row), own, id, 2u, &row_len) == SITU_OK
		              && fzn_notes_local_message_build_note_at(ask_msg, sizeof(ask_msg), FZN_CMD_NOTES, ask_row,
		                                                       row_len, &msg_len)
		                         == SITU_OK,
		      "fixture: version 1 of the note asked");
		n_said = 0;
		memset(&v, 0, sizeof(v));
		CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, ask_msg, msg_len, bput, NULL) && n_said >= 2u
		              && status_at(n_said - 1u, FZN_STATUS_OK) && (memcpy(copy, said[0], said_len[0]), 1)
		              && (situ_msg_init(&m, copy, (uint32_t)said_len[0]), 1)
		              && fzn_notes_local_message_view(&m, 0u, (uint32_t)said_len[0], &v) == SITU_OK
		              && fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_NOTE_FIELDS
		              && fzn_notes_local_message_body_note_fields_view(v, &b) == SITU_OK
		              && fzn_notes_local_note_fields_row_get(b) == 1u
		              && fzn_notes_local_note_fields_versions_get(b) == 2u,
		      "a version asked by its row in binary does not say which of two it is");
		CHECK(fzn_notes_local_note_at_ask_build(ask_row, sizeof(ask_row), own, id, 3u, &row_len) == SITU_OK
		              && fzn_notes_local_message_build_note_at(ask_msg, sizeof(ask_msg), FZN_CMD_NOTES, ask_row,
		                                                       row_len, &msg_len)
		                         == SITU_OK,
		      "fixture: a third version asked");
		n_said = 0;
		CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, ask_msg, msg_len, bput, NULL) && n_said == 1u
		              && status_at(0, FZN_STATUS_ERROR),
		      "a version not there, asked in binary, is not refused");
	}
	snprintf(line, sizeof(line), "get note %s version", moved);
	CHECK(ask(line) == FZN_REPLY_OK && strlen(detail_of()) == 32u, "a version is named by 32 hex");
	snprintf(line, sizeof(line), "get note %s version now", moved);
	CHECK(ask(line) == FZN_REPLY_MALFORMED, "and `version` takes nothing after it");
	/* A TRASH OF ONE OF TWO NAMES IT, sec 2011. */
	snprintf(line, sizeof(line), "set note %s trash", moved);
	CHECK(ask(line) == FZN_REPLY_ERROR && strstr(detail_of(), "2 versions") && strstr(detail_of(), "row N"),
	      "a trash of a note of two versions naming neither is refused, saying how");
	snprintf(line, sizeof(line), "set note %s untrash", moved);
	CHECK(ask(line) == FZN_REPLY_ERROR, "and so is an untrash");
	snprintf(line, sizeof(line), "set note %s seen 00 title x", moved);
	CHECK(ask(line) == FZN_REPLY_MALFORMED, "a seen version that is no hash is refused");
	snprintf(line, sizeof(line), "set note %s row 1 trash", moved);
	CHECK(ask(line) == FZN_REPLY_OK, "a trash naming its version");
	snprintf(line, sizeof(line), "get note %s", moved);
	CHECK(ask(line) == FZN_REPLY_OK && has(" 0 moved") && !strncmp(detail_of(), "1 4 ", 4u),
	      "trashes the note as that version, one again");
	snprintf(line, sizeof(line), "set note %s untrash", moved);
	CHECK(ask(line) == FZN_REPLY_OK, "and a note of one version is restored naming none");
	/* WHAT WAS SEEN, sec 2011: this host's version read; the other writer's
	 * edit, over it, comes; a save over the version read keeps it beside. */
	{
		char seen[40];

		snprintf(line, sizeof(line), "get note %s version", moved);
		CHECK(ask(line) == FZN_REPLY_OK && strlen(detail_of()) == 32u, "fixture: the version read");
		snprintf(seen, sizeof(seen), "%s", detail_of());
		other.policy = notes.author.policy;
		CHECK(fzn_notes_move(&other, id, up, now_ms()) == FZN_NOTES_OK,
		      "fixture: the other writer moves the note, over this host's version");
		snprintf(line, sizeof(line), "get note %s", moved);
		CHECK(ask(line) == FZN_REPLY_OK && has(" 0 moved"), "fixture: one version, the other writer's");
		snprintf(line, sizeof(line), "set note %s seen %s title typed here", moved, seen);
		CHECK(ask(line) == FZN_REPLY_OK, "a save over the version read");
		snprintf(line, sizeof(line), "get note %s", moved);
		CHECK(ask(line) == FZN_REPLY_OK && has(" 1 typed%20here"),
		      "keeps the version that came since beside it, a conflict");
		/* KEPT IN BINARY, sec 2023: field 11 with the row from 1. */
		{
			uint8_t keep_row[64], keep_msg[80];
			uint32_t row_len = 0, msg_len = 0;

			CHECK(fzn_notes_local_change_build(keep_row, sizeof(keep_row), id, 11u, NULL, 0u, 1u, UNSAID,
			                                   &row_len) == SITU_OK
			              && fzn_notes_local_message_build_change(keep_msg, sizeof(keep_msg), FZN_CMD_NOTES,
			                                                      keep_row, row_len, &msg_len) == SITU_OK,
			      "fixture: version 0 kept in binary");
			n_said = 0;
			CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, keep_msg, msg_len, bput, NULL)
			              && n_said == 1u && status_at(0, FZN_STATUS_OK),
			      "a keep in binary was refused");
		}
		snprintf(line, sizeof(line), "get note %s", moved);
		CHECK(ask(line) == FZN_REPLY_OK && (has(" 0 moved") || has(" 0 typed%20here")),
		      "a keep in binary leaves the note one version");
		other.policy = fzn_notes_policy_writers(&peer_only, 1u);
	}

	/* A PURGE MOVES NO NOTE, and is still left out. */
	snprintf(line, sizeof(line), "set note %s trash", bin);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: trashed");
	/* ITS OWN PAGE: the first holds a dozen of these, so a note left on the page where
	 * it stands is not seen from the top. */
	CHECK(ask("list note top 40") == FZN_REPLY_OK && has(bin), "fixture: the top kept, with it");
	at = (unsigned long)notes_written;
	CHECK(ask("remove note trash") == FZN_REPLY_OK && !strcmp(detail_of(), "1 1"),
	      "fixture: the purge waits");
	CHECK(notes_written == at, "fixture: a purge queued wrote no note");
	CHECK(ask("list note top 40") == FZN_REPLY_OK && !has(bin), "a page kept leaves out a purge");
}

static void test_trash(void)
{
	char a[65], b[65], line[256];

	setup(0);
	CHECK(ask("add note top keep") == FZN_REPLY_OK, "fixture: a note kept");
	take_id(a);
	CHECK(ask("add note top bin") == FZN_REPLY_OK, "fixture: a note to bin");
	take_id(b);
	snprintf(line, sizeof(line), "set note %s trash", b);
	CHECK(ask(line) == FZN_REPLY_OK, "it is trashed");
	CHECK(ask("remove note trash") == FZN_REPLY_OK && !strcmp(detail_of(), "1 0"),
	      "a node with no paired nodes empties its trash at once");
	CHECK(ask("list note top") == FZN_REPLY_OK && has(a) && !has(b), "and the note is gone");

	setup(1);
	CHECK(ask("add note top bin") == FZN_REPLY_OK, "fixture: a note to bin");
	take_id(b);
	snprintf(line, sizeof(line), "set note %s trash", b);
	CHECK(ask(line) == FZN_REPLY_OK, "it is trashed");
	CHECK(ask("remove note trash") == FZN_REPLY_OK && !strcmp(detail_of(), "1 1"),
	      "with a paired node to ask, the purge waits");
	CHECK(ask("list note top") == FZN_REPLY_OK && !has(b),
	      "the note pending purge is left out of the listing");
	snprintf(line, sizeof(line), "get note %s", b);
	CHECK(ask(line) == FZN_REPLY_OK, "though it is still held");
	/* A NODE PULLED FROM THAT NEVER ANSWERS, sec 472: released a month
	 * after the purge was queued, and not a moment before. */
	{
		size_t released = 9, finished = 9;

		/* The test clock ticks each time it is read, so a second's margin. */
		clock_ms += FZN_NODE_NOTES_PARTNER_AGE_MS - 1000u;
		CHECK(fzn_node_notes_release_purges(&notes, &released, &finished) && released == 0u
		              && ask(line) == FZN_REPLY_OK,
		      "a second short of a month, the purge still waits");
		clock_ms += 2000u;
		CHECK(fzn_node_notes_release_purges(&notes, &released, &finished) && released == 1u
		              && finished == 1u && ask(line) == FZN_REPLY_ERROR,
		      "past it, the silent node is released and the note is gone");
		CHECK(!fzn_node_notes_release_purges(NULL, &released, &finished),
		      "no node, no release");
	}

	/* A PARTNER IS ASKED TOO: a node paired to this one that has pulled
	 * from it holds copies, though this node does not pull from it. */
	memset(rows, 0, sizeof(rows));
	fzn_node_notes_free(&notes);
	CHECK(fzn_node_notes_init(&notes, &OPS, &HASH, &SIGN, &RNG, SELF,
	                          (const uint8_t (*)[FZN_PUBKEY_LEN])PEER, 1u, NULL, 0u, now_ms)
	              == FZN_NOTES_OK,
	      "fixture: a node pulling from nobody, with one paired node");
	hooks();
	{
		uint8_t query[FZN_NOTES_SYNC_PURGES_QUERY_LEN] = { FZN_CMD_NOTES,
			                                           FZN_NOTES_SYNC_PURGES_QUERY };
		uint8_t out[FZN_NOTES_SYNC_REPLY_MAX];

		CHECK(fzn_node_notes_remote(&notes, PEER, 0, query, sizeof(query), out, sizeof(out))
		              > 0u,
		      "fixture: the paired node asks for this one's purges");
	}
	CHECK(ask("add note top bin") == FZN_REPLY_OK, "fixture: a note to bin");
	take_id(b);
	snprintf(line, sizeof(line), "set note %s trash", b);
	CHECK(ask(line) == FZN_REPLY_OK, "it is trashed");
	CHECK(ask("remove note trash") == FZN_REPLY_OK && !strcmp(detail_of(), "1 1")
	              && notes.fresh,
	      "the partner is pinned, the purge waits, and the node is told to converse now");

	/* A PARTNER STILL PULLING KEEPS ITS PIN, sec 472: it will answer. */
	{
		uint8_t query[FZN_NOTES_SYNC_PURGES_QUERY_LEN] = { FZN_CMD_NOTES,
			                                           FZN_NOTES_SYNC_PURGES_QUERY };
		uint8_t out[FZN_NOTES_SYNC_REPLY_MAX];
		size_t released = 9, finished = 9;

		clock_ms += FZN_NODE_NOTES_PARTNER_AGE_MS;
		CHECK(fzn_node_notes_remote(&notes, PEER, 0, query, sizeof(query), out, sizeof(out))
		              > 0u,
		      "fixture: the partner asks again, a month on");
		clock_ms += 1000u;
		CHECK(fzn_node_notes_release_purges(&notes, &released, &finished) && released == 0u,
		      "a month after the purge, a partner heard from lately is not released");
	}
	{
		char first[65];

		memcpy(first, b, sizeof(first));
		/* A PARTNER GONE A MONTH IS NOT PINNED, and releases what it pinned. */
		clock_ms += FZN_NODE_NOTES_PARTNER_AGE_MS + 1000u;
		CHECK(ask("add note top bin later") == FZN_REPLY_OK, "fixture: another note to bin");
		take_id(b);
		snprintf(line, sizeof(line), "set note %s trash", b);
		CHECK(ask(line) == FZN_REPLY_OK, "it is trashed");
		CHECK(ask("remove note trash") == FZN_REPLY_OK && !strcmp(detail_of(), "1 0"),
		      "emptying again releases the earlier purge from the partner gone since, "
		      "and the new one pins nobody");
		snprintf(line, sizeof(line), "get note %s", first);
		CHECK(ask(line) == FZN_REPLY_ERROR, "the earlier note is gone");
		snprintf(line, sizeof(line), "get note %s", b);
		CHECK(ask(line) == FZN_REPLY_ERROR, "and so is the new one");
	}
	CHECK(ask("remove note bin") == FZN_REPLY_MALFORMED, "only the trash is emptied");

	/* A FULL QUEUE OF DELETIONS IS SAID AS ONE, sec 484, not as a note
	 * that does not fit. With a paired node every purge waits, so the
	 * queue fills at its bound. */
	{
		char id[65];
		size_t i;
		int ok = 1;

		setup(1);
		for (i = 0; i <= FZN_NOTES_PURGE_MAX && ok; i++) {
			ok = ask("add note top doomed") == FZN_REPLY_OK;
			take_id(id);
			snprintf(line, sizeof(line), "set note %s trash", id);
			ok = ok && ask(line) == FZN_REPLY_OK;
		}
		CHECK(ok, "fixture: a note past the purge queue's bound, trashed");
		CHECK(ask("remove note trash") == FZN_REPLY_ERROR && has("deletions")
		              && !has("note"),
		      "a full queue of deletions was not said as one");
	}
}

static void test_admission(void)
{
	setup(0);
	notes.author.policy = fzn_notes_policy_writers(notes.admitted + 1, 0u);
	CHECK(ask("add note top refused") == FZN_REPLY_ERROR,
	      "a node outside its own admitted set cannot write a note");
}

/* How many claims a remote index answer names, or -1 for none. */
static int indexed(const uint8_t *sender, int shared)
{
	uint8_t query[FZN_NOTES_SYNC_INDEX_QUERY_LEN] = { FZN_CMD_NOTES,
		                                          FZN_NOTES_SYNC_INDEX_QUERY, 0, 0 };
	static uint8_t out[FZN_NOTES_SYNC_REPLY_MAX];
	size_t n = fzn_node_notes_remote(&notes, sender, shared, query, sizeof(query), out,
	                                 sizeof(out));

	if (n < FZN_NOTES_SYNC_INDEX_HEAD_LEN)
		return -1;
	return (int)((n - FZN_NOTES_SYNC_INDEX_HEAD_LEN) / FZN_NOTES_SYNC_CLAIM_LEN);
}

static void id_of(const char *hex, uint8_t id[FZN_TREE_ID_LEN])
{
	size_t i;

	for (i = 0; i < FZN_TREE_ID_LEN; i++) {
		unsigned v;

		(void)sscanf(hex + (2u * i), "%2x", &v);
		id[i] = (uint8_t)v;
	}
}

/* Whether this host's own note `hex` is among what `sender` is offered. */
static int offered_to(const uint8_t *sender, const char *hex)
{
	uint8_t query[FZN_NOTES_SYNC_INDEX_QUERY_LEN] = { FZN_CMD_NOTES,
		                                          FZN_NOTES_SYNC_INDEX_QUERY, 0, 0 };
	static uint8_t out[FZN_NOTES_SYNC_REPLY_MAX];
	uint8_t id[FZN_TREE_ID_LEN], key[FZN_PUBKEY_LEN];
	size_t n = fzn_node_notes_remote(&notes, sender, 1, query, sizeof(query), out, sizeof(out));
	size_t at;

	id_of(hex, id);
	if (fzn_notes_claim_key(&notes.store, id, SELF, key) != FZN_NOTES_OK)
		return 0;
	for (at = FZN_NOTES_SYNC_INDEX_HEAD_LEN; at + FZN_NOTES_SYNC_CLAIM_LEN <= n;
	     at += FZN_NOTES_SYNC_CLAIM_LEN)
		if (memcmp(out + at, key, FZN_PUBKEY_LEN) == 0)
			return 1;
	return 0;
}

/* SHARES, sec 436: the table's verbs, and a contact's request answered with
 * only what is shared with it. */
static void test_share(void)
{
	uint8_t carol[FZN_PUBKEY_LEN];
	char f[65], g[65], o[65], line[200], want[200];

	setup(1);
	memset(carol, 0xc4, sizeof(carol));
	CHECK(fzn_contact_add(&OPS, carol, "carol", 5u, 1u) == FZN_CONTACT_OK,
	      "fixture: the contact carol");
	CHECK(ask("add folder top shared") == FZN_REPLY_OK, "fixture: a folder");
	take_id(f);
	snprintf(line, sizeof(line), "add note %s inside", f);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: a note in it");
	take_id(g);
	CHECK(ask("add note top private") == FZN_REPLY_OK, "fixture: a note outside it");
	take_id(o);

	snprintf(line, sizeof(line), "add share %s carol", f);
	CHECK(ask_as(FZN_ORIGIN_LOCAL, line) == FZN_REPLY_DENIED,
	      "a service-group member may not share the user's notes");
	CHECK(ask("add share top carol") == FZN_REPLY_MALFORMED, "the top is no subtree");
	snprintf(line, sizeof(line), "add share %s nobody", f);
	CHECK(ask(line) == FZN_REPLY_ERROR, "a name that is no contact is refused");
	snprintf(line, sizeof(line), "add share %s carol",
	         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
	CHECK(ask(line) == FZN_REPLY_ERROR, "a note this node does not hold is refused");
	CHECK(ask("list share") == FZN_REPLY_OK && !strcmp(detail_of(), "0 0"),
	      "and none of those shared anything");

	CHECK(indexed(carol, 1) == 0, "before sharing, carol is offered nothing");
	snprintf(line, sizeof(line), "add share %s carol", f);
	CHECK(ask(line) == FZN_REPLY_OK, "the folder is shared with carol");
	snprintf(want, sizeof(want), "1 0 %s,carol", f);
	CHECK(ask("list share") == FZN_REPLY_OK && !strcmp(detail_of(), want),
	      "list share names the subtree and the contact");
	/* A NAME AS A PERSON WRITES IT, sec 2037: shared in binary by its bytes,
	 * listed as one escaped word, taken back by the same. Copied raw into
	 * the verb, "Our Bob" was the contact `Our` and a stray word, and the
	 * share answered its usage. */
	{
		uint8_t bob[FZN_PUBKEY_LEN], fid[FZN_TREE_ID_LEN], row[128], msg[160];
		uint32_t row_len = 0, msg_len = 0;
		char both[300];

		memset(bob, 0xb0, sizeof(bob));
		hex_id(f, fid);
		CHECK(fzn_contact_add(&OPS, bob, "Our Bob", 7u, 1u) == FZN_CONTACT_OK, "fixture: the contact Our Bob");
		CHECK(fzn_notes_local_share_build(row, sizeof(row), fid, 1u, 2u, (const uint8_t *)"Our Bob", 7u, &row_len)
		              == SITU_OK
		              && fzn_notes_local_message_build_share(msg, sizeof(msg), FZN_CMD_NOTES, row, row_len, &msg_len)
		                         == SITU_OK,
		      "fixture: a share to Our Bob");
		n_said = 0;
		CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, msg, msg_len, bput, NULL) && n_said == 1u
		              && status_at(0, FZN_STATUS_OK),
		      "a share in binary to a contact whose name holds a space was refused");
		snprintf(both, sizeof(both), "2 0 %s,carol %s,Our%%20Bob", f, f);
		CHECK(ask("list share") == FZN_REPLY_OK && !strcmp(detail_of(), both),
		      "list share did not name the contact as one escaped word");
		CHECK(fzn_notes_local_share_build(row, sizeof(row), fid, 0u, 2u, (const uint8_t *)"Our Bob", 7u, &row_len)
		              == SITU_OK
		              && fzn_notes_local_message_build_share(msg, sizeof(msg), FZN_CMD_NOTES, row, row_len, &msg_len)
		                         == SITU_OK,
		      "fixture: the share taken back");
		n_said = 0;
		CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, msg, msg_len, bput, NULL) && n_said == 1u
		              && status_at(0, FZN_STATUS_OK) && ask("list share") == FZN_REPLY_OK && !strcmp(detail_of(), want),
		      "a share in binary was not taken back by a name holding a space");
	}
	/* AND IN BINARY, sec 1200: the subtree, to a contact, by name, then ok. */
	{
		static const uint8_t ask_shares[2] = { FZN_CMD_NOTES, FZN_NOTES_LOCAL_OP_SHARES };
		uint8_t copy[FZN_NODE_NOTES_BINARY_MAX], fid[FZN_TREE_ID_LEN];
		situ_msg_t m;
		situ_view_t v, b;

		hex_id(f, fid);
		n_said = 0;
		CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, ask_shares, sizeof(ask_shares), bput, NULL)
		              && n_said == 2u && status_at(1, FZN_STATUS_OK),
		      "the shares were not a row and a STATUS ok");
		memcpy(copy, said[0], said_len[0]);
		situ_msg_init(&m, copy, (uint32_t)said_len[0]);
		CHECK(fzn_notes_local_message_view(&m, 0u, (uint32_t)said_len[0], &v) == SITU_OK
		              && fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_SHARE_ROW
		              && fzn_notes_local_message_body_share_row_view(v, &b) == SITU_OK
		              && memcmp(fzn_notes_local_share_row_subtree_ptr(b), fid, 32u) == 0
		              && fzn_notes_local_share_row_to_get(b) == 0u
		              && fzn_notes_local_share_row_name_len(b) == 5u
		              && memcmp(fzn_notes_local_share_row_name_ptr(b), "carol", 5u) == 0,
		      "the share in binary was not the folder, to carol by name");
	}
	CHECK(indexed(carol, 1) == 2, "carol is offered the folder and the note in it");
	CHECK(indexed(PEER, 1) == 0, "a contact shared nothing is offered nothing");
	/* A MEMBER IS OFFERED NOTHING HERE, sec 519: its notes come in the
	 * journal, and its INDEX goes unanswered. */
	CHECK(indexed(PEER, 0) == -1, "while a member's index goes unanswered");

	snprintf(line, sizeof(line), "set note %s parent top", g);
	CHECK(ask(line) == FZN_REPLY_OK && indexed(carol, 1) == 1,
	      "a note moved out of the shared folder stops being offered");
	snprintf(line, sizeof(line), "set note %s parent %s", o, f);
	CHECK(ask(line) == FZN_REPLY_OK && indexed(carol, 1) == 2,
	      "and one moved in starts");

	/* ITS TEXTS, sec 438: a blob is carol's to fetch only while a note in
	 * her share has it. g is outside the folder now. */
	{
		static uint8_t big[5000];
		uint8_t root[FZN_BLOB_HASH_LEN];
		char path[64];
		FILE *fp;

		/* THE STAMP ON, as the daemon's is, so the index by root is kept
		 * between asks and must be read again when a note is written. */
		notes.store.stamp = written_stamp;
		memset(big, 'q', sizeof(big));
		snprintf(path, sizeof(path), "/tmp/fzn-notes-share-%ld.in", (long)getpid());
		fp = fopen(path, "wb");
		CHECK(fp && fwrite(big, 1u, sizeof(big), fp) == sizeof(big), "fixture: a long file");
		if (fp)
			(void)fclose(fp);
		snprintf(line, sizeof(line), "set note %s file %s", g, path);
		CHECK(ask(line) == FZN_REPLY_OK, "fixture: g's text a blob");
		blob_stub_last_root(root);
		CHECK(!fzn_node_notes_shares_blob(&notes, carol, root),
		      "a blob of a note outside the share is not carol's");
		snprintf(line, sizeof(line), "set note %s parent %s", g, f);
		CHECK(ask(line) == FZN_REPLY_OK && fzn_node_notes_shares_blob(&notes, carol, root),
		      "moved into the shared folder, its blob is");
		CHECK(!fzn_node_notes_shares_blob(&notes, PEER, root),
		      "and not another contact's");
		/* REMOVED AS A CONTACT, sec 2289, with nothing written meanwhile: the scope kept
		 * from the ask before is not hers any more. */
		notes.stands = stands_not;
		CHECK(!fzn_node_notes_shares_blob(&notes, carol, root), "nor carol's once she is no contact");
		notes.stands = NULL;
		CHECK(fzn_node_notes_shares_blob(&notes, carol, root), "and hers again when she is one");
		root[0] ^= 1u;
		CHECK(!fzn_node_notes_shares_blob(&notes, carol, root), "nor another root");
		root[0] ^= 1u;
		/* A NEW TEXT, sec 995: the index by root is read again when a note is
		 * written, so the new blob is found and the old is not. */
		{
			uint8_t later[FZN_BLOB_HASH_LEN];

			big[0] = 'r';
			fp = fopen(path, "wb");
			CHECK(fp && fwrite(big, 1u, sizeof(big), fp) == sizeof(big), "fixture: a new text");
			if (fp)
				(void)fclose(fp);
			snprintf(line, sizeof(line), "set note %s file %s", g, path);
			CHECK(ask(line) == FZN_REPLY_OK, "fixture: g's new text");
			blob_stub_last_root(later);
			CHECK(memcmp(later, root, sizeof(later)) != 0
			              && fzn_node_notes_shares_blob(&notes, carol, later)
			              && !fzn_node_notes_shares_blob(&notes, carol, root),
			      "after an edit the new text is carol's and the old is not");
		}
		(void)unlink(path);
		notes.store.stamp = NULL;
	}

	/* A FILE IN THE SHARED FOLDER, sec 1000: an attachment, its text the
	 * file's reference, read back by `ref`, and the file carol's to fetch
	 * while the folder is shared with her and the attachment in it. */
	{
		static const char REF[] = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
		                          "0102030405060708090a0b0c0d0e0f100102030405060708090a0b0c0d0e0f10"
		                          "0000000000012345";
		char big[400], a[65];
		uint8_t root[FZN_BLOB_HASH_LEN];
		size_t i;

		for (i = 0; i < sizeof(root); i++)
			root[i] = (uint8_t)strtoul((char[]){ REF[2u * i], REF[2u * i + 1u], 0 }, NULL, 16);
		notes.store.stamp = written_stamp;
		snprintf(big, sizeof(big), "add attachment %s %s film.mkv", f, REF);
		CHECK(ask(big) == FZN_REPLY_OK, "an attachment was not made");
		take_id(a);
		snprintf(big, sizeof(big), "get note %s ref", a);
		CHECK(ask(big) == FZN_REPLY_OK && !strcmp(detail_of(), REF),
		      "an attachment's reference did not read back");
		snprintf(big, sizeof(big), "get note %s ref", f);
		CHECK(ask(big) == FZN_REPLY_ERROR, "a folder answered a reference");
		snprintf(big, sizeof(big), "add attachment %s %.142s film", f, REF);
		CHECK(ask(big) == FZN_REPLY_MALFORMED, "a short reference was taken");
		CHECK(fzn_node_notes_shares_file(&notes, carol, root),
		      "a file in the folder shared with carol is not hers to fetch");
		CHECK(!fzn_node_notes_shares_file(&notes, PEER, root),
		      "and is another contact's");
		snprintf(big, sizeof(big), "set note %s parent top", a);
		CHECK(ask(big) == FZN_REPLY_OK && !fzn_node_notes_shares_file(&notes, carol, root),
		      "moved out of the folder, the file was still carol's");
		snprintf(big, sizeof(big), "set note %s parent %s", a, f);
		CHECK(ask(big) == FZN_REPLY_OK && fzn_node_notes_shares_file(&notes, carol, root),
		      "moved back, it was not");
		/* AND A MAIL's PART, sec 1640: a mail in the folder shares the
		 * file its attachment was set aside as. */
		{
			static char mail[300 * 1024];
			char mail_path[96];
			size_t len, k;
			int mfd;

			for (k = 0; k < sizeof(root); k++)
				root[k] = (uint8_t)strtoul((char[]){ PART_REF[2u * k], PART_REF[2u * k + 1u], 0 }, NULL, 16);
			CHECK(!fzn_node_notes_shares_file(&notes, carol, root), "fixture: the part's file not hers yet");
			len = (size_t)snprintf(mail, sizeof(mail),
			                       "From: a@example.org\r\nMessage-ID: <shared-part@example.org>\r\n"
			                       "Content-Type: multipart/mixed; boundary=b\r\n\r\n"
			                       "--b\r\nContent-Type: text/plain\r\n\r\nsee the file\r\n"
			                       "--b\r\nContent-Type: application/octet-stream\r\n\r\n");
			memset(mail + len, 'z', 280u * 1024u);
			len += 280u * 1024u;
			len += (size_t)snprintf(mail + len, sizeof(mail) - len, "\r\n--b--\r\n");
			snprintf(mail_path, sizeof(mail_path), "/tmp/fzn-notes-sharedmail-XXXXXX");
			mfd = mkstemp(mail_path);
			CHECK(mfd >= 0 && close(mfd) == 0 && put_file(mail_path, mail, len), "fixture: a mail past a note");
			notes.keep_part = part_keep_ref;
			snprintf(big, sizeof(big), "add import %s %s", f, mail_path);
			CHECK(ask(big) == FZN_REPLY_OK && !strncmp(detail_of(), "1 ", 2u)
			              && fzn_node_notes_shares_file(&notes, carol, root),
			      "a mail's part in the folder shared with carol is hers to fetch");
			notes.keep_part = NULL;
			CHECK(unlink(mail_path) == 0, "cleanup: the shared mail");
		}
		notes.store.stamp = NULL;
	}

	CHECK(fzn_contact_remove(&OPS, carol) == FZN_CONTACT_OK, "fixture: carol forgotten");
	/* THE KEY WHOLE AND NOTHING PAST IT, sec 1200: the row carried two
	 * bytes after the 64 hex, its terminator and one more. */
	snprintf(want, sizeof(want), "1 0 %s,c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4", f);
	CHECK(ask("list share") == FZN_REPLY_OK && !strcmp(detail_of(), want),
	      "a share whose contact was forgotten did not name the key, and nothing more");
	{
		unsigned to = 9, up = 9;
		char who[80];

		CHECK(one_share(&to, &up, who, sizeof(who)) && to == 2u && up == 0u
		              && !strcmp(who, "c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4"),
		      "a share to a key no contact names was not its 64 hex in binary");
	}
	CHECK(fzn_contact_add(&OPS, carol, "carol", 5u, 1u) == FZN_CONTACT_OK,
	      "fixture: carol again");
	snprintf(line, sizeof(line), "remove share %s carol", f);
	CHECK(ask(line) == FZN_REPLY_OK && indexed(carol, 1) == 0,
	      "unshared, carol is offered nothing");
	CHECK(ask(line) == FZN_REPLY_ERROR, "and unsharing again is refused");
}

/* GROUP SHARES, sec 471: a subtree shared with `@NAME` reaches whoever is
 * in the group when they ask, and nobody once they leave. */
static void test_group_share(void)
{
	uint8_t carol[FZN_PUBKEY_LEN], dave[FZN_PUBKEY_LEN];
	static fzn_group_t family;
	char f[65], line[200], want[200], gid_hex[65];
	size_t i;

	setup(1);
	memset(carol, 0xc4, sizeof(carol));
	memset(dave, 0xd4, sizeof(dave));
	CHECK(fzn_contact_add(&OPS, carol, "carol", 5u, 1u) == FZN_CONTACT_OK
	              && fzn_contact_add(&OPS, dave, "dave", 4u, 1u) == FZN_CONTACT_OK
	              && group_make(&OPS, "family", 0x6fu, &family) && group_join(&OPS, &family, carol),
	      "fixture: carol in the group family, dave in none");
	CHECK(ask("add folder top shared") == FZN_REPLY_OK, "fixture: a folder");
	take_id(f);
	snprintf(line, sizeof(line), "add note %s inside", f);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: a note in it");

	snprintf(line, sizeof(line), "add share %s @nobody", f);
	CHECK(ask(line) == FZN_REPLY_ERROR, "a group that is not there is refused");
	snprintf(line, sizeof(line), "add share %s @family", f);
	CHECK(ask(line) == FZN_REPLY_OK, "the folder is shared with the group");
	snprintf(want, sizeof(want), "1 0 %s,@family,1", f);
	CHECK(ask("list share") == FZN_REPLY_OK && !strcmp(detail_of(), want),
	      "list share names the group as it was named, catching up as the group does");
	/* WITHIN THE GROUP, secs 1400-1401: carol, a member, finds the note
	 * shared with family and not one shared with her alone; this user the
	 * same; within another group, neither. */
	{
		static fzn_search_hit_t hits[FZN_SEARCH_K_MAX];
		fzn_search_store_t store = { "notes", fzn_node_notes_search, &notes, 0 };
		fzn_search_query_t q;
		uint8_t other[FZN_PUBKEY_LEN];
		char g2[65];
		size_t count = 0;
		int more = 0;

		memset(other, 0x77, sizeof(other));
		CHECK(ask("add folder top alone") == FZN_REPLY_OK, "fixture: a second folder");
		take_id(g2);
		snprintf(line, sizeof(line), "add note %s inside", g2);
		CHECK(ask(line) == FZN_REPLY_OK, "fixture: a note in it");
		snprintf(line, sizeof(line), "add share %s carol", g2);
		CHECK(ask(line) == FZN_REPLY_OK, "fixture: shared with carol alone");
		CHECK(fzn_search_query_init(&q, "inside", 6u, 10u) && fzn_search_run(&store, 1u, &q, carol, hits, &count, &more)
		              && count == 2u,
		      "fixture: carol finds both notes");
		q.within = family.id;
		CHECK(fzn_search_run(&store, 1u, &q, carol, hits, &count, &more) && count == 1u,
		      "carol within family found other than the note shared with the group");
		CHECK(fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 1u,
		      "this user within family found other than the note shared with the group");
		q.within = other;
		CHECK(fzn_search_run(&store, 1u, &q, carol, hits, &count, &more) && count == 0u
		              && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 0u,
		      "a search within a group nobody shared with found a note");
		snprintf(line, sizeof(line), "remove share %s carol", g2);
		CHECK(ask(line) == FZN_REPLY_OK, "fixture: carol's own share taken away again");
	}
	/* PER SHARE, sec 655: set and read back, the group's own setting the
	 * default; a contact's share and a removal take no flag. */
	snprintf(line, sizeof(line), "add share %s @family backfill 0", f);
	snprintf(want, sizeof(want), "1 0 %s,@family,0", f);
	CHECK(ask(line) == FZN_REPLY_OK && ask("list share") == FZN_REPLY_OK
	              && !strcmp(detail_of(), want),
	      "a share said again with backfill 0 does not catch up");
	{
		unsigned to = 9, up = 9;
		char who[80];

		CHECK(one_share(&to, &up, who, sizeof(who)) && to == 1u && up == 0u && !strcmp(who, "family"),
		      "a group's share in binary was not the group, by name, not catching up");
	}
	/* CAROL'S JOINING IS NOT IN THE LOG -- the fixture files members with
	 * no acts -- so a share that does not catch up serves her nothing
	 * (sec 804): taken as there from the start, she was handed it all. */
	CHECK(indexed(carol, 1) == 0,
	      "a member whose joining this host cannot see was served a share that does not "
	      "catch up");
	snprintf(line, sizeof(line), "add share %s @family backfill 1", f);
	snprintf(want, sizeof(want), "1 0 %s,@family,1", f);
	CHECK(ask(line) == FZN_REPLY_OK && ask("list share") == FZN_REPLY_OK
	              && !strcmp(detail_of(), want),
	      "and with backfill 1 it does again");
	snprintf(line, sizeof(line), "add share %s carol backfill 1", f);
	CHECK(ask(line) == FZN_REPLY_MALFORMED, "a contact's share takes no backfill");
	snprintf(line, sizeof(line), "add share %s @family backfill 2", f);
	CHECK(ask(line) == FZN_REPLY_MALFORMED, "and backfill is 0 or 1");
	snprintf(line, sizeof(line), "remove share %s @family backfill 0", f);
	CHECK(ask(line) == FZN_REPLY_MALFORMED, "and a removal takes none");
	CHECK(indexed(carol, 1) == 2, "a member is offered the folder and its note");
	CHECK(indexed(dave, 1) == 0, "a contact in no group is offered nothing");

	CHECK(group_join(&OPS, &family, dave) && indexed(dave, 1) == 2,
	      "a member added is served at once");
	CHECK(group_leave(&OPS, &family, carol) && indexed(carol, 1) == 0,
	      "and one who leaves is served nothing at once");

	snprintf(line, sizeof(line), "add share %s carol", f);
	CHECK(ask(line) == FZN_REPLY_OK && indexed(carol, 1) == 2,
	      "a contact's own share and a group's are separate rows");
	CHECK(group_drop(&OPS, &family) && indexed(dave, 1) == 0,
	      "a group removed reaches nobody");
	/* BY ITS ID, sec 516: the name is gone with the group, and is no
	 * identity to work one out from. */
	snprintf(line, sizeof(line), "remove share %s @family", f);
	CHECK(ask(line) == FZN_REPLY_ERROR, "a removed group's name finds nothing");
	for (i = 0; i < FZN_PUBKEY_LEN; i++)
		snprintf(gid_hex + (2u * i), 3u, "%02x", family.id[i]);
	snprintf(line, sizeof(line), "remove share %s %s", f, gid_hex);
	CHECK(ask(line) == FZN_REPLY_OK, "and its share is taken away by the id list share prints");
	snprintf(want, sizeof(want), "1 0 %s,carol", f);
	CHECK(ask("list share") == FZN_REPLY_OK && !strcmp(detail_of(), want),
	      "leaving carol's own");
}

/* READING A SHARER'S TREE, sec 437: `list shared` and `get shared` over
 * the notes carol shared, which pulling filed in her tree. */
/* A SCOPE IS SEARCHED IN ID ORDER, sec 942, and a note's floor goes with it. An id
 * is random, so a scope of a few notes is rarely in order by chance, and the notes
 * of the two folders lie among each other once sorted. */
static void test_share_scope_in_order(void)
{
	enum { EACH = 16 };
	uint8_t carol[FZN_PUBKEY_LEN];
	static fzn_group_t family;
	char open_folder[65], floored_folder[65], line[200];
	static char open_notes[EACH][65], floored_notes[EACH][65];
	size_t i, seen_open = 0, seen_floored = 0;

	setup(1);
	memset(carol, 0xc4, sizeof(carol));
	CHECK(fzn_contact_add(&OPS, carol, "carol", 5u, 1u) == FZN_CONTACT_OK
	              && group_make(&OPS, "family", 0x6fu, &family) && group_join(&OPS, &family, carol),
	      "fixture: carol, in the group family");
	CHECK(ask("add folder top open") == FZN_REPLY_OK, "fixture: a folder for carol");
	take_id(open_folder);
	CHECK(ask("add folder top floored") == FZN_REPLY_OK, "fixture: a folder for the group");
	take_id(floored_folder);
	for (i = 0; i < EACH; i++) {
		snprintf(line, sizeof(line), "add note %s a", open_folder);
		CHECK(ask(line) == FZN_REPLY_OK, "fixture: a note for carol");
		take_id(open_notes[i]);
		snprintf(line, sizeof(line), "add note %s b", floored_folder);
		CHECK(ask(line) == FZN_REPLY_OK, "fixture: a note for the group");
		take_id(floored_notes[i]);
	}
	snprintf(line, sizeof(line), "add share %s carol", open_folder);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: one folder shared with carol");
	CHECK(indexed(carol, 1) == EACH + 1, "every note of a share is found in its scope");

	/* THE FLOOR OF SEC 804: a joining this host cannot see serves nothing of a share
	 * that does not catch up, so which notes she is offered says whose floor is whose. */
	snprintf(line, sizeof(line), "add share %s @family backfill 0", floored_folder);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: the other shared with the group, no catching up");
	for (i = 0; i < EACH; i++) {
		seen_open += (size_t)offered_to(carol, open_notes[i]);
		seen_floored += (size_t)offered_to(carol, floored_notes[i]);
	}
	CHECK(seen_open == EACH, "a note with no floor keeps none when another share has one");
	CHECK(seen_floored == 0u, "and a note under a floor keeps it through the sort");
}

/* AN ITEM REQUEST AS THE CONTACT `who` SENDS IT: the status answered, -1 for none. */
static int item_from(const uint8_t *who, const char *list, uint8_t what, uint16_t index, const char *words)
{
	uint8_t id[FZN_TREE_ID_LEN], row[256], msg[300], out[FZN_STATUS_LEN_MAX];
	uint32_t row_len = 0, msg_len = 0;
	fzn_status_t code;
	size_t n;

	hex_id(list, id);
	if (fzn_notes_local_item_build(row, sizeof(row), id, what, index, (const uint8_t *)words, (uint32_t)strlen(words),
	                               &row_len)
	            != SITU_OK
	    || fzn_notes_local_message_build_item(msg, sizeof(msg), (uint8_t)FZN_CMD_NOTES, row, row_len, &msg_len) != SITU_OK)
		return -1;
	n = fzn_node_notes_remote(&notes, who, 1, msg, msg_len, out, sizeof(out));
	return fzn_status_read(out, n, &code, NULL, NULL) ? (int)code : -1;
}

/* A LIST SHARED, TICKED AND ADDED TO BY WHO IT IS SHARED WITH, sec 2195: the sharer's end. */
static void test_a_contact_ticks_and_adds(void)
{
	uint8_t carol[FZN_PUBKEY_LEN];
	char list[65], other[65], line[200];
	unsigned i, taken = 0;

	setup(0);
	memset(carol, 0xc4, sizeof(carol));
	CHECK(fzn_contact_add(&OPS, carol, "carol", 5u, 1u) == FZN_CONTACT_OK, "fixture: the contact carol");
	CHECK(ask("add list top shopping") == FZN_REPLY_OK, "fixture: a list");
	take_id(list);
	CHECK(ask("add list top mine") == FZN_REPLY_OK, "fixture: a list nobody is shown");
	take_id(other);
	snprintf(line, sizeof(line), "add item %s milk", list);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: milk");
	snprintf(line, sizeof(line), "add item %s eggs", list);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: eggs");
	snprintf(line, sizeof(line), "add item %s secret", other);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: an item nobody is shown");
	CHECK(item_from(carol, list, 2u, 0u, "milk") == (int)FZN_STATUS_DENIED, "a contact ticked a list not shared with it");
	snprintf(line, sizeof(line), "add share %s carol", list);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: shared with carol");
	CHECK(item_from(carol, other, 2u, 0u, "secret") == (int)FZN_STATUS_DENIED, "a share of one list let another be ticked");
	/* BY ITS WORDS: carol has not seen that something stands before it. */
	CHECK(item_from(carol, list, 2u, 0u, "eggs") == (int)FZN_STATUS_OK, "a contact's tick was refused");
	snprintf(line, sizeof(line), "get note %s items", list);
	CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "2 0 0,milk 1,eggs"), "a contact's tick was not on the item meant");
	CHECK(item_from(carol, list, 2u, 1u, "eggs") == (int)FZN_STATUS_OK && ask(line) == FZN_REPLY_OK
	              && !strcmp(detail_of(), "2 0 0,milk 1,eggs"),
	      "a tick that came twice was not one");
	CHECK(item_from(carol, list, 1u, 0u, "bread") == (int)FZN_STATUS_OK
	              && item_from(carol, list, 1u, 0u, "bread") == (int)FZN_STATUS_OK && ask(line) == FZN_REPLY_OK
	              && !strcmp(detail_of(), "3 0 0,milk 1,eggs 0,bread"),
	      "an item that came twice was not added once");
	CHECK(item_from(carol, list, 3u, 1u, "eggs") == (int)FZN_STATUS_OK && ask(line) == FZN_REPLY_OK
	              && !strcmp(detail_of(), "3 0 0,milk 0,eggs 0,bread"),
	      "a contact's tick could not be taken back");
	/* NO CONTACT ANY MORE, sec 2289: asked still, as the member of a group both are in. */
	notes.stands = stands_not;
	CHECK(item_from(carol, list, 2u, 1u, "eggs") == (int)FZN_STATUS_DENIED && item_from(carol, list, 1u, 0u, "rum") == (int)FZN_STATUS_DENIED
	              && ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "3 0 0,milk 0,eggs 0,bread"),
	      "somebody removed as a contact went on writing in a list");
	notes.stands = NULL;
	CHECK(item_from(carol, list, 4u, 0u, "milk") == (int)FZN_STATUS_DENIED && ask(line) == FZN_REPLY_OK && has("milk"),
	      "a contact took an item out");
	CHECK(item_from(carol, list, 2u, 0u, "caviar") == (int)FZN_STATUS_ERROR, "an item not there was ticked");
	/* NO MORE THAN A HUNDRED A MINUTE: each is a version kept. */
	for (i = 0; i < 130u; i++)
		taken += item_from(carol, list, i & 1u ? 3u : 2u, 0u, "milk") == (int)FZN_STATUS_OK;
	CHECK(taken < 101u && taken > 80u, "a contact could write versions without end");
	clock_ms += 60000u;
	CHECK(item_from(carol, list, 1u, 0u, "jam") == (int)FZN_STATUS_OK, "and a minute later it was still refused");
	snprintf(line, sizeof(line), "remove share %s carol", list);
	CHECK(ask(line) == FZN_REPLY_OK && item_from(carol, list, 1u, 0u, "salt") == (int)FZN_STATUS_DENIED,
	      "a contact added to a list no more shared with it");
}

/* THE OTHER END, sec 2195: what is ticked and added here in carol's list is kept, laid over
 * it, sent, and let go once her list shows it. */
static void test_ticked_in_anothers_list(void)
{
	uint8_t carol[FZN_PUBKEY_LEN], id[FZN_TREE_ID_LEN], wrap[FZN_NOTE_WRAP_KEY_LEN];
	static uint8_t before[FZN_RECORD_MAX_LEN], after[FZN_RECORD_MAX_LEN];
	uint8_t key[FZN_PUBKEY_LEN], whose[FZN_PUBKEY_LEN], request[FZN_NODE_NOTES_ASK_MAX];
	size_t before_len = 0, after_len = 0, len = 0;
	char list[65], line[200], items[200];
	fzn_notes_received_t seam;
	fzn_persist_ops_t ops;
	fzn_notes_store_t tree;
	int wrote = 0;

	/* CAROL'S LIST, as her host has it before and after. */
	setup(0);
	memset(carol, 0xc4, sizeof(carol));
	CHECK(ask("add list top shopping") == FZN_REPLY_OK, "fixture: a list");
	take_id(list);
	hex_id(list, id);
	snprintf(line, sizeof(line), "add item %s milk", list);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: milk");
	snprintf(line, sizeof(line), "add item %s eggs", list);
	CHECK(ask(line) == FZN_REPLY_OK && fzn_notes_get(&notes.store, id, SELF, before, sizeof(before), &before_len) == FZN_NOTES_OK
	              && fzn_notes_wrap_get(&notes.store, id, wrap) == FZN_NOTES_OK,
	      "fixture: eggs");
	snprintf(line, sizeof(line), "add item %s bread", list);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: bread");
	snprintf(line, sizeof(line), "set note %s item 1 check", list);
	CHECK(ask(line) == FZN_REPLY_OK && fzn_notes_get(&notes.store, id, SELF, after, sizeof(after), &after_len) == FZN_NOTES_OK,
	      "fixture: eggs ticked");
	/* A HOST THAT HOLDS IT AS HERS. */
	setup(0);
	CHECK(fzn_contact_add(&OPS, carol, "carol", 5u, 1u) == FZN_CONTACT_OK
	              && fzn_notes_received_ops(&seam, &OPS, &HASH, carol, &ops) == FZN_NOTES_OK
	              && fzn_notes_store_init(&tree, &ops, &HASH) == FZN_NOTES_OK
	              && fzn_notes_put(&tree, before, before_len, notes.author.policy, &SIGN, &wrote, NULL) == FZN_NOTES_OK
	              && fzn_notes_wrap_put(&tree, id, wrap) == FZN_NOTES_OK,
	      "fixture: the list in carol's tree");
	snprintf(items, sizeof(items), "get shared carol %s items", list);
	CHECK(ask(items) == FZN_REPLY_OK && !strcmp(detail_of(), "2 0 0,milk 0,eggs"), "fixture: read here");
	CHECK(!fzn_node_notes_ask_next(&notes, 0u, key, whose, request, sizeof(request), &len), "something waited before anything was done");

	snprintf(line, sizeof(line), "set note %s item 1 check", list);
	CHECK(ask(line) == FZN_REPLY_OK, "an item of another's list was not to be ticked");
	snprintf(line, sizeof(line), "add item %s bread", list);
	CHECK(ask(line) == FZN_REPLY_OK, "nothing could be added to another's list");
	CHECK(notes.asked_fresh, "and nobody was told to send it");
	CHECK(ask(items) == FZN_REPLY_OK && !strcmp(detail_of(), "3 0 0,milk 129,eggs 128,bread"),
	      "what was done was not laid over the list as waiting");
	snprintf(line, sizeof(line), "remove item %s 0", list);
	CHECK(ask(line) == FZN_REPLY_ERROR && has("not changed"), "an item was taken out of another's list");
	snprintf(line, sizeof(line), "set note %s item 0 text oat milk", list);
	CHECK(ask(line) == FZN_REPLY_ERROR, "an item of another's list was given other words");
	snprintf(line, sizeof(line), "set note %s item 9 check", list);
	CHECK(ask(line) == FZN_REPLY_ERROR, "an item not there was ticked");

	/* TAKEN BACK BEFORE IT WAS SENT: nothing is asked. */
	snprintf(line, sizeof(line), "set note %s item 1 uncheck", list);
	CHECK(ask(line) == FZN_REPLY_OK && ask(items) == FZN_REPLY_OK && !strcmp(detail_of(), "3 0 0,milk 0,eggs 128,bread"),
	      "a tick taken back before it was sent still waited");
	snprintf(line, sizeof(line), "set note %s item 1 check", list);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: ticked again");

	/* OVER A RESTART. */
	{
		static fzn_node_notes_t fresh;

		fzn_node_notes_free(&notes);
		notes = fresh;
		CHECK(fzn_node_notes_init(&notes, &OPS, &HASH, &SIGN, &RNG, SELF, (const uint8_t (*)[FZN_PUBKEY_LEN])PEER, 0,
		                          (const uint8_t (*)[FZN_PUBKEY_LEN])PEER, 0, now_ms) == FZN_NOTES_OK,
		      "fixture: started again");
		hooks();
		CHECK(ask(items) == FZN_REPLY_OK && !strcmp(detail_of(), "3 0 0,milk 129,eggs 128,bread"),
		      "what waited was gone after a restart");
	}

	/* A TICK OF WHAT IS NOT YET ADDED WAITS FOR THAT. */
	snprintf(line, sizeof(line), "set note %s item 2 check", list);
	CHECK(ask(line) == FZN_REPLY_OK && fzn_node_notes_ask_next(&notes, 1u, key, whose, request, sizeof(request), &len)
	              && !fzn_node_notes_ask_next(&notes, 2u, key, whose, request, sizeof(request), &len),
	      "a tick was sent before the item it ticks");
	snprintf(line, sizeof(line), "set note %s item 2 uncheck", list);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: that tick taken back");

	/* TAKEN BY HER HOST: no longer waiting, and still shown until her list shows it. */
	while (fzn_node_notes_ask_next(&notes, 0u, key, whose, request, sizeof(request), &len)) {
		CHECK(!memcmp(whose, carol, sizeof(carol)) && len > 2u && request[0] == FZN_CMD_NOTES
		              && request[1] == FZN_NOTES_LOCAL_OP_ITEM,
		      "the request was not carol's to be asked");
		CHECK(fzn_node_notes_asked(&notes, key, 1, 2u) == 1, "what she took was to be asked again");
	}
	CHECK(fzn_node_notes_asks_settle(&notes) > 0u && ask(items) == FZN_REPLY_OK
	              && !strcmp(detail_of(), "3 0 0,milk 1,eggs 0,bread"),
	      "what she took went from view before her list came");
	CHECK(fzn_notes_put(&tree, after, after_len, notes.author.policy, &SIGN, &wrote, NULL) == FZN_NOTES_OK && wrote,
	      "fixture: her list as it is now");
	CHECK(fzn_node_notes_asks_settle(&notes) == 0u && ask(items) == FZN_REPLY_OK
	              && !strcmp(detail_of(), "3 0 0,milk 1,eggs 0,bread"),
	      "what her list shows was still kept");

	/* TAKEN AND NEVER SEEN, let go after a minute; REFUSED, at once. */
	snprintf(line, sizeof(line), "set note %s item 0 check", list);
	CHECK(ask(line) == FZN_REPLY_OK && fzn_node_notes_ask_next(&notes, 0u, key, whose, request, sizeof(request), &len),
	      "fixture: milk ticked");
	(void)fzn_node_notes_asked(&notes, key, 1, 1u);
	clock_ms += 61000u;
	CHECK(fzn_node_notes_asks_settle(&notes) == 0u && ask(items) == FZN_REPLY_OK && has("0,milk"),
	      "a tick undone there was shown here for ever");
	CHECK(ask(line) == FZN_REPLY_OK && fzn_node_notes_ask_next(&notes, 0u, key, whose, request, sizeof(request), &len),
	      "fixture: and again");
	/* ONE OF HER HOSTS has not heard of the share: the other is asked, and is off. */
	CHECK(fzn_node_notes_asked(&notes, key, 0, 2u) == 0 && fzn_node_notes_asked(&notes, key, -1, 2u) == 0
	              && fzn_node_notes_asked(&notes, key, 0, 2u) == 0 && fzn_node_notes_asks_settle(&notes) == 1u
	              && ask(items) == FZN_REPLY_OK && has("129,milk"),
	      "a tick was let go because one of her hosts does not know the list yet");
	CHECK(fzn_node_notes_asked(&notes, key, 0, 2u) == 1 && fzn_node_notes_asks_settle(&notes) == 0u
	              && ask(items) == FZN_REPLY_OK && has("0,milk"),
	      "a tick each of her hosts refused was still shown");
	CHECK(ask(line) == FZN_REPLY_OK && fzn_node_notes_ask_next(&notes, 0u, key, whose, request, sizeof(request), &len)
	              && fzn_node_notes_asked(&notes, key, 0, 2u) == 0,
	      "fixture: once more, refused by one");
	clock_ms += 86400000u;
	(void)fzn_node_notes_asked(&notes, key, -1, 2u);
	CHECK(fzn_node_notes_asked(&notes, key, 0, 2u) == 1 && fzn_node_notes_asks_settle(&notes) == 0u,
	      "a host of hers that is gone kept a tick waiting for ever");
}

/* `item_of` ASKED: `what` of item `index` in `sharer`'s list `id`, its status. */
static int item_of(const uint8_t sharer[FZN_PUBKEY_LEN], const uint8_t id[FZN_TREE_ID_LEN], uint8_t what, uint16_t index,
                   const char *text)
{
	uint8_t row[256], msg[264];
	uint32_t row_len = 0, msg_len = 0;

	CHECK(fzn_notes_local_item_of_build(row, sizeof(row), sharer, id, what, index, (const uint8_t *)text,
	                                    (uint32_t)strlen(text), &row_len) == SITU_OK
	              && fzn_notes_local_message_build_item_of(msg, sizeof(msg), 8u, row, row_len, &msg_len) == SITU_OK,
	      "fixture: an item of a sharer's list built");
	n_said = 0;
	(void)fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, msg, msg_len, bput, NULL);
	return n_said == 1u && status_at(0, FZN_STATUS_OK) ? (int)FZN_STATUS_OK
	       : n_said == 1u && status_at(0, FZN_STATUS_ERROR) ? (int)FZN_STATUS_ERROR : -1;
}

/* TWO WHO SHARE A LIST BY ONE ID, sec 2440: whoever takes another's id had the ticks meant
 * for that list. Each is asked by the sharer it was done for, whichever is found first. */
static void test_two_lists_by_one_id(void)
{
	static const uint8_t first_bytes[] = { 0x01, 0xee };
	static uint8_t record[FZN_RECORD_MAX_LEN];
	uint8_t carol[FZN_PUBKEY_LEN], mallory[FZN_PUBKEY_LEN], id[FZN_TREE_ID_LEN], own[FZN_TREE_ID_LEN];
	uint8_t key[FZN_PUBKEY_LEN], whose[FZN_PUBKEY_LEN], request[FZN_NODE_NOTES_ASK_MAX], wrap[FZN_NOTE_WRAP_KEY_LEN];
	size_t record_len = 0, len = 0, k;
	char list[65], line[200];

	for (k = 0; k < sizeof(first_bytes); k++) {
		fzn_notes_received_t seam[2];
		fzn_persist_ops_t ops[2];
		fzn_notes_store_t tree[2];
		int wrote = 0;

		setup(0);
		memset(carol, 0xc4, sizeof(carol));
		memset(mallory, first_bytes[k], sizeof(mallory));
		CHECK(ask("add list top shopping") == FZN_REPLY_OK, "fixture: a list");
		take_id(list);
		hex_id(list, id);
		snprintf(line, sizeof(line), "add item %s milk", list);
		CHECK(ask(line) == FZN_REPLY_OK
		              && fzn_notes_get(&notes.store, id, SELF, record, sizeof(record), &record_len) == FZN_NOTES_OK
		              && fzn_notes_wrap_get(&notes.store, id, wrap) == FZN_NOTES_OK,
		      "fixture: milk");
		setup(0);
		for (size_t i = 0; i < 2u; i++)
			CHECK(fzn_contact_add(&OPS, i ? mallory : carol, i ? "mallory" : "carol", i ? 7u : 5u, 1u) == FZN_CONTACT_OK
			              && fzn_notes_received_ops(&seam[i], &OPS, &HASH, i ? mallory : carol, &ops[i]) == FZN_NOTES_OK
			              && fzn_notes_store_init(&tree[i], &ops[i], &HASH) == FZN_NOTES_OK
			              && fzn_notes_put(&tree[i], record, record_len, notes.author.policy, &SIGN, &wrote, NULL)
			                         == FZN_NOTES_OK
			              && fzn_notes_wrap_put(&tree[i], id, wrap) == FZN_NOTES_OK,
			      "fixture: the list in both their trees");
		snprintf(line, sizeof(line), "set note %s item 0 check", list);
		CHECK(ask(line) == FZN_REPLY_ERROR && has("two people")
		              && !fzn_node_notes_ask_next(&notes, 0u, key, whose, request, sizeof(request), &len),
		      "a tick that names nobody was given to one of the two");
		CHECK(item_of(carol, id, 2u, 0u, "") == (int)FZN_STATUS_OK
		              && fzn_node_notes_ask_next(&notes, 0u, key, whose, request, sizeof(request), &len)
		              && !memcmp(whose, carol, sizeof(carol))
		              && !fzn_node_notes_ask_next(&notes, 1u, key, whose, request, sizeof(request), &len),
		      "a tick in carol's list was not asked of her alone");
		snprintf(line, sizeof(line), "get shared mallory %s items", list);
		CHECK(ask(line) == FZN_REPLY_OK && has("0,milk") && !has("129,milk"), "and was shown in the other's");
		/* HERS IS THE ONE LOOKED IN once she took it: still hers, and kept. */
		CHECK(fzn_node_notes_asks_settle(&notes) == 1u, "a tick was let go for what the other's list says");
		/* A STORE THAT CANNOT LIST HER NOTES just now is no list taken away. */
		snprintf(line, sizeof(line), "get shared mallory %s items", list);
		CHECK(ask(line) == FZN_REPLY_OK, "fixture: the other's notes read last");
		fail_list = FZN_PERSIST_SHARED_NOTE;
		CHECK(fzn_node_notes_asks_settle(&notes) == 1u, "a tick was let go as the store failed to list");
		fail_list = (fzn_persist_slot_t)0;
		CHECK(item_of(mallory, id, 1u, 0u, "gin") == (int)FZN_STATUS_OK
		              && fzn_node_notes_ask_next(&notes, 1u, key, whose, request, sizeof(request), &len)
		              && !memcmp(whose, mallory, sizeof(mallory)),
		      "an item for the other's list was not asked of them");
		/* NOT THERE, and not this user's own by that id. */
		CHECK(ask("add list top mine") == FZN_REPLY_OK, "fixture: a list of this user's own");
		take_id(list);
		hex_id(list, own);
		CHECK(item_of(mallory, own, 1u, 0u, "gin") == (int)FZN_STATUS_ERROR, "a list nobody shares was added to");
		snprintf(line, sizeof(line), "get note %s items", list);
		CHECK(ask(line) == FZN_REPLY_OK && !has("gin"), "and was this user's own");
		/* HERS TAKEN AWAY: what was asked of her is over, and the other's list keeps none of it. */
		CHECK(fzn_notes_received_forget(&OPS, &HASH, carol, NULL) == FZN_NOTES_OK && fzn_node_notes_asks_settle(&notes) == 1u,
		      "what was asked in a list taken away was kept for another's by the same id");
	}
}

static void test_shared_reads(void)
{
	uint8_t carol[FZN_PUBKEY_LEN], hid[FZN_TREE_ID_LEN], gid[FZN_TREE_ID_LEN];
	uint8_t record[FZN_RECORD_MAX_LEN];
	char f[65], g[65], h[65], line[200], want[200];
	fzn_notes_received_t seam;
	fzn_persist_ops_t ops;
	fzn_notes_store_t tree;
	size_t len = 0, i;
	int wrote = 0;

	setup(0);
	memset(carol, 0xc4, sizeof(carol));
	CHECK(fzn_contact_add(&OPS, carol, "carol", 5u, 1u) == FZN_CONTACT_OK,
	      "fixture: the contact carol");
	/* WRITTEN HERE, COPIED INTO CAROL'S TREE: G and H, not their parent F,
	 * as a share of G arrives. */
	CHECK(ask("add folder top folder") == FZN_REPLY_OK, "fixture: F");
	take_id(f);
	snprintf(line, sizeof(line), "add note %s child", f);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: G under F");
	take_id(g);
	snprintf(line, sizeof(line), "add note %s grandchild", g);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: H under G");
	take_id(h);
	CHECK(fzn_notes_received_ops(&seam, &OPS, &HASH, carol, &ops) == FZN_NOTES_OK
	              && fzn_notes_store_init(&tree, &ops, &HASH) == FZN_NOTES_OK,
	      "fixture: carol's tree");
	for (i = 0; i < FZN_TREE_ID_LEN; i++) {
		unsigned v;

		(void)sscanf(g + (2u * i), "%2x", &v);
		gid[i] = (uint8_t)v;
		(void)sscanf(h + (2u * i), "%2x", &v);
		hid[i] = (uint8_t)v;
	}
	CHECK(fzn_notes_get(&notes.store, gid, SELF, record, sizeof(record), &len) == FZN_NOTES_OK
	              && fzn_notes_put(&tree, record, len, notes.author.policy, &SIGN, &wrote, NULL)
	                         == FZN_NOTES_OK
	              && fzn_notes_get(&notes.store, hid, SELF, record, sizeof(record), &len)
	                         == FZN_NOTES_OK
	              && fzn_notes_put(&tree, record, len, notes.author.policy, &SIGN, &wrote, NULL)
	                         == FZN_NOTES_OK,
	      "fixture: G and H in carol's tree");
	/* THEIR WRAP KEYS, sec 520, as carol's node would give them: kept in
	 * her tree, apart from this node's own. */
	{
		uint8_t key[FZN_NOTE_WRAP_KEY_LEN];

		CHECK(ask("list shared carol top") == FZN_REPLY_OK && has(",1,128,"),
		      "without its wrap key a shared note lists as pending");
		CHECK(fzn_notes_wrap_get(&notes.store, gid, key) == FZN_NOTES_OK
		              && fzn_notes_wrap_put(&tree, gid, key) == FZN_NOTES_OK
		              && fzn_notes_wrap_get(&notes.store, hid, key) == FZN_NOTES_OK
		              && fzn_notes_wrap_put(&tree, hid, key) == FZN_NOTES_OK,
		      "fixture: G's and H's wrap keys in carol's tree");
	}

	snprintf(want, sizeof(want), "1 0 %s,", g);
	CHECK(ask("list shared carol top") == FZN_REPLY_OK && !strncmp(detail_of(), want, strlen(want))
	              && has(",child"),
	      "the top of carol's tree is G alone, the root of what she shared");
	CHECK(!has(f), "and not this node's own F");
	snprintf(line, sizeof(line), "list shared carol %s", g);
	CHECK(ask(line) == FZN_REPLY_OK && has(h) && has(",grandchild"), "G's child is listed");
	/* AND IN BINARY, sec 1191, by carol's key: G alone at her top. */
	{
		static const uint8_t top[FZN_TREE_ID_LEN];
		uint8_t copy[FZN_NODE_NOTES_BINARY_MAX];
		situ_view_t b;

		CHECK(list_binary_as(FZN_ORIGIN_SAME_USER, carol, top) && n_said == 2u && row_at(0, copy, &b)
		              && memcmp(fzn_notes_local_note_row_id_ptr(b), gid, 32u) == 0 && title_is(b, "child")
		              && status_at(1, FZN_STATUS_OK),
		      "carol's tree in binary was not G alone");
		CHECK(list_binary_as(FZN_ORIGIN_SAME_USER, carol, gid) && n_said == 2u && row_at(0, copy, &b)
		              && memcmp(fzn_notes_local_note_row_id_ptr(b), hid, 32u) == 0
		              && title_is(b, "grandchild"),
		      "G's child in carol's tree was not listed in binary");
	}
	/* A VIEW KEPT OF HER TREE, sec 942: a note pulled in is seen on the next page. */
	{
		char late[65];
		uint8_t late_id[FZN_TREE_ID_LEN];

		snprintf(line, sizeof(line), "add note %s late", g);
		CHECK(ask(line) == FZN_REPLY_OK, "fixture: a note written under G");
		take_id(late);
		id_of(late, late_id);
		snprintf(line, sizeof(line), "list shared carol %s", g);
		CHECK(ask(line) == FZN_REPLY_OK && !has(late), "fixture: not yet in carol's tree");
		CHECK(fzn_notes_get(&notes.store, late_id, SELF, record, sizeof(record), &len)
		                      == FZN_NOTES_OK
		              && fzn_notes_put(&tree, record, len, notes.author.policy, &SIGN, &wrote,
		                               NULL)
		                         == FZN_NOTES_OK,
		      "fixture: and pulled into it");
		CHECK(ask(line) == FZN_REPLY_OK && has(late), "a note pulled in is seen on the next page");
	}
	/* AND ANOTHER SHARER'S TREE IS ANOTHER VIEW, with the same ops at the same address. */
	{
		uint8_t dave[FZN_PUBKEY_LEN];

		memset(dave, 0xd4, sizeof(dave));
		CHECK(fzn_contact_add(&OPS, dave, "dave", 4u, 1u) == FZN_CONTACT_OK,
		      "fixture: dave, who shared nothing");
		CHECK(ask("list shared carol top") == FZN_REPLY_OK && has(g), "fixture: carol's top kept");
		CHECK(ask("list shared dave top") == FZN_REPLY_OK && !strncmp(detail_of(), "0 0", 3u),
		      "one sharer's page does not answer with another's tree");
	}
	snprintf(line, sizeof(line), "get shared carol %s", h);
	CHECK(ask(line) == FZN_REPLY_OK && has(" grandchild"), "and read");
	snprintf(line, sizeof(line), "get shared carol %s", f);
	CHECK(ask(line) == FZN_REPLY_ERROR, "a note carol did not share is not in her tree");
	CHECK(ask("list note top") == FZN_REPLY_OK && !strncmp(detail_of(), "1 0", 3u),
	      "this node's own top still holds only its F");
	CHECK(ask("list shared nobody top") == FZN_REPLY_ERROR, "a name that is no contact is refused");
	CHECK(ask("list shared") == FZN_REPLY_MALFORMED, "a listing with no name is malformed");
	CHECK(ask_as(FZN_ORIGIN_LOCAL, "list shared carol top") == FZN_REPLY_DENIED,
	      "another user reads carol's tree");
	CHECK(ask("set shared carol top") == FZN_REPLY_NONE, "and nothing writes it");

	/* WHOSE TREES ARE HELD, sec 640: carol a contact; erin a member of a
	 * group, sharing with it, and no contact here (sec 630); frank known
	 * by neither. A row's key is a user's, never a group's. */
	{
		uint8_t erin[FZN_PUBKEY_LEN], frank[FZN_PUBKEY_LEN];
		static fzn_group_t team;
		fzn_notes_received_t seam_e, seam_f;
		fzn_persist_ops_t ops_e, ops_f;
		fzn_notes_store_t tree_e, tree_f;
		char erin_hex[65], frank_hex[65], carol_hex[65];

		memset(erin, 0xe4, sizeof(erin));
		memset(frank, 0xf4, sizeof(frank));
		for (i = 0; i < FZN_PUBKEY_LEN; i++) {
			snprintf(erin_hex + (2u * i), 3u, "%02x", erin[i]);
			snprintf(frank_hex + (2u * i), 3u, "%02x", frank[i]);
			snprintf(carol_hex + (2u * i), 3u, "%02x", carol[i]);
		}
		CHECK(group_make(&OPS, "team", 0x7au, &team) && group_join(&OPS, &team, erin),
		      "fixture: erin in the group team");
		CHECK(fzn_notes_get(&notes.store, gid, SELF, record, sizeof(record), &len) == FZN_NOTES_OK
		              && fzn_notes_received_ops(&seam_e, &OPS, &HASH, erin, &ops_e) == FZN_NOTES_OK
		              && fzn_notes_store_init(&tree_e, &ops_e, &HASH) == FZN_NOTES_OK
		              && fzn_notes_put(&tree_e, record, len, notes.author.policy, &SIGN, &wrote,
		                               NULL) == FZN_NOTES_OK
		              && fzn_notes_received_ops(&seam_f, &OPS, &HASH, frank, &ops_f) == FZN_NOTES_OK
		              && fzn_notes_store_init(&tree_f, &ops_f, &HASH) == FZN_NOTES_OK
		              && fzn_notes_put(&tree_f, record, len, notes.author.policy, &SIGN, &wrote,
		                               NULL) == FZN_NOTES_OK,
		      "fixture: G in erin's tree and in frank's");
		CHECK(ask("list sharer") == FZN_REPLY_OK && !strncmp(detail_of(), "3 0 ", 4u),
		      "three sharers' trees are held");
		snprintf(want, sizeof(want), "%s,contact,carol", carol_hex);
		CHECK(has(want), "carol is named a contact");
		snprintf(want, sizeof(want), "%s,group,@team", erin_hex);
		CHECK(has(want), "erin, no contact, is named by the group that knows her");
		snprintf(want, sizeof(want), "%s,gone,-", frank_hex);
		CHECK(has(want), "and frank, known by neither, by his key alone");
		snprintf(line, sizeof(line), "list shared %s top", erin_hex);
		snprintf(want, sizeof(want), "1 0 %s,", g);
		CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), want, strlen(want)),
		      "erin's tree is read by the key list sharer prints");
		{
			uint8_t key[FZN_NOTE_WRAP_KEY_LEN];

			CHECK(fzn_notes_wrap_get(&notes.store, gid, key) == FZN_NOTES_OK
			              && fzn_notes_wrap_put(&tree_e, gid, key) == FZN_NOTES_OK,
			      "fixture: G's wrap key in erin's tree");
		}
		snprintf(line, sizeof(line), "get shared %s %s", erin_hex, g);
		CHECK(ask(line) == FZN_REPLY_OK && has(" child"), "and its note got");
		CHECK(ask("list sharer 3") == FZN_REPLY_OK && !strcmp(detail_of(), "3 3"),
		      "a page from the end is empty");
		CHECK(ask("list sharer 4") == FZN_REPLY_MALFORMED, "and one past it malformed");
		CHECK(ask_as(FZN_ORIGIN_LOCAL, "list sharer") == FZN_REPLY_DENIED,
		      "another user lists nobody's trees");
		/* THE SAME IN BINARY, sec 2002: a row a sharer, its kind and
		 * name raw, then ok; a group's members alone; a group nobody
		 * holds refused in the verb's words. */
		{
			uint8_t ask_msg[2 + 1 + 8] = { FZN_CMD_NOTES, FZN_NOTES_LOCAL_OP_SHARERS, 0 };
			int kinds = 0;

			n_said = 0;
			CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, ask_msg, 3u, bput, NULL) && n_said == 4u
			              && status_at(3, FZN_STATUS_OK),
			      "the sharers in binary were not three rows and ok");
			for (i = 0; i < 3u && i < n_said; i++) {
				uint8_t copy[FZN_NODE_NOTES_BINARY_MAX];
				situ_msg_t m;
				situ_view_t v, b;

				memcpy(copy, said[i], said_len[i]);
				situ_msg_init(&m, copy, (uint32_t)said_len[i]);
				if (fzn_notes_local_message_view(&m, 0u, (uint32_t)said_len[i], &v) != SITU_OK
				    || fzn_notes_local_message_body_sharer_row_view(v, &b) != SITU_OK)
					continue;
				if (fzn_notes_local_sharer_row_kind_get(b) == 0u && fzn_notes_local_sharer_row_name_len(b) == 5u
				    && !memcmp(fzn_notes_local_sharer_row_name_ptr(b), "carol", 5)
				    && !memcmp(fzn_notes_local_sharer_row_key_ptr(b), carol, 32))
					kinds |= 1;
				if (fzn_notes_local_sharer_row_kind_get(b) == 1u && fzn_notes_local_sharer_row_name_len(b) == 4u
				    && !memcmp(fzn_notes_local_sharer_row_name_ptr(b), "team", 4)
				    && !memcmp(fzn_notes_local_sharer_row_key_ptr(b), erin, 32))
					kinds |= 2;
				if (fzn_notes_local_sharer_row_kind_get(b) == 2u && fzn_notes_local_sharer_row_name_len(b) == 0u
				    && !memcmp(fzn_notes_local_sharer_row_key_ptr(b), frank, 32))
					kinds |= 4;
			}
			CHECK(kinds == 7, "carol, erin and frank were not each their kind in binary");
			ask_msg[2] = 4u;
			memcpy(ask_msg + 3, "team", 4u);
			n_said = 0;
			CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, ask_msg, 7u, bput, NULL) && n_said == 2u
			              && status_at(1, FZN_STATUS_OK),
			      "the group's sharers in binary were not erin alone");
			memcpy(ask_msg + 3, "nobo", 4u);
			n_said = 0;
			CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, ask_msg, 7u, bput, NULL) && n_said == 1u
			              && status_at(0, FZN_STATUS_ERROR),
			      "a group nobody holds was not refused");
			n_said = 0;
			CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_LOCAL, ask_msg, 3u, bput, NULL) && n_said == 1u
			              && status_at(0, FZN_STATUS_DENIED),
			      "another user was not denied the sharers");
		}
	}
}

/* `add import`, sec 440: a Takeout directory, a KNotes calendar, and what
 * either refuses, named. Scratch is named and removed by name. */
/* A MAIL's PARTS, kept in memory as the daemon keeps them in files, sec
 * 1640: named "part0", "part1"... */
static uint8_t *parts_kept[8];
static size_t parts_len[8], parts_n;

static int part_keep(void *ctx, const uint8_t *body, size_t len, char *name, size_t cap, size_t *name_len)
{
	(void)ctx;
	if (parts_n >= 8u || cap < 8u || !(parts_kept[parts_n] = malloc(len ? len : 1u)))
		return 0;
	memcpy(parts_kept[parts_n], body, len);
	parts_len[parts_n] = len;
	*name_len = (size_t)snprintf(name, cap, "part%zu", parts_n++);
	return 1;
}

/* The same, put apart where the import lets it be, sec 2179. */
static fzn_node_notes_t *parts_of;

static int part_keep_apart(void *ctx, const uint8_t *body, size_t len, char *name, size_t cap, size_t *name_len)
{
	if (parts_of->parts_apart) {
		parts_asked_apart++;
		if (parts_not_yet) {
			parts_not_yet--;
			return -1;
		}
	}
	return part_keep(ctx, body, len, name, cap, name_len);
}

/* A part read back slowly, so a page of them runs out of time. */
static int part_fetch(void *ctx, const char *name, size_t name_len, uint8_t *out, size_t cap, size_t *len);

static int part_fetch_slow(void *ctx, const char *name, size_t name_len, uint8_t *out, size_t cap, size_t *len)
{
	const struct timespec nap = { 0, 5000000 };

	(void)nanosleep(&nap, NULL);
	return part_fetch(ctx, name, name_len, out, cap, len);
}

/* THE PARTS LET GO, sec 1645: each name, a space after it. */
static char parts_dropped[512];

static void part_drop(void *ctx, const char *name, size_t name_len)
{
	const size_t at = strlen(parts_dropped);

	(void)ctx;
	if (at + name_len + 2u <= sizeof(parts_dropped)) {
		memcpy(parts_dropped + at, name, name_len);
		parts_dropped[at + name_len] = ' ';
		parts_dropped[at + name_len + 1u] = '\0';
	}
}

static int part_fetch(void *ctx, const char *name, size_t name_len, uint8_t *out, size_t cap, size_t *len)
{
	size_t i;

	(void)ctx;
	if (name_len != 5u || memcmp(name, "part", 4u) || (i = (size_t)(name[4] - '0')) >= parts_n || parts_len[i] > cap)
		return 0;
	memcpy(out, parts_kept[i], parts_len[i]);
	*len = parts_len[i];
	return 1;
}

/* A PURGED NOTE's FILES, sec 1726: an attachment's file let go with it,
 * by its reference in hex -- but not while another note names the file,
 * another attachment or a mail's part. */
static void test_a_purged_note_lets_its_files_go(void)
{
	static char mail[300 * 1024];
	char line[400], a[65], b[65], m[65], mail_path[96];
	uint8_t root[FZN_BLOB_HASH_LEN], id[FZN_TREE_ID_LEN];
	size_t k, len;
	int mfd;

	setup(0);
	for (k = 0; k < sizeof(root); k++)
		root[k] = (uint8_t)strtoul((char[]){ PART_REF[2u * k], PART_REF[2u * k + 1u], 0 }, NULL, 16);
	CHECK(!fzn_node_notes_names_file(&notes, root, NULL), "no note names the file yet");
	snprintf(line, sizeof(line), "add attachment top %s film.mkv", PART_REF);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: an attachment");
	take_id(a);
	snprintf(line, sizeof(line), "add attachment top %s film again", PART_REF);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: a second attachment of the same file");
	take_id(b);
	hex_id(a, id);
	CHECK(fzn_node_notes_names_file(&notes, root, NULL) && fzn_node_notes_names_file(&notes, root, id),
	      "the file named, and past the first attachment still named");
	notes.drop_part = part_drop;
	parts_dropped[0] = '\0';
	snprintf(line, sizeof(line), "set note %s trash", a);
	CHECK(ask(line) == FZN_REPLY_OK && ask("remove note trash") == FZN_REPLY_OK && !parts_dropped[0],
	      "one attachment purged, the other naming the file: kept");
	hex_id(b, id);
	CHECK(!fzn_node_notes_names_file(&notes, root, id), "past the second, nothing names it now");
	/* A MAIL's PART naming the same file keeps it past the attachment. */
	len = (size_t)snprintf(mail, sizeof(mail),
	                       "From: a@example.org\r\nMessage-ID: <purged-part@example.org>\r\n"
	                       "Content-Type: multipart/mixed; boundary=b\r\n\r\n"
	                       "--b\r\nContent-Type: text/plain\r\n\r\nsee the file\r\n"
	                       "--b\r\nContent-Type: application/octet-stream\r\n\r\n");
	memset(mail + len, 'z', 280u * 1024u);
	len += 280u * 1024u;
	len += (size_t)snprintf(mail + len, sizeof(mail) - len, "\r\n--b--\r\n");
	snprintf(mail_path, sizeof(mail_path), "/tmp/fzn-notes-purgedpart-XXXXXX");
	mfd = mkstemp(mail_path);
	CHECK(mfd >= 0 && close(mfd) == 0 && put_file(mail_path, mail, len), "fixture: a mail past a note");
	notes.keep_part = part_keep_ref;
	snprintf(line, sizeof(line), "add import top %s", mail_path);
	CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "1 ", 2u), "fixture: the mail imported");
	notes.keep_part = NULL;
	CHECK(unlink(mail_path) == 0, "cleanup: the mail");
	CHECK(fzn_node_notes_names_file(&notes, root, id), "the mail's part names the file past the attachment");
	snprintf(line, sizeof(line), "set note %s trash", b);
	CHECK(ask(line) == FZN_REPLY_OK && ask("remove note trash") == FZN_REPLY_OK && !parts_dropped[0],
	      "the second attachment purged, the mail naming the file: kept");
	CHECK(ask("list note top") == FZN_REPLY_OK && !strncmp(detail_of(), "1 0 ", 4u) && strlen(detail_of()) > 68u,
	      "fixture: the mail alone listed");
	snprintf(m, sizeof(m), "%.64s", detail_of() + 4);
	snprintf(line, sizeof(line), "set note %s trash", m);
	CHECK(ask(line) == FZN_REPLY_OK && ask("remove note trash") == FZN_REPLY_OK
	              && !strcmp(parts_dropped, PART_REF " "),
	      "the last note naming it purged: the file let go, by its reference");
	CHECK(!fzn_node_notes_names_file(&notes, root, NULL), "and no note names it");
	/* AN ATTACHMENT ALONE, its file let go by its reference as it is purged. */
	parts_dropped[0] = '\0';
	snprintf(line, sizeof(line), "add attachment top %s film.mkv", PART_REF);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: an attachment alone");
	take_id(a);
	snprintf(line, sizeof(line), "set note %s trash", a);
	CHECK(ask(line) == FZN_REPLY_OK && ask("remove note trash") == FZN_REPLY_OK
	              && !strcmp(parts_dropped, PART_REF " "),
	      "an attachment purged alone lets its file go, by its reference");
	notes.drop_part = NULL;
}

static int put_file(const char *path, const char *text, size_t len)
{
	FILE *f = fopen(path, "wb");
	int ok = f && fwrite(text, 1u, len, f) == len;

	if (f)
		ok = (fclose(f) == 0) && ok;
	return ok;
}

/* WHAT THE ALARM QUEUE TOLD, sec 1632. */
struct alarms_told {
	size_t count;
	int64_t fire[8];
	uint8_t id[8][FZN_TREE_ID_LEN];
};

static void alarm_told(void *ctx, const uint8_t id[FZN_TREE_ID_LEN], int64_t fire, size_t which)
{
	struct alarms_told *t = ctx;

	(void)which;
	if (t->count < 8u) {
		t->fire[t->count] = fire;
		memcpy(t->id[t->count], id, FZN_TREE_ID_LEN);
	}
	t->count++;
}

/* AN ADDRESS BOOK, sec 1621: a vCard file imported as PERSON entries, a 2.1
 * card among them (sec 1622), a second import writing nothing, two people
 * of one name both kept, and an entry found by its mail address as a
 * person. */
/* A CLOCK THAT STANDS STILL: marks of one mail in one millisecond, sec 1693. */
static uint64_t frozen_ms(void)
{
	return 1733400000000ull;
}

static void test_import_vcard(void)
{
	static const char vcf[] = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Anna Svensson\r\n"
	                          "EMAIL;TYPE=work:anna@example.org\r\nCATEGORIES:friends\r\nEND:VCARD\r\n"
	                          "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Erik Berg\r\nTEL:+46 8 555 0199\r\nEND:VCARD\r\n"
	                          "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Erik Berg\r\nTEL:+46 70 555 0123\r\nEND:VCARD\r\n"
	                          "BEGIN:VCARD\r\nVERSION:2.1\r\nFN:Old\r\nTEL;CELL:1\r\nEND:VCARD\r\n";
	static fzn_search_hit_t hits[FZN_SEARCH_K_MAX];
	fzn_search_store_t store = { "notes", fzn_node_notes_search, &notes, 0 };
	fzn_search_query_t q;
	char path[96], folder[65], line[256];
	size_t count = 0;
	int more = 0, fd;

	setup(0);
	snprintf(path, sizeof(path), "/tmp/fzn-notes-vcf-XXXXXX");
	fd = mkstemp(path);
	CHECK(fd >= 0 && close(fd) == 0 && put_file(path, vcf, sizeof(vcf) - 1u), "fixture: an address book");
	CHECK(ask("add folder top People") == FZN_REPLY_OK, "fixture: a folder to import into");
	take_id(folder);
	snprintf(line, sizeof(line), "add import %s %s", folder, path);
	CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "4 0 0 0 0 0 0 0"),
	      "four cards imported, a 2.1 card among them (sec 1622), none counted undated");
	CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "0 4 0 0 0 0 0 0"),
	      "a second import recognises all four -- the two Eriks apart -- and writes nothing");
	snprintf(line, sizeof(line), "list note %s", folder);
	CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "4 0", 3u) && has(",5,0,1,0,Anna%20Svensson,friends")
	              && has(",5,0,1,0,Erik%20Berg,") && has(",5,0,1,0,Old,"),
	      "the four are in the folder, of type 5, by their names, with the category");
	CHECK(fzn_search_query_init(&q, "anna@example.org", 16u, 10u)
	              && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 1u
	              && hits[0].n_facets >= 2u && !strcmp(hits[0].facets[0].dim, "kind")
	              && !strcmp(hits[0].facets[0].value, "person") && !strcmp(hits[0].facets[1].value, "friends"),
	      "an entry is found by its mail address, a person with its category");
	CHECK(fzn_search_query_init(&q, "0199", 4u, 10u)
	              && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 1u,
	      "and by a part of its phone number");
	/* OUT AGAIN AS vCard, sec 1623: `get note ID vcard`, its CRLFs escaped. */
	{
		char anna[65], vline[256];
		size_t k;

		for (k = 0; k < 32u && count; k++)
			snprintf(anna + 2u * k, 3u, "%02x", hits[0].key[k]);
		CHECK(fzn_search_query_init(&q, "anna", 4u, 10u)
		              && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 1u,
		      "fixture: Anna's entry");
		for (k = 0; k < 32u && count; k++)
			snprintf(anna + 2u * k, 3u, "%02x", hits[0].key[k]);
		snprintf(vline, sizeof(vline), "get note %s vcard", anna);
		CHECK(ask(vline) == FZN_REPLY_OK && has("109 0 BEGIN:VCARD%0d%0aVERSION:4.0%0d%0aFN:Anna%20Svensson")
		              && has("EMAIL;TYPE=work:anna@example.org") && has("CATEGORIES:friends") && has("END:VCARD"),
		      "an entry is written out whole as vCard 4.0");
		snprintf(vline, sizeof(vline), "get note %s vcard", folder);
		CHECK(ask(vline) == FZN_REPLY_ERROR, "a folder is no address-book entry");
		/* THE FOLDER AS ONE .vcf, sec 1656: every entry, read back as the
		 * four held already. */
		{
			static char book[4096];
			char book_path[96];
			const char *c;
			size_t got = 0, cards = 0;
			FILE *f;

			snprintf(book_path, sizeof(book_path), "/tmp/fzn-notes-book-%ld.vcf", (long)getpid());
			snprintf(vline, sizeof(vline), "get note %s vcf %s", folder, book_path);
			CHECK(ask(vline) == FZN_REPLY_OK && !strncmp(detail_of(), "4 0 ", 4u)
			              && (f = fopen(book_path, "rb")) != NULL
			              && (got = fread(book, 1u, sizeof(book) - 1u, f), fclose(f) == 0)
			              && (size_t)atol(detail_of() + 4) == got,
			      "the folder's four entries written as one .vcf, its size said");
			book[got] = '\0';
			for (c = book; (c = strstr(c, "BEGIN:VCARD\r\nVERSION:4.0\r\n")) != NULL; c++)
				cards++;
			CHECK(cards == 4u && strstr(book, "FN:Anna Svensson") && strstr(book, "TEL:+46 70 555 0123"),
			      "each a vCard 4.0");
			snprintf(vline, sizeof(vline), "add import %s %s", folder, book_path);
			CHECK(ask(vline) == FZN_REPLY_OK && !strcmp(detail_of(), "0 4 0 0 0 0 0 0"),
			      "and it reads back as the four held already");
			CHECK(unlink(book_path) == 0, "cleanup: the .vcf");
		}
		/* THE ADDRESS BOOK AS A LIST, sec 1646: every entry by name, its
		 * email and phone; a page; a trashed entry left out. */
		{
			const char *a, *e, *o;

			CHECK(ask("list people") == FZN_REPLY_OK && !strncmp(detail_of(), "4 0 ", 4u)
			              && (a = strstr(detail_of(), ",anna@example.org,,Anna%20Svensson")) != NULL
			              && (e = strstr(detail_of(), ",,+46%208%20555%200199,Erik%20Berg")) != NULL
			              && (o = strstr(detail_of(), ",,1,Old")) != NULL && a < e && e < o
			              && strstr(detail_of(), ",,+46%2070%20555%200123,Erik%20Berg") != NULL,
			      "the four listed by name, each with its email or phone");
			CHECK(ask("list people 3") == FZN_REPLY_OK && !strncmp(detail_of(), "4 3 ", 4u) && has(",Old")
			              && !has("Erik"),
			      "a page from the fourth");
			CHECK(ask("list people x") == FZN_REPLY_MALFORMED && ask("list people 5") == FZN_REPLY_MALFORMED,
			      "an index that is no number, or past the last, refused");
			/* THE BOOK WHOLE IN BINARY, sec 2007: from the second, every
			 * entry left in one answer, as the pages list them. */
			{
				const uint8_t whole[6] = { FZN_CMD_NOTES, FZN_NOTES_LOCAL_OP_PEOPLE, 0, 0, 0, 1 },
				              past[6] = { FZN_CMD_NOTES, FZN_NOTES_LOCAL_OP_PEOPLE, 0, 0, 0, 5 };

				n_said = 0;
				CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, whole, sizeof(whole), bput, NULL)
				              && n_said == 4u && book_row_is(0, FZN_NOTES_LOCAL_OP_PERSON_ROW, "Erik Berg")
				              && book_row_is(2, FZN_NOTES_LOCAL_OP_PERSON_ROW, "Old")
				              && status_at(3, FZN_STATUS_OK),
				      "the address book from the second was not every entry left, then ok");
				n_said = 0;
				CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, past, sizeof(past), bput, NULL)
				              && n_said == 1u && status_at(0, FZN_STATUS_ERROR),
				      "the address book past its last entry was not refused");
			}
			snprintf(vline, sizeof(vline), "set note %s trash", anna);
			CHECK(ask(vline) == FZN_REPLY_OK && ask("list people") == FZN_REPLY_OK
			              && !strncmp(detail_of(), "3 0 ", 4u) && !has("Anna"),
			      "a trashed entry is not listed");
			/* TWO ENTRIES FOR ONE PERSON MADE ONE, sec 1687: the two Erik
			 * Bergs, a phone each. */
			{
				char erik[65] = "", other[65] = "";
				const char *one, *two;

				if (ask("list people") == FZN_REPLY_OK
				    && (one = strstr(detail_of(), ",,+46%208%20555%200199,Erik%20Berg")) != NULL
				    && (two = strstr(detail_of(), ",,+46%2070%20555%200123,Erik%20Berg")) != NULL
				    && one - detail_of() >= 64 && two - detail_of() >= 64) {
					memcpy(erik, one - 64, 64u);
					memcpy(other, two - 64, 64u);
				}
				CHECK(erik[0] && other[0], "fixture: the two Erik Bergs' ids");
				snprintf(vline, sizeof(vline), "set note %s merge %s", erik, erik);
				CHECK(ask(vline) == FZN_REPLY_ERROR, "an entry merged with itself refused");
				snprintf(vline, sizeof(vline), "set note %s merge %s", erik, folder);
				CHECK(ask(vline) == FZN_REPLY_ERROR && strstr(detail_of(), "not an address-book entry"),
				      "a folder is no entry to merge");
				snprintf(vline, sizeof(vline), "set note %s merge %s", erik, other);
				CHECK(ask(vline) == FZN_REPLY_OK && ask("list people") == FZN_REPLY_OK
				              && !strncmp(detail_of(), "2 0 ", 4u) && has("Erik%20Berg") && !has(other),
				      "merged: one Erik Berg listed");
				snprintf(vline, sizeof(vline), "get note %s vcard", erik);
				CHECK(ask(vline) == FZN_REPLY_OK && has("+46%208%20555%200199") && has("+46%2070%20555%200123"),
				      "holding both phones");
				snprintf(vline, sizeof(vline), "get note %s", other);
				CHECK(ask(vline) == FZN_REPLY_OK, "the other kept, trashed, to be taken back");
				snprintf(vline, sizeof(vline), "set note %s merge", erik);
				CHECK(ask(vline) == FZN_REPLY_MALFORMED, "a merge with no other refused");
			}
		}
	}
	/* A CALENDAR, sec 1626: its events imported into the same folder, a
	 * second import writing nothing, one out again as iCalendar, and found
	 * by its place as an event. */
	{
		static const char ics[] = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
		                          "BEGIN:VEVENT\r\nDTSTART;TZID=Europe/Stockholm:20250310T090000\r\n"
		                          "SUMMARY:Planning\r\nLOCATION:Room Tegner\r\nEND:VEVENT\r\n"
		                          "BEGIN:VEVENT\r\nSUMMARY:No start\r\nEND:VEVENT\r\n"
		                          "BEGIN:VJOURNAL\r\nSUMMARY:A journal\r\nEND:VJOURNAL\r\n"
		                          "BEGIN:VTODO\r\nSUMMARY:Laundry\r\nDESCRIPTION:whites first\r\nEND:VTODO\r\n"
		                          "END:VCALENDAR\r\n";
		char cal[96], eline[256], ev[65];
		size_t k;
		int efd;

		snprintf(cal, sizeof(cal), "/tmp/fzn-notes-ics-XXXXXX");
		efd = mkstemp(cal);
		CHECK(efd >= 0 && close(efd) == 0 && put_file(cal, ics, sizeof(ics) - 1u), "fixture: a calendar");
		snprintf(eline, sizeof(eline), "add import %s %s", folder, cal);
		CHECK(ask(eline) == FZN_REPLY_OK && !strncmp(detail_of(), "3 0 1 1 0 0 0 0", 15u),
		      "its event, its task (sec 1629) and its journal imported, the journal undated, the event with no "
		      "start refused");
		CHECK(ask(eline) == FZN_REPLY_OK && !strncmp(detail_of(), "1 2 1 1 0 0 0 0", 15u),
		      "again: the event and the task recognised by their fields, the undated journal imported again as "
		      "sec 440 has it");
		CHECK(fzn_search_query_init(&q, "whites", 6u, 10u)
		              && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 1u
		              && hits[0].n_facets >= 1u && !strcmp(hits[0].facets[0].value, "task"),
		      "the task is found by its words, as a task");
		{
			char tk[65], tline[160];

			for (k = 0; k < 32u && count; k++)
				snprintf(tk + 2u * k, 3u, "%02x", hits[0].key[k]);
			snprintf(tline, sizeof(tline), "get note %s ical", tk);
			CHECK(ask(tline) == FZN_REPLY_OK && has("BEGIN:VTODO%0d%0aSUMMARY:Laundry"), "and written out as a VTODO");
		}
		CHECK(fzn_search_query_init(&q, "tegner", 6u, 10u)
		              && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 1u
		              && hits[0].n_facets >= 1u && !strcmp(hits[0].facets[0].value, "event"),
		      "the event is found by its place, as an event");
		CHECK(count == 1u && hits[0].n_facets >= 2u && !strcmp(hits[0].facets[1].dim, "month")
		              && !strcmp(hits[0].facets[1].value, "2025-03"),
		      "with its month, as written (sec 1649)");
		CHECK(fzn_search_query_init(&q, "whites", 6u, 10u)
		              && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 1u
		              && hits[0].n_facets >= 2u && !strcmp(hits[0].facets[0].value, "task")
		              && !strcmp(hits[0].facets[1].dim, "status") && !strcmp(hits[0].facets[1].value, "open"),
		      "a task is found with its status, open (sec 1649)");
		CHECK(fzn_search_query_init(&q, "tegner", 6u, 10u)
		              && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 1u,
		      "fixture: the event again");
		for (k = 0; k < 32u && count; k++)
			snprintf(ev + 2u * k, 3u, "%02x", hits[0].key[k]);
		snprintf(eline, sizeof(eline), "get note %s ical", ev);
		CHECK(ask(eline) == FZN_REPLY_OK && has("BEGIN:VEVENT%0d%0aSUMMARY:Planning")
		              && has("DTSTART;TZID=Europe/Stockholm:20250310T090000"),
		      "and written out as a VEVENT");
		snprintf(eline, sizeof(eline), "get note %s vcard", ev);
		CHECK(ask(eline) == FZN_REPLY_ERROR, "an event is no address-book entry");
		/* THE FOLDER AS ONE .ics, sec 1656: one VCALENDAR of its event and
		 * its task, read back as the two held already; its journal a note,
		 * and its address-book entries no part of it. */
		{
			static char cal_out[8192];
			char cal_path[96];
			size_t got = 0;
			FILE *f;

			snprintf(cal_path, sizeof(cal_path), "/tmp/fzn-notes-cal-%ld.ics", (long)getpid());
			snprintf(eline, sizeof(eline), "get note %s ics %s", folder, cal_path);
			CHECK(ask(eline) == FZN_REPLY_OK && !strncmp(detail_of(), "2 0 ", 4u)
			              && (f = fopen(cal_path, "rb")) != NULL
			              && (got = fread(cal_out, 1u, sizeof(cal_out) - 1u, f), fclose(f) == 0)
			              && (size_t)atol(detail_of() + 4) == got,
			      "the folder's event and task written as one .ics, its size said");
			cal_out[got] = '\0';
			CHECK(!strncmp(cal_out, "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n", 30u) && got > 15u
			              && !strcmp(cal_out + got - 15u, "END:VCALENDAR\r\n") && strstr(cal_out, "SUMMARY:Planning")
			              && strstr(cal_out, "BEGIN:VTODO\r\nSUMMARY:Laundry") && !strstr(cal_out, "VCARD")
			              && !strstr(cal_out, "journal"),
			      "one VCALENDAR, its VEVENT and its VTODO, nothing else");
			snprintf(eline, sizeof(eline), "add import %s %s", folder, cal_path);
			CHECK(ask(eline) == FZN_REPLY_OK && !strncmp(detail_of(), "0 2 0 0 0 0 0 0", 15u),
			      "and it reads back as the two held already");
			snprintf(eline, sizeof(eline), "get note %s ics %s", ev, cal_path);
			CHECK(ask(eline) == FZN_REPLY_ERROR && has("not a folder"), "an event is no folder");
			/* A PAGE AT A TIME, sec 1657: the VCALENDAR opened by the first
			 * page and closed by the last. */
			{
				static char paged[8192];
				size_t paged_len = 0;

				notes.import_batch = 1u;
				snprintf(eline, sizeof(eline), "get note %s ics %s", folder, cal_path);
				CHECK(ask(eline) == FZN_REPLY_OK && !strcmp(detail_of() + strlen(detail_of()) - 2u, " 1"),
				      "a calendar's first page");
				snprintf(eline, sizeof(eline), "get note %s ics 1 %s", folder, cal_path);
				CHECK(ask(eline) == FZN_REPLY_OK && !strcmp(detail_of() + strlen(detail_of()) - 2u, " 0"),
				      "and its last");
				CHECK((f = fopen(cal_path, "rb")) != NULL
				              && (paged_len = fread(paged, 1u, sizeof(paged), f), fclose(f) == 0) && paged_len == got
				              && !memcmp(paged, cal_out, got),
				      "one VCALENDAR across the pages, as written at once");
				/* WHAT THE FIRST PAGE SAW IS WHAT IS WRITTEN, sec 2184: the
				 * event trashed between two pages, so that a folder read again
				 * holds one fewer than the next page begins at. */
				snprintf(eline, sizeof(eline), "get note %s ics %s", folder, cal_path);
				CHECK(ask(eline) == FZN_REPLY_OK && !strcmp(detail_of() + strlen(detail_of()) - 2u, " 1"),
				      "a calendar's first page, before one is trashed");
				snprintf(eline, sizeof(eline), "set note %s trash", ev);
				CHECK(ask(eline) == FZN_REPLY_OK, "fixture: the event trashed between two pages");
				snprintf(eline, sizeof(eline), "get note %s vcf 1 %s", folder, cal_path);
				CHECK(ask(eline) == FZN_REPLY_ERROR && has("begin it again"), "another format's page added to a calendar");
				snprintf(eline, sizeof(eline), "get note %s ics 2 %s", folder, cal_path);
				CHECK(ask(eline) == FZN_REPLY_ERROR && has("begin it again"), "a page was passed over");
				snprintf(eline, sizeof(eline), "get note %s ics 1 %s", folder, cal_path);
				CHECK(ask(eline) == FZN_REPLY_OK && !strcmp(detail_of() + strlen(detail_of()) - 2u, " 0"),
				      "the last page of a folder that shrank between two was refused");
				CHECK(ask(eline) == FZN_REPLY_ERROR && has("begin it again"), "a page asked twice was added twice");
				CHECK((f = fopen(cal_path, "rb")) != NULL
				              && (paged_len = fread(paged, 1u, sizeof(paged), f), fclose(f) == 0) && paged_len == got
				              && !memcmp(paged, cal_out, got),
				      "one trashed between two pages left another out, or the calendar without its end");
				snprintf(eline, sizeof(eline), "set note %s untrash", ev);
				CHECK(ask(eline) == FZN_REPLY_OK, "fixture: the event back");
				notes.import_batch = 0u;
			}
			/* THE FOLDER WRITTEN OUT IN BINARY, sec 1957: `written`, its
			 * numbers the verb's, then ok. */
			{
				uint8_t wmsg[2u + 32u + 1u + 8u + 2u + 96u] = { FZN_CMD_NOTES, FZN_NOTES_LOCAL_OP_WRITE_OUT };
				const size_t path_len = strlen(cal_path);
				uint64_t bytes = 0;
				size_t b;

				for (b = 0; b < FZN_TREE_ID_LEN; b++) {
					unsigned byte = 0;

					(void)sscanf(folder + 2u * b, "%2x", &byte);
					wmsg[2 + b] = (uint8_t)byte;
				}
				wmsg[34] = 5u;
				memset(wmsg + 35, 0, 8u);
				wmsg[43] = (uint8_t)(path_len >> 8);
				wmsg[44] = (uint8_t)path_len;
				memcpy(wmsg + 45, cal_path, path_len);
				n_said = 0;
				CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, wmsg, 45u + path_len, bput, NULL)
				              && n_said == 2u && status_at(1, FZN_STATUS_OK) && said_len[0] == 34u
				              && said[0][1] == 0x9a,
				      "a folder written out in binary was not a row, then ok");
				for (b = 0; b < 8u; b++)
					bytes = (bytes << 8) | said[0][2 + b];
				CHECK(bytes == got && said[0][17] == 2u && said[0][25] == 0u && said[0][33] == 0u,
				      "and the row did not say the two notes and the bytes the verb wrote");
				wmsg[34] = 1u;
				n_said = 0;
				CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, wmsg, 45u + path_len, bput, NULL)
				              && n_said == 1u && status_at(0, FZN_STATUS_ERROR),
				      "a folder's part written out was not refused in the verb's words");
			}
			CHECK(unlink(cal_path) == 0, "cleanup: the .ics");
		}
		CHECK(unlink(cal) == 0, "cleanup: the calendar");
	}
	/* ONE UID, ONE ITEM, sec 1659: a later revision of a held event or
	 * entry written over it, an equal or older one left as held -- a local
	 * edit kept -- and another UID a new item. */
	{
		static const char v0[] = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:m1@example.org\r\nSEQUENCE:0\r\n"
		                         "DTSTART:20250401T100000Z\r\nSUMMARY:Review\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
		static const char v1[] = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:m1@example.org\r\nSEQUENCE:1\r\n"
		                         "DTSTART:20250402T100000Z\r\nSUMMARY:Review moved\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
		static const char v1_stamped[] = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:m1@example.org\r\nSEQUENCE:1\r\n"
		                                 "LAST-MODIFIED:20250305T080000Z\r\nDTSTART:20250409T100000Z\r\n"
		                                 "SUMMARY:Review unproven\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
		static const char v2[] = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:m1@example.org\r\nSEQUENCE:2\r\n"
		                         "LAST-MODIFIED:20250305T080000Z\r\nDTSTART:20250403T100000Z\r\n"
		                         "SUMMARY:Review again\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
		static const char v2_later[] = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:m1@example.org\r\nSEQUENCE:2\r\n"
		                               "LAST-MODIFIED:20250306T080000Z\r\nDTSTART:20250404T100000Z\r\n"
		                               "SUMMARY:Review last\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
		static const char v2_same[] = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:m1@example.org\r\nSEQUENCE:2\r\n"
		                              "LAST-MODIFIED:20250306T080000Z\r\nDTSTART:20250409T100000Z\r\n"
		                              "SUMMARY:Review elsewhere\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
		static const char other[] = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:m2@example.org\r\nSEQUENCE:0\r\n"
		                            "DTSTART:20250401T100000Z\r\nSUMMARY:Review\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
		static const char c0[] = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:urn:uuid:c1\r\nREV:2025-01-01T00:00:00Z\r\n"
		                         "FN:Lena Holm\r\nTEL:+46 8 555 0100\r\nEND:VCARD\r\n";
		static const char c1[] = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:urn:uuid:c1\r\nREV:20250201T000000Z\r\n"
		                         "FN:Lena Holm\r\nTEL:+46 8 555 0111\r\nEND:VCARD\r\n";
		static const char c_bare[] = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:urn:uuid:c1\r\n"
		                             "FN:Lena Holm\r\nTEL:+46 8 555 0122\r\nEND:VCARD\r\n";
		const struct {
			const char *text;
			size_t len;
			const char *suffix, *counts, *what;
		} steps[] = {
			{ v0, sizeof(v0) - 1u, "ics", "1 0 0 0 0 0 0 0", "an event with a UID imported" },
			{ v0, sizeof(v0) - 1u, "ics", "0 1 0 0 0 0 0 0", "the same again: held already" },
			{ v1, sizeof(v1) - 1u, "ics", "0 0 0 0 0 0 1 0", "a higher SEQUENCE written over the held one" },
			{ v0, sizeof(v0) - 1u, "ics", "0 1 0 0 0 0 0 0", "the older again: the held one left as it is" },
			{ v1_stamped, sizeof(v1_stamped) - 1u, "ics", "0 1 0 0 0 0 0 0",
			  "the same SEQUENCE, a LAST-MODIFIED the held one lacks: not shown later, held" },
			{ v2, sizeof(v2) - 1u, "ics", "0 0 0 0 0 0 1 0", "SEQUENCE 2 over it" },
			{ v2_later, sizeof(v2_later) - 1u, "ics", "0 0 0 0 0 0 1 0",
			  "the same SEQUENCE, a later LAST-MODIFIED: over it" },
			{ v2_same, sizeof(v2_same) - 1u, "ics", "0 1 0 0 0 0 0 0",
			  "the same SEQUENCE and LAST-MODIFIED, other fields: the held one, edits kept" },
			{ other, sizeof(other) - 1u, "ics", "1 0 0 0 0 0 0 0", "another UID, one title: a new event" },
			{ c0, sizeof(c0) - 1u, "vcf", "1 0 0 0 0 0 0 0", "an entry with a UID and a REV imported" },
			{ c1, sizeof(c1) - 1u, "vcf", "0 0 0 0 0 0 1 0", "a later REV, written another way, over it" },
			{ c_bare, sizeof(c_bare) - 1u, "vcf", "0 1 0 0 0 0 0 0", "no REV: not later, the held one kept" },
		};
		char rev_folder[65], rline[256], rpath[96], rid[65];
		size_t s, k;
		const char *a;

		CHECK(ask("add folder top Revisions") == FZN_REPLY_OK, "fixture: a folder for revisions");
		take_id(rev_folder);
		for (s = 0; s < sizeof(steps) / sizeof(steps[0]); s++) {
			const char *want = steps[s].counts;

			snprintf(rpath, sizeof(rpath), "/tmp/fzn-notes-rev-%ld-%zu.%s", (long)getpid(), s, steps[s].suffix);
			snprintf(rline, sizeof(rline), "add import %s %s", rev_folder, rpath);
			CHECK(put_file(rpath, steps[s].text, steps[s].len) && ask(rline) == FZN_REPLY_OK
			              && !strcmp(detail_of(), want),
			      steps[s].what);
			if (strcmp(detail_of(), want))
				fprintf(stderr, "  step %zu answered %s\n", s, detail_of());
			CHECK(unlink(rpath) == 0, "cleanup: a revision");
			if (s == 2u) {
				snprintf(rline, sizeof(rline), "list note %s", rev_folder);
				CHECK(ask(rline) == FZN_REPLY_OK && !strncmp(detail_of(), "1 0", 3u) && has("Review%20moved")
				              && !has(",Review,") && !has(",Review "),
				      "one event, its new title");
				a = strstr(detail_of(), " ");
				a = a ? strstr(a + 1, " ") : NULL;
				for (k = 0; a && k < 64u; k++)
					rid[k] = a[1 + k];
				rid[64] = '\0';
				snprintf(rline, sizeof(rline), "get note %s ical", rid);
				CHECK(ask(rline) == FZN_REPLY_OK && has("DTSTART:20250402T100000Z") && has("SEQUENCE:1"),
				      "its new start and SEQUENCE");
			}
		}
		snprintf(rline, sizeof(rline), "get note %s ical", rid);
		CHECK(ask(rline) == FZN_REPLY_OK && has("DTSTART:20250404T100000Z") && has("SUMMARY:Review%20last")
		              && has("SEQUENCE:2"),
		      "the event the latest revision: no older, equal or unproven one replaced it");
		snprintf(rline, sizeof(rline), "list history %s", rid);
		CHECK(ask(rline) == FZN_REPLY_OK && !strncmp(detail_of(), "3 0 ", 4u) && has(",here,Review ")
		              && has(",here,Review%20moved ") && has(",here,Review%20again"),
		      "each revision written over kept in the event's history (sec 581)");
		snprintf(rline, sizeof(rline), "list note %s", rev_folder);
		CHECK(ask(rline) == FZN_REPLY_OK && !strncmp(detail_of(), "3 0", 3u),
		      "two events and one entry: no copy of either UID");
		CHECK(fzn_search_query_init(&q, "0111", 4u, 10u)
		              && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 1u,
		      "the entry carries the later REV's number");
		/* A SERIES AND ONE OCCURRENCE MOVED OUT OF IT share a UID and are
		 * two items, the RECURRENCE-ID telling them apart; a later
		 * revision of the occurrence replaces it alone. */
		{
			static const char series[] =
			        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:s1@example.org\r\nDTSTART:20250501T090000Z\r\n"
			        "RRULE:FREQ=WEEKLY;COUNT=4\r\nSUMMARY:Standup\r\nEND:VEVENT\r\n"
			        "BEGIN:VEVENT\r\nUID:s1@example.org\r\nRECURRENCE-ID:20250508T090000Z\r\nSEQUENCE:1\r\n"
			        "DTSTART:20250508T100000Z\r\nSUMMARY:Standup late\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
			static const char moved[] =
			        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:s1@example.org\r\nRECURRENCE-ID:20250508T090000Z\r\n"
			        "SEQUENCE:2\r\nDTSTART:20250508T110000Z\r\nSUMMARY:Standup later\r\nEND:VEVENT\r\n"
			        "END:VCALENDAR\r\n";

			snprintf(rpath, sizeof(rpath), "/tmp/fzn-notes-rev-%ld-series.ics", (long)getpid());
			snprintf(rline, sizeof(rline), "add import %s %s", rev_folder, rpath);
			CHECK(put_file(rpath, series, sizeof(series) - 1u) && ask(rline) == FZN_REPLY_OK
			              && !strcmp(detail_of(), "2 0 0 0 0 0 0 0"),
			      "a series and its moved occurrence imported as two events");
			CHECK(ask(rline) == FZN_REPLY_OK && !strcmp(detail_of(), "0 2 0 0 0 0 0 0"),
			      "and again, both held");
			CHECK(put_file(rpath, moved, sizeof(moved) - 1u) && ask(rline) == FZN_REPLY_OK
			              && !strcmp(detail_of(), "0 0 0 0 0 0 1 0"),
			      "the occurrence's later revision replaces it");
			snprintf(rline, sizeof(rline), "list note %s", rev_folder);
			CHECK(ask(rline) == FZN_REPLY_OK && !strncmp(detail_of(), "5 0", 3u) && has(",Standup")
			              && has(",Standup%20later") && !has(",Standup%20late "),
			      "the series as it was, beside its occurrence moved again");
			/* THE AGENDA, sec 1660: the series' second week stands
			 * moved, at 11:00 rather than 09:00, once. */
			CHECK(ask("list agenda 1746057600 1748736000") == FZN_REPLY_OK && !strncmp(detail_of(), "4 0 ", 4u)
			              && has("1746694800,") == 0 && has("1746702000,") && has(",Standup%20later")
			              && has("1746090000,") && has("1747299600,") && has("1747904400,"),
			      "a moved occurrence stands in for its series' own, which is not listed (sec 1660)");
			/* CALLED OFF, sec 1661: the moved week's cancellation, a later
			 * revision of it, still listed in its place, flagged. */
			{
				static const char off[] =
				        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:s1@example.org\r\n"
				        "RECURRENCE-ID:20250508T090000Z\r\nSEQUENCE:3\r\nSTATUS:CANCELLED\r\n"
				        "DTSTART:20250508T110000Z\r\nSUMMARY:Standup later\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

				snprintf(rline, sizeof(rline), "add import %s %s", rev_folder, rpath);
				CHECK(put_file(rpath, off, sizeof(off) - 1u) && ask(rline) == FZN_REPLY_OK
				              && !strcmp(detail_of(), "0 0 0 0 0 0 1 0"),
				      "the moved week's cancellation replaces it");
				CHECK(ask("list agenda 1746057600 1748736000") == FZN_REPLY_OK
				              && !strncmp(detail_of(), "4 0 ", 4u) && has(" 1746702000,1746702000,2,6,")
				              && has(" 1746090000,1746090000,0,6,") && !has("1746694800,"),
				      "and listed as cancelled in its place, the series' own week still out (sec 1661)");
			}
			/* A MOVED OCCURRENCE SKIPPED, sec 1670: the series' own week
			 * left out by an EXDATE, so it does not come back, and the
			 * moved one trashed. */
			{
				char moved_id[65], sline[160];
				const char *row;

				CHECK(ask("list agenda 1746057600 1748736000") == FZN_REPLY_OK
				              && (row = strstr(detail_of(), " 1746702000,1746702000,2,6,")) != NULL,
				      "fixture: the moved week's row");
				memset(moved_id, '0', 64u);
				moved_id[64] = '\0';
				if (row && strlen(row) >= 27u + 64u)
					memcpy(moved_id, row + 27, 64u);
				snprintf(sline, sizeof(sline), "set note %s skip 1746694800", moved_id);
				CHECK(ask(sline) == FZN_REPLY_ERROR && strstr(detail_of(), "no occurrence"),
				      "a moved occurrence skipped by its series' start, not its own, refused");
				snprintf(sline, sizeof(sline), "set note %s skip 1746702000", moved_id);
				CHECK(ask(sline) == FZN_REPLY_OK && ask("list agenda 1746057600 1748736000") == FZN_REPLY_OK
				              && !strncmp(detail_of(), "3 0 ", 4u) && !has("1746702000,") && !has("1746694800,")
				              && has("1746090000,") && has("1747299600,"),
				      "the moved week skipped: gone, and the series' own week not back");
				snprintf(sline, sizeof(sline), "set note %s untrash", moved_id);
				CHECK(ask(sline) == FZN_REPLY_OK, "fixture: the moved week back from the trash");
				CHECK(ask("list agenda 1746057600 1748736000") == FZN_REPLY_OK && !strncmp(detail_of(), "4 0 ", 4u)
				              && has(" 1746702000,") && !has("1746694800,"),
				      "back from the trash it stands again, the series' own week still out by its EXDATE");
			}
			/* THE OCCURRENCE FIRST: a series arriving after its moved
			 * occurrence is a new item, not a revision of the one held. */
			{
				static const char alone[] =
				        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:s2@example.org\r\n"
				        "RECURRENCE-ID:20240508T090000Z\r\nSEQUENCE:1\r\nDTSTART:20240508T100000Z\r\n"
				        "SUMMARY:Retro late\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
				static const char after[] =
				        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:s2@example.org\r\nSEQUENCE:2\r\n"
				        "DTSTART:20240501T090000Z\r\nRRULE:FREQ=WEEKLY;COUNT=2\r\nSUMMARY:Retro\r\n"
				        "END:VEVENT\r\nEND:VCALENDAR\r\n";

				snprintf(rline, sizeof(rline), "add import %s %s", rev_folder, rpath);
				CHECK(put_file(rpath, alone, sizeof(alone) - 1u) && ask(rline) == FZN_REPLY_OK
				              && !strcmp(detail_of(), "1 0 0 0 0 0 0 0"),
				      "a moved occurrence imported before its series");
				CHECK(put_file(rpath, after, sizeof(after) - 1u) && ask(rline) == FZN_REPLY_OK
				              && !strcmp(detail_of(), "1 0 0 0 0 0 0 0"),
				      "its series, a later SEQUENCE, imported beside it, not over it");
				snprintf(rline, sizeof(rline), "list note %s", rev_folder);
				CHECK(ask(rline) == FZN_REPLY_OK && !strncmp(detail_of(), "7 0", 3u) && has(",Retro%20late")
				              && has(",Retro"),
				      "both held");
			}
			CHECK(unlink(rpath) == 0, "cleanup: the series");
		}
	}
	/* A NEW TASK, sec 1629: `add task`, with no fields, out as a VTODO. */
	{
		char made[65], tline[160];

		snprintf(tline, sizeof(tline), "add task %s Taxes", folder);
		CHECK(ask(tline) == FZN_REPLY_OK, "a task is added");
		take_id(made);
		snprintf(tline, sizeof(tline), "get note %s", made);
		CHECK(ask(tline) == FZN_REPLY_OK && !strncmp(detail_of(), "7 0 ", 4u), "of the TASK type");
		snprintf(tline, sizeof(tline), "get note %s ical", made);
		CHECK(ask(tline) == FZN_REPLY_OK && has("BEGIN:VTODO%0d%0aSUMMARY:Taxes%0d%0aEND:VTODO"), "with no fields");
		/* DONE AND UNDONE, sec 1641. */
		snprintf(tline, sizeof(tline), "set note %s done", made);
		CHECK(ask(tline) == FZN_REPLY_OK, "marked done");
		snprintf(tline, sizeof(tline), "get note %s ical", made);
		CHECK(ask(tline) == FZN_REPLY_OK && has("STATUS:COMPLETED%0d%0aCOMPLETED:"), "done, and when");
		snprintf(tline, sizeof(tline), "set note %s undone", made);
		CHECK(ask(tline) == FZN_REPLY_OK, "marked undone");
		snprintf(tline, sizeof(tline), "get note %s ical", made);
		CHECK(ask(tline) == FZN_REPLY_OK && has("STATUS:NEEDS-ACTION") && !has("COMPLETED:"),
		      "needing action again, no completion");
		snprintf(tline, sizeof(tline), "set note %s done", folder);
		CHECK(ask(tline) == FZN_REPLY_ERROR, "a folder is no task to mark done");
	}
	/* THE ALARM QUEUE, sec 1632: the soonest alarm among the events and
	 * tasks, two coming at one instant both told, the next after them, and
	 * a note written moving the soonest. */
	{
		static const char ics[] = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
		                          "BEGIN:VEVENT\r\nDTSTART:20300101T121500Z\r\nSUMMARY:Lunch\r\n"
		                          "BEGIN:VALARM\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\nEND:VEVENT\r\n"
		                          "BEGIN:VEVENT\r\nDTSTART:20300101T130000Z\r\nSUMMARY:Review\r\n"
		                          "BEGIN:VALARM\r\nTRIGGER;VALUE=DATE-TIME:20300101T120000Z\r\nEND:VALARM\r\n"
		                          "END:VEVENT\r\n"
		                          "BEGIN:VTODO\r\nSUMMARY:Rent\r\nDUE;VALUE=DATE:20300105\r\n"
		                          "BEGIN:VALARM\r\nTRIGGER;RELATED=END:-P1D\r\nEND:VALARM\r\nEND:VTODO\r\n"
		                          "END:VCALENDAR\r\n";
		static const char sooner[] = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART:20291231T090000Z\r\n"
		                             "SUMMARY:Early\r\nBEGIN:VALARM\r\nTRIGGER:PT0S\r\nEND:VALARM\r\n"
		                             "END:VEVENT\r\nEND:VCALENDAR\r\n";
		char cal[96], aline[256];
		struct alarms_told told = { 0 };
		int64_t fire = 0;
		uint8_t id[FZN_TREE_ID_LEN];
		size_t which = 9;
		int afd;

		/* THE STAMP ON, as the daemon's is, so the soonest is kept
		 * between asks and found again when a note is written. */
		notes.store.stamp = written_stamp;
		snprintf(cal, sizeof(cal), "/tmp/fzn-notes-alarm-XXXXXX");
		afd = mkstemp(cal);
		CHECK(afd >= 0 && close(afd) == 0 && put_file(cal, ics, sizeof(ics) - 1u), "fixture: alarms");
		snprintf(aline, sizeof(aline), "add import %s %s", folder, cal);
		CHECK(ask(aline) == FZN_REPLY_OK && !strncmp(detail_of(), "3 0 0 0 0 0 0 0", 15u), "fixture: imported");
		CHECK(ask("get alarm 0") == FZN_REPLY_OK && !strncmp(detail_of(), "1893499200 ", 11u),
		      "the soonest: 12:00 on 1 January 2030, two alarms coming then");
		CHECK(fzn_node_notes_alarms_due(&notes, 0, 1893499200, alarm_told, &told) == 2u && told.count == 2u
		              && told.fire[0] == 1893499200 && told.fire[1] == 1893499200
		              && memcmp(told.id[0], told.id[1], FZN_TREE_ID_LEN) != 0,
		      "both told, the one before its start and the one at its instant");
		CHECK(fzn_node_notes_alarms_due(&notes, 1893499200, 1893499200 + 60, alarm_told, &told) == 0u
		              && told.count == 2u,
		      "and neither again");
		CHECK(fzn_node_notes_alarm_next(&notes, 1893499200, &fire, id, &which) && fire == 1893715200,
		      "then the task's, the day before it is due");
		CHECK(ask("get alarm 1893715200") == FZN_REPLY_OK && !strcmp(detail_of(), "none"), "then none");
		CHECK(ask("get alarm 0") == FZN_REPLY_OK && !strncmp(detail_of(), "1893499200 ", 11u),
		      "asked again after nothing: the soonest kept");
		CHECK(put_file(cal, sooner, sizeof(sooner) - 1u) && ask(aline) == FZN_REPLY_OK
		              && ask("get alarm 0") == FZN_REPLY_OK && !strncmp(detail_of(), "1893402000 ", 11u),
		      "a calendar imported since: its event's alarm is the soonest now");
		{
			char early[65], tline[160];

			memset(early, '0', 64u);
			if (strlen(detail_of()) >= 11u + 64u)
				memcpy(early, detail_of() + 11u, 64u);
			early[64] = '\0';
			snprintf(tline, sizeof(tline), "set note %s trash", early);
			CHECK(ask(tline) == FZN_REPLY_OK && ask("get alarm 0") == FZN_REPLY_OK
			              && !strncmp(detail_of(), "1893499200 ", 11u),
			      "trashed, it rings not: the soonest is the one before (sec 1637)");
			snprintf(tline, sizeof(tline), "set note %s untrash", early);
			CHECK(ask(tline) == FZN_REPLY_OK, "fixture: back from the trash");
			/* PUT OFF AND DISMISSED, sec 1665: as the early one rings,
			 * ten minutes on; then dismissed once the snooze rang. */
			{
				const uint64_t was = clock_ms;
				char want[96];

				clock_ms = 1893402010000u;
				snprintf(tline, sizeof(tline), "set note %s snooze 600", early);
				snprintf(want, sizeof(want), "1893402610 %s 1", early);
				CHECK(ask(tline) == FZN_REPLY_OK && ask("get alarm 1893402010") == FZN_REPLY_OK
				              && !strcmp(detail_of(), want),
				      "put off ten minutes: the snooze is the soonest, the item's second alarm");
				CHECK(ask("get alarm 0") == FZN_REPLY_OK && !strcmp(detail_of(), want),
				      "and the alarm put off rings not again, asked from before it");
				clock_ms = 1893402700000u;
				snprintf(tline, sizeof(tline), "set note %s dismiss", early);
				CHECK(ask(tline) == FZN_REPLY_OK && ask("get alarm 0") == FZN_REPLY_OK
				              && !strncmp(detail_of(), "1893499200 ", 11u),
				      "dismissed after the snooze rang: neither rings, the soonest is the one after");
				clock_ms = was;
				snprintf(tline, sizeof(tline), "set note %s snooze 0", early);
				CHECK(ask(tline) == FZN_REPLY_MALFORMED, "a snooze of no time refused");
				snprintf(tline, sizeof(tline), "set note %s snooze 10 more", early);
				CHECK(ask(tline) == FZN_REPLY_MALFORMED, "a snooze with more after refused");
				snprintf(tline, sizeof(tline), "set note %s dismiss now", early);
				CHECK(ask(tline) == FZN_REPLY_MALFORMED, "a dismiss with more after refused");
				snprintf(tline, sizeof(tline), "set note %s snooze 60", folder);
				CHECK(ask(tline) == FZN_REPLY_ERROR && strstr(detail_of(), "not an event"),
				      "a folder has no alarm to put off");
			}
		}
		CHECK(ask("get alarm x") == FZN_REPLY_MALFORMED, "an instant that is no number refused");
		CHECK(unlink(cal) == 0, "cleanup: alarms");
		notes.store.stamp = NULL;
	}
	/* THE AGENDA, sec 1637: the first week of 2030 from the calendars
	 * above -- three events and a task's due day, in order of start, a
	 * task with no date on none -- and a page past the first. */
	{
		const char *d;

		CHECK(ask("list agenda 1893369600 1893888000") == FZN_REPLY_OK
		              && !strncmp(detail_of(), "4 0 1893402000,1893402000,0,6,", 30u),
		      "four occurrences, the earliest first: an instant has no length");
		d = detail_of();
		CHECK(strstr(d, ",Early ") && strstr(d, " 1893500100,1893500100,0,6,") && strstr(d, ",Lunch ")
		              && strstr(d, " 1893502800,1893502800,0,6,") && strstr(d, ",Review ")
		              && strstr(d, " 1893801600,1893888000,1,7,") && strstr(d, ",Rent")
		              && strstr(d, ",Lunch ") < strstr(d, ",Review "),
		      "then lunch, the review, and the rent's due day, whole");
		{
			char early[65], tline[160];
			const char *early_at = strstr(d, "1893402000,1893402000,0,6,");

			CHECK(early_at != NULL, "fixture: the early event's id");
			memcpy(early, early_at ? early_at + 26 : "0000000000000000000000000000000000000000000000000000000000000000", 64u);
			early[64] = '\0';
			snprintf(tline, sizeof(tline), "set note %s trash", early);
			CHECK(ask(tline) == FZN_REPLY_OK && ask("list agenda 1893369600 1893888000") == FZN_REPLY_OK
			              && !strncmp(detail_of(), "3 0 1893500100,", 15u),
			      "a trashed event is on no day");
			snprintf(tline, sizeof(tline), "set note %s untrash", early);
			CHECK(ask(tline) == FZN_REPLY_OK, "fixture: back from the trash");
		}
		CHECK(ask("list agenda 1893369600 1893888000 3") == FZN_REPLY_OK
		              && !strncmp(detail_of(), "4 3 1893801600,", 15u),
		      "a page from the fourth");
		/* THE AGENDA IN BINARY, sec 1957: the four, whole, in the verb's
		 * order, then ok; a window ending before it starts refused. */
		{
			uint8_t ask_msg[18] = { FZN_CMD_NOTES, FZN_NOTES_LOCAL_OP_AGENDA };
			const uint64_t from = 1893369600u, to = 1893888000u;
			size_t k;

			for (k = 0; k < 8u; k++) {
				ask_msg[2 + k] = (uint8_t)(from >> (56u - 8u * k));
				ask_msg[10 + k] = (uint8_t)(to >> (56u - 8u * k));
			}
			n_said = 0;
			CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, ask_msg, sizeof(ask_msg), bput, NULL)
			              && n_said == 5u && status_at(4, FZN_STATUS_OK) && said[0][1] == 0x94
			              && said[0][6] == 0x70 && said[0][7] == 0xdb && said[0][8] == 0x05
			              && said[0][9] == 0x90 && said[0][20] == 6u && said[3][18] == 1u && said[3][20] == 7u,
			      "the agenda asked in binary was not the four in order, the rent's a whole day, then ok");
			for (k = 0; k < 8u; k++) {
				ask_msg[2 + k] = (uint8_t)(to >> (56u - 8u * k));
				ask_msg[10 + k] = (uint8_t)(from >> (56u - 8u * k));
			}
			n_said = 0;
			CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, ask_msg, sizeof(ask_msg), bput, NULL)
			              && n_said == 1u && status_at(0, FZN_STATUS_ERROR),
			      "a binary window ending before it starts was not refused");
		}
		CHECK(ask("list agenda 1893888000 1893369600") == FZN_REPLY_MALFORMED, "a window ending before it starts refused");
		CHECK(ask("list agenda 1893369600 1893888000 9") == FZN_REPLY_MALFORMED, "a page past the last refused");
		/* A BIRTHDAY, sec 1648: an address-book entry's BDAY a whole day
		 * on the agenda, type 5, by its name. */
		{
			static const char born[] = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Hedy Lamarr\r\nBDAY:19141109\r\n"
			                           "END:VCARD\r\nBEGIN:VCARD\r\nVERSION:4.0\r\nFN:Ada\r\nBDAY:--0302\r\n"
			                           "END:VCARD\r\n";
			char bpath[96], iline[256];
			int bfd;

			snprintf(bpath, sizeof(bpath), "/tmp/fzn-notes-bday-XXXXXX");
			bfd = mkstemp(bpath);
			CHECK(bfd >= 0 && close(bfd) == 0 && put_file(bpath, born, sizeof(born) - 1u), "fixture: two birthdays");
			snprintf(iline, sizeof(iline), "add import %s %s", folder, bpath);
			CHECK(ask(iline) == FZN_REPLY_OK && !strncmp(detail_of(), "2 0 ", 4u), "fixture: imported");
			/* AN IMPORT IN BINARY, sec 1973: the same file again is two
			 * held already, then ok; a path not there refused in the
			 * verb's words. */
			{
				uint8_t ask_msg[40 + 96] = { FZN_CMD_NOTES, FZN_NOTES_LOCAL_OP_IMPORT };
				const size_t plen = strlen(bpath);

				hex_id(folder, ask_msg + 2);
				ask_msg[39] = (uint8_t)plen;
				memcpy(ask_msg + 40, bpath, plen);
				n_said = 0;
				CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, ask_msg, 40u + plen, bput, NULL)
				              && n_said == 2u && said[0][1] == FZN_NOTES_LOCAL_OP_IMPORT_DONE && said[0][5] == 0u
				              && said[0][9] == 2u && status_at(1, FZN_STATUS_OK),
				      "an import asked in binary was not its counts, two held already, then ok");
				ask_msg[40 + plen - 1u] = '#';
				n_said = 0;
				CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, ask_msg, 40u + plen, bput, NULL)
				              && n_said == 1u && status_at(0, FZN_STATUS_ERROR),
				      "an import of a path not there asked in binary was not refused");
			}
			CHECK(ask("list agenda 1898640000 1898726400") == FZN_REPLY_OK
			              && !strncmp(detail_of(), "1 0 1898640000,1898726400,1,5,", 30u) && has(",Ada"),
			      "Ada's birthday, given with no year, a whole day on the 2nd of March 2030");
			CHECK(ask("list agenda 1920412800 1920499200") == FZN_REPLY_OK && has(",1,5,") && has(",Hedy%20Lamarr"),
			      "and Hedy Lamarr's on the 9th of November");
			CHECK(unlink(bpath) == 0, "cleanup: the birthdays");
		}
		/* ONE OCCURRENCE SKIPPED, sec 1670: a daily standup's second day
		 * taken off the agenda by its start, the others kept. */
		{
			static const char standup[] = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART:20310303T090000Z\r\n"
			                              "DTEND:20310303T091500Z\r\nRRULE:FREQ=DAILY;COUNT=3\r\n"
			                              "SUMMARY:Standup\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
			char spath[96], sline[256], standup_id[65];
			const char *row;
			int sfd;

			snprintf(spath, sizeof(spath), "/tmp/fzn-notes-skip-XXXXXX");
			sfd = mkstemp(spath);
			CHECK(sfd >= 0 && close(sfd) == 0 && put_file(spath, standup, sizeof(standup) - 1u),
			      "fixture: a daily standup");
			snprintf(sline, sizeof(sline), "add import %s %s", folder, spath);
			CHECK(ask(sline) == FZN_REPLY_OK && !strncmp(detail_of(), "1 0 ", 4u), "fixture: imported");
			CHECK(ask("list agenda 1930262400 1930867200") == FZN_REPLY_OK && !strncmp(detail_of(), "3 0 ", 4u),
			      "three standups that week");
			memset(standup_id, '0', 64u);
			standup_id[64] = '\0';
			if ((row = strstr(detail_of(), "1930381200,1930382100,0,6,")) != NULL)
				memcpy(standup_id, row + 26, 64u);
			CHECK(row != NULL, "fixture: the second day's row");
			snprintf(sline, sizeof(sline), "set note %s skip 1930381200", standup_id);
			CHECK(ask(sline) == FZN_REPLY_OK && ask("list agenda 1930262400 1930867200") == FZN_REPLY_OK
			              && !strncmp(detail_of(), "2 0 1930294800,", 15u) && !has("1930381200,")
			              && has(" 1930467600,"),
			      "the second day skipped: the first and the third left");
			snprintf(sline, sizeof(sline), "get note %s ical", standup_id);
			CHECK(ask(sline) == FZN_REPLY_OK && has("EXDATE:20310304T090000Z"),
			      "kept as an EXDATE written as the start is, in UTC");
			snprintf(sline, sizeof(sline), "set note %s skip 1930381200", standup_id);
			CHECK(ask(sline) == FZN_REPLY_ERROR && strstr(detail_of(), "no occurrence"),
			      "skipped again: nothing starts then");
			snprintf(sline, sizeof(sline), "set note %s skip 19303812OO", standup_id);
			CHECK(ask(sline) == FZN_REPLY_MALFORMED, "a start that is no number refused");
			snprintf(sline, sizeof(sline), "set note %s skip", standup_id);
			CHECK(ask(sline) == FZN_REPLY_MALFORMED, "a skip with no start refused");
			snprintf(sline, sizeof(sline), "set note %s skip 1930381200", folder);
			CHECK(ask(sline) == FZN_REPLY_ERROR && strstr(detail_of(), "not an event"),
			      "a folder has no occurrence to skip");
			/* ONE OCCURRENCE MADE ITS OWN, sec 1684: the third day, as
			 * an event of its own standing in for it, the series given
			 * its note id as a UID to be named by. */
			{
				char own_id[65], want[160];

				snprintf(sline, sizeof(sline), "set note %s detach 1930467600", standup_id);
				CHECK(ask(sline) == FZN_REPLY_OK && strlen(detail_of()) == 64u
				              && strcmp(detail_of(), standup_id) != 0,
				      "the third day made its own: a new event's id");
				memcpy(own_id, detail_of(), 64u);
				own_id[64] = '\0';
				snprintf(want, sizeof(want), "1930467600,1930468500,0,6,%s", own_id);
				CHECK(ask("list agenda 1930262400 1930867200") == FZN_REPLY_OK && !strncmp(detail_of(), "2 0 ", 4u)
				              && has(want),
				      "still two that week, the third day now the new event's");
				{
					char series_parent[65] = "", own_parent[65] = "";

					snprintf(sline, sizeof(sline), "get note %s", standup_id);
					if (ask(sline) == FZN_REPLY_OK)
						(void)sscanf(detail_of(), "%*s %*s %*s %*s %64s", series_parent);
					snprintf(sline, sizeof(sline), "get note %s", own_id);
					if (ask(sline) == FZN_REPLY_OK)
						(void)sscanf(detail_of(), "%*s %*s %*s %*s %64s", own_parent);
					CHECK(strlen(series_parent) == 64u && !strcmp(series_parent, own_parent),
					      "made in the series' folder");
				}
				snprintf(want, sizeof(want), "UID:%s", standup_id);
				snprintf(sline, sizeof(sline), "get note %s ical", own_id);
				CHECK(ask(sline) == FZN_REPLY_OK && has("RECURRENCE-ID:20310305T090000Z")
				              && has("DTSTART:20310305T090000Z") && has("DTEND:20310305T091500Z") && has(want)
				              && !has("RRULE") && has("SUMMARY:Standup"),
				      "standing in for the 5th by the series' UID, a quarter of an hour long");
				snprintf(sline, sizeof(sline), "get note %s ical", standup_id);
				CHECK(ask(sline) == FZN_REPLY_OK && has(want) && has("RRULE"),
				      "the series, which had no UID, named by its note id");
				snprintf(sline, sizeof(sline), "set note %s detach 1930467600", own_id);
				CHECK(ask(sline) == FZN_REPLY_OK && !strcmp(detail_of(), own_id),
				      "an occurrence made its own already answers with itself");
				snprintf(sline, sizeof(sline), "set note %s detach 1930467601", standup_id);
				CHECK(ask(sline) == FZN_REPLY_ERROR && strstr(detail_of(), "no occurrence"),
				      "a second past an occurrence is none");
				snprintf(sline, sizeof(sline), "set note %s detach", standup_id);
				CHECK(ask(sline) == FZN_REPLY_MALFORMED, "a detach with no start refused");
				snprintf(sline, sizeof(sline), "set note %s skip 1930467600", own_id);
				CHECK(ask(sline) == FZN_REPLY_OK && ask("list agenda 1930262400 1930867200") == FZN_REPLY_OK
				              && !strncmp(detail_of(), "1 0 1930294800,", 15u),
				      "and skipped through its series, as a moved one is (sec 1670)");
			}
			/* THIS AND EVERY LATER ONE, sec 1685: a weekly review split at
			 * its third week, the later weeks a series of their own. */
			{
				static const char review[] = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:review@x\r\n"
				                             "DTSTART:20310303T140000Z\r\nDTEND:20310303T150000Z\r\n"
				                             "RRULE:FREQ=WEEKLY;COUNT=5\r\nSUMMARY:Review\r\nEND:VEVENT\r\n"
				                             "END:VCALENDAR\r\n";
				char rpath[96], review_id[65], later_id[65], week2_id[65], week4_id[65];
				int rfd;

				snprintf(rpath, sizeof(rpath), "/tmp/fzn-notes-split-XXXXXX");
				rfd = mkstemp(rpath);
				CHECK(rfd >= 0 && close(rfd) == 0 && put_file(rpath, review, sizeof(review) - 1u),
				      "fixture: a weekly review");
				snprintf(sline, sizeof(sline), "add import %s %s", folder, rpath);
				CHECK(ask(sline) == FZN_REPLY_OK, "fixture: imported");
				memset(review_id, '0', 64u);
				review_id[64] = '\0';
				if (ask("list agenda 1930262400 1930867200") == FZN_REPLY_OK
				    && (row = strstr(detail_of(), "1930312800,1930316400,0,6,")) != NULL)
					memcpy(review_id, row + 26, 64u);
				CHECK(row != NULL, "fixture: the review's first row");
				snprintf(sline, sizeof(sline), "set note %s split 1930312800", review_id);
				CHECK(ask(sline) == FZN_REPLY_ERROR && strstr(detail_of(), "every one"),
				      "split at the first: refused, that is every one");
				/* THE SECOND AND FOURTH WEEKS MOVED OUT first, sec 1684:
				 * the fourth, after the split, stands in for the new
				 * series' week; the second stays the old one's. */
				snprintf(sline, sizeof(sline), "set note %s detach 1930917600", review_id);
				CHECK(ask(sline) == FZN_REPLY_OK && strlen(detail_of()) == 64u, "fixture: the second week its own");
				memcpy(week2_id, detail_of(), 64u);
				week2_id[64] = '\0';
				snprintf(sline, sizeof(sline), "set note %s detach 1932127200", review_id);
				CHECK(ask(sline) == FZN_REPLY_OK && strlen(detail_of()) == 64u, "fixture: the fourth week its own");
				memcpy(week4_id, detail_of(), 64u);
				week4_id[64] = '\0';
				snprintf(sline, sizeof(sline), "set note %s split 1931522400", review_id);
				CHECK(ask(sline) == FZN_REPLY_OK && strlen(detail_of()) == 64u, "split at the third week");
				memcpy(later_id, detail_of(), 64u);
				later_id[64] = '\0';
				{
					char second[160], third[160], third_old[160], fourth[160], fourth_new[160], fifth[160];

					snprintf(second, sizeof(second), "1930917600,1930921200,0,6,%s", week2_id);
					snprintf(fourth, sizeof(fourth), "1932127200,1932130800,0,6,%s", week4_id);
					snprintf(fourth_new, sizeof(fourth_new), "1932127200,1932130800,0,6,%s", later_id);
					snprintf(third, sizeof(third), "1931522400,1931526000,0,6,%s", later_id);
					snprintf(third_old, sizeof(third_old), "1931522400,1931526000,0,6,%s", review_id);
					snprintf(fifth, sizeof(fifth), "1932732000,1932735600,0,6,%s", later_id);
					CHECK(ask("list agenda 1930262400 1933545600") == FZN_REPLY_OK && has(second) && has(third)
					              && !has(third_old) && has(fifth) && !has("1933336800,"),
					      "still five weeks: two on the old series, the third to the fifth on the new");
					CHECK(has(fourth) && !has(fourth_new),
					      "the fourth week, moved out, stands in for the new series' fourth, not beside it");
				}
				snprintf(sline, sizeof(sline), "get note %s ical", week4_id);
				CHECK(ask(sline) == FZN_REPLY_OK && has("UID:review@x-R20310317T140000Z"),
				      "named by the new series' UID");
				snprintf(sline, sizeof(sline), "get note %s ical", week2_id);
				CHECK(ask(sline) == FZN_REPLY_OK && has("UID:review@x") && !has("UID:review@x-R"),
				      "the second week still the old one's");
				snprintf(sline, sizeof(sline), "get note %s ical", review_id);
				CHECK(ask(sline) == FZN_REPLY_OK && has("RRULE:FREQ=WEEKLY;COUNT=2") && !has("UNTIL"),
				      "the old series counts the two it keeps");
				snprintf(sline, sizeof(sline), "get note %s ical", later_id);
				CHECK(ask(sline) == FZN_REPLY_OK && has("RRULE:FREQ=WEEKLY;COUNT=3")
				              && has("DTSTART:20310317T140000Z") && has("UID:review@x-R20310317T140000Z")
				              && has("SUMMARY:Review"),
				      "the new one counts the three left, under a UID of its own");
				{
					char series_parent[65] = "", later_parent[65] = "";

					snprintf(sline, sizeof(sline), "get note %s", review_id);
					if (ask(sline) == FZN_REPLY_OK)
						(void)sscanf(detail_of(), "%*s %*s %*s %*s %64s", series_parent);
					snprintf(sline, sizeof(sline), "get note %s", later_id);
					if (ask(sline) == FZN_REPLY_OK)
						(void)sscanf(detail_of(), "%*s %*s %*s %*s %64s", later_parent);
					CHECK(strlen(series_parent) == 64u && !strcmp(series_parent, later_parent),
					      "made in the series' folder");
				}
				snprintf(sline, sizeof(sline), "set note %s split 1930312800", later_id);
				CHECK(ask(sline) == FZN_REPLY_ERROR && strstr(detail_of(), "no occurrence"),
				      "the new series has no week before its own");
				snprintf(sline, sizeof(sline), "set note %s split", review_id);
				CHECK(ask(sline) == FZN_REPLY_MALFORMED, "a split with no start refused");
				snprintf(sline, sizeof(sline), "set note %s trash", review_id);
				CHECK(ask(sline) == FZN_REPLY_OK, "cleanup: the review trashed");
				snprintf(sline, sizeof(sline), "set note %s trash", later_id);
				CHECK(ask(sline) == FZN_REPLY_OK, "cleanup: its later weeks trashed");
				snprintf(sline, sizeof(sline), "set note %s trash", week2_id);
				CHECK(ask(sline) == FZN_REPLY_OK, "cleanup: the second week trashed");
				snprintf(sline, sizeof(sline), "set note %s trash", week4_id);
				CHECK(ask(sline) == FZN_REPLY_OK, "cleanup: the fourth week trashed");
				CHECK(unlink(rpath) == 0, "cleanup: the review's file");
			}
			snprintf(sline, sizeof(sline), "set note %s trash", standup_id);
			CHECK(ask(sline) == FZN_REPLY_OK, "cleanup: the standup trashed");
			CHECK(unlink(spath) == 0, "cleanup: the standup's file");
		}
		/* THE TASKS, sec 1642: open ones, the dated first, the undated
		 * newest first; one marked done leaves them, and comes back last
		 * with `all`. */
		{
			char tline[160], taxes[65];
			const char *t;

			CHECK(ask("list tasks") == FZN_REPLY_OK && !strncmp(detail_of(), "3 0 1893801600,0,", 17u)
			              && (t = strstr(detail_of(), ",Taxes")) != NULL && strstr(detail_of(), ",Laundry")
			              && t < strstr(detail_of(), ",Laundry"),
			      "three open: the rent by its due day, then the undated newest first");
			memset(taxes, '0', 64u);
			taxes[64] = '\0';
			if ((t = strstr(detail_of(), ",0,Taxes")) != NULL && t - detail_of() >= 64)
				memcpy(taxes, t - 64, 64u);
			snprintf(tline, sizeof(tline), "set note %s done", taxes);
			CHECK(ask(tline) == FZN_REPLY_OK && ask("list tasks") == FZN_REPLY_OK && !strncmp(detail_of(), "2 0 ", 4u)
			              && !strstr(detail_of(), ",Taxes"),
			      "one done leaves the open ones");
			CHECK(ask("list tasks all") == FZN_REPLY_OK && !strncmp(detail_of(), "3 0 ", 4u)
			              && strstr(detail_of(), ",1," ) && strstr(detail_of(), ",Taxes") > strstr(detail_of(), ",Laundry"),
			      "and comes back last with all, marked done");
			CHECK(ask("list tasks all 2") == FZN_REPLY_OK && !strncmp(detail_of(), "3 2 -,1,", 8u), "a page from the third");
			CHECK(ask("list tasks x") == FZN_REPLY_MALFORMED, "an index that is no number refused");
			snprintf(tline, sizeof(tline), "set note %s trash", taxes);
			CHECK(ask(tline) == FZN_REPLY_OK && ask("list tasks all") == FZN_REPLY_OK
			              && !strncmp(detail_of(), "2 0 ", 4u) && !strstr(detail_of(), ",Taxes"),
			      "a trashed task is on no list");
			snprintf(tline, sizeof(tline), "set note %s untrash", taxes);
			CHECK(ask(tline) == FZN_REPLY_OK, "fixture: back from the trash");
			/* THE TASKS IN BINARY, sec 1957: with `all` the three, the
			 * done one last and said done; then undone again in binary,
			 * as `set note ID undone`. */
			{
				uint8_t ask_msg[48] = { FZN_CMD_NOTES, FZN_NOTES_LOCAL_OP_TASKS, 1u };
				size_t k;

				snprintf(tline, sizeof(tline), "set note %s done", taxes);
				CHECK(ask(tline) == FZN_REPLY_OK, "fixture: done again");
				n_said = 0;
				CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, ask_msg, 3u, bput, NULL) && n_said == 4u
				              && status_at(3, FZN_STATUS_OK) && said[0][1] == 0x96 && said[0][2] == 1u
				              && said[0][11] == 0u && said[2][2] == 0u && said[2][11] == 1u
				              && said_len[2] == 2u + 1u + 8u + 1u + 32u + 2u + 1u + 5u
				              && memcmp(said[2] + said_len[2] - 5u, "Taxes", 5u) == 0,
				      "the tasks asked in binary were not the three, the rent due, the taxes done and last");
				ask_msg[1] = FZN_NOTES_LOCAL_OP_OCCURRENCE;
				for (k = 0; k < FZN_TREE_ID_LEN; k++) {
					unsigned byte = 0;

					(void)sscanf(taxes + 2u * k, "%2x", &byte);
					ask_msg[2 + k] = (uint8_t)byte;
				}
				ask_msg[34] = 2u;
				memset(ask_msg + 35, 0, 8u);
				n_said = 0;
				CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, ask_msg, 43u, bput, NULL) && n_said == 1u
				              && status_at(0, FZN_STATUS_OK) && ask("list tasks") == FZN_REPLY_OK
				              && !strncmp(detail_of(), "3 0 ", 4u),
				      "a task undone in binary was not open again");
				ask_msg[34] = 3u;
				n_said = 0;
				CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, ask_msg, 43u, bput, NULL) && n_said == 1u
				              && status_at(0, FZN_STATUS_ERROR),
				      "a skip of a task with no series was not refused in the verb's words");
			}
			/* A REPEATING TASK DONE, sec 1647: moved a week and kept
			 * open; done on its last, done. */
			{
				static const char bins[] = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTODO\r\nSUMMARY:Bins\r\n"
				                           "DUE;VALUE=DATE:20300106\r\nRRULE:FREQ=WEEKLY;COUNT=2\r\n"
				                           "END:VTODO\r\nEND:VCALENDAR\r\n";
				char bpath[96], bid[65], iline[256];
				const char *b;
				int bfd;

				snprintf(bpath, sizeof(bpath), "/tmp/fzn-notes-bins-XXXXXX");
				bfd = mkstemp(bpath);
				CHECK(bfd >= 0 && close(bfd) == 0 && put_file(bpath, bins, sizeof(bins) - 1u),
				      "fixture: a weekly task");
				snprintf(iline, sizeof(iline), "add import %s %s", folder, bpath);
				CHECK(ask(iline) == FZN_REPLY_OK && ask("list tasks") == FZN_REPLY_OK
				              && (b = strstr(detail_of(), "1893888000,0,")) != NULL,
				      "fixture: the bins due on the 6th");
				memset(bid, '0', 64u);
				bid[64] = '\0';
				if ((b = strstr(detail_of(), "1893888000,0,")) != NULL)
					memcpy(bid, b + 13, 64u);
				snprintf(tline, sizeof(tline), "set note %s done", bid);
				CHECK(ask(tline) == FZN_REPLY_OK && ask("list tasks") == FZN_REPLY_OK
				              && strstr(detail_of(), "1894492800,0,") && !strstr(detail_of(), "1893888000,0,"),
				      "a weekly task done moves to the next week, still open");
				CHECK(ask(tline) == FZN_REPLY_OK && ask("list tasks all") == FZN_REPLY_OK
				              && strstr(detail_of(), "1894492800,1,"),
				      "done on its last, it is done");
				CHECK(unlink(bpath) == 0, "cleanup: the weekly task");
			}
			/* BY PRIORITY, sec 1668: at one due time the higher first;
			 * the undated likewise, before newest-first, which alone
			 * would list these four the other way round. */
			{
				static const char ranked[] =
				        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
				        "BEGIN:VTODO\r\nSUMMARY:Call none\r\nDUE:20300110T120000Z\r\nEND:VTODO\r\n"
				        "BEGIN:VTODO\r\nSUMMARY:Call bank\r\nDUE:20300110T120000Z\r\nPRIORITY:5\r\nEND:VTODO\r\n"
				        "BEGIN:VTODO\r\nSUMMARY:Call mother\r\nDUE:20300110T120000Z\r\nPRIORITY:1\r\nEND:VTODO\r\n"
				        "BEGIN:VTODO\r\nSUMMARY:Idea top\r\nPRIORITY:1\r\nEND:VTODO\r\n"
				        "BEGIN:VTODO\r\nSUMMARY:Idea mid\r\nPRIORITY:5\r\nEND:VTODO\r\n"
				        "BEGIN:VTODO\r\nSUMMARY:Idea low\r\nPRIORITY:9\r\nEND:VTODO\r\n"
				        "BEGIN:VTODO\r\nSUMMARY:Idea none\r\nEND:VTODO\r\n"
				        "END:VCALENDAR\r\n";
				char rpath2[96], iline[256];
				const char *p1, *p2, *p3, *p4;
				int rfd;

				snprintf(rpath2, sizeof(rpath2), "/tmp/fzn-notes-ranked-XXXXXX");
				rfd = mkstemp(rpath2);
				CHECK(rfd >= 0 && close(rfd) == 0 && put_file(rpath2, ranked, sizeof(ranked) - 1u),
				      "fixture: tasks by priority");
				snprintf(iline, sizeof(iline), "add import %s %s", folder, rpath2);
				CHECK(ask(iline) == FZN_REPLY_OK && !strncmp(detail_of(), "7 0 ", 4u), "fixture: imported");
				CHECK(ask("list tasks") == FZN_REPLY_OK && (p1 = strstr(detail_of(), ",Call%20mother")) != NULL
				              && (p2 = strstr(detail_of(), ",Call%20bank")) != NULL
				              && (p3 = strstr(detail_of(), ",Call%20none")) != NULL && p1 < p2 && p2 < p3,
				      "due at one time: the highest priority first, none last");
				CHECK(ask("list tasks") == FZN_REPLY_OK && (p1 = strstr(detail_of(), ",Idea%20top")) != NULL
				              && (p2 = strstr(detail_of(), ",Idea%20mid")) != NULL
				              && (p3 = strstr(detail_of(), ",Idea%20low")) != NULL
				              && (p4 = strstr(detail_of(), ",Idea%20none")) != NULL && p1 < p2 && p2 < p3 && p3 < p4,
				      "undated: by priority before newest first");
				CHECK(unlink(rpath2) == 0, "cleanup: the tasks by priority");
			}
			/* SUBTASKS, sec 1669: each under its parent, its children in
			 * their own order, a grandchild deeper; a ring of two cut; a
			 * child whose parent is not here at the top. */
			{
				static const char tree[] =
				        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
				        "BEGIN:VTODO\r\nUID:label@x\r\nSUMMARY:Label boxes\r\nRELATED-TO:pack@x\r\nEND:VTODO\r\n"
				        "BEGIN:VTODO\r\nUID:move@x\r\nSUMMARY:Move house\r\nDUE;VALUE=DATE:20300201\r\nEND:VTODO\r\n"
				        "BEGIN:VTODO\r\nUID:pack@x\r\nSUMMARY:Pack books\r\nRELATED-TO:move@x\r\nEND:VTODO\r\n"
				        "BEGIN:VTODO\r\nUID:van@x\r\nSUMMARY:Book van\r\nDUE;VALUE=DATE:20300115\r\n"
				        "RELATED-TO;RELTYPE=PARENT:move@x\r\nEND:VTODO\r\n"
				        "BEGIN:VTODO\r\nUID:ring-a@x\r\nSUMMARY:Ring a\r\nRELATED-TO:ring-b@x\r\nEND:VTODO\r\n"
				        "BEGIN:VTODO\r\nUID:ring-b@x\r\nSUMMARY:Ring b\r\nRELATED-TO:ring-a@x\r\nEND:VTODO\r\n"
				        "BEGIN:VTODO\r\nUID:orphan@x\r\nSUMMARY:Orphan\r\nRELATED-TO:gone@x\r\nEND:VTODO\r\n"
				        "BEGIN:VTODO\r\nUID:sib@x\r\nSUMMARY:Sibling\r\nRELATED-TO;RELTYPE=SIBLING:move@x\r\n"
				        "END:VTODO\r\nEND:VCALENDAR\r\n";
				char tpath[96], iline[256];
				const char *p1, *p2, *p3, *p4;
				int tfd;

				snprintf(tpath, sizeof(tpath), "/tmp/fzn-notes-subtasks-XXXXXX");
				tfd = mkstemp(tpath);
				CHECK(tfd >= 0 && close(tfd) == 0 && put_file(tpath, tree, sizeof(tree) - 1u), "fixture: subtasks");
				snprintf(iline, sizeof(iline), "add import %s %s", folder, tpath);
				CHECK(ask(iline) == FZN_REPLY_OK && !strncmp(detail_of(), "8 0 ", 4u), "fixture: imported");
				CHECK(ask("list tasks") == FZN_REPLY_OK && (p1 = strstr(detail_of(), ",0,Move%20house")) != NULL
				              && (p2 = strstr(detail_of(), ",1,Book%20van")) != NULL
				              && (p3 = strstr(detail_of(), ",1,Pack%20books")) != NULL
				              && (p4 = strstr(detail_of(), ",2,Label%20boxes")) != NULL && p1 < p2 && p2 < p3
				              && p3 < p4,
				      "the move, then its van (due first) and its books, the books' labels below them");
				/* EVERY PAGE, the rows past the first page's room. */
				{
					static char all[16384];
					char pline[64];
					size_t got = 0, total = 0, page;

					all[0] = '\0';
					for (page = 0; page < 16u; page++) {
						const char *pd;
						size_t k, on_page = 0;

						snprintf(pline, sizeof(pline), "list tasks %zu", got);
						if (ask(pline) != FZN_REPLY_OK)
							break;
						pd = detail_of();
						total = strtoul(pd, NULL, 10);
						for (k = 0; pd[k]; k++)
							on_page += pd[k] == ' ';
						on_page = on_page >= 2u ? on_page - 1u : 0u;
						if (strlen(all) + strlen(pd) + 2u < sizeof(all)) {
							strcat(all, " ");
							strcat(all, pd);
						}
						got += on_page;
						if (!on_page || got >= total)
							break;
					}
					CHECK(got == total && total > 0u
					              && ((strstr(all, ",0,Ring%20a") && strstr(all, ",1,Ring%20b"))
					                  || (strstr(all, ",0,Ring%20b") && strstr(all, ",1,Ring%20a"))),
					      "a ring of two cut: one at the top, the other under it");
					CHECK(strstr(all, ",0,Orphan") && strstr(all, ",0,Sibling"),
					      "a parent not here, and a sibling's RELATED-TO, leave a task at the top");
				}
				CHECK(unlink(tpath) == 0, "cleanup: the subtasks");
			}
		}
	}
	/* MAIL, sec 1636: a message imported from a .eml, then an mbox holding
	 * a copy of it -- recognised by its Message-ID -- and a second, its
	 * escaped `>From` line given back; one naming no sender refused; found
	 * by its sender and its text as mail. */
	{
		static const char eml[] = "From: Grace Hopper <grace@example.org>\r\n"
		                          "To: Anna <anna@example.org>\r\n"
		                          "Subject: =?utf-8?Q?R=C3=A4kning?=\r\n"
		                          "Message-ID: <m1@example.org>\r\n"
		                          "Date: Tue, 3 Dec 2024 09:15:00 +0100\r\n"
		                          "Content-Type: text/plain; charset=utf-8\r\n"
		                          "Content-Transfer-Encoding: quoted-printable\r\n"
		                          "\r\n"
		                          "The invoice is on its w=\r\nay.\r\n";
		static const char mbox[] = "From grace@example.org Tue Dec  3 08:15:00 2024\n"
		                           "From: Grace Hopper <grace@example.org>\n"
		                           "Subject: =?utf-8?Q?R=C3=A4kning?=\n"
		                           "Message-ID: <m1@example.org>\n"
		                           "Date: Tue, 3 Dec 2024 09:15:00 +0100\n"
		                           "\n"
		                           "A copy, as another host fetched it.\n"
		                           "\n"
		                           "From anna@example.org Wed Dec  4 12:00:00 2024\n"
		                           "From: Anna <anna@example.org>\n"
		                           "Subject: Lunch\n"
		                           "Message-ID: <m2@example.org>\n"
		                           "Date: Wed, 4 Dec 2024 12:00:00 +0000\n"
		                           "\n"
		                           ">From the start, noodles.\n"
		                           "\n"
		                           "From nobody Wed Dec  4 12:00:00 2024\n"
		                           "Subject: no sender\n"
		                           "\n"
		                           "who?\n";
		char mail_path[96], mline[256], mid[65];
		size_t k;
		int mfd;

		snprintf(mail_path, sizeof(mail_path), "/tmp/fzn-notes-mail-XXXXXX");
		mfd = mkstemp(mail_path);
		CHECK(mfd >= 0 && close(mfd) == 0 && put_file(mail_path, eml, sizeof(eml) - 1u), "fixture: a message");
		snprintf(mline, sizeof(mline), "add import %s %s", folder, mail_path);
		CHECK(ask(mline) == FZN_REPLY_OK && !strncmp(detail_of(), "1 0 0 0 0 0 0 0", 15u), "a .eml imported");
		CHECK(put_file(mail_path, mbox, sizeof(mbox) - 1u) && ask(mline) == FZN_REPLY_OK
		              && !strncmp(detail_of(), "1 1 0 1 0 0 0 0", 15u) && has("unparsed,no%20sender"),
		      "an mbox: the copy recognised by its Message-ID, the second imported, the one naming no sender "
		      "refused as unparsed, by its subject");
		CHECK(fzn_search_query_init(&q, "grace", 5u, 10u)
		              && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 1u
		              && hits[0].n_facets >= 2u && !strcmp(hits[0].facets[0].value, "mail")
		              && !strcmp(hits[0].facets[1].dim, "from") && !strcmp(hits[0].facets[1].value, "grace@example.org"),
		      "found by its sender, as mail, its sender's address a facet (sec 1649)");
		CHECK(fzn_search_query_init(&q, "invoice", 7u, 10u)
		              && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 1u,
		      "and by its text, quoted-printable undone");
		CHECK(fzn_search_query_init(&q, "noodles", 7u, 10u)
		              && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 1u,
		      "the second found by its text");
		/* THE MAIL AS A LIST, sec 1653: newest first, by Date, each its
		 * date, its sender's name and its subject; trashed mail left out. */
		{
			const char *anna, *grace;

			CHECK(ask("list mail") == FZN_REPLY_OK && (anna = strstr(reply, ",1733313600,0,0,Anna,Lunch"))
			              && (grace = strstr(reply, ",1733213700,0,0,Grace%20Hopper,R")) && anna < grace,
			      "the two listed newest first, each its date, unread, its sender's name and its subject");
			CHECK(ask("list mail x") == FZN_REPLY_MALFORMED && ask("list mail 99") == FZN_REPLY_MALFORMED,
			      "an index past the last refused");
			/* THE SAME IN BINARY, sec 2002: a head, the rows from FROM at
			 * most COUNT, then ok; past the last refused. */
			{
				uint8_t ask_mail[11] = { FZN_CMD_NOTES, FZN_NOTES_LOCAL_OP_MAIL, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
				uint8_t copy[FZN_NODE_NOTES_BINARY_MAX];
				situ_msg_t m;
				situ_view_t v, b;
				int head = 0, row = 0;

				n_said = 0;
				CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, ask_mail, sizeof(ask_mail), bput, NULL)
				              && n_said == 3u && status_at(2, FZN_STATUS_OK),
				      "the mail in binary was not a head, one row asked for and ok");
				memcpy(copy, said[0], said_len[0]);
				situ_msg_init(&m, copy, (uint32_t)said_len[0]);
				head = fzn_notes_local_message_view(&m, 0u, (uint32_t)said_len[0], &v) == SITU_OK
				       && fzn_notes_local_message_body_mail_head_view(v, &b) == SITU_OK
				       && fzn_notes_local_mail_head_total_get(b) == 2u;
				memcpy(copy, said[1], said_len[1]);
				situ_msg_init(&m, copy, (uint32_t)said_len[1]);
				row = fzn_notes_local_message_view(&m, 0u, (uint32_t)said_len[1], &v) == SITU_OK
				      && fzn_notes_local_message_body_mail_row_view(v, &b) == SITU_OK
				      && fzn_notes_local_mail_row_date_get(b) == 1733313600u
				      && fzn_notes_local_mail_row_read_get(b) == 0u && fzn_notes_local_mail_row_sender_len(b) == 4u
				      && !memcmp(fzn_notes_local_mail_row_sender_ptr(b), "Anna", 4)
				      && fzn_notes_local_mail_row_subject_len(b) == 5u
				      && !memcmp(fzn_notes_local_mail_row_subject_ptr(b), "Lunch", 5);
				CHECK(head && row, "the binary head was not both mail, or its row not the newest as the verb says it");
				ask_mail[5] = 3u;
				n_said = 0;
				CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, ask_mail, sizeof(ask_mail), bput, NULL)
				              && n_said == 1u && status_at(0, FZN_STATUS_ERROR),
				      "a FROM past the last mail was not refused");
			}
		}
		/* A PHOTO PAST AN ENTRY's BOUND, sec 1699: the person imported, the
		 * photo left out and counted as a note's files are. */
		{
			static char big[80000];
			char ppath[96], pline[256], pfolder[65];
			size_t at = 0, b;

			at = (size_t)snprintf(big, sizeof(big),
			                      "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Photo Person\r\nPHOTO;ENCODING=b;TYPE=JPEG:");
			for (b = 0; b < 70000u; b++)
				big[at++] = 'A';
			at += (size_t)snprintf(big + at, sizeof(big) - at, "\r\nEND:VCARD\r\n");
			CHECK(ask("add folder top Photos") == FZN_REPLY_OK, "fixture: a folder for the photo");
			take_id(pfolder);
			snprintf(ppath, sizeof(ppath), "/tmp/fzn-notes-photo-%ld.vcf", (long)getpid());
			snprintf(pline, sizeof(pline), "add import %s %s", pfolder, ppath);
			CHECK(put_file(ppath, big, at) && ask(pline) == FZN_REPLY_OK && !strncmp(detail_of(), "1 0 0 0 0 1 ", 12u),
			      "a person with a photo past an entry's bound not imported, or the photo not counted");
			CHECK(unlink(ppath) == 0, "cleanup: the photo card");
		}
		/* READ, sec 1693: a list of the estate's records, so every host of
		 * the user's reads it alike; a mark where it is so already writes
		 * nothing; marks in one millisecond each take. */
		{
			static const fzn_buckets_t read_b = { &OPS, &HASH };
			static fzn_node_identity_t reader;
			fzn_node_records_t nr = { &read_b, &SIGN, &reader, frozen_ms, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
			char anna_id[65], rline[128];
			const char *at = NULL;

			CHECK(ask("list mail") == FZN_REPLY_OK && (at = strstr(reply, ",1733313600,")) && at - reply >= 64,
			      "fixture: Anna's mail listed");
			snprintf(anna_id, sizeof(anna_id), "%.64s", at ? at - 64 : "");
			snprintf(rline, sizeof(rline), "set mail %s read", anna_id);
			CHECK(ask(rline) == FZN_REPLY_ERROR && has("no read state"), "with no records, marking refused");
			memset(&reader, 0, sizeof(reader));
			memcpy(reader.pubkey, SELF, FZN_PUBKEY_LEN);
			reader.sign = &SIGN;
			notes.records = &nr;
			CHECK(ask("get mail unread") == FZN_REPLY_OK && !strcmp(detail_of(), "2"), "both unread at first");
			CHECK(ask(rline) == FZN_REPLY_OK && !strcmp(reply, "ok"), "marked read");
			CHECK(ask("list mail") == FZN_REPLY_OK && has(",1733313600,1,0,Anna,Lunch")
			              && has(",1733213700,0,0,Grace%20Hopper,R"),
			      "listed read, the other not");
			CHECK(ask("get mail unread") == FZN_REPLY_OK && !strcmp(detail_of(), "1"), "one unread left");
			CHECK(ask(rline) == FZN_REPLY_OK && !strcmp(reply, "ok unchanged"),
			      "marked read again: unchanged, nothing written");
			snprintf(rline, sizeof(rline), "set mail %s unread", anna_id);
			CHECK(ask(rline) == FZN_REPLY_OK && !strcmp(reply, "ok") && ask("list mail") == FZN_REPLY_OK
			              && has(",1733313600,0,0,Anna,Lunch"),
			      "unread again in the same millisecond");
			snprintf(rline, sizeof(rline), "set mail %s read", anna_id);
			CHECK(ask(rline) == FZN_REPLY_OK && ask("list mail") == FZN_REPLY_OK && has(",1733313600,1,0,Anna,Lunch"),
			      "and read again, in that millisecond too");
			snprintf(rline, sizeof(rline), "set mail %s read", folder);
			CHECK(ask(rline) == FZN_REPLY_ERROR && has("not a mail"), "a folder is not marked");
			CHECK(ask("set mail 00000000000000000000000000000000000000000000000000000000000000aa read")
			              == FZN_REPLY_ERROR,
			      "a mail not held is not marked");
			snprintf(rline, sizeof(rline), "set mail %s seen", anna_id);
			CHECK(ask(rline) == FZN_REPLY_MALFORMED && ask("set mail top read") == FZN_REPLY_MALFORMED
			              && ask("get mail read") == FZN_REPLY_MALFORMED,
			      "neither read nor unread, the top, and a count of what is not unread refused");
			CHECK(ask_as(FZN_ORIGIN_LOCAL, rline) == FZN_REPLY_DENIED, "another's mark refused");
			/* FLAGGED, sec 1698: the note pinned. */
			snprintf(rline, sizeof(rline), "set note %s pin", anna_id);
			CHECK(ask(rline) == FZN_REPLY_OK && ask("list mail") == FZN_REPLY_OK && has(",1733313600,1,1,Anna,Lunch"),
			      "a mail pinned not listed flagged");
			snprintf(rline, sizeof(rline), "set note %s unpin", anna_id);
			CHECK(ask(rline) == FZN_REPLY_OK && ask("list mail") == FZN_REPLY_OK && has(",1733313600,1,0,Anna,Lunch"),
			      "and unpinned, not");
			/* IMPORTED AS ITS CLIENT LEFT IT, sec 1694: `Status: RO` read,
			 * `Status: O` not. */
			{
				static const char kept[] =
				        "From k Mon Nov  4 10:00:00 2024\nFrom: k@example.org\nSubject: Kept-read\n"
				        "Message-ID: <kr@k>\nDate: Mon, 4 Nov 2024 10:00:00 +0000\nStatus: RO\nX-Status: F\n\nseen\n\n"
				        "From k Tue Nov  5 10:00:00 2024\nFrom: k@example.org\nSubject: Kept-old\n"
				        "Message-ID: <ko@k>\nDate: Tue, 5 Nov 2024 10:00:00 +0000\nStatus: O\n\nnot seen\n";
				char kpath[96], kline[256], kfolder[65];

				CHECK(ask("get mail unread") == FZN_REPLY_OK && !strcmp(detail_of(), "1"),
				      "fixture: one unread before");
				CHECK(ask("add folder top Kept") == FZN_REPLY_OK, "fixture: a folder of kept mail");
				take_id(kfolder);
				snprintf(kpath, sizeof(kpath), "/tmp/fzn-notes-kept-%ld.mbox", (long)getpid());
				snprintf(kline, sizeof(kline), "add import %s %s", kfolder, kpath);
				CHECK(put_file(kpath, kept, sizeof(kept) - 1u) && ask(kline) == FZN_REPLY_OK
				              && !strncmp(detail_of(), "2 0 ", 4u),
				      "fixture: two kept mails imported");
				CHECK(unlink(kpath) == 0, "cleanup: the kept mails");
				CHECK(ask("list mail") == FZN_REPLY_OK && has(",1,1,k@example.org,Kept-read")
				              && has(",0,0,k@example.org,Kept-old"),
				      "a mail its client had read imported read, an old one unread; one flagged there "
				      "imported flagged (sec 1698), the other not");
				CHECK(ask("get mail unread") == FZN_REPLY_OK && !strcmp(detail_of(), "2"),
				      "and counted so");
			}
			notes.records = NULL;
		}
		/* IN CONVERSATIONS, sec 1662: a conversation of four, replies
		 * under what they answer and oldest first; one alone; two answering
		 * each other, the loop cut; conversations newest first. */
		{
			static const char talk[] =
			        "From a Sun Dec  1 10:00:00 2024\nFrom: t@example.org\nSubject: T-root\n"
			        "Message-ID: <a@t>\nDate: Sun, 1 Dec 2024 10:00:00 +0000\n\none\n\n"
			        "From a Mon Dec  2 10:00:00 2024\nFrom: t@example.org\nSubject: T-first-reply\n"
			        "Message-ID: <b@t>\nIn-Reply-To: <a@t>\nDate: Mon, 2 Dec 2024 10:00:00 +0000\n\ntwo\n\n"
			        "From a Tue Dec  3 10:00:00 2024\nFrom: t@example.org\nSubject: T-deeper\n"
			        "Message-ID: <c@t>\nReferences: <a@t> <b@t>\nDate: Tue, 3 Dec 2024 10:00:00 +0000\n\nthree\n\n"
			        "From a Wed Dec  4 10:00:00 2024\nFrom: t@example.org\nSubject: T-alone\n"
			        "Message-ID: <d@t>\nIn-Reply-To: <gone@t>\nDate: Wed, 4 Dec 2024 10:00:00 +0000\n\nfour\n\n"
			        "From a Thu Dec  5 10:00:00 2024\nFrom: t@example.org\nSubject: T-late-reply\n"
			        "Message-ID: <e@t>\nReferences: <a@t>\nDate: Thu, 5 Dec 2024 10:00:00 +0000\n\nfive\n\n"
			        "From a Fri Dec  6 10:00:00 2024\nFrom: t@example.org\nSubject: T-loop-x\n"
			        "Message-ID: <x@t>\nIn-Reply-To: <y@t>\nDate: Fri, 6 Dec 2024 10:00:00 +0000\n\nsix\n\n"
			        "From a Sat Dec  7 10:00:00 2024\nFrom: t@example.org\nSubject: T-loop-y\n"
			        "Message-ID: <y@t>\nIn-Reply-To: <x@t>\nDate: Sat, 7 Dec 2024 10:00:00 +0000\n\nseven\n";
			static const char *const want[] = { ",0,0,0,t@example.org,T-loop-x", ",1,0,0,t@example.org,T-loop-y",
				                            ",0,0,0,t@example.org,T-root", ",1,0,0,t@example.org,T-first-reply",
				                            ",2,0,0,t@example.org,T-deeper", ",1,0,0,t@example.org,T-late-reply",
				                            ",0,0,0,t@example.org,T-alone" };
			char tfolder[65], tline[256], tpath[96];
			const char *last = NULL, *hit;
			size_t w_at;
			int in_order = 1;

			CHECK(ask("add folder top Talk") == FZN_REPLY_OK, "fixture: a folder of talk");
			take_id(tfolder);
			snprintf(tpath, sizeof(tpath), "/tmp/fzn-notes-talk-%ld.mbox", (long)getpid());
			snprintf(tline, sizeof(tline), "add import %s %s", tfolder, tpath);
			CHECK(put_file(tpath, talk, sizeof(talk) - 1u) && ask(tline) == FZN_REPLY_OK
			              && !strncmp(detail_of(), "7 0 ", 4u),
			      "fixture: seven mails");
			CHECK(unlink(tpath) == 0, "cleanup: the talk");
			CHECK(ask("list mail threads") == FZN_REPLY_OK, "listed in conversations");
			for (w_at = 0; w_at < sizeof(want) / sizeof(want[0]); w_at++) {
				hit = strstr(reply, want[w_at]);
				if (!hit || (last && hit < last)) {
					in_order = 0;
					fprintf(stderr, "  conversations: %s out of place in %s\n", want[w_at], reply);
				}
				last = hit;
			}
			CHECK(in_order, "conversations newest first, each mail before its replies, the replies oldest "
			                "first, each at its depth, the loop cut and the one answering a mail not held alone");
			CHECK(ask("list mail threads 1") == FZN_REPLY_OK && !strncmp(detail_of() + strcspn(detail_of(), " ") + 1u,
			                                                          "1 ", 2u),
			      "a page from the second");
			CHECK(ask("list mail threads x") == FZN_REPLY_MALFORMED, "an index that is no number refused");
		}
		/* THE FOLDER AS ONE MBOX, sec 1655: oldest first, its `From `
		 * lines quoted, and read back as the copies it is. */
		{
			static char box[4096];
			char box_path[96];
			size_t got = 0;
			FILE *f;
			const char *g, *a;

			snprintf(box_path, sizeof(box_path), "/tmp/fzn-notes-mbox-%ld", (long)getpid());
			snprintf(mline, sizeof(mline), "get note %s mbox %s", folder, box_path);
			CHECK(ask(mline) == FZN_REPLY_OK && !strncmp(detail_of(), "2 0 ", 4u) && (f = fopen(box_path, "rb")) != NULL
			              && (got = fread(box, 1u, sizeof(box) - 1u, f), fclose(f) == 0)
			              && (size_t)atol(detail_of() + 4) == got,
			      "the folder's two mails written as one mbox, its size said");
			box[got] = '\0';
			CHECK(!strncmp(box, "From grace@example.org Tue Dec  3 08:15:00 2024\r\nFrom: Grace", 60u)
			              && (g = strstr(box, "w=\r\nay.\r\n\r\nFrom anna@example.org Wed Dec  4 12:00:00 2024\n")) != NULL
			              && (a = strstr(box, "\n\n>From the start, noodles.\n\n")) != NULL && g < a,
			      "oldest first, each From line its sender and its Date, as it came, its >From quoted again");
			snprintf(mline, sizeof(mline), "add import %s %s", folder, box_path);
			CHECK(ask(mline) == FZN_REPLY_OK && !strncmp(detail_of(), "0 2 0 0 0 0 0 0", 15u),
			      "and it reads back as the two held already");
			snprintf(mline, sizeof(mline), "get note %s mbox relative", folder);
			CHECK(ask(mline) == FZN_REPLY_MALFORMED, "a relative path refused");
			/* A PAGE AT A TIME, sec 1657: the second page adds to the file
			 * the first made, and the two are the file written at once. */
			{
				static char paged[4096];
				size_t paged_len = 0;

				notes.import_batch = 1u;
				snprintf(mline, sizeof(mline), "get note %s mbox %s.2", folder, box_path);
				CHECK(ask(mline) == FZN_REPLY_OK && !strncmp(detail_of(), "1 0 ", 4u)
				              && strlen(detail_of()) > 6u && !strcmp(detail_of() + strlen(detail_of()) - 2u, " 1"),
				      "a page of one: the first written, the next page's start said");
				/* UNDER WAY, sec 1730: the export named among the host's long
				 * work, one of two written; gone once the last page is. */
				{
					uint64_t done = 0, total = 0, since = 0;
					char what[96] = "", want[96];

					snprintf(want, sizeof(want), "%s.2", strrchr(box_path, '/') + 1);
					CHECK(fzn_node_notes_exporting(clock_ms, &done, &total, &since, what, sizeof(what))
					              && done == 1u && total == 2u && !strcmp(what, want),
					      "an export part way was not said with how far and what it writes");
				}
				snprintf(mline, sizeof(mline), "get note %s mbox 1 %s.2", folder, box_path);
				CHECK(ask(mline) == FZN_REPLY_OK && !strncmp(detail_of(), "1 0 ", 4u)
				              && !strcmp(detail_of() + strlen(detail_of()) - 2u, " 0"),
				      "the second written, and done");
				{
					uint64_t done = 0, total = 0, since = 0;

					CHECK(!fzn_node_notes_exporting(clock_ms, &done, &total, &since, NULL, 0u),
					      "an export ended was still said as under way");
				}
				snprintf(mline, sizeof(mline), "%s.2", box_path);
				CHECK((f = fopen(mline, "rb")) != NULL
				              && (paged_len = fread(paged, 1u, sizeof(paged), f), fclose(f) == 0)
				              && paged_len == got && !memcmp(paged, box, got) && unlink(mline) == 0,
				      "the two pages are the file written at once");
				snprintf(mline, sizeof(mline), "get note %s mbox 2 %s.2", folder, box_path);
				CHECK(ask(mline) == FZN_REPLY_ERROR && has("begin it again"), "a page past the last refused");
				notes.import_batch = 0u;
			}
			CHECK(unlink(box_path) == 0, "cleanup: the mbox");
		}
		for (k = 0; k < 32u && count; k++)
			snprintf(mid + 2u * k, 3u, "%02x", hits[0].key[k]);
		snprintf(mline, sizeof(mline), "get note %s", mid);
		CHECK(ask(mline) == FZN_REPLY_OK && !strncmp(detail_of(), "8 0 ", 4u), "of the MAIL type");
		snprintf(mline, sizeof(mline), "get note %s text", mid);
		CHECK(ask(mline) == FZN_REPLY_OK && has("From:%20Anna") && has("%0a%0aFrom%20the%20start%2c%20noodles.%0a")
		              && !has(">From") && !has("noodles.%0a%0a"),
		      "kept as it came, its >From given back and the mbox's separating line not its own");
		snprintf(mline, sizeof(mline), "get note %s parts", mid);
		CHECK(ask(mline) == FZN_REPLY_OK && !strcmp(detail_of(), "0 0"), "a plain mail has no attachments (sec 1643)");
		snprintf(mline, sizeof(mline), "get note %s parts", folder);
		CHECK(ask(mline) == FZN_REPLY_ERROR && has("not a mail"), "nor does a folder");
		snprintf(mline, sizeof(mline), "set note %s trash", mid);
		CHECK(ask(mline) == FZN_REPLY_OK && ask("list mail") == FZN_REPLY_OK && !has(",Anna,Lunch")
		              && has(",Grace%20Hopper,"),
		      "a trashed mail is not listed (sec 1653)");
		CHECK(unlink(mail_path) == 0, "cleanup: mail");
	}
	/* A MAIL PAST A NOTE, sec 1640: its attachment set aside as a file,
	 * the rest kept and found, the message written out whole again; one
	 * forging the header refused; without the hooks, refused as too long. */
	{
		static char big[400 * 1024], back[400 * 1024];
		static const char forged[] = "From: x@example.org\r\nMessage-ID: <forged@example.org>\r\n"
		                             "Content-Type: multipart/mixed; boundary=b\r\n\r\n"
		                             "--b\r\nContent-Type: image/png\r\nX-Fuzznet-Part: part0\r\n\r\n--b--\r\n";
		char big_path[96], out_path[96], bline[256], bid[65];
		size_t len, k, got;
		int bfd;
		FILE *f;

		len = (size_t)snprintf(big, sizeof(big),
		                       "From: Grace Hopper <grace@example.org>\r\nSubject: The photos\r\n"
		                       "Message-ID: <big@example.org>\r\n"
		                       "Content-Type: multipart/mixed; boundary=\"cut\"\r\n\r\n"
		                       "--cut\r\nContent-Type: text/plain\r\n\r\nHere are the photos from the trip.\r\n"
		                       "--cut\r\nContent-Type: image/jpeg\r\nContent-Transfer-Encoding: base64\r\n"
		                       "Content-Disposition: attachment; filename=trip.jpg\r\n\r\n");
		for (k = 0; k < 4400u; k++) {
			memcpy(big + len, "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAx\r\n", 74u);
			len += 74u;
		}
		len += (size_t)snprintf(big + len, sizeof(big) - len, "--cut--\r\n");
		CHECK(len > 300u * 1024u, "fixture: a message past a note's text");
		snprintf(big_path, sizeof(big_path), "/tmp/fzn-notes-bigmail-XXXXXX");
		bfd = mkstemp(big_path);
		CHECK(bfd >= 0 && close(bfd) == 0 && put_file(big_path, big, len), "fixture: written");
		snprintf(bline, sizeof(bline), "add import %s %s", folder, big_path);
		CHECK(ask(bline) == FZN_REPLY_OK && !strncmp(detail_of(), "0 0 0 1 0 0 0 0", 15u) && has("too-long"),
		      "without a place for its parts, refused as too long");
		notes.keep_part = part_keep;
		notes.fetch_part = part_fetch;
		CHECK(ask(bline) == FZN_REPLY_OK && !strncmp(detail_of(), "1 0 0 0 0 0 0 0", 15u) && parts_n == 1u
		              && parts_len[0] == 4400u * 74u - 2u,
		      "with one, imported: its photo set aside as it came");
		CHECK(fzn_search_query_init(&q, "trip", 4u, 10u)
		              && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 1u,
		      "found by its text");
		for (k = 0; k < 32u && count; k++)
			snprintf(bid + 2u * k, 3u, "%02x", hits[0].key[k]);
		snprintf(bline, sizeof(bline), "get note %s text", bid);
		CHECK(ask(bline) == FZN_REPLY_OK && has("X-Fuzznet-Part:%20part0") && strlen(detail_of()) < 2000u,
		      "the note holds the rest, the part named");
		snprintf(out_path, sizeof(out_path), "/tmp/fzn-notes-bigmail-out-%ld", (long)getpid());
		snprintf(bline, sizeof(bline), "get note %s message %s", bid, out_path);
		got = 0;
		/* ANSWERED BY SOMEBODY ELSE, sec 2179: nothing written here. */
		notes.read_apart = read_apart;
		read_later = 1;
		CHECK(ask(bline) == FZN_REPLY_ERROR && read_asked == 1u && access(out_path, F_OK) != 0,
		      "a mail somebody else writes out was written here too");
		snprintf(bline, sizeof(bline), "get note %s part 0 %s", bid, out_path);
		CHECK(ask(bline) == FZN_REPLY_ERROR && read_asked == 2u && access(out_path, F_OK) != 0,
		      "a part somebody else writes out was written here too");
		read_later = 0;
		snprintf(bline, sizeof(bline), "get note %s message %s", bid, out_path);
		CHECK(ask(bline) == FZN_REPLY_OK && (f = fopen(out_path, "rb")) != NULL
		              && (got = fread(back, 1u, sizeof(back), f), fclose(f) == 0) && got == len
		              && !memcmp(back, big, len),
		      "and written out as it came, byte for byte");
		/* ITS ATTACHMENTS, sec 1643: listed, the one set aside measured
		 * from its file; written out alone, base64 undone. */
		snprintf(bline, sizeof(bline), "get note %s parts", bid);
		CHECK(ask(bline) == FZN_REPLY_OK && !strcmp(detail_of(), "1 0 237600,image/jpeg,trip.jpg"),
		      "its photo listed: decoded size, type, name");
		snprintf(bline, sizeof(bline), "get note %s parts 1", bid);
		CHECK(ask(bline) == FZN_REPLY_OK && !strcmp(detail_of(), "1 1"), "a page past the last is empty");
		/* AND IN BINARY, sec 1973: the one part a row, measured, then ok. */
		{
			uint8_t ask_msg[34] = { FZN_CMD_NOTES, FZN_NOTES_LOCAL_OP_PARTS };

			hex_id(bid, ask_msg + 2);
			n_said = 0;
			CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, ask_msg, sizeof(ask_msg), bput, NULL)
			              && n_said == 2u && said[0][1] == FZN_NOTES_LOCAL_OP_PART_ROW && said[0][2] == 1u
			              && said[0][8] == 0x03u && said[0][9] == 0xa0u && said[0][10] == 0x20u
			              && said[0][11] == 10u && !memcmp(said[0] + 12, "image/jpeg", 10u)
			              && said[0][23] == 8u && !memcmp(said[0] + 24, "trip.jpg", 8u) && status_at(1, FZN_STATUS_OK),
			      "a mail's part asked in binary was not its row, measured, then ok");
		}
		snprintf(bline, sizeof(bline), "get note %s part 0 %s", bid, out_path);
		got = 0;
		CHECK(ask(bline) == FZN_REPLY_OK && !strcmp(detail_of(), "237600") && (f = fopen(out_path, "rb")) != NULL
		              && (got = fread(back, 1u, sizeof(back), f), fclose(f) == 0) && got == 237600u
		              && !memcmp(back, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz01ABC", 57u)
		              && !memcmp(back + got - 54u, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz01", 54u),
		      "and written out alone, fetched from its file and decoded");
		snprintf(bline, sizeof(bline), "get note %s part 1 %s", bid, out_path);
		CHECK(ask(bline) == FZN_REPLY_ERROR && has("no such part"), "a part not there refused");
		snprintf(bline, sizeof(bline), "get note %s part 0 relative", bid);
		CHECK(ask(bline) == FZN_REPLY_MALFORMED, "a relative path refused");
		notes.fetch_part = NULL;
		snprintf(bline, sizeof(bline), "get note %s parts", bid);
		CHECK(ask(bline) == FZN_REPLY_OK && !strcmp(detail_of(), "1 0 -,image/jpeg,trip.jpg"),
		      "with its file out of reach, still listed, its size not known");
		snprintf(bline, sizeof(bline), "get note %s part 0 %s", bid, out_path);
		CHECK(ask(bline) == FZN_REPLY_ERROR, "nor written");
		snprintf(bline, sizeof(bline), "get note %s mbox %s", folder, out_path);
		CHECK(ask(bline) == FZN_REPLY_OK && !strncmp(detail_of(), "1 1 ", 4u),
		      "nor written into the folder's mbox: left out and counted (sec 1655)");
		notes.fetch_part = part_fetch;
		CHECK(ask(bline) == FZN_REPLY_OK && !strncmp(detail_of(), "2 0 ", 4u) && (f = fopen(out_path, "rb")) != NULL
		              && (got = fread(back, 1u, sizeof(back), f), fclose(f) == 0) && got > len
		              && holds(back, got, big, len) && !holds(back, got, "X-Fuzznet-Part", 14u),
		      "with it, in the folder's mbox whole, its photo fetched back (sec 1655)");
		CHECK(put_file(big_path, forged, sizeof(forged) - 1u), "fixture: a forged one");
		snprintf(bline, sizeof(bline), "add import %s %s", folder, big_path);
		CHECK(ask(bline) == FZN_REPLY_OK && !strncmp(detail_of(), "0 0 0 1 0 0 0 0", 15u) && has("unparsed"),
		      "a message carrying the parts' header from outside refused as unparsed");
		/* PURGED, its part let go with it, sec 1645 -- and only then. */
		notes.drop_part = part_drop;
		parts_dropped[0] = '\0';
		snprintf(bline, sizeof(bline), "set note %s trash", bid);
		CHECK(ask(bline) == FZN_REPLY_OK && !parts_dropped[0], "a mail trashed keeps its part");
		CHECK(ask("remove note trash") == FZN_REPLY_OK && !strcmp(parts_dropped, "part0 "),
		      "a mail purged lets its part go, by its name");
		notes.drop_part = NULL;
		notes.keep_part = NULL;
		notes.fetch_part = NULL;
		for (k = 0; k < parts_n; k++)
			free(parts_kept[k]);
		parts_n = 0;
		CHECK(unlink(big_path) == 0 && unlink(out_path) == 0, "cleanup: big mail");
	}
	/* A PAGE ENDED BY THE BYTES IT KEPT, sec 1711: three mails with a
	 * photo each, the budget a byte -- a page a mail, NEXT 1, 2 and then 0,
	 * all three imported, each photo kept; at the default budget, one page. */
	{
		static char box[1200 * 1024];
		char box_path[96], bline[256], into[65];
		size_t len = 0, k, m;
		int bfd;

		for (m = 0; m < 3u; m++) {
			len += (size_t)snprintf(box + len, sizeof(box) - len,
			                        "From grace@example.org Wed Dec  4 12:00:00 2024\r\n"
			                        "From: Grace Hopper <grace@example.org>\r\nSubject: Photos %zu\r\n"
			                        "Message-ID: <photos%zu@example.org>\r\n"
			                        "Content-Type: multipart/mixed; boundary=\"cut\"\r\n\r\n"
			                        "--cut\r\nContent-Type: text/plain\r\n\r\nPhotos, part %zu.\r\n"
			                        "--cut\r\nContent-Type: image/jpeg\r\nContent-Transfer-Encoding: base64\r\n"
			                        "Content-Disposition: attachment; filename=p%zu.jpg\r\n\r\n",
			                        m, m, m, m);
			for (k = 0; k < 4400u; k++) {
				memcpy(box + len, "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAx\r\n", 74u);
				len += 74u;
			}
			len += (size_t)snprintf(box + len, sizeof(box) - len, "--cut--\r\n\r\n");
		}
		snprintf(box_path, sizeof(box_path), "/tmp/fzn-notes-box-XXXXXX");
		bfd = mkstemp(box_path);
		CHECK(bfd >= 0 && close(bfd) == 0 && put_file(box_path, box, len), "fixture: an mbox of three photo mails");
		snprintf(bline, sizeof(bline), "add folder %s photos", folder);
		CHECK(ask(bline) == FZN_REPLY_OK, "fixture: a folder for them");
		take_id(into);
		notes.keep_part = part_keep;
		notes.fetch_part = part_fetch;
		notes.import_budget = 1u;
		parts_n = 0;
		snprintf(bline, sizeof(bline), "add import %s %s", into, box_path);
		CHECK(ask(bline) == FZN_REPLY_OK && !strcmp(detail_of(), "1 0 0 0 0 0 0 1"), "a page past its budget did not end after one mail");
		snprintf(bline, sizeof(bline), "add import %s 1 %s", into, box_path);
		CHECK(ask(bline) == FZN_REPLY_OK && !strcmp(detail_of(), "1 0 0 0 0 0 0 2"), "the second page did not take the second mail alone");
		/* UNDER WAY, sec 1729: the import named among the host's long work,
		 * the entries read so far and since its first page; gone a minute
		 * after a page, and gone when the last page ends it. */
		{
			uint64_t done = 0, since = 0;
			char what[96] = "";
			const char *base = strrchr(box_path, '/') + 1;

			CHECK(fzn_node_notes_importing(clock_ms, &done, &since, what, sizeof(what)) && done == 2u
			              && !strcmp(what, base) && since > 0u && since <= clock_ms / 1000u,
			      "an import part way was not said with what is read and what it is");
			CHECK(!fzn_node_notes_importing(clock_ms + 61000u, &done, &since, what, sizeof(what)),
			      "an import no page followed for a minute was still said");
		}
		snprintf(bline, sizeof(bline), "add import %s 2 %s", into, box_path);
		CHECK(ask(bline) == FZN_REPLY_OK && !strcmp(detail_of(), "1 0 0 0 0 0 0 0") && parts_n == 3u,
		      "the last page did not end the import, or a photo was not kept");
		{
			uint64_t done = 0, since = 0;

			CHECK(!fzn_node_notes_importing(clock_ms, &done, &since, NULL, 0u),
			      "an import ended was still said as under way");
		}
		/* AT THE DEFAULT, the same three in one page, held already. */
		notes.import_budget = 0u;
		snprintf(bline, sizeof(bline), "add import %s %s", into, box_path);
		CHECK(ask(bline) == FZN_REPLY_OK && !strcmp(detail_of(), "0 3 0 0 0 0 0 0"),
		      "at the default budget three small mails were not one page");
		/* HELD ALREADY, NOTHING SET ASIDE AGAIN (sec 1711): the re-import
		 * kept no part -- each would be a file no note names. */
		CHECK(parts_n == 3u, "a re-imported mail held already had its parts put again");
		/* THE FOLDER WRITTEN A PAGE AT A TIME where a page runs out of
		 * time, sec 2179: the same file as in one. */
		{
			static uint8_t one[1200 * 1024], paged[1200 * 1024];
			char one_path[112], paged_path[112];
			size_t from = 0, one_n = 0, pages = 0;
			unsigned long wrote, left, bytes;
			FILE *f;

			snprintf(one_path, sizeof(one_path), "%s.one", box_path);
			snprintf(paged_path, sizeof(paged_path), "%s.paged", box_path);
			snprintf(bline, sizeof(bline), "get note %s mbox %s", into, one_path);
			CHECK(ask(bline) == FZN_REPLY_OK && !strncmp(detail_of(), "3 0 ", 4u), "fixture: the folder in one page");
			/* AND BY SOMEBODY ELSE: not here. */
			notes.read_apart = read_apart;
			read_later = 1;
			snprintf(bline, sizeof(bline), "get note %s mbox %s", into, paged_path);
			CHECK(ask(bline) == FZN_REPLY_ERROR && access(paged_path, F_OK) != 0,
			      "a folder somebody else writes out was written here too");
			read_later = 0;
			notes.fetch_part = part_fetch_slow;
			notes.import_ms = 1u;
			for (pages = 0; pages < 9u; pages++) {
				if (from)
					snprintf(bline, sizeof(bline), "get note %s mbox %zu %s", into, from, paged_path);
				else
					snprintf(bline, sizeof(bline), "get note %s mbox %s", into, paged_path);
				if (ask(bline) != FZN_REPLY_OK
				    || sscanf(detail_of(), "%lu %lu %lu %zu", &wrote, &left, &bytes, &from) != 4 || wrote == 0u
				    || !from)
					break;
			}
			notes.import_ms = 600000u;
			notes.fetch_part = part_fetch;
			CHECK(pages == 2u && !from && (f = fopen(one_path, "rb")) != NULL
			              && (one_n = fread(one, 1u, sizeof(one), f)) > 900000u && fclose(f) == 0
			              && (f = fopen(paged_path, "rb")) != NULL && fread(paged, 1u, sizeof(paged), f) == one_n
			              && fclose(f) == 0 && !memcmp(one, paged, one_n),
			      "a folder's pages did not end by their time, or are not the folder in one");
			/* EACH PAGE WRITTEN BY A CHILD, sec 2184: where the next begins is known
			 * here only from it, and one that ended in the middle is not added to. */
			{
				char *const told = mmap(NULL, 256u, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);

				CHECK(told != MAP_FAILED, "fixture: a word from the child");
				notes.fetch_part = part_fetch_slow;
				notes.import_ms = 1u;
				read_child = 1;
				for (pages = 0, from = 0; told != MAP_FAILED && pages < 9u; pages++) {
					fzn_reply_t said;

					if (from)
						snprintf(bline, sizeof(bline), "get note %s mbox %zu %s", into, from, paged_path);
					else
						snprintf(bline, sizeof(bline), "get note %s mbox %s", into, paged_path);
					told[0] = '\0';
					said = ask(bline);
					if (read_pid == 0) {
						snprintf(told, 256u, "%s", said == FZN_REPLY_OK ? detail_of() : "refused");
						_exit(0);
					}
					if (sscanf(told, "%lu %lu %lu %zu", &wrote, &left, &bytes, &from) != 4 || !from)
						break;
				}
				CHECK(pages == 2u && !from && (f = fopen(paged_path, "rb")) != NULL
				              && fread(paged, 1u, sizeof(paged), f) == one_n && fclose(f) == 0
				              && !memcmp(one, paged, one_n),
				      "a folder whose pages a child each wrote is not the folder in one");
				read_child = 0;
				snprintf(bline, sizeof(bline), "get note %s mbox %s", into, paged_path);
				CHECK(ask(bline) == FZN_REPLY_OK && sscanf(detail_of(), "%lu %lu %lu %zu", &wrote, &left, &bytes, &from) == 4
				              && from == 1u,
				      "fixture: a first page of one");
				snprintf(bline, sizeof(bline), "get note %s mbox 1 %s", into, paged_path);
				read_child = 2;
				CHECK(ask(bline) == FZN_REPLY_ERROR, "fixture: a child that ends at once");
				read_child = 0;
				CHECK(ask(bline) == FZN_REPLY_ERROR && has("begin it again"),
				      "a page was added to a file a child left in the middle");
				read_pid = -1;
				notes.import_ms = 600000u;
				notes.fetch_part = part_fetch;
				if (told != MAP_FAILED)
					(void)munmap(told, 256u);
			}
			CHECK(unlink(one_path) == 0 && unlink(paged_path) == 0, "cleanup: the folder's files");
		}
		/* A MAIL OF MORE THAN IS PUT IN THE CALL, sec 2179: a page to itself,
		 * run again once its photo is put, and nothing made before. */
		for (k = 0; k < parts_n; k++)
			free(parts_kept[k]);
		parts_n = 0;
		snprintf(bline, sizeof(bline), "add folder %s apart", folder);
		CHECK(ask(bline) == FZN_REPLY_OK, "fixture: another folder for them");
		take_id(into);
		/* THREE NOT HELD YET: the same, of other names. */
		for (k = 0; k + 7u < len; k++)
			if (!memcmp(box + k, "<photos", 7u))
				box[k + 1u] = 'q';
		CHECK(put_file(box_path, box, len), "fixture: three others");
		parts_of = &notes;
		notes.keep_part = part_keep_apart;
		notes.at_once = at_once;
		most_at_once = 1000u;
		parts_not_yet = 1u;
		parts_asked_apart = 0u;
		snprintf(bline, sizeof(bline), "add import %s %s", into, box_path);
		CHECK(ask(bline) == FZN_REPLY_ERROR && parts_n == 0u && parts_asked_apart == 1u,
		      "a mail whose photo is being put was answered, or the next was gone on to");
		snprintf(bline, sizeof(bline), "list note %s", into);
		CHECK(ask(bline) == FZN_REPLY_OK && !has(",Photos"), "a mail was made before its photo was put");
		snprintf(bline, sizeof(bline), "add import %s %s", into, box_path);
		CHECK(ask(bline) == FZN_REPLY_OK && !strcmp(detail_of(), "1 0 0 0 0 0 0 1") && parts_n == 1u,
		      "asked again, the mail was not made with its photo, or the next large one was taken beside it");
		most_at_once = 1u << 20;
		parts_not_yet = 1u;
		parts_asked_apart = 0u;
		snprintf(bline, sizeof(bline), "add import %s 1 %s", into, box_path);
		CHECK(ask(bline) == FZN_REPLY_OK && !strcmp(detail_of(), "2 0 0 0 0 0 0 0") && parts_n == 3u
		              && parts_asked_apart == 0u,
		      "mails small enough to be put in the call were put apart, or a page each");
		notes.at_once = NULL;
		for (k = 0; k < parts_n; k++)
			free(parts_kept[k]);
		parts_n = 0;
		notes.keep_part = NULL;
		notes.fetch_part = NULL;
		CHECK(unlink(box_path) == 0, "cleanup: the mbox");
	}
	/* A NEW EVENT, sec 1628: `add event`, on today's date, all day; a text
	 * that is no event refused. */
	{
		char made[65], eline[160];

		snprintf(eline, sizeof(eline), "add event %s Standup", folder);
		CHECK(ask(eline) == FZN_REPLY_OK, "an event is added");
		take_id(made);
		snprintf(eline, sizeof(eline), "get note %s", made);
		CHECK(ask(eline) == FZN_REPLY_OK && !strncmp(detail_of(), "6 0 ", 4u), "of the EVENT type");
		snprintf(eline, sizeof(eline), "get note %s ical", made);
		CHECK(ask(eline) == FZN_REPLY_OK && has("SUMMARY:Standup") && has("DTSTART;VALUE=DATE:"),
		      "on a day, all day");
		snprintf(eline, sizeof(eline), "set note %s text not an event", made);
		CHECK(ask(eline) != FZN_REPLY_OK, "a text that is no event is refused");
	}
	/* A NEW ENTRY, sec 1624: `add person`, begun with no fields; its text
	 * is an entry's or not set at all. */
	{
		char made[65], pline[160];

		snprintf(pline, sizeof(pline), "add person %s Nils Holm", folder);
		CHECK(ask(pline) == FZN_REPLY_OK, "an entry is added");
		take_id(made);
		snprintf(pline, sizeof(pline), "get note %s", made);
		CHECK(ask(pline) == FZN_REPLY_OK && !strncmp(detail_of(), "5 0 ", 4u), "of the PERSON type");
		snprintf(pline, sizeof(pline), "get note %s vcard", made);
		CHECK(ask(pline) == FZN_REPLY_OK && has("FN:Nils%20Holm%0d%0aEND:VCARD"), "with a name and no fields");
		snprintf(pline, sizeof(pline), "set note %s text not an entry", made);
		CHECK(ask(pline) != FZN_REPLY_OK, "a text that is not an entry's fields is refused");
	}
	CHECK(unlink(path) == 0, "cleanup: the address book");
}

static void test_import(void)
{
	static const char milk[] = "{\"title\":\"milk\",\"textContent\":\"two pints\","
	                           "\"createdTimestampUsec\":1700000000123456}";
	static const char eggs[] = "{\"title\":\"eggs\",\"textContent\":\"a dozen\","
	                           "\"createdTimestampUsec\":1700000000999000}";
	static const char ics[] = "BEGIN:VCALENDAR\r\n"
	                          "BEGIN:VJOURNAL\r\nSUMMARY:first\r\nDESCRIPTION:one\r\n"
	                          "CREATED:20231114T221320Z\r\nEND:VJOURNAL\r\n"
	                          "BEGIN:VJOURNAL\r\nSUMMARY:second\r\nEND:VJOURNAL\r\n"
	                          "END:VCALENDAR\r\n";
	char dir[64], f_milk[96], f_eggs[96], f_junk[96], f_photo[96], f_big[96], f_ics[96];
	char f_txt[96], f_tea[96], folder[65], line[400];
	static char big[FZN_NODE_NOTES_IMPORT_FILE_MAX + 2u];

	setup(0);
	/* A NAME NO EARLIER RUN HOLDS, sec 1104: a killed run left its pid-named
	 * directory behind, the pid came round again, and mkdir failed the suite. */
	snprintf(dir, sizeof(dir), "/tmp/fzn-notes-import-XXXXXX");
	const int made = mkdtemp(dir) != NULL;
	snprintf(f_milk, sizeof(f_milk), "%s/milk.json", dir);
	snprintf(f_eggs, sizeof(f_eggs), "%s/eggs.json", dir);
	snprintf(f_junk, sizeof(f_junk), "%s/junk.json", dir);
	snprintf(f_photo, sizeof(f_photo), "%s/photo.jpg", dir);
	snprintf(f_big, sizeof(f_big), "%s.big.json", dir);
	snprintf(f_ics, sizeof(f_ics), "%s.ics", dir);
	snprintf(f_txt, sizeof(f_txt), "%s.dat", dir);
	snprintf(f_tea, sizeof(f_tea), "%s.tea.json", dir);
	CHECK(made && put_file(f_milk, milk, sizeof(milk) - 1u)
	              && put_file(f_eggs, eggs, sizeof(eggs) - 1u) && put_file(f_junk, "nope", 4u)
	              && put_file(f_photo, "\xff\xd8", 2u) && put_file(f_ics, ics, sizeof(ics) - 1u)
	              && put_file(f_txt, "x", 1u),
	      "fixture: a Takeout directory, a calendar and a text file");
	CHECK(ask("add folder top Imported") == FZN_REPLY_OK, "fixture: a folder to import into");
	take_id(folder);

	snprintf(line, sizeof(line), "add import %s %s", folder, dir);
	CHECK(ask_as(FZN_ORIGIN_LOCAL, line) == FZN_REPLY_DENIED,
	      "another user may not make the node read a path");
	CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "2 0 0 1 0 0 0 0 ", 16u),
	      "a Takeout imports its two notes and refuses the one that will not parse");
	CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "0 2 0 1 0 0 0 0", 15u),
	      "a second import recognises both and writes nothing");
	snprintf(line, sizeof(line), "add import %s %s", folder, f_ics);
	CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "2 0 1 0 0 0 0 0"),
	      "a KNotes calendar imports both journals, one of them undated");
	snprintf(line, sizeof(line), "list note %s", folder);
	CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "4 0", 3u) && has(",milk")
	              && has(",eggs") && has(",first") && has(",second"),
	      "all four are in the folder");

	/* BY WHAT IT HOLDS, NOT ITS NAME, sec 982: the same calendar saved as
	 * `.txt`, and a Keep note with no suffix, are each recognised. */
	{
		char cal_txt[112], bare[112];

		snprintf(cal_txt, sizeof(cal_txt), "%s.cal.txt", dir);
		snprintf(bare, sizeof(bare), "%s.milk", dir);
		CHECK(put_file(cal_txt, ics, sizeof(ics) - 1u) && put_file(bare, milk, sizeof(milk) - 1u),
		      "fixture: a calendar and a note under other names");
		snprintf(line, sizeof(line), "add import %s %s", folder, cal_txt);
		CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "1 1 1 0 0 0 0 0"),
		      "a calendar named .txt is read as one: its dated note is here already, and "
		      "its undated one imported again, as sec 440 has it");
		snprintf(line, sizeof(line), "add import %s %s", folder, bare);
		CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "0 1 ", 4u),
		      "a Keep note with no suffix is read as one");
		CHECK(unlink(cal_txt) == 0 && unlink(bare) == 0, "cleanup: the renamed exports");
	}

	/* FROM THE ARCHIVE'S TOP, sec 985: the notes in `Takeout/Keep` are
	 * found from the folder extracted, and from `Takeout` in it. */
	{
		char top[112], take[128], keep[136], one[160];

		snprintf(top, sizeof(top), "%s.archive", dir);
		snprintf(take, sizeof(take), "%s/Takeout", top);
		snprintf(keep, sizeof(keep), "%s/Keep", take);
		snprintf(one, sizeof(one), "%s/milk.json", keep);
		CHECK(mkdir(top, 0700) == 0 && mkdir(take, 0700) == 0 && mkdir(keep, 0700) == 0
		              && put_file(one, milk, sizeof(milk) - 1u),
		      "fixture: an extracted archive");
		snprintf(line, sizeof(line), "add import %s %s", folder, top);
		CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "0 1 0 0 0 0 0 0"),
		      "the archive's top finds Takeout/Keep, and its note is here already");
		snprintf(line, sizeof(line), "add import %s %s", folder, take);
		CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "0 1 0 0 0 0 0 0"),
		      "and so does Takeout");
		CHECK(unlink(one) == 0 && rmdir(keep) == 0 && rmdir(take) == 0 && rmdir(top) == 0,
		      "cleanup: the archive");
	}

	/* A FOLDER OF TEXT FILES, sec 2195, and one in it: a note each, the inner
	 * a folder here, made once however often it is read, and none for one with
	 * no note in it; a link and another service's JSON below left alone. */
	{
		char top[112], in[128], bare[128], f[5][160], into[65], inner[65] = "";

		snprintf(top, sizeof(top), "%s.vault", dir);
		snprintf(in, sizeof(in), "%s/Food", top);
		snprintf(bare, sizeof(bare), "%s/Pictures", top);
		snprintf(f[0], sizeof(f[0]), "%s/hut.md", top);
		snprintf(f[1], sizeof(f[1]), "%s/soup.txt", in);
		snprintf(f[2], sizeof(f[2]), "%s/plugin.json", in);
		snprintf(f[3], sizeof(f[3]), "%s/link.md", in);
		snprintf(f[4], sizeof(f[4]), "%s/a.jpg", bare);
		CHECK(mkdir(top, 0700) == 0 && mkdir(in, 0700) == 0 && mkdir(bare, 0700) == 0 && put_file(f[0], "key under the stone", 19u)
		              && put_file(f[1], "beans", 5u) && put_file(f[2], "{}", 2u) && symlink(f[0], f[3]) == 0
		              && put_file(f[4], "jpeg", 4u),
		      "fixture: a folder of notes as another program keeps them");
		CHECK(ask("add folder top Vault") == FZN_REPLY_OK, "fixture: a folder for them");
		take_id(into);
		snprintf(line, sizeof(line), "add import %s %s", into, top);
		CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "2 0 0 1 0 0 0 0 ", 16u) && has("link.md"),
		      "a folder of text files is not a note each, or a link in it was followed unsaid");
		CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "0 2 0 1 ", 8u), "read again, its notes are not known");
		snprintf(line, sizeof(line), "list note %s", into);
		CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "2 0", 3u) && has(",hut") && has(",Food") && !has("Pictures"),
		      "the inner folder was made twice, or an empty one was");
		{
			const char *at = strstr(detail_of(), ",Food"), *start = at;

			while (start && start > detail_of() && start[-1] != ' ')
				start--;
			if (start)
				(void)snprintf(inner, sizeof(inner), "%.64s", start);
		}
		snprintf(line, sizeof(line), "list note %s", inner);
		CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "1 0", 3u) && has(",soup"), "the inner folder does not hold its note");
		for (size_t k = 0; k < 5u; k++)
			CHECK(unlink(f[k]) == 0, "cleanup: a file of the folder");
		CHECK(rmdir(in) == 0 && rmdir(bare) == 0 && rmdir(top) == 0, "cleanup: the folder");
	}

	/* WITH FILES BESIDE IT, sec 985: imported, and counted ATTACHED. */
	{
		static const char photo[] = "{\"title\":\"beach\",\"textContent\":\"sand\","
		                            "\"color\":\"BLUE\",\"createdTimestampUsec\":1700000000777000,"
		                            "\"attachments\":[{\"filePath\":\"beach.jpg\"}]}";
		char f_beach[112];

		snprintf(f_beach, sizeof(f_beach), "%s.beach.json", dir);
		snprintf(line, sizeof(line), "add import %s %s", folder, f_beach);
		CHECK(put_file(f_beach, photo, sizeof(photo) - 1u) && ask(line) == FZN_REPLY_OK
		              && !strcmp(detail_of(), "1 0 0 0 0 1 0 0"),
		      "a note with a file beside it is imported and counted as attached");
		snprintf(line, sizeof(line), "list note %s", folder);
		{
			const char *at = ask(line) == FZN_REPLY_OK ? strstr(detail_of(), ",beach,") : NULL;
			const char *start = at;
			char id[65];

			while (start && start > detail_of() && start[-1] != ' ')
				start--;
			CHECK(start && (size_t)(strchr(start, ',') - start) == 64u,
			      "fixture: the attached note listed");
			if (start) {
				memcpy(id, start, 64u);
				id[64] = '\0';
				snprintf(line, sizeof(line), "get note %s meta", id);
				CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "CBF0F8FF ", 9u),
				      "and its Keep colour is the note's");
			}
		}
		CHECK(unlink(f_beach) == 0, "cleanup: the attached note");

		/* AND BROUGHT, sec 1853, where this host keeps files: a picture under
		 * its note by its name, `.jpeg` found as `.jpg`; one missing, one that
		 * leads out of the folder and a link left and said to be. */
		{
			static const char sea[] = "{\"title\":\"sea\",\"textContent\":\"salt\",\"createdTimestampUsec\":1700000000888000,"
			                          "\"attachments\":[{\"filePath\":\"a.jpeg\",\"mimetype\":\"image/jpeg\"},"
			                          "{\"filePath\":\"b.3gp\"},{\"filePath\":\"../secret\"},{\"filePath\":\"sub/in.png\"},{\"filePath\":\"link.png\"},"
			                          "{\"filePath\":\"gone.png\"}]}",
			                  only[] = "{\"title\":\"\",\"createdTimestampUsec\":1700000000999000,"
			                           "\"attachments\":[{\"filePath\":\"b.3gp\"}]}";
			char d[112], f[5][136], sub[136], in[160], secret[112], id[65] = "";
			const char *row;
			size_t i;

			snprintf(d, sizeof(d), "%s.keepfiles", dir);
			snprintf(secret, sizeof(secret), "%s.secret", dir);
			snprintf(f[0], sizeof(f[0]), "%s/sea.json", d);
			snprintf(f[1], sizeof(f[1]), "%s/a.jpg", d);
			snprintf(f[2], sizeof(f[2]), "%s/b.3gp", d);
			snprintf(f[3], sizeof(f[3]), "%s/only.json", d);
			snprintf(f[4], sizeof(f[4]), "%s/link.png", d);
			snprintf(sub, sizeof(sub), "%s/sub", d);
			snprintf(in, sizeof(in), "%s/in.png", sub);
			CHECK(mkdir(d, 0700) == 0 && mkdir(sub, 0700) == 0 && put_file(in, "deeper", 6u) && put_file(f[0], sea, sizeof(sea) - 1u) && put_file(f[1], "jpeg", 4u)
			              && put_file(f[2], "sound", 5u) && put_file(secret, "secret", 6u) && symlink(secret, f[4]) == 0,
			      "fixture: a Keep note and its files");
			snprintf(line, sizeof(line), "add import %s %s", folder, d);
			CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "1 0 0 0 0 1 0 0"),
			      "a host that keeps no files imports the note, and says they stayed");
			notes.keep_file = keep_beside;
			beside_kept[0] = '\0';
			CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "0 1 0 0 0 1 0 0") && strstr(beside_kept, "/a.jpg ")
			              && strstr(beside_kept, "/b.3gp ") && !strstr(beside_kept, "secret") && !strstr(beside_kept, "link")
			              && !strstr(beside_kept, "in.png"),
			      "imported again by one that does, the note's files are not brought, or one it must not read is");
			snprintf(line, sizeof(line), "list note %s", folder);
			row = ask(line) == FZN_REPLY_OK ? strstr(detail_of(), ",sea,") : NULL;
			while (row && row > detail_of() && row[-1] != ' ')
				row--;
			if (row) {
				memcpy(id, row, 64u);
				id[64] = '\0';
			}
			snprintf(line, sizeof(line), "list note %s", id);
			CHECK(row && ask(line) == FZN_REPLY_OK && strstr(detail_of(), ",a.jpeg,") && strstr(detail_of(), ",b.3gp,"),
			      "and they are not under it by the names the export gives");
			beside_kept[0] = '\0';
			CHECK(put_file(f[3], only, sizeof(only) - 1u), "fixture: a note that is a recording and nothing else");
			snprintf(line, sizeof(line), "add import %s %s", folder, d);
			CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "1 1 0 0 0 1 0 0") && !strstr(beside_kept, "a.jpg")
			              && strstr(beside_kept, "/b.3gp "),
			      "a note that is only a recording is refused, or files brought before are brought twice");
			/* MORE OF THEM THAN IS PUT IN THE CALL, sec 2179: a page to the
			 * note, run again once they are put, the note not made before --
			 * and nothing asked for files that are under it already. */
			{
				static const char surf[] = "{\"title\":\"surf\",\"textContent\":\"x\",\"createdTimestampUsec\":1700000001888000,"
				                           "\"attachments\":[{\"filePath\":\"a.jpg\"},{\"filePath\":\"b.3gp\"},{\"filePath\":\"gone.png\"}]}",
				                  heard[] = "{\"title\":\"heard\",\"textContent\":\"x\",\"createdTimestampUsec\":1700000001999000,"
				                            "\"attachments\":[{\"filePath\":\"b.3gp\"}]}";
				char into[65];

				CHECK(put_file(f[0], surf, sizeof(surf) - 1u) && put_file(f[3], heard, sizeof(heard) - 1u),
				      "fixture: two notes not held yet");
				snprintf(line, sizeof(line), "add folder %s apart files", folder);
				CHECK(ask(line) == FZN_REPLY_OK, "fixture: a folder for the same notes");
				take_id(into);
				notes.at_once = at_once;
				notes.file_apart = file_apart;
				most_at_once = 4u;
				files_not_yet = 1u;
				files_asked_apart = 0u;
				beside_kept[0] = '\0';
				snprintf(line, sizeof(line), "add import %s %s", into, d);
				CHECK(ask(line) == FZN_REPLY_ERROR && files_asked_apart == 1u && !beside_kept[0],
				      "a note whose file is being put was answered");
				CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "1 0 0 0 0 0 0 1") && files_asked_apart == 2u,
				      "asked again, the note was not made alone, or was made twice");
				snprintf(line, sizeof(line), "add import %s 1 %s", into, d);
				CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "1 0 0 0 0 1 0 0") && files_asked_apart == 4u,
				      "the second note's files were not each asked for");
				snprintf(line, sizeof(line), "add import %s %s", into, d);
				CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "0 2 0 0 0 1 0 0") && files_asked_apart == 4u,
				      "files already under their notes were put again, or given a page");
				notes.at_once = NULL;
				notes.file_apart = NULL;
			}
			notes.keep_file = NULL;
			for (i = 0; i < 5u; i++)
				CHECK(unlink(f[i]) == 0, "cleanup: a Keep note's file");
			CHECK(unlink(in) == 0 && rmdir(sub) == 0 && unlink(secret) == 0 && rmdir(d) == 0, "cleanup: the Keep notes' folder");
		}
	}

	/* A PAGE AT A TIME, sec 991: ten notes in pages of four are three pages,
	 * and a second import recognises them in the same three. */
	{
		char many[112], one[160], page[3][400];
		int i2;

		snprintf(many, sizeof(many), "%s.many", dir);
		CHECK(mkdir(many, 0700) == 0, "fixture: a Takeout of ten");
		for (i2 = 0; i2 < 10; i2++) {
			char json[160];
			int jn = snprintf(json, sizeof(json),
			                  "{\"title\":\"m%d\",\"textContent\":\"x\","
			                  "\"createdTimestampUsec\":%d000000}",
			                  i2, 1500000000 + i2);

			snprintf(one, sizeof(one), "%s/m%02d.json", many, i2);
			if (!put_file(one, json, (size_t)jn))
				break;
		}
		CHECK(i2 == 10, "fixture: ten notes written");
		notes.import_batch = 4u;
		snprintf(page[0], sizeof(page[0]), "add import %s %s", folder, many);
		snprintf(page[1], sizeof(page[1]), "add import %s 4 %s", folder, many);
		snprintf(page[2], sizeof(page[2]), "add import %s 8 %s", folder, many);
		CHECK(ask(page[0]) == FZN_REPLY_OK && !strcmp(detail_of(), "4 0 0 0 0 0 0 4"),
		      "the first page is four notes, and says where the next begins");
		CHECK(ask(page[1]) == FZN_REPLY_OK && !strcmp(detail_of(), "4 0 0 0 0 0 0 8"),
		      "the second is the next four");
		CHECK(ask(page[2]) == FZN_REPLY_OK && !strcmp(detail_of(), "2 0 0 0 0 0 0 0"),
		      "the third is the last two, and says it is the last");
		CHECK(ask(page[0]) == FZN_REPLY_OK && !strcmp(detail_of(), "0 4 0 0 0 0 0 4")
		              && ask(page[1]) == FZN_REPLY_OK && !strcmp(detail_of(), "0 4 0 0 0 0 0 8")
		              && ask(page[2]) == FZN_REPLY_OK && !strcmp(detail_of(), "0 2 0 0 0 0 0 0"),
		      "imported again, the same pages recognise all ten");
		/* A CALENDAR PAGED, its entries counted by the parser's own order:
		 * the dated one here already, then the undated one, which sec 440
		 * imports every time. */
		notes.import_batch = 1u;
		snprintf(page[0], sizeof(page[0]), "add import %s %s", folder, f_ics);
		snprintf(page[1], sizeof(page[1]), "add import %s 1 %s", folder, f_ics);
		CHECK(ask(page[0]) == FZN_REPLY_OK && !strcmp(detail_of(), "0 1 0 0 0 0 0 1")
		              && ask(page[1]) == FZN_REPLY_OK && !strcmp(detail_of(), "1 0 1 0 0 0 0 0"),
		      "a calendar is paged by its own entries, the first passed over on the second page");
		notes.import_batch = 0u;
		for (i2 = 0; i2 < 10; i2++) {
			snprintf(one, sizeof(one), "%s/m%02d.json", many, i2);
			(void)unlink(one);
		}
		CHECK(rmdir(many) == 0, "cleanup: the Takeout of ten");
	}

	/* IN ORDER OF NAME, sec 885, whatever order the filesystem gives, and a
	 * calendar in a directory read as a calendar. Ten names, so a hash order
	 * that happens to sort is one in millions. */
	{
		static const char *const WORDS[] = { "alpha", "bravo", "charlie", "delta", "echo",
		                                     "foxtrot", "golf", "hotel", "india", "juliet" };
		char sub[96], one[160], json[160], names[96];
		const char *at = NULL;
		size_t i;
		int in_order = 1;

		snprintf(sub, sizeof(sub), "%s/ordered", dir);
		CHECK(mkdir(sub, 0700) == 0, "fixture: a directory of ten notes");
		for (i = 10u; i > 0u; i--) {
			snprintf(one, sizeof(one), "%s/%zu-%s.json", sub, i - 1u, WORDS[i - 1u]);
			snprintf(json, sizeof(json), "{\"title\":\"%s\",\"textContent\":\"t\","
			         "\"createdTimestampUsec\":17000000000%02zu000}", WORDS[i - 1u], i);
			CHECK(put_file(one, json, strlen(json)), "fixture: a note of the ten");
		}
		snprintf(one, sizeof(one), "%s/z.ics", sub);
		CHECK(put_file(one, ics, sizeof(ics) - 1u), "fixture: a calendar among them");
		CHECK(ask("add folder top Ordered") == FZN_REPLY_OK, "fixture: a folder for the ten");
		take_id(names);
		snprintf(line, sizeof(line), "add import %s %s", names, sub);
		CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "11 1 1 0 0", 10u),
		      "a directory's ten notes import, and its calendar is read: its dated journal "
		      "already here, its undated one with nothing to know it by");
		snprintf(line, sizeof(line), "list note %s", names);
		CHECK(ask(line) == FZN_REPLY_OK, "the ten are listed");
		for (i = 0; i < 10u; i++) {
			char want[32];
			const char *here;

			snprintf(want, sizeof(want), ",%s", WORDS[i]);
			here = strstr(detail_of(), want);
			if (!here || (at && here < at))
				in_order = 0;
			at = here;
		}
		CHECK(in_order, "a directory's notes are listed in order of their names");
		for (i = 0; i < 10u; i++) {
			snprintf(one, sizeof(one), "%s/%zu-%s.json", sub, i, WORDS[i]);
			CHECK(unlink(one) == 0, "cleanup: a note of the ten");
		}
		snprintf(one, sizeof(one), "%s/z.ics", sub);
		CHECK(unlink(one) == 0, "cleanup: the calendar among them");
		/* A PAGE BEGUN PAST A MESSAGE READ AS TWO, sec 2420: counted as one, a note after it was
		 * in no page and in no list of what was refused. */
		{
			static const char two[] = "From anna@example.org Tue Dec  3 12:00:00 2024\nFrom: Anna <anna@example.org>\nSubject: One\nMessage-ID: <p1@example.org>\n"
			                          "Date: Tue, 3 Dec 2024 12:00:00 +0000\n\nsaid\n\n"
			                          "From what I hear: nothing\nSubject: two\n\nmore\n";

			snprintf(one, sizeof(one), "%s/a.eml", sub);
			CHECK(put_file(one, two, sizeof(two) - 1u), "fixture: a message with a line that begins as an mbox's does");
			snprintf(one, sizeof(one), "%s/b.txt", sub);
			CHECK(put_file(one, "bee", 3u), "fixture: a note after it");
			snprintf(one, sizeof(one), "%s/c.txt", sub);
			CHECK(put_file(one, "sea", 3u), "fixture: another");
			CHECK(ask("add folder top Paged") == FZN_REPLY_OK, "fixture: a folder");
			take_id(names);
			snprintf(line, sizeof(line), "add import %s 2 %s", names, sub);
			CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "2 0 0 0", 7u),
			      "a page begun past a message read as two passed over the note after it");
			for (i = 0; i < 3u; i++) {
				static const char *const NAMES[] = { "a.eml", "b.txt", "c.txt" };

				snprintf(one, sizeof(one), "%s/%s", sub, NAMES[i]);
				CHECK(unlink(one) == 0, "cleanup: a page's file");
			}
		}
		CHECK(rmdir(sub) == 0, "cleanup: the ordered directory");
	}

	/* PAST THE BOUND, REFUSED AND NAMED BY ITS FILE, never cut. */
	memset(big, ' ', sizeof(big));
	CHECK(put_file(f_big, big, FZN_NODE_NOTES_IMPORT_FILE_MAX + 1u),
	      "fixture: a Keep file one byte past the bound");
	snprintf(line, sizeof(line), "add import %s %s", folder, f_big);
	CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "0 0 0 1 0 0 0 0 ", 16u)
	              && has(" too-long,") && has(".big.json"),
	      "a file past the bound is refused and named");

	/* A HELD NOTE WHOSE CONTENT HAS NOT ARRIVED, sec 578: the entry is
	 * refused, counted PENDING, and named. */
	{
		static const char tea[] = "{\"title\":\"tea\",\"textContent\":\"green\","
		                          "\"createdTimestampUsec\":1700000000555000}";
		uint8_t root[FZN_BLOB_HASH_LEN];
		fzn_note_blob_ref_t ref;

		snprintf(line, sizeof(line), "add import %s %s", folder, f_tea);
		CHECK(put_file(f_tea, tea, sizeof(tea) - 1u) && ask(line) == FZN_REPLY_OK
		              && !strcmp(detail_of(), "1 0 0 0 0 0 0 0"),
		      "fixture: a note imported");
		blob_stub_last_root(root);
		memcpy(ref.root, root, sizeof(root));
		blob_stub_drop(&ref);
		CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "0 0 0 1 1 0 0 0 pending,tea"),
		      "imported again while its content is not here, it is refused as pending, "
		      "counted and named");
	}

	snprintf(line, sizeof(line), "add import %s %s", folder, f_txt);
	CHECK(ask(line) == FZN_REPLY_MALFORMED, "a file that is no export is malformed");
	snprintf(line, sizeof(line), "add import %s %s.none", folder, dir);
	CHECK(ask(line) == FZN_REPLY_ERROR, "a path that is not there is refused");
	snprintf(line, sizeof(line), "add import %s %s", "11111111111111111111111111111111"
	                                                   "11111111111111111111111111111111",
	         f_ics);
	CHECK(ask(line) == FZN_REPLY_ERROR, "a folder this node does not hold is refused");
	CHECK(ask("add import top") == FZN_REPLY_MALFORMED, "no path is malformed");

	(void)unlink(f_milk);
	(void)unlink(f_eggs);
	(void)unlink(f_junk);
	(void)unlink(f_photo);
	(void)unlink(f_big);
	(void)unlink(f_ics);
	(void)unlink(f_txt);
	(void)unlink(f_tea);
	CHECK(rmdir(dir) == 0, "the scratch directory is left empty and removed");
}

/* CHECKLISTS, sec 442: made, filled, ticked, reworded and emptied through
 * the verbs, and a list long enough to need a blob read back through it. */
static void test_checklist(void)
{
	char list[65], note[65], line[600];
	static char long_item[401];
	int i;

	setup(0);
	CHECK(ask("add list top shopping") == FZN_REPLY_OK, "a checklist is made");
	take_id(list);
	snprintf(line, sizeof(line), "get note %s items", list);
	CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "0 0"), "it starts empty");
	snprintf(line, sizeof(line), "add item %s milk, two pints", list);
	CHECK(ask(line) == FZN_REPLY_OK, "an item is added");
	snprintf(line, sizeof(line), "add item %s eggs", list);
	CHECK(ask(line) == FZN_REPLY_OK, "and another");
	snprintf(line, sizeof(line), "get note %s items", list);
	CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "2 0 0,milk%2c%20two%20pints 0,eggs"),
	      "both listed in order, unchecked, escaped so each stays one field");
	snprintf(line, sizeof(line), "set note %s item 1 check", list);
	CHECK(ask(line) == FZN_REPLY_OK, "the second is ticked");
	snprintf(line, sizeof(line), "set note %s item 0 text oat milk", list);
	CHECK(ask(line) == FZN_REPLY_OK, "the first is reworded");
	snprintf(line, sizeof(line), "get note %s items", list);
	CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "2 0 0,oat%20milk 1,eggs"),
	      "the tick and the rewording are both kept, and nothing else moved");
	snprintf(line, sizeof(line), "get note %s items 1", list);
	CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "2 1 1,eggs"), "a page from item 1");
	snprintf(line, sizeof(line), "set note %s item 1 uncheck", list);
	CHECK(ask(line) == FZN_REPLY_OK, "unticked");
	snprintf(line, sizeof(line), "remove item %s 0", list);
	CHECK(ask(line) == FZN_REPLY_OK, "the first removed");
	snprintf(line, sizeof(line), "get note %s items", list);
	CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "1 0 0,eggs"),
	      "one item is left, unticked");
	snprintf(line, sizeof(line), "remove item %s 5", list);
	CHECK(ask(line) == FZN_REPLY_ERROR, "an item that is not there is refused");
	snprintf(line, sizeof(line), "set note %s item 3 check", list);
	CHECK(ask(line) == FZN_REPLY_ERROR, "and cannot be ticked");
	snprintf(line, sizeof(line), "set note %s item 7 text far away", list);
	CHECK(ask(line) == FZN_REPLY_ERROR, "nor reworded into being past the end");
	snprintf(line, sizeof(line), "set note %s item 0 frobnicate", list);
	CHECK(ask(line) == FZN_REPLY_MALFORMED, "a change that is none is malformed");
	snprintf(line, sizeof(line), "add item %s", list);
	CHECK(ask(line) == FZN_REPLY_MALFORMED, "an item with no text is malformed");
	snprintf(line, sizeof(line), "add item %s x", list);
	CHECK(ask_as(FZN_ORIGIN_LOCAL, line) == FZN_REPLY_DENIED, "another user may not add one");
	/* A CHECKLIST'S TEXT IS ITS ITEMS, and not set over them. */
	snprintf(line, sizeof(line), "set note %s text [ ] eggs", list);
	CHECK(ask(line) == FZN_REPLY_ERROR, "a checklist's text is not set over its items");
	snprintf(line, sizeof(line), "get note %s items", list);
	CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "1 0 0,eggs"),
	      "and its items are as they were");

	CHECK(ask("add note top plain") == FZN_REPLY_OK, "fixture: a note that is no list");
	take_id(note);
	snprintf(line, sizeof(line), "add item %s x", note);
	CHECK(ask(line) == FZN_REPLY_ERROR, "a note that is no checklist takes no items");
	snprintf(line, sizeof(line), "get note %s items", note);
	CHECK(ask(line) == FZN_REPLY_ERROR, "and lists none");

	/* LONG ITEMS are sealed and read back through the blob, as any are. */
	memset(long_item, 'z', sizeof(long_item) - 1u);
	for (i = 0; i < 4; i++) {
		snprintf(line, sizeof(line), "add item %s %s", list, long_item);
		CHECK(ask(line) == FZN_REPLY_OK, "a long item is added");
	}
	snprintf(line, sizeof(line), "get note %s", list);
	CHECK(ask(line) == FZN_REPLY_OK && has(" blob "), "the list's items went into a blob");
	snprintf(line, sizeof(line), "set note %s item 4 check", list);
	CHECK(ask(line) == FZN_REPLY_OK, "an item in the blob is ticked");
	snprintf(line, sizeof(line), "get note %s items 4", list);
	CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "5 4 1,zzzz", 10u),
	      "and reads back ticked from the blob");
}

/* COLLECTING TEXTS, sec 443: a blob is kept while a note names it, in this
 * node's tree or a sharer's, and the verb drives the node's collect hook. */
static uint8_t offered[3][FZN_BLOB_HASH_LEN];
static int decisions[3];

static int fake_collect(void *ctx, int (*keep)(void *keep_ctx, const uint8_t *root),
                        void *keep_ctx, size_t *kept, size_t *removed)
{
	size_t i;

	(void)ctx;
	*kept = 0;
	*removed = 0;
	for (i = 0; i < 3u; i++) {
		decisions[i] = keep(keep_ctx, offered[i]);
		if (decisions[i])
			(*kept)++;
		else
			(*removed)++;
	}
	return 1;
}

/* A NOTE'S HISTORY, sec 581: what an edit supersedes is kept, listed
 * oldest first, its text kept by collection, pending once its text is gone,
 * and taken with the note by a purge. */
static void test_history(void)
{
	uint8_t first_root[FZN_BLOB_HASH_LEN], second_root[FZN_BLOB_HASH_LEN];
	fzn_note_blob_ref_t ref;
	char note[65], line[200];
	const char *a, *b;

	setup(0);
	/* NO HISTORY IN THE CACHE, so the verb below must read it afresh. */
	fzn_node_notes_history_refresh(&notes);
	CHECK(ask("add note top first") == FZN_REPLY_OK, "fixture: a note");
	take_id(note);
	blob_stub_last_root(first_root);
	snprintf(line, sizeof(line), "list history %s", note);
	CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "0 0"),
	      "a note never edited has a history");
	snprintf(line, sizeof(line), "set note %s title second", note);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: an edit");
	blob_stub_last_root(second_root);
	snprintf(line, sizeof(line), "set note %s title third", note);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: another");
	snprintf(line, sizeof(line), "list history %s", note);
	CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "2 0 ", 4u)
	              && (a = strstr(detail_of(), ",here,first")) != NULL
	              && (b = strstr(detail_of(), ",here,second")) != NULL && a < b
	              && !has(",third"),
	      "two edits did not leave the two earlier versions, oldest first");
	/* AND IN BINARY, sec 1973: from the second, its row, then ok. */
	{
		uint8_t ask_msg[38] = { FZN_CMD_NOTES, FZN_NOTES_LOCAL_OP_VERSIONS };

		hex_id(note, ask_msg + 2);
		ask_msg[37] = 1u;
		n_said = 0;
		CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, ask_msg, sizeof(ask_msg), bput, NULL)
		              && n_said == 2u && said[0][1] == FZN_NOTES_LOCAL_OP_VERSION_ROW && said[0][18] == 1u
		              && said[0][19] == 6u && !memcmp(said[0] + 20, "second", 6u) && status_at(1, FZN_STATUS_OK),
		      "a note's versions asked in binary from the second were not its row, then ok");
		ask_msg[37] = 3u;
		n_said = 0;
		CHECK(fzn_node_notes_binary(&notes, FZN_ORIGIN_SAME_USER, ask_msg, sizeof(ask_msg), bput, NULL)
		              && n_said == 1u && status_at(0, FZN_STATUS_ERROR),
		      "versions asked in binary past the last were not refused");
	}

	/* A TITLE AND A TEXT AT ONCE ARE ONE VERSION, sec 1866, with none between. */
	{
		char both[65], path[64];
		FILE *f;

		snprintf(path, sizeof(path), "/tmp/fzn-notes-both-%ld", (long)getpid());
		f = fopen(path, "wb");
		CHECK(f && fputs("new words", f) >= 0 && !fclose(f), "fixture: a text");
		CHECK(ask("add note top old") == FZN_REPLY_OK, "fixture: a note");
		take_id(both);
		snprintf(line, sizeof(line), "set note %s whole", both);
		CHECK(ask(line) == FZN_REPLY_MALFORMED, "a note was given no title and no text");
		snprintf(line, sizeof(line), "set note %s whole a%%20new%%20one %s", both, path);
		CHECK(ask(line) == FZN_REPLY_OK, "a title and a text were not taken at once");
		snprintf(line, sizeof(line), "list history %s", both);
		CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "1 0 ", 4u) && has(",here,old"), "the two left a version between them");
		snprintf(line, sizeof(line), "get note %s text", both);
		CHECK(ask(line) == FZN_REPLY_OK && has("new%20words"), "the text was not the one given");
		(void)unlink(path);
	}

	/* THE VERB READS THE HISTORY FIRST: the cache still holds none, and an
	 * earlier version's text offered to it is kept. */
	memcpy(offered[0], first_root, FZN_BLOB_HASH_LEN);
	memset(offered[1], 0x11, FZN_BLOB_HASH_LEN);
	memset(offered[2], 0x22, FZN_BLOB_HASH_LEN);
	notes.collect = fake_collect;
	CHECK(ask("remove text unused") == FZN_REPLY_OK && !strcmp(detail_of(), "2 1")
	              && decisions[0] && !decisions[1] && !decisions[2],
	      "the collect verb took an earlier version's text");
	notes.collect = NULL;
	fzn_node_notes_history_refresh(&notes);
	CHECK(fzn_node_notes_names_blob(&notes, first_root)
	              && fzn_node_notes_names_blob(&notes, second_root),
	      "collection would take an earlier version's text");
	/* A HISTORY THAT WILL NOT READ KEEPS EVERYTHING, as a tree that will
	 * not read does: a root nothing names is kept while it cannot list. */
	fail_list = FZN_PERSIST_NOTE_HISTORY;
	fzn_node_notes_history_refresh(&notes);
	CHECK(fzn_node_notes_names_blob(&notes, offered[1]),
	      "with the history unread, a text was let go");
	fail_list = (fzn_persist_slot_t)0;
	fzn_node_notes_history_refresh(&notes);
	CHECK(!fzn_node_notes_names_blob(&notes, offered[1]),
	      "with the history read again, a text nothing names was kept");

	/* AN EARLIER VERSION READ, sec 583, as `get note` reads the current. */
	snprintf(line, sizeof(line), "get history %s 0", note);
	CHECK(ask(line) == FZN_REPLY_OK && has(" blob ") && has(" first") && !has("second"),
	      "the oldest version's fields were not its own");
	snprintf(line, sizeof(line), "get history %s 2", note);
	CHECK(ask(line) == FZN_REPLY_ERROR, "a version past the last was answered");
	snprintf(line, sizeof(line), "get history %s 0 items", note);
	CHECK(ask(line) == FZN_REPLY_ERROR && has("checklist"),
	      "a text note's earlier version answered items");
	/* A CHECKLIST'S EARLIER ITEMS, sec 604, from that version's own text. */
	{
		char list[65];

		CHECK(ask("add list top Shopping") == FZN_REPLY_OK, "fixture: a checklist");
		take_id(list);
		snprintf(line, sizeof(line), "add item %s eggs", list);
		CHECK(ask(line) == FZN_REPLY_OK, "fixture: an item");
		snprintf(line, sizeof(line), "add item %s milk", list);
		CHECK(ask(line) == FZN_REPLY_OK, "fixture: another");
		snprintf(line, sizeof(line), "set note %s item 0 check", list);
		CHECK(ask(line) == FZN_REPLY_OK, "fixture: the first ticked");
		snprintf(line, sizeof(line), "list history %s", list);
		CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "3 0 ", 4u),
		      "fixture: three earlier versions of the checklist");
		snprintf(line, sizeof(line), "get history %s 2 items", list);
		CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "2 0 0,eggs 0,milk"),
		      "the version before the tick did not list both items unticked");
		snprintf(line, sizeof(line), "get history %s 1 items", list);
		CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "1 0 0,eggs"),
		      "the version with one item did not list it");
		snprintf(line, sizeof(line), "get history %s 2 items 1", list);
		CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "2 1 0,milk"),
		      "an earlier version's items did not page");
		snprintf(line, sizeof(line), "get note %s items", list);
		CHECK(ask(line) == FZN_REPLY_OK && !strncmp(detail_of(), "2 0 1,eggs", 10u),
		      "the current items are not ticked as they were left");
	}
	{
		char texted[65];

		CHECK(ask("add note top texted") == FZN_REPLY_OK, "fixture: a note for its text");
		take_id(texted);
		snprintf(line, sizeof(line), "set note %s text one", texted);
		CHECK(ask(line) == FZN_REPLY_OK, "fixture: its text");
		snprintf(line, sizeof(line), "set note %s text two", texted);
		CHECK(ask(line) == FZN_REPLY_OK, "fixture: its text changed");
		snprintf(line, sizeof(line), "get history %s 1 text", texted);
		CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "3 0 one"),
		      "an earlier version's text did not read back");
	}

	memset(&ref, 0, sizeof(ref));
	memcpy(ref.root, first_root, sizeof(ref.root));
	blob_stub_drop(&ref);
	snprintf(line, sizeof(line), "list history %s", note);
	CHECK(ask(line) == FZN_REPLY_OK && has(",pending,") && has(",here,second")
	              && !has(",here,first"),
	      "a version whose text is gone was not listed as pending");
	snprintf(line, sizeof(line), "get history %s 0", note);
	CHECK(ask(line) == FZN_REPLY_OK && has(" pending "),
	      "a version whose text is gone was not got as pending");

	snprintf(line, sizeof(line), "set note %s trash", note);
	CHECK(ask(line) == FZN_REPLY_OK && ask("remove note trash") == FZN_REPLY_OK,
	      "fixture: the note purged");
	snprintf(line, sizeof(line), "list history %s", note);
	fzn_node_notes_history_refresh(&notes);
	CHECK(ask(line) == FZN_REPLY_OK && !strcmp(detail_of(), "0 0")
	              && !fzn_node_notes_names_blob(&notes, second_root),
	      "a purge left the note's history, or its texts kept");
	snprintf(line, sizeof(line), "list history %s", "zz");
	CHECK(ask(line) == FZN_REPLY_MALFORMED, "a history of no id was answered");
}

/* A RULE OF HISTORY'S, built as the parser would give it. */
static fzn_retain_rule_t history_rule(fzn_retain_kind_t kind, fzn_retain_limit_t limit,
                                      uint64_t value, int drop)
{
	fzn_retain_rule_t r;

	memset(&r, 0, sizeof(r));
	r.kind = kind;
	r.data = FZN_RETAIN_HISTORY;
	r.limit = limit;
	r.value = value;
	r.drop = drop;
	return r;
}

/* How many earlier versions `note` has, by `list history`. */
static unsigned long versions_of(const char *note)
{
	char line[100];

	snprintf(line, sizeof(line), "list history %s", note);
	if (ask(line) != FZN_REPLY_OK)
		return 999ul;
	return strtoul(detail_of(), NULL, 10);
}

/* THE HISTORY TRIMMED BY THE RULES, sec 581: each note its own list, every
 * prune applies, a keep protects, keep wins between policies, and under a
 * drop policy only a keep holds. */
static void test_history_trimmed(void)
{
	fzn_retain_rule_t rules[3];
	char a[65], b[65], line[200];
	size_t removed = 9, i;

	setup(0);
	CHECK(ask("add note top a0") == FZN_REPLY_OK, "fixture: note a");
	take_id(a);
	CHECK(ask("add note top b0") == FZN_REPLY_OK, "fixture: note b");
	take_id(b);
	for (i = 1; i <= 4u; i++) {
		snprintf(line, sizeof(line), "set note %s title a%zu", a, i);
		CHECK(ask(line) == FZN_REPLY_OK, "fixture: an edit of a");
		snprintf(line, sizeof(line), "set note %s title b%zu", b, i);
		CHECK(ask(line) == FZN_REPLY_OK, "fixture: an edit of b");
	}
	CHECK(versions_of(a) == 4ul && versions_of(b) == 4ul, "fixture: four versions each");
	CHECK(fzn_notes_history_trim(&notes.store, NULL, 0u, now_ms(), &removed) == FZN_NOTES_OK
	              && removed == 0u && versions_of(a) == 4ul,
	      "with no rule, history is kept");

	rules[0] = history_rule(FZN_RETAIN_PRUNE, FZN_RETAIN_COUNT, 3u, 0);
	CHECK(fzn_notes_history_trim(&notes.store, rules, 1u, now_ms(), &removed) == FZN_NOTES_OK
	              && removed == 2u && versions_of(a) == 3ul && versions_of(b) == 3ul,
	      "prune count 3 did not leave each note its three newest");
	snprintf(line, sizeof(line), "list history %s", a);
	CHECK(ask(line) == FZN_REPLY_OK && !has(",a0") && has(",a1") && has(",a3"),
	      "the version let go was not the oldest");

	rules[0] = history_rule(FZN_RETAIN_PRUNE, FZN_RETAIN_COUNT, 1u, 0);
	rules[1] = history_rule(FZN_RETAIN_KEEP, FZN_RETAIN_COUNT, 2u, 0);
	CHECK(fzn_notes_history_trim(&notes.store, rules, 2u, now_ms(), &removed) == FZN_NOTES_OK
	              && removed == 2u && versions_of(a) == 2ul,
	      "a keep rule did not protect what a prune would take");

	rules[0] = history_rule(FZN_RETAIN_POLICY, (fzn_retain_limit_t)0, 0u, 1);
	rules[1] = history_rule(FZN_RETAIN_POLICY, (fzn_retain_limit_t)0, 0u, 0);
	CHECK(fzn_notes_history_trim(&notes.store, rules, 2u, now_ms(), &removed) == FZN_NOTES_OK
	              && removed == 0u && versions_of(a) == 2ul,
	      "a drop policy won over a keep policy");

	rules[1] = history_rule(FZN_RETAIN_KEEP, FZN_RETAIN_COUNT, 1u, 0);
	CHECK(fzn_notes_history_trim(&notes.store, rules, 2u, now_ms(), &removed) == FZN_NOTES_OK
	              && removed == 2u && versions_of(a) == 1ul && versions_of(b) == 1ul,
	      "under a drop policy, what no keep rule covers stayed");

	/* AGE FROM WHEN EACH VERSION WAS WRITTEN, as its record says: the
	 * time `list history` gives, whatever clock stamped it. */
	{
		unsigned long long written = 0;

		snprintf(line, sizeof(line), "list history %s", a);
		CHECK(ask(line) == FZN_REPLY_OK
		              && sscanf(detail_of(), "%*u %*u %llu,", &written) == 1 && written,
		      "fixture: the remaining version's time");
		rules[0] = history_rule(FZN_RETAIN_PRUNE, FZN_RETAIN_AGE, 1000u * 1000u, 0);
		CHECK(fzn_notes_history_trim(&notes.store, rules, 1u, written + 500u, &removed)
		                      == FZN_NOTES_OK
		              && removed == 0u
		              && fzn_notes_history_trim(&notes.store, rules, 1u, written + 100000u,
		                                        &removed)
		                         == FZN_NOTES_OK
		              && removed == 2u && versions_of(a) == 0ul,
		      "prune age 1s took a version written within it, or kept one older");
	}
}

/* A note with a text of its own in a blob, and that blob's root. */
static void note_with_text(int mark, uint8_t root[FZN_BLOB_HASH_LEN])
{
	static char text[5001];
	char note[65], path[64], line[160];
	FILE *f;

	memset(text, 'a' + (mark % 26), sizeof(text) - 1u);
	text[0] = (char)('0' + (mark / 26));
	CHECK(ask("add note top long") == FZN_REPLY_OK, "fixture: a note");
	take_id(note);
	snprintf(path, sizeof(path), "/tmp/fzn-notes-named-%ld.in", (long)getpid());
	f = fopen(path, "wb");
	CHECK(f && fwrite(text, 1u, sizeof(text) - 1u, f) > 0u, "fixture: a file");
	if (f)
		(void)fclose(f);
	snprintf(line, sizeof(line), "set note %s file %s", note, path);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: its text a blob");
	(void)unlink(path);
	blob_stub_last_root(root);
}

/* WHAT THE TREES NAME IS READ ONCE A COLLECTION, sec 943, and for no longer. */
static void test_a_collection_reads_once(void)
{
	enum { TEXTS = 16 };
	static uint8_t roots[TEXTS][FZN_BLOB_HASH_LEN];
	uint8_t nobody[FZN_BLOB_HASH_LEN], late[FZN_BLOB_HASH_LEN];
	size_t i, found = 0, before, one, all;

	setup(0);
	for (i = 0; i < TEXTS; i++)
		note_with_text((int)i, roots[i]);
	memset(nobody, 0x5e, sizeof(nobody));

	before = notes_lists;
	CHECK(!fzn_node_notes_names_blob(&notes, nobody), "no note names this root");
	one = notes_lists - before;
	CHECK(one > 0u, "fixture: an answer alone reads the trees");

	before = notes_lists;
	fzn_node_notes_collecting(1);
	for (i = 0; i < TEXTS; i++)
		found += (size_t)(fzn_node_notes_names_blob(&notes, roots[i]) != 0);
	CHECK(!fzn_node_notes_names_blob(&notes, nobody), "in a collection, still nothing");
	fzn_node_notes_collecting(0);
	all = notes_lists - before;
	CHECK(found == TEXTS, "every text a note names is found in a collection");
	CHECK(all == one, "a collection reads the trees once, not once a text");

	/* A TEXT WRITTEN AFTER IS NAMED: what a collection read would remove it. */
	fzn_node_notes_collecting(1);
	CHECK(!fzn_node_notes_names_blob(&notes, nobody), "fixture: a collection that read");
	fzn_node_notes_collecting(0);
	note_with_text(TEXTS, late);
	CHECK(fzn_node_notes_names_blob(&notes, late), "a text written after a collection is named");
}

static void test_collecting_texts(void)
{
	static char long_text[5001];
	uint8_t carol[FZN_PUBKEY_LEN], blob_root[FZN_BLOB_HASH_LEN], gid[FZN_TREE_ID_LEN];
	uint8_t record[FZN_RECORD_MAX_LEN];
	char note[65], line[800];
	fzn_notes_received_t seam;
	fzn_persist_ops_t ops;
	fzn_notes_store_t tree;
	size_t len = 0, i;
	int wrote = 0;

	setup(0);
	memset(blob_root, 0x5e, sizeof(blob_root));
	CHECK(!fzn_node_notes_names_blob(&notes, blob_root), "no note names a text yet");
	CHECK(ask("remove text unused") == FZN_REPLY_ERROR,
	      "with no collect hook, the node says it keeps none");
	CHECK(ask("add note top long") == FZN_REPLY_OK, "fixture: a note");
	take_id(note);
	memset(long_text, 'w', sizeof(long_text) - 1u);
	{
		char path[64];
		FILE *f;

		snprintf(path, sizeof(path), "/tmp/fzn-notes-collect-%ld.in", (long)getpid());
		f = fopen(path, "wb");
		CHECK(f && fwrite(long_text, 1u, sizeof(long_text) - 1u, f) > 0u, "fixture: a file");
		if (f)
			(void)fclose(f);
		snprintf(line, sizeof(line), "set note %s file %s", note, path);
		CHECK(ask(line) == FZN_REPLY_OK, "fixture: the note's text sealed into a blob");
		(void)unlink(path);
		blob_stub_last_root(blob_root);
	}
	CHECK(fzn_node_notes_names_blob(&notes, blob_root), "this node's note names its blob");

	/* THE SAME ROOT NAMED ONLY IN A SHARER'S TREE is still kept. */
	for (i = 0; i < FZN_TREE_ID_LEN; i++) {
		unsigned v;

		(void)sscanf(note + (2u * i), "%2x", &v);
		gid[i] = (uint8_t)v;
	}
	memset(carol, 0xc4, sizeof(carol));
	CHECK(fzn_notes_received_ops(&seam, &OPS, &HASH, carol, &ops) == FZN_NOTES_OK
	              && fzn_notes_store_init(&tree, &ops, &HASH) == FZN_NOTES_OK
	              && fzn_notes_get(&notes.store, gid, SELF, record, sizeof(record), &len)
	                         == FZN_NOTES_OK
	              && fzn_notes_put(&tree, record, len, notes.author.policy, &SIGN, &wrote, NULL)
	                         == FZN_NOTES_OK,
	      "fixture: the note also in carol's tree");
	CHECK(fzn_notes_erase(&notes.store, gid, SELF) == FZN_NOTES_OK,
	      "fixture: and gone from this node's own");
	CHECK(fzn_node_notes_names_blob(&notes, blob_root),
	      "a blob named only in a sharer's tree is kept");
	CHECK(fzn_notes_received_forget(&OPS, &HASH, carol, &len) == FZN_NOTES_OK
	              && !fzn_node_notes_names_blob(&notes, blob_root),
	      "and once the share is forgotten, nothing names it");

	/* THE VERB: the hook is asked about each root, and the counts answer. */
	memset(offered[1], 0x11, FZN_BLOB_HASH_LEN);
	memset(offered[2], 0x22, FZN_BLOB_HASH_LEN);
	notes.collect = fake_collect;
	CHECK(ask("add note top again") == FZN_REPLY_OK, "fixture: another note");
	take_id(note);
	{
		char path[64];
		FILE *f;

		snprintf(path, sizeof(path), "/tmp/fzn-notes-collect-%ld.in", (long)getpid());
		f = fopen(path, "wb");
		CHECK(f && fwrite(long_text, 1u, sizeof(long_text) - 1u, f) > 0u, "fixture: a file");
		if (f)
			(void)fclose(f);
		snprintf(line, sizeof(line), "set note %s file %s", note, path);
		CHECK(ask(line) == FZN_REPLY_OK, "fixture: its text a blob");
		(void)unlink(path);
		blob_stub_last_root(offered[0]);
	}
	CHECK(ask_as(FZN_ORIGIN_LOCAL, "remove text unused") == FZN_REPLY_DENIED,
	      "another user may not collect");
	CHECK(ask("remove text") == FZN_REPLY_MALFORMED, "a collection of nothing named is malformed");
	CHECK(ask("remove text unused") == FZN_REPLY_OK && !strcmp(detail_of(), "2 1")
	              && decisions[0] && !decisions[1] && !decisions[2],
	      "the named blob is kept and the two nothing names removed");
	notes.collect = NULL;
}

/* MEMBERS PROVED BY CHAINS JOIN THE ADMITTED SET, sec 445: added once,
 * replaced each round, and never at the cost of the set the node opened with. */
static int admits(const uint8_t *key)
{
	size_t i;

	for (i = 0; i < notes.author.policy.admitted_count; i++)
		if (!memcmp(notes.author.policy.admitted[i].key, key, FZN_PUBKEY_LEN))
			return 1;
	return 0;
}

static void test_members_join_the_admitted_set(void)
{
	/* AN ESTATE OF A THOUSAND HOSTS, sec 2074, each named twice. */
	static uint8_t keys[2000u][FZN_PUBKEY_LEN];
	size_t i;
	int all = 1;

	setup(1);
	memset(keys[0], 0x71, FZN_PUBKEY_LEN);
	memset(keys[1], 0x72, FZN_PUBKEY_LEN);
	memcpy(keys[2], PEER, FZN_PUBKEY_LEN);
	CHECK(fzn_node_notes_admit_members(&notes, (const uint8_t (*)[FZN_PUBKEY_LEN])keys, 3u) == 2u
	              && admits(keys[0]) && admits(keys[1]) && admits(PEER) && admits(SELF),
	      "two members are added, a key already admitted is not added twice");
	CHECK(fzn_node_notes_admit_members(&notes, (const uint8_t (*)[FZN_PUBKEY_LEN])keys + 1, 1u)
	                      == 1u
	              && !admits(keys[0]) && admits(keys[1]),
	      "the next round replaces the members, so one no longer listed drops out");
	CHECK(fzn_node_notes_admit_members(&notes, NULL, 0u) == 0u && admits(SELF) && admits(PEER)
	              && !admits(keys[1]),
	      "and with none, the node's own set remains");
	for (i = 0; i < 2000u; i++) {
		memset(keys[i], 0x5a, FZN_PUBKEY_LEN);
		keys[i][0] = (uint8_t)((i % 1000u) >> 8);
		keys[i][1] = (uint8_t)(i % 1000u);
	}
	CHECK(fzn_node_notes_admit_members(&notes, (const uint8_t (*)[FZN_PUBKEY_LEN])keys, 2000u)
	                      == 1000u
	              && admits(SELF) && admits(PEER) && admits(keys[0]) && admits(keys[999])
	              && admits(keys[1500]) && notes.admitted_count == 1002u,
	      "a thousand members, each named twice, are each admitted once beside the node's own set");
	CHECK(fzn_node_notes_admit_members(&notes, (const uint8_t (*)[FZN_PUBKEY_LEN])keys + 10, 5u)
	                      == 5u
	              && admits(keys[10]) && admits(keys[14]) && !admits(keys[9])
	              && !admits(keys[15]) && notes.admitted_count == 7u,
	      "and the next round's five replace them");
	/* AN ESTATE OF A THOUSAND, sec 2088: every member admitted, where 80
	 * at most once were and the notes of the rest refused. */
	for (i = 0; i < 1000u; i++) {
		memset(keys[i], 0x80, FZN_PUBKEY_LEN);
		keys[i][0] = (uint8_t)(i >> 8);
		keys[i][1] = (uint8_t)i;
	}
	CHECK(fzn_node_notes_admit_members(&notes, (const uint8_t (*)[FZN_PUBKEY_LEN])keys, 1000u)
	                      == 1000u
	              && admits(SELF) && admits(PEER),
	      "a thousand members are admitted, and the node's own set is kept");
	for (i = 0; i < 1000u && all; i++)
		all = admits(keys[i]);
	CHECK(all, "every one of the thousand");
}

/* PUSHED TEXTS, sec 448: one node in the test is both ends, so the fake
 * shelf knows which side asks -- the pusher holds the text whole, the server
 * takes it span by span. */
static int serving;
static unsigned spans_taken;
static uint64_t span_firsts[8];

static int fake_place(void *ctx, const uint8_t *root, uint64_t length, const uint8_t *data,
                      size_t data_len, int *complete)
{
	(void)ctx;
	(void)root;
	(void)length;
	if (!serving) {
		*complete = 1; /* the pusher holds it whole */
		return 1;
	}
	if (data) {
		if (data_len != 6u || memcmp(data, "SPAN:", 5u) != 0 || spans_taken >= 8u)
			return 0;
		span_firsts[spans_taken++] = (uint64_t)(data[5] - '0');
	}
	*complete = spans_taken >= 3u;
	return 1;
}

static int fake_span(void *ctx, const uint8_t *root, uint64_t first, uint8_t *out, size_t cap,
                     size_t *out_len, uint64_t *count)
{
	(void)ctx;
	(void)root;
	if (cap < 6u || first > 2u)
		return 0;
	memcpy(out, "SPAN:", 5u);
	out[5] = (uint8_t)('0' + first);
	*out_len = 6u;
	*count = 1u;
	return 1;
}

static const uint8_t *pushing_as;

static int ask_self(void *ctx, const uint8_t *request, size_t request_len, uint8_t *answer_buf,
                    size_t answer_cap, size_t *answer_len)
{
	(void)ctx;
	serving = 1;
	*answer_len = fzn_node_notes_remote(&notes, pushing_as, 0, request, request_len, answer_buf,
	                                    answer_cap);
	serving = 0;
	return *answer_len > 0u;
}

/* ---- a record store in memory, under a real journal, sec 517 ------------- */

#define REC_SLOTS 16u

static struct rec_slot {
	uint8_t issuer[FZN_PUBKEY_LEN];
	uint32_t stream;
	uint64_t seq;
	size_t len;
	uint8_t bytes[FZN_RECORD_MAX_LEN];
} rec_slots[REC_SLOTS];
static size_t rec_count;

static int rec_put(void *ctx, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq,
                   const uint8_t *bytes, size_t len)
{
	struct rec_slot *s;

	(void)ctx;
	if (rec_count >= REC_SLOTS || len > FZN_RECORD_MAX_LEN)
		return 0;
	s = &rec_slots[rec_count++];
	memcpy(s->issuer, issuer, FZN_PUBKEY_LEN);
	s->stream = stream;
	s->seq = seq;
	s->len = len;
	memcpy(s->bytes, bytes, len);
	return 1;
}

static int rec_get(void *ctx, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq,
                   uint8_t *out, size_t cap, size_t *len_out, int *found_out)
{
	size_t i;

	(void)ctx;
	*found_out = 0;
	for (i = 0; i < rec_count; i++)
		if (rec_slots[i].stream == stream && rec_slots[i].seq == seq
		    && memcmp(rec_slots[i].issuer, issuer, FZN_PUBKEY_LEN) == 0) {
			*found_out = 1;
			if (rec_slots[i].len > cap)
				return 0;
			memcpy(out, rec_slots[i].bytes, rec_slots[i].len);
			*len_out = rec_slots[i].len;
			return 1;
		}
	return 1;
}

/* What fuzznetd's `journal_chain` does: the next record of stream 0. */
static int journal_chain(void *ctx, const uint8_t issuer[FZN_PUBKEY_LEN],
                         const fzn_sign_ops_t *sign, uint32_t kind,
                         const uint8_t subject[FZN_SUBJECT_LEN],
                         const uint8_t *body, size_t body_len, uint64_t now_ms, uint8_t *record,
                         size_t cap, size_t *record_len)
{
	return fzn_node_journal_write((fzn_node_journal_t *)ctx, issuer, FZN_NOTE_STREAM, sign, kind,
	                              subject, body, body_len, now_ms, record, cap, record_len, NULL)
	       == FZN_NODE_JOURNAL_OK;
}

/* THE HISTORY, sec 517: through the node's verbs, every write is the next
 * record of this node's stream 0 in a real journal, naming the hash of the
 * one before; the index holds the last of them; and with no journal, no note
 * is written and the reply says why. */
static void test_the_journal_chain(void)
{
	static fzn_node_journal_t nj;
	static fzn_record_store_ops_t rops = { rec_put, rec_get, NULL, NULL };
	static uint8_t held[FZN_RECORD_MAX_LEN];
	uint8_t id[FZN_TREE_ID_LEN], prev[FZN_RECORD_ID_LEN];
	char note[65], line[200];
	size_t i, held_len = 0;
	int chained = 1;

	setup(0);
	memset(rec_slots, 0, sizeof(rec_slots));
	rec_count = 0;
	CHECK(fzn_node_journal_init_store(&nj, &rops, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK,
	      "fixture: a journal over a store in memory");
	notes.chain = journal_chain;
	notes.chain_ctx = &nj;
	CHECK(ask("add note top first") == FZN_REPLY_OK, "fixture: a note");
	take_id(note);
	snprintf(line, sizeof(line), "set note %s title second", note);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: a rename");
	snprintf(line, sizeof(line), "set note %s pin", note);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: a pin");
	CHECK(fzn_node_journal_received(&nj, SELF, FZN_NOTE_STREAM) == 3u && rec_count == 3u,
	      "three writes are three records of this node's stream 0");
	for (i = 0; i < 3u; i++) {
		fzn_record_t rec;

		if (fzn_record_open(rec_slots[i].bytes, rec_slots[i].len, &rec) != FZN_RECORD_OK
		    || fzn_record_seq(rec) != i + 1u || fzn_record_kind(rec) != FZN_NOTE_KIND
		    || (i > 0u && memcmp(fzn_record_prev(rec), prev, sizeof(prev)) != 0))
			chained = 0;
		stub_hash(NULL, prev, sizeof(prev), rec_slots[i].bytes, rec_slots[i].len);
	}
	CHECK(chained, "each names the hash of the one before");
	for (i = 0; i < FZN_TREE_ID_LEN; i++) {
		unsigned v;

		(void)sscanf(note + (2u * i), "%2x", &v);
		id[i] = (uint8_t)v;
	}
	CHECK(fzn_notes_get(&notes.store, id, SELF, held, sizeof(held), &held_len) == FZN_NOTES_OK
	              && held_len == rec_slots[2].len
	              && memcmp(held, rec_slots[2].bytes, held_len) == 0,
	      "and the index holds the last of them, byte for byte");

	notes.chain = NULL;
	snprintf(line, sizeof(line), "set note %s title third", note);
	CHECK(ask(line) == FZN_REPLY_ERROR && has("journal") && rec_count == 3u,
	      "with no journal, no note is written, and the reply says so");
	fzn_node_journal_close(&nj);
	hooks();
}

/* Read a note record of `key`'s stream 0 out of the memory store. */
static int read_rec(void *ctx, const uint8_t key[FZN_PUBKEY_LEN], uint64_t seq, uint8_t *out,
                    size_t cap, size_t *out_len)
{
	int found = 0;

	return rec_get(ctx, key, FZN_NOTE_STREAM, seq, out, cap, out_len, &found) && found;
}

/* A NOTE `writer` WROTE, as the next record of its stream 0 in `nj`: a
 * payload sealed through the blob stub, and the meta naming it. */
static int note_by(fzn_node_journal_t *nj, const uint8_t writer[FZN_PUBKEY_LEN],
                   const fzn_sign_ops_t *sign, const uint8_t id[FZN_TREE_ID_LEN],
                   const char *title)
{
	static const uint8_t top[FZN_TREE_ID_LEN];
	uint8_t payload[64], content[FZN_NOTE_META_LEN], body[FZN_RECORD_BODY_MAX];
	static uint8_t record[FZN_RECORD_MAX_LEN];
	fzn_note_meta_t meta;
	fzn_note_t fields;
	size_t len = 0, body_len = 0;

	uint8_t wk[FZN_NOTE_WRAP_KEY_LEN];

	memset(&fields, 0, sizeof(fields));
	fields.title = (const uint8_t *)title;
	fields.title_len = strlen(title);
	memset(&meta, 0, sizeof(meta));
	/* ITS WRAP KEY, sec 520: drawn by the writer, and handed to this node as
	 * the exchange would hand it. */
	memset(wk, id[0] ^ 0x5au, sizeof(wk));
	return fzn_note_payload_write(&fields, payload, sizeof(payload), &len) == FZN_NOTE_OK
	       && blob_stub_seal(NULL, payload, len, &meta.content)
	       && fzn_notes_wrap_put(&notes.store, id, wk) == FZN_NOTES_OK
	       && fzn_note_wrap(&HASH, wk, meta.content.root, meta.content.key, meta.content.key)
	                  == FZN_NOTE_OK
	       && fzn_note_meta_write(&meta, content) == FZN_NOTE_OK
	       && fzn_tree_body(top, 1000u, FZN_NOTE_TYPE_NOTE, content, sizeof(content), body,
	                        sizeof(body), &body_len)
	                  == FZN_TREE_OK
	       && fzn_node_journal_write(nj, writer, FZN_NOTE_STREAM, sign, FZN_NOTE_KIND, id, body,
	                                 body_len, 1u, record, sizeof(record), &len, NULL)
	                  == FZN_NODE_JOURNAL_OK;
}

/* ONE CLAIM ALONE, sec 555: the paired node's note record handed over as
 * reconciliation hands it, not read from a stream. It is filed and listed;
 * handed again it changes nothing; a record with a byte changed is not
 * filed; a purge record is not a claim; and a writer not admitted yet is
 * DENIED, so it is offered again. */
static void test_a_claim_alone(void)
{
	static fzn_node_journal_t nj;
	static fzn_record_store_ops_t rops = { rec_put, rec_get, NULL, NULL };
	static const uint8_t mark[1] = { 1u };
	static uint8_t record[FZN_RECORD_MAX_LEN], bad[FZN_RECORD_MAX_LEN];
	uint8_t id[FZN_TREE_ID_LEN], stranger[FZN_PUBKEY_LEN];
	fzn_sign_ops_t as_peer = { toy_verify, toy_sign, PEER };
	fzn_sign_ops_t as_stranger = { toy_verify, toy_sign, stranger };
	size_t len = 0;
	int wrote = 0;

	setup(1);
	memset(rec_slots, 0, sizeof(rec_slots));
	rec_count = 0;
	memset(id, 0x43, sizeof(id));
	memset(stranger, 0x5b, sizeof(stranger));
	CHECK(fzn_node_journal_init_store(&nj, &rops, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	              && note_by(&nj, PEER, &as_peer, id, "alone")
	              && read_rec(NULL, PEER, 1u, record, sizeof(record), &len),
	      "fixture: the paired node's note record");
	memcpy(bad, record, len);
	bad[len - 1u] ^= 1u;
	CHECK(fzn_node_notes_file(&notes, bad, len, &wrote) != FZN_NOTES_OK && !wrote,
	      "a claim with a byte changed was filed");
	CHECK(fzn_node_notes_file(&notes, record, len, &wrote) == FZN_NOTES_OK && wrote
	              && ask("list note top") == FZN_REPLY_OK && has(",alone"),
	      "a claim alone was not filed and listed");
	CHECK(fzn_node_notes_file(&notes, record, len, &wrote) == FZN_NOTES_OK && !wrote,
	      "the same claim handed again changed something");
	CHECK(fzn_node_journal_write(&nj, PEER, FZN_NOTE_STREAM, &as_peer, FZN_NOTE_PURGE_KIND, id,
	                             mark, sizeof(mark), 2u, record, sizeof(record), &len, NULL)
	                      == FZN_NODE_JOURNAL_OK
	              && fzn_node_notes_file(&notes, record, len, &wrote) == FZN_NOTES_ERR_MALFORMED,
	      "a purge record was taken as a claim");
	memset(id, 0x44, sizeof(id));
	CHECK(note_by(&nj, stranger, &as_stranger, id, "stranger's")
	              && read_rec(NULL, stranger, 1u, record, sizeof(record), &len)
	              && fzn_node_notes_file(&notes, record, len, &wrote) == FZN_NOTES_ERR_DENIED,
	      "a claim by a writer not admitted was not DENIED");
}

/* THE INDEX FED FROM A STREAM, sec 519: a sibling's note filed from its
 * stream; its purge record acted on, and told again in this node's own; the
 * stream fed again from the start without the note coming back; and a writer
 * not admitted yet waiting at its cursor until it is. */
static void test_the_feed(void)
{
	static fzn_node_journal_t nj;
	static fzn_record_store_ops_t rops = { rec_put, rec_get, NULL, NULL };
	static const uint8_t mark[1] = { 1u };
	static uint8_t record[FZN_RECORD_MAX_LEN];
	uint8_t id[FZN_TREE_ID_LEN], other_id[FZN_TREE_ID_LEN], stranger[FZN_PUBKEY_LEN];
	fzn_sign_ops_t as_peer = { toy_verify, toy_sign, PEER };
	fzn_sign_ops_t as_stranger = { toy_verify, toy_sign, stranger };
	fzn_node_notes_index_tally_t t;
	uint64_t at = 0, again = 0, waits = 0, own_before;
	size_t len = 0;

	setup(1);
	memset(rec_slots, 0, sizeof(rec_slots));
	rec_count = 0;
	memset(id, 0x41, sizeof(id));
	memset(other_id, 0x42, sizeof(other_id));
	memset(stranger, 0x5a, sizeof(stranger));
	CHECK(fzn_node_journal_init_store(&nj, &rops, &SIGN, &HASH) == FZN_NODE_JOURNAL_OK
	              && note_by(&nj, PEER, &as_peer, id, "theirs"),
	      "fixture: the paired node's note, the first record of its stream 0");
	notes.chain = journal_chain;
	notes.chain_ctx = &nj;

	CHECK(fzn_node_notes_index_stream(&notes, read_rec, NULL, PEER, &at,
	                                  fzn_node_journal_received(&nj, PEER, FZN_NOTE_STREAM), &t)
	                      == FZN_NOTES_OK
	              && t.filed == 1u && at == 1u
	              && ask("list note top") == FZN_REPLY_OK && has(",theirs"),
	      "a sibling's note is filed from its stream, and listed");
	CHECK(fzn_node_notes_index_stream(&notes, read_rec, NULL, PEER, &at, 1u, &t) == FZN_NOTES_OK
	              && t.filed == 0u && t.held == 0u && at == 1u,
	      "fed again from its cursor, nothing is filed twice");

	own_before = fzn_node_journal_received(&nj, SELF, FZN_NOTE_STREAM);
	CHECK(fzn_node_journal_write(&nj, PEER, FZN_NOTE_STREAM, &as_peer, FZN_NOTE_PURGE_KIND, id,
	                             mark, sizeof(mark), 2u, record, sizeof(record), &len, NULL)
	                      == FZN_NODE_JOURNAL_OK
	              && fzn_node_notes_index_stream(&notes, read_rec, NULL, PEER, &at,
	                                             fzn_node_journal_received(&nj, PEER,
	                                                                       FZN_NOTE_STREAM),
	                                             &t)
	                         == FZN_NOTES_OK
	              && t.purged == 1u && at == 2u && fzn_notes_purged(&notes.store, id)
	              && ask("list note top") == FZN_REPLY_OK && !has(",theirs"),
	      "its purge record purges the note here: marked, and no longer listed");
	CHECK(fzn_node_journal_received(&nj, SELF, FZN_NOTE_STREAM) == own_before + 1u,
	      "and this node says so in its own stream, once");
	{
		uint8_t key[FZN_NOTE_WRAP_KEY_LEN];

		CHECK(notes.purged_fresh && fzn_notes_wrap_get(&notes.store, id, key)
		                                    == FZN_NOTES_ERR_ABSENT,
		      "its wrap key is destroyed, and the node told to collect its blobs now");
		notes.purged_fresh = 0;
	}

	CHECK(fzn_node_notes_index_stream(&notes, read_rec, NULL, PEER, &again, 2u, &t)
	                      == FZN_NOTES_OK
	              && t.filed == 0u && t.purged == 2u && again == 2u
	              && fzn_node_journal_received(&nj, SELF, FZN_NOTE_STREAM) == own_before + 1u
	              && ask("list note top") == FZN_REPLY_OK && !has(",theirs"),
	      "fed again from the start, the purged note is not filed again, nor told again");

	/* A PURGE FROM A WRITER NOT ADMITTED waits too, and purges nothing:
	 * who may ask a note to go is who may write one. */
	{
		uint8_t ours[FZN_TREE_ID_LEN], outsider[FZN_PUBKEY_LEN];
		fzn_sign_ops_t as_outsider = { toy_verify, toy_sign, outsider };
		char hexid[65];
		uint64_t cut = 0;
		size_t i;

		memset(outsider, 0x6b, sizeof(outsider));
		CHECK(ask("add note top ours") == FZN_REPLY_OK, "fixture: a note of this node's");
		take_id(hexid);
		for (i = 0; i < FZN_TREE_ID_LEN; i++) {
			unsigned v;

			(void)sscanf(hexid + (2u * i), "%2x", &v);
			ours[i] = (uint8_t)v;
		}
		CHECK(fzn_node_journal_write(&nj, outsider, FZN_NOTE_STREAM, &as_outsider,
		                             FZN_NOTE_PURGE_KIND, ours, mark, sizeof(mark), 3u, record,
		                             sizeof(record), &len, NULL)
		                      == FZN_NODE_JOURNAL_OK
		              && fzn_node_notes_index_stream(&notes, read_rec, NULL, outsider, &cut, 1u,
		                                             &t)
		                         == FZN_NOTES_OK
		              && t.waiting && t.purged == 0u && cut == 0u
		              && !fzn_notes_purged(&notes.store, ours)
		              && ask("list note top") == FZN_REPLY_OK && has(",ours"),
		      "a purge from a writer not admitted waits, and the note stays");
	}
	CHECK(note_by(&nj, stranger, &as_stranger, other_id, "unproved")
	              && fzn_node_notes_index_stream(&notes, read_rec, NULL, stranger, &waits, 1u,
	                                             &t)
	                         == FZN_NOTES_OK
	              && t.waiting && waits == 0u,
	      "a writer not admitted yet waits at its cursor");
	CHECK(fzn_node_notes_admit_members(&notes, (const uint8_t (*)[FZN_PUBKEY_LEN])stranger, 1u)
	                      == 1u
	              && fzn_node_notes_index_stream(&notes, read_rec, NULL, stranger, &waits, 1u,
	                                             &t)
	                         == FZN_NOTES_OK
	              && t.filed == 1u && waits == 1u,
	      "and is filed once it is proved a member");
	fzn_node_journal_close(&nj);
	hooks();
}

/* THE TITLE CACHE, sec 522: a listing opens each blob once; labels come as
 * a seventh field; and a root collection drops takes its entry with it. */
static void test_the_title_cache(void)
{
	static const uint8_t labels[] = { 'h', 'o', 'm', 'e', 0, 'w', 'o', 'r', 'k' };
	static const uint8_t top[FZN_TREE_ID_LEN];
	uint8_t id[FZN_TREE_ID_LEN];
	fzn_note_blob_ref_t ref;
	fzn_note_t fields;
	size_t opens;

	setup(0);
	/* THE AUTHOR AS THE VERBS HAND IT OVER: no verb has run yet. */
	blob_stub_attach(&notes.author);
	chain_stub_attach(&notes.author);
	memset(&fields, 0, sizeof(fields));
	fields.title = (const uint8_t *)"tagged";
	fields.title_len = 6u;
	fields.labels = labels;
	fields.labels_len = sizeof(labels);
	CHECK(fzn_notes_create(&notes.author, top, FZN_NOTE_TYPE_NOTE, &fields, 1u, id)
	              == FZN_NOTES_OK,
	      "fixture: a note with two labels");
	opens = fzn_node_notes_title_opens;
	CHECK(ask("list note top") == FZN_REPLY_OK && has(",tagged,home%00work")
	              && fzn_node_notes_title_opens == opens + 1u,
	      "a listing opens the blob once and gives the labels as a seventh field");
	CHECK(ask("list note top") == FZN_REPLY_OK && has(",tagged,home%00work")
	              && fzn_node_notes_title_opens == opens + 1u,
	      "and lists it again from the cache, opening nothing");
	{
		fzn_tree_node_t node;
		fzn_record_t rec;
		static uint8_t record[FZN_RECORD_MAX_LEN];
		size_t len = 0;

		CHECK(fzn_notes_get(&notes.store, id, SELF, record, sizeof(record), &len)
		                      == FZN_NOTES_OK
		              && fzn_record_open(record, len, &rec) == FZN_RECORD_OK
		              && fzn_tree_open(rec, &node) == FZN_TREE_OK
		              && fzn_notes_ref_of(&node, &ref) && fzn_node_notes_title_cached(ref.root),
		      "fixture: the note's root, cached");
	}
	{
		char line[200], hex[65];
		size_t i;

		for (i = 0; i < FZN_TREE_ID_LEN; i++)
			snprintf(hex + (2u * i), 3u, "%02x", id[i]);
		snprintf(line, sizeof(line), "set note %s title retitled", hex);
		CHECK(ask(line) == FZN_REPLY_OK, "fixture: a rename, sealing a new blob");
	}
	CHECK(fzn_node_notes_title_cached(ref.root) && !fzn_node_notes_names_blob(&notes, ref.root)
	              && !fzn_node_notes_title_cached(ref.root),
	      "collection asking about the old root, which nothing names now, drops its entry");
	CHECK(ask("list note top") == FZN_REPLY_OK && has(",retitled,home%00work")
	              && fzn_node_notes_title_opens == opens + 2u,
	      "and the renamed note is opened once, under its new root");
}

static uint64_t pushed_on;
static uint64_t a_day_on(void) { return 1797000000000u + pushed_on; }

static void test_pushing_texts(void)
{
	static char long_text[5001];
	char note[65], line[200], path[64];
	fzn_node_notes_text_tally_t t;
	uint8_t stranger[FZN_PUBKEY_LEN];
	FILE *f;

	setup(1);
	memset(long_text, 'v', sizeof(long_text) - 1u);
	snprintf(path, sizeof(path), "/tmp/fzn-notes-push-%ld.in", (long)getpid());
	f = fopen(path, "wb");
	CHECK(f && fwrite(long_text, 1u, sizeof(long_text) - 1u, f) > 0u, "fixture: a long file");
	if (f)
		(void)fclose(f);
	CHECK(ask("add note top long") == FZN_REPLY_OK, "fixture: a note");
	take_id(note);
	snprintf(line, sizeof(line), "set note %s file %s", note, path);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: its text a blob");
	(void)unlink(path);

	CHECK(fzn_node_notes_push_texts(&notes, NULL, ask_self, NULL, &t) == 1 && t.offered == 0u,
	      "with no shelf hooks, nothing is offered");
	notes.place = fake_place;
	notes.span = fake_span;
	spans_taken = 0;
	pushing_as = PEER;
	CHECK(fzn_node_notes_push_texts(&notes, NULL, ask_self, NULL, &t) == 1 && t.offered == 1u
	              && t.pushed == 1u && t.spans == 3u && t.refused == 0u,
	      "a wanted text is pushed span by span until it is whole");
	CHECK(spans_taken == 3u && span_firsts[0] == 0u && span_firsts[1] == 1u
	              && span_firsts[2] == 2u,
	      "the spans arrive in order, each once");
	CHECK(fzn_node_notes_push_texts(&notes, NULL, ask_self, NULL, &t) == 1 && t.offered == 1u
	              && t.pushed == 0u && t.spans == 0u,
	      "a text the peer holds whole is offered and not sent");
	/* AND NOT OFFERED EACH ROUND to a peer who said so, sec 1877, but to another, and to
	 * them again after a day. */
	{
		uint64_t (*const was)(void) = notes.now_ms;

		notes.now_ms = a_day_on;
		pushed_on = 0;
		CHECK(fzn_node_notes_push_texts(&notes, PEER, ask_self, NULL, &t) == 1 && t.offered == 1u
		              && fzn_node_notes_push_texts(&notes, PEER, ask_self, NULL, &t) == 1 && t.offered == 0u,
		      "a text the peer said it holds is offered it again");
		CHECK(fzn_node_notes_push_texts(&notes, (const uint8_t *)long_text, ask_self, NULL, &t) == 1 && t.offered == 1u,
		      "one peer's word is taken for another's");
		pushed_on = FZN_NODE_NOTES_WHOLE_MS;
		CHECK(fzn_node_notes_push_texts(&notes, PEER, ask_self, NULL, &t) == 1 && t.offered == 1u, "a day on it is not asked again");
		notes.now_ms = was;
	}
	memset(stranger, 0xd6, sizeof(stranger));
	pushing_as = stranger;
	spans_taken = 0;
	CHECK(fzn_node_notes_push_texts(&notes, NULL, ask_self, NULL, &t) == 1 && t.refused == 1u
	              && spans_taken == 0u,
	      "a sender the server does not admit is refused");
	{
		uint64_t (*const was)(void) = notes.now_ms;

		notes.now_ms = a_day_on;
		CHECK(fzn_node_notes_push_texts(&notes, stranger, ask_self, NULL, &t) == 1 && t.refused == 1u
		              && fzn_node_notes_push_texts(&notes, stranger, ask_self, NULL, &t) == 1 && t.offered == 1u,
		      "a text refused, its note not there yet, is never offered again");
		notes.now_ms = was;
	}
	pushing_as = PEER;
	{
		uint8_t req[2u + FZN_BLOB_HASH_LEN + 8u], out[8];
		size_t n;

		req[0] = FZN_CMD_NOTES;
		req[1] = FZN_NOTES_SYNC_TEXT_PUSH;
		memset(req + 2, 0x5e, FZN_BLOB_HASH_LEN);
		memset(req + 2 + FZN_BLOB_HASH_LEN, 0, 8u);
		req[2 + FZN_BLOB_HASH_LEN + 7] = 9u;
		serving = 1;
		n = fzn_node_notes_remote(&notes, PEER, 0, req, sizeof(req), out, sizeof(out));
		CHECK(n == 3u && out[2] == 0u, "a text at a length no note names is refused");
		notes.place = NULL;
		req[2 + FZN_BLOB_HASH_LEN + 7] = 0u;
		n = fzn_node_notes_remote(&notes, PEER, 0, req, sizeof(req), out, sizeof(out));
		CHECK(n == 3u && out[2] == 0u, "and a node with no shelf refuses every text");
		serving = 0;
		CHECK(fzn_node_notes_remote(&notes, PEER, 1, req, sizeof(req), out, sizeof(out)) == 0u,
		      "and a contact's request is no push at all");
	}
	notes.place = NULL;
	notes.span = NULL;
	/* AND WHAT IT KEPT OF THEM LET GO: the next test sets the notes up again. */
	fzn_node_notes_free(&notes);
	CHECK(!notes.whole && !notes.whole_count, "what the peers hold was kept past the notes");
}

/* AN UN-PAIRED PARTNER IS NOT PINNED, sec 451: a node admitted from the live
 * peer table, which pulled and so is a partner, then dropped from it. */
static void test_unpaired_partner(void)
{
	char b[65], line[200];
	uint8_t query[FZN_NOTES_SYNC_PURGES_QUERY_LEN] = { FZN_CMD_NOTES,
		                                           FZN_NOTES_SYNC_PURGES_QUERY };
	uint8_t out[FZN_NOTES_SYNC_REPLY_MAX];

	setup(0);
	CHECK(fzn_node_notes_admit_members(&notes, (const uint8_t (*)[FZN_PUBKEY_LEN])PEER, 1u)
	                      == 1u
	              && fzn_node_notes_remote(&notes, PEER, 0, query, sizeof(query), out,
	                                       sizeof(out))
	                         > 0u,
	      "fixture: a paired node, admitted from the live table, asks for its purges");
	CHECK(ask("add note top bin") == FZN_REPLY_OK, "fixture: a note to bin");
	take_id(b);
	snprintf(line, sizeof(line), "set note %s trash", b);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: it is trashed");
	CHECK(fzn_node_notes_admit_members(&notes, NULL, 0u) == 0u,
	      "fixture: the node is un-paired");
	CHECK(ask("remove note trash") == FZN_REPLY_OK && !strcmp(detail_of(), "1 0"),
	      "the un-paired partner pins nothing, and the purge goes at once");
	snprintf(line, sizeof(line), "get note %s", b);
	CHECK(ask(line) == FZN_REPLY_ERROR, "and the note is gone");
}

/* EMPTYING THE TRASH IN AN ESTATE OF MANY HOSTS, sec 2088: a hundred
 * members, each a partner, every one pinned. A purge once pinned 32 hosts
 * at most, and the node admitted 80, so this was refused MALFORMED. */
static void test_empty_trash_among_many(void)
{
	static uint8_t keys[100][FZN_PUBKEY_LEN];
	uint8_t query[FZN_NOTES_SYNC_PURGES_QUERY_LEN] = { FZN_CMD_NOTES,
		                                           FZN_NOTES_SYNC_PURGES_QUERY };
	uint8_t out[FZN_NOTES_SYNC_REPLY_MAX];
	char b[65], line[200];
	size_t i, asked = 0, answered = 0;
	int ok = 1;

	setup(0);
	for (i = 0; i < 100u; i++) {
		memset(keys[i], 0x3c, FZN_PUBKEY_LEN);
		keys[i][0] = (uint8_t)i;
	}
	CHECK(fzn_node_notes_admit_members(&notes, (const uint8_t (*)[FZN_PUBKEY_LEN])keys, 100u)
	              == 100u,
	      "fixture: a hundred members admitted");
	for (i = 0; i < 100u && ok; i++)
		ok = fzn_node_notes_remote(&notes, keys[i], 0, query, sizeof(query), out, sizeof(out)) > 0u;
	CHECK(ok, "fixture: each asks for this node's purges, and so is a partner");
	CHECK(ask("add note top bin") == FZN_REPLY_OK, "fixture: a note to bin");
	take_id(b);
	snprintf(line, sizeof(line), "set note %s trash", b);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: it is trashed");
	CHECK(ask("remove note trash") == FZN_REPLY_OK && !strcmp(detail_of(), "1 1"),
	      "emptying the trash among a hundred partners queues the purge");
	{
		uint8_t id[FZN_TREE_ID_LEN];

		for (i = 0; i < FZN_TREE_ID_LEN; i++) {
			unsigned v = 0;

			(void)sscanf(b + (2u * i), "%2x", &v);
			id[i] = (uint8_t)v;
		}
		CHECK(fzn_notes_purge_counts(&notes.store, id, &asked, &answered) == FZN_NOTES_OK
		              && asked == 100u && answered == 0u
		              && fzn_notes_purge_pins(&notes.store, id, keys[99]),
		      "pinned to every one of them");
	}
	CHECK(fzn_node_notes_remote(&notes, keys[99], 0, query, sizeof(query), out, sizeof(out))
	                      == FZN_NOTES_SYNC_LIST_HEAD_LEN + FZN_TREE_ID_LEN
	              && out[2] == 1u,
	      "and the hundredth is told of it when it asks");
}

/* A PARTNER SEEN WHILE THE CLOCK READ YEARS AHEAD, sec 470: once the clock
 * is set back it ages from the new time, rather than being pinned until the
 * clock catches up -- the shape of fuzzypickles' sec 156 defect. */
static void test_a_partner_seen_in_the_future_ages_from_now(void)
{
	char b[65], line[200];
	uint8_t query[FZN_NOTES_SYNC_PURGES_QUERY_LEN] = { FZN_CMD_NOTES,
		                                           FZN_NOTES_SYNC_PURGES_QUERY };
	uint8_t out[FZN_NOTES_SYNC_REPLY_MAX];
	const uint64_t back = clock_ms;

	setup(0);
	clock_ms = back + (10ull * 365u * 24u * 3600u * 1000u);
	CHECK(fzn_node_notes_admit_members(&notes, (const uint8_t (*)[FZN_PUBKEY_LEN])PEER, 1u)
	                      == 1u
	              && fzn_node_notes_remote(&notes, PEER, 0, query, sizeof(query), out,
	                                       sizeof(out))
	                         > 0u,
	      "fixture: a partner asks while this node's clock reads ten years ahead");
	clock_ms = back;
	CHECK(ask("add note top bin") == FZN_REPLY_OK, "fixture: the clock set back, a note to bin");
	take_id(b);
	snprintf(line, sizeof(line), "set note %s trash", b);
	CHECK(ask(line) == FZN_REPLY_OK && ask("remove note trash") == FZN_REPLY_OK
	              && !strcmp(detail_of(), "1 1"),
	      "the partner is pinned: it was seen, and the stamp now reads as today");
	clock_ms = back + FZN_NODE_NOTES_PARTNER_AGE_MS + 1000u;
	CHECK(ask("add note top bin later") == FZN_REPLY_OK, "fixture: a month on, another note");
	take_id(b);
	snprintf(line, sizeof(line), "set note %s trash", b);
	CHECK(ask(line) == FZN_REPLY_OK && ask("remove note trash") == FZN_REPLY_OK
	              && !strcmp(detail_of(), "1 0"),
	      "a month after the clock was set back, the silent partner pins nothing new and is "
	      "released from what it pinned -- not ten years on");
	clock_ms = back;
}

/* A WRITE THAT TAKES TELLS THE DAEMON TO CONVERSE NOW, sec 449; a read, a
 * refusal and a write by somebody else's origin do not. */
static void test_writes_mark_fresh(void)
{
	char note[65], line[200];

	setup(1);
	CHECK(!notes.fresh, "fixture: a new node is not fresh");
	CHECK(ask("add note top milk") == FZN_REPLY_OK && notes.fresh, "an add marks it fresh");
	take_id(note);
	notes.fresh = 0;
	CHECK(ask("list note top") == FZN_REPLY_OK && !notes.fresh, "a read does not");
	snprintf(line, sizeof(line), "get note %s", note);
	CHECK(ask(line) == FZN_REPLY_OK && !notes.fresh, "nor does a get");
	CHECK(ask("set note 00 text nothing") != FZN_REPLY_OK && !notes.fresh,
	      "a refused write does not");
	snprintf(line, sizeof(line), "set note %s text oat milk", note);
	CHECK(ask(line) == FZN_REPLY_OK && notes.fresh, "an edit does, whose reply is a bare ok");
}

/* sec 804, for sec 656: a later member's floor is the END of the second it
 * joined in, judged by the rule the share server applies. A note written
 * at the joining's last millisecond is withheld, one of the next second
 * served. */
static void test_the_join_floor_at_its_second(void)
{
	static uint8_t bytes[2][FZN_RECORD_MAX_LEN];
	static uint8_t ids[1][FZN_TREE_ID_LEN];
	static const uint8_t zero[FZN_RECORD_ID_LEN];
	const uint64_t joined_s = 1793000000ull;
	uint64_t floor[1];
	fzn_notes_sync_scope_t scope = { 0 };
	fzn_record_t late_in_second, next_second;
	size_t len0 = 0, len1 = 0;

	memset(ids[0], 0x5e, sizeof(ids[0]));
	floor[0] = fzn_node_notes_join_floor_ms(joined_s);
	CHECK(floor[0] == (joined_s + 1u) * 1000u, "the floor is not the end of the joining's second");
	CHECK(fzn_record_sign(SELF, ids[0], 0u, 1u, 1u, zero, joined_s * 1000u + 999u,
	                      (const uint8_t *)"x", 1u, &SIGN, bytes[0], sizeof(bytes[0]), &len0)
	                      == FZN_RECORD_OK
	              && fzn_record_sign(SELF, ids[0], 0u, 1u, 2u, zero, (joined_s + 1u) * 1000u,
	                                 (const uint8_t *)"y", 1u, &SIGN, bytes[1], sizeof(bytes[1]),
	                                 &len1)
	                         == FZN_RECORD_OK
	              && fzn_record_open(bytes[0], len0, &late_in_second) == FZN_RECORD_OK
	              && fzn_record_open(bytes[1], len1, &next_second) == FZN_RECORD_OK,
	      "fixture: a note's records at the joining's last millisecond and the next second");
	scope.ids = (const uint8_t (*)[FZN_TREE_ID_LEN])ids;
	scope.count = 1u;
	scope.floor_ms = floor;
	CHECK(!fzn_notes_sync_scope_admits(&scope, late_in_second),
	      "a note written in the second a member joined was handed over");
	CHECK(fzn_notes_sync_scope_admits(&scope, next_second),
	      "a note written the second after a member joined was withheld");
	CHECK(fzn_node_notes_join_floor_ms(UINT64_MAX / 1000u) == UINT64_MAX,
	      "a joining past what fits did not withhold everything");
}

/* THE NOTES STORE OF THE ONE SEARCH, sec 1287 step 4: a note by its
 * title, its text, its items and its labels; a trashed note not found; one
 * hit per note, keyed by its id and timed by its last edit. */
static void test_search(void)
{
	static fzn_search_hit_t hits[FZN_SEARCH_K_MAX];
	fzn_search_store_t store = { "notes", fzn_node_notes_search, &notes, 0 };
	fzn_search_query_t q;
	char milk[65], list[65], gone[65], line[256], key[65];
	size_t count = 0, i;
	int more = 0;

	setup(0);
	CHECK(ask("add note top milk") == FZN_REPLY_OK, "a note");
	take_id(milk);
	snprintf(line, sizeof(line), "set note %s text two pints of oat milk, cold", milk);
	CHECK(ask(line) == FZN_REPLY_OK, "its text");
	CHECK(ask("add list top Errands") == FZN_REPLY_OK, "a list");
	take_id(list);
	snprintf(line, sizeof(line), "add item %s fetch the parcel", list);
	CHECK(ask(line) == FZN_REPLY_OK, "an item");
	snprintf(line, sizeof(line), "set note %s labels weekly", list);
	CHECK(ask(line) == FZN_REPLY_OK, "a label");
	CHECK(ask("add note top parcel tracking") == FZN_REPLY_OK, "a note to trash");
	take_id(gone);
	snprintf(line, sizeof(line), "set note %s trash", gone);
	CHECK(ask(line) == FZN_REPLY_OK, "trashed");

	CHECK(fzn_search_query_init(&q, "oat", 3u, 10u)
	              && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 1u,
	      "a note was not found by a word of its text");
	for (i = 0; i < hits[0].key_len && i < 32u; i++)
		snprintf(key + 2u * i, 3u, "%02x", hits[0].key[i]);
	CHECK(count == 1u && hits[0].key_len == 32u && !strcmp(key, milk) && !strcmp(hits[0].store, "notes")
	              && hits[0].time_ms != 0u && strstr(hits[0].snippet, "oat milk"),
	      "the hit is not the note by its id, timed, with its text's snippet");
	/* WHICH NOTE IT IS, sec 2195, and on one line. */
	CHECK(!strcmp(hits[0].snippet, "milk: two pints of oat milk, cold"), "a hit did not say which note it is of");
	{
		char id_hex[65];
		uint8_t id[FZN_TREE_ID_LEN], text[400];
		size_t at;

		CHECK(ask("add note top \xc3\xa9t\xc3\xa9 \xc3\xa9t\xc3\xa9 \xc3\xa9t\xc3\xa9 \xc3\xa9t\xc3\xa9 \xc3\xa9t\xc3\xa9 \xc3\xa9t\xc3\xa9 \xc3\xa9t\xc3\xa9 \xc3\xa9t\xc3\xa9 summer") == FZN_REPLY_OK,
		      "fixture: a long title of letters of two bytes");
		take_id(id_hex);
		hex_id(id_hex, id);
		for (at = 0; at < sizeof(text); at++)
			text[at] = at % 10u == 9u ? '\n' : 'a';
		memcpy(text + 200, "\nokapi\n", 7u);
		CHECK(text_piece(id, text, sizeof(text), 0u, sizeof(text)) && status_at(0, FZN_STATUS_OK), "fixture: its text of many lines");
		CHECK(fzn_search_query_init(&q, "okapi", 5u, 10u) && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 1u
		              && hits[0].snippet_len <= FZN_SEARCH_SNIPPET_MAX && strstr(hits[0].snippet, "okapi")
		              && !strncmp(hits[0].snippet, "\xc3\xa9t", 3u) && !strchr(hits[0].snippet, '\n')
		              && !strncmp(hits[0].snippet + 39, ": ", 2u),
		      "a long title took the place of what was found, or a letter was cut in two");
	}
	CHECK(fzn_search_query_init(&q, "parcel", 6u, 10u)
	              && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 1u,
	      "a list's item was not found, or a trashed note was");
	for (i = 0; count && i < 32u; i++)
		snprintf(key + 2u * i, 3u, "%02x", hits[0].key[i]);
	CHECK(count == 1u && !strcmp(key, list), "the item's hit is not its list");
	CHECK(fzn_search_query_init(&q, "weekly", 6u, 10u)
	              && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 1u,
	      "a label was not searched");
	/* ITS FACETS, sec 1332: a checklist's kind and its label. */
	CHECK(count == 1u && hits[0].n_facets == 2u && !strcmp(hits[0].facets[0].dim, "kind")
	              && !strcmp(hits[0].facets[0].value, "list") && !strcmp(hits[0].facets[1].dim, "label")
	              && !strcmp(hits[0].facets[1].value, "weekly"),
	      "a checklist's hit did not carry its kind and its label");
	/* A LABEL THE FILTER NAMES FIRST, sec 1468: given four more labels,
	 * the checklist's hit has room for three; filtered by its last, that
	 * one is carried, or the filter could never select the list. */
	snprintf(line, sizeof(line), "set note %s labels weekly home car garden", list);
	CHECK(ask(line) == FZN_REPLY_OK, "fixture: four labels");
	{
		static uint8_t filter[FZN_SEARCH_FILTER_MAX];
		const char where[] = "where label=garden";
		const size_t flen = fzn_search_filter_line(where, sizeof(where) - 1u, filter, sizeof(filter));
		int garden = 0;

		CHECK(fzn_search_query_init(&q, "weekly", 6u, 10u) && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more)
		              && count == 1u && hits[0].n_facets == FZN_SEARCH_FACETS_MAX
		              && strcmp(hits[0].facets[3].value, "garden"),
		      "fixture: unfiltered, the fourth label is past the hit's facets");
		CHECK(flen && fzn_search_query_init(&q, "weekly", 6u, 10u), "fixture: a filter on the last label");
		q.filter = filter;
		q.filter_len = flen;
		CHECK(fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 1u, "the filtered search ran");
		for (i = 0; count && i < hits[0].n_facets; i++)
			garden |= !strcmp(hits[0].facets[i].dim, "label") && !strcmp(hits[0].facets[i].value, "garden");
		CHECK(garden && !strcmp(hits[0].facets[0].dim, "kind"),
		      "a label the filter names was left off the hit, so the filter could never see it");
	}
	CHECK(fzn_search_query_init(&q, "milk", 4u, 10u)
	              && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 1u,
	      "a note found by its title and its text was not one hit");
	CHECK(fzn_search_query_init(&q, "zebra", 5u, 10u)
	              && fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 0u,
	      "a word no note holds found one");

	/* A CONTACT ASKING, sec 1291: the notes shared with it, and no other. */
	{
		uint8_t carol[FZN_PUBKEY_LEN], dave[FZN_PUBKEY_LEN];
		char folder[65], inside[65];

		memset(carol, 0xc4, sizeof(carol));
		memset(dave, 0xd4, sizeof(dave));
		CHECK(fzn_contact_add(&OPS, carol, "carol", 5u, 1u) == FZN_CONTACT_OK
		              && fzn_contact_add(&OPS, dave, "dave", 4u, 1u) == FZN_CONTACT_OK,
		      "fixture: two contacts");
		CHECK(ask("add folder top for carol") == FZN_REPLY_OK, "fixture: a folder");
		take_id(folder);
		snprintf(line, sizeof(line), "add note %s oat biscuits", folder);
		CHECK(ask(line) == FZN_REPLY_OK, "fixture: a note in it");
		take_id(inside);
		snprintf(line, sizeof(line), "add share %s carol", folder);
		CHECK(ask(line) == FZN_REPLY_OK, "fixture: the folder shared with carol");
		CHECK(fzn_search_query_init(&q, "oat", 3u, 10u)
		              && fzn_search_run(&store, 1u, &q, carol, hits, &count, &more) && count == 1u,
		      "carol was not answered the shared note alone, or was answered the unshared one");
		for (i = 0; count && i < 32u; i++)
			snprintf(key + 2u * i, 3u, "%02x", hits[0].key[i]);
		CHECK(count == 1u && !strcmp(key, inside), "carol's hit is not the shared note");
		CHECK(fzn_search_run(&store, 1u, &q, NULL, hits, &count, &more) && count == 2u,
		      "this user does not find both");
		CHECK(fzn_search_run(&store, 1u, &q, dave, hits, &count, &more) && count == 0u,
		      "a contact nothing was shared with was answered a note");
	}
}

/* ---- the alarms kept from walk to walk, sec 2222 ------------------------- */

static uint32_t dice_state = 2222u;

static uint32_t dice(uint32_t sides)
{
	dice_state = dice_state * 1103515245u + 12345u;
	return (dice_state >> 16) % sides;
}

/* EVERY ITEM's next alarm after `after`, folded into one number, and how many. */
struct alarms_all {
	uint64_t mark;
	uint64_t count;
	uint64_t kept; /* items kept as it was answered */
	char last[65]; /* one of them, for the next step to act on */
};

static void alarm_folded(void *ctx, const uint8_t id[FZN_TREE_ID_LEN], int64_t fire, size_t which)
{
	struct alarms_all *a = ctx;
	uint8_t told[8];

	fnv(id, FZN_TREE_ID_LEN, (const uint8_t *)&fire, sizeof(fire), told, sizeof(told));
	a->mark = (a->mark ^ told[0] ^ ((uint64_t)told[4] << 8) ^ (uint64_t)fire ^ which) * 0x100000001b3ull;
	if (!a->count++ || !dice(3u)) {
		size_t i;

		for (i = 0; i < FZN_TREE_ID_LEN; i++)
			snprintf(a->last + 2u * i, 3u, "%02x", id[i]);
	}
}

#define ALARMS_END ((int64_t)1 << 40)

/* THE SAME ASKED ANEW, in a process that kept nothing, so that this one's keeps growing old. */
static int alarms_anew(int64_t after, struct alarms_all *kept, struct alarms_all *anew)
{
	int fds[2], status = 0;
	pid_t pid;
	ssize_t got;

	memset(anew, 0, sizeof(*anew));
	fflush(NULL);
	if (pipe(fds) != 0 || (pid = fork()) < 0)
		return 0;
	if (!pid) {
		kept->kept = fzn_node_notes_items_forget();
		(void)fzn_node_notes_alarms_due(&notes, after, ALARMS_END, alarm_folded, anew);
		anew->kept = fzn_node_notes_items_forget();
		_exit(write(fds[1], anew, sizeof(*anew)) == (ssize_t)sizeof(*anew)
		              && write(fds[1], &kept->kept, sizeof(kept->kept)) == (ssize_t)sizeof(kept->kept)
		      ? 0 : 1);
	}
	close(fds[1]);
	got = read(fds[0], anew, sizeof(*anew));
	got = got == (ssize_t)sizeof(*anew) ? read(fds[0], &kept->kept, sizeof(kept->kept)) : 0;
	close(fds[0]);
	return waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status)
	       && got == (ssize_t)sizeof(kept->kept);
}

/* WHAT IS KEPT ANSWERS AS A WALK MADE ANEW DOES: random rules, zones and alarms, weeks moved out of
 * their series and called off, trashed and brought back, purged, and a clock that steps both ways,
 * the two compared at each. And it reads no more than was written: the note, and the series whose
 * week it is. */
static void test_alarms_kept_as_walked(void)
{
	static const char *const zones[] = { "TZID=Europe/Stockholm:", "TZID=America/New_York:", "TZID=Asia/Kolkata:",
		                             "TZID=/example.org/7/Australia/Sydney:", "TZID=Nowhere/None:", "" };
	static const char *const rules[] = { "FREQ=DAILY", "FREQ=DAILY;INTERVAL=3;COUNT=400", "FREQ=WEEKLY;BYDAY=MO,WE,FR",
		                             "FREQ=MONTHLY;BYDAY=-1SU", "FREQ=DAILY;UNTIL=20260301T000000Z", "" };
	const uint64_t was = clock_ms;
	int64_t after = 1767225600; /* 1 January 2026 */
	struct {
		unsigned day, hour, zone, revision;
		int daily;
	} series[12];
	char path[96], ics[1024], line[256], folder[65], trashed[65] = "";
	int steps, wrong = 0, reads = 0, walks = 0, more = 0, wrote = 0, moved = 0, back = 0, purged = 0;
	size_t most = 0;

	setup(0);
	memset(series, 0, sizeof(series));
	notes.store.stamp = written_stamp;
	clock_ms = 1767225600000u;
	snprintf(path, sizeof(path), "/tmp/fzn-notes-kept-%ld.ics", (long)getpid());
	CHECK(ask("add folder top Calendar") == FZN_REPLY_OK, "fixture: a folder");
	take_id(folder);
	for (steps = 0; steps < 400; steps++) {
		struct alarms_all kept = { 0 }, anew;
		const size_t read_was = fzn_node_notes_items_read, walked_was = fzn_node_notes_alarms_walked;
		const uint32_t what = dice(10u);
		int stepped = 0, held = 0;
		size_t i;

		for (i = 0; i < MEM_ROWS; i++)
			held += rows[i].used;
		if (held > (int)MEM_ROWS - 24) {
			/* THE STORE IS FULL: all of it gone at once, and begun again. */
			setup(0);
			notes.store.stamp = written_stamp;
			notes_written++;
			memset(series, 0, sizeof(series));
			trashed[0] = '\0';
			stepped = 1;
			CHECK(ask("add folder top Calendar") == FZN_REPLY_OK, "fixture: a folder again");
			take_id(folder);
		} else if (what < 5u) {
			/* AN EVENT WRITTEN, or written again otherwise, or a week of one moved. */
			const unsigned u = dice(12u);
			const int week = series[u].revision && series[u].daily && !dice(2u);
			char moves[96] = "";

			if (week) {
				/* A DAY OF IT, by the time it had: one of the next three by the clock. */
				const time_t day = (time_t)(after + (int64_t)dice(3u) * 86400);
				struct tm on;

				(void)gmtime_r(&day, &on);
				snprintf(moves, sizeof(moves), "RECURRENCE-ID%s%s%04d%02d%02dT%02u0000\r\n",
				         zones[series[u].zone][0] ? ";" : ":", zones[series[u].zone], on.tm_year + 1900, on.tm_mon + 1,
				         on.tm_mday, series[u].hour);
				moved++;
			} else {
				series[u].day = 1u + dice(28u);
				series[u].hour = dice(24u);
				series[u].zone = dice(6u);
			}
			series[u].revision++;
			{
				const uint32_t rule = week ? 5u : dice(6u);

				if (!week)
					series[u].daily = rule == 0u;
				snprintf(ics, sizeof(ics),
				         "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:kept%u@example.org\r\nSEQUENCE:%u\r\n%s"
				         "DTSTART%s%s20%02u01%02uT%02u0000\r\n%s%s%s%sSUMMARY:Event %d\r\n"
				         "BEGIN:VALARM\r\nTRIGGER:-PT%uM\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
				         u, series[u].revision, moves, zones[series[u].zone][0] ? ";" : ":", zones[series[u].zone],
				         week ? 26u : 24u + dice(4u), week ? 1u + dice(28u) : series[u].day,
				         week ? dice(24u) : series[u].hour, rules[rule][0] ? "RRULE:" : "", rules[rule],
				         rules[rule][0] ? "\r\n" : "", week && !dice(4u) ? "STATUS:CANCELLED\r\n" : "", steps,
				         5u * (1u + dice(20u)));
			}
			snprintf(line, sizeof(line), "add import %s %s", folder, path);
			CHECK(put_file(path, ics, strlen(ics)) && ask(line) == FZN_REPLY_OK, "fixture: an event written");
			wrote++;
		} else if (what < 7u) {
			/* THE CLOCK, on by minutes, days or a year, or back. */
			static const int64_t by[] = { 600, 86400, 3 * 86400, 370 * 86400, -3600, -20 * 86400 };

			int64_t fire = 0;
			uint8_t id[FZN_TREE_ID_LEN];
			size_t which;

			/* ONE TIME IN TWO, TO THE SOONEST: it rang, and its next is asked. */
			if (dice(2u) && fzn_node_notes_alarm_next(&notes, after, &fire, id, &which))
				after = fire;
			else
				after += by[dice(6u)];
			stepped = 1;
		} else if (trashed[0] && what == 7u) {
			snprintf(line, sizeof(line), dice(3u) ? "set note %s untrash" : "remove note trash", trashed);
			if (ask(line) == FZN_REPLY_OK) {
				back += line[0] == 's';
				purged += line[0] == 'r';
			}
			trashed[0] = '\0';
		} else {
			struct alarms_all one = { 0 };

			(void)fzn_node_notes_alarms_due(&notes, after, ALARMS_END, alarm_folded, &one);
			if (one.count) {
				memcpy(trashed, one.last, sizeof(trashed));
				snprintf(line, sizeof(line), dice(3u) ? "set note %s trash" : "set note %s snooze 7200", trashed);
				clock_ms = (uint64_t)after * 1000u;
				(void)ask(line);
			}
		}
		(void)fzn_node_notes_alarms_due(&notes, after, ALARMS_END, alarm_folded, &kept);
		if (!stepped && fzn_node_notes_items_read - read_was > 1u)
			reads++;
		if (!stepped && fzn_node_notes_alarms_walked - walked_was > 2u)
			walks++;
		CHECK(alarms_anew(after, &kept, &anew), "fixture: asked anew");
		if (kept.count != anew.count || kept.mark != anew.mark) {
			if (!wrong++)
				fprintf(stderr, "    step %d, after %lld: kept told %llu, a walk %llu\n", steps, (long long)after,
				        (unsigned long long)kept.count, (unsigned long long)anew.count);
		}
		more += kept.kept != anew.kept;
		most = anew.count > most ? (size_t)anew.count : most;
	}
	CHECK(!wrong, "what is kept tells the alarms a walk made anew tells, at each of 400 steps");
	CHECK(!reads, "after a note written, that one is read and no other");
	CHECK(!walks, "and it is walked, with the series whose week it is, and no other");
	CHECK(!more, "no more are kept than there are");
	CHECK(most > 5u && wrote > 100 && moved > 10 && back > 3 && purged > 0, "fixture: enough was met on the way");
	/* A DAY AT MOST, so that a zone's new rules are read. */
	{
		static const char far_off[] = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART:20400101T090000Z\r\nSUMMARY:Far off\r\n"
		                              "BEGIN:VALARM\r\nTRIGGER:PT0S\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
		int64_t fire = 0;
		uint8_t id[FZN_TREE_ID_LEN];
		size_t which, walked;

		setup(0);
		notes.store.stamp = written_stamp;
		notes_written++;
		CHECK(ask("add folder top Calendar") == FZN_REPLY_OK, "fixture: a folder of one");
		take_id(folder);
		snprintf(line, sizeof(line), "add import %s %s", folder, path);
		CHECK(put_file(path, far_off, sizeof(far_off) - 1u) && ask(line) == FZN_REPLY_OK
		              && fzn_node_notes_alarm_next(&notes, 1767225600, &fire, id, &which) && fire == 2209021200,
		      "fixture: an event far off");
		walked = fzn_node_notes_alarms_walked;
		CHECK(fzn_node_notes_alarm_next(&notes, 1767225600 + 86399, &fire, id, &which) && fire == 2209021200
		              && fzn_node_notes_alarms_walked == walked,
		      "its alarm is kept for a day");
		CHECK(fzn_node_notes_alarm_next(&notes, 1767225600 + 86400, &fire, id, &which) && fire == 2209021200
		              && fzn_node_notes_alarms_walked == walked + 1u,
		      "and then walked for again");
	}
	(void)unlink(path);
	notes.store.stamp = NULL;
	clock_ms = was;
}

static uint8_t event_text[2048];
static size_t event_text_len;

static int event_taken(void *ctx, const uint8_t *summary, size_t summary_len, const uint8_t *labels, size_t labels_len,
                       const uint8_t *text, size_t text_len, size_t left_out)
{
	(void)left_out, (void)ctx, (void)summary, (void)summary_len, (void)labels, (void)labels_len;
	if (text_len > sizeof(event_text))
		return 1;
	memcpy(event_text, text, text_len);
	event_text_len = text_len;
	return 0;
}

/* AN EVENT CHANGED ON TWO DEVICES AT ONCE, sec 2222: two versions of one note, each with its own
 * alarm. Kept by the note alone, one's was told for both and the other's never rang. */
static void test_alarms_of_two_versions(void)
{
	static const char ics[] = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:two@example.org\r\nDTSTART:20260110T%s0000Z\r\n"
	                          "SUMMARY:Dentist\r\nBEGIN:VALARM\r\nTRIGGER:PT0S\r\nEND:VALARM\r\nEND:VEVENT\r\n"
	                          "END:VCALENDAR\r\n";
	const int64_t after = 1767225600, nine = after + 9 * 86400 + 9 * 3600;
	static fzn_notes_writer_t peer_only;
	fzn_notes_author_t other;
	fzn_note_t with;
	struct alarms_all kept = { 0 }, anew;
	char path[96], text[1024], line[256], folder[65], event[65];
	uint8_t id[FZN_TREE_ID_LEN], found[FZN_TREE_ID_LEN];
	int64_t fire = 0;
	size_t which, read, walked, i;

	setup(1);
	notes.store.stamp = written_stamp;
	notes_written++;
	snprintf(path, sizeof(path), "/tmp/fzn-notes-two-%ld.ics", (long)getpid());
	CHECK(ask("add folder top Calendar") == FZN_REPLY_OK, "fixture: a folder");
	take_id(folder);
	snprintf(text, sizeof(text), ics, "09");
	snprintf(line, sizeof(line), "add import %s %s", folder, path);
	CHECK(put_file(path, text, strlen(text)) && ask(line) == FZN_REPLY_OK
	              && fzn_node_notes_alarm_next(&notes, after, &fire, id, &which) && fire == nine,
	      "fixture: an event at nine");
	(void)unlink(path);
	for (i = 0; i < FZN_TREE_ID_LEN; i++)
		snprintf(event + 2u * i, 3u, "%02x", id[i]);
	snprintf(text, sizeof(text), ics, "07");
	CHECK(fzn_event_from_ical((const uint8_t *)text, strlen(text), event_taken, NULL, NULL, NULL) == 1,
	      "fixture: the event at seven");
	/* APART: a writer that names no version of this host's, as in the test of a place disputed. */
	other = notes.author;
	other.issuer = PEER;
	other.sign = &PEER_SIGN;
	memcpy(peer_only.key, PEER, FZN_PUBKEY_LEN);
	other.policy = fzn_notes_policy_writers(&peer_only, 1u);
	memset(&with, 0, sizeof(with));
	with.text = event_text;
	with.text_len = event_text_len;
	CHECK(fzn_notes_edit(&other, id, FZN_NOTES_EDIT_TEXT, &with, 0u, 0u, now_ms()) == FZN_NOTES_OK,
	      "fixture: the other device's version, not having this one's");
	notes_written++;
	snprintf(line, sizeof(line), "get note %s", event);
	CHECK(ask(line) == FZN_REPLY_OK && has(" 1 1 "), "fixture: two versions");
	CHECK(fzn_node_notes_alarm_next(&notes, after, &fire, found, &which) && fire == nine - 7200
	              && !memcmp(found, id, sizeof(id)),
	      "the sooner of two versions' alarms is not the next");
	CHECK(fzn_node_notes_alarm_next(&notes, nine - 7200, &fire, found, &which) && fire == nine,
	      "the later of two versions' alarms never rings");
	CHECK(fzn_node_notes_alarms_due(&notes, after, ALARMS_END, alarm_folded, &kept) == 2u, "two versions' alarms were not both due");
	CHECK(alarms_anew(after, &kept, &anew) && anew.count == 2u && anew.mark == kept.mark && kept.kept == 2u && anew.kept == 2u,
	      "what is kept of two versions is not what a walk made anew finds, or not two rows");
	/* AND A WALK AFTER another note is written reads neither again. */
	read = fzn_node_notes_items_read;
	walked = fzn_node_notes_alarms_walked;
	notes_written++;
	CHECK(fzn_node_notes_alarms_due(&notes, after, ALARMS_END, alarm_folded, &kept) == 2u
	              && fzn_node_notes_items_read == read && fzn_node_notes_alarms_walked == walked,
	      "two versions of an event were read again at a walk with neither changed");
	notes.store.stamp = NULL;
}

int main(void)
{
	memset(SELF, 0x51, sizeof(SELF));
	memset(PEER, 0x9e, sizeof(PEER));
	memset(LESSER, 0x21, sizeof(LESSER));
	/* A FLOATING TIME READ IN UTC wherever this runs: unset, TZ is the
	 * system's zone now (sec 1689). */
	setenv("TZ", "UTC", 1);

	test_add_list_get();
	test_long_text();
	test_paging();
	test_trash();
	test_admission();
	test_share();
	test_group_share();
	test_share_scope_in_order();
	test_a_purged_note_lets_its_files_go();
	test_shared_reads();
	test_a_contact_ticks_and_adds();
	test_ticked_in_anothers_list();
	test_two_lists_by_one_id();
	test_list_in_binary();
	test_writes_in_binary();
	test_text_in_pieces();
	test_binary_write_is_fresh();
	test_share_trash_attach_in_binary();
	test_note_in_binary();
	test_whole_and_item_words_in_binary();
	test_the_join_floor_at_its_second();
	test_import();
	test_import_vcard();
	test_checklist();
	test_pages_kept();
	test_lists_joined();
	test_collecting_texts();
	test_a_collection_reads_once();
	test_history();
	test_history_trimmed();
	test_members_join_the_admitted_set();
	test_pushing_texts();
	test_the_journal_chain();
	test_the_feed();
	test_a_claim_alone();
	test_the_title_cache();
	test_writes_mark_fresh();
	test_unpaired_partner();
	test_empty_trash_among_many();
	test_a_partner_seen_in_the_future_ages_from_now();
	test_search();
	test_alarms_kept_as_walked();
	test_alarms_of_two_versions();

	if (failures) {
		fprintf(stderr, "notes_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("notes_test: all %d checks passed\n", checks);
	return 0;
}
