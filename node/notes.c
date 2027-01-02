/* See notes.h. */

#define _POSIX_C_SOURCE 200809L

#include "notes.h"

#include "asked.h"

#include "../contact/contact.h"
#include "../local/escape.h"
#include "groups.h"
#include "records.h"
#include "word.h"
#include "../notes/received.h"
#include "../search/filter.h"
#include "../notes/share.h"
#include "../notes/text.h"
#include "../pim/person.h"
#include "../pim/event.h"
#include "../pim/task.h"
#include "../pim/mail.h"
#include "../pim/alarm.h"
#include "../wire/bytes.h"
#include "../wire/cmd.h"
#include "../wire/generated/notes_local.h"
#include "../wire/generated/notes_local_build.h"
#include "../wire/generated/sync_wire.h"
#include "../wire/generated/sync_wire_build.h"
#include "../wire/status.h"
#include "../hex/hex.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* THE HOST's ZONE, sec 1632, defined with the alarm queue. */
static const fzn_tz_t *host_zone(void);

#define ID_HEX (FZN_TREE_ID_LEN * 2u)


/* The tree this node reads back: every claim at full size, so it is static
 * and shared by the verbs, which the node's one loop runs one at a time. */
/* ON THE HEAP, sec 941: a table of static memory larger than RAM and swap is refused
 * at exec, before anything can be logged. */
static fzn_notes_view_t *view;

/* Below: a purge marked here, said in this node's stream. sec 519. */
static void told_purged(void *ctx, const uint8_t id[FZN_SUBJECT_LEN]);
static void told_purging(void *ctx, const uint8_t id[FZN_SUBJECT_LEN]);
static fzn_notes_err_t read_note(const fzn_node_notes_t *n, const fzn_notes_store_t *store,
                                 const fzn_tree_node_t *node, fzn_note_meta_t *meta,
                                 fzn_note_t *note);
/* Below: the host's zone for a floating time, sec 1632. */
static const fzn_tz_t *host_zone(void);
static int item_uid(const uint8_t *body, size_t len, int task, const uint8_t **uid, size_t *uid_len);
/* THE LONGEST UID an occurrence moved out is matched by (sec 1660); a
 * longer one's series keeps that occurrence. */
#define MOVED_UID_MAX 255u
/* HOW LONG a next firing found is kept, sec 2222: a zone's file may have changed. */
#define ITEM_KEPT_S 86400

/* Every note's payload, opened (sec 514): one at a time, read and done. */
static uint8_t payload_buf[FZN_NOTE_PAYLOAD_MAX];

static size_t answer(char *reply, size_t cap, fzn_reply_t kind, const char *detail, size_t len)
{
	size_t out = 0;

	if (fzn_reply_compose((uint8_t *)reply, cap, &out, kind, (const uint8_t *)detail, len)
	    != FZN_COMPOSE_OK)
		return 0;
	return out;
}

static size_t say(char *reply, size_t cap, fzn_reply_t kind, const char *detail)
{
	return answer(reply, cap, kind, detail, detail ? strlen(detail) : 0u);
}

static size_t refuse(char *reply, size_t cap, fzn_notes_err_t err)
{
	return say(reply, cap,
	           err == FZN_NOTES_ERR_MALFORMED ? FZN_REPLY_MALFORMED : FZN_REPLY_ERROR,
	           fzn_notes_err_str(err));
}

static int is_word(const uint8_t *w, size_t w_len, const char *s)
{
	return w_len == strlen(s) && memcmp(w, s, w_len) == 0;
}

/* A note's id in hex, or `top` for the root. */
static int parse_id(const uint8_t *w, size_t w_len, uint8_t out[FZN_TREE_ID_LEN])
{
	size_t i;

	if (is_word(w, w_len, "top")) {
		memset(out, 0, FZN_TREE_ID_LEN);
		return 1;
	}
	if (w_len != ID_HEX)
		return 0;
	for (i = 0; i < w_len; i++) {
		const int h = fzn_hex_digit_lower(w[i]);

		if (h < 0)
			return 0;
		if (i % 2u == 0u)
			out[i / 2u] = (uint8_t)(h << 4);
		else
			out[i / 2u] |= (uint8_t)h;
	}
	return 1;
}

static void hex_of(const uint8_t *b, size_t n, char *out)
{
	size_t i;

	for (i = 0; i < n; i++) {
		fzn_hex_byte(b[i], out + i * 2u);
	}
}

/* Escape `n` bytes into `out`, at most `cap`; how many input bytes went in. */
static size_t escape(const uint8_t *b, size_t n, char *out, size_t cap, size_t *written)
{
	return fzn_escape(b, n, out, cap, written); /* local/escape.h, sec 668 */
}

static uint64_t now(const fzn_node_notes_t *n)
{
	return n->now_ms ? n->now_ms() : 0u;
}

/* ROOM FOR `want` WRITERS, secs 2074 and 2088, the author's issuer and policy
 * pointed at where the rows now are. A NEW SET, the old one kept, not
 * reallocated: a purge or a pull awaited over the loop holds a copy of the
 * policy naming it (sec 636), so it lives until `fzn_node_notes_free`. 0 for
 * no memory, or 48 sets outgrown, the rows as they were. */
static int writers_room(fzn_node_notes_t *n, size_t want)
{
	fzn_notes_writer_t *grown;
	size_t room;

	if (want <= n->admitted_room)
		return 1;
	if (n->admitted && n->n_outgrown >= sizeof(n->outgrown) / sizeof(n->outgrown[0]))
		return 0;
	room = 2u * n->admitted_room > want ? 2u * n->admitted_room : want + want / 2u + 16u;
	if (room > SIZE_MAX / sizeof(*grown) || !(grown = malloc(room * sizeof(*grown))))
		return 0;
	if (n->admitted) {
		memcpy(grown, n->admitted, n->admitted_count * sizeof(*grown));
		n->outgrown[n->n_outgrown++] = n->admitted;
	}
	n->admitted = grown;
	n->admitted_room = room;
	if (n->author.issuer)
		n->author.issuer = grown[0].key;
	if (n->author.policy.spelled)
		n->author.policy = fzn_notes_policy_writers(grown, n->admitted_count);
	return 1;
}

fzn_notes_err_t fzn_node_notes_init(fzn_node_notes_t *notes, const fzn_persist_ops_t *store,
                                    const fzn_hash_ops_t *hash, const fzn_sign_ops_t *sign,
                                    const fzn_random_ops_t *rng,
                                    const uint8_t self[FZN_PUBKEY_LEN],
                                    const uint8_t (*peers)[FZN_PUBKEY_LEN], size_t peer_count,
                                    const uint8_t (*pulls)[FZN_PUBKEY_LEN], size_t pull_count,
                                    uint64_t (*now_ms)(void))
{
	size_t i;
	fzn_notes_err_t err;

	if (!notes || !sign || !rng || !self || (peer_count && !peers) || (pull_count && !pulls)
	    || peer_count >= SIZE_MAX / 2u / sizeof(fzn_notes_writer_t)
	    || pull_count >= SIZE_MAX / 2u / sizeof(fzn_notes_writer_t))
		return FZN_NOTES_ERR_MALFORMED;
	if (!view && !(view = calloc(1u, sizeof(*view))))
		return FZN_NOTES_ERR_BACKEND;
	/* OPENED AGAIN: what the last opening grew is let go first. */
	fzn_node_notes_free(notes);
	memset(notes, 0, sizeof(*notes));
	/* AS MANY WRITERS AS ARE GIVEN, sec 2074, on the heap. */
	if (!writers_room(notes, peer_count + 1u)
	    || (pull_count && !(notes->pulls = malloc(pull_count * sizeof(*notes->pulls))))) {
		fzn_node_notes_free(notes);
		return FZN_NOTES_ERR_BACKEND;
	}
	err = fzn_notes_store_init(&notes->store, store, hash);
	if (err != FZN_NOTES_OK)
		return err;
	notes->store.purged = told_purged;
	notes->store.purged_ctx = notes;
	notes->store.purging = told_purging;
	notes->store.purging_ctx = notes;
	/* A CHANGE MADE APART WITHDRAWS A PURGE IT OUTLIVED, sec 2023. */
	notes->store.filed = fzn_notes_purge_filed;
	/* THIS NODE'S OWN NOTES KEEP THEIR HISTORY, sec 581; a sharer's tree
	 * is opened with none. */
	notes->store.history = 1;
	memcpy(notes->admitted[0].key, self, FZN_PUBKEY_LEN);
	for (i = 0; i < peer_count; i++)
		memcpy(notes->admitted[i + 1u].key, peers[i], FZN_PUBKEY_LEN);
	notes->admitted_count = peer_count + 1u;
	notes->base_count = notes->admitted_count;
	for (i = 0; i < pull_count; i++)
		memcpy(notes->pulls[i].key, pulls[i], FZN_PUBKEY_LEN);
	notes->pull_count = pull_count;
	notes->author.store = &notes->store;
	notes->author.view = view;
	notes->author.issuer = notes->admitted[0].key;
	notes->author.sign = sign;
	notes->author.rng = rng;
	notes->author.policy = fzn_notes_policy_writers(notes->admitted, notes->admitted_count);
	notes->now_ms = now_ms;
	return FZN_NOTES_OK;
}

static int writer_order(const void *a, const void *b)
{
	return memcmp(((const fzn_notes_writer_t *)a)->key, ((const fzn_notes_writer_t *)b)->key,
	              FZN_PUBKEY_LEN);
}

size_t fzn_node_notes_admit_members(fzn_node_notes_t *notes, const uint8_t (*keys)[FZN_PUBKEY_LEN],
                                    size_t count)
{
	size_t i, j, at, room;

	if (!notes || !notes->admitted || (!keys && count))
		return 0;
	/* ROOM FOR EVERY ONE, sec 2074: the estate's members are as many as it
	 * holds. With no memory for more, those admitted before are kept --
	 * dropping a member admitted last round would refuse its notes for a
	 * failed allocation -- and the caller asks again next round. */
	if (count > SIZE_MAX / 2u / sizeof(fzn_notes_writer_t) - notes->base_count
	    || !writers_room(notes, notes->base_count + count))
		return SIZE_MAX;
	room = notes->admitted_room;
	at = notes->base_count;
	for (i = 0; i < count && at < room; i++) {
		int have = 0;

		/* THE NODE'S OWN SET, a few: a member among it is admitted already. */
		for (j = 0; j < notes->base_count && !have; j++)
			have = memcmp(notes->admitted[j].key, keys[i], FZN_PUBKEY_LEN) == 0;
		if (!have)
			memcpy(notes->admitted[at++].key, keys[i], FZN_PUBKEY_LEN);
	}
	/* EACH ONCE, by sorting: the members come from every peer the round
	 * asked, each naming most of the estate, and comparing each with every
	 * other was a million comparisons a round at a thousand hosts. */
	qsort(notes->admitted + notes->base_count, at - notes->base_count,
	      sizeof(*notes->admitted), writer_order);
	notes->admitted_count = notes->base_count;
	for (i = notes->base_count; i < at; i++)
		if (notes->admitted_count == notes->base_count
		    || memcmp(notes->admitted[notes->admitted_count - 1u].key, notes->admitted[i].key,
		              FZN_PUBKEY_LEN)
		               != 0)
			notes->admitted[notes->admitted_count++] = notes->admitted[i];
	notes->author.policy = fzn_notes_policy_writers(notes->admitted, notes->admitted_count);
	return notes->admitted_count - notes->base_count;
}

/* WHICH OF A NOTE'S VERSIONS a request is of, sec 1987: `get note ID row N
 * ...` and `set note ID row N ...` name the Nth (from 0) the view shows of a
 * note changed on two devices apart; 0 here for none named. Set for one
 * request, and the author's `row` with it. */
static size_t chosen_row;
/* WHOSE LIST THIS REQUEST'S ITEM IS IN, where it says so, sec 2440; NULL unsaid. */
static const uint8_t *item_sharer;
/* WHAT IS DONE TO AN ITEM, the op's WHAT. */
#define ITEM_ADD 1u
#define ITEM_TICK 2u
#define ITEM_UNTICK 3u

/* The claim on `id` to show: the version a request named, else this node's
 * own where the view shows it, else the first. */
static const fzn_tree_node_t *find(const fzn_node_notes_t *n, const uint8_t id[FZN_TREE_ID_LEN],
                                   size_t *at)
{
	size_t i, first = view->count, seen = 0;

	for (i = 0; i < view->count; i++) {
		if (memcmp(view->nodes[i].id, id, FZN_TREE_ID_LEN) != 0)
			continue;
		if (chosen_row) {
			if (++seen == chosen_row) {
				*at = i;
				return &view->nodes[i];
			}
			continue;
		}
		if (memcmp(view->writers[i], n->author.issuer, FZN_PUBKEY_LEN) == 0) {
			*at = i;
			return &view->nodes[i];
		}
		if (first == view->count)
			first = i;
	}
	if (first == view->count)
		return NULL;
	*at = first;
	return &view->nodes[first];
}

/* THE VERSION A CLIENT SAW, sec 2011: `seen HASH` after a note's id (and
 * its row), the 32 hex `get note ID version` gave; the author's `seen`
 * with it, for this request alone. */
static uint8_t seen_version[FZN_NOTE_BASE_LEN];
/* A CHECKLIST REFUSED BECAUSE IT MOVED, sec 2440, for the binary answer to say BUSY. */
static int list_moved;

/* `seen HASH` next: 1 when it was there and read, -1 when it was there and
 * is no version, 0 when absent. */
static int take_seen(fzn_node_notes_t *n, const uint8_t **at, size_t *left)
{
	const uint8_t *a = *at, *w;
	size_t l = *left, w_len, i;

	if (!fzn_next_word_before_text(&a, &l, &w, &w_len) || !is_word(w, w_len, "seen"))
		return 0;
	if (!fzn_next_word_before_text(&a, &l, &w, &w_len) || w_len != 2u * FZN_NOTE_BASE_LEN)
		return -1;
	for (i = 0; i < w_len; i++) {
		const int h = fzn_hex_digit_lower(w[i]);

		if (h < 0)
			return -1;
		if (i % 2u == 0u)
			seen_version[i / 2u] = (uint8_t)(h << 4);
		else
			seen_version[i / 2u] |= (uint8_t)h;
	}
	n->author.seen = seen_version;
	*at = a;
	*left = l;
	return 1;
}

/* `row N` after a note's id, sec 1987: the version it names chosen for this
 * request, and then `seen HASH`, sec 2011, the version the client saw. 1
 * when either was there and read, -1 when one was there and does not read,
 * 0 when both are absent. */
static int take_row(fzn_node_notes_t *n, const uint8_t **at, size_t *left)
{
	const uint8_t *a = *at, *w;
	size_t l = *left, w_len, row = 0, i;

	if (!fzn_next_word_before_text(&a, &l, &w, &w_len) || !is_word(w, w_len, "row"))
		return take_seen(n, at, left);
	if (!fzn_next_word_before_text(&a, &l, &w, &w_len) || w_len == 0u || w_len > 6u)
		return -1;
	for (i = 0; i < w_len; i++) {
		if (w[i] < '0' || w[i] > '9')
			return -1;
		row = row * 10u + (size_t)(w[i] - '0');
	}
	chosen_row = row + 1u;
	n->author.row = row + 1u;
	*at = a;
	*left = l;
	return take_seen(n, at, left) < 0 ? -1 : 1;
}

/* HOW MANY VERSIONS OF `id` the view shows, and which of them, from 0 in the
 * view's order -- what `row N` names -- the claim at `at` is, sec 2011: a
 * listing's row says both, so a client knows a version from a note however
 * its versions are spread over folders. */
static size_t versions_of(const uint8_t id[FZN_TREE_ID_LEN], size_t at, size_t *row)
{
	size_t i, count = 0;

	*row = 0;
	for (i = 0; i < view->count; i++)
		if (memcmp(view->nodes[i].id, id, FZN_TREE_ID_LEN) == 0) {
			if (i < at)
				(*row)++;
			count++;
		}
	return count;
}

/* A NOTE MARKED PURGED HERE, sec 519: said in this node's notes stream, so
 * every member following it marks it too -- one joining after the pinned
 * conversation has finished included, who would otherwise file the note
 * again from its writers' streams. Counted when it cannot be said: the mark
 * here stands either way. */
static void told_purged(void *ctx, const uint8_t id[FZN_SUBJECT_LEN])
{
	static uint8_t record[FZN_RECORD_MAX_LEN];
	static const uint8_t body[1] = { 1u };
	fzn_node_notes_t *n = (fzn_node_notes_t *)ctx;
	size_t len = 0;

	n->purged_fresh = 1;
	if (!n->chain
	    || !n->chain(n->chain_ctx, n->author.issuer, n->author.sign, FZN_NOTE_PURGE_KIND, id,
	                 body, sizeof(body), now(n), record, sizeof(record), &len))
		n->purges_untold++;
}

/* A NOTE PURGED HERE lets its files go: a mail's parts set aside as files
 * (sec 1645), and an attachment's file (sec 1726) -- each by the name it
 * was kept by, a file's reference in hex. A file another note still
 * names is kept: a part was sealed under a fresh key, but its reference
 * can be attached anywhere, and two attachments may name one file. Read
 * through a view of its own: this is called from inside a purge, whose
 * caller may be walking the shared one. */
struct dropping {
	fzn_node_notes_t *n;
	const uint8_t *id;
};

static void drop_one(void *ctx, const char *name, size_t name_len)
{
	const struct dropping *d = ctx;
	uint8_t root[FZN_BLOB_HASH_LEN];
	size_t i;

	if (name_len >= 2u * FZN_BLOB_HASH_LEN) {
		for (i = 0; i < FZN_BLOB_HASH_LEN; i++) {
			const int hi = fzn_hex_digit_lower(name[2u * i]),
			          lo = fzn_hex_digit_lower(name[2u * i + 1u]);

			if (hi < 0 || lo < 0)
				break;
			root[i] = (uint8_t)((hi << 4) | lo);
		}
		if (i == FZN_BLOB_HASH_LEN && fzn_node_notes_names_file(d->n, root, d->id))
			return;
	}
	d->n->drop_part(d->n->part_ctx, name, name_len);
}

static void told_purging(void *ctx, const uint8_t id[FZN_SUBJECT_LEN])
{
	static fzn_notes_view_t *own;
	static fzn_note_t note;
	fzn_node_notes_t *n = (fzn_node_notes_t *)ctx;
	struct dropping d = { n, id };
	fzn_note_meta_t meta;
	size_t i;

	if (!n->drop_part || (!own && !(own = calloc(1u, sizeof(*own))))
	    || fzn_notes_view_load(&n->store, own) != FZN_NOTES_OK)
		return;
	for (i = 0; i < own->count; i++) {
		const fzn_tree_node_t *node = &own->nodes[i];

		if (memcmp(node->id, id, FZN_TREE_ID_LEN) != 0
		    || (node->content_type != FZN_NOTE_TYPE_MAIL && node->content_type != FZN_NOTE_TYPE_ATTACHMENT)
		    || fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK
		    || read_note(n, &n->store, node, &meta, &note) != FZN_NOTES_OK)
			continue;
		if (node->content_type == FZN_NOTE_TYPE_MAIL) {
			(void)fzn_mail_parts_each(note.text, note.text_len, drop_one, &d);
		} else if (note.text_len == FZN_NOTE_BLOB_REF_LEN) {
			char name[2u * FZN_NOTE_BLOB_REF_LEN];
			size_t k;

			for (k = 0; k < FZN_NOTE_BLOB_REF_LEN; k++) {
				name[2u * k] = "0123456789abcdef"[note.text[k] >> 4];
				name[2u * k + 1u] = "0123456789abcdef"[note.text[k] & 15u];
			}
			drop_one(&d, name, sizeof(name));
		}
		return;
	}
}

/* The author, with the node's content and chain hooks as they are now:
 * fuzznetd sets them after `fzn_node_notes_init`, so they are read at each
 * write. */
static const fzn_notes_author_t *author_of(fzn_node_notes_t *n)
{
	n->author.seal = n->seal;
	n->author.open = n->open;
	n->author.text_ctx = n->text_ctx;
	n->author.chain = n->chain;
	n->author.chain_ctx = n->chain_ctx;
	return &n->author;
}

/* NOWHERE TO KEEP CONTENT OR HISTORY, and so no note can be written: an
 * error, not a malformed request, since the request was well formed. 0 when
 * there is both. */
static size_t no_content_store(const fzn_node_notes_t *n, char *reply, size_t cap)
{
	if (!n->seal || !n->open)
		return say(reply, cap, FZN_REPLY_ERROR,
		           "this node keeps no blob store, where every note's content goes");
	if (!n->chain)
		return say(reply, cap, FZN_REPLY_ERROR,
		           "this node keeps no journal, where every note's history goes");
	return 0;
}

/* `node`'s meta, and its payload opened into `payload_buf`: its key
 * unwrapped under the wrap key `store` holds, this node's own or a sharer's
 * tree's (sec 520). */
static fzn_notes_err_t read_note(const fzn_node_notes_t *n, const fzn_notes_store_t *store,
                                 const fzn_tree_node_t *node, fzn_note_meta_t *meta,
                                 fzn_note_t *note)
{
	return fzn_notes_read(store, n->open, n->text_ctx, node, meta, payload_buf,
	                      sizeof(payload_buf), note);
}

/* ---- the title cache, sec 522 -------------------------------------------- */

/* WHAT A LISTING SHOWS, by blob root: sec 511 promised clients a listing that
 * answers title and labels without a blob read per note. The content under a
 * root never changes, so an entry never goes stale; it goes when collection
 * drops its root (`fzn_node_notes_names_blob`), which a purge does at once
 * (sec 520). In memory only: never carried, never on disk. */
#define TITLES_MAX (FZN_NOTES_MAX < 16384u ? FZN_NOTES_MAX : 16384u)
/* A ROOT LOOKS IN ONE WINDOW OF THE TABLE, sec 928, where it scanned all of it: a root
 * is a hash, so its own bytes spread it, and a page of notes cost a whole table a note. */
#define TITLE_WINDOW 16u

static struct title {
	uint8_t root[FZN_BLOB_HASH_LEN];
	uint64_t used; /* 0 for an empty slot, else when last listed */
	size_t title_len;
	size_t labels_len;
	uint8_t title[FZN_NOTE_TITLE_MAX];
	uint8_t labels[FZN_NOTE_LABELS_MAX];
} *titles; /* TITLES_MAX, 21 MiB, allocated at the first title kept (sec 1826):
            * a cache, so without memory every lookup is only a miss */
static uint64_t titles_clock;
size_t fzn_node_notes_title_opens;

static size_t title_home(const uint8_t root[FZN_BLOB_HASH_LEN])
{
	return ((size_t)root[0] | ((size_t)root[1] << 8) | ((size_t)root[2] << 16)) % TITLES_MAX;
}

/* The entry of `root`, in its window. */
static struct title *title_find(const uint8_t root[FZN_BLOB_HASH_LEN])
{
	size_t home = title_home(root), k;

	if (!titles)
		return NULL;
	for (k = 0; k < TITLE_WINDOW && k < TITLES_MAX; k++) {
		struct title *t = &titles[(home + k) % TITLES_MAX];

		if (t->used && memcmp(t->root, root, FZN_BLOB_HASH_LEN) == 0)
			return t;
	}
	return NULL;
}

static struct title *title_at(const uint8_t root[FZN_BLOB_HASH_LEN])
{
	struct title *t = title_find(root);

	if (t)
		t->used = ++titles_clock;
	return t;
}

/* An entry for `root` from `note`, over the slot listed longest ago. */
static void title_keep(const uint8_t root[FZN_BLOB_HASH_LEN], const fzn_note_t *note)
{
	size_t home = title_home(root), k, i, at = home;

	if (note->title_len > FZN_NOTE_TITLE_MAX || note->labels_len > FZN_NOTE_LABELS_MAX
	    || (!titles && !(titles = calloc(TITLES_MAX, sizeof(*titles)))))
		return;
	for (k = 1; k < TITLE_WINDOW && k < TITLES_MAX && titles[at].used; k++) {
		i = (home + k) % TITLES_MAX;
		if (!titles[i].used || titles[i].used < titles[at].used)
			at = i;
	}
	memcpy(titles[at].root, root, FZN_BLOB_HASH_LEN);
	titles[at].title_len = note->title_len;
	titles[at].labels_len = note->labels_len;
	if (note->title_len)
		memcpy(titles[at].title, note->title, note->title_len);
	if (note->labels_len)
		memcpy(titles[at].labels, note->labels, note->labels_len);
	titles[at].used = ++titles_clock;
}

int fzn_node_notes_title_cached(const uint8_t root[FZN_BLOB_HASH_LEN])
{
	return root && title_find(root);
}

static void title_drop(const uint8_t root[FZN_BLOB_HASH_LEN])
{
	struct title *t = title_find(root);

	if (t)
		memset(t, 0, sizeof(*t));
}

/* Checklists, below: `get` and `set` reach them. sec 442. */
static size_t get_items(fzn_node_notes_t *n, const fzn_notes_store_t *store,
                        const uint8_t id[FZN_TREE_ID_LEN], const fzn_tree_node_t *version,
                        const uint8_t *at, size_t left, char *reply, size_t cap);
static size_t set_item(fzn_node_notes_t *n, const uint8_t id[FZN_TREE_ID_LEN], const uint8_t *at,
                       size_t left, char *reply, size_t cap);

/* ---- add ----------------------------------------------------------------- */

static size_t add(fzn_node_notes_t *n, uint16_t type, const uint8_t *at, size_t left, char *reply,
                  size_t cap)
{
	uint8_t parent[FZN_TREE_ID_LEN], id[FZN_TREE_ID_LEN];
	const uint8_t *w;
	size_t w_len;
	char hex[ID_HEX];
	fzn_note_t note;
	fzn_notes_err_t err;
	size_t r = no_content_store(n, reply, cap);

	if (r)
		return r;
	if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || !parse_id(w, w_len, parent))
		return say(reply, cap, FZN_REPLY_MALFORMED, "add note PARENT TITLE");
	memset(&note, 0, sizeof(note));
	note.title = at;
	note.title_len = left;
	/* AN EVENT BEGINS ON THE DAY IT IS MADE, sec 1628: an event has a
	 * start (sec 1626), so it is made with today's date, all day, and its
	 * time is set as its text after. */
	if (type == FZN_NOTE_TYPE_EVENT) {
		static uint8_t scratch[64], first[64];
		/* ROOM FOR ANY YEAR an int holds, though only eight bytes are kept. */
		uint8_t day[40];
		size_t first_len = 0;
		fzn_item_builder_t b;
		int y = 0, m = 0, d = 0;

		/* TODAY WHERE THIS HOST IS, sec 1632's zone, not the UTC day:
		 * just after midnight east of UTC that was yesterday, and the
		 * event fell in last week (fuzzypickles, inbox 20261206T2321Z). */
		fzn_tz_local_date(host_zone(), (int64_t)(now(n) / 1000u), &y, &m, &d);
		(void)snprintf((char *)day, sizeof(day), "%04d%02d%02d", y, m, d);
		fzn_item_begin(&b, scratch, sizeof(scratch));
		fzn_item_add(&b, FZN_EVENT_START, 0, NULL, 0u, day, 8u);
		if (!fzn_item_finish(&b, first, sizeof(first), &first_len))
			return say(reply, cap, FZN_REPLY_ERROR, "a new event would not build");
		note.text = first;
		note.text_len = first_len;
	}
	/* AN ADDRESS-BOOK ENTRY BEGINS WITH NO FIELDS, sec 1624, and so does A
	 * TASK, sec 1629: an item of none is one of either, and its fields are
	 * set as its text after. */
	if (type == FZN_NOTE_TYPE_PERSON || type == FZN_NOTE_TYPE_TASK) {
		static uint8_t empty[8];
		size_t empty_len = 0;
		fzn_person_builder_t b;

		fzn_person_begin(&b, empty, sizeof(empty));
		if (!fzn_person_finish(&b, empty, sizeof(empty), &empty_len))
			return say(reply, cap, FZN_REPLY_ERROR, "an empty entry would not build");
		note.text = empty;
		note.text_len = empty_len;
	}
	err = fzn_notes_create(author_of(n), parent, type, &note, now(n), id);
	if (err != FZN_NOTES_OK)
		return refuse(reply, cap, err);
	hex_of(id, sizeof(id), hex);
	return answer(reply, cap, FZN_REPLY_OK, hex, sizeof(hex));
}

/* `add attachment PARENT REF TITLE`, sec 1000: a file in a folder, its
 * reference -- `put file`'s answer, in hex -- the note's text. Shared with
 * the folder, it is what a contact browses to, and what lets the contact
 * fetch the file (`fzn_node_notes_shares_file`). */
static size_t add_attachment(fzn_node_notes_t *n, const uint8_t *at, size_t left, char *reply,
                             size_t cap)
{
	static const char USAGE[] = "add attachment PARENT REF TITLE";
	uint8_t parent[FZN_TREE_ID_LEN], id[FZN_TREE_ID_LEN], ref[FZN_NOTE_BLOB_REF_LEN];
	const uint8_t *w;
	size_t w_len, i;
	char hex[ID_HEX];
	fzn_note_t note;
	fzn_notes_err_t err;
	size_t r = no_content_store(n, reply, cap);

	if (r)
		return r;
	if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || !parse_id(w, w_len, parent)
	    || !fzn_next_word_before_text(&at, &left, &w, &w_len) || w_len != 2u * sizeof(ref) || !left)
		return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
	for (i = 0; i < 2u * sizeof(ref); i++) {
		const int h = fzn_hex_digit_lower(w[i]);

		if (h < 0)
			return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
		if (i % 2u == 0u)
			ref[i / 2u] = (uint8_t)(h << 4);
		else
			ref[i / 2u] |= (uint8_t)h;
	}
	memset(&note, 0, sizeof(note));
	note.title = at;
	note.title_len = left;
	note.text = ref;
	note.text_len = sizeof(ref);
	err = fzn_notes_create(author_of(n), parent, FZN_NOTE_TYPE_ATTACHMENT, &note, now(n), id);
	fzn_wipe(ref, sizeof(ref));
	if (err != FZN_NOTES_OK)
		return refuse(reply, cap, err);
	hex_of(id, sizeof(id), hex);
	return answer(reply, cap, FZN_REPLY_OK, hex, sizeof(hex));
}

/* ---- a moved occurrence skipped, sec 1670 -------------------------------- */

/* THE SERIES a moved occurrence stands in for: the held event, not
 * trashed, with its UID and no RECURRENCE-ID -- its id, and its text in
 * `series`. Reading it reads over the payload any other note was read
 * into. */
static int series_held(fzn_node_notes_t *n, const uint8_t *uid, size_t uid_len, uint8_t id[FZN_TREE_ID_LEN],
                       fzn_note_t *series)
{
	size_t i;

	for (i = 0; i < view->count; i++) {
		const fzn_tree_node_t *node = &view->nodes[i];
		fzn_note_meta_t meta;
		const uint8_t *u;
		size_t u_len;
		int64_t at;

		if (node->content_type != FZN_NOTE_TYPE_EVENT || !view->mark[i]
		    || fzn_notes_purge_pending(&n->store, node->id)
		    || fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK
		    || (meta.flags & FZN_NOTE_FLAG_TRASHED) || read_note(n, &n->store, node, &meta, series) != FZN_NOTES_OK
		    || fzn_item_recurrence_id(series->text, series->text_len, 0, host_zone(), &at)
		    || !item_uid(series->text, series->text_len, 0, &u, &u_len) || u_len != uid_len
		    || memcmp(u, uid, uid_len) != 0)
			continue;
		memcpy(id, node->id, FZN_TREE_ID_LEN);
		return 1;
	}
	return 0;
}

/* THE OLD SERIES' OCCURRENCES MOVED OUT ON THEIR OWN at or after `from`
 * (sec 1660), given the new series' UID so they stand in for its
 * occurrences, after a split (sec 1685). Their ids are gathered first and
 * each read again, since an edit moves what the view points at. 1, or 0
 * where one could not be rewritten; the others are kept rewritten. */
static int overrides_moved(fzn_node_notes_t *n, const uint8_t *old_uid, size_t old_len, const uint8_t *new_uid,
                           size_t new_len, int64_t from)
{
	static uint8_t scratch[FZN_NOTE_TEXT_MAX], named[FZN_NOTE_TEXT_MAX];
	static fzn_note_t note;
	uint8_t (*ids)[FZN_TREE_ID_LEN] = NULL;
	size_t count = 0, cap = 0, i, k;
	int all = 1;

	if (fzn_notes_view_load(&n->store, view) != FZN_NOTES_OK)
		return 0;
	for (i = 0; i < view->count; i++) {
		const fzn_tree_node_t *node = &view->nodes[i];
		fzn_note_meta_t meta;
		const uint8_t *u;
		size_t u_len;
		int64_t at;

		if (node->content_type != FZN_NOTE_TYPE_EVENT || !view->mark[i]
		    || fzn_notes_purge_pending(&n->store, node->id)
		    || fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK
		    || (meta.flags & FZN_NOTE_FLAG_TRASHED) || read_note(n, &n->store, node, &meta, &note) != FZN_NOTES_OK
		    || !fzn_item_recurrence_id(note.text, note.text_len, 0, host_zone(), &at) || at < from
		    || !item_uid(note.text, note.text_len, 0, &u, &u_len) || u_len != old_len || memcmp(u, old_uid, old_len))
			continue;
		if (count == cap) {
			size_t grown_cap = cap ? cap * 2u : 8u;
			uint8_t (*grown)[FZN_TREE_ID_LEN] = realloc(ids, grown_cap * sizeof(*ids));

			if (!grown) {
				free(ids);
				return 0;
			}
			ids = grown;
			cap = grown_cap;
		}
		memcpy(ids[count++], node->id, FZN_TREE_ID_LEN);
	}
	for (k = 0; k < count; k++) {
		const fzn_tree_node_t *node;
		fzn_note_meta_t meta;
		fzn_item_builder_t b;
		fzn_item_field_t f;
		fzn_note_t with;
		size_t idx = 0, named_len = 0;

		if (fzn_notes_view_load(&n->store, view) != FZN_NOTES_OK || !(node = find(n, ids[k], &idx))
		    || fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK
		    || read_note(n, &n->store, node, &meta, &note) != FZN_NOTES_OK) {
			all = 0;
			continue;
		}
		fzn_item_begin(&b, scratch, sizeof(scratch));
		for (i = 0; fzn_item_field(note.text, note.text_len, i, &f); i++)
			fzn_item_add(&b, f.kind, f.pref, f.type, f.type_len, f.kind == FZN_EVENT_UID ? new_uid : f.value,
			             f.kind == FZN_EVENT_UID ? new_len : f.value_len);
		memset(&with, 0, sizeof(with));
		with.text = named;
		if (!fzn_item_finish(&b, named, sizeof(named), &named_len)) {
			all = 0;
			continue;
		}
		with.text_len = named_len;
		if (fzn_notes_edit(author_of(n), ids[k], FZN_NOTES_EDIT_TEXT, &with, 0u, 0u, now(n)) != FZN_NOTES_OK)
			all = 0;
	}
	free(ids);
	return all;
}

/* Whether an occurrence starts at `*(int64_t *)ctx`, told as -1 there. */
static int starts_then(void *ctx, int64_t start, int64_t end, int all_day)
{
	int64_t *want = ctx;

	(void)end;
	(void)all_day;
	if (start != *want)
		return 0;
	*want = -1;
	return 1;
}

/* ---- set ----------------------------------------------------------------- */

static size_t set_text(fzn_node_notes_t *n, const uint8_t id[FZN_TREE_ID_LEN],
                       const uint8_t *text, size_t len, char *reply, size_t cap)
{
	fzn_note_t with;
	fzn_notes_err_t err;

	memset(&with, 0, sizeof(with));
	with.text = text;
	with.text_len = len;
	/* Every text is sealed into the note's blob, since sec 514; nothing is
	 * cut to fit, and a payload past its bound is refused whole. */
	err = fzn_notes_edit(author_of(n), id, FZN_NOTES_EDIT_TEXT, &with, 0u, 0u, now(n));
	if (err != FZN_NOTES_OK)
		return refuse(reply, cap, err);
	return say(reply, cap, FZN_REPLY_OK, NULL);
}

static size_t read_file(const uint8_t *path, size_t path_len, uint8_t *out, size_t cap,
                        size_t *len)
{
	char name[512];
	FILE *f;

	/* AN ABSOLUTE PATH ONLY, sec 662. */
	if (path_len == 0u || path_len >= sizeof(name) || memchr(path, '\0', path_len)
	    || path[0] != '/')
		return 0;
	memcpy(name, path, path_len);
	name[path_len] = '\0';
	f = fopen(name, "rb");
	if (!f)
		return 0;
	*len = fread(out, 1u, cap, f);
	(void)fclose(f);
	return 1;
}

/* A NOTE'S TITLE AND TEXT AS ONE CHANGE, sec 1866: `set note ID whole`'s,
 * and the binary `whole`'s (sec 2002), so the two cannot differ. */
static size_t set_whole(fzn_node_notes_t *n, const uint8_t id[FZN_TREE_ID_LEN], const uint8_t *title,
                        size_t title_len, const uint8_t *text, size_t len, char *reply, size_t cap)
{
	fzn_note_t with;
	fzn_notes_err_t err;

	memset(&with, 0, sizeof(with));
	with.title = title;
	with.title_len = title_len;
	with.text = text;
	with.text_len = len;
	err = fzn_notes_edit(author_of(n), id, FZN_NOTES_EDIT_TITLE | FZN_NOTES_EDIT_TEXT, &with, 0u, 0u, now(n));
	return err == FZN_NOTES_OK ? say(reply, cap, FZN_REPLY_OK, NULL) : refuse(reply, cap, err);
}

static size_t set(fzn_node_notes_t *n, const uint8_t *at, size_t left, char *reply, size_t cap)
{
	static uint8_t text[FZN_NOTE_TEXT_MAX + 1u];
	static const struct {
		const char *word;
		uint8_t set, clear;
	} FLAGS[] = {
		{ "pin", FZN_NOTE_FLAG_PINNED, 0u },     { "unpin", 0u, FZN_NOTE_FLAG_PINNED },
		{ "trash", FZN_NOTE_FLAG_TRASHED, 0u },  { "untrash", 0u, FZN_NOTE_FLAG_TRASHED },
		{ "archive", FZN_NOTE_FLAG_ARCHIVED, 0u }, { "unarchive", 0u, FZN_NOTE_FLAG_ARCHIVED },
	};
	uint8_t id[FZN_TREE_ID_LEN], parent[FZN_TREE_ID_LEN];
	const uint8_t *w, *field;
	size_t w_len, field_len, i, len = 0, r = no_content_store(n, reply, cap);
	fzn_note_t with;
	fzn_notes_err_t err;

	if (r)
		return r;

	if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || !parse_id(w, w_len, id) || take_row(n, &at, &left) < 0
	    || !fzn_next_word_before_text(&at, &left, &field, &field_len))
		return say(reply, cap, FZN_REPLY_MALFORMED, "set note ID [row N] [seen HASH] FIELD [VALUE]");
	/* ONE OF TWO VERSIONS KEPT, sec 1987: `set note ID row N keep` writes
	 * that version again as it is, naming the other as what it is written
	 * over, so it is the note on every device and the other its history. */
	if (is_word(field, field_len, "keep")) {
		const fzn_tree_node_t *node;
		fzn_note_meta_t meta;
		size_t idx = 0;

		if (left)
			return say(reply, cap, FZN_REPLY_MALFORMED, "set note ID [row N] keep");
		err = fzn_notes_view_load(&n->store, view);
		if (err != FZN_NOTES_OK)
			return refuse(reply, cap, err);
		node = find(n, id, &idx);
		if (!node)
			return refuse(reply, cap, FZN_NOTES_ERR_ABSENT);
		if (fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK)
			return refuse(reply, cap, FZN_NOTES_ERR_SHAPE);
		memset(&with, 0, sizeof(with));
		with.colour = meta.colour;
		err = fzn_notes_edit(author_of(n), id, FZN_NOTES_EDIT_COLOUR, &with, 0u, 0u, now(n));
		return err == FZN_NOTES_OK ? say(reply, cap, FZN_REPLY_OK, NULL) : refuse(reply, cap, err);
	}
	for (i = 0; i < sizeof(FLAGS) / sizeof(FLAGS[0]); i++)
		if (is_word(field, field_len, FLAGS[i].word)) {
			/* TRASHED OR RESTORED AS ONE OF TWO VERSIONS, sec 2011: the
			 * version is named, since the one edited is the note after,
			 * on every device, and the other its history. Unnamed, the
			 * node chose this host's own or the first, which was not
			 * the one the person had open. */
			if (((FLAGS[i].set | FLAGS[i].clear) & FZN_NOTE_FLAG_TRASHED) && !n->author.row) {
				size_t count, row;

				err = fzn_notes_view_load(&n->store, view);
				if (err != FZN_NOTES_OK)
					return refuse(reply, cap, err);
				count = versions_of(id, 0u, &row);
				if (count > 1u) {
					static char why[96];

					snprintf(why, sizeof(why), "this note has %zu versions: name the one meant, "
					         "set note ID row N %s", count, FLAGS[i].word);
					return say(reply, cap, FZN_REPLY_ERROR, why);
				}
			}
			err = fzn_notes_edit(author_of(n), id, 0u, NULL, FLAGS[i].set, FLAGS[i].clear,
			                     now(n));
			return err == FZN_NOTES_OK ? say(reply, cap, FZN_REPLY_OK, NULL)
			                           : refuse(reply, cap, err);
		}
	/* A TASK DONE, or not, sec 1641: `set note ID done|undone`, its STATUS
	 * and COMPLETED rewritten, every other field kept. */
	if (is_word(field, field_len, "done") || is_word(field, field_len, "undone")) {
		static uint8_t scratch[FZN_NOTE_TEXT_MAX], marked[FZN_NOTE_TEXT_MAX];
		static fzn_note_t note;
		const fzn_tree_node_t *node;
		fzn_note_meta_t meta;
		size_t idx = 0, marked_len = 0;

		if (left)
			return say(reply, cap, FZN_REPLY_MALFORMED, "set note ID done|undone");
		err = fzn_notes_view_load(&n->store, view);
		if (err != FZN_NOTES_OK)
			return refuse(reply, cap, err);
		node = find(n, id, &idx);
		if (!node)
			return refuse(reply, cap, FZN_NOTES_ERR_ABSENT);
		if (node->content_type != FZN_NOTE_TYPE_TASK)
			return say(reply, cap, FZN_REPLY_ERROR, "not a task");
		if (fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK)
			return say(reply, cap, FZN_REPLY_ERROR, "the task does not read");
		err = read_note(n, &n->store, node, &meta, &note);
		if (err != FZN_NOTES_OK)
			return refuse(reply, cap, err);
		/* A REPEATING ONE DONE moves to its next occurrence and stays
		 * open, sec 1647; one with nothing to move to is done. */
		if (is_word(field, field_len, "done")) {
			const int moved = fzn_task_advance(note.text, note.text_len, scratch, sizeof(scratch), marked,
			                                   sizeof(marked), &marked_len);

			if (moved < 0)
				return say(reply, cap, FZN_REPLY_ERROR, "the task's next occurrence does not fit");
			if (moved)
				return set_text(n, id, marked, marked_len, reply, cap);
		}
		if (!fzn_task_mark(note.text, note.text_len, is_word(field, field_len, "done"), (int64_t)(now(n) / 1000u),
		                   scratch, sizeof(scratch), marked, sizeof(marked), &marked_len))
			return say(reply, cap, FZN_REPLY_ERROR, "the task's fields do not read");
		return set_text(n, id, marked, marked_len, reply, cap);
	}
	/* AN ALARM DISMISSED, or PUT OFF for SECONDS, sec 1665: `set note ID
	 * dismiss|snooze SECONDS`, each alarm of the event or task
	 * acknowledged, a snooze added that rings SECONDS on. */
	if (is_word(field, field_len, "dismiss") || is_word(field, field_len, "snooze")) {
		static uint8_t scratch[FZN_NOTE_TEXT_MAX], put[FZN_NOTE_TEXT_MAX];
		static fzn_note_t note;
		const fzn_tree_node_t *node;
		fzn_note_meta_t meta;
		char stem[ID_HEX + 1u];
		size_t idx = 0, put_len = 0, k;
		int64_t seconds = 0, when;
		int got;

		if (is_word(field, field_len, "snooze")) {
			if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || left || w_len > 8u)
				return say(reply, cap, FZN_REPLY_MALFORMED, "set note ID snooze SECONDS");
			for (k = 0; k < w_len; k++) {
				if (w[k] < '0' || w[k] > '9')
					return say(reply, cap, FZN_REPLY_MALFORMED, "set note ID snooze SECONDS");
				seconds = seconds * 10 + (w[k] - '0');
			}
			if (seconds < 1)
				return say(reply, cap, FZN_REPLY_MALFORMED, "set note ID snooze SECONDS");
		} else if (left) {
			return say(reply, cap, FZN_REPLY_MALFORMED, "set note ID dismiss");
		}
		err = fzn_notes_view_load(&n->store, view);
		if (err != FZN_NOTES_OK)
			return refuse(reply, cap, err);
		node = find(n, id, &idx);
		if (!node)
			return refuse(reply, cap, FZN_NOTES_ERR_ABSENT);
		if (node->content_type != FZN_NOTE_TYPE_EVENT && node->content_type != FZN_NOTE_TYPE_TASK)
			return say(reply, cap, FZN_REPLY_ERROR, "not an event or a task");
		if (fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK)
			return say(reply, cap, FZN_REPLY_ERROR, "the item does not read");
		err = read_note(n, &n->store, node, &meta, &note);
		if (err != FZN_NOTES_OK)
			return refuse(reply, cap, err);
		when = now(n) ? (int64_t)(now(n) / 1000u) : (int64_t)time(NULL);
		hex_of(id, FZN_TREE_ID_LEN, stem);
		stem[ID_HEX] = '\0';
		got = fzn_alarm_put_off(note.text, note.text_len, node->content_type == FZN_NOTE_TYPE_TASK, when,
		                        seconds ? when + seconds : 0, stem, scratch, sizeof(scratch), put, sizeof(put),
		                        &put_len);
		if (got < 0)
			return say(reply, cap, FZN_REPLY_ERROR, "no alarm");
		if (!got)
			return say(reply, cap, FZN_REPLY_ERROR, "the item's alarms do not read or fit");
		return set_text(n, id, put, put_len, reply, cap);
	}
	/* ONE OCCURRENCE OF A REPEATING EVENT SKIPPED, sec 1670: `set note ID
	 * skip START`, START the occurrence's instant in UTC seconds as `list
	 * agenda` gives it, left out by an EXDATE written as the start is. */
	if (is_word(field, field_len, "skip")) {
		static uint8_t scratch[FZN_NOTE_TEXT_MAX], skipped[FZN_NOTE_TEXT_MAX];
		static fzn_note_t note;
		const fzn_tree_node_t *node;
		fzn_note_meta_t meta;
		size_t idx = 0, skipped_len = 0, k;
		int64_t start = 0, moved_from;
		int got;

		if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || left || w_len > 12u)
			return say(reply, cap, FZN_REPLY_MALFORMED, "set note ID skip START");
		for (k = 0; k < w_len; k++) {
			if (w[k] < '0' || w[k] > '9')
				return say(reply, cap, FZN_REPLY_MALFORMED, "set note ID skip START");
			start = start * 10 + (w[k] - '0');
		}
		err = fzn_notes_view_load(&n->store, view);
		if (err != FZN_NOTES_OK)
			return refuse(reply, cap, err);
		node = find(n, id, &idx);
		if (!node)
			return refuse(reply, cap, FZN_NOTES_ERR_ABSENT);
		if (node->content_type != FZN_NOTE_TYPE_EVENT)
			return say(reply, cap, FZN_REPLY_ERROR, "not an event");
		if (fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK)
			return say(reply, cap, FZN_REPLY_ERROR, "the event does not read");
		err = read_note(n, &n->store, node, &meta, &note);
		if (err != FZN_NOTES_OK)
			return refuse(reply, cap, err);
		/* A MOVED OCCURRENCE (sec 1660) is its own note: its series'
		 * occurrence is left out first, so nothing comes back, and then
		 * the moved one trashed. With no series held, only trashed. */
		if (fzn_item_recurrence_id(note.text, note.text_len, 0, host_zone(), &moved_from)) {
			static fzn_note_t series;
			uint8_t uid[MOVED_UID_MAX], series_id[FZN_TREE_ID_LEN];
			const uint8_t *u;
			size_t uid_len;
			int64_t want = start;

			(void)fzn_item_occurrences(note.text, note.text_len, 0, host_zone(), start, start + 1, starts_then,
			                           &want);
			if (want != -1)
				return say(reply, cap, FZN_REPLY_ERROR, "no occurrence starts then");
			if (!item_uid(note.text, note.text_len, 0, &u, &uid_len) || uid_len > MOVED_UID_MAX)
				return say(reply, cap, FZN_REPLY_ERROR, "the moved occurrence names no series");
			memcpy(uid, u, uid_len);
			if (series_held(n, uid, uid_len, series_id, &series)) {
				got = fzn_item_skip(series.text, series.text_len, host_zone(), moved_from, scratch,
				                    sizeof(scratch), skipped, sizeof(skipped), &skipped_len);
				if (got < 0)
					return say(reply, cap, FZN_REPLY_ERROR, "the series' fields do not read or fit");
				if (got == 1) {
					memset(&with, 0, sizeof(with));
					with.text = skipped;
					with.text_len = skipped_len;
					err = fzn_notes_edit(author_of(n), series_id, FZN_NOTES_EDIT_TEXT, &with, 0u, 0u, now(n));
					if (err != FZN_NOTES_OK)
						return refuse(reply, cap, err);
				}
			}
			err = fzn_notes_edit(author_of(n), id, 0u, NULL, FZN_NOTE_FLAG_TRASHED, 0u, now(n));
			return err == FZN_NOTES_OK ? say(reply, cap, FZN_REPLY_OK, NULL) : refuse(reply, cap, err);
		}
		got = fzn_item_skip(note.text, note.text_len, host_zone(), start, scratch, sizeof(scratch), skipped,
		                    sizeof(skipped), &skipped_len);
		if (got == -1)
			return say(reply, cap, FZN_REPLY_ERROR, "the event does not repeat");
		if (got == 0)
			return say(reply, cap, FZN_REPLY_ERROR, "no occurrence starts then");
		if (got < 0)
			return say(reply, cap, FZN_REPLY_ERROR, "the event's fields do not read or fit");
		return set_text(n, id, skipped, skipped_len, reply, cap);
	}
	/* ONE OCCURRENCE MADE ITS OWN, sec 1684: `set note ID detach START`,
	 * answered with the new event's id -- in the series' folder, under its
	 * title, standing in for that occurrence (sec 1660) until it is edited
	 * to say what changed. A series with no UID is given its note id as
	 * one first, since a RECURRENCE-ID names its series by UID. An event
	 * that is an occurrence already answers with its own id. */
	if (is_word(field, field_len, "detach")) {
		static uint8_t scratch[FZN_NOTE_TEXT_MAX], named[FZN_NOTE_TEXT_MAX], own[FZN_NOTE_TEXT_MAX];
		static uint8_t title[FZN_NOTE_TEXT_MAX];
		static fzn_note_t note;
		const fzn_tree_node_t *node;
		fzn_note_meta_t meta;
		fzn_note_t made;
		uint8_t series_folder[FZN_TREE_ID_LEN], made_id[FZN_TREE_ID_LEN];
		char hex[ID_HEX];
		const uint8_t *body;
		size_t idx = 0, own_len = 0, named_len = 0, body_len, title_len, k;
		int64_t start = 0, moved_from;
		int got;

		if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || left || w_len > 12u)
			return say(reply, cap, FZN_REPLY_MALFORMED, "set note ID detach START");
		for (k = 0; k < w_len; k++) {
			if (w[k] < '0' || w[k] > '9')
				return say(reply, cap, FZN_REPLY_MALFORMED, "set note ID detach START");
			start = start * 10 + (w[k] - '0');
		}
		err = fzn_notes_view_load(&n->store, view);
		if (err != FZN_NOTES_OK)
			return refuse(reply, cap, err);
		node = find(n, id, &idx);
		if (!node)
			return refuse(reply, cap, FZN_NOTES_ERR_ABSENT);
		if (node->content_type != FZN_NOTE_TYPE_EVENT)
			return say(reply, cap, FZN_REPLY_ERROR, "not an event");
		if (fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK)
			return say(reply, cap, FZN_REPLY_ERROR, "the event does not read");
		err = read_note(n, &n->store, node, &meta, &note);
		if (err != FZN_NOTES_OK)
			return refuse(reply, cap, err);
		memcpy(series_folder, node->parent, sizeof(series_folder));
		if (note.title_len > sizeof(title))
			return say(reply, cap, FZN_REPLY_ERROR, "the event's title does not fit");
		title_len = note.title_len;
		if (title_len)
			memcpy(title, note.title, title_len);
		if (fzn_item_recurrence_id(note.text, note.text_len, 0, host_zone(), &moved_from)) {
			hex_of(id, FZN_TREE_ID_LEN, hex);
			return answer(reply, cap, FZN_REPLY_OK, hex, sizeof(hex));
		}
		body = note.text;
		body_len = note.text_len;
		got = fzn_item_detach(body, body_len, host_zone(), start, scratch, sizeof(scratch), own, sizeof(own),
		                      &own_len);
		if (got == -3) {
			fzn_item_builder_t b;
			fzn_item_field_t f;

			hex_of(id, FZN_TREE_ID_LEN, hex);
			fzn_item_begin(&b, scratch, sizeof(scratch));
			for (k = 0; fzn_item_field(body, body_len, k, &f); k++)
				if (f.kind != FZN_EVENT_UID)
					fzn_item_add(&b, f.kind, f.pref, f.type, f.type_len, f.value, f.value_len);
			fzn_item_add(&b, FZN_EVENT_UID, 0u, NULL, 0u, (const uint8_t *)hex, sizeof(hex));
			if (!fzn_item_finish(&b, named, sizeof(named), &named_len))
				return say(reply, cap, FZN_REPLY_ERROR, "the event's fields do not read or fit");
			got = fzn_item_detach(named, named_len, host_zone(), start, scratch, sizeof(scratch), own,
			                      sizeof(own), &own_len);
			if (got == 1) {
				memset(&with, 0, sizeof(with));
				with.text = named;
				with.text_len = named_len;
				err = fzn_notes_edit(author_of(n), id, FZN_NOTES_EDIT_TEXT, &with, 0u, 0u, now(n));
				if (err != FZN_NOTES_OK)
					return refuse(reply, cap, err);
			}
		}
		if (got == -1)
			return say(reply, cap, FZN_REPLY_ERROR, "the event does not repeat");
		if (got == 0)
			return say(reply, cap, FZN_REPLY_ERROR, "no occurrence starts then");
		if (got < 0)
			return say(reply, cap, FZN_REPLY_ERROR, "the event's fields do not read or fit");
		memset(&made, 0, sizeof(made));
		made.title = title;
		made.title_len = title_len;
		made.text = own;
		made.text_len = own_len;
		err = fzn_notes_create(author_of(n), series_folder, FZN_NOTE_TYPE_EVENT, &made, now(n), made_id);
		if (err != FZN_NOTES_OK)
			return refuse(reply, cap, err);
		hex_of(made_id, sizeof(made_id), hex);
		return answer(reply, cap, FZN_REPLY_OK, hex, sizeof(hex));
	}
	/* TWO ENTRIES FOR ONE PERSON MADE ONE, sec 1687: `set note ID merge
	 * OTHER`, OTHER's fields taken into ID's (`fzn_person_merge`) and
	 * OTHER trashed after, so a failure between leaves both, never one
	 * lost. Trashed, OTHER can be taken back. */
	if (is_word(field, field_len, "merge")) {
		static uint8_t scratch[FZN_NOTE_TEXT_MAX], kept[FZN_NOTE_TEXT_MAX], merged[FZN_NOTE_TEXT_MAX];
		static fzn_note_t note;
		const fzn_tree_node_t *node;
		fzn_note_meta_t meta;
		uint8_t other[FZN_TREE_ID_LEN];
		size_t idx = 0, kept_len, merged_len = 0;
		int k;

		if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || left || !parse_id(w, w_len, other))
			return say(reply, cap, FZN_REPLY_MALFORMED, "set note ID merge OTHER");
		if (!memcmp(other, id, FZN_TREE_ID_LEN))
			return say(reply, cap, FZN_REPLY_ERROR, "an entry is merged with another");
		err = fzn_notes_view_load(&n->store, view);
		if (err != FZN_NOTES_OK)
			return refuse(reply, cap, err);
		for (k = 0; k < 2; k++) {
			node = find(n, k ? other : id, &idx);
			if (!node)
				return refuse(reply, cap, FZN_NOTES_ERR_ABSENT);
			if (node->content_type != FZN_NOTE_TYPE_PERSON)
				return say(reply, cap, FZN_REPLY_ERROR, "not an address-book entry");
			if (fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK)
				return say(reply, cap, FZN_REPLY_ERROR, "the entry does not read");
			err = read_note(n, &n->store, node, &meta, &note);
			if (err != FZN_NOTES_OK)
				return refuse(reply, cap, err);
			if (!k) {
				if (note.text_len > sizeof(kept))
					return say(reply, cap, FZN_REPLY_ERROR, "the entry does not fit");
				memcpy(kept, note.text, note.text_len);
				kept_len = note.text_len;
			}
		}
		if (!fzn_person_merge(kept, kept_len, note.text, note.text_len, scratch, sizeof(scratch), merged,
		                      sizeof(merged), &merged_len))
			return say(reply, cap, FZN_REPLY_ERROR, "the two do not read or fit as one");
		memset(&with, 0, sizeof(with));
		with.text = merged;
		with.text_len = merged_len;
		err = fzn_notes_edit(author_of(n), id, FZN_NOTES_EDIT_TEXT, &with, 0u, 0u, now(n));
		if (err != FZN_NOTES_OK)
			return refuse(reply, cap, err);
		err = fzn_notes_edit(author_of(n), other, 0u, NULL, FZN_NOTE_FLAG_TRASHED, 0u, now(n));
		return err == FZN_NOTES_OK ? say(reply, cap, FZN_REPLY_OK, NULL) : refuse(reply, cap, err);
	}
	/* THIS AND EVERY LATER ONE, sec 1685: `set note ID split START`, the
	 * series ended before START and a new one made from it, answered with
	 * the new one's id. The new one is made first and the old one ended
	 * after, so a failure between leaves the later weeks shown twice,
	 * never lost. */
	if (is_word(field, field_len, "split")) {
		static uint8_t scratch[FZN_NOTE_TEXT_MAX], head[FZN_NOTE_TEXT_MAX], tail[FZN_NOTE_TEXT_MAX];
		static uint8_t title[FZN_NOTE_TEXT_MAX];
		static fzn_note_t note;
		const fzn_tree_node_t *node;
		fzn_note_meta_t meta;
		fzn_note_t made;
		uint8_t series_folder[FZN_TREE_ID_LEN], made_id[FZN_TREE_ID_LEN];
		char hex[ID_HEX];
		size_t idx = 0, head_len = 0, tail_len = 0, title_len, k;
		int64_t start = 0, moved_from;
		int got;

		if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || left || w_len > 12u)
			return say(reply, cap, FZN_REPLY_MALFORMED, "set note ID split START");
		for (k = 0; k < w_len; k++) {
			if (w[k] < '0' || w[k] > '9')
				return say(reply, cap, FZN_REPLY_MALFORMED, "set note ID split START");
			start = start * 10 + (w[k] - '0');
		}
		err = fzn_notes_view_load(&n->store, view);
		if (err != FZN_NOTES_OK)
			return refuse(reply, cap, err);
		node = find(n, id, &idx);
		if (!node)
			return refuse(reply, cap, FZN_NOTES_ERR_ABSENT);
		if (node->content_type != FZN_NOTE_TYPE_EVENT)
			return say(reply, cap, FZN_REPLY_ERROR, "not an event");
		if (fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK)
			return say(reply, cap, FZN_REPLY_ERROR, "the event does not read");
		err = read_note(n, &n->store, node, &meta, &note);
		if (err != FZN_NOTES_OK)
			return refuse(reply, cap, err);
		if (fzn_item_recurrence_id(note.text, note.text_len, 0, host_zone(), &moved_from))
			return say(reply, cap, FZN_REPLY_ERROR, "one occurrence, not a series");
		memcpy(series_folder, node->parent, sizeof(series_folder));
		if (note.title_len > sizeof(title))
			return say(reply, cap, FZN_REPLY_ERROR, "the event's title does not fit");
		title_len = note.title_len;
		if (title_len)
			memcpy(title, note.title, title_len);
		got = fzn_item_split(note.text, note.text_len, host_zone(), start, scratch, sizeof(scratch), head,
		                     sizeof(head), &head_len, tail, sizeof(tail), &tail_len);
		if (got == -1)
			return say(reply, cap, FZN_REPLY_ERROR, "the event does not repeat");
		if (got == -4)
			return say(reply, cap, FZN_REPLY_ERROR, "the first occurrence: that is every one");
		if (got == 0)
			return say(reply, cap, FZN_REPLY_ERROR, "no occurrence starts then");
		if (got < 0)
			return say(reply, cap, FZN_REPLY_ERROR, "the event's fields do not read or fit");
		memset(&made, 0, sizeof(made));
		made.title = title;
		made.title_len = title_len;
		made.text = tail;
		made.text_len = tail_len;
		err = fzn_notes_create(author_of(n), series_folder, FZN_NOTE_TYPE_EVENT, &made, now(n), made_id);
		if (err != FZN_NOTES_OK)
			return refuse(reply, cap, err);
		memset(&with, 0, sizeof(with));
		with.text = head;
		with.text_len = head_len;
		err = fzn_notes_edit(author_of(n), id, FZN_NOTES_EDIT_TEXT, &with, 0u, 0u, now(n));
		if (err != FZN_NOTES_OK)
			return refuse(reply, cap, err);
		/* ITS OCCURRENCES MOVED OUT ON THEIR OWN from then on now stand
		 * in for the new series' (sec 1660), named by its UID. */
		{
			static uint8_t old_uid[MOVED_UID_MAX], new_uid[MOVED_UID_MAX + 32u];
			const uint8_t *u;
			size_t old_len, new_len;

			if (item_uid(head, head_len, 0, &u, &old_len) && old_len <= sizeof(old_uid)) {
				memcpy(old_uid, u, old_len);
				if (item_uid(tail, tail_len, 0, &u, &new_len) && new_len <= sizeof(new_uid)) {
					memcpy(new_uid, u, new_len);
					if (!overrides_moved(n, old_uid, old_len, new_uid, new_len, start))
						return say(reply, cap, FZN_REPLY_ERROR,
						           "split, but an occurrence moved out still names the old series");
				}
			}
		}
		hex_of(made_id, sizeof(made_id), hex);
		return answer(reply, cap, FZN_REPLY_OK, hex, sizeof(hex));
	}
	if (is_word(field, field_len, "title")) {
		memset(&with, 0, sizeof(with));
		with.title = at;
		with.title_len = left;
		err = fzn_notes_edit(author_of(n), id, FZN_NOTES_EDIT_TITLE, &with, 0u, 0u, now(n));
		return err == FZN_NOTES_OK ? say(reply, cap, FZN_REPLY_OK, NULL)
		                           : refuse(reply, cap, err);
	}
	/* A CHECKLIST'S TEXT IS ITS ITEMS, so its items change through the
	 * item verbs only. The edit checks a list's shape, and refuses bytes
	 * that are no items as malformed, and this answer is the plainer one.
	 * sec 442. */
	if (is_word(field, field_len, "text") || is_word(field, field_len, "file") || is_word(field, field_len, "whole")) {
		size_t idx = 0;
		const fzn_tree_node_t *node;

		if (fzn_notes_view_load(&n->store, view) == FZN_NOTES_OK
		    && (node = find(n, id, &idx)) != NULL && node->content_type == FZN_NOTE_TYPE_LIST) {
			uint8_t stands[FZN_NOTE_BASE_LEN];

			/* ALL ITS ITEMS AT ONCE BY WHO SAYS WHICH VERSION THEY WERE MADE OF, sec 2440,
			 * and only while that one stands: an item added since is not written over, and
			 * not joined here either, since the writer alone knows what it took out. */
			if (!is_word(field, field_len, "text") || !n->author.seen)
				return say(reply, cap, FZN_REPLY_ERROR,
				           "a checklist's items change through the item verbs");
			if (!fzn_notes_version_of(&n->store, id, view->writers[idx], stands)
			    || memcmp(stands, n->author.seen, sizeof(stands)) != 0) {
				list_moved = 1;
				return say(reply, cap, FZN_REPLY_ERROR, "the checklist was changed since it was read");
			}
		}
	}
	if (is_word(field, field_len, "text"))
		return set_text(n, id, at, left, reply, cap);
	if (is_word(field, field_len, "item"))
		return set_item(n, id, at, left, reply, cap);
	if (is_word(field, field_len, "file")) {
		/* ONE BYTE PAST THE BOUND is read, so a file at the bound and one
		 * past it are told apart; the second is refused, not cut. */
		if (!read_file(at, left, text, sizeof(text), &len))
			return say(reply, cap, FZN_REPLY_ERROR, "cannot read that file");
		if (len > FZN_NOTE_TEXT_MAX)
			return say(reply, cap, FZN_REPLY_ERROR, "past 256 KiB");
		return set_text(n, id, text, len, reply, cap);
	}
	/* ITS TITLE AND ITS TEXT AT ONCE, sec 1866: `set note ID whole TITLE PATH`, TITLE one
	 * escaped word. Apart, they were two records, and the note's history kept one
	 * between them, the new title over the old words, that nobody wrote. */
	if (is_word(field, field_len, "whole")) {
		static uint8_t title[FZN_NOTE_TITLE_MAX];
		size_t title_len = 0;

		if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || !left || !fzn_unescape(w, w_len, title, sizeof(title), &title_len) || !title_len)
			return say(reply, cap, FZN_REPLY_MALFORMED, "set note ID whole TITLE PATH, TITLE one escaped word");
		if (!read_file(at, left, text, sizeof(text), &len))
			return say(reply, cap, FZN_REPLY_ERROR, "cannot read that file");
		if (len > FZN_NOTE_TEXT_MAX)
			return say(reply, cap, FZN_REPLY_ERROR, "past 256 KiB");
		return set_whole(n, id, title, title_len, text, len, reply, cap);
	}
	/* A NOTE'S LABELS, sec 869: `set note ID labels [LABEL]...`, each
	 * label one word `%XX`-escaped (so a space is %20), none for no
	 * labels. Kept NUL-separated, as the note holds them and the listing
	 * shows them; a label holding a NUL, an empty one, or the lot past
	 * FZN_NOTE_LABELS_MAX refused. */
	if (is_word(field, field_len, "labels")) {
		static uint8_t labels[FZN_NOTE_LABELS_MAX];
		size_t used = 0, one = 0;

		while (fzn_next_word_before_text(&at, &left, &w, &w_len)) {
			if (used && used == sizeof(labels))
				return say(reply, cap, FZN_REPLY_MALFORMED, "labels past their bound");
			if (used)
				labels[used++] = 0u;
			if (!fzn_unescape(w, w_len, labels + used, sizeof(labels) - used, &one) || !one
			    || memchr(labels + used, 0, one))
				return say(reply, cap, FZN_REPLY_MALFORMED,
				           "set note ID labels [LABEL]..., each label one escaped word");
			used += one;
		}
		memset(&with, 0, sizeof(with));
		with.labels = labels;
		with.labels_len = used;
		err = fzn_notes_edit(author_of(n), id, FZN_NOTES_EDIT_LABELS, &with, 0u, 0u, now(n));
		return err == FZN_NOTES_OK ? say(reply, cap, FZN_REPLY_OK, NULL)
		                           : refuse(reply, cap, err);
	}
	/* AND ITS COLOUR, `set note ID colour RRGGBBAA`, 00000000 unset (sec
	 * 869; the note's own encoding). */
	if (is_word(field, field_len, "colour")) {
		uint32_t colour = 0;

		if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || w_len != 8u || left)
			return say(reply, cap, FZN_REPLY_MALFORMED, "set note ID colour RRGGBBAA");
		for (i = 0; i < 8u; i++) {
			int d = w[i] >= '0' && w[i] <= '9'   ? w[i] - '0'
			        : w[i] >= 'a' && w[i] <= 'f' ? w[i] - 'a' + 10
			        : w[i] >= 'A' && w[i] <= 'F' ? w[i] - 'A' + 10
			                                     : -1;

			if (d < 0)
				return say(reply, cap, FZN_REPLY_MALFORMED, "set note ID colour RRGGBBAA");
			colour = (colour << 4) | (uint32_t)d;
		}
		memset(&with, 0, sizeof(with));
		with.colour = colour;
		err = fzn_notes_edit(author_of(n), id, FZN_NOTES_EDIT_COLOUR, &with, 0u, 0u, now(n));
		return err == FZN_NOTES_OK ? say(reply, cap, FZN_REPLY_OK, NULL)
		                           : refuse(reply, cap, err);
	}
	if (is_word(field, field_len, "parent")) {
		if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || !parse_id(w, w_len, parent))
			return say(reply, cap, FZN_REPLY_MALFORMED, "set note ID parent PARENT");
		err = fzn_notes_move(author_of(n), id, parent, now(n));
		return err == FZN_NOTES_OK ? say(reply, cap, FZN_REPLY_OK, NULL)
		                           : refuse(reply, cap, err);
	}
	return say(reply, cap, FZN_REPLY_MALFORMED, "no such field");
}

/* ---- list ---------------------------------------------------------------- */

/* WHAT A VIEW'S NOTES ARE IN DISPUTE, worked out once a view, sec 940. */
static struct {
	uint64_t generation;
	size_t n;
	uint8_t (*ids)[FZN_TREE_ID_LEN]; /* FZN_NOTES_MAX rows, allocated at the first check (sec 1826) */
} disputed;

static int id_cmp(const void *a, const void *b)
{
	return memcmp(a, b, FZN_TREE_ID_LEN);
}

static int is_disputed(const uint8_t id[FZN_TREE_ID_LEN])
{
	/* NO MEMORY, NO DISPUTE SHOWN: a note is listed as it would be. */
	if (!disputed.ids && !(disputed.ids = calloc(FZN_NOTES_MAX, sizeof(*disputed.ids))))
		return 0;
	if (disputed.generation != view->generation) {
		disputed.n = fzn_notes_contested(view, disputed.ids, FZN_NOTES_MAX);
		if (disputed.n > FZN_NOTES_MAX)
			disputed.n = FZN_NOTES_MAX;
		disputed.generation = view->generation;
	}
	return bsearch(id, disputed.ids, disputed.n, FZN_TREE_ID_LEN, id_cmp) != NULL;
}

/* THE LAST LIST ASKED FOR, in order, so a page costs the page, sec 940. Good while the
 * view stands and no purge has come or gone: paged through, each page worked out the
 * whole list, so a listing cost the square of what was held. */
static struct {
	uint64_t generation;
	int shared;
	uint8_t parent[FZN_TREE_ID_LEN];
	uint8_t purges[FZN_NOTES_PURGE_MAX][FZN_TREE_ID_LEN];
	size_t n_purges, count;
	/* GROWN TO THE VIEW'S NOTES (sec 1826): read it after `gather`, which
	 * may move it. */
	const fzn_tree_node_t **out;
	size_t out_cap;
} listed;

/* THE NOTES UNDER `parent` in `store`, into `listed.out`, `*count_out` of
 * them, in the tree's order and those pending purge left out: what `list
 * note` pages through and the binary listing sends whole (sec 1191).
 * `store` is this node's notes, or a sharer's tree when `shared` is set
 * (sec 437): then the top is the shared subtrees' roots. */
static fzn_notes_err_t gather(const fzn_notes_store_t *store, int shared,
                              const uint8_t parent[FZN_TREE_ID_LEN], size_t *count_out)
{
	static uint8_t purges[FZN_NOTES_PURGE_MAX][FZN_TREE_ID_LEN];
	const fzn_tree_node_t **out;
	size_t count = 0, i, j, n_purges = 0;
	int cut = 0, purges_read;
	fzn_notes_err_t err;

	*count_out = 0;
	err = fzn_notes_view_load(store, view);
	if (err != FZN_NOTES_OK)
		return err;
	if (!listed.out || view->count > listed.out_cap) {
		size_t want = view->count ? view->count : 1u;
		void *more = realloc((void *)listed.out, want * sizeof(*listed.out));

		if (!more)
			return FZN_NOTES_ERR_BACKEND;
		listed.out = more;
		listed.out_cap = want;
	}
	out = listed.out;
	purges_read = fzn_notes_purge_list(store, purges, FZN_NOTES_PURGE_MAX, &n_purges)
	              == FZN_NOTES_OK;
	if (purges_read && listed.generation == view->generation && listed.shared == shared
	    && memcmp(listed.parent, parent, FZN_TREE_ID_LEN) == 0 && listed.n_purges == n_purges
	    && memcmp(listed.purges, purges, n_purges * FZN_TREE_ID_LEN) == 0) {
		count = listed.count;
	} else {
		listed.generation = 0u;
		if (fzn_tree_is_root(parent) && shared)
			count = fzn_notes_received_roots(view, out, listed.out_cap);
		else
			err = fzn_tree_is_root(parent)
			              ? fzn_notes_top_level(view, out, listed.out_cap, &count, &cut)
			              : fzn_notes_children(view, parent, out, listed.out_cap, &count,
			                                   &cut);
		if (err != FZN_NOTES_OK)
			return err;
		/* A NOTE PENDING PURGE IS LEFT OUT: one a user emptied must not come
		 * back into view because a node that holds it has not answered yet.
		 * sec 434. */
		for (i = 0, j = 0; i < count; i++)
			if (!fzn_notes_purge_pending(store, out[i]->id))
				out[j++] = out[i];
		count = j;
		if (purges_read) {
			listed.generation = view->generation;
			listed.shared = shared;
			memcpy(listed.parent, parent, FZN_TREE_ID_LEN);
			memcpy(listed.purges, purges, n_purges * FZN_TREE_ID_LEN);
			listed.n_purges = n_purges;
			listed.count = count;
		}
	}
	*count_out = count;
	return FZN_NOTES_OK;
}

/* WHAT A NOTE'S ROW SAYS, text or binary: its title and labels (pointing
 * into the cache, or into the payload until the next note is read), its
 * flags, and where it stands in the view. */
struct row_facts {
	const uint8_t *title, *labels;
	size_t title_len, labels_len;
	uint8_t flags;
	int reachable, contested;
	/* WHICH OF THE NOTE'S VERSIONS THIS IS, from 0, and how many the view
	 * shows, wherever they stand (sec 2011). */
	size_t version, versions;
};

static void facts_of(const fzn_node_notes_t *n, const fzn_notes_store_t *store,
                     const fzn_tree_node_t *node, struct row_facts *f)
{
	static fzn_note_t note;
	fzn_note_meta_t meta;
	const struct title *cached;

	f->title = f->labels = (const uint8_t *)"";
	f->title_len = f->labels_len = 0;
	f->flags = 0;
	f->reachable = fzn_notes_reachable(view, (size_t)(node - view->nodes));
	f->contested = is_disputed(node->id);
	f->version = 0;
	f->versions = 1;
	if (f->contested)
		f->versions = versions_of(node->id, (size_t)(node - view->nodes), &f->version);
	/* THE TITLE IS IN THE BLOB, so a note whose blob is not here lists by
	 * its meta, marked pending (sec 514). A blob opened once is listed
	 * from the cache after (sec 522). */
	if (fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta)
	    != FZN_NOTE_OK)
		return;
	cached = title_at(meta.content.root);
	if (cached) {
		f->title = cached->title;
		f->title_len = cached->title_len;
		f->labels = cached->labels;
		f->labels_len = cached->labels_len;
		f->flags = meta.flags;
		return;
	}
	switch (read_note(n, store, node, &meta, &note)) {
	case FZN_NOTES_OK:
		fzn_node_notes_title_opens++;
		title_keep(meta.content.root, &note);
		f->title = note.title;
		f->title_len = note.title_len;
		f->labels = note.labels;
		f->labels_len = note.labels_len;
		f->flags = meta.flags;
		break;
	case FZN_NOTES_ERR_PENDING:
		f->flags = (uint8_t)(meta.flags | FZN_NODE_NOTES_LIST_PENDING);
		break;
	default:
		break;
	}
}

static size_t list(const fzn_node_notes_t *n, const fzn_notes_store_t *store, int shared, const uint8_t *at, size_t left,
                   char *reply, size_t cap)
{
	static char detail[FZN_REPLY_MAX];
	const fzn_tree_node_t **out;
	size_t limit = fzn_reply_ok_room(cap);
	uint8_t parent[FZN_TREE_ID_LEN];
	const uint8_t *w;
	size_t w_len, count = 0, from = 0, used, i;
	int k;
	fzn_notes_err_t err;

	if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || !parse_id(w, w_len, parent))
		return say(reply, cap, FZN_REPLY_MALFORMED, "list note PARENT [FROM]");
	if (fzn_next_word_before_text(&at, &left, &w, &w_len))
		for (i = 0; i < w_len; i++) {
			if (w[i] < '0' || w[i] > '9' || from > FZN_NOTES_MAX)
				return say(reply, cap, FZN_REPLY_MALFORMED, "not an index");
			from = (from * 10u) + (size_t)(w[i] - '0');
		}
	err = gather(store, shared, parent, &count);
	if (err != FZN_NOTES_OK)
		return refuse(reply, cap, err);
	out = listed.out;
	if (from > count)
		return say(reply, cap, FZN_REPLY_MALFORMED, "past the last note");
	/* The head, TOTAL FROM, then as many items as fit. */
	k = snprintf(detail, sizeof(detail), "%zu %zu", count, from);
	if (k < 0 || (size_t)k >= limit)
		return 0;
	used = (size_t)k;
	for (i = from; i < count; i++) {
		const fzn_tree_node_t *node = out[i];
		size_t wrote = 0, took, lwrote = 0;
		char item[ID_HEX + 32u];
		struct row_facts f;
		const uint8_t *title, *labels;
		size_t title_len, labels_len;
		uint8_t flags;
		int m;

		facts_of(n, store, node, &f);
		title = f.title;
		title_len = f.title_len;
		labels = f.labels;
		labels_len = f.labels_len;
		flags = f.flags;
		hex_of(node->id, FZN_TREE_ID_LEN, item);
		m = snprintf(item + ID_HEX, sizeof(item) - ID_HEX, ",%u,%u,%d,%d,",
		             (unsigned)node->content_type, (unsigned)flags, f.reachable, f.contested);
		if (m < 0 || (size_t)m >= sizeof(item) - ID_HEX)
			return 0;
		/* An item goes in whole or not at all: a page ends where the
		 * next one does not fit, and the caller asks from there. */
		if (limit - used < 1u + ID_HEX + (size_t)m + 1u)
			break;
		detail[used] = ' ';
		memcpy(detail + used + 1u, item, ID_HEX + (size_t)m);
		took = escape(title, title_len, detail + used + 1u + ID_HEX + (size_t)m,
		              limit - used - 1u - ID_HEX - (size_t)m, &wrote);
		if (took < title_len)
			break;
		/* AND ITS LABELS, a seventh field, escaped as the title is (the
		 * NUL between two labels too), so a client searches them without
		 * opening a note. sec 522. */
		{
			size_t pos = used + 1u + ID_HEX + (size_t)m + wrote;

			if (limit - pos < 1u)
				break;
			detail[pos] = ',';
			if (escape(labels, labels_len, detail + pos + 1u, limit - pos - 1u, &lwrote)
			    < labels_len)
				break;
			/* AND, OF A NOTE WITH MORE THAN ONE VERSION, WHICH THIS IS and
			 * how many there are, sec 2011: an eighth and ninth field,
			 * after the labels so a reader of seven reads as before. A
			 * folder shows only the versions under it, so its own count
			 * of a note's rows is not the note's. */
			if (f.versions > 1u) {
				char more[32];
				const int k2 = snprintf(more, sizeof(more), ",%zu,%zu", f.version, f.versions);

				pos += 1u + lwrote;
				if (k2 < 0 || limit - pos < (size_t)k2)
					break;
				memcpy(detail + pos, more, (size_t)k2);
				lwrote += (size_t)k2;
			}
		}
		used += 1u + ID_HEX + (size_t)m + wrote + 1u + lwrote;
	}
	return answer(reply, cap, FZN_REPLY_OK, detail, used);
}

/* ---- get ----------------------------------------------------------------- */

/* A NOTE'S FIELDS, TEXT, ITEMS OR FILE, for `get note` and `get history`:
 * `node` read under `store`; `id` names the note. An earlier version
 * (`historical`) answers its items from its own text since sec 604, as the
 * current one does from the note's. */
/* WHERE `id` STANDS in `store`'s current tree, sec 828: whether its root
 * reaches it, and whether two of its claims put it under two parents --
 * what `list note`'s row says of it. 0 and 0 for a note the tree holds
 * no claim of. */
static void note_standing(const fzn_notes_store_t *store, const uint8_t id[FZN_TREE_ID_LEN],
                          int *reachable, int *contested)
{
	size_t i;

	*reachable = *contested = 0;
	if (fzn_notes_view_load(store, view) != FZN_NOTES_OK)
		return;
	for (i = 0; i < view->count; i++)
		if (memcmp(view->nodes[i].id, id, FZN_TREE_ID_LEN) == 0)
			*reachable |= fzn_notes_reachable(view, i);
	*contested = is_disputed(id);
}

/* ---- a mail's attachments, sec 1643 ---------------------------------- */

/* A PART's BYTES as they are kept -- in place, or fetched back from the file
 * it was set aside to -- with its transfer encoding undone into a buffer
 * of its own: 1 with `*out` (freed by the caller) and `*out_len`. */
static int part_decoded(const fzn_node_notes_t *n, const fzn_mail_attachment_t *a, uint8_t **out, size_t *out_len)
{
	const uint8_t *body = a->body;
	size_t body_len = a->body_len, got;
	uint8_t *fetched = NULL;

	*out = NULL;
	if (!body) {
		const size_t room = FZN_NODE_NOTES_IMPORT_ICS_MAX;

		if (n->read_apart && n->read_apart(n->part_ctx))
			return 0;
		if (!n->fetch_part || !(fetched = malloc(room))
		    || !n->fetch_part(n->part_ctx, a->part, a->part_len, fetched, room, &body_len)) {
			free(fetched);
			return 0;
		}
		body = fetched;
	}
	/* NEVER LONGER than its encoded self, and one byte for an empty one. */
	if (!(*out = malloc(body_len ? body_len : 1u))) {
		free(fetched);
		return 0;
	}
	got = fzn_mail_decode(body, body_len, a->encoding, *out, body_len);
	free(fetched);
	if (got == (size_t)-1) {
		free(*out);
		*out = NULL;
		return 0;
	}
	*out_len = got;
	return 1;
}

struct parts_list {
	const fzn_node_notes_t *n;
	size_t from;
	char *detail;
	size_t used, limit;
	int full;
};

/* ` SIZE,TYPE,NAME` for each from `from`, as far as the reply holds; SIZE
 * `-` for a part whose file is not here, or in an encoding not undone. */
/* A PART'S SIZE, decoded, as both listings say it (sec 1973): a part set
 * aside measured from its file, FZN_MAIL_SIZE_UNKNOWN where that is not
 * here, or in an encoding not undone. */
static size_t part_size(const fzn_node_notes_t *n, const fzn_mail_attachment_t *a)
{
	size_t size = a->size;

	if (size == FZN_MAIL_SIZE_UNKNOWN && !a->body) {
		uint8_t *bytes = NULL;

		if (part_decoded(n, a, &bytes, &size))
			free(bytes);
		else
			size = FZN_MAIL_SIZE_UNKNOWN;
	}
	return size;
}

static int part_row(void *ctx, const fzn_mail_attachment_t *a)
{
	struct parts_list *pl = ctx;
	size_t size, wrote = 0, wrote_name = 0;
	char head[32];
	int m;

	if (a->index < pl->from)
		return 1;
	size = part_size(pl->n, a);
	if (size == FZN_MAIL_SIZE_UNKNOWN)
		m = snprintf(head, sizeof(head), " -,");
	else
		m = snprintf(head, sizeof(head), " %zu,", size);
	if (m < 0 || (size_t)m >= sizeof(head) || pl->used + (size_t)m + 1u >= pl->limit) {
		pl->full = 1;
		return 0;
	}
	memcpy(pl->detail + pl->used, head, (size_t)m);
	if (escape((const uint8_t *)a->type, strlen(a->type), pl->detail + pl->used + (size_t)m,
	           pl->limit - pl->used - (size_t)m - 1u, &wrote) < strlen(a->type)) {
		pl->full = 1;
		return 0;
	}
	pl->detail[pl->used + (size_t)m + wrote] = ',';
	if (escape((const uint8_t *)a->name, a->name_len, pl->detail + pl->used + (size_t)m + wrote + 1u,
	           pl->limit - pl->used - (size_t)m - wrote - 1u, &wrote_name) < a->name_len) {
		pl->full = 1;
		return 0;
	}
	pl->used += (size_t)m + wrote + 1u + wrote_name;
	return 1;
}

struct part_out {
	const fzn_node_notes_t *n;
	size_t index;
	const char *path;
	int found, written;
	size_t size;
};

/* THE ONE ASKED FOR, decoded and written to its path, 0600. */
static int part_write(void *ctx, const fzn_mail_attachment_t *a)
{
	struct part_out *po = ctx;
	uint8_t *bytes = NULL;
	int fd, ok;

	if (a->index != po->index)
		return 1;
	po->found = 1;
	if (!part_decoded(po->n, a, &bytes, &po->size))
		return 0;
	fd = open(po->path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0) {
		free(bytes);
		return 0;
	}
	ok = write(fd, bytes, po->size) == (ssize_t)po->size;
	ok = (close(fd) == 0) && ok;
	free(bytes);
	po->written = ok ? 1 : -1;
	return 0;
}

/* ---- a folder written as one file, secs 1655-1656 ----------------------- */

struct file_out {
	int fd;
	uint64_t bytes;
};

static int file_write(void *ctx, const uint8_t *bytes, size_t len)
{
	struct file_out *o = ctx;

	while (len) {
		const ssize_t w = write(o->fd, bytes, len);

		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0)
			return 0;
		bytes += (size_t)w;
		len -= (size_t)w;
		o->bytes += (uint64_t)w;
	}
	return 1;
}

struct folder_row {
	uint64_t at_ms;
	uint32_t at;
	/* WHICH IT IS once the view has moved under an export, sec 2184. */
	uint8_t id[FZN_TREE_ID_LEN], writer[FZN_PUBKEY_LEN];
};

static int folder_by_date(const void *pa, const void *pb)
{
	const struct folder_row *a = pa, *b = pb;

	/* OLDEST FIRST, as a mail program appends; then the id. */
	if (a->at_ms != b->at_ms)
		return a->at_ms < b->at_ms ? -1 : 1;
	{
		const int d = memcmp(a->id, b->id, FZN_TREE_ID_LEN);

		return d ? d : memcmp(a->writer, b->writer, FZN_PUBKEY_LEN);
	}
}

/* THE THREE A FOLDER IS WRITTEN AS, sec 1656: its mail, its address-book
 * entries, its events and tasks. */
enum folder_format { FOLDER_MBOX, FOLDER_VCF, FOLDER_ICS };

static int folder_holds(enum folder_format format, uint16_t type)
{
	if (format == FOLDER_MBOX)
		return type == FZN_NOTE_TYPE_MAIL;
	if (format == FOLDER_VCF)
		return type == FZN_NOTE_TYPE_PERSON;
	return type == FZN_NOTE_TYPE_EVENT || type == FZN_NOTE_TYPE_TASK;
}

/* `get note FOLDER mbox|vcf|ics [FROM] PATH`, secs 1655-1657: what of the
 * folder the format holds, trashed notes left out, oldest first, written
 * to PATH as one file a page at a time -- FZN_NODE_NOTES_IMPORT_BATCH from
 * FROM, the first page making the file and the rest adding to it, so the
 * node answers its other callers between them as an import does (sec
 * 991) -- `ok WRITTEN LEFT BYTES NEXT`, NEXT the FROM to ask again with or
 * 0 when done, the counts and BYTES this page's. mbox: each mail as it came, its
 * parts set aside fetched back, as mboxrd; LEFT the mail whose parts are
 * not on this host -- the form it is held in names this library's files,
 * and would not read back anywhere. vcf: each entry a vCard 4.0, as `get
 * note ID vcard` writes it; ics: one VCALENDAR of each event's VEVENT and
 * each task's VTODO, as `ical`; LEFT those whose content is not here yet,
 * or that do not write. The view is the one `get` loaded.
 *
 * WHAT IS WRITTEN IS WHAT THE FOLDER HELD AT THE FIRST PAGE, sec 2184: its
 * rows are kept until the last is written, and a page's FROM is a place among
 * those. Read again for each page, a mail trashed between two moved every
 * later one down a place: one of them was in no page, the file said to be
 * whole, and a calendar that shrank to where a page began never ended. One
 * trashed or moved since is still written, one deleted since is not. */
/* AN IMPORT UNDER WAY, sec 1729: what a page that stopped short said, so
 * the host's long work names it to every GUI of the estate -- a person
 * importing a large mbox on the laptop sees it from the phone. Pages are
 * asked by a client, so one not followed for a minute is no longer under
 * way. */
struct paging {
	int on;
	char what[96];
	uint64_t done, total, since_ms, last_ms;
};
#define EXPORTS_MAX 8u
static struct paging importing;
/* AND WHERE THE NEXT PAGE OF EACH EXPORT UNDER WAY BEGINS, sec 2184: `run` tells
 * the export a place was given to from the one before it there. */
static struct exporting {
	struct paging page;
	struct {
		size_t next;
		uint64_t run;
	} at[EXPORTS_MAX];
} exporting_here, *exporting = &exporting_here;

/* AN EXPORT'S PAGE MAY BE WRITTEN BY A CHILD, sec 2179, which says here how far
 * it came, and where the next begins: in memory both have. 0 without it, and the
 * page is written here. */
static int exporting_shared(void)
{
	void *both;

	if (exporting != &exporting_here)
		return 1;
	both = mmap(NULL, sizeof(*exporting), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (both == MAP_FAILED)
		return 0;
	memcpy(both, &exporting_here, sizeof(exporting_here));
	exporting = both;
	return 1;
}

#define IMPORTING_STALE_MS 60000u

static int paging_said(const struct paging *p, uint64_t now_ms, uint64_t *done, uint64_t *since_s, char *what,
                       size_t cap)
{
	if (!p->on || now_ms < p->last_ms || now_ms - p->last_ms > IMPORTING_STALE_MS)
		return 0;
	*done = p->done;
	*since_s = p->since_ms / 1000u;
	if (cap)
		snprintf(what, cap, "%s", p->what);
	return 1;
}

int fzn_node_notes_importing(uint64_t now_ms, uint64_t *done, uint64_t *since_s, char *what, size_t cap)
{
	return paging_said(&importing, now_ms, done, since_s, what, cap);
}

/* AND AN EXPORT, sec 1730: a folder written a page at a time, its whole
 * known from the first. */
int fzn_node_notes_exporting(uint64_t now_ms, uint64_t *done, uint64_t *total, uint64_t *since_s, char *what,
                             size_t cap)
{
	*total = exporting->page.total;
	return paging_said(&exporting->page, now_ms, done, since_s, what, cap);
}

/* A PAGE ANSWERED: `next` 0 ends the work named `shown`; otherwise it is
 * under way, since its first page (`from` 0) or since another was. */
static void paging_page(struct paging *p, const char *shown, size_t from, size_t next, size_t total,
                        uint64_t now_ms)
{
	const int same = p->on && !strcmp(p->what, shown);

	if (!next) {
		if (same)
			p->on = 0;
		return;
	}
	if (!same || from == 0u)
		p->since_ms = now_ms;
	p->on = 1;
	snprintf(p->what, sizeof(p->what), "%s", shown);
	p->done = next;
	p->total = total;
	p->last_ms = now_ms;
}

/* A path's last name, one line, for the host's long work. */
static void shown_name(const char *path, char *shown, size_t cap)
{
	const char *base = strrchr(path, '/');
	size_t i;

	snprintf(shown, cap, "%.95s", base && base[1] ? base + 1 : path);
	for (i = 0; shown[i]; i++)
		if (shown[i] == '\n' || shown[i] == '\r' || shown[i] == ' ')
			shown[i] = '_';
}

/* THE EXPORTS UNDER WAY, each by the file it writes: a client's asked page by
 * page, so one asked no more for an hour goes when another begins, and the
 * longest unasked where EXPORTS_MAX are. */
#define EXPORT_KEPT_MS 3600000u
#define EXPORT_IN_HAND SIZE_MAX /* its page not written to its end: none is the next */
static struct folder_export {
	char *path;
	uint8_t folder[FZN_TREE_ID_LEN];
	enum folder_format format;
	struct folder_row *rows;
	size_t count;
	uint64_t run, last_ms;
} exports[EXPORTS_MAX];

static void export_ended(struct folder_export *e)
{
	free(e->path);
	free(e->rows);
	memset(e, 0, sizeof(*e));
}

static struct folder_export *export_of(const char *path)
{
	size_t i;

	for (i = 0; i < EXPORTS_MAX; i++)
		if (exports[i].path && !strcmp(exports[i].path, path))
			return &exports[i];
	return NULL;
}

/* `rows` of `folder` kept for the pages to come: 0, `rows` still the caller's,
 * where memory ran out. */
static struct folder_export *export_begun(const char *path, const uint8_t folder[FZN_TREE_ID_LEN],
                                          enum folder_format format, struct folder_row *rows, size_t count,
                                          uint64_t now_ms)
{
	struct folder_export *e = export_of(path);
	char *kept = malloc(strlen(path) + 1u);
	size_t i;

	if (!kept)
		return NULL;
	for (i = 0; i < EXPORTS_MAX; i++)
		if (exports[i].path
		    && (exporting->at[i].next == exports[i].count /* a child wrote the last */
		        || (now_ms > exports[i].last_ms && now_ms - exports[i].last_ms > EXPORT_KEPT_MS)))
			export_ended(&exports[i]);
	for (i = 0; i < EXPORTS_MAX && !e; i++)
		if (!exports[i].path)
			e = &exports[i];
	if (!e)
		for (e = &exports[0], i = 1u; i < EXPORTS_MAX; i++)
			if (exports[i].last_ms < e->last_ms)
				e = &exports[i];
	export_ended(e);
	strcpy(kept, path);
	e->path = kept;
	memcpy(e->folder, folder, FZN_TREE_ID_LEN);
	e->format = format;
	e->rows = rows;
	e->count = count;
	e->run = ++exporting->at[e - exports].run;
	exporting->at[e - exports].next = 0;
	return e;
}

/* WHERE A ROW OF THE FIRST PAGE'S STANDS NOW, looked for outward from where it
 * stood: the version it was, else whichever `find` shows of it; NULL gone. */
static const fzn_tree_node_t *row_node(const fzn_node_notes_t *n, const struct folder_row *row)
{
	const size_t row_asked = chosen_row;
	const fzn_tree_node_t *node;
	size_t off, at;

	for (off = 0; off < view->count || off <= row->at; off++) {
		at = (size_t)row->at + off;
		if (at < view->count && !memcmp(view->nodes[at].id, row->id, FZN_TREE_ID_LEN)
		    && !memcmp(view->writers[at], row->writer, FZN_PUBKEY_LEN))
			return &view->nodes[at];
		if (off > row->at)
			continue;
		at = (size_t)row->at - off;
		if (at < view->count && !memcmp(view->nodes[at].id, row->id, FZN_TREE_ID_LEN)
		    && !memcmp(view->writers[at], row->writer, FZN_PUBKEY_LEN))
			return &view->nodes[at];
	}
	/* NOT THE ROW A REQUEST NAMED: that was the folder's. */
	chosen_row = 0;
	node = find(n, row->id, &at);
	chosen_row = row_asked;
	return node;
}

/* THE PAGE'S CLOCK, sec 2013: monotonic, so a wall clock set back holds
 * no page open. */
static uint64_t page_clock_ms(void *ctx)
{
	struct timespec ts;

	(void)ctx;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0u;
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static size_t write_folder(fzn_node_notes_t *n, const fzn_notes_store_t *store,
                           const uint8_t folder[FZN_TREE_ID_LEN], enum folder_format format, size_t from,
                           const char *path, char *reply, size_t cap)
{
	const size_t batch = n->import_batch ? n->import_batch : FZN_NODE_NOTES_IMPORT_BATCH;
	size_t end;
	static fzn_note_t note;
	static char detail[96], card[FZN_NOTE_PAYLOAD_MAX * 2u];
	static const char calendar_head[] = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//fuzznet//notes//EN\r\n",
	                  calendar_tail[] = "END:VCALENDAR\r\n";
	struct folder_row *rows = NULL;
	struct folder_export *e;
	struct file_out o;
	size_t count = 0, room = 0, i, written = 0, left_out = 0;
	const uint64_t until = page_clock_ms(NULL) + (n->import_ms ? n->import_ms : FZN_NODE_NOTES_IMPORT_MS);
	int k, ok = 1;

	for (i = 0; !from && i < view->count; i++) {
		const fzn_tree_node_t *node = &view->nodes[i];
		fzn_note_meta_t meta;

		if (!folder_holds(format, node->content_type) || !view->mark[i]
		    || memcmp(node->parent, folder, FZN_TREE_ID_LEN) || fzn_notes_purge_pending(&n->store, node->id)
		    || fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK
		    || (meta.flags & FZN_NOTE_FLAG_TRASHED))
			continue;
		if (count == room) {
			const size_t more = room ? room * 2u : 64u;
			struct folder_row *grown = realloc(rows, more * sizeof(*grown));

			if (!grown) {
				free(rows);
				return say(reply, cap, FZN_REPLY_ERROR, "no memory for the mail");
			}
			rows = grown;
			room = more;
		}
		rows[count].at_ms = meta.created_at_ms;
		memcpy(rows[count].id, node->id, FZN_TREE_ID_LEN);
		memcpy(rows[count].writer, view->writers[i], FZN_PUBKEY_LEN);
		rows[count++].at = (uint32_t)i;
	}
	if (count)
		qsort(rows, count, sizeof(*rows), folder_by_date);
	/* A LATER PAGE of those kept, and only the next one: another's would write
	 * some twice or leave some out. */
	if (from) {
		e = export_of(path);
		if (!e || memcmp(e->folder, folder, FZN_TREE_ID_LEN) || e->format != format
		    || from != exporting->at[e - exports].next || from == e->count)
			return say(reply, cap, FZN_REPLY_ERROR,
			           "that is not the next page of an export under way here: begin it again");
	} else {
		e = export_begun(path, folder, format, rows, count, now(n));
		if (!e) {
			free(rows);
			return say(reply, cap, FZN_REPLY_ERROR, "no memory for the mail");
		}
	}
	rows = e->rows;
	count = e->count;
	e->last_ms = now(n);
	end = count - from > batch ? from + batch : count;
	/* IN HAND UNTIL IT IS WRITTEN: a child that ends in the middle leaves a file
	 * no page may be added to. */
	exporting->at[e - exports].next = EXPORT_IN_HAND;
	if (format == FOLDER_MBOX && n->read_apart && exporting_shared() && n->read_apart(n->part_ctx))
		return say(reply, cap, FZN_REPLY_ERROR, "the folder is being written");
	/* 0600: the mail is as private as the store it came from. A later
	 * page adds to the file the first made. */
	o.fd = from ? open(path, O_WRONLY | O_APPEND) : open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	o.bytes = 0;
	if (o.fd < 0) {
		export_ended(e);
		return say(reply, cap, FZN_REPLY_ERROR, "cannot write that file");
	}
	if (format == FOLDER_ICS && !from)
		ok = file_write(&o, (const uint8_t *)calendar_head, sizeof(calendar_head) - 1u);
	for (i = from; ok && i < end; i++) {
		const fzn_tree_node_t *node = row_node(n, &rows[i]);
		fzn_note_meta_t meta;
		const uint8_t *body;
		size_t body_len;
		uint8_t *joined = NULL;

		/* A PAGE'S TIME, sec 2179, as an import's: a mail's parts are read
		 * back from their files, 16 MiB of them at most, and 256 such held
		 * everybody else for half a minute. */
		if (i > from && page_clock_ms(NULL) >= until) {
			end = i;
			break;
		}
		/* DELETED SINCE THE FIRST PAGE: no part of the folder any more. */
		if (!node || fzn_notes_purge_pending(&n->store, node->id))
			continue;
		if (fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK
		    || read_note(n, store, node, &meta, &note) != FZN_NOTES_OK) {
			left_out++;
			continue;
		}
		if (format != FOLDER_MBOX) {
			size_t card_len = 0;
			int wrote;

			if (format == FOLDER_VCF)
				wrote = fzn_person_to_vcard(note.title, note.title_len, note.labels, note.labels_len, note.text,
				                            note.text_len, card, sizeof(card), &card_len);
			else
				wrote = (node->content_type == FZN_NOTE_TYPE_TASK ? fzn_task_to_ical : fzn_event_to_ical)(
				        note.title, note.title_len, note.labels, note.labels_len, note.text, note.text_len, card,
				        sizeof(card), &card_len);
			if (!wrote) {
				left_out++;
				continue;
			}
			ok = file_write(&o, (const uint8_t *)card, card_len);
			written += ok ? 1u : 0u;
			continue;
		}
		body = note.text;
		body_len = note.text_len;
		if (fzn_mail_parts_named(note.text, note.text_len)) {
			const size_t join_room = note.text_len + FZN_NODE_NOTES_IMPORT_ICS_MAX;

			if (!n->fetch_part || !(joined = malloc(join_room))
			    || !fzn_mail_join(note.text, note.text_len, n->fetch_part, n->part_ctx, joined, join_room,
			                      &body_len)) {
				free(joined);
				left_out++;
				continue;
			}
			body = joined;
		}
		ok = fzn_mail_mboxrd(body, body_len, (int64_t)(meta.created_at_ms / 1000u), file_write, &o);
		free(joined);
		written += ok ? 1u : 0u;
	}
	if (ok && format == FOLDER_ICS && end == count)
		ok = file_write(&o, (const uint8_t *)calendar_tail, sizeof(calendar_tail) - 1u);
	ok = (close(o.fd) == 0) && ok;
	if (!ok) {
		export_ended(e);
		return say(reply, cap, FZN_REPLY_ERROR, "the file did not write whole");
	}
	{
		char shown[96];

		shown_name(path, shown, sizeof(shown));
		paging_page(&exporting->page, shown, from, end < count ? end : (size_t)0, count, now(n));
	}
	/* A CHILD'S PAGE of an export begun again meanwhile says nothing of the new one. */
	if (exporting->at[e - exports].run == e->run)
		exporting->at[e - exports].next = end;
	k = snprintf(detail, sizeof(detail), "%zu %zu %llu %zu", written, left_out, (unsigned long long)o.bytes,
	             end < count ? end : (size_t)0);
	if (end == count)
		export_ended(e);
	return answer(reply, cap, FZN_REPLY_OK, detail, k > 0 ? (size_t)k : 0u);
}

/* Whether `field` names a format a folder is written as, and which. */
static int folder_field(const uint8_t *field, size_t field_len, enum folder_format *format)
{
	if (is_word(field, field_len, "mbox"))
		*format = FOLDER_MBOX;
	else if (is_word(field, field_len, "vcf"))
		*format = FOLDER_VCF;
	else if (is_word(field, field_len, "ics"))
		*format = FOLDER_ICS;
	else
		return 0;
	return 1;
}

/* [FROM] PATH after the format: a page's start, then the file -- absolute,
 * as `message` takes it. */
static size_t folder_written(fzn_node_notes_t *n, const fzn_notes_store_t *store,
                             const uint8_t folder[FZN_TREE_ID_LEN], enum folder_format format, const uint8_t *at,
                             size_t left, char *reply, size_t cap)
{
	char name[512];
	size_t from = 0;

	if (left && at[0] >= '0' && at[0] <= '9') {
		const uint8_t *w;
		size_t w_len, i;

		(void)fzn_next_word_before_text(&at, &left, &w, &w_len);
		for (i = 0; i < w_len; i++) {
			if (w[i] < '0' || w[i] > '9' || from > FZN_NOTES_MAX)
				return say(reply, cap, FZN_REPLY_MALFORMED, "get note FOLDER mbox|vcf|ics [FROM] PATH");
			from = (from * 10u) + (size_t)(w[i] - '0');
		}
	}
	if (left == 0u || left >= sizeof(name) || memchr(at, '\0', left) || at[0] != '/')
		return say(reply, cap, FZN_REPLY_MALFORMED, "get note FOLDER mbox|vcf|ics [FROM] PATH, PATH absolute");
	memcpy(name, at, left);
	name[left] = '\0';
	return write_folder(n, store, folder, format, from, name, reply, cap);
}

static size_t answer_note(fzn_node_notes_t *n, const fzn_notes_store_t *store,
                          const uint8_t id[FZN_TREE_ID_LEN], const fzn_tree_node_t *node,
                          int historical, const uint8_t *at, size_t left, char *reply,
                          size_t cap)
{
	static char detail[FZN_REPLY_MAX];
	size_t limit = fzn_reply_ok_room(cap);
	const uint8_t *w, *field;
	size_t w_len, field_len, used, wrote = 0, from = 0, i;
	fzn_note_t note;
	fzn_note_meta_t meta;
	fzn_notes_err_t err;
	int k, pending;

	err = read_note(n, store, node, &meta, &note);
	if (err != FZN_NOTES_OK && err != FZN_NOTES_ERR_PENDING)
		return refuse(reply, cap, err);
	pending = err == FZN_NOTES_ERR_PENDING;
	if (pending)
		memset(&note, 0, sizeof(note));

	if (!fzn_next_word_before_text(&at, &left, &field, &field_len)) {
		/* THE FIELDS: type, flags, created, edited, parent, `blob` and
		 * the text's length -- or `pending` and the sealed payload's,
		 * with no title -- then whether it is reachable and contested,
		 * as `list note`'s row says (sec 828), then the title, escaped.
		 * sec 514. */
		char parent[ID_HEX + 1u];
		int reachable, contested;

		note_standing(store, id, &reachable, &contested);
		hex_of(node->parent, FZN_TREE_ID_LEN, parent);
		parent[ID_HEX] = '\0';
		k = snprintf(detail, sizeof(detail), "%u %u %llu %llu %s %s %llu %d %d ",
		             (unsigned)node->content_type, (unsigned)meta.flags,
		             (unsigned long long)meta.created_at_ms,
		             (unsigned long long)meta.edited_at_ms, parent,
		             pending ? "pending" : "blob",
		             (unsigned long long)(pending ? meta.content.length : note.text_len),
		             reachable, contested);
		if (k < 0 || (size_t)k >= limit)
			return 0;
		used = (size_t)k;
		if (escape(note.title, note.title_len, detail + used, limit - used, &wrote)
		    < note.title_len)
			return say(reply, cap, FZN_REPLY_ERROR, "the title does not fit a reply");
		return answer(reply, cap, FZN_REPLY_OK, detail, used + wrote);
	}
	if (is_word(field, field_len, "items"))
		return get_items(n, store, id, historical ? node : NULL, at, left, reply, cap);
	/* `get note ID [row N] version`, sec 2011: what names the version read,
	 * 32 hex, for an edit to say it saw (`set note ID seen HASH ...`). */
	if (is_word(field, field_len, "version") && !historical) {
		uint8_t v[FZN_NOTE_BASE_LEN];
		const size_t at_view = (size_t)(node - view->nodes);

		if (left)
			return say(reply, cap, FZN_REPLY_MALFORMED, "get note ID [row N] version");
		if (at_view >= view->count
		    || !fzn_notes_version_of(store, id, view->writers[at_view], v))
			return say(reply, cap, FZN_REPLY_ERROR, "the version does not read");
		hex_of(v, sizeof(v), detail);
		return answer(reply, cap, FZN_REPLY_OK, detail, 2u * sizeof(v));
	}
	if (pending)
		return say(reply, cap, FZN_REPLY_ERROR, "the text is not here yet");
	/* `get note ID meta`, sec 869: `ok COLOUR LABELS`, the colour eight hex
	 * (00000000 unset) and the labels escaped as the listing escapes them,
	 * the NUL between two `%00`. A field of its own, so a client reading
	 * the summary's title as the rest of its line reads it as before. */
	/* `get note ID ref`, sec 1000: an attachment's file reference, in hex,
	 * what `fetch file` and `get file` take. */
	if (is_word(field, field_len, "ref")) {
		if (node->content_type != FZN_NOTE_TYPE_ATTACHMENT || note.text_len != FZN_NOTE_BLOB_REF_LEN)
			return say(reply, cap, FZN_REPLY_ERROR, "not an attachment");
		if (2u * FZN_NOTE_BLOB_REF_LEN > limit)
			return 0;
		hex_of(note.text, FZN_NOTE_BLOB_REF_LEN, detail);
		return answer(reply, cap, FZN_REPLY_OK, detail, 2u * FZN_NOTE_BLOB_REF_LEN);
	}
	if (is_word(field, field_len, "meta")) {
		int head = snprintf(detail, sizeof(detail), "%08lX ", (unsigned long)meta.colour);
		size_t wrote2 = 0;

		if (head < 0 || (size_t)head >= limit)
			return 0;
		if (escape(note.labels, note.labels_len, detail + head, limit - (size_t)head, &wrote2)
		    < note.labels_len)
			return say(reply, cap, FZN_REPLY_ERROR, "the labels do not fit a reply");
		return answer(reply, cap, FZN_REPLY_OK, detail, (size_t)head + wrote2);
	}
	if (is_word(field, field_len, "text")) {
		if (fzn_next_word_before_text(&at, &left, &w, &w_len))
			for (i = 0; i < w_len; i++) {
				if (w[i] < '0' || w[i] > '9' || from > FZN_NOTE_TEXT_MAX)
					return say(reply, cap, FZN_REPLY_MALFORMED, "not an index");
				from = (from * 10u) + (size_t)(w[i] - '0');
			}
		if (from > note.text_len)
			return say(reply, cap, FZN_REPLY_MALFORMED, "past the text");
		k = snprintf(detail, sizeof(detail), "%zu %zu ", note.text_len, from);
		if (k < 0 || (size_t)k >= limit)
			return 0;
		(void)escape(note.text + from, note.text_len - from, detail + k, limit - (size_t)k,
		             &wrote);
		return answer(reply, cap, FZN_REPLY_OK, detail, (size_t)k + wrote);
	}
	/* `get note ID vcard [FROM]`, sec 1623: an address-book entry as one
	 * vCard 4.0, `ok TOTAL FROM TEXT` a page at a time as `text` is, the
	 * text escaped -- its CRLFs `%0D%0A`. */
	/* AND `get note ID ical [FROM]`, sec 1626: an event as one VEVENT,
	 * paged and escaped the same way. */
	if (is_word(field, field_len, "vcard") || is_word(field, field_len, "ical")) {
		static char card[FZN_NOTE_PAYLOAD_MAX * 2u];
		size_t card_len = 0;
		const int ical = is_word(field, field_len, "ical");

		const int task = node->content_type == FZN_NOTE_TYPE_TASK;

		/* A TASK IS ITS VTODO, sec 1629, through the same verb. */
		if (ical ? node->content_type != FZN_NOTE_TYPE_EVENT && !task : node->content_type != FZN_NOTE_TYPE_PERSON)
			return say(reply, cap, FZN_REPLY_ERROR, ical ? "not an event or a task" : "not an address-book entry");
		if (ical ? !(task ? fzn_task_to_ical : fzn_event_to_ical)(note.title, note.title_len, note.labels,
		                                                          note.labels_len, note.text, note.text_len, card,
		                                                          sizeof(card), &card_len)
		         : !fzn_person_to_vcard(note.title, note.title_len, note.labels, note.labels_len, note.text,
		                                note.text_len, card, sizeof(card), &card_len))
			return say(reply, cap, FZN_REPLY_ERROR, ical ? "the event does not write as iCalendar"
			                                             : "the entry does not write as a vCard");
		if (fzn_next_word_before_text(&at, &left, &w, &w_len))
			for (i = 0; i < w_len; i++) {
				if (w[i] < '0' || w[i] > '9' || from > sizeof(card))
					return say(reply, cap, FZN_REPLY_MALFORMED, "not an index");
				from = (from * 10u) + (size_t)(w[i] - '0');
			}
		if (from > card_len)
			return say(reply, cap, FZN_REPLY_MALFORMED, "past the card");
		k = snprintf(detail, sizeof(detail), "%zu %zu ", card_len, from);
		if (k < 0 || (size_t)k >= limit)
			return 0;
		(void)escape((const uint8_t *)card + from, card_len - from, detail + k, limit - (size_t)k, &wrote);
		return answer(reply, cap, FZN_REPLY_OK, detail, (size_t)k + wrote);
	}
	/* `get note ID parts [FROM]`, sec 1643: a mail's attachments, `ok
	 * TOTAL FROM` then ` SIZE,TYPE,NAME` each from FROM as far as a reply
	 * holds, TYPE and NAME escaped -- a part set aside measured from its
	 * file, `-` where that is not here. */
	if (is_word(field, field_len, "parts")) {
		struct parts_list pl;
		size_t total;

		if (node->content_type != FZN_NOTE_TYPE_MAIL)
			return say(reply, cap, FZN_REPLY_ERROR, "not a mail");
		if (fzn_next_word_before_text(&at, &left, &w, &w_len))
			for (i = 0; i < w_len; i++) {
				if (w[i] < '0' || w[i] > '9' || from > FZN_NOTE_PAYLOAD_MAX)
					return say(reply, cap, FZN_REPLY_MALFORMED, "get note ID parts [FROM]");
				from = (from * 10u) + (size_t)(w[i] - '0');
			}
		total = fzn_mail_attachments_each(note.text, note.text_len, NULL, NULL);
		if (from > total)
			return say(reply, cap, FZN_REPLY_MALFORMED, "past the last part");
		k = snprintf(detail, sizeof(detail), "%zu %zu", total, from);
		if (k < 0 || (size_t)k >= limit)
			return 0;
		memset(&pl, 0, sizeof(pl));
		pl.n = n;
		pl.from = from;
		pl.detail = detail;
		pl.used = (size_t)k;
		pl.limit = limit;
		(void)fzn_mail_attachments_each(note.text, note.text_len, part_row, &pl);
		return answer(reply, cap, FZN_REPLY_OK, detail, pl.used);
	}
	/* `get note ID part N PATH`, sec 1643: the N-th of those alone, its
	 * transfer encoding undone, written to PATH -- `ok SIZE`. The name
	 * the sender gave it is never the path: the asker chooses that. */
	if (is_word(field, field_len, "part")) {
		struct part_out po;
		char name[512];
		size_t index = 0;

		if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || w_len > 9u)
			return say(reply, cap, FZN_REPLY_MALFORMED, "get note ID part N PATH, PATH absolute");
		for (i = 0; i < w_len; i++) {
			if (w[i] < '0' || w[i] > '9')
				return say(reply, cap, FZN_REPLY_MALFORMED, "get note ID part N PATH, PATH absolute");
			index = (index * 10u) + (size_t)(w[i] - '0');
		}
		if (left == 0u || left >= sizeof(name) || memchr(at, '\0', left) || at[0] != '/')
			return say(reply, cap, FZN_REPLY_MALFORMED, "get note ID part N PATH, PATH absolute");
		if (node->content_type != FZN_NOTE_TYPE_MAIL)
			return say(reply, cap, FZN_REPLY_ERROR, "not a mail");
		memcpy(name, at, left);
		name[left] = '\0';
		memset(&po, 0, sizeof(po));
		po.n = n;
		po.index = index;
		po.path = name;
		(void)fzn_mail_attachments_each(note.text, note.text_len, part_write, &po);
		if (!po.found)
			return say(reply, cap, FZN_REPLY_ERROR, "no such part");
		if (po.written < 0)
			return say(reply, cap, FZN_REPLY_ERROR, "the file did not write whole");
		if (!po.written)
			return say(reply, cap, FZN_REPLY_ERROR, "the part is not here, or does not write");
		k = snprintf(detail, sizeof(detail), "%zu", po.size);
		return answer(reply, cap, FZN_REPLY_OK, detail, k > 0 ? (size_t)k : 0u);
	}
	/* `get note FOLDER mbox|vcf|ics PATH`, secs 1655-1656: what it holds
	 * as one file. */
	{
		enum folder_format format;

		if (folder_field(field, field_len, &format)) {
			if (historical || store != &n->store)
				return say(reply, cap, FZN_REPLY_ERROR, "only a folder of this user's own");
			if (node->content_type != FZN_NOTE_TYPE_FOLDER)
				return say(reply, cap, FZN_REPLY_ERROR, "not a folder");
			return folder_written(n, store, id, format, at, left, reply, cap);
		}
	}
	/* `get note ID message PATH`, sec 1640: a mail as it came, its parts
	 * set aside fetched back into it -- the file `file` writes, whole. */
	if (is_word(field, field_len, "file") || is_word(field, field_len, "message")) {
		const uint8_t *body = note.text;
		size_t body_len = note.text_len;
		uint8_t *joined = NULL;
		char name[512];
		int fd, ok;

		/* AN ABSOLUTE PATH ONLY, sec 662: a note's text written where the
		 * daemon was started is a private note in a place nobody chose. */
		if (left == 0u || left >= sizeof(name) || memchr(at, '\0', left) || at[0] != '/')
			return say(reply, cap, FZN_REPLY_MALFORMED, "get note ID file|message PATH, PATH absolute");
		memcpy(name, at, left);
		name[left] = '\0';
		if (is_word(field, field_len, "message")) {
			const size_t room = note.text_len + FZN_NODE_NOTES_IMPORT_ICS_MAX;

			if (node->content_type != FZN_NOTE_TYPE_MAIL)
				return say(reply, cap, FZN_REPLY_ERROR, "not a mail");
			if (fzn_mail_parts_named(note.text, note.text_len)) {
				if (!n->fetch_part)
					return say(reply, cap, FZN_REPLY_ERROR, "its parts are files this host cannot read");
				if (n->read_apart && n->read_apart(n->part_ctx))
					return say(reply, cap, FZN_REPLY_ERROR, "the message is being written");
				if (!(joined = malloc(room)))
					return say(reply, cap, FZN_REPLY_ERROR, "no memory for the message");
				if (!fzn_mail_join(note.text, note.text_len, n->fetch_part, n->part_ctx, joined, room, &body_len)) {
					free(joined);
					return say(reply, cap, FZN_REPLY_ERROR, "a part of it is not here");
				}
				body = joined;
			}
		}
		/* 0600: a note is as private as the store it came from. */
		fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (fd < 0) {
			free(joined);
			return say(reply, cap, FZN_REPLY_ERROR, "cannot write that file");
		}
		ok = write(fd, body, body_len) == (ssize_t)body_len;
		ok = (close(fd) == 0) && ok;
		free(joined);
		if (!ok)
			return say(reply, cap, FZN_REPLY_ERROR, "the file did not write whole");
		k = snprintf(detail, sizeof(detail), "%zu", body_len);
		return answer(reply, cap, FZN_REPLY_OK, detail, k > 0 ? (size_t)k : 0u);
	}
	return say(reply, cap, FZN_REPLY_MALFORMED, "no such field");
}

static size_t get(fzn_node_notes_t *n, const fzn_notes_store_t *store, const uint8_t *at,
                  size_t left, char *reply, size_t cap)
{
	uint8_t id[FZN_TREE_ID_LEN];
	const uint8_t *w;
	size_t w_len, idx = 0;
	const fzn_tree_node_t *node;
	fzn_notes_err_t err;

	if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || !parse_id(w, w_len, id))
		return say(reply, cap, FZN_REPLY_MALFORMED, "get note ID [text [FROM] | vcard [FROM] | ical [FROM] | file PATH | message PATH | mbox|vcf|ics PATH | parts [FROM] | part N PATH]");
	/* THE ROOT HAS NO NOTE, but it holds what a folder does (secs
	 * 1655-1656). */
	if (fzn_tree_is_root(id)) {
		enum folder_format format;

		if (store != &n->store || !fzn_next_word_before_text(&at, &left, &w, &w_len) || !folder_field(w, w_len, &format))
			return say(reply, cap, FZN_REPLY_MALFORMED, "get note ID [text [FROM] | vcard [FROM] | ical [FROM] | file PATH | message PATH | mbox|vcf|ics PATH | parts [FROM] | part N PATH]");
		err = fzn_notes_view_load(store, view);
		if (err != FZN_NOTES_OK)
			return refuse(reply, cap, err);
		return folder_written(n, store, id, format, at, left, reply, cap);
	}
	if (take_row(n, &at, &left) < 0)
		return say(reply, cap, FZN_REPLY_MALFORMED, "get note ID row N ... | get note ID [row N] version");
	err = fzn_notes_view_load(store, view);
	if (err != FZN_NOTES_OK)
		return refuse(reply, cap, err);
	node = find(n, id, &idx);
	if (!node)
		return refuse(reply, cap, FZN_NOTES_ERR_ABSENT);
	return answer_note(n, store, id, node, 0, at, left, reply, cap);
}

/* ---- collecting texts, sec 443 ------------------------------------------ */

static int names_blob(fzn_node_notes_t *n, const uint8_t root[FZN_BLOB_HASH_LEN]);

int fzn_node_notes_names_blob(fzn_node_notes_t *n, const uint8_t root[FZN_BLOB_HASH_LEN])
{
	int named = names_blob(n, root);

	/* A BLOB NO NOTE NAMES takes its listing with it, sec 522: collection
	 * asks here before it removes one, and a purge collects at once. */
	if (!named && root)
		title_drop(root);
	return named;
}

/* THE TEXTS THE HISTORY NAMES, as the last refresh read them. */
static uint8_t history_roots[FZN_NOTES_HISTORY_MAX][FZN_BLOB_HASH_LEN];
static uint64_t history_lengths[FZN_NOTES_HISTORY_MAX];
static size_t n_history_roots;
static int history_unread;

static void history_root(void *ctx, const uint8_t row[FZN_PUBKEY_LEN], fzn_record_t record)
{
	fzn_tree_node_t node;
	fzn_note_blob_ref_t ref;

	(void)ctx;
	(void)row;
	if (n_history_roots < FZN_NOTES_HISTORY_MAX && fzn_tree_open(record, &node) == FZN_TREE_OK
	    && fzn_notes_ref_of(&node, &ref)) {
		history_lengths[n_history_roots] = ref.length;
		memcpy(history_roots[n_history_roots++], ref.root, FZN_BLOB_HASH_LEN);
	}
}

int fzn_node_notes_history_text(size_t i, uint8_t root[FZN_BLOB_HASH_LEN], uint64_t *length)
{
	if (i >= n_history_roots || !root)
		return 0;
	if (length)
		*length = history_lengths[i];
	memcpy(root, history_roots[i], FZN_BLOB_HASH_LEN);
	return 1;
}

void fzn_node_notes_history_refresh(fzn_node_notes_t *n)
{
	n_history_roots = 0;
	history_unread = 0;
	if (n && n->store.history
	    && fzn_notes_history_each(&n->store, history_root, NULL) != FZN_NOTES_OK)
		history_unread = 1;
}

/* WHAT EVERY TREE NAMES, sorted, sec 943: read once for a collection and asked of each
 * blob. Read for each blob, every sharer's tree came from disk once a text held, and a
 * round held the loop 56 ms a text at 2200 notes. No write comes between two blobs of a
 * collection, as the loop runs it whole. */
static struct {
	uint8_t (*roots)[FZN_BLOB_HASH_LEN];
	size_t count, cap;
	int collecting, read, keep_all;
} named;

static int root_order(const void *a, const void *b)
{
	return memcmp(a, b, FZN_BLOB_HASH_LEN);
}

static int named_add(const uint8_t root[FZN_BLOB_HASH_LEN])
{
	if (named.count == named.cap) {
		size_t cap = named.cap ? named.cap * 2u : 256u;
		void *more = realloc(named.roots, cap * (size_t)FZN_BLOB_HASH_LEN);

		if (!more)
			return 0;
		named.roots = more;
		named.cap = cap;
	}
	memcpy(named.roots[named.count++], root, FZN_BLOB_HASH_LEN);
	return 1;
}

static int named_add_view(const fzn_notes_view_t *v)
{
	size_t i;

	for (i = 0; i < v->count; i++) {
		fzn_note_blob_ref_t ref;

		if (fzn_notes_ref_of(&v->nodes[i], &ref) && !named_add(ref.root))
			return 0;
	}
	return 1;
}

/* Nonzero with every root named by this host's tree, its history and each sharer's. */
static int named_read(fzn_node_notes_t *n)
{
	static uint8_t (*sharers)[FZN_PUBKEY_LEN];
	size_t count = 0, i;

	if (!sharers && !(sharers = malloc(FZN_NOTES_RECEIVED_ROWS * (size_t)FZN_PUBKEY_LEN)))
		return 0;
	if (fzn_notes_view_load(&n->store, view) != FZN_NOTES_OK || !named_add_view(view))
		return 0;
	/* AN EARLIER VERSION'S TEXT, sec 581. */
	if (history_unread)
		return 0;
	for (i = 0; i < n_history_roots; i++)
		if (!named_add(history_roots[i]))
			return 0;
	if (fzn_notes_received_sharers(n->store.ops, sharers, FZN_NOTES_RECEIVED_ROWS, &count)
	    != FZN_NOTES_OK)
		return 0;
	for (i = 0; i < count; i++) {
		fzn_notes_received_t seam;
		fzn_persist_ops_t ops;
		fzn_notes_store_t tree;

		if (fzn_notes_received_ops(&seam, n->store.ops, n->store.hash, sharers[i], &ops)
		            != FZN_NOTES_OK
		    || fzn_notes_store_init(&tree, &ops, n->store.hash) != FZN_NOTES_OK
		    || fzn_notes_view_load(&tree, view) != FZN_NOTES_OK || !named_add_view(view))
			return 0;
	}
	return 1;
}

static void named_drop(void)
{
	free(named.roots);
	named.roots = NULL;
	named.count = named.cap = 0;
	named.read = named.keep_all = 0;
}

void fzn_node_notes_collecting(int on)
{
	named_drop();
	named.collecting = on;
}

static int names_blob(fzn_node_notes_t *n, const uint8_t root[FZN_BLOB_HASH_LEN])
{
	int found;

	if (!n || !root)
		return 1;
	if (!named.read) {
		/* A TREE THAT WILL NOT READ KEEPS EVERYTHING: a text removed because
		 * its note could not be looked at is a text lost. So does no room to
		 * look, and a history that would not read. */
		named.keep_all = !named_read(n);
		named.read = 1;
		if (named.count > 1u)
			qsort(named.roots, named.count, FZN_BLOB_HASH_LEN, root_order);
	}
	found = named.keep_all
	        || (named.count
	            && bsearch(root, named.roots, named.count, FZN_BLOB_HASH_LEN, root_order));
	if (!named.collecting)
		named_drop();
	return found;
}

static int keep_named(void *ctx, const uint8_t *root)
{
	return fzn_node_notes_names_blob((fzn_node_notes_t *)ctx, root);
}

/* ---- history, sec 581 ------------------------------------------------ */

struct version {
	uint8_t row[FZN_PUBKEY_LEN];
	uint64_t ms;
};

struct versions {
	const uint8_t *id;
	struct version at[FZN_NOTES_HISTORY_MAX];
	size_t count;
};

static void take_version(void *ctx, const uint8_t row[FZN_PUBKEY_LEN], fzn_record_t record)
{
	struct versions *v = (struct versions *)ctx;

	if (v->count < FZN_NOTES_HISTORY_MAX
	    && memcmp(fzn_record_subject(record), v->id, FZN_TREE_ID_LEN) == 0) {
		memcpy(v->at[v->count].row, row, FZN_PUBKEY_LEN);
		v->at[v->count].ms = fzn_record_issued_ms(record);
		v->count++;
	}
}

static int by_time(const void *a, const void *b)
{
	const struct version *x = (const struct version *)a, *y = (const struct version *)b;

	if (x->ms != y->ms)
		return x->ms < y->ms ? -1 : 1;
	return memcmp(x->row, y->row, FZN_PUBKEY_LEN);
}

/* The note `id`'s earlier versions into `v`, oldest first. */
static fzn_notes_err_t load_versions(fzn_node_notes_t *n, const uint8_t id[FZN_TREE_ID_LEN],
                                     struct versions *v)
{
	fzn_notes_err_t err;

	memset(v, 0, sizeof(*v));
	v->id = id;
	err = fzn_notes_history_each(&n->store, take_version, v);
	if (err == FZN_NOTES_OK)
		qsort(v->at, v->count, sizeof(v->at[0]), by_time);
	return err;
}

/* THE I-TH EARLIER VERSION as both listings say it (sec 1973): `*issuer`
 * the key that wrote it, `*here` 1 with its text read into `note` -- both
 * this function's own until it is called again. 0 where it does not read,
 * which a listing passes over. */
static int version_at(fzn_node_notes_t *n, const struct versions *v, size_t i, const uint8_t **issuer, int *here,
                      fzn_note_t *note)
{
	static uint8_t bytes[FZN_RECORD_MAX_LEN];
	static fzn_tree_node_t node;
	fzn_record_t rec;
	fzn_note_meta_t meta;
	size_t len = 0;

	if (fzn_notes_history_get(&n->store, v->at[i].row, bytes, sizeof(bytes), &len) != FZN_NOTES_OK
	    || fzn_record_open(bytes, len, &rec) != FZN_RECORD_OK || fzn_tree_open(rec, &node) != FZN_TREE_OK)
		return 0;
	*issuer = fzn_record_issuer(rec);
	*here = read_note(n, &n->store, &node, &meta, note) == FZN_NOTES_OK;
	if (!*here)
		memset(note, 0, sizeof(*note));
	return 1;
}

/* `list history ID [FROM]`: `ok TOTAL FROM` and the note's earlier versions,
 * oldest first, each `MS,WRITER,here,TITLE` -- WRITER the first eight bytes
 * of its key in hex, the title escaped -- or `MS,WRITER,pending,` for one
 * whose text has not arrived. Paged as `list note` is. */
static size_t history_list(fzn_node_notes_t *n, const uint8_t *at, size_t left, char *reply,
                           size_t cap)
{
	static struct versions v;
	static char detail[FZN_REPLY_MAX];
	size_t limit = fzn_reply_ok_room(cap);
	uint8_t id[FZN_TREE_ID_LEN];
	const uint8_t *w;
	size_t w_len, from = 0, used, i;
	fzn_notes_err_t err;
	int k;

	if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || !parse_id(w, w_len, id))
		return say(reply, cap, FZN_REPLY_MALFORMED, "list history ID [FROM]");
	if (fzn_next_word_before_text(&at, &left, &w, &w_len))
		for (i = 0; i < w_len; i++) {
			if (w[i] < '0' || w[i] > '9' || from > FZN_NOTES_HISTORY_MAX)
				return say(reply, cap, FZN_REPLY_MALFORMED, "not an index");
			from = (from * 10u) + (size_t)(w[i] - '0');
		}
	err = load_versions(n, id, &v);
	if (err != FZN_NOTES_OK)
		return refuse(reply, cap, err);
	if (from > v.count)
		return say(reply, cap, FZN_REPLY_MALFORMED, "past the last version");
	k = snprintf(detail, sizeof(detail), "%zu %zu", v.count, from);
	if (k < 0 || (size_t)k >= limit)
		return 0;
	used = (size_t)k;
	for (i = from; i < v.count; i++) {
		char item[64u + 3u * FZN_NOTE_TITLE_MAX];
		const uint8_t *issuer;
		fzn_note_t note;
		size_t wrote = 0;
		int m, here;

		if (!version_at(n, &v, i, &issuer, &here, &note))
			continue;
		m = snprintf(item, sizeof(item), " %llu,%02x%02x%02x%02x%02x%02x%02x%02x,%s,",
		             (unsigned long long)v.at[i].ms, issuer[0], issuer[1], issuer[2], issuer[3], issuer[4],
		             issuer[5], issuer[6], issuer[7], here ? "here" : "pending");
		if (m < 0 || (size_t)m >= sizeof(item))
			break;
		if (here && escape(note.title, note.title_len, item + m, sizeof(item) - (size_t)m,
		                   &wrote)
		                    < note.title_len)
			break;
		if (used + (size_t)m + wrote >= limit)
			break;
		memcpy(detail + used, item, (size_t)m + wrote);
		used += (size_t)m + wrote;
	}
	return answer(reply, cap, FZN_REPLY_OK, detail, used);
}

/* `get history ID N [text [FROM] | items [FROM] | file PATH]`: the note's
 * Nth earlier version, counted from 0 as `list history` lists them,
 * answered as `get note` answers the current one. sec 583; items since sec
 * 604. */
static size_t history_get(fzn_node_notes_t *n, const uint8_t *at, size_t left, char *reply,
                          size_t cap)
{
	static struct versions v;
	static uint8_t bytes[FZN_RECORD_MAX_LEN];
	static const char USAGE[] = "get history ID N [text [FROM] | items [FROM] | file PATH]";
	uint8_t id[FZN_TREE_ID_LEN];
	const uint8_t *w;
	size_t w_len, nth = 0, len = 0, i;
	fzn_record_t rec;
	fzn_tree_node_t node;
	fzn_notes_err_t err;

	if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || !parse_id(w, w_len, id)
	    || !fzn_next_word_before_text(&at, &left, &w, &w_len))
		return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
	for (i = 0; i < w_len; i++) {
		if (w[i] < '0' || w[i] > '9' || nth > FZN_NOTES_HISTORY_MAX)
			return say(reply, cap, FZN_REPLY_MALFORMED, "not an index");
		nth = (nth * 10u) + (size_t)(w[i] - '0');
	}
	err = load_versions(n, id, &v);
	if (err != FZN_NOTES_OK)
		return refuse(reply, cap, err);
	if (nth >= v.count)
		return refuse(reply, cap, FZN_NOTES_ERR_ABSENT);
	err = fzn_notes_history_get(&n->store, v.at[nth].row, bytes, sizeof(bytes), &len);
	if (err != FZN_NOTES_OK)
		return refuse(reply, cap, err);
	if (fzn_record_open(bytes, len, &rec) != FZN_RECORD_OK
	    || fzn_tree_open(rec, &node) != FZN_TREE_OK)
		return refuse(reply, cap, FZN_NOTES_ERR_SHAPE);
	return answer_note(n, &n->store, id, &node, 1, at, left, reply, cap);
}

/* THE NUMBER A VIEW READS AGAIN BY, in text and in binary. THEIRS TOO, sec
 * 2195: a list a contact shared, or one they added to, was in this host's store
 * within a second and on no screen until this user's own notes moved. */
static uint64_t moved_stamp(const fzn_node_notes_t *n)
{
	return n->store.stamp ? n->store.stamp(n->store.stamp_ctx) + fzn_notes_received_moved() : 0u;
}

/* `remove text unused`: `ok REMOVED KEPT`. */
static size_t collect_texts(fzn_node_notes_t *n, const uint8_t *at, size_t left, char *reply,
                            size_t cap)
{
	char detail[48];
	size_t kept = 0, removed = 0;
	int k, collected;

	if (!is_word(at, left, "unused"))
		return say(reply, cap, FZN_REPLY_MALFORMED, "remove text unused");
	if (!n->collect)
		return say(reply, cap, FZN_REPLY_ERROR, "this node keeps no long texts");
	fzn_node_notes_history_refresh(n);
	fzn_node_notes_collecting(1);
	collected = n->collect(n->text_ctx, keep_named, n, &kept, &removed);
	fzn_node_notes_collecting(0);
	if (!collected)
		return say(reply, cap, FZN_REPLY_ERROR, "the texts would not all be looked at");
	k = snprintf(detail, sizeof(detail), "%zu %zu", removed, kept);
	return answer(reply, cap, FZN_REPLY_OK, detail, k > 0 ? (size_t)k : 0u);
}

/* ---- pushing texts, sec 448 ------------------------------------------------ */

#define TEXT_PUSH_HEAD (2u + FZN_BLOB_HASH_LEN + 8u)
/* One span's DATA at most: the shelf's largest is some 18 KiB, and a
 * request fuzznetd reassembles is at most 32 KiB (sec 447). */
#define TEXT_SPAN_MAX (24u * 1024u)
_Static_assert(FZN_NODE_NOTES_TEXT_REQUEST_MAX == TEXT_PUSH_HEAD + TEXT_SPAN_MAX,
               "notes: a text request is its head and a span");
#define TEXT_PUSHED_LEN 3u
#define TEXT_REFUSED 0u
#define TEXT_WANTED 1u
#define TEXT_WHOLE 2u

/* Whether a note in this node's own tree names the blob `root` at `length`:
 * a pushed text is taken only for a note this node holds, at its length. */
static int own_note_names(fzn_node_notes_t *n, const uint8_t *root, uint64_t length)
{
	size_t i;

	if (fzn_notes_view_load(&n->store, view) != FZN_NOTES_OK)
		return 0;
	for (i = 0; i < view->count; i++) {
		fzn_note_blob_ref_t ref;

		if (fzn_notes_ref_of(&view->nodes[i], &ref)
		    && memcmp(ref.root, root, FZN_BLOB_HASH_LEN) == 0 && ref.length == length)
			return 1;
	}
	return 0;
}

static int sender_admitted(const fzn_node_notes_t *n, const uint8_t *sender)
{
	size_t i;

	for (i = 0; sender && i < n->admitted_count; i++)
		if (memcmp(n->admitted[i].key, sender, FZN_PUBKEY_LEN) == 0)
			return 1;
	return 0;
}

/* THE SERVER OF A PUSHED TEXT: an offer (no data) is answered whole or
 * wanted; a span is placed. Refused unless the sender is admitted, a note
 * here names the text at that length, and this node has somewhere to put it. */
static size_t take_text(fzn_node_notes_t *n, const uint8_t *sender, const uint8_t *request,
                        size_t request_len, uint8_t *reply, size_t reply_cap)
{
	uint8_t outcome = TEXT_REFUSED;
	const uint8_t *root;
	uint64_t length;
	int complete = 0;
	situ_msg_t m;
	situ_view_t v;
	uint32_t wrote = 0;

	if (request_len < 2u || request[0] != FZN_CMD_NOTES
	    || request[1] != FZN_NOTES_SYNC_TEXT_PUSH || reply_cap < TEXT_PUSHED_LEN)
		return 0;
	if (request_len < TEXT_PUSH_HEAD || request_len > UINT32_MAX || !n->place
	    || !sender_admitted(n, sender))
		goto answer;
	/* READ AS THE SCHEMA SAYS, sec 1394; a push that does not parse is
	 * refused, as a short one always was. */
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_sync_wire_fzn_notes_sync_text_push_view(&m, 0u, (uint32_t)request_len, &v) != SITU_OK
	    || fzn_sync_wire_fzn_notes_sync_text_push_validate(v) != SITU_OK)
		goto answer;
	root = fzn_sync_wire_fzn_notes_sync_text_push_root_ptr(v);
	length = fzn_sync_wire_fzn_notes_sync_text_push_length_get(v);
	if (!own_note_names(n, root, length))
		goto answer;
	if (request_len == TEXT_PUSH_HEAD) {
		if (n->place(n->text_ctx, root, length, NULL, 0u, &complete))
			outcome = complete ? TEXT_WHOLE : TEXT_WANTED;
	} else if (n->place(n->text_ctx, root, length, request + TEXT_PUSH_HEAD,
	                    request_len - TEXT_PUSH_HEAD, &complete)) {
		outcome = complete ? TEXT_WHOLE : TEXT_WANTED;
	}
answer:
	if (fzn_sync_wire_fzn_notes_sync_text_pushed_build(reply, TEXT_PUSHED_LEN, FZN_CMD_NOTES,
	                                                   FZN_SYNC_WIRE_FZN_NOTES_SYNC_TYPE_TEXT_PUSHED, outcome, &wrote)
	    != SITU_OK)
		return 0;
	return TEXT_PUSHED_LEN;
}

/* ---- the texts pushed, as steps (sec 636) ---------------------------------- */

enum { TEXTS_OFFER = 1, TEXTS_SPAN = 2, TEXTS_DONE = 3 };

static int texts_end(fzn_node_notes_texting_t *x, int *done, int ok)
{
	x->phase = TEXTS_DONE;
	*done = 1;
	return ok;
}

/* WHAT ONE PEER HOLDS WHOLE by its own word, sec 1877: each text by the first eight bytes of
 * its root, which is a hash, in an open table half empty at the least; 0 is no entry. Two
 * roots alike there is one text offered a day late. */
struct fzn_node_notes_whole {
	uint8_t peer[FZN_PUBKEY_LEN];
	uint64_t since_ms;
	uint64_t *at;
	size_t room, used;
};

static uint64_t whole_mark(const uint8_t root[FZN_BLOB_HASH_LEN])
{
	const uint64_t mark = fzn_get_be64(root);

	return mark ? mark : 1u;
}

static size_t whole_slot(const uint64_t *at, size_t room, uint64_t mark)
{
	size_t i = (size_t)(mark % room);

	while (at[i] && at[i] != mark)
		i = (i + 1u) % room;
	return i;
}

static int whole_there(const struct fzn_node_notes_whole *w, const uint8_t root[FZN_BLOB_HASH_LEN])
{
	const uint64_t mark = whole_mark(root);

	return w && w->room && w->at[whole_slot(w->at, w->room, mark)] == mark;
}

/* NOT KEPT where there is no memory for it: the text is offered again, as every one was. */
static void whole_said(struct fzn_node_notes_whole *w, const uint8_t root[FZN_BLOB_HASH_LEN])
{
	const uint64_t mark = whole_mark(root);
	size_t i;

	if (!w)
		return;
	if (2u * (w->used + 1u) > w->room) {
		const size_t room = w->room ? 2u * w->room : 64u;
		uint64_t *const at = calloc(room, sizeof(*at));

		if (!at)
			return;
		for (i = 0; i < w->room; i++)
			if (w->at[i])
				at[whole_slot(at, room, w->at[i])] = w->at[i];
		free(w->at);
		w->at = at;
		w->room = room;
	}
	i = whole_slot(w->at, w->room, mark);
	w->used += !w->at[i];
	w->at[i] = mark;
}

/* THE PEER'S, made if it has none, and empty where what it said is a day old. */
static struct fzn_node_notes_whole *whole_of(fzn_node_notes_t *n, const uint8_t *peer)
{
	const uint64_t now = n->now_ms ? n->now_ms() : 0u;
	struct fzn_node_notes_whole **more, *w;
	size_t i;

	if (!peer || !now)
		return NULL;
	for (i = 0; i < n->whole_count && memcmp(n->whole[i]->peer, peer, FZN_PUBKEY_LEN) != 0; i++)
		;
	if (i == n->whole_count) {
		if (!(more = realloc(n->whole, (i + 1u) * sizeof(*more))))
			return NULL;
		n->whole = more;
		if (!(w = calloc(1u, sizeof(*w))))
			return NULL;
		memcpy(w->peer, peer, FZN_PUBKEY_LEN);
		w->since_ms = now;
		n->whole[n->whole_count++] = w;
	}
	w = n->whole[i];
	if (now < w->since_ms || now - w->since_ms >= FZN_NODE_NOTES_WHOLE_MS) {
		free(w->at);
		w->at = NULL;
		w->room = w->used = 0;
		w->since_ms = now;
	}
	return w;
}

void fzn_node_notes_free(fzn_node_notes_t *notes)
{
	size_t i;

	if (!notes)
		return;
	for (i = 0; i < notes->whole_count; i++) {
		free(notes->whole[i]->at);
		free(notes->whole[i]);
	}
	free(notes->whole);
	notes->whole = NULL;
	notes->whole_count = 0;
	free(notes->admitted);
	notes->admitted = NULL;
	notes->admitted_count = notes->admitted_room = notes->base_count = 0;
	for (i = 0; i < notes->n_outgrown; i++)
		free(notes->outgrown[i]);
	notes->n_outgrown = 0;
	for (i = 0; i < notes->asked_count; i++)
		free(notes->asked[i]);
	free(notes->asked);
	notes->asked = NULL;
	notes->asked_count = 0;
	notes->asked_read = 0;
	free(notes->pulls);
	notes->pulls = NULL;
	notes->pull_count = 0;
	notes->author.issuer = NULL;
	memset(&notes->author.policy, 0, sizeof(notes->author.policy));
}

/* THE NEXT TEXT HELD WHOLE HERE, offered; or the end. ONLY A TEXT HELD WHOLE
 * HERE is offered: a part has no proofs. */
static int texts_next_offer(fzn_node_notes_texting_t *x, uint8_t *request, size_t *request_len,
                            int *done)
{
	for (; x->at < x->n_roots; x->at++) {
		int whole_here = 0;

		if (!x->n->place(x->n->text_ctx, x->roots[x->at], x->lengths[x->at], NULL, 0u,
		                 &whole_here)
		    || !whole_here)
			continue;
		x->tally.offered++;
		/* THE OFFER BUILT, sec 1394: its head stays for the spans after. */
		{
			uint32_t wrote = 0;

			(void)fzn_sync_wire_fzn_notes_sync_text_push_build(request, TEXT_PUSH_HEAD, FZN_CMD_NOTES,
			                                                   FZN_SYNC_WIRE_FZN_NOTES_SYNC_TYPE_TEXT_PUSH,
			                                                   x->roots[x->at], x->lengths[x->at], NULL, 0u,
			                                                   &wrote);
		}
		*request_len = TEXT_PUSH_HEAD;
		x->phase = TEXTS_OFFER;
		return 1;
	}
	return texts_end(x, done, 1);
}

/* THE NEXT SPAN of the text at `x->at`, until the peer has it whole, at
 * most one span a leaf: every span places at least one leaf or ends it. */
static int texts_next_span(fzn_node_notes_texting_t *x, uint8_t *request, size_t *request_len,
                           int *done)
{
	size_t data_len = 0;

	if (x->first < x->lengths[x->at] + 1u
	    && x->n->span(x->n->text_ctx, x->roots[x->at], x->first, request + TEXT_PUSH_HEAD,
	                  FZN_NODE_NOTES_TEXT_REQUEST_MAX - TEXT_PUSH_HEAD, &data_len, &x->count)
	    && x->count != 0u) {
		*request_len = TEXT_PUSH_HEAD + data_len;
		x->phase = TEXTS_SPAN;
		return 1;
	}
	x->at++;
	return texts_next_offer(x, request, request_len, done);
}

int fzn_node_notes_push_texts_begin(fzn_node_notes_texting_t *x, fzn_node_notes_t *n, const uint8_t *peer,
                                    uint8_t *request, size_t cap, size_t *request_len, int *done)
{
	size_t i, j;

	if (!x || !n || !request || cap < FZN_NODE_NOTES_TEXT_REQUEST_MAX || !request_len || !done)
		return 0;
	memset(&x->tally, 0, sizeof(x->tally));
	x->n = n;
	x->n_roots = x->at = 0;
	x->whole = NULL;
	*done = 0;
	if (!n->place || !n->span || fzn_notes_view_load(&n->store, view) != FZN_NOTES_OK)
		return texts_end(x, done, 1);
	x->whole = whole_of(n, peer);
	/* EVERY TEXT A NOTE HERE NAMES and the peer has not said it holds, each once. */
	for (i = 0; i < view->count && x->n_roots < FZN_NOTES_MAX; i++) {
		fzn_note_blob_ref_t ref;
		int seen = 0;

		if (!fzn_notes_ref_of(&view->nodes[i], &ref) || whole_there(x->whole, ref.root))
			continue;
		for (j = 0; j < x->n_roots && !seen; j++)
			seen = memcmp(x->roots[j], ref.root, FZN_BLOB_HASH_LEN) == 0;
		if (seen)
			continue;
		memcpy(x->roots[x->n_roots], ref.root, FZN_BLOB_HASH_LEN);
		x->lengths[x->n_roots++] = ref.length;
	}
	return texts_next_offer(x, request, request_len, done);
}

int fzn_node_notes_push_texts_step(fzn_node_notes_texting_t *x, const uint8_t *reply,
                                   size_t reply_len, uint8_t *request, size_t cap,
                                   size_t *request_len, int *done)
{
	uint8_t outcome;
	situ_msg_t m;
	situ_view_t v;

	if (!x || (x->phase != TEXTS_OFFER && x->phase != TEXTS_SPAN) || !request
	    || cap < FZN_NODE_NOTES_TEXT_REQUEST_MAX || !request_len || !done)
		return 0;
	*done = 0;
	/* READ AS THE SCHEMA SAYS, sec 1394: an outcome 0 to 2. */
	if (!reply || reply_len != TEXT_PUSHED_LEN)
		return texts_end(x, done, 0);
	situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
	if (fzn_sync_wire_fzn_notes_sync_text_pushed_view(&m, 0u, &v) != SITU_OK
	    || fzn_sync_wire_fzn_notes_sync_text_pushed_validate(v) != SITU_OK)
		return texts_end(x, done, 0);
	outcome = fzn_sync_wire_fzn_notes_sync_text_pushed_outcome_get(v);
	if (x->phase == TEXTS_SPAN) {
		x->tally.spans++;
		if (outcome == TEXT_REFUSED) {
			x->tally.refused++;
			x->at++;
			return texts_next_offer(x, request, request_len, done);
		}
		x->first += x->count;
		if (outcome != TEXT_WANTED) {
			whole_said(x->whole, x->roots[x->at]);
			x->at++;
			return texts_next_offer(x, request, request_len, done);
		}
		return texts_next_span(x, request, request_len, done);
	}
	if (outcome == TEXT_REFUSED) {
		x->tally.refused++;
		x->at++;
		return texts_next_offer(x, request, request_len, done);
	}
	if (outcome == TEXT_WHOLE) {
		whole_said(x->whole, x->roots[x->at]);
		x->at++;
		return texts_next_offer(x, request, request_len, done);
	}
	x->tally.pushed++;
	x->first = 0;
	return texts_next_span(x, request, request_len, done);
}

int fzn_node_notes_push_texts(fzn_node_notes_t *n, const uint8_t *peer, fzn_notes_sync_ask_t ask, void *ask_ctx,
                              fzn_node_notes_text_tally_t *tally)
{
	static fzn_node_notes_texting_t x;
	static uint8_t request[FZN_NODE_NOTES_TEXT_REQUEST_MAX];
	uint8_t reply[TEXT_PUSHED_LEN + 1u];
	size_t request_len = 0, reply_len;
	int ok, done = 0, answered;

	if (!n || !ask || !tally)
		return 0;
	memset(tally, 0, sizeof(*tally));
	ok = fzn_node_notes_push_texts_begin(&x, n, peer, request, sizeof(request), &request_len, &done);
	while (ok && !done) {
		/* Asked first, apart from the step: see `record/exchange.c`. */
		reply_len = 0;
		answered = ask(ask_ctx, request, request_len, reply, sizeof(reply), &reply_len);
		ok = fzn_node_notes_push_texts_step(&x, answered ? reply : NULL, reply_len, request,
		                                    sizeof(request), &request_len, &done);
	}
	*tally = x.tally;
	return ok;
}

/* ---- checklists, sec 442 ------------------------------------------------- */

static uint8_t items_buf[FZN_NOTE_TEXT_MAX];
static uint8_t fresh_buf[FZN_NOTE_TEXT_MAX];

/* A checklist's items: its payload's text, copied out of `payload_buf` so
 * an item rewritten can be read from while the next payload is built. */
static fzn_notes_err_t list_items(const fzn_note_t *note, uint8_t *out, size_t cap, size_t *len)
{
	*len = 0;
	if (note->text_len > cap)
		return FZN_NOTES_ERR_SHAPE;
	if (note->text_len)
		memcpy(out, note->text, note->text_len);
	*len = note->text_len;
	return FZN_NOTES_OK;
}

/* What is kept here of another's list laid over it, and the asking (sec 2195). */
static const uint8_t *items_over(fzn_node_notes_t *n, const uint8_t sharer[FZN_PUBKEY_LEN], const uint8_t id[FZN_TREE_ID_LEN],
                                 const uint8_t *items, size_t *len);
static size_t shared_item(fzn_node_notes_t *n, const uint8_t id[FZN_TREE_ID_LEN], uint8_t what, size_t which,
                          const uint8_t *text, size_t text_len, char *reply, size_t cap);
/* WHOSE TREE `store` IS, or NULL for this node's own. */
static const uint8_t *sharer_of(const fzn_node_notes_t *n, const fzn_notes_store_t *store);

/* The next item of `len` bytes of items, as a list note's text holds them. */
static fzn_note_err_t next_item(const uint8_t *bytes, size_t len, size_t *cursor,
                                fzn_note_item_t *item)
{
	fzn_note_t held;

	memset(&held, 0, sizeof(held));
	held.text = bytes;
	held.text_len = len;
	return fzn_note_item_next(&held, cursor, item);
}

/* The checklist `id` in `store` -- or, given, `version`, an earlier version
 * of it (sec 604) -- with its items in `items_buf`. 0 when it
 * opened, else the reply saying why. */
static size_t open_list(fzn_node_notes_t *n, const fzn_notes_store_t *store,
                        const uint8_t id[FZN_TREE_ID_LEN], const fzn_tree_node_t *version,
                        fzn_note_t *note, size_t *items_len, char *reply, size_t cap)
{
	const fzn_tree_node_t *node = version;
	fzn_note_meta_t meta;
	size_t idx = 0;
	fzn_notes_err_t err;

	if (!node) {
		err = fzn_notes_view_load(store, view);
		if (err != FZN_NOTES_OK)
			return refuse(reply, cap, err);
		node = find(n, id, &idx);
	}
	if (!node)
		return refuse(reply, cap, FZN_NOTES_ERR_ABSENT);
	if (node->content_type != FZN_NOTE_TYPE_LIST)
		return say(reply, cap, FZN_REPLY_ERROR, "not a checklist");
	err = read_note(n, store, node, &meta, note);
	if (err == FZN_NOTES_ERR_PENDING)
		return say(reply, cap, FZN_REPLY_ERROR, "the items are not here yet");
	if (err == FZN_NOTES_OK)
		err = list_items(note, items_buf, sizeof(items_buf), items_len);
	if (err != FZN_NOTES_OK)
		return refuse(reply, cap, err);
	return 0;
}

/* `get note ID items [FROM]`, and `get history ID N items [FROM]` with
 * `version`: `ok TOTAL FROM FLAGS,TEXT ...`, a page at a time, each text
 * escaped so an item stays one field. */
static size_t get_items(fzn_node_notes_t *n, const fzn_notes_store_t *store,
                        const uint8_t id[FZN_TREE_ID_LEN], const fzn_tree_node_t *version,
                        const uint8_t *at, size_t left, char *reply, size_t cap)
{
	static char detail[FZN_REPLY_MAX];
	size_t limit = fzn_reply_ok_room(cap);
	size_t items_len = 0, cursor = 0, total = 0, from = 0, i, used, r;
	const uint8_t *w;
	size_t w_len;
	fzn_note_item_t item;
	fzn_note_t note;
	int k;

	if (fzn_next_word_before_text(&at, &left, &w, &w_len))
		for (i = 0; i < w_len; i++) {
			if (w[i] < '0' || w[i] > '9' || from > FZN_NOTE_TEXT_MAX)
				return say(reply, cap, FZN_REPLY_MALFORMED, "not an index");
			from = (from * 10u) + (size_t)(w[i] - '0');
		}
	r = open_list(n, store, id, version, &note, &items_len, reply, cap);
	if (r)
		return r;
	if (!version && sharer_of(n, store)) {
		const uint8_t *const over = items_over(n, sharer_of(n, store), id, items_buf, &items_len);

		if (over != items_buf)
			memcpy(items_buf, over, items_len);
	}
	while (next_item(items_buf, items_len, &cursor, &item) == FZN_NOTE_OK)
		total++;
	if (from > total)
		return say(reply, cap, FZN_REPLY_MALFORMED, "past the last item");
	k = snprintf(detail, sizeof(detail), "%zu %zu", total, from);
	if (k < 0 || (size_t)k >= limit)
		return 0;
	used = (size_t)k;
	cursor = 0;
	for (i = 0; next_item(items_buf, items_len, &cursor, &item) == FZN_NOTE_OK; i++) {
		size_t wrote = 0;
		char head[8];
		int m;

		if (i < from)
			continue;
		m = snprintf(head, sizeof(head), " %u,", (unsigned)item.flags);
		if (m < 0 || limit - used < (size_t)m + 1u)
			break;
		/* AN ITEM WHOLE OR NOT AT ALL: the page ends where the next one
		 * does not fit, and the caller asks from there. */
		if (escape(item.text, item.text_len, detail + used + (size_t)m,
		           limit - used - (size_t)m, &wrote)
		    < item.text_len)
			break;
		memcpy(detail + used, head, (size_t)m);
		used += (size_t)m + wrote;
	}
	return answer(reply, cap, FZN_REPLY_OK, detail, used);
}

/* Rewrite the checklist `id`'s items: every item as it was, except item
 * `which` -- changed to `flags` and `text`, or left out when `drop` -- and
 * a new one at the end when `which` is the count. */
static size_t rewrite_items(fzn_node_notes_t *n, const uint8_t id[FZN_TREE_ID_LEN], size_t which,
                            int drop, int set_flags, uint8_t flags, const uint8_t *text,
                            size_t text_len, char *reply, size_t cap)
{
	size_t items_len = 0, cursor = 0, used = 0, i, r;
	fzn_note_item_t item;
	fzn_note_t note;
	int found = 0;

	r = open_list(n, &n->store, id, NULL, &note, &items_len, reply, cap);
	if (r)
		return r;
	for (i = 0; next_item(items_buf, items_len, &cursor, &item) == FZN_NOTE_OK; i++) {
		uint8_t f = item.flags;
		const uint8_t *t = item.text;
		size_t t_len = item.text_len;

		if (i == which) {
			found = 1;
			if (drop)
				continue;
			if (set_flags)
				f = flags;
			if (text) {
				t = text;
				t_len = text_len;
			}
		}
		if (fzn_note_item_put(fresh_buf, sizeof(fresh_buf), &used, f, t, t_len) != FZN_NOTE_OK)
			return say(reply, cap, FZN_REPLY_ERROR, "past what a note can hold");
	}
	if (!found) {
		/* ONE PAST THE LAST IS AN APPEND; anything further is no item. */
		if (which != i || drop || !text)
			return say(reply, cap, FZN_REPLY_ERROR, "no such item");
		if (fzn_note_item_put(fresh_buf, sizeof(fresh_buf), &used, flags, text, text_len)
		    != FZN_NOTE_OK)
			return say(reply, cap, FZN_REPLY_ERROR, "past what a note can hold");
	}
	return set_text(n, id, fresh_buf, used, reply, cap);
}

/* ---- a list changed on two devices apart, joined, sec 2195 -----------------------------
 *
 * TICKED IN THE SHOP WHILE AN ITEM WAS ADDED AT HOME: two versions, each with half of what
 * was done, and a person asked to choose one. Where both were written over one version
 * held here, what each changed in it is known, so the list is written once more with all
 * of it. BY ONE DEVICE, the one whose key is the greatest among those that wrote the
 * versions: two joining at once would be two versions again. Left to the person where
 * anything but the items differs, or one took out an item the other ticked. */
#define JOIN_CLAIMS 4u
#define JOIN_VERSIONS 256u

struct join_version {
	uint8_t record[FZN_RECORD_MAX_LEN];
	uint8_t name[FZN_NOTE_BASE_LEN];
	fzn_tree_node_t node;
	fzn_note_meta_t meta;
	const uint8_t *writer;
	uint64_t seq;
};

struct join {
	fzn_node_notes_t *n;
	const uint8_t *id;
	struct join_version *at;
	size_t count, room;
};

static void join_take(struct join *j, const uint8_t *bytes, size_t len)
{
	struct join_version *v;
	uint8_t hash[FZN_PUBKEY_LEN];
	fzn_record_t rec;

	if (j->count == j->room || len > sizeof(v->record))
		return;
	v = &j->at[j->count];
	memcpy(v->record, bytes, len);
	if (fzn_record_open(v->record, len, &rec) != FZN_RECORD_OK || fzn_record_kind(rec) != FZN_NOTE_KIND
	    || fzn_tree_open(rec, &v->node) != FZN_TREE_OK
	    || fzn_note_meta_open(v->node.content_type, v->node.content, v->node.content_len, &v->meta) != FZN_NOTE_OK
	    || !j->n->store.hash->hash(j->n->store.hash->ctx, hash, sizeof(hash), v->record, len))
		return;
	memcpy(v->name, hash, sizeof(v->name));
	v->writer = fzn_record_issuer(rec);
	v->seq = fzn_record_seq(rec);
	j->count++;
}

static void join_past(void *ctx, const uint8_t row[FZN_PUBKEY_LEN], fzn_record_t record)
{
	struct join *j = ctx;
	static uint8_t bytes[FZN_RECORD_MAX_LEN];
	size_t len = 0;

	if (memcmp(fzn_record_subject(record), j->id, FZN_TREE_ID_LEN) == 0
	    && fzn_notes_history_get(&j->n->store, row, bytes, sizeof(bytes), &len) == FZN_NOTES_OK)
		join_take(j, bytes, len);
}

/* WHETHER `of` WAS WRITTEN OVER `v`: it names it, or one writer wrote both. */
static int join_over(const struct join_version *of, const struct join_version *v)
{
	size_t i;

	if (memcmp(of->writer, v->writer, FZN_PUBKEY_LEN) == 0)
		return of->seq > v->seq;
	for (i = 0; i < of->meta.base_count; i++)
		if (memcmp(of->meta.bases[i], v->name, FZN_NOTE_BASE_LEN) == 0)
			return 1;
	return 0;
}

/* THE NEWEST VERSION all of the first `claims` were written over, or `count` for none, or
 * for two of which neither was written over the other. */
static size_t join_base(const struct join *j, size_t claims)
{
	static uint8_t under[JOIN_CLAIMS][JOIN_VERSIONS + JOIN_CLAIMS];
	size_t c, i, k, found = j->count, tops = 0;
	int more;

	memset(under, 0, sizeof(under));
	for (c = 0; c < claims; c++) {
		under[c][c] = 1u;
		do {
			more = 0;
			for (i = 0; i < j->count; i++)
				for (k = 0; k < j->count && !under[c][i]; k++)
					if (under[c][k] && join_over(&j->at[k], &j->at[i]))
						more = under[c][i] = 1u;
		} while (more);
	}
	for (i = claims; i < j->count; i++) {
		for (c = 0; c < claims && under[c][i]; c++)
			;
		if (c < claims)
			continue;
		for (k = claims; k < j->count; k++) {
			for (c = 0; c < claims && under[c][k]; c++)
				;
			if (c == claims && k != i && join_over(&j->at[k], &j->at[i]))
				break;
		}
		if (k < j->count)
			continue;
		found = i;
		tops++;
	}
	return tops == 1u ? found : j->count;
}

struct join_text {
	uint8_t *items;
	size_t len;
};

/* THE `nth` ITEM CALLED `words`: 1 with its flags. */
static int join_item(const struct join_text *t, const uint8_t *words, size_t words_len, size_t nth, uint8_t *flags)
{
	fzn_note_item_t item;
	size_t cursor = 0;

	while (next_item(t->items, t->len, &cursor, &item) == FZN_NOTE_OK)
		if (item.text_len == words_len && !memcmp(item.text, words, words_len) && !nth--) {
			*flags = item.flags;
			return 1;
		}
	return 0;
}

/* HOW MANY ITEMS BEFORE `at` ARE CALLED `words`. */
static size_t join_nth(const struct join_text *t, size_t at, const uint8_t *words, size_t words_len)
{
	fzn_note_item_t item;
	size_t cursor = 0, n = 0;

	while (cursor < at && next_item(t->items, t->len, &cursor, &item) == FZN_NOTE_OK)
		if (cursor <= at && item.text_len == words_len && !memcmp(item.text, words, words_len))
			n++;
	return n;
}

/* `t[0]` to `t[claims - 1]`, each made from `t[claims]`, as one, into `fresh_buf`: 0 where
 * they do not go together. */
static int join_items(const struct join_text *t, size_t claims, size_t *used)
{
	const struct join_text *const base = &t[claims];
	fzn_note_item_t item;
	size_t c, k, at, cursor;

	*used = 0;
	/* WHAT ONE TOOK OUT AND ANOTHER TICKED is nobody's to decide here. */
	for (cursor = at = 0; next_item(base->items, base->len, &cursor, &item) == FZN_NOTE_OK; at = cursor) {
		const size_t nth = join_nth(base, at, item.text, item.text_len);
		uint8_t flags = 0;
		int gone = 0, moved = 0;

		for (c = 0; c < claims; c++) {
			if (!join_item(&t[c], item.text, item.text_len, nth, &flags))
				gone = 1;
			else if (flags != item.flags)
				moved = 1;
		}
		if (gone && moved)
			return 0;
	}
	for (c = 0; c < claims; c++)
		for (cursor = at = 0; next_item(t[c].items, t[c].len, &cursor, &item) == FZN_NOTE_OK; at = cursor) {
			const size_t nth = join_nth(&t[c], at, item.text, item.text_len);
			uint8_t was = 0, flags = 0, now_is = item.flags;
			const int old = join_item(base, item.text, item.text_len, nth, &was);
			int skip = 0;

			for (k = 0; k < claims; k++) {
				const int has = join_item(&t[k], item.text, item.text_len, nth, &flags);

				if (k == c)
					continue;
				/* OF THE BASE, and out of one of them; or put down
				 * already from one before. */
				if ((old && !has) || (has && k < c))
					skip = 1;
				if (has && (old ? flags != was : flags != 0u))
					now_is = flags;
			}
			if (!skip
			    && fzn_note_item_put(fresh_buf, sizeof(fresh_buf), used, now_is, item.text, item.text_len) != FZN_NOTE_OK)
				return 0;
		}
	return 1;
}

static int same_bytes(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len)
{
	return a_len == b_len && (!a_len || !memcmp(a, b, a_len));
}

/* THE LIST `id`'s versions made one. 1 where it was written. */
static int join_list(fzn_node_notes_t *n, const uint8_t id[FZN_TREE_ID_LEN])
{
	static char said[64];
	static uint8_t bytes[FZN_RECORD_MAX_LEN], first[FZN_NOTE_TITLE_MAX + FZN_NOTE_LABELS_MAX];
	uint8_t writers[JOIN_CLAIMS][FZN_PUBKEY_LEN];
	struct join_text t[JOIN_CLAIMS + 1u];
	struct join j;
	size_t claims = 0, i, base, used = 0, title_len = 0, labels_len = 0;
	int ok = 1, greatest = 1, mine = 0;
	fzn_note_meta_t meta;
	fzn_note_t note;

	memset(t, 0, sizeof(t));
	memset(&j, 0, sizeof(j));
	j.n = n;
	j.id = id;
	j.room = JOIN_VERSIONS + JOIN_CLAIMS;
	/* THE VERSIONS SHOWN, first; and is it for this host to do? */
	for (i = 0; i < view->count; i++) {
		const int cmp = memcmp(view->writers[i], n->author.issuer, FZN_PUBKEY_LEN);

		if (memcmp(view->nodes[i].id, id, FZN_TREE_ID_LEN) != 0)
			continue;
		if (claims == JOIN_CLAIMS || view->nodes[i].content_type != FZN_NOTE_TYPE_LIST)
			return 0;
		memcpy(writers[claims++], view->writers[i], FZN_PUBKEY_LEN);
		greatest &= cmp <= 0;
		mine |= cmp == 0;
	}
	if (claims < 2u || !greatest || !mine || !(j.at = calloc(j.room, sizeof(*j.at))))
		return 0;
	for (i = 0; i < claims; i++) {
		size_t len = 0;

		if (fzn_notes_get(&n->store, id, writers[i], bytes, sizeof(bytes), &len) == FZN_NOTES_OK)
			join_take(&j, bytes, len);
	}
	ok = j.count == claims;
	/* THEN WHAT THEY WERE WRITTEN OVER: another writer's claim not shown, and the
	 * versions kept. */
	for (i = 0; ok && i < n->author.policy.admitted_count; i++) {
		const uint8_t *const who = n->author.policy.admitted[i].key;
		size_t len = 0, k;

		for (k = 0; k < claims && memcmp(j.at[k].writer, who, FZN_PUBKEY_LEN) != 0; k++)
			;
		if (k == claims && fzn_notes_get(&n->store, id, who, bytes, sizeof(bytes), &len) == FZN_NOTES_OK)
			join_take(&j, bytes, len);
	}
	ok = ok && fzn_notes_history_each(&n->store, join_past, &j) == FZN_NOTES_OK;
	base = ok ? join_base(&j, claims) : j.count;
	ok = ok && base < j.count && j.at[base].node.content_type == FZN_NOTE_TYPE_LIST;
	for (i = 0; ok && i <= claims; i++) {
		const struct join_version *const v = &j.at[i < claims ? i : base];

		ok = read_note(n, &n->store, &v->node, &meta, &note) == FZN_NOTES_OK && (t[i].items = malloc(note.text_len + 1u)) != NULL;
		if (!ok)
			break;
		if (note.text_len)
			memcpy(t[i].items, note.text, note.text_len);
		t[i].len = note.text_len;
		/* ANYTHING ELSE CHANGED in one of them is for the person. */
		if (!i) {
			title_len = note.title_len;
			labels_len = note.labels_len;
			if (title_len + labels_len > sizeof(first))
				ok = 0;
			if (ok && title_len)
				memcpy(first, note.title, title_len);
			if (ok && labels_len)
				memcpy(first + title_len, note.labels, labels_len);
		} else if (i < claims) {
			ok = same_bytes(first, title_len, note.title, note.title_len)
			     && same_bytes(first + title_len, labels_len, note.labels, note.labels_len)
			     && meta.flags == j.at[0].meta.flags && meta.colour == j.at[0].meta.colour
			     && !memcmp(v->node.parent, j.at[0].node.parent, FZN_TREE_ID_LEN);
		}
	}
	ok = ok && !(j.at[0].meta.flags & FZN_NOTE_FLAG_TRASHED) && join_items(t, claims, &used);
	if (ok)
		ok = set_text(n, id, fresh_buf, used, said, sizeof(said)) >= 2u && !memcmp(said, "ok", 2u);
	for (i = 0; i <= claims; i++)
		free(t[i].items);
	free(j.at);
	return ok;
}

size_t fzn_node_notes_lists_joined(fzn_node_notes_t *n)
{
	uint8_t (*ids)[FZN_TREE_ID_LEN];
	size_t i, count, done = 0;
	uint64_t stamp;

	if (!n || !n->store.ops || !n->store.stamp)
		return 0;
	/* ONCE A CHANGE HAS SETTLED: thousands arriving are looked at when they are in. */
	stamp = n->store.stamp(n->store.stamp_ctx);
	if (stamp != n->join_seen) {
		n->join_seen = stamp;
		return 0;
	}
	if (stamp == n->join_done)
		return 0;
	n->join_done = stamp;
	if (fzn_notes_view_load(&n->store, view) != FZN_NOTES_OK)
		return 0;
	(void)is_disputed(n->author.issuer);
	count = disputed.n;
	if (!count || !(ids = malloc(count * sizeof(*ids))))
		return 0;
	memcpy(ids, disputed.ids, count * sizeof(*ids));
	for (i = 0; i < count; i++)
		if (fzn_notes_view_load(&n->store, view) == FZN_NOTES_OK && join_list(n, ids[i]))
			done++;
	free(ids);
	if (done)
		n->fresh = 1;
	return done;
}

static int parse_index(const uint8_t *w, size_t w_len, size_t *out)
{
	size_t i, v = 0;

	if (w_len == 0u || w_len > 6u)
		return 0;
	for (i = 0; i < w_len; i++) {
		if (w[i] < '0' || w[i] > '9')
			return 0;
		v = (v * 10u) + (size_t)(w[i] - '0');
	}
	*out = v;
	return 1;
}

/* `set note ID item N check|uncheck|text TEXT`. */
static size_t set_item(fzn_node_notes_t *n, const uint8_t id[FZN_TREE_ID_LEN], const uint8_t *at,
                       size_t left, char *reply, size_t cap)
{
	const uint8_t *w, *how;
	size_t w_len, how_len, which = 0, r;
	static const char USAGE[] = "set note ID item N check|uncheck|text TEXT";

	if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || !parse_index(w, w_len, &which)
	    || !fzn_next_word_before_text(&at, &left, &how, &how_len))
		return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
	r = shared_item(n, id, is_word(how, how_len, "check") ? 2u : is_word(how, how_len, "uncheck") ? 3u : 0u, which, NULL, 0u,
	                reply, cap);
	if (r)
		return r;
	if (is_word(how, how_len, "check") || is_word(how, how_len, "uncheck"))
		return rewrite_items(n, id, which, 0, 1,
		                     is_word(how, how_len, "check") ? FZN_NOTE_ITEM_FLAG_CHECKED : 0u,
		                     NULL, 0u, reply, cap);
	if (is_word(how, how_len, "text") && left)
		return rewrite_items(n, id, which, 0, 0, 0u, at, left, reply, cap);
	return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
}

/* `add item ID TEXT` appends; `remove item ID N` removes. */
static size_t change_item(fzn_node_notes_t *n, int add, const uint8_t *at, size_t left,
                          char *reply, size_t cap)
{
	uint8_t id[FZN_TREE_ID_LEN];
	const uint8_t *w;
	size_t w_len, which = 0, items_len = 0, cursor = 0, count = 0, r;
	fzn_note_item_t item;
	fzn_note_t note;

	r = no_content_store(n, reply, cap);
	if (r)
		return r;
	if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || !parse_id(w, w_len, id) || fzn_tree_is_root(id))
		return say(reply, cap, FZN_REPLY_MALFORMED,
		           add ? "add item ID TEXT" : "remove item ID N");
	if (!add) {
		if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || !parse_index(w, w_len, &which))
			return say(reply, cap, FZN_REPLY_MALFORMED, "remove item ID N");
		r = shared_item(n, id, 0u, which, NULL, 0u, reply, cap);
		return r ? r : rewrite_items(n, id, which, 1, 0, 0u, NULL, 0u, reply, cap);
	}
	if (!left)
		return say(reply, cap, FZN_REPLY_MALFORMED, "add item ID TEXT");
	r = shared_item(n, id, 1u, 0u, at, left, reply, cap);
	if (r)
		return r;
	r = open_list(n, &n->store, id, NULL, &note, &items_len, reply, cap);
	if (r)
		return r;
	while (next_item(items_buf, items_len, &cursor, &item) == FZN_NOTE_OK)
		count++;
	return rewrite_items(n, id, count, 0, 1, 0u, at, left, reply, cap);
}

/* ---- remove note trash --------------------------------------------------- */

/* HEARD FROM LATELY: pulled from this node within a month, by its time
 * clamped to the clock (sec 470). A node that never pulled from this one --
 * one this node pulls from -- has answered by now if it answers at all,
 * since this side drives that conversation each round. A time that will
 * not read keeps the pin, the side that keeps data. */
static int partner_heard(void *ctx, const uint8_t host[FZN_PUBKEY_LEN], uint64_t now_ms)
{
	fzn_node_notes_t *n = ctx;
	uint64_t seen = 0;
	fzn_notes_err_t err = fzn_notes_partner_seen_clamped(&n->store, host, now_ms, &seen);

	if (err == FZN_NOTES_ERR_ABSENT)
		return 0;
	if (err != FZN_NOTES_OK)
		return 1;
	return now_ms <= seen || now_ms - seen <= FZN_NODE_NOTES_PARTNER_AGE_MS;
}

int fzn_node_notes_release_purges(fzn_node_notes_t *n, size_t *released, size_t *finished)
{
	if (!n || !released || !finished)
		return 0;
	return fzn_notes_purge_release(&n->store, now(n), FZN_NODE_NOTES_PARTNER_AGE_MS,
	                               partner_heard, n, released, finished)
	       == FZN_NOTES_OK;
}

static size_t empty_trash(fzn_node_notes_t *n, char *reply, size_t cap)
{
	/* GROWN TO THE ESTATE, sec 2088: every partner and every pull. */
	static uint8_t (*partners)[FZN_PUBKEY_LEN];
	static size_t partners_room;
	static fzn_notes_writer_t *asked;
	static size_t asked_room;
	size_t queued = 0, pending = 0, i, n_partners = 0, n_asked = 0;
	char detail[48];
	fzn_notes_err_t err;
	int k;

	/* EVERY NODE HOLDING COPIES IS ASKED: those this one pulls from, and
	 * its partners, which pulled from it. A store that cannot list its
	 * partners refuses, rather than purging past nodes it forgot. */
	if (fzn_notes_partners_all(&n->store, &partners, &partners_room, &n_partners)
	    != FZN_NOTES_OK)
		return say(reply, cap, FZN_REPLY_ERROR, "the partners would not list");
	if (n->pull_count + n_partners > asked_room) {
		void *more = realloc(asked, (n->pull_count + n_partners) * sizeof(*asked));

		if (!more)
			return say(reply, cap, FZN_REPLY_ERROR, "no memory to name the hosts to ask");
		asked = more;
		asked_room = n->pull_count + n_partners;
	}
	/* FIRST, WHAT THE SILENT PIN, sec 472: a purge waiting a month on a
	 * node gone as long is finished before the count below is taken. */
	{
		size_t released = 0, finished = 0;

		if (!fzn_node_notes_release_purges(n, &released, &finished))
			return say(reply, cap, FZN_REPLY_ERROR, "the purges would not read");
	}
	for (i = 0; i < n->pull_count; i++)
		asked[n_asked++] = n->pulls[i];
	for (i = 0; i < n_partners; i++) {
		uint64_t seen = 0;

		/* A PARTNER GONE A MONTH IS NOT PINNED: a purge waiting on a node
		 * that will never pull again would wait for ever. One whose time
		 * will not read is pinned, the side that keeps data. */
		/* SEEN "IN THE FUTURE" is re-stamped to now, sec 470, so a gone
		 * partner ages from today rather than from a clock since set back. */
		if (fzn_notes_partner_seen_clamped(&n->store, partners[i], now(n), &seen)
		            == FZN_NOTES_OK
		    && now(n) > seen && now(n) - seen > FZN_NODE_NOTES_PARTNER_AGE_MS)
			continue;
		/* NOR ONE THAT IS NO WRITER NOW, sec 451: a device un-paired, or a
		 * member revoked, will not be asked by this node's policy again,
		 * and a purge pinned to it would wait for ever. */
		if (!sender_admitted(n, partners[i]))
			continue;
		memcpy(asked[n_asked++].key, partners[i], FZN_PUBKEY_LEN);
	}
	err = fzn_notes_purge_trash(&n->store, view, n->author.issuer,
	                            fzn_notes_asking(asked, n_asked), now(n), &queued);
	/* THE QUEUE OF DELETIONS IS FULL, sec 484: said as what it is. The
	 * store's word for FULL is about notes, and the person asked to delete
	 * some; fuzzypickles met the same misreading (their sec 168). */
	if (err == FZN_NOTES_ERR_FULL)
		return say(reply, cap, FZN_REPLY_ERROR,
		           "this node is already waiting on as many deletions as it will -- let one "
		           "finish");
	if (err != FZN_NOTES_OK)
		return refuse(reply, cap, err);
	/* What is still waiting for consent, so the reply says which: the
	 * view is the one emptying loaded, before anything was erased. */
	for (i = 0; i < view->count; i++)
		if (memcmp(view->writers[i], n->author.issuer, FZN_PUBKEY_LEN) == 0
		    && fzn_notes_purge_pending(&n->store, view->nodes[i].id))
			pending++;
	if (pending)
		n->fresh = 1;
	k = snprintf(detail, sizeof(detail), "%zu %zu", queued, pending);
	return answer(reply, cap, FZN_REPLY_OK, detail, k > 0 ? (size_t)k : 0u);
}

/* `add share SUBTREE NAME` and `remove share SUBTREE NAME`: share the note
 * SUBTREE and everything below it with the contact NAME, or stop. sec 436.
 * The contact fetches through a grant, `grant share`, which is admin's. */
static size_t change_share(fzn_node_notes_t *n, int add, const uint8_t *at, size_t left,
                           char *reply, size_t cap)
{
	uint8_t subtree[FZN_TREE_ID_LEN];
	const uint8_t *w, *name;
	size_t w_len, name_len, i;
	fzn_contact_t contact;
	fzn_contact_err_t cerr;
	fzn_notes_err_t err;
	int found = 0, catch_up = -1;

	if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || !parse_id(w, w_len, subtree)
	    || !fzn_next_word_before_text(&at, &left, &name, &name_len))
		return say(reply, cap, FZN_REPLY_MALFORMED,
		           add ? "add share SUBTREE NAME [backfill 0|1]" : "remove share SUBTREE NAME");
	/* `backfill 0|1`, sec 655: whether a group share catches up a member
	 * who joins later -- the holder's of 2026-10-20, per share, its
	 * default the group's own setting. A group's alone, and an add's. */
	if (fzn_next_word_before_text(&at, &left, &w, &w_len)) {
		const uint8_t *v;
		size_t v_len;

		if (!add || !is_word(w, w_len, "backfill") || name_len < 2u || name[0] != '@'
		    || !fzn_next_word_before_text(&at, &left, &v, &v_len) || v_len != 1u || (v[0] != '0' && v[0] != '1')
		    || fzn_next_word_before_text(&at, &left, &w, &w_len))
			return say(reply, cap, FZN_REPLY_MALFORMED,
			           "add share SUBTREE @GROUP [backfill 0|1], backfill a group's alone");
		catch_up = v[0] == '1' ? FZN_NOTES_SHARE_CATCH_UP_YES : FZN_NOTES_SHARE_CATCH_UP_NO;
	}
	/* NOT THE TOP: sharing the root would be sharing every note this node
	 * will ever hold, which is not a subtree anybody chose. */
	if (fzn_tree_is_root(subtree))
		return say(reply, cap, FZN_REPLY_MALFORMED, "share a note, not the top");
	/* `@NAME` IS A GROUP, sec 471, which no contact name can be: the row
	 * goes under the group's id, found by its name. UNSHARING ALSO TAKES
	 * THE GRANTEE AS 64 HEX, which no name can be and `list share` prints
	 * for a row whose contact or group is gone: a share is taken away by
	 * identity, never by working an id out of a name. sec 516. */
	if (!add && name_len == ID_HEX && parse_id(name, name_len, contact.key)) {
		cerr = FZN_CONTACT_OK;
	} else if (name_len > 1u && name[0] == '@') {
		cerr = fzn_node_group_find(n->store.ops, (const char *)name + 1, name_len - 1u,
		                           contact.key);
	} else {
		cerr = fzn_contact_find(n->store.ops, (const char *)name, name_len, &contact);
	}
	if (cerr != FZN_CONTACT_OK)
		return say(reply, cap,
		           cerr == FZN_CONTACT_ERR_NAME ? FZN_REPLY_MALFORMED : FZN_REPLY_ERROR,
		           fzn_contact_err_str(cerr));
	if (!add) {
		err = fzn_notes_share_remove(&n->store, subtree, contact.key);
		if (err == FZN_NOTES_OK && n->share_told)
			n->share_told(subtree, contact.key, 0, 0u);
		return err == FZN_NOTES_OK ? say(reply, cap, FZN_REPLY_OK, NULL) : refuse(reply, cap, err);
	}
	/* A NOTE THIS NODE HOLDS, so a typo is refused rather than shared and
	 * served empty. */
	err = fzn_notes_view_load(&n->store, view);
	if (err != FZN_NOTES_OK)
		return refuse(reply, cap, err);
	for (i = 0; i < view->count && !found; i++)
		found = memcmp(view->nodes[i].id, subtree, FZN_TREE_ID_LEN) == 0;
	if (!found)
		return refuse(reply, cap, FZN_NOTES_ERR_ABSENT);
	err = fzn_notes_share_add(&n->store, subtree, contact.key, now(n));
	/* SAID AGAIN, the flag is set on the share already made, its time
	 * kept: a later member's catch-up is decided from here on. */
	if (err == FZN_NOTES_OK && catch_up >= 0)
		err = fzn_notes_share_set_catch_up(&n->store, subtree, contact.key, (uint8_t)catch_up);
	if (err == FZN_NOTES_OK && n->share_told)
		n->share_told(subtree, contact.key, 1,
		              catch_up >= 0 ? (uint8_t)catch_up : (uint8_t)FZN_NOTES_SHARE_CATCH_UP_GROUP);
	return err == FZN_NOTES_OK ? say(reply, cap, FZN_REPLY_OK, NULL) : refuse(reply, cap, err);
}

/* `list share [FROM]`: `ok TOTAL FROM SUBTREE,NAME ...` -- a group's
 * `SUBTREE,@GROUP,BACKFILL` -- a page at a time; a
 * share whose contact was since forgotten names the contact's key. */
/* WHERE ONE SHARE GOES, text or binary (sec 1200): a contact by its name
 * (`to` 0), a group by its name and whether a later member catches up
 * (`to` 1, sec 626 and 655), else the key as 64 hex (`to` 2). `name` holds
 * at least 64 bytes. */
static void share_fact(const fzn_node_notes_t *n, const fzn_notes_share_t *one, int *to, int *catch_up,
                       char *name, size_t *name_len)
{
	fzn_contact_t contact;
	char group[FZN_CONTACT_NAME_MAX + 1u];
	size_t group_len = 0;

	*catch_up = 0;
	if (fzn_contact_get(n->store.ops, one->contact, &contact) == FZN_CONTACT_OK) {
		memcpy(name, contact.name, contact.name_len);
		*name_len = contact.name_len;
		*to = 0;
	} else if (fzn_node_group_name(n->store.ops, one->contact, group, &group_len) == FZN_CONTACT_OK) {
		/* 7 MiB, allocated at first use (sec 1826). */
		static fzn_group_t *held;

		/* A GROUP'S ROW, sec 626, as this host names it -- and, sec 655,
		 * whether it catches up a later member as it stands: its own
		 * flag, or the group's backfill where it has none. */
		*catch_up = one->catch_up == FZN_NOTES_SHARE_CATCH_UP_YES;
		if (!held)
			held = calloc(1, sizeof(*held));
		if (one->catch_up == FZN_NOTES_SHARE_CATCH_UP_GROUP)
			*catch_up = !held || fzn_group_log_get(n->store.ops, one->contact, held) != FZN_GROUP_LOG_OK
			            || held->backfill;
		memcpy(name, group, group_len);
		*name_len = group_len;
		*to = 1;
	} else {
		hex_of(one->contact, FZN_PUBKEY_LEN, name);
		*name_len = 2u * FZN_PUBKEY_LEN;
		*to = 2;
	}
}

static size_t list_shares(fzn_node_notes_t *n, const uint8_t *at, size_t left, char *reply,
                          size_t cap)
{
	static fzn_notes_share_t *all;
	static size_t room;
	static char detail[FZN_REPLY_MAX];
	size_t limit = fzn_reply_ok_room(cap);
	size_t count = 0, from = 0, used, i;
	const uint8_t *w;
	size_t w_len;
	fzn_notes_err_t err;
	int m;

	if (fzn_next_word_before_text(&at, &left, &w, &w_len))
		for (i = 0; i < w_len; i++) {
			if (w[i] < '0' || w[i] > '9' || from > ((size_t)1 << 30))
				return say(reply, cap, FZN_REPLY_MALFORMED, "not an index");
			from = (from * 10u) + (size_t)(w[i] - '0');
		}
	err = fzn_notes_share_all(&n->store, &all, &room, &count);
	if (err != FZN_NOTES_OK)
		return refuse(reply, cap, err);
	if (from > count)
		return say(reply, cap, FZN_REPLY_MALFORMED, "past the last share");
	m = snprintf(detail, sizeof(detail), "%zu %zu", count, from);
	if (m < 0 || (size_t)m >= limit)
		return 0;
	used = (size_t)m;
	for (i = from; i < count; i++) {
		char who[FZN_CONTACT_NAME_WORD_MAX + FZN_PUBKEY_LEN * 2u + 4u], name[FZN_PUBKEY_LEN * 2u + 1u];
		size_t who_len = 0, name_len = 0;
		int to = 0, catch_up = 0;

		share_fact(n, &all[i], &to, &catch_up, name, &name_len);
		if (to == 1)
			who[who_len++] = '@';
		/* A NAME ONE ESCAPED WORD, sec 2037, as `list contact` writes it:
		 * raw, "Our Bob" ended the row at `Our`. A key as it stands. */
		if (to == 2) {
			memcpy(who + who_len, name, name_len);
			who_len += name_len;
		} else {
			who_len += fzn_contact_name_escape(name, name_len, who + who_len, sizeof(who) - who_len);
		}
		if (to == 1) {
			who[who_len++] = ',';
			who[who_len++] = catch_up ? '1' : '0';
		}
		if (limit - used < 1u + ID_HEX + 1u + who_len)
			break;
		detail[used++] = ' ';
		hex_of(all[i].subtree, FZN_TREE_ID_LEN, detail + used);
		used += ID_HEX;
		detail[used++] = ',';
		memcpy(detail + used, who, who_len);
		used += who_len;
	}
	return answer(reply, cap, FZN_REPLY_OK, detail, used);
}

/* ---- add import --------------------------------------------------------- */

/* What an import refused, as `REASON,TITLE` and space-separated, as far as
 * the reply has room: the title is what a user searches their export for,
 * and the reason is what they do next -- fix the file, shorten a note, try
 * again, or wait for content still on its way (sec 982). The title is
 * escaped, so its commas are `%2C` and the first comma splits. */
struct refused_names {
	char text[FZN_REPLY_MAX];
	size_t used;
	int cut;
};

static const char *refusal_word(fzn_notes_import_refusal_t why)
{
	switch (why) {
	case FZN_NOTES_IMPORT_UNPARSED:
		return "unparsed";
	case FZN_NOTES_IMPORT_TOO_LONG:
		return "too-long";
	case FZN_NOTES_IMPORT_PENDING:
		return "pending";
	case FZN_NOTES_IMPORT_UNREAD:
		return "unread";
	case FZN_NOTES_IMPORT_FAILED:
	default:
		return "failed";
	}
}

static void name_refused(void *ctx, fzn_notes_import_refusal_t why, const uint8_t *title,
                         size_t title_len)
{
	struct refused_names *names = (struct refused_names *)ctx;
	const char *word = refusal_word(why);
	size_t word_len = strlen(word);
	size_t wrote = 0;

	if (names->cut || sizeof(names->text) - names->used < word_len + 3u) {
		names->cut = 1;
		return;
	}
	names->text[names->used] = ' ';
	memcpy(names->text + names->used + 1u, word, word_len);
	names->text[names->used + 1u + word_len] = ',';
	if (escape(title_len ? title : (const uint8_t *)"(untitled)",
	           title_len ? title_len : 10u, names->text + names->used + 2u + word_len,
	           sizeof(names->text) - names->used - 2u - word_len, &wrote)
	    < (title_len ? title_len : 10u)) {
		names->cut = 1;
		return;
	}
	names->used += 2u + word_len + wrote;
}

/* WHICH EXPORT A FILE IS, BY WHAT IT HOLDS, sec 982: a KNotes calendar
 * opens `BEGIN:VCALENDAR`, a Keep note `{`, after any byte-order mark and
 * white space. A name is what a person or a mail client gave the file, and
 * a calendar saved as `notes.txt` or a note with no suffix is still one.
 * 'i', 'j', 'v' for a vCard address book (sec 1621), or 0 for none. */
static int sniff_export(const char *path)
{
	static const char cal[] = "BEGIN:VCALENDAR", card[] = "BEGIN:VCARD";
	uint8_t head[64];
	size_t got, i = 0;
	FILE *f = fopen(path, "rb");

	if (!f)
		return 0;
	got = fread(head, 1u, sizeof(head), f);
	(void)fclose(f);
	if (got >= 3u && head[0] == 0xefu && head[1] == 0xbbu && head[2] == 0xbfu)
		i = 3u;
	while (i < got && (head[i] == ' ' || head[i] == '\t' || head[i] == '\r' || head[i] == '\n'))
		i++;
	if (i < got && head[i] == '{')
		return 'j';
	if (got - i >= sizeof(cal) - 1u && !strncasecmp((const char *)head + i, cal, sizeof(cal) - 1u))
		return 'i';
	/* AN ADDRESS BOOK, sec 1621. */
	if (got - i >= sizeof(card) - 1u && !strncasecmp((const char *)head + i, card, sizeof(card) - 1u))
		return 'v';
	/* MAIL, sec 1636: an mbox's `From ` line, or a message opening with a
	 * header every mail carries one of. */
	{
		static const char *const opens[] = { "From ",         "Return-Path:", "Received:",     "From:",
		                                     "Message-ID:",   "Date:",        "Delivered-To:", "MIME-Version:" };
		size_t o;

		for (o = 0; o < sizeof(opens) / sizeof(opens[0]); o++)
			if (got - i >= strlen(opens[o]) && !strncasecmp((const char *)head + i, opens[o], strlen(opens[o])))
				return 'm';
	}
	return 0;
}

/* A whole file into memory, refused past `max` -- one byte more is read so a
 * file at the bound and one past it are told apart. The caller frees. */
static uint8_t *slurp(const char *path, size_t max, size_t *len, int *too_big)
{
	FILE *f = fopen(path, "rb");
	uint8_t *buf;

	*len = 0;
	*too_big = 0;
	if (!f)
		return NULL;
	buf = (uint8_t *)malloc(max + 1u);
	if (buf)
		*len = fread(buf, 1u, max + 1u, f);
	(void)fclose(f);
	if (buf && *len > max) {
		free(buf);
		*too_big = 1;
		return NULL;
	}
	return buf;
}

static int ends_with(const char *name, const char *suffix)
{
	size_t n = strlen(name), k = strlen(suffix);

	return n > k && strcmp(name + n - k, suffix) == 0;
}

/* One Keep note file; a file that will not read, or is past the bound, is a
 * refusal named by the file, since its title is inside what was not read. */
static void import_keep_file(fzn_notes_import_run_t *run, const char *path, const char *name)
{
	size_t len = 0;
	int too_big = 0;
	uint8_t *json = slurp(path, FZN_NODE_NOTES_IMPORT_FILE_MAX, &len, &too_big);

	if (!json) {
		fzn_notes_import_refuse(run, too_big ? FZN_NOTES_IMPORT_TOO_LONG
		                                     : FZN_NOTES_IMPORT_UNPARSED,
		                        (const uint8_t *)name, strlen(name));
		return;
	}
	(void)fzn_notes_import_keep(json, len, fzn_notes_import_take, run, fzn_notes_import_refuse,
	                            run);
	free(json);
}

/* One KNotes calendar in a directory, refused by its file as a Keep note is. */
static void import_ics_file(fzn_notes_import_run_t *run, const char *path, const char *name)
{
	size_t len = 0;
	int too_big = 0;
	uint8_t *ics = slurp(path, FZN_NODE_NOTES_IMPORT_ICS_MAX, &len, &too_big);

	if (!ics) {
		fzn_notes_import_refuse(run, too_big ? FZN_NOTES_IMPORT_TOO_LONG
		                                     : FZN_NOTES_IMPORT_UNPARSED,
		                        (const uint8_t *)name, strlen(name));
		return;
	}
	(void)fzn_notes_import_knotes(ics, len, fzn_notes_import_take, run, fzn_notes_import_refuse,
	                              run);
	/* AND ITS EVENTS, sec 1626, and ITS TASKS, sec 1629: a calendar holds
	 * them all. */
	(void)fzn_notes_import_events(ics, len, fzn_notes_import_take, run, fzn_notes_import_refuse, run);
	(void)fzn_notes_import_tasks(ics, len, fzn_notes_import_take, run, fzn_notes_import_refuse, run);
	free(ics);
}

/* A PART KEPT, ITS BYTES COUNTED against the page's budget, sec 1711. */
struct kept_counted {
	fzn_node_notes_t *n;
	fzn_notes_import_run_t *run;
	fzn_mail_keep_fn keep;
	void *ctx;
};

static int keep_counted(void *ctx, const uint8_t *body, size_t len, char *name, size_t cap, size_t *name_len)
{
	struct kept_counted *k = (struct kept_counted *)ctx;
	int r;

	/* NOT FOR A MAIL OUTSIDE THE PAGE, which is passed over unmade: its
	 * parts were put again on every page after the one that took it. */
	if (!fzn_notes_import_in_page(k->run))
		return 0;
	k->n->parts_apart = k->run->heavy;
	r = k->keep(k->ctx, body, len, name, cap, name_len);
	k->n->parts_apart = 0;
	/* BEING PUT, sec 2179: the page is run again once it is. */
	if (r < 0) {
		k->run->waiting = 1;
		return 0;
	}
	if (r)
		k->run->kept += len;
	return r;
}

/* Mail in a directory -- one `.eml` a message, or an `.mbox` of many --
 * refused by its file as a calendar is, sec 1636. */
static void import_mail_file(fzn_node_notes_t *n, fzn_notes_import_run_t *run, const char *path, const char *name)
{
	size_t len = 0;
	int too_big = 0;
	uint8_t *mail = slurp(path, FZN_NODE_NOTES_IMPORT_ICS_MAX, &len, &too_big);

	if (!mail) {
		fzn_notes_import_refuse(run, too_big ? FZN_NOTES_IMPORT_TOO_LONG : FZN_NOTES_IMPORT_UNPARSED,
		                        (const uint8_t *)name, strlen(name));
		return;
	}
	{
		struct kept_counted counted = { n, run, n->keep_part, n->part_ctx };

		(void)fzn_notes_import_mail(mail, len, fzn_notes_import_take, run, fzn_notes_import_refuse, run,
		                            n->keep_part ? keep_counted : NULL, &counted);
	}
	free(mail);
}

/* An address book in a directory, refused by its file as a calendar is. */
static void import_vcf_file(fzn_notes_import_run_t *run, const char *path, const char *name)
{
	size_t len = 0;
	int too_big = 0;
	uint8_t *vcf = slurp(path, FZN_NODE_NOTES_IMPORT_ICS_MAX, &len, &too_big);

	if (!vcf) {
		fzn_notes_import_refuse(run, too_big ? FZN_NOTES_IMPORT_TOO_LONG
		                                     : FZN_NOTES_IMPORT_UNPARSED,
		                        (const uint8_t *)name, strlen(name));
		return;
	}
	(void)fzn_notes_import_vcard(vcf, len, fzn_notes_import_take, run, fzn_notes_import_refuse, run);
	free(vcf);
}

/* A NOTE AS A TEXT FILE, sec 2195, by its name: nothing in it says so. */
static int text_name(const char *name)
{
	const char *dot = strrchr(name, '.');

	return dot && dot != name && (!strcasecmp(dot, ".md") || !strcasecmp(dot, ".markdown") || !strcasecmp(dot, ".txt"));
}

/* ITS TIME is the file's last change, where the note says none. */
static void import_text_file(fzn_notes_import_run_t *run, const char *path, const char *name)
{
	size_t len = 0;
	int too_big = 0;
	struct stat st;
	uint8_t *data = slurp(path, FZN_NOTE_TEXT_MAX, &len, &too_big);

	if (!data) {
		fzn_notes_import_refuse(run, too_big ? FZN_NOTES_IMPORT_TOO_LONG : FZN_NOTES_IMPORT_UNPARSED,
		                        (const uint8_t *)name, strlen(name));
		return;
	}
	(void)fzn_notes_import_text(data, len, name, stat(path, &st) == 0 ? (uint64_t)st.st_mtime * 1000u : 0u,
	                            fzn_notes_import_take, run, fzn_notes_import_refuse, run);
	free(data);
}

/* WHETHER THE FILE AT `path` IS READ AS AN MBOX, whatever it is called: its first five bytes. */
static int begins_as_mbox(const char *path)
{
	char first[5];
	const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
	const int is = fd >= 0 && read(fd, first, sizeof(first)) == (ssize_t)sizeof(first) && memcmp(first, "From ", sizeof(first)) == 0;

	if (fd >= 0)
		close(fd);
	return is;
}

/* WHAT A DIRECTORY'S IMPORT READS, and the order: bytes, not the locale's. */
static int importable(const struct dirent *e)
{
	return text_name(e->d_name) || ends_with(e->d_name, ".json") || ends_with(e->d_name, ".ics") || ends_with(e->d_name, ".vcf")
	       || ends_with(e->d_name, ".eml") || ends_with(e->d_name, ".mbox");
}

static int by_name(const struct dirent **a, const struct dirent **b)
{
	return strcmp((*a)->d_name, (*b)->d_name);
}

/* THE FILES BESIDE AN IMPORTED NOTE, sec 1853: each kept as a file and put under
 * its note as an attachment, named as the export names it. */
struct beside {
	fzn_node_notes_t *n;
	fzn_notes_import_run_t *run;
	const char *dir;
};

/* `dir/name`, a plain file there, into `path`; a Keep export often says `.jpeg`
 * of a file it wrote as `.jpg`, so the other is tried. Never through a link: it
 * could name any file this host can read. */
static int beside_path(const char *dir, const char *name, char *path, size_t cap, struct stat *st)
{
	static const char *const ENDS[][2] = { { ".jpeg", ".jpg" }, { ".jpg", ".jpeg" } };
	size_t i;
	int k = snprintf(path, cap, "%s/%s", dir, name);

	if (k > 0 && (size_t)k < cap && lstat(path, st) == 0)
		return S_ISREG(st->st_mode);
	for (i = 0; i < 2u; i++)
		if (ends_with(name, ENDS[i][0])) {
			k = snprintf(path, cap, "%s/%.*s%s", dir, (int)(strlen(name) - strlen(ENDS[i][0])), name, ENDS[i][1]);
			return k > 0 && (size_t)k < cap && lstat(path, st) == 0 && S_ISREG(st->st_mode);
		}
	return 0;
}

/* WHETHER `parent` HAS ONE CALLED `name`, in the view the import just loaded. */
static int beside_held(fzn_node_notes_t *n, const uint8_t parent[FZN_TREE_ID_LEN], const char *name)
{
	const fzn_notes_view_t *v = author_of(n)->view;
	size_t i;

	for (i = 0; i < v->count; i++) {
		fzn_note_meta_t meta;
		fzn_note_t note;

		if (v->nodes[i].content_type == FZN_NOTE_TYPE_ATTACHMENT
		    && memcmp(v->nodes[i].parent, parent, FZN_TREE_ID_LEN) == 0
		    && fzn_note_meta_open(v->nodes[i].content_type, v->nodes[i].content, v->nodes[i].content_len, &meta) == FZN_NOTE_OK
		    && read_note(n, &n->store, &v->nodes[i], &meta, &note) == FZN_NOTES_OK && note.title_len == strlen(name)
		    && memcmp(note.title, name, note.title_len) == 0)
			return 1;
	}
	return 0;
}

/* THE FILES `e` NAMES THAT ARE NOT UNDER ITS NOTE YET, each in its turn: the
 * path of the next one there into `path` and its size into `st`, 0 past the
 * last. */
static int beside_next(const struct beside *b, const fzn_notes_import_entry_t *e, const uint8_t *held, size_t *at,
                       char *path, size_t cap, struct stat *st)
{
	while (*at < e->files_len) {
		const uint8_t *end = memchr(e->files + *at, 0, e->files_len - *at);
		const size_t len = end ? (size_t)(end - (e->files + *at)) : e->files_len - *at;
		char name[256];

		if (len >= sizeof(name))
			return 0;
		memcpy(name, e->files + *at, len);
		name[len] = '\0';
		*at += len + 1u;
		if ((!held || !beside_held(b->n, held, name)) && beside_path(b->dir, name, path, cap, st))
			return 1;
	}
	return 0;
}

/* WHETHER ITS FILES ARE PUT, or small enough to be in the call, sec 2179. */
static int beside_ready(void *ctx, const fzn_notes_import_entry_t *e, const uint8_t *held, int after)
{
	const struct beside *b = ctx;
	char path[1024];
	struct stat st;
	uint64_t bytes = 0;
	size_t at = 0;

	while (beside_next(b, e, held, &at, path, sizeof(path), &st))
		bytes += (uint64_t)st.st_size;
	if (bytes <= b->run->entry_max)
		return 0;
	if (after)
		return 1;
	for (at = 0; beside_next(b, e, held, &at, path, sizeof(path), &st);)
		if (b->n->file_apart(b->n->part_ctx, path) < 0)
			return -1;
	return 0;
}

static size_t beside_bring(void *ctx, const fzn_notes_import_entry_t *e, const uint8_t id[FZN_TREE_ID_LEN], int held)
{
	const struct beside *b = ctx;
	size_t at = 0, left = e->attachments;

	while (at < e->files_len) {
		const uint8_t *end = memchr(e->files + at, 0, e->files_len - at);
		const size_t len = end ? (size_t)(end - (e->files + at)) : e->files_len - at;
		uint8_t ref[FZN_NOTE_BLOB_REF_LEN], child[FZN_TREE_ID_LEN];
		char name[256], path[1024];
		struct stat st;
		fzn_note_t note;
		fzn_notes_err_t err;

		if (len >= sizeof(name))
			return left;
		memcpy(name, e->files + at, len);
		name[len] = '\0';
		at += len + 1u;
		if (held && beside_held(b->n, id, name)) {
			left -= left != 0u; /* one entry may name two */
			continue;
		}
		if (!b->n->keep_file || !beside_path(b->dir, name, path, sizeof(path), &st)
		    || !b->n->keep_file(b->n->part_ctx, path, ref))
			continue;
		b->run->kept += (uint64_t)st.st_size;
		memset(&note, 0, sizeof(note));
		note.title = (const uint8_t *)name;
		note.title_len = len;
		note.text = ref;
		note.text_len = sizeof(ref);
		err = fzn_notes_create_dated(b->run->author, id, FZN_NOTE_TYPE_ATTACHMENT, &note, e->created_at_ms,
		                             e->edited_at_ms ? e->edited_at_ms : e->created_at_ms, b->run->now_ms, child);
		fzn_wipe(ref, sizeof(ref));
		if (err == FZN_NOTES_OK)
			left -= left != 0u;
	}
	return left;
}

/* `add import PARENT PATH`: a KNotes `.ics`, a Keep note's `.json`, a note as
 * `.md` or `.txt` (sec 2195), or a directory of them, into the folder PARENT. sec 440. The node reads
 * PATH as itself, which is why the verb needs its own user. Answers
 * `IMPORTED ALREADY UNDATED REFUSED PENDING ATTACHED UPDATED NEXT` and the
 * refused notes' titles; PENDING counts the refused that import again once
 * their content is here (sec 578), UPDATED the held items a later revision
 * of their UID was written over (sec 1659). */
/* MAIL READ, sec 1693: the estate's list naming each mail this user has
 * read, by the first 24 bytes of its id as hex. The whole id does not fit
 * beside `list/mail-read/` in a key's 64 bytes, and 192 random bits tell
 * one mail from another. Read is in; unread is out, or never named. */
#define MAIL_READ_LIST "mail-read"
#define MAIL_READ_ID 24u

/* A MAIL IMPORTED that its client had read, read here too, sec 1694. Its id
 * is new, so no mark of it is held and none is looked for. A mark that does
 * not write leaves the mail unread, which loses nothing. */
static void mail_made(void *ctx, const fzn_notes_import_entry_t *e, const uint8_t id[FZN_TREE_ID_LEN])
{
	const fzn_node_notes_t *n = (const fzn_node_notes_t *)ctx;
	char member[MAIL_READ_ID * 2u];

	if (e->content_type != FZN_NOTE_TYPE_MAIL || !n->records || !n->records->b || !n->records->id
	    || !fzn_mail_seen(e->text, e->text_len))
		return;
	hex_of(id, MAIL_READ_ID, member);
	(void)fzn_node_records_list_change(n->records, (const uint8_t *)MAIL_READ_LIST, strlen(MAIL_READ_LIST),
	                                   (const uint8_t *)member, sizeof(member), 1, NULL, 0u);
}

/* THE FOLDERS OF AN IMPORTED DIRECTORY, sec 2195: a directory in it is a folder
 * here, found by its name under its parent or made when the first note goes in,
 * so that nothing is made for notes that are here already. */
#define IMPORT_DEEP 16
struct import_place {
	fzn_node_notes_t *n;
	fzn_notes_import_run_t *run;
	uint8_t id[IMPORT_DEEP + 1][FZN_TREE_ID_LEN]; /* the first is the one imported into */
	const char *name[IMPORT_DEEP + 1];
	int depth, known;
};

static int import_place(void *ctx, uint8_t folder[FZN_TREE_ID_LEN])
{
	struct import_place *at = ctx;
	const fzn_notes_view_t *v = at->run->author->view;

	while (at->known < at->depth) {
		const uint8_t *parent = at->id[at->known];
		const char *name = at->name[at->known + 1];
		size_t len = strlen(name), i;

		if (len > FZN_NOTE_TITLE_MAX)
			for (len = FZN_NOTE_TITLE_MAX; len && ((uint8_t)name[len] & 0xc0u) == 0x80u; len--)
				;
		if (fzn_notes_view_load(&at->n->store, at->run->author->view) != FZN_NOTES_OK)
			return 0;
		for (i = 0; i < v->count; i++) {
			fzn_note_meta_t meta;
			fzn_note_t note;

			if (v->nodes[i].content_type == FZN_NOTE_TYPE_FOLDER
			    && memcmp(v->nodes[i].parent, parent, FZN_TREE_ID_LEN) == 0
			    && fzn_note_meta_open(v->nodes[i].content_type, v->nodes[i].content, v->nodes[i].content_len, &meta)
			               == FZN_NOTE_OK
			    && !(meta.flags & FZN_NOTE_FLAG_TRASHED)
			    && read_note(at->n, &at->n->store, &v->nodes[i], &meta, &note) == FZN_NOTES_OK && note.title_len == len
			    && memcmp(note.title, name, len) == 0)
				break;
		}
		if (i < v->count) {
			memcpy(at->id[at->known + 1], v->nodes[i].id, FZN_TREE_ID_LEN);
		} else {
			fzn_note_t note;

			memset(&note, 0, sizeof(note));
			note.title = (const uint8_t *)name;
			note.title_len = len;
			if (fzn_notes_create(at->run->author, parent, FZN_NOTE_TYPE_FOLDER, &note, at->run->now_ms,
			                     at->id[at->known + 1])
			    != FZN_NOTES_OK)
				return 0;
		}
		at->known++;
	}
	memcpy(folder, at->id[at->depth], FZN_TREE_ID_LEN);
	return 1;
}

static int below(const struct dirent *e)
{
	return e->d_name[0] != '.';
}

/* A DIRECTORY: every `.json` at its top is a Keep note, and a `.md` or `.txt`, an
 * `.ics`, a `.vcf` and mail are read wherever they are; anything else in it --
 * attachments, the HTML twin of each note -- is no note and is left alone. IN
 * ORDER OF NAME, sec 885: readdir's is the filesystem's hash, and an export reads
 * the same on every host. Its own files first, then what is below, never through
 * a link nor into a directory whose name begins with a dot. 0 where it could not
 * be read. */
static int import_directory(fzn_node_notes_t *n, fzn_notes_import_run_t *run, struct import_place *place,
                            struct beside *beside, const char *path)
{
	struct dirent **entries = NULL;
	int count = scandir(path, &entries, importable, by_name), i, keep = 0;
	char file[1024];
	struct stat st;

	if (count < 0)
		return 0;
	for (i = 0; i < count; i++)
		keep |= ends_with(entries[i]->d_name, ".json");
	beside->dir = path;
	for (i = 0; i < count; i++) {
		const char *name = entries[i]->d_name;
		const int k = snprintf(file, sizeof(file), "%s/%s", path, name);

		/* NOT A NOTE: another service's JSON below the top, and Takeout's
		 * list of labels beside Keep's own. */
		if ((place->depth && ends_with(name, ".json")) || (keep && !strcmp(name, "Labels.txt"))) {
			free(entries[i]);
			continue;
		}
		/* PAST THE PAGE, the rest is the next request's; BEFORE IT, a
		 * Keep note is one entry whatever it holds, so it is counted
		 * and not read (sec 991). A calendar is read, its entries
		 * being its own; so is a message saved as an mbox is, in
		 * which a line may begin another (sec 2420). */
		if (run->stopped || run->waiting) {
			free(entries[i]);
			continue;
		}
		if (run->seen < run->from && !ends_with(name, ".ics") && !ends_with(name, ".vcf") && !ends_with(name, ".mbox")
		    && !(ends_with(name, ".eml") && k > 0 && (size_t)k < sizeof(file) && begins_as_mbox(file))) {
			run->seen++;
			free(entries[i]);
			continue;
		}
		if (k < 0 || (size_t)k >= sizeof(file) || lstat(file, &st) != 0 || (place->depth && !S_ISREG(st.st_mode)))
			fzn_notes_import_refuse(run, FZN_NOTES_IMPORT_UNPARSED, (const uint8_t *)name, strlen(name));
		else if (ends_with(name, ".ics"))
			import_ics_file(run, file, name);
		else if (ends_with(name, ".vcf"))
			import_vcf_file(run, file, name);
		else if (ends_with(name, ".eml") || ends_with(name, ".mbox"))
			import_mail_file(n, run, file, name);
		else if (text_name(name))
			import_text_file(run, file, name);
		else
			import_keep_file(run, file, name);
		free(entries[i]);
	}
	free(entries);
	entries = NULL;
	count = scandir(path, &entries, below, by_name);
	for (i = 0; i < count; i++) {
		const int k = snprintf(file, sizeof(file), "%s/%s", path, entries[i]->d_name);

		if (!run->stopped && !run->waiting && k > 0 && (size_t)k < sizeof(file) && lstat(file, &st) == 0
		    && S_ISDIR(st.st_mode)) {
			if (place->depth == IMPORT_DEEP) {
				/* NAMED, NOT PASSED OVER. */
				fzn_notes_import_refuse(run, FZN_NOTES_IMPORT_FAILED, (const uint8_t *)entries[i]->d_name,
				                        strlen(entries[i]->d_name));
			} else {
				place->depth++;
				place->name[place->depth] = entries[i]->d_name;
				(void)import_directory(n, run, place, beside, file);
				place->depth--;
				if (place->known > place->depth)
					place->known = place->depth;
			}
		}
		free(entries[i]);
	}
	free(entries);
	return 1;
}

/* A PAGE OF AN IMPORT, sec 991: into FOLDER from entry FROM, the export at
 * PATH (AT, LEFT, as the verb takes it); `run` filled and each refused
 * note handed to `on_refused` -- the one source of `add import` and its
 * binary twin (sec 1973). 0 when the page ran, else the refusal, written
 * in `reply` in the verb's words. */
static size_t import_page(fzn_node_notes_t *n, fzn_notes_import_run_t *run, const uint8_t folder[FZN_TREE_ID_LEN],
                          size_t from, const uint8_t *at, size_t left, fzn_notes_import_refused_fn on_refused,
                          void *refused_ctx, char *reply, size_t cap)
{
	struct beside beside;
	char path[512], shown[96], within[512];
	size_t idx = 0, r = no_content_store(n, reply, cap);
	struct stat st;
	int sniffed;
	int k;

	if (r)
		return r;
	memset(run, 0, sizeof(*run));
	memcpy(run->folder, folder, FZN_TREE_ID_LEN);
	run->from = from;
	run->batch = n->import_batch ? n->import_batch : FZN_NODE_NOTES_IMPORT_BATCH;
	run->budget = n->import_budget ? n->import_budget : FZN_NODE_NOTES_IMPORT_BYTES;
	/* BOUNDED IN TIME FROM ITS START, sec 2013: the reading and keying
	 * before the first entry count too. */
	run->clock_ms = page_clock_ms;
	run->until_ms = page_clock_ms(NULL) + (n->import_ms ? n->import_ms : FZN_NODE_NOTES_IMPORT_MS);
	run->made = mail_made;
	run->made_ctx = n;
	beside.n = n;
	beside.run = run;
	beside.dir = path;
	run->files = beside_bring;
	run->files_ctx = &beside;
	if (n->at_once) {
		run->entry_bounded = 1;
		run->entry_max = n->at_once(n->part_ctx);
		if (n->file_apart && n->keep_file)
			run->ready = beside_ready;
	}
	/* AN ABSOLUTE PATH ONLY, sec 662. */
	if (left == 0u || left >= sizeof(path) || memchr(at, '\0', left) || at[0] != '/')
		return say(reply, cap, FZN_REPLY_MALFORMED, "add import PARENT [FROM] PATH, PATH absolute");
	memcpy(path, at, left);
	path[left] = '\0';
	/* WHAT THE PERSON CHOSE, by its last name, for the host's long work. */
	shown_name(path, shown, sizeof(shown));
	/* INTO A FOLDER THIS NODE HOLDS, or the top: notes under an id nobody
	 * holds would land where no listing reaches them. */
	if (!fzn_tree_is_root(run->folder)) {
		if (fzn_notes_view_load(&n->store, view) != FZN_NOTES_OK
		    || !find(n, run->folder, &idx))
			return refuse(reply, cap, FZN_NOTES_ERR_ABSENT);
	}
	if (stat(path, &st) != 0)
		return say(reply, cap, FZN_REPLY_ERROR, "cannot read that path");
	run->author = author_of(n);
	run->now_ms = now(n);
	run->on_refused = on_refused;
	run->refused_ctx = refused_ctx;

	/* A FILE BY WHAT IT HOLDS, and by its name only where that says nothing
	 * -- a `.json` past the bound or empty is still refused and named as
	 * a Keep note, not called no export. */
	sniffed = S_ISDIR(st.st_mode) ? 0 : sniff_export(path);
	/* A TAKEOUT FROM ITS TOP, sec 985: Google's archive holds the notes in
	 * `Takeout/Keep`, and a person picks the folder they extracted, or
	 * `Takeout` in it. Where PATH holds no note of its own and one of those
	 * is a directory, the notes are read there. Only that name: the other
	 * services' exports beside it are JSON too, and are not notes. */
	if (S_ISDIR(st.st_mode)) {
		static const char *const deeper[] = { "/Keep", "/Takeout/Keep" };
		struct dirent **own = NULL;
		int own_count = scandir(path, &own, importable, by_name), d;

		for (d = 0; d < own_count; d++)
			free(own[d]);
		free(own);
		for (d = 0; own_count == 0 && d < 2; d++) {
			char sub[sizeof(path)];
			struct stat sub_st;

			k = snprintf(sub, sizeof(sub), "%s%s", path, deeper[d]);
			if (k > 0 && (size_t)k < sizeof(sub) && stat(sub, &sub_st) == 0
			    && S_ISDIR(sub_st.st_mode)) {
				memcpy(path, sub, (size_t)k + 1u);
				break;
			}
		}
	}
	if (S_ISDIR(st.st_mode)) {
		struct import_place place;

		memset(&place, 0, sizeof(place));
		place.n = n;
		place.run = run;
		memcpy(place.id[0], run->folder, FZN_TREE_ID_LEN);
		run->place = import_place;
		run->place_ctx = &place;
		k = import_directory(n, run, &place, &beside, path);
		run->place = NULL;
		if (!k)
			return say(reply, cap, FZN_REPLY_ERROR, "cannot read that directory");
	} else if (text_name(path) && (!sniffed || ends_with(path, ".md"))) {
		const char *base = strrchr(path, '/');

		(void)snprintf(within, sizeof(within), "%.*s", base ? (int)(base - path) : 0, path);
		beside.dir = within;
		import_text_file(run, path, base ? base + 1 : path);
	} else if (sniffed == 'i' || (!sniffed && ends_with(path, ".ics"))) {
		size_t len = 0;
		int too_big = 0;
		uint8_t *ics = slurp(path, FZN_NODE_NOTES_IMPORT_ICS_MAX, &len, &too_big);

		if (!ics)
			return say(reply, cap, FZN_REPLY_ERROR,
			           too_big ? "past what one import reads" : "cannot read that file");
		(void)fzn_notes_import_knotes(ics, len, fzn_notes_import_take, run,
		                              fzn_notes_import_refuse, run);
		(void)fzn_notes_import_events(ics, len, fzn_notes_import_take, run, fzn_notes_import_refuse, run);
		(void)fzn_notes_import_tasks(ics, len, fzn_notes_import_take, run, fzn_notes_import_refuse, run);
		free(ics);
	} else if (sniffed == 'v' || (!sniffed && ends_with(path, ".vcf"))) {
		const char *base = strrchr(path, '/');

		import_vcf_file(run, path, base ? base + 1 : path);
	} else if (sniffed == 'm' || (!sniffed && (ends_with(path, ".eml") || ends_with(path, ".mbox")))) {
		const char *base = strrchr(path, '/');

		import_mail_file(n, run, path, base ? base + 1 : path);
	} else if (sniffed == 'j' || (!sniffed && ends_with(path, ".json"))) {
		const char *base = strrchr(path, '/');

		/* ITS FILES are beside it. */
		(void)snprintf(within, sizeof(within), "%.*s", base ? (int)(base - path) : 0, path);
		beside.dir = within;
		import_keep_file(run, path, base ? base + 1 : path);
	} else {
		return say(reply, cap, FZN_REPLY_MALFORMED,
		           "a note as .md or .txt, a KNotes .ics, a Keep .json, a vCard .vcf, mail as .eml or .mbox, or a directory of them");
	}
	if (run->waiting)
		return say(reply, cap, FZN_REPLY_ERROR, "its files are being taken in; ask again");
	paging_page(&importing, shown, run->from, run->stopped ? run->next : 0u, 0u, run->now_ms);
	return 0;
}

static size_t import(fzn_node_notes_t *n, const uint8_t *at, size_t left, char *reply,
                     size_t cap)
{
	static struct refused_names names;
	static char detail[FZN_REPLY_MAX];
	size_t limit = fzn_reply_ok_room(cap);
	fzn_notes_import_run_t run;
	uint8_t folder[FZN_TREE_ID_LEN];
	const uint8_t *w;
	size_t w_len, from = 0, r;
	int k;

	if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || !parse_id(w, w_len, folder))
		return say(reply, cap, FZN_REPLY_MALFORMED, "add import PARENT [FROM] PATH");
	/* A PAGE AT A TIME, sec 991: FROM, all digits, where the last answer's
	 * NEXT said; a path is absolute, so the two are told apart. */
	if (left && at[0] >= '0' && at[0] <= '9') {
		size_t i;

		if (!fzn_next_word_before_text(&at, &left, &w, &w_len))
			return say(reply, cap, FZN_REPLY_MALFORMED, "add import PARENT [FROM] PATH");
		for (i = 0; i < w_len; i++) {
			if (w[i] < '0' || w[i] > '9' || from > FZN_NOTES_MAX)
				return say(reply, cap, FZN_REPLY_MALFORMED, "FROM is a count");
			from = (from * 10u) + (size_t)(w[i] - '0');
		}
	}
	memset(&names, 0, sizeof(names));
	r = import_page(n, &run, folder, from, at, left, name_refused, &names, reply, cap);
	if (r)
		return r;
	k = snprintf(detail, sizeof(detail), "%zu %zu %zu %zu %zu %zu %zu %zu", run.imported, run.already,
	             run.undated, run.refused, run.pending, run.attached, run.updated,
	             run.stopped ? run.next : (size_t)0);
	if (k < 0 || (size_t)k >= limit)
		return 0;
	/* THE NAMES AS FAR AS THERE IS ROOM; the count above is all of them. */
	if (names.used && limit - (size_t)k > names.used) {
		memcpy(detail + k, names.text, names.used);
		k += (int)names.used;
	}
	return answer(reply, cap, FZN_REPLY_OK, detail, (size_t)k);
}

/* `list sharer [FROM]`: `ok TOTAL FROM KEY,KIND,NAME ...`, the users whose
 * shared trees this node holds, a page at a time. KIND is how this host
 * knows the user: `contact` (NAME its contact name), `group` (NAME `@GROUP`,
 * a held group listing it -- a member who shared with a group, sec 630, and
 * is no contact here) or `gone` (NAME `-`). A tree is always a USER's: a
 * note shared with a group lands in the sharing member's tree, so a row's
 * key is never a group's. sec 640.
 *
 * `list sharer @GROUP [FROM]`, sec 837: only the sharers who are members of
 * GROUP -- this host's name for it, or its id in hex -- whatever else they
 * are here, so a group's notebook is found whether or not its members are
 * contacts too. A contact is listed as one above, and fuzzypickles' group
 * notebook, looking for `group` rows, found nobody who was both. */
/* THE SHARERS' KEYS, `list sharer [@GROUP]`'s and the binary `sharers`'
 * (sec 2002): into `sharers_held`, `*count` of them, GROUP's members alone
 * where `group` names one. NULL, or the refusal's words, `*malformed` set
 * for a group that is no name. */
static uint8_t (*sharers_held)[FZN_PUBKEY_LEN];

static const char *sharers_gather(fzn_node_notes_t *n, const uint8_t *group, size_t group_len, size_t *count,
                                  int *malformed)
{
	uint8_t group_id[FZN_GROUP_ID_LEN];
	size_t i, kept;

	*count = 0;
	*malformed = 0;
	if (!sharers_held && !(sharers_held = malloc(FZN_NOTES_RECEIVED_ROWS * (size_t)FZN_PUBKEY_LEN)))
		return "no memory to list sharers";
	if (group_len) {
		fzn_contact_err_t gerr = fzn_node_group_find(n->store.ops, (const char *)group, group_len, group_id);

		if (gerr == FZN_CONTACT_ERR_ABSENT)
			return "no such group here";
		if (gerr != FZN_CONTACT_OK) {
			*malformed = 1;
			return "not a group's name";
		}
	}
	if (fzn_notes_received_sharers(n->store.ops, sharers_held, FZN_NOTES_RECEIVED_ROWS, count) != FZN_NOTES_OK)
		return "the shared trees would not list";
	/* THE GROUP'S MEMBERS ALONE, where one was named. */
	for (i = 0, kept = 0; group_len && i < *count; i++) {
		static fzn_group_held_t in;
		size_t g;

		if (fzn_node_group_ids_of(n->store.ops, sharers_held[i], &in) != FZN_CONTACT_OK)
			continue;
		for (g = 0; g < in.n; g++)
			if (memcmp(in.ids[g], group_id, FZN_GROUP_ID_LEN) == 0) {
				memmove(sharers_held[kept++], sharers_held[i], FZN_PUBKEY_LEN);
				break;
			}
	}
	if (group_len)
		*count = kept;
	return NULL;
}

/* HOW THIS HOST KNOWS SHARER `key`: 0 a contact, `who` its name; 1 a
 * member of a group held here, `who` the group's name, empty where it has
 * none; 2 neither, `who` empty. */
static int sharer_fact(fzn_node_notes_t *n, const uint8_t key[FZN_PUBKEY_LEN], char who[FZN_CONTACT_NAME_MAX + 1u],
                       size_t *who_len)
{
	static fzn_group_held_t in;
	fzn_contact_t contact;

	*who_len = 0;
	if (fzn_contact_get(n->store.ops, key, &contact) == FZN_CONTACT_OK) {
		memcpy(who, contact.name, contact.name_len);
		*who_len = contact.name_len;
		return 0;
	}
	if (fzn_node_group_ids_of(n->store.ops, key, &in) == FZN_CONTACT_OK && in.n) {
		if (fzn_node_group_name(n->store.ops, in.ids[0], who, who_len) != FZN_CONTACT_OK)
			*who_len = 0;
		return 1;
	}
	return 2;
}

static size_t list_sharers(fzn_node_notes_t *n, const uint8_t *at, size_t left, char *reply,
                           size_t cap)
{
	static char detail[FZN_REPLY_MAX];
	static const char *const KIND[] = { "contact", "group", "gone" };
	size_t limit = fzn_reply_ok_room(cap);
	size_t count = 0, from = 0, used, i;
	const uint8_t *w, *group = NULL;
	size_t w_len, group_len = 0;
	int m, have_word, malformed = 0;
	const char *refused;

	have_word = fzn_next_word_before_text(&at, &left, &w, &w_len);
	if (have_word && w_len > 1u && w[0] == '@') {
		group = w + 1;
		group_len = w_len - 1u;
		have_word = fzn_next_word_before_text(&at, &left, &w, &w_len);
	}
	if (have_word)
		for (i = 0; i < w_len; i++) {
			if (w[i] < '0' || w[i] > '9' || from > FZN_NOTES_RECEIVED_ROWS)
				return say(reply, cap, FZN_REPLY_MALFORMED, "not an index");
			from = (from * 10u) + (size_t)(w[i] - '0');
		}
	refused = sharers_gather(n, group, group_len, &count, &malformed);
	if (refused)
		return say(reply, cap, malformed ? FZN_REPLY_MALFORMED : FZN_REPLY_ERROR, refused);
	if (from > count)
		return say(reply, cap, FZN_REPLY_MALFORMED, "past the last sharer");
	m = snprintf(detail, sizeof(detail), "%zu %zu", count, from);
	if (m < 0 || (size_t)m >= limit)
		return 0;
	used = (size_t)m;
	for (i = from; i < count; i++) {
		char name[FZN_CONTACT_NAME_MAX + 1u], who[FZN_CONTACT_NAME_WORD_MAX + 2u];
		size_t name_len = 0, who_len = 1u, e;
		const int k = sharer_fact(n, sharers_held[i], name, &name_len);
		const char *kind = KIND[k];

		/* A CONTACT by its name, a group member as `@GROUP`, else `-`; a
		 * name one escaped word, sec 2037. */
		who[0] = '-';
		if (k == 0 && (e = fzn_contact_name_escape(name, name_len, who, sizeof(who))) != 0u) {
			who_len = e;
		} else if (k == 1 && name_len && (e = fzn_contact_name_escape(name, name_len, who + 1, sizeof(who) - 1u)) != 0u) {
			who[0] = '@';
			who_len = 1u + e;
		}
		if (limit - used < 1u + ID_HEX + 1u + strlen(kind) + 1u + who_len)
			break;
		detail[used++] = ' ';
		hex_of(sharers_held[i], FZN_PUBKEY_LEN, detail + used);
		used += ID_HEX;
		detail[used++] = ',';
		memcpy(detail + used, kind, strlen(kind));
		used += strlen(kind);
		detail[used++] = ',';
		memcpy(detail + used, who, who_len);
		used += who_len;
	}
	return answer(reply, cap, FZN_REPLY_OK, detail, used);
}

/* `list shared NAME PARENT [FROM]` and `get shared NAME ID ...`: the note
 * verbs' reads, over the tree the contact NAME shared with this node. sec
 * 437. Nothing writes there but pulling. NAME may be the sharer's key, as
 * `list sharer` prints it -- the only name a group member who is no
 * contact here has (sec 640). */
static fzn_notes_received_t shared_seam;
static fzn_persist_ops_t shared_ops;

/* THE TREE `key` SHARED with this node, opened into `store`. */
static int open_shared(fzn_node_notes_t *n, const uint8_t key[FZN_PUBKEY_LEN], fzn_notes_store_t *store)
{
	if (fzn_notes_received_ops(&shared_seam, n->store.ops, n->store.hash, key, &shared_ops)
	            != FZN_NOTES_OK
	    || fzn_notes_store_init(store, &shared_ops, n->store.hash) != FZN_NOTES_OK)
		return 0;
	/* A VIEW KEPT, as this host's own is, sec 942: `ops` is this call's, and at one
	 * address each call, so the stamp is what tells two sharers apart. */
	store->stamp = fzn_notes_received_stamp;
	store->stamp_ctx = &shared_seam;
	return 1;
}

static const uint8_t *sharer_of(const fzn_node_notes_t *n, const fzn_notes_store_t *store)
{
	return store == &n->store || store->stamp_ctx != &shared_seam ? NULL : shared_seam.sharer;
}

static size_t read_shared(fzn_node_notes_t *n, int listing, const uint8_t *at, size_t left,
                          char *reply, size_t cap)
{
	fzn_notes_store_t store;
	fzn_contact_t contact;
	fzn_contact_err_t cerr;
	const uint8_t *name;
	size_t name_len;

	if (!fzn_next_word_before_text(&at, &left, &name, &name_len))
		return say(reply, cap, FZN_REPLY_MALFORMED,
		           listing ? "list shared NAME PARENT [FROM]" : "get shared NAME ID ...");
	if (name_len == ID_HEX && parse_id(name, name_len, contact.key))
		cerr = FZN_CONTACT_OK;
	else
		cerr = fzn_contact_find(n->store.ops, (const char *)name, name_len, &contact);
	if (cerr != FZN_CONTACT_OK)
		return say(reply, cap,
		           cerr == FZN_CONTACT_ERR_NAME ? FZN_REPLY_MALFORMED : FZN_REPLY_ERROR,
		           fzn_contact_err_str(cerr));
	if (!open_shared(n, contact.key, &store))
		return say(reply, cap, FZN_REPLY_ERROR, "the shared notes would not open");
	return listing ? list(n, &store, 1, at, left, reply, cap) : get(n, &store, at, left, reply, cap);
}

/* ---- the notes store of the one search, sec 1287 step 4 ------------------ */

static void shared_scope(fzn_node_notes_t *n, const uint8_t *sender, const uint8_t *only,
                         fzn_notes_sync_scope_t *scope);
static void scope_of(fzn_node_notes_t *n, const uint8_t *sender, int direct, const uint8_t *only,
                     fzn_notes_sync_scope_t *scope);

/* THE MOST NOTES ONE SEARCH OPENS, newest edited first: each is a blob
 * opened and its text scored, and a search must answer within its asker's
 * deadline (3 s, sec 1287), so a tree of a quarter of a million notes is
 * searched as far as its newest this many. */
#ifndef FZN_NODE_NOTES_SEARCH_OPENS
#define FZN_NODE_NOTES_SEARCH_OPENS 4096u
#endif
/* THE MOST SHARERS' TREES ONE SEARCH WALKS, besides this node's own. */
#define NOTES_SEARCH_SHARERS 256u

struct by_edit {
	uint64_t edited;
	uint32_t at;
};

static int newest_first(const void *a, const void *b)
{
	const struct by_edit *x = a, *y = b;

	return x->edited < y->edited ? 1 : x->edited > y->edited ? -1 : (x->at > y->at) - (x->at < y->at);
}

/* THE BETTER OF A FIELD'S SCORE and the best so far: the field it came
 * from kept, for the snippet. */
static void score_field(const fzn_search_query_t *q, const uint8_t *text, size_t len, unsigned *best,
                        const uint8_t **from, size_t *from_len)
{
	unsigned s;

	if (!len)
		return;
	s = fzn_search_score(&q->words, (const char *)text, len);
	if (s > *best) {
		*best = s;
		*from = text;
		*from_len = len;
	}
}

/* WHICH NOTE IT IS, sec 2195, before the words found in it: a person who looks
 * for "the hut's telephone" knows the note by its title. A third of the room at
 * most, the words found keeping the rest. */
static void title_before(fzn_search_hit_t *h, const uint8_t *title, size_t len)
{
	static const char THEN[] = ": ";
	char found[FZN_SEARCH_SNIPPET_MAX];
	size_t left = h->snippet_len;

	if (len > FZN_SEARCH_SNIPPET_MAX / 3u)
		for (len = FZN_SEARCH_SNIPPET_MAX / 3u; len && (title[len] & 0xc0u) == 0x80u; len--)
			;
	if (!len)
		return;
	if (left > FZN_SEARCH_SNIPPET_MAX - len - 2u)
		for (left = FZN_SEARCH_SNIPPET_MAX - len - 2u; left && ((uint8_t)h->snippet[left] & 0xc0u) == 0x80u; left--)
			;
	memcpy(found, h->snippet, left);
	memcpy(h->snippet, title, len);
	memcpy(h->snippet + len, THEN, 2u);
	memcpy(h->snippet + len + 2u, found, left);
	h->snippet_len = len + 2u + left;
	h->snippet[h->snippet_len] = '\0';
}

/* A KIND's OWN FACET, sec 1649, as sec 1616 names them: a task's status,
 * `open` or `done`; an event's month, `YYYY-MM` of its start as written;
 * a mail's sender, the address alone, lowered. None where it does not
 * read. */
static void kind_facet(uint16_t type, const fzn_note_t *note, fzn_search_hit_t *h)
{
	if (type == FZN_NOTE_TYPE_TASK) {
		const int done = fzn_task_done(note->text, note->text_len);

		(void)fzn_search_facet_add(h, "status", done ? "done" : "open", 4u);
	} else if (type == FZN_NOTE_TYPE_EVENT) {
		fzn_item_field_t f;
		size_t i;

		for (i = 0; fzn_item_field(note->text, note->text_len, i, &f); i++)
			if (f.kind == FZN_EVENT_START && f.value_len >= 6u) {
				char month[8];
				size_t k;

				for (k = 0; k < 6u; k++)
					if (f.value[k] < '0' || f.value[k] > '9')
						return;
				memcpy(month, f.value, 4u);
				month[4] = '-';
				memcpy(month + 5, f.value + 4, 2u);
				(void)fzn_search_facet_add(h, "month", month, 7u);
				return;
			}
	} else if (type == FZN_NOTE_TYPE_MAIL) {
		static char from[1024];
		char address[FZN_SEARCH_FACET_VALUE_MAX + 1u];
		const size_t head = fzn_mail_body_at(note->text, note->text_len);
		size_t n = 0, a, b, k;

		if (!fzn_mail_header(note->text, head, "from", 0, from, sizeof(from), &n))
			return;
		/* `Name <a@b>`, or the address bare. */
		for (a = 0; a < n && from[a] != '<'; a++)
			;
		if (a < n) {
			for (b = ++a; b < n && from[b] != '>'; b++)
				;
		} else {
			for (a = 0; a < n && (from[a] == ' ' || from[a] == '\t'); a++)
				;
			for (b = n; b > a && (from[b - 1u] == ' ' || from[b - 1u] == '\t'); b--)
				;
		}
		if (b <= a || b - a > FZN_SEARCH_FACET_VALUE_MAX || !memchr(from + a, '@', b - a))
			return;
		for (k = 0; k < b - a; k++)
			address[k] = (char)(from[a + k] >= 'A' && from[a + k] <= 'Z' ? from[a + k] + 32 : from[a + k]);
		(void)fzn_search_facet_add(h, "from", address, b - a);
	}
}

/* ONE TREE'S NOTES: its title, its text or its items, and its labels, each
 * scored and the best taken -- from the note alone, so every host holding
 * it scores it alike. A note pending purge, trashed, or whose content is
 * not here is not searched. Keyed by the note's id, which every host knows
 * it by; timed by its last edit. *opens counts down the budget. */
static int search_tree(const fzn_node_notes_t *n, const fzn_notes_store_t *store, const fzn_search_query_t *q,
                       const fzn_notes_sync_scope_t *scope, fzn_search_emit_t emit, void *emit_ctx, size_t *opens)
{
	static struct by_edit *order;
	static fzn_note_t note;
	static uint8_t record[FZN_RECORD_MAX_LEN];
	static fzn_search_filter_named_t asked;
	size_t i, k = 0;

	fzn_search_filter_named_read(&asked, q->filter, q->filter_len);
	if (!order && !(order = malloc(FZN_NOTES_MAX * sizeof(*order))))
		return 0;
	if (fzn_notes_view_load(store, view) != FZN_NOTES_OK)
		return 0;
	for (i = 0; i < view->count; i++) {
		fzn_note_meta_t meta;

		if (fzn_note_meta_open(view->nodes[i].content_type, view->nodes[i].content,
		                       view->nodes[i].content_len, &meta)
		            != FZN_NOTE_OK
		    || (meta.flags & FZN_NOTE_FLAG_TRASHED))
			continue;
		order[k].edited = meta.edited_at_ms;
		order[k++].at = (uint32_t)i;
	}
	qsort(order, k, sizeof(*order), newest_first);
	for (i = 0; i < k && *opens; i++) {
		const fzn_tree_node_t *node = &view->nodes[order[i].at];
		fzn_note_meta_t meta;
		fzn_search_hit_t h;
		const uint8_t *from = NULL;
		size_t from_len = 0, at = 0, label;
		unsigned best = 0;
		int pass;

		if (fzn_notes_purge_pending(store, node->id)
		    || fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK)
			continue;
		/* A CONTACT ASKING is answered a claim its share serves it, judged
		 * as the share's sync judges it -- its floor included (sec 655). */
		if (scope) {
			fzn_record_t rec;
			size_t len = 0;

			if (fzn_notes_get(store, node->id, view->writers[order[i].at], record, sizeof(record), &len)
			            != FZN_NOTES_OK
			    || fzn_record_open(record, len, &rec) != FZN_RECORD_OK
			    || !fzn_notes_sync_scope_admits(scope, rec))
				continue;
		}
		(*opens)--;
		if (read_note(n, store, node, &meta, &note) != FZN_NOTES_OK)
			continue;
		score_field(q, note.title, note.title_len, &best, &from, &from_len);
		if (node->content_type == FZN_NOTE_TYPE_LIST) {
			fzn_note_item_t item;

			while (fzn_note_item_next(&note, &at, &item) == FZN_NOTE_OK)
				score_field(q, item.text, item.text_len, &best, &from, &from_len);
		} else if (node->content_type == FZN_NOTE_TYPE_NOTE) {
			score_field(q, note.text, note.text_len, &best, &from, &from_len);
		} else if (node->content_type == FZN_NOTE_TYPE_PERSON) {
			/* AN ENTRY's VALUES, sec 1621: a mail address, a phone
			 * number, a street -- never the body's own bytes. */
			fzn_person_field_t field;
			size_t fi;

			for (fi = 0; fzn_person_field(note.text, note.text_len, fi, &field); fi++)
				if (field.kind != FZN_PERSON_OTHER && field.kind != FZN_PERSON_UID)
					score_field(q, field.value, field.value_len, &best, &from, &from_len);
		} else if (node->content_type == FZN_NOTE_TYPE_EVENT) {
			/* AN EVENT's PLACE AND WORDS, sec 1626. */
			fzn_item_field_t field;
			size_t fi;

			for (fi = 0; fzn_item_field(note.text, note.text_len, fi, &field); fi++)
				if (field.kind == FZN_EVENT_LOCATION || field.kind == FZN_EVENT_DESCRIPTION)
					score_field(q, field.value, field.value_len, &best, &from, &from_len);
		} else if (node->content_type == FZN_NOTE_TYPE_TASK) {
			/* A TASK's PLACE AND WORDS, sec 1629. */
			fzn_item_field_t field;
			size_t fi;

			for (fi = 0; fzn_item_field(note.text, note.text_len, fi, &field); fi++)
				if (field.kind == FZN_TASK_LOCATION || field.kind == FZN_TASK_DESCRIPTION)
					score_field(q, field.value, field.value_len, &best, &from, &from_len);
		} else if (node->content_type == FZN_NOTE_TYPE_MAIL) {
			/* A MAIL's SENDER, RECIPIENTS AND TEXT, sec 1636, the
			 * headers' encoded words decoded -- never the raw bytes,
			 * whose base64 would match nothing a person types. Each in
			 * its own buffer, since the best is shown after. */
			static char raw[4096], who[3][4096], text[FZN_NOTE_TEXT_MAX];
			static const char *const addressed[3] = { "from", "to", "cc" };
			const size_t head = fzn_mail_body_at(note.text, note.text_len);
			size_t raw_n = 0, n_out = 0, w;

			for (w = 0; w < 3u; w++)
				if (fzn_mail_header(note.text, head, addressed[w], 0, raw, sizeof(raw), &raw_n)
				    && fzn_mail_words(raw, raw_n, who[w], sizeof(who[w]), &n_out))
					score_field(q, (const uint8_t *)who[w], n_out, &best, &from, &from_len);
			if (fzn_mail_text(note.text, note.text_len, text, sizeof(text), &n_out))
				score_field(q, (const uint8_t *)text, n_out, &best, &from, &from_len);
		}
		for (label = 0; label < fzn_note_label_count(&note); label++) {
			const uint8_t *l;
			size_t l_len;

			if (fzn_note_label(&note, label, &l, &l_len) == FZN_NOTE_OK)
				score_field(q, l, l_len, &best, &from, &from_len);
		}
		if (!best)
			continue;
		memset(&h, 0, sizeof(h));
		memcpy(h.store, "notes", 6u);
		memcpy(h.key, node->id, FZN_TREE_ID_LEN);
		h.key_len = FZN_TREE_ID_LEN;
		h.score = best;
		h.time_ms = meta.edited_at_ms;
		/* THE FIELD THAT SCORED BEST is what the snippet shows. */
		fzn_search_snippet(q, (const char *)from, from_len, &h);
		if (from != note.title)
			title_before(&h, note.title, note.title_len);
		/* ITS FACETS, sec 1332, the same on every host that holds it: a
		 * note or a checklist, and its labels while the hit has room --
		 * those the query's filter names first (sec 1468), or a note's
		 * fourth label could never be filtered by. */
		if (node->content_type == FZN_NOTE_TYPE_LIST)
			(void)fzn_search_facet_add(&h, "kind", "list", 4u);
		else if (node->content_type == FZN_NOTE_TYPE_NOTE)
			(void)fzn_search_facet_add(&h, "kind", "note", 4u);
		else if (node->content_type == FZN_NOTE_TYPE_PERSON)
			(void)fzn_search_facet_add(&h, "kind", "person", 6u);
		else if (node->content_type == FZN_NOTE_TYPE_EVENT)
			(void)fzn_search_facet_add(&h, "kind", "event", 5u);
		else if (node->content_type == FZN_NOTE_TYPE_TASK)
			(void)fzn_search_facet_add(&h, "kind", "task", 4u);
		else if (node->content_type == FZN_NOTE_TYPE_MAIL)
			(void)fzn_search_facet_add(&h, "kind", "mail", 4u);
		for (pass = 0; pass < 2; pass++) {
			/* ITS KIND's OWN FACET, sec 1649, after the labels the
			 * filter names and before the rest: it displaces only a
			 * label nobody asked for. */
			if (pass == 1)
				kind_facet(node->content_type, &note, &h);
			for (label = 0; label < fzn_note_label_count(&note); label++) {
				const uint8_t *l;
				size_t l_len;

				if (fzn_note_label(&note, label, &l, &l_len) == FZN_NOTE_OK
				    && fzn_search_filter_names(&asked, "label", 5u, (const char *)l, l_len) == (pass == 0))
					(void)fzn_search_facet_add(&h, "label", (const char *)l, l_len);
			}
		}
		if (!emit(emit_ctx, &h))
			return 1;
	}
	/* STOPPED SHORT, sec 1328: the opening budget spent with notes it
	 * never looked at. */
	return i < k ? 2 : 1;
}

int fzn_node_notes_search(void *ctx, const fzn_search_query_t *q, const uint8_t *asker, fzn_search_emit_t emit,
                          void *emit_ctx)
{
	static uint8_t (*sharers)[FZN_PUBKEY_LEN];
	fzn_node_notes_t *n = ctx;
	size_t opens = FZN_NODE_NOTES_SEARCH_OPENS, count = 0, i;

	if (!n || !q || !emit || !n->open)
		return 0;
	/* A CONTACT ASKING, sec 1287 step 4: what this user shared with it, of
	 * this user's own tree, and nothing of the trees others shared here --
	 * those are theirs to share. */
	if (asker) {
		fzn_notes_sync_scope_t scope;

		/* WITHIN A GROUP, sec 1401: what the member reads of the notes
		 * shared with that one group, from its joining on as ever. */
		shared_scope(n, asker, q->within, &scope);
		return search_tree(n, &n->store, q, &scope, emit, emit_ctx, &opens);
	}
	/* WITHIN A GROUP, sec 1400, for this user: its own notes shared with
	 * the group, whose share row is filed under the group's id (sec 471).
	 * The trees others shared here are not drawn apart by group, and are
	 * left out. */
	if (q->within) {
		fzn_notes_sync_scope_t scope;

		scope_of(n, q->within, 1, NULL, &scope);
		return search_tree(n, &n->store, q, &scope, emit, emit_ctx, &opens);
	}
	{
		const int own = search_tree(n, &n->store, q, NULL, emit, emit_ctx, &opens);

		if (!own)
			return 0;
		if (own == 2)
			return 2;
	}
	/* AND EVERY TREE SHARED WITH THIS USER (sec 437), each note keyed by
	 * its own id, which is random and so its sharer's too. */
	if (!sharers && !(sharers = malloc(NOTES_SEARCH_SHARERS * (size_t)FZN_PUBKEY_LEN)))
		return 1;
	if (fzn_notes_received_sharers(n->store.ops, sharers, NOTES_SEARCH_SHARERS, &count) != FZN_NOTES_OK)
		return 1;
	for (i = 0; i < count && opens; i++) {
		fzn_notes_store_t store;

		if (open_shared(n, sharers[i], &store) && search_tree(n, &store, q, NULL, emit, emit_ctx, &opens) == 2)
			return 2;
	}
	return i < count ? 2 : 1;
}

static int binary_status(fzn_node_notes_put_t put, void *ctx, fzn_status_t code, const char *why)
{
	uint8_t out[FZN_STATUS_LEN_MAX];
	size_t len = fzn_status_write(out, sizeof(out), code, why);

	return len && put(ctx, out, len);
}

/* WHETHER THE REQUEST BEING ANSWERED WROTE ANYTHING, for fzn_node_notes_binary. */
static int binary_took;

/* `ok` TO A WRITE, sec 2208: said here and nowhere else, so that one is told to
 * the caller as a verb's is, whatever it answers besides. */
static int took_status(fzn_node_notes_put_t put, void *ctx)
{
	binary_took = 1;
	return binary_status(put, ctx, FZN_STATUS_OK, NULL);
}

/* AND WITH THE ROW IT ANSWERS: written also where the asker is gone. */
static int took_row(fzn_node_notes_put_t put, void *ctx, const uint8_t *row, size_t len)
{
	binary_took = 1;
	return put(ctx, row, len) && took_status(put, ctx);
}

/* A VERB'S ANSWER AS A STATUS, sec 1218: `ok ...` ok; `denied WHY`
 * denied; anything else an error with its words -- never malformed, which a
 * client takes for a node reading no binary and asks again in text. */
static int verb_status(fzn_node_notes_put_t put, void *ctx, const char *reply, size_t len)
{
	char why[FZN_STATUS_WHY_MAX + 1u];
	const char *sp;
	size_t n;

	while (len && (reply[len - 1u] == '\n' || reply[len - 1u] == '\r'))
		len--;
	if (len >= 2u && memcmp(reply, "ok", 2u) == 0 && (len == 2u || reply[2] == ' '))
		return took_status(put, ctx);
	sp = memchr(reply, ' ', len);
	n = sp ? len - (size_t)(sp + 1 - reply) : 0u;
	if (n > FZN_STATUS_WHY_MAX)
		n = FZN_STATUS_WHY_MAX;
	memcpy(why, sp ? sp + 1 : "", n);
	why[n] = '\0';
	return binary_status(put, ctx,
	                     len >= 6u && memcmp(reply, "denied", 6u) == 0 ? FZN_STATUS_DENIED : FZN_STATUS_ERROR,
	                     n ? why : "the note would not change");
}

static size_t add(fzn_node_notes_t *n, uint16_t type, const uint8_t *at, size_t left, char *reply,
                  size_t cap);
static size_t set(fzn_node_notes_t *n, const uint8_t *at, size_t left, char *reply, size_t cap);
static size_t change_item(fzn_node_notes_t *n, int add, const uint8_t *at, size_t left, char *reply,
                          size_t cap);
static size_t change_share(fzn_node_notes_t *n, int add, const uint8_t *at, size_t left, char *reply,
                           size_t cap);
static size_t empty_trash(fzn_node_notes_t *n, char *reply, size_t cap);
static size_t add_attachment(fzn_node_notes_t *n, const uint8_t *at, size_t left, char *reply, size_t cap);

/* ROOM BEFORE A STAGED TEXT for its note's id, row, seen and ` text `. */
#define HEAD_ROOM 128u

/* A BINARY WRITE'S ROW AND SEEN, sec 2011, as the verb's words after the
 * note's id: ` row N` for a ROW past 0, from 0 as the verb counts, and `
 * seen HASH` for a SEEN not all zeros. What `arg` holds from `used` on. */
static size_t version_words(uint16_t row, const uint8_t seen[FZN_NOTE_BASE_LEN], uint8_t *arg, size_t room)
{
	static const uint8_t none[FZN_NOTE_BASE_LEN];
	size_t used = 0;
	int k;

	if (row) {
		k = snprintf((char *)arg, room, " row %u", (unsigned)row - 1u);
		if (k < 0 || (size_t)k >= room)
			return 0;
		used = (size_t)k;
	}
	if (memcmp(seen, none, FZN_NOTE_BASE_LEN) != 0 && room - used > 6u + 2u * FZN_NOTE_BASE_LEN) {
		memcpy(arg + used, " seen ", 6u);
		hex_of(seen, FZN_NOTE_BASE_LEN, (char *)arg + used + 6u);
		used += 6u + 2u * FZN_NOTE_BASE_LEN;
	}
	return used;
}

static int binary_write(fzn_node_notes_t *n, situ_view_t v, fzn_node_notes_put_t put, void *put_ctx)
{
	/* 11, KEEP, sec 2023: the version the row names made the note. */
	static const char *const FIELD[] = { "", "title", "labels", "colour", "parent", "pin", "unpin",
		                             "trash", "untrash", "archive", "unarchive", "keep" };
	static uint8_t arg[2u * FZN_TREE_ID_LEN + 32u + 3u * FZN_NOTE_LABELS_MAX + 8000u];
	static char reply[FZN_REPLY_MAX];
	static uint8_t row[64], out[72];
	situ_view_t b;
	size_t used = 0, r = 0, written = 0;
	uint32_t row_len = 0, out_len = 0;
	unsigned op = (unsigned)fzn_notes_local_message_op_get(v);

	if (op == FZN_NOTES_LOCAL_OP_ADD || op == FZN_NOTES_LOCAL_OP_ADD_ASKED) {
		/* WHAT AN ASKED ID MADE, sec 2027: kept for the repeat a client
		 * sends after waiting out its answer. */
		static fzn_node_asked_t asked_notes;
		uint8_t id[FZN_TREE_ID_LEN];
		const uint8_t *asked = NULL, *parent, *title;
		size_t title_len;
		uint16_t type;

		if (op == FZN_NOTES_LOCAL_OP_ADD) {
			if (fzn_notes_local_message_body_add_view(v, &b) != SITU_OK)
				return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not a note to add");
			type = fzn_notes_local_add_content_type_get(b);
			parent = fzn_notes_local_add_parent_ptr(b);
			title = fzn_notes_local_add_title_ptr(b);
			title_len = fzn_notes_local_add_title_len(b);
		} else {
			if (fzn_notes_local_message_body_add_asked_view(v, &b) != SITU_OK)
				return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not a note to add");
			asked = fzn_notes_local_add_asked_asked_ptr(b);
			type = fzn_notes_local_add_asked_content_type_get(b);
			parent = fzn_notes_local_add_asked_parent_ptr(b);
			title = fzn_notes_local_add_asked_title_ptr(b);
			title_len = fzn_notes_local_add_asked_title_len(b);
		}
		if (asked && fzn_node_asked_find(&asked_notes, asked, now(n), id)) {
			/* ASKED AGAIN: the note made the first time, and none made now. */
			if (fzn_notes_local_added_build(row, sizeof(row), id, &row_len) != SITU_OK
			    || fzn_notes_local_message_build_added(out, sizeof(out), (uint8_t)FZN_CMD_NOTES, row, row_len,
			                                           &out_len)
			               != SITU_OK)
				return binary_status(put, put_ctx, FZN_STATUS_ERROR, "the note's id would not write");
			return put(put_ctx, out, out_len) && binary_status(put, put_ctx, FZN_STATUS_OK, NULL);
		}
		hex_of(parent, FZN_TREE_ID_LEN, (char *)arg);
		used = 2u * FZN_TREE_ID_LEN;
		arg[used++] = ' ';
		memcpy(arg + used, title, title_len);
		used += title_len;
		r = add(n, type, arg, used, reply, sizeof(reply));
		/* `ok ID`: the id as a row, then ok. */
		if (r < 3u + 2u * FZN_TREE_ID_LEN || memcmp(reply, "ok ", 3u) != 0)
			return verb_status(put, put_ctx, reply, r);
		if (!parse_id((const uint8_t *)reply + 3, 2u * FZN_TREE_ID_LEN, id))
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "the note's id would not write");
		/* NOT KEPT, NOT LOST: the note stands, and a repeat makes another. */
		if (asked)
			(void)fzn_node_asked_keep(&asked_notes, asked, id, now(n));
		if (fzn_notes_local_added_build(row, sizeof(row), id, &row_len) != SITU_OK
		    || fzn_notes_local_message_build_added(out, sizeof(out), (uint8_t)FZN_CMD_NOTES, row, row_len,
		                                           &out_len)
		               != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "the note's id would not write");
		return took_row(put, put_ctx, out, out_len);
	}
	/* A SHARE, sec 1220: `add|remove share SUBTREE NAME [backfill 0|1]`. */
	if (op == FZN_NOTES_LOCAL_OP_SHARE) {
		if (fzn_notes_local_message_body_share_view(v, &b) != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not a share");
		hex_of(fzn_notes_local_share_subtree_ptr(b), FZN_TREE_ID_LEN, (char *)arg);
		used = 2u * FZN_TREE_ID_LEN;
		arg[used++] = ' ';
		/* THE NAME ONE ESCAPED WORD, sec 2037: copied raw, "Our family"
		 * was the group `Our` and a stray word, and the share answered its
		 * usage (fuzzypickles 20261225T0038Z). */
		{
			const size_t k = fzn_contact_who_word(fzn_notes_local_share_name_ptr(b),
			                                      fzn_notes_local_share_name_len(b), (char *)arg + used,
			                                      sizeof(arg) - used);

			if (!k)
				return binary_status(put, put_ctx, FZN_STATUS_MALFORMED,
				                     "a share's contact or group is one name, or a key");
			used += k;
		}
		if (fzn_notes_local_share_add_get(b) && fzn_notes_local_share_catch_up_get(b) < 2u)
			used += (size_t)snprintf((char *)arg + used, sizeof(arg) - used, " backfill %u",
			                         (unsigned)fzn_notes_local_share_catch_up_get(b));
		r = change_share(n, fzn_notes_local_share_add_get(b) != 0u, arg, used, reply, sizeof(reply));
		return verb_status(put, put_ctx, reply, r);
	}
	/* THE TRASH EMPTIED, sec 1220: `ok QUEUED PENDING` as a row, then ok. */
	if (op == FZN_NOTES_LOCAL_OP_TRASH_EMPTY) {
		unsigned long long queued = 0, pending = 0;

		r = empty_trash(n, reply, sizeof(reply));
		if (r < 3u || memcmp(reply, "ok ", 3u) != 0 || sscanf(reply + 3, "%llu %llu", &queued, &pending) != 2)
			return verb_status(put, put_ctx, reply, r);
		if (fzn_notes_local_trash_emptied_build(row, sizeof(row), (uint64_t)queued, (uint64_t)pending, &row_len)
		            != SITU_OK
		    || fzn_notes_local_message_build_trash_emptied(out, sizeof(out), (uint8_t)FZN_CMD_NOTES, row,
		                                                   row_len, &out_len)
		               != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "the trash's answer would not write");
		return took_row(put, put_ctx, out, out_len);
	}
	/* AN ATTACHMENT, sec 1220: `add attachment PARENT REF TITLE`, `ok ID`. */
	if (op == FZN_NOTES_LOCAL_OP_ATTACH) {
		uint8_t id[FZN_TREE_ID_LEN];

		if (fzn_notes_local_message_body_attach_view(v, &b) != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not an attachment");
		hex_of(fzn_notes_local_attach_parent_ptr(b), FZN_TREE_ID_LEN, (char *)arg);
		used = 2u * FZN_TREE_ID_LEN;
		arg[used++] = ' ';
		hex_of(fzn_notes_local_attach_ref_ptr(b), 72u, (char *)arg + used);
		used += 144u;
		arg[used++] = ' ';
		memcpy(arg + used, fzn_notes_local_attach_title_ptr(b), fzn_notes_local_attach_title_len(b));
		used += fzn_notes_local_attach_title_len(b);
		r = add_attachment(n, arg, used, reply, sizeof(reply));
		if (r < 3u + 2u * FZN_TREE_ID_LEN || memcmp(reply, "ok ", 3u) != 0)
			return verb_status(put, put_ctx, reply, r);
		if (!parse_id((const uint8_t *)reply + 3, 2u * FZN_TREE_ID_LEN, id)
		    || fzn_notes_local_added_build(row, sizeof(row), id, &row_len) != SITU_OK
		    || fzn_notes_local_message_build_added(out, sizeof(out), (uint8_t)FZN_CMD_NOTES, row, row_len,
		                                           &out_len)
		               != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "the attachment's id would not write");
		return took_row(put, put_ctx, out, out_len);
	}
	/* A NOTE'S TEXT IN PIECES, sec 1219: staged in order, then saved as
	 * `set note ID text` would -- a checklist refused as the verb refuses
	 * it. One text staged at a time, as one user writes one note; a piece
	 * at offset 0 begins again, and one out of order is refused, the
	 * staging dropped. */
	if (op == FZN_NOTES_LOCAL_OP_TEXT) {
		static uint8_t staged_id[FZN_TREE_ID_LEN];
		/* THE ID, ITS ROW AND SEEN (sec 2011), ` text `, then the text. */
		static uint8_t staged[HEAD_ROOM + FZN_NOTE_TEXT_MAX];
		static size_t staged_have, staged_total;
		static int staging;
		size_t head;
		uint32_t total, offset, piece_len;

		if (fzn_notes_local_message_body_text_view(v, &b) != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not a piece of text");
		total = fzn_notes_local_text_total_get(b);
		offset = fzn_notes_local_text_offset_get(b);
		piece_len = fzn_notes_local_text_piece_len(b);
		if (offset == 0u) {
			memcpy(staged_id, fzn_notes_local_text_id_ptr(b), FZN_TREE_ID_LEN);
			staged_have = 0;
			staged_total = total;
			staging = 1;
		}
		if (!staging || memcmp(staged_id, fzn_notes_local_text_id_ptr(b), FZN_TREE_ID_LEN) != 0
		    || total != staged_total || offset != staged_have || piece_len > staged_total - staged_have) {
			staging = 0;
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "a piece of text out of order");
		}
		memcpy(staged + HEAD_ROOM + staged_have, fzn_notes_local_text_piece_ptr(b), piece_len);
		staged_have += piece_len;
		if (staged_have < staged_total)
			return binary_status(put, put_ctx, FZN_STATUS_OK, NULL);
		staging = 0;
		{
			static uint8_t text_was[FZN_NOTE_TEXT_MAX];

			/* THE TEXT MOVED BEHIND ITS HEAD, which is known only now. */
			memcpy(text_was, staged + HEAD_ROOM, staged_total);
			hex_of(staged_id, FZN_TREE_ID_LEN, (char *)staged);
			head = 2u * FZN_TREE_ID_LEN;
			head += version_words(fzn_notes_local_text_row_get(b), fzn_notes_local_text_seen_ptr(b),
			                      staged + head, HEAD_ROOM - head - 6u);
			memcpy(staged + head, " text ", 6u);
			head += 6u;
			memmove(staged + head, text_was, staged_total);
		}
		list_moved = 0;
		r = set(n, staged, head + staged_total, reply, sizeof(reply));
		if (list_moved)
			return binary_status(put, put_ctx, FZN_STATUS_BUSY, "the checklist was changed since it was read");
		return verb_status(put, put_ctx, reply, r);
	}
	if (op == FZN_NOTES_LOCAL_OP_CHANGE) {
		unsigned field;
		const uint8_t *value;
		size_t value_len;

		if (fzn_notes_local_message_body_change_view(v, &b) != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not a change");
		field = (unsigned)fzn_notes_local_change_field_get(b);
		value = fzn_notes_local_change_value_ptr(b);
		value_len = fzn_notes_local_change_value_len(b);
		if (field == 0u || field >= sizeof(FIELD) / sizeof(FIELD[0]))
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "no such field");
		hex_of(fzn_notes_local_change_id_ptr(b), FZN_TREE_ID_LEN, (char *)arg);
		used = 2u * FZN_TREE_ID_LEN;
		used += version_words(fzn_notes_local_change_row_get(b), fzn_notes_local_change_seen_ptr(b), arg + used,
		                      sizeof(arg) - used);
		used += (size_t)snprintf((char *)arg + used, sizeof(arg) - used, " %s", FIELD[field]);
		if (field == 1u) { /* the title, raw, the rest of the line */
			arg[used++] = ' ';
			memcpy(arg + used, value, value_len);
			used += value_len;
		} else if (field == 2u) { /* each label one escaped word */
			size_t at = 0;

			while (at < value_len) {
				const uint8_t *end = memchr(value + at, 0, value_len - at);
				size_t one = end ? (size_t)(end - (value + at)) : value_len - at;

				arg[used++] = ' ';
				if (escape(value + at, one, (char *)arg + used, sizeof(arg) - used, &written) < one)
					return binary_status(put, put_ctx, FZN_STATUS_ERROR, "labels past their bound");
				used += written;
				at += one + 1u;
			}
		} else if (field == 3u) { /* RRGGBBAA */
			if (value_len != 4u)
				return binary_status(put, put_ctx, FZN_STATUS_ERROR, "a colour is four bytes");
			arg[used++] = ' ';
			hex_of(value, 4u, (char *)arg + used);
			used += 8u;
		} else if (field == 4u) { /* the folder, by id */
			if (value_len != FZN_TREE_ID_LEN)
				return binary_status(put, put_ctx, FZN_STATUS_ERROR, "a folder is a 32-byte id");
			arg[used++] = ' ';
			hex_of(value, FZN_TREE_ID_LEN, (char *)arg + used);
			used += 2u * FZN_TREE_ID_LEN;
		} else if (value_len) {
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "that field takes no value");
		}
		r = set(n, arg, used, reply, sizeof(reply));
		return verb_status(put, put_ctx, reply, r);
	}
	/* AN ITEM OF A NAMED SHARER'S LIST, sec 2440, as the verb does one with
	 * the sharer held beside it. */
	if (op == FZN_NOTES_LOCAL_OP_ITEM_OF) {
		if (fzn_notes_local_message_body_item_of_view(v, &b) != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not an item");
		if ((r = no_content_store(n, reply, sizeof(reply))) != 0)
			return verb_status(put, put_ctx, reply, r);
		if ((fzn_notes_local_item_of_what_get(b) == ITEM_ADD) != (fzn_notes_local_item_of_text_len(b) > 0u))
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "an item added has its text, and a tick none");
		item_sharer = fzn_notes_local_item_of_sharer_ptr(b);
		r = shared_item(n, fzn_notes_local_item_of_id_ptr(b), fzn_notes_local_item_of_what_get(b),
		                fzn_notes_local_item_of_index_get(b), fzn_notes_local_item_of_text_ptr(b),
		                fzn_notes_local_item_of_text_len(b), reply, sizeof(reply));
		item_sharer = NULL;
		return verb_status(put, put_ctx, reply, r);
	}
	/* AN ITEM: `add item ID TEXT`, `set note ID item INDEX check|uncheck`,
	 * `remove item ID INDEX`. */
	if (fzn_notes_local_message_body_item_view(v, &b) != SITU_OK)
		return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not an item");
	hex_of(fzn_notes_local_item_id_ptr(b), FZN_TREE_ID_LEN, (char *)arg);
	used = 2u * FZN_TREE_ID_LEN;
	switch (fzn_notes_local_item_what_get(b)) {
	case 1u:
		arg[used++] = ' ';
		memcpy(arg + used, fzn_notes_local_item_text_ptr(b), fzn_notes_local_item_text_len(b));
		used += fzn_notes_local_item_text_len(b);
		r = change_item(n, 1, arg, used, reply, sizeof(reply));
		break;
	case 2u:
	case 3u:
		used += (size_t)snprintf((char *)arg + used, sizeof(arg) - used, " item %u %s",
		                         (unsigned)fzn_notes_local_item_index_get(b),
		                         fzn_notes_local_item_what_get(b) == 2u ? "check" : "uncheck");
		r = set(n, arg, used, reply, sizeof(reply));
		break;
	default:
		used += (size_t)snprintf((char *)arg + used, sizeof(arg) - used, " %u",
		                         (unsigned)fzn_notes_local_item_index_get(b));
		r = change_item(n, 0, arg, used, reply, sizeof(reply));
		break;
	}
	return verb_status(put, put_ctx, reply, r);
}

static fzn_status_t status_of(fzn_notes_err_t err)
{
	/* NEVER MALFORMED, which a client takes for a node reading no binary
	 * and asks again in text: a folder not here is this host's answer. */
	return err == FZN_NOTES_ERR_DENIED ? FZN_STATUS_DENIED : FZN_STATUS_ERROR;
}

/* A NOTE'S TEXT A PIECE AT A TIME: 8000 bytes and a piece's head stay
 * under the local leg's 0x1fff a message (FZN_LOCAL_BINARY_MAX), past which
 * the daemon writes nothing and a 32 KiB piece was lost. */
#define FZN_NODE_NOTES_PIECE 8000u

static int binary_calendar(fzn_node_notes_t *n, situ_view_t v, fzn_node_notes_put_t put, void *put_ctx,
                           int *done);
static int binary_book(fzn_node_notes_t *n, situ_view_t v, fzn_node_notes_put_t put, void *put_ctx, int *done);

/* ---- a mail's parts, a note's versions, and an import, in binary ---- */

/* EACH PART a row, as the walk hands them over. */
struct parts_put {
	const fzn_node_notes_t *n;
	fzn_node_notes_put_t put;
	void *put_ctx;
	int ok; /* 1 going, 0 the answer lost, -1 a row that would not write */
};

static int part_put(void *ctx, const fzn_mail_attachment_t *a)
{
	static uint8_t row[FZN_NODE_NOTES_BINARY_MAX], out[FZN_NODE_NOTES_BINARY_MAX + 8u];
	struct parts_put *pp = ctx;
	const size_t size = part_size(pp->n, a), type_len = strlen(a->type);
	uint32_t row_len = 0, out_len = 0;

	/* A TYPE OR A NAME PAST WHAT A ROW HOLDS is cut, as a reader shows it. */
	if (fzn_notes_local_part_row_build(row, sizeof(row), (uint8_t)(size != FZN_MAIL_SIZE_UNKNOWN),
	                                   size != FZN_MAIL_SIZE_UNKNOWN ? (uint64_t)size : 0u, (const uint8_t *)a->type,
	                                   (uint32_t)(type_len > 255u ? 255u : type_len), (const uint8_t *)a->name,
	                                   (uint32_t)(a->name_len > 1023u ? 1023u : a->name_len), &row_len)
	            != SITU_OK
	    || fzn_notes_local_message_build_part_row(out, sizeof(out), (uint8_t)FZN_CMD_NOTES, row, row_len, &out_len)
	               != SITU_OK) {
		pp->ok = -1;
		return 0;
	}
	if (!pp->put(pp->put_ctx, out, out_len)) {
		pp->ok = 0;
		return 0;
	}
	return 1;
}

/* THE REFUSED NOTES OF AN IMPORT'S PAGE, each kept as its row, whole, as
 * far as the room holds them: the counts are all of them. */
struct refused_rows {
	uint8_t bytes[32768];
	size_t used;
};

static void refused_row(void *ctx, fzn_notes_import_refusal_t why, const uint8_t *title, size_t title_len)
{
	struct refused_rows *rr = (struct refused_rows *)ctx;
	const char *word = refusal_word(why);
	uint8_t row[300];
	uint32_t row_len = 0, out_len = 0;

	if (!title_len) {
		title = (const uint8_t *)"(untitled)";
		title_len = 10u;
	}
	if (title_len > 255u)
		title_len = 255u;
	if (rr->used + 2u >= sizeof(rr->bytes)
	    || fzn_notes_local_import_refused_build(row, sizeof(row), (const uint8_t *)word, (uint32_t)strlen(word), title,
	                                            (uint32_t)title_len, &row_len)
	               != SITU_OK
	    || fzn_notes_local_message_build_import_refused(rr->bytes + rr->used + 2u,
	                                                    (uint32_t)(sizeof(rr->bytes) - rr->used - 2u),
	                                                    (uint8_t)FZN_CMD_NOTES, row, row_len, &out_len)
	               != SITU_OK)
		return;
	rr->bytes[rr->used] = (uint8_t)(out_len >> 8);
	rr->bytes[rr->used + 1u] = (uint8_t)out_len;
	rr->used += 2u + out_len;
}

/* A MAIL'S PARTS, A NOTE'S EARLIER VERSIONS AND A PAGE OF AN IMPORT ON THE
 * LOCAL LEG, sec 1973: each from the gathering its verb's answer is cut
 * from -- the parts' sizes, the versions, the import's page -- a row each
 * and then ok, so text and binary cannot say two things. 0 when `v` is
 * none of these, for the caller to go on. */
static int binary_lists(fzn_node_notes_t *n, situ_view_t v, fzn_node_notes_put_t put, void *put_ctx, int *done)
{
	static uint8_t row[FZN_NODE_NOTES_BINARY_MAX], out[FZN_NODE_NOTES_BINARY_MAX + 8u];
	static fzn_note_t note;
	const unsigned op = (unsigned)fzn_notes_local_message_op_get(v);
	uint32_t row_len = 0, out_len = 0;
	situ_view_t b;
	fzn_notes_err_t err;
	size_t i;

	*done = 1;
	if (op == FZN_NOTES_LOCAL_OP_PARTS) {
		struct parts_put pp;
		const fzn_tree_node_t *node;
		fzn_note_meta_t meta;
		size_t idx = 0;

		/* THIS USER'S OWN MAIL, as `get note ID parts` reads it. */
		if (fzn_notes_local_message_body_parts_view(v, &b) != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not a parts request");
		err = fzn_notes_view_load(&n->store, view);
		if (err != FZN_NOTES_OK)
			return binary_status(put, put_ctx, status_of(err), fzn_notes_err_str(err));
		node = fzn_tree_is_root(fzn_notes_local_note_id_id_ptr(b)) ? NULL
		                                                           : find(n, fzn_notes_local_note_id_id_ptr(b), &idx);
		if (!node)
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, fzn_notes_err_str(FZN_NOTES_ERR_ABSENT));
		err = read_note(n, &n->store, node, &meta, &note);
		if (err == FZN_NOTES_ERR_PENDING)
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "the text is not here yet");
		if (err != FZN_NOTES_OK)
			return binary_status(put, put_ctx, status_of(err), fzn_notes_err_str(err));
		if (node->content_type != FZN_NOTE_TYPE_MAIL)
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "not a mail");
		pp.n = n;
		pp.put = put;
		pp.put_ctx = put_ctx;
		pp.ok = 1;
		(void)fzn_mail_attachments_each(note.text, note.text_len, part_put, &pp);
		if (pp.ok < 0)
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "a part would not list");
		return pp.ok && binary_status(put, put_ctx, FZN_STATUS_OK, NULL);
	}
	if (op == FZN_NOTES_LOCAL_OP_VERSIONS) {
		static struct versions vs;
		size_t from;

		if (fzn_notes_local_message_body_versions_view(v, &b) != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not a versions request");
		from = fzn_notes_local_versions_from_get(b);
		err = load_versions(n, fzn_notes_local_versions_id_ptr(b), &vs);
		if (err != FZN_NOTES_OK)
			return binary_status(put, put_ctx, status_of(err), fzn_notes_err_str(err));
		if (from > vs.count)
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "past the last version");
		for (i = from; i < vs.count; i++) {
			static const uint8_t none[8];
			const uint8_t *issuer;
			int here;

			/* ONE THAT DOES NOT READ is still a row, unsigned and not here,
			 * so a row's place stays the number `write_out` takes. */
			if (!version_at(n, &vs, i, &issuer, &here, &note)) {
				issuer = none;
				here = 0;
				memset(&note, 0, sizeof(note));
			}
			if (fzn_notes_local_version_row_build(row, sizeof(row), vs.at[i].ms, issuer, (uint8_t)here,
			                                      note.title_len ? note.title : none,
			                                      (uint32_t)(note.title_len > 255u ? 255u : note.title_len),
			                                      &row_len)
			            != SITU_OK
			    || fzn_notes_local_message_build_version_row(out, sizeof(out), (uint8_t)FZN_CMD_NOTES, row,
			                                                 row_len, &out_len)
			               != SITU_OK)
				return binary_status(put, put_ctx, FZN_STATUS_ERROR, "a version would not list");
			if (!put(put_ctx, out, out_len))
				return 0;
		}
		return binary_status(put, put_ctx, FZN_STATUS_OK, NULL);
	}
	if (op == FZN_NOTES_LOCAL_OP_IMPORT) {
		static struct refused_rows rr;
		static char reply[FZN_REPLY_MAX];
		fzn_notes_import_run_t run;
		size_t r;

		if (fzn_notes_local_message_body_import_view(v, &b) != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not an import");
		rr.used = 0;
		r = import_page(n, &run, fzn_notes_local_import_parent_ptr(b), fzn_notes_local_import_from_get(b),
		                fzn_notes_local_import_path_ptr(b), fzn_notes_local_import_path_len_get(b), refused_row,
		                &rr, reply, sizeof(reply));
		if (r)
			return verb_status(put, put_ctx, reply, r);
		if (fzn_notes_local_import_done_build(row, sizeof(row), (uint32_t)run.imported, (uint32_t)run.already,
		                                      (uint32_t)run.undated, (uint32_t)run.refused, (uint32_t)run.pending,
		                                      (uint32_t)run.attached, (uint32_t)run.updated,
		                                      (uint32_t)(run.stopped ? run.next : 0u), &row_len)
		            != SITU_OK
		    || fzn_notes_local_message_build_import_done(out, sizeof(out), (uint8_t)FZN_CMD_NOTES, row, row_len,
		                                                 &out_len)
		               != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "the page's counts would not write");
		binary_took = 1;
		if (!put(put_ctx, out, out_len))
			return 0;
		for (i = 0; i + 2u <= rr.used;) {
			const size_t one = ((size_t)rr.bytes[i] << 8) | rr.bytes[i + 1u];

			if (!put(put_ctx, rr.bytes + i + 2u, one))
				return 0;
			i += 2u + one;
		}
		return binary_status(put, put_ctx, FZN_STATUS_OK, NULL);
	}
	*done = 0;
	return 0;
}

static int binary_mail(fzn_node_notes_t *n, situ_view_t v, fzn_node_notes_put_t put, void *put_ctx);

/* A NOTE'S TITLE AND TEXT AT ONCE, AND WHO SHARED NOTES HERE, sec 2002:
 * `set note ID whole` and `list sharer [@GROUP]` in binary, through the
 * same functions as the verbs, so their checks and their words are the
 * verbs'. `*done` 0 for any other op. */
static int binary_notebook(fzn_node_notes_t *n, situ_view_t v, fzn_node_notes_put_t put, void *put_ctx, int *done)
{
	static uint8_t row[FZN_NODE_NOTES_BINARY_MAX], out[FZN_NODE_NOTES_BINARY_MAX + 8u];
	const unsigned op = (unsigned)fzn_notes_local_message_op_get(v);
	situ_view_t b;

	*done = 1;
	/* THE PIECES STAGED IN ORDER, as `text`'s are (sec 1219): a piece at
	 * offset 0 begins again, one out of order is refused and the staging
	 * dropped, and the last saves title and text as one change. */
	if (op == FZN_NOTES_LOCAL_OP_WHOLE) {
		static uint8_t staged_id[FZN_TREE_ID_LEN], staged_title[FZN_NOTE_TITLE_MAX];
		static uint8_t staged[FZN_NOTE_TEXT_MAX];
		static size_t staged_have, staged_total, staged_title_len;
		static int staging;
		static char reply[FZN_REPLY_MAX];
		uint32_t total, offset, piece_len;
		const fzn_tree_node_t *node;
		size_t idx = 0, r;

		if (fzn_notes_local_message_body_whole_view(v, &b) != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not a piece of title and text");
		total = fzn_notes_local_whole_total_get(b);
		offset = fzn_notes_local_whole_offset_get(b);
		piece_len = fzn_notes_local_whole_piece_len(b);
		if (offset == 0u) {
			memcpy(staged_id, fzn_notes_local_whole_id_ptr(b), FZN_TREE_ID_LEN);
			staged_title_len = fzn_notes_local_whole_title_len(b);
			memcpy(staged_title, fzn_notes_local_whole_title_ptr(b), staged_title_len);
			staged_have = 0;
			staged_total = total;
			staging = 1;
		}
		if (!staging || memcmp(staged_id, fzn_notes_local_whole_id_ptr(b), FZN_TREE_ID_LEN) != 0
		    || fzn_notes_local_whole_title_len(b) != staged_title_len
		    || memcmp(staged_title, fzn_notes_local_whole_title_ptr(b), staged_title_len) != 0
		    || offset != staged_have || total != staged_total || piece_len > staged_total - staged_have) {
			staging = 0;
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "a piece of title and text out of order");
		}
		memcpy(staged + staged_have, fzn_notes_local_whole_piece_ptr(b), piece_len);
		staged_have += piece_len;
		if (staged_have < staged_total)
			return binary_status(put, put_ctx, FZN_STATUS_OK, NULL);
		staging = 0;
		if ((r = no_content_store(n, reply, sizeof(reply))) != 0)
			return verb_status(put, put_ctx, reply, r);
		/* A CHECKLIST'S TEXT IS ITS ITEMS, refused as the verb refuses it. */
		if (fzn_notes_view_load(&n->store, view) == FZN_NOTES_OK && (node = find(n, staged_id, &idx)) != NULL
		    && node->content_type == FZN_NOTE_TYPE_LIST)
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "a checklist's items change through the item verbs");
		r = set_whole(n, staged_id, staged_title, staged_title_len, staged, staged_total, reply, sizeof(reply));
		return verb_status(put, put_ctx, reply, r);
	}
	/* `set note ID item N text TEXT`, its argument built for the verb. */
	if (op == FZN_NOTES_LOCAL_OP_ITEM_WORDS) {
		static uint8_t arg[2u * FZN_TREE_ID_LEN + 32u + 7900u];
		static char reply[FZN_REPLY_MAX];
		size_t used, text_len;

		if (fzn_notes_local_message_body_item_words_view(v, &b) != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not an item's text");
		text_len = fzn_notes_local_item_words_text_len(b);
		if (memchr(fzn_notes_local_item_words_text_ptr(b), '\n', text_len)
		    || memchr(fzn_notes_local_item_words_text_ptr(b), '\r', text_len))
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "an item is one line");
		hex_of(fzn_notes_local_item_words_id_ptr(b), FZN_TREE_ID_LEN, (char *)arg);
		used = 2u * FZN_TREE_ID_LEN;
		used += (size_t)snprintf((char *)arg + used, sizeof(arg) - used, " item %u text ",
		                         (unsigned)fzn_notes_local_item_words_index_get(b));
		memcpy(arg + used, fzn_notes_local_item_words_text_ptr(b), text_len);
		used += text_len;
		return verb_status(put, put_ctx, reply, set(n, arg, used, reply, sizeof(reply)));
	}
	if (op == FZN_NOTES_LOCAL_OP_MAIL)
		return binary_mail(n, v, put, put_ctx);
	if (op == FZN_NOTES_LOCAL_OP_SHARERS) {
		size_t count = 0, i;
		int malformed = 0;
		const char *refused;

		if (fzn_notes_local_message_body_sharers_view(v, &b) != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not a sharers request");
		refused = sharers_gather(n, fzn_notes_local_sharers_group_ptr(b), fzn_notes_local_sharers_group_len(b),
		                         &count, &malformed);
		if (refused)
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, refused);
		for (i = 0; i < count; i++) {
			char who[FZN_CONTACT_NAME_MAX + 1u];
			size_t who_len = 0;
			uint32_t row_len = 0, out_len = 0;
			const int kind = sharer_fact(n, sharers_held[i], who, &who_len);

			if (fzn_notes_local_sharer_row_build(row, sizeof(row), sharers_held[i], (uint8_t)kind,
			                                     (const uint8_t *)who, (uint32_t)who_len, &row_len)
			            != SITU_OK
			    || fzn_notes_local_message_build_sharer_row(out, sizeof(out), (uint8_t)FZN_CMD_NOTES, row,
			                                                row_len, &out_len)
			               != SITU_OK)
				return binary_status(put, put_ctx, FZN_STATUS_ERROR, "a sharer would not list");
			if (!put(put_ctx, out, out_len))
				return 0;
		}
		return binary_status(put, put_ctx, FZN_STATUS_OK, NULL);
	}
	*done = 0;
	return 0;
}

static int answer_binary(fzn_node_notes_t *n, fzn_origin_t origin, const uint8_t *msg, size_t len,
                         fzn_node_notes_put_t put, void *put_ctx)
{
	static uint8_t row[FZN_NODE_NOTES_BINARY_MAX], out[FZN_NODE_NOTES_BINARY_MAX + 8u];
	static const uint8_t zero[FZN_PUBKEY_LEN];
	fzn_notes_store_t shared_store;
	const fzn_notes_store_t *store;
	uint8_t parent[FZN_TREE_ID_LEN], sharer[FZN_PUBKEY_LEN];
	situ_msg_t m;
	situ_view_t v, b;
	size_t count = 0, i;
	int shared;
	fzn_notes_err_t err;

	if (!put)
		return 0;
	if (origin != FZN_ORIGIN_SAME_USER)
		return binary_status(put, put_ctx, FZN_STATUS_DENIED, "notes need this node's own user");
	if (!n || !msg || len > UINT32_MAX)
		return binary_status(put, put_ctx, FZN_STATUS_UNSUPPORTED, "this node keeps no notes");
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (fzn_notes_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_notes_local_message_validate(v) != SITU_OK)
		return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not a notes request");
	/* THE WRITES, sec 1218: each as its verb does it -- the same argument
	 * built and handed to the verb's own handler, so every check is the
	 * verb's -- and its answer said as a STATUS. */
	if (fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_ADD
	    || fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_ADD_ASKED
	    || fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_CHANGE
	    || fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_ITEM
	    || fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_ITEM_OF
	    || fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_TEXT
	    || fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_SHARE
	    || fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_TRASH_EMPTY
	    || fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_ATTACH) {
		/* A VERSION NAMED holds for this request alone, as for the verbs. */
		int r;

		chosen_row = 0;
		n->author.row = 0;
		n->author.seen = NULL;
		r = binary_write(n, v, put, put_ctx);
		chosen_row = 0;
		n->author.row = 0;
		n->author.seen = NULL;
		return r;
	}
	{
		int done = 0;
		const int r = binary_notebook(n, v, put, put_ctx, &done);

		if (done)
			return r;
	}
	{
		int done = 0;
		const int r = binary_calendar(n, v, put, put_ctx, &done);

		if (done)
			return r;
	}
	{
		int done = 0;
		const int r = binary_lists(n, v, put, put_ctx, &done);

		if (done)
			return r;
	}
	{
		int done = 0;
		const int r = binary_book(n, v, put, put_ctx, &done);

		if (done)
			return r;
	}
	/* THE STAMP, sec 1199: `get notes`' number, a row and then ok. */
	if (fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_STAMP) {
		uint32_t row_len = 0, out_len = 0;
		const uint64_t stamp = moved_stamp(n);

		if (fzn_notes_local_stamp_row_build(row, sizeof(row), stamp, &row_len) != SITU_OK
		    || fzn_notes_local_message_build_stamp_row(out, sizeof(out), (uint8_t)FZN_CMD_NOTES, row, row_len,
		                                               &out_len)
		               != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "the stamp would not write");
		return put(put_ctx, out, out_len) && binary_status(put, put_ctx, FZN_STATUS_OK, NULL);
	}
	/* ONE NOTE WHOLE, sec 1201: `get note ID`'s fields, its meta and an
	 * attachment's reference in one row, then its text in pieces, then ok
	 * -- what a notebook with a note open asked three or four times. ONE
	 * VERSION OF IT, sec 2023, `get note ID row N`'s, by note_at. */
	if (fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_NOTE
	    || fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_NOTE_AT) {
		uint8_t id[FZN_TREE_ID_LEN];
		const fzn_tree_node_t *node;
		fzn_note_t note;
		fzn_note_meta_t meta;
		size_t idx = 0, at, which = 0, versions;
		int pending, reachable = 0, contested = 0;
		uint32_t row_len = 0, out_len = 0;
		uint8_t version[FZN_NOTE_BASE_LEN];
		size_t asked_row = 0;

		if (fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_NOTE_AT) {
			if (fzn_notes_local_message_body_note_at_view(v, &b) != SITU_OK)
				return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not a notes request");
			memcpy(sharer, fzn_notes_local_note_at_ask_sharer_ptr(b), FZN_PUBKEY_LEN);
			memcpy(id, fzn_notes_local_note_at_ask_id_ptr(b), FZN_TREE_ID_LEN);
			asked_row = fzn_notes_local_note_at_ask_row_get(b);
		} else {
			if (fzn_notes_local_message_body_note_view(v, &b) != SITU_OK)
				return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not a notes request");
			memcpy(sharer, fzn_notes_local_note_ask_sharer_ptr(b), FZN_PUBKEY_LEN);
			memcpy(id, fzn_notes_local_note_ask_id_ptr(b), FZN_TREE_ID_LEN);
		}
		store = &n->store;
		if (memcmp(sharer, zero, FZN_PUBKEY_LEN) != 0) {
			if (!open_shared(n, sharer, &shared_store))
				return binary_status(put, put_ctx, FZN_STATUS_ERROR, "the shared notes would not open");
			store = &shared_store;
		}
		if (fzn_tree_is_root(id))
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "the top is no note");
		err = fzn_notes_view_load(store, view);
		if (err != FZN_NOTES_OK)
			return binary_status(put, put_ctx, status_of(err), fzn_notes_err_str(err));
		/* THE VERSION ASKED for this request alone, as `row N` is. */
		chosen_row = asked_row;
		node = find(n, id, &idx);
		chosen_row = 0;
		if (!node && asked_row && versions_of(id, 0u, &which)) {
			static char why[96];

			snprintf(why, sizeof(why), "this note has %zu versions, from 0: there is no version %zu",
			         versions_of(id, 0u, &which), asked_row - 1u);
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, why);
		}
		if (!node)
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, fzn_notes_err_str(FZN_NOTES_ERR_ABSENT));
		versions = versions_of(id, idx, &which);
		err = read_note(n, store, node, &meta, &note);
		if (err != FZN_NOTES_OK && err != FZN_NOTES_ERR_PENDING)
			return binary_status(put, put_ctx, status_of(err), fzn_notes_err_str(err));
		pending = err == FZN_NOTES_ERR_PENDING;
		if (pending)
			memset(&note, 0, sizeof(note));
		if (!pending && store == &shared_store && node->content_type == FZN_NOTE_TYPE_LIST)
			note.text = items_over(n, sharer, id, note.text, &note.text_len);
		/* WHAT NAMES THE VERSION READ, sec 2011, before the standing
		 * reloads nothing: the view is the one `find` read. */
		memset(version, 0, sizeof(version));
		(void)fzn_notes_version_of(store, id, view->writers[idx], version);
		note_standing(store, id, &reachable, &contested);
		{
			const int is_ref = !pending && node->content_type == FZN_NOTE_TYPE_ATTACHMENT
			                   && note.text_len == FZN_NOTE_BLOB_REF_LEN;
			const uint64_t length = pending ? meta.content.length : note.text_len;

			if (note.title_len > FZN_NOTE_TITLE_MAX || note.labels_len > FZN_NOTE_LABELS_MAX
			    || length > UINT32_MAX
			    || fzn_notes_local_note_fields_build(
			               row, sizeof(row), node->content_type, meta.flags, meta.created_at_ms,
			               meta.edited_at_ms, node->parent, (uint8_t)(pending ? 1 : 0), (uint32_t)length,
			               (uint8_t)(reachable ? 1 : 0), (uint8_t)(contested ? 1 : 0), meta.colour, note.title,
			               (uint32_t)note.title_len, note.labels, (uint32_t)note.labels_len,
			               is_ref ? note.text : NULL, is_ref ? (uint32_t)FZN_NOTE_BLOB_REF_LEN : 0u, version,
			               (uint16_t)(which > 0xffffu ? 0xffffu : which),
			               (uint16_t)(versions > 0xffffu ? 0xffffu : versions), &row_len)
			               != SITU_OK
			    || fzn_notes_local_message_build_note_fields(out, sizeof(out), (uint8_t)FZN_CMD_NOTES, row,
			                                                 row_len, &out_len)
			               != SITU_OK)
				return binary_status(put, put_ctx, FZN_STATUS_ERROR, "the note would not write");
			if (!put(put_ctx, out, out_len))
				return 0;
			/* THE TEXT IN PIECES, an attachment's reference being its row's. */
			for (at = 0; !pending && !is_ref && at < note.text_len; at += FZN_NODE_NOTES_PIECE) {
				const size_t piece = note.text_len - at < FZN_NODE_NOTES_PIECE ? note.text_len - at
				                                                               : FZN_NODE_NOTES_PIECE;

				if (fzn_notes_local_note_text_build(row, sizeof(row), (uint32_t)at, note.text + at,
				                                    (uint32_t)piece, &row_len)
				            != SITU_OK
				    || fzn_notes_local_message_build_note_text(out, sizeof(out), (uint8_t)FZN_CMD_NOTES, row,
				                                               row_len, &out_len)
				               != SITU_OK)
					return binary_status(put, put_ctx, FZN_STATUS_ERROR, "the note's text would not write");
				if (!put(put_ctx, out, out_len))
					return 0;
			}
		}
		return binary_status(put, put_ctx, FZN_STATUS_OK, NULL);
	}
	/* WHERE THIS USER'S NOTES GO, sec 1200: `list share`'s rows. */
	if (fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_SHARES) {
		static fzn_notes_share_t *all;
		static size_t room;
		size_t n_shares = 0;

		err = fzn_notes_share_all(&n->store, &all, &room, &n_shares);
		if (err != FZN_NOTES_OK)
			return binary_status(put, put_ctx, status_of(err), fzn_notes_err_str(err));
		for (i = 0; i < n_shares; i++) {
			char name[FZN_PUBKEY_LEN * 2u + 1u];
			size_t name_len = 0;
			int to = 0, catch_up = 0;
			uint32_t row_len = 0, out_len = 0;

			share_fact(n, &all[i], &to, &catch_up, name, &name_len);
			if (fzn_notes_local_share_row_build(row, sizeof(row), all[i].subtree, (uint8_t)to, (uint8_t)catch_up,
			                                    (const uint8_t *)name, (uint32_t)name_len, &row_len)
			            != SITU_OK
			    || fzn_notes_local_message_build_share_row(out, sizeof(out), (uint8_t)FZN_CMD_NOTES, row,
			                                               row_len, &out_len)
			               != SITU_OK)
				return binary_status(put, put_ctx, FZN_STATUS_ERROR, "a share would not list");
			if (!put(put_ctx, out, out_len))
				return 0;
		}
		return binary_status(put, put_ctx, FZN_STATUS_OK, NULL);
	}
	if (fzn_notes_local_message_op_get(v) != FZN_NOTES_LOCAL_OP_NOTES
	    || fzn_notes_local_message_body_notes_view(v, &b) != SITU_OK)
		return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not a notes request");
	memcpy(sharer, fzn_notes_local_notes_sharer_ptr(b), FZN_PUBKEY_LEN);
	memcpy(parent, fzn_notes_local_notes_parent_ptr(b), FZN_TREE_ID_LEN);
	/* THIS USER'S OWN, or the tree a contact shared, by its key (sec 437). */
	shared = memcmp(sharer, zero, FZN_PUBKEY_LEN) != 0;
	store = &n->store;
	if (shared) {
		if (!open_shared(n, sharer, &shared_store))
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "the shared notes would not open");
		store = &shared_store;
	}
	err = gather(store, shared, parent, &count);
	if (err != FZN_NOTES_OK)
		return binary_status(put, put_ctx, status_of(err), fzn_notes_err_str(err));
	/* A ROW EACH, then a STATUS ok: an ended list told from a cut one. */
	for (i = 0; i < count; i++) {
		const fzn_tree_node_t *node = listed.out[i];
		struct row_facts f;
		uint32_t row_len = 0, out_len = 0;

		facts_of(n, store, node, &f);
		if (f.title_len > FZN_NOTE_TITLE_MAX || f.labels_len > FZN_NOTE_LABELS_MAX
		    || fzn_notes_local_note_row_build(row, sizeof(row), node->id, node->content_type, f.flags,
		                                      (uint8_t)(f.reachable ? 1 : 0), (uint8_t)(f.contested ? 1 : 0),
		                                      f.title, (uint32_t)f.title_len, f.labels,
		                                      (uint32_t)f.labels_len,
		                                      (uint16_t)(f.version < 0xffffu ? f.version : 0xffffu),
		                                      (uint16_t)(f.versions < 0xffffu ? f.versions : 0xffffu), &row_len)
		               != SITU_OK
		    || fzn_notes_local_message_build_note_row(out, sizeof(out), (uint8_t)FZN_CMD_NOTES, row, row_len,
		                                              &out_len)
		               != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "a note would not list");
		if (!put(put_ctx, out, out_len))
			return 0;
	}
	return binary_status(put, put_ctx, FZN_STATUS_OK, NULL);
}

/* A WRITE THAT TOOK marks the notes fresh, as the text verbs do (sec 449). Until sec
 * 2208 only they did, and a note written in a window -- which asks in binary -- went
 * to the person's other devices with the next minute's round. */
int fzn_node_notes_binary(fzn_node_notes_t *n, fzn_origin_t origin, const uint8_t *msg, size_t len,
                          fzn_node_notes_put_t put, void *put_ctx)
{
	int answered;

	binary_took = 0;
	answered = answer_binary(n, origin, msg, len, put, put_ctx);
	if (binary_took && n)
		n->fresh = 1;
	return answered;
}

static size_t local_verbs(fzn_node_notes_t *n, fzn_origin_t origin,
                          const fzn_request_t *request, char *reply, size_t reply_cap);

/* THE HOST's ZONE, sec 1632, for a floating time: TZ's, else the
 * system's (sec 1689: a phone's process has no TZ, nor has a desktop
 * that leaves it to /etc/localtime), loaded once; NULL, UTC, where none
 * is named or this host holds none by that name. */
static const fzn_tz_t *host_zone(void)
{
	static fzn_tz_t zone;
	static int tried, held;

	if (!tried) {
		tried = 1;
		held = fzn_tz_load_host(&zone) == FZN_TZ_OK;
	}
	return held ? &zone : NULL;
}

/* ---- the alarm queue, sec 1632 ------------------------------------------- */

/* THE SOONEST, kept while the store's stamp and the instant asked after
 * stand: the daemon asks every turn of its loop, and a walk reads every
 * event and task. */
static struct {
	int valid, found;
	uint64_t stamp;
	int64_t after, fire;
	uint8_t id[FZN_TREE_ID_LEN];
	size_t which;
} alarm_cache;

/* ---- the events and tasks, kept from walk to walk ------------------------ */

/* WHAT A WALK FOUND OF EACH EVENT AND TASK, sec 2222, so that the next reads and walks only those
 * changed since: any note written, and any record that came, had every one read and walked through
 * all it had been, seconds of it where a calendar holds twenty daily events of ten years.
 *
 * By the note's id and its body's root, under which the bytes never change (sec 522), and by both:
 * a note changed on two devices at once is two versions in the view, each with its own alarm. A row
 * for each version seen in the last walk, in that order, so there are never more than are held; the
 * next firing kept is good for any instant from the one it was asked for until it rings, there
 * being none between, while the same occurrences are moved out of it. A day at most, so that a
 * zone the host is given new rules for is read again. */
struct item_kept {
	uint8_t id[FZN_TREE_ID_LEN], root[FZN_BLOB_HASH_LEN];
	int64_t from, fire; /* asked after FROM: FIRE where FOUND */
	int64_t moved_at;   /* the occurrence it stands in for, where STANDS_IN (sec 1660) */
	uint64_t moved_out; /* of the occurrences moved out of it, as FIRE was found */
	size_t which;
	uint8_t *uid; /* owned; NULL for none, or one too long to match by */
	uint16_t uid_len;
	uint8_t task, stands_in, known, found, here;
};

static struct {
	struct item_kept *rows;
	size_t count, cap;
} item_table;

size_t fzn_node_notes_items_read, fzn_node_notes_alarms_walked;

/* ---- occurrences moved out of a series, sec 1660 ------------------------- */

struct moved_one {
	int64_t at;
	size_t uid_len;
	const uint8_t *uid; /* its item's row's */
};

/* EVERY HELD ITEM NAMING A RECURRENCE-ID, by its UID and the instant it
 * stands in for, in that order: found once a stamp of the notes, as the alarm
 * cache is, since the agenda and the alarms both ask it for every series. */
static struct {
	int valid;
	uint64_t stamp;
	struct moved_one *rows;
	size_t count, cap;
} moved;

static int item_uid(const uint8_t *body, size_t len, int task, const uint8_t **uid, size_t *uid_len)
{
	fzn_item_field_t f;
	size_t i;

	for (i = 0; fzn_item_field(body, len, i, &f); i++)
		if (f.kind == (task ? FZN_TASK_UID : FZN_EVENT_UID) && f.value_len) {
			*uid = f.value;
			*uid_len = f.value_len;
			return 1;
		}
	return 0;
}

static int by_item(const void *pa, const void *pb)
{
	const struct item_kept *a = pa, *b = pb;
	int c;

	if ((c = memcmp(a->id, b->id, sizeof(a->id))) != 0 || (c = memcmp(a->root, b->root, sizeof(a->root))) != 0)
		return c;
	return (int)a->task - (int)b->task;
}

static int by_moved(const void *pa, const void *pb)
{
	const struct moved_one *a = pa, *b = pb;
	int c;

	if (a->uid_len != b->uid_len)
		return a->uid_len < b->uid_len ? -1 : 1;
	if ((c = memcmp(a->uid, b->uid, a->uid_len)) != 0)
		return c;
	return a->at < b->at ? -1 : a->at > b->at;
}

/* The row of the version `node` is, `meta` its own, among the first `count`, or NULL. */
static struct item_kept *item_of(const fzn_tree_node_t *node, const fzn_note_meta_t *meta, size_t count)
{
	struct item_kept one;

	if (!count)
		return NULL;
	memset(&one, 0, sizeof(one));
	memcpy(one.id, node->id, sizeof(one.id));
	memcpy(one.root, meta->content.root, sizeof(one.root));
	one.task = node->content_type == FZN_NOTE_TYPE_TASK;
	return bsearch(&one, item_table.rows, count, sizeof(one), by_item);
}

/* AN EVENT OR A TASK the walks are for: held where the root reaches it, neither being purged nor
 * trashed -- thrown away is not still to come (sec 1637), and the series of one that stands in for
 * an occurrence has its own again. */
static int item_live(const fzn_notes_store_t *store, size_t at, fzn_note_meta_t *meta)
{
	const fzn_tree_node_t *node = &view->nodes[at];

	return (node->content_type == FZN_NOTE_TYPE_EVENT || node->content_type == FZN_NOTE_TYPE_TASK) && view->mark[at]
	       && !fzn_notes_purge_pending(store, node->id)
	       && fzn_note_meta_open(node->content_type, node->content, node->content_len, meta) == FZN_NOTE_OK
	       && !(meta->flags & FZN_NOTE_FLAG_TRASHED);
}

/* A ROW READ OF ITS NOTE'S BODY: 1, or 0 where that is not here to be read, or for no memory, and
 * it is asked for again at the next walk. */
static int item_row_read(fzn_node_notes_t *n, const fzn_tree_node_t *node, struct item_kept *row)
{
	static fzn_note_t note;
	fzn_note_meta_t meta;
	const uint8_t *uid = NULL;
	size_t uid_len = 0;

	if (read_note(n, &n->store, node, &meta, &note) != FZN_NOTES_OK)
		return 0;
	fzn_node_notes_items_read++;
	memset(row, 0, sizeof(*row));
	memcpy(row->id, node->id, sizeof(row->id));
	memcpy(row->root, meta.content.root, sizeof(row->root));
	row->task = node->content_type == FZN_NOTE_TYPE_TASK;
	row->stands_in = (uint8_t)(fzn_item_recurrence_id(note.text, note.text_len, row->task, host_zone(), &row->moved_at) != 0);
	if (item_uid(note.text, note.text_len, row->task, &uid, &uid_len) && uid_len <= MOVED_UID_MAX) {
		if (!(row->uid = malloc(uid_len)))
			return 0;
		memcpy(row->uid, uid, uid_len);
		row->uid_len = (uint16_t)uid_len;
	}
	return 1;
}

/* THE ROWS BROUGHT TO WHAT IS HELD NOW, the notes' view loaded: only a note whose body is another
 * is read. 0 for no memory. */
static int items_load(fzn_node_notes_t *n)
{
	const size_t before = item_table.count;
	size_t i, k;
	int whole = 1;

	for (i = 0; i < before; i++)
		item_table.rows[i].here = 0;
	for (i = 0; i < view->count; i++) {
		const fzn_tree_node_t *node = &view->nodes[i];
		struct item_kept fresh, *row;
		fzn_note_meta_t meta;

		if (!item_live(&n->store, i, &meta))
			continue;
		if ((row = item_of(node, &meta, before)) != NULL) {
			row->here = 1;
			continue;
		}
		if (item_table.count == item_table.cap) {
			const size_t cap = item_table.cap ? item_table.cap * 2u : 64u;
			struct item_kept *grown = realloc(item_table.rows, cap * sizeof(*grown));

			if (!grown) {
				whole = 0;
				break;
			}
			item_table.rows = grown;
			item_table.cap = cap;
		}
		memset(&fresh, 0, sizeof(fresh));
		if (!item_row_read(n, node, &fresh))
			continue;
		fresh.here = 1;
		item_table.rows[item_table.count++] = fresh;
	}
	/* THOSE GONE let go of, so there are no more than are held. */
	for (i = k = 0; i < item_table.count; i++) {
		if (item_table.rows[i].here)
			item_table.rows[k++] = item_table.rows[i];
		else
			free(item_table.rows[i].uid);
	}
	item_table.count = k;
	if (!k)
		return whole;
	qsort(item_table.rows, k, sizeof(*item_table.rows), by_item);
	/* ONE ROW FOR TWO VERSIONS OF ONE BODY, a note put in two places at once: both were read. */
	for (i = k = 1; i < item_table.count; i++) {
		if (by_item(&item_table.rows[k - 1u], &item_table.rows[i]) != 0)
			item_table.rows[k++] = item_table.rows[i];
		else
			free(item_table.rows[i].uid);
	}
	item_table.count = k;
	return whole;
}

size_t fzn_node_notes_items_forget(void)
{
	const size_t count = item_table.count;
	size_t i;

	for (i = 0; i < item_table.count; i++)
		free(item_table.rows[i].uid);
	free(item_table.rows);
	memset(&item_table, 0, sizeof(item_table));
	moved.valid = 0;
	moved.count = 0;
	alarm_cache.valid = 0;
	return count;
}

static void moved_load(fzn_node_notes_t *n)
{
	const fzn_notes_store_t *store = &n->store;
	const uint64_t stamp = store->stamp ? store->stamp(store->stamp_ctx) : 0u;
	size_t i;

	if (moved.valid && store->stamp && moved.stamp == stamp)
		return;
	moved.valid = 0;
	moved.count = 0;
	if (!view && !(view = calloc(1u, sizeof(*view))))
		return;
	if (fzn_notes_view_load(store, view) != FZN_NOTES_OK || !items_load(n))
		return;
	for (i = 0; i < item_table.count; i++) {
		if (!item_table.rows[i].stands_in || !item_table.rows[i].uid)
			continue;
		if (moved.count == moved.cap) {
			size_t cap = moved.cap ? moved.cap * 2u : 16u;
			struct moved_one *grown = realloc(moved.rows, cap * sizeof(*grown));

			if (!grown)
				return;
			moved.rows = grown;
			moved.cap = cap;
		}
		moved.rows[moved.count].at = item_table.rows[i].moved_at;
		moved.rows[moved.count].uid_len = item_table.rows[i].uid_len;
		moved.rows[moved.count++].uid = item_table.rows[i].uid;
	}
	if (moved.count)
		qsort(moved.rows, moved.count, sizeof(*moved.rows), by_moved);
	moved.valid = 1;
	moved.stamp = stamp;
}

/* A SERIES, by its UID: the moved test its walk asks of each occurrence. */
struct series {
	const uint8_t *uid;
	size_t uid_len;
};

static int moved_out(void *ctx, int64_t start)
{
	const struct series *s = ctx;
	const struct moved_one one = { start, s->uid_len, s->uid };

	return bsearch(&one, moved.rows, moved.count, sizeof(one), by_moved) != NULL;
}

/* WHICH OCCURRENCES ARE MOVED OUT of the series of `uid`, as one number, 0 for none: another where
 * one more is, or one fewer, or another in its place. */
static uint64_t moved_mark(const uint8_t *uid, size_t uid_len)
{
	uint64_t h = 0;
	size_t lo = 0, hi = moved.count;

	/* THE FIRST of its UID: they stand together, in order. */
	while (uid && lo < hi) {
		const size_t mid = lo + (hi - lo) / 2u;
		const struct moved_one *m = &moved.rows[mid];

		if (m->uid_len < uid_len || (m->uid_len == uid_len && memcmp(m->uid, uid, uid_len) < 0))
			lo = mid + 1u;
		else
			hi = mid;
	}
	for (; uid && lo < moved.count && moved.rows[lo].uid_len == uid_len && !memcmp(moved.rows[lo].uid, uid, uid_len); lo++)
		h = ((h ? h : 0xcbf29ce484222325u) ^ (uint64_t)moved.rows[lo].at) * 0x100000001b3u;
	return h;
}

/* The moved test for an item: a series with a UID, while any occurrence is
 * moved out of anything; NULL for an item that is itself one moved out, or
 * one with no UID to be named by. */
static fzn_item_moved_fn series_of(const fzn_note_t *note, int task, struct series *s)
{
	int64_t at;

	if (!moved.count || fzn_item_recurrence_id(note->text, note->text_len, task, host_zone(), &at)
	    || !item_uid(note->text, note->text_len, task, &s->uid, &s->uid_len))
		return NULL;
	return moved_out;
}

/* A ROW'S NEXT FIRING after `after` into it, kept or found: 1, or 0 where the note would not read. */
static int item_alarm(fzn_node_notes_t *n, const fzn_tree_node_t *node, struct item_kept *row, int64_t after)
{
	static fzn_note_t note;
	const uint64_t mark = row->stands_in ? 0u : moved_mark(row->uid, row->uid_len);
	fzn_item_moved_fn moved_fn;
	fzn_note_meta_t meta;
	struct series s;

	if (row->known && row->moved_out == mark && after >= row->from && after - row->from < ITEM_KEPT_S
	    && (!row->found || after < row->fire))
		return 1;
	row->known = 0;
	if (read_note(n, &n->store, node, &meta, &note) != FZN_NOTES_OK)
		return 0;
	fzn_node_notes_alarms_walked++;
	moved_fn = series_of(&note, row->task, &s);
	row->found = (uint8_t)(fzn_alarm_next_except(note.text, note.text_len, row->task, host_zone(), after, moved_fn, &s,
	                                             &row->fire, &row->which) != 0);
	row->from = after;
	row->moved_out = mark;
	row->known = 1;
	return 1;
}

/* EVERY EVENT AND TASK's next firing after `after`: the soonest into the
 * cache, and each at or before `until` to `due` (which may be NULL): how
 * many were, 0 too where the notes would not read. */
static size_t alarm_walk(fzn_node_notes_t *n, int64_t after, int64_t until,
                      fzn_node_notes_alarm_fn due, void *ctx)
{
	const fzn_notes_store_t *store = &n->store;
	size_t i, said = 0;

	alarm_cache.valid = 0;
	moved_load(n);
	/* THE ROWS AND WHAT IS MOVED are of the view loaded there; it is again here, the one buffer
	 * being the listings' too. */
	if (!moved.valid || fzn_notes_view_load(store, view) != FZN_NOTES_OK)
		return 0;
	alarm_cache.found = 0;
	for (i = 0; i < view->count; i++) {
		const fzn_tree_node_t *node = &view->nodes[i];
		struct item_kept *row;
		fzn_note_meta_t meta;

		if (!item_live(store, i, &meta) || !(row = item_of(node, &meta, item_table.count)) || !item_alarm(n, node, row, after)
		    || !row->found)
			continue;
		if (due && row->fire <= until) {
			due(ctx, node->id, row->fire, row->which);
			said++;
		}
		if (!alarm_cache.found || row->fire < alarm_cache.fire) {
			alarm_cache.found = 1;
			alarm_cache.fire = row->fire;
			alarm_cache.which = row->which;
			memcpy(alarm_cache.id, node->id, FZN_TREE_ID_LEN);
		}
	}
	alarm_cache.valid = 1;
	alarm_cache.stamp = store->stamp ? store->stamp(store->stamp_ctx) : 0u;
	alarm_cache.after = after;
	return said;
}

int fzn_node_notes_alarm_next(fzn_node_notes_t *n, int64_t after, int64_t *fire,
                              uint8_t id[FZN_TREE_ID_LEN], size_t *which)
{
	const fzn_notes_store_t *store;

	if (!n || !fire || !id || !which)
		return 0;
	store = &n->store;
	if (!alarm_cache.valid || !store->stamp || alarm_cache.after != after
	    || alarm_cache.stamp != store->stamp(store->stamp_ctx))
		(void)alarm_walk(n, after, after, NULL, NULL);
	if (!alarm_cache.valid || !alarm_cache.found)
		return 0;
	*fire = alarm_cache.fire;
	*which = alarm_cache.which;
	memcpy(id, alarm_cache.id, FZN_TREE_ID_LEN);
	return 1;
}

size_t fzn_node_notes_alarms_due(fzn_node_notes_t *n, int64_t after, int64_t until,
                                 fzn_node_notes_alarm_fn due, void *ctx)
{
	int64_t fire;
	uint8_t id[FZN_TREE_ID_LEN];
	size_t which;

	/* NOTHING DUE, said by the cache without a walk: the daemon asks every
	 * turn of its loop. */
	if (!n || !due || until <= after || !fzn_node_notes_alarm_next(n, after, &fire, id, &which)
	    || fire > until)
		return 0;
	return alarm_walk(n, after, until, due, ctx);
}

size_t fzn_node_notes_local(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
                            char *reply, size_t reply_cap)
{
	fzn_node_notes_t *n = (fzn_node_notes_t *)ctx;
	size_t len = local_verbs(n, origin, request, reply, reply_cap);
	const uint8_t *detail = NULL;
	size_t detail_len = 0, line_len = len;

	/* A WRITE THAT TOOK marks the notes fresh, so the daemon pushes it
	 * now rather than at its next round. sec 449. The reply's newline is
	 * no part of its token: a bare "ok\n" does not split as "ok". */
	if (line_len && reply[line_len - 1u] == '\n')
		line_len--;
	if (line_len && n && fzn_verb_mutates(request->parsed)
	    && fzn_reply_of((const uint8_t *)reply, line_len, &detail, &detail_len) == FZN_REPLY_OK)
		n->fresh = 1;
	return len;
}

/* ---- the agenda, sec 1637 ------------------------------------------------ */

struct occurrence {
	int64_t start, end;
	uint32_t at; /* the node's place in the view */
	uint8_t day; /* 1 a whole day, 2 cancelled (sec 1661) */
};

struct agenda {
	struct occurrence *rows;
	size_t count, cap;
	uint32_t at;
	int full;
};

static int agenda_take(void *ctx, int64_t start, int64_t end, int all_day)
{
	struct agenda *a = ctx;

	/* GROWN AS NEEDED: a daily event over a long window is thousands. */
	if (a->count == a->cap) {
		size_t cap = a->cap ? a->cap * 2u : 256u;
		struct occurrence *grown = realloc(a->rows, cap * sizeof(*grown));

		if (!grown) {
			a->full = 1;
			return 1;
		}
		a->rows = grown;
		a->cap = cap;
	}
	a->rows[a->count].start = start;
	a->rows[a->count].end = end;
	a->rows[a->count].at = a->at;
	a->rows[a->count++].day = (uint8_t)(all_day != 0);
	return 0;
}

static int by_start(const void *pa, const void *pb)
{
	const struct occurrence *a = pa, *b = pb;

	if (a->start != b->start)
		return a->start < b->start ? -1 : 1;
	if (a->end != b->end)
		return a->end < b->end ? -1 : 1;
	return memcmp(view->nodes[a->at].id, view->nodes[b->at].id, FZN_TREE_ID_LEN);
}

static int number_word(const uint8_t **at, size_t *left, int64_t *v)
{
	const uint8_t *w;
	size_t w_len, i;

	if (!fzn_next_word_before_text(at, left, &w, &w_len) || !w_len || w_len > 18u)
		return 0;
	for (*v = 0, i = 0; i < w_len; i++) {
		if (w[i] < '0' || w[i] > '9')
			return 0;
		*v = (*v * 10) + (w[i] - '0');
	}
	return 1;
}

/* EVERY OCCURRENCE overlapping [FROM, TO), as `list agenda` lists them,
 * into `a` in order of start, the view loaded: NULL, or why not -- for the
 * verb and its binary form alike (sec 1957). */
static const char *agenda_gather(fzn_node_notes_t *n, int64_t from, int64_t to, struct agenda *a)
{
	static fzn_note_t note;
	size_t i;

	moved_load(n);
	if (!view && !(view = calloc(1u, sizeof(*view))))
		return "no memory for the agenda";
	if (fzn_notes_view_load(&n->store, view) != FZN_NOTES_OK)
		return "the notes would not read";
	for (i = 0; i < view->count && !a->full; i++) {
		const fzn_tree_node_t *node = &view->nodes[i];
		const int task = node->content_type == FZN_NOTE_TYPE_TASK;
		const int person = node->content_type == FZN_NOTE_TYPE_PERSON;
		fzn_note_meta_t meta;

		if ((node->content_type != FZN_NOTE_TYPE_EVENT && !task && !person) || !view->mark[i]
		    || fzn_notes_purge_pending(&n->store, node->id)
		    || fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK
		    || (meta.flags & FZN_NOTE_FLAG_TRASHED) || read_note(n, &n->store, node, &meta, &note) != FZN_NOTES_OK)
			continue;
		a->at = (uint32_t)i;
		if (person)
			(void)fzn_person_birthdays(note.text, note.text_len, host_zone(), from, to, agenda_take, a);
		else {
			struct series s;
			fzn_item_moved_fn moved_fn = series_of(&note, task, &s);
			const size_t before = a->count;
			size_t k;

			(void)fzn_item_occurrences_except(note.text, note.text_len, task, host_zone(), from, to, moved_fn,
			                                  &s, agenda_take, a);
			/* CALLED OFF, sec 1661: listed, and said to be. */
			if (fzn_item_cancelled(note.text, note.text_len, task))
				for (k = before; k < a->count; k++)
					a->rows[k].day |= 2u;
		}
	}
	if (a->full) {
		free(a->rows);
		a->rows = NULL;
		return "no memory for the agenda";
	}
	if (a->count)
		qsort(a->rows, a->count, sizeof(*a->rows), by_start);
	return NULL;
}

/* `list agenda FROM TO [INDEX]`: `ok TOTAL INDEX START,END,DAY,TYPE,ID,TITLE
 * ...`, every occurrence of an event or a task (secs 1626, 1629) that
 * overlaps [FROM, TO) -- seconds since 1970 UTC -- in order of start, a
 * page at a time. A repeating one is each occurrence its rule walks, its
 * exceptions left out, each placed in its zone (sec 1637). DAY is flags: 1
 * a whole day, 2 a cancelled event or task (sec 1661). TYPE the note's (5, 6, 7); a task is on its start, or else its
 * due day, and one with neither is on none; an address-book entry is on
 * its birthday each year, its name the title (sec 1648). Trashed notes are
 * not listed. */
static size_t list_agenda(fzn_node_notes_t *n, const uint8_t *at, size_t left, char *reply, size_t cap)
{
	static fzn_note_t note;
	static char detail[FZN_REPLY_MAX];
	struct agenda a = { NULL, 0, 0, 0, 0 };
	const size_t limit = fzn_reply_ok_room(cap);
	int64_t from, to, index = 0;
	size_t i, used, answered;
	const char *why;
	int m;

	if (!number_word(&at, &left, &from) || !number_word(&at, &left, &to)
	    || (left && !number_word(&at, &left, &index)) || left || to <= from)
		return say(reply, cap, FZN_REPLY_MALFORMED, "list agenda FROM TO [INDEX], FROM before TO");
	why = agenda_gather(n, from, to, &a);
	if (why)
		return say(reply, cap, FZN_REPLY_ERROR, why);
	if ((size_t)index > a.count) {
		free(a.rows);
		return say(reply, cap, FZN_REPLY_MALFORMED, "past the last occurrence");
	}
	m = snprintf(detail, sizeof(detail), "%zu %lld", a.count, (long long)index);
	if (m < 0 || (size_t)m >= limit) {
		free(a.rows);
		return 0;
	}
	used = (size_t)m;
	/* AS MANY ROWS AS FIT, whole: the next INDEX is TOTAL less the rest. */
	for (i = (size_t)index, answered = 0; i < a.count; i++) {
		const struct occurrence *o = &a.rows[i];
		const fzn_tree_node_t *node = &view->nodes[o->at];
		fzn_note_meta_t meta;
		char row[256], id[(FZN_TREE_ID_LEN * 2u) + 1u];
		size_t wrote = 0, k;

		if (fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK
		    || read_note(n, &n->store, node, &meta, &note) != FZN_NOTES_OK)
			note.title_len = 0;
		for (k = 0; k < FZN_TREE_ID_LEN; k++)
			(void)snprintf(id + (k * 2u), 3u, "%02x", node->id[k]);
		m = snprintf(row, sizeof(row), " %lld,%lld,%u,%u,%s,", (long long)o->start, (long long)o->end,
		             (unsigned)o->day, (unsigned)node->content_type, id);
		if (m < 0 || (size_t)m >= sizeof(row) || used + (size_t)m >= limit)
			break;
		if (escape(note.title, note.title_len, detail + used + (size_t)m, limit - used - (size_t)m, &wrote)
		    < note.title_len)
			break;
		memcpy(detail + used, row, (size_t)m);
		used += (size_t)m + wrote;
		answered++;
	}
	free(a.rows);
	(void)answered;
	return answer(reply, cap, FZN_REPLY_OK, detail, used);
}

/* ---- the tasks, sec 1642 ------------------------------------------------- */

struct task_row {
	int64_t due;     /* 0 where it has none */
	uint64_t edited; /* the order of the undated, newest first */
	uint64_t uid, parent; /* their hashes, 0 for none (sec 1669) */
	uint32_t at;
	uint8_t has_due, done;
	uint8_t rank; /* PRIORITY 1 to 9, 10 for none */
};

static uint64_t bytes_hash(const uint8_t *b, size_t n);

/* A UID's hash, 0 never: 0 says "none". */
static uint64_t uid_hash(const uint8_t *b, size_t n)
{
	const uint64_t h = bytes_hash(b, n);

	return h ? h : 1u;
}

struct uid_at {
	uint64_t uid;
	uint32_t at;
};

static int uid_at_order(const void *pa, const void *pb)
{
	const struct uid_at *a = pa, *b = pb;

	if (a->uid != b->uid)
		return a->uid < b->uid ? -1 : 1;
	return a->at < b->at ? -1 : a->at > b->at;
}

/* SUBTASKS UNDER THEIR PARENT, sec 1669: `rows`, in their order, walked
 * from each task whose parent is not listed, each child after its parent
 * and its earlier siblings' own, in the same order; a ring of parents is
 * cut where it is first met. `out` gets the rows' places in the order to
 * list them, `depth` each place's depth. 0 with no memory. */
static int tasks_threaded(const struct task_row *rows, size_t count, uint32_t *out, uint32_t *depth)
{
	struct uid_at *keys = malloc(count * sizeof(*keys));
	int32_t *parent = malloc(count * sizeof(*parent)), *first = malloc(count * sizeof(*first)),
	        *next = malloc(count * sizeof(*next)), *last = malloc(count * sizeof(*last)),
	        *cursor = malloc(count * sizeof(*cursor));
	uint32_t *stack = malloc(count * sizeof(*stack));
	uint8_t *told = calloc(count ? count : 1u, 1u);
	size_t i, n = 0, made = 0, pass;
	int ok = keys && parent && first && next && last && cursor && stack && told;

	for (i = 0; ok && i < count; i++) {
		keys[n].uid = rows[i].uid;
		keys[n].at = (uint32_t)i;
		n += rows[i].uid != 0;
		first[i] = last[i] = next[i] = -1;
	}
	if (ok && n)
		qsort(keys, n, sizeof(*keys), uid_at_order);
	for (i = 0; ok && i < count; i++) {
		struct uid_at want = { rows[i].parent, 0u }, *hit = NULL;
		size_t lo = 0, hi = n;

		parent[i] = -1;
		/* THE FIRST ROW of that UID: the lowest place among its keys. */
		while (rows[i].parent && lo < hi) {
			const size_t mid = lo + (hi - lo) / 2u;

			if (keys[mid].uid < want.uid) {
				lo = mid + 1u;
			} else {
				if (keys[mid].uid == want.uid)
					hit = &keys[mid];
				hi = mid;
			}
		}
		if (hit && hit->at != i)
			parent[i] = (int32_t)hit->at;
	}
	for (i = 0; ok && i < count; i++) {
		const int32_t p = parent[i];

		if (p < 0)
			continue;
		if (last[p] < 0)
			first[p] = (int32_t)i;
		else
			next[last[p]] = (int32_t)i;
		last[p] = (int32_t)i;
	}
	/* EACH ROOT, then what a ring left untold, each walked depth first. */
	for (pass = 0; ok && pass < 2u; pass++) {
		for (i = 0; i < count; i++) {
			size_t top = 0;

			if (told[i] || (pass == 0u && parent[i] >= 0))
				continue;
			told[i] = 1;
			out[made] = (uint32_t)i;
			depth[made++] = 0;
			stack[top++] = (uint32_t)i;
			cursor[i] = first[i];
			while (top) {
				const uint32_t at = stack[top - 1u];
				int32_t c = cursor[at];

				while (c >= 0 && told[c])
					c = next[c];
				if (c < 0) {
					top--;
					continue;
				}
				cursor[at] = next[c];
				told[c] = 1;
				out[made] = (uint32_t)c;
				depth[made++] = (uint32_t)top;
				cursor[c] = first[c];
				stack[top++] = (uint32_t)c;
			}
		}
	}
	free(keys);
	free(parent);
	free(first);
	free(next);
	free(last);
	free(cursor);
	free(stack);
	free(told);
	return ok && made == count;
}

static int by_due(const void *pa, const void *pb)
{
	const struct task_row *a = pa, *b = pb;

	/* OPEN BEFORE DONE; the dated by their day, before the undated; at
	 * one time, or undated, the higher PRIORITY first (sec 1668); the
	 * undated then newest first; then the id, so every host lists alike. */
	if (a->done != b->done)
		return a->done ? 1 : -1;
	if (a->has_due != b->has_due)
		return a->has_due ? -1 : 1;
	if (a->has_due && a->due != b->due)
		return a->due < b->due ? -1 : 1;
	if (a->rank != b->rank)
		return a->rank < b->rank ? -1 : 1;
	if (!a->has_due && a->edited != b->edited)
		return a->edited > b->edited ? -1 : 1;
	return memcmp(view->nodes[a->at].id, view->nodes[b->at].id, FZN_TREE_ID_LEN);
}

/* EVERY TASK not done, or with ALL every one, as `list tasks` lists them:
 * the rows, and the order and depth to list them in, the view loaded --
 * NULL, or why not, for the verb and its binary form alike (sec 1957).
 * The caller frees the three. */
static const char *tasks_gather(fzn_node_notes_t *n, int all, struct task_row **rows_out, uint32_t **order,
                                uint32_t **depth, size_t *count_out)
{
	static fzn_note_t note;
	struct task_row *rows = NULL;
	size_t count = 0, room = 0, i;

	*rows_out = NULL;
	*order = *depth = NULL;
	*count_out = 0;
	if (!view && !(view = calloc(1u, sizeof(*view))))
		return "no memory for the tasks";
	if (fzn_notes_view_load(&n->store, view) != FZN_NOTES_OK)
		return "the notes would not read";
	for (i = 0; i < view->count; i++) {
		const fzn_tree_node_t *node = &view->nodes[i];
		fzn_note_meta_t meta;
		struct task_row r;

		if (node->content_type != FZN_NOTE_TYPE_TASK || !view->mark[i]
		    || fzn_notes_purge_pending(&n->store, node->id)
		    || fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK
		    || (meta.flags & FZN_NOTE_FLAG_TRASHED) || read_note(n, &n->store, node, &meta, &note) != FZN_NOTES_OK)
			continue;
		memset(&r, 0, sizeof(r));
		r.done = (uint8_t)(fzn_task_done(note.text, note.text_len) != 0);
		if (r.done && !all)
			continue;
		r.has_due = (uint8_t)(fzn_task_due(note.text, note.text_len, host_zone(), &r.due) != 0);
		r.edited = meta.edited_at_ms;
		r.rank = (uint8_t)fzn_task_priority(note.text, note.text_len);
		if (!r.rank)
			r.rank = 10u;
		{
			fzn_item_field_t f;
			const uint8_t *p;
			size_t k, p_len;

			for (k = 0; fzn_item_field(note.text, note.text_len, k, &f); k++)
				if (f.kind == FZN_TASK_UID && f.value_len) {
					r.uid = uid_hash(f.value, f.value_len);
					break;
				}
			if (fzn_task_parent(note.text, note.text_len, &p, &p_len))
				r.parent = uid_hash(p, p_len);
		}
		r.at = (uint32_t)i;
		if (count == room) {
			size_t more = room ? room * 2u : 64u;
			struct task_row *grown = realloc(rows, more * sizeof(*grown));

			if (!grown) {
				free(rows);
				*rows_out = NULL;
				return "no memory for the tasks";
			}
			rows = *rows_out = grown;
			room = more;
		}
		rows[count++] = r;
	}
	if (count)
		qsort(rows, count, sizeof(*rows), by_due);
	*order = malloc((count ? count : 1u) * sizeof(**order));
	*depth = malloc((count ? count : 1u) * sizeof(**depth));
	*count_out = count;
	if (!*order || !*depth || !tasks_threaded(rows, count, *order, *depth)) {
		free(rows);
		free(*order);
		free(*depth);
		*rows_out = NULL;
		*order = *depth = NULL;
		return "no memory for the tasks";
	}
	return NULL;
}

/* `list tasks [all] [INDEX]`: `ok TOTAL INDEX DUE,DONE,ID,DEPTH,TITLE ...`, every
 * task not done -- or with `all`, the done after them -- the dated by their
 * due day (seconds since 1970 UTC, a date its midnight in the host's zone),
 * then the undated, newest first, a page at a time (sec 1642); a subtask
 * after its parent, DEPTH how far below it (sec 1669). DUE is `-` for
 * none, DONE 1 for a task done. Trashed tasks are not listed. */
static size_t list_tasks(fzn_node_notes_t *n, const uint8_t *at, size_t left, char *reply, size_t cap)
{
	static fzn_note_t note;
	static char detail[FZN_REPLY_MAX];
	struct task_row *rows = NULL;
	uint32_t *order = NULL, *depth = NULL;
	const size_t limit = fzn_reply_ok_room(cap);
	size_t count = 0, i, used, index = 0;
	const uint8_t *w = NULL;
	size_t w_len = 0;
	const char *why;
	int all = 0, m;

	if (fzn_next_word_before_text(&at, &left, &w, &w_len) && is_word(w, w_len, "all")) {
		all = 1;
		if (!fzn_next_word_before_text(&at, &left, &w, &w_len))
			w_len = 0;
	}
	if (w_len) {
		for (i = 0; i < w_len; i++) {
			if (w[i] < '0' || w[i] > '9' || index > FZN_NOTES_MAX)
				return say(reply, cap, FZN_REPLY_MALFORMED, "list tasks [all] [INDEX]");
			index = (index * 10u) + (size_t)(w[i] - '0');
		}
	}
	if (left)
		return say(reply, cap, FZN_REPLY_MALFORMED, "list tasks [all] [INDEX]");
	why = tasks_gather(n, all, &rows, &order, &depth, &count);
	if (why)
		return say(reply, cap, FZN_REPLY_ERROR, why);
	if (index > count) {
		free(rows);
		free(order);
		free(depth);
		return say(reply, cap, FZN_REPLY_MALFORMED, "past the last task");
	}
	m = snprintf(detail, sizeof(detail), "%zu %zu", count, index);
	if (m < 0 || (size_t)m >= limit) {
		free(rows);
		free(order);
		free(depth);
		return 0;
	}
	used = (size_t)m;
	for (i = index; i < count; i++) {
		const struct task_row *t = &rows[order[i]];
		const fzn_tree_node_t *node = &view->nodes[t->at];
		fzn_note_meta_t meta;
		char row[128], id[(FZN_TREE_ID_LEN * 2u) + 1u], due[24];
		size_t wrote = 0, k;

		if (fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK
		    || read_note(n, &n->store, node, &meta, &note) != FZN_NOTES_OK)
			note.title_len = 0;
		for (k = 0; k < FZN_TREE_ID_LEN; k++)
			(void)snprintf(id + (k * 2u), 3u, "%02x", node->id[k]);
		if (t->has_due)
			(void)snprintf(due, sizeof(due), "%lld", (long long)t->due);
		else
			(void)snprintf(due, sizeof(due), "-");
		m = snprintf(row, sizeof(row), " %s,%u,%s,%u,", due, (unsigned)t->done, id, (unsigned)depth[i]);
		if (m < 0 || (size_t)m >= sizeof(row) || used + (size_t)m >= limit)
			break;
		if (escape(note.title, note.title_len, detail + used + (size_t)m, limit - used - (size_t)m, &wrote)
		    < note.title_len)
			break;
		memcpy(detail + used, row, (size_t)m);
		used += (size_t)m + wrote;
	}
	free(rows);
	free(order);
	free(depth);
	return answer(reply, cap, FZN_REPLY_OK, detail, used);
}

/* ---- the calendar, a note's meta, and what is written out, in binary ---- */

/* `ok ID`, a new note's: its id as an `added` row, then ok; else the
 * verb's answer as a STATUS. */
static int binary_made(fzn_node_notes_put_t put, void *put_ctx, const char *reply, size_t r)
{
	uint8_t id[FZN_TREE_ID_LEN], row[64], out[72];
	uint32_t row_len = 0, out_len = 0;

	if (r < 3u + 2u * FZN_TREE_ID_LEN || memcmp(reply, "ok ", 3u) != 0)
		return verb_status(put, put_ctx, reply, r);
	if (!parse_id((const uint8_t *)reply + 3, 2u * FZN_TREE_ID_LEN, id)
	    || fzn_notes_local_added_build(row, sizeof(row), id, &row_len) != SITU_OK
	    || fzn_notes_local_message_build_added(out, sizeof(out), (uint8_t)FZN_CMD_NOTES, row, row_len, &out_len)
	               != SITU_OK)
		return binary_status(put, put_ctx, FZN_STATUS_ERROR, "the new note's id would not write");
	return took_row(put, put_ctx, out, out_len);
}

/* THE CALENDAR AND ITS KIN ON THE LOCAL LEG, sec 1957: each as its verb
 * does it -- a write through the verb's own handler, with the argument it
 * takes; a listing from the same gathering the verb's pages are cut from,
 * whole, a row each and then ok -- so text and binary cannot say two
 * things. 0 when `v` is none of these, for the caller to go on. */
static int binary_calendar(fzn_node_notes_t *n, situ_view_t v, fzn_node_notes_put_t put, void *put_ctx, int *done)
{
	static const char *const WHAT[] = { "", "done", "undone", "skip", "detach", "split" };
	static uint8_t row[FZN_NODE_NOTES_BINARY_MAX], out[FZN_NODE_NOTES_BINARY_MAX + 8u];
	static char reply[FZN_REPLY_MAX];
	static uint8_t arg[2u * FZN_TREE_ID_LEN + 64u + 512u];
	static fzn_note_t note;
	const unsigned op = (unsigned)fzn_notes_local_message_op_get(v);
	situ_view_t b;
	size_t used, r, i;
	uint32_t row_len = 0, out_len = 0;
	const char *why;

	*done = 1;
	if (op == FZN_NOTES_LOCAL_OP_OCCURRENCE) {
		unsigned what;

		if (fzn_notes_local_message_body_occurrence_view(v, &b) != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not an occurrence");
		what = fzn_notes_local_occurrence_what_get(b);
		hex_of(fzn_notes_local_occurrence_id_ptr(b), FZN_TREE_ID_LEN, (char *)arg);
		used = 2u * FZN_TREE_ID_LEN;
		used += (size_t)snprintf((char *)arg + used, sizeof(arg) - used, " %s", WHAT[what]);
		if (what >= 3u)
			used += (size_t)snprintf((char *)arg + used, sizeof(arg) - used, " %llu",
			                         (unsigned long long)fzn_notes_local_occurrence_start_get(b));
		r = set(n, arg, used, reply, sizeof(reply));
		return what >= 4u ? binary_made(put, put_ctx, reply, r) : verb_status(put, put_ctx, reply, r);
	}
	if (op == FZN_NOTES_LOCAL_OP_AGENDA) {
		struct agenda a = { NULL, 0, 0, 0, 0 };
		uint64_t from, to;

		if (fzn_notes_local_message_body_agenda_view(v, &b) != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not an agenda");
		from = fzn_notes_local_agenda_from_get(b);
		to = fzn_notes_local_agenda_to_get(b);
		if (to <= from)
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "the window ends before it starts");
		why = agenda_gather(n, (int64_t)from, (int64_t)to, &a);
		if (why)
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, why);
		for (i = 0; i < a.count; i++) {
			const struct occurrence *o = &a.rows[i];
			const fzn_tree_node_t *node = &view->nodes[o->at];
			fzn_note_meta_t meta;

			if (fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK
			    || read_note(n, &n->store, node, &meta, &note) != FZN_NOTES_OK)
				note.title_len = 0;
			if (note.title_len > FZN_NOTE_TITLE_MAX
			    || fzn_notes_local_agenda_row_build(row, sizeof(row), o->start, o->end, o->day,
			                                        node->content_type, node->id, note.title,
			                                        (uint32_t)note.title_len, &row_len)
			               != SITU_OK
			    || fzn_notes_local_message_build_agenda_row(out, sizeof(out), (uint8_t)FZN_CMD_NOTES, row,
			                                                row_len, &out_len)
			               != SITU_OK) {
				free(a.rows);
				return binary_status(put, put_ctx, FZN_STATUS_ERROR, "an occurrence would not list");
			}
			if (!put(put_ctx, out, out_len)) {
				free(a.rows);
				return 0;
			}
		}
		free(a.rows);
		return binary_status(put, put_ctx, FZN_STATUS_OK, NULL);
	}
	if (op == FZN_NOTES_LOCAL_OP_TASKS) {
		struct task_row *rows = NULL;
		uint32_t *order = NULL, *depth = NULL;
		size_t count = 0;
		int ok = 1;

		if (fzn_notes_local_message_body_tasks_view(v, &b) != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not a tasks request");
		why = tasks_gather(n, fzn_notes_local_tasks_all_get(b) != 0u, &rows, &order, &depth, &count);
		if (why)
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, why);
		for (i = 0; ok && i < count; i++) {
			const struct task_row *t = &rows[order[i]];
			const fzn_tree_node_t *node = &view->nodes[t->at];
			fzn_note_meta_t meta;

			if (fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK
			    || read_note(n, &n->store, node, &meta, &note) != FZN_NOTES_OK)
				note.title_len = 0;
			if (note.title_len > FZN_NOTE_TITLE_MAX || depth[i] > 0xffffu
			    || fzn_notes_local_task_row_build(row, sizeof(row), t->has_due, t->has_due ? t->due : 0,
			                                      t->done, node->id, (uint16_t)depth[i], note.title,
			                                      (uint32_t)note.title_len, &row_len)
			               != SITU_OK
			    || fzn_notes_local_message_build_task_row(out, sizeof(out), (uint8_t)FZN_CMD_NOTES, row,
			                                              row_len, &out_len)
			               != SITU_OK)
				ok = -1;
			else if (!put(put_ctx, out, out_len))
				ok = 0;
		}
		free(rows);
		free(order);
		free(depth);
		if (ok < 0)
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "a task would not list");
		return ok && binary_status(put, put_ctx, FZN_STATUS_OK, NULL);
	}
	if (op == FZN_NOTES_LOCAL_OP_META) {
		static const uint8_t zero[FZN_PUBKEY_LEN];
		uint8_t id[FZN_TREE_ID_LEN];
		const fzn_tree_node_t *node;
		fzn_note_meta_t meta;
		fzn_notes_err_t err;
		size_t idx = 0;

		/* THIS USER'S OWN NOTES, as `get note ID meta` reads them. */
		if (fzn_notes_local_message_body_meta_view(v, &b) != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not a meta request");
		if (memcmp(fzn_notes_local_note_ask_sharer_ptr(b), zero, FZN_PUBKEY_LEN) != 0)
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "a shared note's meta is not asked so");
		memcpy(id, fzn_notes_local_note_ask_id_ptr(b), FZN_TREE_ID_LEN);
		err = fzn_notes_view_load(&n->store, view);
		if (err != FZN_NOTES_OK)
			return binary_status(put, put_ctx, status_of(err), fzn_notes_err_str(err));
		node = fzn_tree_is_root(id) ? NULL : find(n, id, &idx);
		if (!node)
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, fzn_notes_err_str(FZN_NOTES_ERR_ABSENT));
		err = read_note(n, &n->store, node, &meta, &note);
		if (err == FZN_NOTES_ERR_PENDING)
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "the text is not here yet");
		if (err != FZN_NOTES_OK)
			return binary_status(put, put_ctx, status_of(err), fzn_notes_err_str(err));
		if (note.labels_len > FZN_NOTE_LABELS_MAX
		    || fzn_notes_local_meta_row_build(row, sizeof(row), meta.colour, note.labels, (uint32_t)note.labels_len,
		                                      &row_len)
		               != SITU_OK
		    || fzn_notes_local_message_build_meta_row(out, sizeof(out), (uint8_t)FZN_CMD_NOTES, row, row_len,
		                                              &out_len)
		               != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "the meta would not write");
		return put(put_ctx, out, out_len) && binary_status(put, put_ctx, FZN_STATUS_OK, NULL);
	}
	if (op == FZN_NOTES_LOCAL_OP_WRITE_OUT) {
		static const char *const FORMAT[] = { "", "", "", "mbox", "vcf", "ics" };
		unsigned long long bytes = 0, wrote = 0, left = 0, next = 0;
		unsigned what;
		uint64_t from;
		int k;

		if (fzn_notes_local_message_body_write_out_view(v, &b) != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not a write");
		what = fzn_notes_local_write_out_what_get(b);
		from = fzn_notes_local_write_out_from_get(b);
		if (fzn_notes_local_write_out_path_ptr(b)[0] != '/'
		    || memchr(fzn_notes_local_write_out_path_ptr(b), '\0', fzn_notes_local_write_out_path_len(b)))
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "the path is not absolute");
		hex_of(fzn_notes_local_write_out_id_ptr(b), FZN_TREE_ID_LEN, (char *)arg);
		used = 2u * FZN_TREE_ID_LEN;
		/* THE VERB'S ARGUMENT: `ID part N`, `ID N file` or `ID FORMAT
		 * [FROM]`, then the path. */
		if (what == 1u)
			k = snprintf((char *)arg + used, sizeof(arg) - used, " part %llu ", (unsigned long long)from);
		else if (what == 2u)
			k = snprintf((char *)arg + used, sizeof(arg) - used, " %llu file ", (unsigned long long)from);
		else if (from)
			k = snprintf((char *)arg + used, sizeof(arg) - used, " %s %llu ", FORMAT[what],
			             (unsigned long long)from);
		else
			k = snprintf((char *)arg + used, sizeof(arg) - used, " %s ", FORMAT[what]);
		if (k < 0 || used + (size_t)k + fzn_notes_local_write_out_path_len(b) > sizeof(arg))
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "the path is too long");
		used += (size_t)k;
		memcpy(arg + used, fzn_notes_local_write_out_path_ptr(b), fzn_notes_local_write_out_path_len(b));
		used += fzn_notes_local_write_out_path_len(b);
		r = what == 2u ? history_get(n, arg, used, reply, sizeof(reply))
		               : get(n, &n->store, arg, used, reply, sizeof(reply));
		/* `ok BYTES` for a part or a version, `ok WRITTEN LEFT BYTES NEXT`
		 * for a folder's page: the numbers as a row, then ok. */
		if (r < 3u || memcmp(reply, "ok ", 3u) != 0
		    || (what <= 2u ? sscanf(reply + 3, "%llu", &bytes) != 1
		                   : sscanf(reply + 3, "%llu %llu %llu %llu", &wrote, &left, &bytes, &next) != 4))
			return verb_status(put, put_ctx, reply, r);
		if (fzn_notes_local_written_build(row, sizeof(row), (uint64_t)bytes, (uint64_t)wrote, (uint64_t)left,
		                                  (uint64_t)next, &row_len)
		            != SITU_OK
		    || fzn_notes_local_message_build_written(out, sizeof(out), (uint8_t)FZN_CMD_NOTES, row, row_len,
		                                             &out_len)
		               != SITU_OK)
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "what was written would not say");
		return put(put_ctx, out, out_len) && binary_status(put, put_ctx, FZN_STATUS_OK, NULL);
	}
	*done = 0;
	return 0;
}

/* ---- the address book as a list, sec 1646 ------------------------------ */

/* WHAT A ROW IS SORTED BY: the name's first bytes, lowered as ASCII. */
#define PERSON_KEY 48u

struct person_row {
	char key[PERSON_KEY];
	uint32_t at;
};

static int people_by_name(const void *pa, const void *pb)
{
	const struct person_row *a = pa, *b = pb;
	const int k = memcmp(a->key, b->key, PERSON_KEY);

	/* BY NAME, case aside; then the id, so every host lists alike. */
	return k ? k : memcmp(view->nodes[a->at].id, view->nodes[b->at].id, FZN_TREE_ID_LEN);
}

/* AN ENTRY's EMAIL OR PHONE as a row shows it: the preferred one, else the
 * first. Empty for none. */
static void person_pick(const fzn_note_t *note, int kind, const uint8_t **value, size_t *len)
{
	const size_t count = fzn_person_count(note->text, note->text_len);
	fzn_person_field_t f;
	size_t i;

	*value = (const uint8_t *)"";
	*len = 0;
	for (i = 0; i < count; i++)
		if (fzn_person_field(note->text, note->text_len, i, &f) && f.kind == kind && (!*len || f.pref)) {
			*value = f.value;
			*len = f.value_len;
			if (f.pref)
				return;
		}
}

/* EVERY ENTRY, by name, into `*rows_out` (the caller's to free): NULL, or
 * why not. The view is loaded here, for the rows to name. */
static const char *people_gather(fzn_node_notes_t *n, struct person_row **rows_out, size_t *count_out)
{
	static fzn_note_t note;
	struct person_row *rows = NULL;
	size_t count = 0, room = 0, i;

	*rows_out = NULL;
	*count_out = 0;
	if (!view && !(view = calloc(1u, sizeof(*view))))
		return "no memory for the address book";
	if (fzn_notes_view_load(&n->store, view) != FZN_NOTES_OK)
		return "the notes would not read";
	for (i = 0; i < view->count; i++) {
		const fzn_tree_node_t *node = &view->nodes[i];
		fzn_note_meta_t meta;
		struct person_row r;
		size_t k;

		if (node->content_type != FZN_NOTE_TYPE_PERSON || !view->mark[i]
		    || fzn_notes_purge_pending(&n->store, node->id)
		    || fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK
		    || (meta.flags & FZN_NOTE_FLAG_TRASHED) || read_note(n, &n->store, node, &meta, &note) != FZN_NOTES_OK)
			continue;
		memset(&r, 0, sizeof(r));
		for (k = 0; k < note.title_len && k < PERSON_KEY; k++)
			r.key[k] = (char)(note.title[k] >= 'A' && note.title[k] <= 'Z' ? note.title[k] + 32 : note.title[k]);
		r.at = (uint32_t)i;
		if (count == room) {
			size_t more = room ? room * 2u : 64u;
			struct person_row *grown = realloc(rows, more * sizeof(*grown));

			if (!grown) {
				free(rows);
				return "no memory for the address book";
			}
			rows = grown;
			room = more;
		}
		rows[count++] = r;
	}
	if (count)
		qsort(rows, count, sizeof(*rows), people_by_name);
	*rows_out = rows;
	*count_out = count;
	return NULL;
}

/* `list people [INDEX]`, sec 1646: every address-book entry, by name, a
 * page at a time -- `ok TOTAL INDEX ID,EMAIL,PHONE,NAME ...`, the three
 * escaped, EMAIL and PHONE the preferred one or else the first, empty for
 * none. Trashed entries are not listed. */
static size_t list_people(fzn_node_notes_t *n, const uint8_t *at, size_t left, char *reply, size_t cap)
{
	static fzn_note_t note;
	static char detail[FZN_REPLY_MAX];
	struct person_row *rows = NULL;
	const size_t limit = fzn_reply_ok_room(cap);
	size_t count = 0, i, used, index = 0, w_len = 0;
	const uint8_t *w = NULL;
	const char *why;
	int m;

	if (fzn_next_word_before_text(&at, &left, &w, &w_len))
		for (i = 0; i < w_len; i++) {
			if (w[i] < '0' || w[i] > '9' || index > FZN_NOTES_MAX)
				return say(reply, cap, FZN_REPLY_MALFORMED, "list people [INDEX]");
			index = (index * 10u) + (size_t)(w[i] - '0');
		}
	if (left)
		return say(reply, cap, FZN_REPLY_MALFORMED, "list people [INDEX]");
	if ((why = people_gather(n, &rows, &count)))
		return say(reply, cap, FZN_REPLY_ERROR, why);
	if (index > count) {
		free(rows);
		return say(reply, cap, FZN_REPLY_MALFORMED, "past the last entry");
	}
	m = snprintf(detail, sizeof(detail), "%zu %zu", count, index);
	if (m < 0 || (size_t)m >= limit) {
		free(rows);
		return 0;
	}
	used = (size_t)m;
	for (i = index; i < count; i++) {
		const fzn_tree_node_t *node = &view->nodes[rows[i].at];
		fzn_note_meta_t meta;
		const uint8_t *email, *phone;
		size_t email_len, phone_len, k, wrote = 0;

		if (fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK
		    || read_note(n, &n->store, node, &meta, &note) != FZN_NOTES_OK)
			memset(&note, 0, sizeof(note));
		person_pick(&note, FZN_PERSON_EMAIL, &email, &email_len);
		person_pick(&note, FZN_PERSON_PHONE, &phone, &phone_len);
		/* THE ROW WHOLE OR NOT AT ALL: one cut is the next page's. */
		k = used;
		if (k + 2u + (FZN_TREE_ID_LEN * 2u) >= limit)
			break;
		detail[k++] = ' ';
		hex_of(node->id, FZN_TREE_ID_LEN, detail + k);
		k += FZN_TREE_ID_LEN * 2u;
		detail[k++] = ',';
		if (escape(email, email_len, detail + k, limit - k, &wrote) < email_len || k + wrote + 1u >= limit)
			break;
		k += wrote;
		detail[k++] = ',';
		if (escape(phone, phone_len, detail + k, limit - k, &wrote) < phone_len || k + wrote + 1u >= limit)
			break;
		k += wrote;
		detail[k++] = ',';
		if (escape(note.title, note.title_len, detail + k, limit - k, &wrote) < note.title_len)
			break;
		used = k + wrote;
	}
	free(rows);
	return answer(reply, cap, FZN_REPLY_OK, detail, used);
}

/* THE ADDRESS BOOK WHOLE ON THE LOCAL LEG, sec 2007: from the gathering the
 * verb's pages are cut from, read once, a row each from FROM to the last and
 * then ok -- where the verb answered a reply line's worth and gathered every
 * entry again for each, 29 requests and 1.3 s for 300. 0 when `v` is not
 * it, for the caller to go on. */
static int binary_book(fzn_node_notes_t *n, situ_view_t v, fzn_node_notes_put_t put, void *put_ctx, int *done)
{
	static uint8_t row[FZN_NODE_NOTES_BINARY_MAX], out[FZN_NODE_NOTES_BINARY_MAX + 8u];
	static fzn_note_t note;
	struct person_row *rows = NULL;
	uint32_t row_len = 0, out_len = 0;
	situ_view_t b;
	const char *why;
	size_t i, start, count = 0;
	int ok = 1;

	*done = 0;
	if ((unsigned)fzn_notes_local_message_op_get(v) != FZN_NOTES_LOCAL_OP_PEOPLE)
		return 0;
	*done = 1;
	if (fzn_notes_local_message_body_people_view(v, &b) != SITU_OK)
		return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not a people request");
	start = fzn_notes_local_people_ask_from_get(b);
	if ((why = people_gather(n, &rows, &count)))
		return binary_status(put, put_ctx, FZN_STATUS_ERROR, why);
	if (start > count) {
		free(rows);
		return binary_status(put, put_ctx, FZN_STATUS_ERROR, "past the last entry");
	}
	for (i = start; ok > 0 && i < count; i++) {
		const fzn_tree_node_t *node = &view->nodes[rows[i].at];
		fzn_note_meta_t meta;
		const uint8_t *email, *phone;
		size_t email_len, phone_len;

		if (fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK
		    || read_note(n, &n->store, node, &meta, &note) != FZN_NOTES_OK)
			memset(&note, 0, sizeof(note));
		person_pick(&note, FZN_PERSON_EMAIL, &email, &email_len);
		person_pick(&note, FZN_PERSON_PHONE, &phone, &phone_len);
		if (fzn_notes_local_person_row_build(row, sizeof(row), node->id, note.title,
		                                     (uint32_t)(note.title_len > 255u ? 255u : note.title_len), email,
		                                     (uint32_t)(email_len > 255u ? 255u : email_len), phone,
		                                     (uint32_t)(phone_len > 127u ? 127u : phone_len), &row_len)
		            != SITU_OK
		    || fzn_notes_local_message_build_person_row(out, sizeof(out), (uint8_t)FZN_CMD_NOTES, row, row_len,
		                                                &out_len)
		               != SITU_OK)
			ok = -1;
		else if (!put(put_ctx, out, out_len))
			ok = 0;
	}
	free(rows);
	if (ok < 0)
		return binary_status(put, put_ctx, FZN_STATUS_ERROR, "an entry would not list");
	return ok && binary_status(put, put_ctx, FZN_STATUS_OK, NULL);
}

/* ---- the mail as a list, sec 1653 -------------------------------------- */

struct mail_row {
	uint64_t at_ms;
	uint32_t at;
};

static int mail_by_date(const void *pa, const void *pb)
{
	const struct mail_row *a = pa, *b = pb;

	/* NEWEST FIRST; then the id, so every host lists alike. */
	if (a->at_ms != b->at_ms)
		return a->at_ms > b->at_ms ? -1 : 1;
	return memcmp(view->nodes[a->at].id, view->nodes[b->at].id, FZN_TREE_ID_LEN);
}

/* WHO SENT IT, as a row shows it: From's name, its encoded words decoded
 * and its quotes dropped; the address where it gives no name; empty where
 * it has no From. */
static void mail_sender(const fzn_note_t *note, char *out, size_t cap, size_t *len)
{
	static char raw[1024], decoded[2048];
	const size_t head = fzn_mail_body_at(note->text, note->text_len);
	size_t n = 0, d = 0, a, b;

	*len = 0;
	if (!fzn_mail_header(note->text, head, "from", 0, raw, sizeof(raw), &n)
	    || !fzn_mail_words(raw, n, decoded, sizeof(decoded), &d))
		return;
	for (a = 0; a < d && decoded[a] != '<'; a++)
		;
	if (a < d) {
		/* `Name <a@b>`: the name, else what the brackets hold. */
		for (b = a; b > 0 && (decoded[b - 1u] == ' ' || decoded[b - 1u] == '\t' || decoded[b - 1u] == '"'); b--)
			;
		for (a = 0; a < b && (decoded[a] == ' ' || decoded[a] == '\t' || decoded[a] == '"'); a++)
			;
		if (b <= a) {
			for (a = 0; a < d && decoded[a] != '<'; a++)
				;
			for (b = ++a; b < d && decoded[b] != '>'; b++)
				;
		}
	} else {
		for (a = 0; a < d && (decoded[a] == ' ' || decoded[a] == '\t'); a++)
			;
		for (b = d; b > a && (decoded[b - 1u] == ' ' || decoded[b - 1u] == '\t'); b--)
			;
	}
	if (b <= a)
		return;
	*len = b - a < cap ? b - a : cap;
	memcpy(out, decoded + a, *len);
}

/* ---- the mail in conversations, sec 1662 ------------------------------- */

/* A MAIL's IDS, read once: by its note's id and a hash of its meta record,
 * which a change of the note changes. A message's headers do not change,
 * so a list in conversations opens each mail's blob once a host's life,
 * where sec 1653's list opens none past its page. */
struct mail_ids {
	uint8_t id[FZN_TREE_ID_LEN];
	uint64_t content;
	uint64_t self;
	uint64_t refs[FZN_MAIL_THREAD_REFS];
	uint8_t n;
	uint8_t touched;
};

static struct {
	struct mail_ids *rows;
	size_t count, cap;
} mail_ids;

static uint64_t bytes_hash(const uint8_t *b, size_t n)
{
	uint64_t h = 0xcbf29ce484222325ull;
	size_t i;

	for (i = 0; i < n; i++) {
		h ^= b[i];
		h *= 0x100000001b3ull;
	}
	return h;
}

static int ids_by_id(const void *pa, const void *pb)
{
	return memcmp(((const struct mail_ids *)pa)->id, ((const struct mail_ids *)pb)->id, FZN_TREE_ID_LEN);
}

/* The ids of the mail at view node `at`, from the cache among its first
 * `sorted` rows, else read and added past them; NULL where there is no
 * room. A copy is handed back, the rows moving as they grow. */
static int mail_ids_of(fzn_node_notes_t *n, size_t at, size_t sorted, struct mail_ids *out)
{
	static fzn_note_t note;
	const fzn_tree_node_t *node = &view->nodes[at];
	const uint64_t content = bytes_hash(node->content, node->content_len);
	struct mail_ids key, *hit;
	fzn_note_meta_t meta;
	size_t got = 0;

	memcpy(key.id, node->id, FZN_TREE_ID_LEN);
	hit = sorted ? bsearch(&key, mail_ids.rows, sorted, sizeof(key), ids_by_id) : NULL;
	if (hit && hit->content == content) {
		hit->touched = 1;
		*out = *hit;
		return 1;
	}
	if (!hit && mail_ids.count == mail_ids.cap) {
		size_t more = mail_ids.cap ? mail_ids.cap * 2u : 256u;
		struct mail_ids *grown = realloc(mail_ids.rows, more * sizeof(*grown));

		if (!grown)
			return 0;
		mail_ids.rows = grown;
		mail_ids.cap = more;
	}
	if (!hit)
		hit = &mail_ids.rows[mail_ids.count++];
	memset(hit, 0, sizeof(*hit));
	memcpy(hit->id, node->id, FZN_TREE_ID_LEN);
	hit->content = content;
	hit->touched = 1;
	if (fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) == FZN_NOTE_OK
	    && read_note(n, &n->store, node, &meta, &note) == FZN_NOTES_OK) {
		fzn_mail_thread_ids(note.text, note.text_len, &hit->self, hit->refs, FZN_MAIL_THREAD_REFS, &got);
		hit->n = (uint8_t)got;
	}
	*out = *hit;
	return 1;
}

struct mail_self {
	uint64_t self;
	size_t row;
};

static int self_order(const void *pa, const void *pb)
{
	const struct mail_self *a = pa, *b = pb;

	if (a->self != b->self)
		return a->self < b->self ? -1 : 1;
	return a->row < b->row ? -1 : a->row > b->row;
}

/* By the hash alone, to find any row carrying it. */
static int self_only(const void *pa, const void *pb)
{
	const struct mail_self *a = pa, *b = pb;

	return a->self < b->self ? -1 : a->self > b->self;
}

/* THE CONVERSATIONS' ORDER over `rows`, already newest first: into
 * `order` the rows' places as listed, into `depth` each place's depth. A
 * mail's parent is the last of the ids it answers that is held (JWZ's
 * threading, without its merge by subject, which joins strangers who share
 * one). Conversations go newest first, by their newest mail; within one,
 * each mail before its replies, the replies oldest first. 1, or 0 for no
 * memory. */
static int mail_threads(fzn_node_notes_t *n, const struct mail_row *rows, size_t count, size_t *order,
                        uint8_t *depth)
{
	struct mail_self *selves = calloc(count ? count : 1u, sizeof(*selves));
	struct mail_ids *ids = calloc(count ? count : 1u, sizeof(*ids));
	size_t *parent = calloc(count ? count : 1u, sizeof(*parent));
	size_t *root = calloc(count ? count : 1u, sizeof(*root));
	size_t *stack = calloc(count ? count : 1u, sizeof(*stack));
	size_t *child_at = calloc(count + 1u, sizeof(*child_at));
	size_t *children = calloc(count ? count : 1u, sizeof(*children));
	size_t *seen = calloc(count ? count : 1u, sizeof(*seen));
	uint32_t *lvl = calloc(count ? count : 1u, sizeof(*lvl));
	const size_t none = (size_t)-1;
	const size_t sorted = mail_ids.count;
	size_t i, j, k, out = 0, roots = 0;
	int ok = selves && ids && parent && root && stack && child_at && children && seen && lvl;

	for (i = 0; ok && i < mail_ids.count; i++)
		mail_ids.rows[i].touched = 0;
	for (i = 0; ok && i < count; i++)
		ok = mail_ids_of(n, rows[i].at, sorted, &ids[i]);
	if (ok && mail_ids.count > sorted)
		qsort(mail_ids.rows, mail_ids.count, sizeof(*mail_ids.rows), ids_by_id);
	/* LET GO OF WHAT IS GONE once it outweighs what is here. */
	if (ok && mail_ids.count > 2u * count + 256u) {
		for (i = 0, j = 0; i < mail_ids.count; i++)
			if (mail_ids.rows[i].touched)
				mail_ids.rows[j++] = mail_ids.rows[i];
		mail_ids.count = j;
	}
	for (i = 0; ok && i < count; i++) {
		selves[i].self = ids[i].self;
		selves[i].row = i;
	}
	if (ok)
		qsort(selves, count, sizeof(*selves), self_order);
	/* EACH ONE's PARENT: the nearest id it answers that a held mail
	 * carries -- the first such, should two carry one. */
	for (i = 0; ok && i < count; i++) {
		parent[i] = none;
		for (k = ids[i].n; k-- > 0 && parent[i] == none;) {
			struct mail_self key = { ids[i].refs[k], 0 }, *hit;

			hit = bsearch(&key, selves, count, sizeof(key), self_only);
			while (hit && hit > selves && hit[-1].self == key.self)
				hit--;
			if (hit && hit->self && hit->row != i)
				parent[i] = hit->row;
		}
	}
	/* A LOOP CUT where it is found: A answering B answering A. */
	for (i = 0; ok && i < count; i++) {
		seen[i] = i + 1u;
		for (j = i; parent[j] != none;) {
			/* A path an earlier walk cleared is clear. */
			if (seen[parent[j]] && seen[parent[j]] != i + 1u)
				break;
			if (seen[parent[j]] == i + 1u) {
				parent[j] = none;
				break;
			}
			j = parent[j];
			seen[j] = i + 1u;
		}
	}
	/* EACH ONE's ROOT and DEPTH, a path walked once. */
	for (i = 0; ok && i < count; i++)
		root[i] = none;
	for (i = 0; ok && i < count; i++) {
		size_t top = 0;

		for (j = i; root[j] == none && parent[j] != none; j = parent[j])
			stack[top++] = j;
		if (root[j] == none) {
			root[j] = j;
			lvl[j] = 0;
		}
		while (top) {
			k = stack[--top];
			root[k] = root[parent[k]];
			lvl[k] = lvl[parent[k]] + 1u;
		}
	}
	/* CHILDREN BY PARENT, oldest first: `rows` is newest first, so a
	 * parent's run is filled from the back. */
	for (i = 0; ok && i < count; i++)
		if (parent[i] != none)
			child_at[parent[i] + 1u]++;
	for (i = 0; ok && i < count; i++)
		child_at[i + 1u] += child_at[i];
	for (i = 0; ok && i < count; i++)
		seen[i] = 0;
	for (i = count; ok && i-- > 0;)
		if (parent[i] != none)
			children[child_at[parent[i]] + seen[parent[i]]++] = i;
	/* CONVERSATIONS NEWEST FIRST: a root is reached at its newest mail's
	 * place, the rows being newest first, and listed there. */
	for (i = 0; ok && i < count; i++)
		seen[i] = 0;
	for (i = 0; ok && i < count; i++) {
		size_t r = root[i], top = 0;

		if (seen[r])
			continue;
		seen[r] = 1;
		roots++;
		stack[top++] = r;
		while (top) {
			k = stack[--top];
			order[out] = k;
			depth[out++] = (uint8_t)(lvl[k] > 255u ? 255u : lvl[k]);
			/* Pushed newest first, so the oldest comes off next. */
			for (j = child_at[k + 1u]; j-- > child_at[k];)
				stack[top++] = children[j];
		}
	}
	(void)roots;
	free(selves);
	free(ids);
	free(parent);
	free(root);
	free(stack);
	free(child_at);
	free(children);
	free(seen);
	free(lvl);
	return ok && out == count;
}

/* `list mail [INDEX]`, sec 1653: every mail in every folder, newest first,
 * a page at a time -- `ok TOTAL INDEX ID,DATE,FROM,SUBJECT ...`, DATE its
 * time in UTC seconds (its Date header, else when it was taken in), FROM
 * and SUBJECT escaped. Trashed mail is not listed. `list mail threads
 * [INDEX]`, sec 1662, lists the same in conversations, each row
 * `ID,DATE,DEPTH,FROM,SUBJECT`, DEPTH 0 for a conversation's first mail. */

struct read_set {
	char (*ids)[MAIL_READ_ID * 2u]; /* in, sorted */
	size_t n, cap;
	int failed;
	/* The one asked after, in or out, and its newest record's time. */
	char want[MAIL_READ_ID * 2u];
	int want_named;
	uint64_t want_at;
};

static void read_take(void *ctx, const fzn_node_list_member_t *m)
{
	struct read_set *s = (struct read_set *)ctx;

	if (m->member_len != MAIL_READ_ID * 2u || s->failed)
		return;
	if (s->want_named >= 0 && !memcmp(m->member, s->want, MAIL_READ_ID * 2u)) {
		s->want_named = 1;
		s->want_at = m->at;
	}
	if (!m->in)
		return;
	if (s->n == s->cap) {
		size_t more = s->cap ? s->cap * 2u : 64u;
		char(*grown)[MAIL_READ_ID * 2u] = realloc(s->ids, more * sizeof(*grown));

		if (!grown) {
			s->failed = 1;
			return;
		}
		s->ids = grown;
		s->cap = more;
	}
	memcpy(s->ids[s->n++], m->member, MAIL_READ_ID * 2u);
}

static int read_order(const void *a, const void *b)
{
	return memcmp(a, b, MAIL_READ_ID * 2u);
}

/* The mail read, into `s` (freed by the caller): 1, or 0 when the records
 * would not read. None kept is an empty set. `want`, where given, is looked
 * for in or out. */
static int read_load(const fzn_node_notes_t *n, const uint8_t *want, struct read_set *s)
{
	memset(s, 0, sizeof(*s));
	s->want_named = want ? 0 : -1;
	if (want)
		hex_of(want, MAIL_READ_ID, s->want);
	if (!n->records || !n->records->b)
		return 1;
	if (!fzn_node_records_list_each(n->records, (const uint8_t *)MAIL_READ_LIST, strlen(MAIL_READ_LIST),
	                                read_take, s)
	    || s->failed) {
		free(s->ids);
		s->ids = NULL;
		return 0;
	}
	if (s->n > 1u)
		qsort(s->ids, s->n, sizeof(*s->ids), read_order);
	return 1;
}

static int read_has(const struct read_set *s, const uint8_t id[FZN_TREE_ID_LEN])
{
	char key[MAIL_READ_ID * 2u];

	if (!s->n)
		return 0;
	hex_of(id, MAIL_READ_ID, key);
	return bsearch(key, s->ids, s->n, sizeof(*s->ids), read_order) != NULL;
}

/* A MARK PAST THE NEWEST HELD for its mail: a record is one version a key
 * and time, so a mark made in the millisecond of the last, or by a clock
 * behind it, would answer ok and lose. As objects.c's `change`. */
static uint64_t (*read_clock)(void);
static uint64_t read_floor;

static uint64_t read_now(void)
{
	const uint64_t now = read_clock();

	return now > read_floor ? now : read_floor;
}

static int mail_live(fzn_node_notes_t *n, const fzn_tree_node_t *node, fzn_note_meta_t *meta)
{
	return node->content_type == FZN_NOTE_TYPE_MAIL && !fzn_notes_purge_pending(&n->store, node->id)
	       && fzn_note_meta_open(node->content_type, node->content, node->content_len, meta) == FZN_NOTE_OK
	       && !(meta->flags & FZN_NOTE_FLAG_TRASHED);
}

/* `set mail ID read|unread`, sec 1693: `ok`, or `ok unchanged` where it
 * was so already -- nothing written then, nor told (sec 1084). */
static size_t set_mail(fzn_node_notes_t *n, const uint8_t *at, size_t left, char *reply, size_t cap)
{
	static const char usage[] = "set mail ID read|unread";
	uint8_t id[FZN_TREE_ID_LEN];
	const uint8_t *w;
	size_t w_len, idx = 0;
	const fzn_tree_node_t *node;
	fzn_note_meta_t meta;
	struct read_set s;
	fzn_node_records_t past;
	int want, has, wrote;

	if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || !parse_id(w, w_len, id) || fzn_tree_is_root(id)
	    || !fzn_next_word_before_text(&at, &left, &w, &w_len) || left)
		return say(reply, cap, FZN_REPLY_MALFORMED, usage);
	if (is_word(w, w_len, "read"))
		want = 1;
	else if (is_word(w, w_len, "unread"))
		want = 0;
	else
		return say(reply, cap, FZN_REPLY_MALFORMED, usage);
	if (!n->records || !n->records->b || !n->records->id || !n->records->now_ms)
		return say(reply, cap, FZN_REPLY_ERROR, "this host keeps no read state");
	if (!view && !(view = calloc(1u, sizeof(*view))))
		return say(reply, cap, FZN_REPLY_ERROR, "no memory for the mail");
	if (fzn_notes_view_load(&n->store, view) != FZN_NOTES_OK)
		return say(reply, cap, FZN_REPLY_ERROR, "the notes would not read");
	if (!(node = find(n, id, &idx)))
		return refuse(reply, cap, FZN_NOTES_ERR_ABSENT);
	if (!mail_live(n, node, &meta))
		return say(reply, cap, FZN_REPLY_ERROR, "not a mail");
	if (!read_load(n, id, &s))
		return say(reply, cap, FZN_REPLY_ERROR, "the read state would not read");
	has = read_has(&s, id);
	free(s.ids);
	if (has == want)
		return say(reply, cap, FZN_REPLY_OK, "unchanged");
	past = *n->records;
	read_clock = n->records->now_ms;
	read_floor = s.want_named > 0 ? s.want_at + 1u : 0u;
	past.now_ms = read_now;
	{
		char member[MAIL_READ_ID * 2u];

		hex_of(id, MAIL_READ_ID, member);
		wrote = fzn_node_records_list_change(&past, (const uint8_t *)MAIL_READ_LIST, strlen(MAIL_READ_LIST),
		                                     (const uint8_t *)member, sizeof(member), want, NULL, 0u)
		        == FZN_NODE_RECORDS_OK;
	}
	return wrote ? say(reply, cap, FZN_REPLY_OK, NULL)
	             : say(reply, cap, FZN_REPLY_ERROR, "the read state would not write");
}

/* `get mail unread`, sec 1693: how many mail are not read, `ok N`. */
static size_t mail_unread(fzn_node_notes_t *n, const uint8_t *at, size_t left, char *reply, size_t cap)
{
	const uint8_t *w;
	size_t w_len, i, count = 0;
	struct read_set s;
	char detail[24];

	if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || !is_word(w, w_len, "unread") || left)
		return say(reply, cap, FZN_REPLY_MALFORMED, "get mail unread");
	if (!view && !(view = calloc(1u, sizeof(*view))))
		return say(reply, cap, FZN_REPLY_ERROR, "no memory for the mail");
	if (fzn_notes_view_load(&n->store, view) != FZN_NOTES_OK)
		return say(reply, cap, FZN_REPLY_ERROR, "the notes would not read");
	if (!read_load(n, NULL, &s))
		return say(reply, cap, FZN_REPLY_ERROR, "the read state would not read");
	for (i = 0; i < view->count; i++) {
		fzn_note_meta_t meta;

		if (view->mark[i] && mail_live(n, &view->nodes[i], &meta) && !read_has(&s, view->nodes[i].id))
			count++;
	}
	free(s.ids);
	(void)snprintf(detail, sizeof(detail), "%zu", count);
	return say(reply, cap, FZN_REPLY_OK, detail);
}

/* THE MAIL AS `list mail [threads]` ORDERS IT, sec 1662 -- the verb's and
 * the binary `mail`'s (sec 2002) alike: `g->rows` newest first, or in
 * conversations by `g->order` with each one's `g->depth`, and what this
 * user has read in `g->seen`. NULL, or the refusal's words. Released by
 * mail_release. */
struct mail_gathered {
	struct mail_row *rows;
	size_t *order;
	uint8_t *depth;
	size_t count;
	int threads;
	struct read_set seen;
};

static void mail_release(struct mail_gathered *g)
{
	free(g->rows);
	free(g->seen.ids);
	free(g->order);
	free(g->depth);
	memset(g, 0, sizeof(*g));
}

static const char *mail_gather(fzn_node_notes_t *n, int threads, struct mail_gathered *g)
{
	size_t room = 0, i;

	memset(g, 0, sizeof(*g));
	g->threads = threads;
	if (!view && !(view = calloc(1u, sizeof(*view))))
		return "no memory for the mail";
	if (fzn_notes_view_load(&n->store, view) != FZN_NOTES_OK)
		return "the notes would not read";
	if (!read_load(n, NULL, &g->seen))
		return "the read state would not read";
	for (i = 0; i < view->count; i++) {
		const fzn_tree_node_t *node = &view->nodes[i];
		fzn_note_meta_t meta;
		struct mail_row r;

		/* THE META ALONE decides and sorts: no blob is opened for a
		 * row past the page. */
		if (node->content_type != FZN_NOTE_TYPE_MAIL || !view->mark[i]
		    || fzn_notes_purge_pending(&n->store, node->id)
		    || fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK
		    || (meta.flags & FZN_NOTE_FLAG_TRASHED))
			continue;
		r.at_ms = meta.created_at_ms;
		r.at = (uint32_t)i;
		if (g->count == room) {
			size_t more = room ? room * 2u : 64u;
			struct mail_row *grown = realloc(g->rows, more * sizeof(*grown));

			if (!grown) {
				mail_release(g);
				return "no memory for the mail";
			}
			g->rows = grown;
			room = more;
		}
		g->rows[g->count++] = r;
	}
	if (g->count)
		qsort(g->rows, g->count, sizeof(*g->rows), mail_by_date);
	if (threads
	    && (!(g->order = malloc((g->count ? g->count : 1u) * sizeof(*g->order)))
	        || !(g->depth = malloc(g->count ? g->count : 1u)) || !mail_threads(n, g->rows, g->count, g->order, g->depth))) {
		mail_release(g);
		return "no memory for the conversations";
	}
	return NULL;
}

/* THE `i`th MAIL IN ITS ORDER: its node, its date in seconds, its depth,
 * whether read and flagged -- the note pinned, sec 1698 -- its sender in
 * `from` and its subject in `note`'s title. */
static const fzn_tree_node_t *mail_fact(fzn_node_notes_t *n, const struct mail_gathered *g, size_t i, fzn_note_t *note,
                                        uint64_t *date_s, unsigned *depth, int *read, int *flagged, char *from,
                                        size_t from_cap, size_t *from_len)
{
	const size_t r = g->threads ? g->order[i] : i;
	const fzn_tree_node_t *node = &view->nodes[g->rows[r].at];
	fzn_note_meta_t meta;

	memset(&meta, 0, sizeof(meta));
	if (fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK
	    || read_note(n, &n->store, node, &meta, note) != FZN_NOTES_OK)
		memset(note, 0, sizeof(*note));
	mail_sender(note, from, from_cap, from_len);
	*date_s = g->rows[r].at_ms / 1000u;
	*depth = g->threads ? (unsigned)g->depth[i] : 0u;
	*read = read_has(&g->seen, node->id);
	*flagged = (meta.flags & FZN_NOTE_FLAG_PINNED) ? 1 : 0;
	return node;
}

static size_t list_mail(fzn_node_notes_t *n, const uint8_t *at, size_t left, char *reply, size_t cap)
{
	static fzn_note_t note;
	static char detail[FZN_REPLY_MAX], from[1024];
	struct mail_gathered g;
	const size_t limit = fzn_reply_ok_room(cap);
	size_t i, used, index = 0, w_len = 0;
	const uint8_t *w = NULL;
	const char *refused;
	int m, threads = 0;

	/* IN CONVERSATIONS, sec 1662: `list mail threads [INDEX]`. */
	if (fzn_next_word_before_text(&at, &left, &w, &w_len) && is_word(w, w_len, "threads")) {
		threads = 1;
		w_len = 0;
		(void)fzn_next_word_before_text(&at, &left, &w, &w_len);
	}
	if (w_len)
		for (i = 0; i < w_len; i++) {
			if (w[i] < '0' || w[i] > '9' || index > FZN_NOTES_MAX)
				return say(reply, cap, FZN_REPLY_MALFORMED, "list mail [threads] [INDEX]");
			index = (index * 10u) + (size_t)(w[i] - '0');
		}
	if (left)
		return say(reply, cap, FZN_REPLY_MALFORMED, "list mail [threads] [INDEX]");
	refused = mail_gather(n, threads, &g);
	if (refused)
		return say(reply, cap, FZN_REPLY_ERROR, refused);
	if (index > g.count) {
		mail_release(&g);
		return say(reply, cap, FZN_REPLY_MALFORMED, "past the last mail");
	}
	m = snprintf(detail, sizeof(detail), "%zu %zu", g.count, index);
	if (m < 0 || (size_t)m >= limit) {
		mail_release(&g);
		return 0;
	}
	used = (size_t)m;
	for (i = index; i < g.count; i++) {
		const fzn_tree_node_t *node;
		size_t from_len = 0, k, wrote = 0;
		uint64_t date_s = 0;
		unsigned depth = 0;
		int read = 0, flagged = 0;

		node = mail_fact(n, &g, i, &note, &date_s, &depth, &read, &flagged, from, sizeof(from), &from_len);
		/* THE ROW WHOLE OR NOT AT ALL: one cut is the next page's. */
		k = used;
		if (k + 2u + (FZN_TREE_ID_LEN * 2u) + 30u >= limit)
			break;
		detail[k++] = ' ';
		hex_of(node->id, FZN_TREE_ID_LEN, detail + k);
		k += FZN_TREE_ID_LEN * 2u;
		/* READ, sec 1693, and FLAGGED, sec 1698: 1 or 0 each, before the
		 * sender. */
		m = threads ? snprintf(detail + k, limit - k, ",%llu,%u,%d,%d,", (unsigned long long)date_s, depth, read,
		                       flagged)
		            : snprintf(detail + k, limit - k, ",%llu,%d,%d,", (unsigned long long)date_s, read, flagged);
		if (m < 0 || (size_t)m >= limit - k)
			break;
		k += (size_t)m;
		if (escape((const uint8_t *)from, from_len, detail + k, limit - k, &wrote) < from_len
		    || k + wrote + 1u >= limit)
			break;
		k += wrote;
		detail[k++] = ',';
		if (escape(note.title, note.title_len, detail + k, limit - k, &wrote) < note.title_len)
			break;
		used = k + wrote;
	}
	mail_release(&g);
	return answer(reply, cap, FZN_REPLY_OK, detail, used);
}

/* THE MAIL IN BINARY, sec 2002: `list mail [threads]`'s rows from FROM, at
 * most COUNT, after a head saying how many there are, then ok. */
static int binary_mail(fzn_node_notes_t *n, situ_view_t v, fzn_node_notes_put_t put, void *put_ctx)
{
	static uint8_t row[FZN_NODE_NOTES_BINARY_MAX], out[FZN_NODE_NOTES_BINARY_MAX + 8u];
	situ_view_t b;
	static fzn_note_t note;
	static char from[1024];
	struct mail_gathered g;
	const char *refused;
	size_t first, i, end;
	uint32_t row_len = 0, out_len = 0;

	if (fzn_notes_local_message_body_mail_view(v, &b) != SITU_OK)
		return binary_status(put, put_ctx, FZN_STATUS_MALFORMED, "not a mail request");
	refused = mail_gather(n, fzn_notes_local_mail_threads_get(b) != 0u, &g);
	if (refused)
		return binary_status(put, put_ctx, FZN_STATUS_ERROR, refused);
	first = fzn_notes_local_mail_from_get(b);
	if (first > g.count) {
		mail_release(&g);
		return binary_status(put, put_ctx, FZN_STATUS_ERROR, "past the last mail");
	}
	end = g.count - first < fzn_notes_local_mail_count_get(b) ? g.count : first + fzn_notes_local_mail_count_get(b);
	if (fzn_notes_local_mail_head_build(row, sizeof(row), (uint32_t)g.count, &row_len) != SITU_OK
	    || fzn_notes_local_message_build_mail_head(out, sizeof(out), (uint8_t)FZN_CMD_NOTES, row, row_len, &out_len)
	               != SITU_OK
	    || !put(put_ctx, out, out_len)) {
		mail_release(&g);
		return 0;
	}
	for (i = first; i < end; i++) {
		const fzn_tree_node_t *node;
		size_t from_len = 0;
		uint64_t date_s = 0;
		unsigned depth = 0;
		int read = 0, flagged = 0;

		node = mail_fact(n, &g, i, &note, &date_s, &depth, &read, &flagged, from, sizeof(from), &from_len);
		if (from_len > 1023u)
			from_len = 1023u;
		if (fzn_notes_local_mail_row_build(row, sizeof(row), node->id, date_s, (uint8_t)(depth > 255u ? 255u : depth),
		                                   (uint8_t)read, (uint8_t)flagged, (const uint8_t *)from, (uint32_t)from_len,
		                                   note.title, (uint32_t)(note.title_len > 255u ? 255u : note.title_len),
		                                   &row_len) != SITU_OK
		    || fzn_notes_local_message_build_mail_row(out, sizeof(out), (uint8_t)FZN_CMD_NOTES, row, row_len,
		                                              &out_len) != SITU_OK) {
			mail_release(&g);
			return binary_status(put, put_ctx, FZN_STATUS_ERROR, "a mail would not list");
		}
		if (!put(put_ctx, out, out_len)) {
			mail_release(&g);
			return 0;
		}
	}
	mail_release(&g);
	return binary_status(put, put_ctx, FZN_STATUS_OK, NULL);
}

static size_t local_verbs(fzn_node_notes_t *n, fzn_origin_t origin,
                          const fzn_request_t *request, char *reply, size_t reply_cap)
{
	const uint8_t *at, *subject;
	size_t left, subject_len;

	if (!n || !request || !reply || !request->arg)
		return 0;
	at = request->arg;
	left = request->arg_len;
	if (!fzn_next_word_before_text(&at, &left, &subject, &subject_len))
		return 0;
	/* `get notes`: a number that moves with every write the notes could be
	 * in, 0 where none is kept (sec 1006) -- so a view refreshed on a timer
	 * reads a folder of thousands only when something changed. */
	if (is_word(subject, subject_len, "notes")) {
		char stamp[24];

		if (request->parsed != FZN_VERB_GET || left)
			return 0;
		if (origin != FZN_ORIGIN_SAME_USER)
			return say(reply, reply_cap, FZN_REPLY_DENIED,
			           "notes need this node's own user");
		(void)snprintf(stamp, sizeof(stamp), "%llu", (unsigned long long)moved_stamp(n));
		return say(reply, reply_cap, FZN_REPLY_OK, stamp);
	}
	/* `get alarm [AFTER]`, sec 1632: the soonest an event's or a task's
	 * alarm fires strictly after AFTER (seconds since 1970 UTC; now where
	 * absent) -- `ok FIRE ID WHICH`, or `ok none`. A floating time is read
	 * in the host's TZ, UTC where it names none. */
	if (is_word(subject, subject_len, "alarm")) {
		char said[24 + (FZN_TREE_ID_LEN * 2u) + 24];
		uint8_t id[FZN_TREE_ID_LEN];
		const uint8_t *w;
		size_t w_len, which, i, k;
		int64_t after = (int64_t)time(NULL), fire;

		if (request->parsed != FZN_VERB_GET)
			return 0;
		if (origin != FZN_ORIGIN_SAME_USER)
			return say(reply, reply_cap, FZN_REPLY_DENIED, "notes need this node's own user");
		if (fzn_next_word_before_text(&at, &left, &w, &w_len)) {
			if (left || w_len > 18u)
				return say(reply, reply_cap, FZN_REPLY_MALFORMED, "get alarm [AFTER]");
			for (after = 0, i = 0; i < w_len; i++) {
				if (w[i] < '0' || w[i] > '9')
					return say(reply, reply_cap, FZN_REPLY_MALFORMED, "get alarm [AFTER]");
				after = (after * 10) + (w[i] - '0');
			}
		}
		if (!fzn_node_notes_alarm_next(n, after, &fire, id, &which))
			return say(reply, reply_cap, FZN_REPLY_OK, "none");
		k = (size_t)snprintf(said, sizeof(said), "%lld ", (long long)fire);
		for (i = 0; i < FZN_TREE_ID_LEN; i++)
			k += (size_t)snprintf(said + k, sizeof(said) - k, "%02x", id[i]);
		(void)snprintf(said + k, sizeof(said) - k, " %zu", which);
		return say(reply, reply_cap, FZN_REPLY_OK, said);
	}
	if (is_word(subject, subject_len, "import")) {
		if (request->parsed != FZN_VERB_ADD)
			return 0;
		if (origin != FZN_ORIGIN_SAME_USER)
			return say(reply, reply_cap, FZN_REPLY_DENIED,
			           "notes need this node's own user");
		return import(n, at, left, reply, reply_cap);
	}
	if (is_word(subject, subject_len, "mail")) {
		if (request->parsed != FZN_VERB_LIST && request->parsed != FZN_VERB_SET
		    && request->parsed != FZN_VERB_GET)
			return 0;
		if (origin != FZN_ORIGIN_SAME_USER)
			return say(reply, reply_cap, FZN_REPLY_DENIED, "notes need this node's own user");
		if (request->parsed == FZN_VERB_SET)
			return set_mail(n, at, left, reply, reply_cap);
		if (request->parsed == FZN_VERB_GET)
			return mail_unread(n, at, left, reply, reply_cap);
		return list_mail(n, at, left, reply, reply_cap);
	}
	if (is_word(subject, subject_len, "people")) {
		if (request->parsed != FZN_VERB_LIST)
			return 0;
		if (origin != FZN_ORIGIN_SAME_USER)
			return say(reply, reply_cap, FZN_REPLY_DENIED, "notes need this node's own user");
		return list_people(n, at, left, reply, reply_cap);
	}
	if (is_word(subject, subject_len, "tasks")) {
		if (request->parsed != FZN_VERB_LIST)
			return 0;
		if (origin != FZN_ORIGIN_SAME_USER)
			return say(reply, reply_cap, FZN_REPLY_DENIED, "notes need this node's own user");
		return list_tasks(n, at, left, reply, reply_cap);
	}
	if (is_word(subject, subject_len, "agenda")) {
		if (request->parsed != FZN_VERB_LIST)
			return 0;
		if (origin != FZN_ORIGIN_SAME_USER)
			return say(reply, reply_cap, FZN_REPLY_DENIED, "notes need this node's own user");
		return list_agenda(n, at, left, reply, reply_cap);
	}
	if (is_word(subject, subject_len, "sharer")) {
		if (request->parsed != FZN_VERB_LIST)
			return 0;
		if (origin != FZN_ORIGIN_SAME_USER)
			return say(reply, reply_cap, FZN_REPLY_DENIED,
			           "notes need this node's own user");
		return list_sharers(n, at, left, reply, reply_cap);
	}
	if (is_word(subject, subject_len, "shared")) {
		if (request->parsed != FZN_VERB_LIST && request->parsed != FZN_VERB_GET)
			return 0;
		if (origin != FZN_ORIGIN_SAME_USER)
			return say(reply, reply_cap, FZN_REPLY_DENIED,
			           "notes need this node's own user");
		return read_shared(n, request->parsed == FZN_VERB_LIST, at, left, reply, reply_cap);
	}
	if (is_word(subject, subject_len, "share")) {
		if (request->parsed != FZN_VERB_ADD && request->parsed != FZN_VERB_REMOVE
		    && request->parsed != FZN_VERB_LIST)
			return 0;
		if (origin != FZN_ORIGIN_SAME_USER)
			return say(reply, reply_cap, FZN_REPLY_DENIED,
			           "shares need this node's own user");
		if (request->parsed == FZN_VERB_LIST)
			return list_shares(n, at, left, reply, reply_cap);
		return change_share(n, request->parsed == FZN_VERB_ADD, at, left, reply, reply_cap);
	}
	/* `remove text unused`; the shelf's own text verbs fall through. */
	if (is_word(subject, subject_len, "text") && request->parsed == FZN_VERB_REMOVE) {
		if (origin != FZN_ORIGIN_SAME_USER)
			return say(reply, reply_cap, FZN_REPLY_DENIED, "notes need this node's own user");
		return collect_texts(n, at, left, reply, reply_cap);
	}
	if (is_word(subject, subject_len, "history")) {
		if (request->parsed != FZN_VERB_LIST && request->parsed != FZN_VERB_GET)
			return 0;
		if (origin != FZN_ORIGIN_SAME_USER)
			return say(reply, reply_cap, FZN_REPLY_DENIED, "notes need this node's own user");
		return request->parsed == FZN_VERB_LIST ? history_list(n, at, left, reply, reply_cap)
		                                        : history_get(n, at, left, reply, reply_cap);
	}
	if (is_word(subject, subject_len, "item")) {
		if (request->parsed != FZN_VERB_ADD && request->parsed != FZN_VERB_REMOVE)
			return 0;
		if (origin != FZN_ORIGIN_SAME_USER)
			return say(reply, reply_cap, FZN_REPLY_DENIED, "notes need this node's own user");
		return change_item(n, request->parsed == FZN_VERB_ADD, at, left, reply, reply_cap);
	}
	if (is_word(subject, subject_len, "attachment")) {
		if (request->parsed != FZN_VERB_ADD)
			return 0;
		if (origin != FZN_ORIGIN_SAME_USER)
			return say(reply, reply_cap, FZN_REPLY_DENIED, "notes need this node's own user");
		return add_attachment(n, at, left, reply, reply_cap);
	}
	if (!is_word(subject, subject_len, "note") && !is_word(subject, subject_len, "folder")
	    && !is_word(subject, subject_len, "list") && !is_word(subject, subject_len, "person")
	    && !is_word(subject, subject_len, "event") && !is_word(subject, subject_len, "task"))
		return 0;
	if ((is_word(subject, subject_len, "folder") || is_word(subject, subject_len, "list")
	     || is_word(subject, subject_len, "person") || is_word(subject, subject_len, "event")
	     || is_word(subject, subject_len, "task"))
	    && request->parsed != FZN_VERB_ADD)
		return 0;
	if (request->parsed != FZN_VERB_ADD && request->parsed != FZN_VERB_SET
	    && request->parsed != FZN_VERB_LIST && request->parsed != FZN_VERB_GET
	    && request->parsed != FZN_VERB_REMOVE)
		return 0;
	if (origin != FZN_ORIGIN_SAME_USER)
		return say(reply, reply_cap, FZN_REPLY_DENIED, "notes need this node's own user");
	switch (request->parsed) {
	case FZN_VERB_ADD:
		return add(n,
		           is_word(subject, subject_len, "folder")   ? FZN_NOTE_TYPE_FOLDER
		           : is_word(subject, subject_len, "list")   ? FZN_NOTE_TYPE_LIST
		           : is_word(subject, subject_len, "person") ? FZN_NOTE_TYPE_PERSON
		           : is_word(subject, subject_len, "event")  ? FZN_NOTE_TYPE_EVENT
		           : is_word(subject, subject_len, "task")   ? FZN_NOTE_TYPE_TASK
		                                                     : FZN_NOTE_TYPE_NOTE,
		           at, left, reply, reply_cap);
	case FZN_VERB_SET:
	case FZN_VERB_GET: {
		size_t r;

		/* A VERSION NAMED holds for this request alone, sec 1987. */
		chosen_row = 0;
		n->author.row = 0;
		n->author.seen = NULL;
		r = request->parsed == FZN_VERB_SET ? set(n, at, left, reply, reply_cap)
		                                    : get(n, &n->store, at, left, reply, reply_cap);
		chosen_row = 0;
		n->author.row = 0;
		n->author.seen = NULL;
		return r;
	}
	case FZN_VERB_LIST:
		return list(n, &n->store, 0, at, left, reply, reply_cap);
	case FZN_VERB_REMOVE:
		if (is_word(at, left, "trash"))
			return empty_trash(n, reply, reply_cap);
		return say(reply, reply_cap, FZN_REPLY_MALFORMED, "remove note trash");
	default:
		return 0;
	}
}

/* A contact's request, sec 436: answered over the subtrees shared with it
 * and what they reach in this node's view now -- so a note moved out of a
 * shared subtree stops being served, and one moved in starts. */
static uint8_t (*reach)[FZN_TREE_ID_LEN]; /* FZN_NOTES_MAX rows, allocated at the first scope (sec 1826) */

static uint64_t *reach_floor; /* FZN_NOTES_MAX, allocated with `reach` */

static int reach_order(const void *a, const void *b)
{
	return memcmp(reach[*(const uint32_t *)a], reach[*(const uint32_t *)b], FZN_TREE_ID_LEN);
}

/* `reach` IN ORDER, each note's floor staying beside it, sec 942. `room` is as large. */
static void reach_sort(fzn_notes_sync_scope_t *scope, uint8_t (*room)[FZN_TREE_ID_LEN])
{
	/* FZN_NOTES_MAX each, allocated at first use (sec 1826); none, unsorted. */
	static uint32_t *order;
	static uint64_t *floors;
	size_t i;

	if ((!order && !(order = calloc(FZN_NOTES_MAX, sizeof(*order))))
	    || (!floors && !(floors = calloc(FZN_NOTES_MAX, sizeof(*floors)))))
		return;
	for (i = 0; i < scope->count; i++)
		order[i] = (uint32_t)i;
	qsort(order, scope->count, sizeof(order[0]), reach_order);
	for (i = 0; i < scope->count; i++) {
		memcpy(room[i], reach[order[i]], FZN_TREE_ID_LEN);
		floors[i] = reach_floor[order[i]];
	}
	memcpy(reach, room, scope->count * (size_t)FZN_TREE_ID_LEN);
	memcpy(reach_floor, floors, scope->count * sizeof(floors[0]));
	scope->sorted = 1;
}

/* WHERE `id` STANDS in the first `count` of `reach`, in order, or `count`. */
static size_t reach_at(const uint8_t *id, size_t count)
{
	size_t low = 0, high = count;

	while (low < high) {
		size_t mid = low + (high - low) / 2u;

		if (memcmp(reach[mid], id, FZN_TREE_ID_LEN) < 0)
			low = mid + 1u;
		else
			high = mid;
	}
	return low < count && memcmp(reach[low], id, FZN_TREE_ID_LEN) == 0 ? low : count;
}

uint64_t fzn_node_notes_join_floor_ms(uint64_t joined_at_s)
{
	return fzn_node_group_floor_ms(joined_at_s);
}

static uint64_t joined_ms(const fzn_node_notes_t *n, const uint8_t *id, const fzn_group_t *g,
                          const uint8_t *member)
{
	return fzn_node_group_joined_ms(n->store.ops, n->store.hash, id, g, member);
}

/* What the subtrees shared with `sender` reach in the view now, into
 * `reach`, with `view` loaded. A STORE THAT WILL NOT READ REACHES NOTHING
 * rather than refusing: the contact then sees an empty share.
 *
 * A GROUP SHARE THAT DOES NOT CATCH UP A LATER MEMBER, sec 655 -- its own
 * flag, or the group's backfill where it has none -- gives a member who
 * joined after it was made a FLOOR: the notes it reaches are served from
 * that member's joining on. A note another share reaches without one has
 * none; one two floored shares reach has the lower. */
static void shared_scope_work(fzn_node_notes_t *n, const uint8_t *sender, int direct,
                              const uint8_t *only, fzn_notes_sync_scope_t *scope);

/* THE LAST ASKER'S SCOPE KEPT, sec 995, while the notes stamp stands: a
 * scope sorts every note twice to walk a share, and was worked out again
 * for each text asked of it -- the square of a share at the sharer, 84 s
 * of CPU for 5000 texts, where an index of claims (sec 995 too) had been
 * guessed the cost. What it depends on -- the share rows, the groups, the
 * notes -- is in the store the stamp counts; with no stamp, worked out each
 * time as before. `reach` is written here alone. */
static void scope_of(fzn_node_notes_t *n, const uint8_t *sender, int direct, const uint8_t *only,
                     fzn_notes_sync_scope_t *scope)
{
	static uint8_t kept_sender[FZN_PUBKEY_LEN], kept_only[FZN_PUBKEY_LEN];
	static int kept_has_only, kept_direct;
	static fzn_notes_sync_scope_t kept;
	static uint64_t kept_stamp;
	static const fzn_notes_store_t *kept_of;
	static int have;
	uint64_t stamp = n && n->store.stamp ? n->store.stamp(n->store.stamp_ctx) : 0u;

	if (have && sender && n->store.stamp && kept_of == &n->store && stamp == kept_stamp
	    && memcmp(kept_sender, sender, FZN_PUBKEY_LEN) == 0 && kept_direct == direct && kept_has_only == (only != NULL)
	    && (!only || memcmp(kept_only, only, FZN_PUBKEY_LEN) == 0)) {
		*scope = kept;
		return;
	}
	have = 0;
	shared_scope_work(n, sender, direct, only, scope);
	if (sender && n->store.stamp) {
		memcpy(kept_sender, sender, FZN_PUBKEY_LEN);
		kept_direct = direct;
		kept_has_only = only != NULL;
		if (only)
			memcpy(kept_only, only, FZN_PUBKEY_LEN);
		kept = *scope;
		kept_stamp = stamp;
		kept_of = &n->store;
		have = 1;
	}
}

/* WHAT `sender` IS GIVEN. By its own name only while it is a contact, sec 2289: a request
 * comes from a member of a common group as well, and one removed as a contact read on, each
 * note written since. Asked here, so nothing that asks for a scope has to remember to. */
static void shared_scope(fzn_node_notes_t *n, const uint8_t *sender, const uint8_t *only,
                         fzn_notes_sync_scope_t *scope)
{
	scope_of(n, sender, !only && sender && (!n->stands || n->stands(sender)), only, scope);
}

static void shared_scope_work(fzn_node_notes_t *n, const uint8_t *sender, int direct,
                              const uint8_t *only, fzn_notes_sync_scope_t *scope)
{
	/* AS MANY AS ARE SHARED, sec 958: every row read once, the sender's own
	 * and its groups' taken from it, into room grown to the rows. */
	static fzn_notes_share_t *rows;
	static size_t rows_room, seeds_room;
	static uint8_t (*seeds)[FZN_TREE_ID_LEN], (*open_seeds)[FZN_TREE_ID_LEN];
	static uint64_t *seed_floor;
	static fzn_group_held_t in;
	/* FZN_NOTES_MAX rows and 7 MiB, allocated at first use (sec 1826). */
	static uint8_t (*one_reach)[FZN_TREE_ID_LEN];
	static fzn_group_t *held;
	size_t seed_count = 0, n_rows = 0, g, r, i, k, open = 0, more;
	int floored = 0;

	scope->count = 0;
	scope->floor_ms = NULL;
	scope->sorted = 0;
	scope->ids = NULL;
	/* ALLOCATED BEFORE `reach` IS NAMED, so the scope never names nothing. */
	if ((!one_reach && !(one_reach = calloc(FZN_NOTES_MAX, sizeof(*one_reach))))
	    || (!held && !(held = calloc(1, sizeof(*held))))
	    || (!reach && !(reach = calloc(FZN_NOTES_MAX, sizeof(*reach))))
	    || (!reach_floor && !(reach_floor = calloc(FZN_NOTES_MAX, sizeof(*reach_floor)))))
		return;
	scope->ids = (const uint8_t (*)[FZN_TREE_ID_LEN])reach;
	if (!sender || fzn_notes_share_all(&n->store, &rows, &rows_room, &n_rows) != FZN_NOTES_OK
	    || !n_rows)
		return;
	if (n_rows > seeds_room) {
		void *a = realloc(seeds, n_rows * sizeof(*seeds));

		if (a)
			seeds = a;
		a = a ? realloc(open_seeds, n_rows * sizeof(*open_seeds)) : NULL;
		if (a)
			open_seeds = a;
		a = a ? realloc(seed_floor, n_rows * sizeof(*seed_floor)) : NULL;
		if (!a)
			return;
		seed_floor = a;
		seeds_room = n_rows;
	}
	/* ONLY ONE GROUP'S, sec 1401, where `only` names it: the sender's own
	 * rows passed over, and every other group's; and the sender's own of one
	 * who is no contact, sec 2289 (`direct`). */
	for (r = 0; r < n_rows && direct; r++)
		if (memcmp(rows[r].contact, sender, FZN_PUBKEY_LEN) == 0) {
			memcpy(seeds[seed_count], rows[r].subtree, FZN_TREE_ID_LEN);
			seed_floor[seed_count++] = 0;
		}
	/* AND EVERY GROUP'S IT IS IN, sec 471: a group share is one row under
	 * the group's id, so membership is read now, at the request. */
	if (fzn_node_group_ids_shared(n->store.ops, n->self ? n->self() : NULL, sender, &in) == FZN_CONTACT_OK && in.n)
		for (g = 0; g < in.n; g++) {
			uint64_t joined = 0;
			int read = 0;

			if (only && memcmp(in.ids[g], only, FZN_PUBKEY_LEN) != 0)
				continue;
			for (r = 0; r < n_rows && seed_count < seeds_room; r++) {
				int catch_up;

				if (memcmp(rows[r].contact, in.ids[g], FZN_PUBKEY_LEN) != 0)
					continue;
				if (!read) {
					read = 1;
					/* A LOG THAT WILL NOT READ says neither the group's
					 * backfill nor the joining: withheld, sec 804. */
					if (fzn_group_log_get(n->store.ops, in.ids[g], held) == FZN_GROUP_LOG_OK) {
						joined = joined_ms(n, in.ids[g], held, sender);
					} else {
						held->backfill = 0u;
						joined = UINT64_MAX;
					}
				}
				catch_up = rows[r].catch_up == FZN_NOTES_SHARE_CATCH_UP_YES
				           || (rows[r].catch_up == FZN_NOTES_SHARE_CATCH_UP_GROUP
				               && held->backfill);
				memcpy(seeds[seed_count], rows[r].subtree, FZN_TREE_ID_LEN);
				seed_floor[seed_count] = !catch_up && joined > rows[r].shared_at_ms ? joined : 0;
				floored |= seed_floor[seed_count] != 0;
				seed_count++;
			}
		}
	if (!seed_count || fzn_notes_view_load(&n->store, view) != FZN_NOTES_OK)
		return;
	/* THE SEEDS WITH NO FLOOR FIRST, together, their notes floor 0. */
	open = 0;
	for (i = 0; i < seed_count; i++)
		open += seed_floor[i] == 0;
	scope->count = 0;
	if (open) {
		size_t o = 0;

		for (i = 0; i < seed_count; i++)
			if (!seed_floor[i])
				memcpy(open_seeds[o++], seeds[i], FZN_TREE_ID_LEN);
		scope->count = fzn_notes_share_reach(view,
		                                     (const uint8_t (*)[FZN_TREE_ID_LEN])open_seeds, o,
		                                     reach, FZN_NOTES_MAX);
		for (k = 0; k < scope->count; k++)
			reach_floor[k] = 0;
	}
	reach_sort(scope, one_reach);
	if (!floored)
		return;
	for (i = 0; i < seed_count; i++) {
		size_t sorted = scope->count;

		if (!seed_floor[i])
			continue;
		more = fzn_notes_share_reach(view, (const uint8_t (*)[FZN_TREE_ID_LEN])&seeds[i], 1u,
		                             one_reach, FZN_NOTES_MAX);
		for (k = 0; k < more; k++) {
			size_t at = reach_at(one_reach[k], sorted);

			if (at < sorted) {
				if (reach_floor[at] && seed_floor[i] < reach_floor[at])
					reach_floor[at] = seed_floor[i];
			} else if (scope->count < FZN_NOTES_MAX) {
				memcpy(reach[scope->count], one_reach[k], FZN_TREE_ID_LEN);
				reach_floor[scope->count++] = seed_floor[i];
			}
		}
		reach_sort(scope, one_reach);
	}
	scope->floor_ms = reach_floor;
}

uint64_t fzn_node_notes_share_digest(fzn_node_notes_t *n, const uint8_t contact[FZN_PUBKEY_LEN])
{
	fzn_notes_sync_scope_t scope;

	if (!n || !contact)
		return 0;
	memset(&scope, 0, sizeof(scope));
	shared_scope(n, contact, NULL, &scope);
	return scope.count ? fzn_notes_sync_scope_digest(&n->store, &scope) : 0u;
}

/* ---- a list somebody else shares, ticked and added to from here, sec 2195 ----
 *
 * A LIST SHARED WITH THIS USER IS THE SHARER'S, and stays so: nothing here writes in
 * the tree pulled from them. An item ticked or added is asked of the sharer's host,
 * which writes it into its own list, and it comes back as any change of theirs does.
 * Until it has, it is KEPT HERE, a row each, and laid over the list wherever this host
 * reads it, marked FZN_NODE_NOTES_ITEM_WAITING until the sharer has answered -- so what
 * a person does with a phone that reaches nobody is seen, and done later.
 *
 * THE ITEM IS NAMED BY ITS WORDS, its place telling one of two alike: the sharer may
 * have put an item before it, or taken one away, since this host last saw the list.
 *
 * A TICK SAYS WHAT IT SHALL BE and an item added is one where none unticked has its
 * words, so a request that comes twice, its first answer lost, does nothing twice. */

struct fzn_node_notes_asked {
	uint8_t key[FZN_PUBKEY_LEN]; /* the row's */
	uint8_t sharer[FZN_PUBKEY_LEN], id[FZN_TREE_ID_LEN];
	uint8_t what; /* the op's: FZN_RPC_NOTE_ITEM_ADD, _TICK or _UNTICK */
	uint16_t index;
	uint64_t taken_ms; /* when the sharer's host said it has it; 0 before */
	int sent;          /* it may have it, whatever it has answered */
	size_t refused;    /* by how many of the sharer's hosts, one after another */
	uint64_t refused_ms; /* the first refusal of all */
	size_t words_len;
	uint8_t words[];
};

#define ITEM_WORDS_MAX 7900u
#define ITEM_ROW_MAX (FZN_TREE_ID_LEN + 1u + 2u + 2u + ITEM_WORDS_MAX)
/* A ROW KEPT: whose list (the schema's own question for a note), then the request as it
 * is sent, so nothing here is laid out by hand. */
#define ASKED_WHOSE_LEN (2u + FZN_PUBKEY_LEN + FZN_TREE_ID_LEN)
#define ASKED_ROW_MAX (FZN_PERSIST_HEAD_LEN + ASKED_WHOSE_LEN + 2u + ITEM_ROW_MAX)
#define ASKED_REFUSED_MS 86400000u
/* TAKEN AND NOT SEEN in the list after so long, it was done and undone there. */
#define ASKED_TAKEN_MS 60000u
#define ASKED_MAX 4096u

static int item_message(const struct fzn_node_notes_asked *a, uint8_t *out, size_t cap, size_t *len)
{
	static uint8_t row[ITEM_ROW_MAX];
	uint32_t row_len = 0, out_len = 0;

	if (fzn_notes_local_item_build(row, sizeof(row), a->id, a->what, a->index, a->words, (uint32_t)a->words_len, &row_len)
	            != SITU_OK
	    || fzn_notes_local_message_build_item(out, (uint32_t)cap, (uint8_t)FZN_CMD_NOTES, row, row_len, &out_len) != SITU_OK)
		return 0;
	*len = out_len;
	return 1;
}

/* AN ITEM REQUEST READ, from a row here or from a contact: its words where it says them. */
static int item_read(const uint8_t *msg, size_t len, situ_view_t *b)
{
	situ_msg_t m;
	situ_view_t v;

	if (len > UINT32_MAX)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	return fzn_notes_local_message_view(&m, 0u, (uint32_t)len, &v) == SITU_OK
	       && fzn_notes_local_message_validate(v) == SITU_OK && fzn_notes_local_message_op_get(v) == FZN_NOTES_LOCAL_OP_ITEM
	       && fzn_notes_local_message_body_item_view(v, b) == SITU_OK;
}

static int asked_key(const fzn_node_notes_t *n, const uint8_t sharer[FZN_PUBKEY_LEN], const uint8_t id[FZN_TREE_ID_LEN],
                     uint8_t what, const uint8_t *words, size_t words_len, uint8_t key[FZN_PUBKEY_LEN])
{
	static uint8_t in[16u + FZN_PUBKEY_LEN + FZN_TREE_ID_LEN + ITEM_WORDS_MAX];
	static const char LABEL[16] = "fuzznet-asked-v1";

	memcpy(in, LABEL, sizeof(LABEL));
	in[15] = what;
	memcpy(in + 16, sharer, FZN_PUBKEY_LEN);
	memcpy(in + 16 + FZN_PUBKEY_LEN, id, FZN_TREE_ID_LEN);
	memcpy(in + 16 + FZN_PUBKEY_LEN + FZN_TREE_ID_LEN, words, words_len);
	return n->store.hash->hash(n->store.hash->ctx, key, FZN_PUBKEY_LEN, in,
	                           16u + FZN_PUBKEY_LEN + FZN_TREE_ID_LEN + words_len);
}

static struct fzn_node_notes_asked *asked_row(fzn_node_notes_t *n, const uint8_t key[FZN_PUBKEY_LEN], size_t *at)
{
	size_t i;

	for (i = 0; i < n->asked_count; i++)
		if (!memcmp(n->asked[i]->key, key, FZN_PUBKEY_LEN)) {
			if (at)
				*at = i;
			return n->asked[i];
		}
	return NULL;
}

static int asked_hold(fzn_node_notes_t *n, struct fzn_node_notes_asked *a)
{
	struct fzn_node_notes_asked **more;
	size_t at = 0;

	if (asked_row(n, a->key, &at)) {
		free(n->asked[at]);
		n->asked[at] = a;
		return 1;
	}
	more = n->asked_count < ASKED_MAX ? realloc(n->asked, (n->asked_count + 1u) * sizeof(*more)) : NULL;
	if (!more)
		return 0;
	n->asked = more;
	n->asked[n->asked_count++] = a;
	return 1;
}

static void asked_drop(fzn_node_notes_t *n, size_t at)
{
	(void)n->store.ops->remove(n->store.ops->ctx, FZN_PERSIST_NOTE_ASKED, n->asked[at]->key);
	free(n->asked[at]);
	n->asked[at] = n->asked[--n->asked_count];
}

struct asked_keys {
	uint8_t (*key)[FZN_PUBKEY_LEN];
	size_t n;
};

static int asked_key_seen(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN])
{
	struct asked_keys *k = ctx;
	uint8_t(*more)[FZN_PUBKEY_LEN] = k->n < ASKED_MAX ? realloc(k->key, (k->n + 1u) * sizeof(*more)) : NULL;

	if (!more)
		return 0;
	k->key = more;
	memcpy(k->key[k->n++], subject, FZN_PUBKEY_LEN);
	return 1;
}

/* WHAT IS KEPT HERE, read once. */
static void asked_load(fzn_node_notes_t *n)
{
	static uint8_t blob[ASKED_ROW_MAX];
	struct asked_keys keys = { NULL, 0 };
	size_t i;

	if (n->asked_read)
		return;
	n->asked_read = 1;
	(void)fzn_persist_each(n->store.ops, FZN_PERSIST_NOTE_ASKED, asked_key_seen, &keys);
	for (i = 0; i < keys.n; i++) {
		struct fzn_node_notes_asked *a;
		const uint8_t *at = blob + FZN_PERSIST_HEAD_LEN;
		size_t len = 0, words;
		situ_msg_t m;
		situ_view_t v, b;

		if (!n->store.ops->load(n->store.ops->ctx, FZN_PERSIST_NOTE_ASKED, keys.key[i], blob, sizeof(blob), &len)
		    || len < FZN_PERSIST_HEAD_LEN + ASKED_WHOSE_LEN
		    || fzn_persist_head_check(blob, len, len - FZN_PERSIST_HEAD_LEN, FZN_PERSIST_BLOB_NOTE_ASKED) != FZN_PERSIST_OK)
			continue;
		situ_msg_init(&m, blob + FZN_PERSIST_HEAD_LEN, ASKED_WHOSE_LEN);
		if (fzn_notes_local_message_view(&m, 0u, ASKED_WHOSE_LEN, &v) != SITU_OK
		    || fzn_notes_local_message_op_get(v) != FZN_NOTES_LOCAL_OP_NOTE
		    || fzn_notes_local_message_body_note_view(v, &b) != SITU_OK)
			continue;
		at = fzn_notes_local_note_ask_sharer_ptr(b);
		if (!item_read(blob + FZN_PERSIST_HEAD_LEN + ASKED_WHOSE_LEN, len - FZN_PERSIST_HEAD_LEN - ASKED_WHOSE_LEN, &b))
			continue;
		words = fzn_notes_local_item_text_len_get(b);
		a = calloc(1u, sizeof(*a) + words);
		if (!a)
			break;
		memcpy(a->key, keys.key[i], FZN_PUBKEY_LEN);
		memcpy(a->sharer, at, FZN_PUBKEY_LEN);
		memcpy(a->id, fzn_notes_local_item_id_ptr(b), FZN_TREE_ID_LEN);
		a->what = fzn_notes_local_item_what_get(b);
		a->index = fzn_notes_local_item_index_get(b);
		a->words_len = words;
		a->sent = 1;
		if (words)
			memcpy(a->words, fzn_notes_local_item_text_ptr(b), words);
		if (!asked_hold(n, a)) {
			free(a);
			break;
		}
	}
	free(keys.key);
}

static int asked_put(fzn_node_notes_t *n, const uint8_t sharer[FZN_PUBKEY_LEN], const uint8_t id[FZN_TREE_ID_LEN],
                     uint8_t what, size_t index, const uint8_t *words, size_t words_len)
{
	static uint8_t blob[ASKED_ROW_MAX], whose[FZN_PUBKEY_LEN + FZN_TREE_ID_LEN];
	struct fzn_node_notes_asked *a = calloc(1u, sizeof(*a) + words_len);
	uint8_t other[FZN_PUBKEY_LEN];
	uint32_t row_len = 0, whose_len = 0;
	size_t len = 0, at = 0;

	if (!a)
		return 0;
	memcpy(a->sharer, sharer, FZN_PUBKEY_LEN);
	memcpy(a->id, id, FZN_TREE_ID_LEN);
	a->what = what;
	a->index = (uint16_t)(index > 0xffffu ? 0xffffu : index);
	a->words_len = words_len;
	if (words_len)
		memcpy(a->words, words, words_len);
	if (!asked_key(n, sharer, id, what, words, words_len, a->key)
	    || fzn_notes_local_note_ask_build(whose, sizeof(whose), sharer, id, &row_len) != SITU_OK
	    || fzn_notes_local_message_build_note(blob + FZN_PERSIST_HEAD_LEN, ASKED_WHOSE_LEN, (uint8_t)FZN_CMD_NOTES, whose,
	                                          row_len, &whose_len) != SITU_OK
	    || whose_len != ASKED_WHOSE_LEN
	    || !item_message(a, blob + FZN_PERSIST_HEAD_LEN + ASKED_WHOSE_LEN,
	                     sizeof(blob) - FZN_PERSIST_HEAD_LEN - ASKED_WHOSE_LEN, &len)
	    || fzn_persist_head_write(blob, sizeof(blob), ASKED_WHOSE_LEN + len, FZN_PERSIST_BLOB_NOTE_ASKED) != FZN_PERSIST_OK
	    || !n->store.ops->save(n->store.ops->ctx, FZN_PERSIST_NOTE_ASKED, a->key, blob,
	                           FZN_PERSIST_HEAD_LEN + ASKED_WHOSE_LEN + len)) {
		free(a);
		return 0;
	}
	if (!asked_hold(n, a)) {
		(void)n->store.ops->remove(n->store.ops->ctx, FZN_PERSIST_NOTE_ASKED, a->key);
		free(a);
		return 0;
	}
	/* A TICK TAKES AN UNTICK'S PLACE, and the other way. */
	if (what != ITEM_ADD && asked_key(n, sharer, id, what == ITEM_TICK ? ITEM_UNTICK : ITEM_TICK, words, words_len, other)
	    && asked_row(n, other, &at))
		asked_drop(n, at);
	n->asked_fresh = 1;
	return 1;
}

/* THE ITEM CALLED `words` in `len` bytes of items, the nearest to `index`; `only_open`
 * looks for one not ticked. How many there are, and `*at` the one, its flags in `*flags`. */
static size_t item_called(const uint8_t *items, size_t len, const uint8_t *words, size_t words_len, size_t index,
                          int only_open, size_t *at, uint8_t *flags)
{
	size_t cursor = 0, i, found = 0, off = 0;
	fzn_note_item_t item;

	for (i = 0; next_item(items, len, &cursor, &item) == FZN_NOTE_OK; i++) {
		const size_t away = i > index ? i - index : index - i;

		if (item.text_len != words_len || (words_len && memcmp(item.text, words, words_len) != 0)
		    || (only_open && (item.flags & FZN_NOTE_ITEM_FLAG_CHECKED)))
			continue;
		if (!found++ || away < off) {
			off = away;
			*at = i;
			*flags = item.flags;
		}
	}
	return found;
}

/* WHAT IS KEPT HERE LAID OVER the `*len` bytes of items of `sharer`'s list `id`, into a
 * buffer of its own: what the person here has done, and no flag of the sharer's that
 * says it waits. */
static const uint8_t *items_over(fzn_node_notes_t *n, const uint8_t sharer[FZN_PUBKEY_LEN], const uint8_t id[FZN_TREE_ID_LEN],
                                 const uint8_t *items, size_t *len)
{
	static uint8_t over[FZN_NOTE_TEXT_MAX];
	size_t used = 0, cursor = 0, i, k, at = 0;
	fzn_note_item_t item;
	uint8_t flags = 0;

	asked_load(n);
	while (next_item(items, *len, &cursor, &item) == FZN_NOTE_OK)
		if (fzn_note_item_put(over, sizeof(over), &used, item.flags & (uint8_t)~FZN_NODE_NOTES_ITEM_WAITING, item.text,
		                      item.text_len) != FZN_NOTE_OK)
			return items;
	/* ADDED FIRST, so that a tick finds its item. */
	for (i = 0; i < 2u * n->asked_count; i++) {
		const struct fzn_node_notes_asked *a = n->asked[i % n->asked_count];
		const uint8_t waits = a->taken_ms ? 0u : FZN_NODE_NOTES_ITEM_WAITING;

		if ((a->what == ITEM_ADD) != (i < n->asked_count) || memcmp(a->sharer, sharer, FZN_PUBKEY_LEN) != 0
		    || memcmp(a->id, id, FZN_TREE_ID_LEN) != 0)
			continue;
		if (a->what == ITEM_ADD) {
			if (!item_called(over, used, a->words, a->words_len, 0u, 1, &at, &flags))
				(void)fzn_note_item_put(over, sizeof(over), &used, waits, a->words, a->words_len);
			continue;
		}
		if (!item_called(over, used, a->words, a->words_len, a->index, 0, &at, &flags))
			continue;
		/* ITS FLAGS ARE ITS FIRST BYTE. */
		for (cursor = 0, k = 0; k < at; k++)
			(void)next_item(over, used, &cursor, &item);
		over[cursor] = (uint8_t)((a->what == ITEM_TICK ? FZN_NOTE_ITEM_FLAG_CHECKED : 0u) | waits);
	}
	*len = used;
	return over;
}

/* THE LIST `id` ANOTHER SHARES, its sharer in `sharer` and its items in `items_buf` as
 * the sharer has them: 1, 0 for no such list, or -1 where its items are not here yet.
 * With `of`, of that sharer and no other, sec 2440; without, -2 where more than one
 * gives a list by this id: the first answered was believed, so whoever shared a list
 * under another's id took the ticks meant for it. */
static int shared_list(fzn_node_notes_t *n, const uint8_t *of, const uint8_t id[FZN_TREE_ID_LEN],
                       uint8_t sharer[FZN_PUBKEY_LEN], size_t *items_len)
{
	static uint8_t sharers[NOTES_SEARCH_SHARERS][FZN_PUBKEY_LEN];
	static char why[FZN_REPLY_MAX];
	fzn_notes_store_t store;
	size_t count = 0, i, idx = 0;
	fzn_note_t note;
	int found = 0;

	if (of) {
		memcpy(sharer, of, FZN_PUBKEY_LEN);
		found = 1;
	} else if (fzn_notes_received_sharers(n->store.ops, sharers, NOTES_SEARCH_SHARERS, &count) != FZN_NOTES_OK) {
		return 0;
	}
	for (i = 0; i < count; i++)
		if (open_shared(n, sharers[i], &store) && fzn_notes_view_load(&store, view) == FZN_NOTES_OK && find(n, id, &idx)) {
			if (found++)
				return -2;
			memcpy(sharer, sharers[i], FZN_PUBKEY_LEN);
		}
	if (!found || !open_shared(n, sharer, &store))
		return 0;
	/* A STORE THAT WILL NOT LIST THEM just now says nothing of the list: what was asked in it
	 * was let go for that. */
	if (fzn_notes_view_load(&store, view) != FZN_NOTES_OK)
		return -1;
	if (!find(n, id, &idx))
		return 0;
	return open_list(n, &store, id, NULL, &note, items_len, why, sizeof(why)) ? -1 : 1;
}

/* `what` OF ITEM `which`, or TEXT ADDED, where the list `id` is another's: 0 where it is
 * nobody's here, for the caller to go on with. */
static size_t shared_item(fzn_node_notes_t *n, const uint8_t id[FZN_TREE_ID_LEN], uint8_t what, size_t which,
                          const uint8_t *text, size_t text_len, char *reply, size_t cap)
{
	static uint8_t words[ITEM_WORDS_MAX];
	uint8_t sharer[FZN_PUBKEY_LEN], key[FZN_PUBKEY_LEN], flags = 0;
	size_t items_len = 0, len, cursor = 0, i, at = 0, idx = 0;
	const uint8_t *items;
	fzn_note_item_t item = { 0 };
	int found, there = 0;

	if (!item_sharer && (fzn_notes_view_load(&n->store, view) != FZN_NOTES_OK || find(n, id, &idx)))
		return 0;
	found = shared_list(n, item_sharer, id, sharer, &items_len);
	/* NAMED AND NOT THERE is no list of this user's own by the same id. */
	if (!found)
		return item_sharer ? say(reply, cap, FZN_REPLY_ERROR, "no such list of theirs here") : 0u;
	if (found == -2)
		return say(reply, cap, FZN_REPLY_ERROR, "two people here share a list by this id: open the one meant and change it there");
	if (found < 0)
		return say(reply, cap, FZN_REPLY_ERROR, "the items are not here yet");
	if (what != ITEM_ADD && what != ITEM_TICK && what != ITEM_UNTICK)
		return say(reply, cap, FZN_REPLY_ERROR, "somebody else shares this list: its items can be ticked and added to, not changed");
	if (text_len > sizeof(words))
		return say(reply, cap, FZN_REPLY_ERROR, "past what an item asked of another can hold");
	if (what == ITEM_ADD) {
		if (item_called(items_buf, items_len, text, text_len, 0u, 1, &at, &flags))
			return say(reply, cap, FZN_REPLY_OK, NULL);
		return asked_put(n, sharer, id, what, 0u, text, text_len)
		               ? say(reply, cap, FZN_REPLY_OK, NULL)
		               : say(reply, cap, FZN_REPLY_ERROR, "the item could not be kept here");
	}
	len = items_len;
	items = items_over(n, sharer, id, items_buf, &len);
	for (i = 0; next_item(items, len, &cursor, &item) == FZN_NOTE_OK; i++)
		if (i == which) {
			there = 1;
			break;
		}
	if (!there || item.text_len > sizeof(words))
		return say(reply, cap, FZN_REPLY_ERROR, "no such item");
	memcpy(words, item.text, item.text_len);
	/* AS THE SHARER HAS IT, and the other way not yet sent: that is taken back. */
	if (item_called(items_buf, items_len, words, item.text_len, which, 0, &at, &flags)
	    && ((flags & FZN_NOTE_ITEM_FLAG_CHECKED) != 0u) == (what == ITEM_TICK)) {
		size_t row = 0;

		if (asked_key(n, sharer, id, what == ITEM_TICK ? ITEM_UNTICK : ITEM_TICK, words, item.text_len, key)
		    && asked_row(n, key, &row) && !n->asked[row]->sent) {
			asked_drop(n, row);
			return say(reply, cap, FZN_REPLY_OK, NULL);
		}
	}
	return asked_put(n, sharer, id, what, which, words, item.text_len)
	               ? say(reply, cap, FZN_REPLY_OK, NULL)
	               : say(reply, cap, FZN_REPLY_ERROR, "the item could not be kept here");
}

int fzn_node_notes_ask_next(fzn_node_notes_t *n, size_t at, uint8_t key[FZN_PUBKEY_LEN], uint8_t sharer[FZN_PUBKEY_LEN],
                            uint8_t *request, size_t cap, size_t *request_len)
{
	size_t i, k;

	if (!n || !n->store.ops)
		return 0;
	asked_load(n);
	for (i = 0; i < n->asked_count; i++) {
		struct fzn_node_notes_asked *const a = n->asked[i];

		if (a->taken_ms)
			continue;
		/* A TICK OF WHAT WAS ADDED waits for that. */
		for (k = 0; a->what != ITEM_ADD && k < n->asked_count; k++)
			if (n->asked[k]->what == ITEM_ADD && !n->asked[k]->taken_ms && n->asked[k]->words_len == a->words_len
			    && !memcmp(n->asked[k]->sharer, a->sharer, FZN_PUBKEY_LEN)
			    && !memcmp(n->asked[k]->id, a->id, FZN_TREE_ID_LEN) && !memcmp(n->asked[k]->words, a->words, a->words_len))
				break;
		if (a->what != ITEM_ADD && k < n->asked_count)
			continue;
		if (at--)
			continue;
		memcpy(key, a->key, FZN_PUBKEY_LEN);
		memcpy(sharer, a->sharer, FZN_PUBKEY_LEN);
		a->sent = 1;
		return item_message(a, request, cap, request_len);
	}
	return 0;
}

int fzn_node_notes_asked(fzn_node_notes_t *n, const uint8_t key[FZN_PUBKEY_LEN], int taken, size_t hosts)
{
	struct fzn_node_notes_asked *a;
	size_t at = 0;

	if (!n || !asked_row(n, key, &at))
		return 1;
	a = n->asked[at];
	if (taken > 0) {
		a->taken_ms = now(n);
		return 1;
	}
	if (taken < 0) {
		a->refused = 0;
		return 0;
	}
	/* NO IS THE LIST'S ONLY WHERE EVERY HOST SAYS SO: one of the sharer's that has not
	 * heard of the share, or of the item, refuses what the next one takes. One that
	 * never answers is waited for no longer than a day. */
	a->refused++;
	if (!a->refused_ms)
		a->refused_ms = now(n);
	if (a->refused < hosts && now(n) - a->refused_ms < ASKED_REFUSED_MS)
		return 0;
	asked_drop(n, at);
	return 1;
}

size_t fzn_node_notes_asks_settle(fzn_node_notes_t *n)
{
	uint8_t sharer[FZN_PUBKEY_LEN], flags = 0;
	size_t i, items_len = 0, at = 0;

	if (!n || !n->store.ops)
		return 0;
	asked_load(n);
	for (i = n->asked_count; i-- > 0u;) {
		const struct fzn_node_notes_asked *a = n->asked[i];
		const int here = shared_list(n, a->sharer, a->id, sharer, &items_len);
		int done;

		if (here < 0)
			continue;
		if (!here)
			done = 1; /* no more shared, or taken away */
		else if (!a->taken_ms)
			done = 0; /* the sharer's to say, whatever was pulled last */
		else if (a->what == ITEM_ADD)
			done = item_called(items_buf, items_len, a->words, a->words_len, 0u, 0, &at, &flags) != 0u;
		else
			done = item_called(items_buf, items_len, a->words, a->words_len, a->index, 0, &at, &flags)
			               ? ((flags & FZN_NOTE_ITEM_FLAG_CHECKED) != 0u) == (a->what == ITEM_TICK)
			               : 0;
		if (done || (a->taken_ms && now(n) - a->taken_ms > ASKED_TAKEN_MS))
			asked_drop(n, i);
	}
	return n->asked_count;
}

/* A CONTACT'S TICK OR ITEM, in a list this user shares with it: written as this user's
 * own change, so it goes where any does and the version before stays. No more than a
 * hundred a minute of everybody's together, each being a version kept. */
#define ITEMS_A_MINUTE 100u

static size_t take_item(fzn_node_notes_t *n, const uint8_t *sender, const uint8_t *request, size_t request_len,
                        uint8_t *reply, size_t reply_cap)
{
	static char said[FZN_REPLY_MAX];
	fzn_notes_sync_scope_t scope;
	uint8_t id[FZN_TREE_ID_LEN], what, flags = 0;
	const uint8_t *words;
	size_t words_len, at, items_len = 0, which = 0, idx = 0, wrote, cursor = 0;
	const fzn_tree_node_t *node;
	fzn_note_meta_t meta;
	fzn_note_item_t item;
	fzn_note_t note;
	situ_view_t b;

	if (request_len < 2u || request[0] != FZN_CMD_NOTES || request[1] != FZN_NOTES_LOCAL_OP_ITEM)
		return 0;
	if (!item_read(request, request_len, &b))
		return fzn_status_write(reply, reply_cap, FZN_STATUS_MALFORMED, "not an item");
	memcpy(id, fzn_notes_local_item_id_ptr(b), FZN_TREE_ID_LEN);
	what = fzn_notes_local_item_what_get(b);
	words = fzn_notes_local_item_text_ptr(b);
	words_len = fzn_notes_local_item_text_len_get(b);
	if ((what != ITEM_ADD && what != ITEM_TICK && what != ITEM_UNTICK) || !words_len)
		return fzn_status_write(reply, reply_cap, FZN_STATUS_DENIED, "a list shared is ticked and added to, no more");
	memset(&scope, 0, sizeof(scope));
	shared_scope(n, sender, NULL, &scope);
	at = scope.count ? reach_at(id, scope.count) : 0u;
	if (at >= scope.count)
		return fzn_status_write(reply, reply_cap, FZN_STATUS_DENIED, "no list shared here");
	if (fzn_notes_view_load(&n->store, view) != FZN_NOTES_OK || !(node = find(n, id, &idx))
	    || fzn_note_meta_open(node->content_type, node->content, node->content_len, &meta) != FZN_NOTE_OK
	    || (scope.floor_ms && meta.edited_at_ms < scope.floor_ms[at]) || (meta.flags & FZN_NOTE_FLAG_TRASHED))
		return fzn_status_write(reply, reply_cap, FZN_STATUS_DENIED, "no list shared here");
	if (now(n) - n->items_since_ms >= 60000u) {
		n->items_since_ms = now(n);
		n->items_taken = 0;
	}
	if (n->items_taken >= ITEMS_A_MINUTE)
		return fzn_status_write(reply, reply_cap, FZN_STATUS_BUSY, NULL);
	/* IN TWO VERSIONS, changed on two of this user's devices apart, sec 2420: written over
	 * both, a contact's tick let the other's items go from every device. It asks again. */
	if (versions_of(id, 0u, &which) > 1u)
		return fzn_status_write(reply, reply_cap, FZN_STATUS_BUSY, NULL);
	which = 0;
	if (open_list(n, &n->store, id, NULL, &note, &items_len, said, sizeof(said)))
		return fzn_status_write(reply, reply_cap, FZN_STATUS_ERROR, "not a list that can be read here");
	if (what == ITEM_ADD) {
		if (item_called(items_buf, items_len, words, words_len, 0u, 1, &which, &flags))
			return fzn_status_write(reply, reply_cap, FZN_STATUS_OK, NULL);
		for (which = 0; next_item(items_buf, items_len, &cursor, &item) == FZN_NOTE_OK; which++)
			;
		wrote = rewrite_items(n, id, which, 0, 1, 0u, words, words_len, said, sizeof(said));
	} else {
		const uint8_t ticked = what == ITEM_TICK ? FZN_NOTE_ITEM_FLAG_CHECKED : 0u;

		if (!item_called(items_buf, items_len, words, words_len, fzn_notes_local_item_index_get(b), 0, &which, &flags))
			return fzn_status_write(reply, reply_cap, FZN_STATUS_ERROR, "no such item");
		if ((flags & FZN_NOTE_ITEM_FLAG_CHECKED) == ticked)
			return fzn_status_write(reply, reply_cap, FZN_STATUS_OK, NULL);
		wrote = rewrite_items(n, id, which, 0, 1, ticked, NULL, 0u, said, sizeof(said));
	}
	if (wrote < 2u || memcmp(said, "ok", 2u) != 0)
		return fzn_status_write(reply, reply_cap, FZN_STATUS_ERROR, "the list would not change");
	n->items_taken++;
	n->fresh = 1;
	return fzn_status_write(reply, reply_cap, FZN_STATUS_OK, NULL);
}

static size_t answer_shared(fzn_node_notes_t *n, const uint8_t *sender, const uint8_t *request,
                            size_t request_len, uint8_t *reply, size_t reply_cap)
{
	fzn_notes_sync_scope_t scope;

	shared_scope(n, sender, NULL, &scope);
	return fzn_notes_sync_answer_scoped(&n->store, &scope, request, request_len, reply,
	                                    reply_cap);
}

/* ---- the index fed from a stream, sec 519 ---------------------------------- */

static int node_admits(const fzn_node_notes_t *n, const uint8_t key[FZN_PUBKEY_LEN])
{
	size_t i;

	for (i = 0; i < n->admitted_count; i++)
		if (memcmp(n->admitted[i].key, key, FZN_PUBKEY_LEN) == 0)
			return 1;
	return 0;
}

fzn_notes_err_t fzn_node_notes_file(fzn_node_notes_t *n, const uint8_t *record, size_t len,
                                    int *wrote)
{
	fzn_record_t rec;

	if (wrote)
		*wrote = 0;
	if (!n || !record || fzn_record_open(record, len, &rec) != FZN_RECORD_OK
	    || fzn_record_stream(rec) != FZN_NOTE_STREAM || fzn_record_kind(rec) != FZN_NOTE_KIND)
		return FZN_NOTES_ERR_MALFORMED;
	return fzn_notes_put(&n->store, record, len, n->author.policy, n->author.sign, wrote, NULL);
}

fzn_notes_err_t fzn_node_notes_index_stream(fzn_node_notes_t *n, fzn_node_notes_read_fn read,
                                            void *ctx, const uint8_t key[FZN_PUBKEY_LEN],
                                            uint64_t *cursor, uint64_t to,
                                            fzn_node_notes_index_tally_t *tally)
{
	static uint8_t record[FZN_RECORD_MAX_LEN];
	uint64_t seq;

	if (!n || !read || !key || !cursor || !tally)
		return FZN_NOTES_ERR_MALFORMED;
	memset(tally, 0, sizeof(*tally));
	for (seq = *cursor + 1u; seq <= to; seq++) {
		fzn_record_t rec;
		size_t len = 0;
		fzn_notes_err_t err;
		int wrote = 0;

		/* A RECORD THE STORE WILL NOT GIVE is not passed over: the cursor
		 * stays, and the next round asks again. */
		if (!read(ctx, key, seq, record, sizeof(record), &len))
			return FZN_NOTES_ERR_BACKEND;
		if (fzn_record_open(record, len, &rec) != FZN_RECORD_OK
		    || memcmp(fzn_record_issuer(rec), key, FZN_PUBKEY_LEN) != 0
		    || fzn_record_seq(rec) != seq || fzn_record_stream(rec) != FZN_NOTE_STREAM) {
			tally->skipped++;
		} else if (fzn_record_kind(rec) == FZN_NOTE_KIND) {
			err = fzn_notes_put(&n->store, record, len, n->author.policy, n->author.sign, &wrote,
			                    NULL);
			if (err == FZN_NOTES_ERR_DENIED) {
				tally->waiting = 1;
				return FZN_NOTES_OK;
			}
			if (err == FZN_NOTES_OK)
				(*(wrote ? &tally->filed : &tally->held))++;
			else if (err == FZN_NOTES_ERR_PURGED)
				tally->purged++;
			else if (err == FZN_NOTES_ERR_FULL || err == FZN_NOTES_ERR_BACKEND)
				return err;
			else
				tally->skipped++;
		} else if (fzn_record_kind(rec) == FZN_NOTE_PURGE_KIND) {
			/* WHO MAY ASK A NOTE TO GO is who may write one, as for a
			 * PURGE message: a writer this node admits. */
			if (!node_admits(n, key)) {
				tally->waiting = 1;
				return FZN_NOTES_OK;
			}
			if (fzn_record_verify(rec, n->author.sign) != FZN_RECORD_OK) {
				tally->skipped++;
			} else {
				err = fzn_notes_erase_note(&n->store, fzn_record_subject(rec), NULL);
				if (err != FZN_NOTES_OK)
					return err;
				tally->purged++;
			}
		} else {
			tally->skipped++;
		}
		*cursor = seq;
	}
	return FZN_NOTES_OK;
}

/* WHICH CLAIMS NAME A BLOB ROOT, sec 995: a pair a claim whose note has a
 * text, sorted by root, read again only when the notes stamp moves. A
 * request for a text read every claim to find the one naming it, so a
 * sharer serving a tree's texts paid the square of the tree -- 179 s at
 * 5000 notes (sec 945). What a claim names does not depend on who asks, so
 * the index holds no decision: each claim it finds is judged against the
 * asker's scope at the time, and unsharing still stops a text at once. */
struct root_claim {
	uint8_t root[FZN_BLOB_HASH_LEN];
	uint8_t key[FZN_PUBKEY_LEN];
};
static struct root_claim *root_claims;
static size_t n_root_claims, root_claims_room;
static uint64_t root_claims_stamp;
static const fzn_notes_store_t *root_claims_of;
static int root_claims_read;

static int by_root(const void *a, const void *b)
{
	return memcmp(((const struct root_claim *)a)->root, ((const struct root_claim *)b)->root,
	              FZN_BLOB_HASH_LEN);
}

static uint8_t claim_record[FZN_RECORD_MAX_LEN];

/* The index current for `store`: 1, or 0 when it could not be read. */
static int root_claims_fresh(const fzn_notes_store_t *store)
{
	/* GROWN TO THE NOTES THERE ARE (sec 1826): none held, a few hundred bytes. */
	static uint8_t (*claim_keys)[FZN_PUBKEY_LEN];
	static size_t claim_keys_room;
	uint64_t stamp = store->stamp ? store->stamp(store->stamp_ctx) : 0u;
	size_t i, claims = 0;

	/* NO STAMP, NO KEEPING: read again each time, as before. */
	if (root_claims_read && root_claims_of == store && store->stamp && stamp == root_claims_stamp)
		return 1;
	root_claims_read = 0;
	n_root_claims = 0;
	if (fzn_notes_claims_all(store, &claim_keys, &claim_keys_room, &claims) != FZN_NOTES_OK)
		return 0;
	for (i = 0; i < claims; i++) {
		fzn_note_blob_ref_t ref;
		fzn_tree_node_t node;
		fzn_record_t rec;
		size_t len = 0;

		if (fzn_notes_get_key(store, claim_keys[i], claim_record, sizeof(claim_record), &len)
		            != FZN_NOTES_OK
		    || fzn_record_open(claim_record, len, &rec) != FZN_RECORD_OK
		    || fzn_tree_open(rec, &node) != FZN_TREE_OK || !fzn_notes_ref_of(&node, &ref))
			continue;
		if (n_root_claims == root_claims_room) {
			size_t room = root_claims_room ? root_claims_room * 2u : 256u;
			struct root_claim *more = realloc(root_claims, room * sizeof(*more));

			if (!more)
				return 0;
			root_claims = more;
			root_claims_room = room;
		}
		memcpy(root_claims[n_root_claims].root, ref.root, FZN_BLOB_HASH_LEN);
		memcpy(root_claims[n_root_claims].key, claim_keys[i], FZN_PUBKEY_LEN);
		n_root_claims++;
	}
	if (n_root_claims > 1u)
		qsort(root_claims, n_root_claims, sizeof(*root_claims), by_root);
	root_claims_of = store;
	root_claims_stamp = stamp;
	root_claims_read = 1;
	return 1;
}

int fzn_node_notes_shares_blob(fzn_node_notes_t *n, const uint8_t *sender,
                               const uint8_t root[FZN_BLOB_HASH_LEN])
{
	fzn_notes_sync_scope_t scope;
	size_t lo = 0, hi, i;

	if (!n || !sender || !root)
		return 0;
	shared_scope(n, sender, NULL, &scope);
	if (!root_claims_fresh(&n->store))
		return 0;
	hi = n_root_claims;
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2u;

		if (memcmp(root_claims[mid].root, root, FZN_BLOB_HASH_LEN) < 0)
			lo = mid + 1u;
		else
			hi = mid;
	}
	/* EVERY CLAIM NAMING IT, whoever wrote it: what is served of a note is
	 * every writer's record of it, so its texts are too -- each record judged
	 * as the sync server judges it, so a floor (sec 655) keeps an older
	 * version's text as it keeps the version. */
	for (i = lo; i < n_root_claims && memcmp(root_claims[i].root, root, FZN_BLOB_HASH_LEN) == 0;
	     i++) {
		fzn_record_t rec;
		size_t len = 0;

		if (fzn_notes_get_key(&n->store, root_claims[i].key, claim_record,
		                      sizeof(claim_record), &len) == FZN_NOTES_OK
		    && fzn_record_open(claim_record, len, &rec) == FZN_RECORD_OK
		    && fzn_notes_sync_scope_admits(&scope, rec))
			return 1;
	}
	return 0;
}

/* THE FILES ATTACHMENTS NAME, sec 1000: a pair an attachment, its file's
 * root and its claim key, sorted by root and read again when the notes stamp
 * moves -- as `root_claims` is for the notes' own texts (sec 995). */
static struct root_claim *attached;
static size_t n_attached, attached_room;
static uint64_t attached_stamp;
static const fzn_notes_store_t *attached_of;
static int attached_read;

/* ONE MORE FILE a note names, its claim key beside it. 0 for no memory. */
static int attached_add(const uint8_t root[FZN_BLOB_HASH_LEN], const uint8_t key[FZN_PUBKEY_LEN])
{
	if (n_attached == attached_room) {
		size_t room = attached_room ? attached_room * 2u : 64u;
		struct root_claim *more = realloc(attached, room * sizeof(*more));

		if (!more)
			return 0;
		attached = more;
		attached_room = room;
	}
	memcpy(attached[n_attached].root, root, FZN_BLOB_HASH_LEN);
	memcpy(attached[n_attached].key, key, FZN_PUBKEY_LEN);
	n_attached++;
	return 1;
}

/* A MAIL's PART, sec 1640: named by its file's reference in hex. */
struct part_names {
	const uint8_t *key;
	int failed;
};

static void attached_part(void *ctx, const char *name, size_t name_len)
{
	struct part_names *p = ctx;
	uint8_t ref[FZN_NOTE_BLOB_REF_LEN];
	size_t i;

	if (name_len != 2u * FZN_NOTE_BLOB_REF_LEN)
		return;
	for (i = 0; i < FZN_NOTE_BLOB_REF_LEN; i++) {
		const int hi = fzn_hex_digit_lower(name[2u * i]), lo = fzn_hex_digit_lower(name[2u * i + 1u]);

		if (hi < 0 || lo < 0)
			return;
		ref[i] = (uint8_t)((hi << 4) | lo);
	}
	if (!attached_add(ref, p->key))
		p->failed = 1;
}

static int attached_fresh(fzn_node_notes_t *n)
{
	/* GROWN TO THE NOTES THERE ARE (sec 1826): none held, a few hundred bytes. */
	static uint8_t (*keys)[FZN_PUBKEY_LEN];
	static size_t keys_room;
	const fzn_notes_store_t *store = &n->store;
	uint64_t stamp = store->stamp ? store->stamp(store->stamp_ctx) : 0u;
	size_t i, claims = 0;

	if (attached_read && attached_of == store && store->stamp && stamp == attached_stamp)
		return 1;
	attached_read = 0;
	n_attached = 0;
	if (fzn_notes_claims_all(store, &keys, &keys_room, &claims) != FZN_NOTES_OK)
		return 0;
	for (i = 0; i < claims; i++) {
		fzn_tree_node_t node;
		fzn_record_t rec;
		fzn_note_meta_t meta;
		fzn_note_t note;
		size_t len = 0;

		if (fzn_notes_get_key(store, keys[i], claim_record, sizeof(claim_record), &len)
		            != FZN_NOTES_OK
		    || fzn_record_open(claim_record, len, &rec) != FZN_RECORD_OK
		    || fzn_tree_open(rec, &node) != FZN_TREE_OK
		    || (node.content_type != FZN_NOTE_TYPE_ATTACHMENT && node.content_type != FZN_NOTE_TYPE_MAIL)
		    || read_note(n, store, &node, &meta, &note) != FZN_NOTES_OK)
			continue;
		/* AND A MAIL's PARTS, sec 1640: shared with the mail, so whoever
		 * may read it may fetch them. */
		if (node.content_type == FZN_NOTE_TYPE_MAIL) {
			struct part_names p = { keys[i], 0 };

			(void)fzn_mail_parts_each(note.text, note.text_len, attached_part, &p);
			if (p.failed)
				return 0;
			continue;
		}
		if (note.text_len != FZN_NOTE_BLOB_REF_LEN)
			continue;
		if (!attached_add(note.text, keys[i]))
			return 0;
	}
	if (n_attached > 1u)
		qsort(attached, n_attached, sizeof(*attached), by_root);
	attached_of = store;
	attached_stamp = stamp;
	attached_read = 1;
	return 1;
}

/* The first of the index's pairs for `root`, or n_attached. */
static size_t attached_first(const uint8_t root[FZN_BLOB_HASH_LEN])
{
	size_t lo = 0, hi = n_attached;

	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2u;

		if (memcmp(attached[mid].root, root, FZN_BLOB_HASH_LEN) < 0)
			lo = mid + 1u;
		else
			hi = mid;
	}
	return lo;
}

int fzn_node_notes_names_file(fzn_node_notes_t *n, const uint8_t root[FZN_BLOB_HASH_LEN],
                              const uint8_t *except)
{
	size_t i;

	if (!n || !root)
		return 0;
	/* NOT READ, KEPT: a file is never let go on a guess. */
	if (!attached_fresh(n))
		return 1;
	for (i = attached_first(root); i < n_attached && !memcmp(attached[i].root, root, FZN_BLOB_HASH_LEN);
	     i++) {
		fzn_record_t rec;
		fzn_tree_node_t node;
		size_t len = 0;

		if (!except)
			return 1;
		if (fzn_notes_get_key(&n->store, attached[i].key, claim_record, sizeof(claim_record), &len)
		            != FZN_NOTES_OK
		    || fzn_record_open(claim_record, len, &rec) != FZN_RECORD_OK
		    || fzn_tree_open(rec, &node) != FZN_TREE_OK
		    || memcmp(node.id, except, FZN_TREE_ID_LEN) != 0)
			return 1;
	}
	return 0;
}

int fzn_node_notes_shares_file(fzn_node_notes_t *n, const uint8_t *sender,
                               const uint8_t root[FZN_BLOB_HASH_LEN])
{
	fzn_notes_sync_scope_t scope;
	size_t lo, i;

	if (!n || !sender || !root || !attached_fresh(n))
		return 0;
	lo = attached_first(root);
	if (lo == n_attached || memcmp(attached[lo].root, root, FZN_BLOB_HASH_LEN) != 0)
		return 0;
	shared_scope(n, sender, NULL, &scope);
	for (i = lo; i < n_attached && memcmp(attached[i].root, root, FZN_BLOB_HASH_LEN) == 0; i++) {
		fzn_record_t rec;
		size_t len = 0;

		if (fzn_notes_get_key(&n->store, attached[i].key, claim_record, sizeof(claim_record),
		                      &len) == FZN_NOTES_OK
		    && fzn_record_open(claim_record, len, &rec) == FZN_RECORD_OK
		    && fzn_notes_sync_scope_admits(&scope, rec))
			return 1;
	}
	return 0;
}

size_t fzn_node_notes_remote(void *ctx, const uint8_t *sender, int shared,
                             const uint8_t *request, size_t request_len, uint8_t *reply,
                             size_t reply_cap)
{
	fzn_node_notes_t *n = (fzn_node_notes_t *)ctx;

	if (!n)
		return 0;
	if (shared) {
		const size_t taken = take_item(n, sender, request, request_len, reply, reply_cap);

		return taken ? taken : answer_shared(n, sender, request, request_len, reply, reply_cap);
	}
	/* A MEMBER'S PUSHED TEXT, sec 448: taken from a sender this node
	 * admits. A contact's requests never reach here. */
	{
		size_t taken = take_text(n, sender, request, request_len, reply, reply_cap);

		if (taken)
			return taken;
	}
	/* ONLY THE PURGE CONVERSATION, sec 519, AND WRAP KEYS, sec 520: a
	 * member's notes come in the journal now, so its INDEX and RECORDS go
	 * unanswered, and PUSH is retired. */
	if (request_len < 2u || request[0] != FZN_CMD_NOTES
	    || (request[1] != FZN_NOTES_SYNC_PURGE && request[1] != FZN_NOTES_SYNC_PURGE_ACK
	        && request[1] != FZN_NOTES_SYNC_PURGES_QUERY
	        && request[1] != FZN_NOTES_SYNC_WRAPS_QUERY
	        && request[1] != FZN_NOTES_SYNC_LACKS_QUERY && request[1] != FZN_NOTES_SYNC_GIVE))
		return 0;
	return fzn_notes_sync_answer(&n->store, n->author.policy, sender, now(n), request,
	                             request_len, reply, reply_cap);
}
