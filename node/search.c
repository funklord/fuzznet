/* This node's stores for the one search, and `list search`: sec 1287 step 1. */
#include "search.h"

#include "messages.h"
#include "groups.h"
#include "../contact/contact.h"
#include "../messages/attachment.h"
#include "../messages/names.h"
#include "../messages/reply.h"
#include "../sticker/pack.h"
#include "../local/escape.h"
#include "../wire/bytes.h"
#include "../hex/hex.h"
#include "scratch.h"
#include "word.h"
#include "../search/filter.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* A GROUP'S ROOM, allocated at its function's first call and kept (sec
 * 1826): fzn_group_t is 7 MiB. NULL when there is no memory, which the caller
 * refuses. */
static inline fzn_group_t *group_room(fzn_group_t **room)
{
	/* GIVEN BACK when idle (sec 1828): each caller loads it before reading. */
	return fzn_scratch((void **)room, sizeof(**room));
}

/* THE MOST A PAGE OF ROWS TAKES, every hit at its longest. */
#define FZND_SEARCH_ROWS_MAX (FZN_SEARCH_K_MAX * (FZN_SEARCH_STORE_NAME_MAX + 2u * FZN_SEARCH_KEY_MAX + 48u + 3u * FZN_SEARCH_SNIPPET_MAX))

/* ---- lines ---------------------------------------------------------------- */

/* WHAT OF A LINE IS SEARCHED: its words -- a reply's own, not the line it
 * names; a file by its name; a sticker by its description -- and nothing of
 * a reaction or a shell. 1 with `*text`, `*len`, or 0. */
static int line_words(const fzn_message_t *p, const char **text, size_t *len)
{
	static fzn_attachment_t file;
	static fzn_sticker_ref_t sticker;
	fzn_message_names_t names;
	uint8_t id[FZN_MESSAGE_ID_LEN], root[32];
	size_t at = 0, n = 0;
	uint32_t fade = 0, choices = 0;
	fzn_message_poll_t poll;

	if (!p->readable || !p->text_len || fzn_message_fade_parse(p->text, p->text_len, &fade)
	    || fzn_message_reaction_parse(p->text, p->text_len, id, &at, &n)
	    || fzn_message_vote_parse(p->text, p->text_len, id, &choices) || fzn_message_poll_end_parse(p->text, p->text_len, id)
	    || fzn_message_pin_parse(p->text, p->text_len, id))
		return 0;
	/* A POLL BY ITS QUESTION AND WHAT MAY BE ANSWERED, sec 2272. */
	if (fzn_message_poll_parse(p->text, p->text_len, &poll)) {
		*text = poll.question;
		*len = p->text_len - (size_t)(poll.question - p->text);
		return 1;
	}
	/* SOMEBODY INTRODUCED, by the name. */
	if (fzn_message_person_parse(p->text, p->text_len, root, text, len))
		return 1;
	/* AN EDIT'S NEW WORDS too, sec 1783, so a line is found by what it was
	 * changed to as well as what it first said. */
	if (!fzn_message_reply_parse(p->text, p->text_len, id, &at)
	    && !fzn_message_edit_parse(p->text, p->text_len, id, &at))
		at = 0;
	/* A FILE ANSWERING A LINE by its name too (sec 2144): it was searched as
	 * the reference it is sent as. */
	if (fzn_attachment_parse(p->text + at, p->text_len - at, &file)) {
		const char *own = p->text + at;
		const size_t own_len = p->text_len - at, words_at = fzn_message_caption_at(own, own_len);
		const size_t name_end = words_at < own_len ? words_at - 1u : own_len;

		/* AND BY THE WORDS IT CAME WITH, sec 2290: the two stand together in the line, the
		 * name last in the reference, and the keys of whom they name after them. */
		(void)fzn_message_names_parse(own, own_len, &names);
		*text = own + name_end - file.name_len;
		*len = names.words_len - (name_end - file.name_len);
		return 1;
	}
	if (fzn_sticker_ref_parse(p->text + at, p->text_len - at, &sticker)) {
		*text = sticker.text_len ? sticker.text : sticker.description;
		*len = sticker.text_len ? sticker.text_len : sticker.description_len;
		return *len != 0u;
	}
	/* WHOM IT NAMES by the words its writer put, never by the keys after them
	 * (sec 2156), which would be found by any run of hex. */
	(void)fzn_message_names_parse(p->text + at, p->text_len - at, &names);
	*text = p->text + at;
	*len = names.words_len;
	return 1;
}

/* `voice-12s.opus`, what a voice message's file is called (sec 1768). */
static int voice_named(const char *name, size_t len)
{
	size_t i;

	if (len < 13u || len > 16u || memcmp(name, "voice-", 6u) != 0 || memcmp(name + len - 6u, "s.opus", 6u) != 0)
		return 0;
	for (i = 6u; i < len - 6u; i++)
		if (name[i] < '0' || name[i] > '9')
			return 0;
	return 1;
}

/* WHAT A LINE HOLDS, sec 2144, the facet a conversation's pictures or links are
 * listed by: `picture`, `video`, `voice`, `file` -- by its file's name, all a
 * receiver has of one not fetched -- `sticker`, or `link` for words with a web
 * address in them. NULL for words alone. `text` is its words, a reply's or an
 * edit's own. */
static const char *line_holds(const char *text, size_t len)
{
	static fzn_attachment_t file;
	static fzn_sticker_ref_t sticker;
	size_t i, k;

	if (fzn_attachment_parse(text, len, &file)) {
		const char *kind = fzn_attachment_kind(file.name, file.name_len);

		return voice_named(file.name, file.name_len)      ? "voice"
		       : kind && strncmp(kind, "image/", 6u) == 0 ? "picture"
		       : kind && strncmp(kind, "video/", 6u) == 0 ? "video"
		                                                  : "file";
	}
	if (fzn_sticker_ref_parse(text, len, &sticker))
		return "sticker";
	for (i = 0; i + 8u < len; i++) {
		static const char SCHEME[] = "https://";
		size_t at = i;

		for (k = 0; k < sizeof(SCHEME) - 1u; k++) {
			/* `http://` too: the s may be missing. */
			if (SCHEME[k] == 's' && (text[at] | 0x20) != 's')
				continue;
			if ((SCHEME[k] >= 'a' ? text[at] | 0x20 : text[at]) != SCHEME[k])
				break;
			at++;
		}
		if (k == sizeof(SCHEME) - 1u && at < len && (unsigned char)text[at] > ' ')
			return "link";
	}
	return NULL;
}

/* WHAT A CONTACT ASKING MAY BE ANSWERED OF A CONVERSATION, sec 1287 step
 * 4: of its own with this user, everything; of a group's, as a member, the
 * lines from its joining on -- every line where the group backfills (sec
 * 905), as a later member is given the history -- and of any other,
 * nothing. Kept for the conversation last asked about, since a walk meets
 * one conversation's lines together. */
struct reach {
	uint8_t key[FZN_PUBKEY_LEN];
	int known, open;
	uint64_t floor_ms;
};

static void reach_of(fzn_node_messages_t *nm, const uint8_t *asker, const uint8_t *conversation, int is_group,
                     struct reach *r)
{
	static fzn_group_t *g_room; /* 7 MiB, allocated at first use (sec 1826) */
	fzn_group_t *const g = group_room(&g_room);
	if (!g)
		return;

	if (r->known && memcmp(r->key, conversation, FZN_PUBKEY_LEN) == 0)
		return;
	memcpy(r->key, conversation, FZN_PUBKEY_LEN);
	r->known = 1;
	r->open = 0;
	r->floor_ms = 0;
	if (!is_group) {
		r->open = memcmp(conversation, asker, FZN_PUBKEY_LEN) == 0;
		return;
	}
	/* A LOG THAT WILL NOT READ, or a joining this host cannot see, answers
	 * nothing: withheld, as sec 804 withholds a share. */
	if (!nm->m.hash || fzn_group_log_get(nm->m.store, conversation, g) != FZN_GROUP_LOG_OK
	    || !fzn_group_is_member(g, asker))
		return;
	r->floor_ms = g->backfill ? 0u : fzn_node_group_joined_ms(nm->m.store, nm->m.hash, conversation, g, asker);
	r->open = r->floor_ms != UINT64_MAX;
}

/* WHAT A WALK OF LINES CARRIES from line to line: the store, the query, who
 * asks and what it may read, and the conversation last met, whether a
 * group's. */
struct lines_walk {
	const fzn_node_search_t *ns;
	const fzn_search_query_t *q;
	const uint8_t *asker;
	fzn_search_emit_t emit;
	void *emit_ctx;
	struct reach r;
	uint8_t last[FZN_PUBKEY_LEN];
	int last_known, last_group;
	size_t looked;
	/* The line met is one of those kept, read from what is kept of it (sec 2185). */
	int from_kept;
};

/* WHETHER THIS USER KEEPS THE LINE, sec 2185: its own mark on it, said of no line to
 * anybody else who asks. */
static int line_kept(const struct lines_walk *w, const fzn_message_t *p)
{
	fzn_message_slip_t k;
	uint8_t edited[FZN_MESSAGE_ID_LEN];
	size_t at;

	/* A CHANGE OF IT FOUND is its line, as below. */
	return !w->asker
	       && (w->from_kept
	           || fzn_messages_slip_get(&w->ns->messages->m, FZN_MESSAGE_SLIP_KEPT, p->contact, p->direction,
	                                    fzn_message_edit_parse(p->text, p->text_len, edited, &at) ? edited : p->id, &k, NULL));
}

/* ONE LINE MET: scored, and emitted where the asker reads it. 1 to go on, 0
 * when the engine wants no more. */
static int line_hit(struct lines_walk *w, const fzn_message_t *p)
{
	fzn_node_messages_t *nm = w->ns->messages;
	const fzn_search_query_t *q = w->q;
	const uint8_t *user = w->ns->user ? *w->ns->user : NULL;
	char group_name[FZN_CONTACT_NAME_MAX + 1u];
	uint8_t shared[FZN_MESSAGE_ID_LEN];
	size_t group_len = 0;
	fzn_search_hit_t h;
	const char *text;
	size_t len;
	unsigned s;
	int is_group;

	w->looked++;
	/* A LISTING, sec 2144: every line the filter keeps, scored alike. */
	if (!line_words(p, &text, &len) || !(s = q->words.n ? fzn_search_score(&q->words, text, len) : 1u))
		return 1;
	/* WHETHER A GROUP'S, asked once a conversation as a walk meets them. */
	if (!w->last_known || memcmp(w->last, p->contact, FZN_PUBKEY_LEN) != 0) {
		memcpy(w->last, p->contact, FZN_PUBKEY_LEN);
		w->last_known = 1;
		w->last_group = fzn_node_group_name(nm->m.store, p->contact, group_name, &group_len) == FZN_CONTACT_OK;
	}
	is_group = w->last_group;
	/* NOT WHAT SOMEBODY BLOCKED WROTE, sec 2297, in this user's own search. Who else asks is not
	 * told by it that they are. */
	if (!w->asker && is_group && p->direction == FZN_MESSAGE_IN && nm->m.unheard && nm->m.unheard(nm->m.unheard_ctx, p->contact, p->id))
		return 1;
	if (w->asker) {
		reach_of(nm, w->asker, p->contact, is_group, &w->r);
		if (!w->r.open || p->stime < w->r.floor_ms)
			return 1;
	}
	memset(&h, 0, sizeof(h));
	memcpy(h.store, "lines", 6u);
	memcpy(h.key, p->contact, FZN_PUBKEY_LEN);
	/* A CONTACT'S CONVERSATION BY BOTH ITS ENDS, sec 1294: each user
	 * keeps it under the other's key, so the line a contact's host
	 * finds was another item here until keyed alike. */
	if (!is_group && user) {
		size_t b;

		for (b = 0; b < FZN_PUBKEY_LEN; b++)
			h.key[b] ^= user[b];
	}
	/* AN EDIT FOUND IS ITS LINE, sec 1783: an edit is never shown as
	 * a line of its own, so its hit under its own id opened the
	 * conversation on "That line is no longer in this
	 * conversation" (fuzzypickles' walk, 20261224T0251Z). Keyed by
	 * the line it changes -- which names it by the id its
	 * conversation lists -- it is one item with that line, its
	 * better hit kept. */
	{
		uint8_t edited[FZN_MESSAGE_ID_LEN];
		size_t edit_at;

		memcpy(h.key + FZN_PUBKEY_LEN,
		       fzn_message_edit_parse(p->text, p->text_len, edited, &edit_at)
		               ? edited
		               : fzn_node_messages_shared_id(nm, p, is_group, shared),
		       FZN_MESSAGE_ID_LEN);
	}
	h.key_len = FZN_PUBKEY_LEN + FZN_MESSAGE_ID_LEN;
	h.score = s;
	h.time_ms = p->stime;
	fzn_search_snippet(q, text, len, &h);
	/* ITS FACETS, sec 1319, each the same on every host that holds
	 * the line, as its score is: the conversation as both ends key
	 * it (the hit key's head), who wrote it -- the writer's root
	 * key, this user for its own lines, the contact for a contact's;
	 * a group member's is not known here and left off -- and whether
	 * a group's or a contact's. Not "in" or "out": that is the
	 * holder's view, and turns over between the two ends. */
	{
		char hex[2u * FZN_PUBKEY_LEN];
		const uint8_t *writer = p->direction == FZN_MESSAGE_OUT ? user : (is_group ? NULL : p->contact);
		size_t b;

		for (b = 0; b < FZN_PUBKEY_LEN; b++)
			fzn_hex_byte(h.key[b], hex + 2u * b);
		(void)fzn_search_facet_add(&h, "conversation", hex, sizeof(hex));
		if (writer) {
			for (b = 0; b < FZN_PUBKEY_LEN; b++)
				fzn_hex_byte(writer[b], hex + 2u * b);
			(void)fzn_search_facet_add(&h, "from", hex, sizeof(hex));
		}
		(void)fzn_search_facet_add(&h, "with", is_group ? "group" : "contact", is_group ? 5u : 7u);
		if (line_kept(w, p))
			(void)fzn_search_facet_add(&h, "mark", "kept", 4u);
		{
			/* WHAT IT HOLDS, sec 2144: of its own text, past a reply's or an
			 * edit's mark, which a file's reference may follow. */
			uint8_t of[FZN_MESSAGE_ID_LEN];
			size_t at = 0;
			const char *holds;

			if (!fzn_message_reply_parse(p->text, p->text_len, of, &at)
			    && !fzn_message_edit_parse(p->text, p->text_len, of, &at))
				at = 0;
			holds = line_holds(p->text + at, p->text_len - at);
			if (holds)
				(void)fzn_search_facet_add(&h, "holds", holds, strlen(holds));
		}
	}
	return w->emit(w->emit_ctx, &h);
}

/* ONE CONVERSATION'S LINES WHOLE, or everyone's for NULL, newest first, a
 * page at a time from where the last ended (sec 2006): 1 done, 0 when a
 * page would not read, -1 when the engine wants no more. */
static int walk_lines(struct lines_walk *w, const uint8_t *key)
{
	static fzn_message_t page[FZN_MESSAGES_PAGE_MAX];
	fzn_messages_place_t place;
	size_t got = 0, i;
	int more = 1;

	memset(&place, 0, sizeof(place));
	while (more) {
		if (fzn_messages_page_after(&w->ns->messages->m, key, &place, page, FZN_MESSAGES_PAGE_MAX, &got, &more)
		    != FZN_MESSAGES_OK)
			return 0;
		for (i = 0; i < got; i++)
			if (!line_hit(w, &page[i]))
				return -1;
		if (!got)
			break;
	}
	return 1;
}

/* THE ONE CONVERSATION A FILTER ASKS FOR, sec 2143: `where conversation=KEY`,
 * KEY as a hit's -- a group's id, or this user's root XOR the contact's -- into
 * `key` as its lines are kept here. 1, or 0 where the filter asks for none, or
 * for any of several: every line is then looked at, and the filter chooses. */
static int conversation_asked(const fzn_node_search_t *ns, const fzn_search_query_t *q, uint8_t key[FZN_PUBKEY_LEN])
{
	fzn_search_filter_named_t f;
	const uint8_t *user = ns->user ? *ns->user : NULL;
	char name[FZN_CONTACT_NAME_MAX + 1u];
	size_t i, b, len = 0;

	fzn_search_filter_named_read(&f, q->filter, q->filter_len);
	if (!f.any)
		return 0;
	for (i = 0; i < f.expr.pos_count; i++) {
		const fzn_facet_term_t *t = &f.expr.pos[i];

		if (t->kind != FZN_FACET_PREFIX || t->node.dim_len != 12u || memcmp(t->node.dim, "conversation", 12u) != 0
		    || t->node.id_len != 2u * FZN_PUBKEY_LEN)
			continue;
		for (b = 0; b < FZN_PUBKEY_LEN; b++) {
			const int high = fzn_hex_digit_lower(t->node.id[2u * b]), low = fzn_hex_digit_lower(t->node.id[2u * b + 1u]);

			if (high < 0 || low < 0)
				break;
			key[b] = (uint8_t)(high << 4 | low);
		}
		/* NO KEY AT ALL: no hit is at it, and the walk finds that out. */
		if (b != FZN_PUBKEY_LEN)
			continue;
		if (user && fzn_node_group_name(ns->messages->m.store, key, name, &len) != FZN_CONTACT_OK)
			for (b = 0; b < FZN_PUBKEY_LEN; b++)
				key[b] ^= user[b];
		return 1;
	}
	return 0;
}

/* THE LINES KEPT, sec 2185, from what is kept of them: with `all`, every one; else those
 * the conversations no longer hold, which a walk of the lines has not met. 1 to go on. */
static int walk_kept(struct lines_walk *w, const uint8_t *key, int all)
{
	static fzn_message_t p;
	fzn_node_messages_t *nm = w->ns->messages;
	const fzn_message_slip_t *k;
	fzn_message_slip_t one;
	uint64_t stime;
	size_t n = 0, i;
	int more = 1;

	k = fzn_messages_slip_list(&nm->m, FZN_MESSAGE_SLIP_KEPT, &n);
	w->from_kept = 1;
	for (i = 0; i < n && more; i++) {
		int readable = 0;
		uint8_t device[FZN_PUBKEY_LEN];

		if (!k[i].opened || (key && memcmp(k[i].contact, key, FZN_PUBKEY_LEN) != 0))
			continue;
		if (!all && fzn_messages_line_stime(&nm->m, k[i].contact, k[i].direction, k[i].id, &stime)
		    && !fzn_messages_let_go_is(&nm->m, k[i].contact, k[i].direction, k[i].id)
		    && fzn_messages_line_writer(&nm->m, k[i].contact, k[i].direction, k[i].id, device, &readable) && readable)
			continue;
		memset(&p, 0, sizeof(p));
		if (!fzn_messages_slip_get(&nm->m, FZN_MESSAGE_SLIP_KEPT, k[i].contact, k[i].direction, k[i].id, &one, p.text))
			continue;
		memcpy(p.contact, one.contact, sizeof(p.contact));
		memcpy(p.id, one.id, sizeof(p.id));
		memcpy(p.device, one.who, sizeof(p.device));
		p.direction = one.direction;
		p.stime = one.at;
		p.readable = 1;
		p.text_len = one.text_len;
		more = line_hit(w, &p);
	}
	w->from_kept = 0;
	memset(p.text, 0, sizeof(p.text));
	return more;
}

/* WHETHER THE FILTER ASKS FOR THE LINES KEPT alone: `where mark=kept`. */
static int kept_asked(const fzn_search_query_t *q)
{
	fzn_search_filter_named_t f;
	size_t i;

	fzn_search_filter_named_read(&f, q->filter, q->filter_len);
	for (i = 0; f.any && i < f.expr.pos_count; i++) {
		const fzn_facet_term_t *t = &f.expr.pos[i];

		if (t->kind == FZN_FACET_PREFIX && t->node.dim_len == 4u && memcmp(t->node.dim, "mark", 4u) == 0
		    && t->node.id_len == 4u && memcmp(t->node.id, "kept", 4u) == 0)
			return 1;
	}
	return 0;
}

/* WHETHER A LISTING IS OF LINES: its filter keeps by what a line holds. */
static int lines_listed(const fzn_search_query_t *q)
{
	fzn_search_filter_named_t f;
	size_t i;

	fzn_search_filter_named_read(&f, q->filter, q->filter_len);
	for (i = 0; f.any && i < f.expr.pos_count; i++) {
		const fzn_facet_term_t *t = &f.expr.pos[i];
		const fzn_facet_node_t *node = t->kind == FZN_FACET_ALT ? (t->member_count ? &t->members[0] : NULL) : &t->node;

		if (node && node->dim_len == 5u && memcmp(node->dim, "holds", 5u) == 0)
			return 1;
	}
	return 0;
}

/* EVERY LINE HELD THAT IS ASKED, sec 2006: within one conversation, that
 * conversation whole; a contact asking (`asker` set), every conversation
 * `reach_of` says it reads, each whole -- its own with this user, and its
 * groups'; this user asking, everyone's lines whole. Each page goes on from
 * where the last ended, so the walk costs the lines walked: it was the
 * newest 4096 of everyone's together, each page walked again from the
 * newest -- 2.2 s, and a line further back never found even within its own
 * conversation (fuzzypickles' year, 2026-12-24). */
static int run_lines(void *ctx, const fzn_search_query_t *q, const uint8_t *asker, fzn_search_emit_t emit,
                     void *emit_ctx)
{
	fzn_node_search_t *ns = ctx;
	fzn_node_messages_t *nm = ns->messages;
	struct lines_walk w;
	uint8_t key[FZN_PUBKEY_LEN];
	char group_name[FZN_CONTACT_NAME_MAX + 1u];
	size_t group_len = 0;
	uint64_t c;
	int r = 1;

	/* A LISTING NOT OF LINES, sec 2144 -- the library's music by genre: nothing
	 * here is at what it asks, and every line would be read to find that out. */
	if (!q->words.n && !lines_listed(q) && !kept_asked(q)) {
		ns->lines_looked = 0;
		return 1;
	}
	memset(&w, 0, sizeof(w));
	w.ns = ns;
	w.q = q;
	w.asker = asker;
	w.emit = emit;
	w.emit_ctx = emit_ctx;
	/* THE LINES THIS USER KEEPS, sec 2185: those alone are looked at, whether or not their
	 * conversations hold them still. Nobody else is told of them, or that there are any. */
	if (kept_asked(q)) {
		if (!asker)
			(void)walk_kept(&w, q->within ? q->within : conversation_asked(ns, q, key) ? key : NULL, 1);
		ns->lines_looked = w.looked;
		return 1;
	}
	/* WITHIN ONE CONVERSATION, sec 1400: no other is looked at. */
	if (q->within)
		r = walk_lines(&w, q->within);
	/* NOR WHERE THE FILTER NAMES ONE, sec 2143: what may be read in it is
	 * judged line by line, as in any walk. */
	else if (conversation_asked(ns, q, key))
		r = walk_lines(&w, key);
	else if (!asker)
		r = walk_lines(&w, NULL);
	else
		for (c = 0; r > 0 && fzn_messages_conversation(&nm->m, c, key); c++) {
			reach_of(nm, asker, key, fzn_node_group_name(nm->m.store, key, group_name, &group_len) == FZN_CONTACT_OK,
			         &w.r);
			if (w.r.open)
				r = walk_lines(&w, key);
		}
	/* AND WHAT IS KEPT OF LINES THAT ARE GONE, sec 2185, found as they were before. */
	if (r > 0 && !asker)
		(void)walk_kept(&w, q->within ? q->within : conversation_asked(ns, q, key) ? key : NULL, 0);
	ns->lines_looked = w.looked;
	return r != 0;
}

/* ---- stickers ---------------------------------------------------------------- */


/* ---- contacts ---------------------------------------------------------------- */

struct contact_walk {
	fzn_search_emit_t emit;
	void *emit_ctx;
	const fzn_search_query_t *q;
};

static int contact_one(void *ctx, const fzn_contact_t *c)
{
	struct contact_walk *w = ctx;
	fzn_search_hit_t h;
	unsigned s = fzn_search_score(&w->q->words, c->name, c->name_len);

	if (!s)
		return 1;
	memset(&h, 0, sizeof(h));
	memcpy(h.store, "contacts", 9u);
	memcpy(h.key, c->key, FZN_PUBKEY_LEN);
	h.key_len = FZN_PUBKEY_LEN;
	h.score = s;
	/* NO TIME: when a contact was added differs host by host, and an
	 * item's place in the one order must not (sec 1287), or a host's copy
	 * comes back on the next page. */
	fzn_search_snippet(w->q, c->name, c->name_len, &h);
	return w->emit(w->emit_ctx, &h);
}

static int run_contacts(void *ctx, const fzn_search_query_t *q, const uint8_t *asker, fzn_search_emit_t emit,
                        void *emit_ctx)
{
	struct contact_walk w = { emit, emit_ctx, q };

	/* THIS USER'S CONTACTS ARE ITS OWN: nobody else is answered them. Nor
	 * are they in a conversation (sec 1400). */
	if (asker || q->within)
		return 1;
	return fzn_contact_each(ctx, contact_one, &w) == FZN_CONTACT_OK;
}

size_t fzn_node_search_stores(fzn_node_search_t *s, fzn_search_store_t out[FZN_NODE_SEARCH_STORES])
{
	size_t n = 0, i;

	if (!s || !out)
		return 0;
	if (s->messages)
		out[n++] = (fzn_search_store_t){ "lines", run_lines, s, 1 };
	/* A SUBSYSTEM'S OWN STORE, as its module gives it: the kept stickers'
	 * is `fzn_node_stickers_search`'s, added by whoever has stickers. */
	for (i = 0; i < FZN_NODE_SEARCH_EXTRA; i++)
		if (s->extra[i].run)
			out[n++] = s->extra[i];
	if (s->contacts)
		out[n++] = (fzn_search_store_t){ "contacts", run_contacts, (void *)(uintptr_t)s->contacts, 0 };
	return n;
}

/* ---- the verb -------------------------------------------------------------- */

static int is(const uint8_t *w, size_t n, const char *s)
{
	return n == strlen(s) && !memcmp(w, s, n);
}

static int unhex(const uint8_t *in, size_t n, uint8_t *out)
{
	size_t i;

	for (i = 0; i < n / 2u; i++) {
		int hi = in[2u * i], lo = in[2u * i + 1u];

		hi = hi >= '0' && hi <= '9' ? hi - '0' : hi >= 'a' && hi <= 'f' ? hi - 'a' + 10 : -1;
		lo = lo >= '0' && lo <= '9' ? lo - '0' : lo >= 'a' && lo <= 'f' ? lo - 'a' + 10 : -1;
		if (hi < 0 || lo < 0)
			return 0;
		out[i] = (uint8_t)(hi << 4 | lo);
	}
	return (n % 2u) == 0u;
}

static int number(const uint8_t *w, size_t n, uint64_t *v)
{
	size_t i;

	if (!n || n > 19u)
		return 0;
	for (*v = 0, i = 0; i < n; i++) {
		if (w[i] < '0' || w[i] > '9')
			return 0;
		*v = *v * 10u + (uint64_t)(w[i] - '0');
	}
	return 1;
}

/* `STORE,KEY,SCORE,TIME`, a cursor as a row writes it: 1 into `h`, or 0. */
static int cursor_of(const uint8_t *w, size_t n, fzn_search_hit_t *h)
{
	const uint8_t *f[4];
	size_t len[4], k = 0, i, start = 0;
	uint64_t v = 0;

	for (i = 0; i <= n && k < 4u; i++)
		if (i == n || w[i] == ',') {
			f[k] = w + start;
			len[k++] = i - start;
			start = i + 1u;
		}
	if (k != 4u || start != n + 1u || !len[0] || len[0] > FZN_SEARCH_STORE_NAME_MAX
	    || len[1] > 2u * FZN_SEARCH_KEY_MAX || !unhex(f[1], len[1], h->key) || !number(f[2], len[2], &v)
	    || v > 0xffffffffu)
		return 0;
	memset(h->store, 0, sizeof(h->store));
	memcpy(h->store, f[0], len[0]);
	h->key_len = len[1] / 2u;
	h->score = (unsigned)v;
	return number(f[3], len[3], &h->time_ms);
}

/* THE ROWS AND THEIR SPACE: what a search line takes, `[with NAME|@GROUP]
 * [in STORE]... [after CURSOR] [where|not DIM=VALUE]... WORDS`, WORDS none
 * in a listing, which has a filter (sec 1582), read into `a` with K, and the contact
 * NAME names, or the group @GROUP does (sec 1399), into `with` (`*has_with`
 * set); 1, or 0 for a line of the wrong shape -- a NAME that is no contact
 * here, or a GROUP no group, included. */
static int parse(const fzn_node_search_t *s, const uint8_t *at, size_t left, size_t k, fzn_search_ask_t *a,
                 uint8_t with[FZN_PUBKEY_LEN], int *has_with)
{
	static fzn_search_filter_words_t f;
	const uint8_t *w;
	size_t n, n_names = 0;
	int has_after = 0;

	memset(&f, 0, sizeof(f));

	memset(a, 0, sizeof(*a));
	*has_with = 0;
	for (;;) {
		const uint8_t *save = at;
		size_t save_left = left;

		/* THE LINE ENDED ON ITS OPTIONS: no words, a listing (sec 1582). */
		if (!fzn_next_word(&at, &left, &w, &n))
			break;
		if (is(w, n, "with") && !*has_with && fzn_next_word(&at, &left, &w, &n)) {
			fzn_contact_t c;

			/* `@GROUP`, sec 1399, a group by its name; any other word a
			 * contact's. */
			if (n && w[0] == '@') {
				if (n < 2u || !s->messages
				    || fzn_node_group_find(s->messages->m.store, (const char *)w + 1, n - 1u, with)
				               != FZN_CONTACT_OK)
					return 0;
				*has_with = 1;
				continue;
			}
			/* NO CONTACTS HERE: `with` is a word searched for, as it was. */
			if (!s->contacts) {
				at = save;
				left = save_left;
				break;
			}
			if (fzn_contact_find(s->contacts, (const char *)w, n, &c) != FZN_CONTACT_OK)
				return 0;
			memcpy(with, c.key, FZN_PUBKEY_LEN);
			*has_with = 1;
			continue;
		}
		if (is(w, n, "in") && n_names < FZN_SEARCH_ASK_STORES_MAX && fzn_next_word(&at, &left, &w, &n)
		    && n <= FZN_SEARCH_STORE_NAME_MAX) {
			memcpy(a->names[n_names], w, n);
			a->stores[n_names] = a->names[n_names];
			n_names++;
			continue;
		}
		if (is(w, n, "after") && !has_after && fzn_next_word(&at, &left, &w, &n) && cursor_of(w, n, &a->after)) {
			has_after = 1;
			continue;
		}
		/* A FILTER, sec 1319: `where DIM=VALUE` a hit must be at, `not
		 * DIM=VALUE` one it must not; `|` between values for any of them. */
		if ((is(w, n, "where") || is(w, n, "not")) && left) {
			const int negated = is(w, n, "not");

			if (!fzn_next_word(&at, &left, &w, &n) || !fzn_search_filter_word(&f, negated, (const char *)w, n))
				return 0;
			continue;
		}
		at = save;
		left = save_left;
		break;
	}
	while (left && *at == ' ')
		at++, left--;
	if (left > FZN_SEARCH_TEXT_MAX)
		return 0;
	memcpy(a->words, at, left);
	a->words_len = left;
	if (!fzn_search_query_init(&a->query, a->words, a->words_len, k))
		return 0;
	a->query.stores = n_names ? a->stores : NULL;
	a->query.n_stores = n_names;
	a->query.after = has_after ? &a->after : NULL;
	/* NO WORDS IS A LISTING (sec 1582), which needs its filter; `not`
	 * terms alone are an exclusion, taken from the words' hits (sec 1591),
	 * and refused with no words by the query. */
	if (f.n_pos || f.n_neg) {
		uint8_t bytes[FZN_SEARCH_FILTER_MAX];
		size_t len = f.n_pos ? fzn_search_filter_encode(&f, bytes, sizeof(bytes))
		                     : fzn_search_filter_exclude_encode(&f, bytes, sizeof(bytes));

		if (!len || !(f.n_pos ? fzn_search_ask_filter(a, bytes, len) : fzn_search_ask_exclude(a, bytes, len)))
			return 0;
	}
	return fzn_search_query_runs(&a->query);
}

/* `ok COUNT MORE` and EXTRA, then as many rows as the reply holds: fewer
 * shown, the count says how many and more follows them. */
static size_t rows(const fzn_search_hit_t *hits, size_t count, int more, const char *extra, char *reply,
                   size_t cap)
{
	static char body[FZND_SEARCH_ROWS_MAX];
	size_t used = 0, i, k, shown = count, head;

	for (i = 0; i < count; i++) {
		char row[FZN_SEARCH_STORE_NAME_MAX + 2u * FZN_SEARCH_KEY_MAX + 48u + 3u * FZN_SEARCH_SNIPPET_MAX];
		size_t r = (size_t)snprintf(row, sizeof(row), " %s,", hits[i].store), e = 0;

		for (k = 0; k < hits[i].key_len; k++)
			fzn_hex_byte(hits[i].key[k], row + r + 2u * k);
		r += 2u * hits[i].key_len;
		r += (size_t)snprintf(row + r, sizeof(row) - r, ",%u,%llu,", hits[i].score,
		                      (unsigned long long)hits[i].time_ms);
		(void)fzn_escape((const uint8_t *)hits[i].snippet, hits[i].snippet_len, row + r, sizeof(row) - r - 1u, &e);
		r += e;
		/* ROOM KEPT for the head, at most 64 bytes, and the line's end. */
		if (used + r + 66u > cap || used + r > sizeof(body)) {
			shown = i;
			more |= 1;
			break;
		}
		memcpy(body + used, row, r);
		used += r;
	}
	/* MORE 1 where hits lie past these; 2 where a store stopped short of
	 * items it never looked at, whatever lies past (sec 1328). */
	head = (size_t)snprintf(reply, cap, "ok %zu %d%s", shown, (more & 2) ? 2 : (more ? 1 : 0), extra);
	if (head + used + 2u > cap)
		return (size_t)snprintf(reply, cap, "error the reply would not hold a row\n");
	memcpy(reply + head, body, used);
	used += head;
	reply[used++] = '\n';
	reply[used] = '\0';
	return used;
}

/* THE SEARCHES OF THIS USER'S HOSTS IN HAND, sec 1287 step 3: each its own
 * hits and every answer's, merged when asked. By `generation`, which is the
 * id its asker has of it (sec 2189): one alone was held, a later one
 * replacing it, and the first asker's next look read the other's page as
 * their own. */
static struct held {
	unsigned generation; /* 0: none */
	uint64_t looked;     /* `looks` when last asked for */
	fzn_search_ask_t ask;
	fzn_search_hit_t hits[(1u + FZN_NODE_SEARCH_HOSTS_MAX) * FZN_SEARCH_K_MAX];
	size_t n, asked, answered, late;
	int more_held, partial;
} searches[FZN_NODE_SEARCHES_HELD];
static unsigned searches_last;
static uint64_t looks;

void fzn_node_search_ids_from(uint32_t from) { searches_last = from; }

static struct held *held_of(unsigned generation)
{
	size_t i;

	for (i = 0; generation && i < FZN_NODE_SEARCHES_HELD; i++)
		if (searches[i].generation == generation)
			return &searches[i];
	return NULL;
}

/* ROOM FOR ONE MORE: a free one, or the one longest unasked. */
static struct held *held_new(void)
{
	struct held *h = &searches[0];
	size_t i;

	for (i = 1; i < FZN_NODE_SEARCHES_HELD && h->generation; i++)
		if (!searches[i].generation || searches[i].looked < h->looked)
			h = &searches[i];
	h->generation = 0;
	return h;
}

void fzn_node_search_answered(fzn_node_search_t *s, unsigned generation, const uint8_t *answer, size_t len)
{
	static fzn_search_hit_t got[FZN_SEARCH_K_MAX];
	struct held *h = held_of(generation);
	size_t n = 0, i, kept = 0;
	int more = 0;

	if (!h)
		return;
	if (!answer || !fzn_search_answer_read(answer, len, got, FZN_SEARCH_K_MAX, &n, &more)) {
		h->late++;
		return;
	}
	h->answered++;
	h->more_held |= more & 1;
	h->partial |= (more & 2) != 0;
	/* NOR WHERE ANOTHER HOST FOUND IT, a member's, which knows nothing of a block. */
	for (i = 0; i < n; i++)
		if (!(s && s->messages && s->messages->m.unheard && !strcmp(got[i].store, "lines") && got[i].key_len == FZN_PUBKEY_LEN + FZN_MESSAGE_ID_LEN
		      && s->messages->m.unheard(s->messages->m.unheard_ctx, got[i].key, got[i].key + FZN_PUBKEY_LEN))) {
			if (kept != i)
				got[kept] = got[i];
			kept++;
		}
	n = kept;
	if (n > sizeof(h->hits) / sizeof(h->hits[0]) - h->n)
		n = sizeof(h->hits) / sizeof(h->hits[0]) - h->n;
	memcpy(h->hits + h->n, got, n * sizeof(got[0]));
	h->n += n;
}

size_t fzn_node_search_remote(fzn_node_search_t *s, const uint8_t *asker, const uint8_t *request, size_t len,
                              uint8_t *reply, size_t cap)
{
	fzn_search_store_t stores[FZN_NODE_SEARCH_STORES];
	const size_t n = s ? fzn_node_search_stores(s, stores) : 0u;

	return n ? fzn_search_answer_ask(stores, n, request, len, asker, reply, cap) : 0u;
}

int fzn_node_search_is_contact(const fzn_node_search_t *s, const uint8_t key[FZN_PUBKEY_LEN])
{
	fzn_contact_t c;

	return s && s->contacts && key && fzn_contact_get(s->contacts, key, &c) == FZN_CONTACT_OK;
}

/* THE HOSTS OF A GROUP'S OTHER MEMBERS, sec 1400, asked `ask`: how many. A
 * contact's as the round keeps them, and since sec 1406 a member who is no
 * contact too, at the hosts the group lists -- the daemon's to tell apart.
 * This user, a member too, is passed over: its hosts are asked already. */
static size_t members_asked(fzn_node_search_t *s, const uint8_t *ask, size_t len, const uint8_t *group,
                            unsigned generation)
{
	static fzn_group_t *g_room; /* 7 MiB, allocated at first use (sec 1826) */
	fzn_group_t *const g = group_room(&g_room);
	const uint8_t *self = s->user ? *s->user : NULL;
	size_t i, n = 0;
	if (!g)
		return 0;

	if (!s->messages || fzn_group_log_get(s->messages->m.store, group, g) != FZN_GROUP_LOG_OK)
		return 0;
	for (i = 0; i < g->n_members; i++)
		if (!self || memcmp(g->members[i], self, FZN_PUBKEY_LEN) != 0)
			n += s->ask_hosts(s->ask_hosts_ctx, ask, len, g->members[i], generation);
	return n;
}

/* IS `key` A GROUP'S ID HERE, sec 1399. */
static int is_group(const fzn_node_search_t *s, const uint8_t *key)
{
	char name[FZN_CONTACT_NAME_MAX + 1u];
	size_t name_len = 0;

	return s->messages && fzn_node_group_name(s->messages->m.store, key, name, &name_len) == FZN_CONTACT_OK;
}

int fzn_node_search_list(fzn_node_search_t *s, const uint8_t *ask, size_t len, const uint8_t *with,
                         fzn_search_hit_t *hits, size_t *count, int *more)
{
	static fzn_search_ask_t a;
	fzn_search_store_t stores[FZN_NODE_SEARCH_STORES];
	size_t n;

	if (!s || !fzn_search_ask_read(ask, len, &a))
		return 0;
	int partial = 0, ok;

	/* WITH A GROUP, sec 1400: within its conversation, as this user. */
	if (with && is_group(s, with)) {
		memcpy(a.within, with, FZN_PUBKEY_LEN);
		a.query.within = a.within;
		with = NULL;
	}
	n = fzn_node_search_stores(s, stores);
	ok = fzn_search_run_partial(stores, n, &a.query, with, hits, count, more, &partial);
	*more = (*more ? 1 : 0) | (partial ? 2 : 0);
	return ok || *count;
}

int fzn_node_search_fetch(fzn_node_search_t *s, const uint8_t *ask, size_t len, const uint8_t *with,
                          size_t *asked, unsigned *id)
{
	struct held *h;
	fzn_search_store_t stores[FZN_NODE_SEARCH_STORES];
	size_t n;

	static fzn_search_ask_t unread;
	static uint8_t narrowed[FZN_SEARCH_TEXT_MAX + 2u * FZN_SEARCH_FILTER_MAX + 512u];

	/* ONE THAT WILL NOT READ takes nobody's place: read first where nothing is held. */
	if (!s || !fzn_search_ask_read(ask, len, &unread))
		return 0;
	h = held_new();
	if (!fzn_search_ask_read(ask, len, &h->ask))
		return 0;
	/* WITH A GROUP, sec 1400: within its conversation, as this user, and
	 * the ask the hosts are sent says so. */
	if (with && is_group(s, with)) {
		memcpy(h->ask.within, with, FZN_PUBKEY_LEN);
		h->ask.query.within = h->ask.within;
		if (!(len = fzn_search_ask_write(h->ask.words, h->ask.words_len, &h->ask.query, narrowed,
		                                 sizeof(narrowed))))
			return 0;
		ask = narrowed;
		with = NULL;
	}
	n = fzn_node_search_stores(s, stores);
	/* WITH A CONTACT, sec 1292: what this user and it share, so this
	 * host's stores run as that contact -- each answering what the
	 * contact reads here -- and its hosts are asked, which run theirs
	 * as this user. WITHIN A GROUP, sec 1400: this host's stores and this
	 * user's own hosts run as this user within its conversation, and the
	 * hosts of its members who are this user's contacts as this user, a
	 * member, within it. A member who is no contact is not reached. */
	h->partial = 0;
	if (!fzn_search_run_partial(stores, n, &h->ask.query, with, h->hits, &h->n, &h->more_held, &h->partial)
	    && !h->n)
		return 0;
	h->asked = h->answered = h->late = 0;
	/* NEVER 0, which is no search. */
	if (!++searches_last)
		searches_last = 1u;
	h->generation = searches_last;
	h->looked = ++looks;
	if (s->ask_hosts) {
		h->asked = s->ask_hosts(s->ask_hosts_ctx, ask, len, with, h->generation);
		if (h->ask.query.within)
			h->asked += members_asked(s, ask, len, h->ask.query.within, h->generation);
	}
	*asked = h->asked;
	*id = h->generation;
	return 1;
}

int fzn_node_search_held(fzn_node_search_t *s, unsigned id, fzn_search_hit_t *hits, size_t *count, int *more,
                         size_t *asked, size_t *answered, size_t *late)
{
	struct held *h = held_of(id ? id : searches_last);

	if (!s || !h)
		return 0;
	h->looked = ++looks;
	(void)fzn_search_merge(&h->ask.query, h->hits, h->n, h->more_held, hits, count, more);
	*more = (*more ? 1 : 0) | (h->partial ? 2 : 0);
	*asked = h->asked;
	*answered = h->answered;
	*late = h->late;
	return 1;
}

size_t fzn_node_search_local(void *ctx, fzn_origin_t origin, const fzn_request_t *request, char *reply,
                             size_t cap)
{
	static const char USAGE[] =
	        "malformed %s search [with CONTACT|@GROUP] [in STORE] [after STORE,KEY,SCORE,TIME] WORDS\n";
	static fzn_search_hit_t hits[FZN_SEARCH_K_MAX];
	static fzn_search_ask_t a;
	fzn_node_search_t *s = ctx;
	fzn_search_store_t stores[FZN_NODE_SEARCH_STORES];
	const uint8_t *at, *w;
	uint8_t with[FZN_PUBKEY_LEN];
	size_t left, n, n_stores, count = 0;
	int more = 0, has_with = 0;

	if (!s || !request || !reply || !request->arg
	    || (request->parsed != FZN_VERB_LIST && request->parsed != FZN_VERB_FETCH
	        && request->parsed != FZN_VERB_GET))
		return 0;
	at = request->arg;
	left = request->arg_len;
	if (!fzn_next_word(&at, &left, &w, &n) || !is(w, n, "search"))
		return 0;
	if (origin != FZN_ORIGIN_SAME_USER)
		return (size_t)snprintf(reply, cap, "denied a search is this node's own user's\n");
	n_stores = fzn_node_search_stores(s, stores);
	/* THE SEARCH OF THIS USER'S HOSTS, merged: as far as they answered. */
	if (request->parsed == FZN_VERB_GET) {
		char extra[64];
		size_t asked = 0, answered = 0, late = 0, i;
		unsigned id = 0;

		if (fzn_next_word(&at, &left, &w, &n)) {
			for (i = 0; i < n && w[i] >= '0' && w[i] <= '9' && id <= (UINT_MAX - 9u) / 10u; i++)
				id = id * 10u + (unsigned)(w[i] - '0');
			if (i != n || !id || left)
				return (size_t)snprintf(reply, cap, "malformed get search [ID]\n");
		}
		if (!fzn_node_search_held(s, id, hits, &count, &more, &asked, &answered, &late))
			return (size_t)snprintf(reply, cap, id ? "error that search is no longer held: search again\n"
			                                       : "error no search asked\n");
		(void)snprintf(extra, sizeof(extra), " %zu %zu %zu", asked, answered, late);
		return rows(hits, count, more, extra, reply, cap);
	}
	if (request->parsed == FZN_VERB_FETCH) {
		static uint8_t ask[FZN_SEARCH_TEXT_MAX + 2u * FZN_SEARCH_FILTER_MAX + 512u];
		size_t ask_len;

		size_t asked = 0;
		unsigned id = 0;

		if (!parse(s, at, left, 20u, &a, with, &has_with)
		    || !(ask_len = fzn_search_ask_write(a.words, a.words_len, &a.query, ask, sizeof(ask))))
			return (size_t)snprintf(reply, cap, USAGE, "fetch");
		if (!fzn_node_search_fetch(s, ask, ask_len, has_with ? with : NULL, &asked, &id))
			return (size_t)snprintf(reply, cap, "error a store would not read\n");
		return (size_t)snprintf(reply, cap, "ok %zu %u\n", asked, id);
	}
	if (!parse(s, at, left, 20u, &a, with, &has_with))
		return (size_t)snprintf(reply, cap, USAGE, "list");
	/* WITH A GROUP, sec 1400: within its conversation, as this user. */
	if (has_with && is_group(s, with)) {
		memcpy(a.within, with, FZN_PUBKEY_LEN);
		a.query.within = a.within;
		has_with = 0;
	}
	{
		int partial = 0;

		if (!fzn_search_run_partial(stores, n_stores, &a.query, has_with ? with : NULL, hits, &count, &more,
		                            &partial)
		    && !count)
			return (size_t)snprintf(reply, cap, "error a store would not read\n");
		more = (more ? 1 : 0) | (partial ? 2 : 0);
	}
	return rows(hits, count, more, "", reply, cap);
}
