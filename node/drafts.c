/* What a person typed and has not sent: node/drafts.h, sec 1760. */

#include "drafts.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../local/escape.h"
#include "../wire/generated/draft_row.h"
#include "../wire/generated/draft_row_build.h"

/* The row around a place and a text. */
#define AROUND 14u
#define ROW_MAX (AROUND + FZN_DRAFT_PLACE_MAX + FZN_DRAFT_TEXT_MAX)

#define SAY(words) ((size_t)snprintf(reply, cap, "%s", words))

struct held {
	uint8_t *row; /* the caller's to free */
	const uint8_t *place, *text;
	size_t place_len, text_len;
	uint64_t at_us;
};

/* THE ROW UNDER `subject`, 1 with it in `h`; 0 for none, or one that is not a
 * row. */
static int load(const fzn_persist_ops_t *store, const uint8_t subject[FZN_PUBKEY_LEN], struct held *h)
{
	size_t len = 0;
	uint32_t need = 0;
	situ_msg_t m;
	situ_view_t v;

	memset(h, 0, sizeof(*h));
	h->row = malloc(ROW_MAX);
	if (!h->row)
		return 0;
	if (store->load(store->ctx, FZN_PERSIST_DRAFT, subject, h->row, ROW_MAX, &len)
	    && fzn_draft_row_draft_required(h->row, (uint32_t)len, &need) == SITU_OK && need == len) {
		situ_msg_init(&m, h->row, (uint32_t)len);
		if (fzn_draft_row_draft_view(&m, 0u, (uint32_t)len, &v) == SITU_OK
		    && fzn_draft_row_draft_validate(v) == SITU_OK) {
			h->place = fzn_draft_row_draft_place_ptr(v);
			h->place_len = fzn_draft_row_draft_place_len(v);
			h->text = fzn_draft_row_draft_text_ptr(v);
			h->text_len = fzn_draft_row_draft_text_len(v);
			h->at_us = fzn_draft_row_draft_at_us_get(v);
			return 1;
		}
	}
	free(h->row);
	h->row = NULL;
	return 0;
}

static int save(const fzn_persist_ops_t *store, const uint8_t subject[FZN_PUBKEY_LEN], const uint8_t *place,
                size_t place_len, const uint8_t *text, size_t text_len, uint64_t now_us)
{
	uint8_t *row = malloc(ROW_MAX);
	uint32_t wrote = 0;
	int kept;

	kept = row
	       && fzn_draft_row_draft_build(row, ROW_MAX, 1u, now_us, place, (uint32_t)place_len, text,
	                                    (uint32_t)text_len, &wrote)
	                  == SITU_OK
	       && store->save(store->ctx, FZN_PERSIST_DRAFT, subject, row, wrote);
	free(row);
	return kept;
}

/* THE NEXT WORD of `*at`: 1 with it, 0 at the end. */
static int word(const uint8_t **at, size_t *left, const uint8_t **w, size_t *n)
{
	const uint8_t *space = *left ? memchr(*at, ' ', *left) : NULL;

	*w = *at;
	*n = space ? (size_t)(space - *at) : *left;
	*at += *n + (space ? 1u : 0u);
	*left -= *n + (space ? 1u : 0u);
	return *n != 0u;
}

static int number(const uint8_t *w, size_t n, size_t *out)
{
	size_t v = 0, i;

	if (!n || n > 9u)
		return 0;
	for (i = 0; i < n; i++) {
		if (w[i] < '0' || w[i] > '9')
			return 0;
		v = v * 10u + (size_t)(w[i] - '0');
	}
	*out = v;
	return 1;
}

struct listing {
	const fzn_persist_ops_t *store;
	char *reply;
	size_t cap, at, from, total, full;
};

static int list_one(void *arg, const uint8_t subject[FZN_PUBKEY_LEN])
{
	struct listing *l = arg;
	struct held h;

	if (!load(l->store, subject, &h))
		return 1;
	if (l->total++ >= l->from && !l->full) {
		char row[3u * FZN_DRAFT_PLACE_MAX + 48u];
		size_t n = 0;
		int m = -1;

		if (fzn_escape(h.place, h.place_len, row, 3u * FZN_DRAFT_PLACE_MAX, &n) == h.place_len)
			m = snprintf(row + n, sizeof(row) - n, ",%llu,%zu", (unsigned long long)(h.at_us / 1000000u),
			             h.text_len);
		if (m > 0 && l->at + 1u + n + (size_t)m + 2u < l->cap)
			l->at += (size_t)snprintf(l->reply + l->at, l->cap - l->at, " %s", row);
		else
			l->full = 1;
	}
	free(h.row);
	return 1;
}

/* THE TOTAL IS KNOWN ONLY AT THE END and comes first, so the rows are written
 * past the room the widest head takes and moved up to it. */
static size_t list(const fzn_persist_ops_t *store, size_t from, char *reply, size_t cap)
{
	struct listing l;
	char head[64];
	size_t rows_at = sizeof(head), n;

	if (cap <= rows_at + 2u)
		return 0;
	memset(&l, 0, sizeof(l));
	l.store = store;
	l.reply = reply;
	l.cap = cap;
	l.at = rows_at;
	l.from = from;
	if (!fzn_persist_each(store, FZN_PERSIST_DRAFT, list_one, &l))
		return SAY("error the drafts did not read\n");
	n = (size_t)snprintf(head, sizeof(head), "ok %zu %zu", l.total, from);
	memcpy(reply, head, n);
	memmove(reply + n, reply + rows_at, l.at - rows_at);
	n += l.at - rows_at;
	return n + (size_t)snprintf(reply + n, cap - n, "\n");
}

static size_t get(const fzn_persist_ops_t *store, const uint8_t subject[FZN_PUBKEY_LEN], size_t from,
                  char *reply, size_t cap)
{
	struct held h;
	size_t n, wrote = 0;

	if (!load(store, subject, &h))
		return SAY("ok none\n");
	if (from > h.text_len)
		from = h.text_len;
	n = (size_t)snprintf(reply, cap, "ok %llu %zu %zu ", (unsigned long long)(h.at_us / 1000000u), h.text_len,
	                     from);
	if (n + 5u < cap)
		(void)fzn_escape(h.text + from, h.text_len - from, reply + n, cap - n - 2u, &wrote);
	free(h.row);
	return n + wrote + (size_t)snprintf(reply + n + wrote, cap - n - wrote, "\n");
}

size_t fzn_node_drafts_local(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash,
                             fzn_origin_t origin, const fzn_request_t *request, uint64_t now_us,
                             char *reply, size_t cap, int *changed)
{
	uint8_t place[FZN_DRAFT_PLACE_MAX], text[FZN_REQUEST_MAX], subject[FZN_PUBKEY_LEN];
	const uint8_t *at = request ? request->arg : NULL, *w;
	size_t left = request ? request->arg_len : 0u, n, place_len = 0, text_len = 0, from = 0;
	const int verb = request ? (int)request->parsed : 0;
	struct held h;
	int ok;

	if (!at || !reply || cap < 2u || !word(&at, &left, &w, &n) || n != 5u || memcmp(w, "draft", 5u) != 0
	    || (verb != FZN_VERB_SET && verb != FZN_VERB_ADD && verb != FZN_VERB_GET && verb != FZN_VERB_REMOVE
	        && verb != FZN_VERB_LIST))
		return 0;
	if (origin != FZN_ORIGIN_SAME_USER)
		return SAY("denied what is typed here is this node's own user's\n");
	if (!store || !store->load || !store->save || !store->remove || !hash || !hash->hash)
		return SAY("error this node keeps no drafts\n");
	if (verb == FZN_VERB_LIST) {
		if (word(&at, &left, &w, &n) && (left || !number(w, n, &from)))
			return SAY("malformed list draft [FROM]\n");
		return list(store, from, reply, cap);
	}
	if (!word(&at, &left, &w, &n) || !fzn_unescape(w, n, place, sizeof(place), &place_len) || !place_len)
		return SAY("malformed PLACE is 1 to 128 bytes, escaped\n");
	if (!hash->hash(hash->ctx, subject, sizeof(subject), place, place_len))
		return SAY("error the place would not hash\n");
	if (verb == FZN_VERB_GET) {
		if (word(&at, &left, &w, &n) && (left || !number(w, n, &from)))
			return SAY("malformed get draft PLACE [FROM]\n");
		return get(store, subject, from, reply, cap);
	}
	if (verb == FZN_VERB_REMOVE) {
		if (left)
			return SAY("malformed remove draft PLACE\n");
		if (!load(store, subject, &h))
			return SAY("ok\n");
		free(h.row);
		if (!store->remove(store->ctx, FZN_PERSIST_DRAFT, subject))
			return SAY("error the draft would not go\n");
		*changed = 1;
		return SAY("ok\n");
	}
	if (verb == FZN_VERB_ADD && (!word(&at, &left, &w, &n) || !number(w, n, &from)))
		return SAY("malformed add draft PLACE FROM TEXT\n");
	if (!word(&at, &left, &w, &n) || left || !fzn_unescape(w, n, text, sizeof(text), &text_len) || !text_len)
		return SAY("malformed TEXT is one escaped word; `remove draft` for none\n");
	if (verb == FZN_VERB_SET) {
		ok = save(store, subject, place, place_len, text, text_len, now_us);
	} else {
		uint8_t *whole;

		if (!load(store, subject, &h))
			return SAY("error nothing is held there to add to\n");
		if (h.text_len != from) {
			free(h.row);
			return SAY("error what is held there ends elsewhere\n");
		}
		if (from + text_len > FZN_DRAFT_TEXT_MAX) {
			free(h.row);
			return SAY("error longer than a draft may be\n");
		}
		whole = malloc(from + text_len);
		if (whole) {
			memcpy(whole, h.text, from);
			memcpy(whole + from, text, text_len);
		}
		ok = whole && save(store, subject, place, place_len, whole, from + text_len, now_us);
		free(whole);
		free(h.row);
	}
	if (!ok)
		return SAY("error the draft was not kept\n");
	*changed = 1;
	return SAY("ok\n");
}
