/* See messages.h. */

#define _POSIX_C_SOURCE 200809L

#include "messages.h"
#include "../wire/generated/deliver_wire.h"
#include "../wire/generated/deliver_wire_build.h"
#include "../wire/generated/keys_wire.h"

#include "../contact/contact.h"
#include "../messages/attachment.h"
#include "../messages/names.h"
#include "../messages/reply.h"
#ifdef FZN_STICKERS_ON
#include "../sticker/pack.h"
#endif
#include "group_log.h"
#include "../local/escape.h"
#include "group_lines.h"
#include "groups.h"
#include "../wire/bytes.h"
#include "../hex/hex.h"
#include "scratch.h"
#include "word.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* A GROUP'S ROOM, allocated at its function's first call and kept (sec
 * 1826): fzn_group_t is 7 MiB. NULL when there is no memory, which the caller
 * refuses. */
static inline fzn_group_t *group_room(fzn_group_t **room)
{
	/* GIVEN BACK when idle (sec 1828): the caller loads it before reading. */
	return fzn_scratch((void **)room, sizeof(**room));
}


/* ---- replies and words -------------------------------------------------- */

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

static int find_own(fzn_node_messages_t *nm, const uint8_t group[FZN_PUBKEY_LEN],
                    const uint8_t given[FZN_MESSAGE_ID_LEN], uint8_t own[FZN_MESSAGE_ID_LEN],
                    uint8_t shared[FZN_MESSAGE_ID_LEN]);

/* THE ID A GROUP'S MEMBERS HAVE for this user's line `id` that `device` wrote (sec 1285). Of
 * one written for later that two devices sent there are two, and a member goes by either: all
 * of this user's devices give the one of the first to send it (sec 2186). */
static int members_id(const fzn_node_messages_t *nm, const uint8_t group[FZN_PUBKEY_LEN], const uint8_t device[FZN_PUBKEY_LEN],
                      const uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t out[FZN_MESSAGE_ID_LEN])
{
	uint8_t by[FZN_PUBKEY_LEN];

	return fzn_group_lines_filed_id(nm->m.hash, fzn_messages_later_by(&nm->m, group, id, by) ? by : device, id, out);
}

static size_t refuse(char *reply, size_t cap, fzn_messages_err_t err)
{
	return say(reply, cap,
	           err == FZN_MESSAGES_ERR_MALFORMED || err == FZN_MESSAGES_ERR_TEXT
	                   ? FZN_REPLY_MALFORMED
	                   : FZN_REPLY_ERROR,
	           fzn_messages_err_str(err));
}

static int is_word(const uint8_t *w, size_t w_len, const char *s)
{
	return w_len == strlen(s) && memcmp(w, s, w_len) == 0;
}

static int nibble(uint8_t c)
{
	/* EITHER CASE, as a %XX escape is read anywhere (sec 654): a value
	 * written by another escaper is not refused for its case. */
	return fzn_hex_digit(c);
}

static int parse_hex(const uint8_t *w, size_t w_len, uint8_t *out, size_t n)
{
	size_t i;

	if (w_len != n * 2u)
		return 0;
	for (i = 0; i < n; i++) {
		int hi = nibble(w[i * 2u]), lo = nibble(w[(i * 2u) + 1u]);

		if (hi < 0 || lo < 0)
			return 0;
		out[i] = (uint8_t)((hi << 4) | lo);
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

/* Escape `n` bytes into `out`, at most `cap`, as notes' listing does; how
 * many input bytes went in. */
static size_t escape(const uint8_t *b, size_t n, char *out, size_t cap, size_t *written)
{
	return fzn_escape(b, n, out, cap, written); /* local/escape.h, sec 668 */
}

/* Undo %XX into `out`, at most `cap`: 0 for a malformed escape or a text
 * past `cap`. */
static int unescape(const uint8_t *in, size_t n, char *out, size_t cap, size_t *len)
{
	return fzn_unescape(in, n, (uint8_t *)out, cap, len); /* sec 668 */
}

static int same_key(const uint8_t *a, const uint8_t *b)
{
	return memcmp(a, b, FZN_PUBKEY_LEN) == 0;
}

/* ---- the devices and their streams -------------------------------------- */

/* THE STORE'S ITEMS, IN BUCKETS (sec 564): a month let go here takes
 * none, which is what the store asked. */
static int item_add(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                    const uint8_t *item, size_t len)
{
	fzn_node_messages_t *nm = (fzn_node_messages_t *)ctx;
	fzn_buckets_err_t err = fzn_buckets_add(&nm->buckets, FZN_BUCKETS_MESSAGES, contact, epoch,
	                                        item, len, NULL);

	return err == FZN_BUCKETS_OK || err == FZN_BUCKETS_GONE;
}

/* ITEMS OF LINES LET GO, sec 2158, taken out of the exchange. */
static int item_sweep_part(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch, int aside, int to,
                           int (*judge)(void *judge_ctx, const uint8_t *id, const uint8_t *item, size_t len),
                           void *judge_ctx, uint64_t *at, uint64_t most)
{
	fzn_node_messages_t *nm = (fzn_node_messages_t *)ctx;
	const fzn_buckets_kind_t from = aside ? FZN_BUCKETS_ASIDE : FZN_BUCKETS_MESSAGES;
	size_t went = 0;

	return fzn_buckets_sweep_part(&nm->buckets, from,
	                              to == FZN_MESSAGES_ITEMS_AWAY    ? from
	                              : to == FZN_MESSAGES_ITEMS_ASIDE ? FZN_BUCKETS_ASIDE
	                                                               : FZN_BUCKETS_MESSAGES,
	                              contact, epoch, judge, judge_ctx, at, most, &went)
	       == FZN_BUCKETS_OK;
}

static int item_sweep(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch, int aside, int to,
                      int (*judge)(void *judge_ctx, const uint8_t *id, const uint8_t *item, size_t len), void *judge_ctx)
{
	uint64_t at = UINT64_MAX;

	return item_sweep_part(ctx, contact, epoch, aside, to, judge, judge_ctx, &at, UINT64_MAX);
}

static int none_stays(void *ctx, const uint8_t *id, const uint8_t *item, size_t len)
{
	(void)ctx;
	(void)id;
	(void)item;
	(void)len;
	return 0;
}

static int item_drop(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch)
{
	fzn_node_messages_t *nm = (fzn_node_messages_t *)ctx;

	/* AND WHAT WAS SET ASIDE OF IT, sec 2158: a month let go is let go whole. */
	return fzn_buckets_drop(&nm->buckets, FZN_BUCKETS_MESSAGES, contact, epoch) == FZN_BUCKETS_OK
	       && item_sweep(ctx, contact, epoch, 1, FZN_MESSAGES_ITEMS_AWAY, none_stays, NULL);
}

/* THE MONTHS `contact` HAS ITEMS IN, sec 2158, kept or set aside, each once. */
static int item_months(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t **months, size_t *n)
{
	static const fzn_buckets_kind_t KIND[2] = { FZN_BUCKETS_MESSAGES, FZN_BUCKETS_ASIDE };
	fzn_node_messages_t *nm = (fzn_node_messages_t *)ctx;
	fzn_bucket_t *list = NULL;
	size_t room = 0, count = 0, i, k, w;

	*months = NULL;
	*n = 0;
	for (k = 0; k < 2u; k++) {
		uint32_t *more;

		if (fzn_buckets_list_all(&nm->buckets, KIND[k], &list, &room, &count) != FZN_BUCKETS_OK
		    || !(more = realloc(*months, (*n + count + 1u) * sizeof(**months)))) {
			free(list);
			free(*months);
			*months = NULL;
			return 0;
		}
		*months = more;
		for (i = 0; i < count; i++) {
			if (!same_key(list[i].subject, contact))
				continue;
			for (w = 0; w < *n && (*months)[w] != list[i].month; w++)
				;
			if (w == *n)
				(*months)[(*n)++] = list[i].month;
		}
	}
	free(list);
	return 1;
}

static void kept_changed_late(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                              const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t stime, const uint8_t *text, size_t len);

/* A GROUP'S LINES NEVER SETTLE, sec 2007: delivered once sealed (sec 629).
 * A conversation that is a contact's, or nobody's here, does. */
static int settles_here(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN])
{
	const fzn_node_messages_t *nm = ctx;
	char group[FZN_CONTACT_NAME_MAX + 1u];
	size_t group_len = 0;
	fzn_contact_t c;

	return fzn_contact_get(nm->m.store, contact, &c) == FZN_CONTACT_OK
	       || fzn_node_group_name(nm->m.store, contact, group, &group_len) != FZN_CONTACT_OK;
}

/* THE ID A GROUP'S OTHER MEMBERS NAME THIS USER'S LINE BY, sec 1285 -- so
 * an edit naming it is let go when the line is taken back (sec 2080); one
 * to one, a line is named by its own. */
static int shared_id_here(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], const uint8_t device[FZN_PUBKEY_LEN],
                          const uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t out[FZN_MESSAGE_ID_LEN])
{
	const fzn_node_messages_t *nm = ctx;

	return !settles_here(ctx, contact) && members_id(nm, contact, device, id, out);
}

fzn_messages_err_t fzn_node_messages_init(fzn_node_messages_t *nm,
                                          const fzn_persist_ops_t *store,
                                          fzn_node_journal_t *journal, const uint8_t *issuer,
                                          const fzn_sign_ops_t *sign,
                                          const fzn_random_ops_t *rng,
                                          const fzn_aead_ops_t *aead,
                                          const fzn_hash_ops_t *hash, uint64_t (*now)(void))
{
	if (!nm || !store || !journal || !issuer || !sign || !rng || !aead || !hash || !now)
		return FZN_MESSAGES_ERR_MALFORMED;
	memset(nm, 0, sizeof(*nm));
	nm->m.store = store;
	nm->m.journal = journal;
	nm->m.issuer = issuer;
	nm->m.sign = sign;
	nm->m.rng = rng;
	nm->m.aead = aead;
	nm->m.hash = hash;
	nm->m.now = now;
	/* THE OWN ROOM FIRST, sec 704. */
	nm->devices = nm->own_devices;
	nm->cursors = nm->own_cursors;
	nm->at = nm->own_at;
	nm->work = nm->own_work;
	nm->devices_cap = FZN_MESSAGES_DEVICES_MAX;
	nm->lacks = nm->own_lacks;
	nm->gives = nm->own_gives;
	nm->keys_cap = FZN_NODE_MESSAGES_KEYS_MAX;
	nm->m.devices = (const uint8_t(*)[FZN_PUBKEY_LEN])nm->devices;
	nm->m.work = nm->work;
	nm->m.work_at = nm->at;
	nm->m.work_cap = nm->devices_cap;
	nm->buckets.store = store;
	nm->buckets.hash = hash;
	nm->items.add = item_add;
	nm->items.drop = item_drop;
	nm->items.sweep = item_sweep;
	nm->items.sweep_part = item_sweep_part;
	nm->items.months = item_months;
	nm->items.ctx = nm;
	nm->m.items = &nm->items;
	nm->m.settles = settles_here;
	nm->m.settles_ctx = nm;
	nm->m.shared_id = shared_id_here;
	nm->m.on_late_edit = kept_changed_late;
	nm->m.on_late_edit_ctx = nm;
	nm->m.shared_id_ctx = nm;
	return fzn_node_messages_devices(nm, NULL, 0u) == 1u ? FZN_MESSAGES_OK
	                                                     : FZN_MESSAGES_ERR_JOURNAL;
}

int fzn_node_messages_use_devices(fzn_node_messages_t *nm, uint8_t (*devices)[FZN_PUBKEY_LEN],
                                  fzn_node_message_cursor_t *cursors, uint64_t *at,
                                  fzn_messages_work_t *work, size_t cap)
{
	if (!nm || !devices || !cursors || !at || !work || cap < nm->m.device_count
	    || cap < nm->n_cursors || cap == 0u)
		return 0;
	memmove(devices, nm->devices, nm->m.device_count * sizeof(*devices));
	memmove(cursors, nm->cursors, nm->n_cursors * sizeof(*cursors));
	memset(work, 0, cap * sizeof(*work)); /* it holds nothing known yet */
	nm->devices = devices;
	nm->cursors = cursors;
	nm->at = at;
	nm->work = work;
	nm->devices_cap = cap;
	nm->devices_wanted = 0;
	nm->m.devices = (const uint8_t(*)[FZN_PUBKEY_LEN])devices;
	nm->m.work = work;
	nm->m.work_at = at;
	nm->m.work_cap = cap;
	return 1;
}

int fzn_node_messages_use_keys(fzn_node_messages_t *nm, fzn_node_message_key_t *lacks,
                               fzn_node_message_key_t *gives, size_t cap)
{
	if (!nm || !lacks || !gives || cap < nm->n_lacks || cap < nm->n_gives || cap == 0u)
		return 0;
	memmove(lacks, nm->lacks, nm->n_lacks * sizeof(*lacks));
	memmove(gives, nm->gives, nm->n_gives * sizeof(*gives));
	nm->lacks = lacks;
	nm->gives = gives;
	nm->keys_cap = cap;
	nm->keys_wanted = 0;
	/* KEYS DROPPED FOR WANT OF ROOM are noted again only by an absorb from
	 * each stream's base, which a start makes: so the noting goes back
	 * there, and every key is noted as after a start. */
	if (nm->dropped && nm->kept && !nm->kept->lost) {
		/* AS EVERY ONE IS KEPT, sec 2178, they are handed out again from there. */
		fzn_message_keys_again(nm->kept);
		nm->dropped = 0;
	}
	if (nm->dropped) {
		size_t k;

		for (k = 0; k < nm->n_cursors; k++) {
			nm->cursors[k].noted = fzn_node_journal_base(nm->m.journal, nm->cursors[k].key,
			                                             FZN_MESSAGE_STREAM)
			                       - 1u;
			nm->cursors[k].upto = nm->cursors[k].at;
		}
		nm->dropped = 0;
	}
	return 1;
}

size_t fzn_node_messages_devices(fzn_node_messages_t *nm, const uint8_t (*keys)[FZN_PUBKEY_LEN],
                                 size_t n)
{
	size_t i, j, count = 0;
	const size_t was = nm ? nm->m.device_count : 0u;
	int moved = 0;

	if (!nm || (!keys && n))
		return 0;
	/* MORE THAN THE ROOM, sec 704: said, for the caller to give it. */
	if (n + 1u > nm->devices_cap)
		nm->devices_wanted = n + 1u;
	for (i = 0; i <= n && count < nm->devices_cap; i++) {
		const uint8_t *key = i == 0u ? nm->m.issuer : keys[i - 1u];
		int listed = 0;

		for (j = 0; j < count && !listed; j++)
			listed = same_key(nm->devices[j], key);
		if (listed
		    || fzn_node_journal_follow_stream(nm->m.journal, key, FZN_MESSAGE_STREAM, NULL)
		               != FZN_NODE_JOURNAL_OK)
			continue;
		moved = moved || count >= was || !same_key(nm->devices[count], key);
		memcpy(nm->devices[count++], key, FZN_PUBKEY_LEN);
	}
	nm->m.device_count = count;
	/* HOW FAR EACH IS TAKEN IN is held by its place here (`cursor_of`), and a place a device had
	 * before another came or went would say what has been changed since at the other. */
	if (moved || count != was)
		for (i = 0; nm->m.work && i < nm->m.work_cap; i++)
			nm->m.work[i].known = 0;
	return count;
}

/* Whether `device`'s record at `seq` is a line's part with more to follow. */
static int line_continues(fzn_node_messages_t *nm, const uint8_t device[FZN_PUBKEY_LEN],
                          uint64_t seq)
{
	static uint8_t buf[FZN_RECORD_MAX_LEN];
	fzn_message_part_t p;
	fzn_record_t rec;

	return fzn_node_journal_read(nm->m.journal, device, FZN_MESSAGE_STREAM, seq, buf,
	                             sizeof(buf), &rec) == FZN_RECORD_STORE_OK
	       && fzn_record_kind(rec) == FZN_MESSAGE_LINE_KIND
	       && fzn_message_line_read(fzn_record_body(rec), fzn_record_body_len(rec), &p)
	       && p.part + 1u < p.parts;
}

/* EVERY CONVERSATION'S BUCKETS, a month each, ascending by contact, in a
 * list grown to fit and kept between calls (sec 791): a user keeps a
 * bucket per contact a month for ever, past any fixed room. */
static fzn_bucket_t *buckets;
static size_t buckets_room;

static int conversations_listed(fzn_node_messages_t *nm, size_t *n)
{
	return fzn_buckets_list_all(&nm->buckets, FZN_BUCKETS_MESSAGES, &buckets, &buckets_room, n)
	       == FZN_BUCKETS_OK;
}

fzn_messages_err_t fzn_node_messages_retell(fzn_node_messages_t *nm,
                                            fzn_node_messages_retelling_t *r, size_t budget,
                                            void (*each)(void *ctx,
                                                         const uint8_t contact[FZN_PUBKEY_LEN],
                                                         uint8_t direction,
                                                         const uint8_t id[FZN_MESSAGE_ID_LEN],
                                                         uint32_t epoch, const uint8_t *text,
                                                         size_t len),
                                            void *ctx, int *done)
{
	size_t n = 0, b;
	fzn_messages_err_t err;
	int more = 0;

	if (done)
		*done = 0;
	if (!nm || !r || !each || !done || budget == 0u)
		return FZN_MESSAGES_ERR_MALFORMED;
	if (!conversations_listed(nm, &n))
		return FZN_MESSAGES_ERR_BACKEND;
	for (b = 0; b < n && budget; b++) {
		const uint8_t *contact = buckets[b].subject;
		uint64_t from;
		int c = r->begun ? memcmp(contact, r->contact, FZN_PUBKEY_LEN) : 1;

		/* BEHIND THE WALK, or this conversation's months after its first. */
		if (c < 0 || (b > 0 && memcmp(buckets[b - 1u].subject, contact, FZN_PUBKEY_LEN) == 0))
			continue;
		if (c > 0) {
			memcpy(r->contact, contact, FZN_PUBKEY_LEN);
			r->at = 0;
			r->begun = 1;
		}
		/* ENDED ALREADY, a step ago: passed at no cost. */
		if (r->at == UINT64_MAX)
			continue;
		from = r->at;
		err = fzn_messages_retell(&nm->m, contact, &r->at, budget, each, ctx, &more);
		if (err != FZN_MESSAGES_OK)
			return err;
		if (more)
			return FZN_MESSAGES_OK;
		/* PAST THIS ONE, whose place is now its end: a step costs what it
		 * looked at, and at least one for the conversation. */
		budget -= r->at - from < budget ? (size_t)(r->at - from) : budget;
		budget -= budget ? 1u : 0u;
		r->at = UINT64_MAX;
	}
	*done = b == n;
	return FZN_MESSAGES_OK;
}

fzn_messages_err_t fzn_node_messages_give_up(fzn_node_messages_t *nm,
                                             int (*stands)(void *ctx,
                                                           const uint8_t contact[FZN_PUBKEY_LEN]),
                                             int (*removed)(void *ctx,
                                                            const uint8_t contact[FZN_PUBKEY_LEN]),
                                             void *ctx, size_t *marked)
{
	static fzn_message_t page[FZN_MESSAGES_PAGE_MAX];
	size_t n = 0, b, count, i;
	uint64_t at;
	fzn_messages_err_t err;
	int more;

	if (marked)
		*marked = 0;
	if (!nm || !stands || !marked)
		return FZN_MESSAGES_ERR_MALFORMED;
	/* EVERY CONVERSATION BY ITS BUCKETS, a month each, ascending by
	 * contact: one contact's months sit together, and are walked once. */
	if (!conversations_listed(nm, &n))
		return FZN_MESSAGES_ERR_BACKEND;
	for (b = 0; b < n; b++) {
		const uint8_t *contact = buckets[b].subject;
		int gone;

		if ((b > 0 && memcmp(buckets[b - 1u].subject, contact, FZN_PUBKEY_LEN) == 0)
		    || stands(ctx, contact))
			continue;
		/* A LINE STILL BEING SENT is given up only when its contact was
		 * removed: a key never a contact may be one the caller does not
		 * list yet, and its lines wait (sec 616). */
		gone = removed && removed(ctx, contact);
		for (at = 0, more = 1; more;) {
			count = 0;
			err = fzn_messages_owed(&nm->m, contact, FZN_MESSAGES_OWED_GIVE_UP, &at, page, FZN_MESSAGES_PAGE_MAX,
			                        &count, &more);
			if (err != FZN_MESSAGES_OK)
				return err;
			for (i = 0; i < count; i++) {
				if (page[i].state == 0u && !gone)
					continue;
				err = fzn_messages_mark(&nm->m, contact, FZN_MESSAGE_OUT, page[i].id,
				                        FZN_MESSAGE_NOT_DELIVERED);
				if (err != FZN_MESSAGES_OK)
					return err;
				(*marked)++;
			}
		}
	}
	return FZN_MESSAGES_OK;
}

void fzn_node_messages_skip(fzn_node_messages_t *nm, const uint8_t device[FZN_PUBKEY_LEN],
                            uint64_t to)
{
	size_t k;

	if (!nm || !device)
		return;
	for (k = 0; k < nm->n_cursors; k++)
		if (same_key(nm->cursors[k].key, device) && nm->cursors[k].at < to)
			nm->cursors[k].at = to;
}

int fzn_node_messages_back(fzn_node_messages_t *nm, const uint8_t device[FZN_PUBKEY_LEN], uint64_t to)
{
	size_t k;

	if (!nm || !device)
		return 0;
	for (k = 0; k < nm->n_cursors; k++)
		if (same_key(nm->cursors[k].key, device)) {
			fzn_node_message_cursor_t *c = &nm->cursors[k];

			c->at = c->at > to ? to : c->at;
			c->upto = c->upto > to ? to : c->upto;
			c->noted = c->noted > to ? to : c->noted;
		}
	return fzn_messages_back_note(&nm->m, device, to);
}

uint64_t fzn_node_messages_cut_point(fzn_node_messages_t *nm, const uint8_t device[FZN_PUBKEY_LEN],
                                     uint64_t older_than_ms)
{
	uint64_t base, below, absorbed = 0;
	size_t k;

	if (!nm || !nm->m.journal || !device)
		return 1u;
	base = fzn_node_journal_base(nm->m.journal, device, FZN_MESSAGE_STREAM);
	for (k = 0; k < nm->n_cursors; k++)
		if (same_key(nm->cursors[k].key, device))
			absorbed = nm->cursors[k].at;
	below = fzn_node_journal_cut_point(nm->m.journal, device, FZN_MESSAGE_STREAM, absorbed,
	                                   older_than_ms);
	/* THE LAST RECORD CUT ENDS A LINE. */
	while (below > base && line_continues(nm, device, below - 1u))
		below--;
	return below;
}

static int key_place_is(const fzn_node_message_key_t *k, const uint8_t contact[FZN_PUBKEY_LEN],
                        uint32_t epoch, const uint8_t device[FZN_PUBKEY_LEN])
{
	return k->epoch == epoch && same_key(k->contact, contact) && same_key(k->device, device);
}

/* Add a key's place to `list`, once; the room past is counted dropped. */
static void note_key(fzn_node_messages_t *nm, fzn_node_message_key_t *list, size_t *n,
                     const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                     const uint8_t device[FZN_PUBKEY_LEN])
{
	size_t i;

	for (i = 0; i < *n; i++)
		if (key_place_is(&list[i], contact, epoch, device))
			return;
	if (*n >= nm->keys_cap) {
		nm->dropped++;
		if (nm->keys_wanted < *n + 1u)
			nm->keys_wanted = *n + 1u;
		return;
	}
	memcpy(list[*n].contact, contact, FZN_PUBKEY_LEN);
	list[*n].epoch = epoch;
	memcpy(list[*n].device, device, FZN_PUBKEY_LEN);
	(*n)++;
}

static void drop_key(fzn_node_message_key_t *list, size_t *n,
                     const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                     const uint8_t device[FZN_PUBKEY_LEN])
{
	size_t i;

	for (i = 0; i < *n; i++)
		if (key_place_is(&list[i], contact, epoch, device)) {
			list[i] = list[--(*n)];
			return;
		}
}

/* A LINE'S KEY, SEEN: this node's own to give, or one to ask for -- another's, or
 * this node's own of before it was put back from a backup (sec 2184). One held is no
 * sign that none is lacked: a device's lines may be under two. */
static void seen(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                 const uint8_t device[FZN_PUBKEY_LEN], int held)
{
	fzn_node_messages_t *nm = (fzn_node_messages_t *)ctx;

	if (!held)
		note_key(nm, nm->lacks, &nm->n_lacks, contact, epoch, device);
	else if (same_key(device, nm->m.issuer))
		note_key(nm, nm->gives, &nm->n_gives, contact, epoch, device);
}

/* A KEY CAME, from the device or by asking: kept, and its place lacked no more unless a
 * line here is under another still (sec 2184). */
static fzn_messages_err_t key_came(fzn_node_messages_t *nm, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                                   const uint8_t device[FZN_PUBKEY_LEN], const uint8_t *key, int *was_new)
{
	const int waited = nm->opened && fzn_messages_key_wanted(&nm->m, contact, epoch, device);
	int new_here = 0;
	const fzn_messages_err_t err = fzn_messages_key_take(&nm->m, contact, epoch, device, key, &new_here);

	if (was_new)
		*was_new = new_here;
	if (err == FZN_MESSAGES_OK && !fzn_messages_key_wanted(&nm->m, contact, epoch, device))
		drop_key(nm->lacks, &nm->n_lacks, contact, epoch, device);
	if (err == FZN_MESSAGES_OK && waited && new_here)
		nm->opened(nm->opened_ctx, contact);
	return err;
}

static void placed(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                   const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq)
{
	fzn_node_messages_t *nm = (fzn_node_messages_t *)ctx;

	fzn_message_keys_note(nm->kept, contact, epoch, device, seq);
}

void fzn_node_messages_use_keys_kept(fzn_node_messages_t *nm, fzn_message_keys_t *kept)
{
	if (!nm)
		return;
	nm->kept = kept;
	nm->m.placed = kept ? placed : NULL;
	nm->m.placed_ctx = nm;
}

/* The id of `device`'s record `seq`: 1, or 0. */
static int record_id(fzn_node_messages_t *nm, const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq,
                     uint8_t id[FZN_RECORD_ID_LEN])
{
	uint8_t buf[FZN_RECORD_MAX_LEN];
	fzn_record_t rec;

	return fzn_node_journal_read(nm->m.journal, device, FZN_MESSAGE_STREAM, seq, buf, sizeof(buf), &rec)
	               == FZN_RECORD_STORE_OK
	       && fzn_record_id(rec, nm->m.hash, id) && !fzn_record_id_unknown(id);
}

/* THE KEYS A RUN BEFORE THIS ONE NOTED of `c`'s device, taken where the journal is still
 * the one it read, sec 2178: those lines need not be read for them. */
static void keys_kept_from(fzn_node_messages_t *nm, fzn_node_message_cursor_t *c)
{
	const fzn_message_keys_mark_t *mark = fzn_message_keys_mark_of(nm->kept, c->key);
	const uint64_t base = fzn_node_journal_base(nm->m.journal, c->key, FZN_MESSAGE_STREAM);
	uint8_t id[FZN_RECORD_ID_LEN];
	int same;

	if (!nm->kept)
		return;
	same = mark && mark->seq >= base
	       && mark->seq <= fzn_node_journal_received(nm->m.journal, c->key, FZN_MESSAGE_STREAM)
	       && record_id(nm, c->key, mark->seq, id) && memcmp(id, mark->id, sizeof(id)) == 0;
	fzn_message_keys_device(nm->kept, c->key, same, base);
	if (same)
		c->noted = mark->seq < c->upto ? mark->seq : c->upto;
}

int fzn_node_messages_keys_save(fzn_node_messages_t *nm, const char *path)
{
	fzn_message_keys_mark_t *marks;
	size_t k, n = 0;
	int ok;

	if (!nm || !nm->kept || !path || !(marks = calloc(nm->n_cursors + 1u, sizeof(*marks))))
		return 0;
	for (k = 0; k < nm->n_cursors; k++) {
		const fzn_node_message_cursor_t *c = &nm->cursors[k];
		const uint64_t seq = c->noted < c->upto ? c->noted : c->at;

		/* NONE LEFT in the journal, or nothing yet: nothing to say. */
		if (!seq || seq < fzn_node_journal_base(nm->m.journal, c->key, FZN_MESSAGE_STREAM)
		    || !record_id(nm, c->key, seq, marks[n].id))
			continue;
		memcpy(marks[n].device, c->key, FZN_PUBKEY_LEN);
		marks[n++].seq = seq;
	}
	ok = fzn_message_keys_save(nm->kept, marks, n, path, nm->m.sign, nm->m.hash);
	free(marks);
	return ok;
}

/* WHERE `device` WAS LAST ABSORBED TO, or -- `make` -- a cursor made where the
 * runs before this one had taken it in to, the keys of what is before that still
 * to be noted. NULL with no room, `devices_wanted` then set. */
static uint64_t *cursor_at(fzn_node_messages_t *nm, const uint8_t device[FZN_PUBKEY_LEN], int make)
{
	static size_t next;
	fzn_node_message_cursor_t *c;
	size_t k;

	/* THE NEXT AFTER THE LAST FOUND FIRST: an absorb goes through them in order, and looked
	 * through from the first for each, hundreds were looked through hundreds of times. */
	for (k = 0; k < nm->n_cursors; k++) {
		const size_t at = (next + k) % nm->n_cursors;

		if (same_key(nm->cursors[at].key, device)) {
			next = at + 1u;
			return &nm->cursors[at].at;
		}
	}
	if (!make)
		return NULL;
	if (nm->n_cursors >= nm->devices_cap) {
		if (nm->devices_wanted < nm->n_cursors + 1u)
			nm->devices_wanted = nm->n_cursors + 1u;
		return NULL;
	}
	c = &nm->cursors[nm->n_cursors++];
	memcpy(c->key, device, FZN_PUBKEY_LEN);
	c->noted = fzn_node_journal_base(nm->m.journal, device, FZN_MESSAGE_STREAM) - 1u;
	c->at = fzn_messages_taken_in(&nm->m, device);
	if (c->at > fzn_node_journal_received(nm->m.journal, device, FZN_MESSAGE_STREAM))
		c->at = fzn_node_journal_received(nm->m.journal, device, FZN_MESSAGE_STREAM);
	if (c->at < c->noted)
		c->at = c->noted;
	c->upto = c->at;
	keys_kept_from(nm, c);
	return &c->at;
}

/* HOW FAR `c`'S LINES ARE THERE TO BE LOOKED THROUGH for their keys: a stream set back for a
 * record that broke, sec 2178, has the rest once it has come again. */
static uint64_t notes_to(const fzn_node_messages_t *nm, const fzn_node_message_cursor_t *c)
{
	const uint64_t held = fzn_node_journal_received(nm->m.journal, c->key, FZN_MESSAGE_STREAM);

	return c->upto < held ? c->upto : held;
}

int fzn_node_messages_keys_left(const fzn_node_messages_t *nm)
{
	size_t k;

	if (nm && nm->kept && nm->kept->untold)
		return 1;
	for (k = 0; nm && k < nm->n_cursors; k++)
		if (nm->cursors[k].noted < notes_to(nm, &nm->cursors[k]))
			return 1;
	return 0;
}

fzn_messages_err_t fzn_node_messages_keys_step(fzn_node_messages_t *nm)
{
	size_t k, left = FZN_NODE_MESSAGES_KEYS_STEP;
	const fzn_message_keys_place_t *p;

	if (!nm)
		return FZN_MESSAGES_ERR_MALFORMED;
	/* THOSE A RUN BEFORE NOTED, each asked of the store as a line's own is. */
	for (; left && (p = fzn_message_keys_next(nm->kept)) != NULL; left--)
		fzn_messages_key_note(&nm->m, p->contact, p->epoch, p->device, seen, nm);
	for (k = 0; k < nm->n_cursors && left; k++) {
		fzn_node_message_cursor_t *c = &nm->cursors[k];
		const uint64_t from = c->noted, to = notes_to(nm, c);
		fzn_messages_err_t err;

		if (c->noted >= to)
			continue;
		err = fzn_messages_keys_note(&nm->m, c->key, &c->noted, to, left, seen, nm);
		if (err != FZN_MESSAGES_OK) {
			/* A RECORD THAT WILL NOT READ is passed, not stopped at for good. */
			c->noted++;
			return err;
		}
		left -= c->noted - from < left ? (size_t)(c->noted - from) : left;
	}
	return FZN_MESSAGES_OK;
}

fzn_messages_err_t fzn_node_messages_absorb(fzn_node_messages_t *nm,
                                            fzn_node_messages_tally_t *tally)
{
	size_t d, marks = 0;
	fzn_messages_err_t err;

	if (!nm || !tally)
		return FZN_MESSAGES_ERR_MALFORMED;
	memset(tally, 0, sizeof(*tally));
	/* EACH DEVICE FROM WHERE IT WAS LAST TAKEN IN TO, over all runs, and at a
	 * start the keys of the lines before that noted again (sec 547), a
	 * step here and the rest between the loop's other work (sec 2170): all
	 * of them read here held the loop 3 s at two hundred thousand. */
	for (d = 0; d < nm->m.device_count; d++) {
		const uint64_t *was = cursor_at(nm, nm->devices[d], 1);

		nm->at[d] = was ? *was : 0u;
	}
	err = fzn_messages_absorb(&nm->m, nm->at, seen, nm, &marks);
	if (err != FZN_MESSAGES_OK)
		return err;
	for (d = 0; d < nm->m.device_count; d++) {
		uint64_t *was = cursor_at(nm, nm->devices[d], 0);

		if (was) {
			/* ANOTHER DEVICE'S records only, sec 876: this node's own
			 * were told as the verb that wrote them answered `ok`, and
			 * counted again here they raised `message` twice for one
			 * line (fuzzypickles, 2026-11-04). */
			tally->read += *was != nm->at[d] && !same_key(nm->devices[d], nm->m.issuer);
			*was = nm->at[d];
		}
		/* STOPPED BELOW ITS END: at a record that will not read, sec 2440,
		 * which is looked at now and asked for again. */
		if (nm->at[d] < fzn_node_journal_received(nm->m.journal, nm->devices[d], FZN_MESSAGE_STREAM))
			tally->broken += (size_t)fzn_node_journal_doubt(nm->m.journal, nm->devices[d], FZN_MESSAGE_STREAM, nm->at[d] + 1u,
			                                                &tally->broke);
	}
	(void)fzn_node_messages_keys_step(nm);
	tally->marks = marks;
	tally->lacking = nm->n_lacks;
	return FZN_MESSAGES_OK;
}

fzn_messages_err_t fzn_node_messages_file(fzn_node_messages_t *nm,
                                          const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                                          const uint8_t *item, size_t len, int *waiting)
{
	uint8_t its_contact[FZN_PUBKEY_LEN];
	uint32_t its_epoch = 0;
	int wait = 0;
	fzn_messages_err_t err;

	if (waiting)
		*waiting = 0;
	if (!nm || !contact || !item)
		return FZN_MESSAGES_ERR_MALFORMED;
	/* A MONTH LET GO HERE takes nothing back, its key wanted least of all:
	 * the bucket is the mark, whichever way the month went. */
	if (fzn_buckets_gone(&nm->buckets, FZN_BUCKETS_MESSAGES, contact, epoch))
		return FZN_MESSAGES_ERR_GONE;
	err = fzn_messages_file(&nm->m, item, len, its_contact, &its_epoch, &wait);
	/* ONE CONVERSATION'S MONTH, WHERE IT CAME FROM: an item filed under
	 * another bucket would leave the two buckets' digests apart for good.
	 * Checked after filing, since only the store reads an item; one that
	 * was kept under its own bucket and offered under another is refused
	 * here and kept there, which is where it belongs. */
	if (err == FZN_MESSAGES_OK
	    && (!same_key(its_contact, contact) || its_epoch != epoch))
		return FZN_MESSAGES_ERR_REFUSED;
	if (err == FZN_MESSAGES_OK && wait) {
		const uint8_t *device = item + 3u + FZN_RECORD_OFF_ISSUER;

		note_key(nm, nm->lacks, &nm->n_lacks, contact, epoch, device);
		if (waiting)
			*waiting = 1;
	}
	return err;
}

void fzn_node_messages_pushed(fzn_node_messages_t *nm, const uint8_t contact[FZN_PUBKEY_LEN],
                              uint32_t epoch, const uint8_t *item, size_t len)
{
	uint8_t key[FZN_CONVERSATION_KEY_LEN];
	const uint8_t *device;

	if (!nm || !contact || !item || len < 3u + FZN_RECORD_OFF_ISSUER + FZN_PUBKEY_LEN)
		return;
	device = item + 3u + FZN_RECORD_OFF_ISSUER;
	if (!same_key(device, nm->m.issuer) || !fzn_messages_key_get(&nm->m, contact, epoch, device, 0u, key))
		return;
	memset(key, 0, sizeof(key));
	note_key(nm, nm->gives, &nm->n_gives, contact, epoch, device);
}

/* ---- keys between members ------------------------------------------------ */

/* THE FOUR KEYS MESSAGES ARE WRITTEN AND READ BY THE CODE situ GENERATES
 * from `messages/keys_wire.situ` (sec 1378): a writer through the edit
 * layer -- the count through its counter, each entry through `keys_at` --
 * and a reader through `required`, the view and `validate` before any
 * entry is read. */

/* ONE WANT's request: `n` places asked for. Its length. */
static size_t want_request(const fzn_node_message_key_t *asked, size_t n, uint8_t *request)
{
	const size_t len = FZN_NODE_MESSAGES_HEAD_LEN + n * FZN_NODE_MESSAGES_ENTRY_LEN;
	situ_msg_t m;
	situ_view_t v, e;
	size_t j;

	memset(request, 0, len);
	situ_msg_init(&m, request, (uint32_t)len);
	if (fzn_keys_wire_fzn_message_keys_want_view(&m, 0u, (uint32_t)len, &v) != SITU_OK)
		return 0;
	fzn_keys_wire_fzn_message_keys_want_version_set(v, FZN_CMD_MESSAGES);
	fzn_keys_wire_fzn_message_keys_want_type_set(v, FZN_NODE_MESSAGES_WANT);
	fzn_keys_wire_fzn_message_keys_want_count_set(&m, v, (uint8_t)n);
	for (j = 0; j < n; j++) {
		if (fzn_keys_wire_fzn_message_keys_want_keys_at(v, (uint32_t)j, &e) != SITU_OK)
			return 0;
		memcpy(fzn_keys_wire_fzn_message_key_wanted_contact_ptr(e), asked[j].contact, FZN_PUBKEY_LEN);
		fzn_keys_wire_fzn_message_key_wanted_epoch_set(e, asked[j].epoch);
		memcpy(fzn_keys_wire_fzn_message_key_wanted_device_ptr(e), asked[j].device, FZN_PUBKEY_LEN);
	}
	return len;
}

/* ITS ANSWER: each key it carries taken only for a place among the `n`
 * asked. 0 when it is not one. */
static int want_take(fzn_node_messages_t *nm, const fzn_node_message_key_t *asked, size_t n,
                     const uint8_t *reply, size_t reply_len, fzn_node_messages_tally_t *tally)
{
	size_t j, k, count;
	situ_msg_t m;
	situ_view_t v, held;
	uint32_t need = 0;

	/* THE ANSWER READ WHOLE FIRST, sec 1378: version, type, at most eight
	 * keys and nothing after the last the generated code's; no more keys
	 * than were asked for the codec's. */
	if (!reply || reply_len < FZN_NODE_MESSAGES_HEAD_LEN || reply_len > UINT32_MAX
	    || fzn_keys_wire_fzn_message_keys_required(reply, (uint32_t)reply_len, &need) != SITU_OK
	    || need != reply_len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
	if (fzn_keys_wire_fzn_message_keys_view(&m, 0u, (uint32_t)reply_len, &v) != SITU_OK
	    || fzn_keys_wire_fzn_message_keys_validate(v) != SITU_OK
	    || (count = fzn_keys_wire_fzn_message_keys_count_get(v)) > n)
		return 0;
	for (k = 0; k < count; k++) {
		const uint8_t *e, *device;
		uint32_t epoch;
		int was_asked = 0, was_new = 0;

		if (fzn_keys_wire_fzn_message_keys_keys_at(v, (uint32_t)k, &held) != SITU_OK)
			return 0;
		e = fzn_keys_wire_fzn_message_key_held_contact_ptr(held);
		epoch = fzn_keys_wire_fzn_message_key_held_epoch_get(held);
		device = fzn_keys_wire_fzn_message_key_held_device_ptr(held);

		for (j = 0; j < n && !was_asked; j++)
			was_asked = key_place_is(&asked[j], e, epoch, device);
		if (was_asked
		    && key_came(nm, e, epoch, device, fzn_keys_wire_fzn_message_key_held_key_ptr(held), &was_new)
		               == FZN_MESSAGES_OK
		    && was_new)
			tally->taken++;
	}
	return 1;
}

/* ONE GIVE's request: this node's own keys, the last `n` of the gives. Its
 * length; the keys in it are the caller's to wipe. */
static size_t give_request(fzn_node_messages_t *nm, size_t n, uint8_t *request)
{
	const size_t len = FZN_NODE_MESSAGES_HEAD_LEN + n * (FZN_PUBKEY_LEN + 4u + FZN_CONVERSATION_KEY_LEN);
	situ_msg_t m;
	situ_view_t v, e;
	size_t i;

	memset(request, 0, len);
	situ_msg_init(&m, request, (uint32_t)len);
	if (fzn_keys_wire_fzn_message_keys_give_view(&m, 0u, (uint32_t)len, &v) != SITU_OK)
		return 0;
	fzn_keys_wire_fzn_message_keys_give_version_set(v, FZN_CMD_MESSAGES);
	fzn_keys_wire_fzn_message_keys_give_type_set(v, FZN_NODE_MESSAGES_GIVE);
	fzn_keys_wire_fzn_message_keys_give_count_set(&m, v, (uint8_t)n);
	for (i = 0; i < n; i++) {
		const fzn_node_message_key_t *g = &nm->gives[nm->n_gives - 1u - i];

		if (fzn_keys_wire_fzn_message_keys_give_keys_at(v, (uint32_t)i, &e) != SITU_OK) {
			memset(request, 0, len);
			return 0;
		}
		memcpy(fzn_keys_wire_fzn_message_key_given_contact_ptr(e), g->contact, FZN_PUBKEY_LEN);
		fzn_keys_wire_fzn_message_key_given_epoch_set(e, g->epoch);
		/* A KEY NO LONGER HELD goes as zeros, as before. */
		if (!fzn_messages_key_get(&nm->m, g->contact, g->epoch, g->device, 0u,
		                          fzn_keys_wire_fzn_message_key_given_key_ptr(e)))
			memset(fzn_keys_wire_fzn_message_key_given_key_ptr(e), 0, FZN_CONVERSATION_KEY_LEN);
	}
	return len;
}

/* ---- the round with a member as steps, sec 636 ---------------------------- */

enum { KEYS_GIVE = 1, KEYS_WANT = 2, KEYS_DONE = 3 };

static int keys_end(fzn_node_messages_rounding_t *r, int *done, int ok)
{
	r->phase = KEYS_DONE;
	*done = 1;
	r->tally.lacking = r->nm->n_lacks;
	return ok;
}

/* How many keys of a place this node holds. */
static size_t keys_held(const fzn_node_messages_t *nm, const fzn_node_message_key_t *k)
{
	uint8_t key[FZN_CONVERSATION_KEY_LEN];
	size_t n = 0;

	while (n < FZN_MESSAGES_KEYS_A_PLACE && fzn_messages_key_get(&nm->m, k->contact, k->epoch, k->device, n, key))
		n++;
	memset(key, 0, sizeof(key));
	return n;
}

/* THE NEXT REQUEST: GIVE THIS NODE'S OWN, eight at a time -- a key the peer
 * took, or refused for holding another, is given no more: one member
 * holding it is enough for the rest to ask it there -- then ASK FOR WHAT
 * THIS NODE LACKS, eight at a time, from a copy of the list, since taking
 * a key reorders it. */
static int keys_next(fzn_node_messages_rounding_t *r, uint8_t *request, size_t *request_len,
                     int *done)
{
	fzn_node_messages_t *nm = r->nm;
	size_t l, t;

	/* AT MOST A REQUEST A BATCH of what can be given and lacked, and one of what is
	 * lacked not half full: a round past it is one whose list does not shrink, and
	 * ends as failed rather than asking for ever. */
	if (++r->asks > 3u * (FZN_NODE_MESSAGES_KEYS_MAX / FZN_NODE_MESSAGES_PER + 1u))
		return keys_end(r, done, 0);

	if (r->phase == KEYS_GIVE && nm->n_gives) {
		r->n = nm->n_gives < FZN_NODE_MESSAGES_PER ? nm->n_gives : FZN_NODE_MESSAGES_PER;
		/* WHICH THESE ARE, sec 2209: a line that comes while they are out puts its own
		 * key after them, and what goes from the list is what was sent. */
		for (l = 0; l < r->n; l++)
			r->asked[l] = nm->gives[nm->n_gives - 1u - l];
		r->sent = *request_len = give_request(nm, r->n, request);
		return 1;
	}
	if (r->phase == KEYS_GIVE) {
		r->phase = KEYS_WANT;
		/* THE FIRST FZN_NODE_MESSAGES_KEYS_MAX LACKED, sec 704: those
		 * answered are lacked no more, and the rest come in the rounds
		 * after. */
		r->total = 0;
		for (l = 0; l < nm->n_lacks; l++) {
			/* ONE MORE TIME THAN KEYS OF IT ARE HELD, sec 2184: the nth asking
			 * of a place is answered with its nth key, so a peer that holds one
			 * this node has not says it. */
			const size_t times = 1u + keys_held(nm, &nm->lacks[l]);

			if (r->total + times > FZN_NODE_MESSAGES_KEYS_MAX)
				break;
			for (t = 0; t < times; t++)
				r->asked[r->total++] = nm->lacks[l];
		}
		r->i = 0;
	}
	if (r->i < r->total) {
		r->n = r->total - r->i < FZN_NODE_MESSAGES_PER ? r->total - r->i : FZN_NODE_MESSAGES_PER;
		/* A PLACE'S ASKINGS IN ONE REQUEST: its nth is counted there. */
		while (r->i + r->n < r->total && r->n > 1u
		       && key_place_is(&r->asked[r->i + r->n], r->asked[r->i + r->n - 1u].contact,
		                       r->asked[r->i + r->n - 1u].epoch, r->asked[r->i + r->n - 1u].device))
			r->n--;
		*request_len = want_request(r->asked + r->i, r->n, request);
		return 1;
	}
	return keys_end(r, done, 1);
}

int fzn_node_messages_round_begin(fzn_node_messages_rounding_t *r, fzn_node_messages_t *nm,
                                  uint8_t *request, size_t cap, size_t *request_len, int *done)
{
	if (!r || !nm || !request || cap < FZN_NODE_MESSAGES_REQUEST_MAX || !request_len || !done)
		return 0;
	memset(&r->tally, 0, sizeof(r->tally));
	r->nm = nm;
	r->phase = KEYS_GIVE;
	r->sent = 0;
	r->asks = 0;
	*done = 0;
	return keys_next(r, request, request_len, done);
}

int fzn_node_messages_round_step(fzn_node_messages_rounding_t *r, const uint8_t *reply,
                                 size_t reply_len, uint8_t *request, size_t cap,
                                 size_t *request_len, int *done)
{
	if (!r || (r->phase != KEYS_GIVE && r->phase != KEYS_WANT) || !request
	    || cap < FZN_NODE_MESSAGES_REQUEST_MAX || !request_len || !done)
		return 0;
	*done = 0;
	if (r->phase == KEYS_GIVE) {
		/* A GIVE'S KEYS, wiped once it is answered or is not. */
		memset(request, 0, r->sent);
		situ_msg_t m;
		situ_view_t v;
		uint8_t taken, refused;
		size_t i;

		/* READ AS THE SCHEMA SAYS, sec 1378; no more answered than given
		 * the codec's. */
		if (!reply || reply_len != FZN_NODE_MESSAGES_GIVEN_LEN)
			return keys_end(r, done, 0);
		situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
		if (fzn_keys_wire_fzn_message_keys_given_view(&m, 0u, &v) != SITU_OK
		    || fzn_keys_wire_fzn_message_keys_given_validate(v) != SITU_OK)
			return keys_end(r, done, 0);
		taken = fzn_keys_wire_fzn_message_keys_given_taken_get(v);
		refused = fzn_keys_wire_fzn_message_keys_given_refused_get(v);
		if ((size_t)taken + refused > r->n)
			return keys_end(r, done, 0);
		r->tally.given += taken;
		r->tally.refused += refused;
		for (i = 0; i < r->n; i++)
			drop_key(r->nm->gives, &r->nm->n_gives, r->asked[i].contact, r->asked[i].epoch,
			         r->asked[i].device);
		return keys_next(r, request, request_len, done);
	}
	if (!want_take(r->nm, r->asked + r->i, r->n, reply, reply_len, &r->tally))
		return keys_end(r, done, 0);
	r->i += r->n;
	return keys_next(r, request, request_len, done);
}

int fzn_node_messages_round(fzn_node_messages_t *nm, fzn_node_messages_ask_t ask, void *ctx,
                            fzn_node_messages_tally_t *tally)
{
	static fzn_node_messages_rounding_t r;
	static uint8_t reply[FZN_NODE_MESSAGES_REPLY_MAX];
	uint8_t request[FZN_NODE_MESSAGES_REQUEST_MAX];
	size_t request_len = 0, reply_len;
	int ok, done = 0, answered;

	if (!nm || !ask || !tally)
		return 0;
	ok = fzn_node_messages_round_begin(&r, nm, request, sizeof(request), &request_len, &done);
	while (ok && !done) {
		/* Asked first, apart from the step: see `record/exchange.c`. */
		reply_len = 0;
		answered = ask(ctx, request, request_len, reply, sizeof(reply), &reply_len);
		ok = fzn_node_messages_round_step(&r, answered ? reply : NULL, reply_len, request,
		                                  sizeof(request), &request_len, &done);
		/* AN ANSWER'S KEYS, wiped once taken. */
		memset(reply, 0, sizeof(reply));
	}
	/* THE CALLER'S TALLY GAINS what this round did. */
	tally->given += r.tally.given;
	tally->refused += r.tally.refused;
	tally->taken += r.tally.taken;
	tally->lacking = nm->n_lacks;
	return ok;
}

static size_t answer_give(fzn_node_messages_t *nm, const uint8_t *sender, const uint8_t *request,
                          size_t request_len, uint8_t *reply, size_t reply_cap)
{
	size_t n, i, taken = 0, refused = 0;
	situ_msg_t m;
	situ_view_t v, e;
	uint32_t need = 0;

	/* READ AS THE SCHEMA SAYS, sec 1378: one to eight keys and nothing
	 * after the last. */
	if (reply_cap < FZN_NODE_MESSAGES_GIVEN_LEN || request_len > UINT32_MAX
	    || fzn_keys_wire_fzn_message_keys_give_required(request, (uint32_t)request_len, &need) != SITU_OK
	    || need != request_len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_keys_wire_fzn_message_keys_give_view(&m, 0u, (uint32_t)request_len, &v) != SITU_OK
	    || fzn_keys_wire_fzn_message_keys_give_validate(v) != SITU_OK)
		return 0;
	n = fzn_keys_wire_fzn_message_keys_give_count_get(v);
	/* AS THE GIVER'S OWN: a member gives the keys it drew, so the device a
	 * key is kept under is the sender, whatever else it might claim. */
	for (i = 0; i < n; i++) {
		if (fzn_keys_wire_fzn_message_keys_give_keys_at(v, (uint32_t)i, &e) == SITU_OK
		    && key_came(nm, fzn_keys_wire_fzn_message_key_given_contact_ptr(e),
		                fzn_keys_wire_fzn_message_key_given_epoch_get(e), sender,
		                fzn_keys_wire_fzn_message_key_given_key_ptr(e), NULL)
		               == FZN_MESSAGES_OK)
			taken++;
		else
			refused++;
	}
	situ_msg_init(&m, reply, FZN_NODE_MESSAGES_GIVEN_LEN);
	if (fzn_keys_wire_fzn_message_keys_given_view(&m, 0u, &v) != SITU_OK)
		return 0;
	fzn_keys_wire_fzn_message_keys_given_version_set(v, FZN_CMD_MESSAGES);
	fzn_keys_wire_fzn_message_keys_given_type_set(v, FZN_NODE_MESSAGES_GIVEN);
	fzn_keys_wire_fzn_message_keys_given_taken_set(v, (uint8_t)taken);
	fzn_keys_wire_fzn_message_keys_given_refused_set(v, (uint8_t)refused);
	return FZN_NODE_MESSAGES_GIVEN_LEN;
}

static size_t answer_want(fzn_node_messages_t *nm, const uint8_t *request, size_t request_len,
                          uint8_t *reply, size_t reply_cap)
{
	uint8_t key[FZN_CONVERSATION_KEY_LEN], is_held[FZN_NODE_MESSAGES_PER], nth[FZN_NODE_MESSAGES_PER] = { 0 };
	size_t n, i, held = 0, k = 0, len;
	situ_msg_t m, out;
	situ_view_t v, e, r, h;
	uint32_t need = 0;

	/* READ AS THE SCHEMA SAYS, sec 1378: one to eight places and nothing
	 * after the last. */
	if (request_len > UINT32_MAX
	    || fzn_keys_wire_fzn_message_keys_want_required(request, (uint32_t)request_len, &need) != SITU_OK
	    || need != request_len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_keys_wire_fzn_message_keys_want_view(&m, 0u, (uint32_t)request_len, &v) != SITU_OK
	    || fzn_keys_wire_fzn_message_keys_want_validate(v) != SITU_OK)
		return 0;
	n = fzn_keys_wire_fzn_message_keys_want_count_get(v);
	if (n > FZN_NODE_MESSAGES_PER || reply_cap < FZN_NODE_MESSAGES_HEAD_LEN + n * FZN_NODE_MESSAGES_HELD_LEN)
		return 0;
	/* WHICH ARE HELD, first, so the answer's count is written before its
	 * keys; each key looked up wiped at once. */
	for (i = 0; i < n; i++) {
		int is = fzn_keys_wire_fzn_message_keys_want_keys_at(v, (uint32_t)i, &e) == SITU_OK;
		size_t before;

		/* A PLACE ASKED AGAIN in the same request is asked for its next key (sec 2184). */
		for (before = 0; is && before < i; before++) {
			situ_view_t b;

			is = fzn_keys_wire_fzn_message_keys_want_keys_at(v, (uint32_t)before, &b) == SITU_OK;
			if (is
			    && same_key(fzn_keys_wire_fzn_message_key_wanted_contact_ptr(b),
			                fzn_keys_wire_fzn_message_key_wanted_contact_ptr(e))
			    && fzn_keys_wire_fzn_message_key_wanted_epoch_get(b)
			               == fzn_keys_wire_fzn_message_key_wanted_epoch_get(e)
			    && same_key(fzn_keys_wire_fzn_message_key_wanted_device_ptr(b),
			                fzn_keys_wire_fzn_message_key_wanted_device_ptr(e)))
				nth[i]++;
		}
		is_held[i] = is
		             && fzn_messages_key_get(&nm->m, fzn_keys_wire_fzn_message_key_wanted_contact_ptr(e),
		                                     fzn_keys_wire_fzn_message_key_wanted_epoch_get(e),
		                                     fzn_keys_wire_fzn_message_key_wanted_device_ptr(e), nth[i], key);
		held += is_held[i];
	}
	memset(key, 0, sizeof(key));
	len = FZN_NODE_MESSAGES_HEAD_LEN + held * FZN_NODE_MESSAGES_HELD_LEN;
	memset(reply, 0, len);
	situ_msg_init(&out, reply, (uint32_t)len);
	if (fzn_keys_wire_fzn_message_keys_view(&out, 0u, (uint32_t)len, &r) != SITU_OK)
		return 0;
	fzn_keys_wire_fzn_message_keys_version_set(r, FZN_CMD_MESSAGES);
	fzn_keys_wire_fzn_message_keys_type_set(r, FZN_NODE_MESSAGES_KEYS);
	fzn_keys_wire_fzn_message_keys_count_set(&out, r, (uint8_t)held);
	for (i = 0; i < n; i++) {
		if (!is_held[i])
			continue;
		if (fzn_keys_wire_fzn_message_keys_want_keys_at(v, (uint32_t)i, &e) != SITU_OK
		    || fzn_keys_wire_fzn_message_keys_keys_at(r, (uint32_t)k++, &h) != SITU_OK
		    || !fzn_messages_key_get(&nm->m, fzn_keys_wire_fzn_message_key_wanted_contact_ptr(e),
		                             fzn_keys_wire_fzn_message_key_wanted_epoch_get(e),
		                             fzn_keys_wire_fzn_message_key_wanted_device_ptr(e), nth[i],
		                             fzn_keys_wire_fzn_message_key_held_key_ptr(h))) {
			memset(reply, 0, len);
			return 0;
		}
		memcpy(fzn_keys_wire_fzn_message_key_held_contact_ptr(h),
		       fzn_keys_wire_fzn_message_key_wanted_contact_ptr(e), FZN_PUBKEY_LEN);
		fzn_keys_wire_fzn_message_key_held_epoch_set(h, fzn_keys_wire_fzn_message_key_wanted_epoch_get(e));
		memcpy(fzn_keys_wire_fzn_message_key_held_device_ptr(h),
		       fzn_keys_wire_fzn_message_key_wanted_device_ptr(e), FZN_PUBKEY_LEN);
	}
	return len;
}

static size_t answer_holds(fzn_node_messages_t *nm, const uint8_t *request, size_t request_len,
                           uint8_t *reply, size_t reply_cap);

size_t fzn_node_messages_remote(void *ctx, const uint8_t *sender, const uint8_t *request,
                                size_t request_len, uint8_t *reply, size_t reply_cap)
{
	fzn_node_messages_t *nm = (fzn_node_messages_t *)ctx;

	if (!nm || !sender || !request || !reply || request_len < FZN_NODE_MESSAGES_HEAD_LEN
	    || request[0] != FZN_CMD_MESSAGES)
		return 0;
	if (request[1] == FZN_NODE_MESSAGES_GIVE)
		return answer_give(nm, sender, request, request_len, reply, reply_cap);
	if (request[1] == FZN_NODE_MESSAGES_WANT)
		return answer_want(nm, request, request_len, reply, reply_cap);
	if (request[1] == FZN_NODE_MESSAGES_HOLDS)
		return answer_holds(nm, request, request_len, reply, reply_cap);
	return 0;
}

/* ---- delivery to a contact, sec 613 --------------------------------------- */

/* ONE LINE'S OFFER, into `request`: its length, or 0 for a line no offer
 * can carry. Built by the code situ generates from
 * `messages/deliver_wire.situ` (sec 1377). */
static size_t offer_request(const fzn_message_t *line, uint8_t *request)
{
	uint32_t wrote = 0;

	if (fzn_deliver_wire_fzn_message_deliver_build(request, FZN_NODE_MESSAGES_DELIVER_MAX, FZN_CMD_MESSAGES,
	                                               FZN_NODE_MESSAGES_DELIVER, line->id, line->stime,
	                                               (const uint8_t *)line->text, (uint32_t)line->text_len,
	                                               &wrote)
	    != SITU_OK)
		return 0;
	return wrote;
}

/* ITS OUTCOME: 2 settled, 1 held, 0 refused, -1 unanswered (`reply` NULL)
 * or answered with anything but line `id`'s DELIVERED. */
static int offer_outcome(const uint8_t *reply, size_t reply_len, const uint8_t *id)
{
	situ_msg_t m;
	situ_view_t v;

	/* READ AS THE SCHEMA SAYS, sec 1377: version, type and an outcome of
	 * at most SETTLED the generated validate's. */
	if (!reply || reply_len != FZN_NODE_MESSAGES_DELIVERED_LEN)
		return -1;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
	if (fzn_deliver_wire_fzn_message_delivered_view(&m, 0u, &v) != SITU_OK
	    || fzn_deliver_wire_fzn_message_delivered_validate(v) != SITU_OK
	    || memcmp(fzn_deliver_wire_fzn_message_delivered_id_ptr(v), id, FZN_MESSAGE_ID_LEN) != 0)
		return -1;
	switch (fzn_deliver_wire_fzn_message_delivered_outcome_get(v)) {
	case FZN_NODE_MESSAGES_SETTLED:
		return 2;
	case FZN_NODE_MESSAGES_HELD:
		return 1;
	case FZN_NODE_MESSAGES_REFUSED:
		return 0;
	}
	return -1;
}

/* ---- delivery as steps, sec 636 ------------------------------------------ */

static fzn_messages_err_t deliver_end(fzn_node_messages_delivering_t *d, int *done,
                                      fzn_messages_err_t err)
{
	d->live = 0;
	*done = 1;
	return err;
}

int fzn_node_messages_read_mark_parse(const char *text, size_t len, uint64_t *stime)
{
	const size_t pre = sizeof(FZN_NODE_READ_MARK_PREFIX) - 1u;
	uint64_t v = 0;
	size_t i;

	if (!text || !stime || len <= pre || len > pre + 20u || memcmp(text, FZN_NODE_READ_MARK_PREFIX, pre))
		return 0;
	for (i = pre; i < len; i++) {
		if (text[i] < '0' || text[i] > '9' || v > (UINT64_MAX - 9u) / 10u)
			return 0;
		v = v * 10u + (uint64_t)(text[i] - '0');
	}
	*stime = v;
	return 1;
}

size_t fzn_node_messages_read_mark_write(uint64_t stime, char *out, size_t cap)
{
	const int n = out ? snprintf(out, cap, FZN_NODE_READ_MARK_PREFIX "%llu", (unsigned long long)stime) : -1;

	return n > 0 && (size_t)n < cap ? (size_t)n : 0u;
}

/* THE READ MARK DUE, sec 1269: where this user tells the contact of its
 * reading, and has read further than this device last told -- the line's
 * id and its sender's time, found newest first. */
int fzn_node_messages_read_due(fzn_node_messages_t *nm, const uint8_t contact[FZN_PUBKEY_LEN],
                               uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t *stime)
{
	static fzn_message_t page[FZN_MESSAGES_PAGE_MAX];
	uint8_t told[FZN_MESSAGE_ID_LEN];
	fzn_messages_place_t place;
	size_t off = 0, count, i;
	int more = 1;

	memset(&place, 0, sizeof(place));

	if (!nm || !contact || !id || !stime || !nm->tells_read || !nm->tells_read(nm->tells_read_ctx, contact)
	    || !fzn_messages_read_position(&nm->m, contact, id)
	    || (fzn_messages_told_at(&nm->m, contact, told) && !memcmp(told, id, FZN_MESSAGE_ID_LEN)))
		return 0;
	/* FOUND WITHIN TEN PAGES: the line read up to is the newest in, as a rule. */
	for (; more && off < 10u * FZN_MESSAGES_PAGE_MAX; off += count) {
		count = 0;
		if (fzn_messages_page_after(&nm->m, contact, &place, page, FZN_MESSAGES_PAGE_MAX, &count, &more)
		            != FZN_MESSAGES_OK
		    || !count)
			return 0;
		for (i = 0; i < count; i++)
			if (page[i].direction == FZN_MESSAGE_IN && !memcmp(page[i].id, id, FZN_MESSAGE_ID_LEN)) {
				*stime = page[i].stime;
				return 1;
			}
	}
	return 0;
}

/* ITS REQUEST, to a contact, sent once the lines are offered. */
static int read_due(fzn_node_messages_delivering_t *d, uint8_t *request, size_t *request_len)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	uint64_t stime = 0;

	if (!fzn_node_messages_read_due(d->nm, d->contact, id, &stime))
		return 0;
	request[0] = FZN_CMD_MESSAGES;
	request[1] = FZN_NODE_MESSAGES_READ;
	memcpy(request + 2, id, FZN_MESSAGE_ID_LEN);
	fzn_put_be64(request + 2 + FZN_MESSAGE_ID_LEN, stime);
	memcpy(d->id, id, FZN_MESSAGE_ID_LEN);
	d->telling = 1;
	*request_len = FZN_NODE_MESSAGES_READ_LEN;
	return 1;
}

/* THE NEXT LINE TO OFFER, from the index place `d->at` on, its offer
 * written; or the end. One line is read at a time, by place, and the place
 * moves past it: a line marked since is passed by its place, not counted
 * out of a page that has changed. Every line still owed is reached, however
 * deep (sec 613). */
static fzn_messages_err_t deliver_next(fzn_node_messages_delivering_t *d, uint8_t *request,
                                       size_t *request_len, int *done)
{
	static fzn_message_t line;
	fzn_node_messages_t *nm = d->nm;
	size_t count;
	fzn_messages_err_t err;
	int more;

	for (;;) {
		count = 0;
		more = 0;
		err = fzn_messages_owed(&nm->m, d->contact, d->settle ? FZN_MESSAGES_OWED_SETTLE : FZN_MESSAGES_OWED_SEND,
		                        &d->at, &line, 1u, &count, &more);
		if (err != FZN_MESSAGES_OK)
			return deliver_end(d, done, err);
		/* THE LINES OFFERED: the read mark, once, where one is due. */
		if (!count && more)
			continue;
		if (!count)
			return !d->told && read_due(d, request, request_len) ? FZN_MESSAGES_OK
			                                                     : deliver_end(d, done, FZN_MESSAGES_OK);
		/* STILL BEING SENT, or delivered and due for settlement. */
		if (!line.readable)
			continue;
		/* THIS DEVICE'S, OR ONE IT TAKES OVER: the writer gone, sec 616. */
		if (!same_key(line.device, nm->m.issuer)
		    && !(nm->takes_over && nm->takes_over(nm->takes_over_ctx, line.device, line.id)))
			continue;
		/* A LINE NO OFFER CAN CARRY is passed over, not offered empty. */
		if ((*request_len = offer_request(&line, request)) == 0u)
			continue;
		d->tally.sent++;
		memcpy(d->id, line.id, FZN_MESSAGE_ID_LEN);
		d->state = line.state;
		return FZN_MESSAGES_OK;
	}
}

fzn_messages_err_t fzn_node_messages_deliver_begin(fzn_node_messages_delivering_t *d,
                                                   fzn_node_messages_t *nm,
                                                   const uint8_t contact[FZN_PUBKEY_LEN],
                                                   int settle, uint8_t *request, size_t cap,
                                                   size_t *request_len, int *done)
{
	if (!d || !nm || !contact || !request || cap < FZN_NODE_MESSAGES_DELIVER_MAX
	    || !request_len || !done)
		return FZN_MESSAGES_ERR_MALFORMED;
	memset(d, 0, sizeof(*d));
	d->nm = nm;
	memcpy(d->contact, contact, FZN_PUBKEY_LEN);
	d->settle = settle;
	d->live = 1;
	*done = 0;
	return deliver_next(d, request, request_len, done);
}

fzn_messages_err_t fzn_node_messages_deliver_step(fzn_node_messages_delivering_t *d,
                                                  const uint8_t *reply, size_t reply_len,
                                                  uint8_t *request, size_t cap,
                                                  size_t *request_len, int *done)
{
	fzn_messages_err_t err;
	int got;

	if (!d || !d->live || !request || cap < FZN_NODE_MESSAGES_DELIVER_MAX || !request_len
	    || !done)
		return FZN_MESSAGES_ERR_MALFORMED;
	*done = 0;
	/* THE READ MARK'S ANSWER: taken, it is not told again. */
	if (d->telling) {
		d->telling = 0;
		d->told = 1;
		if (reply && reply_len == FZN_NODE_MESSAGES_READ_TAKEN_LEN && reply[0] == FZN_CMD_MESSAGES
		    && reply[1] == FZN_NODE_MESSAGES_READ_TAKEN && !memcmp(reply + 2, d->id, FZN_MESSAGE_ID_LEN)
		    && reply[2 + FZN_MESSAGE_ID_LEN] == 1u)
			(void)fzn_messages_told(&d->nm->m, d->contact, d->id);
		return deliver_end(d, done, FZN_MESSAGES_OK);
	}
	got = offer_outcome(reply, reply_len, d->id);
	if (got < 0) {
		d->tally.unanswered++;
		return deliver_end(d, done, FZN_MESSAGES_OK);
	}
	if (got == 0) {
		d->tally.refused++;
		return deliver_end(d, done, FZN_MESSAGES_OK);
	}
	/* HELD AGAIN of a line delivered already changes nothing. NOR ONE SETTLED, given up or
	 * unsent WHILE THE ROUND OFFERED IT (fuzzypickles, 2026-12-24): `d->state` is as the round
	 * began, and `delivered` written over a line marked settled meanwhile owed it again. */
	if (got != 2) {
		const uint8_t now = fzn_messages_state(&d->nm->m, d->contact, FZN_MESSAGE_OUT, d->id);

		if (now == FZN_MESSAGE_SETTLED || now == FZN_MESSAGE_NOT_DELIVERED || now == FZN_MESSAGE_UNSENT
		    || now == FZN_MESSAGE_TAKEN_OUT)
			return deliver_end(d, done, FZN_MESSAGES_OK);
	}
	if (got == 2 || d->state != FZN_MESSAGE_DELIVERED) {
		err = fzn_messages_mark(&d->nm->m, d->contact, FZN_MESSAGE_OUT, d->id,
		                        got == 2 ? FZN_MESSAGE_SETTLED : FZN_MESSAGE_DELIVERED);
		if (err != FZN_MESSAGES_OK)
			return deliver_end(d, done, err);
		if (got == 2)
			d->tally.settled++;
		else
			d->tally.delivered++;
		d->nm->fresh = 1;
	}
	return deliver_next(d, request, request_len, done);
}

fzn_messages_err_t fzn_node_messages_deliver(fzn_node_messages_t *nm,
                                             const uint8_t contact[FZN_PUBKEY_LEN], int settle,
                                             fzn_node_messages_ask_t ask, void *ctx,
                                             fzn_node_messages_delivery_t *tally)
{
	static fzn_node_messages_delivering_t d;
	uint8_t request[FZN_NODE_MESSAGES_DELIVER_MAX], reply[FZN_NODE_MESSAGES_DELIVERED_LEN + 8u];
	size_t request_len = 0, reply_len;
	fzn_messages_err_t err;
	int done = 0, answered;

	if (tally)
		memset(tally, 0, sizeof(*tally));
	if (!nm || !contact || !ask || !tally)
		return FZN_MESSAGES_ERR_MALFORMED;
	err = fzn_node_messages_deliver_begin(&d, nm, contact, settle, request, sizeof(request),
	                                      &request_len, &done);
	while (err == FZN_MESSAGES_OK && !done) {
		/* Asked first, apart from the step: see `record/exchange.c`. */
		reply_len = 0;
		answered = ask(ctx, request, request_len, reply, sizeof(reply), &reply_len);
		err = fzn_node_messages_deliver_step(&d, answered ? reply : NULL, reply_len, request,
		                                     sizeof(request), &request_len, &done);
	}
	*tally = d.tally;
	return err;
}

size_t fzn_node_messages_contact(fzn_node_messages_t *nm, const uint8_t contact[FZN_PUBKEY_LEN],
                                 int keeps, const uint8_t *request, size_t request_len,
                                 uint8_t *reply, size_t reply_cap)
{
	const uint8_t *id, *text;
	size_t text_len;
	uint64_t stime;
	int written = 0;
	uint8_t outcome;
	uint32_t wrote = 0;

	if (!nm || !contact || !request || !reply || request_len < 2u || request[0] != FZN_CMD_MESSAGES
	    || reply_cap < FZN_NODE_MESSAGES_DELIVERED_LEN)
		return 0;
	/* THE CONTACT READ THIS USER'S LINES, sec 1269: kept where the
	 * conversation is kept here, as a line is. */
	if (request[1] == FZN_NODE_MESSAGES_READ && request_len == FZN_NODE_MESSAGES_READ_LEN) {
		const int took = keeps && fzn_messages_seen(&nm->m, contact, request + 2,
		                                            fzn_get_be64(request + 2 + FZN_MESSAGE_ID_LEN))
		                                  == FZN_MESSAGES_OK;

		if (took)
			nm->fresh = 1;
		reply[0] = FZN_CMD_MESSAGES;
		reply[1] = FZN_NODE_MESSAGES_READ_TAKEN;
		memcpy(reply + 2, request + 2, FZN_MESSAGE_ID_LEN);
		reply[2 + FZN_MESSAGE_ID_LEN] = (uint8_t)took;
		return FZN_NODE_MESSAGES_READ_TAKEN_LEN;
	}
	if (request[1] != FZN_NODE_MESSAGES_DELIVER)
		return 0;
	if (request_len < FZN_NODE_MESSAGES_DELIVER_HEAD_LEN || request_len > UINT32_MAX)
		return 0;
	/* READ AS THE SCHEMA SAYS, sec 1377: version, type, a text of at most
	 * 512 bytes, and THE TEXT IS THE REST, exactly -- a length that
	 * disagrees is not a line. */
	{
		situ_msg_t m;
		situ_view_t v;
		uint32_t need = 0;

		if (fzn_deliver_wire_fzn_message_deliver_required(request, (uint32_t)request_len, &need) != SITU_OK
		    || need != request_len)
			return 0;
		situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
		if (fzn_deliver_wire_fzn_message_deliver_view(&m, 0u, (uint32_t)request_len, &v) != SITU_OK
		    || fzn_deliver_wire_fzn_message_deliver_validate(v) != SITU_OK)
			return 0;
		id = fzn_deliver_wire_fzn_message_deliver_id_ptr(v);
		stime = fzn_deliver_wire_fzn_message_deliver_stime_get(v);
		text = fzn_deliver_wire_fzn_message_deliver_text_ptr(v);
		text_len = fzn_deliver_wire_fzn_message_deliver_text_len_get(v);
	}
	if (keeps) {
		/* HELD ALREADY IS HELD: a re-offer files nothing twice. */
		if (fzn_messages_import(&nm->m, contact, FZN_MESSAGE_IN, id, stime, (const char *)text, text_len,
		                        &written)
		    != FZN_MESSAGES_OK)
			return 0;
		if (written) {
			nm->fresh = 1;
			memcpy(nm->filed, id, FZN_MESSAGE_ID_LEN);
			nm->filed_new = 1;
		}
		/* AN UNSEND FROM THE CONTACT, sec 1284: their own line, sent
		 * within the hour before it by their clock, let go here -- where
		 * this user has unsend on. Filed as a line either way, so it
		 * settles as one; never listed. */
		{
			uint8_t target[FZN_MESSAGE_ID_LEN];
			uint64_t target_stime = 0;

			if (written && fzn_message_unsend_parse((const char *)text, text_len, target)
			    && nm->unsends && nm->unsends(nm->unsends_ctx)
			    && fzn_messages_line_stime(&nm->m, contact, FZN_MESSAGE_IN, target, &target_stime)
			    && stime >= target_stime && stime - target_stime <= FZN_MESSAGE_UNSEND_WINDOW_MS
			    && fzn_messages_unsend(&nm->m, contact, FZN_MESSAGE_IN, target) == FZN_MESSAGES_OK)
				nm->fresh = 1;
		}
	}
	outcome = !keeps ? FZN_NODE_MESSAGES_REFUSED
	          : fzn_messages_state(&nm->m, contact, FZN_MESSAGE_IN, id) == FZN_MESSAGE_SETTLED
	                  ? FZN_NODE_MESSAGES_SETTLED
	                  : FZN_NODE_MESSAGES_HELD;
	if (fzn_deliver_wire_fzn_message_delivered_build(reply, (uint32_t)reply_cap, FZN_CMD_MESSAGES,
	                                                 FZN_NODE_MESSAGES_DELIVERED, id, outcome, &wrote)
	    != SITU_OK)
		return 0;
	return wrote;
}

uint8_t fzn_node_messages_taken_out(fzn_node_messages_t *nm, const uint8_t contact[FZN_PUBKEY_LEN], int keeps,
                                    const uint8_t device[FZN_PUBKEY_LEN], const uint8_t id[FZN_MESSAGE_ID_LEN],
                                    uint64_t stime, const char *text, size_t len)
{
	uint8_t writer[FZN_PUBKEY_LEN];
	int readable = 0;

	if (!nm || !contact || !device || !id || (!text && len) || !keeps)
		return FZN_NODE_MESSAGES_TOLD_REFUSED;
	if (fzn_messages_held(&nm->m, contact, FZN_MESSAGE_OUT, id)) {
		if (fzn_messages_state(&nm->m, contact, FZN_MESSAGE_OUT, id) == FZN_MESSAGE_TAKEN_OUT)
			return FZN_NODE_MESSAGES_TOLD_MARKED;
		/* THE DEVICE'S OWN, TAKEN IN HERE BEFORE IT WAS OUT and never readable, its key never
		 * come: a line this user never saw, listed as theirs. Marked, and opened with the text
		 * told (a host that started and synced with the thief before the person took it out,
		 * fuzznet's NAS runs). */
		if (fzn_messages_line_writer(&nm->m, contact, FZN_MESSAGE_OUT, id, writer, &readable) && !readable
		    && memcmp(writer, device, FZN_PUBKEY_LEN) == 0) {
			if (fzn_messages_mark(&nm->m, contact, FZN_MESSAGE_OUT, id, FZN_MESSAGE_TAKEN_OUT) != FZN_MESSAGES_OK
			    || fzn_messages_line_open(&nm->m, contact, FZN_MESSAGE_OUT, id, text, len) != FZN_MESSAGES_OK)
				return FZN_NODE_MESSAGES_TOLD_REFUSED;
			nm->fresh = 1;
			return FZN_NODE_MESSAGES_TOLD_FILED;
		}
		/* A LINE OF THIS USER'S BY THAT ID STANDS: the device wrote it while it was this
		 * user's, its text shared, or another of theirs did. */
		return FZN_NODE_MESSAGES_TOLD_OWN;
	}
	/* THE MARK FIRST: a line kept with no mark on it would be this user's own, still being
	 * sent -- delivered from here, and said as theirs -- were the second write cut off. */
	if (fzn_messages_mark(&nm->m, contact, FZN_MESSAGE_OUT, id, FZN_MESSAGE_TAKEN_OUT) != FZN_MESSAGES_OK
	    || fzn_messages_write(&nm->m, contact, FZN_MESSAGE_OUT, id, stime, text, len) != FZN_MESSAGES_OK)
		return FZN_NODE_MESSAGES_TOLD_REFUSED;
	nm->fresh = 1;
	return FZN_NODE_MESSAGES_TOLD_FILED;
}

/* ---- settlement, sec 615 ---------------------------------------------------- */

/* A MEMBER'S HOLDS, answered: whether this host holds the item, or keeps
 * none of that conversation's lines. */
static size_t answer_holds(fzn_node_messages_t *nm, const uint8_t *request, size_t request_len,
                           uint8_t *reply, size_t reply_cap)
{
	const uint8_t *contact, *id;
	situ_msg_t m;
	situ_view_t v;
	uint32_t wrote = 0;
	uint8_t answer;

	if (request_len != FZN_NODE_MESSAGES_HOLDS_LEN || reply_cap < FZN_NODE_MESSAGES_HOLDING_LEN)
		return 0;
	/* READ AND ANSWERED AS THE SCHEMA SAYS, sec 1377. */
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_deliver_wire_fzn_message_holds_view(&m, 0u, &v) != SITU_OK
	    || fzn_deliver_wire_fzn_message_holds_validate(v) != SITU_OK)
		return 0;
	contact = fzn_deliver_wire_fzn_message_holds_contact_ptr(v);
	id = fzn_deliver_wire_fzn_message_holds_item_ptr(v);
	answer = fzn_buckets_has(&nm->buckets, FZN_BUCKETS_MESSAGES, id) ? FZN_NODE_MESSAGES_HOLDS_IT
	         : nm->keeps && !nm->keeps(nm->keeps_ctx, contact)     ? FZN_NODE_MESSAGES_DECLINES
	                                                               : FZN_NODE_MESSAGES_LACKS;
	if (fzn_deliver_wire_fzn_message_holding_build(reply, (uint32_t)reply_cap, FZN_CMD_MESSAGES,
	                                               FZN_NODE_MESSAGES_HOLDING, id, answer, &wrote)
	    != SITU_OK)
		return 0;
	return wrote;
}

size_t fzn_node_messages_typing_write(int typing, uint8_t *out, size_t cap)
{
	uint32_t wrote = 0;

	if (!out || cap < FZN_NODE_MESSAGES_TYPING_LEN
	    || fzn_deliver_wire_fzn_message_typing_build(out, (uint32_t)cap, FZN_CMD_MESSAGES,
	                                                 FZN_NODE_MESSAGES_TYPING, typing ? 1u : 0u, &wrote)
	               != SITU_OK)
		return 0;
	return wrote;
}

int fzn_node_messages_typing_read(const uint8_t *bytes, size_t len, int *typing)
{
	situ_msg_t m;
	situ_view_t v;

	if (!bytes || !typing || len != FZN_NODE_MESSAGES_TYPING_LEN || bytes[0] != FZN_CMD_MESSAGES
	    || bytes[1] != FZN_NODE_MESSAGES_TYPING)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);
	if (fzn_deliver_wire_fzn_message_typing_view(&m, 0u, &v) != SITU_OK
	    || fzn_deliver_wire_fzn_message_typing_validate(v) != SITU_OK)
		return 0;
	*typing = fzn_deliver_wire_fzn_message_typing_typing_get(v);
	return 1;
}

/* ONE MEMBER ASKED: its answer, or -1 for none that reads. */
static int ask_holds(const fzn_node_messages_member_t *member,
                     const uint8_t contact[FZN_PUBKEY_LEN], const uint8_t id[FZN_BUCKETS_ID_LEN])
{
	uint8_t request[FZN_NODE_MESSAGES_HOLDS_LEN], reply[FZN_NODE_MESSAGES_HOLDING_LEN + 8u];
	size_t reply_len = 0;
	situ_msg_t m;
	situ_view_t v;
	uint32_t wrote = 0;

	if (!member->ask
	    || fzn_deliver_wire_fzn_message_holds_build(request, (uint32_t)sizeof(request), FZN_CMD_MESSAGES,
	                                                FZN_NODE_MESSAGES_HOLDS, contact, id, &wrote)
	               != SITU_OK)
		return -1;
	/* THE ANSWER READ AS THE SCHEMA SAYS, sec 1377: version, type and an
	 * answer of at most DECLINES the generated validate's. */
	if (!member->ask(member->ctx, request, sizeof(request), reply, sizeof(reply), &reply_len)
	    || reply_len != FZN_NODE_MESSAGES_HOLDING_LEN)
		return -1;
	situ_msg_init(&m, reply, (uint32_t)reply_len);
	if (fzn_deliver_wire_fzn_message_holding_view(&m, 0u, &v) != SITU_OK
	    || fzn_deliver_wire_fzn_message_holding_validate(v) != SITU_OK
	    || memcmp(fzn_deliver_wire_fzn_message_holding_item_ptr(v), id, FZN_BUCKETS_ID_LEN) != 0)
		return -1;
	return fzn_deliver_wire_fzn_message_holding_answer_get(v);
}

fzn_messages_err_t fzn_node_messages_settle(fzn_node_messages_t *nm,
                                            const fzn_node_messages_member_t *members,
                                            size_t n_members, size_t cap,
                                            fzn_node_messages_settlement_t *tally)
{
	static fzn_message_t page[FZN_MESSAGES_PAGE_MAX];
	static uint8_t item[FZN_MESSAGES_ITEM_MAX];
	/* ITS OWN LIST, sec 2193: a verb answered while a member is asked lists the
	 * conversations into `buckets`, and may move it. */
	static fzn_bucket_t *listed;
	static size_t listed_room;
	size_t n = 0, b, count, i, k, len;
	uint64_t at;
	fzn_messages_err_t err;
	int more;

	if (tally)
		memset(tally, 0, sizeof(*tally));
	if (!nm || (!members && n_members) || !tally)
		return FZN_MESSAGES_ERR_MALFORMED;
	if (fzn_buckets_list_all(&nm->buckets, FZN_BUCKETS_MESSAGES, &listed, &listed_room, &n) != FZN_BUCKETS_OK)
		return FZN_MESSAGES_ERR_BACKEND;
	for (b = 0; b < n; b++) {
		const uint8_t *contact = listed[b].subject;

		if (b > 0 && memcmp(listed[b - 1u].subject, contact, FZN_PUBKEY_LEN) == 0)
			continue;
		/* FILED HERE, NOT YET SETTLED: the host that took a contact's line
		 * is the one that settles it. */
		for (at = 0, more = 1; more;) {
			count = 0;
			err = fzn_messages_owed(&nm->m, contact, FZN_MESSAGES_OWED_FILED, &at, page, FZN_MESSAGES_PAGE_MAX,
			                        &count, &more);
			if (err != FZN_MESSAGES_OK)
				return err;
			for (i = 0; i < count; i++) {
				uint8_t id[FZN_BUCKETS_ID_LEN];
				int all = 1;

				if (tally->weighed == cap)
					return FZN_MESSAGES_OK;
				tally->weighed++;
				len = 0;
				if (fzn_messages_line_item(&nm->m, page[i].device, page[i].seq, item,
				                           sizeof(item), &len)
				            != FZN_MESSAGES_OK
				    || !fzn_buckets_id(nm->m.hash, item, len, id)) {
					tally->waiting++;
					continue;
				}
				for (k = 0; k < n_members && all; k++) {
					int got = ask_holds(&members[k], contact, id);

					all = got == FZN_NODE_MESSAGES_HOLDS_IT
					      || got == FZN_NODE_MESSAGES_DECLINES;
				}
				if (!all) {
					tally->waiting++;
					continue;
				}
				err = fzn_messages_mark(&nm->m, contact, FZN_MESSAGE_IN, page[i].id,
				                        FZN_MESSAGE_SETTLED);
				if (err != FZN_MESSAGES_OK)
					return err;
				tally->settled++;
				nm->fresh = 1;
			}
		}
	}
	return FZN_MESSAGES_OK;
}

/* ---- the verbs ------------------------------------------------------------ */

/* WHO: a contact's name, or a key in hex. */
static int who_ambiguous;
static int who_no_group; /* the same, for an `@GROUP` not held here */

static int who(const fzn_node_messages_t *nm, const uint8_t *w, size_t w_len,
               uint8_t key[FZN_PUBKEY_LEN])
{
	fzn_contact_t c;
	fzn_contact_err_t err;

	who_ambiguous = 0;
	who_no_group = 0;
	if (parse_hex(w, w_len, key, FZN_PUBKEY_LEN))
		return 1;
	/* `@NAME` IS A GROUP, sec 629: its conversation is keyed by its id. */
	if (w_len > 1u && w[0] == '@') {
		err = fzn_node_group_find(nm->m.store, (const char *)w + 1, w_len - 1u, key);
		who_no_group = err == FZN_CONTACT_ERR_ABSENT;
		return err == FZN_CONTACT_OK;
	}
	err = fzn_contact_find(nm->m.store, (const char *)w, w_len, &c);
	who_ambiguous = err == FZN_CONTACT_ERR_AMBIGUOUS;
	if (err != FZN_CONTACT_OK)
		return 0;
	memcpy(key, c.key, FZN_PUBKEY_LEN);
	return 1;
}

int fzn_node_messages_who(const fzn_node_messages_t *nm, const char *w, size_t w_len,
                          uint8_t key[FZN_PUBKEY_LEN])
{
	int ok;

	if (!nm || !w || !w_len)
		return 0;
	ok = who(nm, (const uint8_t *)w, w_len, key);
	who_ambiguous = 0;
	who_no_group = 0;
	return ok;
}

/* A `who` THAT FAILED, answered: a name two people share is no mistake of the
 * line's, and is said as what it is, sec 893. */
static size_t who_refused(char *reply, size_t cap, const char *usage)
{
	if (who_ambiguous) {
		who_ambiguous = 0;
		return say(reply, cap, FZN_REPLY_ERROR, fzn_contact_err_str(FZN_CONTACT_ERR_AMBIGUOUS));
	}
	/* NOR IS A GROUP NOT HELD HERE, sec 1096: said as the usage line, it
	 * read to fuzzypickles as though `@ID` were malformed. */
	if (who_no_group) {
		who_no_group = 0;
		return say(reply, cap, FZN_REPLY_ERROR, "no such group here");
	}
	return say(reply, cap, FZN_REPLY_MALFORMED, usage);
}

static int direction_of(const uint8_t *w, size_t w_len, uint8_t *d)
{
	if (is_word(w, w_len, "out"))
		*d = FZN_MESSAGE_OUT;
	else if (is_word(w, w_len, "in"))
		*d = FZN_MESSAGE_IN;
	else
		return 0;
	return 1;
}

static const char *const STATES[] = { "-", "delivered", "settled", "handed-over",
	                              "not-delivered", "read", "unsent", "taken-out", "disowned" };

/* A LINE'S STATE AS LISTED, sec 1269: a line this user sent, at or before
 * the contact's seen position, is read -- worked out here, never stored,
 * so it follows the newest telling and nothing marks each line. 5 read. */
#define LISTED_READ 5u
/* TAKEN BACK BY ITS SENDER, sec 1284: 6 as listed, the store's UNSENT. */
#define LISTED_UNSENT 6u
/* SENT FROM A DEVICE TAKEN OUT, sec 2043: 7 as listed, never read nor delivered as this
 * user's own line would be. */
#define LISTED_TAKEN_OUT 7u
/* DISOWNED BY ITS WRITER'S PERSON, sec 2062: 8 as listed, a line that came in and that its
 * writer's person says a device they took out sent. */
#define LISTED_DISOWNED 8u
static uint8_t listed_state(const fzn_node_messages_t *nm, const fzn_message_t *p)
{
	uint64_t seen = 0;

	if (p->state == FZN_MESSAGE_UNSENT)
		return LISTED_UNSENT;
	if (p->state == FZN_MESSAGE_TAKEN_OUT)
		return LISTED_TAKEN_OUT;
	if (p->state == FZN_MESSAGE_DISOWNED)
		return LISTED_DISOWNED;
	if (p->direction == FZN_MESSAGE_OUT && fzn_messages_seen_at(&nm->m, p->contact, &seen) && p->stime <= seen)
		return LISTED_READ;
	/* A GROUP'S LINE, read by any member (sec 1273). */
	if (p->direction == FZN_MESSAGE_OUT && fzn_messages_read_by(&nm->m, p->contact, p->stime))
		return LISTED_READ;
	return p->state <= FZN_MESSAGE_NOT_DELIVERED ? p->state : 0u;
}

static int state_of(const uint8_t *w, size_t w_len, uint8_t *s)
{
	uint8_t i;

	for (i = FZN_MESSAGE_DELIVERED; i <= FZN_MESSAGE_NOT_DELIVERED; i++)
		if (is_word(w, w_len, STATES[i])) {
			*s = i;
			return 1;
		}
	return 0;
}

/* `WHO out|in ID`, common to add and set. */
static int line_of(const fzn_node_messages_t *nm, const uint8_t **at, size_t *left,
                   uint8_t contact[FZN_PUBKEY_LEN], uint8_t *direction,
                   uint8_t id[FZN_MESSAGE_ID_LEN])
{
	const uint8_t *w;
	size_t w_len;

	return fzn_next_word_before_text(at, left, &w, &w_len) && who(nm, w, w_len, contact)
	       && fzn_next_word_before_text(at, left, &w, &w_len) && direction_of(w, w_len, direction)
	       && fzn_next_word_before_text(at, left, &w, &w_len) && parse_hex(w, w_len, id, FZN_MESSAGE_ID_LEN);
}

/* A TEXT STAGED IN A FILE OF THIS HOST'S, `path`, read into `out`: 1, as many bytes as it has
 * and `cap` takes -- so a caller gives one byte past the most it holds, and refuses a text too
 * long whole rather than cutting it; 0 where it would not open; -1 for no path. AN ABSOLUTE ONE
 * ONLY, sec 651: a relative one is read in the daemon's working directory, which no client sees. */
static int text_from_file(const uint8_t *path, size_t path_len, char *out, size_t cap, size_t *len)
{
	char name[512];
	FILE *f;

	if (path_len == 0u || path_len >= sizeof(name) || memchr(path, '\0', path_len) || path[0] != '/')
		return -1;
	memcpy(name, path, path_len);
	name[path_len] = '\0';
	f = fopen(name, "rb");
	if (!f)
		return 0;
	*len = fread(out, 1u, cap, f);
	(void)fclose(f);
	return 1;
}

static const char WORDS_TOO_LONG[] = "a file goes with at most 244 bytes of words";
_Static_assert(FZN_ATTACHMENT_WORDS_MAX == 244u, "what is said of a file's words is how many it goes with");

/* THE LINE THAT SENDS THE FILE `root` HELD HERE, sec 794, its reference written from the key and
 * the length held, with the words that come with it, if any (sec 2290), into `out`, NUL ended:
 * 1; 0 refused and -1 malformed, `*why` saying which. */
static int file_line(fzn_node_messages_t *nm, const uint8_t root[FZN_ATTACHMENT_ROOT_LEN], const char *name, size_t name_len,
                     const char *words, size_t words_len, char *out, size_t cap, size_t *len, const char **why)
{
	char ref[FZN_ATTACHMENT_REF_MAX + 1u];
	size_t ref_len = 0;
	fzn_attachment_t a;

	memset(&a, 0, sizeof(a));
	if (!root || !name_len || name_len > FZN_ATTACHMENT_NAME_MAX) {
		*why = "an attachment's name is 1 to 64 bytes";
		return -1;
	}
	if (words_len > FZN_ATTACHMENT_WORDS_MAX) {
		*why = WORDS_TOO_LONG;
		return -1;
	}
	memcpy(a.root, root, sizeof(a.root));
	memcpy(a.name, name, name_len);
	a.name_len = name_len;
	if (!nm->file_of || !nm->file_of(nm->file_of_ctx, a.root, a.key, &a.size)) {
		*why = "no such file is held here";
		return 0;
	}
	if (!fzn_attachment_format(&a, ref, sizeof(ref), &ref_len)
	    || !(*len = fzn_message_caption_write(ref, ref_len, words, words_len, out, cap))) {
		*why = "a name an attachment does not carry: 1 to 64 bytes, no separator, "
		       "control byte, leading dot or edge space";
		return -1;
	}
	return 1;
}

/* THE SAME OF ONE TEXT, as the binary requests carry it: the name, and after a newline the
 * words. No name holds a newline, so one with nothing after it is refused as a name. */
static int file_line_of(fzn_node_messages_t *nm, const uint8_t *root, const char *text, size_t text_len, char *out,
                        size_t cap, size_t *len, const char **why)
{
	const char *line_end = text && text_len ? memchr(text, '\n', text_len - 1u) : NULL;
	const size_t name_len = line_end ? (size_t)(line_end - text) : text_len;

	return file_line(nm, root, text, name_len, line_end ? line_end + 1 : NULL, line_end ? text_len - name_len - 1u : 0u,
	                 out, cap, len, why);
}

static size_t add(fzn_node_messages_t *nm, const uint8_t *at, size_t left, char *reply,
                  size_t cap)
{
	static const char USAGE[] =
	        "add message WHO out|in ID [at MS] TEXT | file PATH | attach ROOT NAME [reply LINE] "
	        "[words WORDS | words-file PATH], or add message WHO out ID later MS ...";
	static char text[FZN_MESSAGE_TEXT_MAX + 1u];
	uint8_t contact[FZN_PUBKEY_LEN], id[FZN_MESSAGE_ID_LEN], direction = 0;
	uint64_t stime = nm->m.now();
	const uint8_t *w, *rest;
	size_t w_len, rest_left, len = 0, i;
	fzn_messages_err_t err;
	int first, later = 0;

	if (!line_of(nm, &at, &left, contact, &direction, id))
		return who_refused(reply, cap, USAGE);
	rest = at;
	rest_left = left;
	/* ALONE EITHER IS WHAT THE LINE SAYS: a person writes "later". */
	if (fzn_next_word_before_text(&rest, &rest_left, &w, &w_len) && (is_word(w, w_len, "at") || is_word(w, w_len, "later")) && rest_left) {
		later = is_word(w, w_len, "later");
		if (!fzn_next_word_before_text(&rest, &rest_left, &w, &w_len) || w_len == 0u || w_len > 19u || !rest_left
		    || (later && direction != FZN_MESSAGE_OUT))
			return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
		for (stime = 0, i = 0; i < w_len; i++) {
			if (w[i] < '0' || w[i] > '9')
				return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
			stime = (stime * 10u) + (uint64_t)(w[i] - '0');
		}
		at = rest;
		left = rest_left;
	}
	rest = at;
	rest_left = left;
	first = fzn_next_word_before_text(&rest, &rest_left, &w, &w_len);
	if (first && is_word(w, w_len, "file")) {
		const int got = text_from_file(rest, rest_left, text, sizeof(text), &len);

		if (got < 0)
			return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
		if (!got)
			return say(reply, cap, FZN_REPLY_ERROR, "the file would not open");
		if (len > FZN_MESSAGE_TEXT_MAX)
			return refuse(reply, cap, FZN_MESSAGES_ERR_TEXT);
	} else if (first && is_word(w, w_len, "attach")) {
		/* A FILE HELD HERE, SENT AS AN ATTACHMENT, sec 794: its reference
		 * written by fuzznet, from the key and length it holds. */
		uint8_t answers[FZN_MESSAGE_ID_LEN], file_root[FZN_ATTACHMENT_ROOT_LEN];
		char file_name[FZN_ATTACHMENT_NAME_MAX], words[FZN_ATTACHMENT_WORDS_MAX + 1u];
		size_t file_name_len = 0, words_len = 0;
		const char *why = NULL;
		int replying = 0, wrote;

		if (!fzn_next_word_before_text(&rest, &rest_left, &w, &w_len)
		    || !parse_hex(w, w_len, file_root, sizeof(file_root))
		    || !fzn_next_word_before_text(&rest, &rest_left, &w, &w_len)
		    || !unescape(w, w_len, file_name, sizeof(file_name), &file_name_len))
			return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
		/* IN REPLY TO A LINE, sec 1395, fuzzypickles' ask: `reply LINE`
		 * after the name, the line written `fzn:reply/LINE ` before the
		 * reference, as a sticker sent in reply is (sec 1355), so it is
		 * granted and fetched as the plain line is. */
		first = rest_left ? fzn_next_word_before_text(&rest, &rest_left, &w, &w_len) : 0;
		if (first && is_word(w, w_len, "reply")) {
			if (!fzn_next_word_before_text(&rest, &rest_left, &w, &w_len)
			    || !parse_hex(w, w_len, answers, sizeof(answers)))
				return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
			replying = 1;
			first = rest_left ? fzn_next_word_before_text(&rest, &rest_left, &w, &w_len) : 0;
		}
		/* WITH WORDS, sec 2290: one escaped word, or in a file where they do not fit a
		 * request escaped, as a text has the two. */
		if (first) {
			const int in_file = is_word(w, w_len, "words-file");
			const int got = in_file ? text_from_file(rest, rest_left, words, sizeof(words), &words_len) : 1;

			if (got < 0 || !rest_left || (!in_file && !is_word(w, w_len, "words")))
				return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
			if (!got)
				return say(reply, cap, FZN_REPLY_ERROR, "the file would not open");
			if (!in_file && memchr(rest, ' ', rest_left))
				return say(reply, cap, FZN_REPLY_MALFORMED, "a text's spaces are written %20");
			if (!in_file && !unescape(rest, rest_left, words, sizeof(words), &words_len))
				return say(reply, cap, FZN_REPLY_MALFORMED, WORDS_TOO_LONG);
		} else if (rest_left) {
			return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
		}
		wrote = file_line(nm, file_root, file_name, file_name_len, words, words_len, text, sizeof(text), &len, &why);
		memset(words, 0, sizeof(words));
		if (wrote <= 0)
			return say(reply, cap, wrote ? FZN_REPLY_MALFORMED : FZN_REPLY_ERROR, why);
		if (replying) {
			char answered[FZN_MESSAGE_TEXT_MAX + 1u];
			size_t answered_len = fzn_message_reply_write(answers, text, len, answered,
			                                              sizeof(answered));

			if (answered_len == 0u || answered_len > FZN_MESSAGE_TEXT_MAX)
				return refuse(reply, cap, FZN_MESSAGES_ERR_TEXT);
			memcpy(text, answered, answered_len);
			len = answered_len;
			memset(answered, 0, sizeof(answered));
		}
	} else if (memchr(at, ' ', left)) {
		/* TEXT IS ONE ESCAPED WORD, sec 651, a space written %20: a raw
		 * one let a text that began `file ` be read as the file form, and
		 * a local file's contents sent in its place. */
		return say(reply, cap, FZN_REPLY_MALFORMED, "a text's spaces are written %20");
	} else if (!unescape(at, left, text, FZN_MESSAGE_TEXT_MAX, &len)) {
		return say(reply, cap, FZN_REPLY_MALFORMED, "a text past 512 bytes, or a bad escape");
	}
	/* AN UNSEND IS `remove message`'s to write, sec 1284, held to its hour
	 * and its setting; never a line a client writes as text. */
	{
		uint8_t named[FZN_MESSAGE_ID_LEN];

		if (fzn_message_unsend_parse(text, len, named)) {
			memset(text, 0, sizeof(text));
			return say(reply, cap, FZN_REPLY_MALFORMED, "a line is taken back by remove message WHO ID");
		}
	}
	/* NOR WHAT THIS USER SAYS OF HOW LONG LINES STAY, sec 2160: `set message` does what it
	 * says and says it, and one without the other is a promise nobody keeps. */
	{
		uint32_t seconds = 0;

		if (fzn_message_fade_parse(text, len, &seconds)) {
			memset(text, 0, sizeof(text));
			return say(reply, cap, FZN_REPLY_MALFORMED, "how long lines stay is said by set message WHO fade SECONDS");
		}
	}
	/* FOR LATER, sec 2186: kept until then, and refused now for what would refuse it now. */
	if (later) {
		const char *why = NULL;
		const int kept = fzn_node_messages_later(nm, contact, id, stime, 0, NULL, text, len, &why);

		memset(text, 0, sizeof(text));
		return kept > 0 ? say(reply, cap, FZN_REPLY_OK, NULL)
		                : say(reply, cap, kept < 0 ? FZN_REPLY_MALFORMED : FZN_REPLY_ERROR, why);
	}
	/* NO EDIT OF A LINE TAKEN BACK, sec 2080: its words went with it, and
	 * new ones would be kept only to be let go. A group's line by its
	 * shared id, as listed, or by its own (sec 1285). */
	if (direction == FZN_MESSAGE_OUT) {
		uint8_t named[FZN_MESSAGE_ID_LEN], own[FZN_MESSAGE_ID_LEN], shared[FZN_MESSAGE_ID_LEN];
		char group_name[FZN_CONTACT_NAME_MAX + 1u];
		size_t group_name_len = 0, head = 0;

		if (fzn_message_edit_parse(text, len, named, &head)) {
			memcpy(own, named, FZN_MESSAGE_ID_LEN);
			if (fzn_node_group_name(nm->m.store, contact, group_name, &group_name_len) == FZN_CONTACT_OK)
				(void)find_own(nm, contact, named, own, shared);
			if (fzn_messages_state(&nm->m, contact, FZN_MESSAGE_OUT, own) == FZN_MESSAGE_UNSENT) {
				memset(text, 0, sizeof(text));
				return say(reply, cap, FZN_REPLY_DENIED, "that line was taken back, and its words with it");
			}
		}
	}
	if (direction == FZN_MESSAGE_OUT && nm->refuses) {
		const char *why = nm->refuses(nm->refuses_ctx, contact);

		if (why) {
			memset(text, 0, sizeof(text));
			return say(reply, cap, FZN_REPLY_ERROR, why);
		}
	}
	/* THE SAME LINE ASKED AGAIN, sec 2027: a client that waited out its
	 * answer sends it again under its id, and is answered as the first was,
	 * nothing written twice. */
	if (fzn_messages_written_lately(&nm->m, contact, direction, id)) {
		memset(text, 0, sizeof(text));
		return say(reply, cap, FZN_REPLY_OK, NULL);
	}
	err = fzn_messages_write(&nm->m, contact, direction, id, stime, text, len);
	memset(text, 0, sizeof(text));
	if (err != FZN_MESSAGES_OK)
		return refuse(reply, cap, err);
	nm->fresh = 1;
	return say(reply, cap, FZN_REPLY_OK, NULL);
}

/* `get message WHO fade`, sec 2160: `ok MINE THEIRS AT` -- how many seconds this user's
 * devices keep a line of it, how many the other side last said theirs do, and when it
 * did, ms, 0 for never; in a group, what an admin last said of it, this user included. */
static size_t fade_get(fzn_node_messages_t *nm, const uint8_t contact[FZN_PUBKEY_LEN], char *reply, size_t cap)
{
	fzn_message_term_t t[FZN_MESSAGE_TERMS_MAX];
	char group_name[FZN_CONTACT_NAME_MAX + 1u], detail[64];
	size_t n = 0, group_name_len = 0;
	uint32_t theirs, ours;
	uint64_t theirs_at, ours_at;
	int k;

	if (!nm->fade_get)
		return say(reply, cap, FZN_REPLY_DENIED, "lines stay here: this build lets none go after a time");
	if (!nm->fade_get(nm->fade_ctx, contact, t, &n))
		n = 0;
	fzn_messages_fade_said(&nm->m, contact, &theirs, &theirs_at, &ours, &ours_at);
	if (ours_at > theirs_at
	    && fzn_node_group_name(nm->m.store, contact, group_name, &group_name_len) == FZN_CONTACT_OK) {
		theirs = ours;
		theirs_at = ours_at;
	}
	k = snprintf(detail, sizeof(detail), "%lu %lu %llu", (unsigned long)(n ? t[n - 1u].seconds : 0u),
	             (unsigned long)theirs, (unsigned long long)theirs_at);
	return k > 0 && (size_t)k < sizeof(detail) ? answer(reply, cap, FZN_REPLY_OK, detail, (size_t)k) : 0u;
}

/* `set message WHO fade SECONDS`, sec 2160: this user's devices let a line go that long after
 * it, from now on, 0 to keep them again; and the other side told by a line, so that both see
 * it. In a group an admin's line says it for the group, and any other member's choice is
 * their own and told to nobody. */
static size_t fade_set(fzn_node_messages_t *nm, const uint8_t contact[FZN_PUBKEY_LEN], const uint8_t *at, size_t left,
                       char *reply, size_t cap)
{
	fzn_message_term_t t[FZN_MESSAGE_TERMS_MAX];
	char group_name[FZN_CONTACT_NAME_MAX + 1u], text[32];
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t n = 0, w_len, group_name_len = 0, len;
	const uint8_t *w;
	uint64_t now = nm->m.now(), theirs_at, ours_at;
	uint32_t seconds = 0, theirs, ours;
	const uint32_t least = nm->fade_min ? nm->fade_min : FZN_MESSAGE_FADE_MIN_S;
	const char *why;
	fzn_messages_err_t err;
	int group;

	if (!nm->fade_get || !nm->fade_put)
		return say(reply, cap, FZN_REPLY_DENIED, "lines stay here: this build lets none go after a time");
	if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || left || w_len > 8u)
		return say(reply, cap, FZN_REPLY_MALFORMED, "set message WHO fade SECONDS, 0 to keep them");
	for (len = 0; len < w_len; len++) {
		if (w[len] < '0' || w[len] > '9')
			return say(reply, cap, FZN_REPLY_MALFORMED, "set message WHO fade SECONDS, 0 to keep them");
		seconds = seconds * 10u + (uint32_t)(w[len] - '0');
	}
	if (seconds && (seconds < least || seconds > FZN_MESSAGE_FADE_MAX_S))
		return say(reply, cap, FZN_REPLY_MALFORMED, "a line stays from five minutes to a year");
	group = fzn_node_group_name(nm->m.store, contact, group_name, &group_name_len) == FZN_CONTACT_OK;
	if (!nm->fade_get(nm->fade_ctx, contact, t, &n))
		n = 0;
	/* THIS USER'S DEVICES FIRST: told and not done would be a promise broken. */
	fzn_message_terms_say(t, &n, seconds, now);
	if ((why = nm->fade_put(nm->fade_ctx, contact, t, n)) != NULL)
		return say(reply, cap, FZN_REPLY_DENIED, why);
	fzn_messages_fade_said(&nm->m, contact, &theirs, &theirs_at, &ours, &ours_at);
	if ((ours_at ? ours == seconds : !seconds) && !(group && theirs_at > ours_at && theirs != seconds))
		return say(reply, cap, FZN_REPLY_OK, NULL);
	if (group && (!nm->fade_speaks || !nm->fade_speaks(nm->fade_ctx, contact)))
		return say(reply, cap, FZN_REPLY_OK, NULL);
	if (!nm->m.rng || !nm->m.rng->fill(nm->m.rng->ctx, id, sizeof(id))
	    || !(len = fzn_message_fade_write(seconds, text, sizeof(text))))
		return say(reply, cap, FZN_REPLY_ERROR, "done here, and the other side would not be told: ask again");
	if ((err = fzn_messages_write(&nm->m, contact, FZN_MESSAGE_OUT, id, now, text, len)) != FZN_MESSAGES_OK)
		return refuse(reply, cap, err);
	nm->fresh = 1;
	return say(reply, cap, FZN_REPLY_OK, NULL);
}

/* `set message WHO disown ID`, sec 2062: a line in this user's name that a device they took out
 * sent, and a contact told back, which they say was not theirs -- the contact asked to mark it
 * so, or in a group each member who is a contact. Only such a line: this user's own words
 * are theirs to take back (`remove message`), not to disown. */
static size_t disown(fzn_node_messages_t *nm, const uint8_t contact[FZN_PUBKEY_LEN], const uint8_t *at, size_t left,
                     char *reply, size_t cap)
{
	static const char USAGE[] = "set message WHO disown ID";
	uint8_t id[FZN_MESSAGE_ID_LEN];
	char group_name[FZN_CONTACT_NAME_MAX + 1u], detail[48];
	size_t group_name_len = 0;
	const uint8_t *w;
	size_t w_len;
	int group;
	long asked;

	if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || !parse_hex(w, w_len, id, FZN_MESSAGE_ID_LEN) || left)
		return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
	/* A GROUP'S LINE BY THE ID THE LISTING GIVES, or by its own (sec 1285), as `remove
	 * message` takes one: the member is asked by its own, which they file it by a hash of. */
	group = fzn_node_group_name(nm->m.store, contact, group_name, &group_name_len) == FZN_CONTACT_OK;
	if (group) {
		uint8_t own[FZN_MESSAGE_ID_LEN], shared[FZN_MESSAGE_ID_LEN];

		if (find_own(nm, contact, id, own, shared))
			memcpy(id, own, FZN_MESSAGE_ID_LEN);
	}
	if (!fzn_messages_held(&nm->m, contact, FZN_MESSAGE_OUT, id))
		return say(reply, cap, FZN_REPLY_ERROR, "no line in your name has that id");
	if (fzn_messages_state(&nm->m, contact, FZN_MESSAGE_OUT, id) != FZN_MESSAGE_TAKEN_OUT)
		return say(reply, cap, FZN_REPLY_DENIED,
		           "only a line sent from a device you took out is disowned: take back your own instead");
	if (!nm->disown)
		return say(reply, cap, FZN_REPLY_DENIED, "nobody can be asked from here");
	asked = nm->disown(nm->disown_ctx, contact, group, id);
	if (asked < 0)
		return say(reply, cap, FZN_REPLY_ERROR, "the asking was not kept");
	if (asked == 0)
		return say(reply, cap, FZN_REPLY_DENIED,
		           group ? "no member of that group is a contact of yours to ask" : "that contact is not held here to ask");
	/* HOW MANY ARE ASKED, each at their next talk with this host. */
	(void)snprintf(detail, sizeof(detail), "asked %ld", asked);
	return say(reply, cap, FZN_REPLY_OK, detail);
}

/* ---- lines kept, sec 2185 ---------------------------------------------------------- */

/* WHETHER `edit` IS OF THE WRITER OF `line`, in a group, where any member could name it. */
static int same_writer(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], const uint8_t line[FZN_MESSAGE_ID_LEN],
                       const uint8_t edit[FZN_MESSAGE_ID_LEN])
{
	const fzn_node_messages_t *nm = ctx;
	const fzn_group_lines_t lines = { nm->m.store, nm->m.hash };
	uint8_t one[FZN_PUBKEY_LEN], other[FZN_PUBKEY_LEN];

	return fzn_group_lines_sender(&lines, contact, line, one) == FZN_GROUP_LINES_OK
	       && fzn_group_lines_sender(&lines, contact, edit, other) == FZN_GROUP_LINES_OK && same_key(one, other);
}

/* WHAT THE LINE `id` SAYS NOW, its changes by its own writer in it. */
static int says_now(fzn_node_messages_t *nm, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction, int group,
                    const uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t own[FZN_MESSAGE_ID_LEN],
                    char text[FZN_MESSAGE_TEXT_MAX], size_t *len)
{
	return fzn_messages_line_now(&nm->m, contact, direction, id, group && direction == FZN_MESSAGE_IN ? same_writer : NULL,
	                             nm, own, text, len);
}

int fzn_node_messages_pinned(fzn_node_messages_t *nm, const uint8_t conversation[FZN_PUBKEY_LEN], fzn_node_pinned_t *out)
{
	char name[FZN_CONTACT_NAME_MAX + 1u];
	uint8_t own[FZN_MESSAGE_ID_LEN], id[FZN_MESSAGE_ID_LEN];
	size_t name_len = 0;
	int group;

	if (!nm || !conversation || !out)
		return 0;
	memset(out, 0, sizeof(*out));
	/* BY THE ID A LISTING GIVES IT, this user's own in a group by the members'. */
	if (!fzn_messages_pinned(&nm->m, conversation, &out->direction, own, out->id, &out->at))
		return 0;
	group = fzn_node_group_name(nm->m.store, conversation, name, &name_len) == FZN_CONTACT_OK;
	if (group)
		(void)fzn_node_messages_named_here(nm, conversation, out->id);
	if (!says_now(nm, conversation, out->direction, group, own, id, out->text, &out->len))
		out->len = 0;
	/* NOT THE WORDS of somebody blocked, sec 2297, who may pin their own. */
	if (group && out->direction == FZN_MESSAGE_IN && nm->m.unheard && nm->m.unheard(nm->m.unheard_ctx, conversation, own)) {
		memset(out->text, 0, sizeof(out->text));
		out->len = 0;
	}
	return 1;
}

/* THE LINE KEPT BY ANY ID IT IS KNOWN BY: its own, or in a group the one the members share,
 * which is made of what is kept though the line itself is gone. 1 with its own. */
static int kept_named(fzn_node_messages_t *nm, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                      const uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t own[FZN_MESSAGE_ID_LEN])
{
	uint8_t h[FZN_MESSAGE_ID_LEN];
	const fzn_message_slip_t *k;
	fzn_message_slip_t one;
	size_t n = 0, i;

	memcpy(own, id, FZN_MESSAGE_ID_LEN);
	if (fzn_messages_slip_get(&nm->m, FZN_MESSAGE_SLIP_KEPT, contact, direction, id, &one, NULL))
		return 1;
	if (direction != FZN_MESSAGE_OUT)
		return 0;
	k = fzn_messages_slip_list(&nm->m, FZN_MESSAGE_SLIP_KEPT, &n);
	for (i = 0; i < n; i++)
		if (k[i].direction == FZN_MESSAGE_OUT && same_key(k[i].contact, contact)
		    && members_id(nm, contact, k[i].who, k[i].id, h) && memcmp(h, id, sizeof(h)) == 0) {
			memcpy(own, k[i].id, FZN_MESSAGE_ID_LEN);
			return 1;
		}
	return 0;
}

/* `set message WHO keep out|in ID`, sec 2185, and `keep-no-more`: the line kept past every
 * rule and every clear, on every device of this user's, and nobody else told. */
static size_t keep_set(fzn_node_messages_t *nm, const uint8_t contact[FZN_PUBKEY_LEN], int keep, const uint8_t *at,
                       size_t left, char *reply, size_t cap)
{
	static const char USAGE[] = "set message WHO keep|keep-no-more out|in ID";
	static char text[FZN_MESSAGE_TEXT_MAX];
	const fzn_group_lines_t lines = { nm->m.store, nm->m.hash };
	uint8_t id[FZN_MESSAGE_ID_LEN], own[FZN_MESSAGE_ID_LEN], sender[FZN_PUBKEY_LEN], direction;
	fzn_message_term_t t[FZN_MESSAGE_TERMS_MAX];
	char name[FZN_CONTACT_NAME_MAX + 1u];
	size_t w_len, len = 0, n = 0, name_len = 0;
	fzn_messages_err_t err;
	const uint8_t *w;
	int group, sent;

	if (!fzn_next_word_before_text(&at, &left, &w, &w_len))
		return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
	direction = is_word(w, w_len, "out") ? FZN_MESSAGE_OUT : is_word(w, w_len, "in") ? FZN_MESSAGE_IN : 0u;
	if (!direction || !fzn_next_word_before_text(&at, &left, &w, &w_len) || !parse_hex(w, w_len, id, FZN_MESSAGE_ID_LEN) || left)
		return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
	/* SO ALREADY: `ok unchanged`, as a line read again says, which is published to nobody. */
	if (kept_named(nm, contact, direction, id, own) == keep)
		return say(reply, cap, FZN_REPLY_OK, "unchanged");
	if (!keep) {
		if ((err = fzn_messages_keep_no_more(&nm->m, contact, direction, own)) != FZN_MESSAGES_OK)
			return refuse(reply, cap, err);
		nm->fresh = 1;
		return say(reply, cap, FZN_REPLY_OK, NULL);
	}
	group = fzn_node_group_name(nm->m.store, contact, name, &name_len) == FZN_CONTACT_OK;
	if (!says_now(nm, contact, direction, group, id, own, text, &len))
		return say(reply, cap, FZN_REPLY_ERROR, "no line here has that id, or it says nothing to keep");
	/* ONE THAT GOES AFTER A TIME, sec 2160, was sent or taken on the word that it goes. */
	if (nm->fade_get && nm->fade_get(nm->fade_ctx, contact, t, &n)
	    && fzn_messages_fades(&nm->m, contact, t, n, direction, own)) {
		memset(text, 0, sizeof(text));
		return say(reply, cap, FZN_REPLY_DENIED, "that line goes after a time, as was agreed, and is not kept");
	}
	sent = group && direction == FZN_MESSAGE_IN
	       && fzn_group_lines_sender(&lines, contact, own, sender) == FZN_GROUP_LINES_OK;
	err = fzn_messages_keep(&nm->m, contact, direction, own, sent ? sender : NULL, text, len);
	memset(text, 0, sizeof(text));
	if (err != FZN_MESSAGES_OK)
		return refuse(reply, cap, err);
	nm->fresh = 1;
	return say(reply, cap, FZN_REPLY_OK, NULL);
}

/* `set message WHO heard ID`, sec 2360: this user has listened to a voice message that came in,
 * on every device of theirs, and nobody else told. */
static size_t heard_set(fzn_node_messages_t *nm, const uint8_t contact[FZN_PUBKEY_LEN], const uint8_t *at, size_t left,
                        char *reply, size_t cap)
{
	static char text[FZN_MESSAGE_TEXT_MAX];
	static fzn_attachment_t file;
	uint8_t id[FZN_MESSAGE_ID_LEN], own[FZN_MESSAGE_ID_LEN];
	char name[FZN_CONTACT_NAME_MAX + 1u];
	size_t w_len, len = 0, name_len = 0;
	fzn_messages_err_t err;
	const uint8_t *w;
	const char *said;
	int group, voice;

	if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || !parse_hex(w, w_len, id, FZN_MESSAGE_ID_LEN) || left)
		return say(reply, cap, FZN_REPLY_MALFORMED, "set message WHO heard ID");
	/* SO ALREADY: `ok unchanged`, which is published to nobody. */
	if (fzn_messages_heard(&nm->m, contact, id))
		return say(reply, cap, FZN_REPLY_OK, "unchanged");
	group = fzn_node_group_name(nm->m.store, contact, name, &name_len) == FZN_CONTACT_OK;
	/* ONE SENT IN ANSWER TO A LINE too. */
	said = says_now(nm, contact, FZN_MESSAGE_IN, group, id, own, text, &len) ? fzn_message_own_text(text, len, &len) : NULL;
	voice = said && fzn_attachment_parse(said, len, &file) && fzn_attachment_voice(file.name, file.name_len);
	memset(text, 0, sizeof(text));
	memset(&file, 0, sizeof(file));
	if (!voice)
		return say(reply, cap, FZN_REPLY_ERROR, "no voice message that came in here has that id");
	if ((err = fzn_messages_hear(&nm->m, contact, id)) != FZN_MESSAGES_OK)
		return refuse(reply, cap, err);
	nm->fresh = 1;
	return say(reply, cap, FZN_REPLY_OK, NULL);
}

/* WHETHER THE LINE `edit` IS BY WHO WROTE THE ONE KEPT, in a group, by what is kept: the
 * line's own row may be gone. */
struct kept_writer {
	const fzn_node_messages_t *nm;
	const fzn_message_slip_t *kept;
};

static int by_kept_writer(void *ctx, const uint8_t edit[FZN_MESSAGE_ID_LEN])
{
	const struct kept_writer *k = ctx;
	const fzn_group_lines_t lines = { k->nm->m.store, k->nm->m.hash };
	uint8_t by[FZN_PUBKEY_LEN];

	return fzn_group_lines_sender(&lines, k->kept->contact, edit, by) == FZN_GROUP_LINES_OK && same_key(by, k->kept->who);
}

void fzn_node_messages_kept_changed(fzn_node_messages_t *nm, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                                    const uint8_t *text, size_t len)
{
	static char now[FZN_MESSAGE_TEXT_MAX];
	uint8_t named[FZN_MESSAGE_ID_LEN], own[FZN_MESSAGE_ID_LEN];
	char name[FZN_CONTACT_NAME_MAX + 1u];
	size_t at = 0, now_len = 0, name_len = 0;

	if (!nm || !contact || !text || !fzn_message_edit_parse((const char *)text, len, named, &at)
	    || !kept_named(nm, contact, direction, named, own))
		return;
	if (says_now(nm, contact, direction, fzn_node_group_name(nm->m.store, contact, name, &name_len) == FZN_CONTACT_OK, own,
	             own, now, &now_len))
		(void)fzn_messages_slip_say(&nm->m, FZN_MESSAGE_SLIP_KEPT, contact, direction, own, (const uint8_t *)now, now_len);
	memset(now, 0, sizeof(now));
}

/* A CHANGE OF A LINE THAT IS GONE FROM ITS CONVERSATION, cleared or let go: only what is kept
 * of it is left, and its words are the change's own (`on_late_edit`). By its writer, within
 * the day a change has, and not one from before another. */
static void kept_changed_late(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                              const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t stime, const uint8_t *text, size_t len)
{
	static char now[FZN_MESSAGE_TEXT_MAX], edited[FZN_MESSAGE_TEXT_MAX + 1u];
	fzn_node_messages_t *nm = ctx;
	uint8_t named[FZN_MESSAGE_ID_LEN], own[FZN_MESSAGE_ID_LEN], answered[FZN_MESSAGE_ID_LEN];
	char name[FZN_CONTACT_NAME_MAX + 1u];
	size_t at = 0, head = 0, name_len = 0, edited_len;
	fzn_message_slip_t kept;
	struct kept_writer by = { nm, &kept };
	int (*same)(void *, const uint8_t[FZN_MESSAGE_ID_LEN]) = NULL;

	if (!fzn_message_edit_parse((const char *)text, len, named, &at) || !kept_named(nm, contact, direction, named, own)
	    || !fzn_messages_slip_get(&nm->m, FZN_MESSAGE_SLIP_KEPT, contact, direction, own, &kept, now) || !kept.opened)
		return;
	if (direction == FZN_MESSAGE_IN && fzn_node_group_name(nm->m.store, contact, name, &name_len) == FZN_CONTACT_OK)
		same = by_kept_writer;
	/* A POLL STANDS AS IT WAS ASKED, sec 2272, and who was introduced. */
	if (fzn_message_stands(now, kept.text_len)) {
		memset(now, 0, sizeof(now));
		return;
	}
	/* AN ANSWER CHANGED ANSWERS THE SAME LINE. */
	if (!fzn_message_reply_parse(now, kept.text_len, answered, &head))
		head = 0;
	/* AND A FILE SENT STAYS, sec 2290: what came with it is the change's. */
	edited_len = fzn_message_edited(now + head, kept.text_len - head, (const char *)text + at, len - at, edited,
	                                sizeof(edited));
	if (stime >= kept.at && stime - kept.at <= FZN_MESSAGE_EDIT_WINDOW_MS && (!same || same(&by, id))
	    && edited_len && head + edited_len <= sizeof(now)
	    && !fzn_messages_edit_newer(&nm->m, contact, direction, own, named, stime, same, &by)) {
		memcpy(now + head, edited, edited_len);
		(void)fzn_messages_slip_say(&nm->m, FZN_MESSAGE_SLIP_KEPT, contact, direction, own, (const uint8_t *)now,
		                            head + edited_len);
	}
	memset(now, 0, sizeof(now));
	memset(edited, 0, sizeof(edited));
}

size_t fzn_node_messages_kept_count(fzn_node_messages_t *nm, const uint8_t *conversation)
{
	const fzn_message_slip_t *k;
	size_t n = 0, i, of = 0;

	if (!nm)
		return 0;
	k = fzn_messages_slip_list(&nm->m, FZN_MESSAGE_SLIP_KEPT, &n);
	if (!conversation)
		return n;
	for (i = 0; i < n; i++)
		of += (size_t)(memcmp(k[i].contact, conversation, FZN_PUBKEY_LEN) == 0);
	return of;
}

void fzn_node_messages_kept_in(fzn_node_messages_t *nm, const uint8_t conversation[FZN_PUBKEY_LEN],
                               void (*each)(void *ctx, const uint8_t id[FZN_MESSAGE_ID_LEN], int outgoing, uint64_t kept_ms),
                               void *ctx)
{
	const fzn_message_slip_t *k;
	char name[FZN_CONTACT_NAME_MAX + 1u];
	uint8_t shared[FZN_MESSAGE_ID_LEN];
	size_t n = 0, i, name_len = 0;
	int group;

	if (!nm || !conversation || !each)
		return;
	group = fzn_node_group_name(nm->m.store, conversation, name, &name_len) == FZN_CONTACT_OK;
	k = fzn_messages_slip_list(&nm->m, FZN_MESSAGE_SLIP_KEPT, &n);
	for (i = 0; i < n; i++) {
		const int out = k[i].direction == FZN_MESSAGE_OUT;

		if (same_key(k[i].contact, conversation))
			each(ctx, group && out && members_id(nm, conversation, k[i].who, k[i].id, shared) ? shared : k[i].id, out,
			     k[i].written);
	}
}

size_t fzn_node_messages_kept_each(fzn_node_messages_t *nm, size_t from, size_t max,
                                   int (*each)(void *ctx, const fzn_node_kept_t *k), void *ctx)
{
	static char text[FZN_MESSAGE_TEXT_MAX];
	static const uint8_t nobody[FZN_PUBKEY_LEN];
	const fzn_message_slip_t *k;
	char name[FZN_CONTACT_NAME_MAX + 1u], sender[FZN_CONTACT_NAME_MAX + 2u * FZN_PUBKEY_LEN + 1u];
	uint8_t shared[FZN_MESSAGE_ID_LEN];
	size_t n = 0, i;
	uint64_t stime;

	if (!nm || !each)
		return 0;
	k = fzn_messages_slip_list(&nm->m, FZN_MESSAGE_SLIP_KEPT, &n);
	for (i = from; i < n && (!max || i - from < max); i++) {
		fzn_message_slip_t one;
		fzn_node_kept_t o;
		fzn_contact_t c;

		/* THE WORDS READ ROW BY ROW: the heads alone are held. */
		if (!fzn_messages_slip_get(&nm->m, FZN_MESSAGE_SLIP_KEPT, k[i].contact, k[i].direction, k[i].id, &one, text))
			continue;
		memset(&o, 0, sizeof(o));
		o.key = k[i].contact;
		o.id = k[i].id;
		o.outgoing = one.direction == FZN_MESSAGE_OUT;
		o.readable = one.opened;
		o.stime_ms = one.at;
		o.kept_ms = one.written;
		o.name = name;
		o.sender = sender;
		o.text = text;
		o.text_len = one.text_len;
		if (fzn_contact_get(nm->m.store, o.key, &c) == FZN_CONTACT_OK) {
			memcpy(name, c.name, c.name_len);
			o.name_len = c.name_len;
		} else if (fzn_node_group_name(nm->m.store, o.key, name, &o.name_len) == FZN_CONTACT_OK) {
			o.group = 1;
		} else {
			o.name_len = 0;
		}
		if (o.group && o.outgoing && members_id(nm, o.key, one.who, one.id, shared))
			o.id = shared;
		/* WHO WROTE IT IN A GROUP, from what is kept: the line's own row may be gone. */
		if (!o.outgoing && memcmp(one.who, nobody, sizeof(nobody)) != 0) {
			if (fzn_contact_get(nm->m.store, one.who, &c) == FZN_CONTACT_OK) {
				memcpy(sender, c.name, c.name_len);
				o.sender_len = c.name_len;
			} else {
				hex_of(one.who, 8u, sender);
				o.sender_len = 16u;
			}
		}
		o.here = fzn_messages_line_stime(&nm->m, o.key, one.direction, one.id, &stime)
		         && !fzn_messages_let_go_is(&nm->m, o.key, one.direction, one.id);
		if (!each(ctx, &o))
			break;
	}
	memset(text, 0, sizeof(text));
	return n;
}

/* `list message kept [FROM]`, sec 2185: `ok TOTAL FROM
 * KEY,NAME,ID,out|in,KEPT,STIME,HERE,OPEN,SENDER,TEXT ...`, newest kept first, NAME as
 * `list message` says one and SENDER, a group's member, or `-` each. HERE 0 once the
 * conversation no longer holds the line, OPEN 0 while its words' key has not come. */
struct kept_rows {
	char *out;
	size_t cap, used;
};

static int kept_row(void *ctx, const fzn_node_kept_t *k)
{
	struct kept_rows *r = ctx;
	char head[2u * FZN_PUBKEY_LEN + 2u * FZN_CONTACT_NAME_WORD_MAX + 2u * FZN_MESSAGE_ID_LEN + 96u];
	size_t h, wrote = 0;
	int n;

	hex_of(k->key, FZN_PUBKEY_LEN, head);
	h = 2u * FZN_PUBKEY_LEN;
	head[h++] = ',';
	if (k->group)
		head[h++] = '@';
	if (k->name_len)
		h += fzn_contact_name_escape(k->name, k->name_len, head + h, sizeof(head) - h);
	else
		head[h++] = '-';
	head[h++] = ',';
	hex_of(k->id, FZN_MESSAGE_ID_LEN, head + h);
	h += 2u * FZN_MESSAGE_ID_LEN;
	n = snprintf(head + h, sizeof(head) - h, ",%s,%llu,%llu,%d,%d,", k->outgoing ? "out" : "in",
	             (unsigned long long)k->kept_ms, (unsigned long long)k->stime_ms, k->here, k->readable);
	if (n < 0 || (size_t)n >= sizeof(head) - h)
		return 0;
	h += (size_t)n;
	if (k->sender_len)
		h += fzn_contact_name_escape(k->sender, k->sender_len, head + h, sizeof(head) - h);
	else
		head[h++] = '-';
	head[h++] = ',';
	/* A ROW GOES IN WHOLE OR NOT AT ALL, as a line does in `list message`. */
	if (r->cap - r->used < h + 1u
	    || escape((const uint8_t *)k->text, k->text_len, r->out + r->used + 1u + h, r->cap - r->used - 1u - h, &wrote)
	               < k->text_len)
		return 0;
	r->out[r->used] = ' ';
	memcpy(r->out + r->used + 1u, head, h);
	r->used += 1u + h + wrote;
	return 1;
}

/* `list message kept in WHO [FROM]`: `ok TOTAL FROM ID,out|in,KEPT ...`, which of one
 * conversation's lines are kept. */
struct kept_ids {
	char *out;
	size_t cap, used, n, from;
	int full;
};

static void kept_id(void *ctx, const uint8_t id[FZN_MESSAGE_ID_LEN], int outgoing, uint64_t kept_ms)
{
	struct kept_ids *r = ctx;
	char hex[2u * FZN_MESSAGE_ID_LEN + 1u];
	int k;

	if (r->n++ < r->from || r->full)
		return;
	hex_of(id, FZN_MESSAGE_ID_LEN, hex);
	hex[2u * FZN_MESSAGE_ID_LEN] = '\0';
	k = snprintf(r->out + r->used, r->cap - r->used, " %s,%s,%llu", hex, outgoing ? "out" : "in", (unsigned long long)kept_ms);
	if (k < 0 || (size_t)k >= r->cap - r->used)
		r->full = 1;
	else
		r->used += (size_t)k;
}

static size_t list_kept_in(fzn_node_messages_t *nm, const uint8_t contact[FZN_PUBKEY_LEN], size_t from, char *reply,
                           size_t cap)
{
	static char rows[FZN_REPLY_MAX], detail[FZN_REPLY_MAX];
	const size_t limit = fzn_reply_ok_room(cap) < sizeof(detail) ? fzn_reply_ok_room(cap) : sizeof(detail);
	struct kept_ids r = { rows, limit > 64u ? limit - 64u : 0u, 0, 0, from, 0 };
	int k;

	fzn_node_messages_kept_in(nm, contact, kept_id, &r);
	k = snprintf(detail, sizeof(detail), "%zu %zu", r.n, from);
	if (k < 0 || (size_t)k + r.used > limit)
		return 0;
	memcpy(detail + k, rows, r.used);
	return answer(reply, cap, FZN_REPLY_OK, detail, (size_t)k + r.used);
}

static size_t list_kept(fzn_node_messages_t *nm, size_t from, char *reply, size_t cap)
{
	static char rows[FZN_REPLY_MAX], detail[FZN_REPLY_MAX];
	const size_t limit = fzn_reply_ok_room(cap) < sizeof(detail) ? fzn_reply_ok_room(cap) : sizeof(detail);
	struct kept_rows r = { rows, limit > 64u ? limit - 64u : 0u, 0 };
	size_t n;
	int k;

	n = fzn_node_messages_kept_each(nm, from, 0u, kept_row, &r);
	k = snprintf(detail, sizeof(detail), "%zu %zu", n, from);
	if (k < 0 || (size_t)k + r.used > limit)
		return 0;
	memcpy(detail + k, rows, r.used);
	return answer(reply, cap, FZN_REPLY_OK, detail, (size_t)k + r.used);
}

/* ---- a line sent at its time, sec 2186 --------------------------------------------- */

static int all_digits(const uint8_t *w, size_t w_len);

/* THOSE THAT GO IN ONE BREATH: a time given ahead of the clock by more is of a clock put back. */
#define LATER_AT_ONCE_MS 1000u

/* WHOSE CONVERSATION, by the name this user calls it: 1 for a contact, 2 a group, 0 neither. */
static int called(const fzn_node_messages_t *nm, const uint8_t key[FZN_PUBKEY_LEN], char name[FZN_CONTACT_NAME_MAX + 1u],
                  size_t *len)
{
	fzn_contact_t c;

	*len = 0;
	if (fzn_contact_get(nm->m.store, key, &c) == FZN_CONTACT_OK) {
		memcpy(name, c.name, c.name_len);
		*len = c.name_len;
		return 1;
	}
	return fzn_node_group_name(nm->m.store, key, name, len) == FZN_CONTACT_OK ? 2 : 0;
}

static int is_the_one(void *arg, const uint8_t subject[FZN_PUBKEY_LEN])
{
	const uint8_t **key = arg;

	if (same_key(*key, subject))
		*key = NULL;
	return *key != NULL;
}

/* NOBODY AND NO GROUP BY THAT KEY, and not only a row that would not read. */
static int nobody_by(const fzn_node_messages_t *nm, const uint8_t key[FZN_PUBKEY_LEN])
{
	const uint8_t *one = key, *other = key;
	const int listed = fzn_persist_each(nm->m.store, FZN_PERSIST_CONTACT, is_the_one, &one);

	return listed && one && fzn_persist_each(nm->m.store, FZN_PERSIST_GROUP_LABEL, is_the_one, &other) && other;
}

/* WHAT IS OF ANOTHER LINE -- changes it, takes it back, answers it with a sign -- or sets
 * how long lines stay, is for now: a change has a day for it (sec 1783), which would pass. */
static int for_later(const char *text, size_t len)
{
	uint8_t named[FZN_MESSAGE_ID_LEN];
	uint32_t seconds = 0;

	return !fzn_message_folded(text, len) && !fzn_message_unsend_parse(text, len, named)
	       && !fzn_message_fade_parse(text, len, &seconds) && !fzn_message_pin_parse(text, len, named);
}

int fzn_node_messages_later(fzn_node_messages_t *nm, const uint8_t key[FZN_PUBKEY_LEN], const uint8_t id[FZN_MESSAGE_ID_LEN],
                            uint64_t at_ms, int attach, const uint8_t *root, const char *text, size_t len, const char **why)
{
	static char line[FZN_MESSAGE_TEXT_MAX + 1u];
	char name[FZN_CONTACT_NAME_MAX + 1u];
	size_t name_len;
	fzn_messages_err_t err;

	*why = NULL;
	if (!called(nm, key, name, &name_len)) {
		*why = "no contact or group by that key";
		return 0;
	}
	if (nm->refuses && (*why = nm->refuses(nm->refuses_ctx, key)) != NULL)
		return 0;
	if (at_ms <= nm->m.now()) {
		*why = "that time is past";
		return 0;
	}
	if (attach) {
		const int wrote = file_line_of(nm, root, text, len, line, sizeof(line), &len, why);

		if (wrote <= 0)
			return wrote;
		text = line;
	}
	if (!for_later(text, len)) {
		*why = "only a line of its own waits for its time";
		return -1;
	}
	if (!len || len > FZN_MESSAGE_TEXT_MAX) {
		*why = len ? "that is longer than a line holds" : "that line says nothing";
		return 0;
	}
	err = fzn_messages_later(&nm->m, key, id, at_ms, text, len);
	memset(line, 0, sizeof(line));
	if (err != FZN_MESSAGES_OK) {
		*why = err == FZN_MESSAGES_ERR_MALFORMED ? "that line was sent already" : fzn_messages_err_str(err);
		return 0;
	}
	nm->fresh = 1;
	return 1;
}

/* ONE GOES, as a line written now: 1 sent; 2 when it was already, by another device whose
 * line came before the word that it went; 0 not, `how` saying why it never will, or 0. Where
 * it never will and `ends` is 0 that is not said to anybody. */
static int later_go(fzn_node_messages_t *nm, const fzn_message_slip_t *l, const char *text, size_t len, int ends, uint8_t *how)
{
	char name[FZN_CONTACT_NAME_MAX + 1u];
	const uint64_t now = nm->m.now();
	/* EACH ITS OWN TIME, a millisecond after the one before: a reader has them by it, and a
	 * long text's pieces all go in one moment. */
	const uint64_t stamp = nm->later_stamp >= now && nm->later_stamp - now < LATER_AT_ONCE_MS ? nm->later_stamp + 1u : now;
	size_t name_len;
	int went = 1;

	*how = 0;
	if (fzn_messages_held(&nm->m, l->contact, FZN_MESSAGE_OUT, l->id)
	    || fzn_messages_written_lately(&nm->m, l->contact, FZN_MESSAGE_OUT, l->id)) {
		went = 2;
	} else if (!called(nm, l->contact, name, &name_len)) {
		if (ends && !nobody_by(nm, l->contact))
			return 0;
		*how = FZN_MESSAGE_SLIP_GONE;
	} else if (nm->refuses && nm->refuses(nm->refuses_ctx, l->contact)) {
		*how = FZN_MESSAGE_SLIP_BARRED;
	} else if (fzn_messages_write(&nm->m, l->contact, FZN_MESSAGE_OUT, l->id, stamp, text, len) != FZN_MESSAGES_OK) {
		return 0;
	} else {
		nm->later_stamp = stamp;
	}
	if (*how && !ends)
		return 0;
	if (*how)
		went = 0;
	/* THE LINE FIRST, then that it went: cut between, the next step finds it written. */
	if (fzn_messages_later_end(&nm->m, l->contact, l->id, *how ? *how : FZN_MESSAGE_SLIP_SENT) != FZN_MESSAGES_OK)
		*how = 0;
	nm->fresh = 1;
	return went;
}

int fzn_node_messages_later_step(fzn_node_messages_t *nm, const fzn_node_later_turn_t *turn, fzn_node_later_tally_t *tally)
{
	static fzn_message_slip_t due[32];
	static char text[FZN_MESSAGE_TEXT_MAX];
	const fzn_message_slip_t *l;
	size_t n = 0, i, k = 0, seen = 0, stay = 0;
	uint64_t now;

	memset(tally, 0, sizeof(*tally));
	if (!nm || !turn)
		return 0;
	nm->later_unsure = 0;
	if (!(l = fzn_messages_slip_list(&nm->m, FZN_MESSAGE_SLIP_LATER, &n)))
		return 0;
	now = nm->m.now();
	/* COPIED OUT FIRST: what is written below changes the list. The rest at the next step,
	 * which passes over those that would not go at this one. */
	for (i = 0; i < n && k < sizeof(due) / sizeof(due[0]); i++) {
		const int own = memcmp(l[i].signer, nm->m.issuer, FZN_PUBKEY_LEN) == 0;
		const uint64_t due_at = l[i].at + (own ? 0u : turn->grace_ms);
		const uint64_t at = turn->ahead_ms > UINT64_MAX - due_at ? UINT64_MAX : due_at + turn->ahead_ms;

		if (l[i].state != FZN_MESSAGE_SLIP_STANDS)
			continue;
		if (own || !turn->taken_out || !turn->taken_out(turn->ctx, l[i].signer)) {
			if (at > now) {
				if (due_at <= now) {
					tally->unsure++;
					nm->later_unsure = 1;
				}
				if (!tally->next_ms || at < tally->next_ms)
					tally->next_ms = at;
				continue;
			}
			if (!l[i].opened) {
				tally->closed++;
				continue;
			}
		}
		if (seen++ >= nm->later_passed)
			due[k++] = l[i];
	}
	for (i = 0; i < k; i++) {
		const int own = memcmp(due[i].signer, nm->m.issuer, FZN_PUBKEY_LEN) == 0;
		fzn_message_slip_t one;
		uint8_t how = 0;
		int went;

		if (!own && turn->taken_out && turn->taken_out(turn->ctx, due[i].signer)) {
			if (fzn_messages_later_end(&nm->m, due[i].contact, due[i].id, FZN_MESSAGE_SLIP_DEVICE_OUT) == FZN_MESSAGES_OK) {
				tally->out++;
				nm->fresh = 1;
			} else {
				tally->failed++;
				stay++;
			}
			continue;
		}
		if (!fzn_messages_slip_get(&nm->m, FZN_MESSAGE_SLIP_LATER, due[i].contact, FZN_MESSAGE_OUT, due[i].id, &one, text)
		    || one.state != FZN_MESSAGE_SLIP_STANDS)
			continue;
		/* FROM A DEVICE THAT DID NOT REFUSE IT, or is in other hands: what takes a line back
		 * or changes one is not said in this user's name because its time has come. */
		if (!for_later(text, one.text_len)) {
			if (fzn_messages_later_end(&nm->m, one.contact, one.id, FZN_MESSAGE_SLIP_BY_PERSON) == FZN_MESSAGES_OK)
				nm->fresh = 1;
			else
				stay++;
			tally->refused++;
			continue;
		}
		/* THAT IT NEVER WILL is for the device it was written on to say: this one may not have
		 * heard of a contact added, or of being let back into a group. */
		went = later_go(nm, &one, text, one.text_len, own, &how);
		tally->sent += went == 1;
		tally->already += went == 2;
		tally->gone += own && how == FZN_MESSAGE_SLIP_GONE;
		tally->barred += own && how == FZN_MESSAGE_SLIP_BARRED;
		tally->others += !own && how;
		tally->failed += !went && !how;
		stay += !went && (!how || !own);
		/* HOW LATE, by the time that was waited for. */
		if (went == 1 && now - one.at >= turn->ahead_ms + FZN_NODE_LATER_LATE_MS) {
			tally->late++;
			if (now - one.at - turn->ahead_ms > tally->latest_ms)
				tally->latest_ms = now - one.at - turn->ahead_ms;
		}
	}
	nm->later_passed = k == sizeof(due) / sizeof(due[0]) ? nm->later_passed + stay : 0u;
	memset(text, 0, sizeof(text));
	return tally->sent || tally->already || tally->gone || tally->barred || tally->out || tally->refused;
}

size_t fzn_node_messages_later_each(fzn_node_messages_t *nm, const uint8_t *conversation, size_t from,
                                    int (*each)(void *ctx, const fzn_node_later_t *l), void *ctx)
{
	static char text[FZN_MESSAGE_TEXT_MAX];
	const fzn_message_slip_t *k;
	char name[FZN_CONTACT_NAME_MAX + 1u];
	fzn_node_later_t o;
	size_t n = 0, i, seen = 0;
	const uint64_t now = nm ? nm->m.now() : 0u;
	int more = 1;

	if (!nm || !each)
		return 0;
	k = fzn_messages_slip_list(&nm->m, FZN_MESSAGE_SLIP_LATER, &n);
	for (i = 0; i < n; i++) {
		fzn_message_slip_t one;

		if ((conversation && !same_key(k[i].contact, conversation)) || seen++ < from || !more)
			continue;
		memset(&o, 0, sizeof(o));
		if (!fzn_messages_slip_get(&nm->m, FZN_MESSAGE_SLIP_LATER, k[i].contact, FZN_MESSAGE_OUT, k[i].id, &one, text))
			continue;
		o.key = k[i].contact;
		o.id = k[i].id;
		o.due_ms = one.at;
		o.readable = one.opened;
		o.text = text;
		o.text_len = one.text_len;
		o.state = one.state == FZN_MESSAGE_SLIP_GONE         ? FZN_NODE_LATER_GONE
		          : one.state == FZN_MESSAGE_SLIP_BARRED     ? FZN_NODE_LATER_BARRED
		          : one.state == FZN_MESSAGE_SLIP_DEVICE_OUT ? FZN_NODE_LATER_TAKEN_OUT
		          : nm->later_unsure && one.at <= now        ? FZN_NODE_LATER_CLOCK
		                                                     : FZN_NODE_LATER_WAITING;
		o.name = name;
		o.group = called(nm, o.key, name, &o.name_len) == 2;
		more = each(ctx, &o);
	}
	memset(text, 0, sizeof(text));
	if (!conversation)
		return seen;
	k = fzn_messages_slip_heads(&nm->m, &n);
	for (i = 0; i < n; i++) {
		if (k[i].what != FZN_MESSAGE_SLIP_LATER || k[i].state != FZN_MESSAGE_SLIP_SENT || !same_key(k[i].contact, conversation)
		    || !k[i].at || k[i].ended < k[i].at + FZN_NODE_LATER_LATE_MS || seen++ < from || !more)
			continue;
		memset(&o, 0, sizeof(o));
		o.key = k[i].contact;
		o.id = k[i].id;
		o.due_ms = k[i].at;
		o.went_ms = k[i].ended;
		o.readable = 1;
		o.state = FZN_NODE_LATER_LATE;
		o.name = name;
		o.group = called(nm, o.key, name, &o.name_len) == 2;
		o.text = "";
		more = each(ctx, &o);
	}
	return seen;
}

int fzn_node_messages_later_do(fzn_node_messages_t *nm, const uint8_t key[FZN_PUBKEY_LEN], const uint8_t id[FZN_MESSAGE_ID_LEN],
                               fzn_node_later_act_t what, uint64_t at_ms, const char **why)
{
	static char text[FZN_MESSAGE_TEXT_MAX];
	fzn_message_slip_t one;
	fzn_messages_err_t err;
	uint8_t how = 0;
	int did;

	*why = NULL;
	if (!fzn_messages_slip_get(&nm->m, FZN_MESSAGE_SLIP_LATER, key, FZN_MESSAGE_OUT, id, &one, text)) {
		*why = "no line with that id waits here: it was sent or withdrawn already";
		return 0;
	}
	if (what == FZN_NODE_LATER_WITHDRAW) {
		memset(text, 0, sizeof(text));
		if ((err = fzn_messages_later_end(&nm->m, key, id, FZN_MESSAGE_SLIP_BY_PERSON)) != FZN_MESSAGES_OK) {
			*why = fzn_messages_err_str(err);
			return 0;
		}
		nm->fresh = 1;
		return 1;
	}
	if (!one.opened) {
		*why = "its words have not come to this device yet";
		return 0;
	}
	if (what == FZN_NODE_LATER_MOVE) {
		did = fzn_node_messages_later(nm, key, id, at_ms, 0, NULL, text, one.text_len, why);
	} else {
		did = later_go(nm, &one, text, one.text_len, 1, &how) != 0;
		if (!did)
			*why = how == FZN_MESSAGE_SLIP_GONE     ? "whoever it was for is no contact or group here now"
			       : how == FZN_MESSAGE_SLIP_BARRED ? nm->refuses(nm->refuses_ctx, key)
			                                        : "it would not be written; it waits still";
	}
	memset(text, 0, sizeof(text));
	return did;
}

/* `list message later [in WHO] [FROM]`, sec 2186: `ok TOTAL FROM KEY,NAME,ID,DUE,STATE,WENT,OPEN,TEXT ...`,
 * the first to go first, KEY, NAME, OPEN and TEXT as `list message kept`'s; DUE and WENT ms, WENT 0
 * unless sent. STATE `waiting`, `clock`, or not sent: `gone`, `barred`, `taken-out`; of one
 * conversation, `late` too, one that went well after its time. */
static int later_row(void *ctx, const fzn_node_later_t *l)
{
	static const char *const STANDS[] = { "-", "waiting", "clock", "gone", "barred", "taken-out", "late" };
	struct kept_rows *r = ctx;
	char head[2u * FZN_PUBKEY_LEN + FZN_CONTACT_NAME_WORD_MAX + 2u * FZN_MESSAGE_ID_LEN + 96u];
	size_t h = 2u * FZN_PUBKEY_LEN, wrote = 0;
	int n;

	hex_of(l->key, FZN_PUBKEY_LEN, head);
	head[h++] = ',';
	if (l->group)
		head[h++] = '@';
	if (l->name_len)
		h += fzn_contact_name_escape(l->name, l->name_len, head + h, sizeof(head) - h);
	else
		head[h++] = '-';
	head[h++] = ',';
	hex_of(l->id, FZN_MESSAGE_ID_LEN, head + h);
	h += 2u * FZN_MESSAGE_ID_LEN;
	n = snprintf(head + h, sizeof(head) - h, ",%llu,%s,%llu,%d,", (unsigned long long)l->due_ms, STANDS[l->state],
	             (unsigned long long)l->went_ms, l->readable);
	if (n < 0 || (size_t)n >= sizeof(head) - h)
		return 0;
	h += (size_t)n;
	if (r->cap - r->used < h + 1u
	    || escape((const uint8_t *)l->text, l->text_len, r->out + r->used + 1u + h, r->cap - r->used - 1u - h, &wrote)
	               < l->text_len)
		return 0;
	r->out[r->used] = ' ';
	memcpy(r->out + r->used + 1u, head, h);
	r->used += 1u + h + wrote;
	return 1;
}

static size_t list_later(fzn_node_messages_t *nm, const uint8_t *conversation, size_t from, char *reply, size_t cap)
{
	static char rows[FZN_REPLY_MAX], detail[FZN_REPLY_MAX];
	const size_t limit = fzn_reply_ok_room(cap) < sizeof(detail) ? fzn_reply_ok_room(cap) : sizeof(detail);
	struct kept_rows r = { rows, limit > 64u ? limit - 64u : 0u, 0 };
	const size_t n = fzn_node_messages_later_each(nm, conversation, from, later_row, &r);
	const int k = snprintf(detail, sizeof(detail), "%zu %zu", n, from);

	if (k < 0 || (size_t)k + r.used > limit)
		return 0;
	memcpy(detail + k, rows, r.used);
	return answer(reply, cap, FZN_REPLY_OK, detail, (size_t)k + r.used);
}

/* `set message WHO later ID now|MS`, its words as they are, and `remove message WHO later ID`. */
static size_t later_set(fzn_node_messages_t *nm, const uint8_t contact[FZN_PUBKEY_LEN], int withdraw, const uint8_t *at,
                        size_t left, char *reply, size_t cap)
{
	const char *usage = withdraw ? "remove message WHO later ID" : "set message WHO later ID now|MS";
	uint8_t id[FZN_MESSAGE_ID_LEN];
	const char *why = NULL;
	const uint8_t *w = NULL;
	size_t w_len = 0, i;
	uint64_t ms = 0;
	int did;

	if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || !parse_hex(w, w_len, id, FZN_MESSAGE_ID_LEN)
	    || (withdraw ? left != 0u
	                 : !fzn_next_word_before_text(&at, &left, &w, &w_len) || left
	                           || (!is_word(w, w_len, "now") && (!all_digits(w, w_len) || w_len > 19u))))
		return say(reply, cap, FZN_REPLY_MALFORMED, usage);
	for (i = 0; !withdraw && !is_word(w, w_len, "now") && i < w_len; i++)
		ms = ms * 10u + (uint64_t)(w[i] - '0');
	did = fzn_node_messages_later_do(nm, contact, id,
	                                 withdraw                    ? FZN_NODE_LATER_WITHDRAW
	                                 : is_word(w, w_len, "now") ? FZN_NODE_LATER_NOW
	                                                             : FZN_NODE_LATER_MOVE,
	                                 ms, &why);
	return did > 0 ? say(reply, cap, FZN_REPLY_OK, NULL)
	               : say(reply, cap, did < 0 ? FZN_REPLY_MALFORMED : FZN_REPLY_ERROR, why);
}

static size_t set(fzn_node_messages_t *nm, const uint8_t *at, size_t left, char *reply,
                  size_t cap)
{
	static const char USAGE[] = "set message WHO out|in ID "
	                            "delivered|settled|handed-over|not-delivered, "
	                            "or set message WHO read ID, or set message WHO disown ID, "
	                            "or set message WHO fade SECONDS, "
	                            "or set message WHO keep|keep-no-more out|in ID, "
	                            "or set message WHO heard ID, "
	                            "or set message WHO later ID now|MS";
	uint8_t contact[FZN_PUBKEY_LEN], id[FZN_MESSAGE_ID_LEN], direction = 0, state = 0;
	const uint8_t *w, *rest = at;
	size_t w_len, rest_left = left;
	fzn_messages_err_t err;

	/* `WHO read ID`: the conversation read up to that line. sec 528. */
	if (fzn_next_word_before_text(&rest, &rest_left, &w, &w_len) && who(nm, w, w_len, contact)
	    && fzn_next_word_before_text(&rest, &rest_left, &w, &w_len) && is_word(w, w_len, "read")) {
		uint8_t held[FZN_MESSAGE_ID_LEN];

		if (!fzn_next_word_before_text(&rest, &rest_left, &w, &w_len)
		    || !parse_hex(w, w_len, id, FZN_MESSAGE_ID_LEN) || rest_left)
			return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
		/* THIS USER'S OWN GROUP LINE BY THE ID THE LISTING GIVES, sec 1354:
		 * its shared one (sec 1285), mapped to the id the index holds it
		 * under, as `remove message` does -- kept as given, a read at a
		 * group's newest line, when it was this user's, set a position no
		 * count reaches, and every line read came back unread on every
		 * host (fuzzypickles' unread tracker). A line that came in is filed
		 * under the shared id already. */
		{
			uint8_t own[FZN_MESSAGE_ID_LEN], shared[FZN_MESSAGE_ID_LEN];
			char group_name[FZN_CONTACT_NAME_MAX + 1u];
			size_t group_name_len = 0;

			if (fzn_node_group_name(nm->m.store, contact, group_name, &group_name_len) == FZN_CONTACT_OK
			    && find_own(nm, contact, id, own, shared))
				memcpy(id, own, FZN_MESSAGE_ID_LEN);
		}
		/* READ WHERE IT WAS READ, sec 1084, fuzzypickles': `ok unchanged`, which
		 * the daemon publishes nothing for -- no change happened. */
		if (fzn_messages_read_position(&nm->m, contact, held)
		    && memcmp(held, id, FZN_MESSAGE_ID_LEN) == 0)
			return say(reply, cap, FZN_REPLY_OK, "unchanged");
		err = fzn_messages_read_up_to(&nm->m, contact, id);
	} else if (rest = at, rest_left = left, fzn_next_word_before_text(&rest, &rest_left, &w, &w_len) && who(nm, w, w_len, contact)
	           && fzn_next_word_before_text(&rest, &rest_left, &w, &w_len) && is_word(w, w_len, "disown")) {
		return disown(nm, contact, rest, rest_left, reply, cap);
	} else if (rest = at, rest_left = left, fzn_next_word_before_text(&rest, &rest_left, &w, &w_len) && who(nm, w, w_len, contact)
	           && fzn_next_word_before_text(&rest, &rest_left, &w, &w_len) && is_word(w, w_len, "fade")) {
		return fade_set(nm, contact, rest, rest_left, reply, cap);
	} else if (rest = at, rest_left = left, fzn_next_word_before_text(&rest, &rest_left, &w, &w_len) && who(nm, w, w_len, contact)
	           && fzn_next_word_before_text(&rest, &rest_left, &w, &w_len) && (is_word(w, w_len, "keep") || is_word(w, w_len, "keep-no-more"))) {
		return keep_set(nm, contact, is_word(w, w_len, "keep"), rest, rest_left, reply, cap);
	} else if (rest = at, rest_left = left, fzn_next_word_before_text(&rest, &rest_left, &w, &w_len) && who(nm, w, w_len, contact)
	           && fzn_next_word_before_text(&rest, &rest_left, &w, &w_len) && is_word(w, w_len, "heard")) {
		return heard_set(nm, contact, rest, rest_left, reply, cap);
	} else if (rest = at, rest_left = left, fzn_next_word_before_text(&rest, &rest_left, &w, &w_len) && who(nm, w, w_len, contact)
	           && fzn_next_word_before_text(&rest, &rest_left, &w, &w_len) && is_word(w, w_len, "later")) {
		return later_set(nm, contact, 0, rest, rest_left, reply, cap);
	} else {
		if (!line_of(nm, &at, &left, contact, &direction, id)
		    || !fzn_next_word_before_text(&at, &left, &w, &w_len) || !state_of(w, w_len, &state) || left)
			return who_refused(reply, cap, USAGE);
		err = fzn_messages_mark(&nm->m, contact, direction, id, state);
	}
	if (err != FZN_MESSAGES_OK)
		return refuse(reply, cap, err);
	nm->fresh = 1;
	return say(reply, cap, FZN_REPLY_OK, NULL);
}

/* `get message owed`, sec 661: `ok HELD DELIVERED MORE` -- this host's
 * lines to its contacts still owed, those not yet delivered and those
 * delivered and not settled: fuzzypickles' `outbox_held`. A group's lines
 * are left out, delivered once sealed and settled never (sec 629); a line
 * handed over or given up is no longer this host's to owe. MORE is 0, as
 * every line owed is counted; it stays, so a client reading three numbers
 * still reads three.
 *
 * FROM THE LINES STILL TO SETTLE ALONE, sec 2007, as sec 1989 answers the
 * client's listing of them: it walked every conversation from its owed
 * floor, which with a year's lines took 1.6 s, and it is what every status
 * asks, a window's every two seconds (fuzzypickles, 2026-12-24). */
struct owed_tally {
	fzn_node_messages_t *nm;
	size_t held, delivered;
};

static int owed_counted(void *ctx, const fzn_message_t *p)
{
	struct owed_tally *t = ctx;
	char group[FZN_CONTACT_NAME_MAX + 1u];
	size_t group_len = 0;
	fzn_contact_t c;

	/* A GROUP'S LINE never settles, and is let go from the set. */
	if (fzn_contact_get(t->nm->m.store, p->contact, &c) != FZN_CONTACT_OK
	    && fzn_node_group_name(t->nm->m.store, p->contact, group, &group_len) == FZN_CONTACT_OK)
		return 0;
	if (p->direction == FZN_MESSAGE_OUT && same_key(p->device, t->nm->m.issuer)) {
		t->held += p->state == 0u;
		t->delivered += p->state == FZN_MESSAGE_DELIVERED;
	}
	return 1;
}

static size_t get_owed(fzn_node_messages_t *nm, char *reply, size_t cap)
{
	struct owed_tally t = { nm, 0, 0 };
	char detail[64];
	fzn_messages_err_t err;
	int k;

	err = fzn_messages_unsettled(&nm->m, owed_counted, &t);
	if (err != FZN_MESSAGES_OK)
		return refuse(reply, cap, err);
	k = snprintf(detail, sizeof(detail), "%zu %zu 0", t.held, t.delivered);
	if (k < 0 || (size_t)k >= sizeof(detail))
		return 0;
	return answer(reply, cap, FZN_REPLY_OK, detail, (size_t)k);
}

/* `get message [WHO] held-back`, sec 792: `ok MONTHS LINES NEWEST` from
 * the caller's table of months the rules declined at the last pass --
 * every conversation's, or `contact`'s alone. */
static size_t get_held_back(fzn_node_messages_t *nm, const uint8_t *contact, char *reply,
                            size_t cap)
{
	size_t i, months = 0;
	uint64_t lines = 0;
	uint32_t newest = 0;
	char detail[64];
	int k;

	for (i = 0; nm->held_back && i < nm->n_held_back; i++) {
		const fzn_node_message_held_back_t *h = &nm->held_back[i];

		if (contact && memcmp(h->contact, contact, FZN_PUBKEY_LEN) != 0)
			continue;
		months++;
		lines += h->lines;
		if (h->month > newest)
			newest = h->month;
	}
	k = snprintf(detail, sizeof(detail), "%zu %llu %lu", months, (unsigned long long)lines,
	             (unsigned long)newest);
	if (k < 0 || (size_t)k >= sizeof(detail))
		return 0;
	return answer(reply, cap, FZN_REPLY_OK, detail, (size_t)k);
}

/* `get message WHO unread`: `ok COUNT MORE`, MORE 1 when the count is a
 * floor. sec 528. */
static size_t export_conversation(fzn_node_messages_t *nm, const uint8_t key[FZN_PUBKEY_LEN], const uint8_t *path,
                                  size_t path_len, char *reply, size_t cap);

static size_t get(fzn_node_messages_t *nm, const uint8_t *at, size_t left, char *reply,
                  size_t cap)
{
	uint8_t contact[FZN_PUBKEY_LEN];
	const uint8_t *w;
	size_t w_len, count = 0;
	char detail[48];
	int more = 0, k;
	fzn_messages_err_t err;

	if (left == 4u && memcmp(at, "owed", 4u) == 0)
		return get_owed(nm, reply, cap);
	if (left == 9u && memcmp(at, "held-back", 9u) == 0)
		return get_held_back(nm, NULL, reply, cap);
	if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || !who(nm, w, w_len, contact) || !fzn_next_word_before_text(&at, &left, &w, &w_len))
		return who_refused(reply, cap, "get message WHO unread|held-back|fade|export PATH, owed, or held-back");
	/* THE CONVERSATION WRITTEN OUT, sec 1991: PATH the rest of the line. */
	if (is_word(w, w_len, "export"))
		return export_conversation(nm, contact, at, left, reply, cap);
	if (left)
		return who_refused(reply, cap, "get message WHO unread|held-back|fade|export PATH, owed, or held-back");
	if (is_word(w, w_len, "held-back"))
		return get_held_back(nm, contact, reply, cap);
	if (is_word(w, w_len, "fade"))
		return fade_get(nm, contact, reply, cap);
	if (!is_word(w, w_len, "unread"))
		return say(reply, cap, FZN_REPLY_MALFORMED,
		           "get message WHO unread|held-back|fade|export PATH, owed, or held-back");
	err = fzn_messages_unread(&nm->m, contact, &count, &more);
	if (err != FZN_MESSAGES_OK)
		return refuse(reply, cap, err);
	k = snprintf(detail, sizeof(detail), "%zu %d", count, more);
	if (k < 0 || (size_t)k >= sizeof(detail))
		return 0;
	return answer(reply, cap, FZN_REPLY_OK, detail, (size_t)k);
}

/* `FROM SHOWN MORE`: two numbers of at most four digits and a flag. */
#define LIST_HEAD_MAX 16u

static int all_digits(const uint8_t *w, size_t w_len)
{
	size_t i;

	for (i = 0; i < w_len; i++)
		if (w[i] < '0' || w[i] > '9')
			return 0;
	return w_len > 0u;
}

/* WHETHER THE CONVERSATION `key` IS OF SOMEBODY HERE, sec 2289: a contact, or a group of
 * `held`, as `unread_held` listed them. */
static int unread_shown(const fzn_node_messages_t *nm, const fzn_group_held_t *held, const uint8_t *key)
{
	size_t i;

	if (!nm->stands || nm->stands(nm->stands_ctx, key))
		return 1;
	for (i = 0; i < held->n; i++)
		if (memcmp(held->ids[i], key, FZN_PUBKEY_LEN) == 0)
			return 1;
	return 0;
}

/* THE GROUPS HELD, once for a whole list: 1, or 0 where they did not read. */
static int unread_held(const fzn_node_messages_t *nm, fzn_group_held_t *held)
{
	memset(held, 0, sizeof(*held));
	return !nm->stands || fzn_group_log_held(nm->m.store, held) == FZN_GROUP_LOG_OK;
}

/* `list message unread [FROM]`, sec 1084, fuzzypickles': `ok TOTAL FROM SHOWN
 * KEY,COUNT,MORE ...`, every conversation's unread count in one reply -- a
 * contact's key, or a group's id -- where a client asked `get message WHO unread`
 * once a conversation. COUNT and MORE as `get message WHO unread` says them.
 * Paged by conversation: the next page from FROM + SHOWN. */
static size_t list_unread(fzn_node_messages_t *nm, size_t from, char *reply, size_t cap)
{
	static char items[FZN_REPLY_MAX], detail[FZN_REPLY_MAX];
	size_t limit = fzn_reply_ok_room(cap), n = 0, b, total = 0, shown = 0, used = 0;
	static fzn_group_held_t held;
	int k, full = 0;

	fzn_group_held_free(&held);
	if (!conversations_listed(nm, &n) || !unread_held(nm, &held))
		return say(reply, cap, FZN_REPLY_ERROR, "the conversations did not list");
	for (b = 0; b < n; b++) {
		const uint8_t *contact = buckets[b].subject;
		char row[2u * FZN_PUBKEY_LEN + 48u];
		size_t count = 0;
		int more = 0;

		if (b > 0 && memcmp(buckets[b - 1u].subject, contact, FZN_PUBKEY_LEN) == 0)
			continue;
		if (!unread_shown(nm, &held, contact))
			continue;
		/* EVERY CONVERSATION COUNTED for TOTAL; those from FROM shown while
		 * they fit, the rest the next page's. */
		if (total++ < from || full)
			continue;
		if (fzn_messages_unread(&nm->m, contact, &count, &more) != FZN_MESSAGES_OK)
			return say(reply, cap, FZN_REPLY_ERROR, "an unread count did not read");
		hex_of(contact, FZN_PUBKEY_LEN, row);
		k = snprintf(row + 2u * FZN_PUBKEY_LEN, sizeof(row) - 2u * FZN_PUBKEY_LEN, ",%zu,%d",
		             count, more);
		if (k < 0 || (size_t)k >= sizeof(row) - 2u * FZN_PUBKEY_LEN)
			return 0;
		k += (int)(2u * FZN_PUBKEY_LEN);
		/* A ROW GOES IN WHOLE, room left for the head `TOTAL FROM SHOWN`. */
		if (LIST_HEAD_MAX + 24u + used + 1u + (size_t)k > limit || used + 1u + (size_t)k > sizeof(items)) {
			full = 1;
			continue;
		}
		items[used] = ' ';
		memcpy(items + used + 1u, row, (size_t)k);
		used += 1u + (size_t)k;
		shown++;
	}
	k = snprintf(detail, sizeof(detail), "%zu %zu %zu", total, from, shown);
	if (k < 0 || (size_t)k + used > limit || (size_t)k + used > sizeof(detail))
		return 0;
	memcpy(detail + k, items, used);
	return answer(reply, cap, FZN_REPLY_OK, detail, (size_t)k + used);
}

/* ---- every conversation's newest line, sec 1136 -------------------------- */

/* A SHORT TEXT, the most of a line a list shows under a name: whole UTF-8
 * characters, never one cut in two. */
#define NEWEST_TEXT_MAX 60u

typedef struct newest_row {
	uint8_t key[FZN_PUBKEY_LEN];
	uint64_t stime; /* 0 for a conversation with no line yet */
	/* ITS NEWEST CALL, where that is newer than its newest line, sec 1270:
	 * the row ordered by when it was rung, and listed as the call. */
	int is_call;
	fzn_message_call_t call;
} newest_row_t;

static newest_row_t *newest_rows;
static size_t newest_room;

static int newest_add(const uint8_t key[FZN_PUBKEY_LEN], uint64_t stime, size_t *n)
{
	if (*n == newest_room) {
		size_t room = newest_room ? newest_room * 2u : 256u;
		newest_row_t *grown = realloc(newest_rows, room * sizeof(*grown));

		if (!grown)
			return 0;
		newest_rows = grown;
		newest_room = room;
	}
	memcpy(newest_rows[*n].key, key, FZN_PUBKEY_LEN);
	newest_rows[*n].stime = stime;
	newest_rows[*n].is_call = 0;
	(*n)++;
	return 1;
}

/* NEWEST FIRST, a conversation with no line last, ties by key so a page
 * boundary falls in the same place every time. */
static int newest_order(const void *a, const void *b)
{
	const newest_row_t *x = a, *y = b;

	if (x->stime != y->stime)
		return x->stime > y->stime ? -1 : 1;
	return memcmp(x->key, y->key, FZN_PUBKEY_LEN);
}

static int newest_by_key(const void *a, const void *b)
{
	return memcmp(((const newest_row_t *)a)->key, ((const newest_row_t *)b)->key, FZN_PUBKEY_LEN);
}

/* Whether `key` has a line among the first `with_lines` rows, sorted by key:
 * a search, not a scan, at thousands of contacts and groups. */
static int newest_has(const uint8_t key[FZN_PUBKEY_LEN], size_t with_lines)
{
	newest_row_t probe;

	memcpy(probe.key, key, FZN_PUBKEY_LEN);
	return with_lines
	       && bsearch(&probe, newest_rows, with_lines, sizeof(*newest_rows), newest_by_key) != NULL;
}

struct newest_walk {
	fzn_node_messages_t *nm;
	size_t *n;
	size_t with_lines;
	int failed;
};

/* A CONTACT WITH NO LINE YET is listed too, so a list can say so. */
static int newest_contact(void *ctx, const fzn_contact_t *c)
{
	struct newest_walk *w = ctx;

	if (newest_has(c->key, w->with_lines))
		return 1;
	if (!newest_add(c->key, 0, w->n)) {
		w->failed = 1;
		return 0;
	}
	return 1;
}

/* ---- whom a line names, sec 2156 ------------------------------------------ */

struct name_wanted {
	const uint8_t *key;
	fzn_contact_t c;
	int found;
};

static int name_wanted_is(void *ctx, const fzn_contact_t *c)
{
	struct name_wanted *w = ctx;

	if (memcmp(c->key, w->key, FZN_MESSAGE_NAMES_KEY_LEN) != 0)
		return 1;
	w->c = *c;
	w->found = 1;
	return 0;
}

/* THIS USER'S NAME for the one a line names: their contact; themself as the
 * writer put it; anybody else the writer's word and the key's first digits. */
static size_t name_here(void *ctx, const uint8_t key[FZN_MESSAGE_NAMES_KEY_LEN], const char *as, size_t as_len,
                        char *out, size_t cap)
{
	fzn_node_messages_t *nm = ctx;
	static struct name_wanted w;

	if (nm->user && *nm->user && memcmp(*nm->user, key, FZN_MESSAGE_NAMES_KEY_LEN) == 0)
		return 0;
	w.key = key;
	w.found = 0;
	(void)fzn_contact_each(nm->m.store, name_wanted_is, &w);
	if (!w.found)
		return fzn_message_name_unknown(key, as, as_len, out, cap);
	if (w.c.name_len >= cap)
		return cap;
	memcpy(out, w.c.name, w.c.name_len);
	return w.c.name_len;
}

/* A LINE'S OWN WORDS as this user reads them: as they are where they name
 * nobody, else written out here, good until the next. */
static const char *words_here(fzn_node_messages_t *nm, const char *text, size_t *len)
{
	static char said[FZN_MESSAGE_NAMES_SAID_MAX];
	fzn_message_names_t names;

	if (!fzn_message_names_parse(text, *len, &names))
		return text;
	*len = fzn_message_names_say(text, *len, name_here, nm, said, sizeof(said));
	return said;
}

/* `len` BYTES OF `text` CUT TO WHAT A LIST SHOWS, not in the middle of a character: any
 * continuation bytes backed off. */
static size_t newest_cut(const char *text, size_t len)
{
	size_t n = len < NEWEST_TEXT_MAX ? len : NEWEST_TEXT_MAX;

	while (n < len && n > 0u && ((uint8_t)text[n] & 0xc0u) == 0x80u)
		n--;
	return n;
}

/* WHAT A LIST SHOWS OF A LINE: its kind and a short text -- a file's name, and
 * on a line of their own the first of the words it came with (sec 2290),
 * a sticker's description, the line's first characters, or nothing for a
 * shell whose month's key is gone. */
static const char *newest_kind(fzn_node_messages_t *nm, const fzn_message_t *p, const char **text, size_t *len)
{
	static fzn_attachment_t file;
#ifdef FZN_STICKERS_ON
	static fzn_sticker_ref_t sticker;
#endif
	const char *own;
	size_t n, whole;

	*text = p->text;
	*len = 0;
	/* TAKEN BACK, sec 1284: a shell too, and said as what it is. */
	if (p->state == FZN_MESSAGE_UNSENT)
		return "unsent";
	if (!p->readable)
		return "shell";
	/* SENT FROM A DEVICE TAKEN OUT, sec 2043: its text, said as not this user's. */
	if (p->state == FZN_MESSAGE_TAKEN_OUT) {
		whole = p->text_len;
		*text = words_here(nm, p->text, &whole);
		*len = newest_cut(*text, whole);
		return "taken-out";
	}
	/* IN AN ANSWER TOO: it was listed as the reference it is sent as. */
	own = fzn_message_own_text(p->text, p->text_len, &whole);
	if (fzn_attachment_parse(own, whole, &file)) {
		static char named[FZN_ATTACHMENT_NAME_MAX + 1u + NEWEST_TEXT_MAX];
		size_t words_at;

		own = words_here(nm, own, &whole);
		words_at = fzn_message_caption_at(own, whole);
		n = newest_cut(own + words_at, whole - words_at);
		memcpy(named, file.name, file.name_len);
		*text = named;
		*len = file.name_len;
		if (n) {
			named[(*len)++] = '\n';
			memcpy(named + *len, own + words_at, n);
			*len += n;
		}
		return "file";
	}
#ifdef FZN_STICKERS_ON
	if (fzn_sticker_ref_parse(own, whole, &sticker)) {
		*text = sticker.description;
		*len = sticker.description_len;
		return "sticker";
	}
#endif
	/* WHOM IT NAMES by this user's names for them, sec 2156, before it is cut. */
	whole = p->text_len;
	*text = words_here(nm, p->text, &whole);
	*len = newest_cut(*text, whole);
	return "text";
}

/* `list message newest [FROM]`, sec 1136, fuzzypickles' (inbox 1704Z): `ok
 * TOTAL FROM SHOWN KEY,STIME,DIRECTION,SENDER,KIND,TEXT ...`, every
 * conversation -- a contact's key or a group's id -- with its newest line,
 * newest first, one with no line yet last as `KEY,0,-,-,none,`. A client's
 * conversation list is one request a refresh, where it was a request a
 * conversation. DIRECTION `out` or `in`; SENDER a group's member who wrote
 * an `in` line, as `list message` names one, else `-`; KIND `text`, `file`,
 * `sticker`, `shell`, `unsent`, `taken-out` (sec 2043: sent from a device taken out, its text
 * after), or `call` (sec 1270) -- a call newer than any line,
 * STIME when it was rung, its TEXT `OUTCOME:KINDS:SECONDS` as line.h's; TEXT escaped, the most a list shows of it. Paged by
 * row from FROM. */
/* EVERY CONVERSATION, newest first: its key and its newest line's time, in
 * newest_rows[0..*rows). What `list message newest` pages through and the
 * binary listing streams (sec 1155) alike. 0, `*why` said, when a list did
 * not read. */
static uint64_t newest_at(const fzn_message_t *p)
{
	/* WHERE IT STANDS, sec 2221: by its stamp, unless that is far ahead of when it came. */
	const uint64_t at = fzn_message_placed(p->stime, p->written_at);

	return at ? at : 1u;
}

static int newest_gather(fzn_node_messages_t *nm, size_t *rows_out, const char **why)
{
	static fzn_message_t newest[1];
	size_t n = 0, b, rows = 0, got = 0;
	int more = 0;
	struct newest_walk walk;
	fzn_group_held_t held = { NULL, 0, 0 };

	*rows_out = 0;
	if (!conversations_listed(nm, &n)) {
		*why = "the conversations did not list";
		return 0;
	}
	for (b = 0; b < n; b++) {
		const uint8_t *key = buckets[b].subject;

		if (b > 0 && memcmp(buckets[b - 1u].subject, key, FZN_PUBKEY_LEN) == 0)
			continue;
		got = 0;
		if (fzn_messages_page(&nm->m, key, 0, newest, 1u, &got, &more) != FZN_MESSAGES_OK) {
			*why = "a conversation's newest line did not read";
			return 0;
		}
		if (!newest_add(key, got ? newest_at(&newest[0]) : 0u, &rows)) {
			*why = "no room to list the conversations";
			return 0;
		}
	}
	if (rows)
		qsort(newest_rows, rows, sizeof(*newest_rows), newest_by_key);
	walk.nm = nm;
	walk.n = &rows;
	walk.with_lines = rows;
	walk.failed = 0;
	if (fzn_contact_each(nm->m.store, newest_contact, &walk) != FZN_CONTACT_OK || walk.failed) {
		*why = "the contacts did not list";
		return 0;
	}
	if (fzn_group_log_held(nm->m.store, &held) != FZN_GROUP_LOG_OK) {
		fzn_group_held_free(&held);
		*why = "the groups did not list";
		return 0;
	}
	for (b = 0; b < held.n; b++) {
		if (!newest_has(held.ids[b], walk.with_lines) && !newest_add(held.ids[b], 0, &rows)) {
			fzn_group_held_free(&held);
			*why = "no room to list the conversations";
			return 0;
		}
	}
	fzn_group_held_free(&held);
	/* A CALL NEWER THAN THE NEWEST LINE, sec 1270, fuzzypickles': the
	 * conversation is listed by the call and moves up with it, as a list
	 * shows "Missed call". One index row a conversation, read here. */
	for (b = 0; b < rows; b++) {
		fzn_message_call_t call;
		size_t calls = 0;

		if (fzn_messages_calls(&nm->m, newest_rows[b].key, &call, 1u, &calls) == FZN_MESSAGES_OK && calls
		    && call.started && call.started * 1000u > newest_rows[b].stime) {
			newest_rows[b].stime = call.started * 1000u;
			newest_rows[b].is_call = 1;
			newest_rows[b].call = call;
		}
	}
	if (rows)
		qsort(newest_rows, rows, sizeof(*newest_rows), newest_order);
	*rows_out = rows;
	return 1;
}

/* ROW `r` OF newest_gather'S, as a listing says it: its newest line's time,
 * direction, kind and the most of it a list shows, and a group member who
 * wrote an incoming one -- by this user's contact for them, else their key's
 * first eight bytes. The text points into a page read here, good until the
 * next row is read. 0 when the line did not read. */
/* WHO WROTE A GROUP'S INCOMING LINE, as a listing names them: this user's
 * contact for them, else their key's first eight bytes in hex, into `out`
 * (FZN_CONTACT_NAME_MAX bytes at least), and their whole key into `who`; 0
 * bytes for any other line. */
static size_t line_sender(fzn_node_messages_t *nm, const fzn_message_t *p, char *out, uint8_t who[FZN_PUBKEY_LEN])
{
	const fzn_group_lines_t lines = { nm->m.store, nm->m.hash };
	fzn_contact_t c;

	if (p->direction != FZN_MESSAGE_IN
	    || fzn_group_lines_sender(&lines, p->contact, p->id, who) != FZN_GROUP_LINES_OK)
		return 0;
	/* SOMEBODY BLOCKED BY THEIR KEY, sec 2297, though a device of this user's keeps what it called
	 * them: a listing names them on all alike, which is what a view hides their words by. */
	if (!(nm->m.unheard && nm->m.unheard(nm->m.unheard_ctx, p->contact, p->id))
	    && fzn_contact_get(nm->m.store, who, &c) == FZN_CONTACT_OK) {
		memcpy(out, c.name, c.name_len);
		return c.name_len;
	}
	hex_of(who, 8u, out);
	return 16u;
}

static int newest_line_at(fzn_node_messages_t *nm, size_t r, fzn_node_newest_t *o)
{
	static fzn_message_t newest[1];
	static char sender[FZN_CONTACT_NAME_MAX + 2u * FZN_PUBKEY_LEN + 1u];
	uint8_t who[FZN_PUBKEY_LEN];
	size_t got = 0;
	int more = 0;
	const fzn_message_t *p;
	const char *kind;

	memset(o, 0, sizeof(*o));
	o->key = newest_rows[r].key;
	o->kind = FZN_NODE_NEWEST_NONE;
	o->text = "";
	o->sender = sender;
	if (!newest_rows[r].stime)
		return 1;
	if (newest_rows[r].is_call) {
		const fzn_message_call_t *c = &newest_rows[r].call;

		o->stime_ms = newest_rows[r].stime;
		o->outgoing = c->direction == FZN_MESSAGE_OUT;
		o->kind = FZN_NODE_NEWEST_CALL;
		o->call_outcome = c->outcome;
		o->call_kinds = c->kinds;
		o->call_seconds = c->seconds;
		return 1;
	}
	if (fzn_messages_page(&nm->m, newest_rows[r].key, 0, newest, 1u, &got, &more) != FZN_MESSAGES_OK
	    || !got)
		return 0;
	p = &newest[0];
	o->stime_ms = fzn_message_placed(p->stime, p->written_at);
	o->outgoing = p->direction == FZN_MESSAGE_OUT;
	kind = newest_kind(nm, p, &o->text, &o->text_len);
	o->kind = kind[0] == 's' ? (kind[1] == 'h' ? FZN_NODE_NEWEST_SHELL : FZN_NODE_NEWEST_STICKER)
	          : kind[0] == 'f' ? FZN_NODE_NEWEST_FILE
	          : kind[0] == 'u' ? FZN_NODE_NEWEST_UNSENT
	          : kind[1] == 'a' ? FZN_NODE_NEWEST_TAKEN_OUT
	                           : FZN_NODE_NEWEST_TEXT;
	o->sender_len = line_sender(nm, p, sender, who);
	return 1;
}

static const char *const NEWEST_KIND_WORD[] = { "none", "text", "file", "sticker", "shell", "call", "unsent",
	                                         "taken-out" };

static size_t list_newest(fzn_node_messages_t *nm, size_t from, char *reply, size_t cap)
{
	static char items[FZN_REPLY_MAX], detail[FZN_REPLY_MAX];
	size_t limit = fzn_reply_ok_room(cap), rows = 0, r, shown = 0, used = 0;
	int k, full = 0;
	const char *why = NULL;
	fzn_node_newest_t l;

	if (!newest_gather(nm, &rows, &why))
		return say(reply, cap, FZN_REPLY_ERROR, why);
	for (r = from; r < rows && !full; r++) {
		char row[2u * FZN_PUBKEY_LEN + 3u * FZN_CONTACT_NAME_MAX + 3u * FZN_ATTACHMENT_NAME_MAX
		         + 3u * NEWEST_TEXT_MAX + 99u];
		size_t h = 0, wrote = 0;

		if (!newest_line_at(nm, r, &l))
			return say(reply, cap, FZN_REPLY_ERROR, "a conversation's newest line did not read");
		hex_of(l.key, FZN_PUBKEY_LEN, row);
		h = 2u * FZN_PUBKEY_LEN;
		k = snprintf(row + h, sizeof(row) - h, ",%llu,%s,", (unsigned long long)l.stime_ms,
		             l.kind == FZN_NODE_NEWEST_NONE ? "-" : l.outgoing ? "out" : "in");
		if (k < 0 || (size_t)k >= sizeof(row) - h)
			return 0;
		h += (size_t)k;
		/* THE SENDER ONE ESCAPED WORD, sec 2017. */
		if (l.sender_len) {
			h += fzn_contact_name_escape(l.sender, l.sender_len, row + h, sizeof(row) - h);
		} else {
			row[h++] = '-';
		}
		k = snprintf(row + h, sizeof(row) - h, ",%s,", NEWEST_KIND_WORD[l.kind]);
		if (k < 0 || (size_t)k >= sizeof(row) - h)
			return 0;
		h += (size_t)k;
		/* A CALL'S TEXT IS ITS WORDS, sec 1270: OUTCOME:KINDS:SECONDS. */
		if (l.kind == FZN_NODE_NEWEST_CALL) {
			k = snprintf(row + h, sizeof(row) - h, "%u:%u:%lu", l.call_outcome, l.call_kinds,
			             (unsigned long)l.call_seconds);
			if (k < 0 || (size_t)k >= sizeof(row) - h)
				return 0;
			h += (size_t)k;
		} else {
			if (escape((const uint8_t *)l.text, l.text_len, row + h, sizeof(row) - h, &wrote) < l.text_len)
				return 0;
			h += wrote;
		}
		/* A ROW GOES IN WHOLE, room left for the head `TOTAL FROM SHOWN`. */
		if (LIST_HEAD_MAX + 24u + used + 1u + h > limit || used + 1u + h > sizeof(items)) {
			full = 1;
			break;
		}
		items[used] = ' ';
		memcpy(items + used + 1u, row, h);
		used += 1u + h;
		shown++;
	}
	k = snprintf(detail, sizeof(detail), "%zu %zu %zu", rows, from, shown);
	if (k < 0 || (size_t)k + used > limit || (size_t)k + used > sizeof(detail))
		return 0;
	memcpy(detail + k, items, used);
	return answer(reply, cap, FZN_REPLY_OK, detail, (size_t)k + used);
}

int fzn_node_messages_newest_each(fzn_node_messages_t *nm,
                                  void (*each)(void *ctx, const fzn_node_newest_t *line), void *ctx)
{
	size_t rows = 0, r;
	const char *why = NULL;
	fzn_node_newest_t l;

	if (!nm || !each || !newest_gather(nm, &rows, &why))
		return 0;
	for (r = 0; r < rows; r++) {
		if (!newest_line_at(nm, r, &l))
			return 0;
		each(ctx, &l);
	}
	return 1;
}

/* ---- every conversation's past calls, sec 2155 -------------------------- */

struct past_one {
	uint8_t whose[FZN_PUBKEY_LEN];
	int group;
	fzn_message_call_t call;
};
struct past_walk {
	fzn_node_messages_t *nm;
	struct past_one *rows;
	size_t n, cap;
	int failed;
};

static int past_of(struct past_walk *w, const uint8_t whose[FZN_PUBKEY_LEN], int group)
{
	fzn_message_call_t got[FZN_MESSAGES_CALLS_MAX];
	size_t n = 0, i;

	if (fzn_messages_calls(&w->nm->m, whose, got, FZN_MESSAGES_CALLS_MAX, &n) != FZN_MESSAGES_OK)
		return 0;
	if (w->n + n > w->cap) {
		const size_t cap = w->cap ? w->cap * 2u : 64u;
		struct past_one *grown = realloc(w->rows, cap * sizeof(*grown));

		if (!grown)
			return 0;
		w->rows = grown;
		w->cap = cap;
	}
	for (i = 0; i < n; i++, w->n++) {
		memcpy(w->rows[w->n].whose, whose, FZN_PUBKEY_LEN);
		w->rows[w->n].group = group;
		w->rows[w->n].call = got[i];
	}
	return 1;
}

static int past_contact(void *ctx, const fzn_contact_t *c)
{
	struct past_walk *w = ctx;

	w->failed = !past_of(w, c->key, 0);
	return !w->failed;
}

/* NEWEST FIRST, and of one second by their ids, so that a page's end falls in
 * the same place every time. */
static int past_order(const void *a, const void *b)
{
	const struct past_one *x = a, *y = b;

	if (x->call.started != y->call.started)
		return x->call.started > y->call.started ? -1 : 1;
	return memcmp(x->call.id, y->call.id, FZN_MESSAGE_CALL_ID_LEN);
}

int fzn_node_messages_calls_each(fzn_node_messages_t *nm, size_t from, size_t most, size_t *total,
                                 void (*each)(void *ctx, const uint8_t whose[FZN_PUBKEY_LEN], int group,
                                              const fzn_message_call_t *call),
                                 void *ctx)
{
	struct past_walk w;
	fzn_group_held_t held = { NULL, 0, 0 };
	size_t i;

	memset(&w, 0, sizeof(w));
	w.nm = nm;
	*total = 0;
	if (!nm || !each)
		return 0;
	/* ONE INDEX ROW A CONVERSATION, as the list of conversations reads it. */
	if (fzn_contact_each(nm->m.store, past_contact, &w) != FZN_CONTACT_OK
	    || fzn_group_log_held(nm->m.store, &held) != FZN_GROUP_LOG_OK)
		w.failed = 1;
	for (i = 0; i < held.n && !w.failed; i++)
		w.failed = !past_of(&w, held.ids[i], 1);
	fzn_group_held_free(&held);
	if (!w.failed && w.n) {
		qsort(w.rows, w.n, sizeof(*w.rows), past_order);
		*total = w.n;
		for (i = from; i < w.n && i - from < most; i++)
			each(ctx, w.rows[i].whose, w.rows[i].group, &w.rows[i].call);
	}
	free(w.rows);
	return !w.failed;
}

int fzn_node_messages_conversations_each(fzn_node_messages_t *nm, void (*each)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN]), void *ctx)
{
	size_t n = 0, b;

	if (!nm || !each || !conversations_listed(nm, &n))
		return 0;
	for (b = 0; b < n; b++)
		if (b == 0 || memcmp(buckets[b - 1u].subject, buckets[b].subject, FZN_PUBKEY_LEN) != 0)
			each(ctx, buckets[b].subject);
	return 1;
}

int fzn_node_messages_unread_each(fzn_node_messages_t *nm,
                                  void (*each)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN],
                                               size_t count, int more),
                                  void *ctx)
{
	static fzn_group_held_t held;
	size_t n = 0, b;

	fzn_group_held_free(&held);
	if (!nm || !each || !conversations_listed(nm, &n) || !unread_held(nm, &held))
		return 0;
	for (b = 0; b < n; b++) {
		const uint8_t *contact = buckets[b].subject;
		size_t count = 0;
		int more = 0;

		if ((b > 0 && memcmp(buckets[b - 1u].subject, contact, FZN_PUBKEY_LEN) == 0) || !unread_shown(nm, &held, contact))
			continue;
		if (fzn_messages_unread(&nm->m, contact, &count, &more) != FZN_MESSAGES_OK)
			return 0;
		each(ctx, contact, count, more);
	}
	return 1;
}

/* ---- who has read, sec 2157 ----------------------------------------------- */

struct reader_names {
	const fzn_messages_reader_t *of;
	size_t n;
	fzn_contact_t *c; /* one for each, no name where none is found */
};

static int reader_named(void *ctx, const fzn_contact_t *c)
{
	struct reader_names *r = ctx;
	size_t i;

	for (i = 0; i < r->n; i++)
		if (memcmp(r->of[i].reader, c->key, sizeof(r->of[i].reader)) == 0)
			r->c[i] = *c;
	return 1;
}

void fzn_node_messages_readers_each(fzn_node_messages_t *nm, const uint8_t conversation[FZN_PUBKEY_LEN],
                                    void (*each)(void *ctx, const fzn_messages_reader_t *r, const char *name,
                                                 size_t name_len),
                                    void *ctx)
{
	static fzn_messages_reader_t readers[FZN_MESSAGES_READERS_MAX];
	static fzn_contact_t contacts[FZN_MESSAGES_READERS_MAX];
	struct reader_names names = { readers, 0, contacts };
	size_t i;

	names.n = fzn_messages_readers(&nm->m, conversation, readers);
	memset(contacts, 0, names.n * sizeof(contacts[0]));
	/* THE CONTACTS WALKED ONCE for them all. */
	if (names.n)
		(void)fzn_contact_each(nm->m.store, reader_named, &names);
	for (i = 0; i < names.n; i++)
		each(ctx, &readers[i], contacts[i].name, contacts[i].name_len);
}

struct readers_said {
	size_t from, at, shown, used, limit;
	char *out;
	int full;
};

static void reader_said(void *ctx, const fzn_messages_reader_t *r, const char *name, size_t name_len)
{
	struct readers_said *w = ctx;
	char word[16u + 1u + 20u + 1u + 20u + 1u + FZN_CONTACT_NAME_WORD_MAX + 2u];
	size_t n = 0;

	if (w->at++ < w->from || w->full)
		return;
	word[n++] = ' ';
	hex_of(r->reader, sizeof(r->reader), word + n);
	n += 2u * sizeof(r->reader);
	n += (size_t)snprintf(word + n, sizeof(word) - n, ",%llu,%llu,", (unsigned long long)r->stime,
	                      (unsigned long long)r->told);
	n += fzn_contact_name_escape(name, name_len, word + n, sizeof(word) - n);
	if (w->used + n >= w->limit) {
		w->full = 1;
		return;
	}
	memcpy(w->out + w->used, word, n);
	w->used += n;
	w->shown++;
}

/* `list message readers WHO [FROM]`, sec 2157: `ok TOTAL FROM
 * READER,STIME,TOLD,NAME ...`, NAME empty for one who is no contact. */
static size_t list_readers(fzn_node_messages_t *nm, const uint8_t conversation[FZN_PUBKEY_LEN], size_t from,
                           char *reply, size_t cap)
{
	static char rows[FZN_REPLY_MAX], detail[FZN_REPLY_MAX];
	const size_t room = fzn_reply_ok_room(cap) < sizeof(detail) ? fzn_reply_ok_room(cap) : sizeof(detail);
	struct readers_said w = { from, 0, 0, 0, room > 64u ? room - 64u : 0u, rows, 0 };
	int k;

	fzn_node_messages_readers_each(nm, conversation, reader_said, &w);
	k = snprintf(detail, sizeof(detail), "%zu %zu", w.at, from);
	if (k < 0 || (size_t)k + w.used >= room)
		return 0;
	memcpy(detail + k, rows, w.used);
	return answer(reply, cap, FZN_REPLY_OK, detail, (size_t)k + w.used);
}

/* ONE LINE THAT NAMES THIS USER, as a page of them is sorted and cut. */
typedef struct named_line {
	uint8_t key[FZN_PUBKEY_LEN];
	uint8_t id[FZN_MESSAGE_ID_LEN];
	uint64_t stime;
	int tell;
} named_line_t;

struct named_walk {
	const fzn_messages_t *m;
	const uint8_t *user, *key;
	named_line_t *rows; /* grown, kept for the next asking */
	size_t n, room;
	int tell, failed;
};

static void named_line_seen(void *ctx, const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t stime, const char *text, size_t len)
{
	struct named_walk *w = ctx;

	if (w->failed || !fzn_message_names_user(text, len, w->user) || (w->m->unheard && w->m->unheard(w->m->unheard_ctx, w->key, id)))
		return;
	if (w->n == w->room) {
		const size_t room = w->room ? w->room * 2u : 32u;
		named_line_t *grown = realloc(w->rows, room * sizeof(*grown));

		if (!grown) {
			w->failed = 1;
			return;
		}
		w->rows = grown;
		w->room = room;
	}
	memcpy(w->rows[w->n].key, w->key, FZN_PUBKEY_LEN);
	memcpy(w->rows[w->n].id, id, FZN_MESSAGE_ID_LEN);
	w->rows[w->n].stime = stime;
	w->rows[w->n].tell = w->tell;
	w->n++;
}

/* THE LINES UNREAD THAT NAME THIS USER, `*n` of them, good until the next
 * asking; NULL where one did not read. A CONTACT'S LINE NAMES NOBODY: only a
 * group has members to name, and one to one a mark would be a way round the
 * mute this user set on that contact. */
static const named_line_t *named_gather(fzn_node_messages_t *nm, size_t *n_out)
{
	static named_line_t none;
	static struct named_walk w;
	size_t n = 0, b;

	*n_out = 0;
	w.n = 0;
	w.failed = 0;
	w.m = &nm->m;
	w.user = nm->user ? *nm->user : NULL;
	if (!w.user)
		return &none;
	if (!conversations_listed(nm, &n))
		return NULL;
	if (nm->quiet)
		(void)nm->quiet(nm->quiet_ctx, NULL);
	for (b = 0; b < n; b++) {
		char name[FZN_CONTACT_NAME_MAX + 1u];
		size_t name_len = 0;
		fzn_contact_t c;

		w.key = buckets[b].subject;
		if (b > 0 && memcmp(buckets[b - 1u].subject, w.key, FZN_PUBKEY_LEN) == 0)
			continue;
		if (fzn_contact_get(nm->m.store, w.key, &c) == FZN_CONTACT_OK
		    || fzn_node_group_name(nm->m.store, w.key, name, &name_len) != FZN_CONTACT_OK)
			continue;
		w.tell = (!nm->tells_named || nm->tells_named(nm->tells_named_ctx, w.key))
		         && !(nm->quiet && nm->quiet(nm->quiet_ctx, w.key));
		if (fzn_messages_unread_lines(&nm->m, w.key, 2u + FZN_MESSAGE_NAMES_TAIL_LEN(1u), named_line_seen, &w)
		            != FZN_MESSAGES_OK
		    || w.failed)
			return NULL;
	}
	*n_out = w.n;
	return w.rows ? w.rows : &none;
}

int fzn_node_messages_named_each(fzn_node_messages_t *nm,
                                 void (*each)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN],
                                              const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t stime_ms, int tell),
                                 void *ctx)
{
	const named_line_t *rows;
	size_t n = 0, i;

	if (!nm || !each || !(rows = named_gather(nm, &n)))
		return 0;
	for (i = 0; i < n; i++)
		each(ctx, rows[i].key, rows[i].id, rows[i].stime, rows[i].tell);
	return 1;
}

static int names_them(void *ctx, const char *text, size_t len)
{
	return fzn_message_names_user(text, len, ctx);
}

int fzn_node_messages_named_after(fzn_node_messages_t *nm, const uint8_t group[FZN_PUBKEY_LEN], fzn_messages_from_t *from)
{
	char name[FZN_CONTACT_NAME_MAX + 1u];
	const uint8_t *user = nm && nm->user ? *nm->user : NULL;
	size_t name_len = 0;
	int found = 0, more = 0;
	fzn_contact_t c;

	/* A GROUP'S ALONE, as `named_gather` has it, and where they are told of it. */
	if (!user || !group || !from || fzn_contact_get(nm->m.store, group, &c) == FZN_CONTACT_OK
	    || fzn_node_group_name(nm->m.store, group, name, &name_len) != FZN_CONTACT_OK
	    || (nm->tells_named && !nm->tells_named(nm->tells_named_ctx, group)))
		return 0;
	return fzn_messages_said_after(&nm->m, group, from, 2u + FZN_MESSAGE_NAMES_TAIL_LEN(1u), names_them, (void *)(uintptr_t)user,
	                               &found, &more)
	               == FZN_MESSAGES_OK
	       && found;
}

/* `list message named [FROM]`, sec 2156: `ok TOTAL FROM KEY,ID,STIME,TELL
 * ...`, the lines unread that name this user, a group's together and newest
 * first; TELL 1 where they are to be told though the group is muted. */
static size_t list_named(fzn_node_messages_t *nm, size_t from, char *reply, size_t cap)
{
	static char detail[FZN_REPLY_MAX];
	const size_t limit = fzn_reply_ok_room(cap) < sizeof(detail) ? fzn_reply_ok_room(cap) : sizeof(detail);
	const named_line_t *rows;
	size_t n = 0, shown, i, used;
	int k;

	if (!(rows = named_gather(nm, &n)))
		return say(reply, cap, FZN_REPLY_ERROR, "the conversations did not list");
	/* A ROW IS AT MOST its two keys in hex, a time of 20 digits and TELL; the
	 * head two numbers. */
	shown = limit > 64u ? (limit - 64u) / (2u * (FZN_PUBKEY_LEN + FZN_MESSAGE_ID_LEN) + 25u) : 0u;
	if (shown > (from < n ? n - from : 0u))
		shown = from < n ? n - from : 0u;
	k = snprintf(detail, sizeof(detail), "%zu %zu", n, from);
	if (k < 0 || (size_t)k >= limit)
		return 0;
	used = (size_t)k;
	for (i = from; i < from + shown; i++) {
		detail[used++] = ' ';
		hex_of(rows[i].key, FZN_PUBKEY_LEN, detail + used);
		used += 2u * FZN_PUBKEY_LEN;
		detail[used++] = ',';
		hex_of(rows[i].id, FZN_MESSAGE_ID_LEN, detail + used);
		used += 2u * FZN_MESSAGE_ID_LEN;
		k = snprintf(detail + used, sizeof(detail) - used, ",%llu,%d", (unsigned long long)rows[i].stime, rows[i].tell);
		if (k < 0 || used + (size_t)k >= limit)
			return 0;
		used += (size_t)k;
	}
	return answer(reply, cap, FZN_REPLY_OK, detail, used);
}

/* A GROUP LINE'S SHARED ID, sec 1285: every other member files this user's
 * line under the hash of the host that wrote it and its id
 * (`fzn_group_lines_filed_id`), so the listing gives this user's own lines
 * that id too, and a reply, a reaction or an unsend names one id every
 * member holds. A line that came in is filed under it already; one to one,
 * the id is the line's own. */
const uint8_t *fzn_node_messages_shared_id(const fzn_node_messages_t *nm, const fzn_message_t *p, int group,
                                          uint8_t out[FZN_MESSAGE_ID_LEN])
{
	if (group && p->direction == FZN_MESSAGE_OUT && members_id(nm, p->contact, p->device, p->id, out))
		return out;
	return p->id;
}

/* THE OTHER ID OF A LINE TWO DEVICES SENT, sec 2186, said by a member who has the second. */
int fzn_node_messages_named_here(const fzn_node_messages_t *nm, const uint8_t group[FZN_PUBKEY_LEN], uint8_t id[FZN_MESSAGE_ID_LEN])
{
	const fzn_message_slip_t *k;
	uint8_t h[FZN_MESSAGE_ID_LEN];
	size_t n = 0, i, d;

	if (!nm || !group || !id)
		return 0;
	k = fzn_messages_slip_heads(&nm->m, &n);
	for (i = 0; i < n; i++) {
		if (k[i].what != FZN_MESSAGE_SLIP_LATER || k[i].state != FZN_MESSAGE_SLIP_SENT || !same_key(k[i].contact, group))
			continue;
		for (d = 0; d < nm->m.device_count; d++)
			if (fzn_group_lines_filed_id(nm->m.hash, nm->m.devices[d], k[i].id, h) && memcmp(h, id, sizeof(h)) == 0)
				return fzn_group_lines_filed_id(nm->m.hash, k[i].ender, k[i].id, id);
	}
	return 0;
}

/* THIS USER'S OWN LINE IN `group`, named by its own id or its shared one,
 * sec 1285: 1 with both, walked from the newest -- a line taken back is
 * under an hour old. */
static int find_own(fzn_node_messages_t *nm, const uint8_t group[FZN_PUBKEY_LEN],
                    const uint8_t given[FZN_MESSAGE_ID_LEN], uint8_t own[FZN_MESSAGE_ID_LEN],
                    uint8_t shared[FZN_MESSAGE_ID_LEN])
{
	static fzn_message_t page[FZN_MESSAGES_PAGE_MAX];
	uint8_t h[FZN_MESSAGE_ID_LEN];
	fzn_messages_place_t place;
	uint8_t named[FZN_MESSAGE_ID_LEN];
	size_t from = 0, got = 0, i;
	int more = 1;

	memcpy(named, given, sizeof(named));
	(void)fzn_node_messages_named_here(nm, group, named);
	memset(&place, 0, sizeof(place));
	while (more && from < FZN_MESSAGES_WALK_MAX) {
		if (fzn_messages_page_after(&nm->m, group, &place, page, FZN_MESSAGES_PAGE_MAX, &got, &more)
		    != FZN_MESSAGES_OK)
			return 0;
		for (i = 0; i < got; i++)
			if (page[i].direction == FZN_MESSAGE_OUT && members_id(nm, group, page[i].device, page[i].id, h)
			    && (memcmp(h, named, FZN_MESSAGE_ID_LEN) == 0
			        || memcmp(page[i].id, given, FZN_MESSAGE_ID_LEN) == 0)) {
				memcpy(own, page[i].id, FZN_MESSAGE_ID_LEN);
				memcpy(shared, h, FZN_MESSAGE_ID_LEN);
				return 1;
			}
		if (!got)
			break;
		from += got;
	}
	return 0;
}

#ifdef FZN_STICKERS_ON
struct stickers_sent {
	fzn_sticker_ref_t *out;
	size_t max, n;
};

static void sticker_sent(void *ctx, const fzn_node_line_t *line)
{
	struct stickers_sent *s = ctx;
	static fzn_sticker_ref_t ref;
	size_t i;

	if (s->n == s->max || !line->outgoing || !line->readable || !fzn_sticker_ref_parse(line->text, line->text_len, &ref))
		return;
	for (i = 0; i < s->n; i++)
		if (s->out[i].id == ref.id && !memcmp(s->out[i].root, ref.root, sizeof(ref.root)))
			return;
	ref.text_len = 0;
	ref.text[0] = '\0';
	s->out[s->n++] = ref;
}

size_t fzn_node_messages_stickers_sent(fzn_node_messages_t *nm, size_t look, fzn_sticker_ref_t *out, size_t max)
{
	struct stickers_sent s = { out, max, 0 };

	if (!nm || !out || !max || fzn_node_messages_lines_each(nm, NULL, 0, look, sticker_sent, &s) != 1)
		return 0;
	return s.n;
}
#else
/* NO STICKERS IN THIS BUILD (`FZN_STICKERS_ON` unset): none sent. */
size_t fzn_node_messages_stickers_sent(fzn_node_messages_t *nm, size_t look, struct fzn_sticker_ref *out, size_t max)
{
	(void)nm;
	(void)look;
	(void)out;
	(void)max;
	return 0;
}
#endif

/* ONE STORED LINE AS LISTED, into `l`: its conversation's name (into
 * `name`), its state as listed, and its sender (into `sender`) -- a
 * contact's, or a group's with its shared id (into `shared`); 1 for a
 * group's. */
static int line_listed(fzn_node_messages_t *nm, const fzn_message_t *p, fzn_node_line_t *l,
                       char name[FZN_CONTACT_NAME_MAX + 1u], char *sender, uint8_t shared[FZN_MESSAGE_ID_LEN])
{
	char group[FZN_CONTACT_NAME_MAX + 1u];
	size_t group_len = 0;
	fzn_contact_t c;

	memset(l, 0, sizeof(*l));
	l->key = p->contact;
	l->id = p->id;
	if (fzn_contact_get(nm->m.store, p->contact, &c) == FZN_CONTACT_OK) {
		memcpy(name, c.name, c.name_len);
		l->name_len = c.name_len;
	} else if (fzn_node_group_name(nm->m.store, p->contact, group, &group_len) == FZN_CONTACT_OK) {
		l->group = 1;
		l->id = fzn_node_messages_shared_id(nm, p, 1, shared);
		memcpy(name, group, group_len);
		l->name_len = group_len;
	}
	l->name = name;
	l->outgoing = p->direction == FZN_MESSAGE_OUT;
	l->state = listed_state(nm, p);
	l->read_by = p->direction == FZN_MESSAGE_OUT ? (unsigned)fzn_messages_read_by(&nm->m, p->contact, p->stime) : 0u;
	l->readable = p->readable != 0;
	l->stime_ms = p->stime;
	l->written_ms = p->written_at;
	l->sender = sender;
	l->sender_len = line_sender(nm, p, sender, l->writer);
	l->writer_known = l->group && l->sender_len;
	l->text = p->text;
	l->text_len = p->text_len;
	return l->group;
}

static int lines_from(fzn_node_messages_t *nm, const uint8_t *key, fzn_messages_place_t *place, size_t max,
                      void (*each)(void *ctx, const fzn_node_line_t *line), void *ctx, int *more_after);

int fzn_node_messages_lines_each(fzn_node_messages_t *nm, const uint8_t *key, size_t from, size_t max,
                                 void (*each)(void *ctx, const fzn_node_line_t *line), void *ctx)
{
	char group[FZN_CONTACT_NAME_MAX + 1u];
	size_t group_len = 0;
	fzn_messages_place_t place;
	fzn_contact_t c;

	/* NO SUCH CONVERSATION is said, as the text verb refuses a WHO it
	 * cannot name: no lines would read the same as an empty one. */
	if (key && fzn_contact_get(nm->m.store, key, &c) != FZN_CONTACT_OK
	    && fzn_node_group_name(nm->m.store, key, group, &group_len) != FZN_CONTACT_OK)
		return -1;
	/* FROM THE PLACE EACH PAGE ENDED, sec 2006: a page costs its own lines,
	 * where each was walked again from FROM lines past the newest -- every
	 * conversation's lines from the newest at each page. */
	if (fzn_messages_place_past(&nm->m, key, from, &place) != FZN_MESSAGES_OK)
		return 0;
	return lines_from(nm, key, &place, max, each, ctx, NULL);
}

/* MAX LINES AFTER `place`, each handed to `each`, the place left at the last;
 * `*more` (NULL ok) 1 where another follows. 1, or 0 when a page would not
 * read. */
static int lines_from(fzn_node_messages_t *nm, const uint8_t *key, fzn_messages_place_t *place, size_t max,
                      void (*each)(void *ctx, const fzn_node_line_t *line), void *ctx, int *more_after)
{
	static fzn_message_t page[FZN_MESSAGES_PAGE_MAX];
	static char sender[FZN_CONTACT_NAME_MAX + 2u * FZN_PUBKEY_LEN + 1u];
	char name[FZN_CONTACT_NAME_MAX + 1u];
	size_t given = 0, i;
	int more = 1;

	while (given < max && more) {
		size_t want = max - given < FZN_MESSAGES_PAGE_MAX ? max - given : FZN_MESSAGES_PAGE_MAX;
		size_t got = 0;

		if (fzn_messages_page_after(&nm->m, key, place, page, want, &got, &more) != FZN_MESSAGES_OK)
			return 0;
		for (i = 0; i < got; i++) {
			uint8_t shared[FZN_MESSAGE_ID_LEN];
			fzn_node_line_t l;

			(void)line_listed(nm, &page[i], &l, name, sender, shared);
			each(ctx, &l);
			given++;
		}
		if (!got)
			more = 0;
	}
	if (more_after)
		*more_after = more;
	return 1;
}

int fzn_node_messages_lines_after_who(fzn_node_messages_t *nm, const uint8_t *w, size_t w_len,
                                      fzn_messages_place_t *place, size_t max,
                                      void (*each)(void *ctx, const fzn_node_line_t *line), void *ctx, int *more,
                                      const char **why)
{
	uint8_t key[FZN_PUBKEY_LEN];
	int r;

	*why = NULL;
	if (!nm || !place || !each || !more)
		return 0;
	/* A WHO AS `list message` TAKES IT, refused in its words. */
	if (w_len && !who(nm, w, w_len, key)) {
		*why = who_ambiguous ? fzn_contact_err_str(FZN_CONTACT_ERR_AMBIGUOUS)
		       : who_no_group ? "no such group here"
		                      : "no contact or group by that name";
		who_ambiguous = who_no_group = 0;
		return -1;
	}
	r = fzn_node_messages_lines_after(nm, w_len ? key : NULL, place, max, each, ctx, more);
	if (r < 0)
		*why = "no contact or group by that key";
	return r;
}

int fzn_node_messages_lines_after(fzn_node_messages_t *nm, const uint8_t *key, fzn_messages_place_t *place,
                                  size_t max, void (*each)(void *ctx, const fzn_node_line_t *line), void *ctx,
                                  int *more)
{
	char group[FZN_CONTACT_NAME_MAX + 1u];
	size_t group_len = 0;
	fzn_contact_t c;

	if (!nm || !place || !each || !more)
		return 0;
	if (key && fzn_contact_get(nm->m.store, key, &c) != FZN_CONTACT_OK
	    && fzn_node_group_name(nm->m.store, key, group, &group_len) != FZN_CONTACT_OK)
		return -1;
	return lines_from(nm, key, place, max, each, ctx, more);
}

struct unsettled {
	fzn_node_messages_t *nm;
	void (*each)(void *ctx, const fzn_node_line_t *line);
	void *ctx;
};

static int unsettled_one(void *ctx, const fzn_message_t *p)
{
	static char sender[FZN_CONTACT_NAME_MAX + 2u * FZN_PUBKEY_LEN + 1u];
	struct unsettled *u = ctx;
	char name[FZN_CONTACT_NAME_MAX + 1u];
	uint8_t shared[FZN_MESSAGE_ID_LEN];
	fzn_node_line_t l;

	/* A GROUP'S LINE is never settled -- it is sealed among the group's
	 * and marked delivered -- so it is owed nothing, and let go. */
	if (line_listed(u->nm, p, &l, name, sender, shared))
		return 0;
	u->each(u->ctx, &l);
	return 1;
}

int fzn_node_messages_unsettled_each(fzn_node_messages_t *nm, void (*each)(void *ctx, const fzn_node_line_t *line),
                                     void *ctx)
{
	struct unsettled u = { nm, each, ctx };

	return nm && each && fzn_messages_unsettled(&nm->m, unsettled_one, &u) == FZN_MESSAGES_OK;
}

/* ---- a conversation written out, sec 1991 ------------------------------- */

/* ONE LINE AS GATHERED: what the text needs of it, its text copied, since a
 * page's lines do not outlive the page. */
struct export_line {
	uint8_t id[FZN_MESSAGE_ID_LEN];
	uint64_t stime_ms;
	int outgoing, readable;
	unsigned state;
	char who[FZN_CONTACT_NAME_MAX + 2u * FZN_PUBKEY_LEN + 1u];
	size_t who_len;
	char *text;
	size_t text_len;
};

struct export_gather {
	struct export_line *lines;
	size_t n, room;
	int ok;
};

static void export_one(void *ctx, const fzn_node_line_t *l)
{
	struct export_gather *g = ctx;
	struct export_line *e;

	if (!g->ok)
		return;
	if (g->n == g->room) {
		const size_t more = g->room ? g->room * 2u : 256u;
		struct export_line *grown = realloc(g->lines, more * sizeof(*grown));

		if (!grown) {
			g->ok = 0;
			return;
		}
		g->lines = grown;
		g->room = more;
	}
	e = &g->lines[g->n];
	memset(e, 0, sizeof(*e));
	memcpy(e->id, l->id, FZN_MESSAGE_ID_LEN);
	e->stime_ms = l->stime_ms;
	e->outgoing = l->outgoing;
	e->readable = l->readable;
	e->state = l->state;
	/* WHO WROTE IT: this user's own "me"; a group's member by this user's
	 * name for them, or their key's first bytes; a contact by name. */
	if (l->outgoing) {
		memcpy(e->who, "me", 2u);
		e->who_len = 2u;
	} else if (l->group && l->sender_len) {
		e->who_len = l->sender_len < sizeof(e->who) ? l->sender_len : sizeof(e->who) - 1u;
		memcpy(e->who, l->sender, e->who_len);
	} else {
		e->who_len = l->name_len < sizeof(e->who) ? l->name_len : sizeof(e->who) - 1u;
		memcpy(e->who, l->name, e->who_len);
	}
	if (l->text_len && !(e->text = malloc(l->text_len))) {
		g->ok = 0;
		return;
	}
	if (l->text_len)
		memcpy(e->text, l->text, l->text_len);
	e->text_len = l->text_len;
	g->n++;
}

struct export_out {
	int fd;
	uint64_t bytes;
	int ok;
};

static void export_put(struct export_out *o, const char *b, size_t n)
{
	while (o->ok && n) {
		const ssize_t w = write(o->fd, b, n);

		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0) {
			o->ok = 0;
			return;
		}
		b += w;
		n -= (size_t)w;
		o->bytes += (uint64_t)w;
	}
}

static void export_puts(struct export_out *o, const char *z) { export_put(o, z, strlen(z)); }

/* WHEN, in this host's zone with its offset, so a reader in another zone,
 * or a summer's time, reads it right: `2026-12-24 10:31 +0100`. */
static void export_when(struct export_out *o, uint64_t ms)
{
	char at[48];
	const time_t t = (time_t)(ms / 1000u);
	struct tm tm;

	if (!localtime_r(&t, &tm) || !strftime(at, sizeof(at), "%Y-%m-%d %H:%M %z", &tm))
		snprintf(at, sizeof(at), "%llu", (unsigned long long)(ms / 1000u));
	export_puts(o, at);
}

/* TEXT AS WORDS: somebody else's, so a control byte is written `?` rather
 * than acting on whatever reads the file, and a line break goes on under
 * the line's own start. */
static void export_words(struct export_out *o, const char *b, size_t n)
{
	size_t i, from = 0;

	for (i = 0; i <= n; i++) {
		const unsigned char c = i < n ? (unsigned char)b[i] : 0u;

		if (i < n && (c >= 0x20u || c == '\t') && c != 0x7fu)
			continue;
		export_put(o, b + from, i - from);
		if (i < n && c == '\n')
			export_puts(o, "\n    ");
		else if (i < n && c != '\r')
			export_puts(o, "?");
		from = i + 1u;
	}
}

/* THE LINE AN ANSWER NAMES, among those gathered: "WHO's line of WHEN". */
static void export_named(struct export_out *o, const struct export_gather *g, const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	size_t i;

	for (i = 0; i < g->n; i++)
		if (!memcmp(g->lines[i].id, id, FZN_MESSAGE_ID_LEN)) {
			if (g->lines[i].outgoing)
				export_puts(o, "my line of ");
			else {
				export_words(o, g->lines[i].who, g->lines[i].who_len);
				export_puts(o, "'s line of ");
			}
			export_when(o, g->lines[i].stime_ms);
			return;
		}
	export_puts(o, "a line not kept here");
}

/* WHAT A LINE SAYS, as words: a file by its name and size, a sticker by its
 * words, an answer by the line it answers. */
static void export_said(fzn_node_messages_t *nm, struct export_out *o, const struct export_gather *g, const struct export_line *e)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	fzn_attachment_t file;
	size_t at = 0, reaction_len = 0, own_len = 0;
	uint32_t fade = 0, choices = 0;
	fzn_message_poll_t poll;
	uint8_t root[32];
	const char *name;
	size_t name_len;
	int pins;
	const char *own;
#ifdef FZN_STICKERS_ON
	static fzn_sticker_ref_t sticker;
#endif

	if (e->state == 6u) {
		export_puts(o, "(taken back by its sender)");
		return;
	}
	if (!e->readable) {
		export_puts(o, "(cannot be read here: the key it was sealed with is gone)");
		return;
	}
	if (fzn_message_fade_parse(e->text, e->text_len, &fade)) {
		char said[96];

		if (fade)
			snprintf(said, sizeof(said), "(lines go from the writer's devices %lu seconds after they are written)",
			         (unsigned long)fade);
		else
			snprintf(said, sizeof(said), "(lines stay on the writer's devices again)");
		export_puts(o, said);
		return;
	}
	/* A POLL AND WHAT IS SAID OF IT, sec 2272: its options by their places, as a vote names them. */
	if (fzn_message_poll_parse(e->text, e->text_len, &poll)) {
		size_t i;

		export_puts(o, poll.any ? "(a poll, several answers each) " : "(a poll, one answer each) ");
		export_words(o, poll.question, poll.question_len);
		for (i = 0; i < poll.options; i++) {
			char place[16];

			snprintf(place, sizeof(place), " %zu. ", i + 1u);
			export_puts(o, place);
			export_words(o, poll.option[i], poll.option_len[i]);
		}
		return;
	}
	if (fzn_message_person_parse(e->text, e->text_len, root, &name, &name_len)) {
		export_puts(o, "(introduced ");
		export_words(o, name, name_len);
		export_puts(o, ")");
		return;
	}
	if (fzn_message_vote_parse(e->text, e->text_len, id, &choices)) {
		const size_t head = sizeof(FZN_MESSAGE_VOTE_SCHEME) + 2u * FZN_MESSAGE_ID_LEN;

		export_puts(o, choices ? "(voted " : "(took back a vote in ");
		if (choices) {
			export_words(o, e->text + head, e->text_len - head);
			export_puts(o, " in ");
		}
		export_named(o, g, id);
		export_puts(o, ")");
		return;
	}
	if (fzn_message_poll_end_parse(e->text, e->text_len, id)) {
		export_puts(o, "(ended the poll ");
		export_named(o, g, id);
		export_puts(o, ")");
		return;
	}
	if ((pins = fzn_message_pin_parse(e->text, e->text_len, id)) != 0) {
		export_puts(o, pins == 1 ? "(pinned " : "(pinned no line any more)");
		if (pins == 1) {
			export_named(o, g, id);
			export_puts(o, ")");
		}
		return;
	}
	if (fzn_message_reaction_parse(e->text, e->text_len, id, &at, &reaction_len)) {
		if (!reaction_len) {
			export_puts(o, "(took back a reaction to ");
			export_named(o, g, id);
			export_puts(o, ")");
			return;
		}
		export_puts(o, "(reacted ");
		export_words(o, e->text + at, reaction_len);
		export_puts(o, " to ");
		export_named(o, g, id);
		export_puts(o, ")");
		return;
	}
	if (fzn_message_reply_parse(e->text, e->text_len, id, &at)) {
		export_puts(o, "(in reply to ");
		export_named(o, g, id);
		export_puts(o, ") ");
	} else if (fzn_message_edit_parse(e->text, e->text_len, id, &at)) {
		export_puts(o, "(changed ");
		export_named(o, g, id);
		export_puts(o, " to) ");
	}
	own = fzn_message_own_text(e->text, e->text_len, &own_len);
	if (fzn_attachment_parse(own, own_len, &file)) {
		char size[32];

		export_puts(o, "[file] ");
		export_words(o, file.name, file.name_len);
		snprintf(size, sizeof(size), ", %llu bytes", (unsigned long long)file.size);
		export_puts(o, size);
		own = words_here(nm, own, &own_len);
		at = fzn_message_caption_at(own, own_len);
		if (at < own_len) {
			export_puts(o, ": ");
			export_words(o, own + at, own_len - at);
		}
		return;
	}
#ifdef FZN_STICKERS_ON
	if (fzn_sticker_ref_parse(own, own_len, &sticker)) {
		export_puts(o, "[sticker]");
		if (sticker.text_len) {
			export_puts(o, " ");
			export_words(o, sticker.text, sticker.text_len);
		}
		return;
	}
#endif
	own = words_here(nm, own, &own_len);
	export_words(o, own, own_len);
}

/* `get message WHO export PATH`: the conversation, oldest line first, as
 * text written to PATH on this host -- a new file, 0600, as private as the
 * store it came from; `ok LINES BYTES`. */
static size_t export_conversation(fzn_node_messages_t *nm, const uint8_t key[FZN_PUBKEY_LEN], const uint8_t *path,
                                  size_t path_len, char *reply, size_t cap)
{
	char at[4096], name[FZN_CONTACT_NAME_MAX + 2u], detail[64];
	struct export_gather g = { NULL, 0, 0, 1 };
	struct export_out o = { -1, 0, 1 };
	size_t name_len = 0, i;
	fzn_contact_t c;
	int listed, k;

	/* A PATH ON THIS HOST, whole: absolute, as the node's own directory is
	 * nobody's idea of where a file went, and one line. */
	if (!path_len || path_len >= sizeof(at) || path[0] != '/' || memchr(path, '\0', path_len)
	    || memchr(path, '\n', path_len) || memchr(path, '\r', path_len))
		return say(reply, cap, FZN_REPLY_MALFORMED, "get message WHO export PATH, PATH absolute");
	memcpy(at, path, path_len);
	at[path_len] = '\0';
	if (fzn_contact_get(nm->m.store, key, &c) == FZN_CONTACT_OK) {
		memcpy(name, c.name, c.name_len);
		name_len = c.name_len;
	} else if (fzn_node_group_name(nm->m.store, key, name + 1, &name_len) == FZN_CONTACT_OK) {
		name[0] = '@';
		name_len++;
	} else
		return say(reply, cap, FZN_REPLY_ERROR, "no contact or group by that key");
	listed = fzn_node_messages_lines_each(nm, key, 0, SIZE_MAX, export_one, &g);
	if (listed <= 0 || !g.ok) {
		for (i = 0; i < g.n; i++)
			free(g.lines[i].text);
		free(g.lines);
		return say(reply, cap, FZN_REPLY_ERROR, g.ok ? "the conversation did not read" : "no memory for the conversation");
	}
	/* A NEW FILE ONLY, as a file saved from the store is (sec 1570): what is
	 * there already is not written over, and a link is not followed. */
	o.fd = open(at, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (o.fd < 0) {
		for (i = 0; i < g.n; i++)
			free(g.lines[i].text);
		free(g.lines);
		return say(reply, cap, FZN_REPLY_ERROR,
		           errno == EEXIST ? "a file is there already" : "cannot write that file");
	}
	export_puts(&o, "Conversation with ");
	export_words(&o, name, name_len);
	k = snprintf(detail, sizeof(detail), ", %zu line%s, oldest first.\n\n", g.n, g.n == 1u ? "" : "s");
	export_put(&o, detail, k > 0 ? (size_t)k : 0u);
	/* OLDEST FIRST: the lines come newest first, in the order the node
	 * shows them (sec 728). */
	for (i = g.n; i-- > 0;) {
		const struct export_line *e = &g.lines[i];

		export_when(&o, e->stime_ms);
		export_puts(&o, " ");
		export_words(&o, e->who, e->who_len);
		export_puts(&o, ": ");
		export_said(nm, &o, &g, e);
		export_puts(&o, "\n");
	}
	for (i = 0; i < g.n; i++)
		free(g.lines[i].text);
	free(g.lines);
	if (close(o.fd) != 0)
		o.ok = 0;
	if (!o.ok) {
		(void)unlink(at);
		return say(reply, cap, FZN_REPLY_ERROR, "the file did not write whole");
	}
	k = snprintf(detail, sizeof(detail), "%zu %llu", g.n, (unsigned long long)o.bytes);
	if (k < 0 || (size_t)k >= sizeof(detail))
		return 0;
	return answer(reply, cap, FZN_REPLY_OK, detail, (size_t)k);
}

int fzn_node_messages_send(fzn_node_messages_t *nm, const uint8_t key[FZN_PUBKEY_LEN],
                           const uint8_t id[FZN_MESSAGE_ID_LEN], int attach, const uint8_t *root,
                           const char *text, size_t len, const char **why)
{
	static char line[FZN_MESSAGE_TEXT_MAX + 1u];
	char group[FZN_CONTACT_NAME_MAX + 1u];
	size_t group_len = 0;
	fzn_contact_t c;
	fzn_messages_err_t err;

	*why = NULL;
	if (fzn_contact_get(nm->m.store, key, &c) != FZN_CONTACT_OK
	    && fzn_node_group_name(nm->m.store, key, group, &group_len) != FZN_CONTACT_OK) {
		*why = "no contact or group by that key";
		return 0;
	}
	if (nm->refuses && (*why = nm->refuses(nm->refuses_ctx, key)) != NULL)
		return 0;
	/* A FILE HELD HERE, as `add message ... attach` sends it (sec 794): the
	 * reference written here, from the key and length held. */
	if (attach) {
		const int wrote = file_line_of(nm, root, text, len, line, sizeof(line), &len, why);

		if (wrote <= 0)
			return wrote;
		text = line;
	}
	/* ASKED AGAIN UNDER ITS ID, sec 2027: the line sent already, as `add` says. */
	if (fzn_messages_written_lately(&nm->m, key, FZN_MESSAGE_OUT, id)) {
		memset(line, 0, sizeof(line));
		return 1;
	}
	err = fzn_messages_write(&nm->m, key, FZN_MESSAGE_OUT, id, nm->m.now(), text, len);
	memset(line, 0, sizeof(line));
	if (err != FZN_MESSAGES_OK) {
		*why = fzn_messages_err_str(err);
		return 0;
	}
	nm->fresh = 1;
	return 1;
}

static size_t list(fzn_node_messages_t *nm, const uint8_t *at, size_t left, char *reply,
                   size_t cap)
{
	static const char USAGE[] = "list message [WHO] [FROM]";
	static fzn_message_t page[FZN_MESSAGES_PAGE_MAX];
	static char items[FZN_REPLY_MAX], detail[FZN_REPLY_MAX];
	size_t limit = fzn_reply_ok_room(cap);
	uint8_t contact[FZN_PUBKEY_LEN];
	const uint8_t *w, *filter = NULL;
	size_t w_len, from = 0, count = 0, shown = 0, used = 0, i;
	int more = 0, k;
	fzn_messages_err_t err;

	/* `unread`, AND A FROM OR NOTHING AFTER IT, sec 1084: every conversation's
	 * unread count. A contact named `unread` (`newest`, `named`, `kept`, `later`) is reached by its
	 * key. */
	{
		const uint8_t *u = at, *uw;
		size_t u_left = left, uw_len, ufrom = 0, i2;

		/* `newest` THE SAME WAY, sec 1136: every conversation's newest line. */
		if (fzn_next_word_before_text(&u, &u_left, &uw, &uw_len)
		    && (is_word(uw, uw_len, "unread") || is_word(uw, uw_len, "newest") || is_word(uw, uw_len, "named")
		        || is_word(uw, uw_len, "kept") || is_word(uw, uw_len, "later"))) {
			const int unread = is_word(uw, uw_len, "unread"), named = is_word(uw, uw_len, "named"),
			          kept = is_word(uw, uw_len, "kept"), later = is_word(uw, uw_len, "later");
			const char *usage = unread  ? "list message unread [FROM]"
			                    : named ? "list message named [FROM]"
			                    : kept  ? "list message kept [FROM], or list message kept in WHO [FROM]"
			                    : later ? "list message later [FROM], or list message later in WHO [FROM]"
			                            : "list message newest [FROM]";

			int more_words = fzn_next_word_before_text(&u, &u_left, &uw, &uw_len), one = 0;

			if (more_words && (kept || later) && is_word(uw, uw_len, "in")) {
				if (!fzn_next_word_before_text(&u, &u_left, &uw, &uw_len))
					return say(reply, cap, FZN_REPLY_MALFORMED, usage);
				if (!who(nm, uw, uw_len, contact))
					return who_refused(reply, cap, usage);
				one = 1;
				more_words = fzn_next_word_before_text(&u, &u_left, &uw, &uw_len);
			}
			if (more_words) {
				if (!all_digits(uw, uw_len) || u_left)
					return say(reply, cap, FZN_REPLY_MALFORMED, usage);
				for (i2 = 0; i2 < uw_len; i2++) {
					if (ufrom > (SIZE_MAX - 9u) / 10u)
						return say(reply, cap, FZN_REPLY_MALFORMED, usage);
					ufrom = ufrom * 10u + (size_t)(uw[i2] - '0');
				}
			}
			return unread  ? list_unread(nm, ufrom, reply, cap)
			       : named ? list_named(nm, ufrom, reply, cap)
			       : later ? list_later(nm, one ? contact : NULL, ufrom, reply, cap)
			       : one   ? list_kept_in(nm, contact, ufrom, reply, cap)
			       : kept  ? list_kept(nm, ufrom, reply, cap)
			               : list_newest(nm, ufrom, reply, cap);
		}
	}
	/* WHICH OF THESE LINES WERE HEARD, sec 2360: `heard WHO ID...`, `ok` and those that were. A
	 * contact named `heard` is reached by its key. */
	{
		static const char HEARD_USAGE[] = "list message heard WHO ID...";
		const uint8_t *u = at, *uw;
		size_t u_left = left, uw_len;
		uint8_t id[FZN_MESSAGE_ID_LEN];

		if (fzn_next_word_before_text(&u, &u_left, &uw, &uw_len) && is_word(uw, uw_len, "heard")) {
			if (!fzn_next_word_before_text(&u, &u_left, &uw, &uw_len) || !u_left)
				return say(reply, cap, FZN_REPLY_MALFORMED, HEARD_USAGE);
			if (!who(nm, uw, uw_len, contact))
				return who_refused(reply, cap, HEARD_USAGE);
			while (fzn_next_word_before_text(&u, &u_left, &uw, &uw_len)) {
				if (!parse_hex(uw, uw_len, id, sizeof(id)))
					return say(reply, cap, FZN_REPLY_MALFORMED, HEARD_USAGE);
				if (!fzn_messages_heard(&nm->m, contact, id))
					continue;
				if (used + 2u + 2u * sizeof(id) > limit)
					return say(reply, cap, FZN_REPLY_ERROR, "too many of them for one answer");
				if (used)
					detail[used++] = ' ';
				hex_of(id, sizeof(id), detail + used);
				used += 2u * sizeof(id);
			}
			return answer(reply, cap, FZN_REPLY_OK, detail, used);
		}
	}
	/* WHO HAS READ A CONVERSATION, sec 2157: `readers WHO [FROM]`. A contact
	 * named `readers` is reached by its key. */
	{
		static const char READERS_USAGE[] = "list message readers WHO [FROM]";
		const uint8_t *u = at, *uw;
		size_t u_left = left, uw_len, ufrom = 0, i2;

		if (fzn_next_word_before_text(&u, &u_left, &uw, &uw_len) && is_word(uw, uw_len, "readers")) {
			if (!fzn_next_word_before_text(&u, &u_left, &uw, &uw_len))
				return say(reply, cap, FZN_REPLY_MALFORMED, READERS_USAGE);
			if (!who(nm, uw, uw_len, contact))
				return who_refused(reply, cap, READERS_USAGE);
			if (fzn_next_word_before_text(&u, &u_left, &uw, &uw_len)) {
				if (!all_digits(uw, uw_len) || uw_len > 9u || u_left)
					return say(reply, cap, FZN_REPLY_MALFORMED, READERS_USAGE);
				for (i2 = 0; i2 < uw_len; i2++)
					ufrom = ufrom * 10u + (size_t)(uw[i2] - '0');
			}
			return list_readers(nm, contact, ufrom, reply, cap);
		}
	}
	/* AN ALL-DIGIT WORD IS FROM: a contact named so is reached by its key.
	 * But a word as long as a key is a key, digits or not -- a key's hex
	 * can be all decimal digits, and was read as a page offset, refused as
	 * past the walk. A FROM is a size, never 64 digits, so the two never
	 * meet.
	 * One conversation pages at any depth (sec 790), and everyone's
	 * together too, a FROM costing the lines before it (sec 2006): a
	 * reader paging far asks `0a 97` from a place instead. */
	if (fzn_next_word_before_text(&at, &left, &w, &w_len)) {
		if (!all_digits(w, w_len) || w_len == 2u * FZN_PUBKEY_LEN) {
			if (!who(nm, w, w_len, contact))
				return who_refused(reply, cap, USAGE);
			filter = contact;
			if (!fzn_next_word_before_text(&at, &left, &w, &w_len))
				w_len = 0;
		}
		for (i = 0; i < w_len; i++) {
			if (w[i] < '0' || w[i] > '9' || from > (SIZE_MAX - 9u) / 10u)
				return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
			from = (from * 10u) + (size_t)(w[i] - '0');
		}
	}
	err = fzn_messages_page(&nm->m, filter, from, page, FZN_MESSAGES_PAGE_MAX, &count, &more);
	if (err != FZN_MESSAGES_OK)
		return refuse(reply, cap, err);
	for (i = 0; i < count; i++) {
		const fzn_message_t *p = &page[i];
		char head[2u * FZN_PUBKEY_LEN + 2u * FZN_CONTACT_NAME_WORD_MAX + 2u * FZN_MESSAGE_ID_LEN + 96u];
		char group[FZN_CONTACT_NAME_MAX + 1u];
		size_t h = 0, wrote = 0, group_len = 0;
		uint8_t shared[FZN_MESSAGE_ID_LEN];
		int is_group = 0;
		fzn_contact_t c;

		hex_of(p->contact, FZN_PUBKEY_LEN, head);
		h = 2u * FZN_PUBKEY_LEN;
		head[h++] = ',';
		/* EACH NAME ONE ESCAPED WORD, sec 2017: a space, a comma or a colon
		 * in it would read as the next row, field or sender. */
		if (fzn_contact_get(nm->m.store, p->contact, &c) == FZN_CONTACT_OK) {
			h += fzn_contact_name_escape(c.name, c.name_len, head + h, sizeof(head) - h);
		} else if (fzn_node_group_name(nm->m.store, p->contact, group, &group_len)
		           == FZN_CONTACT_OK) {
			/* A GROUP'S LINE, sec 629: `@NAME`, and an IN line's sender
			 * after a colon -- a contact's name, or its root's first
			 * bytes -- which no name can hold. */
			char sender[FZN_CONTACT_NAME_MAX + 1u];
			uint8_t by[FZN_PUBKEY_LEN];
			size_t sender_len;

			is_group = 1;
			head[h++] = '@';
			h += fzn_contact_name_escape(group, group_len, head + h, sizeof(head) - h);
			if ((sender_len = line_sender(nm, p, sender, by)) != 0u) {
				head[h++] = ':';
				h += fzn_contact_name_escape(sender, sender_len, head + h, sizeof(head) - h);
			}
		} else {
			head[h++] = '-';
		}
		head[h++] = ',';
		hex_of(fzn_node_messages_shared_id(nm, p, is_group, shared), FZN_MESSAGE_ID_LEN, head + h);
		h += 2u * FZN_MESSAGE_ID_LEN;
		k = snprintf(head + h, sizeof(head) - h, ",%s,%s,%llu,%llu,%d,",
		             p->direction == FZN_MESSAGE_OUT ? "out" : "in",
		             STATES[listed_state(nm, p)],
		             (unsigned long long)p->stime, (unsigned long long)p->written_at,
		             p->readable);
		if (k < 0 || (size_t)k >= sizeof(head) - h)
			return 0;
		h += (size_t)k;
		/* A LINE GOES IN WHOLE OR NOT AT ALL: a page ends where the next
		 * does not fit, and the caller asks from FROM + SHOWN. */
		if (sizeof(items) - used < 1u + h)
			break;
		items[used] = ' ';
		memcpy(items + used + 1u, head, h);
		if (escape((const uint8_t *)p->text, p->text_len, items + used + 1u + h,
		           sizeof(items) - used - 1u - h, &wrote)
		    < p->text_len)
			break;
		/* AND ROOM LEFT FOR THE HEAD, `FROM SHOWN MORE`. */
		if (LIST_HEAD_MAX + used + 1u + h + wrote > limit)
			break;
		used += 1u + h + wrote;
		shown++;
	}
	if (shown < count)
		more = 1;
	k = snprintf(detail, sizeof(detail), "%zu %zu %d", from, shown, more);
	if (k < 0 || (size_t)k + used > limit)
		return 0;
	memcpy(detail + k, items, used);
	return answer(reply, cap, FZN_REPLY_OK, detail, (size_t)k + used);
}

/* HOW FAR EACH MEMBER'S HOST'S LINES WERE FILED HERE, sec 2159, for a clear of `group`:
 * the caller frees `*places`. */
static int sealed_places(fzn_node_messages_t *nm, const uint8_t group[FZN_PUBKEY_LEN], fzn_message_place_t **places,
                         size_t *n)
{
	const fzn_group_lines_t lines = { nm->m.store, nm->m.hash };
	fzn_group_line_head_t *heads;
	size_t count = 0, i;
	fzn_group_lines_err_t err;

	*places = NULL;
	*n = 0;
	heads = malloc(FZN_GROUP_HOSTS_MAX * sizeof(*heads));
	if (!heads)
		return 0;
	err = fzn_group_lines_heads(&lines, group, heads, FZN_GROUP_HOSTS_MAX, &count);
	if (err == FZN_GROUP_LINES_OK && count && (*places = calloc(count, sizeof(**places))))
		for (i = 0; i < count; i++) {
			(*places)[i].of = FZN_MESSAGE_PLACE_SEALER;
			memcpy((*places)[i].key, heads[i].host, FZN_MESSAGE_PLACE_KEY_LEN);
			(*places)[i].upto = heads[i].filed;
			(*n)++;
		}
	free(heads);
	return err == FZN_GROUP_LINES_OK && *n == count;
}

/* `remove message WHO here out|in ID`, sec 2158, and `remove message WHO here all`, sec
 * 2159: for this user alone, on every host of theirs. Nothing is said to anybody else,
 * and neither the hour nor `message/unsend` is asked: it is theirs to keep or not. */
static size_t let_go_here(fzn_node_messages_t *nm, const uint8_t contact[FZN_PUBKEY_LEN], const uint8_t *at,
                          size_t left, char *reply, size_t cap)
{
	uint8_t id[FZN_MESSAGE_ID_LEN], direction;
	char group_name[FZN_CONTACT_NAME_MAX + 1u];
	size_t group_name_len = 0, w_len, n = 0;
	const uint8_t *w;
	fzn_message_place_t *places = NULL;
	fzn_messages_err_t err;
	const int group = fzn_node_group_name(nm->m.store, contact, group_name, &group_name_len) == FZN_CONTACT_OK;

	if (!fzn_next_word_before_text(&at, &left, &w, &w_len))
		return say(reply, cap, FZN_REPLY_MALFORMED, "remove message WHO here out|in ID, or here all");
	if (is_word(w, w_len, "all") && !left) {
		if (group && !sealed_places(nm, contact, &places, &n))
			return say(reply, cap, FZN_REPLY_ERROR, "how far the group's lines had come would not be read");
		if (nm->letting_go)
			nm->letting_go(nm->letting_go_ctx, contact);
		err = fzn_messages_clear(&nm->m, contact, places, n);
		free(places);
		if (err != FZN_MESSAGES_OK)
			return refuse(reply, cap, err);
		nm->fresh = 1;
		/* AND HOW MANY LINES IT KEPT stay, sec 2185: `ok kept N`. */
		if ((n = fzn_node_messages_kept_count(nm, contact)) != 0u) {
			char detail[32];

			(void)snprintf(detail, sizeof(detail), "kept %zu", n);
			return say(reply, cap, FZN_REPLY_OK, detail);
		}
		return say(reply, cap, FZN_REPLY_OK, NULL);
	}
	direction = is_word(w, w_len, "out") ? FZN_MESSAGE_OUT : is_word(w, w_len, "in") ? FZN_MESSAGE_IN : 0u;
	if (!direction || !fzn_next_word_before_text(&at, &left, &w, &w_len) || !parse_hex(w, w_len, id, FZN_MESSAGE_ID_LEN) || left)
		return say(reply, cap, FZN_REPLY_MALFORMED, "remove message WHO here out|in ID, or here all");
	if (fzn_messages_let_go_is(&nm->m, contact, direction, id))
		return say(reply, cap, FZN_REPLY_OK, NULL);
	/* THIS USER'S OWN GROUP LINE by the id a listing gives (sec 1285) is found by that. */
	if (nm->letting_go)
		nm->letting_go(nm->letting_go_ctx, contact);
	err = fzn_messages_let_go(&nm->m, contact, direction, id);
	if (err == FZN_MESSAGES_ERR_MALFORMED)
		return say(reply, cap, FZN_REPLY_ERROR, "no line here has that id");
	if (err != FZN_MESSAGES_OK)
		return refuse(reply, cap, err);
	nm->fresh = 1;
	return say(reply, cap, FZN_REPLY_OK, NULL);
}

/* `remove message WHO ID`, sec 1284: this user's own line taken back --
 * within an hour of when it was sent and with unsend on -- its text let go
 * here and on the user's other devices, and an unsend sent after it so the
 * other end lets it go too, where its user has unsend on. */
static size_t take_back(fzn_node_messages_t *nm, const uint8_t *at, size_t left, char *reply,
                        size_t cap)
{
	static const char USAGE[] = "remove message WHO ID, or remove message WHO here out|in ID, or remove message WHO here all, or remove message WHO later ID";
	uint8_t contact[FZN_PUBKEY_LEN], id[FZN_MESSAGE_ID_LEN], unsend_id[FZN_MESSAGE_ID_LEN];
	uint8_t named[FZN_MESSAGE_ID_LEN];
	char text[FZN_MESSAGE_UNSEND_LEN + 1u], group_name[FZN_CONTACT_NAME_MAX + 1u];
	size_t group_name_len = 0;
	const uint8_t *w;
	size_t w_len, n;
	uint64_t now = nm->m.now(), stime = 0;
	fzn_messages_err_t err;

	if (!fzn_next_word_before_text(&at, &left, &w, &w_len) || !who(nm, w, w_len, contact) || !fzn_next_word_before_text(&at, &left, &w, &w_len))
		return who_refused(reply, cap, USAGE);
	if (is_word(w, w_len, "here"))
		return let_go_here(nm, contact, at, left, reply, cap);
	if (is_word(w, w_len, "later"))
		return later_set(nm, contact, 1, at, left, reply, cap);
	if (!parse_hex(w, w_len, id, FZN_MESSAGE_ID_LEN) || left)
		return who_refused(reply, cap, USAGE);
	if (!nm->unsends || !nm->unsends(nm->unsends_ctx))
		return say(reply, cap, FZN_REPLY_DENIED, "unsend is off here (message/unsend)");
	/* A GROUP'S LINE BY ITS SHARED ID, as listed, or by its own (sec 1285);
	 * its unsend names the SHARED one, which every member files the line
	 * under, so it is honoured whichever of this user's hosts sends it. */
	memcpy(named, id, FZN_MESSAGE_ID_LEN);
	if (fzn_node_group_name(nm->m.store, contact, group_name, &group_name_len) == FZN_CONTACT_OK) {
		if (!find_own(nm, contact, id, id, named)
		    || !fzn_messages_line_stime(&nm->m, contact, FZN_MESSAGE_OUT, id, &stime))
			return say(reply, cap, FZN_REPLY_ERROR, "no line of this user's has that id");
	} else if (!fzn_messages_line_stime(&nm->m, contact, FZN_MESSAGE_OUT, id, &stime)) {
		return say(reply, cap, FZN_REPLY_ERROR, "no line of this user's has that id");
	}
	if (fzn_messages_state(&nm->m, contact, FZN_MESSAGE_OUT, id) == FZN_MESSAGE_UNSENT)
		return say(reply, cap, FZN_REPLY_OK, NULL);
	/* NOT THIS USER'S TO TAKE BACK, sec 2043: a device taken out sent it, and the contact
	 * told it back; an unsend from here would be a line of this user's taking back another. */
	if (fzn_messages_state(&nm->m, contact, FZN_MESSAGE_OUT, id) == FZN_MESSAGE_TAKEN_OUT)
		return say(reply, cap, FZN_REPLY_DENIED, "that line was sent from a device you took out, not by you");
	if (now < stime || now - stime > FZN_MESSAGE_UNSEND_WINDOW_MS)
		return say(reply, cap, FZN_REPLY_DENIED, "a line is taken back within an hour of being sent");
	if (!nm->m.rng || !nm->m.rng->fill(nm->m.rng->ctx, unsend_id, sizeof(unsend_id))
	    || !(n = fzn_message_unsend_write(named, text, sizeof(text))))
		return say(reply, cap, FZN_REPLY_ERROR, "the unsend would not be written");
	/* THE LINE LET GO HERE FIRST, then the unsend sent after it: a crash
	 * between leaves a line taken back here and kept there, which a second
	 * `remove message` sends again. */
	if ((err = fzn_messages_unsend(&nm->m, contact, FZN_MESSAGE_OUT, id)) != FZN_MESSAGES_OK
	    || (err = fzn_messages_write(&nm->m, contact, FZN_MESSAGE_OUT, unsend_id, now, text, n))
	               != FZN_MESSAGES_OK)
		return refuse(reply, cap, err);
	nm->fresh = 1;
	return say(reply, cap, FZN_REPLY_OK, NULL);
}

size_t fzn_node_messages_local(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
                               char *reply, size_t reply_cap)
{
	fzn_node_messages_t *nm = (fzn_node_messages_t *)ctx;
	const uint8_t *at, *subject;
	size_t left, subject_len;

	if (!nm || !request || !reply || !request->arg)
		return 0;
	at = request->arg;
	left = request->arg_len;
	if (!fzn_next_word_before_text(&at, &left, &subject, &subject_len) || !is_word(subject, subject_len, "message"))
		return 0;
	if (request->parsed != FZN_VERB_ADD && request->parsed != FZN_VERB_SET
	    && request->parsed != FZN_VERB_LIST && request->parsed != FZN_VERB_GET
	    && request->parsed != FZN_VERB_REMOVE)
		return 0;
	if (origin != FZN_ORIGIN_SAME_USER)
		return say(reply, reply_cap, FZN_REPLY_DENIED, "messages need this node's own user");
	if (request->parsed == FZN_VERB_ADD)
		return add(nm, at, left, reply, reply_cap);
	if (request->parsed == FZN_VERB_SET)
		return set(nm, at, left, reply, reply_cap);
	if (request->parsed == FZN_VERB_GET)
		return get(nm, at, left, reply, reply_cap);
	if (request->parsed == FZN_VERB_REMOVE)
		return take_back(nm, at, left, reply, reply_cap);
	return list(nm, at, left, reply, reply_cap);
}
