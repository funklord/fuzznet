/* Groups as a host uses them: project.md sec 626, and the header. */
#include "groups.h"
#include "../wire/bytes.h"
#include "responsible.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../prekey/prekey.h"
#include "../session/box.h"
#include "../hex/hex.h"
#include "../fault/fault.h"
#include "scratch.h"
#include "word.h"

/* A GROUP'S ROOM, allocated at its function's first call and kept (sec
 * 1826): fzn_group_t is 7 MiB, and a static one each in a dozen functions
 * here made the daemon's statics too large to start where memory is
 * smaller. NULL when there is no memory, which each caller refuses. */
static inline fzn_group_t *group_room(fzn_group_t **room)
{
	/* GIVEN BACK when idle (sec 1828): each caller loads it before reading. */
	return fzn_scratch((void **)room, sizeof(**room));
}

/* ---- names ---------------------------------------------------------------- */

#define NAME_VERSION 1u
/* A CREATE act's payload, when it carries its maker's name: this byte,
 * then the name. sec 837. */
#define CREATE_NAME_VERSION FZN_GROUP_NAME_VERSION

fzn_contact_err_t fzn_node_group_name(const fzn_persist_ops_t *store,
                                      const uint8_t id[FZN_GROUP_ID_LEN],
                                      char name[FZN_CONTACT_NAME_MAX + 1u], size_t *len)
{
	uint8_t bytes[1u + FZN_CONTACT_NAME_MAX];
	size_t n = 0;

	if (!store || !store->load || !id || !name || !len)
		return FZN_CONTACT_ERR_MALFORMED;
	if (!store->load(store->ctx, FZN_PERSIST_GROUP_LABEL, id, bytes, sizeof(bytes), &n))
		return FZN_CONTACT_ERR_ABSENT;
	if (n < 2u || bytes[0] != NAME_VERSION || !fzn_contact_name_ok((const char *)bytes + 1, n - 1u))
		return FZN_CONTACT_ERR_SHAPE;
	memcpy(name, bytes + 1, n - 1u);
	name[n - 1u] = '\0';
	*len = n - 1u;
	return FZN_CONTACT_OK;
}

/* A hex digit's value, or -1. */
static int hex_digit(unsigned char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

fzn_contact_err_t fzn_node_group_find(const fzn_persist_ops_t *store, const char *name,
                                      size_t len, uint8_t id[FZN_GROUP_ID_LEN])
{
	static fzn_group_held_t named;
	uint8_t (*ids)[FZN_GROUP_ID_LEN];
	char held[FZN_CONTACT_NAME_MAX + 1u], word[FZN_CONTACT_NAME_MAX];
	size_t n = 0, i, held_len = 0;

	uint8_t want[FZN_GROUP_ID_LEN];
	int by_id = 0;

	if (!store || !name || !id)
		return FZN_CONTACT_ERR_MALFORMED;
	/* THE GROUP'S ID AS 64 HEX, sec 647, which no name can be: names are
	 * this host's, at most 32 characters, and a client keys on the id. */
	if (len == FZN_GROUP_ID_LEN * 2u) {
		for (i = 0; i < FZN_GROUP_ID_LEN; i++) {
			int hi = hex_digit((unsigned char)name[2u * i]);
			int lo = hex_digit((unsigned char)name[2u * i + 1u]);

			if (hi < 0 || lo < 0)
				break;
			want[i] = (uint8_t)(hi * 16 + lo);
		}
		by_id = i == FZN_GROUP_ID_LEN;
	}
	/* A NAME AS A TEXT VERB TYPED IT, sec 2017: a `%` is the escape, no
	 * name holding one. */
	if (!by_id && memchr(name, '%', len)) {
		if (!fzn_contact_name_word((const uint8_t *)name, len, word, &len))
			return FZN_CONTACT_ERR_NAME;
		name = word;
	}
	if (!by_id && !fzn_contact_name_ok(name, len))
		return FZN_CONTACT_ERR_NAME;
	if (fzn_group_log_held_in(store, FZN_PERSIST_GROUP_LABEL, &named) != FZN_GROUP_LOG_OK)
		return FZN_CONTACT_ERR_BACKEND;
	ids = named.ids;
	n = named.n;
	/* THE SAME GROUPS EITHER WAY: those this host names, so a group left,
	 * its name forgotten, is no more found by its id than by its name. */
	for (i = 0; i < n; i++)
		if (by_id ? memcmp(ids[i], want, FZN_GROUP_ID_LEN) == 0
		          : fzn_node_group_name(store, ids[i], held, &held_len) == FZN_CONTACT_OK
		                    && held_len == len && memcmp(held, name, len) == 0) {
			memcpy(id, ids[i], FZN_GROUP_ID_LEN);
			return FZN_CONTACT_OK;
		}
	return FZN_CONTACT_ERR_ABSENT;
}

fzn_contact_err_t fzn_node_group_rename(const fzn_persist_ops_t *store,
                                        const uint8_t id[FZN_GROUP_ID_LEN], const char *name,
                                        size_t len)
{
	uint8_t bytes[1u + FZN_CONTACT_NAME_MAX], other[FZN_GROUP_ID_LEN];
	fzn_contact_err_t err;

	if (!store || !store->save || !id || !name)
		return FZN_CONTACT_ERR_MALFORMED;
	if (!fzn_contact_name_ok(name, len))
		return FZN_CONTACT_ERR_NAME;
	err = fzn_node_group_find(store, name, len, other);
	if (err == FZN_CONTACT_OK && memcmp(other, id, FZN_GROUP_ID_LEN) != 0)
		return FZN_CONTACT_ERR_TAKEN;
	if (err != FZN_CONTACT_OK && err != FZN_CONTACT_ERR_ABSENT)
		return err;
	bytes[0] = NAME_VERSION;
	memcpy(bytes + 1, name, len);
	return store->save(store->ctx, FZN_PERSIST_GROUP_LABEL, id, bytes, 1u + len)
	               ? FZN_CONTACT_OK
	               : FZN_CONTACT_ERR_BACKEND;
}

/* ---- membership ----------------------------------------------------------- */

fzn_contact_err_t fzn_node_group_ids_of(const fzn_persist_ops_t *store,
                                        const uint8_t root[FZN_PUBKEY_LEN],
                                        fzn_group_held_t *out)
{
	return fzn_node_group_ids_shared(store, NULL, root, out);
}

fzn_contact_err_t fzn_node_group_ids_shared(const fzn_persist_ops_t *store, const uint8_t *self,
                                            const uint8_t root[FZN_PUBKEY_LEN], fzn_group_held_t *out)
{
	static fzn_group_held_t held;
	/* 7 MiB: allocated at the first call, not static (sec 1826). */
	static fzn_group_t *g_room;
	fzn_group_t *const g = group_room(&g_room);
	if (!g)
		return FZN_CONTACT_ERR_BACKEND;
	size_t i, kept = 0;

	if (!store || !root || !out)
		return FZN_CONTACT_ERR_MALFORMED;
	out->n = 0;
	/* ALL HELD INTO `out`, then kept in place: those `root` is in are a
	 * subset, so `out` has room for them. */
	if (fzn_group_log_held(store, &held) != FZN_GROUP_LOG_OK)
		return FZN_CONTACT_ERR_BACKEND;
	if (out->cap < held.n) {
		uint8_t (*more)[FZN_GROUP_ID_LEN] = realloc(out->ids, held.n * sizeof(*out->ids));

		if (!more)
			return FZN_CONTACT_ERR_BACKEND;
		out->ids = more;
		out->cap = held.n;
	}
	for (i = 0; i < held.n; i++)
		if (fzn_group_log_get(store, held.ids[i], g) == FZN_GROUP_LOG_OK
		    && fzn_group_is_member(g, root) && (!self || fzn_group_is_member(g, self)))
			memcpy(out->ids[kept++], held.ids[i], FZN_GROUP_ID_LEN);
	out->n = kept;
	return FZN_CONTACT_OK;
}

int fzn_node_group_host_owner(const fzn_persist_ops_t *store, const uint8_t self[FZN_PUBKEY_LEN],
                              const uint8_t host[FZN_PUBKEY_LEN], uint8_t owner[FZN_PUBKEY_LEN])
{
	static fzn_group_held_t all;
	/* 7 MiB: allocated at the first call, not static (sec 1826). */
	static fzn_group_t *g_room;
	fzn_group_t *const g = group_room(&g_room);
	if (!g)
		return 0;
	const fzn_group_host_t *h;
	uint8_t (*held)[FZN_GROUP_ID_LEN];
	size_t n, i;

	if (!store || !self || !host || !owner
	    || fzn_group_log_held(store, &all) != FZN_GROUP_LOG_OK)
		return 0;
	held = all.ids;
	n = all.n;
	for (i = 0; i < n; i++)
		/* A LISTED HOST'S OWNER IS A MEMBER: the log drops a member's
		 * hosts with its removal or leave, and lists none but a
		 * member's (`node/group_log.h`). */
		if (fzn_group_log_get(store, held[i], g) == FZN_GROUP_LOG_OK
		    && fzn_group_is_member(g, self) && (h = fzn_group_host(g, host)) != NULL) {
			memcpy(owner, h->owner, FZN_PUBKEY_LEN);
			return 1;
		}
	return 0;
}

/* ---- acting --------------------------------------------------------------- */

static fzn_group_log_err_t act_with(const fzn_node_groups_t *g, uint8_t kind, const uint8_t *id,
                                    const uint8_t *subject, uint8_t setting, uint64_t value,
                                    const uint8_t *payload, size_t payload_len, uint64_t at,
                                    uint8_t *made);

fzn_group_log_err_t fzn_node_groups_act(const fzn_node_groups_t *g, uint8_t kind,
                                        const uint8_t *id, const uint8_t subject[FZN_PUBKEY_LEN],
                                        uint8_t setting, uint64_t value,
                                        uint8_t made[FZN_GROUP_ID_LEN])
{
	return act_with(g, kind, id, subject, setting, value, NULL, 0u, 0u, made);
}

/* -1 for no memory, 0 for an act not this host's, 1 kept into `lost`. */
static int lost_row(const fzn_node_groups_t *g, fzn_node_groups_lost_t *lost,
                    const uint8_t *bytes, size_t len, uint8_t held[FZN_PUBKEY_LEN])
{
	static fzn_group_act_t a;
	static fzn_contact_device_t self;
	struct fzn_node_groups_lost_act *row;

	if (!g || !lost || !g->signer || !g->signer(g->signer_ctx, &self)
	    || fzn_group_act_decode(bytes, len, &a) != FZN_GROUP_ACT_OK
	    || memcmp(fzn_contact_device_key(&a.signer), fzn_contact_device_key(&self), FZN_PUBKEY_LEN)
	               != 0)
		return 0;
	if (lost->n == lost->cap) {
		size_t cap = lost->cap ? lost->cap * 2u : 16u;
		void *more = realloc(lost->acts, cap * sizeof(*lost->acts));

		if (!more)
			return -1;
		lost->acts = more;
		lost->cap = cap;
	}
	row = &lost->acts[lost->n++];
	row->kind = a.kind;
	row->setting = a.setting;
	memcpy(row->group, a.group, FZN_GROUP_ID_LEN);
	memcpy(row->subject, a.subject, FZN_PUBKEY_LEN);
	row->value = a.value;
	row->at = a.at;
	/* A NAME GIVEN, sec 2142, or a picture, sec 2265; and THE HOSTS AN ADD NAMES, sec 2275:
	 * made again without them, somebody let in by a code was a member with no host, whom
	 * nobody gave the group to. One that names none takes those known by then. */
	row->payload = NULL;
	row->payload_len = 0;
	if (a.payload_len && (a.kind == FZN_GROUP_ACT_SET || fzn_group_act_hosts_count(&a))) {
		row->payload = malloc(a.payload_len);
		if (!row->payload) {
			lost->n--;
			return -1;
		}
		memcpy(row->payload, a.payload, a.payload_len);
		row->payload_len = a.payload_len;
	}
	memcpy(row->held, held, FZN_PUBKEY_LEN);
	return 1;
}

int fzn_node_groups_lost_keep(const fzn_node_groups_t *g, fzn_node_groups_lost_t *lost,
                              const uint8_t *bytes, size_t len)
{
	uint8_t held[FZN_PUBKEY_LEN];
	size_t i;
	int kept;

	memset(held, 0, sizeof(held));
	if (g && g->log.hash && bytes)
		(void)g->log.hash->hash(g->log.hash->ctx, held, FZN_PUBKEY_LEN, bytes, len);
	/* ONE KEPT ALREADY is not made twice: it is told again where taking the line that
	 * dropped it was cut short, sec 2230. */
	for (i = 0; lost && i < lost->n; i++)
		if (memcmp(lost->acts[i].held, held, FZN_PUBKEY_LEN) == 0)
			return 1;
	kept = lost_row(g, lost, bytes, len, held);
	if (kept < 0)
		return 0;
	/* ON DISK BEFORE THE ROUND ENDS: the log has already let it go. */
	if (kept && g->log.store && g->log.store->save)
		(void)g->log.store->save(g->log.store->ctx, FZN_PERSIST_GROUP_LOST, held, bytes, len);
	return 1;
}

long fzn_node_groups_lost_load(const fzn_node_groups_t *g, fzn_node_groups_lost_t *lost)
{
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	uint8_t *keys = NULL;
	size_t max = 16u, n = 0, i;
	long loaded = 0;

	if (!g || !lost || !g->log.store || !g->log.store->list || !g->log.store->load)
		return -1;
	/* AS MANY AS ARE HELD: a list holding more than it was asked for fails. */
	for (;;) {
		uint8_t *more = realloc(keys, max * FZN_PUBKEY_LEN);

		if (!more) {
			free(keys);
			return -1;
		}
		keys = more;
		if (g->log.store->list(g->log.store->ctx, FZN_PERSIST_GROUP_LOST, keys, max, &n))
			break;
		if (max > ((size_t)1 << 20)) {
			free(keys);
			return -1;
		}
		max *= 2u;
	}
	for (i = 0; i < n; i++) {
		size_t len = 0, j;
		int kept;

		/* ONE KEPT IN MEMORY ALREADY is not made twice. */
		for (j = 0; j < lost->n; j++)
			if (memcmp(lost->acts[j].held, keys + i * FZN_PUBKEY_LEN, FZN_PUBKEY_LEN) == 0)
				break;
		if (j < lost->n)
			continue;
		if (!g->log.store->load(g->log.store->ctx, FZN_PERSIST_GROUP_LOST,
		                        keys + i * FZN_PUBKEY_LEN, bytes, sizeof(bytes), &len))
			continue;
		kept = lost_row(g, lost, bytes, len, keys + i * FZN_PUBKEY_LEN);
		if (kept < 0) {
			free(keys);
			return -1;
		}
		loaded += kept;
	}
	free(keys);
	return loaded;
}

void fzn_node_groups_lost_free(fzn_node_groups_lost_t *lost)
{
	size_t i;

	for (i = 0; lost && i < lost->n; i++)
		free(lost->acts[i].payload);
	if (!lost)
		return;
	free(lost->acts);
	memset(lost, 0, sizeof(*lost));
}

size_t fzn_node_groups_lost_redo(const fzn_node_groups_t *g, fzn_node_groups_lost_t *lost,
                                 size_t *tried)
{
	size_t i, made = 0;

	for (i = 0; i < lost->n; i++) {
		made += act_with(g, lost->acts[i].kind, lost->acts[i].group, lost->acts[i].subject,
		                 lost->acts[i].setting, lost->acts[i].value, lost->acts[i].payload,
		                 lost->acts[i].payload_len, lost->acts[i].at, NULL)
		        == FZN_GROUP_LOG_OK;
		/* MADE, OR LET GO as moot: either way not to be tried at a start. */
		if (g->log.store && g->log.store->remove)
			(void)g->log.store->remove(g->log.store->ctx, FZN_PERSIST_GROUP_LOST,
			                           lost->acts[i].held);
	}
	*tried = lost->n;
	fzn_node_groups_lost_free(lost);
	return made;
}

/* ---- another host's line read to its end, sec 2230 ------------------------ */

void fzn_node_groups_read_free(fzn_node_groups_reading_t *r)
{
	if (r)
		fzn_group_tail_free(&r->tail);
}

static int read_over(fzn_node_groups_reading_t *r, fzn_node_groups_read_end_t end)
{
	fzn_group_tail_free(&r->tail);
	r->end = end;
	return 0;
}

/* THE NEXT ASK: from the end of what is read of theirs, or from `r->reached` of the log
 * held; the first names places further and further back. */
static size_t read_ask(const fzn_node_groups_t *g, fzn_node_groups_reading_t *r, const fzn_group_t *held, uint8_t *request,
                       size_t cap)
{
	static fzn_group_log_ask_t ask;

	memcpy(ask.group, r->group, FZN_GROUP_ID_LEN);
	ask.weight = held->weight;
	ask.n = 1u;
	if (r->tail.on) {
		ask.places[0].place = r->tail.g->seq;
		memcpy(ask.places[0].hash, r->tail.g->head, 32u);
	} else if (!r->reached) {
		ask.n = fzn_group_log_places(&g->log, held, ask.places);
	} else if (!fzn_group_log_place_of(&g->log, r->group, r->reached, &ask.places[0])) {
		return 0;
	}
	r->asks++;
	return fzn_group_log_ask_write(&ask, request, cap);
}

size_t fzn_node_groups_read_begin(const fzn_node_groups_t *g, fzn_node_groups_reading_t *r,
                                  const uint8_t id[FZN_GROUP_ID_LEN], uint8_t *request, size_t cap)
{
	/* 7 MiB: allocated at the first call, not static (sec 1826). */
	static fzn_group_t *held_room;
	fzn_group_t *const held = group_room(&held_room);

	if (!g || !r || !r->take || !r->judge || !id || !request || !held)
		return 0;
	fzn_group_tail_free(&r->tail);
	r->reached = 0;
	r->asks = 0;
	r->claimed = 0;
	r->end = FZN_NODE_GROUPS_READ_ON;
	memcpy(r->group, id, FZN_GROUP_ID_LEN);
	if (fzn_group_log_get(g->log.store, id, held) != FZN_GROUP_LOG_OK)
		return 0;
	return read_ask(g, r, held, request, cap);
}

int fzn_node_groups_read_step(const fzn_node_groups_t *g, fzn_node_groups_reading_t *r, const uint8_t *reply,
                              size_t reply_len, uint8_t *request, size_t cap, size_t *request_len)
{
	/* 7 MiB: allocated at the first call, not static (sec 1826). */
	static fzn_group_t *held_room;
	fzn_group_t *held = group_room(&held_room);
	fzn_group_log_part_t part;
	fzn_group_offer_t did;
	size_t at, i, took = 0;
	uint32_t reached;
	int heavier, whole;

	if (!held || fzn_group_log_get(g->log.store, r->group, held) != FZN_GROUP_LOG_OK)
		return read_over(r, FZN_NODE_GROUPS_READ_MOVED);
	if (!reply || !fzn_group_log_part_read(reply, reply_len, &part) || memcmp(part.group, r->group, FZN_GROUP_ID_LEN) != 0)
		return read_over(r, FZN_NODE_GROUPS_READ_SILENT);
	heavier = fzn_group_outweighs(&part.weight, &held->weight);
	if (r->asks == 1u)
		r->claimed = heavier > 0;
	for (i = 0, at = 0; i < part.n; i++) {
		const size_t len = fzn_get_be16(part.acts + at);

		if (r->take(r->ctx, part.acts + at + 2u, len, &r->tail) != FZN_GROUP_LOG_OK)
			break;
		at += 2u + len;
		took++;
	}
	if (r->tail.on) {
		/* NOTHING PUT TO WHAT IS READ OF IT: they have another line by now. */
		if (part.n && !took && !r->tail.ended)
			return read_over(r, FZN_NODE_GROUPS_READ_MOVED);
		/* ALL THAT WILL COME, or all that is worth it: a line that says itself it
		 * weighs less cannot stand. */
		whole = took < part.n || !part.n || r->tail.ended || r->tail.g->seq >= part.seq || heavier < 0
		        || r->asks >= FZN_NODE_GROUPS_READ_ASKS;
		did = r->judge(r->ctx, &r->tail, whole);
		if (did == FZN_GROUP_OFFER_LOST)
			return read_over(r, r->claimed ? FZN_NODE_GROUPS_READ_UNPROVED : FZN_NODE_GROUPS_READ_LOST);
		if (whole)
			return read_over(r, FZN_NODE_GROUPS_READ_SAME);
		if (did != FZN_GROUP_OFFER_ASIDE) {
			/* TAKEN AS FAR AS IT WAS READ, and the rest goes on it at the head. */
			if (!(held = group_room(&held_room)) || fzn_group_log_get(g->log.store, r->group, held) != FZN_GROUP_LOG_OK)
				return read_over(r, FZN_NODE_GROUPS_READ_MOVED);
			r->reached = did == FZN_GROUP_OFFER_HELD ? r->reached : held->seq;
		}
	} else {
		static fzn_group_act_t a;

		/* ALL OF IT ON THE LOG HELD so far: on from the last of it. */
		if (!part.n)
			return read_over(r, heavier < 0   ? FZN_NODE_GROUPS_READ_LOST
			                    : heavier > 0 ? FZN_NODE_GROUPS_READ_UNPROVED
			                                  : FZN_NODE_GROUPS_READ_SAME);
		if (took < part.n || fzn_group_log_get(g->log.store, r->group, held) != FZN_GROUP_LOG_OK)
			return read_over(r, FZN_NODE_GROUPS_READ_MOVED);
		for (i = 0, at = 0; i + 1u < part.n; i++)
			at += 2u + fzn_get_be16(part.acts + at);
		if (fzn_group_act_decode(part.acts + at + 2u, fzn_get_be16(part.acts + at), &a) != FZN_GROUP_ACT_OK)
			return read_over(r, FZN_NODE_GROUPS_READ_MOVED);
		reached = a.seq + 1u;
		if (reached >= part.seq || r->asks >= FZN_NODE_GROUPS_READ_ASKS)
			return read_over(r, FZN_NODE_GROUPS_READ_SAME);
		if (reached <= r->reached)
			return read_over(r, FZN_NODE_GROUPS_READ_MOVED);
		r->reached = reached;
	}
	*request_len = read_ask(g, r, held, request, cap);
	return *request_len ? 1 : read_over(r, FZN_NODE_GROUPS_READ_MOVED);
}

size_t fzn_node_groups_read_answer(const fzn_node_groups_t *g, const fzn_group_log_ask_t *ask, uint32_t until,
                                   uint8_t *reply, size_t cap, int *behind)
{
	/* 7 MiB: allocated at the first call, not static (sec 1826). */
	static fzn_group_t *held_room;
	fzn_group_t *const held = group_room(&held_room);
	fzn_group_log_part_t part;
	fzn_group_log_place_t mine;
	uint32_t from = 1u, end;
	uint8_t *acts = NULL;
	size_t i, n = 0, wrote;

	if (!g || !ask || !reply || !behind)
		return 0;
	*behind = 0;
	if (!held || fzn_group_log_get(g->log.store, ask->group, held) != FZN_GROUP_LOG_OK)
		return 0;
	end = until && until < held->seq ? until : held->seq;
	memset(&part, 0, sizeof(part));
	if (!fzn_group_log_place_of(&g->log, held->id, end, &mine))
		return 0;
	memcpy(part.group, held->id, FZN_GROUP_ID_LEN);
	memcpy(part.head, mine.hash, 32u);
	part.seq = end;
	/* ONE CUT SHORT claims nothing: what the whole weighs its first part does not show. */
	part.weight = end < held->seq ? ask->weight : held->weight;
	*behind = fzn_group_outweighs(&ask->weight, &held->weight) > 0;
	for (i = 0; i < ask->n; i++)
		if (ask->places[i].place > from && ask->places[i].place <= end
		    && fzn_group_log_place_of(&g->log, held->id, ask->places[i].place, &mine)
		    && memcmp(mine.hash, ask->places[i].hash, 32u) == 0)
			from = mine.place;
	if (!*behind && from < end && cap > FZN_GROUP_LOG_PART_HEAD) {
		const size_t room = cap - FZN_GROUP_LOG_PART_HEAD;

		if (!(acts = malloc(room)))
			return 0;
		while (from < end && part.n < FZN_GROUP_LOG_ACTS_MAX && room - part.acts_len > 2u
		       && fzn_group_log_act(&g->log, held->id, from, acts + part.acts_len + 2u, room - part.acts_len - 2u, &n)
		                  == FZN_GROUP_LOG_OK) {
			fzn_put_be16(acts + part.acts_len, (uint16_t)n);
			part.acts_len += 2u + n;
			part.n++;
			from++;
		}
		part.acts = acts;
	}
	wrote = fzn_group_log_part_write(&part, reply, cap);
	free(acts);
	return wrote;
}

/* `at` 0 is now. */
/* THE HOSTS OF `owner` THIS HOST KEEPS, sec 2040: each contact device entry of
 * theirs that is reached somewhere -- a device that only sends keeps no group's
 * keys -- as many as `cap`. */
struct known_hosts {
	const fzn_persist_ops_t *store;
	const uint8_t *owner;
	fzn_contact_device_t *out;
	size_t n, cap;
};

static int known_host(void *arg, const uint8_t subject[FZN_PUBKEY_LEN])
{
	struct known_hosts *k = arg;

	if (k->n < k->cap && fzn_contact_device_get(k->store, subject, &k->out[k->n]) == FZN_CONTACT_DEVICE_OK
	    && memcmp(k->out[k->n].owner, k->owner, FZN_PUBKEY_LEN) == 0 && k->out[k->n].port
	    && k->out[k->n].address_len)
		k->n++;
	return 1;
}

static size_t known_hosts(const fzn_node_groups_t *g, const uint8_t *owner, fzn_contact_device_t *out, size_t cap)
{
	struct known_hosts k;

	k.store = g->log.store;
	k.owner = owner;
	k.out = out;
	k.n = 0;
	k.cap = cap;
	/* A WALK THAT FAILED names none, and each host names itself as before. */
	if (!fzn_persist_each(g->log.store, FZN_PERSIST_CONTACT_DEVICE, known_host, &k))
		return 0;
	return k.n;
}

static fzn_group_log_err_t act_with(const fzn_node_groups_t *g, uint8_t kind, const uint8_t *id,
                                    const uint8_t *subject, uint8_t setting, uint64_t value,
                                    const uint8_t *payload, size_t payload_len, uint64_t at,
                                    uint8_t *made)
{
	static fzn_contact_device_t hosts[FZN_GROUP_ADD_HOSTS_MAX];
	static fzn_group_act_t a;
	/* 7 MiB: allocated at the first call, not static (sec 1826). */
	static fzn_group_t *held_room;
	fzn_group_t *const held = group_room(&held_room);
	if (!held)
		return FZN_GROUP_LOG_ERR_BACKEND;
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	fzn_group_offer_t did;
	size_t n = 0, dropped = 0;
	fzn_group_log_err_t err;

	if (!g || !g->log.store || !g->host_sign || !g->signer || !g->clock
	    || (!id && (!g->rng || !g->rng->fill)) || (id && !subject && kind != FZN_GROUP_ACT_SET)
	    || payload_len > FZN_GROUP_ACT_PAYLOAD_MAX || (payload_len && !payload))
		return FZN_GROUP_LOG_ERR_MALFORMED;
	memset(&a, 0, sizeof(a));
	a.kind = kind;
	if (payload_len)
		memcpy(a.payload, payload, payload_len);
	a.payload_len = payload_len;
	if (id) {
		err = fzn_group_log_get(g->log.store, id, held);
		if (err != FZN_GROUP_LOG_OK)
			return err;
		memcpy(a.group, id, FZN_GROUP_ID_LEN);
		memcpy(a.prev, held->head, 32u);
		a.seq = held->seq;
		if (subject)
			memcpy(a.subject, subject, FZN_PUBKEY_LEN);
		/* A MEMBER ADDED WITH THE HOSTS OF THEIRS THIS HOST KNOWS, sec 2040: named
		 * by this one act, they do not each name themselves at once and compete
		 * for one place in the log -- thirty did, one a round, and a group of
		 * thirty took fourteen minutes to settle. */
		if (kind == FZN_GROUP_ACT_ADD && subject && !payload_len) {
			size_t put = 0;
			/* AN ADDER THAT KNEW NONE OF THE MEMBER'S HOSTS, in the faults
			 * build alone (sec 2039): FZN_TUNE_GROUP_ADD_NO_HOSTS=1 names
			 * none, so each names itself by a HOST act as before sec 2040. */
			const size_t known = FZN_TUNE("GROUP_ADD_NO_HOSTS", 0u, 1u)
			                             ? 0u
			                             : known_hosts(g, subject, hosts, FZN_GROUP_ADD_HOSTS_MAX);

			if (fzn_group_act_hosts_put(&a, hosts, known, &put) != FZN_GROUP_ACT_OK)
				return FZN_GROUP_LOG_ERR_MALFORMED;
		}
	} else if (kind != FZN_GROUP_ACT_CREATE
	           || !g->rng->fill(g->rng->ctx, a.subject, FZN_PUBKEY_LEN)) {
		return FZN_GROUP_LOG_ERR_MALFORMED;
	}
	a.setting = setting;
	a.value = value;
	a.at = at ? at : g->clock();
	if (!g->signer(g->signer_ctx, &a.signer)
	    || fzn_group_act_sign(&a, g->host_sign) != FZN_GROUP_ACT_OK
	    || fzn_group_act_encode(&a, bytes, sizeof(bytes), &n) != FZN_GROUP_ACT_OK)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	err = fzn_group_log_offer(&g->log, bytes, n, &did, &dropped);
	if (err != FZN_GROUP_LOG_OK)
		return err;
	if (made && fzn_group_act_hash(&a, g->log.hash, made) != FZN_GROUP_ACT_OK)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	if (g->acted)
		g->acted(g->acted_ctx, id ? id : made);
	return FZN_GROUP_LOG_OK;
}

/* How many of one name a host tries before a group goes by its id. */
#define GROUP_NAME_TRIES 16u

fzn_group_log_err_t fzn_node_groups_add(const fzn_node_groups_t *g, const uint8_t id[FZN_GROUP_ID_LEN],
                                        const uint8_t owner[FZN_PUBKEY_LEN], const fzn_contact_device_t *given, size_t n)
{
	static fzn_contact_device_t hosts[FZN_GROUP_ADD_HOSTS_MAX], known[FZN_GROUP_ADD_HOSTS_MAX];
	static fzn_group_act_t a;
	size_t i, k, n_known, n_hosts = 0, put = 0;

	if (!g || !g->log.store || !id || !owner || (n && !given))
		return FZN_GROUP_LOG_ERR_MALFORMED;
	for (i = 0; i < n && n_hosts < FZN_GROUP_ADD_HOSTS_MAX; i++)
		hosts[n_hosts++] = given[i];
	n_known = known_hosts(g, owner, known, FZN_GROUP_ADD_HOSTS_MAX);
	for (i = 0; i < n_known && n_hosts < FZN_GROUP_ADD_HOSTS_MAX; i++) {
		for (k = 0; k < n_hosts
		            && memcmp(fzn_contact_device_key(&hosts[k]), fzn_contact_device_key(&known[i]), FZN_PUBKEY_LEN) != 0;
		     k++)
			;
		if (k == n_hosts)
			hosts[n_hosts++] = known[i];
	}
	memset(&a, 0, sizeof(a));
	a.kind = FZN_GROUP_ACT_ADD;
	if (fzn_group_act_hosts_put(&a, hosts, n_hosts, &put) != FZN_GROUP_ACT_OK || put < n)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	return act_with(g, FZN_GROUP_ACT_ADD, id, owner, 0, 0, a.payload, a.payload_len, 0, NULL);
}

uint8_t fzn_node_groups_went(const fzn_node_groups_t *g, const uint8_t id[FZN_GROUP_ID_LEN], const fzn_group_t *held,
                             const uint8_t owner[FZN_PUBKEY_LEN], uint64_t *at, uint32_t *leaves)
{
	static fzn_group_act_t a;
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	uint32_t s, n = 0;
	uint8_t how = 0;
	size_t len;

	if (!g || !id || !held || !owner)
		return 0;
	for (s = held->seq; s-- > 0u && (!how || leaves);) {
		if (fzn_group_log_act(&g->log, id, s, bytes, sizeof(bytes), &len) != FZN_GROUP_LOG_OK
		    || fzn_group_act_decode(bytes, len, &a) != FZN_GROUP_ACT_OK
		    || (a.kind != FZN_GROUP_ACT_LEAVE && a.kind != FZN_GROUP_ACT_REMOVE)
		    || memcmp(a.subject, owner, FZN_PUBKEY_LEN) != 0)
			continue;
		n += a.kind == FZN_GROUP_ACT_LEAVE;
		if (!how && at)
			*at = a.at;
		if (!how)
			how = a.kind;
	}
	if (leaves)
		*leaves = n;
	return how;
}

uint32_t fzn_node_groups_removals(const fzn_node_groups_t *g, const uint8_t id[FZN_GROUP_ID_LEN], const fzn_group_t *held)
{
	static fzn_group_act_t a;
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	uint32_t s, n = 0;
	size_t len;

	for (s = g && id && held ? held->seq : 0u; s-- > 0u;)
		n += fzn_group_log_act(&g->log, id, s, bytes, sizeof(bytes), &len) == FZN_GROUP_LOG_OK
		     && fzn_group_act_decode(bytes, len, &a) == FZN_GROUP_ACT_OK && a.kind == FZN_GROUP_ACT_REMOVE;
	return n;
}

int fzn_node_groups_taken_out(const fzn_node_groups_t *g, const uint8_t id[FZN_GROUP_ID_LEN], const fzn_group_t *held,
                              const uint8_t owner[FZN_PUBKEY_LEN])
{
	return fzn_node_groups_went(g, id, held, owner, NULL, NULL) == FZN_GROUP_ACT_REMOVE;
}

/* WHETHER `owner` WENT BY THEIR OWN WORD, the newest act about them being their leave
 * and not somebody's taking them out. */
static int left_by_word(const fzn_node_groups_t *g, const uint8_t *id, const fzn_group_t *held, const uint8_t *owner)
{
	return fzn_node_groups_went(g, id, held, owner, NULL, NULL) == FZN_GROUP_ACT_LEAVE;
}

/* `id` NAMED `base` HERE, or `base_2` and on where another group here has it
 * (sec 890); one named so already is not written again. `held` is room this
 * writes over. 0 where none was free, or `base` is no name this host shows. */
static int name_taken_up(const fzn_node_groups_t *g, const uint8_t *id, const char *base, size_t base_len,
                         const uint8_t *self_owner, fzn_group_t *held)
{
	uint8_t other[FZN_GROUP_ID_LEN];
	char now[FZN_CONTACT_NAME_MAX + 1u];
	size_t nth, now_len = 0;

	if (fzn_node_group_name(g->log.store, id, now, &now_len) != FZN_CONTACT_OK)
		now_len = 0;
	for (nth = 1u; nth <= GROUP_NAME_TRIES; nth++) {
		char want[FZN_CONTACT_NAME_MAX];
		const size_t n = fzn_contact_name_nth(base, base_len, nth, want);

		if (!n)
			break;
		if (n == now_len && memcmp(want, now, n) == 0)
			return 1;
		/* A NAME HELD BY A GROUP LEFT is free, sec 1096: a leave lost to
		 * a fork made this user a member again for a round, the group
		 * was named, and the redone leave left the name behind on a
		 * group nobody here lists. */
		if (g->log.store->remove && fzn_node_group_find(g->log.store, want, n, other) == FZN_CONTACT_OK
		    && memcmp(other, id, FZN_GROUP_ID_LEN) != 0
		    && fzn_group_log_get(g->log.store, other, held) == FZN_GROUP_LOG_OK
		    && !fzn_group_is_member(held, self_owner))
			(void)g->log.store->remove(g->log.store->ctx, FZN_PERSIST_GROUP_LABEL, other);
		if (fzn_node_group_rename(g->log.store, id, want, n) == FZN_CONTACT_OK)
			return 1;
	}
	return 0;
}

fzn_contact_err_t fzn_node_groups_name_learned(const fzn_node_groups_t *g,
                                               const uint8_t id[FZN_GROUP_ID_LEN])
{
	static fzn_group_act_t a;
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	/* 7 MiB: allocated at the first call, not static (sec 1826). */
	static fzn_group_t *held_room;
	fzn_group_t *const held = group_room(&held_room);
	if (!held)
		return FZN_CONTACT_ERR_BACKEND;
	static fzn_contact_device_t self;
	char name[FZN_CONTACT_NAME_MAX + 1u], given[FZN_GROUP_NAME_MAX];
	size_t len = 0, given_len, i;

	if (!g || !g->log.store || !id)
		return FZN_CONTACT_ERR_MALFORMED;
	if (fzn_node_group_name(g->log.store, id, name, &len) == FZN_CONTACT_OK) {
		/* LEFT ON ANOTHER DEVICE, fuzzypickles' of 2026-12-17: what this one shared
		 * with it goes, and its name, as where it was left -- where its lines were no
		 * more found by its name and here they were. One taken out keeps them. */
		if (!g->signer || !g->signer(g->signer_ctx, &self)
		    || fzn_group_log_get(g->log.store, id, held) != FZN_GROUP_LOG_OK)
			return FZN_CONTACT_OK;
		if (fzn_group_is_member(held, self.owner)) {
			/* AN ADMIN GAVE IT ANOTHER NAME, sec 2142: this host's follows. */
			given_len = held->name_len;
			memcpy(given, held->name, given_len);
			if (given_len)
				(void)name_taken_up(g, id, given, given_len, self.owner, held);
			return FZN_CONTACT_OK;
		}
		if (!left_by_word(g, id, held, self.owner)
		    || (g->forget && !g->forget(g->forget_ctx, id)) || !g->log.store->remove)
			return FZN_CONTACT_OK;
		(void)g->log.store->remove(g->log.store->ctx, FZN_PERSIST_GROUP_LABEL, id);
		return FZN_CONTACT_ERR_ABSENT;
	}
	/* ONLY A GROUP THIS USER IS IN, sec 1096: an act of one it left still
	 * arrives, as the log is served on, and named again it took the name
	 * back from the group made since -- `@family` naming the group left. */
	if (!g->signer || !g->signer(g->signer_ctx, &self)
	    || fzn_group_log_get(g->log.store, id, held) != FZN_GROUP_LOG_OK
	    || !fzn_group_is_member(held, self.owner))
		return FZN_CONTACT_ERR_ABSENT;
	/* THE NAME AN ADMIN GAVE IT SINCE, sec 2142, before its maker's. */
	given_len = held->name_len;
	memcpy(given, held->name, given_len);
	if (given_len && name_taken_up(g, id, given, given_len, self.owner, held))
		return FZN_CONTACT_OK;
	/* ITS MAKER'S NAME, where the CREATE act carries one and it is free;
	 * another group here going by it, this one by `name_2` and on. */
	if (fzn_group_log_act(&g->log, id, 0u, bytes, sizeof(bytes), &len) == FZN_GROUP_LOG_OK
	    && fzn_group_act_decode(bytes, len, &a) == FZN_GROUP_ACT_OK
	    && a.kind == FZN_GROUP_ACT_CREATE && a.payload_len > 1u
	    && a.payload[0] == CREATE_NAME_VERSION
	    && name_taken_up(g, id, (const char *)a.payload + 1, a.payload_len - 1u, self.owner, held))
		return FZN_CONTACT_OK;
	for (i = 0; i < 8u; i++)
		(void)snprintf(name + 2u * i, 3u, "%02x", id[i]);
	return fzn_node_group_rename(g->log.store, id, name, 16u);
}

/* ---- epochs, sec 627 ----------------------------------------------------- */

#define SECRET_VERSION 1u

static int epoch_subject(const fzn_node_groups_t *g, const uint8_t *id, uint32_t epoch,
                         uint8_t out[FZN_PUBKEY_LEN])
{
	uint8_t in[FZN_GROUP_ID_LEN + 4u];

	memcpy(in, id, FZN_GROUP_ID_LEN);
	in[FZN_GROUP_ID_LEN] = (uint8_t)(epoch >> 24);
	in[FZN_GROUP_ID_LEN + 1u] = (uint8_t)(epoch >> 16);
	in[FZN_GROUP_ID_LEN + 2u] = (uint8_t)(epoch >> 8);
	in[FZN_GROUP_ID_LEN + 3u] = (uint8_t)epoch;
	return g->log.hash->hash(g->log.hash->ctx, out, FZN_PUBKEY_LEN, in, sizeof(in));
}

fzn_group_log_err_t fzn_node_groups_secret(const fzn_node_groups_t *g,
                                           const uint8_t id[FZN_GROUP_ID_LEN], uint32_t epoch,
                                           uint8_t out[FZN_GROUP_SECRET_LEN])
{
	uint8_t subject[FZN_PUBKEY_LEN], bytes[1u + FZN_GROUP_SECRET_LEN];
	size_t n = 0;

	if (!g || !g->log.store || !g->log.store->load || !g->log.hash || !id || !out)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	if (!epoch_subject(g, id, epoch, subject)
	    || !g->log.store->load(g->log.store->ctx, FZN_PERSIST_GROUP_EPOCH, subject, bytes,
	                           sizeof(bytes), &n))
		return FZN_GROUP_LOG_ERR_ABSENT;
	if (n != sizeof(bytes) || bytes[0] != SECRET_VERSION)
		return FZN_GROUP_LOG_ERR_BACKEND;
	memcpy(out, bytes + 1, FZN_GROUP_SECRET_LEN);
	memset(bytes, 0, sizeof(bytes));
	return FZN_GROUP_LOG_OK;
}

/* A GROUP'S LOST-FORK SECRETS, sec 1520: one record, so a pass reads one
 * subject a group -- a version, then (epoch, secret) entries, more than one
 * of an epoch where it lost more than one fork (sec 2440). Its subject hashes 37 bytes where an epoch's hashes 36,
 * so the two never meet. */
#define FORKED_ENTRY_LEN (4u + FZN_GROUP_SECRET_LEN)
#define FORKED_MAX (1u + FZN_GROUP_EPOCHS_KEPT * FORKED_ENTRY_LEN)

static int forked_subject(const fzn_node_groups_t *g, const uint8_t *id, uint8_t out[FZN_PUBKEY_LEN])
{
	uint8_t in[FZN_GROUP_ID_LEN + 5u];

	memcpy(in, id, FZN_GROUP_ID_LEN);
	memcpy(in + FZN_GROUP_ID_LEN, "forks", 5u);
	return g->log.hash->hash(g->log.hash->ctx, out, FZN_PUBKEY_LEN, in, sizeof(in));
}

static size_t forked_load(const fzn_node_groups_t *g, const uint8_t *id, uint8_t *bytes)
{
	uint8_t subject[FZN_PUBKEY_LEN];
	size_t n = 0;

	if (!forked_subject(g, id, subject)
	    || !g->log.store->load(g->log.store->ctx, FZN_PERSIST_GROUP_EPOCH, subject, bytes, FORKED_MAX, &n)
	    || n < 1u || bytes[0] != SECRET_VERSION || (n - 1u) % FORKED_ENTRY_LEN != 0u)
		return 0;
	return (n - 1u) / FORKED_ENTRY_LEN;
}

static int forked_save(const fzn_node_groups_t *g, const uint8_t *id, const uint8_t *bytes, size_t entries)
{
	uint8_t subject[FZN_PUBKEY_LEN];

	if (!forked_subject(g, id, subject))
		return 0;
	if (entries == 0u)
		return !g->log.store->remove || g->log.store->remove(g->log.store->ctx, FZN_PERSIST_GROUP_EPOCH, subject);
	return g->log.store->save(g->log.store->ctx, FZN_PERSIST_GROUP_EPOCH, subject, bytes,
	                          1u + entries * FORKED_ENTRY_LEN);
}

static uint32_t forked_epoch(const uint8_t *e)
{
	return (uint32_t)e[0] << 24 | (uint32_t)e[1] << 16 | (uint32_t)e[2] << 8 | e[3];
}

/* KEPT BEFORE IT IS FORGOTTEN: epoch's lost secret, once, beside another lost
 * of that epoch; the oldest epoch's let go when the record is full. */
static void forked_keep(const fzn_node_groups_t *g, const uint8_t *id, uint32_t epoch, const uint8_t *secret)
{
	static uint8_t bytes[FORKED_MAX];
	size_t n = forked_load(g, id, bytes), i;
	uint8_t *e;

	for (i = 0; i < n && (forked_epoch(bytes + 1u + i * FORKED_ENTRY_LEN) != epoch
	                      || memcmp(bytes + 1u + i * FORKED_ENTRY_LEN + 4u, secret, FZN_GROUP_SECRET_LEN) != 0); i++)
		;
	if (i == n && n == FZN_GROUP_EPOCHS_KEPT) {
		size_t oldest = 0;

		for (i = 1; i < n; i++)
			if (forked_epoch(bytes + 1u + i * FORKED_ENTRY_LEN)
			    < forked_epoch(bytes + 1u + oldest * FORKED_ENTRY_LEN))
				oldest = i;
		i = oldest;
	} else if (i == n) {
		n++;
	}
	bytes[0] = SECRET_VERSION;
	e = bytes + 1u + i * FORKED_ENTRY_LEN;
	e[0] = (uint8_t)(epoch >> 24);
	e[1] = (uint8_t)(epoch >> 16);
	e[2] = (uint8_t)(epoch >> 8);
	e[3] = (uint8_t)epoch;
	memcpy(e + 4, secret, FZN_GROUP_SECRET_LEN);
	(void)forked_save(g, id, bytes, n);
	fzn_wipe(bytes, sizeof(bytes));
}

fzn_group_log_err_t fzn_node_groups_forked_secrets(const fzn_node_groups_t *g,
                                                   const uint8_t id[FZN_GROUP_ID_LEN], uint32_t *epochs,
                                                   uint8_t (*secrets)[FZN_GROUP_SECRET_LEN], size_t cap,
                                                   size_t *n)
{
	static uint8_t bytes[FORKED_MAX];
	size_t held, i;

	if (!g || !g->log.store || !g->log.store->load || !g->log.hash || !id || !epochs || !secrets || !n)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	*n = 0;
	held = forked_load(g, id, bytes);
	for (i = 0; i < held && i < cap; i++) {
		epochs[i] = forked_epoch(bytes + 1u + i * FORKED_ENTRY_LEN);
		memcpy(secrets[i], bytes + 1u + i * FORKED_ENTRY_LEN + 4u, FZN_GROUP_SECRET_LEN);
	}
	*n = i;
	fzn_wipe(bytes, sizeof(bytes));
	return i ? FZN_GROUP_LOG_OK : FZN_GROUP_LOG_ERR_ABSENT;
}

fzn_group_log_err_t fzn_node_groups_forked_forget(const fzn_node_groups_t *g, const uint8_t id[FZN_GROUP_ID_LEN],
                                                  uint32_t epoch, const uint8_t secret[FZN_GROUP_SECRET_LEN])
{
	static uint8_t bytes[FORKED_MAX];
	size_t n, i;
	int ok = 1;

	if (!g || !g->log.store || !g->log.store->load || !g->log.hash || !id || !secret)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	n = forked_load(g, id, bytes);
	for (i = 0; i < n; i++)
		if (forked_epoch(bytes + 1u + i * FORKED_ENTRY_LEN) == epoch
		    && memcmp(bytes + 1u + i * FORKED_ENTRY_LEN + 4u, secret, FZN_GROUP_SECRET_LEN) == 0) {
			memmove(bytes + 1u + i * FORKED_ENTRY_LEN, bytes + 1u + (i + 1u) * FORKED_ENTRY_LEN,
			        (n - i - 1u) * FORKED_ENTRY_LEN);
			ok = forked_save(g, id, bytes, --n);
			break;
		}
	fzn_wipe(bytes, sizeof(bytes));
	return ok ? FZN_GROUP_LOG_OK : FZN_GROUP_LOG_ERR_BACKEND;
}

static int secret_keep(const fzn_node_groups_t *g, const uint8_t *id, uint32_t epoch,
                       const uint8_t *secret)
{
	uint8_t subject[FZN_PUBKEY_LEN], bytes[1u + FZN_GROUP_SECRET_LEN];
	int ok;

	bytes[0] = SECRET_VERSION;
	memcpy(bytes + 1, secret, FZN_GROUP_SECRET_LEN);
	ok = epoch_subject(g, id, epoch, subject)
	     && g->log.store->save(g->log.store->ctx, FZN_PERSIST_GROUP_EPOCH, subject, bytes,
	                           sizeof(bytes));
	memset(bytes, 0, sizeof(bytes));
	return ok;
}

/* EPOCH `epoch`'s SECRET AS HELD HERE, AND THE ONE THE GROUP COMMITTED TO:
 * a secret this host drew for an epoch whose commitment another host's
 * act fixed -- a fork lost -- is forgotten, so this host takes the right
 * one from its box rather than sealing the wrong one to others. */
static int secret_of(const fzn_node_groups_t *g, const fzn_group_t *held, uint32_t epoch,
                     uint8_t secret[FZN_GROUP_SECRET_LEN])
{
	uint8_t subject[FZN_PUBKEY_LEN], commit[32];
	const uint8_t *want = fzn_group_commit(held, epoch);

	if (!want || fzn_node_groups_secret(g, held->id, epoch, secret) != FZN_GROUP_LOG_OK)
		return 0;
	if (fzn_group_epoch_commit(g->log.hash, held->id, epoch, secret, commit)
	    && memcmp(commit, want, 32u) == 0)
		return 1;
	/* KEPT APART FIRST, sec 1520: lines this host sealed under it are this
	 * host's to seal again. */
	forked_keep(g, held->id, epoch, secret);
	memset(secret, 0, FZN_GROUP_SECRET_LEN);
	if (g->log.store->remove && epoch_subject(g, held->id, epoch, subject))
		(void)g->log.store->remove(g->log.store->ctx, FZN_PERSIST_GROUP_EPOCH, subject);
	return 0;
}

uint32_t fzn_node_groups_epoch_at(const fzn_node_groups_t *g, const fzn_group_t *held, const uint8_t self[FZN_PUBKEY_LEN],
                                  uint64_t ms)
{
	static uint8_t act[FZN_GROUP_ACT_MAX];
	static fzn_group_act_t a;
	uint8_t secret[FZN_GROUP_SECRET_LEN];
	const fzn_group_host_t *me;
	uint32_t epoch = held->epoch, s;
	size_t len = 0;

	if (held->backfill)
		return epoch;
	for (s = held->seq; s > 0u && epoch > 1u; s--) {
		if (fzn_group_log_act(&g->log, held->id, s - 1u, act, sizeof(act), &len) != FZN_GROUP_LOG_OK
		    || fzn_group_act_decode(act, len, &a) != FZN_GROUP_ACT_OK)
			break;
		if (a.kind != FZN_GROUP_ACT_ADD && a.kind != FZN_GROUP_ACT_REMOVE && a.kind != FZN_GROUP_ACT_LEAVE)
			continue;
		if (a.kind != FZN_GROUP_ACT_ADD || (a.at + 1u) * 1000u <= ms)
			break;
		epoch--;
	}
	/* WRITTEN BEFORE THIS HOST'S OWN JOINING BY ITS CLOCK, which runs behind that of whoever
	 * added it: in a secret it never gets, the line waited until the next one was sealed, and
	 * was then never looked at again. */
	me = fzn_group_host(held, self);
	if (me && epoch < me->joined_epoch && me->joined_epoch <= held->epoch
	    && fzn_node_groups_secret(g, held->id, epoch, secret) != FZN_GROUP_LOG_OK)
		epoch = me->joined_epoch;
	fzn_wipe(secret, sizeof(secret));
	return epoch;
}

fzn_group_log_err_t fzn_node_groups_secret_committed(const fzn_node_groups_t *g, const fzn_group_t *held,
                                                     uint32_t epoch, uint8_t out[FZN_GROUP_SECRET_LEN])
{
	if (!g || !held || !out)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	if (!fzn_group_commit(held, epoch))
		return FZN_GROUP_LOG_ERR_MOOT;
	return secret_of(g, held, epoch, out) ? FZN_GROUP_LOG_OK : FZN_GROUP_LOG_ERR_ABSENT;
}

static int secret_held(const fzn_node_groups_t *g, const fzn_group_t *held, uint32_t epoch)
{
	uint8_t secret[FZN_GROUP_SECRET_LEN];
	int ok = secret_of(g, held, epoch, secret);

	memset(secret, 0, sizeof(secret));
	return ok;
}

/* THE SECRETS SEALED TO THIS HOST and not yet opened here: every KEYS act
 * in the log read, this host's box opened, and the secret kept only when
 * it is the one the epoch committed to. */
static size_t take_secrets(const fzn_node_groups_t *g, const fzn_group_t *held,
                           const uint8_t *self)
{
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	static fzn_group_act_t a;
	uint8_t secret[FZN_GROUP_SECRET_LEN], commit[32];
	const uint8_t *want;
	size_t n = 0, i, opened, taken = 0;
	uint32_t s;

	for (s = 0; s < held->seq; s++) {
		if (fzn_group_log_act(&g->log, held->id, s, bytes, sizeof(bytes), &n) != FZN_GROUP_LOG_OK
		    || fzn_group_act_decode(bytes, n, &a) != FZN_GROUP_ACT_OK
		    || a.kind != FZN_GROUP_ACT_KEYS || a.value > 0xffffffffu)
			continue;
		want = fzn_group_commit(held, (uint32_t)a.value);
		if (!want || secret_held(g, held, (uint32_t)a.value))
			continue;
		for (i = 0; i + FZN_GROUP_KEY_ENTRY_LEN <= a.payload_len; i += FZN_GROUP_KEY_ENTRY_LEN) {
			if (memcmp(a.payload + i, self, FZN_PUBKEY_LEN) != 0
			    || fzn_box_open(g->agree_secret, g->agree, g->log.hash, g->aead,
			                    a.payload + i + FZN_PUBKEY_LEN, FZN_GROUP_KEY_BOX_LEN, secret,
			                    sizeof(secret), &opened)
			               != FZN_BOX_OK
			    || opened != sizeof(secret))
				continue;
			if (fzn_group_epoch_commit(g->log.hash, held->id, (uint32_t)a.value, secret, commit)
			    && memcmp(commit, want, 32u) == 0 && secret_keep(g, held->id, (uint32_t)a.value, secret))
				taken++;
			break;
		}
	}
	memset(secret, 0, sizeof(secret));
	return taken;
}

/* EPOCH `epoch`'s secret sealed to `n` hosts, in one KEYS act: each box to
 * the prekey its HOST act's signer carries. */
static fzn_group_log_err_t seal_keys(const fzn_node_groups_t *g, const fzn_group_t *held,
                                     uint32_t epoch, const uint8_t *secret, const uint8_t *commit,
                                     const fzn_group_host_t *const *to, size_t n)
{
	static uint8_t payload[FZN_GROUP_KEYS_PER_ACT * FZN_GROUP_KEY_ENTRY_LEN];
	static fzn_contact_device_t d;
	size_t i, box_len = 0;

	for (i = 0; i < n && i < FZN_GROUP_KEYS_PER_ACT; i++) {
		uint8_t *entry = payload + i * FZN_GROUP_KEY_ENTRY_LEN;

		if (fzn_group_log_host_device(&g->log, held, to[i], &d) != FZN_GROUP_LOG_OK
		    || fzn_box_seal(g->agree, g->log.hash, g->aead, g->rng,
		                    d.record + FZN_PREKEY_OFF_PREKEY, secret, FZN_GROUP_SECRET_LEN,
		                    entry + FZN_PUBKEY_LEN, FZN_GROUP_KEY_BOX_LEN, &box_len)
		               != FZN_BOX_OK
		    || box_len != FZN_GROUP_KEY_BOX_LEN)
			return FZN_GROUP_LOG_ERR_MALFORMED;
		memcpy(entry, to[i]->key, FZN_PUBKEY_LEN);
	}
	return act_with(g, FZN_GROUP_ACT_KEYS, held->id, commit, 0u, epoch, payload,
	                i * FZN_GROUP_KEY_ENTRY_LEN, 0u, NULL);
}

/* WHETHER THIS HOST'S PREKEY IS NOT THE ONE ITS HOST ACT CARRIES, sec 803:
 * a rotation, after which a box sealed to the act's prekey cannot be
 * opened. An act that will not read is no rotation. */
static int rotated(const fzn_node_groups_t *g, const fzn_group_t *held,
                   const fzn_group_host_t *me, const fzn_contact_device_t *own)
{
	static fzn_contact_device_t d;

	if (fzn_group_log_host_device(&g->log, held, me, &d) != FZN_GROUP_LOG_OK)
		return 0;
	return memcmp(d.record + FZN_PREKEY_OFF_PREKEY, own->record + FZN_PREKEY_OFF_PREKEY,
	              FZN_PREKEY_LEN)
	       != 0;
}

/* WHETHER THIS HOST HOLDS EVERY EPOCH THE LOG GAVE IT: the current one when
 * it was keyed, and each from its oldest up. */
static int holds_given(const fzn_node_groups_t *g, const fzn_group_t *held,
                       const fzn_group_host_t *me)
{
	uint32_t e;

	if (me->keyed_epoch && !secret_held(g, held, me->keyed_epoch))
		return 0;
	for (e = me->backfilled_to; e && e < held->epoch; e++)
		if (fzn_group_commit(held, e) && !secret_held(g, held, e))
			return 0;
	return 1;
}

/* ONE LINE OF WHAT WAS DECIDED, to whoever asked to hear it. */
#if defined(__GNUC__)
static void say_log(const fzn_node_groups_t *g, fzn_entry_level_t level, const char *fmt, ...)
        __attribute__((format(printf, 3, 4)));
#endif
static void say_log(const fzn_node_groups_t *g, fzn_entry_level_t level, const char *fmt, ...)
{
	char line[512];
	va_list ap;

	if (!g->said)
		return;
	va_start(ap, fmt);
	(void)vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	g->said(g->said_ctx, level, line);
}

/* WHETHER THIS HOST SAYS AGAIN THAT IT HOLDS NOTHING, sec 2221: the log has it given an epoch whose
 * box does not open here, so nobody gives it another -- by a member whose program is broken, or
 * who means it. Naming itself again, holding nothing, has it given all anew. NAMES_AN_EPOCH
 * times between one epoch's beginning and the next, as whoever sealed that may go on. */
#define NAMES_AN_EPOCH 3u

static int says_again(const fzn_node_groups_t *g, const fzn_group_t *held, const fzn_group_host_t *me)
{
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	static fzn_group_act_t a;
	size_t len = 0, times = 0;
	uint32_t s;

	if (holds_given(g, held, me))
		return 0;
	for (s = held->seq; s-- > 0u && times < NAMES_AN_EPOCH;) {
		if (fzn_group_log_act(&g->log, held->id, s, bytes, sizeof(bytes), &len) != FZN_GROUP_LOG_OK
		    || fzn_group_act_decode(bytes, len, &a) != FZN_GROUP_ACT_OK)
			return 0;
		if (a.kind == FZN_GROUP_ACT_CREATE || a.kind == FZN_GROUP_ACT_ADD || a.kind == FZN_GROUP_ACT_REMOVE
		    || a.kind == FZN_GROUP_ACT_LEAVE || (a.kind == FZN_GROUP_ACT_HOST_OUT && a.value == 1u))
			break;
		times += a.kind == FZN_GROUP_ACT_HOST && memcmp(fzn_contact_device_key(&a.signer), me->key, FZN_PUBKEY_LEN) == 0;
	}
	if (times == NAMES_AN_EPOCH)
		return 0;
	say_log(g, FZN_ENTRY_WARNING,
	        "group %02x%02x%02x%02x: a key sealed to this device up to epoch %lu does not open here: it says that it holds "
	        "none, to be given them again",
	        held->id[0], held->id[1], held->id[2], held->id[3], (unsigned long)me->keyed_epoch);
	return 1;
}

/* WHETHER `h` IS SEALED NOTHING HERE, sec 2052: its own person took it out, by
 * this host's judgement, and the log has not yet. Said once a tend. */
static int sealed_nothing(const fzn_node_groups_t *g, const fzn_group_t *held, const fzn_group_host_t *h)
{
	return g->host_out && g->host_out(g->host_out_ctx, held, h);
}

/* WHETHER A SECRET CAN BE SEALED TO `h`, sec 2221: its act reads, and the prekey it carries is a
 * point that agrees with a key. One that does not -- all zeros, or any of the few of low
 * order -- agrees with nobody's, so this host's own tells. */
static int sealable(const fzn_node_groups_t *g, const fzn_group_t *held, const fzn_group_host_t *h)
{
	static fzn_contact_device_t d;
	uint8_t shared[FZN_AGREE_SHARED_LEN];
	int ok;

	if (!g->agree || !g->agree_secret)
		return 1;
	ok = fzn_group_log_host_device(&g->log, held, h, &d) == FZN_GROUP_LOG_OK
	     && fzn_agree_shared(g->agree_secret, g->agree, d.record + FZN_PREKEY_OFF_PREKEY, shared) == FZN_AGREE_OK;
	fzn_wipe(shared, sizeof(shared));
	return ok;
}

/* `h` PASSED BY where a secret is sealed: taken out by its person, or nothing can be sealed to it.
 * That was once the end of the whole act, so one member's device with a bad prekey kept a
 * group's next epoch from everybody. It is asked again each time, and so given all it
 * lacks once it names a good one. Said once for each listing of it. */
static int passed_by(const fzn_node_groups_t *g, const fzn_group_t *held, const fzn_group_host_t *h)
{
	static struct {
		uint8_t host[FZN_PUBKEY_LEN], group[FZN_GROUP_ID_LEN];
		uint32_t seq;
	} said[32];
	static size_t at;
	size_t i;

	if (sealed_nothing(g, held, h))
		return 1;
	if (sealable(g, held, h))
		return 0;
	for (i = 0; i < 32u; i++)
		if (said[i].seq == h->seq && memcmp(said[i].host, h->key, FZN_PUBKEY_LEN) == 0
		    && memcmp(said[i].group, held->id, FZN_GROUP_ID_LEN) == 0)
			return 1;
	memcpy(said[at].host, h->key, FZN_PUBKEY_LEN);
	memcpy(said[at].group, held->id, FZN_GROUP_ID_LEN);
	said[at].seq = h->seq;
	at = (at + 1u) % 32u;
	say_log(g, FZN_ENTRY_WARNING,
	        "group %02x%02x%02x%02x: nothing can be sealed to the key the device %02x%02x%02x%02x of member "
	        "%02x%02x%02x%02x named in the act at %lu, so it reads nothing said here until it names another; the "
	        "others are given the group's keys without it",
	        held->id[0], held->id[1], held->id[2], held->id[3], h->key[0], h->key[1], h->key[2], h->key[3], h->owner[0],
	        h->owner[1], h->owner[2], h->owner[3], (unsigned long)h->seq);
	return 1;
}

/* How many backfill acts one tend makes at most: the rest next time. */
#define BACKFILL_PER_TEND 8u

/* THE NEXT EPOCH A BACKFILL GIVES, to whichever host is furthest from it, while
 * this host holds it; 0 for none. */
static uint32_t backfill_epoch(const fzn_node_groups_t *g, const fzn_group_t *held)
{
	uint32_t e = 0;
	size_t i;

	for (i = 0; i < held->n_hosts; i++) {
		/* THE NEXT WITH A SECRET, an epoch never keyed stepped over (sec 1523). */
		uint32_t want = fzn_group_backfill_next(held, &held->hosts[i]);

		if (want > e && (held->backfill || want >= held->hosts[i].joined_epoch)
		    && !passed_by(g, held, &held->hosts[i])
		    && secret_held(g, held, want))
			e = want;
	}
	return e;
}

/* WHO KEYS AN EPOCH, sec 2040: the host whose act began it -- the maker, the adder,
 * the remover -- draws its secret, seals it to every host and gives the newer hosts
 * the older ones, at once; for a leave, whose host keys nothing more, the first host
 * the group lists. Every other holder of a secret did the same at the same moment,
 * and their KEYS acts, made for one place in the log, lost forks to each other one a
 * round: 395 while a group of thirty settled. They wait instead, and do it only when
 * it is still owed DUTY_WAIT_S after the log's newest act -- the one that keys gone
 * -- each a little later than the one before it, so that even then they do
 * not all act together (sec 2213: five at a time apart, a fifth of a large group's
 * hosts still did). By the act's own time, which every host reads alike and a
 * restart does not forget: a wait kept in memory began again at each start, and a
 * host started for a round at a time never keyed a leaver's epoch. */
#define DUTY_WAIT_S 20u
#define DUTY_STAGGER_S 6u

uint64_t fzn_node_groups_duty_wait(const fzn_node_groups_t *g, const fzn_group_t *held, const uint8_t self[FZN_PUBKEY_LEN])
{
	const fzn_group_host_t *const me = fzn_group_host(held, self);
	size_t place = 0, whose = 0, i, m;

	/* ONE NOT LISTED YET is behind every host that is. */
	for (i = 0; i < held->n_hosts && memcmp(held->hosts[i].key, self, FZN_PUBKEY_LEN) != 0; i++)
		if (!me || (memcmp(held->hosts[i].owner, me->owner, FZN_PUBKEY_LEN) == 0
		            && (!g->host_here || g->host_here(held->hosts[i].key, 1))))
			place++;
	/* AND BEHIND EACH MEMBER BEFORE ITS OWN that has a host there. */
	for (m = 0; me && m < held->n_members && memcmp(held->members[m], me->owner, FZN_PUBKEY_LEN) != 0; m++) {
		for (i = 0; i < held->n_hosts && (memcmp(held->hosts[i].owner, held->members[m], FZN_PUBKEY_LEN) != 0
		                                  || (g->host_here && !g->host_here(held->hosts[i].key, 0))); i++)
			;
		whose += i < held->n_hosts;
	}
	return DUTY_WAIT_S + fzn_responsible_wait(place * (held->n_members ? held->n_members : 1u) + whose, held->n_hosts, DUTY_STAGGER_S);
}

/* WHEN THE ACT AT THE HEAD OF `held`'s LOG, dated `at`, counts as made: then, or when it was first
 * seen here where that is still to come, sec 2221 -- its signer's clock is wrong, and waiting for
 * the date kept a group from being keyed by anybody but the one whose turn it was. In memory:
 * a start begins the wait again, which only such an act's costs. */
static uint64_t head_made(const fzn_node_groups_t *g, const fzn_group_t *held, uint64_t at)
{
	static struct ahead {
		uint8_t head[32];
		uint64_t seen;
	} *seen;
	static size_t n, room, next;
	const uint64_t now = g->clock();
	size_t i;

	if (at <= now)
		return at;
	for (i = 0; i < n && memcmp(seen[i].head, held->head, sizeof(seen[i].head)) != 0; i++)
		;
	if (i < n)
		return seen[i].seen;
	/* ROOM FOR MORE THAN ARE LIKELY, the oldest giving way past it or without memory. */
	if (n == room) {
		struct ahead *const more = room < 4096u ? realloc(seen, (room + 64u) * sizeof(*seen)) : NULL;

		if (more) {
			seen = more;
			room += 64u;
		} else if (!n) {
			return now;
		}
	}
	i = n < room ? n++ : next++ % n;
	memcpy(seen[i].head, held->head, sizeof(seen[i].head));
	seen[i].seen = now;
	say_log(g, FZN_ENTRY_WARNING,
	        "group %02x%02x%02x%02x: its newest act is dated %llu s ahead of this host's clock: whoever is to key the "
	        "group next waits from now, not from then",
	        held->id[0], held->id[1], held->id[2], held->id[3], (unsigned long long)(at - now));
	return now;
}

/* WHETHER THIS HOST KEYS NOW, by the rule above. */
static int keys_now(const fzn_node_groups_t *g, const fzn_group_t *held, const uint8_t *self)
{
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	static fzn_group_act_t a;
	const uint8_t *keyer = NULL;
	uint64_t newest = 0;
	size_t len = 0;
	uint32_t s;

	for (s = held->seq; s-- > 0u && !keyer;) {
		if (fzn_group_log_act(&g->log, held->id, s, bytes, sizeof(bytes), &len) != FZN_GROUP_LOG_OK
		    || fzn_group_act_decode(bytes, len, &a) != FZN_GROUP_ACT_OK)
			return 1;
		if (s + 1u == held->seq)
			newest = a.at;
		if (a.kind == FZN_GROUP_ACT_CREATE || a.kind == FZN_GROUP_ACT_ADD || a.kind == FZN_GROUP_ACT_REMOVE
		    || a.kind == FZN_GROUP_ACT_LEAVE || (a.kind == FZN_GROUP_ACT_HOST_OUT && a.value == 1u))
			keyer = fzn_contact_device_key(&a.signer);
	}
	/* ONE NO LONGER LISTED -- a leaver's -- hands it to the first host listed. */
	if (!keyer || !fzn_group_host(held, keyer))
		keyer = held->n_hosts ? held->hosts[0].key : self;
	/* THE KEYER WAITING AS THE OTHERS DO, on a faults build told FZN_TUNE_GROUP_KEYER_WAITS:
	 * as a host after sec 2040 whose own KEYS act lost the epoch to a host of a build
	 * before it, which keys at once (sec 2076's test). */
	if ((memcmp(keyer, self, FZN_PUBKEY_LEN) == 0 && !FZN_TUNE("GROUP_KEYER_WAITS", 0u, 1u)) || !g->clock)
		return 1;
	return g->clock() >= head_made(g, held, newest) + fzn_node_groups_duty_wait(g, held, self);
}

fzn_group_log_err_t fzn_node_groups_tend(const fzn_node_groups_t *g,
                                         const uint8_t id[FZN_GROUP_ID_LEN], size_t *made)
{
	/* 7 MiB: allocated at the first call, not static (sec 1826). */
	static fzn_group_t *held_room;
	fzn_group_t *const held = group_room(&held_room);
	if (!held)
		return FZN_GROUP_LOG_ERR_BACKEND;
	static fzn_contact_device_t own;
	static const fzn_group_host_t *to[FZN_GROUP_KEYS_PER_ACT];
	uint8_t secret[FZN_GROUP_SECRET_LEN], commit[32];
	const uint8_t *self;
	fzn_group_log_err_t err;
	size_t n, i, round;
	uint32_t cur;

	if (!g || !id || !made || !g->agree || !g->aead || !g->agree_secret || !g->rng
	    || !g->signer)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	*made = 0;
	err = fzn_group_log_get(g->log.store, id, held);
	if (err != FZN_GROUP_LOG_OK)
		return err;
	if (!g->signer(g->signer_ctx, &own) || !fzn_group_is_member(held, own.owner))
		return FZN_GROUP_LOG_OK;
	self = fzn_contact_device_key(&own);
	/* TAKEN OUT OF THE GROUP, sec 2052: it may not name itself again, and has
	 * nothing more to do here until it is let back. */
	if (fzn_group_out_of(held, own.owner, self))
		return FZN_GROUP_LOG_OK;
	/* NAMED AMONG ITS HOSTS, and named again when its prekey rotated (sec
	 * 803), saying whether it still holds every epoch the log gave it; and when
	 * an ADD listed it for somebody else, whose device it is not (sec 2221). */
	{
		const fzn_group_host_t *me = fzn_group_host(held, self);
		uint64_t holds = 0u;

		int elsewhere = me && memcmp(me->owner, own.owner, FZN_PUBKEY_LEN) != 0;

		/* NAMED LATE, in the faults build alone: FZN_TUNE_GROUP_NAME_LATE seconds after it
		 * is first seen, so that a line can come from it before (sec 2221). */
		const uint64_t late = FZN_TUNE("GROUP_NAME_LATE", 0u, 3600u);
		if (elsewhere && late) {
			static uint64_t since;

			if (!since)
				since = g->clock();
			if (g->clock() < since + late)
				elsewhere = 0;
		}
		if (!me || elsewhere || rotated(g, held, me, &own)) {
			if (elsewhere)
				say_log(g, FZN_ENTRY_WARNING,
				        "group %02x%02x%02x%02x lists this device for %02x%02x%02x%02x, whose it is not: it names "
				        "itself for its own person, %02x%02x%02x%02x",
				        id[0], id[1], id[2], id[3], me->owner[0], me->owner[1], me->owner[2], me->owner[3], own.owner[0],
				        own.owner[1], own.owner[2], own.owner[3]);
			if (me)
				holds = holds_given(g, held, me) ? 1u : 0u;
			err = fzn_node_groups_act(g, FZN_GROUP_ACT_HOST, id, own.owner, 0u, holds, NULL);
			if (err != FZN_GROUP_LOG_OK)
				return err;
			(*made)++;
			if (fzn_group_log_get(g->log.store, id, held) != FZN_GROUP_LOG_OK)
				return FZN_GROUP_LOG_ERR_BACKEND;
		}
	}
	(void)take_secrets(g, held, self);
	{
		const fzn_group_host_t *me = fzn_group_host(held, self);

		if (me && says_again(g, held, me)) {
			err = fzn_node_groups_act(g, FZN_GROUP_ACT_HOST, id, own.owner, 0u, 0u, NULL);
			if (err != FZN_GROUP_LOG_OK)
				return err;
			(*made)++;
			if (fzn_group_log_get(g->log.store, id, held) != FZN_GROUP_LOG_OK)
				return FZN_GROUP_LOG_ERR_BACKEND;
		}
	}
	cur = held->epoch;
	/* NOTHING OWED, or this host's to key now (sec 2040). */
	{
		int owes = !fzn_group_commit(held, cur) || backfill_epoch(g, held) != 0;

		for (i = 0; !owes && secret_held(g, held, cur) && i < held->n_hosts; i++)
			owes = held->hosts[i].keyed_epoch != cur && !passed_by(g, held, &held->hosts[i]);
		if (!owes || !keys_now(g, held, self))
			return FZN_GROUP_LOG_OK;
	}
	/* THE CURRENT EPOCH: drawn here if nobody has, else sealed to whoever
	 * lacks it, when this host holds it. */
	if (!fzn_group_commit(held, cur)) {
		/* THOSE IT CAN BE SEALED TO, before one is drawn: a secret kept for an act never
		 * made is no epoch's. */
		for (i = 0, n = 0; i < held->n_hosts && n < FZN_GROUP_KEYS_PER_ACT; i++)
			if (!passed_by(g, held, &held->hosts[i]))
				to[n++] = &held->hosts[i];
		if (!n)
			return FZN_GROUP_LOG_OK;
		/* ONE DRAWN BEFORE, sec 2440, whose act lost a fork to one that keys nothing, a host's
		 * naming itself: kept apart, for what this host sealed under it. The new one went over
		 * it, and those lines opened for nobody. Not used again: who is in the epoch may be
		 * others now. */
		if (fzn_node_groups_secret(g, id, cur, secret) == FZN_GROUP_LOG_OK)
			forked_keep(g, id, cur, secret);
		if (!g->rng->fill(g->rng->ctx, secret, sizeof(secret))
		    || !fzn_group_epoch_commit(g->log.hash, id, cur, secret, commit)
		    || !secret_keep(g, id, cur, secret))
			return FZN_GROUP_LOG_ERR_BACKEND;
		err = seal_keys(g, held, cur, secret, commit, to, n);
		memset(secret, 0, sizeof(secret));
		if (err != FZN_GROUP_LOG_OK)
			return err;
		(*made)++;
		if (fzn_group_log_get(g->log.store, id, held) != FZN_GROUP_LOG_OK)
			return FZN_GROUP_LOG_ERR_BACKEND;
	}
	if (secret_of(g, held, cur, secret)) {
		for (i = 0, n = 0; i < held->n_hosts && n < FZN_GROUP_KEYS_PER_ACT; i++)
			if (held->hosts[i].keyed_epoch != cur && !passed_by(g, held, &held->hosts[i]))
				to[n++] = &held->hosts[i];
		err = n ? seal_keys(g, held, cur, secret, fzn_group_commit(held, cur), to, n)
		        : FZN_GROUP_LOG_OK;
		memset(secret, 0, sizeof(secret));
		if (err != FZN_GROUP_LOG_OK)
			return err;
		if (n) {
			(*made)++;
			if (fzn_group_log_get(g->log.store, id, held) != FZN_GROUP_LOG_OK)
				return FZN_GROUP_LOG_ERR_BACKEND;
		}
	}
	/* BACKFILL, newest first: the epoch before the oldest a host holds,
	 * to every host at that same point, while this host holds it -- one
	 * before the host joined only while the group backfills, one of its own,
	 * which a host named again may have lost (sec 803), always. */
	for (round = 0; round < BACKFILL_PER_TEND; round++) {
		uint32_t e = backfill_epoch(g, held);

		if (!e || !secret_of(g, held, e, secret))
			break;
		for (i = 0, n = 0; i < held->n_hosts && n < FZN_GROUP_KEYS_PER_ACT; i++)
			if (fzn_group_backfill_next(held, &held->hosts[i]) == e
			    && (held->backfill || e >= held->hosts[i].joined_epoch)
			    && !passed_by(g, held, &held->hosts[i]))
				to[n++] = &held->hosts[i];
		err = seal_keys(g, held, e, secret, fzn_group_commit(held, e), to, n);
		memset(secret, 0, sizeof(secret));
		if (err != FZN_GROUP_LOG_OK)
			return err;
		(*made)++;
		if (fzn_group_log_get(g->log.store, id, held) != FZN_GROUP_LOG_OK)
			return FZN_GROUP_LOG_ERR_BACKEND;
	}
	return FZN_GROUP_LOG_OK;
}

/* ---- the verbs ------------------------------------------------------------ */

static int is_word(const uint8_t *w, size_t len, const char *want)
{
	return len == strlen(want) && memcmp(w, want, len) == 0;
}

static size_t answer(char *reply, size_t cap, fzn_reply_t kind, const char *detail,
                     size_t detail_len)
{
	size_t len = 0;

	if (fzn_reply_compose((uint8_t *)reply, cap, &len, kind, (const uint8_t *)detail,
	                      detail_len) != FZN_COMPOSE_OK)
		return 0;
	return len;
}

static size_t say(char *reply, size_t cap, fzn_reply_t kind, const char *detail)
{
	return answer(reply, cap, kind, detail, detail ? strlen(detail) : 0u);
}

static size_t log_refusal(char *reply, size_t cap, fzn_group_log_err_t err)
{
	return say(reply, cap,
	           err == FZN_GROUP_LOG_ERR_DENIED   ? FZN_REPLY_DENIED
	           : err == FZN_GROUP_LOG_ERR_MALFORMED ? FZN_REPLY_MALFORMED
	                                              : FZN_REPLY_ERROR,
	           fzn_group_log_err_str(err));
}

static size_t contact_refusal(char *reply, size_t cap, fzn_contact_err_t err)
{
	return say(reply, cap, err == FZN_CONTACT_ERR_NAME ? FZN_REPLY_MALFORMED : FZN_REPLY_ERROR,
	           fzn_contact_err_str(err));
}

static void hex_of(const uint8_t *in, size_t n, char *out)
{
	size_t i;

	for (i = 0; i < n; i++) {
		fzn_hex_byte(in[i], out + 2u * i);
	}
}

/* `add group NAME`: a group made and named. */
static size_t make_group(const fzn_node_groups_t *g, const uint8_t *name, size_t name_len,
                         char *reply, size_t cap)
{
	uint8_t id[FZN_GROUP_ID_LEN];
	char plain[FZN_CONTACT_NAME_MAX];
	fzn_contact_err_t cerr;
	fzn_group_log_err_t err;

	/* THE NAME AS A TEXT VERB CARRIES IT, one escaped word, sec 2017. */
	if (!fzn_contact_name_word(name, name_len, plain, &name_len))
		return contact_refusal(reply, cap, FZN_CONTACT_ERR_NAME);
	name = (const uint8_t *)plain;
	cerr = fzn_node_group_find(g->log.store, (const char *)name, name_len, id);
	if (cerr == FZN_CONTACT_OK)
		return contact_refusal(reply, cap, FZN_CONTACT_ERR_TAKEN);
	if (cerr != FZN_CONTACT_ERR_ABSENT)
		return contact_refusal(reply, cap, cerr);
	/* ITS NAME CARRIED IN THE CREATE ACT, sec 837, so a member's host names
	 * it so too: version, then the name. A host before this one ignores a
	 * CREATE's payload, so the act is no different to it. */
	{
		uint8_t carried[1u + FZN_CONTACT_NAME_MAX];

		carried[0] = CREATE_NAME_VERSION;
		memcpy(carried + 1, name, name_len);
		err = act_with(g, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, carried, 1u + name_len, 0u,
		               id);
	}
	if (err != FZN_GROUP_LOG_OK)
		return log_refusal(reply, cap, err);
	cerr = fzn_node_group_rename(g->log.store, id, (const char *)name, name_len);
	if (cerr != FZN_CONTACT_OK)
		return contact_refusal(reply, cap, cerr);
	/* ITS ID SAID, sec 648: what a client keys on from the start. */
	{
		char id_hex[FZN_GROUP_ID_LEN * 2u + 1u];

		hex_of(id, FZN_GROUP_ID_LEN, id_hex);
		id_hex[FZN_GROUP_ID_LEN * 2u] = '\0';
		return say(reply, cap, FZN_REPLY_OK, id_hex);
	}
}

/* `set group GROUP name NAME`, sec 2142: an admin's act, so every member's
 * hosts name it so too -- each `NAME_2` and on where a group of theirs has
 * the name already. HERE a name another of this user's groups has is refused,
 * the person being there to choose another. */
static size_t set_group_name(const fzn_node_groups_t *g, const uint8_t *id, const uint8_t *name,
                             size_t name_len, char *reply, size_t cap)
{
	uint8_t carried[1u + FZN_CONTACT_NAME_MAX], other[FZN_GROUP_ID_LEN];
	char plain[FZN_CONTACT_NAME_MAX];
	fzn_contact_err_t cerr;
	fzn_group_log_err_t err;

	if (!name || !fzn_contact_name_word(name, name_len, plain, &name_len))
		return name ? contact_refusal(reply, cap, FZN_CONTACT_ERR_NAME)
		            : say(reply, cap, FZN_REPLY_MALFORMED, "set group GROUP name NAME");
	cerr = fzn_node_group_find(g->log.store, plain, name_len, other);
	if (cerr == FZN_CONTACT_OK && memcmp(other, id, FZN_GROUP_ID_LEN) != 0)
		return contact_refusal(reply, cap, FZN_CONTACT_ERR_TAKEN);
	if (cerr != FZN_CONTACT_OK && cerr != FZN_CONTACT_ERR_ABSENT)
		return contact_refusal(reply, cap, cerr);
	carried[0] = FZN_GROUP_NAME_VERSION;
	memcpy(carried + 1, plain, name_len);
	err = act_with(g, FZN_GROUP_ACT_SET, id, NULL, FZN_GROUP_SETTING_NAME, 0u, carried, 1u + name_len, 0u,
	               NULL);
	if (err != FZN_GROUP_LOG_OK && err != FZN_GROUP_LOG_ERR_MOOT)
		return log_refusal(reply, cap, err);
	cerr = fzn_node_group_rename(g->log.store, id, plain, name_len);
	return cerr == FZN_CONTACT_OK ? say(reply, cap, FZN_REPLY_OK, NULL) : contact_refusal(reply, cap, cerr);
}

fzn_group_log_err_t fzn_node_groups_picture(const fzn_node_groups_t *g, const uint8_t id[FZN_GROUP_ID_LEN],
                                            const uint8_t hash[FZN_GROUP_PICTURE_LEN])
{
	uint8_t carried[1u + FZN_GROUP_PICTURE_LEN];

	if (!id || !hash)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	carried[0] = FZN_GROUP_PICTURE_VERSION;
	memcpy(carried + 1, hash, FZN_GROUP_PICTURE_LEN);
	return act_with(g, FZN_GROUP_ACT_SET, id, NULL, FZN_GROUP_SETTING_PICTURE, 0u, carried, sizeof(carried), 0u, NULL);
}

/* `remove group NAME`: left, if this user is still in it, and forgotten
 * here -- its shares first, as sec 478 has it, then its name. THE LOG
 * STAYS while another host may hold it: the leave is an act of this
 * host's that the others learn by asking it, so it is served on, unnamed
 * and out of `list group`. A group that never had another member -- its
 * epoch still the first -- goes whole. ONE OTHERS WERE IN, though nobody
 * else is now, is left like any other, sec 1096: a member who left keeps
 * its copy to serve its own leave, and in that copy this user is still in
 * the group, so a delete that wrote nothing was undone by the next round.
 * The last admin of a group others are in may not leave, and so may not
 * forget it either: another admin is made first. */
static size_t forget_group(const fzn_node_groups_t *g, const uint8_t *id, char *reply,
                           size_t cap)
{
	/* 7 MiB: allocated at the first call, not static (sec 1826). */
	static fzn_group_t *held_room;
	fzn_group_t *const held = group_room(&held_room);
	if (!held)
		return say(reply, cap, FZN_REPLY_ERROR, "no memory for the group");
	static fzn_contact_device_t self;
	uint8_t subject[FZN_PUBKEY_LEN], in[FZN_GROUP_ID_LEN + 4u];
	fzn_group_log_err_t err;
	uint32_t s;
	size_t i;
	int alone;

	err = fzn_group_log_get(g->log.store, id, held);
	if (err != FZN_GROUP_LOG_OK)
		return log_refusal(reply, cap, err);
	if (!g->signer(g->signer_ctx, &self))
		return say(reply, cap, FZN_REPLY_ERROR, "this host cannot act for its user");
	alone = held->epoch <= 1u
	        && (held->n_members == 0u
	            || (held->n_members == 1u && fzn_group_is_member(held, self.owner)));
	if (!alone && fzn_group_is_member(held, self.owner)) {
		err = fzn_node_groups_act(g, FZN_GROUP_ACT_LEAVE, id, self.owner, 0u, 0u, NULL);
		/* THE LAST ADMIN'S LEAVE, refused by the log's own judgement: said
		 * with the two ways out, as fuzzypickles found the bare refusal
		 * left a person with none (sec 688). */
		if (err == FZN_GROUP_LOG_ERR_DENIED && fzn_group_is_admin(held, self.owner)
		    && held->n_admins == 1u)
			return say(reply, cap, FZN_REPLY_DENIED,
			           "the last admin may not leave while others are in the group: make "
			           "another member an admin, or remove the others, first");
		if (err != FZN_GROUP_LOG_OK)
			return log_refusal(reply, cap, err);
	}
	if (g->forget && !g->forget(g->forget_ctx, id))
		return say(reply, cap, FZN_REPLY_ERROR, "the group's shares would not all go, so it stays");
	if (!g->log.store->remove)
		return say(reply, cap, FZN_REPLY_ERROR, "this store cannot forget");
	(void)g->log.store->remove(g->log.store->ctx, FZN_PERSIST_GROUP_LABEL, id);
	for (i = 0; i < held->n_hosts; i++)
		fzn_group_lines_water_forget(g->lines, id, held->hosts[i].key);
	if (!alone)
		return say(reply, cap, FZN_REPLY_OK, NULL);
	(void)g->log.store->remove(g->log.store->ctx, FZN_PERSIST_GROUP, id);
	for (s = 0; s < held->seq; s++) {
		memcpy(in, id, FZN_GROUP_ID_LEN);
		in[FZN_GROUP_ID_LEN] = (uint8_t)(s >> 24);
		in[FZN_GROUP_ID_LEN + 1u] = (uint8_t)(s >> 16);
		in[FZN_GROUP_ID_LEN + 2u] = (uint8_t)(s >> 8);
		in[FZN_GROUP_ID_LEN + 3u] = (uint8_t)s;
		if (g->log.hash->hash(g->log.hash->ctx, subject, FZN_PUBKEY_LEN, in, sizeof(in)))
			(void)g->log.store->remove(g->log.store->ctx, FZN_PERSIST_GROUP_ACT, subject);
	}
	return say(reply, cap, FZN_REPLY_OK, NULL);
}

/* THE GROUPS THIS USER IS IN, their ids into *IDS (good until the next
 * call), how many into *COUNT: one left is kept to serve its leave, and is
 * no longer this user's to list. 0 when they did not read. sec 1170 for the
 * binary listing that shares it. */
static fzn_group_held_t mine_all;
static fzn_group_t *mine_held_room;
static fzn_contact_device_t mine_self;
static int mine_have_self;

static int groups_mine(const fzn_node_groups_t *g, uint8_t (**ids_out)[FZN_GROUP_ID_LEN], size_t *count)
{
	uint8_t (*ids)[FZN_GROUP_ID_LEN];
	size_t i, kept;
	fzn_group_t *const mine_held = group_room(&mine_held_room);

	if (!mine_held || fzn_group_log_held(g->log.store, &mine_all) != FZN_GROUP_LOG_OK)
		return 0;
	ids = mine_all.ids;
	mine_have_self = g->signer && g->signer(g->signer_ctx, &mine_self);
	for (i = 0, kept = 0; i < mine_all.n; i++)
		if (fzn_group_log_get(g->log.store, ids[i], mine_held) == FZN_GROUP_LOG_OK
		    && (!mine_have_self || fzn_group_is_member(mine_held, mine_self.owner)))
			memmove(ids[kept++], ids[i], FZN_GROUP_ID_LEN);
	*ids_out = ids;
	*count = kept;
	return 1;
}

/* ONE GROUP AS A LISTING SAYS IT, into *OUT: its name here or its id's first
 * eight bytes in hex, its members, whether this user may change it (sec
 * 927), and how many of its lines are held. 0 when it did not read. */
static int group_facts(const fzn_node_groups_t *g, const uint8_t id[FZN_GROUP_ID_LEN],
                       fzn_node_group_row_t *out)
{
	fzn_group_line_head_t line_head;
	size_t h;
	fzn_group_t *const mine_held = group_room(&mine_held_room);

	memset(out, 0, sizeof(*out));
	if (!mine_held || fzn_group_log_get(g->log.store, id, mine_held) != FZN_GROUP_LOG_OK)
		return 0;
	out->id = id;
	if (fzn_node_group_name(g->log.store, id, out->name, &out->name_len) != FZN_CONTACT_OK) {
		hex_of(id, 8u, out->name);
		out->name_len = 16u;
	}
	out->name[out->name_len] = '\0';
	out->members = mine_held->n_members;
	out->admin = mine_have_self && fzn_group_is_admin(mine_held, mine_self.owner);
	for (h = 0; g->lines && h < mine_held->n_hosts; h++)
		if (fzn_group_lines_head(g->lines, id, mine_held->hosts[h].key, &line_head) == FZN_GROUP_LINES_OK)
			out->lines += line_head.have;
	return 1;
}

int fzn_node_groups_members_each(const fzn_node_groups_t *g, const uint8_t id[FZN_GROUP_ID_LEN],
                                 void (*each)(void *ctx, const fzn_node_group_member_t *member),
                                 void *ctx)
{
	/* 7 MiB: allocated at the first call, not static (sec 1826). */
	static fzn_group_t *held_room;
	fzn_group_t *const held = group_room(&held_room);
	if (!held)
		return 0;
	size_t i;

	if (!g || !id || !each || fzn_group_log_get(g->log.store, id, held) != FZN_GROUP_LOG_OK)
		return 0;
	for (i = 0; i < held->n_members; i++) {
		fzn_node_group_member_t m;
		fzn_contact_t c;

		memset(&m, 0, sizeof(m));
		m.key = held->members[i];
		m.admin = fzn_group_is_admin(held, held->members[i]);
		/* ITS NAME AS `get group NAME member` GIVES IT, where it is a
		 * contact; the key itself always, which the text listing drops. */
		if (fzn_contact_get(g->log.store, held->members[i], &c) == FZN_CONTACT_OK
		    && c.name_len <= FZN_CONTACT_NAME_MAX) {
			memcpy(m.name, c.name, c.name_len);
			m.name_len = c.name_len;
		}
		each(ctx, &m);
	}
	return 1;
}

int fzn_node_groups_each(const fzn_node_groups_t *g, void (*each)(void *ctx, const fzn_node_group_row_t *row),
                         void *ctx)
{
	uint8_t (*ids)[FZN_GROUP_ID_LEN];
	fzn_node_group_row_t row;
	size_t count, i;

	if (!g || !each || !groups_mine(g, &ids, &count))
		return 0;
	for (i = 0; i < count; i++)
		if (group_facts(g, ids[i], &row))
			each(ctx, &row);
	return 1;
}

/* `list group [FROM]`: `ok TOTAL FROM NAME,COUNT ...`, a page at a time, a
 * group this host has not named by its id's first 8 bytes in hex. */
static size_t list_groups(const fzn_node_groups_t *g, const uint8_t *rest, size_t rest_len,
                          char *reply, size_t cap)
{
	uint8_t (*ids)[FZN_GROUP_ID_LEN];
	static char detail[FZN_REPLY_MAX];
	size_t limit = fzn_reply_ok_room(cap);
	size_t count = 0, from = 0, used, i;
	const uint8_t *w;
	size_t w_len;
	int n;

	if (fzn_next_word(&rest, &rest_len, &w, &w_len))
		for (i = 0; i < w_len; i++) {
			if (w[i] < '0' || w[i] > '9' || from > 100000000u)
				return say(reply, cap, FZN_REPLY_MALFORMED, "not an index");
			from = (from * 10u) + (size_t)(w[i] - '0');
		}
	if (!groups_mine(g, &ids, &count))
		return say(reply, cap, FZN_REPLY_ERROR, "the groups did not read");
	if (from > count)
		return say(reply, cap, FZN_REPLY_MALFORMED, "past the last group");
	n = snprintf(detail, sizeof(detail), "%zu %zu", count, from);
	if (n < 0 || (size_t)n >= limit)
		return 0;
	used = (size_t)n;
	for (i = from; i < count; i++) {
		char item[FZN_CONTACT_NAME_WORD_MAX + 16u + 65u + 2u + 21u];
		char word[FZN_CONTACT_NAME_WORD_MAX + 1u];
		char id_hex[FZN_GROUP_ID_LEN * 2u + 1u];
		fzn_node_group_row_t row;
		int k;

		if (!group_facts(g, ids[i], &row))
			continue;
		/* ITS ID LAST, sec 647: what a client keys on, a name being this
		 * host's alone. */
		hex_of(ids[i], FZN_GROUP_ID_LEN, id_hex);
		id_hex[FZN_GROUP_ID_LEN * 2u] = '\0';
		/* ITS NAME AS ONE WORD, escaped, sec 2017: a space or a comma in it
		 * would read as the next row or field. */
		if (!fzn_contact_name_escape(row.name, strlen(row.name), word, sizeof(word)))
			continue;
		k = snprintf(item, sizeof(item), " %s,%zu,%s,%d,%lu", word, row.members, id_hex, row.admin ? 1 : 0,
		             (unsigned long)row.lines);
		if (k < 0 || limit - used < (size_t)k)
			break;
		memcpy(detail + used, item, (size_t)k);
		used += (size_t)k;
	}
	return answer(reply, cap, FZN_REPLY_OK, detail, used);
}

/* `get group NAME`: `ok COUNT MEMBER ...`, by contact name -- a member this
 * host has no contact for by its root's hex, and an admin marked `*`. */
uint64_t fzn_node_group_floor_ms(uint64_t joined_at_s)
{
	/* THE END OF THE SECOND IT JOINED, sec 656: an act's time is whole
	 * seconds, and a record written earlier in that second came before the
	 * joining. Withheld rather than handed over, sec 22's asymmetry: a
	 * share made again catches up, and a note handed over is not recalled.
	 * A time past any record's is the floor that admits none. */
	if (joined_at_s >= UINT64_MAX / 1000u - 1u)
		return UINT64_MAX;
	return (joined_at_s + 1u) * 1000u;
}

uint64_t fzn_node_group_joined_ms(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash,
                                  const uint8_t id[FZN_GROUP_ID_LEN], const fzn_group_t *g,
                                  const uint8_t *member)
{
	static uint8_t act[FZN_GROUP_ACT_MAX];
	static fzn_group_act_t a;
	fzn_group_log_ops_t log;
	uint64_t at = 0;
	uint32_t s;
	size_t len = 0;
	int seen = 0;

	memset(&log, 0, sizeof(log));
	log.store = store;
	log.hash = hash;
	for (s = 0; s < g->seq; s++)
		if (fzn_group_log_act(&log, id, s, act, sizeof(act), &len) == FZN_GROUP_LOG_OK
		    && fzn_group_act_decode(act, len, &a) == FZN_GROUP_ACT_OK
		    && ((a.kind == FZN_GROUP_ACT_ADD && memcmp(a.subject, member, FZN_PUBKEY_LEN) == 0)
		        || (a.kind == FZN_GROUP_ACT_CREATE
		            && memcmp(a.signer.owner, member, FZN_PUBKEY_LEN) == 0))) {
			at = a.at;
			seen = 1;
		}
	return seen ? fzn_node_group_floor_ms(at) : UINT64_MAX;
}

/* `get group NAME backfill`: `ok 0` or `ok 1`, sec 905: whether a later member
 * reads what came before it. */
static size_t get_group_backfill(const fzn_node_groups_t *g, const uint8_t *id, char *reply,
                                 size_t cap)
{
	/* 7 MiB: allocated at the first call, not static (sec 1826). */
	static fzn_group_t *held_room;
	fzn_group_t *const held = group_room(&held_room);
	if (!held)
		return say(reply, cap, FZN_REPLY_ERROR, "no memory for the group");

	if (fzn_group_log_get(g->log.store, id, held) != FZN_GROUP_LOG_OK)
		return say(reply, cap, FZN_REPLY_ERROR, "the group did not read");
	return say(reply, cap, FZN_REPLY_OK, held->backfill ? "1" : "0");
}

/* `get group NAME water [FROM]`, sec 911: a page of the group's other hosts,
 * each with what it last said it holds of this host's lines. By host and not
 * by member, since a member's lines reach its hosts one by one; a member is
 * as far as the furthest of them, which is the reader's to say. */
static size_t get_group_water(const fzn_node_groups_t *g, const uint8_t *id, const uint8_t *word,
                              size_t word_len, char *reply, size_t cap)
{
	/* 7 MiB: allocated at the first call, not static (sec 1826). */
	static fzn_group_t *held_room;
	fzn_group_t *const held = group_room(&held_room);
	if (!held)
		return say(reply, cap, FZN_REPLY_ERROR, "no memory for the group");
	static fzn_contact_device_t self;
	static char detail[FZN_REPLY_MAX];
	const uint8_t *mine;
	fzn_group_line_head_t head;
	size_t limit = fzn_reply_ok_room(cap), from = 0, used, i, total = 0, at = 0;
	int n;

	for (i = 0; word && i < word_len; i++) {
		if (word[i] < '0' || word[i] > '9' || from > 100000000u)
			return say(reply, cap, FZN_REPLY_MALFORMED, "not an index");
		from = (from * 10u) + (size_t)(word[i] - '0');
	}
	if (!g->lines || !g->signer || !g->signer(g->signer_ctx, &self))
		return say(reply, cap, FZN_REPLY_ERROR, "this host keeps no lines");
	if (fzn_group_log_get(g->log.store, id, held) != FZN_GROUP_LOG_OK)
		return say(reply, cap, FZN_REPLY_ERROR, "the group did not read");
	mine = fzn_contact_device_key(&self);
	if (fzn_group_lines_head(g->lines, id, mine, &head) != FZN_GROUP_LINES_OK)
		return say(reply, cap, FZN_REPLY_ERROR, "the lines did not read");
	for (i = 0; i < held->n_hosts; i++)
		total += memcmp(held->hosts[i].key, mine, FZN_PUBKEY_LEN) != 0;
	if (from > total)
		return say(reply, cap, FZN_REPLY_MALFORMED, "past the last host");
	n = snprintf(detail, sizeof(detail), "%zu %zu %lu", total, from, (unsigned long)head.have);
	if (n < 0 || (size_t)n >= limit)
		return 0;
	used = (size_t)n;
	for (i = 0; i < held->n_hosts; i++) {
		fzn_contact_t c;
		fzn_group_line_water_t water;
		char who[FZN_PUBKEY_LEN * 2u + 1u], host[FZN_PUBKEY_LEN * 2u + 1u];
		char item[FZN_CONTACT_NAME_MAX + (FZN_PUBKEY_LEN * 4u) + 48u];
		const char *name = who;
		int k;

		if (memcmp(held->hosts[i].key, mine, FZN_PUBKEY_LEN) == 0 || at++ < from)
			continue;
		hex_of(held->hosts[i].owner, FZN_PUBKEY_LEN, who);
		who[FZN_PUBKEY_LEN * 2u] = '\0';
		hex_of(held->hosts[i].key, FZN_PUBKEY_LEN, host);
		host[FZN_PUBKEY_LEN * 2u] = '\0';
		if (fzn_contact_get(g->log.store, held->hosts[i].owner, &c) == FZN_CONTACT_OK)
			name = c.name;
		if (fzn_group_lines_water(g->lines, id, held->hosts[i].key, &water) == FZN_GROUP_LINES_OK)
			k = snprintf(item, sizeof(item), " %s,%s,%lu,%llu", name, host,
			             (unsigned long)water.have, (unsigned long long)water.at);
		else
			k = snprintf(item, sizeof(item), " %s,%s,-,-", name, host);
		if (k < 0 || limit - used < (size_t)k)
			break;
		memcpy(detail + used, item, (size_t)k);
		used += (size_t)k;
	}
	return answer(reply, cap, FZN_REPLY_OK, detail, used);
}

/* `get group NAME host [FROM]`, sec 2052: `ok TOTAL FROM ROW ...`, a page of
 * every host the group names -- listed, then taken out -- each
 * `MEMBER,HOST,KEYED,STATE`: its member by this user's contact name, else
 * their key in hex; its key; the newest epoch sealed to it, 0 for none; and
 * `in`, `taken-out` (listed still, though its own person took it out, by this
 * host's judgement), `unsealable` (sec 2221: nothing can be sealed to the key it
 * named, so it reads nothing until it names another) or `out` (the log took it out). */
static size_t get_group_hosts(const fzn_node_groups_t *g, const uint8_t *id, const uint8_t *word,
                              size_t word_len, char *reply, size_t cap)
{
	/* 7 MiB: allocated at the first call, not static (sec 1826). */
	static fzn_group_t *held_room;
	fzn_group_t *const held = group_room(&held_room);
	if (!held)
		return say(reply, cap, FZN_REPLY_ERROR, "no memory for the group");
	static char detail[FZN_REPLY_MAX];
	size_t limit = fzn_reply_ok_room(cap), from = 0, used, i, total;
	int n;

	for (i = 0; word && i < word_len; i++) {
		if (word[i] < '0' || word[i] > '9' || from > 100000000u)
			return say(reply, cap, FZN_REPLY_MALFORMED, "not an index");
		from = (from * 10u) + (size_t)(word[i] - '0');
	}
	if (fzn_group_log_get(g->log.store, id, held) != FZN_GROUP_LOG_OK)
		return say(reply, cap, FZN_REPLY_ERROR, "the group did not read");
	total = held->n_hosts + held->n_outs;
	if (from > total)
		return say(reply, cap, FZN_REPLY_MALFORMED, "past the last host");
	n = snprintf(detail, sizeof(detail), "%zu %zu", total, from);
	if (n < 0 || (size_t)n >= limit)
		return 0;
	used = (size_t)n;
	for (i = from; i < total; i++) {
		const int listed = i < held->n_hosts;
		const uint8_t *owner = listed ? held->hosts[i].owner : held->outs[i - held->n_hosts].owner;
		const uint8_t *key = listed ? held->hosts[i].key : held->outs[i - held->n_hosts].key;
		fzn_contact_t c;
		char who[FZN_CONTACT_NAME_WORD_MAX + 1u], host[FZN_PUBKEY_LEN * 2u + 1u];
		char item[sizeof(who) + sizeof(host) + 32u];
		int k;

		if (fzn_contact_get(g->log.store, owner, &c) != FZN_CONTACT_OK
		    || !fzn_contact_name_escape(c.name, c.name_len, who, sizeof(who))) {
			hex_of(owner, FZN_PUBKEY_LEN, who);
			who[FZN_PUBKEY_LEN * 2u] = '\0';
		}
		hex_of(key, FZN_PUBKEY_LEN, host);
		host[FZN_PUBKEY_LEN * 2u] = '\0';
		k = snprintf(item, sizeof(item), " %s,%s,%lu,%s", who, host,
		             listed ? (unsigned long)held->hosts[i].keyed_epoch : 0ul,
		             !listed                                   ? "out"
		             : sealed_nothing(g, held, &held->hosts[i]) ? "taken-out"
		             : !sealable(g, held, &held->hosts[i])      ? "unsealable"
		                                                        : "in");
		if (k < 0 || limit - used < (size_t)k)
			break;
		memcpy(detail + used, item, (size_t)k);
		used += (size_t)k;
	}
	return answer(reply, cap, FZN_REPLY_OK, detail, used);
}

/* `set group NAME host HOST out|in`, sec 2052: the host whose key is HOST, in
 * 64 hex, taken out of the group in one act -- unlisted, a new epoch begun
 * without it -- or let back. An admin's, or its own member's. */
static size_t set_group_host(const fzn_node_groups_t *g, const uint8_t *id, const uint8_t *host, size_t host_len,
                             const uint8_t *how, size_t how_len, char *reply, size_t cap)
{
	uint8_t key[FZN_PUBKEY_LEN];
	fzn_group_log_err_t err;
	size_t i;
	int out;

	if (!host || host_len != 2u * FZN_PUBKEY_LEN || !how || (!is_word(how, how_len, "out") && !is_word(how, how_len, "in")))
		return say(reply, cap, FZN_REPLY_MALFORMED, "set group GROUP host HOST out|in, HOST its key in 64 hex");
	for (i = 0; i < FZN_PUBKEY_LEN; i++) {
		int hi = hex_digit(host[2u * i]), lo = hex_digit(host[2u * i + 1u]);

		if (hi < 0 || lo < 0)
			return say(reply, cap, FZN_REPLY_MALFORMED, "a host's key is 64 hex");
		key[i] = (uint8_t)(hi * 16 + lo);
	}
	out = is_word(how, how_len, "out");
	err = fzn_node_groups_act(g, FZN_GROUP_ACT_HOST_OUT, id, key, 0u, out ? 1u : 0u, NULL);
	if (err == FZN_GROUP_LOG_ERR_MOOT)
		return say(reply, cap, FZN_REPLY_ERROR, out ? "the group lists no such host" : "no such host was taken out of the group");
	if (err == FZN_GROUP_LOG_ERR_DENIED)
		return say(reply, cap, FZN_REPLY_DENIED, "only an admin of the group, or the host's own person, may take a host out or let it back");
	return err == FZN_GROUP_LOG_OK ? say(reply, cap, FZN_REPLY_OK, NULL) : log_refusal(reply, cap, err);
}

static size_t get_group(const fzn_node_groups_t *g, const uint8_t *id, char *reply, size_t cap)
{
	/* 7 MiB: allocated at the first call, not static (sec 1826). */
	static fzn_group_t *held_room;
	fzn_group_t *const held = group_room(&held_room);
	if (!held)
		return say(reply, cap, FZN_REPLY_ERROR, "no memory for the group");
	static char detail[FZN_REPLY_MAX];
	size_t limit = fzn_reply_ok_room(cap), used, i;
	int n;

	if (fzn_group_log_get(g->log.store, id, held) != FZN_GROUP_LOG_OK)
		return say(reply, cap, FZN_REPLY_ERROR, "the group did not read");
	n = snprintf(detail, sizeof(detail), "%zu", held->n_members);
	if (n < 0 || (size_t)n >= limit)
		return 0;
	used = (size_t)n;
	for (i = 0; i < held->n_members; i++) {
		fzn_contact_t c;
		char who[1u + FZN_CONTACT_NAME_WORD_MAX + 1u];
		size_t who_len = 0;

		if (fzn_group_is_admin(held, held->members[i]))
			who[who_len++] = '*';
		/* A CONTACT'S NAME AS ONE WORD, escaped, sec 2017. */
		if (fzn_contact_get(g->log.store, held->members[i], &c) == FZN_CONTACT_OK) {
			who_len += fzn_contact_name_escape(c.name, c.name_len, who + who_len, sizeof(who) - who_len);
		} else {
			hex_of(held->members[i], FZN_PUBKEY_LEN, who + who_len);
			who_len += FZN_PUBKEY_LEN * 2u;
		}
		if (limit - used < 1u + who_len)
			break;
		detail[used++] = ' ';
		memcpy(detail + used, who, who_len);
		used += who_len;
	}
	return answer(reply, cap, FZN_REPLY_OK, detail, used);
}

/* `get group NAME member [FROM]`, sec 927: `ok TOTAL FROM MEMBER ...`, paged, as a
 * group's roster outgrows one reply and `get group` stops where the reply fills. */
static size_t get_group_members(const fzn_node_groups_t *g, const uint8_t *id, const uint8_t *word,
                                size_t word_len, char *reply, size_t cap)
{
	/* 7 MiB: allocated at the first call, not static (sec 1826). */
	static fzn_group_t *held_room;
	fzn_group_t *const held = group_room(&held_room);
	if (!held)
		return say(reply, cap, FZN_REPLY_ERROR, "no memory for the group");
	static char detail[FZN_REPLY_MAX];
	size_t limit = fzn_reply_ok_room(cap), used, i, from = 0;
	int n;

	for (i = 0; word && i < word_len; i++) {
		if (word[i] < '0' || word[i] > '9' || from > 100000000u)
			return say(reply, cap, FZN_REPLY_MALFORMED, "not an index");
		from = (from * 10u) + (size_t)(word[i] - '0');
	}
	if (fzn_group_log_get(g->log.store, id, held) != FZN_GROUP_LOG_OK)
		return say(reply, cap, FZN_REPLY_ERROR, "the group did not read");
	if (from > held->n_members)
		return say(reply, cap, FZN_REPLY_MALFORMED, "past the last member");
	n = snprintf(detail, sizeof(detail), "%zu %zu", held->n_members, from);
	if (n < 0 || (size_t)n >= limit)
		return 0;
	used = (size_t)n;
	for (i = from; i < held->n_members; i++) {
		fzn_contact_t c;
		char who[1u + FZN_CONTACT_NAME_WORD_MAX + 1u];
		size_t who_len = 0;

		if (fzn_group_is_admin(held, held->members[i]))
			who[who_len++] = '*';
		/* A CONTACT'S NAME AS ONE WORD, escaped, sec 2017. */
		if (fzn_contact_get(g->log.store, held->members[i], &c) == FZN_CONTACT_OK) {
			who_len += fzn_contact_name_escape(c.name, c.name_len, who + who_len, sizeof(who) - who_len);
		} else {
			hex_of(held->members[i], FZN_PUBKEY_LEN, who + who_len);
			who_len += FZN_PUBKEY_LEN * 2u;
		}
		if (limit - used < 1u + who_len)
			break;
		detail[used++] = ' ';
		memcpy(detail + used, who, who_len);
		used += who_len;
	}
	return answer(reply, cap, FZN_REPLY_OK, detail, used);
}

size_t fzn_node_groups_local(const fzn_node_groups_t *g, const fzn_request_t *request,
                             char *reply, size_t cap)
{
	const uint8_t *rest, *subject, *name = NULL, *other = NULL, *value = NULL;
	size_t rest_len, subject_len, name_len = 0, other_len = 0, value_len = 0;
	uint8_t id[FZN_GROUP_ID_LEN];
	fzn_contact_t contact;
	fzn_contact_err_t cerr;
	fzn_group_log_err_t err;
	uint8_t kind;
	int add;

	if (!g || !request || !request->arg)
		return 0;
	rest = request->arg;
	rest_len = request->arg_len;
	if (!fzn_next_word(&rest, &rest_len, &subject, &subject_len))
		return 0;
	add = request->parsed == FZN_VERB_ADD;
	if (is_word(subject, subject_len, "group")) {
		if (request->parsed == FZN_VERB_LIST)
			return list_groups(g, rest, rest_len, reply, cap);
		if (request->parsed != FZN_VERB_ADD && request->parsed != FZN_VERB_REMOVE
		    && request->parsed != FZN_VERB_GET && request->parsed != FZN_VERB_SET)
			return 0;
	} else if (is_word(subject, subject_len, "epoch")) {
		if (request->parsed != FZN_VERB_GET)
			return 0;
	} else if (is_word(subject, subject_len, "member") || is_word(subject, subject_len, "admin")) {
		if (request->parsed != FZN_VERB_ADD && request->parsed != FZN_VERB_REMOVE)
			return 0;
	} else {
		return 0;
	}
	(void)fzn_next_word(&rest, &rest_len, &name, &name_len);
	(void)fzn_next_word(&rest, &rest_len, &other, &other_len);
	(void)fzn_next_word(&rest, &rest_len, &value, &value_len);
	if (!name)
		return say(reply, cap, FZN_REPLY_MALFORMED, "name the group");
	/* A WORD MORE IS REFUSED, not passed over: `add group book club` made
	 * the group `book` (sec 2017); a space in a name is written %20. */
	if (is_word(subject, subject_len, "group") && add)
		return other ? say(reply, cap, FZN_REPLY_MALFORMED,
		                   "add group NAME, one word: a space in a name is written %20")
		             : make_group(g, name, name_len, reply, cap);
	cerr = fzn_node_group_find(g->log.store, (const char *)name, name_len, id);
	if (cerr != FZN_CONTACT_OK)
		return contact_refusal(reply, cap, cerr);
	/* `get epoch GROUP`: `ok EPOCH held` or `ok EPOCH none` -- whether this
	 * host holds the current epoch's secret, never the secret. */
	if (is_word(subject, subject_len, "epoch")) {
		/* 7 MiB: allocated at the first call, not static (sec 1826). */
		static fzn_group_t *held_room;
		fzn_group_t *const held = group_room(&held_room);
		if (!held)
			return say(reply, cap, FZN_REPLY_ERROR, "no memory for the group");
		char detail[32];
		int k;

		if (fzn_group_log_get(g->log.store, id, held) != FZN_GROUP_LOG_OK)
			return say(reply, cap, FZN_REPLY_ERROR, "the group did not read");
		k = snprintf(detail, sizeof(detail), "%lu %s", (unsigned long)held->epoch,
		             g->log.hash && secret_held(g, held, held->epoch) ? "held" : "none");
		return answer(reply, cap, FZN_REPLY_OK, detail, k > 0 ? (size_t)k : 0u);
	}
	if (is_word(subject, subject_len, "group")) {
		if (request->parsed == FZN_VERB_GET) {
			if (other && is_word(other, other_len, "water"))
				return get_group_water(g, id, value, value_len, reply, cap);
			if (other && is_word(other, other_len, "member"))
				return get_group_members(g, id, value, value_len, reply, cap);
			if (other && is_word(other, other_len, "host"))
				return get_group_hosts(g, id, value, value_len, reply, cap);
			/* `get group NAME id`, sec 2046: a group this user was taken out
			 * of keeps its name here, and `list group` no longer names its
			 * id. */
			if (other && is_word(other, other_len, "id")) {
				char hex[2u * FZN_GROUP_ID_LEN + 1u];

				hex_of(id, FZN_GROUP_ID_LEN, hex);
				return answer(reply, cap, FZN_REPLY_OK, hex, 2u * FZN_GROUP_ID_LEN);
			}
			return other && is_word(other, other_len, "backfill")
			               ? get_group_backfill(g, id, reply, cap)
			               : get_group(g, id, reply, cap);
		}
		if (request->parsed == FZN_VERB_REMOVE)
			return forget_group(g, id, reply, cap);
		/* `set group GROUP host HOST out|in`, sec 2052. */
		if (other && is_word(other, other_len, "host")) {
			const uint8_t *how = NULL;
			size_t how_len = 0;

			(void)fzn_next_word(&rest, &rest_len, &how, &how_len);
			return set_group_host(g, id, value, value_len, how, how_len, reply, cap);
		}
		/* `set group GROUP name NAME`, sec 2142. */
		if (other && is_word(other, other_len, "name"))
			return set_group_name(g, id, value, value_len, reply, cap);
		/* `set group GROUP backfill 0|1`. */
		if (!other || !is_word(other, other_len, "backfill") || !value || value_len != 1u
		    || (value[0] != '0' && value[0] != '1'))
			return say(reply, cap, FZN_REPLY_MALFORMED, "set group GROUP backfill 0|1");
		err = fzn_node_groups_act(g, FZN_GROUP_ACT_SET, id, NULL, FZN_GROUP_SETTING_BACKFILL,
		                          (uint64_t)(value[0] - '0'), NULL);
		return err == FZN_GROUP_LOG_OK ? say(reply, cap, FZN_REPLY_OK, NULL)
		                               : log_refusal(reply, cap, err);
	}
	if (!other)
		return say(reply, cap, FZN_REPLY_MALFORMED, "name the contact");
	cerr = fzn_contact_find(g->log.store, (const char *)other, other_len, &contact);
	/* A MEMBER WHO IS NO CONTACT, BY THE KEY THE ROSTER GIVES, sec 1985: taken
	 * out, or made an admin or no more, as a contact is. By name alone, the one
	 * who made the group could not take out somebody another admin had added. A
	 * key is not enough to add somebody: that is a contact's. */
	if (cerr != FZN_CONTACT_OK && other_len == 2u * FZN_PUBKEY_LEN
	    && !(is_word(subject, subject_len, "member") && add)) {
		/* 7 MiB: allocated at the first call, not static (sec 1826). */
		static fzn_group_t *keyed_room;
		fzn_group_t *const keyed = group_room(&keyed_room);
		size_t k;
		int hi, lo;

		memset(&contact, 0, sizeof(contact));
		for (k = 0; k < FZN_PUBKEY_LEN; k++) {
			hi = hex_digit(other[2u * k]);
			lo = hex_digit(other[2u * k + 1u]);
			if (hi < 0 || lo < 0)
				break;
			contact.key[k] = (uint8_t)(hi * 16 + lo);
		}
		if (k == FZN_PUBKEY_LEN) {
			if (!keyed || fzn_group_log_get(g->log.store, id, keyed) != FZN_GROUP_LOG_OK)
				return say(reply, cap, FZN_REPLY_ERROR, "the group did not read");
			if (!fzn_group_is_member(keyed, contact.key))
				return say(reply, cap, FZN_REPLY_ERROR, "no member of the group has that key");
			cerr = FZN_CONTACT_OK;
		}
	}
	if (cerr != FZN_CONTACT_OK)
		return contact_refusal(reply, cap, cerr);
	if (is_word(subject, subject_len, "member"))
		kind = add ? FZN_GROUP_ACT_ADD : FZN_GROUP_ACT_REMOVE;
	else
		kind = add ? FZN_GROUP_ACT_ADMIN_ADD : FZN_GROUP_ACT_ADMIN_REMOVE;
	err = fzn_node_groups_act(g, kind, id, contact.key, 0u, 0u, NULL);
	if (err != FZN_GROUP_LOG_OK)
		return log_refusal(reply, cap, err);
	/* AN ADMIN'S CHANGE IS A PROPOSAL, carried by a majority of the admins
	 * (sec 627): said so while it waits, sec 1012 -- a bare ok read as done,
	 * and fuzzypickles' remove admin left the admin standing with nothing
	 * saying why. `ok proposed APPROVALS NEEDED`; another admin approves by
	 * asking the same. */
	if (kind == FZN_GROUP_ACT_ADMIN_ADD || kind == FZN_GROUP_ACT_ADMIN_REMOVE) {
		/* 7 MiB: allocated at the first call, not static (sec 1826). */
		static fzn_group_t *held_room;
		fzn_group_t *const held = group_room(&held_room);
		if (!held)
			return say(reply, cap, FZN_REPLY_ERROR, "no memory for the group");
		size_t k, approvals = 0;
		char detail[48];
		int n;

		if (fzn_group_log_get(g->log.store, id, held) == FZN_GROUP_LOG_OK
		    && fzn_group_is_admin(held, contact.key) != (kind == FZN_GROUP_ACT_ADMIN_ADD)) {
			for (k = 0; k < held->n_proposals; k++)
				if (held->proposals[k].kind == kind
				    && memcmp(held->proposals[k].subject, contact.key, FZN_PUBKEY_LEN) == 0)
					approvals = held->proposals[k].n_approvals;
			n = snprintf(detail, sizeof(detail), "proposed %zu %zu", approvals,
			             held->n_admins / 2u + 1u);
			return answer(reply, cap, FZN_REPLY_OK, detail, n > 0 ? (size_t)n : 0u);
		}
	}
	return say(reply, cap, FZN_REPLY_OK, NULL);
}
