#include "meter.h"

#include "types.h"
#include "../log/cause.h"
#include "../spool/message.h"
#include "../hex/hex.h"
#include "../wire/generated/catalog_sync.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *fzn_meter_family_name(fzn_meter_family_t family)
{
	static const char *const NAMES[FZN_METER_FAMILIES] = {
		"verbs",     "notes",  "members", "messages", "contact-devices", "relay",
		"introduce", "groups", "streams", "file-refs", "files",          "journal",
		"reconcile", "logs",   "extension", "other",
	};

	return (unsigned)family < FZN_METER_FAMILIES ? NAMES[family] : "other";
}

/* VERSION 2's TYPES TO THEIR FAMILY, as `node/types.h` allocates them. */
/* A REACH SUBCMD'S FAMILY, sec 1085: a relay's as before; an introduction, a
 * notify, an address or a manifest asked as reaching hosts (sec 1081); the
 * answers, and a relayed session's ways, as other. */
static fzn_meter_family_t reach_family(unsigned subcmd)
{
	if (subcmd == FZN_SUBCMD_REACH_RELAY)
		return FZN_METER_RELAY;
	if (subcmd == FZN_SUBCMD_REACH_INTRODUCE || subcmd == FZN_SUBCMD_REACH_NOTIFY || subcmd == FZN_SUBCMD_REACH_CARRIES || subcmd == FZN_SUBCMD_REACH_ADDRESS_ASK
	    || subcmd == FZN_SUBCMD_REACH_ROUTING_ASK)
		return FZN_METER_INTRODUCE;
	return FZN_METER_OTHER;
}

fzn_meter_family_t fzn_meter_family_of(const uint8_t *payload, size_t len,
                                       uint8_t key[FZN_METER_KEY_MAX], size_t *key_len)
{
	fzn_entry_name_t cause, origin;
	const uint8_t *inner = NULL;
	size_t inner_len = 0;

	if (key_len)
		*key_len = 0;
	if (!payload || !len)
		return FZN_METER_OTHER;
	/* A CAUSE ENVELOPE IS WHAT IS INSIDE IT. */
	if ((payload[0] == FZN_CMD_CAUSE || payload[0] == FZN_CMD_RULE)
	    && fzn_cause_unwrap(payload, len, &cause, &origin, &inner, &inner_len) == FZN_CAUSE_OK
	    && inner && inner != payload)
		return fzn_meter_family_of(inner, inner_len, key, key_len);
	/* A VERB LINE opens with a letter: no version byte is one. */
	if (payload[0] >= 'a' && payload[0] <= 'z')
		return FZN_METER_VERBS;
	if (len < 2u)
		return FZN_METER_OTHER;
	/* ONE FAMILY A CMD, sec 1085, where the shared family's types were mapped
	 * by hand-kept ranges. */
	switch (payload[0]) {
	case FZN_CMD_FILES: {
		size_t at;

		/* FILE REFERENCES, under FILES since sec 1086. */
		if (payload[1] == FZN_SUBCMD_FILES_REFS_WANT || payload[1] == FZN_SUBCMD_FILES_REFS)
			return FZN_METER_FILE_REFS;
		at = payload[1] == FZN_MSG_HAVE_QUERY || payload[1] == FZN_MSG_HAVE
		             ? FZN_MSG_HAVE_OFF_ROOT
		             : payload[1] == FZN_MSG_WANT ? FZN_MSG_WANT_OFF_ROOT : 0u;
		/* A FILE'S ROOT, where its message names one: the row's key. */
		if (at && key && key_len && len >= at + FZN_METER_KEY_MAX) {
			memcpy(key, payload + at, FZN_METER_KEY_MAX);
			*key_len = FZN_METER_KEY_MAX;
		}
		return FZN_METER_FILES;
	}
	case FZN_CMD_NOTES:
		return FZN_METER_NOTES;
	case FZN_CMD_MEMBERS:
		return FZN_METER_MEMBERS;
	case FZN_CMD_MESSAGES:
		return FZN_METER_MESSAGES;
	case FZN_CMD_CONTACTS:
		return FZN_METER_CONTACT_DEVICES;
	case FZN_CMD_REACH:
		return reach_family(payload[1]);
	case FZN_CMD_GROUPS:
		return FZN_METER_GROUPS;
	case FZN_CMD_STREAMS:
		return FZN_METER_STREAMS;
	case FZN_CMD_EXTENSION:
		return FZN_METER_EXTENSION;
	case FZN_CMD_GATHER:
		return FZN_METER_LOGS;
	/* A ROUND'S OPENING, sec 2174, which the journal's exchange sends. */
	case FZN_CMD_EXCHANGE:
	case FZN_CMD_OPENING:
		return FZN_METER_JOURNAL;
	case FZN_CMD_RECONCILE:
		return FZN_METER_RECONCILE;
	/* A FILE CATALOG'S BLOBS, sec 2056: the spool message it carries is a
	 * file's, its bytes counted with the files'. Its version asks are other. */
	case FZN_CMD_CATALOG:
		return payload[1] == FZN_CATALOG_SYNC_OP_BLOB && len > 4u
		               ? fzn_meter_family_of(payload + 4, len - 4u, key, key_len)
		               : FZN_METER_OTHER;
	default:
		return FZN_METER_OTHER;
	}
}


/* A ROW'S NAME, `meter/FAMILY/DIR/PEER[/KEY]`: 0 when it will not fit. */
static int row_name(fzn_meter_family_t family, const char *dir, const char *peer,
                    const uint8_t *key, size_t key_len, char name[FZN_METRIC_NAME_MAX + 1u])
{
	char clean[FZN_METER_PEER_MAX + 1u], hex[2u * FZN_METER_KEY_MAX + 2u];
	size_t i, n = strlen(peer);
	int k;

	if (n > FZN_METER_PEER_MAX)
		n = FZN_METER_PEER_MAX;
	/* WHAT A NAME MAY NOT HOLD, read as `_`: a listing's separators. */
	for (i = 0; i < n; i++)
		clean[i] = peer[i] <= ' ' || peer[i] > '~' || peer[i] == ',' || peer[i] == '/' ? '_'
		                                                                              : peer[i];
	clean[n] = '\0';
	hex[0] = '\0';
	if (key_len) {
		hex[0] = '/';
		for (i = 0; i < key_len; i++) {
			fzn_hex_byte(key[i], hex + 1u + 2u * i);
		}
		hex[1u + 2u * key_len] = '\0';
	}
	k = snprintf(name, FZN_METRIC_NAME_MAX + 1u, "meter/%s/%s/%s%s",
	             fzn_meter_family_name(family), dir, clean, hex);
	return k > 0 && (size_t)k <= FZN_METRIC_NAME_MAX;
}

/* ROOM FOR TWO MORE, grown. */
static int room(fzn_meter_t *m)
{
	fzn_metric_t *more;
	size_t cap;

	if (!m->metrics.rows)
		fzn_metrics_init(&m->metrics);
	if (m->metrics.n + 2u <= m->metrics.cap)
		return 1;
	cap = m->metrics.cap * 2u;
	if (!(more = calloc(cap, sizeof(*more))) || !fzn_metrics_use(&m->metrics, more, cap)) {
		free(more);
		return 0;
	}
	free(m->room);
	m->room = more;
	m->room_cap = cap;
	return 1;
}

static void count_dir(fzn_meter_t *m, fzn_meter_family_t family, const char *dir,
                      const char *peer, const uint8_t *key, size_t key_len, uint64_t bytes,
                      uint64_t now, uint64_t *evicted)
{
	char name[FZN_METRIC_NAME_MAX + 1u], within[48];
	uint64_t gone = 0;

	if (!row_name(family, dir, peer, key, key_len, name) || !room(m))
		return;
	(void)snprintf(within, sizeof(within), "meter/%s/%s/", fzn_meter_family_name(family), dir);
	if (!fzn_metrics_open_within(&m->metrics, name, 0u, within, FZN_METER_ROWS_MAX, &gone))
		return;
	*evicted += gone;
	(void)fzn_metrics_count(&m->metrics, name, bytes, now * 1000u);
}

void fzn_meter_count(fzn_meter_t *m, fzn_meter_family_t family, const char *peer,
                     const uint8_t *key, size_t key_len, uint64_t up, uint64_t down,
                     uint64_t now)
{
	if (!m || (unsigned)family >= FZN_METER_FAMILIES || !peer)
		return;
	if (key_len > FZN_METER_KEY_MAX || (key_len && !key))
		key_len = 0;
	count_dir(m, family, "up", peer, key, key_len, up, now, &m->evicted_up[family]);
	count_dir(m, family, "down", peer, key, key_len, down, now, &m->evicted_down[family]);
}

void fzn_meter_rule_count(fzn_meter_t *m, const char *rule_hex, uint64_t up, uint64_t down, uint64_t now)
{
	static const char *const DIRS[2] = { "up", "down" };
	const uint64_t bytes[2] = { up, down };
	size_t d;

	if (!m || !rule_hex || strlen(rule_hex) != 16u || strspn(rule_hex, "0123456789abcdef") != 16u)
		return;
	for (d = 0; d < 2u; d++) {
		char name[FZN_METRIC_NAME_MAX + 1u], within[24];
		uint64_t gone = 0;

		if (!bytes[d] || !room(m))
			continue;
		(void)snprintf(within, sizeof(within), "meter/rule/%s/", DIRS[d]);
		(void)snprintf(name, sizeof(name), "%s%s", within, rule_hex);
		if (!fzn_metrics_open_within(&m->metrics, name, 0u, within, FZN_METER_ROWS_MAX, &gone))
			continue;
		*(d ? &m->evicted_rule_down : &m->evicted_rule_up) += gone;
		(void)fzn_metrics_count(&m->metrics, name, bytes[d], now * 1000u);
	}
}

void fzn_meter_rule_rates(const fzn_meter_t *m, const char *rule_hex, uint64_t *rate_up, uint64_t *rate_down)
{
	char name[FZN_METRIC_NAME_MAX + 1u];
	const fzn_metric_t *r;

	*rate_up = *rate_down = 0;
	if (!m || !rule_hex || !m->metrics.rows)
		return;
	(void)snprintf(name, sizeof(name), "meter/rule/up/%s", rule_hex);
	if ((r = fzn_metrics_get(&m->metrics, name)) != NULL)
		*rate_up = r->rate;
	(void)snprintf(name, sizeof(name), "meter/rule/down/%s", rule_hex);
	if ((r = fzn_metrics_get(&m->metrics, name)) != NULL)
		*rate_down = r->rate;
}

/* A ROW, `meter/FAMILY/up|down/REST`, of `family`: its direction, 1 up, 0 down,
 * and REST; -1 when it is not one of that family's. */
static int row_of(const fzn_metric_t *r, fzn_meter_family_t family, const char **rest)
{
	char up[48], down[48];

	(void)snprintf(up, sizeof(up), "meter/%s/up/", fzn_meter_family_name(family));
	(void)snprintf(down, sizeof(down), "meter/%s/down/", fzn_meter_family_name(family));
	if (strncmp(r->name, up, strlen(up)) == 0) {
		*rest = r->name + strlen(up);
		return 1;
	}
	if (strncmp(r->name, down, strlen(down)) == 0) {
		*rest = r->name + strlen(down);
		return 0;
	}
	return -1;
}

/* THE OTHER DIRECTION OF REST, or NULL. */
static const fzn_metric_t *partner(const fzn_meter_t *m, fzn_meter_family_t family, int up,
                                   const char *rest)
{
	char name[FZN_METRIC_NAME_MAX + 1u];
	int k = snprintf(name, sizeof(name), "meter/%s/%s/%s", fzn_meter_family_name(family),
	                 up ? "down" : "up", rest);

	return k > 0 && (size_t)k < sizeof(name) ? fzn_metrics_get(&m->metrics, name) : NULL;
}

void fzn_meter_family_totals(const fzn_meter_t *m, fzn_meter_family_t family, uint64_t *up,
                             uint64_t *down, uint64_t *rate_up, uint64_t *rate_down,
                             size_t *rows)
{
	const char *rest;
	size_t i;
	int dir;

	*up = m ? m->evicted_up[family] : 0u;
	*down = m ? m->evicted_down[family] : 0u;
	*rate_up = *rate_down = 0;
	*rows = 0;
	for (i = 0; m && m->metrics.rows && i < m->metrics.n; i++) {
		const fzn_metric_t *r = &m->metrics.rows[i];

		if ((dir = row_of(r, family, &rest)) < 0)
			continue;
		if (dir) {
			*up += r->total;
			*rate_up += r->rate;
			(*rows)++;
		} else {
			*down += r->total;
			*rate_down += r->rate;
			*rows += !partner(m, family, 0, rest);
		}
	}
}

static int next_word(const uint8_t **at, size_t *left, const uint8_t **w, size_t *n)
{
	while (*left && **at == ' ') {
		(*at)++;
		(*left)--;
	}
	if (!*left)
		return 0;
	*w = *at;
	while (*left && **at != ' ') {
		(*at)++;
		(*left)--;
	}
	*n = (size_t)(*at - *w);
	return 1;
}

static int from_of(const uint8_t *w, size_t n, size_t *from)
{
	size_t i;

	if (!n || n > 10u)
		return 0;
	*from = 0;
	for (i = 0; i < n; i++) {
		if (w[i] < '0' || w[i] > '9')
			return 0;
		*from = *from * 10u + (size_t)(w[i] - '0');
	}
	return 1;
}

#define REPLY(...) ((size_t)snprintf(reply, cap, __VA_ARGS__))

/* A ROW'S PARTS: the peer, and the KEY its name ends in where it has one --
 * 64 hex after the last slash -- out of REST, `PEER[/KEY]`; `key_hex` the
 * key as named, empty for none. */
static void row_parts(const char *rest, char peer[FZN_METRIC_NAME_MAX + 1u], const char **key_hex)
{
	char *slash;

	(void)snprintf(peer, FZN_METRIC_NAME_MAX + 1u, "%s", rest);
	*key_hex = "";
	slash = strrchr(peer, '/');
	if (slash && strlen(slash + 1) == 2u * FZN_METER_KEY_MAX) {
		*key_hex = rest + (slash + 1 - peer);
		*slash = '\0';
	}
}

static uint64_t row_first(const fzn_metric_t *u, const fzn_metric_t *d)
{
	return u && d ? (u->first_ms < d->first_ms ? u->first_ms : d->first_ms)
	              : (u ? u->first_ms : d->first_ms);
}

static uint64_t row_last(const fzn_metric_t *u, const fzn_metric_t *d)
{
	return u && d ? (u->last_ms > d->last_ms ? u->last_ms : d->last_ms)
	              : (u ? u->last_ms : d->last_ms);
}

/* A ROW of `family` as `list transfer` writes it, into `out`: the up row `u`
 * and the down row `d`, either of which may be gone. */
static size_t row_text(fzn_meter_family_t family, const char *rest, const fzn_metric_t *u,
                       const fzn_metric_t *d, char *out, size_t cap)
{
	char peer[FZN_METRIC_NAME_MAX + 1u];
	const char *key;
	int n;

	row_parts(rest, peer, &key);
	n = snprintf(out, cap, "%s,%s,%s,%llu,%llu,%llu,%llu,%llu,%llu",
	             fzn_meter_family_name(family), peer, key,
	             (unsigned long long)(u ? u->total : 0u), (unsigned long long)(d ? d->total : 0u),
	             (unsigned long long)(u ? u->rate : 0u), (unsigned long long)(d ? d->rate : 0u),
	             (unsigned long long)(row_first(u, d) / 1000u),
	             (unsigned long long)(row_last(u, d) / 1000u));
	return n < 0 || (size_t)n >= cap ? 0u : (size_t)n;
}

/* EACH ROW OF `family` once, as `each` sees it: an up row with its partner, and
 * a down row whose up is gone. */
static size_t rows_each(const fzn_meter_t *m, fzn_meter_family_t family,
                        int (*each)(void *ctx, fzn_meter_family_t family, const char *rest,
                                    const fzn_metric_t *u, const fzn_metric_t *d),
                        void *ctx)
{
	const char *rest;
	size_t i, seen = 0;
	int dir;

	for (i = 0; m->metrics.rows && i < m->metrics.n; i++) {
		const fzn_metric_t *r = &m->metrics.rows[i];
		const fzn_metric_t *p;

		if ((dir = row_of(r, family, &rest)) < 0)
			continue;
		p = partner(m, family, dir, rest);
		if (!dir && p)
			continue;
		seen++;
		if (each && !each(ctx, family, rest, dir ? r : p, dir ? p : r))
			break;
	}
	return seen;
}

/* A ROW'S KEY, its 64 hex digits into bytes; 0 for any that is not one. */
static int key_of(const char *hex, uint8_t key[FZN_METER_KEY_MAX])
{
	size_t i;

	for (i = 0; i < FZN_METER_KEY_MAX; i++) {
		int hi = fzn_hex_digit(hex[2u * i]), lo = fzn_hex_digit(hex[2u * i + 1u]);

		if (hi < 0 || lo < 0)
			return 0;
		key[i] = (uint8_t)(hi << 4 | lo);
	}
	return 1;
}

struct walk {
	void (*each)(void *ctx, const fzn_meter_row_t *row);
	void *ctx;
};

static int walk_one(void *ctx, fzn_meter_family_t family, const char *rest, const fzn_metric_t *u,
                    const fzn_metric_t *d)
{
	struct walk *w = ctx;
	char peer[FZN_METRIC_NAME_MAX + 1u];
	const char *key;
	fzn_meter_row_t r;

	memset(&r, 0, sizeof(r));
	row_parts(rest, peer, &key);
	r.family = family;
	r.peer_len = strlen(peer) < FZN_METER_PEER_MAX ? strlen(peer) : FZN_METER_PEER_MAX;
	memcpy(r.peer, peer, r.peer_len);
	r.has_key = *key && key_of(key, r.key);
	if (!r.has_key)
		memset(r.key, 0, sizeof(r.key));
	r.up = u ? u->total : 0u;
	r.down = d ? d->total : 0u;
	r.rate_up = u ? u->rate : 0u;
	r.rate_down = d ? d->rate : 0u;
	r.first_s = row_first(u, d) / 1000u;
	r.last_s = row_last(u, d) / 1000u;
	w->each(w->ctx, &r);
	return 1;
}

size_t fzn_meter_rows(const fzn_meter_t *m, void (*each)(void *ctx, const fzn_meter_row_t *row),
                      void *ctx)
{
	struct walk w = { each, ctx };
	size_t f, n = 0;

	for (f = 0; m && f < FZN_METER_FAMILIES; f++)
		n += rows_each(m, (fzn_meter_family_t)f, each ? walk_one : NULL, &w);
	return n;
}

struct listing {
	char *reply;
	size_t cap, at, index, from;
	int full;
};

static int list_one(void *ctx, fzn_meter_family_t family, const char *rest, const fzn_metric_t *u,
                    const fzn_metric_t *d)
{
	struct listing *l = ctx;
	char row[400];
	size_t n;

	if (l->index++ < l->from)
		return 1;
	n = row_text(family, rest, u, d, row, sizeof(row));
	/* ROOM FOR THE ROW, its space and the newline. */
	if (!n || l->at + 1u + n + 1u >= l->cap) {
		l->full = 1;
		return 0;
	}
	l->reply[l->at++] = ' ';
	memcpy(l->reply + l->at, row, n);
	l->at += n;
	return 1;
}

static size_t list_rows(const fzn_meter_t *m, size_t from, char *reply, size_t cap)
{
	struct listing l;
	size_t total = 0, f;

	for (f = 0; f < FZN_METER_FAMILIES; f++)
		total += rows_each(m, (fzn_meter_family_t)f, NULL, NULL);
	l.reply = reply;
	l.cap = cap;
	l.index = 0;
	l.from = from;
	l.full = 0;
	l.at = (size_t)snprintf(reply, cap, "ok %zu %zu", total, from);
	for (f = 0; f < FZN_METER_FAMILIES && !l.full; f++)
		(void)rows_each(m, (fzn_meter_family_t)f, list_one, &l);
	reply[l.at++] = '\n';
	reply[l.at] = '\0';
	return l.at;
}

static size_t totals(const fzn_meter_t *m, char *reply, size_t cap)
{
	size_t at = (size_t)snprintf(reply, cap, "ok"), f, rows;

	for (f = 0; f < FZN_METER_FAMILIES; f++) {
		uint64_t up, down, rup, rdown;
		int n;

		fzn_meter_family_totals(m, (fzn_meter_family_t)f, &up, &down, &rup, &rdown, &rows);
		if (!up && !down)
			continue;
		n = snprintf(reply + at, cap - at, " %s,%llu,%llu",
		             fzn_meter_family_name((fzn_meter_family_t)f), (unsigned long long)up,
		             (unsigned long long)down);
		if (n < 0 || at + (size_t)n + 1u >= cap)
			break;
		at += (size_t)n;
	}
	reply[at++] = '\n';
	reply[at] = '\0';
	return at;
}

size_t fzn_meter_local(const fzn_meter_t *m, fzn_origin_t origin, const fzn_request_t *request,
                       char *reply, size_t cap)
{
	const uint8_t *at = request ? request->arg : NULL, *w;
	size_t left = request ? request->arg_len : 0u, n, from = 0;

	if (!at || !next_word(&at, &left, &w, &n) || n != 8u || memcmp(w, "transfer", 8u) != 0)
		return 0;
	if (request->parsed != FZN_VERB_GET && request->parsed != FZN_VERB_LIST)
		return 0;
	if (!reply || cap < 2u)
		return 0;
	if (origin != FZN_ORIGIN_SAME_USER)
		return REPLY("denied traffic is this node's own user's\n");
	if (!m)
		return REPLY("error this node meters nothing\n");
	if (request->parsed == FZN_VERB_GET)
		return next_word(&at, &left, &w, &n) ? REPLY("malformed get transfer\n")
		                                     : totals(m, reply, cap);
	if (next_word(&at, &left, &w, &n) && (left || !from_of(w, n, &from)))
		return REPLY("malformed list transfer [FROM]\n");
	return list_rows(m, from, reply, cap);
}
