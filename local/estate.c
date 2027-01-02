/* The estate's peers as plain rows: local/estate.h, sec 1825. */
#include "estate.h"
#include "escape.h"
#include "../hex/hex.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* `get setting host=KEY KEY` into `out`, `cap` bytes: empty for none. */
static void setting_of(fzn_rpc_t *c, const char *peer, const char *key, char *out, size_t cap)
{
	char arg[128];
	const char *rest = NULL, *space;
	size_t rest_len = 0, len = 0;
	const int n = snprintf(arg, sizeof arg, "setting host=%s %s", peer, key);

	out[0] = '\0';
	if (n <= 0 || (size_t)n >= sizeof arg
	    || fzn_rpc_node(c, "get", arg, (size_t)n, &rest, &rest_len) != FZN_RPC_OK || !rest)
		return;
	space = memchr(rest, ' ', rest_len);
	if (!space || (rest_len == 6 && !memcmp(rest, "absent", 6)))
		return;
	if (!fzn_unescape((const uint8_t *)space + 1, rest_len - (size_t)(space + 1 - rest), (uint8_t *)out, cap - 1,
	                  &len))
		len = 0;
	out[len] = '\0';
}

struct gather {
	fzn_rpc_estate_row_t *rows;
	size_t cap, n;
	const char *self;
	int64_t *heard; /* beside `rows`: each one's own, as it was listed */
};

static fzn_rpc_estate_row_t *row_at(struct gather *g)
{
	fzn_rpc_estate_row_t *r = g->n < g->cap ? &g->rows[g->n] : NULL;

	g->n++;
	if (r) {
		memset(r, 0, sizeof *r);
		r->heard_s = -1;
		r->keeps_place = -1;
	}
	return r;
}

static void sibling(void *ctx, const fzn_rpc_sibling_entry_t *e)
{
	struct gather *g = ctx;
	char hex[65];
	fzn_rpc_estate_row_t *r;

	fzn_hex_encode(e->host_pubkey, 32, hex);
	if (!strcmp(hex, g->self) || !(r = row_at(g)))
		return;
	memcpy(r->peer, hex, sizeof r->peer);
	g->heard[g->n - 1u] = e->heard_s;
	r->unlinked = e->unlinked;
	r->out = e->out;
	if (e->address_len && e->address_len < sizeof r->address) {
		memcpy(r->address, e->address, e->address_len);
		r->address[e->address_len] = '\0';
	}
}

/* THE WORST LEVEL first: critical, error, warning, note. */
static int level_rank(const char *w)
{
	static const char *const ORDER[] = { "critical", "error", "warning", "note" };
	size_t i;

	for (i = 0; i < sizeof ORDER / sizeof ORDER[0]; i++)
		if (!strcmp(w, ORDER[i]))
			return (int)i;
	return 99;
}

static void alarm_count(void *ctx, const fzn_rpc_alarm_t *a)
{
	struct gather *g = ctx;
	size_t i, kept = g->n < g->cap ? g->n : g->cap;
	char about[17];

	(void)fzn_rpc_alarm_about(a, about);
	for (i = 0; i < kept; i++) {
		fzn_rpc_estate_row_t *r = &g->rows[i];

		if (strncmp(r->peer, about, 16) != 0)
			continue;
		r->alarms++;
		if (!r->worst[0] || level_rank(a->level) < level_rank(r->worst))
			snprintf(r->worst, sizeof r->worst, "%s", a->level);
	}
}

static void lost_mark(void *ctx, const fzn_rpc_lost_t *l)
{
	struct gather *g = ctx;
	size_t i, kept = g->n < g->cap ? g->n : g->cap;

	for (i = 0; i < kept; i++)
		if (!strcmp(g->rows[i].peer, l->key))
			g->rows[i].lost = 1;
}

static void ring_mark(void *ctx, const fzn_rpc_ring_t *r)
{
	struct gather *g = ctx;
	size_t i, kept = g->n < g->cap ? g->n : g->cap;

	if (!r->here || (r->state != FZN_RPC_RING_REFUSED && r->state != FZN_RPC_RING_BARRED))
		return;
	for (i = 0; i < kept; i++)
		if (!strcmp(g->rows[i].peer, r->key))
			g->rows[i].ring_refused = r->state;
}

/* WHETHER `says`, a host's `host/beside`, names `peer`. */
static int beside_names(const char *says, const char *peer)
{
	size_t len = strlen(says), at;

	for (at = 0; at + 16 <= len; at += 17)
		if (!memcmp(says + at, peer, 16))
			return 1;
	return 0;
}

/* ---- what each host says of itself, in its settings --------------------- */

typedef char estate_text[FZN_RPC_ESTATE_TEXT_MAX + 1u];

/* THE ROWS FILLED, and beside them what is read of each and put in no row. */
struct fill {
	fzn_rpc_estate_row_t *rows;
	size_t kept;
	estate_text *beside; /* each one's host/beside, as it says it */
};

static void put_name(struct fill *f, size_t i, const char *v) { snprintf(f->rows[i].name, sizeof f->rows[i].name, "%s", v); }
static void put_program(struct fill *f, size_t i, const char *v)
{
	snprintf(f->rows[i].program, sizeof f->rows[i].program, "%s", v);
}
static void put_idle(struct fill *f, size_t i, const char *v) { f->rows[i].idle_off_s = strtoull(v, NULL, 10); }
static void put_wake(struct fill *f, size_t i, const char *v) { f->rows[i].wakeable = v[0] != '\0'; }
static void put_place(struct fill *f, size_t i, const char *v)
{
	f->rows[i].keeps_place = !strcmp(v, "on") || !strcmp(v, "1") ? 1 : 0;
}
static void put_groups(struct fill *f, size_t i, const char *v)
{
	snprintf(f->rows[i].groups, sizeof f->rows[i].groups, "%s", v);
}
static void put_version(struct fill *f, size_t i, const char *v)
{
	if (strlen(v) < sizeof f->rows[i].version)
		memcpy(f->rows[i].version, v, strlen(v) + 1u);
}
static void put_acts_as(struct fill *f, size_t i, const char *v)
{
	if (strlen(v) == 64)
		memcpy(f->rows[i].acts_as, v, 65);
}
static void put_machine(struct fill *f, size_t i, const char *v)
{
	if (strlen(v) == 16)
		memcpy(f->rows[i].machine, v, 17);
}
static void put_beside(struct fill *f, size_t i, const char *v) { snprintf(f->beside[i], sizeof f->beside[i], "%s", v); }

/* WHAT IS READ OF EACH HOST, and where it goes. Its idle time as it was deployed, sec 1944:
 * start.conf's, which the host says beside it (diskcfgd, 20261223T1542Z: a backup machine set so
 * read as one that never sleeps); and after it the one set, which stands over that. */
static const struct {
	const char *key;
	void (*put)(struct fill *f, size_t i, const char *value);
} SAID[] = {
	{ "host/name", put_name },
	{ "host/program", put_program },
	{ "host/idle-off-deployed", put_idle },
	{ "host/idle-off", put_idle },
	{ "host/wake", put_wake },
	{ "location/enabled", put_place },
	{ "group/member", put_groups },
	{ "host/version", put_version },
	{ "host/acts-as", put_acts_as },
};

struct spread {
	struct fill *f;
	void (*put)(struct fill *f, size_t i, const char *value);
};

static void spread_one(void *ctx, const uint8_t host[32], const uint8_t *value, size_t value_len)
{
	struct spread *s = ctx;
	estate_text text;
	char hex[65];
	size_t i;

	if (!value_len || value_len >= sizeof text || memchr(value, 0, value_len))
		return;
	memcpy(text, value, value_len);
	text[value_len] = '\0';
	fzn_hex_encode(host, 32, hex);
	for (i = 0; i < s->f->kept; i++)
		if (!memcmp(s->f->rows[i].peer, hex, 64)) {
			s->put(s->f, i, text);
			return;
		}
}

/* ONE SETTING OF EVERY HOST AT ONCE, sec 2355: an ask a setting where it was one a host and a
 * setting, 2513 for a list of three hundred. Whether the node knows how. */
static int spread(fzn_rpc_t *c, struct fill *f, const char *key, void (*put)(struct fill *, size_t, const char *))
{
	struct spread s = { f, put };

	return fzn_rpc_host_values(c, key, spread_one, &s) == FZN_RPC_OK;
}

static void hold_one(void *ctx, const fzn_rpc_hostup_hold_t *h)
{
	struct fill *f = ctx;
	size_t i;

	for (i = 0; h->until_s && i < f->kept; i++)
		if (!memcmp(f->rows[i].peer, h->target, 16)) {
			f->rows[i].holds++;
			if (h->until_s > f->rows[i].held_until)
				f->rows[i].held_until = h->until_s;
		}
}

/* WHETHER TWO ROWS are peers of one machine, as their `host/machine` says. */
static int one_machine(const fzn_rpc_estate_row_t *a, const fzn_rpc_estate_row_t *b)
{
	return a->machine[0] && !strcmp(a->machine, b->machine);
}

/* EACH HOST'S OWN WORDS, where the node gives them all at once; 0 where it cannot, and nothing is
 * filled. `heard` is each one's own, as the siblings' list had it: a machine was heard when any
 * peer of it was, as the holds count it (sec 1815), so each has the newest of its machine's. */
static int fill_at_once(fzn_rpc_t *c, struct fill *f, const int64_t *heard)
{
	size_t i, k;

	if (!spread(c, f, "host/machine", put_machine))
		return 0;
	for (i = 0; i < sizeof SAID / sizeof SAID[0]; i++)
		(void)spread(c, f, SAID[i].key, SAID[i].put);
	(void)spread(c, f, "host/beside", put_beside);
	(void)fzn_rpc_hostup_list(c, hold_one, f);
	for (i = 1; i < f->kept; i++) {
		f->rows[i].heard_s = heard[i];
		for (k = 1; k < f->kept; k++)
			if (k != i && heard[k] >= 0 && (f->rows[i].heard_s < 0 || heard[k] < f->rows[i].heard_s)
			    && one_machine(&f->rows[i], &f->rows[k]))
				f->rows[i].heard_s = heard[k];
	}
	return 1;
}

/* AND A HOST AT A TIME, of a node asked in words or from before sec 2355. */
static void fill_by_each(fzn_rpc_t *c, struct fill *f)
{
	const char *rest = NULL, *at, *end;
	size_t rest_len = 0, i, k;
	estate_text value;

	/* EACH HOST'S MACHINE: `list machine` is `ok N` then MACHINE,HOST. */
	if (fzn_rpc_node(c, "list", "machine", 7, &rest, &rest_len) == FZN_RPC_OK && rest) {
		end = rest + rest_len;
		for (at = memchr(rest, ' ', rest_len); at && end - at >= 1 + 16 + 1 + 64; at += 1 + 16 + 1 + 64)
			for (i = 0; i < f->kept; i++)
				if (at[17] == ',' && !strncmp(f->rows[i].peer, at + 18, 64)) {
					memcpy(f->rows[i].machine, at + 1, 16);
					f->rows[i].machine[16] = '\0';
				}
	}
	for (i = 0; i < f->kept; i++) {
		fzn_rpc_estate_row_t *r = &f->rows[i];
		fzn_rpc_hostup_state_t st;
		char k16[17];

		for (k = 0; k < sizeof SAID / sizeof SAID[0]; k++) {
			setting_of(c, r->peer, SAID[k].key, value, sizeof value);
			if (value[0])
				SAID[k].put(f, i, value);
		}
		memcpy(k16, r->peer, 16);
		k16[16] = '\0';
		memset(&st, 0, sizeof st);
		if (fzn_rpc_hostup_get(c, k16, &st) == FZN_RPC_OK) {
			if (st.heard_known)
				r->heard_s = (int64_t)st.heard_s;
			if (st.held) {
				r->holds = (uint32_t)st.count;
				r->held_until = st.until_s;
			}
		}
	}
	/* Asked only of those that share one. */
	for (i = 0; i < f->kept; i++) {
		for (k = 0; k < f->kept && (k == i || !one_machine(&f->rows[i], &f->rows[k])); k++)
			;
		if (k < f->kept)
			setting_of(c, f->rows[i].peer, "host/beside", f->beside[i], sizeof f->beside[i]);
	}
}

int fzn_rpc_estate_rows(fzn_rpc_t *c, fzn_rpc_estate_row_t *rows, size_t cap, size_t *n)
{
	struct gather g;
	struct fill f;
	const char *rest = NULL;
	size_t rest_len = 0, i, k;
	char self[65];
	fzn_rpc_estate_row_t *r;
	int rc;

	*n = 0;
	if ((rc = fzn_rpc_node(c, "get", "identity", 8, &rest, &rest_len)) != FZN_RPC_OK)
		return rc;
	if (rest_len < 64)
		return FZN_RPC_ERR_MALFORMED;
	for (i = 0; i < 64; i++)
		self[i] = (char)(rest[i] >= 'A' && rest[i] <= 'F' ? rest[i] - 'A' + 'a' : rest[i]);
	self[64] = '\0';
	memset(&g, 0, sizeof g);
	g.rows = rows;
	g.cap = cap;
	g.self = self;
	if (cap && !(g.heard = calloc(cap, sizeof *g.heard)))
		return FZN_RPC_ERR_STORAGE_IO;
	if ((r = row_at(&g))) {
		memcpy(r->peer, self, sizeof r->peer);
		r->self = 1;
		r->heard_s = 0;
	}
	rc = fzn_rpc_siblings_each(c, sibling, &g);
	/* ROOM FOR NONE asks how many, and nothing of any. */
	if (rc != FZN_RPC_OK || !cap) {
		free(g.heard);
		if (rc == FZN_RPC_OK)
			*n = g.n;
		return rc == FZN_RPC_OK ? FZN_RPC_ERR_BUFFER_TOO_SMALL : rc;
	}
	memset(&f, 0, sizeof f);
	f.rows = rows;
	f.kept = g.n < cap ? g.n : cap;
	if (!(f.beside = calloc(f.kept ? f.kept : 1u, sizeof *f.beside))) {
		free(g.heard);
		return FZN_RPC_ERR_STORAGE_IO;
	}
	if (!fill_at_once(c, &f, g.heard))
		fill_by_each(c, &f);
	/* WHO IS ON ONE MACHINE by the word of both: `host/machine` alone is each one's own, and one that is
	 * stolen may name the laptop's. */
	for (i = 0; i < f.kept; i++)
		for (k = 0; k < f.kept && !rows[i].beside && f.beside[i][0]; k++)
			rows[i].beside = k != i && one_machine(&rows[i], &rows[k]) && beside_names(f.beside[i], rows[k].peer)
			                 && beside_names(f.beside[k], rows[i].peer);
	free(f.beside);
	free(g.heard);
	(void)fzn_rpc_alarm_list(c, alarm_count, &g);
	(void)fzn_rpc_lost_list(c, lost_mark, &g);
	(void)fzn_rpc_ring_list(c, ring_mark, &g);
	*n = g.n;
	return g.n > cap ? FZN_RPC_ERR_BUFFER_TOO_SMALL : FZN_RPC_OK;
}

/* ---- one row as one line, and back -------------------------------------- */

static size_t text_out(const char *s, char *out, size_t cap)
{
	size_t len = strlen(s), w = 0;

	if (!len) {
		if (cap < 2)
			return 0;
		out[0] = '-';
		return 1;
	}
	if (len == 1 && s[0] == '-') {
		if (cap < 4)
			return 0;
		memcpy(out, "%2d", 3);
		return 3;
	}
	if (fzn_escape((const uint8_t *)s, len, out, cap, &w) != len)
		return 0;
	return w;
}

size_t fzn_rpc_estate_row_line(const fzn_rpc_estate_row_t *r, char *out, size_t cap)
{
	const char *texts[4] = { r->name, r->program, r->address, NULL };
	size_t at = 0, w, i;
	int c;

	c = snprintf(out, cap, "%s %s ", r->peer, r->machine[0] ? r->machine : "-");
	if (c <= 0 || (size_t)c >= cap)
		return 0;
	at = (size_t)c;
	for (i = 0; texts[i]; i++) {
		if (!(w = text_out(texts[i], out + at, cap - at)) || at + w + 1 >= cap)
			return 0;
		at += w;
		out[at++] = ' ';
	}
	if (r->heard_s < 0)
		c = snprintf(out + at, cap - at, "-");
	else
		c = snprintf(out + at, cap - at, "%lld", (long long)r->heard_s);
	if (c <= 0 || (size_t)c >= cap - at)
		return 0;
	at += (size_t)c;
	c = snprintf(out + at, cap - at, " %d %d %lu %llu %llu %d %lu %s %d", r->self ? 1 : 0, r->unlinked ? 1 : 0,
	             (unsigned long)r->holds, (unsigned long long)r->held_until, (unsigned long long)r->idle_off_s,
	             r->wakeable ? 1 : 0, (unsigned long)r->alarms, r->worst[0] ? r->worst : "-", r->lost ? 1 : 0);
	if (c <= 0 || (size_t)c >= cap - at)
		return 0;
	return at + (size_t)c;
}

/* THE NEXT WORD of `*at`..`end`, past one space. */
static int word(const char **at, const char *end, const char **w, size_t *w_len)
{
	const char *s = *at, *e = s;

	while (e < end && *e != ' ')
		e++;
	if (e == s)
		return 0;
	*w = s;
	*w_len = (size_t)(e - s);
	*at = e < end ? e + 1 : e;
	return 1;
}

static int text_in(const char *w, size_t len, char *out, size_t cap)
{
	size_t got = 0;

	if (len == 1 && w[0] == '-') {
		out[0] = '\0';
		return 1;
	}
	if (!fzn_unescape((const uint8_t *)w, len, (uint8_t *)out, cap - 1, &got))
		return 0;
	out[got] = '\0';
	return 1;
}

static int number_in(const char *w, size_t len, uint64_t *v)
{
	size_t i;

	*v = 0;
	if (!len || len > 20)
		return 0;
	for (i = 0; i < len; i++) {
		if (w[i] < '0' || w[i] > '9' || *v > (UINT64_MAX - 9u) / 10u)
			return 0;
		*v = *v * 10u + (uint64_t)(w[i] - '0');
	}
	return 1;
}

static int hex_in(const char *w, size_t len, size_t want, char *out)
{
	size_t i;

	if (len != want)
		return 0;
	for (i = 0; i < len; i++)
		if (!((w[i] >= '0' && w[i] <= '9') || (w[i] >= 'a' && w[i] <= 'f')))
			return 0;
	memcpy(out, w, len);
	out[len] = '\0';
	return 1;
}

int fzn_rpc_estate_row_read(const char *line, size_t len, fzn_rpc_estate_row_t *r)
{
	const char *at = line, *end = line + len, *w;
	size_t w_len;
	uint64_t v[8];
	size_t i;

	memset(r, 0, sizeof *r);
	r->keeps_place = -1; /* no line says it */
	if (!word(&at, end, &w, &w_len) || !hex_in(w, w_len, 64, r->peer) || !word(&at, end, &w, &w_len)
	    || !((w_len == 1 && w[0] == '-') || hex_in(w, w_len, 16, r->machine))
	    || !word(&at, end, &w, &w_len) || !text_in(w, w_len, r->name, sizeof r->name)
	    || !word(&at, end, &w, &w_len) || !text_in(w, w_len, r->program, sizeof r->program)
	    || !word(&at, end, &w, &w_len) || !text_in(w, w_len, r->address, sizeof r->address)
	    || !word(&at, end, &w, &w_len))
		return 0;
	if (w_len == 1 && w[0] == '-')
		r->heard_s = -1;
	else if (number_in(w, w_len, &v[0]) && v[0] <= (uint64_t)INT64_MAX)
		r->heard_s = (int64_t)v[0];
	else
		return 0;
	/* SELF UNLINKED HOLDS HELD_UNTIL IDLE_OFF WAKE ALARMS */
	for (i = 0; i < 7; i++)
		if (!word(&at, end, &w, &w_len) || !number_in(w, w_len, &v[i]))
			return 0;
	if (v[0] > 1 || v[1] > 1 || v[5] > 1 || v[2] > UINT32_MAX || v[6] > UINT32_MAX)
		return 0;
	r->self = (int)v[0];
	r->unlinked = (int)v[1];
	r->holds = (uint32_t)v[2];
	r->held_until = v[3];
	r->idle_off_s = v[4];
	r->wakeable = (int)v[5];
	r->alarms = (uint32_t)v[6];
	if (!word(&at, end, &w, &w_len) || w_len >= sizeof r->worst)
		return 0;
	if (!(w_len == 1 && w[0] == '-')) {
		memcpy(r->worst, w, w_len);
		r->worst[w_len] = '\0';
	}
	if (at != end) {
		if (!word(&at, end, &w, &w_len) || !number_in(w, w_len, &v[0]) || v[0] > 1 || at != end)
			return 0;
		r->lost = (int)v[0];
	}
	return 1;
}
