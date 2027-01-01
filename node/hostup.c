/* See hostup.h. */

#include "hostup.h"
#include "word.h"
#include "named.h" /* fzn_sha256 */
#include "../hex/hex.h"

#include <stdio.h>
#include <string.h>

/* A HOLD'S KEY: TARGET.HOLDER.TAG, hex for the hosts. */
#define ID_HEX (2u * FZN_NODE_HOSTUP_ID_LEN)
#define MEMBER_MAX (ID_HEX + 1u + ID_HEX + 1u + ID_HEX)
/* THE LONGEST WINDOW AND PERIOD, about ten years: past it is a typing slip. */
#define SPAN_MAX_MS (315360000000ull)

static int tag_ok(const uint8_t *w, size_t n)
{
	size_t i;

	if (!w || !n || n > FZN_NODE_HOSTUP_TAG_MAX)
		return 0;
	for (i = 0; i < n; i++)
		if (!((w[i] >= 'a' && w[i] <= 'z') || (w[i] >= '0' && w[i] <= '9') || w[i] == '_'
		      || w[i] == '-'))
			return 0;
	return 1;
}

static size_t id_hex(const uint8_t id[FZN_NODE_HOSTUP_ID_LEN], char *out)
{
	size_t i;

	for (i = 0; i < FZN_NODE_HOSTUP_ID_LEN; i++)
		fzn_hex_byte(id[i], out + 2u * i);
	return ID_HEX;
}

/* Sixteen hex digits or more, either case, to an id: 1 read. */
static int id_of_hex(const uint8_t *w, size_t n, uint8_t id[FZN_NODE_HOSTUP_ID_LEN])
{
	size_t i;

	if (n < ID_HEX || n > 2u * FZN_PUBKEY_LEN)
		return 0;
	for (i = 0; i < n; i++)
		if (fzn_hex_digit(w[i]) < 0)
			return 0;
	for (i = 0; i < FZN_NODE_HOSTUP_ID_LEN; i++)
		id[i] = (uint8_t)((fzn_hex_digit(w[2u * i]) << 4) | fzn_hex_digit(w[2u * i + 1u]));
	return 1;
}

static size_t member_of(const uint8_t target[FZN_NODE_HOSTUP_ID_LEN],
                        const uint8_t holder[FZN_NODE_HOSTUP_ID_LEN], const uint8_t *tag,
                        size_t tag_len, char out[MEMBER_MAX])
{
	uint8_t d[FZN_SHA256_LEN];
	size_t n = id_hex(target, out);

	out[n++] = '.';
	n += id_hex(holder, out + n);
	out[n++] = '.';
	/* THE TAG'S DIGEST: a key of one length whatever the tag. */
	fzn_sha256(tag, tag_len, d);
	return n + id_hex(d, out + n);
}

static int u64_of(const uint8_t *w, size_t n, uint64_t *out)
{
	uint64_t v = 0;
	size_t i;

	if (!n || n > 19u)
		return 0;
	for (i = 0; i < n; i++) {
		if (w[i] < '0' || w[i] > '9')
			return 0;
		v = v * 10u + (uint64_t)(w[i] - '0');
	}
	*out = v;
	return 1;
}

/* `at` ms put `by` ms on, or back. */
static uint64_t shifted(uint64_t at, uint64_t by, int on)
{
	return on ? at + by : at > by ? at - by : 0u;
}

/* A LIST MEMBER as a hold: 1 when it is one, written and in. */
static int hold_of(const fzn_node_list_member_t *m, fzn_node_hostup_hold_t *h)
{
	const uint8_t *v = m->value, *w;
	size_t left = m->value_len, w_len;

	char again[MEMBER_MAX];

	memset(h, 0, sizeof(*h));
	if (!m->in || m->member_len != MEMBER_MAX || m->member[ID_HEX] != '.'
	    || m->member[2u * ID_HEX + 1u] != '.'
	    || !id_of_hex((const uint8_t *)m->member, ID_HEX, h->target)
	    || !id_of_hex((const uint8_t *)m->member + ID_HEX + 1u, ID_HEX, h->holder))
		return 0;
	if (!fzn_next_word(&v, &left, &w, &w_len) || !u64_of(w, w_len, &h->from_ms)
	    || !fzn_next_word(&v, &left, &w, &w_len) || !u64_of(w, w_len, &h->for_ms)
	    || !fzn_next_word(&v, &left, &w, &w_len) || !u64_of(w, w_len, &h->every_ms) || !h->for_ms
	    || !fzn_next_word(&v, &left, &w, &w_len) || !tag_ok(w, w_len) || w_len > FZN_NODE_HOSTUP_TAG_MAX)
		return 0;
	/* THE KEY IS THIS TAG'S: a value under another's key is none. */
	(void)member_of(h->target, h->holder, w, w_len, again);
	if (memcmp(again, m->member, MEMBER_MAX) != 0)
		return 0;
	h->tag_len = w_len;
	memcpy(h->tag, w, w_len);
	h->tag[w_len] = '\0';
	h->at = m->at;
	memcpy(h->by, m->host, FZN_PUBKEY_LEN);
	return 1;
}

int fzn_node_hostup_hold_stands(const fzn_node_hostup_hold_t *h, uint64_t now, uint64_t *until, uint64_t *next)
{
	uint64_t start;

	if (until)
		*until = 0;
	if (next)
		*next = UINT64_MAX;
	if (!h || !h->for_ms)
		return 0;
	if (now < h->from_ms) {
		if (next)
			*next = h->from_ms;
		return 0;
	}
	start = h->every_ms ? h->from_ms + ((now - h->from_ms) / h->every_ms) * h->every_ms : h->from_ms;
	if (now - start < h->for_ms) {
		if (until)
			*until = start + h->for_ms;
		return 1;
	}
	if (next && h->every_ms)
		*next = start + h->every_ms;
	return 0;
}

/* A CHANGE PAST THE NEWEST RECORD OF ITS KEY, whatever this clock says, as an
 * object's is (sec 948): lists resolve by version, so a release written by a
 * host whose clock is behind the holder's would otherwise never take. */
static uint64_t (*change_clock)(void);
static uint64_t change_floor;

static uint64_t change_now(void)
{
	uint64_t now = change_clock ? change_clock() : 0u;

	return now > change_floor ? now : change_floor;
}

struct one {
	const char *member;
	size_t member_len;
	int found, in;
	uint64_t at;
};

static void find_one(void *ctx, const fzn_node_list_member_t *m)
{
	struct one *f = ctx;

	if (m->member_len == f->member_len && memcmp(m->member, f->member, f->member_len) == 0) {
		f->found = 1;
		f->in = m->in;
		f->at = m->at;
	}
}

static fzn_node_hostup_err_t change_in(const fzn_node_hostup_t *n, const char *list, const char *member,
                                     size_t member_len, int in, const uint8_t *value, size_t value_len)
{
	struct one f;
	fzn_node_records_t past = *n->records;

	memset(&f, 0, sizeof(f));
	f.member = member;
	f.member_len = member_len;
	if (!fzn_node_records_list_each(n->records, (const uint8_t *)list, strlen(list), find_one, &f))
		return FZN_NODE_HOSTUP_BACKEND;
	if (!in && !(f.found && f.in))
		return FZN_NODE_HOSTUP_ABSENT;
	change_clock = n->records->now_ms;
	change_floor = f.found ? f.at + 1u : 0u;
	past.now_ms = change_now;
	if (fzn_node_records_list_change(&past, (const uint8_t *)list, strlen(list), (const uint8_t *)member,
	                                 member_len, in, value, value_len)
	    != FZN_NODE_RECORDS_OK)
		return FZN_NODE_HOSTUP_BACKEND;
	if (n->changed)
		n->changed();
	return FZN_NODE_HOSTUP_OK;
}

static fzn_node_hostup_err_t change(const fzn_node_hostup_t *n, const char *member, size_t member_len,
                                  int in, const uint8_t *value, size_t value_len)
{
	return change_in(n, FZN_NODE_HOSTUP_LIST, member, member_len, in, value, value_len);
}

fzn_node_hostup_err_t fzn_node_hostup_add(const fzn_node_hostup_t *n,
                                      const uint8_t target[FZN_NODE_HOSTUP_ID_LEN], const uint8_t *tag,
                                      size_t tag_len, uint64_t from_ms, uint64_t for_ms,
                                      uint64_t every_ms)
{
	char member[MEMBER_MAX], value[FZN_SETTING_VALUE_MAX];
	int len;

	if (!n || !n->records || !n->self || !target || !tag_ok(tag, tag_len) || !for_ms
	    || for_ms > SPAN_MAX_MS || every_ms > SPAN_MAX_MS || (every_ms && for_ms > every_ms))
		return FZN_NODE_HOSTUP_MALFORMED;
	if (!from_ms)
		from_ms = n->records->now_ms ? n->records->now_ms() : 0u;
	/* BY THE ESTATE'S TIME, sec 2251: made on a host an hour behind, one for ten minutes was over before
	 * its target read it, and made two days ahead it woke that machine in two days, for nothing. */
	if (n->ahead_ms) {
		const int64_t ahead = n->ahead_ms();

		from_ms = shifted(from_ms, ahead < 0 ? (uint64_t)-ahead : (uint64_t)ahead, ahead >= 0);
	}
	/* THE ONE LIMIT: the times and the tag within the record's value. */
	len = snprintf(value, sizeof(value), "%llu %llu %llu %.*s", (unsigned long long)from_ms,
	               (unsigned long long)for_ms, (unsigned long long)every_ms, (int)tag_len, (const char *)tag);
	if (len <= 0 || (size_t)len >= sizeof(value))
		return FZN_NODE_HOSTUP_MALFORMED;
	return change(n, member, member_of(target, n->self, tag, tag_len, member), 1,
	              (const uint8_t *)value, (size_t)len);
}

fzn_node_hostup_err_t fzn_node_hostup_remove(const fzn_node_hostup_t *n,
                                         const uint8_t target[FZN_NODE_HOSTUP_ID_LEN],
                                         const uint8_t holder[FZN_NODE_HOSTUP_ID_LEN],
                                         const uint8_t *tag, size_t tag_len)
{
	char member[MEMBER_MAX];

	if (!n || !n->records || !n->self || !target || !tag_ok(tag, tag_len))
		return FZN_NODE_HOSTUP_MALFORMED;
	return change(n, member, member_of(target, holder ? holder : n->self, tag, tag_len, member), 0,
	              NULL, 0);
}

struct walk {
	void (*each)(void *ctx, const fzn_node_hostup_hold_t *h);
	void *ctx;
	int64_t ahead;
	const fzn_node_hostup_t *n;
};

/* WHETHER `h` IS HELD BY A HOST OUT OF THE ESTATE. A hold is its holder's own record, whose
 * whole key it has; one let go by another has that one's, and is no hold. */
static int held_by_out(const fzn_node_hostup_t *n, const fzn_node_hostup_hold_t *h)
{
	return n->out && memcmp(h->by, h->holder, FZN_NODE_HOSTUP_ID_LEN) == 0 && n->out(h->by);
}

static void walk_one(void *ctx, const fzn_node_list_member_t *m)
{
	struct walk *w = ctx;
	fzn_node_hostup_hold_t h;

	if (!hold_of(m, &h) || held_by_out(w->n, &h))
		return;
	h.from_ms = shifted(h.from_ms, w->ahead < 0 ? (uint64_t)-w->ahead : (uint64_t)w->ahead, w->ahead < 0);
	w->each(w->ctx, &h);
}

int fzn_node_hostup_each(const fzn_node_hostup_t *n, void (*each)(void *ctx, const fzn_node_hostup_hold_t *h),
                        void *ctx)
{
	struct walk w;

	if (!n || !n->records || !each)
		return 0;
	w.n = n;
	w.each = each;
	w.ctx = ctx;
	w.ahead = n->ahead_ms ? n->ahead_ms() : 0;
	return fzn_node_records_list_each(n->records, (const uint8_t *)FZN_NODE_HOSTUP_LIST,
	                                  sizeof(FZN_NODE_HOSTUP_LIST) - 1u, walk_one, &w);
}

/* THE FIRST OF THEM, the walk over before anything is written. */
struct out_held {
	const fzn_node_hostup_t *n;
	fzn_node_hostup_hold_t h;
	int found;
};

static void out_one(void *ctx, const fzn_node_list_member_t *m)
{
	struct out_held *o = ctx;
	fzn_node_hostup_hold_t h;

	if (o->found || !hold_of(m, &h) || !held_by_out(o->n, &h))
		return;
	o->h = h;
	o->found = 1;
}

size_t fzn_node_hostup_let_go_out(const fzn_node_hostup_t *n, void (*gone)(void *ctx, const fzn_node_hostup_hold_t *h), void *ctx)
{
	struct out_held o;
	fzn_node_hostup_hold_t last;
	size_t let = 0;

	if (!n || !n->records || !n->out)
		return 0;
	for (;;) {
		memset(&o, 0, sizeof(o));
		o.n = n;
		/* ONE THAT WOULD NOT BE WRITTEN ends it, to be tried again at the next call. */
		if (!fzn_node_records_list_each(n->records, (const uint8_t *)FZN_NODE_HOSTUP_LIST, sizeof(FZN_NODE_HOSTUP_LIST) - 1u,
		                                out_one, &o)
		    || !o.found
		    /* NOR TWICE THE SAME, sec 2297: let go and standing still, it would be tried for ever. */
		    || (let && !memcmp(o.h.target, last.target, sizeof(last.target)) && !memcmp(o.h.holder, last.holder, sizeof(last.holder))
		        && o.h.tag_len == last.tag_len && !memcmp(o.h.tag, last.tag, last.tag_len))
		    || fzn_node_hostup_remove(n, o.h.target, o.h.holder, (const uint8_t *)o.h.tag, o.h.tag_len) != FZN_NODE_HOSTUP_OK)
			return let;
		let++;
		last = o.h;
		if (gone)
			gone(ctx, &o.h);
	}
}

struct standing {
	const uint8_t *target;
	uint64_t now;
	fzn_node_hostup_state_t *out;
};

static void stand_one(void *ctx, const fzn_node_hostup_hold_t *h)
{
	struct standing *s = ctx;
	uint64_t until, next;

	if (memcmp(h->target, s->target, FZN_NODE_HOSTUP_ID_LEN) != 0)
		return;
	if (fzn_node_hostup_hold_stands(h, s->now, &until, &next)) {
		s->out->holding++;
		if (until > s->out->until)
			s->out->until = until;
	} else if (next < s->out->next) {
		s->out->next = next;
	}
}

int fzn_node_hostup_of(const fzn_node_hostup_t *n, const uint8_t target[FZN_NODE_HOSTUP_ID_LEN],
                      uint64_t now, fzn_node_hostup_state_t *out)
{
	struct standing s;

	if (!out)
		return 0;
	memset(out, 0, sizeof(*out));
	out->next = UINT64_MAX;
	if (!target)
		return 0;
	s.target = target;
	s.now = now;
	s.out = out;
	return fzn_node_hostup_each(n, stand_one, &s);
}

int fzn_node_wake_due(uint64_t now, uint64_t heard_ms, uint64_t sent_ms, uint64_t silent_ms)
{
	if (heard_ms && now >= heard_ms && now - heard_ms < silent_ms)
		return 0;
	if (heard_ms && now < heard_ms)
		return 0;
	return !sent_ms || now < sent_ms || now - sent_ms >= FZN_NODE_WAKE_EVERY_MS;
}

void fzn_node_idle_woke(fzn_node_idle_t *s, uint64_t now)
{
	if (!s || !s->started)
		return;
	s->woke = now;
	s->caught_up = 0;
}

int fzn_node_idle_due(fzn_node_idle_t *s, const fzn_node_hostup_state_t *st, uint64_t now,
                      uint64_t idle_ms)
{
	uint64_t from;

	if (!s || !st)
		return 0;
	if (st->holding) {
		s->since = now;
		return 0;
	}
	if (!idle_ms || !s->caught_up)
		return 0;
	/* COUNTED FROM THE LATEST OF: started, caught up, last held. */
	from = s->started;
	if (s->caught_up > from)
		from = s->caught_up;
	if (s->since > from)
		from = s->since;
	if (now < from || now - from < idle_ms)
		return 0;
	/* ONE ABOUT TO START keeps it on, rather than off and woken again. */
	if (st->next != UINT64_MAX && st->next > now && st->next - now < idle_ms)
		return 0;
	if (s->asked && now >= s->asked && now - s->asked < idle_ms)
		return 0;
	s->asked = now;
	return 1;
}

void fzn_node_idle_unsaid(fzn_node_idle_t *s, uint64_t now, uint64_t idle_ms, uint64_t again_ms)
{
	if (s && again_ms < idle_ms && now + again_ms > idle_ms)
		s->asked = now + again_ms - idle_ms;
}

/* ---- the verbs ------------------------------------------------------- */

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

static int is_word(const uint8_t *w, size_t w_len, const char *s)
{
	return w_len == strlen(s) && memcmp(w, s, w_len) == 0;
}

static int target_of(const fzn_node_hostup_t *n, const uint8_t *w, size_t w_len,
                     uint8_t id[FZN_NODE_HOSTUP_ID_LEN])
{
	uint8_t key[FZN_PUBKEY_LEN];

	if (is_word(w, w_len, "self")) {
		memcpy(id, n->self, FZN_NODE_HOSTUP_ID_LEN);
		return 1;
	}
	if (id_of_hex(w, w_len, id))
		return 1;
	if (n->named && n->named(n->named_ctx, w, w_len, key)) {
		memcpy(id, key, FZN_NODE_HOSTUP_ID_LEN);
		return 1;
	}
	return 0;
}

static size_t refused(char *reply, size_t cap, fzn_node_hostup_err_t err)
{
	switch (err) {
	case FZN_NODE_HOSTUP_MALFORMED:
		return say(reply, cap, FZN_REPLY_MALFORMED,
		           "a tag is a-z 0-9 _ -, within a record's 256 bytes with its times; a hold lasts 1 s to ten years, "
		           "and no longer than its period");
	case FZN_NODE_HOSTUP_ABSENT:
		return say(reply, cap, FZN_REPLY_ERROR, "no such hold");
	default:
		return say(reply, cap, FZN_REPLY_ERROR, "the holds could not be read or kept");
	}
}

struct page {
	size_t from, at, shown;
	int more;
	uint64_t now;
	char *out;
	size_t used, room;
};

static void page_one(void *ctx, const fzn_node_hostup_hold_t *h)
{
	struct page *p = ctx;
	char row[FZN_SETTING_VALUE_MAX + 128u], t[ID_HEX + 1u], o[ID_HEX + 1u];
	uint64_t until = 0;
	int len;

	if (p->at++ < p->from || p->more)
		return;
	(void)fzn_node_hostup_hold_stands(h, p->now, &until, NULL);
	(void)id_hex(h->target, t);
	(void)id_hex(h->holder, o);
	t[ID_HEX] = o[ID_HEX] = '\0';
	len = snprintf(row, sizeof(row), " %s,%s,%s,%llu,%llu,%llu,%llu", t, o, h->tag,
	               (unsigned long long)(h->from_ms / 1000u), (unsigned long long)(h->for_ms / 1000u),
	               (unsigned long long)(h->every_ms / 1000u), (unsigned long long)(until / 1000u));
	if (len <= 0 || p->used + (size_t)len >= p->room) {
		p->more = 1;
		return;
	}
	memcpy(p->out + p->used, row, (size_t)len);
	p->used += (size_t)len;
	p->shown++;
}

static size_t list_holds(const fzn_node_hostup_t *n, const uint8_t *at, size_t left, char *reply,
                         size_t cap)
{
	static char detail[FZN_REPLY_MAX];
	struct page p;
	const uint8_t *w;
	size_t w_len, room;
	uint64_t from = 0;
	char head[48];
	int c;

	memset(&p, 0, sizeof(p));
	if (fzn_next_word(&at, &left, &w, &w_len) && (!u64_of(w, w_len, &from) || from > ((size_t)1 << 30)))
		return say(reply, cap, FZN_REPLY_MALFORMED, "list hostup [FROM]");
	room = fzn_reply_ok_room(cap);
	if (room > sizeof(detail))
		room = sizeof(detail);
	p.from = (size_t)from;
	p.now = n->records->now_ms ? n->records->now_ms() : 0u;
	/* THE HEAD'S ROOM KEPT BACK, as its numbers are known only after the rows. */
	p.out = detail + sizeof(head);
	p.room = room > sizeof(head) ? room - sizeof(head) : 0u;
	if (!fzn_node_hostup_each(n, page_one, &p))
		return say(reply, cap, FZN_REPLY_ERROR, "the holds could not be listed");
	c = snprintf(head, sizeof(head), "%zu %zu %d", p.from, p.shown, p.more);
	if (c <= 0 || (size_t)c >= sizeof(head))
		return 0;
	memmove(detail + c, p.out, p.used);
	memcpy(detail, head, (size_t)c);
	return answer(reply, cap, FZN_REPLY_OK, detail, (size_t)c + p.used);
}

static size_t get_hostup(const fzn_node_hostup_t *n, const uint8_t id[FZN_NODE_HOSTUP_ID_LEN],
                       char *reply, size_t cap)
{
	fzn_node_hostup_state_t st;
	char line[96], heard[24] = "-";
	uint64_t ago = 0;
	int c;

	if (!fzn_node_hostup_of(n, id, n->records->now_ms ? n->records->now_ms() : 0u, &st))
		return refused(reply, cap, FZN_NODE_HOSTUP_BACKEND);
	if (n->heard && n->heard(n->heard_ctx, id, &ago))
		(void)snprintf(heard, sizeof(heard), "%llu", (unsigned long long)ago);
	if (st.holding)
		c = snprintf(line, sizeof(line), "held %llu %zu %s", (unsigned long long)(st.until / 1000u),
		             st.holding, heard);
	else if (st.next != UINT64_MAX)
		c = snprintf(line, sizeof(line), "idle %llu %s", (unsigned long long)(st.next / 1000u), heard);
	else
		c = snprintf(line, sizeof(line), "idle - %s", heard);
	return c > 0 && (size_t)c < sizeof(line) ? answer(reply, cap, FZN_REPLY_OK, line, (size_t)c) : 0u;
}

size_t fzn_node_hostup_local(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
                            char *reply, size_t reply_cap)
{
	static const char usage[] = "add hostup TARGET TAG SECONDS [at=SECONDS] [every=SECONDS], "
	                            "remove hostup TARGET TAG [HOLDER], set hostup TARGET on|off, "
	                            "get hostup TARGET, list hostup [FROM]";
	const fzn_node_hostup_t *n = ctx;
	const uint8_t *at, *subject, *w, *tag = NULL;
	size_t left, subject_len, w_len, tag_len = 0;
	uint8_t id[FZN_NODE_HOSTUP_ID_LEN], holder[FZN_NODE_HOSTUP_ID_LEN];
	uint64_t secs = 0, from = 0, every = 0;
	int has_holder = 0;
	fzn_node_hostup_err_t err;

	if (!n || !request || !reply || !request->arg)
		return 0;
	at = request->arg;
	left = request->arg_len;
	if (!fzn_next_word(&at, &left, &subject, &subject_len) || !is_word(subject, subject_len, "hostup"))
		return 0;
	if (request->parsed != FZN_VERB_ADD && request->parsed != FZN_VERB_GET
	    && request->parsed != FZN_VERB_LIST && request->parsed != FZN_VERB_REMOVE
	    && request->parsed != FZN_VERB_SET)
		return 0;
	if (origin != FZN_ORIGIN_SAME_USER)
		return say(reply, reply_cap, FZN_REPLY_DENIED, "hostup holds need this node's own user");
	if (!n->records || !n->records->b || !n->records->verify || !n->self)
		return say(reply, reply_cap, FZN_REPLY_UNSUPPORTED, "no store for records");
	if (request->parsed == FZN_VERB_LIST)
		return list_holds(n, at, left, reply, reply_cap);
	if (!fzn_next_word(&at, &left, &w, &w_len))
		return say(reply, reply_cap, FZN_REPLY_MALFORMED, usage);
	if (!target_of(n, w, w_len, id))
		return say(reply, reply_cap, FZN_REPLY_ERROR, "no such host");
	if (request->parsed == FZN_VERB_GET)
		return fzn_next_word(&at, &left, &w, &w_len) ? say(reply, reply_cap, FZN_REPLY_MALFORMED, usage)
		                                    : get_hostup(n, id, reply, reply_cap);
	/* THE PLAIN SWITCH, sec 1827: on holds it with no end of its own; off lets
	 * that go and asks it to switch off once nothing else holds it. */
	if (request->parsed == FZN_VERB_SET) {
		int on;

		if (!fzn_next_word(&at, &left, &w, &w_len) || !((on = is_word(w, w_len, "on")) || is_word(w, w_len, "off"))
		    || fzn_next_word(&at, &left, &w, &w_len))
			return say(reply, reply_cap, FZN_REPLY_MALFORMED, usage);
		err = on ? fzn_node_hostup_on(n, id) : fzn_node_hostup_off(n, id);
		if (err != FZN_NODE_HOSTUP_OK)
			return refused(reply, reply_cap, err);
		/* OFF ANSWERED OK EITHER WAY, saying the holds that keep it up: a
		 * script turning its machine off goes on, whatever holds stand. */
		if (!on && n->records->now_ms) {
			fzn_node_hostup_state_t st;
			char held[32];
			const int c = fzn_node_hostup_of(n, id, n->records->now_ms(), &st) && st.holding
			                      ? snprintf(held, sizeof(held), "held %zu", st.holding)
			                      : 0;

			if (c > 0 && (size_t)c < sizeof(held))
				return say(reply, reply_cap, FZN_REPLY_OK, held);
		}
		return say(reply, reply_cap, FZN_REPLY_OK, NULL);
	}
	if (!fzn_next_word(&at, &left, &tag, &tag_len))
		return say(reply, reply_cap, FZN_REPLY_MALFORMED, usage);
	if (request->parsed == FZN_VERB_REMOVE) {
		if (fzn_next_word(&at, &left, &w, &w_len)) {
			if (!id_of_hex(w, w_len, holder) || fzn_next_word(&at, &left, &w, &w_len))
				return say(reply, reply_cap, FZN_REPLY_MALFORMED, usage);
			has_holder = 1;
		}
		err = fzn_node_hostup_remove(n, id, has_holder ? holder : NULL, tag, tag_len);
		return err == FZN_NODE_HOSTUP_OK ? say(reply, reply_cap, FZN_REPLY_OK, NULL)
		                               : refused(reply, reply_cap, err);
	}
	if (!fzn_next_word(&at, &left, &w, &w_len) || !u64_of(w, w_len, &secs) || !secs)
		return say(reply, reply_cap, FZN_REPLY_MALFORMED, usage);
	while (fzn_next_word(&at, &left, &w, &w_len)) {
		if (w_len > 3u && memcmp(w, "at=", 3u) == 0 && u64_of(w + 3, w_len - 3u, &from) && from)
			continue;
		if (w_len > 6u && memcmp(w, "every=", 6u) == 0 && u64_of(w + 6, w_len - 6u, &every))
			continue;
		return say(reply, reply_cap, FZN_REPLY_MALFORMED, usage);
	}
	if (secs > SPAN_MAX_MS / 1000u || every > SPAN_MAX_MS / 1000u || from > SPAN_MAX_MS)
		return refused(reply, reply_cap, FZN_NODE_HOSTUP_MALFORMED);
	err = fzn_node_hostup_add(n, id, tag, tag_len, from * 1000u, secs * 1000u, every * 1000u);
	return err == FZN_NODE_HOSTUP_OK ? say(reply, reply_cap, FZN_REPLY_OK, NULL)
	                               : refused(reply, reply_cap, err);
}

/* ---- the plain switch, sec 1827 ------------------------------------------ */

/* `TARGET.HOLDER`: a switch request's key, one a holder per target and list. */
static size_t switch_member(const uint8_t target[FZN_NODE_HOSTUP_ID_LEN],
                            const uint8_t holder[FZN_NODE_HOSTUP_ID_LEN], char out[2u * ID_HEX + 2u])
{
	size_t n = id_hex(target, out);

	out[n++] = '.';
	return n + id_hex(holder, out + n);
}

/* `at` FILED in `list` for `target`, as this holder's record. */
static fzn_node_hostup_err_t switch_file(const fzn_node_hostup_t *n, const char *list,
                                       const uint8_t target[FZN_NODE_HOSTUP_ID_LEN], uint64_t at)
{
	char member[2u * ID_HEX + 2u], value[24];
	int len;

	if (!n || !n->records || !n->self || !target)
		return FZN_NODE_HOSTUP_MALFORMED;
	len = snprintf(value, sizeof(value), "%llu", (unsigned long long)at);
	if (len <= 0 || (size_t)len >= sizeof(value))
		return FZN_NODE_HOSTUP_MALFORMED;
	return change_in(n, list, member, switch_member(target, n->self, member), 1, (const uint8_t *)value,
	                 (size_t)len);
}

/* A REQUEST, ON OR OFF, made now. */
static fzn_node_hostup_err_t switch_request(const fzn_node_hostup_t *n, const char *list,
                                          const uint8_t target[FZN_NODE_HOSTUP_ID_LEN])
{
	if (!n || !n->records || !n->records->now_ms)
		return FZN_NODE_HOSTUP_MALFORMED;
	return switch_file(n, list, target, n->records->now_ms());
}

fzn_node_hostup_err_t fzn_node_hostup_on(const fzn_node_hostup_t *n, const uint8_t target[FZN_NODE_HOSTUP_ID_LEN])
{
	return switch_request(n, FZN_NODE_HOSTUP_ON_LIST, target);
}

fzn_node_hostup_err_t fzn_node_hostup_off(const fzn_node_hostup_t *n, const uint8_t target[FZN_NODE_HOSTUP_ID_LEN])
{
	return switch_request(n, FZN_NODE_HOSTUP_OFF_LIST, target);
}

struct switch_find {
	char target[ID_HEX];
	uint64_t newest;
};

static void switch_one(void *ctx, const fzn_node_list_member_t *m)
{
	struct switch_find *f = ctx;
	uint64_t at = 0;

	if (!m->in || m->member_len != 2u * ID_HEX + 1u || memcmp(m->member, f->target, ID_HEX) != 0
	    || m->member[ID_HEX] != '.' || !u64_of(m->value, m->value_len, &at))
		return;
	if (at > f->newest)
		f->newest = at;
}

static uint64_t newest_in(const fzn_node_hostup_t *n, const char *list, const uint8_t target[FZN_NODE_HOSTUP_ID_LEN]);

fzn_node_hostup_err_t fzn_node_hostup_woke(const fzn_node_hostup_t *n, const uint8_t target[FZN_NODE_HOSTUP_ID_LEN])
{
	return switch_request(n, FZN_NODE_HOSTUP_WOKE_LIST, target);
}

uint64_t fzn_node_hostup_woken(const fzn_node_hostup_t *n, const uint8_t target[FZN_NODE_HOSTUP_ID_LEN])
{
	return newest_in(n, FZN_NODE_HOSTUP_WOKE_LIST, target);
}

int fzn_node_hostup_serve(const fzn_node_hostup_t *n)
{
	const uint64_t on_at = n && n->self ? fzn_node_hostup_switched(n, n->self, 1) : 0u;

	/* BY THE REQUEST'S OWN STAMP: this host's clock may be behind its writer's. */
	return on_at && on_at > newest_in(n, FZN_NODE_HOSTUP_SERVED_LIST, n->self)
	       && switch_file(n, FZN_NODE_HOSTUP_SERVED_LIST, n->self, on_at) == FZN_NODE_HOSTUP_OK;
}

int fzn_node_hostup_on_wanted(const fzn_node_hostup_t *n, const uint8_t target[FZN_NODE_HOSTUP_ID_LEN], uint64_t now,
                              uint64_t wakes_ms)
{
	const uint64_t on_at = fzn_node_hostup_switched(n, target, 1);

	return on_at && on_at > fzn_node_hostup_switched(n, target, 0) && (now < on_at || now - on_at < wakes_ms)
	       && on_at > newest_in(n, FZN_NODE_HOSTUP_SERVED_LIST, target);
}

uint64_t fzn_node_hostup_switched(const fzn_node_hostup_t *n, const uint8_t target[FZN_NODE_HOSTUP_ID_LEN], int on)
{
	return newest_in(n, on ? FZN_NODE_HOSTUP_ON_LIST : FZN_NODE_HOSTUP_OFF_LIST, target);
}

static uint64_t newest_in(const fzn_node_hostup_t *n, const char *list, const uint8_t target[FZN_NODE_HOSTUP_ID_LEN])
{
	struct switch_find f;

	if (!n || !n->records || !target)
		return 0;
	memset(&f, 0, sizeof(f));
	(void)id_hex(target, f.target);
	if (!fzn_node_records_list_each(n->records, (const uint8_t *)list, strlen(list), switch_one, &f))
		return 0;
	return f.newest;
}
