/* See alarms.h. */

#include "alarms.h"
#include "../hex/hex.h"
#include "../local/escape.h"
#include "named.h" /* fzn_sha256 */
#include "../state/setting.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* THE SAME BUT FOR ITS FIGURES: a count or a time in it moved, no word. */
static int figures_alone(const char *a, const char *b)
{
	while (*a || *b) {
		const int da = *a >= '0' && *a <= '9', db = *b >= '0' && *b <= '9';

		if (da && db) {
			while (*a >= '0' && *a <= '9')
				a++;
			while (*b >= '0' && *b <= '9')
				b++;
		} else if (*a++ != *b++) {
			return 0;
		}
	}
	return 1;
}

#define ID_HEX (2u * FZN_NODE_ALARM_ID_LEN)
#define MEMBER_MAX (ID_HEX + 1u + ID_HEX)
#define OWN_PREFIX "fzn."

static int subject_ok(const char *s, size_t n)
{
	size_t i;

	if (!s || !n || n > FZN_NODE_ALARM_SUBJECT_MAX)
		return 0;
	for (i = 0; i < n; i++)
		if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= '0' && s[i] <= '9') || s[i] == '.'
		      || s[i] == '_' || s[i] == '-'))
			return 0;
	return 1;
}

static int level_ok(int level)
{
	return level == FZN_NODE_ALARM_CRITICAL || level == FZN_NODE_ALARM_ERROR
	       || level == FZN_NODE_ALARM_WARNING || level == FZN_NODE_ALARM_NOTE;
}

/* A SENTENCE: UTF-8 that draws and hides nothing, as the record's value
 * is (sec 2087), where it was printable ASCII. */
static int text_ok(const char *s, size_t n)
{
	return s && n && n <= FZN_NODE_ALARM_TEXT_MAX && fzn_setting_value_ok((const uint8_t *)s, n);
}

/* `HOST.DIGEST`: the host's first bytes and the subject's SHA-256's, in hex. */
static size_t member_of(const uint8_t host[FZN_NODE_ALARM_ID_LEN], const char *subject, size_t n,
                        char out[MEMBER_MAX])
{
	uint8_t d[FZN_SHA256_LEN];
	size_t i;

	fzn_sha256(subject, n, d);
	for (i = 0; i < FZN_NODE_ALARM_ID_LEN; i++) {
		fzn_hex_byte(host[i], out + 2u * i);
		fzn_hex_byte(d[i], out + ID_HEX + 1u + 2u * i);
	}
	out[ID_HEX] = '.';
	return MEMBER_MAX;
}

static int id_of_hex(const char *w, size_t n, uint8_t id[FZN_NODE_ALARM_ID_LEN])
{
	size_t i;

	if (n < ID_HEX)
		return 0;
	for (i = 0; i < ID_HEX; i++)
		if (fzn_hex_digit(w[i]) < 0)
			return 0;
	for (i = 0; i < FZN_NODE_ALARM_ID_LEN; i++)
		id[i] = (uint8_t)((fzn_hex_digit(w[2u * i]) << 4) | fzn_hex_digit(w[2u * i + 1u]));
	return 1;
}

/* A LIST MEMBER as an alarm: 1 when it is one, and in. */
static int alarm_of(const fzn_node_list_member_t *m, fzn_node_alarm_t *x)
{
	const char *v = (const char *)m->value, *end = v + m->value_len, *sp;
	size_t subject_len;
	uint64_t since = 0;

	char again[MEMBER_MAX];
	const char *subject;

	memset(x, 0, sizeof(*x));
	if (!m->in || m->member_len != MEMBER_MAX || m->member[ID_HEX] != '.'
	    || !id_of_hex(m->member, ID_HEX, x->host) || m->value_len < 5u || v[1] != ' ' || !level_ok(v[0]))
		return 0;
	x->level = (fzn_node_alarm_level_t)v[0];
	for (v += 2; v < end && *v >= '0' && *v <= '9' && since < UINT64_MAX / 10u; v++)
		since = since * 10u + (uint64_t)(*v - '0');
	if (v >= end || *v != ' ' || !since)
		return 0;
	/* THE SUBJECT, a word, then the sentence. */
	subject = ++v;
	while (v < end && *v != ' ')
		v++;
	subject_len = (size_t)(v - subject);
	if (v >= end || !subject_ok(subject, subject_len))
		return 0;
	sp = v + 1;
	if (!text_ok(sp, (size_t)(end - sp)))
		return 0;
	/* THE KEY IS THIS SUBJECT'S: a value under another's key is none. */
	(void)member_of(x->host, subject, subject_len, again);
	if (memcmp(again, m->member, MEMBER_MAX) != 0)
		return 0;
	memcpy(x->subject, subject, subject_len);
	memcpy(x->text, sp, (size_t)(end - sp));
	x->since = since;
	return 1;
}

struct one {
	const char *member;
	size_t member_len;
	int found, in;
	uint64_t at;
	fzn_node_list_member_t row;
};

static void find_one(void *ctx, const fzn_node_list_member_t *m)
{
	struct one *f = ctx;

	if (m->member_len == f->member_len && memcmp(m->member, f->member, f->member_len) == 0) {
		f->found = 1;
		f->in = m->in;
		f->at = m->at;
		f->row = *m;
	}
}

static int find(const fzn_node_alarms_t *a, const char *list, const char *member, size_t len,
                struct one *f)
{
	memset(f, 0, sizeof(*f));
	f->member = member;
	f->member_len = len;
	return fzn_node_records_list_each(a->records, (const uint8_t *)list, strlen(list), find_one, f);
}

/* PAST THE NEWEST RECORD OF ITS KEY, as an object's and a hold's are. */
static uint64_t (*change_clock)(void);
static uint64_t change_floor;

static uint64_t change_now(void)
{
	uint64_t now = change_clock ? change_clock() : 0u;

	return now > change_floor ? now : change_floor;
}

static int change(const fzn_node_alarms_t *a, const char *list, const char *member, size_t len,
                  const struct one *f, int in, const char *value, size_t value_len)
{
	fzn_node_records_t past = *a->records;

	change_clock = a->records->now_ms;
	change_floor = f->found ? f->at + 1u : 0u;
	past.now_ms = change_now;
	if (fzn_node_records_list_change(&past, (const uint8_t *)list, strlen(list),
	                                 (const uint8_t *)member, len, in, (const uint8_t *)value,
	                                 value_len)
	    != FZN_NODE_RECORDS_OK)
		return -1;
	if (a->changed)
		a->changed();
	return 1;
}

struct since_of {
	const char *member; /* this host's own */
	uint64_t after, since;
};

/* THE OLDEST SINCE OF THE SAME SUBJECT, said by whichever host and standing. */
static void since_one(void *ctx, const fzn_node_list_member_t *m)
{
	struct since_of *o = ctx;
	fzn_node_alarm_t x;

	if (m->in && m->member_len == MEMBER_MAX && memcmp(m->member + ID_HEX, o->member + ID_HEX, 1u + ID_HEX) == 0
	    && alarm_of(m, &x) && x.since > o->after && (!o->since || x.since < o->since))
		o->since = x.since;
}

/* `after` for `fzn_node_alarms_pass_since`, 0 for none; `pass` for a pass's
 * own, whose figures wait. */
static int raise_after(const fzn_node_alarms_t *a, const char *subject, fzn_node_alarm_level_t level,
                       const char *text, uint64_t after, int pass)
{
	char member[MEMBER_MAX], value[FZN_SETTING_VALUE_MAX];
	fzn_node_alarm_t was;
	struct one f;
	size_t n, len;
	uint64_t since;
	int c;

	if (!a || !a->records || !a->self || !subject || !text || !level_ok(level))
		return -1;
	n = strlen(subject);
	len = strlen(text);
	if (!subject_ok(subject, n) || !text_ok(text, len))
		return -1;
	n = member_of(a->self, subject, n, member);
	if (!find(a, FZN_NODE_ALARM_LIST, member, n, &f))
		return -1;
	since = a->records->now_ms ? a->records->now_ms() : 0u;
	if (f.found && f.in && alarm_of(&f.row, &was)) {
		if (was.level == level && strcmp(was.text, text) == 0)
			return 0;
		/* A FIGURE THAT MOVES is no change worth a record to every host:
		 * minutes counted in a sentence wrote one a minute, sec 2166. */
		if (pass && was.level == level && since >= f.at && since - f.at < a->figures_ms && figures_alone(was.text, text))
			return 0;
		since = was.since;
	} else if (after) {
		struct since_of o = { member, after, 0 };

		if (fzn_node_records_list_each(a->records, (const uint8_t *)FZN_NODE_ALARM_LIST,
		                               sizeof(FZN_NODE_ALARM_LIST) - 1u, since_one, &o)
		    && o.since && o.since < since)
			since = o.since;
	}
	if (!since)
		since = 1u;
	/* THE ONE LIMIT: subject and sentence within the record's value. */
	c = snprintf(value, sizeof(value), "%c %llu %s %s", (char)level, (unsigned long long)since, subject,
	             text);
	if (c <= 0 || (size_t)c >= sizeof(value))
		return -1;
	return change(a, FZN_NODE_ALARM_LIST, member, n, &f, 1, value, (size_t)c);
}

int fzn_node_alarm_raise(const fzn_node_alarms_t *a, const char *subject,
                         fzn_node_alarm_level_t level, const char *text)
{
	return raise_after(a, subject, level, text, 0, 0);
}

int fzn_node_alarm_clear(const fzn_node_alarms_t *a, const char *subject)
{
	char member[MEMBER_MAX];
	struct one f;
	size_t n;

	if (!a || !a->records || !a->self || !subject || !subject_ok(subject, strlen(subject)))
		return -1;
	n = member_of(a->self, subject, strlen(subject), member);
	if (!find(a, FZN_NODE_ALARM_LIST, member, n, &f))
		return -1;
	if (!(f.found && f.in))
		return 0;
	return change(a, FZN_NODE_ALARM_LIST, member, n, &f, 0, NULL, 0);
}

int fzn_node_alarm_set(const fzn_node_alarms_t *a, const char *subject,
                       fzn_node_alarm_level_t level, const char *text)
{
	return level == FZN_NODE_ALARM_CLEAR ? fzn_node_alarm_clear(a, subject)
	                                     : fzn_node_alarm_raise(a, subject, level, text);
}

/* ---- seen, and the walk ---------------------------------------------- */

struct seen_row {
	char member[MEMBER_MAX + 1u];
	uint64_t since;
};

struct seen_set {
	struct seen_row *rows;
	size_t n, cap;
};

static void seen_one(void *ctx, const fzn_node_list_member_t *m)
{
	struct seen_set *s = ctx;
	uint64_t since = 0;
	size_t i;

	if (!m->in || m->member_len > MEMBER_MAX)
		return;
	for (i = 0; i < m->value_len && m->value[i] >= '0' && m->value[i] <= '9'; i++)
		since = since * 10u + (uint64_t)(m->value[i] - '0');
	if (s->n == s->cap) {
		size_t cap = s->cap ? 2u * s->cap : 16u;
		struct seen_row *grown = realloc(s->rows, cap * sizeof(*grown));

		if (!grown)
			return;
		s->rows = grown;
		s->cap = cap;
	}
	memcpy(s->rows[s->n].member, m->member, m->member_len);
	s->rows[s->n].member[m->member_len] = '\0';
	s->rows[s->n].since = since;
	s->n++;
}

/* WHAT EVERY HOST THAT SEES IT SAYS ALIKE, being about another device, a
 * group or the estate, and not about the one that says it. */
static int alike(const char *subject)
{
	static const char *const ABOUT[] = { "contact.fight.", "contact.twin.", "group.host-out.", "hostup.wake.",
		                             "messages.taken-out.", "silent.", "trust", "twin.", "version." };
	size_t i;

	if (strncmp(subject, OWN_PREFIX, sizeof(OWN_PREFIX) - 1u) != 0 || strcmp(subject, OWN_PREFIX "trust.self") == 0)
		return 0;
	for (i = 0; i < sizeof(ABOUT) / sizeof(ABOUT[0]); i++)
		if (strncmp(subject + sizeof(OWN_PREFIX) - 1u, ABOUT[i], strlen(ABOUT[i])) == 0)
			return 1;
	return 0;
}

struct walk {
	const struct seen_set *seen;
	void (*each)(void *ctx, const fzn_node_alarm_t *x);
	void *ctx;
};

static void walk_one(void *ctx, const fzn_node_list_member_t *m)
{
	struct walk *w = ctx;
	fzn_node_alarm_t x;
	size_t i;

	if (!alarm_of(m, &x))
		return;
	/* SEEN WHOEVER SAYS IT NOW, sec 2166: what several hosts would say alike is
	 * said by one, and by another when that one goes, with the same SINCE. */
	for (i = 0; i < w->seen->n; i++)
		if (strcmp(w->seen->rows[i].member, m->member) == 0
		    || (alike(x.subject) && strlen(w->seen->rows[i].member) == MEMBER_MAX
		        && strcmp(w->seen->rows[i].member + ID_HEX, m->member + ID_HEX) == 0))
			x.seen |= w->seen->rows[i].since == x.since;
	w->each(w->ctx, &x);
}

int fzn_node_alarms_each(const fzn_node_alarms_t *a,
                         void (*each)(void *ctx, const fzn_node_alarm_t *x), void *ctx)
{
	struct seen_set seen;
	struct walk w;
	int ok;

	if (!a || !a->records || !each)
		return 0;
	memset(&seen, 0, sizeof(seen));
	if (!fzn_node_records_list_each(a->records, (const uint8_t *)FZN_NODE_ALARM_SEEN_LIST,
	                                sizeof(FZN_NODE_ALARM_SEEN_LIST) - 1u, seen_one, &seen)) {
		free(seen.rows);
		return 0;
	}
	w.seen = &seen;
	w.each = each;
	w.ctx = ctx;
	ok = fzn_node_records_list_each(a->records, (const uint8_t *)FZN_NODE_ALARM_LIST,
	                                sizeof(FZN_NODE_ALARM_LIST) - 1u, walk_one, &w);
	free(seen.rows);
	return ok;
}

/* ---- a pass of the daemon's checks ------------------------------------ */

struct said {
	char subject[FZN_NODE_ALARM_SUBJECT_MAX + 1u];
	fzn_node_alarm_level_t level;
	char text[FZN_NODE_ALARM_TEXT_MAX + 1u];
	uint64_t after;
};

static struct said *pass_said;
static size_t pass_n, pass_cap;

void fzn_node_alarms_pass_begin(void)
{
	pass_n = 0;
}

void fzn_node_alarms_pass_since(uint64_t after)
{
	if (pass_n)
		pass_said[pass_n - 1u].after = after;
}

void fzn_node_alarms_pass_say(const char *subject, fzn_node_alarm_level_t level, const char *fmt, ...)
{
	va_list ap;
	size_t n;

	if (!subject || !fmt || !level_ok(level) || (n = strlen(subject)) > FZN_NODE_ALARM_SUBJECT_MAX)
		return;
	if (pass_n == pass_cap) {
		size_t cap = pass_cap ? 2u * pass_cap : 16u;
		struct said *grown = realloc(pass_said, cap * sizeof(*grown));

		if (!grown)
			return;
		pass_said = grown;
		pass_cap = cap;
	}
	/* THE RECORD'S VALUE HOLDS `L SINCE SUBJECT TEXT`: the sentence cut to
	 * what is left after the rest at its longest, so a check is said shorter
	 * rather than refused at the write and not said at all. */
	{
		const size_t fixed = 1u + 1u + 20u + 1u + n + 1u;
		char said[FZN_NODE_ALARM_TEXT_MAX + 1u], *to = pass_said[pass_n].text;
		size_t room, i, o = 0, said_len;
		int whole;

		if (fixed >= FZN_SETTING_VALUE_MAX)
			return;
		room = FZN_SETTING_VALUE_MAX - fixed;
		memcpy(pass_said[pass_n].subject, subject, n + 1u);
		pass_said[pass_n].level = level;
		pass_said[pass_n].after = 0;
		va_start(ap, fmt);
		(void)vsnprintf(said, sizeof(said), fmt, ap);
		va_end(ap);
		/* A NAME PAST ASCII AS IT STANDS, sec 2087, the record's value
		 * being UTF-8 that draws: "\xc3\x85sa Berg has heard from a device
		 * you took out" said, where sec 2078 wrote it %c3%85. Cut whole,
		 * never inside a character; one that would not draw, or hides, is
		 * written %XX, byte by byte, so the sentence is said rather than
		 * refused at the write. */
		said_len = strlen(said);
		whole = fzn_setting_value_ok((const uint8_t *)said, said_len);
		for (i = 0; i < said_len;) {
			size_t at = i, k;
			const uint32_t c = fzn_text_next_cp((const unsigned char *)said, said_len, &at);
			const int shown = whole || (c && fzn_setting_value_ok((const uint8_t *)said + i, at - i));

			if (o + (shown ? at - i : 3u * (at - i)) > room)
				break;
			for (k = i; k < at; k++) {
				const uint8_t b = (uint8_t)said[k];

				if (shown) {
					to[o++] = (char)b;
				} else {
					static const char HEX[] = "0123456789abcdef";

					to[o++] = '%';
					to[o++] = HEX[b >> 4];
					to[o++] = HEX[b & 15u];
				}
			}
			i = at;
		}
		/* A CUT BETWEEN AN EMOJI'S JOINER AND ITS PICTURE leaves a joiner
		 * that hides: the characters before it go too. */
		while (o && !fzn_setting_value_ok((const uint8_t *)to, o)) {
			do
				o--;
			while (o && ((uint8_t)to[o] & 0xc0u) == 0x80u);
		}
		to[o] = '\0';
	}
	pass_n++;
}

struct stale {
	const uint8_t *self;
	char (*subjects)[FZN_NODE_ALARM_SUBJECT_MAX + 1u];
	size_t n, cap;
};

static void stale_one(void *ctx, const fzn_node_alarm_t *x)
{
	struct stale *s = ctx;
	size_t i;

	if (memcmp(x->host, s->self, FZN_NODE_ALARM_ID_LEN) != 0
	    || strncmp(x->subject, OWN_PREFIX, sizeof(OWN_PREFIX) - 1u) != 0)
		return;
	for (i = 0; i < pass_n; i++)
		if (strcmp(pass_said[i].subject, x->subject) == 0)
			return;
	if (s->n == s->cap) {
		size_t cap = s->cap ? 2u * s->cap : 8u;
		void *grown = realloc(s->subjects, cap * sizeof(*s->subjects));

		if (!grown)
			return;
		s->subjects = grown;
		s->cap = cap;
	}
	memcpy(s->subjects[s->n++], x->subject, sizeof(x->subject));
}

size_t fzn_node_alarms_pass_end(const fzn_node_alarms_t *a, int clear)
{
	struct stale s;
	size_t i, written = 0;

	if (!a || !a->records || !a->self)
		return 0;
	for (i = 0; i < pass_n; i++)
		if (raise_after(a, pass_said[i].subject, pass_said[i].level, pass_said[i].text, pass_said[i].after, 1) == 1)
			written++;
	memset(&s, 0, sizeof(s));
	s.self = a->self;
	/* CLEARED, every one of this host's own the checks did not say. */
	if (clear && fzn_node_alarms_each(a, stale_one, &s))
		for (i = 0; i < s.n; i++)
			if (fzn_node_alarm_clear(a, s.subjects[i]) == 1)
				written++;
	free(s.subjects);
	return written;
}

/* ---- the verbs ------------------------------------------------------- */

static int word(const uint8_t **at, size_t *left, const uint8_t **w, size_t *w_len)
{
	size_t i = 0;

	while (*left && **at == ' ') {
		(*at)++;
		(*left)--;
	}
	if (!*left)
		return 0;
	while (i < *left && (*at)[i] != ' ')
		i++;
	*w = *at;
	*w_len = i;
	*at += i;
	*left -= i;
	return 1;
}

static int is_word(const uint8_t *w, size_t w_len, const char *s)
{
	return w_len == strlen(s) && memcmp(w, s, w_len) == 0;
}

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

static const char *level_word(fzn_node_alarm_level_t l)
{
	return l == FZN_NODE_ALARM_CRITICAL ? "critical"
	       : l == FZN_NODE_ALARM_ERROR  ? "error"
	       : l == FZN_NODE_ALARM_WARNING ? "warning"
	                                    : "note";
}

static fzn_node_alarm_level_t level_of(const uint8_t *w, size_t n)
{
	return is_word(w, n, "critical") ? FZN_NODE_ALARM_CRITICAL
	       : is_word(w, n, "error")  ? FZN_NODE_ALARM_ERROR
	       : is_word(w, n, "warning") ? FZN_NODE_ALARM_WARNING
	       : is_word(w, n, "note")    ? FZN_NODE_ALARM_NOTE
	                                  : FZN_NODE_ALARM_CLEAR;
}

/* SAID ALIKE BY SEVERAL HOSTS, LISTED ONCE, sec 2166: a machine gone silent was a
 * row of every other machine's, and a person marked each. */
struct fold_row {
	char subject[FZN_NODE_ALARM_SUBJECT_MAX + 1u];
	uint8_t host[FZN_NODE_ALARM_ID_LEN];
	int bad; /* 0 critical to 3 a note */
	uint64_t since;
	int seen;
};

struct fold {
	struct fold_row *rows;
	size_t n, cap;
	int short_of_memory;
};

static int badness(fzn_node_alarm_level_t l)
{
	return l == FZN_NODE_ALARM_CRITICAL ? 0 : l == FZN_NODE_ALARM_ERROR ? 1 : l == FZN_NODE_ALARM_WARNING ? 2 : 3;
}

static void fold_one(void *ctx, const fzn_node_alarm_t *x)
{
	struct fold *f = ctx;
	struct fold_row *r;

	if (!alike(x->subject) || f->short_of_memory)
		return;
	if (f->n == f->cap) {
		const size_t cap = f->cap ? 2u * f->cap : 16u;
		struct fold_row *grown = realloc(f->rows, cap * sizeof(*grown));

		if (!grown) {
			f->short_of_memory = 1;
			return;
		}
		f->rows = grown;
		f->cap = cap;
	}
	r = &f->rows[f->n++];
	memcpy(r->subject, x->subject, sizeof(r->subject));
	memcpy(r->host, x->host, sizeof(r->host));
	r->bad = badness(x->level);
	r->since = x->since;
	r->seen = x->seen;
}

static int fold_order(const void *a, const void *b)
{
	const struct fold_row *x = a, *y = b;
	const int c = strcmp(x->subject, y->subject);

	return c ? c
	       : x->bad != y->bad ? x->bad - y->bad
	       : x->since != y->since ? (x->since < y->since ? -1 : 1)
	                              : memcmp(x->host, y->host, sizeof(x->host));
}

/* THE WORST OF EACH, then the one that has stood longest; seen where one as bad was. */
static void fold_close(struct fold *f)
{
	size_t i, kept = 0;

	if (f->n)
		qsort(f->rows, f->n, sizeof(*f->rows), fold_order);
	for (i = 0; i < f->n; i++) {
		if (kept && strcmp(f->rows[kept - 1u].subject, f->rows[i].subject) == 0) {
			if (f->rows[i].bad == f->rows[kept - 1u].bad)
				f->rows[kept - 1u].seen |= f->rows[i].seen;
		} else {
			if (kept != i)
				f->rows[kept] = f->rows[i];
			kept++;
		}
	}
	f->n = kept;
}

/* THE ROW THAT SPEAKS for `x`: `x`'s own, or NULL where another host's does. */
static const struct fold_row *fold_of(const struct fold *f, const fzn_node_alarm_t *x)
{
	size_t lo = 0, hi = f->n;

	while (lo < hi) {
		const size_t mid = lo + (hi - lo) / 2u;
		const int c = strcmp(f->rows[mid].subject, x->subject);

		if (!c)
			return memcmp(f->rows[mid].host, x->host, sizeof(x->host)) == 0 ? &f->rows[mid] : NULL;
		if (c < 0)
			lo = mid + 1u;
		else
			hi = mid;
	}
	return NULL;
}

struct page {
	const struct fold *fold;
	size_t from, at, shown;
	int more;
	char *out;
	size_t used, room;
};

static void page_one(void *ctx, const fzn_node_alarm_t *x)
{
	struct page *p = ctx;
	char row[FZN_NODE_ALARM_SUBJECT_MAX + FZN_NODE_ALARM_TEXT_MAX * 3u + 128u], host[ID_HEX + 1u];
	const struct fold_row *alone = NULL;
	size_t i, written = 0;
	int len;

	if (p->fold && alike(x->subject) && !(alone = fold_of(p->fold, x)))
		return;
	if (p->at++ < p->from || p->more)
		return;
	for (i = 0; i < FZN_NODE_ALARM_ID_LEN; i++)
		fzn_hex_byte(x->host[i], host + 2u * i);
	host[ID_HEX] = '\0';
	len = snprintf(row, sizeof(row), " %s,%s,%s,%llu,%d,", host, x->subject, level_word(x->level),
	               (unsigned long long)(x->since / 1000u), alone ? alone->seen : x->seen);
	if (len <= 0 || (size_t)len >= sizeof(row))
		return;
	(void)fzn_escape((const uint8_t *)x->text, strlen(x->text), row + len, sizeof(row) - (size_t)len,
	                 &written);
	len += (int)written;
	if (p->used + (size_t)len >= p->room) {
		p->more = 1;
		return;
	}
	memcpy(p->out + p->used, row, (size_t)len);
	p->used += (size_t)len;
	p->shown++;
}

static size_t list_alarms(const fzn_node_alarms_t *a, const uint8_t *at, size_t left, char *reply,
                          size_t cap)
{
	static char detail[FZN_REPLY_MAX];
	struct fold fold = { NULL, 0, 0, 0 };
	struct page p;
	const uint8_t *w;
	size_t w_len, i, room;
	char head[48];
	int c;

	memset(&p, 0, sizeof(p));
	if (word(&at, &left, &w, &w_len))
		for (i = 0; i < w_len; i++) {
			if (w[i] < '0' || w[i] > '9' || p.from > ((size_t)1 << 30))
				return say(reply, cap, FZN_REPLY_MALFORMED, "list alarm [FROM]");
			p.from = p.from * 10u + (size_t)(w[i] - '0');
		}
	room = fzn_reply_ok_room(cap);
	if (room > sizeof(detail))
		room = sizeof(detail);
	p.out = detail + sizeof(head);
	p.room = room > sizeof(head) ? room - sizeof(head) : 0u;
	/* SHORT OF MEMORY, each host's is listed as it stands, rather than none. */
	if (fzn_node_alarms_each(a, fold_one, &fold) && !fold.short_of_memory) {
		fold_close(&fold);
		p.fold = &fold;
	}
	i = (size_t)fzn_node_alarms_each(a, page_one, &p);
	free(fold.rows);
	if (!i)
		return say(reply, cap, FZN_REPLY_ERROR, "the alarms could not be listed");
	c = snprintf(head, sizeof(head), "%zu %zu %d", p.from, p.shown, p.more);
	if (c <= 0 || (size_t)c >= sizeof(head))
		return 0;
	memmove(detail + c, p.out, p.used);
	memcpy(detail, head, (size_t)c);
	return answer(reply, cap, FZN_REPLY_OK, detail, (size_t)c + p.used);
}

static size_t mark_seen(const fzn_node_alarms_t *a, const uint8_t *host, size_t host_len,
                        const uint8_t *subject, size_t subject_len, char *reply, size_t cap)
{
	char member[MEMBER_MAX], value[24];
	uint8_t id[FZN_NODE_ALARM_ID_LEN];
	fzn_node_alarm_t x;
	struct one f, s;
	size_t n;
	int c;

	if (host_len != ID_HEX || !id_of_hex((const char *)host, host_len, id)
	    || !subject_ok((const char *)subject, subject_len))
		return say(reply, cap, FZN_REPLY_MALFORMED, "set alarm HOST SUBJECT seen");
	n = member_of(id, (const char *)subject, subject_len, member);
	if (!find(a, FZN_NODE_ALARM_LIST, member, n, &f) || !find(a, FZN_NODE_ALARM_SEEN_LIST, member, n, &s))
		return say(reply, cap, FZN_REPLY_ERROR, "the alarms could not be read");
	if (!f.found || !alarm_of(&f.row, &x))
		return say(reply, cap, FZN_REPLY_ERROR, "no such alarm");
	c = snprintf(value, sizeof(value), "%llu", (unsigned long long)x.since);
	if (c <= 0 || (size_t)c >= sizeof(value))
		return 0;
	return change(a, FZN_NODE_ALARM_SEEN_LIST, member, n, &s, 1, value, (size_t)c) == 1
	               ? say(reply, cap, FZN_REPLY_OK, NULL)
	               : say(reply, cap, FZN_REPLY_ERROR, "not kept");
}

size_t fzn_node_alarms_local(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
                             char *reply, size_t reply_cap)
{
	static const char usage[] = "list alarm [FROM], add alarm SUBJECT LEVEL TEXT..., "
	                            "remove alarm SUBJECT, set alarm HOST SUBJECT seen";
	const fzn_node_alarms_t *a = ctx;
	const uint8_t *at, *subject, *w, *s = NULL, *l = NULL;
	size_t left, subject_len, w_len, s_len = 0, l_len = 0;
	char subject_text[FZN_NODE_ALARM_SUBJECT_MAX + 1u], text[FZN_NODE_ALARM_TEXT_MAX + 1u];
	fzn_node_alarm_level_t level;
	int rc;

	if (!a || !request || !reply || !request->arg)
		return 0;
	at = request->arg;
	left = request->arg_len;
	if (!word(&at, &left, &subject, &subject_len) || !is_word(subject, subject_len, "alarm"))
		return 0;
	if (request->parsed != FZN_VERB_ADD && request->parsed != FZN_VERB_SET
	    && request->parsed != FZN_VERB_LIST && request->parsed != FZN_VERB_REMOVE)
		return 0;
	if (origin != FZN_ORIGIN_SAME_USER)
		return say(reply, reply_cap, FZN_REPLY_DENIED, "alarms need this node's own user");
	if (!a->records || !a->records->b || !a->records->verify || !a->self)
		return say(reply, reply_cap, FZN_REPLY_UNSUPPORTED, "no store for records");
	if (request->parsed == FZN_VERB_LIST)
		return list_alarms(a, at, left, reply, reply_cap);
	if (request->parsed == FZN_VERB_SET) {
		if (!word(&at, &left, &w, &w_len) || !word(&at, &left, &s, &s_len) || !word(&at, &left, &l, &l_len)
		    || !is_word(l, l_len, "seen") || word(&at, &left, &l, &l_len))
			return say(reply, reply_cap, FZN_REPLY_MALFORMED, usage);
		return mark_seen(a, w, w_len, s, s_len, reply, reply_cap);
	}
	if (!word(&at, &left, &s, &s_len) || s_len > FZN_NODE_ALARM_SUBJECT_MAX)
		return say(reply, reply_cap, FZN_REPLY_MALFORMED, usage);
	memcpy(subject_text, s, s_len);
	subject_text[s_len] = '\0';
	/* FUZZNET'S OWN ARE ITS CHECKS': a program raising one would see it cleared
	 * at the next pass, and clearing one would hide what is still wrong. */
	if (strncmp(subject_text, OWN_PREFIX, sizeof(OWN_PREFIX) - 1u) == 0)
		return say(reply, reply_cap, FZN_REPLY_DENIED, "fzn. alarms are fuzznet's own checks'");
	if (request->parsed == FZN_VERB_REMOVE) {
		if (word(&at, &left, &w, &w_len))
			return say(reply, reply_cap, FZN_REPLY_MALFORMED, usage);
		rc = fzn_node_alarm_clear(a, subject_text);
	} else {
		if (!word(&at, &left, &l, &l_len) || (level = level_of(l, l_len)) == FZN_NODE_ALARM_CLEAR)
			return say(reply, reply_cap, FZN_REPLY_MALFORMED, usage);
		while (left && *at == ' ') {
			at++;
			left--;
		}
		if (!left || left > FZN_NODE_ALARM_TEXT_MAX)
			return say(reply, reply_cap, FZN_REPLY_MALFORMED, "a sentence of 1 to 160 characters");
		memcpy(text, at, left);
		text[left] = '\0';
		rc = fzn_node_alarm_raise(a, subject_text, level, text);
	}
	return rc < 0 ? say(reply, reply_cap, FZN_REPLY_MALFORMED,
	                    "a subject is a-z 0-9 . _ -, a sentence printable, the two within a record's 256 bytes")
	              : say(reply, reply_cap, FZN_REPLY_OK, NULL);
}
