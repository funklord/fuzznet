/* See task.h. */
#include "task.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "responsible.h"

static int name_char(char c)
{
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
}

int fzn_task_name_ok(const char *name, size_t len)
{
	size_t i;

	if (!name || !len || len > FZN_TASK_NAME_MAX)
		return 0;
	for (i = 0; i < len; i++)
		if (!name_char(name[i]))
			return 0;
	return 1;
}

static int hex_digit(char c)
{
	return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

/* A value with its %XX undone: 1, or 0 where it is too long or no escape. */
static int unescaped(const char *in, size_t len, char *out, size_t cap)
{
	size_t i, at = 0;

	for (i = 0; i < len; i++) {
		char c = in[i];

		if (c == '%') {
			const int hi = i + 2u < len ? hex_digit(in[i + 1u]) : -1, lo = hi >= 0 ? hex_digit(in[i + 2u]) : -1;

			if (lo < 0 || !(hi | lo))
				return 0;
			c = (char)(hi * 16 + lo);
			i += 2u;
		}
		if (at + 1u >= cap)
			return 0;
		out[at++] = c;
	}
	out[at] = '\0';
	return 1;
}

static int number_of(const char *s, size_t len, uint64_t *out)
{
	uint64_t v = 0;
	size_t i;

	if (!len || len > 18u)
		return 0;
	for (i = 0; i < len; i++) {
		if (s[i] < '0' || s[i] > '9')
			return 0;
		v = v * 10u + (uint64_t)(s[i] - '0');
	}
	*out = v;
	return 1;
}

/* A whole number, a `-` before it or not: what `most`, `least`, `>=` and `<=` compare. */
static int whole(const char *s, int64_t *out)
{
	const size_t minus = *s == '-';
	uint64_t v;

	if (!number_of(s + minus, strlen(s + minus), &v))
		return 0;
	*out = minus ? -(int64_t)v : (int64_t)v;
	return 1;
}

/* WHAT IS WRONG with what was typed, and with which of a list: `needs=disk>100: write >= or <=,
 * not >`. What the word is for tells nobody which sign of theirs is refused. */
struct wrong {
	char text[200];
	const char *at; /* the one of a list, or NULL for all that the word says */
	size_t len;
};

#if defined(__GNUC__)
__attribute__((format(printf, 2, 3)))
#endif
static int no(struct wrong *x, const char *format, ...)
{
	va_list ap;

	va_start(ap, format);
	(void)vsnprintf(x->text, sizeof(x->text), format, ap);
	va_end(ap);
	return 0;
}

/* AS MUCH OF IT as a sentence can hold. */
#define SHOWN(s, len) (int)((len) > 40u ? 40u : (len)), (s)

/* `90s`, `15m`, `4h`, `30d`, above nothing and at most ten years; `instead`, what may be said in
 * place of a time, or NULL. */
static int time_of(const char *s, size_t len, const char *instead, uint64_t *ms, struct wrong *x)
{
	uint64_t v, unit;

	if (number_of(s, len, &v))
		return no(x, "%" PRIu64 " what? %" PRIu64 "s, %" PRIu64 "m, %" PRIu64 "h or 1d", v, v, v, v);
	switch (len > 1u && number_of(s, len - 1u, &v) ? s[len - 1u] : '\0') {
	case 's': unit = 1000u; break;
	case 'm': unit = 60000u; break;
	case 'h': unit = 3600000u; break;
	case 'd': unit = 86400000u; break;
	default:
		return no(x, "write a whole number and s, m, h or d, as 90s, 10m, 4h or 1d%s%s", instead ? "; or " : "", instead ? instead : "");
	}
	if (!v)
		return no(x, "that is no time at all%s%s", instead ? ": write " : "", instead ? instead : "");
	if (v > 3650u * (uint64_t)86400000u / unit)
		return no(x, "3650d is the most");
	*ms = v * unit;
	return 1;
}

static int is(const char *s, size_t len, const char *word)
{
	return strlen(word) == len && !memcmp(s, word, len);
}

static int fact_name(const char *s, size_t len, char out[FZN_TASK_WORD_MAX + 1u])
{
	if (!fzn_task_name_ok(s, len))
		return 0;
	memcpy(out, s, len);
	out[len] = '\0';
	return 1;
}

#define NAMES "a-z 0-9 . _ -"
#define ESCAPES "a value is 64 bytes at most, and a % in it is written %25"

/* One of `needs`: FACT, FACT=V, FACT!=V, FACT>=N, FACT<=N. */
static int need_of(const char *s, size_t len, fzn_task_term_t *x, struct wrong *w)
{
	size_t i = 0, skip;

	while (i < len && name_char(s[i]))
		i++;
	if (!len)
		return no(w, "say what a host must have, a comma between two, or nothing");
	if (!fact_name(s, i, x->fact))
		return no(w, "begin with a fact's name, %s, as fact-list shows them", NAMES);
	if (i == len) {
		x->how = '?';
		return 1;
	}
	x->how = s[i];
	skip = x->how == '=' ? 1u : 2u;
	if (!strchr("=!<>", x->how))
		return no(w, "after %s comes >=, <=, = or !=", x->fact);
	if (skip == 2u && (i + 1u >= len || s[i + 1u] != '='))
		return x->how == '!' ? no(w, "write !=, not !") : no(w, "write >= or <=, not %c", x->how);
	if (i + skip < len && s[i + skip] == '=')
		return no(w, "write %.*s once", (int)skip, s + i);
	if (i + skip >= len)
		return no(w, "%.*s what?", SHOWN(s, len));
	if (!unescaped(s + i + skip, len - i - skip, x->value, sizeof(x->value)))
		return no(w, "%s", ESCAPES);
	if ((x->how == '<' || x->how == '>') && !whole(x->value, &x->number))
		return no(w, "%.*s is no whole number, in the unit that fact-list shows: 100, not 100GB", SHOWN(s + i + skip, len - i - skip));
	return 1;
}

/* One of `best`: most:FACT, least:FACT, is:FACT=V. */
static int wish_of(const char *s, size_t len, fzn_task_term_t *x, struct wrong *w)
{
	const char *colon = memchr(s, ':', len), *eq;
	size_t how, rest;

	if (!len)
		return no(w, "say what is best, a comma between two, or any");
	if (!colon)
		return fact_name(s, len, x->fact) ? no(w, "the most of it or the least? most:%s, least:%s, or is:%s=VALUE", x->fact, x->fact, x->fact)
		                                  : no(w, "write most:FACT, least:FACT or is:FACT=VALUE");
	how = (size_t)(colon - s);
	rest = len - how - 1u;
	s = colon + 1;
	if (is(colon - how, how, "most") || is(colon - how, how, "least")) {
		x->how = how == 4u ? 'm' : 'l';
		return fact_name(s, rest, x->fact) || no(w, "write the fact's name after the colon, %s, as %.*s:memory", NAMES, (int)how, colon - how);
	}
	if (!is(colon - how, how, "is"))
		return no(w, "before the colon comes most, least or is, not %.*s", SHOWN(colon - how, how));
	eq = memchr(s, '=', rest);
	x->how = 'i';
	if (!eq || !fact_name(s, (size_t)(eq - s), x->fact) || eq + 1 == s + rest)
		return no(w, "is what? as is:power=mains");
	return unescaped(eq + 1, rest - (size_t)(eq - s) - 1u, x->value, sizeof(x->value)) || no(w, "%s", ESCAPES);
}

/* A list apart by commas; `none` alone for an empty one. */
static int terms_of(const char *s, size_t len, const char *none,
                    int (*one)(const char *, size_t, fzn_task_term_t *, struct wrong *), fzn_task_term_t *out, size_t *n,
                    struct wrong *w)
{
	*n = 0;
	if (is(s, len, none))
		return 1;
	for (;;) {
		const char *comma = memchr(s, ',', len);
		const size_t this = comma ? (size_t)(comma - s) : len;

		if (*n == FZN_TASK_TERMS_MAX)
			return no(w, "%u are the most", (unsigned)FZN_TASK_TERMS_MAX);
		memset(&out[*n], 0, sizeof(out[*n]));
		w->at = s;
		w->len = this;
		if (!one(s, this, &out[*n], w))
			return 0;
		w->at = NULL;
		++*n;
		if (!comma)
			return 1;
		s += this + 1u;
		len -= this + 1u;
	}
}

static int voters_of(const char *s, size_t len, fzn_task_t *t)
{
	size_t i;

	t->n_voters = 0;
	for (;;) {
		if (t->n_voters == FZN_TASK_VOTERS_MAX || len < 2u * FZN_TASK_ID_LEN)
			return 0;
		for (i = 0; i < FZN_TASK_ID_LEN; i++) {
			const int hi = hex_digit(s[2u * i]), lo = hex_digit(s[2u * i + 1u]);

			if (hi < 0 || lo < 0)
				return 0;
			t->voters[t->n_voters][i] = (uint8_t)(hi * 16 + lo);
		}
		t->n_voters++;
		s += 2u * FZN_TASK_ID_LEN;
		len -= 2u * FZN_TASK_ID_LEN;
		if (!len)
			return 1;
		if (*s != ',')
			return 0;
		s++;
		len--;
	}
}

/* THE WORDS A TASK SAYS, with what each is for where it is missing or wrong. */
enum { DO, NEEDS, BEST, WAKE, UNTIL, NEXT, ALIVE, LONGEST, TWICE, WITH, FROM, EVERY, AFTER, PHASE, VOTERS, KNOWN };
#define ASKED WITH /* those before it are asked for, always */
static const struct {
	const char *word, *is;
} SAYS[KNOWN] = {
	{ "do", "the operation, as a program offers it" },
	{ "needs", "what a host must have to do it, or nothing" },
	{ "best", "which of those is best, or any" },
	{ "wake", "how long a better host that is off gets to come on, or no" },
	{ "until", "how long after its start it is still worth beginning, or never" },
	{ "next", "how long a host has to take it before the next one does" },
	{ "alive", "how long a host may be silent before its turn is over" },
	{ "longest", "how long a turn may last" },
	{ "twice", "harmless or harmful: what two hosts at it at once would be" },
	{ "with", "an argument" },
	{ "from", "the time before which it is not begun" },
	{ "every", "how long after a run begins the next one does" },
	{ "after", "the task that is to be done before it" },
	{ "phase", "" },
	{ "voters", "" },
};

/* SOONER THAN THIS is no time anybody means, in ms: it is seconds, or a slip. */
#define FROM_LEAST_MS 100000000000u
#define FROM_FORMS "write 02:00, the next one there is, 2027-01-05T02:00, or ms since 1970"

static int two_digits(const char *s, int least, int most, int *out)
{
	uint64_t v;

	if (!number_of(s, 2u, &v) || (int)v < least || (int)v > most)
		return 0;
	*out = (int)v;
	return 1;
}

/* `02:00`, `2027-01-05T02:00` or ms since 1970. */
static int from_of(const char *s, size_t len, fzn_task_t *t, struct wrong *x)
{
	static const int DAYS[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
	uint64_t year;

	memset(&t->clock, 0, sizeof(t->clock));
	if (number_of(s, len, &t->from_ms)) {
		if (t->from_ms >= FROM_LEAST_MS)
			return 1;
		/* SECONDS, as `date +%s` says them, are a moment of January 1970 in ms. */
		if (t->from_ms >= FROM_LEAST_MS / 1000u)
			return no(x, "that is seconds, by its size: in ms it is from=%" PRIu64 "000, and 02:00 or 2027-01-05T02:00 is taken as well",
			          t->from_ms);
		return no(x, "%s", FROM_FORMS);
	}
	if (len == 10u && number_of(s, 4u, &year) && s[4] == '-' && s[7] == '-')
		return no(x, "at what time of that day? %.*sT02:00", (int)len, s);
	if (len == 4u && s[1] == ':')
		return no(x, "write 0%.*s, not %.*s", (int)len, s, (int)len, s);
	if (len == 16u) {
		if (!number_of(s, 4u, &year) || s[4] != '-' || s[7] != '-' || s[10] != 'T')
			return no(x, "%s", FROM_FORMS);
		if (year < 1974u || !two_digits(s + 5, 1, 12, &t->clock.month) || !two_digits(s + 8, 1, 31, &t->clock.day))
			return no(x, "there is no such day");
		t->clock.year = (int)year;
		if (t->clock.day > DAYS[t->clock.month - 1]
		                           + (t->clock.month == 2 && (year % 4u == 0 && (year % 100u != 0 || year % 400u == 0))))
			return no(x, "there is no such day");
		s += 11;
		len = 5u;
	}
	if (len != 5u || s[2] != ':')
		return no(x, "%s", FROM_FORMS);
	t->clock.said = two_digits(s, 0, 23, &t->clock.hour) && two_digits(s + 3, 0, 59, &t->clock.minute);
	return t->clock.said || no(x, "no clock says %.*s: 00:00 to 23:59", (int)len, s);
}

static int word_of(fzn_task_t *t, int which, const char *v, size_t len, struct wrong *x)
{
	char scratch[FZN_TASK_TEXT_MAX + 1u];
	uint64_t phase_ms;

	switch (which) {
	case DO: return fact_name(v, len, t->does) || no(x, "write the name that task-run was given, %s to %u bytes", NAMES, (unsigned)FZN_TASK_NAME_MAX);
	case NEEDS: return terms_of(v, len, "nothing", need_of, t->needs, &t->n_needs, x);
	case BEST: return terms_of(v, len, "any", wish_of, t->best, &t->n_best, x);
	case WAKE: return is(v, len, "no") || time_of(v, len, "no", &t->wake_ms, x);
	case UNTIL: return is(v, len, "never") || time_of(v, len, "never", &t->until_ms, x);
	case NEXT: return time_of(v, len, NULL, &t->next_ms, x);
	case ALIVE: return time_of(v, len, NULL, &t->alive_ms, x);
	case LONGEST: return time_of(v, len, NULL, &t->longest_ms, x);
	case TWICE:
		t->harmful = is(v, len, "harmful");
		return t->harmful || is(v, len, "harmless")
		       || no(x, "write harmless, or harmful where two hosts at it at once would do harm");
	case WITH: return unescaped(v, len, scratch, sizeof(scratch)) || no(x, "a %% in it is written %%25, and a space %%20");
	case FROM: return from_of(v, len, t, x);
	case EVERY: return time_of(v, len, NULL, &t->every_ms, x);
	case AFTER: return fact_name(v, len, t->after) || no(x, "write the name of one task, %s; where it comes after several, let those come after each other", NAMES);
	case PHASE: return (t->phased = number_of(v, len, &phase_ms) && phase_ms) != 0 || no(x, "the host that takes a task says it, in ms");
	default: return voters_of(v, len, t) || no(x, "the host that takes a task names them");
	}
}

static int refuse(char *why, size_t cap, const char *what, size_t len, const char *is_for)
{
	if (why && cap)
		(void)snprintf(why, cap, "%.*s is %s", (int)(len > 60u ? 60u : len), what, is_for);
	return 0;
}

int fzn_task_read(const char *text, size_t len, fzn_task_t *t, char *why, size_t cap)
{
	uint32_t had = 0;
	size_t at = 0, i, out = 0, missing = 0;
	uint64_t phase = 0;
	struct wrong wrong;

	if (why && cap)
		why[0] = '\0';
	if (!text || !t || len > FZN_TASK_TEXT_MAX)
		return refuse(why, cap, "what it says", 12u, "longer than 4096 bytes");
	t->n_needs = t->n_best = t->n_voters = 0;
	t->from_ms = t->every_ms = t->until_ms = t->wake_ms = t->next_ms = t->alive_ms = t->longest_ms = 0;
	t->harmful = t->phased = 0;
	memset(&t->clock, 0, sizeof(t->clock));
	t->does[0] = t->after[0] = '\0';
	t->after_ms = t->owed_ms = 0;
	t->after_gone = 0;
	while (at < len) {
		const char *w = text + at, *space = memchr(w, ' ', len - at), *eq;
		const size_t n = space ? (size_t)(space - w) : len - at;

		at += n + 1u;
		if (!n)
			continue;
		eq = memchr(w, '=', n);
		for (i = 0; eq && i < KNOWN && !is(w, (size_t)(eq - w), SAYS[i].word); i++)
			;
		if (!eq) {
			if (why && cap)
				(void)snprintf(why, cap, "%.*s: a word of a task's is WORD=VALUE", SHOWN(w, n));
			return 0;
		}
		if (i == KNOWN)
			return refuse(why, cap, w, n, "no word of a task's: do needs best wake until next alive longest twice, "
			              "and with from every after");
		if (i != WITH && (had & 1u << i))
			return refuse(why, cap, w, n, "said twice");
		had |= 1u << i;
		memset(&wrong, 0, sizeof(wrong));
		if (!word_of(t, (int)i, eq + 1, n - (size_t)(eq - w) - 1u, &wrong)) {
			if (!wrong.at) {
				wrong.at = eq + 1;
				wrong.len = n - (size_t)(eq - w) - 1u;
			}
			if (why && cap)
				(void)snprintf(why, cap, "%s=%.*s: %s", SAYS[i].word, SHOWN(wrong.at, wrong.len), wrong.text);
			return 0;
		}
		if (i == PHASE)
			(void)number_of(eq + 1, n - (size_t)(eq - w) - 1u, &phase);
	}
	/* WHICH MOMENT `from` IS, by the host that took it. */
	if (t->phased)
		t->from_ms = phase;
	for (i = 0; i < ASKED; i++)
		if (!(had & 1u << i)) {
			missing++;
			if (why && out < cap) {
				const int k = snprintf(why + out, cap - out, "%s%s= (%s)", out ? "; " : "it does not say ",
				                       SAYS[i].word, SAYS[i].is);

				out += k > 0 ? (size_t)k : 0u;
			}
		}
	if (missing)
		return 0;
	if (t->alive_ms < FZN_TASK_ALIVE_LEAST_MS)
		return refuse(why, cap, "alive", 5u, "3m at least: a word needs some rounds to reach every host");
	if (t->next_ms < FZN_TASK_NEXT_LEAST_MS)
		return refuse(why, cap, "next", 4u, "10s at least");
	if (t->longest_ms < t->alive_ms)
		return refuse(why, cap, "longest", 7u, "shorter than alive: it is how long all of it may last, and alive how long a host may be silent");
	if (t->every_ms && t->every_ms < t->longest_ms)
		return refuse(why, cap, "every", 5u, "shorter than longest: a run would begin inside the last");
	if (t->after[0] && (had & (1u << FROM | 1u << EVERY)))
		return refuse(why, cap, had & 1u << EVERY ? "every" : "from", had & 1u << EVERY ? 5u : 4u,
		              "not said beside after: it is done each time the other has been");
	if (t->text != text) {
		memcpy(t->text, text, len);
		t->text[len] = '\0';
	}
	return 1;
}

int fzn_task_fact(const char *facts, const char *fact, char value[FZN_TASK_WORD_MAX + 1u])
{
	const size_t n = strlen(fact);
	const char *p = facts;

	while (p && *p) {
		const size_t w = strcspn(p, " ");

		if (w > n && p[n] == '=' && !memcmp(p, fact, n))
			return unescaped(p + n + 1u, w - n - 1u, value, FZN_TASK_WORD_MAX + 1u);
		p += w;
		p += strspn(p, " ");
	}
	return 0;
}

static int may_not(char *why, size_t cap, const char *fmt, const char *a, const char *b)
{
	if (why && cap)
		(void)snprintf(why, cap, fmt, a, b);
	return 0;
}

int fzn_task_may(const fzn_task_t *t, const fzn_task_host_t *h, char *why, size_t cap)
{
	char offer[FZN_TASK_WORD_MAX + 4u], value[FZN_TASK_WORD_MAX + 1u];
	int64_t v;
	size_t i;

	if (why && cap)
		why[0] = '\0';
	(void)snprintf(offer, sizeof(offer), "do.%s", t->does);
	if (!fzn_task_fact(h->facts, offer, value) || !whole(value, &v) || v < 1)
		return may_not(why, cap, "no program there offers %s%s", t->does, "");
	for (i = 0; i < t->n_needs; i++) {
		const fzn_task_term_t *const x = &t->needs[i];
		const int has = fzn_task_fact(h->facts, x->fact, value);

		/* WHAT A HOST DOES NOT SAY IT HAS, it has not: also where the need is that it be
		 * something else, since a host that says nothing may well be just that. */
		if (!has)
			return may_not(why, cap, "it does not say its %s%s", x->fact, "");
		if ((x->how == '=' && strcmp(value, x->value) != 0) || (x->how == '!' && !strcmp(value, x->value)))
			return may_not(why, cap, "its %s is %s", x->fact, value);
		if ((x->how == '<' || x->how == '>')
		    && (!whole(value, &v) || (x->how == '<' ? v > x->number : v < x->number)))
			return may_not(why, cap, "its %s is %s", x->fact, value);
	}
	return 1;
}

int fzn_task_better(const fzn_task_t *t, const fzn_task_host_t *a, const fzn_task_host_t *b)
{
	char va[FZN_TASK_WORD_MAX + 1u], vb[FZN_TASK_WORD_MAX + 1u];
	size_t i;

	for (i = 0; i < t->n_best; i++) {
		const fzn_task_term_t *const x = &t->best[i];
		int64_t na = 0, nb = 0;
		int ha = fzn_task_fact(a->facts, x->fact, va), hb = fzn_task_fact(b->facts, x->fact, vb);

		if (x->how == 'i') {
			ha = ha && !strcmp(va, x->value);
			hb = hb && !strcmp(vb, x->value);
		} else {
			ha = ha && whole(va, &na);
			hb = hb && whole(vb, &nb);
		}
		if (ha != hb)
			return hb - ha;
		if (ha && na != nb)
			return (na > nb) == (x->how == 'm') ? -1 : 1;
	}
	return 0;
}

struct ranked {
	const fzn_task_t *t;
	const fzn_task_host_t *h;
	size_t index, score;
};

static int best_first(const void *a, const void *b)
{
	const struct ranked *x = a, *y = b;
	const int c = fzn_task_better(x->t, x->h, y->h);

	if (c)
		return c;
	if (x->h->underway != y->h->underway)
		return x->h->underway < y->h->underway ? -1 : 1;
	return x->score < y->score ? -1 : x->score > y->score;
}

size_t fzn_task_order(const fzn_task_t *t, uint64_t run, const fzn_hash_ops_t *hash, const fzn_task_host_t *hosts,
                      size_t n, size_t *order)
{
	struct ranked *r;
	uint8_t (*keys)[32], what[FZN_TASK_ID_LEN + 8u];
	size_t *by_score, i, k = 0;

	if (!n)
		return 0;
	r = calloc(n, sizeof(*r));
	keys = calloc(n, sizeof(*keys));
	by_score = calloc(n, sizeof(*by_score));
	for (i = 0; r && keys && by_score && i < n; i++)
		if (fzn_task_may(t, &hosts[i], NULL, 0)) {
			r[k].t = t;
			r[k].h = &hosts[i];
			r[k].index = i;
			memcpy(keys[k++], hosts[i].key, 32u);
		}
	memcpy(what, t->id, FZN_TASK_ID_LEN);
	for (i = 0; i < 8u; i++)
		what[FZN_TASK_ID_LEN + i] = (uint8_t)(run >> (56u - 8u * i));
	if (!r || !keys || !by_score
	    || !fzn_responsible_order(hash, what, sizeof(what), (const uint8_t (*)[32])keys, k, by_score)) {
		k = SIZE_MAX;
	} else {
		for (i = 0; i < k; i++)
			r[by_score[i]].score = i;
		qsort(r, k, sizeof(*r), best_first);
		for (i = 0; i < k; i++)
			order[i] = r[i].index;
	}
	free(by_score);
	free(keys);
	free(r);
	return k;
}

/* NO WORD HOLDS THE OTHERS UP FOR GOOD, sec 2460: a time in it is heard as far as an honest one
 * reaches. What a device wrote before it was taken out as stolen stands as any word does, and held a
 * harmful task for as long as it liked. */
static uint64_t as_far(uint64_t at_ms, uint64_t said_ms, uint64_t most_ms)
{
	return at_ms > said_ms && at_ms - said_ms > most_ms ? said_ms + most_ms : at_ms;
}

/* UNTIL WHEN `w`, of this statement, says that a program may be at it: each word of one at work is
 * good for what it gives its program, `fzn_task_vote_until`. */
static uint64_t program_until(const fzn_task_t *t, const fzn_task_word_t *w)
{
	return as_far(w->until_ms, w->said_ms, t->alive_ms + t->alive_ms / 4u);
}

static uint64_t holds_most(const fzn_task_t *t)
{
	return t->alive_ms > FZN_TASK_HOLDS_MOST_MS / 2u ? 2u * t->alive_ms : FZN_TASK_HOLDS_MOST_MS;
}

/* STILL AT IT: said so within `alive`, and not longer than a turn may be. */
uint64_t fzn_task_good_until(const fzn_task_t *t, const fzn_task_word_t *w)
{
	const uint64_t silent = w->said_ms + t->alive_ms, long_ = w->began_ms + t->longest_ms;

	return silent < long_ || w->says == FZN_TASK_SAYS_CLAIMED ? silent : long_;
}

/* HOW FAR APART CLOCKS SET ALIKE may be. */
static uint64_t apart_most(const fzn_task_t *t)
{
	return t->alive_ms / 4u > 60000u ? t->alive_ms / 4u : 60000u;
}

static int said_ahead(const fzn_task_t *t, const fzn_task_word_t *w, uint64_t now)
{
	return w->said_ms > now + apart_most(t);
}

int fzn_task_ahead(const fzn_task_t *t, const fzn_task_word_t *w, uint64_t now)
{
	const uint64_t apart = apart_most(t);
	/* THE TIME OF ITS RUN: of a task after another it is the run's number itself. */
	const uint64_t of = t->after[0]     ? w->run
	                    : t->every_ms ? (t->from_ms ? t->from_ms : t->at_ms) + (w->run - 1u) * t->every_ms
	                                  : 0u;

	return said_ahead(t, w, now) || of > now + apart;
}

static int at_it(const fzn_task_word_t *w)
{
	return w->says == FZN_TASK_SAYS_CLAIMED || w->says == FZN_TASK_SAYS_WORKING;
}

/* THE WORD THAT DECIDES a run's newest turn. One at it goes before one that has ended: a
 * host that gave way says so, and the turn is still the other's. */
static const fzn_task_word_t *decides(const fzn_task_t *t, const fzn_task_word_t *words, size_t n, uint64_t run, uint64_t now,
                                      int (*better)(void *, const uint8_t *, const uint8_t *), void *ctx)
{
	const fzn_task_word_t *top = NULL;
	size_t i;

	for (i = 0; i < n; i++) {
		const fzn_task_word_t *const w = &words[i];

		if (w->stated_ms != t->at_ms || w->run != run || fzn_task_ahead(t, w, now))
			continue;
		if (w->says == FZN_TASK_SAYS_DONE || w->says == FZN_TASK_SAYS_WRONG) {
			if (!top || w->turn >= top->turn || (top->says != FZN_TASK_SAYS_DONE && top->says != FZN_TASK_SAYS_WRONG))
				top = w;
			continue;
		}
		if (top && (top->says == FZN_TASK_SAYS_DONE || top->says == FZN_TASK_SAYS_WRONG))
			continue;
		if (!top || w->turn > top->turn) {
			top = w;
			continue;
		}
		if (w->turn < top->turn)
			continue;
		if (at_it(w) != at_it(top)) {
			if (at_it(w))
				top = w;
		} else if (!at_it(w)) {
			/* A FAILURE BEFORE A GIVING WAY, and else the later. */
			if ((w->says == FZN_TASK_SAYS_OVER) != (top->says == FZN_TASK_SAYS_OVER) ? top->says == FZN_TASK_SAYS_OVER
			                                                                          : w->said_ms > top->said_ms)
				top = w;
		} else if (w->says != top->says) {
			/* ONE THAT HAS BEGUN before one that would, better or not. */
			if (w->says == FZN_TASK_SAYS_WORKING)
				top = w;
		} else {
			const int c = better ? better(ctx, w->host, top->host) : 0;

			if (c < 0 || (!c && memcmp(w->host, top->host, FZN_TASK_ID_LEN) > 0))
				top = w;
		}
	}
	return top;
}

uint64_t fzn_task_done_ms(const fzn_task_t *t, const fzn_task_word_t *words, size_t n, uint64_t now)
{
	uint64_t run = 0, at = 0;
	size_t i;

	for (i = 0; i < n; i++) {
		const fzn_task_word_t *const w = &words[i];

		if (w->stated_ms != t->at_ms || w->run < run || fzn_task_ahead(t, w, now))
			continue;
		/* A LATER RUN SPOKEN OF by anybody is under way or failed: the one before it counts no more. */
		if (w->run > run)
			at = 0;
		run = w->run;
		if (w->says == FZN_TASK_SAYS_DONE && (!at || w->said_ms < at))
			at = w->said_ms;
	}
	return at;
}

/* ONE THAT COMES AFTER ANOTHER: `run` is when that was done last, and `newest` the last this one's hosts
 * have said a word of. 1 with the run it is at, 0 where it waits for the other. */
static int after_run(const fzn_task_t *t, const fzn_task_word_t *words, size_t n, uint64_t now, uint64_t newest,
                     int (*better)(void *, const uint8_t *, const uint8_t *), void *ctx, uint64_t *run)
{
	const fzn_task_word_t *const w = newest ? decides(t, words, n, newest, now, better, ctx) : NULL;

	*run = t->after_ms;
	/* BEGUN BY A HOST THAT HAS HEARD MORE than this one; or being done yet, as the other was done
	 * once more; or done, and the other has been stated anew or is under way again. */
	if (w && (newest > *run ? *run != 0 || w->says == FZN_TASK_SAYS_DONE || w->says == FZN_TASK_SAYS_WRONG : 0))
		*run = newest;
	else if (w && w->says == FZN_TASK_SAYS_WORKING && now < fzn_task_good_until(t, w))
		*run = newest;
	return *run != 0;
}

void fzn_task_stands(const fzn_task_t *t, const fzn_task_word_t *words, size_t n, uint64_t now,
                     int (*better)(void *ctx, const uint8_t a[FZN_TASK_ID_LEN], const uint8_t b[FZN_TASK_ID_LEN]),
                     void *ctx, fzn_task_standing_t *out)
{
	const uint64_t from = t->from_ms > t->at_ms || t->every_ms ? t->from_ms ? t->from_ms : t->at_ms : t->at_ms;
	uint64_t run = 1, start = from, newest = 0, due;
	const fzn_task_word_t *w;
	size_t i;

	memset(out, 0, sizeof(*out));
	if (t->every_ms && now >= from) {
		run = (now - from) / t->every_ms + 1u;
		start = from + (run - 1u) * t->every_ms;
	}
	/* A RUN STILL BEING DONE when the next is due goes on, one only to be agreed on not; and one that a host whose clock is a
	 * little ahead has begun is the one. By one far ahead, sec 2249, the next day's was begun, and
	 * taken for done until that day had passed. */
	for (i = 0; i < n; i++)
		if (words[i].stated_ms == t->at_ms && words[i].run > newest && !fzn_task_ahead(t, &words[i], now))
			newest = words[i].run;
	if (t->every_ms && newest && newest != run && (newest > run || newest + 1u == run)) {
		w = decides(t, words, n, newest, now, better, ctx);
		if (newest > run || (w && w->says == FZN_TASK_SAYS_WORKING && now < fzn_task_good_until(t, w))) {
			run = newest;
			start = from + (run - 1u) * t->every_ms;
		}
	}
	if (t->after[0]) {
		if (!after_run(t, words, n, now, newest, better, ctx, &run)) {
			out->state = FZN_TASK_WAITING;
			out->run = out->turn = 1;
			out->by = newest ? decides(t, words, n, newest, now, better, ctx) : NULL;
			return;
		}
		start = run;
	}
	out->run = run;
	out->turn = 1;
	/* COUNTED FROM WHEN IT WAS STATED, where that is later: stated again in the middle of a run it
	 * is that run to be done now, and not one that is late. */
	out->since_ms = due = start > t->at_ms ? start : t->at_ms;
	out->next_run_ms = t->every_ms ? (now < from ? from : start + t->every_ms) : now < from ? from : 0u;
	w = decides(t, words, n, run, now, better, ctx);
	out->by = w;
	if (w) {
		out->turn = w->turn;
		if (w->says == FZN_TASK_SAYS_DONE || w->says == FZN_TASK_SAYS_WRONG) {
			out->state = w->says == FZN_TASK_SAYS_DONE ? FZN_TASK_DONE : FZN_TASK_WRONG;
			out->since_ms = w->said_ms;
			return;
		}
		/* TOO LATE TO BEGIN also for one that would and waits for the others to agree. */
		if (w->says == FZN_TASK_SAYS_CLAIMED && t->until_ms && now >= due + t->until_ms) {
			out->state = FZN_TASK_LATE;
			return;
		}
		if (at_it(w) && now < fzn_task_good_until(t, w)) {
			out->state = w->says == FZN_TASK_SAYS_WORKING ? FZN_TASK_WORKING : FZN_TASK_CLAIMED;
			out->since_ms = w->began_ms;
			return;
		}
		out->turn = w->turn + 1u;
		out->since_ms = at_it(w) ? fzn_task_good_until(t, w) : w->says == FZN_TASK_SAYS_LATER ? as_far(w->again_ms, w->said_ms, holds_most(t))
		                                                                                              : w->said_ms;
		/* ITS PROGRAM MAY BE AT IT YET, where no end of it was heard. */
		if (t->harmful && program_until(t, w) > out->since_ms)
			out->since_ms = program_until(t, w);
	}
	if (t->until_ms && now >= due + t->until_ms)
		out->state = FZN_TASK_LATE;
	else
		out->state = now < out->since_ms ? FZN_TASK_WAITING : FZN_TASK_OPEN;
}

const fzn_task_word_t *fzn_task_newest(const fzn_task_t *t, const fzn_task_word_t *words, size_t n, uint64_t now)
{
	const fzn_task_word_t *top = NULL;
	size_t i;

	for (i = 0; i < n; i++) {
		const fzn_task_word_t *const w = &words[i];

		if (w->stated_ms == t->at_ms && !fzn_task_ahead(t, w, now)
		    && (!top || w->run > top->run || (w->run == top->run && (w->turn > top->turn || (w->turn == top->turn && w->said_ms > top->said_ms)))))
			top = w;
	}
	return top;
}

int fzn_task_passed(const fzn_task_t *t, const fzn_task_word_t *words, size_t n, const fzn_task_standing_t *s, uint64_t now)
{
	size_t i;

	/* THE RUN BEFORE was to be done at all: it ended after the task was stated. */
	if (!t->every_ms || s->run < 2u || (t->from_ms ? t->from_ms : t->at_ms) + (s->run - 1u) * t->every_ms <= t->at_ms)
		return 0;
	for (i = 0; i < n; i++)
		if (words[i].stated_ms == t->at_ms && words[i].run + 1u >= s->run && words[i].says != FZN_TASK_SAYS_CLAIMED && words[i].began_ms
		    && !fzn_task_ahead(t, &words[i], now))
			return 0;
	return 1;
}

int fzn_task_spent(const fzn_task_t *t, const fzn_task_word_t *words, size_t n, const fzn_task_standing_t *s,
                   const uint8_t host[FZN_TASK_ID_LEN])
{
	size_t i;

	for (i = 0; i < n; i++)
		if (words[i].stated_ms == t->at_ms && words[i].run == s->run && !memcmp(words[i].host, host, FZN_TASK_ID_LEN))
			return words[i].says == FZN_TASK_SAYS_FAILED || (at_it(&words[i]) && words[i].turn < s->turn);
	return 0;
}

uint64_t fzn_task_take_at(const fzn_task_t *t, const fzn_task_standing_t *s, const fzn_task_word_t *words, size_t n_words,
                          const fzn_task_host_t *hosts, const size_t *order, size_t n_order, size_t self,
                          uint64_t now, uint64_t there_ms)
{
	uint64_t at = s->since_ms;
	size_t i;

	if (s->state != FZN_TASK_OPEN)
		return UINT64_MAX;
	for (i = 0; i < n_order; i++) {
		const fzn_task_host_t *const h = &hosts[order[i]];
		char offer[FZN_TASK_WORD_MAX + 4u], value[FZN_TASK_WORD_MAX + 1u];
		int64_t places = 0;

		if (fzn_task_spent(t, words, n_words, s, h->key))
			continue;
		(void)snprintf(offer, sizeof(offer), "do.%s", t->does);
		if (fzn_task_fact(h->facts, offer, value))
			(void)whole(value, &places);
		/* AS MUCH AS IT DOES AT ONCE: it is no better than one that is free. */
		if ((int64_t)h->busy >= places)
			continue;
		if (order[i] == self)
			return at;
		if (h->heard_ms && h->heard_ms + there_ms >= now)
			at = (h->from_ms > at ? h->from_ms : at) + t->next_ms;
		else
			at += t->wake_ms;
	}
	return UINT64_MAX;
}

uint64_t fzn_task_agreed(const fzn_task_t *t, const fzn_task_vote_t *votes, size_t n, const fzn_task_word_t *claim)
{
	uint64_t beats[FZN_TASK_VOTERS_MAX];
	size_t i, j, k = 0;

	for (i = 0; i < t->n_voters; i++) {
		uint64_t beat = 0;

		for (j = 0; j < n; j++)
			if (!memcmp(votes[j].voter, t->voters[i], FZN_TASK_ID_LEN)
			    && !memcmp(votes[j].claimer, claim->host, FZN_TASK_ID_LEN) && votes[j].stated_ms == claim->stated_ms
			    && votes[j].run == claim->run && votes[j].turn == claim->turn && votes[j].beat_ms <= claim->said_ms)
				beat = votes[j].beat_ms;
		if (!beat)
			continue;
		for (j = k++; j && beats[j - 1u] < beat; j--)
			beats[j] = beats[j - 1u];
		beats[j] = beat;
	}
	return k > t->n_voters / 2u ? beats[t->n_voters / 2u] : 0u;
}

uint64_t fzn_task_vote_until(const fzn_task_t *t, uint64_t now)
{
	return now + t->alive_ms + t->alive_ms / 4u;
}

/* HOW FAR ONE HOST'S CLOCK MAY BE FROM ANOTHER'S, and to spare. */
static uint64_t spare(const fzn_task_t *t)
{
	return t->alive_ms / 4u;
}

uint64_t fzn_task_older_until(const fzn_task_t *t, const fzn_task_word_t *words, size_t n,
                              const uint8_t self[FZN_TASK_ID_LEN], uint64_t now)
{
	uint64_t until = 0, at;
	size_t i;

	for (i = 0; i < n; i++) {
		if (words[i].stated_ms == t->at_ms || !words[i].until_ms || !memcmp(words[i].host, self, FZN_TASK_ID_LEN)
		    || said_ahead(t, &words[i], now))
			continue;
		at = as_far(words[i].until_ms, words[i].said_ms, holds_most(t)) + spare(t);
		if (at > until)
			until = at;
	}
	return until;
}

int fzn_task_may_vote(const fzn_task_t *t, const fzn_task_vote_t *mine, const fzn_task_word_t *words, size_t n,
                      const fzn_task_word_t *claim, uint64_t now)
{
	size_t i;

	if (!mine || mine->stated_ms < claim->stated_ms) {
		/* ANOTHER STATEMENT'S CLAIMER is held to as well: the work is the same work. */
		;
	} else if (mine->stated_ms > claim->stated_ms || mine->run > claim->run
	           || (mine->run == claim->run && mine->turn > claim->turn)) {
		return 0;
	} else if (mine->run == claim->run && mine->turn == claim->turn
	           && !memcmp(mine->claimer, claim->host, FZN_TASK_ID_LEN)) {
		return 1;
	}
	if (now < fzn_task_older_until(t, words, n, claim->host, now))
		return 0;
	if (!mine)
		return 1;
	for (i = 0; i < n; i++) {
		const fzn_task_word_t *const w = &words[i];

		if (memcmp(w->host, mine->claimer, FZN_TASK_ID_LEN) != 0)
			continue;
		/* ITS OWN WORD that it is not at that turn any longer, and no program there. */
		if (w->stated_ms == mine->stated_ms && w->run == mine->run && w->turn == mine->turn) {
			if (!at_it(w) && (!w->until_ms || now >= program_until(t, w) + spare(t)))
				return 1;
		} else if (w->stated_ms > mine->stated_ms || w->run > mine->run || (w->run == mine->run && w->turn > mine->turn)) {
			/* AT ANOTHER SINCE, which it begins only where its last one is over. */
			return 1;
		}
	}
	return now >= mine->held_ms;
}

uint64_t fzn_task_free_said(uint64_t said, uint64_t free_bytes)
{
	const uint64_t mib = free_bytes >> 20, gib = mib >> 10, room = said * 128u > 256u ? said * 128u : 256u;

	return said != UINT64_MAX && mib + room >= said * 1024u && mib < said * 1024u + 1024u + room ? said : gib;
}
