/* See tasks.h. */
#define _POSIX_C_SOURCE 200809L /* localtime_r */
#include "tasks.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "responsible.h"
#include "../state/setting.h"

#define PART_MAX 180u /* of a statement in one record, its head beside it */
#define PARTS_MAX (FZN_TASK_TEXT_MAX / (PART_MAX - 4u) + 1u)
#define HEX_ID (2u * FZN_TASK_ID_LEN)

struct offer {
	char operation[FZN_TASK_WORD_MAX + 1u];
	uint32_t places;
	uint64_t until_ms;
	int heard; /* a program asked by it since this daemon began; 0: told to the estate before that */
};

/* A PROGRAM GIVEN A TURN HAS SPOKEN by then: it says each 30 s at least that it is at it, and waits
 * 10 for an answer. */
#define SPOKEN_BY_MS 45000u

/* A TURN THIS HOST HAS, or had last, and the program at it. */
struct turn {
	uint8_t id[FZN_TASK_ID_LEN];
	uint64_t stated_ms, run, turn, alive_ms;
	uint64_t beat_ms; /* when the program last spoke, or when the turn was taken */
	int given;        /* to a program, which has not said that it is over */
	int spoke;        /* and which has said so much as that it is at it */
	int unsure;       /* found in the records as this daemon began: a program may have it */
	uint64_t unsure_ms; /* and for no longer than until then */
	uint64_t before_ms; /* a program may be at an earlier turn until then */
};

/* WHAT ONE HOST STATED, as its parts are read. */
struct statement {
	fzn_task_t *task;
	uint8_t host[FZN_TASK_ID_LEN];
	uint64_t over_ms; /* the statement it was put in place of, by its time; 0 for none */
};

/* THE SAME WORDS STATED BY TWO, neither having heard the other: one task, and what is said of
 * the later is of the earlier. */
struct same {
	uint8_t id[FZN_TASK_ID_LEN];
	uint64_t stated_ms, is_ms;
};

/* A STATEMENT OF THIS HOST'S that another stands in place of since `since_ms`. */
struct old {
	uint8_t id[FZN_TASK_ID_LEN];
	uint64_t since_ms;
};

struct woken {
	uint8_t id[FZN_TASK_ID_LEN], host[FZN_TASK_ID_LEN];
	uint64_t run, turn;
};

/* SINCE WHEN A TASK THAT COMES AFTER ANOTHER has waited to be begun: its runs have no
 * time of their own, so that one gone by leaves nothing in the records. */
struct owed {
	uint8_t id[FZN_TASK_ID_LEN];
	uint64_t since_ms;
};

/* SINCE WHEN A HOST COULD TAKE A TASK, as this host saw it. */
struct came {
	uint8_t key[32];
	uint64_t from_ms;
	uint32_t offers;
	int there;
};

struct fzn_node_tasks_state {
	struct offer *offers;
	struct turn *turns;
	struct woken *woken;
	struct owed *owed;
	size_t n_offers, n_turns, n_woken, n_owed;
	int moved, offers_known;
	uint64_t looked_ms, weighed_ms, started_ms;
	int weigh; /* in this pass, also what is not offered here */
	/* WHAT THE RECORDS SAY, read anew when something moved. */
	fzn_task_t **tasks;
	size_t n_tasks, cap_tasks;
	struct statement *statements;
	size_t n_statements, cap_statements;
	struct same *same;
	size_t n_same, cap_same;
	struct old *old;
	size_t n_old, cap_old;
	uint8_t (*ids)[FZN_TASK_ID_LEN]; /* of every task a part is held of, read or not */
	size_t n_ids, cap_ids;
	/* THOSE STATED LAST in words this host does not read, and when. */
	struct unread {
		uint8_t id[FZN_TASK_ID_LEN];
		uint64_t at_ms;
	} *unread;
	size_t n_unread, cap_unread;
	fzn_task_word_t *words;
	fzn_task_vote_t *votes;
	size_t n_words, cap_words, n_votes, cap_votes;
	struct fact_row {
		uint8_t host[FZN_TASK_ID_LEN];
		char *text;
	} *facts;
	size_t n_facts, cap_facts;
	fzn_task_host_t *hosts;
	size_t n_hosts, cap_hosts, self_at;
	char *said; /* every host's facts, one after another */
	size_t cap_said;
	struct came *came; /* by the place of `hosts` */
	size_t n_came, cap_came;
	/* READING: a statement's parts as they come, in order. */
	uint8_t part_id[FZN_TASK_ID_LEN], part_host[FZN_TASK_ID_LEN];
	unsigned part_next, part_of;
	uint64_t part_stated, part_over;
	char part_digest[HEX_ID + 1u], part_text[FZN_TASK_TEXT_MAX + FZN_TASK_NAME_MAX + 16u];
	size_t part_len;
	int part_bad, failed;
	int waits; /* that it waits to hear another was said */
};

#if defined(__GNUC__)
#define SAY_PRINTF __attribute__((format(printf, 3, 4)))
#else
#define SAY_PRINTF
#endif
static void say(const fzn_node_tasks_t *n, fzn_entry_level_t level, const char *fmt, ...) SAY_PRINTF;
static void say(const fzn_node_tasks_t *n, fzn_entry_level_t level, const char *fmt, ...)
{
	char line[512];
	va_list ap;

	if (!n->said)
		return;
	va_start(ap, fmt);
	(void)vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	n->said(n->ctx, level, line);
}

/* ---- words of the records ------------------------------------------------- */

static void hex_of(const uint8_t *in, size_t n, char *out)
{
	static const char HEX[] = "0123456789abcdef";
	size_t i;

	for (i = 0; i < n; i++) {
		out[2u * i] = HEX[in[i] >> 4];
		out[2u * i + 1u] = HEX[in[i] & 15u];
	}
	out[2u * n] = '\0';
}

static int id_of(const char *s, size_t len, uint8_t out[FZN_TASK_ID_LEN])
{
	size_t i;

	if (len < HEX_ID)
		return 0;
	for (i = 0; i < HEX_ID; i++) {
		const char c = s[i];
		const int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;

		if (v < 0)
			return 0;
		out[i / 2u] = (uint8_t)(i % 2u ? (out[i / 2u] << 4 | v) : v);
	}
	return 1;
}

static int digest(const fzn_node_tasks_t *n, const char *s, size_t len, uint8_t out[FZN_TASK_ID_LEN])
{
	uint8_t whole[32];

	if (!n->hash || !n->hash->hash || !n->hash->hash(n->hash->ctx, whole, sizeof(whole), (const uint8_t *)s, len))
		return 0;
	memcpy(out, whole, FZN_TASK_ID_LEN);
	return 1;
}

/* The next word of `*p`, ended by a space or `end`. */
static const char *next_word(const char **p, const char *end, size_t *len)
{
	const char *w = *p, *q = w;

	while (q < end && *q != ' ')
		q++;
	*len = (size_t)(q - w);
	*p = q < end ? q + 1 : end;
	return w;
}

static int next_number(const char **p, const char *end, uint64_t *out)
{
	size_t len, i;
	const char *w = next_word(p, end, &len);

	*out = 0;
	if (!len || len > 19u)
		return 0;
	for (i = 0; i < len; i++) {
		if (w[i] < '0' || w[i] > '9')
			return 0;
		*out = *out * 10u + (uint64_t)(w[i] - '0');
	}
	return 1;
}

static int grown(void **rows, size_t *cap, size_t n, size_t size)
{
	const size_t want = *cap ? 2u * *cap : 16u;
	void *more;

	if (n < *cap)
		return 1;
	more = realloc(*rows, want * size);
	if (!more)
		return 0;
	*rows = more;
	*cap = want;
	return 1;
}

static uint64_t now_of(const fzn_node_tasks_t *n)
{
	return n->now_ms ? n->now_ms() : n->records && n->records->now_ms ? n->records->now_ms() : 0u;
}

static void offers_known(fzn_node_tasks_t *n);

static struct fzn_node_tasks_state *state_of(fzn_node_tasks_t *n)
{
	if (!n || !n->records || !n->records->b || !n->records->now_ms || !n->self || !n->host_at)
		return NULL;
	if (!n->state) {
		n->state = calloc(1, sizeof(*n->state));
		if (n->state) {
			n->state->moved = 1;
			n->state->started_ms = now_of(n);
		}
	}
	if (n->state && !n->state->offers_known)
		offers_known(n);
	return n->state;
}

struct wanted {
	const char *member;
	fzn_node_list_member_t *row;
	int found;
};

static void wanted_one(void *ctx, const fzn_node_list_member_t *m)
{
	struct wanted *const w = ctx;

	if (strlen(w->member) == m->member_len && !memcmp(w->member, m->member, m->member_len)) {
		*w->row = *m;
		w->found = 1;
	}
}

static int member_of(const fzn_node_tasks_t *n, const char *list, const char *member, fzn_node_list_member_t *row)
{
	struct wanted w = { member, row, 0 };

	return fzn_node_records_list_each(n->records, (const uint8_t *)list, strlen(list), wanted_one, &w) && w.found;
}

/* PAST THE NEWEST RECORD OF ITS KEY, as an object's, a hold's and an alarm's are. */
static uint64_t (*change_clock)(void);
static uint64_t change_floor;

static uint64_t change_now(void)
{
	const uint64_t now = change_clock ? change_clock() : 0u;

	return now > change_floor ? now : change_floor;
}

static int change(const fzn_node_tasks_t *n, const char *list, const char *member, const char *value)
{
	fzn_node_records_t past = *n->records;
	fzn_node_list_member_t had;

	change_clock = n->records->now_ms;
	change_floor = member_of(n, list, member, &had) ? had.at + 1u : 0u;
	past.now_ms = change_now;
	return fzn_node_records_list_change(&past, (const uint8_t *)list, strlen(list), (const uint8_t *)member,
	                                    strlen(member), value != NULL, (const uint8_t *)value,
	                                    value ? strlen(value) : 0u)
	       == FZN_NODE_RECORDS_OK;
}

/* WHAT WAS OFFERED HERE BEFORE THIS DAEMON BEGAN, by the fact that says so: no work is taken for it
 * until its program asks, and where none does the fact is taken back as any other's that lapses.
 * The estate was told for good of programs nobody ran any more. */
static void offers_known(fzn_node_tasks_t *n)
{
	struct fzn_node_tasks_state *const s = n->state;
	char member[HEX_ID + 4u];
	fzn_node_list_member_t had;
	const char *p, *end;

	hex_of(n->self, FZN_TASK_ID_LEN, member);
	memcpy(member + HEX_ID, ".do", 4u);
	if (!member_of(n, FZN_NODE_FACT_LIST, member, &had))
		had.in = 0, had.value_len = 0;
	s->offers_known = 1;
	if (!had.in)
		return;
	for (p = (const char *)had.value, end = p + had.value_len; p < end;) {
		size_t len;
		const char *const w = next_word(&p, end, &len), *const eq = memchr(w, '=', len);
		uint64_t places;
		const char *number = eq ? eq + 1 : w;
		struct offer *more;

		if (len < 5u || strncmp(w, "do.", 3u) != 0 || !eq || eq == w + 3 || (size_t)(eq - w - 3) > FZN_TASK_WORD_MAX
		    || !next_number(&number, w + len, &places) || !places || places > UINT32_MAX
		    || !(more = realloc(s->offers, (s->n_offers + 1u) * sizeof(*more))))
			continue;
		s->offers = more;
		memset(&more[s->n_offers], 0, sizeof(*more));
		memcpy(more[s->n_offers].operation, w + 3, (size_t)(eq - w - 3));
		more[s->n_offers].places = (uint32_t)places;
		more[s->n_offers++].until_ms = now_of(n) + FZN_NODE_TASKS_OFFER_MS;
	}
}

static void told(fzn_node_tasks_t *n, const char *name)
{
	n->state->moved = 1;
	if (n->changed)
		n->changed(n->ctx, name);
}

/* ---- read from the records ------------------------------------------------ */

/* THE STATEMENT READ so far, whole or let go. */
static void part_ended(fzn_node_tasks_t *n)
{
	struct fzn_node_tasks_state *const s = n->state;
	uint8_t is[FZN_TASK_ID_LEN];
	char hex[HEX_ID + 1u], why[96];
	const char *text;
	fzn_task_t *t;
	size_t name_len;

	if (!s->part_next || s->part_bad || s->part_next != s->part_of)
		goto out;
	s->part_text[s->part_len] = '\0';
	if (!digest(n, s->part_text, s->part_len, is))
		goto out;
	hex_of(is, sizeof(is), hex);
	text = strchr(s->part_text, ' ');
	if (strcmp(hex, s->part_digest) != 0 || !text)
		goto out;
	name_len = (size_t)(text - s->part_text);
	if (!fzn_task_name_ok(s->part_text, name_len) || !digest(n, s->part_text, name_len, is)
	    || memcmp(is, s->part_id, sizeof(is)) != 0)
		goto out;
	if (!grown((void **)&s->statements, &s->cap_statements, s->n_statements, sizeof(*s->statements))
	    || !(t = calloc(1, sizeof(*t)))) {
		s->failed = 1;
		goto out;
	}
	if (!fzn_task_read(text + 1, s->part_len - name_len - 1u, t, why, sizeof(why))) {
		/* STATED BY A NEWER HOST, which knows words this one does not: not for this one. It stands
		 * all the same, sec 2249, or what was stated before it went on being done here. */
		say(n, FZN_ENTRY_DEBUG, "the task %.*s is stated in words this host does not read: %s",
		        (int)name_len, s->part_text, why);
		memset(t, 0, sizeof(*t));
	}
	memcpy(t->name, s->part_text, name_len);
	t->name[name_len] = '\0';
	memcpy(t->id, is, sizeof(is));
	t->at_ms = s->part_stated;
	s->statements[s->n_statements].task = t;
	s->statements[s->n_statements].over_ms = s->part_over;
	memcpy(s->statements[s->n_statements++].host, s->part_host, FZN_TASK_ID_LEN);
out:
	s->part_next = 0;
	s->part_bad = 0;
	s->part_len = 0;
}

static void part_read(void *ctx, const fzn_node_list_member_t *m)
{
	fzn_node_tasks_t *const n = ctx;
	struct fzn_node_tasks_state *const s = n->state;
	const char *p = (const char *)m->value, *const end = p + m->value_len, *w;
	uint8_t id[FZN_TASK_ID_LEN], host[FZN_TASK_ID_LEN];
	uint64_t at, of, stated, over;
	size_t len;

	if (!m->in || m->member_len != 2u * HEX_ID + 4u || !id_of(m->member, HEX_ID, id) || m->member[HEX_ID] != '.'
	    || !id_of(m->member + HEX_ID + 1u, HEX_ID, host))
		return;
	if (!s->n_ids || memcmp(s->ids[s->n_ids - 1u], id, sizeof(id)) != 0) {
		if (!grown((void **)&s->ids, &s->cap_ids, s->n_ids, sizeof(*s->ids))) {
			s->failed = 1;
			return;
		}
		memcpy(s->ids[s->n_ids++], id, sizeof(id));
	}
	if (s->part_next && (memcmp(id, s->part_id, sizeof(id)) != 0 || memcmp(host, s->part_host, sizeof(host)) != 0))
		part_ended(n);
	if (!next_number(&p, end, &at) || !next_number(&p, end, &of) || !next_number(&p, end, &stated)
	    || !next_number(&p, end, &over))
		return;
	w = next_word(&p, end, &len);
	/* ONE LEFT OF A LONGER STATEMENT BEFORE has another time or digest, and its number is
	 * past the last. */
	if (len != HEX_ID || !of || of > PARTS_MAX || at >= of)
		return;
	if (!s->part_next) {
		memcpy(s->part_id, id, sizeof(id));
		memcpy(s->part_host, host, sizeof(host));
		s->part_of = (unsigned)of;
		s->part_stated = stated;
		s->part_over = over;
		memcpy(s->part_digest, w, HEX_ID);
		s->part_digest[HEX_ID] = '\0';
		s->part_bad = at != 0;
		s->part_next = 1;
	} else if (at != s->part_next || of != s->part_of || stated != s->part_stated
	           || memcmp(w, s->part_digest, HEX_ID) != 0) {
		if (at < s->part_of)
			s->part_bad = 1;
		return;
	} else {
		s->part_next++;
	}
	if (s->part_len + (size_t)(end - p) >= sizeof(s->part_text)) {
		s->part_bad = 1;
		return;
	}
	memcpy(s->part_text + s->part_len, p, (size_t)(end - p));
	s->part_len += (size_t)(end - p);
}

/* AS A PERSON SAID IT, without what the host that took it put there. */
static size_t said_len(const char *text)
{
	const char *const voters = strstr(text, " voters="), *const phase = strstr(text, " phase=");
	const char *const put = phase && (!voters || phase < voters) ? phase : voters;

	return put ? (size_t)(put - text) : strlen(text);
}

static int same_words(const fzn_task_t *a, const fzn_task_t *b)
{
	const size_t len = said_len(a->text);

	/* WORDS NOT READ HERE are the same as no others. */
	if (!a->does[0] || !b->does[0])
		return a == b;
	return len == said_len(b->text) && !memcmp(a->text, b->text, len);
}

/* WHICH STATEMENT STANDS of those `n` hosts made of one task: the latest. Where others in the
 * same words were put in place of the same one, by hosts that had not heard of each other, all
 * those are one and the earliest stands, what is said of any being of it. */
static void one_stands(fzn_node_tasks_t *n, struct statement *of, size_t k)
{
	struct fzn_node_tasks_state *const s = n->state;
	size_t i, last = 0, first;

	for (i = 1; i < k; i++)
		if (of[i].task->at_ms > of[last].task->at_ms)
			last = i;
	first = last;
	for (i = 0; i < k; i++)
		if (of[i].over_ms == of[last].over_ms && same_words(of[i].task, of[last].task)
		    && of[i].task->at_ms < of[first].task->at_ms)
			first = i;
	for (i = 0; i < k; i++) {
		if (i == first)
			continue;
		if (of[i].over_ms == of[first].over_ms && same_words(of[i].task, of[first].task)) {
			if (!grown((void **)&s->same, &s->cap_same, s->n_same, sizeof(*s->same))) {
				s->failed = 1;
				continue;
			}
			memcpy(s->same[s->n_same].id, of[i].task->id, FZN_TASK_ID_LEN);
			s->same[s->n_same].stated_ms = of[i].task->at_ms;
			s->same[s->n_same++].is_ms = of[first].task->at_ms;
		} else if (!memcmp(of[i].host, n->self, FZN_TASK_ID_LEN)) {
			if (!grown((void **)&s->old, &s->cap_old, s->n_old, sizeof(*s->old))) {
				s->failed = 1;
				continue;
			}
			memcpy(s->old[s->n_old].id, of[i].task->id, FZN_TASK_ID_LEN);
			s->old[s->n_old++].since_ms = of[first].task->at_ms;
		}
	}
	/* IN WORDS NOT READ HERE, and nothing of this host's to do. */
	if (!of[first].task->does[0]) {
		if (!grown((void **)&s->unread, &s->cap_unread, s->n_unread, sizeof(*s->unread))) {
			s->failed = 1;
			return;
		}
		memcpy(s->unread[s->n_unread].id, of[first].task->id, FZN_TASK_ID_LEN);
		s->unread[s->n_unread++].at_ms = of[first].task->at_ms;
		return;
	}
	if (!grown((void **)&s->tasks, &s->cap_tasks, s->n_tasks, sizeof(*s->tasks))) {
		s->failed = 1;
		return;
	}
	s->tasks[s->n_tasks++] = of[first].task;
	of[first].task = NULL;
}

/* THE STATEMENTS READ, which are in the order of their members and so each task's together. */
static void all_stand(fzn_node_tasks_t *n)
{
	struct fzn_node_tasks_state *const s = n->state;
	size_t i, k;

	for (i = 0; i < s->n_statements; i += k) {
		for (k = 1; i + k < s->n_statements
		            && !memcmp(s->statements[i + k].task->id, s->statements[i].task->id, FZN_TASK_ID_LEN);)
			k++;
		one_stands(n, s->statements + i, k);
	}
	for (i = 0; i < s->n_statements; i++)
		free(s->statements[i].task);
	s->n_statements = 0;
}

/* THE STATEMENT that one of `stated_ms` is taken for. */
static uint64_t stands_for(const struct fzn_node_tasks_state *s, const uint8_t id[FZN_TASK_ID_LEN], uint64_t stated_ms)
{
	size_t i;

	for (i = 0; i < s->n_same; i++)
		if (s->same[i].stated_ms == stated_ms && !memcmp(s->same[i].id, id, FZN_TASK_ID_LEN))
			return s->same[i].is_ms;
	return stated_ms;
}

/* `ID.HOST`, written by that host itself. */
static int own_member(const fzn_node_list_member_t *m, uint8_t id[FZN_TASK_ID_LEN], uint8_t host[FZN_TASK_ID_LEN])
{
	return m->in && m->member_len == 2u * HEX_ID + 1u && id_of(m->member, HEX_ID, id) && m->member[HEX_ID] == '.'
	       && id_of(m->member + HEX_ID + 1u, HEX_ID, host) && !memcmp(host, m->host, FZN_TASK_ID_LEN);
}

static void word_read(void *ctx, const fzn_node_list_member_t *m)
{
	struct fzn_node_tasks_state *const s = ((fzn_node_tasks_t *)ctx)->state;
	const char *p = (const char *)m->value, *const end = p + m->value_len, *says;
	fzn_task_word_t w;
	size_t len;

	memset(&w, 0, sizeof(w));
	if (!own_member(m, w.task, w.host))
		return;
	says = next_word(&p, end, &len);
	if (len != 1u || !strchr("cwdflxo", *says) || !next_number(&p, end, &w.stated_ms) || !next_number(&p, end, &w.run)
	    || !next_number(&p, end, &w.turn) || !next_number(&p, end, &w.began_ms) || !next_number(&p, end, &w.said_ms)
	    || !next_number(&p, end, &w.again_ms) || !next_number(&p, end, &w.until_ms) || !next_number(&p, end, &w.put_off) || !w.run
	    || !w.turn)
		return;
	w.stated_ms = stands_for(s, w.task, w.stated_ms);
	w.says = (fzn_task_says_t)*says;
	len = (size_t)(end - p) < sizeof(w.text) - 1u ? (size_t)(end - p) : sizeof(w.text) - 1u;
	memcpy(w.text, p, len);
	if (grown((void **)&s->words, &s->cap_words, s->n_words, sizeof(w)))
		s->words[s->n_words++] = w;
	else
		s->failed = 1;
}

static void vote_read(void *ctx, const fzn_node_list_member_t *m)
{
	struct fzn_node_tasks_state *const s = ((fzn_node_tasks_t *)ctx)->state;
	const char *p = (const char *)m->value, *const end = p + m->value_len, *w;
	fzn_task_vote_t v;
	size_t len;

	memset(&v, 0, sizeof(v));
	if (!own_member(m, v.task, v.voter))
		return;
	w = next_word(&p, end, &len);
	if (len != HEX_ID || !id_of(w, len, v.claimer) || !next_number(&p, end, &v.stated_ms) || !next_number(&p, end, &v.run)
	    || !next_number(&p, end, &v.turn) || !next_number(&p, end, &v.beat_ms) || !next_number(&p, end, &v.held_ms))
		return;
	v.stated_ms = stands_for(s, v.task, v.stated_ms);
	if (grown((void **)&s->votes, &s->cap_votes, s->n_votes, sizeof(v)))
		s->votes[s->n_votes++] = v;
	else
		s->failed = 1;
}

/* A HOST'S FACTS JOINED, its sources one after another as the list has them. */
static void fact_read(void *ctx, const fzn_node_list_member_t *m)
{
	struct fzn_node_tasks_state *const s = ((fzn_node_tasks_t *)ctx)->state;
	uint8_t host[FZN_TASK_ID_LEN];
	struct fact_row *row;
	size_t had;
	char *more;

	if (!m->in || !m->value_len || m->member_len < HEX_ID + 2u || !id_of(m->member, HEX_ID, host)
	    || memcmp(host, m->host, sizeof(host)) != 0)
		return;
	row = s->n_facts ? &s->facts[s->n_facts - 1u] : NULL;
	if (!row || memcmp(row->host, host, sizeof(host)) != 0) {
		if (!grown((void **)&s->facts, &s->cap_facts, s->n_facts, sizeof(*row))) {
			s->failed = 1;
			return;
		}
		row = &s->facts[s->n_facts++];
		memcpy(row->host, host, sizeof(host));
		row->text = NULL;
	}
	had = row->text ? strlen(row->text) : 0u;
	more = realloc(row->text, had + m->value_len + 2u);
	if (!more) {
		s->failed = 1;
		return;
	}
	if (had)
		more[had++] = ' ';
	memcpy(more + had, m->value, m->value_len);
	more[had + m->value_len] = '\0';
	row->text = more;
}

static void let_go(struct fzn_node_tasks_state *s)
{
	size_t i;

	for (i = 0; i < s->n_tasks; i++)
		free(s->tasks[i]);
	for (i = 0; i < s->n_facts; i++)
		free(s->facts[i].text);
	for (i = 0; i < s->n_statements; i++)
		free(s->statements[i].task);
	s->n_tasks = s->n_words = s->n_votes = s->n_facts = s->n_hosts = 0;
	s->n_statements = s->n_same = s->n_old = s->n_ids = s->n_unread = 0;
}

void fzn_node_tasks_free(fzn_node_tasks_t *n)
{
	struct fzn_node_tasks_state *const s = n ? n->state : NULL;

	if (!s)
		return;
	let_go(s);
	free(s->offers);
	free(s->turns);
	free(s->woken);
	free(s->owed);
	free(s->tasks);
	free(s->statements);
	free(s->same);
	free(s->old);
	free(s->ids);
	free(s->unread);
	free(s->words);
	free(s->votes);
	free(s->facts);
	free(s->hosts);
	free(s->said);
	free(s->came);
	free(s);
	n->state = NULL;
}

void fzn_node_tasks_moved(fzn_node_tasks_t *n)
{
	if (n && n->state)
		n->state->moved = 1;
}

static int fact_of(const void *key, const void *row)
{
	return memcmp(key, ((const struct fact_row *)row)->host, FZN_TASK_ID_LEN);
}

/* A NAME A PERSON GAVE as a fact's value: a space, a `%` and a control written %XX, and cut to
 * what a value holds. */
static size_t escaped(const char *in, char out[3u * FZN_TASK_WORD_MAX + 1u])
{
	size_t at = 0;

	for (; *in; in++) {
		const unsigned char c = (unsigned char)*in;

		if (c <= ' ' || c == '%' || c == 0x7fu) {
			out[at++] = '%';
			hex_of(&c, 1u, out + at);
			at += 2u;
		} else {
			out[at++] = (char)c;
		}
	}
	out[at] = '\0';
	return at;
}

/* WHEN THE HOST AT `at` BECAME ABLE: as it was heard again, or offered other than it did. A host
 * is at the place it had, unless one before it went or came. */
static int came(fzn_node_tasks_t *n, size_t at, const uint8_t key[32], int there, const char *facts)
{
	struct fzn_node_tasks_state *const s = n->state;
	struct came was;
	uint32_t offers = 2166136261u;
	size_t i = at;
	const char *p;

	/* WORD BY WORD, never past the end: what is offered may be the last a host says. */
	for (p = facts; p && *p; p += strspn(p, " ")) {
		const int offer = !strncmp(p, "do.", 3u);

		for (; *p && *p != ' '; p++)
			if (offer)
				offers = (offers ^ (uint8_t)*p) * 16777619u;
	}
	if (i >= s->n_came || memcmp(s->came[i].key, key, 32u) != 0)
		for (i = at; i < s->n_came && memcmp(s->came[i].key, key, 32u) != 0;)
			i++;
	if (i < s->n_came) {
		was = s->came[i];
	} else {
		if (!grown((void **)&s->came, &s->cap_came, s->n_came, sizeof(was)))
			return 0;
		memset(&was, 0, sizeof(was));
		memcpy(was.key, key, 32u);
		i = s->n_came++;
	}
	if ((there && !was.there) || offers != was.offers)
		was.from_ms = now_of(n);
	was.there = there;
	was.offers = offers;
	s->came[i] = s->came[at];
	s->came[at] = was;
	return 1;
}

/* THE ESTATE'S HOSTS, asked each time: when each was heard moves by itself. The name a person
 * gave one is a fact too, `name`, and so are the first digits of its key, `host`. */
static int hosts_read(fzn_node_tasks_t *n)
{
	struct fzn_node_tasks_state *const s = n->state;
	char name[FZN_TASK_WORD_MAX + 1u], word[3u * FZN_TASK_WORD_MAX + 1u];
	fzn_task_host_t h;
	size_t i, at = 0;

	s->n_hosts = 0;
	s->self_at = SIZE_MAX;
	memset(&h, 0, sizeof(h));
	for (i = 0;; i++) {
		const struct fact_row *f;
		size_t want;

		name[0] = '\0';
		if (!n->host_at(n->ctx, i, h.key, &h.heard_ms, name))
			break;
		f = s->n_facts ? bsearch(h.key, s->facts, s->n_facts, sizeof(*s->facts), fact_of) : NULL;
		want = at + (f ? strlen(f->text) : 0u) + escaped(name, word) + HEX_ID + 16u;
		if (want > s->cap_said) {
			char *more = realloc(s->said, 2u * want);

			if (!more)
				return 0;
			s->said = more;
			s->cap_said = 2u * want;
		}
		if (!grown((void **)&s->hosts, &s->cap_hosts, s->n_hosts, sizeof(h)))
			return 0;
		if (!came(n, s->n_hosts, h.key, h.heard_ms && h.heard_ms + (n->there_ms ? n->there_ms : FZN_NODE_TASKS_THERE_MS) >= now_of(n),
		          f ? f->text : NULL))
			return 0;
		h.from_ms = s->came[s->n_hosts].from_ms;
		if (!memcmp(h.key, n->self, sizeof(h.key)))
			s->self_at = s->n_hosts;
		h.busy = at; /* where its facts begin, until none is moved any more */
		at += (size_t)sprintf(s->said + at, "host=");
		hex_of(h.key, FZN_TASK_ID_LEN, s->said + at);
		at += HEX_ID;
		at += (size_t)sprintf(s->said + at, "%s%s%s%s", word[0] ? " name=" : "", word, f ? " " : "", f ? f->text : "") + 1u;
		s->hosts[s->n_hosts++] = h;
	}
	for (i = 0; i < s->n_hosts; i++) {
		s->hosts[i].facts = s->said + s->hosts[i].busy;
		s->hosts[i].busy = 0;
	}
	return s->self_at != SIZE_MAX;
}

static int records_read(fzn_node_tasks_t *n)
{
	struct fzn_node_tasks_state *const s = n->state;

	if (!s->moved)
		return hosts_read(n);
	let_go(s);
	s->failed = 0;
	s->part_next = 0;
	s->part_len = 0;
	if (!fzn_node_records_list_each(n->records, (const uint8_t *)FZN_NODE_TASK_LIST, sizeof(FZN_NODE_TASK_LIST) - 1u,
	                                part_read, n))
		return 0;
	part_ended(n);
	all_stand(n);
	if (!fzn_node_records_list_each(n->records, (const uint8_t *)FZN_NODE_TASK_WORD_LIST,
	                                sizeof(FZN_NODE_TASK_WORD_LIST) - 1u, word_read, n)
	    || !fzn_node_records_list_each(n->records, (const uint8_t *)FZN_NODE_TASK_VOTE_LIST,
	                                   sizeof(FZN_NODE_TASK_VOTE_LIST) - 1u, vote_read, n)
	    || !fzn_node_records_list_each(n->records, (const uint8_t *)FZN_NODE_FACT_LIST,
	                                   sizeof(FZN_NODE_FACT_LIST) - 1u, fact_read, n)
	    || s->failed)
		return 0;
	s->moved = 0;
	return hosts_read(n);
}

static int by_task(const void *key, const void *word)
{
	return memcmp(key, ((const fzn_task_word_t *)word)->task, FZN_TASK_ID_LEN);
}

/* A TASK'S WORDS: they are read in the order of their members, so together. */
static fzn_task_word_t *words_of(struct fzn_node_tasks_state *s, const uint8_t id[FZN_TASK_ID_LEN], size_t *n)
{
	fzn_task_word_t *w = s->n_words ? bsearch(id, s->words, s->n_words, sizeof(*w), by_task) : NULL;
	size_t k = 0;

	*n = 0;
	if (!w)
		return s->words;
	while (w > s->words && !memcmp(w[-1].task, id, FZN_TASK_ID_LEN))
		w--;
	while (w + k < s->words + s->n_words && !memcmp(w[k].task, id, FZN_TASK_ID_LEN))
		k++;
	*n = k;
	return w;
}

static fzn_task_vote_t *votes_of(struct fzn_node_tasks_state *s, const uint8_t id[FZN_TASK_ID_LEN], size_t *n)
{
	size_t i = 0, k = 0;

	while (i < s->n_votes && memcmp(s->votes[i].task, id, FZN_TASK_ID_LEN) != 0)
		i++;
	while (i + k < s->n_votes && !memcmp(s->votes[i + k].task, id, FZN_TASK_ID_LEN))
		k++;
	*n = k;
	return s->votes + (k ? i : 0u);
}

/* WHEN IT WAS STATED in words this host does not read, if that is what stands; else 0. */
static uint64_t unread_at(const struct fzn_node_tasks_state *s, const uint8_t id[FZN_TASK_ID_LEN])
{
	size_t i;

	for (i = 0; i < s->n_unread; i++)
		if (!memcmp(s->unread[i].id, id, FZN_TASK_ID_LEN))
			return s->unread[i].at_ms;
	return 0;
}

static fzn_task_t *task_named(fzn_node_tasks_t *n, const char *name, size_t len)
{
	size_t i;

	for (i = 0; i < n->state->n_tasks; i++)
		if (strlen(n->state->tasks[i]->name) == len && !memcmp(n->state->tasks[i]->name, name, len))
			return n->state->tasks[i];
	return NULL;
}

struct of_task {
	const struct fzn_node_tasks_state *s;
	const fzn_task_t *t;
};

static const fzn_task_host_t *host_of(const struct fzn_node_tasks_state *s, const uint8_t id[FZN_TASK_ID_LEN])
{
	size_t i;

	for (i = 0; i < s->n_hosts; i++)
		if (!memcmp(s->hosts[i].key, id, FZN_TASK_ID_LEN))
			return &s->hosts[i];
	return NULL;
}

static int goes_on(void *ctx, const uint8_t a[FZN_TASK_ID_LEN], const uint8_t b[FZN_TASK_ID_LEN])
{
	const struct of_task *const o = ctx;
	const fzn_task_host_t *const x = host_of(o->s, a), *const y = host_of(o->s, b);

	return x && y ? fzn_task_better(o->t, x, y) : 0;
}

/* WHEN THE ONE IT COMES AFTER WAS DONE, sec 2226, by what the records say of it now. */
static void followed(struct fzn_node_tasks_state *s, fzn_task_t *t, uint64_t now)
{
	const char *before = t->after;
	const fzn_task_word_t *words;
	size_t i, k, n;

	if (!t->after[0])
		return;
	t->after_ms = 0;
	t->after_gone = 1;
	for (i = 0; i < s->n_tasks; i++)
		if (!strcmp(s->tasks[i]->name, t->after)) {
			words = words_of(s, s->tasks[i]->id, &n);
			t->after_ms = fzn_task_done_ms(s->tasks[i], words, n, now);
			t->after_gone = 0;
			break;
		}
	/* A RING, which one host refuses to state and two that have not heard each other can. */
	for (k = 0; !t->after_gone && before[0] && k < s->n_tasks; k++) {
		if (!strcmp(before, t->name))
			t->after_gone = 2;
		for (i = 0; i < s->n_tasks && strcmp(s->tasks[i]->name, before) != 0; i++)
			;
		before = i < s->n_tasks ? s->tasks[i]->after : "";
	}
}

static void stands(struct fzn_node_tasks_state *s, fzn_task_t *t, const fzn_task_word_t *words, size_t n,
                   uint64_t now, fzn_task_standing_t *out)
{
	struct of_task o = { s, t };

	followed(s, t, now);
	fzn_task_stands(t, words, n, now, goes_on, &o, out);
}

static struct owed *owed_of(struct fzn_node_tasks_state *s, const uint8_t id[FZN_TASK_ID_LEN])
{
	size_t i;

	for (i = 0; i < s->n_owed; i++)
		if (!memcmp(s->owed[i].id, id, FZN_TASK_ID_LEN))
			return &s->owed[i];
	return NULL;
}

/* WHETHER A RUN OF IT WAITS that nobody has begun, and since when: the first such, though the other
 * has been done again since. */
static void owed_since(struct fzn_node_tasks_state *s, fzn_task_t *t, const fzn_task_word_t *words, size_t n,
                       const fzn_task_standing_t *st, uint64_t now)
{
	const fzn_task_word_t *const last = fzn_task_newest(t, words, n, now);
	struct owed *o = owed_of(s, t->id), *more;

	if (!t->after[0])
		return;
	if (o && last && last->says != FZN_TASK_SAYS_CLAIMED && last->began_ms
	    && (last->run >= o->since_ms || last->began_ms >= o->since_ms)) {
		*o = s->owed[--s->n_owed];
		o = NULL;
	}
	if (!o && (st->state == FZN_TASK_OPEN || st->state == FZN_TASK_LATE)
	    && !(last && last->run == st->run && last->says != FZN_TASK_SAYS_CLAIMED && last->began_ms)) {
		more = realloc(s->owed, (s->n_owed + 1u) * sizeof(*more));
		if (!more)
			return;
		s->owed = more;
		o = &s->owed[s->n_owed++];
		memcpy(o->id, t->id, FZN_TASK_ID_LEN);
		o->since_ms = st->run;
	}
	if (o && o->since_ms < t->at_ms)
		o->since_ms = t->at_ms;
	t->owed_ms = o ? o->since_ms : 0u;
}

static int at_it(const fzn_task_word_t *w)
{
	return w->says == FZN_TASK_SAYS_CLAIMED || w->says == FZN_TASK_SAYS_WORKING;
}

/* HOW MUCH EACH HOST IS AT, and of `t`'s operation. */
static void count_busy(struct fzn_node_tasks_state *s, const fzn_task_t *t, uint64_t now)
{
	size_t i, j;

	for (i = 0; i < s->n_hosts; i++)
		s->hosts[i].underway = s->hosts[i].busy = 0;
	for (i = 0; i < s->n_tasks; i++) {
		size_t n;
		const fzn_task_word_t *const w = words_of(s, s->tasks[i]->id, &n);

		for (j = 0; j < n; j++) {
			fzn_task_host_t *h;

			/* ITS TURN OVER, it has a place again from then. */
			if (!at_it(&w[j]) && !strcmp(s->tasks[i]->does, t->does) && w[j].said_ms <= now
			    && (h = (fzn_task_host_t *)(uintptr_t)host_of(s, w[j].host)) && w[j].said_ms > h->from_ms)
				h->from_ms = w[j].said_ms;
			if (!at_it(&w[j]) || w[j].stated_ms != s->tasks[i]->at_ms || w[j].said_ms + s->tasks[i]->alive_ms <= now
			    || !(h = (fzn_task_host_t *)(uintptr_t)host_of(s, w[j].host)))
				continue;
			h->underway++;
			h->busy += !strcmp(s->tasks[i]->does, t->does);
		}
	}
}

/* ---- written ---------------------------------------------------------------- */

static int word_written(fzn_node_tasks_t *n, const uint8_t id[FZN_TASK_ID_LEN], const char *name, const fzn_task_word_t *w)
{
	char member[2u * HEX_ID + 2u], value[FZN_SETTING_VALUE_MAX + 1u];
	int k;

	hex_of(id, FZN_TASK_ID_LEN, member);
	member[HEX_ID] = '.';
	hex_of(n->self, FZN_TASK_ID_LEN, member + HEX_ID + 1u);
	k = snprintf(value, sizeof(value),
	             "%c %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %s", (char)w->says,
	             w->stated_ms, w->run, w->turn, w->began_ms, w->said_ms, w->again_ms, w->until_ms, w->put_off, w->text);
	if (k < 0 || (size_t)k >= sizeof(value) || !change(n, FZN_NODE_TASK_WORD_LIST, member, value)) {
		say(n, FZN_ENTRY_WARNING, "%s: what this host says of it (%c, run %" PRIu64 " turn %" PRIu64 ") was not kept",
		            name, (char)w->says, w->run, w->turn);
		return 0;
	}
	told(n, name);
	return 1;
}

/* A LINE for a word, whole characters that a record takes and nothing else, sec 2249: of another a
 * `?`, of a control a space. A program's last line is whatever it printed, and the word that its
 * work was done was refused for it, so every host did it again. */
static void line_of(const char *text, size_t len, char *out, size_t cap)
{
	size_t i = 0, at = 0, of;

	while (i < len) {
		const unsigned char c = (unsigned char)text[i];

		of = c < 0x80u ? 1u : c < 0xe0u ? 2u : c < 0xf0u ? 3u : 4u;
		if (c < 0x20u || c == 0x7fu) {
			if (at + 1u >= cap)
				break;
			out[at++] = ' ';
			i++;
		} else if (of <= len - i && fzn_setting_value_ok((const uint8_t *)text + i, of)) {
			if (at + of >= cap)
				break;
			memcpy(out + at, text + i, of);
			at += of;
			i += of;
		} else {
			if (at + 1u >= cap)
				break;
			/* ONE FOR EACH CHARACTER that is none: the bytes that go on from it are passed. */
			out[at++] = '?';
			for (i++; i < len && ((unsigned char)text[i] & 0xc0u) == 0x80u;)
				i++;
		}
	}
	out[at] = '\0';
}

/* WHAT THIS HOST SAID LAST of the task `id`, of this statement or an older one. */
static fzn_task_word_t *last_word(fzn_node_tasks_t *n, const uint8_t id[FZN_TASK_ID_LEN])
{
	size_t k, i;
	fzn_task_word_t *const w = words_of(n->state, id, &k);

	for (i = 0; i < k; i++)
		if (!memcmp(w[i].host, n->self, FZN_TASK_ID_LEN))
			return &w[i];
	return NULL;
}

static fzn_task_word_t *my_word(fzn_node_tasks_t *n, const fzn_task_t *t)
{
	fzn_task_word_t *const w = last_word(n, t->id);

	return w && w->stated_ms == t->at_ms ? w : NULL;
}

static struct turn *my_turn(struct fzn_node_tasks_state *s, const uint8_t id[FZN_TASK_ID_LEN])
{
	size_t i;

	for (i = 0; i < s->n_turns; i++)
		if (!memcmp(s->turns[i].id, id, FZN_TASK_ID_LEN))
			return &s->turns[i];
	return NULL;
}

/* UNTIL WHEN THE PROGRAM of a turn may be at it, by when it was last told that it may: it stops of
 * itself where it hears nothing for `alive`. 0 where none has it. */
static uint64_t program_until(const struct turn *r)
{
	return !r ? 0u : r->given ? r->beat_ms + r->alive_ms : r->unsure ? r->unsure_ms : 0u;
}

/* THE SAME FOR A WORD said at `now`: a program is told that it may go on for a quarter of `alive`
 * more before the next is written. */
static uint64_t word_until(const fzn_task_t *t, uint64_t now)
{
	return now + t->alive_ms + t->alive_ms / 4u;
}

/* THE TURN THIS HOST HAS by its word, and when the program at it last spoke: after a start of
 * the daemon, from then, and a program may have it that this daemon knows nothing of. */
static struct turn *turn_of_word(fzn_node_tasks_t *n, const fzn_task_t *t, const fzn_task_word_t *w, uint64_t now)
{
	struct fzn_node_tasks_state *const s = n->state;
	struct turn *r = my_turn(s, t->id), *more;
	const fzn_task_word_t *had;

	if (!r) {
		more = realloc(s->turns, (s->n_turns + 1u) * sizeof(*more));
		if (!more)
			return NULL;
		s->turns = more;
		r = &s->turns[s->n_turns++];
		memset(r, 0, sizeof(*r));
		memcpy(r->id, t->id, FZN_TASK_ID_LEN);
		had = last_word(n, t->id);
		if (had && (had->stated_ms != w->stated_ms || had->run != w->run || had->turn != w->turn))
			r->before_ms = had->until_ms;
	}
	if (r->stated_ms != w->stated_ms || r->run != w->run || r->turn != w->turn) {
		if (program_until(r) > r->before_ms)
			r->before_ms = program_until(r);
		r->stated_ms = w->stated_ms;
		r->run = w->run;
		r->turn = w->turn;
		r->alive_ms = t->alive_ms;
		r->beat_ms = now;
		r->given = 0;
		r->unsure = w->says == FZN_TASK_SAYS_WORKING;
		/* NOT FROM NOW ON: only this daemon tells it that it may go on. A host back from a crash
		 * kept the others waiting for a program that had died with it. */
		r->unsure_ms = w->until_ms;
	}
	return r;
}

/* BEGUN HERE NOW: no program has it yet. */
static void turn_begun(fzn_node_tasks_t *n, const fzn_task_t *t, const fzn_task_word_t *w, uint64_t now)
{
	struct turn *const r = turn_of_word(n, t, w, now);

	if (r) {
		r->beat_ms = now;
		r->given = r->unsure = 0;
	}
}

/* UNTIL WHEN A PROGRAM OF THIS HOST'S may be at a turn of the task `id` that is over. */
static uint64_t program_here_until(fzn_node_tasks_t *n, const uint8_t id[FZN_TASK_ID_LEN])
{
	const struct turn *const r = my_turn(n->state, id);
	const fzn_task_word_t *const w = last_word(n, id);
	uint64_t until = program_until(r);

	if (r && r->before_ms > until)
		until = r->before_ms;
	/* NOTHING BUT THE RECORD, where the daemon was begun anew since. */
	if (!r && w && w->until_ms > until)
		until = w->until_ms;
	return until;
}

/* THIS HOST'S TURN ENDED, by the program or, `told` 0, without its having said so: it may then be
 * at it yet, for as long as it may be silent. */
static int ended(fzn_node_tasks_t *n, const fzn_task_t *t, const fzn_task_word_t *mine, fzn_task_says_t how, int told_so,
                 uint64_t again_ms, const char *text, size_t len)
{
	struct turn *const r = my_turn(n->state, t->id);
	fzn_task_word_t w = *mine;

	if (told_so && r)
		r->given = r->unsure = 0;
	w.until_ms = told_so || mine->says == FZN_TASK_SAYS_CLAIMED ? 0u : program_until(r);
	w.says = how;
	w.said_ms = now_of(n);
	w.again_ms = again_ms;
	/* IN A ROW: what is done, or failed, ends it; a turn lost to silence says nothing of the work. */
	if (told_so && how == FZN_TASK_SAYS_LATER)
		w.put_off++;
	else if (how == FZN_TASK_SAYS_DONE || how == FZN_TASK_SAYS_FAILED || how == FZN_TASK_SAYS_WRONG)
		w.put_off = 0;
	/* WHAT THE PROGRAM SAID is told with how often it said it, and nothing else in its place. */
	if (!w.put_off || told_so)
		line_of(text, len, w.text, sizeof(w.text));
	say(n, how == FZN_TASK_SAYS_DONE || how == FZN_TASK_SAYS_LATER ? FZN_ENTRY_INFO : FZN_ENTRY_NOTE, "%s, run %" PRIu64 " turn %" PRIu64 ": %s here after %" PRIu64 " s: %.*s", t->name, w.run, w.turn,
	            how == FZN_TASK_SAYS_DONE     ? "done"
	            : how == FZN_TASK_SAYS_LATER  ? "not possible for any host now, to be tried again"
	            : how == FZN_TASK_SAYS_WRONG  ? "refused as wrong for every host"
	            : how == FZN_TASK_SAYS_FAILED ? "failed"
	                                          : "given up to another",
	            w.said_ms > w.began_ms ? (w.said_ms - w.began_ms) / 1000u : 0u, len ? (int)(len > 256u ? 256u : len) : 18, len ? text : "nothing said of it");
	/* A CLAIM GIVEN UP: nothing was begun. */
	if (mine->says == FZN_TASK_SAYS_CLAIMED)
		w.began_ms = 0;
	if (word_written(n, t->id, t->name, &w))
		return 1;
	/* HOW IT ENDED DOES NOT HANG ON WHAT IT SAID. */
	if (!w.text[0])
		return 0;
	w.text[0] = '\0';
	return word_written(n, t->id, t->name, &w);
}

static struct offer *offer_of(struct fzn_node_tasks_state *s, const char *operation, uint64_t now)
{
	size_t i;

	for (i = 0; i < s->n_offers; i++)
		if (!strcmp(s->offers[i].operation, operation) && s->offers[i].heard && s->offers[i].places && now < s->offers[i].until_ms)
			return &s->offers[i];
	return NULL;
}

static fzn_node_tasks_err_t fact_written(fzn_node_tasks_t *n, const char *source, size_t source_len, const char *text,
                                         size_t len)
{
	char member[HEX_ID + FZN_NODE_FACT_SOURCE_MAX + 2u], value[FZN_SETTING_VALUE_MAX + 1u];

	hex_of(n->self, FZN_TASK_ID_LEN, member);
	member[HEX_ID] = '.';
	memcpy(member + HEX_ID + 1u, source, source_len);
	member[HEX_ID + 1u + source_len] = '\0';
	memcpy(value, text, len);
	value[len] = '\0';
	if (!change(n, FZN_NODE_FACT_LIST, member, len ? value : NULL))
		return FZN_NODE_TASKS_BACKEND;
	say(n, FZN_ENTRY_DEBUG, "what is so of this host, by %.*s: %s", (int)source_len, source,
	            len ? value : "nothing any longer");
	told(n, "-");
	return FZN_NODE_TASKS_OK;
}

/* WHAT IS OFFERED HERE, as the fact other hosts choose by. */
static void offers_written(fzn_node_tasks_t *n, uint64_t now)
{
	struct fzn_node_tasks_state *const s = n->state;
	char text[FZN_SETTING_VALUE_MAX + 1u];
	size_t i, at = 0;

	for (i = 0; i < s->n_offers; i++) {
		int k;

		if (!s->offers[i].places || now >= s->offers[i].until_ms)
			continue;
		k = snprintf(text + at, sizeof(text) - at, "%sdo.%s=%" PRIu32, at ? " " : "", s->offers[i].operation,
		             s->offers[i].places);
		if (k < 0 || (size_t)k >= sizeof(text) - at) {
			say(n, FZN_ENTRY_WARNING, "more operations are offered here than one record holds: %s and what "
			            "follows it is not told to the estate", s->offers[i].operation);
			text[at] = '\0';
			break;
		}
		at += (size_t)k;
	}
	(void)fact_written(n, "do", 2u, text, at);
}

/* ---- the pass ----------------------------------------------------------------- */

static void vote(fzn_node_tasks_t *n, const fzn_task_t *t, const fzn_task_word_t *words, size_t n_words,
                 const fzn_task_word_t *claim, uint64_t now)
{
	char member[2u * HEX_ID + 2u], value[FZN_SETTING_VALUE_MAX + 1u], who[HEX_ID + 1u];
	const fzn_task_vote_t *votes, *mine = NULL;
	size_t i, k;

	for (i = 0; i < t->n_voters && memcmp(t->voters[i], n->self, FZN_TASK_ID_LEN) != 0; i++)
		;
	if (i == t->n_voters)
		return;
	votes = votes_of(n->state, t->id, &k);
	for (i = 0; i < k; i++)
		if (!memcmp(votes[i].voter, n->self, FZN_TASK_ID_LEN))
			mine = &votes[i];
	if (mine && mine->stated_ms == claim->stated_ms && mine->run == claim->run && mine->turn == claim->turn
	    && !memcmp(mine->claimer, claim->host, FZN_TASK_ID_LEN) && mine->beat_ms >= claim->said_ms)
		return;
	if (!fzn_task_may_vote(t, mine, words, n_words, claim, now))
		return;
	hex_of(t->id, FZN_TASK_ID_LEN, member);
	member[HEX_ID] = '.';
	hex_of(n->self, FZN_TASK_ID_LEN, member + HEX_ID + 1u);
	hex_of(claim->host, FZN_TASK_ID_LEN, who);
	(void)snprintf(value, sizeof(value), "%s %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64, who, claim->stated_ms,
	               claim->run, claim->turn, claim->said_ms, fzn_task_vote_until(t, now));
	say(n, FZN_ENTRY_DEBUG, "%s, run %" PRIu64 " turn %" PRIu64 ": this host agrees that %s is at it", t->name,
	            claim->run, claim->turn, who);
	if (change(n, FZN_NODE_TASK_VOTE_LIST, member, value))
		told(n, t->name);
}

/* A BETTER HOST THAT IS OFF is woken by one host of those that are on, and by the next one where
 * half its time went by and it is off yet: which they are is `fzn_responsible_order`'s. */
static void wake(fzn_node_tasks_t *n, const fzn_task_t *t, const fzn_task_standing_t *st, const uint8_t key[32],
                 uint64_t now, uint64_t there_ms)
{
	struct fzn_node_tasks_state *const s = n->state;
	uint8_t (*keys)[32], what[2u * FZN_TASK_ID_LEN];
	size_t i, k = 0, mine = SIZE_MAX, *order;
	struct woken *more;

	if (!n->keep_on)
		return;
	/* ONCE FOR A TURN, each of those that are off: with one kept for a task, two that were better took
	 * each other's place, and both were woken at each pass, 1440 times in an hour. */
	for (i = 0; i < s->n_woken; i++)
		if (!memcmp(s->woken[i].id, t->id, FZN_TASK_ID_LEN) && !memcmp(s->woken[i].host, key, FZN_TASK_ID_LEN)) {
			if (s->woken[i].run == st->run && s->woken[i].turn == st->turn)
				return;
			break;
		}
	keys = calloc(s->n_hosts, sizeof(*keys));
	order = calloc(s->n_hosts, sizeof(*order));
	for (size_t j = 0; keys && order && j < s->n_hosts; j++)
		if (s->hosts[j].heard_ms && s->hosts[j].heard_ms + there_ms >= now) {
			if (j == s->self_at)
				mine = k;
			memcpy(keys[k++], s->hosts[j].key, 32u);
		}
	memcpy(what, t->id, FZN_TASK_ID_LEN);
	memcpy(what + FZN_TASK_ID_LEN, key, FZN_TASK_ID_LEN);
	if (keys && order && fzn_responsible_order(n->hash, what, sizeof(what), (const uint8_t (*)[32])keys, k, order)) {
		size_t at = 0;

		while (at < k && order[at] != mine)
			at++;
		if (at < k && now >= st->since_ms + at * (t->wake_ms / 2u + 1u)) {
			if (i == s->n_woken) {
				more = realloc(s->woken, (s->n_woken + 1u) * sizeof(*more));
				if (more) {
					s->woken = more;
					s->n_woken++;
				}
			}
			if (i < s->n_woken) {
				memcpy(s->woken[i].id, t->id, FZN_TASK_ID_LEN);
				memcpy(s->woken[i].host, key, FZN_TASK_ID_LEN);
				s->woken[i].run = st->run;
				s->woken[i].turn = st->turn;
				say(n, FZN_ENTRY_INFO, "%s: %02x%02x%02x%02x would do it best and is off: woken for it",
				            t->name, key[0], key[1], key[2], key[3]);
				n->keep_on(n->ctx, key, t->wake_ms);
			}
		}
	}
	free(keys);
	free(order);
}

/* THE HOSTS THAT MAY DO IT, `tried` of them having had their turn and `on` of the rest being on. */
struct able {
	size_t able, tried, on;
};

static struct able able_of(const struct fzn_node_tasks_state *s, const fzn_task_t *t, const fzn_task_word_t *words, size_t n_words,
                           const fzn_task_standing_t *st, const size_t *order, size_t n_order, uint64_t now, uint64_t there_ms)
{
	struct able a = { n_order, 0, 0 };
	size_t i;

	for (i = 0; i < n_order; i++) {
		const fzn_task_host_t *const h = &s->hosts[order[i]];

		if (fzn_task_spent(t, words, n_words, st, h->key))
			a.tried++;
		else
			a.on += h->heard_ms && h->heard_ms + there_ms >= now;
	}
	return a;
}

#define WHY_MAX 224u

/* WHY NOBODY DOES IT, into `why`, or NULL. */
static const char *undone_of(const fzn_task_t *t, const fzn_task_word_t *words, size_t n_words, const fzn_task_standing_t *st,
                             const struct able *a, uint64_t now, char why[WHY_MAX])
{
	const fzn_task_word_t *const last = fzn_task_newest(t, words, n_words, now);
	const uint64_t grace = t->next_ms > 60000u ? t->next_ms : 60000u;

	/* NOT NOW, AND NOT THEN EITHER: each such answer is no failure, and nobody was ever told of a
	 * disk that is mounted on no day. */
	if (last && last->put_off > FZN_NODE_TASKS_PUT_OFF_MOST) {
		(void)snprintf(why, WHY_MAX, "each of the last %" PRIu64 " tries was put off as not possible just then%s%s", last->put_off,
		               last->text[0] ? ": " : "", last->text);
		return why;
	}
	/* WITH `until` AS LONG AS `every` no run is ever late, the next one being due by then. */
	if (t->after_gone && now >= t->at_ms + grace) {
		(void)snprintf(why, WHY_MAX, t->after_gone == 2 ? "it is to come after %s, and that one after this"
		                                                 : "it is to come after %s, and there is no such task any more", t->after);
		return why;
	}
	if (t->owed_ms && t->until_ms && now >= t->owed_ms + t->until_ms)
		return "nobody began it in time";
	if (fzn_task_passed(t, words, n_words, st, now) && now >= st->since_ms + grace)
		return "nobody began it the last time it was due, nor since";
	if (st->state == FZN_TASK_WRONG)
		return "the host that tried it says no host could";
	if (st->state == FZN_TASK_LATE)
		return "nobody began it in time";
	/* ASKED FOR LONG AND NOT AGREED ON: the voters are the hosts there were as it was stated,
	 * and those may be off, or gone for good. */
	if (st->state == FZN_TASK_CLAIMED)
		return now >= st->since_ms + 2u * t->alive_ms
		               ? "too few of the hosts that are to agree on it answer; stated again, it names others"
		               : NULL;
	if (st->state != FZN_TASK_OPEN || now < st->since_ms + grace)
		return NULL;
	if (!a->able)
		return "no host of the estate may do it";
	if (a->tried == a->able)
		return "every host that may do it has failed";
	if (!a->on && now >= st->since_ms + grace + t->wake_ms)
		return a->tried ? "those that may do it have failed, and the rest of them are off" : "every host that may do it is off";
	return NULL;
}

static void task_pass(fzn_node_tasks_t *n, fzn_task_t *t, size_t *order, uint64_t now)
{
	struct fzn_node_tasks_state *const s = n->state;
	const uint64_t there = n->there_ms ? n->there_ms : FZN_NODE_TASKS_THERE_MS;
	const uint64_t unheard = n->unheard_ms ? n->unheard_ms(n->ctx) : 0u;
	uint64_t until;
	size_t n_words, n_votes, n_order, i;
	struct able able = { 0, 0, 0 };
	const fzn_task_word_t *const words = words_of(s, t->id, &n_words);
	fzn_task_word_t *const mine = my_word(n, t);
	const fzn_task_word_t *last;
	fzn_task_standing_t st;
	fzn_task_word_t w;
	const char *why;
	char why_not[WHY_MAX];

	stands(s, t, words, n_words, now, &st);
	owed_since(s, t, words, n_words, &st, now);
	if (mine && at_it(mine)) {
		struct turn *const r = turn_of_word(n, t, mine, now);

		if (st.by != mine) {
			if (mine->run < st.run)
				(void)ended(n, t, mine, FZN_TASK_SAYS_OVER, 0, 0, "the time of its next run has come", 33u);
			else
				(void)ended(n, t, mine, FZN_TASK_SAYS_OVER, 0, 0, "another host has it", 19u);
			return;
		}
		if (st.state == FZN_TASK_LATE && mine->says == FZN_TASK_SAYS_CLAIMED) {
			(void)ended(n, t, mine, FZN_TASK_SAYS_OVER, 0, 0, "too few agreed on it in time", 28u);
			return;
		}
		/* AWAY LONGER THAN A HOST MAY BE SILENT, off or asleep: the turn is over, though who has
		 * it now is not heard yet. No failure of this host's: where nobody has, it may be again. */
		if (now >= mine->said_ms + t->alive_ms) {
			(void)ended(n, t, mine, FZN_TASK_SAYS_LATER, 0, now + t->next_ms, "its host was away longer than it may be", 39u);
			return;
		}
		/* A CLAIM IS NO WORK: one that waits long for the voters has used none of it. */
		if (mine->says == FZN_TASK_SAYS_WORKING && now >= mine->began_ms + t->longest_ms) {
			(void)ended(n, t, mine, FZN_TASK_SAYS_FAILED, 0, 0, "it took longer than it may", 26u);
			return;
		}
		if (mine->says == FZN_TASK_SAYS_WORKING && r && now >= r->beat_ms + t->alive_ms / 2u) {
			/* GIVEN, AND NEVER A WORD: the answer that gave it was lost, or its program ended as it
			 * came. No failure of this host's (sec 2249): it may be again. */
			if (r->given && !r->spoke)
				(void)ended(n, t, mine, FZN_TASK_SAYS_LATER, 0, now + t->next_ms, "the program it was given to never spoke", 39u);
			else
				(void)ended(n, t, mine, FZN_TASK_SAYS_FAILED, 0, 0,
				            r->given ? "the program doing it fell silent" : "no program came for it", r->given ? 32u : 22u);
			return;
		}
	}
	if ((st.state == FZN_TASK_CLAIMED || st.state == FZN_TASK_WORKING) && n->undone
	    && (why = undone_of(t, words, n_words, &st, &able, now, why_not)))
		n->undone(n->ctx, t, why);
	if (t->harmful && (st.state == FZN_TASK_CLAIMED || st.state == FZN_TASK_WORKING))
		vote(n, t, words, n_words, st.by, now);
	if (mine && at_it(mine) && t->harmful) {
		const fzn_task_vote_t *const votes = votes_of(s, t->id, &n_votes);
		const uint64_t agreed = fzn_task_agreed(t, votes, n_votes, mine);

		w = *mine;
		if (mine->says == FZN_TASK_SAYS_WORKING) {
			/* AN EIGHTH BEFORE THE OTHERS MAY AGREE ON ANOTHER, so that this one has stopped. */
			if (now >= agreed + t->alive_ms - t->alive_ms / 8u)
				(void)ended(n, t, mine, FZN_TASK_SAYS_OVER, 0, 0, "most of the hosts asked no longer answer", 40u);
		} else if (agreed && now < agreed + t->alive_ms / 2u) {
			w.says = FZN_TASK_SAYS_WORKING;
			w.began_ms = w.said_ms = now;
			w.until_ms = word_until(t, now);
			turn_begun(n, t, &w, now);
			say(n, FZN_ENTRY_INFO, "%s, run %" PRIu64 " turn %" PRIu64 ": most of its %zu voters agree, and it is begun here",
			    t->name, w.run, w.turn, t->n_voters);
			(void)word_written(n, t->id, t->name, &w);
		} else if (now >= mine->said_ms + t->alive_ms / 4u) {
			w.said_ms = now;
			w.until_ms = word_until(t, now);
			(void)word_written(n, t->id, t->name, &w);
		}
		return;
	}
	if (st.state == FZN_TASK_CLAIMED || st.state == FZN_TASK_WORKING)
		return;
	/* WHO MAY AND IN WHICH ORDER is asked of every host's facts, and only for what is to be taken. */
	if (st.state != FZN_TASK_OPEN) {
		if (n->undone && (why = undone_of(t, words, n_words, &st, &able, now, why_not)))
			n->undone(n->ctx, t, why);
		return;
	}
	if (!s->weigh && !offer_of(s, t->does, now))
		return;
	count_busy(s, t, now);
	n_order = fzn_task_order(t, st.run, n->hash, s->hosts, s->n_hosts, order);
	if (n_order == SIZE_MAX)
		return;
	able = able_of(s, t, words, n_words, &st, order, n_order, now, there);
	why = undone_of(t, words, n_words, &st, &able, now, why_not);
	/* JUST BACK, it knows nothing yet of what the others did. */
	if (why && n->undone && !(unheard && unheard <= t->next_ms))
		n->undone(n->ctx, t, why);
	/* THE BEST THERE IS, OFF, is woken; and those better than this one that are on go first. */
	for (i = 0; t->wake_ms && i < n_order; i++) {
		const fzn_task_host_t *const h = &s->hosts[order[i]];

		if (fzn_task_spent(t, words, n_words, &st, h->key))
			continue;
		if (h->heard_ms && h->heard_ms + there >= now)
			break;
		wake(n, t, &st, h->key, now, there);
	}
	if (!offer_of(s, t->does, now) || fzn_task_take_at(t, &st, words, n_words, s->hosts, order, n_order, s->self_at, now, there) > now)
		return;
	/* JUST BACK, off or asleep until now: it holds what was so before, and another may have done it,
	 * or be at it. Until it has heard one, or has had the time each host is given to take it. */
	if (unheard && unheard <= t->next_ms) {
		if (!s->waits)
			say(n, FZN_ENTRY_INFO, "%s, run %" PRIu64 ": this host is just back and has heard no other yet: not begun "
			    "before it has, or for %" PRIu64 " s", t->name, st.run, (t->next_ms - unheard) / 1000u);
		s->waits = 1;
		return;
	}
	/* A PROGRAM MAY BE AT IT YET, of this host's turn before or of what the task said before. */
	if (t->harmful && ((until = program_here_until(n, t->id)) > now
	                   || (until = fzn_task_older_until(t, words, n_words, n->self, now)) > now)) {
		say(n, FZN_ENTRY_DEBUG, "%s, run %" PRIu64 " turn %" PRIu64 ": a program may be at it yet, for %" PRIu64 " s at the most",
		    t->name, st.run, st.turn, (until - now) / 1000u);
		return;
	}
	memset(&w, 0, sizeof(w));
	w.says = t->harmful ? FZN_TASK_SAYS_CLAIMED : FZN_TASK_SAYS_WORKING;
	w.stated_ms = t->at_ms;
	w.run = st.run;
	w.turn = st.turn;
	w.began_ms = w.said_ms = now;
	w.until_ms = word_until(t, now);
	/* CARRIED ON from the last try, whoever's. */
	last = fzn_task_newest(t, words, n_words, now);
	if (last && last->put_off) {
		w.put_off = last->put_off;
		memcpy(w.text, last->text, sizeof(w.text));
	}
	turn_begun(n, t, &w, now);
	say(n, FZN_ENTRY_INFO, "%s, run %" PRIu64 " turn %" PRIu64 ": %s here, %zu host(s) may do it and %zu of them have failed",
	    t->name, w.run, w.turn, t->harmful ? "to be agreed on, and then begun" : "begun", n_order, able.tried);
	(void)word_written(n, t->id, t->name, &w);
}

static int stated(fzn_node_tasks_t *n, const uint8_t id[FZN_TASK_ID_LEN], const char *text, size_t len, uint64_t at,
                  uint64_t over);

/* WHAT THIS HOST STATED ONCE and another put other words in place of: taken back, but not before
 * those have reached every host, or one that has heard the first alone would hold no task. */
static void old_taken_back(fzn_node_tasks_t *n, uint64_t now)
{
	struct fzn_node_tasks_state *const s = n->state;
	size_t i;

	for (i = 0; i < s->n_old; i++)
		if (now >= s->old[i].since_ms + FZN_NODE_TASKS_OLD_MS && stated(n, s->old[i].id, NULL, 0, 0, 0))
			s->moved = 1;
}

static int by_id(const void *a, const void *b)
{
	return memcmp(a, b, FZN_TASK_ID_LEN);
}

static int stated_yet(const struct fzn_node_tasks_state *s, const uint8_t id[FZN_TASK_ID_LEN])
{
	return s->n_ids && bsearch(id, s->ids, s->n_ids, sizeof(*s->ids), by_id) != NULL;
}

/* WHAT IS LEFT OF TASKS THERE ARE NO MORE: who was woken for them, and this host's words and votes,
 * which were kept for good. Not at once: a vote binds, and a program may be at it yet. */
static void gone_taken_back(fzn_node_tasks_t *n, uint64_t now)
{
	struct fzn_node_tasks_state *const s = n->state;
	char member[2u * HEX_ID + 2u];
	size_t i, k = 0;

	for (i = 0; i < s->n_woken;) {
		if (stated_yet(s, s->woken[i].id))
			i++;
		else
			s->woken[i] = s->woken[--s->n_woken];
	}
	for (i = 0; i < s->n_owed;) {
		if (stated_yet(s, s->owed[i].id))
			i++;
		else
			s->owed[i] = s->owed[--s->n_owed];
	}
	for (i = 0; i < s->n_words + s->n_votes; i++) {
		const int word = i < s->n_words;
		const uint8_t *const id = word ? s->words[i].task : s->votes[i - s->n_words].task;
		const uint8_t *const by = word ? s->words[i].host : s->votes[i - s->n_words].voter;
		const uint64_t last = word ? s->words[i].said_ms > s->words[i].until_ms ? s->words[i].said_ms : s->words[i].until_ms
		                           : s->votes[i - s->n_words].held_ms;

		if (memcmp(by, n->self, FZN_TASK_ID_LEN) != 0 || stated_yet(s, id) || now < last + FZN_NODE_TASKS_GONE_MS)
			continue;
		hex_of(id, FZN_TASK_ID_LEN, member);
		member[HEX_ID] = '.';
		hex_of(n->self, FZN_TASK_ID_LEN, member + HEX_ID + 1u);
		if (change(n, word ? FZN_NODE_TASK_WORD_LIST : FZN_NODE_TASK_VOTE_LIST, member, NULL))
			k++;
	}
	if (k) {
		say(n, FZN_ENTRY_DEBUG, "%zu word(s) and votes of this host's are taken back, their tasks being gone for a week", k);
		s->moved = 1;
	}
}

void fzn_node_tasks_clock_moved(fzn_node_tasks_t *n, int64_t step_ms)
{
	struct fzn_node_tasks_state *const s = state_of(n);
	const uint64_t by = (uint64_t)step_ms; /* and round again where it was put back */
	fzn_task_word_t w;
	size_t i;

	if (!s || !step_ms)
		return;
	for (i = 0; i < s->n_offers; i++)
		if (s->offers[i].until_ms)
			s->offers[i].until_ms += by;
	for (i = 0; i < s->n_came; i++)
		if (s->came[i].from_ms)
			s->came[i].from_ms += by;
	s->looked_ms = s->weighed_ms = 0;
	if (!records_read(n))
		return;
	for (i = 0; i < s->n_turns; i++) {
		struct turn *const r = &s->turns[i];

		r->beat_ms += by;
		if (r->unsure_ms)
			r->unsure_ms += by;
		if (r->before_ms)
			r->before_ms += by;
	}
	/* WHAT THIS HOST IS AT goes on, and is said with the times that others know. */
	for (i = 0; i < s->n_tasks; i++) {
		const fzn_task_word_t *const mine = my_word(n, s->tasks[i]);

		if (!mine || !at_it(mine))
			continue;
		w = *mine;
		w.began_ms += by;
		w.said_ms += by;
		if (w.until_ms)
			w.until_ms += by;
		(void)word_written(n, s->tasks[i]->id, s->tasks[i]->name, &w);
	}
	say(n, FZN_ENTRY_NOTE, "the clock that tasks go by was put %" PRIu64 " s %s: what is under way here goes on",
	    (uint64_t)(step_ms < 0 ? -step_ms : step_ms) / 1000u, step_ms < 0 ? "back" : "on");
}

/* WHAT THIS HOST SAID BY A CLOCK THAT WAS WRONG, of a run whose time has not come: taken back, or that
 * run would be passed over as done once it does. */
static void ahead_taken_back(fzn_node_tasks_t *n, uint64_t now)
{
	struct fzn_node_tasks_state *const s = n->state;
	char member[2u * HEX_ID + 2u];
	size_t i, k = 0;

	for (i = 0; n->clock_known && i < s->n_tasks; i++) {
		const fzn_task_word_t *const w = my_word(n, s->tasks[i]);

		if (!w || at_it(w) || !fzn_task_ahead(s->tasks[i], w, now))
			continue;
		say(n, FZN_ENTRY_NOTE, "%s, run %" PRIu64 ": said by a clock that was wrong, before its time: taken back", s->tasks[i]->name,
		    w->run);
		hex_of(w->task, FZN_TASK_ID_LEN, member);
		member[HEX_ID] = '.';
		hex_of(n->self, FZN_TASK_ID_LEN, member + HEX_ID + 1u);
		k += change(n, FZN_NODE_TASK_WORD_LIST, member, NULL) != 0;
	}
	if (k)
		s->moved = 1;
}

void fzn_node_tasks_pass(fzn_node_tasks_t *n)
{
	struct fzn_node_tasks_state *const s = state_of(n);
	const uint64_t now = s ? now_of(n) : 0u;
	size_t *order, i;
	int lapsed = 0;

	/* NOTHING ANYBODY STATED OR OFFERS: no host is asked after, which costs most. */
	/* AND WHAT IS LEFT OF TASKS THERE WERE is looked at now and then. */
	if (s && !s->moved && !s->n_tasks && !s->n_offers && (!(s->n_words + s->n_votes) || now < s->weighed_ms + 3600000u))
		return;

	/* AT ONCE WHERE SOMETHING CAME, but once a second at most; else each five seconds. */
	if (!s || (now >= s->looked_ms && now < s->looked_ms + (s->moved ? 1000u : 5000u)))
		return;
	s->looked_ms = now;
	if (!records_read(n) || !s->n_hosts)
		return;
	for (i = 0; i < s->n_offers;) {
		if (now < s->offers[i].until_ms) {
			i++;
			continue;
		}
		say(n, FZN_ENTRY_NOTE, "no program asks for %s here any longer: it is not offered", s->offers[i].operation);
		s->offers[i] = s->offers[--s->n_offers];
		lapsed = 1;
	}
	if (lapsed)
		offers_written(n, now);
	if (n->unheard_ms && !n->unheard_ms(n->ctx))
		s->waits = 0;
	old_taken_back(n, now);
	ahead_taken_back(n, now);
	s->weigh = now < s->weighed_ms || now >= s->weighed_ms + FZN_NODE_TASKS_WEIGH_MS;
	if (s->weigh) {
		s->weighed_ms = now;
		gone_taken_back(n, now);
	}
	/* WHAT ONE TASK WROTE IS READ before the next is looked at, since a turn taken counts
	 * against the places; so the hosts may be more by then, and `order` is made anew. */
	for (i = 0; i < s->n_tasks; i++) {
		order = calloc(s->n_hosts, sizeof(*order));
		if (!order)
			return;
		task_pass(n, s->tasks[i], order, now);
		free(order);
		if (s->moved && (!records_read(n) || !s->n_hosts))
			return;
	}
}

/* ---- asked --------------------------------------------------------------------- */

static int refused(char *why, size_t cap, const char *what)
{
	if (why && cap)
		(void)snprintf(why, cap, "%s", what);
	return FZN_NODE_TASKS_MALFORMED;
}

struct standing_by {
	size_t index;
	int mains;
	size_t place;
};

static int steady_first(const void *a, const void *b)
{
	const struct standing_by *x = a, *y = b;

	return x->mains != y->mains ? y->mains - x->mains : x->place < y->place ? -1 : x->place > y->place;
}

/* THE HOSTS ASKED where two at once would harm: an odd number of those there, on the mains
 * before a battery. Named in the statement, so that every host counts the same ones. */
static size_t voters_named(fzn_node_tasks_t *n, const uint8_t id[FZN_TASK_ID_LEN], const fzn_task_t *had, uint64_t now,
                           char *out, size_t cap)
{
	struct fzn_node_tasks_state *const s = n->state;
	const uint64_t there = n->there_ms ? n->there_ms : FZN_NODE_TASKS_THERE_MS;
	struct standing_by *rows = calloc(s->n_hosts, sizeof(*rows));
	uint8_t (*keys)[32] = calloc(s->n_hosts, sizeof(*keys));
	size_t *order = calloc(s->n_hosts, sizeof(*order)), i, k = 0, want = 0, at = 0;
	char value[FZN_TASK_WORD_MAX + 1u];

	/* THE SAME AS BEFORE where most of those are there: what they agreed on last may be under way
	 * where this host has not heard of it, and others would know no more. */
	for (i = 0; had && i < had->n_voters; i++) {
		const fzn_task_host_t *const h = host_of(s, had->voters[i]);

		k += h && h->heard_ms && h->heard_ms + there >= now;
	}
	if (had && k > had->n_voters / 2u) {
		for (i = 0; i < had->n_voters && at + HEX_ID + 2u < cap; i++) {
			if (at)
				out[at++] = ',';
			hex_of(had->voters[i], FZN_TASK_ID_LEN, out + at);
			at += HEX_ID;
		}
		out[at] = '\0';
		free(rows);
		free(keys);
		free(order);
		return i;
	}
	k = 0;
	for (i = 0; rows && keys && order && i < s->n_hosts; i++)
		if (s->hosts[i].heard_ms && s->hosts[i].heard_ms + there >= now) {
			rows[k].index = i;
			rows[k].mains = fzn_task_fact(s->hosts[i].facts, "power", value) && !strcmp(value, "mains");
			memcpy(keys[k++], s->hosts[i].key, 32u);
		}
	if (k && fzn_responsible_order(n->hash, id, FZN_TASK_ID_LEN, (const uint8_t (*)[32])keys, k, order)) {
		for (i = 0; i < k; i++)
			rows[order[i]].place = i;
		qsort(rows, k, sizeof(*rows), steady_first);
		want = k >= FZN_TASK_VOTERS_MAX ? FZN_TASK_VOTERS_MAX : k >= 3u ? 3u : k;
		for (i = 0; i < want && at + HEX_ID + 2u < cap; i++) {
			if (at)
				out[at++] = ',';
			hex_of(s->hosts[rows[i].index].key, FZN_TASK_ID_LEN, out + at);
			at += HEX_ID;
		}
	}
	out[at] = '\0';
	free(rows);
	free(keys);
	free(order);
	return want;
}

/* `text` WRITTEN in parts, and what an older statement had past them taken back. */
static int stated(fzn_node_tasks_t *n, const uint8_t id[FZN_TASK_ID_LEN], const char *text, size_t len, uint64_t at,
                  uint64_t over)
{
	char member[2u * HEX_ID + 8u], value[FZN_SETTING_VALUE_MAX + 1u], hex[HEX_ID + 1u];
	uint8_t is[FZN_TASK_ID_LEN];
	size_t starts[PARTS_MAX + 2u], parts = 0, i, p = 0;

	if (text) {
		if (!digest(n, text, len, is))
			return 0;
		hex_of(is, sizeof(is), hex);
		while (p < len) {
			size_t take = len - p < PART_MAX ? len - p : PART_MAX;

			/* NOT INSIDE A CHARACTER, as a record holds whole ones. */
			while (p + take < len && ((unsigned char)text[p + take] & 0xc0u) == 0x80u)
				take--;
			if (parts >= PARTS_MAX || !take)
				return 0;
			starts[parts++] = p;
			p += take;
		}
		starts[parts] = len;
	}
	hex_of(id, FZN_TASK_ID_LEN, member);
	member[HEX_ID] = '.';
	hex_of(n->self, FZN_TASK_ID_LEN, member + HEX_ID + 1u);
	for (i = 0; i < PARTS_MAX; i++) {
		fzn_node_list_member_t m;

		(void)snprintf(member + 2u * HEX_ID + 1u, sizeof(member) - 2u * HEX_ID - 1u, ".%02u", (unsigned)i);
		if (i < parts) {
			(void)snprintf(value, sizeof(value), "%u %u %" PRIu64 " %" PRIu64 " %s %.*s", (unsigned)i, (unsigned)parts, at,
			               over, hex, (int)(starts[i + 1u] - starts[i]), text + starts[i]);
			if (!change(n, FZN_NODE_TASK_LIST, member, value))
				return 0;
		} else if (member_of(n, FZN_NODE_TASK_LIST, member, &m) && m.in
		           && !change(n, FZN_NODE_TASK_LIST, member, NULL)) {
			return 0;
		}
	}
	return 1;
}

/* EVERY PART OF A TASK, whoever stated it, as it is dropped. */
struct every_part {
	uint8_t id[FZN_TASK_ID_LEN];
	char (*members)[2u * HEX_ID + 5u];
	size_t n, cap;
	int failed;
};

static void every_part(void *ctx, const fzn_node_list_member_t *m)
{
	struct every_part *const e = ctx;
	uint8_t id[FZN_TASK_ID_LEN];

	if (!m->in || !id_of(m->member, m->member_len, id) || memcmp(id, e->id, sizeof(id)) != 0
	    || m->member_len >= sizeof(*e->members))
		return;
	if (!grown((void **)&e->members, &e->cap, e->n, sizeof(*e->members))) {
		e->failed = 1;
		return;
	}
	memcpy(e->members[e->n], m->member, m->member_len);
	e->members[e->n++][m->member_len] = '\0';
}

static int none_stated(fzn_node_tasks_t *n, const uint8_t id[FZN_TASK_ID_LEN])
{
	struct every_part e;
	size_t i;
	int ok;

	memset(&e, 0, sizeof(e));
	memcpy(e.id, id, sizeof(e.id));
	ok = fzn_node_records_list_each(n->records, (const uint8_t *)FZN_NODE_TASK_LIST, sizeof(FZN_NODE_TASK_LIST) - 1u,
	                                every_part, &e)
	     && !e.failed;
	for (i = 0; ok && i < e.n; i++)
		ok = change(n, FZN_NODE_TASK_LIST, e.members[i], NULL);
	free(e.members);
	return ok;
}

/* WHICH MOMENT `from=02:00` IS, by this host's clock: the next one there is; or that of a day. */
static int moment_of(const struct fzn_task_clock *c, uint64_t now, uint64_t *ms)
{
	const time_t t = (time_t)(now / 1000u);
	struct tm is;
	time_t at;

	/* THE ZONE READ AGAIN, as a device that travels changes it under a daemon that runs on. */
	tzset();
	if (!localtime_r(&t, &is))
		return 0;
	is.tm_hour = c->hour;
	is.tm_min = c->minute;
	is.tm_sec = 0;
	if (c->year) {
		is.tm_year = c->year - 1900;
		is.tm_mon = c->month - 1;
		is.tm_mday = c->day;
	}
	is.tm_isdst = -1; /* whether it is summer then is for the clock's own rules */
	at = mktime(&is);
	if (!c->year && at != (time_t)-1 && at <= t) {
		is.tm_mday++;
		is.tm_hour = c->hour;
		is.tm_min = c->minute;
		is.tm_isdst = -1;
		at = mktime(&is);
	}
	if (at == (time_t)-1 || at <= 0)
		return 0;
	*ms = (uint64_t)at * 1000u;
	return 1;
}

/* WHETHER WHAT IT IS TO COME AFTER can ever be done before it: 1, or 0 with `why`. */
static int follows(fzn_node_tasks_t *n, const fzn_task_t *t, const char *name, size_t name_len, char *why, size_t cap)
{
	const fzn_task_t *before = t;
	size_t i;

	for (i = 0; before->after[0] && i <= n->state->n_tasks; i++) {
		if (strlen(before->after) == name_len && !memcmp(before->after, name, name_len)) {
			if (why && cap)
				(void)snprintf(why, cap, before == t ? "after=%s: that is this task itself"
				                                     : "after=%s: that one is itself done only after this one, so neither would ever be",
				               t->after);
			return 0;
		}
		before = task_named(n, before->after, strlen(before->after));
		if (!before && !i) {
			if (why && cap)
				(void)snprintf(why, cap, "after=%s: there is no task of that name here; state that one first", t->after);
			return 0;
		}
		if (!before)
			return 1;
	}
	return 1;
}

static fzn_node_tasks_err_t state_it(fzn_node_tasks_t *n, const char *name, size_t name_len, const char *text,
                                     size_t text_len, int again, char *why, size_t cap)
{
	struct fzn_node_tasks_state *const s = state_of(n);
	static char whole[FZN_TASK_TEXT_MAX + FZN_TASK_NAME_MAX + 16u];
	const size_t room = sizeof(whole), voters_at = 1u;
	fzn_task_t *t, *had;
	uint8_t id[FZN_TASK_ID_LEN];
	size_t len, n_voters = 0;
	uint64_t now, at, phase = 0, over;

	if (!s)
		return FZN_NODE_TASKS_BACKEND;
	now = now_of(n);
	if (!fzn_task_name_ok(name, name_len))
		return refused(why, cap, "a task's name is a-z 0-9 . _ - to 64 bytes");
	if (!records_read(n) || !digest(n, name, name_len, id))
		return refused(why, cap, "the records could not be read"), FZN_NODE_TASKS_BACKEND;
	had = task_named(n, name, name_len);
	if (again) {
		if (!had)
			return FZN_NODE_TASKS_ABSENT;
		text = had->text;
		text_len = strlen(text);
	}
	if (had) {
		len = said_len(had->text);
		if (again)
			text_len = len;
		else if (len == text_len && !memcmp(had->text, text, len))
			return FZN_NODE_TASKS_SAME;
	}
	if (!(t = calloc(1, sizeof(*t))))
		return FZN_NODE_TASKS_BACKEND;
	if (!fzn_task_read(text, text_len, t, why, cap)) {
		free(t);
		return FZN_NODE_TASKS_MALFORMED;
	}
	if (!again && !follows(n, t, name, name_len, why, cap)) {
		free(t);
		return FZN_NODE_TASKS_MALFORMED;
	}
	if (t->n_voters || t->phased) {
		n_voters = t->n_voters;
		free(t);
		return refused(why, cap, n_voters ? "voters are named by the host that takes the task, not by whoever states it"
		                                  : "phase is said by the host that takes the task; say from=, and every=");
	}
	/* THE RUNS TO COME stay where they were: done over at ten, what is done each night at two was
	 * done each morning at ten from then on. */
	if (again && t->every_ms)
		phase = had->from_ms ? had->from_ms : had->at_ms;
	else if (again && t->clock.said)
		phase = had->from_ms;
	else if (t->clock.said && !moment_of(&t->clock, now, &phase)) {
		free(t);
		return refused(why, cap, "from= is no time this host's clock can say");
	}
	len = (size_t)snprintf(whole, room, "%.*s %.*s", (int)name_len, name, (int)text_len, text);
	if (phase && len + 32u < room)
		len += (size_t)snprintf(whole + len, room - len, " phase=%" PRIu64, phase);
	if (t->harmful && len + voters_at + 8u + FZN_TASK_VOTERS_MAX * (HEX_ID + 1u) < room) {
		char voters[FZN_TASK_VOTERS_MAX * (HEX_ID + 1u) + 1u];

		n_voters = voters_named(n, id, had, now, voters, sizeof(voters));
		if (n_voters)
			len += (size_t)snprintf(whole + len, room - len, " voters=%s", voters);
	}
	free(t);
	if (len > FZN_TASK_TEXT_MAX + FZN_TASK_NAME_MAX || ((n_voters || phase) && len - name_len - 1u > FZN_TASK_TEXT_MAX))
		return refused(why, cap, "longer than 4096 bytes");
	/* LATER THAN THE ONE BEFORE, whatever this host's clock says: the hosts' words are of
	 * one statement by its time. */
	over = had ? had->at_ms : unread_at(s, id);
	at = over >= now ? over + 1u : now;
	if (!stated(n, id, whole, len, at, over))
		return refused(why, cap, "the task was not kept"), FZN_NODE_TASKS_BACKEND;
	say(n, FZN_ENTRY_INFO, "%.*s is stated%s%s: %.*s", (int)name_len, name, again ? " again" : had ? " in other words" : "",
	    n_voters ? ", most of the voters to agree on who does it" : "", (int)(text_len > 300u ? 300u : text_len), text);
	{
		char named[FZN_TASK_NAME_MAX + 1u];

		memcpy(named, name, name_len);
		named[name_len] = '\0';
		told(n, named);
	}
	return FZN_NODE_TASKS_OK;
}

fzn_node_tasks_err_t fzn_node_tasks_state(fzn_node_tasks_t *n, const char *name, size_t name_len, const char *text,
                                          size_t text_len, char *why, size_t cap)
{
	return state_it(n, name, name_len, text, text_len, 0, why, cap);
}

fzn_node_tasks_err_t fzn_node_tasks_again(fzn_node_tasks_t *n, const char *name, size_t name_len, char *why, size_t cap)
{
	return state_it(n, name, name_len, "", 0, 1, why, cap);
}

struct looked_at {
	const char *name;
	size_t name_len;
	int under_way;
};

static void look_at(void *ctx, const fzn_node_task_row_t *r)
{
	struct looked_at *const l = ctx;

	/* ONE THAT NOBODY WILL DO is open as well, and doing it again is what it waits for. */
	if (strlen(r->task->name) == l->name_len && !memcmp(r->task->name, l->name, l->name_len))
		l->under_way = r->stands.state == FZN_TASK_CLAIMED || r->stands.state == FZN_TASK_WORKING
		               || (r->stands.state == FZN_TASK_OPEN && !r->undone);
}

fzn_node_tasks_err_t fzn_node_tasks_again_unless(fzn_node_tasks_t *n, const char *name, size_t name_len, char *why, size_t cap)
{
	struct looked_at l = { name, name_len, 0 };

	if (!name || !fzn_node_tasks_each(n, look_at, &l))
		return FZN_NODE_TASKS_BACKEND;
	if (l.under_way) {
		say(n, FZN_ENTRY_INFO, "%.*s was asked for once more, and is under way already: left at it", (int)name_len, name);
		return FZN_NODE_TASKS_UNDER_WAY;
	}
	return fzn_node_tasks_again(n, name, name_len, why, cap);
}

fzn_node_tasks_err_t fzn_node_tasks_drop(fzn_node_tasks_t *n, const char *name, size_t name_len)
{
	struct fzn_node_tasks_state *const s = state_of(n);
	char named[FZN_TASK_NAME_MAX + 1u];
	uint8_t id[FZN_TASK_ID_LEN];
	fzn_task_t *t;

	if (!s || !records_read(n))
		return FZN_NODE_TASKS_BACKEND;
	t = fzn_task_name_ok(name, name_len) ? task_named(n, name, name_len) : NULL;
	/* ONE IN WORDS NOT READ HERE is dropped as well. */
	if (!t && (!fzn_task_name_ok(name, name_len) || !digest(n, name, name_len, id) || !unread_at(s, id)))
		return FZN_NODE_TASKS_ABSENT;
	if (t)
		memcpy(id, t->id, sizeof(id));
	memcpy(named, name, name_len);
	named[name_len] = '\0';
	if (!none_stated(n, id))
		return FZN_NODE_TASKS_BACKEND;
	say(n, FZN_ENTRY_INFO, "%s is dropped: whoever is at it is told to stop", named);
	told(n, named);
	return FZN_NODE_TASKS_OK;
}

int fzn_node_tasks_each(fzn_node_tasks_t *n, void (*each)(void *ctx, const fzn_node_task_row_t *row), void *ctx)
{
	struct fzn_node_tasks_state *const s = state_of(n);
	const uint64_t now = s ? now_of(n) : 0u;
	const uint64_t there = n && n->there_ms ? n->there_ms : FZN_NODE_TASKS_THERE_MS;
	char why[WHY_MAX];
	size_t *order, i, j, k, n_words;

	if (!s || !records_read(n))
		return 0;
	order = calloc(s->n_hosts, sizeof(*order));
	if (!order)
		return 0;
	for (i = 0; i < s->n_tasks; i++) {
		const fzn_task_word_t *words = words_of(s, s->tasks[i]->id, &n_words);
		const fzn_task_host_t *h;
		fzn_node_task_row_t row;
		struct able able;

		memset(&row, 0, sizeof(row));
		row.task = s->tasks[i];
		stands(s, s->tasks[i], words, n_words, now, &row.stands);
		owed_since(s, s->tasks[i], words, n_words, &row.stands, now);
		/* HOW MANY, in no order: that is for a plan. */
		for (j = k = 0; j < s->n_hosts; j++)
			if (fzn_task_may(row.task, &s->hosts[j], NULL, 0))
				order[k++] = j;
		able = able_of(s, row.task, words, n_words, &row.stands, order, k, now, there);
		row.able = able.able;
		row.tried = able.tried;
		row.undone = undone_of(row.task, words, n_words, &row.stands, &able, now, why);
		if (row.stands.by) {
			h = host_of(s, row.stands.by->host);
			if (h)
				memcpy(row.by, h->key, sizeof(row.by));
			else
				memcpy(row.by, row.stands.by->host, FZN_TASK_ID_LEN);
		}
		each(ctx, &row);
	}
	free(order);
	return 1;
}

fzn_node_tasks_err_t fzn_node_tasks_plan(fzn_node_tasks_t *n, const char *name, size_t name_len, const char *text,
                                         size_t text_len, char *why, size_t cap,
                                         void (*each)(void *ctx, const fzn_node_task_place_t *p), void *ctx)
{
	struct fzn_node_tasks_state *const s = state_of(n);
	const uint64_t now = s ? now_of(n) : 0u, there = n && n->there_ms ? n->there_ms : FZN_NODE_TASKS_THERE_MS;
	const fzn_task_word_t *words = NULL;
	fzn_task_standing_t st;
	fzn_task_t *t, *made = NULL;
	size_t *order, i, k, n_words = 0;
	uint64_t after = 0;

	if (!s)
		return FZN_NODE_TASKS_BACKEND;
	if (!fzn_task_name_ok(name, name_len))
		return refused(why, cap, "a task's name is a-z 0-9 . _ - to 64 bytes");
	if (!records_read(n))
		return FZN_NODE_TASKS_BACKEND;
	t = task_named(n, name, name_len);
	if (text_len) {
		if (!(t = made = calloc(1, sizeof(*made))) || !digest(n, name, name_len, made->id)) {
			free(made);
			return FZN_NODE_TASKS_BACKEND;
		}
		if (!fzn_task_read(text, text_len, made, why, cap)) {
			free(made);
			return FZN_NODE_TASKS_MALFORMED;
		}
		if (!follows(n, made, name, name_len, why, cap)) {
			free(made);
			return FZN_NODE_TASKS_MALFORMED;
		}
		memcpy(made->name, name, name_len);
		made->at_ms = now;
		if (made->clock.said && !moment_of(&made->clock, now, &made->from_ms)) {
			free(made);
			return refused(why, cap, "from= is no time this host's clock can say");
		}
	} else if (!t) {
		return FZN_NODE_TASKS_ABSENT;
	} else {
		words = words_of(s, t->id, &n_words);
	}
	stands(s, t, words, n_words, now, &st);
	count_busy(s, t, now);
	order = calloc(s->n_hosts, sizeof(*order));
	k = order ? fzn_task_order(t, st.run, n->hash, s->hosts, s->n_hosts, order) : SIZE_MAX;
	if (k == SIZE_MAX) {
		free(order);
		free(made);
		return FZN_NODE_TASKS_BACKEND;
	}
	for (i = 0; i < k + s->n_hosts; i++) {
		const fzn_task_host_t *const h = &s->hosts[i < k ? order[i] : i - k];
		fzn_node_task_place_t p;
		char not_so[2u * FZN_TASK_WORD_MAX + 48u];

		memset(&p, 0, sizeof(p));
		if (i >= k && fzn_task_may(t, h, not_so, sizeof(not_so)))
			continue;
		memcpy(p.host, h->key, sizeof(p.host));
		p.there = h->heard_ms && h->heard_ms + there >= now;
		p.why = i < k ? "" : not_so;
		p.facts = h->facts;
		p.since_ms = st.since_ms;
		if (i < k) {
			p.place = i + 1u;
			p.spent = fzn_task_spent(t, words, n_words, &st, h->key);
			p.after_ms = after;
			if (!p.spent)
				after += p.there ? t->next_ms : t->wake_ms;
		}
		each(ctx, &p);
	}
	free(order);
	free(made);
	return FZN_NODE_TASKS_OK;
}

fzn_node_tasks_err_t fzn_node_tasks_take(fzn_node_tasks_t *n, const char *operation, size_t len, uint32_t places,
                                         fzn_node_task_turn_t *turn, int *found)
{
	struct fzn_node_tasks_state *const s = state_of(n);
	const uint64_t now = s ? now_of(n) : 0u;
	struct offer *o = NULL;
	int written;
	size_t i;

	*found = 0;
	if (!s)
		return FZN_NODE_TASKS_BACKEND;
	/* AS LONG AS A FACT'S NAME with `do.` before it. */
	if (!fzn_task_name_ok(operation, len) || len + 3u > FZN_TASK_WORD_MAX)
		return FZN_NODE_TASKS_MALFORMED;
	for (i = 0; i < s->n_offers && !o; i++)
		if (strlen(s->offers[i].operation) == len && !memcmp(s->offers[i].operation, operation, len))
			o = &s->offers[i];
	if (!o) {
		struct offer *more;

		if (!places)
			return FZN_NODE_TASKS_OK;
		more = realloc(s->offers, (s->n_offers + 1u) * sizeof(*more));
		if (!more)
			return FZN_NODE_TASKS_BACKEND;
		s->offers = more;
		o = &s->offers[s->n_offers++];
		memset(o, 0, sizeof(*o));
		memcpy(o->operation, operation, len);
	}
	written = o->places != places || now >= o->until_ms;
	o->heard = 1;
	o->places = places;
	o->until_ms = places ? now + FZN_NODE_TASKS_OFFER_MS : 0u;
	if (written) {
		say(n, FZN_ENTRY_INFO, "%.*s is offered here, %" PRIu32 " at once", (int)len, operation, places);
		offers_written(n, now);
	}
	if (!places)
		return FZN_NODE_TASKS_OK;
	if (!records_read(n))
		return FZN_NODE_TASKS_BACKEND;
	for (i = 0; i < s->n_tasks; i++) {
		const fzn_task_t *const t = s->tasks[i];
		const fzn_task_word_t *const w = strlen(t->does) == len && !memcmp(t->does, operation, len) ? my_word(n, t) : NULL;
		struct turn *r;

		if (!w || w->says != FZN_TASK_SAYS_WORKING || now >= fzn_task_good_until(t, w) || !(r = turn_of_word(n, t, w, now)))
			continue;
		/* GIVEN, AND ITS PROGRAM WOULD HAVE SPOKEN BY NOW, as it does each third of `alive` and each
		 * half minute, with its wait for an answer to spare: the answer was lost, or it was started
		 * again. Given once more, but where two would harm. */
		if (r->given && (r->spoke || t->harmful || now < r->beat_ms + SPOKEN_BY_MS || now < r->beat_ms + t->alive_ms / 3u))
			continue;
		/* ONE MAY HAVE IT that this daemon has not heard since it began: it says so within a third
		 * of `alive`, or there is none. */
		if (t->harmful && r->unsure && now < r->beat_ms + t->alive_ms / 3u)
			continue;
		r->given = 1;
		r->spoke = 0;
		r->beat_ms = now;
		memset(turn, 0, sizeof(*turn));
		memcpy(turn->name, t->name, sizeof(turn->name));
		turn->stated_ms = w->stated_ms;
		turn->run = w->run;
		turn->turn = w->turn;
		turn->alive_ms = t->alive_ms;
		turn->left_ms = w->began_ms + t->longest_ms - now;
		turn->text = t->text;
		*found = 1;
		say(n, FZN_ENTRY_DEBUG, "%s, run %" PRIu64 " turn %" PRIu64 ": given to the program that asked for %s", t->name, w->run,
		    w->turn, t->does);
		return FZN_NODE_TASKS_OK;
	}
	return FZN_NODE_TASKS_OK;
}

/* THE TURN A PROGRAM SPEAKS OF, if this host still has it. */
static fzn_node_tasks_err_t held(fzn_node_tasks_t *n, const char *name, size_t len, uint64_t stated_ms, uint64_t run,
                                 uint64_t turn, const fzn_task_t **t, const fzn_task_word_t **w)
{
	const uint64_t now = now_of(n);
	uint8_t id[FZN_TASK_ID_LEN];
	size_t i;

	if (!records_read(n) || !digest(n, name, len, id))
		return FZN_NODE_TASKS_BACKEND;
	*t = task_named(n, name, len);
	*w = *t ? my_word(n, *t) : NULL;
	/* PARTS OF IT ARE HERE and none makes a whole: other words are on their way, and nothing is
	 * known yet of the turn. */
	/* BUT OVER, where it is stated since in words this host does not read. */
	if (!*t && unread_at(n->state, id))
		return FZN_NODE_TASKS_OVER;
	for (i = 0; !*t && i < n->state->n_ids; i++)
		if (!memcmp(n->state->ids[i], id, sizeof(id)))
			return FZN_NODE_TASKS_BACKEND;
	/* OF THE STATEMENT IT WAS GIVEN FOR: the words may be others since, and its turn another's. */
	if (!*w || (*w)->stated_ms != stands_for(n->state, id, stated_ms) || (*w)->run != run || (*w)->turn != turn
	    || (*w)->says != FZN_TASK_SAYS_WORKING || now >= fzn_task_good_until(*t, *w))
		return FZN_NODE_TASKS_OVER;
	return FZN_NODE_TASKS_OK;
}

/* THE PROGRAM OF A TURN THAT IS OVER HAS STOPPED: whoever waits for that need not any longer. */
static void stopped(fzn_node_tasks_t *n, const char *name, size_t len, uint64_t stated_ms, uint64_t run, uint64_t turn)
{
	struct fzn_node_tasks_state *const s = n->state;
	char named[FZN_TASK_NAME_MAX + 1u];
	uint8_t id[FZN_TASK_ID_LEN];
	const fzn_task_word_t *mine;
	fzn_task_word_t w;
	struct turn *r;

	if (!fzn_task_name_ok(name, len) || !digest(n, name, len, id))
		return;
	stated_ms = stands_for(s, id, stated_ms);
	r = my_turn(s, id);
	mine = last_word(n, id);
	if (r && r->stated_ms == stated_ms && r->run == run && r->turn == turn)
		r->given = r->unsure = 0;
	if (r && !r->given && !r->unsure)
		r->before_ms = 0;
	if (!mine || mine->stated_ms != stated_ms || mine->run != run || mine->turn != turn || !mine->until_ms)
		return;
	w = *mine;
	w.until_ms = 0;
	if (at_it(&w)) {
		const fzn_task_t *const t = task_named(n, name, len);

		/* TOO LONG AT IT is a failure of this host's, as where the pass finds it first. */
		w.said_ms = now_of(n);
		w.says = t && t->at_ms == stated_ms && w.said_ms >= w.began_ms + t->longest_ms ? FZN_TASK_SAYS_FAILED : FZN_TASK_SAYS_OVER;
		if (w.says == FZN_TASK_SAYS_FAILED)
			line_of("it took longer than it may", 26u, w.text, sizeof(w.text));
	}
	memcpy(named, name, len);
	named[len] = '\0';
	say(n, FZN_ENTRY_INFO, "%s, run %" PRIu64 " turn %" PRIu64 ": its program has stopped, its turn being over", named, run, turn);
	(void)word_written(n, id, named, &w);
}

fzn_node_tasks_err_t fzn_node_tasks_alive(fzn_node_tasks_t *n, const char *name, size_t name_len, uint64_t stated_ms,
                                          uint64_t run, uint64_t turn)
{
	const fzn_task_word_t *w;
	const fzn_task_t *t;
	fzn_task_word_t said;
	fzn_node_tasks_err_t err;
	struct turn *r;
	uint64_t now;

	if (!state_of(n))
		return FZN_NODE_TASKS_BACKEND;
	err = held(n, name, name_len, stated_ms, run, turn, &t, &w);
	if (err != FZN_NODE_TASKS_OK)
		return err;
	now = now_of(n);
	r = turn_of_word(n, t, w, now);
	if (r) {
		r->beat_ms = now;
		r->given = r->spoke = 1;
		r->unsure = 0;
	}
	/* A PROGRAM AT ITS WORK ASKS FOR NONE, and offers it all the same. */
	for (size_t i = 0; i < state_of(n)->n_offers; i++) {
		struct offer *const o = &state_of(n)->offers[i];
		const uint64_t until = now + (t->alive_ms > FZN_NODE_TASKS_OFFER_MS ? t->alive_ms : FZN_NODE_TASKS_OFFER_MS);

		if (!strcmp(o->operation, t->does) && o->until_ms < until)
			o->until_ms = until;
		if (!strcmp(o->operation, t->does))
			o->heard = 1;
	}
	if (now < w->said_ms + t->alive_ms / 4u)
		return FZN_NODE_TASKS_OK;
	said = *w;
	said.said_ms = now;
	said.until_ms = word_until(t, now);
	if (n->keep_on)
		n->keep_on(n->ctx, n->self, t->alive_ms);
	return word_written(n, t->id, t->name, &said) ? FZN_NODE_TASKS_OK : FZN_NODE_TASKS_BACKEND;
}

fzn_node_tasks_err_t fzn_node_tasks_ended(fzn_node_tasks_t *n, const char *name, size_t name_len, uint64_t stated_ms,
                                          uint64_t run, uint64_t turn, fzn_task_says_t how, uint64_t after_ms,
                                          const char *text, size_t text_len)
{
	const fzn_task_word_t *w;
	const fzn_task_t *t;
	uint8_t id[FZN_TASK_ID_LEN];
	fzn_node_tasks_err_t err;

	if (how != FZN_TASK_SAYS_DONE && how != FZN_TASK_SAYS_FAILED && how != FZN_TASK_SAYS_LATER && how != FZN_TASK_SAYS_WRONG)
		return FZN_NODE_TASKS_MALFORMED;
	if (!state_of(n))
		return FZN_NODE_TASKS_BACKEND;
	err = held(n, name, name_len, stated_ms, run, turn, &t, &w);
	/* SAID AGAIN, its answer having been lost: it is as it was said. */
	if (err == FZN_NODE_TASKS_OVER && fzn_task_name_ok(name, name_len) && digest(n, name, name_len, id) && (w = last_word(n, id))
	    && !w->until_ms && w->says == how && w->stated_ms == stands_for(n->state, id, stated_ms) && w->run == run && w->turn == turn)
		return FZN_NODE_TASKS_OK;
	if (err == FZN_NODE_TASKS_OVER)
		stopped(n, name, name_len, stated_ms, run, turn);
	if (err != FZN_NODE_TASKS_OK)
		return err;
	return ended(n, t, w, how, 1, how == FZN_TASK_SAYS_LATER ? now_of(n) + (after_ms ? after_ms : t->next_ms) : 0u, text, text_len)
	               ? FZN_NODE_TASKS_OK
	               : FZN_NODE_TASKS_BACKEND;
}

fzn_node_tasks_err_t fzn_node_tasks_fact(fzn_node_tasks_t *n, const char *source, size_t source_len, const char *text,
                                         size_t text_len, int own, char *why, size_t cap)
{
	struct fzn_node_tasks_state *const s = state_of(n);
	const char *p = text, *const end = text + text_len;
	char member[HEX_ID + FZN_NODE_FACT_SOURCE_MAX + 2u];
	fzn_node_list_member_t had;

	if (!s)
		return FZN_NODE_TASKS_BACKEND;
	if (!fzn_task_name_ok(source, source_len) || source_len > FZN_NODE_FACT_SOURCE_MAX)
		return refused(why, cap, "a source is a-z 0-9 . _ - to 37 bytes");
	if (!own && ((source_len == 7u && !memcmp(source, "fuzznet", 7u)) || (source_len == 2u && !memcmp(source, "do", 2u))))
		return refused(why, cap, "that source is fuzznet's own");
	if (text_len > FZN_SETTING_VALUE_MAX)
		return refused(why, cap, "one source holds 256 bytes; say the rest under another");
	while (p < end) {
		size_t len;
		const char *const w = next_word(&p, end, &len), *const eq = memchr(w, '=', len);

		if (!eq || !fzn_task_name_ok(w, (size_t)(eq - w)) || eq + 1 == w + len || (size_t)(w + len - eq - 1) > FZN_TASK_WORD_MAX) {
			char is[200];

			(void)snprintf(is, sizeof(is), "%.*s: %s", (int)(len > 60u ? 60u : len), w,
			               !eq                                   ? "a fact is NAME=VALUE; one that is merely so is NAME=yes"
			               : !fzn_task_name_ok(w, (size_t)(eq - w)) ? "a fact's name is a-z 0-9 . _ - to 64 bytes"
			               : eq + 1 == w + len                     ? "is what? a fact with no value is left out"
			                                                       : "a value is 64 bytes at most");
			return refused(why, cap, is);
		}
		if (!own && (!strncmp(w, "do.", 3u) || !strncmp(w, "host=", 5u) || !strncmp(w, "name=", 5u)))
			return refused(why, cap, "do., host and name are fuzznet's own to say");
	}
	/* THE SAME AGAIN writes nothing, so a program may say so at each start. */
	hex_of(n->self, FZN_TASK_ID_LEN, member);
	member[HEX_ID] = '.';
	memcpy(member + HEX_ID + 1u, source, source_len);
	member[HEX_ID + 1u + source_len] = '\0';
	if (member_of(n, FZN_NODE_FACT_LIST, member, &had) ? had.in && had.value_len == text_len
	                                                                              && !memcmp(had.value, text, text_len)
	                                                                            : !text_len)
		return FZN_NODE_TASKS_OK;
	return fact_written(n, source, source_len, text, text_len);
}
