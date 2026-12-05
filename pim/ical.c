/* An iCalendar component read and written: pim/ical.h, sec 1629. Was
 * pim/event_ical.c (sec 1626), made a component's table and code when tasks
 * came to share it. */
#include "ical.h"
#include "content_line.h"

#include <stdio.h>
#include <string.h>

#define BODY_MAX (256u * 1024u)
static uint8_t fields[BODY_MAX], body[BODY_MAX], labels[4096], summary[256], line[BODY_MAX];
static uint8_t value_text[FZN_ITEM_TEXT_MAX], alarm[FZN_ITEM_TEXT_MAX];

struct ev {
	const fzn_ical_component_t *c;
	fzn_item_builder_t b;
	size_t summary_len, labels_len, alarm_len;
	int in_alarm, nested, too_long, bad;
	size_t left_out; /* attachments and images past an item's bound, sec 1700 */
};

static int param_is(const fzn_content_param_t *p, const char *name)
{
	fzn_content_line_t one;

	memset(&one, 0, sizeof(one));
	one.name = p->name;
	one.name_len = p->name_len;
	return fzn_content_line_is(&one, name);
}

static int is_marker(const fzn_content_line_t *l, const char *name, const char *value)
{
	size_t i, n = strlen(value);

	if (!fzn_content_line_is(l, name) || l->params || l->group || l->value_len != n)
		return 0;
	for (i = 0; i < n; i++)
		if ((l->value[i] & 0xdfu) != ((uint8_t)value[i] & 0xdfu))
			return 0;
	return 1;
}

/* A text value read, a CRLF a newline; 1, or 0 with the event marked. */
static int text_of(struct ev *e, const fzn_content_line_t *l, uint8_t *out, size_t cap, size_t *n)
{
	size_t from, to;
	int r = fzn_content_line_text(l->value, l->value_len, out, cap, n);

	if (r <= 0) {
		e->bad |= r < 0;
		e->too_long |= r == 0;
		return 0;
	}
	for (from = 0, to = 0; from < *n; from++)
		if (!(out[from] == '\r' && from + 1u < *n && out[from + 1u] == '\n'))
			out[to++] = out[from];
	*n = to;
	return 1;
}

static void property(struct ev *e, const fzn_content_line_t *l, const uint8_t *head, size_t head_len)
{
	size_t i, n;

	if (fzn_content_line_is(l, "SUMMARY")) {
		if (text_of(e, l, summary, sizeof(summary), &e->summary_len) == 0 && !e->bad) {
			/* A SUMMARY PAST A TITLE'S BOUND, cut where a listing shows it
			 * at a character's edge, as a note's title is (sec 982). */
			e->too_long = 0;
			e->summary_len = sizeof(summary) - 1u;
			while (e->summary_len && (summary[e->summary_len] & 0xc0u) == 0x80u)
				e->summary_len--;
		}
		return;
	}
	if (fzn_content_line_is(l, "CATEGORIES")) {
		size_t start = 0, j;
		int escaped = 0;

		/* A COMMA-SEPARATED TEXT LIST, each a label, as a card's are. */
		for (j = 0; j <= l->value_len; j++) {
			size_t got = 0;

			if (j < l->value_len && (escaped || l->value[j] != ',')) {
				escaped = !escaped && l->value[j] == '\\';
				continue;
			}
			if (e->labels_len && e->labels_len < sizeof(labels))
				labels[e->labels_len++] = '\0';
			if (fzn_content_line_text(l->value + start, j - start, labels + e->labels_len,
			                          sizeof(labels) - e->labels_len, &got)
			    != 1) {
				e->too_long = 1;
				return;
			}
			e->labels_len += got;
			start = j + 1u;
		}
		return;
	}
	for (i = 0; i < e->c->n_map; i++) {
		const uint8_t *type = NULL, *value = l->value;
		size_t type_len = 0, p;
		int plain = 1;

		if (!fzn_content_line_is(l, e->c->map[i].name))
			continue;
		/* THE PARAMETERS a mapped property keeps: a TZID on a time, and
		 * VALUE, which its value's own form says; any other, and it is
		 * kept whole as OTHER, nothing lost. */
		for (p = 0; p < l->params && !e->c->map[i].params; p++) {
			if (e->c->map[i].zoned && param_is(&l->param[p], "TZID")) {
				size_t at = 0;

				if (!fzn_content_line_param_value(&l->param[p], &at, &type, &type_len))
					plain = 0;
			} else if (!param_is(&l->param[p], "VALUE")) {
				plain = 0;
			}
		}
		if (!plain)
			break;
		if (e->c->map[i].params && l->params) {
			/* THE HEAD PAST THE NAME, `;CN=...;ROLE=...`, without its
			 * leading semicolon. */
			type = l->name + l->name_len + 1u;
			type_len = head_len - (size_t)(type - head);
		}
		n = l->value_len;
		if (e->c->map[i].text) {
			if (!text_of(e, l, value_text, sizeof(value_text), &n))
				return;
			value = value_text;
		}
		if (n > FZN_ITEM_TEXT_MAX || type_len > FZN_ITEM_TEXT_MAX)
			e->too_long = 1;
		fzn_item_add(&e->b, e->c->map[i].kind, 0, type, type_len, value, n);
		return;
	}
	/* AN ATTACHMENT OR AN IMAGE carried inline past what an item holds is
	 * left out and counted, the event kept, sec 1700, as a contact's photo
	 * is (sec 1699). */
	if (l->value_len > FZN_ITEM_TEXT_MAX && (fzn_content_line_is(l, "ATTACH") || fzn_content_line_is(l, "IMAGE"))) {
		e->left_out++;
		return;
	}
	if (head_len > 1024u || l->value_len > FZN_ITEM_TEXT_MAX) {
		e->too_long = 1;
		return;
	}
	fzn_item_add(&e->b, e->c->other, 0, head, head_len, l->value, l->value_len);
}

static void refuse(fzn_ical_refused_fn refused, void *ctx, fzn_ical_refusal_t why, const struct ev *e)
{
	if (refused)
		refused(ctx, why, summary, e->summary_len);
}

int fzn_ical_from(const fzn_ical_component_t *c, const uint8_t *ics, size_t len, fzn_ical_take_fn take, void *ctx,
                  fzn_ical_refused_fn refused, void *refused_ctx)
{
	static struct ev e;
	size_t at = 0;
	int in = 0;

	if (!c || !ics || !take)
		return 1;
	for (;;) {
		fzn_content_line_t l;
		fzn_content_line_err_t got = fzn_content_line_next(ics, len, &at, line, sizeof(line), &l);
		const uint8_t *head;
		size_t head_len;

		if (got == FZN_CONTENT_LINE_END)
			break;
		if (got == FZN_CONTENT_LINE_TOO_LONG) {
			e.too_long |= in;
			continue;
		}
		if (got != FZN_CONTENT_LINE_OK) {
			e.bad |= in;
			continue;
		}
		if (is_marker(&l, "BEGIN", c->name)) {
			/* ONE LEFT OPEN by this one lost its END: refused, as a
			 * KNotes journal is (sec 1614). */
			if (in)
				refuse(refused, refused_ctx, FZN_ICAL_UNPARSED, &e);
			memset(&e, 0, sizeof(e));
			e.c = c;
			fzn_item_begin(&e.b, fields, sizeof(fields));
			in = 1;
			continue;
		}
		if (!in)
			continue;
		head = l.group ? l.group : l.name;
		head_len = (size_t)(l.value - 1 - head);
		/* AN ALARM's LINES KEPT WHOLE, one a line, its BEGIN and END
		 * the writer's to put back. A component inside it is kept so
		 * too, nested as it came. */
		if (e.in_alarm) {
			size_t need = head_len + 1u + l.value_len;

			if (is_marker(&l, "END", "VALARM") && e.nested == 0) {
				e.in_alarm = 0;
				fzn_item_add(&e.b, c->alarm, 0, NULL, 0u, alarm, e.alarm_len);
				continue;
			}
			if (fzn_content_line_is(&l, "BEGIN"))
				e.nested++;
			else if (fzn_content_line_is(&l, "END") && e.nested)
				e.nested--;
			if (e.alarm_len + need + 1u > sizeof(alarm)) {
				e.too_long = 1;
				continue;
			}
			if (e.alarm_len)
				alarm[e.alarm_len++] = '\n';
			memcpy(alarm + e.alarm_len, head, head_len);
			e.alarm_len += head_len;
			alarm[e.alarm_len++] = ':';
			memcpy(alarm + e.alarm_len, l.value, l.value_len);
			e.alarm_len += l.value_len;
			continue;
		}
		if (is_marker(&l, "BEGIN", "VALARM")) {
			e.in_alarm = 1;
			e.alarm_len = 0;
			e.nested = 0;
			continue;
		}
		if (is_marker(&l, "END", c->name)) {
			size_t body_len = 0;

			in = 0;
			if (e.bad || e.in_alarm)
				refuse(refused, refused_ctx, FZN_ICAL_UNPARSED, &e);
			else if (e.too_long || !fzn_item_finish(&e.b, body, sizeof(body), &body_len))
				refuse(refused, refused_ctx, FZN_ICAL_TOO_LONG, &e);
			else if (c->valid ? !c->valid(body, body_len) : !fzn_item_valid(body, body_len))
				refuse(refused, refused_ctx, FZN_ICAL_UNPARSED, &e);
			else if (take(ctx, summary, e.summary_len, labels, e.labels_len, body, body_len, e.left_out))
				return 0;
			continue;
		}
		property(&e, &l, head, head_len);
	}
	if (in)
		refuse(refused, refused_ctx, FZN_ICAL_UNPARSED, &e);
	return 1;
}

/* ---- iCalendar out ------------------------------------------------------- */

struct out {
	char *at;
	size_t cap, used;
	int failed;
};

static char buf[(FZN_ITEM_TEXT_MAX * 3u) + 4096u];

static void put(struct out *o, const char *s, size_t n)
{
	if (o->failed || o->used + n >= o->cap) {
		o->failed = 1;
		return;
	}
	memcpy(o->at + o->used, s, n);
	o->used += n;
	o->at[o->used] = '\0';
}

/* One logical line of a head and a value, folded. */
static void put_head(struct out *o, const uint8_t *head, size_t head_len, const uint8_t *value, size_t value_len,
                     int text)
{
	size_t n = 0;

	if (!fzn_content_line_write_head(buf, sizeof(buf), &n, head, head_len, value, value_len, text))
		o->failed = 1;
	else
		put(o, buf, n);
}

/* A VALUE OF DATES ONLY, `YYYYMMDD` or a comma-separated list of them --
 * an RDATE's or EXDATE's too, whose default is a date-time. */
static int dates_only(const uint8_t *v, size_t n)
{
	size_t at = 0, k;

	while (at < n) {
		for (k = 0; at + k < n && v[at + k] != ','; k++)
			if (v[at + k] < '0' || v[at + k] > '9')
				return 0;
		if (k != 8u)
			return 0;
		at += k + 1u;
	}
	return n > 0 && v[n - 1u] != ',';
}

static void put_named(struct out *o, const char *name, const uint8_t *params, size_t params_len,
                      const uint8_t *value, size_t value_len, int text)
{
	static uint8_t head[1100];
	size_t n = strlen(name);

	if (n + 1u + params_len > sizeof(head)) {
		o->failed = 1;
		return;
	}
	memcpy(head, name, n);
	if (params_len) {
		head[n++] = ';';
		memcpy(head + n, params, params_len);
		n += params_len;
	}
	put_head(o, head, n, value, value_len, text);
}

int fzn_ical_to(const fzn_ical_component_t *c, const uint8_t *summary_in, size_t summary_len, const uint8_t *cats,
                size_t cats_len, const uint8_t *entry, size_t entry_len, char *out, size_t cap, size_t *len)
{
	struct out o = { out, cap, 0, 0 };
	fzn_item_field_t f;
	size_t i, m;

	if (!c || !out || !cap || !len || (!summary_in && summary_len) || (!cats && cats_len)
	    || (c->valid ? !c->valid(entry, entry_len) : !fzn_item_valid(entry, entry_len)))
		return 0;
	out[0] = '\0';
	put(&o, "BEGIN:", 6u);
	put(&o, c->name, strlen(c->name));
	put(&o, "\r\n", 2u);
	put_named(&o, "SUMMARY", NULL, 0u, summary_in, summary_len, 1);
	if (cats_len) {
		size_t at = 0, w = 0;

		while (at <= cats_len && !o.failed) {
			size_t end = at;

			while (end < cats_len && cats[end] != '\0')
				end++;
			for (; at < end && w + 2u < sizeof(value_text); at++) {
				if (cats[at] == ',' || cats[at] == '\\' || cats[at] == ';')
					value_text[w++] = '\\';
				value_text[w++] = cats[at];
			}
			if (at < end)
				o.failed = 1;
			if (end < cats_len && w < sizeof(value_text))
				value_text[w++] = ',';
			at = end + 1u;
		}
		put_named(&o, "CATEGORIES", NULL, 0u, value_text, w, 0);
	}
	for (i = 0; fzn_item_field(entry, entry_len, i, &f) && !o.failed; i++) {
		if (f.kind == c->other) {
			put_head(&o, f.type, f.type_len, f.value, f.value_len, 0);
			continue;
		}
		if (f.kind == c->alarm) {
			/* ITS LINES AS THEY CAME, each read and written again. */
			size_t at = 0;

			put(&o, "BEGIN:VALARM\r\n", 14u);
			while (at < f.value_len && !o.failed) {
				fzn_content_line_t l;
				size_t from = at;
				fzn_content_line_err_t got;

				while (at < f.value_len && f.value[at] != '\n')
					at++;
				got = fzn_content_line_next(f.value + from, at - from, &(size_t){ 0 }, line, sizeof(line), &l);
				at++;
				if (got != FZN_CONTENT_LINE_OK) {
					o.failed = 1;
					break;
				}
				put_head(&o, l.group ? l.group : l.name, (size_t)(l.value - 1 - (l.group ? l.group : l.name)), l.value,
				         l.value_len, 0);
			}
			put(&o, "END:VALARM\r\n", 12u);
			continue;
		}
		for (m = 0; m < c->n_map && c->map[m].kind != f.kind; m++)
			;
		if (m == c->n_map) {
			/* A KIND A NEWER HOST WROTE: not written as something it is
			 * not. */
			continue;
		}
		/* A DATE WITH NO TIME SAYS SO, sec 1628: RFC 5545 3.3.4 wants
		 * VALUE=DATE on it, and a strict reader refuses one without. */
		if (c->map[m].zoned && !f.type_len && dates_only(f.value, f.value_len)) {
			put_named(&o, c->map[m].name, (const uint8_t *)"VALUE=DATE", 10u, f.value, f.value_len, 0);
		} else if (c->map[m].zoned && f.type_len) {
			static uint8_t tz[300];
			size_t q = 0;

			/* A TZID holding `;`, `:` or `,`, read quoted, written quoted
			 * (sec 1690). */
			memcpy(tz, "TZID=", 5u);
			if (!fzn_content_param_quote(f.type, f.type_len, 0, tz + 5, sizeof(tz) - 5u, &q)) {
				o.failed = 1;
				break;
			}
			put_named(&o, c->map[m].name, tz, q + 5u, f.value, f.value_len, 0);
		} else {
			put_named(&o, c->map[m].name, c->map[m].params ? f.type : NULL, c->map[m].params ? f.type_len : 0u,
			          f.value, f.value_len, c->map[m].text);
		}
	}
	put(&o, "END:", 4u);
	put(&o, c->name, strlen(c->name));
	put(&o, "\r\n", 2u);
	if (o.failed)
		return 0;
	*len = o.used;
	return 1;
}
