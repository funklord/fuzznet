/* The load each rule makes: rule_load.h, sec 2068. */
#include "rule_load.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "named.h"
#include "../hex/hex.h"
#include "../local/escape.h"
#include "../wire/generated/rule_load_row.h"
#include "../wire/generated/rule_load_row_build.h"

static const char *const CLASS_NAMES[FZN_RULE_CLASSES] = {
	"unknown", "retain", "default", "named", "catalog", "watch", "call", "alarm",
};

static const char *const COUNT_NAMES[FZN_RULE_COUNTS] = {
	"asks", "up", "down", "served", "served_in", "served_out", "stored", "pruned", "loop_us",
};

const char *fzn_rule_class_name(fzn_rule_class_t cls)
{
	return (unsigned)cls < FZN_RULE_CLASSES ? CLASS_NAMES[cls] : "unknown";
}

const char *fzn_rule_count_name(fzn_rule_count_t count)
{
	return (unsigned)count < FZN_RULE_COUNTS ? COUNT_NAMES[count] : "?";
}

void fzn_rule_id_of(fzn_rule_class_t cls, const void *text, size_t len, uint8_t id[FZN_RULE_ID_LEN])
{
	static const char TAG[] = "fuzznet rule";
	uint8_t digest[FZN_SHA256_LEN], c = (uint8_t)cls;
	fzn_sha256_t s;

	/* THE TAG, THE CLASS, THE TEXT: one rule one id on every host. */
	fzn_sha256_init(&s);
	fzn_sha256_update(&s, TAG, sizeof(TAG));
	fzn_sha256_update(&s, &c, 1u);
	if (text && len)
		fzn_sha256_update(&s, text, len);
	fzn_sha256_final(&s, digest);
	memcpy(id, digest, FZN_RULE_ID_LEN);
}

void fzn_rule_id_hex(const uint8_t id[FZN_RULE_ID_LEN], char out[FZN_RULE_ID_HEX + 1u])
{
	size_t i;

	/* THE HEADER'S INLINE DIGITS, as the meter writes a root: hex.o is no
	 * part of every program that links this. */
	for (i = 0; i < FZN_RULE_ID_LEN; i++)
		fzn_hex_byte(id[i], out + 2u * i);
	out[FZN_RULE_ID_HEX] = '\0';
}

static int nibble(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

int fzn_rule_id_parse(const char *hex, size_t len, uint8_t id[FZN_RULE_ID_LEN])
{
	size_t i;

	if (!hex || len != FZN_RULE_ID_HEX)
		return 0;
	for (i = 0; i < FZN_RULE_ID_LEN; i++) {
		int hi = nibble(hex[2u * i]), lo = nibble(hex[2u * i + 1u]);

		if (hi < 0 || lo < 0)
			return 0;
		id[i] = (uint8_t)((hi << 4) | lo);
	}
	return 1;
}

void fzn_rule_load_free(fzn_rule_load_t *t)
{
	if (!t)
		return;
	free(t->rows);
	memset(t, 0, sizeof(*t));
}

static fzn_rule_load_row_t *find(const fzn_rule_load_t *t, const uint8_t id[FZN_RULE_ID_LEN])
{
	size_t i;

	for (i = 0; t && i < t->n; i++)
		if (memcmp(t->rows[i].id, id, FZN_RULE_ID_LEN) == 0)
			return &t->rows[i];
	return NULL;
}

/* THE ROW'S BUCKETS MOVED ON to the hour `now`: the hours gone by shifted
 * out, the newest at 0. A clock set back leaves them where they are. */
static void advance(fzn_rule_load_row_t *r, uint64_t now_s)
{
	const uint64_t hour = now_s / 3600u;
	uint64_t by;

	if (hour <= r->hour)
		return;
	by = hour - r->hour;
	if (by >= FZN_RULE_LOAD_HOURS) {
		memset(r->hours, 0, sizeof(r->hours));
	} else {
		memmove(r->hours[by], r->hours[0], (FZN_RULE_LOAD_HOURS - (size_t)by) * sizeof(r->hours[0]));
		memset(r->hours[0], 0, (size_t)by * sizeof(r->hours[0]));
	}
	r->hour = hour;
}

/* ROOM FOR ONE MORE: grown, or past the bound the least recently counted
 * row given up into the evicted totals. */
static fzn_rule_load_row_t *room(fzn_rule_load_t *t)
{
	size_t i, oldest = 0, k;

	if (t->n < t->cap)
		return &t->rows[t->n++];
	if (t->cap < FZN_RULE_LOAD_ROWS_MAX) {
		size_t cap = t->cap ? t->cap * 2u : 16u;
		fzn_rule_load_row_t *more;

		if (cap > FZN_RULE_LOAD_ROWS_MAX)
			cap = FZN_RULE_LOAD_ROWS_MAX;
		more = realloc(t->rows, cap * sizeof(*more));
		if (more) {
			t->rows = more;
			t->cap = cap;
			return &t->rows[t->n++];
		}
		if (!t->n)
			return NULL;
	}
	for (i = 1; i < t->n; i++)
		if (t->rows[i].last_s < t->rows[oldest].last_s)
			oldest = i;
	for (k = 0; k < FZN_RULE_COUNTS; k++)
		t->evicted[k] += t->rows[oldest].totals[k];
	t->evictions++;
	return &t->rows[oldest];
}

static void label_set(fzn_rule_load_row_t *r, const char *label, size_t len)
{
	if (!label)
		return;
	if (len > FZN_RULE_LABEL_MAX)
		len = FZN_RULE_LABEL_MAX;
	if (strlen(r->label) == len && memcmp(r->label, label, len) == 0)
		return;
	memcpy(r->label, label, len);
	r->label[len] = '\0';
	r->dirty = 1;
}

fzn_rule_load_row_t *fzn_rule_load_note(fzn_rule_load_t *t, const uint8_t id[FZN_RULE_ID_LEN],
                                        fzn_rule_class_t cls, const char *label, size_t label_len,
                                        uint64_t now_s)
{
	fzn_rule_load_row_t *r;

	if (!t || !id)
		return NULL;
	r = find(t, id);
	if (!r) {
		if (!(r = room(t)))
			return NULL;
		memset(r, 0, sizeof(*r));
		memcpy(r->id, id, FZN_RULE_ID_LEN);
		r->hour = now_s / 3600u;
		r->first_s = r->last_s = now_s;
		r->dirty = 1;
	}
	if (cls != FZN_RULE_UNKNOWN && r->cls != cls) {
		r->cls = cls;
		r->dirty = 1;
	}
	label_set(r, label, label_len);
	return r;
}

void fzn_rule_load_count(fzn_rule_load_t *t, const uint8_t id[FZN_RULE_ID_LEN], fzn_rule_count_t count,
                         uint64_t amount, uint64_t now_s)
{
	fzn_rule_load_row_t *r;

	if ((unsigned)count >= FZN_RULE_COUNTS || !amount
	    || !(r = fzn_rule_load_note(t, id, FZN_RULE_UNKNOWN, NULL, 0u, now_s)))
		return;
	advance(r, now_s);
	r->hours[0][count] += amount;
	r->totals[count] += amount;
	if (now_s > r->last_s)
		r->last_s = now_s;
	r->dirty = 1;
}

const fzn_rule_load_row_t *fzn_rule_load_get(const fzn_rule_load_t *t, const uint8_t id[FZN_RULE_ID_LEN])
{
	return id ? find(t, id) : NULL;
}

void fzn_rule_load_window(const fzn_rule_load_row_t *row, uint64_t now_s, uint64_t hour[FZN_RULE_COUNTS],
                          uint64_t day[FZN_RULE_COUNTS])
{
	const uint64_t at = now_s / 3600u, into = now_s % 3600u;
	uint64_t by;
	size_t i, k;

	memset(hour, 0, FZN_RULE_COUNTS * sizeof(hour[0]));
	memset(day, 0, FZN_RULE_COUNTS * sizeof(day[0]));
	if (!row)
		return;
	/* THE ROW'S BUCKETS READ AS OF NOW, without moving them: those older
	 * than a day are out of both windows. */
	by = at > row->hour ? at - row->hour : 0u;
	for (i = 0; i + by < FZN_RULE_LOAD_HOURS; i++)
		for (k = 0; k < FZN_RULE_COUNTS; k++) {
			const uint64_t v = row->hours[i][k];

			day[k] += v;
			/* THIS HOUR WHOLE, AND THE PART OF THE ONE BEFORE that the
			 * last sixty minutes still cover. */
			if (i + by == 0u)
				hour[k] += v;
			else if (i + by == 1u)
				hour[k] += v * (3600u - into) / 3600u;
		}
}

uint64_t fzn_rule_load_weight(const fzn_rule_load_row_t *row, uint64_t now_s)
{
	uint64_t hour[FZN_RULE_COUNTS], day[FZN_RULE_COUNTS];

	fzn_rule_load_window(row, now_s, hour, day);
	return day[FZN_RULE_UP] + day[FZN_RULE_DOWN] + day[FZN_RULE_SERVED_IN] + day[FZN_RULE_SERVED_OUT]
	       + day[FZN_RULE_STORED];
}

struct order {
	const fzn_rule_load_row_t *row;
	uint64_t weight;
};

static int heavier(const void *a, const void *b)
{
	const struct order *x = a, *y = b;

	if (x->weight != y->weight)
		return x->weight > y->weight ? -1 : 1;
	return memcmp(x->row->id, y->row->id, FZN_RULE_ID_LEN);
}

/* THE ROWS HEAVIEST FIRST, the caller's to free; NULL with none, or no room. */
static struct order *ordered(const fzn_rule_load_t *t, uint64_t now_s)
{
	struct order *o;
	size_t i;

	if (!t || !t->n || !(o = malloc(t->n * sizeof(*o))))
		return NULL;
	for (i = 0; i < t->n; i++) {
		o[i].row = &t->rows[i];
		o[i].weight = fzn_rule_load_weight(&t->rows[i], now_s);
	}
	qsort(o, t->n, sizeof(*o), heavier);
	return o;
}

size_t fzn_rule_load_rows(const fzn_rule_load_t *t, uint64_t now_s,
                          void (*each)(void *ctx, const fzn_rule_load_row_t *row), void *ctx)
{
	struct order *o;
	size_t i;

	if (!t)
		return 0;
	if (!each)
		return t->n;
	if (!(o = ordered(t, now_s))) {
		/* NO ROOM TO ORDER: in the order they came, all the same. */
		for (i = 0; i < t->n; i++)
			each(ctx, &t->rows[i]);
		return t->n;
	}
	for (i = 0; i < t->n; i++)
		each(ctx, o[i].row);
	free(o);
	return t->n;
}

size_t fzn_rule_load_pack(const fzn_rule_load_row_t *row, uint8_t *out, size_t cap)
{
	uint64_t hours[FZN_RULE_LOAD_HOURS * FZN_RULE_COUNTS];
	uint32_t wrote = 0;
	size_t i, k;

	if (!row || !out)
		return 0;
	for (i = 0; i < FZN_RULE_LOAD_HOURS; i++)
		for (k = 0; k < FZN_RULE_COUNTS; k++)
			hours[i * FZN_RULE_COUNTS + k] = row->hours[i][k];
	if (fzn_rule_load_row_rule_load_row_build(out, cap > UINT32_MAX ? UINT32_MAX : (uint32_t)cap, 1u,
	                                          (uint8_t)row->cls, (const uint8_t *)row->label,
	                                          (uint32_t)strlen(row->label), row->hour, row->first_s,
	                                          row->last_s, row->totals, hours, &wrote)
	    != SITU_OK)
		return 0;
	return wrote;
}

int fzn_rule_load_unpack(const uint8_t *bytes, size_t len, const uint8_t id[FZN_RULE_ID_LEN],
                         fzn_rule_load_row_t *row)
{
	situ_msg_t m;
	situ_view_t v;
	uint32_t need = 0, label_len;
	size_t i, k;

	if (!bytes || !id || !row || len > UINT32_MAX
	    || fzn_rule_load_row_rule_load_row_required(bytes, (uint32_t)len, &need) != SITU_OK || need != len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);
	if (fzn_rule_load_row_rule_load_row_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_rule_load_row_rule_load_row_validate(v) != SITU_OK)
		return 0;
	memset(row, 0, sizeof(*row));
	memcpy(row->id, id, FZN_RULE_ID_LEN);
	row->cls = (fzn_rule_class_t)fzn_rule_load_row_rule_load_row_class_get(v);
	label_len = fzn_rule_load_row_rule_load_row_label_len(v);
	memcpy(row->label, fzn_rule_load_row_rule_load_row_label_ptr(v), label_len);
	row->label[label_len] = '\0';
	row->hour = fzn_rule_load_row_rule_load_row_hour_get(v);
	row->first_s = fzn_rule_load_row_rule_load_row_first_s_get(v);
	row->last_s = fzn_rule_load_row_rule_load_row_last_s_get(v);
	for (k = 0; k < FZN_RULE_COUNTS; k++)
		row->totals[k] = fzn_rule_load_row_rule_load_row_totals_get(v, (uint32_t)k);
	for (i = 0; i < FZN_RULE_LOAD_HOURS; i++)
		for (k = 0; k < FZN_RULE_COUNTS; k++)
			row->hours[i][k] = fzn_rule_load_row_rule_load_row_hours_get(v, (uint32_t)(i * FZN_RULE_COUNTS + k));
	return 1;
}

int fzn_rule_load_restore(fzn_rule_load_t *t, const fzn_rule_load_row_t *row)
{
	static fzn_rule_load_row_t kept;
	fzn_rule_load_row_t *r;
	size_t i, k;

	if (!t || !row)
		return 0;
	/* COUNTED ALREADY SINCE THE START, before the kept row was read: the two
	 * added, hour to hour, so neither is lost. */
	if ((r = find(t, row->id)) != NULL) {
		kept = *row;
		advance(r, kept.hour * 3600u);
		advance(&kept, r->hour * 3600u);
		for (i = 0; i < FZN_RULE_LOAD_HOURS; i++)
			for (k = 0; k < FZN_RULE_COUNTS; k++)
				r->hours[i][k] += kept.hours[i][k];
		for (k = 0; k < FZN_RULE_COUNTS; k++)
			r->totals[k] += kept.totals[k];
		if (kept.first_s < r->first_s)
			r->first_s = kept.first_s;
		if (kept.last_s > r->last_s)
			r->last_s = kept.last_s;
		if (r->cls == FZN_RULE_UNKNOWN)
			r->cls = kept.cls;
		if (!r->label[0])
			memcpy(r->label, kept.label, sizeof(r->label));
		r->dirty = 1;
		return 1;
	}
	if (!(r = room(t)))
		return 0;
	*r = *row;
	r->dirty = 0;
	return 1;
}

static size_t counts_text(const uint64_t v[FZN_RULE_COUNTS], char sep, char *out, size_t cap)
{
	size_t at = 0, k;

	for (k = 0; k < FZN_RULE_COUNTS; k++) {
		const int n = k ? snprintf(out + at, cap - at, "%c%llu", sep, (unsigned long long)v[k])
		                : snprintf(out + at, cap - at, "%llu", (unsigned long long)v[k]);

		if (n < 0 || at + (size_t)n >= cap)
			return 0;
		at += (size_t)n;
	}
	return at;
}

/* A ROW'S FIELDS, each after `sep`: `ID CLASS DAY HOUR TOTAL LABEL`. */
static size_t row_text(const fzn_rule_load_row_t *row, uint64_t now_s, char sep, char *out, size_t cap)
{
	uint64_t hour[FZN_RULE_COUNTS], day[FZN_RULE_COUNTS];
	char id[FZN_RULE_ID_HEX + 1u];
	size_t at, n, written = 0;

	fzn_rule_load_window(row, now_s, hour, day);
	fzn_rule_id_hex(row->id, id);
	n = (size_t)snprintf(out, cap, "%s%c%s%c", id, sep, fzn_rule_class_name(row->cls), sep);
	if (n >= cap)
		return 0;
	at = n;
	if (!(n = counts_text(day, ',', out + at, cap - at)) || at + n + 1u >= cap)
		return 0;
	at += n;
	out[at++] = sep;
	if (!(n = counts_text(hour, ',', out + at, cap - at)) || at + n + 1u >= cap)
		return 0;
	at += n;
	out[at++] = sep;
	if (!(n = counts_text(row->totals, ',', out + at, cap - at)) || at + n + 1u >= cap)
		return 0;
	at += n;
	out[at++] = sep;
	/* THE LABEL ESCAPED, `-` for none: a word with neither space nor comma. */
	if (!row->label[0]) {
		if (at + 2u > cap)
			return 0;
		out[at++] = '-';
	} else if (fzn_escape((const uint8_t *)row->label, strlen(row->label), out + at, cap - at, &written)
	           != strlen(row->label)
	           || at + written >= cap) {
		return 0;
	} else {
		at += written;
	}
	out[at] = '\0';
	return at;
}

size_t fzn_rule_load_line(const fzn_rule_load_row_t *row, uint64_t now_s, char *out, size_t cap)
{
	return row && out && cap ? row_text(row, now_s, ' ', out, cap) : 0u;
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

static size_t list_rows(const fzn_rule_load_t *t, uint64_t now_s, size_t from, char *reply, size_t cap)
{
	struct order *o = ordered(t, now_s);
	size_t at = (size_t)snprintf(reply, cap, "ok %zu %zu", t->n, from), i;
	char row[FZN_RULE_LABEL_MAX * 3u + 3u * FZN_RULE_COUNTS * 21u + 64u];

	if (t->n && !o)
		return REPLY("error no room to order the rules now\n");
	for (i = from; i < t->n; i++) {
		size_t n = row_text(o[i].row, now_s, ',', row, sizeof(row));

		/* ROOM FOR THE ROW, its space and the newline. */
		if (!n || at + 1u + n + 2u >= cap)
			break;
		reply[at++] = ' ';
		memcpy(reply + at, row, n);
		at += n;
	}
	free(o);
	reply[at++] = '\n';
	reply[at] = '\0';
	return at;
}

static size_t cost(const fzn_rule_load_t *t, uint64_t now_s, const uint8_t *w, size_t n, char *reply,
                   size_t cap)
{
	uint8_t id[FZN_RULE_ID_LEN];
	const fzn_rule_load_row_t *r;
	char row[FZN_RULE_LABEL_MAX * 3u + 3u * FZN_RULE_COUNTS * 21u + 64u];
	size_t len, at;

	if (!fzn_rule_id_parse((const char *)w, n, id))
		return REPLY("malformed get rule-cost ID, ID 16 hex\n");
	if (!(r = fzn_rule_load_get(t, id)))
		return REPLY("error no load is counted for that rule here\n");
	if (!(len = row_text(r, now_s, ' ', row, sizeof(row))))
		return REPLY("error that rule's load does not fit one reply\n");
	/* THE LABEL LAST, so FIRST and LAST go in before it. */
	at = len;
	while (at && row[at - 1u] != ' ')
		at--;
	return REPLY("ok %.*s %llu %llu %s\n", (int)(at ? at - 1u : 0u), row, (unsigned long long)r->first_s,
	             (unsigned long long)r->last_s, row + at);
}

size_t fzn_rule_load_local(const fzn_rule_load_t *t, uint64_t now_s, fzn_origin_t origin,
                           const fzn_request_t *request, char *reply, size_t cap)
{
	const uint8_t *at = request ? request->arg : NULL, *w;
	size_t left = request ? request->arg_len : 0u, n, from = 0;
	int list;

	if (!at || !next_word(&at, &left, &w, &n))
		return 0;
	if (request->parsed == FZN_VERB_LIST && n == 9u && memcmp(w, "rule-load", 9u) == 0)
		list = 1;
	else if (request->parsed == FZN_VERB_GET && n == 9u && memcmp(w, "rule-cost", 9u) == 0)
		list = 0;
	else
		return 0;
	if (!reply || cap < 2u)
		return 0;
	if (origin != FZN_ORIGIN_SAME_USER)
		return REPLY("denied a rule's load is this node's own user's\n");
	if (!t)
		return REPLY("error this node counts no rule's load\n");
	if (!list) {
		if (!next_word(&at, &left, &w, &n) || left)
			return REPLY("malformed get rule-cost ID\n");
		return cost(t, now_s, w, n, reply, cap);
	}
	if (next_word(&at, &left, &w, &n) && (left || !from_of(w, n, &from)))
		return REPLY("malformed list rule-load [FROM]\n");
	return list_rows(t, now_s, from, reply, cap);
}
