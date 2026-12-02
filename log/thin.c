/* A log entry's figures summed up by the step: log/thin.h, sec 1615. */
#include "thin.h"

#include <stdio.h>
#include <string.h>

static const char MARK[] = " thin ";

/* Where ` thin ` begins in `text`, or `len` where it does not. */
static size_t mark_at(const uint8_t *text, size_t len)
{
	size_t i;

	for (i = 0; i + (sizeof(MARK) - 1u) <= len; i++)
		if (memcmp(text + i, MARK, sizeof(MARK) - 1u) == 0)
			return i;
	return len;
}

int fzn_thin_key(const uint8_t *text, size_t len, const uint8_t **key, size_t *key_len)
{
	size_t end = mark_at(text, len), i;

	if (!text || !key || !key_len)
		return 0;
	for (i = 0; i < end && text[i] != ','; i++)
		;
	if (i == 0u || i > FZN_THIN_KEY_MAX)
		return 0;
	*key = text;
	*key_len = i;
	return 1;
}

void fzn_thin_init(fzn_thin_t *acc)
{
	if (acc)
		memset(acc, 0, sizeof(*acc));
}

/* A whole number, optionally signed, of `len` bytes: 1 with it in `*out`. */
static int figure(const uint8_t *w, size_t len, int64_t *out)
{
	uint64_t v = 0;
	size_t i = 0;
	int negative = 0;

	if (len && (w[0] == '-' || w[0] == '+')) {
		negative = w[0] == '-';
		i = 1;
	}
	if (i == len || len - i > 19u)
		return 0;
	for (; i < len; i++) {
		if (w[i] < '0' || w[i] > '9')
			return 0;
		v = (v * 10u) + (uint64_t)(w[i] - '0');
	}
	if (v > (uint64_t)INT64_MAX + (uint64_t)negative)
		return 0;
	*out = negative ? (v == (uint64_t)INT64_MAX + 1u ? INT64_MIN : -(int64_t)v) : (int64_t)v;
	return 1;
}

static int64_t add_bounded(int64_t a, int64_t b)
{
	if (b > 0 && a > INT64_MAX - b)
		return INT64_MAX;
	if (b < 0 && a < INT64_MIN - b)
		return INT64_MIN;
	return a + b;
}

/* The next comma-separated word of `[*at, end)`, `-` included: 1 with it,
 * or 0 at the end. */
static int next_field(const uint8_t *s, size_t end, size_t *at, const uint8_t **w, size_t *n)
{
	size_t i = *at;

	if (i > end)
		return 0;
	*w = s + i;
	while (i < end && s[i] != ',')
		i++;
	*n = (size_t)(s + i - *w);
	*at = i + 1u;
	return 1;
}

/* One field's figure or text into `f`, at `time_us`. */
static int field_add(fzn_thin_field_t *f, const uint8_t *w, size_t n, uint64_t time_us)
{
	int64_t v;

	if (figure(w, n, &v)) {
		if (!f->count || v < f->min)
			f->min = v;
		if (!f->count || v > f->max)
			f->max = v;
		f->sum = add_bounded(f->sum, v);
		f->count++;
		return 1;
	}
	if (n > FZN_THIN_WORD_MAX)
		return 0;
	if (!f->text[0] || time_us >= f->text_at) {
		memcpy(f->text, w, n);
		f->text[n] = '\0';
		f->text_at = time_us;
	}
	return 1;
}

/* A summary's list `name=` in `[at, end)`, as a word: 1 with it. */
static int list_of(const uint8_t *s, size_t at, size_t end, const char *name, const uint8_t **w,
                   size_t *n)
{
	size_t k = strlen(name), i = at;

	while (i < end) {
		size_t start = i, stop;

		while (i < end && s[i] != ' ')
			i++;
		stop = i;
		if (stop - start > k && memcmp(s + start, name, k) == 0 && s[start + k] == '=') {
			*w = s + start + k + 1u;
			*n = stop - start - k - 1u;
			return 1;
		}
		while (i < end && s[i] == ' ')
			i++;
	}
	return 0;
}

static int number_of(const uint8_t *s, size_t at, size_t end, const char *name, uint64_t *out)
{
	const uint8_t *w;
	size_t n;
	int64_t v;

	if (!list_of(s, at, end, name, &w, &n) || !figure(w, n, &v) || v < 0)
		return 0;
	*out = (uint64_t)v;
	return 1;
}

/* A summary's text summed into a copy of `acc`, the copy kept only where
 * every part of it read. */
static int add_summary(fzn_thin_t *acc, const uint8_t *text, size_t len, size_t mark, size_t key_len)
{
	fzn_thin_t next;
	const uint8_t *lists[4], *head;
	size_t list_n[4], at[4] = { 0, 0, 0, 0 }, head_at = key_len + 1u, f;
	uint64_t n, from, to;
	static const char *const NAMES[4] = { "min", "max", "sum", "count" };
	int k;

	if (!number_of(text, mark + 6u, len, "n", &n) || !n || !number_of(text, mark + 6u, len, "from", &from)
	    || !number_of(text, mark + 6u, len, "to", &to) || from > to)
		return 0;
	for (k = 0; k < 4; k++)
		if (!list_of(text, mark + 6u, len, NAMES[k], &lists[k], &list_n[k]))
			return 0;
	next = *acc;
	/* AN ENTRY OF NO FIELDS: each list one `-`, and nothing to sum. */
	if (mark == key_len) {
		for (k = 0; k < 4; k++)
			if (list_n[k] != 1u || lists[k][0] != '-')
				return 0;
		f = 0;
		goto times;
	}
	for (f = 0;; f++) {
		const uint8_t *w[4], *hw;
		size_t wn[4], hn;
		int64_t v[4];
		int more = 0, figures;

		for (k = 0; k < 4; k++)
			more += next_field(lists[k], list_n[k], &at[k], &w[k], &wn[k]);
		if (!more)
			break;
		if (more != 4 || f >= FZN_THIN_FIELDS_MAX
		    || !next_field(text, mark, &head_at, &hw, &hn))
			return 0;
		head = hw;
		figures = 0;
		for (k = 0; k < 4; k++)
			figures += figure(w[k], wn[k], &v[k]);
		if (figures == 4 && v[3] > 0) {
			fzn_thin_field_t *t = &next.field[f];

			if (!t->count || v[0] < t->min)
				t->min = v[0];
			if (!t->count || v[1] > t->max)
				t->max = v[1];
			t->sum = add_bounded(t->sum, v[2]);
			t->count += (uint64_t)v[3];
		} else if (figures == 0) {
			/* A FIELD THAT HELD NO FIGURE: its latest text is the head's. */
			if (hn > FZN_THIN_WORD_MAX)
				return 0;
			if (!next.field[f].text[0] || to >= next.field[f].text_at) {
				memcpy(next.field[f].text, head, hn);
				next.field[f].text[hn] = '\0';
				next.field[f].text_at = to;
			}
		} else {
			return 0;
		}
	}
times:
	if (f > next.fields)
		next.fields = f;
	if (!next.n || from < next.from_us)
		next.from_us = from;
	if (!next.n || to > next.to_us)
		next.to_us = to;
	next.n += n;
	*acc = next;
	return 1;
}

int fzn_thin_add(fzn_thin_t *acc, const uint8_t *text, size_t len, uint64_t time_us)
{
	fzn_thin_t next;
	const uint8_t *key, *w;
	size_t key_len, mark, at, f, n;

	if (!acc || !text || !fzn_thin_key(text, len, &key, &key_len))
		return 0;
	if (acc->key_len && (acc->key_len != key_len || memcmp(acc->key, key, key_len) != 0))
		return 0;
	if (!acc->key_len) {
		memcpy(acc->key, key, key_len);
		acc->key[key_len] = '\0';
		acc->key_len = key_len;
	}
	mark = mark_at(text, len);
	if (mark < len) {
		/* `thin ` must be followed by its lists: a summary or nothing. */
		if (!add_summary(acc, text, len, mark, key_len)) {
			if (!acc->n)
				acc->key_len = 0;
			return 0;
		}
		return 1;
	}
	next = *acc;
	f = 0;
	at = key_len + 1u;
	/* THE FIELDS AFTER THE KEY, where there is a comma after it. */
	while (key_len < len && next_field(text, len, &at, &w, &n)) {
		if (f == FZN_THIN_FIELDS_MAX || !field_add(&next.field[f], w, n, time_us)) {
			if (!acc->n)
				acc->key_len = 0;
			return 0;
		}
		f++;
	}
	if (f > next.fields)
		next.fields = f;
	if (!next.n || time_us < next.from_us)
		next.from_us = time_us;
	if (!next.n || time_us > next.to_us)
		next.to_us = time_us;
	next.n++;
	*acc = next;
	return 1;
}

/* Append `fmt`'s output at `*k`; 0 when it does not fit. */
static int put(char *out, size_t cap, size_t *k, const char *s)
{
	size_t n = strlen(s);

	if (*k + n >= cap)
		return 0;
	memcpy(out + *k, s, n + 1u);
	*k += n;
	return 1;
}

int fzn_thin_text(const fzn_thin_t *acc, uint64_t step_us, char *out, size_t cap, size_t *len)
{
	static const char *const NAMES[4] = { " min=", " max=", " sum=", " count=" };
	char word[48];
	size_t k = 0, f;
	int l;

	if (!acc || !out || !len || !cap || !acc->key_len || !acc->n)
		return 0;
	out[0] = '\0';
	if (acc->key_len >= cap)
		return 0;
	memcpy(out, acc->key, acc->key_len + 1u);
	k = acc->key_len;
	for (f = 0; f < acc->fields; f++) {
		const fzn_thin_field_t *t = &acc->field[f];

		if (t->count)
			(void)snprintf(word, sizeof(word), ",%lld", (long long)(t->sum / (int64_t)t->count));
		else
			(void)snprintf(word, sizeof(word), ",%s", t->text[0] ? t->text : "-");
		if (!put(out, cap, &k, word))
			return 0;
	}
	(void)snprintf(word, sizeof(word), " thin n=%llu", (unsigned long long)acc->n);
	if (!put(out, cap, &k, word))
		return 0;
	(void)snprintf(word, sizeof(word), " every=%llu", (unsigned long long)(step_us / 1000000u));
	if (!put(out, cap, &k, word))
		return 0;
	(void)snprintf(word, sizeof(word), " from=%llu to=%llu", (unsigned long long)acc->from_us,
	               (unsigned long long)acc->to_us);
	if (!put(out, cap, &k, word))
		return 0;
	for (l = 0; l < 4; l++) {
		if (!put(out, cap, &k, NAMES[l]))
			return 0;
		for (f = 0; f < acc->fields; f++) {
			const fzn_thin_field_t *t = &acc->field[f];

			if (!t->count)
				(void)snprintf(word, sizeof(word), "%s-", f ? "," : "");
			else
				(void)snprintf(word, sizeof(word), "%s%lld", f ? "," : "",
				               l == 0   ? (long long)t->min
				               : l == 1 ? (long long)t->max
				               : l == 2 ? (long long)t->sum
				                        : (long long)t->count);
			if (!put(out, cap, &k, word))
				return 0;
		}
		/* An entry of no fields: each list is one `-`, so it reads. */
		if (!acc->fields && !put(out, cap, &k, "-"))
			return 0;
	}
	*len = k;
	return 1;
}
