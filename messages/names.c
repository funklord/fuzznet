/* Whom a group's line names, sec 2156. */
#include "names.h"

#include <string.h>

#include "../hex/hex.h"
#include "../wire/generated/names_record.h"
#include "../wire/generated/names_record_build.h"
#include "reply.h"

#define SCHEME_LEN (sizeof(FZN_MESSAGE_NAMES_SCHEME) - 1u)
/* The bytes the hex stands for, at most. */
#define RECORD_MAX (2u + 19u * FZN_MESSAGE_NAMES_MAX)

/* Inside a letter of several bytes, so no place for a mark to begin or end. */
static int mid_letter(const char *words, size_t len, size_t at)
{
	return at < len && ((unsigned char)words[at] & 0xc0u) == 0x80u;
}

/* A MARK THE WORDS BEAR OUT, `from` where the one before it ended. */
static int mark_ok(const char *words, size_t len, size_t from, size_t at, size_t n)
{
	return at >= from && n >= 2u && at < len && n <= len - at && words[at] == '@' && !mid_letter(words, len, at + n);
}

int fzn_message_names_parse(const char *text, size_t len, fzn_message_names_t *out)
{
	uint8_t record[RECORD_MAX];
	size_t at, n = 0, from, words, i;
	situ_msg_t m;
	situ_view_t v, one;

	if (!out)
		return 0;
	memset(out, 0, sizeof(*out));
	out->words_len = text ? len : 0u;
	if (!text || len < 3u + FZN_MESSAGE_NAMES_TAIL_LEN(1u) - 1u)
		return 0;
	/* THE LAST WORD of it, which holds no space. */
	for (at = len; at > 0u && text[at - 1u] != ' '; at--)
		;
	if (at < 3u || len - at <= SCHEME_LEN || len - at - SCHEME_LEN > 2u * RECORD_MAX
	    || memcmp(text + at, FZN_MESSAGE_NAMES_SCHEME, SCHEME_LEN) != 0)
		return 0;
	/* WHERE THE WORDS BEGIN, sec 2290: after a file's reference, if the line sent one. Each
	 * mark counts from there, so none is ever in a file's name, and one sent with none has
	 * no marks to read. */
	from = words = fzn_message_caption_at(text, len);
	if (words >= at - 1u)
		return 0;
	/* ONE SPELLING, lower case, as every reference's. */
	if ((len - at - SCHEME_LEN) % 2u)
		return 0;
	for (i = at + SCHEME_LEN; i < len; i += 2u) {
		const int high = fzn_hex_digit_lower((unsigned char)text[i]);
		const int low = fzn_hex_digit_lower((unsigned char)text[i + 1u]);

		if (high < 0 || low < 0)
			return 0;
		record[n++] = (uint8_t)(high << 4 | low);
	}
	situ_msg_init(&m, record, (uint32_t)n);
	if (fzn_names_record_fzn_message_names_view(&m, 0u, (uint32_t)n, &v) != SITU_OK
	    || fzn_names_record_fzn_message_names_validate(v) != SITU_OK
	    || n != 2u + 19u * (size_t)fzn_names_record_fzn_message_names_count_get(v))
		return 0;
	for (i = 0; i < fzn_names_record_fzn_message_names_count_get(v); i++) {
		fzn_message_name_t *o = &out->mark[i];

		if (fzn_names_record_fzn_message_names_mark_at(v, (uint32_t)i, &one) != SITU_OK)
			break;
		if (words + fzn_names_record_fzn_message_name_at_get(one) >= at)
			break;
		o->at = (uint16_t)(words + fzn_names_record_fzn_message_name_at_get(one));
		o->len = fzn_names_record_fzn_message_name_len_get(one);
		memcpy(o->key, fzn_names_record_fzn_message_name_member_ptr(one), sizeof(o->key));
		if (!mark_ok(text, at - 1u, from, o->at, o->len))
			break;
		from = (size_t)o->at + o->len;
	}
	/* ONE THAT IS NOT BORNE OUT and none is taken: the text is what it is. */
	if (i < fzn_names_record_fzn_message_names_count_get(v)) {
		memset(out->mark, 0, sizeof(out->mark));
		return 0;
	}
	out->n = i;
	out->words_len = at - 1u;
	return 1;
}

size_t fzn_message_names_write(const char *words, size_t len, const fzn_message_name_t *marks, size_t n, char *out,
                               size_t cap)
{
	uint8_t rows[19u * FZN_MESSAGE_NAMES_MAX], record[RECORD_MAX];
	uint32_t row = 0, wrote = 0;
	size_t i, from = 0, at = 0;

	if (!words || !len || !out || (n && !marks) || n > FZN_MESSAGE_NAMES_MAX
	    || len + (n ? FZN_MESSAGE_NAMES_TAIL_LEN(n) : 0u) >= cap)
		return 0;
	for (i = 0; i < n; i++) {
		if (!mark_ok(words, len, from, marks[i].at, marks[i].len)
		    || fzn_names_record_fzn_message_name_build(rows + at, (uint32_t)(sizeof(rows) - at), marks[i].at,
		                                               marks[i].len, marks[i].key, &row)
		               != SITU_OK)
			return 0;
		from = (size_t)marks[i].at + marks[i].len;
		at += row;
	}
	memmove(out, words, len);
	if (n) {
		if (fzn_names_record_fzn_message_names_build(record, sizeof(record), 1u, rows, (uint32_t)at, &wrote) != SITU_OK)
			return 0;
		out[len++] = ' ';
		memcpy(out + len, FZN_MESSAGE_NAMES_SCHEME, SCHEME_LEN);
		len += SCHEME_LEN;
		for (i = 0; i < wrote; i++, len += 2u)
			fzn_hex_byte(record[i], out + len);
	}
	out[len] = '\0';
	return len;
}

int fzn_message_names_user(const char *text, size_t len, const uint8_t user[32])
{
	fzn_message_names_t names;
	size_t own_len = 0, i;
	const char *own;

	if (!text || !user)
		return 0;
	own = fzn_message_own_text(text, len, &own_len);
	if (!fzn_message_names_parse(own, own_len, &names))
		return 0;
	for (i = 0; i < names.n; i++)
		if (memcmp(names.mark[i].key, user, FZN_MESSAGE_NAMES_KEY_LEN) == 0)
			return 1;
	return 0;
}

const char *fzn_message_own_words(const char *text, size_t len, size_t *words_len)
{
	fzn_message_names_t names;
	size_t own_len = 0;
	const char *own = fzn_message_own_text(text, len, &own_len);

	(void)fzn_message_names_parse(own, own_len, &names);
	if (words_len)
		*words_len = names.words_len;
	return own;
}

size_t fzn_message_name_unknown(const uint8_t key[FZN_MESSAGE_NAMES_KEY_LEN], const char *as, size_t as_len, char *out,
                                size_t cap)
{
	size_t i;

	if (!key || !as || !out || as_len + 11u >= cap)
		return 0;
	memmove(out, as, as_len);
	/* CALLED BY ITS KEY ALREADY, as one with no name is offered: once is enough. */
	if (as_len == 16u) {
		for (i = 0; i < 16u && fzn_hex_digit_lower((unsigned char)as[i]) == (key[i / 2u] >> (i % 2u ? 0 : 4) & 15); i++)
			;
		if (i == 16u)
			return as_len;
	}
	out[as_len] = ' ';
	out[as_len + 1u] = '(';
	for (i = 0; i < 4u; i++)
		fzn_hex_byte(key[i], out + as_len + 2u + 2u * i);
	out[as_len + 10u] = ')';
	return as_len + 11u;
}

/* THE WORDS AS WRITTEN, as many whole letters as fit. */
static size_t as_written(const char *words, size_t len, char *out, size_t cap)
{
	size_t n = len < cap ? len : cap - 1u;

	while (n > 0u && mid_letter(words, len, n))
		n--;
	if (n)
		memcpy(out, words, n);
	out[n] = '\0';
	return n;
}

size_t fzn_message_names_say(const char *text, size_t len, fzn_message_name_of_t name_of, void *ctx, char *out,
                             size_t cap)
{
	fzn_message_names_t names;
	size_t i, from = 0, at = 0;

	if (!out || !cap)
		return 0;
	out[0] = '\0';
	if (!text)
		return 0;
	(void)fzn_message_names_parse(text, len, &names);
	for (i = 0; i < names.n; i++) {
		const size_t before = names.mark[i].at - from;
		size_t said;

		if (before >= cap - at)
			return as_written(text, names.words_len, out, cap);
		memcpy(out + at, text + from, before);
		at += before;
		from = names.mark[i].at;
		if (cap - at < 2u)
			return as_written(text, names.words_len, out, cap);
		said = name_of ? name_of(ctx, names.mark[i].key, text + from + 1u, names.mark[i].len - 1u, out + at + 1u,
		                         cap - at - 1u)
		               : 0u;
		if (said >= cap - at - 1u)
			return as_written(text, names.words_len, out, cap);
		if (said) {
			out[at] = '@';
			at += 1u + said;
			from += names.mark[i].len;
		}
	}
	if (names.words_len - from >= cap - at)
		return as_written(text, names.words_len, out, cap);
	memcpy(out + at, text + from, names.words_len - from);
	at += names.words_len - from;
	out[at] = '\0';
	return at;
}

/* ---- as a person types it ----------------------------------------------- */

static char folded(char c)
{
	return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
}

/* A letter, a digit or part of one past ASCII: what a word is made of. */
static int in_word(char c)
{
	const unsigned char u = (unsigned char)c;

	return u >= 0x80u || (u >= '0' && u <= '9') || (folded(c) >= 'a' && folded(c) <= 'z') || c == '_';
}

/* WHETHER A NAME MAY END at `at`: not where the word goes on, `@anna` in
 * "@annabel" or "@anna-lisa". */
static int ends_at(const char *words, size_t len, size_t at)
{
	if (at >= len)
		return 1;
	if ((words[at] == '-' || words[at] == '.' || words[at] == '\'') && at + 1u < len)
		return !in_word(words[at + 1u]);
	return !in_word(words[at]);
}

/* `name` AT `at`: 2 as it is spelled, 1 but for its case, 0 not. */
static int name_at(const char *words, size_t len, size_t at, const fzn_message_person_t *p)
{
	size_t i;

	if (!p->name || !p->name_len || p->name_len > 254u || p->name_len > len - at || !ends_at(words, len, at + p->name_len))
		return 0;
	if (memcmp(words + at, p->name, p->name_len) == 0)
		return 2;
	for (i = 0; i < p->name_len; i++)
		if (folded(words[at + i]) != folded(p->name[i]))
			return 0;
	return 1;
}

/* WHICH OF THOSE who fit at `at` is meant: the longest name, spelled so
 * before one spelled otherwise; the one chosen where two have it. `*used`
 * marks each choice taken, a bit each. NULL for nobody. */
static const fzn_message_person_t *who_at(const char *words, size_t len, size_t at, const fzn_message_person_t *people,
                                          size_t n_people, const uint8_t *const *chosen, size_t n_chosen,
                                          uint64_t *used)
{
	const fzn_message_person_t *best = NULL, *kept = NULL;
	int best_as = 0;
	size_t i, j, same = 0;

	for (i = 0; i < n_people; i++) {
		const int as = name_at(words, len, at, &people[i]);

		if (!as || (best && (people[i].name_len < best->name_len || (people[i].name_len == best->name_len && as < best_as))))
			continue;
		if (best && people[i].name_len == best->name_len && as == best_as) {
			same++;
			continue;
		}
		best = &people[i];
		best_as = as;
		same = 1;
	}
	if (same <= 1u)
		return best;
	/* TWO OF ONE NAME: the choices for it in their order, each once; the last
	 * of them again where the name is typed oftener. */
	for (j = 0; j < n_chosen && j < 64u; j++)
		for (i = 0; i < n_people; i++) {
			if (people[i].name_len != best->name_len || name_at(words, len, at, &people[i]) != best_as
			    || memcmp(people[i].key, chosen[j], FZN_MESSAGE_NAMES_KEY_LEN) != 0)
				continue;
			kept = &people[i];
			if (!(*used >> j & 1u)) {
				*used |= (uint64_t)1u << j;
				return kept;
			}
			break;
		}
	return kept;
}

size_t fzn_message_names_find(const char *words, size_t len, const fzn_message_person_t *people, size_t n_people,
                              const uint8_t *const *chosen, size_t n_chosen, fzn_message_name_t *out, size_t cap)
{
	uint64_t used = 0;
	size_t at, found = 0;

	if (!words || !people || (n_chosen && !chosen) || (cap && !out))
		return 0;
	for (at = 0; at + 1u < len; at++) {
		const fzn_message_person_t *p;

		/* AT A WORD'S START, so an address by mail names nobody. */
		if (words[at] != '@' || at > UINT16_MAX || (at && (in_word(words[at - 1u]) || words[at - 1u] == '@')))
			continue;
		p = who_at(words, len, at + 1u, people, n_people, chosen, n_chosen, &used);
		if (!p)
			continue;
		if (found < cap) {
			out[found].at = (uint16_t)at;
			out[found].len = (uint8_t)(1u + p->name_len);
			memcpy(out[found].key, p->key, FZN_MESSAGE_NAMES_KEY_LEN);
		}
		found++;
		at += p->name_len;
	}
	return found;
}

size_t fzn_message_names_mark(const char *words, size_t len, const fzn_message_person_t *people, size_t n_people,
                              const uint8_t *const *chosen, size_t n_chosen, char *out, size_t cap)
{
	fzn_message_name_t marks[FZN_MESSAGE_NAMES_MAX];
	const size_t n = fzn_message_names_find(words, len, people, n_people, chosen, n_chosen, marks, FZN_MESSAGE_NAMES_MAX);

	return n > FZN_MESSAGE_NAMES_MAX ? 0u : fzn_message_names_write(words, len, marks, n, out, cap);
}
