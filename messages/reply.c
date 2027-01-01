/* A line about another line: a reply and a reaction, sec 1282, an unsend, sec 1284, an edit, sec 1783, and a poll
 * with its votes, sec 2272. */
#include "reply.h"

#include <stdio.h>
#include <string.h>

#include "../hex/hex.h"

static int lower_hex(unsigned char c, unsigned *v)
{
	if (c >= '0' && c <= '9')
		*v = c - '0';
	else if (c >= 'a' && c <= 'f')
		*v = c - 'a' + 10u;
	else
		return 0;
	return 1;
}

/* THE SCHEME AND THE ID after it, `scheme_len` bytes of scheme: 1 with the
 * id, or 0. */
static int head(const char *text, size_t len, const char *scheme, size_t scheme_len,
                uint8_t id[FZN_MESSAGE_ID_LEN])
{
	size_t i;

	if (!text || len < scheme_len + 2u * FZN_MESSAGE_ID_LEN || memcmp(text, scheme, scheme_len) != 0)
		return 0;
	for (i = 0; i < FZN_MESSAGE_ID_LEN; i++) {
		unsigned hi, lo;

		if (!lower_hex((unsigned char)text[scheme_len + 2u * i], &hi)
		    || !lower_hex((unsigned char)text[scheme_len + 2u * i + 1u], &lo))
			return 0;
		id[i] = (uint8_t)(hi << 4 | lo);
	}
	return 1;
}

static size_t put_head(const char *scheme, size_t scheme_len, const uint8_t id[FZN_MESSAGE_ID_LEN],
                       char *out)
{
	size_t i;

	memcpy(out, scheme, scheme_len);
	for (i = 0; i < FZN_MESSAGE_ID_LEN; i++)
		fzn_hex_byte(id[i], out + scheme_len + 2u * i);
	return scheme_len + 2u * FZN_MESSAGE_ID_LEN;
}

size_t fzn_message_reply_write(const uint8_t id[FZN_MESSAGE_ID_LEN], const char *text, size_t text_len,
                               char *out, size_t cap)
{
	size_t at;

	if (!id || !text || !text_len || !out || cap <= FZN_MESSAGE_REPLY_HEAD_LEN
	    || text_len >= cap - FZN_MESSAGE_REPLY_HEAD_LEN)
		return 0;
	at = put_head(FZN_MESSAGE_REPLY_SCHEME, sizeof(FZN_MESSAGE_REPLY_SCHEME) - 1u, id, out);
	out[at++] = ' ';
	memcpy(out + at, text, text_len);
	at += text_len;
	out[at] = '\0';
	return at;
}

int fzn_message_reply_parse(const char *text, size_t len, uint8_t id[FZN_MESSAGE_ID_LEN], size_t *at)
{
	uint8_t got[FZN_MESSAGE_ID_LEN];

	if (!id || !at || !head(text, len, FZN_MESSAGE_REPLY_SCHEME, sizeof(FZN_MESSAGE_REPLY_SCHEME) - 1u, got)
	    || len <= FZN_MESSAGE_REPLY_HEAD_LEN || text[FZN_MESSAGE_REPLY_HEAD_LEN - 1u] != ' ')
		return 0;
	memcpy(id, got, sizeof(got));
	*at = FZN_MESSAGE_REPLY_HEAD_LEN;
	return 1;
}

const char *fzn_message_own_text(const char *text, size_t len, size_t *own_len)
{
	uint8_t answered[FZN_MESSAGE_ID_LEN];
	size_t at = 0;

	if (!own_len)
		return text;
	if (text && (fzn_message_reply_parse(text, len, answered, &at) || fzn_message_edit_parse(text, len, answered, &at))
	    && at <= len) {
		*own_len = len - at;
		return text + at;
	}
	*own_len = len;
	return text;
}

/* A FILE'S SCHEME, `fzn:` or `fzp:`, and its two fields of hex, each ended by its slash: what a
 * text is known to name a file by. */
#define FILE_SCHEME_LEN 9u
#define FILE_FIELD_LEN 64u
#define FILE_HEAD_LEN (FILE_SCHEME_LEN + 2u * (FILE_FIELD_LEN + 1u))

size_t fzn_message_caption_at(const char *text, size_t len)
{
	const char *line_end;
	size_t i;

	if (!text || len < FILE_HEAD_LEN
	    || (memcmp(text, "fzn:file/", FILE_SCHEME_LEN) != 0 && memcmp(text, "fzp:file/", FILE_SCHEME_LEN) != 0))
		return 0;
	for (i = 0; i < FILE_HEAD_LEN - FILE_SCHEME_LEN; i++) {
		const char c = text[FILE_SCHEME_LEN + i];

		if (i % (FILE_FIELD_LEN + 1u) == FILE_FIELD_LEN ? c != '/'
		                                                : !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		                                                    || (c >= 'A' && c <= 'F')))
			return 0;
	}
	line_end = memchr(text + FILE_HEAD_LEN, '\n', len - FILE_HEAD_LEN);
	return line_end ? (size_t)(line_end - text) + 1u : len;
}

size_t fzn_message_caption_write(const char *ref, size_t ref_len, const char *words, size_t words_len, char *out,
                                 size_t cap)
{
	const size_t len = ref_len + (words_len ? 1u + words_len : 0u);

	if (!ref || !ref_len || (words_len && !words) || !out || len >= cap)
		return 0;
	memmove(out, ref, ref_len);
	if (words_len) {
		out[ref_len] = '\n';
		memcpy(out + ref_len + 1u, words, words_len);
	}
	out[len] = '\0';
	return len;
}

size_t fzn_message_edited(const char *own, size_t own_len, const char *edit, size_t edit_len, char *out, size_t cap)
{
	size_t words_at = fzn_message_caption_at(own, own_len);
	const size_t instead = fzn_message_caption_at(edit, edit_len);

	if (!words_at) {
		if (!edit || !out || edit_len >= cap)
			return 0;
		memcpy(out, edit, edit_len);
		out[edit_len] = '\0';
		return edit_len;
	}
	if (words_at < own_len || own[own_len - 1u] == '\n')
		words_at--;
	return fzn_message_caption_write(own, words_at, edit + instead, edit_len - instead, out, cap);
}

/* A REACTION'S BYTES: 1 to FZN_MESSAGE_REACTION_MAX, no space, no control, no DEL. */
static int reaction_ok(const char *r, size_t n)
{
	size_t i;

	if (!n || n > FZN_MESSAGE_REACTION_MAX)
		return 0;
	for (i = 0; i < n; i++)
		if ((unsigned char)r[i] <= 0x20u || (unsigned char)r[i] == 0x7fu)
			return 0;
	return 1;
}

size_t fzn_message_reaction_write(const uint8_t id[FZN_MESSAGE_ID_LEN], const char *reaction,
                                  size_t reaction_len, char *out, size_t cap)
{
	const size_t scheme_len = sizeof(FZN_MESSAGE_REACTION_SCHEME) - 1u;
	size_t at, need = scheme_len + 2u * FZN_MESSAGE_ID_LEN + (reaction_len ? 1u + reaction_len : 0u);

	if (!id || !out || (reaction_len && (!reaction || !reaction_ok(reaction, reaction_len)))
	    || need >= cap)
		return 0;
	at = put_head(FZN_MESSAGE_REACTION_SCHEME, scheme_len, id, out);
	if (reaction_len) {
		out[at++] = ' ';
		memcpy(out + at, reaction, reaction_len);
		at += reaction_len;
	}
	out[at] = '\0';
	return at;
}

int fzn_message_reaction_parse(const char *text, size_t len, uint8_t id[FZN_MESSAGE_ID_LEN], size_t *at,
                               size_t *reaction_len)
{
	const size_t scheme_len = sizeof(FZN_MESSAGE_REACTION_SCHEME) - 1u, end = scheme_len + 2u * FZN_MESSAGE_ID_LEN;
	uint8_t got[FZN_MESSAGE_ID_LEN];

	if (!id || !at || !reaction_len || !head(text, len, FZN_MESSAGE_REACTION_SCHEME, scheme_len, got))
		return 0;
	if (len == end) {
		*at = end;
		*reaction_len = 0;
	} else if (text[end] == ' ' && reaction_ok(text + end + 1u, len - end - 1u)) {
		*at = end + 1u;
		*reaction_len = len - end - 1u;
	} else {
		return 0;
	}
	memcpy(id, got, sizeof(got));
	return 1;
}

size_t fzn_message_unsend_write(const uint8_t id[FZN_MESSAGE_ID_LEN], char *out, size_t cap)
{
	size_t at;

	if (!id || !out || cap <= FZN_MESSAGE_UNSEND_LEN)
		return 0;
	at = put_head(FZN_MESSAGE_UNSEND_SCHEME, sizeof(FZN_MESSAGE_UNSEND_SCHEME) - 1u, id, out);
	out[at] = '\0';
	return at;
}

int fzn_message_unsend_parse(const char *text, size_t len, uint8_t id[FZN_MESSAGE_ID_LEN])
{
	uint8_t got[FZN_MESSAGE_ID_LEN];

	if (!id || len != FZN_MESSAGE_UNSEND_LEN
	    || !head(text, len, FZN_MESSAGE_UNSEND_SCHEME, sizeof(FZN_MESSAGE_UNSEND_SCHEME) - 1u, got))
		return 0;
	memcpy(id, got, sizeof(got));
	return 1;
}

size_t fzn_message_edit_write(const uint8_t id[FZN_MESSAGE_ID_LEN], const char *text, size_t text_len, char *out,
                              size_t cap)
{
	size_t at;

	if (!id || !text || !text_len || !out || cap <= FZN_MESSAGE_EDIT_HEAD_LEN
	    || text_len >= cap - FZN_MESSAGE_EDIT_HEAD_LEN)
		return 0;
	at = put_head(FZN_MESSAGE_EDIT_SCHEME, sizeof(FZN_MESSAGE_EDIT_SCHEME) - 1u, id, out);
	out[at++] = ' ';
	memcpy(out + at, text, text_len);
	at += text_len;
	out[at] = '\0';
	return at;
}

int fzn_message_edit_parse(const char *text, size_t len, uint8_t id[FZN_MESSAGE_ID_LEN], size_t *at)
{
	uint8_t got[FZN_MESSAGE_ID_LEN];

	if (!id || !at || !head(text, len, FZN_MESSAGE_EDIT_SCHEME, sizeof(FZN_MESSAGE_EDIT_SCHEME) - 1u, got)
	    || len <= FZN_MESSAGE_EDIT_HEAD_LEN || text[FZN_MESSAGE_EDIT_HEAD_LEN - 1u] != ' ')
		return 0;
	memcpy(id, got, sizeof(got));
	*at = FZN_MESSAGE_EDIT_HEAD_LEN;
	return 1;
}

/* A decimal without a leading zero, to at most `most`: how many digits, or 0. */
static size_t number(const char *text, size_t len, uint64_t most, uint64_t *out)
{
	uint64_t v = 0;
	size_t i;

	for (i = 0; i < len && text[i] >= '0' && text[i] <= '9'; i++) {
		const unsigned d = (unsigned)(text[i] - '0');

		if ((i == 1u && text[0] == '0') || v > (most - d) / 10u)
			return 0;
		v = v * 10u + d;
	}
	*out = v;
	return i;
}

static int fade_seconds_ok(uint64_t s)
{
	return s <= FZN_MESSAGE_FADE_MAX_S;
}

size_t fzn_message_fade_write(uint32_t seconds, char *out, size_t cap)
{
	int n;

	if (!out || !fade_seconds_ok(seconds))
		return 0;
	n = snprintf(out, cap, FZN_MESSAGE_FADE_SCHEME "%lu", (unsigned long)seconds);
	return n > 0 && (size_t)n < cap ? (size_t)n : 0u;
}

int fzn_message_fade_parse(const char *text, size_t len, uint32_t *seconds)
{
	const size_t head_len = sizeof(FZN_MESSAGE_FADE_SCHEME) - 1u;
	uint64_t v = 0;

	if (!text || !seconds || len <= head_len || memcmp(text, FZN_MESSAGE_FADE_SCHEME, head_len) != 0
	    || number(text + head_len, len - head_len, FZN_MESSAGE_FADE_MAX_S, &v) != len - head_len || !fade_seconds_ok(v))
		return 0;
	*seconds = (uint32_t)v;
	return 1;
}

size_t fzn_message_terms_write(const fzn_message_term_t *t, size_t n, char *out, size_t cap)
{
	size_t at = 0, i;

	if (!t || !n || n > FZN_MESSAGE_TERMS_MAX || !out)
		return 0;
	for (i = 0; i < n; i++) {
		const int k = snprintf(out + at, cap - at, "%s%lu@%llu", i ? " " : "", (unsigned long)t[i].seconds,
		                       (unsigned long long)t[i].since);

		if (k <= 0 || (size_t)k >= cap - at)
			return 0;
		at += (size_t)k;
	}
	return at;
}

int fzn_message_terms_read(const char *text, size_t len, fzn_message_term_t t[FZN_MESSAGE_TERMS_MAX], size_t *n)
{
	size_t at = 0, k;

	if (!text || !t || !n)
		return 0;
	*n = 0;
	while (at < len) {
		uint64_t seconds = 0, since = 0;

		if (*n == FZN_MESSAGE_TERMS_MAX || (*n && text[at++] != ' ')
		    || !(k = number(text + at, len - at, UINT32_MAX, &seconds)) || (at += k) >= len || text[at++] != '@'
		    || !(k = number(text + at, len - at, UINT64_MAX, &since)) || seconds > FZN_MESSAGE_FADE_MAX_S
		    || (*n && since <= t[*n - 1u].since))
			return 0;
		at += k;
		t[*n].since = since;
		t[(*n)++].seconds = (uint32_t)seconds;
	}
	return *n > 0u;
}

void fzn_message_terms_say(fzn_message_term_t t[FZN_MESSAGE_TERMS_MAX], size_t *n, uint32_t seconds, uint64_t now)
{
	if (*n && t[*n - 1u].seconds == seconds)
		return;
	/* SAID TWICE AT ONCE: the later stands. */
	if (*n && now <= t[*n - 1u].since)
		now = t[*n - 1u].since + 1u;
	/* THE OLDEST LET GO where every line under it has gone already, those that were
	 * FZN_MESSAGE_TERMS_LATE_MS on their way too -- under no term, such a line would
	 * stay -- or it said that lines stay, which is what is said of a line under none. */
	while (*n) {
		const uint64_t ends = *n > 1u ? t[1].since : now;

		if (t[0].seconds && ends + 1000ull * t[0].seconds + FZN_MESSAGE_TERMS_LATE_MS > now)
			break;
		memmove(t, t + 1, (*n - 1u) * sizeof(*t));
		(*n)--;
	}
	if (*n == FZN_MESSAGE_TERMS_MAX) {
		if (!t[0].seconds || !t[1].seconds)
			t[1].seconds = 0u;
		else if (t[0].seconds > t[1].seconds)
			t[1].seconds = t[0].seconds;
		t[1].since = t[0].since;
		memmove(t, t + 1, (*n - 1u) * sizeof(*t));
		(*n)--;
	}
	if (!*n && !seconds)
		return;
	t[*n].since = now;
	t[(*n)++].seconds = seconds;
}

/* ONE LINE OF A POLL, its question or an option: some words, with no control byte, and no
 * space at either end, which nobody would see. */
static int poll_line_ok(const char *t, size_t n, size_t max)
{
	size_t i;

	if (!t || !n || n > max || t[0] == ' ' || t[n - 1u] == ' ')
		return 0;
	for (i = 0; i < n; i++)
		if ((unsigned char)t[i] < 0x20u || (unsigned char)t[i] == 0x7fu)
			return 0;
	return 1;
}

static int poll_ok(const fzn_message_poll_t *p)
{
	size_t i, k;

	if (!poll_line_ok(p->question, p->question_len, FZN_MESSAGE_TEXT_MAX) || p->options < 2u
	    || p->options > FZN_MESSAGE_POLL_OPTIONS_MAX)
		return 0;
	for (i = 0; i < p->options; i++) {
		if (!poll_line_ok(p->option[i], p->option_len[i], FZN_MESSAGE_POLL_OPTION_MAX))
			return 0;
		for (k = 0; k < i; k++)
			if (p->option_len[k] == p->option_len[i] && memcmp(p->option[k], p->option[i], p->option_len[i]) == 0)
				return 0;
	}
	return 1;
}

/* THE SCHEME AND HOW MANY MAY BE CHOSEN, each as long as the other. */
static const char POLL_ONE[] = FZN_MESSAGE_POLL_SCHEME "one ";
static const char POLL_ANY[] = FZN_MESSAGE_POLL_SCHEME "any ";
#define POLL_HEAD_LEN (sizeof(POLL_ONE) - 1u)

size_t fzn_message_poll_write(const fzn_message_poll_t *poll, char *out, size_t cap)
{
	size_t at, i, need = POLL_HEAD_LEN;

	if (!poll || !out || !poll_ok(poll))
		return 0;
	need += poll->question_len;
	for (i = 0; i < poll->options; i++)
		need += 1u + poll->option_len[i];
	if (need > FZN_MESSAGE_TEXT_MAX || need >= cap)
		return 0;
	memcpy(out, poll->any ? POLL_ANY : POLL_ONE, POLL_HEAD_LEN);
	at = POLL_HEAD_LEN;
	memcpy(out + at, poll->question, poll->question_len);
	at += poll->question_len;
	for (i = 0; i < poll->options; i++) {
		out[at++] = '\n';
		memcpy(out + at, poll->option[i], poll->option_len[i]);
		at += poll->option_len[i];
	}
	out[at] = '\0';
	return at;
}

int fzn_message_poll_parse(const char *text, size_t len, fzn_message_poll_t *poll)
{
	fzn_message_poll_t p;
	size_t at = POLL_HEAD_LEN, line = 0;

	if (!text || !poll || len <= POLL_HEAD_LEN)
		return 0;
	memset(&p, 0, sizeof(p));
	p.any = memcmp(text, POLL_ANY, POLL_HEAD_LEN) == 0;
	if (!p.any && memcmp(text, POLL_ONE, POLL_HEAD_LEN) != 0)
		return 0;
	for (;; line++) {
		const char *end = memchr(text + at, '\n', len - at);
		const size_t n = end ? (size_t)(end - text) - at : len - at;

		if (!line) {
			p.question = text + at;
			p.question_len = n;
		} else if (line > FZN_MESSAGE_POLL_OPTIONS_MAX) {
			return 0;
		} else {
			p.option[line - 1u] = text + at;
			p.option_len[line - 1u] = n;
			p.options = line;
		}
		if (!end)
			break;
		at += n + 1u;
	}
	if (!poll_ok(&p))
		return 0;
	*poll = p;
	return 1;
}

size_t fzn_message_vote_write(const uint8_t id[FZN_MESSAGE_ID_LEN], uint32_t choices, char *out, size_t cap)
{
	char list[3u * FZN_MESSAGE_POLL_OPTIONS_MAX + 1u];
	size_t at, n = 0;
	unsigned i;

	if (!id || !out || choices >> FZN_MESSAGE_POLL_OPTIONS_MAX)
		return 0;
	for (i = 0; i < FZN_MESSAGE_POLL_OPTIONS_MAX; i++)
		if (choices >> i & 1u)
			n += (size_t)snprintf(list + n, sizeof(list) - n, "%c%u", n ? ',' : ' ', i + 1u);
	if (sizeof(FZN_MESSAGE_VOTE_SCHEME) - 1u + 2u * FZN_MESSAGE_ID_LEN + n >= cap)
		return 0;
	at = put_head(FZN_MESSAGE_VOTE_SCHEME, sizeof(FZN_MESSAGE_VOTE_SCHEME) - 1u, id, out);
	memcpy(out + at, list, n);
	out[at + n] = '\0';
	return at + n;
}

int fzn_message_vote_parse(const char *text, size_t len, uint8_t id[FZN_MESSAGE_ID_LEN], uint32_t *choices)
{
	uint8_t got[FZN_MESSAGE_ID_LEN];
	size_t at = sizeof(FZN_MESSAGE_VOTE_SCHEME) - 1u + 2u * FZN_MESSAGE_ID_LEN;
	unsigned last = 0;
	uint32_t said = 0;

	if (!id || !choices || !head(text, len, FZN_MESSAGE_VOTE_SCHEME, sizeof(FZN_MESSAGE_VOTE_SCHEME) - 1u, got))
		return 0;
	while (at < len) {
		unsigned v = 0, digits = 0;

		/* A SPACE BEFORE THE FIRST, a comma before each other. */
		if (text[at++] != (said ? ',' : ' '))
			return 0;
		for (; at < len && text[at] >= '0' && text[at] <= '9' && digits < 2u; at++, digits++) {
			if (!digits && text[at] == '0')
				return 0;
			v = v * 10u + (unsigned)(text[at] - '0');
		}
		if (!digits || v <= last || v > FZN_MESSAGE_POLL_OPTIONS_MAX)
			return 0;
		said |= 1u << (v - 1u);
		last = v;
	}
	memcpy(id, got, sizeof(got));
	*choices = said;
	return 1;
}

int fzn_message_vote_fits(const fzn_message_poll_t *poll, uint32_t choices)
{
	return poll && choices && !(choices >> poll->options) && (poll->any || !(choices & (choices - 1u)));
}

size_t fzn_message_poll_end_write(const uint8_t id[FZN_MESSAGE_ID_LEN], char *out, size_t cap)
{
	const size_t scheme_len = sizeof(FZN_MESSAGE_POLL_END_SCHEME) - 1u;
	size_t at;

	if (!id || !out || cap <= scheme_len + 2u * FZN_MESSAGE_ID_LEN)
		return 0;
	at = put_head(FZN_MESSAGE_POLL_END_SCHEME, scheme_len, id, out);
	out[at] = '\0';
	return at;
}

int fzn_message_poll_end_parse(const char *text, size_t len, uint8_t id[FZN_MESSAGE_ID_LEN])
{
	const size_t scheme_len = sizeof(FZN_MESSAGE_POLL_END_SCHEME) - 1u;
	uint8_t got[FZN_MESSAGE_ID_LEN];

	if (!id || len != scheme_len + 2u * FZN_MESSAGE_ID_LEN || !head(text, len, FZN_MESSAGE_POLL_END_SCHEME, scheme_len, got))
		return 0;
	memcpy(id, got, sizeof(got));
	return 1;
}

size_t fzn_message_pin_write(const uint8_t *id, char *out, size_t cap)
{
	const size_t scheme_len = sizeof(FZN_MESSAGE_PIN_SCHEME) - 1u;
	size_t at;

	if (!out || cap < scheme_len + 2u * FZN_MESSAGE_ID_LEN + 1u)
		return 0;
	if (!id)
		return (size_t)snprintf(out, cap, FZN_MESSAGE_PIN_SCHEME "none");
	at = put_head(FZN_MESSAGE_PIN_SCHEME, scheme_len, id, out);
	out[at] = '\0';
	return at;
}

int fzn_message_pin_parse(const char *text, size_t len, uint8_t id[FZN_MESSAGE_ID_LEN])
{
	const size_t scheme_len = sizeof(FZN_MESSAGE_PIN_SCHEME) - 1u;
	static const char none[] = FZN_MESSAGE_PIN_SCHEME "none";
	uint8_t got[FZN_MESSAGE_ID_LEN];

	if (!text || !id)
		return 0;
	if (len == sizeof(none) - 1u && memcmp(text, none, len) == 0)
		return 2;
	if (len != scheme_len + 2u * FZN_MESSAGE_ID_LEN || !head(text, len, FZN_MESSAGE_PIN_SCHEME, scheme_len, got))
		return 0;
	memcpy(id, got, sizeof(got));
	return 1;
}

/* A NAME AS A PERSON WOULD READ IT: one line, no control byte, no space at either end. */
static int person_name_ok(const char *name, size_t len)
{
	size_t i;

	if (!name || !len || len > FZN_MESSAGE_PERSON_NAME_MAX || name[0] == ' ' || name[len - 1u] == ' ')
		return 0;
	for (i = 0; i < len; i++)
		if ((unsigned char)name[i] < 0x20u || name[i] == 0x7f)
			return 0;
	return 1;
}

#define PERSON_HEAD_LEN (sizeof(FZN_MESSAGE_PERSON_SCHEME) - 1u + 64u + 1u)

size_t fzn_message_person_write(const uint8_t root[32], const char *name, size_t name_len, char *out, size_t cap)
{
	size_t i, at = sizeof(FZN_MESSAGE_PERSON_SCHEME) - 1u;

	if (!root || !out || !person_name_ok(name, name_len) || cap < PERSON_HEAD_LEN + name_len + 1u)
		return 0;
	memcpy(out, FZN_MESSAGE_PERSON_SCHEME, at);
	for (i = 0; i < 32u; i++, at += 2u)
		fzn_hex_byte(root[i], out + at);
	out[at++] = ' ';
	memcpy(out + at, name, name_len);
	out[at + name_len] = '\0';
	return at + name_len;
}

int fzn_message_person_parse(const char *text, size_t len, uint8_t root[32], const char **name, size_t *name_len)
{
	const size_t scheme_len = sizeof(FZN_MESSAGE_PERSON_SCHEME) - 1u;
	uint8_t first[FZN_MESSAGE_ID_LEN], rest[FZN_MESSAGE_ID_LEN];

	if (!text || !root || !name || !name_len || len <= PERSON_HEAD_LEN || text[PERSON_HEAD_LEN - 1u] != ' '
	    /* A KEY IS TWO IDS LONG. */
	    || !head(text, len, FZN_MESSAGE_PERSON_SCHEME, scheme_len, first)
	    || !head(text + scheme_len + 2u * sizeof(first), 2u * sizeof(rest), "", 0u, rest)
	    || !person_name_ok(text + PERSON_HEAD_LEN, len - PERSON_HEAD_LEN))
		return 0;
	memcpy(root, first, sizeof(first));
	memcpy(root + sizeof(first), rest, sizeof(rest));
	*name = text + PERSON_HEAD_LEN;
	*name_len = len - PERSON_HEAD_LEN;
	return 1;
}

int fzn_message_stands(const char *text, size_t len)
{
	uint8_t root[32];
	fzn_message_poll_t poll;
	const char *name;
	size_t n;

	return fzn_message_poll_parse(text, len, &poll) || fzn_message_person_parse(text, len, root, &name, &n);
}

int fzn_message_folded(const char *text, size_t len)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	uint32_t choices;
	size_t at, n;

	return fzn_message_reaction_parse(text, len, id, &at, &n) || fzn_message_edit_parse(text, len, id, &at)
	       || fzn_message_vote_parse(text, len, id, &choices) || fzn_message_poll_end_parse(text, len, id);
}

void fzn_message_poll_tally(const fzn_message_poll_t *poll, fzn_message_poll_said_t *said, size_t n,
                            fzn_message_poll_count_t *count)
{
	size_t i, k;

	memset(count, 0, sizeof(*count));
	/* EACH PERSON'S NEWEST, kept in the place of their number, which is below `n` as
	 * everybody numbered has said something. */
	for (i = 0; i < n; i++) {
		said[i].stands = 0;
		said[i].newest = n;
	}
	for (i = 0; i < n && !count->ended; i++) {
		if (said[i].end)
			count->ended = said[i].asker != 0;
		else if (said[i].who < n && (!said[i].choices || fzn_message_vote_fits(poll, said[i].choices)))
			said[said[i].who].newest = i;
	}
	for (i = 0; i < n; i++) {
		const size_t at = said[i].newest;

		if (at == n || !said[at].choices)
			continue;
		said[at].stands = 1;
		count->people++;
		for (k = 0; k < poll->options; k++)
			count->votes[k] += said[at].choices >> k & 1u;
	}
}

/* Where the id begins in a line about another, or 0. */
static size_t about_at(const char *text, size_t len, uint8_t id[FZN_MESSAGE_ID_LEN])
{
	size_t at, n;
	uint32_t choices;

	return fzn_message_reply_parse(text, len, id, &at)         ? sizeof(FZN_MESSAGE_REPLY_SCHEME) - 1u
	       : fzn_message_reaction_parse(text, len, id, &at, &n) ? sizeof(FZN_MESSAGE_REACTION_SCHEME) - 1u
	       : fzn_message_unsend_parse(text, len, id)            ? sizeof(FZN_MESSAGE_UNSEND_SCHEME) - 1u
	       : fzn_message_edit_parse(text, len, id, &at)         ? sizeof(FZN_MESSAGE_EDIT_SCHEME) - 1u
	       : fzn_message_vote_parse(text, len, id, &choices)    ? sizeof(FZN_MESSAGE_VOTE_SCHEME) - 1u
	       : fzn_message_poll_end_parse(text, len, id)          ? sizeof(FZN_MESSAGE_POLL_END_SCHEME) - 1u
	       : fzn_message_pin_parse(text, len, id) == 1          ? sizeof(FZN_MESSAGE_PIN_SCHEME) - 1u
	                                                            : 0u;
}

int fzn_message_about(const char *text, size_t len, uint8_t id[FZN_MESSAGE_ID_LEN])
{
	return id && about_at(text, len, id) != 0u;
}

int fzn_message_about_set(char *text, size_t len, const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	uint8_t was[FZN_MESSAGE_ID_LEN];
	size_t at, i;

	if (!id || !(at = about_at(text, len, was)))
		return 0;
	for (i = 0; i < FZN_MESSAGE_ID_LEN; i++)
		fzn_hex_byte(id[i], text + at + 2u * i);
	return 1;
}
