/* client.c -- a client's list: see client.h. project.md sec 1928. */
#include "client.h"

#include <stdio.h>
#include <string.h>

static int space(char c)
{
	return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

/* THE NEXT WORD from `*at`, `*left` bytes, past spaces and comments: 1 with it in `*w`. */
static int word(const char **at, size_t *left, const char **w, size_t *w_len)
{
	for (;;) {
		while (*left && space(**at)) {
			(*at)++;
			(*left)--;
		}
		if (!*left)
			return 0;
		if (**at != '#')
			break;
		while (*left && **at != '\n') {
			(*at)++;
			(*left)--;
		}
	}
	*w = *at;
	while (*left && !space(**at) && **at != '#') {
		(*at)++;
		(*left)--;
	}
	*w_len = (size_t)(*at - *w);
	return 1;
}

static int lowercase_name(const char *s, size_t len, size_t most, int dash)
{
	size_t i;

	if (!len || len > most)
		return 0;
	for (i = 0; i < len; i++)
		if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= '0' && s[i] <= '9') || (dash && s[i] == '-' && i && i + 1u < len)))
			return 0;
	return 1;
}

static const char *const LEVELS[] = { "nothing", "look", "use", "manage" };

const char *fzn_client_list_read(const char *text, size_t len, fzn_client_list_t *out)
{
	const char *w;
	size_t w_len, i;

	if (!text || !out)
		return "no list";
	memset(out, 0, sizeof(*out));
	if (!word(&text, &len, &w, &w_len))
		return "the list is empty: it begins with the app's name";
	if (!lowercase_name(w, w_len, FZN_CLIENT_NAME_MAX, 1))
		return "the app's name is small letters, digits and dashes, at most 32";
	memcpy(out->name, w, w_len);
	while (word(&text, &len, &w, &w_len)) {
		const char *colon = memchr(w, ':', w_len);
		const size_t name_len = colon ? (size_t)(colon - w) : w_len;
		struct fzn_client_call *c;
		fzn_rule_level_t level = FZN_RULE_USE;

		if (out->count == FZN_CLIENT_CALLS_MAX)
			return "a list names at most 16 procedures";
		if (!lowercase_name(w, name_len, FZN_RRPC_NAME_MAX, 0))
			return "a procedure's name is small letters and digits, at most 32";
		if (colon) {
			const size_t level_len = w_len - name_len - 1u;

			for (level = FZN_RULE_LOOK; level <= FZN_RULE_MANAGE; level++)
				if (strlen(LEVELS[level]) == level_len && memcmp(colon + 1, LEVELS[level], level_len) == 0)
					break;
			if (level > FZN_RULE_MANAGE)
				return "a level is look, use or manage";
		}
		for (i = 0; i < out->count; i++)
			if (strlen(out->calls[i].name) == name_len && memcmp(out->calls[i].name, w, name_len) == 0)
				return "a procedure is named twice";
		c = &out->calls[out->count++];
		memcpy(c->name, w, name_len);
		c->level = level;
	}
	return NULL;
}

size_t fzn_client_list_write(const fzn_client_list_t *list, char *out, size_t cap)
{
	size_t at, i;
	int n;

	if (!list || !out || !cap || list->count > FZN_CLIENT_CALLS_MAX)
		return 0;
	n = snprintf(out, cap, "%s", list->name);
	if (n < 0 || (size_t)n >= cap)
		return 0;
	at = (size_t)n;
	for (i = 0; i < list->count; i++) {
		if (list->calls[i].level < FZN_RULE_LOOK || list->calls[i].level > FZN_RULE_MANAGE)
			return 0;
		n = snprintf(out + at, cap - at, " %s:%s", list->calls[i].name, LEVELS[list->calls[i].level]);
		if (n < 0 || (size_t)n >= cap - at)
			return 0;
		at += (size_t)n;
	}
	return at;
}

fzn_rule_level_t fzn_client_list_allows(const fzn_client_list_t *list, const uint8_t *name, size_t len)
{
	size_t i;

	if (!list || !name)
		return FZN_RULE_NOTHING;
	for (i = 0; i < list->count && i < FZN_CLIENT_CALLS_MAX; i++)
		if (strlen(list->calls[i].name) == len && memcmp(list->calls[i].name, name, len) == 0)
			return list->calls[i].level;
	return FZN_RULE_NOTHING;
}
