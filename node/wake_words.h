/*
 * node/wake_words.h -- `host/wake` read, in the words wake.h gives: apart from the sending, so that
 * the settings' own check reads it too, in programs that wake nothing (sec 2198).
 *
 * Header-only.
 */
#ifndef FZN_NODE_WAKE_WORDS_H
#define FZN_NODE_WAKE_WORDS_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define FZN_WAKE_KEY "host/wake"
#define FZN_WAKE_PORT 9u
#define FZN_WAKE_OBJECT_MAX 32u

typedef enum fzn_wake_kind { FZN_WAKE_NONE = 0, FZN_WAKE_LAN = 1, FZN_WAKE_OBJECT = 2 } fzn_wake_kind_t;

typedef struct fzn_wake {
	fzn_wake_kind_t kind;
	uint8_t mac[6];
	uint8_t address[4]; /* 255.255.255.255 unless named */
	uint16_t port;
	char object[FZN_WAKE_OBJECT_MAX + 1u];
	size_t object_len;
} fzn_wake_t;

static inline int fzn_wake_word(const uint8_t **at, size_t *left, const uint8_t **w, size_t *w_len)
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

static inline int fzn_wake_digit(uint8_t c)
{
	return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

static inline int fzn_wake_mac(const uint8_t *w, size_t n, uint8_t mac[6])
{
	size_t i;

	if (n != 17u)
		return 0;
	for (i = 0; i < 6u; i++) {
		int hi = fzn_wake_digit(w[3u * i]), lo = fzn_wake_digit(w[3u * i + 1u]);

		if (hi < 0 || lo < 0 || (i < 5u && w[3u * i + 2u] != ':' && w[3u * i + 2u] != '-'))
			return 0;
		mac[i] = (uint8_t)((hi << 4) | lo);
	}
	return 1;
}

/* A.B.C.D[:PORT] */
static inline int fzn_wake_address(const uint8_t *w, size_t n, uint8_t address[4], uint16_t *port)
{
	size_t i = 0, part = 0;
	unsigned v = 0;
	int digits = 0;

	for (; i <= n; i++) {
		if (i == n || w[i] == '.' || w[i] == ':') {
			if (!digits || v > 255u || part > 3u)
				return 0;
			address[part++] = (uint8_t)v;
			v = 0;
			digits = 0;
			if (i < n && w[i] == ':')
				break;
			if (i < n && w[i] == '.' && part == 4u)
				return 0;
			continue;
		}
		if (w[i] < '0' || w[i] > '9' || digits > 3)
			return 0;
		v = v * 10u + (unsigned)(w[i] - '0');
		digits++;
	}
	if (part != 4u)
		return 0;
	if (i < n) {
		unsigned p = 0;

		if (i + 1u >= n || n - i - 1u > 5u)
			return 0;
		for (i++; i < n; i++) {
			if (w[i] < '0' || w[i] > '9')
				return 0;
			p = p * 10u + (unsigned)(w[i] - '0');
		}
		if (!p || p > 65535u)
			return 0;
		*port = (uint16_t)p;
	}
	return 1;
}

/* A SETTING'S VALUE read: 1, or 0 for one out of shape. */
static inline int fzn_wake_parse(const uint8_t *value, size_t len, fzn_wake_t *out)
{
	const uint8_t *w;
	size_t w_len, i;

	if (!value || !out)
		return 0;
	memset(out, 0, sizeof(*out));
	if (!fzn_wake_word(&value, &len, &w, &w_len))
		return 0;
	if (w_len == 3u && memcmp(w, "lan", 3u) == 0) {
		if (!fzn_wake_word(&value, &len, &w, &w_len) || !fzn_wake_mac(w, w_len, out->mac))
			return 0;
		memset(out->address, 255, sizeof(out->address));
		out->port = FZN_WAKE_PORT;
		if (fzn_wake_word(&value, &len, &w, &w_len)
		    && (!fzn_wake_address(w, w_len, out->address, &out->port) || fzn_wake_word(&value, &len, &w, &w_len)))
			return 0;
		out->kind = FZN_WAKE_LAN;
		return 1;
	}
	if (w_len == 6u && memcmp(w, "object", 6u) == 0) {
		if (!fzn_wake_word(&value, &len, &w, &w_len) || !w_len || w_len > FZN_WAKE_OBJECT_MAX)
			return 0;
		for (i = 0; i < w_len; i++)
			if (!((w[i] >= 'a' && w[i] <= 'z') || (w[i] >= '0' && w[i] <= '9') || w[i] == '_'))
				return 0;
		memcpy(out->object, w, w_len);
		out->object[w_len] = '\0';
		out->object_len = w_len;
		if (fzn_wake_word(&value, &len, &w, &w_len))
			return 0;
		out->kind = FZN_WAKE_OBJECT;
		return 1;
	}
	return 0;
}

#endif /* FZN_NODE_WAKE_WORDS_H */
