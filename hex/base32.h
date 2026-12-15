/*
 * RFC 4648 BASE32, upper case with no padding: what a code a person scans or
 * types is written in, since a QR code takes these letters in its denser mode.
 * INLINE, as hex.h's digits are, so a reader gains no object to link.
 */
#ifndef FZN_HEX_BASE32_H
#define FZN_HEX_BASE32_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define FZN_BASE32_LEN(n) (((size_t)(n) * 8u + 4u) / 5u)

/* `n` bytes into `out`, FZN_BASE32_LEN(`n`) and a NUL: that length. */
static inline size_t fzn_base32_encode(const uint8_t *in, size_t n, char *out)
{
	static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
	uint32_t bits = 0;
	unsigned held = 0;
	size_t i, at = 0;

	for (i = 0; i < n; i++) {
		bits = (bits << 8) | in[i];
		held += 8u;
		while (held >= 5u) {
			held -= 5u;
			out[at++] = digits[(bits >> held) & 31u];
		}
	}
	if (held)
		out[at++] = digits[(bits << (5u - held)) & 31u];
	out[at] = '\0';
	return at;
}

/* BACK AGAIN into `out` of `cap`, `*n` bytes: 1, or 0 for a letter that is
 * none, more than `cap`, or a spelling this does not write -- what is left
 * over is padding, under a byte and nought, so each value has one. */
static inline int fzn_base32_decode(const char *text, size_t len, uint8_t *out, size_t cap, size_t *n)
{
	uint32_t bits = 0;
	unsigned held = 0;
	size_t i;

	*n = 0;
	for (i = 0; i < len; i++) {
		const char c = text[i];

		if (c >= 'A' && c <= 'Z')
			bits = (bits << 5) | (uint32_t)(c - 'A');
		else if (c >= '2' && c <= '7')
			bits = (bits << 5) | (uint32_t)(c - '2' + 26);
		else
			return 0;
		held += 5u;
		if (held >= 8u) {
			held -= 8u;
			if (*n == cap)
				return 0;
			out[(*n)++] = (uint8_t)(bits >> held);
		}
	}
	return held < 5u && (bits & ((1u << held) - 1u)) == 0u;
}

#endif /* FZN_HEX_BASE32_H */
