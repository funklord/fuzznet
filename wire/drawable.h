/*
 * WORDS A TERMINAL MAY BE HANDED: well-formed UTF-8, no overlong form or
 * surrogate, and no control character -- C0, DEL, or C1 (U+0080..U+009F,
 * which xterm acts on as ESC sequences). What another party sends and a
 * client may print -- a sticker reference's description, a file's name --
 * is held to it, so no sender can retitle a reader's terminal or set its
 * clipboard (fuzzypickles' finding, inbox 20261213T1434Z; sec 1822).
 *
 * Header-only and inline, as hex/hex.h is: one rule, read by every module
 * that needs it, without a link dependency.
 */
#ifndef FZN_WIRE_DRAWABLE_H
#define FZN_WIRE_DRAWABLE_H

#include <stddef.h>

/* 1 when `t`, `n` bytes, is drawable; 0 otherwise. Empty is drawable. */
static inline int fzn_text_drawable(const unsigned char *t, size_t n)
{
	size_t i = 0;

	while (i < n) {
		unsigned c = t[i], cp, need, k;

		if (c < 0x80u) {
			if (c < 0x20u || c == 0x7fu)
				return 0;
			i++;
			continue;
		}
		if (c >= 0xc2u && c <= 0xdfu)
			need = 1u, cp = c & 0x1fu;
		else if (c >= 0xe0u && c <= 0xefu)
			need = 2u, cp = c & 0x0fu;
		else if (c >= 0xf0u && c <= 0xf4u)
			need = 3u, cp = c & 0x07u;
		else
			return 0;
		/* ITS CONTINUATION BYTES, all of them inside the text. */
		if (n - i <= need)
			return 0;
		for (k = 1u; k <= need; k++) {
			if ((t[i + k] & 0xc0u) != 0x80u)
				return 0;
			cp = (cp << 6) | (t[i + k] & 0x3fu);
		}
		if ((need == 2u && cp < 0x800u) || (need == 3u && (cp < 0x10000u || cp > 0x10ffffu))
		    || (cp >= 0xd800u && cp <= 0xdfffu) || (cp >= 0x80u && cp <= 0x9fu))
			return 0;
		i += 1u + need;
	}
	return 1;
}

#endif /* FZN_WIRE_DRAWABLE_H */
