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
#include <stdint.h>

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

/*
 * WHAT A NAME SHOWN BESIDE AN ACTION MAY NOT HOLD, sec 2071: what turns the
 * direction of writing -- the marks (U+200E/F, U+061C), embeddings and
 * overrides (U+202A..E) and isolates (U+2066..9) -- and everything else
 * that draws nothing: Unicode's format characters (Cf) as contact names
 * refuse them (contact.c, sec 2037), the line and paragraph separators and
 * the two Hangul fillers. A file sent as "10 report<U+202E>fdp.xbap" is
 * drawn as about "10 reportpabx.pdf", beside Open (fuzzypickles,
 * 20261225T1436Z). The zero-width joiner between two pictures and a
 * flag's tags after the black flag are how emoji are written, and pass.
 */
static inline int fzn_cp_unseen(uint32_t c)
{
	return c == 0xadu || (c >= 0x600u && c <= 0x605u) || c == 0x61cu || c == 0x6ddu || c == 0x70fu
	       || (c >= 0x890u && c <= 0x891u) || c == 0x8e2u || c == 0x180eu || (c >= 0x200bu && c <= 0x200fu)
	       || c == 0x2028u || c == 0x2029u || (c >= 0x202au && c <= 0x202eu) || (c >= 0x2060u && c <= 0x2064u)
	       || (c >= 0x2066u && c <= 0x206fu) || c == 0x3164u || c == 0xfeffu || c == 0xffa0u
	       || (c >= 0xfff9u && c <= 0xfffbu) || c == 0x110bdu || c == 0x110cdu || (c >= 0x13430u && c <= 0x1343fu)
	       || (c >= 0x1bca0u && c <= 0x1bca3u) || (c >= 0x1d173u && c <= 0x1d17au) || c == 0xe0001u
	       || (c >= 0xe0020u && c <= 0xe007fu);
}

/* A PICTURE AN EMOJI SEQUENCE JOINS, and the presentation selector. */
static inline int fzn_cp_pictograph(uint32_t c)
{
	return (c >= 0x1f000u && c <= 0x1faffu) || (c >= 0x2300u && c <= 0x23ffu) || (c >= 0x2600u && c <= 0x27bfu)
	       || (c >= 0x2b00u && c <= 0x2bffu) || c == 0xfe0fu;
}

/* THE CHARACTER AT `t[*i]`, of `n`, and `*i` past it; 0 past the end or on
 * a byte no well-formed text has there. */
static inline uint32_t fzn_text_next_cp(const unsigned char *t, size_t n, size_t *i)
{
	unsigned c, need, k;
	uint32_t cp;

	if (*i >= n)
		return 0u;
	c = t[*i];
	if (c < 0x80u) {
		(*i)++;
		return c;
	}
	need = c >= 0xf0u ? 3u : c >= 0xe0u ? 2u : 1u;
	cp = c & (0x3fu >> need);
	if (n - *i <= need) {
		*i = n;
		return 0u;
	}
	for (k = 1u; k <= need; k++)
		cp = (cp << 6) | (t[*i + k] & 0x3fu);
	*i += 1u + need;
	return cp;
}

/* 1 when `t`, `n` bytes of drawable text, holds a character
 * `fzn_cp_unseen` names, outside an emoji's joiner or flag tags. */
static inline int fzn_text_hides(const unsigned char *t, size_t n)
{
	size_t i = 0, ahead;
	uint32_t prev = 0u, c, next;

	while (i < n) {
		c = fzn_text_next_cp(t, n, &i);
		ahead = i;
		next = fzn_text_next_cp(t, n, &ahead);
		if (fzn_cp_unseen(c)) {
			int joined = 0;

			if (c == 0x200du)
				joined = fzn_cp_pictograph(prev) && fzn_cp_pictograph(next) && next != 0xfe0fu;
			else if (c >= 0xe0020u && c <= 0xe007eu)
				joined = (prev == 0x1f3f4u || (prev >= 0xe0020u && prev <= 0xe007eu))
				         && next >= 0xe0020u && next <= 0xe007fu;
			else if (c == 0xe007fu)
				joined = prev >= 0xe0020u && prev <= 0xe007eu;
			if (!joined)
				return 1;
		}
		prev = c;
	}
	return 0;
}

/* `t`, `n` bytes, WITHOUT WHAT HIDES, into `out` of `cap`: a sender's own
 * file named so is sent under its name without them, sec 2071 -- the
 * window and the command line alike (sec 2086, where `file-send` refused it
 * as "control characters" and the window sent it). The joiner inside an
 * emoji and a flag's tags stay where they join, and go too where what is
 * left would still hide. Its length; `n` where nothing hides, the bytes as
 * they were; (size_t)-1 where `cap` is shorter than `n`. Not NUL-ended. */
static inline size_t fzn_text_unhidden(const unsigned char *t, size_t n, unsigned char *out, size_t cap)
{
	size_t i, at, k = 0;
	int pass;
	uint32_t c;

	if (cap < n)
		return (size_t)-1;
	for (pass = 0; pass < 2; pass++) {
		for (i = 0, k = 0; i < n;) {
			at = i;
			c = fzn_text_next_cp(t, n, &i);
			if (i == at)
				break;
			if (fzn_cp_unseen(c) && !(pass == 0 && (c == 0x200du || (c >= 0xe0020u && c <= 0xe007fu))))
				continue;
			while (at < i)
				out[k++] = t[at++];
		}
		if (!fzn_text_hides(out, k))
			break;
	}
	return k;
}

#endif /* FZN_WIRE_DRAWABLE_H */
