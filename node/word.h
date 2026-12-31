/* The words of a request's text, one after another: one reader for every module that
 * parses what a client typed. Each had a copy of its own, and a fault mended in one stayed
 * in the others.
 *
 * NOT FOR A FORM THAT COUNTS ITS SPACES: node/rule.c, node/drafts.c, node/tasks.c and
 * local/estate.c read exactly one between two words, so that nothing but the words they
 * wrote reads back, and node/client.c takes comments and line ends too. */
#ifndef FZN_NODE_WORD_H
#define FZN_NODE_WORD_H

#include <stddef.h>
#include <stdint.h>

/* THE NEXT WORD of `*left` bytes at `*at`, spaces before it passed over: 1, and `*at` just
 * past it, at the space that ends it or at the end. 0 where none is left, with `*w` NULL and
 * `*w_len` 0, so a caller that takes a word or none need set neither first. */
static inline int fzn_next_word(const uint8_t **at, size_t *left, const uint8_t **w, size_t *w_len)
{
	size_t i = 0;

	*w = NULL;
	*w_len = 0;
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

/* THE SAME, AND THE ONE SPACE AFTER IT, where what follows is text to be kept as it stands,
 * its own leading spaces with it. */
static inline int fzn_next_word_before_text(const uint8_t **at, size_t *left, const uint8_t **w, size_t *w_len)
{
	if (!fzn_next_word(at, left, w, w_len))
		return 0;
	if (*left) {
		(*at)++;
		(*left)--;
	}
	return 1;
}

#endif
