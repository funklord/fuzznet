/*
 * WHERE A ROOT STANDS in an array of rows, project.md sec 2400: found in a step or two
 * however many there are, where looking through them cost the daemon a tenth of a second
 * at each question once ten thousand files waited.
 *
 * THE ROWS ARE THE CALLER'S, in an array of its own that it grows and moves as it likes:
 * each `each` bytes, beginning with its FZN_BLOB_HASH_LEN of root, no root in two, and
 * in no order. A row goes by the last one taking its place. The index is told of each
 * that comes and goes, and holds no row nor pointer to one.
 *
 * WITHOUT MEMORY it is no index: the rows are looked through, and the next that comes
 * tries again. Nothing is refused for it.
 */
#ifndef FZN_NODE_ROOT_INDEX_H
#define FZN_NODE_ROOT_INDEX_H

#include <stddef.h>
#include <stdint.h>

/* All zeros is an index of nothing. */
typedef struct {
	uint32_t *places; /* a row's number and one, 0 for none */
	size_t room;      /* a power of two, or 0 */
	uint64_t seed;    /* where a root falls is not for who chose it to say */
} fzn_root_index_t;

/* `root`'S ROW among the `n`, or SIZE_MAX. */
size_t fzn_root_index_find(const fzn_root_index_t *x, const void *rows, size_t each, size_t n, const uint8_t *root);
/* THE LAST OF THE `n` ROWS has come. */
void fzn_root_index_added(fzn_root_index_t *x, const void *rows, size_t each, size_t n);
/* ROW `at` OF THE `n` IS TO GO, and the last to take its place: told before it does. */
void fzn_root_index_removed(fzn_root_index_t *x, const void *rows, size_t each, size_t n, size_t at);
/* THE ROWS ARE OTHERS than it was told of: made anew. */
void fzn_root_index_made(fzn_root_index_t *x, const void *rows, size_t each, size_t n);
void fzn_root_index_free(fzn_root_index_t *x);

#endif /* FZN_NODE_ROOT_INDEX_H */
