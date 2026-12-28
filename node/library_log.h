/*
 * WHICH FILES OF THE LIBRARY CHANGED, and since when: project.md sec 2206.
 *
 * A view of 20,000 files asked for every row each two seconds and made
 * each again, to find that nothing had moved. So the node keeps the roots
 * whose rows may have changed, in order and numbered, and whoever read the
 * library up to one number is told what came after it.
 *
 * WHAT CHANGES A ROW is a claim taken into the catalogue
 * (`fzn_library_log_note`, its root), a file come whole here or gone
 * (`fzn_library_log_held`, against what was held at the last asking) and
 * one on its way that has got further, or is no longer (`_arriving`).
 *
 * AS MANY AS FZN_LIBRARY_LOG_MAX are kept, one file's claims in a row
 * counting once: a reader further behind than that, or of another run of
 * the node (`epoch`), reads the whole again. Nothing is allocated before
 * the first note.
 */
#ifndef FZN_NODE_LIBRARY_LOG_H
#define FZN_NODE_LIBRARY_LOG_H

#include <stddef.h>
#include <stdint.h>

#define FZN_LIBRARY_LOG_MAX 8192u

typedef struct fzn_library_arriving {
	uint8_t root[32];
	uint16_t permille;
} fzn_library_arriving_t;

typedef struct fzn_library_log {
	uint8_t (*roots)[32]; /* the note numbered N at N % FZN_LIBRARY_LOG_MAX */
	uint64_t next;        /* the number the next note takes */
	uint64_t oldest;      /* the first number still told from */
	uint64_t read;        /* the furthest anybody has been told */
	uint8_t (*held)[32];  /* in root order */
	size_t n_held, held_cap;
	fzn_library_arriving_t *arriving; /* in root order */
	size_t n_arriving;
} fzn_library_log_t;

/* HOW FAR IT GOES, for a reader to ask from next time. */
uint64_t fzn_library_log_at(fzn_library_log_t *l);

/* `root`'s row may have changed. */
void fzn_library_log_note(fzn_library_log_t *l, const uint8_t root[32]);

/* NOBODY IS TOLD FROM BEFORE NOW: something changed that is no one file's,
 * or that could not be noted. */
void fzn_library_log_forget(fzn_library_log_t *l);

/* WHAT IS WHOLE HERE NOW, `n` roots in root order, and what is on its way,
 * in any order: each that differs from the last asking is noted. */
void fzn_library_log_held(fzn_library_log_t *l, const uint8_t (*roots)[32], size_t n);
void fzn_library_log_arriving(fzn_library_log_t *l, const fzn_library_arriving_t *now, size_t n);

/* EACH ROOT NOTED FROM `seq` ON, once, in the order it was first, to `each`,
 * which goes on while it returns nonzero. 1 when told; 0 when `seq` is
 * further back than is kept, or memory ran out, and nothing was. */
int fzn_library_log_since(const fzn_library_log_t *l, uint64_t seq, int (*each)(void *ctx, const uint8_t root[32]),
                          void *ctx);

void fzn_library_log_free(fzn_library_log_t *l);

#endif /* FZN_NODE_LIBRARY_LOG_H */
