/* Scratch tables given back when idle: project.md sec 1828. */
#ifndef FZN_NODE_SCRATCH_H
#define FZN_NODE_SCRATCH_H

#include <stddef.h>
#include <stdint.h>

/* A SCRATCH TABLE is one a function fills before it reads, every call -- a
 * group's 7 MiB copy loaded from the store, a table of claims listed into --
 * so between calls it holds nothing anybody needs. Allocated at first use
 * (sec 1826), it was then kept for the life of the process: a subsystem used
 * once an hour, or once, held its memory for good. Each is registered here
 * by the address of the pointer that holds it, with when it was last used,
 * and `fzn_scratch_sweep` frees what has lain unused, setting the pointer
 * (and its count of rows) back to none -- so the next use allocates again.
 *
 * Only between calls: a sweep runs from a host's loop, never inside a
 * function that holds one of these, and the tables are the process's own
 * (not for threads). A table that carries anything from one call to the
 * next -- a cache, a reassembly in flight -- is NOT scratch and is not
 * registered. */

/* `*slot` allocated to `size` zeroed bytes if it is none, and marked used
 * now. The table, or NULL with no memory. */
void *fzn_scratch(void **slot, size_t size);
/* MARK a table its caller grows itself (realloc to `*rows`) as used now; a
 * sweep frees it and sets `*rows` to 0. `rows` may be NULL. */
void fzn_scratch_used(void **slot, size_t *rows);
/* FREE every table unused for `idle_ms` or longer; the bytes given back where
 * known (a grown table counts 0). */
size_t fzn_scratch_sweep(uint64_t idle_ms);
/* How many tables are held now, for a test and a status line. */
size_t fzn_scratch_held(void);

#endif
