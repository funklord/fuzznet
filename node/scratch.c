/* Scratch tables given back when idle: project.md sec 1828, and the header. */
#define _POSIX_C_SOURCE 200809L
#include "scratch.h"

#include <stdlib.h>
#include <time.h>

struct scratch_row {
	void **slot;
	size_t *rows;
	size_t size;
	uint64_t used_ms;
};

static struct scratch_row *registry;
static size_t n_registry, registry_cap;

static uint64_t now_ms(void)
{
	struct timespec t;

	if (clock_gettime(CLOCK_MONOTONIC, &t) != 0)
		return 0;
	return (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u;
}

/* THE ROW FOR `slot`, added if it has none; NULL without memory. */
static struct scratch_row *row_of(void **slot)
{
	size_t i;

	for (i = 0; i < n_registry; i++)
		if (registry[i].slot == slot)
			return &registry[i];
	if (n_registry == registry_cap) {
		size_t cap = registry_cap ? 2u * registry_cap : 32u;
		struct scratch_row *more = realloc(registry, cap * sizeof(*more));

		if (!more)
			return NULL;
		registry = more;
		registry_cap = cap;
	}
	registry[n_registry].slot = slot;
	registry[n_registry].rows = NULL;
	registry[n_registry].size = 0;
	return &registry[n_registry++];
}

void *fzn_scratch(void **slot, size_t size)
{
	struct scratch_row *r;

	if (!*slot && !(*slot = calloc(1, size)))
		return NULL;
	/* UNREGISTERED, it is only never given back: the table still serves. */
	if ((r = row_of(slot)) != NULL) {
		r->size = size;
		r->used_ms = now_ms();
	}
	return *slot;
}

void fzn_scratch_used(void **slot, size_t *rows)
{
	struct scratch_row *r;

	if (*slot && (r = row_of(slot)) != NULL) {
		r->rows = rows;
		r->used_ms = now_ms();
	}
}

size_t fzn_scratch_sweep(uint64_t idle_ms)
{
	const uint64_t now = now_ms();
	size_t i, freed = 0;

	for (i = 0; i < n_registry; i++) {
		struct scratch_row *r = &registry[i];

		if (!*r->slot || now - r->used_ms < idle_ms)
			continue;
		free(*r->slot);
		*r->slot = NULL;
		if (r->rows)
			*r->rows = 0;
		freed += r->size;
	}
	return freed;
}

size_t fzn_scratch_held(void)
{
	size_t i, n = 0;

	for (i = 0; i < n_registry; i++)
		n += *registry[i].slot != NULL;
	return n;
}
