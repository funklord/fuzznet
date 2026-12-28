/* Which files of the library changed: node/library_log.h, sec 2206. */
#include "library_log.h"

#include <stdlib.h>
#include <string.h>

void fzn_library_log_forget(fzn_library_log_t *l)
{
	/* A NUMBER OF ITS OWN: whoever read up to here is behind it too. */
	l->next++;
	l->oldest = l->next;
}

void fzn_library_log_note(fzn_library_log_t *l, const uint8_t root[32])
{
	if (!l->roots) {
		l->roots = malloc(FZN_LIBRARY_LOG_MAX * sizeof(*l->roots));
		if (!l->roots) {
			fzn_library_log_forget(l);
			return;
		}
	}
	/* A FILE'S CLAIMS COME TOGETHER, eight of a photograph's: noted once,
	 * unless somebody has been told of the last. */
	if (l->next > l->oldest && l->next > l->read && !memcmp(l->roots[(l->next - 1u) % FZN_LIBRARY_LOG_MAX], root, 32u))
		return;
	memcpy(l->roots[l->next % FZN_LIBRARY_LOG_MAX], root, 32u);
	l->next++;
	if (l->next - l->oldest > FZN_LIBRARY_LOG_MAX)
		l->oldest = l->next - FZN_LIBRARY_LOG_MAX;
}

uint64_t fzn_library_log_at(fzn_library_log_t *l)
{
	return l->read = l->next;
}

void fzn_library_log_held(fzn_library_log_t *l, const uint8_t (*roots)[32], size_t n)
{
	size_t i = 0, j = 0;

	if (n == l->n_held && (!n || !memcmp(l->held, roots, n * sizeof(*l->held))))
		return;
	while (i < l->n_held || j < n) {
		const int d = i == l->n_held ? 1 : j == n ? -1 : memcmp(l->held[i], roots[j], 32u);

		if (d < 0)
			fzn_library_log_note(l, l->held[i++]);
		else if (d > 0)
			fzn_library_log_note(l, roots[j++]);
		else {
			i++;
			j++;
		}
	}
	if (n > l->held_cap) {
		uint8_t (*more)[32] = realloc(l->held, (n + n / 4u) * sizeof(*more));

		/* WHAT IT WAS IS NOT KEPT, so the next asking could tell nothing from it. */
		if (!more) {
			l->n_held = 0;
			fzn_library_log_forget(l);
			return;
		}
		l->held = more;
		l->held_cap = n + n / 4u;
	}
	if (n)
		memcpy(l->held, roots, n * sizeof(*l->held));
	l->n_held = n;
}

static int by_root(const void *a, const void *b)
{
	return memcmp(((const fzn_library_arriving_t *)a)->root, ((const fzn_library_arriving_t *)b)->root, 32u);
}

void fzn_library_log_arriving(fzn_library_log_t *l, const fzn_library_arriving_t *now, size_t n)
{
	fzn_library_arriving_t *next = NULL;
	size_t i = 0, j = 0;

	if (!n && !l->n_arriving)
		return;
	if (n && !(next = malloc(n * sizeof(*next)))) {
		l->n_arriving = 0;
		fzn_library_log_forget(l);
		return;
	}
	if (n) {
		memcpy(next, now, n * sizeof(*next));
		qsort(next, n, sizeof(*next), by_root);
	}
	while (i < l->n_arriving || j < n) {
		const int d = i == l->n_arriving ? 1 : j == n ? -1 : memcmp(l->arriving[i].root, next[j].root, 32u);

		if (d < 0) {
			fzn_library_log_note(l, l->arriving[i++].root);
		} else if (d > 0) {
			fzn_library_log_note(l, next[j++].root);
		} else {
			if (l->arriving[i].permille != next[j].permille)
				fzn_library_log_note(l, next[j].root);
			i++;
			j++;
		}
	}
	free(l->arriving);
	l->arriving = next;
	l->n_arriving = n;
}

struct noted {
	const uint8_t *root;
	uint64_t at;
};

static int noted_by_root(const void *a, const void *b)
{
	const struct noted *x = a, *y = b;
	const int d = memcmp(x->root, y->root, 32u);

	return d ? d : (x->at < y->at ? -1 : x->at > y->at);
}

static int noted_by_place(const void *a, const void *b)
{
	const struct noted *x = a, *y = b;

	return x->at < y->at ? -1 : x->at > y->at;
}

int fzn_library_log_since(const fzn_library_log_t *l, uint64_t seq, int (*each)(void *ctx, const uint8_t root[32]),
                          void *ctx)
{
	struct noted *all;
	size_t n, i, k = 0;

	if (seq < l->oldest || seq > l->next)
		return 0;
	n = (size_t)(l->next - seq);
	if (!n)
		return 1;
	if (!(all = malloc(n * sizeof(*all))))
		return 0;
	for (i = 0; i < n; i++) {
		all[i].at = seq + i;
		all[i].root = l->roots[(seq + i) % FZN_LIBRARY_LOG_MAX];
	}
	qsort(all, n, sizeof(*all), noted_by_root);
	for (i = 0; i < n; i++)
		if (!i || memcmp(all[i].root, all[i - 1u].root, 32u) != 0)
			all[k++] = all[i];
	qsort(all, k, sizeof(*all), noted_by_place);
	for (i = 0; i < k && each(ctx, all[i].root); i++)
		;
	free(all);
	return 1;
}

void fzn_library_log_free(fzn_library_log_t *l)
{
	free(l->roots);
	free(l->held);
	free(l->arriving);
	memset(l, 0, sizeof(*l));
}
