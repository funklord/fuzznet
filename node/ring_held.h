/*
 * node/ring_held.h -- what the person at a device said of another that makes it ring, in words, as
 * another program of the same machine reads it (`ring/refused/`, sec 2194): `barred AT`,
 * `refused STEP UNTIL AT` or `let AT`, AT in milliseconds and UNTIL in seconds since 1970.
 *
 * Header-only: the settings' own check reads it too, in programs that ring nothing.
 */
#ifndef FZN_NODE_RING_HELD_H
#define FZN_NODE_RING_HELD_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define FZN_RING_HELD_STEPS 3u /* FZN_RING_REFUSE_STEPS */

typedef struct fzn_ring_held {
	unsigned step;
	int barred;
	uint64_t until_s, said_ms;
} fzn_ring_held_t;

/* How long it is, or 0; and read, 1. */
static inline size_t fzn_ring_held_write(const fzn_ring_held_t *held, char *out, size_t cap)
{
	const unsigned long long said = held->said_ms;
	const int n = held->barred ? snprintf(out, cap, "barred %llu", said)
	              : held->step ? snprintf(out, cap, "refused %u %llu %llu", held->step, (unsigned long long)held->until_s, said)
	                           : snprintf(out, cap, "let %llu", said);

	return n > 0 && (size_t)n < cap ? (size_t)n : 0u;
}

static inline int fzn_ring_held_read(const uint8_t *text, size_t len, fzn_ring_held_t *held)
{
	uint64_t of[3] = { 0, 0, 0 };
	const size_t head = len > 7u && memcmp(text, "barred ", 7u) == 0    ? 7u
	                    : len > 8u && memcmp(text, "refused ", 8u) == 0 ? 8u
	                    : len > 4u && memcmp(text, "let ", 4u) == 0     ? 4u
	                                                                    : 0u;
	const size_t want = head == 8u ? 3u : 1u;
	size_t i, k = 0, digits = 0;

	memset(held, 0, sizeof(*held));
	if (!head)
		return 0;
	for (i = head; i < len; i++) {
		if (text[i] == ' ' && digits && k + 1u < want) {
			k++;
			digits = 0;
			continue;
		}
		/* EIGHTEEN DIGITS, so that none runs over. */
		if (text[i] < '0' || text[i] > '9' || ++digits > 18u)
			return 0;
		of[k] = of[k] * 10u + (uint64_t)(text[i] - '0');
	}
	if (k + 1u != want || !digits || (head == 8u && (!of[0] || of[0] > FZN_RING_HELD_STEPS)))
		return 0;
	held->barred = head == 7u;
	held->step = head == 8u ? (unsigned)of[0] : 0u;
	held->until_s = head == 8u ? of[1] : 0u;
	held->said_ms = of[want - 1u];
	return 1;
}

#endif
