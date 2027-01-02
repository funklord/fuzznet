/*
 * A store in memory for the fuzz harnesses, sec 2430: what a daemon would have
 * on its disk, emptied between cases with `fuzz_store_empty`, and refusing past
 * FUZZ_STORE_ROWS so that a case which fills it is seen and not waited for.
 */
#ifndef FZN_WIRE_TEST_FUZZ_STORE_H
#define FZN_WIRE_TEST_FUZZ_STORE_H

#include <stdlib.h>
#include <string.h>

#include "../../persist/persist.h"

#define FUZZ_STORE_ROWS 1024u

static struct {
	fzn_persist_slot_t slot;
	int of; /* whether it has a subject */
	uint8_t subject[FZN_PUBKEY_LEN];
	uint8_t *bytes;
	size_t len;
} fuzz_row[FUZZ_STORE_ROWS];
static size_t fuzz_rows;

static inline size_t fuzz_row_of(fzn_persist_slot_t slot, const uint8_t *subject)
{
	size_t i;

	for (i = 0; i < fuzz_rows; i++)
		if (fuzz_row[i].slot == slot && fuzz_row[i].of == (subject != NULL)
		    && (!subject || memcmp(fuzz_row[i].subject, subject, FZN_PUBKEY_LEN) == 0))
			break;
	return i;
}

static inline int fuzz_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out, size_t cap, size_t *len)
{
	const size_t i = fuzz_row_of(slot, subject);

	(void)ctx;
	if (i == fuzz_rows || fuzz_row[i].len > cap)
		return 0;
	if (fuzz_row[i].len)
		memcpy(out, fuzz_row[i].bytes, fuzz_row[i].len);
	*len = fuzz_row[i].len;
	return 1;
}

static inline int fuzz_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, const uint8_t *bytes, size_t len)
{
	const size_t i = fuzz_row_of(slot, subject);
	uint8_t *copy;

	(void)ctx;
	if (i == FUZZ_STORE_ROWS || !(copy = malloc(len ? len : 1u)))
		return 0;
	if (len)
		memcpy(copy, bytes, len);
	if (i == fuzz_rows) {
		fuzz_row[i].slot = slot;
		fuzz_row[i].of = subject != NULL;
		if (subject)
			memcpy(fuzz_row[i].subject, subject, FZN_PUBKEY_LEN);
		fuzz_rows++;
	} else {
		free(fuzz_row[i].bytes);
	}
	fuzz_row[i].bytes = copy;
	fuzz_row[i].len = len;
	return 1;
}

static inline int fuzz_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max, size_t *count)
{
	size_t i, n = 0;

	(void)ctx;
	for (i = 0; i < fuzz_rows; i++)
		if (fuzz_row[i].slot == slot && fuzz_row[i].of) {
			if (n == max)
				return 0;
			memcpy(out + FZN_PUBKEY_LEN * n++, fuzz_row[i].subject, FZN_PUBKEY_LEN);
		}
	*count = n;
	return 1;
}

static inline int fuzz_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	const size_t i = fuzz_row_of(slot, subject);

	(void)ctx;
	if (i < fuzz_rows) {
		free(fuzz_row[i].bytes);
		fuzz_row[i] = fuzz_row[--fuzz_rows];
	}
	return 1;
}

static inline void fuzz_store_empty(void)
{
	while (fuzz_rows)
		free(fuzz_row[--fuzz_rows].bytes);
}

static const fzn_persist_ops_t FUZZ_STORE = { fuzz_load, fuzz_save, fuzz_list, fuzz_remove, NULL, NULL, NULL };

#endif /* FZN_WIRE_TEST_FUZZ_STORE_H */
