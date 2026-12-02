/*
 * A LOG ENTRY'S FIGURES SUMMED UP BY THE STEP, project.md sec 1615: what a
 * `thin` retention rule (`log/retain.h`) writes in place of the entries of
 * one step, so the oldest of a history are thinned out while the newest
 * stay as written.
 *
 * An entry's text is read as a metric row is written (`metric/leg`,
 * `metric/meter`, sec 1053): a KEY up to the first comma, then fields
 * separated by commas. A field that is a whole number, optionally signed,
 * is a FIGURE; any other (`-` for not measured, a word) is TEXT. Entries
 * of one key are summed up as
 *
 *     KEY,V1,...,Vk thin n=N every=S from=T0 to=T1 min=..., max=..., sum=..., count=...
 *
 * where each V is a figure's mean (rounded toward zero) or a text field's
 * latest, N the entries summed up, S the step in seconds, T0 and T1 the
 * first and last entry's time in microseconds since the epoch, and each
 * list one value per field, `-` where the field held no figure. COUNT is
 * how many figures each field held. A gauge reads as its mean, min and
 * max; a counter that only grows reads as its max (its latest) and max
 * less min (what it grew by in the step) -- so no producer has to say
 * which its fields are.
 *
 * A summary is summed up again exactly: min, max, sum and count combine,
 * so a coarser step over finer summaries says what one over the entries
 * would. A sum past a signed 64-bit integer stays at the bound.
 *
 * The prefix is the row's own shape, so a reader of the row reads a
 * summary's means unchanged and may read on past ` thin ` for the rest.
 */
#ifndef FZN_LOG_THIN_H
#define FZN_LOG_THIN_H

#include <stddef.h>
#include <stdint.h>

/* Fields after the key a summary keeps; an entry with more is not summed
 * up, and stays as written. */
#define FZN_THIN_FIELDS_MAX 32u
/* The longest key, and text field, a summary keeps. */
#define FZN_THIN_KEY_MAX 128u
#define FZN_THIN_WORD_MAX 32u

typedef struct fzn_thin_field {
	uint64_t count; /* figures seen */
	int64_t min, max, sum;
	/* The latest text, where the field held one; its time. */
	char text[FZN_THIN_WORD_MAX + 1u];
	uint64_t text_at;
} fzn_thin_field_t;

typedef struct fzn_thin {
	char key[FZN_THIN_KEY_MAX + 1u];
	size_t key_len;
	uint64_t n;               /* entries summed up */
	uint64_t from_us, to_us;  /* the first and last */
	size_t fields;            /* the widest entry's */
	fzn_thin_field_t field[FZN_THIN_FIELDS_MAX];
} fzn_thin_t;

/* The KEY of `text`, `len` bytes: up to the first comma, or to ` thin `,
 * or the whole. 1 with it in `*key`/`*key_len`, or 0 for one past
 * FZN_THIN_KEY_MAX or empty. */
int fzn_thin_key(const uint8_t *text, size_t len, const uint8_t **key, size_t *key_len);

/* Start `acc` empty. */
void fzn_thin_init(fzn_thin_t *acc);

/* Sum `text` -- an entry written at `time_us`, or a summary -- into
 * `acc`. 1, or 0 where it is not one this can hold (more fields, a longer
 * key or word, a summary that does not read, a key other than `acc`'s),
 * `acc` then unchanged. */
int fzn_thin_add(fzn_thin_t *acc, const uint8_t *text, size_t len, uint64_t time_us);

/* `acc` as a summary's text, thinned by `step_us`, NUL-terminated; its
 * length in `*len`. 1, or 0 where it does not fit in `cap`. */
int fzn_thin_text(const fzn_thin_t *acc, uint64_t step_us, char *out, size_t cap, size_t *len);

#endif /* FZN_LOG_THIN_H */
