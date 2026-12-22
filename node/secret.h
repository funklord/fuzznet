/* The secret: three words a person keeps in their head, an hour of work to open, and a key in
 * charge of the estate that no device keeps. project.md sec 1938, sec 1862's fifth step.
 *
 * THE WORDS are made here, not chosen: five letters each, a consonant and a vowel in turn
 * (`tabek moril sudak`), from sixteen consonants and five vowels, about 50 bits for the three.
 * The last letter of the third is a check on the rest, so a letter typed wrong is said at once
 * and not after the hour; it costs four of the bits.
 *
 * THE HOUR: a chain of memory-hard steps, each Argon2id of the one before through the caller's
 * `stretch` (the backup's, sec 1761), each a fraction of a second so that a host can do it
 * between other things, show how far it is and stop. Whoever has the key's public half --
 * every host of the estate has, as the set names it -- can try words, and each try costs that
 * hour; the steps are chained, so more processors do not shorten one.
 *
 * WHAT IS KEPT, and synced as an estate setting (`secret/` and the first 16 hex of the key):
 * the salt and how many steps, which every device needs to open it. Never the words, nor the
 * key's seed: those are in memory while they are worked on, and wiped.
 *
 * ALLOCATES NOTHING, and says nothing: the caller logs.
 */
#ifndef FZN_NODE_SECRET_H
#define FZN_NODE_SECRET_H

#include <stddef.h>
#include <stdint.h>

#include "../chain/chain.h"
#include "../session/commitment.h"

#define FZN_SECRET_WORDS 3u
#define FZN_SECRET_WORD_LEN 5u
/* `abcde abcde abcde` and its NUL. */
#define FZN_SECRET_TEXT_LEN (FZN_SECRET_WORDS * (FZN_SECRET_WORD_LEN + 1u))
#define FZN_SECRET_SALT_LEN 16u
/* The memory each step takes, and its passes: a phone's to give. */
#define FZN_SECRET_STEP_KIB 8192u
#define FZN_SECRET_STEP_PASSES 1u
/* How long opening one is to take, on the device that made it. */
#define FZN_SECRET_SECONDS 3600u
#define FZN_SECRET_SETTING "secret/"
/* `SALTHEX STEPS` and its NUL. */
#define FZN_SECRET_PARAMS_LEN (2u * FZN_SECRET_SALT_LEN + 1u + 10u + 1u)

/* THE STRETCH, as the backup takes it: `fzn_password_monocypher_key`'s shape. */
typedef int (*fzn_secret_stretch_fn)(const uint8_t *password, size_t len, const uint8_t salt[FZN_SECRET_SALT_LEN], uint32_t kib,
                                     uint32_t passes, uint8_t key[32]);

/* THREE NEW WORDS into `out`. 0 where the randomness would not run. */
int fzn_secret_make(int (*fill)(void *ctx, uint8_t *out, size_t len), void *ctx, char out[FZN_SECRET_TEXT_LEN]);

/* THE WORDS AS TYPED, read with any spaces, dashes and capitals, into `out` as they are made.
 * NULL, or why not, in words for whoever typed them: a letter wrong is found here. */
const char *fzn_secret_read(const char *text, size_t len, char out[FZN_SECRET_TEXT_LEN]);

/* THE SALT AND STEPS as the setting holds them, and back. */
size_t fzn_secret_params_write(const uint8_t salt[FZN_SECRET_SALT_LEN], uint32_t steps, char out[FZN_SECRET_PARAMS_LEN]);
int fzn_secret_params_read(const uint8_t *value, size_t len, uint8_t salt[FZN_SECRET_SALT_LEN], uint32_t *steps);

/* THE WORK, step by step. */
typedef struct fzn_secret_work {
	uint8_t at[32];
	uint8_t salt[FZN_SECRET_SALT_LEN];
	uint32_t done, steps;
	fzn_secret_stretch_fn stretch;
} fzn_secret_work_t;

/* BEGUN from `words` (as `fzn_secret_read` writes them), of the estate named by `estate`'s
 * first key, under `salt`, for `steps` steps. The words are not kept. 0 for none given. */
int fzn_secret_begin(fzn_secret_work_t *w, const char words[FZN_SECRET_TEXT_LEN], const uint8_t estate[FZN_PUBKEY_LEN],
                     const uint8_t salt[FZN_SECRET_SALT_LEN], uint32_t steps, fzn_secret_stretch_fn stretch,
                     const fzn_hash_ops_t *hash);
/* `n` STEPS MORE, at the most: 1 when all are done, 0 while some are left, -1 where the stretch
 * failed (no memory), and then nothing moved. */
int fzn_secret_step(fzn_secret_work_t *w, uint32_t n);
/* THE KEY'S SEED, once all are done: 1, or 0 before. */
int fzn_secret_seed(const fzn_secret_work_t *w, const fzn_hash_ops_t *hash, uint8_t seed[FZN_SIGN_SEED_LEN]);
/* WIPED. */
void fzn_secret_end(fzn_secret_work_t *w);

/* HOW MANY STEPS make `seconds`, where one took `step_us`: one at the least. */
uint32_t fzn_secret_steps_for(uint32_t seconds, uint64_t step_us);

#endif /* FZN_NODE_SECRET_H */
