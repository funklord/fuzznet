/* secret_test -- the secret's words as made and typed, a letter wrong found at once, and the
 * hour's steps giving one seed however they are taken. project.md sec 1938. */
#include "../secret.h"
#include "../password_monocypher.h"
#include "../../session/hash_monocypher.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                   \
	do {                                                                                \
		checks++;                                                                   \
		if (!(cond)) {                                                              \
			failures++;                                                         \
			fprintf(stderr, "  FAIL secret_test.c:%d: %s\n", __LINE__, what);   \
		}                                                                           \
	} while (0)

/* NOT RANDOM: a counter, so the words are the same every run. */
static int counted(void *ctx, uint8_t *out, size_t len)
{
	unsigned *n = ctx;
	size_t i;

	for (i = 0; i < len; i++)
		out[i] = (uint8_t)((*n)++ * 97u + 13u);
	return 1;
}

static int broken(void *ctx, uint8_t *out, size_t len)
{
	(void)ctx;
	(void)out;
	(void)len;
	return 0;
}

static int stretch_calls;

static int stretch(const uint8_t *password, size_t len, const uint8_t salt[FZN_SECRET_SALT_LEN], uint32_t kib, uint32_t passes,
                   uint8_t key[32])
{
	stretch_calls++;
	/* SMALL, for a test: the same function at the least memory it takes. */
	(void)kib;
	return fzn_password_monocypher_key(password, len, salt, FZN_PASSWORD_MONOCYPHER_KIB_MIN, passes, key);
}

static int seeded(const char *words, const uint8_t estate[32], const uint8_t salt[16], uint32_t steps, uint32_t each,
                  const fzn_hash_ops_t *hash, uint8_t seed[FZN_SIGN_SEED_LEN])
{
	fzn_secret_work_t w;
	int done = 0;

	if (!fzn_secret_begin(&w, words, estate, salt, steps, stretch, hash))
		return 0;
	while (!done)
		if ((done = fzn_secret_step(&w, each)) < 0)
			return 0;
	done = fzn_secret_seed(&w, hash, seed);
	fzn_secret_end(&w);
	return done;
}

int main(void)
{
	fzn_hash_ops_t hash;
	char words[FZN_SECRET_TEXT_LEN], back[FZN_SECRET_TEXT_LEN], typed[64], params[FZN_SECRET_PARAMS_LEN];
	uint8_t estate[32], other[32], salt[16], got_salt[16], a[FZN_SIGN_SEED_LEN], b[FZN_SIGN_SEED_LEN];
	unsigned n = 0, i;
	uint32_t steps = 0;
	fzn_secret_work_t w;
	size_t len;
	int wrong = 0;

	fzn_hash_monocypher_init(&hash);
	memset(estate, 0x31, sizeof(estate));
	memset(other, 0x32, sizeof(other));
	memset(salt, 0x5a, sizeof(salt));
	CHECK(fzn_secret_make(counted, &n, words) && strlen(words) == FZN_SECRET_TEXT_LEN - 1u && words[5] == ' ' && words[11] == ' ',
	      "the words are not three of five letters");
	CHECK(!fzn_secret_make(broken, NULL, back), "words were made with no randomness");
	CHECK(!fzn_secret_read(words, strlen(words), back) && !strcmp(words, back), "the words do not read back as made");
	/* AS SOMEBODY TYPES THEM: capitals, dashes, two spaces, a line's end. */
	for (i = 0, len = 0; words[i]; i++)
		typed[len++] = words[i] == ' ' ? (i == 5u ? '-' : '\n') : (i % 3u ? words[i] : (char)(words[i] - 'a' + 'A'));
	typed[len++] = ' ';
	CHECK(!fzn_secret_read(typed, len, back) && !strcmp(words, back), "the words as typed are not read");
	/* EVERY LETTER CHANGED, in turn, to every other it could be: found nearly always. */
	for (i = 0; words[i]; i++) {
		const char *set = (i % 6u) % 2u == 0u ? "bdfghjklmnprstvz" : "aeiou";
		size_t k;

		if (words[i] == ' ')
			continue;
		for (k = 0; set[k]; k++) {
			if (set[k] == words[i])
				continue;
			memcpy(typed, words, sizeof(words));
			typed[i] = set[k];
			wrong += fzn_secret_read(typed, strlen(typed), back) == NULL;
		}
	}
	CHECK(wrong * 10 < 180, "a letter typed wrong is read as right too often");
	CHECK(fzn_secret_read("tabek moril", 11u, back) && fzn_secret_read("tabek moril sudank", 18u, back)
	              && fzn_secret_read("tabek moril 5udak", 17u, back) && fzn_secret_read("taaek moril sudak", 17u, back),
	      "two words, a word too long, a figure, or a vowel for a consonant was read");
	/* THE SALT AND STEPS, as the estate keeps them. */
	len = fzn_secret_params_write(salt, 3600u, params);
	CHECK(len && fzn_secret_params_read((const uint8_t *)params, len, got_salt, &steps) && steps == 3600u
	              && !memcmp(salt, got_salt, sizeof(salt)),
	      "the salt and steps do not read back");
	CHECK(!fzn_secret_params_read((const uint8_t *)params, len - 5u, got_salt, &steps)
	              && !fzn_secret_params_read((const uint8_t *)"zz", 2u, got_salt, &steps),
	      "a setting cut short reads");
	{
		/* ONE COUNT OF STEPS, one way to write it, sec 2430. */
		char zero[sizeof(params) + 1u];
		const size_t at = len - 4u;

		memcpy(zero, params, at);
		zero[at] = '0';
		memcpy(zero + at + 1u, params + at, 4u);
		CHECK(!memcmp(params + at, "3600", 4u) && !fzn_secret_params_read((const uint8_t *)zero, len + 1u, got_salt, &steps),
		      "steps with a zero before them read");
	}
	/* THE STEPS: one seed whether taken one at a time or all at once, and another for another
	 * estate, salt, number of steps or words. */
	stretch_calls = 0;
	CHECK(seeded(words, estate, salt, 5u, 1u, &hash, a) && stretch_calls == 5, "five steps one at a time are not five");
	CHECK(seeded(words, estate, salt, 5u, 100u, &hash, b) && !memcmp(a, b, sizeof(a)), "the steps taken together give another seed");
	CHECK(seeded(words, other, salt, 5u, 2u, &hash, b) && memcmp(a, b, sizeof(a)), "another estate's secret of the same words is one");
	CHECK(seeded(words, estate, salt, 4u, 2u, &hash, b) && memcmp(a, b, sizeof(a)), "fewer steps give the same seed");
	salt[0] ^= 1u;
	CHECK(seeded(words, estate, salt, 5u, 2u, &hash, b) && memcmp(a, b, sizeof(a)), "another salt gives the same seed");
	CHECK(fzn_secret_begin(&w, words, estate, salt, 3u, stretch, &hash) && fzn_secret_step(&w, 2u) == 0
	              && !fzn_secret_seed(&w, &hash, b) && w.done == 2u,
	      "a seed is given before every step is done");
	fzn_secret_end(&w);
	CHECK(fzn_secret_steps_for(3600u, 250000u) == 14400u && fzn_secret_steps_for(1u, 5000000u) == 1u,
	      "the steps for an hour are not counted from one step's time");
	printf("secret_test: %d checks, %d failure(s)\n", checks, failures);
	return failures != 0;
}
