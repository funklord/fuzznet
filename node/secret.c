/* See secret.h. */

#include "secret.h"

#include <stdio.h>
#include <string.h>

#include "../constant_time/constant_time.h"

static const char CONSONANTS[] = "bdfghjklmnprstvz", VOWELS[] = "aeiou";
static const char DOMAIN[] = "fuzznet secret 1", SEED_DOMAIN[] = "fuzznet secret seed 1";

/* WHERE `c` IS in `set`, or -1. */
static int place(const char *set, char c)
{
	const char *p = c ? strchr(set, c) : NULL;

	return p ? (int)(p - set) : -1;
}

/* THE CHECK on the letters before the last: what the last consonant is, 0 to 15. */
static unsigned check_of(const char *text)
{
	unsigned sum = 0;
	size_t i;

	/* EACH LETTER WEIGHED BY WHERE IT IS, so two swapped are found as well. */
	for (i = 0; i + 1u < FZN_SECRET_TEXT_LEN - 1u; i++)
		if (text[i] != ' ')
			sum = (sum * 31u + (unsigned)(unsigned char)text[i] * (unsigned)(i + 7u)) % 65521u;
	return sum & 15u;
}

/* A NUMBER BELOW `n` from the randomness, none skewed. 0 where it would not run. */
static int draw(int (*fill)(void *ctx, uint8_t *out, size_t len), void *ctx, unsigned n, unsigned *out)
{
	uint8_t b;
	const unsigned top = 256u - 256u % n;

	do {
		if (!fill(ctx, &b, 1u))
			return 0;
	} while (b >= top);
	*out = b % n;
	return 1;
}

int fzn_secret_make(int (*fill)(void *ctx, uint8_t *out, size_t len), void *ctx, char out[FZN_SECRET_TEXT_LEN])
{
	size_t w, i, at = 0;
	unsigned r;

	if (!fill || !out)
		return 0;
	for (w = 0; w < FZN_SECRET_WORDS; w++) {
		for (i = 0; i < FZN_SECRET_WORD_LEN; i++) {
			const int consonant = (i % 2u) == 0u;

			if (!draw(fill, ctx, consonant ? 16u : 5u, &r)) {
				memset(out, 0, FZN_SECRET_TEXT_LEN);
				return 0;
			}
			out[at++] = consonant ? CONSONANTS[r] : VOWELS[r];
		}
		out[at++] = w + 1u < FZN_SECRET_WORDS ? ' ' : '\0';
	}
	out[FZN_SECRET_TEXT_LEN - 2u] = CONSONANTS[check_of(out)];
	return 1;
}

const char *fzn_secret_read(const char *text, size_t len, char out[FZN_SECRET_TEXT_LEN])
{
	size_t i, at = 0, letters = 0;

	if (!text || !out)
		return "no words";
	memset(out, 0, FZN_SECRET_TEXT_LEN);
	for (i = 0; i < len; i++) {
		char c = text[i];

		if (c >= 'A' && c <= 'Z')
			c = (char)(c - 'A' + 'a');
		if (c == ' ' || c == '-' || c == ',' || c == '.' || c == '\t' || c == '\n' || c == '\r') {
			/* BETWEEN WORDS, once a word is whole. */
			if (letters == FZN_SECRET_WORD_LEN && at < FZN_SECRET_TEXT_LEN - 1u) {
				out[at++] = ' ';
				letters = 0;
			}
			continue;
		}
		if (letters == FZN_SECRET_WORD_LEN || at >= FZN_SECRET_TEXT_LEN - 1u) {
			memset(out, 0, FZN_SECRET_TEXT_LEN);
			return "the secret is three words of five letters";
		}
		if (place(letters % 2u == 0u ? CONSONANTS : VOWELS, c) < 0) {
			memset(out, 0, FZN_SECRET_TEXT_LEN);
			return letters % 2u == 0u ? "a word of the secret has a letter there that none has: read it again"
			                          : "a word of the secret has a vowel second and fourth: read it again";
		}
		out[at++] = c;
		letters++;
	}
	if (at && out[at - 1u] == ' ')
		out[--at] = '\0';
	if (at != FZN_SECRET_TEXT_LEN - 1u || letters != FZN_SECRET_WORD_LEN) {
		memset(out, 0, FZN_SECRET_TEXT_LEN);
		return "the secret is three words of five letters";
	}
	if (out[FZN_SECRET_TEXT_LEN - 2u] != CONSONANTS[check_of(out)]) {
		memset(out, 0, FZN_SECRET_TEXT_LEN);
		return "a letter of the secret is wrong, or two are the wrong way round: read it again";
	}
	return NULL;
}

size_t fzn_secret_params_write(const uint8_t salt[FZN_SECRET_SALT_LEN], uint32_t steps, char out[FZN_SECRET_PARAMS_LEN])
{
	static const char hex[] = "0123456789abcdef";
	size_t i;
	int n;

	if (!salt || !out || !steps)
		return 0;
	for (i = 0; i < FZN_SECRET_SALT_LEN; i++) {
		out[2u * i] = hex[salt[i] >> 4];
		out[2u * i + 1u] = hex[salt[i] & 15u];
	}
	n = snprintf(out + 2u * FZN_SECRET_SALT_LEN, FZN_SECRET_PARAMS_LEN - 2u * FZN_SECRET_SALT_LEN, " %lu", (unsigned long)steps);
	return n > 0 ? 2u * FZN_SECRET_SALT_LEN + (size_t)n : 0u;
}

int fzn_secret_params_read(const uint8_t *value, size_t len, uint8_t salt[FZN_SECRET_SALT_LEN], uint32_t *steps)
{
	uint64_t n = 0;
	size_t i;

	if (!value || !salt || !steps || len < 2u * FZN_SECRET_SALT_LEN + 2u || len > FZN_SECRET_PARAMS_LEN - 1u
	    || value[2u * FZN_SECRET_SALT_LEN] != ' ')
		return 0;
	for (i = 0; i < 2u * FZN_SECRET_SALT_LEN; i++) {
		const int d = place("0123456789abcdef", (char)value[i]);

		if (d < 0)
			return 0;
		if (i % 2u == 0u)
			salt[i / 2u] = (uint8_t)(d << 4);
		else
			salt[i / 2u] |= (uint8_t)d;
	}
	for (i = 2u * FZN_SECRET_SALT_LEN + 1u; i < len; i++) {
		/* NO ZERO BEFORE THEM: one count of steps is written one way. */
		if (value[i] < '0' || value[i] > '9' || n > 0xffffffffu / 10u || (!n && value[i] == '0'))
			return 0;
		n = n * 10u + (uint64_t)(value[i] - '0');
	}
	if (!n || n > 0xffffffffu)
		return 0;
	*steps = (uint32_t)n;
	return 1;
}

int fzn_secret_begin(fzn_secret_work_t *w, const char words[FZN_SECRET_TEXT_LEN], const uint8_t estate[FZN_PUBKEY_LEN],
                     const uint8_t salt[FZN_SECRET_SALT_LEN], uint32_t steps, fzn_secret_stretch_fn stretch,
                     const fzn_hash_ops_t *hash)
{
	uint8_t in[sizeof(DOMAIN) - 1u + FZN_PUBKEY_LEN + FZN_SECRET_SALT_LEN + FZN_SECRET_TEXT_LEN];
	size_t n = 0;
	int ok;

	if (!w || !words || !estate || !salt || !steps || !stretch || !hash || !hash->hash)
		return 0;
	memset(w, 0, sizeof(*w));
	memcpy(in, DOMAIN, sizeof(DOMAIN) - 1u);
	n += sizeof(DOMAIN) - 1u;
	memcpy(in + n, estate, FZN_PUBKEY_LEN);
	n += FZN_PUBKEY_LEN;
	memcpy(in + n, salt, FZN_SECRET_SALT_LEN);
	n += FZN_SECRET_SALT_LEN;
	memcpy(in + n, words, FZN_SECRET_TEXT_LEN);
	n += FZN_SECRET_TEXT_LEN;
	ok = hash->hash(hash->ctx, w->at, sizeof(w->at), in, n);
	fzn_wipe(in, sizeof(in));
	if (!ok) {
		fzn_wipe(w, sizeof(*w));
		return 0;
	}
	memcpy(w->salt, salt, FZN_SECRET_SALT_LEN);
	w->steps = steps;
	w->stretch = stretch;
	return 1;
}

int fzn_secret_step(fzn_secret_work_t *w, uint32_t n)
{
	uint8_t in[32 + 4];

	if (!w || !w->stretch || !w->steps)
		return -1;
	while (n-- && w->done < w->steps) {
		/* EACH STEP OF THE ONE BEFORE and its number, so no two are alike. */
		memcpy(in, w->at, 32u);
		in[32] = (uint8_t)(w->done >> 24);
		in[33] = (uint8_t)(w->done >> 16);
		in[34] = (uint8_t)(w->done >> 8);
		in[35] = (uint8_t)w->done;
		if (!w->stretch(in, sizeof(in), w->salt, FZN_SECRET_STEP_KIB, FZN_SECRET_STEP_PASSES, w->at)) {
			fzn_wipe(in, sizeof(in));
			return -1;
		}
		w->done++;
	}
	fzn_wipe(in, sizeof(in));
	return w->done >= w->steps;
}

int fzn_secret_seed(const fzn_secret_work_t *w, const fzn_hash_ops_t *hash, uint8_t seed[FZN_SIGN_SEED_LEN])
{
	uint8_t in[sizeof(SEED_DOMAIN) - 1u + 32u];
	int ok;

	if (!w || !hash || !hash->hash || !seed || !w->steps || w->done < w->steps)
		return 0;
	memcpy(in, SEED_DOMAIN, sizeof(SEED_DOMAIN) - 1u);
	memcpy(in + sizeof(SEED_DOMAIN) - 1u, w->at, 32u);
	ok = hash->hash(hash->ctx, seed, FZN_SIGN_SEED_LEN, in, sizeof(in));
	fzn_wipe(in, sizeof(in));
	return ok;
}

void fzn_secret_end(fzn_secret_work_t *w)
{
	if (w)
		fzn_wipe(w, sizeof(*w));
}

uint32_t fzn_secret_steps_for(uint32_t seconds, uint64_t step_us)
{
	const uint64_t want = (uint64_t)seconds * 1000000u, n = step_us ? want / step_us : want;

	return n < 1u ? 1u : n > 0xffffffffu ? 0xffffffffu : (uint32_t)n;
}
