/* A password's verifier: Argon2id by Monocypher. node/password_monocypher.h. */

#include "password_monocypher.h"

#include <monocypher.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../constant_time/constant_time.h"

/* The first form's hash, and the compact form's: 192 bits are past any
 * guessing, and the shorter word fits a sealed value. */
#define HASH_LEN 32u
#define COMPACT_HASH_LEN 24u
/* Past this a verifier's cost is refused: 1 GiB, 16 passes. A row
 * written past the verbs must not make a check take the machine. */
#define KIB_MAX 1048576u
#define PASSES_MAX 16u

static const char hex[] = "0123456789abcdef";
static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static int derive(const uint8_t *password, size_t len, const uint8_t *salt, uint32_t kib,
                  uint32_t passes, uint8_t *hash, uint32_t hash_len)
{
	crypto_argon2_config config;
	crypto_argon2_inputs inputs;
	void *work;

	if (kib < FZN_PASSWORD_MONOCYPHER_KIB_MIN || kib > KIB_MAX || !passes || passes > PASSES_MAX
	    || len > 0xffffffffu)
		return 0;
	work = malloc((size_t)kib * 1024u);
	if (!work)
		return 0;
	config.algorithm = CRYPTO_ARGON2_ID;
	config.nb_blocks = kib;
	config.nb_passes = passes;
	config.nb_lanes = 1;
	inputs.pass = password;
	inputs.pass_size = (uint32_t)len;
	inputs.salt = salt;
	inputs.salt_size = FZN_PASSWORD_MONOCYPHER_SALT;
	crypto_argon2(hash, hash_len, work, config, inputs, crypto_argon2_no_extras);
	fzn_wipe(work, (size_t)kib * 1024u);
	free(work);
	return 1;
}

int fzn_password_monocypher_key(const uint8_t *password, size_t len,
                                const uint8_t salt[FZN_PASSWORD_MONOCYPHER_SALT], uint32_t kib,
                                uint32_t passes, uint8_t key[32])
{
	return password && salt && key && derive(password, len, salt, kib, passes, key, 32u);
}

/* `n` bytes as base64url without padding into `out`: its length. */
static size_t put_b64(char *out, const uint8_t *in, size_t n)
{
	size_t i, o = 0;
	uint32_t acc = 0;
	unsigned bits = 0;

	for (i = 0; i < n; i++) {
		acc = (acc << 8) | in[i];
		bits += 8u;
		while (bits >= 6u) {
			bits -= 6u;
			out[o++] = b64[(acc >> bits) & 63u];
		}
	}
	if (bits)
		out[o++] = b64[(acc << (6u - bits)) & 63u];
	return o;
}

/* Base64url without padding, exactly `n` bytes' worth, into `out`: 1, or 0
 * (a character outside the alphabet, a length that is not `n`'s, or bits
 * left over that are not zero). */
static int get_b64(const uint8_t *in, size_t len, uint8_t *out, size_t n)
{
	size_t i, o = 0;
	uint32_t acc = 0;
	unsigned bits = 0;

	if (len != (n * 8u + 5u) / 6u)
		return 0;
	for (i = 0; i < len; i++) {
		const char *at = in[i] ? strchr(b64, in[i]) : NULL;

		if (!at)
			return 0;
		acc = (acc << 6) | (uint32_t)(at - b64);
		bits += 6u;
		if (bits >= 8u) {
			bits -= 8u;
			out[o++] = (uint8_t)(acc >> bits);
		}
	}
	return o == n && (acc & ((1u << bits) - 1u)) == 0;
}

size_t fzn_password_monocypher_make(const uint8_t *password, size_t len,
                                    const uint8_t salt[FZN_PASSWORD_MONOCYPHER_SALT], uint32_t kib,
                                    uint32_t passes, char *out, size_t cap)
{
	uint8_t hash[COMPACT_HASH_LEN];
	char word[FZN_PASSWORD_MONOCYPHER_MAX + 1u];
	int n;
	size_t at;

	if (!salt || !out || !derive(password, len, salt, kib, passes, hash, COMPACT_HASH_LEN))
		return 0;
	n = snprintf(word, sizeof(word), "a2$%u$%u$", kib, passes);
	if (n < 0)
		return 0;
	at = (size_t)n;
	at += put_b64(word + at, salt, FZN_PASSWORD_MONOCYPHER_SALT);
	word[at++] = '$';
	at += put_b64(word + at, hash, COMPACT_HASH_LEN);
	fzn_wipe(hash, sizeof(hash));
	if (at >= cap || at > FZN_PASSWORD_MONOCYPHER_MAX)
		return 0;
	memcpy(out, word, at);
	out[at] = '\0';
	return at;
}

/* `n` hex digits into `out` (n / 2 bytes): 1, or 0. */
static int get_hex(const uint8_t *in, size_t n, uint8_t *out)
{
	size_t i;

	for (i = 0; i < n; i++) {
		const char *at = in[i] ? strchr(hex, in[i]) : NULL;
		uint8_t d;

		if (!at)
			return 0;
		d = (uint8_t)(at - hex);
		out[i / 2u] = (uint8_t)(i % 2u ? out[i / 2u] | d : d << 4);
	}
	return 1;
}

/* A decimal of at most 7 digits ending at `stop`: 1 with it, or 0. */
static int get_number(const uint8_t **at, const uint8_t *end, char stop, uint32_t *out)
{
	uint32_t v = 0;
	size_t digits = 0;

	while (*at < end && **at >= '0' && **at <= '9' && digits < 8u) {
		v = v * 10u + (uint32_t)(**at - '0');
		(*at)++;
		digits++;
	}
	if (!digits || digits > 7u || *at >= end || **at != (uint8_t)stop)
		return 0;
	(*at)++;
	*out = v;
	return 1;
}

int fzn_password_monocypher_check(const uint8_t *verifier, size_t verifier_len, const uint8_t *password,
                                  size_t len)
{
	static const char FIRST[] = "argon2id$m=", COMPACT[] = "a2$";
	const uint8_t *at = verifier, *end = verifier ? verifier + verifier_len : NULL;
	uint8_t salt[FZN_PASSWORD_MONOCYPHER_SALT], want[HASH_LEN], got[HASH_LEN];
	uint32_t kib, passes, hash_len;
	int same;

	if (!verifier)
		return 0;
	if (verifier_len > sizeof(COMPACT) - 1u && !memcmp(verifier, COMPACT, sizeof(COMPACT) - 1u)) {
		const size_t salt_b64 = (FZN_PASSWORD_MONOCYPHER_SALT * 8u + 5u) / 6u,
		             hash_b64 = (COMPACT_HASH_LEN * 8u + 5u) / 6u;

		at += sizeof(COMPACT) - 1u;
		if (!get_number(&at, end, '$', &kib) || !get_number(&at, end, '$', &passes)
		    || (size_t)(end - at) != salt_b64 + 1u + hash_b64 || at[salt_b64] != '$'
		    || !get_b64(at, salt_b64, salt, FZN_PASSWORD_MONOCYPHER_SALT)
		    || !get_b64(at + salt_b64 + 1u, hash_b64, want, COMPACT_HASH_LEN))
			return 0;
		hash_len = COMPACT_HASH_LEN;
	} else {
		if (verifier_len < sizeof(FIRST) - 1u || memcmp(verifier, FIRST, sizeof(FIRST) - 1u) != 0)
			return 0;
		at += sizeof(FIRST) - 1u;
		if (!get_number(&at, end, '$', &kib) || end - at < 2 || at[0] != 't' || at[1] != '=')
			return 0;
		at += 2;
		if (!get_number(&at, end, '$', &passes)
		    || (size_t)(end - at) != 2u * FZN_PASSWORD_MONOCYPHER_SALT + 1u + 2u * HASH_LEN
		    || at[2u * FZN_PASSWORD_MONOCYPHER_SALT] != '$'
		    || !get_hex(at, 2u * FZN_PASSWORD_MONOCYPHER_SALT, salt)
		    || !get_hex(at + 2u * FZN_PASSWORD_MONOCYPHER_SALT + 1u, 2u * HASH_LEN, want))
			return 0;
		hash_len = HASH_LEN;
	}
	if (!derive(password, len, salt, kib, passes, got, hash_len))
		return 0;
	same = fzn_ct_memeq(got, want, hash_len);
	fzn_wipe(got, sizeof(got));
	return same;
}
