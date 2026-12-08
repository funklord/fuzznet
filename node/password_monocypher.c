/* A password's verifier: Argon2id by Monocypher. node/password_monocypher.h. */

#include "password_monocypher.h"

#include <monocypher.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../constant_time/constant_time.h"

#define HASH_LEN 32u
/* Past this a verifier's cost is refused: 1 GiB, 16 passes. A row
 * written past the verbs must not make a check take the machine. */
#define KIB_MAX 1048576u
#define PASSES_MAX 16u

static const char hex[] = "0123456789abcdef";

static int derive(const uint8_t *password, size_t len, const uint8_t *salt, uint32_t kib,
                  uint32_t passes, uint8_t hash[HASH_LEN])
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
	crypto_argon2(hash, HASH_LEN, work, config, inputs, crypto_argon2_no_extras);
	fzn_wipe(work, (size_t)kib * 1024u);
	free(work);
	return 1;
}

static void put_hex(char *out, const uint8_t *in, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++) {
		out[2u * i] = hex[in[i] >> 4];
		out[2u * i + 1u] = hex[in[i] & 15u];
	}
}

size_t fzn_password_monocypher_make(const uint8_t *password, size_t len,
                            const uint8_t salt[FZN_PASSWORD_MONOCYPHER_SALT], uint32_t kib,
                            uint32_t passes, char *out, size_t cap)
{
	uint8_t hash[HASH_LEN];
	char s[2u * FZN_PASSWORD_MONOCYPHER_SALT + 1u], h[2u * HASH_LEN + 1u];
	int n;

	if (!salt || !out || !derive(password, len, salt, kib, passes, hash))
		return 0;
	put_hex(s, salt, FZN_PASSWORD_MONOCYPHER_SALT);
	s[sizeof(s) - 1u] = '\0';
	put_hex(h, hash, HASH_LEN);
	h[sizeof(h) - 1u] = '\0';
	fzn_wipe(hash, sizeof(hash));
	n = snprintf(out, cap, "argon2id$m=%u$t=%u$%s$%s", kib, passes, s, h);
	return n > 0 && (size_t)n < cap ? (size_t)n : 0u;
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
	static const char HEAD[] = "argon2id$m=";
	const uint8_t *at = verifier, *end = verifier ? verifier + verifier_len : NULL;
	uint8_t salt[FZN_PASSWORD_MONOCYPHER_SALT], want[HASH_LEN], got[HASH_LEN];
	uint32_t kib, passes;
	int same;

	if (!verifier || verifier_len < sizeof(HEAD) - 1u
	    || memcmp(verifier, HEAD, sizeof(HEAD) - 1u) != 0)
		return 0;
	at += sizeof(HEAD) - 1u;
	if (!get_number(&at, end, '$', &kib) || end - at < 2 || at[0] != 't' || at[1] != '=')
		return 0;
	at += 2;
	if (!get_number(&at, end, '$', &passes)
	    || (size_t)(end - at) != 2u * FZN_PASSWORD_MONOCYPHER_SALT + 1u + 2u * HASH_LEN
	    || at[2u * FZN_PASSWORD_MONOCYPHER_SALT] != '$' || !get_hex(at, 2u * FZN_PASSWORD_MONOCYPHER_SALT, salt)
	    || !get_hex(at + 2u * FZN_PASSWORD_MONOCYPHER_SALT + 1u, 2u * HASH_LEN, want))
		return 0;
	if (!derive(password, len, salt, kib, passes, got))
		return 0;
	same = fzn_ct_memeq(got, want, HASH_LEN);
	fzn_wipe(got, sizeof(got));
	return same;
}
