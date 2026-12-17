/* See spare.h. */

#include "spare.h"

#include <string.h>

#include "../constant_time/constant_time.h"
#include "../hex/base32.h"

#define CHECK_LEN 4u
#define PREFIX_LEN (sizeof(FZN_SPARE_PREFIX) - 1u)

_Static_assert(FZN_SPARE_TEXT_LEN == PREFIX_LEN + FZN_BASE32_LEN(FZN_SIGN_SEED_LEN + CHECK_LEN), "a spare's text is as long as it says");

static int check_of(const uint8_t *seed, const fzn_hash_ops_t *hash, uint8_t out[CHECK_LEN])
{
	uint8_t in[13u + FZN_SIGN_SEED_LEN], digest[32];
	int ok;

	memcpy(in, "fuzznet spare", 13u);
	memcpy(in + 13u, seed, FZN_SIGN_SEED_LEN);
	ok = hash && hash->hash && hash->hash(hash->ctx, digest, sizeof(digest), in, sizeof(in));
	if (ok)
		memcpy(out, digest, CHECK_LEN);
	fzn_wipe(in, sizeof(in));
	fzn_wipe(digest, sizeof(digest));
	return ok;
}

int fzn_spare_write(const uint8_t seed[FZN_SIGN_SEED_LEN], const fzn_hash_ops_t *hash, char out[FZN_SPARE_TEXT_LEN + 1u])
{
	uint8_t raw[FZN_SIGN_SEED_LEN + CHECK_LEN];
	int ok;

	memcpy(raw, seed, FZN_SIGN_SEED_LEN);
	ok = check_of(seed, hash, raw + FZN_SIGN_SEED_LEN);
	if (ok) {
		memcpy(out, FZN_SPARE_PREFIX, PREFIX_LEN);
		(void)fzn_base32_encode(raw, sizeof(raw), out + PREFIX_LEN);
		out[FZN_SPARE_TEXT_LEN] = '\0';
	}
	fzn_wipe(raw, sizeof(raw));
	return ok;
}

const char *fzn_spare_read(const char *text, size_t len, const fzn_hash_ops_t *hash, uint8_t seed[FZN_SIGN_SEED_LEN])
{
	char kept[FZN_SPARE_TEXT_LEN];
	uint8_t raw[FZN_SIGN_SEED_LEN + CHECK_LEN], check[CHECK_LEN];
	const char *why = NULL;
	size_t i, n = 0, got = 0;

	for (i = 0; i < len; i++) {
		char c = text[i];

		if (c == ' ' || c == '-' || c == '\t' || c == '\r' || c == '\n')
			continue;
		if (c >= 'a' && c <= 'z')
			c = (char)(c - 'a' + 'A');
		/* READ OFF PAPER: no 0, 1 or 8 is ever written, and these are what they look like. */
		if (n >= PREFIX_LEN)
			c = (char)(c == '0' ? 'O' : c == '1' ? 'I' : c == '8' ? 'B' : c);
		if (n == sizeof(kept)) {
			n++;
			break;
		}
		kept[n++] = c;
	}
	if (n < PREFIX_LEN || memcmp(kept, FZN_SPARE_PREFIX, PREFIX_LEN) != 0)
		why = "a spare's text begins with " FZN_SPARE_PREFIX;
	else if (n != sizeof(kept))
		why = n < sizeof(kept) ? "that spare's text is too short: some of it is missing" : "that spare's text is too long";
	else if (!fzn_base32_decode(kept + PREFIX_LEN, n - PREFIX_LEN, raw, sizeof(raw), &got) || got != sizeof(raw)
	         || !check_of(raw, hash, check) || memcmp(check, raw + FZN_SIGN_SEED_LEN, CHECK_LEN) != 0)
		why = "a letter or digit of that spare's text is wrong: read it again";
	else
		memcpy(seed, raw, FZN_SIGN_SEED_LEN);
	fzn_wipe(raw, sizeof(raw));
	fzn_wipe(kept, sizeof(kept));
	return why;
}
