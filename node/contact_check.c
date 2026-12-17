/* See contact_check.h. */
#include "contact_check.h"
#include "../wire/generated/contact_pair.h"
#include "../wire/generated/contact_pair_build.h"

#include <stdio.h>
#include <string.h>

static const uint8_t DOMAIN[24] = "fuzznet contact check 1";

int fzn_contact_check_digits(const uint8_t mine[FZN_PUBKEY_LEN], const uint8_t theirs[FZN_PUBKEY_LEN],
                             const fzn_hash_ops_t *hash, char digits[FZN_CONTACT_CHECK_DIGITS + 1u])
{
	uint8_t pair[FZN_CONTACT_PAIR_CONTACT_PAIR_SIZE_MIN], h[32];
	uint32_t wrote = 0;
	int order;
	size_t i, d;

	digits[0] = '\0';
	if (!mine || !theirs || !hash || !hash->hash)
		return 0;
	order = memcmp(mine, theirs, FZN_PUBKEY_LEN);
	if (!order
	    || fzn_contact_pair_contact_pair_build(pair, sizeof(pair), DOMAIN, order < 0 ? mine : theirs,
	                                           order < 0 ? theirs : mine, &wrote)
	               != SITU_OK
	    || !hash->hash(hash->ctx, h, sizeof(h), pair, wrote))
		return 0;
	/* THE HASH AS ONE NUMBER, its last sixty digits: divided by ten, a digit a time. */
	for (d = FZN_CONTACT_CHECK_DIGITS; d-- > 0;) {
		unsigned rest = 0;

		for (i = 0; i < sizeof(h); i++) {
			rest = (rest << 8) | h[i];
			h[i] = (uint8_t)(rest / 10u);
			rest %= 10u;
		}
		digits[d] = (char)('0' + rest);
	}
	digits[FZN_CONTACT_CHECK_DIGITS] = '\0';
	return 1;
}

uint64_t fzn_contact_checked_read(const uint8_t *value, size_t len, const char *digits)
{
	uint64_t seconds = 0;
	size_t i;

	for (i = 0; i < len && value[i] >= '0' && value[i] <= '9'; i++) {
		if (seconds > UINT64_MAX / 100u)
			return 0;
		seconds = seconds * 10u + (uint64_t)(value[i] - '0');
	}
	if (!i || i >= len || value[i] != ' ' || len - i - 1u != FZN_CONTACT_CHECK_DIGITS
	    || strlen(digits) != FZN_CONTACT_CHECK_DIGITS
	    || memcmp(value + i + 1u, digits, FZN_CONTACT_CHECK_DIGITS) != 0)
		return 0;
	return seconds;
}

size_t fzn_contact_checked_write(uint64_t seconds, const char *digits, char *out, size_t cap)
{
	int n;

	if (!seconds || strlen(digits) != FZN_CONTACT_CHECK_DIGITS)
		return 0;
	n = snprintf(out, cap, "%llu %s", (unsigned long long)seconds, digits);
	return n > 0 && (size_t)n < cap ? (size_t)n : 0u;
}
