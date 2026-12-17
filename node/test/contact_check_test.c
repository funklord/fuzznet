/* The number two contacts compare, sec 1873: one at both ends, two with somebody between. */
#include "../contact_check.h"
#include "../../session/hash_monocypher.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define ok(cond, what) \
	do { \
		checks++; \
		if (!(cond)) { \
			failures++; \
			printf("  FAIL contact_check_test.c:%d: %s\n", __LINE__, what); \
		} \
	} while (0)

static int broken_hash(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
	(void)ctx;
	(void)out;
	(void)out_len;
	(void)in;
	(void)in_len;
	return 0;
}

int main(void)
{
	const fzn_hash_ops_t broken = { broken_hash, NULL };
	fzn_hash_ops_t hash;
	uint8_t a[32], b[32], m[32], bytes[88];
	char ab[61], ba[61], am[61], mb[61], again[61];
	char value[FZN_CONTACT_CHECKED_VALUE_MAX + 1u];
	size_t i, n;
	unsigned seen = 0;

	fzn_hash_monocypher_init(&hash);
	memset(a, 0x11, sizeof(a));
	memset(b, 0x22, sizeof(b));
	memset(m, 0x33, sizeof(m));
	ok(fzn_contact_check_digits(a, b, &hash, ab) && fzn_contact_check_digits(b, a, &hash, ba) && strcmp(ab, ba) == 0,
	   "two contacts have two numbers");
	ok(strlen(ab) == 60u && strspn(ab, "0123456789") == 60u, "the number is not sixty digits");
	for (i = 0; i < 60u; i++)
		seen |= 1u << (ab[i] - '0');
	ok(seen == 0x3ffu, "sixty digits of a hash miss one of the ten");
	/* SOMEBODY BETWEEN: A holds M as B, B holds M as A. */
	ok(fzn_contact_check_digits(a, m, &hash, am) && fzn_contact_check_digits(b, m, &hash, mb) && strcmp(am, mb) != 0
	           && strcmp(am, ab) != 0,
	   "with somebody between, the two ends see one number");
	/* WORKED OUT APART, from the bytes: the hash as one number, its last digits. */
	memcpy(bytes, "fuzznet contact check 1", 24u);
	memcpy(bytes + 24, a, 32u);
	memcpy(bytes + 56, b, 32u);
	{
		uint8_t h[32];
		unsigned rest = 0;

		(void)hash.hash(hash.ctx, h, sizeof(h), bytes, sizeof(bytes));
		for (i = 0; i < 32u; i++)
			rest = (rest * 256u + h[i]) % 100000u;
		ok((unsigned)((ab[55] - '0') * 10000 + (ab[56] - '0') * 1000 + (ab[57] - '0') * 100 + (ab[58] - '0') * 10 + ab[59] - '0') == rest,
		   "the number is not the hash's");
	}
	ok(!fzn_contact_check_digits(a, a, &hash, again) && !again[0], "somebody is compared with themselves");
	ok(!fzn_contact_check_digits(a, b, &broken, again) && !again[0], "a hash that failed gave a number");

	n = fzn_contact_checked_write(1797000000u, ab, value, sizeof(value));
	ok(n == 71u && fzn_contact_checked_read((const uint8_t *)value, n, ab) == 1797000000u, "checked does not read back");
	ok(!fzn_contact_checked_read((const uint8_t *)value, n, am), "one who goes by another key is still checked");
	ok(!fzn_contact_checked_read((const uint8_t *)value, n - 1u, ab) && !fzn_contact_checked_read((const uint8_t *)ab, 60u, ab)
	           && !fzn_contact_checked_read((const uint8_t *)"", 0u, ab),
	   "what is no check reads as one");
	ok(!fzn_contact_checked_write(0u, ab, value, sizeof(value)) && !fzn_contact_checked_write(1u, ab, value, 10u), "no time, or no room, was written");
	printf("contact_check_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
