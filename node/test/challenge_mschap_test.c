/* node/challenge_mschap.h against RFC 2759 sec 9.2's worked example, RFC
 * 1320's MD4 vectors by way of the secret, and passwords past ASCII. */

#include "../challenge_mschap.h"
#include "challenge_mschap_vectors.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                             \
	do {                                                                                          \
		checks++;                                                                             \
		if (!(cond)) {                                                                        \
			failures++;                                                                   \
			fprintf(stderr, "  FAIL challenge_mschap_test.c:%d: %s\n", __LINE__, what);    \
		}                                                                                     \
	} while (0)

static int is(const uint8_t *got, size_t n, const char *hex)
{
	char said[129];
	size_t i;

	for (i = 0; i < n; i++)
		(void)snprintf(said + 2u * i, 3u, "%02x", got[i]);
	return strcmp(said, hex) == 0;
}

static int secret_is(const char *password, const char *hex)
{
	uint8_t s[16];

	return fzn_challenge_mschap.secret((const uint8_t *)password, strlen(password), s) && is(s, 16u, hex);
}

int main(void)
{
	static const uint8_t challenge[8] = { 0xD0, 0x2E, 0x43, 0x86, 0xBC, 0xE9, 0x12, 0x26 };
	static const uint8_t answer[24] = { 0x82, 0x30, 0x9E, 0xCD, 0x8D, 0x70, 0x8B, 0x5E,
		                            0xA0, 0x8F, 0xAA, 0x39, 0x81, 0xCD, 0x83, 0x54,
		                            0x42, 0x33, 0x11, 0x4A, 0x3D, 0x85, 0xD6, 0xDF };
	const fzn_node_auth_form_t *f = &fzn_challenge_mschap;
	uint8_t s[16], proof[16], bad[24], zero[16] = { 0 };
	size_t i;
	int wrong = 0;

	CHECK(!strcmp(f->name, "mschap") && f->secret_len == 16u && f->challenge_len == 8u && f->answer_len == 24u
	              && f->proof_len == 16u,
	      "the form's name or lengths moved");
	CHECK(secret_is("clientPass", "44ebba8d5312b8d611474411f56989ae"), "RFC 2759's password hash differs");
	CHECK(f->secret((const uint8_t *)"clientPass", 10u, s) && f->check(s, challenge, answer, proof),
	      "RFC 2759's response was refused");
	CHECK(is(proof, 16u, "41c00c584bd2d91c4017a2a12fa59f3f"), "RFC 2759's password hash's hash differs");
	/* EVERY BIT OF THE ANSWER COUNTS, and a refusal proves nothing. */
	for (i = 0; i < 192u; i++) {
		memcpy(bad, answer, sizeof(bad));
		bad[i / 8u] ^= (uint8_t)(1u << (i % 8u));
		wrong += f->check(s, challenge, bad, proof) || memcmp(proof, zero, 16u) != 0;
	}
	CHECK(!wrong, "an answer a bit off was taken, or its refusal gave the proof");
	s[15] ^= 1u;
	CHECK(!f->check(s, challenge, answer, proof), "another password's answer was taken");

	/* THE EMPTY MESSAGE, RFC 1320's first vector; then lengths either side
	 * of MD4's padding, against OpenSSL 3's legacy MD4. */
	CHECK(secret_is("", "31d6cfe0d16ae931b73c59d7e0c089c0"), "the MD4 of nothing differs");
	CHECK(secret_is("password", "8846f7eaee8fb117ad06bdd830b7586c"), "the best known of them differs");
	for (i = 0; i < sizeof(VECTORS) / sizeof(VECTORS[0]); i++)
		CHECK(secret_is(VECTORS[i].password, VECTORS[i].secret), VECTORS[i].password);
	{
		static const char *const NOT_UTF8[] = { "\xff", "a\xc3", "\xc0\xaf", "\xed\xa0\x80", "\xf4\x90\x80\x80",
			                                "\xe2\x82", "\x80", "\xf0\x80\x80\x80", "\xc3(" };

		for (i = 0; i < sizeof(NOT_UTF8) / sizeof(NOT_UTF8[0]); i++)
			CHECK(!f->secret((const uint8_t *)NOT_UTF8[i], strlen(NOT_UTF8[i]), s),
			      "a password that is no UTF-8 had a secret");
	}
	if (failures) {
		fprintf(stderr, "challenge_mschap_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("challenge_mschap_test: all %d checks passed\n", checks);
	return 0;
}
