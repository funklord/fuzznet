/* spare_test -- a spare's text, as it is written, copied by hand and typed in again. */
#include "../spare.h"
#include "../../session/hash_monocypher.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                  \
	do {                                                                               \
		checks++;                                                                  \
		if (!(cond)) {                                                             \
			failures++;                                                        \
			fprintf(stderr, "  FAIL spare_test.c:%d: %s\n", __LINE__, what);   \
		}                                                                          \
	} while (0)

int main(void)
{
	fzn_hash_ops_t hash;
	uint8_t seed[FZN_SIGN_SEED_LEN], back[FZN_SIGN_SEED_LEN];
	char text[FZN_SPARE_TEXT_LEN + 1u], typed[2u * FZN_SPARE_TEXT_LEN];
	size_t i, n;
	int missed = 0;

	fzn_hash_monocypher_init(&hash);
	for (i = 0; i < sizeof(seed); i++)
		seed[i] = (uint8_t)(i * 37u + 11u);
	CHECK(fzn_spare_write(seed, &hash, text) && strlen(text) == FZN_SPARE_TEXT_LEN && !strncmp(text, "FZS1:", 5u), "a spare is not its text");
	CHECK(!fzn_spare_read(text, strlen(text), &hash, back) && !memcmp(seed, back, sizeof(seed)), "a spare does not read back");
	/* AS SOMEBODY WRITES IT: in fours, small letters, a line's end in it, O as 0. */
	for (i = 0, n = 0; i < FZN_SPARE_TEXT_LEN; i++) {
		char c = (char)tolower((unsigned char)text[i]);

		typed[n++] = i >= 5u && c == 'o' ? '0' : i >= 5u && c == 'i' ? '1' : c;
		if (i >= 5u && i % 4u == 0u)
			typed[n++] = i % 16u ? ' ' : '\n';
	}
	memset(back, 0, sizeof(back));
	CHECK(!fzn_spare_read(typed, n, &hash, back) && !memcmp(seed, back, sizeof(seed)), "one copied by hand does not read");
	/* ANY ONE LETTER WRONG is said, and none is taken for another spare. */
	for (i = 5u; i < FZN_SPARE_TEXT_LEN; i++) {
		char was = text[i];

		text[i] = was == 'Q' ? 'R' : 'Q';
		missed += fzn_spare_read(text, strlen(text), &hash, back) == NULL;
		text[i] = was;
	}
	CHECK(!missed, "a wrong letter is taken");
	CHECK(strstr(fzn_spare_read(text, strlen(text) - 1u, &hash, back), "too short") && strstr(fzn_spare_read("FZI1:ABCD", 9u, &hash, back), "FZS1")
	              && strstr(fzn_spare_read("", 0u, &hash, back), "FZS1"),
	      "what is wrong with one is not said");
	(void)snprintf(typed, sizeof(typed), "%sA", text);
	CHECK(strstr(fzn_spare_read(typed, strlen(typed), &hash, back), "too long"), "one too long is taken");
	printf("spare_test: %d checks, %d failure(s)\n", checks, failures);
	return failures != 0;
}
