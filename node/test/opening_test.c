/* node/opening.h, sec 2174: what two hosts agree on is one byte of an answer, what they do
 * not is there whole, what would not fit is asked alone, and each is given once. */
#include "../opening.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
static int checks;

static void check_at(int ok, int line, const char *what)
{
	checks++;
	if (!ok) {
		failures++;
		printf("  FAIL opening_test.c:%d: %s\n", line, what);
	}
}

#define CHECK(cond, what) check_at((cond) ? 1 : 0, __LINE__, (what))

/* A HASH FOR A TEST: every byte of the input in every byte out. */
static int mix_hash(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
	uint64_t h = 1469598103934665603u;
	size_t i;

	(void)ctx;
	for (i = 0; i < in_len; i++)
		h = (h ^ in[i]) * 1099511628211u;
	for (i = 0; i < out_len; i++) {
		h = (h ^ i) * 1099511628211u;
		out[i] = (uint8_t)(h >> 32);
	}
	return 1;
}

static const fzn_hash_ops_t HASH = { mix_hash, NULL };

/* A PEER THAT ANSWERS "ask X" with X repeated `long_of` times, nothing to X = '0', and counts. */
struct peer {
	size_t long_of, served;
};

static size_t serve(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply, size_t cap)
{
	struct peer *p = ctx;

	p->served++;
	if (request_len < 2u || request[1] == '0' || p->long_of > cap)
		return 0;
	memset(reply, request[1], p->long_of);
	return p->long_of;
}

static const uint8_t ASK_A[2] = { 7, 'a' }, ASK_B[2] = { 7, 'b' }, ASK_C[2] = { 7, 'c' }, ASK_0[2] = { 7, '0' };

/* THE QUESTIONS of a round: a as the peer will say it, b as it will not, c with no guess. */
static void ask_three(fzn_opening_t *o, size_t long_of)
{
	uint8_t *mine = malloc(long_of);

	if (!mine)
		return;
	memset(o, 0, sizeof(*o));
	memset(mine, 'a', long_of);
	CHECK(fzn_opening_ask(o, ASK_A, sizeof(ASK_A), mine, long_of), "a question with its answer guessed was not added");
	memset(mine, 'x', long_of);
	CHECK(fzn_opening_ask(o, ASK_B, sizeof(ASK_B), mine, long_of), "a question wrongly guessed was not added");
	CHECK(fzn_opening_ask(o, ASK_C, sizeof(ASK_C), NULL, 0u), "a question with no guess was not added");
	free(mine);
}

static int all_of(const uint8_t *bytes, size_t len, uint8_t c)
{
	size_t i;

	for (i = 0; i < len; i++)
		if (bytes[i] != c)
			return 0;
	return 1;
}

static void test_agreed_is_a_byte(void)
{
	static uint8_t query[4096], reply[65536];
	struct peer p = { 9000u, 0u };
	const uint8_t *answer = NULL;
	size_t len, got, alen = 0;
	fzn_opening_t o;

	ask_three(&o, p.long_of);
	len = fzn_opening_query(&o, &HASH, query, sizeof(query));
	CHECK(len == FZN_OPENING_HEAD_LEN + 3u * (FZN_OPENING_ASK_HEAD_LEN + 2u), "the questions are not of the schema's length");
	CHECK(query[0] == FZN_CMD_OPENING && query[1] == FZN_OPENING_QUERY && query[2] == 3u, "the questions' head is another");
	CHECK(all_of(query + len - 2u - FZN_OPENING_ASK_HEAD_LEN, FZN_OPENING_EXPECT_LEN, 0u), "no guess is not said as zeros");
	got = fzn_opening_answer(query, len, &HASH, serve, &p, reply, sizeof(reply));
	CHECK(p.served == 3u, "each question was not served once");
	CHECK(got == FZN_OPENING_HEAD_LEN + 3u * FZN_OPENING_SAID_HEAD_LEN + 2u * p.long_of,
	      "the answer agreed on crossed, or another did not");
	CHECK(fzn_opening_take(&o, reply, got), "the answer was not read");
	CHECK(o.same == 1u && o.differed == 2u && o.alone == 0u, "the answers were counted as others");
	CHECK(fzn_opening_known(&o, ASK_A, sizeof(ASK_A), &answer, &alen) && alen == p.long_of && all_of(answer, alen, 'a'),
	      "the answer agreed on is not what this host would have said");
	CHECK(fzn_opening_known(&o, ASK_B, sizeof(ASK_B), &answer, &alen) && alen == p.long_of && all_of(answer, alen, 'b'),
	      "an answer wrongly guessed is the guess and not the peer's");
	CHECK(fzn_opening_known(&o, ASK_C, sizeof(ASK_C), &answer, &alen) && alen == p.long_of && all_of(answer, alen, 'c'),
	      "the answer to a question with no guess is not the peer's");
	/* ONCE: what a later step asks again, it asks the peer as it stands then. */
	CHECK(!fzn_opening_known(&o, ASK_A, sizeof(ASK_A), &answer, &alen), "an answer was given twice");
	CHECK(!fzn_opening_known(&o, ASK_0, sizeof(ASK_0), &answer, &alen), "a question never asked is known");
	/* FORGOTTEN, what was answered and not taken is asked alone. */
	CHECK(fzn_opening_take(&o, reply, got), "the answer was not read again");
	fzn_opening_forget(&o);
	CHECK(o.n == 3u && !fzn_opening_known(&o, ASK_A, sizeof(ASK_A), &answer, &alen)
	              && !fzn_opening_known(&o, ASK_B, sizeof(ASK_B), &answer, &alen),
	      "an answer forgotten was given");
	fzn_opening_end(&o);
	CHECK(o.n == 0u, "an opening let go still holds questions");
}

static void test_no_room_is_asked_alone(void)
{
	static uint8_t query[4096], reply[4096];
	struct peer p = { 1500u, 0u };
	const uint8_t *answer = NULL;
	size_t len, got, alen = 0;
	fzn_opening_t o;

	ask_three(&o, p.long_of);
	CHECK(fzn_opening_ask(&o, ASK_0, sizeof(ASK_0), NULL, 0u), "a fourth question was not added");
	len = fzn_opening_query(&o, &HASH, query, sizeof(query));
	/* ROOM FOR ONE ANSWER WHOLE and not for two: a is a byte, b comes, c does not. */
	got = fzn_opening_answer(query, len, &HASH, serve, &p, reply, FZN_OPENING_HEAD_LEN + 4u * FZN_OPENING_SAID_HEAD_LEN + 2000u);
	CHECK(got && fzn_opening_take(&o, reply, got), "an answer short of room was not made or not read");
	CHECK(o.same == 1u && o.differed == 1u && o.alone == 2u, "what had no room, or no answer, was not left to be asked alone");
	CHECK(!fzn_opening_known(&o, ASK_C, sizeof(ASK_C), &answer, &alen), "an answer with no room is known");
	CHECK(!fzn_opening_known(&o, ASK_0, sizeof(ASK_0), &answer, &alen), "a question not answered is known");
	CHECK(fzn_opening_answer(query, len, &HASH, serve, &p, reply, FZN_OPENING_HEAD_LEN + 3u) == 0u,
	      "an answer was made where none fits");
	/* WHATEVER THE ROOM, it is kept to, and each question has its word. */
	{
		size_t cap, over = 0, unread = 0, k;

		p.long_of = 40u;
		for (cap = FZN_OPENING_HEAD_LEN + 4u * FZN_OPENING_SAID_HEAD_LEN; cap < 200u; cap++) {
			memset(reply, 0xee, 4096u);
			got = fzn_opening_answer(query, len, &HASH, serve, &p, reply, cap);
			for (k = cap; k < 1024u; k++)
				over += reply[k] != 0xeeu;
			unread += !got || got > cap || !fzn_opening_take(&o, reply, got);
		}
		CHECK(over == 0u, "an answer was written past its room");
		CHECK(unread == 0u, "an answer with little room does not say of each question what came of it");
	}
	fzn_opening_end(&o);
}

static void test_not_understood(void)
{
	static uint8_t query[4096], reply[8192];
	static const uint8_t words[] = "\x13\x03no such request";
	struct peer p = { 100u, 0u };
	const uint8_t *answer = NULL;
	uint8_t inner[2] = { FZN_CMD_OPENING, FZN_OPENING_QUERY };
	size_t len, got, alen = 0, i;
	fzn_opening_t o, two;

	ask_three(&o, p.long_of);
	/* A HOST FROM BEFORE THIS answers in words: nothing is known, and each is asked alone. */
	CHECK(!fzn_opening_take(&o, words, sizeof(words)), "words were read as an answer");
	CHECK(!fzn_opening_take(&o, NULL, 0u), "no answer was read as one");
	CHECK(!fzn_opening_known(&o, ASK_A, sizeof(ASK_A), &answer, &alen), "a guess is known though nobody confirmed it");
	len = fzn_opening_query(&o, &HASH, query, sizeof(query));
	got = fzn_opening_answer(query, len, &HASH, serve, &p, reply, sizeof(reply));
	/* THE ANSWER TO OTHER QUESTIONS, or one cut short, is none to these. */
	memset(&two, 0, sizeof(two));
	(void)fzn_opening_ask(&two, ASK_A, sizeof(ASK_A), NULL, 0u);
	CHECK(!fzn_opening_take(&two, reply, got), "an answer to three questions was read as one to one");
	for (i = 0; i < got; i++)
		CHECK(!fzn_opening_take(&o, reply, i), "an answer cut short was read");
	for (i = 0; i < len; i++)
		CHECK(!fzn_opening_answer(query, i, &HASH, serve, &p, reply, sizeof(reply)), "questions cut short were answered");
	/* `SAME` OF A QUESTION WITH NO GUESS says nothing. */
	reply[0] = FZN_CMD_OPENING, reply[1] = FZN_OPENING_ANSWER, reply[2] = 1u, reply[3] = 1u;
	memset(reply + 4, 0, 4u);
	CHECK(fzn_opening_take(&two, reply, 8u) && two.alone == 1u && !fzn_opening_known(&two, ASK_A, sizeof(ASK_A), &answer, &alen),
	      "a question with no guess was said to be as guessed");
	fzn_opening_end(&two);
	fzn_opening_end(&o);
	/* AN OPENING INSIDE AN OPENING is not served: it would nest as deep as a message is long. */
	memset(&o, 0, sizeof(o));
	(void)fzn_opening_ask(&o, inner, sizeof(inner), NULL, 0u);
	len = fzn_opening_query(&o, &HASH, query, sizeof(query));
	p.served = 0;
	got = fzn_opening_answer(query, len, &HASH, serve, &p, reply, sizeof(reply));
	CHECK(got && p.served == 0u && fzn_opening_take(&o, reply, got) && o.alone == 1u, "an opening inside an opening was served");
	fzn_opening_end(&o);
	CHECK(fzn_opening_query(&o, &HASH, query, sizeof(query)) == 0u, "no questions made a message");
	for (i = 0; i < FZN_OPENING_ASKS_MAX + 1u; i++)
		CHECK(fzn_opening_ask(&o, ASK_A, sizeof(ASK_A), NULL, 0u) == (i < FZN_OPENING_ASKS_MAX), "the last question's place is another");
	fzn_opening_end(&o);
}

int main(void)
{
	test_agreed_is_a_byte();
	test_no_room_is_asked_alone();
	test_not_understood();
	printf("opening_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
