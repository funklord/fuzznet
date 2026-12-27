/*
 * A fuzz harness for the two layers a request from another host is read
 * through before anything knows who may send it what: the envelopes naming its
 * causes and its rule (`fzn_cause_open`, `fzn_cause_unwrap`, secs 462 and 2068),
 * and a procedure's ask whose answer may be wide (`fzn_node_rrpc_wide_read`,
 * sec 2082).
 *
 * THE PEER LIES BY MUTATION: a well-formed ask, in no envelope, one or both,
 * then bits flipped, cut short, grown, or a byte set, with even odds.
 *
 * THE PROPERTIES, each message in an allocation of exactly its length, so that a
 * read past it is the sanitizer's to say:
 *   1. WHAT WAS WRITTEN READS BACK: the rule, the names, the ask's every field.
 *   2. WHAT A READER POINTS AT IS INSIDE THE MESSAGE, whatever was bent, and an
 *      envelope read never holds an empty request.
 *   3. A BENT ASK THAT READS WRITES AGAIN as the bytes it was read from: there
 *      is one way to say each, so no two hosts read one ask differently.
 *   4. THE TWO READERS OF AN ENVELOPE AGREE on the request inside.
 *
 * FLOORS: a run in which no bent message was still read, or none refused, has
 * not tested what it claims.
 *
 * HOW IT TERMINATES: fixed loops, no forks, no files.
 */
#include "../rrpc_binary.h"
#include "../../log/cause.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FUZZ_DEFAULT_CASES 20000u
#define FUZZ_MIN_CASES 1000u
#define ARGS_MAX 300u
#define MSG_MAX 1024u

static int failures;

static void fail(const char *what, unsigned long c)
{
	failures++;
	if (failures <= 10)
		fprintf(stderr, "  FAIL ask_wide_fuzz.c: case %lu: %s\n", c, what);
}

static uint64_t state = 0x9e3779b97f4a7c15ull;

static uint64_t next(void)
{
	state ^= state << 13;
	state ^= state >> 7;
	state ^= state << 17;
	return state;
}

static size_t below(size_t n)
{
	return (size_t)(next() % n);
}

static int inside(const uint8_t *at, size_t n, const uint8_t *msg, size_t len)
{
	return n == 0u || (at >= msg && n <= len && at <= msg + (len - n));
}

static size_t bend(uint8_t *msg, size_t len)
{
	size_t i, n = 1u + below(4u);

	for (i = 0; i < n && len; i++) {
		switch (below(4u)) {
		case 0:
			msg[below(len)] ^= (uint8_t)(1u << below(8u));
			break;
		case 1:
			len = below(len) + 1u;
			break;
		case 2:
			if (len < MSG_MAX)
				msg[len++] = (uint8_t)next();
			break;
		default:
			msg[below(len < 24u ? len : 24u)] = (uint8_t)next();
			break;
		}
	}
	return len;
}

static void name_made(fzn_entry_name_t *n)
{
	memset(n, 0, sizeof(*n));
	n->machine[0] = (uint8_t)next();
	strcpy(n->user, "funk");
	strcpy(n->program, "fuzznetd");
	n->pid = (uint32_t)next();
	n->start_ms = next() >> 20;
	n->position = next() >> 20;
}

int main(int argc, char **argv)
{
	unsigned long cases = argc > 1 ? strtoul(argv[1], NULL, 10) : FUZZ_DEFAULT_CASES;
	unsigned long c, bent_read = 0, bent_refused = 0, bent_opened = 0;

	if (cases < FUZZ_MIN_CASES)
		cases = FUZZ_MIN_CASES;
	for (c = 0; c < cases; c++) {
		static uint8_t args[ARGS_MAX], ask[MSG_MAX], one[MSG_MAX], both[MSG_MAX], again[MSG_MAX];
		static const char NAMES[] = "abcdefghijklmnopqrstuvwxyz0123456789";
		static const char *const CLAIMS[] = { "", "kitchen", "a-claim-of-thirty-two-bytes-long" };
		const char *claim = CLAIMS[below(3u)];
		const size_t name_len = 1u + below(32u), args_len = below(ARGS_MAX + 1u);
		const uint32_t room = (uint32_t)next() | 1u;
		const int ruled = (int)below(2u), named = (int)below(2u), bent = (int)below(2u);
		uint8_t name[32], rule[FZN_CAUSE_RULE_LEN], got_rule[FZN_CAUSE_RULE_LEN], *msg;
		fzn_entry_name_t cause, origin, got_cause, got_origin;
		const uint8_t *inner = NULL, *unwrapped = NULL, *from = ask;
		size_t i, len, inner_len = 0, unwrapped_len = 0;
		int got_ruled = 0, got_named = 0;
		fzn_node_rrpc_wide_t w;
		fzn_cause_err_t err, err2;

		for (i = 0; i < name_len; i++)
			name[i] = (uint8_t)NAMES[below(sizeof(NAMES) - 1u)];
		for (i = 0; i < args_len; i++)
			args[i] = (uint8_t)next();
		for (i = 0; i < sizeof(rule); i++)
			rule[i] = (uint8_t)next();
		name_made(&cause);
		name_made(&origin);
		len = fzn_node_rrpc_wide_write(name, name_len, room, claim, args, args_len, ask, sizeof(ask));
		if (!len) {
			fail("a well-formed ask was not written", c);
			continue;
		}
		if (named) {
			if (fzn_cause_wrap(&cause, &origin, from, len, one, sizeof(one), &len) != FZN_CAUSE_OK)
				fail("an ask did not go into an envelope of its causes", c);
			from = one;
		}
		if (ruled) {
			if (fzn_cause_wrap_rule(rule, from, len, both, sizeof(both), &len) != FZN_CAUSE_OK)
				fail("an ask did not go into an envelope of its rule", c);
			from = both;
		}
		memmove(again, from, len);
		if (bent)
			len = bend(again, len);
		if (!(msg = malloc(len ? len : 1u))) {
			fail("no memory", c);
			break;
		}
		memcpy(msg, again, len);
		err = fzn_cause_open(msg, len, got_rule, &got_ruled, &got_cause, &got_origin, &got_named, &inner, &inner_len);
		err2 = fzn_cause_unwrap(msg, len, &got_cause, &got_origin, &unwrapped, &unwrapped_len);
		if (err == FZN_CAUSE_OK && (!inner_len || !inside(inner, inner_len, msg, len)))
			fail("an envelope was read with nothing in it, or what is in it outside it", c);
		if (err != err2 || (err == FZN_CAUSE_OK && (inner != unwrapped || inner_len != unwrapped_len)))
			fail("the two readers of an envelope do not agree", c);
		if (!bent && (err != (ruled || named ? FZN_CAUSE_OK : FZN_CAUSE_NONE)
		              || (err == FZN_CAUSE_OK
		                  && (got_ruled != ruled || got_named != named || (ruled && memcmp(rule, got_rule, sizeof(rule)))
		                      || (named && (got_cause.position != cause.position || got_origin.pid != origin.pid))))))
			fail("an envelope did not read back as written", c);
		bent_opened += bent && err == FZN_CAUSE_OK;
		if (err == FZN_CAUSE_NONE) {
			inner = msg;
			inner_len = len;
		}
		memset(&w, 0, sizeof(w));
		if (err != FZN_CAUSE_ERR_MALFORMED && fzn_node_rrpc_wide_read(inner, inner_len, &w)) {
			char said[33];
			size_t n;

			bent_read += (unsigned long)bent;
			if (!inside(w.name, w.name_len, inner, inner_len) || !inside(w.claim, w.claim_len, inner, inner_len)
			    || !inside(w.args, w.args_len, inner, inner_len) || !w.name_len || w.name_len > 32u
			    || w.claim_len > 32u || !w.room) {
				fail("an ask was read with a field outside it or past its bound", c);
			} else {
				memcpy(said, w.claim, w.claim_len);
				said[w.claim_len] = '\0';
				n = fzn_node_rrpc_wide_write(w.name, w.name_len, w.room, said, w.args, w.args_len, again,
				                             sizeof(again));
				if (n != inner_len || memcmp(again, inner, n) != 0)
					fail("an ask read does not write again as the bytes it was read from", c);
			}
			if (!bent && (w.room != room || w.name_len != name_len || memcmp(w.name, name, name_len)
			              || w.claim_len != strlen(claim) || w.args_len != args_len
			              || (args_len && memcmp(w.args, args, args_len))))
				fail("an ask did not read back as written", c);
		} else {
			bent_refused += (unsigned long)bent;
			if (!bent)
				fail("a well-formed ask was refused", c);
		}
		free(msg);
	}
	if (bent_read < cases / 50u || bent_refused < cases / 50u || bent_opened < cases / 50u)
		fail("too few bent messages were read, or refused, to have tested anything", cases);
	printf("ask_wide_fuzz: %lu cases, bent: %lu read, %lu refused, %lu envelope(s) opened; %d failure(s)\n", cases,
	       bent_read, bent_refused, bent_opened, failures);
	return failures ? 1 : 0;
}
