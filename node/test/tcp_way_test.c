/* node tcp_way_test -- when a host is reached over TCP, project.md sec 1898. */

#include "../tcp_way.h"

#include <stdio.h>
#include <string.h>

static int failures;
static int checks;

#define CHECK(cond, what)                                                                      \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL tcp_way_test.c:%d: %s\n", __LINE__, what);      \
		}                                                                              \
	} while (0)

#define ROUND 60000u

int main(void)
{
	fzn_tcp_way_t moved, w;
	uint64_t t = 1000u, off = 0;
	unsigned i, tried = 0, udp = 0;

	/* A HOST THAT ANSWERS OVER UDP is never asked otherwise. */
	memset(&w, 0, sizeof(w));
	for (i = 0; i < 100u; i++, t += ROUND)
		CHECK(!fzn_tcp_way_now(&w, t) && !fzn_tcp_way_round(&w, 1, t), "asked over TCP though UDP answers");

	/* UDP STOPPED: TCP at once, and kept while it answers. */
	CHECK(!fzn_tcp_way_now(&w, t) && fzn_tcp_way_round(&w, 0, t), "no answer, and nothing tried at once");
	CHECK(fzn_tcp_way_now(&w, t) && fzn_tcp_way_now(&w, t) && !fzn_tcp_way_round(&w, 1, t), "TCP was not taken up");
	t += ROUND;
	CHECK(fzn_tcp_way_now(&w, t) && !fzn_tcp_way_round(&w, 0, t) && fzn_tcp_way_now(&w, t + ROUND), "one round lost left TCP");
	CHECK(!fzn_tcp_way_round(&w, 1, t + ROUND), "an answer asks for a round at once");

	/* UDP ASKED AGAIN, seldomer while it says nothing, and a miss costs no wait. */
	for (i = 0, udp = 0; i < 240u; i++) {
		t += ROUND;
		if (fzn_tcp_way_now(&w, t)) {
			CHECK(!fzn_tcp_way_round(&w, 1, t), "TCP answered, and a round is asked for");
		} else {
			udp++;
			CHECK(fzn_tcp_way_round(&w, 0, t) && fzn_tcp_way_now(&w, t), "UDP still silent, and not back to TCP at once");
			CHECK(!fzn_tcp_way_round(&w, 1, t), "back on TCP, and a round is asked for");
		}
	}
	CHECK(udp >= 6u && udp <= 12u, "UDP was asked again too often, or not at all");

	/* UDP BACK: found at its next asking, and TCP left. */
	for (i = 0; i < 60u; i++) {
		t += ROUND;
		(void)fzn_tcp_way_round(&w, 1, (fzn_tcp_way_now(&w, t), t));
	}
	CHECK(!w.tcp && !fzn_tcp_way_now(&w, t), "UDP answers again, and TCP is still used");

	/* A HOST THAT IS OFF: tried over TCP seldomer each time. */
	for (i = 0, off = t; i < 24u * 60u; i++) {
		t += ROUND;
		tried += fzn_tcp_way_now(&w, t) != 0;
		if (fzn_tcp_way_round(&w, 0, t) && fzn_tcp_way_now(&w, t)) {
			tried++;
			CHECK(!fzn_tcp_way_round(&w, 0, t), "silent both ways, and asked at once again");
		}
	}
	CHECK(tried >= 40u && tried <= 60u && t - off == (uint64_t)24u * 60u * ROUND, "a host off for a day was tried over TCP too often, or given up");
	/* THIS HOST ON ANOTHER NETWORK meanwhile: tried at the next round. */
	moved = w;
	CHECK(!fzn_tcp_way_round(&moved, 0, moved.tcp_at - 1u), "asked over TCP within its rest");
	moved = w;
	fzn_tcp_way_moved(&moved);
	CHECK(fzn_tcp_way_round(&moved, 0, t) && fzn_tcp_way_now(&moved, t), "on another network, and TCP still rested");
	CHECK(!fzn_tcp_way_now(&w, t) && !fzn_tcp_way_round(&w, 1, t), "it came back");
	CHECK(fzn_tcp_way_round(&w, 0, t + ROUND), "back, and what it cost while off still holds TCP back");

	/* TCP GONE AFTER IT ANSWERED: two rounds, then UDP at once. */
	CHECK(fzn_tcp_way_now(&w, t) && !fzn_tcp_way_round(&w, 1, t), "taken up again");
	CHECK(!fzn_tcp_way_round(&w, 0, t) && fzn_tcp_way_round(&w, 0, t) && !fzn_tcp_way_now(&w, t), "a dead connection was held on to");

	printf("tcp_way_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
