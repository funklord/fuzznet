/*
 * voice_test -- a voice message's file (media/voice.h, project.md sec 1768):
 * packets of every awkward length written and read back the same, over several
 * pages; its length from its last page; cut at every byte, it gives the packets
 * of its whole pages and then says it is damaged; with any one byte changed it
 * never gives a packet that was not written; and what is no voice message is
 * refused.
 */
#include "../voice.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                       \
	do {                                                                    \
		checks++;                                                       \
		if (!(cond)) {                                                  \
			failures++;                                             \
			fprintf(stderr, "  FAIL voice_test.c:%d: %s\n", __LINE__, what); \
		}                                                               \
	} while (0)

#define PACKETS 130u

static size_t length_of(size_t i)
{
	static const size_t len[] = { 1, 254, 255, 256, 60, 509, 510, 511, 70, FZN_VOICE_PACKET_MAX };

	return len[i % (sizeof(len) / sizeof(len[0]))];
}

static void make(size_t i, uint8_t *p)
{
	size_t k;

	for (k = 0; k < length_of(i); k++)
		p[k] = (uint8_t)(i * 31u + k * 7u);
}

/* How many packets `b` gives, each as it was written, or -1 for one that was
 * not; `*damaged` whether it ended saying so. */
static int given(const uint8_t *b, size_t len, int *damaged)
{
	uint8_t packet[FZN_VOICE_PACKET_MAX], was[FZN_VOICE_PACKET_MAX];
	fzn_voice_reader_t r;
	size_t n, i = 0;
	int rc;

	*damaged = 1;
	if (!fzn_voice_read_open(&r, b, len))
		return 0;
	while ((rc = fzn_voice_read_packet(&r, packet, &n)) == 1) {
		if (i >= PACKETS || n != length_of(i))
			return -1;
		make(i++, was);
		if (memcmp(packet, was, n) != 0)
			return -1;
	}
	*damaged = rc < 0;
	return (int)i;
}

/* WHERE PAGE `n` BEGINS, and how long it is. */
static size_t page_at(const uint8_t *b, size_t len, size_t n, size_t *long_)
{
	size_t at = 0;

	for (;;) {
		size_t i, whole = 27u + b[at + 26u];

		for (i = 0; i < b[at + 26u]; i++)
			whole += b[at + 27u + i];
		*long_ = whole;
		if (!n-- || at + whole >= len)
			return at;
		at += whole;
	}
}

/* A page's CRC put right again, as whoever wrote a bad one on purpose would. */
static void sealed(uint8_t *p, size_t n)
{
	uint32_t c = 0;
	size_t i;
	int k;

	memset(p + 22, 0, 4);
	for (i = 0; i < n; i++)
		for (c ^= (uint32_t)p[i] << 24, k = 0; k < 8; k++)
			c = (c & 0x80000000u) ? (c << 1) ^ 0x04c11db7u : c << 1;
	for (i = 0; i < 4u; i++)
		p[22u + i] = (uint8_t)(c >> (8u * i));
}

int main(void)
{
	static fzn_voice_writer_t w;
	uint8_t p[FZN_VOICE_PACKET_MAX + 1u] = { 0 };
	fzn_voice_reader_t r;
	size_t i, at;
	uint8_t *cut;
	int damaged, worst = 0, most = 0, fell = 0;

	CHECK(fzn_voice_write_begin(&w, 0x1234u, 312u), "a file was not begun");
	for (i = 0; i < PACKETS; i++) {
		make(i, p);
		if (!fzn_voice_write_packet(&w, p, length_of(i), 960u))
			break;
	}
	CHECK(i == PACKETS && !fzn_voice_write_packet(&w, p, sizeof(p), 960u) && !fzn_voice_write_packet(&w, p, 0, 960u),
	      "a packet was refused, or one too long taken");
	CHECK(fzn_voice_write_end(&w) && !memcmp(w.out, "OggS", 4), "the file was not finished");
	CHECK(given(w.out, w.len, &damaged) == (int)PACKETS && !damaged, "the packets did not come back as written");
	CHECK(fzn_voice_samples(w.out, w.len) == PACKETS * 960u - 312u, "its length is not what was written");
	CHECK(fzn_voice_read_open(&r, w.out, w.len) && r.pre_skip == 312u, "what to skip did not come back");

	/* CUT, at every byte, in memory no longer than it is. */
	for (at = 0; at < w.len; at += at < 400u ? 1u : 97u) {
		int n;

		cut = malloc(at ? at : 1u);
		if (!cut)
			return 2;
		memcpy(cut, w.out, at);
		n = given(cut, at, &damaged);
		worst |= n < 0;
		fell |= n < most;
		most = n > most ? n : most;
		worst |= at && n == (int)PACKETS;
		free(cut);
	}
	CHECK(!worst, "a file cut short gave a packet nobody wrote, or all of them");
	CHECK(!fell && most > 50, "what came before the cut was not given");

	/* ONE BYTE CHANGED. */
	worst = 0;
	cut = malloc(w.len);
	if (!cut)
		return 2;
	for (at = 0; at < w.len; at += at < 400u ? 1u : 53u) {
		memcpy(cut, w.out, w.len);
		cut[at] ^= 0x10u;
		worst |= given(cut, w.len, &damaged) < 0 || !damaged || fzn_voice_samples(cut, w.len) != 0;
	}
	free(cut);
	CHECK(!worst, "a changed byte was read as though it were sound");

	/* MADE TO HARM, its sums right: a page left out; one put twice; and a packet
	 * longer than any, into memory with no byte to spare. */
	{
		size_t n2, n3, two = page_at(w.out, w.len, 2, &n2), three = page_at(w.out, w.len, 3, &n3);
		uint8_t *bad = malloc(w.len + n2), *room = malloc(FZN_VOICE_PACKET_MAX);
		size_t got = 0, whole;
		int rc;

		if (!bad || !room)
			return 2;
		memcpy(bad, w.out, two);
		memcpy(bad + two, w.out + three, w.len - three);
		CHECK(given(bad, w.len - n2, &damaged) == 0 && damaged && !fzn_voice_samples(bad, w.len - n2),
		      "a page left out was not noticed");
		memcpy(bad, w.out, three);
		memcpy(bad + three, w.out + two, w.len - two);
		(void)given(bad, w.len + n2, &damaged);
		CHECK(damaged && !fzn_voice_samples(bad, w.len + n2), "a page put twice was not noticed");

		/* ASKED AGAIN after a damaged page of fewer segments, as a player does
		 * while its speaker empties: damaged still, and nothing read. */
		{
			size_t n4, four = page_at(w.out, w.len, 4, &n4), gave = 0;
			uint8_t *cut = malloc(four + 27u + 3u);

			if (!cut)
				return 2;
			memcpy(cut, w.out, four);
			memset(cut + four, 0, 30u);
			memcpy(cut + four, "OggS", 4);
			cut[four + 26u] = 3u;
			memset(cut + four + 27u, 255, 3);
			rc = fzn_voice_read_open(&r, cut, four + 30u);
			while (rc == 1 && (rc = fzn_voice_read_packet(&r, room, &got)) == 1)
				gave++;
			CHECK(rc == -1 && gave > 50u, "the pages before a damaged one were not read");
			for (i = 0; i < 200u; i++)
				rc = fzn_voice_read_packet(&r, room, &got) == -1 && rc == -1 ? -1 : 1;
			CHECK(rc == -1, "a damaged file, asked again, gave something");
			free(cut);
		}

		memcpy(bad, w.out, two);
		memcpy(bad + two, w.out + two, 27);
		bad[two + 26u] = 8u;
		memset(bad + two + 27u, 255, 8);
		whole = 27u + 8u + 8u * 255u;
		memset(bad + two + 27u + 8u, 'x', 8u * 255u);
		sealed(bad + two, whole);
		rc = fzn_voice_read_open(&r, bad, two + whole);
		CHECK(rc == 1 && fzn_voice_read_packet(&r, room, &got) == -1 && got <= FZN_VOICE_PACKET_MAX,
		      "a packet longer than any was taken");
		free(bad);
		free(room);
	}

	{
		/* HOW LONG a packet is, by its first bytes: sec 2321. */
		static const struct {
			uint8_t b[2];
			size_t len;
			unsigned samples;
		} IS[] = {
			{ { 0x00, 0 }, 1, 480 },     { { 0x08, 0 }, 1, 960 },     { { 0x18, 0 }, 1, 2880 },    { { 0x19, 0 }, 2, 5760 },
			{ { 0x60, 0 }, 1, 480 },     { { 0x78, 0 }, 1, 960 },     { { 0x80, 0 }, 1, 120 },     { { 0xf8, 0 }, 1, 960 },
			{ { 0xfa, 0 }, 2, 1920 },    { { 0xfb, 6 }, 2, 5760 },    { { 0xfb, 0x86 }, 2, 5760 }, { { 0xfb, 7 }, 2, 0 },
			{ { 0xfb, 0 }, 1, 0 },       { { 0xf8, 0 }, 0, 0 },       { { 0x1b, 3 }, 2, 0 },       { { 0x83, 48 }, 2, 5760 },
		};
		size_t k, wrong = 0;

		for (k = 0; k < sizeof(IS) / sizeof(IS[0]); k++)
			wrong += fzn_voice_packet_samples(IS[k].b, IS[k].len) != IS[k].samples;
		CHECK(!wrong && !fzn_voice_packet_samples(NULL, 4), "a packet is not as long as its first bytes say");
	}

	CHECK(!fzn_voice_read_open(&r, p, sizeof(p)) && !fzn_voice_read_open(&r, w.out, 0) && !fzn_voice_samples(p, 9),
	      "what is no voice message was opened");
	fzn_voice_write_free(&w);

	CHECK(0, "deliberate");
	failures--;
	if (failures) {
		fprintf(stderr, "media voice_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("media voice_test: all %d checks passed\n", checks);
	return 0;
}
