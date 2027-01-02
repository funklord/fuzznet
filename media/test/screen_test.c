/*
 * screen_test -- a screen shown in a call, less its pixels: media/screen.h,
 * fuzznet sec 2182. The words there and back, and those refused; the tiles
 * of a screen; every tile sent once and then only what changed; over a line
 * that loses a third, held whole by whoever looks within a few seconds, and
 * by one who joined late; a tile that arrives behind a later one not drawn
 * over it; a showing that ended not begun again by its late tiles; and the
 * rate down where frames stand in queues, up where there is room.
 */
#include "../screen.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                  \
	do {                                                                               \
		checks++;                                                                  \
		if (!(cond)) {                                                             \
			failures++;                                                        \
			fprintf(stderr, "  FAIL screen_test.c:%d: %s\n", __LINE__, what); \
		}                                                                          \
	} while (0)

static uint32_t dice = 1;
static unsigned throw_dice(void)
{
	dice = dice * 1103515245u + 12345u;
	return dice >> 16 & 0x7fffu;
}

/* ONE WHO LOOKS, what each tile shows at it, and the line to it: LOSS in a
 * hundred lost, each word a while on its way. */
struct looker {
	fzn_screen_in_t in;
	unsigned shows[FZN_SCREEN_TILES_MAX];
	unsigned loss;
	unsigned late_ms;
};
static unsigned screen[FZN_SCREEN_TILES_MAX]; /* what the screen itself shows */

/* A WORD GOT THERE: its picture is the number it stands for. */
static void got(struct looker *l, fzn_screen_out_t *o, const uint8_t *word, size_t n, uint32_t at, uint64_t now)
{
	fzn_screen_word_t w, back;
	uint8_t answer[FZN_SCREEN_WORD_MAX];
	size_t len;
	int took;

	if (throw_dice() % 100u < l->loss || !fzn_screen_read(word, n, &w))
		return;
	took = fzn_screen_in_take(&l->in, &w, at, now + l->late_ms);
	if (took & FZN_SCREEN_TOOK_NEW)
		memset(l->shows, 0, sizeof(l->shows));
	if (w.kind == FZN_SCREEN_TILE && fzn_screen_in_news(&l->in, &w)) {
		memcpy(&l->shows[w.number], w.picture, sizeof(unsigned));
		fzn_screen_in_drew(&l->in, &w);
	}
	if (w.kind == FZN_SCREEN_STATE && (len = fzn_screen_in_seen(&l->in, &w, answer, sizeof(answer))) != 0u
	    && throw_dice() % 100u >= l->loss && fzn_screen_read(answer, len, &back))
		(void)fzn_screen_out_heard(o, &back, now + l->late_ms);
}

/* `ms` OF SHOWING, each tile `bytes` long; how many went. */
static unsigned show(fzn_screen_out_t *o, uint64_t *now, unsigned ms, size_t bytes, struct looker *ls, size_t n)
{
	static uint8_t word[9000], picture[8000];
	const uint64_t until = *now + ms;
	unsigned went = 0;

	for (; *now < until; *now += 20u) {
		fzn_screen_word_t w;
		size_t len, i;
		int t;

		if ((len = fzn_screen_out_state(o, *now, word, sizeof(word))) != 0u)
			for (i = 0; i < n; i++)
				got(&ls[i], o, word, len, (uint32_t)*now, *now);
		while ((t = fzn_screen_out_next(o, *now)) >= 0) {
			memset(&w, 0, sizeof(w));
			memcpy(picture, &screen[t], sizeof(unsigned));
			w.kind = FZN_SCREEN_TILE;
			w.share = o->share;
			w.width = o->width;
			w.height = o->height;
			w.number = (uint16_t)t;
			w.version = fzn_screen_out_version(o, (size_t)t);
			w.picture = picture;
			w.picture_len = bytes;
			len = fzn_screen_write(&w, word, sizeof(word));
			fzn_screen_out_sent(o, (size_t)t, len, *now);
			went++;
			for (i = 0; i < n; i++)
				got(&ls[i], o, word, len, (uint32_t)*now, *now);
		}
	}
	return went;
}

static size_t wrong(const struct looker *l, size_t tiles)
{
	size_t i, n = 0;

	for (i = 0; i < tiles; i++)
		n += l->shows[i] != screen[i];
	return n;
}

int main(void)
{
	static const uint8_t state[] = { 1, 7, 1, 0x2c, 0, 0xc8, 1, 1, 2, 1 };
	static const uint8_t tile[] = { 2, 7, 1, 0x2c, 0, 0xc8, 0, 2, 2, 0x89 };
	uint8_t out[FZN_SCREEN_WORD_MAX + 1u];
	fzn_screen_word_t w;
	fzn_screen_out_t o;
	struct looker l[2];
	uint64_t now = 5000;
	unsigned x, y, wide, high, went, i;
	uint32_t rate;

	/* THE WORDS, and those that are none. */
	CHECK(fzn_screen_read(state, sizeof(state), &w) && w.width == 300u && w.height == 200u && w.versions[2] == 2u
	              && fzn_screen_write(&w, out, sizeof(out)) == sizeof(state) && !memcmp(out, state, sizeof(state)),
	      "a state is not read and written back as it was");
	CHECK(fzn_screen_read(tile, sizeof(tile), &w) && w.number == 2u && w.version == 2u && w.picture_len == 1u
	              && fzn_screen_write(&w, out, sizeof(out)) == sizeof(tile) && !memcmp(out, tile, sizeof(tile)),
	      "a tile is not read and written back as it was");
	CHECK(!fzn_screen_read(state, sizeof(state) - 1u, &w), "a state with a tile too few is read");
	CHECK(!fzn_screen_read(tile, sizeof(tile) - 1u, &w), "a tile with no picture is read");
	memcpy(out, tile, sizeof(tile));
	out[7] = 4;
	CHECK(!fzn_screen_read(out, sizeof(tile), &w), "a tile outside its screen is read");
	memcpy(out, state, sizeof(state));
	out[2] = 0x40;
	CHECK(!fzn_screen_read(out, sizeof(state), &w), "a screen 16 thousand wide is read");
	out[0] = 9;
	CHECK(!fzn_screen_read(out, 2u, &w) && !fzn_screen_read(out, 0u, &w), "what is no word of a screen's is read");

	/* THE TILES: the last of a row and of a column are what is left. */
	CHECK(fzn_screen_tiles(1920, 1080) == 72u && fzn_screen_tiles(2560, 2560) == FZN_SCREEN_TILES_MAX
	              && !fzn_screen_tiles(2561, 100) && !fzn_screen_tiles(0, 100),
	      "a screen is not cut into the tiles it should be");
	fzn_screen_tile_at(1920, 1080, 71, &x, &y, &wide, &high);
	CHECK(x == 1792u && y == 1024u && wide == 128u && high == 56u, "the last tile is not what is left");

	/* SHOWN OVER A CLEAN LINE: each tile once, then only what changed. */
	memset(l, 0, sizeof(l));
	fzn_screen_out_begin(&o, 250);
	CHECK(fzn_screen_out_next(&o, now) == -1 && !fzn_screen_out_state(&o, now, out, sizeof(out)),
	      "something is sent before there is a screen");
	CHECK(fzn_screen_out_size(&o, 1920, 1080) == 1 && fzn_screen_out_size(&o, 1920, 1080) == 0
	              && fzn_screen_out_size(&o, 4000, 1000) == -1,
	      "a screen's size is not told as news once");
	for (i = 0; i < 72u; i++)
		screen[i] = 1000u + i;
	went = show(&o, &now, 5000, 1000, l, 1);
	CHECK(went == 72u && !wrong(&l[0], 72), "a still screen is not sent once, whole");
	screen[5] = 7;
	fzn_screen_out_changed(&o, 5);
	went = show(&o, &now, 2000, 1000, l, 1);
	CHECK(went == 1u && !wrong(&l[0], 72), "one tile changed is not one tile sent");

	/* A TILE BEHIND A LATER ONE is not drawn over it. */
	memset(&w, 0, sizeof(w));
	w.kind = FZN_SCREEN_TILE;
	w.share = o.share;
	w.width = 1920;
	w.height = 1080;
	w.number = 5;
	w.version = (uint8_t)(l[0].in.held[5] - 1u);
	CHECK(w.version == 1u && !fzn_screen_in_news(&l[0].in, &w), "a tile that comes behind a later one is drawn over it");
	w.version = (uint8_t)(l[0].in.held[5] + 1u);
	CHECK(fzn_screen_in_news(&l[0].in, &w), "a tile's next is not news");

	/* A THIRD LOST, and one who joins late: both hold it whole in a few
	 * seconds, though nothing on it changes any more. */
	l[0].loss = 33;
	for (i = 0; i < 72u; i++) {
		screen[i] = 2000u + i;
		fzn_screen_out_changed(&o, i);
	}
	(void)show(&o, &now, 2000, 1000, l, 1);
	CHECK(wrong(&l[0], 72) > 0u, "fixture: nothing was lost");
	(void)show(&o, &now, 10000, 1000, l, 2);
	CHECK(!wrong(&l[0], 72), "a tile lost is never had");
	CHECK(!wrong(&l[1], 72), "one who joined late never has what stood still");

	/* THE RATE: down while frames stand in queues, no lower than the least,
	 * and up again while more waits than goes. */
	l[0].loss = 0;
	rate = o.rate;
	l[0].late_ms = 900;
	(void)show(&o, &now, 3000, 1000, l, 1);
	CHECK(o.rate < rate, "frames standing in queues do not slow it");
	(void)show(&o, &now, 60000, 1000, l, 1);
	CHECK(o.rate == FZN_SCREEN_RATE_LEAST, "it is slowed past the least, or not to it");
	l[0].late_ms = 0;
	for (i = 0; i < 2000u; i++) {
		fzn_screen_out_changed(&o, i % 72u);
		(void)show(&o, &now, 20, 6000, l, 1);
	}
	CHECK(o.rate > 4u * FZN_SCREEN_RATE_LEAST, "it stays slow with room to spare");

	/* ANOTHER SIZE is another showing, with nothing of the one before. */
	CHECK(fzn_screen_out_size(&o, 800, 600) == 1, "another size is not news");
	went = show(&o, &now, 8000, 1000, l, 1);
	CHECK(went == 20u && l[0].in.width == 800u && !wrong(&l[0], 20), "another size is not shown whole");

	/* OVER: and a tile of it still on its way begins nothing. */
	memset(&w, 0, sizeof(w));
	w.kind = FZN_SCREEN_OVER;
	w.share = o.share;
	CHECK(fzn_screen_write(&w, out, sizeof(out)) == 2u
	              && fzn_screen_in_take(&l[0].in, &w, 0, now) == FZN_SCREEN_TOOK_OVER
	              && !fzn_screen_in_live(&l[0].in, now),
	      "a showing ended goes on");
	/* AND NOTHING AFTER IT, sec 2430. */
	out[2] = 0;
	CHECK(fzn_screen_read(out, 2u, &w) && !fzn_screen_read(out, 3u, &w), "the end of a showing with a byte after it is read");
	w.kind = FZN_SCREEN_TILE;
	w.width = 800;
	w.height = 600;
	w.version = 9;
	CHECK(fzn_screen_in_take(&l[0].in, &w, 0, now + 100u) == FZN_SCREEN_TOOK_NOTHING
	              && !fzn_screen_in_live(&l[0].in, now + 100u),
	      "a late tile of a showing that ended begins it again");
	w.share++;
	CHECK(fzn_screen_in_take(&l[0].in, &w, 0, now + 200u) == (FZN_SCREEN_TOOK_NEW | FZN_SCREEN_TOOK_WORD),
	      "the next showing is not one");
	w.share--;
	CHECK(fzn_screen_in_take(&l[0].in, &w, 0, now + 300u) == FZN_SCREEN_TOOK_NOTHING, "a showing gives way to the one before");
	CHECK(!fzn_screen_in_live(&l[0].in, now + 200u + FZN_SCREEN_SILENT_MS), "one that fell silent is still shown");

	/* A SHOWING ENDED UNDER A NUMBER NEVER SEEN HERE, its size changed just
	 * before: the word ends the one that is. And one that ends nothing is no
	 * sign that the screen is still shown. */
	{
		fzn_screen_in_t in;

		memset(&in, 0, sizeof(in));
		memset(&w, 0, sizeof(w));
		w.kind = FZN_SCREEN_TILE;
		w.share = 254;
		w.width = 1280;
		w.height = 800;
		w.version = 1;
		CHECK(fzn_screen_in_take(&in, &w, 0, 10000) == (FZN_SCREEN_TOOK_NEW | FZN_SCREEN_TOOK_WORD), "fixture: a showing");
		w.kind = FZN_SCREEN_OVER;
		w.share = 253;
		CHECK(fzn_screen_in_take(&in, &w, 0, 15000) == FZN_SCREEN_TOOK_NOTHING && fzn_screen_in_live(&in, 15000),
		      "the end of the showing before, late, ended this one");
		CHECK(!fzn_screen_in_live(&in, 10000 + FZN_SCREEN_SILENT_MS), "the end of another showing kept one that fell silent");
		w.share = 1; /* two on, round past 255 */
		CHECK(fzn_screen_in_take(&in, &w, 0, 15500) == FZN_SCREEN_TOOK_OVER && !fzn_screen_in_live(&in, 15500),
		      "ended under a number never seen here, the screen is still shown");
		w.kind = FZN_SCREEN_TILE;
		w.share = 0;
		CHECK(fzn_screen_in_take(&in, &w, 0, 15600) == FZN_SCREEN_TOOK_NOTHING, "a late tile of before the end begins it again");
		w.share = 2;
		CHECK(fzn_screen_in_take(&in, &w, 0, 15700) == (FZN_SCREEN_TOOK_NEW | FZN_SCREEN_TOOK_WORD), "the next showing is not one");
	}

	/* A PICTURE MADE ANEW is large, and a word that asks for one is ten bytes:
	 * another size only under another number, and those few a second. */
	{
		fzn_screen_in_t in;
		int made = 0;

		memset(&in, 0, sizeof(in));
		memset(&w, 0, sizeof(w));
		w.kind = FZN_SCREEN_TILE;
		w.version = 1;
		w.width = 2560;
		for (i = 0; i < 200u; i++) {
			w.height = (uint16_t)(2560u - (i & 1u));
			made += (fzn_screen_in_take(&in, &w, 0, 20000 + 5 * i) & FZN_SCREEN_TOOK_NEW) != 0;
		}
		CHECK(made == 1 && in.height == 2560u, "each size said under one number made another picture");
		made = 0;
		for (i = 0; i < 200u; i++) {
			w.share++;
			made += (fzn_screen_in_take(&in, &w, 0, 22000 + 5 * i) & FZN_SCREEN_TOOK_NEW) != 0;
		}
		CHECK(made >= 1 && made <= 3, "each number said made another picture, however many a second");
		made = 0;
		for (i = 0; i < 100u; i++) {
			/* ENDED BETWEEN, and from another of the call. */
			w.kind = FZN_SCREEN_OVER;
			(void)fzn_screen_in_take(&in, &w, 0, 24000 + 10 * i);
			fzn_screen_in_another(&in);
			w.kind = FZN_SCREEN_TILE;
			w.share++;
			made += (fzn_screen_in_take(&in, &w, 0, 24005 + 10 * i) & FZN_SCREEN_TOOK_NEW) != 0;
		}
		CHECK(made >= 1 && made <= 3, "ended and begun again, or by one after another, a picture is made each time");
		/* AND IT IS SHOWN, once it stands. */
		CHECK(fzn_screen_in_take(&in, &w, 0, 26000) & FZN_SCREEN_TOOK_WORD, "a screen that changed often is never shown");
	}

	/* TILES UNPACKED for a peer: so many a second, by one or by several. */
	{
		fzn_screen_in_t in;
		unsigned may = 0;

		memset(&in, 0, sizeof(in));
		for (i = 0; i < 1000u; i++) {
			may += (unsigned)fzn_screen_in_may(&in, 30000 + i / 2u);
			if (i == 500u)
				fzn_screen_in_another(&in);
		}
		CHECK(may == FZN_SCREEN_TILES_A_SECOND, "as many tiles are unpacked in a second as a peer sends");
		CHECK(fzn_screen_in_may(&in, 31000), "the next second has none of its own");
	}

	if (failures) {
		fprintf(stderr, "media screen_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("media screen_test: all %d checks passed\n", checks);
	return 0;
}
