/*
 * duplicates_test -- the library's duplicates and which copy trumps
 * (node/duplicates.h, project.md sec 1704): the trump order read and every
 * malformed one refused; each word deciding where both copies say it and
 * the root last, never a tie; the kinds media types call lossless. Then
 * groups from made prints: a picture and a copy a few bits off joined, a
 * copy turned for good joined, a burst's next shot (another `taken`) and a
 * picture of another shape kept apart, one 16 bits off not joined; a tune
 * and a lossy copy begun late joined, one 5 s longer or of another kind
 * not; one recording's copies joined, 5 s apart not; a video and its copy
 * joined, one of two points not; each group's trump by the order. And
 * 20,000 pictures with 100 copies among them: exactly those found. And the
 * groups kept as files come, change and go (sec 2206): after each of 1,500
 * such turns over pictures, tunes, videos and recordings the same as found
 * among all of them, a file put as it was moving nothing.
 */
#include "../duplicates.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

static int checks, failures;

#define CHECK(cond, ...)                                                     \
	do {                                                                 \
		checks++;                                                    \
		if (!(cond)) {                                               \
			failures++;                                          \
			fprintf(stderr, "  FAIL duplicates_test.c:%d: ", __LINE__); \
			fprintf(stderr, __VA_ARGS__);                        \
			fputc('\n', stderr);                                 \
		}                                                            \
	} while (0)

static uint64_t seed = 88172645463325252ull;

static uint64_t next(void)
{
	seed ^= seed << 13;
	seed ^= seed >> 7;
	seed ^= seed << 17;
	return seed;
}

static void named(fzn_duplicates_file_t *f, unsigned n, fzn_duplicates_kind_t kind)
{
	memset(f, 0, sizeof(*f));
	f->root[0] = (uint8_t)(n >> 8);
	f->root[1] = (uint8_t)n;
	f->kind = kind;
	f->lossless = -1;
}

static void random_picture(fzn_media_picture_print_t *p)
{
	unsigned i;

	for (i = 0; i < FZN_MEDIA_PICTURE_PRINT_LEN; i++)
		p->bits[i] = (uint8_t)next();
}

/* `bits` of `p` turned, each a different one. */
static void turn_bits(fzn_media_picture_print_t *p, unsigned bits)
{
	unsigned done = 0, at;
	uint8_t turned[FZN_MEDIA_PICTURE_PRINT_BITS] = { 0 };

	while (done < bits) {
		at = (unsigned)(next() % FZN_MEDIA_PICTURE_PRINT_BITS);
		if (turned[at])
			continue;
		turned[at] = 1;
		p->bits[at / 8u] ^= (uint8_t)(1u << (at % 8u));
		done++;
	}
}

static void trump_words(void)
{
	fzn_duplicates_trump_t o[FZN_DUPLICATES_TRUMP_MAX];
	static const char *const bad[] = { "",          "lossless  pixels", "lossless ", " lossless", "loud",
		                           "said said", "larger smaller",   "pixels,rate", "Pixels" };
	size_t i;

	CHECK(fzn_duplicates_trump_read(FZN_DUPLICATES_TRUMP_DEFAULT, strlen(FZN_DUPLICATES_TRUMP_DEFAULT), o) == 5u
	              && o[0] == FZN_TRUMP_LOSSLESS && o[4] == FZN_TRUMP_SAID,
	      "the default order did not read");
	CHECK(fzn_duplicates_trump_read("smaller", 7u, o) == 1u && o[0] == FZN_TRUMP_SMALLER, "smaller did not read");
	CHECK(fzn_duplicates_trump_read("lossless pixels rate longer said larger", 39u, o) == 6u,
	      "six words did not read");
	for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
		CHECK(!fzn_duplicates_trump_read(bad[i], strlen(bad[i]), o), "%s read as an order", bad[i]);
	CHECK(fzn_duplicates_lossless("audio/flac", 10u) == 1 && fzn_duplicates_lossless("audio/mpeg", 10u) == 0
	              && fzn_duplicates_lossless("image/png", 9u) == 1 && fzn_duplicates_lossless("image/jpeg", 10u) == 0
	              && fzn_duplicates_lossless("image/webp", 10u) == -1,
	      "a kind's lossless was misread");
}

static void trumping(void)
{
	fzn_duplicates_trump_t o[FZN_DUPLICATES_TRUMP_MAX];
	const size_t on = fzn_duplicates_trump_read(FZN_DUPLICATES_TRUMP_DEFAULT, strlen(FZN_DUPLICATES_TRUMP_DEFAULT), o);
	fzn_duplicates_file_t flac, mp3, a, b;

	named(&flac, 1, FZN_DUPLICATES_TUNE);
	named(&mp3, 2, FZN_DUPLICATES_TUNE);
	flac.lossless = 1;
	flac.bytes = 30000000;
	mp3.lossless = 0;
	mp3.bytes = 90000000; /* more bytes a second, and still lossy */
	flac.duration_ms = mp3.duration_ms = 200000;
	CHECK(fzn_duplicates_compare(&flac, &mp3, o, on) < 0 && fzn_duplicates_compare(&mp3, &flac, o, on) > 0,
	      "a lossy copy trumped a lossless one");
	/* A PERSON'S WORD FIRST (sec 1705): the lossy copy they kept trumps,
	 * and between two kept the order decides again. */
	mp3.kept = 1;
	CHECK(fzn_duplicates_compare(&mp3, &flac, o, on) < 0, "a copy a person kept did not trump a lossless one");
	flac.kept = 2;
	CHECK(fzn_duplicates_compare(&flac, &mp3, o, on) < 0, "between two kept copies the order did not decide");
	mp3.kept = flac.kept = 0;
	/* NOT KNOWN on one side: the next word decides. */
	mp3.lossless = -1;
	CHECK(fzn_duplicates_compare(&mp3, &flac, o, on) < 0, "a word one copy does not say decided");
	/* TWO LOSSLESS FORMATS, sec 1797: the one holding the audio in fewer
	 * bytes trumps, whatever each says of itself; within one format more
	 * bytes a second still count. */
	{
		fzn_duplicates_file_t aiff = flac, other = flac;

		aiff.bytes = 2u * flac.bytes;
		aiff.format = 7u;
		flac.format = 9u;
		flac.said = 1u;
		aiff.said = 5u;
		CHECK(fzn_duplicates_compare(&flac, &aiff, o, on) < 0, "an AIFF trumped a FLAC of the same audio on its size");
		CHECK(fzn_duplicates_format("audio/flac", 10u) == fzn_duplicates_format("audio/flac", 10u)
		              && fzn_duplicates_format("audio/flac", 10u) != fzn_duplicates_format("audio/aiff", 10u)
		              && fzn_duplicates_format("", 0u) != 0u,
		      "a media type's number was not one a type, two types apart, and never 0");
		other.bytes = 2u * flac.bytes;
		other.format = flac.format;
		other.said = 1u;
		CHECK(fzn_duplicates_compare(&other, &flac, o, on) < 0, "within one lossless format more bytes a second did not count");
		flac.format = 0u;
		flac.said = 0u;
	}
	named(&a, 3, FZN_DUPLICATES_PICTURE);
	named(&b, 4, FZN_DUPLICATES_PICTURE);
	a.width = 4000;
	a.height = 3000;
	b.width = 1000;
	b.height = 750;
	a.bytes = 100;
	b.bytes = 900;
	CHECK(fzn_duplicates_compare(&a, &b, o, on) < 0, "fewer pixels trumped more");
	b.width = 4000;
	b.height = 3000;
	CHECK(fzn_duplicates_compare(&b, &a, o, on) < 0, "with pixels alike, fewer bytes a pixel trumped more");
	b.bytes = 100;
	b.said = 3;
	CHECK(fzn_duplicates_compare(&b, &a, o, on) < 0, "with all else alike, saying less trumped saying more");
	/* THE ROOT LAST: never a tie, and the same answer both ways round. */
	b.said = 0;
	CHECK(fzn_duplicates_compare(&a, &b, o, on) < 0 && fzn_duplicates_compare(&b, &a, o, on) > 0,
	      "two copies alike in everything were not ordered by their roots");
	{
		fzn_duplicates_trump_t s[1] = { FZN_TRUMP_SMALLER };

		b.bytes = 50;
		CHECK(fzn_duplicates_compare(&b, &a, s, 1) < 0, "smaller did not keep the smaller copy");
	}
}

static size_t find(const fzn_duplicates_file_t *f, size_t n, unsigned methods, size_t *group, unsigned *how)
{
	fzn_duplicates_trump_t o[FZN_DUPLICATES_TRUMP_MAX];
	const size_t on = fzn_duplicates_trump_read(FZN_DUPLICATES_TRUMP_DEFAULT, strlen(FZN_DUPLICATES_TRUMP_DEFAULT), o);

	return (size_t)fzn_duplicates_find(f, n, methods, o, on, group, how);
}

static void pictures(void)
{
	fzn_duplicates_file_t f[7];
	size_t group[7];
	unsigned how[7], i;

	for (i = 0; i < 7; i++) {
		named(&f[i], i, FZN_DUPLICATES_PICTURE);
		f[i].has_picture = 1;
		f[i].width = 4000;
		f[i].height = 3000;
		f[i].taken = 1700000000;
		f[i].bytes = 1000000;
	}
	random_picture(&f[0].picture);
	f[1].picture = f[0].picture; /* saved again: 10 bits off, smaller */
	turn_bits(&f[1].picture, 10);
	f[1].width = 2000;
	f[1].height = 1500;
	f[2].picture = f[0].picture; /* turned for good: its sides swapped */
	turn_bits(&f[2].picture, 3);
	f[2].width = 3000;
	f[2].height = 4000;
	f[3].picture = f[0].picture; /* the burst's next shot */
	turn_bits(&f[3].picture, 2);
	f[3].taken = 1700000001;
	f[4].picture = f[0].picture; /* cropped to 16:9 */
	turn_bits(&f[4].picture, 2);
	f[4].height = 2250;
	f[5].picture = f[0].picture; /* 16 bits off */
	turn_bits(&f[5].picture, 16);
	random_picture(&f[6].picture);
	CHECK(find(f, 7, FZN_DUPLICATES_ALL, group, how), "the finder ran out");
	CHECK(group[0] == 0 && group[1] == 0 && group[2] == 0 && how[1] == FZN_DUPLICATES_LOOKS,
	      "a picture, a copy 10 bits off and one turned for good were not one group trumped by the largest: %zu %zu %zu",
	      group[0], group[1], group[2]);
	CHECK(group[3] == 3 && group[4] == 4 && group[5] == 5 && group[6] == 6 && !how[3] && !how[6],
	      "a burst's next shot, another shape, 16 bits off or another picture joined: %zu %zu %zu %zu", group[3],
	      group[4], group[5], group[6]);
	CHECK(find(f, 7, FZN_DUPLICATES_SOUND | FZN_DUPLICATES_RECORDING, group, how) && group[1] == 1,
	      "pictures were joined with their method off");
}

/* TURNED, MIRRORED AND BLANK, and what may go with nobody asked, sec 2300. */
static void turned(void)
{
	fzn_duplicates_file_t f[9];
	size_t group[9];
	unsigned how[9], i;
	int o;

	for (i = 0; i < 9; i++) {
		named(&f[i], i, FZN_DUPLICATES_PICTURE);
		f[i].has_picture = 1;
		f[i].width = 4000u - 400u * i;
		f[i].height = 3000u - 300u * i;
	}
	random_picture(&f[0].picture);
	for (o = 2; o <= 8; o++) {
		fzn_media_picture_print_turned(&f[0].picture, NULL, o, &f[o - 1].picture);
		turn_bits(&f[o - 1].picture, 6);
	}
	random_picture(&f[8].picture);
	CHECK(find(f, 9, FZN_DUPLICATES_ALL, group, how), "the finder ran out");
	for (i = 1; i < 8; i++)
		CHECK(group[i] == 0 && !fzn_duplicates_sure(&f[i], &f[0]),
		      "a copy turned by %u was not found, or may go unasked: %zu", i + 1u, group[i]);
	CHECK(group[8] == 8 && !how[8], "another picture joined its turned copies");
	/* TOO FAR, TURNED, though near enough for a copy the same way up. */
	for (i = 12; i < 16u; i += 3u) {
		fzn_media_picture_print_turned(&f[0].picture, NULL, 2, &f[1].picture);
		turn_bits(&f[1].picture, i);
		CHECK(find(f, 2, FZN_DUPLICATES_ALL, group, how) && (how[1] != 0) == (i == 12u),
		      "a mirrored copy %u bits off was %s", i, how[1] ? "joined" : "not joined");
	}

	/* BLANK PAGES, all alike: none is a copy of another. */
	memset(&f[0].picture, 0, sizeof(f[0].picture));
	f[1].picture = f[0].picture;
	memset(&f[2].picture, 0xff, sizeof(f[2].picture));
	f[3].picture = f[2].picture;
	CHECK(find(f, 4, FZN_DUPLICATES_ALL, group, how) && !how[0] && !how[1] && !how[2] && !how[3],
	      "blank pictures were taken for copies");

	/* SURE: a copy at another size to 15 bits; at one size and undated to 3. */
	random_picture(&f[0].picture);
	f[1].picture = f[0].picture;
	turn_bits(&f[1].picture, 15);
	CHECK(fzn_duplicates_sure(&f[1], &f[0]), "a smaller copy 15 bits off is not sure");
	f[1].width = f[0].width;
	f[1].height = f[0].height;
	CHECK(!fzn_duplicates_sure(&f[1], &f[0]), "two of one size, undated and 15 bits apart, are sure");
	f[0].taken = f[1].taken = 1700000000;
	CHECK(fzn_duplicates_sure(&f[1], &f[0]), "two of one size of one moment are not sure");
	f[1].taken++;
	CHECK(!fzn_duplicates_sure(&f[1], &f[0]), "two moments are sure");
	f[0].taken = f[1].taken = 0;
	f[1].picture = f[0].picture;
	turn_bits(&f[1].picture, 3);
	CHECK(fzn_duplicates_sure(&f[1], &f[0]), "one saved again at its own size is not sure");
	f[2].kind = f[3].kind = FZN_DUPLICATES_TUNE;
	CHECK(fzn_duplicates_sure(&f[2], &f[3]), "a tune's copy is not sure");
}

static void tunes(void)
{
	fzn_duplicates_file_t f[6];
	size_t group[6];
	unsigned how[6], i, w;

	for (i = 0; i < 6; i++) {
		named(&f[i], 100 + i, FZN_DUPLICATES_TUNE);
		f[i].has_sound = 1;
		f[i].duration_ms = 200000;
		f[i].bytes = 5000000;
	}
	for (w = 0; w < FZN_MEDIA_SOUND_PRINT_N; w++)
		f[0].sound[w] = (uint32_t)next();
	/* A LOSSY COPY BEGUN LATE: three sub-fingerprints on, a bit or two of
	 * each turned below the top 20. */
	for (w = 0; w < FZN_MEDIA_SOUND_PRINT_N; w++)
		f[1].sound[w] = (w + 3u < FZN_MEDIA_SOUND_PRINT_N ? f[0].sound[w + 3u] : (uint32_t)next())
		                ^ (uint32_t)(1u << (next() % 12u));
	f[0].lossless = 0;
	f[1].lossless = 1;
	memcpy(f[2].sound, f[0].sound, sizeof(f[0].sound)); /* five seconds longer */
	f[2].duration_ms = 205000;
	memcpy(f[3].sound, f[0].sound, sizeof(f[0].sound)); /* a video's sound */
	f[3].kind = FZN_DUPLICATES_VIDEO;
	for (w = 0; w < FZN_MEDIA_SOUND_PRINT_N; w++)
		f[4].sound[w] = (uint32_t)next();
	/* ONE RECORDING, by AcoustID's word: no print, the id alike. */
	f[4].has_sound = f[5].has_sound = 0;
	memcpy(f[4].recording, "b1a9c0e9-d987-4042-ae91-78d6a3267d69", 36);
	memcpy(f[5].recording, "b1a9c0e9-d987-4042-ae91-78d6a3267d69", 36);
	f[5].duration_ms = 202500;
	CHECK(find(f, 6, FZN_DUPLICATES_ALL, group, how), "the finder ran out");
	CHECK(group[0] == 1 && group[1] == 1 && how[0] == FZN_DUPLICATES_SOUND,
	      "a tune and its lossless copy begun late were not one group trumped by the lossless: %zu %zu", group[0],
	      group[1]);
	CHECK(group[2] == 2 && group[3] == 3, "a tune 5 s longer, or a video's sound, joined: %zu %zu", group[2], group[3]);
	CHECK(group[4] == group[5] && how[4] == FZN_DUPLICATES_RECORDING, "one recording's copies were not joined");
	f[5].duration_ms = 205000;
	CHECK(find(f, 6, FZN_DUPLICATES_ALL, group, how) && group[5] == 5, "one recording 5 s apart joined");
	CHECK(find(f, 6, FZN_DUPLICATES_LOOKS, group, how) && group[0] == 0 && group[4] == 4,
	      "tunes were joined with their methods off");
}

static void videos(void)
{
	fzn_duplicates_file_t f[3];
	size_t group[3];
	unsigned how[3], i, k;

	for (i = 0; i < 3; i++) {
		named(&f[i], 200 + i, FZN_DUPLICATES_VIDEO);
		f[i].duration_ms = 60000;
		f[i].video_n = FZN_MEDIA_VIDEO_PRINTS;
	}
	for (k = 0; k < FZN_MEDIA_VIDEO_PRINTS; k++) {
		random_picture(&f[0].video[k]);
		f[1].video[k] = f[2].video[k] = f[0].video[k];
		turn_bits(&f[1].video[k], 6);
	}
	f[2].video_n = 2;
	CHECK(find(f, 3, FZN_DUPLICATES_ALL, group, how) && group[0] == group[1] && how[1] == FZN_DUPLICATES_LOOKS,
	      "a video and its copy were not joined");
	CHECK(group[2] == 2, "a video of two points joined");
}

static void many(void)
{
	enum { N = 20000, COPIES = 100 };
	static fzn_duplicates_file_t f[N];
	static size_t group[N];
	static unsigned how[N];
	size_t i, joined = 0, right = 0;
	clock_t began;

	for (i = 0; i < N; i++) {
		named(&f[i], (unsigned)i, FZN_DUPLICATES_PICTURE);
		f[i].root[2] = (uint8_t)(i >> 16);
		f[i].has_picture = 1;
		random_picture(&f[i].picture);
	}
	/* THE LAST HUNDRED, copies of the first hundred, 12 bits off. */
	for (i = 0; i < COPIES; i++) {
		f[N - COPIES + i].picture = f[i].picture;
		turn_bits(&f[N - COPIES + i].picture, 12);
	}
	began = clock();
	CHECK(find(f, N, FZN_DUPLICATES_ALL, group, how), "the finder ran out");
	printf("duplicates_test: %d pictures grouped in %.0f ms\n", N, (double)(clock() - began) * 1000.0 / CLOCKS_PER_SEC);
	for (i = 0; i < N; i++)
		joined += how[i] != 0;
	for (i = 0; i < COPIES; i++)
		right += group[i] == group[N - COPIES + i];
	CHECK(joined == 2u * COPIES && right == COPIES, "%zu joined, %zu of the %d copies with their own", joined, right,
	      COPIES);
	/* AND KEPT, sec 2206: each taken in on its own, and one more. */
	{
		fzn_duplicates_trump_t o[FZN_DUPLICATES_TRUMP_MAX];
		const size_t on = fzn_duplicates_trump_read(FZN_DUPLICATES_TRUMP_DEFAULT,
		                                            strlen(FZN_DUPLICATES_TRUMP_DEFAULT), o);
		fzn_duplicates_index_t ix;
		double ms;
		int ok;

		began = clock();
		ok = fzn_duplicates_index_init(&ix, FZN_DUPLICATES_ALL, o, on);
		for (i = 0; ok && i < N; i++)
			ok = fzn_duplicates_index_put(&ix, &f[i]);
		ms = (double)(clock() - began) * 1000.0 / CLOCKS_PER_SEC;
		CHECK(ok && ix.kept == N && ix.groups == COPIES, "%zu kept in %zu groups", ix.kept, ix.groups);
		began = clock();
		for (i = 0; ok && i < 1000u; i++) {
			f[i].picture.bits[0] ^= 1u;
			ok = fzn_duplicates_index_put(&ix, &f[i]) && !fzn_duplicates_index_settle(&ix, 100u);
		}
		printf("duplicates_test: %d pictures taken in in %.0f ms, one changed in %.3f ms\n", N, ms,
		       (double)(clock() - began) / CLOCKS_PER_SEC);
		CHECK(ok && ix.groups == COPIES, "changed by a bit, they are %zu groups", ix.groups);
		fzn_duplicates_index_free(&ix);
	}
}

/* THE SAME AS FOUND AMONG ALL, sec 2206: files that come, change and go. */
static void kept(void)
{
	enum { ROOTS = 90, TURNS = 1500 };
	static fzn_duplicates_file_t f[ROOTS], now[ROOTS], model[8];
	static size_t group[ROOTS], place[ROOTS];
	static unsigned how[ROOTS];
	static uint8_t there[ROOTS];
	fzn_duplicates_trump_t o[FZN_DUPLICATES_TRUMP_MAX];
	const size_t on = fzn_duplicates_trump_read(FZN_DUPLICATES_TRUMP_DEFAULT, strlen(FZN_DUPLICATES_TRUMP_DEFAULT), o);
	fzn_duplicates_index_t ix;
	size_t i, k, turn, wrong = 0, most = 0, broken = 0;

	for (i = 0; i < 8u; i++) {
		memset(&model[i], 0, sizeof(model[i]));
		model[i].kind = i < 3u ? FZN_DUPLICATES_PICTURE : i < 6u ? FZN_DUPLICATES_TUNE : FZN_DUPLICATES_VIDEO;
		random_picture(&model[i].picture);
		for (k = 0; k < FZN_MEDIA_SOUND_PRINT_N; k++)
			model[i].sound[k] = (uint32_t)next();
		for (k = 0; k < FZN_MEDIA_VIDEO_PRINTS; k++)
			random_picture(&model[i].video[k]);
	}
	CHECK(fzn_duplicates_index_init(&ix, FZN_DUPLICATES_ALL, o, on), "no index");
	for (turn = 0; turn < TURNS; turn++) {
		const size_t r = (size_t)(next() % ROOTS), m = (size_t)(next() % 8u);
		size_t n = 0, groups = 0, joined = 0;

		if (there[r] && next() % 3u == 0u) {
			fzn_duplicates_index_drop(&ix, f[r].root);
			there[r] = 0;
		} else {
			named(&f[r], (unsigned)r, model[m].kind);
			f[r].bytes = 1000u + next() % 50u;
			f[r].duration_ms = model[m].kind == FZN_DUPLICATES_PICTURE ? 0u : 100000u + next() % 3u * 1500u;
			if (model[m].kind == FZN_DUPLICATES_PICTURE) {
				f[r].has_picture = 1;
				f[r].picture = model[m].picture;
				turn_bits(&f[r].picture, (unsigned)(next() % 13u));
				fzn_media_picture_print_turned(&f[r].picture, NULL, 1 + (int)(next() % 8u), &f[r].picture);
			} else if (model[m].kind == FZN_DUPLICATES_TUNE) {
				/* BY ITS SOUND, its recording, or both. */
				if ((f[r].has_sound = next() % 4u != 0u))
					memcpy(f[r].sound, model[m].sound, sizeof(f[r].sound));
				if (f[r].has_sound && next() % 2u)
					f[r].sound[next() % FZN_MEDIA_SOUND_PRINT_N] = (uint32_t)next();
				if (next() % 2u)
					snprintf(f[r].recording, sizeof(f[r].recording), "recording-%u", (unsigned)(next() % 4u));
			} else {
				f[r].video_n = FZN_MEDIA_VIDEO_PRINTS;
				memcpy(f[r].video, model[m].video, sizeof(f[r].video));
			}
			there[r] = 1;
			CHECK(fzn_duplicates_index_put(&ix, &f[r]), "a file was not taken");
		}
		while (fzn_duplicates_index_settle(&ix, 3u))
			broken++;
		for (i = 0; i < ROOTS; i++)
			if (there[i]) {
				place[n] = fzn_duplicates_index_at(&ix, f[i].root);
				now[n++] = f[i];
			}
		if (!find(now, n, FZN_DUPLICATES_ALL, group, how))
			break;
		for (i = 0; i < n; i++) {
			joined += how[i] != 0;
			groups += how[i] && group[i] == i;
			wrong += place[i] == SIZE_MAX || ix.how[place[i]] != how[i] || ix.group[place[i]] != place[group[i]];
		}
		wrong += ix.groups != groups || ix.kept != n;
		most = joined > most ? joined : most;
		if (there[r]) {
			const uint64_t moved = ix.moved;

			wrong += !fzn_duplicates_index_put(&ix, &f[r]) || ix.moved != moved;
		}
	}
	CHECK(turn == TURNS && !wrong, "%zu of %d turns' files grouped otherwise than all of them are", wrong, TURNS);
	/* AND IT WAS NOT ALL OF NOTHING. */
	CHECK(most > 40u && broken > 100u, "%zu copies at most, %zu groups taken apart in steps", most, broken);
	fzn_duplicates_index_free(&ix);
}

int main(void)
{
	trump_words();
	trumping();
	pictures();
	turned();
	tunes();
	videos();
	many();
	kept();
	if (failures) {
		fprintf(stderr, "node duplicates_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("node duplicates_test: all %d checks passed\n", checks);
	return 0;
}
