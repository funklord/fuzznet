/*
 * picture_print_test -- what a picture looks like, as a print
 * (media/picture_print.h, project.md sec 1704): a grid printed by which way
 * its light changes; each of EXIF's eight orientations turned upright, a
 * quarter turn four times and every mirror twice being none; the print's
 * text read back, and anything else refused. Then, where the build has
 * FFmpeg and an ffmpeg program is on the path, pictures made here: one
 * saved again smaller as a low-quality JPEG, and turned a quarter as a
 * camera stores one it marks to be turned, print near it; three others
 * print far from it and from each other; a video encoded again prints near
 * itself at each of its five points and far from another. The distances
 * are printed, as sec 1704 quotes them. Run from the tree's root.
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "../picture_print.h"
#include "../decode.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

#define G FZN_MEDIA_PICTURE_GRID

/* NEAR is the most bits two copies of one picture differed by here, FAR the
 * fewest two pictures did; sec 1704 sets the duplicate's line between. */
#define NEAR 20u
#define FAR 40u

static int checks, failures;

#define CHECK(cond, ...)                                                        \
	do {                                                                    \
		checks++;                                                       \
		if (!(cond)) {                                                  \
			failures++;                                             \
			fprintf(stderr, "  FAIL picture_print_test.c:%d: ", __LINE__); \
			fprintf(stderr, __VA_ARGS__);                           \
			fputc('\n', stderr);                                    \
		}                                                               \
	} while (0)

static void numbered(uint32_t grid[G * G])
{
	unsigned i;

	for (i = 0; i < G * G; i++)
		grid[i] = i;
}

static int same(const uint32_t a[G * G], const uint32_t b[G * G])
{
	return memcmp(a, b, G * G * sizeof(uint32_t)) == 0;
}

static void grids(void)
{
	uint32_t g[G * G], h[G * G];
	fzn_media_picture_print_t p, q;
	char text[FZN_MEDIA_PICTURE_PRINT_TEXT + 1u];
	unsigned i, o, k;

	/* BRIGHTER TO THE RIGHT AND BELOW everywhere: every bit set. */
	numbered(g);
	fzn_media_picture_print_grid(g, &p);
	for (i = 0; i < FZN_MEDIA_PICTURE_PRINT_LEN && p.bits[i] == 0xffu; i++)
		;
	CHECK(i == FZN_MEDIA_PICTURE_PRINT_LEN, "a grid brightening right and down did not set every bit");
	/* AND A FLAT ONE, none: equal is not brighter. */
	for (i = 0; i < G * G; i++)
		h[i] = 7u;
	fzn_media_picture_print_grid(h, &q);
	CHECK(fzn_media_picture_distance(&p, &q) == FZN_MEDIA_PICTURE_PRINT_BITS, "a flat grid set %u bits",
	      FZN_MEDIA_PICTURE_PRINT_BITS - fzn_media_picture_distance(&p, &q));
	CHECK(fzn_media_picture_distance(&p, &p) == 0, "a print differed from itself");

	/* EACH ORIENTATION, where the stored grid's top-left lands upright. */
	{
		static const unsigned corner[9] = { 0, 0, 8, 80, 72, 0, 72, 80, 8 };

		for (o = 1; o <= 8; o++) {
			numbered(g);
			fzn_media_picture_upright(g, (int)o);
			CHECK(g[0] == corner[o], "orientation %u: upright's top-left is the stored %u, not %u", o, g[0],
			      corner[o]);
		}
	}
	/* 6 is a quarter clockwise: the stored bottom-left row runs down the
	 * upright top row. */
	numbered(g);
	fzn_media_picture_upright(g, 6);
	CHECK(g[1] == 63u && g[8] == 0u && g[9] == 73u, "a quarter turn clockwise put %u %u %u", g[1], g[8], g[9]);
	/* A QUARTER TURN FOUR TIMES, and every mirror and the half turn twice, is
	 * none; 6 then 8 is none. */
	numbered(h);
	numbered(g);
	for (k = 0; k < 4; k++)
		fzn_media_picture_upright(g, 6);
	CHECK(same(g, h), "four quarter turns were not none");
	for (o = 2; o <= 7; o++) {
		if (o == 6)
			continue;
		numbered(g);
		fzn_media_picture_upright(g, (int)o);
		fzn_media_picture_upright(g, (int)o);
		CHECK(same(g, h), "orientation %u twice was not none", o);
	}
	numbered(g);
	fzn_media_picture_upright(g, 6);
	fzn_media_picture_upright(g, 8);
	CHECK(same(g, h), "a quarter turn each way was not none");
	numbered(g);
	fzn_media_picture_upright(g, 0);
	fzn_media_picture_upright(g, 9);
	CHECK(same(g, h), "an orientation EXIF does not have turned the grid");

	/* ITS TEXT, read back; anything but 36 lower-case hex digits refused. */
	for (i = 0; i < G * G; i++)
		g[i] = (i * 2654435761u) >> 7;
	fzn_media_picture_print_grid(g, &p);
	fzn_media_picture_print_text(&p, text);
	CHECK(strlen(text) == FZN_MEDIA_PICTURE_PRINT_TEXT && fzn_media_picture_print_read(text, strlen(text), &q)
	              && fzn_media_picture_distance(&p, &q) == 0,
	      "a print's text %s did not read back", text);
	CHECK(!fzn_media_picture_print_read(text, 35u, &q), "35 digits read");
	text[3] = 'G';
	CHECK(!fzn_media_picture_print_read(text, 36u, &q), "a G read as a digit");
	text[3] = 'A';
	CHECK(!fzn_media_picture_print_read(text, 36u, &q), "an upper-case digit read");
	CHECK(!fzn_media_picture_print_read(NULL, 36u, &q), "nothing read");
}

static uint32_t state = 2463534242u;

static uint32_t next(void)
{
	state ^= state << 13;
	state ^= state >> 17;
	state ^= state << 5;
	return state;
}

/* TURNED FROM ITS PRINT ALONE, sec 2300: as the grid turned prints, where its
 * equal cells are given; and without them too where there are none. And what
 * a print says: nothing for a blank picture or one smooth shade. */
static void turned(void)
{
	uint32_t g[G * G], h[G * G];
	fzn_media_picture_print_t p, e, want, got;
	unsigned i, round, missed = 0;
	int o;

	/* HOW FAR APART, by every bit of them. */
	memset(&p, 0, sizeof(p));
	memset(&e, 0, sizeof(e));
	for (i = 0; i < FZN_MEDIA_PICTURE_PRINT_BITS; i++) {
		p.bits[i / 8u] |= (uint8_t)(1u << i % 8u);
		CHECK(fzn_media_picture_distance(&p, &e) == i + 1u && fzn_media_picture_distance(&e, &p) == i + 1u,
		      "%u bits apart are %u", i + 1u, fzn_media_picture_distance(&p, &e));
	}
	for (round = 0; round < 200u; round++) {
		/* EVERY OTHER ONE MUCH ALIKE, a page: three shades. */
		for (i = 0; i < G * G; i++)
			g[i] = round % 2u ? next() % 3u : i * 1000u + next() % 1000u * 1000u;
		fzn_media_picture_print_grid(g, &p);
		fzn_media_picture_even_grid(g, &e);
		for (o = 1; o <= 8; o++) {
			memcpy(h, g, sizeof(h));
			fzn_media_picture_upright(h, o);
			fzn_media_picture_print_grid(h, &want);
			fzn_media_picture_print_turned(&p, &e, o, &got);
			CHECK(fzn_media_picture_distance(&want, &got) == 0, "turned by %d, a print is %u bits out", o,
			      fzn_media_picture_distance(&want, &got));
			fzn_media_picture_print_turned(&p, NULL, o, &got);
			missed += fzn_media_picture_distance(&want, &got) != 0;
			CHECK(round % 2u || fzn_media_picture_distance(&want, &got) < 5u,
			      "with no equal cells to speak of, turned by %d it is %u bits out", o,
			      fzn_media_picture_distance(&want, &got));
		}
		CHECK(fzn_media_picture_print_says(&p) >= FZN_MEDIA_PICTURE_PLAIN, "a picture of much says %u",
		      fzn_media_picture_print_says(&p));
	}
	CHECK(missed, "equal cells were never told from darker ones");
	for (i = 0; i < G * G; i++)
		g[i] = 9u;
	fzn_media_picture_print_grid(g, &p);
	CHECK(fzn_media_picture_print_says(&p) == 0, "a blank picture says %u", fzn_media_picture_print_says(&p));
	/* AND A BLANK ONE OF PIXELS, at sizes whose cells end inside one. */
	for (i = 20u; i < 300u; i += 7u) {
		static uint8_t white[300u * 300u];

		memset(white, 255, sizeof(white));
		CHECK(fzn_media_picture_grid_grey(white, 300u, i, 300u, 0.0, 0.0, 1.0, 1.0, g) && g[0] == 65535u, "no grid");
		fzn_media_picture_print_grid(g, &p);
		CHECK(fzn_media_picture_print_says(&p) == 0, "300 by %u white pixels say %u", i, fzn_media_picture_print_says(&p));
	}
	for (o = 1; o <= 8; o++) {
		numbered(g);
		fzn_media_picture_upright(g, o);
		fzn_media_picture_print_grid(g, &p);
		CHECK(fzn_media_picture_print_says(&p) < FZN_MEDIA_PICTURE_PLAIN, "one smooth shade, turned by %d, says %u",
		      o, fzn_media_picture_print_says(&p));
	}
}

static int run(char *const argv[])
{
	pid_t pid = fork();
	int status;

	if (pid == 0) {
		int null = open("/dev/null", O_WRONLY);

		if (null >= 0) {
			(void)dup2(null, 1);
			(void)dup2(null, 2);
		}
		execvp(argv[0], argv);
		_exit(127);
	}
	return pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/* `source`, a picture of FFmpeg's own making, through `filter`, to `path`. */
static int make(const char *source, const char *filter, const char *path, const char *quality)
{
	char *argv[] = { "ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", (char *)source, "-frames:v", "1",
		         "-vf", (char *)filter, "-q:v", (char *)quality, (char *)path, NULL };

	return run(argv);
}

static void pictures(const char *dir)
{
	static const char *const others[3] = { "testsrc2=s=640x480", "smptehdbars=s=640x480", "cellauto=s=640x480:rule=110" };
	fzn_media_picture_print_t a, small, turned, other[3];
	char path[300], b[300];
	unsigned d, i, j, worst_far = FZN_MEDIA_PICTURE_PRINT_BITS;

	(void)snprintf(path, sizeof(path), "%s/a.png", dir);
	if (!make("mandelbrot=s=640x480", "null", path, "2")) {
		fprintf(stderr, "picture_print_test: ffmpeg made no picture; those cases not run\n");
		return;
	}
	CHECK(fzn_media_picture_print_file(path, 1, &a) == FZN_MEDIA_PICTURE_OK, "a PNG did not print");
	(void)unlink(path);
	/* SAVED AGAIN, a quarter the size, as a JPEG of poor quality. */
	(void)snprintf(b, sizeof(b), "%s/small.jpg", dir);
	CHECK(make("mandelbrot=s=640x480", "scale=320:240", b, "20")
	              && fzn_media_picture_print_file(b, 1, &small) == FZN_MEDIA_PICTURE_OK,
	      "a smaller JPEG did not print");
	d = fzn_media_picture_distance(&a, &small);
	printf("picture_print_test: a picture saved again smaller, at poor quality: %u of 144 bits\n", d);
	CHECK(d <= NEAR, "a picture saved again smaller differed by %u bits", d);
	(void)unlink(b);
	/* STORED TURNED, as a camera held on its side stores it and marks it 6:
	 * its pixels a quarter anticlockwise, upright once 6 is read. */
	(void)snprintf(b, sizeof(b), "%s/turned.jpg", dir);
	CHECK(make("mandelbrot=s=640x480", "transpose=2", b, "4")
	              && fzn_media_picture_print_file(b, 6, &turned) == FZN_MEDIA_PICTURE_OK,
	      "a turned JPEG did not print");
	d = fzn_media_picture_distance(&a, &turned);
	printf("picture_print_test: the picture stored turned, marked 6: %u bits\n", d);
	CHECK(d <= NEAR, "the picture stored turned and marked 6 differed by %u bits", d);
	CHECK(fzn_media_picture_print_file(b, 1, &turned) == FZN_MEDIA_PICTURE_OK
	              && fzn_media_picture_distance(&a, &turned) > NEAR,
	      "the turned picture read as stored was near the upright one: its orientation counts for nothing");
	(void)unlink(b);
	/* THREE OTHER PICTURES, far from it and from each other. */
	for (i = 0; i < 3; i++) {
		(void)snprintf(b, sizeof(b), "%s/other%u.png", dir, i);
		CHECK(make(others[i], "null", b, "2") && fzn_media_picture_print_file(b, 1, &other[i]) == FZN_MEDIA_PICTURE_OK,
		      "%s did not print", others[i]);
		(void)unlink(b);
		d = fzn_media_picture_distance(&a, &other[i]);
		if (d < worst_far)
			worst_far = d;
		for (j = 0; j < i; j++)
			if ((d = fzn_media_picture_distance(&other[j], &other[i])) < worst_far)
				worst_far = d;
	}
	printf("picture_print_test: the nearest two different pictures: %u bits\n", worst_far);
	CHECK(worst_far >= FAR, "two different pictures differed by only %u bits", worst_far);
	CHECK(fzn_media_picture_print_file("media/test/fixture/cbr.mp3", 1, &a) == FZN_MEDIA_PICTURE_NO_PICTURE,
	      "a tune with no picture printed");
	CHECK(fzn_media_picture_print_file("media/test/fixture/not-there.jpg", 1, &a) == FZN_MEDIA_PICTURE_NO_PICTURE,
	      "a missing file printed");
}

/* A PAGE OF TEXT and the page half as large, sec 2300: lines of words some
 * pixels high, which reading some rows only takes or misses by its size. */
#define PAGE_W 496u
#define PAGE_H 702u

static int put_page(const char *path, const uint8_t *grey, unsigned w, unsigned h)
{
	FILE *f = fopen(path, "wb");
	int ok = f && fprintf(f, "P5\n%u %u\n255\n", w, h) > 0 && fwrite(grey, 1, (size_t)w * h, f) == (size_t)w * h;

	return f && fclose(f) == 0 && ok;
}

static void pages(const char *dir)
{
	static uint8_t page[PAGE_W * PAGE_H], half[PAGE_W / 2u * (PAGE_H / 2u)];
	fzn_media_picture_print_t a, b;
	char path[300];
	unsigned n, x, y, d, worst = 0;

	(void)snprintf(path, sizeof(path), "%s/page.pgm", dir);
	for (n = 0; n < 12u; n++) {
		const unsigned line = 9u + n % 5u;

		memset(page, 255, sizeof(page));
		for (y = 40u; y + line < PAGE_H - 40u; y += line)
			for (x = 40u; x < PAGE_W - 40u - next() % 200u;) {
				const unsigned word = 8u + next() % 40u;
				unsigned i, k;

				for (k = 0; k < 4u; k++)
					for (i = x; i < x + word && i < PAGE_W - 40u; i += 2u)
						page[(y + k) * PAGE_W + i] = 0;
				x += word + 5u;
			}
		for (y = 0; y < PAGE_H / 2u; y++)
			for (x = 0; x < PAGE_W / 2u; x++)
				half[y * (PAGE_W / 2u) + x] = (uint8_t)((page[2u * y * PAGE_W + 2u * x] + page[2u * y * PAGE_W + 2u * x + 1u]
				                                         + page[(2u * y + 1u) * PAGE_W + 2u * x]
				                                         + page[(2u * y + 1u) * PAGE_W + 2u * x + 1u]) / 4u);
		CHECK(put_page(path, page, PAGE_W, PAGE_H) && fzn_media_picture_print_file(path, 1, &a) == FZN_MEDIA_PICTURE_OK,
		      "a page did not print");
		CHECK(put_page(path, half, PAGE_W / 2u, PAGE_H / 2u)
		              && fzn_media_picture_print_file(path, 1, &b) == FZN_MEDIA_PICTURE_OK, "half a page did not print");
		d = fzn_media_picture_distance(&a, &b);
		worst = d > worst ? d : worst;
	}
	(void)unlink(path);
	printf("picture_print_test: a page of text half as large: at most %u bits\n", worst);
	CHECK(worst <= 15u, "a page half as large differed by %u bits", worst);
}

static void videos(const char *dir)
{
	fzn_media_picture_print_t a[FZN_MEDIA_VIDEO_PRINTS], b[FZN_MEDIA_VIDEO_PRINTS], c[FZN_MEDIA_VIDEO_PRINTS];
	size_t an = 0, bn = 0, cn = 0, i;
	char first[300], again[300], other[300];
	unsigned worst_near = 0, best_far = FZN_MEDIA_PICTURE_PRINT_BITS, d;

	(void)snprintf(first, sizeof(first), "%s/a.mp4", dir);
	(void)snprintf(again, sizeof(again), "%s/again.avi", dir);
	(void)snprintf(other, sizeof(other), "%s/other.mp4", dir);
	{
		char *make_a[] = { "ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", "mandelbrot=s=320x240:r=10",
			           "-t", "6", "-c:v", "libx264", "-pix_fmt", "yuv420p", first, NULL };
		char *make_again[] = { "ffmpeg", "-v", "error", "-y", "-i", first, "-vf", "scale=160:120", "-c:v",
			               "mpeg4", "-q:v", "12", again, NULL };
		char *make_other[] = { "ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", "testsrc2=s=320x240:r=10",
			               "-t", "6", "-c:v", "libx264", "-pix_fmt", "yuv420p", other, NULL };

		if (!run(make_a) || !run(make_again) || !run(make_other)) {
			fprintf(stderr, "picture_print_test: ffmpeg made no video (no libx264 or mpeg4?); those cases not run\n");
			(void)unlink(first);
			(void)unlink(again);
			(void)unlink(other);
			return;
		}
	}
	CHECK(fzn_media_video_print_file(first, a, &an) == FZN_MEDIA_PICTURE_OK && an == FZN_MEDIA_VIDEO_PRINTS,
	      "a video printed %zu points", an);
	CHECK(fzn_media_video_print_file(again, b, &bn) == FZN_MEDIA_PICTURE_OK && bn == FZN_MEDIA_VIDEO_PRINTS,
	      "the video encoded again printed %zu points", bn);
	CHECK(fzn_media_video_print_file(other, c, &cn) == FZN_MEDIA_PICTURE_OK && cn == FZN_MEDIA_VIDEO_PRINTS,
	      "another video printed %zu points", cn);
	for (i = 0; i < an && i < bn && i < cn; i++) {
		if ((d = fzn_media_picture_distance(&a[i], &b[i])) > worst_near)
			worst_near = d;
		if ((d = fzn_media_picture_distance(&a[i], &c[i])) < best_far)
			best_far = d;
	}
	printf("picture_print_test: a video encoded again: at most %u bits at a point; another video: at least %u\n",
	       worst_near, best_far);
	CHECK(worst_near <= NEAR, "a video encoded again differed by %u bits at a point", worst_near);
	CHECK(best_far >= FAR, "another video differed by only %u bits at a point", best_far);
	/* THE POINTS ARE THEIR OWN: a mandelbrot zooming is a different picture
	 * at 10 and at 90 per cent. */
	CHECK(an == FZN_MEDIA_VIDEO_PRINTS && fzn_media_picture_distance(&a[0], &a[4]) > NEAR,
	      "a zoom's first and last points printed alike: the seek went nowhere");
	CHECK(fzn_media_video_print_file("media/test/fixture/cbr.mp3", a, &an) == FZN_MEDIA_PICTURE_NO_PICTURE && !an,
	      "a tune printed as a video");
	(void)unlink(first);
	(void)unlink(again);
	(void)unlink(other);
}

int main(void)
{
	fzn_media_picture_print_t p, five[FZN_MEDIA_VIDEO_PRINTS];

	grids();
	turned();
	if (!fzn_media_decode_available()) {
		size_t n = 9;

		CHECK(fzn_media_picture_print_file("media/test/fixture/photo.jpg", 1, &p) == FZN_MEDIA_PICTURE_NONE,
		      "a build with no decoder printed");
		CHECK(fzn_media_video_print_file("media/test/fixture/video.mov", five, &n) == FZN_MEDIA_PICTURE_NONE && !n,
		      "a build with no decoder printed a video");
	} else {
		char *version[] = { "ffmpeg", "-v", "error", "-version", NULL };
		const char *tmp = getenv("TMPDIR");
		char dir[256];

		CHECK(fzn_media_picture_print_file("media/test/fixture/photo.jpg", 1, &p) == FZN_MEDIA_PICTURE_OK,
		      "the photograph fixture did not print");
		CHECK(fzn_media_picture_print_file("media/test/fixture/plain.jpg", 1, &p) == FZN_MEDIA_PICTURE_OK,
		      "a 17 by 9 picture did not print");
		(void)snprintf(dir, sizeof(dir), "%s/fzn-picture-XXXXXX", tmp && *tmp ? tmp : "/tmp");
		if (!mkdtemp(dir)) {
			CHECK(0, "no scratch directory");
		} else {
			pages(dir);
			if (run(version)) {
				pictures(dir);
				videos(dir);
			} else {
				fprintf(stderr, "picture_print_test: no ffmpeg program; the made pictures not printed\n");
			}
			CHECK(rmdir(dir) == 0, "the scratch directory was left with something in it");
		}
	}
	if (failures) {
		fprintf(stderr, "media picture_print_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("media picture_print_test: all %d checks passed\n", checks);
	return 0;
}
