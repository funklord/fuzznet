/*
 * tags_test -- what a file says of itself, project.md sec 1447: the fixtures
 * tool/media_fixtures.py wrote with other tools' hands (ffmpeg, mutagen,
 * metaflac, Pillow) read back name by name -- ID3v2.4 and v2.3 in three
 * encodings, FLAC's comments past a picture block, a big- and a little-endian
 * EXIF with GPS, a JPEG with none, Ogg Vorbis and Opus -- and then each cut at every length and mangled
 * 20000 ways, seeded: nothing read past the bytes given (which `sancheck`
 * turns into a failure), and every value read UTF-8 with no control
 * character. Run from the tree's root, where the fixtures are.
 */
#include "../tags.h"
#include "../../wire/generated/mp4.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int checks, failures;

#define CHECK(cond, what)                                                                  \
	do {                                                                               \
		checks++;                                                                  \
		if (!(cond)) {                                                             \
			failures++;                                                        \
			fprintf(stderr, "  FAIL tags_test.c:%d: %s\n", __LINE__, what);   \
		}                                                                          \
	} while (0)

static uint8_t *slurp(const char *path, size_t *len)
{
	FILE *f = fopen(path, "rb");
	uint8_t *b;
	long n;

	if (!f)
		return NULL;
	if (fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) <= 0 || fseek(f, 0, SEEK_SET) != 0
	    || !(b = malloc((size_t)n))) {
		fclose(f);
		return NULL;
	}
	*len = fread(b, 1, (size_t)n, f);
	fclose(f);
	return b;
}

/* `name` read as `want`. */
static int is(const fzn_media_tags_t *t, const char *name, const char *want)
{
	const fzn_media_tag_t *g = fzn_media_tag_find(t, name);

	if (!g || strcmp(g->value, want) != 0) {
		fprintf(stderr, "    %s: read \"%s\", want \"%s\"\n", name, g ? g->value : "(none)", want);
		return 0;
	}
	return 1;
}

static int absent(const fzn_media_tags_t *t, const char *name)
{
	return fzn_media_tag_find(t, name) == NULL;
}

/* Every value well formed: UTF-8, no control character, no space at
 * either end, not empty, within bounds; each name once. */
static int well_formed(const fzn_media_tags_t *t)
{
	size_t i, k, j;

	if (t->count > FZN_MEDIA_TAGS_MAX)
		return 0;
	for (i = 0; i < t->count; i++) {
		const fzn_media_tag_t *g = &t->tags[i];
		const uint8_t *v = (const uint8_t *)g->value;

		if (!g->name || !g->value_len || g->value_len > FZN_MEDIA_TAG_VALUE_MAX || v[g->value_len]
		    || v[0] == ' ' || v[g->value_len - 1] == ' ' || strlen(g->value) != g->value_len)
			return 0;
		for (j = 0; j < i; j++)
			if (strcmp(t->tags[j].name, g->name) == 0)
				return 0;
		for (k = 0; k < g->value_len;) {
			size_t n = v[k] < 0x80u ? 1 : (v[k] & 0xE0u) == 0xC0u ? 2 : (v[k] & 0xF0u) == 0xE0u ? 3
			                                                            : (v[k] & 0xF8u) == 0xF0u ? 4 : 0;
			if (!n || k + n > g->value_len || (n == 1 && (v[k] < 0x20u || v[k] == 0x7Fu)))
				return 0;
			for (j = 1; j < n; j++)
				if ((v[k + j] & 0xC0u) != 0x80u)
					return 0;
			k += n;
		}
	}
	return 1;
}

struct served;
static size_t serve(void *ctx, uint64_t offset, uint8_t *buf, size_t len);
static unsigned by_ranges(const uint8_t *b, size_t len);

/* Cut at every length, then mangled: a byte, a four-byte field, a run
 * copied over -- each read into a buffer of exactly its size, so a read
 * past it is ASan's to see. */
static unsigned mangle(const uint8_t *whole, size_t len, uint64_t *rng, unsigned cases)
{
	unsigned bad = 0, c;
	size_t cut;

	for (cut = 0; cut <= len; cut++) {
		uint8_t *b = malloc(cut ? cut : 1u);
		fzn_media_tags_t t;

		memcpy(b, whole, cut);
		(void)fzn_media_tags_read(b, cut, &t);
		bad += !well_formed(&t);
		free(b);
	}
	for (c = 0; c < cases; c++) {
		uint8_t *b = malloc(len);
		fzn_media_tags_t t;
		size_t at, k;

		memcpy(b, whole, len);
		*rng ^= *rng << 13, *rng ^= *rng >> 7, *rng ^= *rng << 17;
		at = (size_t)(*rng % len);
		switch ((*rng >> 40) % 3u) {
		case 0:
			b[at] = (uint8_t)(*rng >> 48);
			break;
		case 1:
			for (k = 0; k < 4u && at + k < len; k++)
				b[at + k] = (uint8_t)(*rng >> (32 + 8 * k));
			break;
		default:
			for (k = 0; k < 16u && at + k < len; k++)
				b[at + k] = whole[(at * 7u + k) % len];
			break;
		}
		(void)fzn_media_tags_read(b, len, &t);
		bad += !well_formed(&t);
		bad += by_ranges(b, len);
		{
			size_t th_at = 0, th_n = 0;

			if (fzn_media_exif_thumbnail(b, len, &th_at, &th_n) && (th_at > len || th_n > len - th_at))
				bad++;
		}
		free(b);
	}
	return bad;
}

/* A FILE SERVED BY RANGES, sec 1452: `base` as it is, or -- `grow` set --
 * with the box at `grow_at` (an MP4's media data) made `grow` bytes longer,
 * its size field patched and its new bytes zeros, so the movie box after it
 * stands a gigabyte further on. Counts what was asked for. */
struct served {
	const uint8_t *base;
	size_t len;
	uint64_t grow;
	size_t grow_at;
	uint64_t asked;
	unsigned reads;
};

static size_t serve(void *ctx, uint64_t offset, uint8_t *buf, size_t len)
{
	struct served *f = (struct served *)ctx;
	const uint64_t whole = f->len + f->grow;
	size_t i;

	f->reads++;
	f->asked += len;
	if (offset >= whole)
		return 0;
	if (len > whole - offset)
		len = (size_t)(whole - offset);
	for (i = 0; i < len; i++) {
		const uint64_t at = offset + i;
		uint8_t v;

		if (!f->grow || at < f->grow_at + 8u) {
			v = f->base[at];
			/* THE GROWN BOX'S SIZE, a u32 at its start. */
			if (f->grow && at >= f->grow_at && at < f->grow_at + 4u) {
				const uint32_t size = ((uint32_t)f->base[f->grow_at] << 24 | (uint32_t)f->base[f->grow_at + 1] << 16
				                       | (uint32_t)f->base[f->grow_at + 2] << 8 | f->base[f->grow_at + 3])
				                      + (uint32_t)f->grow;
				v = (uint8_t)(size >> (8u * (3u - (unsigned)(at - f->grow_at))));
			}
		} else if (at < f->grow_at + 8u + f->grow) {
			v = 0;
		} else {
			v = f->base[at - f->grow];
		}
		buf[i] = v;
	}
	return len;
}

/* The same bytes read by ranges, as an MP4 is walked: 1 when what it read
 * is not well formed. */
static unsigned by_ranges(const uint8_t *b, size_t len)
{
	struct served f = { b, len, 0, 0, 0, 0 };
	fzn_media_tags_t t;

	(void)fzn_media_tags_read_file(serve, &f, len, &t);
	return !well_formed(&t);
}

/* `what` in `b`, or NULL. */
static const uint8_t *find(const uint8_t *b, size_t len, const char *what)
{
	const size_t n = strlen(what);
	size_t at;

	for (at = 0; at + n <= len; at++)
		if (memcmp(b + at, what, n) == 0)
			return b + at;
	return NULL;
}

int main(void)
{
	static const char *files[] = { "media/test/fixture/v24.mp3", "media/test/fixture/v23.mp3",
	                               "media/test/fixture/song.flac", "media/test/fixture/photo.jpg",
	                               "media/test/fixture/plain.jpg", "media/test/fixture/photo_le.jpg",
	                               "media/test/fixture/song.ogg", "media/test/fixture/memo.opus",
	                               "media/test/fixture/song.m4a", "media/test/fixture/song_fast.m4a" };
	fzn_media_tags_t t;
	uint8_t *b[10];
	size_t len[10], i;
	uint64_t rng = 0x1447u;
	unsigned bad = 0;

	for (i = 0; i < 10u; i++) {
		b[i] = slurp(files[i], &len[i]);
		if (!b[i]) {
			fprintf(stderr, "tags_test: cannot read %s; run from the tree's root\n", files[i]);
			return 1;
		}
	}

	/* ID3v2.4, ffmpeg's: UTF-8, TDRC, a track and a disc of totals. */
	(void)fzn_media_tags_read(b[0], len[0], &t);
	CHECK(t.format == FZN_MEDIA_ID3 && is(&t, "title", "Night Drive") && is(&t, "artist", "Svalbard Echo")
	              && is(&t, "album", "Polar Lights") && is(&t, "album_artist", "Various")
	              && is(&t, "genre", "Synthwave") && is(&t, "track", "3/12") && is(&t, "disc", "1/2")
	              && is(&t, "year", "2019"),
	      "an ID3v2.4 tag was not read as ffmpeg wrote it");

	/* ID3v2.3, mutagen's: plain u32 frame sizes, UTF-16 with a byte order
	 * mark past Latin-1 and the BMP's edge, Latin-1, TYER, TLEN. */
	(void)fzn_media_tags_read(b[1], len[1], &t);
	CHECK(t.format == FZN_MEDIA_ID3 && is(&t, "title", "F\xc3\xb6rl\xc3\xa5t \xe2\x80\x94 \xe5\xa4\x9c")
	              && is(&t, "artist", "Bj\xc3\xb6rk") && is(&t, "album", "Homogenic (Deluxe Edition, Remastered in 2024, with the Bonus Tracks and Live Recordings)") && is(&t, "track", "7")
	              && is(&t, "year", "1997") && is(&t, "duration", "250"),
	      "an ID3v2.3 tag was not read as mutagen wrote it");

	/* FLAC: the length from STREAMINFO (0.25 s at 8 kHz), names in any
	 * case, the track and its total joined, the comments after a picture. */
	(void)fzn_media_tags_read(b[2], len[2], &t);
	CHECK(t.format == FZN_MEDIA_FLAC && is(&t, "duration", "250") && is(&t, "title", "Waltz for Debby")
	              && is(&t, "artist", "Bill Evans") && is(&t, "album", "Sunday at the Village Vanguard")
	              && is(&t, "track", "2/6") && is(&t, "year", "1961-06-25"),
	      "a FLAC file's comments were not read as metaflac wrote them");

	/* EXIF, big-endian: the original time over the file's, the maker once,
	 * the EXIF size over the frame's, GPS north and east in degrees. */
	(void)fzn_media_tags_read(b[3], len[3], &t);
	CHECK(t.format == FZN_MEDIA_JPEG && is(&t, "taken", "2023-07-14T21:45:30")
	              && is(&t, "camera", "Canon EOS 5D Mark IV") && is(&t, "orientation", "6")
	              && is(&t, "width", "4000") && is(&t, "height", "3000")
	              && is(&t, "place", "67.8560000,20.2250000"),
	      "a photograph's EXIF was not read as Pillow wrote it");

	/* No EXIF: the frame's own size, and nothing else claimed. */
	(void)fzn_media_tags_read(b[4], len[4], &t);
	CHECK(t.format == FZN_MEDIA_JPEG && t.count == 2u && is(&t, "width", "17") && is(&t, "height", "9")
	              && absent(&t, "taken") && absent(&t, "camera"),
	      "a JPEG with no EXIF was not read for its frame alone");

	/* EXIF little-endian: south and west negative, the file's time where
	 * there is no original, a maker's trailing spaces gone. */
	(void)fzn_media_tags_read(b[5], len[5], &t);
	CHECK(t.format == FZN_MEDIA_JPEG && is(&t, "taken", "2025-12-31T23:59:58") && is(&t, "camera", "OnePlus")
	              && is(&t, "place", "-33.8650000,-70.6500000") && is(&t, "width", "8"),
	      "a little-endian EXIF was not read as Pillow wrote it");

	/* OGG, sec 1451: Vorbis's comments in the stream's second packet, and
	 * Opus's after "OpusTags". */
	(void)fzn_media_tags_read(b[6], len[6], &t);
	CHECK(t.format == FZN_MEDIA_OGG && is(&t, "title", "Snow on the Fjord") && is(&t, "artist", "Kvist")
	              && is(&t, "album", "Vinter") && is(&t, "track", "4") && is(&t, "year", "2021"),
	      "an Ogg Vorbis stream's comments were not read as ffmpeg wrote them");
	(void)fzn_media_tags_read(b[7], len[7], &t);
	CHECK(t.format == FZN_MEDIA_OGG && is(&t, "title", "Voice memo") && is(&t, "artist", "Anna"),
	      "an Ogg Opus stream's tags were not read as ffmpeg wrote them");

	/* MP4, sec 1452, read by ranges: the movie box after the media and
	 * before it, ffmpeg's item list, and the length from the movie header. */
	for (i = 8; i < 10u; i++) {
		struct served f = { b[i], len[i], 0, 0, 0, 0 };

		(void)fzn_media_tags_read_file(serve, &f, len[i], &t);
		CHECK(t.format == FZN_MEDIA_MP4 && is(&t, "title", "Midnight Sun") && is(&t, "artist", "Lumo")
		              && is(&t, "album_artist", "Various") && is(&t, "album", "Arctic Nights")
		              && is(&t, "track", "2/9") && is(&t, "disc", "1/1") && is(&t, "year", "2018")
		              && is(&t, "genre", "Ambient") && is(&t, "duration", "250"),
		      "an MP4's items were not read as ffmpeg wrote them");
	}
	/* A GIGABYTE OF MEDIA BEFORE THE MOVIE BOX, walked over and not read:
	 * what was asked for stays small. */
	{
		const uint8_t *mdat = NULL;
		size_t k;

		for (k = 0; k + 4u <= len[8] && !mdat; k++)
			if (memcmp(b[8] + k, "mdat", 4) == 0)
				mdat = b[8] + k;
		struct served f = { b[8], len[8], (uint64_t)1 << 30, mdat ? (size_t)(mdat - b[8]) - 4u : 0, 0, 0 };

		(void)fzn_media_tags_read_file(serve, &f, len[8] + f.grow, &t);
		CHECK(mdat && is(&t, "title", "Midnight Sun") && f.asked < 4u * FZN_MEDIA_TAGS_HEAD,
		      "an MP4's movie box past a gigabyte of media was not reached by its sizes alone");
		printf("  an MP4 with a gigabyte before its movie box: %u reads, %llu bytes asked\n", f.reads,
		       (unsigned long long)f.asked);
	}
	/* OGG'S LENGTH FROM ITS LAST PAGE, sec 1456: Vorbis's granule over its
	 * rate; Opus's less its pre-skip over 48 kHz, as RFC 7845 section 4 has
	 * playback -- 250 ms of input, where ffprobe's 256.5 counts the skip.
	 * Read by its head alone, neither has a length. */
	for (i = 6; i < 8u; i++) {
		struct served f = { b[i], len[i], 0, 0, 0, 0 };

		(void)fzn_media_tags_read_file(serve, &f, len[i], &t);
		CHECK(t.format == FZN_MEDIA_OGG && is(&t, "duration", "250"), "an Ogg stream's length was not its last page's");
		(void)fzn_media_tags_read(b[i], len[i], &t);
		CHECK(absent(&t, "duration"), "an Ogg stream read by its head said a length");
	}

	/* AN MP3'S LENGTH FROM ITS FIRST FRAME, sec 1456: ffmpeg's Info header
	 * says 6 frames of MPEG-2.5 layer III, 6 x 576 / 8000 = 432 ms as
	 * ffprobe says; a tag's own TLEN wins where there is one; and an MP3 of
	 * no tag and no Xing header, 64 kbit/s, is its bytes over the bitrate,
	 * 8359 x 8 / 64 = 1044 ms (ffprobe 1.044875 s). */
	{
		struct served f = { b[0], len[0], 0, 0, 0, 0 };
		size_t cbr_len = 0;
		uint8_t *cbr = slurp("media/test/fixture/cbr.mp3", &cbr_len);

		(void)fzn_media_tags_read_file(serve, &f, len[0], &t);
		CHECK(is(&t, "duration", "432"), "an MP3's length was not its Info header's frames");
		f.base = b[1];
		f.len = len[1];
		(void)fzn_media_tags_read_file(serve, &f, len[1], &t);
		CHECK(is(&t, "duration", "250"), "an MP3's TLEN did not win over its frames");
		f.base = cbr;
		f.len = cbr_len;
		(void)fzn_media_tags_read_file(serve, &f, cbr_len, &t);
		CHECK(cbr && t.format == FZN_MEDIA_MP3 && is(&t, "duration", "1044"),
		      "an MP3 of no tag at a constant bitrate was not its bytes over the bitrate");
		if (cbr)
			bad += mangle(cbr, cbr_len, &rng, 2000u);
		free(cbr);
	}

	/* A PHONE'S VIDEOS, sec 1460, ffmpeg's: QuickTime's, its time from the
	 * movie header in UTC, its place from udta's \xa9xyz, turned a quarter
	 * anticlockwise to be shown (ffmpeg's -display_rotation 90 is
	 * counter-clockwise: EXIF's 8); an iPhone's keyed metadata, its local
	 * time winning over the header's UTC, its place, a quarter clockwise
	 * (270, EXIF's 6). Both 64 by 48. And a song's
	 * M4A, whose movie header has a time too, says none: it has no picture. */
	{
		size_t mov_len = 0, apple_len = 0;
		uint8_t *mov = slurp("media/test/fixture/video.mov", &mov_len);
		uint8_t *apple = slurp("media/test/fixture/video_apple.mov", &apple_len);
		struct served f = { mov, mov_len, 0, 0, 0, 0 }, g = { apple, apple_len, 0, 0, 0, 0 };

		(void)fzn_media_tags_read_file(serve, &f, mov_len, &t);
		CHECK(mov && t.format == FZN_MEDIA_MP4 && is(&t, "taken", "2024-05-01T12:34:56") && is(&t, "width", "64")
		              && is(&t, "height", "48") && is(&t, "orientation", "8")
		              && is(&t, "place", "59.3293000,18.0686000") && is(&t, "duration", "500"),
		      "a QuickTime video's time, size, turn and place were not read as ffmpeg wrote them");
		(void)fzn_media_tags_read_file(serve, &g, apple_len, &t);
		CHECK(apple && is(&t, "taken", "2024-05-01T14:34:56") && is(&t, "orientation", "6")
		              && is(&t, "place", "37.3349000,-122.0090000"),
		      "an iPhone's keyed time and place were not read, or its local time did not win");
		/* THE SONGS, one with a real time put into its movie header -- as
		 * iTunes writes its encoding's -- ffmpeg's being 0. */
		for (i = 8; i < 10u; i++) {
			uint8_t *song = malloc(len[i]);
			uint8_t *mvhd = song ? memcpy(song, b[i], len[i]) : NULL;
			struct served h = { song, len[i], 0, 0, 0, 0 };
			size_t k;

			for (k = 0; mvhd && k + 16u < len[i]; k++)
				if (!memcmp(song + k, "mvhd", 4) && song[k + 4] == 0u) {
					memcpy(song + k + 8, "\xe2\x57\xe7\x70", 4); /* 2024-05-01 */
					break;
				}
			(void)fzn_media_tags_read_file(serve, &h, len[i], &t);
			CHECK(song && k + 16u < len[i] && absent(&t, "taken") && absent(&t, "width") && is(&t, "title", "Midnight Sun"),
			      "a song's M4A was read as a video");
			free(song);
		}
		if (mov)
			bad += mangle(mov, mov_len, &rng, 2000u);
		if (apple)
			bad += mangle(apple, apple_len, &rng, 2000u);
		free(mov);
		free(apple);
	}

	/* THE OTHER FORMATS by ranges read their head as before. */
	{
		struct served f = { b[1], len[1], 0, 0, 0, 0 };

		(void)fzn_media_tags_read_file(serve, &f, len[1], &t);
		CHECK(t.format == FZN_MEDIA_ID3 && is(&t, "artist", "Bj\xc3\xb6rk") && f.reads == 1u,
		      "a file read by ranges that is no MP4 was not read by its head alone");
	}

	/* THE CAMERA'S OWN THUMBNAIL, sec 1455: jhead's, found where jhead's
	 * own -st extracts it, byte for byte; a photograph without one has none. */
	{
		size_t thumb_len = 0, with_len = 0, at = 0, n = 0;
		uint8_t *with = slurp("media/test/fixture/photo_thumb.jpg", &with_len);
		uint8_t *thumb = slurp("media/test/fixture/photo_thumb.thumb", &thumb_len);

		CHECK(with && thumb && fzn_media_exif_thumbnail(with, with_len, &at, &n) && n == thumb_len
		              && !memcmp(with + at, thumb, n),
		      "an EXIF thumbnail was not found as jhead extracts it");
		CHECK(!fzn_media_exif_thumbnail(b[3], len[3], &at, &n) && !fzn_media_exif_thumbnail(b[1], len[1], &at, &n),
		      "a thumbnail was found where none was written");
		free(with);
		free(thumb);
	}

	/* A HEAD CUT SHORT still reads what is whole in it: the ID3v2.4 tag's
	 * first frames, from a buffer ending inside the tag. */
	(void)fzn_media_tags_read(b[0], 40u, &t);
	CHECK(t.format == FZN_MEDIA_ID3 && well_formed(&t) && absent(&t, "year"),
	      "a tag cut short was read past its end, or not as a tag");

	/* WHERE IT WAS TAKEN, TAKEN OUT, sec 1773: of every fixture that says, the
	 * place is gone and the rest reads as it did. */
	{
		static const char *const SAYS[] = { "photo.jpg", "photo_le.jpg", "video.mov", "video_apple.mov" };
		static const char *const QUIET[] = { "plain.jpg", "song.m4a", "song.flac" };
		char path[128];
		size_t k, m, n;

		for (k = 0; k < 4u; k++) {
			fzn_media_span_t span[32];
			fzn_media_tags_t was, now;
			size_t size = 0, had;

			(void)snprintf(path, sizeof(path), "media/test/fixture/%s", SAYS[k]);
			uint8_t *b_ = slurp(path, &size);
			struct served file = { b_, size, 0, 0, 0, 0 };
			if (!b_)
				return 2;
			(void)fzn_media_tags_read_file(serve, &file, size, &was);
			had = fzn_media_tag_find(&was, "place") != NULL;
			n = fzn_media_place_spans(b_, size, span, 32u);
			for (m = 0; m < n && m < 32u; m++) {
				CHECK(span[m].at <= size && span[m].len <= size - span[m].at, "a span lies past its file");
				memset(b_ + span[m].at, 0, span[m].len);
			}
			(void)fzn_media_tags_read_file(serve, &file, size, &now);
			CHECK(had && n && n <= 32u && !fzn_media_tag_find(&now, "place") && now.count + 1u == was.count,
			      "a file taken somewhere still says where, or says less else");
			/* A PHOTOGRAPH'S DEGREES stand apart from the directory naming them:
			 * three spans, and as many times three rationals. */
			if (k < 2u)
				CHECK(n == 3u && span[0].len == 24u && span[1].len == 24u, "the degrees were left in a photograph");
			CHECK(fzn_media_place_spans(b_, size, span, 32u) <= n, "what is clean is not found to be");
			free(b_);
		}
		for (k = 0; k < 3u; k++) {
			size_t size = 0;
			uint8_t *f;

			(void)snprintf(path, sizeof(path), "media/test/fixture/%s", QUIET[k]);
			if (!(f = slurp(path, &size)))
				return 2;
			CHECK(fzn_media_place_spans(f, size, NULL, 0) == 0, "a file that says nothing of where was found to");
			free(f);
		}
	}

	/* THE SAME PLACE IN OTHER FILES: photo.jpg's EXIF as a HEIF, a PNG and a WebP
	 * carry it, and an editor's XMP; and mangled, no span past the file. */
	{
		size_t n, k, size = 0, at, odd = 0;
		uint8_t *photo = slurp("media/test/fixture/photo.jpg", &size), *made = calloc(1, 4096u);
		fzn_media_span_t span[32];
		static const struct {
			const char *open;
			size_t open_len;
			const char *mark;
			size_t mark_len;
		} IN[] = { { "\0\0\0\x0c" "ftypheic\0\0\x0f\xf4mdat", 20u, "Exif\0\0", 6u },
			   { "\x89PNG\r\n\x1a\n\0\0\1\0", 12u, "eXIf", 4u },
			   { "RIFF\0\0\0\0WEBP", 12u, "EXIF\0\1\0\0", 8u } };
		static const char XMP[] = "<x:xmpmeta xmlns:x='adobe:ns:meta/'><r exif:GPSLatitude='59,19.7N'/></x:xmpmeta>",
		                  OTHER[] = "<x:xmpmeta xmlns:x='adobe:ns:meta/'><r dc:title='home'/></x:xmpmeta>";

		if (!photo || !made)
			return 2;
		for (at = 0; at + 6u < size && memcmp(photo + at, "Exif\0\0", 6) != 0; at++)
			;
		at += 6u;
		for (k = 0; k < 3u; k++) {
			const size_t head = IN[k].open_len + IN[k].mark_len;

			memset(made, 0, 4096u);
			memcpy(made, IN[k].open, IN[k].open_len);
			memcpy(made + IN[k].open_len, IN[k].mark, IN[k].mark_len);
			memcpy(made + head, photo + at, size - at);
			n = fzn_media_place_spans(made, 4096u, span, 32u);
			CHECK(n == fzn_media_place_spans(photo, size, NULL, 0) && n && span[0].at > head,
			      "a HEIF, a PNG or a WebP was not found to say where it was taken");
		}
		/* A HEIF WITH ITS TIFF BARE, as avifenc writes one. */
		memset(made, 0, 4096u);
		memcpy(made, IN[0].open, IN[0].open_len);
		memcpy(made + 24, photo + at, size - at);
		CHECK(fzn_media_place_spans(made, 4096u, span, 32u) == 3u, "a HEIF whose EXIF stands bare keeps its place");
		/* MADE TO TAKE A MINUTE: each entry a GPS directory, the same one, of
		 * them all. Refused, and at once. */
		{
			const size_t many = 60000u, all = 8u + 2u + many * 12u + 4u;
			uint8_t *slow = calloc(1, all);
			clock_t begun = clock();

			if (!slow)
				return 2;
			memcpy(slow, "II*\0\x08\0\0\0", 8);
			slow[8] = (uint8_t)many;
			slow[9] = (uint8_t)(many >> 8);
			for (k = 0; k < many; k++)
				memcpy(slow + 10u + k * 12u, "\x25\x88\4\0\1\0\0\0\x08\0\0\0", 12);
			CHECK(fzn_media_place_spans(slow, all, span, 32u) > 32u && clock() - begun < CLOCKS_PER_SEC,
			      "a photograph made to be slow was looked all through, or taken for clean");
			/* AND EACH ENTRY ITS EXIF DIRECTORY, for a maker's block, sec 1779. */
			for (k = 0; k < many; k++)
				memcpy(slow + 10u + k * 12u, "\x69\x87\4\0\1\0\0\0\x08\0\0\0", 12);
			begun = clock();
			CHECK(fzn_media_place_spans(slow, all, span, 32u) > 32u && clock() - begun < CLOCKS_PER_SEC,
			      "a photograph made to be slow by its EXIF directory was looked all through, or taken for clean");
			free(slow);
		}
		memset(made, 0, 4096u);
		memcpy(made, "\xff\xd8\xff\xe1", 4);
		memcpy(made + 40, XMP, sizeof(XMP) - 1u);
		n = fzn_media_place_spans(made, 4096u, span, 32u);
		CHECK(n == 1u && span[0].at == 40u && span[0].len == sizeof(XMP) - 1u - strlen("</x:xmpmeta>"),
		      "an editor's note of the place was not found");
		memset(made + 40, 0, sizeof(XMP));
		memcpy(made + 40, OTHER, sizeof(OTHER) - 1u);
		CHECK(!fzn_media_place_spans(made, 4096u, NULL, 0), "an editor's other words were taken for a place");
		for (k = 0; k < 20000u; k++) {
			size_t len_, m;

			memcpy(made, photo, size);
			for (m = 0; m < 1u + (k & 3u); m++) {
				rng = rng * 1103515245u + 12345u;
				made[(rng >> 8) % size] = (uint8_t)(rng >> 3);
			}
			len_ = 12u + (rng >> 5) % (size - 12u);
			/* IN ROOM OF ITS OWN LENGTH, for a sanitizer to see past. */
			{
				uint8_t *exact = malloc(len_);

				if (!exact)
					return 2;
				memcpy(exact, made, len_);
				n = fzn_media_place_spans(exact, len_, span, 32u);
				free(exact);
			}
			for (m = 0; m < n && m < 32u; m++)
				odd += span[m].at > len_ || span[m].len > len_ - span[m].at;
		}
		CHECK(!odd, "of a mangled photograph a span lies past it");
		free(photo);
		free(made);
	}

	/* THE PLACE WHERE A FILE KEEPS IT IN ITS OWN WAY, sec 1779: a maker's block,
	 * IPTC's city in a JPEG, an XMP packet naming a city in words, and a
	 * Matroska tag as FFmpeg writes a phone's place into one; each mangled, no
	 * span past its file. */
	{
		/* A TIFF: IFD0 naming the EXIF directory at 26, whose one entry is a
		 * maker's block of 20 bytes at 44. */
		static const uint8_t MAKER[] = "II*\0\x08\0\0\0"
		                               "\x01\0" "\x69\x87\x04\0\x01\0\0\0\x1a\0\0\0" "\0\0\0\0"
		                               "\x01\0" "\x7c\x92\x07\0\x14\0\0\0\x2c\0\0\0" "\0\0\0\0"
		                               "Panasonic\0Stockholm\0";
		static const uint8_t IPTC[] = "\xff\xd8\xff\xed\0\x34" "Photoshop 3.0\0" "8BIM\x04\x04\0\0\0\0\0\x18"
		                              "\x1c\x02\x5a\0\x09" "Stockholm" "\x1c\x02\x78\0\x05" "hello"
		                              "\xff\xda\0\x02\xff\xd9";
		static const char CITY[] = "<x:xmpmeta xmlns:x='adobe:ns:meta/'><r photoshop:City='Stockholm'/></x:xmpmeta>";
		fzn_media_span_t span[32];
		uint8_t jpeg[256];
		size_t n, size = 0, k, odd = 0;
		uint8_t *mkv = slurp("media/test/fixture/video_place.mkv", &size), *plain;
		size_t plain_size = 0;

		if (!mkv || !(plain = slurp("media/test/fixture/video_plain.mkv", &plain_size)))
			return 2;
		n = fzn_media_place_spans(MAKER, sizeof(MAKER) - 1u, span, 32u);
		CHECK(n == 1u && span[0].at == 44u && span[0].len == 20u, "a maker's block was not found, whole");
		memset(jpeg, 0, sizeof(jpeg));
		memcpy(jpeg, "\xff\xd8\xff\xe1\0\0Exif\0\0", 12);
		memcpy(jpeg + 12, MAKER, sizeof(MAKER) - 1u);
		n = fzn_media_place_spans(jpeg, sizeof(jpeg), span, 32u);
		CHECK(n == 1u && span[0].at == 12u + 44u && span[0].len == 20u, "a maker's block in a JPEG was not found");
		n = fzn_media_place_spans(IPTC, sizeof(IPTC) - 1u, span, 32u);
		CHECK(n == 1u && span[0].len == 9u && !memcmp(IPTC + span[0].at, "Stockholm", 9),
		      "IPTC's city was not found, or its caption was taken with it");
		memset(jpeg, 0, sizeof(jpeg));
		memcpy(jpeg, "\xff\xd8\xff\xe1", 4);
		memcpy(jpeg + 40, CITY, sizeof(CITY) - 1u);
		CHECK(fzn_media_place_spans(jpeg, sizeof(jpeg), span, 32u) == 1u && span[0].at == 40u,
		      "an XMP packet naming a city in words was not found");
		n = fzn_media_place_spans(mkv, size, span, 32u);
		for (k = 0; k < n && k < 32u; k++)
			memset(mkv + span[k].at, 0, span[k].len);
		CHECK(n == 1u && find(mkv, size, "+59.3293") == NULL && find(mkv, size, "ENCODER") != NULL,
		      "a Matroska video still says where it was taken, or says less else");
		CHECK(fzn_media_place_spans(mkv, size, NULL, 0) <= n && fzn_media_place_spans(plain, plain_size, NULL, 0) == 0,
		      "a Matroska video that says nothing of where was found to");
		free(mkv);
		mkv = slurp("media/test/fixture/video_place.mkv", &size);
		if (!mkv)
			return 2;
		for (k = 0; k < 15000u; k++) {
			const uint8_t *from = k % 3u == 0 ? MAKER : k % 3u == 1 ? IPTC : mkv;
			const size_t all = k % 3u == 0 ? sizeof(MAKER) - 1u : k % 3u == 1 ? sizeof(IPTC) - 1u : size;
			size_t len_, m;
			uint8_t *exact;

			rng = rng * 1103515245u + 12345u;
			len_ = 12u + (rng >> 5) % (all - 12u);
			if (!(exact = malloc(len_)))
				return 2;
			memcpy(exact, from, len_);
			for (m = 0; m < 1u + (k & 3u); m++) {
				rng = rng * 1103515245u + 12345u;
				exact[(rng >> 8) % len_] = (uint8_t)(rng >> 3);
			}
			n = fzn_media_place_spans(exact, len_, span, 32u);
			free(exact);
			for (m = 0; m < n && m < 32u; m++)
				odd += span[m].at > len_ || span[m].len > len_ - span[m].at;
		}
		CHECK(!odd, "of a mangled maker's block, IPTC or Matroska a span lies past it");
		free(mkv);
		free(plain);
	}

	/* AN MP4 ITEM'S NEED SAID WHOLE, sec 2095: a `data` box claiming 2^31 + 16
	 * bytes needs that many, not 2^31 - 1. situc 1.20 held the size to its
	 * leaf bound before subtracting the header (situ 26.1685); every caller
	 * here hands its real buffer, which a need past 2^31 exceeds either way. */
	{
		static const uint8_t head[16] = { 0x80, 0x00, 0x00, 0x10, 'd', 'a', 't', 'a' };
		uint32_t need = 0;

		CHECK(fzn_mp4_item_data_required(head, 16u, &need) == SITU_ERR_TRUNCATED && need == 0x80000010u,
		      "an MP4 item's need past 2^31 was not said whole");
		if (need != 0x80000010u)
			fprintf(stderr, "    need %#x\n", need);
		CHECK(fzn_mp4_item_data_required(head, 3u, &need) == SITU_ERR_TRUNCATED && need == 16u,
		      "an MP4 item's need was read before its size had arrived");
	}

	/* Nothing a catalogue reads. */
	CHECK(fzn_media_tags_read((const uint8_t *)"RIFF....WAVE", 12u, &t) == 0 && t.format == FZN_MEDIA_UNKNOWN
	              && fzn_media_tags_read(NULL, 0, &t) == 0,
	      "a file of no format read was taken as one");

	for (i = 0; i < 10u; i++)
		bad += mangle(b[i], len[i], &rng, 4000u);
	CHECK(bad == 0, "a file cut short or mangled read a value that is not well formed");
	printf("  ten files cut at every length and mangled 40000 ways, two videos 4000: %u ill-formed\n", bad);

	for (i = 0; i < 10u; i++)
		free(b[i]);
	printf("tags_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
