/*
 * A fuzz harness for a file a contact or a group's member sends, sec 2430: what
 * this host and its windows read of one without opening it in another program.
 *
 *   tags     what a file's first bytes say of it (`media/tags.h`);
 *   file     the same by ranges, as `node/` reads a file it holds, of a length
 *            the input does not hold: noughts are read there;
 *   thumb    the small picture inside a photograph;
 *   places   where a file says it was taken, looked for before one is sent on;
 *   voice    a voice message (`media/voice.h`), each page's sum put right, as
 *            whoever makes one to do harm does.
 *
 * Whole ones are the files of `media/test/fixture/`.
 *
 * THE PROPERTIES: every tag is whole text within its bounds and said once; a
 * file is read in few pieces, and no more of it than some megabytes, however
 * long it says it is; a picture or a place found lies in the file; and the
 * packets and the samples of a voice message are within what one may have.
 */
#include "../tags.h"
#include "../voice.h"
#include "../../wire/bytes.h"
#include "../../wire/test/fuzz_drive.h"

enum { TAGS, WHOLE, THUMB, PLACES, VOICE, FUZZ_KINDS_N };
#define FUZZ_KINDS 5u
_Static_assert(FUZZ_KINDS == (unsigned)FUZZ_KINDS_N, "every reader has its name");
static const char *const fuzz_kind[FUZZ_KINDS] = { "tags", "file", "thumb", "places", "voice" };

static void well_formed(const fzn_media_tags_t *t)
{
	size_t i, k;

	if (t->count > FZN_MEDIA_TAGS_MAX) {
		fuzz_fail("more tags than there is room for");
		return;
	}
	for (i = 0; i < t->count; i++) {
		const fzn_media_tag_t *const one = &t->tags[i];

		if (!one->name || !one->value_len || one->value_len > FZN_MEDIA_TAG_VALUE_MAX
		    || strlen(one->value) != one->value_len)
			fuzz_fail("a tag is no whole text");
		for (k = 0; k < one->value_len && k < FZN_MEDIA_TAG_VALUE_MAX; k++)
			if ((unsigned char)one->value[k] < 0x20u || one->value[k] == 0x7f)
				fuzz_fail("a tag has a control byte");
		for (k = 0; k < i; k++)
			if (one->name && t->tags[k].name && strcmp(one->name, t->tags[k].name) == 0)
				fuzz_fail("a tag is said twice");
	}
}

struct held {
	const uint8_t *at;
	size_t len;
	uint64_t whole, read;
	unsigned times;
};

static size_t held_read(void *ctx, uint64_t offset, uint8_t *buf, size_t len)
{
	struct held *const h = ctx;

	h->times++;
	h->read += len;
	if (offset >= h->whole)
		return 0;
	if (len > h->whole - offset)
		len = (size_t)(h->whole - offset);
	memset(buf, 0, len);
	if (offset < h->len)
		memcpy(buf, h->at + offset, len < h->len - offset ? len : (size_t)(h->len - offset));
	return len;
}

static uint32_t ogg_sum(uint32_t sum, const uint8_t *p, size_t len)
{
	unsigned i;

	while (len--)
		for (sum ^= (uint32_t)*p++ << 24, i = 0; i < 8u; i++)
			sum = sum << 1 ^ (sum & 0x80000000u ? 0x04c11db7u : 0u);
	return sum;
}

/* EACH PAGE'S SUM PUT RIGHT, as far as the pages can be told. */
static void ogg_right(uint8_t *b, size_t len)
{
	size_t at = 0, i, whole;

	while (len - at >= 27u && len - at >= 27u + (size_t)b[at + 26u]) {
		const uint32_t none = 0;
		uint32_t sum;

		whole = 27u + b[at + 26u];
		for (i = 0; i < b[at + 26u]; i++)
			whole += b[at + 27u + i];
		if (whole > len - at)
			return;
		memcpy(b + at + 22u, &none, 4u);
		sum = ogg_sum(0, b + at, whole);
		b[at + 22u] = (uint8_t)sum;
		b[at + 23u] = (uint8_t)(sum >> 8);
		b[at + 24u] = (uint8_t)(sum >> 16);
		b[at + 25u] = (uint8_t)(sum >> 24);
		at += whole;
	}
}

static void voice(const uint8_t *in, size_t len)
{
	uint8_t *const b = malloc(len ? len : 1u), packet[FZN_VOICE_PACKET_MAX];
	fzn_voice_reader_t r;
	size_t n, packets = 0;

	if (!b)
		return;
	memcpy(b, in, len);
	ogg_right(b, len);
	(void)fzn_voice_samples(b, len);
	if (fzn_voice_read_open(&r, b, len)) {
		fuzz_took();
		if (r.channels < 1u || r.channels > 2u)
			fuzz_fail("a voice message of no channel, or of many");
		while (fzn_voice_read_packet(&r, packet, &n) == 1) {
			if (n > sizeof(packet) || fzn_voice_packet_samples(packet, n) > FZN_VOICE_SAMPLES_MAX)
				fuzz_fail("a packet longer than one may be");
			if (++packets > len) {
				fuzz_fail("a voice message has more packets than bytes");
				break;
			}
		}
		/* ASKED ONCE MORE, as a player at its end does. */
		if (fzn_voice_read_packet(&r, packet, &n) == 1)
			fuzz_fail("a packet after the last");
	}
	free(b);
}

static void fuzz_one(const uint8_t *in, size_t len)
{
	const unsigned which = in[0] % FUZZ_KINDS;
	fzn_media_tags_t t;

	in++;
	len--;
	if (which == TAGS) {
		if (fzn_media_tags_read(in, len, &t))
			fuzz_took();
		well_formed(&t);
	} else if (which == WHOLE && len > 1u) {
		struct held h = { in + 1, len - 1u, 0, 0, 0 };

		/* HOW MUCH LONGER THAN ITS BYTES it says it is. */
		h.whole = h.len + (in[0] ? (uint64_t)1u << (in[0] & 47u) : 0u);
		if (fzn_media_tags_read_file(held_read, &h, h.whole, &t))
			fuzz_took();
		well_formed(&t);
		if (h.times > 1024u || h.read > ((uint64_t)4u << 20))
			fuzz_fail("a file is read over and over for what it says of itself");
	} else if (which == THUMB) {
		size_t at = 0, n = 0;

		if (fzn_media_exif_thumbnail(in, len, &at, &n)) {
			fuzz_took();
			if (!n || at > len || n > len - at)
				fuzz_fail("a small picture lies outside its file");
		}
	} else if (which == PLACES) {
		fzn_media_span_t span[64];
		const size_t n = fzn_media_place_spans(in, len, span, 64u);
		size_t i;

		if (n)
			fuzz_took();
		for (i = 0; i < n && i < 64u && n != SIZE_MAX; i++)
			if (span[i].at > len || span[i].len > len - span[i].at)
				fuzz_fail("a place lies outside its file");
	} else if (which == VOICE) {
		voice(in, len);
	}
}

/* ---- the whole files ------------------------------------------------------ */

static size_t fuzz_seed(unsigned which, uint8_t *out, size_t cap)
{
	static const struct {
		uint8_t kind;
		const char *name;
	} FILES[] = {
		{ TAGS, "photo.jpg" }, { TAGS, "photo_le.jpg" }, { TAGS, "v23.mp3" }, { TAGS, "v24.mp3" }, { TAGS, "song.flac" },
		{ TAGS, "song.ogg" }, { WHOLE, "song.m4a" }, { WHOLE, "video.mov" }, { WHOLE, "video_apple.mov" },
		{ WHOLE, "song.ogg" }, { WHOLE, "cbr.mp3" }, { WHOLE, "v24.mp3" }, { THUMB, "photo_thumb.jpg" },
		{ PLACES, "photo.jpg" }, { PLACES, "photo_le.jpg" }, { PLACES, "video_apple.mov" }, { PLACES, "video_place.mkv" },
		{ VOICE, "memo.opus" },
	};
	char path[128];
	size_t n, head = 1u;
	FILE *f;

	if (which >= sizeof(FILES) / sizeof(FILES[0]))
		return 0;
	(void)snprintf(path, sizeof(path), "media/test/fixture/%s", FILES[which].name);
	if (!(f = fopen(path, "rb"))) {
		fprintf(stderr, "%s cannot be read: run from the tree's own directory\n", path);
		exit(1);
	}
	out[0] = FILES[which].kind;
	if (out[0] == WHOLE)
		out[head++] = 0u;
	n = fread(out + head, 1u, cap - head, f);
	(void)fclose(f);
	return n ? head + n : 0u;
}

#include "../../wire/test/fuzz_drive.h"
