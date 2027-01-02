/* A voice message's file: media/voice.h, sec 1768. */
#include "voice.h"

#include "../wire/generated/ogg.h"

#include <stdlib.h>
#include <string.h>

/* A page is closed after a second of packets, so a file cut short keeps all but
 * its last. */
#define PACKETS_A_PAGE 50u
/* RFC 3533 6, the header type's bits. */
#define CONTINUED 1u
#define FIRST 2u
#define LAST 4u

/* RFC 3533 6: the CRC of the page with its own field zero, polynomial
 * 0x04c11db7, from zero, unreflected. */
static uint32_t crc(uint32_t c, const uint8_t *p, size_t n)
{
	while (n--) {
		int k;

		c ^= (uint32_t)*p++ << 24;
		for (k = 0; k < 8; k++)
			c = (c & 0x80000000u) ? (c << 1) ^ 0x04c11db7u : c << 1;
	}
	return c;
}

static int page_out(fzn_voice_writer_t *w, unsigned type)
{
	const size_t head = FZN_OGG_OGG_PAGE_SIZE_MIN + w->segments, whole = head + w->body_len;
	situ_msg_t m;
	situ_view_t v;
	uint8_t *p;

	if (w->failed)
		return 0;
	if (w->len + whole > w->cap) {
		const size_t cap = (w->len + whole) * 2u;
		uint8_t *more = realloc(w->out, cap);

		if (!more) {
			w->failed = 1;
			return 0;
		}
		w->out = more;
		w->cap = cap;
	}
	p = w->out + w->len;
	memset(p, 0, head);
	p[FZN_OGG_OGG_PAGE_SIZE_MIN - 1u] = (uint8_t)w->segments;
	situ_msg_init(&m, p, (uint32_t)head);
	if (fzn_ogg_ogg_page_view(&m, 0, (uint32_t)head, &v) != SITU_OK) {
		w->failed = 1;
		return 0;
	}
	memcpy(fzn_ogg_ogg_page_magic_ptr(v), "OggS", 4);
	fzn_ogg_ogg_page_header_type_set(v, (uint8_t)type);
	fzn_ogg_ogg_page_granule_set(v, w->granule);
	fzn_ogg_ogg_page_serial_set(v, w->serial);
	fzn_ogg_ogg_page_sequence_set(v, w->sequence++);
	memcpy(fzn_ogg_ogg_page_lacing_ptr(v), w->lacing, w->segments);
	memcpy(p + head, w->body, w->body_len);
	fzn_ogg_ogg_page_crc_set(v, crc(0, p, whole));
	w->len += whole;
	w->body_len = 0;
	w->segments = w->packets = 0;
	return 1;
}

/* A packet into the page: a lacing value of 255 says it goes on. */
static void laced(fzn_voice_writer_t *w, const uint8_t *packet, size_t len)
{
	memcpy(w->body + w->body_len, packet, len);
	w->body_len += len;
	for (; len >= 255u; len -= 255u)
		w->lacing[w->segments++] = 255u;
	w->lacing[w->segments++] = (uint8_t)len;
	w->packets++;
}

int fzn_voice_write_begin(fzn_voice_writer_t *w, uint32_t serial, uint16_t pre_skip)
{
	/* OpusHead with its gain and mapping family after what the schema names,
	 * both zero; OpusTags with a maker of no name and no comments. */
	uint8_t head[FZN_OGG_OPUS_HEAD_PACKET_SIZE_FIXED + 3u] = { 0 };
	uint8_t tags[FZN_OGG_OPUS_TAGS_PACKET_SIZE_FIXED + 8u] = { 0 };
	situ_msg_t m;
	situ_view_t v;

	if (!w)
		return 0;
	memset(w, 0, sizeof(*w));
	w->serial = serial;
	situ_msg_init(&m, head, sizeof(head));
	if (fzn_ogg_opus_head_packet_view(&m, 0, &v) != SITU_OK)
		return 0;
	memcpy(fzn_ogg_opus_head_packet_magic_ptr(v), "OpusHead", 8);
	fzn_ogg_opus_head_packet_version_set(v, 1u);
	fzn_ogg_opus_head_packet_channels_set(v, 1u);
	fzn_ogg_opus_head_packet_pre_skip_set(v, pre_skip);
	fzn_ogg_opus_head_packet_input_rate_set(v, FZN_VOICE_RATE);
	laced(w, head, sizeof(head));
	if (!page_out(w, FIRST))
		return 0;
	memcpy(tags, "OpusTags", 8);
	laced(w, tags, sizeof(tags));
	return page_out(w, 0);
}

int fzn_voice_write_packet(fzn_voice_writer_t *w, const uint8_t *packet, size_t len, unsigned samples)
{
	if (!w || w->failed || !packet || !len || len > FZN_VOICE_PACKET_MAX || samples > FZN_VOICE_SAMPLES_MAX)
		return 0;
	if ((w->packets >= PACKETS_A_PAGE || w->segments + len / 255u + 1u > sizeof(w->lacing)) && !page_out(w, 0))
		return 0;
	laced(w, packet, len);
	w->granule += samples;
	return 1;
}

int fzn_voice_write_end(fzn_voice_writer_t *w) { return w && page_out(w, LAST); }

void fzn_voice_write_free(fzn_voice_writer_t *w)
{
	if (!w)
		return;
	free(w->out);
	w->out = NULL;
	w->len = w->cap = 0;
}

/* THE PAGE AT `at`, whole and its CRC right: 1 with the reader in it. */
static int page_in(fzn_voice_reader_t *r, int first)
{
	static const uint8_t none[4] = { 0 };
	const size_t have = r->len - r->at;
	const uint8_t *p = r->b + r->at;
	const size_t crc_at = 22u;
	situ_msg_t m;
	situ_view_t v;
	uint32_t need = 0, i;
	size_t body = 0;

	if (have > UINT32_MAX || fzn_ogg_ogg_page_required(p, (uint32_t)have, &need) != SITU_OK || need > have)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)p, need);
	if (fzn_ogg_ogg_page_view(&m, 0, need, &v) != SITU_OK || fzn_ogg_ogg_page_validate(v) != SITU_OK)
		return 0;
	r->segments = fzn_ogg_ogg_page_segments_get(v);
	r->lacing = fzn_ogg_ogg_page_lacing_ptr(v);
	for (i = 0; i < r->segments; i++)
		body += r->lacing[i];
	if (body > have - need
	    || crc(crc(crc(0, p, crc_at), none, sizeof(none)), p + crc_at + 4u, need - crc_at - 4u + body)
	               != fzn_ogg_ogg_page_crc_get(v))
		return 0;
	if (first) {
		r->serial = fzn_ogg_ogg_page_serial_get(v);
		r->sequence = fzn_ogg_ogg_page_sequence_get(v);
	} else if (fzn_ogg_ogg_page_serial_get(v) != r->serial || fzn_ogg_ogg_page_sequence_get(v) != r->sequence + 1u) {
		return 0;
	} else {
		r->sequence++;
	}
	r->granule = fzn_ogg_ogg_page_granule_get(v);
	r->last = (fzn_ogg_ogg_page_header_type_get(v) & LAST) != 0;
	r->body = r->at + need;
	r->at += need + body;
	r->segment = 0;
	return 1;
}

/* NOTHING OF A PAGE NOT WHOLLY SOUND is kept: its lacing beside the place in the
 * page before read past the file, where the caller asked again. */
static int page_next(fzn_voice_reader_t *r)
{
	fzn_voice_reader_t next = *r;

	if (!page_in(&next, 0)) {
		r->bad = 1;
		return 0;
	}
	*r = next;
	return 1;
}

/* THE NEXT PACKET, joined over as many segments and pages as it runs: 1, 0 at
 * the end, -1 damaged or longer than `cap`. */
static int next_packet(fzn_voice_reader_t *r, uint8_t *packet, size_t cap, size_t *len)
{
	*len = 0;
	while (!r->bad) {
		unsigned n;

		if (r->segment == r->segments) {
			if (r->last || r->at >= r->len)
				break;
			if (!page_next(r))
				return -1;
			continue;
		}
		n = r->lacing[r->segment++];
		if (n > cap - *len) {
			r->bad = 1;
			return -1;
		}
		memcpy(packet + *len, r->b + r->body, n);
		r->body += n;
		*len += n;
		if (n < 255u)
			return 1;
	}
	/* THE END, in the middle of a packet or not. */
	r->bad |= *len != 0;
	return r->bad ? -1 : 0;
}

int fzn_voice_read_open(fzn_voice_reader_t *r, const uint8_t *b, size_t len)
{
	uint8_t packet[FZN_VOICE_PACKET_MAX];
	size_t n = 0;
	situ_msg_t m;
	situ_view_t v;

	if (!r || !b || !len)
		return 0;
	memset(r, 0, sizeof(*r));
	r->b = b;
	r->len = len;
	if (!page_in(r, 1) || next_packet(r, packet, sizeof(packet), &n) != 1)
		return 0;
	situ_msg_init(&m, packet, (uint32_t)n);
	if (fzn_ogg_opus_head_packet_view(&m, 0, &v) != SITU_OK || fzn_ogg_opus_head_packet_validate(v) != SITU_OK
	    || fzn_ogg_opus_head_packet_channels_get(v) > 2u)
		return 0;
	r->pre_skip = fzn_ogg_opus_head_packet_pre_skip_get(v);
	r->channels = fzn_ogg_opus_head_packet_channels_get(v);
	/* WHO MADE IT is not asked; the tags need only be there. A longer one, with
	 * a picture in it, is no voice message. */
	if (next_packet(r, packet, sizeof(packet), &n) != 1)
		return 0;
	situ_msg_init(&m, packet, (uint32_t)n);
	return fzn_ogg_opus_tags_packet_view(&m, 0, &v) == SITU_OK && fzn_ogg_opus_tags_packet_validate(v) == SITU_OK;
}

int fzn_voice_read_packet(fzn_voice_reader_t *r, uint8_t *packet, size_t *len)
{
	return r && packet && len ? next_packet(r, packet, FZN_VOICE_PACKET_MAX, len) : -1;
}

unsigned fzn_voice_packet_samples(const uint8_t *packet, size_t len)
{
	/* SILK's 10 to 60 ms, both's 10 and 20, CELT's 2.5 to 20. */
	static const unsigned SILK[] = { 480u, 960u, 1920u, 2880u };
	unsigned kind, size, frames, samples;

	if (!packet || !len)
		return 0;
	kind = packet[0] >> 3;
	size = kind & 3u;
	samples = kind < 12u ? SILK[size] : kind < 16u ? SILK[size & 1u] : 120u << size;
	frames = packet[0] & 3u;
	frames = frames == 0u ? 1u : frames < 3u ? 2u : len > 1u ? packet[1] & 63u : 0u;
	return frames * samples <= FZN_VOICE_SAMPLES_MAX ? frames * samples : 0u;
}

uint64_t fzn_voice_samples(const uint8_t *b, size_t len)
{
	fzn_voice_reader_t r;

	if (!fzn_voice_read_open(&r, b, len))
		return 0;
	while (!r.last && r.at < r.len)
		if (!page_in(&r, 0))
			return 0;
	return r.granule > r.pre_skip ? r.granule - r.pre_skip : 0;
}
