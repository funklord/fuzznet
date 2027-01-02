/*
 * A VOICE MESSAGE'S FILE: project.md sec 1768. Opus packets in an Ogg stream
 * (RFC 7845, media/ogg.situ), as every player reads -- mono, 48 kHz, a packet
 * each 20 ms -- written from packets and read back to them. What makes and
 * plays the packets is a codec's (`gui/call_opus.h`); this knows nothing of
 * sound.
 *
 * THE READER IS GIVEN WHAT SOMEBODY SENT: every page by its CRC, its own bounds
 * and its place, one logical stream, and nothing else is looked for.
 */
#ifndef FZN_MEDIA_VOICE_H
#define FZN_MEDIA_VOICE_H

#include <stddef.h>
#include <stdint.h>

/* RFC 6716: the longest packet, and the samples one may hold at 48 kHz. */
#define FZN_VOICE_PACKET_MAX 1275u
#define FZN_VOICE_SAMPLES_MAX 5760u
#define FZN_VOICE_RATE 48000u

typedef struct fzn_voice_writer {
	uint8_t *out; /* the file so far, the writer's own */
	size_t len, cap;
	uint8_t body[255u * 255u], lacing[255];
	size_t body_len;
	unsigned segments, packets;
	uint32_t serial, sequence;
	uint64_t granule;
	int failed;
} fzn_voice_writer_t;

/* BEGIN one, `pre_skip` the samples a decoder drops from its start. 1, or 0
 * without memory. Freed by `fzn_voice_write_free`, begun or not once zeroed. */
int fzn_voice_write_begin(fzn_voice_writer_t *w, uint32_t serial, uint16_t pre_skip);
/* A packet of `samples` at 48 kHz: 0 for one too long, or without memory. */
int fzn_voice_write_packet(fzn_voice_writer_t *w, const uint8_t *packet, size_t len, unsigned samples);
/* THE END: 1 with the whole file in `out`, `len`; 0 where any part failed. */
int fzn_voice_write_end(fzn_voice_writer_t *w);
void fzn_voice_write_free(fzn_voice_writer_t *w);

typedef struct fzn_voice_reader {
	const uint8_t *b;
	size_t len, at; /* the next page */
	size_t body;    /* the next byte of this page's */
	uint32_t serial, sequence;
	unsigned segment, segments;
	const uint8_t *lacing;
	uint16_t pre_skip;
	unsigned channels; /* 1 or 2, as its head says */
	uint64_t granule; /* the last page read says it ends here */
	int last;
	int bad; /* damaged, and so for good: nothing of it is read again */
} fzn_voice_reader_t;

/* READ `b`, which stays the caller's: 1 with its two headers passed, 0 for
 * what is no mono or stereo Ogg Opus stream. */
int fzn_voice_read_open(fzn_voice_reader_t *r, const uint8_t *b, size_t len);
/* The next packet into `packet`, FZN_VOICE_PACKET_MAX of it: 1, 0 at the end, or
 * -1 for a damaged file, and -1 again however often it is asked. */
int fzn_voice_read_packet(fzn_voice_reader_t *r, uint8_t *packet, size_t *len);
/* HOW MANY SAMPLES a packet holds at 48 kHz, by its first two bytes (RFC 6716
 * 3.1, 3.2): what is passed over need not be decoded (sec 2321). 0 for none. */
unsigned fzn_voice_packet_samples(const uint8_t *packet, size_t len);
/* How many samples are heard, by the last page: 0 for a file that will not read. */
uint64_t fzn_voice_samples(const uint8_t *b, size_t len);

#endif
