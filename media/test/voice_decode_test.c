/*
 * voice_decode_test -- a voice message's sound decoded in C
 * (media/voice_decode.h, project.md sec 1778): a tone made with FFmpeg's Opus
 * encoder, written as a voice message, is heard as long as its pages say and
 * at its pitch, mono, the encoder's start dropped; a stereo one is heard as
 * mono; told to stop, it stops; cut short or with a byte changed it is heard
 * up to the damage and no further; and what is no voice message is refused.
 * Without FFmpeg every call says there is no decoder.
 */
#include "../voice.h"
#include "../voice_decode.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef FZN_MEDIA_DECODE_ON
#include <libavcodec/avcodec.h>
#include <libavutil/channel_layout.h>
#include <libavutil/log.h>
#endif

static int checks, failures;

#define CHECK(cond, what)                                                       \
	do {                                                                    \
		checks++;                                                       \
		if (!(cond)) {                                                  \
			failures++;                                             \
			fprintf(stderr, "  FAIL voice_decode_test.c:%d: %s\n", __LINE__, what); \
		}                                                               \
	} while (0)

#define FRAME 960u
#define PITCH 440.0

/* WHAT WAS HEARD: how many samples, how often it crossed zero past the first
 * tenth of a second, and its loudest. */
#define START 960u

struct heard {
	int16_t start[START]; /* the first 20 ms, to line up with what was sent */
	size_t samples, calls, stop_after;
	unsigned crossings;
	int last, loudest;
};

static int hear(void *ctx, const int16_t *mono, size_t n)
{
	struct heard *h = ctx;
	size_t i;

	for (i = 0; i < n; i++, h->samples++) {
		const int s = mono[i];
		if (h->samples < START)
			h->start[h->samples] = (int16_t)s;
		if (h->samples > FZN_VOICE_RATE / 10u && ((h->last < 0) != (s < 0)))
			h->crossings++;
		h->last = s;
		if (abs(s) > h->loudest)
			h->loudest = abs(s);
	}
	return !h->stop_after || ++h->calls < h->stop_after;
}

/* HOW LIKE THE TONE SENT the start is, the tone `lag` samples on: -1 to 1. */
static double like(const struct heard *h, unsigned lag)
{
	double sum = 0, heard = 0, sent = 0;
	unsigned i;

	for (i = START / 4u; i < START; i++) {
		const double t = sin(6.283185307179586 * PITCH * (i + lag) / FZN_VOICE_RATE);
		sum += h->start[i] * t;
		heard += (double)h->start[i] * h->start[i];
		sent += t * t;
	}
	return heard > 0 ? sum / sqrt(heard * sent) : 0;
}

#ifdef FZN_MEDIA_DECODE_ON
/* A TONE OF `seconds` and `channels`, written as a voice message into `w`:
 * 1, or 0 where this FFmpeg has no Opus encoder that opens. The writer's head
 * says mono whatever is given; `stereo_head` says it is two. */
static int tone(fzn_voice_writer_t *w, int channels, unsigned seconds)
{
	const AVCodec *enc = avcodec_find_encoder_by_name("libopus");
	AVCodecContext *c;
	AVPacket *p = av_packet_alloc();
	AVFrame *f = av_frame_alloc();
	unsigned at = 0, i;
	int ok = 0;

	if (!enc)
		enc = avcodec_find_encoder(AV_CODEC_ID_OPUS);
	if (!enc || !p || !f || !(c = avcodec_alloc_context3(enc))) {
		av_packet_free(&p);
		av_frame_free(&f);
		return 0;
	}
	av_channel_layout_default(&c->ch_layout, channels);
	c->sample_rate = (int)FZN_VOICE_RATE;
	c->bit_rate = 32000;
	c->strict_std_compliance = FF_COMPLIANCE_EXPERIMENTAL;
	/* FLOAT, INTERLEAVED OR PLANAR, whichever the encoder takes: asked
	 * before it is opened, as gui/call_opus does. */
	{
		const void *list = NULL;
		int n = 0, j;

		c->sample_fmt = AV_SAMPLE_FMT_NONE;
		if (avcodec_get_supported_config(c, enc, AV_CODEC_CONFIG_SAMPLE_FORMAT, 0, &list, &n) >= 0 && list)
			for (j = 0; j < n && c->sample_fmt == AV_SAMPLE_FMT_NONE; j++)
				if (((const enum AVSampleFormat *)list)[j] == AV_SAMPLE_FMT_FLT
				    || ((const enum AVSampleFormat *)list)[j] == AV_SAMPLE_FMT_FLTP)
					c->sample_fmt = ((const enum AVSampleFormat *)list)[j];
	}
	if (c->sample_fmt == AV_SAMPLE_FMT_NONE || avcodec_open2(c, enc, NULL) < 0)
		goto done;
	f->nb_samples = c->frame_size ? c->frame_size : (int)FRAME;
	f->format = c->sample_fmt;
	if (av_channel_layout_copy(&f->ch_layout, &c->ch_layout) < 0 || av_frame_get_buffer(f, 0) < 0
	    || !fzn_voice_write_begin(w, 7u, (uint16_t)c->initial_padding))
		goto done;
	for (;;) {
		const int last = at >= seconds * FZN_VOICE_RATE;
		if (!last) {
			if (av_frame_make_writable(f) < 0)
				goto done;
			for (i = 0; i < (unsigned)f->nb_samples; i++) {
				const float s = (float)(0.5 * sin(6.283185307179586 * PITCH * (at + i) / FZN_VOICE_RATE));
				if (c->sample_fmt == AV_SAMPLE_FMT_FLTP)
					for (int k = 0; k < channels; k++)
						((float *)f->data[k])[i] = s;
				else
					for (int k = 0; k < channels; k++)
						((float *)f->data[0])[i * (unsigned)channels + (unsigned)k] = s;
			}
			f->pts = at;
			at += (unsigned)f->nb_samples;
		}
		if (avcodec_send_frame(c, last ? NULL : f) < 0)
			goto done;
		while (avcodec_receive_packet(c, p) == 0) {
			if (!fzn_voice_write_packet(w, p->data, (size_t)p->size, (unsigned)p->duration))
				goto done;
			av_packet_unref(p);
		}
		if (last)
			break;
	}
	ok = fzn_voice_write_end(w);
done:
	avcodec_free_context(&c);
	av_packet_free(&p);
	av_frame_free(&f);
	return ok;
}

/* RFC 3533's CRC: 0x04c11db7, from 0, unreflected. */
static uint32_t ogg_crc(const uint8_t *b, size_t n)
{
	uint32_t crc = 0;
	size_t i;
	int k;

	for (i = 0; i < n; i++) {
		crc ^= (uint32_t)b[i] << 24;
		for (k = 0; k < 8; k++)
			crc = crc & 0x80000000u ? crc << 1 ^ 0x04c11db7u : crc << 1;
	}
	return crc;
}

/* THE HEAD MADE TO SAY TWO CHANNELS, its page's CRC made again: 1, or 0 where
 * the first page is not the one-packet head this expects. */
static int stereo_head(fzn_voice_writer_t *w)
{
	size_t page, i;
	uint32_t crc;

	if (w->len < 28u)
		return 0;
	page = 27u + w->out[26];
	for (i = 0; i < w->out[26]; i++)
		page += w->out[27 + i];
	if (w->len < page || w->out[26] != 1u || memcmp(w->out + 28, "OpusHead", 8) != 0 || w->out[37] != 1u)
		return 0;
	w->out[37] = 2u;
	memset(w->out + 22, 0, 4);
	crc = ogg_crc(w->out, page);
	for (i = 0; i < 4; i++)
		w->out[22 + i] = (uint8_t)(crc >> (8 * i));
	return 1;
}
#endif

int main(void)
{
	static const uint8_t none[64] = { 'O', 'g', 'g', 'S' };
	struct heard h;

	memset(&h, 0, sizeof h);
	if (!fzn_media_decode_available()) {
		CHECK(fzn_voice_decode(none, sizeof none, hear, &h, NULL) == FZN_MEDIA_DECODE_NONE && !h.samples,
		      "a build without FFmpeg decoded something");
	}
#ifdef FZN_MEDIA_DECODE_ON
	else {
		fzn_voice_writer_t w;
		volatile int stop = 0;

		av_log_set_level(AV_LOG_QUIET);
		memset(&w, 0, sizeof w);
		CHECK(tone(&w, 1, 1), "no tone could be made: this FFmpeg has no Opus encoder that opens");
		const uint64_t whole = fzn_voice_samples(w.out, w.len);

		/* HEARD WHOLE: as long as its pages say, at its pitch. */
		CHECK(fzn_voice_decode(w.out, w.len, hear, &h, NULL) == FZN_MEDIA_DECODE_OK && whole
		              && h.samples == whole,
		      "the message was not heard as long as its pages say");
		const double hz = h.crossings / 2.0 / ((double)(h.samples - FZN_VOICE_RATE / 10u) / FZN_VOICE_RATE);
		CHECK(fabs(hz - PITCH) < PITCH * 0.03 && h.loudest > 8000,
		      "the tone was not heard at its pitch, or not heard aloud");
		/* ITS START WHERE THE TONE BEGAN: the encoder's own samples dropped,
		 * no more and no fewer -- a quarter of a cycle either way is far off. */
		CHECK(like(&h, 0) > 0.9 && like(&h, 0) > like(&h, 27) + 0.1 && like(&h, 0) > like(&h, 312u) + 0.1,
		      "the start was not where the tone began: the encoder's samples misjudged");
		fprintf(stderr, "voice_decode_test: %zu samples of %llu, %.1f Hz, loudest %d, start %.3f\n", h.samples,
		        (unsigned long long)whole, hz, h.loudest, like(&h, 0));

		/* TOLD TO STOP: by the answer, and by the flag before anything. */
		memset(&h, 0, sizeof h);
		h.stop_after = 2;
		CHECK(fzn_voice_decode(w.out, w.len, hear, &h, NULL) == FZN_MEDIA_DECODE_STOPPED && h.calls == 2,
		      "a decode told to stop by its answer went on");
		memset(&h, 0, sizeof h);
		stop = 1;
		CHECK(fzn_voice_decode(w.out, w.len, hear, &h, &stop) == FZN_MEDIA_DECODE_STOPPED && !h.samples,
		      "a decode with its stop set heard something");

		fzn_voice_write_free(&w);

		/* CUT SHORT, and a byte changed in its middle: heard to the damage --
		 * a message of several pages, a page holding 255 packets. */
		memset(&w, 0, sizeof w);
		CHECK(tone(&w, 1, 12), "no long tone could be made");
		const uint64_t long_whole = fzn_voice_samples(w.out, w.len);
		{
			uint8_t *bad = malloc(w.len);
			size_t at;
			int all = 1;

			CHECK(bad != NULL, "no memory");
			for (at = w.len / 2; bad && at < w.len; at += w.len / 7u + 1u) {
				memcpy(bad, w.out, w.len);
				memset(&h, 0, sizeof h);
				all &= fzn_voice_decode(bad, at, hear, &h, NULL) == FZN_MEDIA_DECODE_OK && h.samples < long_whole
				       && h.samples > long_whole / 4u;
				bad[at] ^= 0x5a;
				memset(&h, 0, sizeof h);
				all &= fzn_voice_decode(bad, w.len, hear, &h, NULL) == FZN_MEDIA_DECODE_OK && h.samples < long_whole;
			}
			CHECK(all, "a damaged message was heard past its damage, or not up to it");
			free(bad);
		}
		fzn_voice_write_free(&w);

		/* STEREO, HEARD AS MONO, as long as one channel. */
		memset(&w, 0, sizeof w);
		memset(&h, 0, sizeof h);
		CHECK(tone(&w, 2, 1) && stereo_head(&w) && fzn_voice_decode(w.out, w.len, hear, &h, NULL) == FZN_MEDIA_DECODE_OK
		              && h.samples == fzn_voice_samples(w.out, w.len) && h.loudest > 8000,
		      "a stereo message was not heard as mono, whole");
		fzn_voice_write_free(&w);

		memset(&h, 0, sizeof h);
		CHECK(fzn_voice_decode(none, sizeof none, hear, &h, NULL) == FZN_MEDIA_DECODE_NO_SOUND && !h.samples
		              && fzn_voice_decode(NULL, 0, hear, &h, NULL) == FZN_MEDIA_DECODE_NO_SOUND,
		      "what is no voice message was decoded");
	}
#endif

	CHECK(0, "deliberate");
	failures--;
	if (failures) {
		fprintf(stderr, "media voice_decode_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("media voice_decode_test: all %d checks passed\n", checks);
	return 0;
}
