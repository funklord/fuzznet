/*
 * A voice message's sound through FFmpeg: media/voice_decode.h, project.md
 * sec 1778.
 */
#include "voice_decode.h"
#include "voice.h"

#ifdef FZN_MEDIA_DECODE_ON

#include <libavcodec/avcodec.h>
#include <libavutil/channel_layout.h>
#include <libavutil/log.h>
#include <libswresample/swresample.h>

#include <string.h>

/* WHAT IS HEARD OF IT: the samples still to drop from its start, and those
 * still to hand on -- its last page's granule says where the sound ends
 * (RFC 7845 4.4), and a decoder gives the whole of the last frame. */
struct ends {
	unsigned skip;
	uint64_t left;
};

/* Converted samples handed on, the start dropped and the end cut: 0 to stop. */
static int hand_on(SwrContext *swr, const uint8_t **in, int in_samples, int16_t *out, struct ends *e,
                   fzn_voice_heard_t heard, void *ctx)
{
	for (;;) {
		uint8_t *planes[1] = { (uint8_t *)out };
		const int n = swr_convert(swr, planes, (int)FZN_VOICE_SAMPLES_MAX, in, in_samples);
		size_t from = 0, count;

		if (n < 0)
			return 0;
		if (n == 0)
			return 1;
		/* WHAT THE ENCODER PUT BEFORE THE SOUND (RFC 7845 4.2). */
		if (e->skip) {
			from = e->skip < (unsigned)n ? e->skip : (unsigned)n;
			e->skip -= (unsigned)from;
		}
		count = (size_t)n - from;
		if (count > e->left)
			count = (size_t)e->left;
		e->left -= count;
		if (count && !heard(ctx, out + from, count))
			return 0;
		if (!e->left)
			return 1;
		in = NULL;
		in_samples = 0;
	}
}

/* Every frame the decoder has, handed on: 0 to stop. */
static int drain(AVCodecContext *codec, AVFrame *frame, SwrContext *swr, int16_t *out, struct ends *e,
                 fzn_voice_heard_t heard, void *ctx)
{
	int going = 1;

	while (going && avcodec_receive_frame(codec, frame) >= 0) {
		going = hand_on(swr, (const uint8_t **)frame->extended_data, frame->nb_samples, out, e, heard, ctx);
		av_frame_unref(frame);
	}
	return going;
}

fzn_media_decode_result_t fzn_voice_decode(const uint8_t *b, size_t len, fzn_voice_heard_t heard, void *ctx,
                                           const volatile int *stop)
{
	/* A PACKET AS FFmpeg READS ONE: its own bytes, and zeroes past them. */
	static uint8_t room[FZN_VOICE_PACKET_MAX + AV_INPUT_BUFFER_PADDING_SIZE];
	int16_t out[FZN_VOICE_SAMPLES_MAX];
	fzn_voice_reader_t r;
	const AVCodec *decoder;
	AVCodecContext *codec = NULL;
	SwrContext *swr = NULL;
	AVPacket *packet = NULL;
	AVFrame *frame = NULL;
	AVChannelLayout mono = AV_CHANNEL_LAYOUT_MONO;
	fzn_media_decode_result_t result = FZN_MEDIA_DECODE_NO_SOUND;
	struct ends e;
	int going = 1;

	if (!b || !heard || !fzn_voice_read_open(&r, b, len))
		return FZN_MEDIA_DECODE_NO_SOUND;
	/* ITS LENGTH BY ITS LAST PAGE where its pages read whole; a damaged one
	 * is heard to the damage, and no further than its pages held. */
	e.skip = r.pre_skip;
	e.left = fzn_voice_samples(b, len);
	if (!e.left)
		e.left = UINT64_MAX;
	av_log_set_level(AV_LOG_QUIET);
	if (!(decoder = avcodec_find_decoder(AV_CODEC_ID_OPUS)) || !(codec = avcodec_alloc_context3(decoder)))
		goto done;
	av_channel_layout_default(&codec->ch_layout, (int)r.channels);
	codec->sample_rate = (int)FZN_VOICE_RATE;
	if (avcodec_open2(codec, decoder, NULL) < 0 || !(packet = av_packet_alloc()) || !(frame = av_frame_alloc())
	    || swr_alloc_set_opts2(&swr, &mono, AV_SAMPLE_FMT_S16, (int)FZN_VOICE_RATE, &codec->ch_layout,
	                           codec->sample_fmt, codec->sample_rate, 0, NULL)
	               < 0
	    || swr_init(swr) < 0)
		goto done;
	result = FZN_MEDIA_DECODE_OK;
	while (going) {
		size_t n = 0;

		if (stop && *stop) {
			result = FZN_MEDIA_DECODE_STOPPED;
			going = 0;
			break;
		}
		/* TO ITS END, OR TO WHERE IT IS DAMAGED: what came before is heard. */
		if (fzn_voice_read_packet(&r, room, &n) != 1)
			break;
		memset(room + n, 0, AV_INPUT_BUFFER_PADDING_SIZE);
		packet->data = room;
		packet->size = (int)n;
		/* A PACKET THE DECODER REFUSES is passed over, as a player does. */
		if (avcodec_send_packet(codec, packet) >= 0 && !drain(codec, frame, swr, out, &e, heard, ctx)) {
			result = FZN_MEDIA_DECODE_STOPPED;
			going = 0;
		}
		packet->data = NULL;
		packet->size = 0;
	}
	/* WHAT THE DECODER AND THE RESAMPLER STILL HOLD, at the end. */
	if (going && avcodec_send_packet(codec, NULL) >= 0 && !drain(codec, frame, swr, out, &e, heard, ctx))
		result = FZN_MEDIA_DECODE_STOPPED;
	else if (going && !hand_on(swr, NULL, 0, out, &e, heard, ctx))
		result = FZN_MEDIA_DECODE_STOPPED;
done:
	av_frame_free(&frame);
	av_packet_free(&packet);
	swr_free(&swr);
	avcodec_free_context(&codec);
	return result;
}

#else

fzn_media_decode_result_t fzn_voice_decode(const uint8_t *b, size_t len, fzn_voice_heard_t heard, void *ctx,
                                           const volatile int *stop)
{
	(void)b;
	(void)len;
	(void)heard;
	(void)ctx;
	(void)stop;
	return FZN_MEDIA_DECODE_NONE;
}

#endif
