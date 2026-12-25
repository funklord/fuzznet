/*
 * What a picture looks like, as a print: media/picture_print.h, project.md
 * sec 1704.
 */
#include "picture_print.h"

#include <string.h>

#define N FZN_MEDIA_PICTURE_GRID
#define M (FZN_MEDIA_PICTURE_GRID - 1u)

void fzn_media_picture_print_grid(const uint32_t grid[N * N], fzn_media_picture_print_t *out)
{
	unsigned bit = 0, r, c;

	memset(out, 0, sizeof(*out));
	/* BRIGHTER TO THE RIGHT, 9 rows of 8, then BRIGHTER BELOW, 8 rows of 9. */
	for (r = 0; r < N; r++)
		for (c = 0; c < M; c++, bit++)
			if (grid[r * N + c + 1u] > grid[r * N + c])
				out->bits[bit / 8u] |= (uint8_t)(1u << (bit % 8u));
	for (r = 0; r < M; r++)
		for (c = 0; c < N; c++, bit++)
			if (grid[(r + 1u) * N + c] > grid[r * N + c])
				out->bits[bit / 8u] |= (uint8_t)(1u << (bit % 8u));
}

void fzn_media_picture_upright(uint32_t grid[N * N], int orientation)
{
	uint32_t s[N * N];
	unsigned r, c;

	if (orientation < 2 || orientation > 8)
		return;
	memcpy(s, grid, sizeof(s));
	for (r = 0; r < N; r++)
		for (c = 0; c < N; c++) {
			unsigned sr = r, sc = c;

			switch (orientation) {
			case 2: sc = M - c; break;
			case 3: sr = M - r; sc = M - c; break;
			case 4: sr = M - r; break;
			case 5: sr = c; sc = r; break;
			case 6: sr = M - c; sc = r; break;
			case 7: sr = M - c; sc = M - r; break;
			default: sr = c; sc = M - r; break; /* 8 */
			}
			grid[r * N + c] = s[sr * N + sc];
		}
}

unsigned fzn_media_picture_distance(const fzn_media_picture_print_t *a, const fzn_media_picture_print_t *b)
{
	unsigned bits = 0, i;

	for (i = 0; i < FZN_MEDIA_PICTURE_PRINT_LEN; i++)
		bits += (unsigned)__builtin_popcount((unsigned)(a->bits[i] ^ b->bits[i]));
	return bits;
}

void fzn_media_picture_print_text(const fzn_media_picture_print_t *p, char *out)
{
	static const char digits[] = "0123456789abcdef";
	unsigned i;

	for (i = 0; i < FZN_MEDIA_PICTURE_PRINT_LEN; i++) {
		out[2u * i] = digits[p->bits[i] >> 4];
		out[2u * i + 1u] = digits[p->bits[i] & 15u];
	}
	out[FZN_MEDIA_PICTURE_PRINT_TEXT] = '\0';
}

static int nibble(char ch)
{
	return ch >= '0' && ch <= '9' ? ch - '0' : ch >= 'a' && ch <= 'f' ? ch - 'a' + 10 : -1;
}

int fzn_media_picture_print_read(const char *text, size_t len, fzn_media_picture_print_t *out)
{
	unsigned i;

	if (!text || len != FZN_MEDIA_PICTURE_PRINT_TEXT)
		return 0;
	for (i = 0; i < FZN_MEDIA_PICTURE_PRINT_LEN; i++) {
		const int hi = nibble(text[2u * i]), lo = nibble(text[2u * i + 1u]);

		if (hi < 0 || lo < 0)
			return 0;
		out->bits[i] = (uint8_t)(hi << 4 | lo);
	}
	return 1;
}

#ifdef FZN_MEDIA_DECODE_ON

#include "av.h"

#include <math.h>
#include <stdlib.h>

/* AT MOST THIS MANY ROWS AND COLUMNS of a picture are read into the grid,
 * spread evenly: a 9 by 9 average needs no more, and a 50-megapixel
 * photograph is read as fast as a small one. */
#define SAMPLES 288
/* How many frames past a seek are decoded looking for the point asked: a
 * video's key frames are rarely further apart. */
#define FRAMES_PAST_SEEK 600

/* A decoded frame averaged into the grid: 0 where its pixels cannot be read. */
static int frame_grid(const AVFrame *frame, uint32_t grid[N * N])
{
	const AVPixFmtDescriptor *desc = av_pix_fmt_desc_get((enum AVPixelFormat)frame->format);
	uint64_t sum[N * N];
	uint32_t count[N * N];
	uint32_t *line[3] = { NULL, NULL, NULL };
	const int w = frame->width, h = frame->height;
	const int rgb = desc && (desc->flags & AV_PIX_FMT_FLAG_RGB), pal = desc && (desc->flags & AV_PIX_FMT_FLAG_PAL);
	const int comps = rgb && !pal ? 3 : 1;
	int rows, cols, i, k, ok = 0;

	/* A 1-BIT PICTURE, a fax's or a scan's, is read as libavutil reads any
	 * other; only one whose pixels are on a device is not. */
	if (!desc || w <= 0 || h <= 0 || (desc->flags & AV_PIX_FMT_FLAG_HWACCEL)
	    || (rgb && !pal && desc->nb_components < 3) || desc->nb_components < 1)
		return 0;
	for (k = 0; k < comps; k++)
		if (!(line[k] = malloc((size_t)w * sizeof(uint32_t))))
			goto done;
	memset(sum, 0, sizeof(sum));
	memset(count, 0, sizeof(count));
	rows = h < SAMPLES ? h : SAMPLES;
	cols = w < SAMPLES ? w : SAMPLES;
	for (i = 0; i < rows; i++) {
		const int y = (int)(((int64_t)2 * i + 1) * h / (2 * rows));
		const unsigned cell_r = (unsigned)((int64_t)y * N / h);
		int j;

		for (k = 0; k < comps; k++)
			av_read_image_line2(line[k], (const uint8_t **)frame->data, frame->linesize, desc, 0, y, k, w, 0, 4);
		for (j = 0; j < cols; j++) {
			const int x = (int)(((int64_t)2 * j + 1) * w / (2 * cols));
			const unsigned cell = cell_r * N + (unsigned)((int64_t)x * N / w);
			uint32_t v;

			if (pal) {
				const uint32_t p = ((const uint32_t *)frame->data[1])[line[0][x] & 255u];
				v = (299u * ((p >> 16) & 255u) + 587u * ((p >> 8) & 255u) + 114u * (p & 255u)) * 65535u / 255000u;
			} else if (rgb) {
				uint32_t c[3];

				for (k = 0; k < 3; k++)
					c[k] = desc->comp[k].depth >= 16 ? line[k][x] : line[k][x] << (16 - desc->comp[k].depth);
				v = (299u * (c[0] >> 4) + 587u * (c[1] >> 4) + 114u * (c[2] >> 4)) / 1000u << 4;
			} else {
				v = desc->comp[0].depth >= 16 ? line[0][x] : line[0][x] << (16 - desc->comp[0].depth);
				/* WHERE 0 IS WHITE, as one of FFmpeg's two 1-bit formats has it. */
				if (frame->format == AV_PIX_FMT_MONOWHITE)
					v = 65535u - v;
			}
			sum[cell] += v;
			count[cell]++;
		}
	}
	for (i = 0; i < (int)(N * N); i++)
		grid[i] = count[i] ? (uint32_t)(sum[i] / count[i]) : 0u;
	ok = 1;
done:
	for (k = 0; k < 3; k++)
		free(line[k]);
	return ok;
}

struct video {
	AVFormatContext *format;
	AVCodecContext *codec;
	AVPacket *packet;
	AVFrame *frame;
	int stream;
};

static void video_close(struct video *v)
{
	av_frame_free(&v->frame);
	av_packet_free(&v->packet);
	avcodec_free_context(&v->codec);
	avformat_close_input(&v->format);
}

static int video_open(struct video *v, const char *path)
{
	const AVCodec *decoder = NULL;

	memset(v, 0, sizeof(*v));
	av_log_set_level(AV_LOG_QUIET);
	if (!path || avformat_open_input(&v->format, path, NULL, NULL) < 0)
		return 0;
	if (avformat_find_stream_info(v->format, NULL) < 0
	    || (v->stream = av_find_best_stream(v->format, AVMEDIA_TYPE_VIDEO, -1, -1, &decoder, 0)) < 0 || !decoder
	    || !(v->codec = avcodec_alloc_context3(decoder))
	    || avcodec_parameters_to_context(v->codec, v->format->streams[v->stream]->codecpar) < 0
	    || avcodec_open2(v->codec, decoder, NULL) < 0 || !(v->packet = av_packet_alloc())
	    || !(v->frame = av_frame_alloc())) {
		video_close(v);
		return 0;
	}
	return 1;
}

/* The next frame at or past `at` (in the stream's time base; INT64_MIN for
 * the first), averaged into `grid`: 0 where none came. */
static int video_frame(struct video *v, int64_t at, uint32_t grid[N * N])
{
	int frames = 0, flushing = 0;

	for (;;) {
		int got = avcodec_receive_frame(v->codec, v->frame);

		if (got >= 0) {
			const int64_t pts = v->frame->best_effort_timestamp;
			int ok = 0;

			if (at == INT64_MIN || pts == AV_NOPTS_VALUE || pts >= at || ++frames > FRAMES_PAST_SEEK)
				ok = frame_grid(v->frame, grid) ? 1 : -1;
			av_frame_unref(v->frame);
			if (ok)
				return ok > 0;
			continue;
		}
		if (got != AVERROR(EAGAIN) || flushing)
			return 0;
		for (;;) {
			if (av_read_frame(v->format, v->packet) < 0) {
				(void)avcodec_send_packet(v->codec, NULL);
				flushing = 1;
				break;
			}
			if (v->packet->stream_index == v->stream) {
				got = avcodec_send_packet(v->codec, v->packet);
				av_packet_unref(v->packet);
				if (got < 0 && got != AVERROR(EAGAIN))
					return 0;
				break;
			}
			av_packet_unref(v->packet);
		}
	}
}

/* EXIF's orientation for a video stream's rotation, where it says one. */
static int video_orientation(const struct video *v)
{
	const AVCodecParameters *par = v->format->streams[v->stream]->codecpar;
	const AVPacketSideData *sd = av_packet_side_data_get(par->coded_side_data, par->nb_coded_side_data,
	                                                     AV_PKT_DATA_DISPLAYMATRIX);
	double theta;

	if (!sd || sd->size < 9 * sizeof(int32_t))
		return 1;
	/* COUNTER-CLOCKWISE in the matrix; what is shown is turned back. */
	theta = -av_display_rotation_get((const int32_t *)sd->data);
	theta -= 360.0 * floor(theta / 360.0 + 0.9 / 360.0);
	if (fabs(theta - 90.0) < 1.0)
		return 6;
	if (fabs(theta - 180.0) < 1.0)
		return 3;
	if (fabs(theta - 270.0) < 1.0)
		return 8;
	return 1;
}

fzn_media_picture_result_t fzn_media_picture_print_file(const char *path, int orientation,
                                                        fzn_media_picture_print_t *out)
{
	struct video v;
	uint32_t grid[N * N];
	int ok;

	/* AS A BUILD WITHOUT FFMPEG ANSWERS, where it will not load (media/av.h). */
	if (!fzn_media_av_ready())
		return FZN_MEDIA_PICTURE_NONE;
	if (!out || !video_open(&v, path))
		return FZN_MEDIA_PICTURE_NO_PICTURE;
	ok = video_frame(&v, INT64_MIN, grid);
	video_close(&v);
	if (!ok)
		return FZN_MEDIA_PICTURE_NO_PICTURE;
	fzn_media_picture_upright(grid, orientation);
	fzn_media_picture_print_grid(grid, out);
	return FZN_MEDIA_PICTURE_OK;
}

fzn_media_picture_result_t fzn_media_video_print_file(const char *path,
                                                      fzn_media_picture_print_t out[FZN_MEDIA_VIDEO_PRINTS],
                                                      size_t *count)
{
	static const double points[FZN_MEDIA_VIDEO_PRINTS] = { 0.1, 0.3, 0.5, 0.7, 0.9 };
	struct video v;
	AVStream *s;
	int64_t length, start;
	int orientation;
	size_t i;

	if (count)
		*count = 0;
	if (!fzn_media_av_ready())
		return FZN_MEDIA_PICTURE_NONE;
	if (!out || !count || !video_open(&v, path))
		return FZN_MEDIA_PICTURE_NO_PICTURE;
	s = v.format->streams[v.stream];
	orientation = video_orientation(&v);
	start = s->start_time != AV_NOPTS_VALUE ? s->start_time : 0;
	length = s->duration != AV_NOPTS_VALUE && s->duration > 0
	                 ? s->duration
	                 : v.format->duration > 0 ? av_rescale_q(v.format->duration, AV_TIME_BASE_Q, s->time_base) : 0;
	for (i = 0; i < FZN_MEDIA_VIDEO_PRINTS && length > 0; i++) {
		const int64_t at = start + (int64_t)((double)length * points[i]);
		uint32_t grid[N * N];

		if (av_seek_frame(v.format, v.stream, at, AVSEEK_FLAG_BACKWARD) < 0)
			break;
		avcodec_flush_buffers(v.codec);
		if (!video_frame(&v, at, grid))
			break;
		fzn_media_picture_upright(grid, orientation);
		fzn_media_picture_print_grid(grid, &out[(*count)++]);
	}
	video_close(&v);
	return *count ? FZN_MEDIA_PICTURE_OK : FZN_MEDIA_PICTURE_NO_PICTURE;
}

#else

fzn_media_picture_result_t fzn_media_picture_print_file(const char *path, int orientation,
                                                        fzn_media_picture_print_t *out)
{
	(void)path;
	(void)orientation;
	(void)out;
	return FZN_MEDIA_PICTURE_NONE;
}

fzn_media_picture_result_t fzn_media_video_print_file(const char *path,
                                                      fzn_media_picture_print_t out[FZN_MEDIA_VIDEO_PRINTS],
                                                      size_t *count)
{
	(void)path;
	(void)out;
	if (count)
		*count = 0;
	return FZN_MEDIA_PICTURE_NONE;
}

#endif
