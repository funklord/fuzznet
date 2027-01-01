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

void fzn_media_picture_even_grid(const uint32_t grid[N * N], fzn_media_picture_print_t *out)
{
	unsigned bit = 0, r, c;

	memset(out, 0, sizeof(*out));
	for (r = 0; r < N; r++)
		for (c = 0; c < M; c++, bit++)
			if (grid[r * N + c + 1u] == grid[r * N + c])
				out->bits[bit / 8u] |= (uint8_t)(1u << (bit % 8u));
	for (r = 0; r < M; r++)
		for (c = 0; c < N; c++, bit++)
			if (grid[(r + 1u) * N + c] == grid[r * N + c])
				out->bits[bit / 8u] |= (uint8_t)(1u << (bit % 8u));
}

int fzn_media_picture_grid_grey(const uint8_t *grey, unsigned width, unsigned height, size_t stride, double left,
                                double top, double right, double bottom, uint32_t grid[N * N])
{
	const double cw = (right - left) * width / N, ch = (bottom - top) * height / N;
	unsigned r, c;

	if (!grey || !width || !height || stride < width || !(left >= 0.0) || !(top >= 0.0) || !(right <= 1.0)
	    || !(bottom <= 1.0) || !(cw > 0.0) || !(ch > 0.0))
		return 0;
	for (r = 0; r < N; r++)
		for (c = 0; c < N; c++) {
			const double x0 = left * width + c * cw, x1 = x0 + cw, y0 = top * height + r * ch, y1 = y0 + ch;
			double sum = 0, area = 0;
			unsigned x, y;

			for (y = (unsigned)y0; y < height && y < y1; y++) {
				const double down = (y + 1.0 < y1 ? y + 1.0 : y1) - (y > y0 ? y : y0);

				for (x = (unsigned)x0; x < width && x < x1; x++) {
					const double part = down * ((x + 1.0 < x1 ? x + 1.0 : x1) - (x > x0 ? x : x0));

					sum += part * grey[(size_t)y * stride + x];
					area += part;
				}
			}
			/* TO THE NEAREST, or a blank page's cells differ by what the
			 * division left over, and it says something. */
			grid[r * N + c] = area > 0.0 ? (uint32_t)(sum / area * 257.0 + 0.5) : 0u;
		}
	return 1;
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
	uint64_t x[3] = { 0, 0, 0 }, y[3] = { 0, 0, 0 };
	unsigned bits = 0, i;

	/* EIGHT BYTES AT A TIME, and added up within them: asked of every pair
	 * of a folder's pictures, each way round, and counting bits is a call
	 * into a table where the processor is not known to do it. */
	memcpy(x, a->bits, FZN_MEDIA_PICTURE_PRINT_LEN);
	memcpy(y, b->bits, FZN_MEDIA_PICTURE_PRINT_LEN);
	for (i = 0; i < 3u; i++) {
		uint64_t v = x[i] ^ y[i];

		v -= v >> 1 & 0x5555555555555555ull;
		v = (v & 0x3333333333333333ull) + (v >> 2 & 0x3333333333333333ull);
		v = (v + (v >> 4)) & 0x0f0f0f0f0f0f0f0full;
		bits += (unsigned)(v * 0x0101010101010101ull >> 56);
	}
	return bits;
}

/* WHERE A BIT COMES FROM: the two cells it compares, turned, are two beside
 * each other before, and brighter the one way is darker the other. */
void fzn_media_picture_print_turned(const fzn_media_picture_print_t *in, const fzn_media_picture_print_t *even,
                                    int orientation, fzn_media_picture_print_t *out)
{
	const fzn_media_picture_print_t from = *in;
	uint32_t cell[N * N];
	unsigned bit, i;

	if (orientation < 2 || orientation > 8) {
		*out = from;
		return;
	}
	for (i = 0; i < N * N; i++)
		cell[i] = i;
	fzn_media_picture_upright(cell, orientation);
	memset(out, 0, sizeof(*out));
	for (bit = 0; bit < FZN_MEDIA_PICTURE_PRINT_BITS; bit++) {
		const unsigned across = bit < N * M, at = across ? bit / M * N + bit % M : bit - N * M;
		const unsigned a = cell[at], b = cell[at + (across ? 1u : N)], first = a < b ? a : b, second = a < b ? b : a;
		const unsigned was = second - first == 1u ? first / N * M + first % N : N * M + first;
		const unsigned brighter = from.bits[was / 8u] >> (was % 8u) & 1u;
		const unsigned equal = even ? even->bits[was / 8u] >> (was % 8u) & 1u : 0u;

		if (a < b ? brighter : !brighter && !equal)
			out->bits[bit / 8u] |= (uint8_t)(1u << (bit % 8u));
	}
}

unsigned fzn_media_picture_print_says(const fzn_media_picture_print_t *p)
{
	const unsigned half = FZN_MEDIA_PICTURE_PRINT_BITS / 2u;
	unsigned set[2] = { 0, 0 }, i;

	for (i = 0; i < FZN_MEDIA_PICTURE_PRINT_LEN; i++)
		set[i >= FZN_MEDIA_PICTURE_PRINT_LEN / 2u] += (unsigned)__builtin_popcount(p->bits[i]);
	return (set[0] < half - set[0] ? set[0] : half - set[0]) + (set[1] < half - set[1] ? set[1] : half - set[1]);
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

/* How many frames past a seek are decoded looking for the point asked: a
 * video's key frames are rarely further apart. */
#define FRAMES_PAST_SEEK 600

/* A frame's brightness, 16 bits a pixel, a row at a time. */
struct light {
	const AVFrame *frame;
	const AVPixFmtDescriptor *desc;
	uint32_t *line[3];
	int rgb, pal, comps;
	int bytes; /* brightness, a byte a pixel, as of any JPEG: read where it lies */
};

static void light_close(struct light *l)
{
	int k;

	for (k = 0; k < 3; k++)
		free(l->line[k]);
}

/* 0 where its pixels cannot be read. */
static int light_open(struct light *l, const AVFrame *frame)
{
	const AVPixFmtDescriptor *desc = av_pix_fmt_desc_get((enum AVPixelFormat)frame->format);
	int k;

	memset(l, 0, sizeof(*l));
	l->frame = frame;
	l->desc = desc;
	l->rgb = desc && (desc->flags & AV_PIX_FMT_FLAG_RGB);
	l->pal = desc && (desc->flags & AV_PIX_FMT_FLAG_PAL);
	l->comps = l->rgb && !l->pal ? 3 : 1;
	l->bytes = desc && !l->rgb && !l->pal && desc->nb_components >= 1 && desc->comp[0].depth == 8 && !desc->comp[0].plane
	           && desc->comp[0].step == 1 && !desc->comp[0].offset && !desc->comp[0].shift
	           && !(desc->flags & (AV_PIX_FMT_FLAG_BITSTREAM | AV_PIX_FMT_FLAG_HWACCEL));
	/* A 1-BIT PICTURE, a fax's or a scan's, is read as libavutil reads any
	 * other; only one whose pixels are on a device is not. */
	if (!desc || frame->width <= 0 || frame->height <= 0 || (desc->flags & AV_PIX_FMT_FLAG_HWACCEL)
	    || (l->rgb && !l->pal && desc->nb_components < 3) || desc->nb_components < 1)
		return 0;
	for (k = 0; k < l->comps; k++)
		if (!(l->line[k] = malloc((size_t)frame->width * sizeof(uint32_t)))) {
			light_close(l);
			return 0;
		}
	return 1;
}

static void light_row(struct light *l, int y)
{
	int k;

	for (k = 0; k < l->comps; k++)
		av_read_image_line2(l->line[k], (const uint8_t **)l->frame->data, l->frame->linesize, l->desc, 0, y, k,
		                    l->frame->width, 0, 4);
}

static uint32_t light_at(const struct light *l, int x)
{
	const AVPixFmtDescriptor *desc = l->desc;
	uint32_t v;

	if (l->pal) {
		const uint32_t p = ((const uint32_t *)l->frame->data[1])[l->line[0][x] & 255u];

		return (299u * ((p >> 16) & 255u) + 587u * ((p >> 8) & 255u) + 114u * (p & 255u)) * 65535u / 255000u;
	}
	if (l->rgb) {
		uint32_t c[3];
		int k;

		for (k = 0; k < 3; k++)
			c[k] = desc->comp[k].depth >= 16 ? l->line[k][x] : l->line[k][x] << (16 - desc->comp[k].depth);
		return (299u * (c[0] >> 4) + 587u * (c[1] >> 4) + 114u * (c[2] >> 4)) / 1000u << 4;
	}
	v = desc->comp[0].depth >= 16 ? l->line[0][x] : l->line[0][x] << (16 - desc->comp[0].depth);
	/* WHERE 0 IS WHITE, as one of FFmpeg's two 1-bit formats has it. */
	return l->frame->format == AV_PIX_FMT_MONOWHITE ? 65535u - v : v;
}

/* The first of `size` pixels in a side in cell `c` of it: pixel i is in cell
 * i * N / size. */
static int first_of(int c, int size)
{
	return (int)(((int64_t)c * size + (int)N - 1) / (int)N);
}

/* The light of row `y` from column `from` up to `to`, added up. */
static uint64_t light_sum(const struct light *l, int y, int from, int to)
{
	uint64_t sum = 0;
	int x;

	if (l->bytes) {
		const uint8_t *row = l->frame->data[0] + (ptrdiff_t)y * l->frame->linesize[0];

		for (x = from; x < to; x++)
			sum += row[x];
		return sum << 8;
	}
	for (x = from; x < to; x++)
		sum += light_at(l, x);
	return sum;
}

/* A decoded frame averaged into the grid: 0 where its pixels cannot be read.
 * EVERY PIXEL, since 2300: 288 rows of a page of text fell on the lines or
 * between them by the page's size, and of 162 pages and screenshots made
 * half as large 79 were found, where 159 are. */
static int frame_grid(const AVFrame *frame, uint32_t grid[N * N])
{
	struct light l;
	uint64_t sum[N * N];
	const int w = frame->width, h = frame->height;
	int y, c, i;

	if (!light_open(&l, frame))
		return 0;
	memset(sum, 0, sizeof(sum));
	for (y = 0; y < h; y++) {
		uint64_t *row = &sum[(int64_t)y * (int)N / h * (int)N];

		if (!l.bytes)
			light_row(&l, y);
		for (c = 0; c < (int)N; c++)
			row[c] += light_sum(&l, y, first_of(c, w), first_of(c + 1, w));
	}
	for (i = 0; i < (int)(N * N); i++) {
		const int r = i / (int)N;
		const uint64_t count = (uint64_t)(first_of(r + 1, h) - first_of(r, h))
		                       * (uint64_t)(first_of(i % (int)N + 1, w) - first_of(i % (int)N, w));

		grid[i] = count ? (uint32_t)(sum[i] / count) : 0u;
	}
	light_close(&l);
	return 1;
}

struct grey {
	unsigned side, width, height;
	int orientation;
	uint8_t *at;
};

/* A decoded frame in grey, made small and turned upright. */
static int frame_grey(const AVFrame *frame, struct grey *g)
{
	const unsigned w = frame->width > 0 ? (unsigned)frame->width : 0u, h = frame->height > 0 ? (unsigned)frame->height : 0u;
	const unsigned longer = w > h ? w : h;
	const int o = g->orientation >= 1 && g->orientation <= 8 ? g->orientation : 1;
	unsigned tw = w, th = h, x, y, r, c;
	struct light l;
	uint64_t *sum;
	uint32_t *count;

	if (!g->side || !light_open(&l, frame))
		return 0;
	if (longer > g->side) {
		tw = (unsigned)((uint64_t)w * g->side / longer);
		th = (unsigned)((uint64_t)h * g->side / longer);
		tw = tw ? tw : 1u;
		th = th ? th : 1u;
	}
	sum = calloc(tw, sizeof(*sum));
	count = calloc(tw, sizeof(*count));
	g->at = malloc((size_t)tw * th);
	if (sum && count && g->at) {
		g->width = o > 4 ? th : tw;
		g->height = o > 4 ? tw : th;
		for (y = 0, r = 0; r < th; r++) {
			memset(sum, 0, tw * sizeof(*sum));
			memset(count, 0, tw * sizeof(*count));
			for (; y < h && (unsigned)((uint64_t)y * th / h) == r; y++) {
				light_row(&l, (int)y);
				for (x = 0; x < w; x++) {
					c = (unsigned)((uint64_t)x * tw / w);
					sum[c] += light_at(&l, (int)x);
					count[c]++;
				}
			}
			for (c = 0; c < tw; c++) {
				const unsigned cr = tw - 1u - c, rr = th - 1u - r;
				/* WHERE IT GOES: fzn_media_picture_upright's, the other way. */
				const unsigned row = o < 3 ? r : o < 5 ? rr : o == 5 || o == 6 ? c : cr;
				const unsigned col = o == 1 || o == 4 ? c : o < 4 ? cr : o == 5 || o == 8 ? r : rr;

				g->at[(size_t)row * g->width + col] = (uint8_t)(count[c] ? sum[c] / count[c] >> 8 : 0u);
			}
		}
	}
	free(sum);
	free(count);
	light_close(&l);
	return sum && count && g->at;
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
 * the first), averaged into `grid`, or into `grey` where that is not NULL: 0
 * where none came. */
static int video_frame(struct video *v, int64_t at, uint32_t grid[N * N], struct grey *grey)
{
	int frames = 0, flushing = 0;

	for (;;) {
		int got = avcodec_receive_frame(v->codec, v->frame);

		if (got >= 0) {
			const int64_t pts = v->frame->best_effort_timestamp;
			int ok = 0;

			if (at == INT64_MIN || pts == AV_NOPTS_VALUE || pts >= at || ++frames > FRAMES_PAST_SEEK)
				ok = (grey ? frame_grey(v->frame, grey) : frame_grid(v->frame, grid)) ? 1 : -1;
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

fzn_media_picture_result_t fzn_media_picture_grid_file(const char *path, int orientation, uint32_t grid[N * N])
{
	struct video v;
	int ok;

	/* AS A BUILD WITHOUT FFMPEG ANSWERS, where it will not load (media/av.h). */
	if (!fzn_media_av_ready())
		return FZN_MEDIA_PICTURE_NONE;
	if (!grid || !video_open(&v, path))
		return FZN_MEDIA_PICTURE_NO_PICTURE;
	ok = video_frame(&v, INT64_MIN, grid, NULL);
	video_close(&v);
	if (!ok)
		return FZN_MEDIA_PICTURE_NO_PICTURE;
	fzn_media_picture_upright(grid, orientation);
	return FZN_MEDIA_PICTURE_OK;
}

fzn_media_picture_result_t fzn_media_picture_grey_file(const char *path, int orientation, unsigned side, uint8_t **out,
                                                       unsigned *width, unsigned *height)
{
	struct grey g = { side, 0, 0, orientation, NULL };
	struct video v;
	int ok;

	if (!out || !width || !height)
		return FZN_MEDIA_PICTURE_NO_PICTURE;
	*out = NULL;
	if (!fzn_media_av_ready())
		return FZN_MEDIA_PICTURE_NONE;
	if (!video_open(&v, path))
		return FZN_MEDIA_PICTURE_NO_PICTURE;
	ok = video_frame(&v, INT64_MIN, NULL, &g);
	video_close(&v);
	if (!ok) {
		free(g.at);
		return FZN_MEDIA_PICTURE_NO_PICTURE;
	}
	*out = g.at;
	*width = g.width;
	*height = g.height;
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
		if (!video_frame(&v, at, grid, NULL))
			break;
		fzn_media_picture_upright(grid, orientation);
		fzn_media_picture_print_grid(grid, &out[(*count)++]);
	}
	video_close(&v);
	return *count ? FZN_MEDIA_PICTURE_OK : FZN_MEDIA_PICTURE_NO_PICTURE;
}

#else

fzn_media_picture_result_t fzn_media_picture_grid_file(const char *path, int orientation, uint32_t grid[N * N])
{
	(void)path;
	(void)orientation;
	(void)grid;
	return FZN_MEDIA_PICTURE_NONE;
}

fzn_media_picture_result_t fzn_media_picture_grey_file(const char *path, int orientation, unsigned side, uint8_t **out,
                                                       unsigned *width, unsigned *height)
{
	(void)path;
	(void)orientation;
	(void)side;
	(void)width;
	(void)height;
	if (out)
		*out = NULL;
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

fzn_media_picture_result_t fzn_media_picture_print_file(const char *path, int orientation,
                                                        fzn_media_picture_print_t *out)
{
	uint32_t grid[N * N] = { 0 };
	fzn_media_picture_result_t r;

	if (!out)
		return FZN_MEDIA_PICTURE_NO_PICTURE;
	r = fzn_media_picture_grid_file(path, orientation, grid);
	if (r == FZN_MEDIA_PICTURE_OK)
		fzn_media_picture_print_grid(grid, out);
	return r;
}
