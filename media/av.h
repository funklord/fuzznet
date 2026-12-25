/*
 * FFMPEG LOADED AT ITS FIRST USE, project.md sec 2066: the media files call
 * FFmpeg through a table filled by dlopen when a sound, picture or video is
 * first read, so a host that never reads one never maps the libraries.
 * Linked, they were the largest part of an idle fuzznetd's own memory -- 4.3
 * MiB a process of the relocations of libavcodec, libavformat and the 130
 * libraries they pull in (librsvg, libcrypto, the encoders) -- measured with
 * an estate of 12 on one machine, where every daemon paid it again.
 *
 * Included after FFmpeg's own headers by a file that calls it: each call of a
 * function named here goes through `fzn_media_av`, which `fzn_media_av_ready`
 * fills. A caller asks it before its first call, and answers as a build
 * without FFmpeg does where it says 0. The libraries are the ones of the
 * major versions the headers are of, so a table is never filled from a
 * library its structures do not describe.
 */
#ifndef FZN_MEDIA_AV_H
#define FZN_MEDIA_AV_H

#ifdef FZN_MEDIA_DECODE_ON

#include <libavcodec/avcodec.h>
#include <libavformat/avformat.h>
#include <libavutil/channel_layout.h>
#include <libavutil/dict.h>
#include <libavutil/display.h>
#include <libavutil/log.h>
#include <libavutil/mem.h>
#include <libavutil/opt.h>
#include <libavutil/pixdesc.h>
#include <libswresample/swresample.h>

/* EVERY FFMPEG FUNCTION THE MEDIA FILES CALL. One missing from the list is
 * found by the link, which then needs a library it was never given. */
#define FZN_MEDIA_AV_EACH(X) \
	X(av_channel_layout_default) \
	X(av_dict_free) \
	X(av_dict_set) \
	X(av_display_rotation_get) \
	X(av_find_best_stream) \
	X(av_frame_alloc) \
	X(av_frame_free) \
	X(av_frame_unref) \
	X(av_free) \
	X(av_freep) \
	X(av_log_set_level) \
	X(av_malloc) \
	X(av_new_packet) \
	X(av_packet_alloc) \
	X(av_packet_free) \
	X(av_packet_side_data_get) \
	X(av_packet_unref) \
	X(av_pix_fmt_desc_get) \
	X(av_read_frame) \
	X(av_read_image_line2) \
	X(av_rescale_q) \
	X(av_seek_frame) \
	X(av_write_frame) \
	X(av_write_trailer) \
	X(avcodec_alloc_context3) \
	X(avcodec_flush_buffers) \
	X(avcodec_free_context) \
	X(avcodec_open2) \
	X(avcodec_parameters_to_context) \
	X(avcodec_receive_frame) \
	X(avcodec_send_packet) \
	X(avformat_alloc_output_context2) \
	X(avformat_close_input) \
	X(avformat_find_stream_info) \
	X(avformat_free_context) \
	X(avformat_new_stream) \
	X(avformat_open_input) \
	X(avformat_write_header) \
	X(avio_alloc_context) \
	X(avio_closep) \
	X(avio_context_free) \
	X(avio_flush) \
	X(avio_open2) \
	X(avio_read) \
	X(swr_alloc_set_opts2) \
	X(swr_convert) \
	X(swr_free) \
	X(swr_init)

struct fzn_media_av {
#define FZN_MEDIA_AV_MEMBER(name) __typeof__(name) *name;
	FZN_MEDIA_AV_EACH(FZN_MEDIA_AV_MEMBER)
#undef FZN_MEDIA_AV_MEMBER
};

extern struct fzn_media_av fzn_media_av;

/* 1 once the libraries are loaded and every function found, else 0 -- and
 * then 0 for as long as the process runs. Safe from any thread. */
int fzn_media_av_ready(void);

/* WHY THEY ARE NOT, as dlerror said it, or NULL: for the caller's log. */
const char *fzn_media_av_why(void);

#ifndef FZN_MEDIA_AV_LOADER
#define av_channel_layout_default fzn_media_av.av_channel_layout_default
#define av_dict_free fzn_media_av.av_dict_free
#define av_dict_set fzn_media_av.av_dict_set
#define av_display_rotation_get fzn_media_av.av_display_rotation_get
#define av_find_best_stream fzn_media_av.av_find_best_stream
#define av_frame_alloc fzn_media_av.av_frame_alloc
#define av_frame_free fzn_media_av.av_frame_free
#define av_frame_unref fzn_media_av.av_frame_unref
#define av_free fzn_media_av.av_free
#define av_freep fzn_media_av.av_freep
#define av_log_set_level fzn_media_av.av_log_set_level
#define av_malloc fzn_media_av.av_malloc
#define av_new_packet fzn_media_av.av_new_packet
#define av_packet_alloc fzn_media_av.av_packet_alloc
#define av_packet_free fzn_media_av.av_packet_free
#define av_packet_side_data_get fzn_media_av.av_packet_side_data_get
#define av_packet_unref fzn_media_av.av_packet_unref
#define av_pix_fmt_desc_get fzn_media_av.av_pix_fmt_desc_get
#define av_read_frame fzn_media_av.av_read_frame
#define av_read_image_line2 fzn_media_av.av_read_image_line2
#define av_rescale_q fzn_media_av.av_rescale_q
#define av_seek_frame fzn_media_av.av_seek_frame
#define av_write_frame fzn_media_av.av_write_frame
#define av_write_trailer fzn_media_av.av_write_trailer
#define avcodec_alloc_context3 fzn_media_av.avcodec_alloc_context3
#define avcodec_flush_buffers fzn_media_av.avcodec_flush_buffers
#define avcodec_free_context fzn_media_av.avcodec_free_context
#define avcodec_open2 fzn_media_av.avcodec_open2
#define avcodec_parameters_to_context fzn_media_av.avcodec_parameters_to_context
#define avcodec_receive_frame fzn_media_av.avcodec_receive_frame
#define avcodec_send_packet fzn_media_av.avcodec_send_packet
#define avformat_alloc_output_context2 fzn_media_av.avformat_alloc_output_context2
#define avformat_close_input fzn_media_av.avformat_close_input
#define avformat_find_stream_info fzn_media_av.avformat_find_stream_info
#define avformat_free_context fzn_media_av.avformat_free_context
#define avformat_new_stream fzn_media_av.avformat_new_stream
#define avformat_open_input fzn_media_av.avformat_open_input
#define avformat_write_header fzn_media_av.avformat_write_header
#define avio_alloc_context fzn_media_av.avio_alloc_context
#define avio_closep fzn_media_av.avio_closep
#define avio_context_free fzn_media_av.avio_context_free
#define avio_flush fzn_media_av.avio_flush
#define avio_open2 fzn_media_av.avio_open2
#define avio_read fzn_media_av.avio_read
#define swr_alloc_set_opts2 fzn_media_av.swr_alloc_set_opts2
#define swr_convert fzn_media_av.swr_convert
#define swr_free fzn_media_av.swr_free
#define swr_init fzn_media_av.swr_init
#endif

#endif /* FZN_MEDIA_DECODE_ON */

#endif /* FZN_MEDIA_AV_H */
