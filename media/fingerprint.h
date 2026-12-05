/*
 * WHICH RECORDING A TUNE IS, project.md sec 1459: its acoustic fingerprint,
 * Chromaprint's, which AcoustID and MusicBrainz identify recordings by --
 * through FFmpeg's own chromaprint muxer, as snurra takes it (its
 * src/fingerprint.cpp), so no library is linked that FFmpeg did not bring.
 *
 * FED AS IT DECODES: stereo float frames at FZN_MEDIA_ANALYSIS_RATE, the
 * same pieces media/analysis.h is fed, up to FZN_MEDIA_PRINT_SECONDS of
 * them, as AcoustID's own fpcalc takes; Chromaprint brings them to its own
 * 11025 Hz. Where the build has no FFmpeg, or FFmpeg no Chromaprint,
 * `fzn_media_print_open` gives NULL and nothing is printed.
 *
 * AND ASKED OF ACOUSTID (fzn_media_acoustid_lookup): the fingerprint and the
 * tune's length, and nothing else, with the client key its user registered
 * at acoustid.org -- never without one, so nothing is sent unasked -- over
 * FFmpeg's https, the certificate checked. The answer's best result: the
 * AcoustID and the first MusicBrainz recording it names, with that
 * recording's title and artists (sec 1463), UTF-8 with no control
 * character, cut at a character's edge.
 */
#ifndef FZN_MEDIA_FINGERPRINT_H
#define FZN_MEDIA_FINGERPRINT_H

#include <stddef.h>
#include <stdint.h>

#define FZN_MEDIA_PRINT_SECONDS 120u
#define FZN_MEDIA_ID_MAX 36u /* a UUID's text */
#define FZN_MEDIA_NAME_MAX 255u /* a catalogue value's most */

typedef struct fzn_media_print fzn_media_print_t;

/* NULL where this build cannot print. `raw` 1 for Chromaprint's 32-bit
 * sub-fingerprints (for comparing two here), 0 for the compressed base64
 * AcoustID takes. */
fzn_media_print_t *fzn_media_print_open(int raw);
/* `frames` stereo frames, as media/analysis.h takes them: past
 * FZN_MEDIA_PRINT_SECONDS, taken and not printed. 0 where the muxer failed. */
int fzn_media_print_add(fzn_media_print_t *p, const float *stereo, size_t frames);
/* The fingerprint, into `out` of `cap` bytes: its length, 0 where there is
 * none or it does not fit. Frees `p` either way. */
size_t fzn_media_print_finish(fzn_media_print_t *p, uint8_t *out, size_t cap);
void fzn_media_print_free(fzn_media_print_t *p);

/* How unlike two raw fingerprints are, `a_n` and `b_n` sub-fingerprints: the
 * share of bits that differ, 0 to 1, at the best alignment within `shift`
 * either way over at least `least` overlapping -- two encodings of one
 * recording well under 0.2, unrelated sound near 0.5. 1 where they do not
 * overlap enough to say. snurra's measure. */
double fzn_media_print_distance(const uint32_t *a, size_t a_n, const uint32_t *b, size_t b_n, int shift, int least);

/* WHAT A TUNE SOUNDS LIKE, IN A CATALOGUE VALUE, sec 1704: the whole print
 * is some 2,600 bytes and a catalogue value at most a few hundred, so what
 * is carried is FZN_MEDIA_SOUND_PRINT_N sub-fingerprints -- about eight
 * seconds -- from a point fixed by the tune's length: 30 s in where it is a
 * minute or longer, else its middle. Two copies of one recording are as long
 * as each other to a second, so their windows begin within a second, which
 * the comparison's shift covers. */
#define FZN_MEDIA_SOUND_PRINT_N 64u
#define FZN_MEDIA_SOUND_PRINT_TEXT 344u /* in base64, padded */
/* Chromaprint's sub-fingerprints a second: 11025 Hz in steps of 1365 1/3. */
#define FZN_MEDIA_PRINT_PER_SECOND (11025.0 / (4096.0 / 3.0))

/* The window of `raw`, `n` sub-fingerprints of a tune `seconds` long, into
 * `out`: 1, or 0 where the tune is too short to hold one or the window is
 * too nearly one sound over and over -- silence, a tone -- to tell one tune
 * from another (fewer than 24 different sub-fingerprints in it). */
int fzn_media_sound_print_window(const uint32_t *raw, size_t n, double seconds,
                                 uint32_t out[FZN_MEDIA_SOUND_PRINT_N]);
/* As 344 characters of base64 and a NUL, into `out` of at least 345. */
void fzn_media_sound_print_text(const uint32_t window[FZN_MEDIA_SOUND_PRINT_N], char *out);
/* Read back from exactly 344 characters of base64: 0 where it is not that. */
int fzn_media_sound_print_read(const char *text, size_t len, uint32_t out[FZN_MEDIA_SOUND_PRINT_N]);
/* How unlike two windows are, as fzn_media_print_distance measures, the
 * second moved up to 12 sub-fingerprints (a second and a half) either way:
 * well under 0.2 for one recording, near 0.5 for two. */
double fzn_media_sound_print_distance(const uint32_t a[FZN_MEDIA_SOUND_PRINT_N],
                                      const uint32_t b[FZN_MEDIA_SOUND_PRINT_N]);

typedef struct fzn_media_identity {
	char acoustid[FZN_MEDIA_ID_MAX + 1u];  /* the AcoustID, empty for none */
	char recording[FZN_MEDIA_ID_MAX + 1u]; /* the MusicBrainz recording, empty for none */
	char title[FZN_MEDIA_NAME_MAX + 1u];   /* its title, empty for none */
	char artist[FZN_MEDIA_NAME_MAX + 1u];  /* its artists' names, joined by ", " */
	double score;                          /* 0 to 1 */
} fzn_media_identity_t;

typedef enum fzn_media_lookup_result {
	FZN_MEDIA_LOOKUP_FOUND = 0,
	FZN_MEDIA_LOOKUP_UNKNOWN = 1,  /* answered, and it knew no recording */
	FZN_MEDIA_LOOKUP_REFUSED = 2,  /* answered with an error: a bad key, say */
	FZN_MEDIA_LOOKUP_NO_ANSWER = 3, /* no answer, or one that did not read */
	FZN_MEDIA_LOOKUP_NONE = 4      /* no key, no fingerprint, or no FFmpeg */
} fzn_media_lookup_result_t;

/* Asks `url` -- AcoustID's v2 lookup, https://api.acoustid.org/v2/lookup --
 * who the base64 `print` of a tune `seconds` long is, as client `key`. */
fzn_media_lookup_result_t fzn_media_acoustid_lookup(const char *url, const char *key, const char *print,
                                                    unsigned seconds, fzn_media_identity_t *out);

/* The best result of an answer's JSON, as the lookup reads it: for a test. */
fzn_media_lookup_result_t fzn_media_acoustid_read(const char *json, size_t len, fzn_media_identity_t *out);

#endif
