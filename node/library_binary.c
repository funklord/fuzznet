/* The library in binary: library_binary.h, sec 1174. */
#include "library_binary.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../wire/cmd.h"
#include "../wire/generated/files_local.h"
#include "../wire/generated/files_local_build.h"
#include "../wire/status.h"

/* A label's name, as `add catalog` writes it. */
static int named(const fzn_catalog_assertion_t *a, const char *name, size_t name_len)
{
	return a->name_len == name_len && memcmp(a->name, name, name_len) == 0;
}

/* A duration in milliseconds, as decimal digits and nothing else. */
static int decimal(const uint8_t *p, size_t len, uint64_t *out)
{
	uint64_t v = 0;
	size_t i;

	if (!len || len > 20u)
		return 0;
	for (i = 0; i < len; i++) {
		uint64_t d;

		if (p[i] < '0' || p[i] > '9')
			return 0;
		d = (uint64_t)(p[i] - '0');
		if (v > (UINT64_MAX - d) / 10u)
			return 0;
		v = v * 10u + d;
	}
	*out = v;
	return 1;
}

/* ONE FILE'S ROW from its claims, `set` the `n` of them in the order taken. */
static void row_of(const fzn_catalog_assertion_t *set, size_t n, const uint8_t root[32],
                   const uint8_t *host, fzn_node_library_file_t file, void *file_ctx,
                   fzn_node_library_row_t *r)
{
	size_t holders = 0, k, j;
	int claimed = 0, whole = 0;
	uint64_t length = 0;
	uint16_t arriving = 0;

	memset(r, 0, sizeof(*r));
	memcpy(r->root, root, 32u);
	for (k = 0; k < n; k++) {
		const fzn_catalog_assertion_t *a = &set[k];
		int seen = 0;

		if (!a->live)
			continue;
		if (named(a, "name", 4u) && !r->name_len && a->value_len) {
			r->name_len = a->value_len < sizeof(r->name) ? a->value_len : sizeof(r->name);
			memcpy(r->name, a->value, r->name_len);
		} else if (named(a, "kind", 4u) && !r->kind_len && a->value_len) {
			r->kind_len = a->value_len < sizeof(r->kind) ? a->value_len : sizeof(r->kind);
			memcpy(r->kind, a->value, r->kind_len);
		} else if (named(a, "duration", 8u) && !r->duration_ms) {
			uint64_t ms = 0;

			if (decimal(a->value, a->value_len, &ms))
				r->duration_ms = ms;
		}
		/* A HOLDER IS THE ISSUER OF A HOLDER CLAIM (C8, sec 1189), by its
		 * first eight bytes, counted once: `fzn_catalog_holders`' rule,
		 * which `get catalog` answers by. A claim made under another
		 * capability names the file without saying where its bytes are. */
		if (a->issuer_len < 8u || a->capability != FZN_CATALOG_CAP_HOLDER)
			continue;
		for (j = 0; j < k && !seen; j++)
			seen = set[j].live && set[j].capability == FZN_CATALOG_CAP_HOLDER
			       && set[j].issuer_len >= 8u && memcmp(set[j].issuer, a->issuer, 8u) == 0;
		if (!seen && !holders++)
			memcpy(r->sole, a->issuer, sizeof(r->sole));
		if (memcmp(a->issuer, host, 8u) == 0)
			claimed = 1;
	}
	r->holders = (uint16_t)(holders > 0xffffu ? 0xffffu : holders);
	if (!file || !file(file_ctx, root, &length, &whole, &arriving))
		return;
	r->size = length;
	/* HELD HERE IS THE BYTES, NOT THE CLAIM (local/rpc.c's one-file path
	 * says why): whole here and unclaimed, this host is a holder too. */
	if (whole) {
		r->held_here = 1;
		if (!holders)
			memcpy(r->sole, host, sizeof(r->sole));
		if (!claimed && r->holders < 0xffffu)
			r->holders++;
	} else {
		r->arriving = arriving ? arriving : 1u;
	}
}

int fzn_node_library_each(const fzn_node_catalog_t *cat, const uint8_t *host,
                          fzn_node_library_file_t file, void *file_ctx,
                          fzn_node_library_each_t each, void *each_ctx)
{
	fzn_catalog_assertion_t *set = NULL;
	size_t cap = 0, i;
	int ok = 1;

	if (!cat || !host || !each)
		return 0;
	for (i = 0; i < cat->count && ok; i++) {
		const fzn_node_catalog_entry_t *e = &cat->entries[i];
		fzn_node_library_row_t row;
		size_t j, n;
		int earlier = 0;

		if (!e->live)
			continue;
		/* THE FILE'S FIRST LIVE CLAIM opens its row: any earlier one live,
		 * and the row was given there. */
		for (j = e->same_entity; j != SIZE_MAX && j < i && !earlier; j = cat->entries[j].same_entity)
			earlier = cat->entries[j].live;
		if (earlier)
			continue;
		n = fzn_node_catalog_count_of(cat, e->entity);
		if (n > cap) {
			fzn_catalog_assertion_t *more = realloc(set, n * sizeof(*set));

			if (!more) {
				ok = 0;
				break;
			}
			set = more;
			cap = n;
		}
		n = fzn_node_catalog_assertions(cat, e->entity, set, n);
		row_of(set, n, e->entity, host, file, file_ctx, &row);
		each(each_ctx, &row);
	}
	free(set);
	return ok;
}

static int status(fzn_node_library_put_t put, void *ctx, fzn_status_t code, const char *why)
{
	uint8_t out[FZN_STATUS_LEN_MAX];
	size_t n = fzn_status_write(out, sizeof(out), code, why);

	return n && put(ctx, out, n);
}

struct rows {
	fzn_node_library_put_t put;
	void *ctx;
	int ok;
};

static void row_one(void *ctx, const fzn_node_library_row_t *r)
{
	struct rows *w = ctx;
	uint8_t row[FZN_NODE_LIBRARY_BINARY_MAX], out[FZN_NODE_LIBRARY_BINARY_MAX + 8u];
	uint32_t row_len = 0, n = 0;

	if (!w->ok)
		return;
	w->ok = fzn_files_local_library_row_build(row, sizeof(row), r->root, r->size, r->duration_ms,
	                                          r->holders, r->held_here, r->arriving, r->kind,
	                                          (uint32_t)r->kind_len, r->name, (uint32_t)r->name_len,
	                                          &row_len)
	                == SITU_OK
	        && fzn_files_local_message_build_library_row(out, sizeof(out), (uint8_t)FZN_CMD_FILES, row,
	                                                     row_len, &n)
	                   == SITU_OK
	        && w->put(w->ctx, out, n);
}

/* WHAT ONE DEVICE ALONE HAS, sec 2215. */
static void sole_one(void *ctx, const fzn_node_library_row_t *r)
{
	struct rows *w = ctx;
	uint8_t row[48], out[56];
	uint32_t row_len = 0, n = 0;

	if (!w->ok || r->holders != 1u)
		return;
	w->ok = fzn_files_local_library_sole_row_build(row, sizeof(row), r->root, r->sole, &row_len) == SITU_OK
	        && fzn_files_local_message_build_library_sole_row(out, sizeof(out), (uint8_t)FZN_CMD_FILES, row, row_len, &n)
	                   == SITU_OK
	        && w->put(w->ctx, out, n);
}

int fzn_node_library_one(const fzn_node_catalog_t *cat, const uint8_t root[32], const uint8_t *host,
                         fzn_node_library_file_t file, void *file_ctx, fzn_node_library_row_t *row)
{
	fzn_catalog_assertion_t *set;
	size_t n, k;
	int live = 0;

	if (!cat || !root || !host || !row)
		return -1;
	n = fzn_node_catalog_count_of(cat, root);
	if (!n)
		return 0;
	set = malloc(n * sizeof(*set));
	if (!set)
		return -1;
	n = fzn_node_catalog_assertions(cat, root, set, n);
	for (k = 0; k < n && !live; k++)
		live = set[k].live != 0;
	/* RETRACTED THROUGHOUT is not in the library, as the listing gives no
	 * row for it. */
	if (live)
		row_of(set, n, root, host, file, file_ctx, row);
	free(set);
	return live;
}

/* ONE FILE'S ROW, sec 1190: as the listing gives it, then ok. */
static int answer_one(const fzn_node_catalog_t *cat, const uint8_t *host, fzn_node_library_file_t file,
                      void *file_ctx, situ_view_t v, struct rows *w)
{
	situ_view_t body;
	fzn_node_library_row_t row;
	int found;

	if (fzn_files_local_message_body_library_file_view(v, &body) != SITU_OK)
		return status(w->put, w->ctx, FZN_STATUS_MALFORMED, "not a library request");
	found = fzn_node_library_one(cat, fzn_files_local_library_file_root_ptr(body), host, file, file_ctx,
	                             &row);
	if (found < 0)
		return status(w->put, w->ctx, FZN_STATUS_ERROR, "the library did not list");
	if (!found)
		return status(w->put, w->ctx, FZN_STATUS_ERROR, "that file is not in the library");
	row_one(w, &row);
	return w->ok && status(w->put, w->ctx, FZN_STATUS_OK, NULL);
}

/* ---- the music and photo catalogues, sec 1449 ---------------------------- */

/* The first live value of `name` among a file's claims, or none. */
/* A PERSON'S WORD ON A LABEL, sec 1715: the newest live `said/NAME` by
 * when it was said, of a time the later in the catalogue -- 1 with its
 * value, empty where the word was taken back -- or 0 where none was given. */
static int said_of(const fzn_catalog_assertion_t *set, size_t n, const char *name, const uint8_t **value,
                   size_t *value_len)
{
	char said[48];
	const int said_len = snprintf(said, sizeof(said), "said/%s", name);
	size_t k;
	uint64_t newest = 0;
	int found = 0;

	if (said_len <= 0 || (size_t)said_len >= sizeof(said))
		return 0;
	for (k = 0; k < n; k++)
		if (set[k].live && named(&set[k], said, (size_t)said_len) && (!found || set[k].when_ms >= newest)) {
			newest = set[k].when_ms;
			*value = set[k].value;
			*value_len = set[k].value_len;
			found = 1;
		}
	return found;
}

/* NAME'S VALUE: a person's word on it where one stands (sec 1715), else
 * the first live value the file's tags, its host or a recording gave. */
static size_t word_of(const fzn_catalog_assertion_t *set, size_t n, const char *name, const uint8_t **value)
{
	size_t k, len = strlen(name), said_len = 0;

	if (said_of(set, n, name, value, &said_len) && said_len)
		return said_len < 255u ? said_len : 255u;
	for (k = 0; k < n; k++)
		if (set[k].live && named(&set[k], name, len) && set[k].value_len) {
			*value = set[k].value;
			return set[k].value_len < 255u ? set[k].value_len : 255u;
		}
	*value = NULL;
	return 0;
}

/* A COMPANION, sec 1472: the root another file names it by, 64 lower-case
 * hex digits, into `out`: 32, or 0 where none is named or the value is no
 * root. */
static uint32_t companion_of(const fzn_catalog_assertion_t *set, size_t n, const char *name, uint8_t out[32])
{
	const uint8_t *v;
	size_t i;

	if (word_of(set, n, name, &v) != 64u)
		return 0;
	for (i = 0; i < 64u; i++) {
		const uint8_t c = v[i];
		const int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;

		if (d < 0)
			return 0;
		if (i & 1u)
			out[i / 2u] = (uint8_t)(out[i / 2u] | d);
		else
			out[i / 2u] = (uint8_t)(d << 4);
	}
	return 32u;
}

/* The leading digits of a value as a number, at most `max`: "3/12" is 3,
 * "1961-06-25" is 1961. 0 for none, or one past `max`. */
static uint32_t leading(const uint8_t *p, size_t len, uint32_t max)
{
	uint32_t v = 0;
	size_t i;

	for (i = 0; i < len && i < 10u && p[i] >= '0' && p[i] <= '9'; i++)
		v = v * 10u + (uint32_t)(p[i] - '0');
	return i && i < 10u && v <= max ? v : 0u;
}

/* "N/M"'s M, as `leading` reads N. */
static uint32_t total_of(const uint8_t *p, size_t len, uint32_t max)
{
	const uint8_t *slash = p ? memchr(p, '/', len) : NULL;

	return slash ? leading(slash + 1, len - (size_t)(slash + 1 - p), max) : 0u;
}

/* A kind's family: "audio/flac" begins "audio/". */
static int kind_is(const uint8_t *kind, size_t len, const char *family)
{
	size_t f = strlen(family);

	return len > f && memcmp(kind, family, f) == 0;
}

/* `place`'s "LAT,LON" in ten-millionths of a degree: 1, or 0 where it is no
 * place. */
static int place_of(const uint8_t *p, size_t len, int32_t *lat, int32_t *lon)
{
	char text[64], *comma, *end;
	double a, b;

	if (!p || !len || len >= sizeof(text))
		return 0;
	memcpy(text, p, len);
	text[len] = '\0';
	if (!(comma = strchr(text, ',')))
		return 0;
	*comma = '\0';
	a = strtod(text, &end);
	if (end == text || *end)
		return 0;
	b = strtod(comma + 1, &end);
	if (end == comma + 1 || *end || !(a >= -90.0 && a <= 90.0) || !(b >= -180.0 && b <= 180.0))
		return 0;
	*lat = (int32_t)(a * 1e7 + (a < 0 ? -0.5 : 0.5));
	*lon = (int32_t)(b * 1e7 + (b < 0 ? -0.5 : 0.5));
	return 1;
}

/* ONE FILE'S MUSIC ROW, or its photo row, from its claims and the library
 * row they make: 1 when it is one, written; 0 when it is not; -1 when the
 * row would not write. Music is a kind of `audio/`, or no kind and an
 * artist or an album; a photo a kind of `image/`, or no kind and a time
 * taken or a camera; and a phone's video, a kind of `video/`, among the
 * photographs as a phone's own gallery has it (sec 1460). */
static int media_row(const fzn_catalog_assertion_t *set, size_t n, const fzn_node_library_row_t *r, unsigned op,
                     struct rows *w)
{
	static uint8_t row[16u * 1024u], out[16u * 1024u + 8u];
	const uint8_t *v[14];
	size_t l[14];
	uint32_t row_len = 0, out_len = 0;
	int ok;

	if (op == FZN_FILES_LOCAL_OP_MUSIC) {
		/* AND WHAT ITS HOST HEARD, sec 1462: 6 to 11 as the row carries them,
		 * each held to its field's bound -- a value past it is no value. */
		static const char *names[14] = { "title", "artist", "album", "album_artist", "genre",
			                         "composer", "bpm", "key", "beat", "loudness", "peak",
			                         "acoustid", "musicbrainz_recording", "track" };
		static const size_t most[14] = { 255u, 255u, 255u, 255u, 255u, 255u, 16u, 16u, 16u, 16u, 16u, 36u, 36u, 255u };
		const uint8_t *disc, *year;
		size_t disc_len, year_len, i;
		uint8_t video[32], tracklist[32], lyrics[32], beatmap[32];
		const uint32_t video_len = companion_of(set, n, "video", video);
		const uint32_t tracklist_len = companion_of(set, n, "tracklist", tracklist);
		const uint32_t lyrics_len = companion_of(set, n, "lyrics", lyrics);
		const uint32_t beatmap_len = companion_of(set, n, "beatmap", beatmap);

		for (i = 0; i < 14u; i++)
			if ((l[i] = word_of(set, n, names[i], &v[i])) > most[i])
				l[i] = 0;
		if (r->kind_len ? !kind_is(r->kind, r->kind_len, "audio/") : !l[1] && !l[2])
			return 0;
		disc_len = word_of(set, n, "disc", &disc);
		year_len = word_of(set, n, "year", &year);
		ok = fzn_files_local_music_row_build(
		             row, sizeof(row), r->root, r->duration_ms, r->holders, r->held_here,
		             (uint16_t)leading(v[13], l[13], 0xffffu), (uint16_t)total_of(v[13], l[13], 0xffffu),
		             (uint16_t)leading(disc, disc_len, 0xffffu), (uint16_t)total_of(disc, disc_len, 0xffffu),
		             (uint16_t)leading(year, year_len, 0xffffu), v[0], (uint32_t)l[0], v[1], (uint32_t)l[1], v[2],
		             (uint32_t)l[2], v[3], (uint32_t)l[3], v[4], (uint32_t)l[4], v[5], (uint32_t)l[5], v[6],
		             (uint32_t)l[6], v[7], (uint32_t)l[7], v[8], (uint32_t)l[8], v[9], (uint32_t)l[9], v[10],
		             (uint32_t)l[10], v[11], (uint32_t)l[11], v[12], (uint32_t)l[12], video, video_len, tracklist,
		             tracklist_len, lyrics, lyrics_len, beatmap, beatmap_len, r->name, (uint32_t)r->name_len,
		             &row_len)
		             == SITU_OK
		     && fzn_files_local_message_build_music_row(out, sizeof(out), (uint8_t)FZN_CMD_FILES, row, row_len,
		                                                &out_len)
		                == SITU_OK;
	} else {
		const uint8_t *taken, *camera, *place, *width, *height, *orientation;
		size_t taken_len = word_of(set, n, "taken", &taken), camera_len = word_of(set, n, "camera", &camera);
		size_t place_len = word_of(set, n, "place", &place), width_len = word_of(set, n, "width", &width);
		size_t height_len = word_of(set, n, "height", &height);
		size_t orientation_len = word_of(set, n, "orientation", &orientation);
		int32_t lat = 0, lon = 0;
		int where, video = r->kind_len && kind_is(r->kind, r->kind_len, "video/");

		if (r->kind_len ? !kind_is(r->kind, r->kind_len, "image/") && !video : !taken_len && !camera_len)
			return 0;
		if (taken_len > 19u)
			taken_len = 0;
		where = place_of(place, place_len, &lat, &lon);
		ok = fzn_files_local_photo_row_build(
		             row, sizeof(row), r->root, r->size, r->holders, r->held_here,
		             leading(width, width_len, 0x7fffffffu), leading(height, height_len, 0x7fffffffu),
		             (uint8_t)leading(orientation, orientation_len, 8u), (uint8_t)video,
		             video ? r->duration_ms : 0u, (uint8_t)where, lat, lon, taken,
		             (uint32_t)taken_len, camera, (uint32_t)camera_len, r->name, (uint32_t)r->name_len, &row_len)
		             == SITU_OK
		     && fzn_files_local_message_build_photo_row(out, sizeof(out), (uint8_t)FZN_CMD_FILES, row, row_len,
		                                                &out_len)
		                == SITU_OK;
	}
	return ok && w->put(w->ctx, out, out_len) ? 1 : -1;
}

static int root_order(const void *a, const void *b)
{
	return memcmp(a, b, 32u);
}

/* THE VIDEOS TUNES NAME AS THEIRS, sec 1477: every live `video` a file
 * claims, as roots, sorted -- a music video is the music's, not a
 * photograph of the gallery. `*n` of them, NULL for none or no memory. */
static uint8_t (*tune_videos(const fzn_node_catalog_t *cat, size_t *n))[32]
{
	uint8_t (*roots)[32] = NULL;
	size_t i, cap = 0;

	*n = 0;
	for (i = 0; i < cat->count; i++) {
		const fzn_node_catalog_entry_t *e = &cat->entries[i];
		fzn_catalog_assertion_t a;
		uint8_t root[32];

		if (!e->live || e->name_len != 5u || memcmp(e->name, "video", 5u) != 0)
			continue;
		memset(&a, 0, sizeof(a));
		a.live = 1;
		a.name = e->name;
		a.name_len = e->name_len;
		a.value = e->value;
		a.value_len = e->value_len;
		if (!companion_of(&a, 1u, "video", root))
			continue;
		if (*n == cap) {
			uint8_t (*more)[32] = realloc(roots, (cap ? 2u * cap : 16u) * sizeof(*roots));

			if (!more)
				break;
			roots = more;
			cap = cap ? 2u * cap : 16u;
		}
		memcpy(roots[(*n)++], root, 32u);
	}
	if (*n)
		qsort(roots, *n, sizeof(*roots), root_order);
	return roots;
}

/* Every file that is music, or every photograph, a row each: 0 where they
 * would not list. */
static int media_rows(const fzn_node_catalog_t *cat, const uint8_t *host, fzn_node_library_file_t file,
                        void *file_ctx, unsigned op, struct rows *w)
{
	fzn_catalog_assertion_t *set = NULL;
	size_t cap = 0, i, n_videos = 0;
	uint8_t (*videos)[32] = op == FZN_FILES_LOCAL_OP_PHOTOS ? tune_videos(cat, &n_videos) : NULL;
	int ok = 1;

	for (i = 0; i < cat->count && ok; i++) {
		const fzn_node_catalog_entry_t *e = &cat->entries[i];
		fzn_node_library_row_t row;
		size_t j, n;
		int earlier = 0;

		if (!e->live)
			continue;
		for (j = e->same_entity; j != SIZE_MAX && j < i && !earlier; j = cat->entries[j].same_entity)
			earlier = cat->entries[j].live != 0;
		if (earlier)
			continue;
		if (n_videos && bsearch(e->entity, videos, n_videos, sizeof(*videos), root_order))
			continue;
		n = fzn_node_catalog_count_of(cat, e->entity);
		if (n > cap) {
			fzn_catalog_assertion_t *more = realloc(set, n * sizeof(*set));

			if (!more) {
				ok = 0;
				break;
			}
			set = more;
			cap = n;
		}
		n = fzn_node_catalog_assertions(cat, e->entity, set, n);
		row_of(set, n, e->entity, host, file, file_ctx, &row);
		ok = media_row(set, n, &row, op, w) >= 0;
	}
	free(set);
	free(videos);
	return ok;
}

static int answer_media(const fzn_node_catalog_t *cat, const uint8_t *host, fzn_node_library_file_t file,
                        void *file_ctx, unsigned op, struct rows *w)
{
	if (!media_rows(cat, host, file, file_ctx, op, w))
		return status(w->put, w->ctx, FZN_STATUS_ERROR, "the catalogue did not list");
	return status(w->put, w->ctx, FZN_STATUS_OK, NULL);
}

/* ---- what changed since a list was read, sec 2206 ------------------------ */

struct since {
	const fzn_node_catalog_t *cat;
	const uint8_t *host;
	fzn_node_library_file_t file;
	void *file_ctx;
	unsigned op; /* the list's, 0 for the library */
	fzn_catalog_assertion_t *set;
	size_t cap, n_videos;
	uint8_t (*videos)[32]; /* a photograph's, read at the first file that changed */
	int looked, ok;
	struct rows *w;
};

/* ONE THAT CHANGED: its row, or that the list has it no more. */
static int since_one(void *ctx, const uint8_t root[32])
{
	struct since *s = ctx;
	fzn_node_library_row_t row;
	size_t n = fzn_node_catalog_count_of(s->cat, root), k;
	int live = 0, made = 0;
	uint8_t gone[64];
	uint32_t len = 0;

	if (n > s->cap) {
		fzn_catalog_assertion_t *more = realloc(s->set, n * sizeof(*more));

		if (!more)
			return s->ok = 0;
		s->set = more;
		s->cap = n;
	}
	if (s->op == FZN_FILES_LOCAL_OP_PHOTOS && !s->looked) {
		s->looked = 1;
		s->videos = tune_videos(s->cat, &s->n_videos);
	}
	n = n ? fzn_node_catalog_assertions(s->cat, root, s->set, n) : 0u;
	for (k = 0; k < n && !live; k++)
		live = s->set[k].live != 0;
	if (live && !(s->n_videos && bsearch(root, s->videos, s->n_videos, sizeof(*s->videos), root_order))) {
		row_of(s->set, n, root, s->host, s->file, s->file_ctx, &row);
		if (s->op) {
			made = media_row(s->set, n, &row, s->op, s->w);
		} else {
			row_one(s->w, &row);
			made = s->w->ok ? 1 : -1;
		}
	}
	if (made)
		return s->ok = made > 0;
	return s->ok = fzn_files_local_message_build_library_gone(gone, sizeof(gone), (uint8_t)FZN_CMD_FILES, root, 32u, &len)
	                       == SITU_OK
	               && s->w->put(s->w->ctx, gone, len);
}

int fzn_node_library_since(const fzn_node_catalog_t *cat, const uint8_t *host, fzn_node_library_file_t file,
                           void *file_ctx, fzn_library_log_t *log, uint64_t epoch, uint64_t groups, const uint8_t *msg,
                           size_t len, fzn_node_library_put_t put, void *put_ctx)
{
	static const unsigned ops[] = { 0u, FZN_FILES_LOCAL_OP_PHOTOS, FZN_FILES_LOCAL_OP_MUSIC };
	situ_msg_t m;
	situ_view_t v, b;
	struct rows w = { put, put_ctx, 1 };
	struct since s;
	uint8_t state[32], out[40];
	uint32_t state_len = 0, out_len = 0;
	uint64_t at;
	int whole = 0;

	if (!put)
		return 0;
	if (!cat || !host || !log || !msg || len > UINT32_MAX)
		return status(put, put_ctx, FZN_STATUS_ERROR, "no library here");
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (fzn_files_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_files_local_message_validate(v) != SITU_OK
	    || fzn_files_local_message_op_get(v) != FZN_FILES_LOCAL_OP_LIBRARY_SINCE
	    || fzn_files_local_message_body_library_since_view(v, &b) != SITU_OK)
		return status(put, put_ctx, FZN_STATUS_MALFORMED, "not a library request");
	memset(&s, 0, sizeof(s));
	s.cat = cat;
	s.host = host;
	s.file = file;
	s.file_ctx = file_ctx;
	s.op = ops[fzn_files_local_library_since_list_get(b)];
	s.ok = 1;
	s.w = &w;
	at = fzn_library_log_at(log);
	/* OF ANOTHER RUN OF THIS NODE, or further back than is kept: every row. */
	if (fzn_files_local_library_since_epoch_get(b) != epoch
	    || !fzn_library_log_since(log, fzn_files_local_library_since_seq_get(b), since_one, &s)) {
		whole = 1;
		s.ok = s.op ? media_rows(cat, host, file, file_ctx, s.op, &w)
		            : fzn_node_library_each(cat, host, file, file_ctx, row_one, &w);
	}
	free(s.set);
	free(s.videos);
	if (!w.ok)
		return 0;
	if (!s.ok || fzn_files_local_library_state_build(state, sizeof(state), epoch, at, (uint8_t)whole, groups, &state_len) != SITU_OK
	    || fzn_files_local_message_build_library_state(out, sizeof(out), (uint8_t)FZN_CMD_FILES, state, state_len, &out_len)
	               != SITU_OK)
		return status(put, put_ctx, FZN_STATUS_ERROR, "the library did not list");
	return put(put_ctx, out, out_len) && status(put, put_ctx, FZN_STATUS_OK, NULL);
}

/* ONE FILE'S MUSIC ROW, sec 1725: what the music catalogue lists for one
 * root, asked by a player that wants one tune's beat grid, key and
 * loudness without the whole catalogue -- snurra's wish, each process
 * listing 2.6 KB a row to find one. A music_row then ok; ok alone when
 * no live claim names the file, or it is not music. */
static int answer_music_one(const fzn_node_catalog_t *cat, const uint8_t *host, fzn_node_library_file_t file,
                            void *file_ctx, situ_view_t v, struct rows *w)
{
	fzn_catalog_assertion_t *set;
	fzn_node_library_row_t row;
	situ_view_t body;
	const uint8_t *root;
	size_t n, i;
	int live = 0, made;

	if (fzn_files_local_message_body_music_file_view(v, &body) != SITU_OK)
		return status(w->put, w->ctx, FZN_STATUS_MALFORMED, "not a library request");
	root = fzn_files_local_library_file_root_ptr(body);
	n = fzn_node_catalog_count_of(cat, root);
	if (!n)
		return status(w->put, w->ctx, FZN_STATUS_OK, NULL);
	if (!(set = malloc(n * sizeof(*set))))
		return status(w->put, w->ctx, FZN_STATUS_ERROR, "the catalogue did not list");
	n = fzn_node_catalog_assertions(cat, root, set, n);
	for (i = 0; i < n && !live; i++)
		live = set[i].live != 0;
	made = 0;
	if (live) {
		row_of(set, n, root, host, file, file_ctx, &row);
		made = media_row(set, n, &row, FZN_FILES_LOCAL_OP_MUSIC, w);
	}
	free(set);
	if (made < 0)
		return status(w->put, w->ctx, FZN_STATUS_ERROR, "the catalogue did not list");
	return status(w->put, w->ctx, FZN_STATUS_OK, NULL);
}

int fzn_node_library_binary(const fzn_node_catalog_t *cat, const uint8_t *host,
                            fzn_node_library_file_t file, void *file_ctx, const uint8_t *msg,
                            size_t len, fzn_node_library_put_t put, void *put_ctx)
{
	situ_msg_t m;
	situ_view_t v;
	struct rows w = { put, put_ctx, 1 };
	unsigned op;

	if (!put)
		return 0;
	if (!cat || !host || !msg || len > UINT32_MAX)
		return status(put, put_ctx, FZN_STATUS_ERROR, "no library here");
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (fzn_files_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_files_local_message_validate(v) != SITU_OK)
		return status(put, put_ctx, FZN_STATUS_MALFORMED, "not a library request");
	op = (unsigned)fzn_files_local_message_op_get(v);
	if (op == FZN_FILES_LOCAL_OP_LIBRARY_FILE)
		return answer_one(cat, host, file, file_ctx, v, &w);
	if (op == FZN_FILES_LOCAL_OP_MUSIC || op == FZN_FILES_LOCAL_OP_PHOTOS)
		return answer_media(cat, host, file, file_ctx, op, &w);
	if (op == FZN_FILES_LOCAL_OP_MUSIC_FILE)
		return answer_music_one(cat, host, file, file_ctx, v, &w);
	if (op != FZN_FILES_LOCAL_OP_LIBRARY && op != FZN_FILES_LOCAL_OP_LIBRARY_SOLE)
		return status(put, put_ctx, FZN_STATUS_MALFORMED, "not a library request");
	/* A ROW EACH, then a STATUS ok: an ended list told from a cut one. */
	if (!fzn_node_library_each(cat, host, file, file_ctx, op == FZN_FILES_LOCAL_OP_LIBRARY ? row_one : sole_one, &w))
		return w.ok && status(put, put_ctx, FZN_STATUS_ERROR, "the library did not list");
	return w.ok && status(put, put_ctx, FZN_STATUS_OK, NULL);
}

int fzn_node_file_binary(fzn_node_file_here_get_t get, void *get_ctx, const uint8_t *msg, size_t len,
                         fzn_node_library_put_t put, void *put_ctx)
{
	situ_msg_t m;
	situ_view_t v, body;
	fzn_node_file_here_t here;
	uint8_t row[192], out[192 + 8];
	uint32_t row_len = 0, n = 0;
	int found;

	if (!put)
		return 0;
	if (!get || !msg || len > UINT32_MAX)
		return status(put, put_ctx, FZN_STATUS_ERROR, "no files here");
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (fzn_files_local_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_files_local_message_validate(v) != SITU_OK
	    || fzn_files_local_message_op_get(v) != FZN_FILES_LOCAL_OP_FILE
	    || fzn_files_local_message_body_file_view(v, &body) != SITU_OK)
		return status(put, put_ctx, FZN_STATUS_MALFORMED, "not a file's asking");
	memset(&here, 0, sizeof(here));
	found = get(get_ctx, fzn_files_local_file_root_ptr(body), &here);
	if (found < 0)
		return status(put, put_ctx, FZN_STATUS_ERROR, "the file's state would not read");
	here.why[sizeof(here.why) - 1u] = '\0';
	/* NOT HERE IS AN ANSWER, not a failure: no row, then ok, and why where that is known. */
	if (!found)
		return status(put, put_ctx, FZN_STATUS_OK, here.why[0] ? here.why : NULL);
	if (fzn_files_local_file_row_build(row, sizeof(row), here.held, here.total, here.length, here.state,
	                                   here.to_everyone, here.shares, here.busy, (const uint8_t *)here.why,
	                                   (uint32_t)strlen(here.why), &row_len)
	            != SITU_OK
	    || fzn_files_local_message_build_file_row(out, sizeof(out), (uint8_t)FZN_CMD_FILES, row, row_len, &n)
	               != SITU_OK)
		return status(put, put_ctx, FZN_STATUS_ERROR, "the file's state would not write");
	return put(put_ctx, out, n) && status(put, put_ctx, FZN_STATUS_OK, NULL);
}
