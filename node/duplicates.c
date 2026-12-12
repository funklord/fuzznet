/*
 * The library's duplicates, and which copy trumps: node/duplicates.h,
 * project.md sec 1704.
 */
#include "duplicates.h"

#include <stdlib.h>
#include <string.h>

/* A PICTURE'S PRINT IN EIGHT PIECES of 18 bits: two prints within 15 bits
 * of each other differ in at most one bit of some piece (16 differing bits
 * over eight pieces would be two each), so each piece is looked up as it is
 * and with each of its 18 bits turned -- 19 lookups a piece -- and a
 * 100,000-picture library's pieces, a quarter of a million values each,
 * hold one or two pictures a value rather than hundreds. */
#define PIECES 8u
#define PIECE_BITS 18u
/* A tune's sub-fingerprint indexed by its top 20 bits: a copy's lossy
 * coding turns a few bits of each, and the top 20 survive in enough of the
 * 64. A value held by more windows than this says nothing of any. */
#define SOUND_KEY_BITS 20u
#define SOUND_BUCKET_MAX 64u

struct key {
	uint32_t key, file;
};

static int key_order(const void *a, const void *b)
{
	const struct key *x = a, *y = b;

	return x->key != y->key ? (x->key < y->key ? -1 : 1) : (x->file < y->file ? -1 : x->file > y->file);
}

/* The first of `keys` at `key`, or `n`. */
static size_t lower(const struct key *keys, size_t n, uint32_t key)
{
	size_t lo = 0, hi = n;

	while (lo < hi) {
		const size_t mid = lo + (hi - lo) / 2u;

		if (keys[mid].key < key)
			lo = mid + 1u;
		else
			hi = mid;
	}
	return lo;
}

static uint32_t piece(const fzn_media_picture_print_t *p, unsigned k)
{
	uint32_t v = 0;
	unsigned b;

	for (b = 0; b < PIECE_BITS; b++) {
		const unsigned at = k * PIECE_BITS + b;

		v |= (uint32_t)((p->bits[at / 8u] >> (at % 8u)) & 1u) << b;
	}
	return v;
}

/* ---- the trump ------------------------------------------------------------------ */

static const char *const trump_words[FZN_DUPLICATES_TRUMP_MAX] = { "lossless", "pixels", "rate", "longer",
	                                                            "said",     "larger", "smaller" };

size_t fzn_duplicates_trump_read(const char *text, size_t len, fzn_duplicates_trump_t order[FZN_DUPLICATES_TRUMP_MAX])
{
	size_t n = 0, at = 0;
	unsigned seen = 0;

	if (!text || !order || !len)
		return 0;
	while (at < len) {
		size_t end = at, w;

		while (end < len && text[end] != ' ')
			end++;
		for (w = 0; w < FZN_DUPLICATES_TRUMP_MAX; w++)
			if (strlen(trump_words[w]) == end - at && !memcmp(text + at, trump_words[w], end - at))
				break;
		if (w == FZN_DUPLICATES_TRUMP_MAX || (seen & (1u << w)) || n == FZN_DUPLICATES_TRUMP_MAX)
			return 0;
		seen |= 1u << w;
		order[n++] = (fzn_duplicates_trump_t)w;
		/* ONE SPACE between words, none at either end. */
		if (end < len && (end + 1u == len || text[end + 1u] == ' '))
			return 0;
		at = end + 1u;
	}
	if ((seen & (1u << FZN_TRUMP_LARGER)) && (seen & (1u << FZN_TRUMP_SMALLER)))
		return 0;
	return n;
}

/* A file's rate: bytes a second where it has a length, else bytes a pixel,
 * compared as cross products in IEEE doubles -- past 64 bits for a long
 * film, and the same on every host, so every host orders a group alike. */
static int rate_compare(const fzn_duplicates_file_t *a, const fzn_duplicates_file_t *b)
{
	double x, y;

	int fewer;

	/* TWO LOSSLESS FORMATS: their bytes a second say how each compresses, not
	 * what it holds -- an AIFF beat a FLAC of the same audio on its size
	 * (sec 1797) -- so the one holding it in fewer bytes trumps. Within one
	 * format, more is more (24 bits over 16). */
	fewer = a->lossless == 1 && b->lossless == 1 && a->format && b->format && a->format != b->format;
	if (a->duration_ms && b->duration_ms) {
		x = (double)a->bytes * (double)b->duration_ms;
		y = (double)b->bytes * (double)a->duration_ms;
	} else if (a->width && a->height && b->width && b->height) {
		x = (double)a->bytes * ((double)b->width * (double)b->height);
		y = (double)b->bytes * ((double)a->width * (double)a->height);
	} else {
		return 0;
	}
	if (fewer)
		return x < y ? -1 : x > y;
	return x > y ? -1 : x < y;
}

int fzn_duplicates_compare(const fzn_duplicates_file_t *a, const fzn_duplicates_file_t *b,
                           const fzn_duplicates_trump_t *order, size_t order_n)
{
	size_t i;

	/* A PERSON'S WORD FIRST. */
	if (!a->kept != !b->kept)
		return a->kept ? -1 : 1;
	for (i = 0; i < order_n; i++) {
		int d = 0;

		switch (order[i]) {
		case FZN_TRUMP_LOSSLESS:
			if (a->lossless >= 0 && b->lossless >= 0)
				d = b->lossless - a->lossless;
			break;
		case FZN_TRUMP_PIXELS:
			if (a->width && a->height && b->width && b->height) {
				const uint64_t x = (uint64_t)a->width * a->height, y = (uint64_t)b->width * b->height;

				d = x > y ? -1 : x < y;
			}
			break;
		case FZN_TRUMP_RATE:
			d = rate_compare(a, b);
			break;
		case FZN_TRUMP_LONGER:
			if (a->duration_ms && b->duration_ms)
				d = a->duration_ms > b->duration_ms ? -1 : a->duration_ms < b->duration_ms;
			break;
		case FZN_TRUMP_SAID:
			d = a->said > b->said ? -1 : a->said < b->said;
			break;
		case FZN_TRUMP_LARGER:
			d = a->bytes > b->bytes ? -1 : a->bytes < b->bytes;
			break;
		case FZN_TRUMP_SMALLER:
			d = a->bytes < b->bytes ? -1 : a->bytes > b->bytes;
			break;
		}
		if (d)
			return d;
	}
	return memcmp(a->root, b->root, sizeof(a->root));
}

unsigned fzn_duplicates_format(const char *kind, size_t len)
{
	uint32_t h = 2166136261u;
	size_t i;

	for (i = 0; kind && i < len; i++)
		h = (h ^ (uint8_t)kind[i]) * 16777619u;
	return h ? h : 1u;
}

int fzn_duplicates_lossless(const char *kind, size_t len)
{
	static const char *const lossless[] = { "audio/flac",   "audio/x-flac",       "audio/wav",  "audio/x-wav",
		                                "audio/wave",   "audio/aiff",         "audio/x-aiff", "audio/x-ape",
		                                "audio/x-wavpack", "image/png",       "image/tiff", "image/bmp",
		                                "image/x-portable-pixmap", "image/x-portable-graymap" };
	static const char *const lossy[] = { "audio/mpeg", "audio/mp3", "audio/ogg",  "audio/opus", "audio/aac",
		                             "audio/mp4",  "audio/x-m4a", "image/jpeg", "image/heic", "image/avif" };
	size_t i;

	if (!kind)
		return -1;
	for (i = 0; i < sizeof(lossless) / sizeof(lossless[0]); i++)
		if (strlen(lossless[i]) == len && !memcmp(kind, lossless[i], len))
			return 1;
	for (i = 0; i < sizeof(lossy) / sizeof(lossy[0]); i++)
		if (strlen(lossy[i]) == len && !memcmp(kind, lossy[i], len))
			return 0;
	return -1;
}

/* ---- the groups ----------------------------------------------------------------- */

static size_t root_of(size_t *parent, size_t i)
{
	while (parent[i] != i) {
		parent[i] = parent[parent[i]];
		i = parent[i];
	}
	return i;
}

static void join(size_t *parent, unsigned *how, size_t a, size_t b, unsigned method)
{
	const size_t x = root_of(parent, a), y = root_of(parent, b);

	if (!how[a])
		how[a] = method;
	if (!how[b])
		how[b] = method;
	if (x != y)
		parent[x < y ? y : x] = x < y ? x : y;
}

static uint64_t apart(uint64_t a, uint64_t b)
{
	return a > b ? a - b : b - a;
}

/* KEPT APART WHERE A PERSON WOULD: of one kind, and of one shape, moment
 * and length -- within `slack` ms -- where both say. */
static int may_be_one(const fzn_duplicates_file_t *a, const fzn_duplicates_file_t *b, uint64_t slack)
{
	if (a->kind != b->kind || a->kind == FZN_DUPLICATES_OTHER)
		return 0;
	if (a->kind == FZN_DUPLICATES_PICTURE) {
		if (a->taken && b->taken && a->taken != b->taken)
			return 0;
		if (a->width && a->height && b->width && b->height) {
			/* THE LONGER SIDE OVER THE SHORTER, so a copy turned for good
			 * keeps its shape: within 2 per cent. */
			const uint64_t al = a->width > a->height ? a->width : a->height,
			               as = a->width > a->height ? a->height : a->width,
			               bl = b->width > b->height ? b->width : b->height,
			               bs = b->width > b->height ? b->height : b->width;

			if (apart(al * bs, bl * as) * 50u > al * bs)
				return 0;
		}
		return 1;
	}
	return !a->duration_ms || !b->duration_ms || apart(a->duration_ms, b->duration_ms) <= slack;
}

static int looks_alike(const fzn_duplicates_file_t *a, const fzn_duplicates_file_t *b)
{
	size_t i, n;

	if (a->kind == FZN_DUPLICATES_PICTURE)
		return a->has_picture && b->has_picture
		       && fzn_media_picture_distance(&a->picture, &b->picture) <= FZN_DUPLICATES_PICTURE_NEAR;
	n = a->video_n < b->video_n ? a->video_n : b->video_n;
	/* AT LEAST THREE POINTS, each alike: a video's opening alone is no
	 * proof. */
	if (n < 3u || a->video_n != b->video_n)
		return 0;
	for (i = 0; i < n; i++)
		if (fzn_media_picture_distance(&a->video[i], &b->video[i]) > FZN_DUPLICATES_PICTURE_NEAR)
			return 0;
	return 1;
}

/* The print a picture or a video is looked up by: a video's middle point. */
static const fzn_media_picture_print_t *looked_up_by(const fzn_duplicates_file_t *f)
{
	if (f->kind == FZN_DUPLICATES_PICTURE)
		return f->has_picture ? &f->picture : NULL;
	if (f->kind == FZN_DUPLICATES_VIDEO && f->video_n >= 3u)
		return &f->video[f->video_n / 2u];
	return NULL;
}

static int by_looks(const fzn_duplicates_file_t *files, size_t n, size_t *parent, unsigned *how)
{
	struct key *keys = malloc(n * PIECES * sizeof(*keys));
	size_t count = 0, i;
	unsigned k, b;

	if (!keys && n)
		return 0;
	for (i = 0; i < n; i++) {
		const fzn_media_picture_print_t *p = looked_up_by(&files[i]);

		for (k = 0; p && k < PIECES; k++) {
			keys[count].key = (uint32_t)k << PIECE_BITS | piece(p, k);
			keys[count++].file = (uint32_t)i;
		}
	}
	/* NONE TO SORT: keys may be NULL, which qsort must never be given. */
	if (count)
		qsort(keys, count, sizeof(*keys), key_order);
	for (i = 0; i < n; i++) {
		const fzn_media_picture_print_t *p = looked_up_by(&files[i]);

		for (k = 0; p && k < PIECES; k++) {
			const uint32_t v = piece(p, k);

			for (b = 0; b <= PIECE_BITS; b++) {
				const uint32_t key = (uint32_t)k << PIECE_BITS | (b < PIECE_BITS ? v ^ (1u << b) : v);
				size_t at;

				for (at = lower(keys, count, key); at < count && keys[at].key == key; at++) {
					const size_t j = keys[at].file;

					if (j > i && may_be_one(&files[i], &files[j], FZN_DUPLICATES_LENGTH_MS) && looks_alike(&files[i], &files[j]))
						join(parent, how, i, j, FZN_DUPLICATES_LOOKS);
				}
			}
		}
	}
	free(keys);
	return 1;
}

static int by_sound(const fzn_duplicates_file_t *files, size_t n, size_t *parent, unsigned *how)
{
	struct key *keys = malloc(n * FZN_MEDIA_SOUND_PRINT_N * sizeof(*keys));
	unsigned *shared = calloc(n ? n : 1u, sizeof(*shared));
	size_t *touched = malloc((n ? n : 1u) * sizeof(*touched));
	size_t count = 0, i, w;

	if ((!keys && n) || !shared || !touched) {
		free(keys);
		free(shared);
		free(touched);
		return 0;
	}
	for (i = 0; i < n; i++)
		for (w = 0; files[i].kind == FZN_DUPLICATES_TUNE && files[i].has_sound && w < FZN_MEDIA_SOUND_PRINT_N; w++) {
			keys[count].key = files[i].sound[w] >> (32u - SOUND_KEY_BITS);
			keys[count++].file = (uint32_t)i;
		}
	/* NONE TO SORT: keys may be NULL, which qsort must never be given. */
	if (count)
		qsort(keys, count, sizeof(*keys), key_order);
	for (i = 0; i < n; i++) {
		size_t t = 0, at, end;
		uint32_t last = 0;

		if (files[i].kind != FZN_DUPLICATES_TUNE || !files[i].has_sound)
			continue;
		for (w = 0; w < FZN_MEDIA_SOUND_PRINT_N; w++) {
			const uint32_t key = files[i].sound[w] >> (32u - SOUND_KEY_BITS);
			size_t j_prev = SIZE_MAX;

			/* EACH VALUE ONCE A WINDOW, however often it repeats in it. */
			if (w && key == last)
				continue;
			last = key;
			at = lower(keys, count, key);
			for (end = at; end < count && keys[end].key == key; end++)
				;
			if (end - at > SOUND_BUCKET_MAX)
				continue;
			for (; at < end; at++) {
				const size_t j = keys[at].file;

				if (j <= i || j == j_prev)
					continue;
				j_prev = j;
				if (!shared[j]++)
					touched[t++] = j;
			}
		}
		while (t) {
			const size_t j = touched[--t];

			if (shared[j] >= FZN_DUPLICATES_SOUND_SHARED && may_be_one(&files[i], &files[j], FZN_DUPLICATES_LENGTH_MS)
			    && fzn_media_sound_print_distance(files[i].sound, files[j].sound) < FZN_DUPLICATES_SOUND_NEAR)
				join(parent, how, i, j, FZN_DUPLICATES_SOUND);
			shared[j] = 0;
		}
	}
	free(keys);
	free(shared);
	free(touched);
	return 1;
}

static const fzn_duplicates_file_t *sort_files;

static int by_recording_order(const void *a, const void *b)
{
	const size_t x = *(const size_t *)a, y = *(const size_t *)b;
	const int d = strcmp(sort_files[x].recording, sort_files[y].recording);

	return d ? d : (x < y ? -1 : x > y);
}

static int by_recording(const fzn_duplicates_file_t *files, size_t n, size_t *parent, unsigned *how)
{
	size_t *at = malloc((n ? n : 1u) * sizeof(*at)), count = 0, i, j;

	if (!at)
		return 0;
	for (i = 0; i < n; i++)
		if (files[i].recording[0] && files[i].kind == FZN_DUPLICATES_TUNE)
			at[count++] = i;
	sort_files = files;
	if (count)
		qsort(at, count, sizeof(*at), by_recording_order);
	for (i = 0; i < count; i++)
		for (j = i + 1u; j < count && !strcmp(files[at[i]].recording, files[at[j]].recording); j++) {
			const fzn_duplicates_file_t *a = &files[at[i]], *b = &files[at[j]];

			if (may_be_one(a, b, FZN_DUPLICATES_RECORDING_MS))
				join(parent, how, at[i], at[j], FZN_DUPLICATES_RECORDING);
		}
	free(at);
	return 1;
}

int fzn_duplicates_find(const fzn_duplicates_file_t *files, size_t n, unsigned methods,
                        const fzn_duplicates_trump_t *order, size_t order_n, size_t *group, unsigned *how)
{
	size_t *parent, i;
	int ok = 1;

	if ((!files || !group || !how) && n)
		return 0;
	if (!(parent = malloc((n ? n : 1u) * sizeof(*parent))))
		return 0;
	for (i = 0; i < n; i++) {
		parent[i] = i;
		how[i] = 0;
	}
	if (methods & FZN_DUPLICATES_RECORDING)
		ok &= by_recording(files, n, parent, how);
	if (ok && (methods & FZN_DUPLICATES_SOUND))
		ok &= by_sound(files, n, parent, how);
	if (ok && (methods & FZN_DUPLICATES_LOOKS))
		ok &= by_looks(files, n, parent, how);
	if (ok) {
		/* EACH GROUP'S TRUMP: its best by the order, kept at its root's
		 * place a pass at a time. */
		for (i = 0; i < n; i++)
			group[i] = SIZE_MAX;
		for (i = 0; i < n; i++) {
			const size_t r = root_of(parent, i);

			if (group[r] == SIZE_MAX || fzn_duplicates_compare(&files[i], &files[group[r]], order, order_n) < 0)
				group[r] = i;
		}
		for (i = 0; i < n; i++)
			if (root_of(parent, i) != i)
				group[i] = group[root_of(parent, i)];
		for (i = 0; i < n; i++)
			if (root_of(parent, i) == i && group[i] == SIZE_MAX)
				group[i] = i;
	}
	free(parent);
	return ok;
}
