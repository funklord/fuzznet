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
#define KEYS ((size_t)PIECES << PIECE_BITS)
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

/* THE KEY of piece `k` whose value is `v` with its bit `b` turned, or for PIECE_BITS as it is. */
static uint32_t near_piece(unsigned k, uint32_t v, unsigned b)
{
	return (uint32_t)k << PIECE_BITS | (b < PIECE_BITS ? v ^ (1u << b) : v);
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

/* HOW A PICTURE OR A VIDEO LOOKS, one way round. */
#define WAYS 8
struct looks {
	size_t n; /* 0 where it looks like nothing that could be told from another */
	unsigned near;
	fzn_media_picture_print_t at[FZN_MEDIA_VIDEO_PRINTS];
};

static void looks_of(const fzn_duplicates_file_t *f, int way, struct looks *l)
{
	const int picture = f->kind == FZN_DUPLICATES_PICTURE;
	const fzn_media_picture_print_t *from = picture ? &f->picture : f->video;
	const size_t n = picture ? (f->has_picture ? 1u : 0u) : f->kind == FZN_DUPLICATES_VIDEO ? f->video_n : 0u;
	size_t say = 0, i;

	l->n = 0;
	l->near = way == 1 ? FZN_DUPLICATES_PICTURE_NEAR : FZN_DUPLICATES_TURNED_NEAR;
	/* AT LEAST THREE POINTS, each alike: a video's opening alone is no
	 * proof. */
	if (n > FZN_MEDIA_VIDEO_PRINTS || (!picture && n < 3u))
		return;
	for (i = 0; i < n; i++) {
		say += fzn_media_picture_print_says(&from[i]) >= FZN_MEDIA_PICTURE_PLAIN;
		fzn_media_picture_print_turned(&from[i], picture && f->has_even ? &f->even : NULL, way, &l->at[i]);
	}
	/* AND SOMETHING TO SEE in two of them: one that fades to black is black
	 * there in every video. */
	if (say >= (picture ? 1u : 2u))
		l->n = n;
}

static int looks_alike(const struct looks *l, const fzn_duplicates_file_t *f)
{
	const int picture = f->kind == FZN_DUPLICATES_PICTURE;
	const fzn_media_picture_print_t *at = picture ? &f->picture : f->video;
	size_t i;

	if (!l->n || l->n != (picture ? (f->has_picture ? 1u : 0u) : f->video_n))
		return 0;
	for (i = 0; i < l->n; i++)
		if (fzn_media_picture_distance(&l->at[i], &at[i]) > l->near)
			return 0;
	return 1;
}

int fzn_duplicates_sure(const fzn_duplicates_file_t *f, const fzn_duplicates_file_t *trump)
{
	unsigned apart_by;

	if (f->kind != FZN_DUPLICATES_PICTURE)
		return 1;
	if (!f->has_picture || !trump->has_picture || (f->taken && trump->taken && f->taken != trump->taken))
		return 0;
	apart_by = fzn_media_picture_distance(&f->picture, &trump->picture);
	if (!f->taken && !trump->taken && f->width && f->width == trump->width && f->height == trump->height)
		return apart_by <= FZN_DUPLICATES_PICTURE_SAME;
	return apart_by <= FZN_DUPLICATES_PICTURE_NEAR;
}

/* The print a picture or a video is looked up by: a video's middle point. */
static const fzn_media_picture_print_t *looked_up_by(const struct looks *l)
{
	return l->n ? &l->at[l->n / 2u] : NULL;
}

static int by_looks(const fzn_duplicates_file_t *files, size_t n, size_t *parent, unsigned *how)
{
	struct key *keys = malloc(n * PIECES * sizeof(*keys));
	size_t *first = malloc((KEYS + 1u) * sizeof(*first)); /* where each key's begin, its end the next's */
	size_t count = 0, i, key;
	unsigned k, b;
	int way;

	if ((!keys && n) || !first) {
		free(keys);
		free(first);
		return 0;
	}
	for (i = 0; i < n; i++) {
		const fzn_media_picture_print_t *p;
		struct looks l;

		looks_of(&files[i], 1, &l);
		p = looked_up_by(&l);
		for (k = 0; p && k < PIECES; k++) {
			keys[count].key = (uint32_t)k << PIECE_BITS | piece(p, k);
			keys[count++].file = (uint32_t)i;
		}
	}
	/* NONE TO SORT: keys may be NULL, which qsort must never be given. */
	if (count)
		qsort(keys, count, sizeof(*keys), key_order);
	/* A PICTURE ASKS 1,216 TIMES, each way round: looked up, not searched for. */
	for (key = 0, i = 0; key <= KEYS; key++) {
		while (i < count && keys[i].key < key)
			i++;
		first[key] = i;
	}
	for (i = 0; i < n; i++)
		for (way = 1; way <= WAYS; way++) {
			const fzn_media_picture_print_t *p;
			struct looks l;

			looks_of(&files[i], way, &l);
			p = looked_up_by(&l);
			for (k = 0; p && k < PIECES; k++) {
				const uint32_t v = piece(p, k);

				for (b = 0; b <= PIECE_BITS; b++) {
					const uint32_t near = near_piece(k, v, b);
					size_t at;

					for (at = first[near]; at < first[near + 1u]; at++) {
						const size_t j = keys[at].file;

						if (j > i && may_be_one(&files[i], &files[j], FZN_DUPLICATES_LENGTH_MS)
						    && looks_alike(&l, &files[j]))
							join(parent, how, i, j, FZN_DUPLICATES_LOOKS);
					}
				}
			}
		}
	free(first);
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

/* ---- the groups kept as the files change, sec 2206 ------------------------------ */

#define NONE UINT32_MAX
#define KEYS_MOST (PIECES + FZN_MEDIA_SOUND_PRINT_N + 1u)
#define KEY_SOUND 0x40000000u
#define KEY_RECORDING 0x80000000u

/* One of the things a file is looked up by, in its key's chain. */
struct entry {
	uint32_t key, file, next;
};

struct fzn_duplicates_inside {
	unsigned methods;
	fzn_duplicates_trump_t order[FZN_DUPLICATES_TRUMP_MAX];
	size_t order_n;
	uint32_t *next;    /* the next of its group, round to itself; of an index nobody has, the next such */
	uint8_t *there;    /* 1 a file is here; 2 and its group is to be looked at again */
	uint32_t *shared;  /* sub-fingerprints it shares with the one looked up, and the last counted above bit 16 */
	size_t cap;
	uint32_t spare;    /* the first index nobody has */
	uint32_t *loose;   /* the files whose groups are to be looked at again */
	size_t n_loose, loose_cap;
	uint32_t *roots;   /* by root: an index and one, 0 empty */
	size_t root_slots;
	struct entry *entries;
	size_t n_entries, entries_cap;
	uint32_t spare_entry;
	uint32_t *heads;   /* by key: an entry, NONE empty */
	size_t slots;
	uint32_t *touched;
};

static int grow(void **p, size_t *cap, size_t need, size_t each)
{
	const size_t to = need > *cap ? (need < 64u ? 64u : need + need / 2u) : *cap;
	void *more;

	if (need <= *cap)
		return 1;
	if (!(more = realloc(*p, to * each)))
		return 0;
	*p = more;
	*cap = to;
	return 1;
}

static size_t root_hash(const uint8_t root[32], size_t slots)
{
	uint64_t h;

	memcpy(&h, root, sizeof(h));
	return (size_t)((h * 0x9e3779b97f4a7c15ull) >> 20) & (slots - 1u);
}

static size_t root_place(const fzn_duplicates_index_t *ix, const uint8_t root[32])
{
	const struct fzn_duplicates_inside *in = ix->in;
	size_t at = root_hash(root, in->root_slots);

	while (in->roots[at] && memcmp(ix->files[in->roots[at] - 1u].root, root, 32u) != 0)
		at = (at + 1u) & (in->root_slots - 1u);
	return at;
}

size_t fzn_duplicates_index_at(const fzn_duplicates_index_t *ix, const uint8_t root[32])
{
	size_t at;

	if (!ix || !ix->in || !ix->in->root_slots)
		return SIZE_MAX;
	at = root_place(ix, root);
	return ix->in->roots[at] ? ix->in->roots[at] - 1u : SIZE_MAX;
}

static int roots_room(fzn_duplicates_index_t *ix)
{
	struct fzn_duplicates_inside *in = ix->in;
	const size_t slots = in->root_slots ? 2u * in->root_slots : 256u;
	uint32_t *old = in->roots, *more;
	size_t i;

	if (2u * (ix->kept + 1u) <= in->root_slots)
		return 1;
	if (!(more = calloc(slots, sizeof(*more))))
		return 0;
	in->roots = more;
	in->root_slots = slots;
	for (i = 0; i < ix->n; i++)
		if (in->there[i])
			more[root_place(ix, ix->files[i].root)] = (uint32_t)i + 1u;
	free(old);
	return 1;
}

static void root_out(fzn_duplicates_index_t *ix, const uint8_t root[32])
{
	struct fzn_duplicates_inside *in = ix->in;
	size_t hole = root_place(ix, root), at = hole;

	/* THE ONES AFTER IT MOVED UP, so none is cut off from where it is looked for. */
	for (;;) {
		size_t home;

		at = (at + 1u) & (in->root_slots - 1u);
		if (!in->roots[at])
			break;
		home = root_hash(ix->files[in->roots[at] - 1u].root, in->root_slots);
		if (((at - home) & (in->root_slots - 1u)) >= ((at - hole) & (in->root_slots - 1u))) {
			in->roots[hole] = in->roots[at];
			hole = at;
		}
	}
	in->roots[hole] = 0;
}

static size_t head_of(const struct fzn_duplicates_inside *in, uint32_t key)
{
	return (size_t)(((uint64_t)key * 0x9e3779b97f4a7c15ull) >> 24) & (in->slots - 1u);
}

static uint32_t recording_key(const char *id)
{
	uint32_t h = 2166136261u;

	while (*id)
		h = (h ^ (uint8_t)*id++) * 16777619u;
	return KEY_RECORDING | (h & 0x3fffffffu);
}

/* Everything `f` is looked up by. */
static size_t keys_of(const struct fzn_duplicates_inside *in, const fzn_duplicates_file_t *f, uint32_t keys[KEYS_MOST])
{
	const fzn_media_picture_print_t *p;
	struct looks l = { 0 };
	size_t n = 0, w;

	if (in->methods & FZN_DUPLICATES_LOOKS)
		looks_of(f, 1, &l);
	p = looked_up_by(&l);
	for (w = 0; p && w < PIECES; w++)
		keys[n++] = (uint32_t)w << PIECE_BITS | piece(p, (unsigned)w);
	if (f->kind != FZN_DUPLICATES_TUNE)
		return n;
	for (w = 0; (in->methods & FZN_DUPLICATES_SOUND) && f->has_sound && w < FZN_MEDIA_SOUND_PRINT_N; w++)
		keys[n++] = KEY_SOUND | f->sound[w] >> (32u - SOUND_KEY_BITS);
	if ((in->methods & FZN_DUPLICATES_RECORDING) && f->recording[0])
		keys[n++] = recording_key(f->recording);
	return n;
}

static int entries_room(struct fzn_duplicates_inside *in, size_t more)
{
	size_t slots = in->slots ? in->slots : 1024u, i;
	uint32_t *heads;

	if (!grow((void **)&in->entries, &in->entries_cap, in->n_entries + more, sizeof(*in->entries)))
		return 0;
	while (slots < in->n_entries + more)
		slots *= 2u;
	if (slots == in->slots)
		return 1;
	if (!(heads = malloc(slots * sizeof(*heads))))
		return 0;
	memset(heads, 0xff, slots * sizeof(*heads));
	free(in->heads);
	in->heads = heads;
	in->slots = slots;
	for (i = 0; i < in->n_entries; i++)
		if (in->entries[i].file != NONE) {
			const size_t h = head_of(in, in->entries[i].key);

			in->entries[i].next = heads[h];
			heads[h] = (uint32_t)i;
		}
	return 1;
}

static int looked_up(fzn_duplicates_index_t *ix, uint32_t at)
{
	struct fzn_duplicates_inside *in = ix->in;
	uint32_t keys[KEYS_MOST];
	const size_t n = keys_of(in, &ix->files[at], keys);
	size_t i;

	if (!entries_room(in, n))
		return 0;
	for (i = 0; i < n; i++) {
		const size_t h = head_of(in, keys[i]);
		uint32_t e = in->spare_entry;

		if (e != NONE)
			in->spare_entry = in->entries[e].next;
		else
			e = (uint32_t)in->n_entries++;
		in->entries[e].key = keys[i];
		in->entries[e].file = at;
		in->entries[e].next = in->heads[h];
		in->heads[h] = e;
	}
	return 1;
}

static void looked_up_no_more(fzn_duplicates_index_t *ix, uint32_t at)
{
	struct fzn_duplicates_inside *in = ix->in;
	uint32_t keys[KEYS_MOST];
	const size_t n = keys_of(in, &ix->files[at], keys);
	size_t i;

	for (i = 0; i < n; i++) {
		uint32_t *link = &in->heads[head_of(in, keys[i])];

		while (*link != NONE) {
			const uint32_t e = *link;

			if (in->entries[e].file == at && in->entries[e].key == keys[i]) {
				*link = in->entries[e].next;
				in->entries[e].file = NONE;
				in->entries[e].next = in->spare_entry;
				in->spare_entry = e;
				break;
			}
			link = &in->entries[e].next;
		}
	}
}

/* `a` AND `b` ARE COPIES: their groups made one, trumped by the better of
 * the two that trumped them. */
static void joined(fzn_duplicates_index_t *ix, uint32_t a, uint32_t b, unsigned method)
{
	struct fzn_duplicates_inside *in = ix->in;
	const size_t x = ix->group[a], y = ix->group[b];
	const unsigned had = (ix->how[a] ? 1u : 0u) + (ix->how[b] ? 1u : 0u);

	if (!ix->how[a] || method < ix->how[a]) {
		ix->how[a] = method;
		ix->moved++;
	}
	if (!ix->how[b] || method < ix->how[b]) {
		ix->how[b] = method;
		ix->moved++;
	}
	if (x == y)
		return;
	{
		const int first = fzn_duplicates_compare(&ix->files[x], &ix->files[y], in->order, in->order_n) < 0;
		const size_t best = first ? x : y;
		const uint32_t from = first ? b : a;
		uint32_t m = from, t;

		do {
			ix->group[m] = best;
			m = in->next[m];
		} while (m != from);
		t = in->next[a];
		in->next[a] = in->next[b];
		in->next[b] = t;
	}
	ix->groups += had == 0u;
	ix->groups -= had == 2u;
	ix->moved++;
}

/* NOTHING TO LEARN of a pair already together by as good a method. */
static int known(const fzn_duplicates_index_t *ix, uint32_t a, uint32_t b, unsigned method)
{
	return ix->group[a] == ix->group[b] && ix->how[a] && ix->how[a] <= method && ix->how[b] && ix->how[b] <= method;
}

static void match_looks(fzn_duplicates_index_t *ix, uint32_t at)
{
	struct fzn_duplicates_inside *in = ix->in;
	unsigned k, b;
	int way;

	for (way = 1; way <= WAYS; way++) {
		const fzn_media_picture_print_t *p;
		struct looks l;

		looks_of(&ix->files[at], way, &l);
		p = looked_up_by(&l);
		for (k = 0; p && k < PIECES; k++) {
			const uint32_t v = piece(p, k);

			for (b = 0; b <= PIECE_BITS; b++) {
				const uint32_t key = near_piece(k, v, b);
				uint32_t e;

				for (e = in->heads[head_of(in, key)]; e != NONE; e = in->entries[e].next) {
					const uint32_t j = in->entries[e].file;

					if (in->entries[e].key == key && j != at && !known(ix, at, j, FZN_DUPLICATES_LOOKS)
					    && may_be_one(&ix->files[at], &ix->files[j], FZN_DUPLICATES_LENGTH_MS)
					    && looks_alike(&l, &ix->files[j]))
						joined(ix, at, j, FZN_DUPLICATES_LOOKS);
				}
			}
		}
	}
}

static void match_sound(fzn_duplicates_index_t *ix, uint32_t at)
{
	struct fzn_duplicates_inside *in = ix->in;
	const fzn_duplicates_file_t *f = &ix->files[at];
	size_t t = 0, w;
	uint32_t last = 0;

	for (w = 0; w < FZN_MEDIA_SOUND_PRINT_N; w++) {
		const uint32_t key = KEY_SOUND | f->sound[w] >> (32u - SOUND_KEY_BITS);
		uint32_t e;
		size_t held = 0;

		/* EACH VALUE ONCE A WINDOW, however often it repeats in it. */
		if (w && key == last)
			continue;
		last = key;
		for (e = in->heads[head_of(in, key)]; e != NONE && held <= SOUND_BUCKET_MAX; e = in->entries[e].next)
			held += in->entries[e].key == key;
		if (held > SOUND_BUCKET_MAX)
			continue;
		for (e = in->heads[head_of(in, key)]; e != NONE; e = in->entries[e].next) {
			const uint32_t j = in->entries[e].file;

			if (in->entries[e].key != key || j == at || in->shared[j] >> 16 == w + 1u)
				continue;
			if (!in->shared[j])
				in->touched[t++] = j;
			in->shared[j] = (uint32_t)(w + 1u) << 16 | ((in->shared[j] & 0xffffu) + 1u);
		}
	}
	while (t) {
		const uint32_t j = in->touched[--t];

		if ((in->shared[j] & 0xffffu) >= FZN_DUPLICATES_SOUND_SHARED && !known(ix, at, j, FZN_DUPLICATES_SOUND)
		    && may_be_one(f, &ix->files[j], FZN_DUPLICATES_LENGTH_MS)
		    && fzn_media_sound_print_distance(f->sound, ix->files[j].sound) < FZN_DUPLICATES_SOUND_NEAR)
			joined(ix, at, j, FZN_DUPLICATES_SOUND);
		in->shared[j] = 0;
	}
}

static void match(fzn_duplicates_index_t *ix, uint32_t at)
{
	struct fzn_duplicates_inside *in = ix->in;
	const fzn_duplicates_file_t *f = &ix->files[at];

	if (!in->slots)
		return;
	if ((in->methods & FZN_DUPLICATES_RECORDING) && f->kind == FZN_DUPLICATES_TUNE && f->recording[0]) {
		const uint32_t key = recording_key(f->recording);
		uint32_t e;

		for (e = in->heads[head_of(in, key)]; e != NONE; e = in->entries[e].next) {
			const uint32_t j = in->entries[e].file;

			if (in->entries[e].key == key && j != at && !known(ix, at, j, FZN_DUPLICATES_RECORDING)
			    && !strcmp(f->recording, ix->files[j].recording)
			    && may_be_one(f, &ix->files[j], FZN_DUPLICATES_RECORDING_MS))
				joined(ix, at, j, FZN_DUPLICATES_RECORDING);
		}
	}
	if ((in->methods & FZN_DUPLICATES_SOUND) && f->kind == FZN_DUPLICATES_TUNE && f->has_sound)
		match_sound(ix, at);
	if (in->methods & FZN_DUPLICATES_LOOKS)
		match_looks(ix, at);
}

/* `at` OUT OF ITS GROUP, and the rest of it each on its own until it has
 * been looked at again: what held them together may have been this one. */
static void apart_from(fzn_duplicates_index_t *ix, uint32_t at)
{
	struct fzn_duplicates_inside *in = ix->in;
	uint32_t m = at;

	if (!ix->how[at])
		return;
	do {
		const uint32_t after = in->next[m];

		ix->group[m] = m;
		ix->how[m] = 0;
		in->next[m] = m;
		if (m != at && in->there[m] == 1u) {
			in->there[m] = 2u;
			in->loose[in->n_loose++] = m;
		}
		m = after;
	} while (m != at);
	ix->groups--;
	ix->moved++;
}

int fzn_duplicates_index_settle(fzn_duplicates_index_t *ix, size_t most)
{
	struct fzn_duplicates_inside *in = ix->in;

	while (in && in->n_loose && most--) {
		const uint32_t at = in->loose[--in->n_loose];

		/* GONE SINCE, or another's index now, which was looked up as it came. */
		if (in->there[at] != 2u)
			continue;
		in->there[at] = 1u;
		match(ix, at);
	}
	return in && in->n_loose != 0u;
}

static int files_room(fzn_duplicates_index_t *ix)
{
	struct fzn_duplicates_inside *in = ix->in;
	const size_t cap = in->cap ? in->cap + in->cap / 2u : 256u;
	void *p;

	if (ix->n < in->cap)
		return 1;
	if (cap >= NONE)
		return 0;
#define MORE(at)                                       \
	do {                                           \
		if (!(p = realloc((at), cap * sizeof(*(at))))) \
			return 0;                      \
		(at) = p;                              \
	} while (0)
	MORE(ix->files);
	MORE(ix->group);
	MORE(ix->how);
	MORE(in->next);
	MORE(in->there);
	MORE(in->shared);
	MORE(in->touched);
#undef MORE
	memset(in->shared + in->cap, 0, (cap - in->cap) * sizeof(*in->shared));
	in->cap = cap;
	return 1;
}

int fzn_duplicates_index_put(fzn_duplicates_index_t *ix, const fzn_duplicates_file_t *f)
{
	struct fzn_duplicates_inside *in = ix ? ix->in : NULL;
	size_t at;

	if (!in || !f)
		return 0;
	at = fzn_duplicates_index_at(ix, f->root);
	if (at != SIZE_MAX) {
		/* AS IT WAS: a claim that says nothing a copy is told by, a holder's. */
		if (!memcmp(&ix->files[at], f, sizeof(*f)))
			return 1;
		/* THE GROUP'S MEMBERS EACH ONCE among those to be looked at: a file dropped
		 * and come back may stand there twice. */
		if (!grow((void **)&in->loose, &in->loose_cap, in->n_loose + ix->kept + 1u, sizeof(*in->loose)))
			return 0;
		apart_from(ix, (uint32_t)at);
		looked_up_no_more(ix, (uint32_t)at);
		in->there[at] = 1u;
	} else {
		if (!files_room(ix) || !roots_room(ix))
			return 0;
		if (in->spare != NONE) {
			at = in->spare;
			in->spare = in->next[at];
		} else {
			at = ix->n++;
		}
		in->there[at] = 1u;
		ix->group[at] = at;
		ix->how[at] = 0;
		in->next[at] = (uint32_t)at;
		ix->kept++;
	}
	{
		const int anew = fzn_duplicates_index_at(ix, f->root) == SIZE_MAX;

		memcpy(&ix->files[at], f, sizeof(*f));
		if (anew)
			in->roots[root_place(ix, f->root)] = (uint32_t)at + 1u;
	}
	if (!looked_up(ix, (uint32_t)at))
		return 0;
	match(ix, (uint32_t)at);
	return 1;
}

void fzn_duplicates_index_drop(fzn_duplicates_index_t *ix, const uint8_t root[32])
{
	struct fzn_duplicates_inside *in = ix ? ix->in : NULL;
	const size_t at = fzn_duplicates_index_at(ix, root);

	if (at == SIZE_MAX)
		return;
	/* NO MEMORY TO SAY WHOSE GROUP IT WAS: it stays, and no caller finds
	 * more than a copy that is no longer there, which each looks at first. */
	if (!grow((void **)&in->loose, &in->loose_cap, in->n_loose + ix->kept, sizeof(*in->loose)))
		return;
	apart_from(ix, (uint32_t)at);
	looked_up_no_more(ix, (uint32_t)at);
	root_out(ix, root);
	memset(&ix->files[at], 0, sizeof(ix->files[at]));
	in->there[at] = 0;
	in->next[at] = in->spare;
	in->spare = (uint32_t)at;
	ix->kept--;
}

int fzn_duplicates_index_init(fzn_duplicates_index_t *ix, unsigned methods, const fzn_duplicates_trump_t *order,
                              size_t order_n)
{
	memset(ix, 0, sizeof(*ix));
	if (order_n > FZN_DUPLICATES_TRUMP_MAX || !(ix->in = calloc(1u, sizeof(*ix->in))))
		return 0;
	ix->in->methods = methods;
	if (order_n)
		memcpy(ix->in->order, order, order_n * sizeof(*order));
	ix->in->order_n = order_n;
	ix->in->spare = ix->in->spare_entry = NONE;
	return 1;
}

void fzn_duplicates_index_free(fzn_duplicates_index_t *ix)
{
	if (!ix)
		return;
	if (ix->in) {
		free(ix->in->next);
		free(ix->in->there);
		free(ix->in->shared);
		free(ix->in->touched);
		free(ix->in->loose);
		free(ix->in->roots);
		free(ix->in->entries);
		free(ix->in->heads);
		free(ix->in);
	}
	free(ix->files);
	free(ix->group);
	free(ix->how);
	memset(ix, 0, sizeof(*ix));
}
