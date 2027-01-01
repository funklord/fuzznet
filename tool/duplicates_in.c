/*
 * fuzznet-duplicates: sec 1704's duplicates found over plain directories, and
 * nothing removed (sec 1788).
 *
 *     fuzznet-duplicates [--keep-root DIR]... [--ignore-root DIR]...
 *                        [--trump WORDS] [--jobs N] [--timeout S]
 *                        [--cache FILE | --no-cache] [--parts] DIR...
 *
 * The node finds duplicates among its library's files (`library-duplicates`);
 * a tree of files nobody imported -- a laptop's media copied to a NAS to be
 * sorted -- has no library. This walks the trees, prints each picture, tune
 * and video as the node does (media/picture_print.h, media/fingerprint.h),
 * groups them with the node's own finder and trump order (node/duplicates.h)
 * and SAYS which copies could go. It deletes nothing: what to remove is the
 * person's, from its output.
 *
 * WHAT IS NEVER PROPOSED FOR REMOVAL, however it compares:
 *   - a copy under a --keep-root: another person's sorted folders, scanned to
 *     be matched against. It keeps its group unless a copy outside is better
 *     by the trump order (sec 1797); where one is, the group says so, and the
 *     kept copy stays.
 *   - a member of a set, whose removal would break the set: a tune of an
 *     album (two tunes or more of one folder sharing an album tag, or a folder
 *     with a .cue), or of a folder put in order (three tunes or more numbered
 *     as tracks, or a folder called a collection); an episode or a part
 *     (SxxEyy, CD1, part 2, disc 3 in its name); an album's cover (cover,
 *     folder, front, albumart); a phone camera's DCIM folder.
 *   - another shot: a numbered set's neighbour (`shoot-0305.jpg`,
 *     `shoot-0307.jpg`), or a picture taken at another moment.
 *   - a file a playlist in the trees names.
 *   - a picture turned or mirrored for good, whatever its own way up is worth.
 *
 * --parts LOOKS FOR CROPS TOO (sec 2300, media/picture_part.h): a picture that
 * is a piece of another, turned or not, or another with a border put round
 * it. They are said and never proposed: a crop is a picture somebody made.
 * It reads every picture anew, keeps some 60 KB of each in memory, and takes
 * a tenth of a second or so each to compare.
 *
 * WHAT IS NOT LOOKED AT: a --ignore-root and everything under it; a folder
 * whose name starts with a dot, `thumbnails`, `VIDEO_TS` (a DVD's VOBs are
 * one film in pieces); .ts segments; and a picture both of whose sides are
 * known and under FZN_DUPLICATES_IN_SMALLEST pixels -- a program's icons and
 * thumbnails, which match each other everywhere.
 *
 * SOMEBODY ELSE'S BYTES: each file is read by a child of its own, as the node
 * reads its library (sec 1704), bounded by --timeout seconds of CPU and
 * FZN_DUPLICATES_IN_MEMORY of address space, so a file that crashes or hangs
 * FFmpeg costs that file, said on stderr, and not the run.
 *
 * OUTPUT, tab-separated, a group at a time:
 *     group   N       FILES   METHOD
 *     keep    PATH    trumps
 *     remove  PATH    BYTES
 *     with    PATH                      (a sidecar of the line above it)
 *     stays   PATH    WHY               (kept-root, member: ..., playlist)
 *     part    PATH    WHOLE   LEFT TOP WIDTH HEIGHT TURNED   (--parts: PATH is that
 *                                        piece of WHOLE, in per cent of its
 *                                        sides, turned by EXIF's TURNED, 1 none)
 *     folder  DIR     BYTES   WHERE     (every file's twin in one kept folder;
 *                                        BYTES those not proposed above)
 * and a last line `total GROUPS REMOVABLE BYTES FOLDERS FOLDER_BYTES`. Exit 0, or 2 on a usage
 * error, 1 when no tree could be read.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <ftw.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../media/analysis.h"
#include "../media/decode.h"
#include "../media/fingerprint.h"
#include "../media/picture_part.h"
#include "../media/picture_print.h"
#include "../media/tags.h"
#include "../node/duplicates.h"

#define FZN_DUPLICATES_IN_SMALLEST (160u * 160u)
#define FZN_DUPLICATES_IN_MEMORY (2048ull * 1024u * 1024u)
#define ALBUM_MAX 63u

typedef struct item {
	char *path;
	const char *type; /* a media type, for losslessness */
	fzn_duplicates_kind_t kind;
	char album[ALBUM_MAX + 1u];
	const char *member; /* why it is a set's, or NULL */
	int kept_root, named, read, attic, removed;
	const char *root; /* the walked root it was found under */
	uint64_t bytes;
	int64_t mtime_s, mtime_ns;
} item_t;

/* WHAT A CHILD FOUND of one file, down its pipe. */
typedef struct found {
	int ok;
	uint64_t duration_ms, taken;
	uint32_t width, height;
	unsigned said;
	char album[ALBUM_MAX + 1u];
	int has_sound, has_picture;
	uint32_t sound[FZN_MEDIA_SOUND_PRINT_N];
	fzn_media_picture_print_t picture, even;
	size_t video_n;
	fzn_media_picture_print_t video[FZN_MEDIA_VIDEO_PRINTS];
} found_t;

static item_t *items;
static size_t n_items, items_cap;
static char **keep_roots, **ignore_roots, **playlists;
static size_t n_keep, n_ignore, n_playlists, playlists_cap;
static const char *walking; /* the root nftw is walking */
static char **named;
static int parts;                           /* --parts */
static fzn_media_picture_marks_t **marks; /* by item, where it is */
static size_t n_named, named_cap;

static void *grow(void *p, size_t *cap, size_t n, size_t size)
{
	void *more;

	if (n < *cap)
		return p;
	more = realloc(p, (*cap ? *cap * 2u : 64u) * size);
	if (!more) {
		fprintf(stderr, "fuzznet-duplicates: out of memory\n");
		exit(1);
	}
	*cap = *cap ? *cap * 2u : 64u;
	return more;
}

static const char *ext_of(const char *path)
{
	const char *slash = strrchr(path, '/'), *dot = strrchr(path, '.');

	return dot && (!slash || dot > slash) ? dot + 1 : "";
}

/* A FILE'S KIND AND TYPE BY ITS NAME: the type as media types say it, for
 * fzn_duplicates_lossless; NULL for what is not compared. */
static const char *type_of(const char *path, fzn_duplicates_kind_t *kind)
{
	static const struct {
		const char *ext, *type;
		fzn_duplicates_kind_t kind;
	} by[] = {
		{ "jpg", "image/jpeg", FZN_DUPLICATES_PICTURE }, { "jpeg", "image/jpeg", FZN_DUPLICATES_PICTURE },
		{ "png", "image/png", FZN_DUPLICATES_PICTURE },   { "gif", "image/gif", FZN_DUPLICATES_PICTURE },
		{ "bmp", "image/bmp", FZN_DUPLICATES_PICTURE },   { "webp", "image/webp", FZN_DUPLICATES_PICTURE },
		{ "tif", "image/tiff", FZN_DUPLICATES_PICTURE },  { "tiff", "image/tiff", FZN_DUPLICATES_PICTURE },
		{ "heic", "image/heic", FZN_DUPLICATES_PICTURE }, { "mp3", "audio/mpeg", FZN_DUPLICATES_TUNE },
		{ "m4a", "audio/mp4", FZN_DUPLICATES_TUNE },      { "aac", "audio/aac", FZN_DUPLICATES_TUNE },
		{ "ogg", "audio/ogg", FZN_DUPLICATES_TUNE },      { "oga", "audio/ogg", FZN_DUPLICATES_TUNE },
		{ "opus", "audio/opus", FZN_DUPLICATES_TUNE },    { "flac", "audio/flac", FZN_DUPLICATES_TUNE },
		{ "wav", "audio/wav", FZN_DUPLICATES_TUNE },      { "aif", "audio/aiff", FZN_DUPLICATES_TUNE },
		{ "aiff", "audio/aiff", FZN_DUPLICATES_TUNE },    { "ape", "audio/x-ape", FZN_DUPLICATES_TUNE },
		{ "wma", "audio/x-ms-wma", FZN_DUPLICATES_TUNE }, { "mp4", "video/mp4", FZN_DUPLICATES_VIDEO },
		{ "m4v", "video/mp4", FZN_DUPLICATES_VIDEO },     { "mkv", "video/x-matroska", FZN_DUPLICATES_VIDEO },
		{ "webm", "video/webm", FZN_DUPLICATES_VIDEO },   { "avi", "video/x-msvideo", FZN_DUPLICATES_VIDEO },
		{ "wmv", "video/x-ms-wmv", FZN_DUPLICATES_VIDEO }, { "flv", "video/x-flv", FZN_DUPLICATES_VIDEO },
		{ "mov", "video/quicktime", FZN_DUPLICATES_VIDEO }, { "mpg", "video/mpeg", FZN_DUPLICATES_VIDEO },
		{ "mpeg", "video/mpeg", FZN_DUPLICATES_VIDEO },    { "3gp", "video/3gpp", FZN_DUPLICATES_VIDEO },
	};
	const char *ext = ext_of(path);
	size_t i;

	for (i = 0; i < sizeof(by) / sizeof(by[0]); i++)
		if (!strcasecmp(ext, by[i].ext)) {
			*kind = by[i].kind;
			return by[i].type;
		}
	return NULL;
}

static int under(const char *path, char *const *roots, size_t n)
{
	size_t i, len;

	for (i = 0; i < n; i++) {
		len = strlen(roots[i]);
		if (!strncmp(path, roots[i], len) && (path[len] == '/' || path[len] == '\0'))
			return 1;
	}
	return 0;
}

static int is_playlist(const char *path)
{
	const char *ext = ext_of(path);

	return !strcasecmp(ext, "m3u") || !strcasecmp(ext, "m3u8") || !strcasecmp(ext, "pls");
}

static int walked(const char *path, const struct stat *st, int flag, struct FTW *ftw)
{
	const char *base = path + ftw->base;
	fzn_duplicates_kind_t kind = FZN_DUPLICATES_OTHER;
	const char *type;
	item_t *it;

	if (flag == FTW_D) {
		if (ftw->level > 0
		    && (base[0] == '.' || !strcasecmp(base, "thumbnails") || !strcasecmp(base, "VIDEO_TS")
		        || under(path, ignore_roots, n_ignore)))
			return FTW_SKIP_SUBTREE;
		return FTW_CONTINUE;
	}
	if (flag == FTW_DNR) {
		fprintf(stderr, "fuzznet-duplicates: %s: not read\n", path);
		return FTW_CONTINUE;
	}
	if (flag != FTW_F || !S_ISREG(st->st_mode))
		return FTW_CONTINUE;
	if (is_playlist(path)) {
		playlists = grow(playlists, &playlists_cap, n_playlists, sizeof(*playlists));
		playlists[n_playlists++] = strdup(path);
		return FTW_CONTINUE;
	}
	if (!(type = type_of(path, &kind)))
		return FTW_CONTINUE;
	items = grow(items, &items_cap, n_items, sizeof(*items));
	it = &items[n_items++];
	memset(it, 0, sizeof(*it));
	if (!(it->path = strdup(path))) {
		fprintf(stderr, "fuzznet-duplicates: out of memory\n");
		exit(1);
	}
	it->type = type;
	it->kind = kind;
	it->bytes = (uint64_t)st->st_size;
	it->mtime_s = (int64_t)st->st_mtim.tv_sec;
	it->mtime_ns = (int64_t)st->st_mtim.tv_nsec;
	it->kept_root = under(path, keep_roots, n_keep);
	it->root = walking;
	return FTW_CONTINUE;
}

/* ---- one file, in a child of its own ---------------------------------------- */

struct hearing {
	fzn_media_print_t *raw;
	uint64_t frames;
};

static int heard(void *ctx, const float *stereo, size_t frames)
{
	struct hearing *h = ctx;

	h->frames += frames;
	if (h->raw && !fzn_media_print_add(h->raw, stereo, frames)) {
		fzn_media_print_free(h->raw);
		h->raw = NULL;
	}
	return 1;
}

static uint64_t number(const char *s)
{
	uint64_t v = 0;

	while (*s >= '0' && *s <= '9')
		v = v * 10u + (uint64_t)(*s++ - '0');
	return v;
}

static uint64_t text_hash(const char *s)
{
	uint64_t h = 1469598103934665603ull;

	while (*s)
		h = (h ^ (uint8_t)*s++) * 1099511628211ull;
	return h;
}

static void tags_of(const char *path, found_t *f, int *orientation)
{
	static uint8_t head[FZN_MEDIA_TAGS_HEAD];
	fzn_media_tags_t tags;
	const fzn_media_tag_t *t;
	ssize_t got;
	size_t i;
	int fd = open(path, O_RDONLY | O_CLOEXEC);

	*orientation = 1;
	if (fd < 0)
		return;
	got = read(fd, head, sizeof(head));
	(void)close(fd);
	if (got <= 0)
		return;
	/* A PICTURE'S SIDES WHERE THE TAGS SAY NONE: a PNG's IHDR, a GIF's
	 * screen, a BMP's header -- so an icon is known for one. */
	if (got >= 24 && !memcmp(head, "\x89PNG\r\n\x1a\n", 8u)) {
		f->width = (uint32_t)head[16] << 24 | (uint32_t)head[17] << 16 | (uint32_t)head[18] << 8 | head[19];
		f->height = (uint32_t)head[20] << 24 | (uint32_t)head[21] << 16 | (uint32_t)head[22] << 8 | head[23];
	} else if (got >= 10 && !memcmp(head, "GIF8", 4u)) {
		f->width = (uint32_t)head[6] | (uint32_t)head[7] << 8;
		f->height = (uint32_t)head[8] | (uint32_t)head[9] << 8;
	} else if (got >= 26 && head[0] == 'B' && head[1] == 'M') {
		const int32_t h = (int32_t)((uint32_t)head[22] | (uint32_t)head[23] << 8 | (uint32_t)head[24] << 16
		                            | (uint32_t)head[25] << 24);

		f->width = (uint32_t)head[18] | (uint32_t)head[19] << 8 | (uint32_t)head[20] << 16 | (uint32_t)head[21] << 24;
		f->height = h < 0 ? (uint32_t)-(int64_t)h : (uint32_t)h;
	}
	memset(&tags, 0, sizeof(tags));
	(void)fzn_media_tags_read(head, (size_t)got, &tags);
	for (i = 0; i < tags.count; i++) {
		t = &tags.tags[i];
		if (!strcmp(t->name, "duration"))
			f->duration_ms = number(t->value);
		else if (!strcmp(t->name, "width"))
			f->width = (uint32_t)number(t->value);
		else if (!strcmp(t->name, "height"))
			f->height = (uint32_t)number(t->value);
		else if (!strcmp(t->name, "taken"))
			f->taken = text_hash(t->value);
		else if (!strcmp(t->name, "orientation"))
			*orientation = (int)number(t->value);
		else {
			if (!strcmp(t->name, "album"))
				snprintf(f->album, sizeof(f->album), "%s", t->value);
			f->said++;
		}
	}
}

static void print_one(const item_t *it, found_t *f, fzn_media_picture_marks_t *m)
{
	int orientation = 1;

	memset(f, 0, sizeof(*f));
	tags_of(it->path, f, &orientation);
	/* WHAT THE FIRST BYTES DID NOT SAY, from the container (sec 1797): an MP4
	 * with its index at the end said neither its sides nor its length, and a
	 * 240p copy that said both was kept over its 720p twin on the count of
	 * its tags; an MP3 with no length in its header was decoded to its end,
	 * and a long audiobook ran out of --timeout. */
	if (it->kind != FZN_DUPLICATES_PICTURE
	    && (!f->duration_ms || (it->kind == FZN_DUPLICATES_VIDEO && (!f->width || !f->height)))) {
		uint64_t ms = 0;
		uint32_t w = 0, h = 0;

		if (fzn_media_decode_shape(it->path, &ms, &w, &h)) {
			if (!f->duration_ms)
				f->duration_ms = ms;
			if (it->kind == FZN_DUPLICATES_VIDEO && (!f->width || !f->height) && w && h) {
				f->width = w;
				f->height = h;
			}
		}
	}
	if (it->kind == FZN_DUPLICATES_PICTURE) {
		uint32_t grid[FZN_MEDIA_PICTURE_GRID * FZN_MEDIA_PICTURE_GRID];

		if (fzn_media_picture_grid_file(it->path, orientation, grid) == FZN_MEDIA_PICTURE_OK) {
			fzn_media_picture_print_grid(grid, &f->picture);
			fzn_media_picture_even_grid(grid, &f->even);
			f->has_picture = 1;
		}
		if (m && f->has_picture) {
			uint8_t *grey;
			unsigned w, h;

			if (fzn_media_picture_grey_file(it->path, orientation, 2u * FZN_MEDIA_PICTURE_MARKS_SIDE, &grey, &w, &h)
			    == FZN_MEDIA_PICTURE_OK) {
				(void)fzn_media_picture_marks_make(grey, w, h, w, m);
				free(grey);
			}
		}
	} else if (it->kind == FZN_DUPLICATES_VIDEO) {
		f->has_picture = fzn_media_video_print_file(it->path, f->video, &f->video_n) == FZN_MEDIA_PICTURE_OK
		                 && f->video_n;
	} else {
		static uint32_t raw[4096];
		struct hearing h = { fzn_media_print_open(1), 0 };
		uint32_t window[FZN_MEDIA_SOUND_PRINT_N];
		size_t n;
		double seconds;

		/* THE PRINT TAKES ITS FIRST FZN_MEDIA_PRINT_SECONDS; a length the
		 * tags say saves decoding the rest. */
		if (h.raw && fzn_media_decode(it->path, f->duration_ms ? (double)FZN_MEDIA_PRINT_SECONDS : 0.0, heard,
		                              &h, NULL) == FZN_MEDIA_DECODE_OK) {
			seconds = f->duration_ms ? (double)f->duration_ms / 1000.0
			                         : (double)h.frames / (double)FZN_MEDIA_ANALYSIS_RATE;
			if (!f->duration_ms)
				f->duration_ms = (uint64_t)(seconds * 1000.0);
			n = h.raw ? fzn_media_print_finish(h.raw, (uint8_t *)raw, sizeof(raw)) / 4u : 0u;
			h.raw = NULL;
			if (n && fzn_media_sound_print_window(raw, n, seconds, window)) {
				memcpy(f->sound, window, sizeof(window));
				f->has_sound = 1;
			}
		}
		fzn_media_print_free(h.raw);
	}
	f->ok = 1;
}

/* ---- the children, --jobs at a time ------------------------------------------ */

struct running {
	pid_t pid;
	int fd;
	size_t at;
	time_t since;
	found_t f;
	size_t got;
	fzn_media_picture_marks_t *marks; /* after `f`, for a picture with --parts */
};

static int sent(int fd, const void *what, size_t left)
{
	const char *at = what;

	while (left) {
		const ssize_t w = write(fd, at, left);

		if (w <= 0)
			return 0;
		at += w;
		left -= (size_t)w;
	}
	return 1;
}

static pid_t start(size_t at, int *fd, unsigned timeout)
{
	int p[2];
	pid_t pid;

	if (pipe2(p, O_CLOEXEC) < 0)
		return -1;
	if ((pid = fork()) < 0) {
		(void)close(p[0]);
		(void)close(p[1]);
		return -1;
	}
	if (!pid) {
		struct rlimit cpu = { timeout, timeout + 5u }, mem = { FZN_DUPLICATES_IN_MEMORY, FZN_DUPLICATES_IN_MEMORY },
		              core = { 0, 0 };
		static fzn_media_picture_marks_t m;
		const int and_marks = parts && items[at].kind == FZN_DUPLICATES_PICTURE;
		found_t f;

		(void)close(p[0]);
		(void)setrlimit(RLIMIT_CPU, &cpu);
		(void)setrlimit(RLIMIT_AS, &mem);
		(void)setrlimit(RLIMIT_CORE, &core);
		print_one(&items[at], &f, and_marks ? &m : NULL);
		_exit(sent(p[1], &f, sizeof(f)) && (!and_marks || sent(p[1], &m, sizeof(m))) ? 0 : 1);
	}
	(void)close(p[1]);
	*fd = p[0];
	return pid;
}

/* WHAT WAS FOUND OF FILE `at`, by its child or from the cache, into the
 * finder's row; kept whole in `found[at]` for the cache. */
static void take(size_t at, const found_t *f, fzn_duplicates_file_t *files, found_t *found)
{
	fzn_duplicates_file_t *d = &files[at];

	d->duration_ms = f->duration_ms;
	d->width = f->width;
	d->height = f->height;
	d->taken = f->taken;
	d->said = f->said;
	d->has_sound = f->has_sound;
	memcpy(d->sound, f->sound, sizeof(d->sound));
	if (items[at].kind == FZN_DUPLICATES_PICTURE) {
		d->has_picture = f->has_picture;
		d->picture = f->picture;
		d->has_even = f->has_picture;
		d->even = f->even;
	} else if (items[at].kind == FZN_DUPLICATES_VIDEO && f->has_picture) {
		d->video_n = f->video_n < FZN_MEDIA_VIDEO_PRINTS ? f->video_n : FZN_MEDIA_VIDEO_PRINTS;
		memcpy(d->video, f->video, sizeof(d->video));
	}
	found[at] = *f;
	found[at].album[ALBUM_MAX] = '\0';
	items[at].read = 1;
}

static void finish(struct running *r, fzn_duplicates_file_t *files, found_t *found, int killed)
{
	int status = 0;

	(void)close(r->fd);
	(void)waitpid(r->pid, &status, 0);
	if (killed || r->got < sizeof(r->f) || !r->f.ok) {
		fprintf(stderr, "fuzznet-duplicates: %s: %s\n", items[r->at].path,
		        killed ? "took too long, passed over" : "would not read, passed over");
		free(r->marks);
		r->marks = NULL;
		r->pid = 0;
		return;
	}
	take(r->at, &r->f, files, found);
	if (r->marks && r->got == sizeof(r->f) + sizeof(*r->marks) && r->marks->count)
		marks[r->at] = r->marks;
	else
		free(r->marks);
	r->marks = NULL;
	r->pid = 0;
}

static void print_all(fzn_duplicates_file_t *files, found_t *found, unsigned jobs, unsigned timeout)
{
	struct running *run = calloc(jobs, sizeof(*run));
	struct pollfd *pfd = calloc(jobs, sizeof(*pfd));
	size_t next = 0, done = 0, i;
	unsigned live = 0;

	if (!run || !pfd) {
		fprintf(stderr, "fuzznet-duplicates: out of memory\n");
		exit(1);
	}
	while (done < n_items) {
		/* READ FROM THE CACHE ALREADY: nothing to start. */
		while (next < n_items && items[next].read) {
			next++;
			done++;
		}
		for (i = 0; i < jobs && next < n_items; i++)
			if (!run[i].pid && !items[next].read) {
				int fd;
				pid_t pid = start(next, &fd, timeout);

				if (pid < 0) {
					fprintf(stderr, "fuzznet-duplicates: no child for %s\n", items[next].path);
					next++;
					done++;
					continue;
				}
				memset(&run[i], 0, sizeof(run[i]));
				run[i].pid = pid;
				run[i].fd = fd;
				run[i].at = next++;
				run[i].since = time(NULL);
				if (parts && items[run[i].at].kind == FZN_DUPLICATES_PICTURE
				    && !(run[i].marks = malloc(sizeof(*run[i].marks)))) {
					fprintf(stderr, "fuzznet-duplicates: out of memory\n");
					exit(1);
				}
				live++;
			}
		for (i = 0; i < jobs; i++) {
			pfd[i].fd = run[i].pid ? run[i].fd : -1;
			pfd[i].events = POLLIN;
			pfd[i].revents = 0;
		}
		(void)poll(pfd, jobs, 1000);
		for (i = 0; i < jobs; i++) {
			struct running *r = &run[i];

			if (!r->pid)
				continue;
			if (pfd[i].revents & (POLLIN | POLLHUP | POLLERR)) {
				const size_t all = sizeof(r->f) + (r->marks ? sizeof(*r->marks) : 0u);
				const int first = r->got < sizeof(r->f);
				const ssize_t got = read(r->fd, first ? (char *)&r->f + r->got : (char *)r->marks + (r->got - sizeof(r->f)),
				                         first ? sizeof(r->f) - r->got : all - r->got);

				if (got > 0)
					r->got += (size_t)got;
				if (got <= 0 || r->got == all) {
					finish(r, files, found, 0);
					live--;
					if (++done % 200u == 0u)
						fprintf(stderr, "fuzznet-duplicates: %zu of %zu read\n", done, n_items);
				}
			} else if (time(NULL) - r->since > (time_t)timeout * 2) {
				/* WALL TIME TOO: a file on a stalled share uses no CPU. */
				(void)kill(r->pid, SIGKILL);
				finish(r, files, found, 1);
				live--;
				done++;
			}
		}
	}
	(void)live;
	free(run);
	free(pfd);
}

/* ---- the prints kept between runs ------------------------------------------------
 *
 * A FILE'S PRINTS ARE KEPT, by its path, size and modification time, in
 * --cache (default $XDG_CACHE_HOME/fuzznet-duplicates/prints, else
 * ~/.cache/...), so a --keep-root over a NAS's whole music is read once,
 * not every run. A changed file is read again; a cache of another layout
 * than this build's, or not whole, is read as none. Written anew at the
 * end, through a file beside it renamed over it, keeping what it held of
 * files this run did not see. */
#define CACHE_MAGIC "FZNDUPC2"

static size_t dir_len(const char *path);

struct cached {
	const char *path;
	uint32_t path_len;
	uint64_t bytes;
	int64_t mtime_s, mtime_ns;
	const found_t *found;
};
static uint8_t *cache_bytes;
static struct cached *cache;
static size_t n_cache;

static int cached_order(const void *a, const void *b)
{
	const struct cached *x = a, *y = b;
	const uint32_t n = x->path_len < y->path_len ? x->path_len : y->path_len;
	const int d = memcmp(x->path, y->path, n);

	return d ? d : x->path_len < y->path_len ? -1 : x->path_len > y->path_len;
}

static void cache_load(const char *path)
{
	FILE *f = fopen(path, "rb");
	long len;
	size_t at, cap = 0;
	uint32_t record;

	if (!f)
		return;
	if (fseek(f, 0, SEEK_END) || (len = ftell(f)) < 12 || fseek(f, 0, SEEK_SET)
	    || !(cache_bytes = malloc((size_t)len)) || fread(cache_bytes, 1, (size_t)len, f) != (size_t)len) {
		(void)fclose(f);
		return;
	}
	(void)fclose(f);
	memcpy(&record, cache_bytes + 8, 4u);
	if (memcmp(cache_bytes, CACHE_MAGIC, 8u) || record != (uint32_t)sizeof(found_t))
		return;
	for (at = 12; at + 4u <= (size_t)len;) {
		struct cached c;

		memcpy(&c.path_len, cache_bytes + at, 4u);
		if (!c.path_len || c.path_len > PATH_MAX || (size_t)len - at - 4u < c.path_len + 24u + sizeof(found_t))
			break;
		c.path = (const char *)cache_bytes + at + 4u;
		memcpy(&c.bytes, cache_bytes + at + 4u + c.path_len, 8u);
		memcpy(&c.mtime_s, cache_bytes + at + 12u + c.path_len, 8u);
		memcpy(&c.mtime_ns, cache_bytes + at + 20u + c.path_len, 8u);
		c.found = (const found_t *)(const void *)(cache_bytes + at + 28u + c.path_len);
		cache = grow(cache, &cap, n_cache, sizeof(*cache));
		cache[n_cache++] = c;
		at += 28u + c.path_len + sizeof(found_t);
	}
	if (n_cache)
		qsort(cache, n_cache, sizeof(*cache), cached_order);
}

static const struct cached *cache_find(const char *path)
{
	struct cached key;

	if (!n_cache)
		return NULL;
	key.path = path;
	key.path_len = (uint32_t)strlen(path);
	return bsearch(&key, cache, n_cache, sizeof(*cache), cached_order);
}

/* EACH FILE THE CACHE HOLDS AS IT IS NOW, taken from it: 1 when any was. */
static size_t cache_take(fzn_duplicates_file_t *files, found_t *found)
{
	size_t i, n = 0;

	for (i = 0; i < n_items; i++) {
		const struct cached *c = cache_find(items[i].path);
		found_t f;

		if (!c || c->bytes != items[i].bytes || c->mtime_s != items[i].mtime_s || c->mtime_ns != items[i].mtime_ns)
			continue;
		memcpy(&f, c->found, sizeof(f)); /* the buffer's own alignment is a byte's */
		if (!f.ok)
			continue;
		/* THE CACHE HAS NO CORNERS, 43 KB a picture. */
		if (parts && items[i].kind == FZN_DUPLICATES_PICTURE)
			continue;
		/* READ AGAIN WHERE ITS SHAPE WAS NOT KNOWN: a cache from before the
		 * container was asked (sec 1797). */
		if (items[i].kind != FZN_DUPLICATES_PICTURE
		    && (!f.duration_ms || (items[i].kind == FZN_DUPLICATES_VIDEO && (!f.width || !f.height))))
			continue;
		take(i, &f, files, found);
		n++;
	}
	return n;
}

static int put(FILE *f, const char *path, uint64_t bytes, int64_t s, int64_t ns, const found_t *found)
{
	const uint32_t n = (uint32_t)strlen(path);

	return fwrite(&n, 4u, 1u, f) == 1u && fwrite(path, 1u, n, f) == n && fwrite(&bytes, 8u, 1u, f) == 1u
	       && fwrite(&s, 8u, 1u, f) == 1u && fwrite(&ns, 8u, 1u, f) == 1u && fwrite(found, sizeof(*found), 1u, f) == 1u;
}

/* THIS RUN'S PATHS, sorted, so what the cache held of files it did not see
 * is told apart in a search each rather than a pass over every file. */
static char **now_sorted;

static int str_order(const void *a, const void *b)
{
	return strcmp(*(char *const *)a, *(char *const *)b);
}

static int seen_now(const char *path, uint32_t len)
{
	char p[PATH_MAX + 1], *key = p;

	if (!n_items || len > PATH_MAX)
		return 0;
	memcpy(p, path, len);
	p[len] = '\0';
	return bsearch(&key, now_sorted, n_items, sizeof(*now_sorted), str_order) != NULL;
}

static void cache_save(const char *path, const found_t *found)
{
	char tmp[PATH_MAX + 16], dir[PATH_MAX];
	const uint32_t record = (uint32_t)sizeof(found_t);
	size_t i, len = dir_len(path);
	FILE *f;
	int ok;

	if (len >= sizeof(dir) || strlen(path) + 16u > sizeof(tmp))
		return;
	memcpy(dir, path, len);
	dir[len] = '\0';
	/* ITS FOLDER MADE, as `mkdir -p` does, private to this user. */
	for (i = 1; i <= len; i++)
		if (dir[i] == '/' || dir[i] == '\0') {
			const char c = dir[i];

			dir[i] = '\0';
			(void)mkdir(dir, 0700);
			dir[i] = c;
		}
	snprintf(tmp, sizeof(tmp), "%s.%ld", path, (long)getpid());
	if (!(f = fopen(tmp, "wb")))
		return;
	/* ITS USER'S ALONE: it names every file looked at. */
	(void)fchmod(fileno(f), 0600);
	if (n_items && (now_sorted = malloc(n_items * sizeof(*now_sorted))) != NULL) {
		for (i = 0; i < n_items; i++)
			now_sorted[i] = items[i].path;
		qsort(now_sorted, n_items, sizeof(*now_sorted), str_order);
	}
	ok = (now_sorted || !n_items) && fwrite(CACHE_MAGIC, 8u, 1u, f) == 1u && fwrite(&record, 4u, 1u, f) == 1u;
	for (i = 0; ok && i < n_cache; i++) {
		found_t old;
		char p[PATH_MAX + 1];

		if (seen_now(cache[i].path, cache[i].path_len))
			continue;
		memcpy(&old, cache[i].found, sizeof(old));
		memcpy(p, cache[i].path, cache[i].path_len);
		p[cache[i].path_len] = '\0';
		ok = put(f, p, cache[i].bytes, cache[i].mtime_s, cache[i].mtime_ns, &old);
	}
	for (i = 0; ok && i < n_items; i++)
		if (items[i].read)
			ok = put(f, items[i].path, items[i].bytes, items[i].mtime_s, items[i].mtime_ns, &found[i]);
	ok = fclose(f) == 0 && ok;
	if (!ok || rename(tmp, path) != 0) {
		fprintf(stderr, "fuzznet-duplicates: %s: the cache was not written\n", path);
		(void)unlink(tmp);
	}
}

/* ---- what may not go ------------------------------------------------------------ */

static int name_has_part(const char *path)
{
	const char *b = strrchr(path, '/');
	char low[NAME_MAX + 1];
	size_t i;

	b = b ? b + 1 : path;
	for (i = 0; b[i] && i < NAME_MAX; i++)
		low[i] = (char)((b[i] >= 'A' && b[i] <= 'Z') ? b[i] + 32 : b[i]);
	low[i] = '\0';
	for (i = 0; low[i]; i++) {
		/* SxxEyy */
		if (low[i] == 's' && low[i + 1] >= '0' && low[i + 1] <= '9') {
			size_t k = i + 1;

			while (low[k] >= '0' && low[k] <= '9')
				k++;
			if (low[k] == 'e' && low[k + 1] >= '0' && low[k + 1] <= '9')
				return 1;
		}
		/* cd1, part 2, disc3 */
		if (!strncmp(low + i, "cd", 2) || !strncmp(low + i, "part", 4) || !strncmp(low + i, "disc", 4)) {
			size_t k = i + (low[i] == 'c' ? 2u : 4u);

			while (low[k] == ' ' || low[k] == '_' || low[k] == '-' || low[k] == '.')
				k++;
			if (low[k] >= '0' && low[k] <= '9' && (i == 0 || low[i - 1] < 'a' || low[i - 1] > 'z'))
				return 1;
		}
	}
	return 0;
}

static int is_cover(const char *path)
{
	static const char *const cover[] = { "cover", "folder", "front", "albumart", "albumartsmall" };
	const char *b = strrchr(path, '/'), *dot;
	size_t i, len;

	b = b ? b + 1 : path;
	dot = strrchr(b, '.');
	len = dot ? (size_t)(dot - b) : strlen(b);
	for (i = 0; i < sizeof(cover) / sizeof(cover[0]); i++)
		if (strlen(cover[i]) == len && !strncasecmp(b, cover[i], len))
			return 1;
	return 0;
}

static size_t dir_len(const char *path)
{
	const char *slash = strrchr(path, '/');

	return slash ? (size_t)(slash - path) : 0u;
}

/* A .cue BESIDE A TUNE of the folder holding `items[i]`, by the tune's own
 * name, as an album's single FLAC and its cue share one: the folder's files
 * stand together, the items being in path order. */
static int folder_has_cue(size_t first, size_t end)
{
	char cue[PATH_MAX];
	struct stat st;
	size_t i;

	for (i = first; i < end; i++) {
		const char *p = items[i].path, *dot = strrchr(p, '.');

		if (!dot || (size_t)(dot - p) + 5u >= sizeof(cue))
			continue;
		memcpy(cue, p, (size_t)(dot - p));
		memcpy(cue + (dot - p), ".cue", 5u);
		if (stat(cue, &st) == 0)
			return 1;
	}
	return 0;
}

static int same_folder(size_t a, size_t b)
{
	const size_t len = dir_len(items[a].path);

	return dir_len(items[b].path) == len && !strncmp(items[a].path, items[b].path, len);
}

/* A FOLDER PUT IN ORDER: three tunes or more whose names start with a track's
 * number (`01 `, `2-`, `03.`), or a folder named a collection, compilation,
 * mix tape or best of. */
static int folder_numbered(size_t first, size_t end)
{
	static const char *const words[] = { "collection", "compilation", "mixtape", "mix tape", "best of" };
	char low[PATH_MAX];
	size_t i, k, tunes = 0, len = dir_len(items[first].path);

	for (i = 0; i < len && i + 1u < sizeof(low); i++)
		low[i] = (char)((items[first].path[i] >= 'A' && items[first].path[i] <= 'Z') ? items[first].path[i] + 32
		                                                                             : items[first].path[i]);
	low[i] = '\0';
	{
		const char *leaf = strrchr(low, '/');

		leaf = leaf ? leaf + 1 : low;
		for (k = 0; k < sizeof(words) / sizeof(words[0]); k++)
			if (strstr(leaf, words[k]))
				return 1;
	}
	for (i = first; i < end; i++) {
		const char *b = strrchr(items[i].path, '/');
		size_t d = 0;

		b = b ? b + 1 : items[i].path;
		while (b[d] >= '0' && b[d] <= '9')
			d++;
		if (items[i].kind == FZN_DUPLICATES_TUNE && d >= 1u && d <= 3u
		    && (b[d] == ' ' || b[d] == '-' || b[d] == '.' || b[d] == '_'))
			tunes++;
	}
	return tunes >= 3u;
}

/* A SOFTWARE OR PROJECT TREE'S FOLDER: one holding a build file, source, a
 * repository or a design's files. Its pictures and sounds are its own --
 * a program's screenshots, a board's renders -- however alike two of them
 * look (fuzznet-duplicates' first real run, 2026-12-12: three dialogs of one
 * program, two boards' renders, all proposed). */
static int marks_project(const char *name)
{
	static const char *const marker[] = { "Makefile", "makefile", "GNUmakefile", "configure", "CMakeLists.txt",
		                             "meson.build", "SConstruct", "setup.py", "package.json", "Cargo.toml",
		                             "pom.xml", "build.gradle", ".git", ".svn", ".hg" };
	static const char *const ext[] = { "c",    "h",          "cpp",       "cc",  "hpp", "py",  "pro",
		                           "java", "rs",         "go",        "js",  "ts",  "kicad_pcb",
		                           "kicad_pro", "kicad_sch", "sch",   "brd", "step", "stp",
		                           "sldprt", "sldasm",   "scad",      "fzz", "ino" };
	const char *dot = strrchr(name, '.');
	size_t i;

	for (i = 0; i < sizeof(marker) / sizeof(marker[0]); i++)
		if (!strcmp(name, marker[i]))
			return 1;
	if (dot && dot != name)
		for (i = 0; i < sizeof(ext) / sizeof(ext[0]); i++)
			if (!strcasecmp(dot + 1, ext[i]))
				return 1;
	return 0;
}

/* WHETHER `dir` IS A PROJECT'S, asked once a folder: what was found kept in
 * a list sorted as asked, every file of a folder asking the same. */
struct dir_mark {
	char *dir;
	int project;
};
static struct dir_mark *dir_marks;
static size_t n_dir_marks, dir_marks_cap;

static int dir_is_project(const char *dir)
{
	DIR *d;
	struct dirent *e;
	size_t i;
	int found = 0;

	for (i = n_dir_marks; i > 0; i--)
		if (!strcmp(dir_marks[i - 1u].dir, dir))
			return dir_marks[i - 1u].project;
	if ((d = opendir(dir)) != NULL) {
		while (!found && (e = readdir(d)) != NULL)
			found = marks_project(e->d_name);
		(void)closedir(d);
	}
	dir_marks = grow(dir_marks, &dir_marks_cap, n_dir_marks, sizeof(*dir_marks));
	dir_marks[n_dir_marks].dir = strdup(dir);
	dir_marks[n_dir_marks++].project = found;
	return found;
}

/* ITS FOLDER, OR ANY ABOVE IT up to the root it was found under, a project's. */
static int in_project(const item_t *it)
{
	char dir[PATH_MAX];
	size_t len = dir_len(it->path), root = it->root ? strlen(it->root) : 0u;

	if (len >= sizeof(dir))
		return 0;
	memcpy(dir, it->path, len);
	dir[len] = '\0';
	while (len >= root && len > 0u) {
		if (dir_is_project(dir))
			return 1;
		if (len == root)
			break;
		while (len > 0u && dir[len - 1u] != '/')
			len--;
		if (len > 0u)
			len--;
		dir[len] = '\0';
	}
	return 0;
}

/* SET ASIDE BY ITS FOLDER: attic, old, backup, or a name ending -old, _old,
 * .old or .bak, below the root it was found under. A copy there never trumps
 * one outside, though it may be the one that goes. */
static int in_attic(const item_t *it)
{
	const char *p = it->path + (it->root ? strlen(it->root) : 0u);
	const size_t end = dir_len(it->path) - (size_t)(p - it->path);
	size_t at = 0;

	while (at < end) {
		size_t n;
		const char *c;

		while (at < end && p[at] == '/')
			at++;
		c = p + at;
		for (n = 0; at + n < end && c[n] != '/'; n++)
			;
		at += n;
		if (!n)
			continue;
		if ((n == 5u && !strncasecmp(c, "attic", 5u)) || (n == 3u && !strncasecmp(c, "old", 3u))
		    || (n == 6u && !strncasecmp(c, "backup", 6u)) || (n == 7u && !strncasecmp(c, "backups", 7u))
		    || (n > 4u && (!strncasecmp(c + n - 4u, "-old", 4u) || !strncasecmp(c + n - 4u, "_old", 4u)
		                   || !strncasecmp(c + n - 4u, ".old", 4u) || !strncasecmp(c + n - 4u, ".bak", 4u))))
			return 1;
	}
	return 0;
}

static void mark_members(const found_t *album_of)
{
	size_t first = 0, end, i, k;

	/* A FOLDER AT A TIME: its files stand together in path order. */
	for (first = 0; first < n_items; first = end) {
		int cue = -1, numbered = -1;

		for (end = first + 1u; end < n_items && same_folder(first, end); end++)
			;
		for (i = first; i < end; i++) {
			item_t *it = &items[i];

			it->attic = in_attic(it);
			if (strstr(it->path, "/DCIM/"))
				it->member = "a camera's DCIM folder";
			else if (in_project(it))
				it->member = "a software or project tree's";
			else if (it->kind == FZN_DUPLICATES_PICTURE && is_cover(it->path))
				it->member = "an album's cover";
			else if (it->kind == FZN_DUPLICATES_VIDEO && name_has_part(it->path))
				it->member = "an episode or a part";
			else if (it->kind == FZN_DUPLICATES_TUNE) {
				for (k = first; k < end && !it->member; k++)
					if (k != i && items[k].kind == FZN_DUPLICATES_TUNE && album_of[i].album[0]
					    && !strcmp(album_of[k].album, album_of[i].album))
						it->member = "a tune of an album";
				if (!it->member) {
					if (cue < 0)
						cue = folder_has_cue(first, end);
					if (cue)
						it->member = "a tune of an album with a cue sheet";
				}
				/* A FOLDER SOMEBODY PUT IN ORDER (sec 1797): its tunes numbered
				 * as tracks, or the folder called a collection -- a person's
				 * own compilation, its tunes each from another album, was split
				 * for the albums' copies beside it. */
				if (!it->member) {
					if (numbered < 0)
						numbered = folder_numbered(first, end);
					if (numbered)
						it->member = "a tune of a folder put in order";
				}
			}
		}
	}
}

/* EVERY PATH A PLAYLIST NAMES, made whole as the playlist's folder reads it. */
static void read_playlists(void)
{
	size_t i;

	for (i = 0; i < n_playlists; i++) {
		FILE *f = fopen(playlists[i], "r");
		char line[PATH_MAX + 64], whole[PATH_MAX * 2], real[PATH_MAX];
		const size_t len = dir_len(playlists[i]);

		if (!f)
			continue;
		while (fgets(line, sizeof(line), f)) {
			char *p = line, *end;

			line[strcspn(line, "\r\n")] = '\0';
			if (!strncasecmp(p, "file", 4) && (end = strchr(p, '=')))
				p = end + 1; /* .pls: FileN=path */
			if (!*p || *p == '#' || !strncasecmp(p, "http", 4))
				continue;
			if (*p == '/')
				snprintf(whole, sizeof(whole), "%s", p);
			else
				snprintf(whole, sizeof(whole), "%.*s/%s", (int)len, playlists[i], p);
			if (!realpath(whole, real))
				continue;
			named = grow(named, &named_cap, n_named, sizeof(*named));
			named[n_named++] = strdup(real);
		}
		(void)fclose(f);
	}
	for (i = 0; i < n_items; i++) {
		char real[PATH_MAX];
		size_t k;

		if (!n_named || !realpath(items[i].path, real))
			continue;
		for (k = 0; k < n_named && !items[i].named; k++)
			items[i].named = named[k] && !strcmp(named[k], real);
	}
}

/* A FILE'S SIDECARS: the folder's other files of its name -- subtitles, a
 * download's description and picture, an .nfo -- said under it to go with it. */
static void sidecars(const char *path)
{
	static const char *const ext[] = { "srt", "ass", "ssa", "sub", "idx", "vtt", "nfo", "description",
		                           "info.json", "jpg", "webp", "png", "txt", "lrc" };
	const char *dot = strrchr(path, '.');
	char side[PATH_MAX];
	struct stat st;
	size_t i, stem;

	if (!dot || (stem = (size_t)(dot - path)) + 16u >= sizeof(side))
		return;
	for (i = 0; i < sizeof(ext) / sizeof(ext[0]); i++) {
		memcpy(side, path, stem);
		snprintf(side + stem, sizeof(side) - stem, ".%s", ext[i]);
		if (strcmp(side, path) && stat(side, &st) == 0 && S_ISREG(st.st_mode))
			printf("with\t%s\n", side);
	}
}

static const char *how_said(unsigned how)
{
	return how == FZN_DUPLICATES_SOUND ? "sound" : how == FZN_DUPLICATES_LOOKS ? "looks" : "recording";
}

/* ---- crops, sec 2300 ----------------------------------------------------------- */

struct cut {
	size_t part, whole;
	fzn_media_picture_place_t place;
};

/* WHAT PICTURES first, first + step, ... are a piece of, or have a piece of,
 * down `fd`: a child's work. Exit 1 where memory ran out. */
static int cuts_of(const fzn_media_picture_parts_t *all, size_t first, size_t step, const fzn_duplicates_file_t *files,
                   const size_t *group, int fd)
{
	size_t i, k;

	for (i = first; i < n_items; i += step) {
		fzn_media_picture_likely_t likely[FZN_MEDIA_PICTURE_LIKELY + 1u];
		const size_t n = marks[i] && files[i].has_picture
		                         ? fzn_media_picture_parts_likely(all, marks[i], 1, likely, FZN_MEDIA_PICTURE_LIKELY + 1u)
		                         : 0u;

		if (n == SIZE_MAX)
			return 1;
		for (k = 0; k < n; k++) {
			const size_t j = likely[k].at;
			struct cut c;
			int which;

			/* A COPY IS SAID ALREADY, and two moments are two pictures. */
			if (j == i || group[j] == group[i] || !files[j].has_picture
			    || (files[i].taken && files[j].taken && files[i].taken != files[j].taken))
				continue;
			memset(&c, 0, sizeof(c));
			if (!(which = fzn_media_picture_cut(marks[i], marks[j], likely[k].orientation, &c.place)))
				continue;
			c.part = which == 1 ? i : j;
			c.whole = which == 1 ? j : i;
			if (!sent(fd, &c, sizeof(c)))
				return 1;
		}
	}
	return 0;
}

static int cut_order(const void *a, const void *b)
{
	const struct cut *x = a, *y = b;

	if (x->part != y->part)
		return x->part < y->part ? -1 : 1;
	if (x->whole != y->whole)
		return x->whole < y->whole ? -1 : 1;
	return x->place.distance < y->place.distance ? -1 : x->place.distance > y->place.distance;
}

/* EVERY CROP, said once: 0 where some could not be looked for. */
static int say_parts(const fzn_duplicates_file_t *files, const size_t *group, unsigned jobs)
{
	fzn_media_picture_parts_t *all = fzn_media_picture_parts_make((const fzn_media_picture_marks_t *const *)marks, n_items);
	struct pollfd *pfd = calloc(jobs, sizeof(*pfd));
	pid_t *pid = calloc(jobs, sizeof(*pid));
	struct {
		struct cut c;
		size_t got;
	} *in = calloc(jobs, sizeof(*in));
	struct cut *cuts = NULL;
	size_t n = 0, cap = 0, i;
	unsigned k, live = 0;
	int ok = all && pfd && pid && in;

	(void)fflush(stdout);
	for (k = 0; ok && k < jobs; k++) {
		int p[2];

		pfd[k].fd = -1;
		pfd[k].events = POLLIN;
		if (pipe2(p, O_CLOEXEC) < 0) {
			ok = 0;
			break;
		}
		if (!(pid[k] = fork())) {
			(void)close(p[0]);
			_exit(cuts_of(all, k, jobs, files, group, p[1]));
		}
		(void)close(p[1]);
		if (pid[k] < 0) {
			(void)close(p[0]);
			ok = 0;
			break;
		}
		pfd[k].fd = p[0];
		live++;
	}
	while (live) {
		(void)poll(pfd, jobs, 1000);
		for (k = 0; k < jobs; k++) {
			ssize_t got;
			int status = 0;

			if (pfd[k].fd < 0 || !(pfd[k].revents & (POLLIN | POLLHUP | POLLERR)))
				continue;
			got = read(pfd[k].fd, (char *)&in[k].c + in[k].got, sizeof(in[k].c) - in[k].got);
			if (got > 0) {
				in[k].got += (size_t)got;
				if (in[k].got == sizeof(in[k].c)) {
					cuts = grow(cuts, &cap, n, sizeof(*cuts));
					cuts[n++] = in[k].c;
					in[k].got = 0;
				}
				continue;
			}
			(void)close(pfd[k].fd);
			pfd[k].fd = -1;
			live--;
			if (waitpid(pid[k], &status, 0) != pid[k] || !WIFEXITED(status) || WEXITSTATUS(status))
				ok = 0;
		}
	}
	if (n)
		qsort(cuts, n, sizeof(*cuts), cut_order);
	for (i = 0; i < n; i++) {
		const fzn_media_picture_place_t *p = &cuts[i].place;

		/* FOUND FROM BOTH ENDS, as most are: said once. */
		if (i && cuts[i].part == cuts[i - 1u].part && cuts[i].whole == cuts[i - 1u].whole)
			continue;
		printf("part\t%s\t%s\t%.0f %.0f %.0f %.0f %d\n", items[cuts[i].part].path, items[cuts[i].whole].path,
		       p->left * 100.0, p->top * 100.0, p->width * 100.0, p->height * 100.0, p->orientation);
	}
	fzn_media_picture_parts_free(all);
	free(pfd);
	free(pid);
	free(in);
	free(cuts);
	return ok;
}

/* TWO SHOTS, NOT TWO COPIES (sec 1797): a camera's date differs between
 * them -- a copy, edited or made smaller, keeps the date it was taken on --
 * or they are neighbours in one folder's numbered set, their names the same
 * but for the number (`shoot-0305.jpg`, `shoot-0307.jpg`). A photo set's
 * neighbours look alike because a shoot does: 340 of the 423 removals of
 * ~/claude's first real run were such. */
static int name_skeleton(const char *path, char *out, size_t cap, int *digits)
{
	const char *b = strrchr(path, '/');
	size_t n = 0;

	b = b ? b + 1 : path;
	*digits = 0;
	for (; *b && n + 1u < cap; b++) {
		if (*b >= '0' && *b <= '9') {
			*digits = 1;
			if (n && out[n - 1u] == '#')
				continue;
			out[n++] = '#';
		} else
			out[n++] = *b;
	}
	out[n] = '\0';
	return !*b;
}

static int other_shot(size_t a, size_t b, const fzn_duplicates_file_t *fa, const fzn_duplicates_file_t *fb)
{
	char x[NAME_MAX + 1], y[NAME_MAX + 1];
	int dx = 0, dy = 0;

	if (fa->taken && fb->taken && fa->taken != fb->taken)
		return 1;
	return same_folder(a, b) && name_skeleton(items[a].path, x, sizeof(x), &dx)
	       && name_skeleton(items[b].path, y, sizeof(y), &dy) && dx && dy && !strcmp(x, y)
	       && strcmp(strrchr(items[a].path, '/') ? strrchr(items[a].path, '/') : items[a].path,
	                 strrchr(items[b].path, '/') ? strrchr(items[b].path, '/') : items[b].path);
}

/* WHETHER `k` HAS A NEIGHBOUR of its numbered set in group `head`: a shoot's
 * pictures stay together whichever copy elsewhere keeps the group. */
static int set_neighbour_in(size_t k, size_t head, const size_t *group, const fzn_duplicates_file_t *files)
{
	size_t j;

	for (j = 0; j < n_items; j++)
		if (j != k && group[j] == head && items[j].kind == FZN_DUPLICATES_PICTURE
		    && other_shot(k, j, &files[k], &files[j]))
			return 1;
	return 0;
}

/* WHY A PICTURE ITS GROUP JOINED IS NOT SHOWN TO BE A COPY, or NULL
 * (fzn_duplicates_sure). Two of one size with no camera's date --
 * screenshots, renders, a program's pictures -- are mostly flat colour, and
 * two different ones land within sec 1704's 15 bits: a dialog with another
 * label. */
static const char *unproven(const fzn_duplicates_file_t *f, const fzn_duplicates_file_t *kept)
{
	if (!f->has_picture || !kept->has_picture || fzn_duplicates_sure(f, kept)
	    || (f->taken && kept->taken && f->taken != kept->taken))
		return NULL;
	return fzn_media_picture_distance(&f->picture, &kept->picture) <= FZN_DUPLICATES_PICTURE_NEAR
	               ? "alike, not shown to be a copy: one size, no camera date"
	               : "alike, turned or mirrored, or by way of another copy";
}

static int usage(void)
{
	fprintf(stderr, "usage: fuzznet-duplicates [--keep-root DIR]... [--ignore-root DIR]... [--trump WORDS]\n"
	                "                          [--jobs N] [--timeout SECONDS] [--cache FILE | --no-cache]\n"
	                "                          [--parts] DIR...\n"
	                "  lists duplicate pictures, tunes and videos under DIR and the --keep-roots,\n"
	                "  which copy trumps each group, and which could go; it removes nothing.\n"
	                "  --parts: say also which pictures are a piece cut out of another.\n"
	                "  --trump: words of \"" FZN_DUPLICATES_TRUMP_DEFAULT " larger smaller\",\n"
	                "  default \"" FZN_DUPLICATES_TRUMP_DEFAULT "\".\n");
	return 2;
}

static char *whole_dir(const char *arg)
{
	char real[PATH_MAX];
	struct stat st;

	if (!realpath(arg, real) || stat(real, &st) || !S_ISDIR(st.st_mode)) {
		fprintf(stderr, "fuzznet-duplicates: %s: not a directory\n", arg);
		return NULL;
	}
	return strdup(real);
}

/* BY FOLDER, THEN NAME, so a folder's own files stand together: by path
 * alone, `a/sub/z` falls between `a/s` and `a/t`. */
static int path_order(const void *a, const void *b)
{
	const char *x = ((const item_t *)a)->path, *y = ((const item_t *)b)->path;
	const size_t xl = dir_len(x), yl = dir_len(y);
	int d = strncmp(x, y, xl < yl ? xl : yl);

	if (!d && xl != yl)
		d = xl < yl ? -1 : 1;
	return d ? d : strcmp(x + xl, y + yl);
}

int main(int argc, char **argv)
{
	fzn_duplicates_trump_t order[FZN_DUPLICATES_TRUMP_MAX];
	size_t order_n = fzn_duplicates_trump_read(FZN_DUPLICATES_TRUMP_DEFAULT, strlen(FZN_DUPLICATES_TRUMP_DEFAULT),
	                                           order);
	char **scan = NULL;
	size_t n_scan = 0, scan_cap = 0, keep_cap = 0, ignore_cap = 0, i, k, *group, groups = 0, removable = 0;
	size_t *keep_of = NULL, folders = 0;
	uint64_t folder_bytes = 0;
	unsigned jobs = 4u, timeout = 120u, *how;
	uint64_t bytes = 0;
	fzn_duplicates_file_t *files;
	found_t *album_of;
	int read_any = 0, no_cache = 0;
	const char *cache_path = NULL;
	char cache_default[PATH_MAX];

	for (i = 1; i < (size_t)argc; i++) {
		const char *a = argv[i];
		const char *v = i + 1u < (size_t)argc ? argv[i + 1u] : NULL;
		char *dir;

		if (!strcmp(a, "--help") || !strcmp(a, "-h")) {
			(void)usage();
			return 0;
		}
		if (!strcmp(a, "--keep-root") || !strcmp(a, "--ignore-root")) {
			if (!v || !(dir = whole_dir(v)))
				return usage();
			if (a[2] == 'k') {
				keep_roots = grow(keep_roots, &keep_cap, n_keep, sizeof(*keep_roots));
				keep_roots[n_keep++] = dir;
			} else {
				ignore_roots = grow(ignore_roots, &ignore_cap, n_ignore, sizeof(*ignore_roots));
				ignore_roots[n_ignore++] = dir;
			}
			i++;
		} else if (!strcmp(a, "--cache")) {
			if (!v || !*v)
				return usage();
			cache_path = v;
			i++;
		} else if (!strcmp(a, "--no-cache")) {
			no_cache = 1;
		} else if (!strcmp(a, "--parts")) {
			parts = 1;
		} else if (!strcmp(a, "--trump")) {
			if (!v || !(order_n = fzn_duplicates_trump_read(v, strlen(v), order)))
				return usage();
			i++;
		} else if (!strcmp(a, "--jobs") || !strcmp(a, "--timeout")) {
			const unsigned long n = v ? strtoul(v, NULL, 10) : 0;

			if (!n || n > 1000u)
				return usage();
			if (a[2] == 'j')
				jobs = (unsigned)n;
			else
				timeout = (unsigned)n;
			i++;
		} else if (a[0] == '-') {
			return usage();
		} else {
			if (!(dir = whole_dir(a)))
				return usage();
			scan = grow(scan, &scan_cap, n_scan, sizeof(*scan));
			scan[n_scan++] = dir;
		}
	}
	if (!n_scan)
		return usage();
	if (!fzn_media_decode_available())
		fprintf(stderr, "fuzznet-duplicates: this build has no FFmpeg, so nothing can be printed\n");
	/* THE TREES, the kept roots among them, each file once however the
	 * roots overlap. */
	for (i = 0; i < n_scan + n_keep; i++) {
		const char *root = i < n_scan ? scan[i] : keep_roots[i - n_scan];

		walking = root;
		if (nftw(root, walked, 64, FTW_PHYS | FTW_ACTIONRETVAL) != 0)
			fprintf(stderr, "fuzznet-duplicates: %s: %s\n", root, strerror(errno));
		else
			read_any = 1;
	}
	if (!read_any)
		return 1;
	if (n_items)
		qsort(items, n_items, sizeof(*items), path_order);
	for (i = 1, k = n_items ? 1u : 0u; i < n_items; i++) {
		if (strcmp(items[i].path, items[k - 1u].path))
			items[k++] = items[i];
		else
			free(items[i].path);
	}
	n_items = k;
	fprintf(stderr, "fuzznet-duplicates: %zu pictures, tunes and videos to read, %u at a time\n", n_items, jobs);
	files = calloc(n_items ? n_items : 1u, sizeof(*files));
	album_of = calloc(n_items ? n_items : 1u, sizeof(*album_of));
	group = calloc(n_items ? n_items : 1u, sizeof(*group));
	how = calloc(n_items ? n_items : 1u, sizeof(*how));
	keep_of = calloc(n_items ? n_items : 1u, sizeof(*keep_of));
	if (parts)
		marks = calloc(n_items ? n_items : 1u, sizeof(*marks));
	if (!files || !album_of || !group || !how || !keep_of || (parts && !marks)) {
		fprintf(stderr, "fuzznet-duplicates: out of memory\n");
		return 1;
	}
	for (i = 0; i < n_items; i++) {
		/* THE ROOT, the finder's last word between equals: the path's place,
		 * so a run orders a group the same way every time. */
		uint64_t place = i;

		for (k = 0; k < 8u; k++)
			files[i].root[31u - k] = (uint8_t)(place >> (8u * k));
		files[i].kind = items[i].kind;
		files[i].lossless = fzn_duplicates_lossless(items[i].type, strlen(items[i].type));
		files[i].format = fzn_duplicates_format(items[i].type, strlen(items[i].type));
		files[i].bytes = items[i].bytes;
	}
	if (!no_cache && !cache_path) {
		const char *xdg = getenv("XDG_CACHE_HOME"), *home = getenv("HOME");

		if (xdg && *xdg == '/')
			snprintf(cache_default, sizeof(cache_default), "%s/fuzznet-duplicates/prints", xdg);
		else if (home && *home == '/')
			snprintf(cache_default, sizeof(cache_default), "%s/.cache/fuzznet-duplicates/prints", home);
		else
			no_cache = 1;
		cache_path = cache_default;
	}
	if (!no_cache) {
		cache_load(cache_path);
		fprintf(stderr, "fuzznet-duplicates: %zu of them as the cache %s holds them\n",
		        cache_take(files, album_of), cache_path);
	}
	print_all(files, album_of, jobs, timeout);
	if (!no_cache)
		cache_save(cache_path, album_of);
	/* A PICTURE TOO SMALL TO BE ANYBODY'S PHOTOGRAPH is not compared. */
	for (i = 0; i < n_items; i++)
		if (files[i].kind == FZN_DUPLICATES_PICTURE && files[i].width && files[i].height
		    && (uint64_t)files[i].width * files[i].height < FZN_DUPLICATES_IN_SMALLEST)
			files[i].has_picture = 0;
	mark_members(album_of);
	read_playlists();
	if (!fzn_duplicates_find(files, n_items, FZN_DUPLICATES_SOUND | FZN_DUPLICATES_LOOKS, order, order_n, group,
	                         how)) {
		fprintf(stderr, "fuzznet-duplicates: out of memory finding the groups\n");
		return 1;
	}
	for (i = 0; i < n_items; i++) {
		size_t members = 0, keep = i;
		unsigned method = 0;

		if (group[i] != i)
			continue;
		for (k = 0; k < n_items; k++)
			if (group[k] == i && k != i) {
				members++;
				method = method ? method : how[k];
			}
		if (!members)
			continue;
		/* NO COPY SET ASIDE TRUMPS ONE THAT IS NOT: the best outside an attic
		 * keeps the group where there is one. */
		if (items[i].attic)
			for (k = 0; k < n_items; k++)
				if (group[k] == i && !items[k].attic
				    && (keep == i || fzn_duplicates_compare(&files[k], &files[keep], order, order_n) < 0))
					keep = k;
		/* A KEPT ROOT'S COPY KEEPS THE GROUP unless one outside is better by
		 * the trump order -- not merely first by its path (sec 1797). The
		 * tie went to the path: 702 groups of ~/claude's second pass kept a
		 * laptop's copy over its twin in the sorted folders, and so proposed
		 * nothing to remove. */
		if (!items[keep].kept_root) {
			size_t kept = n_items;

			for (k = 0; k < n_items; k++)
				if (group[k] == i && items[k].kept_root
				    && (kept == n_items || fzn_duplicates_compare(&files[k], &files[kept], order, order_n) < 0))
					kept = k;
			if (kept != n_items) {
				fzn_duplicates_file_t a = files[keep], b = files[kept];

				memset(a.root, 0, sizeof(a.root));
				memset(b.root, 0, sizeof(b.root));
				if (fzn_duplicates_compare(&a, &b, order, order_n) >= 0)
					keep = kept;
			}
		}
		for (k = 0; k < n_items; k++)
			if (group[k] == i)
				keep_of[k] = keep + 1u;
		groups++;
		printf("group\t%zu\t%zu\t%s\n", groups, members + 1u, how_said(method));
		printf("keep\t%s\t%s\n", items[keep].path,
		       keep == i                ? "trumps"
		       : items[keep].kept_root  ? "under a kept root, as good as any"
		                                : "trumps outside an attic");
		for (k = 0; k < n_items; k++) {
			if (group[k] != i || k == keep)
				continue;
			if (items[k].kept_root)
				printf("stays\t%s\tunder a kept root%s\n", items[k].path,
				       items[keep].kept_root ? "" : "; the copy that trumps it is outside one");
			else if (items[k].member)
				printf("stays\t%s\tmember: %s\n", items[k].path, items[k].member);
			else if (items[k].named)
				printf("stays\t%s\tnamed by a playlist\n", items[k].path);
			else if (items[k].kind == FZN_DUPLICATES_PICTURE && unproven(&files[k], &files[keep]))
				printf("stays\t%s\t%s\n", items[k].path, unproven(&files[k], &files[keep]));
			else if (items[k].kind == FZN_DUPLICATES_PICTURE && other_shot(k, keep, &files[k], &files[keep]))
				printf("stays\t%s\talike, another shot: %s\n", items[k].path,
				       files[k].taken && files[keep].taken && files[k].taken != files[keep].taken
				               ? "taken at another moment"
				               : "a numbered set's neighbour");
			else if (items[k].kind == FZN_DUPLICATES_PICTURE && set_neighbour_in(k, i, group, files))
				printf("stays\t%s\talike, another shot: a numbered set's neighbour\n", items[k].path);
			else {
				printf("remove\t%s\t%llu\n", items[k].path, (unsigned long long)items[k].bytes);
				items[k].removed = 1;
				sidecars(items[k].path);
				removable++;
				bytes += items[k].bytes;
			}
		}
	}
	/* A WHOLE FOLDER WHOSE EVERY FILE HAS ITS TWIN IN ONE KEPT FOLDER (sec
	 * 1797): a series or an album copied before it was sorted. Its files are
	 * a set's, so each stays on its own line; the folder goes whole or not
	 * at all, and this line says it could. */
	for (i = 0; i < n_items; i = k) {
		size_t twin = n_items, j;
		uint64_t sum = 0;
		int whole = !items[i].kept_root, staying = 0;

		for (k = i + 1u; k < n_items && same_folder(i, k); k++)
			;
		for (j = i; j < k && whole; j++) {
			const size_t kp = keep_of[j] ? keep_of[j] - 1u : n_items;

			if (kp == n_items || kp == j || !items[kp].kept_root || (twin != n_items && !same_folder(twin, kp)))
				whole = 0;
			else {
				twin = kp;
				/* WHAT THE LINES ABOVE DID NOT PROPOSE ALREADY. */
				if (!items[j].removed) {
					sum += items[j].bytes;
					staying = 1;
				}
			}
		}
		if (whole && staying && k - i >= 2u) {
			printf("folder\t%.*s\t%llu\tevery file's twin is in %.*s\n", (int)dir_len(items[i].path), items[i].path,
			       (unsigned long long)sum, (int)dir_len(items[twin].path), items[twin].path);
			folders++;
			folder_bytes += sum;
		}
	}
	if (parts && !say_parts(files, group, jobs))
		fprintf(stderr, "fuzznet-duplicates: not every picture was looked for as a piece of another\n");
	printf("total\t%zu\t%zu\t%llu\t%zu\t%llu\n", groups, removable, (unsigned long long)bytes, folders,
	       (unsigned long long)folder_bytes);
	for (i = 0; i < n_items; i++)
		free(items[i].path);
	free(items);
	for (i = 0; parts && i < n_items; i++)
		free(marks[i]);
	free(marks);
	free(files);
	free(album_of);
	free(group);
	free(how);
	free(keep_of);
	return 0;
}
