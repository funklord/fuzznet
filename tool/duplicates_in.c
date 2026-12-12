/*
 * fuzznet-duplicates: sec 1704's duplicates found over plain directories, and
 * nothing removed (sec 1788).
 *
 *     fuzznet-duplicates [--keep-root DIR]... [--ignore-root DIR]...
 *                        [--trump WORDS] [--jobs N] [--timeout S] DIR...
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
 *     be matched against. Where a copy outside beats it, the group says so,
 *     and the kept copy stays.
 *   - a member of a set, whose removal would break the set: a tune of an
 *     album (two tunes or more of one folder sharing an album tag, or a folder
 *     with a .cue); an episode or a part (SxxEyy, CD1, part 2, disc 3 in its
 *     name); an album's cover (cover, folder, front, albumart); a phone
 *     camera's DCIM folder.
 *   - a file a playlist in the trees names.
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
 * and a last line `total GROUPS REMOVABLE BYTES`. Exit 0, or 2 on a usage
 * error, 1 when no tree could be read.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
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
	int kept_root, named, read;
	uint64_t bytes;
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
	fzn_media_picture_print_t picture;
	size_t video_n;
	fzn_media_picture_print_t video[FZN_MEDIA_VIDEO_PRINTS];
} found_t;

static item_t *items;
static size_t n_items, items_cap;
static char **keep_roots, **ignore_roots, **playlists;
static size_t n_keep, n_ignore, n_playlists, playlists_cap;
static char **named;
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
	it->kept_root = under(path, keep_roots, n_keep);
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

static void print_one(const item_t *it, found_t *f)
{
	int orientation = 1;

	memset(f, 0, sizeof(*f));
	tags_of(it->path, f, &orientation);
	if (it->kind == FZN_DUPLICATES_PICTURE) {
		f->has_picture = fzn_media_picture_print_file(it->path, orientation, &f->picture) == FZN_MEDIA_PICTURE_OK;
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
};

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
		found_t f;
		const char *at_byte;
		size_t left = sizeof(f);

		(void)close(p[0]);
		(void)setrlimit(RLIMIT_CPU, &cpu);
		(void)setrlimit(RLIMIT_AS, &mem);
		(void)setrlimit(RLIMIT_CORE, &core);
		print_one(&items[at], &f);
		at_byte = (const char *)&f;
		while (left) {
			const ssize_t w = write(p[1], at_byte, left);

			if (w <= 0)
				_exit(1);
			at_byte += w;
			left -= (size_t)w;
		}
		_exit(0);
	}
	(void)close(p[1]);
	*fd = p[0];
	return pid;
}

static void finish(struct running *r, fzn_duplicates_file_t *files, found_t *album_of, int killed)
{
	int status = 0;

	(void)close(r->fd);
	(void)waitpid(r->pid, &status, 0);
	if (killed || r->got != sizeof(r->f) || !r->f.ok) {
		fprintf(stderr, "fuzznet-duplicates: %s: %s\n", items[r->at].path,
		        killed ? "took too long, passed over" : "would not read, passed over");
		r->pid = 0;
		return;
	}
	{
		fzn_duplicates_file_t *d = &files[r->at];
		const found_t *f = &r->f;

		d->duration_ms = f->duration_ms;
		d->width = f->width;
		d->height = f->height;
		d->taken = f->taken;
		d->said = f->said;
		d->has_sound = f->has_sound;
		memcpy(d->sound, f->sound, sizeof(d->sound));
		if (items[r->at].kind == FZN_DUPLICATES_PICTURE) {
			d->has_picture = f->has_picture;
			d->picture = f->picture;
		} else if (items[r->at].kind == FZN_DUPLICATES_VIDEO && f->has_picture) {
			d->video_n = f->video_n;
			memcpy(d->video, f->video, sizeof(d->video));
		}
		memcpy(album_of[r->at].album, f->album, sizeof(f->album));
		items[r->at].read = 1;
	}
	r->pid = 0;
}

static void print_all(fzn_duplicates_file_t *files, found_t *album_of, unsigned jobs, unsigned timeout)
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
		for (i = 0; i < jobs && next < n_items; i++)
			if (!run[i].pid) {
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
				const ssize_t got = read(r->fd, (char *)&r->f + r->got, sizeof(r->f) - r->got);

				if (got > 0)
					r->got += (size_t)got;
				if (got <= 0 || r->got == sizeof(r->f)) {
					finish(r, files, album_of, 0);
					live--;
					if (++done % 200u == 0u)
						fprintf(stderr, "fuzznet-duplicates: %zu of %zu read\n", done, n_items);
				}
			} else if (time(NULL) - r->since > (time_t)timeout * 2) {
				/* WALL TIME TOO: a file on a stalled share uses no CPU. */
				(void)kill(r->pid, SIGKILL);
				finish(r, files, album_of, 1);
				live--;
				done++;
			}
		}
	}
	(void)live;
	free(run);
	free(pfd);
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

static void mark_members(const found_t *album_of)
{
	size_t first = 0, end, i, k;

	/* A FOLDER AT A TIME: its files stand together in path order. */
	for (first = 0; first < n_items; first = end) {
		int cue = -1;

		for (end = first + 1u; end < n_items && same_folder(first, end); end++)
			;
		for (i = first; i < end; i++) {
			item_t *it = &items[i];

			if (strstr(it->path, "/DCIM/"))
				it->member = "a camera's DCIM folder";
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

static int usage(void)
{
	fprintf(stderr, "usage: fuzznet-duplicates [--keep-root DIR]... [--ignore-root DIR]... [--trump WORDS]\n"
	                "                          [--jobs N] [--timeout SECONDS] DIR...\n"
	                "  lists duplicate pictures, tunes and videos under DIR and the --keep-roots,\n"
	                "  which copy trumps each group, and which could go; it removes nothing.\n"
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
	unsigned jobs = 4u, timeout = 120u, *how;
	uint64_t bytes = 0;
	fzn_duplicates_file_t *files;
	found_t *album_of;
	int read_any = 0;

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
	if (!files || !album_of || !group || !how) {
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
		files[i].bytes = items[i].bytes;
	}
	print_all(files, album_of, jobs, timeout);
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
		size_t members = 0;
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
		groups++;
		printf("group\t%zu\t%zu\t%s\n", groups, members + 1u, how_said(method));
		printf("keep\t%s\ttrumps\n", items[i].path);
		for (k = 0; k < n_items; k++) {
			if (group[k] != i || k == i)
				continue;
			if (items[k].kept_root)
				printf("stays\t%s\tunder a kept root%s\n", items[k].path,
				       items[i].kept_root ? "" : "; the copy that trumps it is outside one");
			else if (items[k].member)
				printf("stays\t%s\tmember: %s\n", items[k].path, items[k].member);
			else if (items[k].named)
				printf("stays\t%s\tnamed by a playlist\n", items[k].path);
			else {
				printf("remove\t%s\t%llu\n", items[k].path, (unsigned long long)items[k].bytes);
				sidecars(items[k].path);
				removable++;
				bytes += items[k].bytes;
			}
		}
	}
	printf("total\t%zu\t%zu\t%llu\n", groups, removable, (unsigned long long)bytes);
	for (i = 0; i < n_items; i++)
		free(items[i].path);
	free(items);
	free(files);
	free(album_of);
	free(group);
	free(how);
	return 0;
}
