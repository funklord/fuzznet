/* A file sent without where it was taken: media/placeless.h, sec 1782. */
#define _POSIX_C_SOURCE 200809L

#include "placeless.h"
#include "tags.h"

#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define SPANS 64u

/* WHERE THE WINDOW STAGES: the user's cache, made where it is not yet. */
static int stage_dir(char *out, size_t cap)
{
	const char *cache = getenv("XDG_CACHE_HOME"), *home = getenv("HOME"), *tmp = getenv("TMPDIR");
	char parent[PATH_MAX];
	int n;

	if (cache && cache[0] == '/') {
		n = snprintf(out, cap, "%s/fuzznet", cache);
		(void)snprintf(parent, sizeof(parent), "%s", cache);
	} else if (home && home[0] == '/') {
		n = snprintf(out, cap, "%s/.cache/fuzznet", home);
		(void)snprintf(parent, sizeof(parent), "%s/.cache", home);
	} else {
		return snprintf(out, cap, "%s", tmp && tmp[0] == '/' ? tmp : "/tmp") > 0;
	}
	if (n <= 0 || (size_t)n >= cap)
		return 0;
	(void)mkdir(parent, 0700);
	(void)mkdir(out, 0700);
	return 1;
}

static int written(int fd, const uint8_t *b, size_t len)
{
	size_t at = 0;

	while (at < len) {
		const ssize_t put = write(fd, b + at, len - at < (1u << 20) ? len - at : (1u << 20));

		if (put <= 0)
			return 0;
		at += (size_t)put;
	}
	return 1;
}

static int zeroed(int fd, const fzn_media_span_t *span, size_t n)
{
	static const uint8_t zeroes[4096];
	size_t i, at, k;

	for (i = 0; i < n; i++)
		for (at = 0; at < span[i].len; at += k) {
			k = span[i].len - at < sizeof(zeroes) ? span[i].len - at : sizeof(zeroes);
			if (pwrite(fd, zeroes, k, (off_t)(span[i].at + at)) != (ssize_t)k)
				return 0;
		}
	return 1;
}

int fzn_media_stage_named(const char *path, char *copy, size_t cap)
{
	char dir[PATH_MAX];
	const char *base;
	size_t at;
	int w;

	if (!path || !copy || !cap)
		return 0;
	copy[0] = '\0';
	base = strrchr(path, '/');
	base = base ? base + 1 : path;
	/* A DIRECTORY OF ITS OWN, so the copy keeps the file's name. */
	if (!*base || !strcmp(base, ".") || !strcmp(base, "..") || !stage_dir(dir, sizeof(dir))
	    || (w = snprintf(copy, cap, "%s/send-XXXXXX", dir)) <= 0 || (size_t)w >= cap || !mkdtemp(copy)) {
		copy[0] = '\0';
		return 0;
	}
	at = strlen(copy);
	w = snprintf(copy + at, cap - at, "/%s", base);
	if (w <= 0 || (size_t)w >= cap - at) {
		copy[at] = '\0';
		(void)rmdir(copy);
		copy[0] = '\0';
		return 0;
	}
	return 1;
}

int fzn_media_placeless_copy(const char *path, char *copy, size_t cap, const char **why)
{
	fzn_media_span_t span[SPANS];
	struct stat st;
	uint8_t *b;
	size_t len, n;
	int in, out = -1, ok;

	if (why)
		*why = NULL;
	if (!copy || !cap)
		return -1;
	copy[0] = '\0';
	/* NOT ONE READ HERE, or empty: the node says what is wrong with it. */
	if (!path || (in = open(path, O_RDONLY | O_CLOEXEC)) < 0)
		return 0;
	if (fstat(in, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 12 || (uint64_t)st.st_size > SIZE_MAX) {
		close(in);
		return 0;
	}
	len = (size_t)st.st_size;
	b = mmap(NULL, len, PROT_READ, MAP_PRIVATE, in, 0);
	close(in);
	if (b == MAP_FAILED) {
		if (why)
			*why = "it could not be read for where it was taken";
		return -1;
	}
	n = fzn_media_place_spans(b, len, span, SPANS);
	if (!n) {
		munmap(b, len);
		return 0;
	}
	ok = n <= SPANS && fzn_media_stage_named(path, copy, cap);
	ok = ok && (out = open(copy, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600)) >= 0
	     && fchmod(out, st.st_mode & 0644) == 0 && written(out, b, len) && zeroed(out, span, n);
	if (out >= 0 && close(out) != 0)
		ok = 0;
	munmap(b, len);
	if (!ok) {
		if (copy[0])
			fzn_media_placeless_free(copy);
		copy[0] = '\0';
		if (why)
			*why = n > SPANS ? "it says where it was taken in more places than can be taken out"
			                 : "a copy without where it was taken could not be made";
		return -1;
	}
	return 1;
}

void fzn_media_placeless_free(const char *copy)
{
	char dir[PATH_MAX];
	char *slash;

	if (!copy || !copy[0] || strlen(copy) >= sizeof(dir))
		return;
	(void)unlink(copy);
	strcpy(dir, copy);
	slash = strrchr(dir, '/');
	/* ONLY A DIRECTORY THIS MADE: send-XXXXXX, and empty, else rmdir refuses. */
	if (slash && slash != dir && (*slash = '\0', strrchr(dir, '/')) && !strncmp(strrchr(dir, '/') + 1, "send-", 5))
		(void)rmdir(dir);
}
