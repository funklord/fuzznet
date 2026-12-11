/*
 * placeless_test -- a file sent without where it was taken, as one call
 * (media/placeless.h, project.md sec 1782): a photograph that says where is
 * copied under its own name into a directory of its own, this user's alone,
 * with only its place written over; freed, both are gone; one that says
 * nothing of where, and one that is not there, are sent as they are; and where
 * no copy can be made it is refused with why and nothing is left. In a scratch
 * cache this test makes and removes by name, failing when anything is left.
 */
#define _POSIX_C_SOURCE 200809L

#include "../placeless.h"
#include "../tags.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int checks, failures;

#define CHECK(cond, what)                                                       \
	do {                                                                    \
		checks++;                                                       \
		if (!(cond)) {                                                  \
			failures++;                                             \
			fprintf(stderr, "  FAIL placeless_test.c:%d: %s\n", __LINE__, what); \
		}                                                               \
	} while (0)

static unsigned char *slurp(const char *path, size_t *len)
{
	FILE *f = fopen(path, "rb");
	unsigned char *b = NULL;
	long n;

	if (!f)
		return NULL;
	if (fseek(f, 0, SEEK_END) == 0 && (n = ftell(f)) > 0 && fseek(f, 0, SEEK_SET) == 0 && (b = malloc((size_t)n))
	    && fread(b, 1, (size_t)n, f) != (size_t)n) {
		free(b);
		b = NULL;
	}
	*len = b ? (size_t)n : 0;
	fclose(f);
	return b;
}

int main(void)
{
	char base[256], cache[300], fuzznet[320], copy[PATH_MAX], dir[PATH_MAX];
	const char *why = NULL;
	unsigned char *was, *went;
	size_t was_len = 0, went_len = 0, i, n, changed = 0, outside = 0;
	fzn_media_span_t span[64];
	struct stat st;
	int rc;

	(void)snprintf(base, sizeof(base), "%s/fzn-placeless-XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	if (!mkdtemp(base)) {
		fprintf(stderr, "placeless_test: no scratch directory\n");
		return 1;
	}
	(void)snprintf(cache, sizeof(cache), "%s/cache", base);
	(void)snprintf(fuzznet, sizeof(fuzznet), "%s/fuzznet", cache);
	setenv("XDG_CACHE_HOME", cache, 1);

	/* SAYS WHERE: copied under its own name, the place only written over. */
	rc = fzn_media_placeless_copy("media/test/fixture/photo.jpg", copy, sizeof(copy), &why);
	n = strlen(copy) > 10u ? strlen(copy) : 0u;
	CHECK(rc == 1 && n && !strcmp(copy + n - 10u, "/photo.jpg") && strstr(copy, "/fuzznet/send-"),
	      "a photograph that says where was not copied under its own name");
	(void)snprintf(dir, sizeof(dir), "%s", copy);
	if (strrchr(dir, '/'))
		*strrchr(dir, '/') = '\0';
	CHECK(stat(dir, &st) == 0 && (st.st_mode & 0777) == 0700, "the copy's directory is not this user's alone");
	was = slurp("media/test/fixture/photo.jpg", &was_len);
	went = rc == 1 ? slurp(copy, &went_len) : NULL;
	if (was && went && was_len == went_len) {
		n = fzn_media_place_spans(was, was_len, span, 64u);
		for (i = 0; i < was_len; i++) {
			size_t k;
			int in = 0;

			for (k = 0; k < n && k < 64u; k++)
				in |= i >= span[k].at && i < span[k].at + span[k].len;
			changed += was[i] != went[i];
			outside += was[i] != went[i] && !in;
			outside += in && went[i] != 0u;
		}
	}
	CHECK(was && went && was_len == went_len && changed && !outside,
	      "the copy is not the photograph with only its place written over");
	free(was);
	free(went);
	fzn_media_placeless_free(copy);
	CHECK(stat(copy, &st) != 0 && stat(dir, &st) != 0, "the copy or its directory was left");

	/* SAYS NOTHING OF WHERE, or is not there: as it is. */
	CHECK(fzn_media_placeless_copy("media/test/fixture/plain.jpg", copy, sizeof(copy), &why) == 0 && !copy[0]
	              && fzn_media_placeless_copy("media/test/fixture/no-such.jpg", copy, sizeof(copy), &why) == 0
	              && !copy[0],
	      "a file saying nothing of where, or not there, was copied");
	fzn_media_placeless_free(copy);

	/* NO COPY CAN BE MADE: refused, with why, and nothing left. */
	CHECK(chmod(fuzznet, 0500) == 0, "fixture: the stage made unwritable");
	why = NULL;
	CHECK(fzn_media_placeless_copy("media/test/fixture/photo.jpg", copy, sizeof(copy), &why) == -1 && why && !copy[0],
	      "a photograph that could not be copied was not refused, or not said why");
	(void)chmod(fuzznet, 0700);

	CHECK(rmdir(fuzznet) == 0 && rmdir(cache) == 0 && rmdir(base) == 0, "something was left in the scratch cache");
	if (failures) {
		fprintf(stderr, "media placeless_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("media placeless_test: all %d checks passed\n", checks);
	return 0;
}
