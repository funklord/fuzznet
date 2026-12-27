/*
 * san_control -- a program with one fault, for `make livecheck-san` to see
 * reported before it believes a run with no report, sec 2128.
 *
 *     san_control null     hands qsort a null array: UBSan's
 *     san_control past     reads one byte past an allocation: AddressSanitizer's
 *
 * UBSan's reports went to no file under gcc until then, whatever log_path
 * said, so every sanitized daemon it stopped was seen only where its script
 * failed too.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int same(const void *a, const void *b)
{
	(void)a;
	(void)b;
	return 0;
}

int main(int argc, char **argv)
{
	/* BY THE ARGUMENTS, so the compiler cannot see the fault and warn. */
	const size_t n = (size_t)argc - 2u;
	/* VOLATILE, so UBSan's own size check does not know the allocation and
	 * speak first. */
	char *volatile at = NULL;
	int said = 0;

	if (argc != 2 || (strcmp(argv[1], "null") != 0 && strcmp(argv[1], "past") != 0)) {
		fprintf(stderr, "usage: san_control null|past\n");
		return 2;
	}
	if (strcmp(argv[1], "null") == 0) {
		qsort(at, n, 1u, same);
	} else {
		at = calloc(strlen(argv[1]), 1u);
		if (at)
			said = at[strlen(argv[1]) + n];
		free(at);
	}
	return said;
}
