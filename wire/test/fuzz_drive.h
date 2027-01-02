/*
 * WHAT A HARNESS OVER RAW BYTES IS DRIVEN BY, sec 2430, one body for two ways
 * to run it.
 *
 * In `make test` and `make fuzz`, `main` below: each case is one of the
 * harness's own whole messages (`fuzz_seed`), most of them bent, from a
 * generator whose seed is fixed, so a case is found again by its number.
 *
 * With clang, `make guided`: built with FZN_LIBFUZZER, libFuzzer calls
 * the same `fuzz_one` with inputs it grows by what code they reach, begun from
 * the seeds the other build writes (`--seeds DIR`). An input it kept is run
 * here by `--one FILE`.
 *
 * A harness gives three things and includes this after them:
 *
 *   fuzz_one(in, len)          one input, judged. Its first byte says which
 *                              reader, by the harness's own list.
 *   fuzz_seed(which, out, cap) whole message `which`: its length, 0 past the
 *                              last.
 *   FUZZ_KINDS, fuzz_kind[]    how many readers, and their names.
 *
 * and calls `fuzz_fail` for a property broken and `fuzz_took` for a message
 * read as one. THE FLOORS are by kind: a run in which a reader took nothing
 * that was bent, or refused nothing, has not tested that reader, and fails.
 */
#ifndef FZN_WIRE_TEST_FUZZ_DRIVE_H
#define FZN_WIRE_TEST_FUZZ_DRIVE_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <signal.h>
#include <sys/mman.h>
#include <unistd.h>

#define FUZZ_IN_MAX 66000u

static void fuzz_fail(const char *what);
static void fuzz_took(void);

#endif

#if defined(FUZZ_KINDS) && !defined(FZN_WIRE_TEST_FUZZ_DRIVE_BODY)
#define FZN_WIRE_TEST_FUZZ_DRIVE_BODY

static int fuzz_took_it;

static void fuzz_took(void)
{
	fuzz_took_it = 1;
}

#ifdef FZN_LIBFUZZER

static void fuzz_fail(const char *what)
{
	fprintf(stderr, "PROPERTY: %s\n", what);
	abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *in, size_t len);

int LLVMFuzzerTestOneInput(const uint8_t *in, size_t len)
{
	if (len) {
		fuzz_one(in, len);
		(void)fuzz_seed;
		(void)fuzz_kind;
	}
	return 0;
}

#else

#define FUZZ_DEFAULT_CASES 20000u
#define FUZZ_MIN_CASES 2000u

static unsigned long fuzz_case;
static int fuzz_failures;
static uint64_t fuzz_state = 0x9e3779b97f4a7c15ull;

static const uint8_t *fuzz_at;
static size_t fuzz_at_len;

static void fuzz_fail(const char *what)
{
	size_t i;

	if (++fuzz_failures > 10)
		return;
	fprintf(stderr, "  FAIL case %lu, %s: %s\n   ", fuzz_case, fuzz_at_len ? fuzz_kind[fuzz_at[0] % FUZZ_KINDS] : "no reader", what);
	for (i = 0; i < fuzz_at_len && i < 64u; i++)
		fprintf(stderr, " %02x", fuzz_at[i]);
	fprintf(stderr, "%s (%zu bytes)\n", i < fuzz_at_len ? " ..." : "", fuzz_at_len);
}

static uint64_t fuzz_next(void)
{
	fuzz_state ^= fuzz_state << 13;
	fuzz_state ^= fuzz_state >> 7;
	fuzz_state ^= fuzz_state << 17;
	return fuzz_state;
}

/* ONE LIE in the `len` bytes at `p`, `cap` of them there: its length now. The
 * first byte, which names the reader, is left alone. */
static size_t fuzz_bend(uint8_t *p, size_t len, size_t cap)
{
	static const uint8_t EDGE[] = { 0u, 1u, 2u, 0x7fu, 0x80u, 0xfeu, 0xffu };
	size_t i, n, a, b;
	uint8_t t;

	if (len < 2u)
		return len;
	a = 1u + (size_t)(fuzz_next() % (len - 1u));
	/* OF A LONG ONE half the lies are near its beginning, where files say their lengths. */
	if (len > 512u && fuzz_next() % 2u)
		a = 1u + a % 256u;
	switch (fuzz_next() % 7u) {
	case 0: /* a bit flipped */
		p[a] ^= (uint8_t)(1u << (fuzz_next() % 8u));
		return len;
	case 1: /* a byte at the edge of what it may say */
		p[a] = EDGE[fuzz_next() % sizeof(EDGE)];
		return len;
	case 2: /* cut short */
		return a;
	case 3: /* grown */
		n = 1u + (size_t)(fuzz_next() % 32u);
		if (len + n > cap)
			n = cap - len;
		for (i = 0; i < n; i++)
			p[len + i] = (uint8_t)fuzz_next();
		return len + n;
	case 4: /* a slice said twice */
		n = 1u + (size_t)(fuzz_next() % 64u);
		if (a + n > len)
			n = len - a;
		if (len + n > cap)
			return len;
		memmove(p + a + n, p + a, len - a);
		return len + n;
	case 5: /* a slice left out */
		n = 1u + (size_t)(fuzz_next() % 16u);
		if (a + n > len)
			n = len - a;
		memmove(p + a, p + a + n, len - a - n);
		return len - n;
	default: /* two bytes swapped */
		b = 1u + (size_t)(fuzz_next() % (len - 1u));
		t = p[a];
		p[a] = p[b];
		p[b] = t;
		return len;
	}
}

/* READ PAST ITS END, which ends the run: said with the case, as no sanitizer is
 * here to say it. */
static void fuzz_past(int sig)
{
	(void)sig;
	fuzz_fail("read or written where nothing is: past the end of the input, or further off");
	_exit(1);
}

/* THE BYTES up against a page that cannot be read, so that one read past them is
 * seen without the sanitizers too: unseen, it would be a wrong answer at the most. */
static void fuzz_run(const uint8_t *in, size_t len)
{
	static uint8_t *room;
	static size_t size;
	uint8_t *at;

	if (!room) {
		const size_t page = (size_t)sysconf(_SC_PAGESIZE);

		size = (FUZZ_IN_MAX + page - 1u) / page * page;
		room = mmap(NULL, size + page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (room == MAP_FAILED || mprotect(room + size, page, PROT_NONE) != 0) {
			room = NULL;
			fuzz_fail("no memory for a case");
			return;
		}
#ifndef __SANITIZE_ADDRESS__
		(void)signal(SIGSEGV, fuzz_past);
#else
		(void)fuzz_past;
#endif
	}
	at = room + size - len;
	memcpy(at, in, len);
	fuzz_took_it = 0;
	fuzz_at = at;
	fuzz_at_len = len;
	if (len)
		fuzz_one(at, len);
	fuzz_at_len = 0;
}

static int fuzz_write_seeds(const char *dir)
{
	static uint8_t in[FUZZ_IN_MAX];
	char path[4096];
	unsigned i;
	size_t n;
	FILE *f;

	for (i = 0; (n = fuzz_seed(i, in, sizeof(in))) != 0u; i++) {
		if (snprintf(path, sizeof(path), "%s/%03u", dir, i) >= (int)sizeof(path) || !(f = fopen(path, "wb")))
			return 1;
		if (fwrite(in, 1u, n, f) != n) {
			(void)fclose(f);
			return 1;
		}
		if (fclose(f) != 0)
			return 1;
	}
	printf("%u seed(s) in %s\n", i, dir);
	return i ? 0 : 1;
}

static int fuzz_run_file(const char *path)
{
	static uint8_t in[FUZZ_IN_MAX];
	FILE *f = fopen(path, "rb");
	size_t n;

	if (!f) {
		fprintf(stderr, "%s cannot be read\n", path);
		return 2;
	}
	n = fread(in, 1u, sizeof(in), f);
	(void)fclose(f);
	fuzz_run(in, n);
	printf("%s: %zu byte(s), reader %s, %s, %d failure(s)\n", path, n, n ? fuzz_kind[in[0] % FUZZ_KINDS] : "none",
	       fuzz_took_it ? "taken" : "refused", fuzz_failures);
	return fuzz_failures ? 1 : 0;
}

int main(int argc, char **argv)
{
	static uint8_t in[FUZZ_IN_MAX], was[FUZZ_IN_MAX];
	static unsigned long took[FUZZ_KINDS], refused[FUZZ_KINDS];
	unsigned long cases = FUZZ_DEFAULT_CASES;
	unsigned seeds = 0, k;
	size_t n, whole;

	if (argc == 3 && strcmp(argv[1], "--seeds") == 0)
		return fuzz_write_seeds(argv[2]);
	if (argc == 3 && strcmp(argv[1], "--one") == 0)
		return fuzz_run_file(argv[2]);
	if (argc > 1)
		cases = strtoul(argv[1], NULL, 10);
	if (cases < FUZZ_MIN_CASES)
		cases = FUZZ_MIN_CASES;

	/* EVERY WHOLE MESSAGE IS READ, or what is bent from it says nothing. */
	while ((n = fuzz_seed(seeds, in, sizeof(in))) != 0u) {
		fuzz_case = seeds++;
		fuzz_run(in, n);
		if (!fuzz_took_it) {
			fprintf(stderr, "  seed %lu, of %s\n", fuzz_case, fuzz_kind[in[0] % FUZZ_KINDS]);
			fuzz_fail("a whole message was refused");
		}
	}
	for (fuzz_case = 0; seeds && fuzz_case < cases; fuzz_case++) {
		whole = n = fuzz_seed((unsigned)(fuzz_next() % seeds), in, sizeof(in));
		memcpy(was, in, n);
		for (k = 1u + (unsigned)(fuzz_next() % 3u); k; k--)
			n = fuzz_bend(in, n, sizeof(in));
		fuzz_run(in, n);
		if (n == whole && memcmp(was, in, n) == 0)
			continue;
		if (fuzz_took_it)
			took[in[0] % FUZZ_KINDS]++;
		else
			refused[in[0] % FUZZ_KINDS]++;
	}
	printf("%s: %lu cases over %u whole message(s); bent ones taken/refused:", argv[0], cases, seeds);
	for (k = 0; k < FUZZ_KINDS; k++) {
		printf(" %s %lu/%lu", fuzz_kind[k], took[k], refused[k]);
		if (!took[k] || !refused[k]) {
			fprintf(stderr, "  of %s, bent: %lu taken, %lu refused\n", fuzz_kind[k], took[k], refused[k]);
			fuzz_fail("a reader took nothing that was bent, or refused nothing");
		}
	}
	printf("; %d failure(s)\n", fuzz_failures);
	return fuzz_failures ? 1 : 0;
}

#endif /* FZN_LIBFUZZER */
#endif /* the body */
