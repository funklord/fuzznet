#define _POSIX_C_SOURCE 200809L
#include "fault.h"

#ifdef FZN_TEST_FAULTS

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static struct {
	int read;
	uint64_t state;
	unsigned loss, dup, reorder;
	char crash[64];
	unsigned long crash_at, reached;
	int budgeted;
	unsigned long long budget, spent;
	int full_said;
	int no_ram;
	char mute[512];
} f;

static unsigned percent(const char *name)
{
	const char *v = getenv(name);
	unsigned long n = v ? strtoul(v, NULL, 10) : 0u;

	return n > 100u ? 100u : (unsigned)n;
}

static void read_once(void)
{
	const char *v;

	if (f.read)
		return;
	f.read = 1;
	v = getenv("FZN_FAULT_SEED");
	f.state = v ? (uint64_t)strtoull(v, NULL, 10) : (uint64_t)(unsigned long)getpid();
	if (!f.state)
		f.state = 0x9e3779b97f4a7c15u;
	f.loss = percent("FZN_FAULT_LOSS");
	f.dup = percent("FZN_FAULT_DUP");
	f.reorder = percent("FZN_FAULT_REORDER");
	v = getenv("FZN_FAULT_CRASH");
	if (v && *v) {
		const char *colon = strchr(v, ':');
		size_t n = colon ? (size_t)(colon - v) : strlen(v);

		if (n < sizeof(f.crash)) {
			memcpy(f.crash, v, n);
			f.crash[n] = '\0';
		}
		f.crash_at = colon ? strtoul(colon + 1, NULL, 10) : 1u;
		if (!f.crash_at)
			f.crash_at = 1u;
	}
	v = getenv("FZN_FAULT_WRITE_BUDGET");
	if (v && *v) {
		f.budgeted = 1;
		f.budget = strtoull(v, NULL, 10);
	}
	v = getenv("FZN_FAULT_NO_RAM");
	f.no_ram = v && *v;
	v = getenv("FZN_FAULT_MUTE_FILE");
	if (v && strlen(v) < sizeof(f.mute))
		strcpy(f.mute, v);
}

/* xorshift64: a test's faults repeat under one seed. */
static unsigned roll(void)
{
	f.state ^= f.state << 13;
	f.state ^= f.state >> 7;
	f.state ^= f.state << 17;
	return (unsigned)(f.state % 100u);
}

/* WHETHER THE MUTE FILE names `port`, or is there and names none, which is every one. */
static int muted(unsigned port)
{
	FILE *in = f.mute[0] ? fopen(f.mute, "r") : NULL;
	unsigned one;
	int any = 0, hit = 0;

	if (!in)
		return 0;
	while (!hit && fscanf(in, "%u", &one) == 1) {
		unsigned of = 100u;

		/* PORT:PERCENT, as many of them and not all. */
		if (fscanf(in, ":%u", &of) != 1)
			of = 100u;
		any = 1;
		hit = one == port && (of >= 100u || roll() < of);
	}
	(void)fclose(in);
	return hit || !any;
}

fzn_fault_datagram_t fzn_fault_datagram(unsigned port)
{
	read_once();
	if (muted(port))
		return FZN_FAULT_DROP;
	if (f.loss && roll() < f.loss)
		return FZN_FAULT_DROP;
	if (f.dup && roll() < f.dup)
		return FZN_FAULT_TWICE;
	if (f.reorder && roll() < f.reorder)
		return FZN_FAULT_HOLD;
	return FZN_FAULT_SEND;
}

void fzn_fault_point(const char *name)
{
	read_once();
	if (!f.crash[0] || !name || strcmp(name, f.crash) != 0)
		return;
	if (++f.reached < f.crash_at)
		return;
	(void)fprintf(stderr, "fault: dying at %s, reach %lu\n", name, f.reached);
	(void)fflush(stderr);
	(void)kill(getpid(), SIGKILL);
	_exit(137);
}

int fzn_fault_ram(void)
{
	read_once();
	return !f.no_ram;
}

/* THE REFUSAL POINTS NAMED NOW: the file's text, read again when its
 * size or time moves -- one stat a call, as a point is reached a few times a
 * second at most. */
int fzn_fault_refuse(const char *name)
{
	static char text[4096];
	static struct stat seen;
	static int have;
	static const char *said[64];
	static size_t n_said;
	const char *path = getenv("FZN_FAULT_REFUSE_FILE");
	struct stat now;
	size_t len, at, i;

	if (!name || !path || !*path)
		return 0;
	if (stat(path, &now) != 0) {
		have = 0;
		return 0;
	}
	if (!have || now.st_size != seen.st_size || now.st_mtime != seen.st_mtime
	    || now.st_mtim.tv_nsec != seen.st_mtim.tv_nsec || now.st_ino != seen.st_ino) {
		FILE *fp = fopen(path, "r");

		len = fp ? fread(text, 1, sizeof(text) - 1u, fp) : 0u;
		if (fp)
			fclose(fp);
		text[len] = '\0';
		seen = now;
		have = 1;
	}
	len = strlen(name);
	for (at = 0; text[at];) {
		size_t end = at;

		while (text[end] && text[end] != '\n')
			end++;
		if (end - at == len && memcmp(text + at, name, len) == 0) {
			for (i = 0; i < n_said && strcmp(said[i], name) != 0; i++)
				;
			if (i == n_said && n_said < sizeof(said) / sizeof(said[0])) {
				said[n_said++] = name;
				(void)fprintf(stderr, "fault: refusing at %s\n", name);
			}
			return 1;
		}
		at = text[end] ? end + 1u : end;
	}
	return 0;
}

int fzn_fault_write(size_t n)
{
	read_once();
	if (!f.budgeted)
		return 1;
	if (f.spent + n > f.budget) {
		if (!f.full_said) {
			f.full_said = 1;
			(void)fprintf(stderr, "fault: the disk is full after %llu byte(s)\n", f.spent);
		}
		errno = ENOSPC;
		return 0;
	}
	f.spent += n;
	return 1;
}

unsigned long long fzn_fault_slept_ms(void)
{
	const char *path = getenv("FZN_FAULT_SLEPT_FILE");
	char text[32];
	FILE *fp;
	size_t len;
	long s;

	if (!path || !*path || !(fp = fopen(path, "r")))
		return 0;
	len = fread(text, 1, sizeof(text) - 1u, fp);
	fclose(fp);
	text[len] = '\0';
	s = strtol(text, NULL, 10);
	return s > 0 ? (unsigned long long)s * 1000u : 0u;
}

unsigned long fzn_fault_tune(const char *name, unsigned long def, unsigned long max)
{
	char var[64];
	const char *v;
	unsigned long n;

	if (!name || snprintf(var, sizeof(var), "FZN_TUNE_%s", name) >= (int)sizeof(var))
		return def;
	v = getenv(var);
	if (!v || !*v)
		return def;
	n = strtoul(v, NULL, 10);
	if (n < 1u || n > max)
		return def;
	/* SAID ONCE A NAME, as a fault is: a knob read every pass (the alarms',
	 * sec 1817) printed a line each time and buried the test's own. */
	{
		static const char *said[64];
		static size_t n_said;
		size_t i;

		for (i = 0; i < n_said && strcmp(said[i], name) != 0; i++)
			;
		if (i == n_said) {
			if (n_said < sizeof(said) / sizeof(said[0]))
				said[n_said++] = name;
			(void)fprintf(stderr, "fault: %s tuned to %lu (default %lu)\n", name, n, def);
		}
	}
	return n;
}

#else

/* NOTHING IN ANY OTHER BUILD: ISO C wants a declaration in every unit. */
typedef int fzn_fault_compiled_out_t;

#endif
