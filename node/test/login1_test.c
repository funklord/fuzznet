/* What login1 says holds this machine up, project.md sec 1830: an answer's
 * body read, and the whole asking against a bus of this test's own -- a child
 * that checks each call's bytes are laid out as their heads say and answers as
 * a bus does, its signal between the answers included.
 *
 * Exit 0 only if every check passes. */

#define _GNU_SOURCE 1 /* mkdtemp, setenv */

#include "../login1.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int checks, failed;

#define CHECK(ok, why) \
	do { \
		checks++; \
		if (!(ok)) { \
			failed++; \
			fprintf(stderr, "  FAIL login1_test.c:%d: %s\n", __LINE__, why); \
		} \
	} while (0)

static void le32(uint8_t *at, uint32_t v)
{
	at[0] = (uint8_t)v;
	at[1] = (uint8_t)(v >> 8);
	at[2] = (uint8_t)(v >> 16);
	at[3] = (uint8_t)(v >> 24);
}

static size_t text(uint8_t *out, size_t at, const char *v)
{
	const size_t n = strlen(v);

	at = (at + 3u) & ~(size_t)3u;
	le32(out + at, (uint32_t)n);
	memcpy(out + at + 4u, v, n + 1u);
	return at + 4u + n + 1u;
}

/* ONE MORE INHIBITOR onto the array in `out`, `at` bytes so far (8 at first),
 * its length kept in the first four. */
static size_t row(uint8_t *out, size_t at, const char *what, const char *who, const char *why,
                  const char *mode, uint32_t uid, uint32_t pid)
{
	at = (at + 7u) & ~(size_t)7u;
	at = text(out, at, what);
	at = text(out, at, who);
	at = text(out, at, why);
	at = text(out, at, mode);
	at = (at + 3u) & ~(size_t)3u;
	le32(out + at, uid);
	le32(out + at + 4u, pid);
	at += 8u;
	le32(out, (uint32_t)(at - 8u));
	return at;
}

static void test_the_body(void)
{
	uint8_t b[1024] = { 0 };
	char said[200], little[12];
	size_t n = 8u, cut;

	CHECK(fzn_login1_blocks_in(b, 8u, said, sizeof(said)) == 0 && !said[0], "an empty list holds something");
	n = row(b, n, "shutdown:sleep", "Chromium", "Saving", "delay", 1000, 14350);
	n = row(b, n, "handle-power-key:sleep", "panel", "keys", "block", 1000, 7);
	n = row(b, n, "shutdowns", "odd", "a longer word", "block", 1000, 8);
	CHECK(fzn_login1_blocks_in(b, n, said, sizeof(said)) == 0,
	      "a delay, a block of something else or a longer word was taken for a block on shutdown");
	n = row(b, n, "sleep:shutdown", "backup", "nightly\nrun", "block", 0, 4242);
	CHECK(fzn_login1_blocks_in(b, n, said, sizeof(said)) == 1
	              && !strcmp(said, "backup: nightly?run (uid 0, pid 4242)"),
	      "a block not counted, or not said in printable words");
	n = row(b, n, "shutdown", "dpkg", "", "block", 0, 1);
	CHECK(fzn_login1_blocks_in(b, n, said, sizeof(said)) == 2 && strstr(said, "; dpkg: "), "two blocks not both said");
	CHECK(fzn_login1_blocks_in(b, n, little, sizeof(little)) == 2 && strlen(little) == sizeof(little) - 1u,
	      "a short buffer was not filled to its end and closed");
	/* EVERY SHORTER ANSWER, claiming its own length or the whole's. */
	for (cut = 0; cut < n; cut++) {
		uint8_t *part = malloc(cut ? cut : 1u);

		if (!part)
			abort();
		memcpy(part, b, cut);
		CHECK(fzn_login1_blocks_in(part, cut, said, sizeof(said)) == -1, "an answer cut short was read");
		free(part);
	}
	b[8] = 0xffu;
	CHECK(fzn_login1_blocks_in(b, n, said, sizeof(said)) == -1, "a string longer than the answer was read");
}

/* ---- a bus of this test's own ------------------------------------------- */

enum bus { BUS_LISTS, BUS_NO_LOGIN1, BUS_DENIES, BUS_SILENT, BUS_REFUSES };

static int got(int fd, uint8_t *out, size_t n)
{
	while (n) {
		const ssize_t r = read(fd, out, n);

		if (r <= 0)
			return 0;
		out += r;
		n -= (size_t)r;
	}
	return 1;
}

/* A CALL READ BY ITS OWN HEAD, whose fields must hold `member`. */
static int call(int fd, uint32_t serial, const char *member)
{
	uint8_t h[16], f[512];
	size_t n, i;

	if (!got(fd, h, sizeof(h)) || memcmp(h, "l\1\0\1\0\0\0\0", 8u) != 0 || h[8] != serial)
		return 0;
	n = (size_t)h[12] | ((size_t)h[13] << 8);
	n = (n + 7u) & ~(size_t)7u;
	if (n > sizeof(f) || !got(fd, f, n) || f[0] != 1u)
		return 0;
	for (i = 0; i + strlen(member) < n; i++)
		if (!memcmp(f + i, member, strlen(member) + 1u))
			return 1;
	return 0;
}

static void answer(int fd, uint8_t type, const char *field, const uint8_t *body, size_t len)
{
	uint8_t m[2048] = { 'l', type, 1, 1 };
	const size_t fields = field ? 8u + strlen(field) + 1u : 8u;
	const size_t at = 16u + ((fields + 7u) & ~(size_t)7u);

	le32(m + 4, (uint32_t)len);
	m[8] = 9;
	le32(m + 12, (uint32_t)fields);
	m[16] = field ? 4 : 5; /* ERROR_NAME, or REPLY_SERIAL */
	m[17] = 1;
	m[18] = field ? 's' : 'u';
	if (field)
		(void)text(m, 20u, field);
	if (len)
		memcpy(m + at, body, len);
	if (write(fd, m, at + len) < 0)
		_exit(3);
}

static void serve(int listener, enum bus how)
{
	uint8_t body[256] = { 0 };
	char line[128];
	size_t at = 0, n;
	const int fd = accept(listener, NULL, NULL);

	if (fd < 0)
		_exit(3);
	while (at + 1u < sizeof(line) && got(fd, (uint8_t *)line + at, 1u) && line[at] != '\n')
		at++;
	line[at] = '\0';
	if (line[0] != '\0' || strncmp(line + 1, "AUTH EXTERNAL ", 14u) != 0)
		_exit(4);
	if (how == BUS_REFUSES) {
		(void)!write(fd, "REJECTED EXTERNAL\r\n", 19u);
		_exit(0);
	}
	(void)!write(fd, "OK 1234\r\n", 9u);
	if (!got(fd, (uint8_t *)line, 7u) || memcmp(line, "BEGIN\r\n", 7u) != 0 || !call(fd, 1, "Hello")
	    || !call(fd, 2, "ListInhibitors"))
		_exit(5);
	(void)text(body, 0, ":1.1");
	answer(fd, 2, NULL, body, 9u);
	answer(fd, 4, "NameAcquired", body, 9u);
	if (how == BUS_SILENT)
		(void)pause();
	if (how == BUS_NO_LOGIN1)
		answer(fd, 3, "org.freedesktop.DBus.Error.ServiceUnknown", NULL, 0);
	if (how == BUS_DENIES)
		answer(fd, 3, "org.freedesktop.DBus.Error.AccessDenied", NULL, 0);
	if (how == BUS_LISTS) {
		memset(body, 0, sizeof(body));
		n = row(body, 8u, "shutdown", "rsync", "a copy", "block", 0, 99);
		answer(fd, 2, NULL, body, n);
	}
	_exit(0);
}

/* `want` blocks from a bus of kind `how`, the child ending well unless it is
 * one that never answers. */
static void ask_one(enum bus how, int want, const char *words, const char *why)
{
	char dir[] = "/tmp/fzn-login1.XXXXXX", address[192], said[200];
	struct sockaddr_un a;
	int listener, status = 0, blocks;
	pid_t child;

	if (!mkdtemp(dir))
		abort();
	memset(&a, 0, sizeof(a));
	a.sun_family = AF_UNIX;
	(void)snprintf(a.sun_path, sizeof(a.sun_path), "%s/bus", dir);
	(void)snprintf(address, sizeof(address), "unix:path=%s,guid=1;tcp:x", a.sun_path);
	(void)setenv("DBUS_SYSTEM_BUS_ADDRESS", address, 1);
	listener = socket(AF_UNIX, SOCK_STREAM, 0);
	if (listener < 0 || bind(listener, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(listener, 1) != 0)
		abort();
	child = fork();
	if (child < 0)
		abort();
	if (child == 0) {
		(void)alarm(20);
		serve(listener, how);
	}
	blocks = fzn_login1_blocks(how == BUS_SILENT ? 300 : 10000, said, sizeof(said));
	CHECK(blocks == want && strstr(said, words), why);
	if (how == BUS_SILENT)
		(void)kill(child, SIGKILL);
	(void)waitpid(child, &status, 0);
	CHECK(how == BUS_SILENT || (WIFEXITED(status) && WEXITSTATUS(status) == 0),
	      "the bus was not asked as D-Bus says");
	(void)close(listener);
	CHECK(unlink(a.sun_path) == 0 && rmdir(dir) == 0, "this test left its directory");
}

int main(void)
{
	char said[200];

	test_the_body();
	ask_one(BUS_LISTS, 1, "rsync: a copy (uid 0, pid 99)", "a block on the bus was not found");
	ask_one(BUS_NO_LOGIN1, 0, "", "a bus without login1 was taken for one that did not answer");
	ask_one(BUS_DENIES, -1, "would not say", "a refusal was taken for nothing holding the machine");
	ask_one(BUS_SILENT, -1, "in time", "a silent bus was taken for nothing holding the machine");
	ask_one(BUS_REFUSES, -1, "refused", "a bus refusing this user was taken for nothing held");
	(void)setenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nonexistent/bus", 1);
	CHECK(fzn_login1_blocks(1000, said, sizeof(said)) == 0, "a machine with no bus cannot be switched off");
	if (failed) {
		fprintf(stderr, "login1_test: %d of %d checks failed\n", failed, checks);
		return 1;
	}
	printf("login1_test: all %d checks passed\n", checks);
	return 0;
}
