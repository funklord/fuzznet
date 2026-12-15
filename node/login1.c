/* See login1.h. */

#define _GNU_SOURCE 1 /* SOCK_CLOEXEC, clock_gettime */

#include "login1.h"
#include "../wire/generated/login1_reply.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define HEAD_LEN ((size_t)FZN_LOGIN1_REPLY_HEAD_SIZE_FIXED)
#define TYPE_ANSWER 2u
#define TYPE_ERROR 3u

/* THE TWO CALLS, as bytes: neither ever differs. Each is the head -- little
 * endian, a method call, protocol 1, no body, its serial and its fields'
 * length -- and the fields, each starting on a multiple of 8: the path (1),
 * interface (2), member (3) and destination (6). */
static const char HELLO[] = "l\1\0\1" "\0\0\0\0" "\1\0\0\0" "\x6d\0\0\0"
                            "\1\1o\0" "\x15\0\0\0" "/org/freedesktop/DBus\0" "\0\0"
                            "\2\1s\0" "\x14\0\0\0" "org.freedesktop.DBus\0" "\0\0\0"
                            "\3\1s\0" "\5\0\0\0" "Hello\0" "\0\0"
                            "\6\1s\0" "\x14\0\0\0" "org.freedesktop.DBus\0" "\0\0";
static const char LIST[] = "l\1\0\1" "\0\0\0\0" "\2\0\0\0" "\x7f\0\0\0"
                           "\1\1o\0" "\x17\0\0\0" "/org/freedesktop/login1\0"
                           "\2\1s\0" "\x1e\0\0\0" "org.freedesktop.login1.Manager\0" "\0"
                           "\3\1s\0" "\x0e\0\0\0" "ListInhibitors\0" "\0"
                           "\6\1s\0" "\x16\0\0\0" "org.freedesktop.login1\0";
/* With the string's own NUL: the head, and the fields padded to 8. */
_Static_assert(sizeof(HELLO) == 16u + 112u, "the Hello call is not the length its head says");
_Static_assert(sizeof(LIST) == 16u + 128u, "the ListInhibitors call is not the length its head says");

static uint64_t mono_ms(void)
{
	struct timespec t;

	(void)clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u;
}

/* APPENDED in printable ASCII: an inhibitor's words are any program's, and
 * they go to a log and a screen. */
static void put(char *said, size_t cap, size_t *at, const uint8_t *text, size_t len)
{
	size_t i;

	for (i = 0; i < len && *at + 1u < cap; i++)
		said[(*at)++] = text[i] >= 0x20u && text[i] < 0x7fu ? (char)text[i] : '?';
	if (cap)
		said[*at < cap ? *at : cap - 1u] = '\0';
}

static void put_text(char *said, size_t cap, size_t *at, const char *text)
{
	put(said, cap, at, (const uint8_t *)text, strlen(text));
}

static int unknown(char *said, size_t cap, const char *why)
{
	size_t at = 0;

	put_text(said, cap, &at, why);
	return -1;
}

/* `word` among the colon-separated WHAT of an inhibitor. */
static int names(const uint8_t *what, size_t len, const char *word)
{
	const size_t n = strlen(word);
	size_t i = 0, from;

	while (i < len) {
		from = i;
		while (i < len && what[i] != ':')
			i++;
		if (i - from == n && memcmp(what + from, word, n) == 0)
			return 1;
		i++;
	}
	return 0;
}

int fzn_login1_blocks_in(const uint8_t *body, size_t len, char *said, size_t cap)
{
	static const char BLOCK[] = "block";
	situ_msg_t m;
	situ_view_t v;
	size_t at = 8u, end, out = 0;
	int blocks = 0;

	if (said && cap)
		said[0] = '\0';
	if (!body || len < 8u || len > FZN_LOGIN1_REPLY_MAX || (!said && cap))
		return -1;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)body, (uint32_t)len);
	if (fzn_login1_reply_list_view(&m, 0u, &v) != SITU_OK || fzn_login1_reply_list_validate(v) != SITU_OK)
		return -1;
	end = 8u + (size_t)fzn_login1_reply_list_rows_len_get(v);
	if (end != len)
		return -1;
	while (at < end) {
		uint32_t need = 0;
		char ids[48];

		if (fzn_login1_reply_inhibitor_required(body + at, (uint32_t)(end - at), &need) != SITU_OK
		    || need > end - at || fzn_login1_reply_inhibitor_view(&m, (uint32_t)at, need, &v) != SITU_OK
		    || fzn_login1_reply_inhibitor_validate(v) != SITU_OK)
			return -1;
		/* A DELAY is not a block: it asks for a moment at the shutdown,
		 * which login1 gives it. */
		if (fzn_login1_reply_inhibitor_mode_len(v) == sizeof(BLOCK) - 1u
		    && memcmp(fzn_login1_reply_inhibitor_mode_ptr(v), BLOCK, sizeof(BLOCK) - 1u) == 0
		    && names(fzn_login1_reply_inhibitor_what_ptr(v), fzn_login1_reply_inhibitor_what_len(v),
		             "shutdown")) {
			if (blocks++)
				put_text(said, cap, &out, "; ");
			put(said, cap, &out, fzn_login1_reply_inhibitor_who_ptr(v),
			    fzn_login1_reply_inhibitor_who_len(v));
			put_text(said, cap, &out, ": ");
			put(said, cap, &out, fzn_login1_reply_inhibitor_why_ptr(v),
			    fzn_login1_reply_inhibitor_why_len(v));
			(void)snprintf(ids, sizeof(ids), " (uid %lu, pid %lu)",
			               (unsigned long)fzn_login1_reply_inhibitor_uid_get(v),
			               (unsigned long)fzn_login1_reply_inhibitor_pid_get(v));
			put_text(said, cap, &out, ids);
		}
		/* THE NEXT starts on a multiple of 8; the last is not padded. */
		at += need;
		if (at < end)
			at = (at + 7u) & ~(size_t)7u;
	}
	return at == end ? blocks : -1;
}

/* THE WHOLE of `len` bytes, read or written, before `until`. */
static int moved(int fd, void *bytes, size_t len, int writing, uint64_t until)
{
	uint8_t *at = bytes;

	while (len) {
		const uint64_t now = mono_ms();
		struct pollfd p = { fd, (short)(writing ? POLLOUT : POLLIN), 0 };
		ssize_t n;

		if (now >= until)
			return 0;
		if (poll(&p, 1, (int)(until - now)) <= 0) {
			if (errno == EINTR)
				continue;
			return 0;
		}
		n = writing ? send(fd, at, len, MSG_NOSIGNAL) : recv(fd, at, len, 0);
		if (n < 0 && (errno == EINTR || errno == EAGAIN))
			continue;
		if (n <= 0)
			return 0;
		at += n;
		len -= (size_t)n;
	}
	return 1;
}

/* THE BUS'S PATH: 0 for an address naming none this reads. */
static int bus_path(struct sockaddr_un *to)
{
	static const char UNIX[] = "unix:path=";
	const char *path = getenv("DBUS_SYSTEM_BUS_ADDRESS");
	size_t n;

	if (path && *path) {
		if (strncmp(path, UNIX, sizeof(UNIX) - 1u) != 0)
			return 0;
		path += sizeof(UNIX) - 1u;
	} else {
		path = "/run/dbus/system_bus_socket";
	}
	n = strcspn(path, ",;");
	if (!n || n >= sizeof(to->sun_path))
		return 0;
	memset(to, 0, sizeof(*to));
	to->sun_family = AF_UNIX;
	memcpy(to->sun_path, path, n);
	return 1;
}

/* THE TWO CALLS MADE on `fd`, and the second's answer read. The answers come
 * in the order asked, with the bus's signals between them, so the second of
 * them is login1's. */
static int ask(int fd, uint64_t until, char *said, size_t cap)
{
	uint8_t head[HEAD_LEN], *rest;
	char hello[64], line[256];
	size_t at = 0;
	int answers = 0, n, blocks = -1;

	/* WHO ASKS: this process's user, which the bus reads off the socket. */
	n = snprintf(line, sizeof(line), "%lu", (unsigned long)geteuid());
	hello[at++] = '\0';
	at += (size_t)snprintf(hello + at, sizeof(hello) - at, "AUTH EXTERNAL ");
	for (int i = 0; i < n; i++)
		at += (size_t)snprintf(hello + at, sizeof(hello) - at, "%02x", (unsigned)line[i]);
	at += (size_t)snprintf(hello + at, sizeof(hello) - at, "\r\n");
	if (!moved(fd, hello, at, 1, until))
		return unknown(said, cap, "the system bus took no greeting");
	for (at = 0; at + 1u < sizeof(line); at++) {
		if (!moved(fd, line + at, 1u, 0, until))
			return unknown(said, cap, "the system bus did not answer its greeting");
		if (line[at] == '\n')
			break;
	}
	if (at < 3u || memcmp(line, "OK ", 3u) != 0)
		return unknown(said, cap, "the system bus refused this user");
	memcpy(line, "BEGIN\r\n", 7u);
	if (!moved(fd, line, 7u, 1, until) || !moved(fd, (void *)(uintptr_t)HELLO, sizeof(HELLO), 1, until)
	    || !moved(fd, (void *)(uintptr_t)LIST, sizeof(LIST), 1, until))
		return unknown(said, cap, "the system bus took no question");
	while (answers < 2) {
		situ_msg_t m;
		situ_view_t v;
		size_t fields, body;
		uint8_t type;

		if (!moved(fd, head, sizeof(head), 0, until))
			return unknown(said, cap, "login1 did not answer in time");
		situ_msg_init(&m, head, (uint32_t)sizeof(head));
		if (fzn_login1_reply_head_view(&m, 0u, &v) != SITU_OK || fzn_login1_reply_head_validate(v) != SITU_OK)
			return unknown(said, cap, "the system bus answered in a form not read here");
		fields = ((size_t)fzn_login1_reply_head_fields_len_get(v) + 7u) & ~(size_t)7u;
		body = (size_t)fzn_login1_reply_head_body_len_get(v);
		type = fzn_login1_reply_head_type_get(v);
		if (fields + body > FZN_LOGIN1_REPLY_MAX)
			return unknown(said, cap, "the system bus answered more than is read here");
		rest = malloc(fields + body + 1u);
		if (!rest)
			return unknown(said, cap, "out of memory");
		if (!moved(fd, rest, fields + body, 0, until)) {
			free(rest);
			return unknown(said, cap, "login1 did not answer in time");
		}
		if (type == TYPE_ANSWER)
			answers++;
		if (answers == 2 && type == TYPE_ANSWER) {
			blocks = fzn_login1_blocks_in(rest + fields, body, said, cap);
			if (blocks < 0)
				(void)unknown(said, cap, "login1 answered in a form not read here");
		} else if (type == TYPE_ERROR) {
			/* NO login1 ON THIS BUS: nothing to hold the machine this
			 * way. Any other error is an answer not had. */
			static const char NONE[] = "org.freedesktop.DBus.Error.ServiceUnknown";

			blocks = -1;
			for (at = 0; blocks < 0 && at + sizeof(NONE) <= fields; at++)
				if (memcmp(rest + at, NONE, sizeof(NONE)) == 0)
					blocks = 0;
			free(rest);
			return blocks ? unknown(said, cap, "login1 would not say what holds it") : 0;
		}
		free(rest);
	}
	return blocks;
}

int fzn_login1_blocks(int timeout_ms, char *said, size_t cap)
{
	struct sockaddr_un to;
	int fd, blocks;

	if (!said || !cap || timeout_ms <= 0)
		return -1;
	said[0] = '\0';
	if (!bus_path(&to))
		return unknown(said, cap, "DBUS_SYSTEM_BUS_ADDRESS names no unix:path=");
	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0)
		return unknown(said, cap, "no socket for the system bus");
	if (connect(fd, (const struct sockaddr *)&to, sizeof(to)) != 0) {
		/* NO BUS, so no login1: nothing to be held by. A bus too busy to
		 * take a caller (EAGAIN) is one not asked. */
		blocks = errno == ENOENT || errno == ECONNREFUSED || errno == ENOTDIR
		                 ? 0
		                 : unknown(said, cap, "the system bus would not be reached");
		close(fd);
		return blocks;
	}
	blocks = ask(fd, mono_ms() + (uint64_t)timeout_ms, said, cap);
	close(fd);
	return blocks;
}
