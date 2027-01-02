/* See netman.h. */

#define _GNU_SOURCE 1 /* SOCK_CLOEXEC, SOCK_NONBLOCK */

#include "netman.h"
#include "../wire/generated/login1_reply.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define BUS "org.freedesktop.DBus"
#define BUS_PATH "/org/freedesktop/DBus"
#define PROPERTIES "org.freedesktop.DBus.Properties"
#define MANAGER "org.freedesktop.NetworkManager"
#define MANAGER_PATH "/org/freedesktop/NetworkManager"

#define HEAD_LEN ((size_t)FZN_LOGIN1_REPLY_HEAD_SIZE_FIXED)
#define TYPE_ANSWER 2u
#define TYPE_ERROR 3u
#define TYPE_SIGNAL 4u
/* THE BUS STARTS NO PROGRAM to answer this. */
#define NO_AUTO_START 2u
/* THE CALLS THAT BEGIN, all the bus's own to answer, so in the order made:
 * Hello, and two matches. */
#define OPENING_CALLS 3u

/* ---- a call, as bytes ---- */

struct out {
	uint8_t bytes[1400];
	size_t len;
};

static void le32(uint8_t *at, uint32_t v)
{
	at[0] = (uint8_t)v;
	at[1] = (uint8_t)(v >> 8);
	at[2] = (uint8_t)(v >> 16);
	at[3] = (uint8_t)(v >> 24);
}

static void put(struct out *o, const void *bytes, size_t len)
{
	if (len > sizeof(o->bytes) - o->len)
		abort(); /* every call is this file's own, and its size known */
	memcpy(o->bytes + o->len, bytes, len);
	o->len += len;
}

/* `from` where the message began, whose values are aligned from its start. */
static void align(struct out *o, size_t from, size_t to)
{
	while ((o->len - from) % to)
		put(o, "", 1u);
}

static void put_string(struct out *o, size_t from, const char *s)
{
	uint8_t len[4];

	align(o, from, 4u);
	le32(len, (uint32_t)strlen(s));
	put(o, len, sizeof(len));
	put(o, s, strlen(s) + 1u);
}

static void put_field(struct out *o, size_t from, char code, char type, const char *s)
{
	const char head[4] = { code, 1, type, 0 };

	align(o, from, 8u);
	put(o, head, sizeof(head));
	put_string(o, from, s);
}

/* ONE CALL, of up to two strings. */
static void put_call(struct out *o, uint8_t flags, uint32_t serial, const char *path, const char *interface,
                     const char *member, const char *to, const char *first, const char *second)
{
	const size_t from = o->len;
	uint8_t head[16] = { 'l', 1, flags, 1 };
	size_t body;

	le32(head + 8, serial);
	put(o, head, sizeof(head));
	put_field(o, from, 1, 'o', path);
	put_field(o, from, 2, 's', interface);
	put_field(o, from, 3, 's', member);
	put_field(o, from, 6, 's', to);
	if (first) {
		align(o, from, 8u);
		put(o, second ? "\10\1g\0\2ss" : "\10\1g\0\1s", second ? 8u : 7u);
	}
	le32(o->bytes + from + 12u, (uint32_t)(o->len - from - sizeof(head)));
	align(o, from, 8u);
	body = o->len;
	if (first)
		put_string(o, from, first);
	if (second)
		put_string(o, from, second);
	le32(o->bytes + from + 4u, (uint32_t)(o->len - body));
}

/* ---- the connection ---- */

/* THE BUS'S PATH, as node/login1.c finds it. */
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

void fzn_netman_init(fzn_netman_t *n)
{
	memset(n, 0, sizeof(*n));
	n->fd = -1;
	n->why = "not asked yet";
}

void fzn_netman_close(fzn_netman_t *n)
{
	if (n->fd >= 0)
		close(n->fd);
	n->fd = -1;
	n->begun = n->asking = n->stale = 0;
	n->in_len = 0;
	n->skip = 0;
	n->answers = 0;
}

/* LOST, and tried again after a while. */
static void lost(fzn_netman_t *n, uint64_t now_ms, const char *why)
{
	fzn_netman_close(n);
	n->at_ms = now_ms + FZN_NETMAN_AGAIN_MS;
	n->why = why;
	n->says = FZN_METERED_UNKNOWN;
	n->value = 0;
}

/* SENT WHOLE OR NOT AT ALL: a few hundred bytes, which a socket nobody has
 * written to takes. */
static int sent(const fzn_netman_t *n, const void *bytes, size_t len)
{
	ssize_t w;

	do
		w = send(n->fd, bytes, len, MSG_NOSIGNAL | MSG_DONTWAIT);
	while (w < 0 && errno == EINTR);
	return w >= 0 && (size_t)w == len;
}

static int reached(fzn_netman_t *n)
{
	struct sockaddr_un to;
	char uid[24], hello[96];
	size_t at = 0;

	if (!bus_path(&to)) {
		n->why = "DBUS_SYSTEM_BUS_ADDRESS names no unix:path=";
		return 0;
	}
	n->fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (n->fd < 0) {
		n->why = "no socket for the system bus";
		return 0;
	}
	if (connect(n->fd, (const struct sockaddr *)&to, sizeof(to)) != 0) {
		n->why = "there is no system bus";
		return 0;
	}
	/* WHO ASKS: this process's user, which the bus reads off the socket. */
	(void)snprintf(uid, sizeof(uid), "%lu", (unsigned long)geteuid());
	hello[at++] = '\0';
	at += (size_t)snprintf(hello + at, sizeof(hello) - at, "AUTH EXTERNAL ");
	for (size_t i = 0; uid[i]; i++)
		at += (size_t)snprintf(hello + at, sizeof(hello) - at, "%02x", (unsigned)uid[i]);
	at += (size_t)snprintf(hello + at, sizeof(hello) - at, "\r\n");
	if (!sent(n, hello, at)) {
		n->why = "the system bus took no greeting";
		return 0;
	}
	return 1;
}

static int begun(fzn_netman_t *n)
{
	struct out o = { .len = 0 };

	put(&o, "BEGIN\r\n", 7u);
	{
		struct out calls = { .len = 0 };

		put_call(&calls, 0, 1u, BUS_PATH, BUS, "Hello", BUS, NULL, NULL);
		align(&calls, 0, 8u);
		put(&o, calls.bytes, calls.len);
		calls.len = 0;
		put_call(&calls, 0, 2u, BUS_PATH, BUS, "AddMatch", BUS,
		         "type='signal',sender='" MANAGER "',interface='" PROPERTIES "',path='" MANAGER_PATH "'", NULL);
		put(&o, calls.bytes, calls.len);
		calls.len = 0;
		put_call(&calls, 0, 3u, BUS_PATH, BUS, "AddMatch", BUS,
		         "type='signal',sender='" BUS "',member='NameOwnerChanged',arg0='" MANAGER "'", NULL);
		put(&o, calls.bytes, calls.len);
	}
	return sent(n, o.bytes, o.len);
}

static int asked(const fzn_netman_t *n)
{
	struct out o = { .len = 0 };

	put_call(&o, NO_AUTO_START, 4u, MANAGER_PATH, PROPERTIES, "Get", MANAGER, MANAGER, "Metered");
	return sent(n, o.bytes, o.len);
}

fzn_metered_word_t fzn_netman_word(uint32_t value)
{
	return value == 1u || value == 3u   ? FZN_METERED_PAID
	       : value == 2u || value == 4u ? FZN_METERED_FREE
	                                    : FZN_METERED_UNKNOWN;
}

/* ONE MESSAGE, its body of `len` bytes where it was read whole, else NULL. */
static void taken(fzn_netman_t *n, uint8_t type, const uint8_t *body, size_t len, uint64_t now_ms)
{
	situ_msg_t m;
	situ_view_t v;

	if (type == TYPE_SIGNAL) {
		/* THE PROPERTY MAY BE ANOTHER, or the manager has come or gone. The
		 * bus's own word that this connection has its name comes before. */
		n->stale = 1;
		return;
	}
	if (type != TYPE_ANSWER && type != TYPE_ERROR)
		return;
	if (n->answers < OPENING_CALLS) {
		n->answers++;
		return;
	}
	if (!n->asking)
		return;
	n->asking = 0;
	n->next_ms = now_ms + FZN_NETMAN_GAP_MS;
	n->at_ms = now_ms + FZN_NETMAN_EVERY_MS;
	n->value = 0;
	n->says = FZN_METERED_UNKNOWN;
	n->why = "no network manager says";
	if (type == TYPE_ERROR || !body || len != FZN_LOGIN1_REPLY_VARIANT_U32_SIZE_FIXED)
		return;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)body, (uint32_t)len);
	if (fzn_login1_reply_variant_u32_view(&m, 0u, &v) != SITU_OK
	    || fzn_login1_reply_variant_u32_validate(v) != SITU_OK)
		return;
	n->value = fzn_login1_reply_variant_u32_value_get(v);
	n->says = fzn_netman_word(n->value);
	n->why = n->says == FZN_METERED_UNKNOWN ? "the network manager does not know" : NULL;
}

/* WHAT HAS COME, message by message: 0 for bytes that are no bus's. */
static int took(fzn_netman_t *n, uint64_t now_ms)
{
	size_t at = 0;

	while (n->in_len - at >= HEAD_LEN) {
		situ_msg_t m;
		situ_view_t v;
		size_t fields, body;
		uint8_t type;

		situ_msg_init(&m, n->in + at, (uint32_t)HEAD_LEN);
		if (fzn_login1_reply_head_view(&m, 0u, &v) != SITU_OK || fzn_login1_reply_head_validate(v) != SITU_OK)
			return 0;
		fields = ((size_t)fzn_login1_reply_head_fields_len_get(v) + 7u) & ~(size_t)7u;
		body = (size_t)fzn_login1_reply_head_body_len_get(v);
		type = fzn_login1_reply_head_type_get(v);
		if (HEAD_LEN + fields + body > sizeof(n->in)) {
			/* MORE THAN IS READ HERE, as a signal naming every property: that
			 * it came is what it says, and the rest is passed over. */
			const size_t here = n->in_len - at;

			taken(n, type, NULL, 0, now_ms);
			n->skip = HEAD_LEN + fields + body - here;
			at = n->in_len;
			break;
		}
		if (n->in_len - at < HEAD_LEN + fields + body)
			break;
		taken(n, type, n->in + at + HEAD_LEN + fields, body, now_ms);
		at += HEAD_LEN + fields + body;
	}
	memmove(n->in, n->in + at, n->in_len - at);
	n->in_len -= at;
	return 1;
}

/* THE GREETING'S ANSWER: 1 once it has come whole, -1 for a refusal. */
static int greeted(fzn_netman_t *n)
{
	const uint8_t *const end = memchr(n->in, '\n', n->in_len);
	size_t line;

	if (!end)
		return n->in_len == sizeof(n->in) ? -1 : 0;
	line = (size_t)(end - n->in) + 1u;
	if (line < 3u || memcmp(n->in, "OK ", 3u) != 0)
		return -1;
	memmove(n->in, n->in + line, n->in_len - line);
	n->in_len -= line;
	return 1;
}

/* READ UNTIL NOTHING MORE HAS COME: NULL, or why the bus is lost. */
static const char *read_on(fzn_netman_t *n, uint64_t now_ms)
{
	/* A LOT AT ONCE IS LEFT FOR THE NEXT PASS: the caller's loop has others. */
	for (int rounds = 0; rounds < 16; rounds++) {
		const ssize_t r = recv(n->fd, n->in + n->in_len, sizeof(n->in) - n->in_len, MSG_DONTWAIT);

		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			return NULL;
		if (r <= 0)
			return "the system bus has gone";
		n->in_len += (size_t)r;
		if (n->skip) {
			const size_t past = n->skip < n->in_len ? (size_t)n->skip : n->in_len;

			memmove(n->in, n->in + past, n->in_len - past);
			n->in_len -= past;
			n->skip -= past;
		}
		if (!n->begun) {
			const int ok = greeted(n);

			if (ok < 0)
				return "the system bus refused this user";
			if (!ok)
				continue;
			if (!begun(n))
				return "the system bus took no question";
			n->begun = n->stale = 1;
		}
		if (!took(n, now_ms))
			return "the system bus answered in a form not read here";
	}
	return NULL;
}

int fzn_netman_tick(fzn_netman_t *n, uint64_t now_ms)
{
	const fzn_metered_word_t before = n->says;
	const char *why;

	if (n->fd < 0) {
		if (now_ms < n->at_ms)
			return 0;
		if (!reached(n)) {
			why = n->why;
			lost(n, now_ms, why);
			return n->says != before;
		}
		n->at_ms = now_ms + FZN_NETMAN_WAIT_MS;
		n->next_ms = now_ms;
	}
	why = read_on(n, now_ms);
	/* NO ANSWER IN TIME, to the greeting or to the question. */
	if (!why && now_ms >= n->at_ms && (!n->begun || n->answers < OPENING_CALLS || n->asking))
		why = "the system bus did not answer in time";
	if (why) {
		lost(n, now_ms, why);
		return n->says != before;
	}
	if (n->begun && n->answers >= OPENING_CALLS && !n->asking && now_ms >= n->next_ms
	    && (n->stale || now_ms >= n->at_ms)) {
		if (!asked(n)) {
			lost(n, now_ms, "the system bus took no question");
			return n->says != before;
		}
		n->asking = 1;
		n->stale = 0;
		n->at_ms = now_ms + FZN_NETMAN_WAIT_MS;
	}
	return n->says != before;
}
