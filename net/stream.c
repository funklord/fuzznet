/* See stream.h. */
#define _GNU_SOURCE

#include "stream.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "bearer.h"

/* WHAT WAITS FOR A CONNECTION that is slow or still being made: some fifty frames. */
#define OUT_MAX 65536u
#define CODED_MAX (2u * FZN_STREAM_UNIT + 2u)

struct conn {
	int tcp, udp;       /* `udp` the far end's own socket; -1 at this end, which shares one */
	struct sockaddr_storage from; /* this end: whose frames these are */
	socklen_t from_len;
	int up;             /* connected */
	int answered;       /* the node has answered as somebody it knows */
	uint64_t began_ms, used_ms;
	fzn_slip_reader_t reader;
	fzn_bearer_join_t join;
	fzn_bearer_slot_t slot;
	uint8_t unit[FZN_STREAM_UNIT];
	uint16_t link_id;
	size_t out_at, out_len;
	uint8_t out[OUT_MAX];
};

static uint64_t now_ms(void)
{
	struct timespec t;

	(void)clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u;
}

static void fd_ready(int fd)
{
	(void)fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
	(void)fcntl(fd, F_SETFD, FD_CLOEXEC);
}

static void tcp_ready(int fd)
{
	int on = 1;
	/* A WAY THAT DIED is noticed while somebody still waits on it, and no megabytes wait in
	 * the kernel behind a slow one. */
	unsigned gone_ms = 30000u, unsent = 32768u;

	fd_ready(fd);
	(void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
	(void)setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &gone_ms, sizeof(gone_ms));
	(void)setsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &unsent, sizeof(unsent));
}

static struct pollfd watched(int fd, int in, int out)
{
	const struct pollfd p = { .fd = fd, .events = (short)((in ? POLLIN : 0) | (out ? POLLOUT : 0)) };

	return p;
}

static struct conn *conn_new(int tcp, int udp)
{
	struct conn *c = calloc(1, sizeof(*c));

	if (!c)
		return NULL;
	c->tcp = tcp;
	c->udp = udp;
	c->began_ms = c->used_ms = now_ms();
	c->reader.buffer = c->unit;
	c->reader.cap = sizeof(c->unit);
	c->join.held = &c->slot;
	c->join.n_held = 1u;
	c->join.unit = FZN_STREAM_UNIT;
	return c;
}

static void conn_end(struct conn *c)
{
	if (c->tcp >= 0)
		(void)close(c->tcp);
	if (c->udp >= 0)
		(void)close(c->udp);
	free(c);
}

/* ONE PIECE INTO WHAT WAITS TO GO. Dropped whole where there is no room. */
static int out_put(void *ctx, const uint8_t *bytes, size_t len)
{
	struct conn *c = ctx;
	uint8_t coded[CODED_MAX];
	const size_t n = fzn_slip_encode(bytes, len, coded, sizeof(coded));

	if (!n)
		return 0;
	if (c->out_at + c->out_len + n > OUT_MAX) {
		memmove(c->out, c->out + c->out_at, c->out_len);
		c->out_at = 0;
	}
	if (c->out_len + n > OUT_MAX)
		return 0;
	memcpy(c->out + c->out_at + c->out_len, coded, n);
	c->out_len += n;
	return 1;
}

/* 0 where the connection is gone. */
static int out_go(struct conn *c)
{
	while (c->up && c->out_len) {
		const ssize_t n = send(c->tcp, c->out + c->out_at, c->out_len, MSG_NOSIGNAL);

		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
			return errno == EAGAIN || errno == EWOULDBLOCK;
		c->out_at += (size_t)n;
		c->out_len -= (size_t)n;
	}
	if (!c->out_len)
		c->out_at = 0;
	return 1;
}

/* A FRAME FROM THE NODE, towards the stream. */
static int frame_out(struct conn *c, const uint8_t *frame, size_t len)
{
	const fzn_bearer_t b = { .ctx = c, .unit = FZN_STREAM_UNIT, .send = out_put };

	(void)fzn_bearer_send(&b, c->link_id++, frame, len);
	c->used_ms = now_ms();
	return out_go(c);
}

/* WHAT CAME ON THE STREAM, each frame whole towards the node: 0 where it has ended. At most
 * one buffer a turn, so one connection does not keep the others waiting. */
static int stream_in(struct conn *c, int udp_fd)
{
	uint8_t bytes[16384];
	const ssize_t n = recv(c->tcp, bytes, sizeof(bytes), 0);
	ssize_t i;

	if (n < 0)
		return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
	if (n == 0)
		return 0;
	for (i = 0; i < n; i++) {
		const uint8_t *frame = NULL;
		const size_t len = fzn_slip_feed(&c->reader, bytes[i]);
		const size_t whole = len ? fzn_bearer_take(&c->join, c->unit, len, &frame) : 0u;

		if (!whole)
			continue;
		c->used_ms = now_ms();
		if (c->udp >= 0)
			(void)send(c->udp, frame, whole, MSG_NOSIGNAL);
		else
			(void)sendto(udp_fd, frame, whole, MSG_NOSIGNAL, (struct sockaddr *)&c->from, c->from_len);
	}
	return 1;
}

/* ---- the far end ------------------------------------------------------------------ */

int fzn_stream_listen(uint16_t port)
{
	struct sockaddr_in6 six;
	struct sockaddr_in four;
	int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0), on = 1, off = 0;

	memset(&six, 0, sizeof(six));
	six.sin6_family = AF_INET6;
	six.sin6_port = htons(port);
	if (fd >= 0) {
		(void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
		(void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
		if (bind(fd, (struct sockaddr *)&six, sizeof(six)) == 0 && listen(fd, 64) == 0) {
			fd_ready(fd);
			return fd;
		}
		(void)close(fd);
	}
	if ((fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)) < 0)
		return -1;
	memset(&four, 0, sizeof(four));
	four.sin_family = AF_INET;
	four.sin_port = htons(port);
	four.sin_addr.s_addr = htonl(INADDR_ANY);
	(void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
	if (bind(fd, (struct sockaddr *)&four, sizeof(four)) != 0 || listen(fd, 64) != 0) {
		const int why = errno;

		(void)close(fd);
		errno = why;
		return -1;
	}
	fd_ready(fd);
	return fd;
}

/* THE LAST TWO BYTES OF 127.90.x.y: the same for one far address while this runs, and not
 * to be chosen by whoever is there. An IPv6 host has its whole /64 to call from, so that is
 * what counts as one. */
static uint16_t far_mark(const struct sockaddr_storage *from, uint64_t seed)
{
	uint8_t b[8] = { 0 };
	uint64_t h = seed ^ 0xcbf29ce484222325u;
	size_t i;

	if (from->ss_family == AF_INET6) {
		const struct in6_addr *a = &((const struct sockaddr_in6 *)from)->sin6_addr;

		memcpy(b, a->s6_addr + (IN6_IS_ADDR_V4MAPPED(a) ? 8 : 0), 8u);
	} else {
		memcpy(b, &((const struct sockaddr_in *)from)->sin_addr, 4u);
	}
	for (i = 0; i < sizeof(b); i++) {
		h = (h ^ b[i]) * 0x100000001b3u;
		h ^= h >> 29;
	}
	return (uint16_t)(h >> 32);
}

static int towards_node(const struct sockaddr_storage *from, uint64_t seed, uint16_t udp_port)
{
	const uint16_t mark = far_mark(from, seed);
	struct sockaddr_in here, node;
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	memset(&here, 0, sizeof(here));
	here.sin_family = AF_INET;
	here.sin_addr.s_addr = htonl(0x7f5a0000u | mark);
	node = here;
	node.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	node.sin_port = htons(udp_port);
	if (bind(fd, (struct sockaddr *)&here, sizeof(here)) != 0 || connect(fd, (struct sockaddr *)&node, sizeof(node)) != 0) {
		(void)close(fd);
		return -1;
	}
	fd_ready(fd);
	return fd;
}

void fzn_stream_serve(int listen_fd, uint16_t udp_port, int alive_fd, unsigned stranger_ms, int (*known)(const uint8_t *frame, size_t len))
{
	struct conn **all = NULL;
	struct pollfd *p = NULL;
	size_t n = 0, cap = 0, i;
	uint64_t seed = 0;
	int random = open("/dev/urandom", O_RDONLY | O_CLOEXEC);

	if (random < 0 || read(random, &seed, sizeof(seed)) != (ssize_t)sizeof(seed))
		seed = now_ms() * 0x9e3779b97f4a7c15u;
	if (random >= 0)
		(void)close(random);
	for (;;) {
		uint64_t now;
		size_t polled;

		if (n == cap) {
			const size_t more = cap ? cap * 2u : 16u;
			struct conn **a = realloc(all, more * sizeof(*a));
			struct pollfd *q;

			if (a)
				all = a;
			q = a ? realloc(p, (2u + 2u * more) * sizeof(*q)) : NULL;
			if (q)
				p = q;
			if (!q) {
				if (!p)
					break;
			} else {
				cap = more;
			}
		}
		p[0] = watched(alive_fd, 1, 0);
		p[1] = watched(n < cap ? listen_fd : -1, 1, 0);
		for (i = 0; i < n; i++) {
			p[2u + 2u * i] = watched(all[i]->tcp, 1, all[i]->out_len != 0);
			p[3u + 2u * i] = watched(all[i]->udp, 1, 0);
		}
		polled = n;
		if (poll(p, (nfds_t)(2u + 2u * n), stranger_ms < 20000u ? (int)(stranger_ms / 4u) : 5000) < 0 && errno != EINTR)
			break;
		if (p[0].revents)
			break;
		now = now_ms();
		/* FROM THE LAST, as one ended gives its place to the last. */
		for (i = polled; i-- > 0;) {
			struct conn *c = all[i];
			int stands = 1;

			if (p[2u + 2u * i].revents & (POLLIN | POLLHUP | POLLERR))
				stands = stream_in(c, -1);
			if (stands && (p[2u + 2u * i].revents & POLLOUT))
				stands = out_go(c);
			if (stands && p[3u + 2u * i].revents) {
				uint8_t frame[FZN_BEARER_FRAME_MAX + 1u];
				unsigned k;

				for (k = 0; k < 32u && stands; k++) {
					const ssize_t got = recv(c->udp, frame, sizeof(frame), 0);

					if (got <= 0)
						break;
					c->answered |= !known || known(frame, (size_t)got);
					if ((size_t)got <= FZN_BEARER_FRAME_MAX)
						stands = frame_out(c, frame, (size_t)got);
				}
			}
			if (stands && (c->answered ? now - c->used_ms > FZN_STREAM_IDLE_MS && now > c->used_ms
			                           : now - c->began_ms > stranger_ms && now > c->began_ms))
				stands = 0;
			if (!stands) {
				conn_end(c);
				all[i] = all[--n];
			}
		}
		if (p[1].revents) {
			struct sockaddr_storage from;
			socklen_t len = sizeof(from);
			int fd = accept(listen_fd, (struct sockaddr *)&from, &len), udp = -1;

			if (fd < 0 && (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM)) {
				size_t oldest = n;

				for (i = 0; i < n; i++)
					if (!all[i]->answered && (oldest == n || all[i]->began_ms < all[oldest]->began_ms))
						oldest = i;
				if (oldest < n) {
					conn_end(all[oldest]);
					all[oldest] = all[--n];
				} else {
					/* EVERY ONE IS SOMEBODY'S: the next waits its turn. */
					(void)poll(p, 1u, 200);
				}
			} else if (fd >= 0) {
				struct conn *c = NULL;

				if ((udp = towards_node(&from, seed, udp_port)) >= 0 && (c = conn_new(fd, udp)) != NULL) {
					tcp_ready(fd);
					c->up = 1;
					all[n++] = c;
				} else {
					if (udp >= 0)
						(void)close(udp);
					(void)close(fd);
				}
			}
		}
	}
	for (i = 0; i < n; i++)
		conn_end(all[i]);
	free(all);
	free(p);
}

/* ---- this end --------------------------------------------------------------------- */

/* BEGUN, and finished by the loop. NULL where it cannot even begin. */
static struct conn *dialled(const struct addrinfo *to)
{
	int fd = socket(to->ai_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
	struct conn *c;

	if (fd < 0)
		return NULL;
	tcp_ready(fd);
	if (connect(fd, to->ai_addr, to->ai_addrlen) != 0 && errno != EINPROGRESS) {
		(void)close(fd);
		return NULL;
	}
	if (!(c = conn_new(fd, -1)))
		(void)close(fd);
	return c;
}

void fzn_stream_reach(int udp_fd, const char *host, uint16_t port, int alive_fd)
{
	struct conn *all[FZN_STREAM_SENDERS_MAX];
	struct addrinfo hints, *to = NULL;
	char service[8];
	size_t n = 0, i;
	uint64_t failed_ms = 0;

	memset(&hints, 0, sizeof(hints));
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
	(void)snprintf(service, sizeof(service), "%u", (unsigned)port);
	if (getaddrinfo(host, service, &hints, &to) != 0 || !to)
		return;
	fd_ready(udp_fd);
	for (;;) {
		struct pollfd p[2u + FZN_STREAM_SENDERS_MAX];
		uint64_t now;
		unsigned k;

		p[0] = watched(alive_fd, 1, 0);
		p[1] = watched(udp_fd, 1, 0);
		for (i = 0; i < n; i++)
			p[2u + i] = watched(all[i]->tcp, all[i]->up, all[i]->out_len || !all[i]->up);
		if (poll(p, (nfds_t)(2u + n), 5000) < 0 && errno != EINTR)
			break;
		if (p[0].revents)
			break;
		now = now_ms();
		for (i = n; i-- > 0;) {
			struct conn *c = all[i];
			int stands = 1;

			if (!c->up && p[2u + i].revents) {
				int why = 0;
				socklen_t len = sizeof(why);

				(void)getsockopt(c->tcp, SOL_SOCKET, SO_ERROR, &why, &len);
				if (why) {
					failed_ms = now;
					stands = 0;
				} else {
					c->up = 1;
					stands = out_go(c);
				}
			} else if (p[2u + i].revents & (POLLIN | POLLHUP | POLLERR)) {
				stands = stream_in(c, udp_fd);
			}
			if (stands && c->up && (p[2u + i].revents & POLLOUT))
				stands = out_go(c);
			if (stands && now > c->used_ms && now - c->used_ms > FZN_STREAM_IDLE_MS)
				stands = 0;
			if (!stands) {
				conn_end(c);
				all[i] = all[--n];
			}
		}
		for (k = 0; p[1].revents && k < 64u; k++) {
			uint8_t frame[FZN_BEARER_FRAME_MAX + 1u];
			struct sockaddr_storage from;
			socklen_t len = sizeof(from);
			const ssize_t got = recvfrom(udp_fd, frame, sizeof(frame), 0, (struct sockaddr *)&from, &len);

			if (got <= 0)
				break;
			if ((size_t)got > FZN_BEARER_FRAME_MAX)
				continue;
			for (i = 0; i < n && (all[i]->from_len != len || memcmp(&all[i]->from, &from, len) != 0); i++)
				;
			if (i == n) {
				struct conn *c;

				if (failed_ms && now - failed_ms < FZN_STREAM_RETRY_MS)
					continue;
				if (n == FZN_STREAM_SENDERS_MAX) {
					size_t oldest = 0;

					for (i = 1; i < n; i++)
						if (all[i]->used_ms < all[oldest]->used_ms)
							oldest = i;
					conn_end(all[oldest]);
					all[oldest] = all[--n];
				}
				if (!(c = dialled(to))) {
					failed_ms = now;
					continue;
				}
				memcpy(&c->from, &from, len);
				c->from_len = len;
				i = n;
				all[n++] = c;
			}
			if (!frame_out(all[i], frame, (size_t)got)) {
				conn_end(all[i]);
				all[i] = all[--n];
			}
		}
	}
	for (i = 0; i < n; i++)
		conn_end(all[i]);
	freeaddrinfo(to);
}
