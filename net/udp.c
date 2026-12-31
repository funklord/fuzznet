/* See udp.h. */

#include "udp.h"
#include "bearer.h"
#include "../fault/fault.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

/* MSG_TRUNC's "report the true length" behaviour on a datagram is Linux's.
 * Where it is absent, fall back to 0 (a no-op flag): a caller passing a
 * frame-sized buffer cannot then be handed a truncated legitimate frame,
 * because none is larger than the buffer. */
#ifndef MSG_TRUNC
#define MSG_TRUNC 0
#endif

/* The opaque address is exactly a sockaddr_storage. Refuse to build if the
 * platform's is larger, rather than silently truncate an address. */
_Static_assert(sizeof(struct sockaddr_storage) <=
               sizeof(((fzn_udp_addr_t *)0)->storage),
               "fzn_udp_addr storage smaller than sockaddr_storage");

/* Close-on-exec without SOCK_CLOEXEC, which is not POSIX. */
static int set_cloexec(int fd)
{
	int flags = fcntl(fd, F_GETFD);

	if (flags < 0)
		return -1;
	return fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
}

fzn_udp_err_t fzn_udp_bind(int family, const char *addr, uint16_t port,
                           int *out_fd)
{
	struct sockaddr_storage ss;
	socklen_t sslen;
	int fd;

	if (!out_fd)
		return FZN_UDP_ERR_MALFORMED;
	if (family != AF_INET && family != AF_INET6)
		return FZN_UDP_ERR_MALFORMED;

	memset(&ss, 0, sizeof(ss));
	if (family == AF_INET) {
		struct sockaddr_in *v4 = (struct sockaddr_in *)&ss;
		v4->sin_family = AF_INET;
		v4->sin_port = htons(port);
		if (!addr)
			v4->sin_addr.s_addr = htonl(INADDR_ANY);
		else if (inet_pton(AF_INET, addr, &v4->sin_addr) != 1)
			return FZN_UDP_ERR_ADDR;
		sslen = sizeof(*v4);
	} else {
		struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&ss;
		v6->sin6_family = AF_INET6;
		v6->sin6_port = htons(port);
		if (!addr)
			v6->sin6_addr = in6addr_any;
		else if (inet_pton(AF_INET6, addr, &v6->sin6_addr) != 1)
			return FZN_UDP_ERR_ADDR;
		sslen = sizeof(*v6);
	}

	fd = socket(family, SOCK_DGRAM, 0);
	if (fd < 0)
		return FZN_UDP_ERR_SYSTEM;
	if (set_cloexec(fd) != 0) {
		close(fd);
		return FZN_UDP_ERR_SYSTEM;
	}

	/* An AF_INET6 socket carries v4 too by default on many systems,
	 * through v4-mapped addresses. Refuse that: a node opens one socket
	 * per family (udp.h), and an overlap makes which socket a v4 packet
	 * lands on a platform default rather than the caller's choice. */
	if (family == AF_INET6) {
		int on = 1;
		if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on,
		               sizeof(on)) != 0) {
			close(fd);
			return FZN_UDP_ERR_SYSTEM;
		}
	}

	if (bind(fd, (const struct sockaddr *)&ss, sslen) != 0) {
		close(fd);
		return FZN_UDP_ERR_SYSTEM;
	}

	*out_fd = fd;
	return FZN_UDP_OK;
}

fzn_udp_err_t fzn_udp_resolve(int family, const char *host, uint16_t port,
                              fzn_udp_addr_t *out)
{
	if (!host || !out)
		return FZN_UDP_ERR_MALFORMED;
	if (family != AF_INET && family != AF_INET6)
		return FZN_UDP_ERR_MALFORMED;

	memset(out, 0, sizeof(*out));
	if (family == AF_INET) {
		struct sockaddr_in v4;

		memset(&v4, 0, sizeof(v4));
		v4.sin_family = AF_INET;
		v4.sin_port = htons(port);
		if (inet_pton(AF_INET, host, &v4.sin_addr) != 1)
			return FZN_UDP_ERR_ADDR;
		memcpy(out->storage, &v4, sizeof(v4));
		out->len = sizeof(v4);
	} else {
		struct sockaddr_in6 v6;

		memset(&v6, 0, sizeof(v6));
		v6.sin6_family = AF_INET6;
		v6.sin6_port = htons(port);
		if (inet_pton(AF_INET6, host, &v6.sin6_addr) != 1)
			return FZN_UDP_ERR_ADDR;
		memcpy(out->storage, &v6, sizeof(v6));
		out->len = sizeof(v6);
	}
	return FZN_UDP_OK;
}

/* ONE DATAGRAM, as sent: the send itself, the faults below aside. */
static fzn_udp_err_t send_one(int fd, const fzn_udp_addr_t *to, const uint8_t *frame, size_t len,
                              uint8_t dscp)
{
	ssize_t n;
	union {
		struct cmsghdr head;
		uint8_t room[CMSG_SPACE(sizeof(int))];
	} control;
	struct iovec io;
	struct msghdr msg;

	/* THE MARK ON THIS DATAGRAM ALONE, as ancillary data: the TOS byte is the
	 * DSCP above two ECN bits, which are left 0. */
	memset(&msg, 0, sizeof(msg));
	io.iov_base = (void *)frame;
	io.iov_len = len;
	msg.msg_name = (void *)to->storage;
	msg.msg_namelen = (socklen_t)to->len;
	msg.msg_iov = &io;
	msg.msg_iovlen = 1;
	if (dscp) {
		const struct sockaddr *sa = (const struct sockaddr *)to->storage;
		int tos = (int)dscp << 2;

		memset(&control, 0, sizeof(control));
		msg.msg_control = control.room;
		msg.msg_controllen = sizeof(control.room);
		control.head.cmsg_len = CMSG_LEN(sizeof(int));
		control.head.cmsg_level = sa->sa_family == AF_INET6 ? IPPROTO_IPV6 : IPPROTO_IP;
		control.head.cmsg_type = sa->sa_family == AF_INET6 ? IPV6_TCLASS : IP_TOS;
		memcpy(CMSG_DATA(&control.head), &tos, sizeof(tos));
	}
	for (;;) {
		n = sendmsg(fd, &msg, 0);
		if (n >= 0)
			break;
		if (errno == EINTR)
			continue;
		if (errno == EAGAIN || errno == EWOULDBLOCK)
			return FZN_UDP_ERR_AGAIN;
		return FZN_UDP_ERR_SYSTEM;
	}
	/* A datagram is sent whole or not at all; a short count is not the
	 * frame we were asked to send. */
	if ((size_t)n != len)
		return FZN_UDP_ERR_SYSTEM;
	return FZN_UDP_OK;
}

#ifdef FZN_TEST_FAULTS
/* ONE DATAGRAM HELD BACK, `fault/fault.h`: sent after the next. */
static struct {
	int fd;
	fzn_udp_addr_t to;
	uint8_t frame[FZN_UDP_DATAGRAM_MAX];
	size_t len;
} held;
#endif

#ifdef FZN_TEST_FAULTS
static unsigned port_to(const fzn_udp_addr_t *to)
{
	const struct sockaddr *const sa = (const struct sockaddr *)(const void *)to->storage;

	return sa->sa_family == AF_INET6 ? ntohs(((const struct sockaddr_in6 *)(const void *)sa)->sin6_port)
	                                 : ntohs(((const struct sockaddr_in *)(const void *)sa)->sin_port);
}
#endif

fzn_udp_err_t fzn_udp_send(int fd, const fzn_udp_addr_t *to,
                           const uint8_t *frame, size_t len)
{
	return fzn_udp_send_marked(fd, to, frame, len, 0u);
}

fzn_udp_err_t fzn_udp_send_marked(int fd, const fzn_udp_addr_t *to, const uint8_t *frame,
                                  size_t len, uint8_t dscp)
{
	fzn_udp_err_t err;

	if (fd < 0 || !to || !frame || len == 0 || dscp > 63u)
		return FZN_UDP_ERR_MALFORMED;
	if (to->len == 0 || to->len > sizeof(to->storage))
		return FZN_UDP_ERR_MALFORMED;
	/* One frame per datagram, never fragmented (udp.h). A frame the seal
	 * could not have produced is refused here rather than handed to IP
	 * to fragment. */
	if (len > FZN_UDP_DATAGRAM_MAX)
		return FZN_UDP_ERR_OVERSIZED;
#ifdef FZN_TEST_FAULTS
	/* NO WAY OUT, as with the wifi off: the call says so, where a datagram
	 * lost says nothing. */
	if (FZN_FAULT_REFUSE("udp.send")) {
		errno = ENETUNREACH;
		return FZN_UDP_ERR_SYSTEM;
	}
	switch (FZN_FAULT_DATAGRAM(port_to(to))) {
	case FZN_FAULT_DROP:
		return FZN_UDP_OK;
	case FZN_FAULT_TWICE:
		(void)send_one(fd, to, frame, len, dscp);
		break;
	case FZN_FAULT_HOLD:
		if (!held.len) {
			held.fd = fd;
			held.to = *to;
			memcpy(held.frame, frame, len);
			held.len = len;
			return FZN_UDP_OK;
		}
		break;
	case FZN_FAULT_SEND:
		break;
	}
#endif
	err = send_one(fd, to, frame, len, dscp);
#ifdef FZN_TEST_FAULTS
	if (held.len) {
		(void)send_one(held.fd, &held.to, held.frame, held.len, 0u);
		held.len = 0;
	}
#endif
	return err;
}

fzn_udp_err_t fzn_udp_read_marks(int fd)
{
	int on = 1, v4, v6;

	if (fd < 0)
		return FZN_UDP_ERR_MALFORMED;
	/* EITHER FAMILY'S, as the socket is one or the other (or both, a v6
	 * socket taking v4): one that does not apply is refused by the kernel and
	 * that refusal is no fault. */
	v4 = setsockopt(fd, IPPROTO_IP, IP_RECVTOS, &on, sizeof(on));
	v6 = setsockopt(fd, IPPROTO_IPV6, IPV6_RECVTCLASS, &on, sizeof(on));
	return v4 == 0 || v6 == 0 ? FZN_UDP_OK : FZN_UDP_ERR_SYSTEM;
}

static fzn_udp_err_t recv_with(int flags, int fd, uint8_t *buf, size_t cap, size_t *len,
                               fzn_udp_addr_t *from, uint8_t *dscp);

fzn_udp_err_t fzn_udp_recv(int fd, uint8_t *buf, size_t cap, size_t *len,
                           fzn_udp_addr_t *from)
{
	return recv_with(0, fd, buf, cap, len, from, NULL);
}

fzn_udp_err_t fzn_udp_recv_marked(int fd, uint8_t *buf, size_t cap, size_t *len,
                                  fzn_udp_addr_t *from, uint8_t *dscp)
{
	return recv_with(0, fd, buf, cap, len, from, dscp);
}

fzn_udp_err_t fzn_udp_recv_ready(int fd, uint8_t *buf, size_t cap, size_t *len,
                                 fzn_udp_addr_t *from, uint8_t *dscp)
{
	return recv_with(MSG_DONTWAIT, fd, buf, cap, len, from, dscp);
}

static fzn_udp_err_t recv_with(int flags, int fd, uint8_t *buf, size_t cap, size_t *len,
                               fzn_udp_addr_t *from, uint8_t *dscp)
{
	struct sockaddr_storage ss;
	socklen_t sslen;
	ssize_t n;
	union {
		struct cmsghdr head;
		uint8_t room[CMSG_SPACE(sizeof(int)) * 2];
	} control;
	struct iovec io;
	struct msghdr msg;
	struct cmsghdr *c;

	if (fd < 0 || !buf || !len || cap == 0)
		return FZN_UDP_ERR_MALFORMED;
	if (dscp)
		*dscp = 0;

	for (;;) {
		memset(&msg, 0, sizeof(msg));
		io.iov_base = buf;
		io.iov_len = cap;
		msg.msg_name = &ss;
		msg.msg_namelen = sizeof(ss);
		msg.msg_iov = &io;
		msg.msg_iovlen = 1;
		msg.msg_control = control.room;
		msg.msg_controllen = sizeof(control.room);
		/* MSG_TRUNC so a datagram larger than cap reports its true
		 * length rather than the copied prefix: a truncated frame is a
		 * different frame, and one an attacker can arrange, so it is
		 * refused below rather than parsed. */
		n = recvmsg(fd, &msg, MSG_TRUNC | flags);
		if (n >= 0)
			break;
		if (errno == EINTR)
			continue;
		if (errno == EAGAIN || errno == EWOULDBLOCK)
			return FZN_UDP_ERR_AGAIN;
		return FZN_UDP_ERR_SYSTEM;
	}

	if ((size_t)n > cap)
		return FZN_UDP_ERR_TRUNCATED;
	sslen = msg.msg_namelen;
	/* THE MARK, where the kernel reports one: v4 gives the TOS byte, v6 an
	 * int; the DSCP is its top six bits either way. */
	for (c = CMSG_FIRSTHDR(&msg); dscp && c; c = CMSG_NXTHDR(&msg, c)) {
		int v = -1;

		if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TOS)
			v = *(const uint8_t *)CMSG_DATA(c);
		else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_TCLASS)
			memcpy(&v, CMSG_DATA(c), sizeof(v));
		if (v >= 0)
			*dscp = (uint8_t)((v >> 2) & 63);
	}

	*len = (size_t)n;
	if (from) {
		memset(from, 0, sizeof(*from));
		if ((size_t)sslen > sizeof(from->storage))
			return FZN_UDP_ERR_SYSTEM;
		memcpy(from->storage, &ss, sslen);
		from->len = (unsigned int)sslen;
	}
	return FZN_UDP_OK;
}

void fzn_udp_close(int fd)
{
	if (fd >= 0)
		close(fd);
}

fzn_udp_err_t fzn_udp_addr_text(const fzn_udp_addr_t *addr, char host[FZN_UDP_HOST_MAX],
                                uint16_t *port)
{
	struct sockaddr_storage ss;

	if (!addr || !host || !port || addr->len > sizeof(ss))
		return FZN_UDP_ERR_MALFORMED;
	memset(&ss, 0, sizeof(ss));
	memcpy(&ss, addr->storage, addr->len);
	if (ss.ss_family == AF_INET && addr->len >= sizeof(struct sockaddr_in)) {
		const struct sockaddr_in *in = (const struct sockaddr_in *)&ss;

		if (!inet_ntop(AF_INET, &in->sin_addr, host, FZN_UDP_HOST_MAX))
			return FZN_UDP_ERR_ADDR;
		*port = ntohs(in->sin_port);
		return FZN_UDP_OK;
	}
	if (ss.ss_family == AF_INET6 && addr->len >= sizeof(struct sockaddr_in6)) {
		const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)&ss;

		if (!inet_ntop(AF_INET6, &in6->sin6_addr, host, FZN_UDP_HOST_MAX))
			return FZN_UDP_ERR_ADDR;
		*port = ntohs(in6->sin6_port);
		return FZN_UDP_OK;
	}
	return FZN_UDP_ERR_ADDR;
}

fzn_udp_err_t fzn_udp_way_to(const char *to, char out[FZN_UDP_HOST_MAX])
{
	fzn_udp_addr_t far, near;
	struct sockaddr_storage ss;
	socklen_t len = sizeof(ss);
	uint16_t port = 0;
	int fd = -1, ok;

	if (!to || !out || fzn_udp_resolve(AF_INET, to, 9u, &far) != FZN_UDP_OK || fzn_udp_bind(AF_INET, NULL, 0, &fd) != FZN_UDP_OK)
		return FZN_UDP_ERR_ADDR;
	/* OR THE KERNEL REFUSES everybody's address to a socket not said to send there. */
	(void)fzn_udp_broadcast(fd);
	ok = connect(fd, (const struct sockaddr *)far.storage, (socklen_t)far.len) == 0
	     && getsockname(fd, (struct sockaddr *)&ss, &len) == 0 && (size_t)len <= sizeof(near.storage);
	fzn_udp_close(fd);
	if (!ok)
		return FZN_UDP_ERR_ADDR;
	memcpy(near.storage, &ss, (size_t)len);
	near.len = len;
	return fzn_udp_addr_text(&near, out, &port);
}

fzn_udp_err_t fzn_udp_way_out(char out[FZN_UDP_HOST_MAX])
{
	/* AN ADDRESS NOBODY HAS (192.0.2.0/24 is for documents), so the way is the default one. */
	return fzn_udp_way_to("192.0.2.1", out);
}

fzn_udp_err_t fzn_udp_local_port(int fd, uint16_t *port)
{
	struct sockaddr_storage ss;
	socklen_t len = sizeof(ss);

	if (fd < 0 || !port)
		return FZN_UDP_ERR_MALFORMED;
	memset(&ss, 0, sizeof(ss));
	if (getsockname(fd, (struct sockaddr *)&ss, &len) != 0)
		return FZN_UDP_ERR_SYSTEM;
	if (ss.ss_family == AF_INET && len >= (socklen_t)sizeof(struct sockaddr_in)) {
		*port = ntohs(((const struct sockaddr_in *)&ss)->sin_port);
		return FZN_UDP_OK;
	}
	if (ss.ss_family == AF_INET6 && len >= (socklen_t)sizeof(struct sockaddr_in6)) {
		*port = ntohs(((const struct sockaddr_in6 *)&ss)->sin6_port);
		return FZN_UDP_OK;
	}
	return FZN_UDP_ERR_ADDR;
}

fzn_udp_err_t fzn_udp_broadcast(int fd)
{
	int on = 1;

	if (fd < 0)
		return FZN_UDP_ERR_MALFORMED;
	return setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof(on)) == 0 ? FZN_UDP_OK
	                                                                      : FZN_UDP_ERR_SYSTEM;
}

static int link_send(void *ctx, const uint8_t *bytes, size_t len)
{
	const fzn_udp_link_t *link = ctx;

	return fzn_udp_send(link->fd, &link->to, bytes, len) == FZN_UDP_OK;
}

static size_t link_recv(void *ctx, uint8_t *out, size_t cap, unsigned wait_ms)
{
	const fzn_udp_link_t *link = ctx;
	struct pollfd p;
	fzn_udp_addr_t from;
	size_t len = 0;

	p.fd = link->fd;
	p.events = POLLIN;
	p.revents = 0;
	if (poll(&p, 1, (int)wait_ms) <= 0 || fzn_udp_recv(link->fd, out, cap, &len, &from) != FZN_UDP_OK)
		return 0;
	return len;
}

void fzn_udp_bearer(struct fzn_bearer *bearer, fzn_udp_link_t *link)
{
	memset(bearer, 0, sizeof(*bearer));
	bearer->ctx = link;
	bearer->unit = FZN_BEARER_UNIT_MAX;
	bearer->whole = 1;
	bearer->send = link_send;
	bearer->recv = link_recv;
}
