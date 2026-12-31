/* The datagram transport over loopback: a real socket per family, a frame
 * pushed through and compared, and the two refusals that keep a frame whole
 * -- an oversize send and a truncated receive -- driven at their boundary.
 * No daemon, no seal: this exercises udp.c alone, the way network_test
 * exercises the pipeline above it. */

#include "udp.h"
#include "frame.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>

/* FZN_UDP_DATAGRAM_MAX is the transport's own name for the sealed-frame
 * maximum; pin it against the generated layout so the two cannot drift. */
_Static_assert(FZN_UDP_DATAGRAM_MAX == SITU_FZN_FRAME_SIZE_MAX,
               "datagram max out of step with the generated frame size");

static int checks;
static int failures;

static void ok(int cond, const char *what)
{
	checks++;
	if (!cond) {
		failures++;
		printf("  FAIL udp_test.c: %s\n", what);
	}
}

/* The ephemeral port the kernel gave a bound socket, read straight from the
 * socket so the test needs no fixed port and cannot collide with anything. */
static uint16_t local_port(int fd, int family)
{
	struct sockaddr_storage ss;
	socklen_t len = sizeof(ss);

	if (getsockname(fd, (struct sockaddr *)&ss, &len) != 0)
		return 0;
	if (family == AF_INET)
		return ntohs(((struct sockaddr_in *)&ss)->sin_port);
	return ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
}

/* A receive timeout so a blocking recv can never hang the suite: if a
 * sabotage breaks the send a roundtrip depends on, the paired recv returns
 * rather than waiting forever for a datagram that will not come. */
static void arm_timeout(int fd)
{
	struct timeval tv;

	tv.tv_sec = 2;
	tv.tv_usec = 0;
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

/* Bind a receiver and a sender on `loop`, send `len` bytes of a pattern one
 * way, and assert the bytes arrive whole with a sender address attached. */
static void roundtrip(int family, const char *loop, size_t len)
{
	int rfd = -1, sfd = -1;
	fzn_udp_addr_t to, from;
	uint8_t out[FZN_UDP_DATAGRAM_MAX];
	uint8_t in[FZN_UDP_DATAGRAM_MAX];
	size_t got = 0, i;
	uint16_t port;

	for (i = 0; i < len; i++)
		out[i] = (uint8_t)(i * 7 + 1);

	ok(fzn_udp_bind(family, loop, 0, &rfd) == FZN_UDP_OK,
	   "receiver binds");
	arm_timeout(rfd);
	ok(fzn_udp_bind(family, loop, 0, &sfd) == FZN_UDP_OK,
	   "sender binds");
	port = local_port(rfd, family);
	ok(port != 0, "receiver has a port");
	ok(fzn_udp_resolve(family, loop, port, &to) == FZN_UDP_OK,
	   "numeric address resolves");
	ok(fzn_udp_send(sfd, &to, out, len) == FZN_UDP_OK,
	   "frame sends");
	memset(&from, 0, sizeof(from));
	ok(fzn_udp_recv(rfd, in, sizeof(in), &got, &from) == FZN_UDP_OK,
	   "frame receives");
	ok(got == len, "length preserved");
	ok(memcmp(in, out, len) == 0, "bytes preserved");
	ok(from.len != 0, "sender address carried back");

	fzn_udp_close(rfd);
	fzn_udp_close(sfd);
}

/* THE MARK AS RECEIVED, sec 1110: a datagram sent marked EF arrives with that
 * DSCP in its header, and one sent unmarked with none; read by recvmsg with
 * IP_RECVTOS (IPV6_RECVTCLASS for v6). -1 when the mark could not be read. */
static int received_dscp(int family, const char *loop, uint8_t dscp)
{
	int rfd = -1, sfd = -1, on = 1, got = -1;
	fzn_udp_addr_t to;
	uint8_t frame[8] = { 1, 2, 3, 4, 5, 6, 7, 8 }, in[64];
	union {
		struct cmsghdr head;
		uint8_t room[CMSG_SPACE(sizeof(int)) * 2];
	} control;
	struct iovec io = { in, sizeof(in) };
	struct msghdr msg;
	struct cmsghdr *c;

	if (fzn_udp_bind(family, loop, 0, &rfd) != FZN_UDP_OK
	    || fzn_udp_bind(family, loop, 0, &sfd) != FZN_UDP_OK)
		goto out;
	arm_timeout(rfd);
	if (family == AF_INET6 ? setsockopt(rfd, IPPROTO_IPV6, IPV6_RECVTCLASS, &on, sizeof(on))
	                       : setsockopt(rfd, IPPROTO_IP, IP_RECVTOS, &on, sizeof(on)))
		goto out;
	if (fzn_udp_resolve(family, loop, local_port(rfd, family), &to) != FZN_UDP_OK
	    || fzn_udp_send_marked(sfd, &to, frame, sizeof(frame), dscp) != FZN_UDP_OK)
		goto out;
	memset(&msg, 0, sizeof(msg));
	msg.msg_iov = &io;
	msg.msg_iovlen = 1;
	msg.msg_control = control.room;
	msg.msg_controllen = sizeof(control.room);
	if (recvmsg(rfd, &msg, 0) != (ssize_t)sizeof(frame))
		goto out;
	for (c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
		int v = 0;

		if ((c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TOS)
		    || (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_TCLASS)) {
			/* v4 carries one byte, v6 an int. */
			if (c->cmsg_level == IPPROTO_IP)
				v = *(const uint8_t *)CMSG_DATA(c);
			else
				memcpy(&v, CMSG_DATA(c), sizeof(v));
			got = (v >> 2) & 63;
		}
	}
out:
	if (rfd >= 0)
		fzn_udp_close(rfd);
	if (sfd >= 0)
		fzn_udp_close(sfd);
	return got;
}

int main(void)
{
	int rfd = -1, sfd = -1, flags;
	fzn_udp_addr_t to, from;
	uint8_t big[FZN_UDP_DATAGRAM_MAX + 1];
	uint8_t small[16];
	size_t got = 0;
	uint16_t port;

	/* v4 and v6 loopback, a small frame and the exact maximum -- the
	 * upper boundary of what one datagram carries. */
	roundtrip(AF_INET, "127.0.0.1", 64);
	roundtrip(AF_INET, "127.0.0.1", FZN_UDP_DATAGRAM_MAX);
	roundtrip(AF_INET6, "::1", 64);
	roundtrip(AF_INET6, "::1", FZN_UDP_DATAGRAM_MAX);

	/* MARKED EF, sec 1110: the DSCP reaches the wire on this datagram, and an
	 * unmarked send carries none; past 63 is no DSCP. */
	ok(received_dscp(AF_INET, "127.0.0.1", FZN_UDP_DSCP_EF) == 46, "a v4 datagram marked EF arrived EF");
	ok(received_dscp(AF_INET6, "::1", FZN_UDP_DSCP_EF) == 46, "a v6 datagram marked EF arrived EF");
	ok(received_dscp(AF_INET, "127.0.0.1", 0) == 0, "an unmarked v4 datagram arrived marked");
	/* AND READ BACK BY THE LIBRARY, sec 1112: fzn_udp_recv_marked reports it. */
	{
		int r = -1, w = -1;
		fzn_udp_addr_t a;
		uint8_t f[4] = { 9, 9, 9, 9 }, in[16], d = 99;
		size_t n = 0;

		ok(fzn_udp_bind(AF_INET, "127.0.0.1", 0, &r) == FZN_UDP_OK
		           && fzn_udp_bind(AF_INET, "127.0.0.1", 0, &w) == FZN_UDP_OK
		           && fzn_udp_read_marks(r) == FZN_UDP_OK
		           && fzn_udp_resolve(AF_INET, "127.0.0.1", local_port(r, AF_INET), &a) == FZN_UDP_OK,
		   "fixture: two sockets, marks read on one");
		arm_timeout(r);
		ok(fzn_udp_send_marked(w, &a, f, sizeof(f), FZN_UDP_DSCP_AF41) == FZN_UDP_OK
		           && fzn_udp_recv_marked(r, in, sizeof(in), &n, NULL, &d) == FZN_UDP_OK && n == 4
		           && d == FZN_UDP_DSCP_AF41,
		   "a datagram marked AF41 was not read back as AF41");
		ok(fzn_udp_send(w, &a, f, sizeof(f)) == FZN_UDP_OK
		           && fzn_udp_recv_marked(r, in, sizeof(in), &n, NULL, &d) == FZN_UDP_OK && d == 0,
		   "an unmarked datagram was read back marked");
		fzn_udp_close(r);
		fzn_udp_close(w);
	}
	{
		fzn_udp_addr_t a;
		uint8_t one = 1;

		ok(fzn_udp_resolve(AF_INET, "127.0.0.1", 9u, &a) == FZN_UDP_OK
		           && fzn_udp_send_marked(0, &a, &one, 1, 64) == FZN_UDP_ERR_MALFORMED,
		   "a DSCP past 63 was sent");
	}

	/* AN ADDRESS BACK TO TEXT, sec 621: both families, the port in host
	 * order, and an address of neither family refused. */
	{
		fzn_udp_addr_t a;
		char host[FZN_UDP_HOST_MAX];
		uint16_t p = 0;

		ok(fzn_udp_resolve(AF_INET, "192.0.2.7", 47001u, &a) == FZN_UDP_OK
		           && fzn_udp_addr_text(&a, host, &p) == FZN_UDP_OK
		           && strcmp(host, "192.0.2.7") == 0 && p == 47001u,
		   "a v4 address read back as itself");
		ok(fzn_udp_resolve(AF_INET6, "2001:db8::5", 258u, &a) == FZN_UDP_OK
		           && fzn_udp_addr_text(&a, host, &p) == FZN_UDP_OK
		           && strcmp(host, "2001:db8::5") == 0 && p == 258u,
		   "a v6 address read back as itself, its port in host order");
		memset(&a, 0, sizeof(a));
		a.len = 16u;
		ok(fzn_udp_addr_text(&a, host, &p) == FZN_UDP_ERR_ADDR,
		   "an address of no family read as one");
	}

	/* BROADCAST LET, sec 624: the socket's own option turned on, so a
	 * LAN probe to a broadcast address is not refused by the kernel. */
	{
		int fd = -1, on = 0;
		socklen_t on_len = sizeof(on);

		ok(fzn_udp_bind(AF_INET, "127.0.0.1", 0, &fd) == FZN_UDP_OK
		           && fzn_udp_broadcast(fd) == FZN_UDP_OK
		           && getsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, &on_len) == 0 && on,
		   "a socket let broadcast cannot");
		ok(fzn_udp_broadcast(-1) != FZN_UDP_OK, "no socket let broadcast");
		if (fd >= 0)
			fzn_udp_close(fd);
	}

	/* THE PORT BOUND, sec 687: the system's choice for port 0, and that
	 * same port asked for again once the first socket has let it go. */
	{
		int fd = -1, again = -1;
		uint16_t chosen = 0, read_back = 0;

		ok(fzn_udp_bind(AF_INET, "127.0.0.1", 0, &fd) == FZN_UDP_OK
		           && fzn_udp_local_port(fd, &chosen) == FZN_UDP_OK && chosen != 0u,
		   "the port the system chose was not read back");
		if (fd >= 0)
			fzn_udp_close(fd);
		ok(fzn_udp_bind(AF_INET, "127.0.0.1", chosen, &again) == FZN_UDP_OK
		           && fzn_udp_local_port(again, &read_back) == FZN_UDP_OK && read_back == chosen,
		   "a port asked for was not the one read back");
		if (again >= 0)
			fzn_udp_close(again);
		ok(fzn_udp_local_port(-1, &read_back) == FZN_UDP_ERR_MALFORMED,
		   "no socket was read for a port");
	}

	/* WHERE THIS MACHINE SPEAKS FROM, sec 1907: an address of its own, or that it has no
	 * way out, as in a container with no network. */
	{
		char out[FZN_UDP_HOST_MAX] = "", again[FZN_UDP_HOST_MAX] = "";
		const fzn_udp_err_t way = fzn_udp_way_out(out);
		int fd = -1;

		ok(way == FZN_UDP_OK ? fzn_udp_bind(AF_INET, out, 0, &fd) == FZN_UDP_OK && strcmp(out, "0.0.0.0") != 0 && strcmp(out, "192.0.2.1") != 0
		                     : way == FZN_UDP_ERR_ADDR && !out[0],
		   "where this machine speaks from is no address of its own");
		if (fd >= 0)
			fzn_udp_close(fd);
		ok(fzn_udp_way_out(again) == way && !strcmp(out, again), "it moved between one look and the next");
		ok(fzn_udp_way_out(NULL) == FZN_UDP_ERR_ADDR, "nowhere to say it");
		ok(fzn_udp_way_to("127.0.0.1", out) == FZN_UDP_OK && !strcmp(out, "127.0.0.1"), "no way to this very machine");
		ok(fzn_udp_way_to("nowhere at all", out) == FZN_UDP_ERR_ADDR, "a way to no address");
		ok(fzn_udp_way_to(NULL, out) == FZN_UDP_ERR_ADDR, "a way to nothing");
	}

	/* Oversize send: one byte past the maximum is refused, not
	 * fragmented. The exact maximum went through above, so the two
	 * together pin the boundary. */
	memset(big, 0xa5, sizeof(big));
	ok(fzn_udp_bind(AF_INET, "127.0.0.1", 0, &sfd) == FZN_UDP_OK,
	   "sender binds for the refusals");
	ok(fzn_udp_resolve(AF_INET, "127.0.0.1", 9, &to) == FZN_UDP_OK,
	   "discard address resolves");
	ok(fzn_udp_send(sfd, &to, big, FZN_UDP_DATAGRAM_MAX + 1) ==
	   FZN_UDP_ERR_OVERSIZED,
	   "one past the maximum is refused");
	ok(fzn_udp_send(sfd, &to, big, 0) == FZN_UDP_ERR_MALFORMED,
	   "a zero-length frame is refused");

	/* Truncated receive: a maximum-sized datagram into a tiny buffer is
	 * refused rather than handed back as a short frame. */
	ok(fzn_udp_bind(AF_INET, "127.0.0.1", 0, &rfd) == FZN_UDP_OK,
	   "receiver binds for truncation");
	arm_timeout(rfd);
	port = local_port(rfd, AF_INET);
	ok(fzn_udp_resolve(AF_INET, "127.0.0.1", port, &to) == FZN_UDP_OK,
	   "truncation target resolves");
	ok(fzn_udp_send(sfd, &to, big, FZN_UDP_DATAGRAM_MAX) == FZN_UDP_OK,
	   "a full datagram sends");
	ok(fzn_udp_recv(rfd, small, sizeof(small), &got, &from) ==
	   FZN_UDP_ERR_TRUNCATED,
	   "an oversize datagram is refused, not truncated");

	/* No DNS: a hostname does not resolve. */
	ok(fzn_udp_resolve(AF_INET, "localhost", 80, &to) ==
	   FZN_UDP_ERR_ADDR,
	   "a hostname is refused, not looked up");
	ok(fzn_udp_resolve(AF_INET, "example.com", 80, &to) ==
	   FZN_UDP_ERR_ADDR,
	   "a second hostname is refused");

	/* Malformed arguments across the surface. */
	ok(fzn_udp_bind(AF_UNIX, NULL, 0, &rfd) == FZN_UDP_ERR_MALFORMED,
	   "a non-IP family is refused");
	ok(fzn_udp_bind(AF_INET, NULL, 0, NULL) == FZN_UDP_ERR_MALFORMED,
	   "bind needs somewhere to put the fd");
	ok(fzn_udp_resolve(AF_INET, NULL, 0, &to) == FZN_UDP_ERR_MALFORMED,
	   "resolve needs a host");
	ok(fzn_udp_send(-1, &to, small, 4) == FZN_UDP_ERR_MALFORMED,
	   "send needs a descriptor");
	ok(fzn_udp_recv(rfd, small, 0, &got, &from) == FZN_UDP_ERR_MALFORMED,
	   "recv needs room");

	/* Non-blocking with nothing queued reports AGAIN, not a failure. */
	flags = fcntl(rfd, F_GETFL);
	ok(flags >= 0 && fcntl(rfd, F_SETFL, flags | O_NONBLOCK) == 0,
	   "receiver goes non-blocking");
	ok(fzn_udp_recv(rfd, small, sizeof(small), &got, &from) ==
	   FZN_UDP_ERR_AGAIN,
	   "an empty non-blocking receive reports AGAIN");

	fzn_udp_close(rfd);
	fzn_udp_close(sfd);

	printf("udp_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
