/* net stream_test -- frames over TCP between two nodes' UDP ports, project.md sec 1898:
 * both loops as processes of their own, as the node runs them, over 127.0.0.1.
 *
 * BOUNDED: every wait is 5 s at most, an alarm ends the whole at 60, and both processes end
 * as this one does, the pipe they watch going with it.
 */
#define _POSIX_C_SOURCE 200809L

#include "../stream.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures;
static int checks;

#define CHECK(cond, what)                                                                      \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL stream_test.c:%d: %s\n", __LINE__, what);       \
		}                                                                              \
	} while (0)

static int udp_here(uint16_t *port)
{
	struct sockaddr_in a;
	socklen_t len = sizeof(a);
	int fd = socket(AF_INET, SOCK_DGRAM, 0);

	memset(&a, 0, sizeof(a));
	a.sin_family = AF_INET;
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (fd < 0 || bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0 || getsockname(fd, (struct sockaddr *)&a, &len) != 0)
		return -1;
	*port = ntohs(a.sin_port);
	return fd;
}

static uint16_t port_of(int fd)
{
	struct sockaddr_storage a;
	socklen_t len = sizeof(a);

	if (getsockname(fd, (struct sockaddr *)&a, &len) != 0)
		return 0;
	return ntohs(a.ss_family == AF_INET6 ? ((struct sockaddr_in6 *)&a)->sin6_port : ((struct sockaddr_in *)&a)->sin_port);
}

static int send_to(int fd, uint16_t port, const void *bytes, size_t len)
{
	struct sockaddr_in a;

	memset(&a, 0, sizeof(a));
	a.sin_family = AF_INET;
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	a.sin_port = htons(port);
	return sendto(fd, bytes, len, 0, (struct sockaddr *)&a, sizeof(a)) == (ssize_t)len;
}

/* ONE DATAGRAM within `ms`, its length or -1. */
static ssize_t heard(int fd, uint8_t *out, size_t cap, struct sockaddr_in *from, int ms)
{
	struct pollfd p = { fd, POLLIN, 0 };
	socklen_t len = sizeof(*from);

	if (poll(&p, 1u, ms) != 1)
		return -1;
	return recvfrom(fd, out, cap, 0, (struct sockaddr *)from, from ? &len : NULL);
}

static int says_known(const uint8_t *frame, size_t len)
{
	return len > 5u && !memcmp(frame, "known:", 6u);
}

static pid_t serve_begun(int listen_fd, uint16_t node, const int alive[2], unsigned stranger_ms)
{
	const pid_t pid = fork();

	if (pid == 0) {
		(void)close(alive[1]);
		fzn_stream_serve(listen_fd, node, alive[0], stranger_ms, says_known);
		_exit(0);
	}
	return pid;
}

/* `pid` ENDED BY ITSELF within five seconds; killed, so that nothing is left, where not. */
static int ended(pid_t pid)
{
	const struct timespec bit = { 0, 20000000 };
	int status = 0;
	unsigned i;

	for (i = 0; i < 250u; i++) {
		if (waitpid(pid, &status, WNOHANG) == pid)
			return WIFEXITED(status);
		(void)nanosleep(&bit, NULL);
	}
	(void)kill(pid, SIGKILL);
	(void)waitpid(pid, &status, 0);
	return 0;
}

int main(void)
{
	static uint8_t big[1168], got[2000];
	struct sockaddr_in from_one, from_two, from;
	int alive[2], node, one, two, way, listen_fd, again = 0;
	uint16_t node_port = 0, one_port = 0, two_port = 0, way_port = 0, tcp_port;
	pid_t far, near;
	size_t i, whole = 0;
	ssize_t n;

	(void)alarm(60u);
	for (i = 0; i < sizeof(big); i++)
		big[i] = (uint8_t)(i % 3u ? 0xc0u + i % 32u : i); /* what SLIP has to escape */
	CHECK(fzn_stream_is("127.90.3.4") && fzn_stream_is("::ffff:127.90.0.1") && !fzn_stream_is("127.0.0.1")
	              && !fzn_stream_is("10.127.90.1") && !fzn_stream_is(NULL),
	      "which addresses a stream's frames come from");

	node = udp_here(&node_port);
	one = udp_here(&one_port);
	two = udp_here(&two_port);
	way = udp_here(&way_port);
	listen_fd = fzn_stream_listen(0);
	tcp_port = listen_fd < 0 ? 0 : port_of(listen_fd);
	if (node < 0 || one < 0 || two < 0 || way < 0 || !tcp_port || pipe(alive) != 0) {
		fprintf(stderr, "stream_test: no sockets to test with\n");
		return 1;
	}

	/* NOBODY LISTENING YET, or so it seems to this end: what is sent is lost, as over UDP,
	 * and the way is found again later. */
	(void)close(listen_fd);
	near = fork();
	if (near == 0) {
		(void)close(alive[1]);
		fzn_stream_reach(way, "127.0.0.1", tcp_port, alive[0]);
		_exit(0);
	}
	(void)send_to(one, way_port, "lost", 4u);
	CHECK(heard(node, got, sizeof(got), NULL, 300) == -1, "a frame arrived where nobody listened");
	for (i = 0, again = -1; i < 20u && again < 0; i++)
		again = fzn_stream_listen(tcp_port);
	CHECK(again >= 0, "the port could not be listened on again");
	far = serve_begun(again, node_port, alive, FZN_STREAM_STRANGER_MS);
	(void)close(again);

	/* EACH SENDER IS ONE ADDRESS at the far node, and is answered at its own socket. */
	for (i = 0, n = -1; i < 10u && n < 0; i++) {
		(void)send_to(one, way_port, "from one", 8u);
		n = heard(node, got, sizeof(got), &from_one, 500);
	}
	CHECK(n == 8 && !memcmp(got, "from one", 8u), "a frame did not cross, once somebody listened");
	while (heard(node, got, sizeof(got), NULL, 100) > 0)
		;
	CHECK(send_to(two, way_port, big, sizeof(big)) && heard(node, got, sizeof(got), &from_two, 5000) == (ssize_t)sizeof(big)
	              && !memcmp(got, big, sizeof(big)),
	      "the largest frame did not cross whole");
	CHECK(from_one.sin_port != from_two.sin_port && from_one.sin_addr.s_addr == from_two.sin_addr.s_addr,
	      "two senders of one far address are not two ports of one address");
	{
		char text[INET_ADDRSTRLEN] = "";

		(void)inet_ntop(AF_INET, &from_one.sin_addr, text, sizeof(text));
		CHECK(fzn_stream_is(text), "a frame off a stream passes for this machine's own");
	}
	CHECK(sendto(node, "to two", 6u, 0, (struct sockaddr *)&from_two, sizeof(from_two)) == 6
	              && sendto(node, "to one", 6u, 0, (struct sockaddr *)&from_one, sizeof(from_one)) == 6,
	      "the node could not answer");
	CHECK(heard(one, got, sizeof(got), &from, 5000) == 6 && !memcmp(got, "to one", 6u) && ntohs(from.sin_port) == way_port,
	      "the first sender was not answered where it asked from");
	CHECK(heard(two, got, sizeof(got), &from, 5000) == 6 && !memcmp(got, "to two", 6u), "nor the second");

	/* IN NUMBERS, in order: nothing is lost that fits. */
	for (i = 0; i < 400u; i++) {
		big[0] = (uint8_t)i;
		big[1] = (uint8_t)(i >> 8);
		(void)send_to(one, way_port, big, sizeof(big));
		if (heard(node, got, sizeof(got), NULL, 5000) == (ssize_t)sizeof(big) && !memcmp(got, big, sizeof(big)))
			whole++;
	}
	CHECK(whole == 400u, "frames were lost or changed one at a time");

	/* A STRANGER'S BYTES reach the node as nothing, and the rest goes on. */
	{
		struct sockaddr_in a;
		int s = socket(AF_INET, SOCK_STREAM, 0);
		uint8_t junk[5000];

		memset(&a, 0, sizeof(a));
		a.sin_family = AF_INET;
		a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		a.sin_port = htons(tcp_port);
		for (i = 0; i < sizeof(junk); i++)
			junk[i] = (uint8_t)(i * 7u + 1u);
		memset(junk, 'G', 2000u);
		junk[2000] = 0xc0u;
		junk[2001] = 0x00u;
		junk[2002] = 0xc0u;
		CHECK(connect(s, (struct sockaddr *)&a, sizeof(a)) == 0 && send(s, junk, sizeof(junk), MSG_NOSIGNAL) > 0, "no stranger got in");
		(void)send_to(one, way_port, "after it", 8u);
		n = heard(node, got, sizeof(got), NULL, 5000);
		while (n > 0 && (n != 8 || memcmp(got, "after it", 8u) != 0))
			n = heard(node, got, sizeof(got), NULL, 1000);
		CHECK(n == 8, "a stranger's bytes stopped the rest");
		(void)close(s);
	}

	/* THE FAR END STARTED AGAIN: the way is found once more. */
	(void)kill(far, SIGKILL);
	(void)waitpid(far, NULL, 0);
	for (i = 0, again = -1; i < 20u && again < 0; i++)
		again = fzn_stream_listen(tcp_port);
	far = serve_begun(again, node_port, alive, FZN_STREAM_STRANGER_MS);
	(void)close(again);
	for (i = 0, n = -1; i < 12u && n < 0; i++) {
		(void)send_to(one, way_port, "once more", 9u);
		n = heard(node, got, sizeof(got), NULL, 500);
	}
	CHECK(n == 9 && !memcmp(got, "once more", 9u), "the way was not found again after the far end started again");

	/* A STRANGER THE NODE SAYS SOMETHING TO, sec 2276, that it says to anybody, is a stranger
	 * still and let go of in time; one it answers as somebody it knows stays. */
	{
		const int strange = fzn_stream_listen(0);
		const uint16_t at = strange < 0 ? 0 : port_of(strange);
		const pid_t third = serve_begun(strange, node_port, alive, 600u);
		const uint8_t asks[] = { 0xc0u, 0xfau, 'a', 's', 'k', 's', '!', 0xc0u };
		int s[2], left[2] = { 0, 0 };

		(void)close(strange);
		for (i = 0; i < 2u; i++) {
			const char *says = i ? "known: you" : "word to anybody";
			struct sockaddr_in a;

			s[i] = socket(AF_INET, SOCK_STREAM, 0);
			memset(&a, 0, sizeof(a));
			a.sin_family = AF_INET;
			a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
			a.sin_port = htons(at);
			CHECK(connect(s[i], (struct sockaddr *)&a, sizeof(a)) == 0
			              && send(s[i], asks, sizeof(asks), MSG_NOSIGNAL) == (ssize_t)sizeof(asks),
			      "fixture: two come in");
			CHECK(heard(node, got, sizeof(got), &from, 5000) > 0
			              && sendto(node, says, strlen(says), 0, (struct sockaddr *)&from, sizeof(from)) == (ssize_t)strlen(says),
			      "fixture: each is answered");
		}
		for (i = 0; i < 2u; i++) {
			struct pollfd p = { s[i], POLLIN, 0 };

			while (!left[i] && poll(&p, 1u, 2500) == 1)
				left[i] = recv(s[i], got, sizeof(got), 0) <= 0;
			(void)close(s[i]);
		}
		CHECK(left[0], "a stranger keeps a connection for as long as it likes, by a word said to anybody");
		CHECK(!left[1], "one the node knows is let go of as a stranger");
		(void)kill(third, SIGKILL);
		(void)waitpid(third, NULL, 0);
	}

	/* BOTH END WITH THE ONE THAT BEGAN THEM. */
	(void)close(alive[1]);
	CHECK(ended(far) && ended(near), "a process outlived the node");
	(void)close(alive[0]);
	printf("stream_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
