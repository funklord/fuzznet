/* The node runtime: fzn_node_find_peer directly, and fzn_node_run_once driven
 * over a real AF_UNIX listener without a fork. A client connects and sends a
 * request, one poll-and-dispatch iteration accepts and serves it, and the
 * client reads the status back -- the whole local path through the daemon
 * loop, bounded by the poll timeout so it cannot hang. */

#define _DEFAULT_SOURCE /* mkdtemp under -std=c11 */

#include "serve.h"
#include "sessions.h"
#include "relay.h"
#include "../ages.h"
#include "../local/socket.h"
#include "../session/aead_monocypher.h"
#include "../session/hash_monocypher.h"
#include "../session/random_system.h"
#include "../session/box.h" /* FZN_BOX_MARK */

#include <arpa/inet.h>
#include <netinet/in.h>

#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int checks;
static int failures;

static void ok(int cond, const char *what)
{
	checks++;
	if (!cond) {
		failures++;
		printf("  FAIL serve_test.c: %s\n", what);
	}
}

/* Connect a client to an AF_UNIX path. Returns the fd, or -1. */
static int connect_to(const char *path)
{
	struct sockaddr_un addr;
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);

	if (fd < 0)
		return -1;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);
	if (connect(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static int bound(int *fd, fzn_udp_addr_t *to);

static void test_find_peer(void)
{
	fzn_node_peer_t peers[2];
	uint8_t want[FZN_PUBKEY_LEN], absent[FZN_PUBKEY_LEN];

	memset(peers, 0, sizeof(peers));
	memset(peers[0].sender, 0x11, FZN_PUBKEY_LEN);
	memset(peers[1].sender, 0x22, FZN_PUBKEY_LEN);
	memset(want, 0x22, sizeof(want));
	memset(absent, 0x33, sizeof(absent));
	ok(fzn_node_find_peer(peers, 2, want) == &peers[1],
	   "a provisioned sender is found");
	ok(fzn_node_find_peer(peers, 2, absent) == NULL,
	   "an unprovisioned sender is not found");
	ok(fzn_node_find_peer(peers, 0, want) == NULL,
	   "an empty peer table finds nobody");
	ok(fzn_node_find_peer(NULL, 0, want) == NULL, "a null table is safe");
}

static int defers_all(void *ctx, const uint8_t *line, size_t len)
{
	*(int *)ctx += len == 6u && !memcmp(line, "hello\n", 6u);
	return 1;
}

static void test_run_once_local(void)
{
	char dir[] = "/tmp/fzn_serve_test_XXXXXX";
	char path[128];
	fzn_node_state_t state;
	int lfd = -1, cfd;
	char resp[128];
	ssize_t n;

	if (!mkdtemp(dir)) {
		ok(0, "a temporary directory could not be made");
		return;
	}
	snprintf(path, sizeof(path), "%s/sock", dir);

	if (fzn_socket_listen(path, 0700u, 8, &lfd) != FZN_SOCKET_OK) {
		ok(0, "the listener would not bind");
		(void)rmdir(dir);
		return;
	}

	memset(&state, 0, sizeof(state));
	state.config.uid = (uint32_t)getuid();
	state.config.local_origins = FZN_ORIGIN_BIT(FZN_ORIGIN_SAME_USER) |
	                             FZN_ORIGIN_BIT(FZN_ORIGIN_LOCAL);
	state.listen_fd = lfd;
	state.udp_fd = -1;

	cfd = connect_to(path);
	ok(cfd >= 0, "a client connects to the node");
	if (cfd >= 0) {
		(void)write(cfd, "hello\n", 6);
		/* One iteration accepts the pending connection and serves it. */
		ok(fzn_node_run_once(&state, 1000) == 1,
		   "run_once accepts and serves one connection");
		n = read(cfd, resp, sizeof(resp) - 1);
		resp[n > 0 ? (size_t)n : 0] = '\0';
		ok(n > 0 && strstr(resp, "served") && strstr(resp, "origin 1"),
		   "the node's own user is served through the loop");
		(void)close(cfd);
	}

	/* AND DURING A WAIT, sec 727: a local client is served while a request
	 * asked in turn waits, when the wait says `local`, and not otherwise. */
	{
		int wfd = -1;
		fzn_udp_addr_t to_asker;

		if (bound(&wfd, &to_asker)) {
			cfd = connect_to(path);
			if (cfd >= 0) {
				(void)write(cfd, "hello\n", 6);
				ok(fzn_node_wait_answering(&state, wfd, 200u, 0) == 0,
				   "a wait with nothing came was not 0");
				ok(recv(cfd, resp, sizeof(resp) - 1, MSG_DONTWAIT) < 0,
				   "a wait not saying local served a local client");
				ok(fzn_node_wait_answering(&state, wfd, 300u, 1) == 0,
				   "a local wait with nothing came was not 0");
				/* BOUNDED: a wait that served nobody leaves nothing to read,
				 * and a plain read would hang the suite rather than fail. */
				{
					struct pollfd pfd = { cfd, POLLIN, 0 };

					n = poll(&pfd, 1, 1000) == 1 ? read(cfd, resp, sizeof(resp) - 1) : -1;
				}
				resp[n > 0 ? (size_t)n : 0] = '\0';
				ok(n > 0 && strstr(resp, "served"),
				   "a local client waited out a wait saying local");
				(void)close(cfd);
			} else {
				ok(0, "a client did not connect for the wait");
			}
			/* A CLIENT WHOSE LINE COMES AFTER ITS CONNECTION, sec 949: accepted
			 * in one wait and parked, as connect and write are two calls, and
			 * served by the next wait, not by the end of a round's waits. */
			cfd = connect_to(path);
			if (cfd >= 0) {
				struct pollfd pfd = { cfd, POLLIN, 0 };

				ok(fzn_node_wait_answering(&state, wfd, 100u, 1) == 0
				           && state.n_waiting == 1u,
				   "a connection with nothing said yet was not parked");
				(void)write(cfd, "hello\n", 6);
				ok(fzn_node_wait_answering(&state, wfd, 300u, 1) == 0,
				   "a wait over a parked client was not 0");
				n = poll(&pfd, 1, 200) == 1 ? read(cfd, resp, sizeof(resp) - 1) : -1;
				resp[n > 0 ? (size_t)n : 0] = '\0';
				ok(n > 0 && strstr(resp, "served") && state.n_waiting == 0u,
				   "a parked client's line went unread through a wait saying local");
				cfd = (close(cfd), -1);
				/* ONE THAT WAITS ITS TURN, sec 1740: left by the wait, looked at
				 * once, not at every turn of its poll, and served by a pass. */
				cfd = connect_to(path);
				if (cfd >= 0) {
					int asked = 0;

					state.defers = defers_all;
					state.defers_ctx = &asked;
					(void)write(cfd, "hello\n", 6);
					ok(fzn_node_wait_answering(&state, wfd, 150u, 1) == 0 && asked == 1
					           && state.n_waiting == 1u
					           && recv(cfd, resp, sizeof(resp) - 1, MSG_DONTWAIT) < 0,
					   "a request that waits its turn was served in a wait, or asked about again");
					ok(fzn_node_run_once(&state, 1000) == 1 && state.n_waiting == 0u,
					   "a pass did not serve the request that waited its turn");
					pfd.fd = cfd;
					n = poll(&pfd, 1, 200) == 1 ? read(cfd, resp, sizeof(resp) - 1) : -1;
					resp[n > 0 ? (size_t)n : 0] = '\0';
					ok(n > 0 && strstr(resp, "served"), "a request that waited its turn went unanswered");
					state.defers = NULL;
					cfd = (close(cfd), -1);
				}
				/* AND NOT THROUGH ONE NOT SAYING IT, as it would run a handler
				 * inside a handler. */
				cfd = connect_to(path);
				if (cfd >= 0) {
					(void)fzn_node_wait_answering(&state, wfd, 100u, 1);
					(void)write(cfd, "hello\n", 6);
					(void)fzn_node_wait_answering(&state, wfd, 150u, 0);
					ok(recv(cfd, resp, sizeof(resp) - 1, MSG_DONTWAIT) < 0
					           && state.n_waiting == 1u,
					   "a wait not saying local served a parked client");
					(void)close(cfd);
					(void)fzn_node_run_once(&state, 200);
				}
			}
			fzn_udp_close(wfd);
		} else {
			ok(0, "the waiting socket would not bind");
		}
	}

	/* An idle iteration returns 0 rather than blocking. */
	ok(fzn_node_run_once(&state, 50) == 0,
	   "an idle poll returns without blocking");

	fzn_socket_close(lfd, path);
	(void)rmdir(dir);
	fzn_node_serve_release(&state);
}

/* A LAN PROBE, sec 624: a datagram opening 0xFC goes to on_probe whole,
 * with where it came from -- the one thing a probe is answered by -- and a
 * box or a frame does not. */
static struct {
	int calls;
	size_t len;
	char host[FZN_UDP_HOST_MAX];
	uint16_t port;
} probed;

static void probe_heard(void *ctx, const uint8_t *probe, size_t len, const fzn_udp_addr_t *from)
{
	(void)ctx;
	(void)probe;
	probed.calls++;
	probed.len = len;
	if (fzn_udp_addr_text(from, probed.host, &probed.port) != FZN_UDP_OK)
		probed.host[0] = '\0';
}

static int ages_heard;

static void age_heard(void *ctx, const uint8_t *notice, size_t len, const fzn_udp_addr_t *from)
{
	(void)ctx;
	(void)from;
	ages_heard += len == FZN_AGE_NOTICE_LEN && notice[0] == FZN_AGE_MARK;
}

static void test_run_once_probe(void)
{
	fzn_node_state_t state;
	uint8_t datagram[FZN_NODE_PROBE_LEN];
	struct sockaddr_in at;
	socklen_t at_len = sizeof(at);
	fzn_udp_addr_t to;
	uint16_t port, sender_port;
	int ufd = -1, sfd = -1;

	if (fzn_udp_bind(AF_INET, "127.0.0.1", 0, &ufd) != FZN_UDP_OK
	    || fzn_udp_bind(AF_INET, "127.0.0.1", 0, &sfd) != FZN_UDP_OK) {
		ok(0, "the datagram sockets would not bind");
		goto out;
	}
	if (getsockname(ufd, (struct sockaddr *)&at, &at_len) != 0) {
		ok(0, "the serving socket has no name");
		goto out;
	}
	port = ntohs(at.sin_port);
	at_len = sizeof(at);
	if (getsockname(sfd, (struct sockaddr *)&at, &at_len) != 0) {
		ok(0, "the sending socket has no name");
		goto out;
	}
	sender_port = ntohs(at.sin_port);
	(void)fzn_udp_resolve(AF_INET, "127.0.0.1", port, &to);
	memset(&state, 0, sizeof(state));
	state.listen_fd = -1;
	state.udp_fd = ufd;
	state.on_probe = probe_heard;
	memset(&probed, 0, sizeof(probed));
	memset(datagram, 0, sizeof(datagram));
	datagram[0] = FZN_NODE_PROBE_MARK;
	datagram[1] = 1u;
	(void)fzn_udp_send(sfd, &to, datagram, sizeof(datagram));
	ok(fzn_node_run_once(&state, 1000) == 1, "run_once reads a probe");
	ok(probed.calls == 1 && probed.len == FZN_NODE_PROBE_LEN,
	   "a probe reached on_probe whole");
	ok(strcmp(probed.host, "127.0.0.1") == 0 && probed.port == sender_port,
	   "a probe came with the address it was sent from");
	datagram[0] = FZN_BOX_MARK;
	(void)fzn_udp_send(sfd, &to, datagram, sizeof(datagram));
	(void)fzn_node_run_once(&state, 1000);
	ok(probed.calls == 1, "a box reached on_probe");
	datagram[0] = FZN_NODE_PROBE_MARK;
	state.on_probe = NULL;
	(void)fzn_udp_send(sfd, &to, datagram, sizeof(datagram));
	(void)fzn_node_run_once(&state, 1000);
	ok(probed.calls == 1, "a probe with no handler went somewhere");
	/* A FRAME OF ANOTHER GENERATION, sec 1759, told what this host speaks;
	 * one of its own, none; a notice, handed over and not answered. */
	{
		uint8_t back[FZN_UDP_DATAGRAM_MAX];
		size_t back_len = 0;
		unsigned k, told = 0;

		datagram[0] = FZN_WIRE_GENERATION + 1u;
		(void)fzn_udp_send(sfd, &to, datagram, sizeof(datagram));
		(void)fzn_node_run_once(&state, 1000);
		ok(fzn_udp_recv_ready(sfd, back, sizeof(back), &back_len, NULL, NULL) == FZN_UDP_OK
		           && back_len == FZN_AGE_NOTICE_LEN && back[0] == FZN_AGE_MARK
		           && back[2] == FZN_WIRE_GENERATION && !memcmp(back + 3, datagram, FZN_AGE_HEAD_LEN),
		   "a newer fuzznet's frame was not answered with what this one speaks");
		datagram[0] = FZN_WIRE_GENERATION;
		(void)fzn_udp_send(sfd, &to, datagram, sizeof(datagram));
		(void)fzn_node_run_once(&state, 1000);
		ok(fzn_udp_recv_ready(sfd, back, sizeof(back), &back_len, NULL, NULL) != FZN_UDP_OK,
		   "a frame of this generation was answered as of another");
		state.on_age = age_heard;
		(void)fzn_udp_send(sfd, &to, back, FZN_AGE_NOTICE_LEN);
		(void)fzn_node_run_once(&state, 1000);
		ok(ages_heard == 1 && fzn_udp_recv_ready(sfd, back, sizeof(back), &back_len, NULL, NULL) != FZN_UDP_OK,
		   "a notice was not handed over, or was answered");
		/* A FLOOD, in one second by this node's clock: so many and no more. */
		state.notices = 0;
		datagram[0] = FZN_WIRE_GENERATION + 1u;
		for (k = 0; k < FZN_NODE_NOTICES_A_SECOND + 8u; k++) {
			(void)fzn_udp_send(sfd, &to, datagram, sizeof(datagram));
			(void)fzn_node_run_once(&state, 1000);
			while (fzn_udp_recv_ready(sfd, back, sizeof(back), &back_len, NULL, NULL) == FZN_UDP_OK)
				told++;
		}
		ok(told == FZN_NODE_NOTICES_A_SECOND, "notices without a bound, to whoever a sender claims to be");
		datagram[0] = FZN_NODE_PROBE_MARK;
	}
	/* A BURST IN ONE PASS, sec 1594: what waits is read in one pass, so a
	 * reply's pieces relayed through the serving socket are not left to
	 * overflow it while the daemon's loop goes round; one a pass, the
	 * control, leaves the rest waiting. */
	state.on_probe = probe_heard;
	{
		unsigned i, pass;

		for (pass = 0; pass < 2u; pass++) {
			memset(&probed, 0, sizeof(probed));
			state.datagrams_a_pass = pass ? 1u : 0u;
			for (i = 0; i < 40u; i++)
				(void)fzn_udp_send(sfd, &to, datagram, sizeof(datagram));
			if (pass == 0)
				ok(fzn_node_run_once(&state, 1000) == 40 && probed.calls == 40,
				   "a pass left datagrams waiting on the serving socket");
			else {
				ok(fzn_node_run_once(&state, 1000) == 1 && probed.calls == 1,
				   "control: a pass of one read other than one");
				while (fzn_node_run_once(&state, 0) > 0)
					;
			}
		}
	}
out:
	if (ufd >= 0)
		fzn_udp_close(ufd);
	if (sfd >= 0)
		fzn_udp_close(sfd);
	fzn_node_serve_release(&state);
}

/* A port bound on loopback, its fd and the address to send to it. */
static int bound(int *fd, fzn_udp_addr_t *to)
{
	struct sockaddr_in at;
	socklen_t at_len = sizeof(at);

	if (fzn_udp_bind(AF_INET, "127.0.0.1", 0, fd) != FZN_UDP_OK)
		return 0;
	if (getsockname(*fd, (struct sockaddr *)&at, &at_len) != 0)
		return 0;
	return fzn_udp_resolve(AF_INET, "127.0.0.1", ntohs(at.sin_port), to) == FZN_UDP_OK;
}

/* A SESSION FRAME THROUGH THE LOOP, sec 932. The peer here holds no chain, so it
 * stands for a host revoked since its session began: the frame opens, and the
 * capability is what must say no, on every frame. */
static struct {
	int calls, granted, denied;
	uint32_t msg;
	size_t cap_ok;
} remoted;
static int said_calls;
static uint8_t session_capability[FZN_CAP_ID_LEN];

static size_t session_remote(void *ctx, fzn_node_remote_result_t result, const fzn_opened_t *req,
                             uint8_t *reply, size_t reply_cap)
{
	(void)ctx;
	remoted.calls++;
	remoted.granted += result == FZN_NODE_REMOTE_GRANTED;
	remoted.denied += result == FZN_NODE_REMOTE_DENIED;
	remoted.msg = req->msg;
	remoted.cap_ok = memcmp(req->capability, session_capability, FZN_CAP_ID_LEN) == 0;
	if (reply_cap < 2u)
		return 0;
	memcpy(reply, "no", 2u);
	return 2u;
}

static void session_said(void *ctx, const fzn_opened_t *said)
{
	(void)ctx;
	(void)said;
	said_calls++;
}

static uint64_t session_now(void)
{
	return 1000u;
}

static void session_send(int fd, const fzn_udp_addr_t *to, fzn_session_end_t *end, uint32_t msg,
                         uint32_t expires, const fzn_aead_ops_t *aead, uint8_t *kept, size_t *n)
{
	ok(fzn_session_frame_seal(end, msg, expires, (const uint8_t *)"hi", 2u, kept,
	                          FZN_SESSION_FRAME_MAX, n, aead)
	           == FZN_SESSION_FRAME_OK,
	   "a session frame did not seal");
	(void)fzn_udp_send(fd, to, kept, *n);
}

static void test_run_once_session(void)
{
	static fzn_node_peer_t peer;
	static fzn_replay_entry_t entries[8];
	static fzn_replay_window_t replay;
	fzn_node_sessions_t sessions;
	fzn_node_state_t state;
	fzn_hash_ops_t hash;
	fzn_aead_ops_t aead;
	fzn_random_ops_t rng;
	fzn_session_end_t asker;
	fzn_session_opened_t got;
	fzn_udp_addr_t to, to_asker, to_other, from;
	uint8_t ask[FZN_SESSION_ASK_LEN], grant[FZN_SESSION_GRANT_LEN];
	uint8_t frame[FZN_SESSION_FRAME_MAX], back[FZN_SESSION_FRAME_MAX];
	size_t n = 0, back_len = 0;
	uint8_t from_peer[sizeof(((fzn_node_session_t *)0)->from)];
	size_t from_peer_len = 0;
	int ufd = -1, sfd = -1, other = -1;

	fzn_hash_monocypher_init(&hash);
	fzn_aead_monocypher_init(&aead);
	fzn_random_system_init(&rng);
	memset(&sessions, 0, sizeof(sessions));
	memset(&peer, 0, sizeof(peer));
	memset(peer.sender, 0x51, sizeof(peer.sender));
	memset(peer.recv_key, 0x52, sizeof(peer.recv_key));
	memset(session_capability, 0x53, sizeof(session_capability));
	memset(ask, 0x54, sizeof(ask));
	memset(&remoted, 0, sizeof(remoted));
	said_calls = 0;
	if (!bound(&ufd, &to) || !bound(&sfd, &to_asker) || !bound(&other, &to_other)) {
		ok(0, "the datagram sockets would not bind");
		goto out;
	}
	ok(fzn_replay_init(&replay, entries, 8u, 60u) == FZN_FRESH_OK, "fixture: the window");
	ok(fzn_node_sessions_grant(&sessions, peer.sender, session_capability, peer.recv_key, ask,
	                           5000u, &hash, &rng, grant),
	   "an ask was not granted");
	ok(fzn_session_end_derive(&asker, &hash, peer.recv_key, ask, grant, 1), "the asker");
	memset(&state, 0, sizeof(state));
	state.listen_fd = -1;
	state.udp_fd = ufd;
	state.hash = &hash;
	state.aead = &aead;
	state.rng = &rng;
	state.replay = &replay;
	state.clock = session_now;
	state.peers = &peer;
	state.peer_count = 1u;
	state.sessions = &sessions;
	state.on_remote = session_remote;
	state.on_said = session_said;

	/* HELD BACK PAST ITS EXPIRY, a frame does not begin the session, sec 2391. */
	session_send(sfd, &to, &asker, 8u, 1000u, &aead, frame, &n);
	(void)fzn_node_run_once(&state, 1000);
	ok(!fzn_node_sessions_of(&sessions, peer.sender), "a frame past its expiry made its session the one spoken in");

	/* OPENS, AND THE CAPABILITY SAYS NO. */
	session_send(sfd, &to, &asker, 9u, 1030u, &aead, frame, &n);
	(void)fzn_node_run_once(&state, 1000);
	ok(remoted.calls == 1 && remoted.denied == 1 && remoted.granted == 0,
	   "a session frame went past the capability its peer no longer holds");
	ok(remoted.msg == 9u && remoted.cap_ok, "a session frame lost its message or its capability");

	/* ITS ANSWER IN THE SESSION. */
	{
		struct pollfd p = { sfd, POLLIN, 0 };

		ok(poll(&p, 1, 1000) == 1
		           && fzn_udp_recv(sfd, back, sizeof(back), &back_len, &from) == FZN_UDP_OK,
		   "no answer came");
		ok(back_len == FZN_SESSION_FRAME_OVERHEAD + 2u
		           && fzn_session_frame_open(&asker, back, back_len, &aead, &got)
		                      == FZN_SESSION_FRAME_OK
		           && got.msg == 9u,
		   "the answer was not a session frame of that message");
	}

	/* ONCE. */
	session_send(sfd, &to, &asker, 10u, 1030u, &aead, frame, &n);
	(void)fzn_node_run_once(&state, 1000);
	ok(remoted.calls == 2, "a frame was not served");
	(void)fzn_udp_send(sfd, &to, frame, n);
	(void)fzn_node_run_once(&state, 200);
	ok(remoted.calls == 2, "a frame played back was served");

	{
		const fzn_node_session_t *const s = fzn_node_sessions_of(&sessions, peer.sender);

		ok(s && s->from_len, "where the peer is is not known");
		if (s) {
			from_peer_len = s->from_len;
			memcpy(from_peer, s->from, sizeof(from_peer));
		}
	}
	/* EXPIRED, AND PAST THE HORIZON; and said from elsewhere, where the peer is not for that. */
	session_send(other, &to, &asker, 11u, 1000u, &aead, frame, &n);
	(void)fzn_node_run_once(&state, 1000);
	session_send(other, &to, &asker, 12u, 1061u, &aead, frame, &n);
	(void)fzn_node_run_once(&state, 1000);
	ok(remoted.calls == 2, "an expiry past its window was served");
	{
		const fzn_node_session_t *const s = fzn_node_sessions_of(&sessions, peer.sender);

		ok(s && s->from_len == from_peer_len && memcmp(s->from, from_peer, from_peer_len) == 0,
		   "a frame past its expiry moved the peer to where it came from");
	}

	/* WORDS, FROM ONE WHOSE CAPABILITY FAILS, are told to nobody. */
	session_send(sfd, &to, &asker, 0u, 1030u, &aead, frame, &n);
	(void)fzn_node_run_once(&state, 1000);
	ok(said_calls == 0 && remoted.calls == 2, "a word passed a capability that failed");

	/* SAID FROM THIS END, to where the last frame came from. */
	ok(fzn_node_serve_say(&state, peer.sender, (const uint8_t *)"ring", 4u) == 1,
	   "a word to a session in use did not go");
	{
		struct pollfd p = { sfd, POLLIN, 0 };

		while (poll(&p, 1, 300) == 1
		       && fzn_udp_recv(sfd, back, sizeof(back), &back_len, &from) == FZN_UDP_OK) {
			if (fzn_session_frame_open(&asker, back, back_len, &aead, &got)
			            == FZN_SESSION_FRAME_OK
			    && got.msg == 0u)
				break;
			got.msg = 1u;
		}
		ok(got.msg == 0u && got.payload_len == 4u && memcmp(got.payload, "ring", 4u) == 0,
		   "a word did not reach the peer");
	}

	/* THE PEER GONE: the session with it. */
	state.peer_count = 0u;
	session_send(sfd, &to, &asker, 13u, 1030u, &aead, frame, &n);
	(void)fzn_node_run_once(&state, 1000);
	ok(remoted.calls == 2 && !fzn_node_sessions_find(&sessions, asker.speaks_to),
	   "a session outlived its peer");
	ok(fzn_node_serve_say(&state, peer.sender, (const uint8_t *)"x", 1u) == 0,
	   "a word went to a session gone");
out:
	fzn_node_sessions_release(&sessions);
	if (ufd >= 0)
		fzn_udp_close(ufd);
	if (sfd >= 0)
		fzn_udp_close(sfd);
	if (other >= 0)
		fzn_udp_close(other);
	fzn_node_serve_release(&state);
}

/* A DATAGRAM READ BY WHAT THE PASS SERVED FIRST, sec 1739: one poll says
 * both a local descriptor and the node's socket are ready, and serving the
 * first reads the second's datagram -- as a local request that asks a peer
 * does, its wait serving the socket. The pass went on to read it on the
 * poll's old word and slept until a peer happened to send. */
static int drained_fd = -1, drained;

static size_t one_own(void *ctx, int *out, size_t cap)
{
	if (!cap)
		return 0;
	out[0] = *(int *)ctx;
	return 1;
}

static void drains(void *ctx, int fd)
{
	uint8_t got[64];
	size_t len = 0;
	char c;

	(void)ctx;
	if (read(fd, &c, 1) == 1)
		drained = fzn_udp_recv_ready(drained_fd, got, sizeof(got), &len, NULL, NULL) == FZN_UDP_OK;
}

static void test_a_stale_word_is_not_waited_on(void)
{
	fzn_node_state_t state;
	fzn_udp_addr_t to_node, to_sender;
	uint8_t got[8];
	size_t len = 0;
	int ufd = -1, sfd = -1, p[2] = { -1, -1 };

	if (!bound(&ufd, &to_node) || !bound(&sfd, &to_sender) || pipe(p) != 0) {
		ok(0, "the stale word's descriptors would not open");
		goto out;
	}
	ok(fzn_udp_recv_ready(ufd, got, sizeof(got), &len, NULL, NULL) == FZN_UDP_ERR_AGAIN,
	   "a read of nothing on a socket that blocks was not answered at once");
	memset(&state, 0, sizeof(state));
	state.listen_fd = -1;
	state.udp_fd = ufd;
	state.own_fds = one_own;
	state.own_ready = drains;
	state.own_ctx = &p[0];
	drained_fd = ufd;
	drained = 0;
	(void)fzn_udp_send(sfd, &to_node, (const uint8_t *)"one", 3u);
	ok(write(p[1], "x", 1) == 1, "fixture: the pipe took nothing");
	/* A FAILURE IS A HANG, so it is ended rather than waited out. */
	(void)alarm(20u);
	(void)fzn_node_run_once(&state, 1000);
	(void)alarm(0u);
	ok(drained, "fixture: the first handler did not read the datagram");
	fzn_node_serve_release(&state);
out:
	if (ufd >= 0)
		fzn_udp_close(ufd);
	if (sfd >= 0)
		fzn_udp_close(sfd);
	if (p[0] >= 0) {
		(void)close(p[0]);
		(void)close(p[1]);
	}
}

/* A WAIT THAT ANSWERS PEERS, sec 720: while a request asked in turn waits on
 * its own socket, what the node's socket receives is served -- two hosts
 * asking each other at once each waited out the other's timeout before --
 * and the wait ends when its own socket has something. */
static void test_wait_answering(void)
{
	fzn_node_state_t state;
	uint8_t datagram[FZN_NODE_PROBE_LEN], got[64];
	fzn_udp_addr_t to_node, to_asker, to_sender;
	size_t got_len = 0;
	int ufd = -1, wfd = -1, sfd = -1;

	if (!bound(&ufd, &to_node) || !bound(&wfd, &to_asker) || !bound(&sfd, &to_sender)) {
		ok(0, "the datagram sockets would not bind");
		goto out;
	}
	memset(&state, 0, sizeof(state));
	state.listen_fd = -1;
	state.udp_fd = ufd;
	state.on_probe = probe_heard;
	memset(&probed, 0, sizeof(probed));
	memset(datagram, 0, sizeof(datagram));
	datagram[0] = FZN_NODE_PROBE_MARK;
	datagram[1] = 1u;
	ok(fzn_node_wait_answering(&state, wfd, 50u, 0) == 0, "a wait with nothing came was not 0");
	(void)fzn_udp_send(sfd, &to_node, datagram, sizeof(datagram));
	(void)fzn_udp_send(sfd, &to_node, datagram, sizeof(datagram));
	ok(fzn_node_wait_answering(&state, wfd, 300u, 0) == 0 && probed.calls == 2,
	   "what the node's socket received while a request waited was not served");
	(void)fzn_udp_send(sfd, &to_asker, (const uint8_t *)"answer", 6u);
	ok(fzn_node_wait_answering(&state, wfd, 3000u, 0) == 1,
	   "the wait did not end when its own socket had something");
	ok(fzn_udp_recv(wfd, got, sizeof(got), &got_len, NULL) == FZN_UDP_OK && got_len == 6u
	           && memcmp(got, "answer", 6u) == 0,
	   "the wait took what came to its own socket");
	ok(fzn_node_wait_answering(&state, -1, 10u, 0) == 0, "a wait on no socket was not 0");
out:
	if (ufd >= 0)
		fzn_udp_close(ufd);
	if (wfd >= 0)
		fzn_udp_close(wfd);
	if (sfd >= 0)
		fzn_udp_close(sfd);
	fzn_node_serve_release(&state);
}

/* A DAEMON'S OWN DESCRIPTORS, sec 831: the node's pass polls what
 * `own_fds` names, and tells `own_ready` of each readable one -- with no
 * socket of the node's own at all. */
static int own_pipe[2] = { -1, -1 }, own_told = -1, own_asked;

static size_t own_fds(void *ctx, int *fds, size_t cap)
{
	(void)ctx;
	own_asked++;
	if (cap < 1u || own_pipe[0] < 0)
		return 0;
	fds[0] = own_pipe[0];
	return 1;
}

static void own_ready(void *ctx, int fd)
{
	char c;

	(void)ctx;
	own_told = fd;
	(void)read(fd, &c, 1);
}

static void test_run_once_own_fds(void)
{
	fzn_node_state_t state;

	memset(&state, 0, sizeof(state));
	state.listen_fd = -1;
	state.udp_fd = -1;
	ok(fzn_node_run_once(&state, 50) == 0, "a node with nothing to poll was told something");
	ok(pipe(own_pipe) == 0, "fixture: a pipe");
	state.own_fds = own_fds;
	state.own_ready = own_ready;
	ok(fzn_node_run_once(&state, 50) == 0 && own_asked == 1 && own_told == -1,
	   "a quiet descriptor of the daemon's own was told it was ready, or never asked for");
	ok(write(own_pipe[1], "x", 1) == 1, "fixture: a byte written");
	ok(fzn_node_run_once(&state, 1000) == 1 && own_told == own_pipe[0],
	   "a readable descriptor of the daemon's own was not told");
	close(own_pipe[0]);
	close(own_pipe[1]);
	own_pipe[0] = own_pipe[1] = -1;
	fzn_node_serve_release(&state);
}

/* AND IN A WAIT IN TURN, sec 835: a request waiting up to 3 s on its own
 * socket tells the daemon of its own readable descriptor as a pass would,
 * and goes on waiting -- netcfgd's confirm window must not wait out a
 * round. */
static void test_wait_answering_own_fds(void)
{
	fzn_node_state_t state;
	fzn_udp_addr_t to_asker;
	int wfd = -1;

	if (!bound(&wfd, &to_asker)) {
		ok(0, "the datagram socket would not bind");
		return;
	}
	memset(&state, 0, sizeof(state));
	state.listen_fd = -1;
	state.udp_fd = -1;
	own_told = -1;
	own_asked = 0;
	ok(pipe(own_pipe) == 0, "fixture: a pipe");
	state.own_fds = own_fds;
	state.own_ready = own_ready;
	ok(write(own_pipe[1], "x", 1) == 1, "fixture: a byte written");
	ok(fzn_node_wait_answering(&state, wfd, 300u, 0) == 0,
	   "a wait ended on the daemon's own descriptor rather than its own socket");
	ok(own_told == own_pipe[0] && own_asked >= 1,
	   "a readable descriptor of the daemon's own was not told during a wait in turn");
	close(own_pipe[0]);
	close(own_pipe[1]);
	own_pipe[0] = own_pipe[1] = -1;
	fzn_udp_close(wfd);
	fzn_node_serve_release(&state);
}

static int charged;

static int charge_refused(void *ctx, const uint8_t owner[FZN_PUBKEY_LEN], size_t bytes)
{
	(void)ctx;
	(void)owner;
	(void)bytes;
	charged++;
	return 0;
}

static int same_addr(const fzn_udp_addr_t *a, const fzn_udp_addr_t *b)
{
	return a->len == b->len && memcmp(a->storage, b->storage, a->len) == 0;
}

/* A SESSION RELAYED THROUGH THE LOOP, sec 1045: a session frame whose handle no
 * session here holds goes on, byte for byte, where a way stands for it from where
 * it came; from anywhere else, nowhere. */
static void test_run_once_relays_a_session(void)
{
	static fzn_node_relay_t relay;
	fzn_node_sessions_t mine, theirs;
	fzn_node_state_t state;
	fzn_hash_ops_t hash;
	fzn_aead_ops_t aead;
	fzn_random_ops_t rng;
	fzn_session_end_t end;
	fzn_udp_addr_t at_relay, at_a, at_b, at_c, from;
	uint8_t key[FZN_AEAD_KEY_LEN], sender[FZN_PUBKEY_LEN], cap[FZN_CAP_ID_LEN];
	uint8_t ask[FZN_SESSION_ASK_LEN], grant[FZN_SESSION_GRANT_LEN];
	uint8_t frame[FZN_SESSION_FRAME_MAX], got[FZN_SESSION_FRAME_MAX];
	size_t n = 0, got_len = 0;
	int rfd = -1, afd = -1, bfd = -1, cfd = -1;
	struct pollfd p;

	fzn_hash_monocypher_init(&hash);
	fzn_aead_monocypher_init(&aead);
	fzn_random_system_init(&rng);
	memset(&state, 0, sizeof(state));
	memset(&mine, 0, sizeof(mine));
	memset(&theirs, 0, sizeof(theirs));
	memset(key, 0x61, sizeof(key));
	memset(sender, 0x62, sizeof(sender));
	memset(cap, 0x63, sizeof(cap));
	memset(ask, 0x64, sizeof(ask));
	if (!bound(&rfd, &at_relay) || !bound(&afd, &at_a) || !bound(&bfd, &at_b)
	    || !bound(&cfd, &at_c)) {
		ok(0, "the datagram sockets would not bind");
		goto out;
	}
	/* B's session, granted at B: A's frames to B carry B's handle. The relay
	 * holds no session of its own with either. */
	ok(fzn_node_sessions_grant(&theirs, sender, cap, key, ask, 5000u, &hash, &rng, grant)
	           && fzn_session_end_derive(&end, &hash, key, ask, grant, 1),
	   "fixture: a session between A and B");
	fzn_node_relay_init(&relay);
	ok(fzn_node_relay_session(&relay, &at_a, 0x0a0a0a0au, &at_b, end.speaks_to, 1000u, NULL, NULL),
	   "the session was not relayed");
	memset(&state, 0, sizeof(state));
	state.listen_fd = -1;
	state.udp_fd = rfd;
	state.hash = &hash;
	state.aead = &aead;
	state.rng = &rng;
	state.clock = session_now;
	state.sessions = &mine;
	state.relay = &relay;

	ok(fzn_session_frame_seal(&end, 7u, 1030u, (const uint8_t *)"hi", 2u, frame, sizeof(frame),
	                          &n, &aead)
	           == FZN_SESSION_FRAME_OK,
	   "fixture: a session frame");
	(void)fzn_udp_send(afd, &at_relay, frame, n);
	(void)fzn_node_run_once(&state, 1000);
	p.fd = bfd;
	p.events = POLLIN;
	p.revents = 0;
	ok(poll(&p, 1, 1000) == 1 && fzn_udp_recv(bfd, got, sizeof(got), &got_len, &from) == FZN_UDP_OK
	           && got_len == n && memcmp(got, frame, n) == 0 && same_addr(&from, &at_relay),
	   "A's session frame did not reach B from the relay, byte for byte");

	/* OVER ITS ASKER'S QUOTA, sec 1050: the charge refused, the frame goes no
	 * further. */
	state.relay_charge = charge_refused;
	(void)fzn_udp_send(afd, &at_relay, frame, n);
	(void)fzn_node_run_once(&state, 300);
	p.revents = 0;
	ok(poll(&p, 1, 300) == 0 && charged == 1, "a relayed frame over its asker's quota was sent on");
	state.relay_charge = NULL;

	/* FROM A THIRD HOST, the same frame: no way stands from there. */
	(void)fzn_udp_send(cfd, &at_relay, frame, n);
	(void)fzn_node_run_once(&state, 300);
	p.revents = 0;
	ok(poll(&p, 1, 300) == 0, "a session frame from a host no way names was forwarded");
out:
	/* THE STATE'S POLL TABLES, grown by run_once: given back, or sancheck's
	 * leak check fails the suite (sec 1160). */
	fzn_node_serve_release(&state);
	fzn_node_sessions_release(&mine);
	fzn_node_sessions_release(&theirs);
	if (rfd >= 0)
		fzn_udp_close(rfd);
	if (afd >= 0)
		fzn_udp_close(afd);
	if (bfd >= 0)
		fzn_udp_close(bfd);
	if (cfd >= 0)
		fzn_udp_close(cfd);
}

/* A FRAME FROM A SENDER NOT SERVED HERE, sec 2058: handed to `on_unserved` as it came, and
 * dropped unanswered; it opens under the session its holder keeps for the sender, and under no
 * other; a served peer's frame is not handed over. */
static struct {
	int calls;
	uint8_t sender[FZN_PUBKEY_LEN];
	uint8_t frame[FZN_UDP_DATAGRAM_MAX];
	size_t len;
} unserved;

static void unserved_heard(void *ctx, const uint8_t sender[FZN_PUBKEY_LEN], const uint8_t *frame, size_t flen)
{
	(void)ctx;
	unserved.calls++;
	memcpy(unserved.sender, sender, FZN_PUBKEY_LEN);
	unserved.len = flen <= sizeof(unserved.frame) ? flen : 0u;
	if (unserved.len)
		memcpy(unserved.frame, frame, flen);
}

static int shut_calls;
static uint8_t shut_sender[FZN_PUBKEY_LEN];

static void shut_heard(void *ctx, const uint8_t sender[FZN_PUBKEY_LEN])
{
	(void)ctx;
	shut_calls++;
	memcpy(shut_sender, sender, FZN_PUBKEY_LEN);
}

static size_t sealed_by(const fzn_node_peer_t *as, const fzn_hash_ops_t *hash, const fzn_random_ops_t *rng,
                        const fzn_aead_ops_t *aead, uint8_t *frame, size_t cap)
{
	static const uint8_t payload[4] = { 1u, 2u, 3u, 4u };
	uint8_t capability[FZN_CAP_ID_LEN];
	fzn_send_t what;
	size_t len = 0;

	memset(capability, 0x5c, sizeof(capability));
	memset(&what, 0, sizeof(what));
	what.sender = as->sender;
	what.capability = capability;
	what.payload = payload;
	what.payload_len = sizeof(payload);
	what.msg = 7u;
	what.index = 0u;
	what.chunks = 1u;
	what.kind = FZN_KIND_UNIT;
	return fzn_seal_build(frame, cap, &len, &what, as->recv_key, as->recv_ckey, hash, rng, aead) == FZN_SEAL_OK
	               ? len
	               : 0u;
}

static void test_an_unserved_frame(void)
{
	static fzn_node_peer_t served, other, wrong;
	fzn_node_state_t state;
	fzn_hash_ops_t hash;
	fzn_aead_ops_t aead;
	fzn_random_ops_t rng;
	fzn_udp_addr_t to, to_sender;
	uint8_t frame[FZN_UDP_DATAGRAM_MAX], back[FZN_UDP_DATAGRAM_MAX];
	size_t n, back_len = 0;
	int ufd = -1, sfd = -1;

	fzn_hash_monocypher_init(&hash);
	fzn_aead_monocypher_init(&aead);
	fzn_random_system_init(&rng);
	memset(&served, 0, sizeof(served));
	memset(served.sender, 0x61, sizeof(served.sender));
	memset(served.recv_key, 0x62, sizeof(served.recv_key));
	memset(served.recv_ckey, 0x63, sizeof(served.recv_ckey));
	memset(&other, 0, sizeof(other));
	memset(other.sender, 0x71, sizeof(other.sender));
	memset(other.recv_key, 0x72, sizeof(other.recv_key));
	memset(other.recv_ckey, 0x73, sizeof(other.recv_ckey));
	wrong = other;
	memset(wrong.recv_key, 0x74, sizeof(wrong.recv_key));
	memset(&unserved, 0, sizeof(unserved));
	memset(&state, 0, sizeof(state));
	if (!bound(&ufd, &to) || !bound(&sfd, &to_sender)) {
		ok(0, "the datagram sockets would not bind");
		goto out;
	}
	state.listen_fd = -1;
	state.udp_fd = ufd;
	state.hash = &hash;
	state.aead = &aead;
	state.rng = &rng;
	state.peers = &served;
	state.peer_count = 1u;
	state.on_unserved = unserved_heard;

	n = sealed_by(&other, &hash, &rng, &aead, frame, sizeof(frame));
	ok(n != 0u, "fixture: a frame sealed");
	(void)fzn_udp_send(sfd, &to, frame, n);
	(void)fzn_node_run_once(&state, 1000);
	ok(unserved.calls == 1 && !memcmp(unserved.sender, other.sender, FZN_PUBKEY_LEN) && unserved.len == n
	           && !memcmp(unserved.frame, frame, n),
	   "a frame from a sender not served here was not handed over as it came");
	ok(fzn_udp_recv_ready(sfd, back, sizeof(back), &back_len, NULL, NULL) != FZN_UDP_OK,
	   "a frame from a sender not served here was answered");
	ok(fzn_node_frame_opens(&state, &other, unserved.frame, unserved.len) == 1,
	   "a frame did not open under its sender's own session");
	ok(!memcmp(unserved.frame, frame, n), "trying a frame changed it");
	ok(fzn_node_frame_opens(&state, &wrong, unserved.frame, unserved.len) == 0,
	   "a frame opened under a session not its sender's");
	ok(fzn_node_frame_opens(&state, &served, unserved.frame, unserved.len) == 0,
	   "a frame opened under another peer's session");
	ok(fzn_node_frame_opens(&state, NULL, unserved.frame, unserved.len) == 0, "a frame opened under no session");

	/* A SERVED PEER'S FRAME, even one that does not open, is the peer's to judge. */
	n = sealed_by(&served, &hash, &rng, &aead, frame, sizeof(frame));
	(void)fzn_udp_send(sfd, &to, frame, n);
	(void)fzn_node_run_once(&state, 1000);
	ok(unserved.calls == 1, "a served peer's frame was handed over as not served");
	/* ONE THAT DOES NOT OPEN IS SAID, sec 2238: it is silence to whoever sent it. */
	state.on_shut = shut_heard;
	wrong = served;
	memset(wrong.recv_key, 0x75, sizeof(wrong.recv_key));
	n = sealed_by(&wrong, &hash, &rng, &aead, frame, sizeof(frame));
	(void)fzn_udp_send(sfd, &to, frame, n);
	(void)fzn_node_run_once(&state, 1000);
	ok(shut_calls == 1 && !memcmp(shut_sender, served.sender, FZN_PUBKEY_LEN),
	   "a served peer's frame that did not open was dropped with nobody told");
	n = sealed_by(&other, &hash, &rng, &aead, frame, sizeof(frame));
	(void)fzn_udp_send(sfd, &to, frame, n);
	(void)fzn_node_run_once(&state, 1000);
	ok(shut_calls == 1, "one not served here was said not to open");
	state.on_shut = NULL;
	/* AND WITH NO ONE TO HAND IT TO, dropped as before. */
	state.on_unserved = NULL;
	n = sealed_by(&other, &hash, &rng, &aead, frame, sizeof(frame));
	(void)fzn_udp_send(sfd, &to, frame, n);
	(void)fzn_node_run_once(&state, 1000);
	ok(unserved.calls == 2, "a frame went to a handler that was taken away");
out:
	if (ufd >= 0)
		fzn_udp_close(ufd);
	if (sfd >= 0)
		fzn_udp_close(sfd);
	fzn_node_serve_release(&state);
}

/* TOLD THAT A FRAME DID NOT OPEN, sec 2245, and never told so of such a word itself, sec 2271:
 * two hosts that open nothing of each other would say it to each other for good. */
static void test_an_unopened_frame(void)
{
	static uint8_t payload[2u + FZN_AEAD_NONCE_LEN + 1u];
	fzn_node_state_t state;
	fzn_node_peer_t peer, other;
	fzn_node_fresh_t rows = { NULL, 0 };
	fzn_hash_ops_t hash;
	fzn_random_ops_t rng;
	fzn_aead_ops_t aead;
	fzn_udp_addr_t to_node, to_sender;
	uint8_t frame[FZN_UDP_DATAGRAM_MAX], got[FZN_UDP_DATAGRAM_MAX];
	size_t flen, got_len = 0;
	int ufd = -1, sfd = -1;

	fzn_hash_monocypher_init(&hash);
	fzn_random_system_init(&rng);
	fzn_aead_monocypher_init(&aead);
	if (!bound(&ufd, &to_node) || !bound(&sfd, &to_sender)) {
		ok(0, "the unopened frame's sockets would not bind");
		return;
	}
	memset(&state, 0, sizeof(state));
	memset(&peer, 0x31, sizeof(peer));
	other = peer;
	memset(other.recv_key, 0x77, sizeof(other.recv_key));
	memset(other.recv_ckey, 0x78, sizeof(other.recv_ckey));
	state.listen_fd = -1;
	state.udp_fd = ufd;
	state.peers = &peer;
	state.peer_count = 1;
	state.hash = &hash;
	state.rng = &rng;
	state.aead = &aead;
	state.fresh = &rows;
	memset(state.node_pubkey, 0x55, sizeof(state.node_pubkey));
	ok(fzn_node_seal_reply(&other, peer.sender, payload, sizeof(payload), 5u, 0u, &hash, &rng, &aead, frame, sizeof(frame), &flen) == 0
	           && fzn_udp_send(sfd, &to_node, frame, flen) == FZN_UDP_OK,
	   "fixture: a frame under other keys");
	(void)fzn_node_run_once(&state, 1000);
	ok(fzn_udp_recv_ready(sfd, got, sizeof(got), &got_len, NULL, NULL) == FZN_UDP_OK
	           && got_len == FZN_SEAL_OVERHEAD + 2u + FZN_AEAD_NONCE_LEN,
	   "a host is not told that its frame did not open");
	/* THE SAME WORD, OF ANOTHER PAIR OF KEYS, back at the host. */
	ok(fzn_node_seal_reply(&other, peer.sender, payload, 2u + FZN_AEAD_NONCE_LEN, 5u, 0u, &hash, &rng, &aead, frame, sizeof(frame), &flen)
	                   == 0
	           && fzn_udp_send(sfd, &to_node, frame, flen) == FZN_UDP_OK,
	   "fixture: a word that a frame did not open");
	(void)fzn_node_run_once(&state, 1000);
	ok(fzn_udp_recv_ready(sfd, got, sizeof(got), &got_len, NULL, NULL) == FZN_UDP_ERR_AGAIN,
	   "a word that a frame did not open is answered with another, for good");
	/* TOLD STILL, sec 2276, after a second's worth of rubbish of no known generation, which
	 * names nobody; and four times a second at most, whoever put its name on them. */
	{
		const uint8_t rubbish[40] = { 0xEEu };
		unsigned i, told = 0;

		for (i = 0; i < FZN_NODE_NOTICES_A_SECOND + 4u; i++)
			if (fzn_udp_send(sfd, &to_node, rubbish, sizeof(rubbish)) == FZN_UDP_OK)
				(void)fzn_node_run_once(&state, 1000);
		while (fzn_udp_recv_ready(sfd, got, sizeof(got), &got_len, NULL, NULL) == FZN_UDP_OK)
			;
		for (i = 0; i < 9u; i++) {
			ok(fzn_node_seal_reply(&other, peer.sender, payload, sizeof(payload), 6u + i, 0u, &hash, &rng, &aead, frame,
			                       sizeof(frame), &flen)
			                   == 0
			           && fzn_udp_send(sfd, &to_node, frame, flen) == FZN_UDP_OK,
			   "fixture: more frames under other keys");
			(void)fzn_node_run_once(&state, 1000);
			told += fzn_udp_recv_ready(sfd, got, sizeof(got), &got_len, NULL, NULL) == FZN_UDP_OK;
		}
		ok(told > 0u, "rubbish that names nobody keeps every host here untold");
		ok(told <= FZN_NODE_UNOPENED_A_SECOND, "whoever names a host in rubbish has it told without end");
	}
	fzn_node_serve_release(&state);
	fzn_udp_close(ufd);
	fzn_udp_close(sfd);
}

/* WHAT A STRANGER CAN DRAW FROM A NODE is not an answer to somebody it knows, sec 2276. */
static void test_answers_known(void)
{
	static uint8_t frame[FZN_UDP_DATAGRAM_MAX] = { 1u };
	size_t i;

	ok(fzn_node_answers_known(frame, FZN_SEAL_OVERHEAD + 30u) && fzn_node_answers_known(frame, 1100u),
	   "a frame under a pairing passes for a stranger's");
	ok(!fzn_node_answers_known(frame, FZN_SEAL_OVERHEAD + 2u + FZN_AEAD_NONCE_LEN) && !fzn_node_answers_known(frame, FZN_SEAL_OVERHEAD)
	           && !fzn_node_answers_known(frame, FZN_SEAL_OVERHEAD + FZN_NODE_PROBE_NONCE_LEN),
	   "the word that a frame did not open, or a hello, passes for an answer to somebody known");
	for (i = 0; i < 2u; i++) {
		frame[0] = i ? 0xF9u : 0xFBu;
		ok(!fzn_node_answers_known(frame, i ? 19u : 400u), "a notice of a generation, or a box, passes for an answer to somebody known");
	}
	frame[0] = 0xFAu;
	ok(fzn_node_answers_known(frame, 60u) && !fzn_node_answers_known(NULL, 60u) && !fzn_node_answers_known(frame, 0u),
	   "a session's frame passes for a stranger's");
}

int main(void)
{
	test_find_peer();
	test_run_once_local();
	test_run_once_probe();
	test_run_once_session();
	test_run_once_relays_a_session();
	test_wait_answering();
	test_a_stale_word_is_not_waited_on();
	test_run_once_own_fds();
	test_wait_answering_own_fds();
	test_an_unserved_frame();
	test_an_unopened_frame();
	test_answers_known();
	printf("serve_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
