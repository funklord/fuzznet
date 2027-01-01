/*
 * A HOST'S FRAMES OVER TCP, project.md sec 1898: for a network that lets no UDP out, and for
 * a jump that forwards nothing but TCP (`ssh -W`).
 *
 * NOTHING OF THE NODE'S KNOWS OF IT. A node speaks UDP, to a port of its own machine here:
 * at the far end each connection taken is a UDP socket of its own towards the node there, and
 * at this end each socket of the node's that sends is a connection of its own. So a node sees
 * one address for one sender, as it does over UDP, answers it there, and may be sent to there
 * for as long as the connection stands.
 *
 * ON THE STREAM a frame is what `fuzznet-bridge` puts on one (`net/bearer.h`, secs 912 and
 * 1891): SLIP over pieces of FZN_STREAM_UNIT bytes. So that program speaks to this directly,
 * over any command that is a byte stream to the port:
 *
 *     fuzznet-bridge --unit=1200 --listen=127.0.0.1:PORT -- ssh -W 127.0.0.1:TCP_PORT me@hostb
 *
 * IT HOLDS NO KEY AND CHECKS NOTHING, as the bridge: frames are sealed end to end.
 *
 * WHO A FRAME CAME FROM: one that came by TCP reaches the node from 127.90.0.0/16, the last
 * two bytes drawn from the far address, so what the node counts by address it still counts
 * apart, and it never takes a stranger's frame for this machine's own (`fzn_stream_is`).
 *
 * WHAT IT COSTS beside UDP: one segment lost holds back every frame behind it. A frame that
 * finds its connection full is dropped, as a full network drops one.
 *
 * BOTH LOOPS RUN IN A PROCESS OF THEIR OWN, which the node forks, and end when `alive` reads
 * its end: so neither outlives the node, however that ended. A node waiting for an answer
 * does not turn its loop, and these must.
 */
#ifndef FZN_NET_STREAM_H
#define FZN_NET_STREAM_H

#include <stdint.h>
#include <string.h>

#define FZN_STREAM_UNIT 1200u

/* LISTENING on `port` of every address, IPv6 with IPv4 where the machine has both: the
 * socket, or -1 with errno. */
int fzn_stream_listen(uint16_t port);

/* THE FAR END: connections taken on `listen_fd`, each towards UDP port `udp_port` of
 * 127.0.0.1. One the node has answered nothing on that is `known` for an answer to somebody it
 * knows (sec 2276; NULL takes any) is closed after `stranger_ms`, FZN_STREAM_STRANGER_MS in a node, the oldest such
 * first where no more sockets are to be had. Returns when `alive_fd` ends. */
#define FZN_STREAM_STRANGER_MS 20000u
#define FZN_STREAM_IDLE_MS 900000u
void fzn_stream_serve(int listen_fd, uint16_t udp_port, int alive_fd, unsigned stranger_ms, int (*known)(const uint8_t *frame, size_t len));

/* THIS END: what is sent to `udp_fd` carried to `host` (an address, not a name) and TCP
 * port `port`, and the answers back to the socket each asking one came from. A connection is
 * made when there is something to send, and not again within FZN_STREAM_RETRY_MS of one that
 * failed. Returns when `alive_fd` ends, or at once for an address it cannot read. */
#define FZN_STREAM_RETRY_MS 2000u
#define FZN_STREAM_SENDERS_MAX 32u
void fzn_stream_reach(int udp_fd, const char *host, uint16_t port, int alive_fd);

/* WHETHER an address as text is one a frame off a stream comes from: no address of anybody's
 * to pass on, and not this machine speaking. */
static inline int fzn_stream_is(const char *host)
{
	return host && (!strncmp(host, "127.90.", 7u) || !strncmp(host, "::ffff:127.90.", 14u));
}

#endif /* FZN_NET_STREAM_H */
