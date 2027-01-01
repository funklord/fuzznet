/*
 * WHEN A HOST IS REACHED OVER TCP, project.md sec 1898: whether a round asks it over UDP or
 * over the stream it says it listens for (`net/tcp`), from nothing but whether it answered.
 *
 * UDP IS THE WAY, and TCP what is left where UDP gets no answer: tried at the first round
 * that hears nothing, kept while it answers, and UDP asked again after a while, since the
 * network that let none out may be behind this host by then. A host that answers neither way
 * is one that is off, and is tried over TCP seldomer each time.
 *
 * No clock and no sockets here: the caller says what time it is, in milliseconds that only
 * go up.
 */
#ifndef FZN_NODE_TCP_WAY_H
#define FZN_NODE_TCP_WAY_H

#include <stdint.h>

/* UDP asked again after this long over TCP, and twice as long each time it does not answer. */
#define FZN_TCP_WAY_UDP_AGAIN_MS 300000u
#define FZN_TCP_WAY_UDP_AGAIN_MAX_MS 2400000u
/* TCP not tried again for this long after it got no answer either, and twice as long after
 * each such. */
#define FZN_TCP_WAY_REST_MS 120000u
#define FZN_TCP_WAY_REST_MAX_MS 1920000u

typedef struct fzn_tcp_way {
	int tcp;         /* the way in use */
	int trial;       /* TCP in use, and UDP asked this round to see */
	int answered;    /* over TCP, since it was taken up */
	unsigned missed; /* rounds over TCP with no answer */
	uint64_t udp_at, tcp_at;       /* not before */
	uint32_t udp_gap, tcp_gap;
} fzn_tcp_way_t;

/* WHETHER this round asks over TCP. The same until the round is told of. */
int fzn_tcp_way_now(fzn_tcp_way_t *w, uint64_t now_ms);

/* THE ROUND DONE, and whether the host answered it: 1 where it is worth asking at once by
 * the way now chosen, rather than at the next round. */
int fzn_tcp_way_round(fzn_tcp_way_t *w, int answered, uint64_t now_ms);

/* THIS HOST IS ON ANOTHER NETWORK, or had none, sec 2287: what was asked from where it was says
 * nothing of the far host, and TCP is tried from now. */
void fzn_tcp_way_moved(fzn_tcp_way_t *w);

#endif /* FZN_NODE_TCP_WAY_H */
