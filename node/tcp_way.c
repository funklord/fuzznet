/* See tcp_way.h. */
#include "tcp_way.h"

static uint32_t grown(uint32_t gap, uint32_t least, uint32_t most)
{
	if (!gap)
		return least;
	return gap >= most / 2u ? most : gap * 2u;
}

int fzn_tcp_way_now(fzn_tcp_way_t *w, uint64_t now_ms)
{
	if (w->tcp && w->answered && now_ms >= w->udp_at)
		w->trial = 1;
	return w->tcp && !w->trial;
}

int fzn_tcp_way_round(fzn_tcp_way_t *w, int answered, uint64_t now_ms)
{
	if (!w->tcp || w->trial) {
		const int was = w->tcp;

		w->trial = 0;
		if (answered) {
			w->tcp = 0;
			w->answered = 0;
			w->udp_gap = w->tcp_gap = 0;
			w->tcp_at = 0;
			return 0;
		}
		if (was) {
			w->udp_gap = grown(w->udp_gap, FZN_TCP_WAY_UDP_AGAIN_MS, FZN_TCP_WAY_UDP_AGAIN_MAX_MS);
			w->udp_at = now_ms + w->udp_gap;
			return 1;
		}
		if (now_ms < w->tcp_at)
			return 0;
		w->tcp = 1;
		w->answered = 0;
		w->missed = 0;
		return 1;
	}
	if (answered) {
		if (!w->answered) {
			w->udp_gap = grown(0u, FZN_TCP_WAY_UDP_AGAIN_MS, FZN_TCP_WAY_UDP_AGAIN_MAX_MS);
			w->udp_at = now_ms + w->udp_gap;
		}
		w->answered = 1;
		w->missed = 0;
		w->tcp_gap = 0;
		return 0;
	}
	/* ONE ROUND LOST IS LOSS where it has answered this way; from one that never has, it is
	 * the answer. */
	if (++w->missed < (w->answered ? 2u : 1u))
		return 0;
	w->tcp = 0;
	w->tcp_gap = grown(w->tcp_gap, FZN_TCP_WAY_REST_MS, FZN_TCP_WAY_REST_MAX_MS);
	w->tcp_at = now_ms + w->tcp_gap;
	return w->answered;
}

void fzn_tcp_way_moved(fzn_tcp_way_t *w)
{
	w->tcp_at = 0;
	w->tcp_gap = 0;
}
