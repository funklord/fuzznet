/*
 * WHETHER THIS MACHINE'S CONNECTION IS METERED, as its network manager says,
 * project.md sec 2400: NetworkManager's `Metered` property, which netcfgd
 * answers under the same name.
 *
 * ON THE SYSTEM BUS, spoken to directly as `node/login1.h` does, and here
 * without waiting: the connection to the bus stands, is read a step each pass
 * of the caller's loop, and says when the property may have changed. A machine
 * with no bus, or no network manager on it, is not known to be metered; the
 * bus is never asked to start one.
 */
#ifndef FZN_NODE_NETMAN_H
#define FZN_NODE_NETMAN_H

#include "metered.h"

/* HOW OFTEN IT IS ASKED where no change is said, how soon a question may
 * follow another, how long an answer is waited for, and how long a bus that is
 * not there is let be. */
#define FZN_NETMAN_EVERY_MS 300000u
#define FZN_NETMAN_GAP_MS 1000u
#define FZN_NETMAN_WAIT_MS 15000u
#define FZN_NETMAN_AGAIN_MS 30000u

typedef struct {
	int fd;              /* -1 for none */
	int begun;           /* past the greeting, so what comes are messages */
	uint8_t in[1024];
	size_t in_len;
	uint64_t skip;       /* bytes of a message not read here, yet to come */
	unsigned answers;    /* to the calls that began, which come before any other */
	int asking, stale;   /* a question out, and whether one is wanted */
	uint64_t at_ms;      /* when the question went, or the bus is tried again */
	uint64_t next_ms;    /* not asked before */
	uint32_t value;      /* NetworkManager's own number, NM_METERED_* */
	fzn_metered_word_t says;
	const char *why;     /* why nothing is known, or NULL */
} fzn_netman_t;

void fzn_netman_init(fzn_netman_t *n);

/* A STEP, which never waits: 1 where what it says is another than before. The
 * bus is DBUS_SYSTEM_BUS_ADDRESS's first `unix:path=`, else the system's. */
int fzn_netman_tick(fzn_netman_t *n, uint64_t now_ms);

/* THE PROPERTY'S NUMBER AS A WORD: yes and a guess of yes are metered, no and
 * a guess of no are not, and anything else is not known. */
fzn_metered_word_t fzn_netman_word(uint32_t value);

void fzn_netman_close(fzn_netman_t *n);

#endif /* FZN_NODE_NETMAN_H */
