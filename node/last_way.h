/*
 * WHERE EACH HOST OF THIS USER'S ESTATE WAS LAST HEARD, sec 2218: the last
 * way it is asked at, where nothing newer is known. What a daemon hears is in
 * memory, so a host started again, or its backup restored on another machine,
 * held no way to a device that had joined it by a code and never said an
 * address. One row per host in persist slot FZN_PERSIST_LAST_WAY, keyed by
 * its key, laid out as `node/last_way_row.situ`.
 *
 * READ ONCE, at the first question, and answered from memory after. WRITTEN
 * SELDOM: only where the way is another than the one kept, where that one has
 * been quiet for FZN_LAST_WAY_QUIET_MS -- a host heard by two ways is not one
 * that moves to and fro -- and no oftener than each FZN_LAST_WAY_EVERY_MS for
 * a host, since a NAT may give it a port anew all day.
 *
 * Which hosts are of the estate, and when a way is used, are the caller's.
 */
#ifndef FZN_NODE_LAST_WAY_H
#define FZN_NODE_LAST_WAY_H

#include <stddef.h>
#include <stdint.h>

#include "../net/udp.h"
#include "../persist/persist.h"

#define FZN_LAST_WAY_QUIET_MS 60000u
#define FZN_LAST_WAY_EVERY_MS 600000u

typedef struct fzn_last_way {
	uint8_t host[32];
	char at[FZN_UDP_HOST_MAX];
	uint16_t port;
	uint64_t since_us;
	/* THIS RUN'S, by the caller's running clock, 0 for not in it: when the
	 * way kept was heard, and when it was written. */
	uint64_t heard_ms, written_ms;
	/* The caller's: that it was said to be used. */
	int said;
} fzn_last_way_t;

typedef struct fzn_last_ways {
	const fzn_persist_ops_t *store;
	fzn_last_way_t *row;
	size_t n, cap;
	/* Rows that would not read, or had no room. */
	size_t unread;
	int loaded;
} fzn_last_ways_t;

typedef enum fzn_last_way_err {
	FZN_LAST_WAY_OK = 0,       /* written */
	FZN_LAST_WAY_SAME = 1,     /* the way kept, or one beside it: nothing written */
	FZN_LAST_WAY_WAITS = 2,    /* another, written no oftener than it may be */
	FZN_LAST_WAY_MALFORMED = -1,
	FZN_LAST_WAY_BACKEND = -2, /* the store would not write; held in memory */
	FZN_LAST_WAY_MEMORY = -3
} fzn_last_way_err_t;

/* THE ROW OF `host`, NULL for none. Good until the next call that adds one. */
fzn_last_way_t *fzn_last_way_of(fzn_last_ways_t *w, const uint8_t host[32]);

/* WHETHER `host` HEARD AT `at` AND `port` WOULD BE WRITTEN NOW: OK where it
 * would, else SAME or WAITS, the way kept marked heard where it is that. */
fzn_last_way_err_t fzn_last_way_news(fzn_last_ways_t *w, const uint8_t host[32], const char *at, uint16_t port,
                                     uint64_t now_ms);

/* `host` HEARD THERE: written where `fzn_last_way_news` says OK. */
fzn_last_way_err_t fzn_last_way_heard(fzn_last_ways_t *w, const uint8_t host[32], const char *at, uint16_t port,
                                      uint64_t now_us, uint64_t now_ms);

/* NO HOST OF THE ESTATE'S ANY MORE: its row removed. 1 where it is gone, 0 where
 * the store would not. */
int fzn_last_way_forget(fzn_last_ways_t *w, const uint8_t host[32]);

void fzn_last_ways_free(fzn_last_ways_t *w);

#endif /* FZN_NODE_LAST_WAY_H */
