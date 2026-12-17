/* Watching how hard the estate's other hosts work, and being watched: project.md sec 1867.
 *
 * WATCHED: a host that asked is sent a sample every so often for as long as it asked for,
 * a minute at a time, so one that is gone costs no more than that. One watched by nobody
 * measures nothing.
 *
 * WATCHING: while somebody here looks, each other host is asked again well within the time
 * it was asked for. A sample is the answer to every asking, so a host whose own sending does
 * not arrive here -- no socket it can reach, a NAT shut -- is only asked more often, and one
 * that answers nothing less and less.
 *
 * What is decided, and the messages. No sockets, no clock, no log: the daemon has those,
 * and says what it sent and could not.
 */
#ifndef FZN_NODE_LOAD_WATCH_H
#define FZN_NODE_LOAD_WATCH_H

#include <stddef.h>
#include <stdint.h>

#include "../chain/chain.h"
#include "machine_load.h"

#define FZN_LOAD_EVERY_MAX_S 60u
#define FZN_LOAD_FOR_S 60u       /* how long a host is asked for, and asked again at half */
#define FZN_LOAD_FOR_MAX_S 300u
#define FZN_LOAD_QUIET_MAX_MS 30000u /* the longest between two askings of a host that is silent */
#define FZN_LOAD_OLD_MS 60000u   /* and of one that does not know the question */
#define FZN_LOAD_LOOKED_MS 15000u /* a looker that asked no more for this long has gone */
#define FZN_LOAD_CPUS_MAX 1024u
#define FZN_LOAD_WATCH_LEN 5u
#define FZN_LOAD_SAMPLE_MAX (2u + 4u + 1u + 16u + 2u + FZN_LOAD_CPUS_MAX + 1u + FZN_MACHINE_LOAD_CARDS_MAX * 18u)

/* ---- the messages ---- */

/* `watch` into `out`: its length, 0 for figures out of range. `for_s` 0 ends it. */
size_t fzn_load_watch_write(unsigned every_s, unsigned for_s, uint8_t *out, size_t cap);
int fzn_load_watch_read(const uint8_t *msg, size_t len, unsigned *every_s, unsigned *for_s);

/* A reading as a `sample` into `out`, FZN_LOAD_SAMPLE_MAX at the most: its length, or 0. A
 * processor numbered past FZN_LOAD_CPUS_MAX is left out, one that is off is said unknown. */
size_t fzn_load_sample_write(const fzn_machine_load_t *load, uint8_t *out, size_t cap);
/* Whether `msg` is a whole sample. */
int fzn_load_sample_ok(const uint8_t *msg, size_t len);

/* ---- who watches here ---- */

typedef struct fzn_load_watcher {
	uint8_t key[FZN_PUBKEY_LEN];
	unsigned every_s;
	uint64_t until_ms, next_ms;
} fzn_load_watcher_t;

/* ZEROED TO BEGIN WITH, as the hosts below: both grow to as many as there are. */
typedef struct fzn_load_watchers {
	fzn_load_watcher_t *rows;
	size_t count, room;
} fzn_load_watchers_t;

/* `key` asked: kept until then, or with `for_s` 0 no longer. 0 without the memory. */
int fzn_load_watchers_take(fzn_load_watchers_t *w, const uint8_t key[FZN_PUBKEY_LEN], unsigned every_s,
                           unsigned for_s, uint64_t now_ms);
/* THE NEXT WHO IS DUE A SAMPLE, its next set; NULL for nobody more. Whoever's time is
 * over is dropped on the way. */
const fzn_load_watcher_t *fzn_load_watchers_due(fzn_load_watchers_t *w, uint64_t now_ms);
void fzn_load_watchers_free(fzn_load_watchers_t *w);

/* ---- whom this host watches ---- */

typedef struct fzn_load_host {
	uint8_t key[FZN_PUBKEY_LEN];
	uint8_t *sample;
	size_t sample_len;
	uint64_t heard_ms; /* when `sample` came; 0 for none */
	uint64_t asked_ms; /* when last asked; 0 for not yet */
	unsigned silences; /* askings unanswered since it was last heard */
	int waiting;       /* asked, and neither answered nor given up */
	int old;           /* it does not know the question */
} fzn_load_host_t;

typedef struct fzn_load_hosts {
	fzn_load_host_t *rows;
	size_t count, room;
	uint64_t looked_ms; /* when somebody here last looked; 0 for nobody */
	unsigned every_s;
} fzn_load_hosts_t;

/* SOMEBODY HERE LOOKS, and wants a sample every `every_s`. */
void fzn_load_hosts_looked(fzn_load_hosts_t *h, unsigned every_s, uint64_t now_ms);
/* Whether anybody does still. */
int fzn_load_hosts_wanted(const fzn_load_hosts_t *h, uint64_t now_ms);

/* `key`'s row; NULL for none, and where `make` without the memory for one. */
fzn_load_host_t *fzn_load_hosts_of(fzn_load_hosts_t *h, const uint8_t key[FZN_PUBKEY_LEN], int make);

/* WHETHER TO ASK IT NOW. And that it was. */
int fzn_load_host_due(const fzn_load_hosts_t *h, const fzn_load_host_t *host, uint64_t now_ms);
void fzn_load_host_asked(fzn_load_host_t *host, uint64_t now_ms);
/* WHAT CAME, asked for or sent: a sample, kept; NULL for silence; anything else, a host
 * that does not know the question. 1 when a sample was kept. */
int fzn_load_host_said(fzn_load_host_t *host, const uint8_t *msg, size_t len, uint64_t now_ms);

/* Every row let go, as nobody looks any more: the next to look begins anew. */
void fzn_load_hosts_free(fzn_load_hosts_t *h);

#endif /* FZN_NODE_LOAD_WATCH_H */
