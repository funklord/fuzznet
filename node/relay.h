/*
 * RELAYING, project.md sec 622: fuzzypickles' volunteer relay (their sec 7,
 * PEER_RELAY) brought into fuzznet as step 4b of sec 608 -- the two tables
 * a relay keeps. The decision of what to relay is the daemon's.
 *
 * WHAT A RELAY DOES. A peer A asks relay R, in a request on their session,
 * to forward a frame A sealed for T; R sends it, unread, from R's serving
 * socket to where it last saw T. T answers to where the frame came from,
 * which is R, and R must send that answer on to A unread too -- a request
 * here waits for its answer, where fuzzypickles' relayed frames were
 * fire-and-forget. So:
 *
 *   - ROUTES: for a while after forwarding, a frame from T carrying the
 *     forwarded frame's message id goes back to where A asked from. Keyed
 *     by (sender key, message id), both in a frame's plaintext head.
 *   - SEEN: where each peer was last seen -- the address a granted frame
 *     came from -- so R can reach a host behind a NAT that keeps talking
 *     to it. Never who a peer IS (sec 596): only where to send.
 *
 * Both bounded, both kept in memory: a relay stores no frame, and loses
 * nothing worth keeping by restarting.
 */
#ifndef FZN_NODE_RELAY_H
#define FZN_NODE_RELAY_H

#include <stddef.h>
#include <stdint.h>

#include "../chain/authz.h" /* fzn_origin_t */
#include "../chain/chain.h" /* FZN_PUBKEY_LEN */
#include "../net/udp.h"

/* THE TABLES' OWN ROOM, until the caller gives more
 * (`fzn_node_relay_use`). Both learn from any sender, so they are bounded
 * and evict past the bound -- but by the room given, not by 64, which a
 * relay serving more devices than that passed every round. sec 704. */
#define FZN_NODE_RELAY_ROUTES_MAX 64u
#define FZN_NODE_RELAY_SEEN_MAX 64u
/* How long a forwarded frame's answers are routed back, seconds. */
#define FZN_NODE_RELAY_ROUTE_S 10u
/* A SESSION RELAYED, sec 1045: its frames forwarded both ways while either end
 * keeps talking -- each frame forwarded moves its route's end this far on. */
#define FZN_NODE_RELAY_SESSION_S 60u
/* HOW LONG where a host said hello from is its own and nobody else's, sec 2276. */
#define FZN_NODE_RELAY_ANOTHERS_S 120u
#define FZN_NODE_RELAY_SESSIONS_MAX 32u

typedef struct fzn_node_relay_route {
	uint8_t target[FZN_PUBKEY_LEN];
	uint32_t msg;
	fzn_udp_addr_t back;
	uint64_t until;
	int used;
	/* THIS HOST'S OWN, sec 1031: an answer to a frame it sent itself from its
	 * serving socket, routed on to the socket awaiting it here. */
	int own;
} fzn_node_relay_route_t;

/* ONE WAY OF A SESSION RELAYED, sec 1045: a session frame from `from` carrying
 * `handle` -- the receiver's, as every session frame does -- goes on to `to`
 * unread. A session's frames carry a handle, not a sender or a message id, so a
 * request's route cannot carry them; two of these, one each way, can. */
typedef struct fzn_node_relay_session {
	fzn_udp_addr_t from, to;
	uint32_t handle;
	/* WHO ASKED FOR IT, sec 1050: each frame forwarded either way is charged
	 * to this key's relay quota. */
	uint8_t owner[FZN_PUBKEY_LEN];
	/* AND THE OTHER END, whom it was asked to: whether the two are still carried between is
	 * asked of both, sec 2460. */
	uint8_t other[FZN_PUBKEY_LEN];
	uint64_t until;
	int used;
} fzn_node_relay_session_t;

typedef struct fzn_node_relay_seen {
	uint8_t key[FZN_PUBKEY_LEN];
	fzn_udp_addr_t at;
	uint64_t when;
	int used;
} fzn_node_relay_seen_t;

typedef struct fzn_node_relay {
	fzn_node_relay_route_t *routes;
	fzn_node_relay_seen_t *seen;
	size_t routes_cap, seen_cap;
	/* ONE SEEN SOMEWHERE ELSE than it was, or for the first time, sec 1907: set by
	 * `fzn_node_relay_saw`, cleared by whoever turns its ways. */
	int moved;
	/* TOLD OF EACH ONE SEEN, sec 1916, where set: the table keeps only where a key was last,
	 * and a host heard at two ways in one pass was known by the later alone. */
	void (*on_saw)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN], const fzn_udp_addr_t *at, uint64_t now);
	void *on_saw_ctx;
	fzn_node_relay_route_t own_routes[FZN_NODE_RELAY_ROUTES_MAX];
	fzn_node_relay_seen_t own_seen[FZN_NODE_RELAY_SEEN_MAX];
	fzn_node_relay_session_t own_sessions[FZN_NODE_RELAY_SESSIONS_MAX];
	fzn_node_relay_session_t *sessions;
	size_t sessions_cap, sessions_top; /* room, and how far it has been used: looked through for every frame */
} fzn_node_relay_t;

void fzn_node_relay_init(fzn_node_relay_t *r);

/* LARGER TABLES OF THE CALLER'S, sec 704: `routes` of `routes_cap` and
 * `seen` of `seen_cap`, all zero, which must outlive `r`, what is held copied
 * over. The rest is not written, so a caller's calloc costs no memory until it
 * is used (sec 1770). 0 for room smaller than the tables' own. */
int fzn_node_relay_use(fzn_node_relay_t *r, fzn_node_relay_route_t *routes, size_t routes_cap,
                       fzn_node_relay_seen_t *seen, size_t seen_cap);

/* AS THAT FOR THE SESSIONS RELAYED, sec 2252: two of `cap` to a session. With the 32 of its own a
 * seventeenth took the place of one that was talking, which asked again and took another's. */
int fzn_node_relay_use_sessions(fzn_node_relay_t *r, fzn_node_relay_session_t *sessions, size_t cap);

/* ROUTE `target`'s answers to message `msg` back to `back` until `now` +
 * FZN_NODE_RELAY_ROUTE_S: replacing a route for the same pair, else an
 * expired one, else the one nearest its end. */
void fzn_node_relay_route(fzn_node_relay_t *r, const uint8_t target[FZN_PUBKEY_LEN], uint32_t msg,
                          const fzn_udp_addr_t *back, uint64_t now);

/* AS `fzn_node_relay_route`, A ROUTE OF THIS HOST'S OWN, sec 1031: the answer
 * to a frame it sent from its serving socket -- a session asked where a host
 * behind a NAT said hello from -- routed to the socket that awaits it. */
void fzn_node_relay_route_own(fzn_node_relay_t *r, const uint8_t target[FZN_PUBKEY_LEN],
                              uint32_t msg, const fzn_udp_addr_t *back, uint64_t now);

/* WHETHER THE ROUTE FOR `sender`'s `msg` STANDING AT `now` IS THIS HOST'S OWN. */
int fzn_node_relay_owns(const fzn_node_relay_t *r, const uint8_t sender[FZN_PUBKEY_LEN],
                        uint32_t msg, uint64_t now);

/* WHERE A FRAME FROM `sender` FOR `msg` GOES BACK, into `back`: 1 when a
 * route stands at `now`. The route stays until it ends -- an answer may be
 * several frames. */
int fzn_node_relay_back(const fzn_node_relay_t *r, const uint8_t sender[FZN_PUBKEY_LEN],
                        uint32_t msg, uint64_t now, fzn_udp_addr_t *back);

/* A SESSION RELAYED between `a`, whose handle is `a_handle`, and `b`, whose is
 * `b_handle`, sec 1045: a frame from `a` carrying `b_handle` goes to `b`, and one
 * from `b` carrying `a_handle` to `a`, until FZN_NODE_RELAY_SESSION_S passes with
 * neither. Both ways replaced where either is held already, else an ended way's
 * place, else the nearest its end; both owned by `owner`, who asked (sec 1050),
 * NULL for none, and to `other`, who is at `b`. 0 when an argument is missing. */
int fzn_node_relay_session(fzn_node_relay_t *r, const fzn_udp_addr_t *a, uint32_t a_handle,
                           const fzn_udp_addr_t *b, uint32_t b_handle, uint64_t now,
                           const uint8_t owner[FZN_PUBKEY_LEN], const uint8_t other[FZN_PUBKEY_LEN]);

/* THE WAYS THAT STAND AT `now` judged again, sec 2460: a way's end moves on with each frame, so
 * one judged only when it was asked for went on for as long as its ends talked, whatever became
 * of them. Each that `why_not` gives a reason for ends; how many ways did. */
size_t fzn_node_relay_sessions_judge(fzn_node_relay_t *r, uint64_t now,
                                     const char *(*why_not)(void *ctx, const uint8_t owner[FZN_PUBKEY_LEN],
                                                            const uint8_t other[FZN_PUBKEY_LEN]),
                                     void *ctx);

/* WHERE A SESSION FRAME from `from` carrying `handle` goes on to, into `to`, and
 * whose way it is, into `owner` when not NULL: 1 when a way stands at `now`, its
 * end then moved on. */
int fzn_node_relay_session_to(fzn_node_relay_t *r, const fzn_udp_addr_t *from, uint32_t handle,
                              uint64_t now, fzn_udp_addr_t *to, uint8_t owner[FZN_PUBKEY_LEN]);

/* `key` WAS SEEN at `at` at `now`: replacing its last, else the oldest. */
void fzn_node_relay_saw(fzn_node_relay_t *r, const uint8_t key[FZN_PUBKEY_LEN],
                        const fzn_udp_addr_t *at, uint64_t now);

/* THE CLOCK THESE TIMES ARE BY was put `step_s` seconds on, or back: where each was seen is of the
 * same moment as before, sec 2250. */
void fzn_node_relay_clock_moved(fzn_node_relay_t *r, int64_t step_s);

/* WHERE `key` WAS LAST SEEN, into `at` and `*when`: 1 when it was. */
int fzn_node_relay_where(const fzn_node_relay_t *r, const uint8_t key[FZN_PUBKEY_LEN],
                         fzn_udp_addr_t *at, uint64_t *when);

/*
 * WHO MAY ASK, sec 762: journey 4's authorization, judged here so a table
 * test can try each request with each wrong caller -- the handlers that
 * use them sit in fuzznetd, where no test reaches them. An asker is what
 * this host knows of a sender: a member of its estate, or a standing
 * contact's host and whose, or neither -- a removed contact, a host whose
 * frame opened and nothing more. Each judgment is NULL when allowed and
 * otherwise the reason, which the handler says and answers.
 */
typedef struct fzn_node_relay_asker {
	int member;                    /* holds standing in this estate */
	int contact;                   /* a standing contact's host */
	uint8_t owner[FZN_PUBKEY_LEN]; /* that contact's user, when `contact`;
	                                * that member's, when `group_member` */
	/* A HOST ONE OF THIS USER'S GROUPS LISTS, its user a member there and
	 * no contact (sec 1406). Only a search reads it: a group already tells
	 * its members who each other is. */
	int group_member;
	/* AN APP'S KEY THIS HOST LET IN, and nobody's member or contact (sec 1928): asks the time
	 * and calls what its list names, and nothing else. */
	int client;
} fzn_node_relay_asker_t;

/* A FRAME RELAYED: this host relaying at all (`relay/enabled`), for its
 * estate and its contacts, one hop and never two (`hops` the request's
 * budget left), and only a frame the asker sealed itself (`own`). */
const char *fzn_node_relay_refuse_relay(const fzn_node_relay_asker_t *asker, int enabled,
                                        unsigned hops, int own);
/* AND FROM ONE CONTACT TO ANOTHER, sec 1905: `target` what this host knows of whom it is
 * for. Its own user's devices and the asker's own are carried to as ever; another contact's
 * only where this host's user lets it be a way between two people they know (`between`,
 * `relay/between-contacts`). */
const char *fzn_node_relay_refuse_between(const fzn_node_relay_asker_t *asker, const fzn_node_relay_asker_t *target,
                                          int between);
/* THE KEY MEANT, hidden in a question: a hash over the 16 bytes drawn for it and the key. 1,
 * or 0 when the hash refused. */
int fzn_node_relay_mark(const fzn_hash_ops_t *hash, const uint8_t nonce[16], const uint8_t key[FZN_PUBKEY_LEN],
                        uint8_t mark[32]);
/* AN INTRODUCTION ASKED: where a host is is its estate's to know. */
const char *fzn_node_relay_refuse_introduce(const fzn_node_relay_asker_t *asker);
/* A NOTIFY, about `about`: from a member, about a host this one knows; or
 * from a standing contact's host about another of that same contact's
 * (sec 698). */
const char *fzn_node_relay_refuse_notify(const fzn_node_relay_asker_t *asker,
                                         const fzn_node_relay_asker_t *about);
/* A TIME ASK, sec 719: a member's or a standing contact's. A removed
 * contact still reaches the hook (sec 701), and was answered. */
const char *fzn_node_relay_refuse_time(const fzn_node_relay_asker_t *asker);
/* A SEARCH ASKED, sec 1287: another of this estate's hosts, whose user's
 * every store this host's are (step 2); or a standing contact's host, its
 * stores run as that contact, each answering only what it already reads
 * here (step 4, sec 1291); or a host a shared group lists, run as that
 * member the same way (sec 1406). */
const char *fzn_node_relay_refuse_search(const fzn_node_relay_asker_t *asker);

/* THE REACHABILITY VERBS, sec 762 -- `fetch lan`, `get lan`, `get` and
 * `fetch address`, `get routing` -- asked over the local socket: the node's
 * own user's, as `get relay` and `get events` are. Who this host hears on
 * its network, the probes it sends there, where its peers see it and the
 * routes it holds are that user's to know. NULL for its own user. */
const char *fzn_node_relay_refuse_local(fzn_origin_t origin);

#endif /* FZN_NODE_RELAY_H */
