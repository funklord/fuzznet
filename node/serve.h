/* The running node: the sockets it listens on and, for the remote hop, the
 * provisioned peers and crypto it needs. A per-user node sets listen_fd and
 * leaves udp_fd at -1; a node that also answers the network sets both and
 * fills the remote fields. Assemble a fzn_node_state_t and call fzn_node_run;
 * daemon.c (`fzn_daemon_main`, which fuzznetd calls) does exactly that from
 * its arguments.
 *
 * The loop body fzn_node_run_once is exposed so a test can drive one
 * poll-and-dispatch iteration over real sockets without a running daemon and
 * without a fork -- the poll timeout bounds it, so nothing here can hang a
 * suite.
 */

#ifndef FZN_NODE_SERVE_H
#define FZN_NODE_SERVE_H

/* Notices of this host's generation sent in one second. */
#define FZN_NODE_NOTICES_A_SECOND 32u
/* AND HOW OFTEN ONE HOST IS TOLD that its frame did not open. */
#define FZN_NODE_UNOPENED_A_SECOND 4u

#include <stddef.h>
#include <stdint.h>

#include "node.h"
#include "remote.h"
#include "local.h"
#include "events.h"
#include "replies.h"
#include "../net/udp.h"
#include "relay.h"
#include "asks.h"
#include "../chunk/split.h"
#include "../chunk/reassembly.h"
#include "../frame/freshness.h"
#include "../session/agree.h"
#include "fresh.h"

/* A LAN PROBE'S FIRST BYTE, sec 624: a frame's is its version, 1, and a
 * box's 0xFB (`session/box.h`). A probe is padded to the length of a
 * sealed hello; the one that answers it is eight bytes longer since sec 2276,
 * which is one part in eighteen more than was asked with. */
#define FZN_NODE_PROBE_MARK 0xFCu
#define FZN_NODE_PROBE_LEN 144u
/* ITS LAYOUT: the mark, its version, the prober's key, eight bytes drawn
 * at random, then -- version 2, sec 758 -- the prober's wall clock in
 * milliseconds, big-endian, so the hello answering it is stamped in the
 * prober's terms. A version 1 probe carries no clock and is answered as
 * before; both are taken, and version 2 is what is sent. The rest is 0. */
#define FZN_NODE_PROBE_VERSION 2u
#define FZN_NODE_PROBE_OFF_KEY 2u
#define FZN_NODE_PROBE_OFF_NONCE 34u
#define FZN_NODE_PROBE_OFF_CLOCK 42u
#define FZN_NODE_PROBE_NONCE_LEN 8u
/* HOW LONG AN ANSWER TO ONE IS TAKEN, sec 2276. */
#define FZN_NODE_PROBE_ANSWER_MS 60000u

/* The reply buffer the node provides when a consumer supplies none.
 *
 * IT USED TO BE THE CEILING, and raidcfgd measured what that cost: their
 * smallest `status` reading is 3,230 bytes and their largest 21,772, against
 * a cap of 512, so the consumer with the most to say could not answer at all.
 * A reply larger than one frame now travels as several -- see `reply` below
 * and `fzn_node_seal_reply_chunk`.
 *
 * 512 stays as the DEFAULT because it is a stack buffer in the poll loop and
 * a consumer that wants more is the consumer that knows how much more. Note
 * it is half of what a single frame can carry (FZN_SPLIT_MAX_PAYLOAD), so
 * even the one-frame case gains from supplying a buffer. */
#define FZN_NODE_REPLY_MAX 512u

/* The most a reply can ever be, because it is the most a receiver will
 * reassemble: FZN_REASM_MAX_CHUNKS pieces of FZN_SPLIT_MAX_PAYLOAD. A
 * `reply_cap` above this is not refused -- it is simply unreachable, since
 * `fzn_split_plan` will not plan more pieces than this and the node does not
 * send what it cannot plan. */
#define FZN_NODE_REPLY_CEILING \
	((size_t)FZN_SPLIT_MAX_PAYLOAD * (size_t)FZN_REASM_MAX_CHUNKS)

struct pollfd;
struct fzn_node_waiting;

typedef struct fzn_node_state {
	fzn_node_config_t config;
	int listen_fd;	/* the AF_UNIX listener, or -1 */
	/* NO MORE ACCEPTED while set, sec 1259: a node about to start again in
	 * place leaves what arrives in the listener's backlog for the image it
	 * starts, which keeps the listener, rather than answering it from the
	 * state it is leaving. Zero for every other node. */
	int hold_accepts;
	int udp_fd;	/* the UDP socket, or -1 */
	/* DATAGRAMS RECEIVED BY THEIR MARK, sec 1112: EF, AF41, any other DSCP,
	 * none -- whether the path kept what senders set. Counted when the socket
	 * reads marks (fzn_udp_read_marks); zero otherwise. */
	uint64_t marks_rx[4];
	/* Used only when udp_fd >= 0: the provisioned remote peers and the
	 * crypto that opens their frames. */
	const fzn_node_peer_t *peers;
	size_t peer_count;
	const fzn_hash_ops_t *hash;
	const fzn_aead_ops_t *aead;
	const fzn_sign_ops_t *sign;
	/* The receiver's replay window (frame/freshness.h), owned by the
	 * consumer and fed by every peer -- the nonce is globally unique, so
	 * one window serves all. A remote frame is dropped if it is absent. */
	fzn_replay_window_t *replay;
	/* The current time, for command expiry and chain validity. */
	uint64_t (*clock)(void);
	/* KEY AGREEMENT, sec 2243, for a session asked with a key of its own; NULL and
	 * such an ask goes unanswered. */
	const fzn_agree_ops_t *agree;
	/* The random source and this node's identity, needed to seal a reply.
	 * Leave rng NULL and no reply is sent even if the handler returns one. */
	const fzn_random_ops_t *rng;
	uint8_t node_pubkey[FZN_PUBKEY_LEN];
	/* Called after a remote caller is authenticated and decided -- GRANTED
	 * or DENIED; a DROPPED frame never authenticated, so nothing is handed
	 * up. The handler may write up to `reply_cap` bytes of reply payload
	 * into `reply` and return the length; the node seals that reply to the
	 * caller and sends it. Return 0 for no reply -- a denial, or a request
	 * needing none. This is the seam where a consumer's handler (its
	 * vocabulary) acts; NULL to only authenticate and authorise. */
	size_t (*on_remote)(void *ctx, fzn_node_remote_result_t result,
	                    const fzn_opened_t *req, uint8_t *reply,
	                    size_t reply_cap);
	void *on_remote_ctx;
	/* A SEALED BOX FROM A KEY WITH NO SESSION HERE, sec 619: a datagram
	 * opening with FZN_BOX_MARK (`session/box.h`), which no frame does --
	 * a stranger's contact request, or an invite's ask (sec 896), which is
	 * why it says where it came from. Handed over as received. A contact
	 * request is answered with nothing: the asker learns of approval from
	 * the user's first offer (sec 614). NULL drops every box. */
	void (*on_box)(void *ctx, const uint8_t *box, size_t len, const fzn_udp_addr_t *from);
	/* WHO BEYOND THIS NODE'S OWN USER MAY HOLD `get events`, sec 899. NULL takes
	 * none. */
	fzn_node_local_hears_t hears;
	void *hears_ctx;
	/* LOCAL CONNECTIONS NOT YET A WHOLE REQUEST, sec 903, and the poll's own
	 * room: grown as they fill, the node's to keep. A connection that has
	 * said nothing waits here and holds no other back. */
	struct fzn_node_waiting *waiting;
	size_t n_waiting, waiting_cap;
	struct pollfd *polled;
	int *polled_subscribers;
	size_t polled_cap;
	/* A WAIT'S OWN, sec 949: it may run inside a pass still reading `polled`.
	 * Read to its end before anything is served, as a wait may run in a wait. */
	struct pollfd *wait_polled;
	size_t wait_polled_cap;
	void *on_box_ctx;
	/* A VISITOR'S LINE, sec 1835: a datagram opening with FZN_VISIT_MARK, or
	 * one at the door with FZN_VISIT_OUTSIDE_MARK
	 * (node/visit.h), handed over as received. NULL drops every one. */
	void (*on_visit)(void *ctx, const uint8_t *datagram, size_t len, const fzn_udp_addr_t *from);
	void *on_visit_ctx;
	/* WHETHER A KEPT REPLY, `len` long, may go to `sender` at `from` again, sec 2283: asked before each, and
	 * counted by whoever bounds what a sender is answered, as `on_remote` never sees one resent.
	 * NULL sends it. */
	int (*on_again)(void *ctx, const uint8_t *sender, const fzn_udp_addr_t *from, size_t len);
	void *on_again_ctx;
	/* A LAN PROBE, sec 624: a datagram opening with FZN_NODE_PROBE_MARK,
	 * which no frame and no box does, handed over with where it came from
	 * -- a probe is answered there or not at all. NULL drops every probe. */
	void (*on_probe)(void *ctx, const uint8_t *probe, size_t len, const fzn_udp_addr_t *from);
	void *on_probe_ctx;
	/* THE LAST TWO PROBES THIS NODE SENT, sec 2276 (`fzn_node_probe_sent`): the random bytes a
	 * hello must carry to be the answer to one, until when by the monotonic clock. A hello that
	 * carries others was drawn by somebody else's probe and says nothing of where its sender is. */
	struct {
		uint8_t nonce[FZN_NODE_PROBE_NONCE_LEN];
		uint64_t until_ms;
	} probed[2];
	/* A HOST'S ANSWER TO THIS DEVICE'S JOIN PROBE, sec 1288: a datagram
	 * marked 0xFE (`node/offer.h`), handed over before any frame check, as
	 * a LAN probe is. NULL drops it. */
	void (*on_offer_answer)(void *ctx, const uint8_t *answer, size_t len, const fzn_udp_addr_t *from);
	void *on_offer_answer_ctx;
	/* A HOST OF ANOTHER GENERATION ANSWERING, sec 1759: its notice
	 * (`node/ages.h`), handed over as the two above are. NULL drops it. A
	 * frame of another generation that comes here is answered with one by
	 * this node itself, FZN_NODE_NOTICES_A_SECOND at most, counted in the
	 * two below. */
	void (*on_age)(void *ctx, const uint8_t *notice, size_t len, const fzn_udp_addr_t *from);
	void *on_age_ctx;
	uint64_t notices_at;
	unsigned notices;
	/* AND THE WORD THAT A FRAME DID NOT OPEN, sec 2245, on a count of its own for each host it
	 * is said to (sec 2276): on the one above, 32 datagrams of rubbish a second, which need
	 * name nobody, left every host here untold. */
	struct fzn_node_untold {
		uint8_t sender[FZN_PUBKEY_LEN];
		uint64_t at;
		unsigned n;
	} unopened[FZN_NODE_NOTICES_A_SECOND];
	/* A PEER'S CLOCK OFF BY MORE THAN THE WINDOW ALLOWS, sec 714: a frame
	 * that opened under `sender`'s session -- its own, so this cannot be a
	 * stranger's -- refused for its expiry, `expires_at` against `now`:
	 * passed already (its clock behind) or past the window's horizon (its
	 * clock ahead). A replay within the window is not reported. Such a
	 * frame is dropped unanswered as before; this only says why, which
	 * nothing did, so a device a few minutes out reached no one and both
	 * ends saw silence. NULL says nothing. */
	void (*on_stale)(void *ctx, const uint8_t sender[FZN_PUBKEY_LEN], uint64_t expires_at,
	                 uint64_t now, uint64_t max_ahead);
	void *on_stale_ctx;
	/* A FRAME OPENED FROM `sender`, any kind, sec 1826: it is up and asking.
	 * A host serving no socket only asks, and was heard by nothing else, so
	 * its holder took a machine that was up for silent. NULL says nothing. */
	void (*on_heard)(void *ctx, const uint8_t sender[FZN_PUBKEY_LEN]);
	void *on_heard_ctx;
	/* AND WHERE IT CAME FROM, for one no host relayed: sec 2194. */
	void (*on_heard_at)(void *ctx, const uint8_t sender[FZN_PUBKEY_LEN], const fzn_udp_addr_t *from);
	/* A FRAME FROM A SENDER NOT SERVED HERE, sec 2058, before it is dropped: the sender
	 * as the frame names it -- unproved -- and the frame, for a holder that keeps
	 * another way to open it (`fzn_node_frame_opens`): a device dropped as taken out,
	 * asked still and served nothing, which asking is how it is heard. Read only, and
	 * answered by nothing. NULL says nothing. */
	void (*on_unserved)(void *ctx, const uint8_t sender[FZN_PUBKEY_LEN], const uint8_t *frame,
	                    size_t flen);
	void *on_unserved_ctx;
	/* A FRAME NAMING ONE SERVED HERE THAT DID NOT OPEN, sec 2238, before it is dropped: sealed
	 * with a key this node has not, or forged -- the sender is what the frame says, unproved.
	 * Told so that somebody can be: to the sender it is silence. NULL says nothing. */
	void (*on_shut)(void *ctx, const uint8_t sender[FZN_PUBKEY_LEN]);
	void *on_shut_ctx;
	/* REQUESTS THIS NODE AWAITS, sec 636: their sockets polled beside the
	 * serving ones, each answer handed to its callback, each past its
	 * deadline failed. NULL awaits nothing. */
	fzn_node_asks_t *asks;
	/* THE SESSIONS GRANTED HERE, sec 932: with this set a peer may ask for one,
	 * and a session frame is served as a full frame would be, its answer in
	 * one when it fits. NULL asks are dropped and session frames unread. */
	struct fzn_node_sessions *sessions;
	/* THE KEYS ITS PEERS ASKED TO TALK UNDER, sec 2245 (`node/fresh.h`), or NULL: an ask for
	 * them goes unanswered, and every frame is under the pair's lasting key. With them,
	 * `agree` and `clock_ms` are needed too; `on_fresh` is told of each asker answered. */
	fzn_node_fresh_t *fresh;
	void (*on_fresh)(void *ctx, const uint8_t sender[FZN_PUBKEY_LEN], int unopened);
	void *on_fresh_ctx;
	/* A SESSION FRAME WITH NO MESSAGE, sec 935: said, and answered by nothing, from
	 * a peer whose capability stands. NULL drops them. */
	void (*on_said)(void *ctx, const fzn_opened_t *said);
	void *on_said_ctx;
	/* A SESSION FRAME OF NO SESSION HELD HERE, sec 2391, before it is looked at as one to relay:
	 * 1 where HANDLE was this host's own, whatever became of the frame. NULL has none. */
	int (*on_link)(void *ctx, uint32_t handle, uint8_t *frame, size_t len, const fzn_udp_addr_t *from);
	void *on_link_ctx;
	/* THE TIME IN A GRANT, ms: NULL says `clock`'s, in whole seconds. */
	uint64_t (*clock_ms)(void);
	/* THE SESSION THE REQUEST BEING ANSWERED CAME IN, as its slot plus one, for
	 * the length of serving it, and 0 for a full frame. */
	size_t answering;
	/* WHERE THE REQUEST BEING ANSWERED CAME FROM, sec 621: set for the
	 * length of an `on_remote` call and NULL otherwise, so a handler can
	 * tell a peer the address it saw -- and never decides who the peer is
	 * by it (sec 596). */
	const fzn_udp_addr_t *asking_from;
	/* AND THE HOPS IT HAD LEFT, sec 622: the frame's hop byte, outside
	 * its seal, so a relay can refuse a frame another relay sent on. */
	uint8_t asking_hops;
	/* RELAYING, sec 622: when set, a frame whose sender and message id a
	 * route names is sent on to where the route goes, unread, before any
	 * frame check; and every granted frame's address is noted as where its
	 * sender was seen. NULL relays nothing and notes nothing. */
	fzn_node_relay_t *relay;
	/* A RELAYED SESSION'S FRAME CHARGED, sec 1050: to `owner`, who asked for
	 * the session's ways, `bytes` long; 0 drops it unsent. NULL charges
	 * nothing. */
	int (*relay_charge)(void *ctx, const uint8_t owner[FZN_PUBKEY_LEN], size_t bytes);
	void *relay_charge_ctx;
	/* WHERE A REMOTE HANDLER WRITES ITS REPLY, borrowed and sized by the
	 * consumer; NULL uses a FZN_NODE_REPLY_MAX buffer on the node's own
	 * stack. A consumer whose answers exceed one frame supplies one here
	 * and the node splits it -- the alternative was every consumer driving
	 * `chunk/split.h` around a cap fuzznet chose, which is the duplication
	 * this library exists to remove.
	 *
	 * It must outlive the state, and it is written on every datagram the
	 * handler answers, so it is not somewhere to keep anything. */
	uint8_t *reply;
	size_t reply_cap;
	/* The same seam on the LOCAL access method, which had none until the
	 * node started handing its request line on. `node/local.h` carries the
	 * contract and the one way it differs from `on_remote`: it is not
	 * called for a denied caller.
	 *
	 * The asymmetry in the TYPES is not an oversight either. A remote reply
	 * is a payload this node seals, so it is bytes; a local reply is
	 * written straight to a stream socket the caller is reading as text,
	 * so it is `char` and the handler owns its terminator. Giving them one
	 * type would mean one of the two lying about what it produces. */
	size_t (*on_local)(void *ctx, fzn_authz_verdict_t verdict,
	                   fzn_origin_t origin, const fzn_peer_t *peer,
	                   const fzn_request_t *request,
	                   char *reply, size_t reply_cap);
	void *on_local_ctx;
	/* WHETHER THIS REQUEST WAITS ITS TURN, sec 1740: asked of a local
	 * line about to be served inside `fzn_node_wait_answering`, 1 leaves its
	 * connection as it is until a pass of the loop. For a request that must
	 * ask a peer itself, which a wait does not let it. NULL defers none. */
	int (*defers)(void *ctx, const uint8_t *line, size_t len);
	void *defers_ctx;
	/* A LOCAL CONNECTION TAKEN TO BE ANSWERED LATER, sec 2020: while
	 * `on_local` answers a text line, `local_taking` is 1 and `local_fd` the
	 * connection's; a handler that sets `local_taken` keeps it -- nothing is
	 * written to it and it is not closed, the handler's own to answer and
	 * close when what it waits for comes. A request that must ask another
	 * host so answers while the loop serves everybody else; answered inside
	 * the request, it held the loop the whole 3 s a host has to answer.
	 * 0 outside a local line's handler, and in a wait inside one, so a
	 * datagram served there takes nothing. */
	int local_taking, local_fd, local_taken;
	/* A LOCAL CALLER THIS NODE DENIES, handed here alone to be judged
	 * (`fzn_node_serve_local_judged`, sec 852), or NULL to deny it. */
	fzn_node_local_handler_t on_local_denied;
	void *on_local_denied_ctx;
	/* A LOCAL CLIENT'S BINARY MESSAGE, sec 1113 (`fzn_local_binary`): the
	 * message after its length, its sender's origin and credentials, which
	 * a permit is judged by (sec 1152), and `fd`, which the handler answers
	 * on. 1 when it keeps `fd` -- a channel held open, its own to close --
	 * and 0 when the node closes it. NULL closes every one. */
	int (*on_binary)(void *ctx, int fd, fzn_origin_t origin, const fzn_peer_t *peer,
	                 const uint8_t *msg, size_t len);
	void *on_binary_ctx;
	/* STEP 8 OF SEC 4.7, WHICH THE REMOTE PATH DID NOT HAVE.
	 *
	 * `fzn_node_serve_datagram` runs steps 1 to 7 and stops -- sec 362
	 * taught the node to ANSWER in several frames while it could still
	 * only be ASKED in one, so `node/caller.h` had to refuse an over-large
	 * request outright. With a table here a request may arrive chunked:
	 * every piece is authenticated and authorised on its own, and the
	 * handler is called once, when the message completes.
	 *
	 * OPTIONAL, and NULL is the honest spelling for a node that does not
	 * take chunked requests -- the same choice `fzn_admit_env_t` makes,
	 * and for the same reason: inventing a table for a consumer would be
	 * inventing a memory bound on its behalf. Without one, a frame whose
	 * `chunks` is greater than 1 is DROPPED rather than handed up as a
	 * fragment, because a fragment is not the request anybody sent.
	 *
	 * REASSEMBLY IS LAST ON PURPOSE. Every chunk passes the seal, the
	 * freshness window, the replay window and the capability chain BEFORE
	 * it is allowed to occupy a slot, so a stranger cannot fill the table
	 * -- which is what step 8 being step 8 means. */
	fzn_reasm_t *reassembly;
	/* THE REPLIES SENT, kept a few seconds, sec 737: given, a request
	 * resent -- the same sender, message and bytes -- is answered with the
	 * kept reply and its handler is not run again. NULL keeps none. */
	fzn_node_replies_t *replies;
	/* A KEPT REPLY'S PIECES ASKED AGAIN, sec 1214: the askings answered,
	 * and the pieces they sent again. */
	uint64_t wants_answered, pieces_sent_again;
	/* A REPLY SENT, sec 737: to `req`'s sender, `len` bytes in `pieces`
	 * of the `planned` (fewer when a piece would not seal or send), kept
	 * when it was a kept reply answering a resend, to `to`. Said so a
	 * request answered and an answer never arriving can be told apart.
	 * NULL says nothing. */
	void (*on_replied)(void *ctx, const fzn_opened_t *req, size_t len, unsigned pieces,
	                   unsigned planned, int kept, const fzn_udp_addr_t *to);
	void *on_replied_ctx;
	/* A PIECE REASSEMBLY REFUSED, sec 741, with why: `piece` as it opened,
	 * from `from`. Said so a sender over its quota is seen at the node it
	 * cannot reach; otherwise both ends saw only silence. NULL says
	 * nothing. */
	void (*on_refused)(void *ctx, const fzn_opened_t *piece, fzn_reasm_err_t err,
	                   const fzn_udp_addr_t *from);
	void *on_refused_ctx;
	/* LOCAL SUBSCRIBERS, sec 609: given, a `get events` from this node's
	 * own user is kept as a subscriber here and polled for hanging up;
	 * NULL takes none, and `get events` reaches the handler like any
	 * request. The consumer publishes to it (`node/events.h`). */
	fzn_node_events_t *events;
	/* A DAEMON'S OWN DESCRIPTORS, sec 831: up to FZN_NODE_OWN_FDS_MAX named
	 * by `own_fds` each pass, polled beside the node's, and `own_ready`
	 * told of each one readable or hung up. NULL polls none. A wait in turn
	 * (`fzn_node_wait_answering`) polls them too, since sec 835, so
	 * `own_ready` may be called in the middle of a step. */
	size_t (*own_fds)(void *ctx, int *fds, size_t cap);
	void (*own_ready)(void *ctx, int fd);
	void *own_ctx;
	/* HOW LONG THE LAST `fzn_node_run_once` SPENT ANSWERING, sec 993: from
	 * its poll's return to its own, in milliseconds -- the loop held by
	 * what came in, apart from the wait for it. */
	uint64_t held_ms;
	/* AND WHICH LOCAL REQUEST TOOK LONGEST OF IT, sec 994: its first two
	 * words, verb and subject -- never what follows, which may be a secret
	 * -- or a datagram, by the type of what it asked and the first of its sender's key, sec
	 * 2260: "request 34.1 of 9b68d0d9"; empty when nothing was answered. */
	char held_what[40];
	uint64_t held_what_ms;
	/* THE LAST REQUEST a handler was given: whose, and its type; `asked` 0 for none yet. */
	uint8_t asked_of[4], asked_type[2];
	int asked;
	/* HOW MANY DATAGRAMS A PASS READS FROM `udp_fd` while more are waiting,
	 * sec 1594: 0 for FZN_NODE_DATAGRAMS_A_PASS, which is what a daemon
	 * wants; 1 for a fixture stepping a request's pieces one at a time. */
	unsigned datagrams_a_pass;
} fzn_node_state_t;

/* A pass's datagrams when `datagrams_a_pass` is 0, and the time past which
 * it reads no more however many wait, in milliseconds. */
#define FZN_NODE_DATAGRAMS_A_PASS 128u
#define FZN_NODE_DATAGRAMS_PASS_MS 10u

/* How many of a daemon's own descriptors a pass polls. */
#define FZN_NODE_OWN_FDS_MAX 16u

/* WHETHER `frame`, `flen` bytes, OPENS under `peer`'s session, sec 2058: tried on a
 * copy, so the frame is left as it came. 1 it does; 0 it does not, or `state` has no
 * hash or AEAD, or the frame is longer than a datagram. Says nothing of its freshness. */
int fzn_node_frame_opens(const fzn_node_state_t *state, const fzn_node_peer_t *peer,
                         const uint8_t *frame, size_t flen);

/* The provisioned remote peer whose identity is `sender`, or NULL. Pure. */
const fzn_node_peer_t *fzn_node_find_peer(const fzn_node_peer_t *peers,
                                          size_t count,
                                          const uint8_t sender[FZN_PUBKEY_LEN]);

/* One poll-and-dispatch iteration, waiting at most timeout_ms (-1 blocks).
 * Accepts a ready local connection and serves it, receives a ready datagram
 * and serves it. Returns the number of descriptors served, 0 on a timeout. */
/* WHAT SERVING GREW, sec 903, given back as the node stops: connections still
 * saying their request closed. The state may serve again after. */
void fzn_node_serve_release(fzn_node_state_t *state);

/* SAY `payload` TO `sender` IN ITS SESSION, unasked, to where its last frame came
 * from. 1 sent, or 0: it holds no session here, or the payload is too long. */
int fzn_node_serve_say(fzn_node_state_t *state, const uint8_t sender[FZN_PUBKEY_LEN],
                       const uint8_t *payload, size_t len);
/* THE SAME, the datagram marked DSCP `dscp` (net/udp.h): a call's media, so
 * the queues it crosses serve it first (sec 1111). 0 is unmarked. */
int fzn_node_serve_say_marked(fzn_node_state_t *state, const uint8_t sender[FZN_PUBKEY_LEN],
                              const uint8_t *payload, size_t len, uint8_t dscp);
/* THE SAME, and the one frame sent besides at each of `ways`, `n_ways` of them, that is not
 * where the last frame came from: a ring, said at every way the host was heard at lately, sec
 * 2014. How many were so sent besides into `also`, where not NULL. */
int fzn_node_serve_say_ways(fzn_node_state_t *state, const uint8_t sender[FZN_PUBKEY_LEN],
                            const uint8_t *payload, size_t len, uint8_t dscp,
                            const fzn_udp_addr_t *ways, size_t n_ways, size_t *also);

int fzn_node_run_once(fzn_node_state_t *state, int timeout_ms);

/* A WAIT THAT ANSWERS PEERS: until `fd` is readable, or `timeout_ms` has
 * passed, serve each datagram the node's own socket receives -- and, with
 * `local`, each local client. 1 when `fd` is readable, 0 at the deadline.
 *
 * For a request asked in turn -- one the round sends and waits on before
 * it goes on (reconciliation's, among others: sec 637's residue). Without
 * it two hosts asking each other at once each waited out the other's
 * timeout, and on a shared round timer every device of an estate did so
 * together, every round (sec 720).
 *
 * LOCAL CLIENTS ONLY WHERE THE CALLER SAYS, sec 727: a local verb may
 * change what the waiting step holds, so a step that holds nothing a verb
 * touches passes `local`. Without it, at 5 per cent loss in turn waits
 * followed one another and every run of the estate's journey met a local
 * client unanswered past 5 s.
 *
 * AND THE DAEMON'S OWN DESCRIPTORS, sec 835, `own_ready` told of each
 * readable one as a pass tells it. */
int fzn_node_wait_answering(fzn_node_state_t *state, int fd, unsigned timeout_ms, int local);

/* Run the node until the process is signalled -- the daemon body. It calls
 * fzn_node_run_once forever with no timeout; nothing here stops it, which is
 * what a daemon is, so a caller that needs to stop drives run_once itself. */
void fzn_node_run(fzn_node_state_t *state);

/* A PROBE SENT with these random bytes, whose answers `s` takes from now on, sec 2276. */
void fzn_node_probe_sent(fzn_node_state_t *s, const uint8_t nonce[FZN_NODE_PROBE_NONCE_LEN]);

/* WHETHER A DATAGRAM THIS NODE SENT says that it knows whom it is sent to, sec 2276: a frame
 * under a pairing, or an answer to a visitor at the door. Not the words anybody can draw from
 * it: that a frame is of another generation or did not open, a hello in answer to a probe, and
 * what comes in a box. By the length alone where it is sealed. */
int fzn_node_answers_known(const uint8_t *frame, size_t len);

#endif
