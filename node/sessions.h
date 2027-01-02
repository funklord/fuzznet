/*
 * THE SESSIONS THIS HOST GRANTED, sec 932: who a session frame's handle means.
 * `wire/session_frame.h` is the frame; this is the table a host keeps of them.
 *
 * ASKED IN A FULL FRAME and granted in one, so a session's sender is one whose
 * frame opened, and its capability the one that frame named. Nothing here says
 * whether either still stands: that is judged for each frame, from the peer as
 * it now is, as a full frame's is. A session outlives no revocation.
 *
 * AT MOST FIVE A SENDER, so a table grows with the peers and no further: one
 * confirmed and spoken in, one granted and unused, one asked, and two left and
 * heard in for a while yet (secs 2005, 2391). No stranger can add one, and a
 * caller has no limit to reach but its own peers.
 *
 * A REPLAY MOVES NOTHING. An ask heard again is answered with the grant it had
 * while that grant stands. An old ask, replayed, gets a grant whose keys its
 * replayer cannot derive, and the session in use is not touched: a granted
 * session replaces the one before only when its first frame opens, which only
 * the asker can make.
 *
 * LOST WITH THE HOST: a table is memory. A session frame then finds nothing and
 * is met with silence, as nothing may be said to a sender nobody can name, and
 * the sender asks again.
 *
 * A KEY MADE FOR THE SESSION ALONE, sec 2243, at each end that can: the pair's key
 * is as old as the pairing and is on the disk of both, so what was said under
 * keys derived from it alone is open to whoever recorded it and comes by either
 * disk later. The asker's half waits here for the grant and the granter's is gone
 * before the grant is sent. What such a session was said in goes with it, so its
 * asker asks another now and then and after a call.
 *
 * THE HANDLE IS THE PLACE: its low bits a slot, its high bits drawn, so a frame
 * finds its session in one step and a slot reused does not answer to the old
 * handle. The tag is what proves anything; the high bits only keep a stale
 * frame from spending a decryption.
 */
#ifndef FZN_NODE_SESSIONS_H
#define FZN_NODE_SESSIONS_H

#include <stddef.h>
#include <stdint.h>

#include "../chain/chain.h"
#include "../session/agree.h"
#include "../session/random.h"
#include "../wire/session_frame.h"

#define FZN_NODE_SESSION_FROM_MAX 128u
#define FZN_NODE_SESSION_SLOT_BITS 24u
#define FZN_NODE_SESSION_SLOT_MASK ((1u << FZN_NODE_SESSION_SLOT_BITS) - 1u)

/* HOW MANY LEFT FOR ANOTHER are heard in yet, of one sender. */
#define FZN_NODE_SESSIONS_LEFT 2u

typedef struct fzn_node_session {
	fzn_session_end_t end;
	uint8_t sender[FZN_PUBKEY_LEN];
	uint8_t capability[FZN_CAP_ID_LEN];
	/* THE KEY IT WAS DERIVED FROM: a peer paired afresh has no such session. */
	uint8_t root[FZN_AEAD_KEY_LEN];
	/* THE EXCHANGE AS IT WENT, so an ask heard again is granted the same. */
	uint8_t ask[FZN_SESSION_ASK_LEN];
	uint8_t grant[FZN_SESSION_GRANT_LEN];
	/* WHERE ITS LAST FRAME CAME FROM: a frame this host says first goes there, so
	 * it follows a peer that moves. */
	uint8_t from[FZN_NODE_SESSION_FROM_MAX];
	unsigned from_len;
	uint8_t used;
	uint8_t confirmed; /* a frame of it has opened */
	/* LEFT FOR ANOTHER, sec 2391, while the other end may still speak in it: heard in, and
	 * never spoken in. Whoever holds the table lets it go a little after the other end was
	 * heard in the one it was left for, which is `answered` on that one. */
	uint8_t old, answered;
	/* THE ORDER IT WAS MADE IN among this table's. */
	uint64_t made;
	/* THE LATEST EXPIRY of a frame of it, by the other end's clock: when that last spoke. */
	uint32_t said_until;
	/* THIS HOST ASKED IT, sec 1018, of another host: `root` is then the key this
	 * host sends under, and it stands once the grant is taken. */
	uint8_t initiator;
	/* WHEN A FRAME OF IT LAST CAME, and it was last asked anew, sec 1904, in the
	 * monotonic milliseconds of whoever writes them: 0 for never. */
	uint64_t heard_ms, asked_ms;
	/* THE KEYS MADE FOR IT ALONE, sec 2243, `once` 1 where both ends made one:
	 * this end's secret until the keys are derived, and both public halves. */
	uint8_t once;
	uint8_t secret[FZN_AGREE_SECRET_LEN];
	uint8_t ask_once[FZN_SESSION_ONCE_LEN], grant_once[FZN_SESSION_ONCE_LEN];
	/* WHEN IT WAS MADE, of the same clock and by the same writer; that it carried a
	 * call, and when that ended; and since when another is asked for in its place. */
	uint64_t made_ms, ended_ms, renew_ms;
	uint8_t carried;
} fzn_node_session_t;

typedef struct fzn_node_sessions {
	fzn_node_session_t *table;
	size_t cap;
	uint64_t made; /* how many were, ever */
} fzn_node_sessions_t;

/* AN ASK ANSWERED: `grant_out` the body to send, kept in the table. `root` the
 * key `sender` sends under, `now_ms` this host's clock. 1, or 0 when no room or
 * no random could be had, and the caller answers nothing: the sender stays on
 * full frames. */
int fzn_node_sessions_grant(fzn_node_sessions_t *t, const uint8_t sender[FZN_PUBKEY_LEN],
                            const uint8_t capability[FZN_CAP_ID_LEN],
                            const uint8_t root[FZN_AEAD_KEY_LEN],
                            const uint8_t ask[FZN_SESSION_ASK_LEN], uint64_t now_ms,
                            const fzn_hash_ops_t *hash, const fzn_random_ops_t *rng,
                            uint8_t grant_out[FZN_SESSION_GRANT_LEN]);

/* THE SAME WITH A KEY OF EACH END'S FOR THE SESSION ALONE: `once` what came with
 * the ask, and `once_out` this end's, to go after the grant. Refused, 0, where
 * `once` agrees on nothing. A NULL `once` is the call above. */
int fzn_node_sessions_grant_once(fzn_node_sessions_t *t, const uint8_t sender[FZN_PUBKEY_LEN],
                                 const uint8_t capability[FZN_CAP_ID_LEN],
                                 const uint8_t root[FZN_AEAD_KEY_LEN],
                                 const uint8_t ask[FZN_SESSION_ASK_LEN],
                                 const uint8_t once[FZN_SESSION_ONCE_LEN], uint64_t now_ms,
                                 const fzn_hash_ops_t *hash, const fzn_random_ops_t *rng,
                                 const fzn_agree_ops_t *agree,
                                 uint8_t grant_out[FZN_SESSION_GRANT_LEN],
                                 uint8_t once_out[FZN_SESSION_ONCE_LEN]);

/* WHAT `handle` NAMES, or NULL. Good until the table next grants. */
fzn_node_session_t *fzn_node_sessions_find(fzn_node_sessions_t *t, uint32_t handle);

/* THE SESSION `sender` USES, or NULL: confirmed, as only a frame says where it is. */
fzn_node_session_t *fzn_node_sessions_of(fzn_node_sessions_t *t,
                                         const uint8_t sender[FZN_PUBKEY_LEN]);

/* AN ASK OF `peer`, sec 1018: a slot kept, and `ask_out` the body to send it in a
 * full frame, naming the handle the slot hears under. `root` the key this host
 * sends `peer` full frames under. The same ask while one is unanswered, so a
 * grant to either try is taken. 1, or 0 when no room or no random. */
int fzn_node_sessions_ask(fzn_node_sessions_t *t, const uint8_t peer[FZN_PUBKEY_LEN],
                          const uint8_t capability[FZN_CAP_ID_LEN],
                          const uint8_t root[FZN_AEAD_KEY_LEN], const fzn_random_ops_t *rng,
                          uint8_t ask_out[FZN_SESSION_ASK_LEN]);

/* THE SAME WITH A KEY FOR THE SESSION ALONE, its public half to `once_out`, to go
 * after the ask. A NULL `agree` is the call above; and an ask waiting made the
 * other way is let go, as its grant would not be the one looked for. */
int fzn_node_sessions_ask_once(fzn_node_sessions_t *t, const uint8_t peer[FZN_PUBKEY_LEN],
                               const uint8_t capability[FZN_CAP_ID_LEN],
                               const uint8_t root[FZN_AEAD_KEY_LEN], const fzn_random_ops_t *rng,
                               const fzn_agree_ops_t *agree, uint8_t ask_out[FZN_SESSION_ASK_LEN],
                               uint8_t once_out[FZN_SESSION_ONCE_LEN]);

/* `peer`'S GRANT TO THIS HOST'S ASK, taken: both keys derived, and the session
 * standing, said to `to` until a frame of `peer`'s says where it is. The one it
 * replaces is kept to hear in, as `peer` speaks in it until a frame of the new
 * one reaches it (sec 2005). 1, or 0 when no ask of `peer` waits or the hash
 * refused. */
int fzn_node_sessions_asked(fzn_node_sessions_t *t, const uint8_t peer[FZN_PUBKEY_LEN],
                            const uint8_t grant[FZN_SESSION_GRANT_LEN], const fzn_hash_ops_t *hash,
                            const uint8_t *to, unsigned to_len);

/* THE SAME, `once` what came after the grant or NULL. An ask with a key for the
 * session alone takes no grant without one, nor the other way round. */
int fzn_node_sessions_asked_once(fzn_node_sessions_t *t, const uint8_t peer[FZN_PUBKEY_LEN],
                                 const uint8_t grant[FZN_SESSION_GRANT_LEN],
                                 const uint8_t once[FZN_SESSION_ONCE_LEN], const fzn_hash_ops_t *hash,
                                 const fzn_agree_ops_t *agree, const uint8_t *to, unsigned to_len);

/* A FRAME OF `s` OPENED. Its first, and it is the one spoken in from here; the one
 * before is left, and heard in yet. A frame of one left moves nothing where that
 * came before the one spoken in, and where it came after, this host goes back to it:
 * both ends tell alike which that is, so in whatever order grants and words pass
 * each other the two end in the same one (sec 2391).
 *
 * BUT WHERE THE OTHER END HAS ONE NO MORE, as after its program was started again, the
 * later may be that one: a frame said before what was last heard in the session spoken in
 * moves nothing, and one said some seconds after it does. `expires_at` is the frame's, by
 * the other end's clock, and the caller has judged it: one past it is not passed here. */
void fzn_node_sessions_confirm(fzn_node_sessions_t *t, fzn_node_session_t *s, uint32_t expires_at);

/* `s` WIPED AND ITS SLOT FREE. */
void fzn_node_sessions_drop(fzn_node_session_t *s);

/* EVERY SESSION WITH `sender` THAT MAY BE SPOKEN OR HEARD IN, sec 2460, those left for another
 * too: with the one spoken in gone alone, a frame of one left would make that the one spoken in
 * again. An ask that waits for its answer stays. How many. */
size_t fzn_node_sessions_drop_all(fzn_node_sessions_t *t, const uint8_t sender[FZN_PUBKEY_LEN]);

/* THE TABLE WIPED AND LET GO. */
void fzn_node_sessions_release(fzn_node_sessions_t *t);

#endif /* FZN_NODE_SESSIONS_H */
