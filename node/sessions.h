/*
 * THE SESSIONS THIS HOST GRANTED, sec 932: who a session frame's handle means.
 * `wire/session_frame.h` is the frame; this is the table a host keeps of them.
 *
 * ASKED IN A FULL FRAME and granted in one, so a session's sender is one whose
 * frame opened, and its capability the one that frame named. Nothing here says
 * whether either still stands: that is judged for each frame, from the peer as
 * it now is, as a full frame's is. A session outlives no revocation.
 *
 * AT MOST THREE A SENDER, so a table grows with the peers and no further: one
 * confirmed, one granted and unused, and one replaced by an ask of this host's
 * own and heard in alone until the other end has moved (sec 2005). No stranger
 * can add one, and a caller has no limit to reach but its own peers.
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
#include "../session/random.h"
#include "../wire/session_frame.h"

#define FZN_NODE_SESSION_FROM_MAX 128u
#define FZN_NODE_SESSION_SLOT_BITS 24u
#define FZN_NODE_SESSION_SLOT_MASK ((1u << FZN_NODE_SESSION_SLOT_BITS) - 1u)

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
	/* REPLACED BY ONE THIS HOST ASKED, sec 2005, while the other end may still
	 * speak in it, not having heard the new one yet: heard in, never spoken in,
	 * and gone at the new one's first frame. `replaced` on the new one says
	 * that such a one waits. */
	uint8_t old, replaced;
	/* THIS HOST ASKED IT, sec 1018, of another host: `root` is then the key this
	 * host sends under, and it stands once the grant is taken. */
	uint8_t initiator;
	/* WHEN A FRAME OF IT LAST CAME, and it was last asked anew, sec 1904, in the
	 * monotonic milliseconds of whoever writes them: 0 for never. */
	uint64_t heard_ms, asked_ms;
} fzn_node_session_t;

typedef struct fzn_node_sessions {
	fzn_node_session_t *table;
	size_t cap;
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

/* `peer`'S GRANT TO THIS HOST'S ASK, taken: both keys derived, and the session
 * standing, said to `to` until a frame of `peer`'s says where it is. The one it
 * replaces is kept to hear in, as `peer` speaks in it until a frame of the new
 * one reaches it (sec 2005). 1, or 0 when no ask of `peer` waits or the hash
 * refused. */
int fzn_node_sessions_asked(fzn_node_sessions_t *t, const uint8_t peer[FZN_PUBKEY_LEN],
                            const uint8_t grant[FZN_SESSION_GRANT_LEN], const fzn_hash_ops_t *hash,
                            const uint8_t *to, unsigned to_len);

/* A FRAME OF `s` OPENED. Its first, and it stands, and whatever `sender` held
 * before goes; one of a session this host asked, and the one it replaced goes,
 * as `sender` has moved. One of a replaced session confirms nothing. */
void fzn_node_sessions_confirm(fzn_node_sessions_t *t, fzn_node_session_t *s);

/* `s` WIPED AND ITS SLOT FREE. */
void fzn_node_sessions_drop(fzn_node_session_t *s);

/* THE TABLE WIPED AND LET GO. */
void fzn_node_sessions_release(fzn_node_sessions_t *t);

#endif /* FZN_NODE_SESSIONS_H */
