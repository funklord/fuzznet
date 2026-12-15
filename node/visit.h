/*
 * A VISIT: a person logged in at a machine that is not of their estate, or is
 * and knows them only by a login, project.md sec 1835. This is what the two
 * ends say and keep; who may log in is node/auth.h's, what a visitor may do is
 * the host's settings', and the sockets and the clock are the caller's.
 *
 *   visitor                                   host
 *   hello   sealed to the code's box key  ->
 *                                         <-  door    signed: the door key
 *   enter   sealed to the door key        ->
 *                                         <-  entered in, refused or busy
 *   line    numbered, under the visit's   ->
 *           key                           <-  reply   to that number
 *
 * The layouts are node/visit_wire.situ's. A VISIT MAKES NOBODY A MEMBER: it
 * is in the host's memory alone and ends with it.
 *
 * THE DOOR KEY is drawn here, stands FZN_VISIT_DOOR_S and is wiped at twice
 * that, so a password recorded on the way is nothing to whoever takes the
 * machine later. The host signs it, as a box says nothing of who sealed it.
 *
 * THE COOKIE, sec 1841: a door's answer carries one made of the asker's address,
 * and `enter` says it back, so whoever is judged has been heard from where they
 * say they are, and a limit on one address cannot be spent in another's name.
 *
 * WHAT IS SEEN ON THE WAY says little: `enter` is one length whatever is in it,
 * and a line and its reply are padded to steps.
 *
 * Neither end tells a datagram it cannot use apart from silence: what is not
 * for it, is altered, or comes again out of turn is 0 and answered by nothing.
 */
#ifndef FZN_NODE_VISIT_H
#define FZN_NODE_VISIT_H

#include <stddef.h>
#include <stdint.h>

#include "../chain/chain.h"
#include "../local/vocabulary.h"
#include "../net/udp.h"
#include "../session/aead.h"
#include "../session/agree.h"
#include "../session/commitment.h"
#include "../session/random.h"
#include "auth.h"

/* THE CODE: `FZL1:` and base32 of the host's key, its box key, the port and
 * the address. No secret, and no permission: it says which machine reads the
 * password. */
#define FZN_VISIT_TEXT_PREFIX "FZL1:"
#define FZN_VISIT_TEXT_PREFIX_LEN 5u
#define FZN_VISIT_WHERE_MAX 64u
#define FZN_VISIT_TEXT_MAX (FZN_VISIT_TEXT_PREFIX_LEN + ((2u * FZN_PUBKEY_LEN + 2u + FZN_VISIT_WHERE_MAX) * 8u + 4u) / 5u + 1u)

#define FZN_VISIT_NONCE_LEN 16u
#define FZN_VISIT_SECRET_LEN 32u
#define FZN_VISIT_DOOR_S 600u
#define FZN_VISIT_IDLE_S 900u
#define FZN_VISIT_LIFE_S 43200u
/* And of one an outside authority let in, whose word cannot be asked again. */
#define FZN_VISIT_OUTSIDE_LIFE_S 3600u
/* A LINE LATER THAN THIS is not run: held back on the way while its visitor gave
 * it up, it would make its change when nobody expects it. */
#define FZN_VISIT_LATE_MS 8000u
/* The same reply to the same line again, this often and no more. */
#define FZN_VISIT_RESENDS 8u
/* Steps a line's and a reply's text are padded to. */
#define FZN_VISIT_LINE_STEP 64u
#define FZN_VISIT_REPLY_STEP 256u
#define FZN_VISIT_COOKIE_LEN 16u
/* A line's and a reply's datagram: its mark, the head's length and a text's
 * most. */
#define FZN_VISIT_MARK 0xF7u
/* And of what is said at a door: this, a proof of having the code, a box. */
#define FZN_VISIT_OUTSIDE_MARK 0xF6u
#define FZN_VISIT_OUTSIDE_LEN 18u
#define FZN_VISIT_HEAD_LEN 19u
#define FZN_VISIT_TEXT_ROOM (FZN_UDP_DATAGRAM_MAX - FZN_VISIT_HEAD_LEN - FZN_AEAD_TAG_LEN)
/* THE LINE THAT LEAVES, which no verb is: the visit ends as it is answered. */
#define FZN_VISIT_LEAVE "leave"

typedef struct fzn_visit_ops {
	const fzn_agree_ops_t *agree;
	const fzn_hash_ops_t *hash;
	const fzn_aead_ops_t *aead;
	const fzn_random_ops_t *rng;
	const fzn_sign_ops_t *sign;
} fzn_visit_ops_t;

typedef struct fzn_visit_code {
	uint8_t host[FZN_PUBKEY_LEN];
	uint8_t box[FZN_AGREE_PUBLIC_LEN];
	char where[FZN_VISIT_WHERE_MAX + 1u];
	size_t where_len;
	uint16_t port;
} fzn_visit_code_t;

/* WHETHER `where` IS AN ADDRESS OF SOME NETWORK'S OWN, sec 1850, which nobody
 * beyond that network reaches: a private, link-local or loopback one, or a name
 * only a local resolver knows. A public name may still lead to one. */
int fzn_visit_where_inside(const char *where);

/* AS TEXT into `out`, FZN_VISIT_TEXT_MAX: its length, or 0 for an address out
 * of shape. And FROM TEXT: 1, or 0 for what is no such code. */
size_t fzn_visit_code_text(const fzn_visit_code_t *c, char *out, size_t cap);
int fzn_visit_code_parse(const char *text, size_t len, fzn_visit_code_t *out);

/* ---- the host --------------------------------------------------------------- */

/* ONE WHO IS IN. */
typedef struct fzn_visitor {
	uint64_t handle;  /* 0 for a row unused */
	uint8_t key[FZN_AEAD_KEY_LEN];
	uint8_t nonce[FZN_VISIT_NONCE_LEN]; /* the attempt that let them in */
	uint8_t reply_key[FZN_AGREE_PUBLIC_LEN]; /* and what its answer is sealed to */
	uint8_t secret[FZN_VISIT_SECRET_LEN];
	char principal[FZN_AUTH_PRINCIPAL_MAX + 1u];
	char audience[FZN_AUTH_AUDIENCE_MAX + 1u];
	char source[16];                    /* as the verdict said: who let them in */
	char mark[FZN_AUTH_MARK_LEN + 1u];  /* the caller's: of the password that let them in */
	char attributes[FZN_AUTH_ATTRIBUTES_MAX + 1u]; /* the caller's: an outside authority's words */
	int by_key;                         /* in by a key, and which */
	uint8_t pubkey[FZN_PUBKEY_LEN];
	uint64_t entered_ms, heard_ms;
	uint32_t idle_s, life_s;
	uint32_t number;                    /* the last line taken, 0 for none */
	uint32_t before;                    /* and the one before it (`_later`) */
	unsigned resent;                    /* its reply, again */
	uint8_t reply[FZN_UDP_DATAGRAM_MAX]; /* and its reply, as sent */
	size_t reply_len;
} fzn_visitor_t;

typedef struct fzn_visit_door {
	fzn_agree_secret_t secret;
	uint64_t drawn_ms;
} fzn_visit_door_t;

/* ATTEMPTS OVER LATELY, refused or their visit ended: the same one sent again
 * is refused and not checked again. As many as a host that judges one a second
 * can have while a door's key stands, so none recorded is ever judged twice. */
#define FZN_VISIT_REFUSALS 1280u

typedef struct fzn_visit_host {
	fzn_visit_ops_t ops;
	uint8_t self[FZN_PUBKEY_LEN], box[FZN_AGREE_PUBLIC_LEN];
	fzn_visit_door_t door[2]; /* now's, and the one before */
	fzn_visitor_t **rows;     /* on the heap, as many as were let in */
	size_t n_rows;
	uint8_t (*refused)[FZN_VISIT_NONCE_LEN]; /* on the heap, once there is one */
	size_t refused_at;
	uint8_t cookie_key[FZN_AEAD_KEY_LEN];
	int cookie_drawn;
} fzn_visit_host_t;

void fzn_visit_host_init(fzn_visit_host_t *h, const fzn_visit_ops_t *ops, const uint8_t self[FZN_PUBKEY_LEN],
                         const uint8_t box[FZN_AGREE_PUBLIC_LEN]);
/* `box` BEHIND A PROOF of having `host_box`, the key it is for, into `out`: its
 * length, or 0 where the two do not fit a datagram. And back: 1 with the box in a
 * datagram made so. For any box to a host that junk must not hold up (sec 1844):
 * a contact's request and an invite's ask go so beside the box alone, which is
 * what a host from before this reads. */
size_t fzn_visit_proved(const fzn_hash_ops_t *hash, const uint8_t host_box[FZN_AGREE_PUBLIC_LEN], const uint8_t *box,
                        size_t len, uint8_t *out, size_t cap);
int fzn_visit_proof_ok(const fzn_hash_ops_t *hash, const uint8_t host_box[FZN_AGREE_PUBLIC_LEN],
                       const uint8_t *datagram, size_t len, const uint8_t **box, size_t *box_len);
/* A DOOR'S OTHER BOX KEY, from now on: what was said to the one before is
 * nothing, and whoever is in stays in. */
void fzn_visit_host_rekey(fzn_visit_host_t *h, const uint8_t box[FZN_AGREE_PUBLIC_LEN]);
/* THE BOX in a datagram said at this door, by somebody who has its code: 1, or 0
 * for anything else, at the cost of one hash (sec 1841). */
int fzn_visit_host_box(const fzn_visit_host_t *h, const uint8_t *datagram, size_t len, const uint8_t **box,
                       size_t *box_len);
/* EVERYBODY OUT, and the keys wiped. */
void fzn_visit_host_release(fzn_visit_host_t *h);

/* WHAT A BOX HELD, opened by the box key: whether it is a hello. */
int fzn_visit_is_hello(const uint8_t *plain, size_t len);

/* THE ANSWER TO A HELLO from `from`, its address in any bytes that are the same
 * each time, for logins to `audience`: a datagram into `out`
 * (FZN_UDP_DATAGRAM_MAX), its length or 0. */
size_t fzn_visit_host_hello(fzn_visit_host_t *h, const uint8_t *plain, size_t len, const uint8_t *from,
                            size_t from_len, const char *audience,
                            uint64_t now_ms, uint8_t *out, size_t cap);

/* AN ATTEMPT, read. `credential` is wiped by the caller once judged. */
typedef struct fzn_visit_attempt {
	uint8_t nonce[FZN_VISIT_NONCE_LEN];
	uint8_t reply_key[FZN_AGREE_PUBLIC_LEN];
	char principal[FZN_AUTH_PRINCIPAL_MAX + 1u];
	uint8_t credential[FZN_AUTH_PASSWORD_MAX];
	size_t credential_len;
	/* BY A KEY INSTEAD, which signed this door: `credential` is the key, 32
	 * bytes, and `principal` only who it says it is. */
	int by_key;
	int unremembered; /* the caller's: refused at no cost, so not kept as over */
} fzn_visit_attempt_t;

/* `box` TAKEN AS AN ATTEMPT from where its hello was: 1 with `*a`, to be judged and answered by one of
 * the two below; 2 for one answered before, `out` and `*out_len` the same
 * answer to send again; 0 for anything else. */
int fzn_visit_host_enter(fzn_visit_host_t *h, const uint8_t *box, size_t len, const uint8_t *from, size_t from_len,
                         uint64_t now_ms,
                         fzn_visit_attempt_t *a, uint8_t *out, size_t cap, size_t *out_len);
/* LET IN as `principal`, the verdict's word -- what an attempt by a key says of
 * itself is nobody's word -- with the answer to send into `out`: its length, or
 * 0 with nobody in. */
size_t fzn_visit_host_in(fzn_visit_host_t *h, const fzn_visit_attempt_t *a, const char *principal,
                         const char *audience, const char *source, uint32_t idle_s, uint32_t life_s,
                         uint64_t now_ms, uint8_t *out, size_t cap);
/* NOT: refused, or `busy_s` above 0 for not decided. */
size_t fzn_visit_host_not(fzn_visit_host_t *h, const fzn_visit_attempt_t *a, uint32_t busy_s,
                          uint8_t *out, size_t cap);

/* A LINE: 1 with `*who` and the line, NUL-ended, in `line` (FZN_VISIT_TEXT_ROOM
 * + 1), to be run and answered by `fzn_visit_host_reply`; 2 for the last one
 * come again, its reply in `who->reply` to send again; 0 for anything else. */
int fzn_visit_host_line(fzn_visit_host_t *h, const uint8_t *datagram, size_t len, uint64_t now_ms,
                        fzn_visitor_t **who, char *line, size_t cap, size_t *line_len);
/* NOT NOW: the line just taken is put back, to be taken when the visitor sends
 * it again. */
void fzn_visit_host_later(fzn_visitor_t *who);
/* ITS REPLY, kept in `who->reply`, `who->reply_len` to send; 0 for one too
 * long. */
int fzn_visit_host_reply(fzn_visit_host_t *h, fzn_visitor_t *who, const char *text, size_t len);

/* WHO HOLDS `handle`, or NULL: a line that was run may have put anybody out. */
fzn_visitor_t *fzn_visit_host_find(const fzn_visit_host_t *h, uint64_t handle);
/* `who` IS OUT: `*who` is good no more. And everybody quiet past their idle
 * time or past their life, each told to `out` first; how many. */
void fzn_visit_host_out(fzn_visit_host_t *h, fzn_visitor_t *who);
size_t fzn_visit_host_sweep(fzn_visit_host_t *h, uint64_t now_ms,
                            void (*out)(void *ctx, const fzn_visitor_t *who), void *ctx);

/* ---- the visitor's machine --------------------------------------------------- */

typedef enum fzn_visit_state {
	FZN_VISIT_NONE = 0,
	FZN_VISIT_ASKING,   /* the hello is out */
	FZN_VISIT_AT_DOOR,  /* the door key is here, and what to log in to */
	FZN_VISIT_ENTERING,
	FZN_VISIT_IN,
	FZN_VISIT_REFUSED,
	FZN_VISIT_BUSY      /* `again_s` */
} fzn_visit_state_t;

typedef struct fzn_visit {
	fzn_visit_state_t state;
	fzn_visit_code_t code;
	uint8_t nonce[FZN_VISIT_NONCE_LEN];
	fzn_agree_secret_t reply;
	uint8_t door_key[FZN_AGREE_PUBLIC_LEN];
	char audience[FZN_AUTH_AUDIENCE_MAX + 1u];
	char principal[FZN_AUTH_PRINCIPAL_MAX + 1u];
	uint64_t handle;
	uint8_t key[FZN_AEAD_KEY_LEN];
	uint32_t number; /* the line last asked */
	uint8_t cookie[FZN_VISIT_COOKIE_LEN];
	uint64_t entered_ms;
	uint32_t idle_s, life_s, again_s;
} fzn_visit_t;

/* BEGUN at `code`: the hello to send, into `out`; its length or 0. */
size_t fzn_visit_begin(fzn_visit_t *v, const fzn_visit_ops_t *ops, const fzn_visit_code_t *code,
                       uint8_t *out, size_t cap);
/* A DATAGRAM TAKEN while asking or entering: 1 when `state` moved. */
int fzn_visit_take(fzn_visit_t *v, const fzn_visit_ops_t *ops, const uint8_t *datagram, size_t len);
/* AT THE DOOR, what to send to be let in, the visit's time counted from `now_ms`,
 * before the host's can begin, so no line of it seems late for an answer that was; and once refused or told busy, to
 * try again, while its key stands. */
size_t fzn_visit_enter(fzn_visit_t *v, const fzn_visit_ops_t *ops, const char *principal,
                       const uint8_t *password, size_t password_len, uint64_t now_ms, uint8_t *out, size_t cap);
/* THE SAME WITHOUT A PASSWORD, sec 1835's stage 4: by `self`, the key
 * `ops->sign` signs with, whose owner the host may know -- `principal` who that
 * is here. What is signed names the host, its door's key and this attempt, so
 * it opens no other door and not this one twice. */
size_t fzn_visit_enter_key(fzn_visit_t *v, const fzn_visit_ops_t *ops, const uint8_t self[FZN_PUBKEY_LEN],
                           const char *principal, uint64_t now_ms, uint8_t *out, size_t cap);
/* IN, and `now_ms` by a clock that runs while a machine sleeps: the next line's datagram, the same one to be sent until it is answered. */
size_t fzn_visit_line(fzn_visit_t *v, const fzn_visit_ops_t *ops, const char *line, size_t len, uint64_t now_ms,
                      uint8_t *out, size_t cap);
/* ITS REPLY, NUL-ended into `out`: 1, or 0 for anything else. */
int fzn_visit_reply(fzn_visit_t *v, const fzn_visit_ops_t *ops, const uint8_t *datagram, size_t len,
                    char *out, size_t cap, size_t *out_len);
/* WIPED. */
void fzn_visit_end(fzn_visit_t *v);

#endif /* FZN_NODE_VISIT_H */
