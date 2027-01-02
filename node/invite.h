/*
 * AN INVITE: one code a host shows, and a device that reads it joins, project.md
 * sec 896. netcfgd's: a phone has a camera and a host has none, so of a join's
 * two carries (`get prekey` to the host, a card back) only one has a road. An
 * invite makes that one enough. The other goes over the network, sealed.
 *
 * WHAT THE TEXT SAYS: `FZI1:` and RFC 4648 base32, upper case with no padding,
 * so a QR code takes it in its alphanumeric mode:
 *
 *     host   32    the inviting host's key: whose card to accept
 *     agree  32    its box key: what the device seals to
 *     secret 16    one use, what lets a stranger's box through
 *     port    2
 *     where        the rest, its address, letters, digits and `.-:`
 *
 * THE EXCHANGE, each a box (`session/box.h`) in one datagram, sent again by the
 * device until it is answered or the invite lapses:
 *
 *     ask     `FZI` 1, the secret, the device's prekey record
 *     answer  `FZI` 2, the secret, this part, the parts, a piece of the card
 *     refusal `FZI` 3, the secret, the host's signature, why's length, why
 *
 * A REFUSAL, sec 2035: a host that will not pair the device says why at once,
 * signed by `host` over the secret, the device's key and the words, so neither
 * a person who read the code nor anyone else can turn a device away in its
 * name. A device of a build from before reads no refusal, and asks on as it
 * did.
 * A card can pass a datagram, so it goes in parts. The ask is safe to repeat:
 * the same device is answered the same card, and any other refused.
 *
 * WHO IS BELIEVED. The device believes a card signed by `host`, as a card says of
 * its sponsor, so a person who photographed the text cannot answer with a card of
 * their own. The host, by one of two kinds of invite, the holder's of 2026-11-05:
 *
 *   OPEN      the secret alone: whoever holds the text joins.
 *   CONFIRMED the first device to ask waits, named to the host's user, until
 *             `grant invite KEY`; `remove invite KEY` turns it away. Its asks go
 *             on meanwhile, and the first after the grant is answered the card.
 *
 * `add invite` says which, or the host setting `invite/confirm` does.
 *
 * HERE, sec 1758: an invite for another program of the same person's on the
 * same machine that keeps a store of its own -- on Android each app is a unix
 * user, so two of one person's cannot share one. The estate is the person's on
 * that machine and not a program's, so such a host is let in with the standing
 * of the host that let it in: a root by a root. It says 127.0.0.1, an ask of it
 * from anywhere else is refused, and the two are named as one machine
 * (`host/machine`): with its card it is told the machine's name and its own
 * program's, and says both of itself, as any host may (sec 1771). Whoever hands the text over has asked the person already,
 * so it is OPEN. `as NAME` says which program asks: one of that name already on
 * this machine is the one it replaces -- removed, and installed again with a
 * new key -- and is voted out, its acts kept.
 */

#ifndef FZN_NODE_INVITE_H
#define FZN_NODE_INVITE_H

#include <stddef.h>
#include <stdint.h>

#include "../prekey/prekey.h"
#include "../provision/provision.h"

#define FZN_INVITE_TEXT_PREFIX "FZI1:"
#define FZN_INVITE_TEXT_PREFIX_LEN 5u
#define FZN_INVITE_SECRET_LEN 16u
#define FZN_INVITE_WHERE_MAX 45u
#define FZN_INVITE_FIXED_LEN (2u * FZN_PUBKEY_LEN + FZN_INVITE_SECRET_LEN + 2u)
#define FZN_INVITE_TEXT_MAX \
	(FZN_INVITE_TEXT_PREFIX_LEN + ((FZN_INVITE_FIXED_LEN + FZN_INVITE_WHERE_MAX) * 8u + 4u) / 5u + 1u)
/* THE SECRET IS KEPT IN MEMORY ALONE, so a restart ends every invite. As many
 * may be open as a host's user makes, sec 903. */
#define FZN_INVITE_LIFE_S 600u
/* HOW LONG A DEVICE GOES ON ASKING the code's host once handed a code (`add join`): a window
 * waiting on the join looks as long, sec 2042. */
#define FZN_INVITE_ASK_FOR_S 900u
#define FZN_INVITE_LIFE_MAX_S 86400u
/* ONE KEPT ON DISK, sec 1894, for a machine whose program is installed later: until it is
 * used, or a month by default and three at the most, and across restarts. */
#define FZN_INVITE_KEPT_LIFE_S (30u * 86400u)
#define FZN_INVITE_KEPT_LIFE_MAX_S (90u * 86400u)

/* A program's name, `add invite here as NAME`: an Android application id. */
#define FZN_INVITE_PROGRAM_MAX 64u

/* WHAT GOES WITH A CARD, sec 1771: nothing, or for an invite here the machine's
 * name, 16 hex digits, and after a space the program's -- then its length in a
 * byte, always. */
#define FZN_INVITE_HERE_MAX (16u + 1u + FZN_INVITE_PROGRAM_MAX)
#define FZN_INVITE_CARD_MAX (FZN_PROVISION_MAX_LEN + FZN_INVITE_HERE_MAX + 1u)

#define FZN_INVITE_MARK_LEN 4u
#define FZN_INVITE_ASK_LEN (FZN_INVITE_MARK_LEN + FZN_INVITE_SECRET_LEN + FZN_PREKEY_LEN_TOTAL)
/* AND THE MACHINE'S NAME AFTER IT, sec 1895: a byte of length and the name, as the machine
 * calls itself (`uname -n`), where an invite may be for one machine. */
#define FZN_INVITE_NAME_MAX 64u
#define FZN_INVITE_ASK_NAMED_MAX (FZN_INVITE_ASK_LEN + 1u + FZN_INVITE_NAME_MAX)
#define FZN_INVITE_PART_MAX 900u
#define FZN_INVITE_ANSWER_HEAD (FZN_INVITE_MARK_LEN + FZN_INVITE_SECRET_LEN + 2u)
#define FZN_INVITE_ANSWER_MAX (FZN_INVITE_ANSWER_HEAD + FZN_INVITE_PART_MAX)
#define FZN_INVITE_PARTS(len) (((len) + FZN_INVITE_PART_MAX - 1u) / FZN_INVITE_PART_MAX)
/* WHY A HOST REFUSED, printable ASCII, said to the person at the device. */
#define FZN_INVITE_WHY_MAX 200u
#define FZN_INVITE_REFUSAL_HEAD (FZN_INVITE_MARK_LEN + FZN_INVITE_SECRET_LEN + FZN_SIG_LEN + 1u)
#define FZN_INVITE_REFUSAL_MAX (FZN_INVITE_REFUSAL_HEAD + FZN_INVITE_WHY_MAX)

typedef struct fzn_invite {
	uint8_t host[FZN_PUBKEY_LEN];
	uint8_t agree[FZN_PUBKEY_LEN];
	uint8_t secret[FZN_INVITE_SECRET_LEN];
	char where[FZN_INVITE_WHERE_MAX + 1u];
	size_t where_len;
	uint16_t port;
} fzn_invite_t;

/* AS TEXT into `out`, FZN_INVITE_TEXT_MAX bytes, NUL-ended: its length, or 0
 * for an address past its bound or out of shape. */
size_t fzn_invite_text(const fzn_invite_t *in, char *out, size_t cap);

/* FROM TEXT: 1, or 0 for what is no invite. */
int fzn_invite_parse(const char *text, size_t len, fzn_invite_t *out);

/* WHETHER A REFUSAL, in its host's words, is of a code that lets nobody in any more, or not
 * this device: used, ended, past its time, or a person's no. Any other may pass -- this device
 * known there already, or another waiting by the code -- and the same code be good then. */
int fzn_invite_why_final(const char *why);

/* WHAT A BOX HOLDS: 1 for an ask, 2 for an answer, 3 for a refusal, 0 for none of them. */
int fzn_invite_kind(const uint8_t *plain, size_t len);

/* THE ASK: FZN_INVITE_ASK_LEN bytes into `out`. */
void fzn_invite_ask(const uint8_t secret[FZN_INVITE_SECRET_LEN],
                    const uint8_t record[FZN_PREKEY_LEN_TOTAL], uint8_t out[FZN_INVITE_ASK_LEN]);

/* THE ASK WITH THE MACHINE'S NAME after it, where there is one of 1 to 64 bytes: its
 * length. A host from before reads only an ask of FZN_INVITE_ASK_LEN, so only a join for an
 * invite made to go to one machine sends it (sec 1895). */
size_t fzn_invite_ask_named(const uint8_t secret[FZN_INVITE_SECRET_LEN], const uint8_t record[FZN_PREKEY_LEN_TOTAL],
                            const char *name, uint8_t out[FZN_INVITE_ASK_NAMED_MAX]);
/* THE NAME AN ASK CARRIES: 1 with it in `name`, 0 for an ask with none, or with one that
 * cannot be shown (sec 2430). */
int fzn_invite_ask_name(const uint8_t *plain, size_t len, char name[FZN_INVITE_NAME_MAX + 1u]);

/* ANSWER PART `part` of a card of `card_len` bytes, into `out`
 * (FZN_INVITE_ANSWER_MAX): its length, or 0 past the last part. */
size_t fzn_invite_answer(const uint8_t secret[FZN_INVITE_SECRET_LEN], const uint8_t *card,
                         size_t card_len, size_t part, uint8_t *out);

/* A REFUSAL of the device `device`'s ask, `why` (1 to FZN_INVITE_WHY_MAX printable
 * characters), signed by `sign` as the invite's host: its length into `out`, or 0 for
 * words out of shape or a signer that would not. */
size_t fzn_invite_refusal(const uint8_t secret[FZN_INVITE_SECRET_LEN], const uint8_t device[FZN_PUBKEY_LEN],
                          const char *why, const fzn_sign_ops_t *sign, uint8_t out[FZN_INVITE_REFUSAL_MAX]);
/* AND READ by the device: 1 with the words in `why` where it is the refusal of this
 * device's ask for the invite of `secret`, signed by its `host`; 0 for anything else. */
int fzn_invite_refusal_open(const uint8_t *plain, size_t len, const uint8_t secret[FZN_INVITE_SECRET_LEN],
                            const uint8_t host[FZN_PUBKEY_LEN], const uint8_t device[FZN_PUBKEY_LEN],
                            const fzn_sign_ops_t *verify, char why[FZN_INVITE_WHY_MAX + 1u]);

/* `here` PUT AFTER a card of `len` bytes in `card`, FZN_INVITE_CARD_MAX of it:
 * the length with it, or 0 for one too long. "" for an invite to anywhere. */
size_t fzn_invite_here_put(uint8_t *card, size_t len, const char *here);
/* AND TAKEN OFF AGAIN, into `here` (FZN_INVITE_HERE_MAX + 1): 1 with `*len` the
 * card's own, or 0 for what is not put so. */
int fzn_invite_here_take(const uint8_t *card, size_t *len, char *here);

/* ---- what a device gathers ------------------------------------------------ */

typedef struct fzn_invite_card {
	uint8_t bytes[FZN_INVITE_CARD_MAX];
	uint8_t have[(FZN_INVITE_CARD_MAX / FZN_INVITE_PART_MAX) + 2u];
	size_t parts, len;
} fzn_invite_card_t;

/* AN ANSWER TAKEN INTO `c`, for the invite of `secret`: 1 when the card is
 * whole, 0 while parts are wanted or this was none of it. */
int fzn_invite_card_take(fzn_invite_card_t *c, const uint8_t secret[FZN_INVITE_SECRET_LEN],
                         const uint8_t *plain, size_t len);

/* ---- what a host keeps ---------------------------------------------------- */

typedef struct fzn_invite_open {
	int used;                               /* the row is taken */
	uint8_t secret[FZN_INVITE_SECRET_LEN];
	uint64_t expires_at;
	int delegable;
	int here;                               /* this machine's alone, as above */
	char program[FZN_INVITE_PROGRAM_MAX + 1u]; /* which it is for, or empty */
	int confirm;                            /* a person says yes first */
	int asked;                              /* `device` waits on that */
	int approved;                           /* and has it */
	int claimed;                            /* a device has it */
	int kept;                               /* on disk too, sec 1894 */
	char machine[FZN_INVITE_NAME_MAX + 1u]; /* the one it is for, or "": sec 1895 */
	int misnamed;                           /* asked from a machine calling itself otherwise: as `confirm` */
	/* ENDED BY A PERSON HERE, sec 2189, `device` turned away where it was asked: let
	 * in by it nobody is, and it is kept FZN_INVITE_ASK_FOR_S, or its own life where
	 * that is shorter, for whoever still asks by it to be told. */
	int ended;
	int turned_away;                        /* and `device` was what was said no to, not the code */
	uint8_t device[FZN_PUBKEY_LEN];
	uint8_t card[FZN_INVITE_CARD_MAX];
	size_t card_len;
} fzn_invite_open_t;

typedef struct fzn_invites {
	fzn_invite_open_t *rows;
	size_t cap;
} fzn_invites_t;

/* A NEW ONE: its row, a lapsed one's where there is one, or NULL with no
 * memory. A row is good until the next add. */
fzn_invite_open_t *fzn_invites_add(fzn_invites_t *t, const uint8_t secret[FZN_INVITE_SECRET_LEN],
                                   int delegable, int confirm, uint64_t now, uint64_t expires_at);

/* THE ROW OF `secret` THAT `device` MAY HAVE: unclaimed and not lapsed, or
 * claimed by this device, which is the ask sent again and may outlast the
 * invite's life while its card is fetched. One waiting on a person is this
 * device's alone. NULL otherwise. */
fzn_invite_open_t *fzn_invites_find(fzn_invites_t *t, const uint8_t secret[FZN_INVITE_SECRET_LEN],
                                    const uint8_t device[FZN_PUBKEY_LEN], uint64_t now);

/* THE ROW WHERE `device` WAITS ON A PERSON, or NULL. */
fzn_invite_open_t *fzn_invites_waiting(fzn_invites_t *t, const uint8_t device[FZN_PUBKEY_LEN],
                                       uint64_t now);

/* THE RIGHT MACHINE ASKING WHERE A WRONG ONE WAITS, sec 1897: the row of `secret` made for
 * `name` and held by a device that called itself otherwise and nobody has let in, free again
 * for this one. NULL where it is not so held, or lapsed. */
fzn_invite_open_t *fzn_invites_named(fzn_invites_t *t, const uint8_t secret[FZN_INVITE_SECRET_LEN],
                                     const char *name, uint64_t now);

/* ENDED, `r`, as above: `turned_away` where a person said no to the device waiting, 0 where
 * the code was ended, whoever waits by it. */
void fzn_invite_end(fzn_invite_open_t *r, int turned_away, uint64_t now);
/* EVERY INVITE NOBODY HAS USED ENDED: how many were live. One used stays its
 * device's, whose card may be on its way (sec 2189). */
size_t fzn_invites_clear(fzn_invites_t *t, uint64_t now);
/* THE ROW OF `secret`, in any state, or NULL. */
fzn_invite_open_t *fzn_invites_row(fzn_invites_t *t, const uint8_t secret[FZN_INVITE_SECRET_LEN]);
/* WHY `device` CANNOT HAVE `r`, a row `fzn_invites_find` does not give it, in words
 * for the person at that device (sec 2189); NULL where it can. */
const char *fzn_invite_why_not(const fzn_invite_open_t *r, const uint8_t device[FZN_PUBKEY_LEN], uint64_t now);

/* HOW MANY ARE LIVE. */
size_t fzn_invites_live(const fzn_invites_t *t, uint64_t now);

#endif /* FZN_NODE_INVITE_H */
