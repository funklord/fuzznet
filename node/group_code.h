/*
 * JOINING A GROUP BY A CODE, project.md sec 2270, laid out as
 * `node/group_code_record.situ`: an admin's device makes a code, whoever is given
 * it asks that device with it, and is a member, without either being a contact of
 * the other.
 *
 * THE SECRET IN IT is all that lets somebody in, so whoever has the code can pass
 * it on. One is open for a group on a device at a time, until it ends, another is
 * made or it is taken back; who is a member already stays one.
 *
 * WHO IS BELIEVED. The device takes an ask signed by the device on its card, and
 * names that person and that device in the group's log, which holds on the card's
 * own chain. Who asked takes an answer signed by the device the code names.
 */
#ifndef FZN_NODE_GROUP_CODE_H
#define FZN_NODE_GROUP_CODE_H

#include <stddef.h>
#include <stdint.h>

#include "../persist/persist.h"
#include "contact_card.h"
#include "group_act.h"

#define FZN_GROUP_CODE_TEXT_PREFIX "FZG1:"
#define FZN_GROUP_CODE_TEXT_PREFIX_LEN 5u
#define FZN_GROUP_CODE_SECRET_LEN 16u
#define FZN_GROUP_CODE_NONCE_LEN 16u
#define FZN_GROUP_CODE_MAX \
	(1u + FZN_GROUP_ID_LEN + FZN_GROUP_CODE_SECRET_LEN + 8u + 1u + FZN_GROUP_NAME_MAX + 2u + FZN_CONTACT_CARD_MAX)
#define FZN_GROUP_CODE_TEXT_MAX (FZN_GROUP_CODE_TEXT_PREFIX_LEN + (FZN_GROUP_CODE_MAX * 8u + 4u) / 5u + 1u)
/* HOW LONG ONE IS GOOD, in days, where nobody says; and at most. */
#define FZN_GROUP_CODE_DAYS 7u
#define FZN_GROUP_CODE_DAYS_MAX 90u

/* An ask without its card. */
#define FZN_GROUP_ASK_FIXED (180u)
#define FZN_GROUP_ASK_MAX (FZN_GROUP_ASK_FIXED + FZN_CONTACT_CARD_MAX)
/* The furthest ahead one may say it ends, in seconds. */
#define FZN_GROUP_ASK_LIFE_MAX (30u * 86400u)
/* Why somebody was turned away, printable. */
#define FZN_GROUP_ANSWER_WHY_MAX 200u
#define FZN_GROUP_ANSWER_MAX (148u + FZN_GROUP_ANSWER_WHY_MAX)

#define FZN_GROUP_JOIN_ROW_MAX (70u + FZN_CONTACT_CARD_NAME_MAX + FZN_GROUP_ANSWER_WHY_MAX + FZN_GROUP_CODE_MAX)

typedef struct fzn_group_code {
	uint8_t group[FZN_GROUP_ID_LEN];
	uint8_t secret[FZN_GROUP_CODE_SECRET_LEN];
	uint64_t expires_at; /* seconds */
	char name[FZN_GROUP_NAME_MAX + 1u];
	size_t name_len;
	fzn_contact_card_t card;
} fzn_group_code_t;

/* Lengths, 0 for what is no code or would not fit; 1 or 0 for the readers. */
size_t fzn_group_code_encode(const fzn_group_code_t *c, uint8_t *out, size_t cap);
int fzn_group_code_decode(const uint8_t *bytes, size_t len, fzn_group_code_t *out);
/* AS TEXT, NUL ended, in `out` of FZN_GROUP_CODE_TEXT_MAX. */
size_t fzn_group_code_text(const fzn_group_code_t *c, char *out, size_t cap);
/* FROM TEXT, spaces and line ends around it passed over. */
int fzn_group_code_from_text(const char *text, size_t len, fzn_group_code_t *out);

typedef struct fzn_group_ask {
	uint8_t target[FZN_PUBKEY_LEN];
	uint8_t group[FZN_GROUP_ID_LEN];
	uint8_t secret[FZN_GROUP_CODE_SECRET_LEN];
	uint8_t nonce[FZN_GROUP_CODE_NONCE_LEN];
	uint64_t asked_at, expires_at; /* seconds; when its person asked, by their own clock */
	fzn_contact_card_t card;
	uint8_t sig[FZN_SIG_LEN];
} fzn_group_ask_t;

/* WHAT A BOX HELD: 1 an ask, 2 an answer, 0 neither. */
int fzn_group_code_kind(const uint8_t *plain, size_t len);

/* SIGNED as its card's host, into `out`: its length, or 0. */
size_t fzn_group_ask_make(fzn_group_ask_t *a, const fzn_sign_ops_t *sign, uint8_t *out, size_t cap);
/* THE SAME AS FIRST SHIPPED, sec 2296, for a device of then, which reads no other. It has no
 * place for when its person asked, which goes as an end FZN_GROUP_ASK_FIRST_LIFE later: `a`'s
 * own `expires_at` is set to that. */
#define FZN_GROUP_ASK_FIRST_LIFE (7u * 86400u)
size_t fzn_group_ask_make_first(fzn_group_ask_t *a, const fzn_sign_ops_t *sign, uint8_t *out, size_t cap);
/* AN ASK NO VERSION KNOWN HERE READS, by its first bytes: from a later program, or none. */
int fzn_group_ask_unknown(const uint8_t *plain, size_t len);
/* READ AND HELD AGAINST `self` at `now` (seconds): for this device, signed by its card's host, the
 * card holding on its own word (sec 1995), and neither over nor too far ahead. Either layout. */
int fzn_group_ask_read(const uint8_t *bytes, size_t len, const fzn_sign_ops_t *sign, const fzn_cap_id_t *member,
                       const uint8_t self[FZN_PUBKEY_LEN], uint64_t now, fzn_group_ask_t *out);

/* THE ANSWER to `a` by this device, `why` NULL or "" where they were let in: its length, or 0. */
size_t fzn_group_answer_make(const fzn_group_ask_t *a, const char *why, const fzn_sign_ops_t *sign, uint8_t *out, size_t cap);
/* AND READ by who asked, `self`, where it answers the ask of `nonce` for `group` and is signed by
 * `host`: 1 let in, 2 refused with the words in `why`, 0 for none of theirs. */
int fzn_group_answer_read(const uint8_t *bytes, size_t len, const fzn_sign_ops_t *sign, const uint8_t host[FZN_PUBKEY_LEN],
                          const uint8_t self[FZN_PUBKEY_LEN], const uint8_t group[FZN_GROUP_ID_LEN],
                          const uint8_t nonce[FZN_GROUP_CODE_NONCE_LEN], char why[FZN_GROUP_ANSWER_WHY_MAX + 1u]);

/* ---- the code open here --------------------------------------------------- */

typedef struct fzn_group_code_open {
	uint8_t secret[FZN_GROUP_CODE_SECRET_LEN];
	uint64_t made_at, expires_at; /* seconds */
	uint32_t used;
	uint32_t removals; /* how many the log had taken out as it was made, sec 2275 */
} fzn_group_code_open_t;

/* 1, or 0 where the store would not. */
int fzn_group_code_keep(const fzn_persist_ops_t *store, const uint8_t group[FZN_GROUP_ID_LEN], const fzn_group_code_open_t *o);
/* 1 where one is open for `group`, past its end or not. */
int fzn_group_code_get(const fzn_persist_ops_t *store, const uint8_t group[FZN_GROUP_ID_LEN], fzn_group_code_open_t *out);
int fzn_group_code_end(const fzn_persist_ops_t *store, const uint8_t group[FZN_GROUP_ID_LEN]);

/* WHY `a` IS NOT LET IN by `open`, NULL for none open, at `now`: words for a person, or NULL
 * where it is. One that never was and one taken back read alike. */
const char *fzn_group_code_refuses(const fzn_group_code_open_t *open, const fzn_group_ask_t *a, uint64_t now);

/* ---- the groups asked to join --------------------------------------------- */

typedef enum fzn_group_join_state {
	FZN_GROUP_JOIN_ASKING = 1,
	FZN_GROUP_JOIN_LET_IN = 2, /* and the group's log on its way */
	FZN_GROUP_JOIN_REFUSED = 3
} fzn_group_join_state_t;

typedef struct fzn_group_join {
	fzn_group_join_state_t state;
	uint64_t asked_at, until; /* seconds */
	uint8_t nonce[FZN_GROUP_CODE_NONCE_LEN];
	char self[FZN_CONTACT_CARD_NAME_MAX + 1u];
	size_t self_len;
	char why[FZN_GROUP_ANSWER_WHY_MAX + 1u];
	fzn_group_code_t code;
} fzn_group_join_t;

int fzn_group_join_keep(const fzn_persist_ops_t *store, const fzn_group_join_t *j);
int fzn_group_join_get(const fzn_persist_ops_t *store, const uint8_t group[FZN_GROUP_ID_LEN], fzn_group_join_t *out);
int fzn_group_join_drop(const fzn_persist_ops_t *store, const uint8_t group[FZN_GROUP_ID_LEN]);
/* EVERY ONE, to `fn`, which answers 0 to stop. 0 where the store would not walk. */
int fzn_group_join_each(const fzn_persist_ops_t *store, int (*fn)(void *ctx, const fzn_group_join_t *j), void *ctx);

#endif
