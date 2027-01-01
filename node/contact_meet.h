/*
 * ONE CONTACT INTRODUCED TO ANOTHER, project.md sec 2284: Alice says to Bob, in a line of
 * their conversation, who Carol is (`fzn_message_person_write`); Bob asks; Carol decides. Bob
 * knows no host of Carol's and is told of none before she agrees, so what he asks goes by
 * Alice's hosts, which know both.
 *
 *     Bob's host -> Alice's     ASK, the line and the person, and a CONTACT REQUEST
 *                               (`contact_request.h`) signed for Carol's ROOT
 *     Alice's host -> Carol's   BRING, that request
 *     Carol's host -> Bob's     once she agrees, a request of her own, by the card in his
 *
 * ALICE'S HOST CARRIES WHAT SHE SAID and nothing else: the ASK names a line she wrote to Bob,
 * which names Carol, and the request is Bob's own. A host that carried any would tell whoever
 * asked whom she has for a contact. Carol's takes one from a contact of hers alone.
 *
 * KEPT, persist slot FZN_PERSIST_CONTACT_MEET, at most one a person each way: whom this user
 * asked for through whom, until they answer or it runs out; and who brought a request held
 * here, so that it says whom it comes from.
 *
 * Laid out in `node/contact_devices_wire.situ` and `node/contact_request_record.situ`.
 */
#ifndef FZN_NODE_CONTACT_MEET_H
#define FZN_NODE_CONTACT_MEET_H

#include <stddef.h>
#include <stdint.h>

#include "contact_request.h"

#define FZN_CONTACT_MEET_LINE_LEN 16u

typedef struct fzn_contact_meet {
	uint8_t who[FZN_PUBKEY_LEN]; /* the person asked for; or, `brought`, the one who asks */
	uint8_t by[FZN_PUBKEY_LEN];  /* the contact who introduces them */
	uint8_t line[FZN_CONTACT_MEET_LINE_LEN]; /* the line that says so; zeros where brought */
	uint8_t nonce[FZN_CONTACT_REQUEST_NONCE_LEN]; /* the request's */
	uint64_t expires_at;                          /* and its end, seconds */
	char name[FZN_CONTACT_CARD_NAME_MAX + 1u];    /* what this user gives for a name, or "" */
	int brought;
} fzn_contact_meet_t;

/* KEPT, in place of the one held that way for the person: 1, or 0. */
int fzn_contact_meet_keep(const fzn_persist_ops_t *store, const fzn_contact_meet_t *m);
int fzn_contact_meet_get(const fzn_persist_ops_t *store, const uint8_t who[FZN_PUBKEY_LEN], int brought, fzn_contact_meet_t *out);
/* Let go of: 1 where one was held. */
int fzn_contact_meet_drop(const fzn_persist_ops_t *store, const uint8_t who[FZN_PUBKEY_LEN], int brought);
/* Every one to `fn`, which answers 0 to stop and lets go of none. */
int fzn_contact_meet_each(const fzn_persist_ops_t *store, int (*fn)(void *ctx, const fzn_contact_meet_t *m), void *ctx);

/* ---- between hosts ------------------------------------------------------- */

#define FZN_CONTACT_MEET_ASK_MAX (2u + FZN_CONTACT_MEET_LINE_LEN + FZN_PUBKEY_LEN + FZN_CONTACT_REQUEST_MAX)

/* ASK, of the one who introduces. Its length, or 0. */
size_t fzn_contact_meet_ask(const uint8_t line[FZN_CONTACT_MEET_LINE_LEN], const uint8_t who[FZN_PUBKEY_LEN], const uint8_t *request,
                            size_t request_len, uint8_t *out, size_t cap);
int fzn_contact_meet_ask_read(const uint8_t *msg, size_t len, uint8_t line[FZN_CONTACT_MEET_LINE_LEN], uint8_t who[FZN_PUBKEY_LEN],
                              const uint8_t **request, size_t *request_len);
/* BRING, to the one asked for. */
size_t fzn_contact_meet_bring(const uint8_t *request, size_t request_len, uint8_t *out, size_t cap);
int fzn_contact_meet_bring_read(const uint8_t *msg, size_t len, const uint8_t **request, size_t *request_len);

/* WHAT EITHER IS ANSWERED. */
typedef enum fzn_contact_met {
	FZN_CONTACT_MET_NO = 0,   /* not carried, or not taken */
	FZN_CONTACT_MET_HELD = 1, /* carried as soon as a host of theirs answers */
	FZN_CONTACT_MET_THERE = 2 /* a host of theirs has it */
} fzn_contact_met_t;

size_t fzn_contact_met_write(fzn_contact_met_t met, uint8_t *out, size_t cap);
/* -1 for an answer that is none, as a host from before gives. */
int fzn_contact_met_read(const uint8_t *msg, size_t len);

#endif /* FZN_NODE_CONTACT_MEET_H */
