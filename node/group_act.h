/*
 * A GROUP ACT, project.md sec 626: one entry of a group's log, step 5a of
 * sec 608 on the holder's decisions of sec 625, laid out as
 * `node/group_act.situ`.
 *
 * A GROUP IS ITS LOG. Every change to it is an act: made, a member added or
 * removed, a member leaving, an admin proposed or removed, a proposal
 * approved, a setting set. Each act names its group, its place in the log
 * and the hash of the act before it, so the log is a chain and a host
 * holding the newest act holds a commitment to every act before it.
 *
 * SIGNED BY A HOST OF A USER, carrying that host's proof -- a
 * `node/contact_devices.h` entry, the user's root and its chain to the host
 * for the member capability. So any of a user's hosts acts for the user,
 * and no group key exists to be lost with a device: what an act is, is the
 * user's (the signer's `owner`), proved by the host that signed it.
 *
 * THE GROUP'S ID is the hash of its create act, whose subject is a random
 * nonce (sec 516): no name, and no two groups alike.
 *
 * What an act MEANS -- whether its signer may make it, whether it follows
 * the log -- is `node/group_log.h`'s. This is the object and its signature.
 */
#ifndef FZN_NODE_GROUP_ACT_H
#define FZN_NODE_GROUP_ACT_H

#include <stddef.h>
#include <stdint.h>

#include "contact_devices.h"
#include "../session/commitment.h" /* fzn_hash_ops_t */

#define FZN_GROUP_ACT_VERSION 1u
#define FZN_GROUP_ID_LEN 32u
/* AN ACT'S PAYLOAD: a KEYS act's sealed secrets, an ADD's hosts (sec 2040), a
 * CREATE's maker's name, or the name an admin gives it (sec 2142). */
#define FZN_GROUP_ACT_PAYLOAD_MAX 4096u
/* THE FIRST BYTE of a payload that is a name, and the longest name. */
#define FZN_GROUP_NAME_VERSION 1u
#define FZN_GROUP_NAME_MAX 32u
/* THE FIRST BYTE of a payload that is a picture's hash, and the hash's length. */
#define FZN_GROUP_PICTURE_VERSION 1u
#define FZN_GROUP_PICTURE_LEN 32u
#define FZN_GROUP_ACT_HEAD_LEN                                                               \
	(1u + 1u + 1u + 4u + FZN_GROUP_ID_LEN + 32u + FZN_PUBKEY_LEN + 1u + 8u + 8u + 2u + 2u)
#define FZN_GROUP_ACT_MAX                                                                    \
	(FZN_GROUP_ACT_HEAD_LEN + FZN_GROUP_ACT_PAYLOAD_MAX + FZN_CONTACT_DEVICE_MAX + FZN_SIG_LEN)

typedef enum fzn_group_act_kind {
	/* The group made; its maker its first member and admin. Subject: a
	 * random nonce. Place 0, and no group or previous act. */
	FZN_GROUP_ACT_CREATE = 1u,
	/* A user added as a member, by an admin. Subject: their root. */
	FZN_GROUP_ACT_ADD = 2u,
	/* A member removed, by an admin. Subject: their root. */
	FZN_GROUP_ACT_REMOVE = 3u,
	/* A member leaving, by themselves. Subject: their own root. */
	FZN_GROUP_ACT_LEAVE = 4u,
	/* A member proposed as an admin, by an admin. Subject: their root. */
	FZN_GROUP_ACT_ADMIN_ADD = 5u,
	/* An admin proposed removed, by an admin. Subject: their root. */
	FZN_GROUP_ACT_ADMIN_REMOVE = 6u,
	/* A proposal approved, by an admin. Subject: the proposal's hash. */
	FZN_GROUP_ACT_APPROVE = 7u,
	/* A setting set, by an admin: `setting` names it, `value` is it. */
	FZN_GROUP_ACT_SET = 8u,
	/* A member's host joining the group's hosts, by itself: the signer
	 * is the host, its proof the act's own. sec 627. */
	FZN_GROUP_ACT_HOST = 9u,
	/* AN EPOCH'S SECRET, sealed to hosts, by a member's host: `value` the
	 * epoch, the subject its commitment, the payload a box per host --
	 * the host's key and the secret sealed to its prekey. sec 627. */
	FZN_GROUP_ACT_KEYS = 10u,
	/* A MEMBER'S HOST TAKEN OUT OF THE GROUP, sec 2052, by an admin or by
	 * the host's own member: the subject the host's key, `value` 1 to take
	 * it out -- unlisted, a new epoch begun, and never listed again by an
	 * act of its own -- or 0 to let it back, after which it names itself
	 * again. A device stolen and taken out by its person reads on until
	 * the group's log says so. */
	FZN_GROUP_ACT_HOST_OUT = 11u
} fzn_group_act_kind_t;

/* SETTINGS, by number: a group's settings are few and the library's, so a
 * byte names one. */
typedef enum fzn_group_setting {
	/* A member added later is given the history retention still holds:
	 * 1, the default, or 0, not. sec 625. */
	FZN_GROUP_SETTING_BACKFILL = 1u,
	/* THE GROUP'S NAME, sec 2142, an admin's: the payload a version
	 * (FZN_GROUP_NAME_VERSION) and then the name, as a CREATE carries its
	 * maker's; `value` 0. */
	FZN_GROUP_SETTING_NAME = 2u,
	/* THE GROUP'S PICTURE, sec 2265, an admin's: the payload a version
	 * (FZN_GROUP_PICTURE_VERSION) and the hash of its bytes, zeros for none;
	 * `value` 0. The bytes are asked for apart (`fzn_group_picture_ask`). */
	FZN_GROUP_SETTING_PICTURE = 3u
} fzn_group_setting_t;

typedef enum fzn_group_act_err {
	FZN_GROUP_ACT_OK = 0,
	FZN_GROUP_ACT_ERR_MALFORMED = -1, /* a null, or a field out of range */
	FZN_GROUP_ACT_ERR_SHAPE = -2,     /* bytes that are not an act */
	FZN_GROUP_ACT_ERR_REFUSED = -3    /* its signature or its signer's proof does not hold */
} fzn_group_act_err_t;

const char *fzn_group_act_err_str(fzn_group_act_err_t err);

typedef struct fzn_group_act {
	uint8_t kind;
	uint32_t seq;                  /* its place in the log; 0 for CREATE */
	uint8_t group[FZN_GROUP_ID_LEN]; /* zero for CREATE */
	uint8_t prev[32];              /* the act before's hash; zero for CREATE */
	uint8_t subject[FZN_PUBKEY_LEN];
	uint8_t setting;
	uint64_t value;
	uint64_t at; /* seconds, when its signer made it */
	uint8_t payload[FZN_GROUP_ACT_PAYLOAD_MAX];
	size_t payload_len;
	fzn_contact_device_t signer;
	uint8_t sig[FZN_SIG_LEN];
} fzn_group_act_t;

/* SIGN `a` as its signer's host, whose secret is behind `sign`. */
fzn_group_act_err_t fzn_group_act_sign(fzn_group_act_t *a, const fzn_sign_ops_t *sign);

fzn_group_act_err_t fzn_group_act_encode(const fzn_group_act_t *a, uint8_t *out, size_t cap,
                                         size_t *len);
fzn_group_act_err_t fzn_group_act_decode(const uint8_t *bytes, size_t len, fzn_group_act_t *out);

/* WHETHER `a` HOLDS AS ITS SIGNER'S: the signer's proof holds for `member`
 * at the act's own time -- an act is judged as of when it was made, so a
 * log replayed a year on still reads -- and the signer's host signed it.
 * AN ADD'S HOSTS too, sec 2040: each holds for `member` at that time, and is
 * the member's added. */
fzn_group_act_err_t fzn_group_act_verify(const fzn_group_act_t *a, const fzn_sign_ops_t *sign,
                                         const fzn_cap_id_t *member);

/* HOW A SIGNER, OR A HOST AN ADD NAMES, IS JUDGED ITS PERSON'S at the act's time, sec 2051:
 * `fzn_contact_device_verify`'s answer, or the caller's that knows more -- the person's
 * trusted set, by which a device far from the first key is theirs (sec 1927). */
typedef fzn_contact_device_err_t (*fzn_group_device_judge_t)(void *ctx, const fzn_contact_device_t *d,
                                                            const fzn_sign_ops_t *sign,
                                                            const fzn_cap_id_t *member, uint64_t at);

/* AS `fzn_group_act_verify`, every entry judged by `judge` (with `ctx`); NULL judges by the
 * first key's chain alone, which is `fzn_group_act_verify`. */
fzn_group_act_err_t fzn_group_act_verify_judged(const fzn_group_act_t *a, const fzn_sign_ops_t *sign,
                                                const fzn_cap_id_t *member, fzn_group_device_judge_t judge,
                                                void *ctx);

/* AN ADD'S HOSTS, sec 2040: the member's hosts the adder knows, each the contact
 * device entry it keeps, named with the member so none of them has to name itself
 * in an act of its own -- thirty hosts naming themselves at once competed for one
 * place in the log, one a round. At most this many, and as many as the payload
 * holds. */
#define FZN_GROUP_ADD_HOSTS_MAX 24u

/* As many of `d`'s `n` entries as fit put into ADD `a`'s payload, in their order,
 * how many into `*put`: MALFORMED for an act that is no ADD, or an entry that will
 * not encode. Signed afterwards, as any act. */
fzn_group_act_err_t fzn_group_act_hosts_put(fzn_group_act_t *a, const fzn_contact_device_t *d, size_t n,
                                            size_t *put);
/* How many hosts an ADD names: 0 for any other act, and for an ADD naming none. */
size_t fzn_group_act_hosts_count(const fzn_group_act_t *a);
/* The `i`th host an ADD names, decoded: SHAPE past the last. Its chain is
 * `fzn_group_act_verify`'s to judge. */
fzn_group_act_err_t fzn_group_act_host_at(const fzn_group_act_t *a, size_t i, fzn_contact_device_t *out);

/* THE ACT'S HASH, over its whole encoding, signature included: what the
 * next act names, what an approval names, and for CREATE the group's id. */
fzn_group_act_err_t fzn_group_act_hash(const fzn_group_act_t *a, const fzn_hash_ops_t *hash,
                                       uint8_t out[32]);

/* A CONTACT REQUEST CARRIED TO A MEMBER, sec 2266, in the group's round: `request` the signed
 * request's bytes (node/contact_request.h). Its length, or 0; and read, its bytes within
 * `msg`, 1 or 0. */
#define FZN_GROUP_CONTACT_ASK_HEAD 4u
size_t fzn_group_contact_ask(const uint8_t *request, size_t request_len, uint8_t *out, size_t cap);
int fzn_group_contact_ask_read(const uint8_t *msg, size_t len, const uint8_t **request, size_t *request_len);

#endif /* FZN_NODE_GROUP_ACT_H */
